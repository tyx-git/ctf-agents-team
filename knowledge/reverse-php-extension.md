---
title: "CTF Reverse - PHP 扩展：Zend 内核与 opcode 逆向"
categories: ["reverse"]
topics:
  - "PHP 扩展 ABI（zend_module_entry / ZEND_GET_MODULE）"
  - "Zend 引擎执行模型与 opcode"
  - "zend_execute_ex / zend_compile_string hook"
  - "php.ini 加载链与扩展后门"
signals:
  - "目标是 .so 且 nm -D 导出 get_module / zend_module_entry / zif_ 前缀符号"
  - "php -m 或 phpinfo() 里出现可疑模块名，与文件名、目录对不上"
  - "strings 命中 zend_compile_string、ZEND_ECHO、execute_ex、zif_"
  - "二进制里 dlsym 了 zend_execute_ex 或 zend_compile_string"
  - "目录里有 php.ini 且 extension= / extension_dir 指向非官方路径"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PHP 扩展：Zend 内核与 opcode 逆向
> **适用版本**：PHP 7.0–8.4（Zend 内部结构随小版本变动，扩展须按目标 `ZEND_MODULE_API_NO` 重编）；Ghidra 11.x、gdb 13+
> **最后更新**：2026-12-10
> **覆盖**：扩展 ABI 与生命周期、Zend 执行模型与 opcode、四类后门手法、静态与动态分析、六类常见题型
> **参考**：php-src `Zend/` 目录、php.net 扩展开发手册、Ghidra、phpdbg 与 vld

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

**信号一：`.so` 导出 `get_module`，并成片带 `zif_` / `zm_` 前缀。** PHP 扩展的入口是固定的：`ZEND_GET_MODULE(name)` 宏展开出唯一的导出符号 `get_module`，返回该模块的 `zend_module_entry*`；每个用 `PHP_FUNCTION` 定义的函数编译成 `zif_<name>`，模块全局量是 `zm_<name>_globals`。`nm -D --defined-only libxxx.so` 里同时出现 `get_module` 与一批 `zif_`，就不要再当普通 ELF 库看。

**信号二：`php -m` / `phpinfo()` 的模块表与 `php.ini` 对不上。** 加载链是 ini 里的 `extension=` 指向文件，再由扩展自己声明的名字进 `php -m`。两个方向都要看：`php --ini` 与 `php -i | grep extension_dir` 给出实际读取的 ini 和目录，`php -m` 给出真正注册的模块名；文件名、目录、模块名三者不一致（文件名像 `redis`、模块名却是 `ioncube_loader`）就是强信号。

**信号三：`strings` 命中 Zend 内部符号名。** `zend_compile_string`、`zend_execute_ex`、`execute_ex`、`zend_op_array`、`ZEND_ECHO`、`zend_error_cb` 这串名字不会出现在普通业务库里，它们只在扩展直接引用 Zend 内部 API 或替换执行器时才出现。注意区分「导入符号」与「硬编码字符串」：被 strip 的 `.so` 里还能看到这些名字，说明是写死的 hook 目标名，更可疑。

**信号四：`.so` 里同时有 `dlsym` 与 `zend_execute_ex`。** 正常扩展在编译期就把 `zend_execute_ex` 当未定义符号交给宿主解析，根本不需要 `dlsym`；只有「运行期把函数指针改指向自己」的 hook 才要 `dlsym(RTLD_DEFAULT, "zend_execute_ex")`。`objdump -T x.so | grep -w U | grep dlsym` 与 `strings -a x.so | grep zend_execute_ex` 同时成立，基本可以定性为动态 hook。

分流顺序（命中即停）：

1. 先确认「是不是扩展」：有没有 `get_module`；没有就回普通 ELF 或 webshell 混淆路线。
2. 再确认「怎么被加载」：`php --ini` → `extension=` → `.so` 绝对路径，顺手看 `auto_prepend_file` 与 `disable_functions` 是否被改。
3. 能跑起来就先动态（`php -d extension=...`），跑不起来（ABI 不匹配、缺依赖）走纯静态。
4. 静态优先找三个全局函数指针：`zend_execute_ex`、`zend_compile_string`、`zend_error_cb`，其次看 `zif_` 函数表里有没有可疑名字。
5. 只剩 `.bin` 缓存没有 `.so` 时，转 OPcache 字节码路线，本文只负责「谁是写入者」的溯源。

## 核心知识点

### 1. 扩展 ABI：zend_module_entry、ZEND_GET_MODULE 与生命周期

`zend_module_entry` 是扩展的自述结构体：头四个字段是 `unsigned int size`、`unsigned int zend_api`、`unsigned char zend_debug`、`unsigned char zts`（64 位下依次在 0x00/0x04/0x08/0x09），随后是指针宽的 `ini_entry`、`deps`、`name`、`functions`，再是五个生命周期回调 `module_startup_func`(MINIT)、`module_shutdown_func`(MSHUTDOWN)、`request_startup_func`(RINIT)、`request_shutdown_func`(RSHUTDOWN)、`info_func`，最后是 `version`、`globals_size`、`globals_ptr`、`globals_ctor`/`globals_dtor`、`module_number` 等。**指针字段的具体偏移随 32/64 位与 ZTS 变化**，在 Ghidra 里套结构体比硬记偏移可靠。

```c
ZEND_DLEXPORT zend_module_entry *get_module(void) {
    return &demo_module_entry;             /* 全局结构体；符号剥离后靠字段布局认 */
}
static const zend_function_entry demo_functions[] = {
    PHP_FE(demo_exec, arginfo_demo_exec)   /* -> { "demo_exec", zif_demo_exec, ... } */
    PHP_FE_END                             /* { NULL, NULL, NULL, 0, 0 } 哨兵 */
};
```

生命周期四段的判据很实用：MINIT 每进程一次，改全局函数指针（装 hook）放在这里最省事；RINIT 每请求一次，注册隐藏函数、改 `auto_prepend_file`、清 `disable_functions` 都在这一步；RSHUTDOWN 收尾，MSHUTDOWN 进程退出。静态分析时追一下谁被写进 `module_startup_func` 字段，谁就是 hook 的安装点。

失败分支：`size`/`zend_api` 与宿主不符时加载直接失败，报错形如 `Module compiled with module API=20230831, PHP compiled with module API=...`；这行报错本身就是版本指纹，可反推编译时的小版本。

### 2. Zend 执行模型：op_array、opcode 与执行器 hook 点

编译产物是 `zend_op_array`：`opcodes` 指向 `zend_op` 数组，`last` 是条数，`literals`/`last_literal` 是字面量表，`vars` 是 CV（局部变量）名表，`filename` 是源文件路径。每条 `zend_op` 头部是 `handler`（真正执行的函数指针），操作数 `op1`/`op2`/`result` 是 `znode_op` 联合体，`extended_value` 存跳转偏移或常量标志，**最后四个字节才是 `opcode` 与三个 `*_type`**。

```c
typedef struct _zend_op {
    const void *handler;        /* opcache 换成 ZEND_ECHO_SPEC_*，opcode 字段不变 */
    znode_op op1, op2, result;  /* 联合体：常量表下标 / CV 槽号 / 跳转偏移 */
    uint32_t extended_value;
    uint32_t lineno;
    zend_uchar opcode;          /* ZEND_ECHO 在 8.x 常见 136、7.4 为 40，须按版本核对 */
    zend_uchar op1_type, op2_type, result_type;
} zend_op;
```

执行入口是 `zend_execute(zend_op_array *, ...)` → `zend_execute_ex(zend_execute_data *)`，后者是**全局函数指针**，`execute_ex` 才是真正的 VM 循环。所以 hook 只需改指针：`zend_execute_ex = my_exec`，在 `my_exec` 里遍历 `ex->opline` 改 opcode 或 handler，再调原函数。两张表要分清：`CG(function_table)` 是编译期全局表，`EG(function_table)` 是请求期执行器表；`disable_functions` 删的是后者，这也是在 RINIT 里往 `EG(function_table)` 塞回函数能绕过它的原因。

失败分支：gdb 里 `break zend_execute_ex` 可能断在 PLT 桩上，因为它是数据符号（函数指针），必须 `break *zend_execute_ex` 取当前值；`opline->opcode` 读出的数与本机头文件对不上，说明二进制是为另一个小版本编的。

### 3. 后门手法一：hook 编译与执行（改源码 / 改 opcode）

两条最经典的注入线。**编译期 hook**：替换 `zend_compile_string`（签名 `zend_op_array *(*)(zend_string *source, const char *filename)`），在把源码交给原函数前改写它——`eval`、`assert`、`create_function` 都走这条路径，所以 hook 它能对所有动态代码生效（删掉 `disable_functions` 检查、在 payload 前插一段读密码的代码）。**执行期 hook**：替换 `zend_execute_ex`，在 `ex->opline` 上做手脚——把 `ZEND_ECHO` 的 handler 换成自己的、把 `IS_CONST` 操作数指向的字面量改成明文日志、或在 `ZEND_DO_FCALL` 前 dump 参数。

```c
static zend_op_array *(*orig_cs)(zend_string *src, const char *fn);
static zend_op_array *my_cs(zend_string *src, const char *fn) {
    zend_string *patched = patch(src);         /* 改 eval 的源码 */
    zend_op_array *ret = orig_cs(patched, fn);
    zend_string_release(patched);
    return ret;
}
/* MINIT：orig_cs = zend_compile_string; zend_compile_string = my_cs; */
```

判据：`nm -D` 里 `zend_compile_string` 出现在未定义段（`U`）且 `strings` 里有同名字符串，几乎只可能是 hook；若它是已定义（`T`/`D`），说明扩展静态链接了自己那份 Zend，属异常构建。

失败分支：hook 了却没效果，先确认 `zend_compile_string` 是否被 opcache 抢先包了一层（加载顺序决定谁在外层）；再看 `eval` 是否被禁——禁用后该函数根本不会被调用。

### 4. 后门手法二：RINIT 改配置与私有 `zif_system`

比 hook 更「合法」的一条路：不碰执行器，只改运行期配置。RINIT 里可以 `zend_alter_ini_entry_chars("auto_prepend_file", ...)` 让每个请求先执行指定文件；可以直接改 `PG(disable_functions)` 指向的字符串把它清空；也可以往 `EG(function_table)` 里 `zend_hash_add` 一个同名函数，把被禁掉的 `system`/`exec` 顶回来。更隐蔽的是**自带实现**：不调用 PHP 的 `zif_system`，而在扩展里用 `popen`/`execve` 写一个 `zif_xxx`，函数名随便取，`disable_functions` 里当然没有它。

静态判据：`strings` 里出现 `auto_prepend_file`、`disable_functions`、`open_basedir` 这些 ini 键名，但扩展看起来跟这些配置无关；或者 `zif_` 函数表里有个名字像业务函数、内部却引用 `popen`/`execl`/`/bin/sh`。动态判据：`php -i` 打印的 `disable_functions` 与 ini 文件里写的不一致，或 `auto_prepend_file` 指向一个不存在的路径。

失败分支：`zend_alter_ini_entry_chars` 对 `PHP_INI_SYSTEM` 级别的项会返回 FAILURE，攻击者改用直接写 `PG()` 全局；所以只看返回值判断「没生效」会误判，要直接读 `php -i` 的实际值。

### 5. 静态分析：从 `get_module` 还原函数表

四步走。① `nm -D --defined-only` 找 `get_module`，`nm -D -u` 列出它依赖的 `zend_*` 符号，依赖面越窄越像「纯后门」。② 反汇编 `get_module`，它只做一件事——返回一个全局地址，那个地址就是 `zend_module_entry`。③ 在 Ghidra 的 Data Type Manager 里按字段顺序建结构体（`size`/`zend_api`/`zend_debug`/`zts` + 指针字段 + 五个回调），套到该地址，`functions` 字段指向 `zend_function_entry` 数组。④ 数组每项是 `{fname, handler, arg_info, num_args, flags}`（64 位 32 字节），`fname == NULL` 结束；把每项 `handler` 重命名成 `zif_<fname>`，反编译立刻可读。

```python
# Ghidra 脚本（64 位）：遍历 zend_function_entry 数组
fe = toAddr(entry.functions)
while True:
    name = getCString(toAddr(getLong(fe)))
    if not name:
        break                              # PHP_FE_END 哨兵
    print(hex(getLong(fe.add(8))), name)   # handler -> zif_xxx
    fe = fe.add(32)                        # 8+8+8+4+4
```

失败分支：`functions` 读出来是野指针，多半把 `name` 与 `functions` 的顺序搞反（中间还隔着 `deps`）；32 位构建每项 20 字节，仍按 32 会一路错位；`num_args` 读到 `0xFFFFFFFF` 说明是老式无 arginfo 写法，别当成参数个数。

### 6. 动态分析：加载、断点与 opcode 对照

先让它跑起来：`php -d extension=/abs/path/x.so -m` 看模块是否注册，`php -d extension=x.so -r 'phpinfo();'` 看 ini 与模块段。断点用 `gdb --args php -d extension=... target.php`，`break *zend_execute_ex`（数据符号要解引用）后 `p ex->opline->opcode`、`p ex->func->common.function_name`，就能把「哪条 opcode 在执行」对上。想看 opcode 全貌用 `phpdbg -p*` 或 vld，两者都只对**有源码**的脚本有效；只有 `.bin` 缓存时转 OPcache 路线。

     # 加载与自检
     php --ini; php -i | grep -E 'extension_dir|disable_functions|auto_prepend_file'
     php -d extension=/tmp/x.so -m | grep -i <模块名>
     # 断执行器：zend_execute_ex 是函数指针，必须解引用
     gdb -q --args php -d extension=/tmp/x.so target.php
     (gdb) b *zend_execute_ex
     (gdb) p ex->opline->opcode
     # opcode 对照（有源码时）
     php -d extension=vld.so -d vld.active=1 target.php | head -40

失败分支：`b *zend_execute_ex` 报无法访问内存，说明扩展已把指针改到自己的函数且该地址尚未解析，先 `p zend_execute_ex` 看值再下断；vld 一条都打不出来，检查是否被 `opcache.enable_cli=1` 干扰（两者都改编译钩子，可能互相覆盖）。

## 攻击链与解题流程

### Step 1：定位加载链

**目的**：确认 `.so` 是怎么被 PHP 加载的，拿到绝对路径与模块名。

**命令**：

     php --ini
     php -i | grep -E 'Loaded Configuration|Scan this dir|extension_dir|auto_prepend_file|disable_functions'
     grep -rIn --include='*.ini' -E 'extension|prepend' /etc/php* 2>/dev/null

**失败分支**：`php --ini` 显示 `(none)` 说明走了编译期内置路径，去 `php -i` 的 `Configure Command` 里找 `--with-config-file-path`；容器里没有 php 就在文本里直接搜 `extension=`。

### Step 2：静态定性并还原函数表

**目的**：判断是正常扩展还是后门，列出所有导出给 PHP 的函数。

**命令**：

     nm -D --defined-only /tmp/x.so | grep -E 'get_module|zif_' | head -40
     nm -D -u /tmp/x.so | grep -E 'zend_|php_' | sort -u
     strings -a -n 6 /tmp/x.so | grep -Ei 'zend_execute_ex|zend_compile_string|auto_prepend|disable_functions|/bin/sh'

**失败分支**：`nm` 报 `no symbols` 说明被 strip 且没有动态符号表，改用 `objdump -T` / `readelf -sD`；连动态符号都没有，就靠 `get_module` 这个导出名在动态符号表里定位（导出名一定保留）。

### Step 3：找 hook 安装点

**目的**：确定它改的是编译期、执行期还是 ini 层。

**命令**：

     objdump -T /tmp/x.so | grep -w U | grep -E 'dlsym|zend_compile_string|zend_execute_ex|zend_error_cb'
     readelf -d /tmp/x.so | grep NEEDED
     # 反汇编里找对全局函数指针的写：mov [rip+...], rax，rax 来自本模块内地址

**失败分支**：既没有 `dlsym` 也没有 Zend hook 符号，但行为确实异常，回 Step 1 复查 ini 层——很多题根本不改 so，只改 `auto_prepend_file` 与 `extension` 顺序。

### Step 4：动态验证 hook 效果

**目的**：在真实执行中观察 opcode 与参数，拿到被改写的明文。

**命令**：

     gdb -q --args php -d extension=/tmp/x.so /var/www/target.php
     (gdb) b *zend_execute_ex
     (gdb) commands
     > silent
     > p ex->opline->opcode
     > c
     > end
     strace -f -e trace=openat,mmap php -d extension=/tmp/x.so target.php 2>&1 | grep -E '\.so|\.ini'

**失败分支**：断点命中太频繁导致卡死，改成条件断点按 `opcode == 136`（`ZEND_ECHO`，须按版本核对）过滤；`strace` 只能看到 `.so` 的 `openat`，看不到 `dlsym`——它是库函数不是系统调用，要换 `ltrace -e dlsym`。

### Step 5：还原逻辑并验证

**目的**：把 hook 或函数体翻成「输入 → 输出」的规则，写出利用或求解脚本。

**命令**：

     # 拿到明文密码或命令后，在隔离环境复现（授权范围内）
     php -d extension=/tmp/x.so -r 'var_dump(x_exec("id"));'
     # 若是 flag 校验：从 zif_ 里取比较常量，直接逆推或交给 z3
     strings -n 8 /tmp/x.so | grep -E '^[0-9a-f]{16,}$'

**失败分支**：函数被 `disable_functions` 挡住时，先确认调用的是扩展注册的同名函数而非内置函数（`ReflectionFunction` 看 `is_internal` 与所属扩展）；校验依赖随机数或时间就改成打补丁跳过比较，别硬逆。

## 常见变体与绕过

- **静态 hook 与动态 hook**：静态是把 `zend_execute_ex` 当未定义符号、加载时由宿主解析后直接改指针（`nm -D` 里是 `U`）；动态是 `dlsym` 后改（多一条 `dlsym` 导入）。后者更抗符号剥离。
- **只在 RINIT 注册、不进 `php -m`**：函数用 `zend_hash_add` 塞进 `EG(function_table)`，却没写进 `zend_module_entry.functions`，`php -m` 是干净的，只有 `get_defined_functions()` 能看见。
- **模块名伪装**：文件名 `opcache.so`、模块名写成 `Zend OPcache`，但 `extension_dir` 指向 `/tmp`；判据是路径与包管理器记录对不上，不是名字像不像。
- **ABI 不匹配的假失败**：报 `Module compiled with module API=20230831` 说明它是给某个小版本编的，用对应版本镜像才能加载，别急着判「跑不起来」。
- **ZTS 与非 ZTS**：`zts` 字段为 1 的扩展在非线程安全 PHP 上加载会崩或报错；复现时按 `zts` 选对镜像。
- **改 ini 不改 so**：`auto_prepend_file` 指向一个正常文件、`extension` 指向恶意 so、`disable_functions` 被清空——只审 `.so` 会整条漏掉。
- **opcache 落盘**：`opcache.file_cache` 打开后 `.bin` 里有明文字面量，flag 常直接躺在那，根本不用逆 `.so`。
- **自定义校验扩展**：`zif_check` 里做逐字节比较或自定义哈希，直接用 Ghidra 反编译取常量，再按算法反推输入。

## 工具与脚本模板

    # 1) 是不是 PHP 扩展 / 依赖了哪些 Zend 符号
    nm -D --defined-only x.so | grep -E 'get_module|zif_|zm_'
    nm -D -u x.so | grep -E 'zend_|php_' | sort -u
    objdump -T x.so | grep -w U | grep -E 'dlsym|zend_execute_ex|zend_compile_string'

    # 2) 加载链与运行期真实配置
    php --ini
    php -i | grep -E 'extension_dir|Loaded Configuration|Scan this dir|disable_functions|auto_prepend_file'
    php -d extension=/abs/path/x.so -m

    # 3) 动态：断执行器 / 看 opcode
    gdb -q --args php -d extension=/abs/path/x.so target.php
    (gdb) b *zend_execute_ex
    (gdb) p ex->opline->opcode
    phpdbg -p* -d extension=/abs/path/x.so target.php
    php -d extension=vld.so -d vld.active=1 target.php

    # 4) 观察文件与库加载（dlsym 不是系统调用，用 ltrace）
    strace -f -e trace=openat,mmap php -d extension=/abs/path/x.so target.php 2>&1 | grep -E '\.so|\.ini'
    ltrace -f -e dlsym php -d extension=/abs/path/x.so target.php 2>&1 | head

    # 5) opcache 落盘（只有缓存没有源码时）
    php -d opcache.enable_cli=1 -d opcache.file_cache=/tmp/oc \
        -d opcache.file_cache_only=1 -d opcache.validate_timestamps=0 target.php
    strings -n 6 /tmp/oc/*/*.bin | grep -Ei 'flag|pass|cmd'

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `php -m` 干净但行为异常 | 函数只进了 `EG(function_table)`，没进模块函数表 | 用 `get_defined_functions()` 对比，或 `ReflectionFunction` 看所属扩展 |
| 加载报 `Unable to initialize module` | `zend_api` / `zts` / `debug` 与宿主不符 | 读报错里的 API 号反推版本，用同版本镜像复现 |
| `b *zend_execute_ex` 断不下来 | 它是函数指针，且可能已被 hook 改到别处 | 先 `p zend_execute_ex` 看值，对值下断，或改断 `zend_execute` |
| `nm` 全是 `no symbols` | 被 strip，且只保留了导出表 | 换 `objdump -T` / `readelf -sD`；导出名一定还在 |
| 改了 opcode 编号后语义全错 | 跨版本套用 `zend_vm_opcodes.h` | 按目标版本头文件重新生成映射，`ZEND_ECHO` 不是常量 136 |
| `strace` 看不到 `dlsym` | `dlsym` 是 libc 函数不是系统调用 | 用 `ltrace -e dlsym`，或静态看未定义符号表 |

验证三件套：`get_module` 返回的结构体与导出符号自洽；hook 目标（`zend_execute_ex` / `zend_compile_string`）在未定义符号表里有对应项；还原出的函数名、明文常量能被 `php -i`、日志或题面交叉印证。

## 进阶方向

- 手写一个最小扩展骨架（`zend_module_entry` + `PHP_FUNCTION`）并亲手编译一次，ABI 字段与 `PHP_FE` 的展开就再也不会记错。
- 用 Ghidra 脚本批量识别 `zend_function_entry` 数组，自动给所有 handler 打 `zif_` 标签，把「认表」变成一键。
- 研究 opcache 对 `zend_execute_ex` 与 `zend_compile_string` 的二次包装，理清 hook 的加载顺序与谁在外层。
- 从 php-fpm 进程内存 dump `EG(function_table)`，还原被动态注册的隐藏函数——不落盘的函数只能这么找。
- 对比 `php -d extension=` 与 `dl()` 两种加载路径的差异，理解题目为什么常用 `php -d` 给扩展。
- 把 `disable_functions` 的移除机制（启动时从执行器表删除）做成检查脚本，快速判断现场是否被扩展改过。

## 参考来源

- PHP 官方手册「PHP Internals」章节（扩展编写、Zend API、模块结构与生命周期回调）— https://www.php.net/manual/en/internals2.php
- php-src `Zend/zend_modules.h`（`zend_module_entry` 与 `ZEND_GET_MODULE` 定义）— https://github.com/php/php-src/blob/master/Zend/zend_modules.h
- php-src `Zend/zend_compile.h`（`zend_op`、`zend_op_array`、`zend_function_entry` 布局）— https://github.com/php/php-src/blob/master/Zend/zend_compile.h
- php-src `Zend/zend_vm_opcodes.h`（opcode 编号唯一权威来源，须按目标版本取用）— https://github.com/php/php-src/blob/master/Zend/zend_vm_opcodes.h
- php.net `php.ini` 核心配置（`extension`、`extension_dir`、`auto_prepend_file`、`disable_functions` 语义）— https://www.php.net/manual/en/ini.core.php
- phpdbg（内置调试器，`-p*` 打印 opcode）与 vld（opcode 反汇编扩展）项目页 — https://github.com/krakjoe/phpdbg 、https://github.com/derickr/vld