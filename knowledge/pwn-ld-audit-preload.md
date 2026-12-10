---
title: "CTF Pwn - 动态链接器介入：LD_PRELOAD/LD_AUDIT 与 ld.so 命名空间"
categories: ["pwn"]
topics:
  - "LD_PRELOAD 在 setuid 下的失效条件"
  - "LD_AUDIT 的 la_version 与审计回调表"
  - "DT_NEEDED 与 RPATH 搜索顺序劫持"
  - "dlmopen 命名空间隔离与符号解析"
  - "glibc 对 /etc/ld.so.preload 的处理"
signals:
  - "题目给出了自定义 .so 或 ld.so，或环境变量被保留（env/execve 可影响）"
  - "目标二进制 setuid 但仍加载用户可控目录下的库"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 动态链接器介入：LD_PRELOAD/LD_AUDIT 与 ld.so 命名空间

> **适用版本**：glibc 2.27–2.38、binutils 2.30+、内核 4.x–6.x
> **最后更新**：2026-12-10
> **覆盖**：ld.so 自举与依赖映射、库搜索顺序、preload 与 audit 的权限门、命名空间隔离
> **参考**：glibc 源码 elf/rtld.c、elf/dl-load.c、elf/dl-audit.c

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

**信号：题目附带自定义 `.so` 或一个非系统的 `ld.so`** —— 这不是装饰物。出题人把库塞给你，基本等于宣布走 preload/劫持路线，先看它导出了哪些符号。
**信号：目标带 setuid/setgid 位** —— 用 `find / -perm -4000` 与 `getcap -r /` 确认。注意这不代表环境变量还能用，内核会在 `execve` 时置 `AT_SECURE`。
**判读：`readelf -d` 里出现含 `$ORIGIN` 或相对路径的 `RPATH`/`RUNPATH`** —— 相对路径意味着解析结果依赖当前目录，先确认该目录是否落在可写位置。
**判读：`ldd` 输出里出现非 `/lib`、`/usr/lib` 的路径** —— 说明搜索顺序已被环境变量、rpath 或 cache 改写，顺藤摸瓜即可。
**信号：环境变量整段透传** —— 服务端用 `env` 或 `execve(..., envp)` 原样拉起子进程时 `LD_*` 才有入口，先确认 `AT_SECURE` 是否被清零。
**判读：目标或题面出现 `la_version`、`audit` 字样** —— 加固环境常只留审计库这一条 load 点，按 LD_AUDIT 的接口规约反推。

## 核心知识点

下面六节按"谁在什么时候读了什么"排序：前两节是机制，中间两节是权限门，后两节是落地点。

### 1. 加载器流程：`_dl_start` → `_dl_map_object_deps` → `_dl_init`

`ld.so` 的入口是 `_dl_start`：先对自己做自举重定位，再经 `_dl_sysdep_start` 从初始栈上取 `auxv`，读出 `AT_PHDR`、`AT_BASE`、`AT_ENTRY`、`AT_SECURE`、`AT_PLATFORM` 等键值。
其中 `AT_SECURE` 非零是后面所有环境变量判定的总开关，也是"为什么我设了 `LD_PRELOAD` 却什么都没发生"的第一嫌疑人。

主程序的 `link_map` 由 `_dl_new_object` 建立后，控制流进入 `_dl_map_object_deps(main_map, ...)`：按 `DT_NEEDED` 顺序做广度优先遍历，每个条目交给 `_dl_map_object`。
它先查 `GL(dl_ns)[ns]._ns_loaded` 链上有无同名对象，命中就只加引用计数，未命中才走搜索路径 mmap 进来——所以"同名库只加载一次"靠的是这条链而不是路径。

依赖全部入链后，`l_searchlist` 按依赖序排列，`l_initfini` 是其逆序，用于保证析构顺序与构造顺序相反。
符号解析看 `l_scope`：`l_scope[0]` 通常是全局搜索表，`l_scope[1]` 是对象自身的局部表，这就是"先全局后本地"的来历。

```c
ElfW(Addr) _dl_start(void *arg);                     /* 自举重定位 */
void _dl_map_object_deps(struct link_map *map, ...); /* 广度优先拉依赖 */
void _dl_init(struct link_map *main, int argc, char **argv, ...);
```

`_dl_init` 遍历 `l_initfini` 依次跑 `DT_INIT` 与 `DT_INIT_ARRAY`，最后跳到 `AT_ENTRY` 进 `main`。整个过程由递归锁 `_dl_load_lock` 保护，`dlopen` 复用同一套代码但走增量分支。
命名空间 id 索引 `GL(dl_ns)` 数组，`LM_ID_BASE` 为 0，`dlmopen` 新建的从 1 起；每个命名空间有独立的 `_ns_loaded` 链，跨空间符号默认互不可见。

### 2. 搜索顺序与 `SONAME` 匹配规则

有效顺序是：**旧 `DT_RPATH`**（仅当对象没有 `DT_RUNPATH` 时）→ **`LD_LIBRARY_PATH`** → **`DT_RUNPATH`** → **`ld.so.cache`** → **默认目录**（`/lib`、`/usr/lib` 及 multilib 变体）。
这条顺序解释了两个经常把人绕晕的现象：给已有 `RUNPATH` 的二进制设 `LD_LIBRARY_PATH` 仍然打得进去，而对纯 `RPATH` 的二进制就不行。

路径里的 `$ORIGIN` 展开为对象自身所在目录，`$LIB` 展开为 `lib` 或 `lib64`，`$PLATFORM` 取 `AT_PLATFORM` 的值。
secure 模式下 `$ORIGIN` 只对带 `DF_ORIGIN` 标记的对象生效，这道门很细，但恰恰是容器里"同目录放库"失败的原因。

`--inhibit-rpath LIST` 让 ld.so 忽略指定对象的 rpath；同名候选以先找到者为准，不会继续往后找。
`DT_NEEDED` 的字符串先按 `SONAME` 匹配，库没有 `SONAME` 才退化为按文件名匹配——因此伪造 `SONAME` 是劫持能否命中的关键一步。

`ldconfig` 生成的 cache 以 `SONAME` 为键做哈希，条目指向真实路径。只要这个 cache 文件可写（精简镜像与容器场景很常见），不碰二进制也能改写解析结果。

`SONAME` 与 `DT_NEEDED` 的匹配还有一层版本语义：同名条目会继续比对 `.gnu.version_r` 里记录的版本串，对不上直接报错，而不是回退到下一个候选。
所以"放一个同名库"未必能跑起来，能被劫持的前提是版本需求为空，或者你恰好满足了它。

`ld.so.cache` 的优先级低于 `LD_LIBRARY_PATH` 但高于默认目录，容器里改 cache 属于"不动环境变量"的隐蔽打法。
`ldconfig -p` 列出当前 cache 的全部条目，`-C` 可指定自定义 cache 文件，用来验证注入是否真的生效。

还有一条容易忽略的：rpath 会沿依赖链传递，被依赖库自己的 `DT_RPATH` 也参与后续解析，因此"只改主程序 rpath"有时不够。

### 3. LD_PRELOAD 的失效条件

内核在 `execve` 时若检测到 setuid/setgid 位或 file capabilities，就在 `auxv` 里置 `AT_SECURE=1`，ld.so 据此打开 `__libc_enable_secure`。
此后 `LD_PRELOAD`、`LD_LIBRARY_PATH`、`LD_AUDIT`、`LD_DEBUG` 全部被静默忽略：不报错、不警告，只当没设过。这一点最容易误导人，因为"没有报错"常被误读成"已经生效"。

判定 preload 条目用的掩码是 `0160000`，即 `S_IFREG | S_ISUID | S_ISGID`：secure 模式下只有同时具备 setuid 与 setgid 位、且位于标准目录的库才允许被预加载。
这解释了为什么把恶意库丢进 `/tmp` 在 setuid 程序上必然失败，也解释了为什么题目要给你一个"看起来多余"的 setgid 位。

```bash
# 判断当前进程是否处于 secure-execution
getauxval AT_SECURE   # 非 0 即受限
```

反过来，`/etc/ld.so.preload` 不受这条限制：它由 root 拥有与写入，格式是每行一个绝对路径、支持 `#` 注释，secure 模式下照常读取。
因此"能写这个文件"等价于"能以任意 setuid 程序的权限执行代码"，是权限提升阶段的经典目标，也是拿到 root 后的持久化手段。

实践判据只有一句：环境变量设了却没效果，先怀疑 `AT_SECURE`，不要怀疑拼写。

补充一个容易忽略的点：secure 模式下 `LD_PRELOAD` 不存在"部分生效"，只要有一项不合法，整条字符串的解析在早期就终止。
所以别急着给库补 setuid 位——文件系统可能带 `nosuid` 挂载，那样位在而权限不生效。

### 4. LD_AUDIT 的 `la_version` 与回调表

审计库必须导出 `la_version(unsigned int version)`，返回 `LAV_CURRENT`（值为 1）；返回 0 或返回不兼容的版本会被直接卸载，且不会有明显报错。
这是写审计库时的第一个坑，也是"库明明编译成功却没被调用"的最常见原因。

通过校验后，loader 按需调用库里的回调：`la_objopen`（新对象 map 时）、`la_objsearch`（可改写搜索路径，等于第二个劫持点）、
`la_symbind64`（符号绑定时可见 `st_value` 并改写 `*flags`）、`la_pltenter`/`la_pltexit`（PLT 调用前后）、`la_objclose`。
回调集通过一个函数指针结构返回，用不到的成员留空即可，loader 会跳过。

`_dl_audit_preinit` 在主程序构造函数之前触发 `la_preinit`，所以审计库的代码执行点比普通 `.so` 的 constructor 还早。
`la_symbind` 拿到两个 `link_map *`（`refcook`/`defcook`），可以反查调用者与被调者，用来做精确定位。

审计库自身同样受 `AT_SECURE` 约束：secure 模式下只从标准目录加载，并要求库文件本身带 setgid 位。
换言之 `LD_AUDIT` 与 `LD_PRELOAD` 的门是同一道，别指望一个被禁、另一个还能用；真正能用审计库的场合，往往是运维自己开了口子。

回调表里最容易用错的是 `la_objsearch`：它每次路径搜索都被调用，返回值就是最终采用的路径，因此不需要提前知道目标打开哪个文件也能做重定向。
代价是它会在极早期、极频繁地被调用，回调里做复杂操作（比如再 `dlopen`）很容易死锁，实践里只放轻量判断。

`la_pltenter` 与 `la_pltexit` 只对经过 PLT 的调用生效，`-fno-plt` 编译或直接函数指针调用都会绕过它。
需要"每次调用都可见"时 `la_symbind64` 更可靠，但它只在符号绑定那一刻触发一次，之后的调用不会再有回调。

### 5. 绕过手法与版本不匹配

最常用的三条：用 `-Wl,-soname,libc.so.6` 伪造 `SONAME` 后投放到 `LD_LIBRARY_PATH` 指向的目录；用 `patchelf --set-rpath '$ORIGIN/libs'` 与 `--replace-needed` 直接改二进制；用 `dlmopen(LM_ID_NEWLM, "libc.so.6", RTLD_NOW)` 另开命名空间加载一份 libc，避免与主 libc 的符号冲突。

`__libc_dlopen_mode` 是 glibc 内部接口，语义接近带 `RTLD_NOW` 的 `dlopen`，在应用层封装了 `dlopen` 的场景里能绕开那层钩子。
它返回的句柄同样可以喂给 `dlsym`，用于定位 `system`、`execve`、`mprotect` 的真实地址，再据此推算 libc 基址。

版本不匹配的典型报错是 `version 'GLIBC_2.34' not found`，来源是 `.gnu.version_r` 段记录的版本需求与目标 libc 的版本定义不一致。
`--allow-shlib-undefined` 只在链接期起作用，对运行期校验无效；可行解是降到低版本工具链编译，或用版本脚本把导出符号标注成更老的 `GLIBC_2.2.5`。

还有一条冷门路径：二进制既无 `RPATH` 也无 `RUNPATH` 时，`LD_LIBRARY_PATH` 就是第一优先。
所以 `readelf -d` 要看清有没有这两段，再决定投环境变量还是投目录。

`patchelf` 改完 `RPATH` 后必须保证 `PT_LOAD` 段仍然自洽，旧版本会留下未对齐的段偏移，加载时直接报 `cannot map`。
遇到这种报错先 `readelf -l` 看 `LOAD` 段的 `Align` 与 `Offset` 是否还满足 `p_vaddr % p_align == p_offset % p_align`，不满足就换新版本重写。

`dlmopen` 的另一个用途是"加载两份 libc 做对比"：把目标 libc 与新 libc 分别放进不同命名空间，用同一符号的地址差推出偏移。
这在没有符号、又不想跑完整 ROP 的题里很省时间。

### 6. CTF 中的典型用法

setuid 程序 + 可写目录 + 可控 `LD_LIBRARY_PATH` → 劫持库在 constructor 里 `setresuid(0,0,0)` 再 `system("/bin/sh")`，在 `main` 之前就拿到 shell。
这是最常见的组合拳，也是最容易被出题人用 `AT_SECURE` 一刀切断的一条。

`.so` 里写 `__attribute__((constructor))` 的函数会在 `main` 前执行，无需导出任何符号。
若目标只是"验证库被加载"，可以让 constructor 只写一个标记文件，代价极低，不会因 `system` 被 seccomp 拦而失败。

加固环境里 `LD_PRELOAD` 常被禁而审计库被放行（因为运维自己要用），此时把 load 点挪到 `LD_AUDIT` 或链接期静态段 `DT_AUDIT`。
`/etc/ld.so.preload` 则在拿到 root 写权限后作为持久化手段，一次写入，之后每个动态链接程序都中招。

`dlopen` 之后用 `dlsym` 逐个找 `system`、`mprotect`，配合 `readelf -s` 与目标 `libc.so.6` 的导出表推导偏移，可以绕开 stripped 环境。
`ld.so --list ./target` 能直接打印真实解析结果，是判断"到底加载了哪一份"的最快手段。

还有一类题把入口放在"程序自己调 `dlopen`"上：此时不需要任何环境变量，只要能写 `dlopen` 参数字符串所在目录即可。
排查时先 `strace -e trace=openat` 看它打开的参数名，再去那个目录放同名库。

最后提醒一点：静态链接程序里 `dlopen` 会拉起一份独立的 libc，与主程序里的 libc 状态（arena、`errno`、`stdio` 缓冲）互不相通。
跨这条边界传 `FILE *` 或结构体指针几乎必然出错，只能传裸指针与整数。

## 攻击链与解题流程

前提：目标动态链接、且至少有一个可写路径或可控环境变量；若两条都不成立，先回到 Triage 找下一个出口。
下面五步按"先排除、再构造、最后落地"推进，任一步失败都能独立回退，不需要重头再来。

### Step 1：确认加载面
**目的**：搞清目标依赖了谁、从哪找、有没有可写的解析入口。
**命令**：`readelf -d ./target | grep -E 'NEEDED|RPATH|RUNPATH|FLAGS'` 与 `ldd ./target`
**失败分支**：若是静态链接则根本没有 ld.so，转去打 `__libc_start_main` 的 init_array 或直接 ROP，本节后续全部作废。

### Step 2：确认权限门
**目的**：判断 `AT_SECURE` 是否打开，决定环境变量还能不能用。
**命令**：`find / -perm -4000 -type f 2>/dev/null`、`getcap -r / 2>/dev/null`，或写个 `getauxval(AT_SECURE)` 的小程序
**失败分支**：`AT_SECURE=1` 且环境变量被清空，改走 `/etc/ld.so.preload` 或直接改二进制 `RUNPATH` 的路线。

### Step 3：构造劫持库
**目的**：产出 `SONAME` 正确、constructor 会执行的恶意库。
**命令**：`gcc -shared -fPIC -Wl,-soname,libcrypto.so.1.1 -o libcrypto.so.1.1 evil.c`
**失败分支**：符号版本不匹配报 `version not found`，改用低版本工具链编译，或只保留不依赖新符号的调用。

### Step 4：投放与触发
**目的**：把库放到搜索顺序更靠前的位置并让目标重新加载。
**命令**：`LD_LIBRARY_PATH=$PWD ./target`，或 `echo /abs/path/lib.so >> /etc/ld.so.preload`
**失败分支**：secure 模式忽略了环境变量，用 `strace -f -e trace=openat ./target` 确认 ld.so 实际试过哪些路径再调整。

### Step 5：落地利用
**目的**：从"代码被执行"推进到"拿到交互 shell 或 flag"。
**命令**：库内 `setresuid(0,0,0); execl("/bin/sh","sh",NULL);`，或 `dlopen` 后 `dlsym` 取 `system` 偏移再调
**失败分支**：没有 tty 或 seccomp 拦 `execve`，改为在 constructor 里直接读 flag 写到可读路径。

## 常见变体与绕过

下面每条的箭头左边是"你看到的特征"，右边是"该动哪一刀"，按命中率从高到低排。

1. **只有 `DT_RPATH` 没有 `DT_RUNPATH`** → 环境变量优先级低于 rpath，改投目录而不是改环境，或用 `patchelf --set-rpath` 覆盖。

2. **`RUNPATH` 指向 `$ORIGIN`** → 与二进制同目录即可写库，不需要任何环境变量，最省事的一种。

3. **`NEEDED` 名字很长或带版本后缀** → 用 `patchelf --replace-needed a.so b.so` 直接换名，绕过 `SONAME` 伪造。

4. **`ld.so.cache` 可写（容器镜像常见）** → 用 `ldconfig -f` 与 `-C` 生成自定义 cache 再指过去，等于全局劫持。

5. **静态链接的 setuid 程序** → 无 ld.so，改打 `__libc_start_main` 的 init_array 或直接栈溢出。

6. **符号版本不兼容** → 保留旧版本符号名重编译，或用版本脚本把导出符号标注成 `GLIBC_2.2.5`。

7. **`dlmopen` 隔离后 `dlsym` 失败** → 必须用 `dlmopen` 返回的句柄查符号，不能用 `RTLD_DEFAULT`。

8. **被 seccomp 拦住 `openat`** → 用已在内存里的库的 constructor 在过滤生效前完成投放，或改用已打开的 fd 做 `dlopen`。

## 工具与脚本模板

按"看元数据 → 看运行期 → 造库 → 改二进制"的顺序排列，前四条基本覆盖 Triage 阶段。
每条都配上最小参数，照着抄就能跑，不必再翻帮助文档。

- `readelf -d -V`：读动态段与版本需求，第一步必跑
- `objdump -T`：打印动态符号表与版本后缀
- `nm -D --defined-only`：确认库真正导出了什么
- `ldd` / `ld.so --list`：打印实际解析结果与搜索路径
- `LD_DEBUG=libs,bind,reloc`：运行期观察加载与符号绑定过程
- `strace -f -e trace=openat,mmap`：看 ld.so 真正打开了哪些文件
- `patchelf --set-rpath / --replace-needed / --set-soname`：改二进制元数据
- `gcc -shared -fPIC -Wl,-soname,...`：造一个 `SONAME` 正确的库
- `getcap -r /` 与 `getfattr -d -m -`：确认 file capabilities
- `strings -a`：从二进制里捞硬编码路径与库名
- `ltrace -f -e dlopen+dlsym`：跟踪应用层对动态库的调用
- `chroot` 或 `unshare -m`：在隔离目录里验证 `$ORIGIN` 解析

## 易错点与验证

表格里的每一条都在实测中踩过，先对照现象再动手改，比盲试环境变量快得多。
注意"现象"一列按报错原文写，能直接拿去 grep 目标机器的日志。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `LD_PRELOAD` 设了但符号未被替换 | `AT_SECURE` 为真，条目被静默丢弃 | 先确认 setuid 位，改走 preload 文件或 rpath |
| 报 `cannot open shared object file` | 解析路径被 `--inhibit-rpath` 或 secure 模式忽略 | 用 `LD_DEBUG=libs` 看真实搜索路径再投放 |
| 报 `version 'GLIBC_2.34' not found` | `.gnu.version_r` 需求与目标 libc 不符 | 降版本工具链，或用版本脚本标注旧符号 |
| `dlopen` 成功但 `dlsym("system")` 为 NULL | 命名空间隔离，符号不在当前 scope | 用 `dlmopen` 返回的句柄查，或换 `RTLD_DEFAULT` |
| constructor 没执行 | 库实际未被 map，或被加载顺序掩盖 | `LD_DEBUG=files` 确认加载，必要时加 `DF_1_INITFIRST` |
| 拿到 root 却起不了交互 shell | 未重置 uid/gid，或 `execve` 被 seccomp 拦 | 先 `setresuid(0,0,0)`，再考虑无 tty 的落地方式 |

**验证要点**：

- 用 `LD_DEBUG=libs` 的输出与 `readelf -d` 的 `NEEDED` 逐条对齐，确认命中的是期望文件。
- 查 `/proc/<pid>/maps`，比对库的 inode 与路径，排除同名不同文件。
- 在目标机器上跑一次 `getauxval(AT_SECURE)` 自查，不要靠猜。
- 用 `ld.so --list ./target` 直接打印解析结果，比 `ldd` 更接近真实行为。
- 改完二进制后用 `readelf -d` 复核 `RPATH`/`RUNPATH` 是否真的写进去了。

## 进阶方向

拿下本题之后再往这几个方向补，能把"环境变量三件套"升级成对加载器整体的把握。
前三条偏机制，后五条偏实战环境。

- 链接期静态段 `DT_AUDIT`/`DT_DEPAUDIT`：不依赖环境变量即可加载审计库，`-Wl,--audit` 可写入。
- `RTLD_DEEPBIND` 如何改变符号插入顺序，以及它与 `la_symbind` 的交互。
- `-z now`/`BIND_NOW` 对审计回调时机的影响：惰性绑定下 `la_pltenter` 的触发点完全不同。
- 静态 PIE 程序里 `dlopen` 造成的 libc 双实例问题，以及 `__libc_dlopen_mode` 的能力边界。
- `prelink` 与 `DT_GNU_HASH`：改动 `GNU_HASH` 会直接影响符号查找，可作为隐蔽注入点。
- 内核 `no_new_privs` 与 `AT_SECURE` 的交互，以及容器里 setuid 失效的判定链。
- secure 模式下 `$ORIGIN` 的 `DF_ORIGIN` 门，以及 `--inhibit-cache` 的实战作用。
- `LD_PROFILE` 与 `LD_DEBUG_OUTPUT` 的写文件副作用：只读环境里也能制造落点。

## 参考来源

- glibc 源码：elf/rtld.c、elf/dl-load.c、elf/dl-audit.c、elf/dl-open.c
- System V ABI 的 ELF 补充规范（gABI），动态链接与 `DT_*` 段的定义
- 《程序员的自我修养：链接、装载与库》，装载与动态链接章节
- man 手册：ld.so(8)、ldconfig(8)、dlopen(3)、elf(5)
- binutils 文档：readelf 与 objdump 的 `-d`、`-V`、`-T` 选项说明
- patchelf 项目仓库及其 `--set-rpath`、`--replace-needed` 用法说明