---
title: CTF Reverse - PHP OPcache 字节码与二进制字符串还原
categories: ["reverse"]
topics:
  - "OPcache file cache（.php.bin）"
  - "zend_file_cache_metainfo 头"
  - "zend_persistent_script 序列化布局"
  - "op_array 与 literals 还原"
  - "zend_op 与操作数编码"
  - "opcode 编号与 PHP 7/8 差异"
  - "控制流重建"
  - "webshell 取证"
signals:
  - "文件头 4F 50 43 41 43 48 45 00（OPCACHE + NUL）"
  - "后缀 .php.bin，或 cache 目录下有 32 位十六进制子目录"
  - "配置里出现 opcache.file_cache / opcache.file_cache_only"
  - "现场只有 opcache 缓存目录，源码已被删除"
  - "文件里能读到 /var/www 之类的绝对路径但看不到 <?php 源码"
  - "同时存在 opcache.so 与 php-fpm，但 web 目录为空"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PHP OPcache 字节码与二进制字符串还原

> **适用版本**：PHP 7.0–8.4（file cache 内部格式随构建变化，跨版本不可通用）；`zend_file_cache_metainfo` 的 `size_t` 宽度随平台，64 位构建需实测
> **最后更新**：2026-12-09
> **覆盖**：file cache 头与校验、payload 偏移式指针布局、zend_op 与操作数编码、opcode 编号与 7/8 差异、控制流重建、同构建复现执行、Python 解析器骨架、与源码加密器的区分
> **参考**：php-src `ext/opcache/zend_file_cache.c`、`Zend/zend_vm_opcodes.h`、php.net opcache 配置文档、z-engine 的 opcache-binary 说明

**与既有文章的分工**：`reverse-python-bytecode.md` 讲 Python 字节码；本文专攻 PHP 的 opcache 序列化产物，包括"从 opcache 文件还原源码逻辑"这一取证/逆向场景。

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

**信号一：`OPCACHE` 魔数是 8 字节，含结尾 NUL。** file cache 文件开头是 `4F 50 43 41 43 48 45 00`（ASCII `OPCACHE` + `\0`），紧跟 32 字节 system id，再是尺寸与偏移字段。看到这 8 字节就不要再当 PHP 源码或 phar 处理。

```bash
xxd -l 64 ./shell.php.bin
strings -n 6 ./shell.php.bin | head -30
```

**信号二：OPcache 有两种形态，只有一种落盘。** 默认形态是共享内存（SHM）里的 op_array，进程退出即消失、磁盘什么都留不下；只有 `opcache.file_cache=<dir>` 打开时才写盘，`opcache.file_cache_only=1` 则完全不使用 SHM。落盘路径是 `<file_cache>/<32 位十六进制 system id>/<脚本绝对路径>.bin`（Windows 再插一层 `accel_uname_id` 目录）。**只有落盘形态能取证。**

**信号三：头结构是定长元信息 + 两段数据。** `zend_file_cache_metainfo` 依次是 `magic[8]`、`system_id[32]`、`mem_size`、`str_size`、`script_offset`、`timestamp`、`checksum`；头之后是 `mem_size` 字节的序列化脚本（`zend_persistent_script` 及其拥有的一切，**内部指针全部改写成相对 payload 起点的偏移**），再是 `str_size` 字节的驻留字符串区。`checksum` 是两段整体的 Adler-32，只在 `opcache.file_cache_consistency_checks=1` 时校验。

**信号四：和源码加密器完全不同。** ionCube、Zend Guard、SourceGuardian 加密的是**源码**：文件仍以 `<?php` 开头，运行时由扩展解密后编译，`strings` 能看到厂商名。OPcache 的 `.bin` 是**已编译产物**：无 `<?php`、无厂商字符串、强绑定写出它的那份 PHP 构建。

**信号五：CTF 与取证里的三种来法。** ① 给一个 `.php.bin` 求逻辑；② "网站源码被删但缓存还在"的镜像，要还原 webshell 的密码与 payload；③ 给缓存目录 + `php.ini`，要求证明攻击者上传过什么。三种都走同一条链路：判头 → 提字符串 → 复现构建 → 还原控制流。

| 观察点 | 命令 | 结论 |
| --- | --- | --- |
| 头 8 字节是 `4F 50 43 41 43 48 45 00` | `xxd -l 8` | OPcache file cache，继续读头 |
| 开头是 `<?php` | `head -c 16` | 源码或源码加密器产物，不是 opcache |
| `strings` 命中 `ionCube`/`Zend Guard` | `strings -n 6` | 源码加密，走扩展解密路线 |
| 目录名是 32 位十六进制 | `ls` | system id 子目录，内层是 `.bin` |
| `mem_size` 大于文件长度 | 自算 | 文件被截断，或头字段宽度读错 |

Triage 决策（按序命中即停）：

1. 有 `OPCACHE` 头 → 按 §1 解析头，拿到 `mem_size`/`str_size`/`timestamp`，并用 Adler-32 验证完整性。
2. 目标只是"找 flag 字符串" → 直接扫 payload 与字符串区里的可打印串（字面量是明文），往往一步到位。
3. 需要完整逻辑 → 先试 §6 的「同构建复现执行」，成本最低、语义最准。
4. 无法复现构建（版本/扩展集未知）→ 走 §7 的 Python 解析器，按偏移遍历 op_array 与 literals。
5. 只有 SHM、没有磁盘文件 → 静态分析到此为止，改做内存取证（从 php-fpm 进程 dump SHM 段）。
6. 头是 `<?php @Zend;` 或出现厂商名 → 换源码加密器路线，本文不适用。
7. 头对但 payload 解析立即越界 → 大概率跨版本套用，回 §4 核对 opcode/结构版本，或判定"需实测"。

## 核心知识点

### 1. file cache 头解析与完整性校验

头是定长元信息，先读字段再定偏移。`size_t`/`accel_time_t` 宽度随平台：64 位构建头总长 76 字节，32 位更短，混读会让 `mem_size` 变成天文数字。

```python
import struct, zlib

def read_meta(path):
    d = open(path, 'rb').read()
    assert d[:8] == b'OPCACHE\x00', d[:8]      # 不是 opcache 直接失败
    mem, strsz, soff, ts, cks = struct.unpack_from('>QQQqI', d, 40)
    hdr = 40 + struct.calcsize('>QQQqI')       # magic[8]+system_id[32]+5 字段=76
    p = d[hdr:hdr+mem]; s = d[hdr+mem:hdr+mem+strsz]
    return dict(sid=d[8:40], mem=mem, str=strsz, off=soff, ts=ts,
                ok=(cks == zlib.adler32(p, zlib.adler32(s))), payload=p)

m = read_meta('shell.php.bin')
print(m['sid'].decode(), m['mem'], m['str'], m['off'], 'checksum_ok=', m['ok'])
```

失败分支：`AssertionError` 说明前 8 字节不是 `OPCACHE\0`（可能被截头，去上级目录找完整文件）；`ok=False` 而 `mem`/`str` 合理说明 payload 被改过（取证时是加分信号，攻击者常改 `.bin` 植入后门）；`mem` 大于文件长度说明把 64 位头按 32 位读了。

### 2. payload 布局：偏移式指针、op_array、literals、字符串区

payload 是为「跨进程可映射」设计的位置无关镜像：所有原本是内存指针的字段，落盘时都换成「相对 payload 起点的字节偏移」。三个可直接利用的事实：① `zend_string` 的字符数据内联在结构体后面（`{gc, h, len, val[1]}`），字面量字符串在 payload 里是**明文连续字节**；② `script_offset` 是 `zend_persistent_script` 的锚点；③ 哈希表元素按插入序连续排列，函数名/类名成片出现。

```text
payload (mem_size)
  └─ zend_persistent_script
       ├─ main_op_array : zend_op_array
       │    ├─ opcodes[]    定长 zend_op 数组
       │    ├─ literals[]   字面量表（字符串内联）
       │    ├─ vars[]       CV（局部变量）名
       │    └─ arg_info[]   参数类型与名
       └─ function_table / class_table（元素同样是偏移）
strtab (str_size)：驻留字符串（interned strings）
```

失败分支：`strings` 扫出来的"字符串"可能是结构体字节凑巧可打印，用「长度字段 + 结尾 NUL」二次确认；payload 里短串极少说明主体全是运算，转 §7 逐 op_array 走。

### 3. zend_op 与操作数编码

每条 `zend_op` 头部是四个 `unsigned char`：`opcode`、`op1_type`、`op2_type`、`result_type`（PHP 7.0–7.1 顺序不同，**布局随小版本变过，需实测**），后接 `extended_value`/`lineno`/`op1`/`op2`/`result`。操作数类型是位掩码，PHP 7/8 一致：

| 常量 | 值 | 含义 |
| --- | --- | --- |
| `IS_CONST` | 1 | 常量表（字面量）下标 |
| `IS_TMP_VAR` | 2 | 临时变量槽 |
| `IS_VAR` | 4 | 变量槽（可间接） |
| `IS_UNUSED` | 8 | 未使用 / 立即数 |
| `IS_CV` | 16 | 编译期确定的局部变量槽 |

```text
# 一条 opline 的读法（伪结构）
opcode=8   op1_type=1 (IS_CONST) op1=2      -> literals[2] 常量读入
opcode=85  op2_type=8 (IS_UNUSED)            -> 跳转偏移
result_type=16 (IS_CV) result=0              -> CV[0] 第一个局部变量
```

64 位持久化镜像里，`IS_CONST` 的操作数存**字面量表索引**而非指针；跳转类指令的 `op2` 存**相对当前 opline 的字节偏移**（`ZEND_USE_ABS_CONST_ADDR`/`ZEND_USE_ABS_JMP_ADDR` 仅在 32 位构建编译启用）。

失败分支：把 `op1_num` 当小整数却读出巨大值，说明它其实是 `IS_CONST` 表索引，先判 `op1_type`；跳转目标落不到任何 opline 起点，说明把相对偏移当绝对地址算了。

### 4. opcode 编号与 PHP 7/8 差异

编号表**不是 ABI**，随版本增删重排；权威来源是**目标版本**的 `Zend/zend_vm_opcodes.h`。开头一段算术/比较编号稳定：

| 编号 | opcode | 说明 |
| --- | --- | --- |
| 0 | `ZEND_NOP` | 空操作（优化后填充） |
| 1–4 | `ADD`/`SUB`/`MUL`/`DIV` | 四则运算 |
| 5–8 | `MOD`/`SL`/`SR`/`CONCAT` | 取模、移位、字符串拼接 |
| 9–12 | `BW_OR`/`BW_AND`/`BW_XOR`/`BW_NOT` | 位运算（异或校验常见） |
| 15–20 | `IS_IDENTICAL` … `IS_SMALLER_OR_EQUAL` | 比较族（`===`/`==`/`<`/`<=`） |
| 21–22 | `CAST`/`ASSIGN` | 类型转换与赋值 |

跳转族（`JMP`/`JMPZ`/`JMPNZ`/`JMPZNZ`/`JMPZ_EX`/`JMPNZ_EX`）在 40 附近连续排布，**具体编号需按头文件核对，禁止跨版本套用**。PHP 8 的变化：取数类 opcode（`FETCH_*`/`ASSIGN_DIM` 一族）被大幅精简改名，新增类型/属性检查 opcode，整段编号重排；运行时 opcache 还会把指令替换成特化 handler（`*_SPEC_*`），但 opline 里的 `opcode` 数值不变。

```bash
# 生成与目标版本严格对应的映射表（最可靠的一步）
curl -sO https://raw.githubusercontent.com/php/php-src/PHP-8.3/Zend/zend_vm_opcodes.h
grep -oE '#define ZEND_[A-Z_0-9]+ +[0-9]+' zend_vm_opcodes.h | head -40
```

失败分支：`grep` 匹配不到说明该版本把编号放进了 `zend_vm_opcodes.c` 的 `zend_get_opcode_name` 表，改读那份源码反查；编号与反汇编结果对不上说明头文件版本与 `.bin` 不一致。

### 5. 控制流重建

`.bin` 里没有 CFG，只有线性 oplines。重建三件事：跳转操作数（相对字节偏移）换算成目标 opline 下标；目标下标集合即基本块入口；末尾无跳转的 opline 落到下一条，`RETURN`/`THROW` 是块终点。常见模式：`if/else` = `JMPZ → else` + 尾部 `JMP → end`；`while` 是回边（目标下标小于当前）；`foreach` = `FE_RESET_R` + `FE_FETCH_R`，`FE_FETCH` 的第二操作数即循环出口。

```python
OPSZ = 32  # zend_op 大小，随版本/平台对齐，需实测
JMP = {40, 41, 42, 43, 44, 45}  # JMP 族编号占位，先按目标版本头文件填

def blocks(ops):
    leaders = {0}
    for i, (op, op2) in enumerate(ops):
        if op in JMP:
            leaders.add(i + op2 // OPSZ)   # 相对偏移 -> opline 下标
            leaders.add(i + 1)
    return sorted(leaders)
```

失败分支：出现「跳进指令中间」的非法入口说明 `OPSZ` 算错（对齐后通常 32 字节，仍需实测）；`switch` 在 PHP 7.2+ 编成 `ZEND_SWITCH_LONG`/`ZEND_SWITCH_STRING` 专用 opcode，编号需实测。

### 6. 实操路径 A：同构建复现并执行

file cache 强绑定 `system_id`——它哈希了 PHP 版本、编译选项与扩展集。因此最省力的还原不是解析而是复现构建：同版本 PHP + 同 opcache 配置，把 `.bin` 放回对应目录让 opcache 加载。注意缓存文件名编码**脚本绝对路径**，容器内路径不同就命中不了；`opcache.validate_timestamps=0` 可避免时间戳干扰。

```bash
docker run --rm -v "$PWD:/w" -w /w php:8.3-cli \
  php -d opcache.enable_cli=1 -d opcache.file_cache=/w/cache \
      -d opcache.file_cache_only=1 -d opcache.validate_timestamps=0 -f /w/x.php
# z-engine 之类的 FFI 封装也可把 .bin 反序列化成可遍历的 op_array（仅 64 位 POSIX）
```

失败分支：日志报 wrong system id 说明构建不一致，缓存文件会被**直接 unlink**，务必先备份副本；用 `vld` 看不到东西是正常的——`vld` 只对**有源码编译**的脚本生效，对 file cache 加载的脚本无效。

### 7. 实操路径 B：自己写解析器 dump 字符串与签名

复现不了构建时退回纯静态解析。最小可用目标是两件事：把 literals 里的字符串 dump 出来、把函数名与签名列出来——对 CTF 与取证这已能还原 80% 的信息。

```python
import struct, re

def zend_strings(buf):
    """扫描 {gc(4) h(4) len(8) val[len+1]} 形态的内联 zend_string"""
    out, i, n = [], 0, len(buf)
    while i + 24 <= n:
        ln = struct.unpack_from('<Q', buf, i + 8)[0]
        if 0 < ln < 512 and i + 24 + ln < n:
            body = buf[i + 24:i + 24 + ln]
            if buf[i + 24 + ln] == 0 and all(32 <= c < 127 for c in body):
                out.append(body.decode('latin-1')); i += 25 + ln; continue
        i += 1
    return out

for s in zend_strings(m['payload']):          # m 来自 §1 的 read_meta
    print('LIT', s)
for s in sorted(set(re.findall(rb'[A-Za-z_\\][A-Za-z0-9_\\]{3,}', m['payload'])))[:80]:
    print('NAME', s.decode('latin-1'))
```

失败分支：伪串太多就把 `len` 上限压到 128 并要求 `h` 字段为 0 或小整数；要进一步读 op_array 字段时，唯一可靠的办法是对照目标版本的 `zend_compile.h` 逐字段核，**不要靠猜**（`script_offset` 在个别版本语义不同，需实测）。

### 8. 与源码加密（ionCube / Zend Guard / SourceGuardian）的区分

两类产物的取证思路完全不同：加密器保护**源码**，运行时由扩展解密后编译；opcache 缓存是**已编译**产物，不需要解密只要解析。

| 维度 | OPcache `.bin` | ionCube | Zend Guard | SourceGuardian |
| --- | --- | --- | --- | --- |
| 文件头 | `OPCACHE\0` | `<?php` + 混淆块 | `<?php @Zend;` | `<?php` + 加密块 |
| `strings` 命中 | 绝对路径、函数名 | `ionCube`、`ioncube_loader` | `Zend Guard` | `SourceGuardian`、`sg_load` |
| 运行时依赖 | 只需 opcache | `ioncube_loader_*.so` | Zend Optimizer 兼容层 | `ixed`/`sg` 扩展 |
| 还原方式 | 复现构建或静态解析 | 找 loader 内存 dump 明文 | 找 loader 解密后 dump | 找扩展解密 |

失败分支：`.bin` 里同时出现厂商字符串是题目故意混放的诱饵，以 8 字节魔数为准；把加密 PHP 当 opcache 解析会在头断言处直接失败。

## 攻击链与解题流程

### Step 1：判形态、定文件

**目的**：确认是 file cache 产物而不是源码/加密源码，并找到真正的 `.bin`。

**命令**：

```bash
xxd -l 64 ./target; file ./target
find . -name '*.php.bin' | head -20
ls -la ./cache 2>/dev/null
```

**失败分支**：是 `<?php` 开头就转源码加密器路线；只有 SHM 没有文件就转内存取证。

### Step 2：解析头、验校验和

**目的**：拿到 `mem_size`/`str_size`/`script_offset`/`timestamp`，判断文件是否被改过。

**命令**：

```bash
python3 - <<'PY'
import struct, zlib
d = open('shell.php.bin', 'rb').read()
mem, strsz, soff, ts, cks = struct.unpack_from('>QQQqI', d, 40)
hdr = 40 + struct.calcsize('>QQQqI')
p, s = d[hdr:hdr+mem], d[hdr+mem:hdr+mem+strsz]
print(mem, strsz, hex(soff), ts, cks == zlib.adler32(p, zlib.adler32(s)))
PY
```

**失败分支**：`struct.error` 说明文件短于头长，被截断；校验和不符但结构可读，标记「被篡改」并保留副本。

### Step 3：先捞字符串

**目的**：flag、webshell 密码、一句话 payload 常以字面量明文躺在 payload 里。

**命令**：

```bash
strings -n 5 ./shell.php.bin | grep -Ei 'flag|pass|cmd|eval|assert|system|base64'
```

**失败分支**：一条有用串都没有，说明字符串靠拼接/编码构造（`chr()`、`base64_decode`），转 Step 5 找构造点。

### Step 4：尝试复现构建执行

**目的**：用同版本 PHP + 同扩展集直接执行缓存，语义最准。

**命令**：

```bash
cp -a ./cache ./cache_backup        # 先备份：system id 不匹配时 opcache 会 unlink
docker run --rm -v "$PWD:/w" -w /w php:8.3-cli sh -c \
  'php -d opcache.enable_cli=1 -d opcache.file_cache=/w/cache \
   -d opcache.file_cache_only=1 -d opcache.validate_timestamps=0 -f /w/x.php'
```

**失败分支**：日志出现 wrong system id 说明构建不匹配，缓存会被 unlink，先备份再换版本试；脚本路径与 `.bin` 内嵌路径不一致导致不命中，改放相同绝对路径。

### Step 5：静态解析 op_array

**目的**：无法复现构建时，从 payload 重建函数清单、literals 与控制流。

**命令**：

```bash
python3 - <<'PY'
import struct
d = open('shell.php.bin','rb').read()
mem, strsz, soff = struct.unpack_from('>QQQ', d, 40)
hdr = 40 + struct.calcsize('>QQQqI')
p = d[hdr:hdr+mem]
print('script_offset', hex(soff))
for off in range(0, min(len(p), 512), 8):     # 找指向 payload 内部的偏移字段
    v = struct.unpack_from('<Q', p, off)[0]
    if 0 < v < len(p): print(hex(off), '->', hex(v))
PY
```

**失败分支**：偏移全部杂乱无章，说明 `script_offset` 语义不是 payload 内偏移（个别版本为文件内绝对偏移，需实测），改按「persistent_script 位于 payload 起点」的假设从 0 开始走。

### Step 6：还原判定逻辑

**目的**：把 `JMPZ`/比较/`CONCAT` 串成「输入 → 判定」表达式。

**命令**：

```text
# 认 opcode 的四个抓手
# 1) IS_CONST + 字面量表索引    -> 直接取 literals[i]
# 2) JMPZ/JMPNZ + 相对字节偏移  -> if/while 的分支与回边
# 3) IS_EQUAL / IS_IDENTICAL    -> 校验比较点（flag 比较常在此）
# 4) CONCAT(8) / BW_XOR(11)     -> 字符串拼接与逐字节异或
```

**失败分支**：比较点两侧都是 CV 说明期望值在运行时算出，回溯该 CV 的 `ASSIGN` 赋值链。

### Step 7：验证结论

**目的**：确认还原出的逻辑能解释题面与现场证据。

**命令**：

```bash
# 用还原出的密码复现请求（webshell 取证，仅在授权环境）
curl -s 'http://127.0.0.1/shell.php' --data 'pass=还原出的密码&cmd=id'
```

**失败分支**：请求 404 说明脚本已被删（这正是取证场景），改以「缓存里的字面量与路径」作为证据链，不要指望打通。

## 常见变体与绕过

| 变体 | 题面特征 | 处理方式 |
| --- | --- | --- |
| 只有 SHM | 有 php-fpm、磁盘无缓存 | dump 进程内存，按 `zend_accel_globals` 找脚本表 |
| SHM 与文件并存 | `.bin` 存在但可能被 unlink | 只读挂载/先备份，避免 opcache 自己删文件 |
| 篡改过的 `.bin` | 校验和不符 | 保留原文，重点看被改的字面量（后门地址/密码） |
| 跨版本 `.bin` | 头正常、解析即崩 | 按 system id 反推版本，或转内存取证 |
| 32 位构建 | `mem_size` 读数离谱 | 头字段按 4 字节重读；跳转/常量为绝对地址 |
| Windows 构建 | 目录多一层 uname id | 路径按 `<sid>/<uname_id>/<path>.bin` 拼 |

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `xxd` / `strings` / `binwalk` | 判头、捞明文、找内嵌段 | 第一步永远先跑 |
| Python 3 + `struct`/`zlib` | 头解析与 Adler-32 校验 | 无需 PHP 环境 |
| 同版本 PHP（docker） | 复现构建、直接执行缓存 | 依赖 system id 与路径命中 |
| z-engine `BinaryCacheFile` | `.bin` → 可遍历 op_array | 仅 64 位 POSIX，需匹配版本 |
| `vld` | opcode 反汇编 | **只对有源码编译有效**，对 file cache 无效 |

```bash
# 一站式侦察：判头 + 解析头字段 + 捞敏感串
xxd -l 8 ./x.php.bin
strings -n 5 ./x.php.bin | grep -Ei 'flag|pass|cmd|eval'
find ./cache -name '*.php.bin' -exec strings -n 6 {} + | sort -u | head -50
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `.bin` 当源码 | 编辑器里全是乱码 | 先看 8 字节魔数，opcache 产物无 `<?php` |
| `size_t` 按 32 位读 | `mem_size` 天文数字 | 64 位构建头总长 76 字节 |
| 忘了校验和开关 | 以为篡改必被发现 | `file_cache_consistency_checks` 需显式开 |
| 改 system id 硬加载 | 段错误或执行怪逻辑 | 布局不匹配必须同构建，且只在隔离环境做 |
| 用 `vld` 看缓存 | 什么都看不到 | `vld` 只对有源码的编译生效 |
| 把 `op1_num` 当立即数 | 数值离谱 | 先判 `op1_type`，`IS_CONST` 是表索引 |
| 跳转按绝对地址算 | 目标不在 opline 边界 | 64 位镜像是相对当前 opline 的字节偏移 |
| 跨版本套 opcode 表 | 语义全错但"看起来能跑" | 按目标版本 `zend_vm_opcodes.h` 重新生成 |
| 让 opcache 删了证据 | 文件消失 | 分析前备份或只读挂载缓存目录 |

**验证三件套**：头自洽（`hdr + mem_size + str_size == 文件长度`）；Adler-32 一致（或明确标记篡改）；还原出的字符串/比较常量能被题面或现场（webshell 路径、密码、外连地址）交叉印证。

## 进阶方向

- 写完整的 `zend_persistent_script` → `op_array` → 反编译 AST 解析器，按 `zend_compile.h` 逐字段对齐。
- 用 `zend_vm_opcodes.h` 自动生成跨版本 opcode 映射表，做成版本无关反汇编器。
- 内存取证：从 php-fpm 进程 dump SHM（`zend_accel_shared_globals`）还原脚本表。
- 特化 handler 识别：还原 opcache 运行时替换后的 `*_SPEC_*` 分派路径。
- 32 位与 Windows 构建的头/寻址差异，做成平台自适应读取器。

## 参考来源

1. https://www.php.net/manual/en/opcache.configuration.php — php.net OPcache 配置文档（`file_cache`、`file_cache_only`、一致性校验开关），访问于 2026-12-09
2. https://github.com/php/php-src/blob/master/ext/opcache/zend_file_cache.c — file cache 写入/读取与头校验实现，访问于 2026-12-09
3. https://github.com/php/php-src/blob/master/Zend/zend_vm_opcodes.h — opcode 编号权威来源（按目标版本取用），访问于 2026-12-09
4. https://github.com/php/php-src/blob/master/ext/opcache/zend_persist.c — 偏移式序列化实现（`zend_persist`/`zend_persist_calc`），访问于 2026-12-09
5. https://github.com/lisachenko/z-engine/blob/8.4/docs/opcache-binary.md — z-engine 对 `.bin` 布局与 64 位寻址模型的说明，访问于 2026-12-09
6. https://reverseengineering.wiki/index.php/Format:PHP_OPcache_file_cache — OPcache file cache 格式条目（魔数与头字段摘要），访问于 2026-12-09
7. https://github.com/derickr/vld — vld 扩展（opcode 反汇编，仅适用于有源码编译场景），访问于 2026-12-09
8. https://www.php.net/manual/en/book.opcache.php — php.net OPcache 手册总览，访问于 2026-12-09
