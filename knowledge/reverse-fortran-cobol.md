---
title: Fortran 与 COBOL 程序逆向与数据解析
categories: ["reverse"]
topics: ["fortran", "cobol", "packed-decimal", "ebcdic", "legacy-mainframe"]
signals: ["fixed-form", "common block", "comp-3", "pic clause", "ebcdic", "gfortran", "redefines"]
load_when: 遇到老式数值计算程序、大型机 COBOL 源码或 EBCDIC/COMP-3 数据文件，需要还原算法与记录布局时加载。
---

# Fortran 与 COBOL 程序逆向与数据解析

> **适用版本**：Fortran 77/90/2008（gfortran 13.2、ifx 2024）；COBOL-85/2002（GnuCOBOL 3.2、IBM Enterprise COBOL 6.4）
> **最后更新**：2026-12-04
> **覆盖**：Fortran 固定/自由格式、名称修饰、COMMON、列主序数组、隐式类型、老式控制流；COBOL 列区、PIC 子句、COMP-3、REDEFINES、PERFORM、EBCDIC 与记录布局
> **参考**：文末「参考来源」共 9 条，链接均于 2026-12-04 复核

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

**第一信号**：Fortran 侧看二进制里的 `_gfortran_*` 运行时符号与「全小写、单下划线结尾」的符号名；COBOL 侧看数据文件的 0xF0–0xF9（EBCDIC 数字）密度、固定 80 字节记录、以及字段末尾 nibble 为 `C/D/F` 的打包十进制。源码层第一信号是列布局：第 6 列有字符 → 固定格式续行；第 7 列是 `*` → 整行注释 [已验证，规范明文]。

**5 分钟命令清单**（bash）：

```bash
file prog && readelf -h prog | head -6                 # 判编译器：GNU Fortran / ifort
nm -C prog | grep -E '(_|MOD_)' | head -20             # 名字修饰：foo_ / __mod_MOD_proc
objdump -d -M intel --no-show-raw-insn prog | grep -B1 -A3 'gfortran' | head -40
strings -a -n 5 prog | grep -iE 'format|error|flag|%[0-9]' | head
xxd -l 96 data.bin                                     # 看记录长度与 EBCDIC/ASCII 指纹
python3 -c "d=open('data.bin','rb').read(); print(len(d), d[:16].hex())"
cobc --version && cobc -C prog.cbl && sed -n '1,60p' prog.c   # COBOL 转 C 读逻辑
```

**现象→推断表**：

| 现象 | 推断 | 依据 |
| --- | --- | --- |
| 符号 `foo_`、`blk_`（全小写单下划线） | gfortran 默认修饰，`blk_` 是 COMMON 块 | `-fno-second-underscore` 为默认 |
| 符号 `__mymod_MOD_check` | Fortran module 里的过程 | gfortran module 修饰规则 |
| 反汇编里 `call ..._gfortran_transfer_integer_write` | 标准 Fortran 格式化 I/O | libgfortran 运行时 |
| 数据文件大量 `0xF0–0xF9` 且长度是 80 的倍数 | EBCDIC 定长记录（大型机导出） | cp037 数字区段 |
| 字段末 nibble 为 `C/D/F` | COMP-3 打包十进制，符号/无符号 | 打包十进制规范 |
| 文件开头 4 字节 `00 xx 00 00` 且 xx≈后续长度 | 变长记录 RDW 头 | z/OS 记录格式 |
| 源码第 8–11 列出现 `01`/`FD`/`DIVISION` | COBOL A 区声明 | 固定列区规则 |

## 核心知识点

### 1. Fortran 源码形态：固定格式与自由格式

- **固定格式**（`.f`/`.for`/`.f77`）：列 1–5 标号，列 6 续行符（非 0/空格即续行），列 7–72 语句区，列 73–80 序号区；列 1 为 `C`/`c`/`*` 是注释。语句区只有 66 列，超长会被静默截断——这是老程序「少一个字符」类 bug 的根源 [已验证]。
- **自由格式**（`.f90` 起）：`!` 起行内注释，行尾 `&` 续行，下一行行首 `&` 可继续字符串。列位置无意义。
- 常见转换：`gfortran -ffixed-form -ffixed-line-length-72`；反向把自由格式当固定格式读，会因第 6 列恰好有字符而被误判为续行，导致语句粘连。

### 2. 名称修饰、COMMON 与调用约定

- gfortran 默认：名字转小写 + 追加一个下划线。`foo` → `foo_`，`my_sub` → `my_sub_`；加 `-fsecond-underscore` 后 `my_sub` → `my_sub__`。`bind(C)` 接口不加修饰 [已验证，gfortran 手册]。
- module 内过程：`__<mod>_MOD_<proc>`，模块数据成为 `__<mod>_MOD_<var>` 之类的符号。
- `COMMON /blk/ a, b` → 符号 `blk_`，尺寸 = 所有成员按列主序铺开的总字节数；多个编译单元共享同一符号即共享内存，逆向时可直接按偏移切字段。
- 调用约定：默认**全部按引用传参**（传指针）；字符参数额外追加隐藏长度参数（通常在实参列表末尾，`size_t`）[需实测，位置/类型随编译器与 ABI 变化]。
- 逻辑值：标准未规定内部表示，gfortran 用 1 表示 `.TRUE.`、0 表示 `.FALSE.`，别假定为 -1 [需实测]。

### 3. 数组列主序与数值表示

- Fortran 数组是**列主序**：`A(i,j)` 的字节偏移 = `((j-1)*LDA + (i-1)) * item_size`，`LDA` 为第一维上界长度。声明 `REAL(4) A(4,3)` 占 48 字节，`A(3,2)` 落在 `((2-1)*4 + (3-1))*4 = 24`。
- 数值：`INTEGER(4)` 小端补码，`REAL(4)` = IEEE754 binary32 小端，`REAL(8)` = binary64；`COMPLEX` 是实部/虚部连续存放。
- 隐含类型（无 `IMPLICIT NONE` 时）：首字母 I–N 为 `INTEGER`，其余为 `REAL`。逆向时看到看似整数的变量按 float 解，是经典翻车点 [已验证]。
- `EQUIVALENCE (a, b)` 等价于 C 的 union，两个名字共享同一地址。

### 4. COBOL 源码列区与 PIC 子句

- 固定格式列区：1–6 序号区，7 指示符区（`*` 注释、`/` 换页、`-` 续行、`D` 调试行），8–11 A 区（`DIVISION`/`SECTION`/段落名/`01` 与 `77` 层号/`FD`），12–72 B 区（语句与 `02`–`49`、`88` 层号），73–80 标识区。
- 自由格式：GnuCOBOL 用 `-free` 或扩展名 `.cbl`/`.cob`，无列限制 [需实测，各实现默认不同]。
- 关键 PIC：`9(n)` 无符号显示数字，`S9(n)` 带符号（符号占末字节一个 nibble），`V` 隐含小数点不占字节，`X(n)` 字符，`Z` 零抑制，`COMP`/`BINARY` 二进制整数，`COMP-3` 打包十进制，`COMP-1`/`COMP-2` 单/双精度浮点。
- 存储长度：`9(5) DISPLAY` = 5 字节；`S9(5) DISPLAY` 仍是 5 字节（符号挤在末字节高位 nibble，取 `C`/`D`）；`9(4) COMP` = 2 字节半字；`S9(9) COMP` = 4 字节全字。

### 5. COMP-3 打包十进制与 EBCDIC

- COMP-3：每字节两个 BCD 数字，**最后一个 nibble 是符号**——`C` 正、`D` 负、`F` 无符号，`A`/`B`/`E` 非法。长度 = `ceil((位数 + 1) / 2)`。
- 例：`PIC S9(5)V99 COMP-3` 是 7 位数字 + 1 符号 = 8 nibble = 4 字节，`-12345.67` 编码为 `12 34 56 7D`；`PIC 9(3) COMP-3` 为 2 字节，`123` → `01 23`（首 nibble 补 0）。
- EBCDIC（cp037）关键区段：空格 `0x40`，数字 `0xF0–0xF9`，`A–I` = `0xC1–0xC9`，`J–R` = `0xD1–0xD9`，`S–Z` = `0xE2–0xE9`，小写 `a–i` = `0x81–0x89`。
- **陷阱**：GnuCOBOL 在 Linux/x86 默认生成 ASCII（codepage 0），而 z/OS 导出文件是 EBCDIC。同一个 `.cbl` 的两份数据可能编码相反，必须先看字节再选解码器 [已验证：0x40 空格 vs 0x20 空格]。

### 6. 记录布局、REDEFINES 与文件格式

- 定长记录 `RECFM=F`：`FD` 里 `RECORD CONTAINS n CHARACTERS`，文件长度必是 n 的倍数；变长 `RECFM=V`：每条前 4 字节 RDW（前 2 字节为含 RDW 自身的总长，后 2 字节保留），块化 `VB` 再套一层 BDW。
- `REDEFINES`：同层同偏移重叠，取最长者分配空间，等价 C union。典型用法 `05 AMT PIC X(8).` 与 `05 AMT-N REDEFINES AMT PIC S9(7)V99 COMP-3.` —— 逆向时先按 `X(n)` 切字节，再决定用哪种视图解释。
- `PERFORM P1 THRU P2` 执行段落区间，`PERFORM ... VARYING` 是循环；`GO TO ... DEPENDING ON` 类似 switch。段落名就是代码地址标签，反编译视图里表现为顺序块。
- 文件里常见分区：`FILE SECTION` 定义 `FD` 与记录，`WORKING-STORAGE SECTION` 定义中间变量（不占文件字节）。

## 攻击链与解题流程

### Step 1 · 定性：判断是源码、可执行还是纯数据

- **目的**：先分清手上是 `.f`/`.cbl` 源码、编译后的 ELF、还是只有数据文件，三条路线的第一步完全不同。
- **命令**：

```bash
file chall && head -c 200 chall | cat -v | head -20
```

- **前提**：有原始文件且未被二次打包。
- **失败分支**：`file` 报 data → 按「纯数据」走 Step 4；文本里第 7 列后全是英文关键字 → 直接读源码走 Step 3。

### Step 2 · 可执行：抓运行时符号定位 I/O 与算法

- **目的**：用 libgfortran 调用点把 `read`/`write` 的格式串与变量绑定起来，快速找到「输入在哪、输出在哪」。
- **命令**：

```bash
nm -C chall | grep -E 'gfortran|COMMON|_$' | head -30
objdump -d -M intel --no-show-raw-insn chall | grep -A6 'gfortran_st_read'
```

- **前提**：未 strip；strip 过则改用 `strings` 找格式串（`(I5,F8.2)` 这类模式极具辨识度）。
- **失败分支**：无 `_gfortran_*` 符号 → 可能是 ifort/ifx 产物，导入了 `for_*`/`for_write_seq_fmt`，或干脆是静态链接的 f2c 转译代码 [需实测]。

### Step 3 · 算法还原：列主序 + 隐式类型 + 老式控制流

- **目的**：把 DO 循环、列主序索引、隐式类型逐条翻成可执行伪代码，避免「按行主序读数组」这类系统性错误。
- **命令**：

```bash
grep -nE 'DO [0-9]+ |GO TO|IF *\(.*\) *[0-9]+,' chall.f
gfortran -ffixed-form -ffixed-line-length-72 -fdump-tree-original -c chall.f
```

- **前提**：源码可编译（缺库时只做语法修复，不改语义）。
- **失败分支**：`-fdump-tree-original` 产出的 `.original` 已被前端改写（DO 循环变成 `if + goto`），若与原文件对不上，以原文件为准。

### Step 4 · COBOL 数据：恢复记录布局

- **目的**：从字节流反推每个字段的偏移/长度/编码，重建 copybook 等价物。
- **命令**：

```bash
xxd -l 256 data.bin
python3 -c "d=open('data.bin','rb').read(); print(len(d), len(d)%80)"
```

- **前提**：知道记录长度（文件长度整除、或 `FD` 里的 `RECORD CONTAINS`）。
- **失败分支**：长度不整除 → 可能是变长记录（先剥 4 字节 RDW）或含 BDW 块头；仍不整除则考虑压缩/加密壳。

### Step 5 · 复算验证：用 Python 重放并对比

- **目的**：用脚本解码全部记录，与程序输出/预期 flag 格式交叉验证，确认布局无错位。
- **命令**：

```bash
python3 parse_records.py data.bin | head -5
python3 parse_records.py data.bin | awk '{print NF}' | sort -u
```

- **前提**：已确定字段边界与编码（ASCII/EBCDIC、COMP-3/COMP）。
- **失败分支**：字段错位一个字节 → 检查是否漏了 `FILLER` 或 `SYNC` 对齐填充；出现乱码 → 换 `cp037`/`cp500` 重解。

## 常见变体与绕过

- **编译器方言**：ifort/ifx 修饰为小写+双下划线或 `for_*` 运行时；f2c 转译产物里是 `s_wsfe`/`e_wsfe`/`do_fio` 一组函数。绕过：先 `strings | grep -E 'for_|f2c|s_ws'` 判族，再选符号表。
- **隐式类型误导**：`X = 3/2` 在整型上下文得 1，在实型上下文得 1.5。绕过：逐变量回溯声明与首字母规则，别按字面直觉算。
- **老式 DO + GO TO 循环**：`DO 10 I=1,N ... 10 CONTINUE` 与 `GO TO` 回跳交织，看起来像不可约图。绕过：先按标号切基本块，再按 `DO` 的终止标号配对还原循环边界。
- **COBOL 变长记录**：RDW 存在时每条长度不同，`RECORD CONTAINS` 只是最大值。绕过：先解析 4 字节头再切片，不要把固定步长当真理。
- **ASCII 版 COBOL 数据**：GnuCOBOL 本机跑出来的数据不是 EBCDIC。绕过：用 `xxd` 看空格是 `0x20` 还是 `0x40`，一位定生死。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| gfortran | 13.2 | 编译/验证修饰与列主序 | `-fdump-tree-original` 看前端改写 |
| GnuCOBOL（cobc） | 3.2 | 编译 `.cbl`、`-C` 转 C | `-free` 切自由格式 |
| binutils（nm/objdump/readelf） | 2.42 | 符号与反汇编 | `nm -C` 看修饰后名字 |
| python3 | 3.12 | 解码脚本 | 标准库即够 |
| numpy | 2.3.5（可选） | `order="F"` 读列主序 | 无 numpy 时手算偏移 |
| xxd / hexdump | — | 记录切片与指纹 | 先看再猜 |

### 最小可复现示例

纯标准库脚本：解析一条 22 字节的混合记录（EBCDIC 字符 + COMP-3 + COMP 二进制 + DISPLAY 数字），并给 Fortran 列主序偏移公式。

```python
#!/usr/bin/env python3
# 纯标准库：COMP-3 打包十进制 / EBCDIC(cp037) / 定长记录 / Fortran 列主序
SIGN = {0x0C: "+", 0x0D: "-", 0x0F: ""}      # A/B/E 是非法符号 nibble

def comp3(raw: bytes, decimals: int = 0) -> str:
    nib = []
    for byte in raw:
        nib += [byte >> 4, byte & 0x0F]       # 每字节两个 BCD 数字
    sign = nib.pop()                          # 最后一个 nibble 是符号
    if sign not in SIGN:
        raise ValueError("bad sign nibble 0x%X" % sign)
    text = "".join(chr(0x30 + n) for n in nib).lstrip("0") or "0"
    if decimals:
        text = text.rjust(decimals + 1, "0")
        text = text[:-decimals] + "." + text[-decimals:]
    return ("-" if sign == 0x0D else "") + text

def ebcdic(raw: bytes) -> str:
    return raw.decode("cp037")                # EBCDIC US/Canada，标准库自带

RECORD = (
    b"\xc1\xd3\xc9\xc3\xc5\x40\x40\x40\x40\x40"   # 00 PIC X(10)          "ALICE     "
    b"\x12\x34\x56\x7d"                           # 10 PIC S9(5)V99 COMP-3    -12345.67
    b"\x07\xe8"                                   # 14 PIC 9(4) COMP          2024
    b"\xf0\xf0\xf1\xf2\xf3\xf4"                   # 16 PIC 9(6) DISPLAY     "001234"
)

print("record=%dB" % len(RECORD))
print("NAME_X10   = %r" % ebcdic(RECORD[0:10]).rstrip())
print("S9_5V99    = %s" % comp3(RECORD[10:14], 2))
print("9_4_COMP   = %d" % int.from_bytes(RECORD[14:16], "big"))
print("9_6_DISPLAY= %s" % ebcdic(RECORD[16:22]))
print("COMP-3 9082        -> %s" % comp3(b"\x09\x08\x2f", 0))
print("COMP-3 +1.5        -> %s" % comp3(b"\x01\x5c", 1))
print("COMP-3 -12         -> %s" % comp3(b"\x00\x00\x01\x2d", 0))
try:
    comp3(b"\x01\x2b", 0)
except ValueError as exc:
    print("bad sign           -> ValueError: %s" % exc)

def fortran_off(i, j, nrows, width=4):
    """A(i,j) 的字节偏移，A 声明为 A(nrows, ncols)"""
    return ((j - 1) * nrows + (i - 1)) * width

print("A(3,2) in 4x3 int32 -> off=%d" % fortran_off(3, 2, 4))

# 期望输出:
# record=22B
# NAME_X10   = 'ALICE'
# S9_5V99    = -12345.67
# 9_4_COMP   = 2024
# 9_6_DISPLAY= 001234
# COMP-3 9082        -> 9082
# COMP-3 +1.5        -> 1.5
# COMP-3 -12         -> -12
# bad sign           -> ValueError: bad sign nibble 0xB
# A(3,2) in 4x3 int32 -> off=24
```

批量解码真实文件时，把 `RECORD` 换成 `open("data.bin","rb").read()` 再按记录长度切片；字段偏移建议写成 `(name, offset, length, kind)` 元组表，改布局只动表不动逻辑。

需要一次读整块列主序数组时用 numpy，标准库替代就是上面的 `fortran_off()`：

```python
# needs: numpy==2.3.5     # 标准库替代：fortran_off() 手算偏移 + struct.unpack
import numpy as np
raw = b"\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00"
a = np.frombuffer(raw, dtype="<i4").reshape((2, 2), order="F")
print(a.tolist())         # [[1, 3], [2, 4]] —— A(1,1)=1 A(2,1)=2 A(1,2)=3 A(2,2)=4
```

## 易错点与验证

| 现象 | 原因 | 验证 / 修正 |
| --- | --- | --- |
| COMP-3 解出的数值少一位 | 长度按 `位数/2` 算，漏了符号 nibble | 长度 = `ceil((位数+1)/2)`；先用 `comp3()` 打印 nibble 序列核对 |
| EBCDIC 文件读成乱码或全 `?` | 用 ASCII/UTF-8 解码 | 看空格字节：`0x40` → cp037；`0x20` → ASCII |
| 数组值整体错位 | 按行主序读 Fortran 数组 | 偏移 = `((j-1)*LDA + (i-1))*width`，用 `fortran_off()` 交叉验证 |
| 反汇编里参数比源码多一个 | 字符参数带隐藏长度实参 | 数 `call` 前的 `lea/mov` 次数，末尾那个整型常是长度 |
| COBOL 记录每 80 字节切不齐 | 变长记录带 RDW，或含 BDW 块头 | 先解码 4 字节头里的长度，再按动态步长切 |
| 固定格式源码编译报「未定义标号」 | 第 7 列前的标号被当成代码，或续行漏读 | 用 `sed -n 'l'` 显示不可见字符，核对 1–6 与 6 列 |
| `REDEFINES` 字段解出两种值 | 同一偏移被两个视图解释 | 先按 `X(n)` 取原始字节，再分别用两种 PIC 解码对比 |

## 进阶方向

- **前端中间表示**：`gfortran -fdump-tree-original` / `-fdump-tree-optimized` 看 DO 循环与数组下标被改写成什么样，比读汇编快一个数量级。
- **COBOL 转 C**：`cobc -C` 生成的 C 代码保留段落边界与 PIC 语义，直接当伪代码读；`-g` 后还能对照调试。
- **copybook 自动建模**：把 `PIC` 子句解析成 `(offset, length, kind)` 表并生成 Python dataclass，一套脚本解所有同族数据文件。
- **符号执行**：老式数值程序多为无副作用的纯函数，用 angr/Z3 对「比较分支」直接求逆，省掉手工还原浮点算法 [仅推测，浮点约束求解代价高]。

## 参考来源

1. [GNU Fortran 手册（编译选项、格式、方言）](https://gcc.gnu.org/onlinedocs/gfortran/)
2. [GNU Fortran — Name mangling（名称修饰规则）](https://gcc.gnu.org/onlinedocs/gfortran/Name-mangling.html)
3. [ISO/IEC 1539-1:2018 Fortran 标准草案 N2161](https://wg5-fortran.org/N2151-N2200/N2161.pdf)
4. [GnuCOBOL 官方文档（编译器与运行时）](https://gnucobol.sourceforge.io/)
5. [IBM Enterprise COBOL for z/OS 文档（PIC/COMP-3/记录格式）](https://www.ibm.com/docs/en/cobol-zos/6.4)
6. [EBCDIC 037 代码页对照](https://en.wikipedia.org/wiki/EBCDIC_037)
7. [COBOL 语言概述（列区与历史）](https://en.wikipedia.org/wiki/COBOL)
8. [Fortran Language 学习资源（fortran-lang）](https://fortran-lang.org/learn/)
9. [PyPI: ebcdic（第三方 EBCDIC 编解码）](https://pypi.org/project/ebcdic/)

访问于 2026-12-04
