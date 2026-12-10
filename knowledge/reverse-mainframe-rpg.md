---
title: "CTF Reverse - 大型机逆向：RPG、COBOL 与 EBCDIC 数据集"
categories: ["reverse"]
topics:
  - "EBCDIC 与 zoned/packed decimal"
  - "RPG 计算与指示器"
  - "COBOL 记录布局与 COMP-3"
  - "模拟环境与 CTF 载体"
signals:
  - "附件是 .txt 定长记录或 .xmit/.aws 数据集"
  - "出现 `HERC01`/`SYS1` 之类数据集名或 JCL 的 `//EXEC`"
  - "字节解码是 EBCDIC 而非 ASCII"
  - "题面提到 RPG、COBOL、CICS 或 z/OS"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 大型机逆向：RPG、COBOL 与 EBCDIC 数据集

> **适用版本**：Hercules 4.x + TK4-（MVS 3.8j）、GnuCOBOL 3.x、IBM Enterprise COBOL for z/OS；GnuCOBOL 的 COMP-3 边界行为需实测
> **最后更新**：2026-12-10
> **覆盖**：主流程、编码解码、字段布局、如何在现代机器上跑起来
> **参考**：IBM Documentation 的 COBOL/RPG 语言参考、Hercules 与 TK4- 项目页、GnuCOBOL 手册、Zowe 开源工具链

**与既有文章的分工**：`reverse-static-analysis.md` 讲通用反汇编与交叉引用，`reverse-obfuscation-vm.md` 讲自定义 VM 与混淆；本文只处理大型机栈——EBCDIC 码页、COBOL/RPG 记录布局与 COMP-3 数值，不重复 x86/ARM 的静态分析套路。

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

**信号一：定长记录文本**
附件是 `data.txt` 一类每行长度几乎相同的文件，常见 80 列（80 字节），行内没有分隔符。用行长度分布看，若长度恒定或只在尾部差几个字节，基本可判定为定长记录文件。这类文件通常是扁平化的数据集导出，一行就是一条记录。

**信号二：数据集名与 JCL**
样本里出现 `HERC01.INPUT`、`SYS1.PROCLIB`、`//STEP1 EXEC PGM=` 这类字样，说明它来自 MVS/z/OS。JCL 的强特征是行首 `//`，且第 72 列起是递增序号；看到这种排版就按作业流读，不要按普通文本读。

**信号三：字节解码是 EBCDIC**
`xxd` 出来高位多为 `0xC`/`0xD`/`0xE`/`0xF`，`0x40` 大量出现（EBCDIC 空格），数字是 `0xF0-0xF9` 而非 `0x30-0x39`。按 ASCII 打开会看到成片不可打印字符，这是码页不匹配，不是加密或压缩。

**信号四：题面点名大型机栈**
题面出现 RPG、COBOL、CICS、VSAM、JCL、z/OS 任一关键词，或直接给出 `.prt` 编译清单、copybook（`.cpy`）片段，按本文路线走。CICS 题常带 BMS 屏幕映射，先找 map 定义再找记录字段。

**信号五：数值字段对不上**
同一记录里既有可读字符串，又有 `0x1`/`0x2` 开头的小段十六进制且长度为 3、5、7 字节，多半混了 COMP-3。先用 copybook 认出字段类型再决定解码方式，不要整段当字符串切分。

Triage 决策（按序命中即停）：

1. 先数 `0x40` 与 `0x20` 的密度，判定 EBCDIC 码页（IBM037/IBM500/IBM1047）。
2. 再看记录长度是否恒定（80/132/自定义），判定定长或变长（带 RDW）布局。
3. 有 copybook、`.prt` 清单或 JCL 时，直接按声明累加偏移；没有就按可疑串反推字段。
4. 出现 `C`/`D` 结尾的小段十六进制，按 COMP-3 或 zoned 手算数值。
5. 需要看逻辑走向就上 Hercules+TK4- 复现；只需读数据就离线解包 + Python 还原。

## 核心知识点

六节按「编码 → 数值 → 布局 → 程序逻辑 → 运行环境 → 载体」排列：前两节决定字节能不能读，中间两节决定字节能不能分段，后两节决定能不能把结果跑出来验证。

### 1. EBCDIC 与 ASCII 的映射差异

EBCDIC 的码位不是连续的：数字固定在 `0xF0-0xF9`，大写字母分三段 `0xC1-0xC9`、`0xD1-0xD9`、`0xE2-0xE9`，小写同理分 `0x81-0x89`、`0x91-0x99`、`0xA2-0xA9`。所以 `iconv` 之后 `A` 后面不是 `B` 的相邻码，而是跳到下一段；空格是 `0x40` 而不是 `0x20`。直接用 `open(..., 'rb')` 读出来再 `decode('ascii')` 必然失败，hexdump 看着像乱码就是码页没对上。转换时先试 `IBM037`（北美），再试 `IBM500`（国际）、`IBM1047`（z/OS 常用）。Python 侧对应 `cp037`、`cp500`、`cp1047` 三个 codec，解完先看有没有连续可读英文，再继续下一步。

标点也不能按 ASCII 猜：cp037 里 `0x4B` 是 `.`、`0x6B` 是 `,`、`0x5A` 是 `!`，位置与 ASCII 完全不重合，靠眼睛认标点会误判字段边界。

码页之间真正有差异的只是少量标点与控制字符，正文、数字、字母在三种码页下结果一致；所以先用 `cp037` 解出正文，只对可疑字节换 `cp500` 复核。

```bash
# 码页：IBM037 北美 / IBM500 国际 / IBM1047 z/OS 常用
iconv -f IBM037 -t UTF-8 SAMPLE.dat > sample.utf8
python3 - <<'PY'
print(b'\xf0\xc1\x40\xf1'.decode('cp037'))   # EBCDIC 里 "0A 1"
print(b'\x40'.decode('cp037') == ' ')        # 0x40 才是空格
PY
```

失败分支：`iconv` 报转换失败或出来仍是乱码，通常是文件里混了 ASCII 头、或码页选错——先看 `0x40` 与 `0x20` 哪个占多数再决定方向。

### 2. zoned / packed decimal 与二进制数值

zoned decimal 每个字节放一位数字，高半字节是区（zone）：无符号全 `F`，正数末字节区为 `C`，负数为 `D`。packed decimal（COBOL 的 COMP-3）把数字压进半字节，最后半个字节专放符号 `C`/`D`/`F`，字节数为 `(位数 + 1) / 2` 向上取整，奇数位数在前面补一个 0 半字节。另有 COMP/COMP-4 是纯二进制（按 `PIC` 位数取 2/4/8 字节大端），别和 COMP-3 混。flag 常被拆在同一记录的不同字段里：字符串段放一半，COMP-3 段放另一半。

zoned 与 packed 的长度不同：`PIC 9(3)` 的 zoned 占 3 字节，改 `COMP-3` 只占 2 字节；同一 copybook 换一个 `USAGE` 就换了解码方式，字节数对不上时先查 `USAGE`。

符号半字节 `F` 表示无符号，出现在未声明 `S` 的 `PIC 9(n)` 上；遇到 `F` 不要判成负数，也不要把它当数据位算进数值。

```text
F1 F2 F3        zoned  123（无符号，全 F 区）
F1 F2 C3        zoned  123（正，末字节 C）
F1 F2 D3        zoned -123（负，末字节 D）
01 23 4C        packed 1234（4 位 → 3 字节，补前导 0）
12 34 5C        packed 12345（5 位 → 3 字节）
00 00 0D        packed 负零，比较时按 0 处理
```

失败分支：把符号半字节当数据位读会让数值差一位或差十倍，packed 的最后一个半字节必须丢弃，只用 `C`/`D`/`F` 判正负与是否无符号。

### 3. COBOL 记录布局与偏移累加

COBOL 的 `01` 层级是整条记录，`05`、`10` 等子层按声明顺序依次占据字节，偏移 = 前面所有字段长度之和。`PIC X(n)` 占 n 字节；`PIC 9(m)V99 COMP-3` 按 `(m + 2 + 1) / 2` 向上取整算字节数（含隐含小数点后的两位）。`REDEFINES` 表示同一段字节的第二种解释，CTF 里常用来藏"表面是字符、实际是数值"的双视图。算偏移的口径是：从 `01` 起累加，遇到 `FILLER` 也照算，遇到 `OCCURS n TIMES` 要乘 n。

`OCCURS n TIMES` 的数组要乘 n，嵌套 `OCCURS` 还要连乘；累加时先写一张「层级—偏移—长度」表，比在脑子里记稳。

`REDEFINES` 与目标字段共享同一段字节，长度不得大于原字段；copybook 里同一偏移出现两套名字，就按两套视图各解一次再比对。

带 `SIGN IS LEADING SEPARATE` 一类子句时符号单独占一字节，长度要在 `PIC` 位数之外再加 1，别漏。

```text
01  CUST-REC.
    05 CUST-ID    PIC X(6).              *> 偏移 0  长度 6
    05 CUST-AMT   PIC 9(5)V99 COMP-3.    *> 偏移 6  长度 4
    05 CUST-FLAG  PIC X(1).              *> 偏移 10 长度 1
    05 FILLER     PIC X(69).             *> 偏移 11 补满 80
```

失败分支：用"字符数除以 2"算 COMP-3 长度会把 4 字节算成 3 字节，整条记录从此错位；字段未按 copybook 对齐时，先核对总长是否等于文件行宽。

### 4. RPG 计算规格与指示器

RPG 固定格式源码按列分规格：`F` 文件、`I` 输入、`C` 计算、`D` 定义、`O` 输出。`C` 规格里 `ADD`、`MOVE`、`COMP`（比较，不是压缩）是最常见的三件套，第 7–8 列放指示器条件。`*IN01` 这类指示器是全局开关，既可由外部 `U1` 开关置位，也可被比较结果改写，flag 输出往往由某个 `*INxx` 的取值决定。`MOVE` 是类型转换点：字符移到数值字段会静默按零值处理，数值移到定长字符会补前导零，藏 flag 常发生在这里。

RPG 的字符比较按定长右补空格进行，`COMP 'ADMIN'` 实际比的是补到字段长度的 10 字节；构造输入时不补位就永远不相等。

`*INLR` 是读完最后一条记录后的退出开关，置位即结束程序；若输出只打一行就停，先查 `*INLR` 与 `*IN01` 的初值。

```text
     FCUSTF   IP   F  80        DISK
     ICUSTF   NS  01
     I                                  1   6  CUSTID
     C                     MOVE CUSTID  ID      10
     C           ADD  1    CNT             11
     C  *IN01    COMP 'ADMIN' KEY         12
```

失败分支：RPG II/III/IV 的列号会小幅移动，照抄上面的列位置可能对不上，必须以题面 `.prt` 清单或源文件实际列宽为准。

### 5. 运行环境：Hercules、TK4- 与 JCL

在现代机器上跑起来的两条路：一是 Hercules 模拟器加载 TK4-（MVS 3.8j 打包系统），IPL 后进 TSO/ISPF，用编辑器看数据集、提交作业；二是纯离线，用 `.xmit` 解包工具把 PDS 成员还原成普通文件直接读。JCL 里 `//STEPLIB` 指定程序库，`//SYSIN` 是程序输入，`//SYSPRINT` 是打印输出，三者决定"程序从哪读、往哪写"，读题时先看这三个 DD。

TK4- 自带编译好的 RPG/COBOL 编译器与常用数据集；题面给源码时可直接在模拟器里编译运行，比纯静态推断快得多。

JCL 的 `//` 必须起于第 1 列、操作数从第 16 列起，多一个空格就是语法错误；报错信息在作业输出的最前面，先看 `IEF` 开头的消息。

不想起整机时，`.xmit` 可用独立 TSO 解包工具或 Python 解析脚本离线展开，得到的就是 PDS 成员的原始字节。

```jcl
//RUNRPG   JOB (ACCT),'CTF',CLASS=A,MSGCLASS=X
//STEP1    EXEC PGM=RPGPROG
//STEPLIB  DD DSN=HERC01.LOADLIB,DISP=SHR
//SYSIN    DD DSN=HERC01.INPUT,DISP=SHR
//SYSPRINT DD SYSOUT=*
```

失败分支：Hercules 起不来多半是 DASD 卷没挂上或终端没连，先看 01 控制台首屏；`.xmit` 直接当文本打不开，需先用 TSO `RECEIVE` 或独立解包器展开。

### 6. CTF 载体与解码决策顺序

CTF 里的大型机题通常给三样东西之一：80 列定长的 `.dat`、`.xmit`/`.aws` 打包的数据集、一段 RPG/COBOL 源码或 copybook。工具链是 `iconv`（码页）、`Zowe`/`CBT` 里的解包与编辑器工具、以及自己写的 `comp3` 手算脚本。决策顺序固定为"先判编码、再判布局、再判字段类型、最后拼 flag"：编码错了后面全错，布局错了字段全错。

编码、布局、数值三道都过了仍拼不出可读串，就回 Step 1 检查附件是不是某个大文件的一段，或记录前带 RDW/BDW 长度头——那会让后面所有偏移整体移 4 字节。

```python
def comp3(buf):
    nib = []
    for b in buf:
        nib += [b >> 4, b & 0x0F]
    sign = nib.pop()
    val = 0
    for n in nib:
        val = val * 10 + n
    return -val if sign == 0x0D else val
```

失败分支：模板对全 `0x00` 的记录会返回 0，看似正常实则字段可能被 `REDEFINES` 成了字符视图，需回到 copybook 确认这一段到底按哪种类型解释。

## 攻击链与解题流程

五步顺序不能换：编码错了，后面的布局与数值全是伪结果；布局错了，数值再对也拼不回 flag。每步都留一份中间文件，回退成本最低。

### Step 1：确认载体与码页

**目的**：判定文件是定长文本、JCL 作业流还是打包数据集，并锁定 EBCDIC 码页。
**命令**：`file SAMPLE.dat`；`xxd -l 64 SAMPLE.dat`；`python3 -c "d=open('SAMPLE.dat','rb').read(); print(d.count(b'\x40'), d.count(b'\x20'))"`
**失败分支**：`0x40` 与 `0x20` 数量接近时可能混了 ASCII 段，先按行分段再分别转换。

### Step 2：转码并切记录

**目的**：把字节流变成可读文本，并按固定宽度切成一条条记录。
**命令**：`iconv -f IBM037 -t UTF-8 SAMPLE.dat > sample.utf8`，再用 `awk '{print substr($0,1,80)}' sample.utf8` 或 Python 按 80 列切片。
**失败分支**：转码后行宽变了，说明原文件不是逐行存储，需按 RDW 或固定块边界重新切。

### Step 3：还原字段布局

**目的**：按 copybook 或 `.prt` 清单累加偏移，标出每个字段的起止与类型。
**命令**：手写偏移表，或 `grep -n "PIC" copybook.cpy` 后逐行累加；`REDEFINES` 段单独列一张视图表。
**失败分支**：无 copybook 时按"可读串 + 短十六进制段"反推，先假设 80 列再验证总长是否吻合。

### Step 4：解数值与拼装

**目的**：把 COMP-3/zoned 字段还原成整数，与字符串段拼接出候选 flag。
**命令**：用核心知识点 6 的 `comp3()` 处理每个短字段，按 `0x0C`/`0x0D`/`0x0F` 判符号。
**失败分支**：解出的数超出预期量级，八成是 COMP 二进制而非 COMP-3，改按 2/4 字节大端读。

### Step 5：复现与验证

**目的**：确认理解正确——要么在 TK4- 里跑出 `SYSPRINT`，要么用离线还原结果与题面输出对齐。
**命令**：`hercules -f conf/tk4.conf`，TSO 下 `SUBMIT` 作业后看 `SYSPRINT`；或直接比对还原出的记录与题目给的样例。
**失败分支**：模拟器内结果与静态推断不符，优先怀疑指示器初值与 `MOVE` 的隐式转换，而不是记录布局。

## 常见变体与绕过

- 变长记录：数据集带 RDW（4 字节记录描述字），前 2 字节是长度，先切 RDW 再切记录；按 80 列硬切会整体错位。
- 同一段双解释：`REDEFINES` 让字符视图与数值视图共用字节，flag 只在其一可见；两种视图都算一遍再比对。
- 码页变体：`IBM500` 与 `IBM037` 在 `[`、`]`、`!`、`^` 等标点上不同，flag 出现怪符号时换码页重试而不是怀疑加密。
- 编码叠加：EBCDIC 之后还有 base64 或自写替换表，先还原到可读文本，再判断是否还有第二层。
- 逻辑藏在指示器：RPG 题的输出依赖 `*IN01` 等开关状态，静态读源码不全，用 TK4- 提交作业拿 `SYSPRINT` 最稳。

## 工具与脚本模板

**① 码页探测（统计特征字节密度）**

    python3 -c "d=open('SAMPLE.dat','rb').read(); print('0x40:',d.count(b'\x40'),'0x20:',d.count(b'\x20'),'0xF0-9:',sum(d.count(bytes([0xF0+i])) for i in range(10)))"

`0x40` 远多于 `0x20` 即 EBCDIC；`0xF0-0xF9` 有量说明数字按 EBCDIC 存。参数就是文件路径，先把两侧计数拉开再决定 `iconv` 的 `-f`。

**② 按固定宽度切记录并打印可疑段**

    python3 - <<'PY'
    data = open('SAMPLE.dat','rb').read()
    for i in range(0, min(len(data), 80 * 5), 80):
        rec = data[i:i+80]
        print(i // 80, rec[0:6].hex(), rec[6:12].hex(), rec[-8:].hex())
    PY

偏移 `0:6` 与 `6:12` 是假设的字段边界，按 copybook 改成实际偏移；`rec[-8:]` 用来快速看尾部填充与符号字节。

**③ 在 TK4- 里提交作业**

    hercules -f conf/tk4.conf
    # 控制台 IPL 完成后进 TSO：RECEIVE IND='HERC01.DATA.XMIT' 解包
    # 再 SUBMIT JCL，输出看 SYSPRINT 对应的打印队列

`-f` 指定 Hercules 配置文件；`RECEIVE` 把 `.xmit` 展开成 PDS 成员，`SUBMIT` 之后用 `OUTPUT`/`STATUS` 查看作业结果。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 用 ASCII 直接读文本 | 满屏 `\x00` 与乱码 | 先 `iconv -f IBM037 -t UTF-8` 再读 |
| COMP-3 长度按字符数折半 | 字段偏移整体错位 | 按 `(位数 + 1) / 2` 向上取整 |
| 把符号半字节当数据 | 数值多一位或差十倍 | 末半字节丢弃，仅用 `C`/`D`/`F` 判符号 |
| 忽略 FILLER 填充 | 80 列尾部 `0x40` 被当数据 | 按 copybook 的 `FILLER` 长度截断 |
| 假设字母码位连续 | 解码后 `A` 与 `B` 不衔接 | EBCDIC 字母分三段，按映射表查 |
| 把 `.xmit` 当普通文件 | 打不开或全是二进制 | 先用 TSO `RECEIVE` 或解包工具展开 PDS |

## 进阶方向

- 读 VSAM/KSDS 的备用索引与 CI/CA 结构，理解带键数据集的物理组织。
- 研究 CICS BMS 屏幕映射与 3270 数据流，很多交互题的真实输入藏在屏幕缓冲区。
- 用 GnuCOBOL 在 Linux 上编译题面 copybook，对照 `COMP-3` 与 `COMP` 的实际字节布局。
- 分析 RPG 的数组与 `LOOKUP`、`MOVEL` 等字符级操作，它们是字符拼 flag 的高发区。
- 把 `.xmit` 解包、转码、切片、`comp3` 四步固化成一条流水线脚本，便于批量刷同类题。

## 参考来源

1. IBM Documentation — COBOL for z/OS 语言参考 https://www.ibm.com/docs/en/cobol-zos 访问于 2026-12-10
2. IBM Documentation — IBM i RPG 编程参考 https://www.ibm.com/docs/en/i 访问于 2026-12-10
3. Hercules 模拟器（Hyperion 分支源码） https://github.com/hercules-390/hyperion 访问于 2026-12-10
4. TK4- MVS 3.8j Turnkey 系统项目页 https://wotho.pebble-beach.ch/tk4-/ 访问于 2026-12-10
5. GnuCOBOL 官网 https://gnucobol.sourceforge.io/ 访问于 2026-12-10
6. Zowe — IBM Z 开源工具链 https://www.zowe.org/ 访问于 2026-12-10
