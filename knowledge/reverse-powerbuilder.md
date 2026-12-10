---
title: "CTF Reverse - PowerBuilder 与老旧企业客户端逆向"
categories: ["reverse"]
topics:
  - "PBD/PBL 与编译后对象"
  - "DataWindow 与嵌入式 SQL"
  - "PBVM 调用约定与导出"
  - "经典 VB/Delphi 的对照"
signals:
  - "二进制含 'PowerBuilder' 或 PBVM 版本串"
  - "存在 .pbl/.pbd/.pbw 文件"
  - "导入表出现 PBVM*.dll 或 wsprintf 系老 API"
  - "文件名带 .pbt/.srw/.srf 源码后缀"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PowerBuilder 与老旧企业客户端逆向

> **适用版本**：PowerBuilder 6.5–12.6（经典 PBVM）、PB 2017/2019/2022（Appeon 维护，PBD 条目结构有调整，需实测）；Ghidra 11.x
> **最后更新**：2026-12-10
> **覆盖**：老式企业客户端识别，PBL/PBD 容器与对象源码恢复，DataWindow 与嵌入式 SQL 定位，PBVM 导出与调用约定，与 Delphi/经典 VB 的特征区分
> **参考**：Appeon PowerBuilder 文档站、Ghidra 仓库、Microsoft PE 格式规范、Wikipedia PowerBuilder 条目

**与既有文章的分工**：本文只处理 PowerBuilder 运行时与 PBL/PBD 容器这一支；通用 PE 静态分析流程、编译器指纹与反编译器选型放在 `reverse-static-analysis.md`，先读那篇再回到本文。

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

**信号一：`.rdata` 里有 `PowerBuilder` 的宽字符串**
PB 运行时会把产品名、构建号、`PBVM110.DLL` 这类模块名以 UTF-16LE 塞在只读数据段，默认 `strings` 搜不到。用 `strings -el target.exe | grep -i "pbvm\|powerbuilder"` 一跑就能看到三位数的版本号（90/110/125 等）。看到 PBVM 加三位数字，基本可以确定走本文路线。
若同时出现 `Sybase`、`PowerSoft` 这类旧厂商串，则可锁定为 PB 10 及更早的产物。

**信号二：`.pbl`/`.pbd`/`.pbw` 与主程序同目录**
老式企业客户端习惯把整个业务库发到客户端目录：`.pbw` 是工作区、`.pbl` 是未编译库、`.pbd` 是编译后的动态库。三者任一存在都要先看一眼大小与头字节，`.pbl` 往往直接等于源码。
注意 `.pbt` 是目标文件（编译中间物），出现它说明开发目录被整体打包发布。

**信号三：导入表出现 `PBVM*.dll`**
这种形态下主 EXE 只是个外壳，真正的脚本对象由 PBVM 托管执行。此时不要在 EXE 的 `.text` 里死磕算法，改成按对象名抽条目、再反编译。
PBVM 的位数要和主程序一致，32 位客户端不会导入 64 位运行时。

**信号四：资源段出现 DataWindow 语法片断**
`retrieve=`、`update=`、`DataWindow` 这些关键字以 ASCII 出现，说明 SQL 明文跟着程序一起发布。这是 CTF 题目里最快能直接读到 flag 或口令的位置，优先看。
如果只有列名没有 SQL 文本，说明 SQL 是动态拼接出来的，去 Step 4 找拼接点。

**信号五：发布目录残留源码后缀**
`.srw`（窗口）、`.sru`（用户对象）、`.srf`（函数）、`.srd`（DataWindow）任一出现，就是未编译源或被顺手打进的备份。先全盘按后缀搜一遍，再谈反编译。
源码后缀比版本串可靠：版本串能被抹掉，文件名通常没人改。

Triage 决策（按序命中即停）：

1. 有 `.pbl`、`.srw`、`.sru` 任一 → 直接读源码，跳过反编译。
2. 只有 `.pbd` → 先扫条目名，再用 ORCA/第三方工具导出到 `.srw`。
3. 只有 EXE 且导入 PBVM → 先 `strings -el` 取版本与 SQL，再决定解库还是回溯比较函数。
4. EXE 无 PBVM 但仍有 PowerBuilder 串 → native code 生成，源码已并入 `.text`，走比较函数回溯。
5. 完全看不到 PB 痕迹 → 回 `reverse-static-analysis.md` 按常规 PE 处理。

## 核心知识点

### 1. PBL 与 PBD：库容器与编译后对象

`.pbl` 是库（library），按条目存放未编译源码：窗口 `.srw`、用户对象 `.sru`、函数 `.srf`、DataWindow `.srd`、菜单 `.srm`、结构 `.srs`。`.pbd` 是同一份库编译后的动态库，PB 11 之后对象**按名字**存成二进制条目，条目名仍沿用 `w_main.srw` 这种命名（`w_` 窗口、`uo_` 用户对象、`d_` DataWindow），所以字节流里能扫出一张名字表。管理这些条目的是随 PowerBuilder 安装的 `PBORCA`（ORCA 接口），它能打开库、列条目、导出对象。识别办法：先确认 `PowerBuilder`/`PBVM` 资源串，再对候选文件做名字扫描，后缀密集出现的就是库。
同一版本里 `.pbl` 与 `.pbd` 的条目名表结构一致，区别只在条目体是源码文本还是编译字节码，所以拿 `.pbl` 校准条目头、再去切 `.pbd` 是稳妥做法。
`PBORCA` 的调用是会话式的（打开 → 列条目 → 导出 → 关闭），批量脚本漏掉关闭会一直占住库文件。

```python
import re, sys
d = open(sys.argv[1], "rb").read()
pat = rb"(?i)[A-Za-z_][\w]{0,40}\.(?:srw|sru|srf|srd|srs|srm|sra)"
names = re.findall(pat, d)
print("条目名命中:", len(names))
for n in list(dict.fromkeys(names))[:12]:
    print("  ", n.decode("ascii", "replace"))
u16 = d.decode("utf-16-le", "ignore")
print("PBVM:", re.findall(r"PBVM\d{2,3}", u16)[:4])
```

失败分支：头 4 字节既不是 PE 也不是任何已知库标记，且名字表为空，说明拿到的是加密/加壳后的 PBD 或第三方打包产物，先脱壳再回到本节。

### 2. 对象与源码恢复：从 PBD 回到 `.srw`

PB 的对象是自描述的：反编译器按「条目名 + 长度」切出对象体，再按版本 opcode 表还原成源码文本，输出后缀与原始源码一致。PBORCA 可以脚本化批量导出；不想装 PowerBuilder 就用第三方 PBD 反编译器，效果等价。只剩 EXE 时先分清两种情况：native code 生成（源码并入 `.text`，只能反汇编）还是内嵌/外置 PBD（可抽条目）。具体条目头随版本变化，需实测。
p-code 生成与 machine code 生成是两条不同产物：前者是 PBVM 解释执行的字节码，反编译成功率高；后者是本地机器码，只能反汇编。
判断依据是导入表有没有直接引用 PBVM 的取指/调用导出，以及 `.text` 里是否存在 opcode 派发循环。
真实项目常是混合的：主窗口 native、业务 PBD 外置，只反编译一边会漏逻辑。

```python
import pathlib, re
root = pathlib.Path(".")
for p in root.rglob("*"):
    if p.suffix.lower() in {".pbl", ".pbd", ".pbw"}:
        print(f"{p}\t{p.stat().st_size}")
exe = pathlib.Path("target.exe").read_bytes()
hit = re.findall(rb"(?i)[a-z_]\w{0,32}\.(?:srw|sru|srd|srf)", exe)
print("EXE 内嵌对象名:", sorted(set(hit))[:10])
```

失败分支：名字扫描命中但切不出对象体，多为库口令保护或条目头被改写；先找库口令（常以明文写在同目录配置里）再重试。

### 3. 字符串与调用：宽字符、`PBString` 与 PBVM 导出

PB 脚本层的 `string` 在运行时是 handle 式的 `PBString`，Unicode 编译的产物里几乎全是 UTF-16LE，所以按字节搜 ASCII 永远搜不到。老版本大量用 `lstrcmpA/W`、`wsprintfA/W` 做比较与格式化，导入表里这几个 API 是强信号。PBVM 导出 `PB_Function` 系入口与 `PB_GetNextEvent`；后者是事件泵，主循环里被反复调用，顺着它能找到事件分发，再顺着分发找到按钮回调。
`PB_Function` 系导出是 stdcall：参数从右往左压栈、被调用方清栈；在 Ghidra 里给这些导出建签名库后，交叉引用会立刻变得可读。
`PBString` 在内存里通常是「长度 + 宽字符缓冲」的结构，长度按字符数计而非字节数，dump 时要乘 2。
`PB_GetNextEvent` 的返回值是事件句柄，紧跟其后的 switch 往往就是控件 ID 分发，顺着条件分支能还原按钮表。

```text
dumpbin /exports PBVM110.DLL | findstr /i "PB_Function PB_GetNextEvent"
# 没有 VS 时用 LLVM 工具链
llvm-readobj --coff-exports PBVM110.DLL | findstr /i PB_
```

失败分支：导出表被剥或只有序号，转到 PBVM 的调用点回溯，用参数里的字符串常量反推业务函数边界。

### 4. DataWindow：`.srd`/`.psr` 里的 SQL 明文

DataWindow 是 PB 的核心控件，语法本身就是可读文本：`retrieve=` 后面跟 SELECT，`update=` 后面跟 UPDATE/INSERT，`table(...)` 里带列定义与类型。源码态存成 `.srd`，运行时常被 `.psr` 报表或库条目携带。CTF 里大量题目把校验直接写进 retrieve 的 WHERE、DataWindow 的 computed field，或 update 前的比对逻辑，所以这里通常是最短路径。
`.srd` 是源码态文本（可直接 read），`.psr` 是运行/报表态容器，两者都可能被塞进 PBD 条目，导出后按 `datawindow(` 开头切块。
列名与类型写在 `table(column=(type=char(20) ...))` 里，flag 常伪装成某列的默认值或 computed 表达式。
`retrieve` 之后的 `SetFilter`/`Filter` 同样会带明文条件，别只盯 SELECT。
如果 SQL 里只有表名没有值，说明真正的比较发生在客户端，转 Step 4。

```text
# 编译产物里的 DataWindow 语法多为 ASCII，先用普通 strings
strings -a target.exe | grep -a -i -E "retrieve=|update=|table\(" | head -20
# .psr 报表是文本容器，直接看结构
strings -a report.psr | grep -i -E "select|where"
```

失败分支：SQL 被拆成多段常量或被 `Modify()`/`Describe()` 动态拼接时，找这两个函数的调用点，从参数字符串还原拼接顺序。

### 5. 老编译器特征：无 ASLR、EBP 链与 Delphi 对照

经典 PB 的 native 生成器留下几个可认的指纹：老版本常不带 `/DYNAMICBASE`（基址固定）、保留 EBP 帧链、大栈帧前调 `__chkstk`、跨模块调用走 PBVM thunk。Delphi 则完全不同：修饰名是 `@System@...`，RTTI 里能看到 `TForm`/`TApplication`，字符串常量成组堆放。Ghidra 里的口诀：先看 entry 是不是 CRT start，再看导入表是 `PBVM` 系列还是 `@System@` 修饰符号，两者都没有才考虑通用 C++。
Ghidra 里载入时选 x86:LE:32:default、关掉 aggressive 指令对齐，能少一堆假函数。
看到 `__chkstk` 说明栈帧超过一页，向上找 `sub esp, imm` 的 imm 就是局部缓冲区总大小。

```python
import pefile
pe = pefile.PE("target.exe")
dc = pe.OPTIONAL_HEADER.DllCharacteristics
print(hex(dc), "ASLR:", bool(dc & 0x40), "DEP:", bool(dc & 0x100))
if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    for e in pe.DIRECTORY_ENTRY_IMPORT[:5]:
        names = [i.name.decode() for i in e.imports if i.name][:4]
        print(e.dll.decode(), names)
```

失败分支：`DllCharacteristics` 含 0x40 说明是较新工具链或后期加固过，固定基址假设失效，改用信息泄露 + ROP 思路。

### 6. 实战顺序：先 `strings -el`，再决定解库还是回溯

顺序很关键：先用宽字符 strings 拿版本号与 SQL，有明文就直接抄；没有明文再回到 EXE，找 `CompareString`/`lstrcmp`/`memcmp` 的调用点，向上回溯到读输入的位置。只有 EXE 时，`CompareStringW` 的第二个参数往往就是内嵌 flag 的指针，`memcmp` 的第三个参数是长度，两者一起看能直接定位校验块。判不清时才去反编译整个 PBD，避免在错误的层面上耗时间。
两条路线可以并行：SQL 里已经出现 flag 形态的常量就直接抄；只有表名列名时再转 Step 4 找比较点。
PBVM 导出被裁时，直接在 `lstrcmpW@plt` 上做交叉引用，PB 业务代码几乎不会绕开这几个 API 自己写比较。

```text
strings -el -n 6 target.exe | grep -a -E "PBVM|PowerBuilder|SELECT|UPDATE|pass" | head
objdump -d target.exe | grep -B3 -i "CompareStringW\|lstrcmpW\|memcmp"
# Ghidra 等价操作：Search > For Strings，编码选 Unicode
```

失败分支：宽字符串全空说明是 ANSI 编译（PB 9 及更早常见），改用不带 `-el` 的 `strings` 并回溯 `lstrcmpA`。

## 攻击链与解题流程

### Step 1：分辨容器形态

**目的**：确定拿到的是源码库、编译库还是纯 EXE，避免在错误层面耗时。
**命令**：`Get-ChildItem -Recurse -Include *.pbl,*.pbd,*.pbw | Select-Object FullName,Length`，再 `strings -el target.exe | Select-String "PBVM|PowerBuilder"`。
**失败分支**：两者都空时先查壳（DIE 或 PEiD），加壳产物先脱壳再回本步。

### Step 2：抽取对象清单

**目的**：拿到对象名与大小，判断哪些条目值得反编译。
**命令**：用核心知识点 1 的扫描脚本，按命中数量与后缀分布排序。
**失败分支**：名字表为空但文件明显很大，改按条目偏移 + opcode 频率猜边界。

### Step 3：读 DataWindow 与 SQL

**目的**：优先拿明文 SQL、列名、口令常量，这是最短路径。
**命令**：`strings -a target.exe | grep -a -i -E "retrieve=|update=|select .* from"`。
**失败分支**：只有语法骨架没有值，转 Step 4 在校验点抓运行时字符串。

### Step 4：回溯比较逻辑

**目的**：在只有 native code 时定位输入与期望值的比较点。
**命令**：Ghidra 中对 `CompareStringW`/`lstrcmpW`/`memcmp` 做 References，逐个看调用者。
**失败分支**：比较被内联展开时，按常量长度与循环次数特征找手写逐字节比较。

### Step 5：复现与验证

**目的**：确认还原出的逻辑与程序行为一致，而不是只对上一条字符串。
**命令**：用 Python 复刻校验，输入构造的 flag 与程序输出做对照；必要时在 x64dbg 下断复核。
**失败分支**：结果对不上时回到 Step 1 重判容器形态，常见原因是漏了外置 PBD。

## 常见变体与绕过

- 库被口令保护：先在配置、注册表或同目录 ini 里找明文口令，PBORCA 打开时可传入。
- 条目名表被裁掉：按条目偏移与 opcode 分布猜边界，再用反编译器试切。
- 走 native code 生成、无 PBD：直接进 Step 4，按 EBP 链与 `__chkstk` 定位函数边界。
- 字符串做了简单异或：在 `PB_Function*` 调用前下断，抓解密后的宽字符串。
- PB 2017+ 的 .NET target：导入表出现 `mscoree.dll`，转托管路线按 IL 反编译。
- 只给了 `.psr` 报表：报表里同样带 DataWindow 语法与列名，先解析再谈逻辑。

## 工具与脚本模板

批量 triage 发布目录，打印 PB 相关文件大小与头 16 字节，用来快速判断是源码库还是编译库：

    Get-ChildItem -Recurse -File |
      Where-Object { $_.Extension -in ".pbl",".pbd",".pbw",".srw",".sru",".srd",".psr" } |
      ForEach-Object {
        $fs = [IO.File]::OpenRead($_.FullName)
        $buf = New-Object byte[] 16
        $null = $fs.Read($buf, 0, 16)
        $fs.Close()
        "{0}`t{1}`t{2}" -f $_.FullName, $_.Length, (($buf | ForEach-Object { $_.ToString("x2") }) -join " ")
      }

`-File` 过滤掉目录、`[IO.File]::OpenRead` 避免整文件读进内存；`.pbt` 也应加进扩展名列表一起看。

抽取宽字符关键字，`-el` 表示 16 位小端，`-n 6` 过滤掉过短的噪声串，`head` 控制输出量：

    strings -el -n 6 target.exe |
      grep -a -i -E "pbvm|powerbuilder|select|update|insert|password|flag" |
      sort -u | head -40

`sort -u` 去重后长度骤降，说明关键字集中在少数几个常量池里。

检查 PE 是否真的没有 ASLR、以及导入了哪些 PBVM 入口，用来决定固定基址还是走泄露：

    python -c "import pefile,sys; pe=pefile.PE(sys.argv[1]); dc=pe.OPTIONAL_HEADER.DllCharacteristics; print('ASLR', bool(dc&0x40), 'DEP', bool(dc&0x100)); [print(e.dll.decode(), [i.name.decode() for i in e.imports if i.name][:6]) for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[])[:6]]" target.exe

`0x40` 对应 `DYNAMIC_BASE`、`0x100` 对应 `NX_COMPAT`；两者都置位时按现代 PE 处理。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `.pbl` 当加壳文件去脱 | 越脱越乱，条目全丢 | `.pbl` 是库，用 ORCA/反编译器按条目读，不要按壳处理 |
| 用默认 `strings` 找 SQL | 一条都搜不到 | PB 多为 UTF-16，必须加 `-el` 或用 `-e l` |
| 在 EXE 里找 `strcmp` | 找不到比较点 | PB 走 `lstrcmpW`/`CompareStringW`，或 PBVM 内部比较 |
| 认定老 PE 一定无 ASLR | 基址对不上、断点错位 | 以 `DllCharacteristics` 的 0x40 位为准，逐样本实测 |
| 把 `@System@` 当 PB 符号 | 函数边界全错 | `@System@` 是 Delphi 修饰名，PB 导出是 `PB_*` |
| 只反编译主窗口就下结论 | 漏掉用户对象里的校验 | 全量导出 `.sru`，按引用链找被调用的校验函数 |

## 进阶方向

- 用 ORCA 写批量导出脚本，对不同版本客户端做源码 diff，跟踪校验逻辑演进。
- 逆向 PBD 条目头格式，自建解析器，摆脱对特定版本反编译器的依赖。
- 把 DataWindow 语法抽成 AST，自动还原被 `Modify()` 拼接的 SQL 与过滤条件。
- 动态插桩 `PB_GetNextEvent`，记录事件序列，从业务流程反推隐藏功能与后门触发条件。
- 对照 PB 的 .NET target 与经典 PBVM 两条路线，建立同一业务逻辑的双实现比对。

## 参考来源

1. Appeon PowerBuilder 文档站入口（含 PowerBuilder 用户手册与 ORCA 分册）— https://docs.appeon.com/ — 访问于 2026-12-10
2. Appeon PowerBuilder 产品页（版本沿革与 PBVM 说明）— https://www.appeon.com/products/powerbuilder — 访问于 2026-12-10
3. PowerBuilder（Wikipedia，背景与版本历史）— https://en.wikipedia.org/wiki/PowerBuilder — 访问于 2026-12-10
4. Ghidra（NSA 反汇编/反编译框架）— https://github.com/NationalSecurityAgency/ghidra — 访问于 2026-12-10
5. Microsoft PE 格式规范（DllCharacteristics 与导入表定义）— https://learn.microsoft.com/en-us/windows/win32/debug/pe-format — 访问于 2026-12-10
6. CompareStringW 函数参考（比较点回溯的落脚 API）— https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-comparestringw — 访问于 2026-12-10
