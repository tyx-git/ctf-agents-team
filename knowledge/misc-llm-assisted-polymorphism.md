---
title: "CTF Misc - LLM 辅助多态与聚类检测"
categories: ["misc"]
topics: ["语义等价改写", "多态样本聚类", "编译产物指纹", "代码风格指纹", "母本推断"]
signals: ["同族样本的 Rich header 完全一致但 .text 哈希差异极大", "注释语言与标识符语言不一致或带有 LLM 口吻", "同一二进制内命名风格出现断层", "导入表顺序偏离链接器默认顺序", "变体间 SSDEEP 或 TLSH 距离落在同族区间而节表差异很大", "PDB 路径与 TimeDateStamp 时间线互相矛盾", "字符串长度分布高度模板化", "编译器版本横幅与代码使用的语言特性不匹配"]
load_when: "遇到一批行为相同但字节差异很大的样本，需要判断是否同源、是否由 LLM 批量改写，或要设计/反推多态免杀题时加载本文。"
---

# CTF Misc - LLM 辅助多态与聚类检测

> **适用版本**：Windows 10 20H1–11 25H2 的 PE32/PE32+ 样本；LLM 侧覆盖 2023–2026 的通用代码模型与本地量化模型
> **最后更新**：2026-12-14
> **覆盖**：源码级语义等价改写、编译产物常量指纹、结构与风格聚类、母本推断，以及面向 YARA/EDR 的检测设计
> **参考**：2025–2026 年 arXiv 预印本、VB2026 议题摘要、PE/COFF 规范、BinDiff/Diaphora 类工具文档
> **边界**：`knowledge/pwn-polymorphic-engine.md` 讲利用侧的编码器与加密 stub 多态、shellcode 变形，本文讲源码级 LLM 改写、编译产物聚类与归因，两者不共享工具链。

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

多态样本的题面通常给一批二进制，要求回答「是不是同一份源码」「哪个是母本」「为什么 AV 结果不一致」。判读顺序固定：先常量层、再结构层、最后行为层；任何一层单独下结论都会翻车。

| 可观察信号 | 落地对象 | 判读 |
|---|---|---|
| 所有变体的 `Rich` 区块里 `(ProductId, Build)` 对完全相同 | 偏移 0x80 附近的 `DanS` … `Rich` 区块 | 同一 MSVC 工具链批量链接，源码改写不会改动该常量 |
| `.text` 哈希两两不同，但 `.rdata` 字符串集合高度重合 | 节表与字符串表 | 源码级改写只动代码，模板字符串被保留 |
| 注释是英文、标识符是拼音或反之 | 反编译视图、`.pdb` 路径 | LLM 改写时把注释也重写，但没同步语言 |
| 注释出现 `This function ...`、`Note that ...`、Markdown 残留 | 反编译视图 | 生成式模型的解释性口吻，人工代码很少这样写 |
| 同一文件内 `snake_case`、`camelCase`、`PascalCase` 混用 | 导出表、符号表 | 整段函数被替换，命名风格没有统一 |
| 导入表顺序与链接器默认顺序不符，但函数体高度同质 | `.idata` 与函数体 | 手工重排导入表以改变字节特征，代码却来自同一模板 |
| 变体间 SSDEEP/TLSH 落在同族区间，节表布局却差异很大 | 全文件 fuzzy 哈希 | 源码级改写 + 不同编译选项，而不是二进制 patch |
| PDB 路径仍是 `C:\Users\<名>\source\repos\...`，但 `TimeDateStamp` 为 0 或与文件 mtime 矛盾 | 调试目录与 COFF 头 | `/Brepro` 或手工清零时间戳，构建环境未清理 |
| 字符串长度集中在 40–70 字符且语法完整 | `.rdata` 字符串 | LLM 生成的日志/错误消息模板化明显 |
| 编译器版本横幅与所用特性不匹配 | `.comment`、Go buildinfo、Rust panic 路径 | 工具链被替换或元数据被污染，属于归因干扰 |

补充两条现场经验：

1. **星形结构**比「两两都像」更能说明批量生成。取近重复哈希做候选对，若图里出现一个中心节点连出 N 条边，基本可判定母本 + 变体。
2. **AV 结果不一致**不是族别证据。同一份源码换编译选项、换加壳、换签名，检出率就会变；要用行为与常量两层交叉，不要用「几个引擎报」当分类器。

## 核心知识点

这一节只讲可复现的机制。所有阈值都是经验值，落到具体题目时要用本地语料重新校准，并以工具文档与实测为准。

### 多态的三层：源码级、中间表示级、二进制级

| 层级 | 典型手段 | 改变什么 | 不改变什么 |
|---|---|---|---|
| 源码级 | LLM 语义等价改写、模板替换、函数拆分 | 标识符、控制流写法、注释、日志字符串 | 编译器常量、导入表语义、整体行为 |
| 中间表示级 | LLVM pass、OLLVM 控制流扁平化、不透明谓词 | CFG 形状、基本块数量 | 源码风格、字符串内容 |
| 二进制级 | 加壳、stub、指令替换、节表重排 | 字节分布、熵、节名 | 运行时 API 序列、网络行为 |

「语义等价」在工程上只能定义成**可观测等价**：给定同一组输入，stdout、退出码、文件系统副作用、网络请求序列一致，且时序偏差在阈值内。LLM 改写最容易破坏的正是这四项里的后两项——它会把错误处理提前、把 `fopen` 和 `fwrite` 的顺序调换、把阻塞读改成带超时的读，编译能过，行为已经变了。

成本模型也要算清楚：一个变体的成本约为「提示词 + 生成 + 编译 + 差分测试 + 人工抽检」。2025 年之后的本地小模型让生成侧接近零成本，瓶颈转移到编译与验证；这解释了为什么真实样本的变体数量上去了，但错误处理风格反而更一致——同一条流水线产的。

### LLM 改写的可控维度与必然残留

LLM 能稳定改动的维度：

- 标识符命名与注释（几乎 100% 可变）
- 等价控制流（`for` ↔ `while`、递归 ↔ 迭代、`switch` ↔ 跳转表）
- 字符串构造方式（拼接、分段、栈上还原）
- 死代码与冗余校验的增删
- 错误消息与日志模板

LLM 改不动或很难改动的残留：

- **链接器写入的常量**：MSVC 的 `Rich` 区块由 `link.exe` 生成，结构是 `DanS` + 3 个 0 DWORD + 若干 `(comp.id, count)` 对，整体与一个 4 字节 key 异或，末尾是 `Rich` + key；`comp.id = (ProductId << 16) | Build`。源码怎么改都不影响它。
- **可选头链接器版本**：`MajorLinkerVersion` / `MinorLinkerVersion` 直接暴露 VS 版本代际。
- **PDB 路径与 GUID**：路径来自编译机目录结构，GUID 每次链接都变，但 `/PDBALTPATH` 可以只改显示路径不改 GUID。
- **工具链专属字符串**：GCC 的 `.comment` 里有 `GCC: (Ubuntu 13.2.0-...)`；Go 二进制有 `\xff Go buildinf:` 段；Rust 二进制常保留 `rustc` 版本与 panic 发生处的源码绝对路径。
- **异常与栈帧布局**：`/GS`、`/guard:cf`、`/EHsc` 决定的 `.pdata`、`.xdata`、cookie 位置，随编译选项成簇。
- **导入表语义**：`CreateFileW` 换成 `NtCreateFile` 属于 API 等价替换，会改变导入表，但运行时行为序列仍可对齐。

因此「聚类」的正确起点不是字节相似度，而是**构建相似度**：先把样本按工具链常量分簇，再在簇内看结构差异。

### 语义等价性的自检闭环

改写器必须自带差分测试，否则变体只是「能编译的另一个程序」。一个可用的闭环：

1. 固定输入语料（覆盖正常路径、边界、错误路径各若干条）。
2. 在隔离环境执行原版与变体，采集 stdout、stderr、退出码、打开的文件、发起的连接。
3. 归一化后比较：路径替换成占位符、时间戳剔除、端口归一。
4. 系统调用序列用编辑距离比较，阈值按语料校准；覆盖率差值超过 5% 视为可疑。
5. 任何一项不一致，变体退回重写，不允许「人工确认没问题」跳过。

失败模式很集中：LLM 倾向于把「未检查返回值」改成「检查并返回错误」，这在功能上更正确，却让变体在错误路径上的行为与原版不同；反过来，它也会把 `if (len > 0)` 简化成 `if (len)`，在负数输入上引入差异。CTF 题里如果要求「行为等价」，这类差异就是埋点。

### 聚类：从字节相似转向构建相似

特征分三层，可靠性依次上升：

| 层 | 特征 | 工具 | 抗改写能力 |
|---|---|---|---|
| 常量层 | Rich 对、链接器版本、`.comment`、buildinfo、PDB 路径 | pefile、LIEF、DIE、`dumpbin /headers` | 强（源码改写不动） |
| 结构层 | 函数级哈希、CFG 度分布、调用图、节熵 | Diaphora、BinDiff、Ghidra Version Tracking、radiff2 | 中（编译选项会扰动） |
| 行为层 | API 序列 n-gram、文件/网络访问顺序、注册表路径集合 | Procmon、ETW、capa、沙箱报告 | 强（换语言也保留） |

模糊哈希只用于**候选对生成**，不用于定论。经验阈值：SSDEEP 相似度 ≥ 50、TLSH 距离 ≤ 30 视为同族候选；加壳或高熵样本上这两个数会直接失真，必须先脱壳或用节级特征。集合相似度用 MinHash + Jaccard 更稳，函数图用 Weisfeiler-Lehman 核或图嵌入，最后人工看 10 对样本确认。

### 风格指纹：LLM 留下的笔迹

风格特征单独证据力弱，但和常量层联合时很好用。可量化的几项：

- **命名熵**：统计标识符字符分布与长度分布，LLM 偏好 `data`、`result`、`temp`、`handle`、`buffer` 这类高频词。
- **注释密度与语气**：解释「为什么」的注释比例、是否出现第二人称、是否有 Markdown 标记残留。
- **错误处理模板**：统一 `if (!ok) { log("Failed to ..."); return -1; }` 的比例。
- **过度防御**：每个入参都做长度/空指针检查，人工代码通常只查关键路径。
- **注释与代码不一致**：注释描述的行为和函数体不符，是模型「续写」而非「理解」的典型痕迹。

做归因时把这些特征做成 bag-of-words，算样本间余弦距离，再与常量簇交叉。注意：风格可以被提示词约束掉，所以「风格像人写的」不能反证「不是 LLM 生成」。

### 时效性：当前版本窗口与失效分层

| 状态 | 判断 | 时间/版本锚点 |
|---|---|---|
| 仍然成立 | 工具链常量聚类：`Rich`、链接器版本、`.comment`、Go buildinfo 在 PE/COFF 与各语言运行时里稳定存在 | 2023–2026，PE/COFF 规范未变 |
| 仍然成立 | 源码级改写不改变运行时 API 语义，行为聚类仍能跨语言对齐 | 2023–2026，EDR 普遍转向行为面 |
| 条件可用 | LLM 批量生成变体：半自动流水线已可跑通，但编译与差分验证仍是瓶颈 | 2025-07，LLMalMorph 预印本给出可行性框架 |
| 条件可用 | 本地小模型改写：成本低，但风格更趋同，反而更容易被风格指纹聚在一起 | 2026-11，VB2026 议题讨论本地 LLM 打破相似度归因假设 |
| 窗口收窄 | 单纯改字符串/重命名：对静态特征有效，对聚类几乎无效 | 2023 年后 YARA 语义规则与行为检测普及 |
| 窗口收窄 | 只改时间戳与 PDB 路径：`/Brepro` 让时间戳变成哈希，但 `Rich` 与链接器版本仍在 | 2024–2026 样本里仍常见此误判 |
| 已失效 | 「一变体一加密器」式的老式多态：每样本独立 stub，但函数图与 API 序列仍同族 | 2010 年代手法，今天只能骗过单串特征 |
| 仅历史题 | 用 UPX 加壳当作「多态」：脱壳后哈希即还原 | 2020 年前的教学题常见 |

结论：2026 年做多态，收益最高的不是「让字节不同」，而是「让构建常量与行为同时不同」；只做前者会在聚类题里被一眼看穿。

## 攻击链与解题流程

CTF 里的「多态题」有两种视角：出题方要造出「看起来不同、实际同源」的变体；解题方要从一堆样本里还原血缘。下面按解题方写，出题方反向执行即可。

### Step 1：语料分层与工具链常量对齐

**目的**：不执行样本，先按构建环境分簇，把「同一次链接」和「同一份源码」分开。

**命令**：

```powershell
Get-ChildItem .\samples\*.exe | ForEach-Object {
  $b = [IO.File]::ReadAllBytes($_.FullName)
  $e = [BitConverter]::ToUInt32($b, 0x3C)
  [pscustomobject]@{
    Name   = $_.Name
    Size   = $_.Length
    e_lfanew = ('0x{0:X}' -f $e)
    Sha256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
  }
} | Format-Table -AutoSize
```

**判读**：同一簇内 `Rich` 的 `(ProductId, Build)` 与链接器版本一致，`.text` 哈希却分散，说明是源码级批量改写而不是二进制 patch。

**失败分支**：`dumpbin` 不在 PATH 时 PowerShell 报 `'dumpbin' 不是内部或外部命令`，改用 `llvm-readobj --file-headers` 或 pefile；文件被截断时 pefile 抛 `PEFormatError: Invalid e_lfanew value`，先 `Get-FileHash` 加 `Format-Hex -Count 64` 确认 MZ 头。

### Step 2：结构特征与近重复候选

**目的**：生成候选对，避免拿 O(n²) 的全量反编译做起点。

**命令**：

```powershell
ssdeep -r -s .\samples > .\ssdeep.txt
python -c "import tlsh,pathlib; [print(p.name, tlsh.hash(p.read_bytes())) for p in pathlib.Path('samples').glob('*.exe')]" > .\tlsh.txt
```

**判读**：SSDEEP 相似度 ≥ 50 或 TLSH 距离 ≤ 30 的对进入下一步；全部距离都很大时，先查壳再重算。

**失败分支**：文件小于 50 字节时 TLSH 返回空串，`tlsh.diff` 无法比较，改用 sdhash；样本加壳导致熵饱和时，模糊哈希会把同族判成异族，先 `DIE` 查壳、脱壳后再算。

### Step 3：差分执行验证可观测等价

**目的**：确认变体是「语义等价改写」而不是「另一个程序」，同时暴露 LLM 常犯的边界错误。

**命令**：

```powershell
Get-ChildItem .\samples\*.exe | ForEach-Object {
  $out = "$($_.BaseName).out"; $err = "$($_.BaseName).err"
  $p = Start-Process -FilePath $_.FullName -ArgumentList '--selftest' -PassThru -Wait `
       -RedirectStandardOutput $out -RedirectStandardError $err
  '{0} exit=0x{1:X8}' -f $_.Name, $p.ExitCode
}
```

**判读**：退出码、stdout 归一化哈希、打开的文件集合三者一致才算等价；任一不一致就定位到函数级。

**失败分支**：退出码 `0xC0000135`（STATUS_DLL_NOT_FOUND）说明缺依赖，不是语义差异；`0xC0000005` 出现在变体上通常是 LLM 改坏了指针判断；30 秒未退出按 `TIMEOUT` 记录，多数是改写引入的死循环；`Access is denied (5)` 需要降权或改 ACL 后重跑。

### Step 4：母本推断与血缘图

**目的**：从候选对里找出中心节点，回答「谁是母本」「有几个源」。

**命令**：

```python
import itertools, pathlib, tlsh
files = sorted(pathlib.Path("samples").glob("*.exe"))
h = {p.name: tlsh.hash(p.read_bytes()) for p in files}
for a, b in itertools.combinations(h, 2):
    d = tlsh.diff(h[a], h[b]) if h[a] and h[b] else -1
    print(f"{d:5d}  {a}  {b}")
```

**判读**：把距离矩阵按阈值二值化后看连通分量；一个分量内度数最高的节点是母本候选，出现两个高中心说明有两个源。

**失败分支**：距离矩阵分成两簇且簇间距离接近阈值，说明存在两个母本或两种编译选项，不要强行合并；样本数少于 5 时中心性没有统计意义；空文件与哈希全 0 的样本先剔除。

### Step 5：检测规则与结论输出

**目的**：把聚类结论落成可复核的规则，并验证规则没有退化成「只命中工具链」。

**命令**：

```powershell
yara -r .\rules.yar .\samples
yara -s -r .\rules.yar .\samples | Select-String '0x' | Select-Object -First 20
```

**判读**：规则若在所有变体上都命中同一偏移的 `DanS`，说明它只是在认工具链，必须加入行为/字符串联合条件。

**失败分支**：`error: syntax error, unexpected '}'` 多为字符串转义问题；规则命中率 100% 但误报大量正常软件，回到 Step 1 把常量条件换成「常量 + 模板字符串 + 导入表组合」。

## 常见变体与绕过

1. **仅重命名与注释重写**：字节差异大，常量层完全不动；检测上 SSDEEP 会给出中等相似度，聚类仍同族。
2. **字符串分段与栈上还原**：对静态字符串规则有效；检测上要看 `.rdata` 的构造序列与解码循环，而不是最终明文。
3. **等价控制流替换**：`for`→`while`、递归→迭代，CFG 形状变化；检测上函数级哈希仍能匹配，因为基本块语义没变。
4. **API 等价替换**：`CreateFileW`→`NtCreateFile`、`WinExec`→`ShellExecuteEx`；检测上导入表变了但行为序列不变，行为聚类照旧。
5. **编译选项变异**：`/O1` 与 `/O2`、`/GL` 开关制造不同布局；检测上链接器版本与 `Rich` 仍指向同一工具链。
6. **换语言重写**：C→Rust/Go/Nim，常量层整体换掉；检测上要靠行为层与字符串模板，跨语言时 TLSH 基本失效。
7. **多级加壳/stub 多态**：每个样本独立 stub；检测上先脱壳再聚类，否则熵饱和会让所有距离都变大。
8. **元数据污染**：伪造 PDB 路径、公司名、时间戳，制造不同来源的假象；检测上交叉 `Rich` 与 `.pdata` 布局即可拆穿。
9. **注释投毒**：写入与行为不符的注释，诱导分析者误判；检测上以反编译伪代码为准，不采信注释。
10. **协议层多态**：同一 C2 换序列化格式（JSON/Protobuf/自定义）；检测上落到网络行为与配置解析函数，不落到字符串。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| pefile | 解析 PE 头、节表、调试目录、Rich 区块 | 纯 Python，适合批量 |
| LIEF | 跨平台 PE/ELF/Mach-O 解析与改写 | 改写能力慎用，取证用只读接口 |
| Detect It Easy | 查壳、编译器识别、熵视图 | 先查壳再算模糊哈希 |
| `dumpbin /headers` | 官方 COFF/可选头/调试目录 | 需 VS 开发者环境 |
| `llvm-readobj` | 跨平台读 COFF，输出稳定 | 适合脚本化 |
| radare2 / rizin | 函数切分、`/x` 搜索、`radiff2` 对比 | 版本差异大，参数以 `--help` 为准 |
| Ghidra + Version Tracking | 函数级匹配与相似度 | 适合人工复核候选对 |
| Diaphora | IDA 的函数级 diff | 需要 IDA，输出可导出 |
| BinDiff | 函数匹配与调用图对比 | 商用，Google 提供研究版 |
| ssdeep | 上下文触发分段哈希 | 只做候选对 |
| TLSH | 局部敏感哈希，距离可比 | 短文件失效 |
| YARA | 常量/字符串/结构规则 | 规则要联合行为条件 |
| capa | 能力识别（ATT&CK 映射） | 适合快速给样本定性 |
| MinHash（datasketch） | 集合相似度与聚类 | 对字符串集合稳定 |

只读脚本：抽取工具链常量与基础统计，不执行样本、不写样本目录。

```python
# triage_toolchain.py —— 只读：输出 PE 的工具链常量与规模特征（CSV）
import csv, hashlib, sys
from pathlib import Path

def rich_pairs(data: bytes):
    i = data.find(b"Rich")
    if i < 0 or i + 8 > len(data):
        return []
    key = int.from_bytes(data[i + 4:i + 8], "little")
    dans = (0x536E6144 ^ key).to_bytes(4, "little")
    j = data.rfind(dans, 0, i)
    if j < 0:
        return []
    out, p = [], j + 16
    while p + 8 <= i:
        comp = int.from_bytes(data[p:p + 4], "little") ^ key
        cnt = int.from_bytes(data[p + 4:p + 8], "little") ^ key
        out.append((comp >> 16, comp & 0xFFFF, cnt))
        p += 8
    return out

rows = []
for path in sorted(Path(sys.argv[1]).glob("*.exe")):
    data = path.read_bytes()
    pe_off = int.from_bytes(data[0x3C:0x40], "little") if len(data) > 0x40 else 0
    machine = int.from_bytes(data[pe_off + 4:pe_off + 6], "little") if pe_off else 0
    ts = int.from_bytes(data[pe_off + 8:pe_off + 12], "little") if pe_off else 0
    rows.append({
        "name": path.name,
        "sha256": hashlib.sha256(data).hexdigest()[:16],
        "machine": hex(machine),
        "timestamp": ts,
        "rich": ";".join(f"{p}.{b}x{c}" for p, b, c in rich_pairs(data)),
    })

with open("toolchain.csv", "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=["name", "sha256", "machine", "timestamp", "rich"])
    w.writeheader()
    w.writerows(rows)
print(f"wrote {len(rows)} rows")
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 认为改了字符串就换了家族 | 常量层与函数图没变 | 比对 `Rich` 与函数级哈希，看是否仍同簇 |
| TLSH 距离普遍很大，判定为不同族 | 样本加壳或压缩，熵饱和 | 先 `DIE` 查壳并脱壳，再重算模糊哈希 |
| 所有变体判为同族，但行为不同 | 只做了结构聚类，没做差分执行 | 用固定输入跑退出码与文件访问集合 |
| 时间戳为 0 就认定手工篡改 | 链接器 `/Brepro` 会写入哈希 | 看 `Rich` 是否仍在、PDB 是否可复现 |
| PDB GUID 相同就认定同一次链接 | GUID 受 `/PDBALTPATH` 与重链接影响 | 交叉 `TimeDateStamp`、`.text` 哈希与函数图 |
| YARA 规则命中率 100% | 规则只写了编译器横幅 | `yara -s` 看命中偏移是否集中在 `DanS` |
| 变体功能正常但静态检出率不同 | 行为等价不等于行为特征消失 | 用 Procmon/ETW 对照 API 序列 |
| 变体差异只在 `.rdata` | 字符串表重排，不是源码改写 | 看函数级哈希与基本块数量 |
| 反编译看到大量「为什么」注释 | LLM 生成痕迹，但注释可能投毒 | 以伪代码行为为准，注释只作旁证 |
| 换语言后模糊哈希全部失效 | 工具链常量整体改变 | 改用行为序列与字符串模板聚类 |

## 进阶方向

1. 用本地 7B–14B 模型跑通「改写→编译→差分」闭环，统计每个变体的真实成本与失败率。
2. 用 BinDiff 的函数匹配结果构建谱系树，对比 TLSH 连通分量，量化两种方法的召回差异。
3. 把 CFG 转成图嵌入（WL 核或 GNN），与 MinHash 字符串集合做早期融合，测聚类纯度。
4. 做污染实验：给样本注入假 PDB、假公司名、假时间戳，测常量层聚类的鲁棒性边界。
5. 测风格指纹的 AUC：让模型显式模仿某团队风格，看还能不能分出来。
6. 复现 VB2026 议题里的「血统追踪」思路，比较本地模型与云端模型生成的样本在聚类上的差异。

## 参考来源

- [LLMalMorph: On The Feasibility of Generating Variant Malware using Large-Language-Models](https://arxiv.org/abs/2507.09411)（访问于 2026-12-14）
- [The Infinite Mutation Engine? Measuring Polymorphism in LLM-Generated Offensive Code](https://arxiv.org/pdf/2605.03619v1)（访问于 2026-12-14）
- [Tracing the bloodline of LLM-driven polymorphic malware: do GHOSTs leave footprints?](https://virusbulletin.com/conference/vb2026/abstracts/tracing-bloodline-llm-driven-polymorphic-malware-do-ghosts-leave-footprints)（访问于 2026-12-14）
- [MITRE ATT&CK T1027: Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)（访问于 2026-12-14）
- [Microsoft PE Format Specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)（访问于 2026-12-14）
- [pefile documentation](https://github.com/erocarrera/pefile)（访问于 2026-12-14）
- [ssdeep project](https://ssdeep-project.github.io/ssdeep/)（访问于 2026-12-14）
- [Trend Micro TLSH](https://github.com/trendmicro/tlsh)（访问于 2026-12-14）
- [Diaphora](https://github.com/joxeankoret/diaphora)（访问于 2026-12-14）
