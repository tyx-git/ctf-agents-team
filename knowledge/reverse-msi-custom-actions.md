---
title: "CTF Reverse - MSI 安装包与自定义动作"
categories: ["reverse"]
topics:
  - "MSI 的 OLE 复合文档与表流结构"
  - "CustomAction 与 InstallExecuteSequence 导表"
  - "自定义动作类型与延迟执行语义"
  - "Binary/Media 流中的载荷提取"
  - "提权安装面与签名校验"
signals:
  - "文件头为 D0 CF 11 E0 A1 B1 1A E1"
  - "OLE 流中出现 _Tables/_Columns/Property 等表名"
  - "msiinfo tables 列出 CustomAction 与 Binary"
  - "7z l 显示 .cab 或 Binary.* 流"
  - "msiexec 日志出现 CustomActionData 或 Return value 3"
  - "signtool verify 报签名无效或 MsiDigitalSignatureEx 缺失"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - MSI 安装包与自定义动作

> **适用版本**：Windows Installer 2.0–5.0（msiexec 5.0 起支持 Windows 7–11）；msitools 0.100+ 可在 Linux 上导表
> **最后更新**：2026-12-13
> **覆盖**：OLE 容器识别、表流导表、自定义动作类型、载荷提取、延迟执行提权、签名与 Transform
> **参考**：Microsoft Windows Installer 文档、msitools、WiX dark、lessmsi、olefile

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

MSI 不是普通压缩包，而是 OLE 复合文档（CFBF）里塞了一堆数据库表；「解包」这个词对 MSI 有两层含义：导出文件（CAB 内的载荷）和导出数据库（表里的动作定义）。CTF 里 flag 校验通常在某个 Type 1/2 的自定义动作里，也就是 Binary 表里的一个 PE。

**判据（看到 X 说明 Y）**

- 文件头 8 字节为 `D0 CF 11 E0 A1 B1 1A E1`，说明是 OLE 复合文档，MSI/MST/MSP 都长这样，先按扩展名与流名区分。
- 用 `olefile` 列流时看到 `_Tables`、`_Columns`、`_Streams`，说明内部是 Windows Installer 数据库，不是 Office 文档。
- `msiinfo tables pkg.msi` 列出 `CustomAction`、`InstallExecuteSequence`、`Binary`、`Media`，说明该包带自定义动作，是分析重点。
- `7z l pkg.msi` 只列出 `.cab` 与少量文件、没有业务 DLL，说明载荷在 CAB 里，需要先导 `Media` 表再解 CAB。
- `CustomAction` 表里 `Type` 为 1 或 2 且 `Source` 指向 Binary 表项名，说明动作载荷直接内嵌在 MSI 里，可直接导出成 PE 分析。
- `Type` 为 5 或 6，说明载荷是 JScript/VBScript 脚本，`Target` 是入口函数名（如 `VBScript` 存根），脚本明文就在 Binary 流里。
- `Type` 数值 ≥ 64 的倍数（如 65、1025），说明加了「延迟执行/回滚/提交」修饰，动作在提权上下文里跑，是可利用的提权面。
- `InstallExecuteSequence` 里动作序号落在 `InstallInitialize` 与 `InstallFinalize` 之间，说明是标准 deferred 阶段，早于文件落地或晚于回滚。
- `signtool verify /pa pkg.msi` 报 `SignTool Error: No signature found` 或哈希不匹配，说明包被改过或本身未签名，重打包前要决定是否补签。
- 看到 `MsiDigitalSignatureEx` 或 `DigitalSignature` 流，说明含 Authenticode 签名，改动任意表都会让签名失效。
- 看到 `.mst` 文件或 `TRANSFORMS=` 参数，说明有转换包叠加，实际行为是「基础包 + 转换」合并后的结果，必须一起分析。

**决策（看到 X → 下一步）**

- 确认是 MSI → 第一件事是 `msiinfo tables` 全表清单，而不是直接 `7z x`，否则会漏掉动作定义。
- 有 `CustomAction` 表 → 立即 `msiinfo export pkg.msi CustomAction`，按 `Type` 分类，优先看 1/2/5/6。
- 有 `Binary` 表 → 导 `_Streams` 或直接枚举 `Binary.*` 流，把每个流落盘后用 `file` 判类型。
- 只有 CAB → 导 `Media` 表拿 Cabinet 名，`msiinfo cat` 出 cab 后 `cabextract`，再对解出的 PE 做逆向。
- `Type` 带 +64 → 注意该动作在 `InstallExecuteSequence` 的序号必须晚于 `InstallInitialize`，调试时要挂 `msiexec` 的 service 进程。
- 需要动态观察 → `msiexec /i pkg.msi /l*v log.txt`，日志里能直接看到动作名、返回值与 `CustomActionData`。
- 需要绕过安装 → `msiexec /a pkg.msi /qb TARGETDIR=C:\out` 做管理安装，只解文件不执行大多数动作。
- 需要改包 → 先确认签名要求：无签名可直接用 Orca/msiinfo 改；有签名则改完必须重签或目标机器关闭校验。

**补测清单（按序执行，命中即止）**

1. `file` + `xxd -l 16` 确认 CFBF magic，排除 zip/PE 误判。
2. `python3 -c "import olefile;print(olefile.OleFileIO('pkg.msi').listdir())"` 看顶层流。
3. `msiinfo tables pkg.msi`，确认是否存在 `CustomAction`/`Binary`/`Media`。
4. `msiinfo export pkg.msi CustomAction` 与 `InstallExecuteSequence`，落盘保存。
5. `msiinfo export pkg.msi Binary` 或枚举 `Binary.*` 流，逐个 `file` 判类型。
6. `7z l pkg.msi` 与 `msiextract -C out pkg.msi`，对比数据库视图与文件视图。
7. `signtool verify /pa pkg.msi`（或 Linux 上 `osslsigncode verify`），记录签名状态。

## 核心知识点

### OLE 容器与 MSI 数据库布局

- MSI/MST/MSP 都是 CFBF（Compound File Binary Format）文档，头部 512 字节含扇区大小（通常 512 或 4096）、FAT 扇区数、目录起始扇区。
- 内部流分两类：系统流（`\x05SummaryInformation`、`\x05DocumentSummaryInformation`）与数据库流（表名、`_Tables`、`_Columns`、`_Streams`）。
- `_Tables` 记录所有表名，`_Columns` 记录每张表的列名、类型（`s` 字符串 / `i` 整数 / `v` 流引用 / `l` 本地化字符串）与列号。
- 每张表本体是一个同名流，格式为「列数（uint32）+ 行记录」；字符串列为 2 字节长度 + 字节，整数列为 2 字节且高位标志区分空值。
- `_Streams` 表把「流名」映射到 OLE 流，`Binary` 表的 `Data` 列就是引用，实际数据在名为 `Binary.<Name>` 的流里。
- `Property` 表存安装属性（`ProductCode`、`UpgradeCode`、`ProductVersion`、`Manufacturer`），是判断样本来源的第一手信息。
- `SummaryInformation` 的 `Template` 字段会写平台与语言（如 `Intel;1033`），`Author`/`Comments` 常残留构建机信息。
- CFBF 的 mini-stream 阈值是 4096 字节，小于它的流存在 mini FAT 里，手工解析时容易漏；用 `olefile` 可避免这个坑。

```bash
file target.msi && xxd -l 16 target.msi
python3 - <<'PY'
import olefile
o = olefile.OleFileIO("target.msi")
for s in sorted(o.listdir()):
    print("/".join(s), o.get_size(s))
PY
```

### CustomAction 表与动作类型

- `CustomAction` 列：`Action`（唯一名，被序列表引用）、`Type`（数值编码）、`Source`（Binary 表项名 / 目录 / 属性）、`Target`（入口点 / 命令行 / 脚本内容）、`ExtendedType`（少见）。
- 基础类型：1 = 调用 Binary 表里的 DLL 导出函数；2 = 运行 Binary 表里的 EXE；3 = 调用已安装文件中的 DLL；5 = 运行 Binary 表里的 JScript；6 = 运行 Binary 表里的 VBScript；51 = 设置属性（常用于给 deferred 动作传 `CustomActionData`）。
- 修饰位：`+64` 表示延迟执行（deferred），`+128` 表示回滚动作，`+256` 表示提交动作；三者可组合，所以看到 65/129/321 都属于「1 的变体」。
- 延迟动作的 `Target` 里不能直接用属性，必须由前一个 Type 51 动作写 `CustomActionData`，动作内部再读同名属性。
- 立即动作在用户上下文执行，延迟动作在 `msiexec` 服务上下文（LocalSystem）执行，这是提权语义的根源。
- `Type 1` 的 `Target` 是导出函数名，DLL 必须导出 `__stdcall` 且签名形如 `UINT __stdcall f(MSIHANDLE)`。
- `Type 2` 的 `Target` 是命令行，`Source` 是 Binary 项名；EXE 从临时目录解出后执行，父进程是 `msiexec.exe`。
- `Type 5/6` 的脚本内容位于 `Binary` 流，`Target` 是入口函数名（通常是 `VBScript` 或 `JScript` 存根），脚本里可直接 `Session.Property("...")`。
- `Type 51` 只写属性不执行代码，但它是判断「数据从哪来」的关键：`CustomActionData` 的内容往往就是 flag 校验的输入。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 找内嵌 PE | Type=1/2，Source 在 Binary 表 | 导出对应 `Binary.*` 流，`file` 确认 |
| 找脚本 | Type=5/6 | 导出流直接读源码 |
| 找提权点 | Type 加 64 | 检查序号与 `CustomActionData` |
| 找输入来源 | Type=51 写 `CustomActionData` | 反查属性赋值链 |
| 找执行时机 | InstallExecuteSequence 的 Sequence | 与 `InstallInitialize`/`InstallFinalize` 比较 |

```bash
msiinfo export target.msi CustomAction
msiinfo export target.msi InstallExecuteSequence
msiinfo export target.msi Binary | head -40
```

### InstallExecuteSequence 与执行顺序

- 列：`Action`、`Condition`、`Sequence`；`Sequence` 为 0 或空表示不在该阶段执行，负数序列用于「先于 InstallFinalize」的特殊位置。
- 标准锚点：`InstallInitialize`（约 1500）、`ProcessComponents`（约 1600）、`InstallFiles`（约 4000）、`InstallFinalize`（约 6600），deferred 动作必须排在 1500 与 6600 之间。
- 立即动作（immediate）按序号立刻执行；延迟动作只是把记录写进脚本，等 `InstallExecuteSequence` 到 `InstallFinalize` 前统一回放。
- 回滚动作（+128）只在失败时执行，常用于清理；提交动作（+256）在成功提交后执行，是「持久化」位置。
- `Condition` 支持 `NOT Installed`、`VersionNT >= 601`、`REMOVE="ALL"` 等表达式，很多「只在首次安装触发」的逻辑靠它实现。
- 顺序表还可能放在 `AdminExecuteSequence`、`AdvtExecuteSequence`、`InstallUISequence` 中，UI 阶段也能跑立即动作。
- 一个动作可同时出现在多个序列表里，分析时必须合并看，否则会误判「这个动作没被执行」。
- 序列表里的 `Action` 若在 `CustomAction` 表中不存在，安装会在校验阶段报错，这也是「改包后装不上」的常见原因。

```bash
# 按序号排序看谁先跑
msiinfo export target.msi InstallExecuteSequence | sort -t$'\t' -k3 -n | head -30
```

### Binary / Media 流与载荷提取

- `Binary` 表两列：`Name`（被 `CustomAction.Source` 引用）、`Data`（流引用），实际流名是 `Binary.<Name>`。
- 流里的内容可以是 DLL、EXE、脚本文本、甚至加密后的 blob，`file` 判不出时先看头部 magic 与熵。
- `Media` 表列：`DiskId`、`LastSequence`、`Cabinet`；`Cabinet` 若是 `#cabname.cab` 形式，说明 CAB 嵌在 MSI 里，流名去掉 `#`。
- 内嵌 CAB 用 `msiinfo cat target.msi cabname.cab > files.cab` 导出，再 `cabextract files.cab`；外置 CAB 直接按 `Media` 里的路径找。
- 有的包把 CAB 拆成多卷（`#data1.cab`、`#data2.cab`），`LastSequence` 决定每个文件属于哪卷。
- `7z x target.msi -oout` 能直接解出 CAB 与部分文件，但不会展开数据库，也无法拿到 `Binary` 流。
- `msiextract -C out target.msi`（msitools）按安装布局解文件，适合快速拿到业务 DLL 而不管动作。
- 提取出的 DLL 若导出名是 `__stdcall` 的 `UINT f(MSIHANDLE)`，基本可确认是自定义动作；`MSIHANDLE` 是会话句柄，可用于读属性。

```bash
# 导出 Binary 表所有流（以 msiinfo 的流名列表为准）
for name in $(msiinfo streams target.msi | grep '^Binary\.' ); do
  msiinfo cat target.msi "$name" > "extract_${name}"
done
file extract_Binary.*
```

### 提权语义与可观测行为

- 延迟动作以 `LocalSystem` 运行，若动作内部按 `Target` 里的路径加载 DLL/EXE 且路径可写，就形成「本地提权」面。
- Type 1/2 的载荷会先解到 `%TEMP%` 下的随机目录，再执行；该目录权限取决于安装上下文。
- `CustomActionData` 是延迟动作唯一的输入通道，若其中拼接了用户可控路径，就可能被劫持。
- 立即动作在 UI 序列里可由普通用户触发，因此「仅在 UI 阶段执行」的动作是低权限可达的攻击面。
- 日志 `msiexec /l*v` 会记录每个动作的 `Return value`，返回 3 表示 `ERROR_INSTALL_FAILURE`，是定位失败点的直接证据。
- 安装失败会触发回滚动作，若回滚动作有副作用（删文件、改注册表），可被用来做「安装失败即破坏」的行为。
- `MsiExec.exe /qn` 静默安装常用于自动化投递；`/qb` 带基本 UI，便于观察。
- 检测思路：监控 `msiexec.exe` 子进程、`%TEMP%` 下新解出的 PE、以及注册表 `HKLM\SOFTWARE\Classes\Installer` 的变更。

### 签名、Transform 与改包

- MSI 的 Authenticode 签名覆盖整个 OLE 结构，`MsiDigitalSignatureEx` 流保存「排除签名流本身」的摘要，改任意表都会破坏它。
- `signtool verify /pa target.msi` 校验；Linux 上可用 `osslsigncode verify -in target.msi`（对 CFBF 支持有限，仍以 Windows 为准）。
- 未签名的 MSI 可直接用 Orca 编辑表；`msiinfo` 只能读，写需要 `msidb`（Windows SDK）或 Orca。
- `.mst` 转换包与基础包通过 `TRANSFORMS=` 叠加，MST 本身也是 CFBF 数据库，只含差异表；实际行为是两者合并结果。
- 补丁包 `.msp` 结构类似，但含 `PatchSequence` 等专用表，不能与 MST 混用。
- 重打包流程：Orca 改表 → 保存 → `signtool sign /fd sha256 /a` 重签 → 安装验证；改 `Binary` 流后必须同步更新 `_Columns` 里的流大小引用。
- 若目标机器启用了「仅信任受签名的安装包」策略，未签名包会被组策略拦截，此时只能走 `/a` 管理安装或改策略。
- 提取出的载荷 PE 若本身有签名，改它同样需要重签，否则自定义动作加载时会因签名校验失败而拒绝执行（取决于代码完整性策略）。

## 攻击链与解题流程

### Step 1 判定容器并建立数据库视图

**目的**：把「一个 .msi 文件」变成「可查询的表集合」，确定是否有自定义动作。

**命令**：

```bash
file target.msi && xxd -l 16 target.msi
msiinfo tables target.msi
msiinfo export target.msi Property
msiinfo export target.msi SummaryInformation 2>/dev/null | head -20
```

**失败分支**：`msiinfo` 报 `not an OLE2 file` 时说明是自解压 EXE 包着 MSI，先用 `7z l` 或 `binwalk` 找出内层 MSI；若 `msiinfo` 报 `failed to open database`，改用 `olefile` 列流，确认 `_Tables` 是否存在（无 `_Tables` 说明只是 Office 文档的 CFBF）。

### Step 2 导出动作定义与执行顺序

**目的**：拿到「有哪些动作、什么类型、什么时候跑、条件是什么」四要素。

**命令**：

```bash
msiinfo export target.msi CustomAction > customaction.tsv
msiinfo export target.msi InstallExecuteSequence > seq.tsv
column -t -s$'\t' customaction.tsv | head -30
sort -t$'\t' -k3 -n seq.tsv | head -30
```

**失败分支**：表存在但导出为空，说明 TYPE=0 的占位行或编码问题，改用 Orca 图形界面复核；若 `CustomAction` 表不存在，说明逻辑全在 `InstallFiles` 安装的文件里，直接跳到 Step 4 提取业务文件。

### Step 3 按类型提取载荷

**目的**：把每个动作对应的实际代码（PE 或脚本）落盘，进入常规逆向流程。

**命令**：

```bash
# 脚本类动作直接看内容
msiinfo cat target.msi 'Binary.check.vbs' | head -40
# PE 类动作
msiinfo cat target.msi 'Binary.check.dll' > check.dll && file check.dll
# CAB 类
msiinfo export target.msi Media
msiinfo cat target.msi 'data.cab' > data.cab && cabextract -d files data.cab
```

**失败分支**：`msiinfo cat` 报流不存在时，用 `msiinfo streams` 看真实流名（大小写与前缀可能不同）；若流被压缩（前两字节非 `MZ`），先 `7z x` 或按 MSI 的 CAB 头（`MSCF`）处理；仍失败则用 `dark.exe -x out target.msi` 让 WiX 反编译并自动导出所有载荷。

### Step 4 分析载荷并定位校验逻辑

**目的**：在提取出的 DLL/EXE/脚本里找到读输入、比较、决定成败的代码。

**命令**：

```bash
strings -a check.dll | grep -iE 'flag|correct|wrong'
# 导出表确认是自定义动作入口
python3 -c "import pefile;print([e.name for e in pefile.PE('check.dll').DIRECTORY_ENTRY_EXPORT.symbols])"
# 反编译
# Ghidra/IDA 打开 check.dll，按导出函数入口分析 MSIHANDLE 参数的属性读取
```

**失败分支**：DLL 只有几十字节的壳、真正逻辑在 `Target` 指向的另一个文件时，回到 `CustomAction` 表核对 `Source`/`Target` 是否被拆开；脚本类动作被混淆时，先做一次 `eval` 替换与字符串反转的静态还原，再动态在 `cscript` 里跑（注意隔离环境）。

### Step 5 复现或改包验证

**目的**：把结论闭环：要么离线复现算法得到输入，要么改包后安装成功验证行为。

**命令**：

```bash
# 离线复现：按动作入口签名自己调
python3 - <<'PY'
import ctypes
dll = ctypes.WinDLL(r"C:\extract\check.dll")
print(dll.CheckFlag(0))   # MSIHANDLE 传 0，仅当实现不依赖会话时可行
PY
# 改包（Orca 或 msidb）后重签
signtool sign /fd sha256 /a /f cert.pfx /p pass target_patched.msi
msiexec /i target_patched.msi /qb /l*v install.log
```

**失败分支**：`ctypes` 调用崩溃说明实现依赖真实 `MSIHANDLE`，改用 `msiexec` 触发并挂调试器；重签后安装仍失败，检查 `_Validation` 表与 `_Columns` 是否被破坏（Orca 保存会自动修，手工改流不会）。

## 常见变体与绕过

- **自解压外壳**：外层是 7z/NSIS 自解压 EXE，内层才是 MSI；判据是 `file` 显示 PE 而 `7z l` 能列出 `.msi`，先剥壳再分析。
- **Type 2 内嵌 EXE**：`Source` 指向 Binary 表、`Target` 是命令行；判据是导出流为 `MZ` 且 `CustomAction` 里 Type=2，直接按普通 PE 逆向。
- **脚本动作（5/6）**：载荷是明文 VBScript/JScript；判据是导出流以 `' ` 注释或 `Option Explicit` 开头，可直接读源码。
- **延迟动作 + CustomActionData**：输入通过属性传递；判据是 Type≥64 且前序有 Type 51 写 `CustomActionData`，需还原属性拼接链。
- **MST 转换包叠加**：实际行为由基础包与 MST 合并决定；判据是命令行含 `TRANSFORMS=`，需把 MST 表合并后再导出。
- **CAB 内外置混用**：部分文件在 `Media` 表指向外部 cab；判据是 `Cabinet` 列不以 `#` 开头，需在同目录找 cab 文件。
- **签名保护**：改任意字节导致 `signtool verify` 失败；判据是存在 `MsiDigitalSignatureEx` 流，改包后必须重签或绕过策略。
- **嵌套 MSI（chained install）**：一个 MSI 通过 `MsiEmbeddedChainer` 或自定义动作再装另一个 MSI；判据是 `Binary` 流里出现第二个 CFBF 头 `D0 CF 11 E0`，需递归解包。
- **自定义动作 DLL 加壳**：导出表存在但函数体是壳；判据是 `strings` 无业务串、节区熵高，按常规脱壳流程处理。
- **属性触发条件**：动作只在 `NOT Installed` 或特定属性下执行；判据是 `Condition` 列非空，复现时要构造相同属性环境（`msiexec PROPERTY=value`）。

## 工具与脚本模板

| 工具/命令 | 用途与关键参数 |
| --- | --- |
| `msiinfo tables/export/cat/streams` | Linux 下只读访问 MSI 数据库与流，CTF 主力工具 |
| `msiextract -C out pkg.msi` | 按安装布局解出文件，不走动作 |
| `7z l/x pkg.msi` | 快速看条目、解 CAB，不解析数据库 |
| `cabextract -d out x.cab` | 解内嵌/外置 CAB |
| `dark.exe -x out pkg.msi`（WiX） | 反编译 MSI 为 WiX 源码并导出全部载荷 |
| `Orca` / `SuperOrca` | 图形化查看/编辑表，Windows 上改包首选 |
| `msidb -d pkg.msi -f out -e CustomAction` | Windows SDK 的导出/导入工具 |
| `msiexec /i /a /qb /l*v` | 安装、管理安装、静默、详细日志 |
| `signtool sign/verify` | Authenticode 签名与校验 |
| `olefile`（Python） | 跨平台列流、读流，脚本化分析的基础 |
| `pefile` | 解析导出表，确认自定义动作入口 |
| `Ghidra`/`IDA` | 逆向导出的动作 DLL/EXE |
| `cscript`/`wscript` | 隔离环境里跑脚本类动作 |

最小可复制脚本（依赖 `pip install olefile`，Linux/Windows 通用）：

```python
#!/usr/bin/env python3
"""列出 MSI 里的流，导出所有 Binary.* 载荷并打印前 8 字节，用于快速分类。"""
import os, sys
import olefile

path = sys.argv[1]
outdir = sys.argv[2] if len(sys.argv) > 2 else "msi_streams"
os.makedirs(outdir, exist_ok=True)

ole = olefile.OleFileIO(path)
for entry in ole.listdir(streams=True, storages=False):
    name = "/".join(entry)
    if not name.startswith("Binary."):
        continue
    data = ole.openstream(entry).read()
    safe = name.replace("/", "_")
    with open(os.path.join(outdir, safe), "wb") as f:
        f.write(data)
    print(f"{name:40s} {len(data):8d}  {data[:8].hex()}")

# 顺带把 _Tables 的原始字节打出来，确认是安装包数据库
if ole.exists("_Tables"):
    print("[*] _Tables present -> Windows Installer database")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `msiinfo` 报 not an OLE2 file | 外层是自解压 EXE 或文件被截断 | 先 `7z l`/`binwalk` 找内层 MSI |
| 导出 CustomAction 为空 | 表不存在或列名大小写不符 | `msiinfo tables` 确认表名，必要时用 Orca 复核 |
| 提取的流不是 PE | 载荷是脚本或加密 blob | 看头部 magic（`MZ`/`MSCF`/文本），按类型分别处理 |
| 改动后安装报 1603 | 表结构/校验失败，常见于手工改流 | 用 Orca 或 `msidb` 改，保留 `_Validation` 一致性 |
| 签名校验失败导致装不上 | 改动破坏 Authenticode 摘要 | 重签或改测试机策略 |
| 动作没被执行 | `Condition` 不满足或序号不在区间 | 核对 `Condition` 与 Sequence 相对锚点 |
| 延迟动作读不到属性 | 未用 Type 51 写 `CustomActionData` | 补上前置属性设置动作 |
| CAB 解出文件损坏 | 多卷 CAB 缺卷或 offset 错 | 按 `Media` 的 `LastSequence` 找齐所有卷 |

验证：

- 验证容器：`xxd -l 8` 必须是 `d0cf11e0a1b11ae1`，且 `olefile.OleFileIO` 能列出 `_Tables`，两条同时满足才算 MSI。
- 验证动作类型：`customaction.tsv` 中该行的 Type 基础值必须落在 1/2/3/5/6/51 内，且修饰位能被 64/128/256 解释，否则为厂商自定义扩展。
- 验证载荷类型：导出流的前两字节为 `MZ` 才是 PE；为 `MSCF` 是 CAB；可打印 ASCII 才是脚本。
- 验证执行路径：`install.log` 中必须出现该动作名与 `Return value 1`（成功），仅「安装完成」不算执行过。
- 验证改包有效：`signtool verify /pa` 通过且 `msiexec /i` 返回 0，日志里动作序号的执行记录与预期一致。
- 验证签名状态：`signtool verify` 的退出码与 `Get-AuthenticodeSignature` 的 `Status` 必须一致，不能只看 GUI。

## 进阶方向

- 写一个 MSI 表解析器（不经 `msiinfo`）：直接按「列数 + 行记录」解码字符串/整数列，验证与 `msiinfo export` 输出逐字节一致。
- 研究 `MsiDigitalSignatureEx` 的摘要范围，实验「改一个无关流」是否破坏签名，量化可改动的边界。
- 构造最小 MSI（WiX 或 `msidb`）验证 Type 1/2/5/6 各自的执行上下文（用户 vs SYSTEM），用进程令牌确认。
- 分析 `CustomActionData` 的属性展开时机，验证延迟动作里读到的是「设置时快照」还是「执行时实时值」。
- 对比 `msiexec /a` 与 `/i` 的行为差异，找出哪些动作在管理安装中被跳过，形成「安全解包」清单。
- 研究链式安装（`MsiEmbeddedChainer`）的嵌套层级，写脚本递归提取直到没有新的 CFBF 头。
- 在 Linux 上评估 `dark.exe`（.NET）与 msitools 的能力边界，给出跨平台分析的最短路径。

## 参考来源

- Microsoft Windows Installer 文档总入口（表结构与安装流程）：https://learn.microsoft.com/en-us/windows/win32/msi/ （访问于 2026-12-13）
- Custom Action Types（基础类型与 64/128/256 修饰位）：https://learn.microsoft.com/en-us/windows/win32/msi/custom-action-types （访问于 2026-12-13）
- CustomAction 表（Action/Type/Source/Target 列定义）：https://learn.microsoft.com/en-us/windows/win32/msi/customaction-table （访问于 2026-12-13）
- InstallExecuteSequence 表（Action/Condition/Sequence 与执行阶段）：https://learn.microsoft.com/en-us/windows/win32/msi/installexecutesequence-table （访问于 2026-12-13）
- Binary 表（Name/Data 与流引用）：https://learn.microsoft.com/en-us/windows/win32/msi/binary-table （访问于 2026-12-13）
- msitools（`msiinfo`/`msiextract` 源码仓库）：https://gitlab.gnome.org/GNOME/msitools （访问于 2026-12-13）
- lessmsi（MSI 内容提取工具）：https://github.com/activescott/lessmsi （访问于 2026-12-13）
- olefile（Python 的 OLE 复合文档解析库）：https://github.com/decalage2/olefile （访问于 2026-12-13）
- WiX Toolset（`dark.exe` 反编译与载荷导出）：https://github.com/wixtoolset/wix （访问于 2026-12-13）
