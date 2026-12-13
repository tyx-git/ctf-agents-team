---
title: "CTF Reverse - Inno Setup 安装包分析"
categories: ["reverse"]
topics:
  - "Inno Setup 版本识别与 setup 数据头"
  - "innoextract/innounp 解包与限制"
  - "[Code] Pascal 脚本与事件模型"
  - "加密安装包与口令校验"
  - "重打包、签名与动态验证"
signals:
  - "PE 字符串含 Inno Setup Setup Data (6."
  - "7z 无法打开但双击可正常进入安装向导"
  - "安装器接受 /SILENT /VERYSILENT /DIR= 参数"
  - "innoextract -l 列出 app/ 与 embedded/ 条目"
  - "解包目录出现 CompiledCode 或 install_script.iss"
  - "安装后落盘 unins000.exe 与 unins000.dat"
  - "向导页脚出现 Inno Setup 字样或 Jordan Russell 版权"
  - "签名者包含 jrsoftware 或 Martijn Laan"
load_when: "目标出现上述信号、需要判断 Inno 版本、解包路线或 [Code] 校验逻辑时加载本文"
---

# CTF Reverse - Inno Setup 安装包分析

> **适用版本**：Inno Setup 5.5–6.4（6.x 为 Unicode-only），innoextract 1.9 与 innounp 0.49 的能力边界，覆盖加密与分卷安装包
> **最后更新**：2026-12-13
> **覆盖**：版本与数据头、压缩与分卷、[Code] 事件、加密与口令、解包工具链、重打包与动态验证
> **参考**：jrsoftware 官方文档、innoextract、innounp、Inno Setup 源码、PE 格式规范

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

### 判据：看到 X 说明 Y

- 看到 `strings -a setup.exe | grep 'Inno Setup Setup Data'` 命中：这是 Inno 安装包，括号内的版本号与 `(u)` 标记直接给出大版本与 Unicode 属性。
- 看到 7-Zip 报 `Cannot open the file as archive` 但样本能正常弹出安装向导：Inno 的压缩数据不在标准归档结构里，7-Zip 不支持属正常。
- 看到安装器接受 `/SILENT`、`/VERYSILENT`、`/DIR=`、`/LOG=`：典型 Inno 命令行，可直接用于无人值守复现。
- 看到 `innoextract -l` 输出 `app/` 与 `embedded/` 两类条目：解包器已识别数据头，`app/` 是安装文件，`embedded/` 是安装器内嵌对象。
- 看到解包目录出现 `CompiledCode` 或 `install_script.iss`：`[Code]` 段存在且被导出，优先读它而不是逆 stub。
- 看到安装后落盘 `unins000.exe`、`unins000.dat`：Inno 卸载器与卸载日志，`AppId` 可从注册表反查。
- 看到向导页脚 `Inno Setup` 或版权 `Jordan Russell`：官方原版；若版本串与页脚不一致，多半是改装版。
- 看到 `Password=` 或运行即弹出密码框：安装包受口令保护，`innoextract` 会直接报 encrypted 并停止。
- 看到多个 `setup-*.bin` 与 `setup.exe` 并存：分卷安装包（DiskSpanning），必须整组收集才能解包。
- 看到 `[Code]` 中存在 `InitializeSetup` 返回 False：安装被脚本主动中止，绕过点就在这个函数。
- 看到 `innoextract -l` 报 `This installer is encrypted`：文件表被口令保护，静态解包到此为止。
- 看到 `[Setup]` 中出现 `DiskSpanning=yes` 或 `DiskSliceSize`：分卷包，必须拿齐所有切片才能完整解包。
- 看到安装向导在「选择目录」页后立刻退出：多半是 `InitializeSetup` 里的环境检查失败，而非安装包损坏。

### 决策：看到 X → 下一步做什么

- 版本 ≤6.0 且未加密 → 直接 `innoextract -x`，再用 `-l` 对账文件清单。
- 版本 ≥6.3 且 innoextract 失败 → 换 innounp；仍失败则手工解析 setup 数据头，按表偏移取文件。
- 安装包加密 → 先找 `Password=` 的明文残留或 `[Code]` 中的硬编码口令，再考虑从内存 dump。
- `[Code]` 校验输入 → 定位 `NextButtonClick` 或 `CheckPassword`，把比较常量当候选口令。
- 需要观察安装行为 → `/VERYSILENT /DIR=C:\lab /LOG=C:\lab\install.log`，同时 Procmon 记录。
- 载荷被 `[Run]` 延迟启动 → 关注 `postinstall`、`nowait` 与 `skipifsilent` 标志。
- 只想拿 flag → 解包后 `grep -a` 全目录，再考虑读 `CompiledCode` 中的字符串。
- 分卷缺失 → 用 `innoextract --test` 确认缺哪一卷，再决定是否重建或放弃。
- 只想确认是否 Inno 而不解包 → 只跑 `innoextract -l`，避免对加密包做无意义解压。
- 需要脚本常量 → 先 `grep -a` 全解包目录，再对 `CompiledCode` 上反编译器，两步都留证据。
- 安装时多出未知子进程 → 查 `LZMAUseSeparateProcess` 与 `[Run]` 的 `nowait`，区分解压器与载荷。
- 静态路线卡住 → 立刻转 Wine 或快照机动态，不要在解包器参数上反复试错。

### 补测清单（命中即止）

1. `file setup.exe; strings -a -n 6 setup.exe | grep -i 'Inno Setup'`：拿版本与 Unicode 标记。
2. `innoextract --version; innoextract -l setup.exe`：确认工具支持范围与能否列出条目。
3. `7z l setup.exe`：作为负向对照，确认不是 NSIS/MSI 误判。
4. `innoextract -x -d out setup.exe`：实际解包并检查 `app/`。
5. `ls out/embedded`：看是否导出 `CompiledCode`、图标与语言文件。
6. `grep -a -i 'flag\|password' -r out`：静态优先，避免运行未知安装器。
7. `wine out/setup.exe /VERYSILENT /DIR=C:\\lab /LOG=C:\\lab\\i.log`：隔离环境观察落盘。
8. `innoextract --test`：报缺卷或 CRC 错误时先补齐素材，再谈分析结论。
9. `entropy setup.exe` 或 `binwalk -E`：熵接近 8.0 且解包失败时判定为加密包。
10. `signtool verify /pa /v setup.exe`：确认签名状态与发布者，区分官方包与改装包。

## 核心知识点

六个子节按「识别 → 解包 → 脚本 → 加密 → 工具链 → 重打包」展开，前两节解决「文件在哪」，后四节解决「逻辑是什么」。

### 版本识别与 setup 数据头

- Inno 安装包是 Delphi 编译的 32 位 PE，stub 内保存 `Inno Setup Setup Data (x.y.z) (u)` 字符串，`(u)` 表示 Unicode 版本。
- 5.x 同时存在 ANSI 与 Unicode 两种构建，6.x 起只发 Unicode，字符串一律 UTF-16LE。
- 数据头在版本串之后，含头长度、压缩标志、各数据表（文件、注册表、图标、Code）的相对偏移。
- 数据表分「安装文件表」「卸载表」「注册表表」「运行表」等，`innoextract` 按这些表还原目录结构。
- 压缩方式由 `Compression=` 决定：`zlib`、`bzip2`、`lzma`、`lzma2`、`none`，`lzma2/max` 与 `lzma2/ultra64` 最常见。
- `SolidCompression=yes` 时所有文件共享压缩流，单文件提取需要从头解压。
- `LZMAUseSeparateProcess=yes` 会在安装时拉起独立解压进程，动态分析会多出一个子进程。
- 安装器自身也是 Delphi 程序，`System.pas` 相关字符串与 `TForm` 类名可作为辅助判据。
- `unins000.dat` 的头部同样是 Inno 数据格式，可用于反查安装时的文件列表。
- 版本串被改写时，数据头布局仍与官方一致，可用 `innoextract` 的实际解析结果反推真实版本。
- `Compression=lzma2/ultra64` 常见于大体积安装包，解压与 `--test` 都慢，等待时间不要误判为卡死。
- 数据头里的头长度字段可用来跳过版本串定位第一张表，但该字段宽度在不同大版本间不一致，跨版本手工解析要按 4/8 字节各试一次。

| 版本区间 | 判据 | 工具支持 |
| --- | --- | --- |
| 1.2–2.x | 很老的 ANSI 数据头，无 `[Code]` | innounp 更稳 |
| 5.0–5.4 | ANSI/Unicode 双构建，zlib/bzip2 为主 | innoextract 可解 |
| 5.5–5.6 | 引入 `Password` 与加密选项 | 加密包需特殊处理 |
| 6.0–6.2 | Unicode-only，lzma2 默认 | innoextract 1.9 可解 |
| 6.3–6.4 | 新增架构指令与安装器行为 | 需较新 innoextract/innounp |

### 压缩、分卷与文件表还原

- `[Files]` 的每条记录含源路径、目标路径、大小、CRC 与属性；解包器按目标路径在 `app/` 下重建目录树。
- `Flags: recursesubdirs createallsubdirs` 表示整目录打包，解包后会看到完整子树而非单文件。
- `Flags: dontcopy` 的文件不落盘，只在安装期临时展开，解包器可能跳过或放入临时区。
- `Flags: solidbreak` 强制断开压缩流，是分块定位的天然锚点。
- `Flags: nocompression` 的文件以原始字节存储，`grep -a` 可直接命中。
- 分卷安装包把数据切成多个 `.bin`，`setup.exe` 只含引导与第一卷索引；缺卷时 `innoextract --test` 会报缺失。
- `DiskSpanning=yes` 与 `DiskSliceSize` 控制切片大小，切片序号写在文件名与内部索引里。
- 解包后的时间戳来自编译机，常用于判断文件是否在打包后被替换。
- `embedded/` 下的对象不是安装目标，而是安装器运行时资源（图标、语言、脚本字节码），不要漏看。
- 文件表与磁盘实际文件对不上时，优先怀疑 `dontcopy`、`deleteafterinstall` 与分卷缺失三种情况。
- `[Files]` 的源路径与目标路径都可能在脚本中被改写，解包器显示的是编译期字面值，运行期以 `[Code]` 为准。
- `embedded/` 里还有安装器自身的 stub 资源与界面位图，替换它们可验证安装器本体是否被改包。

```bash
# 版本识别 + 解包 + 清单对账
strings -a -n 6 setup.exe | grep -i -E 'Inno Setup|Jordan Russell'
innoextract --version
innoextract -l setup.exe | head -30
innoextract -x -d out setup.exe
find out -maxdepth 3 -type f -printf '%s\t%p\n' | sort -nr | head
grep -a -i -n 'password\|flag' -r out | head
```

### [Code] 段、Pascal 脚本与事件模型

- `[Code]` 是 RemObjects Pascal Script 子集，编译为字节码存放在 `CompiledCode` 数据块，不是 x86 机器码。
- 入口事件 `InitializeSetup` 返回 False 会直接终止安装；`InitializeWizard` 用于改界面。
- `CurStepChanged(CurStep)` 的取值含 `ssInstall`、`ssPostInstall`、`ssDone`，持久化与二次下载常挂在 `ssPostInstall`。
- `NextButtonClick(CurPageID)` 在点击下一步时触发，输入校验与序列号判断通常写在这里。
- `CheckPassword` 在口令校验时调用，返回 False 即拒绝；与 `Password=` 指令配合使用。
- `PrepareToInstall` 可返回错误信息阻止安装，`GetCustomSetupExitCode` 可伪造退出码。
- 常用 API：`ExpandConstant('{app}')`、`RegQueryStringValue`、`Exec`、`ShellExec`、`FileExists`、`CreateInputQueryPage`。
- 常量 `{app}`、`{tmp}`、`{sys}`、`{pf}`、`{localappdata}`、`{commonappdata}` 在运行期展开，静态看是占位符。
- 脚本字节码可用第三方反编译器还原为近似 Pascal，变量名会丢失但控制流与常量保留。
- 若 `CompiledCode` 被加密或压缩，先找安装器的解密例程，再在内存中 dump 反编译。
- `[Code]` 可以直接改 `WizardForm` 控件属性，界面文字与实际安装行为不一致时优先查这里。
- `MsgBox`、`FmtMessage` 的文本会作为 Pascal 字符串常量留在字节码中，是定位校验分支最省力的锚点。

### 加密安装包与口令校验

- `Password=` 让安装器在开始前要求口令，错误口令不会进入文件解压阶段。
- 5.5 之后提供文件加密选项（官方称 encrypted installation），密钥由口令派生，数据块整体不可读。
- `innoextract` 遇到加密包会明确报错并停止；`innounp` 的支持程度取决于版本与加密参数。
- 口令可能硬编码在 `[Code]` 中用于自动填充，也可能来自命令行 `/PASSWORD=`（若脚本支持）。
- 没有口令时，可行路线是动态：在口令校验通过后 dump 内存中的解压结果，而不是硬碰加密。
- 校验函数常把输入与常量比较，`CompiledCode` 中的字符串常量就是最直接的候选口令。
- 部分样本用 `Password` 只保护安装流程，文件本身未加密，此时 `innoextract` 仍可能解出文件。
- 判断是否真加密：解包报错信息 + 数据块熵接近 8.0 + 文件表存在但无法定位压缩流。
- 若 `[Code]` 在 `InitializeSetup` 中直接 `Exit`，说明还有额外环境检查，先 patch 再谈口令。
- 口令也可能被预先写进 `[Registry]` 或 `[INI]` 段，安装后再读取，静态看只是普通键值。
- 加密的密钥派生参数随版本变化，同一口令在不同 Inno 版本下不能互解，跨版本样本要分别验证。

### 解包工具链与版本边界

- `innoextract` 是首选：跨平台、支持 1.2.10 至 6.x、可 `--test` 校验完整性。
- `innoextract -l` 只列表不落盘，适合先确认版本兼容性；`-x` 解包，`-d` 指定目录。
- `innoextract -I`/`-e` 按通配符包含或排除，便于只取目标目录。
- `innounp` 是 Windows 端老牌工具，对老版本与部分改装版更宽容，常能导出 `install_script.iss`。
- 7-Zip 对 Inno 基本无效，只能作为排除 NSIS/MSI 的对照。
- `unins000.dat` 可用同一套解析器读取，得到安装时的真实文件列表。
- 解包器版本过旧时表现为「能识别版本但文件表解析错位」，升级优先于手工修。
- 对 6.3+ 的新指令，老工具可能只解出部分文件，需交叉验证两个工具的输出。
- 脚本字节码的还原依赖第三方反编译器，输出需与字符串、导入表交叉校对。
- 自动化时先 `-l` 再 `-x`，避免对加密包反复尝试导致误判。
- `--gog` 只影响 GOG 安装包的目录布局，不改变数据解析，误加也不会解出额外逻辑。
- `-l` 正常而 `-x` 失败通常意味着写盘权限、路径长度或磁盘空间问题，不是数据损坏。

### 重打包、签名与行为验证

- 用官方 `ISCC.exe` 或 `Compil32.exe` 可重编译 `.iss`，验证脚本语义或构造最小复现包。
- `SignTool=` 指定签名命令，`SignedUninstaller=yes` 会单独签卸载器；签名缺失常是改装信号。
- `PrivilegesRequired=admin|lowest` 决定提权；6.x 还可用 `PrivilegesRequiredOverridesAllowed` 允许命令行覆盖。
- `ArchitecturesInstallIn64BitMode=x64compatible` 影响注册表与 Program Files 重定向。
- `[Run]` 的 `postinstall`、`nowait`、`shellexec`、`runhidden`、`skipifsilent` 决定子进程行为与可见性。
- `[Registry]` 的 `uninsdeletekey` 会在卸载时删键，恶意样本常借此清理痕迹。
- `/LOG=` 生成的日志含每一步的文件与注册表操作，是复现时最好的时序证据。
- 动态验证要在快照虚拟机中进行，安装器可能写服务、驱动或计划任务。
- 校验签名用 `signtool verify /pa /v setup.exe`，注意区分「签名有效」与「发布者可信任」。
- 重打包后必须重新计算安装器自身校验（若有），否则会在启动阶段被拒。
- `[Setup]` 的 `OutputBaseFilename` 决定产物文件名，改装包常借它伪装成其他软件。
- 重打包后签名必然失效，若样本仍显示有效签名，说明签名并非由官方 `SignTool` 生成。

## 攻击链与解题流程

### Step 1：识别版本与加密状态

**目的**：确定 Inno 大版本、是否 Unicode、是否加密，选择解包器与后续路线。
**命令**：`strings -a -n 6 setup.exe | grep -i 'Inno Setup'; innoextract --version; innoextract -l setup.exe`
**失败分支**：版本串被抹掉时看数据头结构与 `unins000.dat`；`innoextract` 报 unsupported 时换 `innounp`，两者都失败则转手工解析。

### Step 2：解包并建立文件清单

**目的**：把 `app/` 与 `embedded/` 全部落地，形成可 grep 的目录树并对账文件表。
**命令**：`innoextract -x -d out setup.exe; find out -type f -printf '%s\t%p\n' | sort -nr | head -30`
**失败分支**：只出部分文件时用 `innounp -x` 交叉解包；分卷缺失则先补齐 `.bin`；加密包直接跳到 Step 3。

### Step 3：还原 [Code] 与校验逻辑

**目的**：找到口令校验、环境检测与持久化代码，确定绕过点。
**命令**：`ls out/embedded; grep -a -i -E 'password|InitializeSetup|NextButtonClick' -r out`
**失败分支**：无 `CompiledCode` 时说明脚本被内联或加密，改从 stub 找 Pascal Script 解释器入口；有字节码但无反编译器时，用常量字符串与调用序列人工还原。

### Step 4：处理加密或缺失载荷

**目的**：在无口令或数据被加密时，仍能拿到真实文件或运行时明文。
**命令**：`innoextract -x -d out setup.exe; entropy out/setup.exe; grep -a -i 'flag' -r out`
**失败分支**：确认加密后在隔离环境运行安装器，在解压完成、写盘前对进程做内存 dump；若口令来自 `[Code]` 常量，直接回填 `/PASSWORD=` 重跑。

### Step 5：动态验证与 flag 提取

**目的**：确认安装行为、落盘路径与最终载荷，验证静态结论。
**命令**：`wine out/setup.exe /VERYSILENT /DIR=C:\\lab /LOG=C:\\lab\\i.log`，配 Procmon 观察 `C:\lab` 与注册表。
**失败分支**：Wine 行为不全时用 Windows 快照机；安装器检测虚拟机时先 patch `InitializeSetup` 的检测分支；仍失败则只做静态提取并标注未验证项。

## 常见变体与绕过

- **Unicode-only 6.x**：字符串全为 UTF-16LE；判据是 `strings` 无中文而 `strings -el` 完整，且数据头带 `(u)`。
- **ANSI 5.x 老包**：文件表用单字节编码；判据是中文路径在 `innoextract -l` 中显示为乱码。
- **加密安装包**：`Encryption=yes`；判据是解包器报 encrypted、数据块熵接近 8.0。
- **分卷安装包**：`DiskSpanning=yes`；判据是目录里出现 `setup-1.bin` 等切片且 `--test` 报缺卷。
- **DLL 侧载型**：`[Files]` 释放合法 exe 与恶意 DLL；判据是 exe 签名正常但同目录 DLL 无签名或无版本信息。
- **两级 dropper**：`[Run]` 在 `ssPostInstall` 启动下载器；判据是安装文件很小但 `[Run]` 出现 `powershell`/`cmd /c`。
- **签名篡改型**：安装器签名有效但内嵌文件被替换；判据是 `signtool` 通过而文件表 CRC 与解出内容不符。
- **改装版 Inno**：版本串与页脚不一致；判据是 `strings` 版本号与 `innoextract` 解析出的布局冲突。
- **嵌套安装器**：Inno 包内再放一个 Inno 包；判据是解包目录出现第二个带 Setup Data 头的 exe。
- **口令保护型**：仅流程受口令保护，文件未加密；判据是 `innoextract` 能列出文件但安装向导要求口令。
- **静默参数滥用**：`/VERYSILENT` 下跳过所有确认；判据是带参数运行无 UI 直接落盘。
- **环境检测型**：`InitializeSetup` 读 `Username`、`ComputerName` 或虚拟机特征；判据是换机器就装不上。
- **条件安装型**：`[Components]`/`[Tasks]` 默认选中恶意项；判据是默认配置解出的文件多于最小配置。
- **时间炸弹型**：`[Code]` 比较系统日期后才执行载荷；判据是静态能看到 `GetDateTimeString` 与常量比较。
- **反调试型**：脚本检测 `IsDebuggerPresent` 或暂停时长；判据是带调试器运行时安装进度异常停滞。
- **日志篡改型**：`/LOG=` 被脚本重定向或删除；判据是命令行给了日志路径但目标文件不存在。
- **假卸载器型**：`unins000.exe` 被替换为独立程序；判据是卸载器哈希/签名与官方模板不符。

### 变体判据速查

| 变体 | 判据 | 分析入口 |
| --- | --- | --- |
| Unicode 6.x | 数据头带 `(u)`，`strings -el` 完整 | `innoextract` 直接解 |
| 加密包 | 解包报 encrypted，熵接近 8.0 | 动态 dump 或找口令 |
| 分卷包 | `setup-*.bin` 与 `DiskSpanning=yes` | 先 `--test` 补齐 |

## 工具与脚本模板

- `innoextract -l`：列出条目与版本兼容性，先探测再解包。
- `innoextract -x -d out`：解包到指定目录，保留 `app/` 与 `embedded/` 结构。
- `innoextract --test`：校验安装包完整性与分卷是否齐全。
- `innounp -x`：Windows 端解包，老版本与改装版兼容性更好。
- `strings -a` / `strings -el`：分别处理 ANSI 与 UTF-16LE 字符串。
- `7z l`：负向对照，排除 NSIS/MSI 误判。
- `pefile`：读 PE 节表、资源与 overlay，定位数据头偏移。
- `Detect It Easy`：识别 Delphi/Inno 特征与熵分布。
- `x64dbg`：在解压完成、写盘前下断点，dump 明文。
- `Procmon`：记录文件、注册表、网络操作，还原安装时序。
- `API Monitor`：观察 `CreateProcessW`、`RegSetValueExW` 的调用参数。
- `ISCC.exe` / `Compil32.exe`：重编译 `.iss`，验证脚本逻辑。
- `signtool verify /pa /v`：校验安装器与卸载器签名。
- `strace -f`：Wine 下跟踪系统调用，补充 Procmon 覆盖不到的部分。
- `wine` / 快照虚拟机：动态运行安装器，观察落盘与注册表。
- `binwalk -E`：快速看熵分布，区分压缩数据与加密数据。
- `grep -a -r`：对解包目录做静态关键字与正则扫描。
- `pefile` / `lief`：批量解析安装器与释放文件的 PE 头。
- `hashdeep` 或 `sha256sum`：对解包结果做哈希清单，便于复现与比对。

```python
# 扫描 Inno 数据头，输出真实版本与 Unicode 标记；随后调用 innoextract 列表
import re, subprocess, sys

path = sys.argv[1]
blob = open(path, "rb").read()
m = re.search(rb"Inno Setup Setup Data \(([0-9.]+)\)( \(u\))?", blob)
if not m:
    print("not inno or header stripped")
    sys.exit(1)
version = m.group(1).decode()
unicode_flag = bool(m.group(2))
print("version", version, "unicode", unicode_flag, "at", hex(m.start()))
out = subprocess.run(["innoextract", "-l", path], capture_output=True, text=True)
print(out.stdout[:2000])
```

依赖：Python 3.8+ 与 `innoextract` 在 PATH 中；只做识别与列表，不代替人工核对数据表。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 7z 打不开就判定样本损坏 | 7-Zip 不支持 Inno 数据格式 | 改用 innoextract/innounp |
| 解包器报 unsupported version | 工具版本旧于安装包版本 | 升级工具或换 innounp |
| 解出的文件表与实际不符 | 存在 `dontcopy` 或分卷缺失 | 用 `--test` 与文件表对账 |
| 改了文件后安装失败 | 安装器内部 CRC/签名校验 | 关掉校验分支或重打包 |
| 中文路径乱码 | ANSI/Unicode 版本判断错误 | 用 `(u)` 标记与 `strings -el` 确认 |
| 加密包一直解不出 | 口令派生密钥，静态不可解 | 动态 dump 或从 `[Code]` 找口令 |
| `[Code]` 反编译输出不可读 | 字节码版本与反编译器不匹配 | 以常量与调用序列人工还原 |
| `/SILENT` 安装后什么都没发生 | 脚本在 `PrepareToInstall` 里返回了错误 | 去掉静默参数看弹窗，或直接读脚本 |

- 验证：`innoextract -l` 能列出与文件表数量一致的文件条目，才算解包器兼容。
- 验证：解出的 `app/` 中存在 `[Files]` 声明的主程序，且大小与文件表一致，才算载荷完整。
- 验证：`--test` 返回 0 且无缺卷提示，才算安装包完整。
- 验证：`/LOG=` 中能看到目标路径的写入记录，才算动态行为符合预期。
- 验证：`signtool verify` 的结果与文件表 CRC 交叉一致，才能排除「签名有效但内容被换」。

## 进阶方向

- 研究 6.3+ 新数据表字段，量化老解包器的错位规律，写一个版本适配层。
- 对 `CompiledCode` 做字节码级反编译，比较不同 Inno 版本的操作码差异。
- 构造仅口令保护、文件不加密的安装包，验证「流程保护」与「数据加密」的边界。
- 分析分卷安装包的索引结构，尝试在缺卷时恢复出可读的文件片段。
- 统计改装版 Inno 的版本串伪造手法，建立版本串与数据布局的一致性检查。
- 研究 `SignedUninstaller` 的签名链，测试卸载器被替换后的信任判定。
- 把 Inno 解包、[Code] 提取与 IOC 扫描串成流水线，对批量样本做家族聚类。
- 建立 `[Code]` 事件名到行为类别的映射表，用少量特征快速判定样本意图。

## 参考来源

- Inno Setup 官方网站 — https://jrsoftware.org/isinfo.php （访问于 2026-12-13）
- Inno Setup 帮助文档 — https://jrsoftware.org/ishelp/ （访问于 2026-12-13）
- Inno Setup 源码仓库 — https://github.com/jrsoftware/issrc （访问于 2026-12-13）
- innoextract 项目仓库 — https://github.com/dscharrer/innoextract （访问于 2026-12-13）
- innoextract 官方站点 — https://constexpr.org/innoextract/ （访问于 2026-12-13）
- LZMA SDK（7-Zip） — https://www.7-zip.org/sdk.html （访问于 2026-12-13）
- Microsoft PE Format 规范 — https://learn.microsoft.com/en-us/windows/win32/debug/pe-format （访问于 2026-12-13）
- Sysinternals Process Monitor — https://learn.microsoft.com/en-us/sysinternals/downloads/procmon （访问于 2026-12-13）
