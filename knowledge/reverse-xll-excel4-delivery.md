---
title: "CTF Reverse - XLL 与 Excel 4.0 执行"
categories: ["reverse"]
topics:
  - "XLL 的 xlAutoOpen 导出契约与加载路径"
  - "Excel 加载项信任位置、签名与注册表自启"
  - "Excel 4.0 宏表（XLM）的存储结构与执行原语"
  - "MOTW 与 Protected View 对加载项的作用边界"
  - "Sysmon/ETW 下的 Excel 子进程与镜像加载检测"
  - "XLM 默认封堵后的残余面与版本验证"
signals:
  - "文件头为 MZ 但扩展名为 .xll，dumpbin 报告为 DLL 而非 EXE"
  - "工作簿 zip 内出现 xl/macrosheets/ 目录或 Microsoft Excel 4.0 Macro 表"
  - "EXCEL.EXE 拉起 cmd.exe、powershell.exe、mshta.exe 等子进程"
  - "注册表 Excel\\Options 下出现 OPEN/OPEN1 字符串值指向用户目录"
  - "Addins 键出现 LoadBehavior 与非常规 ProgID 组合"
  - "单元格或定义名中残留 =EXEC( / =CALL( / =REGISTER( 字面量"
  - "样本带 Zone.Identifier 且 ZoneId=3，却仍被受信任位置加载"
  - "Excel 启动时弹出加载项被禁用或签名不受信任的黄色警告条"
load_when: "分析带 .xll、.xlam 或 Excel 4.0 宏表的工作簿时加载本文，用于判断加载项信任路径、复现最小执行原语，并解释当前 Excel 版本为何封堵或放行。"
---

# CTF Reverse - XLL 与 Excel 4.0 执行

> **适用版本**：Windows 11 24H2 (26100) / Windows 10 22H2 (19045)；Microsoft 365 Apps for Enterprise 2408（Excel 17928）与 Office 2019/2021 长期版；Excel 32 位与 64 位双版本对照，macOS Excel 2021 仅在差异处提及
> **最后更新**：2026-12-14
> **覆盖**：XLL 加载项契约（导出表、三条加载路径、信任位置与签名判定）、Excel 4.0 宏表（XLM）的存储形态与执行原语、2024–2026 的默认封堵状态、检测面与最小验证脚本；不覆盖 VBA 宏免杀、COM 加载项开发、Office 漏洞利用
> **参考**：Microsoft Learn（Excel VBA RegisterXLL/Application.Run、Deploy Office 宏策略）、MITRE ATT&CK T1137.006 与 T1204.002、oletools 与 XLMMacroDeobfuscator 官方仓库
> **边界**：与 `knowledge/misc-spreadsheet-forensics.md` 分工：该文讲电子表格文件的取证结构（OOXML/BIFF 记录级解析、隐藏表与单元格雕刻），本文只讲「加载项信任路径 + XLM 执行原语 + 现代封堵状态」；需要背景时一句带过并指向该文件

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

下面九条按「文件层 → 加载层 → 进程层」排列。前四条决定值不值得继续，后五条决定该走复现还是检测。

1. **`.xll` 扩展名 + `MZ` 头**
   - 看到：`file` 报 `PE32 executable (DLL)`，扩展名却是 `.xll`。
   - 意味着：这是 Excel 加载项，不是宏文档；执行入口在导出函数里，不在 `Workbook_Open` 里，oletools 对它是瞎的。
   - 下一步：`dumpbin /exports sample.xll | findstr /i xlauto`，没有 `xlAutoOpen` 就不是合法加载项。

2. **工作簿 zip 内出现 `xl/macrosheets/`**
   - 看到：`7z l book.xlsm` 列出 `xl/macrosheets/sheet1.xml`，且 `xl/workbook.xml` 的 sheet 关系指向它。
   - 意味着：这是 Excel 4.0 宏表（XLM），不是 VBA 工程；`xl/vbaProject.bin` 可能根本不存在。
   - 下一步：`unzip -p book.xlsm xl/macrosheets/sheet1.xml | head -c 2000`，看 `xm:macrosheet` 根元素与 `f` 节点文本。

3. **公式文本里出现 `EXEC` / `CALL` / `REGISTER`**
   - 看到：单元格公式或定义名表达式里有 `=EXEC(...)`、`=CALL(...)`、`=REGISTER(...)`、`=HALT()`。
   - 意味着：XLM 的最短执行链，`EXEC` 走壳层、`CALL` 直接进 DLL 导出、`REGISTER` 注册后按调用号取用。
   - 下一步：`olevba --decode` 只能覆盖 VBA，XLM 必须换 `xlmdeobfuscator -f book.xlsm`。

4. **`Zone.Identifier` 存在且 `ZoneId=3`**
   - 看到：`Get-Item -Stream Zone.Identifier book.xlsx` 打印 `ZoneId=3`，或有 `Zone.Transfer` 记录来源 URL。
   - 意味着：文件从 Internet 区下载，Protected View 与「阻止来自 Internet 的宏」两套机制都会介入，但两套机制覆盖的对象不同。
   - 下一步：确认样本位于受信任位置与否——`HKCU\Software\Microsoft\Office\16.0\Excel\Security\Trusted Locations` 下逐条比对 `Path`。

5. **注册表 `Excel\Options` 下有 `OPEN` / `OPEN1`**
   - 看到：`HKCU\Software\Microsoft\Office\16.0\Excel\Options` 存在名为 `OPEN`、`OPEN1`、`OPEN2` 的 REG_SZ，值为 `.xll`/`.xlam` 路径。
   - 意味着：Excel 启动时按序打开这些附加项，这是最不显眼的持久化位，绕开了「加载项」UI 的勾选状态。
   - 下一步：`reg query "HKCU\Software\Microsoft\Office\16.0\Excel\Options" /v OPEN`，再看 `OPEN1` 递增到几。

6. **`Addins` 键里的 `LoadBehavior`**
   - 看到：`HKCU\Software\Microsoft\Office\Excel\Addins\<ProgID>` 下 `LoadBehavior=3` 且 `FriendlyName` 与文件不符。
   - 意味着：这是 COM 加载项语义（3=启动时加载），与 XLL 的导出契约是两套机制，别混着分析。
   - 下一步：`Get-ItemProperty` 取全值，再用 `reg query HKLM\...\Addins` 对比机器级是否被策略锁定。

7. **`EXCEL.EXE` 出现非预期子进程**
   - 看到：Sysmon EID 1 中 `ParentImage` 以 `\EXCEL.EXE` 结尾，`Image` 是 `cmd.exe`/`powershell.exe`/`mshta.exe`/`rundll32.exe`。
   - 意味着：宏或加载项已越过解释层，开始执行；这类父子关系在正常办公里几乎不出现。
   - 下一步：按 `ProcessGuid` 串起该会话的 EID 1/3/7/11/13，画出完整链。

8. **`ImageLoad` 事件里出现 `.xll`**
   - 看到：Sysmon EID 7 `ImageLoaded` 以 `.xll` 结尾，`Signature` 为空或 `SignatureStatus` 为 `Unavailable`。
   - 意味着：加载点已确定，且大概率非微软签名；`Signed` 字段与证书主体要一起看。
   - 下一步：`Get-AuthenticodeSignature <path> | fl Status,SignerCertificate` 核对；未签名就查文件来源。

9. **Excel 的「加载项已被禁用」黄条**
   - 看到：打开文档后顶部黄条提示「SECURITY WARNING 宏已被禁用」或「此加载项未受信任」。
   - 意味着：不是样本坏了，而是 Trust Center 的「禁用所有应用程序加载项」或签名策略生效了，此时静态分析仍可继续。
   - 下一步：读 `HKCU\...\Excel\Security` 下的 `VBAWarnings`、`AccessVBOM` 判断策略档位，再决定是否在隔离机复现。

## 核心知识点

### XLL 的加载项契约与导出表

XLL 本质是 DLL，Excel 通过导出名识别它，而不是靠扩展名或嵌入资源。最小契约是导出 `xlAutoOpen`：Excel 在加载项被装载或随启动装载时回调它；缺少此导出，加载时会得到「所选文件不是有效加载项」而不是崩溃。

其余可选回调按生命周期排列：`xlAutoClose`（卸载）、`xlAutoAdd`/`xlAutoRemove`（用户在加载项管理器里勾选/取消勾选）、`xlAutoFree`（释放 `xlAutoOpen` 返回的内存）、`xlAddInManagerInfo`（在管理器中显示名称）。一个只导出 `xlAutoOpen` 的二进制同样能被加载，因此「有 `xlAutoClose`」不是判断合法性的依据，反而「只有 `xlAutoOpen`」是可疑特征。

导出名必须是未修饰的 C 名字。C++ 编译器加 `extern "C" __declspec(dllexport)` 才不会被 name mangling 破坏；用 `dumpbin /exports` 看到 `?xlAutoOpen@@YAXXZ` 这类修饰名时，Excel 一律视为无此导出。

位宽必须与 Office 一致：32 位 Excel 只能加载 32 位 XLL，反之亦然。不匹配的典型表现是加载返回 `0x8007007E`（找不到模块），容易被误判成依赖缺失。核对命令：

```
dumpbin /headers probe.xll | findstr /i "machine"
# 14C = x86, 8664 = x64
```

### 三条加载路径：RegisterXLL、AddIns 对象与注册表自启

**路径一：VBA 主动注册。** `Application.RegisterXLL("<path>")` 直接登记并加载，返回布尔；这是文档内引导最常用的写法，因此「文档里有 VBA、VBA 又去注册 XLL」是复合链，分析时必须两层都看。配套的 `Application.Run("<macro>")` 可按名字调用已注册函数。

**路径二：AddIns 集合。** `AddIns.Add(Filename).Installed = True`，等价于在「文件 → 选项 → 加载项 → 浏览」里手工添加。它会写注册表 `HKCU\Software\Microsoft\Office\Excel\Addins\<名称>`，并让加载项出现在管理器中，可被用户取消勾选——这是它比路径三更容易暴露的原因。

**路径三：注册表自启。** `HKCU\Software\Microsoft\Office\16.0\Excel\Options` 下的 `OPEN`（首个）、`OPEN1`、`OPEN2`… 是 Excel 启动时按序打开的附加项列表，XLL 与 XLAM 都能挂上。它不写 `Addins` 键、不进管理器列表、不需要用户交互，是四条路里残留最少的一条。版本号段（`16.0`）随 Office 大版本变化，Office 2016 之后统一为 `16.0`，所以这条路径跨 2016/2019/2021/365 通用。

三条路径的共同前提是「加载项被允许」。Trust Center 的三个开关构成第一道闸：`禁用所有应用程序加载项`、`要求应用程序加载项由受信任发布者签名`、`禁用受信任的加载项目录`。任一开启，未签名/非受信任位置的 XLL 都不会被加载，且不会报错到脚本层，只留黄条与事件。

### 信任判定：受信任位置、签名要求与 MOTW 的错位

这是最容易判断错的一层。Protected View 与「阻止来自 Internet 的宏」针对的是**文档内容**（VBA/XLM），XLL 是**可执行加载项**，走的是另一套判定：路径是否在受信任位置、发布者是否受信任、加载项是否被整体禁用。把「文件带 MOTW」直接等同于「XLL 会被拦」是错的；MOTW 只影响文档进入 Protected View，而加载项加载发生在 Excel 主进程内，Protected View 的沙箱里根本不会有加载项。

具体判定顺序（实测可按此复现）：

1. 全局开关：`禁用所有应用程序加载项` 优先，开启则一切免谈。
2. 签名要求：`要求应用程序加载项由受信任发布者签名` 开启时，证书必须链到「受信任的根证书颁发机构」且主体进「受信任的发布者」存储；自签证书只导入根、不导入发布者，仍会被拒。
3. 位置：文件位于受信任位置（含子目录，取决于 `AllowSubfolders`）时，签名要求可被位置豁免。
4. 提示：以上都过但用户未确认时，Excel 弹一次安全警告；勾选「信任此发布者」后写入发布者存储，后续静默。

受信任位置的注册表形态是 `Trusted Locations\LocationN`，键内含 `Path`、`AllowSubfolders`、`Date`、`Description`；`LocationN` 的编号不连续是正常的，删除过的条目会留下空洞。

### Excel 4.0 宏表（XLM）的存储与执行原语

XLM 是 Excel 4 时代的宏语言，随 BIFF 一起进入 OOXML：`.xlsm` 里以 `xl/macrosheets/sheet1.xml` 存放，根元素是 `xm:macrosheet`（命名空间 `.../office/excel/2006/main`），单元格公式以 `<xm:f>` 文本保存，因此**不经过 VBA 工程、不需要 `vbaProject.bin`、olevba 默认看不见**。这是它在 2022 年 VBA 封堵之后仍被反复使用的结构性原因。

执行原语只有四个，按能力从低到高：

- `=EXEC(<command-string>)`：把字符串交给壳层执行，最直白，也最容易被静态命中。
- `=CALL(<dll>, <export>, <argtypes>, <args...>)`：直接调用 DLL 导出，参数按类型串声明；不落盘、不经壳层，是 XLM 里最"干净"的原语。
- `=REGISTER(<dll>, <export>, <argtypes>)` 后用返回的调用号调用：把 `CALL` 拆成注册 + 调用两步，可复用。
- `=HALT()`：提前终止宏求值，常用于混淆里切断后续可见语句。

自动触发依赖命名约定：宏表里定义 `Auto_Open`（老式）即可在打开时执行，`Auto_Close` 在关闭时执行。此外 XLM 可以通过**定义名**（Defined Name）把公式挂到一个名字上，再由 `Workbook_Open` 或用户动作求值；这种形态在 XML 里表现为 `xl/workbook.xml` 的 `definedNames`，不落在单元格里，`olevba` 与普通公式扫描都会漏。

### 时效性：当前版本窗口与失效分层

- **格式层（1997 至今未变）**：XLL 的 DLL + 导出契约、XLM 的 `xm:macrosheet` 存储、`OPEN` 注册表自启，全部跨 Office 2016/2019/2021/365 稳定，无版本依赖。这一层不会「失效」，只会被上层策略遮住。
- **VBA 宏（2022-04 起）**：带 MOTW 的 Office 文件默认阻止 VBA 宏执行，用户在黄条上点「启用内容」才能跑；管理员可用组策略/Intune 统一关闭该提示。影响的是 `.xlsm`/`.docm` 里的 VBA，**不影响 XLL 加载**。
- **XLM 宏（2024 起逐步默认禁止）**：Microsoft 365 Apps 的更新通道开始默认禁用 Excel 4.0 宏执行，需要在 Trust Center / 策略里显式开启才恢复。当前状态：**默认封堵、策略可放行、旧版本与未更新客户端仍可执行**。判断某台机器是否已生效，看 `Excel\Security` 下的策略键值与 Office 更新通道，不要只看 Windows 版本。
- **XLL（未封堵，但被签名与位置约束）**：XLL 不在「阻止 Internet 宏」的覆盖范围内，截至 2026 年仍是**条件可用**——需要过 Trust Center 三闸之一，或落到受信任位置。2023–2025 的收敛点在企业侧而非格式侧：ASR、WDAC、Smart App Control 把「未签名 XLL 从用户目录加载」列进可疑行为。
- **失效原因分层**：格式没变；封堵发生在策略默认值（XLM 默认禁止）、内容来源判定（MOTW 写 `Zone.Identifier`）与执行链遥测（Office 遥测记录 XLM 被拦事件）三个位置。因此「样本在我机器上不跑」通常不是样本坏了，而是这三层里某一层生效，验证时必须把三层状态分别取出来。

### 检测面：进程树、镜像加载与注册表写入

三组事件足够覆盖大多数场景：

- **进程树**：`EXCEL.EXE → cmd.exe/powershell.exe/mshta.exe`。XLM 的 `EXEC` 与 XLL 里 `WinExec`/`CreateProcess` 都会留下这条边。注意 Excel 也会正常拉起 `splwow64.exe`（打印）与 `MSOXMLED.EXE`，别误报。
- **镜像加载**：Sysmon EID 7，`ImageLoaded` 以 `.xll` 结尾，或 `Image` 为 `EXCEL.EXE` 且 `Signed=false`。EID 7 默认不开，需要显式配置 `ImageLoad` 规则并注意它对性能的影响。
- **注册表写入**：EID 13 命中 `...\Excel\Options\OPEN*`、`...\Excel\Addins\*`、`...\Excel\Security\Trusted Locations\*`。这三条键的写入在正常办公里极少，命中即高价值。

Office 自身遥测（`Microsoft-Office-*` 通道与 `Telemetry` 事件）会记录「XLM 宏被策略阻止」，字段名随版本变化，适合做**验证**而不适合做**首检**。

## 攻击链与解题流程

### Step 1 识别容器类型与入口

**目的**：在动手解析前先分清这是 XLL、XLAM、带 VBA 的 XLSM，还是只有 XLM 宏表的工作簿，四者的分析工具链完全不同。

**命令**：

```powershell
# 文件类型与位宽
Get-Item .\sample.* | Select-Object Name,Length
Format-Hex .\sample.xll -Count 2 | Out-String
# 工作簿内部结构
7z l .\book.xlsm | Select-String "macrosheets|vbaProject|activeX"
# 加载项导出表
dumpbin /exports .\probe.xll | Select-String -Pattern "xlAuto(Open|Close|Add|Remove|Free)"
```

**失败分支**：`dumpbin` 不可用时改 `python pefile` 或 CFF Explorer 的 Export Directory；`7z` 打不开说明不是 OOXML（可能是 BIFF8 老 `.xls`），改走 `oledump.py` 看 OLE 流，再判断是否含 `Workbook` 流中的 XLM 宏表。

### Step 2 定位加载路径与信任状态

**目的**：确定样本是「靠文档内容触发」还是「靠机器上的注册表状态自启」，这决定复现时要不要重启 Excel、要不要先改注册表。

**命令**：

```powershell
# 来源标记
Get-Item -Stream Zone.Identifier .\book.xlsm -ErrorAction SilentlyContinue
# 签名
Get-AuthenticodeSignature .\probe.xll | Format-List Status,SignerCertificate
# 受信任位置
Get-ChildItem "HKCU:\Software\Microsoft\Office\16.0\Excel\Security\Trusted Locations" |
  ForEach-Object { Get-ItemProperty $_.PSPath } | Select-Object Path,AllowSubfolders
# 自启位
Get-ItemProperty "HKCU:\Software\Microsoft\Office\16.0\Excel\Options" | Format-List OPEN*
```

**失败分支**：`16.0` 不存在时枚举 `15.0`/`14.0`（Office 2013/2010）；HKCU 干净但行为仍出现，去查 `HKLM\Software\Microsoft\Office\Excel\Addins` 与 `HKEY_CLASSES_ROOT\Excel.AddIn` 的机器级登记。

### Step 3 复现最小原语

**目的**：用自建探针验证「这台机器到底放不放行 XLL 加载」，把策略问题与样本问题分开。探针只写一行标记到临时目录，不执行任何外部命令。

**命令**（伪代码，需自行编译为 32/64 位与目标 Office 一致）：

```c
// probe.c —— 仅用于验证加载契约，不包含任何执行逻辑
#include <windows.h>
__declspec(dllexport) int __stdcall xlAutoOpen(void) {
    HANDLE h = CreateFileA(getenv("TEMP") /* 拼上 \xll_probe.log */, ...);
    WriteFile(h, "loaded", 6, ...);   // 只留痕
    CloseHandle(h);
    return 1;                          // 返回 1 表示注册成功
}
// 编译：cl /LD /Fe:probe.xll probe.c
```

**失败分支**：Excel 报「不是有效加载项」→ 检查导出名是否被修饰、是否 32/64 位错配；探针被静默忽略 → 三闸里有开关生效，回到 Step 2 逐项放开；探针加载了但没有写文件 → 受保护视图或 AppContainer 下 `%TEMP%` 重定向，换 `%LOCALAPPDATA%` 并检查 `ImageLoad` 事件确认已加载。

### Step 4 观察执行与遥测

**目的**：把「执行了」变成可复现的证据链，确认子进程、文件落地与注册表写入，避免只凭一条黄条下结论。

**命令**：

```powershell
# Sysmon：抓 Excel 会话的全部行为
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 2000 |
  Where-Object { $_.Message -match "EXCEL.EXE" } |
  Select-Object TimeCreated,Id,Message | Format-List
# Procmon 过滤（GUI）：Process Name is EXCEL.EXE，Operation 关注 Process Create / Load Image / RegSetValue
procmon /Quiet /Minimized /BackingFile C:\tmp\excel.pml
```

**失败分支**：Sysmon 无 EID 7 → 配置里没开 `ImageLoad`，改用 Procmon 的 `Load Image` 操作；事件被大量噪声淹没 → 先按 `ProcessGuid` 收敛到一次 Excel 会话，再按时间窗裁剪；进程树里只有 `EXCEL.EXE` 没有子进程 → 执行发生在 Excel 进程内（`CALL` 原语），改看 `Load Image` 与 `Create File`。

### Step 5 固化检测与失效验证

**目的**：把结论落成可复用的检测规则与「版本—状态」矩阵，避免把某一版能用写成通用可用。

**命令**：

```powershell
# 检测规则草样：导出名 + 非微软签名路径
# （YARA 结构示意，字符串取自导出表而非样本字节）
# rule XLL_Addin_Probe { strings: $a = "xlAutoOpen" ascii wide
#   condition: uint16(0) == 0x5A4D and $a and filesize < 5MB }
# 策略面核对
Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions
```

**失败分支**：YARA 命中大量正常加载项 → 加路径条件（`Downloads`/`Temp`/`%APPDATA%`）与签名条件收窄；ASR 规则在这台机器上未启用 → 记录 GUI 状态而非假设已启用；跨版本复现结论不一致 → 把 Excel 构建号、更新通道、Trust Center 三闸状态一起记入矩阵，别只写「Windows 11 可用」。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价/检测面 |
|---|---|---|---|
| `AddIns.Add` 引导 | 文档内已有 VBA 执行权 | 写 `Addins` 键并出现在管理器 | 管理器可见、EID 13 命中 |
| 注册表 `OPEN` 自启 | 已获得 HKCU 写权限 | 不进管理器、不需交互 | 键名固定，检测点唯一且稳定 |
| `Addins` + `LoadBehavior=3` | 目标是 COM 加载项而非 XLL | 走 COM 注册，非导出契约 | 需先注册 CLSID，`mscoree` 加载可见 |
| `.xlam` + `Workbook_Open` | 只要用户打开 Excel | 纯 VBA，2022 后受 MOTW 闸 | 黄条提示明显，宏日志可查 |
| XLM `Auto_Open` | 已能打开 `.xlsm` | 不依赖 VBA 工程 | XLM 默认封堵后大面积失效 |
| XLM 定义名绑定 | 需要躲避单元格扫描 | 公式在 `definedNames` 里 | 需解析 `workbook.xml` 才可见 |
| `.xlsb` 内的宏表 | 目标按扩展名做白名单 | 二进制工作簿，解析器少 | 工具覆盖差，也意味着检测弱 |
| XLL 从 UNC/WebDAV 加载 | 受信任位置跨网络 | 位置豁免优先于签名 | 网络访问与 SMB 遥测显眼 |
| 复用同发布者证书 | 已有可信签名证书 | 签名通过但主体异常 | 证书主体与历史样本可比对 |

`OPEN` 变体值得单独说明：它把路径写进 REG_SZ，值里含完整文件路径，Excel 启动时按 `OPEN`、`OPEN1`… 顺序打开。文件被删除后 Excel 会静默跳过而不是报错，所以「键在、文件不在」的残留状态在取证时很常见，不能据此判定未执行。

## 工具与脚本模板

1. **dumpbin**（VS 开发者命令提示符）：`dumpbin /exports`、`/headers`、`/dependents`。判断导出名与位宽的第一工具，`/exports` 输出的 name 列直接决定 Excel 认不认。
2. **CFF Explorer / PE-bear**：图形化看导出表、导入表、节表；PE-bear 对畸形 PE 容错更好，适合被加壳或手工改过节的样本。
3. **PEStudio**：一次性给出签名、熵、导入、字符串与 `Indicators`，适合快速给样本定级，别把它当结论。
4. **oletools（olevba / oleid / mraptor）**：`olevba -a book.xlsm` 看 VBA 与自动执行关键字；对 XLM 只能报「未发现 VBA」，这是设计使然。
5. **XLMMacroDeobfuscator**：`xlmdeobfuscator -f book.xlsm --extract-only`，能还原 XLM 的 `EXEC/CALL/REGISTER` 调用序列并重算单元格引用，是 XLM 分析的主力。
6. **oledump.py**：按 OLE 流逐条列出，`-s 7 -v` 可直接看 `Workbook` 流里的记录，适合 BIFF8 老样本。
7. **7-Zip**：`7z l` / `7z x` 拆 OOXML，比手工解 zip 快；确认 `xl/macrosheets/` 与 `xl/vbaProject.bin` 是否并存。
8. **Process Monitor**：过滤 `Process Name is EXCEL.EXE`，看 `Process Create`、`Load Image`、`RegSetValue`、`Create File`，是复现阶段唯一能给出完整时序的工具。
9. **Sysmon**：EID 1/7/11/13 四件套；`ImageLoad` 规则要显式配置，否则 EID 7 不出现。
10. **Sigcheck**：`sigcheck -a -h sample.xll`，一次给出签名状态、证书链、哈希与版本信息，适合批量过样本。
11. **Autoruns**：`-a *` 看 Office 相关自启点，`Options\OPEN` 不一定在默认视图里，需要开 `Hide empty locations` 之外的全部页签。
12. **YARA**：按导出名、`ITSF`/`MZ` 头、`xm:macrosheet` 字符串写规则；导出名是稳定的语义特征，比字节串耐改。

最小体检脚本：只读解析 PE 导出表并检查 MOTW，不加载模块、不执行样本。

```python
#!/usr/bin/env python3
# xll_triage.py —— XLL/PE 加载项体检：纯解析，不 import 样本代码
import struct, sys, os

def rva2off(secs, rva):
    """把 RVA 映射到文件偏移，节表为空时返回 None"""
    for va, vsz, raw, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            return raw + (rva - va)
    return None

def exports(path):
    """返回 (machine, 导出名列表)，解析失败返回 (None, [])"""
    d = open(path, "rb").read()
    if d[:2] != b"MZ":
        return None, []
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    if d[pe:pe + 4] != b"PE\0\0":
        return None, []
    machine, nsec = struct.unpack_from("<HH", d, pe + 4)
    optsz = struct.unpack_from("<H", d, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", d, opt)[0]
    dd = opt + (96 if magic == 0x10B else 112)          # PE32 / PE32+
    secoff = opt + optsz
    secs = []
    for i in range(nsec):
        b = secoff + i * 40
        vsz, va, rsz, raw = struct.unpack_from("<IIII", d, b + 8)
        secs.append((va, vsz, raw, rsz))
    erva = struct.unpack_from("<I", d, dd)[0]           # 导出目录 RVA
    if not erva:
        return machine, []
    eo = rva2off(secs, erva)
    if eo is None:
        return machine, []
    nfun, nname = struct.unpack_from("<II", d, eo + 20)[0], struct.unpack_from("<I", d, eo + 24)[0]
    names_rva = struct.unpack_from("<I", d, eo + 32)[0]
    no = rva2off(secs, names_rva)
    out = []
    for i in range(min(nname, 4096)):                   # 上限防止畸形表拖死
        nrva = struct.unpack_from("<I", d, no + i * 4)[0]
        p = rva2off(secs, nrva)
        if p is None:
            continue
        s = d[p:d.index(b"\0", p)].decode("ascii", "replace")
        out.append(s)
    return machine, out

def motw(path):
    """读 NTFS 备用数据流判断来源区，非 Windows 直接返回 unknown"""
    try:
        z = open(path + ":Zone.Identifier", "r", errors="replace").read()
        return "ZoneId=" + (z.split("ZoneId=")[1].split()[0] if "ZoneId=" in z else "?")
    except OSError:
        return "no MOTW"

for p in sys.argv[1:]:
    m, ex = exports(p)
    bit = {0x14C: "x86", 0x8664: "x64", None: "?"}.get(m, hex(m) if m else "?")
    hooks = [x for x in ex if x.lower().startswith("xlauto") or x.lower().startswith("xladdin")]
    print(f"{os.path.basename(p):32} arch={bit:4} exports={len(ex):4} "
          f"hooks={hooks or 'NONE'} {motw(p)}")
```

用法与判读：`python xll_triage.py *.xll`。`hooks=NONE` 说明它不是合法加载项（或导出被修饰名破坏）；`arch` 与目标 Office 位宽不一致时不必再往下试；`ZoneId=3` 而路径又在受信任位置，才是「MOTW 被位置豁免」的组合。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
|---|---|---|
| `dumpbin /exports` 有函数但 Excel 报「不是有效加载项」 | 导出名被 C++ 修饰，或没有 `xlAutoOpen` | `dumpbin /exports` 看 name 列是否裸名；加 `extern "C"` 重编 |
| 加载返回 `0x8007007E` | 位宽不匹配或依赖 DLL 缺失 | `dumpbin /headers` 看 machine；`/dependents` 逐个确认 |
| 探针在开发机可用、在目标机静默 | Trust Center 三闸之一生效 | 逐项读 `Excel\Security` 键值并在 GUI 对照，别只看注册表 |
| `olevba` 对 `.xlsm` 报「无 VBA」但样本确实执行 | 执行体是 XLM 宏表 | `7z l` 看 `xl/macrosheets/`；换 `xlmdeobfuscator` |
| XLM 分析时公式全是 `#NAME?` | 函数名被拆分到隐藏定义名，单元格只剩引用 | 解析 `xl/workbook.xml` 的 `definedNames`，再看 `xl/macrosheets` 全表 |
| Sysmon 收不到 `ImageLoad` 事件 | 配置里未启用 `ImageLoad` 规则 | 查配置文件的 `ImageLoad onmatch`；临时用 Procmon 的 `Load Image` 替代 |
| 自签证书导入根后仍被拒 | 只进了「受信任的根」，没进「受信任的发布者」 | `certmgr.msc` 分别看两个存储；`sigcheck -a` 的 `Signing Certificate` 链 |
| 改完注册表重启 Excel 行为不变 | Excel 退出时不清理、启动时缓存在注册表读取前 | 完全退出所有 Excel 进程（含 `EXCEL.EXE` 残留），必要时注销会话 |

## 进阶方向

- **XLM 默认封堵的精确版本窗口**：不同更新通道（Current/Monthly Enterprise/Semi-Annual）落地时间不同，需要按构建号实测，本文只给「2024 起逐步」的区间，**精确版本未验证**。
- **`CALL` 原语在 Excel 进程内的可见性**：`CALL` 不产生子进程，理论上只留 `Load Image`；若目标 DLL 是已在进程内的系统 DLL，则连镜像加载事件都没有，检测只能依赖 API 调用层遥测（ETW），**未验证**。
- **受信任位置与 OneDrive/SharePoint 同步目录的交互**：云同步路径可能被隐式视为受信任，或反过来被 MOTW 覆盖，两种说法都有，需按租户策略实测。
- **macOS Excel 的 XLL 支持边界**：macOS 上 XLL 的加载行为与 Windows 差异大（导出契约相同、信任模型不同），跨平台样本需要单独建矩阵，**未验证**。

## 参考来源

- [RegisterXLL 方法 (Excel VBA)](https://learn.microsoft.com/en-us/office/vba/api/excel.application.registerxll) （访问于 2026-12-14）
- [Application.Run 方法 (Excel VBA)](https://learn.microsoft.com/en-us/office/vba/api/excel.application.run) （访问于 2026-12-14）
- [Block internet macros in Microsoft 365 Apps](https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked) （访问于 2026-12-14）
- [MITRE ATT&CK T1137.006 Office Application Startup: Add-ins](https://attack.mitre.org/techniques/T1137/006/) （访问于 2026-12-14）
- [MITRE ATT&CK T1204.002 User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/) （访问于 2026-12-14）
- [oletools 官方仓库](https://github.com/decalage2/oletools) （访问于 2026-12-14）
- [XLMMacroDeobfuscator 官方仓库](https://github.com/DissectMalware/XLMMacroDeobfuscator) （访问于 2026-12-14）
- [Sysmon (Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) （访问于 2026-12-14）
