---
title: "CTF Reverse - NSIS 安装包解包与脚本还原"
categories: ["reverse"]
topics:
  - "NSIS PE 布局、overlay 与 firstheader"
  - "zlib/bzip2/LZMA 压缩块与 solid 模式"
  - "Section、回调函数与脚本语义还原"
  - "System::Call 与插件加载的静态识别"
  - "7-Zip 解包、载荷提取与动态验证"
signals:
  - "PE 字符串含 NullsoftInst 或 Nullsoft Install System"
  - "7z l 识别为 NSIS 并列出 $PLUGINSDIR 或 [NSIS].nsi"
  - "exe 末尾 overlay 远大于最后一个节的原始大小"
  - "安装器支持 /S 静默安装与 /D= 指定目录"
  - "可执行文件导入表极小但字符串含 System.dll、nsExec.dll"
  - "弹窗标题为 NSIS Error 或 NSIS 自解压错误"
  - "资源中出现 install.ico、header.bmp 与 wizard.bmp"
  - "安装目录写入后残留 uninst.exe 与 uninst.dat"
load_when: "目标出现上述信号、需要判断 NSIS 版本、解包路径或脚本还原方式时加载本文"
---

# CTF Reverse - NSIS 安装包解包与脚本还原

> **适用版本**：NSIS 2.x（ANSI）与 3.x（Unicode，默认 LZMA solid），7-Zip 21+ 的 NSIS 解析器，覆盖 zlib/bzip2/lzma 三种压缩
> **最后更新**：2026-12-13
> **覆盖**：PE 与 overlay 结构、压缩块与 CRC、Section/回调语义、System::Call 还原、7-Zip 解包、载荷提取与动态验证
> **参考**：NSIS 官方文档与 Reference、7-Zip、PE 格式规范、UPX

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

- 看到 `strings -a` 命中 `Nullsoft Install System v3.10` 一类版本串：这是 NSIS 安装器，版本号可直接决定压缩器与 Unicode 行为。
- 看到 `7z l setup.exe` 输出 `Type = Nsis` 并列出 `$PLUGINSDIR`、`[NSIS].nsi`：7-Zip 已识别脚本与插件目录，可直接解包。
- 看到 PE 最后一个节的文件对齐大小远小于实际文件长度：数据在 **overlay** 中，真实载荷不在节表里。
- 看到 overlay 起始附近出现小端 `EF BE AD DE`（即 `0xDEADBEEF`）：这是 NSIS firstheader 的 `siginfo` 有效标记。
- 看到导入表只有 `kernel32`/`user32` 寥寥数项，但字符串含 `System.dll`、`nsExec.dll`：API 调用被 `System::Call` 与插件隐藏，需从脚本字符串恢复。
- 看到安装器接受 `/S`、`/D=`、`/NCRC`：典型 NSIS 命令行，`/NCRC` 还能跳过完整性校验。
- 看到 `$TEMP\nsxXXXX.tmp` 目录在运行后出现又消失：`$PLUGINSDIR` 的运行时形态，插件与临时载荷都在这里。
- 看到 `uninst.exe` 或 `uninst.dat` 落盘：NSIS 卸载器被写出，卸载器本身可能是第二段载荷。
- 看到资源里有 `NSIS` 图标组与 `DLGINIT` 资源：自绘对话框的初值数据，可反推控件与默认按钮。
- 看到 `NullsoftInst` 但 `7z` 只解出 `[NSIS].nsi` 而没有文件：安装包用了不受支持的自定义压缩或插件，需要手工定位块表。
- 看到安装器只有几百 KB 却释放出几十 MB 内容：载荷在运行时下载，脚本里必有 `InetC`/`URLDownloadToFile`。
- 看到 `$0` 与明文字符串比较后跳转：典型的序列号/口令校验，`StrCmp` 的两侧就是输入与期望值。
- 看到 `ExecWait '"$INSTDIR\svc.exe" -install'`：存在服务安装行为，检查 `CreateService` 与注册表 `Services` 分支。

### 决策：看到 X → 下一步做什么

- 7-Zip 能列出文件 → 直接 `7z x -oout`，再对 `[NSIS].nsi` 做语义阅读，不必先逆 stub。
- 7-Zip 报 `Cannot open the file as archive` → 换 7-Zip 新版本；仍失败则按 overlay + firstheader 手工切块。
- 有 `[NSIS].nsi` 但节区名被抹掉 → 结合字符串表与 `File` 后的目标路径反推节区，不要依赖名字。
- 安装包体积与解出文件总和对不上 → 存在运行时下载或加密载荷，重点看 `System::Call`、`nsExec`、`InetC` 调用。
- 需要看安装行为 → 在干净虚拟机跑 `/S /D=C:\lab`，同时用 Procmon 过滤 `WriteFile` 与 `RegSetValue`。
- 载荷是 shellcode → 从 `System::Call 'kernel32::VirtualAlloc'` 附近回溯参数，dump 后交给 IDA。
- 只想拿 flag → 先 `grep -a` 全部解包文件，再考虑执行；NSIS 题的 flag 常在资源或 `$PLUGINSDIR` 释放物里。
- 安装器要求重启 → 多半写入了 RunOnce 或服务，先查 `[Registry]` 对应的注册表路径再决定是否放行。
- 解包后出现两个 NSIS exe → 外层是 dropper，先分析内层的脚本与节区。
- 脚本里出现 `StrCmp` 比较用户输入 → 直接把比较常量当候选口令，避免爆破。
- 释放物带有效签名但来源可疑 → 区分「合法工具被滥用」与「伪造签名」，看时间戳与证书链。

### 补测清单（命中即止）

1. `file setup.exe; strings -a setup.exe | grep -i -E 'nullsoft|nsis'`：确认家族与版本。
2. `7z l setup.exe`：看是否能列出 `[NSIS].nsi`、`$PLUGINSDIR` 与文件条目。
3. `pefile` 读 `get_overlay_data_start_offset()`：确认 overlay 起点与大小。
4. `xxd -s <overlay> -l 64 setup.exe`：查 `EF BE AD DE` 标记与 firstheader 字段。
5. `7z x setup.exe -oout && ls -la out/$PLUGINSDIR`：确认插件与临时文件。
6. `grep -a -i -E 'VirtualAlloc|powershell|http://' out/\\[NSIS\\].nsi`：定位动态载荷线索。
7. `wine out/setup.exe /S /D=C:\\lab`：在隔离环境观察落盘与注册表写入。
8. `7z l out/$PLUGINSDIR/*.dll`：确认为插件还是伪装成 DLL 的载荷。
9. `binwalk -e setup.exe`：块表损坏时盲扫内嵌 PE 与压缩流。
10. `upx -l setup.exe`：确认 stub 是否被 UPX 二次加壳。

## 核心知识点

六个子节从容器结构走到脚本语义：先确认数据在哪，再确认怎么压，最后确认脚本让安装器做了什么。

### PE 布局、overlay 与 firstheader

- NSIS stub 是 32 位 PE，压缩数据追加在最后一个节之后，因此 `SizeOfImage` 与文件大小严重不符是第一个信号。
- NSIS 2.x 常把数据放在 `.ndata` 节；3.x 更多直接使用 overlay，两种都要按「节尾之后」处理。
- overlay 起始的 firstheader 记录 `flags`、`siginfo`、头部长度、数据块数量与各块偏移，`siginfo == 0xDEADBEEF` 表示结构有效。
- `flags` 的位标记是否启用 CRC、是否 solid 压缩、是否为 Unicode 安装器，读法随大版本略有差异，需结合版本串判断。
- firstheader 之后是压缩块表，每块含解压后大小、压缩后大小与偏移；块边界不对齐，不能按固定步长硬切。
- `.text` 段中的 stub 负责解压、创建 `$PLUGINSDIR`、执行脚本字节码，本身不含业务字符串。
- 资源节保存图标、位图与 `DLGINIT`，`DLGINIT` 是对话框控件初值，可用于还原 UI 与默认路径。
- 卸载器 `uninst.exe` 作为普通文件存储在数据块中，安装时才写出，因此解包能直接拿到。
- 版本串通常在 stub 的 `.rdata` 或资源里，`strings` 比逆向 stub 快得多。
- 若 `siginfo` 不是 `0xDEADBEEF`，要么被加壳/改写，要么根本不是 NSIS，先回到家族判定。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 标准 LZMA 安装包 | 7z 能列出 `[NSIS].nsi` | 直接解包并读脚本 |
| 自定义压缩 | 7z 只识别不列文件 | 手工读块表，按偏移切块 |
| 数据被加密 | 块解压后高熵且无 PE 头 | 找 `System::Call` 的解密循环 |
| 安装包被 UPX | stub 节名 `UPX0/UPX1` | 先 `upx -d` 再按 NSIS 处理 |

### 压缩器、块与 CRC 校验

- `SetCompressor zlib|bzip2|lzma` 决定算法；`/SOLID` 让所有文件共享一个压缩流，随机访问代价高。
- NSIS 3.x 默认 `lzma` + solid，块表里通常只有少数几个大块，按文件边界切分不可行。
- `SetCompressorDictSize` 以 MB 为单位，词典越大压缩率越高，解压需要的内存也越大。
- `SetCompressor /FINAL` 可为卸载器单独指定压缩器，导致同一安装包内出现两种算法。
- `CRCCheck on` 是默认值，运行时校验每个块的 CRC32；`/NCRC` 参数可跳过，改包后常用。
- 解压顺序由块表决定，solid 模式下必须从头解压，不能只取中间块。
- zlib 块头是 `0x78 0x9C/0xDA`，bzip2 是 `BZh`，LZMA 常见 `5D 00 00` 起始；这些 magic 可用于盲扫。
- 7-Zip 的 NSIS 处理器会按块表解压并还原文件名，因此优先用 7-Zip 而不是自己写解压器。
- 若块表损坏，可用 `binwalk`/`7z` 盲扫压缩流，但文件名会丢失，需要靠 PE 头与字符串重建。
- CRC 失败通常意味着文件被截断或二次打包，先比对文件长度与块表声明值。

```bash
# 标准解包与结构观察
file setup.exe
strings -a setup.exe | grep -i -E 'nullsoft|nsis|compressor'
7z l setup.exe
7z x -y setup.exe -oout
ls -la out/ | head
find out -maxdepth 2 -type f -printf '%s\t%p\n' | sort -nr | head
```

### Section、变量与回调函数

- 脚本以 `Section "name"` / `SectionGroup` / `SectionIn` 组织，`SectionIn RO` 表示只读展示、不可取消。
- 节区头保存名字偏移、标志位、代码偏移与长度；`SF_SECGRP`、`SF_SECGRPEND`、`SF_RO`、`SF_BOLD` 等标志决定 UI 行为。
- 全局变量 `$INSTDIR` 是安装目录，`$OUTDIR` 是当前解压目标，`$PLUGINSDIR` 是临时插件目录，`$EXEDIR` 是安装器自身目录。
- 寄存器 `$0`–`$9` 与 `$R0`–`$R9` 常用于保存中间结果，字符串比较后跳转是常见校验形态。
- 回调函数决定执行时机：`.onInit`、`.onGUIInit`、`.onInstSuccess`、`.onInstFailed`、`.onVerifyInstDir`、`.onSelChange`。
- 卸载器有独立回调：`un.onInit`、`un.onUninstSuccess`、`un.onUninstFailed`，恶意逻辑常藏在卸载路径。
- `File` 把文件写入 `$OUTDIR`，`File /r` 递归打包目录，`File /oname=` 改名落盘。
- `WriteRegStr`/`WriteRegDWORD` 写注册表，`CreateShortCut` 建快捷方式，`ExecWait` 同步启动子进程。
- `RequestExecutionLevel admin|user|highest` 决定清单里的提权请求，`admin` 会触发 UAC。
- `SetOverwrite`、`SetOutPath`、`SetShellVarContext` 影响落盘与外壳变量解析，还原行为时要一起看。

### System::Call、插件与动态 API

- `System::Call` 用字符串描述 API 调用，导入表中不会出现对应函数，静态分析必须读字符串。
- 参数类型：`i` 整数、`p` 指针、`t` ANSI 字符串、`w` 宽字符串、`b` 布尔；`r0` 表示寄存器输入，`.r0` 表示输出。
- 典型形态：`System::Call 'kernel32::VirtualAlloc(p 0, i 0x1000, i 0x3000, i 0x40) p .r1'`，随后 `RtlMoveMemory` 写入并 `CreateThread`。
- `nsExec::Exec`、`nsExec::ExecToStack` 调用外部程序，`ExecToStack` 还能取回 stdout，常用于跑 PowerShell。
- `ExecDos`、`InetC`、`Nsis7z` 是常见第三方插件，出现即意味着可能有下载、解压或命令执行。
- 插件以 DLL 形式嵌入，运行时释放到 `$PLUGINSDIR`，因此解包目录里的 `$PLUGINSDIR` 就是插件全集。
- 字符串拼接可绕过关键字扫描，例如把 `powershell` 拆成两段再用 `StrCpy` 合并。
- `System::Call` 也能直接调用 `WinExec`/`ShellExecuteW`，参数里的命令行就是最直接的 IOC。
- 若字符串被 `!define` 或编译期 XOR 处理，需在脚本字节码层还原，不能只看明文。
- 判断恶意性优先看「分配可执行内存 + 写入 + 创建线程」三件套是否同时出现。

```nsi
; 典型的 shellcode 加载形态（还原后）
Section "Run"
  System::Call 'kernel32::VirtualAlloc(p 0, i 0x4000, i 0x3000, i 0x40) p .r0'
  System::Call 'kernel32::RtlMoveMemory(p r0, p r1, i 0x4000)'
  System::Call 'kernel32::CreateThread(p 0, i 0, p r0, p 0, i 0, p 0) p .r2'
  System::Call 'kernel32::WaitForSingleObject(p r2, i 0xFFFFFFFF)'
SectionEnd
```

### 解包、脚本重建与载荷定位

- 7-Zip 的 NSIS 处理器能还原文件名与 `[NSIS].nsi`，是首选路径；版本越新，支持的压缩器越多。
- `[NSIS].nsi` 是反编译出的近似脚本，节区名、`File` 目标与回调通常可读，但注释与宏已丢失。
- 没有 `[NSIS].nsi` 时，脚本字节码仍在数据块中，需按块表定位代码段与字符串表，再按操作码还原。
- 字符串表按「长度 + 内容」存储，Unicode 版本为 UTF-16LE，可先 `strings -el` 粗提。
- 释放物按 `File` 的目标路径落地；`$PLUGINSDIR` 下的 DLL 是插件，`$INSTDIR` 下的是业务文件。
- 大文件常被拆成多个 `File` 调用写入同一路径的不同偏移，需按调用顺序拼接。
- 加密载荷在脚本里表现为「读文件 → 循环 XOR/AES → 写临时文件 → 执行」，定位循环常量即可解密。
- 运行时下载的 URL 可能由多段字符串拼接，需在脚本层做常量折叠后再搜索。
- 单文件安装器可能内含另一个安装器，递归解包直到没有新的 NSIS 特征为止。
- 提取完成后先做 PE 头扫描与熵分析，快速区分业务文件、插件与加密 blob。

### 反分析惯用手法与识别

- `System::Call` 动态解析 API，配合字符串拆分，可让导入表与字符串扫描同时失效。
- `!packhdr` 临时加 UPX，落地后再自解压，节名 `UPX0`/`UPX1` 是最直白的信号。
- 自定义压缩器或修改块表，让通用解包器只识别不落地。
- `IfSilent` 与 `$CMDLINE` 检查让样本在沙箱（无参数）与真实安装（带 `/S`）下走不同分支。
- `Sleep` 与多次 `ExecWait` 制造超时，规避沙箱的短时间行为采集。
- 检测虚拟机常用 `System::Call` 读 `Win32_ComputerSystem`、`Win32_BIOS` 或注册表 `HKLM\HARDWARE\DESCRIPTION`。
- 自删除通过 `cmd /c del` 或 `MoveFileEx` 延迟完成，落盘文件可能在退出后消失。
- 资源节可藏加密 blob，`DLGINIT` 与位图之外的匿名资源要单独提取。
- 版本串可能被改写为其他安装器（如伪装 Inno），但 `siginfo` 与块表结构仍暴露 NSIS 本质。
- 部分样本把关键字符串放进 `System::Call` 的参数里而不进字符串表，此时要扫 stub 的即时数（push imm32）恢复。
- `SetErrorLevel` 与 `Quit` 可让安装器静默失败，退出码成为沙箱判定的误导项，需同时看落盘。
- `CopyFiles`/`Rename` 用于把载荷改名成系统文件名，落盘后要按内容而不是文件名分类。

## 攻击链与解题流程

### Step 1：确认家族、版本与压缩器

**目的**：用最低成本确定是否 NSIS、哪个大版本、用了什么压缩，决定后续工具链。
**命令**：`file setup.exe; strings -a setup.exe | grep -i -E 'nullsoft|nsis'; 7z l setup.exe | head -30`
**失败分支**：字符串被抹掉时改看 overlay 的 `EF BE AD DE` 与块表结构；若 7z 完全不识别，用 `pefile` 打印 overlay 偏移并 `xxd` 人工确认。

### Step 2：解包并建立文件清单

**目的**：拿到 `[NSIS].nsi`、`$PLUGINSDIR` 与全部释放物，形成可检索的目录树。
**命令**：`7z x -y setup.exe -oout; find out -type f -printf '%s\t%p\n' | sort -nr | head -20`
**失败分支**：只出脚本不出文件时，按块表手工切块并用 `binwalk` 找压缩流；若块表加密，转 Step 3 从脚本字节码定位解密例程。

### Step 3：还原脚本语义与执行顺序

**目的**：确认安装器在什么条件下写什么文件、调什么 API、连什么地址。
**命令**：`grep -n -E 'Section|Function|System::Call|nsExec|ExecWait|File ' out/\\[NSIS\\].nsi`
**失败分支**：脚本不可读时，用 `strings -el` 提取 UTF-16 字符串表，按 `VirtualAlloc`、`http`、`powershell` 关键字回溯调用点；仍无线索则直接动态跟踪。

### Step 4：定位并解密真实载荷

**目的**：把加密/拼接/下载得到的载荷还原为可分析的 PE 或 shellcode。
**命令**：`7z l out/*.exe; grep -a -i 'flag' -r out; python carve.py out/setup.exe`
**失败分支**：载荷仅在运行时解密时，在 `VirtualAlloc` 返回处下断点 dump；若是下载型，改 hosts 指向本地 HTTP 服务并复用原 URL 路径。

### Step 5：隔离运行与行为验证

**目的**：确认落盘、注册表、网络与自启动行为，验证静态结论。
**命令**：`wine out/setup.exe /S /D=C:\\lab`，同时 Procmon 过滤 `WriteFile`、`RegSetValue`、`TCP Connect`。
**失败分支**：Wine 下行为不全时改用 Windows 虚拟机快照；若安装器检测环境拒绝运行，先在 Step 3 找到检测分支并 patch 脚本/内存标志。

## 常见变体与绕过

- **LZMA solid 型**：3.x 默认配置，块表只有少数大块；判据是 7z 解包耗时明显、单文件无法独立取出。
- **zlib 老式安装包**：2.x 常见，块小且多；判据是 `7z l` 条目多、解压 fast，`strings` 能直接看到文件名。
- **Unicode 安装器**：字符串为 UTF-16LE；判据是 `strings -a` 几乎无中文，`strings -el` 却能读出完整路径。
- **多语言 MUI 型**：`$LANGUAGE` 与 `MUI_LANGUAGE` 决定界面；判据是资源里出现多份 `NSIS` 语言表与同一字符串的多语言版本。
- **自绘 UI（nsDialogs）**：`DLGINIT` 与 `nsDialogs::Create` 组合；判据是资源里有 `DLGINIT` 且脚本出现大量 `nsDialogs::` 调用。
- **下载型 dropper**：`InetC`/`URLDownloadToFile` 拉第二段；判据是脚本含 URL 且 `File` 只写一个很小的 loader。
- **插件型 shellcode**：`System::Call` 分配可执行内存；判据是 `VirtualAlloc` + `RtlMoveMemory` + `CreateThread` 连续出现。
- **UPX 加壳型**：stub 节名 `UPX0`/`UPX1`；判据是 `upx -l` 能识别，脱壳后重新出现 NSIS 版本串。
- **改装/中文化 NSIS**：版本串被替换、资源被换；判据是 `siginfo` 仍是 `0xDEADBEEF` 但字符串版本与块表布局不匹配官方发布。
- **卸载器载荷**：恶意逻辑只在 `un.onInit` 触发；判据是安装阶段无异常，卸载时才开始外联或删文件。
- **嵌套安装器**：外层只负责释放内层 setup；判据是解包目录里出现第二个带 NSIS 特征的 exe。
- **快速失败型**：检测到分析环境就直接 `Quit`；判据是退出码为 0 但没有任何文件/注册表落盘。
- **资源隐藏型**：载荷放 PE 资源而非数据块；判据是 7z 解出文件总和远小于资源节体积。
- **服务安装型**：释放服务程序并 `CreateService`；判据是 `sc query` 出现新的服务名与对应 ImagePath。
- **双压缩器型**：`SetCompressor /FINAL` 让卸载器用另一算法；判据是 `uninst.exe` 的熵与主载荷明显不同。
- **延迟触发型**：安装完成后 `Sleep` 或写 RunOnce 延迟执行；判据是安装阶段无外联，重启后才出现行为。

## 工具与脚本模板

- `7z l setup.exe`：列 NSIS 条目，确认是否支持该压缩器与能否看到 `[NSIS].nsi`。
- `7z x setup.exe -oout`：解包到目录，保留 `$PLUGINSDIR` 与相对路径。
- `strings -a` / `strings -el`：分别提取 ANSI 与 UTF-16LE 字符串，Unicode 安装器必须用后者。
- `pefile`：读节表、overlay 偏移、资源目录，脚本化定位数据区。
- `binwalk`：盲扫压缩流与内嵌 PE，块表损坏时的兜底。
- `CFF Explorer`：GUI 查看节表、overlay、资源与导入表，适合快速确认布局。
- `Resource Hacker`：提取图标、位图、`DLGINIT` 与版本信息。
- `Detect It Easy`：识别 NSIS、UPX 与编译器，给出熵与节区视图。
- `x64dbg`：在 `VirtualAlloc`、`CreateProcessW`、`WinExec` 下断点，抓运行时解密。
- `Procmon`：过滤文件、注册表、网络，还原安装行为的完整时序。
- `Process Hacker`：查看子进程树与注入模块，识别 `$PLUGINSDIR` 释放的 DLL。
- `Wine`：Linux 下快速跑 `/S` 安装，配合 `strace` 看系统调用。
- `makensis`：重编译改过的 `.nsi`，验证脚本语义或构造复现包。
- `upx -d`：脱掉 stub 的外层壳，恢复可读的 NSIS 结构。
- `nsisdec`/NSIS Decompiler：从字节码近似恢复脚本，输出质量随版本波动，需人工校对。
- `xxd`：按偏移查看 overlay 与块表，确认 `siginfo` 与长度字段。
- `7z l -slt`：输出每个条目的属性（大小、CRC、时间），便于与块表对账。
- `strace -f -e trace=file,network`：Linux/Wine 下抓安装器的文件与网络系统调用。
- `capa`：对解出的 PE 做能力识别，快速判断下载、注入、持久化等行为。

```python
# 定位 NSIS overlay 与 firstheader，输出块表附近的十六进制
import struct, sys
data = open(sys.argv[1], "rb").read()
needle = struct.pack("<I", 0xDEADBEEF)
offs = [i for i in range(0, len(data) - 4, 4) if data[i:i+4] == needle]
print("size", len(data), "siginfo hits", [hex(o) for o in offs[:8]])
for off in offs[:3]:
    start = max(0, off - 16)
    print(hex(start), data[start:start+64].hex(" "))
```

依赖：Python 3.8+ 标准库。`siginfo` 命中不唯一，需结合版本串与块表合理性人工确认。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 7z 报无法作为归档打开 | 7-Zip 版本过旧或压缩器被改 | 升级 7-Zip，再退回 overlay 手工切块 |
| 解出的 `[NSIS].nsi` 只有片段 | 反编译只覆盖可识别节区 | 结合字符串表与 `File` 目标补全 |
| 解包文件总和对不上体积 | 存在运行时下载或加密块 | 查 `InetC`、`System::Call` 与高熵 blob |
| 改了文件后安装报 CRC 错 | 块 CRC 与内容绑定 | 重算 CRC 或用 `/NCRC` 跳过 |
| Wine 下安装无任何落盘 | 检测到非 Windows 环境 | 换 Windows 虚拟机，或 patch 检测分支 |
| `strings` 看不到中文 | Unicode 安装器 | 改用 `strings -el` |
| UPX 脱壳后仍无 NSIS 特征 | 数据被二次加密 | 回到脚本字节码层找解密例程 |
| 解包目录缺少目标 exe | 载荷由脚本运行时生成或下载 | 查 `File` 的写入路径与 `InetC` 调用 |

- 验证：`7z l` 能列出至少一个可执行文件与 `[NSIS].nsi`，才算解包成功而非只识别。
- 验证：解出的 `setup.nsi` 中 `Section` 数量与 `7z l` 的目录层级对得上，才算脚本重建可信。
- 验证：`/NCRC` 下修改后的安装器能跑完，说明 CRC 是唯一阻碍。
- 验证：在 Procmon 中看到目标文件被写入 `C:\lab` 且进程树无异常外联，才算行为复现成功。
- 验证：dump 出的内存段以 `MZ` 开头或含有效 shellcode 跳转，才算载荷定位正确。

## 进阶方向

- 研究 NSIS 字节码格式：按操作码还原 `StrCmp`/`IntCmp` 分支，比较人工反编译与 7-Zip 输出的差异。
- 构造自定义压缩器的安装包，测试 7-Zip 与 `nsisdec` 的识别边界，记录失败时的块表特征。
- 分析 `System::Call` 的类型字符串语法，写一个把调用串翻译为 IDA 伪代码的转换器。
- 对比 ANSI 与 Unicode 两个版本同一脚本的字符串表布局，验证偏移计算差异。
- 研究 `$PLUGINSDIR` 的创建与清理时序，寻找安装中断后残留插件的取证价值。
- 在 Wine 与 Windows 下同时跑 `/S`，对比文件/注册表差异，定位环境检测分支。
- 把 NSIS 解包流程接入自动化管线，对批量样本做版本聚类与 IOC 提取。
- 研究 NSIS 插件 ABI：写一个最小插件记录 `System::Call` 的调用序列，作为动态分析的探针。

## 参考来源

- NSIS 官方文档 — https://nsis.sourceforge.io/Docs/ （访问于 2026-12-13）
- NSIS Reference（命令与指令索引） — https://nsis.sourceforge.io/Reference/ （访问于 2026-12-13）
- NSIS SetCompressor 参考 — https://nsis.sourceforge.io/Reference/SetCompressor （访问于 2026-12-13）
- NSIS System 插件参考 — https://nsis.sourceforge.io/Reference/System （访问于 2026-12-13）
- NSIS Compressor 说明 — https://nsis.sourceforge.io/Compressor （访问于 2026-12-13）
- NSIS 源码镜像 — https://github.com/kichik/nsis （访问于 2026-12-13）
- 7-Zip 官方网站 — https://www.7-zip.org/ （访问于 2026-12-13）
- Microsoft PE Format 规范 — https://learn.microsoft.com/en-us/windows/win32/debug/pe-format （访问于 2026-12-13）
- UPX 官方站点 — https://upx.github.io/ （访问于 2026-12-13）
