---
title: "CTF Reverse - Donut PE 转 Shellcode 加载"
categories: ["reverse"]
topics:
  - "Donut 的模块选择与入口参数"
  - "AMSI 与 WLDP 绕过参数"
  - "内存中手工映射的 PE 结构"
  - "CLR 托管载荷的加载路径"
  - "Donut 产物的检测面"
signals:
  - "私有内存页首为 MZ/PE 头，但进程模块列表中不存在该映像"
  - "线程起始地址落在 MEM_PRIVATE 且可执行的内存区域"
  - "进程加载 clr.dll / mscoree.dll，随后出现无磁盘路径的程序集"
  - "导入表同时出现 VirtualAlloc、VirtualProtect 与 LoadLibraryA/GetProcAddress"
  - "二进制尾部存在高熵数据块，偏移与 PE 载荷长度呈固定关系"
  - ".NET 进程中出现 Assembly.Load(byte[]) 产生的动态程序集"
  - "命令行或配置中出现 Donut 的 -a/-b/-e/-z/-f/-o/-p 参数形态"
  - "Sysmon EventID 7 记录到 clr.dll 被非 .NET 宿主进程加载"
load_when: "在样本或题目中遇到内存里出现完整 PE 头却不在模块列表、或需要把 PE/.NET 程序集转成位置无关 shellcode 时加载本文。"
---

# CTF Reverse - Donut PE 转 Shellcode 加载

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)、24H2 (26100)；Donut v1.0 系列；.NET Framework 4.8.1（CLR v4）
> **最后更新**：2026-12-14
> **覆盖**：Donut 把原生 PE / .NET 程序集转成 shellcode 后的产物结构、参数语义、AMSI/WLDP 绕过在今天的实际状态、CLR 托管加载路径与内存取证证据；不覆盖分段下载与 stage2 投递
> **参考**：TheWover/donut 官方仓库；Microsoft Learn《Antimalware Scan Interface (AMSI)》《PE Format》《CLR Hosting Interfaces》《Assembly.Load》
> **边界**：staged loader 的分段下载、stage2 解密与投递链归 `knowledge/pwn-shellcode-staged-loader.md`，本文只讲 Donut 产物的内部结构、参数与 CLR 加载路径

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

1. **内存页首是 `MZ` 但模块列表里没有它**：遍历 `EnumProcessModules` / `CreateToolhelp32Snapshot` 拿不到该基址，而 `VirtualQuery` 显示 `Type=MEM_PRIVATE`。含义：PE 被手工映射而非 `LoadLibrary` 加载。下一步：`pe-sieve64.exe /pid <pid> /dmode 3`，看它是否把该页标为 “PE header in private memory”。
2. **线程起始地址在私有可执行页**：`System Informer` 的线程页显示 `StartAddress` 不属于任何模块。含义：Donut stub 或载荷入口被 `CreateThread` 直接调用。下一步：dump 该线程的栈，找返回地址落在哪块内存。
3. **进程加载了 `clr.dll` / `mscoree.dll` 却没有对应 .NET 宿主**：正常只应出现在 .NET 应用里，Donut 的 native 载荷也可能为了托管载荷现场拉起 CLR。下一步：`Sysmon EventID 7` 查 `ImageLoaded` 字段里 `clr.dll` 的加载时间点，与私有可执行页出现的时间对齐。
4. **`.NET` 进程里出现无路径程序集**：`AppDomain.CurrentDomain.GetAssemblies()` 中某程序集的 `Location` 为空或抛异常。含义：该程序集由 `Assembly.Load(byte[])` 从内存加载。下一步：在 CLR 事件或调试器里对该程序集取 `FullName`，与磁盘上任何文件比对。
5. **尾部高熵数据块**：样本末端一段熵接近 8 的数据，长度是 16 的整数倍，前面紧跟一段结构化的头部。含义：Donut 用压缩 + 加密保存原始 PE（加密选项开启时载荷不可静态读取）。下一步：在 `VirtualAlloc` 返回后 dump 解密结果，找 `MZ`。
6. **导入表组合异常**：同时导入 `VirtualAlloc`/`VirtualProtect`/`LoadLibraryA`/`GetProcAddress`，却不导入任何常规业务 API。含义：样本自带反射加载器。下一步：`dumpbin /imports` 导出清单，按调用顺序复现映射流程。
7. **Donut 参数痕迹**：命令行、配置文件或狩猎规则命中 `-a`/`-b`/`-e`/`-z`/`-f`/`-o`/`-p` 这一组短选项。含义：攻击链里有 Donut 参与（可能是生成阶段，也可能写在说明文件里）。下一步：按参数还原产物配置，先猜加密与压缩等级。
8. **ETW/AMSI 事件缺失或异常**：托管载荷执行前本应有 AMSI 扫描事件，实际缺失；或出现对 `amsi.dll` 内存的写入。含义：Donut 的 AMSI patch 生效。下一步：比对 `Microsoft-Antimalware-Scan-Interface` provider 的事件序列，确认是否有“扫描被跳过”的空洞。

## 核心知识点

### Donut 的输入选择：模块、入口与参数

Donut 的输入是“可执行体”，输出是“位置无关 shellcode”。它接受三类输入，加载路径各不相同：

- **原生 PE（exe/dll）**：按 PE 规范手工映射到内存，再调用入口。DLL 默认走导出函数（未指定时通常是 `DllMain` 语义的初始化路径），EXE 走 `AddressOfEntryPoint`。
- **.NET 程序集**：不直接映射 PE，而是先拉起 CLR，再通过反射加载程序集、定位类型与方法、带参数调用。入口选择涉及命名空间、类名、方法名三元组，未指定时用默认入口。
- **脚本类载荷**：由宿主组件解释执行，本质仍是“在进程内构造执行环境”，与 PE 映射是两条完全不同的代码路径。

参数是理解产物的关键：`-p` 把载荷参数打包进实例结构（加载器在调用入口前注入，native 与 .NET 的注入点不同）；`-o` 决定输出文件；`-f` 决定输出的是裸二进制、Base64、C 数组还是 PowerShell/Python 载体。**同一份载荷换 `-f` 只改变外层包装，不改变内部 PE 结构**，因此 CTF 里换载体不等于换技术。

一个必须记住的事实：Donut 的产物**不是 PE**，而是一段“加载器 stub + 配置实例 + 加密载荷”的连续字节。把产物当 PE 丢进 IDA 会看到一堆无法识别的字节，正确做法是从偏移 0 按 shellcode 反汇编。

### AMSI 与 WLDP 绕过：参数面与当前状态

托管载荷在进入 CLR 前有两道系统闸门：

- **AMSI**：`amsi.dll!AmsiScanBuffer` 会对交给 CLR 的字节做扫描，扫描结果直接决定加载是否被拒。Donut 的绕过方式是运行时改写该函数的入口字节，使扫描恒返回“干净”的结果；实现上就是把开头改成“立即返回某个固定值”的指令形态（`mov eax, imm32; ret` 一类），**只描述形态，不抄字节**。
- **WLDP**：`wldp.dll` 的锁定策略查询决定“是否允许从内存加载程序集”。在 WDAC/AppLocker 强制环境下，`Assembly.Load(byte[])` 会被这条策略拦下；绕过同样是改写查询函数的返回值。

Donut 用 `-a`/`-b` 两个等级参数控制“绕过失败时怎么办”（继续 / 中止），具体默认值与等级语义**跨版本有变化，必须以目标版本的 `donut -h` 输出为准**。这一点在 CTF 里经常被忽略：题目给的产物可能来自旧版本，按新版默认值去推会得出错误结论。

当前状态要分三层看：

- **原语仍成立**：`AmsiScanBuffer` 与 `wldp.dll` 的导出没有消失，改写字节仍然能让当次扫描通过。
- **需要额外前置**：改写动作本身是高签名行为，Defender 的 tamper protection、EDR 的用户态 hook 与 ETW-TI 都会记录或阻断；要成功必须先在目标机上获得“能改系统 DLL 内存”的条件。
- **已被默认策略封堵**：启用 WDAC 强制模式 + 新版 Defender 的机器上，纯内存 .NET 加载通常直接被拦，且留下明确事件；这也是为什么 2024 年后真实样本更多改用“先落盘再加载”或“白名单宿主”。

### 生成的 shellcode 在内存中的 PE 结构

Donut stub 执行后做的事，与教科书反射加载器一致，但顺序值得记住，因为每一步都在内存里留下可辨识的痕迹：

1. **解密与解压**：实例结构里记录了加密/压缩类型与长度，stub 分配内存后还原出原始 PE 映像。`-e` 关闭加密时，原始 `MZ` 在产物里就是明文——这是 CTF 里最快的突破口。
2. **分配映像空间**：按 `SizeOfImage` 申请内存（`VirtualAlloc` 或 `NtAllocateVirtualMemory`），此时页属性通常是 RW。
3. **逐节复制**：按节表把 `PointerToRawData` 处的内容搬到 `VirtualAddress`，长度用 `SizeOfRawData`；`SizeOfRawData > VirtualSize` 时多余部分要截断。
4. **重定位**：遍历 `.reloc` 的 `IMAGE_BASE_RELOCATION` 块，按 type（32 位 `HIGHLOW`、64 位 `DIR64`）修正绝对地址。
5. **解析导入**：用 `LoadLibraryA`/`GetProcAddress`（或 `LdrLoadDll`/`LdrGetProcedureAddress`）填充 IAT。
6. **调用入口**：DLL 走 `DllMain` 语义，EXE 走 `AddressOfEntryPoint`，常在 `CreateThread` 里完成。

映射完成后，内存页里 `IMAGE_DOS_HEADER.e_lfanew` 仍指向 `PE\0\0`，节名默认保留（`-e` 的随机化选项会改），`SizeOfImage` 与节对齐都合法——**唯一的异常是它不在模块链表里**。所以内存扫描的判据不是“有没有 PE 头”，而是“PE 头是否出现在 `MEM_PRIVATE` 且未注册为模块的页上”。

### CLR 托管载荷的加载路径

.NET 载荷的路径与 native 完全不同，理解它才能解释内存取证里看到的现象：

- **拉起 CLR**：通过 `mscoree.dll` 的 `CLRCreateInstance` 获取 `ICLRMetaHost`，枚举已安装运行时（v2/v4 两代），拿 `ICLRRuntimeInfo` 的运行时宿主接口并 `Start()`。机器上只装了 .NET Framework 4.x 时，v2 路径会失败，这是“同一产物在 A 机能跑、B 机不能”的常见原因。
- **进入托管世界**：Donut 在 CLR 内运行一个宿主程序集，由它调用 `Assembly.Load(byte[])` 把目标程序集从内存读入——注意这里的字节数组就是上一步解密出来的 PE，全程不落盘。
- **反射调用**：`GetType(命名空间.类)` → `GetMethod(方法)` → `Invoke`，参数来自 `-p`。入口三元组写错时表现为“程序集加载成功但什么都没发生”，对排查非常不友好。
- **可观测证据**：内存中会多出“无磁盘路径”的程序集；进程会加载 `clr.dll`/`mscoree.dll`；AMSI 若未被绕过，会在 `Assembly.Load` 前留下扫描事件。

对 CTF 而言，判断“这是 Donut 还是普通 .NET 混淆”的关键就在这条路径上：普通 .NET 程序的可执行体本身就是托管 PE，由 `CorExeMain` 启动；Donut 的产物是 shellcode，CLR 是在 stub 里**运行时才被拉起**的，因此 `clr.dll` 的加载时间点晚于进程启动、且加载者不是 PE 加载器。

### 检测面：特征码、PE 头残留与内存扫描

Donut 的检测从来不是靠单一特征，而是三层叠加：

- **静态层**：加载器 stub 是一段相对固定的机器码模板，反复出现在不同样本里，可被 YARA 按“指令序列 + 常量”命中；实例结构里的配置字段（加密类型、长度、随机名标志）也是稳定布局。`-e` 的随机节名与加密能破坏“载荷明文特征”，破坏不了 stub 模板。
- **内存层**：私有可执行页 + 完整 PE 头 + 未注册模块，这三条同时成立就足以定性；`pe-sieve` 与 `hollows_hunter` 对这套组合的识别已经很成熟。
- **行为/事件层**：Sysmon `EventID 1`（ProcessCreate）看命令行与父进程；`EventID 7`（ImageLoad）看 `clr.dll`/`mscoree.dll` 被谁加载；`EventID 8`（CreateRemoteThread）看跨进程线程；`EventID 25`（ProcessTampering，`Type=ImageChange`）可捕捉映像被改写。ETW 侧关注 `Microsoft-Antimalware-Scan-Interface` 的扫描事件序列是否出现空洞，以及 .NET 运行时 provider 的程序集加载事件。

需要克制的地方：`MZ` 开头不等于恶意，很多合法 JIT 与打包器也会产生带 PE 头的私有页。判据要把“页属性 + 模块注册状态 + 入口可达性”放在一起，单看一条都会误报。

### 时效性：当前版本窗口与失效分层

- **版本窗口**：Donut 上游在 v1.0 系列后以稳定为主，本文按 v1.0 行为描述；CLR 侧对应 .NET Framework 4.8.1（Windows 10 22H2 内置 4.8，Windows 11 23H2/24H2 内置 4.8.1），CLR v4 的行为在 2024–2026 没有实质变化。具体参数默认值请以目标版本的 `donut -h` 为准，跨版本差异未验证。
- **当前状态分层**：原语成立（手工映射 PE、CLR hosting、`Assembly.Load(byte[])` 全都还在）；需要额外前置（AMSI/WLDP 的改写需要目标机允许改系统 DLL 内存，且要躲过 tamper protection 与用户态 hook）；已被默认策略封堵（WDAC 强制 + 新版 Defender 下，纯内存托管加载常被直接阻断）。
- **失效原因**：不是 API 被移除，而是“内存里出现完整 PE 头”这件事本身成了通用检测项；同时运行时改写入侵系统 DLL 是高签名行为。换句话说，Donut 的技术没有失效，它的**默认配置**失效了。
- **2024–2026 的变化**：Defender 对 Donut stub 的家族签名覆盖提升，默认加密配置不再能躲过内存扫描；真实样本更多把 Donut 产物当作 stage2，外包一层下载器与参数解密；.NET Framework 已进入只维护状态，CLR 行为冻结，这反而让基于 CLR 加载路径的检测规则长期有效。
- **CTF 视角**：题目若给出“加密 blob + 一个配置结构”，先按 Donut 的三段结构（stub / instance / payload）去切，比盲猜加密算法快得多；若 `MZ` 明文可见，直接手工映射即可，不必还原 stub。

## 攻击链与解题流程

### Step 1 定性产物类型

**目的**：确认手上是 Donut 产物（shellcode + 实例结构），还是普通 PE / 普通 .NET 程序集。

**命令**：

```bash
file sample.bin
python -c "d=open('sample.bin','rb').read(); print(d[:2], d.find(b'MZ'), d.find(b'PE\0\0'))"
```

**失败分支**：前两字节是 `MZ` 且 `e_lfanew` 指向合法 `PE\0\0` → 这是普通 PE，不是 Donut 产物，转 PE 逆向流程；`MZ` 出现在偏移几百字节之后 → 载荷未加密，`MZ` 前面就是 stub，从 0 偏移按 shellcode 反汇编。

### Step 2 切分 stub / 实例 / 载荷

**目的**：定位三段边界，为后续解密与映射做准备。

**命令**：

```python
blob = open("sample.bin", "rb").read()
mz = blob.find(b"MZ")                      # 加密时返回 -1
pe = blob.find(b"PE\0\0") if mz >= 0 else -1
print("size", len(blob), "mz", mz, "pe", pe, "tail", len(blob) - pe if pe > 0 else "n/a")
```

**失败分支**：`mz == -1` → 载荷被加密或压缩，静态切不出来，转 Step 3 动态 dump；`pe` 存在但后面跟的节表明显不合理（`NumberOfSections` 为 0 或巨大）→ 命中了误报的 `PE\0\0` 字节序列，改按 `e_lfanew` 校验。

### Step 3 动态取解密后的映像

**目的**：在 stub 完成解密、尚未映射之前，拿到明文 PE。

**命令**：

```
x64dbg:
  bp VirtualAlloc
  bp NtAllocateVirtualMemory
  # 命中后看返回地址区域，RW 页里出现 MZ 即为解密结果
  命令行: dump <addr> <size>
```

**失败分支**：断点只命中一次且页内始终无常量 `MZ` → 解密在更早的栈上进行（未分配页），改为在 `VirtualProtect` 之前对栈做内存搜索；完全不断在 API 上 → stub 用了直接系统调用或 PEB 解析，改在 `syscall` 指令处下硬件断点。

### Step 4 判断载荷类型并选路径

**目的**：区分 native 与 .NET，决定下一步是手工映射还是观察 CLR。

**命令**：

```powershell
# native 路径：看导入表与入口
dumpbin /headers payload.bin | findstr /i "entry imagebase section"
# .NET 路径：看 COR20 头（数据目录第 15 项，索引 14）
dumpbin /clrheader payload.bin
```

**失败分支**：`dumpbin /clrheader` 报错 → 不是托管程序集，走 native 映射；反之若进程已经加载 `clr.dll` 却没有托管头 → 说明 CLR 加载发生在 stub 内部，真正载荷可能还是 native。

### Step 5 验证与取证结论

**目的**：把“产物结构 → 内存页 → 执行证据”串成闭环。

**命令**：

```powershell
pe-sieve64.exe /pid <pid> /dmode 3 /shellc
hollows_hunter64.exe /loop
```

**失败分支**：`pe-sieve` 只报 shellcode 不报 PE → 映射尚未完成，等 `DllMain`/入口调用后再扫；扫到多个私有可执行页 → 逐个 dump，用 `SizeOfImage` 与节对齐合法性筛出真正的映像，其余多为解密中间态。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| `-e` 加密 | 需要静态不可读 | 载荷需运行时解密 | stub 模板不变，静态仍可命中 |
| `-e` 关闭 | CTF 题常见、便于分析 | 产物里直接有 `MZ` | 明文 PE 头，最快被抓 |
| `-z` 压缩 | 体积受限 | 解密后还需解压 | 多一层分配，内存中出现中间页 |
| 随机节名 | 破坏节名特征 | 节表名随机化 | 对齐/权限字段仍暴露 |
| `-f` 换输出格式 | 换载体（Base64/C/PowerShell） | 仅外层包装不同 | 语义不变，包装特征可绕 |
| `-p` 参数注入 | 需要给载荷传参 | 参数进实例结构 | 参数串可能留在内存中明文 |
| .NET 载荷 | 目标是托管程序 | 走 CLR hosting + 反射 | 加载 `clr.dll`，AMSI 事件缺口 |
| native 载荷 | 目标是原生 exe/dll | 手工映射 + 入口调用 | 私有可执行页 + 完整 PE 头 |
| 与 sRDI 组合 | 只需调 DLL 导出 | Donut 整体映射 vs sRDI 导出调用 | sRDI 无完整映像，PE 头特征弱 |
| 外层再包一层 loader | 躲避 Donut 家族签名 | 外解密 → 内执行 | 链变长，内存中间态更多 |

一个容易混淆的点：**Donut 与 sRDI 不是竞争关系**。Donut 面向“把整个 PE/.NET 程序集在内存里跑起来”，sRDI 面向“把 DLL 的某个导出当函数调用”。两者的产物都保留可被扫描识别的结构特征，只是 sRDI 通常不产生完整映像，所以 PE 头残留在内存里较弱——CTF 里看到“只有代码段没有完整 PE 头”的加载器，优先怀疑 sRDI 一类而不是 Donut。

## 工具与脚本模板

- **donut**：上游生成器本体，`-h` 输出是判定参数语义的唯一权威；分析时先用同版本 `-h` 对齐默认值。
- **pe-sieve**：`/dmode 3 /shellc`，输出私有可执行页、PE 头残留与 shellcode 识别结果，是定性 Donut 产物的首选。
- **hollows_hunter**：全机扫描，适合在 CTF 提供的内存镜像里批量找可疑页。
- **System Informer（Process Hacker）**：内存页按 `Protect` 排序，直接 dump 私有 RX/RWX 页；线程页看起始地址归属。
- **x64dbg**：对 `VirtualAlloc`/`VirtualProtect`/`CreateThread` 下断，抓解密后与映射后的两个时间点。
- **IDA Pro / Ghidra**：从偏移 0 按 shellcode 反汇编 stub，定位实例结构的字段读取顺序。
- **dnSpy / ILSpy**：拿到托管载荷后反编译，核对入口三元组与 `-p` 参数如何被消费。
- **dumpbin**：`/headers`、`/imports`、`/clrheader`，分别看映像布局、导入表与托管头。
- **pefile**：脚本化解析节表与数据目录，批量筛“私有页里的合法 PE”。
- **YARA**：对 stub 指令模板与实例结构常量写规则，比匹配整个样本稳定。
- **Sysmon**：`EventID 1/7/8/25` 组合，配合 `ImageLoaded` 的 `Signed` 字段判断加载链。
- **ETW（logman / wpr）**：抓 `Microsoft-Antimalware-Scan-Interface` 与 .NET 运行时事件，检查扫描序列是否有缺口。

下面脚本只做结构体检：把产物按“尾部 PE”切分、解析头部字段、报告节表与实例尾块熵值，不做解密。

```python
# donut_probe.py —— 只读体检：定位产物中的 PE 头并解析关键字段
# 用法: python donut_probe.py <sample.bin>
import math, struct, sys


def entropy(b):
    """香农熵，用来区分明文 PE 与加密块"""
    if not b:
        return 0.0
    from collections import Counter
    cnt, n = Counter(b), len(b)
    return -sum(c / n * math.log2(c / n) for c in cnt.values())


def parse_pe(blob, off):
    """从 off 处按 PE 规范解析，返回字段字典；结构非法时返回 None"""
    if blob[off:off + 2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", blob, off + 0x3C)[0]
    pe = off + e_lfanew
    if blob[pe:pe + 4] != b"PE\0\0":
        return None
    machine, nsec = struct.unpack_from("<HH", blob, pe + 4)
    opt_size = struct.unpack_from("<H", blob, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", blob, opt)[0]      # 0x10B=PE32 0x20B=PE32+
    ep = struct.unpack_from("<I", blob, opt + 16)[0]
    image_base = struct.unpack_from("<I" if magic == 0x10B else "<Q", blob,
                                    opt + 28)[0]
    size_image = struct.unpack_from("<I", blob, opt + 56)[0]
    sect = opt + opt_size
    sections = []
    for i in range(min(nsec, 96)):                       # 防御畸形节数
        s = sect + i * 40
        if s + 40 > len(blob):
            break
        name = blob[s:s + 8].rstrip(b"\0").decode("latin-1", "replace")
        vsize, vaddr, rsize = struct.unpack_from("<III", blob, s + 8)
        sections.append((name, vaddr, vsize, rsize))
    return {"magic": magic, "machine": machine, "ep": ep,
            "image_base": image_base, "size_image": size_image,
            "sections": sections, "pe_off": pe}


def main(path):
    blob = open(path, "rb").read()
    print("size %d  整体熵 %.2f" % (len(blob), entropy(blob)))
    off = blob.rfind(b"MZ")                              # 尾部 PE 更接近载荷
    info = parse_pe(blob, off) if off >= 0 else None
    if not info:
        print("未找到合法 PE 头：载荷可能已加密或压缩，需动态 dump")
        print("尾部 4KB 熵 %.2f" % entropy(blob[-4096:]))
        return
    print("PE 头偏移 0x%x  magic %#x  machine %#x" %
          (off, info["magic"], info["machine"]))
    print("ImageBase %#x  SizeOfImage %#x  EntryPoint %#x" %
          (info["image_base"], info["size_image"], info["ep"]))
    for name, vaddr, vsize, rsize in info["sections"]:
        print("  %-8s VA %#08x  VSize %#08x  RawSize %#08x" %
              (name, vaddr, vsize, rsize))
    print("载荷后残留 %d 字节，熵 %.2f" %
          (len(blob) - (off + info["size_image"]),
           entropy(blob[off + info["size_image"]:])))


if __name__ == "__main__":
    main(sys.argv[1])
```

读结果时注意两点：其一，`machine` 决定后续能否在目标进程里执行（`0x14C`=x86，`0x8664`=x64），位数不匹配是“映射成功但一执行就崩”的常见原因；其二，`载荷载后残留` 段熵接近 8 说明载荷后面还有加密数据，通常就是实例尾块。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 把产物当 PE 丢进 IDA，全是无法识别的字节 | Donut 产物是 shellcode，不是 PE | 从偏移 0 按 16/64 位 shellcode 反汇编，看是否能对上 stub 指令模板 |
| 静态搜不到 `MZ` | 载荷被加密/压缩，只有运行时才解密 | 在 `VirtualAlloc` 返回后 dump；或先按实例结构找长度字段 |
| 找到的 `PE\0\0` 后面节表明显不合理 | 命中载荷数据里的巧合字节 | 用 `e_lfanew` 校验：`MZ + e_lfanew` 必须正好落在 `PE\0\0` |
| 映射成功但一执行就崩溃 | 位数不匹配或入口调用方式错（DLL 未走 `DllMain`） | 核对 `machine` 与目标进程位数；DLL 载荷确认是否显式调用初始化 |
| 托管载荷加载成功但无任何行为 | 入口三元组（命名空间/类/方法）写错 | 用 dnSpy 反编译，确认 `GetType`/`GetMethod` 能找到目标 |
| `Assembly.Load(byte[])` 抛异常 | WLDP lockdown 未绕过，或 AMSI 扫描拒载 | 查 `FileLoadException`/`BadImageFormatException`；核对 `-a`/`-b` 等级与实际是否生效 |
| AMSI 扫描仍然发生 | patch 的目标函数不对（`AmsiScanBuffer` vs 字符串扫描入口）或被防护恢复 | 抓 `Microsoft-Antimalware-Scan-Interface` 事件序列，确认是否有扫描记录 |
| 私有页扫到多个，分不清哪个是载荷 | 解密/解压存在中间缓冲 | 用 `SizeOfImage` 与节对齐合法性筛选，只保留结构自洽的页 |

验证顺序建议：**先判是不是 Donut 产物 → 再判是否加密 → 再判 native/.NET → 最后才谈绕过**。跳过前两步直接分析“为什么 AMSI 没过”，往往是在错误的对象上找答案。

## 进阶方向

- **加密/压缩的默认值是否随版本漂移**：不同 Donut 版本的 `-e`/`-z` 默认组合可能不同，跨版本用同一套切分逻辑是否可靠，未验证。
- **直接系统调用改造**：社区已有把 stub 的 API 调用换成直接系统调用的改造思路，是否会取代现有导入特征，未验证。
- **.NET 单文件/自包含载荷**：Donut 面向 CLR v2/v4，对 .NET 5+ 自包含发布物的处理能力未验证，CTF 里若遇到应另找加载路径。
- **ETW-TI 覆盖度**：`Microsoft-Windows-Threat-Intelligence` 对 `ExecuteInDefaultAppDomain` 一类 CLR 入口的可见性未公开，属未验证的灰盒测试点。
- **PE 头擦除对抗**：映射后抹掉 `MZ`/`PE` 签名能否绕过 pe-sieve 一类扫描器，社区有讨论但缺公开基准，未验证。

## 参考来源

- [TheWover/donut](https://github.com/TheWover/donut) （访问于 2026-12-14）
- [Antimalware Scan Interface (AMSI) portal](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) （访问于 2026-12-14）
- [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [CLR Hosting Interfaces](https://learn.microsoft.com/en-us/dotnet/framework/runtime-hosting/clr-hosting-interfaces) （访问于 2026-12-14）
- [Assembly.Load Method](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.assembly.load) （访问于 2026-12-14）
- [MITRE ATT&CK T1055 Process Injection](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-14）
- [MITRE ATT&CK T1620 Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) （访问于 2026-12-14）
- [hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
