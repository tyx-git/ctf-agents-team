---
title: "CTF Misc - API 哈希与运行时解析"
categories: ["misc"]
topics:
  - "PEB 与 Ldr 模块链表遍历"
  - "导出表 AddressOfNames 解析"
  - "ROR13/DJB2/FNV-1a 哈希"
  - "编译期哈希表与运行时比对"
  - "导入表隐藏与字符串不落地"
  - "哈希碰撞与大小写归一"
signals:
  - "导入表只剩 3–8 项且没有 GetProcAddress"
  - "反汇编出现 ror eax,0x0d 后紧跟 add 的循环"
  - ".rdata 连续存放一组 32 位常量且附近无字符串"
  - "导入 LoadLibraryA 或 LdrLoadDll 但无 GetProcAddress"
  - "Sysmon 7 无新模块加载，进程却出现新的可执行内存页"
  - "断点打在 ntdll!LdrGetProcedureAddress 不命中，敏感 API 仍被调用"
  - "内存 dump 里有 API 名字符串而磁盘文件里没有"
load_when: "看到导入表异常精简、字符串里找不到 API 名、或在 .text 中遇到 ror 0x0d 循环与一组无主 32 位常量时加载，用于判断解析链是否成立、如何把常量还原成 API 名"
---

# CTF Misc - API 哈希与运行时解析

> **适用版本**：Windows 7 SP1 – Windows 11 24H2（x86/x64/WoW64）；MSVC 2015–2022、MinGW-w64 8+、Rust 1.70+、Go 1.20+ 生成的 PE
> **最后更新**：2026-12-13
> **覆盖**：PEB/Ldr 偏移、导出表解析与转发器、三类哈希的取舍、编译期表与运行时计算、常量还原、检测侧证据
> **参考**：PE 格式规范、SysWhispers2、pe-sieve、capa、Sysmon 7/8/10 遥测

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

API 哈希不是"某个 payload"，而是一种**链接期不落字符串**的调用方式：把 `LoadLibrary`/`GetProcAddress` 换成"自己走链表 + 自己比对常量"。所以 triage 的关键不是找特征串，而是判断"这个样本的解析链走到哪一层、常量是什么算法算出来的"。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `dumpbin /imports` 只剩 3–8 项且无 `GetProcAddress` | 解析链必然手写，不是延迟加载 | 反汇编搜 `gs:[0x60]` / `fs:[0x30]` |
| `.text` 出现 `ror eax,0x0d` + `add` 循环 | ROR13 系家族 | 抓循环后的立即数与 `call` 目标 |
| `.text` 出现 `imul eax,eax,0x21` | DJB2（`h*33+c`） | 找 seed（5381 或 0） |
| `.rdata` 一组连续 32 位常量、附近没有任何字符串 | 编译期哈希表 | 导出常量做离线爆破 |
| 导入 `LoadLibraryA`/`LdrLoadDll` 但无 `GetProcAddress` | 两级解析，模块名也哈希 | 模块级与函数级分别还原 |
| Sysmon 7 无新模块加载但进程有新 RX 页 | 只从已加载模块取址，未触发 image notify | 结合 Sysmon 8/10 看后续动作 |
| 断 `ntdll!LdrGetProcedureAddress` 不命中，敏感 API 仍被调 | 直接读导出表，绕过对该 API 的用户态 hook | 断在导出目录读取或 `call` 目标 |
| 调用栈里 `call` 的返回地址落在自身映像而非 kernelbase | 通过函数指针直接调用 | ETW-TI 栈回溯可关联 |
| 内存 dump 出现 API 名而磁盘文件没有 | 运行时解密或拼接 | dump 段后 `strings -n 5` 复核 |

判据出现两条以上，就按"手写解析链"处理：先还原常量，再决定是静态注释还是动态验证。

## 核心知识点

### PEB 与 Ldr 链：三个偏移决定一切

x64 用 `gs:[0x60]` 取 PEB，x86 用 `fs:[0x30]`。这三层偏移在所有现代 Windows 上都没变，Windows 11 24H2 实测仍是老值：

| 字段 | x64 偏移 | x86 偏移 |
| --- | --- | --- |
| `PEB.Ldr` | `0x18` | `0x0C` |
| `PEB_LDR_DATA.InMemoryOrderModuleList` | `0x20` | `0x14` |
| `LDR_DATA_TABLE_ENTRY.InMemoryOrderLinks` | `0x10` | `0x08` |
| `LDR_DATA_TABLE_ENTRY.DllBase` | `0x30` | `0x18` |
| `LDR_DATA_TABLE_ENTRY.BaseDllName`（UNICODE_STRING） | `0x58` | `0x2C` |

`InMemoryOrderLinks` 是链表节点本身，所以 `entry = node - 0x10`（x86 减 `0x08`）才是结构体基址——漏掉这一步会把 `DllBase` 读成字符串长度，随后在第一次跳转时 `0xC0000005`。

```c
/* 只演示取址，不含加载或执行逻辑 */
PPEB peb = (PPEB)__readgsqword(0x60);                        /* x86: __readfsdword(0x30) */
PPEB_LDR_DATA ldr = *(PPEB_LDR_DATA *)((PBYTE)peb + 0x18);   /* x86: +0x0C */
LIST_ENTRY *head = (LIST_ENTRY *)((PBYTE)ldr + 0x20);        /* x86: +0x14 */
for (LIST_ENTRY *e = head->Flink; e != head; e = e->Flink) {
    LDR_DATA_TABLE_ENTRY *m = (LDR_DATA_TABLE_ENTRY *)((PBYTE)e - 0x10);
    /* m->DllBase(+0x30) / m->BaseDllName(+0x58) */
}
```

链表顺序依赖加载历史（exe、ntdll、kernel32、kernelbase 之后才是后续 `LoadLibrary`），所以**不能按下标取模块**，只能按名字哈希比对。另外 `Ldr` 是私有结构，微软从未承诺稳定；校验手段是 WinDbg 里 `dt ntdll!_PEB` 与 `dt ntdll!_LDR_DATA_TABLE_ENTRY`，或读 PHNT 头。

**版本窗口**：XP–Win11 24H2 均可用；**当前状态**：可用，且解析本身不触发任何回调。

### 导出表：四个 RVA 与转发器陷阱

从模块基址出发：`e_lfanew` 在 `0x3C`，`OptionalHeader.DataDirectory[0]` 指向导出目录。`IMAGE_EXPORT_DIRECTORY` 的字段偏移固定：

| 字段 | 偏移 | 用途 |
| --- | --- | --- |
| `Base` | `0x10` | ordinal 起点 |
| `NumberOfFunctions` | `0x14` | 函数表长度 |
| `NumberOfNames` | `0x18` | 名称表长度 |
| `AddressOfFunctions` | `0x1C` | RVA 数组 |
| `AddressOfNames` | `0x20` | 名字 RVA 数组 |
| `AddressOfNameOrdinals` | `0x24` | 名字到函数下标 |

解析顺序是 `name → AddressOfNames[i] → 哈希命中 → AddressOfNameOrdinals[i] 得下标 → AddressOfFunctions[idx]`。两个坑直接决定成败：其一，`NumberOfNames` 通常小于 `NumberOfFunctions`，只按名字建表会漏掉纯序号导出；其二，`AddressOfFunctions[idx]` 若落在导出目录 `[RVA, RVA+Size)` 区间内，说明它是**转发器字符串**（形如 `KERNELBASE.VirtualAlloc`），直接当代码跳会跳进只读数据。

**版本窗口**：Win7 起 `kernel32` 大量导出改为转发到 `kernelbase`；**当前状态**：可用，但必须实现转发器递归解析（最多 4 层防环）。

### 三种哈希与它们的碰撞边界

| 算法 | 运算 | 常量特征 | 备注 |
| --- | --- | --- | --- |
| ROR13 | `h = ror(h,13); h += c` | `ror`+`add` 循环 | 经典 Metasploit 系；`LoadLibraryA` 得 `0xEC0E4E8E` |
| DJB2 | `h = h*33 + c` | `imul ...,0x21` 或 `shl 5 + add` | 有 `djb2a`（异或版）变体 |
| FNV-1a | `h ^= c; h *= 0x01000193` | `imul` 配合 `0x811C9DC5` 初值 | 32 位；64 位用 `0x100000001B3` |

大小写必须两端一致：编译期按原样写 `CreateFileW`、运行时却对 `CREATEFILEW` 计算，结果恒为 0——这正是"绕过了字符串检测却调不通 API"的第一大原因。32 位空间的碰撞概率按生日界估算：单模块 2000 个导出时约 `1e-4`，把 System32 全量 4 万导出放一张表则接近 0.19，所以跨模块公用一张表必须用 64 位哈希或加模块 seed。

### 编译期表 vs 运行时遍历

`constexpr`（C++14 起可在常量求值里跑循环）把哈希算在编译期，产物里只剩一张 `uint32` 数组；好处是运行时零字符串、零解析开销，坏处是**数组本身就是强特征**：熵值高、长度是 4 的倍数、常与 `call [rax+idx*8]` 的间接跳转相邻。运行时遍历（每次调用现算）没有数组，但 `ror` 循环在 `.text` 里同样显眼，而且耗时从微秒级涨到毫秒级。

折中做法是解析一次、把函数指针写进自己分配的 RX 页，之后全走指针；配合排序表 + 二分查找可以把特征压缩到最小，但 `VirtualAlloc`/`VirtualProtect` 的导入会暴露意图。**版本窗口**：MSVC 2019 16.8+、Clang 12+ 对 `constexpr` 支持完整；**当前状态**：解析层依旧可用，被拦的是"解析完去做什么"。

### 还原：从常量到 API 名

还原不需要跑样本。步骤是：抽常量 → 枚举导出 → 正向算哈希 → 反查字典。抽常量时优先看数据段（连续、对齐、无指针），其次看 `mov r32, imm32` 的立即数；注意 x64 下 `mov r64, imm64` 会把两个常量拼在一起，需要按 4 字节拆。枚举导出用 Python `pefile` 遍历 `%SystemRoot%\System32\*.dll`，把 `IMAGE_EXPORT_DIRECTORY` 的每个名字算三种哈希建反查表。

命中率低通常不是算法错，而是模块名选错：`api-ms-win-core-*` 是 apiset 伪 DLL，`Ldr` 链表里出现的是真实宿主（`kernelbase.dll`、`kernel32.dll`），拿 apiset 名去哈希永远不可能命中。还原结果要带回考点：若还原出 `NtAllocateVirtualMemory`+`NtCreateThreadEx`，说明是注入链；若只有 `CryptStringToBinary`+`RegSetValueEx`，是配置落地。

### 检测面：没有导入不等于没有证据

静态侧看三样：导入画像（十几项 vs 两项）、数据段熵、以及 `capa` 的 "resolve function by hash" 规则族。动态侧看调用栈——通过函数指针直接调用时，`call` 的返回地址落在自己的映像里，而正常程序调用 `kernel32!VirtualAlloc` 的返回地址也在自己映像里，两者外观相同，所以 EDR 真正比对的是**目标函数是否被 hook 覆盖**与**调用序列**：先遍历 PEB、再 `VirtualAlloc`、再写内存、再建线程，这个序列才是指纹。

`Microsoft-Windows-Threat-Intelligence`（GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`）在 `NtAllocateVirtualMemory`/`NtProtectVirtualMemory` 上带内核栈，能把"申请 → 改权限 → 执行"的因果串起来；Sysmon 7 缺席恰恰证明没有加载新模块，是"进程内解析"而非"外部注入库"。**当前状态**：靠哈希隐藏导入本身不再算绕过，只算降噪。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/结构层（PE 格式、PEB/Ldr 结构与导出目录语义是否还成立）｜L2 实现/库层（MSVC/Clang 的 `constexpr`、pefile、capa、pe-sieve 的版本行为）｜L3 工具/环境层（CFG、ETW-TI、EDR 策略、Windows build）｜L4 题型/出题层（题面给样本让你还原常量，还是给内存 dump 让你判注入链）；L1 十年不变，L3 一次系统更新就能让整条解析链从"可用"变成"显眼"。
- **L1｜PEB 与 Ldr 三层偏移**：条件可用。x64 的 `gs:[0x60]`、`PEB.Ldr` 0x18、`InMemoryOrderModuleList` 0x20、`LDR_DATA_TABLE_ENTRY.DllBase` 0x30 与 `BaseDllName` 0x58 在 Win7 到 Win11 24H2 上实测未变，但 `Ldr` 是私有结构、微软从未承诺稳定，Win10 1809 后内部改用 `LdrpModuleIndex` 索引；判据仍是 WinDbg 里 `dt ntdll!_PEB` 现场核一遍。
- **L1｜导出表四个 RVA 与转发器**：仍然成立。`AddressOfNames` → `AddressOfNameOrdinals` → `AddressOfFunctions` 的解析顺序没变，`NumberOfNames` 小于 `NumberOfFunctions` 的纯序号导出、以及 `AddressOfFunctions[idx]` 落在导出目录 `[RVA, RVA+Size)` 内即为转发器字符串，这两条仍是必查项；kernel32 转发到 kernelbase 的格局从 Win7 延续至今，递归限 4 层防环即可。
- **L2｜ROR13 哈希**：仍然成立。`h = ror(h,13); h += c` 的循环语义与 `LoadLibraryA` 得 `0xEC0E4E8E` 的常量到 2026 年未变，反汇编特征仍是 `ror eax,0x0d` 紧跟 `add`；大小写必须两端一致，正文把"编译期写 `CreateFileW`、运行时算 `CREATEFILEW`"列为调不通 API 的第一大原因，这条没有时效性。
- **L2｜DJB2 / djb2a / FNV-1a 与碰撞边界**：条件可用。`h*33+c` 与 `h*33^c` 是两个不同结果，看 `add` 还是 `xor` 就能区分；32 位哈希在单模块 2000 个导出时碰撞约 `1e-4`，把 System32 全量四万导出放一张表则接近 0.19，跨模块共表必须换 FNV-1a 64 或加模块 seed，这个量级判断在 2026 年没变。
- **L2｜`constexpr` 编译期哈希表**：条件可用。MSVC 2019 16.8+ 与 Clang 12+ 的常量求值支持完整，产物是 `.rdata` 里一组 4 字节对齐、附近没有任何字符串的常量数组；它本身就是最强的静态特征，capa 的 "resolve function by hash" 规则族持续更新，2023 年后纯静态表基本等于自曝，正文"常量表本身是特征"的提醒仍然成立。
- **L3｜CFG 对间接调用的约束**：窗口收窄。Win10 15063 起系统模块默认 `/guard:cf`，调用未登记的间接目标会 fast fail `0xC0000409`，解析出函数指针后直接 `call [rax+idx*8]` 在 Win11 上更容易被判违规；缓解是 `SetProcessValidCallTargets` 或改走 `LdrGetProcedureAddress`，但要实测具体模块是否插桩。
- **L3｜ETW-TI 与"隐藏导入"的含金量**：仍然成立（作为检测面）。`Microsoft-Windows-Threat-Intelligence` 在 `NtAllocateVirtualMemory`/`NtProtectVirtualMemory` 上带内核栈，能把"申请→改权限→执行"串起来；正文"靠哈希隐藏导入只算降噪不算绕过"的判断在 2023 年后被反复验证，Sysmon 7 缺席恰恰是进程内解析的证据而非清白证明。
- **L3｜capa / pe-sieve / FLOSS 的版本行为**：条件可用。capa 的规则目录需手动解压并用 `-r` 指定，规则名与 `--tag anti-analysis` 的覆盖范围随版本变化；pe-sieve 0.3.x 的 `/dmode 3` 仍能 dump 出运行时解密或拼接的 API 名，FLOSS 对延迟加载字符串有效但对纯哈希常量无用，三者要配合用。
- **L4｜题型**：仍然成立。CTF 里 API 哈希题绝大多数是"给样本与常量，让你还原成 API 名并判断能力"，而不是真写一个可用 loader；判据是导入表只剩 3–8 项且没有 `GetProcAddress`，`.text` 里能不能找到 `ror 0x0d` 或 `imul ...,0x21`。
- **验证**：用正文 Step 2 的脚本从数据段抽常量，跑 `hashmap_build.py --algo ror13 --consts consts.txt --system32 C:\Windows\System32`，stderr 的 `# matched n/m` 命中率非零才算算法与大小写都对齐；再用 cdb 在首次 `call rax` 处断下，`rax` 与静态还原的地址一致才排除碰撞误判。

## 攻击链与解题流程

### Step 1 建立静态画像

**目的**：确认是"手写解析链"而不是加壳或延迟加载，避免在错误方向上耗时间。

**命令**：

```bash
dumpbin /headers /imports target.exe | findstr /i "machine imports dll"
python -c "import pefile;pe=pefile.PE('target.exe');print([(e.dll,e.imports and len(e.imports)) for e in pe.DIRECTORY_ENTRY_IMPORT])"
```

**失败分支**：`dumpbin` 报 `LINK : fatal error LNK1104: cannot open file` 时改用 `pefile`；若导入表为 0 且 `.text` 熵 > 7.2，说明是壳，先脱壳再回到本步。

### Step 2 抽取候选常量

**目的**：把"哪些 32 位值可能是 API 哈希"缩小到可枚举的集合。

**命令**：

```python
import struct, pefile
pe = pefile.PE("target.exe")
base = pe.OPTIONAL_HEADER.ImageBase
for s in pe.sections:
    if not (s.Characteristics & 0x40000000):      # 只看可读数据段
        continue
    data = s.get_data()
    for i in range(0, len(data) - 4, 4):
        v = struct.unpack_from("<I", data, i)[0]
        if 0x1000 < v < 0xFFFFFFFF and v % 0x10000:
            print(f"{s.Name.decode().strip(chr(0))}+0x{i:x} = 0x{v:08x}")
```

**失败分支**：输出过多（>5 万行）说明常量散落在表里带索引结构，此时改看 `.text` 里 `mov` 立即数；若一个都没有，说明哈希在运行时现算，跳到 Step 3 直接抓循环。

### Step 3 爆破还原

**目的**：把常量映射回 API 名，确定载荷能力。

**命令**：

```bash
python hashmap_build.py --algo ror13 --consts consts.txt --system32 C:\Windows\System32
python hashmap_build.py --algo djb2 --consts consts.txt --system32 C:\Windows\System32
```

（脚本见"工具与脚本模板"。）

**失败分支**：三种算法命中数都是 0 时，检查是否对宽字符 `UNICODE_STRING` 按 UTF-16 逐字节计算；仍为 0 则考虑自定义 seed 或 CRC32，改为"取几个高频导出名反推 seed"。

### Step 4 动态验证解析链

**目的**：确认还原结果与真实调用一致，排除碰撞误判。

**命令**：

```bash
cdb -o -c "bp target!main;g;r gs:[60];dq poi(poi(gs:[60]+0x18)+0x20);q" target.exe
```

x64dbg 中等价操作是断在首次 `call rax`，看 `rax` 是否等于刚解析出的地址。

**失败分支**：`Cannot read memory at 0000000000000060` 表示进程尚未初始化或调试器在 WoW64 下；改用 `!teb` 确认位数。若 `rax` 与静态结论不符，优先怀疑碰撞，用 FNV-1a 64 复算。

### Step 5 检测侧自检

**目的**：验证这套解析在当前机器上会留下什么证据，用于出题与写检测规则。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=7} -MaxEvents 5 |
  Select-Object TimeCreated, @{n='Image';e={$_.Properties[4].Value}}
capa -r rules target.exe --tag "anti-analysis"
```

**失败分支**：Sysmon 未安装时事件查询返回 `No events were found`，改用 `wevtutil el | findstr Sysmon` 确认日志是否存在；`capa` 报 `rules not found` 时用 `-r` 指到解压后的规则目录。

## 常见变体与绕过

1. **纯 ROR13 表 + 二分查找** → 编译期生成排序数组，运行时 `O(log n)`；与主线差异是数据段出现有序常量块。
2. **DJB2A（异或版）** → `h = h*33 ^ c`；主线是加法，两者对同一名字结果不同，看反汇编是 `xor` 还是 `add`。
3. **FNV-1a 64** → 碰撞几乎消失，但 x64 下常量占 8 字节，`mov r64, imm64` 会把它拆成两条指令。
4. **两级哈希（模块名 + 函数名）** → 连 `kernel32` 也不落字符串；识别点是 Ldr 遍历后紧跟第二次表解析。
5. **运行时现算、不存表** → 没有数据段特征，代价是每次调用都遍历；特征是 `ror` 循环与调用次数同比。
6. **`LdrLoadDll` + `LdrGetProcedureAddress` 组合** → 绕过 `LoadLibrary`/`GetProcAddress` 的 hook 覆盖，但这两个函数本身要哈希，且 `LdrGetProcedureAddress` 常被 EDR 盯。
7. **按序号解析（无名字导出）** → 少数 API 只有 ordinal，`AddressOfNames` 查不到；识别点是循环上界用 `NumberOfFunctions` 而非 `NumberOfNames`。
8. **模块基址来自 `VirtualQuery` 反查** → 手工映射的模块不在 Ldr 链里，只能用内存扫描找 `MZ` 头；主线依赖链表，此变体对"无链表环境"有效。
9. **常量拆分/异或还原** → 表里存 `hash ^ 0xA5A5A5A5`，运行时再异或回来；静态看是一堆无规律值，动态断在异或处即可拿到真表。
10. **`__TIME__`/`__COUNTER__` 参与 seed** → 每次编译结果不同，签名失效；代价是构建不可复现，取证时同源样本常量不一致即为线索。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/用法 |
| --- | --- | --- |
| `dumpbin` | 看导入导出与节表 | `/imports /exports /headers` |
| `pefile`（Python） | 解析导出目录、批量建表 | `pe.DIRECTORY_ENTRY_EXPORT.symbols` |
| `PE-bear` | 手工核对导出目录 RVA | 直接看 `Data Directory[0]` |
| `Detect It Easy` | 判断编译器与壳 | 看 `.text` 熵、链接器版本 |
| `capa` | 规则化识别哈希解析 | `--tag anti-analysis` |
| `FLOSS` | 抓运行时才出现的字符串 | `-n 6` 提高长度阈值 |
| `x64dbg` | 断 `call rax` 验证解析目标 | 条件断点 `rax==<addr>` |
| `WinDbg/cdb` | `dt ntdll!_PEB` 校验偏移 | `r gs:[60]` |
| `Ghidra` | 反编译解析循环 | 手工建 `IMAGE_EXPORT_DIRECTORY` 结构 |
| `SysWhispers2/3` | 生成直接系统调用 stub 做对照 | 与本主题互补，不解决哈希 |
| `pe-sieve` | dump 进程内存找解密后的 API 名 | `/pid <pid> /dmode 3` |
| `rizin/radare2` | 命令行批处理导出 | `iE`, `iI` |
| `Sysmon` | 看 7/8/10 与调用链 | `-c config.xml` |

```python
# hashmap_build.py —— 把 System32 导出编译成 哈希→API 反查表
# 输入: --consts 文件(每行一个 0x 开头的 32 位值)  --algo ror13|djb2|djb2a|fnv1a
# 输出: stdout 每行 "0xCONST  <dll>!<API>"，未命中的常量单独列出
import argparse, glob, os, sys
import pefile

def h_ror13(name: str, seed: int = 0) -> int:
    h = seed
    for c in name.upper().encode():
        h = ((h >> 13) | (h << 19)) & 0xFFFFFFFF
        h = (h + c) & 0xFFFFFFFF
    return h

def h_djb2(name: str, seed: int = 5381) -> int:
    h = seed
    for c in name.upper().encode():
        h = (h * 33 + c) & 0xFFFFFFFF
    return h

def h_djb2a(name: str, seed: int = 5381) -> int:
    h = seed
    for c in name.upper().encode():
        h = (h * 33 ^ c) & 0xFFFFFFFF
    return h

def h_fnv1a(name: str, seed: int = 0x811C9DC5) -> int:
    h = seed
    for c in name.upper().encode():
        h ^= c
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h

ALGOS = {"ror13": h_ror13, "djb2": h_djb2, "djb2a": h_djb2a, "fnv1a": h_fnv1a}

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--consts", required=True)
    ap.add_argument("--algo", default="ror13", choices=sorted(ALGOS))
    ap.add_argument("--system32", default=r"C:\Windows\System32")
    a = ap.parse_args()

    consts = {int(x, 16) for x in open(a.consts, encoding="utf-8") if x.strip()}
    hashfn = ALGOS[a.algo]
    table = {}
    for path in glob.glob(os.path.join(a.system32, "*.dll")):
        try:
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
            )
            exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            if exports is None:          # 无导出目录的 DLL 直接跳过
                continue
            for sym in exports.symbols:
                if sym.name:
                    key = hashfn(sym.name.decode())
                    table.setdefault(key, []).append(
                        f"{os.path.basename(path)}!{sym.name.decode()}"
                    )
        except Exception:
            continue
    hit = 0
    for c in sorted(consts):
        for api in table.get(c, []):
            print(f"0x{c:08x}  {api}")
            hit += 1
    print(f"# matched {hit}/{len(consts)} with {a.algo}", file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

脚本只读文件不执行样本：输入是常量清单与 System32 目录，输出是映射关系；`getattr(..., None)` 用于跳过没有导出目录的 DLL，避免 `pefile` 抛 `AttributeError`。`--consts` 里未命中的常量不会打印，实际取数看 stderr 的 `# matched n/m`。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| `kernel32` 转发器未展开 | 解析出的 RVA 指向字符串，跳过去立即崩 | `pefile` 检查 `AddressOfFunctions[idx]` 是否落在导出目录 `[RVA,RVA+Size)` |
| 大小写未归一 | 所有常量都还原不出，命中 0 | 两端统一 `toupper`，或对 `Name` 与 `NAME` 各算一次对比 |
| x86/x64 偏移混用 | 读 `gs:[0x60]` 得到 0 或垃圾 | `dumpbin /headers` 看 `machine`，WinDbg `!teb` 对照 |
| WoW64 下读错 PEB | 32 位进程遍历链表为空 | `IsWow64Process2` 判断，32 位代码必须用 `fs:[0x30]` |
| 手工映射的模块不在链表 | 遍历不到自身，`BaseDllName` 全空 | `VirtualQuery` 反查内存块，或用 `PEB->ImageBaseAddress` |
| 用 apiset 名当模块名 | `api-ms-win-*` 哈希永远不命中 | 改哈希 `kernelbase`/`kernel32`，或读 `apisetschema` |
| 只按名字建表漏掉 ordinal | 少数关键 API 解析为 NULL | 同时用 `Base + ordinal` 下标查 `AddressOfFunctions` |
| 32 位哈希碰撞 | 一个常量命中两个 API，调用时行为错乱 | 换 FNV-1a 64，或按调用点参数个数二次筛选 |
| 常量表本身是特征 | 静态引擎直接命中"哈希表"规则 | 改为运行时现算或常量异或拆分 |

## 进阶方向

1. **apiset 解析**：读 `%SystemRoot%\System32\apisetschema.dll` 里的 `ApiSetSchema` 结构，搞清 `api-ms-win-core-*` 到真实宿主的映射，这是还原"模块名哈希"最常踩的坑。
2. **`LdrpModuleIndex`**：Win10 1809 之后 Ldr 内部改用索引结构，`LdrpHashTable` 是 32 桶数组；读 ReactOS 与 PHNT（`ntphnt`）源码比读文档可靠。
3. **ETW-TI 栈回溯**：研究 `Microsoft-Windows-Threat-Intelligence` 如何把 `NtAllocateVirtualMemory` 与用户态调用点关联，理解为什么"隐藏导入"不再等于"隐藏意图"。
4. **CFG 与间接调用**：`/guard:cf` 下调用未注册的间接目标会触发 `STATUS_CONTROL_FLOW_GUARD_VIOLATION`（`0xC0000409` 子码），研究 `SetProcessValidCallTargets` 与导出位图的交互。

## 参考来源

- [PE Format — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [PEB structure (winternl.h)](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb) （访问于 2026-12-13）
- [GetProcAddress function](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getprocaddress) （访问于 2026-12-13）
- [VirtualAlloc function](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc) （访问于 2026-12-13）
- [SysWhispers2 — jthuraisamy](https://github.com/jthuraisamy/SysWhispers2) （访问于 2026-12-13）
- [InlineWhispers — klezvirus](https://github.com/klezvirus/InlineWhispers) （访问于 2026-12-13）
- [capa — mandiant](https://github.com/mandiant/capa) （访问于 2026-12-13）
- [pe-sieve — hasherezade](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [Sysmon — Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
