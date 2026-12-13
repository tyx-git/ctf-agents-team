---
title: "CTF Reverse - PE 头与节区伪装免杀"
categories: ["reverse"]
topics:
  - "PE 头字段伪装与一致性约束"
  - "节区名与 Characteristics 属性重写"
  - "Rich header 与 TimeDateStamp 时间线"
  - "VS_VERSION_INFO 资源伪造"
  - "调试目录与 PDB 路径清洗"
  - "Authenticode 覆盖范围与改后签名状态"
signals:
  - "pefile 报 SizeOfImage 与按 SectionAlignment 对齐的末节不一致"
  - "dumpbin /headers 显示 entry point 落在 .rsrc 或自造节区"
  - "节区 Characteristics 出现 0xE0000020（可读可写可执行）"
  - "TimeDateStamp 为 0 或晚于版本资源中的 FileVersion 日期"
  - "OriginalFilename 与磁盘文件名、父进程命令行不一致"
  - "Rich 头 XOR 解密后首 DWORD 不是 0x536E6144（DanS）"
  - "sigcheck -a 显示 Verified: Unsigned 但 Company 字段为厂商名"
  - "VT 详情页节区名含 UPX0 而 pe-sieve 未报压缩痕迹"
load_when: "样本 PE 头字段互相矛盾、节区名或属性可疑、版本资源与签名主体不符时加载，用于决定改头、改节区还是改资源这条路线"
---
# CTF Reverse - PE 头与节区伪装免杀

> **适用版本**：Windows 10 22H2 / Windows 11 23H2–24H2 的 PE32 与 PE32+ 用户态镜像；MSVC 14.36–14.42（VS2022 17.6–17.12）、MinGW-w64 11–13 产物；静态引擎对照 Defender 反病毒 2025 规则与 VT 多引擎
> **最后更新**：2026-12-13
> **覆盖**：DOS stub / Rich header / IMAGE_OPTIONAL_HEADER / 节区表 / 版本资源 / 调试目录 / Authenticode 覆盖边界；加壳原理见 packer 篇，反调试见 anti-analysis 篇
> **参考**：Microsoft PE Format 规范、pefile 3.2.2、LIEF 0.15、Sysmon 15.0 事件字段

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

外观伪装的第一原则是**先找矛盾**：正规链接器输出的头字段彼此自洽，任何手改过的字段都会与邻接字段、资源、签名或构建痕迹对不上。下表按“误报低、成本低”排序，命中三条以上再决定是否进入改造流程。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `e_lfanew`（偏移 0x3C）指向处不是 `50 45 00 00` | DOS 头被裁短、拼接或损坏 | 重读 0x3C 的 DWORD，并限制 `NumberOfSections` < 96 防止解析崩溃 |
| `NumberOfSections` > 12 或存在零 `VirtualSize` 空节 | 手工构造或壳的典型产物，原版链接器一般 5–10 节 | 逐节比对 `VirtualSize`/`SizeOfRawData`，看是否仅为占位 |
| 节区名恰 8 字节且无 NUL，或名为 `/4`、`.boot`、`.textbss` | 非常规命名；`.textbss` 是 VS 增量链接的合法产物 | `dumpbin /headers` 与 pefile 双向印证，避免把增量链接误判为伪装 |
| 入口点落在 `.rsrc`、`.reloc` 或新造节 | 入口迁移，常见于自写 stub | 取 EP 处 32 字节反汇编，看是否立刻 `call`/解压循环 |
| 节区 `Characteristics` 含 `0xE0000020` | 同时可写可执行（RWX） | 与正常 `.text` 的 `0x60000020` 对照；RWX 是强信号但不是定罪证据 |
| `SizeOfImage` ≠ align(末节 `VirtualAddress`+`VirtualSize`, `SectionAlignment`) | 改动节区后未重算字段 | 用脚本重算；不一致时加载报 0xc000007b 或映射异常 |
| `SizeOfHeaders` > 首节 `PointerToRawData` | 头部与首节原始数据重叠 | 加载器会把节数据当头部解析，崩溃可稳定复现 |
| `TimeDateStamp` 为 0、晚于当前时间或早于 Rich 头中最高 build 号 | 时间线伪造，或换过链接器 | 与 PDB GUID、版本资源 `FileVersion`、证书时间戳做三方比对 |
| Rich 头 XOR 解密后首 DWORD ≠ `0x536E6144` | `DanS` 标记缺失或键错位 | 用 richprint 或脚本还原 comp.id 列表，判断是否移植来的 Rich 头 |
| 版本资源 `CompanyName` 与签名证书 Subject 的 O 不一致 | 资源伪造，或签名窃取自他文件 | `sigcheck -a` 看 Verified 与 Company，再 `signtool verify /pa` 看 HRESULT |
| 签名状态有效但 `signtool verify /pa` 返回 `0x80096010` | 签名后改动落在哈希覆盖区内 | 见核心知识点第 6 节；只有证书表之后的字节可安全追加 |
| 整文件熵 < 6.0 而引擎仍报 packed | 规则依赖节区名/属性/EP 模式而非熵 | 看首节 RWX + EP 跳转模式，不要单以熵定性 |

判断顺序建议固定为：**结构自洽性 → 节区语义 → 资源与版本信息 → 签名与时间线 → 行为**。前四步全在静态侧，CTF 中通常只做只读复算；需要交付“伪装后仍能跑”的样本时才进入改造。注意 `dumpbin` 与 pefile 对畸形节表的容错不同，两者都报同一处异常才可作为判据。

## 核心知识点

### 1. DOS stub、Rich header 与 TimeDateStamp 的时间线

`IMAGE_DOS_HEADER` 固定 64 字节，`e_lfanew` 位于偏移 0x3C，指向 `PE\0\0`。DOS stub 默认 112 字节左右，以 `This program cannot be run in DOS mode` 加 `CR LF $` 收尾，随后（不是必须）就是 Rich header：`DanS` 起、`Rich` 止，中间是补零 DWORD 与若干 comp.id。

解码算法是固定的：在 PE 签名前找到 `Rich` 四字节，取其后紧跟的 DWORD 作为 XOR 键，从 `DanS` 位置开始按 DWORD 与键异或，明文首 DWORD 必须等于 `0x536E6144`。comp.id 高 16 位是工具/产品 ID，低 16 位是该工具的 build 号，因此一个 Rich 头实际上泄露出“用了哪版 MSVC、哪版 link.exe”。

```text
[DanS ^ key][0 ^ key][0 ^ key][comp.id ^ key]...[Rich][key]
```

`TimeDateStamp` 是 `IMAGE_FILE_HEADER` 偏移 0x08 的 32 位值，语义是链接完成时间（Unix 秒）。`/Brepro` 之后该字段变成内容哈希的低 32 位，出现“看起来很未来”的时间是合法的，但此时调试目录里会多出 Type 16（REPRO）条目，只有 0x10 字节哈希而无 PDB 路径。检测方的经典判据是把 TimeDateStamp 换算成日期，与 Rich 头里最高 build 号的编译器发布日期比较：晚于发布时间是正常，早于则必然伪造；再叠加证书时间戳，三者不一致就能锁定手工改头。

版本窗口上，这套原语在所有 Windows 版本都成立，因为字段语义由加载器固定；失效的只是“改了就没人发现”的假设——2020 年之后的静态引擎普遍把 Rich 头纳入特征，`Rich header` 移植会造成同族样本的 comp.id 序列完全重复，反而成为聚类锚点。

### 2. 可选头字段的偏移与硬约束

32 位与 64 位可选头在下列字段上偏移一致，这是脚本能同时处理两种镜像的基础；`ImageBase` 是分叉点。

| 字段 | 偏移（相对可选头） | 硬约束 |
| --- | --- | --- |
| `Magic` | 0x00 | 0x10B=PE32，0x20B=PE32+；须与 `Machine`（0x14C/0x8664）匹配 |
| `AddressOfEntryPoint` | 0x10 | RVA，必须落在带 `MEM_EXECUTE` 的节区内 |
| `ImageBase` | 0x18（PE32+）/ 0x1C（PE32） | 默认 0x140000000 / 0x400000，与 `DYNAMIC_BASE` 联动 |
| `SectionAlignment` | 0x20 | 典型 0x1000；小于 0x1000 时必须等于 `FileAlignment` |
| `FileAlignment` | 0x24 | 512–65536 之间的 2 的幂，典型 0x200 |
| `SizeOfImage` | 0x38 | align(末节 `VirtualAddress`+`VirtualSize`, `SectionAlignment`) |
| `SizeOfHeaders` | 0x3C | align(节表结束位置, `FileAlignment`)，且 ≤ 首节 `PointerToRawData` |
| `CheckSum` | 0x40 | `CheckSumMappedFile` 算法；驱动加载时校验，不匹配即 0xC0000221 |
| `Subsystem` | 0x44 | 2=GUI，3=CUI；与清单和 PE 类型（DLL 建议 2）一致 |
| `DllCharacteristics` | 0x46 | 0x0040 DYNAMIC_BASE、0x0100 NX_COMPAT、0x4000 GUARD_CF、0x8000 TERMINAL_SERVER_AWARE |

跨字段约束比单字段更能暴露改造痕迹。典型三处：清掉 `GUARD_CF` 却没改 Load Config 目录里的 GuardFlags，链接器允许但这种组合在任何编译器产线上都不会出现；把 `Subsystem` 从 3 改成 2 后 `MajorSubsystemVersion` 仍是 6.0 而清单里 `requestedExecutionLevel` 缺失，启动行为与资源声明打架；`NumberOfRvaAndSizes` 仍为 16 但数据目录里塞了第 17 项，某些解析器会越界读取。

`CheckSum` 只在特定加载路径上强制：内核驱动、部分受保护的系统镜像在映射前校验，普通用户态 EXE 通常忽略。改完任何被 `SizeOfHeaders`/节表影响的字节后重算校验和是零成本的卫生动作，但**它不参与 Authenticode 哈希**，所以“重算校验和”既不能修好签名，也不会弄坏签名——这一点常被误判。

### 3. 节区表：名字、属性、对齐与熵

节表紧跟在可选头之后，每项 40 字节，`NumberOfSections` 决定项数。逐字段：`Name[8]` @0x00、`VirtualSize` @0x08、`VirtualAddress` @0x0C、`SizeOfRawData` @0x10、`PointerToRawData` @0x14、`PointerToRelocations` @0x18、`PointerToLinenumbers` @0x1C、`NumberOfRelocations` @0x20、`NumberOfLinenumbers` @0x22、`Characteristics` @0x24。

`Characteristics` 的关键位：0x00000020 CNT_CODE、0x00000040 CNT_INITIALIZED_DATA、0x02000000 MEM_DISCARDABLE、0x20000000 MEM_EXECUTE、0x40000000 MEM_READ、0x80000000 MEM_WRITE。由此得到几个常见组合：`.text` = 0x60000020，`.rdata` = 0x40000040，`.data` = 0xC0000040，`.rsrc` = 0x40000040。把 `.text` 改成 0xE0000020 会得到 RWX，加载器允许，但内核的页保护审计与 EDR 的内存扫描都会标记。

`VirtualSize` 与 `SizeOfRawData` 的关系是另一个自洽点：前者是内存中实际大小，后者是文件中占用；`SizeOfRawData` < `VirtualSize` 表示尾部零填充（类似 .bss），属正常；`SizeOfRawData` > `VirtualSize` 往往意味着节内藏了额外数据或对齐异常。文件尾部超出最后一个 `PointerToRawData + SizeOfRawData` 的部分就是 overlay，overlay 大小本身是静态引擎的强特征之一（合法安装包可以很大，但双击即执行的工具很少有 MB 级 overlay）。

熵按节区计算：H = −Σ p·log2 p，字节分布均匀时接近 8.0。经验阈值：正常代码节 6.0–6.6，压缩/加密数据 7.2 以上，资源节因内嵌 PNG/图标也可能到 7.9，所以熵必须与节区语义一起看。手工“降熵”最省事的做法是往 `.rsrc` 塞合法位图，但整体熵降下来了、节区名与体量的比例关系又会失衡。

### 4. 版本资源 VS_VERSION_INFO 的结构与伪造点

资源目录入口是数据目录第 2 项（index 2）。三层结构：`IMAGE_RESOURCE_DIRECTORY`（16 字节：Characteristics、TimeDateStamp、Major/MinorVersion、NumberOfNamedEntries、NumberOfIdEntries）→ 8 字节目录项（Name/Id 与 OffsetToData，最高位为 1 表示指向下一层目录）→ 16 字节数据项（OffsetToData 为 RVA、Size、CodePage、Reserved）。版本资源类型 ID 是 16（RT_VERSION）。

`VS_VERSIONINFO` 以 `0xFEEF04BD` 开头，第二 DWORD 是结构版本 0x00010000，随后 `VS_FIXEDFILEINFO`：`dwFileVersionMS/LS`、`dwProductVersionMS/LS`、`dwFileFlags`、`dwFileOS`（NT 下常为 0x40004）、`dwFileType`（1=APP，2=DLL，3=DRV）、`dwFileSubtype`。字符串块顺序为 `StringFileInfo` → 语言代码页（如 040904B0 表示 0x0409 英语 + 0x04B0 Unicode）→ 键值对，每个块 4 字节对齐，键与值都是 UTF-16LE 并以 NUL 结束。

伪造点集中在三处：`OriginalFilename`（应与磁盘名和进程名一致，否则 Sysmon EID 1 的 `OriginalFileName` 与 `Image` 直接矛盾）、`CompanyName`（与签名 Subject 的 O 字段必须能对上，否则一条规则即可报警）、`FileVersion`/`ProductVersion`（与 PE `TimeDateStamp`、证书时间戳构成时间线三角）。用 `rcedit` 或重编 `.rc` 都能改，但重编会改变资源节大小与布局，进而影响 `SizeOfImage` 与签名覆盖区。

检测侧证据：Sysmon EID 1（ProcessCreate）自 13.30 起解析并记录 `Company`、`Description`、`FileVersion`、`ProductVersion`、`OriginalFileName`，同时给出 `Signed`、`Signature`、`SignatureStatus`；Defender 的行为遥测会把“版本资源声明的厂商”和“实际签名者”作为特征，公开命名如 `Behavior:Win32/MasqueradeLegitApp` 一类（具体名称随规则更新，以本机 `Get-MpThreat` 输出为准）。MITRE ATT&CK 把这类行为归到 T1036.005 Match Legitimate Name or Location。

### 5. 调试目录、PDB 与构建环境指纹

调试目录是数据目录第 6 项，指向 `IMAGE_DEBUG_DIRECTORY` 数组，每项 28 字节：Characteristics、TimeDateStamp、Major/MinorVersion、Type、SizeOfData、AddressOfRawData、PointerToRawData。Type 2 是 CodeView，数据以 `RSDS` 开头，后接 16 字节 GUID、4 字节 Age、以及一条 NUL 结尾的 PDB 路径；Type 1 是老的 `NB10` 格式；Type 16 是 `/Brepro` 的 REPRO 条目。

PDB 路径是构建环境的指纹：`C:\Users\<user>\source\repos\...` 说明本地 VS 构建，`/home/runner/work/...` 说明 GitHub Actions，`D:\a\_work\...` 说明 Azure Pipelines，`/build/...` 常见于 Linux 交叉编译。伪造者通常直接删掉 Type 2 条目，但“完全没有调试目录的新编译二进制”本身罕见，尤其带 `/Zi` 的 Release 也很少剥离；反过来，保留原 PDB 路径又可能与版本资源里的语言/工具链对不上。

GUID 与 Age 还能反查符号服务器：能对上公开的微软符号说明二进制确实来自官方构建，对不上则说明被重链接或修补过。检测侧对这三点的组合规则很成熟：PDB 路径含家目录 + 无签名；PDB 路径是 Linux 风格 + Subsystem 为 GUI + 版本资源声称 Windows 厂商。

### 6. 签名覆盖范围决定了“哪里能改”

Authenticode 摘要是对文件做的 SHA-256（旧为 SHA-1），覆盖范围**排除**三段：可选头偏移 0x40 的 4 字节 `CheckSum`、数据目录第 4 项（Security）的 8 字节条目、以及证书表本身与证书表之后的所有数据。证书表的 `VirtualAddress` 是**文件偏移**而非 RVA，这是最常见的实现错误点。

由此推出可改/不可改的边界：改节区名、改节表、加节、改版本资源、改入口点，全部落在哈希覆盖区内，签名立即变成 `TRUST_E_BAD_DIGEST`（0x80096010）；改 `CheckSum` 字段不进哈希，改完仍能通过验证；在证书表**之后**追加数据也不进哈希，验证仍返回 0——但文件尾与证书表 `dwLength` 的记录不一致，部分解析器（含部分 EDR 的文件信誉模块）会额外告警。

这条边界也是“加壳后签名还能否验证”的判据：先解包再重签才可能有效，签名后再加壳必然破坏摘要。若只有公钥没有私钥，可行路线只剩“签名外壳”模式——保持被签名的宿主代码原样，把载荷放进不参与哈希的尾部或外部文件，由宿主负责加载；这属于签名转移，不属于签名伪造。

## 攻击链与解题流程

### Step 1 建立字段自洽性基线

**目的**：把 DOS/可选头/节表/资源/签名五层数据一次性导出，确认哪些字段互相矛盾，避免一上手就改。

**命令**：

```bash
python pe_triage.py sample.exe > before.json   # 脚本恒定输出 JSON
dumpbin /headers sample.exe | sed -n '1,80p'
sigcheck -a -h sample.exe
```

**失败分支**：`dumpbin` 报 `LNK1107: invalid or corrupt file` 而 pefile 仍能解析，说明头结构畸形但被容错读取，改用 LIEF 复核 `lief.parse()` 是否抛 `bad_format`；若 `sigcheck` 报 `Access is denied`，先解除文件的 `Zone.Identifier` 与只读属性，或用 `osslsigncode verify -in` 在 Linux 侧交叉验证。

### Step 2 节区重排与属性重写

**目的**：在保持可加载的前提下，让节区数量、名字、属性接近目标宿主画像（例如单节 `.text` 的控制台工具）。

**命令**：

```python
import lief
b = lief.parse("sample.exe")
s = b.sections[0]
s.name = ".text"
s.characteristics = 0x60000020          # CNT_CODE|MEM_EXECUTE|MEM_READ
sec = lief.PE.Section(".rdata")
sec.content = [0] * 0x200
sec.virtual_size = 0x200
sec.characteristics = 0x40000040
b.add_section(sec)
b.write("out.exe")   # LIEF 不重算 SizeOfImage/SizeOfHeaders，写完必须用 pefile 校正
```

**失败分支**：`lief.PE.BadFormat` 或写出的文件加载报 `0xc000007b`，根因是 `SizeOfImage`/`SizeOfHeaders` 未重算或节表溢出头部区域；改用 pefile 手工重算，并检查 `PointerToRawData` 是否 0x200 对齐；若 LIEF 版本（0.14 以下）把节名截断成 7 字节，备案改用 `pefile` 直接写 `Name` 字段。

### Step 3 元数据伪造与清洗

**目的**：把 Rich 头、时间戳、版本资源、PDB 路径调整成与目标宿主一致的一套叙事。

**命令**：

```powershell
rcedit out.exe --set-file-version 10.0.19041.1 --set-product-version 10.0.19041.1 `
  --set-version-string "CompanyName" "Microsoft Corporation" `
  --set-version-string "OriginalFilename" "svchost.exe"
python rich_rebuild.py out.exe --build 24215 --product 0x0104
```

**失败分支**：`rcedit` 报 `Failed to set file version info` 多为资源节不可写或资源树畸形，先用 DIE 看 `.rsrc` 是否为压缩壳产物；重写 Rich 头后 pefile 解出乱码，说明键取错了位置（应取 `Rich` 后 4 字节而不是 `Rich` 前 4 字节），校验解密首 DWORD 必须为 0x536E6144。

### Step 4 结构字段重算与加载验证

**目的**：确认改完的头字段在真实加载器下仍能映射，而不是只在解析器里“看起来对”。

**命令**：

```bash
python pe_triage.py out.exe > after.json
python -c "import json;a=json.load(open('after.json'));print(a['size_of_image'],a['suspects'])"
python -c "import pefile;print(pefile.PE('out.exe').verify_checksum())"
signtool verify /pa /v out.exe
```

**失败分支**：`verify_checksum()` 返回 False 时不要急着回写，先确认文件是否被签名过——签名文件重算校验和会改变被排除区外的字节吗（不会，但工具若重排节表就会），差异要用 `fc /b` 定位；`signtool` 返回 `0x80096010` 说明改动进入哈希区，只有“先改后签”或“保持宿主原样”两种补救。

### Step 5 检测面回归

**目的**：以防守方视角复核改造结果，确认没有引入比原样本更强的静态信号。

**命令**：

```powershell
Get-MpThreatDetection | Select-Object -First 5
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 20 |
  Where-Object Id -in 1,7,11 | Format-List TimeCreated,Id,Message
yara -r rules/pe_suspicious.yar out.exe
```

**失败分支**：Defender 直接隔离且事件 1116 记录 `Trojan:Win32/Wacatac` 一类泛名，说明触发了启发式而非精确特征，回退到“只改元数据”的最小改动版本；Sysmon 无事件说明驱动未装或配置未含 `ProcessCreate`，改用 `wevtutil qe Security /q:"*[System[(EventID=4688)]]"` 取进程创建审计。

## 常见变体与绕过

1. **纯元数据改动**：只动 `TimeDateStamp`、Rich 头、版本资源，不碰节表。适用条件是有签名或无签名皆可；与主线差异是零加载风险，但对抗不了“编译器指纹一致性”类规则。
2. **节区名伪装**：把自造节改名为 `.text`/`.rdata`，属性仍 RWX。适用于只按名字做白名单的引擎；差异是属性检查一票否决。
3. **单节合并**：把代码、资源合进一个 `.text`（手工或壳的常见形态）。适用于规避“节区数 > 8”规则；差异是 `SizeOfRawData` 巨大、EP 与资源同节，反成信号。
4. **EP 迁移**：新增可执行节并重定向入口。适用于自写 loader；差异是 EP 所在节属性与首指令模式被静态引擎重点检查。
5. **Overlay 承载配置**：把参数写在最后一个节之后。适用于签名后仍需可变数据；差异是不影响 Authenticode 摘要，但 overlay 大小与“安装包 vs 小工具”的画像冲突。
6. **资源膨胀降熵**：往 `.rsrc` 塞合法 PNG/图标。适用于整文件熵被当判据的引擎；差异是分节熵仍高，且文件体积与功能不匹配。
7. **Rich 头移植**：从同版本 MSVC 产物复制 Rich 头。适用于让 comp.id 序列看起来“像正规构建”；差异是同源样本共享同一 Rich 序列，聚类时反而抱团。
8. **调试信息裁剪**：删除 Type 2 条目、只留 REPRO。适用于规避 PDB 路径泄露；差异是 `/Brepro` 与 `/Zi` 组合不常见，且符号缺失会降低“像正规发布件”的可信度。
9. **Subsystem 翻转**：GUI 改 CUI 或反之以隐藏控制台窗口。适用于需要静默执行的场景；差异是启动行为与清单、父进程控制台事件不一致，进程树层面即可发现。

## 工具与脚本模板

- **pefile 3.2.x**：纯 Python 解析与改写；关键参数 `fast_load=True`、`OPTIONAL_HEADER`、`sections`、`write()`，适合脚本批量复算字段。
- **LIEF 0.15.x**：跨格式编辑与重写；`lief.parse()`、`binary.add_section()`、`binary.write()`，注意重写会重排节表。
- **pe-bear**：图形化节区/头编辑，改完即时看十六进制与反汇编，适合手工微调。
- **CFF Explorer**：查看与编辑资源、.NET 元数据、数据目录，用于确认版本资源块偏移。
- **dumpbin**：`/headers` 看节表与可选头，`/imports` 看导入，`/disasm` 快速核对 EP。
- **Sigcheck 2.9+**：`-a -h -s` 输出签名、版本资源、熵与节区信息，一行拿到多数字段。
- **Detect It Easy (DIE)**：熵视图、节区图、壳签名，判断“是否只是改了名”。
- **pe-sieve**：`/pid <pid> /shellc /dmode` 对比内存镜像与磁盘文件，识别 EP 迁移后的真实代码。
- **YARA 4.5**：`yara -r rules.yar target` 验证自写规则是否会误伤改造样本。
- **richprint**：解析 Rich 头并输出 comp.id 与推算的 VS 版本，用于时间线交叉验证。
- **rcedit**：命令行改版本资源与图标，`--set-file-version`、`--set-version-string`。
- **osslsigncode 2.7+**：跨平台验证签名，`verify -in file -ca certs`，Linux 侧可替代 signtool。
- **Sysmon 15.x**：EID 1/7/11 记录进程、镜像加载、文件创建，字段含 `Signed`、`SignatureStatus`、`Company`。

```python
# pe_triage.py —— 只读解析 PE 头/节表并输出自洽性报告
# 输入: 文件路径; 输出: JSON(节区表、字段重算结果、可疑项)
# 用法: python pe_triage.py sample.exe > report.json
import json
import math
import struct
import sys


def entropy(buf):
    if not buf:
        return 0.0
    freq = [0] * 256
    for b in buf:
        freq[b] += 1
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in freq if c)


def align(v, a):
    return (v + a - 1) // a * a if a else v


def main(path):
    data = open(path, "rb").read()
    if data[:2] != b"MZ":
        raise SystemExit("not MZ")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise SystemExit("bad e_lfanew")
    machine, nsec, tds = struct.unpack_from("<HHI", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    ep = struct.unpack_from("<I", data, opt + 0x10)[0]
    salign = struct.unpack_from("<I", data, opt + 0x20)[0]
    falign = struct.unpack_from("<I", data, opt + 0x24)[0]
    sizeof_image = struct.unpack_from("<I", data, opt + 0x38)[0]
    sizeof_headers = struct.unpack_from("<I", data, opt + 0x3C)[0]
    checksum = struct.unpack_from("<I", data, opt + 0x40)[0]
    subsystem = struct.unpack_from("<H", data, opt + 0x44)[0]
    dllchar = struct.unpack_from("<H", data, opt + 0x46)[0]

    secs, end_va = [], 0
    for i in range(nsec):
        o = opt + opt_size + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize = struct.unpack_from("<I", data, o + 8)[0]
        va = struct.unpack_from("<I", data, o + 12)[0]
        rsize = struct.unpack_from("<I", data, o + 16)[0]
        rptr = struct.unpack_from("<I", data, o + 20)[0]
        chars = struct.unpack_from("<I", data, o + 36)[0]
        raw = data[rptr:rptr + min(rsize, 0x10000)]
        secs.append({
            "name": name, "vsize": vsize, "va": va, "raw_size": rsize,
            "raw_ptr": rptr, "chars": hex(chars),
            "rwx": (chars & 0xE0000000) == 0xE0000000,
            "entropy": round(entropy(raw), 3),
        })
        end_va = max(end_va, va + max(vsize, rsize))

    exp_image = align(end_va, salign)
    suspects = []
    if exp_image != sizeof_image:
        suspects.append(f"SizeOfImage {hex(sizeof_image)} != {hex(exp_image)}")
    if sizeof_headers > secs[0]["raw_ptr"]:
        suspects.append("SizeOfHeaders overlaps first section")
    ep_sec = next((s for s in secs if s["va"] <= ep < s["va"] + max(s["vsize"], s["raw_size"])), None)
    if ep_sec and ep_sec["name"] not in (".text", "CODE"):
        suspects.append(f"entrypoint in {ep_sec['name']}")
    if any(s["rwx"] for s in secs):
        suspects.append("RWX section present")
    if tds == 0:
        suspects.append("TimeDateStamp == 0")

    print(json.dumps({
        "machine": hex(machine), "sections": secs, "ep": hex(ep),
        "subsystem": subsystem, "dll_characteristics": hex(dllchar),
        "checksum": hex(checksum), "size_of_image": hex(sizeof_image),
        "size_of_headers": hex(sizeof_headers), "suspects": suspects,
    }, indent=2))


if __name__ == "__main__":
    main(sys.argv[1])
```

脚本的 I/O 约定：唯一参数是样本路径，stdout 输出 JSON，`suspects` 为空的样本可以认为头字段自洽；把它放进 `tools/` 后 Step 1/4 直接复用。注意脚本按 `max(vsize, rsize)` 估算末节边界，与部分链接器用 `vsize` 的算法略有差异，出现 1 个对齐单位的偏差属正常，不要当作伪造证据。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只改节名不改 `SizeOfImage` | 加载即 0xc000007b，进程无窗口 | `python pe_triage.py x.exe` 看 `suspects` 是否含 SizeOfImage 不一致 |
| 新增节后未更新 `SizeOfHeaders` | 头部与首节原始数据重叠，运行崩溃 | `dumpbin /headers` 比对 `size of headers` 与首节 `PointerToRawData` |
| 按 32 位偏移解析 PE32+ 的 `ImageBase` | 得到 0x400000 之类错误基址 | 先读 `Magic`（0x20B）再选偏移，`pefile` 的 `PE_TYPE` 可交叉验证 |
| Rich 头 XOR 键取错位置 | 解密出乱码 comp.id | 校验解密后首 DWORD == 0x536E6144，否则重取 `Rich+4` |
| 改完版本资源但未重排资源树 | `rcedit` 报错或资源管理器看不到版本页 | `DIE` 打开 `.rsrc` 看资源目录三层结构与数据项对齐 |
| 改动进入签名哈希区 | `signtool verify /pa` 返回 0x80096010 | 用 Authenticode 覆盖范围重算摘要，与证书内 `SpcIndirectDataContent` 比对 |
| 用整文件熵判断是否加壳 | 合法安装包被误判 | 改看分节熵 + EP 所在节属性 + overlay 比例 |
| 修改后忘记重算 `CheckSum`（驱动） | 加载报 0xC0000221 | `pe.verify_checksum()` 或 `signtool verify /kp /v` 看校验和告警 |

## 进阶方向

1. **Rich header 取证**：comp.id 与 VS 版本映射表、跨样本构建环境聚类，读 Mandiant 与 `richprint` 附带的映射数据，再对照微软符号服务器上的官方二进制序列。
2. **PE 加载器边界行为**：`SectionAlignment < 0x1000`、零 `VirtualSize` 节、超大 `NumberOfSections` 在 `MiCreateImageFileMap` 中的处理差异，读 Windows Internals 第 7 版相关章节与 ReactOS 的 `MiCreateImageFileMap` 实现。
3. **签名覆盖与增量哈希**：Authenticode 摘要的分段计算、追加签名（`/as`）、双签与目录签名在覆盖范围上的差异，配合 `osslsigncode` 源码验证。
4. **静态引擎特征工程**：把节区熵、EP 节、RWX、overlay、版本资源一致性做成特征向量，用 LIEF 批量提取后训练简单分类器，观察哪一维最先被对抗。

## 参考来源

- [Microsoft PE Format Specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [The Attribute Certificate Table (Image Only)](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-attribute-certificate-table-image-only) （访问于 2026-12-13）
- [pefile 文档](https://pefile.readthedocs.io/en/latest/) （访问于 2026-12-13）
- [LIEF 项目仓库](https://github.com/lief-project/LIEF) （访问于 2026-12-13）
- [richprint - Rich Header 解析工具](https://github.com/dishather/richprint) （访问于 2026-12-13）
- [Sysmon 官方下载与事件文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [CheckSumMappedFile 函数](https://learn.microsoft.com/en-us/windows/win32/api/imagehlp/nf-imagehlp-checksummappedfile) （访问于 2026-12-13）
- [Detect It Easy 仓库](https://github.com/horsicq/Detect-It-Easy) （访问于 2026-12-13）
- [YARA 文档](https://yara.readthedocs.io/en/stable/) （访问于 2026-12-13）
