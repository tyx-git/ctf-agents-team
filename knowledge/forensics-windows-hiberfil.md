---
title: "CTF Forensics - Windows hiberfil.sys 与 pagefile 内存取证"
categories: ["forensics"]
topics:
  - "hiberfil.sys 的 PO_MEMORY_IMAGE 头与 hibr 签名判读"
  - "Win7 Xpress 与 Win8+ Xpress Huffman 压缩差异与解压路径"
  - "休眠类型（full/reduced）对内存覆盖范围的影响"
  - "pagefile.sys 的 DUMP_HEADER64 与进程页残留"
  - "Volatility3 休眠层与注册表/凭据提取"
  - "BitLocker 卷上两份文件的可见性边界"
signals:
  - "卷根存在 hiberfil.sys 且前四字节为 68 69 62 72"
  - "hiberfil.sys 大小约为物理内存的 40% 或接近 100%"
  - "pagefile.sys 前四字节为 50 41 47 45（PAGE）且偏移 4 为 DU64"
  - "注册表 HiberFileType 为 0 或 HiberbootEnabled 为 1"
  - "Volatility 报 Unable to determine offset for KDBG"
  - "内存/分页文件中出现 regf、MZ、PK、FILE0 等结构签名"
  - "manage-bde -status 显示卷为 Fully Encrypted"
load_when: "拿到 hiberfil.sys 或 pagefile.sys、需要恢复进程/凭据/注册表内容，或判断能否当作内存镜像使用时加载本文"
---

# CTF Forensics - Windows hiberfil.sys 与 pagefile 内存取证

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2 / Server 2008 R2–2025；Volatility 2.6 与 3.x 的差异逐处标注
> **最后更新**：2026-12-13
> **覆盖**：休眠文件头与压缩算法、内存范围重建、pagefile 结构与残留、Volatility 插件链、BitLocker 可读性、与全内存镜像的取证差距
> **参考**：Microsoft Learn 电源状态与 powercfg、Volatility 3 文档、Windows 调试器 dump 头结构、SleuthKit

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

### 看到这些特征说明什么

- 卷根有 `hiberfil.sys`，`xxd -l 4` 得到 `68 69 62 72`（ASCII "hibr"）：标准休眠文件，头部是 `PO_MEMORY_IMAGE`，可直接交给 Volatility 的休眠层。
- 前四字节是 `50 41 47 45`（"PAGE"）且 `0x04` 为 `DU64`：这不是休眠文件，而是 64 位内核转储头（`DUMP_HEADER64`），出现在 `MEMORY.DMP` 或配置了转储的 `pagefile.sys` 开头。
- 前四字节是 `50 41 47 45` 且 `0x04` 为 `DUMP`：32 位内核转储头，字段宽度整体减半，按 64 位结构解析会全错位。
- `hiberfil.sys` 大小接近物理内存：Windows 7 或显式设置 `/type full`，理论上覆盖全部物理页（含用户态），取证价值最高。
- `hiberfil.sys` 大小约为内存的 40%：Windows 8 之后默认的精简休眠文件（reduced），只保留内核与驱动页，用户态进程页大量缺失，`pslist` 里能看到的进程并不等于内存里真实存在的进程。
- 机器 16 GB 内存而 `hiberfil.sys` 只有 1–2 GB：休眠文件百分比被 `powercfg /h /size` 调小，或卷空间不足导致截断，后者会出现大量"零页"。
- 只有 `pagefile.sys` 没有 `hiberfil.sys`：休眠被关闭（`powercfg /h off`），此时只能做分页文件层面的残留分析，不要指望结构化进程遍历。
- `HiberbootEnabled=1`：快速启动开启，"关机"实际是混合关机，系统会把内核会话写入 `hiberfil.sys`，因此**没有用户点过休眠**也可能存在休眠文件。
- `ClearPageFileAtShutdown=1`：关机时清空分页文件，`pagefile.sys` 里几乎没有可用残留，这条注册表值直接决定 pagefile 是否值得分析。
- 时间线上 `hiberfil.sys` 的修改时间 ≈ 最后一次关机/休眠时间：可作为"机器最后活动时刻"的锚点，比事件日志更贴近物理状态。
- `vol -f hiberfil.sys windows.info` 报 "Unable to determine offset for KDBG"：多半是 reduced 类型或版本与符号包不匹配，先确认文件完整性再谈插件。
- `swapfile.sys` 与 `pagefile.sys` 同时存在：前者是 Win8+ 给 UWP 应用用的交换文件，大小通常几百 MB，不参与休眠也不保存完整页表，别当分页文件分析。
- `hiberfil.sys` 的 `$FILE_NAME` 修改时间与 `$STANDARD_INFORMATION` 修改时间明显不一致：说明文件被工具改写或跨机拷贝过，正常休眠文件的两次写入应紧贴关机时刻。

### 看到 X 就做 Y

- 看到 `hibr` 头且文件 > 1 GB → 直接跑 `vol -f hiberfil.sys windows.info`，成功后再上 `pslist`，不要一上来就全插件扫描浪费时间。
- 看到 `PAGE`/`DU64` → 转去 `windows.crashinfo`/`windows.info` 按崩溃转储解析，`DUMP_HEADER64.PhysicalMemoryBlock` 给出物理内存范围，比 hiberfil 更规整。
- 看到 reduced 休眠文件 → 优先做内核侧目标：`hivelist`、`hashdump`、`lsadump`、`registry.printkey`，用户态进程只作旁证。
- 看到 `pagefile.sys` 且无休眠文件 → 上 `strings -el` + `bulk_extractor`，按签名定位 `regf`、`MZ`、`PK`，再考虑手工页表拼接。
- 看到 BitLocker 全加密卷 → 先确认能不能拿到 VMK/FVEK；拿不到就放弃内容解析，只做元数据与时间线。
- 看到机器是 32 位系统 → 换 32 位符号与 `DUMP_HEADER32` 偏移，别用 x64 模板硬套。
- 看到 `MEMORY.DMP` 与 `hiberfil.sys` 同时存在 → 先 dump（结构完整），再用 hiberfil 补用户态页。
- 看到 `swapfile.sys` → 直接忽略，它既不是分页文件也不是休眠文件，解析它只会浪费时间。
- 看到休眠文件小于 1 GB 而内存有 32 GB → 要么被 `/size` 调小、要么是 reduced，先按"覆盖严重不足"假设设计路线。

### 按序补测清单（命中即止）

1. `file`/`xxd -l 32` 判定三者之一：`hibr`、`PAGE`+`DU64`、其他（可能是 VM 的 `.vmem` 或加密数据）。
2. 记录文件大小与物理内存比例，反推休眠类型（≈100% full、≈40% reduced、异常小是截断）。
3. 读注册表（离线 hive 或镜像内）确认 `HiberFileType`、`HiberbootEnabled`、`ClearPageFileAtShutdown`。
4. 用 Volatility 的 `banners`/`isfinfo` 确认符号可用，再 `windows.info` 验证 layer 是否被正确识别为休眠层。
5. `windows.info` 通过后跑 `windows.pslist`，比对 `windows.psscan` 的进程数差异，差异即"页缺失"。
6. 需要凭据时跑 `windows.hashdump`、`windows.lsadump`；需要文件时 `windows.filescan` + `windows.dumpfiles`。

## 核心知识点

### hiberfil.sys 的头部结构

- 文件偏移 `0x00` 是 32 位签名 `hibr`（小端读作 `0x72696268`），这是唯一可靠的类型判据，比扩展名和路径都可靠。
- `0x04` 是 `Version`（ULONG），随 Windows 版本递增；Volatility 按该字段分支解析后续布局，手工解析时必须先打印它。
- `0x08` 是 `CheckSum`（ULONG），用于恢复时校验头完整性；被清零或与重算值不符说明文件被截断或人工改过。
- `0x0C` 是 `LengthSelf`（ULONG），表示"头部结构自身镜像的长度"，通常等于一页（0x1000）或更大；异常值说明头写坏了。
- `0x10` 是 `PageSelf`（ULONG），表示头部自身所在的页号，配合 `PageSize` 可以定位头页在物理内存中的位置。
- `0x14` 是 `PageSize`（ULONG），几乎总是 0x1000；若为 0x10000 说明是 ARM64 大页机型，后续所有页计算都要按 64 KiB 走。
- `0x18` 是 `ImageType`（ULONG），用于区分休眠镜像与其它复用该头的镜像类型，不同版本取值含义有差异，不要用它做唯一判据。
- `0x20` 是 `SystemTime`（LARGE_INTEGER，100ns 自 1601-01-01 UTC），即休眠发生的时刻，直接对应时间线锚点，不需要时区换算。
- `0x28` 是 `InterruptTime`（LARGE_INTEGER），系统启动以来的中断时间累计值，可用于反推开机时刻（`SystemTime - InterruptTime` 附近）。
- `0x30` 之后随版本增长出现 `BootId`、页表/内存描述相关字段，偏移不稳定；**不要硬编码**，以符号或 Volatility 的解析结果为唯一来源。

### 压缩与解压

- Windows 7 的休眠镜像使用 Xpress（LZ77 变体，无 Huffman 编码），按页压缩，解压器需要处理跨块回溯引用。
- Windows 8 及之后改用 Xpress Huffman（LZ77 + 规范 Huffman），压缩率更高，同一份内存的 hiberfil 更小，但解码需要先构建 Huffman 表。
- 两种算法的块头都携带"压缩后长度/原始长度"信息，解压时若长度字段自洽（解出字节数 == 页大小）基本可确认算法选对；不自洽说明算法或起始偏移错了。
- 判断压缩算法不必猜版本：用 `hibr` 头的 `Version` 与 `PageSize` 建一个小样本页，分别用两种解码器试解，输出长度正确且内容像内核数据结构（含 `MZ`、`\SystemRoot\`）的那个就是对的。
- 解压是"页级"的：一页解压失败不应中断整体，记录失败页号后继续，最后统计失败率；失败率 > 5% 说明文件被截断或镜像不完整。
- Volatility 3 把解压封装在休眠层里，插件层完全看不到压缩细节；Volatility 2 用 `hiberfil.py` 地址空间 + `--profile` 指定符号，两者对 Win10 的支持度不同。
- 自写解压器时先用 `PageSize` 建立"页号 → 文件偏移"的映射假设，再用连续的 `FILE0`/`MZ` 命中率验证映射是否正确，命中率接近 0 就是映射错了。
- 一些反取证工具会把 hiberfil 填零或改写成随机数据但保留 `hibr` 头，判据是解压成功率极低且 `SystemTime` 与文件修改时间矛盾。
- 解压失败要按页记录页码，最后统计"失败页分布"：集中在尾部是截断，随机分布是算法选错或内容被加密。
- Xpress 的匹配长度与距离编码依赖此前解出的字节，单页解码必须带上前一页的尾部窗口（通常 64 KiB），否则跨页引用会解错。
- Win10 之后的镜像里大量页是未使用的零页，零页压缩后只有几字节，压缩率异常高不代表数据损坏。
- 判断解压是否正确的廉价方法：解出的页里搜 `\SystemRoot\System32\ntoskrnl.exe`、`\REGISTRY\MACHINE`、`MZ` 三类锚点，命中率应与正常内存同一量级。
- 若 `Version` 与系统版本完全对不上（例如 Win11 镜像里出现 Win7 的版本号），直接怀疑文件被替换或拼装。

### 内存范围重建

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 头完整、Version 可识别 | `windows.info` 能打印 KDBG 与 KASLR slide | 直接上结构化插件 |
| 头完整但 KDBG 找不到 | 版本与符号不匹配，或 reduced 覆盖不足 | 换符号包；用 `windows.psscan` 池扫描兜底 |
| 文件被截断 | `LengthSelf`/页数超出文件大小 | 按可用页裁剪后再解析，报告中标注缺失区 |
| 页解压失败率高 | 解出长度与 `PageSize` 不符 | 换算法重试；仍失败则判为损坏 |
| 只有 pagefile | 无 `hibr`/`PAGE` 头 | 走字符串与签名雕复，放弃进程遍历 |
| 卷被 BitLocker 加密 | 文件内容高熵、无 `hibr` | 先解密卷，再按上述流程 |

- 休眠镜像保存的是"物理页集合"，不是线性地址空间；重建虚拟地址需要页表，页表本身也在镜像里，`DirectoryTableBase` 由 KDBG/符号定位。
- KASLR 使内核基址每次启动不同，`windows.info` 打印的 `Kernel Base`/`slide` 是后续所有插件的前提。
- reduced 类型只保存"内核会话 + 驱动 + 必要的用户页"，因此 `pslist` 结果偏少是正常现象，不能据此判断"没有恶意进程"。
- 全内存镜像通常由采集工具（WinPmem、DumpIt）生成，文件头是工具自己的格式，与 hiberfil 完全不同，不要混用解析路径。
- 内存范围在 dump 头里有显式的 `PhysicalMemoryBlock`（run 数组），而 hiberfil 用页号隐式表达，前者更可靠。
- 页表重建失败时，可退化为"物理页 + 字符串/签名"分析：能拿到明文路径、命令行片段、注册表 hive 片段，但拿不到进程归属。
- 页表的物理页可能被部分覆盖，重建时以"能走到目标 EPROCESS 即停"为准则，不要追求全表自洽。
- 32 位与 64 位镜像的页表层级不同（2 层 vs 4 层），结构体大小也不同，混用符号会得到"看起来合理"的错误结果。

### 采集与保全的边界

- 采集前先跑 `powercfg /a` 并读 `HiberFileType`，确定是"只有内核页"还是"含用户态页"，这决定后续插件选型。
- 优先做物理内存镜像（WinPmem、DumpIt 一类工具），hiberfil 只作补充；只有机器已关机或无法运行时才以 hiberfil 为主证据。
- 运行中的 `hiberfil.sys` 被系统独占，普通复制会得到撕裂内容；要么关机后复制，要么通过 VSS 或原始设备读取。
- 采集后立刻计算 `sha256sum` 并记录，结论里标注"关机后复制"还是"运行时快照"，前者可信度明显更高。
- 记录采集机与被取证机的时钟偏差；`SystemTime` 是 UTC FILETIME，展示成本地时间时必须显式声明时区。
- hiberfil 与 pagefile 应一起打包，两者共享"最后关机时刻"的语义，联合分析的价值高于单独分析任一份。
- 取证机上禁止执行 `powercfg /h off`、禁止可写挂载，任何写操作都会改动 `$UsnJrnl` 与文件时间。
- 虚拟机场景先做快照再导出 `.vmem`/`.vmsn`，运行中导出必然撕裂，且 Hyper-V 的 `.bin` 与 VMware 的 `.vmem` 结构不同。
- 报告必须声明三项边界：覆盖范围（full/reduced）、是否被 BitLocker 加密、是否被截断；缺一项结论就可能被推翻。
- 若只拿到 `pagefile.sys`，在报告中把"残留页"与"完整内存"严格区分，不要用"内存镜像"这种误导性措辞。

### 内核对象与池扫描兜底

- `windows.psscan` 不依赖 `ActiveProcessLinks` 链表，而是按池标签 `Proc` 扫描内核池，能在 `pslist` 断链或被 rootkit 摘链时找到进程。
- 池扫描假阳性率高：只要求 `EPROCESS` 结构在 `_POOL_HEADER` 之后自洽（`UniqueProcessId` 合理、`Pcb` 类型正确），必须用 `ExitTime`/`CreateTime` 与映像名交叉验证。
- `windows.poolscanner --tag <tag>` 可扫任意池标签：`Proc`（EPROCESS）、`Thre`（ETHREAD）、`File`（FILE_OBJECT）、`VadS`（VAD）、`MmSt`（section object）。
- `windows.malfind` 依赖 VAD 遍历与页保护位，隐藏进程的 `VadRoot` 被摘链时它会漏报，"`psscan` 有、`malfind` 无"本身就是可疑信号。
- `windows.filescan` 同样是池扫描，输出 FILE_OBJECT 的虚拟地址，`windows.dumpfiles --virtaddr` 用它导出缓存文件内容。
- `windows.modules` 读 `PsLoadedModuleList`，`windows.modscan` 按内核空间的 `MZ` 签名扫描，两者差集即隐藏驱动。
- 符号版本与内核版本不匹配时插件仍可能"跑出结果"，偏移却全错；必须以 `windows.info` 的 `Kernel Base` 与 `Major/Minor` 为准，宁可报错也不要假阳性。
- reduced 镜像里内核池一定存在（内核页始终被保存），所以池扫描是精简休眠文件下最可靠的进程发现手段。
- 池块里的 `CreateTime`/`ExitTime` 可能被清零，缺时间时用相邻池对象的引用关系与 `$MFT` 时间间接排序。

```bash
# reduced 休眠文件的推荐顺序：先看内核，再用池扫描兜底
vol -f hiberfil.sys windows.info          # 确认 KDBG / KASLR slide
vol -f hiberfil.sys windows.psscan        # 不依赖链表
vol -f hiberfil.sys windows.modscan       # 找隐藏驱动
vol -f hiberfil.sys windows.poolscanner --tag Proc
vol -f hiberfil.sys windows.hashdump      # SAM 哈希
vol -f hiberfil.sys windows.filescan | grep -iE 'flag|\.docx$|\.zip$'
vol -f hiberfil.sys windows.dumpfiles --virtaddr 0xffff...
```

### pagefile.sys 的结构与残留

```bash
# pagefile 没有统一结构，先按签名定位高价值页
xxd -l 64 pagefile.sys                     # 看是否 PAGE/DU64 开头
grep -abo 'regf' pagefile.sys | head        # 注册表 hive 头
grep -abo $'\x4d\x5a\x90\x00' pagefile.sys | head   # PE 头（MZ..）
grep -abo 'SQLite format 3' pagefile.sys | head
strings -el pagefile.sys | grep -iE 'password|token|BEGIN RSA' | head
# 按 4 KiB 页切出来单独分析
dd if=pagefile.sys of=page.bin bs=4096 skip=$((0x1234)) count=1
```

- 正常运行时 `pagefile.sys` 开头没有固定头，前 4 KiB 可能是任意残留页；只有在"崩溃转储写入分页文件"配置下，开头才是 `DUMP_HEADER64`。
- 页大小与系统页一致（x86/x64 为 4 KiB，ARM64 可能 64 KiB），页内没有页号元数据，所以"偏移 → 虚拟地址"的映射必须靠外部信息。
- 高价值残留：进程私有页（含明文配置、密钥、文档缓存）、文件缓存页（含被删文件内容）、注册表 hive 页（`regf` 之后 4 KiB 对齐的 hbin）、PE 映像页（`MZ` + `PE\0\0`）。
- `ClearPageFileAtShutdown=1` 会在关机时把分页文件写成 0，但 SSD 上旧块可能仍留在未映射区，属于"逻辑清零、物理可雕"的情况。
- 分页文件可被多个系统共享（同一磁盘上的双系统），`PagingFiles` 注册表值记录每个卷的分页文件路径与大小范围，据此判断是否同一份。
- `Win32_PageFileUsage.AllocatedBaseSize` 给出当前分配大小（MB），与文件大小对照可判断是否动态扩展过。
- 页面文件中可能残留上一次崩溃的内核转储，若能找到 `PAGE`/`DU64`，可以按 dump 解析出一个完整的内核态视图。
- 页面文件不保存"已提交但从未换出"的页，因此内存压力小的机器上残留极少，别把"没找到"当成"没发生"。

### 从休眠镜像取注册表、凭据与卷密钥

- 休眠镜像里包含内核内存，注册表 hive 在内存中以 `regf` 头 + `hbin` 结构存在，`windows.registry.hivelist` 能列出物理地址。
- 本机账户哈希：`windows.hashdump` 从 `SAM` hive 的 `SAM\Domains\Account\Users` 解 NT/LM 哈希；`windows.lsadump` 从 `SECURITY` hive 取 LSA secrets 与缓存凭据。
- `windows.cachedump` 取域缓存凭据（DCC2），破解成本高于本地 NTLM，但在 CTF 里常配合 hashcat `-m 2100`。
- 提取 hive 到磁盘：`windows.registry.hivelist --dump` 或 `windows.dumpfiles` 按物理地址导出，再用 `regripper`/`hivexsh` 离线分析，比在内存里逐键读取快。
- DPAPI 主密钥也在内存里，但解密用户数据还需要用户密码或域备份密钥，"能从内存拿到 masterkey 文件"不等于"能解密"。
- BitLocker 卷的 VMK/FVEK 若在休眠时已挂载，可能残留在内核内存中；社区插件与手工搜索（找 `-FVE-FS-` 元数据与 32 字节密钥候选）是两条路线，成功率取决于是否启用硬件加密。
- `windows.netscan` 在休眠镜像里能看到休眠前的连接结构体，但 TCP 状态已随休眠断开，时间语义要写清楚。
- 卷级加密下 `hiberfil.sys`/`pagefile.sys` 的内容是密文，文件头也看不到 `hibr`，直接判"不是休眠文件"会误判；先确认卷是否 `Fully Encrypted`。
- `manage-bde -status C:` 输出 `Conversion Status: Fully Encrypted`、`Protection Status: Protection On`；离线镜像用 `dislocker-metadata` 读卷头。
- 解锁需要 48 位恢复密码、BEK 文件或 VMK；VMK 可能来自内存镜像、AD（`msFVE-RecoveryInformation`）或 TPM 嗅探，休眠文件本身在卷内，通常帮不上忙。
- 若拿到的是"已解密的逻辑镜像"（例如虚拟机里挂载后导出），休眠文件正常可读，此时不要重复做解密步骤。
- 加密卷上的休眠文件大小与内存比例仍然可见（元数据不加密），可据此推断休眠类型，这对"是否值得继续投入"很有价值。

## 攻击链与解题流程

### Step 1 判定文件类型与来源

**目的**：把 `hibr`、`PAGE/DU64`、`.vmem`、加密数据四类分开，避免用错解析器。
**命令**：`xxd -l 64 hiberfil.sys && stat -c '%s %y' hiberfil.sys`
**失败分支**：头不对但文件巨大时，先 `grep -abo $'\x68\x69\x62\x72'` 在文件内搜 `hibr`（可能前面有工具封装头），搜不到再判为加密或非内存文件。

### Step 2 确认休眠类型与覆盖范围

**目的**：知道用户态页在不在，决定后面跑不跑进程类插件。
**命令**：`python3 hiber_header.py hiberfil.sys`（见工具节脚本）对照物理内存大小，并离线读 `NTUSER.DAT`/`SYSTEM` 里的 `HiberFileType`。
**失败分支**：无法读到注册表时，用文件大小/内存比估算（≈100% 视为 full，≈40% 视为 reduced），并把不确定性写进结论。

### Step 3 让 Volatility 正确挂载

**目的**：拿到 KDBG、KASLR slide 与符号匹配，后面所有插件都依赖这一步。
**命令**：`vol -f hiberfil.sys -vvv windows.info`，必要时加 `--symbols`/`--offline` 指定符号目录。
**失败分支**：识别不出 layer 时先 `vol -f hiberfil.sys banners` 看框架把它当成什么；仍失败则用 Volatility 2 的 `hiberfil.py` 地址空间配合正确 profile 重试。

### Step 4 抽凭据与关键对象

**目的**：在有限时间内拿到 flag 或可直接验证的证据（哈希、明文命令、密钥）。
**命令**：`vol -f hiberfil.sys windows.hashdump`、`windows.lsadump`、`windows.cmdline`、`windows.registry.printkey --key 'ControlSet001\Control\ComputerName\ComputerName'`。
**失败分支**：hive 地址找不到时用 `windows.registry.hivelist` 先枚举；哈希解不出时转 `windows.dumpfiles` 导出 hive 用 `regripper` 离线取。

### Step 5 pagefile 补页与时间线收口

**目的**：补上休眠文件缺失的用户态页，并把所有时间统一到一条时间线。
**命令**：`strings -el pagefile.sys | grep -i 'flag{'` 与 `bulk_extractor -o out pagefile.sys`，再用 `windows.filescan`/`dumpfiles` 导出目标文件。
**失败分支**：pagefile 被清零时只保留元数据结论；若拿到 `MEMORY.DMP`，改用 dump 作为主证据、hiberfil 作补充。

## 常见变体与绕过

- **reduced 休眠文件**：Win8+ 默认只存内核会话；判据是大小约 40% 内存且 `pslist` 进程数远少于预期，应转内核侧插件。
- **快速启动产物**：用户没休眠但每次关机都写 hiberfil；判据是 `HiberbootEnabled=1` 且 `SystemTime` 与关机事件时间吻合。
- **Win7 未用 Huffman**：同一版本号下压缩格式不同；判据是用 Huffman 解码器解出的长度不符、用 Xpress 解码器正常。
- **休眠文件被截断**：磁盘空间不足导致只写了一半；判据是解压失败率突增且集中在文件尾部。
- **`powercfg /h off` 后的簇残留**：文件被删但块未覆盖；判据是 `$MFT` 中记录已释放、未分配区能搜到 `hibr` 头。
- **虚拟机内存文件**：VMware 的 `.vmem`、Hyper-V 的 `.bin`/`.vsv`，头不是 `hibr`；判据是文件头为 VMware/Hyper-V 私有格式，需专用工具。
- **pagefile 内嵌转储**：系统把内核转储写进分页文件；判据是 `PAGE`+`DU64` 出现在 pagefile 前 4 KiB。
- **多分页文件**：多卷各有一份 pagefile，残留分散；判据是 `PagingFiles` 列出多条路径，需要全部采集。
- **BitLocker 卷**：文件内容高熵且无 `hibr`；判据是卷头 `-FVE-FS-` 或 `manage-bde` 显示加密。
- **伪造休眠文件**：反取证工具写入随机数据保留 `hibr` 头；判据是解压成功率极低、`CheckSum` 不符、`SystemTime` 与文件时间矛盾。

## 工具与脚本模板

- `xxd -l 64 hiberfil.sys`：看签名与 `Version`/`PageSize`，30 秒内决定路线。
- `stat -c '%s %y' hiberfil.sys`：文件大小与修改时间，反推休眠类型与最后关机时刻。
- `vol -f hiberfil.sys windows.info`：验证 layer、KDBG、KASLR slide，是一切插件的前置。
- `vol -f hiberfil.sys windows.pslist` / `windows.psscan`：进程遍历与池扫描，两者差异即页缺失量。
- `vol -f hiberfil.sys windows.cmdline`：命令行明文，CTF 里命中率最高的插件之一。
- `vol -f hiberfil.sys windows.registry.hivelist`：列出 hive 物理地址，配合 `--dump` 导出。
- `vol -f hiberfil.sys windows.hashdump` / `windows.lsadump`：本地哈希与 LSA secrets。
- `vol -f hiberfil.sys windows.filescan` + `windows.dumpfiles`：从缓存页里导出文件内容。
- `vol -f pagefile.sys windows.info`：Volatility 3 会把 pagefile 当物理层尝试，能识别就直接用。
- `bulk_extractor -o out pagefile.sys`：批量抽邮箱/URL/信用卡/关键字，适合无结构的大文件。
- `strings -el pagefile.sys`：抓 UTF-16LE 字符串，Windows 的路径与配置多为宽字符。
- `grep -abo 'regf' pagefile.sys`：定位注册表 hive 页，比盲扫快一个数量级。
- `powercfg /a`、`powercfg /h /type reduced`：现场确认与切换休眠类型（只读取证时不要执行写操作）。
- `vol -f hiberfil.sys windows.psscan` 与 `windows.poolscanner --tag Proc`：断链或隐藏进程的兜底路径。
- `vol -f hiberfil.sys windows.modscan`：按 `MZ` 签名扫内核空间，找 `modules` 列表里没有的驱动。
- `hivexsh SYSTEM` / `reglookup`：离线核对 `HiberFileType`、`ClearPageFileAtShutdown`、`CrashControl`。
- `dd if=hiberfil.sys bs=4096 count=1 of=head.bin`：单独取头页反复试验，避免每次都全文读取。
- WinPmem、DumpIt：在线采集全内存，用于补 hiberfil 覆盖不足（软件名称引用，未核验具体版本）。

```python
#!/usr/bin/env python3
# 依赖：仅标准库。解析 hiberfil.sys 的 PO_MEMORY_IMAGE 头，输出关键字段与压缩类型推断。
import struct, sys, datetime

def filetime(v):
    return datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v / 10)

def main(path):
    with open(path, "rb") as fh:
        head = fh.read(0x1000)
    sig, ver, csum, len_self, page_self, page_size, image_type = struct.unpack_from("<7I", head, 0)
    if head[:4] != b"hibr":
        print(f"[!] 不是休眠文件，前四字节 = {head[:4]!r}")
        return
    sys_time, int_time = struct.unpack_from("<2Q", head, 0x20)
    print(f"signature      : {sig:#010x} (hibr)")
    print(f"version        : {ver}")
    print(f"checksum       : {csum:#010x}")
    print(f"LengthSelf     : {len_self:#x}")
    print(f"PageSelf       : {page_self:#x}")
    print(f"PageSize       : {page_size:#x} ({page_size})")
    print(f"ImageType      : {image_type:#x}")
    print(f"SystemTime     : {filetime(sys_time)} UTC")
    print(f"InterruptTime  : {filetime(int_time)}  (自 1601 起的累计值，非时刻)")
    if ver >= 0x0A:      # Win8+ 常见版本区间，仅作启发式提示
        print("[*] 版本较高：优先尝试 Xpress Huffman 解压")
    else:
        print("[*] 版本较低：优先尝试 Xpress(LZ77) 解压")

if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 把 pagefile 当休眠文件解析 | 只看扩展名没看头 | 一律先 `xxd -l 4`，`hibr` 与 `PAGE` 走不同分支 |
| `pslist` 进程数异常少 | reduced 休眠文件不保存用户态页 | 改用 `psscan` 并接受覆盖不足的事实 |
| Volatility 找不到 KDBG | 符号包版本不匹配 | 用 `windows.info -vvv` 看候选基址，必要时换符号 |
| 解压后全是零页 | 文件被截断或休眠类型是 reduced | 统计零页率并在报告中标注缺失范围 |
| 时间比事件日志早/晚数小时 | 把 FILETIME 当本地时间 | 统一存 UTC，展示时转换 |
| 拿到 VMK 却解不开卷 | 硬件加密或 TPM+PIN 保护 | 结合 `manage-bde -protectors` 判断，别死磕 |
| `pagefile.sys` 里啥都没有 | `ClearPageFileAtShutdown=1` 或内存压力小 | 提前说明残留期望值，转其它证据源 |
| ARM64 机型页计算全错 | `PageSize` 为 64 KiB | 用头里的 `PageSize` 驱动所有计算 |
| 把 `swapfile.sys` 当分页文件 | Win8+ 的 UWP 交换文件 | 看文件名与大小，直接排除 |
| 文件大小恰好 4 GiB 整 | 32 位长度截断或导出工具上限 | 检查尾部解压失败率，判定为截断 |

- 验证：`xxd -l 4` 得到的签名必须与后续解析分支一致，且 `PageSize` 能整除文件大小，才算结构判读正确。
- 验证：解压后的页中 `FILE0`/`MZ`/`\SystemRoot\` 的命中率显著高于随机数据（例如每 GB 命中数十次以上），才算解压成功。
- 验证：`windows.info` 打印的 `Kernel Base` 与 `pslist` 能正常遍历进程两项同时成立，才算 layer 挂对了。
- 验证：`hashdump` 输出的哈希必须能通过 `hashcat`/`john` 的格式校验，且与 `SAM` hive 离线解析结果一致，才算取到真哈希。
- 验证：pagefile 中提取的明文片段必须能由上下文（路径、相邻页）复现归属，孤立字符串不构成结论。

## 进阶方向

- 写一个双算法自动判别器：对同一页分别用 Xpress 与 Xpress Huffman 解码，以"解出长度 + 结构签名命中"为评分，替代按版本号猜测。
- reduced 休眠文件的用户态页重建：研究内核在精简休眠时保留哪些进程页表项，能否用 `psscan` 的池块拼回部分用户态上下文。
- 与 `MEMORY.DMP` 的页级合并：dump 提供完整物理范围、hiberfil 提供较新的用户态页，设计一个按页时间戳择优的合并层。
- pagefile 页归属推断：用页内容里的 `EPROCESS`/`VAD` 指针反查所属进程，把无结构页变成有归属的证据。
- BitLocker 密钥在休眠镜像中的稳定性：统计不同 Windows 版本、不同 TPM 配置下 FVEK 残留率，给出"什么时候值得找"的判据。
- 休眠文件与快速启动的取证语义：量化"关机"与"休眠"在内存快照上的差异，用于反驳"用户主动休眠"这类结论。
- 解压性能工程：按页并行解码 + 失败页重试，把 32 GB 休眠文件的解析压到分钟级，并统计两种算法的自动判别准确率。
- 页表自指验证：从 `DirectoryTableBase` 出发检查 PML4 自指项，能快速判定重建出的页表是否正确。
- 休眠镜像的"最小可分析集"：研究只保留内核页与注册表页时需要哪些页，为极端截断场景设计采样策略。

## 参考来源

- Microsoft Learn：System power states https://learn.microsoft.com/en-us/windows/win32/power/system-power-states （访问于 2026-12-13）
- Microsoft Learn：powercfg 命令参考 https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/powercfg （访问于 2026-12-13）
- Volatility 3 项目仓库 https://github.com/volatilityfoundation/volatility3 （访问于 2026-12-13）
- Volatility 3 文档 https://volatility3.readthedocs.io/ （访问于 2026-12-13）
- Volatility 2 wiki（`hiberfil.py` 地址空间与 profile 说明）https://github.com/volatilityfoundation/volatility/wiki （访问于 2026-12-13）
- SleuthKit blkls 手册（未分配空间导出）https://www.sleuthkit.org/sleuthkit/man/blkls.html （访问于 2026-12-13）
- Windows 调试器文档中关于内核转储与 `DUMP_HEADER64` 的说明（Microsoft Learn Debugging Tools 章节，访问于 2026-12-13）
- Forensics Wiki 的 Hibernation file 条目（名称引用，未核验具体 URL，访问于 2026-12-13）
