---
title: "CTF Misc - Volatility 3 内存镜像分析"
categories: ["misc"]
topics:
  - "ISF 符号表与 v2 profile 机制差异"
  - "pslist/psscan/pstree 三视图排查进程"
  - "netscan/handles/malfind 行为证据提取"
  - "进程内存与文件对象 dump 落盘"
  - "raw/LiME/ELF core/crashdump 镜像形态适配"
  - "flag 定向搜索与内存字符串策"
signals:
  - "file 输出为 ELF 64-bit LSB core file（QEMU pmemsave 产物），或文件头含 0x4C694D45（LiME）"
  - "镜像起始处出现 PAGEDU64 或 'Microsoft C/O System' 崩溃转储签名"
  - "vol.py windows.info 输出包含 Kernel Base / DTB / KPCR / Product String 行"
  - "插件报 Symbol table not found ... ntkrnlmp.pdb/<GUID>-<age> 或 Unsatisfied requirement"
  - "pslist 中出现 ImageFileName 为空、PPID 指向不存在 PID、ExitTime 非空的条目"
  - "malfind 输出的 Hexdump 起始为 4d 5a 90 00 且 Protection 为 PAGE_EXECUTE_READWRITE"
  - "strings 结果中出现 \\Windows\\System32\\config\\SYSTEM 或 /var/run/utmp 路径"
  - "附件扩展名 .mem/.vmem/.raw/.lime/.dmp/.elf 且体积接近 2 的整数次幂"
load_when: "拿到内存镜像、需要判定镜像形态与操作系统、或要在内存中定位进程/网络连接/注入代码/flag 时加载本文"
---

# CTF Misc - Volatility 3 内存镜像分析

> **适用版本**：Volatility 3 2.x（2.4 起插件集趋稳，2.10+/2.20+ 差异明显）；符号表来源 symbols.volatility3.com；对照 Volatility 2.6 的 profile 用法
> **最后更新**：2026-12-13
> **覆盖**：ISF 符号解析、进程三视图、网络与句柄证据、malfind 注入判读、dump 落盘与 flag 搜索、多形态镜像适配
> **参考**：Volatility 3 官方文档、volatility3 GitHub、Volatility Symbols 服务器、dwarf2json、MITRE ATT&CK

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

看到以下信号即可判定镜像形态或攻击性质：

- 看到 `file image.mem` 返回 `ELF 64-bit LSB core file, x86-64`，说明这是 QEMU/KVM `pmemsave` 或 `-mem-path` 落盘产物：前部是 ELF 头 + PT_LOAD 段表，段表描述的就是物理内存布局，v3 的 `elf` 层可直接识别。
- 看到文件开头 4 字节为 `45 4D 69 4C`（小端读作 0x4C694D45，ASCII "LiME"），说明是 LiME 采集的物理内存，后面每条记录带 32 字节头（magic、version、start、end、reserved），多段时需按头逐段拼接。
- 看到 `PAGEDU64` 或 `PAGEDU32`，说明是 Windows 内核崩溃转储：只保留内核态页面，用户态进程的私有页大量缺失，`pslist` 还能走链表，但 `dumpfiles`/进程内存 dump 多半为空。
- 看到 `.vmem` 与同名 `.vmsn` 成对出现，说明是 VMware 挂起快照：`.vmem` 是扁平物理内存，`.vmsn` 保存 CPU/设备状态，取证只用 `.vmem`。
- 看到 `windows.info` 打印出 `Kernel Base`、`DTB`、`KPCR`、`Is64Bit`、`Product String`，说明符号表已按 KDBG 定位成功，这是 v3 判断系统版本的正规入口（v2 对应 `imageinfo` 猜 profile）。
- 看到插件抛 `Symbol table not found ... ntkrnlmp.pdb/<GUID>-<age>` 或 `Unsatisfied requirement`，说明缺 ISF 或内核 PDB GUID 不匹配，此时除 `banners`、`strings` 外几乎所有结构化插件都不可用。
- 看到 `windows.pslist` 只有 System/Registry/smss.exe 寥寥数个且 CreateTime 全为 `N/A`，说明符号错配或镜像被截断，不能据此断言"没有恶意进程"。
- 看到 `psscan` 条数明显多于 `pslist` 且多出的条目 ExitTime 非空，说明存在已退出进程或被 DKOM 摘链的隐藏进程。
- 看到 `netscan` 全空而 `pslist` 有浏览器/下载器进程，说明网络对象所在页已被换出，或该镜像是 crash dump（不含用户态驱动页）。
- 看到 `malfind` 的 VAD 既无 FileObject 又带 `MZ` 头且 Protection 为 `PAGE_EXECUTE_READWRITE`，说明是 `VirtualAlloc` + 写 PE 的反射式加载/注入。
- 看到 `windows.modules` 里某模块的 `File output` 与磁盘同名文件哈希不一致，说明可能是进程镂空（process hollowing）替换了映射内容。

看到信号后的处置决策：

- 附件 GB 级且 `file` 报 `data` → 先 `xxd -l 64` 看魔数，别急着跑 `windows.pslist`；误判 OS 会得到一派 "Unsatisfied requirement"。
- `windows.info` 报符号缺失 → 先确认能否联网自动下载；不能联网就把同 GUID 的 ISF 放进 `-s` 目录，或改用 `banners` + `strings` 走纯文本路线。
- `pslist` 与 `psscan` 差异大 → 后续 dump 一律用 `psscan` 输出的 `Offset(V)` 定位，不要用 PID 反查（PID 可复用）。
- 只想拿 flag → 跳过 malfind，先 `windows.filescan | grep -i flag` 与 `strings -el`，命中即止，省下几十分钟插件时间。
- `cmdline` 出现 `powershell -enc`/`-w hidden` → 立刻 base64 解码参数，里面常直接写着下载地址或 flag 路径。
- 出现命名可疑但路径合法的系统进程 → 查 PPID 与 `windows.dlllist`，父进程不是 services.exe 的 svchost 基本可定性。
- 内存里只有加密压缩包而没有明文 → 回到 `cmdline`/`clipboard`/`console` 找口令，再 dump 出压缩包离线解。

按序补测清单（命中即止）：

1. `vol.py -f img windows.info`（或 `banners`）确认 OS 与符号可用。
2. `windows.pslist` 与 `windows.psscan` 各跑一次，做集合差。
3. `windows.cmdline` 全量导出，grep `-enc`、`http`、`flag`、`7z`、`rar`。
4. `windows.netscan` 看外联，再看 `windows.handles --object-types File` 找删除但仍打开的文件。
5. `windows.filescan | grep -i -E 'flag|secret|key'`，命中就 `dumpfiles`。
6. `strings -a -el -n 6 img | grep -E 'flag\{|ctf\{|FLAG'` 兜底。

## 核心知识点

### ISF 符号表：v3 用符号取代 profile 的分水岭

- v2 靠 `volatility/plugins/overlays/windows/*.py` 硬编码结构体偏移，`imageinfo` 用 KDBG 扫描猜 profile 名（如 `Win7SP1x64`），只覆盖官方列举的版本组合。
- v3 改为 ISF（Intermediate Symbol Format）JSON：`symbols` 给地址到类型，`types` 给结构体成员偏移与位域，`metadata` 记录 linux banner、windows pdb GUID/age、`format` 版本。
- Windows ISF 落盘路径：`volatility3/symbols/windows/ntkrnlmp.pdb/<GUID>-<age>.json.xz`；Linux 为 `volatility3/symbols/linux/<uname -r>.json.xz`；macOS 为 `.../mac/<kernel>.json.xz`。
- 自动下载走 `https://symbols.volatility3.com/`，`--offline` 禁用网络，`-s/--symbol-dirs` 追加本地目录，`--cache-path` 指定缓存位置（容器里常需显式指定可写目录）。
- PDB 的 GUID+age 必须与镜像内核字节级一致；打过补丁、自行编译、或厂商定制内核没有公开 PDB，必须自建 ISF。
- 自建路径：Linux 用 `dwarf2json linux --elf vmlinux > kern.json`（需带 DWARF 的 vmlinux）；Windows 只能从对应 PDB 转换，转换器不在 vol3 主仓库，需自行验证产物。
- 插件通过 `get_requirements()` 声明依赖：`TranslationLayerRequirement`（要哪层地址空间）、`SymbolTableRequirement`（要哪张符号表）、`VersionRequirement`（最低版本），任一不满足就整插件跳过。
- `-r json` 是最稳的输出格式（列名随版本变化，JSON 键名相对稳定）；`-o DIR` 让 dump 类插件有地方落盘，缺省会在当前目录产生同名文件互相覆盖。
- 层模型是 v3 的核心抽象：`physical` 层读原始字节，`intel.Intel32e` 用 DTB 做虚拟地址翻译，`--single-location` 可把某个偏移直接当物理层起点，用于处理头部损坏的镜像。
- `--filters` 支持表达式过滤（如 `--filters 'pid=4'`），新版本才有；老版本只能导出 JSON 后自己筛。

```bash
# 冒烟三连：形态 → 符号 → 版本
file image.mem
xxd -l 64 image.mem
python3 vol.py -f image.mem windows.info
python3 vol.py -f image.mem -r json -o out/ windows.pslist
```

### 进程三视图：pslist / psscan / pstree 的语义差

- `pslist` 从 `PsActiveProcessHead` 出发遍历 `EPROCESS.ActiveProcessLinks` 双向链表，只覆盖"链上"进程，rootkit 摘链即隐身。
- `psscan` 不依赖链表：全物理内存扫 pool tag `Proc`（`_POOL_HEADER` 的 Tag 字段），能捞出摘链进程、已退出残留、以及被换出后又回写的碎片，代价是同一进程可能出现多个副本。
- `pstree` 只是把 `pslist` 结果按 PPID 重组为树；PPID 指向已消失的 PID 时该进程挂在根下，恰好是识别孤儿恶意进程的线索。
- 关键字段：`UniqueProcessId`（PID，可复用）、`InheritedFromUniqueProcessId`（PPID）、`ImageFileName`（`CHAR[15]`，超长名被截断）、`VadRoot`、`Token`、`CreateTime`/`ExitTime`（`LARGE_INTEGER`，插件转 UTC 字符串）。
- `ImageFileName` 只有 15 字节，`svchost.exe` 与 `svch0st.exe` 这类同形名必须靠 `windows.cmdline`、`windows.envars` 或 `SeAuditProcessCreationImagePath` 交叉验证。
- `windows.cmdline` 读 PEB 的 `RTL_USER_PROCESS_PARAMETERS.CommandLine`；进程退出后 PEB 页可能被回收，输出为空不代表没参数。
- `windows.dlllist` 走 PEB 的 `InLoadOrderModuleList`；`windows.ldrmodules` 额外对比 `InLoadOrder/InMemoryOrder/InInitializationOrder` 三条链，三列出现 False/True 分裂即为模块被摘链。
- `windows.getsids`、`windows.privileges`、`windows.envars` 常被忽略：后门进程常带 `SeDebugPrivilege`，`envars` 里的 `USERPROFILE`/`COMPUTERNAME` 能还原真实用户与主机名，写报告时是硬证据。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 进程被摘链 | psscan 有、pslist 无、ExitTime 为空 | 用 psscan 的 Offset(V) 做后续 vadinfo/memmap |
| 进程已退出 | 两个插件都有但 ExitTime 非空 | 仍可 dump 残留页，优先看 cmdline 与网络残留 |
| 伪装系统进程 | ImageFileName 像系统名但 PPID 是 explorer.exe | 查 dlllist 加载路径与数字签名对应目录 |
| 命令行被清 | cmdline 输出空 | 用 envars、handles、物理地址处 strings 补证 |
| 模块被隐藏 | ldrmodules 中 InLoad=False & InMem=True | dump 该模块基址区间，比对磁盘文件 |

### netscan / handles：网络与句柄侧证据

- `windows.netscan` 扫 `tcpip.sys` 的 pool tag：`TcpE`（端点）、`TcpL`（监听）、`UdpA`（UDP 端点），输出 Offset、Proto、LocalAddr、LocalPort、ForeignAddr、ForeignPort、State、PID、Owner、Created。
- `windows.netstat` 走 `TcpIp` 模块的全局结构体，需要精确符号；1903 之后的内核上比 netscan 更完整，但符号稍偏就整插件失败。
- `State` 常见值 LISTENING/ESTABLISHED/CLOSED/TIME_WAIT；C2 的典型画像是 `rundll32.exe` 持有到 443 的 ESTABLISHED，而 `svchost.exe` 持有到 4444 的监听。
- `Created` 时间可与 `pslist` 的进程启动时间对齐：连接早于进程启动说明是 PID 复用造成的错配，不要写进结论。
- `windows.handles --pid N --object-types File,Key` 列出进程持有的对象；对象类型名取自 `_OBJECT_TYPE.Name`，常见 `File`/`Key`/`Event`/`Mutant`/`Section`/`Thread`。
- 句柄里的 `\Device\HarddiskVolume2\...` 路径即文件对象；被删除但仍打开的文件只能从这条路径反推，再配合 `windows.filescan` 的 Offset 做 `dumpfiles`。
- `Mutant` 句柄是互斥体，勒索/僵尸网络常以固定名字做单实例锁，字符串搜索该名字即可定位家族。
- 判读顺序建议：先 netscan 定位外联 PID，再 handles 看它打开了哪些文件/注册表键，最后 malfind 看代码段，形成"网络→落地→执行"闭环。

### malfind 与注入判读

- 机制：遍历 `EPROCESS.VadRoot` 的 VAD 树，筛 `CommitCharge != 0`、Protection 含执行位、且 `FileObject` 为空的区域，再在区域起始页匹配 `MZ`/`PE\0\0`。
- 输出列：PID、Process、Start VPN、End VPN、Tag、Protection、CommitCharge、PrivateMemory，随后是 Hexdump 与反汇编片段。
- 典型注入判据：`PAGE_EXECUTE_READWRITE` + 无 FileObject + 区域小（几十 KB）+ 起始为 `4d 5a 90 00`，四者同时成立基本可定性。
- 误报源：JVM 的 JIT 代码缓存（`jvm.dll` 映射区内的 RWX）、.NET 的 ReadyToRun 段、浏览器 JIT 都会刷出干净 RWX 区，区别是内容不是 PE 头。
- 进程镂空（hollowing）：合法模块的映射路径仍在，但内存里的 PE 头被替换；`malfind` 可能不报，需比对 `windows.modules` 落的文件与磁盘原文件哈希。
- 反射 DLL：无 FileObject 的 `MZ` 区域，通常由 `LoadLibrary` 之前的手写加载器映射，dump 出来就是完整 DLL，可直接喂 IDA/capa。
- dump 手段：`windows.memmap --pid N --dump` 产出 `pid.N.dmp`（整块用户态地址空间）；`windows.vadinfo --pid N` 拿到精确起止地址后可手工 `dd` 切片。
- 二次分析：dump 出的区域先 `file`，再 `strings -el`，最后 `capa -f sc32/sc64`；脱壳后的样本在这一步才第一次具备可读导入表。

```bash
python3 vol.py -f image.mem windows.malfind --pid 3120
python3 vol.py -f image.mem windows.vadinfo --pid 3120
python3 vol.py -f image.mem windows.memmap --pid 3120 --dump -o dumps/
```

### dump 落盘与 flag 定向搜索

- `windows.filescan` 扫 `_FILE_OBJECT`，输出 Offset 与 Name；内存中的文件对象只保留元数据，是否还有数据页取决于缓存是否被刷。
- `windows.dumpfiles --virtaddr 0x...` 用 `_FILE_OBJECT` 的虚拟地址（即 filescan 的 Offset 列）尝试重建文件；`--physical` 走物理地址，用于页表已不可用的场景。
- 建出来的文件经常"头全尾缺"，先 `file`/`binwalk` 验证，再决定是否补 `$DATA` 属性；PDF/PNG/JPG 常只缺尾部，可用已知结构补齐。
- 注册表路径三件套：`windows.registry.hivelist` 拿 hive 的虚拟地址，`windows.registry.printkey --offset <addr> --key 'ControlSet001\Services'` 读服务，`--recurse` 递归展开。
- `windows.registry.userassist` 给出程序首次/末次运行时间与执行次数，是"用户是否亲手运行过"的强证据。
- `windows.hashdump`（SAM）输出 `user:rid:lmhash:nthash`，`windows.lsadump` 拿 LSA secret，`windows.cachedump` 拿域缓存凭据；CTF 里常要 NT hash 去解压或远程登录。
- 明文残留优先查三处：`windows.clipboard`（剪贴板）、`windows.notepad`（记事本编辑缓冲，需对应版本支持）、以及进程 `Console` 的输入缓冲。
- 纯字符串路线：`strings -a -el -n 6 img | grep -E 'flag\{|ctf\{'`，`-el` 对应 UTF-16LE（Windows 的 `UNICODE_STRING` 与多数 GUI 文本框都是这个编码），漏掉 `-el` 是最常见的空手而归原因。
- 定位到偏移后 `dd if=img bs=1 skip=<offset-64> count=512` 取上下文，能看清 flag 是被哪个结构包裹（注册表值、环境变量、还是命令行）。

### Linux 与 macOS 插件映射

- Linux 入口插件：`linux.pslist`（`init_task.tasks` 链）、`linux.psscan`、`linux.pstree`；内核版本靠镜像里 `Linux version X.Y.Z` 字符串确认，ISF 文件名就是 `uname -r`。
- `linux.bash` 从 `bash` 进程的 `hist_entry` 链表恢复命令历史，带时间戳与终端号，是 CTF 里性价比最高的插件之一。
- `linux.elfs` 列出每个进程映射的 ELF 文件，能直接看到 `/memfd:xxx (deleted)`、`/tmp/.x (deleted)` 这类无文件载荷。
- `linux.check_syscall` / `check_idt` / `check_afinfo` / `check_modules` 做 rootkit 检测：把 `sys_call_table`、IDT、`proto_ops` 与符号表里的默认值逐项对比，不一致即被挂钩。
- `linux.sockstat`、`linux.mountinfo`、`linux.lsmod`、`linux.proc.Maps`、`linux.pagecache.InodePages` 分别覆盖网络、挂载、模块、进程映射与页缓存中的文件内容。
- macOS 侧：`mac.pslist`/`mac.psscan`/`mac.bash`/`mac.lsmod`/`mac.mount`/`mac.netstat`/`mac.ifconfig`，`mac.trustedbsd` 枚举 MAC policy 挂钩，`mac.check_syscall` 比对系统调用表。
- 内核结构差异一句话带过：Windows 走 `EPROCESS` 链表，Linux 走 `task_struct.tasks`，macOS 走 `kernproc` 与 `proc` 链表，因此隐藏手法与横扫方式各不相同。
- 对不上符号时的退路：`banners` 确认版本 → 找同版本 ISF；仍失败则退化为纯 `strings`/`binwalk`，或把镜像交给 `crash`/`drgn` 配合 vmlinux 调试信息直接读。

### 镜像形态与层适配

| 形态 | 文件头特征 | v3 用法 | 主要坑 |
| --- | --- | --- | --- |
| raw/dd | 无头，直接是内存字节 | `-f raw.mem` | 需先确认是物理内存而非分页文件 |
| LiME | 4 字节 magic `0x4C694D45` + 32 字节头 | `-f lime.dump` | 多段采集需拼接；截断时只保留首段 |
| QEMU ELF core | `\x7fELF` + PT_LOAD 段表 | `-f core.elf` | 段表描述物理布局，缺失段会读空洞 |
| crash dump | `PAGEDU64`/`PAGEDU32` | `-f MEMORY.DMP` | 仅内核态页，用户态 dump 基本无内容 |
| VMware | `.vmem`（扁平）+ `.vmsn`（状态） | `-f vm.vmem` | 只有 `.vmsn` 时无法做内存分析 |
| AVML | `AVML` 魔数 + 压缩块 | 先 `avml-convert` 转 raw | vol3 不能直接读压缩块 |
| hiberfil.sys | `hibr` 签名 + Xpress 压缩 | 先解压转 raw | 页内容含休眠前的进程页，需重算 |

- 分区/分页文件误判：`pagefile.sys`、`swap` 有时被当作内存镜像给出，`banners` 里找不到内核版本，`windows.info` 会全盘扫描后失败。
- 截断镜像的抢救：`--single-location` 指定仍可读的物理层起点，能救回 `pslist`/`psscan` 这类不依赖内核符号完整性的插件。
- 内存压缩（Windows 10+ 的 store）会让部分进程页存在于压缩区，`windows.memmap` 落盘时出现大段空洞，需在报告里注明"页缺失"而不是"数据被删"。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/结构层（NT 内核的 EPROCESS/ETHREAD/VAD 布局、Linux `task_struct` 链表这些「内存里长什么样」的事实）｜L2 实现/插件层（Volatility 3 的 ISF 符号解析、pslist/psscan、netscan、malfind、dumpfiles 的具体行为）｜L3 工具/环境层（Python 版本、符号服务器可达性、镜像形态、Windows 构建号、容器可写目录）｜L4 题型/出题层（CTF 以「找 flag/找隐藏进程」为主，真实取证要出时间线报告）；L1 每个 Windows 功能更新都在变，是最不稳定的一层。
- **L1｜ISF 符号表取代 v2 的 profile**：仍然成立。v3 用 ISF JSON（`symbols` 给地址到类型、`types` 给结构体成员偏移、`metadata` 记录 PDB GUID/age 或 Linux banner）取代 v2 的硬编码 overlay，符号落盘在 `volatility3/symbols/windows/ntkrnlmp.pdb/<GUID>-<age>.json.xz`；PDB 的 GUID 必须与镜像内核字节级一致，打过补丁或厂商定制内核没有公开 PDB 就只能自建 ISF，这条在 2.x（2023 后）没有变化。
- **L1｜EPROCESS 布局随构建号漂移**：窗口收窄。`windows.info` 能打印 `Kernel Base`/`DTB`/`KPCR`/`Product String` 只说明符号匹配成功，不代表结构体字段语义没变；Windows 11 24H2（2024）之后的新构建里 `_EPROCESS` 的若干字段偏移与旧版不同，`pslist` 还能走链表、`cmdline`/`handles` 却可能大面积空。判据是插件是否报 `Unsatisfied requirement`，而不是结果看起来「像」。
- **L2｜`windows.info` 与 `banners` 的分工**：仍然成立。`info` 依赖符号、是判断版本与符号是否可用的权威入口，`banners` 不依赖符号、从镜像里抽 OS 版本字符串，是「镜像形态未明」时的第一发；v3 已经不再有 v2 的 `imageinfo` 猜 profile 这一步，本文「冒烟三连：形态→符号→版本」的顺序（`file`/`xxd`/`windows.info`）在 2024 年后的 2.x 上仍然是最省时间的路径。
- **L2｜pslist 与 psscan 的语义差**：仍然成立。`pslist` 走 `ActiveProcessLinks` 双向链表，摘链即隐身；`psscan` 全物理内存扫 pool tag `Proc`，能捞已退出与被摘链的进程，代价是同一进程可能出现多份；判据仍是 `psscan` 条数明显多于 `pslist` 且多出的条目 `ExitTime` 非空或为空两种情形要分开解释，这条在 2023 年后的 DKOM 题里依旧是主判据。
- **L2｜`malfind` 的判据与误报**：条件可用。`malfind` 遍历 `VadRoot`、筛 `CommitCharge != 0`、Protection 含执行位且 `FileObject` 为空的区域，再匹配 `MZ`/`PE\0\0`；`PAGE_EXECUTE_READWRITE` + 无 FileObject + 区域几十 KB + 起始 `4d 5a 90 00` 四者同真基本可定性。误报主要来自 JVM 的 JIT 缓存与 .NET ReadyToRun 段，2023 年后浏览器 JIT 让误报更多，必须先看有无 FileObject 再下结论。
- **L2｜`dumpfiles` 的重建能力**：窗口收窄。`dumpfiles` 用 `_FILE_OBJECT` 的虚拟地址（filescan 的 Offset 列）尝试重建文件，但内存里往往只剩元数据、数据页已被刷盘，产出常是「头全尾缺」；2024 年后的 Windows 内存压缩（store）让部分页存在于压缩区，落盘出现大段空洞，报告里要写「页缺失」而不是「数据被删」。补全手段是 `binwalk` 雕刻或从 `filescan` 的 data page 取。
- **L3｜符号服务器与离线目录**：条件可用。自动下载走 symbols.volatility3.com，`--offline` 禁用网络、`-s/--symbol-dirs` 追加本地目录、`--cache-path` 指定缓存位置；容器里常因 HOME 不可写而缓存失败，必须显式给一个可写目录。断网环境把同 GUID 的 ISF 放进 `-s` 目录仍是最稳的解法，题目只给镜像不给符号时，先 `banners` 加 `strings` 走纯文本路线。
- **L3｜镜像形态与层适配**：仍然成立。`file` 看到 `ELF 64-bit LSB core file` 说明是 QEMU `pmemsave` 产物（段表就是物理内存布局）、前 4 字节 `45 4D 69 4C` 是 LiME、`PAGEDU64` 是 Windows crash dump（只有内核态页，用户态 dump 基本为空）、`.vmem` 配 `.vmsn` 是 VMware 挂起快照；这几种形态在 2024 年后的 CTF 里都还常见，判错形态会得到一派 `Unsatisfied requirement`。
- **L4｜题型从「跑插件」转向「定向搜索」**：仍然成立但重心变化。2019 年前后是「按清单跑 windows.pslist/netscan/malfind」，2023 年后更常见「只给一个 8GB 镜像、问 flag 在哪」，性价比最高的是 `windows.filescan | grep -i flag` 与 `strings -a -el -n 6 img | grep -E 'flag\{|ctf\{'`，命中即止；`-el`（UTF-16LE）不可省，这是最常见的空手而归原因。
- **验证**：`python3 vol.py --version` 与 `python3 vol.py -f image.mem windows.info` 应打印出 `Kernel Base` 与 `Product String`，且 `windows.pslist` 条数大于 20 才算符号匹配成功；再跑一次 `windows.psscan`，差集里每一条都要能在 `windows.cmdline` 或 `vadinfo` 找到独立佐证，否则只是符号错配造成的假阳性，不能写成「发现隐藏进程」。

## 攻击链与解题流程

### Step 1

**目的**：确认镜像形态与操作系统，拿到可用的符号表，避免后面所有插件集体报错。
**命令**：`file image.mem && xxd -l 64 image.mem && python3 vol.py -f image.mem windows.info`
**失败分支**：`windows.info` 报 requirement 不满足时，依次改试 `linux.pslist`、`mac.pslist`、`banners`；三者全失败说明不是完整内存镜像（可能是分页文件或加密容器），改用 `binwalk -e` 看容器内部，或让出题人确认采集方式。

### Step 2

**目的**：建立进程全景，找出被隐藏、已退出、父子关系异常的进程，并拿到命令行。
**命令**：`windows.pslist`、`windows.psscan`、`windows.pstree`、`windows.cmdline` 全量导出后做集合差。
**失败分支**：若 `cmdline` 大面积为空（PEB 页缺失），改用 `windows.envars` + `windows.getsids` 补身份信息；若 `psscan` 因符号不全而失败，退化为 `strings -el img | grep -i '\.exe'` 人工聚类，再用 `windows.filescan` 交叉。

### Step 3

**目的**：把进程与网络、持久化、文件落地连成时间线，解释"它做了什么"。
**命令**：`windows.netscan` → `windows.handles --pid <可疑PID> --object-types File,Key` → `windows.registry.printkey --key '...\Run'`、`windows.svcscan`、`windows.registry.userassist`。
**失败分支**：netscan 全空时改 `windows.netstat`（符号允许的前提下），或用 `windows.filescan | grep -i 'hosts'` 看 DNS 劫持；注册表插件失败则先 `hivelist` 拿 offset 再用 `--offset` 直读，绕开符号依赖。

### Step 4

**目的**：定位注入代码/无文件载荷并落盘，得到可做静态分析的样本。
**命令**：`windows.malfind --pid <可疑PID>` → `windows.vadinfo --pid <可疑PID>` → `windows.memmap --pid <可疑PID> --dump -o dumps/` → 对 dump 产物 `file`、`strings -el`、`capa -f sc32/sc64`。
**失败分支**：malfind 无输出但行为可疑时，用 `windows.ldrmodules` 找摘链模块、用 `windows.modules` 比对磁盘哈希找镂空；若目标进程已退出，用 `psscan` 的 Offset 直接 `vadinfo`，再对残留页做物理 `dd`。

### Step 5

**目的**：收割 flag——可能是明文、文件、凭据、或加密容器的口令。
**命令**：`windows.filescan | grep -i -E 'flag|secret|key|pass'` → `windows.dumpfiles --virtaddr <addr>`；`windows.hashdump`、`windows.lsadump`、`windows.clipboard`、`windows.registry.userassist`。
**失败分支**：全部插件无果时走纯字符串与雕刻路线：`strings -a -el -n 6`、`binwalk -e`、`bulk_extractor`；若只捞到加密压缩包，回到 Step 2 的 cmdline/剪贴板找口令，再离线解密。

## 常见变体与绕过

- **DKOM 摘链**：把 `EPROCESS.ActiveProcessLinks` 从双向链表摘除，进程继续运行但 pslist 不可见；判据是 `pslist` 与 `psscan` 的 PID 集合差非空且这些进程 `ExitTime` 为空。
- **进程退出后残留**：进程已 `ExitProcess`，但 `_EPROCESS` 与栈页仍留在物理内存；判据是条目存在而 `ExitTime` 非空，命令行与网络对象可能仍在。
- **ImageFileName 伪装**：把 `PspCreateProcess` 的镜像名改成 `svchost.exe`，路径与父进程却不匹配；判据是 `cmdline` 与 `dlllist` 里的加载路径指向 `%TEMP%` 或用户目录。
- **进程镂空**：`CreateProcess` 挂起后 unmap 原映像再写入新 PE，模块名与路径保持合法；判据是 `windows.modules` 落盘的模块哈希与磁盘同名文件不同。
- **反射式 DLL 注入**：手工在 `VirtualAlloc` 的 RWX 区写 PE 并调用入口，无 `FileObject`；判据是 malfind 报出无映射路径的 `MZ` 区，且该区大小恰好覆盖 PE 的 `SizeOfImage`。
- **无文件载荷（Linux memfd）**：`memfd_create` 起匿名文件执行，磁盘无落地；判据是 `linux.elfs` 出现 `/memfd:name (deleted)` 且进程的 `exe` 链接指向该匿名对象。
- **时间戳伪造**：`EPROCESS.CreateTime` 早于内核 `SystemTime`/开机时间；判据是与 `windows.info` 的启动时间、或 `psscan` 中同批进程的时间分布明显离群。
- **模块摘链隐藏 DLL**：从三条加载链中摘除但保留映射；判据是 `ldrmodules` 出现 `InLoad=False`、`InMem=True` 的组合。
- **内核回调/驱动型驻留**：恶意驱动注册 `PsSetCreateProcessNotifyRoutine` 等回调；判据是 `windows.callbacks` 出现不属于微软签名的模块基址，`windows.driverscan` 有对应 `DriverStart`。
- **内存马（Java/.NET）**：恶意 Servlet/Filter 只存在于堆中的类加载器；判据是堆字符串里出现 `FilterDef`、`Behinder`、`cmd.exe` 组合，而 `filescan` 无对应落地文件。
- **分段 LiME**：多文件采集后未拼接；判据是每个文件前 32 字节都是 `LiME` 头，需按 `start`/`end` 排序拼接后再喂 vol3。

## 工具与脚本模板

- `vol.py -f <img> <plugin>`：总入口，`-r json|csv|pretty` 选渲染器，`-o DIR` 指定 dump 目录，`-q` 静默、`-v` 增详细度。
- `vol.py -f <img> windows.info`：打印 Kernel Base、DTB、KPCR、Product String、Build，是判断符号是否匹配的唯一权威来源。
- `vol.py -f <img> banners`：不依赖符号表，从镜像里抽 OS banner，镜像形态未明时第一发。
- `windows.pslist` / `windows.psscan` / `windows.pstree`：三视图，`--pid` 可限定单个进程；集合差是找隐藏进程的主要手段。
- `windows.cmdline --pid N`：读 PEB 命令行，`-enc` 的 PowerShell 参数直接 base64 解码。
- `windows.netscan`：pool tag 扫描网络对象，适合符号稍偏的镜像。
- `windows.handles --pid N --object-types File,Key`：按对象类型过滤句柄，找删除但仍打开的文件。
- `windows.malfind --pid N`：VAD 级注入扫描，输出 hexdump 与反汇编。
- `windows.vadinfo --pid N`：列出 VAD 的起止地址、Protection、FileObject，是手工切片的地址来源。
- `windows.memmap --pid N --dump`：把整块用户态页落盘为 `pid.N.dmp`。
- `windows.dumpfiles --virtaddr 0x... | --physical 0x...`：从 `_FILE_OBJECT` 重建文件。
- `windows.filescan`：枚举内存中的文件对象，`grep -i flag` 是最高性价比的 flag 入口。
- `windows.registry.printkey --offset <hive_addr> --key '...' --recurse`：离线读注册表 hive。
- `windows.hashdump` / `windows.lsadump` / `windows.cachedump`：SAM 哈希、LSA secret、域缓存凭据。
- `linux.bash` / `linux.elfs` / `linux.check_syscall`：Linux 侧历史命令、匿名 ELF、rootkit 检测。
- `strings -a -el -n 6 img | grep -E 'flag\{|ctf\{'`：UTF-16 与 ASCII 双编码兜底，`-el` 不可省。

```python
#!/usr/bin/env python3
# 依赖：volatility3 已安装（pip install volatility3），vol.py 在 PATH 或显式改 VOL
import json, pathlib, subprocess, sys

VOL = ["python3", "vol.py"]
img = sys.argv[1]
out = pathlib.Path("out")
out.mkdir(exist_ok=True)

def run(plugin, *extra):
    cmd = VOL + ["-f", img, "-r", "json", "-q", "-o", str(out), plugin, *extra]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        print("[!] %s -> %s" % (plugin, p.stderr.strip().splitlines()[-1:]))
        return []
    return json.loads(p.stdout or "[]")

live = run("windows.pslist")
scan = run("windows.psscan")
seen = {(r.get("PID"), r.get("CreateTime")) for r in live}
hidden = [r for r in scan if (r.get("PID"), r.get("CreateTime")) not in seen]
print("pslist=%d psscan=%d 差异=%d" % (len(live), len(scan), len(hidden)))
for r in hidden:
    print("  pid=%-6s ppid=%-6s name=%-20s off=%s exit=%s" % (
        r.get("PID"), r.get("PPID"), r.get("ImageFileName"),
        r.get("Offset(V)"), r.get("ExitTime")))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `windows.info` 报 `Symbol table not found` | ISF 缺失或 PDB GUID 与镜像内核不一致 | 联网自动下载；离线就按报错里的 GUID 找同版本 ISF 放 `-s` 目录 |
| `pslist` 只出 3–5 个进程且全是系统进程 | 拿到的是内核 crash dump，或符号错配 | 用 `banners` 看是否只有内核页；改跑 `psscan` + `strings` 路线 |
| `netscan` 全空 | 网络对象页已换出，或镜像为 crash dump | 改 `windows.netstat`，再不行用 `handles` 看 socket 句柄 |
| `malfind` 刷出几十条 JVM 记录 | JIT 代码缓存的合法 RWX 区 | 过滤 `Tag`、看有无 FileObject、确认起始不是 `MZ` |
| `dumpfiles` 出来的文件 0 字节或只有头 | 只保留了 `_FILE_OBJECT` 元数据，数据页已刷盘 | 改从 `filescan` 的 data page 取，或在未分配页里 `binwalk` 雕刻 |
| 时间全显示 UTC 且比预期早 8 小时 | 插件统一输出 UTC，容器 `TZ` 不影响 | 报告里显式声明时区，或后处理统一 `-z` 时区再展示 |
| `psscan` 里同一进程出现两份 | 已退出进程的结构残留 + 新 PID 复用 | 以 `CreateTime`/`ExitTime` 区分，取 `ExitTime` 为空者为准 |
| `windows.cmdline` 空但进程存在 | PEB 页被换出或进程已退出 | 用 `envars`、`handles`、物理地址处 `strings` 三点补证 |

验证：能 `windows.info` 打印出 `Kernel Base` 与 `Product String` 且 `pslist` 条数大于 20，才算符号匹配成功。
验证：`psscan` 与 `pslist` 的 PID 差集里，每条都能在 `vadinfo` 或 `cmdline` 找到独立佐证，才算确认存在隐藏进程。
验证：`malfind` 报出的区域 dump 成文件后 `file` 识别为 PE，且 `capa` 能输出能力项，才算确认是可分析的注入载荷。
验证：`dumpfiles` 还原的文件 `sha256` 与磁盘/官方样本一致，才算还原成功；否则只能声称"部分还原"。
验证：flag 在内存中的偏移前后 512 字节 `dd` 出来能看到包裹结构（注册表值名、环境变量名），才算定位到源头而非巧合命中。

## 进阶方向

- 自建 ISF：对一个自编译内核跑 `dwarf2json`，用 `isfinfo` 校验产物的 `metadata` 与符号数量，验证方式是同一镜像上 `linux.pslist` 与 `ps aux` 条数一致。
- 写一个 pool scanner 插件：以 `psscan` 为模板，改 tag 与结构体偏移，验证方式是对已知进程数镜像扫出稳定条数且重复运行结果不变。
- 内存与磁盘交叉对时：把 `EPROCESS.CreateTime` 与 `$MFT` 的 `$STANDARD_INFORMATION` 创建时间对齐，量化"内存时间被篡改"的证据链。
- 进程镂空取证：对同一 PE 分别取磁盘文件与内存 dump，做节区级 diff，找出被替换的入口点与导入表差异。
- 大镜像性能：`--parallelism`、`--filters`、只跑必要插件，量化 32 GB 镜像从全插件 40 分钟压到 5 分钟的参数组合。
- Windows 内存压缩对扫描的影响：对比压缩开启/关闭时 `psscan` 命中率与 `memmap` 空洞比例，形成"页缺失"判定阈值。
- 内存马检测：在 Tomcat 进程 dump 中枚举 `WebappClassLoader` 的类列表，验证方式是构造一个已知 Filter 内存马并稳定检出。

## 参考来源

- Volatility 3 官方文档：https://volatility3.readthedocs.io/en/latest/ （访问于 2026-12-13）
- volatility3 源码仓库：https://github.com/volatilityfoundation/volatility3 （访问于 2026-12-13）
- Volatility Symbols 服务器：https://symbols.volatility3.com/ （访问于 2026-12-13）
- dwarf2json（ISF 生成）：https://github.com/volatilityfoundation/dwarf2json （访问于 2026-12-13）
- Volatility 2 文档与 plugin 索引：https://github.com/volatilityfoundation/volatility/wiki （访问于 2026-12-13）
- MITRE ATT&CK T1055 Process Injection：https://attack.mitre.org/techniques/T1055/ （访问于 2026-12-13）
- LLVM PDB 文件格式说明：https://llvm.org/docs/PDB/index.html （访问于 2026-12-13）
