---
title: "CTF Reverse - 内存镜像与进程内存取证"
categories: ["reverse"]
topics:
  - "物理内存镜像与分页结构"
  - "进程列表与内核对象扫描"
  - "注入代码与隐蔽内存"
  - "凭据与密钥提取"
signals:
  - "目标是 .raw/.vmem/.dmp 内存镜像或 /proc/<pid>/maps 导出"
  - "需要在内存里找明文口令、密钥或注入的 shellcode"
  - "进程在磁盘上没有对应文件或不符签名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 内存镜像与进程内存取证

> **适用版本**：Windows 7 SP1 / 10 1507–22H2 / 11 21H2–23H2 x64；Linux 4.19–6.8 x86-64；Volatility 3.2
> **最后更新**：2026-12-10
> **覆盖**：物理镜像与四级页表、KASLR 基址恢复、EPROCESS 与 task_struct 扫描、注入与隐蔽内存、凭据与密钥提取、Volatility 3 分析流程
> **参考**：Volatility 3 文档、Windows Internals 第 7 版、Linux 内核 mm 子系统源码、Mimikatz 实现笔记、YARA 内存扫描规则集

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

先看几条判读句，再决定走页表、走链表还是走字符串：

- 镜像是 GB 级的单文件而不是单个进程的 minidump → 原始物理内存，考的是从字节重建结构，而不是动态调试。
- 题目给 `.raw`/`.vmem`/`.dmp` 之一且要求"找密码" → 目标在 lsass 堆或注册表 hive 的内存副本里。
- 进程列表里出现无路径、无签名的 PID → 注入、镂空或 DKOM 隐藏，主战场在 VAD 与模块链的对比。
- 题目强调"无文件"或直接给了 YARA 规则 → 考内存中 PE 的形态判读，先找 `MZ` 再谈反汇编。
- 只给 `/proc/<pid>/maps` 导出而非镜像 → 不需要页表翻译，直接按行解析后去 dump 文件里按偏移取段。
- 题目给了 `hiberfil.sys` 或 `.dmp` 而不是 `.raw` → 先做格式解包（压缩/头部解析），别急着跑插件。

逐条信号到下一步动作：

- 看到 `.raw`/`.vmem` 且大小为 GB 级 → 线性物理映射，下一步跑 `windows.info` 或 `linux.pslist` 定内核基址与 DTB。
- 看到"要明文口令"但系统是 Win8.1 及以上 → wdigest 明文已默认关闭，下一步转 NTLM/Kerberos 与浏览器主密钥。
- 看到"进程在磁盘上没有对应文件" → 反射加载或进程镂空，下一步用 `malfind --dump` 并核对 VAD 的 `FileObject`。
- 看到 `/proc/<pid>/maps` 文本 → 只做 VA 层分析，下一步按 `start-end perms offset` 解析并按段切 dump。

输出物先定好，避免边挖边丢：进程表与差集、异常 VAD 清单、落盘 PE、凭据/hash、以及每条结论对应的镜像偏移。

## 核心知识点

六块知识按"能不能翻译地址 → 能不能列出对象 → 能不能认出异常 → 能不能取出秘密"排列，前一块不通后面全是猜。

### 1. 镜像与地址转换

虚拟地址在镜像里只是一个待翻译的坐标，先定位页表根，再逐级换算出物理页。

- **页表根（Windows）**：`_KPROCESS.DirectoryTableBase`（x64 常见偏移 0x28）存 CR3 物理地址，低 12 位是 PCID 与标志位，必须 `& ~0xFFF` 后才能当地址用。
- **页表根（Linux）**：`task_struct->mm->pgd`；内核线程 `mm` 为 NULL，此时借上一个用户态进程的 `active_mm`，走不通就换 `swapper`。
- **四级切分**：VA 位 47:39 选 PML4 项、38:30 选 PDPT 项、29:21 选 PD 项、20:12 选 PT 项，低 12 位是页内偏移；每级表项 8 字节、每表 512 项、`PAGE_SIZE` 为 0x1000。
- **物理地址合成**：PTE 的位 51:12 是页框号，拼上 VA 低 12 位；置了 PS 位时少一级——2 MB 页取 VA 位 20:0，1 GB 页取位 29:0。
- **标志位判读**：bit0 为 0 表示页不在内存，bit2 是 US、bit63 是 NX；"看起来可读"不等于存在，先把这三位判掉再决定信不信后续结构。
- **Windows KASLR**：`ntoskrnl` 基址不能按固定偏移读；先找 `KPCR`（x64 用 `gs` 自指针或 CPU 结构数组），`KPCR.IDT` 的 0 号表项高 8 字节是 `KiDivideErrorFault`，页对齐后减符号偏移即得基址。
- **备用路径**：`_KPCR.KdVersionBlock` 指向 `_DBGKD_GET_VERSION64`，其中 `KernBase` 可直接读，IDT 那条路对不上符号表时改走这里。
- **Linux 基址**：从 `swapper`（pid 0）的 `task_struct` 沿 `tasks` 链表回走定位 `init_task`，再由其链接地址反推 `_text` 的滑动量。
- **镜像格式**：`.raw`/`.vmem` 是物理内存线性映射，文件偏移等于 PFN×0x1000；`.dmp` 先解 `_DUMP_HEADER64`，按 `PhysicalMemoryBlock` 的 run 列表建同样的映射。
- **缺页处理**：镜像可能被截断或只保留已提交页；翻译失败要返回"不可读"而不是按 0 填充，否则后续结构解析会得到看似合法的垃圾。
- **一致性**：不同进程的 DTB 散布在同一镜像里，别拿 A 进程的 DTB 去翻译 B 进程的 VA；KASLR 偏移属于内核，不是每个进程各一份。
- **反查**：给定物理页想找归属进程，需遍历所有进程页表建反向索引；`windows.vadinfo` 逐进程输出 VAD 的思路即此，Volatility 2 时代的 `pags` 则是把索引直接建好。
- **地址宽度**：内核态高半区 VA 与用户态低半区各自独立；启用 LA57 时多一级 PML5、索引位变 56:48，读错会整片翻译失败。
- **大页陷阱**：镜像按 4 KB 组织，但 2 MB 大页的页表项直接指向 2 MB 块；翻译前必须先判 PS 位，否则会把块内偏移当成页框号，读出一片错位数据。
- **哨兵页**：`KUSER_SHARED_DATA` 固定在 `0x7FFE0000`，内容里带系统时间与版本，是验证 DTB 翻译是否正确的廉价样本。
- **多核与快照**：同一瞬间不同 CPU 的 CR3 可能不同（内核线程借用用户页表），镜像只保留快照时刻，见到 `KPCR.CurrentThread` 为空时要接受这个限制而不是判成损坏。
- **自检**：任取一个已知模块的基址翻译后读前两字节应为 `4D 5A`，`e_lfanew` 指向处应为 `50 45 00 00`，两者都对才说明 DTB 与基址都正确。

### 2. 结构扫描

Windows 找 `_EPROCESS`、Linux 找 `task_struct`，靠"链表遍历 + 池标签扫描"两路互相验证。

- **ActiveProcessLinks**：`_EPROCESS` 内的 `LIST_ENTRY`，Flink 指向下一进程的同名字段，遍历时减该字段偏移回到对象头；链断了 `pslist` 会截断，但不影响池扫描。
- **关键字段**：`UniqueProcessId`（PID）、`ImageFileName`（15 字节短名，常被截成 `xxx.ex`）、`InheritedFromUniqueProcessId`；`_EPROCESS.Pcb.DirectoryTableBase` 给出该进程的 CR3。
- **偏移随版本变**：Win7 7601、Win10 19041、Win11 22621 的布局不同，靠 ISF 符号表取偏移；硬编码 0x440 这类数字只在特定 build 成立。
- **线程**：`_ETHREAD.Cid.UniqueThread`、`_KTHREAD.StartAddress`、`Teb` 指针；`Teb->ProcessEnvironmentBlock` 可再走 `Ldr` 模块链。
- **PEB**：`ProcessParameters.CommandLine` 是 UNICODE_STRING 指向用户堆，`ImageBaseAddress` 是主模块基址，可与 VAD 首段对照。
- **VAD 树**：`_EPROCESS.VadRoot`（新系统 `_RTL_AVL_TREE`、旧系统 `_MM_AVL_TABLE`），节点给出起止 VA、Protection 与 `FileObject`，遍历即可还原整个用户态地址空间。
- **Linux 任务**：`task_struct.tasks` 是环形 `list_head`，`comm[16]` 短名、`pid`/`tgid` 分线程与进程组，`mm` 指向地址空间。
- **池标签**：Windows 池头 4 字节标签 `Proc`、`Thre`、`File`、`Vad `（尾部有空格）、`MmSt`；按 16 字节对齐滑窗找标签再回退到对象体。
- **误报源**：字符串常量、压缩数据、已释放页都会命中标签；判据是 Flink/Blink 互逆、类型索引合法、短名可打印三条同时成立。
- **对象头**：`_OBJECT_HEADER` 在对象体前约 0x30 字节（x64），`PointerCount`/`HandleCount` 为 0 说明对象已销毁，字段不可信。
- **被摘链对象**：DKOM 只改 Flink/Blink，对象头与池标签还在，所以池扫描能捞回来；此时互逆性多半已被破坏，靠类型索引与短名兜底。
- **进程树**：用父 PID 建树，PPID 指向不存在的 PID 说明父进程已退出，`pstree` 会把它显示为游离节点，不要当成异常。
- **Linux 内核结构**：`init_task` 在 `.data`，`kthreadd` 的 `mm` 为 NULL；`task_struct.stack` 指向内核栈，`thread.sp` 是保存的栈指针。
- **对象大小与步长**：池块大小决定 `psscan` 的滑窗步长，x64 上通常按 0x10 递增；步长取错会漏掉一半对象，表现为"扫描结果比预期少一半且 PID 全为偶数"。
- **会话字段**：`SessionId` 与 `Win32Process` 指针能区分服务进程与交互进程，`Win32Process` 为空说明该进程没有窗口站。
- **命名空间**：`task_struct.nsproxy` 与 `pid_ns` 说明同一任务在不同命名空间里 PID 不同，容器场景下别把宿主 PID 直接对回镜像。
- **交叉验证**：`pslist`（链表）与 `psscan`（池）的差集就是嫌疑集；`pslist` 有而 `psscan` 无，多半是链表被就地改坏而非隐藏。

### 3. 注入与隐蔽

注入的本质是"内存在跑、磁盘没有"，判据永远是执行属性与实际背书不一致。

- **远程线程注入**：`VirtualAllocEx`（`MEM_COMMIT|MEM_RESERVE`，`PAGE_EXECUTE_READWRITE`）+ `WriteProcessMemory` + `CreateRemoteThread`；痕迹是目标进程出现无文件背书的 RWX 区。
- **反射式 DLL**：整个 PE 以数据形式写进堆或新分配区，`MZ`/`PE\0\0` 出现在可写段里，模块链中没有对应条目。
- **manual mapping**：手工解析重定位与导入表、跳过 `LdrLoadDll`，因此 `PEB->Ldr` 干净而内存里有完整节表，`malfind` 的 `MZ` 命中通常就是它。
- **进程镂空**：合法镜像 `CreateProcess` 挂起，`NtUnmapViewOfSection` 清空后写新映像再恢复线程；判据是 `SectionObject` 仍指向磁盘文件而内存内容与之不符。
- **doppelgänging**：借事务化文件把合法文件映射进进程再改名，VAD 的 `FileObject` 指向已重命名路径，模块列表与磁盘签名对不上。
- **APC 注入**：`QueueUserAPC` 把回调塞进可警告线程；内存痕迹浅，靠线程 `StartAddress` 落在非模块区判读。
- **RWX 判据**：`malfind` 取 `PAGE_EXECUTE_READWRITE`/`PAGE_EXECUTE_WRITECOPY` 且开头是 `MZ`、或含 `E8 00 00 00 00` 的段，但 JIT（.NET/Java/浏览器）也大量申请 RWX，必须按进程白名单过滤。
- **shellcode 布局**：常见 `call $+5; pop reg`（`E8 00 00 00 00 5x`）取当前地址，随后 `fs:[0x30]` 拿 PEB，再按 ror13 哈希解析 API。
- **堆上的 MZ**：真模块头页对齐且 `e_lfanew` 合理，堆里的 `MZ` 往往 `SizeOfImage` 与实际分配不符，节表也压在未映射页上。
- **DKOM 隐藏**：从 `ActiveProcessLinks` 摘除后 `pslist` 看不到，但 `PspCidTable`、VAD、调度队列仍引用它；用句柄反查或池扫描即可复现。
- **句柄表**：`_EPROCESS.ObjectTable` 指向 `_HANDLE_TABLE`，`TableCode` 低 2 位表示层数，可找到被隐藏进程打开的句柄。
- **令牌替换**：`_EPROCESS.Token` 指向 `_TOKEN`，被换过的令牌其 `UserAndGroups` 与登录会话不匹配，`Privileges` 里常多出 `SeDebugPrivilege`。
- **无文件 PE**：整段只存在于内存，先用 `dumpfiles`/`malfind --dump` 落盘，再按节表重建后分析。
- **保护级别**：`PPL`/ProtectedLight 进程（如 lsass）只限制在线 API 调用，离线镜像照样可读，别被"受保护"误导。

### 4. 凭据与密钥提取

凭据在内存里有三种形态：明文字段、可解密的密文块、以及指向它们的链表头。

- **LSASS 包结构**：`lsass.exe` 堆上挂着 `_MSV1_0_PRIMARY_CREDENTIAL`、`_WDIGEST_CREDENTIALS`、Kerberos 票据等包链表，头指针来自 `lsa!LsaGlobals` 的登录会话链。
- **wdigest 明文**：Win7/2008R2 默认 `UseLogonCredential=1`，`_WDIGEST_CREDENTIALS.Password` 是 UNICODE_STRING 直指明文；Win8.1 之后默认关闭，只能拿 NTLM。
- **msv1_0**：`UserName`/`LogonDomainName` 是 UNICODE_STRING，`NtOwfPassword` 是 MD4（即 NTLM hash），`ShaOwfPassword` 是 SHA1。
- **Kerberos**：包结构含票据与会话密钥链，长期密钥在 `_KERB_...` 句柄里；CTF 多数只要 wdigest/msv1_0 的明文或 hash。
- **SAM 的 boot key**：hive 内存副本里 `SAM\Domains\Account\F` 值按固定置换拼四个 class 名做 MD5 得到 `hashed boot key`，再由 RID 派生 DES 密钥解 `V` 值。
- **登录会话**：`LogonSessionList` 双向链把各包链表串起来，LUID 与登录类型能区分交互登录与服务账户，别把服务账户当用户口令。
- **Linux shadow**：`/etc/shadow` 落在 page cache 里，`strings` 就能捞到 `$6$`/`$y$` 行；内存中的 `cred` 结构给出 uid/gid 与 `cap_effective`，比爆破更快。
- **keyring**：`cred` 下的线程/进程 keyring 指向 `key` 对象，payload 里可能是明文密钥或加密卷口令。
- **浏览器**：`Local State` 的 `os_crypt.encrypted_key` 经 DPAPI 解出 32 字节主密钥，`Login Data` 里 `v10`/`v11` 前缀是 AES-GCM 密文，v80 之前是 DPAPI 直接加密。
- **DPAPI**：用户主密钥在 `Protect\<SID>` 目录的 `Preferred` 文件里，解它需要用户口令派生的 SHA1 或 lsass 里的缓存主密钥。
- **聊天工具**：本地库口令以明文或 DPAPI 密文出现在进程堆里，内存中账号名附近 32 字节高熵串常有收获。
- **无线与 RDP**：`WLanSvc` 的 profile 在注册表 hive 里，密钥以 `KEY_MATERIAL` 形式存在，长度 32/64 字节；RDP 保存的凭据同样是 DPAPI blob。
- **SSH agent**：私钥解密后常驻堆，`strings` 找 `BEGIN` 基本无效，需按 `EVP_PKEY`/大整数结构扫。
- **判读熵**：真密钥 16/24/32 字节且熵接近 8 bit/byte；上百字节可打印串多半是路径或缓存，别当密钥。

### 5. 恶意代码识别

内存里的 PE 判读顺序与磁盘相反：先看它在内存中的形态，再回溯磁盘有没有对应文件。

- **内存 PE 布局**：`MZ` 在映像基址、`e_lfanew` 指向 `PE\0\0`，节表紧跟可选头；内存中节已按 `SectionAlignment` 展开，`SizeOfRawData` 与 `VirtualSize` 不再相等。
- **节表判读**：`MEM_EXECUTE|MEM_WRITE` 同时置位的节是重点；`.text` 可写、节名随机、节数为 0 都是手工构造的痕迹。
- **PEB 对比**：`PEB->Ldr->InLoadOrderModuleList` 列已加载模块，其 `BaseAddress`/`SizeOfImage` 与 VAD 的 `FileObject` 对照，只在链表里没有 VAD 背书即反射加载。
- **无文件 PE**：`malfind` 输出里 `Protection` 为 RWX 且 `Tag=Private`，落盘后 `objdump -h` 仍能列出节。
- **shellcode 特征**：`E8 00 00 00 00 5B`（call/pop 取址）、`64 A1 30 00 00 00`（`fs:[0x30]` 拿 PEB）、`FF 15` 后跟一片相对调用表；ror13 哈希常表现为连续以 3 结尾的 4 字节常量。
- **熵与统计**：整段高熵（>7.2）且无 PE 头多半是加密载荷或下一阶段；可打印串极少的 4 KB 页优先看。
- **YARA 条件**：`$mz at 0`、`uint16(0) == 0x5A4D`、`uint32(uint32(0x3C)) == 0x00004550` 三者组合可筛真 PE，配 API 组合（`VirtualAlloc`+`WriteProcessMemory`+`CreateRemoteThread`）压误报。
- **规则写法**：`condition: 2 of them and filesize < 10MB`；对 dump 出来的区域逐段跑，别对整个镜像跑——镜像不是线性映射，跨页字符串会断。
- **导入表异常**：导入目录 RVA 落在节外、或 `ImportByName` 指向可写段，都是手工修复的迹象。
- **线程栈回溯**：`_ETHREAD.Teb` 找用户栈、`_KTHREAD.InitialStack` 找内核栈；栈上出现 `kernel32!LoadLibraryA` 与一段非模块返回地址即手动调用链。
- **基线对比**：同一 build 的干净镜像里 `svchost.exe` 的模块集固定，多出的 DLL 或缺的条目都要逐个解释。
- **内核挂钩**：SSDT/IDT 表项指向不在 `nt` 映像内的地址，或 `NtCreateFile` 开头是 `E9` 跳到堆，说明内核层被挂钩。
- **驱动对象**：`_DRIVER_OBJECT.MajorFunction` 指向非本驱动映像范围，是过滤型 rootkit 的常见痕迹。
- **调用约定特征**：x64 前四参数走 `rcx/rdx/r8/r9`，shellcode 里出现连串 `mov rcx, ...` 且随后间接调用非模块地址，多是解析完 API 后手调。
- **字符串加密**：内存里几乎无可读串但存在单字节循环异或的解码循环时，落盘后按密钥空间暴力，或直接单步到解码后的缓冲区。
- **无导入 PE**：`DataDirectory` 全 0 却节表完整，说明导入表由外部修复，属手工构造而非编译器产物。

### 6. 工具与流程

顺序比工具重要：先定镜像与基址，再列进程，再找异常内存，最后落盘深挖。

- **Volatility 3**：`vol3 -f mem.raw windows.info` 给内核版本、KASLR 偏移与 DTB，是所有插件的前提；符号缺失时报 `Unsatisfied requirement` 而不是静默出错。
- **进程类**：`windows.pslist`（链表）、`windows.pstree`（父子）、`windows.psscan`（池扫）、`windows.cmdline`（命令行）、`windows.envars`（环境变量）覆盖"谁在跑、怎么跑"。
- **内存类**：`windows.malfind`（RWX+MZ）、`windows.vadinfo`（VAD 全量）、`windows.dlllist`（模块）、`windows.handles`（句柄）、`windows.dumpfiles`（按文件对象落盘）。
- **凭据类**：`windows.hashdump`（SAM）、`windows.lsadump`（LSA secrets）、`windows.cachedump`（缓存域凭据），配 `windows.registry.hivelist` 定位 hive 内存副本。
- **Linux 类**：`linux.pslist`/`linux.pstree`/`linux.bash`（从堆里捞 bash 历史）/`linux.check_syscall`（sys_call_table 是否被改）。
- **Volatility 2 对照**：老镜像用 `imageinfo`、`kdbgscan`、`banners` 定 profile；v3 已取消 profile 概念，改用 ISF 符号表按 build 匹配。
- **字符串**：UTF-16LE 用 `strings -el`，最短长度调到 6 才捞得到中文命令行；`-t x` 给偏移便于回镜像定位结构。
- **粗筛器**：`bulk_extractor` 按正则扫邮箱/URL/base64，先回答"有什么"，再针对命中区域细看。
- **落盘顺序**：`malfind --dump` → 对 dump 跑 `pefile`/`objdump` → 复原节表与导入表 → 需要时用 `capstone` 只看入口附近，避免整段反汇编淹没重点。
- **时间线**：把进程创建时间、文件对象时间、注册表最后写入时间拼成时间轴，回答"谁先发生"。
- **交互工具**：`MemProcFS` 把镜像挂成虚拟文件系统可直接 `cat` 进程内存；`Rekall` 已停更，仅作对照。
- **脚本层**：解析器优先用现成 API（`volatility3` 的 `Context`/`layers`），自己写 walker 只用于验证偏移。
- **模块与驱动**：`windows.modules`、`windows.drivers` 列出内核模块，比对磁盘签名能最快筛出 rootkit。
- **服务与痕迹**：`windows.svcscan`、`windows.registry.userassist` 补齐"谁装了什么、谁运行过什么"的链条。

## 攻击链与解题流程

### Step 1：定镜像类型与内核基址

**目的**：确认镜像可解析，拿到内核版本、KASLR 偏移与 DTB，后面所有命令都靠这三个值。
**命令**：`vol3 -f mem.raw windows.info`（老镜像用 `imageinfo` 加 `kdbgscan` 定 profile）
**失败分支**：报 `Unsatisfied requirement` 说明符号表缺，按 build 号补 ISF；仍失败就先用 `strings -el` 捞 `ntoskrnl` 版本串手工匹配。

### Step 2：列进程并做交叉验证

**目的**：拿到完整进程集，并区分"链表可见"与"内存中存在"这两件事。
**命令**：`vol3 -f mem.raw windows.pstree`，再跑 `windows.psscan`，两边 PID 集合做差。
**失败分支**：`pslist` 空而 `psscan` 有 → 链表被摘，转 DKOM 路线；两边都空 → DTB 或基址取错，回 Step 1 重取。

### Step 3：定位异常内存并落盘

**目的**：找出无文件背书的可执行区，把嫌疑代码从镜像里救出来。
**命令**：`vol3 -f mem.raw windows.vadinfo --pid <PID>` 对照 `windows.malfind --pid <PID> --dump`。
**失败分支**：满屏 JIT 误报时改按"VAD 无 `FileObject` 且 Protection 含执行位"筛，并用 `dlllist` 对基线找缺失模块。

### Step 4：提凭据与密钥

**目的**：从 lsass、SAM hive、浏览器库、内核 keyring 里取到可直接使用的口令或 hash。
**命令**：`vol3 -f mem.raw windows.hashdump` 与 `windows.lsadump`，再对 lsass dump 跑 `strings -el` 找口令页。
**失败分支**：只有 NTLM 时转 `hashcat -m 1000`；wdigest 明文缺失说明策略已关，转 Kerberos 票据与浏览器 DPAPI 主密钥。

### Step 5：复原并验证 flag

**目的**：把内存对象还原成题目要的字符串、文件或行为证据。
**命令**：`vol3 -f mem.raw windows.dumpfiles --virtaddr <VA>`，或用 `pefile` 重建被抹头的 PE 再取资源段。
**失败分支**：dump 出来不是有效 PE → 回 VAD 逐页读（`MZ` 不在段首），或按 `PAGE_SIZE` 分页拼接被切断的字符串。

## 常见变体与绕过

- **符号表不匹配**：调试版内核或精简镜像的偏移与发行版差一截；判据是 `windows.info` 的 build 号与 ISF 文件名对不上，需按 build 号重新取符号。
- **镜像被截断**：页表项说页存在但物理偏移已超出文件；判据是该 VA 读出全 0 且相邻页能正常翻译，对策是按页边界改用 `psscan` 侧信道。
- **休眠文件压缩**：`hiberfil.sys` 是 XPRESS Huffman 压缩并带页去重；判据是头部无 `MZ`、整段熵普遍 >7，需先解压再当物理镜像用。
- **单进程 minidump**：只有单个地址空间，没有全局链表；判据是 `windows.info` 失败而进程内 VAD 齐全，按进程 dump 的规则处理。
- **Swap 混入镜像**：Linux swap 分区被一起 dd 进来，同一 PID 出现两份 `task_struct`；判据是两个对象 `comm` 相同而 `mm` 不同，以 `mm` 指向有效页表的那份为准。
- **hypervisor 层注入**：EPT/VMCS 层 hook 不改客户机内存，`malfind` 完全看不到；判据是行为异常但内存干净，需要看虚拟机控制结构而非镜像。
- **WoW64 双份结构**：32 位进程在 64 位系统里有两套 PEB；判据是地址空间只到 4 GB 且 `Peb` 与 `Wow64` 字段同时非空，别拿错那份。
- **符号还原的擦头 PE**：入口前几字节被改成 `ret`/`jmp`，PE 头被抹；判据是节表仍可读而 `e_lfanew` 异常，用节表反推基址后重建头。

## 工具与脚本模板

常用命令与参数（按使用顺序排列）：

    - `vol3 windows.info`：定内核版本、KASLR 偏移与 DTB，一切插件的前置。
    - `vol3 windows.psscan`：池扫描捞被摘链进程，与 `pslist` 做差集。
    - `vol3 windows.malfind`：找 RWX+MZ 区域，`--dump` 直接落盘，先看 `Protection` 与 `Tag`。
    - `vol3 windows.vadinfo`：逐进程打印 VAD 与 `FileObject`，判断有无文件背书。
    - `vol3 windows.dumpfiles`：按文件对象或虚拟地址导出，同名文件加 `--pid` 区分。
    - `vol3 windows.hashdump` 与 `windows.lsadump`：SAM 与 LSA secrets，输出可直接喂 hashcat。
    - `strings -el -n 6 -t x`：UTF-16LE 抽串带偏移，捞中文命令行与口令页。
    - `bulk_extractor -o out -x all`：按正则粗筛邮箱/URL/base64，先跑一遍再聚焦。
    - `yara -s rules.yar dump.bin`：内存规则用 `$mz at 0` 加 `uint32(uint32(0x3C))` 组合，`-s` 打印命中偏移。
    - `MemProcFS -device mem.raw -mount mnt`：把镜像挂成文件系统，直接 `cat` 进程内存。
    - `crash` 与 `drgn`：Linux `vmcore` 的交互式结构分析，`ps`/`task` 与符号表对照。
    - `pefile` 与 `capstone`：重建节表、只看入口附近的反汇编，避免整段刷屏。

最小页表 walker（伪代码，换成镜像读取函数即可用）：

```python
def va2pa(layer, cr3, va):
    base = cr3 & ~0xFFF                      # 去掉 PCID 与标志位
    for shift in (39, 30, 21, 12):           # PML4 -> PDPT -> PD -> PT
        e = layer.read(base + ((va >> shift) & 0x1FF) * 8, 8)
        if not e[0] & 1:                     # 存在位为 0 即不可读
            return None
        base = int.from_bytes(e, "little") & 0x000FFFFFFFFFF000
    return base + (va & 0xFFF)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `windows.info` 报符号缺失 | 镜像 build 不在 ISF 清单里 | 按 build 号补符号，或从 `KdVersionBlock` 读 `KernBase` 绕过 |
| `pslist` 只有寥寥几个进程 | DTB 取成了某个用户进程的 | 改用内核 `_KPROCESS` 的 DTB 重跑，并核对 `Kernel Base` |
| dump 出来的 PE 加载不了 | 按整段拷贝，节未按 `SectionAlignment` 重排 | 以节表逐节 `ReadProcessMemory` 重建，再修 `SizeOfImage` |
| `malfind` 满屏命中 | .NET/Java/浏览器正常申请 RWX | 建进程白名单，只留 `Tag=Private` 且无模块背书的段 |
| 明文口令搜不到 | Win8.1 起默认关闭 wdigest 明文 | 改取 NTLM/Kerberos，或从浏览器 DPAPI 主密钥入手 |
| 中文全是乱码 | 用默认 ASCII 模式抽串 | 改 `strings -el`，或按 UTF-16LE 手工解码后回填偏移 |

- 验证：任取一个进程的 `DirectoryTableBase` 翻译 `PEB.ImageBaseAddress`，前两字节应为 `4D 5A`，`e_lfanew` 处应为 `50 45 00 00`。
- 验证：`psscan` 与 `pslist` 差集里的 PID，应仍能在 `windows.handles` 或线程列表中找到引用，否则是误报。
- 验证：`malfind` 落盘的文件用 `objdump -h` 能列出节，且入口 RVA 落在可执行节范围内。
- 验证：`hashdump` 得到的 NTLM 用 `hashcat -m 1000` 跑通，说明 boot key 与 RID 派生路径都正确。
- 验证：`strings -el` 命中的文件偏移要能反查到页表项，翻译出的页首字节与镜像一致，否则偏移算错。

## 进阶方向

- 没有符号时如何自举：从 `ObTypeIndexTable` 与池头反推 `_EPROCESS` 偏移，做成不依赖 ISF 的扫描器。
- KPTI/KVA Shadow 下的双页表：用户态与内核态两套 CR3 在镜像中的区分点与切换时机。
- `PspCidTable` 三层句柄表的索引代数与并发分配，如何从 handle 反推被隐藏的进程。
- 休眠文件与压缩内存的还原：XPRESS Huffman 解压加页去重，把 `hiberfil.sys` 变回物理镜像。
- Linux `vmcore` 的 `VMCOREINFO` 解析与 `crash` 脚本化，自动从 `vmlinux` 取偏移。
- 反射加载器的反检测变异：手工改节表、擦 `MZ` 之后靠代码特征与调用约定定位入口。
- 时间线重建：把进程创建、文件对象、注册表写入合并成单一时间轴，用于回答因果问题。
- 取证与反取证对抗：`memfd`、命名空间隔离与擦除型 loader 在内存里留下的最小残迹是什么，如何用交叉引用补回。

## 参考来源

- Volatility 3 文档与插件源码
- Windows Internals 第 7 版
- Linux 内核源码的 mm 与 fs/proc 子系统
- Mimikatz 的 sekurlsa 与 lsadump 实现笔记
- Microsoft 调试器文档中的内核结构定义
- YARA 文档与内存扫描规则集
