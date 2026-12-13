---
title: "CTF Forensics - macOS 内存镜像与内核结构（slide/task/zone/压缩机）"
categories: ["forensics"]
topics:
  - "Mach-O 基址、kernel slide 与 fileset 内核缓存"
  - "proc/task/thread 三视图遍历与摘链判据"
  - "zone 分配器与内核对象残留重建"
  - "统一日志缓冲与 tracev3 归档读取"
  - "压缩内存（compressor）与 core dump 解压"
signals:
  - "镜像中出现 CF FA ED FE 且 cputype 为 0x01000007 或 0x0100000C"
  - "字符串命中 com.apple.kernel、kernel.kasan 或 __TEXT_EXEC 段名"
  - "panic 日志包含 Kernel slide: 0x... 与 Kernel text base: 0xffffff8000200000"
  - "vol.py mac.info 报 Unable to find a suitable symbol table 或要求 dSYM"
  - "镜像中出现 vm_compressor / c_segment / WKdm / compressor 字样"
  - "路径字符串 /private/var/db/diagnostics 与 /private/var/db/uuidtext"
  - "题目附带 core.PID、.vmem、system_profiler 输出或 panic 全文"
load_when: "目标出现上述信号、需要从 macOS 内存镜像取进程/模块/日志，或处理 slide、压缩页、core dump 问题时加载本文"
---

# CTF Forensics - macOS 内存镜像与内核结构（slide/task/zone/压缩机）

> **适用版本**：macOS 10.13–15（x86_64 与 Apple Silicon arm64e），XNU 4570–11215；Volatility3 2.0–2.26 的 mac 插件族
> **最后更新**：2026-12-13
> **覆盖**：Mach-O/fileset 与 slide 换算、proc/task/thread 遍历、zone 与内核对象、统一日志与 tracev3、compressor 与 core dump、采集与 SIP 限制
> **参考**：XNU 源码（apple-oss-distributions）、Volatility3 文档、Apple Platform Security、`log(1)`/`zprint(1)` 手册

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

**判读：看到 X 说明 Y**

- 看到 `CF FA ED FE` 后跟 `cputype = 0x01000007`：x86_64 Mach-O；`0x0100000C` 是 arm64（`cpusubtype = 2` 为 arm64e）。内核镜像的 Mach-O 头就落在 slide 后的基址上，头地址即"实际基址"。
- 看到 `__TEXT` 段 `vmaddr = 0xffffff8000200000`（x86_64）或 `0xfffffff007004000`（arm64e）：这是链接基址；`slide = 实际基址 - 链接基址`，常见 2 MiB（0x200000）对齐。
- 看到 panic 日志里 `Kernel slide: 0x1c00000` 与 `Kernel text base: 0xffffff8000200000`：slide 与基址都直接给出，不需要在镜像里猜，这是 CTF 最爱埋的"白送信息"。
- 看到 `filetype = 0x0000000C`（`MH_FILESET`）与 `LC_FILESET_ENTRY`（0x80000035）：Big Sur 之后的内核缓存是 fileset，`com.apple.kernel` 只是其中一个 entry，kext 以 entry 形式内嵌，必须按 entry 的 `fileoff` 取各自的 Mach-O。
- 看到路径 `/System/Volumes/Preboot/.../com.apple.kernelcaches/kernelcache`：Big Sur+ 的卷组布局；从磁盘取证时内核不在 `/System/Library/Kernels/` 了。
- 看到 `kmod_info`/`com.apple.driver.` 字符串成片出现：内核扩展列表可用 `mac.lsmod` 恢复，但被摘链的 kext 需要用 `__kmod` 段或 zone 残留找。
- 看到大量"高熵、非页对齐、无 Mach-O 也无字符串"的块：可能是 compressor 段（压缩页池），也可能是加密的 swap；结合 `vm_compressor` 字符串判断。
- 看到 `core.PID` 且 `file` 报 `Mach-O 64-bit core file`：单进程地址空间，不是全内存；`strings` 几乎读不到路径通常意味着 core 被压缩。
- 看到 `osxpmem`/`MacMemoryReader` 采集的镜像大小≈RAM：全物理内存，能跑 `mac.pslist`；若镜像只有几十 MB 却自称内存镜像，多半是 core 或 suspend image。
- 看到 `csrutil status` 为 `enabled`：SIP 开着，`dtrace`/`kextstat`/`task_for_pid` 受限，只能做离线分析，不能现场注入取数。

**决策：看到 X → 下一步做什么**

- 有 panic 日志 → 先抄 `Kernel slide`，再算各符号实际地址，省掉一整轮扫描。
- 没有 panic 日志 → 在镜像里搜 `CF FA ED FE` + `cputype`，再用 `__TEXT.vmaddr` 反推 slide；多命中时优先选后面紧跟 `com.apple.kernel` 字符串的那份。
- `mac.pslist` 报符号缺失 → 补 `kernel.dSYM` 到 `--symbols`，dSYM 必须与 build 号严格对应，近似版本会读出错误结构。
- `mac.pslist` 为空但字符串里有进程名 → 用 `mac.psaux`（走 `allproc` 之外的数据源）或直接在物理层搜 `p_comm` 候选做池扫描。
- 需要文件路径 → `mac.list_files` + `vnode` 的 `v_path`；需要打开的文件描述符 → `mac.proc_maps` 与 `task` 的 `fileproc` 表。
- 需要持久化证据 → 看 `launchd` 的 plist（`/Library/LaunchDaemons`、`/Library/LaunchAgents`）与 `mac.lsmod` 的 kext 路径。
- 需要行为证据 → 优先找统一日志的 `logarchive`（磁盘）与内存里的消息字符串，其次看 `mac.netstat` 的连接。

**按序补测清单（命中即止）**

1. `file mem.img; xxd -l 64 mem.img`：判断是裸内存、core、还是带 Mach-O 头的内核转储。
2. `strings -a mem.img | grep -m5 -E "com.apple.kernel|Kernel text base|Darwin Kernel Version"`：确认内核确实在镜像里。
3. `vol.py -f mem.img mac.info`：拿内核版本、基址、符号状态。
4. `vol.py -f mem.img mac.pslist mac.psaux`：两份进程名单交叉。
5. `vol.py -f mem.img mac.lsmod mac.mount mac.netstat`：模块、挂载、连接三件套。
6. `strings -a mem.img | grep -m20 -E "/Library/(LaunchDaemons|LaunchAgents)|/tmp/|/Users/Shared"`：持久化与投放路径线索。

## 核心知识点

### 1. Mach-O 基址、kernel slide 与 fileset

- Mach-O 64 头固定 32 字节：`magic`(4)、`cputype`(4)、`cpusubtype`(4)、`filetype`(4)、`ncmds`(4)、`sizeofcmds`(4)、`flags`(4)、`reserved`(4)；之后是 `ncmds` 条 load command，每条以 `cmd`+`cmdsize` 开头。
- 关键 load command：`LC_SEGMENT_64`（0x19，段映射）、`LC_SYMTAB`（0x2）、`LC_UUID`（0x1B）、`LC_FILESET_ENTRY`（0x80000035，fileset 内嵌 kext）。
- `LC_SEGMENT_64` 里 `vmaddr`/`vmsize`/`fileoff`/`filesize`/`maxprot`/`initprot`/`nsects`/`flags` 依次排布；内核 `__TEXT` 的 `vmaddr` 就是链接基址，`__TEXT_EXEC` 是 Big Sur 后拆出的可执行段。
- slide 计算：`slide = 实际基址 - 链接基址`。x86_64 链接基址常见 `0xffffff8000200000`，arm64e 常见 `0xfffffff007004000`；实际基址低 21 位通常为 0（2 MiB 对齐），可用作校验。
- 校验方法：`实际基址 & 0x1FFFFF == 0`、`实际基址` 落在 `0xfffffff000000000`–`0xffffffffffffffff` 区间、该处 `magic` 为 `CF FA ED FE`，三条同时成立才算定位成功。
- FAT 二进制：`magic = 0xCAFEBABE`（大端）或 `0xBEBAFECA`，头后是 `fat_arch` 数组（`cputype`/`cpusubtype`/`offset`/`size`/`align`），先按 arch 选切片再解析。
- `MH_FILESET` 的解析顺序：读 `LC_FILESET_ENTRY` 拿 `vmaddr`/`fileoff`/`entry_id`，`entry_id` 是 `com.apple.kernel`、`com.apple.driver.*` 之类的字符串偏移；`com.apple.kernel` 的 `vmaddr` 就是内核 slide 的锚点。
- 判据：`entry_id` 指向的字符串可读且以 `com.apple.` 开头，说明 fileset 表未损坏；若全为乱码，说明镜像只截了部分内核缓存。
- 判据：`LC_SYMTAB` 的 `symoff`/`strsize` 落在文件范围内，说明符号表在磁盘内核缓存里还在；内存镜像里通常只剩 `__LINKEDIT` 的残片。

```bash
# 从磁盘取内核缓存并读基址（Big Sur+ 路径）
ls -l /System/Volumes/Preboot/*/boot/*/System/Library/Caches/com.apple.kernelcaches/kernelcache
otool -l kernelcache | grep -A4 "segname __TEXT" | head -20
python3 - <<'PY'
import struct
d = open("kernelcache","rb").read(0x4000)
magic, cpu, sub, ftype, ncmds = struct.unpack("<IIIII", d[:20])
print(hex(magic), hex(cpu), hex(ftype), ncmds)   # 期望 0xfeedfacf, 0x01000007/0x0100000C, 0xc
PY
```

- 内存镜像里定位内核的实用顺序：搜 `CF FA ED FE` → 校验 `cputype` → 读第一个 `LC_SEGMENT_64` 的 `segname == __TEXT` → 记录 `vmaddr` → 用后续 `Darwin Kernel Version` 字符串确认这不是某个 kext。

### 2. proc / task / thread：三视图遍历

- `proc` 是 BSD 层：`p_list`（挂进全局 `allproc`）、`p_pid`、`p_ppid`、`p_comm[17]`、`p_name`（更长，常见 32 字节）、`p_stat`、`p_flag`、`p_start`（`timeval`）、`p_task`、`p_ucred`、`p_textvp`（可执行文件 vnode）、`p_argslen`、`p_pptr`、`p_children`。
- `task` 是 Mach 层：`kernel_task` 是符号；`task.tasks` 是全局 task 队列；`task.bsd_info` 指回 `proc`；`task.map` 是 `vm_map_t`；`task.threads` 是 thread 队列头；`task.thread_count`、`task.ref_count`、`task.suspend_count`、`task.itk_space`。
- `thread` 是执行流：`thread_list`（挂进 `task.threads`）、`task`（反向指针）、`uthread`（用户态上下文）、`pcb`（保存的寄存器状态指针）、`continuation`、`t_state`。
- 三视图交叉：`allproc`（BSD 链）、`task.tasks`（Mach 队列）、`zone`（对象池）。任一视图缺失都是摘链/伪造候选。
- 判据：`proc.p_task` 指向的 `task.bsd_info` 不等于该 `proc` 地址 → 结构被手工改过，典型 rootkit 手法。
- 判据：`task.thread_count` 与实际遍历 `task.threads` 得到的数量不符 → 有线程被摘链；再对比 `uthread` 里的 `uu_tid`。
- 判据：`p_comm` 与 `p_textvp` 指向的 vnode 路径不一致 → 进程被改名伪装（`p_comm` 可写，`v_path` 需要改 vnode）。
- 判据：`p_start`（`timeval`）早于 `boottime` 符号给出的启动时间 → 时间伪造；`boottime` 在 XNU 里是 `struct timeval`，可直接从符号读。
- 判据：`p_stat` 为 `SZOMB`（僵尸）但 `task` 仍在 `tasks` 队列且 `thread_count > 0` → 进程退出流程被阻断，常见于隐藏手法。
- 判据：`p_ucred` 的 `cr_uid == 0` 但进程路径在 `/Users/` 下且没有 setuid 位 → 提权痕迹；`p_ucred` 还可能被替换成 `kernproc` 的 cred。
- arm64 与 x86_64 的结构偏移不同（指针宽度相同但字段顺序有差异），跨架构必须重新取 dSYM，不能复用偏移。

```bash
vol.py -f mem.img --symbols ./symbols mac.info
vol.py -f mem.img --symbols ./symbols mac.pslist
vol.py -f mem.img --symbols ./symbols mac.psaux
vol.py -f mem.img --symbols ./symbols mac.proc_maps --pid 1
```

### 3. zone 分配器与内核对象残留

- zone 是 XNU 的固定尺寸对象池：每个 zone 有 `elem_size`（元素大小）、`alloc_size`、`count`（当前元素数）、`cur_size`/`max_size`（占用页数）、`sum_count`（历史分配计数）、`free_elements`（空闲链）、`zone_name`（`z_name`）。
- 全局入口是 `zone_array`（zone 指针数组）与 `num_zones`（数量）；`kalloc` 系列（`kalloc.16` 到 `kalloc.16384`）走 `zone_map`，因此 kalloc 对象地址落在内核虚拟地址空间的一段连续区间内。
- 常见内核对象 zone：`proc_zone`、`task_zone`、`thread_zone`、`uthread_zone`、`socket_zone`、`fileproc_zone`、`vnodes`（vnode 的 zone），名字在 `z_name` 里可直接匹配。
- 取证价值 1：对象从链表摘掉后不会立刻归还物理页，`free_elements` 链或未初始化区域仍可能保留旧指针，可用来"捞回"被隐藏对象。
- 取证价值 2：`elem_size` 给出对象边界，对未知结构做内存切分时是硬约束；`count` 的异常增长能反映进程/任务风暴。
- 判据：`zprint` 的 `COUNT` 与镜像里遍历 `zone.count` 不一致 → 说明分析的是不同时刻，或 zone 结构被改。
- 判据：`task_zone.count` 明显大于 `allproc` 的进程数 ×（1+线程数）量级 → 存在大量已终止但未释放的 task，可能是隐藏手法的副产品。
- 判据：在 `kalloc.*` 区域里搜到完整 `proc` 结构（`p_pid`/`p_comm`/`p_task` 自洽）却不在 `allproc` → 池残留里的隐藏进程。
- magazines 层（per-CPU 缓存）会让"已释放"对象延迟归还，因此"在 free list 里"不等于"未被使用"，判读时要看 `p_pid` 与 `p_stat` 是否仍在变化。
- zone 名与地址的对应关系可从 `zone_array[i]->z_name` 字符串建立索引，做成"地址 → 对象类型"的字典，再套到任意指针上。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 进程被摘链 | `allproc` 无，`task.tasks` 或 `proc_zone` 有，字段自洽 | 用 `p_task` 的 `vm_map` 取内存，再找启动参数 |
| kext 被隐藏 | `kmod` 链表无，但 `__kmod` 段或 `kalloc` 里有 `kmod_info` | 用 `mac.lsmod` 交叉，再按名字搜字符串 |
| 线程隐藏 | `task.threads` 数量 < `thread_count` | 用 `uthread` 的 `uu_tid` 反查，或扫 `thread_zone` |
| 凭据替换 | `p_ucred` 指向 `kernproc` 的 cred，`cr_uid == 0` | 对比 `p_ucred->cr_uid` 与登录会话，标注提权 |
| 页内容缺失 | VAD/vm_map 有区间但读出来是压缩流 | 走 compressor 解压路径，或标注不可恢复 |

### 4. 统一日志（unified logging）与 tracev3

- 统一日志由三部分组成：内存里每进程的 ring buffer（oslog/firehose 队列）、磁盘上的 `/var/db/diagnostics/*.tracev3`、以及去重字符串目录 `/var/db/uuidtext`。
- `tracev3` 是 chunk 容器：每个 chunk 有 tag 与 size，catalog chunk 描述 stream 与子系统，大 chunk 的负载会被压缩（lz4/zlib），直接 `strings` 只能看到未压缩的头部与部分字面量。
- 常用读取：`log show --archive sys.logarchive --info --debug --predicate 'process == "sudo"' --start "2026-12-01 00:00:00"`；采集：`log collect --last 1h --output sys.logarchive`；统计：`log stats --archive sys.logarchive`。
- 内存中的日志：消息体通常明文留在 ring buffer 与堆上，`strings` 能捞到 `subsystem:category` 与消息；但 `%{private}` 字段在落盘时被替换成 `<private>`，这是"看不到参数"的根因，不是解析错。
- 判据：`log show` 输出里同一事件出现 `Public` 与 `Private` 两套字段 → 隐私标记生效，需要从内存原文或 `sysdiagnose` 的其它文件补。
- 判据：`tracev3` 文件头可读但 `log show` 报 `Invalid archive` → `uuidtext` 目录缺失，字符串去重表不全，换完整 `logarchive` 目录再读。
- 判据：日志时间戳与文件 mtime 相差数小时 → 时区/夏令时问题，做时间线前先统一到 UTC。
- 与 sysdiagnose 的分工：sysdiagnose 包里通常带 `system_logs.logarchive`、`DiagnosticLogs`、`panics` 与 `powerlogs`，是"没有内存镜像时的替代证据"。
- 采集优先级：磁盘 `logarchive`（完整、可 `log show`）> 内存字符串（碎片、需上下文）> 单条 panic（信息密度高但范围小）。

### 5. 压缩内存（compressor）与 core dump

- macOS 先压缩再换页：`vm_compressor` 把不活跃页压缩进 `c_segment`（内部按 `c_slot` 组织），原 PTE 被标记为"已压缩"，VA 不再直接映射到原物理页。
- 压缩算法由 `vm.compressor_mode`（sysctl）与 boot-arg `vm_compressor=` 选择，历史上用过 WKdm、zlib、LZ4 等后端；不同后端解压实现完全不同。
- 取证含义：物理镜像里这类页是压缩流，`memmap`/`memdump` 读到的不是原内容；要恢复必须重建段表并按对应算法解压，成本高，很多题目只要求分析结构而不要页内容。
- 判据：镜像里出现大段高熵、非页对齐、既无 Mach-O 也无 UTF-16 字符串的数据，且附近有 `vm_compressor`/`c_segment` 字样 → 压缩页池。
- 判据：`mac.proc_maps` 显示区间存在，但按 `vm_map` 读出的字节是压缩流 → 该区间被压缩，不是映射错误。
- core dump：`/cores/core.PID`，Mach-O `MH_CORE`，由 `LC_SEGMENT_64` 描述地址空间、`LC_THREAD` 描述寄存器；默认压缩（受 `kern.coredump` 等 sysctl 影响），段的 `filesize` 小于 `vmsize`。
- 判据：`file core.1234` 报 `Mach-O 64-bit core file` 但 `strings` 几乎没有路径 → 压缩 core；用 `lldb -c core.1234` 能读，说明只是段内压缩而非损坏。
- 判据：core 里 `LC_SEGMENT_64` 的 `initprot` 含 `VM_PROT_EXECUTE` 且 `filesize == 0` → 该段未落盘（被裁剪），不能据此断言"进程没有代码段"。
- Apple Silicon 上没有用户态物理内存读取接口：常规做法是开 KDP（`nvram boot-args` + `kmutil configure-boot`）后 `lldb -o "kdp-remote <ip>"` 取内核态，或用虚拟化层（VM 快照）间接拿内存；`osxpmem` 之类 x86 工具在 arm64 上不可用。

### 6. 采集形态、SIP 与符号

- 采集格式对照：`osxpmem`/`MacMemoryReader`（x86 全内存）、VMware `.vmem`+`.vmss`（挂起快照）、`core.PID`（单进程）、`kernel.dSYM`（符号，不是内存）、`sysdiagnose`（日志包，不是内存）。
- SIP：`csrutil status` 为 enabled 时 `dtrace`、`task_for_pid`、`kextstat` 受限；关闭需进恢复模式 `csrutil disable`，属于取证前置条件而不是分析手段。
- 调试符号：`keepsyms=1` 让 panic 保留符号名，`debug=0x144` 保留调试端口；`Kernel Debug Kit`（KernelDebugKit）提供与 build 严格对应的 `kernel.dSYM`。
- build 号匹配：`Darwin Kernel Version 23.6.0: ...; root:xnu-10063.141.2~1/RELEASE_ARM64_T6030`，dSYM 必须对应 `xnu-10063.141.2` 这一串，差一个补丁号都可能结构不符。
- 判据：`mac.info` 能打印 `Kernel Version` 但 `mac.pslist` 报结构错误 → 符号表用的是"近似版本"，换精确 dSYM。
- 判据：panic 日志里 `Kernel slide` 与手工算出的 slide 一致 → 说明镜像与日志来自同一次启动，可以放心合并时间线。
- 判据：`sysctl kern.boottime` 与镜像里 `boottime` 符号一致 → 内存镜像未被"跨启动"拼接。
- 采集完整性：`.vmem` 缺 `.vmss` 时 CPU 寄存器与部分设备状态缺失，`mac.pslist` 仍可跑，但线程栈回溯不可信。

## 攻击链与解题流程

### Step 1：判型并拿到 slide

**目的**：确定镜像是全内存、core 还是内核缓存，并得到 slide，后续所有符号地址都依赖它。
**命令**：`file mem.img; xxd -l 64 mem.img; strings -a mem.img | grep -m5 -E "Kernel text base|Kernel slide|Darwin Kernel Version"`
**失败分支**：只有 core → 放弃全进程分析，转 `lldb -c core` 看单进程；没有任何 Mach-O 头 → 用 `CF FA ED FE` 全盘搜，命中多处时按"后续字符串是 com.apple.*"筛选；有 panic 日志但无镜像 → 直接从日志的 `Kernel slide` 与栈回溯做题。

### Step 2：配符号并建立 baseline

**目的**：让 Volatility3 能解析 XNU 结构，拿到内核版本、基址、进程数。
**命令**：`vol.py -f mem.img --symbols ./symbols mac.info; vol.py -f mem.img --symbols ./symbols mac.version`
**失败分支**：报 `Unable to find a suitable symbol table` → 从 `mac.info` 或 `strings` 取 `xnu-<版本>` 去找对应 `kernel.dSYM`；仍失败 → 放弃插件，改用字符串 + 手工结构偏移（先用 `__TEXT` 基址与 `allproc` 字符串定位）。

### Step 3：进程与任务盘点

**目的**：得到 BSD 视图（`proc`）与 Mach 视图（`task`）两份名单，找差额。
**命令**：`vol.py -f mem.img mac.pslist; vol.py -f mem.img mac.psaux; vol.py -f mem.img mac.proc_maps --pid <PID>`
**失败分支**：`pslist` 为空 → 试 `psaux`；两者都空但字符串有进程名 → 在 `proc_zone` 区域手工扫 `p_pid`/`p_comm` 自洽结构；`psaux` 只有部分字段 → 说明 `p_args` 被释放，改用 `p_textvp` 的 vnode 路径。

### Step 4：模块、挂载、网络与持久化

**目的**：把"进程在干什么"扩展成"系统被改了什么"。
**命令**：`vol.py -f mem.img mac.lsmod; vol.py -f mem.img mac.mount; vol.py -f mem.img mac.netstat; vol.py -f mem.img mac.list_files | grep -iE "LaunchDaemons|LaunchAgents|/tmp/"`
**失败分支**：`lsmod` 为空 → 用 `strings | grep com.apple.driver` 找 kext 名，再按 `kmod_info` 结构在 `kalloc` 区扫；`netstat` 无输出 → 用 `mac.socket_filters` 或直接搜 `sockaddr` 结构里的端口字节。

### Step 5：日志与文件证据落地

**目的**：把行为时间线与文件内容固定成可引用的证据。
**命令**：`log show --archive sys.logarchive --info --debug --predicate 'eventMessage CONTAINS "sudo"' > log.txt; strings -a mem.img | grep -m50 -E "flag\\{|CTF\\{"`
**失败分支**：`log show` 报 `Invalid archive` → 补 `uuidtext` 目录或换完整 `logarchive`；日志里全是 `<private>` → 回内存找原文；字符串搜不到 flag → 用 `mac.list_files` 找可疑文件对象再按 vnode 的 `v_data` 读内容（若未被压缩）。

## 常见变体与绕过

- **进程摘链**：从 `allproc` 摘掉但 `task.tasks` 与 `proc_zone` 仍有；判据是 `mac.pslist` 无、`psaux` 或 zone 扫描有，且 `p_task->bsd_info` 回指自洽。
- **kext 隐藏**：从 `kmod` 链表摘除；判据是 `mac.lsmod` 无该名字，但镜像里存在 `com.apple.driver.X` 字符串与完整 `kmod_info` 结构。
- **sysent hook**：改 `sysent` 表的 `sy_call` 指向内核外地址；判据是 `mac.check_trap_table` 报某项不在 `__TEXT_EXEC` 区间，或 `sy_call` 落在 `kalloc` 区。
- **p_comm 伪装**：把进程名改成 `kernel_task`/`launchd`；判据是 `p_comm` 与 `p_textvp->v_path` 不一致，且 `p_pid` 与名字的常见映射矛盾（如 `launchd` 不是 PID 1）。
- **凭据替换**：`p_ucred` 指向 `kernproc` 的 cred；判据是 `cr_uid==0` 但进程由普通用户启动、`p_start` 与登录时间不符。
- **launchd 持久化**：`/Library/LaunchDaemons/*.plist` 指向 `/tmp` 或 `~/Library`；判据是 plist 的 `ProgramArguments` 路径不在系统目录，且 `RunAtLoad` 为 true。
- **dylib 劫持**：`DYLD_INSERT_LIBRARIES` 注入；判据是进程 `proc_maps` 里出现用户目录下的 dylib，且该路径不在 `codesign` 白名单（SIP 下受限，但用户进程仍可）。
- **压缩页导致的数据缺失**：`vm_map` 有区间但读出压缩流；判据是区间可读、字节高熵、无 PE/Mach-O 特征，且附近有 `c_segment`，此时应标"不可恢复"而不是"空页"。
- **core dump 范围误判**：只有单进程地址空间；判据是 `file` 报 core 且 `mac.pslist` 不可用，别把"没有其他进程"当成隐藏。
- **Rosetta 2 混淆**：arm64 机器上跑 x86_64 进程，`cputype` 与内核不一致；判据是进程 `proc_maps` 里出现 `Rosetta` 相关映射，结构偏移要按 x86_64 取。
- **Apple Silicon 采集差异**：无 `osxpmem`，只能 KDP 或 VM 快照；判据是镜像里出现 `RELEASE_ARM64` 与 `kdp` 相关字符串，分析路径要换成 arm64e 结构与 dSYM。

## 工具与脚本模板

- `vol.py -f <img> --symbols <dir> mac.info`：内核版本、基址、符号状态，第一步必跑。
- `vol.py ... mac.version`：Darwin/XNU 版本与 boot 参数，用来匹配 dSYM。
- `vol.py ... mac.pslist` / `mac.psaux`：BSD 进程链与参数，两份互为备份。
- `vol.py ... mac.proc_maps --pid N`：进程地址空间映射，找注入 dylib 与可执行堆。
- `vol.py ... mac.lsmod`：kext 列表（含地址与版本），找被摘链的扩展。
- `vol.py ... mac.mount` / `mac.netstat` / `mac.list_files`：挂载、连接、打开文件。
- `vol.py ... mac.bash` / `mac.dmesg` / `mac.ifconfig`：shell 历史、内核环缓冲、网络配置。
- `vol.py ... mac.check_trap_table` / `mac.check_sysctl`：syscall 表与 sysctl 表 hook 检测。
- `otool -l <kernelcache>`：读 `LC_SEGMENT_64`/`LC_FILESET_ENTRY`，拿 `__TEXT.vmaddr`。
- `nm -arch x86_64 <kernel>` / `nm -arch arm64e <kernel>`：从 dSYM 取符号地址，与 slide 相加得实际地址。
- `lldb -c core.PID` / `lldb -o "kdp-remote <ip>"`：读 core 与远程内核调试。
- `log show --archive <dir> --info --debug --predicate '...'`：统一日志查询，证据主力。
- `zprint` / `vm_stat` / `sysctl vm.compressor_mode`：现场确认 zone 与压缩后端（离线镜像不可用，只能读结构）。
- `csrutil status` / `nvram -p` / `kmutil showloaded`：SIP、boot-args、kext 状态的现场快照。

最小脚本（只依赖 python3 标准库）：扫描 Mach-O 候选并按 `__TEXT.vmaddr` 反推 slide。

```python
import struct, sys
img = open(sys.argv[1], "rb").read()
MAGIC = b"\xcf\xfa\xed\xfe"
LINK = {0x01000007: 0xffffff8000200000, 0x0100000C: 0xfffffff007004000}
i, out = img.find(MAGIC), []
while i != -1:
    cpu, sub, ftype, ncmds = struct.unpack("<IIII", img[i+4:i+20])
    if cpu in LINK and ftype in (0x2, 0x6, 0xC, 0xB) and 0 < ncmds < 64:
        out.append((hex(i), hex(cpu), hex(ftype), "slide=" + hex((i - LINK[cpu]) & (2**64-1))))
    i = img.find(MAGIC, i + 1)
print(len(out))
for o in out[:20]:
    print(*o)
```

依赖：`python3`。要点是 `slide` 只在镜像基址恰好等于 Mach-O 头地址时成立；若头被换出或镜像被裁掉首页，要用 `__TEXT.vmaddr` 反推而不是假设头在基址。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `mac.pslist` 报结构字段错位 | dSYM 版本与 build 不匹配 | 用 `mac.info`/`mac.version` 的 `xnu-<版本>` 精确匹配 |
| `mac.info` 找不到内核 | 镜像是 core 或只截了用户态 | 先 `file`/`xxd` 判型，再决定是否继续 |
| slide 算出来是负数或巨大值 | 把链接基址当成了 x86_64，实际是 arm64e | 按 `cputype` 选链接基址（0x0100000C → arm64e） |
| `proc_maps` 区间存在但读不出内容 | 页被 compressor 压缩 | 标注不可恢复，或实现对应解压后端 |
| `strings` 几乎没有路径 | core 被压缩或镜像只含内核页 | 用 `lldb -c` 读 core；内核页改用 vnode 结构走 |
| `log show` 看不到参数 | `%{private}` 隐私标记 | 从内存原文或 sysdiagnose 其它文件补 |
| 进程数明显偏少 | `allproc` 被摘链或镜像不完整 | 用 `psaux` + `proc_zone` 扫描交叉 |
| 时间线跨了两次启动 | 镜像与 panic 日志不是同一次 boot | 比对 `boottime` 符号与 `Kernel slide`，不一致就别合并 |

- 验证：slide 加上 `__TEXT.vmaddr` 得到的地址处能读出 `CF FA ED FE`，才算 slide 正确。
- 验证：`mac.info` 报的 `Kernel Version` 与 dSYM 的 `xnu-<版本>` 完全一致，才算符号可用；近似版本不算。
- 验证：`mac.pslist` 与 `mac.psaux` 的 PID 集合差异，每一个都能用 `p_task->bsd_info` 回指解释，才算真隐藏。
- 验证：`mac.lsmod` 里的 kext 地址落在 `__TEXT_EXEC`/`__KEXT` 区间内，才算模块地址可信。
- 验证：`log show --archive` 能输出事件且时间单调，才算日志归档完整；只输出头部不算。

## 进阶方向

- 实现 WKdm/LZ4 的 compressor 解压：从 `c_segment`/`c_slot` 重建段表，验证解压后的页与 `vm_map` 区间长度一致。
- 量化 `proc_zone` 残留的可恢复率：在 VM 中反复创建/销毁进程后抓镜像，统计"已摘链但仍可重建"的 `proc` 比例。
- 对 `kmod_info` 做摘链检测实验：写一个只改链表的 kext，比较 `mac.lsmod`、`__kmod` 段、`kalloc` 扫描三种视图的召回。
- 研究 `sysent` hook 的检测阈值：把 `sy_call` 改到 `kalloc` 区，验证 `mac.check_trap_table` 的误报/漏报边界。
- 统一日志的内存重建：从 ring buffer 的 firehose 队列还原事件顺序，与磁盘 `tracev3` 做一致性对比。
- Apple Silicon 采集路径：验证 KDP 在 `kmutil configure-boot` 后的可用性，以及 VM 快照与物理镜像的差异面。
- fileset 内核缓存的 kext 依赖图：从 `LC_FILESET_ENTRY` 与 `OSKext` 的 `__kmod` 信息重建加载顺序，用于判断"哪个 kext 先被替换"。

## 参考来源

- XNU 内核源码（apple-oss-distributions/xnu）：https://github.com/apple-oss-distributions/xnu（访问于 2026-12-13）
- Apple 开源项目入口：https://opensource.apple.com/（访问于 2026-12-13）
- Volatility3 文档（mac 插件与符号要求）：https://volatility3.readthedocs.io/（访问于 2026-12-13）
- Volatility3 源码仓库：https://github.com/volatilityfoundation/volatility3（访问于 2026-12-13）
- Apple Platform Security 指南（SIP、Kext、启动安全）：https://support.apple.com/guide/security/welcome/web（访问于 2026-12-13）
- Apple Developer：Kernel Debug Kit 与 `kernel.dSYM`（需开发者账号，未附链接）
- macOS `log(1)`、`zprint(1)`、`vm_stat(1)` 手册页（随系统提供，未附链接）
- "Mac OS X Internals: A Systems Approach"（Amit Singh，2006，Mach/BSD 结构参考）
- "The Art of Memory Forensics"（Ligh 等，2014，内存对象遍历方法论）
