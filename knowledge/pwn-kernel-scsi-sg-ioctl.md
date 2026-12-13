---
title: "CTF Pwn - Linux SCSI 通用层：sg 驱动 ioctl 与 CDB 拷贝攻击面"
categories: ["pwn"]
topics:
  - "sg 驱动的 ioctl 命令集与数据结构"
  - "SCSI CDB 与 sense buffer 的拷贝长度"
  - "写时复制与分散聚集列表处理"
  - "伪造 SCSI 设备的复现环境"
signals:
  - "存在 /dev/sg0 或 /dev/sg1 且 CONFIG_CHR_DEV_SG=y"
  - "内核日志出现 scsi host 或 sg 驱动初始化行"
  - "可加载 scsi_debug 模块或使用 tcm_loop"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux SCSI 通用层：sg 驱动 ioctl 与 CDB 拷贝攻击面

> **适用版本**：Linux 2.6.30–6.x 的 drivers/scsi/sg.c，重点 4.14–6.1 LTS；scsi_debug 0.9x、tcm_loop、virtio-scsi
> **最后更新**：2026-12-10
> **覆盖**：sg 的 ioctl 命令集、sg_io_hdr 字段校验顺序、CDB 与 sense 拷贝长度、分散聚集页分配、sg_header 兼容层、伪造 SCSI 设备与提权链
> **参考**：Linux 内核 SCSI 子系统文档的 sg 章节、SCSI Primary Commands 标准、SCSI Block Commands 标准、sg3_utils 工具集手册、syzkaller 的 sg 描述符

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

先做四句判读：

- 题面是本地提权或容器逃逸，且能看到主设备号 21 的字符设备：直接锁定 SCSI 通用层。
- 给了 `vmlinux` 却没点名驱动：先在日志里找 `scsi host` 与 `sg` 初始化行。
- 根文件系统没有真实磁盘却挂着假设备：说明出题人用了 `scsi_debug` 或 `tcm_loop`。
- `uname -r` 落在 4.14–6.1 且 `CONFIG_CHR_DEV_SG=y`：攻击面在 `sg.c` 而不是块层的 scsi_ioctl。

- 看到 `/dev/sg0` 或 `/dev/sg1` 且 `CONFIG_CHR_DEV_SG=y`：说明字符设备通用层已编入内核，下一步查 `/proc/scsi/sg/devices` 与 `/proc/scsi/sg/version`，核对设备号、通道号与队列深度。
- 看到 `/sys/module/scsi_debug/parameters/`：说明出题人用内存盘造了一块可控设备，下一步 `cat dev_size_mb sector_size`，据此推算 `dxfer_len` 的可用上限与页对齐边界。
- 看到内核日志出现 `scsi host` 或 `sg 1.0.0` 初始化行：说明探测成功且 sg 已绑定，下一步 `dmesg | grep -iE "sg |scsi"` 找型号字符串与 `type` 字段。
- 看到能加载 `scsi_debug` 模块：说明可以自己造第二块设备做对照，下一步用 `dev_size_mb=64 sector_size=512` 起一块小盘，把崩溃限定在可控容量内。
- 看到 `tcm_loop` 或 `targetcli` 残留：说明设备由 target 侧伪造，下一步读 `/sys/kernel/config/target/loopback/*/tpgt_*/nexus` 找 LUN 布局与支持的 CDB 集。
- 看到 `/dev/bsg/*` 却没有 `/dev/sg*`：说明走的是 bsg 路径，下一步确认 `CONFIG_BLK_DEV_BSG`，两条路径的 `cmd_len` 校验点与队列模型并不相同。
- 看到 seccomp 放行 `ioctl` 但过滤命令号：说明仍可能打 `SG_IO`，下一步用 `strace -e trace=ioctl` 确认 `0x2285` 是否在白名单内。
- 看到进程持有 `CAP_SYS_RAWIO`：说明 `blk_verify_command()` 的命令白名单不再生效，下一步直接构造畸形 CDB，不必先找允许列表。
- 看到 `SG_IO` 返回 -1 且 `errno=EINVAL`：说明魔数或 `cmd_len` 已在内核入口被拒，下一步用 `pahole` 核对 `sg_io_hdr` 的字段偏移与填充。
- 看到 `/proc/scsi/sg/stat` 的 errors 持续增长：说明命令已抵达设备层，下一步转去 dump sense 缓冲，而不是继续调长度字段。
- 看到内核带 `CONFIG_SCSI_DEBUG=y` 且启动参数有 `scsi_debug.dev_size_mb`：说明设备在 boot 阶段就建好，下一步确认它是否抢占了 `sg0`，避免打错节点。
- 看到 `/proc/scsi/sg/version` 输出 30500 以上：说明 `sg_io_hdr` 全套语义可用，下一步按现代接口写 PoC，不要退回 `sg_header`。
- 看到 `dmesg` 里有 `scsi_debug` 版本串：说明假设备已加载，下一步换 `dev_size_mb` 重载，观察崩溃点是否随容量变化。
- 看到只有 `/dev/sda` 而没有任何 `/dev/sg*`：说明只有块层入口，下一步确认 `CONFIG_BLK_DEV_BSG` 与 `SCSI_IOCTL_SEND_COMMAND` 是否可达。

## 核心知识点

### 1. sg 接口：`/dev/sg*` 的 ioctl 命令集与 `sg_io_hdr` 字段校验顺序

- 入口是字符设备 `/dev/sg0..N`，主设备号 21，次设备号按探测顺序递增；`CONFIG_CHR_DEV_SG=y` 但没有节点时可用 `mknod /dev/sg0 c 21 0` 自建。
- 核心命令是 `SG_IO`（`0x2285`）：一次 syscall 同时交出 CDB、数据缓冲、sense 缓冲三块用户内存，是唯一能在一个入口同时控制"拷入长度"和"拷出长度"的接口。
- 版本探针 `SG_GET_VERSION_NUM`（`0x2282`）返回形如 `30500`，大于等于 30000 才保证 `sg_io_hdr` 语义存在，低于此值说明只有老 `sg_header`。
- 队列控制：`SG_SET_COMMAND_Q`（`0x2271`）/`SG_GET_COMMAND_Q`（`0x2270`）决定是否按 `pack_id` 排队，单次 PoC 通常关掉它降低时序噪音。
- 其余高频命令：`SG_SET_TIMEOUT`（`0x2201`）/`SG_GET_TIMEOUT`（`0x2202`）、`SG_SET_RESERVED_SIZE`（`0x2275`）/`SG_GET_RESERVED_SIZE`（`0x2276`）、`SG_SCSI_RESET`（`0x2284`）、`SG_NEXT_CMD_LEN`（`0x2283`）。
- `sg_io_hdr` 首字段 `interface_id` 必须等于字符 `'S'`（0x53），`get_sg_io_hdr()` 先拷头再判魔数，魔数不符直接 `-EINVAL`，根本走不到长度校验。
- 方向字段 `dxfer_direction` 取 `SG_DXFER_NONE`(-1)、`SG_DXFER_TO_DEV`(-2)、`SG_DXFER_FROM_DEV`(-3)、`SG_DXFER_TO_FROM_DEV`(-4)；-4 是"先写后读"语义，租给老接口，走 `sg_io_hdr` 时会被规范成 -3。
- 三根指针：`cmdp` 指向 CDB、`dxferp` 指向数据区或 `sg_iovec` 数组、`sbp` 指向 sense 区，长度分别由 `cmd_len`、`dxfer_len`、`mx_sb_len` 描述。
- 结构体在 32 位下 64 字节、64 位下 88 字节，中间有 `unsigned short iovec_count` 造成的填充；跨架构编译的 PoC 若手写偏移必然错位。
- 校验顺序固定：魔数 → `cmd_len` 上限 → 方向合法性 → `mx_sb_len` 裁剪 → 权限过滤 → `sg_build_indirect()` 建缓冲 → 提交 `blk_execute_rq()`。
- `SG_IO` 的返回值只是 syscall 结果，真正的 `status`/`host_status`/`driver_status`/`resid` 由内核回写进同一个结构体，必须回读结构而不是只看 errno。
- `resid` 表示未传输字节数，`dxfer_len - resid` 才是实际搬运量；当二者不等时，说明驱动在中间截断了拷贝，这是判断越界点的第一手证据。
- `SG_GET_RESERVED_SIZE`/`SG_SET_RESERVED_SIZE` 管的是驱动内部预留缓冲，与设备容量无关，调它不会让 `dxfer_len` 上限变大。
- `flags` 里的 `SG_FLAG_DIRECT_IO`、`SG_FLAG_LUN_INHIBIT`、`SG_FLAG_MMAP_IO` 会改变缓冲来源，`MMAP_IO` 直接引用 `sg_mmap()` 映射的页，绕过一次 `copy_from_user`。
- 非特权用户下的可用命令集由 `blk_verify_command()` 与设备写权限共同决定，通常只剩 INQUIRY、READ CAPACITY、TEST UNIT READY 一类只读命令。
- `SG_EMULATED_HOST`（`0x2203`）返回主机适配器是否被模拟，为真时说明底层是 `scsi_debug` 一类软件 HBA，这类环境里设备行为完全可控，最适合磨 PoC。
- ioctl 的 `errno` 区分度很高：`ENODEV` 表示设备已 detach、`ENXIO` 表示正在错误恢复、`EIO` 才是命令执行失败，按 errno 分类排查比读 sense 更快。
- `SG_GET_SCSI_ID`（`0x2277`）返回 `sg_scsi_id`，内含 `scsi_type`、`host_no`、`channel`、`scsi_id`、`lun`，用它定位设备比解析 `/proc` 文本更稳。
- 内核版的 `sg_io_hdr` 允许可选扩展（`get_sg_io_hdr()` 会按标志多拷一段），普通 PoC 必须让 `interface_id` 只取 `'S'`，否则多拷的那段会覆盖相邻字段。

### 2. CDB 与 sense：`cmd_len` 上限、`mx_sb_len` 与 `sg_scsi_ioctl` 的拷贝

- `sg` 侧 `MAX_COMMAND_SIZE` 固定为 16，`cmd_len` 大于 16 一律 `-EINVAL`；变长 CDB（如 32 字节的 READ/WRITE 变体）只能走 bsg 或 `SCSI_IOCTL_SEND_COMMAND`。
- `cmd_len` 为 0 且方向是 `TO_DEV` 时，老路径会退化成"整包当 CDB"的解释方式，这是最容易产生长度算术分歧的分支。
- CDB 的 `copy_from_user` 发生在 `sg_common_write()` 里，目标缓冲是 `scsi_cmnd->cmnd`，长度取自 `cmd_len`；任何在拷贝前修改 `cmd_len` 的竞态都会把拷贝长度放大。
- sense 缓冲在老 `sg_header` 里固定 16 字节，在现代 `sg_io_hdr` 里最长 96 字节（`SCSI_SENSE_BUFFERSIZE`），`mx_sb_len` 超过上限会被静默裁剪。
- 回写量由 `sb_len_wr` 记录，`mx_sb_len` 只是用户声明的容量；如果驱动按 `sb_len_wr` 而不是 `mx_sb_len` 做边界检查，超长 sense 就会写穿 `sbp`。
- 设备返回的 sense 长度由设备决定（`scsi_debug` 可控，真实盘常回 18 或 32 字节），伪造 target 时可以让它返回接近 96 字节的畸形 sense。
- `sg_scsi_ioctl()` 服务的是块设备上的 `SCSI_IOCTL_SEND_COMMAND`（`0x1b01`），入参是 `scsi_ioctl_command`：前 4 字节 `inlen`、次 4 字节 `outlen`，其后紧跟 CDB 与数据。
- 该结构里 `inlen` 同时被当作"CDB 加数据的总长"，`cmd_len` 由 `inlen` 截断到 16 得出，`outlen` 是回拷上限；两个字段都不是独立可信量，必须用 `min()` 与设备容量对齐。
- `SCSI_IOCTL_SEND_COMMAND` 在 32 位兼容层有 `compat_ioctl`，指针宽度变化会让 `inlen/outlen` 的解析出现一次额外截断，这是 32 位 rootfs 跑 64 位内核时的高发点。
- `SG_IO` 提交前会走 `blk_verify_command()`，它按 `blk_default_cmd_filter` 的白名单判定命令是否允许非特权用户发出；白名单只对块设备路径生效，字符设备路径另有 `sg_allow_access()`。
- 权限过滤的位置很关键：过滤在 CDB 拷贝之后、提交之前，所以即使在过滤阶段被拒，CDB 的拷贝副作用（例如越界读）已经发生。
- `scsi_cmnd` 的 `cmnd` 是 16 字节内联数组，`sense_buffer` 是指针字段；越界写 `cmnd` 会踩到同一 slab 内的其他 `scsi_cmnd`，而写穿 sense 影响的是堆上独立分配的缓冲。
- 命令超时由 `timeout` 字段控制（毫秒），设成 0 会退回默认值，设成极大值会把 `sg` 的排队结构长期占住，可用来放大 UAF 窗口。
- `cmd_len == 0` 的 `SG_IO` 被视为"空 CDB 请求"，不会拷贝 CDB，但 `blk_execute_rq()` 照样调用，是构造无 CDB 请求的冷门入口。
- sense 的首字节低 7 位是 response code：0x70 为当前错误、0x72 为 deferred error，伪造 target 时混用两者能让解析方的长度判断出错。
- `blk_verify_command()` 按 `scsi_command_size()` 取命令长度，opcode 落在 0x7f/0xa3 这类变长区间时长度还要从 CDB 自身再读一次，形成二次解析分歧。
- `mx_sb_len == 0` 表示"不要 sense"，驱动跳过回写，但这只跳过回写动作，越界写发生在回写之前的缓冲填充阶段。

### 3. 分散聚集：`sg_iovec` 数组与 `sg_build_indirect`/`sg_build_sgat` 的页分配

- 当 `iovec_count > 0` 时，`dxferp` 不再指向平坦缓冲，而是指向 `struct sg_iovec { void *iov_base; size_t iov_len; }` 数组，元素个数由 `iovec_count` 给出。
- `sg_iovec` 是 sg 私有的，和内核 `struct iovec` 不通用；混用会导致 `iov_len` 被当作指针解释，立刻在 `sg_build_sgat()` 里崩掉。
- `sg_build_sgat()` 负责把用户 iovec 数组拷进内核并做第一轮合法性校验：元素个数上限、每项 `iov_len` 是否超过剩余总长、总长是否溢出 `unsigned int`。
- `sg_build_indirect()` 负责真正分配页：按 `dxfer_len` 向上取整到页，用 `alloc_pages()` 拿到高阶页再拆散，必要时退回逐页 `alloc_page()`。
- 两条函数的分工是"先算尺寸再分配"，尺寸计算里的加一、取整、对 `PAGE_SIZE` 的除法是历史上最常见的整数溢出点。
- 分配失败时的清理路径要逐页释放，`sg_build_indirect()` 的 `k` 计数若在错误分支里少减一次，就会留下页泄漏或重复释放。
- `SG_DXFER_TO_FROM_DEV` 的写后读语义相当于一次写时复制窗口：`dxferp` 先被拷进内核缓冲，命令执行后整块再拷回用户态，两次拷贝的长度必须一致。
- 这个窗口里如果设备侧修改了 `dxfer_len`（例如 `scsi_debug` 的短读返回），回拷长度会按"请求长度"而不是"实际长度"计算，多出来的部分就是信息泄露。
- `sg_write()` 与 `SG_IO` 是两条不同的路径：前者是老 `write(2)` 包接口，首部按 `sg_header` 解析；后者是 ioctl，首部按 `sg_io_hdr` 解析。
- 老 `sg_header` 的 `pack_len` 是整包长度（头 + CDB + 数据），`reply_len` 是后续 `read()` 允许回读的上限，两者都由用户自己填，驱动只做 `min()` 与容量比对。
- 现代内核在 `write()` 入口会看首 4 字节：若 `interface_id == 'S'` 则把这块内存按 `sg_io_hdr` 解释并转交 `sg_new_write()`，否则按 `sg_header` 走兼容分支。
- 这条双路径意味着同一个 `write()` 可以喂进两种布局，而两条分支对 `cmd_len`/`dxfer_len` 的来源不同（一个取头部字段，一个取 `pack_len` 减头长），混淆两者是 PoC 第一步就要排除的坑。
- `sg_build_sgat()` 在多段 iovec 时会按物理页建立分散聚集表，段数上限受 `sg_max_sgat_entries` 一类模块参数限制，超限返回 `-ENOMEM` 而不是截断。
- `mmap()` 路径（`SG_FLAG_MMAP_IO` + `sg_mmap()`）把预留缓冲直接映射给用户，省掉一次拷贝，但页引用计数与 `SG_SET_RESERVED_SIZE` 的调用顺序强相关，顺序反了会拿到陈旧映射。
- `sg_build_sgat()` 的段数上限取自模块参数与内部宏，超限直接 `-ENOMEM`，堆喷 `iovec_count` 之前要先确认这个上限，否则只是白填。
- `sg_build_indirect()` 在大块请求时会退化为逐页分配并手工串链表，链表挂在 `sg_scatter_hold` 上，越界写它等于控制后续释放顺序。
- `SG_FLAG_MMAP_IO` 与 `iovec_count > 0` 互斥，同时置位时内核只认前者，`iovec` 数组被静默忽略，表现为"数据没动但也没报错"。

### 4. 兼容层：老 `sg_header`（`pack_len`/`reply_len`）与 `SCSI_IOCTL_SEND_COMMAND` 的 `inlen`/`outlen`

- `sg_header` 的字段是 `pack_len`、`reply_len`、`pack_id`、`result`、位域 `twelve_byte`、`target_status`、`sense_buffer[16]`；总长固定 40 字节左右，随架构与位域打包略有差异。
- `pack_len` 语义是"整包字节数"，驱动用它判断后面还有多少 CDB 与数据；填小了会截断 CDB，填大了会把栈上或堆上的相邻数据当成 CDB 一起拷。
- `reply_len` 只在 `read()` 时生效，表示用户希望回收多少字节；驱动按 `min(reply_len, 实际数据长, 预留缓冲长)` 决定回拷量。
- `twelve_byte` 位域是老的 12 字节 CDB 与 10 字节 CDB 的切换开关，现代代码基本忽略它，但老内核分支仍会用它决定 `cmd_len`。
- `result` 字段在老接口里同时承载 SCSI status 与驱动状态，位域布局与 `sg_io_hdr` 的 `status`/`host_status`/`driver_status` 三分量完全不同，迁移 PoC 时不能直接搬。
- `SCSI_IOCTL_SEND_COMMAND` 的 `scsi_ioctl_command` 只有两个长度字段：`inlen` 表示"CDB + 待写入数据"的总字节，`outlen` 表示"期望读回"的字节数。
- `inlen` 小于 CDB 最小长度（6）时命令被拒；`inlen` 在 6 到 16 之间时，整段都被当作 CDB；超过 16 时，前 16 字节是 CDB，其余是写数据。
- `outlen` 的回拷走 `copy_to_user`，目标缓冲由调用方在结构体之后自备；`outlen` 大于实际数据量时，内核只回实际量，剩余部分保留用户原值，这常被误判成"泄露成功"。
- 老接口的 16 字节 sense 用 `sg_header.sense_buffer` 内联存放，没有 `mx_sb_len` 概念，所以兼容层天然不存在 sense 溢出的写入面，溢出只出现在数据区。
- `SCSI_IOCTL_SEND_COMMAND` 只挂在块设备节点上（如 `/dev/sda`），需要写权限；`/dev/sg*` 上发同一命令会返回 `-ENOTTY`，这是区分两条栈的最快方法。
- 兼容层的 `compat_ioctl` 会把 32 位结构翻译成 64 位，`size_t` 与指针字段各宽 4 字节，翻译函数若按固定偏移拷贝，长度字段就会与 CDB 错位。
- 老接口的排队深度只有 1（同步阻塞），现代 `SG_IO` 支持多请求并发，同样的畸形容错在老接口上更难触发，但一旦触发就是确定性崩溃。
- 老 `sg_header` 在 `write()` 成功后必须再 `read()` 取回结果，只写不读会让请求槽位一直占着，多线程下很快把队列耗尽。
- `SCSI_IOCTL_SEND_COMMAND` 的 `inlen` 为 0 时被当成"无 CDB"直接 `-EINVAL`；`inlen` 略大于真实 CDB 长度时，多出的字节会被当作写数据送给设备，形成可控短写。
- 兼容层的 `result` 位域布局由编译器决定，同一份 PoC 在 gcc 与 clang 下解析出的 `status` 可能不同，跨编译器复现前先打印原始字节。

### 5. 复现环境：`modprobe scsi_debug`、`tcm_loop` + `targetcli`、QEMU `virtio-scsi`

- 最快路径是 `scsi_debug`：`modprobe scsi_debug dev_size_mb=64 sector_size=512`，模块在内存里造一块 RAM 盘，容量、扇区大小、厂商串全可控。
- `scsi_debug` 常用参数：`dev_size_mb`（容量）、`sector_size`（512/4096）、`add_host`（多控制器）、`max_luns`、`delay`（注入超时）、`opts`（错误注入位掩码）。
- 加载后确认三件事：`/dev/sg0` 是否出现、`/proc/scsi/sg/devices` 里是否列出、`dmesg` 是否打印 `scsi_debug: ...` 初始化行。
- 需要畸形响应时用 `tcm_loop` + `targetcli`：先在 `/backstores/fileio` 建一个 file-backed LUN，再用 `loopback` 导出成 SCSI 设备，响应内容由 fileio 后端决定。
- `targetcli` 的 `/loopback/<wwn>/tpgt_1/lun/lun_0` 下可以改 `unmap`、`emulate_tpu`、`emulate_3pc` 等属性，这些开关直接决定哪些 CDB 会被 target 层伪造应答。
- QEMU 路线最贴近真实：`-device virtio-scsi-pci -device scsi-hd,drive=d0` 挂一块镜像盘，`-device scsi-generic` 还能把宿主 `/dev/sgX` 直通进来。
- 容器里复现要额外透传设备：`--device /dev/sg0` 加 `--cap-add SYS_RAWIO`，否则 `SG_IO` 会在权限过滤处被拒，看起来像"内核没有这个 bug"。
- 想测 UAF 时序就把 `delay` 调到 1000 毫秒以上，并用多线程在 `SG_IO` 阻塞期间对同一 fd 做 `close()`，这是最容易复现的竞态模型。
- 崩溃现场用 `qemu -s -S` 起 gdb stub，`vmlinux` 加 `nokaslr` 保证符号地址稳定，否则 `sg_ioctl` 的断点会漂。
- 复现环境要固定三件东西：内核版本、`scsi_debug` 参数、sg 模块参数（`sg_max_dev_sz` 一类），三者任一变动都会让长度边界漂移。
- `scsi_debug` 的 `opts` 是错误注入位掩码，可按位打开介质错误、非法命令、超时，用它把"设备报错"与"驱动处理错误"两条路径分开验证。
- 每次 `rmmod` 再 `modprobe scsi_debug` 都会重新分配 sg 次设备号，脚本必须在重载后重新扫描 `/dev/sg*`，不能写死 `sg0`。
- `targetcli` 的 `loopback` 后端依赖 `tcm_loop`，`lsmod | grep tcm_loop` 为空时先 `modprobe tcm_loop`，否则 `loopback` 目录根本建不出来。
- QEMU 里用 `-device scsi-generic` 直通宿主 `/dev/sgX` 时，guest 的 `SG_IO` 会被 QEMU 用户态 SCSI 层再解析一遍，长度语义与裸机不同。
- 复现脚本要钉住 `sector_size`：512 与 4096 会改变 `dxfer_len` 到块数的换算，进而移动越界点相对页边界的位置。

### 6. 利用：越界写覆盖相邻 `sg_device`/`scsi_cmnd`、UAF 后占位、经 sg 拿任意读写后提权

- 第一层目标是越界写：让 `cmd_len` 或 `pack_len` 超出预期，把 CDB 拷贝写成对相邻堆对象的覆盖，最理想的目标是同一个 slab 里的 `scsi_cmnd`。
- 覆盖 `scsi_cmnd` 的价值在于它的 `cmnd`、`sense_buffer`、`request` 指针都可被后续命令复用，改掉指针就等于把下一次 DMA 的方向对准任意地址。
- 第二层目标是 UAF：`close()` 释放 `sg_device`/`sg_fd` 后仍有 in-flight 请求引用它，`sg_remove_sfp_usercontext()` 的延迟释放窗口就是可利用区间。
- 占位策略按对象大小选：`sg_device` 偏大，用 `msg_msg`、`pipe_buffer`、`setxattr` 一类可控堆喷；`scsi_cmnd` 走 `kmem_cache`，需要同 cache 的对象才能稳定占位。
- 拿到可控指针后优先做"读"：通过 `dxferp` 指向目标地址 + `SG_DXFER_FROM_DEV` 把内核内存拷回用户态，先泄 `task_struct` 或 `modprobe_path` 确认可读性。
- 再升级成"写"：`SG_DXFER_TO_DEV` 加同一个 `dxferp` 就能把用户数据写进内核地址，前提是指针字段已可控且没有被 `access_ok` 拦下。
- `access_ok()` 只校验用户地址范围，走 `sg_iovec` 时校验发生在 `sg_build_sgat()`，若某分支漏掉这一跳，内核地址就能被当作 `iov_base` 传入。
- 提权落点按内核配置排序：可写 `modprobe_path` 最简单，其次 `core_pattern`、`poweroff_cmd`，KPTI 下再考虑 `pipe_buffer` 的 `ops` 或页表项。
- 关掉 SMAP/SMEP 的题目可以直接 `ret2usr`，但现代 LTS 默认开启，只能走数据面改写而不是控制流劫持。
- `CONFIG_STATIC_USERMODEHELPER` 打开时 `modprobe_path` 失效，要改 `core_pattern` 或用 `usermodehelper` 的 `argv[0]` 路径。
- 收尾要恢复现场：把被改写的指针与原值写回，避免 `sg` 在进程退出时 `sg_remove()` 遍历损坏链表触发 panic，导致 flag 还没读就崩。
- 若只能拿到有限读写，优先读 `init_cred` 或当前 `task_struct->cred`，用 `commit_creds(prepare_kernel_cred(0))` 的等价数据改写完成提权，比硬打 ROP 稳定。
- 越界写优先打 `scsi_cmnd` 里 `cmnd` 之后的字段而不是回头改 `cmd_len`，前者一次覆盖就能让后续每个请求都带上被篡改的 CDB。
- `sg_device` 的 `sfp_list` 是链表头，改写它可以把后续 `open()` 引导到攻击者控制的内存，代价是先要有一次可控写。
- 用 `SG_GET_RESERVED_SIZE` 配合 `mmap` 得到的页在 `close()` 后可能仍被映射，这条路能绕过 slab 分配直接读已释放页。
- 提权后不要立刻 `execve`，先把 `modprobe_path` 之类的字符串还原再触发下一跳，否则二次 helper 调用会拿被改坏的路径去解析。
- 现代内核上 `prepare_kernel_cred` 未必可取，更稳的落点是改写当前 `cred` 的 `uid`/`cap_*` 字段，前提是已经泄出 `task_struct` 地址。

## 攻击链与解题流程

整体链路是"确认入口 → 定位长度来源 → 造可控设备 → 用长度算术把拷贝推出边界 → 把越界或 UAF 转成任意读写 → 改数据面提权"。每一步都要能独立复现，否则失败时无法判断是环境问题还是漏洞没打中。

### Step 1：确认 sg 环境与内核版本

**目的**：判断目标上是否存在可用的 SCSI 通用层入口，并区分字符层 `sg.c` 与块层 `scsi_ioctl.c` 两条栈。
**命令**：
    ls -l /dev/sg* /dev/bsg/* 2>/dev/null; cat /proc/scsi/sg/version; uname -r; zcat /proc/config.gz | grep -E "CHR_DEV_SG|SCSI_DEBUG|BLK_DEV_BSG"
**失败分支**：没有 `/dev/sg*` 时先看 `CONFIG_CHR_DEV_SG`，是 `=m` 就 `modprobe sg`，是 `=y` 就 `mknod /dev/sg0 c 21 0`；`/proc/scsi/sg` 整个不存在说明通用层没编入，改走块设备 `SG_IO` 或 `/dev/bsg/*`。

### Step 2：定位长度字段的可信边界

**目的**：找出内核从哪个字段取拷贝长度，确认它是被 `min()` 约束、被设备容量约束，还是完全由用户控制。
**命令**：`grep -n "cmd_len\|pack_len\|mx_sb_len\|dxfer_len" drivers/scsi/sg.c`，再对照 `sg_common_write()` 与 `sg_build_indirect()` 的调用点。
**失败分支**：源码不可得时用 `pahole -C sg_io_hdr vmlinux` 核对结构体布局，用 `bpftrace -e 'kprobe:sg_build_indirect {printf("%d\n", arg1)}'` 抓实际传入的长度，反推校验点。

### Step 3：搭出可控的伪造设备

**目的**：让每次 `SG_IO` 的返回值、sense 内容、传输字节数都可预期，把变量收敛到只剩长度算术。
**命令**：`modprobe scsi_debug dev_size_mb=64 sector_size=512 delay=0`，再用 `sg_inq /dev/sg0` 确认设备在线；需要畸形应答时换 `targetcli` + `tcm_loop`。
**失败分支**：`scsi_debug` 加载失败说明内核没编该模块，退回 QEMU `virtio-scsi` 起整机；`/dev/sg*` 不出现则手动 `mknod`，并用 `/proc/scsi/sg/devices` 核对设备号。

### Step 4：写最小 PoC 把拷贝推出边界

**目的**：用最小代码触发出越界读或越界写，先拿到可控的崩溃现场，再谈利用。
**命令**：`gcc -O0 -static poc.c -o poc && ./poc`，配 `dmesg -w` 与 `qemu -s -S` 的 gdb stub 观察 `scsi_cmnd` 与 slab 状态。
**失败分支**：命令被 `-EINVAL` 拒掉时逐项回退字段（先魔数、再 `cmd_len`、再方向），被 `-EPERM` 拒掉时补 `CAP_SYS_RAWIO` 或改用白名单内命令；不崩但 `resid` 异常说明长度被容量裁剪，改用 `sg_iovec` 多段喂。

### Step 5：把原语升级成提权并稳定复现

**目的**：把越界写或 UAF 转成可重复的任意读写，改数据面完成提权，并保证退出时不触发 panic。
**命令**：`cat /proc/kallsyms | grep -E "modprobe_path|core_pattern|init_cred"` 定位落点，PoC 里按"读 → 校验 → 写 → 恢复"四段组织。
**失败分支**：`modprobe_path` 不可写时看 `CONFIG_STATIC_USERMODEHELPER`，改打 `core_pattern`；堆喷占位不稳就按对象大小换喷料；退出即 panic 说明链表已被写坏，需要在收尾阶段还原被覆盖的指针。

## 常见变体与绕过

- **变长 CDB 绕过 16 字节上限**：把 32 字节 CDB 拆到 bsg 或 `SCSI_IOCTL_SEND_COMMAND`，走另一条长度校验链；判据是 `/dev/bsg/*` 存在且 `cmd_len` 在 sg 侧始终被截到 16。
- **sense 回写溢出**：伪造 target 返回接近 96 字节的畸形 sense，由 `sb_len_wr` 而非 `mx_sb_len` 决定回拷量；判据是 `sb_len_wr` 大于用户传入的 `mx_sb_len`。
- **iovec 段数溢出**：把 `iovec_count` 填到 `unsigned short` 边界，让内核的 `iovec_count * sizeof(sg_iovec)` 在 32 位乘法里回绕；判据是 `iovec_count` 接近 65535 且 `dxfer_len` 很小。
- **`sg_header` 与 `sg_io_hdr` 混喂**：同一个 `write()` 首 4 字节伪造 `'S'` 强制走现代分支，但结构体按老布局排布；判据是 `cmd_len` 解析出荒谬值而 `pack_len` 看起来正常。
- **写后读窗口泄露**：用 `SG_DXFER_TO_FROM_DEV` 让设备短读，回拷仍按请求长度执行，把内核缓冲尾部带出；判据是回读数据在 `resid` 之后仍有非零填充。
- **UAF 竞态占位**：在 `SG_IO` 阻塞期间 `close()` 同 fd，再用同尺寸对象喷回 `sg_device`；判据是 `dmesg` 出现 `sg_remove` 相关 UAF 报告而进程未立刻死。
- **兼容层指针截断**：32 位进程在 64 位内核上发 `SG_IO`，`compat_ioctl` 按窄指针翻译导致 `dxferp` 高 32 位丢失；判据是高地址映射在 32 位 PoC 里必然失败、换 64 位则成功。
- **权限过滤顺序绕过**：把危险命令塞进 `dxfer_len` 尾部，让过滤只看前 16 字节 CDB；判据是 `blk_verify_command()` 放行但设备收到的 CDB 与预期不符。

## 工具与脚本模板

- `sg3_utils` 的 `sg_inq`/`sg_raw`/`sg_vpd`：直接发任意 CDB，`sg_raw -b <hex> /dev/sg0` 是最快的探针，用来确认设备接受哪些命令。
- `sg_scan -i` / `sg_map -i`：把 `/dev/sgN` 与 `/dev/sdX`、`/dev/bsg/*` 对应起来，避免打错节点。
- `modprobe scsi_debug dev_size_mb=64 sector_size=512 delay=1000`：造可控容量与可控超时的内存盘，`delay` 是放大竞态窗口的关键参数。
- `targetcli` + `tcm_loop`：`/backstores/fileio` 建 LUN 再 `loopback` 导出，改 `emulate_*` 属性就能伪造畸形应答。
- `qemu-system-x86_64 -s -S -kernel bzImage -append "nokaslr"`：整机复现，配合 gdb stub 在 `sg_ioctl` 下断点。
- `pahole -C sg_io_hdr vmlinux`：确认目标内核的结构体字段偏移与填充，跨架构写 PoC 前必做。
- `bpftrace -e 'kprobe:sg_build_indirect {printf("len=%d\n", arg1)}'`：抓实际分配尺寸，验证长度算术在哪一步被裁剪。
- `cat /proc/scsi/sg/devices /proc/scsi/sg/stat`：运行时核对队列深度、错误计数与在途请求数。
- `strace -e trace=ioctl,openat ./poc`：确认 `0x2285` 是否被 seccomp 放行、`open()` 是否拿到预期节点。
- `crash` 或 `drgn` 加载 `vmlinux` 与 `vmcore`：崩溃后直接看 `scsi_cmnd`、`sg_device` 的链表是否已被写坏。
- `sg_reset -d /dev/sg0`：UAF 之后强制复位设备，观察 `sg_remove` 与延迟释放路径是否被触发。
- `perf probe -x vmlinux sg_common_write`：在符号级下探针，统计不同 `cmd_len` 的调用分布，快速定位长度边界。

```c
struct sg_io_hdr h = {0};
unsigned char cdb[16] = {0x12, 0, 0, 0, 36, 0};   /* INQUIRY */
unsigned char sb[96] = {0}, buf[36] = {0};
h.interface_id = 'S';
h.dxfer_direction = SG_DXFER_FROM_DEV;
h.cmd_len = 6; h.mx_sb_len = sizeof(sb);
h.dxfer_len = sizeof(buf); h.dxferp = buf;
h.cmdp = cdb; h.sbp = sb; h.timeout = 2000;
int fd = open("/dev/sg0", O_RDWR);
ioctl(fd, SG_IO, &h);
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `SG_IO` 返回 -1/`EINVAL`，`interface_id` 明明填了 `'S'` | `sg_io_hdr` 在 32/64 位下布局不同，内核只拷到部分字段 | 用固定 64 位布局定义结构体，`interface_id` 放首位，先用 `SG_GET_VERSION_NUM` 验通路 |
| `cmd_len` 改成 32 仍被拒 | sg 侧 `MAX_COMMAND_SIZE` 是 16，变长 CDB 不走这条链 | 32 字节 CDB 改走 bsg 或 `SCSI_IOCTL_SEND_COMMAND` |
| `mx_sb_len` 写很大但只回 16 字节 | 老 `sg_header` 的 `sense_buffer` 是内联 16 字节定长 | 改用 `sg_io_hdr.sbp` 且 `mx_sb_len` 不超过 96 |
| 非 root 发 `SG_IO` 得到 `EPERM` | `blk_verify_command()` 只放行 INQUIRY 一类白名单命令 | 先发白名单内命令探路，或确认容器是否给了 `CAP_SYS_RAWIO` |
| `modprobe scsi_debug` 后没有 `/dev/sg*` | 只创建了块设备 `/dev/sdX`，字符节点依赖 udev 规则 | 手动 `mknod /dev/sg0 c 21 0`，再用 `/proc/scsi/sg/devices` 核对 |
| 改了 `dev_size_mb` 但 `SG_GET_RESERVED_SIZE` 不变 | 预留缓冲由 `SG_SET_RESERVED_SIZE` 控制，与设备容量无关 | 先 `SG_SET_RESERVED_SIZE` 再回读校验，别拿容量当缓冲上限 |

- 验证：用 `/proc/scsi/sg/devices` 与 `dmesg` 交叉核对设备号、通道号、LUN，确认 PoC 打的是自己造的那块设备。
- 验证：先 `SG_GET_VERSION_NUM` 拿到大于 30000 的版本号，再用一条 INQUIRY 确认 `status == 0` 且 `sb_len_wr == 0`。
- 验证：`dxfer_len - resid` 必须等于预期传输量，不等就说明内核在中间截断，长度算术还没打到位。
- 验证：`dmesg` 里区分 `sense` 非零（命令到设备但失败）与 `host_status` 非零（主机适配器层拒绝），两者的修法完全不同。
- 验证：在 `scsi_debug` 上稳定复现后，换 `tcm_loop` 再跑一遍；只在一台设备上崩说明依赖了设备特性而不是内核缺陷。

## 进阶方向

- `bsg` 与 `sg` 双栈对照：同一条 CDB 在 `bsg_ioctl()` 与 `sg_ioctl()` 里的长度校验点差在哪，能否用一边的缺陷补另一边的盲区。
- 32 位兼容层的翻译细节：`compat_ioctl` 对 `sg_io_hdr` 与 `scsi_ioctl_command` 的字段重排是否引入新的截断面。
- `sg_mmap()` 与 `SG_SET_RESERVED_SIZE` 的先后顺序对页引用计数的影响，是否存在映射到已释放页的窗口。
- `sg_build_indirect()` 的错误清理路径：逐页释放的计数器在部分失败时是否可能重复释放。
- 用 `tcm_loop` + `targetcli` 系统性注入畸形 `REPORT LUNS`、`READ CAPACITY(16)` 应答，测 `sg_read()` 的解析边界。
- 容器与沙箱场景下 `/dev/sg*` 的暴露方式（`--device`、`device_cgroup`、seccomp）如何缩小可用命令集。
- 6.x 内核里 sg 迁到引用计数模型后，`detaching` 标志与延迟释放的竞态窗口相对 4.x 的变化。
- `SG_NEXT_CMD_LEN`（`0x2283`）为下一条 `write()` 预置 CDB 长度，这个一次性状态在并发 `write()` 下会不会被别的线程抢走。

## 参考来源

- Linux 内核 SCSI 子系统文档中的 sg 驱动章节
- SCSI Primary Commands 标准（SPC）中 CDB 与 sense data 的定义
- SCSI Block Commands 标准（SBC）中 READ/WRITE 变体与传输长度字段
- sg3_utils 用户态工具集手册（sg_raw、sg_inq、sg_vpd 的参数语义）
- syzkaller 的 SCSI generic 描述符与复现器用法
- Linux 内核 `drivers/scsi/sg.c` 与 `block/scsi_ioctl.c` 源码
