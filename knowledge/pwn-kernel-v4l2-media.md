---
title: "CTF Pwn - Linux V4L2/Media：视频设备 ioctl 与缓冲区对象"
categories: ["pwn"]
topics:
  - "V4L2 ioctl 命令与 videobuf2 队列"
  - "vivid/vim2m 虚拟设备复现"
  - "缓冲区 mmap 与 DMA-BUF 导出"
  - "media controller 拓扑与子设备 ioctl"
signals:
  - "存在 /dev/video0 或 CONFIG_VIDEO_VIVID=m"
  - "/dev/media0 可打开，或 ioctl VIDIOC_QUERYCAP 有响应"
  - "内核日志出现 vivid 或 vim2m 驱动初始化"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux V4L2/Media：视频设备 ioctl 与缓冲区对象

> **适用版本**：Linux 5.10–6.6 主线与 5.15/6.1 LTS；videobuf2 自 3.3 起为 V4L2 默认缓冲区框架，vivid/vim2m/vicodec 随内核树发布
> **最后更新**：2026-12-10
> **覆盖**：V4L2 ioctl 命令编码与 video_device 分发、vb2_queue 与 buffer/plane 分配、vivid/vim2m/vicodec 复现、mmap 与 DMA-BUF 导出、media controller 拓扑与子设备 ctrl、越界写与 UAF 收尾
> **参考**：Linux 内核 V4L2 子系统文档、videobuf2 框架设计文档、Media Controller API 文档、v4l-utils 工具集、syzkaller v4l2 描述器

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

先看主设备号与节点形态，再判断该走 vb2 队列线还是 media controller 线：

- 判读句一：主设备号 81 是 video4linux 全家桶（video/media/radio/vbi/swradio），出现它就意味着攻击面在 `unlocked_ioctl` 而不是 `read`/`write`。
- 判读句二：`/dev/video*` 的 `fops` 由 `video_device` 注册时决定，同一驱动常同时挂 capture 与 output 两个节点，两边参数校验往往不共用。
- 判读句三：`vivid` 与 `vim2m` 是内核自带纯软件驱动，任何"目标有 video 节点"的题都能在本地拉起等价环境，没有硬件不是理由。
- 判读句四：`vb2` 把每个 buffer 的元数据放进 `vb2_buffer`，真正的页由 `mem_ops` 分配；越界写元数据比越界写页更容易换成控制流。
- 判读句五：如果只有 `/dev/media*` 没有 `/dev/video*`，题目考的是拓扑与子设备转发，不是队列解析。

看到 `/dev/video0` 存在且 `VIDIOC_QUERYCAP` 返回的 `driver` 字段为 `vivid`，说明靶场是内核自带虚拟驱动，下一步用同版本内核 `modprobe vivid` 复现并在 `vidioc_*` 上下断点。

看到 `/dev/media0` 可打开但 `/dev/video*` 缺失，说明题目只暴露 media controller，下一步用 `MEDIA_IOC_ENUM_ENTITIES` 列出 entity 与 pad，找带 `MEDIA_ENT_FL_DEFAULT` 的子设备。

看到 `dmesg` 里出现 `vb2` 相关 `WARNING` 或 `list_del corruption`，说明队列链表已被写坏，下一步用 `slub_debug=FZPU` 复跑并抓 `RIP` 落在哪个 `vb2_*` 函数。

看到内核配置里 `CONFIG_VIDEO_VIVID=m` 而 `CONFIG_VIDEO_DEV` 未开，说明虚拟驱动编不进去，下一步改用 `vim2m`（`CONFIG_VIDEO_MEM2MEM_DEINTERLACE`）或题目附件里自带的最小 vb2 驱动。

看到 `ls -l /dev/video0` 是 `crw-rw---- root video`，说明非 root 需在 `video` 组，下一步确认题目 shell 的组身份，决定是先本地提权还是直接打内核。

一次性枚举：

    v4l2-ctl --list-devices; media-ctl -p -d /dev/media0; cat /sys/class/video4linux/*/name

## 核心知识点

### 1. 设备节点与 ioctl 命令编码

V4L2 全部入口都是 `ioctl`，命令号由 `_IOC(dir, type, nr, size)` 生成，type 固定 `'V'`（0x56）。低 8 位 nr，次 8 位 type，再上 14 位 size，最高 2 位方向，记住编码规则就能在缺头文件时反推结构体大小。

| 命令 | 数值 | 说明 |
| --- | --- | --- |
| `VIDIOC_QUERYCAP` | `0x80685600` | 只读，size 0x68，返回 driver/card/device_caps |
| `VIDIOC_REQBUFS` | `0xc0145608` | 读写，size 0x14，申请 count 个 buffer |
| `VIDIOC_QUERYBUF` | `0xc0585609` | 读写，size 0x58，取 m.offset 与 length |
| `VIDIOC_S_FMT` | `0xc0d05605` | 读写，size 0xd0，设置 pixelformat 与 num_planes |
| `VIDIOC_QBUF` / `DQBUF` | `0xc058560f` / `0xc0585611` | 入队/出队，size 同为 0x58 |
| `VIDIOC_EXPBUF` | `0xc0405610` | 把 plane 导出成 dma-buf fd |
| `VIDIOC_STREAMON` | `0x40045612` | 写，size 4，启动队列 |

分发路径是 `v4l2_fops.unlocked_ioctl = video_ioctl2` → `video_usercopy`：按 size 把用户指针拷进内核缓冲，查 `v4l2_ioctls[]` 表，命中后调 `video_device->ioctl_ops` 里对应的 `vidioc_*` 回调。老驱动仍可能实现 `.ioctl` 直接拿 `unsigned long arg` 自己 `copy_from_user`，是校验缺失重灾区。

关键陷阱是"结构体已拷贝、指针字段没拷贝"：`v4l2_ext_controls.controls`、`v4l2_format` 内的指针、`v4l2_framebuffer.base` 仍是用户地址，回调里必须二次 `get_user`。审计时优先看这些二次解引用处有没有长度校验。

### 2. vb2 队列与 buffer/plane 分配

`vb2_queue` 是队列描述符，驱动 probe 时填好并 `vb2_queue_init`。审计只看四个字段：

- `io_modes`：`VB2_MMAP`/`VB2_USERPTR`/`VB2_DMABUF` 位掩码，决定用户能走哪条内存路径。
- `buf_struct_size`：驱动私有 buffer 结构体大小，`vb2_core_reqbufs` 按它 `kzalloc`，错填即踩坏堆。
- `ops`：`vb2_ops`，含 `queue_setup`/`buf_prepare`/`buf_queue`/`start_streaming`/`stop_streaming`。
- `mem_ops`：`vb2_mem_ops`，决定页从哪来、`mmap` 怎么映射、`get_dmabuf` 怎么导出。

`VIDIOC_REQBUFS` 走 `vb2_core_reqbufs` → `__vb2_queue_alloc(count, memory, num_planes)`，对每个 buffer 的每个 plane 调一次 `mem_ops->alloc`，三种实现的差异决定利用路线：

- `vb2_vmalloc`：`vmalloc_user`，用户 `mmap` 后与内核同一份页，UAF 占位最容易命中。
- `vb2_dma_sg`：`dma_map_sgtable`，plane 内存 `sg_table`，物理可不连续，`mmap` 时按页重映射。
- `vb2_dma_contig`：`dma_alloc_coherent`，物理连续，老 SoC 驱动常见。

`vb2_buffer` 里 `num_planes`、`planes[VB2_MAX_PLANES]`（`VB2_MAX_PLANES = 8`）、`queued_entry`、`done_entry` 依次排布；`vb2_plane` 里 `length`、`bytesused`、`m.offset`、`data_offset` 是用户能间接影响的部分。

校验点集中在三处：

- `__verify_planes_array`：检查 `num_planes` 不超过数组容量，是唯一的结构性防线。
- `__fill_v4l2_buffer`：把内核 plane 状态拷回用户，`length` 从这里泄露。
- `vb2_core_qbuf`：要求状态为 `VB2_BUF_STATE_DEQUEUED`，重复入队即报错。

驱动若在 `queue_setup` 里按用户给的 `num_planes` 分配、却在别处按常量 1 拷贝，就会在 `planes[]` 边界外留下写窗口。

### 3. 复现设备 vivid / vim2m / vicodec

`vivid` 是内核自带虚拟视频驱动，所有行为可在模块参数里改，加载即得到完全可控的 capture/output/m2m 队列：

- 参数在 `/sys/module/vivid/parameters/`，`n_devs` 控制实例数，`node_types` 是每种节点的数量数组，`video_nr`/`vbi_nr` 指定起始次设备号。
- 默认生成 capture、output、m2m、vbi、radio、swradio、sdr 多类节点，同一份代码里 `vidioc_*` 分支极多，适合找"某分支漏校验"。
- `vim2m` 是 mem2mem 虚拟驱动，一个 output 队列配一个 capture 队列，无需硬件，ioctl 语义最固定，适合先建堆布局基线。
- `vicodec` 是 stateful 编解码虚拟驱动，格式切换时 buffer 尺寸重算路径复杂，是 `sizeimage` 校验缺失的高发点。
- 虚拟驱动的价值在于可裁剪：`node_types` 只留 m2m 就能把无关分支全部裁掉，噪声最小。

`v4l2-ctl` 建基线分三步：

- `--list-devices` 看驱动绑定与节点编号，确认哪个节点对应哪条队列。
- `--all` 打印当前格式、队列状态与 `device_caps`，是判断 memory 类型的唯一权威来源。
- `--set-fmt-video=width=64,height=64,pixelformat=RGB3` 改格式，再用 `--stream-mmap --stream-count=1` 走完整 REQBUFS/QBUF/STREAMON 序列。

`media-ctl` 管拓扑：`-p -d /dev/media0` 打印 entity/pad/link 全图，`-l` 改 link 使能状态，`--get-v4l2` 读某个子设备当前格式。拓扑是判断"哪个子设备真正被 bridge 转发"的唯一可靠依据。

复现原则：内核版本必须与目标一致，`vb2` 的校验顺序在 5.10→6.6 间改过多次；必须用目标内核编出的 `vmlinux` 建 gdb 符号，否则 `vb2_buffer` 的字段偏移全是错的。

节点缺失时 `mknod /dev/video0 c 81 0` 可以补，但 `VIDIOC_QUERYCAP` 的 `bus_info` 才能确认是哪个驱动实例，同一驱动多实例时靠 `platform:` 前缀区分。

### 4. mmap 与 DMA-BUF 导出

`mmap` 由 `v4l2_fops.mmap` → `vb2_mmap` → `__find_plane_by_offset` 处理，它遍历 `q->bufs[i]->planes[j].m.offset` 反查 (buffer, plane)。因此 offset 只能来自 `QUERYBUF`，自己按 size 累加算出来的通常差一个对齐。

offset 的分配发生在 `__vb2_queue_alloc`：每个 plane 的长度取 `fmt.pix_mp.plane_fmt[i].sizeimage`，向上对齐到 `PAGE_SIZE` 后累加，同时写进 `planes[j].m.offset`。`sizeimage` 是驱动可回写的字段，这里正是伪造长度的入口。

`VIDIOC_EXPBUF` 的入参是 `v4l2_exportbuffer{type,index,plane,flags,fd}`，路径为 `vb2_core_expbuf` → `mem_ops->get_dmabuf` → `dma_buf_fd`，返回的 fd 持有 `dma_buf` 的一个引用。

- `vb2_dma_sg` 的 `get_dmabuf` 用 `dma_buf_export` 包住 `sg_table`，页的归属始终在 exporter 侧。
- importer 侧走 `dma_buf_attach` + `map_attachment`，每次 attach 加一，`dma_buf_put` 减一。
- 驱动若在 `stop_streaming` 漏掉 `put`，页永不回收，`/sys/kernel/debug/dma_buf/bufinfo` 里同名 buffer 会单调增长。

反向利用有两条：

- attachments 泄漏后同一批物理页被反复 `mmap`，配合 page 复用做跨对象读写。
- 某些驱动把 `dma_buf->priv` 当 cookie，`attach` 时未校验 `dmabuf->ops` 就调 `map_dmabuf`，等于把函数指针交给导出方。

`VB2_USERPTR` 分支更危险：`vb2_dma_sg` 用 `pin_user_pages` 固定用户页，长度校验只在 `buf_prepare` 做一次，之后 `bytesused` 仍可被 `QBUF` 改写并参与 DMA 长度计算。

判断引用计数是否平衡，看三个地方：

- `bufinfo` 里每个 buffer 的 `attachments` 应随 importer `close` 归零，不归零即泄漏。
- `dma_buf` 的 `exp_name` 重复出现，说明同一 exporter 在反复导出同一批页。
- `slabinfo` 里 `dma_buf`/`sg_table` 缓存只增不减，基本可以判定泄漏已经发生。

### 5. media controller 与子设备 ioctl

`/dev/media*` 只做拓扑查询与链接配置，节点本身不传数据：

- `MEDIA_IOC_DEVICE_INFO`（`0xc0a87c00`）读 driver/model/serial/bus_info，用于确认是哪个 media_device。
- `MEDIA_IOC_ENUM_ENTITIES`（`0xc0607c01`）填 `media_entity_desc`，id 带 `MEDIA_ENT_ID_FLAG_NEXT` 位可在一次调用里迭代全图。
- `MEDIA_IOC_SETUP_LINK`（`0xc0407c03`）改 link 的 `flags`（ENABLED/IMMUTABLE/DYNAMIC），source/sink 用 entity id 加 pad index 定位。
- pad 索引直接参与数组下标：`entity->pads[desc.index]`，超过 `num_pads` 时不校验就是越界读写。

子设备 `v4l2_subdev` 一般不由用户直接打开，而是由 bridge 驱动转发：`v4l2_subdev_call(sd, core, ioctl, cmd, arg)` 是典型转发点，也是"外层校验了、内层没校验"的分层缺口。

转发层常见的三个缺口：

- bridge 用固定长度数组接收子设备返回的 id，未按 `num_pads` 截断。
- `v4l2_subdev_call` 的 `arg` 是 `unsigned long`，bridge 把用户指针原样透传，子设备再当内核指针用。
- 子设备 `s_ctrl` 校验了 `id` 却没校验 `size` 或 `p_new` 指向的数组长度。

`v4l2_ctrl` 框架下 `v4l2_ctrl_handler` 持有 `ctrls[]` 与 `n_controls`，`VIDIOC_S_EXT_CTRLS` 按用户给的 `count` 遍历并逐项 `v4l2_ctrl_find`；`count` 未与 handler 容量比对时是先写后查。

审计顺序固定：先 `ENUM_ENTITIES` 拿全 entity 与 pad 数，再 `ENUM_LINKS` 找可改的 DYNAMIC link，最后在 bridge 的 `vidioc_*` 里找未校验的 pad/ctrl 索引。真实摄像头驱动里 I2C 子设备的 `s_ctrl` 常常整条链路都没做 bounds check。

`/dev/mediaN` 的编号按 `media_device` 注册顺序分配，同一台机器上有多个 media 节点时先逐个 `DEVICE_INFO` 看 driver 名，再决定拿哪个当入口。

### 6. 从越界到控制流

V4L2 题的原语基本都从"用户可控的索引或计数"长出来，按可达性排序：

- 原语一：`num_planes`/`index` 未校验 → 越界写 `planes[i].length` 或 `bytesused`；`length` 变大后 `mmap` 长度与 `sg_table` 不一致，DMA 直接读写相邻 slab。
- 原语二：`planes[]` 之后紧跟 `queued_entry`/`done_entry` 两个 `list_head`；改写 `next`/`prev` 后在 `vb2_core_dqbuf` 的 `list_del` 里拿任意地址写。
- 原语三：`vb2_queue->ops`/`mem_ops` 是函数指针表，队列对象常在 `drv_priv` 或全局静态区，越界距离比 buffer 远，命中后 `QBUF`/`STREAMON` 即取 RIP。
- 原语四：改写 `vb2_buffer->vb2_queue` 指针 → 下次 `vb2_core_qbuf` 用伪造 queue 的 `ops`，等于把 fake object 放到用户可控页（需先泄 KASLR 与 physmap）。
- 原语五：DMA-BUF 页引用泄漏 → 固定物理页反复映射做 physmap 读写，配合 `pipe_buffer` 的 `page` 指针可直接改页内容。
- 收尾：UAF 用 `msg_msg`（kmalloc-1k/2k）或 `pipe_buffer` 占位，先把 `ops` 改到栈迁移 gadget，ROP 里 `commit_creds(prepare_kernel_cred(0))`；ROP 走不通就覆写 `modprobe_path` 或 `core_pattern`。

对每个原语都要问三个问题：

- 触发它所需的 ioctl 序列在 `REQBUFS(0)` 之后还能不能原样重放，不能重放就做不了稳定利用。
- 被写坏的字段在下一次 `vb2_core_qbuf` 之前会不会被别的路径读走，会则要抢时序。
- 目标对象是否与 `vb2_buffer` 同属一个 kmalloc cache，跨 cache 必须先做 cache 归一。

稳定性要求：ioctl 序列必须可重入，重试前先 `REQBUFS(0)` 清队列；`DQBUF` 配非阻塞 fd 避免 hang；每次 attach/detach 都要成对，否则第二个原语会被上一个泄漏干扰。

KASLR 未泄之前不要碰 `ops`：先用越界读从 `planes[]` 或相邻 `vb2_queue` 里捞出 `kernel_text` 附近的指针，再决定 ROP 还是写全局变量。

## 攻击链与解题流程

### Step 1：环境与驱动枚举

**目的**：确认目标有哪些视频设备、驱动类型与内核版本，决定用真实设备还是虚拟驱动复现。
**命令**：`v4l2-ctl --list-devices; ls -l /dev/video* /dev/media*; dmesg | grep -iE 'vivid|vim2m|vicodec'; zcat /proc/config.gz | grep -E 'VIDEO_(V4L2|VIVID|VIM2M|VICODEC)'`
**失败分支**：没有 `/dev/video*` 但 `/proc/devices` 有 81，说明节点没建或被 cgroup 挡住，改 `mknod c 81 0` 手动建；`dmesg` 被 `dmesg_restrict` 限住则读 `/sys/class/video4linux/*/name` 代替。

这一步同时确定内核版本，后面所有结构体偏移都以它为准。

### Step 2：拉起复现设备并抓 ioctl 序列

**目的**：在本地拉起同款虚拟设备，用 strace 拿到真实 ioctl 序列与结构体大小，建立可信基线。
**命令**：`modprobe vivid n_devs=2 node_types=0x0; strace -f -e trace=ioctl -x -s 128 ./poc 2>&1 | grep -E 'VIDIOC|0x[0-9a-f]{8}'`
**失败分支**：`modprobe` 报 module not found 说明 `CONFIG_VIDEO_VIVID` 未编译，改用 `vim2m` 或题目自带驱动；strace 只见 `ENOTTY` 说明节点选错（output 节点不接受 capture 的 `S_FMT`），先用 `QUERYCAP` 的 `device_caps` 确认节点类型。

把每条 ioctl 的返回值和结构体前 32 字节都记下来，后面构造越界全靠这份基线对齐。

### Step 3：队列与平面建模

**目的**：确定 `num_planes`、`length`、`buf_struct_size`，判断越界从哪个字段开始、能溢出多远。
**命令**：`v4l2-ctl -d /dev/video0 --all; pahole -C vb2_buffer vmlinux; pahole -C vb2_plane vmlinux`
**失败分支**：`REQBUFS` 返回 `EINVAL` 说明 `count` 超上限或 `memory` 与 `io_modes` 不匹配，先读 `QUERYCAP.device_caps` 逐位比对；`length` 与格式对不上时看 `S_FMT` 是否被驱动回写，回写值才是权威。

`pahole` 输出要和驱动私有 struct 一起看，`offsetof(struct vb2_buffer, planes)` 加上 `8 * sizeof(vb2_plane)` 就是第一个可写相邻字段的位置。

### Step 4：构造越界或泄漏原语

**目的**：把用户可控的 plane 字段或 index 变成对 `vb2_buffer` 相邻字段的写，先拿可控 crash 证明偏移。
**命令**：开 `CONFIG_KASAN=y` 跑 PoC，看报告首行的 `slab-out-of-bounds` 偏移与对象名；再 `slub_debug=FZPU` 复跑确认 freelist 未被打乱。
**失败分支**：KASAN 只给偏移不给对象名时，改用 `bpftrace` 在 `vb2_core_qbuf` 上打点打印 `num_planes`/`length`；驱动校验太严无法越界时转 `dma_buf` 引用计数或 `S_EXT_CTRLS` 的 count 路线。

偏移稳定后，把"写坏一个 `length`"升级成"写坏一个 `list_head` 或 `ops` 指针"，才算拿到真正的利用原语。

### Step 5：占位与收尾

**目的**：把越界写变成稳定控制流劫持或任意读写，完成提权并读 flag。
**命令**：`msg_msg`/`pipe_buffer`/`skbuff` 占位，先泄 KASLR 再写 `ops` 到栈迁移 gadget；ROP 不通时写 `modprobe_path`，最后 `cat /flag` 或 `/readflag`。
**失败分支**：SMEP 拦 RIP 说明缺栈迁移，找 `xchg eax, esp` 或 `push rXX; ret`；泄不到内核基址时先用 `planes[].length` 的越界读或 `dma_buf` 物理页取 `kernel_text` 附近的指针。

收尾后重跑三次确认稳定性，再清理临时 PoC 与占位对象，避免污染下一题的堆布局假设。

## 常见变体与绕过

- **平面数不匹配**：`S_FMT` 报 `num_planes=3` 但驱动按单平面分配，`QBUF` 时按用户 plane 数拷贝，堆越界；判据是 KASAN 报告落在 `vb2_buffer` 之后的 kmalloc-2k。
- **EXPBUF 引用计数泄漏**：导出 fd 后 close 但 buffer 未 detach，页引用永不归零；判据是 `/sys/kernel/debug/dma_buf/bufinfo` 里 attachments 单调增长。
- **userptr 路径混用**：`io_modes` 同开 MMAP 与 USERPTR，`buf_prepare` 不校验 `memory` 类型，用户可传内核地址；判据是 `QBUF` 返回 0 但 dmesg 有 IOMMU fault。
- **ext_ctrls 数组越界**：`VIDIOC_S_EXT_CTRLS` 的 `count` 未与 `n_controls` 比对，`controls[]` 一次拷入即越界；判据是返回 `EINVAL` 前已有 slab 写。
- **media 链接伪造**：`SETUP_LINK` 传不存在的 pad id，`entity->pads[index]` 下标越界；判据是 `ENUM_LINKS` 输出出现大于 `num_pads` 的 pad index。
- **vb2_queue UAF**：`STREAMOFF` 后异步 worker 仍持有 `q`，`REQBUFS(0)` 提前释放 queue；判据是重复 `STREAMON` 触发 use-after-free。
- **DQBUF 双重归还**：同一 index 连续 `DQBUF` 未校验 state，`done_list` 同一 entry 被摘两次；判据是 panic 时 `RAX` 是 `list_del` 的 poison 值。

## 工具与脚本模板

```python
import fcntl, mmap, os, struct
fd = os.open("/dev/video0", os.O_RDWR | os.O_NONBLOCK)
cap = bytearray(0x68)
fcntl.ioctl(fd, 0x80685600, cap)              # QUERYCAP 取 device_caps
req = struct.pack("<IIII", 4, 1, 1, 0)        # count/type/memory/caps
fcntl.ioctl(fd, 0xc0145608, req)              # REQBUFS
fmt = bytearray(0xd0)
fcntl.ioctl(fd, 0xc0d05605, fmt)              # S_FMT 设置 width/height
buf = bytearray(0x58)
fcntl.ioctl(fd, 0xc0585609, buf)              # QUERYBUF 取 m.offset
mm = mmap.mmap(fd, 0x1000, mmap.MAP_SHARED,
               mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
```

- `v4l2-ctl`：枚举设备与调格式，关键参数 `--all`、`--list-formats-ext`、`--stream-mmap --stream-count=1`。
- `media-ctl`：打印与修改拓扑，`-p -d /dev/media0` 看全图，`-l` 改 link 使能。
- `v4l2-compliance`：跑 ioctl 一致性测试，能快速暴露驱动缺了哪些校验分支。
- `strace`：抓 ioctl 序列与返回值，`-e trace=ioctl -x -s 128 -f`。
- `pahole`：打印 `vb2_buffer`/`vb2_plane` 真实布局与 padding，算越界距离。
- `qemu-system-x86_64`：本地复现目标内核，`-kernel bzImage -append "console=ttyS0"` 配 9p 共享。
- `gdb` + `vmlinux`：断在 `vb2_core_qbuf`/`vb2_core_dqbuf`，`p *q`、`p q->ops` 看真实指针。
- `bpftrace`：kprobe 打点 `vb2_core_qbuf`，打印 `num_planes` 与 `length`。
- `slub_debug=FZPU`：打开 freelist 校验与 poison，暴露越界写坏了哪个对象。
- `syzkaller`：用 v4l2 描述器做字段变异，找同类未校验计数。
- `pwntools`：把 ioctl 与结构体打包模板化，`ioctl(fd, 0xc058560f, pack_buf)`。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `REQBUFS` 返回 `EINVAL` | `count` 超过 `max_num_buffers` 或 `memory` 与 `io_modes` 不匹配 | 先读 `QUERYCAP.device_caps`，逐位比对支持的 memory 类型 |
| `QBUF` 一直阻塞 | 队列未 `STREAMON` 或未满足 `min_buffers_needed` | 先开流再一次投满最小 buffer 数 |
| `DQBUF` 立即 `EAGAIN` | 非阻塞 fd 且无已完成 buffer | 用 `poll` 等 `POLLIN`，或在 `vb2_buf_done` 上打 kprobe 确认 |
| `mmap` 报 `EINVAL` | offset 不是 plane 对齐后的 buffer 偏移 | offset 只用 `QUERYBUF` 返回的 `m.offset`，不要自己算 |
| `EXPBUF` 报 `ENOTTY` | 驱动未实现 `vidioc_expbuf` 或 `io_modes` 无 `VB2_DMABUF` | 查 `v4l2_ioctl_ops` 里有没有 `vidioc_expbuf` |
| KASAN 报告落在 `vb2_buffer` 之后 | `buf_struct_size` 小于驱动私有 struct | `pahole` 对比私有 struct 与 `buf_struct_size` 是否一致 |

- 验证：`v4l2-compliance -d /dev/video0` 全绿只证明基线 ioctl 合规，不代表私有 ioctl 安全。
- 验证：越界偏移用 `offsetof(struct vb2_buffer, planes)` 加 `num_planes * sizeof(vb2_plane)` 反推，不要靠 crash 猜。
- 验证：DMA-BUF 泄漏看 `bufinfo` 的 attachments 是否随 `close` 递减，不递减才是真泄漏。
- 验证：控制流劫持前先 `grep modprobe_path /proc/kallsyms`，确认 KASLR 基址已泄且符号可读。
- 验证：同一 PoC 连跑三次，偏移与命中对象必须完全一致，否则只是堆噪声。

## 进阶方向

- 驱动私有 buf struct 与 `buf_struct_size` 不一致时的跨缓存布局：怎样让用户态分配的 `pipe_buffer` 精确落在 `planes[]` 之后。
- `vb2_dma_sg` 的 `sg_table` 在 IOMMU 开启与关闭两种模式下物理连续性差异，能否据此稳定做 physmap 读写。
- media controller 的 entity/pad/link 图如何用来定位"未被审计的子设备"，尤其是 I2C 摄像头驱动的 `s_ctrl` 转发链。
- request API（`MEDIA_REQUEST_IOC_QUEUE`）引入的 buffer 生命周期变化，是否扩大了 UAF 窗口。
- 用 syzkaller 的 v4l2 描述器覆盖 `vidioc_s_fmt`/`try_fmt` 的所有 pixelformat 分支，找只在冷门格式上触发的校验缺失。
- diff 6.1 LTS 与 6.6 的 `vb2_core_qbuf` 校验顺序，找出被放宽或挪位的检查。
- 写一个最小 vb2 虚拟驱动当靶场，注入已知 bug 并做 exploit 稳定性回归，把偏移验证流程固化。
- `v4l2_ctrl` 的 `try` 与 `s` 两条路径对同一 `count` 的处理差异，是否能在不产生副作用的前提下先探边界。

## 参考来源

- Linux 内核文档 V4L2 子系统：ioctl 编码、buffer 与 streaming 语义
- videobuf2 框架设计文档：queue API、memory management、mem_ops 契约
- Linux Media Controller API 文档：entity、pad、link 与 media device 模型
- Linux 内核源码 `drivers/media/common/videobuf2` 与 `drivers/media/test-drivers`
- v4l-utils 工具集：`v4l2-ctl`、`media-ctl`、`v4l2-compliance` 的实现与用例
- syzkaller v4l2 描述器与公开的内核 fuzz 复现方法论
