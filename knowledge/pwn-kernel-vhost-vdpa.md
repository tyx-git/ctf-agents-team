---
title: "CTF Pwn - vhost/vDPA：虚拟化数据面的内核攻击面"
categories: ["pwn"]
topics:
  - "vhost-net 与 virtqueue 的职责划分"
  - "vring 描述符链（desc/avail/used）与 iov 构造"
  - "VHOST_SET_VRING_* 系列 ioctl 的参数校验"
  - "vDPA 设备模型与 vdpa_map/vdpa_unmap"
  - "DMA 与 IOMMU 映射下的越界读写、guest 可控描述符导致的宿主内核越界链"
signals:
  - "宿主内 /dev/vhost-net 或 /dev/vhost-vdpa-0 存在且 open 成功"
  - "QEMU 命令行含 vhost=on、vhost-vdpa 或 -device vhost-vdpa-pci"
  - "VHOST_GET_FEATURES(0x8008af00) 返回非零，且与 virtio 特性位（如 VIRTIO_F_ACCESS_PLATFORM=33）对应"
  - "lsmod 可见 vhost_net、vhost_vdpa、vduse 或 vdpa_sim，dmesg 有 vhost: 前缀"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - vhost/vDPA：虚拟化数据面的内核攻击面

> **适用版本**：Linux 5.15–6.18（vhost 后端与 vDPA 管理面随版本增删，`VHOST_VDPA_SUSPEND/RESUME` 一类新 ioctl 在老内核返回 `-ENOTTY`）；QEMU 7.0+；ioctl 号与结构体偏移须按目标内核实测
> **最后更新**：2026-12-10
> **覆盖**：vhost-net/vhost-vdpa 的职责切分、vring 三区与描述符链、`VHOST_SET_VRING_*` 的校验语义、vDPA 的 map/unmap 模型、DMA/IOMMU 下的越界形态，以及由 guest 描述符成链的利用路线
> **参考**：Linux UAPI 的 vhost 与 vring 头文件、`drivers/vhost` 与 `drivers/vdpa` 源码、virtio 1.2 规范、QEMU 的 vhost 后端文档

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

**信号一：设备节点存在** 宿主内 `ls -l /dev/vhost-net /dev/vhost-vdpa-*` 有其一，且 `open()` 返回 0 而不是 `-ENOENT`/`-EPERM`，说明数据面模块已加载。
节点默认 0600，普通用户需 `CAP_DAC_OVERRIDE`；容器题先确认设备是否被 `--device` 挂进来，否则这条路根本连不上。

**信号二：QEMU 参数带 vhost** `-netdev tap,id=n0,vhost=on`、`vhost-user` 的 chardev socket、`-device vhost-vdpa-pci` 三者分别指向内核后端、另一个用户态进程、真实设备。
`vhost=on` 打宿主内核，`vhost-user` 打后端进程的堆，`vhost-vdpa` 同时涉及内核驱动与设备固件，第一步就要分清。

**信号三：特性位对得上** `VHOST_GET_FEATURES` 返回非零且 `VIRTIO_F_ACCESS_PLATFORM`（bit 33）置位，说明走 IOMMU/IOTLB 翻译而非直接 GPA 映射。
未置位时 vhost 直接按 memory table 的 `userspace_addr` 换算，越界点落在 `translate_desc` 的 region 查找上。

**信号四：迁移日志在开** 带 `VHOST_SET_LOG_BASE`(0x4008af04) 成功或特性位 `VHOST_F_LOG_ALL`(26) 置位，说明脏页日志打开，`get_indirect` 里的 log 数组就是可溢出的堆目标。
`dmesg` 里 `vhost:` 前缀的 "Translation failure"、"Descriptor has out after in" 是校验生效的直接证据。

**判读一：你在 guest 里还是在宿主用户态** guest 内 root 能任意写 `desc/avail/used` 三区但不能调 ioctl，目标是宿主内核的读写原语。
宿主用户态能调 ioctl（mem table、log base、vring addr）时，目标是同内核提权或容器逃逸，两条路的 exp 结构完全不同。

**判读二：设备是模拟还是直通** `vdpa_sim_net`/VDUSE 是纯软件后端，能在本地反复复现与 fuzz；真 vDPA 硬件一次打不中就要重开机，必须先在模拟环境把链跑通。
判断方法是 `VHOST_VDPA_GET_DEVICE_ID`(0x8004af70) 的返回值与 `ls /sys/bus/vdpa/devices/` 里设备名，`vduse`、`vdpasim_net` 一眼可辨。

按序判读，命中即停：

1. `/dev/vhost-net` 可开 → 先测 `VHOST_SET_OWNER`(0xaf01) 与 `VHOST_SET_VRING_NUM`(0x4008af10)，确认能建环。
2. 只有 `/dev/vhost-vdpa-0` → 先 `VHOST_VDPA_GET_DEVICE_ID` 与设备状态，走 IOTLB 路线。
3. 只有 `/dev/vduse/control` → 信任方向反转，打的是 VDUSE 后端对设备输入的处理。
4. 设备全无但 guest 内有 virtio-net → 后端在 QEMU 用户态，改打 `vhost-user` 进程。
5. 连 virtio 设备都没有 → 本题与 vhost 无关，回到通用内核提权。

## 核心知识点

### 1. 职责划分：vhost-net 把数据面搬进宿主内核

- 同一条 virtio-net 队列有三种后端：QEMU 用户态模拟（每包一次 vmexit）、vhost-net（宿主内核线程直接收发）、vhost-vdpa（把 vring 交给硬件）；guest 侧代码完全相同，差别只在宿主侧谁读 `desc`。
- 控制面永远留在 QEMU：特性协商、`VHOST_SET_MEM_TABLE` 注册内存、`VHOST_SET_VRING_ADDR` 注册三区、`SET_VRING_KICK/CALL` 绑 eventfd，全由用户态发起。
- 数据面在 `VHOST_SET_OWNER` 之后离开 QEMU：`vhost_worker` 线程自己 `vhost_get_vq_desc` 取链、`translate_desc` 转 iovec、投给 tap 或 socket，guest 敲 doorbell 只负责唤醒这个线程。
- 因此攻击面上移：guest 写的 16 字节 `vring_desc` 会被宿主内核逐条解析并转成对宿主内存的访问，而 QEMU 那层不再复核长度与范围。
- 对象骨架：`/dev/vhost-net` 的 `file->private_data` 是 `struct vhost_dev`，每队列一个 `struct vhost_virtqueue`，内含 `desc/avail/used` 三个用户态指针、`num`、`last_avail_idx`、`iotlb`、`iov` 数组。
- 每个 buffer 前都挂着 `virtio_net_hdr`（10 字节；协商 mergeable 时是 12 字节的 `virtio_net_hdr_mrg_rxbuf`），头长决定 payload 起始偏移，也是描述符越界后最先踩到的结构。
- 两种环格式：未协商 `VIRTIO_F_RING_PACKED`(34) 时是 split ring（desc/avail/used 三区），协商后是 packed ring（单区，描述符自带 flags/len/id），两者校验入口与偏移完全不同。
- 信任模型决定打法：vhost-net 假设用户态可信、guest 不可信；vDPA 假设设备不可信。CTF 里被违反的那一侧，就是入口。

### 2. vring 三区：desc/avail/used 与 iov 的构造

- 三块内存由 guest 分配，QEMU 通过 `VHOST_SET_VRING_ADDR` 一次告知宿主：`desc_user_addr`（16 字节一项）、`used_user_addr`（32 位对齐）、`avail_user_addr`（16 位对齐），`log_guest_addr` 仅在置 `VHOST_VRING_F_LOG`（bit 0）时有效。
- `avail->idx` 是 guest 的生产计数（16 位），宿主用 `last_avail_idx` 消费；一次读到的差值大于 `num` 直接 `-EFAULT`，对应日志 "Guest moved used index from %u to %u"。
- 链的走法：`avail->ring[last_avail_idx % num]` 给出 head，从 head 沿 `desc.next` 走，直到 `VRING_DESC_F_NEXT`(1) 不再置位；`VRING_DESC_F_WRITE`(2) 表示设备可写，`VRING_DESC_F_INDIRECT`(4) 表示 `addr` 指向另一张 16 字节表。
- 顺序约束：只读的输出描述符必须全部排在可写的输入描述符之前，否则 `-EINVAL` 并打印 "Descriptor has out after in"；这条检查决定了 iovec 前 `out_num` 段是源、后 `in_num` 段是目的。
- `iov` 容量不是固定 1024：`vhost_dev_init` 的 `iov_limit` 由后端传入，vhost-net 传 `UIO_MAXIOV + VHOST_NET_BATCH` = 1024 + 64，装满后 `translate_desc` 返回 `-ENOBUFS`。

```c
struct vring_desc {          /* 16 字节一项，表本身 16 字节对齐 */
    __virtio64 addr;        /* GPA 或 IOVA，由后端与特性位决定 */
    __virtio32 len;          /* u32；跨 region 时会被拆成多个 iovec */
    __virtio16 flags;        /* NEXT=1 WRITE=2 INDIRECT=4 */
    __virtio16 next;         /* 仅当 NEXT 置位时有效 */
};
struct vring_avail { __virtio16 flags; __virtio16 idx; __virtio16 ring[]; };
struct vring_used  { __virtio16 flags; __virtio16 idx;
                     struct vring_used_elem ring[]; };  /* {id,len} 各 4 字节 */
```

### 3. VHOST_SET_VRING_* 的参数校验语义

- 顺序契约：`SET_OWNER`(0xaf01，`_IO`) → `SET_MEM_TABLE`(0x4008af03) → `SET_VRING_NUM`(0x4008af10) → `SET_VRING_ADDR`(0x4028af11，结构体 40 字节) → `SET_VRING_BASE`(0x4008af12) → `KICK`/`CALL`(0x4008af20 / 0x4008af21) → `VHOST_NET_SET_BACKEND`(0x4008af30)。
- 第二次 `VHOST_SET_OWNER` 返回 `-EBUSY`，必须 `VHOST_RESET_OWNER`(0xaf02) 才放手；队列已绑后端（`vq->private_data` 非空）时改 `num` 或 `addr` 同样 `-EBUSY`。
- `num` 是纯声明：宿主只按它算 `vring_size(num)`，再检查三段地址各自所需的区间是否落在已注册 region 内，不与 guest 实际分配的环大小交叉验证——两边不一致就是越界根因。
- `vq_access_ok()` 逐段校验 `desc/avail/used` 的 `[addr, addr+size)`，任何一段跨 region 或越界即 `-EFAULT`；`log_guest_addr` 另由 `log_access_ok()` 单独校验。
- `SET_VRING_BASE` 写的是 `last_avail_idx`：迁移用它跳过已处理项，设大就消费 guest 没写的槽位，设小就重复处理同一条链。
- `SET_MEM_TABLE` 是覆盖式下发：后一次调用整体替换前一次的 region 数组，`nregions` 与用户数组长度必须一致，region 之间允许不连续但不许重叠。
- `KICK/CALL/ERR` 传 `-1` 表示解绑；`CALL` 一旦绑定，宿主每处理完一批就往该 fd `eventfd_signal`，等于一条稳定的"宿主 → 你"通知通道，可用来测吞吐与时序。

```c
ioctl(fd, VHOST_SET_OWNER, 0);                 /* 0xaf01，重复调用 -EBUSY */
ioctl(fd, VHOST_SET_MEM_TABLE, &mem);          /* 0x4008af03，region 4K 对齐 */
ioctl(fd, VHOST_SET_VRING_NUM, &state);        /* 0x4008af10，vq->num 初值 1 */
ioctl(fd, VHOST_SET_VRING_ADDR, &addr);        /* 0x4028af11，三区一次给全 */
ioctl(fd, VHOST_SET_VRING_BASE, &base);        /* 0x4008af12，改 last_avail_idx */
ioctl(fd, VHOST_SET_VRING_KICK, &kick);        /* 0x4008af20，fd=-1 解绑 */
```

### 4. vDPA：设备模型与 vdpa_map/vdpa_unmap

- vDPA 把 virtio 的数据面交给硬件、控制面留在驱动：设备实现 `struct vdpa_config_ops`，宿主经 `/dev/vhost-vdpa-N` 以 vhost 的方式下发地址与状态。
- `struct vdpa_device` 的关键字段：`config`（ops 表）、`dma_dev`（IOMMU 归属设备，决定 `iommu_map` 走哪个 domain）、`index`、特性集与 `config_size`。
- ops 里与攻击面最相关的四组：`set_vq_address/set_vq_num/set_vq_ready`（三区与就绪位）、`get_status/set_status`（状态机）、`get_config/set_config`（config 空间）、`dma_map/dma_unmap`（IOVA → PA）。
- `vdpa_map(dev, asid, iova, size, pa, perm, opaque)` 把 IOVA 区间写进设备视图，`vdpa_unmap` 撤销；真硬件据此写 IOMMU 页表，模拟设备（vdpa_sim、VDUSE）写自己的 iotlb，两者失败语义不同。
- vhost-vdpa 侧是双写：`vhost_vdpa_map()` 先 `vhost_iotlb_add_range_rcu()` 记下 iova→uaddr+perm 供自己翻译，再调 `ops->dma_map`（早期版本为无 asid 的 `ops->map`）供设备 DMA；unmap 逆序。
- 一致性缺口就是漏洞：一侧成功、另一侧失败却不回滚，设备与驱动对同一 IOVA 的认知分叉，后续 DMA 落在驱动以为已释放的页上。
- 多地址空间让这个缺口更难查：`VHOST_VDPA_GET_AS_NUM`(0x8004af7a) 与 `SET_GROUP_ASID`(0x4008af7c) 让不同队列组用不同 ASID，`dma_map` 的 `asid` 参数就是它，ASID 混用会把 group A 的 IOVA 落进 group B 的页表。
- `/dev/vhost-vdpa-N` 的 ioctl 与 vhost 同族（0x70–0x7f）：`GET_DEVICE_ID`(0x8004af70)、`SET_STATUS`(0x4001af72)、`GET_CONFIG`(0x8008af73)、`SET_VRING_ENABLE`(0x4008af75)、`GET_CONFIG_SIZE`(0x8004af79)。
- `struct vhost_vdpa_config { __u32 off; __u32 len; __u8 buf[]; }` 的 `len` 由用户给，`off+len` 与 `config_size` 的比较在各驱动里不一致，是 config 越界读的常见口子；先读 `GET_CONFIG_SIZE` 再定长度，别照抄规范里的固定值。

### 5. 地址翻译：从 GPA 到 IOVA 的越界形态

- 先分清四层地址：guest 虚拟地址、GPA、IOVA、宿主用户态地址（HVA）。vhost-net 的 `desc.addr` 是 GPA，换成 `userspace_addr + (gpa - guest_phys_addr)`；vhost-vdpa 是 IOVA，先查 iotlb 得 HVA，设备侧另按 `dma_map` 的 iova→pa 走 IOMMU；iotlb 节点 `{start, last, size, addr, perm}`，`perm` 取 `VHOST_ACCESS_RO`(0x1)/`WO`(0x2)/`RW`(0x3)；`translate_desc` 逐段找覆盖区间，map 缺失时无 iotlb 返回 `-EFAULT`、有 iotlb 返回 `-EAGAIN`（触发 IOTLB miss 让用户态补映射）。
- 形态一：`len == 0`。循环条件 `while ((u64)len > s)` 直接不进，返回 0 表示"成功但没消耗 iov 槽位"，调用方不校验 `ret == 0` 就会继续走链，把一条链放大成任意多次迭代。
- 形态二：区间端点下溢。查找用 `[addr, addr + len - 1]`，`len` 由 guest 给 u32，`len == 0` 时 `addr + len - 1` 下溢成 `addr - 1`，无符号区间判断写错就会命中相邻 map。
- 形态三：跨 region 被拆段。一个描述符横跨两个 region 时返回 2 个 iovec，"每 desc 一个 iovec"的假设一旦写进 `get_tx_bufs`/`get_rx_bufs` 的下标计算，就会错位读写。
- 形态四：perm 未与 `VRING_DESC_F_WRITE` 对齐。映射是 RO 却收到写描述符，或 WO 却要被读，缺这层校验时 guest 能用只读映射换来一次宿主写。

```c
while ((u64)len > s) {                    /* len==0 时不进入，返回 0 */
    if (ret >= iov_size) return -ENOBUFS;      /* iov 槽位耗尽 */
    map = vhost_iotlb_itree_first(umem, addr, addr + len - 1);
    if (!map || map->start > addr) return -EFAULT;   /* 有 iotlb 则 -EAGAIN */
    iov[ret].iov_len  = min(len - s, map->size - addr + map->start);
    iov[ret].iov_base = map->addr + addr - map->start;
    addr += iov[ret].iov_len; s += iov[ret].iov_len; ret++;
}
return ret;                               /* 0 是合法值，调用方须自己判 */
```

### 6. 经典链：guest 描述符 → 宿主内核越界写

- 前提是攻方在 guest 内（有 guest root 即可），能任意写三区但不能调任何 ioctl；所有原语都必须由"合法 ioctl 状态 + 非法描述符内容"组合出来。
- 最典型的一条是间接描述符加迁移日志：`get_indirect` 用 `indirect->len / 16` 算出 `count`，上限 `USHRT_MAX + 1`，再逐条读表；把表里每条 `desc.len` 设成 0，`translate_desc` 返回 0，`*in_num` 不增长、iov 槽位不消耗，循环却能走满 65536 次。
- 每次迭代都执行 `log[*log_num].addr = desc.addr; log[*log_num].len = desc.len; ++*log_num`，而 `vq->log` 数组按 `iov_limit` 量级分配（1024+），最多 65536 次写入直接把 16 字节一项的 `struct vhost_log` 写进相邻堆对象。
- 触发条件明确：`log` 非空，即 `SET_LOG_BASE` 成功且 `VHOST_F_LOG_ALL` 打开，vhost-net 走 `handle_rx → get_rx_bufs → vhost_get_vq_desc` 路径；上游在 5.3 补上了 `*log_num` 的边界检查，更老的版本才打得动。
- 同族变体：`vhost_get_vq_desc` 主链本身也有同样的 log 追加逻辑，不借助 INDIRECT 也能靠长链顶溢出；两者的差别只在是否需要协商 `VIRTIO_RING_F_INDIRECT_DESC`。
- 现代版本的主线不再是堆溢出，而是"翻译结果可信度"：描述符能过 `vq_access_ok`（整段 ring 合法）却指向 ring 外的 GPA/IOVA 时，宿主读写目标就由 guest 选定。

```c
/* 老内核 get_indirect 的失控点：len==0 的项不消耗槽位 */
for (i = head; ; i = next_desc(vq, &desc)) {
    if (++found > count) return -EINVAL;       /* count 最大 65536 */
    read_desc_from_indirect(&desc);
    ret = translate_desc(desc.addr, desc.len); /* len==0 -> ret==0 */
    *in_num += ret;                            /* 不推进，无成本 */
    log[(*log_num)++] = desc.addr;             /* 越界写堆 */
}
```

## 攻击链与解题流程

### Step 1：判定你在哪一侧
**目的**：确认打的是宿主内核（guest 侧越界）、宿主用户态后端（vhost-user），还是设备侧（VDUSE/vDPA），三条路的入口完全不同。
**命令**：`ls -l /dev/vhost-net /dev/vhost-vdpa-* /dev/vduse/control`；`cat /proc/cmdline`；宿主 `lsmod | grep -E 'vhost|vdpa|vduse'`。
**失败分支**：节点不存在但 guest 内有 virtio-net → 后端在 QEMU 用户态，改看命令行里的 `vhost-user` 与 socket 路径；连 virtio 设备都没有则本题与本文无关。

### Step 2：把 vring 三区与 num 钉死
**目的**：拿到 `desc/avail/used` 的宿主指针、`vq->num`、`last_avail_idx` 与 `iov_limit`，后续所有偏移都以此为基准。
**命令**：宿主 `gdb vmlinux -ex 'b vhost_get_vq_desc' -ex c`，断下后 `p vq->num`、`p vq->desc`、`p vq->avail`、`p vq->used`；无符号时先 `bpftrace -e 'kprobe:vhost_get_vq_desc { printf("%p\n", arg0); }'` 拿指针。
**失败分支**：`pahole` 拿不到布局就用 `drgn` 按字段名读；只读环境里改看 `/sys/kernel/debug/tracing` 是否挂了 vhost 的 tracepoint。

### Step 3：构造能过校验但越界的描述符
**目的**：让 `vq_access_ok` 通过（三段地址都落在注册区内），再让链内某个 `addr/len` 落到 ring 外或顶爆 log 数组。
**命令**：guest 内直接改 `vring->desc[i].len = 0` 并置 INDIRECT；或把 `desc.addr` 写成 `目标 GPA - region.guest_phys_addr + region.userspace_addr` 的逆运算值。
**失败分支**：`-EFAULT` 加 "Translation failure" 说明目标落在未注册 GPA，先扩 `VHOST_SET_MEM_TABLE` 再加 region；`-EAGAIN` 说明已走 iotlb，需要先喂 `VHOST_IOTLB_MISS` 等映射。

### Step 4：把一次越界固化成读写原语
**目的**：把描述符级的效果放大成稳定的任意读/任意写，并能反复触发。
**命令**：TX 方向（guest→host）走 `handle_tx → tun_get_user`，RX 方向走 `handle_rx → tun_put_user`；先 `VHOST_NET_SET_BACKEND`(0x4008af30) 把队列绑到自建 tap，再循环敲 KICK eventfd。
**失败分支**：`-ENOBUFS` 说明 iov 槽位耗尽，把链缩短到 1088 以内；tap 未绑定时 `handle_tx` 静默丢弃，换后端要先传 `-1` 解绑。

### Step 5：泄露、提权与落点
**目的**：从 `vq->iotlb`、`vhost_dev` 的 ops 指针或被 log 溢出破坏的堆对象拿 KASLR 基址，再改间接调用点或纯数据靶标。
**命令**：`x/gx &vq->iotlb`、`x/8gx vq->dev` 读指针；`info symbol <leak>` 反推基址；落点优先 `modprobe_path`、`core_pattern`，其次 `vq->handle_kick` 一类函数指针。
**失败分支**：SMEP/SMAP 下伪造表在用户页无效，改走数据型写；`CONFIG_STATIC_USERMODEHELPER` 时 `modprobe_path` 失效，需要 ROP。

## 常见变体与绕过

- **vhost-user 后端**：数据面在 DPDK/SPDK 之类的用户态进程里，宿主内核没有可打的点。
  目标改成那个进程的堆与 fd 表，手法换回 glibc 那一套；先确认它用不用独立的 IOMMU 线程，用了就要跟 iova 生命周期。
- **vhost-vdpa 真硬件**：vring 由设备侧实现，guest 只能经 IOTLB 喂映射。
  打 `vhost_vdpa_map` 的区间校验与失败回滚，以及设备 TLB 未 invalidate 造成的悬垂 DMA；真机上一次失败就得重开，先在 vdpa_sim 里复现。
- **VDUSE 用户态设备**：信任方向反转，设备输入不可信，入口是 `/dev/vduse/control` 的 `VDUSE_CREATE_DEV`。
  重点看 `vduse` 对 config 与 iova 的校验，以及 mmap 出来的 IOVA 区被内核直接当前端内存用的路径。
- **vdpa_sim 软件设备**：`vdpa_sim_net` 起一个纯软件 vDPA，`/dev/vhost-vdpa-0` 可开。
  不需要真网卡，最适合本地复现与 fuzz；`vdpa_sim` 的 map/unmap 实现简单，正好用来验证双写一致性缺口。
- **num 与实环大小不一致**：guest 报大 num、实分小环 → 先拿越界读做泄露。
  报小 num 则让宿主只消费一部分，制造 `last_avail_idx` 漂移与重复处理，适合做 double free 的时序。
- **迁移路径重放**：`SET_VRING_BASE` 调大 `last_avail_idx` 跳过合法链，再调小回来重放已 used 的链。
  能造出重复回收；注意每次重放都会再 `eventfd_signal` 一次 CALL，时序可从宿主侧反推。
- **多 worker 竞争**：`VHOST_NEW_WORKER`(0x8008af08) 与 `VHOST_ATTACH_VRING_WORKER`(0x4008af15) 把同一 vq 的访问拆到两个线程。
  改 `num/addr` 与处理并发时窗口更大，但需要先 `SET_VRING_KICK` 才能被调度，别在空环上等。
- **打包环（packed ring）**：协商 `VIRTIO_F_RING_PACKED`(34) 后三区合一，描述符自带 flags/len/id。
  入口换成 `vhost_get_vq_desc_packed`，边界条件与 split 完全不同，先读特性位再选代码路径，别把 split 的偏移套过去。

## 工具与脚本模板

    - 设备探针：`ls -l /dev/vhost-net /dev/vhost-vdpa-0 /dev/vduse/control` 后逐个 `open()`。
      用 `python3 -c 'import os; os.open("/dev/vhost-net", os.O_RDWR)'` 拿 `errno` 区分 `-ENOENT` 与 `-EPERM`。
    - 配置核对：`grep -E 'CONFIG_VHOST|CONFIG_VDPA|CONFIG_VIRTIO_NET' /boot/config-$(uname -r)`。
      再 `lsmod | grep -E 'vhost|vdpa|vduse'`，模块在但设备不在时优先怀疑 udev 权限。
    - QEMU 复现：`qemu-system-x86_64 -m 512 -netdev tap,id=n0,vhost=on -device virtio-net-pci,netdev=n0`。
      宿主先 `modprobe vhost_net` 并建好 tap，`vhost=on` 少了 tap 会静默退回用户态后端。
    - 结构体尺寸：`pahole -C vhost_virtqueue vmlinux`、`pahole -C vhost_dev vmlinux`。
      重点看 `iov`、`iotlb`、`private_data` 的偏移，跨版本漂移最大的是 `iov`。
    - 断点观测：`gdb vmlinux -ex 'b vhost_get_vq_desc' -ex 'b translate_desc' -ex c`。
      命中后 `p/x vq->num`、`p *vq->desc@4`，同时 `p vq->last_avail_idx` 对一次消费进度。
    - 动态追踪：`bpftrace -e 'kprobe:vhost_get_vq_desc { @rc[retval] = count(); }'`。
      `-EFAULT/-EINVAL` 突然变多即说明校验被触发，持续 `0` 才是越界窗口。
    - IOTLB 观察：`bpftrace -e 'kprobe:vhost_vdpa_map { printf("%llx %llx %llx\n", arg2, arg3, arg4); }'`。
      核对 iova/size/pa 三元组，和 `dma_map` 的返回值一起看才能判断是否双写成功。
    - 描述符 dump：guest 内没有 `/dev/mem` 时用 QEMU monitor 的 `xp /64gx <gpa>` 直接看 avail/used 环。
      `used->idx` 与 `avail->idx` 的差值就是还没被消费的 buffer 数，越界与否一眼可判。
    - 错误注入：`/sys/kernel/debug/fail_page_alloc` 让 `iommu_map` 的分配失败。
      观察 unmap 是否漏回滚 vhost 侧的 iotlb，这是双写一致性缺口最便宜的验证手段。
    - guest 侧 PoC：把 `desc.len`、`flags`、`next` 三字段封装成 `set_desc(i, addr, len, flags, next)`，逐条改链比重写整张表安全。
      每次敲 KICK 前先 `smp_wmb()`，否则宿主可能读到旧描述符。
    - 打包环观察：`pahole -C vring_packed_desc vmlinux` 与 `bpftrace -e 'kprobe:vhost_get_vq_desc_packed { @=count(); }'`。
      没这个符号说明内核没开 packed ring 支持，直接放弃该变体。
    - 结果核对：PoC 跑完 `dmesg -T | tail -40` 抓 `vhost:` 前缀的 `vq_err` 输出。
      能对上具体文案就说明越界确实发生在校验点，而不是在后面的 skb 处理里。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `open("/dev/vhost-net")` 返回 `-ENOENT` | `CONFIG_VHOST_NET` 未编或模块未加载 | `modprobe vhost_net`；容器题先确认设备是否被挂进来 |
| `VHOST_SET_VRING_ADDR` 返回 `-EBUSY` | `vq->private_data` 已绑后端，或 addr 已设过 | 先 `VHOST_NET_SET_BACKEND(fd, -1)` 解绑，再 `RESET_OWNER` 重来 |
| `VHOST_SET_MEM_TABLE` 返回 `-EINVAL` | region 未按 `VHOST_PAGE_SIZE`(0x1000) 对齐，或区间重叠 | 按 GPA 排序、去重、对齐后再下发，`nregions` 与数组长度一致 |
| 宿主打印 "Desc index is N > M" | guest 的 `next` 指向 `>= num` 的项，或 `num` 与实环不符 | 两侧用同一个 num 建环，`next` 一律 `< num`，环外项填 0 |
| 翻译成功但读到垃圾 | 把 GPA 当 HVA 用，或 `userspace_addr` 记成了 region 基址 | 换算 `hva = userspace_addr + (gpa - guest_phys_addr)`，用 region 边界夹住 |
| `VHOST_IOTLB_UPDATE` 后仍 `-EAGAIN` | vhost 侧 iotlb 有映射但 `ops->dma_map` 失败且未回滚 | 检查 `dma_map` 返回值；失败时手动 `vhost_vdpa_unmap` 清掉半截状态 |

验证要点：

- 每次改环后读回 `VHOST_GET_VRING_BASE`(0xc008af12)，确认 `last_avail_idx` 只在你预期的时刻推进。
- 在宿主统计 `vhost_get_vq_desc` 的返回码分布，`-EFAULT`/`-EINVAL` 出现即校验生效，持续返回 `0` 才是越界窗口。
- 用目标 vmlinux 的 `pahole` 复核 `vhost_virtqueue` 的 `iov/iotlb` 偏移，别用别处抄来的常量。
- `VHOST_SET_VRING_NUM` 之后立刻 `VHOST_GET_VRING_BASE`，两边对不上说明 ioctl 顺序错了或队列已被后端占用。
- PoC 先在 KASAN 内核跑一遍，越界会在第一现场报出，避免在成品内核上追一个已经写坏的堆。

## 进阶方向

- vhost-scsi 与 vhost-vsock：同一套 vring 骨架，但缓冲区分片与 `handle_kick` 实现不同。
  越界点落在各自的 copy 路径上，`vhost_scsi_handle_vq` 的 sg 拼接与 vsock 的 pkt 分配是两套逻辑。
- VDUSE 全链：`VDUSE_CREATE_DEV` 加 mmap IOVA 再加 `VDUSE_DEV_SET_CONFIG`。
  这套组合能把"设备侧不可信"从假设变成可控变量，适合做对照实验。
- IOMMU 侧：`iommu_map` 失败回滚、iotlb invalidation 与设备 TLB 的竞争。
  尤其 SMMUv3 的两级表，unmap 后没发 invalidation 时设备仍能命中旧页。
- virtio-net offload：`vhost_net_build_xdp`、GSO 与 checksum 决定头长与分片。
  `virtio_net_hdr` 的 10 字节与 mergeable 的 12 字节变体是新的偏移源，也是新的越界面。
- 迁移与快照：dirty ring 取代 log 页后 `log_guest_addr` 路径消失。
  `vhost_log_write` 的位图语义仍留在旧内核里，跨版本 exp 要按特性位分支。
- fuzz 方向：自写 ioctl fuzzer 重点打 `SET_VRING_ADDR` 的地址/长度组合与 `SET_VRING_BASE` 的 idx 漂移。
  比盲跑 syzkaller 更聚焦，且能直接复用本题的 ioctl 序列做种子。
- 观测面：vhost 自带的 tracepoint（log、iotlb miss）不依赖 debugfs 挂载即可用。
  在容器里 tracefs 被隐藏时，改用 `perf probe` 挂同名 kprobe。
- 与 KVM 的交界：`KVM_SET_USER_MEMORY_REGION` 与 vhost 的 memory table 是两份视图。
  两份视图不同步时，guest 写到的页与 vhost 看到的页会错位，这是比描述符更隐蔽的一类越界。

## 参考来源

1. Linux UAPI 头文件：vhost 接口与 vhost 类型定义（`include/uapi/linux/vhost.h`、`include/uapi/linux/vhost_types.h`）
2. Linux 内核源码：`drivers/vhost`（`vhost.c`、`net.c`、`vdpa.c`）与 `drivers/vdpa`（`vdpa.c`、`vduse`、`vdpa_sim`）
3. Linux 内核源码：`include/linux/vdpa.h` 的 `vdpa_config_ops` 与 `vdpa_device`
4. Virtio 1.2 规范（OASIS）：分割环与打包环、描述符表与 used/avail 环布局
5. QEMU 文档：`vhost-net`、`vhost-user`、`vhost-vdpa` 三种后端的配置与迁移日志说明
6. Linux 内核文档：vDPA 子系统与 VDUSE 的用户态接口章节
