---
title: "CTF Pwn - Xen 与 KVM 虚拟化逃逸：设备模型与 hypercall 攻击面"
categories: ["pwn"]
topics:
  - "QEMU 设备模型逃逸"
  - "Xen hypercall 与 grant table"
  - "KVM 的 ioctl 接口"
  - "嵌套虚拟化下的逃逸面"
signals:
  - "题面给出 guest 内 root 与宿主机 flag 路径"
  - "允许访问 /dev/kvm 或 QEMU monitor"
  - "虚拟设备由 QEMU 用户态实现（virtio-blk/net/9p）"
  - "guest 内核可加载模块并改 PCI 配置"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Xen 与 KVM 虚拟化逃逸：设备模型与 hypercall 攻击面

> **适用版本**：QEMU 6.x–9.x（virtio legacy 与 modern 两套 vring 下发方式需实测）、KVM API 版本 12（内核 5.15+）、Xen 4.14+（grant table v2 默认，v1 需实测）。
> **最后更新**：2026-12-10
> **覆盖**：设备模型漏洞类型、hypercall 参数校验缺口、KVM ioctl 越界、从 guest 到 host 的收尾
> **参考**：Xen wiki（Hypercall Interface、Grant Tables）、KVM 内核 API 文档、QEMU 官方文档、XSA 公告索引、Linux 内核 VFIO 文档

**与既有文章的分工**：`pwn-hypervisor-qemu.md` 讲 QEMU 内部结构（MemoryRegion、address_space、设备状态机）与 CVE 复现的通用套路；本文只聚焦 Xen hypercall 与 KVM ioctl 这两条"非设备"路径，以及它们如何与设备模型漏洞拼成完整逃逸链。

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

**信号一：guest 内已是 root 且题面给出 host 侧 flag 路径**：`id` 显示 uid=0、能 `insmod`，但 `/flag` 不在 guest 里；题面明确要求"从虚拟机逃逸到宿主机"。此时攻击目标是 QEMU/Xen 进程本身，而不是 guest 内核提权，别再在 guest 里堆 heap 技巧。

**信号二：环境允许访问 `/dev/kvm` 或 QEMU monitor**：能 open `/dev/kvm` 说明有嵌套虚拟化或外层就是 KVM；能进 monitor（`Ctrl-A c` 或 `-monitor unix:`）就能直接下 `info mtree`、`info pci`、`info ramblock`，省掉大量盲猜。
monitor 里 `info ramblock` 能直接给出 RAMBlock 的 host 地址，是泄漏阶段最快的起点。

**信号三：虚拟设备由 QEMU 用户态实现（virtio-blk/net/9p、vhost-user）**：`lspci -nn` 出现 `1af4:` 厂商号的 virtio 设备，host 侧 `ps` 能看到 `qemu-system-*`；这类设备的越界直接落在 QEMU 进程堆，不经过内核，收尾路径最短。
若设备是 `vhost-user`，`ps` 里会多一个 `vhost-user-*` 进程，攻击面随之转移到那个进程的堆上。

**信号四：guest 内核可加载模块并改 PCI 配置**：能写 BAR、重映射 resource、自造 vring 描述符，是构造 guest→host 数据面的前提；只有普通用户权限时，先找 `/dev/mem`、`/dev/vfio` 或已知内核漏洞再谈逃逸。

**信号五：启动参数带 `-device`、`-sandbox` 或 `vhost=on`**：有 `-sandbox` 说明 QEMU 已套 seccomp，落地阶段要绕开 `execve`；有 `vhost=on` 说明 vring 由内核 vhost 线程消费，越界位置和用户态 QEMU 完全不同。
启动脚本、`/proc/cmdline` 与 `ps` 都能看到这些参数，先读清楚再决定路线。

Triage 决策（按序命中即停）：
1. 能进 QEMU monitor 或能写 `/dev/kvm` → 走设备模型 + KVM ioctl 路线，见第 1、3 节。
2. 环境是 Xen 双域（`xl list` 两个 domain）→ 走 grant table 与 hypercall 路线，见第 2 节。
3. 只有 guest root、无任何直通设备 → 先确认是否纯 TCG；纯 TCG 转 `pwn-hypervisor-qemu.md`。
4. 有 PCI 直通且无 vIOMMU → 优先打 `VFIO` 的 IOVA 恒等映射，见第 4 节。
5. 已拿到 host 任意读写 → 直接跳第 5 节收尾，不要再回头找新漏洞。

## 核心知识点

### 1. virtio 描述符链：guest 控制的 vring 就是任意读写原语

split virtqueue 由 desc 表、avail 环、used 环三段组成，三段的 GPA 由 guest 写进 PCI capability 或 MMIO common config（`queue_desc`、`queue_avail`、`queue_used`）。QEMU 在 `virtqueue_pop` 中用 `address_space_map` 把 GPA 翻成 host 虚拟地址后直接解引用；对 `desc.len`、`next` 下标、链长与环回绕的任何漏检，都会变成 guest 无法直接触及的 host 堆越界。virtio-9p 的 xattr 路径与 virtio-blk 的 SCSI 请求解析都出现过这类历史问题（具体编号需核对）。

used 环是反方向的写原语：设备把 `id`/`len` 写回 guest 指定的 `vring_used` GPA，若环基址落在设备状态结构或函数指针表附近，一次"正常"的完成通知就是 host 写。多队列设备每个 queue 有独立 vring，逐队列核对能找出只校验了 queue 0 的实现。

```c
struct vring_desc { uint64_t addr; uint32_t len; uint16_t flags; uint16_t next; };
struct vring_avail { uint16_t flags, idx; uint16_t ring[]; };
struct vring_used  { uint16_t flags, idx; struct vring_used_elem ring[]; };
/* 三段可被 guest 放到任意 GPA；device 常只验 addr 落在 RAM 内 */
```

失败分支：vring GPA 若落在非 RAM 的 MemoryRegion（MMIO 空洞），`address_space_map` 返回 NULL，设备走 `virtio_error` 而不是越界——先用 monitor 的 `info mtree` 确认该 GPA 属于某个 RAMBlock。

### 2. Xen hypercall：参数校验缺口与 grant table 生命周期

x86-64 下参数依次在 `rdi/rsi/rdx/r10/r8/r9`；PV guest 经 hypercall page（调用号编码在入口偏移里），HVM guest 经 `vmcall`/`vmmcall` 并把调用号放在 `rax`。Linux 侧入口按参数个数展开，最终进入 Xen 的 hypercall 分发表（按 `rax` 索引 `hypercall_table`），参数从 guest 寄存器/内存 `__copy_from_guest` 而来，校验缺口通常出在"数量取自 guest、上限没查"的地方。`GNTTABOP_map_grant_ref` 把目标域的 grant 页映射进本域，凭 `handle` 才能 `unmap`；`XENMEM_add_to_physmap` 的 `XENMAPSPACE_gmfn` 把任意 gmfn 塞进指定地址空间。后端在错误路径漏掉 unmap，或漏检 `nr_segments`、`op.count`，guest 就能重复映射同一 host 页，形成 double-map 后 UAF——这正是老的 xen-blkback 越界模式（CVE-2014 系列，XSA 编号需核对）至今仍被 CTF 复现的原因：起一个 frontend/backend 双域环境成本极低。

grant table v2 的 `GNTTABOP_copy` 用 `GNTCOPY_source_gref`/`GNTCOPY_dest_gref` 在 grant 页与本地地址之间直接搬数据，不经过本域映射，失败时同样要先看 `status` 而不是假定成功。

```c
struct gnttab_map_grant_ref {
    uint64_t host_addr;   /* 输出：本域可访问地址 */
    uint32_t flags;       /* GNTF_read | GNTF_write */
    uint16_t ref;         /* 目标域 grant 引用 */
    uint16_t dom;         /* 目标 domain id */
    int32_t  status;      /* GNTST_eok / GNTST_bad_* */
    uint32_t handle;      /* unmap 凭据，错误路径也别丢 */
};
```

失败分支：返回 `-ENOSYS` 或 `GNTST_bad_dev` 多半是 domid 没对上，或对方已 `gnttab_end_foreign_access` 回收——先 `xl list` 核对 domid，再翻后端 `dmesg`。

### 3. KVM ioctl：生命周期与结构体版本坑

`/dev/kvm` 是宿主机上一个普通字符设备，谁 open 谁就能建 VM。API 版本 12 起 `KVM_SET_USER_MEMORY_REGION` 用 `{slot, flags, guest_phys_addr, memory_size, userspace_addr}` 注册内存槽，`KVM_RUN` 每次返回即一次 vmexit。`KVM_GET_*` 系列常用 `argsz`/`nent` 做入参出参双向校验：拿旧头文件的结构体去调新 ioctl，内核按自己的 `sizeof` 拷贝，就会越界写调用方栈；`guest_phys_addr + memory_size` 的回绕也曾绕过槽重叠检查（具体修复版本需核对）。

`KVM_CREATE_VCPU` 之后还要按 `KVM_GET_VCPU_MMAP_SIZE` mmap 出共享区，`kvm_run` 的 `io`/`mmio` 字段才可用；漏掉这步只会拿到 `-EFAULT`，但结构体版本错位是真的会把内核数据写穿调用方栈。

```c
int kvm = open("/dev/kvm", O_RDWR);
assert(ioctl(kvm, KVM_GET_API_VERSION, 0) == 12);
int vm = ioctl(kvm, KVM_CREATE_VM, 0);
struct kvm_userspace_memory_region r = { .slot = 0, .memory_size = 0x200000,
    .guest_phys_addr = 0, .userspace_addr = (uint64_t)ram };
ioctl(vm, KVM_SET_USER_MEMORY_REGION, &r);
int vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
while (ioctl(vcpu, KVM_RUN, 0) == 0) { /* 读 run->exit_reason */ }
```

失败分支：`KVM_CREATE_VM` 给 `-EINVAL`，常见是嵌套虚拟化没开（`kvm_intel.nested=0`）或 `KVM_CHECK_EXTENSION` 未通过——先看 `dmesg` 里的 `kvm:` 行，别先怀疑参数。

### 4. 从 guest DMA 到 host 物理内存

设备做 DMA 用 guest 物理地址（GPA），QEMU 通过 `AddressSpace` 把它翻成 host 虚拟地址；VFIO 容器则用 `vfio_iommu_type1_dma_map` 把 IOVA 固定映射到 RAMBlock 的 HVA。没有 vIOMMU 时 IOVA 与 GPA 恒等，`vhost` 内核后端直接消费 guest 传来的 vring 地址做 `translate_desc`，内存表缺项或边界漏检，DMA 目标就落到 host 堆上。EPT/NPT 只在 IOMMU 开启时兜底；L2 的 EPT 由 L1 构造，L1 一旦被攻破，嵌套页表本身就是一条"合法"的越权通道，无需再骗过硬件。

VT-d 与 AMD-Vi 的差别只在 host 侧页表格式，guest 看到的始终是 IOVA→HPA；`iommu=pt` 只是直通模式下的恒等映射，不能当成防护。

```c
struct vfio_iommu_type1_dma_map {
    uint32_t argsz, flags;  /* VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE */
    uint64_t vaddr;         /* host 侧 RAMBlock 地址 */
    uint64_t iova;          /* guest 侧地址，无 vIOMMU 时等于 GPA */
    uint64_t size;
};
```

失败分支：`VFIO_IOMMU_MAP_DMA` 报 `-EINVAL`，先查 `argsz` 是否等于结构体大小、IOVA 与既有区间是否重叠；vhost 侧则查 `VHOST_SET_MEM_TABLE` 是否在 `VHOST_SET_VRING_ADDR` 之前下发。

### 5. 收尾：把设备越界变成 host 代码执行

拿到 host 任意读写后第一目标是泄漏：`RAMBlock` 挂在 `ram_list.blocks` 链表上，`host`、`mr` 字段直接给出 QEMU 堆地址，减去符号偏移即得 PIE 基址。第二目标是控制流：`MemoryRegionOps` 的 `.read/.write`、`QEMUFileOps` 的 `get_buffer/put_buffer`、`Object` 的 `class` 指针都在可写数据段，覆盖后触发对应回调即可跳转。QEMU 是普通用户态进程，不需要对付 SMEP，只需栈迁移，或先 `mprotect` 再跳 shellcode。
五步骨架：泄漏 host 指针 → 算 PIE 基址 → 定位回调表 → 覆盖并触发 MMIO → host 侧读 flag。

堆喷优先选同 size class 的设备状态对象（如 virtio-blk 的 `VirtIOBlock`），比盲扫 RAMBlock 稳定；QEMU 用 GLib slice 分配器，与 glibc 的 tcache 布局不是一回事。

```c
host = oob_read(leak_slot);                 /* 由 RAMBlock 字段泄漏 */
base = host - sym_off_host;                 /* QEMU PIE 基址 */
ops  = base + sym_off_mr_ops;               /* MemoryRegionOps */
oob_write(ops + off_write, stack_pivot);    /* 劫持 .write 回调 */
mmio_write(bar, 0);                         /* 触发，RIP 接管 */
```

失败分支：覆盖后立刻 `SIGSEGV` 而不是可控跳转，通常是 PIE 基址差一页，或目标 `ops` 落在只读的 `.rodata`——用 gdb 的 `info proc mappings` 复核段权限再重算。

### 6. 检测与约束：题目到底判什么

`-device` 决定暴露哪些设备（`virtio-blk-pci`、`virtio-9p-pci`、`vhost-net`），`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny` 用 seccomp 砍掉 `clone`、`execve`、`mount` 一类调用（需 libseccomp，仅 Linux 生效），所以即便拿到 QEMU 的 RIP，也常起不了 shell，只能走"读文件"路线。TCG 下 MMIO 指令由 QEMU 自己的 TCG 前端加公共 `x86_emulate` 模拟，指令译码本身也是攻击面；KVM 下同类模拟在内核 `arch/x86/kvm/emulate.c`，设备 DMA 路径则与 TCG 基本一致。CTF 的判题口径几乎都是"能读 host 上的 flag"，guest 内 root 不算通过。

另一个判据是快照/回滚是否开启：能反复重启 guest 就可以无限次试错，收尾阶段不必追求一次成功。

```shell
qemu-system-x86_64 -enable-kvm -m 512 \
  -fsdev local,id=fs0,path=/hostshare,security_model=none \
  -device virtio-blk-pci,drive=d0 -drive file=disk.img,if=none,id=d0 \
  -device virtio-9p-pci,fsdev=fs0,mount_tag=host0 \
  -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny
```

失败分支：拿到 guest root 却在 guest 里找不到 `/flag`，先确认 flag 在 host 挂载点或 init 脚本中，而不是继续在 guest 内提权——题目要的是逃逸，不是本地 root。

## 攻击链与解题流程

五步是串行的：前一步没拿到稳定原语就进下一步，后面全靠猜；任一步失败都回到 Triage 重排路线。

### Step 1：确认 hypervisor 类型与设备清单

**目的**：区分 KVM、Xen、纯 TCG，拿到 accel、设备型号与 host 侧进程名，决定后续走 ioctl 还是 hypercall。
**命令**：guest 内 `lspci -nn | grep -i virtio`、`dmesg | grep -i hypervisor`；host 侧 `ps -ef | grep qemu`、`xl info`。
**失败分支**：CPUID 无 `Hypervisor` 位且设备全是模拟 ISA，说明是 TCG 或纯用户态模拟，转 `pwn-hypervisor-qemu.md`。

### Step 2：定位 guest 可控、device 会解引用的数据面

**目的**：找出 guest 能改写、设备随后直接读写的地址，即 vring 三段 GPA、grant ref、IOVA。
**命令**：`insmod probe.ko` 打印 `queue_desc/avail/used`；`mount -t 9p -o trans=virtio host0 /mnt` 验证 9p 通路；monitor 里 `info mtree -f` 对照地址空间。
**失败分支**：设备是 legacy virtio（`VIRTIO_PCI_QUEUE_PFN`）时三段由同一 PFN 推出，改一个字段即整体搬移，别逐个找。

### Step 3：构造越界或重复映射原语

**目的**：把"guest 可控地址"变成"host 越界读写"或"同一 host 页被映射两次"。
**命令**：Xen 侧给 backend 发一个 `nr_segments` 超限的 indirect 请求，再 map 同一 `ref` 看页是否已被回收；QEMU 侧让 `desc.len` 超出 RAM 槽剩余长度。
**失败分支**：map 直接报 `GNTST_bad_gntref`，说明 ref 已被对方 `gnttab_end_foreign_access` 回收，改从 `XENMAPSPACE_gmfn` 侧切入。

### Step 4：泄漏 host 地址

**目的**：把越界读转成 QEMU 堆指针与 PIE 基址，为覆盖回调做准备。
**命令**：越界读按页扫 `RAMBlock` 附近的 `host`/`mr` 字段；Xen 侧读映射页头部与已知结构比对；host 侧 gdb `p/x ram_list` 校验。
**失败分支**：泄漏值落在 Xen 直接映射区而不是 QEMU 堆，先按 `__va`/`__pa` 关系反推，别直接拿来做偏移。

### Step 5：覆盖回调并落地

**目的**：劫持 `MemoryRegionOps`、`QEMUFileOps` 或 `Object.class`，在 host 上下文读 flag 或起 shell。
**命令**：覆盖后写 BAR 触发 `.write`；seccomp 禁止 `execve` 时改用 `open/read/write` 的 ROP；必要时 `mprotect` 后跳 shellcode。
**失败分支**：触发即段错误多为 PIE 基址偏差；用 `-d in_asm` 或 gdb attach 复核回调地址，再决定是否换目标 ops。

## 常见变体与绕过

- legacy virtio 与 virtio 1.0 的 vring 下发方式不同：前者靠 `QUEUE_PFN` 一个页框号，后者要分别写 `queue_desc/avail/used` 三个地址，攻击面从"改一页"变成"改三段"。
- vhost-kernel 与 vhost-user 的消费方不同：前者在内核线程里解析 vring，越界落在内核；后者在另一个用户态进程，越界直接打后端堆。
- 无 vIOMMU 的 VFIO 直通把 IOVA 退化为 GPA，guest 可让设备 DMA 到任意 host 物理地址，是最省事的"半成品任意写"。
- Xen PV 与 HVM 的入口不同：PV 走 hypercall page，HVM 走 `vmcall`，但 grant 表语义一致，payload 可复用。
- `-sandbox` 只拦系统调用不拦内存破坏：拿到 RIP 后优先用已有 fd 做 `openat/read/write`，或改 `MemoryRegion` 的 `ops` 让 QEMU 自己读文件。
- 多队列与 indirect descriptor（`VRING_DESC_F_INDIRECT`）会额外引入一层 guest 控制的描述符表，校验点更多，适合找漏检。

## 工具与脚本模板

guest 侧先摸清设备与 hypervisor，三条命令即可分辨 KVM、Xen 与 TCG：

    lspci -nn | grep -i virtio
    for d in /sys/bus/virtio/devices/*; do
      printf '%s device=%s\n' "$d" "$(cat "$d/device")"
    done
    dmesg | grep -iE 'xen|kvm|virtio|Hypervisor'

`lspci -nn` 里的 `1af4:` 是 virtio 厂商号；`/sys/bus/virtio/devices` 每个目录对应一个 virtqueue 设备；`dmesg` 用来确认 accel，避免在 TCG 环境里找 KVM ioctl。
若 `lspci` 只报 `1af4:1000/1001` 这类 legacy ID，vring 走 `QUEUE_PFN`，第 2 步要按"单页框"处理。

host 侧用 gdb 附加 QEMU，直接取 RAMBlock 与段权限，省去从 guest 盲扫：

    gdb -p $(pgrep -f qemu-system-x86_64) \
      -ex 'set pagination off' \
      -ex 'p/x ram_list' \
      -ex 'p/x ((RAMBlock*)ram_list.blocks.lh_first)->host' \
      -ex 'info proc mappings'

`ram_list.blocks.lh_first` 是首个 RAMBlock；`->host` 给出 host 虚拟基址；`info proc mappings` 用来对照 PIE 段与只读页，判断 `ops` 是否可写。
若 QEMU 只开了 gdbstub（`-s`），`ram_list` 同样可读，不必 attach，能少打断一次时序。

落地前确认 seccomp 与嵌套虚拟化状态，避免白写 shellcode：

    grep Seccomp /proc/$(pgrep -f qemu-system)/status
    cat /sys/module/kvm_intel/parameters/nested
    ls -l /dev/kvm

`Seccomp: 2` 表示过滤已启用，`execve` 会被拒绝；`nested` 为 `N` 时 guest 内无法再开 KVM；`/dev/kvm` 权限决定能否直接构造 ioctl。
`Seccomp: 0` 说明根本没开过滤，落地阶段直接 `execve` 起 shell 即可，不必绕 ROP。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 guest root 当逃逸成功 | 题面 flag 在 host，guest 内读不到 | 以"能否读 host 文件"判成败，不看 uid |
| vring 地址填成 guest 虚拟地址 | 设备读到 0 或直接 `virtio_error` | vring 三段要填 GPA，先做 `virt_to_phys` |
| 用旧头文件结构调 `KVM_GET_*` | 返回 `-E2BIG` 或调用方栈被踩 | `argsz` 填当前结构体的 `sizeof`，按内核版本对齐 |
| grant 只 map 不 unmap | 后端回收页后映射仍有效，读到已释放内存 | 保存 `handle`，失败路径也补 `unmap` |
| 以为 `-sandbox` 只限制设备 | 落地时 `execve` 直接 EPERM | 改用 `open/read/write` ROP 或借 QEMU 自身读文件 |
| TCG 下照抄 KVM 的 MMIO 假设 | 指令模拟报 emulate 失败 | 先确认 accel，再决定打 QEMU 译码还是内核 `emulate.c` |

## 进阶方向

- vhost-user 后端进程的堆布局与跨进程越界：vring 地址由前端 guest 控制，后端在另一个进程里解析，可利用面比 QEMU 更大。
- AMD SEV / Intel TDX 下加密页对 DMA 的影响：设备看到的密文与 guest 视角不一致，传统"改描述符再读"会失效。
- Xen altp2m 与 `VM_EVENT` 监控：题目若开了 introspection，guest 对页表的改动会被 host 观察，需先绕监控再谈越权。
- `MemoryRegion` alias 与 `ioeventfd` 的竞争：同一段 GPA 被多个 alias 指向，注销与重映射之间存在窗口，适合做 race。
- 用 syzkaller 对 `/dev/kvm` 的 ioctl 做覆盖率引导 fuzz，重点是 `KVM_GET_*` 的 size 字段与嵌套状态结构。

## 参考来源

1. Xen wiki：Hypercall Interface — https://wiki.xenproject.org/wiki/Hypercall_Interface ，访问于 2026-12-10
2. Xen wiki：Grant Tables — https://wiki.xenproject.org/wiki/Grant_Tables ，访问于 2026-12-10
3. Linux 内核文档：KVM API（Documentation/virt/kvm/api.rst）— https://docs.kernel.org/virt/kvm/api.html ，访问于 2026-12-10
4. QEMU 官方文档 — https://www.qemu.org/docs/master/ ，访问于 2026-12-10
5. Xen Security Advisories 索引 — https://xenbits.xen.org/xsa/ ，访问于 2026-12-10
6. Linux 内核文档：VFIO — https://docs.kernel.org/driver-api/vfio.html ，访问于 2026-12-10
