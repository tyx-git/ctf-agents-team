---
title: "CTF Pwn - KVM/虚拟化逃逸"
categories: ["pwn"]
topics:
  - "QEMU 设备模型与 MMIO/PIO 校验"
  - "virtio 队列、描述符与后端拷贝"
  - "KVM ioctl 与 VM-exit 路径"
  - "guest 到 host 的逃逸利用链"
  - "嵌套虚拟化与调试环境"
signals:
  - "启动命令含 -device virtio-* 或 -vga，题目附带 qemu 与 rootfs"
  - "guest 内 lspci 看到 1af4:1000 系列 Red Hat/QEMU 虚拟设备"
  - "存在可 mmap 的 /sys/bus/pci/devices/*/resource0 BAR"
  - "崩溃表现为 host 侧 qemu 进程 core dump，guest 无异常"
  - "guest 内核日志含 virtio_blk/virtio_net/virtio_gpu 的 probe 信息"
  - "题目描述提到云环境、虚拟机逃逸，flag 位于 host 目录"
  - "guest 内存在 /dev/kvm 与 KVM_* ioctl 编号"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - KVM/虚拟化逃逸

> **适用版本**：QEMU 5.0–9.x 的 `hw/virtio`、`hw/pci`、`hw/usb`、`hw/display` 设备模型；Linux KVM 5.15–6.12；Firecracker/Cloud Hypervisor 作为最小设备模型对照
> **最后更新**：2026-12-13
> **覆盖**：QEMU 设备模型与地址空间注册、MMIO/PIO 参数校验缺陷、virtio 队列与描述符处理、KVM ioctl 与 VM-exit、guest→host 逃逸链、嵌套虚拟化与调试
> **参考**：qemu.org 文档、kernel.org KVM API、OASIS virtio 规范、NVD CVE-2020-14364、NVD CVE-2019-14378、syzkaller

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

### 判读判据

- 看到启动命令里 `-device virtio-net-pci`/`-device virtio-blk-pci` → 说明设备模型在 host 的 `hw/virtio/*.c`，逃逸目标是 qemu 进程。
- 看到 `lspci` 输出 `1af4:1000` 系列 → 说明是 virtio 传统/现代设备，队列寄存器在 BAR 中，guest 可直接读写。
- 看到 `/sys/bus/pci/devices/0000:00:04.0/resource0` 存在且可 mmap → 说明 MMIO 直通到设备模型，最省事的触发路径已具备。
- 看到 host 上 qemu 进程崩溃而 guest 无任何异常 → 说明漏洞在设备模型，guest 只是投递恶意输入的一方。
- 看到题给 `qemu-system-x86_64` 的补丁或定制源码 → 说明考点是某个具体设备文件，先 diff 官方版本。
- 看到 `-M q35` 与 `-device pcie-*` → 说明走 PCIe 配置空间与 BAR 重映射，注意 `pci_config_read/write` 的回调。
- 看到 `-netdev user` 或 `-netdev tap` → 说明 slirp/tap 后端可选，slirp 是 historically 高危的软件栈。
- 看到 guest 内 `/dev/kvm` 可读 → 说明题目可能考嵌套虚拟化，攻击面从设备模型转为 L1 hypervisor。
- 看到 `-object memory-backend-*` 或 `-mem-path` → 说明有共享内存区域，guest 与 host 同页是提权捷径。
- 看到 vhost-user 或 `-chardev socket` → 说明后端在独立进程，打穿后端不等于打穿 hypervisor，目标要重新确认。

### 决策路线

- 看到可 mmap 的 BAR → 先做偏移扫描，找出读写有副作用的寄存器，再逆设备状态机。
- 看到 virtio 设备 → 先手工构造一个合法描述符环跑通，再逐步破坏 `len`/`next` 字段。
- 看到 qemu 版本旧（≤4.2） → 优先查 USB/9p/slirp 的已知问题，复现成本最低。
- 看到题目给源码仓库 → `git log` 找最近一次对目标设备的修改，漏洞通常就在那。
- 看到 host 开了 KASAN 或 ASan → 直接用崩溃栈定位，不必读完设备代码。
- 看到 guest 侧只能读不能写 BAR → 改用 PIO 或 PCI 配置空间写，权限差异常被忽略。
- 看到 flag 在 host 上而 guest 无法联网 → 利用点必须能执行 host 命令，目标锁定 qemu 进程的任意写。

### 补测清单（按序执行，命中即止）

1. `lspci -nn` 与 `cat /proc/iomem` 确认设备型号与 BAR 物理地址。
2. `ls -l /sys/bus/pci/devices/*/resource*` 确认哪些 BAR 可 mmap、大小多少。
3. 在 guest 内 `devmem 0x<bar> 32` 读一次寄存器，确认 MMIO 通路有效。
4. 在 host 上 `pgrep -a qemu` 并 attach gdb，确认能断在目标设备的 read/write 回调。
5. 用最小描述符环让设备正常收发一次，建立"能工作"的基线。
6. 逐字段污染 `len`/`addr`/`flags`，观察 host 崩溃点落在哪个缓冲区。

## 核心知识点

### QEMU 设备模型与地址空间

- 设备通过 `MemoryRegionOps` 暴露读写回调：`.read`、`.write`、`.impl.min_access_size`、`.impl.max_access_size`、`.valid.min_access_size`、`.valid.max_access_size`。
- `valid` 与 `impl` 的区别是：`valid` 决定 QEMU 是否接受该宽度访问，`impl` 决定回调实际能处理多大，两者不配就会产生越界或未定义行为。
- MMIO 区域用 `memory_region_init_io` 注册，再 `pci_register_bar` 挂到 BAR；PIO 用 `memory_region_init_io` + `pci_register_bar(..., PCI_BASE_ADDRESS_SPACE_IO, ...)`。
- PCI 配置空间由 `pci_config_read/write` 回调处理，`config_read` 里若按 `addr` 直接索引表，越界读会泄露相邻字段。
- 设备状态机通常用 `QEMU_BUILD_BUG_ON` 固定结构体大小，CTF 补丁常把某个数组改小而不改校验。
- `-device` 的 `addr`/`romfile` 等属性由 `Property` 表暴露，属性 setter 也是攻击面，且常被忽略。
- DMA 由设备主动发起，`pci_dma_read/pci_dma_write` 的地址来自 guest，长度来自设备描述符，二者都必须校验。
- `MemoryRegion` 支持别名与子区域，`container` 可能把多个 BAR 映射到同一段地址，扫描时要按 `info mtree` 的实际布局来。
- 设备热插拔路径（`device_add`/`device_del`）会重新走 realize/unrealize，生命周期错误常在这里。
- qemu 的 `-trace` 事件可以按设备过滤，是观察 guest 输入如何进入回调的最快手段。

### MMIO/PIO 的参数校验缺陷

| 缺陷类型 | 判据 | 典型后果 |
| --- | --- | --- |
| 宽度未校验 | 8 字节写 4 字节寄存器 | 相邻寄存器被覆盖 |
| 偏移未校验 | `addr - base` 直接当数组下标 | 结构体越界读写 |
| 长度字段信任 | 描述符 `len` 大于缓冲 | 堆溢出 |
| 状态机跳过 | 未检查 `enabled` 就处理请求 | 空指针/野指针 |
| 索引未限 | `queue_index` 超 `VIRTIO_QUEUE_MAX` | 越界取函数指针 |
| 配置空间越界 | `config_read` 按 `addr` 索引 | 信息泄露 |

- MMIO 回调签名是 `uint64_t (*read)(void *opaque, hwaddr addr, unsigned size)`，`size` 取值 1/2/4/8，`addr` 是相对区域起始的偏移。
- 若 `.valid.max_access_size` 未设置，QEMU 默认允许到 8 字节，设备代码只处理 4 字节时就会读写超出寄存器宽度。
- 写回调里常见模式是 `regs[addr >> 2] = value`，只要 `addr` 超过区域大小就会写到 `regs` 之外。
- PIO 的 `size` 同样来自 guest 的 `out` 指令，`ioport` 区域未做边界检查时效果与 MMIO 相同。
- 部分设备把寄存器区映射为 `MemoryRegion` 数组，`addr` 先在数组间分发，分发函数用 `if/else` 链时容易漏掉默认分支。
- `pci_dma_read` 的返回值必须检查，失败时继续用未初始化的栈缓冲是常见 CTF 漏洞点。
- 迁移（migration）代码里的 `vmstate` 字段若与实际结构体不一致，`loadvm` 会按旧布局写新结构体，也是可利用的越界。
- `qemu_iovec`/`iov` 的长度字段全部来自 guest，`iov_from_buf` 之前必须确认 `iov_size` 足够。

```c
/* 依赖：qemu 源码树；一个只校验了偏移、没校验宽度的写回调 */
static void vuln_mmio_write(void *opaque, hwaddr addr, uint64_t val,
                            unsigned size)
{
    VulnState *s = opaque;
    /* 缺少 if (size != 4) return; 与 if (addr + size > 0x100) return; */
    if (addr >= 0x100)
        return;
    s->regs[addr >> 2] = (uint32_t)val;   /* size=8 时写入越界 */
}
```

### virtio 队列与描述符处理

- virtio 的 split ring 由 `desc[]`、`avail`、`used` 三部分组成，guest 写 `avail`，设备写 `used`。
- 描述符 `struct vring_desc { __virtio64 addr; __virtio32 len; __virtio16 flags; __virtio16 next; }`，`len` 与 `next` 完全由 guest 控制。
- `virtqueue_pop` 会通过 `virtqueue_map_desc` 把描述符映射成 `iov`，此后 `iov_from_buf`/`iov_to_buf` 按 `iov_len` 拷贝。
- 设备若在 `virtqueue_pop` 之前就按 `desc[i].len` 分配缓冲，就能用超大 `len` 造成整数溢出。
- `next` 形成链时没有环检测，恶意链可让同一描述符被处理多次，造成 double free 或重复计数。
- 现代设备（`VIRTIO_F_VERSION_1`）用 `virtio_1_0` 布局，传统设备用 legacy 布局，寄存器偏移不同，扫描前要确认。
- `vring_used_elem.len` 是设备回填给 guest 的实际长度，若设备少写或多写，guest 侧会读到越界数据。
- `vhost` 把队列处理后移，`vhost-user` 再移到独立进程，攻击面边界随之改变。
- `virtio-net` 的 `virtio_net_receive` 会按 `iov` 拼包，长度校验缺失时可直接溢出 host 堆。
- `virtio-9p` 的请求解析层次深、字段多，历史漏洞密集，是 CTF 常客。

### KVM ioctl 与 VM-exit

- 用户态通过 `/dev/kvm` 的 ioctl 管理虚拟机：`KVM_GET_API_VERSION`、`KVM_CREATE_VM`、`KVM_CREATE_VCPU`、`KVM_SET_USER_MEMORY_REGION`、`KVM_RUN`。
- `KVM_RUN` 返回即表示一次 VM-exit，`KVM_GET_REGS`/`KVM_GET_SREGS` 读取退出时的寄存器状态。
- 内存插槽用 `struct kvm_userspace_memory_region` 描述：`slot`、`guest_phys_addr`、`memory_size`、`userspace_addr`、`flags`。
- 四个字段不匹配（例如 `memory_size` 超过实际 mmap）会让 guest 访问到 host 进程的其他映射，是最直接的越界通道。
- EPT 违规的 exit reason 是 `EXIT_REASON_EPT_VIOLATION(48)`，IO 指令是 `EXIT_REASON_IO_INSTRUCTION(30)`，MSR 访问是 `EXIT_REASON_MSR_WRITE(32)`。
- 大多数设备模拟在 QEMU 用户态完成，KVM 内核模块只负责 CPU 与内存虚拟化；CTF 逃逸题的目标通常是 qemu 进程而非 kvm.ko。
- 嵌套虚拟化时 L1 的 KVM 需要处理 L2 的 exit，`nested_vmx_*`/`nested_svm_*` 的校验缺失是 L1→L0 的经典路径。
- `KVM_SET_CPUID2` 的叶子数量与 `nent` 不一致会造成越界读写，属于 ioctl 参数校验类。
- `KVM_GET_SUPPORTED_CPUID` 返回的数组长度由内核决定，用户态按固定大小接收就会截断或溢出。
- `KVM_CREATE_IRQCHIP`、`KVM_IRQ_LINE` 等中断路径的状态机缺陷可导致 host 侧 UAF。

### 嵌套虚拟化与调试

- 嵌套开关：L0 用 `kvm-intel.nested=1` 或 `kvm-amd.nested=1`，L1 的 qemu 加 `-cpu host` 才能把 VMX/SVM 暴露给 L2。
- 在 L1 里再起 qemu 时，L2 的 exit 会先被 L1 的 KVM 处理，只有 L1 处理不了的才上抛 L0，调试时要看清栈在哪一层。
- `qemu -s -S` 打开的是 guest 的 gdbstub，不是 host 进程调试端口；调设备模型必须 `gdb -p $(pgrep qemu)` 附加 host 进程。
- host 侧调试建议编译带 `--enable-debug` 与 `-O0` 的 qemu，配合 `-d unimp,guest_errors` 打印未实现访问。
- `info mtree`、`info qtree`、`info pci` 在 monitor 里能直接看到地址空间与设备树，是定位 BAR 的最快方式。
- `-trace events=...` 或 `-d trace:...` 能按事件名过滤，避免海量日志。
- 用 `crash`/`gdb` 分析 host core 时，设备状态在 `VulnState` 结构体里，先按 `opaque` 指针找回。
- `perf record -g -p $(pgrep qemu)` 可以看 guest 触发时 host 的热点函数，适合在无符号环境下定位。
- `valgrind` 对 qemu 支持有限，优先用 ASan 编译；`-fsanitize=address` 下 qemu 会拒绝部分加速，需关 KVM。
- `virtme-ng` 适合快速迭代 guest 内核，避免每次重做 rootfs。

```bash
# 依赖：qemu-system-x86_64、gdb、pciutils；host 侧调试设备模型
qemu-system-x86_64 -M q35 -m 2G -smp 2 \
  -kernel ./bzImage -append "console=ttyS0 root=/dev/vda" \
  -drive file=./rootfs.img,format=raw,if=virtio \
  -device virtio-net-pci,netdev=n0 -netdev user,id=n0 \
  -nographic -monitor unix:/tmp/mon,server,nowait
gdb -q -p "$(pgrep -n qemu-system-x86_64)" \
  -ex 'set pagination off' -ex 'b virtio_net_receive'
```

### 从 guest 到 host 的利用链

- 第一步永远是"确定原语落在 host 的哪个分配器"：qemu 用 `g_malloc`（glibc）与 `qemu_memalign`，堆布局与普通用户态进程一致。
- 越界写通常先覆盖相邻 `VirtQueue` 或 `VirtIODevice` 的字段，把 `vq->vring.desc` 指到可控内存，从而获得任意读写。
- 若只能越界读，先用它泄露 qemu 的 PIE 基址与堆地址，再决定后续写目标。
- 覆盖函数指针优先选 `MemoryRegionOps` 表或 `QEMUFileOps`，调用时机稳定且参数可控。
- 拿到任意写后，改 `qemu_set_irq` 相关的回调链，或直接写 `__free_hook`/`exit_funcs`（glibc 版本允许时）。
- 更稳的路线是"写 qemu 进程的 `environ` 指针 + 触发 `system()`"，但需要能找到 libc 基址。
- 最终目标是执行 host 命令读 flag，`/bin/sh -c 'cat /flag'` 是最短路径；若 qemu 被 seccomp 限制，改读文件而非起 shell。
- guest 侧投递输入要保持可控节奏：virtio 队列的 `avail->idx` 递增太快会掩盖竞争窗口。
- 逃逸链完成后要验证 qemu 进程仍存活，否则 flag 可能来不及写出。
- 若题目只要求"崩溃在 host"，则定位到具体设备回调即可，不必构造完整利用。

## 攻击链与解题流程

### Step 1 确认虚拟化层次与目标进程

**目的**：判断漏洞在 guest 内核、host 设备模型还是 L1 hypervisor，避免打错层。

**命令**：

```text
lspci -nn | grep -i -E "virtio|qemu|red hat"
ls -l /sys/bus/pci/devices/*/resource*
pgrep -a qemu-system
cat /proc/cpuinfo | grep -m1 -o -E "vmx|svm"
```

**失败分支**：若 `lspci` 里没有 virtio 设备，检查 qemu 是否用了 `-device` 而非默认 `-vga std`；若 guest 内看不到 `/dev/kvm`，说明题目不考嵌套，回到设备模型路线。

### Step 2 建立 MMIO/PIO 基线

**目的**：确认能稳定读写目标寄存器，并测出哪些偏移会改变设备状态。

**命令**：

```text
devmem 0xfe000000 32
devmem 0xfe000010 32 0x1
cat /proc/iomem | grep -i -A1 virtio
```

**失败分支**：若 `devmem` 触发 SIGBUS，说明该 BAR 是 64 位或未映射，改用 `resource0` mmap 后按 8 字节访问；若写入后设备消失，说明命中了复位寄存器，需要重新枚举。

### Step 3 构造合法 virtio 请求

**目的**：先让设备正常处理一次请求，得到"无漏洞时的行为"作为对照组。

**命令**：

```python
import mmap, os, struct
fd = os.open("/sys/bus/pci/devices/0000:00:04.0/resource0", os.O_RDWR | os.O_SYNC)
bar = mmap.mmap(fd, 0x1000, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
bar[0x14:0x18] = struct.pack("<I", 1)      # queue sel
bar[0x1c:0x20] = struct.pack("<I", 0)      # queue ready
```

**失败分支**：若 `mmap` 返回 `EACCES`，说明 BAR 是只读或需要先使能 `PCI_COMMAND_MEMORY`（配置空间 0x04 位 1）；若写 `queue ready` 后设备无反应，检查 `queue num` 是否超过 `VIRTIO_QUEUE_MAX`。

### Step 4 污染描述符并放大为越界

**目的**：把"设备接受请求"变成"host 堆越界写"，并确定落在哪个 slab。

**命令**：

```text
gdb -p $(pgrep -n qemu-system-x86_64) -ex 'b virtqueue_map_desc' -ex c
# guest 侧继续投递 len 超大的描述符
dmesg | tail -20
```

**失败分支**：若 gdb 断不下来，说明符号缺失，改用 `-d guest_errors` 或 ASan 版 qemu 直接看报告；若越界不崩，说明 `iov` 被截断，需要把 `len` 设成刚好跨页的值。

### Step 5 兑现 host 任意写并取 flag

**目的**：把越界升级为可控写，执行 host 命令读出 flag，同时保持 qemu 存活。

**命令**：

```text
# host 侧观察
ps -o pid,rss,cmd -p $(pgrep -n qemu-system-x86_64)
ls -l /flag /root/flag* 2>/dev/null
# guest 侧触发最终写入
./exploit
```

**失败分支**：若写 `__free_hook` 后进程直接 abort，说明 glibc 版本不匹配，改用 `exit_funcs` 或 `MemoryRegionOps` 表；若 host 有 seccomp 阻止 `execve`，改为写文件路径并让 qemu 自己读。

## 常见变体与绕过

- **MMIO 宽度越界**：8 字节写 4 字节寄存器；判据是写后相邻寄存器值变化，且 host 无报错。
- **virtio 描述符长度溢出**：`len` 为 `0xffffffff` 触发 32 位回绕；判据是 host 分配器返回极小缓冲后立刻 ASan 报错。
- **描述符环未检环**：`next` 指回自身；判据是同一请求被处理两次，`used->idx` 一次加 2。
- **PCI 配置空间越界读**：`config_read` 按 `addr` 索引；判据是读到相邻设备的 vendor id 而非 `0xffff`。
- **DMA 地址未校验**：设备按 guest 给的 `addr` 写 host 内存；判据是 guest 收到自己未提交的数据。
- **热插拔生命周期 UAF**：`device_del` 后队列仍被引用；判据是删除设备后再次投递请求，host 崩在 `virtqueue_pop`。
- **迁移字段错位**：`vmstate` 与实际结构体不一致；判据是 `loadvm` 后设备字段出现固定偏移的错位值。
- **vhost 边界误判**：后端在独立进程；判据是打穿后端后只能读后端进程的文件系统，flag 不在其中。
- **嵌套 exit 上抛缺失**：L1 未处理 L2 的 `MSR_WRITE`；判据是 L2 触发后 L1 的 qemu 崩溃而非 L0。
- **属性 setter 注入**：`-device` 的字符串属性未转义；判据是属性值里带路径分隔符时行为改变。

## 工具与脚本模板

- `qemu-system-x86_64 -M q35 -device virtio-net-pci,...`：起题环境，`-M q35` 决定 PCIe 拓扑。
- `qemu monitor`（`-monitor unix:...`）：`info mtree`/`info qtree`/`info pci` 查地址空间与设备树。
- `lspci -nn -vv`：guest 内确认设备与 BAR，`-vv` 能看到 capability 链。
- `setpci -s 00:04.0 COMMAND=0x2`：使能 MEMORY 空间，解决 mmap 前的权限问题。
- `devmem 0xADDR 32 [VAL]`：busybox 自带，最轻量的 MMIO 读写。
- `gdb -p $(pgrep qemu)`：attach host 进程调设备模型，和 `-s` 的 guest gdbstub 是两回事。
- `crash` / `gdb` + host core：按 `opaque` 找回设备状态结构体。
- `kvm-unit-tests`：验证 KVM 行为与 exit reason 的单元测试框架。
- `syz-execprog`：复用 syzkaller 的 PCI/virtio 描述做输入变异。
- `virtme-ng`：快速启动自定义 guest 内核，省去重做 rootfs。
- `perf record -g -p <qemu>`：无符号环境下定位热点回调。
- `qemu -d unimp,guest_errors,trace:virtio_*`：观察未实现访问与 virtio 事件。
- `strace -f -e trace=ioctl,read,write -p <qemu>`：看 guest 输入如何转成 host 系统调用。
- `pwntools`：构造描述符字节流与计算偏移，`p64/p32` 直接拼环。

```python
# 依赖：pwntools；构造 virtio split ring 的最小可用骨架
from pwn import p16, p32, p64

BASE = 0x1000
def desc(addr, ln, flags, nxt):
    return p64(addr) + p32(ln) + p16(flags) + p16(nxt)

ring  = desc(BASE + 0x200, 0x1000, 1, 0)      # NEXT -> 自身, 制造环
ring += desc(BASE + 0x100, 0xffffffff, 0, 0)  # 超大 len, 触发回绕
avail = p16(0) + p16(1) + p16(0)              # flags/idx/ring[0]
with open("ring.bin", "wb") as f:
    f.write(ring + avail)
print("ring size", len(ring) + len(avail))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `mmap resource0` 失败 | PCI COMMAND 未使能 MEMORY | `setpci` 写 0x04 位 1 后重试 |
| gdb 断不到设备回调 | 用了 `-s` 连到 guest gdbstub | 改为 `gdb -p` 附加 host qemu 进程 |
| 越界写后 host 不崩 | 写进了同页 padding | 调整 `len` 让跨页，或换设备对象 |
| `devmem` 报 SIGBUS | 访问了 64 位 BAR 的高 32 位 | 先用 4 字节读低半部再拼 |
| virtio 请求被忽略 | `queue ready` 顺序或 `queue sel` 错 | 按规范先写 num/sel/desc 再 ready |
| 打穿 vhost-user 后端仍拿不到 flag | 后端是独立进程 | 把目标改回 qemu 主进程的设备模型 |

- 验证：host qemu 进程在断点处停下，且 `bt` 显示目标设备函数，才算真正命中攻击面。
- 验证：guest 侧读到的 `used->idx` 与设备处理次数一致，才算队列跑通。
- 验证：ASan 报告中的越界长度与构造的 `len` 差值吻合，才算原语可控。
- 验证：修改后的 PoC 在干净快照上重跑 3 次成功率 100%，才算稳定。
- 验证：host 侧 `id` 或读到的 flag 内容正确，且 qemu 未退出，才算收尾合格。

## 进阶方向

- 为 `virtio-net` 写一个只保留 receive 路径的最小设备模型，量化描述符长度校验缺失的可利用窗口。
- 比较 QEMU 4.2 与 8.0 的 `virtio-9p` 请求解析，找出被修复但仍可绕过的字段组合。
- 在开启嵌套虚拟化的环境里让 L2 触发 `MSR_WRITE`，观察 L1 与 L0 的 exit 处理差异。
- 用 syzkaller 的 PCI 描述对 `-device virtio-*` 跑 24 小时，统计崩溃分布。
- 研究 `KVM_SET_USER_MEMORY_REGION` 的 slot 复用逻辑，构造跨 slot 的越界映射。
- 给 qemu 加 ASan 并跑完整启动流程，记录哪些路径在无 KVM 时不可达。
- 设计一个"只读 BAR"的逃逸题，验证在无写权限时是否仍可通过 DMA 完成利用。

## 参考来源

- QEMU 官方文档（设备模型与调试选项）——https://www.qemu.org/docs/master/ （访问于 2026-12-13）
- Linux 内核文档：KVM API——https://docs.kernel.org/virt/kvm/api.html （访问于 2026-12-13）
- OASIS virtio 规范（队列与描述符布局）——https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html （访问于 2026-12-13）
- QEMU 源码仓库——https://github.com/qemu/qemu （访问于 2026-12-13）
- syzkaller 系统调用模糊测试器——https://github.com/google/syzkaller （访问于 2026-12-13）
- NVD：CVE-2020-14364（QEMU USB 越界访问）——https://nvd.nist.gov/vuln/detail/CVE-2020-14364 （访问于 2026-12-13）
- NVD：CVE-2019-14378（QEMU slirp 堆溢出）——https://nvd.nist.gov/vuln/detail/CVE-2019-14378 （访问于 2026-12-13）
- KVM 单元测试项目——https://gitlab.com/kvm-unit-tests/kvm-unit-tests （访问于 2026-12-13）
