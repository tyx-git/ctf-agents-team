---
title: "CTF Pwn - GPU/图形驱动攻击面"
categories: ["pwn"]
topics:
  - "DRM ioctl 入口与 UAPI 结构校验"
  - "GEM/TTM 与 DMA/命令缓冲映射"
  - "ioctl 模糊测试与 KASAN 定位"
  - "用户态驱动与 shader 编译器类型混淆"
  - "virtio-gpu/virgl 最小调试环境"
signals:
  - "存在 /dev/dri/renderD128 或 /dev/dri/card0，ioctl 号以 DRM_IOCTL_ 开头"
  - "dmesg 出现 drm: 前缀或加载了 xxx_drm/virtio_gpu/i915/amdgpu 模块"
  - "题目提供带 ioctl 的 .ko 与 qemu 启动脚本，flag 在 host 或 rootfs 中"
  - "UAPI 头含 struct drm_xxx，字段里有 width/height/stride/offset/size"
  - "崩溃为 general protection fault，调用栈含 drm_ioctl"
  - "存在 mmap 到 GEM/TTM 对象或 dma_buf 导入导出的路径"
  - "qemu 启动参数含 -vga virtio 或 -device virtio-gpu-pci"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - GPU/图形驱动攻击面

> **适用版本**：Linux 5.15–6.12 的 DRM 子系统与 Mesa 22–24；virtio-gpu 行为以 QEMU 7–9 为准；Windows 侧 WDDM/dxgkrnl 仅作对照，不做偏移承诺
> **最后更新**：2026-12-13
> **覆盖**：DRM ioctl 入口与权限位、UAPI 结构校验缺陷、GEM/TTM 与 DMA-BUF 生命周期、shader 编译器与 UMD 类型混淆、KASAN/ syzkaller 模糊测试、virtio-gpu 调试环境搭建
> **参考**：kernel.org DRM UAPI 文档、Mesa 仓库、Khronos Vulkan/SPIR-V 规范、syzkaller、virglrenderer、NVD CVE-2022-20186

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

- 看到 `/dev/dri/` 下有 `renderD128` 且模块是 `virtio_gpu` → 说明题目用 virtio-gpu 模拟，真正后端在 QEMU 的 `hw/display/virtio-gpu*.c`，攻击面在 host 侧。
- 看到 `dmesg | grep -i drm` 打出 `Initialized <drv> 1.0.0` → 说明 DRM 驱动 probe 完成，`card0` 的 ioctl 可用，而不只是 sysfs 属性。
- 看到请求号形如 `0xc0186400`（`_IOWR`、方向读写、长度 0x18）→ 说明参数结构体 24 字节，长度编码进请求号，先对齐 UAPI 头再谈漏洞。
- 看到 UAPI 结构含 `width/height/stride` 且驱动按 `width*height*bpp` 分配 → 说明整数溢出候选，优先试 0x40000000 级别的尺寸。
- 看到 `general protection fault` 且栈顶在 `drm_ioctl`/`xxx_ioctl` → 说明用户参数被当内核指针或数组下标使用，属于最直接的参数校验缺失。
- 看到 `MemoryRegionOps` 未设置 `.valid.max_access_size` → 说明 guest 可以用 8 字节访问 4 字节寄存器，是 MMIO 越界的典型入口。
- 看到 `mmap` 到 GEM 对象后还能改 `drm_gem_object` 元数据 → 说明用户页与内核对象同页，存在"直接改结构体"的捷径。
- 看到 `dma_buf`/PRIME 的 import/export → 说明可跨驱动或跨进程共享页，refcount 与 size 不一致是主要缺陷点。
- 看到 shader 编译入口（GLSL/SPIR-V）只在用户态 → 说明类型混淆发生在 UMD 进程内，必须再找到进入内核的通道才算出题。
- 看到题目只给用户态 ICD 而没有内核模块 → 说明是 UMD 漏洞题，目标通常是合成器/浏览器进程的任意读写，而非提权。

### 决策路线

- 看到 ioctl 直接 `copy_from_user` 大结构 → 先按字段做边界模糊测试，不要先读完整源码。
- 看到 `size` 参与乘法或移位 → 立刻试 `0x1000*0x1000*4`、`0xffffffff+1` 这类溢出组合。
- 看到 MMIO 寄存器表 → 先映射 BAR，再逐偏移读写，观察哪个偏移会改变内核对象状态。
- 看到 KASAN 报告 → 直接按 shadow 偏移定位越界对象，再缩成可复现 PoC，不要从头审计。
- 看到 shader 编译器 → 先在用户态复现崩溃，再评估是否有共享内存通道进内核，多数题到不了内核。
- 看到 DMA-BUF 导入 → 优先查 `sg_table` 与 `dma_buf_ops` 的 refcount，UAF 比溢出更容易稳定利用。
- 看到只给 rootfs + qemu → 先用 `virtio-gpu-pci` 把环境跑起来，再决定打 host 还是 guest 内核。

### 补测清单（按序执行，命中即止）

1. `ls -l /dev/dri` 与 `dmesg | grep -iE "drm|gpu"` 确认节点与驱动名。
2. `cat /sys/kernel/debug/dri/*/name` 与 `modetest -c` 确认 KMS 通道真的能打开。
3. 在 `include/uapi/drm/` 里找对应头文件，把每个请求号与 `struct` 大小对齐。
4. `perf trace -e ioctl` 或在驱动入口下断，记录真实参数与返回码。
5. 用 syzkaller 的 DRM 描述跑一轮，看是否已有可直接复现的崩溃。
6. 以 `drm.debug=0x1e` 重启内核，读驱动自己打印的参数校验失败日志。

## 核心知识点

### DRM 子系统与 ioctl 入口

- 用户态通过 `/dev/dri/card0`（KMS+渲染）或 `/dev/dri/renderD128`（仅渲染，无需 DRM_MASTER）发 ioctl。
- 调用链是 `drm_ioctl` → `drm_ioctl_kernel` → `drm_ioctl_permit` → `drm_core_ioctl` → `drm_ioctl_desc[nr].func`。
- 权限由 `drm_ioctl_desc.flags` 决定：`DRM_MASTER`、`DRM_ROOT_ONLY`、`DRM_AUTH`、`DRM_RENDER_ALLOW`；render 节点只放行带 `DRM_RENDER_ALLOW` 的命令。
- 编号规则：`DRM_IOCTL_BASE = 'd'`，命令号 = `DRM_COMMAND_BASE(0x40) + nr`，`DRM_IOCTL_NR(cmd)` 取低 8 位。
- `_IOC_SIZE(cmd)` 决定内核拷贝多少字节；驱动若用固定 `sizeof(struct)` 接收而用户传更短，字段就是未初始化栈数据。
- 各版本对 `_IOC_SIZE` 上限有检查，超限直接返回 `EINVAL`，模糊测试前先探出这个上限，否则大量用例是无效的。
- 老驱动常用 `drm_ioctl_desc` 的 `func` 直接 `copy_from_user`，新驱动走 `drm_ioctl_kernel` 的统一拷贝，缺陷位置不同。
- `drm_ioctl_permit` 只检查权限位，不检查参数内容，参数校验全部落在各驱动的 `func` 里。
- 同一 `card0` 上 KMS 与 GEM 命令混在一起，CTF 常只暴露其中一小部分，先读 `drm_ioctl_desc` 表确定可用面。
- `ioctl` 返回值遵循 `0` 成功、负 errno 失败；驱动内部返回正数会被当作成功，容易掩盖错误。

### UAPI 结构校验的典型缺陷

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 尺寸乘法 | `stride*height` 后直接 `kmalloc` | 用 32 位溢出组合试分配失败或过小 |
| 数组下标 | `handle`/`index` 直接索引 `obj->array[]` | 传 0xffffffff 观察是否越界读 |
| 长度字段 | `copy_from_user(dst, src, args->len)` 且 `len` 未限 | 传超长长度造成堆溢出 |
| 嵌套指针 | 结构里含 `__user` 指针并被解引用 | 传内核地址测 SMAP 是否生效 |
| 对齐假设 | `args->offset` 未按页对齐 | 传非对齐偏移造成跨页越界 |
| 版本字段 | `args->flags` 未知位被忽略 | 置未知位观察走哪条分支 |

- `drm_gem_create` 的经典三字段是 `{u64 size; u32 handle; u32 flags;}`，`size` 会被页对齐后分配，超过 `max_size` 才拒绝。
- 校验缺失最常见的形式是"只校验了结构体大小，没校验字段范围"，因此要把结构体每个整数字段都当输入。
- `copy_from_user` 返回非 0 时要看驱动是否检查返回值；不检查就等于把未初始化栈内容当参数。
- 用户指针字段要用 `u64` 承载并 `copy_from_user` 逐层取，直接解引用会在 SMAP 开启时触发 oops。
- `args->flags` 里的保留位必须显式拒绝，否则不同版本语义漂移会变成"合法的越权开关"。
- 结构体尾部留 `pad` 的驱动更容易出问题，因为用户传的长度和内核 `sizeof` 不一致时，pad 会被当成有效字段。
- `DRM_IOCTL_VERSION` 这类无害命令可用于确认节点可写与驱动名，是模糊测试前的连通性检查。

```c
/* 依赖：<linux/ioctl.h>；请求号 = _IOWR('d', nr, struct) */
struct drm_vuln_reg {
    __u32 offset;
    __u32 size;
    __u64 value;
};
#define DRM_IOCTL_VULN_REG \
    _IOWR('d', 0x40, struct drm_vuln_reg)

static long vuln_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
    struct drm_vuln_reg r;
    if (copy_from_user(&r, (void __user *)arg, sizeof(r)))
        return -EFAULT;
    if (r.offset > 0x1000 || r.size > 0x100)   /* 缺任一检查即越界 */
        return -EINVAL;
    memcpy(regs + r.offset, &r.value, r.size); /* 目标写入点 */
    return 0;
}
```

### GEM/TTM、DMA 与命令缓冲

- GEM 对象用 `drm_gem_object` 描述，含 `size`、`filp`、`funcs`；`drm_gem_handle_create` 把对象挂到文件私有的 handle 表。
- `drm_gem_mmap` 按 `args->offset` 找对象，偏移与大小都要校验；只校验 `size` 不校验 `offset` 是常见越界映射成因。
- TTM 负责把对象放进 VRAM/GTT，`ttm_bo` 的 `placement` 与 `busy` 状态决定能否被 CPU 映射。
- 命令缓冲（batchbuffer）是用户态写入、GPU 执行的指令流；驱动通常只校验长度，不校验指令内容，指令级越界由 GPU 页表兜底。
- `dma_buf` 导出后可通过 fd 传给别的进程或驱动，`dma_buf_ops` 的 `map/unmap` 与 `release` 是生命周期关键点。
- PRIME import 时 `drm_gem_prime_import` 会创建"外部对象"包装，`sg_table` 由导出方提供，长度不可信。
- `drm_syncobj`/fence 的 signal 回调可能延迟到对象释放之后，是 UAF 的高发点。
- `virtio_gpu` 的 `execbuffer` 把 guest 的 `num_entries` 与描述符数组交给 host 后端，`virtqueue_pop` 之后 `len` 来自 guest。
- 后端若信任 `vring_desc.len` 而不与缓冲实际大小比较，guest 就能让 host 越界读写，这是 virtio 类逃逸的标准入口。
- `drm_mm` 是 VRAM 地址分配器，`drm_mm_insert_node` 的 `size` 未校验会造成地址空间重叠，从而两个对象映射同一段显存。

### 用户态驱动与 shader 编译器

- Mesa 的 UMD（`libvulkan_*.so`/`libGL`）运行在应用进程内，漏洞影响的是应用进程，不是内核。
- shader 编译链路是 GLSL/SPIR-V → NIR → 后端 ISA，`glsl_to_nir` 与各 `nir_opt_*` pass 是历史缺陷集中区。
- 典型缺陷是常量折叠/循环展开时的整数溢出，导致 NIR 里 `num_components` 或数组长度失真，最终越界读写。
- SPIR-V 校验由 `spirv-val` 与驱动内部检查共同完成；跳过校验直接吃二进制时，类型混淆概率大增。
- 描述符（descriptor）越界是 UMD 的经典原语：`vkUpdateDescriptorSets` 不校验 binding，shader 里就能读到相邻资源。
- 类型混淆的利用通常分两步：先用 shader 把两个不同类型对象放进同一寄存器，再从宿主侧触发虚调用。
- 浏览器场景下 UMD 漏洞价值在于突破 renderer 沙箱；纯 CTF 题里往往直接给"应用进程任意读写"作为目标。
- UMD 的堆布局由 `malloc` 决定，ASLR 与 tcache 都可复用普通用户态 pwn 的技巧。
- 若题目要求"从 UMD 到内核"，必须找到驱动共享的 buffer 或 ioctl 通道，单靠 shader 无法跨越进程边界。
- 调试 UMD 用 `MESA_DEBUG=1`、`LIBGL_DEBUG=verbose`、`RADV_DEBUG=shaders` 等环境变量，能看到编译中间产物。

### 模糊测试与调试环境

- 最小环境：QEMU + `-device virtio-gpu-pci` + 自定义 rootfs，内核开 `CONFIG_KASAN=y`、`CONFIG_DEBUG_INFO=y`、`slub_debug=FZPU`。
- `drm.debug=0x1e` 打开 DRM 核心调试输出，`dmesg -w` 可实时看到每个 ioctl 的参数校验失败。
- syzkaller 自带 DRM 描述（`sys/linux/dev_dri.txt`），可直接产出 `drm_ioctl` 相关用例，省去手写 fuzz harness。
- AFL++ 走 `ioctl` 需要 shim 或 `ioctl$` 变体，QEMU 模式较慢，优先用 persistent 模式的库 fuzz。
- KASAN 报告里的 `shadow` 行能直接反推越界长度，`BUG: KASAN: slab-out-of-bounds in xxx_ioctl` 是定位起点。
- `gdb` 附加 QEMU 用户态进程可调设备模型，`-s -S` 对 KVM 下的内核调试无效，但设备模型仍在 host 用户态，可以直接 attach。
- `trace-cmd record -e drm:*` 与 `bpftrace -e 'kprobe:drm_ioctl { ... }'` 能在不重启的情况下统计调用与参数。
- `crash` 分析 vmcore 时，`bt` 看到 `drm_ioctl` 只是入口，要 `bt -f` 才能看到驱动私有栈帧里的实际参数。
- 用 `pahole` 检查内核结构体布局，确认 UAPI 结构与内核内部结构的大小差异，这是"字段错位"类漏洞的根源。

```bash
# 依赖：qemu-system-x86_64、busybox、内核镜像；virtio-gpu 需 QEMU 7+
qemu-system-x86_64 \
  -kernel ./bzImage -initrd ./rootfs.cpio.gz \
  -append "console=ttyS0 root=/dev/ram rdinit=/init drm.debug=0x1e kasan_multi_shot" \
  -device virtio-gpu-pci -vga none -nographic -m 2G \
  -s -S
# 另一个终端
gdb -q ./vmlinux -ex 'target remote :1234' -ex 'b virtio_gpu_execbuffer_ioctl'
```

### 从 ioctl 缺陷到任意读写

- 最短路径是"用户可控长度 + 内核 `kmalloc` + 无符号回绕"，先造成堆越界写，再覆盖相邻对象。
- 覆盖目标优先选 `tty_struct`/`pipe_buffer`/`msg_msg`，这些对象在 `kmalloc-1k` 附近，便于用 `msg_msg` 喷溅定位。
- 若只能越界读，先用它泄露 `kernel_base` 与堆地址，再决定写哪个函数指针或数据字段。
- GPU 驱动特有的目标是 `drm_gem_object.funcs`（函数指针表）与 `drm_file` 的 handle 表，改前者可直接劫持 `mmap`/`free`。
- 修改 `drm_mm` 节点可让两个 GEM 对象指向同一段物理页，等价于物理内存别名，配合 GPU 写可绕过页表保护。
- 若目标有 SMAP/SMEP，用户态指针不能直接解引用，必须走 `copy_from_user` 或 `uaccess` 类封装。
- 最终提权常用 `modprobe_path` 覆盖或 `core_pattern` 覆盖，两者都不需要完整的 ROP 链。
- 拿到任意写后先做一次"写自己进程的 cred"验证，成功率比直接打全局变量高。
- 现场要保留一次成功的最小 PoC，题目环境重启后仍能复现才算完成。

## 攻击链与解题流程

### Step 1 确认设备节点与驱动身份

**目的**：确定题目到底暴露了哪一层——用户态 UMD、guest 内核 DRM 驱动、还是 host 侧设备模型。

**命令**：

```text
ls -l /dev/dri/
dmesg | grep -iE "drm|gpu|virtio"
cat /sys/kernel/debug/dri/*/name
modetest -c
```

**失败分支**：若 `/dev/dri` 不存在，检查内核是否编入对应驱动（`lsmod`/`zcat /proc/config.gz | grep DRM`）；若只有 `card0` 没有 `renderD128`，说明 KMS 节点可用但渲染被裁掉，改走 `DRM_IOCTL_MODE_*` 路径。

### Step 2 对齐 UAPI 与请求号

**目的**：把每个可调用 ioctl 的命令号、结构体大小、字段语义列成表，避免盲测。

**命令**：

```text
grep -rn "DRM_IOCTL_" /usr/include/drm/ | head -40
grep -rn "drm_ioctl_desc" drivers/gpu/drm/ | head
```

**失败分支**：若头文件与内核版本不匹配，用 `pahole -C <struct>` 从 vmlinux 直接读真实布局；若驱动自定义了私有 ioctl 而未导出头文件，从 `dmesg` 的 `drm.debug` 输出反推结构体大小。

### Step 3 建立可复现的最小触发

**目的**：先用最少的字段让驱动走到目标分支，再逐步放大到越界，而不是一上来就构造完整利用。

**命令**：

```python
import fcntl, struct, os
fd = os.open("/dev/dri/renderD128", os.O_RDWR)
req = 0xc0186400                      # 与 UAPI 对齐后的请求号
buf = struct.pack("<IIQ", 0, 0, 0)    # offset/size/value
print(fcntl.ioctl(fd, req, buf))
```

**失败分支**：若返回 `ENOTTY`，说明命令号方向位或大小位算错；若返回 `EINVAL` 但字段全 0，说明驱动要求 `DRM_MASTER`，改用 `card0` 并先 `drmSetMaster`。

### Step 4 放大为越界并定位对象

**目的**：把"参数被接受"变成"越界写/读"，并确定落在哪个 slab cache。

**命令**：

```text
echo 1 > /sys/kernel/debug/dri/0/...        # 若驱动提供调试开关
dmesg -w | grep -i kasan
cat /proc/slabinfo | grep -E "kmalloc-1k|kmalloc-512"
```

**失败分支**：若 KASAN 报 `use-after-free` 而不是 `out-of-bounds`，说明触发路径提前释放了对象，改为延长对象生命周期再重试；若完全没有报告，说明越界落在同一 slab 内的 padding，换尺寸档位重试。

### Step 5 兑现原语并取 flag

**目的**：把越界变成可控读写，最终读到 host/rootfs 中的 flag 并保持系统可用。

**命令**：

```text
id
cat /flag
cat /proc/kallsyms | grep -E "modprobe_path|core_pattern"
```

**失败分支**：若改 `modprobe_path` 后触发不生效，检查 `CONFIG_STATIC_USERMODEHELPER` 是否开启（开启则路径固定不可改）；若目标在 host 侧而当前只能控制 guest，需回到 Step 1 重新确认是否要打设备模型。

## 常见变体与绕过

- **尺寸整数溢出**：`stride*height` 32 位回绕导致分配过小；判据是 `kmalloc` 返回后 KASAN 报 slab-out-of-bounds 且长度恰为差值。
- **数组下标未校验**：`handle` 直接索引对象表；判据是传 `0xffffffff` 后 oops 地址落在 `array - 8` 附近。
- **结构体大小不匹配**：用户传短包、内核按长结构读；判据是越界读出的字段等于相邻栈帧的已知值。
- **mmap 偏移未校验**：`args->offset` 未按页对齐；判据是映射后写入触发跨页写坏相邻对象。
- **DMA-BUF refcount UAF**：导入后导出方提前释放；判据是关闭 fd 后仍能通过映射读到 `0x6b6b...` 填充。
- **virtio 描述符长度信任**：backend 按 `vring_desc.len` 拷贝；判据是 guest 传超长 len 后 host 侧 QEMU 崩溃。
- **MMIO 越宽访问**：`valid.max_access_size` 缺失；判据是 8 字节访问 4 字节寄存器后相邻寄存器被改写。
- **shader 类型混淆**：NIR 常量折叠溢出导致分量数失真；判据是同一 shader 在不同优化级别下一崩一不崩。
- **syncobj 延迟释放**：fence 回调在对象释放后触发；判据是 `close` 后等待一段时间才崩，且栈在 `dma_fence_signal`。
- **KMS 状态机绕过**：`DRM_MASTER` 检查缺失；判据是非 master 进程也能成功 `SETCRTC`。

## 工具与脚本模板

- `modetest -c/-p`：列出 connector 与 CRTC，确认 KMS 通道可用。
- `drm_info`：打印 DRM 设备能力与驱动版本，快速确认节点身份。
- `vulkaninfo --summary`：确认 Vulkan ICD 与设备，判断 UMD 是否可用。
- `glxinfo -B`：确认 GL 渲染路径（llvmpipe 还是真 GPU）。
- `apitrace`：录制/回放 GL 调用，复现 UMD 崩溃序列。
- `renderdoc`：抓帧并检查 shader/descriptor 绑定，定位 UMD 越界。
- `syzkaller`（`syz-manager` + `syz-execprog`）：DRM ioctl 模糊测试主力，带现成描述文件。
- `AFL++`：对 UMD 或 ioctl shim 做覆盖引导 fuzz。
- `gdb` + `-s -S`：附加 QEMU 调设备模型或内核。
- `crash`：分析 vmcore，`bt -f` 看驱动私有栈帧。
- `trace-cmd` / `bpftrace`：跟踪 `drm_ioctl` 与 `drm:*` 事件，统计参数分布。
- `pahole`：读 vmlinux 结构体布局，核对 UAPI 与内部结构差异。
- `dmesg` + `drm.debug=0x1e`：驱动自带的参数校验日志，最便宜的调试手段。

```python
# 依赖：仅标准库；对 DRM 节点做字段级边界探测
import fcntl, os, struct, sys

DEV = sys.argv[1] if len(sys.argv) > 1 else "/dev/dri/renderD128"
REQ = 0xc0186400          # 需按目标 UAPI 重新计算
fd = os.open(DEV, os.O_RDWR)

cases = [(0, 0, 0), (0x1000, 0x100, 0), (0xffffffff, 4, 0),
         (0, 0xffffffff, 0), (0x800, 8, 0x4141414141414141)]
for off, size, val in cases:
    buf = struct.pack("<IIQ", off, size, val)
    try:
        fcntl.ioctl(fd, REQ, buf)
        print("ok  ", hex(off), hex(size))
    except OSError as e:
        print("fail", hex(off), hex(size), e.errno)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| ioctl 返回 `ENOTTY` | 请求号方向位/大小位算错或节点不对 | 用 `_IOWR` 宏重新计算，换 `card0` 再试 |
| 明明越界却不崩 | 越界落在同 slab 的 padding | 改尺寸档位或换喷溅对象，别反复重试同一组参数 |
| KASAN 报告指向 `copy_from_user` | 实际缺陷在之后的字段使用 | 顺着栈往下找驱动自己的解析函数 |
| mmap 成功但写入无效 | 映射的是 GEM 对象而非寄存器 | 确认 `args->offset` 语义，寄存器要走 BAR 或专用 ioctl |
| 修改 `modprobe_path` 无效 | 内核开了 `STATIC_USERMODEHELPER` | 改 `core_pattern` 或直接改 cred |
| 每次崩溃地址都不同 | KASLR + slub freelist 随机化 | 用越界读先泄露，再做写 |
| 在 host 上调试却打进 guest 内核 | `-s -S` 对 KVM 下 guest 内核无效 | 设备模型用 host gdb，guest 内用 kgdb |

- 验证：`dmesg` 中出现与请求号对应的驱动日志，且返回值符合预期，才算真正走到目标分支。
- 验证：KASAN 栈顶函数名与反编译的 ioctl 处理函数一致，才算定位正确。
- 验证：改 `modprobe_path` 后 `cat /proc/sys/kernel/modprobe` 立即变化，才算任意写生效。
- 验证：同一 PoC 在干净快照上重跑 3 次成功率 100%，才算稳定。
- 验证：提权后 `id` 为 root 且系统未 panic，才算收尾合格。

## 进阶方向

- 对 `virtio_gpu_execbuffer_ioctl` 做描述符长度边界实验，量化 host 侧可越界读写的最大字节数。
- 在 `drm_mm` 上构造地址重叠，验证两个 GEM 对象能否映射到同一物理页，并测量对 GPU 页表的影响。
- 比较 Mesa 22 与 24 的 NIR 常量折叠实现，找出可复现的整数溢出输入模板。
- 用 syzkaller 的 DRM 描述跑 24 小时，统计 `drm_ioctl` 相关崩溃的分布，看哪类驱动最脆弱。
- 在开启 SMAP/SMEP 的内核上验证"用户指针字段"能否绕过，找出驱动里缺少 `uaccess` 封装的点。
- 研究 DMA-BUF 跨驱动导入时的 `sg_table` 生命周期，构造稳定的 refcount UAF。
- 为 CTF 环境写一个最小 virtio-gpu 设备模型，只保留可触发漏洞的寄存器，作为可复现靶场。

## 参考来源

- Linux 内核文档：DRM UAPI 与 ioctl 约定——https://docs.kernel.org/gpu/drm-uapi.html （访问于 2026-12-13）
- Linux 内核文档：GPU/DRM 子系统总览——https://www.kernel.org/doc/html/latest/gpu/ （访问于 2026-12-13）
- Mesa 3D 图形库仓库（UMD 与 NIR）——https://gitlab.freedesktop.org/mesa/mesa （访问于 2026-12-13）
- Khronos Vulkan 规范与注册表——https://registry.khronos.org/vulkan/ （访问于 2026-12-13）
- syzkaller 系统调用模糊测试器——https://github.com/google/syzkaller （访问于 2026-12-13）
- virglrenderer（virtio-gpu 的 3D 后端）——https://gitlab.freedesktop.org/virgl/virglrenderer （访问于 2026-12-13）
- NVD：CVE-2022-20186（Arm Mali GPU 内核驱动内存破坏）——https://nvd.nist.gov/vuln/detail/CVE-2022-20186 （访问于 2026-12-13）
- Linux 内核源码仓库——https://github.com/torvalds/linux （访问于 2026-12-13）
