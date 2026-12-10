---
title: "CTF Pwn - GPU 与计算驱动攻击面（NVIDIA / AMD / DRM）"
categories: ["pwn"]
topics:
  - "DRM ioctl"
  - "GEM 对象"
  - "NVIDIA UVM"
  - "dma-buf"
  - "GPU 容器逃逸"
  - "VRAM 侧信道"
signals:
  - "容器或主机内出现 /dev/nvidia*、/dev/dri/renderD128、/dev/kfd 设备节点"
  - "nvidia-smi 可执行且能枚举 GPU，或题面提到 vGPU、共享 GPU 租户"
  - "程序走 NVRM/cuda driver API 直接 ioctl 而非 cuda runtime"
  - "需要判断能否从容器内触达宿主机驱动或 VRAM 残留"
  - "附件含内核态驱动模块或 DRM 子系统相关源码"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - GPU 与计算驱动攻击面（NVIDIA / AMD / DRM）

> **适用版本**：Linux kernel 5.15-6.12 DRM 子系统、NVIDIA 专有驱动 470-570 系列、AMD amdgpu（具体 CVE 编号与影响版本需实测）
> **最后更新**：2026-12-09
> **覆盖**：DRM/GEM/dma-buf 对象生命周期、NVIDIA 专有栈 ioctl 面、容器 GPU 直通与逃逸、VRAM 侧信道、CTF 场景与取证
> **参考**：libdrm 与 drm-misc 源码、NVIDIA 安全公告、NVIDIA Container Toolkit 文档、Project Zero 相关研究

**与既有文章的分工**：`pwn-windows-kernel.md` 与 `pwn-hypervisor-qemu.md` 讲常规内核与虚拟化逃逸，本文专攻 GPU/DRM 计算栈这一攻击面；库内无 GPU 方向专文。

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

**信号一：设备节点暴露**。在容器或低权限 shell 里先看 GPU 相关设备节点是否存在、权限如何。`/dev/nvidia0`（第 0 块卡的通道设备）、`/dev/nvidiactl`（全局控制设备，所有 NVRM ioctl 的入口）、`/dev/nvidia-uvm`（统一显存管理设备）是 NVIDIA 专有栈的三件套；`/dev/dri/card0` 与 `/dev/dri/renderD128` 是 DRM 主/渲染节点，后者是现代 mesa/vulkan/VA-API 的主入口，权限通常比 card0 宽；`/dev/kfd` 是 AMD ROCm 计算队列设备。任何可写（或可通过组权限打开）的节点都是一条内核 ioctl 入口。用 `ls -l /dev/nvidia* /dev/dri/* /dev/kfd` 逐个确认 owner、group、mode，再用 `fuser -v /dev/dri/renderD128` 看是否已有宿主进程持有它（说明共享 GPU 环境）。

**信号二：驱动与运行栈指纹**。题面给了 `nvidia-smi`、`nvidia-container-cli`、vGPU 管理面板，或者程序 import cuda driver API（`cuInit`/`cuMemAlloc`）而不是 runtime API（`cudaMalloc`）——driver API 在 userspace 侧就是直通 ioctl，`strace -e ioctl ./binary 2>&1 | grep -c '_IOC'` 能看到密集的 ioctl 流。开源侧则确认 amdgpu/mesa 配对：`lsmod | grep -E 'amdgpu|nvidia|nvidia_uvm'`、`dmesg | grep -iE 'NVRM|amdgpu|kfd'` 拿模块版本，决定后续是走"审计源码"还是"逆向闭源"。

**信号三：容器 GPU 直通场景**。`cat /proc/self/cgroup` 显示在容器里，但 `/dev/nvidia*` 全在——这是 nvidia-container-toolkit 的典型直通。此时驱动 ioctl 跑在**宿主机内核**里，任何一个 NVRM/DRM 漏洞都是容器逃逸+宿主机提权的一步到位题目。检查 device cgroup 是否真的放行：往设备节点写一个字节，被 EPERM 拒绝说明只挂了节点但 cgroup 没放行（假攻击面）。

**信号四：共享 GPU 与 VRAM 残留**。多租户共享一张卡（vGPU 切分、MIG、或单纯多容器轮用）时，显存里可能残留上一个租户的 kernel 参数、中间张量甚至 flag。典型现象：题目提示"上一租户"、"内存没清"、`cudaMemcpy` 出来的 buffer 有非零乱码。这类题不需要内核漏洞，只需要分配显存+读回。

**信号五：取证向**。题目给出 `nvidia-bug-report.sh` 生成的压缩包、`/var/log/` 里的 Xid 错误（`NVRM: Xid ...`），或一份残留的 GPU core dump（`/var/crash/`、`/tmp/nvidia-gpu-*`）。Xid 编号是 NVIDIA 对 GPU 异常的分类码，日志里往往藏着驱动版本、异常 ioctl 上下文和被截断的用户数据。

**信号六：附件是驱动源码**。附件含 `drivers/gpu/drm/` 目录、`nvidia-uvm` 相关源、或某个 out-of-tree 驱动模块——审计目标是 ioctl handler 的参数校验（size/offset、refcount、fence 生命周期），把 C 的漏洞题方法平移到 GPU 驱动上。

Triage 决策（按序命中即停）：

1. 设备节点存在且可 open（含组权限）：进入"驱动 ioctl 攻击面"路线，先按 [核心知识点](#核心知识点) 确认是 DRM 通用面还是专有栈。
2. 节点存在但 open 被 cgroup/SELinux 拒绝：转"假攻击面"判定，检查配置缺失类漏洞（挂载/cgroup 不一致）或改走 VRAM 侧信道。
3. 容器内能看到宿主机 GPU（直通）：目标升级为"宿主机内核 RCE/提权"，优先审计共享的 NVRM/DRM ioctl。
4. 共享 GPU/多租户且无驱动漏洞线索：转 VRAM 残留读取路线，不需要内核原语。
5. 题面给 nvidia-bug-report/Xid/core dump：转取证路线，先做日志解析再谈利用。
6. 附件是驱动源码：转源码审计路线，用 ioctl 参数校验模式清单（见下）逐个 handler 过。

## 核心知识点

### 1. 设备节点与 ioctl 入口地图

三类栈、三类入口，先分清你打的是哪一层：

```bash
# NVIDIA 专有栈：三个字符设备，全部走 NVRM ioctl 族
ls -l /dev/nvidia0 /dev/nvidiactl /dev/nvidia-uvm
# DRM 通用栈（Intel/AMD 图形 + 部分计算）：open renderD128 后 ioctl 分发
ls -l /dev/dri/card0 /dev/dri/renderD128
# AMD ROCm 计算栈：kfd 设备 + libhsakmt 用户态库
ls -l /dev/kfd

# 确认能 open 且 ioctl 不被沙箱拦截
strace -f -e trace=ioctl ./probe 2>&1 | grep -E 'renderD|nvidia|kfd'
# 常见形态：ioctl(3, _IOC(_IOC_NONE|_IOC_WRITE, 0x64, ...)) = 0  ← 0x64 = 'd' DRM_MAGIC
```

`strace` 里 `_IOC(..., 0x64, cmd, size)` 的魔数 `0x64`（'d'）是 DRM ioctl 的标志；NVIDIA 的 NVRM ioctl 走 `_IOC(..., 0x46, ...)`（'F'，NV_IOCTL_MAGIC）族；kfd 走 hsakmt 的专有 cmd。先拿到 ioctl 号分布，才能判断后续逆向/审计范围。

失败分支：open 返回 EPERM/EACCES（cgroup 或 LSM 拦截）说明设备在但不可用，攻击面在"配置缺失"而不在驱动本身；ENXIO 则是节点在、驱动没加载，直接放弃该路线。

### 2. DRM 子系统：ioctl 分发与 GEM 对象生命周期

DRM 子系统是 Linux 上的显卡统一框架。每个 `/dev/dri/*` 文件都有独立的 `drm_file`，持有一张 **GEM handle 表**：userspace 拿到的是 32 位 handle（局部于打开的 fd），内核通过 `idr` 把 handle 映射到 `drm_gem_object`。核心生命周期规则：

- `DRM_IOCTL_GEM_OPEN`/`GEM_FLINK`/`dma-buf` 导入导出都会跨越 handle 表，跨 fd、跨进程共享同一 `drm_gem_object`。
- 对象由 `drm_gem_object_get/put` 引用计数管理，handle 表持有一个引用；**drop 一个 handle 不等于 free 对象**，但 free 后残留的 handle/use-after-free 是经典 CTF 原语。
- `dma-buf` 允许把 GEM 对象导出给其他设备/子系统（v4l2、VM 的 virtio-gpu、usb），`mmap` dma-buf 还能拿到 CPU 可见的映射。

```c
/* 典型 UAF 触发思路：两个上下文竞争同一 GEM 对象 */
// ctx A: handle = gem_create(fd, size);  gem_close(fd, handle);  // 释放路径
// ctx B: 在 close 前用同一 handle 发起 GEM_OPEN / prime export，
//        若驱动 close/put 与 export 的引用计数窗口没有锁保护 → refcount underflow
struct drm_gem_open open_arg = { .name = flink_name };
ioctl(drm_fd, DRM_IOCTL_GEM_OPEN, &open_arg);  // 拿到另一进程 FLINK 过来的 handle
```

参数校验缺陷的常见模式（审计清单）：`size` 与 `offset` 单位混淆（字节 vs 页 vs 页框数）；`ioctl` 参数结构版本/长度字段没校验，直接 `copy_from_user` 固定大小；`fence/dma_fence` 生命周期比持有它的对象还长（越界 fence 回调）；refcount 泄漏（错误路径少一次 put，最终打不出 UAF 但能打 DoS/资源耗尽）。

失败分支：GEM handle 操作全部返回 `ENOENT`/`EINVAL`，说明该驱动的 GEM 面被收紧或需要先 authenticate（DRM_AUTH），先用 `drmSetClientCap`/`DRM_IOCTL_SET_MASTER` 相关路径试探。

### 3. NVIDIA 专有栈：nvidia.ko / nvidia-uvm.ko 与 NVRM ioctl

NVIDIA 专有驱动是两（或三）层结构：`nvidia.ko` 实现核心 RM（Resource Manager），暴露 `/dev/nvidiactl` 与 `/dev/nvidia0` 上的 NVRM ioctl 族；`nvidia-uvm.ko` 处理统一虚拟内存（Unified Memory），暴露 `/dev/nvidia-uvm`，其 ioctl 由 userspace 的 UVM 库发起；`nvidia-modeset.ko` 管显示。userspace 的 libnvidia-ml / CUDA driver API 最终都翻译成 `nv_ioctl` + RM API 调用编号（`RM_*` cmd space 极大，几十个类别）。

UVM 层历史漏洞类别（具体 CVE 编号需实测，勿直接引用）：`uvm_global` 状态的引用计数与锁顺序问题（多 GPU 并发 teardown）、`uvm_va_range` 生命周期与 `migrate` 路径竞态、`ioctl` 中用户指针的双重 fetch。审计闭源模块只能逆 `.text` 找 `copy_from_user` 调用点密度，或对照 NVIDIA 安全公告里的版本-补丁对齐。

```bash
# 探测专有栈存在性与版本（版本决定历史漏洞窗口）
cat /proc/driver/nvidia/version
nvidia-smi --query-gpu=driver_version,name --format=csv
# 列出已注册的 NVRM ioctl 面：闭源模块没有 /proc 接口，只能 strace 现成工具
strace -e trace=ioctl nvidia-smi 2>&1 | grep '_IOC' | sort -u | head -40
```

失败分支：`/proc/driver/nvidia` 不存在但设备节点在——可能是 vGPU/宿主机透传，容器内模块版本与宿主机不同，历史漏洞判定必须以宿主机侧版本为准（见取证章节从日志里抠）。

### 4. AMD amdgpu 与 ROCm kfd：开源栈的审计优势

AMD 路线是全开源：内核 `drivers/gpu/drm/amd/amdgpu`（DRM 子系统内的驱动）+ `drivers/gpu/drm/amd/amdkfd`（计算队列）+ userspace 的 mesa（图形）与 ROCm 的 `libhsakmt`（计算）。开源带来两个直接优势：一是 ioctl handler 源码可读（`amdgpu_gem.c`、`amdgpu_dma_buf.c`、`amdkfd_ioctl.c` 全部公开），二是内核树内代码受 syzkaller 持续 fuzz，低级参数校验洞基本被扫光——**能出题的点更多在状态机/生命周期**（GEM 与 VM 的解绑顺序、kfd 队列与进程销毁竞态）而非简单的 size 校验。

```bash
# kfd 面：每个进程打开 /dev/kfd 后通过 hsakmt ioctl 创建队列
ls -l /dev/kfd; dmesg | grep -i kfd | head
# amdgpu DRM 面：modetest 是标准探测工具（属 libdrm-tests / kms++ 包）
modetest -M amdgpu -c  # 列 connector
modetest -M amdgpu -p  # 列 plane/CRTC，同时验证 ioctl 基本可用
```

`amdkfd` 的进程隔离面值得单独看：队列、doorbell、`kfd_process` 的销毁路径与 XNACK/重试机制交织，历史上出过 OOB 类问题（编号需实测）。

失败分支：`modetest` 报 `no such device`/权限错误而 `/dev/dri` 在——检查是不是只有 render 节点可用（用 `-M` 指定 renderer 或改用 render 节点路径 `/dev/dri/renderD128` 显式 open）。

### 5. 容器 GPU 直通与逃逸面

NVIDIA Container Toolkit 的工作方式：用 LD_PRELOAD/挂载方式把宿主机的 `libnvidia-*.so` 与 `libcuda.so` 挂进容器，并把 `/dev/nvidia*` 设备节点与对应 device cgroup 规则注入容器。关键点：**驱动代码运行在宿主机内核**——容器里任何进程发出的 NVRM ioctl 都直接打进宿主机内核模块。所以"容器内普通用户可以 open /dev/nvidiactl"等价于"该用户可以攻击宿主机内核"。

```bash
# 容器内确认直通形态
ls -l /dev/nvidia*                       # 节点是否注入
cat /etc/ld.so.conf.d/*nvidia* 2>/dev/null  # 库是否挂载
echo $$ > /dev/null; cat /proc/self/cgroup | head -3   # 确认确实在容器里
# device cgroup 放行测试（写一个字节，被拒说明 cgroup 收紧）
head -c 1 /dev/zero > /dev/nvidiactl && echo "WRITE-OK" || echo "EPERM/BLOCKED"
```

配置缺失类后果：device cgroup 没放行（挂了节点但不可用）；反向问题是节点可写但容器本不该有 GPU（越权直通）；再叠加共享 GPU 就是多租户面。

失败分支：open 成功但首个 ioctl 返回固定错误码且 dmesg 无响应——可能落进宿主机的 vGPU 调度层（如 NVIDIA GRID 的 profile 限制），攻击面要转向 vGPU 管理面而不是裸 ioctl。

### 6. VRAM 侧信道与残留数据读取

共享 GPU 下显存不被清零就换租户是常见设定。三条读取路线：一是正常 API 路线——`cuMemAlloc` 后不初始化直接 `cuMemcpy` 回来，看是否有上一租户数据（驱动多数不清 VRAM，只打页表）；二是释放-重分配路线——大块分配、释放、立刻重新分配同地址，读回比对；三是绕过页表的残留探测——利用设备节点的 mmap（如 `/dev/nvidia-uvm` 的 UVM testing 接口或某些 debug 接口）直接线性扫显存物理段。侧信道向还有：通过共享 L2 缓存的时间侧信道跨容器推断密钥，以及 vGPU 的调度 gap（Monitor/调度器反转 VRAM）。

```c
/* CUDA driver API 残留读取骨架：分配→不写→拷回→hexdump 找非零模式 */
CUdeviceptr d_buf; size_t nbytes = 1 << 26;  /* 64MB */
cuMemAlloc(&d_buf, nbytes);
char *h = malloc(nbytes);
cuMemcpyDtoH(h, d_buf, nbytes);
for (size_t i = 0; i < nbytes; i += 4096)   /* 每页先看首个非零字节 */
    if (h[i]) printf("page %zu: %02x%02x%02x...\n", i, h[i], h[i+1], h[i+2]);
```

失败分支：读回全零或全 `0xff`——说明驱动/固件做了清页（企业栈的安全清 VRAM 特性）或分配路径落在了已清的 sysmem，换释放-重分配与不同 size 粒度再试。

### 7. 缓解机制：IOMMU、内核加固与闭源审计劣势

打 GPU 驱动的利用常以"构造 DMA 写"收尾，此时缓解面是：IOMMU/DMA 重映射（`intel_iommu=on` 或 AMD-Vi）把 GPU 的 DMA 地址限制在映射过的页，使越界 DMA 变成 IOMMU fault 而非任意物理写——绕法是找驱动自身的映射接口（如用户控制 dma-buf 的 attach/map 范围）合法建立大映射再越界；内核 6.x 对 DRM ioctl 的持续加固（`drm_ioctl` 框架里 flags 校验、`DRM_RENDER_ALLOW` 白名单、更严的 GEM 钩子规范）使老洞在新版静默失效；NVIDIA 闭源模块既不在内核树也不受 syzkaller 覆盖，等效于"没人持续 fuzz 的内核攻击面"——这就是为什么专有栈在真实对抗里比开源栈更常出洞，也是 CTF 里 NVIDIA 方向题目通常需要公告对齐/逆向的原因。

```bash
# 快速判定缓解状态
dmesg | grep -iE 'IOMMU|DMAR|AMD-Vi'      # IOMMU 是否启用
cat /sys/kernel/mm/dmesg_restrict /proc/sys/kernel/kptr_restrict 2>/dev/null
grep -E 'Lockdown| lockdown' /sys/kernel/security/lockdown 2>/dev/null
```

失败分支：IOMMU 开启且目标原语是裸物理写——改路线，优先构造"合法大映射+页内越界"或转内核对象 UAF 类原语，不要硬打 DMA。

## 攻击链与解题流程

### Step 1：环境与攻击面探测

**目的**：确定设备节点、驱动栈、权限边界与宿主机内核版本，画出可用的 ioctl 入口清单。

**命令**：
```bash
ls -l /dev/nvidia* /dev/dri/* /dev/kfd 2>/dev/null
lsmod | grep -E 'nvidia|amdgpu|kfd'
cat /proc/driver/nvidia/version 2>/dev/null
cat /proc/version; uname -r
dmesg 2>/dev/null | grep -iE 'NVRM|Xid|amdgpu|kfd|IOMMU' | head -20
id; cat /proc/self/status | grep -E 'CapEff|Seccomp'
```

**失败分支**：dmesg 袐藏（`dmesg_restrict=1`）——从 `/proc/driver/nvidia/version`、`/sys/module/<drv>/version` 与题目附件补齐版本信息；设备节点全缺失则退出 GPU 路线。

### Step 2：锁定具体驱动版本与历史漏洞窗口

**目的**：把"GPU 攻击面"收敛到"某个驱动版本某个子系统"，对齐公开公告判断是否有现成 CVE 可用（编号一律实测确认）。

**命令**：
```bash
nvidia-smi --query-gpu=driver_version,name,compute_mode --format=csv
# 驱动版本号 → 在 NVIDIA 安全公告页比对；CTF 里常见"老版本专有驱动"的设定
strings /usr/lib/x86_64-linux-gnu/libnvidia-ml.so.* 2>/dev/null | grep -m1 'NVRM' || true
dpkg -l | grep -iE 'nvidia|rocm|mesa' 2>/dev/null
```

**失败分支**：容器内看不到真实版本（透传环境版本取宿主）——转 Step 5 的取证路径从 nvidia-bug-report/Xid 日志里抠宿主机版本；无版本可对齐则放弃 CVE 路线、走源码/逆向审计。

### Step 3：审计或逆向目标 ioctl 面

**目的**：找到参数校验缺陷或生命周期问题。开源（amdgpu/kfd/libdrm）直接读源码；闭源（NVRM/UVM）逆 `.text` 找 `copy_from_user`、引用计数函数簇与锁调用点。

**命令**：
```bash
# 开源栈：定位 ioctl 表与 handler（针对内核源码或附件源码）
grep -rn 'DRM_IOCTL_DEF_DRV\|\.ioctls = ' drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c
grep -rn 'copy_from_user' drivers/gpu/drm/amd/amdkfd/*.c | wc -l
# 闭源栈：抓 ioctl 号再对到模块符号（无符号则对模式/大小特征）
nm -D /usr/lib/x86_64-linux-gnu/libnvidia-opencl.so.* 2>/dev/null | head
objdump -d nvidia-uvm.ko 2>/dev/null | grep -c 'call.*copy_from_user' || echo "no-local-module"
# 思路：strace 采样的 ioctl cmd 号 → 在模块内定位 dispatch switch → 跟踪 handler 参数流
```

**失败分支**：没有源码也没有可解析的模块文件——降级为黑盒 fuzz（自写 ioctl 糊参数），重点糊 size/offset/handle 字段并观察 dmesg；若题目连模块都不给，转 VRAM/取证路线。

### Step 4：漏洞触发与原语构造

**目的**：把审计结论变成稳定原语——UAF（GEM/kfd 对象）、越界（size 混淆）、refcount underflow、任意释放/映射，或"越权 ioctl 逃逸"。

**命令**：
```c
/* UAF 双线程骨架（伪代码骨架，具体结构体以目标驱动为准） */
pthread_t a, b;
// 线程 A: 循环 gem_close(fd, h);         // 或 kfd 队列销毁等释放路径
// 线程 B: 循环 ioctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &arg);  // 复用同一 handle
for (int i = 0; i < 0x10000; i++) {       // 靠竞争窗口，命中后看 dmesg/page refcount
    if (ioctl(fd, cmd, &arg) == -1 && errno == ENOENT) continue;
}
```
随后按经典内核 pwn 流程堆风水（GPU 对象也走 slab/专用缓存）+ 接管函数指针或 `ops` 表。

**失败分支**：竞争打不出（命中率为 0）——加 `sched_setaffinity` 把两线程钉同核提高交错概率，或把释放与重分配拆成三个阶段（close → spray → deref）；触发后立即硬 panic 而非可控崩溃，说明原语方向错了，回头重审 handler。

### Step 5：完成逃逸/提权并收尾取证

**目的**：拿到宿主机 root 或容器外执行，再按题目要求落 flag；取证题则完成日志与残留数据解析。

**命令**：
```bash
# 逃逸成功后的标准确认与收尾
id; cat /proc/1/cgroup | head -2        # 是否已到宿主机/容器外
# 取证路线（不利用，只解析）：
find / -name 'nvidia-bug-report*' 2>/dev/null
zgrep -hiE 'xid|NVRM' /var/log/*.log* 2>/dev/null | head
strings gpu-core-dump* 2>/dev/null | grep -aE 'flag|CTF\{' | head
```

**失败分支**：拿到的原语只在当前容器内核命名空间可见——确认是否真的进入了宿主机上下文（`/proc/1/ns/` 对比），GPU 直通题里如果 cgroup 没破，仍需二次逃逸；取证题里 strings 无果则考虑从 dump 的二进制结构（ELF 段/压缩流）恢复而非直接文本匹配。

## 常见变体与绕过

- **变体一：假攻击面（节点在、cgroup 拦截）**。很多题把 `/dev/nvidia*` 挂进容器但 device cgroup 未放行，探测时 open 即 EPERM。正确姿势是别硬打驱动，转而去证明"配置缺失"本身就是题目的得分点，或找 cgroup 配置的其他错误面。
- **变体二：vGPU/MIG 切分环境**。多个 guest/租户共享一张物理卡，资源调度层（GRID/GRID-ESX、MIG 实例）引入新的管理 ioctl 与内存隔离边界，历史出过跨实例内存访问类问题（编号需实测）。绕过点在"隔离边界由固件/驱动状态而非硬件 MMU 保证"的部分。
- **变体三：DRM render 节点收紧**。部分内核把敏感 ioctl 标记 `DRM_AUTH`/`DRM_MASTER`/`RENDER_ALLOW`，非 master 打 `card0` 会失败；直接 `open("/dev/dri/renderD128")` 走 render 节点绕开 master 限制，同时 `DRM_IOCTL_VERSION` 与 `DRM_IOCTL_GET_CAP` 是无特权可用面。
- **变体四：闭源审计降级**。拿不到 NVIDIA 模块符号时，用 ioctl cmd 号（`_IOC` 的 nr/type/size 编码）在模块里搜 dispatch 表，配合 `copy_from_user` 前的 size 校验特征定位 handler；再对齐 NVIDIA 安全公告的"版本→修复"差分推断漏洞类型。
- **变体五：VRAM 清页对抗**。目标栈启用了安全清显存（释放时清零），残留读取路线失效——转共享结构（GPU 页表、descriptor/doorbell 页）的残留，或转缓存侧信道（L2/调度时间）。
- **变体六：IOMMU 下的 DMA 原语改造**。裸物理写被 IOMMU 拦截时，先通过合法接口（dma-buf map、GEM mmap）建立映射，再在"合法映射内部越界"——把 bug 从地址伪造类改成大小/偏移校验类。

## 工具与脚本模板

```bash
# 1. nvidia-smi：状态、版本、计算模式、进程占用（多租户证据）
nvidia-smi --query-gpu=driver_version,name,uuid,compute_mode --format=csv
nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv

# 2. fuser：确认设备节点被哪些进程持有（共享环境证据）
fuser -v /dev/nvidia0 /dev/dri/renderD128 2>&1

# 3. strace：ioctl 号采样 → 审计/逆向的入口清单
strace -f -e trace=ioctl -e signal=none ./target 2>&1 | sed -n 's/.*ioctl(\([0-9]*\), \([^,]*\).*/\2/p' | sort | uniq -c | sort -rn

# 4. modetest（libdrm tests）：DRM ioctl 基本可用性验证
modetest -M amdgpu -c; modetest -M i915 -e   # 失败也能区分"驱动不在"与"权限不够"

# 5. dmesg 过滤模板：Xid 与 IOMMU 状态
dmesg | grep -iE 'xid|nvrm|amdgpu|kfd|dmar|iommu'
```

```c
/* 6. libdrm 最小探测骨架：drmModeGetResources 验证 DRM 面 */
#include <fcntl.h>
#include <xf86drm.h>
int main(void) {
    int fd = open("/dev/dri/renderD128", O_RDWR);
    if (fd < 0) { perror("open"); return 1; }
    drmVersionPtr v = drmGetVersion(fd);
    if (v) printf("driver=%s version=%d.%d\n", v->name, v->version_major, v->version_minor);
    drmSetClientCap(fd, DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1);
    /* 后续：drmModeGetResources / drmGetDevices2 做攻击面枚举 */
    return 0;
}
/* 编译：cc probe.c -I/usr/include/libdrm -ldrm -o probe */
```

```text
7. gdb 附加内核调试思路（远程题/本地 vm）：break drm_ioctl 看分发、
   break 目标 handler 单步跟踪 copy_from_user 后的参数流向；闭源模块
   用 add-symbol-file 挂上带符号的 .ko（发行版 kmod 包常带 debug 符号）。

8. CodeQL 扫驱动源码思路（开源栈）：针对 drivers/gpu/drm/ 跑查询——
   "ioctl handler 内 copy_from_user 的 size 与结构体实际 size 不一致"、
   "错误路径缺少 put/dma_resv/fence put"、"idr_remove 与对象 free 顺序"，
   按 sink（copy_from_user / refcount API）→ 参数来源做污点过滤。
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把容器内 libcuda 版本当宿主机驱动版本 | 版本对不上公告、利用无效 | 直通环境以宿主机侧 `/proc/driver/nvidia/version`、bug-report 或 dmesg 里的 NVRM 版本为准 |
| open 成功就认定攻击面可用 | 首个 ioctl 永远 EPERM/EACCES | 用一条真实 ioctl 验证（如 DRM_IOCTL_VERSION），并把 device cgroup / LSM 拒绝与驱动拒绝区分开 |
| GEM handle 当成全局 ID | 跨 fd 用同一 handle 返回 ENOENT | handle 只在单个 `drm_file` 内有效，跨进程必须走 FLINK/prime dma-buf |
| 直接编造 CVE 编号 | 引用后打不开/版本对不上被 CI 或队友抓错 | 引用前实测确认；不确定就只写"历史出过 XX 类问题"并标注需实测 |
| 以为释放显存会清零 | 读回全零就断定无残留 | 先区分"驱动清页"与"分配落在 sysmem/不同物理段"；换释放-重分配与不同 size 粒度复测 |
| 在 `card0` 上硬打非 master ioctl | 全部 EACCES | 换 renderD128，或先确认 DRM_AUTH/MASTER 标记再选路径 |
| UAF 竞争打几次就放弃 | 竞态命中率极低 | 钉核、放大循环量、拆三阶段（释放→喷射→解引用），并用 dmesg/refcount 可观测信号确认是否命中 |
| IOMMU 下硬打裸物理写 | DMA 触发即 IOMMU fault | 改为合法映射内部越界，或换内核对象原语 |

## 进阶方向

- 研究跨厂商的 dma-buf 互操作面：GEM→v4l2/virtio-gpu/USB 导入导出中的引用计数与 mmap 反弹，是通用漏洞模式的富矿。
- 深挖 NVIDIA UVM 的多 GPU 并发 teardown 与 migrate 路径（对齐安全公告的版本差分，避免凭空猜洞）。
- 学习 vGPU/MIG 隔离边界的固件与调度层：跨实例资源隔离失效类问题在多租户对抗里价值最高。
- 把 GPU 缓存/总线侧信道（共享 L2、时间通道）作为 VRAM 残留路线的补充，覆盖"数据被清"场景。
- 用 syzkaller 对开源 DRM/amdgpu/kfd 做针对性描述文件 fuzz，把审计从人肉读码升级为持续挖掘。

## 参考来源

1. [libdrm — Mesa / DRM 项目 GitLab（源码与 modetest 等工具）](https://gitlab.freedesktop.org/mesa/drm) ，访问于 2026-12-09
2. [NVIDIA Product Security — 安全公告与已披露漏洞（版本对齐的官方来源）](https://www.nvidia.com/en-us/security/) ，访问于 2026-12-09
3. [NVIDIA Container Toolkit Documentation — 设备直通与库挂载机制](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/index.html) ，访问于 2026-12-09
4. [The Linux Kernel documentation — GPU / DRM 子系统文档（API 与内部结构）](https://docs.kernel.org/gpu/index.html) ，访问于 2026-12-09
5. [AMD ROCm Documentation — kfd/libhsakmt 与计算栈资料](https://rocm.docs.amd.com/) ，访问于 2026-12-09
6. [Project Zero blog — 针对显卡驱动/计算栈的历史研究论文索引](https://googleprojectzero.blogspot.com/) ，访问于 2026-12-09
