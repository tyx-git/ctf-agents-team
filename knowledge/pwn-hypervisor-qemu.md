---
title: CTF Pwn - QEMU 与虚拟化逃逸
categories: ["pwn"]
topics:
  - qemu escape
  - vm escape
  - pci device
  - mmio
  - pio
  - qdev
  - virtio
  - dma
  - memoryregionops
signals:
  - qemu
  - bzImage
  - initramfs
  - virtio
  - PCI
  - MMIO
  - /dev/mem
  - vm escape
  - resource0
  - run.sh
  - "-device"
  - iopl
load_when: 题目给 run.sh 启动 qemu-system、自带 bzImage/initramfs 和一个自定义 -device，需要从 guest 内驱动接口打到 QEMU 宿主进程执行命令。
---

# CTF Pwn - QEMU 与虚拟化逃逸

> **适用版本**: QEMU 6.0–9.x（2021–2025 构建）, Linux 5.x–6.x guest, gcc 11–13, pwntools 4.x
> **最后更新**: 2026-11-29
> **覆盖**: 题目形态识别、PCI/MMIO/PIO 设备模型、qdev 属性、常见漏洞模式、QEMU 进程布局与泄露、guest→host 链、gdb/monitor 调试
> **参考**: QEMU 官方 docs/devel、SECCON 13 BabyQEMU 题解、CVE-2020-14364 公告、ctf-wiki 内核/虚拟化章节

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [题目形态与运行环境](#题目形态与运行环境)
  - [QEMU 设备模型](#qemu-设备模型)
  - [MMIO 与 PIO 访问路径](#mmio-与-pio-访问路径)
  - [常见漏洞模式](#常见漏洞模式)
  - [guest 到 host 的利用链](#guest-到-host-的利用链)
  - [QEMU 内存布局与 ASLR](#qemu-内存布局与-aslr)
  - [调试方法](#调试方法)
  - [历史漏洞与 CTF 改编](#历史漏洞与-ctf-改编)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

QEMU 题的形态极其固定：附件是一个 `run.sh`，里面一行 `qemu-system-x86_64`，带 `-kernel bzImage -initrd rootfs.cpio.gz` 或 `-hda rootfs.img`，再加一个你没见过的 `-device xxx`。旁边往往还有 `qemu-system-x86_64` 二进制本身（或 `vmlinux`、`*.ko`）。

五分钟内做完：

1. 读 `run.sh`：`-device` 的名字、`-m` 大小、`-append` 里的 `console=`、有没有 `-s`/`-S`（题目忘了删调试口就是白送）。
2. `file qemu-system-x86_64`，确认 PIE、是否 strip；`checksec --file=...` 看 NX/Canary/RELRO。
3. 解包 rootfs：`cpio -idmv < rootfs.cpio.gz`，看 `/init`、`/etc/init.d/*`、有没有自带 `pwn`/`exp` 二进制、flag 在哪。
4. 找设备源码或 `.ko`：题目常给 `hw/misc/xxx.c` 或只给二进制；没有源码就 `objdump -d` 找 `MemoryRegionOps` 的 `.read/.write`（特征：函数指针表里成对的 read/write）。
5. 确认 guest 里怎么访问设备：`lspci`、`/sys/devices/pci0000:00/0000:00:04.0/resource0`、`/proc/iomem`，或需要 `iopl(3)` 的 PIO 端口。

| 观察到的现象 | 推断 | 下一步 |
|---|---|---|
| `run.sh` + 自定义 `-device` | 设备模拟有洞 | 反编译设备，找 `size`/`offset` 未校验 |
| 有 `resource0` 且可 mmap | MMIO 设备 | 写 C 程序 map 后直接读写寄存器 |
| 设备用 `in/out` 指令 | PIO，需要 `iopl(3)` 或 root | 确认 guest 内是否有权限 |
| 给了 `hw/misc/*.c` | 源码审计 | 搜 `memcpy`/`offset`/`size`/`dma` |
| 出现 `virtio` | 描述符链攻击面 | 看 `virtqueue` 的 `desc`/`avail`/`used` 校验 |
| `-s -S` 未删 | 可直接 gdb 附 QEMU | `target remote :1234` 省一半时间 |
| flag 不在 rootfs 里 | flag 在宿主目录 | 需要 RCE 后 `system("cat /flag*")` |

## 核心知识点

### 题目形态与运行环境

典型 `run.sh`：

```bash
#!/bin/sh
exec ./qemu-system-x86_64 \
  -m 256M -smp 2 \
  -kernel ./bzImage -initrd ./rootfs.cpio.gz \
  -append "console=ttyS0 root=/dev/ram rw" \
  -nographic -monitor /dev/null \
  -device babydev,ioaddr=0x10
```

要素拆解：

- `-kernel`/`-initrd`：guest 是 Linux，驱动通常在 rootfs 里编译好或需要你自己写。
- `-device`：设备名对应 QEMU 里的 `TypeInfo .name`，属性由 `DEFINE_PROP_*` 定义，`ioaddr`、`addr`、`mmio_size` 常见。
- `-nographic`：串口直连 stdin/stdout，交互就是 pwn 的 IO。
- `-monitor /dev/null`：关掉 monitor，防止 `sendkey`/`pmemsave` 之类的旁路。
- `-s`/`-S`：如果存在，QEMU 在 1234 端口等 gdb，`-S` 还冻结 CPU。

guest 内提权到 root 通常不是必须的：设备节点 `chmod 666` 或 `/init` 里 `mknod` 常见；不够就用内核提权（见 [kernel-pwn.md](kernel-pwn.md)）。

### QEMU 设备模型

QEMU 设备是 QOM 对象。关键结构：

```c
typedef struct PCIBabyDevState {
    PCIDevice pdev;
    MemoryRegion mmio;
    uint8_t buffer[0xc00];
    uint64_t offset;          // 用户可控的“数据偏移”
} PCIBabyDevState;

static const MemoryRegionOps babydev_ops = {
    .read  = pci_babydev_mmio_read,
    .write = pci_babydev_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
};
```

要点：

| 概念 | 作用 | 找洞时的意义 |
|---|---|---|
| `PCIDevice` | PCI 设备基类 | state 结构常与它同址，泄露 `pdev` 即泄露 state |
| `MemoryRegionOps` | MMIO 读写回调表 | `.read/.write` 里参数不校验就是洞 |
| `hwaddr addr` | 寄存器偏移 | 常被当索引用，未做 `addr < size` 检查 |
| `unsigned size` | 访问宽度，1/2/4/8 | 与 `addr` 组合越界 |
| `pci_register_bar()` | 把 BAR 映射到 guest 物理地址 | guest 用 `resource0` mmap 到用户态 |
| `qdev` 属性 | 启动参数注入 | `-device foo,ioaddr=0x1000` |
| `QEMUTimer`/`BH` | 异步回调 | 常被用来做 UAF 的触发点 |

`MemoryRegionOps` 的 `.valid.min/max_access_size` 决定了 `size` 的合法范围；很多题把它设成 1..8 却又只处理 4 字节，剩下的就是越界。

### MMIO 与 PIO 访问路径

MMIO（绝大多数题）：

```c
int fd = open("/sys/devices/pci0000:00/0000:00:04.0/resource0", O_RDWR|O_SYNC);
uint8_t *mmio = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
*(uint32_t*)(mmio + REG_OFFSET) = value;    // 触发 write 回调
```

PIO：需要 `iopl(3)`（root 或 `CAP_SYS_RAWIO`），然后 `outl(val, port)`/`inl(port)`。

guest 内定位设备：`lspci -nn` 看 vendor/device id；`cat /sys/bus/pci/devices/*/resource` 看 BAR 范围；`/proc/iomem` 找未命名区域。

### 常见漏洞模式

| 模式 | 代码特征 | 利用方式 |
|---|---|---|
| 偏移未校验 | `state->buffer[reg->offset]`，`offset` 来自寄存器 | 相对 state 的任意读写 |
| 长度未校验 | `memcpy(dst, src, reg->len)`，`len` 用户可控 | 堆/池溢出、越界写 |
| 未初始化泄露 | `read` 返回 `buffer` 未清零部分 | 泄露指针 → 破 PIE/ASLR |
| 函数指针覆盖 | state 里有 `ops`/`callback`/`QEMUTimer.cb` | 直接控制 RIP |
| DMA 越界 | virtio `desc.addr/len` 未校验 | 读写 QEMU 进程任意内存 |
| UAF | 热插拔/重置后未清引用 | 重分配同大小对象后劫持 |
| 整数溢出 | `size * count` 用于分配 | 小分配大拷贝 |

QEMU 的 `size` 参数还有个坑：guest 可以做非对齐/跨页访问，QEMU 会拆成多次回调，每次 `addr`/`size` 都不同；写利用时要考虑拆分后的效果。

### guest 到 host 的利用链

以 BabyQEMU 这类“相对 state 任意读写”为例（偏移为题目特定值，未验证）：

1. **泄露 QEMU PIE**：state 附近有 vtable/函数指针（如 `MemoryRegionOps` 指针、`Object` 的 `class` 指针）。读固定偏移得到一个指向 QEMU 代码段的指针，减去已知符号偏移（如 `0x7b44a0` 量级，因构建而异）得基址。
2. **泄露堆与 self 指针**：state 内部常有指向自己的指针（`opaque`），读出即得 heap 地址；也可从相邻 chunk 的 fd/bk 拿。
3. **准备 fake vtable/参数区**：在可控的 `buffer` 里排好 `[gadget, system, "/bin/sh"]`。
4. **覆盖回调**：把某个会被周期性或下一次 MMIO 调用的函数指针改成 gadget。QEMU 常见调用形态是 `mov rax, [rdi+0x50]; call [rax+0x38]`，所以要让 `[obj+0x50]` 指向 fake vtable，`[fake+0x38]` 指向 gadget。
5. **调 `system`**：QEMU 链接了 libc，`system@plt` 可直接算；栈对齐不满足时用 `call [rax+8]` 之类的二级 gadget 调整 8 字节（BabyQEMU 题解即如此）。
6. **取 flag**：`system("cat /flag*")` 或 `system("/bin/sh")` 后在宿主 shell 里读；输出走 QEMU 的 stdout，也就是你的连接。

如果漏洞是“绝对任意读写”（offset 可到 64 位），第 1、2 步可以合并：直接读 QEMU 的 GOT 或 `environ` 拿栈地址。

### QEMU 内存布局与 ASLR

- QEMU 是普通 PIE 用户态进程，代码段随机化 28–32 位熵；没有 `-no-pie` 时**必须**泄露基址。
- QEMU 堆用 glibc `malloc`（大块走 `mmap`），`PCIDevice` 状态对象通常在堆上，大小由 `instance_size` 决定，常见 0x1000+（因为内嵌 buffer）。
- `MemoryRegion`、`AddressSpace` 也是堆对象，`info mtree` 能看到它们的名字，但看不到地址（需要 gdb）。
- guest 物理内存是 QEMU 的 `mmap` 区域，地址在 `0x7f...`；通过 `/proc/<qemu>/maps` 可在宿主查看（如果你已经有宿主 shell，就不需要逃逸了）。

### 调试方法

```bash
# 题目带 -s 时
gdb -q ./qemu-system-x86_64 \
  -ex "target remote :1234" \
  -ex "b pci_babydev_mmio_write" \
  -ex "c"
```

没有符号时：

```bash
# 1. 先在 QEMU 里拿一个已知函数地址（泄露或 gdb 断点）
# 2. 算 slide
(gdb) add-symbol-file ./qemu-system-x86_64 0x555555554000+<offset>
(gdb) info symbol $pc
```

monitor 用法（若没被关掉，`Ctrl-A c` 切换）：

```text
(qemu) info mtree          # 看 MemoryRegion 树与地址范围
(qemu) info pci            # 看设备与 BAR
(qemu) info registers      # CPU 状态
(qemu) xp /16gx 0xADDR     # 读 guest 物理内存
```

常用断点位置：`memory_region_dispatch_write`、`pci_default_write_config`、设备自己的 `.write`、`qemu_system_reset`。

### 历史漏洞与 CTF 改编

| 漏洞 | 组件 | 模式 | 说明 |
|---|---|---|---|
| CVE-2020-14364 | USB 模拟 | 越界读写 | 官方公告与补丁可查；CTF 常改写成自定义 USB 设备 |
| CVE-2019-6778 | SLiRP | 堆溢出 | 网络栈模拟，题里少见但思路通用 |
| CVE-2021-3611 | 音频设备 | 越界 | 老版本 QEMU 的典型 int overflow |
| CVE-2022-26353 | virtio-net | UAF | 描述符链生命周期问题 |

CTF 改编的套路：把真实 CVE 的检查删掉、把设备名换掉、把 `printf` 调试信息留下。看到 `debug_printf("addr:%lx size:%d")` 这种输出，说明作者保留了开发期日志，可以直接当 oracle 用。

注意：上表 CVE 编号与描述以官方公告为准，具体受影响的版本区间请在 NVD 核对，本文不保证覆盖全部变体。

## 攻击链与解题流程

1. **起环境**：本地跑 `run.sh`，确认能进 shell；记下 `-device` 名与 BAR 地址。
2. **写 guest 侧触发代码**：静态编译（`gcc -static`），通过 base64 或 `-initrd` 重打包塞进 guest；或用题目自带的上传通道。
3. **验证原语**：先做一次“读自己写的值”，确认 MMIO 偏移语义；再做相对 state 的 ±0x100 读写，确认没有隐式边界。
4. **泄露**：找 state 附近的代码指针 → PIE base；找 self/`opaque` 指针 → heap。把泄露值打印出来，和 gdb 里的实际地址对齐。
5. **布置 fake 结构**：在可控 buffer 内排 `vtable` 和参数字符串，记录其相对 state 的偏移（因为原语是相对的）。
6. **劫持**：覆盖函数指针，触发一次 MMIO 或让 QEMU 主循环调用到它。
7. **执行**：`system("/bin/sh -c 'cat /flag*'")`，或先 `mprotect` 再跳 shellcode（QEMU 堆通常不可执行）。
8. **收尾**：远程交互常被 PoW 包裹，脚本里先解 PoW 再发包；注意 QEMU 崩溃会直接断连，失败要能重连重试。

## 常见变体与绕过

- **只给二进制不给源码**：按 `MemoryRegionOps` 特征找 read/write，`objdump` 里搜 `endbr64` 附近的成对函数；找不到就动态跟 gdb，在 `memory_region_dispatch_write` 下断点看回调地址。
- **PIO 而非 MMIO**：`iopl(3)` 需要权限，题目一般给 root；`outb` 的端口号从 `/proc/ioports` 找。
- **virtio 描述符链**：重点看 `desc[i].addr` 是否校验在 guest 内存范围内、`len` 是否可超大、`avail->idx` 是否可回绕；利用常是“让 QEMU 读写自己的堆”。
- **设备被限制访问**：`resource0` 权限 600 时先提权；或走 `/dev/mem`（需 `CONFIG_STRICT_DEVMEM` 关闭）。
- **SMEP/SMAP 无关**：逃逸发生在宿主用户态，guest 的 SMEP 不影响；但要小心 QEMU 自己的 stack canary（覆盖返回地址前先泄露）。
- **QEMU 版本新、防护全**：优先找逻辑洞（长度/索引），不要硬打栈溢出；新版本 QEMU 默认开 `-sandbox` 的情况少见，先确认 `run.sh` 没加。

## 工具与脚本模板

```bash
# 解包与重打包 rootfs
mkdir rootfs && cd rootfs && zcat ../rootfs.cpio.gz | cpio -idmv
find . -print0 | cpio --null -ov --format=newc | gzip -9 > ../new.cpio.gz

# 设备信息
lspci -nn; cat /sys/bus/pci/devices/*/resource; cat /proc/iomem | head -40
```

```c
// guest 侧 MMIO 骨架
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include <stdint.h>
static uint8_t *mmio;
static void wr(uint32_t off, uint32_t v){ *(volatile uint32_t*)(mmio+off) = v; }
static uint32_t rd(uint32_t off){ return *(volatile uint32_t*)(mmio+off); }
int main(){
    int fd = open("/sys/devices/pci0000:00/0000:00:04.0/resource0", O_RDWR|O_SYNC);
    mmio = mmap(0, 0x1000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    wr(0x00, 0x100);            // set offset
    uint64_t leak = rd(0x08);   // get data
    return 0;
}
```

```python
# 宿主侧编排：上传、执行、收 flag
from pwn import *
io = remote(host, port)
io.sendlineafter(b'$ ', b'./exp')
io.sendline(b'cat /flag*')
print(io.recvall(timeout=5))
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| mmap `resource0` 失败 | BAR 未启用或路径错 | `lspci -v` 确认 BAR 地址与 `resourceN` 编号 |
| 写寄存器无效 | 设备要求 4 字节对齐/特定 size | 用 `*(volatile uint32_t*)`，不要 `memcpy` 1 字节 |
| 泄露值像代码指针但减完不对 | 减错了符号或版本不同 | gdb 里 `info symbol` 反查，别信博客常数 |
| 覆盖后 QEMU 直接退出 | 命中了 `assert`/`abort` | 换一个回调点；`-d int,cpu_reset` 看最后状态 |
| `system` 崩溃在 `movaps` | 栈未 16 字节对齐 | 用 `call [rax+8]` 或 `ret` gadget 调整 |
| 远程无回显 | `-nographic` 下 stdout 被缓冲 | `system("cat /flag > /dev/ttyS0")` 或 `fflush` |
| 本地成功远程失败 | 远程 QEMU 构建/ASLR 不同 | 用远程泄露现场算基址，禁止复用本地偏移 |

验证顺序：guest 内原语自测 → gdb 对照真实地址 → 本地拿 shell → 远程。每步都保留 QEMU 的 stderr，`assert` 信息往往直接告诉你越界条件。

## 进阶方向

- 读 QEMU `docs/devel/memory.rst`、`docs/devel/qom.rst`，理解 `AddressSpace`/`MemoryRegion` 的映射与扁平化。
- 练手顺序：BabyQEMU（相对任意读写）→ virtio 描述符 → 真实 CVE 复现（CVE-2020-14364）。
- 相关文档：guest 内核提权见 [kernel-pwn.md](kernel-pwn.md)；设备解析器漏洞见 [pwn-parser-pwn.md](pwn-parser-pwn.md)；逃逸后宿主提权见 [linux-privesc.md](linux-privesc.md)。
- 逆向设备二进制时配合 [reverse-static-analysis.md](reverse-static-analysis.md) 的 QEMU 结构体识别技巧。

## 参考来源

- [SECCON CTF 13 Quals - BabyQEMU (kileak)](https://kileak.github.io/ctf/2024/seccon13quals-babyqemu/) — 访问于 2026-11-29
- [SECCON CTF 13 Quals - BabyQEMU (Chovid99)](https://chovid99.github.io/posts/seccon-ctf-13-quals/) — 访问于 2026-11-29
- [QEMU Memory API documentation](https://www.qemu.org/docs/master/devel/memory.html) — 访问于 2026-11-29
- [QEMU QOM documentation](https://www.qemu.org/docs/master/devel/qom.html) — 访问于 2026-11-29
- [CVE-2020-14364 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2020-14364) — 访问于 2026-11-29
- [ctf-wiki: 虚拟机逃逸](https://ctf-wiki.org/pwn/virtualization/qemu/exploitation/intro/) — 访问于 2026-11-29
- [QEMU gdbstub documentation](https://www.qemu.org/docs/master/system/gdb.html) — 访问于 2026-11-29
