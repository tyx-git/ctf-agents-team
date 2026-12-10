---
title: "CTF Pwn - PlayStation 固件漏洞：FreeBSD 内核变体与用户态沙箱"
categories: ["pwn"]
topics:
  - "FreeBSD 派生内核的攻击面"
  - "PS4 用户态沙箱与 GPU 通道"
  - "PS5 的 hypervisor 层"
  - "内核任意读写原语收尾"
signals:
  - "题目给 .self/.prx/.pup 或内核转储，要求出 flag 或提权"
  - "代码里有 FreeBSD sysent/内核符号特征"
  - "存在 GPU 命令缓冲或 ioctl 设备节点"
  - "题面提到 jailbreak、hypervisor、Orbis"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - PlayStation 固件漏洞：FreeBSD 内核变体与用户态沙箱

> **适用版本**：Orbis OS（PS4，FreeBSD 9.0 派生）与 PS5 固件；内核结构、偏移与设备节点名随固件版本变化，文中标注「需实测」的点必须在目标镜像上复核
> **最后更新**：2026-12-10
> **覆盖**：PS4/PS5 内核结构、FreeBSD 9 派生的 sysentvec/prison、ioctl 与 GPU 命令缓冲攻击面、长度越界与引用计数 UAF、cr4/sysent/ucred 提权原语、PS5 hypervisor 分层、CTF 外壳题判型
> **参考**：FreeBSD 源码树与手册、fail0verflow 的 PS4 研究、社区固件词条（见文末）

**与既有文章的分工**：本文只处理 PlayStation 这一系 FreeBSD 派生内核，包括它的 ABI 结构、设备节点与 GPU 通道；常规 Linux 内核堆与 cross-cache 见 `pwn-kernel-heap-cross-cache.md`，Windows 内核见 `pwn-windows-kernel.md`，纯虚拟化/QEMU 设备模型见 `pwn-hypervisor-qemu.md`。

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

**信号一：附件是 SCE 容器而不是裸 ELF。** 出现 `.self`、`.sprx`、`.prx`、`.pup` 时先按容器处理：`.self` 是 0x1000 字节 SCE 头包住的 ELF，`.pup` 是分片的固件更新包。只有解出真正的内核映像或内存转储，内核题路线才成立；拿到 `.prx` 通常只是用户态模块，属于另一条线。

**信号二：符号与字符串里有 FreeBSD 特征。** `__FreeBSD_version`、`sysentvec`、`prison0`、`amd64_syscall`、`uma_zalloc`、`soabort` 这些名字只要出现一个，基本可以断定是 FreeBSD 派生内核而非 Linux。反过来，出现 `commit_creds`、`modprobe_path`、`kmalloc-*` 就是 Linux 外壳，按常规内核题做。

**信号三：有非标准设备节点和 ioctl。** `/dev` 下出现 `sce` 前缀或明显非 Linux 的节点名，且命令号是自定义 `_IOW` 魔法数，说明存在用户态可达的内核 handler。此时优先逆 handler 的 `copyin`/`copyout` 与长度字段，而不是先找内核基址。

**信号四：存在 GPU 命令缓冲提交。** 用户态出现 `sceGnmSubmit*` 一类接口，或题目直接给出命令缓冲构造代码，说明内核里有一个解析用户提交描述符的解析器。这类解析器同时信任「数量」和「偏移」两个字段，是越界读写的高发区。

**信号五：题面出现 jailbreak / Orbis / hypervisor。** 提到 jailbreak 一般指完整提权链；提到 Orbis 指 PS4 的 FreeBSD 派生系统；提到 hypervisor 说明目标在 guest 内核之外还有一层 VM-exit 逻辑，需要额外一跳，先确认附件里是否真有对应代码再决定路线。

Triage 决策（按序命中即停）：

1. 先确认有没有内核映像或可执行的内核转储；没有就退回用户态逆向路线，不要硬套内核原语。
2. `strings` 命中 `__FreeBSD_version` 或 `FreeBSD 9.` 版本串，按 FreeBSD 9 派生内核处理，直接进「核心知识点」第 1 节。
3. `/dev` 有自定义节点且 ioctl 号可辨，优先逆 handler，找长度校验与引用计数缺口。
4. 有 GPU 命令缓冲提交接口，检查描述符里的 `num_bufs`、`dwords`、`offset + size` 是否二次校验。
5. 题面或符号里出现 hypervisor/`hvf` 类线索，先判是 guest 内核题还是 VM-exit 题，再决定要不要走第 5 节。

## 核心知识点

### 1. 内核基底：FreeBSD 9 派生与 sysentvec

- Orbis OS 的内核是 FreeBSD 9.0-RELEASE 的派生树，保留 `sys/amd64`、`sys/kern` 骨架，Sony 在其上叠加 `sceSbl*`（安全启动/签名校验）与自己的 syscall 号段。
- `sysentvec` 是 ABI 描述符：`sv_size`（系统调用数量）、`sv_table`（指向 `sysent[]`）、`sv_syscallnames`、`sv_usrstack`、`sv_stackprot`；`exec` 时挂到 `p->p_sysent`。
- `sysent[]` 每项是 `struct sysent`，含 `sy_narg` 与 `sy_call`；`amd64_syscall()` 按 `rax` 取号、校验参数个数、`copyin` 参数后调用，是所有 syscall 的统一入口。
- `prison`/`prison0` 是 FreeBSD jail 描述符，`ucred->cr_prison` 指向它；`prison0` 是初始 jail，改写它或改 `ucred` 字段是最省事的提权目标。
- 版本判断靠 `vers.c` 留下的版本串；`__FreeBSD_version` 是编译期宏，构建保留符号时能在 dump 里搜到名字，900044 对应 9.0-RELEASE（数值以实际 dump 为准）。

```bash
strings -a kernel.bin | grep -m5 -E "FreeBSD 9\.|__FreeBSD_version"
strings -a kernel.bin | grep -m5 -E "sysentvec|prison0|amd64_syscall"
readelf -h kernel.elf | grep -E "Class|Machine|Type|Entry"
nm -n kernel.elf 2>/dev/null | grep -E " (sysent|prison0|amd64_syscall)$"
# 固件模块先去掉 0x1000 字节 SCE 头，再按 ELF 解析
dd if=eboot.self of=eboot.elf bs=4096 skip=1 status=none
```

失败分支：如果 `strings` 完全为空，说明固件被加密或压缩，先解 `.pup` 或做内存 dump；不要把「没有符号」当成「不是 FreeBSD」，也不要据此改走 Linux 内核路线。

### 2. 攻击面：ioctl、GPU submit 与 libSce 边界

- 设备节点 `ioctl`：内核暴露 `sce` 前缀一类节点（名字随固件变化），handler 内做 `copyin`/`copyout`；参数结构、长度、偏移是主要缺口。
- GPU `submit` 命令缓冲：用户态把命令缓冲地址与长度打成描述符提交，内核 `copyin` 到环形缓冲再交给 GPU；解析器一旦信任 header 里的 `dwords`/`num_bufs` 就产生越界。
- `libSce*` 用户态库（`libSceKernel`、`libSceGnm`、`libSceSysmodule`）多数是 syscall/ioctl 的薄封装：从库函数反查 syscall 号，再对 `sysent[]` 定位内核 handler，是最快的入口。
- 边界判断：用户态库只负责打包参数，不做安全校验；凡是「库里有检查」的假设，都要在内核侧复核一遍。

```c
struct gpu_submit_hdr {          /* 提交头：字段名需按固件核对 */
    uint32_t magic, num_bufs;    /* num_bufs 常见未设上限 */
    uint32_t dwords, flags;      /* dwords 是越界高发字段 */
};
struct gpu_buf_desc {            /* 每个命令缓冲一条描述符 */
    uint64_t user_va;            /* 用户态命令缓冲地址 */
    uint32_t offset, size;       /* offset+size 可 32 位溢出 */
};
```

失败分支：若 ioctl 只做 `copyin` 而不校验 `size`，优先构造大于结构体的请求读越界内存；若全程 `copyinstr` 或长度被钳死，说明这条路收紧，改看引用计数。

### 3. 常见漏洞类与 ioctl 请求构造

- GPU 命令长度/描述符越界：`dwords` 大于内核缓冲，或 `offset + size` 在 32 位里回绕，导致内核缓冲被写穿或被读穿。
- `ioctl` 参数校验缺失：负长度、`num_bufs` 无上限、`copyin` 进来的结构体里含指针与长度对但未二次校验，是这类题最常见的入口。
- 引用计数 UAF：`fhold()` 后走错误分支忘记 `fdrop()`，或 `refcount_acquire()` 后异常返回；`struct file` 的 `f_count` 归零后对象被释放但仍可达。
- FreeBSD 9 的 `refcount` 只是普通计数器，没有 Linux 那种饱和保护，溢出与 UAF 都更直接，不需要绕过 hardening。

```c
int fd = open("/dev/sce_gpu", O_RDWR);            /* 节点名需实测 */
struct gpu_submit_hdr h = { .magic = 0xdeadbeef,  /* 魔数从 handler 反推 */
                            .num_bufs = 1,
                            .dwords  = 0x1000,    /* 超过内核缓冲尺寸 */
                            .flags   = 0 };
struct gpu_buf_desc d = { .user_va = (uint64_t)cmdbuf,
                          .offset  = 0, .size = 0x4000 };
ioctl(fd, 0xC0207301, &h);                        /* 号需从 handler 反推 */
```

失败分支：如果 `ioctl` 在入口就把 `size` 与结构体大小比对并返回 `EINVAL`，说明校验在前置层；把注意力转到 `num_bufs` 循环内的偏移计算，或直接换引用计数方向。

### 4. 原语：从任意读写到提权

- 有任意读写后首选改 `ucred`：把 `p->p_ucred->cr_uid`、`cr_ruid` 置 0，或把 `cr_prison` 指向 `prison0`，比劫持控制流稳定得多。
- 劫持控制流：改 `sysent[]` 里不常用号的 `sy_call` 指向内核 shellcode；内核代码段只读，需先关 `CR0.WP`（bit 16）或改用可写数据页做跳板。
- 绕 SMEP/SMAP：在内核态执行 `mov cr4` 清 bit 20/21；执行这段代码本身要先有一个可执行落点，所以「注入可执行页」通常排在改 `cr4` 之前。
- `kexec` 风格：FreeBSD 没有 Linux 的 `kexec_load`，PS4 语境下指把自建 payload 映射进内核并跳转——分配可执行内核内存、写入、劫持一个调用点，等价于自己实现一次 `kexec_load`。

```c
/* 必须在内核态执行：注入可执行页后跳转过来 */
static void kbootstrap(void) {
    uint64_t cr4;
    __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));
    cr4 &= ~((1ULL << 20) | (1ULL << 21));  /* 清 SMEP / SMAP */
    __asm__ volatile("mov %0, %%cr4" :: "r"(cr4));
    /* 之后回到用户态执行 ROP 或读 flag */
}
```

失败分支：清 SMEP 后仍在用户态页取指异常，通常是 NX 位或页表只读属性没处理；先用任意读回读 `cr4` 确认写入生效，再查 PTE 的 NX 位。

### 5. PS5：hypervisor 层与 guest 内核

- PS5 在 FreeBSD 派生 guest 内核之外还有 Sony 自己的 hypervisor（AMD SVM 风格），guest 内核不能直接碰硬件，利用链比 PS4 多一跳。
- 典型链路：guest 内核任意读写 → 找 VM-exit 处理（`vmrun` 返回后的分支）里的校验缺口 → host 侧原语 → 关掉 hypervisor 的保护再回 guest 提权。
- 判断是否真涉及 hypervisor：符号或字符串里能否找到 `hvf`、`vmexit`、`vmrun`、`svm`、`hypervisor`；`/dev` 下有没有 hv 类节点；内核里有没有 `struct svm_softc` 一类结构。
- 公开细节有限且固件间差异大，具体偏移与结构需实测；把 PS5 题当「FreeBSD 内核 + 一层」来准备最省时间。

```bash
strings -a ps5_kernel.bin | grep -m10 -iE "hvf|vmexit|vmrun|svm|hypervisor"
ls /dev | grep -iE "hv|vm"
grep -m1 -iE "svm|vmx" /proc/cpuinfo
dmesg 2>/dev/null | grep -iE "hypervisor|hvf"
```

失败分支：只在 guest 内核里找到字符串而没有对应 VM-exit 处理路径，说明只是引用了名字，题目仍按普通 FreeBSD 内核题做，别硬套 hypervisor 链。

### 6. CTF 简化：Linux 内核 + Orbis 外壳

- 多数「PlayStation 题」其实是 Linux 内核题套外壳：`/proc` 完整、有 `/proc/version`、`/sys/kernel/slab`、`dmesg` 可读、`lsmod` 有输出。
- 真 FreeBSD 派生：`/proc` 条目极少（Linux 兼容层没开时几乎没有）、用 `sysctl` 而非 `/proc/sys`、用 `kldstat` 而非 `lsmod`、`ps` 输出是 BSD 风格。
- 快速判型顺序：`uname -a` → 看 `/proc/version` 是否存在 → 数 `/proc` 条目 → 看 `/dev` 有无 `sce*` → `kldstat`/`lsmod` 二选一。
- 外壳题的真考点常在 init 脚本：读 `/init`、`/etc/rc*`、启动参数，能看到它把 flag 放在哪、把哪个设备节点交给谁。

```bash
uname -a
ls /proc | head -5 ; ls /dev | head -10
[ -e /proc/version ] && echo "Linux 外壳" || echo "疑似 FreeBSD 派生"
kldstat 2>/dev/null | head -3      # FreeBSD
lsmod   2>/dev/null | head -3      # Linux
```

失败分支：如果 shell 被裁到只剩 busybox 且 `/proc` 挂的是假节点，别靠命令判断；直接看内核二进制的 ELF 类型与符号（FreeBSD 内核是 ELF，Linux 常见 bzImage/vmlinux）。

## 攻击链与解题流程

### Step 1：判型与定层

**目的**：确定目标是 Linux 外壳、FreeBSD 派生，还是带 hypervisor 的分层系统。
**命令**：`file` 与 `strings -a img | grep -m5 -E "FreeBSD 9\.|Linux version"`；容器题先 `readelf -h`（先去掉 SCE 头）。
**失败分支**：全都读不出，说明固件被加密或压缩，先解 `.pup` 或做内存 dump，别在容器层硬逆。

### Step 2：解包与符号恢复

**目的**：把 `.self`/`.pup` 变成能 `nm`/`objdump` 的 ELF，尽量恢复 `sysent`、`prison0`、`amd64_syscall`。
**命令**：`dd if=x.self of=x.elf bs=4096 skip=1` 去头，再 `nm -n`；无符号时用 `strings -t x` 定位版本串，靠交叉引用找表。
**失败分支**：完全 stripped 且无版本串，退到行为差分：同一请求在两个固件上的返回长度或崩溃点不同，用差异反推 handler。

### Step 3：定位攻击面

**目的**：找到 ioctl handler 或 GPU submit 解析函数。
**命令**：搜 `copyin`/`copyout`/`uiomove` 的调用点；系统调用总入口是 `amd64_syscall`，设备入口是 `cdevsw` 的 `d_ioctl`。
**失败分支**：handler 找不到（内联或混淆），改用 fuzz：对每个 `_IOW` 号发 0 长、超大长、负偏移三组请求，看谁崩。

### Step 4：构造稳定原语

**目的**：把长度越界或 UAF 变成可复现的内核读写。
**命令**：用 `mmap` 在固定地址放命令缓冲，控制 `offset` 落到目标对象；UAF 用多线程加 CPU 亲和放大窗口。
**失败分支**：越界只能读不能写（`copyout` 方向），改走信息泄露：泄内核基址或 `f_count` 所在地址，再配合第二个洞。

### Step 5：提权与取 flag

**目的**：改 `ucred`/`prison` 或 hook `sysent`，拿到能读 flag 的权限。
**命令**：先 `kread` 回读验证写入，再 `setuid(0)` 或直接读目标设备节点取 flag。
**失败分支**：提权成功却读不到 flag，说明 flag 在只读分区或另一进程内存；转去 dump 内存，或改 `prison` 里的路径限制。

## 常见变体与绕过

- 命令缓冲走物理地址/DMA 描述符：校验不在 `copyin` 而在 MMU 映射，需要先拿页表视角，不能按普通用户指针越界做。
- ioctl 被拆成多级：先 `_IOW` 设模式，再 `read`/`write` 传数据，要按 handler 的状态机顺序发，顺序错了只会拿到 `EINVAL`。
- 引用计数 UAF 窗口窄：单线程几乎打不中，用 `clone` 起多线程并把线程绑到不同 CPU，靠并发把 `fdrop` 与使用之间的窗口拉长。
- 固件加密/压缩拿不到内核：先在触发 panic 前做内存 dump，或从运行时 `/dev/mem` 类接口把内核段读出来。
- 基址固定但不确定：先用两次启动对比同一符号地址；若完全一致说明没有 KASLR，可直接用固定基址构造。
- 用户态只有浏览器入口：需要先写 JS 到原生代码的利用链，再进内核，前半段按浏览器题准备，别一上来就找内核洞。

## 工具与脚本模板

第一段是容器去头与符号恢复，`skip=1` 对应 0x1000 字节 SCE 头；若头长度不同，用 `readelf` 报错位置反推。

    # 1) 去掉 SCE 头，得到可解析的 ELF
    dd if=eboot.self of=eboot.elf bs=4096 skip=1 status=none
    readelf -h eboot.elf | grep -E "Class|Machine|Entry"
    # 2) 判版本与关键符号
    strings -a eboot.elf | grep -m5 -E "FreeBSD 9\.|__FreeBSD_version"
    nm -n eboot.elf 2>/dev/null | grep -E " (sysent|prison0|amd64_syscall)$"
    # 3) 无符号时用字符串地址反查交叉引用
    strings -a -t x eboot.elf | grep -m3 "FreeBSD 9\."

第二段是 ioctl 探测，按 `dwords` 梯度发请求，`errno` 的差异能区分「入口就拒」与「进了解析器才崩」。

    import ctypes, fcntl, os
    fd = os.open("/dev/sce_gpu", os.O_RDWR)
    class Hdr(ctypes.Structure):
        _fields_ = [("magic", ctypes.c_uint32), ("num_bufs", ctypes.c_uint32),
                    ("dwords", ctypes.c_uint32), ("flags", ctypes.c_uint32)]
    for dwords in (0, 1, 0x100, 0x1000, 0xFFFFFFFF):
        h = Hdr(0xdeadbeef, 1, dwords, 0)
        try:
            fcntl.ioctl(fd, 0xC0207301, bytes(h))
            print("ok", hex(dwords))
        except OSError as e:
            print("err", hex(dwords), e.errno)

请求号 `0xC0207301` 是占位示例，必须从 `_IOW` 宏反推：`_IOC_DIR`、`_IOC_TYPE`、`_IOC_NR`、`_IOC_SIZE` 四个字段要按目标固件的写法拼，拼错只会得到 `ENOTTY`。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 Linux 内核题当 Orbis 做 | `/proc/sys` 可写、有 `lsmod` 输出 | 先跑第 6 节的判型命令，再决定路线 |
| 对 `.pup` 直接 `strings` | 输出几乎全空 | 先按 PUP 结构解包，拿单模块再分析 |
| 没去 SCE 头就 `readelf` | 报 not an ELF 或头部非法 | 从 0x1000 偏移重新解析 |
| 改 `sysent` 后下一次 syscall 崩 | 内核直接 panic 或重启 | 先关 `CR0.WP`，或改走可写数据页跳板 |
| 清了 SMEP 仍不能执行用户页 | 用户态取指异常 | 同时看 CR4 bit20/21 与页表 NX 位 |
| UAF 复现不稳定 | 十次里只中一两次 | 多线程加 CPU 亲和放大窗口 |

## 进阶方向

- 在 QEMU 里起一个 FreeBSD 9 派生内核，把 CTF 洞做成可复现的 harness，练习从 `sysent` 定位到原语收尾。
- 对 GPU 命令解析器做结构感知 fuzz：固定魔数，遍历 `num_bufs`、`dwords`、`offset`、`size` 的组合与边界值。
- PS5 的 VM-exit 侧：自建 SVM guest，专门在 `vmrun` 返回路径上找校验缺口，练「guest 到 host」的跨层原语。
- 用户态起点到内核的完整链：先做信息泄露再定利用，重点练浏览器/JS 入口的稳定性。
- `sceSbl*` 签名与加载器：研究内核模块自加载的校验边界，理解为什么很多链要绕到加载器而不是内核本身。

## 参考来源

1. FreeBSD 源码树（GitHub 镜像）— https://github.com/freebsd/freebsd-src — 访问于 2026-12-10
2. FreeBSD 源码浏览（官方 cgit）— https://cgit.freebsd.org/src/ — 访问于 2026-12-10
3. FreeBSD Handbook（官方手册）— https://docs.freebsd.org/en/books/handbook/ — 访问于 2026-12-10
4. fail0verflow 博客（PS4 平台研究）— https://fail0verflow.com/blog/ — 访问于 2026-12-10
5. pOOBs4（PS4 9.00 用户态+内核链公开实现）— https://github.com/ChendoChap/pOOBs4 — 访问于 2026-12-10
6. psdevwiki 的 PS5 硬件与固件词条 — https://www.psdevwiki.com/ps5/ — 访问于 2026-12-10
