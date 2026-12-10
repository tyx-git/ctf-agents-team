---
title: "CTF Pwn - SMM 与 SMI Handler：Ring -2 的漏洞利用"
categories: ["pwn"]
topics: ["SMRAM 与 SMI 入口（0x80/0xB2）", "SMI handler 的参数校验缺口", "SMM 内的任意读写原语", "SMM 逃逸到 OS 的收尾"]
signals: ["题目给 UEFI 固件镜像并要求在 OS 内提权到 SMM", "SMM 驱动通过 SMI 暴露功能（SwSMI 或 ACPI）", "内存中存在 0xA0000 段或 TSEG 映射", "提供 UEFITool 可解析的 DXE/SMM 驱动"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - SMM 与 SMI Handler：Ring -2 的漏洞利用

> **适用版本**：UEFI 2.x / EDK2（`EFI_SMM_SW_DISPATCH2_PROTOCOL`、`SmmMemLib`）与 Intel 芯片组 SMRAMC 语义
> **最后更新**：2026-12-10
> **覆盖**：SMI 触发方式、SMRAM 保护、handler 反汇编要点、SMM 原语到内核提权
> **参考**：UEFI 规范 SMM 章节、Intel SDM Vol.3C 第 34 章、chipsec、UEFITool、Project Zero

**与既有文章的分工**：`reverse-uefi-bios-firmware.md` 讲固件镜像的静态提取与 UEFI 结构（FFS 布局、PEI/DXE 阶段），本文只讲 SMM 运行时攻击：SMI 入口、SMRAM 保护与 handler 的数据流；TEE 侧见 `pwn-sgx-trustzone.md`。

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

**信号一：给了固件镜像，却要求在 OS 内提权**

题目通常交付一个 `*.bin`/`*.fd` 固件、一个带 root 的 Linux 或 QEMU 启动脚本，flag 在内核里（`/root/flag`、只读块设备或 `dmesg` 里）。OS 侧没有任何内核漏洞可打，但目标明确写着“从 Ring 0 到 Ring -2”或“拿到 SMM 后再回到内核”，这就是 SMM 题。

**信号二：SMM 驱动通过 SMI 暴露功能**

反汇编出来的 SMM 驱动里有 `EFI_SMM_SW_DISPATCH2_PROTOCOL` 的 `Register`，且 `SwSmiInputValue` 是一组小整数；或者 ACPI 表（`DSDT`）里有 `OperationRegion` 写 `0xB2` 的 `Store`。前者是 SwSMI 分发，后者是 ACPI 触发的 SMI，两者最终都进同一张 handler 表。

**信号三：内存里出现 0xA0000 段或 TSEG 映射**

SMM 的默认 SMBASE 是 `0x30000`，传统布局把 SMRAM 放在 `0xA0000`（`SMM_BASE`）起的 128KB 里；现代固件改用 TSEG（`TSEGMB` 指明的一块高地址内存）。`/proc/iomem` 里出现 `0x000a0000-0x000bffff` 的保留区、或 `dmesg` 打印 SMRAM/TSEG 基址，都是在提示“保护在这里，突破口在别处”。

**信号四：UEFITool 能解析出 DXE/SMM 驱动**

镜像能被 `UEFITool` 正常解析、能看到 FFS 类型 `0x0A`（SMM）、`0x0C`（combined SMM/DXE）、`0x0D`（SMM Core）的卷和 PE32+ 段，说明可以直接静态定位 handler；如果连文件系统都解不开，先回 `reverse-uefi-bios-firmware.md` 补提取，不要在这一步硬啃。

**信号五：题目给了 `out` 指令权限或模拟的 0xB2 设备**

容器里 `iopl(3)` 成功、`/dev/cpu/*/msr` 可读，或者 QEMU 命令行里有 `-machine q35,smm=on`、自定义 `-device`，都说明出题人留了 SMI 通道。很多简化题干脆把 `out 0xB2` 做成一个 MMIO 回调，此时“进 SMM”是假的，但 handler 逻辑与真实的等价。

Triage 决策（按序命中即停）：

1. 能提取出 SMM 驱动且找到 `SwSmiInputValue` 常量 → 走 SwSMI 路线，先复现一次合法调用。
2. 只有 ACPI 表或 `SMI_EN` 线索，没有驱动符号 → 先 `chipsec` 看保护位，再从 DSDT 反推触发值。
3. 镜像解析失败或只有 PEI 阶段 → 退回 `reverse-uefi-bios-firmware.md`，本题不是运行时题。
4. 有 SMM 驱动但 handler 全走 `EFI_SMM_COMMUNICATION_PROTOCOL` → 改用 GUID + `MessageLength` 构造通信包。
5. 保护位（`D_LCK`、SMRR、SMM Code Access Check）全部关闭才有戏 → 否则放弃打 SMRAM，转去挖 handler 的参数校验。

## 核心知识点

### 1. SMI 触发：0xB2 与 0x80 不是一回事

SMI 是最高优先级的系统管理中断，CPU 收到后保存现场、切到 SMM 执行。x86 上最常用的软触发是往 `0xB2`（`APM_CNT`，APM 控制端口）写一个字节：**AL 就是分发键**，即 UEFI 里的 `SwSmiInputValue`。`0x80` 是 POST 诊断端口，只有芯片组显式开启 port-80 SMI 捕获时，写它才会进 SMM，而且不携带分发参数，不能当通用入口。

```
/* 触发 SwSMI：0xB2 = APM_CNT，AL 即 EFI_SMM_SW_REGISTER_CONTEXT.SwSmiInputValue */
static inline void outb(uint16_t p, uint8_t v) { __asm__ volatile("outb %0,%1" :: "a"(v), "Nd"(p)); }
static inline void outw(uint16_t p, uint16_t v) { __asm__ volatile("outw %0,%1" :: "a"(v), "Nd"(p)); }

iopl(3);                 /* 或者用一个内核模块把 I/O 位图放开 */
outb(0xB2, 0x42);        /* AL=0x42 → 命中注册了 0x42 的 handler */
outw(0xB2, 0x1234);      /* AX=0x1234 → AL 仍是分发键，AH 常被 handler 当附加参数 */
outb(0x80, 0x42);        /* POST 端口：只有芯片组开了 port-80 SMI 捕获才进 SMM */
```

芯片组侧要放行：`SMI_EN`（Intel 南桥在 `PMBASE+0x30`）里的 `APMC_EN` 必须置位，`GBL_SMI_EN` 是总开关，`EOS` 决定退出时是否广播；`TCO_EN`、`SLP_SMI_EN` 是另外两类 SMI 源，ACPI 断电/看门狗走它们。UEFI 把 `SMI_EN` 的配置放在 SMM 驱动里，OS 只能读不能改，所以“能不能触发”在 Triage 阶段就能定。

失败分支：`out 0xB2` 后寄存器毫无变化 → 先确认 `iopl(3)` 是否真成功，再用 `chipsec_main -m common.bios_smi` 看 `APMC_EN` 是否被清，最后怀疑 handler 已经注销（`UnRegister`）。

### 2. SMRAM：TSEG、SMRAMC 与两道锁

SMRAM 是 SMM 独占的内存，OS 看不到也碰不到。传统实现是 `0xA0000` 起的 128KB（`SMM_BASE`），现代固件用 TSEG：内存控制器把一段物理内存从 DRAM 里摘出来专供 SMM。开门钥匙是 LPC 设备 `0:0x1F:0` 偏移 `0x9D` 的 `SMRAMC` 寄存器。

```
/* 0:0x1F:0 偏移 0x9D = SMRAMC */
#define SMRAMC 0x9D
#define D_OPEN (1 << 6)   /* 打开 SMRAM 供 CPU 访问 */
#define D_CLS  (1 << 5)   /* 0=兼容 SMRAM(0xA0000)，1=TSEG */
#define D_LCK  (1 << 4)   /* 置位后 D_OPEN/D_CLS 只读，直到复位 */
pci_write8(0, 0x1F, 0, SMRAMC, pci_read8(0, 0x1F, 0, SMRAMC) | D_OPEN);
```

`SMM_Lock` 指的就是 `D_LCK`：一旦置位，`D_OPEN` 再也不能打开，想读 SMRAM 只剩 bug 一条路。第二道锁是 SMM Code Access Check，对应 `MSR_SMM_FEATURE_CONTROL`（`0x4E0`，按 package）里的一位，开启后 SMM 之外访问 SMRAM 直接 `#GP` 而不是静默返回全 `0xFF`；它由 `MSR_SMM_MCA_CAP`（`0x17D`）配置，属于 Intel 较新的特性，简化模拟器一般不实现。

至于 SMBASE relocation 攻击：SMBASE 不是 MSR，而是 state save map 里的一个字段，map 偏移 `0x7EF8`（对应物理 `SMBASE+0xFEF8`）。每次 `RSM` 都会把它重载进内部寄存器，下一次 SMI 就到“新 SMBASE + 0x8000”取指。若 SMRAM 未锁且能写这块物理内存，把 SMBASE 改到自己控制的页，下次 SMI 就在 Ring -2 执行攻击者代码——这就是“SMM 劫持”。

失败分支：写 `SMRAMC` 后读回值不变 → `D_LCK` 已置位，任何 `D_OPEN` 尝试都无效，不要在这上面耗时间，改看 handler 的输入校验。

### 3. handler 结构：从 SMBASE+0x8000 到 switch 分发

进 SMM 后，CPU 从 `SMBASE+0x8000` 取第一条指令，那里是 SMM Core 的 `SmiEntry`：它把通用寄存器、`CR3`、`EFI_*` 上下文压进 state save area，切到 SMRAM 内的栈，然后调用 core 的 dispatch。core 按 SMI 来源查表：SwSMI 查 `EFI_SMM_SW_DISPATCH2_PROTOCOL` 的注册表，通信协议查 GUID 表。

```
EFI_STATUS EFIAPI SmiHandler(EFI_HANDLE *DispatchHandle, CONST VOID *Context,
                             VOID *CommBuffer, UINTN *CommBufferSize) {
    EFI_SMM_SW_CONTEXT *Sw = (EFI_SMM_SW_CONTEXT *)CommBuffer;   /* SwSmiCpuIndex/CommandPort/DataPort */
    switch (Sw->DataPort) {          /* Ghidra 里这里是一张 jump table */
    case 0x11: return ReadPhys (Sw, Sw->SwSmiCpuIndex);   /* 参数从 comm buffer 取 */
    case 0x12: return WritePhys(Sw, Sw->SwSmiCpuIndex);
    default:   return EFI_UNSUPPORTED;
    }
}
```

反汇编要点：先用 `UEFITool` 把 `0x0A`/`0x0C`/`0x0D` 类型的 FFS 抽出来，在 Ghidra 里按 GUID 常量交叉引用找 `LocateProtocol(SmmSwDispatch2Guid, ...)`，再往上看传给 `Register` 的 `SwSmiInputValue`——那串常量就是 `out 0xB2` 的可选值。回调函数通常只有一个 `switch`，`case` 体直接读写 `CommBuffer`，这就是整个攻击面。

失败分支：找不到任何 `Register` 调用 → 该驱动可能只注册 `EFI_SMM_SX_DISPATCH2`（睡眠状态）或纯 `SMM_CHILD`，触发条件不是 SMI，换思路。

### 4. 参数校验缺口：comm buffer 与 CopyMem 长度

核心矛盾很固定：SMM 不能直接信任 OS 传进来的指针，所以 EDK2 要求先 `SmmIsBufferOutsideSmmValid`（防指针指回 SMRAM、防整数溢出），再 `SmmCopyMemToSmram` 把数据拷进 SMRAM 的局部 buffer。这两步只保证“源合法”，**不保证“目的够大”**——长度参数仍然来自 OS。

```
typedef struct { UINT64 Dst; UINT64 Src; UINT32 Len; } ARG;
ARG   *A   = (ARG *)CommBuffer->Data;          /* 已通过 SmmIsBufferOutsideSmmValid */
UINT8  Tmp[0x40];                              /* SMRAM 内栈上小 buffer */
/* 只判了 *CommBufferSize >= sizeof(ARG)，没判 A->Len <= sizeof(Tmp) */
CopyMem(Tmp, (VOID *)(UINTN)A->Src, A->Len);   /* Len 由 OS 控制 → 覆盖返回地址 */
```

同族缺口还有三种：拷回时用 `SmmCopyMemFromSmram` 把 SMRAM 内部数据写回 OS buffer，若 OS 侧 buffer 已释放/被换页，就是 TOCTOU；`EFI_SMM_COMMUNICATE_HEADER.MessageLength` 只校验上界不校验下界，handler 按 `Data` 解析时越界读；以及 handler 在检查前就解引用 `CommBuffer`，而该指针在 SMM 里访问非 SMRAM 内存会触发 SMM 违规。

OS 侧构造一次调用：填 `HeaderGuid`、`MessageLength`、`Data`，`Data` 里放 `ARG`，`Len` 填到覆盖返回地址的精确值；SMM 内栈布局通常紧跟 `Tmp` 的就是保存的 `RBX/RSI/RDI` 与返回地址，栈溢出直接 ROP 到 SMM 内的 gadget。

失败分支：覆盖后 handler 正常返回但没跳转 → 栈有 canary 或编译器把 `Tmp` 放在低位，改用 `Len` 只覆盖到 `SmiHandler` 的局部指针再二次写。

### 5. SMM 原语：从全物理读写到内核提权

SMM 里段寄存器被重载成 base 0、limit 4GB 的 flat 描述符，handler 若暴露出“按物理地址读/写”的 case，OS 就拿到了绕过页表与 `CR0.WP` 的任意物理内存读写。落地时先要把内核虚拟地址翻译成物理地址：`/proc/kallsyms` 拿符号虚拟地址，再按 `page_offset_base`/页表遍历换算出物理帧；简化模拟器常常把内核直映，连换算都省了。

```
/* OS 侧：借 SMM 当"物理内存读写器" */
UINT64 phys_sct = virt_to_phys((UINT64)sys_call_table);  /* 或从 kallsyms 逆推 */
for (int i = 0; i < 0x400; i++) smi_read(phys_sct + i*8, &ent);   /* 先读出来定位 */
smi_write(phys_sct + 8*__NR_read, (UINT64)phys_of_payload);       /* 换掉一个系统调用 */
```

首选目标是 `sys_call_table` 的一项（换成自己的 Ring 0 payload）、`modprobe_path`/`core_pattern`（写字符串即可，无需可执行页），或者 `task_struct->cred` 的 `uid/gid` 全清零（最稳，不触发任何保护）。注意 SMEP/SMAP 只拦“Ring 0 执行/访问用户页”，所以要落到内核可执行的物理页，或者顺手改掉内核页表里对应 PTE 的 `NX` 位。改完返回 OS，触发一次 `read()`/`call_usermodehelper` 就能收 flag。

失败分支：写完内核立刻 panic → 目标页是只读的映射副本或代码页有 CRC 校验，改走 `cred` 或 `modprobe_path` 这类数据页。

### 6. 工具与检测：UEFITool、chipsec、QEMU

静态侧用 `UEFITool`/`UEFIExtract` 拆固件，`0x0A`/`0x0C`/`0x0D` 三类 FFS 是 SMM 驱动与 SMM Core 的家；动态侧用 `chipsec` 看保护有没有真开；运行环境用 QEMU 的 `q35` + `smm=on`，但它的 SMM 模拟是简化版，不能代替真机。

```
UEFIExtract firmware.bin                      # 拆出 firmware.bin.dump/ 与树状报告
chipsec_main -m common.smm                    # SMRAM 是否被正确覆盖并锁定
chipsec_main -m common.smm_lock               # SMRAMC.D_LCK / SMRR 是否生效
chipsec_main -m common.smm_code_chk           # MSR 0x4E0 的 SMM Code Access Check
chipsec_main -m common.bios_smi               # SMI_EN 里还有哪些源开着
```

QEMU 侧：`-machine q35,smm=on` 才会给 CPU 一个 SMM 模式，`-cpu` 需支持 `smm`；但 TCG 下 TSEG、SMRR 的语义都不完整，`SMI_EN` 也不真实存在于模拟的南桥里。CTF 更常见的做法是写一个自定义设备，把 `out 0xB2` 变成设备回调，用 `-device` 挂上去——此时“handler”就是 QEMU 里的 C 函数，直接 GDB 断在回调上比研究 SMRAM 快得多。

失败分支：`chipsec_main` 报 `SMART`/驱动加载失败 → 容器缺内核模块或 `MSR` 被过滤，改用静态分析加 QEMU 复现。

## 攻击链与解题流程

### Step 1 提取固件、定位 SMM 驱动

**目的**：把镜像拆成可反汇编的 PE，确认里面确实有 SMM 驱动和 SwSMI 注册点。

**命令**：

    file firmware.bin && binwalk firmware.bin
    UEFIExtract firmware.bin            # 产出 firmware.bin.dump/
    grep -ril "SmmSwDispatch" firmware.bin.dump/ 2>/dev/null

**失败分支**：`UEFIExtract` 报无文件系统 → 镜像是压缩/加密的，先解压或换 `uefi-firmware-parser`，再不行回静态提取文章。

### Step 2 反汇编 handler、枚举分发键

**目的**：把 `SwSmiInputValue` 常量与 `switch` 的 `case` 一一对上，找出可疑的参数拷贝。

**命令**：

    analyzeHeadless /tmp/gh proj1 -import smm_drv.efi   # 生成工程后开 GUI 反编译
    # GUI 里按 GUID 交叉引用 → Register 调用 → 常量参数 → 回调 → switch

**失败分支**：GUID 常量被拆成两半或存在 `.data` 里 → 手工按 16 字节序列搜配对，或在 GUI 里把它标成结构体再交叉引用。

### Step 3 在 OS 内确认触发通道

**目的**：确认 `out 0xB2` 能真的进 SMM，并且 `APMC_EN` 是开的。

**命令**：

    grep -i smi /proc/interrupts; dmesg | grep -i -E "smm|smram|tseg"
    chipsec_main -m common.bios_smi

**失败分支**：`iopl(3)` 返回 `EPERM` → 需要题目的内核模块或 `cap_sys_rawio`，改用 ACPI 路径（直接写 DSDT 里的 `APMC` 操作区）触发。

### Step 4 构造通信包、打崩溃点

**目的**：先用超长 `Len` 打崩一次，确认偏移，再精确覆盖返回地址。

**命令**：

    gcc -O0 -o poc poc.c && ./poc 0x42 0x200   # 长度 > 0x40
    dmesg -w   # 或看 QEMU 的 -d int,cpu_reset 日志

**失败分支**：长度加大后系统无反应 → 拷贝前有 `Len` 上限检查，改打越界读或 TOCTOU。

### Step 5 SMM 原语落地、回内核收尾

**目的**：把 SMM 的读写变成内核提权，拿到 flag 后恢复现场避免 panic。

**命令**：

    ./smm_rw read  0x1000000 0x1000        # 例：从物理 0x1000000 读一页
    ./smm_rw write 0x1a2b3c00 0x0badf00d   # 例：把系统调用表某项换成 payload 物理地址
    cat /root/flag

**失败分支**：写内核即 panic → 目标是只读代码页，改 `cred`/`modprobe_path` 或先清 PTE 的 `RO` 位。

## 常见变体与绕过

- **SwSmi 值只有 8 位且独占**：`EFI_SMM_SW_REGISTER_CONTEXT.SwSmiInputValue` 是 `UINTN`，但 ICH 只支持 `0x00`–`0xFF`，且每个值只能有一个注册者；`Register` 返回 `EFI_ACCESS_DENIED` 就说明该值被占，换相邻值试。
- **走 `EFI_SMM_COMMUNICATION_PROTOCOL`**：不分发键，靠 `EFI_SMM_COMMUNICATE_HEADER` 的 16 字节 GUID + `MessageLength` 匹配 handler；GUID 从固件里搜出来直接复用，比猜 SwSmi 值更可靠。
- **ACPI 触发的 SMI**：DSDT 里 `OperationRegion(APMC, SystemIO, 0xB2, 1)` 加 `Store` 就是 SwSMI，而 `SLP_TYP`/`TCO` 走的是睡眠与看门狗路径，触发后 handler 相同但参数从 ACPI 状态取。
- **SMBASE relocation**：SMRAM 未锁时改 save state 的 SMBASE 字段（map 偏移 `0x7EF8`），下次 SMI 在攻击者页上执行；需要 OS 能写那块物理内存，通常得先有 SMM 原语，所以是“二阶”利用。
- **只给 SMM 读、不给写**：用读原语 dump 内核镜像，在离线环境里算出 KASLR 基址与符号偏移，再用另一个有写缺口的 case 落地。
- **简化模拟器**：`out 0xB2` 被做成设备回调时，SMRAM 保护全不存在，直接从 QEMU 设备函数的参数校验找溢出即可，不必背真实 SMM 的物理布局。

## 工具与脚本模板

第一段：UEFITool 提取 SMM 驱动。`UEFIExtract firmware.bin` 会在同目录生成 `firmware.bin.dump/`，里面每个 FFS 一个 `.ffs`、每个 section 一个 `.bin`，树状报告在 `firmware.bin.report.txt`。按报告里 `Type: SMM`（`0x0A`）或 `SMM_CORE`（`0x0D`）筛出文件，再取其中的 `PE32` section 喂给 Ghidra。它只需要一个镜像路径参数，默认就把所有可解析对象导出到 `firmware.bin.dump/`。

    UEFIExtract firmware.bin
    grep -n -E "Type: (SMM|SMM_CORE|SMM_DXE)" firmware.bin.report.txt
    # 也可以用 UEFITool 图形界面 File → Search → GUID 找 SmmSwDispatch2 的 GUID

第二段：chipsec 看保护位。`chipsec_main -m common.smm` 检查 SMRAM 是否被正确覆盖并锁定；`common.smm_lock` 看 `SMRAMC.D_LCK` 与 SMRR；`common.smm_code_chk` 读 `MSR 0x4E0`；`common.bios_smi` 列 `SMI_EN` 里开放的源。`-m` 可以重复给多个模块名，一次跑完。

    chipsec_main -m common.smm -m common.smm_lock -m common.smm_code_chk
    chipsec_main -m common.bios_smi
    chipsec_util pci read 0 0x1F 0 0x9D 1    # 直接读 SMRAMC 的 D_LCK/D_OPEN

第三段：QEMU 复现环境。`q35` 提供 SMM 支持，`smm=on` 打开它，`-bios` 指定固件；配合 `-s -S` 可以 GDB 连上去，在 SMI 入口下断。真机上 `SMI_EN` 与 `SMRAMC` 都在南桥 PCI 配置空间里，QEMU 只模拟了其中一部分，测不出的行为要标注“未验证”。

    qemu-system-x86_64 -machine q35,smm=on -m 2G -bios OVMF.fd \
        -drive file=rootfs.img,format=raw -nographic -s -S

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `out 0x80` 当通用 SMI 触发 | 系统毫无反应，`/proc/interrupts` 的 SMI 计数不变 | `0x80` 是 POST 端口，只有芯片组开 port-80 SMI 捕获才进 SMM；主通道是 `0xB2` 且 `AL` 才是分发键 |
| 以为 SMBASE 是 MSR | 在 `MSR` 列表里找不到，`rdmsr` 无从下手 | SMBASE 是 state save map 偏移 `0x7EF8` 的字段，`RSM` 时重载；改它需要能写那段物理内存 |
| 从 OS 直接读 `0xA0000`/TSEG | 读到全 `0xFF`，或触发 `#GP` 直接崩 | SMRAM 被 `D_LCK` 锁死并可能开了 SMM Code Access Check，必须先经过 handler |
| 用 `/dev/mem` 映射 SMRAM | `mmap` 成功但内容全 `0xFF` | 内存控制器层面把 TSEG 摘掉了，`/dev/mem` 拿不到；不要在这条路上调试 |
| `SwSmiInputValue` 重复注册 | `Register` 返回 `EFI_ACCESS_DENIED` 或 `EFI_ALREADY_STARTED` | 每个 SwSmi 值只能有一个 handler，且只支持 `0x00`–`0xFF`，换值或先 `UnRegister` |
| 只改 OS 侧 comm buffer 就以为生效 | 利用无效果，handler 读到的还是旧值 | 数据要先 `SmmCopyMemToSmram` 拷进 SMRAM，改完再 `SmmCopyMemFromSmram` 拷回，单改一边无效 |

## 进阶方向

- **SMM callout**：SMM 里调用 OS 的 Runtime Service（`SetVariable`、`GetTime`），指针交给 OS 后由 OS 决定返回内容，是 SMM → OS 的经典逃逸面。
- **SMRR 与 TSEG 的差异**：SMRR（`SMRR_PHYSBASE`/`SMRR_PHYSMASK` MSR）是另一层保护，`D_LCK` 只管 `SMRAMC`，两者是否同时生效决定能不能从 OS 侧探测 SMRAM。
- **SMM Code Access Check 细节**：`MSR_SMM_FEATURE_CONTROL`（`0x4E0`）与 `MSR_SMM_MCA_CAP`（`0x17D`）的配合，以及不同微架构上的可用性差异。
- **从 SMM 打固件持久化**：拿到 SMM 后可改 SPI 保护的 `BIOSWE`/`BLE`，进而刷写固件实现持久化，这是真实攻击链的收尾。
- **STM 与虚拟化**：SMI Transfer Monitor 把 SMM 也纳入虚拟化监控，研究它与 hypervisor 的交互可以构造更底层的隔离绕过。

## 参考来源

1. **UEFI 规范**（SMM 相关章节：SMI 处理、SMM 通信、SMRAM）
   https://uefi.org/specifications（访问于 2026-12-10）
2. **Intel 软件开发手册 Vol.3C 第 34 章**（SMI、SMRAM、SMBASE、state save map）
   https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html（访问于 2026-12-10）
3. **EDK2 仓库**（`SmmSwDispatch2.h`、`SmmMemLib`、SMM Core）
   https://github.com/tianocore/edk2（访问于 2026-12-10）
4. **chipsec**（`common.smm`、`common.smm_lock`、`common.smm_code_chk` 检查模块）
   https://github.com/chipsec/chipsec（访问于 2026-12-10）
5. **UEFITool**（固件镜像解析与 FFS 提取）
   https://github.com/LongSoft/UEFITool（访问于 2026-12-10）
6. **Google Project Zero 博客**（固件与 SMM 安全研究）
   https://googleprojectzero.blogspot.com/（访问于 2026-12-10）
