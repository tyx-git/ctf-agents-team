---
title: "CTF Pwn - 机密计算 TDX/SEV：客户机到 VMM 的攻击面"
categories: ["pwn"]
topics:
  - "TDX 的 TDCS/SEAMCALL 与 TDG.VP.VMCALL 接口"
  - "SEV-SNP 的 VMSA 加密、RMP 与 #VC 异常"
  - "共享页 vs 私有页：GPA 与 bounce buffer 的语义"
  - "设备直通与 MMIO 模拟中的注入点"
  - "侧信道与拒绝服务面：页错误、指令模拟"
signals:
  - "dmesg 含 'SEV-ES' / 'SEV-SNP' / 'TDX guest' 或 /dev/tdx_guest"
  - "题目要求从 guest 打 host，且 CPUID 0x21 存在"
  - "二进制里出现 vmcall/vmmcall 指令或 #VC 处理函数"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 机密计算 TDX/SEV：客户机到 VMM 的攻击面

> **适用版本**：Linux 6.x 的 TDX/SEV 客户机路径（arch/x86/coco/tdx、arch/x86/kernel/sev），TDX module 1.0–1.5，SEV-SNP 固件 1.51 以上。
>
> **最后更新**：2026-12-10
>
> **覆盖**：TDX 的 TDG 叶与 TDVMCALL 约定、SEV-SNP 的 GHCB/VMSA/RMP、共享页语义、MMIO 与 IO 模拟注入点、侧信道与拒绝服务面。
>
> **参考**：Intel TDX 规范、AMD SEV-SNP 与 GHCB 规范、Linux 内核实现、Intel SDM 的 VMX exit reason 编号。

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

机密计算题的信号很硬：题目说"从 guest 打 host"，但 guest 里没有任何真正的特权指令可用——所有敏感操作都被换成一条上行调用（TDX 的 TDVMCALL、SEV 的 VMGEXIT），由 VMM 代劳。Triage 先确认**后端与协议版本**，再看 guest 侧对共享页、返回码、模拟指令的处理方式。

- dmesg：TDX 客户机打印 "tdx: Guest detected"；SEV 侧出现 "SEV-ES"、"SEV-SNP" 字样，一条 `dmesg | grep -iE 'tdx|sev'` 就能定性。
- 设备节点：/dev/tdx_guest（TDREPORT 驱动）、/dev/sev-guest（SNP 消息驱动）存在，说明题目刻意留了客户机消息面。
- CPUID：Intel 侧 `cpuid 0x21` 返回以 "IntelTDX" 开头的标识；AMD 侧 `cpuid 0x8000001F` 的 EAX bit1=SEV，EBX[5:0]=C-bit 位置。
- MSR：`rdmsr 0xc0010131` 低三位分别对应 SEV / SEV-ES / SEV-SNP；`0xc0010130` 存 GHCB 页的 GPA，是 #VC 走查的起点。
- 指令特征：`vmcall`(0F 01 C1) / `vmmcall`(0F 01 D9) 出现在代码段，或 IDT 里装了 vector 20（#VE）/ 29（#VC）的处理函数。
- 自研 VMM 线索：源码或符号里出现 SEAMCALL 封装（seamcall、TDH.*）或 KVM 的 KVM_X86_SET_* ioctl。
- 页转换函数：cc_mkdec、set_memory_decrypted（TDX）、snp_set_page_shared、psc_desc（SNP），出现即说明有共享页交互。
- 侧信道口味：题目只要求"读出 1 bit"或"证明能观测访问模式"，基本落在共享页与页错误时序上。
- 启动参数：模块黑名单里的 tdx_guest、内核命令行里的 mem_encrypt=on，能反推题目是否真在跑机密计算。
- 镜像特征：vmlinux 里有 tdx_guest、sev_guest 驱动，或 /sys/kernel/config/tsm 目录存在。
- QEMU 参数：`-machine confidentiality=tdx`、`-object sev-snp-guest` 是出题最常用的两种写法。
- 日志级别：加上 ignore_loglevel 再看 dmesg，能抓到被默认过滤掉的 #VE/#VC 统计。
- 版本号：内核 module 报的 major.minor.update 串（如 1.5.08）决定用哪套 TDCS 字段，老版本没有 TDG.VM.RD/WR。

```
dmesg | grep -iE 'tdx|sev'
cpuid -1 -l 0x21 ; cpuid -1 -l 0x8000001f
rdmsr 0xc0010131 ; ls -l /dev/tdx_guest /dev/sev-guest
```

判据：三条里任一条命中，就按下一节的接口表选路线——Intel 走 TDG/TDVMCALL，AMD 走 GHCB MSR 协议；两条都命中说明题目做了跨厂商封装，先分辨哪个信号是 VMM 伪造的。

## 核心知识点

六个小节按"接口 → 状态 → 语义 → 注入点 → 侧信道 → 协商"排。每节尽量给出可验证的叶号、MSR、结构偏移，方便在题目的二进制里直接对照。

### 1. TDX 的 TDG 叶与 TDVMCALL 约定

TDCALL 是 guest 唯一的上行入口，功能叶编号本身就是"调用号"。逆向自研 VMM 时，这张表与宿主侧 SEAMCALL 名一一对应。

- 功能叶：TDG.VP.VMCALL=0、TDG.VP.INFO=1、TDG.MR.RTMR.EXTEND=2、TDG.VP.VEINFO.GET=3、TDG.MR.REPORT=4、TDG.MEM.PAGE.ACCEPT=6、TDG.VM.RD=7、TDG.VM.WR=8。
- TDCS 是 TD 作用域的控制结构，guest 用 TDG.VM.RD/WR 按字段 ID 读写：TDCS_TD_CTLS=0x1110000300000017、TDCS_CONFIG_FLAGS=0x1110000300000016、TDCS_QUOTE_MAX_SIZE=0x9010000200000007。
- TDVMCALL 的寄存器约定（易错密度最高）：

```
R10 = 0         ; 调用类别 TDX_HYPERCALL_STANDARD
R11 = 子功能号   ; 不是类别，也不是掩码
R12..R15 = 参数
返回 R10：0=SUCCESS 1=RETRY 0x8000000000000000=INVALID_OPERAND
```

- 子功能号对应 VMM 的动作：0x10001 MAP_GPA、0x10002 GET_QUOTE、0x10003 REPORT_FATAL_ERROR、0x10004 SETUP_EVENT_NOTIFY_INTERRUPT；指令模拟类直接复用 VMX exit reason 原值：CPUID=10、HLT=12、IO_INSTRUCTION=30、MSR_READ=31、MSR_WRITE=32、EPT_VIOLATION=48。
- 宿主侧对应 SEAMCALL：TDH.MNG.INIT/CREATE、TDH.MEM.PAGE.ADD/AUG、TDH.MEM.SEPT.ADD、TDH.MR.EXTEND/FINALIZE、TDH.VP.CREATE/ENTER/RD/WR。
- TDCALL 返回码在 RAX 高 32 位（0xc0000100=INVALID_OPERAND、0x80000200=OPERAND_BUSY），#VE 的退出信息由 TDG.VP.VEINFO.GET 取：exit_reason=RCX、exit_qual=RDX、gla=R8、gpa=R9。
- 版本线索：module 版本串是 "major.minor.update"（如 1.5.08）；1.5 起有 TDCS 元数据面与 configfs-tsm，`dmesg | grep -i tdx` 出现 "Guest detected" 且 TDG.VP.INFO 返回 GPA 宽度（RCX[5:0]）与 TD 属性。

### 2. SEV-SNP：VMSA 加密、RMP 与 #VC

SEV 三档的差别在"哪些状态加密"：SEV 只加密内存，SEV-ES 起把所有寄存器状态搬进加密的 VMSA，SNP 再加 RMP 与 VMPL 权限。

- 判定：MSR 0xC0010131 低三位 = SEV / SEV-ES / SEV-SNP；C-bit 位置取自 CPUID 0x8000001F 的 EBX[5:0]，guest 用它区分私密地址与共享地址。
- VMSA 是 1648 字节（0x670）的加密结构，RIP/RSP/CR3/EFER/CPL/VMPL 全在里面，VMCB 的 save area 只剩 host 状态；VMM 想改 guest 只能改 VMSA，且会被完整性度量发现。
- RMP 每 4KB 一个 16 字节条目，记录 ASID、GPA、validated、immutable；guest 用 PVALIDATE 把页置 validated，VMPL0 用 RMPADJUST 调整 VMPL 权限，VMPL0 权限最高。
- #VC 是 vector 29，硬件把退出信息写进 VMCB 控制区（ghcb_gpa@+0xA0、vmsa_pa@+0x108），guest 的 #VC handler 读 MSR 0xC0010130 指向的 4KB GHCB 页。
- GHCB 偏移顺一遍：sw_exit_code@0x390、sw_exit_info_1@0x398、sw_exit_info_2@0x3A0、sw_scratch@0x3A8、xcr0@0x3E8、valid_bitmap@0x3F0、shared_buffer@0x800。
- valid_bitmap 是 16 字节位图，bit 号 = 字段偏移除以 8；sw_scratch 是 bit117、exit_info_2 是 bit116，不看它就可能在读"本次退出无效"的垃圾。
- 与 TDX 对照：#VE(20) 是 TDX 的可恢复虚拟化异常，#VC(29) 是 SEV 的；#VC handler 的活是把 GHCB 里的退出信息翻译成驱动能懂的错误码。
- SNP 另有 #HV 做 VMM 到 guest 的事件通知（如 AP 创建完成），Linux 默认不装处理程序，题目若触发它就是注入点。
- VMSA 保护：SNP 打开 VMSA_REG_PROT 后，VMM 再想改 guest 状态只能靠异常注入，题目常拿它当"只读"约束。
- 页状态与 RMP：VMM 改 VMPL 或 validated 位必须走 RMPADJUST 与 PSC，guest 看不到修改，只能靠 #VC 的错误码推断。
- 错误码：GHCB 的 sw_exit_code 高 16 位是退出码、低 16 位是错误码，SNP 还要求 guest 用 sev_es_terminate 上报未实现特性。
- 无 GHCB 页时走 MSR 协议：GHCB_MSR_INFO(v)=v&0xfff，注册 GHCB GPA 用 0x012/0x013，HV 特性 0x080/0x081（SNP=bit0、多 VMPL=bit5）。
- PSC（页状态变更）走 0x014/0x015 的 MSR 形式或 VMGEXIT 描述符，op 1=private、2=shared，guest 必须自己发起并在失败时 terminate。
- 客户机消息面：/dev/sev-guest 的 SNP_GET_REPORT、SNP_GET_DERIVED_KEY，请求体用 VMPCK 加密，VMM 只能转发、丢弃或重放。
- 判据：vmlinux 有 sev_es_*、snp_* 符号，或 dmesg 有 "SEV-SNP" 能力协商行。

### 3. 共享页 vs 私有页：GPA 与 bounce buffer 的语义

这一节是整类题的核心：guest 与 VMM 之间唯一"两边都能读写"的内存就是共享页，所有注入最终都落到这里。

- TDX 用 GPA 的最高有效位当共享位（位宽 = TDG.VP.INFO 返回的 gpa_width-1）；SEV 用 C-bit。同一个物理页是"私有"还是"VMM 可读"，只取决于这一位。
- 语义不对称：private 映射访问 shared 页 = 可恢复 #VE，guest 自己 MapGPA 转换；shared 映射访问 private 页 = guest shutdown。
- 转换义务也不对称：private→shared 由 guest 负责 flush TLB；shared→private 由 VMM 负责 flush。题目把这两步写反，就是白送的逻辑洞。
- bounce buffer 流程：guest 把参数拷进共享页（TDX 用 cc_mkdec 算共享 GPA），发 TDVMCALL 或 VMGEXIT，VMM 读写后 guest 再拷回；"拷回"之后每个字段都必须重新校验。
- 典型注入：共享页里的 length 被 VMM 放大，guest 按旧 length 拷回就是越界；或 guest 校验了 size，却用 VMM 改过的指针去访问。
- MapGPA 的 RETRY 是第二个注入点：失败时 R11=失败 GPA，Linux 注释明说 "R11 comes from the untrusted VMM"，必须校验它在 [start,end) 内且 start 真的前进，否则重试 3 次后 panic。
- 分配侧对称：TDX 用 TDG.MEM.PAGE.ACCEPT 把页交给 TD，SEV 用 PVALIDATE 把页置 validated，两者都假设页在转换前从未被 VMM 碰过。
- 判据补充：看 dmesg 在 "Guest detected" 之后有没有共享转换或 SEPT 告警，那通常就是题目埋的注入点。
- 共享页布局：TDX 的 shared_buffer 只有 2032 字节，超长请求先回 RETRY 让 guest 分块，分块边界是差一错误的温床。
- 转换方向：private→shared 是 guest 的显式动作，shared→private 只有 VMM 能做；guest 把函数指针留在共享页就是自找 #VE。
- 判据：用 crash 看页表里 cc_mkdec 生成的共享映射，确认哪些页真被标记为 shared。
- 判据：搜 "untrusted VMM"、"sanity check" 注释看有没有校验，再搜 memcpy_from_shared 之类封装确认拷回路径。

### 4. 设备直通与 MMIO 模拟的注入点

TDX 不做 MMIO 直通，所有设备寄存器访问都要 guest 自己解码后转给 VMM，这里能塞进最多"重新解释"。

- MMIO 走两段式：#VE(exit_reason=48) 进来后 guest 用 copy_from_kernel_nofault 从 RIP 取指，自己 insn_decode_mmio 解码，再发 TDVMCALL(48, size, EPT_READ/WRITE, addr)，读回值在 R11。
- 约束：访问不能跨页、只支持 in-kernel MMIO；跨页或用户态访问的兜底路径就是第一个注入点（返回全 1 还是投 #GP 由 guest 决定）。
- 宽度陷阱：写宽度由 R12 传给 VMM，读回值只占 R11 的低 32 位；VMM 把 8 字节访问按 4 字节回，寄存器高位就保留旧值。
- IO 端口模拟：exit_qual bit3=IN、bits[2:0]=size-1、bit4=string、port=exit_qual>>16；VMM 与 guest 对同一 exit_qual 解码不一致，就会出现"写进去的和读出来的不是一个东西"。
- 设备直通（VFIO）：BAR 映射进 guest 后 DMA 仍由 host IOMMU 管，但 guest 写的描述符位于共享内存，host 侧驱动若信描述符里的长度，就是 guest→host 的任意读写。
- MSR 模拟：TDVMCALL(31/32) 把 MSR 号与值交给 VMM，VMM 可返回任意值；guest 若把读回的 MSR 当可信特性位，就会被引导到错误分支。
- 用户态 MMIO 不走 #VE 而是 #PF，题目若给用户态驱动，注入点在页错误处理而不是 MMIO 解码。
- 直通设备的 MSI-X table 与 BAR 都落在共享页，校验 region 边界是找越界的捷径。
- 解码器盲区：insn_decode_mmio 对 VEX/EVEX 前缀支持有限，题目给特殊编码就是绕过宽度校验的路子。
- 中断注入：VMM 用虚拟中断（APICv）打断 guest 的 MMIO 序列，能制造"读一半被打断"的 TOCTOU。
- 判据：二进制里 mmio_read/mmio_write 的 switch、或 vfio region 映射表，配 `grep -n insn_decode_mmio` 定位解码点。

### 5. 侧信道与拒绝服务面

机密计算保证机密性，但不保证可用性：VMM 能看到每一次退出，也能选择"不返回"。CTF 里这部分常以"只要求打崩"或"只要求泄 1 bit"的形式出现。

- 页错误侧信道：每次 #VE 的 exit_qual、GLA 都在 VMM 眼里，guest 访问了哪些页、多大、什么顺序，等于把控制流图泄给 VMM。
- 指令模拟粒度：VMM 决定"哪些指令被模拟"，也就决定 guest 的时序；RDRAND/RDTSC 的返回值与延迟都能拿来做 covert channel（TDX 里 TSC 是唯一可靠时钟）。
- DoS 1：SEPT #VE。Linux 要求 VMM 打开 TD 属性 TDX_TD_ATTR_SEPT_VE_DISABLE，否则 tdx_panic("TD misconfiguration: SEPT #VE has to be disabled")，恶意 VMM 能稳定打崩客户机。
- DoS 2：#VE 嵌套。VEINFO_GET 必须在 handler 最前面调用，handler 里再触发 #VE 会直接升级成 #DF。
- DoS 3：MapGPA 永远返回 RETRY 且 start 不前进，guest 的 retry 预算（3 次）耗尽后 panic。
- DoS 4：GHCB 页被 VMM 改成不可访问或重新加密，guest 一取 GHCB 就 #PF，而 #VC handler 已经无法再上报。
- DoS 5：把 #VE 打成风暴，handler 里只要有内存分配或日志输出就是放大点。
- 侧信道接收端：VMM 用 #VE 的时间戳序列还原访存模式，跨 vCPU 聚合能拼出更完整的控制流图。
- 时序对比：同一段代码在 TDX 与普通 VMX 下的 #VE 开销差一个量级，perf 就能测出来。
- 防御视角：把共享页字段 one-copy 到私有内存再校验，是 guest 侧唯一可靠的缓解。
- 判据：dmesg 里的 tdx_panic 文案，或复现时 guest 直接 shutdown 而不是从 #VE 恢复。

### 6. 客户机侧的协议协商与检测

利用前先确认"哪些值来自 VMM、哪些是硬件签名的"，协商面本身就是一类注入点。

- GHCB 版本协商：SEV-ES 起 guest 必须用 GHCB MSR 0x002/0x001 报 min/max 版本，VMM 回 0x001；版本 <2 时没有 HV 特性面，SNP 客户机直接终止。
- SNP 特性位：VMM 报的 MSR_AMD64_SEV 里若有 guest 未实现的特性位（VTOM、REFLECT_VC、RESTRICTED_INJ 等），guest 必须 sev_es_terminate(SEV_TERM_SET_GEN, GHCB_SNP_UNSUPPORTED)，否则行为未定义。
- CPUID 表页：SNP 客户机的 CPUID 结果来自 CC blob 指向的表页（cc_blob_sev_info），VMM 伪造 CPUID 会被表页校验打回。
- TDX 侧：CPUID 只有 0x40000000–0x4FFFFFFF 透传给 VMM，其余全零；TD 判定靠 0x21 叶加 "IntelTDX" 标识，识别错就会把模拟值当真实特性。
- TDREPORT：TDG.MR.REPORT（叶 4）填 1024 字节 TDREPORT，REPORTDATA 64 字节由 guest 提供；/dev/tdx_guest 把物理地址交给 module，新版走 configfs-tsm。
- 协商失败通常表现为 terminate 而不是 panic：SEV 侧 sev_es_terminate 会让 guest 停在 HLT 循环，题目"卡死"多半是这个。
- SEPT #VE 关闭时 VEINFO_GET 不可用，#VE handler 必须先按 exit_reason 分支，再决定要不要读 ve_info。
- 取证点：attestation 验证方必须检查 report 的新鲜性，VMM 可以重放旧的 TDREPORT 或 SNP REPORT。
- 报告内容：TDREPORT 的 TEE_TCB_INFO 与 REPORTDATA 的哈希是验证重点，题目要求"伪造报告"通常只改 REPORTDATA。
- 判据：/sys/kernel/config/tsm/report 目录存在说明走 configfs-tsm，否则是老内核的 /dev/tdx_guest 路径。
- 判据：dmesg 的能力协商行，或 /sys 下 tsm 的 report 节点是否可读。

## 攻击链与解题流程

默认前提：guest 里已有代码执行（题目给的驱动或用户态程序），VMM 是恶意或被策反的一方。五步从取证走到可复现的越权或泄密。

### Step 1：确认后端与协议版本

**目的**：分清 TDX 还是 SEV-SNP，决定接下来读哪套结构。
**命令**：`dmesg | grep -iE 'tdx|sev' ; cpuid -1 -l 0x21 ; rdmsr 0xc0010131`
**失败分支**：dmesg 空白且 CPUID 0x21 不存在 → 题目可能只是普通 VMX 题，回头查 vmcall 的 handler 是不是自研 VMM。
补：确认版本后先在驱动里定位协议结构（ghcb 或 td_vmcall），分清题目用 4KB GHCB 页还是 MSR 协议。
记录：把 module 版本、GHCB 版本、CPUID 结果写进笔记，后面每一步都要用它排除错误假设。

### Step 2：定位 guest 与 VMM 的消息面

**目的**：列出 guest 发出的每一次上行调用及其参数来源。
**命令**：`objdump -d vmlinux | grep -nE 'vmcall|vmmcall|tdcall' ; bpftrace -e 'kprobe:tdx_hcall_* {printf("%s %lx %lx\n", probefunc, arg0, arg1)}'`
**失败分支**：没有 kprobe 命中 → 内核没编 TDX/SEV 支持，改在 QEMU 侧加 `-trace` 或给 SEAMCALL 入口下断点。
补：按子功能号归类调用序列，标出哪些参数来自共享页。
记录：为每个子功能号建一张表，标出 guest 侧对应的结构体与偏移。

### Step 3：找 guest 侧未校验的 VMM 返回值

**目的**：锁定"guest 信任 VMM 输出"的具体字段。
**命令**：`grep -rn "untrusted VMM" arch/x86/ ; grep -rn "sanity" arch/x86/coco arch/x86/kernel/sev.c`
**失败分支**：注释与校验都在 → 换目标：看共享页拷回后的二次校验、MMIO 解码宽度、retry 计数。
补：把候选字段列成表（长度、指针、GPA、字符串），逐个对应到可达的 VMM 可控输入。
记录：给每个候选字段写一行"VMM 可控 + 缺失校验 + 影响"，按影响排序。

### Step 4：构造注入并测量影响

**目的**：验证某个字段能否把 guest 的私有数据变成 VMM 可读。
**命令**：`gdb --args qemu-system-x86_64 -machine confidentiality=tdx -m 2G`，在 TDVMCALL/SEAMCALL 处理处改 R11 或 R12。
**失败分支**：改完 guest 直接 shutdown → 触发的是 shared→private 违规，退回 private→shared 方向重试。
补：优先试 MapGPA 的失败 GPA 与 GET_QUOTE 的共享缓冲长度，这两处最常缺校验。
记录：失败的注入要连返回码一起记，0x8000000000000000 与 2 指向不同校验。

### Step 5：升级到越权或泄密

**目的**：把"能改一个字段"变成读 guest 私密内存或宿主侧代码执行。
**命令**：`dmesg -w` 盯 tdx_panic / sev_es_terminate，同时用 QEMU monitor 的 `info registers` 对照 RIP。
**失败分支**：只拿到 DoS → 记为拒绝服务面，改走侧信道，用页错误计数编码 1 bit。
补：若 VMM 侧有设备直通，改用描述符长度注入，路径更短。
记录：把 DoS 与越权分成两条结论，别把"打崩"当成拿到 flag。

## 常见变体与绕过

- TDX 1.0 vs 1.5：1.5 增加 TDG.VM.RD/WR 的 TDCS 面与 configfs-tsm，老版本只有 /dev/tdx_guest；题目给的 ioctl 集合能直接区分。
- SEV / SEV-ES / SEV-SNP 三档：SEV 不加密寄存器，SEV-ES 起 VMSA 加密，SNP 才有 RMP 与 VMPL；有 #VC handler 但没 RMP 操作，多半是 SEV-ES。
- VMPL0 vs SVSM：有 SVSM 时 #VC 由 SVSM 代劳，CAA 页必须在共享内存且页对齐，CAA 校验缺失就是新注入点。
- 共享页实现：TDX 用 GPA 最高位，SNP 用 C-bit 加 PSC；认错位就会把私有页当共享页写。
- 纯模拟设备 vs VFIO 直通：前者所有 MMIO 过 VMM，注入点在解码宽度；后者注入点在描述符与 DMA 长度。
- 内核版本：老内核的 #VE handler 信任 ve_instr_len（它对 EPT violation 无定义），新内核改为自行解码，换内核就要换利用。
- 用户态 VMM、内核 KVM、自研模块：SEAMCALL 校验完整度递减，自研模块常缺参数对齐与范围检查。
- 跨厂商封装：题目同时报 TDX 与 SEV 信号时，先看 CPUID 0x21 与 MSR 0xC0010131 哪个是真的，另一个可能是 VMM 伪造的诱饵。

## 工具与脚本模板

一条命令对应一个取证点，按顺序跑能把"后端—消息面—注入点"串起来。

```
    - `cpuid`：读 0x21 与 0x8000001F，判 TDX/SEV 与 C-bit 位置
    - `dmesg`：抓 "tdx: Guest detected"、SEV-ES/SEV-SNP 字样
    - `lsmod`：确认 tdx_guest、sev_guest、ccp 模块的加载状态与版本
    - `rdmsr`/`wrmsr`：读 0xC0010131、0xC0010130 与 module 版本
    - `qemu-system-x86_64`：`-machine confidentiality=tdx`，`-trace` 抓 TDVMCALL
    - `gdb`：在 SEAMCALL/TDVMCALL 入口断下，改 R11/R12 做注入实验
    - `objdump`：定位 vmcall/vmmcall 与 #VE/#VC handler 的解码位置
    - `bpftrace`：kprobe 挂 tdx_hcall_*、sev_es_* 观察参数
    - `snpguest`：验证 SNP_GET_REPORT/SNP_GET_DERIVED_KEY 消息面
    - `tdx-guest`：读 TDREPORT 并做 attestation 校验
    - `perf stat`：统计 #VE/#VC 次数，做 DoS 与侧信道判据
    - `crash`/`drgn`：解析 td 结构、VMSA 与 GHCB 页内容
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 读 GHCB 字段得到随机值 | 没看 valid_bitmap，该字段本次退出无效 | 先按 bit=偏移/8 查位，再读 |
| #VC 里二次异常直接 #DF | handler 没第一时间取退出信息 | 入口先 VEINFO_GET/VMGEXIT，再解码 |
| 私有页被"莫名"共享出去 | 信了 MapGPA 的 RETRY 返回值 R11 | 校验 start<=R11<end 且 start 前进 |
| TDVMCALL 返回 0x8000000000000002 | 参数地址未按 4KB 对齐 | 按页对齐 GPA 与缓冲区 |
| CPUID 0x21 读不到 TDX 标识 | 只查了叶，没查子叶或值被 VMM 归零 | 用 cpuid_count(0x21,0,...) 比对 12 字节标识 |
| SEV guest 一取 GHCB 就 #PF | GHCB 页被改成加密或不可访问 | 查 PSC 状态与 0xC0010130 指向 |

- 用 `dmesg | grep -i tdx` 确认 "tdx: Guest detected"，再用状态 MSR 确认 SEV 档位，两者都无则不是机密计算题。
- 用 QEMU trace 或自建 VMM 打印每次 TDVMCALL 的 R10/R11 与返回码，确认注入真的到达 guest。
- 对每个共享页字段构造"VMM 改大长度"的用例，确认 guest 侧 size 有重新计算。
- 对每个 #VE/#VC 分支确认有 retry 上限与错误注入，否则它同时也是一个 DoS 面。

## 进阶方向

- TDX module 自身的 SEAMCALL 参数校验是宿主侧提权的研究热点，公开细节少，CTF 更可能给"模块行为异常"的题面。
- 侧信道：把私有页访问模式当 covert channel，用固定延迟差编码比特，配合页错误计数做接收端。
- 重放与回滚：VMM 回滚 GPA 映射和 PSC 状态，测 guest 是否假设单调性。
- 异常注入 TOCTOU：在 #VC handler 取 GHCB 前后改 guest 页表，制造"读到的和用的不是同一份"。
- 信任链：TDX 的 TDREPORT 与 SNP REPORT 都可被 VMM 丢弃或重放，验证方必须做新鲜性检查。
- configfs-tsm 取代 /dev/tdx_guest 后权限模型变化，谁可读 report 成为新的越权面。
- 多 VMPL 与 SVSM 场景下 #VC 代劳与 CAA 页校验，是 SNP 侧最容易被忽略的一层。
- 迁移与快照：VMM 迁移 TD 或 SNP guest 时重建 VMSA 与 RMP，是历史漏洞高发区，题目常把它简化成"状态机重放"。

## 参考来源

- Intel Trust Domain Extensions（TDX）架构规范，TDG 叶与 TDVMCALL 约定部分
- AMD SEV-SNP 规范，VMSA、RMP 与 VMPL 章节
- AMD GHCB 规范，MSR 协议、PSC 与 HV 特性协商
- Linux 内核 x86 实现：arch/x86/coco/tdx 与 arch/x86/kernel/sev.c
- Intel 64 与 IA-32 架构手册，VMX exit reason 编号表
- QEMU 的 TDX 与 SEV-SNP 支持文档及测试用例说明
