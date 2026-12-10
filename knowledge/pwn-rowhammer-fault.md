---
title: "CTF Pwn - Rowhammer 与 DRAM 故障注入：从位翻转到位翻转"
categories: ["pwn"]
topics:
  - "DRAM 行缓冲与激活攻击"
  - "位翻转到页表篡改"
  - "Thunderclap/TRRespass 类变体"
  - "CTF 里的模拟环境"
signals:
  - "题面提到内存翻转、物理地址、页表或 DRAM"
  - "给了自定义内存控制器或模拟器接口"
  - "要求把只读页改成可写或改 PTE"
  - "存在大页映射与非常高带宽的访存"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Rowhammer 与 DRAM 故障注入：从位翻转到位翻转

> **适用版本**：DDR3/DDR4 真实硬件（阈值需实测）、Linux 4.x–6.x（`/proc/self/pagemap` 的 PFN 可见性随内核与权限变化）、QEMU 6.0+（TCG 插件接口稳定）、glibc 2.31–2.39
> **最后更新**：2026-12-10
> **覆盖**：行缓冲与激活计数、刷新窗口与 TRR、位翻转对 PTE 与 cred 的语义破坏、PFN 定位与页表喷吐、Thunderclap/TRRespass/Half-Double/RowPress 的假设变更、QEMU 插件与自定义故障注入器、从翻一位到提权的完整链条
> **参考**：Rowhammer 原始论文（ISCA 2014）、Google Project Zero 的 rowhammer 文章、google/rowhammer-test 仓库、VUSEC 的 TRRespass 项目、JEDEC 标准入口、QEMU TCG 插件文档

**与既有文章的分工**：`pwn-side-channel.md` 讲的是不破坏内存、只靠时间与缓存泄露信息的侧信道；`pwn-kernel-heap-cross-cache.md` 讲内核堆块跨缓存迁移后的布局利用。本文处理的是"真的把某一位改掉"的故障注入，落点在物理地址、DRAM 行和页表，不在缓存计时，也不在 slab 布局。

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

Rowhammer 题在 CTF 里几乎不会真的让你去锤内存条：出题人要么递给你一个"翻某一位"的原语，要么在模拟器里埋一个可观测的故障注入点。先判断题目停在哪一层抽象，再决定要不要谈 DRAM 时序。
把"翻位"和"用位"分开看：前者是题目给的接口，后者才是你要设计的利用链，很多题在第一步就已经被抽象成了"对任意物理地址翻一位"。

**信号一：题面直接出现 DRAM 词汇**
题面出现 rowhammer、bit flip、row buffer、bank、`tRC`、`tREFI` 中的任意一个，或者 README 里要求"对同一行反复激活"。这类题通常会把物理地址到 bank/row 的映射一起给你，否则用户态根本无法复现，看到映射表就该确认路线。

**信号二：非常规的内存接口**
附件或运行环境里出现 `/dev/` 下的自定义字符设备、没见过的 syscall 号、QEMU 启动参数里的 `-plugin`，或者一份改过的内存控制器源码。这些都在说明："翻转"是题目递过来的 API，不是要你从硬件里榨出来。

**信号三：目标语义指向页表**
要求把只读页改成可写、让用户态读到内核页、改 PTE，或者主动提供 `/proc/self/pagemap`。Rowhammer 在 CTF 里的价值九成是把"一位"兑换成"一条 PTE"，其余目标都是这条路径的下游。

**信号四：大页与访存带宽被强调**
题面反复提 2 MiB 大页、连续物理内存、`mmap` 一大片再逐页 touch、stress 类压测，或者明确说"允许跑几十秒"。这些条件都是为 hammer 服务的：要么提高单次翻转的覆盖面，要么给足激活次数。

**信号五：只有抽象翻转原语**
题目给了 `flip(phys_addr, bit)`、`hammer(paddr, count)` 或一个"故障注入"按钮，却没有任何 DRAM 细节。这是最常见的 CTF 形态，考的是"翻哪里、怎么用"，不是"怎么翻"。

Triage 决策（按序命中即停）：

1. 有现成的 `flip(phys, bit)` → 直接跳到算翻转位那一步，定位与喷吐全省。
2. 有 QEMU 插件或改过的内存控制器 → 先确认它报的是虚拟地址还是物理地址，再决定统计口径。
3. 能读 `/proc/self/pagemap` 且拿得到非零 PFN → 走真实页表路线，先做 2 MiB 大页或文件页喷吐。
4. 目标是读一个只读文件 → 优先翻该文件 mmap 的 PTE `RW` 位，写穿 page cache，绕开整条提权链。
5. 以上都没有、只是普通二进制 → 大概率不是 Rowhammer 题，回到常规 pwn 排查。

## 核心知识点

### 1. 原理：行缓冲、激活次数与刷新窗口

```text
PRE  row A       ; 预充电，关闭行缓冲
ACT  row B       ; 激活：整行搬入 row buffer，耗时 tRCD
RD/WR col        ; 命中 row buffer，只花 tCAS
PRE  row B
ACT  row B       ; 再次 ACT，就是一次 hammer
; 同 bank 两次 ACT 的最小间隔 = tRC = tRAS + tRP
; 64 ms 内每行必须刷新一次（tREFI ≈ 7.8 us，8192 次刷新）
```

行缓冲让同一行的连续访问几乎免费，代价是换行必须 PRE 再 ACT。攻击的全部成本都压在 ACT 上：在 64 ms 的刷新窗口内对同一行反复激活，超过阈值就会让相邻行的电容漏电累积到翻位，老 DDR3 大约十几万次，DDR4 因工艺与 TRR 差异很大，需实测。双面 hammer 的两个 aggressor 行夹住 victim 行，虚拟地址上大约相差 `2 × row_size`（row_size 常见 8–16 KiB，视颗粒组织而定）；但 bank 位在物理地址里是交织的，不能拿虚拟地址等差递推。DDR3 多数颗粒没有 TRR，DDR4 起厂商加入 Target Row Refresh：芯片内部统计激活次数，对可疑行的邻居补刷新；TRR 是 implementation-defined 的黑盒，有它不等于安全。

失败分支：把"访问次数"当成"激活次数"——同一行连读一万次全命中 row buffer，一次 ACT 都没有；必须先跨行或显式 PRE 再 ACT。

### 2. 位翻转 → 语义破坏

```text
; x86-64 4 KiB 页的 PTE 关键位
; 63 NX | 51..12 PFN | 11..9 忽略 | 8 G | 7 PS | 6 D | 5 A
; 4 PCD | 3 PWT | 2 U/S | 1 RW | 0 P
; 翻 bit1 (RW)  : 只读映射 → 可写
; 翻 bit2 (U/S) : 内核页 → 用户态可访问
; 翻 PFN 任一位 : 同一虚拟页改指到另一个物理页
```

一位翻转的语义差别完全取决于它落在哪个字段。PTE 上 `RW` 从 0 变 1，只读文件映射、`.text`、只读大页立刻可写；`U/S` 从 0 变 1，把内核页拉进用户态可见范围；PFN 变一位，同一虚拟页改指到另一个物理页，这一位就是整条利用链的支点。翻在 `cred` 上则要看运气：uid/gid 是 32 位，1000（`0x3e8`）单比特到不了 0，只有 uid=1 或个别特殊值能一步归零；更现实的是翻 `cap_effective` 的某一位（例如 CAP_DAC_OVERRIDE），或先拿到任意读写再改整个结构。
翻转本身稀疏且位置随机，一次 hammer 常只出几个翻转位，所以"可控性"靠喷吐与筛选，而不是靠瞄准。

失败分支：只算"翻一位"就宣布能改到任意 PFN——PFN 是多位字段，单比特只能让物理地址偏移一个 2 的幂，选目标前先做异或。

### 3. 定位可翻转的物理页

```c
static uint64_t pfn_of(void *va) {
    int fd = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e = 0;
    pread(fd, &e, 8, ((uintptr_t)va >> 12) * 8);
    close(fd);
    if (!(e >> 63)) return 0;              /* 页不在内存 */
    return e & ((1ULL << 55) - 1);         /* bits[54:0] = PFN */
}
```

pagemap 每页一项 64 位，bit63 是 present、bit62 是 swapped、bit61 是 file/shared，bits[54:0] 是 PFN；内核 4.0 起对没有 `CAP_SYS_ADMIN` 的进程把 PFN 清零，所以先 `id` 确认权限，读回全 0 不代表页没分配。拿 PFN 只是第一步，提高命中率靠喷吐：用文件映射把同一物理页重复铺满一个 2 MiB 区域，让一张 PTE 页里 512 个 PTE 内容几乎一致，翻中任意一个都能通过扫描发现；2 MiB 大页把 512 个 PTE 压成一个，单次翻转覆盖 2 MiB，代价是 PFN 低位变成保留位。CTF 模拟器通常把这层直接省掉：给一个 `flip(phys, bit)` 或 `hammer(paddr, count)` 的 ioctl/syscall，此时"定位"退化成读题面给的地址。

失败分支：读 `/proc/self/pagemap` 全是 0 就断言"页不在内存"——先查 `capsh --print` 里有没有 `cap_sys_admin`，无权限时 PFN 被内核抹掉。

### 4. 变体：每个都改掉一个前提假设

```text
原始前提                          变体          被改掉的假设
victim 必须与 aggressor 相邻      Half-Double   隔两行也能翻，单面即可
扰动来自 CPU 访存                 Thunderclap   改走 DMA/外设，CPU 不在环内
TRR 能覆盖全部 aggressor          TRRespass     多面 hammer，TRR 只跟踪有限行
只有反复 ACT 才累积扰动           RowPress      长时间保持行打开同样翻位
```

Thunderclap（2019）把 hammer 的发起者从 CPU 换成外设：带 DMA 的 Thunderbolt/PCIe 设备直接读写内存，足以在 IOMMU 保护的机器上打出翻转，改掉的前提是"攻击者必须能在 CPU 上跑代码"。TRRespass（2020）针对 DDR4 的 TRR，用远超跟踪能力的 aggressor 数量做 many-sided hammer，证明"有 TRR 就安全"不成立。Half-Double（2021）发现工艺缩小后扰动可以传播到隔一行，于是单面、非相邻的访问模式也能翻，改掉的是"victim 必须紧邻 aggressor"。RowPress（2023）把"反复激活"换成"长时间保持行打开"，靠拉长 tRAS 累积读扰动，改掉的是"只有 ACT 次数是唯一指标"。CTF 里这些名字主要用于判断出题人抄了哪套模型。

失败分支：把变体名当操作步骤去复现——多数题目只实现"翻某一位"这一层抽象，变体名最多帮你猜阈值与地址映射。

### 5. 模拟环境：把翻转做成可观测事件

```c
/* include <qemu-plugin.h>；install 里注册 on_tb 即可 */
static void on_mem(unsigned v, qemu_plugin_meminfo_t mi, uint64_t va, void *ud) {
    if (qemu_plugin_mem_is_store(mi)) row_touch(va >> 12, ud);
}
static void on_tb(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    for (size_t i = 0, n = qemu_plugin_tb_n_insns(tb); i < n; i++)
        qemu_plugin_register_vcpu_mem_cb(qemu_plugin_tb_get_insn(tb, i),
            on_mem, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, NULL);
}
/* install: qemu_plugin_register_vcpu_tb_trans_cb(id, on_tb, NULL); */
```

QEMU 的 TCG 插件分两级注册：`qemu_plugin_register_vcpu_tb_trans_cb` 在翻译期拿到每个 TB，再对每条指令用 `qemu_plugin_register_vcpu_mem_cb` 挂访存回调，每次 load/store 能拿到 `vaddr`，据此统计"哪一页被碰了多少次"。用户态模拟里 `qemu_plugin_translate_vaddr` 不可用，拿不到物理地址；全系统模式才能翻译到物理地址，所以 system 题可以按 bank/row 统计，user 题只能按虚拟页。更常见的是题面直接给故障注入器：一个 `/dev/*` 的 ioctl、一个自定义 syscall、一个调试 module，语义都是"注册 (paddr, bit)，下次访问该物理地址时翻转"。调试闭环固定四步：注册翻转点 → 触发一次目标访存（确保页已 present、TLB 已填充）→ 立刻读回 PTE（pagemap 或题目接口）→ 对比期望值与实际值，确认这一位真翻了再往下走。改完 PTE 旧 TLB 项还在，不 `invlpg`、不切 CR3、不让模拟器 flush，就会看到"翻了但没生效"。

失败分支：在插件里把 `vaddr` 当物理地址去算 bank/row——虚拟地址连续不代表物理连续，统计出的激活次数是假的。

### 6. 利用链：先算清翻转位，再决定打哪里

```text
1. spray   : mmap 2 MiB 文件页 × N，让一张 PTE 页装满相同 PTE
2. hammer  : 翻某个 PTE 的 PFN 位，让它的目标变成 PTE 页自身
3. scan    : 逐页写标记，找出"写自己页表"的那一个别名
4. rewrite : 借自映射把另一条 PTE 指向内核数据（physmap / cred）
5. trigger : 通过别名读写目标，改 uid 或触发 modprobe
```

两条主线。第一条是 PTE 自映射：先让某个 PTE 的 PFN 翻到"它自己所在的页表页"，这条虚拟地址就变成了可读写的页表；再改另一条 PTE 指向内核 physmap 里的 `cred` 或 `modprobe_path`，写入后用 `setuid(0)` 或触发一次未知格式执行来收尾。第二条是直接翻 `cred`：只有在 `uid` 恰好是 0 的邻位、或只想翻 `cap_effective` 某一位时才可行，命中率低且要先有任意读才能定位 cred，通常作为第一条的补充。无论走哪条，动手前先拿"当前值"和"期望值"异或，列出要翻的位：只有一位才直接打；多位就先翻一位、验证、再翻下一位，或者换一个 Hamming 距离更小的目标。翻 PFN 时还要记住物理偏移：PFN 的第 i 位对应物理地址的第 12+i 位。

失败分支：先定"打 cred"再去凑翻转位——uid 1000 单比特到不了 0，正确顺序是先枚举所有"与当前值只差一位"的目标，再从里面挑收益最高的。

## 攻击链与解题流程

五个 Step 顺序推进；任何一步的观测与假设矛盾，就退回上一步重新判断抽象层次，不要在错误前提上继续调参。
下面的"命令"多数是本地验证手段，远程题要换成题目暴露的等价接口。

### Step 1：判断题目抽象层次

**目的**：确认是真实硬件、模拟器还是纯逻辑原语，决定后面所有步骤的粒度。
**命令**：`file ./pwn; strings -a ./pwn | grep -iE 'hammer|dram|row|flip|phys|pagemap'`，再看运行时有没有 `/dev/*` 或异常 syscall 号。
**失败分支**：题面只写"内存故障"却找不到任何接口——回退到常规 pwn，别硬套。

### Step 2：找到翻转原语与目标页

**目的**：把"要翻的物理地址"和"翻哪一位"落到具体数值。
**命令**：有 pagemap 就跑模板 1 拿 PFN；有模拟器就按题面的 `flip(paddr, bit)` 先做一次无害翻转验证。
**失败分支**：pagemap 全 0 且没有模拟器接口——说明题目不打算让你从用户态定位 PFN，去翻附件里的内核模块或 QEMU 补丁。

### Step 3：算清翻转位

**目的**：确认当前值与期望值的 Hamming 距离，排除会破坏 present 位的翻法。
**命令**：`python3 -c "cur=0x8000000012345064; want=cur|0x2; print([i for i in range(64) if (cur^want)>>i&1])"`。
**失败分支**：算出来不止一位——不要硬翻，先换目标（换一条 PTE、换一个大页），或拆成多轮并每轮验证。

### Step 4：注册翻转点并触发

**目的**：让翻转真的发生，并当场观测到 PTE 变化。
**命令**：模拟器下 `qemu-x86_64 -plugin ./rowhammer.so ./pwn`；自定义接口下 `ioctl(fd, HAMMER_SET, &req)`，然后用模板 1 重读 pagemap 对比。
**失败分支**：注册成功但读回没变——先怀疑 TLB 没刷新，或访问没真正落到目标页（缺页、COW、大页合并都会换掉物理页）。

### Step 5：串成利用并收尾

**目的**：从"能翻一位"走到"能读 flag 或拿到 root"，同时避免把系统打崩。
**命令**：`setuid(0); system("cat /flag")` 验证提权，或直接在自映射别名上改写目标结构；结束前把被改的 PTE 恢复。
**失败分支**：拿到写权限却一写就崩——目标页可能被 `ro_after_init`、CR0.WP 或 SME 保护，换 physmap 里的数据页而不是代码页。

## 常见变体与绕过

- 单面 hammer（Half-Double 模型）：只给一个 aggressor 地址也能翻，访问步长改成 `2 × row_size` 且不需要对称；应对是先用小规模扫描确认翻转位是否只出现在隔一行。
- many-sided（TRRespass 模型）：TRR 只跟踪有限个 aggressor，用多于跟踪槽的行数去 hammer；应对是题目给了 TRR 参数就按参数加一构造。
- 大页降维：2 MiB 页把 512 个 PTE 合成一个，单次翻转覆盖 2 MiB；应对是确认 `PS=1` 时 PFN 低位为 0，翻低位等于翻空气。
- 打 cred 而不是 PTE：没有可翻的 PTE 时才考虑，先用 `fork` 加 `setresuid` 触发 `prepare_creds` 喷出大量 cred，再翻 `cap_effective`。
- 改 page cache 代替提权：目标是改一个只读文件时，翻它 mmap 出来的那条 PTE 的 `RW` 位，写穿 page cache，省掉整条提权链。
- 概率与重试：模拟器通常给 flip_rate 参数，真实硬件靠延长 hammer 时间；把"重试到出现期望位"写成循环，但每轮都要重新校验，别假设状态不变。

## 工具与脚本模板

模板 1：读虚拟地址对应的 PFN，先写一字节确保页真的落地，否则 present 位是 0：

    import ctypes, mmap, struct
    PAGE = 0x1000
    buf = mmap.mmap(-1, PAGE)
    buf[0] = 0x41
    va = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    with open("/proc/self/pagemap", "rb") as f:
        f.seek((va // PAGE) * 8)
        e = struct.unpack("<Q", f.read(8))[0]
    print("present", e >> 63, "pfn", hex(e & ((1 << 55) - 1)))

模板 2：算当前值与期望值的差异位，返回位号列表；长度大于 1 就说明这一轮不能硬翻：

    def flip_plan(cur, want):
        d = cur ^ want
        return [i for i in range(64) if (d >> i) & 1]
    # 例：把 RW 位（bit1）从 0 翻成 1
    print(flip_plan(0x8000000012345064, 0x8000000012345064 | 0x2))

位号从 0 数起，`0` 是 `P`、`1` 是 `RW`、`2` 是 `U/S`；把位号映射回字段名，比背顺位可靠。

模板 3：编译并挂 QEMU 插件；找不到 `qemu-plugin.pc` 时改成 `-I$QEMU_SRC/include/qemu`，并且 `-plugin` 只在 TCG 下生效：

    gcc -shared -fPIC $(pkg-config --cflags qemu-plugin) \
        -o rowhammer.so rowhammer.c
    qemu-x86_64 -plugin ./rowhammer.so -d plugin ./pwn
    # KVM 下插件不执行，需要显式 -accel tcg

插件里统计到的页号是虚拟页号，和 pagemap 的 PFN 不是一回事，比较前先统一到物理地址口径。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把连续访问当激活 | 计数涨得飞快但从不翻位 | 必须先 PRE 跨行再 ACT，或按行切换访问 |
| pagemap 读回 0 | 以为目标页未分配 | 4.0+ 无 `CAP_SYS_ADMIN` 时 PFN 被清零，先查权限 |
| 翻大页 PFN 低位 | 地址没变或进程直接崩 | `PS=1` 时 PFN 低位保留，翻它等于破坏保留位 |
| 改完 PTE 不刷 TLB | 读回已变、访问仍旧走旧映射 | `invlpg`、切 CR3，或让模拟器显式 flush |
| 一次翻多位 | 进程 SIGSEGV 或内核 panic | 一位一验，失败可回滚，别赌 |
| 在 KVM 下跑 TCG 插件 | 插件毫无输出 | `-plugin` 只在 TCG 生效，加 `-accel tcg` |

## 进阶方向

- DDR5 的 RFM（Refresh Management）与 on-die ECC：ECC 把单比特纠正掉，攻击要凑出双比特错误才有语义。
- 打 IOMMU 与 EPT：Thunderclap 路线在虚拟化环境里翻 EPT 或设备页表，目标从 guest 页表变成 hypervisor 的映射。
- DRAM 地址映射逆向：用访存时序或已知 pattern 推 bank/row 位，替代题目直接给的映射表。
- 与侧信道合流：用翻转做持久化 oracle，或用缓存侧信道先定位"哪一页值得翻"。
- 概率模型与可复现：在模拟器里固定 seed、调 flip_rate，把"偶发成功"变成可回归的测试用例。

## 参考来源

1. Rowhammer 原始论文（ISCA 2014）— https://users.ece.cmu.edu/~yoonguk/papers/kim-isca14.pdf — 访问于 2026-12-10
2. Google Project Zero：Exploiting the DRAM rowhammer bug — https://googleprojectzero.blogspot.com/2015/03/exploiting-dram-rowhammer-bug-to-gain.html — 访问于 2026-12-10
3. google/rowhammer-test 仓库 — https://github.com/google/rowhammer-test — 访问于 2026-12-10
4. VUSEC TRRespass 项目 — https://github.com/vusec/trrespass — 访问于 2026-12-10
5. JEDEC 标准与文档入口 — https://www.jedec.org/standards-documents — 访问于 2026-12-10
6. QEMU TCG 插件文档 — https://www.qemu.org/docs/master/devel/tcg-plugins.html — 访问于 2026-12-10
