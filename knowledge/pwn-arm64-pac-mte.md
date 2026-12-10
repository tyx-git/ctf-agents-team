---
title: "CTF Pwn - ARM64 指针认证与内存标记：PAC/BTI/MTE 绕过"
categories: ["pwn"]
topics:
  - "PAC 编码与签名范围"
  - "PAC 的已知绕过面"
  - "MTE 标签与同步异常"
  - "BTI 与面向跳转的 ROP"
signals:
  - "目标二进制含 paciasp/autiasp/retab 指令"
  - "崩溃日志出现 Pointer authentication failure 或 EXC_BAD_ACCESS (code=2)"
  - "系统页大小 16KB、堆上地址带 tag"
  - "安卓 12+/iOS 15+ 的二进制"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - ARM64 指针认证与内存标记：PAC/BTI/MTE 绕过

> **适用版本**：Linux 5.10+ arm64（MTE 需 5.10+ 且硬件支持）、Android 12+（系统库默认带 BTI，MTE 是否开启需实测）、iOS 15+ 的 arm64e 二进制、QEMU 7.0+（`-cpu max` 才带 pauth/mte 属性）；平台间差异需实测。
> **最后更新**：2026-12-10
> **覆盖**：PAC 的签名范围与失败形态、PAC 可用绕过面（ret2same、签名 gadget 复用、未验签路径）、MTE 标签与同步/异步异常、shifting tag 重放、BTI 落点约束与 `ret` 例外、QEMU 与真机差异、"这题到底开没开 PAC"的判断流程。
> **参考**：ARM 官方 AArch64 架构参考手册、LLVM 的 AArch64 PAC 说明、Android 官方 MTE 指南、Apple 平台安全指南、QEMU 官方文档、Linux 内核 arm64 MTE 文档。

**与既有文章的分工**：`pwn-arch-platform.md` 负责架构差异与调用约定层面的通用铺垫（寄存器角色、栈帧布局、ABI 细节）；本文只处理 arm64 上 PAC/BTI/MTE 这三层硬件缓解各自的语义、边界与绕过手法，不重复基础调用约定。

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

先用二进制静态特征和目标运行环境两头确认，任何一头对不上都要重新判定，不要只信编译器写进 note 的那几个位。

**信号一：`paciasp`/`autiasp` 成对出现**
反汇编里函数序言是 `paciasp`、尾声是 `ldp x29, x30, [sp], #...` 后接 `autiasp; ret`，说明编译时启用了 `-mbranch-protection=pac-ret`。此时栈槽里保存的 LR 是已签名值，直接往返回槽写自造地址必然验签失败。少数函数用 `retaa`/`retab` 把验签和返回合成一条，容易漏看。

**信号二：崩溃日志里的 PAC 失败形态**
日志出现 `Pointer authentication failure`，或 Darwin 上 `EXC_BAD_ACCESS (code=2)` 且崩溃 PC 是"低 48 位看着像原地址、高位被清零"的小地址，而不是正常的 `0xffff...` 内核形态或 `0x7f...` 用户形态。验签失败不会在 `autiasp` 当场中断，而是把 X30 污染成非法值，等到 `ret` 取指时才炸，所以崩溃点比出错点晚一条指令。

**信号三：16KB 页与带 tag 的指针**
`getconf PAGE_SIZE` 返回 16384，`/proc/self/maps` 里地址形如 `0x00xx_7f8c_1234_5678`，最高字节非 0——高 4 位是 MTE 分配 tag，不属于地址。拿地址做算术前必须 `& 0x00ff_ffff_ffff_ffff` 归一化，否则偏移全错。

**信号四：`bti c` / `bti j` 落点**
`objdump` 里函数入口是 `bti c`，间接调用前是 `blr x8`；如果跳转目标是 `br xN` 且落点不在 `bti j`/`bti jc` 上，会直接 `SIGILL`。`ret` 不受 BTI 约束，这是判断"要不要换链式 ROP"的关键分水岭。

**信号五：平台与工具链线索**
`readelf -n` 的 `GNU_PROPERTY_AARCH64_FEATURE_1_AND` 里出现 `BTI`/`PAC` 位；`file` 显示 `ARM aarch64`。安卓 12+ 的系统库默认带 BTI，iOS 15+ 的 arm64e 二进制默认带 PAC，遇到这两类目标先按"已开"假设做验证。

Triage 决策（按序命中即停）：

1. 只出现 `bti` 而没有 `paciasp`/`autiasp` → 只有 BTI，走 `ret` 型 ROP 即可，完全不用处理签名。
2. 出现 `paciasp`/`autiasp` 但二进制是 qemu-user 跑的 → 先确认 qemu 是否真实现了 PAC（`-cpu max,pauth-impdef=on`），否则漏洞可能是"假通过"。
3. 栈上能泄露已签名 LR 且没有栈重排 → 优先 ret2same，原样复用同一函数的签名。
4. 只有数据可控、指针不可控（长度/标志/函数表内容）→ 走数据面改写，直接绕开 PAC。
5. 出现 MTE tag 且能控制分配大小与顺序 → 试 shifting tag 或 1/16 碰撞堆喷。

## 核心知识点

### 1. PAC：用 SP 当 modifier 签 LR

```asm
; PACIASP 用 SP 作 modifier 对 LR(X30) 签名，结果写回 X30
paciasp                     ; 此时 SP 还是调用者的值
stp  x29, x30, [sp, #-0x20]!
mov  x29, sp
...
ldp  x29, x30, [sp], #0x20  ; SP 恢复成调用者的值
autiasp                     ; 用同一个 SP 验签，失败则 X30 变非法
ret
```

`paciasp`/`autiasp` 是 `PACIA`/`AUTIA` 的 SP 变体，modifier 取当前 SP，所以只要函数体内 SP 保持一致，签名就成立；反过来，栈被破坏导致 SP 偏移也会验签失败，这点常被误判成"签名算法不对"。`pacga` 用通用算法对整个 64 位值算认证码，多用于数据而非指针。`xpaci xN, xD` 只做一件事：把 Xn 高位的 PAC 字段剥掉，得到规范地址。验签失败时 X30 被写成一个非法值，低 48 位往往还是原地址、高位被 PAC 垃圾位覆盖或清零，因此崩溃地址常见 `0x0000_1234_5678_9abc` 形态而非 `0xffff_...`，容易被误读成空指针解引用；具体形态与 VA 位宽、TBI 设置有关，需实测。

还有一个容易忽略的点：签名发生在调整 SP **之前**，验签发生在恢复 SP **之后**，两次用的必须是同一个 SP 值。因此凡是能把保存的 SP 改掉的溢出（比如踩到 `x29` 或栈帧指针），即使返回地址原封不动，也会让 `autiasp` 失败——这类崩溃经常被误判成"签名算法算错了"。

失败分支：看到崩溃 PC 是小地址就断定不是 PAC 问题——先用 `xpaci` 处理原始 LR 再对比，或者回看 `autiasp` 前那条 `ldp` 读的是不是被覆盖过的栈槽。

### 2. 关键边界：PAC 只保护指针值

```asm
; 受保护：栈上的 LR / 函数指针 / 返回地址槽
stp  x29, x30, [sp, #-0x20]!
...
; 不受保护：紧挨着的长度、索引、标志位
str  w0, [sp, #0x18]        ; 这是个 int，不是指针，没人给它签名
ldr  w1, [sp, #0x18]        ; 读回来也没人验
```

PAC 的语义只是"这个 64 位值在离开和回到寄存器时没被改过"，它既不区分这个值是不是真指针，也不保护栈上的非指针数据。因此凡是"用栈上的长度做越界、用标志位切分支、用函数表里的偏移做间接调用"的题，PAC 全程不起作用。真正被拦住的只有一条：你把自造地址塞进返回槽，而它的签名对不上。判断标准非常简单——问一句"我要改的那个字节，是不是会被 `autiasp` 验的那个寄存器"；答案是否，就压根不用管 PAC。同理，堆上的函数指针表、`vtable`、`ops` 结构体内容也没有任何签名保护。

顺带一提，信息泄露本身也不受 PAC 约束：把已签名的指针打印出来、留在栈上、用格式化字符串读出来都照常成立，PAC 只在你把值写回去并试图用它的时候才发难。这正是 PAC 时代 exploit 的典型节奏——先泄露，再改写数据，尽量不碰地址。

失败分支：改的是结构体里的函数指针而不是栈上的 LR，却按 PAC 去构造签名，白花时间且必然失败。

### 3. PAC 绕过面

```asm
; ret2same：不伪造，直接把同一函数已签好的 LR 原样放回
ldr  x0, [sp, #0x20]        ; 泄露已签名的 X30
str  x0, [sp, #0x38]        ; 写回到即将被 autiasp 验签的槽
...
; 签名 gadget 复用：找到 pacia xN, xM 且 modifier 可控的序列
pacia x0, x1                ; 用可控 modifier 给任意地址签名
```

绕过 PAC 的主流路线有四条。一是 ret2same：栈上本来就存在签名正确的指针，直接复用，不构造签名——这是 CTF 里最稳的一条。二是签名 gadget 复用：程序里只要存在 `pacia xN, xM` 且 modifier 可控，就等于给了你一个签名原语，可以给任意地址签名。三是未验签路径：`longjmp`/`setjmp`、信号返回、C++ 异常展开、`__builtin_return_address` 走的是不同恢复路径，验签点可能被整段跳过。四是 JOP/COP：既然 `ret` 的落点受限（BTI 下尤其如此），就改用 `br xN` 串接 gadget，让控制流始终落在合法入口。要记住 PAC 不防信息泄露，也不防"用合法签名去调一个不该调的函数"——它只保证地址没被改。

失败分支：自以为找到了 `pacia` gadget，但 modifier 来自固定常量，实际只能复现原函数本来就有的签名，对任意地址无效。

### 4. MTE：标签、同步异常与重放

```c
// MTE 下每个 16 字节颗粒有 4 bit 分配 tag，指针 bit[59:56] 存的就是这个 tag
void *p = malloc(0x100);     // 分配时打 tag，比如 0x7
p[0x50] = 1;                 // 指针 tag 与内存 tag 一致，放行
// 越界到相邻分配：两者 tag 不同 → 检查失败
```

MTE 的 tag 存在指针 bit[59:56]，与 TBI 兼容，所以 `& 0x00ff_ffff_ffff_ffff` 之后地址仍然可用。`irg`/`gmi` 生成随机 tag，`stg`/`ldg` 读写分配 tag，`stzg`/`stgm` 做批量处理。检查模式由 `SCTLR_EL1.TCF0` 决定：`01` 是同步，越界当场触发；`10` 是异步，失败先记到 `TFSR_EL1`，等返回用户态再报。对应的 `si_code` 分别是 `SEGV_MTESERR` 与 `SEGV_MTEAERR`——看到 `MTEAERR` 说明是异步模式，崩溃点未必是越界点，回溯方向要反着来。经典绕过是 shifting tag：如果能对带 tag 的指针做加减（例如 `add x0, x0, x1`），tag 会跟着进位/借位变化，把相邻分配的 tag 挪到当前分配上，就完成了一次重放；1/16 的 tag 碰撞概率也常被用来做堆喷。

`ADDG`/`SUBG` 是 MTE 提供的官方 tag 运算指令，`ADDG x0, x1, #0, #2` 可以给指针换一个 tag；如果目标程序里存在这类指令且参数可控，等于直接给了 shifting tag 的原语。用户态开启 MTE 要两步：先用 `prctl(PR_SET_TAGGED_ADDR_CTRL, ...)` 打开 tag 检查，再把目标页 `mprotect` 成 `PROT_MTE`；只做前者不做后者时，访问带 tag 指针会立刻 fault，看起来像"MTE 生效了"，其实只是页属性没配对。

失败分支：以为 MTE 一定在越界那一行崩，异步模式下实际崩在几十条指令之后，gdb 里回溯到错误位置。

### 5. BTI 与面向跳转的 ROP

```asm
bti  c        ; 允许被 blr 调用（call）落点
bti  j        ; 允许被 br 跳转（jump）落点
bti  jc       ; 两者都允许
pacia x30, x8 ; PAC 指令隐含 bti c 语义
...
br   x9       ; 目标必须是 bti j / bti jc
ret           ; 不受 BTI 约束
```

BTI 是对"间接跳转落点"的约束：`blr` 要求目标首指令是 `bti c`，`br` 要求 `bti j` 或 `bti jc`。它按页生效——只有 PTE 里标了 guarded 的页才做检查，未标记的页随便跳，这一点决定了"同一份代码在 qemu 上不崩、真机上崩"。关键结论：`ret` 不在 BTI 检查范围内，所以传统 `ret` 链式 ROP 完全不受影响，BTI 只是砍掉了"跳到函数中间任意 gadget"的便利。启用开关是 `SCTLR_EL1.BT0`（EL0）。实战中把 `br xN` 换成 `ret` 往往就能绕开落点限制。

还有一点常被忽略：BTI 的检查只在落点页被 PTE 标成 guarded 时发生，而 guarded 属性由链接器与内核在映射时决定。CTF 里用 `mmap` 自己映射的可执行页默认不是 guarded，`br` 跳进去不会有任何检查——这解释了为什么同一份 shellcode 在真机上"有时管用有时不管用"。

失败分支：把 gadget 地址塞给 `br` 而不是 `ret`，落地即 `SIGILL`；崩在 gadget 首地址说明就是落点没对上 `bti`。

### 6. 实战：qemu-aarch64 与真机差异

```bash
# qemu-user 默认不实现 PAC/MTE，必须显式打开
qemu-aarch64 -cpu max,pauth-impdef=on ./pwn
qemu-aarch64 -cpu max,mte=on ./pwn
# 真机/内核侧确认
getconf PAGE_SIZE                  # 16384 说明在 16KB 页 + MTE 平台上
grep -i -E 'paca|mte' /proc/cpuinfo
```

判断"这题到底开没开 PAC"的流程：先 `readelf -n` 看 `GNU_PROPERTY_AARCH64_FEATURE_1_AND` 有没有 `PAC`/`BTI` 位；再 `objdump -d` 确认 `paciasp`/`autiasp`/`retab` 是否真的出现在函数里；最后看运行环境（qemu 是否带 `pauth-impdef=on`、真机 `getauxval` 的 `HWCAP_PACA` 与 `HWCAP2_MTE`）。三处都对上才算真的开了。qemu-user 的 PAC 实现与真机不同：`pauth-impdef=on` 走可复现的实现定义算法，真机是密钥相关，靠"撞签名"在 qemu 上通不了；反过来 qemu 上也经常出现"该失败却没失败"的假象，尤其是旧版本对 MTE tag 检查基本不实现。

Android 侧还有一层：MTE 是否真的开启取决于启动参数与设备支持，`adb shell getprop | grep -i memtag` 只能看到配置意图；最可靠的是在崩溃日志里找 `MTE` 字样或看 `si_code`。QEMU 上则要看启动时是否报 pauth 相关警告，`-cpu max` 在部分发行版里已经等价于开了 pauth，但 `pauth-impdef` 仍要显式追加，否则签名算法与真机对不上。

失败分支：只在 qemu 上过了就以为真机能过；真机崩而 qemu 不崩时，先怀疑实现差异，而不是急着改 exploit。

## 攻击链与解题流程

五个 Step 按顺序推进；任何一步的观测与假设矛盾，就退回上一步重新判定缓解组合，不要在错误前提上继续调 exploit。

### Step 1：确认缓解组合

**目的**：确定 PAC/BTI/MTE 哪几层真的生效，避免对着不存在的保护写绕过。
**命令**：`readelf -n ./pwn | grep -i -A2 aarch64` 看 feature 位，`objdump -d ./pwn | grep -cE 'paciasp|autiasp|retab'` 数签名点，`getconf PAGE_SIZE` 看页大小。
**失败分支**：`readelf` 无 feature 位但反汇编有 `paciasp`——以反汇编为准，编译器可能没写 note。

### Step 2：定位可控数据与验签点

**目的**：找出"我要改的值"到"被 `autiasp` 验的寄存器"之间有没有约束。
**命令**：`objdump -d --no-show-raw-insn ./pwn | sed -n '/<vuln>:/,/^$/p'` 看函数序言与尾声，标出 `stp x29, x30` 的槽位偏移。
**失败分支**：只看到 `paciasp` 没看到 `autiasp`——有些函数用 `retaa`/`retab` 一次性完成验签和返回，别漏掉。

### Step 3：选绕过路线

**目的**：在 ret2same、签名 gadget、未验签路径、纯数据面改写之间做选择。
**命令**：`ropper --file ./pwn --search 'pacia'` 或 `ROPgadget --binary ./pwn | grep -E 'pacia|autia'` 找签名原语；`objdump -d ./pwn | grep -E 'longjmp|setjmp'` 找未验签路径。
**失败分支**：找到的 `pacia` 与 `autia` 总是成对出现且 modifier 固定——这条不可用，回到 ret2same。

### Step 4：处理 MTE 标签

**目的**：确认越界访问会不会被 tag 检查拦住，以及是同步还是异步。
**命令**：崩溃日志里搜 `SEGV_MTEAERR`/`SEGV_MTESERR`；`dmesg | grep -i tfsr` 看异步记录；必要时用 `prctl(PR_SET_TAGGED_ADDR_CTRL)` 反查当前模式。
**失败分支**：程序里根本没有 `irg`/`stg`——说明堆没开 MTE，直接按普通堆题做。

### Step 5：验证落点

**目的**：确认最终控制流落在合法入口，且 qemu 与真机行为一致。
**命令**：`qemu-aarch64 -cpu max,pauth-impdef=on,mte=on -g 1234 ./pwn` 配合 `gdb-multiarch -ex 'set architecture aarch64' -ex 'target remote :1234'` 单步到 `ret` 看寄存器。
**失败分支**：qemu 上通过、真机 `SIGILL`——落点没落在 `bti` 上，或者页没标 guarded 但 qemu 不检查。

## 常见变体与绕过

- ret2same：栈上已有签名正确的 LR 时直接复用，不需要任何签名原语；应对是把泄露与写回放在同一个函数帧内完成。
- 签名 gadget 复用：`pacia xN, xM` 且 modifier 可控时等于签名原语；应对是先确认 modifier 来源不是常量、不是未初始化栈值。
- 未验签路径：`longjmp`/`setjmp`、信号返回、C++ 异常展开可能跳过 `autiasp`；应对是找这些恢复点的栈布局并复用。
- 纯数据面改写：长度、索引、标志位、函数表内容都不受 PAC 保护；应对是把"改指针"换成"改指针指向的内容"。
- shifting tag：MTE 下对带 tag 指针做加减会改变 tag，可把相邻分配的 tag 挪过来；应对是找 `add`/`sub` 后直接解引用的模式。
- JOP/COP：`ret` 受限时改用 `br` 串接合法入口，牺牲链式便利换落点合法；应对是找 `bti j`/`bti jc` 密集的代码段做落点池。

## 工具与脚本模板

检查二进制是否真的带 PAC/BTI，三段命令按序跑，任何一段为 0 都要怀疑上一步结论：

    # 1) 看 note 里的 feature 位（BTI/PAC 会体现在这里）
    readelf -n ./pwn | grep -A2 -i 'AArch64 feature'
    # 2) 数签名指令，非 0 才需要处理 PAC
    objdump -d ./pwn | grep -cE '\b(paciasp|autiasp|pacibsp|autibsp|retab)\b'
    # 3) 看 BTI 落点分布
    objdump -d ./pwn | grep -cE '\bbti\s'

用 qemu 起目标并挂 gdb 单步，`-cpu max` 后必须显式追加 pauth/mte 属性，否则等于没开：

    qemu-aarch64 -cpu max,pauth-impdef=on,mte=on \
      -L /usr/aarch64-linux-gnu \
      -g 1234 ./pwn
    # 另一个终端
    gdb-multiarch ./pwn -ex 'set architecture aarch64' -ex 'target remote :1234'

Python 侧做 tag 归一化与观测，避免把 MTE tag 当地址位算进偏移：

    MASK = 0x00ffffffffffffff   # 清零 bit[63:56]
    def strip_tag(p):
        return p & MASK
    def tag_of(p):
        return (p >> 56) & 0xf  # 4 bit MTE tag，仅用于观测

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 MTE tag 当成地址位 | `p + 0x10` 后访问崩在完全无关的地址 | 先 `& 0x00ff_ffff_ffff_ffff` 归一化，再做算术 |
| 以为 `ret` 也被 BTI 管 | 找不到 `bti` 就放弃 ROP | `ret` 不受 BTI 约束，链式 ROP 照常可用 |
| 在 qemu 上验证 PAC | qemu 不崩就判定"没开 PAC" | 必须带 `-cpu max,pauth-impdef=on`，否则根本没实现 |
| 把 `SEGV_MTEAERR` 当成越界点 | 崩溃 PC 离越界指令很远，回溯失败 | 异步模式先看 `TFSR_EL1` 记录的地址再反推 |
| 用固定常量伪造签名 | 本地能过、远程必崩 | 签名与 SP/modifier 强相关，换环境即失效 |
| 只改指针不改数据 | 绕过 PAC 后仍然崩 | 检查被指向内容的长度/标志是否也要同步改 |

## 进阶方向

- 从 PAC 到 PACMAN：利用推测执行侧信道在硬件层面暴力破解 PAC，CTF 里通常只考概念，实际可行性需实测。
- MTE 与 UAF 的结合：真实漏洞里 tag 只提高概率不绝对拦截，研究 1/16 碰撞下堆布局的稳定性。
- arm64e 的 iOS 内核：PPL 与 PAC 的配合，用户态签名原语为何在内核侧失效。
- BTI 的页级开关：从 PTE 的 guarded 位反推哪些段可被间接跳转，构造落点受限的 JOP 链。
- 混合缓解：PAC + BTI + MTE 同时开启时，先攻哪一层收益最高，评估各层在真实目标上的实际拦截率。

## 参考来源

1. ARM Architecture Reference Manual for AArch64（DDI0487 入口）— https://developer.arm.com/documentation/ddi0487/latest — 访问于 2026-12-10
2. LLVM 的 AArch64 PAC 说明 — https://llvm.org/docs/AArch64PACNotes.html — 访问于 2026-12-10
3. Android 官方 MTE 指南 — https://developer.android.com/ndk/guides/arm-mte — 访问于 2026-12-10
4. Apple Platform Security 指南 — https://support.apple.com/guide/security/welcome/web — 访问于 2026-12-10
5. QEMU 官方文档 — https://www.qemu.org/docs/master/ — 访问于 2026-12-10
6. Linux 内核 arm64 MTE 文档 — https://docs.kernel.org/arch/arm64/memory-tagging-extension.html — 访问于 2026-12-10