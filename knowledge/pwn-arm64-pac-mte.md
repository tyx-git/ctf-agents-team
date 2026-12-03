---
title: ARM64 PAC / MTE / BTI 利用与绕过
categories: ["pwn"]
topics:
  - ARMv8.3 PAC 指令与 key 体系
  - 签名 gadget 与签名指针复用
  - PACMAN 推测执行绕过
  - ARMv8.5 MTE 标签与同步/异步检查
  - BTI 与间接跳转约束
  - Apple arm64e 与 Linux 内核差异
  - QEMU 验证环境搭建
signals:
  - 目标架构为 aarch64 且存在 pacibsp/autibsp/pacia
  - 程序入口有 bti c，或 GNU property 标注 BTI
  - 指针高字节带非零 tag，或崩溃报 Tag Check Fault
  - 题目要求 arm64e / iPhone / Android MTE 环境
load_when: 在 AArch64 目标上遇到 PAC 签名返回地址、MTE 标签检查或 BTI 限制，需要判断能否 ROP、如何绕签名与标签时加载。
---

# ARM64 PAC / MTE / BTI 利用与绕过

> **适用版本**: ARMv8.3-A（PAC）、ARMv8.5-A（MTE、BTI）；Apple A12+ arm64e、Linux 5.0+ arm64、Android 12+ MTE 设备
> **最后更新**: 2026-12-03
> **覆盖**: PACIA/PACIB 与四把 key、签名与校验插入点、签名 gadget 与指针复用、PACMAN 推测绕过、MTE 标签与同步/异步检查、BTI 约束、Apple 与 Linux 差异、QEMU 复现
> **参考**: 见文末「参考来源」

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- `objdump -d` 里函数序言是 `pacibsp`、尾声是 `autibsp`/`retab`：返回地址被签名，覆盖 `LR` 后必须重新签名才能 `ret`。
- 出现 `pacia/paciza/pacda/pacga` 与 `autia/autiza/autda`：存在显式签名，常见于 C++ 虚表函数指针与 `dispatch` 回调。
- 函数入口是 `bti c` 或 `bti j`，且 ELF 有 `GNU_PROPERTY_AARCH64_FEATURE_1_BTI`：间接跳转只能落到 `bti` 指令上。
- 指针高 8 位随机（如 `0x0000b4a3_xxxxxxxx`），且崩溃报 `Tag Check Fault`/`SEGV_MTEAERR`：MTE 已开启。
- 目标为 `arm64e`（Mach-O cputype `0x0100000c`）或 Android `MTE` 机型：先判定哪几种缓解同时在场。

### 5 分钟检查清单

```bash
file ./chall && readelf -h ./chall | grep -i machine
readelf -n ./chall | grep -iE "AARCH64_FEATURE|BTI|PAC"      # GNU property 位
objdump -d ./chall | grep -cE "\bpacibsp\b|\bautibsp\b|\bretab\b"
objdump -d ./chall | grep -cE "\bbti\b"
objdump -d ./chall | grep -E "\b(pacia|paciza|pacda|autia|xpaci)\b" | head
```

```bash
# 确认 CPU/模拟器能力：paca/pacg 为 PAC，mte 为 MTE（需实测字段名）
grep -m1 '^Features' /proc/cpuinfo
qemu-aarch64 -cpu max,pauth=on,mte=on ./chall   # 本地复现用
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| 覆盖 `LR` 后 `ret` 直接 SIGSEGV | `autibsp` 校验失败 | 找签名 gadget 或复用已签名指针 |
| `pacibsp` 后栈上是 `0x00xx...` 高位随机 | 签名值含高位，非纯地址 | 不要用 `p64(addr)` 覆盖，需保留/重签 |
| 崩溃 `si_code=SEGV_MTESERR` | MTE 同步模式 | 检查 tag 是否与分配标签一致 |
| 崩溃 `si_code=SEGV_MTEAERR` | MTE 异步模式 | tag 在退出时检查，崩溃点可能滞后 |
| 跳转到 `bti` 之外的地址即崩 | BTI 生效 | 只落到 `bti c/j/jc` 处，或改用 `ret` |

## 核心知识点

### 1. PAC 指令与 key 体系

- 签名：`PACIA/PACIB`（指令地址，key A/B）、`PACDA/PACDB`（数据地址）；`PACIZA/PACIZB/PACDZA` 用 `XZR` 作 modifier。校验：`AUTIA/AUTIB/AUTDA/AUTDB/AUTIZA`，失败时把目标地址的高位写成错误值，后续 `ret`/`br` 触发 fault。
- 去签名：`XPACI/XPACD` 只清 PAC 位（不改 key 校验），常用于比较指针；`PACGA` 生成通用 64 位 MAC，用于 `movk` 拼接的高位。
- 四把 key：`APIA`/`APIB`（指令）、`APDA`/`APDB`（数据），Apple 另加 `APGA`；key 在进程/设备启动时随机生成，用户态无法读取。
- modifier 是 16 位立即数或寄存器（`PACIA Xd, Xn` 里 `Xn|SP` 参与签名）：同地址配不同 modifier 得到不同签名，这是“签名多样性”的来源，也是重签必须知道原 modifier 的原因。
- 关键差异：Apple arm64e 的返回地址用 `IB`（process-dependent code），函数指针用 `IA`，数据指针用 `DA/DB`；Linux 内核 `-mbranch-protection=pac-ret` 默认 `paciasp`（key A）。

### 2. 签名与校验的插入点

| 位置 | 典型指令 | 被保护对象 | 可否绕过 |
|---|---|---|---|
| 函数序言/尾声 | `pacibsp` / `autibsp` | 栈上 `LR` | 需重签或复用 |
| C++ 虚表 | `pacia` 后存入 `.data.rel.ro` | 虚函数指针 | 复用同签名的其他虚函数 |
| 回调表/`dispatch` | `paciza` 于注册时 | 函数指针 | 替换为同 key 合法函数 |
| 内核 `thread` 状态 | `pacibsp` 保存 `uss` | 异常返回地址 | 改 data-only 结构避开 |
| `setjmp`/`longjmp` | `paciasp` 存 `jmp_buf` | 恢复地址 | 同上 |

### 3. 利用侧：签名 gadget 与指针复用

- **复用（最稳）**：不自己签，直接把某个已签名指针搬到目标位置；要求两处 key 与 modifier 相同，常见于同结构体内部的函数指针互换。
- **签名 gadget**：目标二进制里找 `pacia x0, x1; ret` 一类，把可控参数送进去得到合法签名；问题是 gadget 内 key 固定，仍受 modifier 限制。
- **签名预言机**：用户态若有 `ptrauth_sign_*` 导出（macOS 的 `ptrauth` 接口、iOS 的 `__ptrauth` 运行时）可直接签，但需要能调用的上下文。
- **corrupter + signer**：先用内存破坏改数据，再让程序自己在正常路径上签名（如注册回调），两步组合得到任意签名指针。
- **PACMAN**：利用推测执行把 `aut` 失败后的执行窗口做成侧信道（缓存/计时），在 A12/A13 上可绕过校验，需要精确 cache 探测与重试；M1 之后受影响面收窄（需实测）。

### 4. MTE：标签、指令与检查时机

- 每 16 字节 granule 有 4 位 allocation tag，指针高 8 位里低 4 位是 address tag（`TBI` 放宽了高位）；访问时比较两者。
- 指令：`IRG`（生成随机 tag）、`STG/LDG`（带 tag 的存取）、`STZG`（store 并清 tag）、`GMI`（取 tag），`ADDG/SUBG`（改 tag 偏移）。
- 同步模式 `PR_MTE_TCF_SYNC`：违规立刻 fault（`SEGV_MTESERR`）；异步模式 `PR_MTE_TCF_ASYNC`：硬件置 tag-check 位，内核在返回用户态/调度时检查（`SEGV_MTEAERR`），崩溃点滞后。
- Linux 用户态开启：`prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE|PR_MTE_TCF_SYNC|标签掩码, 0,0,0)`，映射要 `PROT_MTE`；未 `PROT_MTE` 的页访问带 tag 指针会 fault。
- MTE 是**检测器**而非隔离：它能抓线性/越界/悬垂访问，但不阻止攻击者读数据本身；同 tag 的重分配仍然“合法”。

### 5. BTI：间接跳转的落点约束

- `BTI c`（call）、`BTI j`（jump）、`BTI jc`（两者）标记合法落点；间接 `br` 时检查 `PSTATE.BTYPE`，落点不是 `bti` 即 `BRK`。
- 只约束间接分支，不约束 `ret`（返回由 PAC 保护）与直接分支；所以 BTI 常与 PAC 一起用，`-mbranch-protection=standard` = `pac-ret+bti`。
- 绕过思路：跳到任意 `bti c` 后再用紧随其后的短跳/`br x` 继续；或在 `bti` 目标函数体内找可用 gadget。BTI 提高门槛，但不改变“有任意写就能改数据”的事实。

### 6. Apple 与 Linux 的差异

| 维度 | Apple arm64e | Linux arm64 |
|---|---|---|
| 返回地址 key | `IB`（process-dependent code） | `IA`（`paciasp`） |
| 指针签名 ABI | `__ptrauth` 限定符 + 运行时 | `-mbranch-protection`，编译器自动 |
| 用户态可签 | 有 `ptrauth_*` 接口（受限） | 一般无导出接口 |
| MTE | 未对第三方 App 开放（仅内核/研究设备，需实测） | Android 12+ / Pixel 8 起可用 |
| BTI | 系统库广泛启用 | 发行版可选（`-z force-bti`） |

## 攻击链与解题流程

### Step 1：判定缓解组合

```bash
readelf -n ./chall | grep -A2 "AArch64 Feature"
objdump -d ./chall | grep -E "pacibsp|bti|irg|stg" | head -n 20
```

前提：能读二进制。失败分支：strip + 静态链接时改看 `.note.gnu.property`；仍无信息就动态跑一次看崩溃 `si_code`。

### Step 2：定位可控的签名对象

- 栈溢出：目标是 `LR` 槽位，注意 `pacibsp` 在序言签名的是“当时的 LR”，覆盖后 `autibsp` 失败。
- 堆溢出/UAF：目标是结构体里的函数指针（虚表、回调），注意这些指针在写入时已被 `pacia` 签过。
- 判据：能同时控制“指针值”和“它被签名时的 modifier”才可能重签；只能控制值就找复用。

### Step 3：处理签名

```asm
; 复用型：把同结构里已签名的 ptr_a 搬到目标槽位
ldr x9, [x19, #0x18]      ; 已签名的合法回调
str x9, [x19, #0x40]      ; 覆盖目标槽位，签名仍有效

; 重签型：需 key 与 modifier 匹配的 gadget
; 目标二进制/库中搜索：pacia x0, x1 ; ret
```

前提：复用要求 key+modifier 一致；重签要求 gadget 可达且参数可控。失败分支：`autia` 后地址变 `0x00xx...` 说明签名不匹配，观察 `XPACI` 后的真实地址确认差在哪。

### Step 4：MTE 场景的额外一步

```c
// 触发前把自己的缓冲区贴上目标 tag（需可写该映射）
void *p = __builtin_align_up(buf, 16);
asm volatile("irg %0, %0, %1" : "+r"(p) : "r"(tag));
// 或将越界目标重分配为同 tag 对象，使检查通过
```

前提：攻击者能在自己地址空间内改 tag（普通内存写 + `stg`）。失败分支：`SEGV_MTESERR` 说明目标页无 `PROT_MTE` 或 tag 不匹配；异步模式崩在别处，用 `dmesg` 找 `Tag check fault` 记录。

### Step 5：QEMU 复现与验证

```bash
qemu-aarch64 -cpu max,pauth=on,mte=on -L /usr/aarch64-linux-gnu ./chall
# 交叉编译带缓解的样本
aarch64-linux-gnu-gcc -mbranch-protection=standard -O0 -o chall chall.c
```

前提：QEMU ≥ 7.0 支持 `pauth`/`mte`（需实测具体版本）。失败分支：`-cpu max` 不含 `mte` 时用 `-cpu max,sve=off,mte=on`；仍不行则改用真机/Android 模拟器。

## 常见变体与绕过

- **只签返回地址**：`pac-ret` 只保护 `LR`，若能把栈上保存的 `FP`/`callee-saved` 指针玩出花，可不碰签名。
- **data-only**：改 `cred`、改权限位、改长度字段，完全绕开控制流完整性；PAC 时代最实用。
- **PAC 冲突**：同地址不同 modifier 产生不同签名，暴力枚举 16 位 modifier 在本地可行、远程不可行（除非有预言机）。
- **MTE tag 碰撞**：4 位标签，随机重分配有 1/16 概率天然匹配；批量重试是现实绕过手段。
- **BTI + JOP**：落到合法 `bti c` 后用函数体内 gadget 拼 JOP；BTI 不检查 `ret`，`ret2csu` 类技巧仍可用。
- **模拟器陷阱**：QEMU 的 `pauth` 实现是把签名当常量异或，不能反映真机 key 随机性，本地“跑通”不代表真机可用。

## 工具与脚本模板

### 检测缓解

```bash
#!/usr/bin/env bash
B=$1
echo "[*] machine: $(readelf -h "$B" | awk '/Machine/{print $2,$3}')"
echo "[*] pac insns: $(objdump -d "$B" | grep -cE '\b(pacibsp|autibsp|pacia|autia)\b')"
echo "[*] bti insns: $(objdump -d "$B" | grep -cE '\bbti\b')"
echo "[*] mte insns: $(objdump -d "$B" | grep -cE '\b(irg|stg|ldg|stzg)\b')"
readelf -n "$B" | grep -iE "BTI|PAC" || true
```

### 找签名 gadget

```bash
# 需要 binutils 支持 pauth 反汇编（2.30+）
objdump -d ./libchall.so | grep -B2 -A2 -E "^\s+[0-9a-f]+:\s+(pacia|paciza|pacda)\s"
```

### pwntools 交互骨架（需实测偏移）

```python
from pwn import *
context.arch = 'aarch64'
elf = ELF('./chall', checksec=False)
p = process(['qemu-aarch64', '-cpu', 'max,pauth=on', './chall'])
# 覆盖 LR 前后各打印一次，确认 autibsp 是否被触发
p.sendline(cyclic(0x40))
print(p.recvall(timeout=2))
```

## 易错点与验证

| 易错点 | 现象 | 如何确认假设 |
|---|---|---|
| 把签名值当普通地址 | `ret` 跳到 `0x00xx...` | 先 `XPACI` 比对真实地址 |
| 以为 `paciasp` 保护全部寄存器 | callee-saved 仍可改 | 反汇编确认只有 `LR` 被签 |
| 改完指针忘了 modifier | 校验失败但地址正确 | 同函数不同调用点的 modifier 不同 |
| MTE 异步模式定位错崩溃点 | 崩溃在后续无关代码 | 看 `si_code` 与 `dmesg` 的 tag fault 记录 |
| 在 QEMU 验证后直接上真机 | 真机 PAC 失败 | QEMU 的 pauth 是简化实现 |
| 忽略 BTI 落点 | 间接跳转 `BRK` | 落点必须是 `bti c/j/jc` |
| 在无 `PROT_MTE` 页上用带 tag 指针 | 立刻 fault | `mprotect` 加 `PROT_MTE` 后再试 |

## 进阶方向

- 研究 Apple `ptrauth` ABI 的 discriminator/address-diversity 设计，找同 key 下可复用的指针族。
- 跟踪 PACMAN 在 M1/M2 上的可行性变化，以及硬件对推测窗口的收敛。
- MTE 的 tag 管理与 `kasan` 的 `hw_tags` 模式结合，分析真实漏洞在 MTE 下的可利用性下降幅度。
- 关注 Android 的 `MTE` + `GKI` 组合，以及内核态 MTE（KMTE）在 Pixel 上的落地情况。
- BTI 与 CFI（`-fsanitize=cfi`）叠加后的 JOP 空间测量。

## 参考来源

- [Linux 内核：AArch64 指针认证](https://docs.kernel.org/arch/arm64/pointer-authentication.html) — 访问于 2026-12-03
- [Linux 内核：AArch64 MTE](https://docs.kernel.org/arch/arm64/memory-tagging-extension.html) — 访问于 2026-12-03
- [Project Zero: Examining Pointer Authentication on the iPhone XS](https://projectzero.google/2019/02/examining-pointer-authentication-on.html) — 访问于 2026-12-03
- [PACMAN: Attacking ARM Pointer Authentication with Speculative Execution](https://cap.csail.mit.edu/sites/default/files/research-pdfs/PACMAN-%20Attacking%20ARM%20Pointer%20Authentication%20with%20Speculative%20Execution.pdf) — 访问于 2026-12-03
- [PACMAN 项目主页](https://pacmanattack.com/) — 访问于 2026-12-03
- [Arm Architecture Reference Manual (DDI 0487)](https://developer.arm.com/documentation/ddi0487/latest/) — 访问于 2026-12-03
- [GCC AArch64 选项（-mbranch-protection）](https://gcc.gnu.org/onlinedocs/gcc/AArch64-Options.html) — 访问于 2026-12-03
- [Android：Arm Memory Tagging Extension](https://source.android.com/docs/security/test/memory-safety/arm-mte) — 访问于 2026-12-03
