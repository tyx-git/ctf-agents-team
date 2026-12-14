---
title: "CTF Pwn - 滚动 XOR 与位置相关密钥"
categories: ["pwn"]
topics:
  - "位置相关 XOR key schedule"
  - "滚动寄存器链与密钥流周期"
  - "熵与自相关检测面"
  - "解码 stub 的地址自举"
  - "坏字符复核与参数契约"
signals:
  - "输入只允许 [A-Za-z0-9] 或可打印字符，但仍要求执行代码"
  - "程序 mmap/mprotect 出可写可执行页后 read/memcpy 再跳转"
  - "解码 stub 内出现 call $+5 / pop 或 lea reg,[rip+disp] 自举"
  - "密文熵接近 8.0 bit/byte 但长度规整、无压缩头"
  - "同一份密文解码两次结果不同或第二次崩溃"
  - "题面给出 seed / offset / 页号等密钥生成参数"
  - "目标环境开启 CET、mseal、ACG 或 MAP_JIT 写保护"
load_when: "题目出现位置相关密钥流的自解码入口、需要判断滚动 XOR 编码是否可行以及如何在字符集与内存权限约束下落地时加载本文"
---

# CTF Pwn - 滚动 XOR 与位置相关密钥

> **适用版本**：Linux 4.19–6.16（x86-64/ARM64，`mseal` 自 6.10 起生效）；Windows 10 1709–11 24H2（ACG/CET 策略）；macOS 10.14+（`MAP_JIT`）
> **最后更新**：2026-12-14
> **覆盖**：滚动寄存器链与 offset/页号/计数三类位置相关密钥的构造、自举、坏字符复核与检测面分析
> **参考**：pwnlib.encoders、Unicorn/Capstone、YARA `xor` 修饰符
> **边界**：本文只讲 XOR 族密钥流；加法/减法链见 `pwn-shellcode-add-sub-chain.md`，旋转与字节置换见 `pwn-shellcode-ror-permutation.md`，纯字母数字表约束见 `pwn-shellcode-alphanumeric-x64.md`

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

1. **看到过滤谓词是 `isalnum` / `[A-Za-z0-9]` / "只允许可打印"，却仍要求执行任意代码** → 意味着原始 shellcode 必须整体变形，且解码 stub 自身的每个字节也要过同一套过滤 → 下一步把过滤函数抄成可执行谓词，而不是凭题面描述猜禁集。
2. **看到 `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)` 或 `mprotect(..., PROT_EXEC)` 紧跟 `read`/`memcpy`** → 意味着存在"先写后跳"的自解码落点，编码器可以原地展开 → 下一步确认映射大小、页对齐与是否允许跨页写入。
3. **看到 `jmp rsp`、`call rax`、`push buf; ret` 一类转移** → 意味着栈/堆缓冲区就是执行入口，编码后仍要保留"入口第一条指令可自举"的性质 → 下一步用 `ROPgadget` 找替代跳板，预防 CET 下 `jmp rsp` 触发 `#CP`。
4. **看到二进制被 strip 且导入表极小（只有 `read`/`mmap`/`write`）** → 意味着这是 shellcode 运行器题型，考点全在编码与坏字符，不在漏洞本身 → 下一步跳过逆向细节，直接测字符集、长度上限与目标页权限。
5. **看到入口是 `scanf("%s")`、`fgets`、`strcpy`、`json.loads`、URL 解码中的任意一种** → 意味着 `\x00`、`\n`、`\r`、空格、`%`、`&`、`"` 会被二次截断或转义 → 下一步把"传输层字符集"与"程序层字符集"分开建模，两层禁集不同。
6. **看到密文熵接近 8.0 bit/byte 且长度规整** → 意味着高熵不是强加密的证据，XOR 族同样能把熵拉到 8 → 下一步放弃用熵做判据，改用自相关与已知明文比对。
7. **看到 stub 里有 `call $+5` / `pop` 或 `lea reg,[rip+disp]`** → 意味着 key 绑定解码器自身地址（位置相关），换基址即失效 → 下一步记录 stub 的运行时地址，而不是文件偏移。
8. **看到同一份密文解码两次结果不同，或第二次直接崩** → 意味着 key 里含调用计数或页号，解码不可重入 → 下一步用单步执行确认真实写入范围，再决定是否要做幂等改写。
9. **看到题面直接给出 seed / offset / 页号等参数** → 意味着密钥流可离线重建，属于"复算型"而非"暴力型" → 下一步先复算首 16 字节 key 与密文异或，确认明文头部是否落在合理指令上。
10. **看到 `seccomp`、`noexec` 挂载或 `memfd_create` 相关限制** → 意味着"新开可执行页"这条路被堵，解码必须发生在既有可执行页（如 `.text` 尾部空隙）→ 下一步读 `/proc/self/maps` 找可写且最终可执行的窗口。
11. **看到解码循环里出现 `div`/`idiv` 或浮点指令** → 意味着出题人试图用"非整数运算"制造不可逆的假象，实际仍是可逆参数链 → 下一步按指令逐步手算，不要被表面复杂度劝退。
12. **看到密文长度不是解码长度的整数倍，尾部还有填充** → 意味着存在长度自描述或向上取整，按整段解码会踩坏相邻数据 → 下一步先定位长度字段及其字节序，再决定尾段单独处理。

## 核心知识点

### 位置相关密钥流的三种生成方式

- **offset 型**：`k_i = S[(seed + i) & 0xff]`，`S` 由 seed 经一轮混淆（如 `rol/xor` 十数次）得到。优点是解码器只需保存 seed；缺点是表长与周期上限直接由 `& 0xff` 决定，payload 超过 256 字节必然重复。
- **页号/地址型**：`k_i = H(seed ^ (base >> 12)) ^ i`。同一份密文在不同基址下解出不同明文，天然抗离线复现；代价是解码器必须先自举拿到自身地址，且调试时要记录真实基址。
- **计数型**：`k_i = H(seed, counter++)`，第一次解码后计数器前进，二次解码得到垃圾。适合一次性利用，但会让本地重跑与远程重放都不稳定。
- 三者可叠加：`k_i = rol(S[(i ^ page) & 0xff], i & 7) ^ counter`。参数越多越难被离线还原，也越容易在比赛时限内自己写错，工程上建议最多叠两层。
- **seed 的可猜测性**：seed 若等于常量（`0xdeadbeef`、`0x1337`、日期），等价于公开密钥；CTF 里常见把 seed 藏在题面描述或二进制的字符串表里，先 `strings` 与 `grep -i seed` 一遍再动手。

| 生成方式 | 解码器需要知道的信息 | 周期上限 | 最常见翻车点 |
| --- | --- | --- | --- |
| offset 型 | seed（表由 seed 派生） | 256 或表长 | 长 payload 出现重复段 |
| 页号型 | 运行时 base 或段基址 | 与基址空间同阶 | 换机器/换页大小即失效 |
| 计数型 | 无（只能算一次） | 单向、不可重放 | 调试或重传后解出垃圾 |

### 滚动寄存器链与周期

- 常见链是 `k = rol(k, a) ^ b`（8/32/64 位状态），或 `k = k * A + C (mod 2^32)` 的 LCG；两者都只需两三条指令即可把当前 key 推进到下一个。
- 周期判据：解码长度 `L` 必须远小于链周期。32 位 `rol/xor` 链的实测周期通常在 2^16–2^24 量级，`L` 超过 64 KiB 时应换 64 位状态，否则密文里会出现可被自相关抓到的重复段。
- LCG 在 `mod 2^n` 下取得全周期的条件是 `C` 为奇数且 `A ≡ 1 (mod 4)`。不满足时周期骤降，典型表现是每 4096 字节左右出现一段肉眼可辨的重复纹理。
- **8 位状态与 32 位状态的取舍**：8 位链 `rol al, 3; xor al, b` 只有 256 种状态，周期最多 256 字节；要覆盖长 payload 必须用 32/64 位状态、每次只取低 8 位，但要写清"先取字节再推进"还是"先推进再取字节"，差一步就是整体错位。
- 验证方式：生成 `2L` 长度密钥流，求最小 `p` 使 `k[i] == k[i+p]` 对所有 `i < L` 成立；`p < L` 即判定不合格，直接换参数重来。

### 熵陷阱：为什么 XOR 后熵仍接近 8

- 单字节固定 key 的 XOR 是双射，字节直方图只是整体平移，熵完全不变。"熵高=已加密"的直觉在这类题里是错的，用 `binwalk -E` 得到的结论也仅能排除"整体压缩"。
- 真正可区分的是**分布形状**：固定 key 时直方图仍保留原 shellcode 的峰（大量 `0x00`/`0x90`/`0x48` 平移若干个位置），滚动链则把直方图抹平；因此"平坦直方图 + 高熵"更像滚动链，而非强密码。
- 自相关比熵可靠：重复 key 在 `lag = 周期` 处出现显著峰；合格滚动链在 `lag = 1..L` 上应接近随机基线（|ρ| < 0.1）。CTF 队伍里常见的错误是只测熵，结果把周期 16 的重复 key 当成"已经足够"。
- 已知明文攻击是解题主路径：shellcode 头部常有固定前缀（`execve` 调用序列、`/bin/sh` 字面量、`push`/`pop` 起手式），异或掉即可恢复一段密钥流，再用链参数向前外推；给出 seed 的题往往就是考这一步。
- **压缩与编码的混淆**：`binwalk -E` 上的"高熵平台"既可能是压缩体也可能是滚动 XOR；先用 `file` 与 `strings -n 4` 排除压缩，再用自相关区分"重复 key"和"真随机链"。

### 解码 stub 的地址自举

- `call $+5; pop rsi`：经典写法，但会引入 `E8 00 00 00 00`，其中 `0x00` 在字符串入口必被截断；只有在纯二进制入口（如 `read` 到栈）时才可用。
- `lea rsi, [rip + disp32]`：编码为 `48 8d 35 xx xx xx xx`，`disp32` 常含 `\x00`，可用指向自身的负偏移把小位移压到 1 字节以内以规避坏字符。
- `mov rsi, [rsp]`：进入 stub 时返回地址就在栈顶，零额外字节，但依赖"通过 `call` 进入"这一前提；`jmp` 进入时栈顶不是返回地址，直接读到垃圾。
- x87 `fnstenv` 取 EIP 的老套路在 x64 下不可用（无 32 位截断语义），仅出现在 i386 题；见到它基本可以判断题目年代或出题人抄了旧 writeup。
- 位置相关的 key 必须绑定**运行时地址**：`page = (uintptr_t)stub >> 12`，不能用文件偏移；调试时先 `vmmap` 记下真实基址，再和离线假设对齐。
- **`lea` 的 disp 基准**：RIP 相对寻址的基准是"下一条指令的地址"，stub 里若按"当前指令地址"计算，会系统性偏移 7 字节（`48 8d 35` + disp32）；这个偏差在页号型 key 里会被 `>> 12` 吸收，在页内偏移型 key 里必然暴露。

### 坏字符复核与密钥流字节检查

- 三处都要查：密文、密钥流、stub 指令字节。只查密文是 CTF 里最常见的翻车点——key 中含 `\x0a` 时程序在 `fgets` 处就断了，后面的解码逻辑根本没机会执行。
- 传输层与程序层要分开：URL 编码后的 `%0a` 到程序里已是 `\x0a`，两层的禁集不同；JSON 入口还要额外处理 `"`、`\`、`/`。
- 复核脚本应输出"第几偏移、哪个字节、违反哪条规则"，而不是只返回布尔值；否则参数一多就无从定位。
- 若密钥流命中坏字符，用等价改写而非硬碰：`xor al, 0x0a` 可拆成 `xor al, 0x1b; xor al, 0x11`，两次异或的合成仍是 `0x0a`，而两个立即数都不在禁集；同理 `add al, k` 可拆成两条 `add`（见 `pwn-shellcode-add-sub-chain.md`）。
- **stub 自身的禁集**：即使密文干净，`mov rax, imm64`、`lea` 的 disp 也会塞进 `\x00`；正确做法是 `asm` 之后逐条反汇编复核，按指令粒度定位违规字节，而不是对整段做一次 `in` 判断。

### 解码范围、页边界与长度自描述

- **长度必须显式**：长度既可由寄存器传入，也可内嵌在密文头部；"解到遇到 `0x00` 为止"这种隐式约定在位置相关 key 下几乎必然越界，因为第一个解出的 `0x00` 可能只是数据而非终止符。
- **跨页写入**：目标缓冲区横跨两页而其中一页不可写时，崩溃发生在 `memcpy` 阶段而不是解码阶段；`mmap` 长度要按 `2 * PAGE_SIZE` 预留，或把 payload 压在单页内。
- **页内偏移单独建模**：`base >> 12` 只给出页号，页内偏移要用 `addr & 0xfff`；两者混用会让 key 在每个页边界处突然跳变，表现为"前三页正常、第四页起全是乱码"。
- **尾部残段**：以 8/16 字节为步长的解码循环，最后不足一步的字节必须单独处理；否则末尾 4–15 字节仍是密文，跳过去就是无效指令序列，而崩溃点通常落在解密区之外，极易误判为"长度算多了"。
- **向前/向后解码的边界**：反向解码器要先 `lea` 到 `buf + len` 再递减，`len` 为 0 时会出现"解码一个字节"的经典 off-by-one，测试用例里应显式包含空输入。
- **自检手段**：在 stub 末尾设断点，对目标页首尾各 16 字节与离线明文做 `cmp`；任何差异先怀疑长度与起点，再怀疑密钥，顺序反了会浪费大量时间。
- **长度与坏字符的耦合**：长度字段本身也可能是不可打印字节，CTF 常见做法是把长度拆成两个可打印字符（如 `len = (c0 - 0x30) * 10 + (c1 - 0x30)`），解码器里多一条算术指令即可。

### 时效性：当前版本窗口与失效分层

- **固定单字节 XOR key（2010 年前后的主流做法）**：已封堵。YARA 4.x 的 `xor` 字符串修饰符与 `math.entropy`、FLOSS 式字符串解密把"单字节平移"压缩成一条规则；长度超过 256 字节时按列频率分析几乎必然成功。
- **固定多字节重复 key（周期 ≤ 16）**：已封堵。自相关/汉明距离（Vigenère 式）在几十字节内即可定出周期，再按列做频率分析；只有 payload 短于周期时才偶然存活。
- **滚动寄存器链 + 位置密钥（本文主题）**：条件可用。成立条件为：链周期 > payload 长度、seed 不落在可猜测常量上、stub 结尾不出现 `jmp rsp`/`ret` 到数据页；任一条件破缺就退化成上面的已封堵形态。
- **Linux 6.10+ `mseal(2)`**：窗口自 2024-07 起。被 seal 的 VMA 拒绝后续 `mprotect` 权限变更，"先 RW 写入再改 RX"的两步法在 sealed 区域直接 `EPERM`；解码器必须假定目标页权限固定，或改走 `memfd_create`（3.17+）+ `fexecve` 路径。
- **Win10 1709+ ACG（`ProcessDynamicCodePolicy`）**：动态生成代码被拒；Win11 22H2+ 的 XFG 进一步要求间接调用目标符合函数原型哈希，`call` 到解码后缓冲区在 CFG 保护的模块内会直接失败。
- **Win11 24H2 用户态 shadow stack（CET）**：`ret` 必须与影子栈匹配，用 `push buf; ret` 迁移控制流的编码器在该环境 `#CP`；Linux 侧等价物见内核文档的 shstk 说明，判定依据是进程的 `x86_Thread_features`。
- **macOS 10.14+ `MAP_JIT`**：可执行映射需 `com.apple.security.cs.allow-jit`，写窗口由 `pthread_jit_write_protect_np` 控制；未签名的 JIT 页一写入即崩，位置相关 key 的"原地解码"在硬运行时下不成立。
- **检测侧迁移（2025）**：2025-03 IBM X-Force 的 reflective call stack 分析把"解码器执行完第一次调用的返回地址不落在任何模块 `.pdata`"当作强信号；只做字节变形、不修饰调用栈的方案在这个视角下等于裸奔。
- **ARM64 的 PAC/BTI（Android 12+、Linux 6.x，视编译选项与硬件）**：BTI 要求间接跳转落点是合法 `bti c`/`bti j` 指令，把控制流跳到"刚解完的纯数据"会触发分支异常；此路径条件可用，前提是入口页本身带 BTI landing pad 或用 `br` 之外的方式进入。

## 攻击链与解题流程

### Step 1 还原"输入 → 执行"的数据通路

**目的**：确认过滤谓词、拷贝长度与目标页权限，决定能否原地自解码。
**命令**：
```bash
checksec --file=./chall
./chall & pid=$!; grep -Ei 'rwx|heap|stack|chall' /proc/$pid/maps
```
**失败分支**：若不存在可执行页且 `mprotect` 参数由输入控制，改走"解码到 `.text` 尾部空隙"；若 `.text` 只读且无 `mprotect` 调用，放弃自解码，转 ROP 链内解码（参考 `pwn-shellcode-ror-permutation.md` 的寄存器中转思路）。
**判据**：`maps` 中出现 `rwx` 段，或存在可控参数的 `mprotect` 调用点，且缓冲区地址可由输入决定。

### Step 2 把字符集形式化为可执行谓词

**目的**：让编码器与复核脚本共用同一份禁集，避免"两处各写一遍、结果不一致"。
**命令**：
```python
bad = set(range(0x00, 0x20)) | {0x7f}
print(sorted(hex(b) for b in bad))
print([hex(i) for i in range(256) if chr(i).isalnum()][:8])  # 62 字节表
```
**失败分支**：若谓词依赖上下文（引号配对、JSON 转义、正则回溯），改为在真实入口处逐字节 fuzz，把结果分成"通过/被改写/被截断"三类再建模。
**判据**：256 个单字节输入在同一入口下两次测试结果一致，谓词可离线复现，不存在随机性。

### Step 3 选定 key schedule 并离线生成三份产物

**目的**：在完全不碰目标的前提下得到密文、密钥流与 stub，并完成坏字符自检。
**命令**：
```python
def ks(seed, n, a=5, b=0x3f):
    k, out = seed & 0xffffffff, bytearray()
    for _ in range(n):
        out.append(k & 0xff)
        k = (((k << a) | (k >> (32 - a))) & 0xffffffff) ^ b
    return bytes(out)
```
**失败分支**：若密文命中禁集，优先改 `b` 与初始 seed，其次换 8 位状态链；不要靠"多试几次"掩盖参数选择错误，那会让后面的复现无法解释。
**判据**：密文、密钥流、stub 三者与禁集的交集为空，且密钥流最小周期严格大于明文长度。

### Step 4 生成 stub 并单步验证自举

**目的**：确认 stub 拿到的 base 与离线假设一致，且解码起止范围不多不少。
**命令**：
```bash
gdb -q ./chall -ex 'set disassembly-flavor intel' -ex 'b *decode_entry' -ex run \
  -ex 'x/8i $pc' -ex 'p/x $rsi' -ex 'si 40'
```
**失败分支**：base 差一页通常是 `lea` 的 disp 基准算错（RIP 指向下一条指令而非当前指令）；解码范围越界表现为末 16 字节被写成 `0x00`，用 `x/16bx buf+len-16` 与离线结果对比即可定位。
**判据**：stub 结束时目标页内容与离线明文逐字节相等，且 `$rip` 已落在解码后第一条指令上。

### Step 5 端到端复现并记录失败面

**目的**：产出可重复的最小 PoC，同时留下"哪些环境会失效"的结论供队友复用。
**命令**：
```bash
python3 -c "from pwn import *; context.log_level='debug'; p=process('./chall'); p.send(open('enc.bin','rb').read()); p.interactive()"
getconf PAGE_SIZE; grep -m1 -i shstk /proc/cpuinfo
```
**失败分支**：本地通、远程不通时先比对 libc 与内核版本、页大小，再查远程是否开了 CET（`shstk`）或 seccomp；若远程页大小是 16K（部分 ARM64 机器），页号型 key 的粒度假设会整体失效。
**判据**：同一 PoC 连续 3 次运行结果一致，且在目标环境（容器/远程）复现成功，失败面已记录在案。

## 常见变体与绕过

1. **页号参与密钥**：`k_i = H(seed ^ (base >> 12))`。适用于 ASLR 开启、密文可能被离线分析的场景；失效条件是基址可预测（`no-pie`），此时退化为固定 key。
2. **调用计数参与密钥**：解码一次后计数自增。适用于一次性利用；失效条件是调试器多次重跑导致状态漂移，往往自己先崩在第二次解码。
3. **奇偶双链交错**：`k` 在两条链之间交替推进。适用于需要拉长周期又不想引入 64 位状态；失效条件是 payload 长度不足 2 时退化为单链。
4. **`rol` 后接 `xor imm8` 的两段链**：单条指令推进一个字节，stub 极短；失效条件是 `imm8` 命中禁集时必须拆成两条 `xor`，指令长度随即翻倍。
5. **反向解码（从尾到头）**：破坏线性反汇编与"从头模拟"的检测流程；失效条件是 stub 必须先 `lea` 到尾再递减，入口偏移错一位即整段解错。
6. **分段独立 seed**：每 16/32 字节一段，段头带明文段内偏移。适用于长 payload 且需要限制单点失败；失效条件是段长小于最短指令长度时会切断指令，必须整段落地后再跳。
7. **解码 + 字节置换组合**：先 XOR 再按表重排。适用于同时规避字符集与简单模式匹配；失效条件是置换后解码 stub 自身不能被移动，否则自举失效（见 `pwn-shellcode-ror-permutation.md`）。
8. **用 add/sub 替代 xor**：规避禁用 XOR opcode 的过滤规则。适用于检测方按 opcode 做黑白名单；失效条件是进位链必须按整段处理，逐字节解码会在借位处出错（见 `pwn-shellcode-add-sub-chain.md`）。
9. **SIMD 解码（`pxor`/`psubb`）**：16 字节一批，stub 更短、字节级特征更弱。适用于目标为 x86-64（SSE2 必有）；失效条件是 16 字节对齐要求让尾部分支变复杂，且 ARM64 需换成 `eor`/`sub` 向量形式。
10. **解码延迟/分片**：把解码拆到多个回调或信号处理里逐步完成。适用于需要规避"一次性大块写入"监控的场景；失效条件是失败分支极多，CTF 时限内通常不划算。
11. **密钥初值绑定长度字段**：`k0` 由明文长度参与计算，长度错一位则全段解错。适用于防止对手改长度试探；失效条件是长度字段本身也被加密，必须先解头再解体，实现复杂度翻倍。
12. **高低半字节分链**：低 4 位走链 A、高 4 位走链 B。适用于制造"看起来像压缩数据"的密文；失效条件是 x86 上做 nibble 级操作要额外掩码，stub 长度增加 30% 以上。
13. **密钥流复用寄存器对**：一次推进产出两个 key（如 `k` 与 `~k`），交替使用。适用于把 stub 指令数压到最少；失效条件是两半之间存在固定关系，已知明文下可同时解出两组，抗分析性反而下降。

## 工具与脚本模板

- `pwnlib.encoders.encoder.xor`：`python3 -c "from pwn import *; print(encode(asm(shellcraft.sh()), avoid=b'\x00'))"`，仅作基线与对照，不是最终方案。
- `pwnlib.asm.asm` + `context.arch`：生成 stub 后立刻用 `set(enc) & bad` 复核，避免手工拼接。
- `capstone`：解码后反汇编，确认指令边界与预期一致，尤其检查尾部分支是否被切断。
- `unicorn`：不启动进程即可模拟 stub，观察实际写入范围与寄存器终值，比 gdb 更适合批量试参数。
- `gdb`/`pwndbg`：`x/32i`、`vmmap`、`catch syscall mprotect`，用于确认权限切换时序。
- `rizin -AA` / `radare2`：静态查看 stub 的控制流与常量表，快速判断链是 8 位还是 32 位。
- `ROPgadget --only "jmp|call"`：寻找替代 `jmp rsp` 的跳板，绕开 CET 下的 `#CP`。
- `xxd -g1` / `hexdump -C`：逐字节核对禁集，配合 `grep -c` 统计命中次数。
- `binwalk -E`：只看熵曲线，用于排除整体压缩，不能证明编码器强弱。
- `yara`：用 `xor` 修饰符自测密文是否被现成规则命中，命中不等于方案失效，但说明特征面偏大。
- `getconf PAGE_SIZE`、`grep -i shstk /proc/cpuinfo`：确认页粒度与 CET 能力，决定位置相关 key 的建模方式。
- `perf stat -e instructions`：粗略比较 stub 指令数，异常少的 stub 往往意味着解码范围算错。
- `objdump -D -b binary -m i386:x86-64`：没有 ELF 头时直接反汇编裸缓冲，确认解码结果的首条指令与边界。
- `strace -f -e trace=mmap,mprotect,memfd_create`：确认运行器是否真的开了可执行页，以及权限切换的确切时序。
- `python3 -m pip show capstone unicorn`：核对模拟环境版本，旧版 capstone 对新前缀/AVX 编码会解码失败，造成"看起来像编码错误"的假象。
- `readelf -lW ./chall`：查 `.text` 段尾部是否有可复用的空隙，决定"原地解码"还是"另开页"。

```python
#!/usr/bin/env python3
# 滚动 XOR 密钥流自检：只读分析，不生成可执行载荷。
# 用法: python3 ks_check.py <cipher_hex> [seed] [rot] [xor_const]
import sys, math, collections

def rol32(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xffffffff if n else x

def keystream(seed, n, rot, kx):
    out, k = bytearray(), seed & 0xffffffff
    for _ in range(n):
        out.append(k & 0xff)
        k = rol32(k, rot) ^ kx
    return bytes(out)

def entropy(b):
    n = len(b) or 1
    return -sum((c / n) * math.log2(c / n) for c in collections.Counter(b).values())

def autocorr(b, lag):
    xs = [x - 128 for x in b]
    num = sum(xs[i] * xs[i + lag] for i in range(len(xs) - lag))
    den = sum(x * x for x in xs) or 1
    return num / den

def min_period(ks):
    # 返回密钥流的最小重复周期；半个长度内无重复则返回 None
    for p in range(1, len(ks) // 2 + 1):
        if all(ks[i] == ks[i + p] for i in range(len(ks) - p)):
            return p
    return None

def main():
    data = bytes.fromhex(sys.argv[1])
    seed = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x12345678
    rot = int(sys.argv[3], 0) if len(sys.argv) > 3 else 5
    kx = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x3F
    ks = keystream(seed, len(data), rot, kx)
    plain = bytes(a ^ b for a, b in zip(data, ks))
    print(f"len={len(data)} entropy={entropy(data):.3f} plain_entropy={entropy(plain):.3f}")
    print("keystream min period:", min_period(ks))
    peaks = [(lag, autocorr(data, lag)) for lag in range(1, min(65, len(data) // 2))]
    peaks.sort(key=lambda t: -abs(t[1]))
    print("top autocorr lags:", [(l, round(v, 3)) for l, v in peaks[:5]])
    bad = [(i, hex(b)) for i, b in enumerate(ks) if b in (0x00, 0x0A, 0x0D, 0x20)]
    print("keystream bad bytes:", bad[:10], "total:", len(bad))
    print("plain head:", plain[:16].hex())

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解码后首字节正常，随后立即 SIGSEGV | 密钥流偏移一位（stub 起点被算成密文起点 + 1） | 对比第一个非 `0x90` 字节与离线第 0 字节 |
| 本地能跑、远程在 `ret` 处崩溃 | 远程开了 CET shadow stack，`jmp rsp` 路径失效 | 查 `/proc/cpuinfo` 的 `shstk` 与进程 `x86_Thread_features` |
| 密文过了过滤但读入长度变短 | key 中含 `\x0a`，`fgets` 截断 | 统计密钥流里 `\x0a` 的偏移并与实际收到长度对照 |
| 熵接近 8 却仍被 YARA 命中 | stub 常量与公开样本一致，字节变形没覆盖到 stub | `yara -r rules.yar enc.bin`，再 `xxd` 定位命中区 |
| 自相关在 `lag=16` 处出现尖峰 | key 周期只有 16，链退化为重复 key | 生成 2L 密钥流求最小周期 p |
| `mprotect` 返回 `EPERM` | VMA 被 `mseal` 封住，或挂载带 `noexec` | 读 `/proc/self/maps` 的 VmFlags，看 `dmesg` 有无拒绝记录 |
| 32 位 `rol eax, cl` 结果与 Python 不一致 | CL 被硬件掩码到 5 位，stub 传了 ≥8 的偏移 | 在 gdb 里 `p $eax` 单步比对每次旋转结果 |
| 第二次解码崩溃或输出乱码 | key 含调用计数，解码本身不可重入 | 用相同输入连发两次，比较两次内存快照 |
| 头部 16 字节正确、中段解出原样字节 | 链在某处被重置（循环里误用了初值） | 在第 64/128 字节处下断点，比对当前 key |
| capstone 报 invalid 但程序能正常执行 | 解码从指令中间开始，或反汇编基址给错 | 用运行时 `$pc` 作基址重新反汇编 |
| ARM64 上解码成功但跳转即 SIGILL | 缺 `ic ivau`/`dc cvau`，指令缓存仍是旧内容 | 调用 `__builtin___clear_cache(buf, buf+len)` 后重测 |
| 解码后能执行但立即 `SIGSYS` | seccomp 已装，解码本身没问题，过滤拦了后续系统调用 | `strace -e trace=%process,%network` 看被杀的是哪一次调用 |

## 进阶方向

- **组合编码**：XOR 链 + 字节置换 + 加法链，参数彼此独立、分别验证；组合后熵与直方图都接近随机，但失效面也叠加（见 `pwn-shellcode-add-sub-chain.md`、`pwn-shellcode-ror-permutation.md`）。
- **自修改解码**：解码后需要 `__clear_cache`（ARM64 为 `dc cvau`/`ic ivau`）或 `FlushInstructionCache`，并考虑 W^X 与 `mseal` 的时序；这是自修改解码器主题的核心。
- **嵌套与分段**：第一层只解第二层 stub，静态只见一层；代价是失败分支成倍增长，适合赛题而非一次性利用。
- **哈希驱动**：`k_i = H(seed, i)` 去掉可提取的长密钥表，把成本转移到 seed 体积与实现开销；SHA-256 每 32 字节一次压缩，链参数不再可外推。
- **检测侧对抗**：把"解码器调用链"当作一等公民研究，量化"stub 返回地址落在合法模块"的实现代价；2025 年之后的思路基本都转向这一层。
- **跨架构**：ARM64 用 `ror w, w, #imm` 与显式缓存维护；RISC-V 无 rotate 需 `sll/srl/or` 组合，或依赖 Zbb 的 `rori`。
- **与 ROP 结合**：极小缓冲区（<32B）先 ROP 迁移到可写页再解码，入口约束与字母数字编码的取舍见 `pwn-shellcode-alphanumeric-x64.md`。
- **解码后自校验**：在明文尾部附 4 字节 FNV/CRC，解码器算一遍再决定跳不跳；失败即静默退出，避免"半解码态"被对手 dump 成规则素材。
- **参数—特征面曲线**：用 Unicorn 批量生成不同链参数的变体，统计 YARA 命中率与自相关峰值，得到可量化的"隐蔽性代价"，而不是凭感觉选参数。
- **与 fileless 载体结合**：解码器本身由 `memfd_create` 承载、经 `fexecve` 执行；此时位置 key 最好绑定 fd 内容哈希，而不是进程地址（跨主题，注意与 io_uring/eBPF 篇的边界）。
- **写测试用例的最小集**：空输入、长度 1、长度恰好等于周期、长度跨页、含 `\x00` 的明文，五个用例覆盖绝大多数 off-by-one。

## 参考来源

1. [pwnlib.encoders — Encoding Shellcode](https://docs.pwntools.com/en/stable/encoders.html)（访问于 2026-12-14）
2. [pwnlib.shellcraft.i386 — Shellcode for Intel 80386](https://docs.pwntools.com/en/stable/shellcraft/i386.html)（访问于 2026-12-14）
3. [x86 and amd64 instruction reference（Felix Cloutier）](https://www.felixcloutier.com/x86/index.html)（访问于 2026-12-14）
4. [English Shellcode（Mason et al., CCS 2009）PDF](https://www.cs.jhu.edu/~sam/ccs243-mason.pdf)（访问于 2026-12-14）
5. [English shellcode, CCS '09 论文页](https://dl.acm.org/doi/10.1145/1653662.1653725)（访问于 2026-12-14）
6. [Writing YARA rules](https://yara.readthedocs.io/en/latest/writingrules.html)（访问于 2026-12-14）
7. [mprotect(2) — Linux manual page](https://www.man7.org/linux/man-pages/man2/mprotect.2.html)（访问于 2026-12-14）
8. [Control-flow Enforcement Technology (CET) Shadow Stack — Linux kernel docs](https://docs.kernel.org/arch/x86/shstk.html)（访问于 2026-12-14）
9. [Reflective call stack detections and evasions — IBM X-Force](https://www.ibm.com/think/x-force/reflective-call-stack-detections-evasions)（访问于 2026-12-14）
