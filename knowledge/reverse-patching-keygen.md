---
title: CTF Reverse - Patch 与 Keygen：符号执行、校验和修复与反调试绕过
categories:
  - reverse
topics:
  - angr
  - z3
  - patch
  - keygen
  - checksum
  - 反调试
  - frida
signals:
  - keygen
  - patch
  - angr
  - z3
  - checksum
  - crc
  - IsDebuggerPresent
  - ptrace
load_when: 需要绕过输入校验、生成注册码、patch 二进制或修复校验和时加载，含 angr/z3 建模、反调试绕过与重打包流程。
---

# CTF Reverse - Patch 与 Keygen：符号执行、校验和修复与反调试绕过

> **适用版本**: angr 9.2，z3 4.13，frida 16.x，Ghidra 11.2，Python 3.10–3.13
> **最后更新**: 2026-12-14
> **覆盖**: angr 符号执行与超时治理、z3 约束建模、静态 patch 点选择、CRC/自定义校验和修复、反调试与反篡改绕过、keygen 生成
> **参考**: angr 文档、z3 指南、LiveOverflow patch 教程、HackTricks 反调试、frida 文档
> **边界**: 纯算法还原见 `knowledge/reverse-angr-symbolic.md`；PE 结构与导入表见 `knowledge/reverse-pe-basics.md`；脱壳见 `knowledge/reverse-unpacking.md`。

## Table of Contents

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

「要你输入一个字符串，程序说对/错」的题，先判断它属于哪一类：

| 现象 | 类型 | 首选手段 |
| --- | --- | --- |
| 输出 `Correct!`/`Wrong` | 字符串比较 | 静态找常量或 patch |
| 无输出，只有退出码 | 隐式校验 | 动态 trace 退出点 |
| 输入被逐字节处理 | 循环比较 | angr 或 z3 |
| 有 `ptrace`/`IsDebuggerPresent` | 反调试 | 先绕过再分析 |
| 提示 `checksum`/`CRC` | 完整性校验 | patch 后修校验和 |
| 网络校验（远程） | 服务端判定 | 本地复刻算法 |

判读要点：**能静态定位比较点就别上符号执行**。angr 在「循环 32 次、每次一个字节」的场景下会指数爆炸；先用 Ghidra 读 10 分钟，往往比调参 2 小时快。

```bash
file chall && checksec --file=chall
strings -n 6 chall | grep -iE 'correct|wrong|flag|serial'
objdump -d -M intel chall | grep -nE 'cmp|jne|je ' | head -40
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `cmp` 后紧跟 `jne` 到失败块 | 单点校验 | patch `jne`→`nop` 或改条件 |
| 循环里逐字节 `cmp` | 逐字节校验 | 提取每字节常量或 angr |
| `strlen` 后比较长度 | 长度先行 | 先满足长度再解内容 |
| 大量 `xor`/`rol` | 变换后比较 | 逆变换或符号执行 |
| 出现 `IsDebuggerPresent` | 反调试 | patch 返回 0 |
| 出现 `ptrace` | 反调试（Linux） | patch `ptrace` 调用或 `LD_PRELOAD` |
| 末尾算 CRC | 完整性 | 改完重算 |

推断的关键是「校验发生在哪一层」：比较常量、比较变换结果、比较哈希、还是远程比较。四类对应四种完全不同的解法。

## 核心知识点

### 1. angr 基础：状态、find/avoid 与超时

angr 把程序当「状态机」，从入口开始符号执行，直到命中目标地址：

| 概念 | 含义 | 常用 API |
| --- | --- | --- |
| Project | 被分析的程序 | `angr.Project(path, auto_load_libs=False)` |
| State | 寄存器/内存/路径约束的快照 | `project.factory.entry_state()` |
| SimulationManager | 状态集合与调度 | `project.factory.simgr(state)` |
| find | 命中即停（成功） | `simgr.explore(find=addr)` |
| avoid | 命中即丢（失败） | `simgr.explore(avoid=addr)` |
| stdin | 符号化输入 | `state.posix.sym_stdin` 或 `claripy.BVS` |
| constraint | 路径约束 | `state.solver.constraints` |

**为什么这么排**：前三行是「分析对象」，决定从哪开始、怎么推进；中间两行是「目标定义」，是 angr 的核心语义；后两行是「输入与约束」，决定怎么把「输入」变成可求解的符号。做题顺序：先定位成功/失败地址，再决定输入符号化方式，最后才调参。

`auto_load_libs=False` 必须加：默认会加载 libc 等共享库，符号执行会钻进库函数里，慢几个数量级。

`explore` 的本质是「广度优先 + 状态剪枝」，`num_find` 控制找几个解，`find` 可以是地址、地址列表或 lambda。找到后 `simgr.found[0].posix.dumps(0)` 拿 stdin 的具体值。

超时治理的三板斧：`simgr.explore(..., num_find=1)` 找到即停；给状态加 `state.solver.timeout`；用 `veritesting=True` 开启符号执行的「路径合并」，能把循环展开的复杂度降一个量级。

`avoid` 要写「失败分支的地址」，不是「成功地址的补集」。写错会让 angr 走进无关路径，表现为「跑了很久没结果」。

大输入（>32 字节）时，逐字节符号化会爆炸。可行替代：先静态读出变换（如 `xor` 常量），用 z3 建一维约束；或把输入切成若干段，分段求解再拼接。

### 2. z3 建模：从反汇编到约束

z3 适合「已知算法、未知输入」的场景，把每个字节建成 `BitVec(8)`：

| 步骤 | 做法 | 注意 |
| --- | --- | --- |
| 建变量 | `[BitVec(f'x{i}', 8) for i in range(n)]` | 位宽必须匹配 |
| 转写运算 | `x ^ 0x13`、`RotateLeft(x, 3)` | 有符号/无符号要区分 |
| 加约束 | `s.add(x[0] == ord('f'))` | 可分批加 |
| 求解 | `s.check()` → `sat/unsat` | 先 `check` 再 `model` |
| 取值 | `s.model()[x[i]].as_long()` | 转回 int |
| 超时 | `s.set(timeout=60000)` | 毫秒 |

**为什么这么排**：前三行是「建模」，把二进制语义翻译成逻辑式；中间两行是「求解」，是 z3 的核心接口；最后两行是「工程化」，决定能不能在比赛时间内跑完。做题顺序：先逐条抄反汇编，再补约束，最后才调超时。

`BitVec` 的位宽决定溢出语义：8 位加法自动模 256，与 x86 的 `add al, imm8` 一致；但 `BitVec(32)` 的乘法不会自动截断到 8 位，跨位宽运算要显式 `Extract`。

有符号比较用 `x < y` 在 z3 里是「有符号」，无符号要用 `ULT`/`UGT`。反汇编里的 `jl`/`jb` 对应关系搞反，约束就全错。

`RotateLeft`/`RotateRight` 是循环移位，`LShR` 是逻辑右移（高位补 0），`>>` 是算术右移。x86 的 `shr`/`sar` 分别对应两者，混淆题最爱在这上面做文章。

约束分批加的好处：先加「长度 + 前缀」把解空间压小，再逐步加复杂约束；一次性全加会让求解器在早期就陷入组合爆炸。

`solver.constraints` 可以导出当前全部约束，用于「把 angr 找到的路径约束交给 z3 复核」——这是两种工具联动的常见做法。

### 3. 静态 patch：选点、指令长度与 jmp vs nop

patch 的本质是「改控制流或改数据」，选点决定成本：

| 目标 | 改法 | 代价 |
| --- | --- | --- |
| 跳过反调试 | `call ptrace` → `xor eax,eax; nop...` | 需保持指令长度 |
| 让比较恒真 | `jne` → `je` 或 `nop` | 1–2 字节 |
| 跳过整段校验 | 函数开头 `ret` | 1 字节 |
| 强制走成功分支 | `jmp success` | 2/5 字节 |
| 改常量 | 直接改立即数 | 与原指令等长 |
| 禁用校验和 | 找校验函数 `ret` | 1 字节 |

**为什么这么排**：前三行是「控制流改写」，从局部到整体；中间两行是「数据改写」，最省事；最后一行是「完整性对抗」，是 patch 之后必须处理的收尾。做题顺序：先想「能不能改数据」，再想「改一个跳转」，最后才整段替换。

`jmp` 与 `nop` 的取舍：`nop` 保留原指令的副作用（比如 `cmp` 仍执行），只是不跳转，适合「比较结果还要用」的场景；`jmp` 直接改流向，适合「整段逻辑都不要」。`nop` 的代价是要把原跳转指令的字节全部填成 `0x90`，长度必须精确。

x86 的短跳转 `EB xx` 是 2 字节、近跳转 `E9 xx xx xx xx` 是 5 字节；把 2 字节的 `jne` 改成 5 字节的 `jmp` 会覆盖后续指令，必须找「代码洞」或改写成等长的条件反转（`jne`→`je` 最省事）。

ARM64 的 `B`/`BL` 是 4 字节定长，patch 时不用考虑变长问题，但要注意 `B.NE` 的条件码在最高 4 位；把 `b.ne` 改成 `b` 只需改条件码字段。

patch 后的验证：用 `objdump -d` 看反汇编是否「从正确边界开始」。若反汇编出现 `(bad)` 或明显错位，说明指令长度算错了。

### 4. 校验和修复：CRC、PE 校验与自定义

改完二进制，完整性校验会拦：

| 校验类型 | 位置 | 修复方式 |
| --- | --- | --- |
| CRC32 | 程序内自算 | 复刻算法重算并写回常量 |
| PE `CheckSum` | OptionalHeader | `pefile` 重算 |
| 文件大小/哈希 | 启动时比对 | 同步改内嵌值 |
| 段校验（.text） | 自定义 | 找校验函数 patch 掉 |
| 签名（Authenticode） | 证书 | 删签名或重签 |
| 自校验循环 | 运行期 | patch 比较点 |

**为什么这么排**：前两行是「外部工具可算」的校验，修复成本最低；中间三行是「程序内嵌」的校验，要先定位再复刻；最后一行是「运行期」校验，patch 点最灵活。做题顺序：先看有没有 PE 校验和，再看程序内是否内嵌 CRC 常量，最后才处理运行期自校验。

PE 的 `CheckSum` 算法是「16 位累加 + 进位回卷 + 文件长度」，`pefile` 的 `PE().OPTIONAL_HEADER.CheckSum` 可直接读写；但很多程序根本不检查它，先确认再修。

CRC32 的常见变体：初值 `0xFFFFFFFF`、多项式 `0xEDB88320`（反射）或 `0x04C11DB7`（非反射）、末尾是否异或。四个参数任一不同，结果就不同；用 `crcmod` 试参数比手写快。

内嵌哈希的定位：在二进制里搜「已知明文段」的哈希值（比如 `.text` 的 SHA256），找不到就 hook 运行期比较。`frida` 的 `Interceptor.attach` 能直接打印两边值。

签名校验的绕过：Windows 上删除 `IMAGE_DIRECTORY_ENTRY_SECURITY` 项，或 patch `WinVerifyTrust` 的返回值；Linux 上通常没有内核级签名校验，重点在程序内自校验。

校验和的「依赖链」要一次理清：文件头校验和可能只覆盖头部、CRC 可能只覆盖 `.text`、哈希可能覆盖整文件。改一处而漏算另一处，表现是「启动时随机退出」或「某些功能失效」。把每个校验的覆盖范围写成表，patch 时逐项勾掉，是最稳的做法。

校验函数本身也可能被 patch：与其重算 CRC，不如让校验函数「恒返回成功」。代价是它可能被别处调用（比如导出功能），要确认调用点。

工具层面的两个便利：`lief` 能直接改 PE/ELF 的结构并重算校验和；`pefile` 的 `PE().write()` 会保留原始结构、只改动指定字段，比手算偏移安全得多。

### 5. 反调试与反篡改的绕过

反调试是「让你看不见」，绕过它是分析的前置条件：

| 手法 | 平台 | 绕过 |
| --- | --- | --- |
| `IsDebuggerPresent` | Windows | patch 返回 0，或改 PEB |
| `CheckRemoteDebuggerPresent` | Windows | patch 返回值 |
| `NtQueryInformationProcess` | Windows | hook 或 patch 判断 |
| `ptrace(PTRACE_TRACEME)` | Linux | patch 调用，或 `LD_PRELOAD` |
| `/proc/self/status` TracerPid | Linux | hook `fopen`/`read` |
| 时间差检测 | 跨平台 | hook `clock_gettime`/`QueryPerformanceCounter` |
| 硬件断点检测 | 跨平台 | 清 DR 寄存器或换软件断点 |
| 代码段自校验 | 跨平台 | patch 比较点或重算 |

**为什么这么排**：前三行是「Windows 用户态经典三件套」，绕过成本低；中间三行是「Linux 与时间侧信道」，需要 hook；后两行是「更隐蔽的检测」，往往要结合动态调试。做题顺序：先 `strings` 找反调试字符串，再按平台套对应绕过。

Windows 的 `IsDebuggerPresent` 读 `PEB->BeingDebugged`，patch 函数返回 0 最直接；`NtQueryInformationProcess` 的 `ProcessDebugPort`（类 7）要 hook 才能改返回值。

Linux 的 `ptrace(PTRACE_TRACEME)` 在已被调试时会失败，程序据此判断；patch 成「直接返回 0」即可，或 `LD_PRELOAD` 一个同名函数返回 0。

时间差检测靠「单步执行耗时异常」，绕过方式是 hook 时间函数返回固定值，或 patch 比较阈值。注意：patch 阈值会让「正常慢机器」也误判，测试时要在干净环境跑。

代码段自校验在启动时算 `.text` 的哈希并与内嵌值比对；patch 后必须同步改内嵌值，否则一启动就退出。定位方法是「搜哈希常量」，或 hook `memcmp` 看两边。

反篡改还包含「检测内存是否被改」：程序可能算自身代码段的运行期哈希，与磁盘副本比对。这种情况下静态 patch 反而会触发，正确解法是「运行期 hook 写入前后做还原」，或者直接 patch 掉检测函数。

Windows 的 PEB 里 `BeingDebugged` 与 `NtGlobalFlag` 是两个常被检查的字段；改 PEB 比 patch 函数更「干净」，因为不用改代码段，也就不会破坏代码哈希。

Linux 的 `/proc/self/status` 里 `TracerPid` 是最常见的检测点；hook `open`/`read` 返回伪造内容，能绕过一整类实现，而不用逐个 patch。

### 6. 动态 patch 与运行期 hook

静态改文件有风险（校验、签名），运行期改内存更灵活：

| 手段 | 场景 | 优点 |
| --- | --- | --- |
| gdb `set {char}addr = 0x90` | 本地调试 | 即时生效 |
| frida `Memory.patchCode` | 跨平台 | 脚本化 |
| `LD_PRELOAD` | Linux 函数级 | 不改二进制 |
| Detours/MinHook | Windows | 细粒度 |
| `ptrace` POKE | Linux | 无依赖 |
| QEMU 插件 | 跨架构 | 可观测 |

**为什么这么排**：前两行是「调试器直接改」，最快；中间两行是「库级 hook」，适合函数级替换；后两行是「底层注入」，适合反调试强的目标。做题顺序：先 gdb 试改，确认思路后再写脚本固化。

frida 的 `Memory.patchCode(addr, size, code => {...})` 要求目标页可写，通常先 `Memory.protect(addr, size, 'rwx')`；改完要 `Memory.protect` 还原，否则可能触发保护检查。

`LD_PRELOAD` 适合「替换 libc 函数」，比如让 `ptrace` 恒返回 0、让 `strcmp` 恒返回 0；缺点是只对动态链接生效，静态链接的程序无效。

gdb 的 `set` 命令改的是「被调试进程的内存」，重启即失效；要持久化就用 `gdb -x script.gdb` 或在 `.gdbinit` 里写 hook。

Windows 上 `Detours`/`MinHook` 改函数头 5 字节为 `jmp`，适合「hook 一个 API 看参数」；对加了完整性校验的程序，hook 本身也会被检测，需要先绕过校验。

gdb 的 `set` 在 64 位下要按类型写：`set {char}0x401000 = 0x90` 改 1 字节、`set {int}0x401000 = 0x90909090` 改 4 字节；地址用 `$pc`、`$rax` 这类寄存器表达式更稳。

QEMU 用户态模式适合跨架构：`qemu-aarch64 -g 1234 ./chall` 起调试端口，再用 gdb 的 `target remote` 连接。它的「patch」是通过 `-plugin` 或用 gdb 写内存完成，适合没有原生调试器的环境。

运行期 hook 的顺序很重要：先 hook `ptrace`/`IsDebuggerPresent` 让程序「相信没被调试」，再 hook 校验函数；反过来会让程序在检测到调试后直接走静默退出，hook 还没来得及生效。

### 7. keygen：从校验逻辑反推生成器

keygen 是「把校验逻辑反过来写成生成逻辑」：

| 校验形态 | 反推方式 | 输出 |
| --- | --- | --- |
| 逐字节变换后比较 | 逆变换 | 明文串 |
| 哈希比较 | 不可逆，改 patch | 无需 keygen |
| 线性方程 | 解方程或 z3 | 唯一/多解 |
| 分段校验 | 分段求解再拼接 | 拼接串 |
| 带校验位（Luhn/CRC） | 先算主体再补校验位 | 合法串 |
| 时间/机器绑定 | 复刻绑定算法 | 动态生成 |

**为什么这么排**：前两行是「可逆/不可逆」的分界；中间两行是「求解方式」，线性用代数、非线性用 z3；后两行是「附加约束」，决定生成器要不要带环境参数。做题顺序：先判断可逆性，再选求解器，最后处理校验位。

逐字节变换的逆变换要注意「信息丢失」：`x >> 1` 丢了最低位，逆变换不唯一；此时要么找额外约束，要么 patch。

带校验位的串（如信用卡号、序列号）要「先构造主体，再算校验位」，不能反过来；校验位算法常是 Luhn、CRC8 或简单加权和。

机器绑定的 keygen 要复刻「绑定算法」：读 MAC/硬盘序列号 → 哈希 → 与用户输入比较；生成器要能读同样的输入，否则只能 patch。

多解时优先选「可打印 ASCII」的解：加约束 `x >= 0x20 && x <= 0x7e`，能大幅缩小搜索空间，也避免生成二进制垃圾。

keygen 的验证要「双向」：生成器输出的串喂给原程序，必须走到成功分支；同时用随机输入喂一遍，必须走失败分支。只测前者，可能生成的是「碰巧被接受的空串」。

逐字节校验的常见陷阱是「比较顺序与输入顺序不一致」：有的程序倒序比较，或先和表里的值异或再比。逆变换前先把「字节下标映射」写清楚，否则解出来的串看着像 flag、跑起来却错。

线性方程组类的校验（如 `sum(a_i * x_i) == C`）可以用 z3 一把解完；也可用整数规划求「最短可打印解」，比赛里通常不需要最短，能过就行。

## 攻击链与解题流程

### Step 1：定位校验点

**前置条件**：拿到二进制；有 `objdump`/Ghidra/IDA。

**命令**：

```bash
strings -n 5 chall | grep -iE 'correct|wrong|flag|serial|key'
objdump -d -M intel chall | grep -B2 -A2 -E 'call.*strcmp|call.*memcmp'
```

**预期输出**：找到成功/失败字符串的交叉引用，定位比较函数与分支。

**失败分支**：

- 字符串被加密 → 先跑一遍看输出，或 hook `puts`/`printf`。
- 无字符串 → 看退出码，`strace` 观察 `exit_group` 的参数。
- 静态链接且 stripped → 用 Ghidra 的「Search → For Strings」与交叉引用。

定位校验点的关键是「成功分支的地址」：它既是 patch 目标，也是 angr 的 `find` 地址。把地址记下来，后面所有步骤都用它。

### Step 2：判断校验类型

**前置条件**：已定位比较点。

**命令**：

```bash
objdump -d -M intel --start-address=0x401100 --stop-address=0x401200 chall
```

**预期输出**：看到「逐字节循环」「整串 `strcmp`」「哈希后比较」或「变换后比较」之一。

**失败分支**：

- 调用的是库函数 → 看参数是明文还是变换结果。
- 循环体太长 → 只读循环不变式（每轮对输入做了什么）。
- 出现 `ptrace`/`IsDebuggerPresent` → 先走 Step 3 绕过。

判断类型决定后续路线：明文比较直接读常量；变换比较逆变换；哈希比较只能 patch；远程比较要抓包或复刻服务端。

### Step 3：绕过反调试

**前置条件**：确认存在反调试；有 gdb/frida。

**命令**：

```bash
gdb -q ./chall -ex 'b *0x401050' -ex run -ex 'set $eax=0' -ex continue
frida -l hook.js ./chall
```

**预期输出**：程序不再因调试器退出；断点能正常命中。

**失败分支**：

- 反调试在校验前触发 → 先 patch 或 hook，再下断点。
- 多线程检测 → 对所有线程 hook。
- 内核级检测 → 换 QEMU/硬件调试器。

反调试绕过要「一次到位」：如果只绕过一半，程序可能走到「检测到异常」的静默分支，表现是「没输出、没崩溃」，比直接退出更难查。

### Step 4：求解或 patch

**前置条件**：已知校验逻辑；有 angr/z3 或十六进制编辑器。

**命令**：

```python
import angr
p = angr.Project('./chall', auto_load_libs=False)
s = p.factory.entry_state()
s.solver.timeout = 60000
sm = p.factory.simgr(s)
sm.explore(find=0x401200, avoid=0x401250)
print(sm.found[0].posix.dumps(0))
```

**预期输出**：得到满足校验的输入，或 patch 后的二进制通过校验。

**失败分支**：

- angr 超时 → 减小符号化范围，或改用 z3 手写约束。
- z3 `unsat` → 约束抄错，逐条对照反汇编。
- patch 后崩溃 → 指令长度或 `max_stack` 类问题，反汇编核对。

求解与 patch 是两条并行路线：能求出输入就用 keygen，求不出就 patch。patch 更稳，但遇到远程校验或签名就无效。

### Step 5：修复校验和并验证

**前置条件**：已 patch；程序有完整性校验。

**命令**：

```bash
python -c "import pefile; pe=pefile.PE('chall.exe'); pe.OPTIONAL_HEADER.CheckSum=0; pe.write('chall_patched.exe')"
chmod +x chall_patched && ./chall_patched
```

**预期输出**：patch 后的程序正常运行，且输出符合预期。

**失败分支**：

- 启动即退出 → 自校验未修，hook `memcmp` 看比较值。
- 校验和字段位置错 → 用 `pefile`/`lief` 读写，不要手算偏移。
- 反调试重新触发 → patch 点被自校验覆盖，改用运行期 hook。

验证要做「对照实验」：原程序跑一遍记录输出，patch 后跑一遍比较差异；差异只应来自补丁本身，出现额外差异说明 patch 破坏了别的东西。

## 常见变体与绕过

- **VM 保护（VMProtect/Themida）**：先脱壳再 patch。
- **代码虚拟化**：跟踪 VM handler，找 `cmp` 的等价点。
- **多线程校验**：每个线程都 patch/hook。
- **自修改代码**：在解密后下断点再 patch。
- **校验和分段**：逐段重算，注意段边界。
- **远程校验**：本地复刻算法或中间人改响应。
- **反调试 + 反 patch**：运行期 hook 代替静态改。
- **输入被哈希**：不可逆，只能 patch 比较点。
- **时间窗口校验**：hook 时间函数。
- **机器绑定**：复刻绑定算法生成 key。
- **花指令干扰**：先反汇编修复再 patch。
- **签名校验**：删签名目录或 patch 验证函数。

## 工具与脚本模板

- **angr**：符号执行。
- **z3**：约束求解。
- **Ghidra/IDA**：静态分析。
- **gdb/pwndbg**：动态调试与内存改。
- **frida**：运行期 hook。
- **`objdump`/`ndisasm`**：反汇编核对。
- **`pefile`/`lief`**：PE 校验和读写。
- **`crcmod`**：CRC 参数试探。
- **`patchelf`**：ELF 属性修改。
- **`xxd`/`010 Editor`**：十六进制编辑。
- **QEMU**：跨架构调试。
- **自写脚本**：见下，CRC32 参数试探与修复。

```python
#!/usr/bin/env python3
"""只读：对给定数据尝试常见 CRC32 参数，打印匹配的 (poly, init, xorout)。"""
def crc32_variants(data: bytes, target: int):
    cands = []
    for poly in (0xEDB88320, 0x04C11DB7):
        for init in (0xFFFFFFFF, 0x00000000):
            for xorout in (0xFFFFFFFF, 0x00000000):
                crc = init
                if poly == 0xEDB88320:
                    for b in data:
                        crc ^= b
                        for _ in range(8):
                            crc = (crc >> 1) ^ (poly if crc & 1 else 0)
                else:
                    for b in data:
                        crc ^= b << 24
                        for _ in range(8):
                            crc = ((crc << 1) ^ (poly if crc & 0x80000000 else 0)) & 0xFFFFFFFF
                crc ^= xorout
                if crc & 0xFFFFFFFF == target:
                    cands.append((hex(poly), hex(init), hex(xorout)))
    return cands

if __name__ == "__main__":
    import sys
    blob = bytes.fromhex(sys.argv[1])
    target = int(sys.argv[2], 16)
    for c in crc32_variants(blob, target):
        print("match:", c)
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| angr 加载 libc | 跑几小时无结果 | `auto_load_libs=False` |
| `find` 写成失败地址 | 找到的解错误 | 核对成功分支 |
| z3 有符号/无符号混用 | `unsat` 或错解 | 用 `ULT`/`UGT` |
| patch 覆盖后续指令 | 反汇编错位 | 保持等长或找代码洞 |
| 未修校验和 | 启动即退出 | 复刻 CRC 或 patch 校验 |
| 只绕一半反调试 | 静默失败 | 全面 hook 或 patch |
| `nop` 掉了 `cmp` 副作用 | 后续逻辑错 | 只改跳转不改比较 |
| 忽略 64 位调用约定 | 参数读错 | 按 ABI 读寄存器 |

## 进阶方向

- angr 的 veritesting 与路径合并。
- 符号执行与污点分析结合。
- 二进制重写（DynamoRIO/QBDI）。
- 虚拟化保护的去虚拟化。
- 自动化 patch 与 keygen 框架。

## 参考来源

- [angr 文档](https://docs.angr.io/) — 访问于 2026-12-14
- [z3 指南](https://microsoft.github.io/z3guide/) — 访问于 2026-12-14
- [LiveOverflow](https://liveoverflow.com/) — 访问于 2026-12-14
- [HackTricks: Anti-Debugging](https://book.hacktricks.xyz/reversing-and-cracking/anti-debugging) — 访问于 2026-12-14
- [frida 文档](https://frida.re/docs/home/) — 访问于 2026-12-14
- [pefile](https://github.com/erocarrera/pefile) — 访问于 2026-12-14
- [crcmod](https://crcmod.sourceforge.net/) — 访问于 2026-12-14
- [LIEF](https://lief.re/) — 访问于 2026-12-14
