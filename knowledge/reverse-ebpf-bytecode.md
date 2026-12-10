---
title: "CTF Reverse - eBPF 字节码与验证器：从指令流还原逻辑"
categories: ["reverse"]
topics:
  - "eBPF 指令集与寄存器约定"
  - "map 与 helper 调用"
  - "验证器的路径收敛"
  - "从字节码反推过滤/校验逻辑"
signals:
  - "附件是 .o 且含 .text 段的 eBPF 重定位"
  - "反汇编里出现 r1-r5/r10 与 call 辅助函数号"
  - "题目提到 seccomp、XDP、tracepoint 或 socket filter"
  - "存在 BTF 或 map 定义（.maps 段）"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - eBPF 字节码与验证器：从指令流还原逻辑

> **适用版本**：Linux 内核 5.3+（有界循环自此引入）、clang/LLVM 14+ 的 `-target bpf`、bpftool 6.x 以上、Python 3.10+；helper 编号随内核版本变动，需实测核对
> **最后更新**：2026-12-10
> **覆盖**：指令编码、helper 语义、map 访问、验证器行为、还原成伪 C 的路径
> **参考**：Linux 内核 bpf 目录文档、kernel.org 的 eBPF 文档页、iovisor 与 bcc 文档、libbpf 仓库、bpftool 手册

**与既有文章的分工**：内核侧提权路径与验证器漏洞利用见 `pwn-ebpf-verifier.md`，常规 ELF/PE 反汇编与控制流重建见 `reverse-static-analysis.md`；本文只处理"读 eBPF 字节码、把过滤与校验逻辑还原成人能读的伪 C"。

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

**信号一：附件是 eBPF 可重定位目标，不是可执行文件**。`file` 往往只报 `ELF 64-bit LSB relocatable`，`readelf -S` 里能看到 `.text`、`.maps`、`.BTF`、`.rel.text`，却没有 `PT_LOAD` 这类程序头，说明它要交给内核加载器而不是直接执行。`readelf -r` 出现 `R_BPF_64_64` 或 `R_BPF_64_32` 的重定位，基本可以断定是 `clang -target bpf` 的产物。

**信号二：反汇编操作数只有 r0–r10**。寄存器窗口极窄，没有 rsp/rbp，也没有常见的 push/pop 序言；`call` 后面跟的是很小的十进制立即数，而不是符号地址或 PLT 项。跳转目标在 objdump 里显示成绝对地址，那只是 objdump 替你算过，编码本身是相对偏移。

**信号三：题目语境点名了内核挂载点**。题干出现 seccomp、XDP、tc、tracepoint、cgroup、socket filter，或者给了一个用 `bpf()` 系统调用反射式加载的脚本，都意味着程序逻辑只有通过验证器之后才会执行。这类题通常不给可运行的完整环境，得靠静态还原。

**信号四：存在 BTF 或 map 定义**。`.maps` 段、`BPF_MAP_DEF` 结构、`.BTF` 段，以及 `SEC("xdp")` 之类的段名，会把程序用途、map 的键值尺寸甚至结构体字段直接写出来。有这些线索时优先拿它们，能省掉一半以上的猜测。

**信号五：校验逻辑呈"读一段内存再逐字节比较"的形状**。典型 flag 检查被编译成连续的 `ldxb` 加 `jne` 跳走，所有失败跳转汇到同一个块，命中次数等于期望字符串长度。这个特征是后面把基本块折叠成 `if` 链的锚点。

Triage 决策（按序命中即停）：

1. `file` 加 `readelf -S` 先确认是可重定位 eBPF 对象，排除普通 x86/ARM ELF。
2. 有 `.BTF` 就先 `bpftool btf dump file x.o format c`，map、结构体、函数签名一次拿全。
3. 没有 BTF 则 `llvm-objdump -d --triple=bpfel x.o`，先统计 `call` 的 imm 分布，判断用了哪些 helper。
4. 在反汇编里找连续的 load 加条件跳转簇，定出校验入口与失败块。
5. 还原伪 C 后必须用 `bpftool prog dump xlated` 或自建解码互校，不能只信 objdump 的文本。

## 核心知识点

### 1. 指令编码：8 字节定长与相对跳转

每条指令固定 8 字节，依次是 1 字节 `opcode`、1 字节寄存器打包（低 4 位 dst、高 4 位 src）、2 字节有符号 `off`、4 字节有符号 `imm`；opcode 低 3 位是 class（`0x00` LD、`0x01` LDX、`0x02` ST、`0x03` STX、`0x04` ALU、`0x05` JMP、`0x06` JMP32、`0x07` ALU64），bit3 区分立即数源与寄存器源，bit4–5 选访问宽度。所有 JMP 的 `off` 单位是"指令条数"，所以目标 = 下一条地址 + off×8 而不是字节偏移；`BPF_LD|BPF_IMM|BPF_DW = 0x18` 的 `lddw` 占连续两个 8 字节槽，第一槽 `imm` 放低 32 位、第二槽 `imm` 放高 32 位，解码必须整对吞掉。

```python
import struct
J = {0x05:"ja",0x15:"jeq",0x25:"jgt",0x35:"jge",0x1d:"jeq",0xa5:"jlt"}
def disasm(code, pc0=0):
    i = 0
    while i < len(code) - 7:
        op, regs, off, imm = struct.unpack_from("<BBhi", code, i); dst, src = regs & 0xF, regs >> 4
        if op == 0x18:  # lddw 占两槽，高 32 位在 i+12
            hi = struct.unpack_from("<i", code, i+12)[0]
            print(f"{pc0+i:04x}: lddw r{dst}, 0x{(hi<<32)|(imm&0xffffffff):x}"); i += 16; continue
        print(f"{pc0+i:04x}: {J[op]} r{dst}, r{src}, {pc0+i+8+off*8:04x}" if op in J else f"{pc0+i:04x}: op=0x{op:02x} r{dst}, 0x{imm:x}")
        i += 8
```

失败分支：把 `lddw` 当单槽解码会让整条流错位，表现为"每隔 16 字节冒出一条 op=0x00 的空指令"；看到这种规律就是漏跳了高 32 位槽。

### 2. 寄存器与栈：r1–r5 传参、r6–r9 保活、r10 只读

整个虚拟机只有 11 个 64 位寄存器，没有 r11 及以上，也没有独立的栈指针和标志寄存器。`r1`–`r5` 是 helper 调用的参数寄存器，调用返回后内容视为已破坏，不能指望保留；`r6`–`r9` 是 callee-saved，跨 helper 调用保持，编译器会把 ctx、map 指针和循环变量优先塞进这里。

`r10` 是只读帧指针，只能向低地址方向扣空间，单个栈帧上限 512 字节；所有栈访问必须对齐，且偏移不能落到帧外，否则验证器直接拒绝。`r0` 承载 helper 的返回值，也是程序退出时的返回码——在 socket filter 里它决定包被丢弃还是放行。函数调用没有压栈弹栈，参数靠 r1–r5 传，返回值靠 r0 传。

```c
r1 = ctx;                 /* r1–r5 是 helper 入参，call 返回后即视为被破坏 */
*(u32 *)(r10 - 4) = k;    /* r10 只读；栈上限 512 字节，只能往低地址扣空间 */
r2 = r10; r2 += -4;       /* 第 2 参数：栈上 key 的指针，必须对齐 */
r6 = r1;                  /* r6–r9 是 callee-saved，跨 call 保持，用来存 map/ctx */
call 1                    /* 返回值落在 r0：非 0 是 value 指针，0 表示未命中 */
if r0 == 0 goto +1        /* 未命中直接跳到失败或默认分支 */
r0 = 1; exit
```

失败分支：把 r1–r5 当成跨调用持久寄存器，会让"call 之后还在读 r1 的伪 C"把 map 指针还原成垃圾值；只要在还原稿里看到 helper 之后重用 r1–r5，就该怀疑寄存器约定弄错了。

### 3. helper 与 map：call 的 imm 就是函数号

`call` 指令的 `imm` 字段是 `enum bpf_func_id` 的编号（从 1 起），内核不按名字解析，所以反汇编里只能看到 `call 1` 这样的数字。CTF 程序高频用到的就那几个：1 查 map、2 写 map、4 从内核地址安全读、5 取纳秒时间做种子或超时基准。把编号与参数的对应关系记熟，基本就能读出程序在做什么。

map 在 `.maps` 段里被声明成一组连续的 4 字节整数，老式 `bpf_map_def` 的顺序是 type/key_size/value_size/max_entries/flags，共 20 字节；新版 BTF map 定义则把字段同名搬进 BTF。`.text` 里对 map 的引用先表现为 `lddw` 加一条重定位，加载时才被内核替换成真实 map 指针，因此静态看到的是占位值而非地址。

```c
/* helper 编号就是 call 指令的 imm（enum bpf_func_id 从 1 起） */
1  map_lookup_elem(map, key)                  /* -> value 指针，未命中返回 0 */
2  map_update_elem(map, key, val, flags)      /* flags=0 覆盖，BPF_NOEXIST 只在不存在时插 */
4  probe_read(dst, size, unsafe_ptr)          /* 读内核地址，源指针要先过 access_ok 检查 */
5  ktime_get_ns()                             /* u64 纳秒，常做种子或超时基准 */
/* .maps 段：老式 bpf_map_def 每项 5 个 u32 —— type/key_size/value_size/max_entries/flags */
```

失败分支：`.maps` 段条目不是固定 16 字节，按 16 字节硬切会整体错位；先看段大小能否被 20 整除，再看 `.BTF` 里 map 的字段布局，才决定每条目的步长。

### 4. 验证器：先证明安全，再谈语义

验证器沿控制流图对每条路径做抽象解释，为每个寄存器维护 type（scalar、ptr_to_map_value、ptr_to_stack 等）、取值范围与对齐状态。任何一次内存访问，它都要能证明指针类型正确、偏移与宽度落在已写过的栈区间或已校验过的 map value 内；任一分支无法收敛到安全结论就直接 reject。

内核 5.3 起支持有界循环：循环变量必须能推出上下界，否则报 back-edge 或复杂度超限。正因为验证器只关心"安全性"而不关心"语义"，CTF 里常见的后门写法是用 `BPF_JMP` 造一条永远不可达的分支藏常量，或者把比较结果先搬进 r6–r9 再在别处使用，人眼静态扫过去像正常逻辑。验证器通过与否和逻辑正确性是两件事，必须自己把路径走一遍。

```c
r1 = r10; r1 += -8;          /* r1 的类型变成 ptr_to_stack，并绑定对齐 */
*(u32 *)(r1 + 0) = 0;        /* 写前先证：r1 必须是栈指针且 4 字节对齐 */
r3 = *(u32 *)(r1 + 0);       /* 读要证：偏移与宽度都落在已写区间内 */
if r2 > 100 goto L_skip;     /* 每条可行路径都要给出界，发散即拒绝 */
r1 = 0;
L_loop: r1 += 1;             /* 有界循环：验证器要能求出 r1 的迭代上界 */
if r1 < 8 goto L_loop;
L_skip: exit
```

失败分支：把"验证器通过"当成"逻辑正确"会漏掉真后门；反过来，看到 `probe_read` 或指针算术就判定是漏洞利用也不对，本文只讨论还原逻辑，利用链见文首分工。

### 5. 还原成伪 C：基本块折叠与比较链

先按跳转目标把指令流切成基本块，用 `off×8` 画出前驱后继。`ja` 是唯一无条件跳转，`jeq/jgt/jge/jset/jlt/jle` 都是条件跳转，`exit` 是唯一的块终结符；块内一旦出现 `call`，还要按 helper 是否有副作用决定能否跨块搬移常量。

然后做两步折叠：一是把"load + 条件跳转 + 全部汇入同一失败块"认成 `if (mem[i] != imm) goto fail;`；二是把多个连续字节比较拉平成按序比对结构，成功块返回 1，失败块返回 0。带 map 的程序要先把 map 语义带进来：查表命中继续走，未命中返回默认值，这通常就是"输错就拒"的分支。最后把 r6–r9 里的持久值命名成 `ctx`、`map`、`i`、`acc`，伪 C 才读得下去。

```c
/* 折叠后的伪 C：连续 ldxb + jne 汇入同一失败块 = 逐字节比对 */
r1 = *(u8 *)(r6 + 0); if r1 != 0x66 goto L_fail;   /* 'f' */
r1 = *(u8 *)(r6 + 1); if r1 != 0x6c goto L_fail;   /* 'l' */
r1 = *(u8 *)(r6 + 2); if r1 != 0x61 goto L_fail;   /* 'a' */
r1 = *(u8 *)(r6 + 3); if r1 != 0x67 goto L_fail;   /* 'g' */
r0 = 1; exit;        /* 全对：返回 1，socket filter 里等于放行 */
L_fail: r0 = 0; exit /* 任一不等：返回 0，包被丢弃 */
```

失败分支：只按 objdump 文本还原会把 `lddw` 双槽和 `ja` 的相对偏移算错；一旦出现"跳转目标落在两条指令之间"，就是偏移单位或双槽处理出了问题。

### 6. 工具：objdump、bpftool 与手写解码兜底

最快的是 `llvm-objdump`，它认 BPF triple，能直接给出带偏移的反汇编；想看到验证器改写后的真实指令（重定位已消解、寄存器已重编号、常量已折叠）就用 `bpftool prog dump xlated`。两者对不上恰恰是发现花招的地方：objdump 里被 `lddw` 拼出来的常量，在 xlated 里往往已经变成单条 `mov` 的立即数。

`.BTF` 存在时 `bpftool btf dump file x.o format c` 能把 map 定义与结构体直接还原成 C 声明，比逐字节猜快得多。完全离线、连 LLVM 都没有时，就退回手写解码：8 字节步进加 class 判别，代价是跳转目标要自己基址回填。

```bash
llvm-objdump -d --triple=bpfel --no-show-raw-insn x.o     # 直接反汇编 .text
objcopy -O binary --only-section=.text x.o text.bin      # 只取指令流喂解码器
bpftool prog show id 12                                     # 看类型/标签/加载时间
bpftool prog dump xlated id 12                              # 验证器改写后的指令
bpftool btf dump file x.o format c                          # 有 BTF 时直接拿签名的 C 形式
bpftool map dump id 3                                       # 跑起来后看 map 里真实 key/value
readelf -S x.o | grep -E '.text|.maps|BTF'                  # 先确认段布局
```

失败分支：`bpftool` 需要能访问内核（`/sys/kernel/btf` 或运行中的程序 id），离线题只能停在 `.o` 这层；此时 objdump 加手写解码是唯一路线，交叉验证退化为两种解码器互校。

## 攻击链与解题流程

### Step 1：判型与段布局

**目的**：确认这是 eBPF 可重定位对象，列出所有可用信息面。
**命令**：`file x.o`、`readelf -S x.o`、`readelf -r x.o | head -40`
**失败分支**：若 `file` 报 executable 且没有 BPF 重定位，说明拿到的是加载后镜像或普通程序，回退 `reverse-static-analysis.md`。

### Step 2：拿到可读指令流

**目的**：把 `.text` 变成人能读的指令列表，确认条数与首尾。
**命令**：`llvm-objdump -d --triple=bpfel --no-show-raw-insn x.o | sed -n '/<.text>/,/^$/p'`
**失败分支**：objdump 不认 triple 时报 unknown target，改用 `objcopy -O binary --only-section=.text` 导出后交给 Python 解码。

### Step 3：标定 helper 与 map

**目的**：定出程序用了哪些能力，以及 map 的 key/value 尺寸。
**命令**：`llvm-objdump -d x.o | grep call | awk '{print $NF}' | sort | uniq -c`，再 `bpftool btf dump file x.o format c`
**失败分支**：helper 编号与手上头文件版本不一致时（编号整体偏移），先确认题目内核版本再查 `include/uapi/linux/bpf.h`，具体编号需实测核对。

### Step 4：重建 CFG 与比较链

**目的**：把校验逻辑从指令流里剥出来，写成伪 C。
**命令**：用手写脚本按 `off×8` 建边并导出邻接表（见"工具与脚本模板"第三段），必要时画成 dot 看形状。
**失败分支**：图里出现环时先判是否是有界循环；无界环在真实程序里根本加载不进去，多半是解码偏移算错了。

### Step 5：交叉验证

**目的**：证明还原的语义与真实执行一致，排除隐藏分支。
**命令**：`bpftool prog dump xlated id <id>`；或本地起一个装了该程序的小内核，直接打印 r0 返回值。
**失败分支**：离线环境拿不到程序 id，就退回静态双解码（objdump 与手写解码器互校），两者指令条数不一致即判定解码有误。

## 常见变体与绕过

- 把比较常量拆成两次 `lddw` 再异或，静态看是两个无关大数，真值只在落到比较寄存器前才拼出来；应对是把 lddw 高低位都记下，在使用点前做常量传播。
- 用 `BPF_JMP32`（class `0x06`）做 32 位比较，截断行为与 64 位版不同，容易把 `0x100000041` 与 `0x41` 当成一回事；还原时按 class 决定运算宽度。
- 用 `BPF_JSET` 做位掩码判定而非等值比较，`imm` 只覆盖一位时人眼容易当噪声跳过；见到 `jset` 就按"按位与后是否非零"翻译。
- 校验结果全塞进 `map_update_elem` 的失败返回值里，指令流本身没有明显比较链；先还原 map 尺寸，再看是谁在读这个 value。
- 程序被拆成多个子程序并用 `tail_call` 串起来，主逻辑不在入口那段；按段名与 `bpftool prog show` 逐段过，别只读 `.text` 开头。
- 有 BTF 时真逻辑藏在 `static inline` 里，编译后指令极短，看着像空壳；用 BTF 里的函数名反查调用链再定位。

## 工具与脚本模板

第一段把 `.o` 拆成可分析的三份产物，每行注释就是参数作用：

    # 1) 只取指令流：-O binary 不补任何文件头，得到纯 8 字节指令流
    objcopy -O binary --only-section=.text x.o text.bin
    # 2) 反汇编并只看 call/exit：call 的 imm 就是 helper 编号
    llvm-objdump -d --triple=bpfel --no-show-raw-insn x.o | grep -E 'call|exit'
    # 3) 有 BTF 就直接还原 C 声明，省掉猜 map 签名
    bpftool btf dump file x.o format c > btf.c
    # 4) 能加载时，导出验证器改写后的真实指令
    bpftool prog dump xlated id 17 > xlated.txt

第二段是给解码结果打标签的极简脚本，用来快速定位 load 与 helper：

    # 只标 call 与三类 load；遇到 lddw 时按 16 字节步进，避免错位
    import sys, struct
    H = {1: "map_lookup_elem", 2: "map_update_elem", 4: "probe_read", 5: "ktime_get_ns"}
    data = open(sys.argv[1], "rb").read()
    for i in range(0, len(data) - 7, 8):
        op, regs, off, imm = struct.unpack_from("<BBhi", data, i)
        if op == 0x85: print(f"{i:04x}  call {imm}  {H.get(imm, 'helper?')}")
        if op in (0x71, 0x69, 0x61): print(f"{i:04x}  load r{regs & 0xF} off={off}")

第三段把第 1 节的解码输出转成跳转边表，Step 4 里直接看 CFG 形状：

    # 输入是解码器打印的 "0010: jeq r1, r2, 0028"，输出 A -> B 边
    import re, sys
    J = ("ja", "jeq", "jgt", "jge", "jlt", "jle")
    for ln in open(sys.argv[1]):
        m = re.match(r"([0-9a-f]{4}): (\w+) r\d+, r\d+, ([0-9a-f]{4})$", ln.strip())
        if m and m.group(2) in J: print(f"{m.group(1)} -> {m.group(3)}")

这些脚本只做单向提取，不做跳转回填；真正的反汇编仍用第 1 节那段带 `lddw` 跳槽的版本。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 lddw 当单槽解码 | 每 16 字节冒一条 op=0x00 的空指令，后续偏移全错 | 见 0x18 时 i += 16，并把高 32 位拼进立即数 |
| 把 off 当成字节偏移 | 跳转目标落在指令中间或无故越界 | off 单位是指令条数，目标 = 下一条 + off×8 |
| 以为 r1–r5 跨 call 保持 | 伪 C 里 helper 之后还读 r1，map 指针还原成垃圾 | 只信任 r6–r9，call 前的值要显式搬进去 |
| 把验证器通过当成逻辑正确 | 静态结论与运行行为不符，漏掉后门分支 | 验证器只证安全，语义要自己走路径，注意不可达分支 |
| 用 16 字节硬切 `.maps` | map 的 key/value 尺寸整体错位 | 老式 `bpf_map_def` 是 20 字节，先看段总长与 BTF |
| 只信反汇编不看 xlated | 常量折叠与寄存器重编号后的真实逻辑没覆盖到 | 有加载环境务必 `bpftool prog dump xlated` 对照 |

## 进阶方向

- 用 angr 或 Triton 对解码后的指令流做符号执行，把比较链直接解成约束求解问题，省掉手写常量传播。
- 复现验证器的抽象解释：按 type/range/aligned 三元组写一个迷你解释器，验证自己对"哪条路径被拒"的判断。
- 分析 JIT 后的机器码：从 `/proc/kallsyms` 找 `bpf_prog_` 前缀的符号，对照 JIT 结果看常量是否被内联。
- 研究 `tail_call` 与 BPF-to-BPF 子程序调用，多段程序的语义必须靠调用图拼回来。
- 从 `.BTF` 反推源码结构：BTF 保留了函数名与结构体字段，能逼近原始 C 声明，也可用来恢复被删符号。

## 参考来源

1. Linux 内核 BPF 子系统文档（helpers、map、验证器章节）：https://docs.kernel.org/bpf/ ，访问于 2026-12-10
2. kernel.org 的 BPF 文档镜像入口：https://www.kernel.org/doc/html/latest/bpf/ ，访问于 2026-12-10
3. iovisor/bcc 项目主页：https://github.com/iovisor/bcc ，访问于 2026-12-10
4. bcc 参考手册（helper 与 map 用法逐条示例）：https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md ，访问于 2026-12-10
5. libbpf 仓库（BPF 目标文件与重定位处理的权威实现）：https://github.com/libbpf/libbpf ，访问于 2026-12-10
6. bpftool 仓库与手册（dump xlated、btf dump、map dump）：https://github.com/libbpf/bpftool ，访问于 2026-12-10
