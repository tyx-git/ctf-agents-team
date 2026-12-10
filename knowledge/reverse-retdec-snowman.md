---
title: "CTF Reverse - 多反编译器交叉：RetDec/Snowman/Boomerang 的取舍"
categories: ["reverse"]
topics:
  - "反编译器前端（lifting 到 IR）与后端（结构化控制流）的分工"
  - "RetDec 的 LLVM IR 路线与 --backend 选项"
  - "Snowman 的 C++ 输出风格与对 Ghidra 的取舍场景"
  - "Boomerang（Qatar）中间语言与再编译"
  - "多编译器输出交叉印证语义，反编译失败时回退到反汇编的判据"
signals:
  - "Ghidra 反编译输出满屏 goto LAB_00401000，或报 WARNING: Could not recover jumptable"
  - "二进制是 ARM64/MIPS 裸固件，Ghidra 结构化失败并报 bad instruction 或栈帧异常"
  - "符号表被剥离只剩 .dynsym，函数边界要靠 .eh_frame 或字节扫描恢复"
  - "RetDec 5.0 的输出里出现 __decompiler_undefined() 或 function_401000 这类保留名"
  - "同一函数在三份反编译结果里的全局变量偏移互不相同"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 多反编译器交叉：RetDec/Snowman/Boomerang 的取舍

> **适用版本**：RetDec 4.0/5.0（avast 归档后由社区分支维护）、Snowman 0.1.0、Boomerang 0.3.x、Ghidra 11.x、IDA Pro 9.x
> **最后更新**：2026-12-10
> **覆盖**：反编译器前后端分工、RetDec 的 LLVM IR 路线、Snowman 的 C++ 输出、Boomerang 的 RTL 与再编译、多份输出的交叉印证、回退反汇编的判据
> **参考**：RetDec 项目文档、Snowman 项目 README、Boomerang 项目文档、Cifuentes 逆向编译论文、Ghidra 反编译器文档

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

多反编译器的价值不是"再试一次"，而是给同一段机器码找第二份独立证据。下面六条信号与判读里出现任意两条，就该把 RetDec 或 Snowman 拉进来对照，而不是继续在 Ghidra 里手改类型。

**信号：伪代码满屏 goto。** 反编译器给出了 `goto LAB_00401120` 且目标块在函数中部，说明结构化算法放弃了这段图。这时不要换工具"求好看的输出"，而要用第二份输出确认块边界与循环层级是否一致，多数情况下 goto 本身就是真实控制流。

**信号：Ghidra 报 jumptable 警告。** 典型输出是 `WARNING: Could not recover jumptable` 或 `WARNING: Removing unreachable block`。前者意味着 switch 表没解析出来，后者意味着有一整块代码被判定为不可达而隐藏，这两类问题恰好是 RetDec 与 IDA 的相对强项。

**信号：架构不是 x86。** ARM64 的 `adrp/add` 页地址对、MIPS 的延迟槽、Thumb 的奇地址切换，都会让"看起来正常"的伪代码算错全局地址。裸固件没有 ELF 头，更要先确认装载基址，再看任何伪代码。

**信号：符号只剩 .dynsym。** 函数边界只能靠 `.eh_frame`、`call` 目标、栈帧前导码推断。三个反编译器猜边界的启发式不同，交叉比对函数数能快速发现"某份把两个函数并成了一个"。

**判读：函数数差异是硬指标。** 同一二进制三份输出的函数数相差超过 10%，说明至少有一份漏解析或过度合并；差 10% 以内属正常启发式差异，可以按地址逐个对齐后继续。

**判读：伪代码与动态行为对不上。** 静态读到"比较长度固定 32"，动态跑却只读了 8 字节，说明前端把某个分支判成了死代码（Ghidra 的 `Removing unreachable block` 就是这种事的公告），结论必须回汇编重新确认块边界。

## 核心知识点

### 1. 前端 lifting 与后端结构化：故障点不同

前端负责把字节变成 IR：解析格式与段、反汇编、把每条指令展开成对寄存器/内存/标志位的赋值、恢复栈帧与调用约定。后端负责把 IR 变回人能读的形状：重建基本块图、算支配树、识别循环与 if 区域、消 goto、传播表达式、推类型、打印。

这条分界决定排错方向。伪代码"丑"（goto 多、变量名烂、表达式嵌套深）是后端问题，换工具可能有救；伪代码"错"（全局地址不对、参数个数不对、少了一段代码）是前端问题，换后端无用，必须回去修装载基址或补函数边界。

三者的 IR 层次不同但可类比：RetDec 用 LLVM IR 作为前端产物，Snowman 用自己的 `core::ir`（Program/Function/Block/Statement），Boomerang 用 RTL。抽象层次越高，后端越好写；越低，越贴近机器语义、越不容易在 lifting 阶段丢掉信息。

```llvm
; add eax, ebx 被 lift 后的形状（简化）
%1 = load i32, i32* %eax
%2 = load i32, i32* %ebx
%3 = add i32 %1, %2
store i32 %3, i32* %eax
; 随后还有 CF/OF/ZF/SF/AF/PF 六个标志位的独立赋值
```

标志位是伪代码膨胀的第一来源：一条 `add` 同时产出六个 flag，后端若删不干净，就会留下大量 `(bool)((int32_t)...)` 形态的强制转换。看到这类表达式不要逐行读，直接找真正被分支使用的那个 flag。

前端最严重的失败是静默偏离而不是崩溃。基址算错 0x1000，所有全局引用一起错位，后端依然输出结构漂亮的错误代码，因此永远先核对装载信息，再读伪代码。

### 2. RetDec：LLVM IR 路线与 --backend

RetDec 的路线是把机器码抬进 LLVM 生态：`bin2llvmir` 用 Capstone 解码后生成 LLVM IR 模块，写到中间文件（形如 `a.out.c.backend.bc`），再由 `llvmir2hll` 读这份 bitcode，降到自己的 BIR（后端中间表示），最后从 BIR 打印 C。

好处是表达式化简白送：LLVM 的 instcombine、simplifycfg、GVN 会折叠常量、消掉冗余赋值、把移位与乘法重组成更短的形式。对"逐字节算校验和""魔改 TEA/RC4"这类算术密集函数，RetDec 的输出常常是三份里最接近原始式子的。

代价也同样明显：LLVM IR 把机器细节抽象掉了，标志位、栈槽、调用约定都在提升阶段被"拍平"，结构恢复又要在 BIR 阶段重做一遍。间接跳转、switch 表、函数指针调用这些需要机器级证据的地方，RetDec 弱于 IDA。

`--backend` 是通往这一层的开关：它选/配后端阶段，以 `--backend-` 开头的选项直接透传给 `llvmir2hll`。关键认知是换后端只改输出语法与优化力度，不改 CFG 判定，所以指望调后端消掉 goto 是徒劳；取值随版本变动，先看帮助。

```bash
retdec-decompiler chall.exe -o chall.c            # 默认后端 llvmir2hll，直接出 C
retdec-decompiler chall.exe -o chall.c --backend llvmir2hll -k   # -k 保留不可达函数
retdec-decompiler -m raw -a arm64 -e little -b 64 \
  --raw-section-vma 0x400000 --raw-entry-point 0x400000 fw.bin -o fw.c
retdec-decompiler --help | grep -i backend        # 确认本机构建的后端取值
```

读 RetDec 输出有三个固定套路：函数名 `function_401000` 直接给出地址，省去对表；`// 0x...` 注释标出语句对应的机器地址，是交叉印证时的锚点；出现 `__decompiler_undefined()` 表示该处的值在 lifting 时就没有定义，后面的表达式都不可信。

### 3. Snowman：C++ 输出风格与对 Ghidra 的取舍

Snowman 自带 x86/ARM 解码器，IR 是自己的 `core::ir`，后端打印 C++ 而非 C：用定宽整数类型、用 `struct` 表达全局对象与栈对象、用 `L_401020` 这类标签配合 `goto`，函数名沿用 `sub_401000`。

C++ 视角是它真正的差异点。目标若是 C++ 程序，`this` 指针、引用参数、成员访问、vtable 调用在 Snowman 里会呈现成对象与成员，而 Ghidra 的 C 输出会退化成一串 `*(int *)(param_1 + 8)`。读对象布局、还原类结构、判断虚表槽位时，Snowman 往往更快看懂。

弱项在结构恢复。它的循环识别与区域划分明显弱于 Ghidra，`while (1)` 配 `switch`/`goto` 是常态，嵌套循环容易摊平成一层。所以不要用它判断"源码里是什么循环"，只用它判断"这条语句在算什么"。

取舍可以固化成一句：结构看 Ghidra，算术与对象看 Snowman，表达式化简看 RetDec。当 Ghidra 那条路被 jumptable 或不可达块警告挡住时，Snowman 是最省事的旁路，因为它至少不会因为一个 switch 表失败就隐藏整段代码。

```bash
snowman -o chall.cpp chall.exe     # 控制台版，输出 C++
snowman-gui chall.exe              # Qt 前端，看调用图与交叉引用更顺手
```

它同时是 x64dbg 的插件形态。动态断到关键分支后，把同一地址的 Snowman 视图调出来对照寄存器与局部变量，比在调试器里硬读汇编快一个数量级。

类型推断是 Snowman 的第二个差异点。它会给每个 `struct` 成员标出偏移，`param_1->field_18` 这种写法把布局信息摆到明面上，正好和 Ghidra 的 `*(int *)(param_1 + 0x18)` 对照：同一偏移落在同一字段，就是布局结论成立的证据；两边错开，多半是有一方把指针宽度推错了。

它不适合做批量处理。控制台版没有 Ghidra 那种脚本接口，题目规模一上来，逐个函数导出就变成体力活。把它当"定点放大镜"用：只在某几个函数上开，而不是整份二进制。

### 4. Boomerang：RTL、RefExp 与再编译

Boomerang 的中间语言是 RTL（register transfer language），粒度接近三地址码：寄存器写成 `%eax`，内存写成 `M[%esp]{4}`，语句只有赋值、phi、调用、返回、分支、case 这么几类，高层形态（`HLJump`、`HLCall` 等）另行承载结构化信息。

它最值得学的是 SSA 的做法：不重命名变量，而用 RefExp 把"位置 + 定义它的语句"配成一对，于是 `%eax{12}` 表示该位置的第十二个定义。这样既拿到 SSA 的精度，又保住了原始寄存器名，读它的中间产物时可以直接对上汇编。

管道是 decode → RTL → SSA/DFA（数据流分析）→ 控制流重构 → C 打印。x86 支持最成熟，ARM/MIPS 明显偏弱；面对 PIE、CET、SSE 密集的现代二进制，它常有解码失败或静默漏函数的问题，所以地位是"第三意见"而不是主力。

真正该抄的是它的验收方法：再编译。把反编译产物用 gcc 编回去，对同一输入比较行为，用"可再编译率"量化正确性。CTF 里等价的做法是把还原出的算法写成脚本，喂给原二进制与新脚本，比对全部输出。

```bash
boomerang -o chall.c chall.exe    # 老式命令行；各 fork 选项不一致，先 boomerang -h
```

Boomerang 多年停更，不要期待它处理新指令集。它的价值在于：当你怀疑 Ghidra 与 RetDec 都在同一处犯了同样的错（比如都按 8 字节对齐推结构体），第三份独立实现往往能暴露这个共识错误。

RTL 的可读性常被低估：每条语句都带源地址，高层形态（`HLJump`、`HLCall`、`HLReturn`）还保留了跳转类型，所以看 RTL 判断"这个分支是 switch 还是 if-else 链"比看 C 更直接，因为 C 输出已经把跳转压成了标签和 goto。

与现代二进制的冲突要提前知道。`endbr64`、`movdqa`、AES-NI 系列它可能直接标成 unknown，函数就断在那一行；这时结论是"该工具在此二进制上不可用"，而不是"这个函数只有这么长"。遇到就换工具，别花时间补它的解码器。

### 5. 用多份输出交叉印证语义

三条原则按顺序用：多份一致则采信；只有一份不同则该份的盲区；三份互不相容则回汇编，不做投票。投票在这里是错的，因为三者共享同样的启发式假设，错也会一起错。

对齐锚点优先用地址，其次用常量。三者的命名正则可归一：RetDec 的 `function_401000`、Ghidra 的 `FUN_00401000`、Snowman 的 `sub_401000` 都是同一函数，先按地址建索引，再谈内容。

差异要分类型。类型不同（`int32_t` vs `undefined4`）、变量名不同、语句顺序不同都无关语义；块数不同、循环层数不同、调用参数个数不同则是语义差异，必须回汇编确认。

```python
import re
ADDR = re.compile(r"(?:function_|sub_|FUN_)([0-9a-fA-F]{6,8})")
def split_by_addr(path):
    parts = ADDR.split(open(path, encoding="utf-8", errors="ignore").read())
    return {parts[i].lower(): parts[i + 1] for i in range(1, len(parts) - 1, 2)}
consts = {a: set(re.findall(r"0x[0-9a-fA-F]{4,}", b)) for a, b in split_by_addr("chall.c").items()}
```

同一地址上三份输出的常量集合若完全一致，这个函数的常量表（S-box、魔数、查表数组）基本可以确定为事实；若不一致，先查是不是有一份把 `mov eax, 0x1234` 折成了十进制或负数。

给证据分等级并写进笔记：动态命中 > 汇编直读 > 两份反编译一致 > 单份反编译。等级低于"汇编直读"的结论不要拿去写 keygen，只用来决定下一步看哪里。

### 6. 反编译失败时回退到反汇编的判据

不要凭"看着别扭"回退，按下面六条硬判据走。命中任意一条，该函数的伪代码只能当提示，结论必须回到汇编。检查顺序也固定：先看函数是否被完整切出，再看值是否有定义，最后才怀疑表达式语义——前两条命中时，后面的推理都是在错的骨架上做装饰。

- **判据一：函数体被截断。** 伪代码长度与 `objdump` 的指令数严重不成比例（经验值 1:3 到 1:6），或最后一个 `goto` 指向一个不存在的标签，说明 lifting 在未识别指令处停了。
- **判据二：出现 undefined。** RetDec 的 `__decompiler_undefined()`、Ghidra 的 `undefined8 uVar1` 一路传进 `memcpy`，都是"这里有值但没有语义"的明确信号。
- **判据三：调用目标仍是裸地址。** 伪代码里写 `call 0x401100` 而不是函数名，说明目标没被解析成函数，可能漏了 thunk 或尾部跳转，顺着这块看汇编往往能挖出真正的逻辑。
- **判据四：全局偏移三份不一致。** 说明基址或结构体布局判断有分歧，此时任何"把结构体改成 24 字节"的猜测都在放大错误，先回汇编算真实偏移。
- **判据五：同一表达式三种写法且无法化简到同一形。** 不是风格差异，而是有一份理解了错的语义（常见于带符号溢出、宽窄转换），以汇编为准。
- **判据六：常量数对不上。** 伪代码里只出现两三个常量，而反汇编的同一区间有十几处 `cmp`/`mov` 立即数，说明有一部分表达式被折叠进分支条件或整段被优化掉了，回去看 `objdump` 才能拿到真实常量表。

回退之后记录方式也要改：把结论写成"地址 + 指令 + 语义"三列，例如 `0x401234: xor eax, 0x5a5a5a5a -> 逐字节异或`，而不是抄一段伪代码。这样后续任何工具重跑都能拿这张表去校验，而不是重新读一遍伪代码。

回退范围也要控制。只对命中判据的函数做人工反汇编，其余仍走反编译器；整份二进制都转成手工反汇编时，投入产出比会迅速倒挂，而且人工记录极易漏项。

## 攻击链与解题流程

顺序不要跳：装载错会让后面每一步都错，语义没对齐就写脚本只会白写。每一步都留一条能自证真伪的检查——Step 1 是三份基址必须一致，Step 2 是三份函数数差在 10% 以内，Step 4 是同一函数在三份输出里的常量集合相同。

### Step 1：装载与指纹，先确认自己看的是同一份内存

**目的**：确定架构、基址、链接方式与入口，避免后面所有全局引用集体错位。
**命令**：`file chall`、`readelf -hW chall`、`rabin2 -I chall`、`retdec-fileinfo chall`，三者输出的基址与入口必须一致。
**失败分支**：裸固件没有 ELF 头，`file` 只报 data；改用 `retdec-decompiler -m raw -a arm64 -e little -b 64 --raw-section-vma ... --raw-entry-point ...`，基址先用中断向量表或字符串地址反推，反推不成立就保持默认并在结论里标注"基址未验证"。

### Step 2：三份输出同时生成，统一到地址索引

**目的**：拿到三份独立实现，任何一致结论都可升一级可信度。
**命令**：`retdec-decompiler chall.exe -o chall.c`、`snowman -o chall.cpp chall.exe`，Ghidra 侧用 `analyzeHeadless <proj> <name> -import chall -postScript DumpC.java` 批量导出，或直接 GUI 导出。
**失败分支**：Ghidra 无头分析超时或 OOM，先只导目标函数所在区间；RetDec 整份失败时用 `-k` 与 `--raw-*` 参数重试，仍失败则退到 `objdump -d` 加人工，不要在不同工具间反复重跑同一份失败输入。

### Step 3：用字符串与导入表定位校验逻辑

**目的**：把搜索空间从"全程序"缩到"输入被比较的那一个函数"。
**命令**：`rabin2 -zz chall | grep -i -E "flag|wrong|correct"`、`r2 -q -c "axt @ str.wrong" chall`，再顺着 `scanf`/`fgets`/`read` 的 PLT 反查调用者。
**失败分支**：字符串被加密或没有提示串；改看输入长度常量（`cmp ..., 0x20`）与循环次数，或直接在动态调试里对 `strcmp`/`memcmp` 下断点取参数。

### Step 4：三份伪代码逐函数对齐，差异回汇编

**目的**：确认关键函数的语义，尤其是常量表、循环边界、比较顺序。
**命令**：按地址切片后 `diff`，再对差异点执行 `objdump -d --start-address=0x401000 --stop-address=0x401200 -M intel chall`。
**失败分支**：三份都读不出同一语义，改用动态验证——`gdb`/`lldb` 在比较前下断点 dump 寄存器与栈，或用 Unicorn 把该函数单独抽出来跑，输入输出对齐后再反推算法。

时间盒要提前设：单个函数在伪代码上超过二十分钟没有结论，就转动态或转汇编。静态阅读的边际收益会在这时陡然下降，继续硬读只是在消耗体力。

### Step 5：还原算法并验证等价性

**目的**：把语义变成可执行的逆运算，而不是停留在"看起来像 RC4"。
**命令**：写脚本实现候选算法，对 1000 组随机输入比对脚本输出与原二进制输出（原二进制用 `subprocess` 批量喂输入）。
**失败分支**：算法含查表或魔改轮数，静态推不动；改为 patch 掉分支后动态 dump 表，或直接对变换做差分（输入改一位看输出扩散），用差分特征确定是分组还是流式。

五步走完的产出应该是一张表：函数地址、一句话语义、证据等级、对应汇编地址。没有这张表，说明还在凭感觉推进，换任何一个工具都会把时间重新花一遍。

如果手上有同版本的旧二进制或静态库，先用 BinDiff 一类的工具做函数对齐，再决定反编译谁。把"哪些函数重要"从猜测变成排序，通常比多跑一个反编译器更省时间。

## 常见变体与绕过

1. **switch 表未解析，伪代码里是一串 if。** 变体特征是 `jmp [eax*4 + 0x402000]` 且表长未知；应对是手工读表（`objdump -s -j .rodata`）算出跳转目标集合，或把表项 dump 出来按索引重排，再看每个 case 的处理。
2. **不可归约控制流，goto 成环。** 变体特征是环没有单一入口；应对是接受 goto 按块读，或用 angr 直接符号执行绕开结构问题，别指望换反编译器能把它变成 for 循环。
3. **自修改代码或运行期解密。** 变体特征是静态看是垃圾字节、运行后才出现完整函数；应对是先 dump 内存映像（`gcore`/`/proc/pid/mem`），对 dump 出来的 ELF 段再做反编译。
4. **VM 型混淆，解释器 + handler 表。** 变体特征是巨大 `switch`、handler 地址连续、取指-译码-执行三段的固定骨架；应对是不要反编译解释器主体，直接提取 handler 表并把每个 handler 翻成一条语义。
5. **尾部跳转导致函数被合并。** 变体特征是两份输出的函数数差很多、某函数末尾 `jmp` 到另一个函数体；应对是手动切函数（IDA 里 `p`、Ghidra 里 Create Function），切完再比一次函数数。
6. **ARM64 的页地址对。** 变体特征是 `adrp x8, 0x410000` 加 `add x8, x8, #0x2a0`，伪代码可能只保留一半；应对是自己算 `页基址 + 页内偏移`，并核对三份输出里的同一个全局是否落在同一地址。
7. **-O2 内联后的边界错乱。** 变体特征是"一个函数里出现两个不相关的循环"、参数个数与调用点不符；应对是按调用图而非源码直觉切分，把内联进来的块单独命名。
8. **32 位 x86 的 call/pop 取 EIP。** 变体特征是 `call $+5` 后 `pop ebx`；应对是把 `ebx` 之后的所有引用重算成绝对地址，否则整段字符串解密与全局访问全错。

## 工具与脚本模板

- 一条流水线串起来（RetDec 出全量 → Snowman 看对象 → 人工对齐 → objdump 兜底）：
    - retdec-decompiler：批量出 C，适合脚本化对比与常量集合提取
    - retdec-fileinfo：装载信息、段权限、入口、导入表，判断基址是否可信
    - snowman：C++ 视角，读 this 指针、成员偏移与虚表槽位
    - snowman-gui：调用图与交叉引用浏览，配合 x64dbg 插件使用
    - boomerang：第三意见，看 RTL 与 RefExp 理解 SSA 在反编译里的用法
    - analyzeHeadless：Ghidra 无头导出伪代码，可挂脚本批量处理
    - rabin2 / r2：字符串、导入、交叉引用，最快定位校验函数
    - objdump -d -M intel：最朴素的事实来源，回退时唯一可信的文本
    - Unicorn：把单个函数抽出来模拟执行，验证寄存器终值
    - angr：结构彻底崩坏时直接符号执行求输入
    - capstone：自己写 lifting 小工具时的解码库
    - gcc/clang：把反编译产物编回去，做再编译等价性验证

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 三份输出全都 goto 成环 | 控制流不可归约，任何结构化都会失败 | 接受 goto 按块读，别把时间花在换工具上 |
| 只有 RetDec 的循环退化成 while(1) | BIR 阶段循环识别退化 | 用 Ghidra 定循环边界，RetDec 只用来读表达式 |
| Ghidra 输出满屏 undefined8 | 类型推断在间接调用处放弃 | 手工设函数签名，或换 Snowman 看 C++ 类型 |
| 全局变量偏移三份各不相同 | 装载基址或 PIE 处理不一致 | 用运行时 `info proc mappings` 校准，别用静态猜的 |
| Snowman 少了好几个函数 | 自带解码器不认新指令（AVX、CET） | 用 RetDec 或 objdump 补齐，别当作函数不存在 |
| 静态结论与动态结果矛盾 | 未定义行为、标志位依赖、宽窄转换 | 信动态，静态只用来读结构 |

验证要点：

- 同一输入在两份伪代码上手工推演，比对寄存器终值是否一致，不一致就回汇编。
- 交叉印证前先固定基址，否则三份输出的全局地址天然不同，会把前端问题误判成语义分歧。
- 统计三份输出的函数数，差距超过 10% 就必须逐地址对齐，不要继续往下做算法还原。
- 检查伪代码行数与反汇编指令数的比例，明显低于 1:3 通常意味着函数被截断或大段内联。
- 三份输出的同一函数在 `gdb` 里下断点比对寄存器终值，静态结论与动态冲突时以动态为准，并把冲突原因记进笔记。

## 进阶方向

- 自己写一层 lifting：Capstone 解码 + 自定义 IR，专门对付题目自造的指令集或魔改架构。
- 用 Ghidra 的 P-code 作为统一中点，把 RetDec 的 LLVM IR 与 Snowman 的 IR 都映到 P-code 上做机器化对比。
- 读 `llvmir2hll` 的结构化源码，理解 BIR 阶段在什么条件下放弃消 goto。
- 把 VEX IR 当作第四意见，用 angr 的 lifting 结果验证前几份输出的语义。
- 做反编译器差分：同一二进制两份输出的 AST 对齐，差异处往往正是混淆插入点。
- 把再编译验证流水线化：自动编译、自动跑测试用例、自动报告语义不一致的函数。
- 类型恢复对比：Hex-Rays 的 SetType、Ghidra 的 AutoFill、Snowman 的 struct 推断，三者对同一结构的还原差异本身就是情报。
- 用差分测试量化可信度：对同一函数按两份反编译结果各写一版实现，随机输入比对，先崩的那版说明对应工具的 lifting 有洞。

## 参考来源

- RetDec 项目文档与 `retdec-decompiler` 命令行帮助（含 `bin2llvmir`、`llvmir2hll` 的阶段划分）
- Snowman decompiler 项目 README 与源码（C++ 输出风格与 `core::ir` 设计）
- Boomerang decompiler 项目文档与开发者手册（RTL 类层次、RefExp 与 SSA 设计）
- Cifuentes《Reverse Compilation Techniques》，控制流结构化算法的经典出处
- Ghidra 官方反编译器文档与 `analyzeHeadless` 使用说明
- LLVM Language Reference，理解 RetDec 前端产物所需的 IR 语义
