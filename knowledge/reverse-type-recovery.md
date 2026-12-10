---
title: "CTF Reverse - 类型与结构还原：从访问模式到结构体定义"
categories: ["reverse"]
topics:
  - "指针算术与偏移访问的结构推断"
  - "字段对齐、padding 与联合体判别"
  - "数组边界与循环归纳推断长度"
  - "函数原型还原：参数个数与寄存器/栈位的对应"
  - "还原结果落地：IDA 结构体导入与 DWARF 重建"
signals:
  - "大量 [reg+0xNN] 访问且常量呈固定间距"
  - "程序解析外部二进制格式但无符号"
  - "题目要求给出结构体字段或某字段的语义"
  - "同一批位移的差值恒为 0x28、0x18 这类 sizeof，暗示结构体数组"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 类型与结构还原：从访问模式到结构体定义

> **适用版本**：x86-64 SysV 与 Win64 双 ABI；IDA Pro 9.x、Ghidra 11.x、rizin 0.7.x、pahole 1.2x、gcc 14 / clang 18
> **最后更新**：2026-12-10
> **覆盖**：偏移访问归组与 stride 检测、对齐递推与 union/位域判别、循环归纳求数组长度、参数槽与函数原型还原、IDA/Ghidra/rizin 落地与 DWARF 重建
> **参考**：System V AMD64 psABI、Microsoft x64 软件约定、Itanium C++ ABI、DWARF 5 规范、Hex-Rays 与 Ghidra 官方文档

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

**信号：一个基址寄存器上挂着四个以上不同常量位移。** `mov eax,[rdi]; mov ecx,[rdi+4]; lea rsi,[rdi+8]; mov rdx,[rdi+0x20]` 这种「同一寄存器 + 单调位移」的簇，是人手或编译器产出结构体的最强痕迹；位移越稀疏，越像结构体而不是一串独立全局变量。

**信号：位移常数之间的差值恒定。** 元素基址落在 `0x40`、`0x68`、`0x90`，差恒为 `0x28`，几乎必然是 `sizeof == 0x28` 的结构体数组；先把 `0x28` 当成候选 sizeof，再回头解元素内部布局。

**信号：`malloc`/`fread`/`sub rsp` 后面跟着同一个常量。** `malloc(0x28)` 加 `memset(p,0,0x28)`，或 `fread(buf,1,0x28,fp)` 里的 `0x28` 就是 sizeof 的直接上界，比任何静态推断都硬；`sub rsp,0x30` 则说明对象在栈上，还要扣掉对齐与 canary。

**信号：程序解析外部二进制格式却完全没有符号。** 出现 `cmp dword [rdi], 0x464C457F`、`movzx eax,byte [rdi+0x4]` 这类「magic 比较 + 变长字段」时，题面十有八九要你给出某字段的语义，而不是直接给 flag。

**信号：同一位移在不同分支里读到不同宽度。** `mov eax,[rdi+0x8]` 与 `movsd xmm0,[rdi+0x8]` 同时存在且互斥，就是 union 或位域；先找判别字段与跳转表，再决定 sizeof 取哪一支。

**判读：`[rbp-0xNN]` 与 `[rdi+0xNN]` 混在一张表里。** 负位移是帧内局部变量，不属于传入对象；只有 `lea rdi,[rbp-0x28]` 把它当实参传出去时，才升级为「结构体实例位于栈上」。

## 核心知识点

`[base + disp]` 是结构体成员在汇编里留下的唯一痕迹，所以还原的起点永远是「把所有基址归一到同一个对象根」。`rbx = rdi + 0x10`、`r12 = [rdi + 0x8]`、`mov eax,[rdi + rcx*8 + 0x10]` 三种形态要分开记：前两个是别名，第三个带索引缩放，scale 就是元素宽度。

### 1. 指针算术与偏移访问的结构推断

归组后的判据有三条：位移集合必须含 0（`[base]` 只是省略了 disp=0），不含 0 说明 base 已经指向对象内部，要先把 base 减回去；集合的 gcd 是可能的最小对齐单位，出现 `0xC`、`0x1C` 这类非 8 倍数位移时该结构体 maxalign 只可能是 4；相邻位移满足 `off_i + size_i == off_{i+1}` 时中间无空洞，小于则存在 padding 或没人整体访问的数组、内嵌结构。

指针与整数靠「是否二级解引用」区分：`mov rax,[rdi+0x18]; mov eax,[rax]` 是 64 位指针；`mov eax,[rdi+0x18]; shl eax,2; add rsi,rax` 更像长度或计数。宽度看搬运指令而不是寄存器名：`movzx` 定无符号窄整型、`movsx` 定有符号、`movss`/`movsd` 定浮点、`movdqu` 往往表示 16 字节内嵌数组或 SIMD 批量拷贝。

别名归一是最容易偷懒也最容易翻车的一步：一旦出现 `lea rbx,[rdi+0x10]`，之后所有 `[rbx+disp]` 的真实偏移都是 `disp + 0x10`，把别名当成新对象会让两套偏移表互相污染。做法是沿支配树找该寄存器的唯一定义点，遇到 `rbx = rdi` 与 `rbx = [rdi+0x8]` 两个定义就分别建表并取交集，绝不合表。

带缩放的形态要还原符号：`mov eax,[rdi+rcx*4-0x8]` 说明 0 基址被减了 8，常见于 1-based 数组、或指针已指向结构体中段；此时成员偏移是 `rcx*4-0x8+8`。缩放因子 1/2/4/8 就是元素宽度，而 `[rdi+rcx*8+0x10]` 里的 `0x10` 是数组在结构体内的起始偏移，`8` 是指针宽度——两者不能混谈。

跨函数合并是补全字段的关键：同一个结构体会被 parse、print、free 三个函数分别访问，单看一处必然缺字段。把三处的位移集合并后按第 2 节的对齐递推重排，通常会多出几个「只写一次、没人再读」的字段，这些字段往往就是校验和、长度或状态位。

嵌套结构体的判据是「内层只以一个基址整体出现」：`lea rsi,[rdi+0x18]` 作为实参传给另一个函数，而调用者从不直接读 `[rdi+0x20]` 以下的内层字段，说明 `0x18` 起是子对象，sizeof 由内层决定。若外层也直接读内层第一个字段，说明编译器已把单继承或匿名成员展平，按展平偏移算即可。

全局对象的形态要认得：非 PIE 下是绝对地址 `mov eax,[0x404040]`，PIE 下是 `mov eax,[rip+0x2e123]`，两种写法里绝对地址都不重要，重要的是同一基址上的位移差值。把所有 rip 相对位移减去最小者即得字段偏移，再回填 `ImageBase` 判断它落在 `.data` 还是 `.bss`。

二次加载的别名风险最高：`mov rbx,[rdi+0x8]` 之后 `[rbx+0x4]` 属于另一个对象，若误并入同一张表，gcd 会塌成 1 或 2，整张布局随之报废。判据很简单——该 `mov` 的源操作数带方括号即解引用，属新对象；不带方括号才是纯偏移。

反例要记牢：`[rdi+0xC]` 与 `[rdi+0x18]` 之间空 12 字节，不一定是 padding。若 `lea rsi,[rdi+8]` 出现过并作为 `strcmp`/`memcpy` 的源，那 12 字节很可能是 `char name[16]` 的一部分，被当成整体指针传走了。

### 2. 字段对齐、padding 与联合体判别

正向递推是 `off_1 = 0`、`off_i = align_up(off_{i-1} + size_{i-1}, align_i)`、`sizeof = align_up(end, maxalign)`；反向求解则把观测到的 `(off, type)` 按偏移升序贪心落位，重叠即报错、非对齐即怀疑 packed。三类空洞要分开记：成员前 padding、尾部 padding、嵌套子结构的起始 padding，后者常被漏算。

以 `struct pkt { uint32 magic@0; uint32 len@4; char name[16]@8; void *payload@0x18; uint64 csum@0x20; }` 为例，成员总长 `4+4+16+8+8 = 0x28`，`maxalign = 8`，`align_up(0x28,8) = 0x28`，尾部 padding 为 0；把 `csum` 换成 `uint32` 就出现 4 字节尾 padding，而 sizeof 仍是 `0x28`——这正是「sizeof 不等于成员总和」的日常形态。

union 的判据不是「同偏移多类型」，而是「同偏移多类型且两条访问互斥」。编译器给 `switch (tag)` 生成 `jmp qword [rax*8 + 0x402010]` 时，tag 字段（通常在 0x0 或 0x4）就是判别字段，各分支对同一偏移的读取宽度即为各成员的宽度，`sizeof = align_up(max(sizes), maxaligns)`。

位域同样是「同偏移多宽度」：`mov eax,[rdi+0x4]; shr eax,5; and eax,0x3F` 说明 0x4 偏移处、bit5 起 6 位宽的字段。把 (移位量, 掩码) 收集起来即得 (bit_off, width)，再按声明类型的存储单元回推字节偏移。

对齐上限决定 sizeof 的取整粒度，别默认是 8：字段最宽为 4 时 maxalign 就是 4，`sizeof` 只需 4 对齐；一旦出现 `__attribute__((aligned(16)))` 或 SSE 成员，栈实例地址必然 16 对齐，`and rsp,-16` 与数组元素间距恰为 0x20/0x30 的倍数就是旁证。

padding 里可能藏着真实数据，也可能被清零：`memcmp(a,b,0x28)` 会连 padding 一起比，题目把标记写进 padding 时肉眼按字段读永远读不到；反之看到 `memset(p,0,sizeof)` 就知道该结构体的比较忽略 padding，此时 padding 内容可以任意。

尾 padding 与 stride 不等时要分开记账：`stride > align_up(end, maxalign)` 说明元素之间还有额外间隔，可能被 `_Alignas`、手写 `char pad[N]` 或联合体撑开；这时 sizeof 取 stride，而字段递推只到 `end`，两者都记下来才不会在越界判断上出错。

零长数组与空结构体是两处特例：GNU C 的 `char tail[0]` 不推进偏移也不计入 sizeof，只提供一个指向尾部的指针；C++ 的空类 sizeof 为 1 且常被当作占位成员。看到「两个字段同偏移」「sizeof 突然多 1」先想这两条，而不是怀疑对齐。

位域与 union 混排时按「整单元读写」建模：`union { struct { unsigned a:3, b:5; } s; uint8_t byte; }` 的手段是一条 byte load 取整个单元、掩码写回。看到同偏移既有 `mov al,[rdi+0x4]` 又有 `and byte [rdi+0x4],0xC7`，就按单元宽度 1、两位域 3+5 建布局。

### 3. 数组边界与循环归纳推断长度

数组长度从来不在类型里，只在循环里。三种可复现的归纳形态：计数型 `mov ecx,[rdi+4]`（长度来自文件头字段，与循环上界同源）、立即数型 `cmp ecx,0x1F; jle`（`<=` 差一，真实 count 是 32）、末指针型 `sub rsi,rdi; sar rsi,5`（差值除以元素宽度，元素 32 字节）。

```asm
; 末指针型：rdi 指向首元素，rsi 指向末元素之后
    xor   eax, eax
.L: add   eax, dword [rdi]        ; arr[i].v
    add   rdi, 0x18               ; stride = 0x18
    cmp   rdi, rsi
    jne   .L
; 计数型：长度字段在 [rbx+4]，上界由它决定
    mov   ecx, dword [rbx+4]
    test  ecx, ecx
    je    .done
```

stride 检测的可靠做法不是取最小差，而是「同一访问模式配对」：两次出现同形态指令、仅位移不同（`[rbx+0x100]` 与 `[rbx+0x118]`），位移差 `0x18` 就是 stride 候选；遇到 `imul rcx,rcx,0x18` 或 `shl rax,5` 时立即数直接印证。取 gcd 会翻车——`{0x100,0x108,0x118,0x120}` 的 gcd 是 8，真 stride 却是 `0x18`。长度还可能被 clamp：`cmp eax,0x100; cmova eax,0x100` 是上限 256，`and eax,0x3F` 是按 64 取模，看到这两类就别把循环次数当真实长度，否则越界判断全盘偏移；字符串数组则看哨兵，`cmp byte [rdi+rcx],0` 是 NUL 终止，`cmp al,0xFF` 是自定义分隔符。

### 4. 函数原型还原：参数个数与寄存器/栈位的对应

参数个数的硬证据在调用点，不在被调函数里：按顺序数 `call` 前写入的槽位，SysV 是 `rdi`、`rsi`、`rdx`、`rcx`、`r8`、`r9`，Win64 是 `rcx`、`rdx`、`r8`、`r9` 加 0x20 字节影子空间。第 7 个及以后（SysV）落在 `[rsp + 8*(N-7)]`，Win64 第 5 个及以后落在 `[rsp + 0x20 + 8*(N-5)]`。

三个容易少数一处的隐藏参数：按值返回大结构体时调用者先 `lea rdi,[rbp-0x40]`（Win64 是 `rcx`）传隐藏缓冲区，实参要加一；C++ 成员函数的 this 占掉首槽，字段访问因此全变成 `[rcx+0x8]`、`[rcx+0x10]`；可变参数函数在 SysV 下要把 `al` 设成用到的 xmm 个数，`xor eax,eax` 表示零个浮点实参。

类型从搬运方式反推：`movzx`/`movsx` 定窄整型与符号，`lea rdi,[rip+0x...]` 定字符串或全局对象地址，`xor ecx,ecx` 多半是 `0`/`NULL`，`mov r8d,1` 多半是布尔或枚举。返回值看调用后的消费：`test eax,eax; js` 是有符号整型，`cmp rax,-1` 是指针哨兵，调用后直接 `movsd [rbp-0x8],xmm0` 是浮点返回，完全不使用按 `void` 处理。

「参数槽被写但不被读」是判断调用约定错位的第一线索：Win64 的第 2 个实参是 `float` 时 `rdx` 槽空置、值在 `xmm1`；手写 shim 常见 `mov rcx,rdi` 后直接进 Win64 风格代码，此时必须按它实际读取的寄存器算参数，而不是按目标平台默认约定套。

sret 的确认顺序不能颠倒：先看调用后是否有人消费 `rax` 或 `xmm0`，再看首槽是否被写成栈地址、函数尾是否有 `mov rax,rdi`，三条同时成立才是隐藏返回缓冲区；只凭「首参是栈地址」下结论，会把普通的输出缓冲实参误判成 sret。

按值传结构体时参数个数会比源码少：SysV 把 ≤16 字节的对象按八字节分类拆进整数与向量槽，`movups xmm0,[rdi]` 加 `mov rax,[rdi+0x10]` 是 24 字节对象走内存拷贝的典型形态；Win64 只有 1/2/4/8 字节 POD 能进寄存器，更大的直接按引用传递，表面看像少传了参数。

spill 不是参数：`mov [rbp-0x8],rdi` 只是把入参落盘以便后面复用，判据是它是否被再次装入并传给别的函数。同理 `mov [rsp+0x8],rcx` 在 Win64 里可能是把 home space 当临时变量用，数参数时以「首次被读」的位置为准，而不是以被写的位置为准。

间接调用点要先解析槽位再谈签名：`call qword [rax+0x18]` 里 `0x18` 是虚表第 4 槽（每槽 8 字节），不是参数；真正的参数要看 `rax` 之外的寄存器被写了什么，以及目标函数体入口读了哪些寄存器。把槽位序号当参数序号是最常见的读错。

非 C ABI 不要硬套：GCC 的 `regparm(3)` 用 `eax`、`edx`、`ecx`，与 MSVC fastcall 顺序不同；Go 1.17 起参数走寄存器但接收者与多返回值另有规则；Rust 的 `&self` 等同 C 首参。遇到这三种运行时，先确认编译器与语言版本，再决定用哪套槽位表。

### 5. 还原结果落地：IDA 结构体导入与 DWARF 重建

IDA 的落地路径最短：`Shift+F1` 打开 Local Types，`Ins` 新建、粘贴 C 声明、`Numpad +` 编译，然后返回反编译视图对参数按 `Y` 套用类型，或对反汇编行按 `T` 给变量定类型；批量场景用 IDAPython 的 `ida_typeinf.parse_decls` 一次导入整段头文件内容，比手工敲快一个量级。字段名一旦生效，伪代码里 `a1->field_18` 会立刻变成 `a1->payload`，后续逻辑才读得动。

编译报错本身就是判据：`Numpad +` 失败常见于用了裸 `uint32_t` 而没带 typedef，IDA 内置的是 `_DWORD`、`_QWORD`、`__int64` 一套；把声明改成内置类型或在 Local Types 里补一行 `typedef unsigned int uint32_t;` 即可，别怀疑自己的偏移推错了。

套用之后必须核对实际偏移：在反编译视图里对 `a1->field_8` 按 `T` 看落点，若与推断不符，多半是 IDA 按自己的对齐规则重排了——给结构体加 `__attribute__((packed))` 或 `#pragma pack(1)` 前缀再编译，字段就会紧排到观测位置。

Ghidra 走 Data Type Manager：新建 Structure，按观测偏移逐字段填类型与长度，或用函数参数右键的 Auto Create Structure 生成草稿再修正；脚本侧用 `StructureDataType` 加 `dtm.addDataType` 批量重建。rizin 用一行 `td struct pkt {int magic; int len;};` 定义，`ts` 复核字段，`afvt arg1 pkt` 把参数套成结构体指针，`pf` 按格式打印内存实例。

有调试信息时不要手工推：`readelf --debug-dump=info` 过滤 `DW_TAG_structure_type` 能直接拿到成员名、`DW_AT_data_member_location` 与 `DW_AT_byte_size`；`pahole -C pkt` 会把 padding 与空洞一并列出，是校验求解器的最好标签；gdb 里 `ptype struct pkt` 与 `print sizeof(struct pkt)` 能当场对拍。

DWARF 的细节要分清版本：`DW_AT_data_member_location` 可能是常量，也可能是 `DW_OP_plus_uconst` 位置表达式，必须按表达式求值；位域在 DWARF 4 用 `DW_AT_bit_offset`（自高位起算），DWARF 5 改用 `DW_AT_data_bit_offset`（自对象起点起算），直接混用会整体偏移错位。

PE 侧从 PDB 恢复：`llvm-pdbutil dump -types` 能打印 `LF_STRUCTURE` 与 `LF_FIELDLIST`，成员偏移、位域与 `LF_UNION` 都在其中；IDA 加载 PDB 后类型可以直接套用，但注意 PDB 是链接期快照，`/OPT:ICF` 合并过的类型可能张冠李戴。

彻底 strip 的样本还有两条野路子：按 build-id 去 debuginfod 取同版调试包；或用 Frida 在解析函数入口 `hexdump(this.context.rdi.readByteArray(0x28))`，拿真实实例反推字段落点。前者给出精确布局，后者只在有运行时可用时成立。

落地要形成闭环而不是一次性动作：把脚本导出的「字段名-偏移-宽度」表回灌给第 2 节的求解器做一致性断言，再用 `offsetof` 断言程序编译一遍；三个阶段任一处不等就回到 Triage 重看访问集，别在反编译器里手动挪字段凑数。

### 6. 自洽校验与字段语义：让还原结果可证伪

任何布局都要过三道闸：访问集覆盖（还原出的每个字段都对应至少一条真实访存，没有凭空出现的成员）、sizeof 一致（求解出的 sizeof 必须等于数组 stride，且能被 maxalign 整除）、动态对拍（hexdump 出的实例里，指针字段的高 4 字节要么全 0 要么指向已映射区）。

覆盖率是可以量化的：字段覆盖率 = 有真实访存的字段数 / 求解出的字段数，低于 0.6 通常意味着漏了函数（构造、序列化、析构）或存在未走到的基本块。补覆盖率优先翻交叉引用，而不是继续在单函数里抠位移。

字段语义靠常量反查：magic 命中已知签名（`0x464C457F` 是 ELF、`0x04034B50` 是 ZIP 本地头）、与 `strlen`/`memcpy` 长度参数同源的字段是 len、被 `lock inc/dec` 或成对自增自减的是引用计数、被 `shr`/`xor` 后再比较的是校验和。命名不必好看，但必须能被一条指令证伪。

宽度的反例最常见的是「一个 64 位被拆成两个 32 位」：两条相邻的 4 字节 load 若在后续被 `shl rdx,32; or rax,rdx` 拼回，就是一个 `uint64`；反之两条 4 字节 load 各自独立参与比较，才是两个 `uint32`。判据永远是消费端，而不是加载端。

最省事的对拍是生成 C 断言程序：把还原的 struct 写进 `.c`，用 `offsetof`/`sizeof` 逐项打印，与求解器输出做文本 diff；差值不为零就说明 ABI 或类型宽度猜错，此时优先怀疑 `long`（SysV 8 字节、Win64 4 字节）与 `wchar_t`（4 vs 2）。

尺寸类字段要靠行为验证：把长度字段从 0x10 改成 0x20，若程序仍按 0x10 处理，说明它是「解析器读到的值」而真实长度另有来源；这类字段在题目里常被用来误导，语义必须以「谁消费它」而不是「谁写入它」为准。

还原到能写回反编译器并让伪代码「一读就懂」就算达标；此时再回头看题目要求的字段，通常只剩两三个候选，用动态输入喂不同值观察哪个字段跟着变，就能定死语义。

## 攻击链与解题流程

### Step 1：锁定对象诞生点与 sizeof 上界

**目的**：先找到 `malloc`/`calloc`/`fread`/`sub rsp` 后的常量，拿到 sizeof 的硬上界，避免后面在无限空间里瞎猜字段。
**命令**：`rizin -A -q -c 'aaa; axt @ sym.imp.malloc; axt @ sym.imp.fread' ./chall`；IDA 里对 `malloc` 交叉引用逐个看调用点常量；PE 样本另查 `HeapAlloc` 与 `operator new`。
**失败分支**：分配被内联、走 arena 或按 `1<<n` 批量分配 → 改抓 `memset` 第三参数、`fread` 第三参数与 `sub rsp,imm` 三条旁证，仍无则动态 hook 分配器统计尺寸分布。

### Step 2：抽取全部偏移并求 stride

**目的**：把一个基址上的位移集合整理成有序表，求出元素步长，把「一个结构体」升级为「结构体数组 + 元素内布局」。
**命令**：`objdump -d -M intel --no-show-raw-insn ./chall | grep -oE '0x[0-9a-f]+\(%(rdi|rsi|rbx|r12)\)' | sort | uniq -c`，再按下面的配对法求 stride。
**失败分支**：位移差杂乱无章 → 该基址其实是多个结构体指针，先做别名分析（找 `mov rbx,[rdi+0x18]` 这类二次加载），把每个指针单独归组。

```python
offs = [0x100, 0x108, 0x118, 0x120, 0x130, 0x138]   # 同一基址上的位移
pair = sorted({b - a for a in offs for b in offs if b > a})
print([hex(s) for s in pair if s % 8 == 0][:4])      # 候选 stride，取 0x18
stride, span = 0x18, 0x10
print("ok" if stride % 8 == 0 and span < stride else "reject")
```

### Step 3：按访存宽度与符号扩展定字段类型

**目的**：给每个偏移定下宽度（1/2/4/8/16）与符号，宽度错了整张表会连环错位。
**命令**：`objdump -d -M intel ./chall | grep -B1 -A1 '\[rdi'`；rizin 用 `pd 64`，Ghidra 直接读反编译里的 `undefined4`/`undefined8` 再人工收紧。
**失败分支**：只看到寄存器宽度、看不到内存宽度（`mov eax,[rdi]` 与 `movzx eax,byte [rdi]` 都写 eax）→ 以 `byte/word/dword/qword ptr` 或 `movss`/`movsd` 后缀为准；被 SIMD 批量搬走时改看 `movups` 的跨度与掩码。

### Step 4：循环归纳求数组长度与上界

**目的**：确定每个数组的元素个数，它决定越界点、也决定某些题目的 OOB 是否可触发。
**命令**：`rizin -A -q -c 's sym.parse; pdf' ./chall` 对照三条形态；动态侧 `gdb -batch -ex 'b *parse+0x40' -ex 'p $ecx' -ex 'p $rsi-$rdi' ./chall`。
**失败分支**：长度来自文件头且被 `cmova` clamp → 先确认长度字段的宽度与字节序，再确认 clamp 上限，否则算出的循环次数永远偏大。

### Step 5：落地类型并动态对拍

**目的**：把推断写回反编译器让伪代码可读，并用真实实例验证字段落点。
**命令**：IDA Local Types 粘贴声明后 `Numpad +` 编译、参数按 `Y` 套用；Ghidra 用 Data Type Manager 逐字段填；rizin 用 `td struct ...` 加 `afvt arg1 pkt`；gdb `ptype struct pkt` 复核。
**失败分支**：套用后字段错位或伪代码报警 → 用 `offsetof` 断言程序对拍 sizeof；仍不符则按对端 ABI 换 `long` 宽度重推。

## 常见变体与绕过

按「变体特征 → 应对」索引；前四条覆盖编译器与数据模型的差异，后四条覆盖源代码隐藏结构的手段。

- **packed 结构（`#pragma pack(1)`）**：字段紧排、`double` 落在 `0x9` 这类非对齐地址 → 把所有 align 当 1 重解，并注意目标可能出现两条 4 字节 load 拼一个 8 字节成员。
- **union + 判别字段 + 跳转表**：同偏移多宽度且互斥，另有 `jmp qword [rax*8+0x402010]` → 先定 tag 偏移与取值域，再逐分支取 max 求 sizeof。
- **柔性数组 / 变长尾部**：`sizeof` 只算到头部，`data[]` 从固定偏移起、长度由前置字段给 → 把尾部当独立缓冲区，用 `fread` 长度参数交叉验证。
- **C++ 对象**：偏移 0 是 vptr，字段从 0x8 起，虚调用是 `mov rax,[rdi]; call qword [rax+0x20]` → 先把 vtable 槽位与字段区分开，再按继承层数补 this 调整。
- **位域与枚举混排**：`shr` 加 `and` 组合给出 (bit_off, width)，`enum` 可能只占 1 字节 → 按声明类型的存储单元回推字节偏移，别按位紧拼。
- **网络序与大小端**：解析外部格式时字段常经 `bswap`/`movbe`/`__builtin_bswap32` → 见到 `rol ax,8`、`xchg` 成对出现就按大端解释，别当成加密。
- **外部 schema 驱动（protobuf/TLV/自描述）**：字段偏移由 schema 计算而非编译期常量，`imul` 加 `add` 动态寻址 → 放弃静态偏移表，改抓 schema 表本身（字符串、长度前缀、tag 表）。
- **VM/壳内偏移被编码**：偏移来自查表或 `xor` 解码 → 先解出偏移常量表，再把表喂给求解器，不要在 VM handler 上逐个推。

## 工具与脚本模板

下列清单按「先定位、再求解、最后落地」排列；每条都可直接敲，括号里是它解决的问题。

    - `objdump -d -M intel --no-show-raw-insn`：导出带位移的反汇编，grep `\[rdi` 即可抽偏移集合
    - `rizin` 的 `axt`/`pdf`/`pd`：按交叉引用找对象诞生点，逐函数看 `[base+disp]` 的分布
    - `ida_typeinf.parse_decls`：IDAPython 批量导入 C 声明，配合 Local Types 的 `Numpad +` 手工编译
    - IDA 的 `Y`/`T` 键：`Y` 改函数原型，`T` 给变量或内存处定类型，改完伪代码立刻重排字段名
    - Ghidra 的 Data Type Manager：新建 Structure 逐字段填，`StructureDataType` 脚本化批量重建
    - `rizin` 的 `td`/`ts`/`afvt`：`td` 定义结构体、`ts` 复核字段、`afvt arg1 pkt` 套到参数
    - `pahole -C` 与 `readelf --debug-dump=info`：从 DWARF 直接读成员偏移与 byte_size，作为求解器标签
    - `gdb` 的 `ptype`/`print sizeof`：套用本地声明后当场对拍，比肉眼数偏移快
    - `Frida` 的 `hexdump(ptr.readByteArray(0x28))`：在解析入口 dump 真实实例，验证指针字段与 tag
    - `gcc -Wpadded` 与 `offsetof` 断言程序：把还原结果编译一遍，用编译告警与断言暴露空洞
    - `z3` 或贪心求解器：把 `(off,type)` 当约束求最小布局，重叠与非对齐本身就是结论
    - `diaphora`/FLIRT 一类签名匹配：先剥离 libc 与运行时的结构体，剩下的才是题目自定义布局

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 求解器给出某个「字段」，但该偏移从未被访问 | 把 padding 区当成了成员 | 用访问集覆盖校验：只有真实出现过的偏移才是字段，其余按对齐递推补 padding |
| sizeof 算出 0x26，而数组下一元素落在 +0x28 | 用成员末地址当 sizeof，漏了尾部 padding | `sizeof = align_up(end, maxalign)`，并用 stride 复核必须相等 |
| 按 8 字节 `long` 解 Windows 样本，整表偏移全错 | LP64 与 LLP64 混用 | Win64 下 `sizeof(long)==4`、8 字节只有 `long long`/`__int64` 与指针 |
| 同一位移出现 dword 与 qword 两种宽度就判重叠 | 实为 union 或位域 | 看两条访问是否在同一支配边界内互斥；union 的 sizeof 取各分支 max |
| 把 `cmp ecx,0x1F; jle` 的长度当成 31 | `<=` 差一，或末指针型已含 +1 | count 取立即数加一，并用 `end-begin` 除以 stride 复核 |
| 偏移 0 的 qword 被命名为 magic | 那是 C++ 对象的 vptr | 看它是否只被 `mov rax,[rdi]; call qword [rax+N]` 使用，是则字段从 0x8 起 |

验证要点：

- 伪代码里每个 `a1->field` 的偏移与 Step 2 的偏移集一一对应，不多一个也不少一个。
- 还原的 struct 编译后 `offsetof`/`sizeof` 输出与求解器结果逐项相同，diff 为空才算过。
- 数组第 k+1 个元素地址减第 k 个必须等于 sizeof，且 sizeof 能被 maxalign 整除。
- 动态 hexdump 真实实例，指针字段高 4 字节要么全 0 要么指向已映射区，tag 字段取值域有限。
- 把 sizeof 上的 `malloc` 常量、`fread` 长度与 stride 三者对齐，任一不等就回头查 ABI 与 packed。

## 进阶方向

从「手工推一张表」到「自动化流水线」是这一主题的主线，下列方向按投入产出排序。

- 用 Unicorn/Triton 做「字段级污点」：给每个候选字段喂不同魔数，观察哪个分支被影响，自动命名与定宽。
- 把访问集与对齐递推写成 SMT 约束（z3），一次求出全部自洽布局，再用动态实例筛掉多余解。
- 对 C++ 目标沿 vtable/RTTI 反推类层次，把字段还原升级为「成员函数原型 + 继承偏移」。
- 结合 FLIRT/diaphora 剥离运行时后，对剩余部分做结构体聚类，识别同一模板的多个实例。
- 把还原结果接进 angr 的 SimType 系统，让符号执行直接在结构体语义上跑，减少手工建模。
- 对固件/驱动做跨版本 diff：同一结构体在不同固件版本里字段增删，是定位协议演化最快的路径。
- 把「偏移表 → 求解 → 落地 → 对拍」封装成一条命令，纳入团队知识库的固定前置步骤。
- 用 LLM 辅助生成候选字段名，但只用它做命名，布局与宽度必须由前述判据证伪。

## 参考来源

- System V Application Binary Interface — AMD64 Architecture Processor Supplement（参数分类、结构体传参、红区）
- Microsoft Learn：x64 calling convention、Overview of x64 ABI conventions、Parameter passing
- Itanium C++ ABI（对象布局、vtable、虚基类偏移）
- DWARF Debugging Information Format Version 5（`DW_TAG_structure_type`、`DW_AT_data_member_location`）
- Hex-Rays IDA Pro 文档（Local Types、类型系统、反编译器类型传播）
- Ghidra 官方文档（Data Type Manager、Auto Create Structure、p-code 类型推断）
