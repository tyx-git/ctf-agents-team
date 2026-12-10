---
title: "CTF Reverse - 调用约定与栈帧识别：从寄存器到 thunk"
categories: ["reverse"]
topics: ["调用约定", "栈帧布局", "可变参数", "thunk 与尾调用"]
signals: ["rdi/rsi/rdx/rcx 顺序取参，典型序言 55 48 89 E5 48 83 EC", "ecx 传 this 且函数体出现 [rcx+0x8] 解引用", "32 位 __fastcall/__stdcall 尾部 ret 0Ch 清栈", "va_start 附近 movaps 保存 xmm0-7 到影子空间", "函数尾是 jmp 而非 ret"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 调用约定与栈帧识别：从寄存器到 thunk
> **适用版本**：IDA Pro 9.x、Ghidra 11.x、Binary Ninja 4.x、rizin 0.7.x、x86-64 SysV ABI 与 Microsoft x64 ABI、Unicorn 2.x
> **最后更新**：2026-12-10
> **覆盖**：x86-64 与 32 位 x86 调用约定的识别、栈帧与局部变量定位、可变参数还原、thunk 与尾调用判定、从调用点反推函数签名
> **参考**：System V AMD64 ABI 补充文档、Microsoft x64 软件约定文档、Agner Fog 调用约定综述、IDA/Ghidra/rizin 官方手册

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

**信号一：参数寄存器第一次被读取的位置。** 在被调函数入口、任何写操作之前，看哪些寄存器被当作输入读走。x86-64 SysV 的首个整型参数是 `rdi`，Win64 是 `rcx`；若同时看到 `sub rsp, 0x28` 与 `mov [rsp+0x20], r9`，基本可以锁定 Win64 加 32 字节影子空间。叶函数可能完全没有序言，此时参数寄存器读写就是唯一线索。

**信号二：`ecx` 与 `[rcx+0x8]` 的组合。** 32 位入口处把 `ecx` 落到 `[ebp-4]`，之后反复用 `[ecx+0x8]`、`[ecx+0xC]` 取成员，是 MSVC `thiscall` 的经典形态。x86-64 下成员函数的 this 走 `rdi`（SysV）或 `rcx`（Win64），虚调用表现为 `mov rax, [rcx]` 后 `call qword [rax+0x10]`；看到二级解引用即 vtable。

**信号三：`ret n` 与清栈发生在哪一侧。** `ret 0Ch`、`ret 0x10` 说明被调方清栈，配合入口处是否读 `ecx`/`edx` 可区分 `__fastcall` 与 `__stdcall`。纯 `ret` 则大概率是 cdecl，需要在调用点找 `add esp, N`；优化后的清理可能写成 `lea esp, [ebp-0x...]` 或 `mov esp, ebp`，不要只匹配 `add esp`。

**信号四：`movaps` 成群出现。** 序言里出现 `movaps [rbp-0x70], xmm0` 一直排到 `xmm7`，并被 `test al, al` 条件跳过，几乎就是 SysV 可变参数函数的寄存器保存区。若随后还有 `lea rsi, [rbp-0x...]` 作为第二个实参传给 `__printf_chk`，可以直接把该函数标成格式串函数。

---

## 核心知识点

### 1. x86-64：SysV 与 Win64 的寄存器、影子空间与返回值

SysV（Linux/macOS）整型与指针参数依次进 `rdi`、`rsi`、`rdx`、`rcx`、`r8`、`r9`，浮点参数独立使用 `xmm0`–`xmm7`；Win64 只有四个整型槽 `rcx`、`rdx`、`r8`、`r9`，浮点走 `xmm0`–`xmm3`，且调用者必须为这四个槽预留在栈上的 32 字节 home space（影子空间），即使实参不足四个也要分配。

```asm
; SysV：rdi rsi rdx rcx r8 r9，浮点 xmm0-xmm7，无影子空间
foo:
    mov  eax, [rdi+0x8]
    ret
; Win64：rcx rdx r8 r9，浮点 xmm0-xmm3，32 字节影子空间
bar:
    mov  [rsp+0x8], rcx          ; 未优化时溢出到 home space
    sub  rsp, 0x28
    ret
```

返回值同样分家：SysV 的 128 位整型用 `rax:rdx`，浮点用 `xmm0`；Win64 整型用 `rax`，浮点用 `xmm0`。结构体按值返回时 SysV 超过 16 字节走隐藏指针（`rdi` 传入，`rax` 返回），Win64 只有 1/2/4/8 字节的 POD 能放进 `rax`，更大的同样用 `rcx` 传隐藏指针。

判据有三条：函数入口先读 `rdi` 还是 `rcx`；是否有 `sub rsp, 0x28` 这类固定 0x20 加的栈预留；被调方是否保存了 `rdi/rsi/xmm6-xmm15`（Win64 的非易失集）还是只保存 `rbx/rbp/r12-r15`（SysV）。另外 SysV 有 128 字节红区，Win64 没有，仿真时要区别对待。

### 2. 32 位：cdecl / stdcall / fastcall / thiscall 的识别

四个约定共用 `EAX` 返回（64 位结果用 `EDX:EAX`，浮点用 `ST0`），差别只在参数位置与清栈方。`ret N` 的 N 是被调方弹出的字节数，因此数 N 就能反推栈参数个数：`ret 0Ch` 即 3 个栈上 DWORD。

    cdecl    : 参数右→左入栈，调用者 add esp,N 清栈；可变参数函数必须用它
    stdcall  : 参数右→左入栈，被调方 ret N 清栈，N = 4 × 栈参数个数
    fastcall : 前两个 DWORD 走 ECX/EDX，其余右→左入栈，ret N 只清栈上部分
    thiscall : ECX = this，其余入栈右→左，被调方 ret N（MSVC）
    vectorcall: 前几个向量参数走 XMM0-XMM3，其余按整型槽或栈

判据：`ret N` 且入口立即读 `ECX`/`EDX` → fastcall；`ret N` 且入口把 `ECX` 存进 `[ebp-4]`、函数体大量 `[ecx+偏移]` → thiscall；`ret N` 但入口只从栈上取参 → stdcall；纯 `ret` 且调用点清栈 → cdecl。

编译器差异必须核对：GCC 的 `regparm(3)` 用 `EAX`、`EDX`、`ECX`，顺序与 MSVC fastcall 不同；GCC 在非 Windows 目标上通常把 this 当作第一个栈参数，表现为 cdecl 形态。看到函数名带 `@N` 后缀（如 `_f@8`）或 MSVC 修饰名（如 `?f@@YGXH@Z`）优先按 stdcall/fastcall 处理，后缀数字就是栈参数字节数。

### 3. 栈帧与局部变量定位

标准帧是 `push rbp; mov rbp, rsp; sub rsp, N`，之后参数、返回地址、局部变量都有固定锚点。`N` 会向上对齐到 16 字节，因此帧大小常比真实变量占用大；`leave` 等价于 `mov rsp, rbp; pop rbp`。

    [rbp+0x10]  第 7 个整型参数（SysV）/ 第 5 个（Win64），再往后每 8 字节一个
    [rbp+0x08]  返回地址
    [rbp+0x00]  保存的调用者 rbp
    [rbp-0x08]  第一个局部变量；开栈保护时这里常是 fs:0x28 取出的 canary
    [rbp-0x30]  第 6 个 8 字节局部变量，负数偏移按声明顺序反向排列

省略帧指针时（现代 GCC/Clang 的默认优化）改用 `[rsp+K]` 寻址，栈参数在 `[rsp+帧大小+8+...]`；叶函数甚至直接用红区 `[rsp-0x80, rsp)`，不调整 `rsp`。`and rsp, -16` 配合保存原 `rsp` 是 `alloca` 或超对齐局部变量的标志，此时帧指针一定存在。

判据：局部变量区大小约等于「最大负偏移 + 8」，但 `sub rsp` 的差值里混有对齐填充、寄存器 spill 和影子空间，不能逐个当成变量。x86-64 的 canary 读取是 `mov rax, fs:0x28`，不改变参数布局，不要误判成新参数。

### 4. 可变参数：`al`、`va_list` 与 printf 族

SysV 规定调用点在 `call` 前把 `al` 设为本次调用使用的向量寄存器个数（0–8），被调函数据此决定要不要保存 `xmm0`–`xmm7`。被调方序言里会腾出 176 字节寄存器保存区：6 个整型寄存器 48 字节加 8 个 xmm 各 16 字节，随后 `va_list` 指向这块区域。

```asm
varfn:
    push rbp
    mov  rbp, rsp
    sub  rsp, 0xd0               ; 176 字节寄存器保存区 + 对齐（偏移示意）
    mov  [rbp-0xd8], rdi         ; 6 个 GPR 依次落盘
    test al, al
    je   .skip_xmm
    movaps [rbp-0x90], xmm0      ; 8 个 xmm 依次落盘
.skip_xmm:
    lea  rsi, [rbp-0xd8]         ; va_list 实参
```
`va_list` 在 SysV 下是 24 字节结构：`gp_offset`、`fp_offset`、`overflow_arg_area`、`reg_save_area`。`gp_offset` 初值为 8 × 具名整型参数个数，`fp_offset` 初值为 48 + 16 × 具名浮点参数个数，超出部分从 `overflow_arg_area` 指向的栈上取。Win64 没有 `al` 约定，前四个参数本来就同时在 home space 与栈上连续排布，浮点值还会被复制进对应整型槽，`va_list` 退化为 `char *`。

判据：`test al, al` 加 `movaps` 群、`__printf_chk`/`printf`/`snprintf` 调用点前一条是 `xor eax, eax`（零个浮点参数）或 `mov eax, 8`（满 8 个），以及格式串在 `rdi`。32 位下全部参数在栈上，`va_list` 就是 `char *`，典型是 `lea eax, [ebp+0x0C]` 后作为指针传递。

### 5. thunk 与尾调用：入口与结尾的 `jmp`

thunk 是一小段把调用转发给真实实现的桩，入口处没有 `push rbp`，指令以 `jmp` 结尾，参数寄存器原样不动，因此签名一般与目标一致。常见形态有四种：直接 `jmp rel32`（同模块尾跳）、`jmp qword [rip+got]`（FF 25，导入 thunk/PLT）、`add rcx, 8; jmp method`（多重继承 adjustor thunk，只改 this 偏移）、`push imm; jmp target`（参数适配 thunk，栈平衡要按目标算）。

PLT 的延迟绑定会伪装成自调用：`.plt` 桩首次是 `jmp [got]`，GOT 初值指回 `push reloc_index; jmp plt0`，解析完成后 GOT 被改写成真实地址；全 RELRO 下 GOT 只读，解析提前到加载期。静态看只能看到一次间接跳转，动态看地址会变，别把 `push index` 当成真实参数。

尾调用的判据是「先恢复栈，再 `jmp`」：`leave` 之后 `jmp f`，说明当前帧已销毁、返回值交给 `f`，反编译器可能因此把当前函数判成 `void`。`jmp` 到自身且栈已恢复是尾递归；`jmp` 到 PLT 且入口无帧是 thunk。`endbr64`（字节 `F3 0F 1E FA`）出现在所有合法间接跳转目标前，扫它可以枚举函数入口与回调表，但它本身不消耗参数、也不建立栈帧。

### 6. 从调用点反推签名

调用点是签名的唯一硬证据：在 `call` 之前，编译器必须把每个实参放进约定位置。按顺序数 `mov`/`lea` 到 `rdi`、`rsi`、`rdx`、`rcx`、`r8`、`r9` 的条数即整型参数个数；Win64 的第 5 个及以后在 `[rsp+0x20+8×(N-5)]`，SysV 的第 7 个及以后在 `[rsp+8×(N-7)]`（调用前 `push` 或 `mov [rsp+...]`）。

类型可以按搬运指令反推：`movsx`/`movzx` 说明窄整型（`char`/`short`/`bool`），`movss`/`movsd` 说明 `float`/`double`，`lea rdi, [rip+...]` 说明字符串或全局对象地址，`xor ecx, ecx` 多半是 `0`/`NULL`，`mov r8d, 1` 多半是布尔或枚举。返回值看调用后的消费方式：`test eax, eax; js` 是有符号整型，`cmp rax, -1` 是指针哨兵，调用后直接 `addss`/`movsd [rbp-8], xmm0` 消费 `xmm0` 说明浮点返回，完全不使用则按 `void` 处理。

两个高频陷阱：一是 C++ 虚调用 `mov rax, [rcx]; call qword [rax+0x10]`，`0x10` 是第 3 个虚槽（每槽 8 字节），真实参数还要看 `rcx` 之外写了哪些寄存器；二是按值传结构体时被调方开头就 `mov rax, [rdi]` 或 `movups xmm0, [rdi]`，说明前 8/16 字节按类拆分进寄存器，此时参数个数会比源码少。

还有一个细节容易数错：`mov ecx, 5` 是 32 位写，会自动零扩展到 `rcx`，反汇编里并没有独立的 64 位写指令。参数个数应按「最后一个被显式写入的槽位」算，而不是按 64 位写入指令的条数算，否则会把 `mov ecx, 5` 之后的 `mov r8d, eax` 当成缺口而少数一个参数。

---

## 攻击链与解题流程

### Step 1：指纹与 ABI 判定

**目的**：先确定位数、目标平台与编译器，锁定 SysV 还是 Win64，避免在错误 ABI 上推参数。
**命令**：`file ./chall; rabin2 -I ./chall; readelf -p .comment ./chall`，看 ELF/PE、machine 字段以及 `GCC:` 或 `Microsoft` 注释；PE 还可看 Rich header 与链接器版本字符串。
**失败分支**：静态链接且注释节被 strip → 改用导入表特征（`__imp_` 前缀、`_except_handler`、`__security_cookie`）与序言字节反推平台。

### Step 2：定位候选函数并建调用图

**目的**：从 `main`、校验函数或字符串交叉引用入手，找到参数真正被读取的位置。
**命令**：`rizin -A -q -c 'aaa; afl~main; s main; pdf' ./chall`；IDA 中用字符串窗口交叉引用，Ghidra 用 Symbol Tree 加 References。
**失败分支**：被 VM 或壳保护、`main` 找不到 → 扫 `endbr64` 序列、按调用点聚类，或先脱壳再分析。

### Step 3：在调用点清点参数

**目的**：对每个 `call` 统计参数寄存器写入、栈槽写入与浮点寄存器使用，得到个数与宽度。
**命令**：`rizin -A -q -c 's main; pd 96' ./chall`，逐条记录 `mov`/`lea` 目标寄存器与 `[rsp+...]` 写入；IDA 里对照伪代码与实际反汇编。
**失败分支**：间接调用（`call rax`、`call [rax+0x10]`）或尾调用 → 先解析 GOT/vtable 槽位，再追 thunk 目标。

### Step 4：应用类型与调用约定后重载伪代码

**目的**：把推断结果写回反编译器，让 `a1`、`a2` 变成有意义的参数名与结构体字段，暴露后续逻辑。
**命令**：IDA 按 `Y` 设置签名并在 Local Types 里粘贴结构体；Ghidra 右键 `Edit Function Signature`；rizin 用 `afvt arg1 char*` 配合 `afn` 重命名。
**失败分支**：约定不在支持列表（自定义寄存器传参）→ 用 `__usercall`/`__spoils` 显式声明，或退回手工注释参数位置。

### Step 5：仿真或动态验证签名

**目的**：用 Unicorn 按推断的寄存器布局调用目标函数，比对返回值与输出，确认参数个数、类型与返回值都对。
**命令**：映射代码与栈（Win64 额外留 0x20 影子空间、SysV 留 128 字节红区），写入参数寄存器后 `emu_start` 到函数末尾，读 `rax`/`xmm0`。
**失败分支**：函数依赖全局初始化、TLS 或 libc → 对 `printf`/`strcmp`/`memcpy` 打桩，或改用 Frida 在真实进程里 hook 入口打印寄存器。

---

## 常见变体与绕过

- **隐藏返回值指针（sret）**：SysV 超过 16 字节、Win64 超过 8 字节的结构体按值返回时，调用者先 `lea rdi, [rbp-0x...]`（Win64 是 `rcx`）传入缓冲区，函数尾 `mov rax, rdi` 回传该指针；参数个数要额外加一。
- **浮点与整型位置绑定**：Win64 第 2 个实参是 `float` 时仍占用 `rdx` 槽（该槽空置），值在 `xmm1`；SysV 的浮点参数独立使用 `xmm0` 起，不占整型序号。
- **跨约定桥接**：函数入口先 `mov rcx, rdi` 再进入 Win64 风格代码，说明是手写汇编 shim 或跨平台封装，签名必须按它实际读取的寄存器算，不能按目标平台默认约定套。
- **adjustor thunk**：`add rcx, 8; jmp real_method` 把 this 调整到子对象，参数寄存器不变但 this 语义偏移，反编译时要按偏移后的类型解释成员。
- **PLT 与延迟绑定**：`.plt` 桩首次 `jmp [got]` 会回跳到 `push index; jmp plt0`，看起来像「函数调用自己并压了个参数」，实际压的是重定位索引。
- **尾调用伪装递归**：`jmp` 到自身且栈已恢复是尾递归；`jmp` 到别的函数是尾调用，反编译器可能把当前函数返回值判成 `void`，导致上层调用点类型推断连锁出错。
- **CET 的 `endbr64` 干扰**：`F3 0F 1E FA` 出现在每个间接跳转目标前，不是新参数也不是新栈帧，但可用于枚举真实函数入口与被取址的回调。
- **Go / Rust 的非 C ABI**：Go 1.17 起整型参数走寄存器但接收者与多返回值的排布另有规则，Rust 的 `&self` 等同 C 首参；遇到这两类运行时不要直接套 SysV 结论。

---

## 工具与脚本模板

IDA Pro：

    Y 键 / Edit > Functions > Set type    设置原型与调用约定（__fastcall、__thiscall、__usercall）
    Options > Compiler                     切换整个数据库的约定与对齐假设，改完需重新分析
    Local Types                            粘贴 C 结构体后回到伪代码按 Y 引用，字段偏移立刻生效
    __spoils<rax,rdx>                      声明被破坏寄存器，修正反编译器的活跃性分析
    Force call type                        对间接调用手动绑定目标签名，修复 xref
    __usercall int f@<eax>(int a@<edi>)     非标准寄存器传参的显式写法，`@<reg>` 指定位置

Ghidra：

    Edit Function Signature                改返回值、参数类型，可直接写 __thiscall / __fastcall
    Decompiler 的签名编辑按钮               同步到反编译视图，改完自动重跑类型传播
    Data Type Manager                      新建结构体后拖到参数上，或用 Auto Create Structure
    Analysis > Re-analyze                  签名改动后重跑，修复调用点类型

Binary Ninja：

    Set Function Type / Override Call Type  手动指定签名与调用约定
    HLIL 类型传播                            改一个函数原型，上层 a1 会自动变成结构体指针
    Type Archive / Import Header            补齐 libc、Win32 原型，减少手工推断
    Python: func.type = Type.parse("int32_t f(char* a, int32_t b)")

rizin / radare2：

    afv                    列出当前函数的变量、参数与类型
    afvt arg1 char*        给参数或局部变量设类型，触发签名重算
    afvn newname arg1      重命名参数，便于反向阅读
    afs                    查看栈帧大小；afS 手动设置，用于修正误判的帧
    afn sym.imp.printf     修符号，避免导入函数被当成自定义函数
    pdf                    反汇编当前函数，核对结尾是 ret、ret n 还是 jmp
    afvR arg1              列出读取 arg1 的指令地址，确认参数流向与生命周期

Unicorn 验证参数寄存器的思路（把候选寄存器填成魔数，观察哪个值真的流进比较或内存访问）：

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_RAX
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(0x400000, 0x2000); mu.mem_map(0x7fff0000, 0x20000)
mu.mem_write(0x400000, func_bytes)              # 只映射目标函数体
mu.mem_write(0x7fff8000, (0x500000).to_bytes(8, "little"))   # 假返回地址
mu.reg_write(UC_X86_REG_RDI, 0x7fff1000)        # 候选 arg1：指向可控缓冲区
mu.reg_write(UC_X86_REG_RSI, 0x10)              # 候选 arg2
mu.reg_write(UC_X86_REG_RSP, 0x7fff8000)        # 栈顶，向下留 0x80 红区
mu.emu_start(0x400000, 0x500000)                # ret 弹出哨兵即停
print(hex(mu.reg_read(UC_X86_REG_RAX)))         # 返回值，与真机结果比对
```

更快的做法是给每个候选寄存器写不同的魔数（如 `0x11111111`、`0x22222222`），注册 `UC_HOOK_MEM_READ` 与 `UC_HOOK_MEM_WRITE`，打印命中的地址与数值。哪个魔数出现在比较、索引或长度计算里，哪个寄存器就是真实参数，参数宽度也能从读取宽度直接读出来。

调用点批量提取可以用一条 rizin 管道先导出反汇编，再用脚本按 `call` 切块统计寄存器写入；也可以直接在 IDA 里用 IDAPython 遍历 `ida_xref.get_first_cref_to`，对每个调用点做同样计数。

---

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 把 `sub rsp, 0x28` 当成 40 字节局部变量 | Win64 的 0x20 影子空间加 8 字节对齐填充 | 先看有没有 `mov [rsp+0x20], r9`，有就按 home space 解释 |
| 只看 `ret` 就断言 cdecl | 优化后调用者用 `lea esp, [ebp-0x...]` 或 `mov esp, ebp` 清栈，没有 `add esp` | 同时核对 `ret` 后是否有等价栈恢复，以及参数是否全部来自栈 |
| 把 `ecx` 当普通参数 | `ecx` 也可能只是循环计数或临时值 | 看入口是否立即 `mov [ebp-4], ecx`、函数体是否 `[ecx+偏移]` 解引用、结尾是否 `ret n` |
| SysV 下把 `al` 当返回值 | 可变参数调用前 `al` 表示 xmm 寄存器个数 | 检查紧邻 `call` 的前一条是 `xor eax,eax` 还是 `mov eax,8` |
| 反编译器把 thunk 单列成函数 | thunk 没有帧、直接 `jmp`，签名推断失败导致 xref 断裂 | 手动 force call，或把 thunk 与目标绑定后重跑分析 |
| 仿真时忽略红区与对齐 | SysV 红区被 `call` 或信号覆盖、Win64 根本没有红区 | 栈映射留足 0x80，Win64 另留 0x20，并保证 `movaps` 目标 16 字节对齐 |

---

## 进阶方向

- 从 vtable、RTTI/typeinfo 与构造函数反推类层次，再由虚槽序号恢复成员函数原型。
- 用 Unicorn 做签名模糊测试：枚举参数寄存器组合与位宽，观察分支覆盖差异，自动收敛参数个数。
- 对 Go、Rust、Swift 的非 C ABI 建独立模型（寄存器组、多返回值、接收者位置），避免套用 SysV 结论。
- 利用残留调试信息（DWARF 的 `.debug_info`、PDB 路径字符串、Rust 的 mangled 名）直接还原真实签名。
- 用 FLIRT、函数指纹或 diaphora 一类工具匹配静态链接的 libc/运行时，批量补全签名后剩下的才是题目逻辑。
- 把调用约定模型接进 angr 或 Triton 的调用抽象，做「参数可控」下的符号执行验证。

---

## 参考来源

- System V Application Binary Interface — AMD64 Architecture Processor Supplement（参数分类、红区、返回规则）
- Microsoft Learn：x64 calling convention、Overview of x64 ABI conventions、Parameter passing
- Agner Fog：Calling Conventions for Different C++ Compilers and Operating Systems
- Intel 64 and IA-32 Architectures Software Developer's Manual（`CALL`/`RET`/`JMP` 与栈行为）
- Hex-Rays IDA Pro 文档（类型系统、`__usercall`、反编译器调用约定设置）
- Ghidra、rizin/radare2 官方手册与 Unicorn Engine 官方示例
