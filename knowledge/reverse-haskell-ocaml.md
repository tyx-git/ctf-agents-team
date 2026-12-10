---
title: "CTF Reverse - Haskell 与 OCaml 原生二进制逆向"
categories: ["reverse"]
topics:
  - "GHC 运行时与 STG 栈"
  - "闭包与 info table 布局"
  - "OCaml 的值表示与 caml 运行时"
  - "装箱/拆箱与惰性求值痕迹"
signals:
  - "二进制里出现 rts_eval、stg_、ghc_、base_GHCzi 等符号"
  - "大量以闭包为单位的间接跳转，缺乏常规 call/ret 结构"
  - "字符串表里有 Haskell 模块名（Main_zdf、GHC.IO.Handle）"
  - "OCaml 程序里出现 caml_ 前缀与 63 位整数标记"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Haskell 与 OCaml 原生二进制逆向

> **适用版本**：GHC 8.10–9.12（x86-64 为主，`TABLES_NEXT_TO_CODE` 默认开启），OCaml 4.14 与 5.0–5.3 的 `ocamlopt` 原生产物；GHC 7.x 与 OCaml 4.02 之前的 info table / 值表示差异需实测
> **最后更新**：2026-12-10
> **覆盖**：GHC 编译产物结构、STG 调用约定与寄存器分工、info table 识别与批量标注、惰性求值留下的 thunk/PAP 痕迹、OCaml value 编码与 caml 运行时（含 5.x multicore 变化）、两类产物的反编译策略与工具边界
> **参考**：GHC 官方文档的 RTS 与 STG 说明、GHC 源码 `rts/`、OCaml 手册「Interfacing C with OCaml」中的 Representation of values 一节、OCaml 源码 `runtime/`、Ghidra 官方文档

**与既有文章的分工**：本文只处理“闭包即调用、栈上放续延”的函数式原生产物；通用 ELF 结构与交叉引用流程见 `reverse-static-analysis.md`，Ghidra/IDA 脚本工程化见 `reverse-ida-ghidra-automation.md`。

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

函数式语言把“调用”写成“进入闭包并跳转”：栈上放的是续延而不是返回地址，符号表里全是 Z-encoding 之后的名字。先判语言与编译器版本，再决定走 STG 还是走 caml 值表示。

**信号一：符号前缀一眼定性**
`nm -a ./chall | grep -m5 -E 'rts_eval|stg_ap_|ghc_'` 命中即 GHC RTS；命中 `caml_` 或 `camlFoo__entry` 即 OCaml。GHC 静态链接产物通常还挂着 `__gmp_*`（`Integer` 与 GMP）与 `ffi_call`，链接 GMP 是 Haskell 的强指纹。
静态链接时动态符号为空，改从 `strings | grep -E 'base_GHCzi|rts_'` 的残留与 `.data` 形状判；OCaml 侧的 `caml_startup`、`caml_main` 一般不会被剥。

**信号二：函数体没有 `ret`**
GHC 的调用是把闭包指针放进 `R1` 后 `jmp` 到 info table 的入口，返回是跳到 `Sp` 顶部的续延，`ret` 只出现在 `foreign import ccall` 的边界。OCaml 的 `apply` 同样是 `jmp *(%rax)`。于是反编译器会把一整片函数切成一堆“没有出口”的块。
这也解释了为什么 `objdump` 里整段代码只有 `jmp`、`mov`、`lea`，却找不到 `push rbp; mov rbp, rsp` 的标准序言——GHC 不建帧，`Sp` 指向的 STG 栈就是帧。

**信号三：`.data` 里成片的“指针 + 小整数”**
Haskell 静态闭包首字是 info 指针，后跟 payload；info table 紧贴入口代码。OCaml 静态块首字是 `Wosize|Color|Tag` 打包头，第二字起才是字段。两者共同表现是：数据段里的指针大量指向 `.text`，且被当成函数指针交叉引用。

**信号四：字符串表暴露模块名与异常名**
Haskell 侧 `GHC.IO.Handle`、`Control.Monad`、`Prelude.`、`Main_zdfShow`；OCaml 侧 `Stdlib.`、`Invalid_argument("`、`Failure("`、`Not_found`。这些字符串在 `-O2` 下仍保留（异常消息是静态数据），是最省力的 grep 入口。
带 `-g` 编译的产物还有 DWARF，`readelf --debug-dump=info` 能直接给出模块名与源行号，优先级高于一切猜测。

**信号五：整数运算出现“移位加或 1”**
OCaml 的 `int` 是 63 位带标记整数，机器字写成 `(v<<1)|1`，所以汇编里到处是 `salq $1`、`orq $1`、`sarq $1`，`max_int` 常量是 `0x3FFFFFFFFFFFFFFF`。GHC 的 `Int` 是装箱的 `I#`，每次算术都要在堆上分配 `CONSTR_1_0` 闭包，表现为“比较 Hp 与 HpLim → 写 info 指针 → 写 payload”。
旁证：OCaml 的整数比较是直接 `cmp` 机器字，而字符串/块比较一定跳到 `caml_compare` 一类的运行时函数。

Triage 决策（按序命中即停）：

1. `nm`/`strings` 命中 `rts_`、`stg_`、`base_GHCzi` → 走 GHC 路线（Step 1–3），先落 `ZCMain_main_closure`。
2. 命中 `caml_`、`camlFoo__entry` → 走 OCaml 路线（Step 4），先解静态数据再找校验函数。
3. 两侧都没命中但代码全是间接跳转 → 可能被 strip，退到知识点 2 的 info table 候选扫描。
4. 带 DWARF（`readelf -S | grep debug`）→ 先用 `--debug-dump=info` 恢复函数与类型，再回头读汇编。
5. 逻辑只剩“比较 + `error`/`exit`” → 直接走 Step 5 从失败分支反推输入，不必啃运行时。

## 核心知识点

### 1. STG 机器与 GHC 的调用约定

GHC 把函数调用实现成“进入（enter）”闭包：`R1` 指向闭包，代码 `jmp` 到 `[R1]->info->entry`；被调者返回时把结果放回 `R1`，再跳到 `Sp` 顶部的续延。返回地址不在 `rsp` 指向的 C 栈上，而在 GHC 自己的 STG 栈里——这是函数边界被切碎的第一原因。

参数最多 6 个走寄存器，更多压 STG 栈；求值结果永远是“一个闭包指针”，不会拆箱停在寄存器里。堆分配靠 `Hp` 推进，分配前比较 `Hp` 与 `HpLim`，越界跳到 `stg_gc_*`，GC 完成后从 `Sp` 恢复现场。

应用函数时 GHC 跳到 `stg_ap_p_info`、`stg_ap_pp_info` 这类 apply stub（P 为指针参数、N 为非指针、V 无参、L 为超寄存器的大参数组），stub 整理好参数再进入真函数；可更新 thunk 求值后由 `stg_ap_0_upd_info` 原地改写，这是惰性最直接的痕迹。

识别 `stg_ap_*` 的价值在于它标出了参数个数：`stg_ap_p` 再给 1 个指针参数、`stg_ap_pp` 给 2 个、`stg_ap_0` 是零参应用（常紧跟更新）。一串 apply stub 密集出现的位置，就是高阶函数（`map`、`foldr`、`>>=`）被特化的地方。

跨 C 调用（FFI）时 GHC 会把 `Sp`、`Hp` 等写回 `BaseReg` 指向的 `StgRegTable`，返回后再读回；这段“先存后取”的样板就是 `foreign import ccall` 的静态指纹。

```text
# GHC 9.x x86-64 常见映射（权威是 x86 后端 Regs.hs，8.x 在 compiler/nativeGen/）
R1    %rbx    进入的闭包指针 / 返回值（"指针参数 1"）
R2    %r14    指针参数 2
R3–R6 %rsi %rdi %r8 %r9   其余参数寄存器，顺序以 Regs.hs 为准
Sp    %rbp    STG 栈指针，存续延；%rsp 仍是 C 栈
Hp    %r12    堆分配指针；HpLim = %r15，越界跳 stg_gc_*
Base  %r13    指向 StgRegTable（capability 与 Hp/Sp 的家）
free  %rax %rcx %rdx   临时寄存器，跨 C 调用边界需保存
```
失败分支：寄存器映射随版本与架构变化（aarch64 是另一套），拿不准就看谁被当基址去读 `StgRegTable` 的字段，或直接按 `Regs.hs` 核对，别照抄博客里的固定表。

### 2. 闭包、info table 与静态数据

每个堆对象首字是指向 info table 的指针，其后是 payload。info table 首字段是入口代码地址，接着是打包的 `layout`（指针位图与闭包类型）与 `type`，末尾是 SRT（静态引用表；8.10 之前为长度加偏移数组，之后压成位图）——字段宽度与顺序随版本变，权威定义在 `rts/storage/InfoTables.h`。`TABLES_NEXT_TO_CODE` 开启时入口代码紧排在 info table 之后，于是有“`entry` 在 `.text` 内且 `entry == info + 表长`”这条校验启发式——表长随字长与 profiling 变，别写死。

静态闭包躺在 `.data` 里，形如 `[&info, payload...]`；`Main_main_info` 是 `main` 的 info table，`Main_main_closure` 是它的静态闭包，`__stginit_Main` 是模块初始化链。C 侧 `main` 调 `hs_init` 后进入 `ZCMain_main_closure`——`ZCMain` 是内部模块名 `:Main` 的 Z-encoding（`:` 编码为 `ZC`）。

Z-encoding 把 `.` 变 `zi`、`z` 变 `zz`、`$` 变 `zd`，所以 `GHC.IO.Handle` 在符号里叫 `GHCziIOziHandle`，`$fShowInt` 变成 `zdfShowInt`，base 包的符号带 `base_` 前缀；把 `nm` 输出按这条规则反向展开，就等于白拿一张模块表。

`-fno-tables-next-to-code` 会把 info table 挪到 `.rodata`、代码另置，此时“表长 = 入口 − info”不再成立，只能用 `entry` 与 `layout` 两个字段给候选打分；`-prof` 构建还会在 header 后插入 CCS 字段，所有偏移整体后移一个字。

```python
# Ghidra Jython：把 .data 里指向 .text 的字当 info table 候选并标注
text = currentProgram.getMemory().getBlock(".text")
data = currentProgram.getMemory().getBlock(".data")
for a in range(data.getStart().getOffset(), data.getEnd().getOffset(), 8):
    w = getLong(toAddr(a))
    if w and text.contains(toAddr(w)):
        entry = getLong(toAddr(w))
        layout = getShort(toAddr(w + 8)) & 0xFFFF
        if text.contains(toAddr(entry)) and layout:
            createLabel(toAddr(w), "info_%x" % w, True)
```
失败分支：strip 后 `_info` 符号消失，脚本只给候选；用同版本 GHC 重编同源程序跑 `-ddump-stg-final` 对照，或对 `ZCMain_main_closure` 下断看 `R1` 的实际指向。

### 3. 惰性求值的逆向后果：thunk、PAP 与表跳转

`let x = e` 默认不计算，而是分配一个可更新 thunk（info table 类型为 `THUNK`、`THUNK_1_0` 等，STG dump 里这类闭包名带 `_u`）；求值中再次进入会换成 blackhole，死循环于是报 `<<loop>>`。`PAP`（部分应用）保存“已给参数 + 原函数”，是 `map (f x)` 这类代码的常态。

`case` 编译成“先求值 scrutinee，再按构造子 tag 做表跳转”，每个分支都可能是独立代码块甚至独立 info table（返回续延）。再叠加 join point、worker/wrapper 与 let-no-escape，一个源级函数会被拆成十几个只有 `jmp` 关系的块——Ghidra 里“控制流是散的”不是工具坏了，而是本来就没有 call/ret。

顶层无参绑定（`flag`、`table`）编译成 CAF：只在 `.data` 分配一次，首次进入时求值并写回，`newCAF` 负责把它挂进 CAF 链表。静态上它们表现为“`.data` 里唯一的 `_closure`，payload 全是后续字段”，把 CAF 清单拉出来常直接对上题目的常量表。

```asm
; 示意：进入闭包 / 原地更新 thunk / 按 tag 表跳转
mov  rax, [rbx]             ; 闭包首字 = info 指针
jmp  qword ptr [rax]        ; enter，不是 call：返回目标在 Sp 上
...
mov  qword ptr [rbx], rax   ; 求值后把 info 换成 IND / BLACKHOLE
mov  qword ptr [rbx+8], rdx ; 结果写进 payload
...
jmp  qword ptr [rcx+rax*8]  ; case 的表跳转：tag → 分支
```
失败分支：`-O2` 的严格性分析会把大部分 thunk 消掉，`_u` 痕迹消失；此时改看 `.data` 里 `stg_BLACKHOLE_info`、`stg_IND_info` 的引用，或按 `stg_gc_*` 密度判断“哪里在大量分配”。

### 4. OCaml 的值表示：63 位整数与块头

OCaml 用最低位区分：`1` 表示未装箱的 63 位整数（机器字是 `(v<<1)|1`，还原用算术右移），`0` 表示指向块的指针。块头 8 字节：低 8 位 tag、8–9 位 GC 颜色、10 位以上 `Wosize`（字段数），`Field(v,i)` 落在 `v+8+8*i`。

tag 约定：0 为元组/记录/带参构造子，247 闭包（首字段是代码指针，其后是自由变量），249 infix（多态变体与方法表），250 forward，251 abstract（不扫描），252 字符串/bytes，253 boxed float，254 float array，255 custom（int64、bigarray）。常量构造子不分配块、直接是整数，所以“枚举值”看起来像一个奇数指针。

又一个易混点：`[]`、`None` 与 `()` 这类常量构造子是立即数，都编码为 `0`，`bool` 的 `true`/`false` 是 `1`/`3`（常量构造子编码为 `(序号<<1)+1`）。所以数据段里的小偶数不是“空指针”、小奇数也不是“对齐后的指针”，判指针前先确认它落在哪个段。

```python
d = open("chall", "rb").read()
o = 0x4080                          # readelf -S 取 .data 的 file offset
hd = int.from_bytes(d[o:o+8], "little")
tag, size = hd & 0xFF, hd >> 10     # 低 8 位 tag，10 位以上 Wosize
field = lambda i: int.from_bytes(d[o+8+8*i:o+16+8*i], "little")
v = field(0)
print(hex(tag), size, v >> 1 if v & 1 else hex(v))
```
失败分支：被判成指针的值还要检查是否落在 `.data`/堆区间，否则一个整数就能把解析器带崩；`Wosize` 是字段数不是字节数，换算前先确认 `+8` 的负载起点。

### 5. caml 运行时：apply、分配与 OCaml 5

原生入口是 `caml_program`（C 的 `main` 里 `caml_main(&caml_program)`），模块初始化符号形如 `camlMain__entry`，函数符号是 `camlMain__check_123`（模块 + 名字 + 编译期戳）。调用是 `jmp *(%rax)`，`%rax` 兼作累加器与首个参数；参数多时走 `caml_apply` stub 压栈，元组函数的部分应用由编译器生成的 `caml_curry2/3` 包装。

分配走年轻代：固定寄存器当 `caml_young_ptr`，递减后与 limit 比较，不够就 `jmp caml_call_gc`。于是所有 `caml_call_gc` 引用点连起来就是“哪里在构造数据”的地图，字符串与列表构造一目了然。字符串是 `String_tag` 块，字节从 `+8` 开始，末字节为填充，真实长度 `≤ Wosize*8-1`。

OCaml 5 去掉了全局运行时锁：`Domain.spawn` → `caml_domain_spawn`，每个 domain 一份年轻代，`Caml_state` 放进固定寄存器；分配、函数入口与回边处插入安全点调 `caml_poll` 处理信号与 GC；effect handler 用 `caml_runstack`、`caml_oh_runstack` 维护 fiber 栈。

一条省事的版本判据：4.x 的 `caml_acquire_runtime_system`/`caml_release_runtime_system`（全局锁进出）在 5.x 已被 `caml_enter_blocking_section` 一系取代，符号表里这一对的有无就大致是 4/5 分界；反过来 `caml_domain_spawn`、`caml_poll` 只出现在 5.x。

```bash
ocamlobjinfo chall.cmx | sed -n '1,15p'          # unit 名、imports、CRC
ocamlopt -S -dcmm -c main.ml                     # 同时产出 main.s 与 C--
grep -nE 'caml_apply|caml_call_gc|caml_poll' main.s | head
objdump -d -M intel ./chall | grep -B4 -A8 'caml_apply2'
```
失败分支：strip 后只剩少数跨模块引用，静态链接的 5.x 里 `caml_poll`、`caml_call_gc` 通常还在；用它们定位分配点，再以“块头 + 最低位标记”反推数据段结构。

### 6. 工具边界与反编译策略

GHC 侧的源码级信息只能靠重编取得：`-ddump-stg-final` 给最终 STG，`-ddump-cmm` 给 C--，`-ddump-asm` 给汇编，三者必须与题目二进制同版本才可对照。`ghc-dump` 这类 GHC 插件能把每模块的 STG 导成 JSON，适合批量比对；`hsdecomp` 一类实验反编译器只在 `-O0`、无严格化分析的小程序上像样，遇到 join point 与 worker/wrapper 就退化成不可读的伪代码——把它当“辅助读 STG”的工具，而不是 Ghidra 的替代品。

OCaml 侧同理：`ocamlobjinfo` 读 `.cmi/.cmx/.cmxa` 的 unit 名、imports 与 CRC（拿到 `.cmx` 就等于拿到模块名与依赖图），`ocamlopt -S`/`-dcmm` 给出带注释的汇编与 C--（`Capply`、`Ialloc`、`Ccatch` 都在里面）。原生反编译质量普遍不如 C：优先恢复静态数据（字符串、float、闭包表），再按 `caml_apply` 的调用点回溯到校验函数。

两边通用的策略是“以闭包为单位建图”：节点是 info table（Haskell）或代码指针（OCaml 闭包），边是跳转；先标出运行时边界（`stg_ap_*`、`stg_gc_*`、`newCAF`、`caml_apply`、`caml_call_gc`、`caml_poll`），剩下的连通块才是业务代码。

反编译器里先把“以 `jmp` 结尾的块”设成无返回能少一半误报：Ghidra 里不建 return，IDA 里标 `__noreturn`（可写脚本批量置位）；否则反编译结果会顺着 `R1` 的赋值链一路串错，把两个不相干的分支连成一个函数。

```bash
ghc -O0 -ddump-stg-final -ddump-cmm -ddump-to-file -c Chall.hs
ghc -O2 -ddump-asm -ddump-to-file -c Chall.hs   # 与题目同版本才有对照价值
strings -a ./chall | grep -m3 -oE 'libHS[a-z]+-[0-9.]+-ghc[0-9.]+'  # 反查 GHC 版本
ocamlopt -S -O2 -c main.ml && sed -n '/camlMain__entry/,+20p' main.s
```
失败分支：版本对不上时 STG 形态差异很大（8.x 与 9.x 的 info table 字段宽度、9.4 起的 SRT 处理都变过）；先从动态依赖名或 `readelf -p .comment` 反查版本，再决定是否重编对照。

## 攻击链与解题流程

整条链路的前提是先把版本与入口钉死，再谈算法——顺序错了会在 RTS 初始化里耗掉大半时间，还容易把 `hs_init` 的参数误当成用户输入。

### Step 1：判语言与运行时版本

**目的**：区分 GHC、OCaml 与“只是编译得像”的其它产物，并锁定版本以决定 info table 字段宽度。
**命令**：`nm -a ./chall | grep -m5 -E 'rts_|stg_|caml_'`；`ldd ./chall | grep -E 'libHS|libasmrun'`；`strings -a ./chall | grep -m3 -oE 'libHS[a-z]+-[0-9.]+-ghc[0-9.]+'`。
**失败分支**：全静态且 strip 过 → 用 `caml_` 或 `stg_` 的残留字符串与 `.data` 的“指针密集 + 小整数”形状硬判，并在结论里标注推断依据。

### Step 2：从 C 的 `main` 走到用户 `main`

**目的**：沿 `hs_init` → `ZCMain_main_closure` → `Main_main_info` 拿到业务入口闭包，跳过全部 RTS 代码。
**命令**：`objdump -d -M intel ./chall | grep -B3 -A8 'hs_init'`；`nm ./chall | grep -E 'ZCMain_main_closure|Main_main_info|__stginit_'`；gdb 里 `b hs_init` 后看第三个参数。
**失败分支**：`-main-is` 指定了别的主模块 → `ZCMain` 里只是转发器，沿 `Main_main_closure` 的 `R1` 装载点继续追；入口被包在 `rts_evalLazyIO` 里时，直接取它的第一个参数。

### Step 3：标注闭包并重建调用图

**目的**：把散落的控制流变成“info table → 入口代码 → 跳转目标”的图，定位 `case` 比较与 `error` 分支。
**命令**：跑知识点 2 的 Ghidra 脚本批量标 `info_*`；对每个候选看 xref 里谁把该地址写进 `.data`；对 `jmp qword ptr [reg+reg*8]` 的跳转表逐个建表。
**失败分支**：跳转表被 `.rodata` 合并或重排 → 用 tag 的取法（`movzx`/`shr`）反推表基址与项数，别信 Ghidra 自动表的项数。

### Step 4：还原 OCaml 静态数据与校验函数

**目的**：先把字符串与常量块解出来（比较目标常在其中），再顺 `camlMain__entry` 找到校验函数。
**命令**：`strings -a -t x ./chall | grep -E 'flag|Invalid_argument'`；`readelf -SW ./chall | grep -E '\.data|\.rodata'`；对候选块套知识点 4 的头部解析脚本。
**失败分支**：字符串被拆成多块运行时拼接 → 在 `caml_ml_output`、`caml_compare`、`memcmp` 下断，看拼接完成后的缓冲区，而不是静态读 `.data`。

### Step 5：从失败分支反推输入

**目的**：题目常把校验写成纯函数 `check :: String -> Bool`，失败直接 `error`/`exit 1`；抓住这个分支就能反推输入。
**命令**：`gdb -q ./chall -ex 'b exit' -ex 'b abort' -ex 'b caml_raise' -ex run`，命中后 `bt` 并 `x/4gx $rbx`（GHC 的 `R1`）或 `$rax`（OCaml 累加器）。
**失败分支**：失败分支只是 `return 0` 而不抛异常 → 改在比较点下断：Haskell 侧 `memcmp`/`compare`、OCaml 侧多态比较 `caml_compare`，从“输出前最后一次写谁”反推。

## 常见变体与绕过

- **Windows PE 上的 GHC**：符号前缀不变，但入口经 MinGW 的 `mainCRTStartup` 到 `hs_init`；用 x64dbg，`R1` 与 `Sp` 的映射通常仍是 `rbx`/`rbp`，换平台需实测。
- **strip 过的 GHC 产物**：`_info` 全消失，但 `stg_ap_*`、`base_GHCzi*` 是跨模块引用，动态符号表里仍留着；静态链接时从 `hs_init` 的字符串与闭包形状入手。
- **OCaml 字节码（`Caml1999X0`）**：带 `caml_interprete` 解释器循环时逆向对象是字节码不是机器码，改用 `ocamlobjinfo` 加字节码反汇编，别硬啃 `interp.c`。
- **OCaml 4 与 5 分流**：4.x 有全局锁与单一年轻代，5.x 是 domain + 每 domain 年轻代 + `caml_poll`；按 `caml_domain_spawn` 是否存在决定读哪套汇编。
- **`-split-sections` 与链接期重排**：函数被拆进独立 section 后，地址相邻不再等于源码相邻，别用“挨着谁”猜调用关系，一切以 info table 与 SRT 的跳转为准。
- **FFI 边界才是甜点**：Haskell 里嵌 C、OCaml 里嵌 C stub 时，真正的比较常落在 `memcmp`/`strcmp`；`nm -D` 找引用点直接切进去，比读 STG 快一个数量级。
- **`-O2` 全内联**：join point 与 worker/wrapper 会把逻辑压进一个大函数，按闭包切分失效；改按字符串 xref 与 RTS 调用（`stg_gc_*`、`newCAF`）切块。

## 工具与脚本模板

**模板一：只列带符号的 info table**
`nm -a ./chall | awk '$2 ~ /^[TtDd]$/ && $3 ~ /_info$/ {print $1, $3}' | head -40` —— 先借符号确认命名规律与 info table 密度，再关掉符号表去练数据段扫描；`awk` 只留定义在代码/数据段的符号。

**模板二：解一个 OCaml 静态块**
`python3 -c "import sys;o=int(sys.argv[2],16);d=open(sys.argv[1],'rb').read();h=int.from_bytes(d[o:o+8],'little');print('tag',h&0xff,'size',h>>10,'color',(h>>8)&3)" ./chall 0x4080` —— 首参文件、次参块偏移；偏移由 `readelf -S` 的 `.data` 虚拟地址减去段基址换算成文件偏移。

**模板三：一次性布好两类断点**
`gdb -q ./chall -ex 'set pagination off' -ex 'b memcmp' -ex 'b caml_raise' -ex 'b exit' -ex run -ex 'info registers rbx rbp rax'` —— `rbx`/`rbp` 是 GHC 的 `R1`/`Sp`，`rax` 是 OCaml 的累加器；断点全命中时按“谁先触发”决定后续路线。

三者的使用顺序是固定的：先 `nm`/`strings` 拿符号与版本（模板一），再用 `gdb` 布点确认动态走向（模板三），只有静态数据解不清时才回到模板二逐块啃。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `jmp *rax` 当函数指针调用 | 反编译出的函数“没有出口”、xref 断链 | 这是 enter 或尾调用，按 info table 建边，不按 call/ret |
| 硬编码 info table 的 `layout` 偏移 | 换 GHC 版本后位图解错、payload 全乱 | 字段宽度随版本与 profiling 变，用 `-ddump-stg-final` 对照 |
| 把 OCaml 整数当指针 | 解出非法地址甚至崩溃 | 先看最低位：1 是整数（`v>>1`），0 才是块指针 |
| 用 32 位范围解释 OCaml 数值 | 结果整体差一倍或溢出 | 值是 `(v<<1)|1`，还原必须算术右移保符号 |
| 在 strip 产物上按符号找入口 | `nm` 空空如也 | 找 `hs_init`/`caml_startup` 的字符串与调用点，或按数据段形状扫 |
| 认为 `.data` 里的指针都是数据引用 | 交叉引用爆炸且读不出结构 | 首字多半是 info 指针、指向代码；先标 info table 再谈 xref |

验证标准：静态标注出的 info table 能用动态断点证明其 `entry` 真被执行；OCaml 块解析出的字符串与 `strings` 输出能逐字对齐；反推的输入跑通题目校验。

## 进阶方向

- 对着 STG 论文读 `-ddump-stg-final`：把 join point、let-no-escape、worker/wrapper 的形态钉死，比看汇编快。
- 写 Ghidra 插件：把 info table 识别成结构体，按 payload 位图自动生成字段，再把 `case` 跳转表还原成 `switch`。
- OCaml Flambda 后端：`-O3` 下 `-dcmm` 里大量 `Clet`/`Cphantom` 被内联，研究闭包消除对反编译可读性的影响。
- 惰性求值下的符号执行：未求值分支全部可达会让路径爆炸，研究“按需求值”约束下的 angr 剪枝。
- 用 `ghc-dump` 导出的 STG 与 `hsdecomp` 输出做基准，评估“从 STG 反推源级 Haskell”的能力边界。

## 参考来源

1. GHC User's Guide（RTS 选项与 `-ddump-*` 调试输出） — https://downloads.haskell.org/ghc/latest/docs/users_guide/ ，访问于 2026-12-10
2. GHC 源码 `rts/`（STG 机器、info table、GC 与调度器） — https://gitlab.haskell.org/ghc/ghc/-/tree/master/rts ，访问于 2026-12-10
3. GHC Commentary（编译管线与 STG 后端说明） — https://gitlab.haskell.org/ghc/ghc/-/wikis/commentary ，访问于 2026-12-10
4. OCaml 手册：Interfacing C with OCaml（含 Representation of values 一节） — https://ocaml.org/manual/5.2/intfc.html ，访问于 2026-12-10
5. OCaml 源码 `runtime/`（`mlvalues.h`、`amd64.S`、GC 与 domain） — https://github.com/ocaml/ocaml/tree/trunk/runtime ，访问于 2026-12-10
6. Ghidra 官方仓库与文档 — https://github.com/NationalSecurityAgency/ghidra ，访问于 2026-12-10
