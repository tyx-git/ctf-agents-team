---
title: "CTF Reverse - C++ 异常与 RTTI：LSDA、虚表与控制流混淆"
categories: ["reverse"]
topics:
  - "LSDA 与 landing pad"
  - "type_info 与虚表布局"
  - "MSVC 与 Itanium 的差异"
  - "用异常做混淆"
signals:
  - "二进制有 `__gxx_personality_v0` 但看不到明显的 try/catch 逻辑"
  - "大量 `__cxa_throw`/`__cxa_begin_catch` 调用"
  - "`.gcc_except_table` 或 `.pdata` 段异常大"
  - "反编译器把函数识别成不可达或跳转错乱"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - C++ 异常与 RTTI：LSDA、虚表与控制流混淆

> **适用版本**：GCC 9–14 / Clang 10–18（Itanium ABI，`-fexceptions` 默认开启），MSVC 2015–2022（x64 默认 `__CxxFrameHandler3`）；`/EHsc`、`-fno-rtti`、LTO、静态链接 libstdc++/libc++ 的组合行为需实测
> **最后更新**：2026-12-10
> **覆盖**：异常表怎么读（LSDA / FuncInfo）、RTTI 怎么定位虚表与还原类名、用异常做混淆时怎么破
> **参考**：Itanium C++ ABI 异常与类布局章节、GCC 与 LLVM 的 EH 文档、MSVC x64 异常处理文档、Ghidra 仓库

**与既有文章的分工**：`reverse-static-analysis.md` 讲通用反编译与交叉引用，`reverse-symbolic-triton-miasm.md` 讲用符号执行啃路径约束；本文只负责 C++ 异常表与 RTTI 这条元数据侧信道，即把编译器生成的 LSDA 与 FuncInfo 当成比反编译结果更可信的 CFG 来源。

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

**信号一：personality 符号存在但控制流"太干净"** 符号表里能搜到 `__gxx_personality_v0`，可是 `main` 附近看不到 `try` 块该有的 cmp/分支组合，只有一条直线执行路径。这通常意味着异常被刻意用来承载主逻辑，或者 catch 分支被反编译器判成了不可达代码。先别急着读指令，去异常表里确认哪些地址区间登记为受保护。

**信号二：异常运行时函数密度异常** `__cxa_throw`、`__cxa_allocate_exception`、`__cxa_begin_catch`、`__cxa_end_catch`、`_Unwind_Resume` 在导入表或符号表里出现多次，而源码语义看上去只是普通字符串处理。异常对象是带 vtable 与 type_info 的堆对象，调用点多说明有大量真实分支藏在 catch 侧。

**信号三：异常表段体积与函数数量不成比例** `readelf -SW` 显示 `.gcc_except_table` 有几十 KB，或者 PE 的 `.pdata`/`.xdata` 明显大于代码段能解释的规模。异常表是按函数逐条记录的，体积异常说明 try 范围被切得很碎，这正是混淆器最喜欢制造的形态。

**信号四：反编译器给出断裂的 CFG** IDA 或 Ghidra 在某个 `call` 之后直接显示 `endp`，或者出现"跳转到函数中部"的警告，同时该地址既不是跳转目标也不是函数入口。landing pad 就是这样一种只能由 personality 例程在展开期跳入的入口，静态 CFG 里天然没有前驱。

**信号五：RTTI 名字字符串暴露 C++ 结构** `.rodata` 里出现 `_ZTS`、`_ZTI`、`_ZTV` 前缀，或 MSVC 的 `??_R0`、`??_R4`、`.?AV...@@` 修饰名。有 RTTI 就能反查虚表，有虚表就能反查类层次，这是绕过异常混淆最稳的一条路。

Triage 决策（按序命中即停）：

1. 先按符号与段名分流：Itanium（`.eh_frame` + `.gcc_except_table`）还是 MSVC（`.pdata` + `.xdata`）。
2. 在异常段里枚举"受保护区间"，把每个区间与函数边界对齐，得到 try 候选集。
3. 找出所有 landing pad 地址，把它们建成函数或基本块入口，补全 CFG 后再反编译。
4. 用 `_ZTI` 的交叉引用把 throw 点与 catch 点配对，画出类型流图。
5. 若异常只用于混淆，按 landing pad 重建状态机，直接抛弃原反编译结果。

## 核心知识点

### 1. Itanium LSDA：call-site table 就是 try 范围的地图

每个可能抛异常的函数，GCC/Clang 都会在 `.gcc_except_table` 里生成一份 LSDA，并由该函数 FDE 的 augmentation data 指过来。LSDA 头部按各自的编码声明 LPStart、TType 基址与 call-site 表长度，随后是变长记录；每条 call-site 记录给出起始偏移、覆盖长度、landing pad 偏移与 action 索引。

call-site 表是判定 try 范围的唯一权威：`lp` 字段非零就说明该区间抛异常会跳到 landing pad，`action` 再指出这次跳转是清理还是某个 catch。把所有非零 `lp` 的区间取并集，得到的正是"源码里 try 包住了哪里"，它比反编译器画的彩色块可靠得多。

`__gxx_personality_v0` 在两阶段展开时被调用：搜索阶段按当前 IP 命中的 call-site 记录与 action 链比对 type_info，决定能否捕获；清理阶段再按同样的记录跳去执行析构。它不修改业务代码，只负责把控制流引到 landing pad。

```text
# LSDA 头部（各项按声明的 encoding 解码后）
LPStart = 0x401020        # landing pad 基址
TType   = 0x4010a0        # type table 基址
callsite[0]: start=+0x0b0 len=0x22 lp=+0x120 action=1
callsite[1]: start=+0x0d2 len=0x1e lp=+0x180 action=2
callsite[2]: start=+0x0f0 len=0x10 lp=+0x040 action=0
action[1]: filter=+1 next=0   # +1 表示 type table 第 1 项
# start 相对函数起点、lp 相对 LPStart；action=0 仅 cleanup
```

失败分支：记录里的偏移基准（函数起点、LPStart、还是段首）取决于实现，读错会让整表错位；先用一条已知有 try 的小函数校准，再套到目标上。

### 2. MSVC 异常：FuncInfo 挂在 .xdata，由 .pdata 索引

MSVC 不给每个函数单独放一张表，而是把 `FuncInfo` 结构放进 `.xdata`，由 `.pdata` 的 `RUNTIME_FUNCTION` 三元组（起始地址、结束地址、unwind 信息）索引进 `__CxxFrameHandler3`。`FuncInfo` 里 `pUnwindMap` 管局部对象析构顺序，`pTryBlockMap` 管 try 区间与 catch handler 数组，每个 handler 显式带 `pType`（指向 type_info）与 `pHandler`（catch 代码地址）。

与 Itanium 的差异一句话：Itanium 把各函数的 LSDA 集中在一个只读段、由 `.eh_frame` 的 augmentation 指过去，call-site 表只存 landing pad 的相对偏移；MSVC 把每函数的描述挂在 `.xdata`、由 `.pdata` 索引，且 catch 目标地址在 handler 数组里显式给出。

```text
# x64：.pdata -> UNWIND_INFO -> FuncInfo
RUNTIME_FUNCTION: Begin=0x140001000 End=0x140001180 Unwind=0x140002000
UNWIND_INFO: handler = __CxxFrameHandler3
FuncInfo (magic 0x19930522):
  pUnwindMap   -> UnwindMapEntry[]     # 析构/展开链
  pTryBlockMap -> TryBlockMapEntry[]   # tryLow / tryHigh
  handler[0]: pType=&??_R0..., pHandler=0x1400010a0
# x86 版本 magic 0x19930520，表项为绝对 VA
```

失败分支：x64 存在 `UNW_FLAG_CHAININFO` 链式 unwind 记录，只读第一条会漏掉大部分 try 区间；顺着 `UnwindData` 链走完再合并。

### 3. throw 落地：type_info 地址是串起所有 catch 的钥匙

一次 throw 在汇编层是固定的三段式：先 `__cxa_allocate_exception(size)` 拿到异常对象，再把对象内容写好，最后 `__cxa_throw(obj, type_info*, dtor)` 交给运行时。异常对象头部紧贴着一个运行时头，里面存着 `exceptionType` 与 `exceptionDestructor`，展开期靠它做类型匹配。

catch 侧进入 landing pad 后由 `__cxa_begin_catch` 返回调整过的对象指针并维护引用计数，退出时 `__cxa_end_catch`。于是每个 catch 块都必然夹着一对 begin/end 调用，它们包围的区间就是 catch 体，这比从展开表推更快。

匹配只看 type_info 的关系，不看字符串：同一个 `_ZTI` 地址是"唯一钥匙"，对它的 `lea` 引用既出现在 throw 点，也出现在 personality 的 action 链里。把这些引用汇总，就能把散落的抛出点与捕获点连成一张有向图。

```text
lea rdi, [rip+_ZTI3Foo]       ; 异常类型 type_info*
mov esi, 16                   ; 异常对象大小
lea rdx, [rip+_ZN3FooD1Ev]    ; 析构器，可为 0
call __cxa_allocate_exception
mov rdi, rax
lea rsi, [rip+_ZTI3Foo]
lea rdx, [rip+_ZN3FooD1Ev]
call __cxa_throw              ; noreturn
```

失败分支：`-fno-exceptions` 或裸 `throw` 被内联时看不到 `__cxa_allocate_exception`，但 `__cxa_throw` 一定在；反汇编里对 `_ZTI` 取地址的 `lea` 同样可以作为锚点。

### 4. type_info 与虚表：从 vtable 反查类名的标准路径

Itanium 的虚表前两个槽是固定头：`offset-to-top`（指向完整对象的偏移，多继承副表里为负）与 `typeinfo` 指针，之后才是虚函数地址。`type_info` 对象自身以 vptr 开头，指向 `__class_type_info` 一类的描述符，后面跟着指向 `_ZTS` 字符串的指针；`name()` 返回的就是这段 mangled 名字，数字前缀是长度。

`dynamic_cast` 走的是 `__dynamic_cast(src, src_type, dst_type, hint)`，沿 RTTI 图在类层次里找子对象偏移，指针转型失败返回空，引用转型失败则抛 `bad_cast`。所以只要看到 `__dynamic_cast`，就说明目标里存在完整的类层次信息。

MSVC 侧对应的是 `??_R0...` 一类 RTTI 结构，`type_info::name()` 给的是修饰名，`raw_name()` 才是原始名；从 `??_7` 开头的 vftable 符号也能反查到 `??_R4` 的 RTTI 完整描述符。

```text
# _ZTV7Derived 指向的内存布局
+0x00: offset-to-top      # 0 或负数（副表）
+0x08: &_ZTI7Derived      # typeinfo 指针
+0x10: &Derived::f0       # 第 1 个虚函数
+0x18: &Derived::f1
# _ZTS7Derived = "7Derived"，去掉长度前缀即类名
# 反查：vtable+8 -> _ZTI，_ZTI+8 -> _ZTS
```

失败分支：`-fno-rtti` 或虚表被手工构造时 `typeinfo` 槽是 0，此时只能靠 `__cxa_throw` 的参数与 catch 的 action filter 反推类型，不能依赖类名。

### 5. 混淆手法：让异常驱动正常流程

最典型的混淆是把真实状态机塞进 landing pad：主路径看起来只是循环调用一个 `dispatch(state)`，所有实际分支都由 `throw` 触发、在 catch 里改 `state`。第二种是伪造 `type_info`，复制一份 vtable 与 name 都相同的假对象，让本不该匹配的 catch 命中，从而把执行引向非预期分支。第三种是 `catch(...)` 吞掉一切异常当状态机用，异常成了变相的 `goto`，反编译器看到的是永不返回的调用序列。

破法顺序固定为三步：先按异常表枚举 landing pad（它们是被隐藏的真实入口），再以这些地址为根补全 CFG，最后沿 action 链读出每个 pad 对应的 catch 类型并回填到边上。

补完 CFG 后，把每个 landing pad 视作一个 switch 分支，`__cxa_begin_catch` 的返回值就是分支输入，`state` 变量的赋值就是转移条件，状态机自然浮现。

```text
for (;;) {
    try { dispatch(state); }          # 主路径看似无害
    catch (FakeA &) { state = 3; }    # 真正逻辑在 landing pad
    catch (FakeB &) { state = 7; }
    catch (...)     { return 0; }     # 吞异常，伪装正常退出
}
```

失败分支：catch 匹配按 type_info 的层级关系而非字符串比较，伪造同名对象能否生效需按编译器实现实测；稳妥做法仍是先找 landing pad 再补 CFG。

### 6. 工具：从 .eh_frame 枚举 FDE 与覆盖区间

`.eh_frame` 是一串 CIE/FDE 记录，每条以 4 字节长度开头、以长度 0 结尾；FDE 的第二个字段是回指 CIE 的非零偏移，随后是 `initial_location` 与 `address_range`。遍历一遍就能拿到全部函数的代码区间，再与 LSDA 里的 call-site 记录对齐，try 范围就出来了。`readelf --unwind`（或 `llvm-dwarfdump --eh-frame`）能直接打印解析结果，但字段编码仍需人工核对。

```python
import struct, sys
buf = open(sys.argv[1], 'rb').read()      # 传入 .eh_frame 段字节
off = 0
while off + 8 <= len(buf):
    ln = struct.unpack_from('<I', buf, off)[0]
    if ln == 0: break                     # 段尾终止符
    cie = struct.unpack_from('<I', buf, off + 4)[0]
    if cie:                               # 非 0 即 FDE，回指 CIE
        start, rng = struct.unpack_from('<QQ', buf, off + 8)
        print(hex(start), hex(start + rng))
    off += ln + 4
```

失败分支：真实二进制多用 `DW_EH_PE_pcrel|sdata4` 而非绝对地址，照本骨架直接读会得到错误区间；按 augmentation 字符串里的 `R`/`P` 编码解码后才可用。

## 攻击链与解题流程

### Step 1：判定异常 ABI 分支

**目的**：先确定读 Itanium 的 LSDA 还是 MSVC 的 FuncInfo，避免在错误的段里空转。
**命令**：`readelf -SW ./chall | grep -Ei 'eh_frame|gcc_except|pdata|xdata'`，再 `nm -C ./chall | grep -E '__gxx_personality|__cxa_throw|__CxxFrameHandler'`。
**失败分支**：符号被 strip 时看 `.eh_frame` 是否含 `zPLR`/`zR` augmentation 字符串，PE 侧则查导入表里的 `msvcrt` 异常例程。

### Step 2：枚举受保护区间与 landing pad

**目的**：把编译器登记的 try 范围与 catch 入口全部列出来，作为后续 CFG 的骨架。
**命令**：

    readelf --unwind ./chall | sed -n '1,120p'    # 新版 binutils 才支持
    llvm-dwarfdump --eh-frame ./chall             # 跨平台后备
    objdump -d --no-show-raw-insn ./chall | grep -n '__cxa_begin_catch'

**失败分支**：`readelf` 版本不支持 `--unwind` 就用第 6 节的骨架自己扫段；段名被 strip 时直接从程序头偏移读取。

### Step 3：以 landing pad 为根重建 CFG

**目的**：让反编译器承认这些"无前驱入口"，恢复被异常切断的控制流。
**命令**：IDA 中对 landing pad 地址按 `x` 查引用，并在 `__cxa_begin_catch` 调用点向上定位基本块；Ghidra 中在这些地址 `Create Function` 后重新分析。
**失败分支**：地址落在数据区说明偏移基准算错，回到 Step 2 核对 LPStart 与编码，不要强行 `Make Code`。

### Step 4：配对 throw 与 catch，画出类型流

**目的**：把散落的抛出点与捕获点按 type_info 归并，还原状态转移表。
**命令**：对每个 `_ZTI*` 做交叉引用，收集 `__cxa_throw` 的第二参数与各 landing pad 的 action filter，落成"类型 → 抛出点 → 捕获点"三列表。
**失败分支**：多继承下同一逻辑类型可能经副表出现多个入口，用 `_ZTS` 字符串归一后再配对；仍对不上就说明有自定义 personality。

### Step 5：MSVC 目标走 .pdata 链

**目的**：在 PE 目标上把 try 区间与 catch handler 从 xdata 里挖出来。
**命令**：按 `RUNTIME_FUNCTION` 找到 `UNWIND_INFO`，读 handler 得到 `FuncInfo` 地址，再展开 `pTryBlockMap`；IDA 中导入 `_IMAGE_RUNTIME_FUNCTION_ENTRY` 结构体可自动着色。
**失败分支**：遇到 `UNW_FLAG_CHAININFO` 要顺链合并区间；magic 不是 `0x1993052x` 说明是纯 SEH 或更新版本，需按实际结构实测。

## 常见变体与绕过

- 关闭异常编译（`-fno-exceptions`）：没有 LSDA 也没有 landing pad，但 `__cxa_throw` 仍可能由库代码引入，改以抛出点为锚。
- LTO 与 ICF 折叠：多个相同 landing pad 被合并共用一张 call-site 表，单函数视角会缺记录，需按符号边界切分后交叉验证。
- 静态链接 libstdc++/libc++：personality 符号被 localize 成内部名，改用 `.eh_frame_hdr` 的二分查找表枚举全部 FDE。
- 自定义 personality：`__gxx_personality_v0` 被替换成自写函数，展开语义全在自定义代码里，需按 `_Unwind_RaiseException`/`_Unwind_Resume` 调用序列还原。
- 异常与 setjmp/longjmp 混用：出现直接调用 `_Unwind_RaiseException` 而跳过 `__cxa_throw` 的路径，CFG 上表现为"调用后无返回边"。
- Windows 上 C++ EH 与 SEH 叠加：`.pdata` 的 handler 在 `__CxxFrameHandler3` 与 `__C_specific_handler` 之间交替，必须按 handler 地址分别解析。

## 工具与脚本模板

第一段：定位异常段与调用点。`-W` 同时给出段名与大小，`--no-show-raw-insn` 让 grep 输出更干净，`grep -n` 保留行号便于回跳。

    readelf -SW ./chall | grep -Ei 'eh_frame|gcc_except'
    objdump -d --no-show-raw-insn ./chall | grep -nE '__cxa_(throw|begin_catch)'
    nm -C ./chall | grep -E '_ZT[VIS]' | head -40

第二段：IDAPython 按 type_info 列引用。`idautils.Names()` 遍历符号表，`XrefsTo` 的 `frm` 是引用指令地址，`get_func_name` 判断引用落在哪个函数，便于批量标注 catch 点。

    import idautils, idc
    for ea, n in idautils.Names():
        if n.startswith('_ZTI'):
            for x in idautils.XrefsTo(ea):
                print(hex(x.frm), idc.get_func_name(x.frm), n)

第三段：MSVC 侧读 FuncInfo 头。`pefile` 取到 `.xdata` 的 RVA 与段数据后，`magic` 判版本，`pUnwindMap` 与 `pTryBlockMap` 是相对镜像基址的 RVA，需再换算。

    import struct, pefile
    pe = pefile.PE('chall.exe')
    s = [x for x in pe.sections if b'.xdata' in x.Name][0]
    base, data = s.VirtualAddress, s.get_data()
    def head(rva):
        o = rva - base
        return struct.unpack_from('<III', data, o)   # magic, unwind, trymap

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `.eh_frame` 当 `.debug_frame` 解析 | FDE 长度字段对不上、记录全错位 | 两者终止符与 CIE id 约定不同，先确认段名再套格式 |
| 假定 FDE 里的地址是绝对值 | 打印出的区间落在 0x0 附近或远超镜像范围 | 按 augmentation 的 `DW_EH_PE` 编码处理 pcrel/sdata4 |
| 认为 landing pad 都是 catch 入口 | 跟进后发现只有析构调用 | action=0 仅为 cleanup，action>0 才查类型表 |
| 用类名字符串判定 catch 匹配 | 伪造同名 type_info 后行为与预期不符 | 匹配按 type_info 层级关系比较，字符串只用于展示 |
| 把 MSVC 表项当绝对地址 | x64 上解析出野指针 | magic `0x19930522` 的表项是 RVA，`0x19930520` 才是 VA |
| strip 后直接放弃 | 符号表为空就判定无从下手 | `_ZTS`/`_ZTI` 字符串仍在只读段，可反查 `_ZTV` 还原类名 |

## 进阶方向

- 自己实现一个完整 LSDA 解析器，覆盖全部 `DW_EH_PE` 编码与间接位，输出可回填 IDA 的注释脚本。
- 以 landing pad 为入口做符号执行，把 `state` 变量约束成枚举值，自动恢复被异常切碎的状态机。
- 研究 `_Unwind_RaiseException` 的两阶段展开，理解搜索阶段与清理阶段的差异，用于识别被 patch 的 personality。
- 在 `__cxa_throw` 下断点动态 dump 异常对象的 type_info 与调用栈，与静态配对结果互为验证。
- 把 `catch(...)` 状态机还原成显式 CFG 后交给反编译器，比较重编译产物的语义等价性，检验还原是否完整。

## 参考来源

1. Itanium C++ ABI：Exception Handling — https://itanium-cxx-abi.github.io/cxx-abi/abi-eh.html — 访问于 2026-12-10
2. Itanium C++ ABI：Class Layout / RTTI（虚表与 type_info 定义）— https://itanium-cxx-abi.github.io/cxx-abi/abi.html — 访问于 2026-12-10
3. GCC 在线文档：C++ Dialect Options（`-fexceptions`、`-frtti`）— https://gcc.gnu.org/onlinedocs/gcc/C_002b_002b-Dialect-Options.html — 访问于 2026-12-10
4. LLVM Exception Handling 设计文档 — https://llvm.org/docs/ExceptionHandling.html — 访问于 2026-12-10
5. MSVC x64 exception handling — https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64 — 访问于 2026-12-10
6. Ghidra（NSA 开源逆向框架仓库）— https://github.com/NationalSecurityAgency/ghidra — 访问于 2026-12-10
