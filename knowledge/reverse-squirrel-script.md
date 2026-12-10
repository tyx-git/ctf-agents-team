---
title: "CTF Reverse - Squirrel 脚本：字节码、闭包与嵌入宿主"
categories: ["reverse"]
topics:
  - "Squirrel 的 SQObject 与引用计数"
  - "字节码格式（_OP_ 指令集）与常量表"
  - "闭包/自由变量与 upvalue 布局"
  - "宿主绑定（sq_newclosure、table 注册）"
  - "嵌入游戏中的脚本解密与提取"
signals:
  - "二进制含 'Squirrel' 版本串或 sq_open 符号"
  - "文件里有 0xFA FA 之类的字节码魔数或 nut 脚本"
  - "题目给的是游戏资源包且逻辑在脚本里"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Squirrel 脚本：字节码、闭包与嵌入宿主

> **适用版本**：Squirrel 3.0–3.2 为主，2.2 的 32 位指令格式单独标注
> **最后更新**：2026-12-10
> **覆盖**：SQObject 与引用计数、cnut 字节码与 _OP_ 指令、闭包与 outer 布局、宿主注册、脚本提取与动态 dump、反汇编还原
> **参考**：Squirrel 3.2 官方手册、Squirrel 源码、REWiki 字节码格式条目

---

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

Squirrel 是 Alberto Demichelis 写的轻量嵌入式脚本 VM，常见于游戏逻辑、Valve 系 VScript 和自研工具的插件层。CTF 里它很少是主角，通常是“校验逻辑被藏进脚本”的那层包装：二进制里只有 VM，真正的比较、解密和状态机在 `.nut` 源码或 `.cnut` 字节码里。

**信号：版本串**：`strings` 出现 `Squirrel 3.2 stable`、`Squirrel 3.1 stable`，或存在 `sq_getversion` 引用。版本决定 opcode 表与指令宽度，先记下来再谈解析。

**信号：宿主 API**：导入表或符号里有 `sq_open`、`sq_compilebuffer`、`sq_call`、`sq_readclosure`、`sq_newclosure`，基本可判定为 Squirrel 宿主。

**信号：字节码魔数**：文件或内存块以 `FA FA 52 49 51 53` 开头，后跟三个 u32 尺寸字段。改过头的样本可能只剩 `FA FA`、`PART` 或 `TAIL`，仍有定位价值。

**信号：脚本资源**：资源包内出现 `scripts/*.nut`、`.cnut`、`VScript` 目录，或字符串里有 `dofile`、`loadfile`、`writeclosuretofile`。

**判读：源码还是字节码**：明文可读、有缩进与注释的是源码；高熵、能看到 `PART` 标记、指令区呈规律 8 字节记录的是编译产物。

**判读：校验在哪一侧**：脚本只做参数整理、比较在注册的 native 函数里时，纯脚本逆向会得到“永远返回真”的假象。先 hook `sq_call` 看调用边界，再决定逆向脚本还是 native。

把版本、装载 API、资源形态三件事先记下来，后面的静态解包与动态 dump 可以并行推进，哪条先出结果就走哪条。

## 核心知识点

### 1. SQObject 与引用计数

`SQObject` 是所有运行时值的统一容器，x64 下 16 字节：`SQObjectType _type; SQObjectValue _unVal;`。`_type` 低 24 位是原始类型，高位是行为标志：`0x08000000` 引用计数、`0x04000000` 数值、`0x02000000` 可委托、`0x01000000` 可为假。所以整数是 `0x05000002`、字符串 `0x08000010`、表 `0x0A000020`、闭包 `0x08000100`、函数原型 `0x08002000`、outer `0x08020000`；比较类型必须先 `& 0x00FFFFFF`，否则永远匹配不上。

`_unVal` 是 union：标量存 `nInteger`/`fFloat`，引用类型存 `pString`/`pTable`/`pClosure`/`pFunctionProto`/`pThread` 等指针。只有带引用计数标志的类型才走 `SQRefCounted`：对象头是 `SQUnsignedInteger _uiRef` 与 `SQWeakRef *_weakref`，`SQObjectPtr` 拷贝构造自增、析构与赋值时自减，减到 0 调虚函数 `Release()`。

GC 与引用计数共用 `_uiRef`：mark 阶段把最高位 `0x80000000`（MARK_FLAG）或进计数，低 31 位仍是真实引用数；`SQCollectable` 在此基础上再挂 `_next/_prev/_sharedstate` 进入 `_gc_chain` 双向链。表自引用、闭包捕获自身这类环靠 mark-sweep 回收，`sq_collectgarbage` 可主动触发一轮。

逆向含义很直接：扫堆时按 8 字节对齐找合法 `_type`，再用 `_unVal` 指针链式遍历；`SQString` 由 `SQSharedState` 的字符串表驻留，同内容共享对象，比较指针即可；手改内存里的引用字段必须同步 `_uiRef`，否则下一次赋值或 GC 会 double free。

- 读引用计数要 `_uiRef & 0x7FFFFFFF`，GC 标记位会让原始值看起来极大。
- 弱引用对象是 `SQWeakRef`，`_obj` 指向目标，目标死亡后置空，不能当强引用用。
- `sq_getrefcount` 可以在调试器里核对对象存活状态，但只接受 `HSQOBJECT` 句柄。
- 生成器对象 `SQGenerator` 持有独立栈与 `CallInfo`，断下来时不要把它当成普通闭包。
- `SQSharedState` 同时持有字符串表与 `_gc_chain`，是内存取证时枚举所有存活对象的入口。
- 线程对象 `SQVM` 本身也被引用计数，`_stack` 是 `SQObjectPtr` 数组，断点处可直接按栈槽读值。

### 2. 字节码格式（_OP_ 指令集）与常量表

`sq_writeclosure` 的输出（`.cnut`）是自描述流：2 字节 `FA FA`（`SQ_BYTECODE_STREAM_TAG`）、`SQ_CLOSURESTREAM_HEAD` 头、三个 u32 构建尺寸、一个函数原型、`TAIL` 尾。头里没有版本号，尺寸字段是判断 32/64 位构建的唯一线索。

```text
偏移 0   u16  FA FA                 SQ_BYTECODE_STREAM_TAG
偏移 2   u32  0x53514952            SQ_CLOSURESTREAM_HEAD（落盘 52 49 51 53）
偏移 6   u32  sizeof(SQChar)        1（窄字符）或 2（SQUNICODE）
偏移 10  u32  sizeof(SQInteger)     4 或 8
偏移 14  u32  sizeof(SQFloat)       4 或 8
偏移 18  ...  函数原型（按 PART 分段）
末尾     u32  0x4C494154            SQ_CLOSURESTREAM_TAIL
```

函数原型由 `PART`（`0x54524150`）分段，顺序是：源名与函数名、八个计数（literals、parameters、outer values、local var infos、line infos、default params、instructions、functions）、字面量、参数名、outer 描述、局部变量信息、行号、默认参数下标、指令、嵌套原型、栈大小与 generator/varparams 标志。指令固定 8 字节：`int32 _arg1`、`u8 op`、`u8 _arg0`、`u8 _arg2`、`u8 _arg3`。`_arg0` 通常是目标寄存器，`_arg1` 是 32 位大操作数（常量下标、跳转偏移或立即数），`_arg2/_arg3` 是字节级辅操作数。

3.2 的 opcode 是 `0x00–0x3C`：`_OP_LINE`、`_OP_LOAD`、`_OP_LOADINT`、`_OP_LOADFLOAT`、`_OP_CALL`、`_OP_GETK`、`_OP_MOVE`、`_OP_NEWSLOT`、`_OP_SET`、`_OP_GET`、`_OP_EQ`、`_OP_ADD`、`_OP_RETURN`、`_OP_JMP`、`_OP_JZ`、`_OP_GETOUTER`、`_OP_SETOUTER`、`_OP_CLOSURE`、`_OP_FOREACH`、`_OP_PUSHTRAP`、`_OP_THROW`。2.2 是 32 位位域打包（opcode 高 6 位），直接按 3.x 切分会整体错位。

字面量表是对象流：u32 完整 `OT_` 类型加负载。可序列化的只有 null、integer、float、bool、string；字符串是“长度 + 原始字节”，不带 NUL 结尾，含非 ASCII 时按 `sizeof(SQChar)` 逐字符读。

### 3. 闭包/自由变量与 upvalue 布局

编译期，`SQFunctionProto::_outervalues` 是 `SQOuterVar` 数组，每项 `{_type, _name, _src}`，`_type` 取 `otLOCAL=0` 或 `otOUTER=1`，表示这个自由变量来自父函数的局部槽还是父函数自己的 outer。`SQLocalVarInfo` 则记录 `{_name, _start_op, _end_op, _pos}`，`_pos` 是栈槽号，strip 后这些名字为空但槽位关系仍在。

运行期 `SQClosure` 的字段顺序是 `_env`、`_root`、`_base`、`_function`、`_outervalues`、`_defaultparams`。`SQClosure::Create` 按 `sizeof(SQClosure) + _noutervalues*sizeof(SQObjectPtr) + _ndefaultparams*sizeof(SQObjectPtr)` 一次分配（x64 下每槽 16 字节），`_outervalues` 紧跟在对象体之后，`_defaultparams` 又紧跟其后；拿到闭包指针就能按 `_function->_noutervalues` 直接定位捕获值数组。

捕获值不是直接存值，而是 `SQOuter {SQObjectPtr *_valptr; SQInteger _idx; SQObjectPtr _value; SQOuter *_next;}`。栈帧还开着时 `_valptr` 指向 VM 栈槽，`_idx` 供栈搬迁时重定位；帧退出时 `CloseOuters` 把值搬进 `_value` 并清空 `_valptr`。调试时在返回前读 `_valptr`，返回后读 `_value`，否则会读到已复用的栈槽。

`_OP_CLOSURE` 创建闭包后，编译器会跟一串伪指令（`_OP_GETOUTER`/`_OP_MOVE` 形态）描述每个捕获来源；VM 在 `CLOSURE_OP` 里消费这些指令并推进 `_ip`。静态反汇编必须按 `_noutervalues` 跳过它们，否则后面的指令流全错位。

宿主侧用 `sq_newclosure(v, fn, nfreevars)` 建 native 闭包，再对每个自由变量调 `sq_setfreevariable(v, idx, n)`。`sq_getclosureinfo` 返回参数个数与自由变量个数，`sq_getfreevariable` 既能取名也能取值。注意 `sq_writeclosure` 拒绝序列化带绑定自由变量的闭包，这类闭包只能在运行时从内存里 dump。

- `_OP_GETOUTER`/`_OP_SETOUTER` 的下标直接对应 `_outervalues` 数组，跨层捕获时再沿 `otOUTER` 链回溯。
- 反汇编里 `CLOSURE` 后紧跟的 `GETOUTER`/`MOVE` 不是独立执行流，别把它们计入基本块。
- 核对自由变量当前值：先读 `_function->_noutervalues`，再按 `sizeof(SQObjectPtr)` 步长遍历 `_outervalues`。
- 编译期 `_outervalues` 是描述（名字+来源），运行期 `_outervalues` 是 `SQObjectPtr` 值数组，两者不能混用。
- 同一函数原型可实例化多个闭包：`_function` 共享，`_outervalues` 各自独立，改前者会影响所有实例。

### 4. 宿主绑定（sq_newclosure、table 注册）

典型嵌入流程是 `sq_open` → `sq_pushroottable` → 注册 native → `sq_compilebuffer` 或 `sq_readclosure` → `sq_call` → `sq_close`。注册就是把 native 闭包塞进根表或某个模块表，脚本侧再用同名全局函数调用；手写时就是 `sq_pushroottable`、`sq_pushstring` 名字、`sq_newclosure`、`sq_newslot(v,-3,SQFalse)`、`sq_pop(v,1)` 五连。

```c
SQInteger check(HSQUIRRELVM v) {
  const SQChar *s;
  sq_getstring(v, 2, &s);              /* 1 是 this/root */
  sq_pushbool(v, strcmp(s, "flag{...}") == 0);
  return 1;                            /* 返回压栈结果个数 */
}
```

批量注册用 `SQRegFunction {const SQChar *name; SQFUNCTION f; SQInteger nparamscheck; const SQChar *typemask;}` 表，遍历时对每项 `sq_pushstring` + `sq_newclosure` + `sq_newslot`。`nparamscheck` 是含 `this` 的参数个数，负数表示“至少”；`typemask` 用字符描述每个位置期望的类型，类型不符时 VM 在进入函数前就抛错。

native 函数签名固定 `SQInteger f(HSQUIRRELVM v)`，参数从栈上按 1 基索引取，索引 1 是 `this`（通常是根表或实例），返回值是压栈结果个数。取参前用 `sq_gettop` 校验，取字符串用 `sq_getstring`（返回指针，不拷贝），取整数用 `sq_getinteger`。

逆向时不必逐个找注册点：在 `sq_newslot` 上下断，打印 key 与 value 类型，能一次性枚举出所有脚本可见的 native 接口；也可在 `sq_call` 上断，看脚本调了谁、参数是什么。`sq_getclosureinfo` 配合 `sq_getfreevariable` 可以把一个闭包对象完整描述出来。

类与实例走 `sq_newclass`/`sq_createinstance`，元方法名是 `_get`、`_set`、`_call`、`_typeof`、`_tostring`、`_cmp` 等；表与实例都可挂 delegate，属性查找先查自身再查 delegate。沙箱常用 `sq_bindenv` 换环境表、`sq_setclosureroot` 限制根表可见性。

### 5. 嵌入游戏中的脚本解密与提取

脚本通常出现在三处：资源包内的 `scripts/` 目录、可执行文件的 `.rdata` 里的字节数组、运行时从网络或缓存解密出来的内存块。Valve 系 VScript（Portal 2、CS:GO 等）就是 Squirrel，资源里是明文或编译后的 `.nut`/`.cnut`。

先分清加载路径：`sq_compilebuffer` 接的是源码文本，说明脚本以明文或“解密后明文”进入 VM；`sq_readclosure` 接的是 read 回调，说明加载的是编译字节码；`sqstd_loadfile`/`sqstd_dofile` 是标准库封装，内部仍落到前两者。三条路径的断点和 dump 位置不同。动态 dump 最省事：在 `sq_compilebuffer` 入口把 buffer 整个打印出来；若是 `sq_readclosure`，在 read 回调（第二个参数）上断，按每次请求的长度累积成完整流。附加进程用 `frida -f` 从启动挂起，避免错过早于注入的解密。

```javascript
Interceptor.attach(Module.getExportByName(null, "sq_compilebuffer"), {
  onEnter(args) {
    const n = args[2].toInt32();
    console.log("src=" + args[3].readUtf8String() + " size=" + n);
    console.log(hexdump(args[1], { length: n, ansi: false }));
  }
});
```

离线解密时先判断算法：单字节 XOR 用已知明文头 `FA FA 52 49 51 53` 直接恢复密钥；滚动 XOR/RC4 用头 18 字节做已知明文校验，密钥常在加载函数附近的字符串或常量里；AES-CBC 注意 IV 前置与 padding 长度。头被抹掉的样本，可以搜 `PART`（`50 41 52 54`）或 `TAIL` 反推起点。

资源包先 `binwalk`/`7z`/QuickBMS 试标准格式；自定义包就找 native 里的索引表（偏移+长度数组），或直接在进程内存里按魔数 carve。最后必须用与目标同版本的 `sq` 重新编译/加载，跨版本 opcode 语义不同，反汇编看着对、跑起来错。

### 6. 反汇编还原与重编译校验

写解析器时先把指令按 8 字节切开，再按 `_arg0/_arg1/_arg2/_arg3` 语义翻译。`_OP_LINE` 只更新行号，可跳过；`_OP_JMP` 的 `_arg1` 是有符号指令偏移；`_OP_JZ`/`_OP_JCMP` 通常以 `_arg0` 为条件寄存器、`_arg1` 为跳转目标；`_OP_PUSHTRAP` 记录异常目标，`_OP_POPTRAP` 成对出现。

```text
_OP_LOAD      r0, 1        ; 取参数（示意，操作数顺序以 sqopcodes.h 为准）
_OP_LOADINT   r1, 5        ; 立即数
_OP_EQ        r2, r0, r1
_OP_JZ        r2, L_fail
_OP_LOADBOOL  r3, 1
_OP_RETURN    r3
```

控制流重建按“指令边界 + 跳转目标”做基本块：先收集所有 `JMP/JZ/JCMP/PUSHTRAP` 目标，再线性扫描切块。`_OP_CLOSURE` 后按 `_noutervalues` 跳过捕获伪指令；`_OP_FOREACH`/`_OP_POSTFOREACH` 成对出现，前者建立迭代器并跳入循环体，后者推进迭代器并回跳，具体栈槽与目标操作数以 VM 实现为准。

调用点看 `_OP_PREPCALL`/`_OP_PREPCALLK`/`_OP_CALL`：`_OP_CALL` 通常用 `_arg1` 记参数个数、`_arg0` 记返回值落点，被调闭包在前一条 `PREPCALL` 的目标寄存器里。字符串比较常编译成 `_OP_LOAD` 取常量、`_OP_EQ`、`_OP_JZ` 三连；逐字节校验则是 `_OP_GET` 取下标、`_OP_ADD`/`_OP_XOR` 类运算加循环。

定位校验函数的高效办法是常量交叉引用：把字面量表里的提示串、格式串、错误串列出来，回查哪条 `_OP_LOAD`/`_OP_GETK` 引用它。纯计算的校验可以直接用 Python 重放指令；含哈希或不可逆变换时，把约束翻译给 z3；也可以把反汇编结果手写成 `.nut`，用同版本 `sq` 重编译后跑对照。

最终验证看三件事：重编译产物的指令序列与原件逐条对齐；静态反汇编的基本块能被动态断点的 `_ip` 命中；求出的输入在原宿主里触发成功分支，而不是只让本地模拟器返回真。

## 攻击链与解题流程

下面按“先证明是 Squirrel、再拿到脚本、最后还原校验”的顺序走；每步给出可替换命令与失败后的退路，静态与动态互为备份。

### Step 1：定位运行时与脚本装载点

**目的**：确认目标嵌入了 Squirrel、拿到版本，并找到“脚本从哪里进来”的那一个 API。
**命令**：`strings -a -n 6 game.exe | grep -Ei "squirrel|sq_(open|call|compilebuffer|newclosure)"`；`rabin2 -zz game.exe | grep -i squirrel`；DIE 看编译器与保护。
**失败分支**：符号被 strip 时退回版本串与 `sq_getversion` 的引用点，再按 `sq_open` 的调用约定（初始栈大小参数）找初始化函数；仍找不到就看资源包里有没有 `.nut`/`.cnut`，从数据侧反推加载器。

### Step 2：解包并枚举脚本资源

**目的**：把资源包拆开，确认脚本是明文源码、编译字节码，还是加密块。
**命令**：`binwalk -e resources.pak`；`7z l resources.pak`；`python -c "d=open('resources.pak','rb').read();print([i for i in range(len(d)) if d.startswith(b'\xfa\xfaRIQS',i)][:10])"`。
**失败分支**：自定义包没有标准签名时，找 native 里的索引表（偏移/长度数组）按表切；加密块先做熵扫描定位边界，再按已知明文头恢复；`FA FA` 被拆开存储时搜 `52 49 51 53` 或 `50 41 52 54`（`PART`）。

### Step 3：动态 dump 明文或字节码

**目的**：绕过静态加密与自解压，在脚本进入 VM 的瞬间拿到明文。
**命令**：`frida -l dump_sq.js game.exe`（挂 `sq_compilebuffer`）；或 x64dbg `bp sq_compilebuffer`，命中后 `dump rdx`（x64 调用约定：rcx=v，rdx=buffer，r8=size）。
**失败分支**：反调试或注入太晚时用 `frida -f` 从启动挂起；走 `sq_readclosure` 的样本在 read 回调（rdx）上断并按请求长度累积；两者都拿不到就 dump 整个进程内存，按 `FA FA 52 49 51 53` carve 出 `.cnut`。

### Step 4：解析字节码并定位校验

**目的**：把 `.cnut` 还原成可读指令与常量，找到比较/解密/状态机所在函数。
**命令**：`python sqparse.py check.cnut --disasm --consts`；IDA 中对提示串与格式串做交叉引用，回查引用它的 `_OP_LOAD`/`_OP_GETK`。
**失败分支**：opcode 被重排时从运行进程 dump `SQInstructionDesc` 名称表并与官方表对齐；`CLOSURE` 后指令错位时按 `_noutervalues` 跳过捕获伪指令；嵌套原型多时递归解析 `functions` 段，别只读入口。

### Step 5：还原输入或打补丁并验证

**目的**：把校验逆过来求出输入，或改掉关键分支，最后在原始宿主里确认。
**命令**：Python 重放指令/z3 求解；同长度改字面量字符串或把 `_OP_JZ` 改成恒不跳；`sq -c -o new.cnut new.nut` 重编译对照。
**失败分支**：闭包带自由变量无法序列化时，从运行时内存 dump `SQClosure` 与 `_outervalues`；比较在 native 侧时 hook `sq_call` 看参数与返回值，或直接改条件跳转，改完检查栈平衡与引用计数。

**验收**：三条都满足才算闭环。

- 字节码解析的计数、指令数与原件自洽，所有跳转目标都落在 8 字节指令边界。
- 求出的输入在原始宿主（不是自写模拟器）里触发成功分支。
- 若打了补丁，原始校验路径仍可复现，补丁只改必要的比较或跳转。

## 常见变体与绕过

同一道题常见的变形集中在“脚本怎么存、指令怎么编、校验放在哪”三处，下面按这三条线列。

1. **明文 `.nut` 资源**：直接读源码，但注意 `dofile`/`loadfile` 会在运行时二次加载别的文件，静态只读入口会漏逻辑。
2. **整块单字节 XOR**：用 `FA FA 52 49 51 53` 做已知明文恢复密钥；多字节滚动 XOR 用头 18 字节联立求解。
3. **头部被抹掉**：不依赖魔数，搜 `PART`（`50 41 52 54`）与 `TAIL`（`54 41 49 4C`）反推原型起点，再校验尺寸字段是否合理。
4. **opcode 重排/自定义指令**：从进程内 dump `SQInstructionDesc` 名称表，或按 `_OP_*` 数量与调用频率对齐官方表。
5. **校验拆成脚本+native 两段**：脚本算中间值、native 做最终比较；在 `sq_call` 返回处同时看脚本栈与 native 参数。
6. **带自由变量的闭包**：`sq_writeclosure` 导不出，只能在 `sq_newclosure` 后从堆上按 `_outervalues` 布局读捕获值。
7. **生成器/协程**：`_OP_YIELD`/`_OP_RESUME` 会切换独立栈，静态 CFG 不完整，必须动态跟 `_ip`。
8. **多线程 VM**：`sq_newthread` 共享 `SQSharedState` 但有独立栈，断点要按线程过滤，否则会读到别的脚本帧。

遇到两种以上变形叠加时，先固定版本与指令宽度，再谈解密与反编译；顺序反了会把时间浪费在错误的反汇编上。

## 工具与脚本模板

工具按“识别—提取—解析—动态—求解”排列，缺哪一环就补哪一环。

    - sq：官方 CLI，`sq -c -o out.cnut in.nut` 编译、`sq in.nut` 直接跑，用目标同版本复现字节码。
    - Squirrel 源码：对照 `sqopcodes.h` 的 `_OP_*` 表与 `sqclosure.h`/`sqfuncproto.h` 的字段偏移。
    - sqparse.py（自写）：按 18 字节头 + PART 段解析 cnut，输出常量、指令与基本块。
    - IDA/Ghidra：对 `sq_open`、`sq_compilebuffer`、`sq_call` 做交叉引用，定位初始化与注册循环。
    - x64dbg/WinDbg：断 `sq_compilebuffer`/`sq_readclosure`，按 x64 调用约定 dump 参数指向的 buffer。
    - Frida：hook `sq_compilebuffer` 与 `sq_newslot`，前者 dump 源码，后者枚举脚本可见的 native 接口。
    - binwalk/foremost：从资源包或进程 dump 里 carve 出 cnut 与 nut 块。
    - 7-Zip/QuickBMS：拆标准与半标准资源包，QuickBMS 脚本可处理自定义索引表。
    - Detect It Easy：看熵、编译器、壳与保护，判断是否需要先脱壳再找 VM。
    - z3：把脚本里的算术/位运算约束翻译成 SMT，求解多字节校验的输入。
    - Python `struct`/`construct`：手写 cnut 解析器时处理原生字节序、8 字节指令与 PART 分段。
    - Squirrel 官方 `samples/` 与测试脚本：对照编译器输出，确认指令编码与常量表顺序。

## 易错点与验证

下面六类错误覆盖了大多数“解析看起来成功、结论却错”的场景。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 有版本串但找不到脚本 | 脚本编译进 native 数组或被加密 | 交叉引用 `sq_compilebuffer`/`sq_readclosure`，断点 dump |
| 头部不是 `FA FA` | 前 N 字节被改或整块加密 | 用已知明文恢复头，或搜 `52 49 51 53`/`PART` |
| 指令解码全错位 | 2.x 的 32 位位域与 3.x 的 8 字节指令混用 | 先定版本，再按 `SQInstruction` 切分 |
| 常量表读出乱码 | 类型带标志位、字符串无 NUL | 用完整 `OT_` 值匹配，按长度读原始字节 |
| `CLOSURE` 后指令流错乱 | 捕获自由变量的伪指令被当普通指令 | 按 `_noutervalues` 跳过捕获指令 |
| 重编译后行为不同 | `sq` 版本或编译选项不一致 | 用目标同版本源码编译，或直接改字节码 |

验证要点：

- 解析出的八个计数与 `PART` 段数一致，指令区长度等于 `_ninstructions * 8`。
- 用同版本 `sq` 重编译后再反汇编，指令序列能与原件逐条对齐。
- 所有 `JMP`/`JZ`/`JCMP`/`PUSHTRAP` 的目标都落在 8 字节指令边界上。
- 解析出的字符串常量能在二进制 `strings` 里命中，说明对象解码正确。
- 动态断点命中的 `_ip` 落在静态反汇编的某个基本块内，确认加载的就是这份字节码。

## 进阶方向

- 写完整的 cnut 反编译器：从栈式指令恢复表达式、控制流与局部变量名。
- 建立 2.2 与 3.x 的 opcode 差异表，做版本自动识别与指令宽度自适应。
- 用 Unicorn 模拟 `SQInstruction` 执行，摆脱对宿主与平台的依赖。
- hook `sq_call` 做脚本 API trace，自动记录每次调用的函数名、参数与返回值。
- 恢复 strip 掉的 local/line 信息：用栈槽使用模式反推变量生命周期。
- 把脚本校验与 native 比较拼成一张混合调用图，定位跨层校验的中间值。
- 把 cnut 解析器接进 Binary Ninja 或 IDA，做成可交互的 Squirrel 反汇编视图。
- 归纳宿主自定义加密 loader 的通用特征：密钥派生、解密循环、编译调用的先后顺序。

## 参考来源

- Squirrel 3.2 官方参考手册（The Squirrel API、Bytecode Serialization 章节）
- Squirrel 源码仓库 albertodemichelis/squirrel（sqobject.h、sqopcodes.h、sqclosure.h、sqfuncproto.h）
- Squirrel 标准库手册（sqstd_loadfile、sqstd_dofile、writeclosuretofile）
- ReverseEngineering.wiki 的 Squirrel bytecode 格式条目（cnut 布局与对象编码）
- Valve Developer Community 的 VScript 文档（Source 引擎中的 Squirrel 集成）
- Squirrel 官方仓库的 `samples/` 与测试脚本（指令编码与序列化的对照样本）