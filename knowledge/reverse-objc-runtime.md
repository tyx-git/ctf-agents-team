---
title: "CTF Reverse - Objective-C 运行时：msgSend、类结构与 Block"
categories: ["reverse"]
topics:
  - "objc_msgSend 与方法查找"
  - "类/元类与 method_list"
  - "Block 与 IMP 调用"
  - "剥离符号后的恢复"
signals:
  - "Mach-O 里有 `__objc_classlist`/`__objc_methname` 段"
  - "符号名形如 `-[Class sel:]`"
  - "大量 `objc_msgSend` 调用与 selector 字符串"
  - "题面是 iOS/macOS App 或 dylib"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Objective-C 运行时：msgSend、类结构与 Block

> **适用版本**：objc4-750 至 objc4-918（macOS 10.14–15 / iOS 12–18）的 64 位 ABI；x86_64 与 arm64/arm64e 的寄存器差异在正文标注，结构体偏移需按题实测
> **最后更新**：2026-12-10
> **覆盖**：ObjC 静态结构、动态派发在反汇编里怎么读、剥离符号后怎么重建类图
> **参考**：Apple 运行时文档、objc4 源码、Clang ObjC 文档、class-dump、Frida

**与既有文章的分工**：`reverse-macos-macho.md` 讲 Mach-O 的段/加载命令与符号表结构，`reverse-frida-hooking.md` 讲 Frida 通用插桩、反调试对抗与脚本工程化；本文只讲 ObjC 元数据与派发机制本身，读段表、跑 hook 框架的细节请回看那两篇。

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

**信号一：Mach-O 段名带 objc 前缀** 用 `otool -l` 或 LIEF 列段，只要出现 `__objc_classlist`、`__objc_methname`、`__objc_selrefs`、`__objc_const` 中的任意两个，就能判定是 ObjC 程序而不是纯 C/C++。`__objc_classlist` 存在意味着类信息可静态枚举，甚至不需要符号表。

**信号二：符号名是括号形式** `nm`、`strings` 或 dyld 导出表里出现 `-[ClassName selector:]`、`+[ClassName selector]` 这种形态，是 ObjC 方法的 canonical name（类名、实例/类方法、选择子、类型编码由冒号数量和分段数体现）。这类符号在 strip 之后通常消失，但 selector 字符串与元数据还在。

**信号三：反汇编里 objc_msgSend 密度高** IDA/Ghidra 的交叉引用里 `_objc_msgSend` 往往是调用次数最多的外部符号之一，且调用点前面紧跟一条从常量池取 `rsi`/`x1` 的指令。这种"先取选择子再统一跳派发"的模式是 ObjC 的标志，Java/Swift 动态派的形态与之不同。

**信号四：题面是 App 或 dylib** 题目给的是 `.app` 目录、`.dylib`、`.framework` 或 iOS 砸壳后的二进制，且体积不大、逻辑集中在少数几个类里。CTF 里这类题通常把校验逻辑写成某个类的类方法，flag 以常量数组或字符串形式留在 `__TEXT` 里。

**信号五：strings 里出现选择子碎片** `strings` 结果里有一批没有空格、以冒号结尾或成对出现的短标识符（`check:`、`initWithCString:`、`setValue:forKey:`），且彼此地址连续。这说明命中了 `__objc_methname` 串池，即使符号被剥也能靠它恢复方法名。

Triage 决策（按序命中即停）：

1. 有 `__objc_classlist` → 走静态路径，先枚举类与 `baseMethods`，不急着跑动态。
2. 只有 `__objc_methname`/`__objc_selrefs` 而类表被抹 → 走引用重建路径，从 selref 反推调用点。
3. 类是 Swift 的 `_TtC` 前缀或符号以 `_$s` 开头 → 先 demangle，再按 Swift 元数据段处理。
4. 元数据被加密或运行时才解 → 直接上 Frida，在 `objc_msgSend` 层打日志。
5. 以上都不成立但仍怀疑 ObjC → 查 `libobjc` 依赖与 `LC_LOAD_DYLIB`，再回退到通用逆向流程。

## 核心知识点

### 1. objc_msgSend：寄存器约定决定怎么反查方法名

x86_64 下 `objc_msgSend` 的第一参 `rdi` 是接收者 `self`、第二参 `rsi` 是 `_cmd`，业务参数从 `rdx`/`rcx`/`r8`/`r9` 依次排；arm64 换成 `x0`/`x1`，业务参数从 `x2` 到 `x7`，更多参数走栈。`_cmd` 不是字符串指针而是 `SEL`，它指向 `__objc_methname` 里的 C 串。

反查三步：先定位 `call _objc_msgSend`；再向上找给 `rsi`/`x1` 赋值的那条 `mov`/`ldr`，其源操作数是 `__objc_selrefs` 段中的一个槽位；最后把槽位内容再解引用一次，落到 `__objc_methname`，读出的 C 串就是 selector 名。

```asm
; x86_64 典型调用点
mov  rsi, qword ptr [rip + 0x2a1f]   ; 槽位在 __objc_selrefs
mov  rdi, rbx                        ; self
mov  rdx, [rbp - 0x18]               ; arg1
call _objc_msgSend
; arm64
ldr  x1, [x8, #0x8]                  ; _cmd
ldr  x0, [x8]                        ; self
bl   _objc_msgSend
```

失败分支：若 `rsi` 来自栈或寄存器传递而非常量池，说明是 `performSelector:` 之类的高阶派发，需回到调用者的参数构造处继续向上追。

### 2. 类与元类：isa 决定 + 方法在哪

`objc_class` 在 64 位下是 32 字节，前四个字段固定：`isa`(0x00)、`superclass`(0x08)、`cache`(0x10，16 字节)、`bits`(0x20)。`isa` 指向元类，元类承载 `+` 方法，所以"类方法在哪个 method_list"的答案永远是"先跳一次 isa 再看 baseMethods"。

`bits` 是带标志位的指针，必须与 `FAST_DATA_MASK`（0x00007ffffffffff8）相与才是结构体地址。objc4-756 之后 `bits` 可能指向堆上的 `class_rw_t`，只有尚未 realize 的类才直接指到 `__objc_const` 里的 `class_ro_t`；掩码后地址落在非法区就说明该类已被运行时实例化，静态读不到。

```c
struct objc_class {              // 64 位偏移
    Class isa;                   // 0x00 -> 元类，+ 方法在这里
    Class superclass;            // 0x08
    cache_t cache;               // 0x10，16 字节
    uintptr_t bits;              // 0x20 & 0x00007ffffffffff8
};
struct class_ro_t {              // bits 掩码后的目标
    uint32_t flags;              // 0x00
    const char *name;            // 0x18
    method_list_t *baseMethods;  // 0x20
};
```

失败分支：`otool -ov` 的字段名与 `class_ro_t` 同名可逐项对照，但它只打印 `__objc_classlist` 里的条目，类方法不在其中；若输出里看不到 `+` 方法，不要以为没有，沿 `isa` 再看一层。

### 3. method_list：三元组与相对偏移

`method_t` 是 `name`/`types`/`imp` 三元组，64 位绝对列表每项 24 字节。较新编译器（iOS 15 / macOS 12 起）默认发相对方法列表：每项 12 字节，三个有符号 32 位偏移，列表头 `entsizeAndFlags` 的 bit31 置位即表示"相对"。

最易误读的是基准：`nameOffset` 相对 `nameOffset` 字段自身的地址，`impOffset` 相对 `impOffset` 自身，而不是相对列表基址；`impOffset` 允许为负，指向列表前方的 thunk。按"相对列表基址"算会整体错位一个项宽，是这类题最常见的翻车点。

`types` 是 type encoding：`v24@0:8@16` 读作"返回 void、栈帧 24 字节、偏移 0 是对象 self、偏移 8 是 SEL、偏移 16 是第一个对象参数"。常用码：`@` 对象、`:` 选择子、`v` void、`q` long long、`B` bool、`^` 指针、`{` 结构体、`?` 未知。

```c
struct method_t {                  // 绝对列表，64 位每项 24 字节
    const char *name; const char *types; IMP imp;
};
struct relative_method_t {         // 相对列表，每项 12 字节
    int32_t nameOffset, typesOffset, impOffset;  // 相对"字段自身"
};
// entsizeAndFlags: 低 16 位 entsize，bit31=1 表示相对列表
// types 例 v24@0:8@16：返回 void，帧 24，self@0，_cmd@8，arg1@16
```

失败分支：若解析出的 `name` 不是合法 C 串，先确认 bit31，再确认是否把 `entsizeAndFlags` 的低 16 位当成了项数——它只是每项字节数，项数要另算。

### 4. Block：invoke 才是真实入口

`Block_layout` 五段：`isa`、`flags`、`reserved`、`invoke`、`descriptor`。`isa` 区分栈/堆/全局块（`_NSConcreteStackBlock`、`_NSConcreteMallocBlock`、`_NSConcreteGlobalBlock`）；`flags` 的 bit25 表示带 copy/dispose，bit28 表示全局块，bit30 表示带签名。

`invoke` 就是真实代码入口，签名是 `void (*)(void *block, ...)`：第一个参数固定是 block 本身，其后才是业务参数。反汇编里看到 `invoke(block, a, b)` 时，要从第二个参数开始对应用户代码的形参，否则整体错一位。

捕获变量紧跟在 `descriptor` 之后。`__block` 修饰的变量不做内联，而是变成一个 forwarding 结构：栈上副本的 `forwarding` 指向堆副本，堆副本的 `forwarding` 指向自己，读写都经这次二次跳转。

```c
struct Block_layout {
    void *isa;                  // 0x00 _NSConcreteStackBlock 等
    int32_t flags;              // 0x08 bit25 copy/dispose，bit28 global
    int32_t reserved;           // 0x0c
    void (*invoke)(void *, ...);         // 0x10 真实入口，第 1 参是 block
    struct Block_descriptor *descriptor; // 0x18 size / copy / dispose
};
struct __block_byref_x { void *isa; struct __block_byref_x *forwarding; };
```

失败分支：若 `invoke` 指向 `___copy_helper_block_` 之类的辅助函数，说明看错了字段偏移（典型是把 32 位布局套到 64 位），按 0x10 重新取。

### 5. 剥离后的恢复：残存元数据 + mangling

strip 不会删 ObjC 元数据：`__objc_classlist`、`__objc_methname`、`__objc_methtype`、`__objc_classname` 仍在。`class-dump` 失效通常不是元数据没了，而是相对方法列表、chained fixups 或 arm64e 认证指针这几类新格式不在它的支持范围内。

重建路线：遍历 `__objc_classlist` 每一项 → 掩码取 `class_ro_t` → 读 `name` 得类名 → 读 `baseMethods` 得选择子名与 IMP 地址 → 再沿 `superclass` 串成继承图。选择子串池是一片以 `\0` 分隔的 C 串，按谁引用谁来分配归属即可，不依赖符号。

Swift 混编要多一层：纯 Swift 符号是 `_$s` 开头的 mangling，长度前缀编码标识符，`$s18ModuleName10TypeNameC` 里 `18` 表示紧随的 18 字节模块名；ObjC 可见的 Swift 类还会以 `_TtC` 前缀出现在 `__objc_classlist` 中，真实类名在 `__swift5_types` 等段。

```bash
otool -l App | grep -A4 __objc_methname      # 找到选择子字符串池
otool -ov App > app.ov                       # 类/方法/ivar 全量转储
otool -s __TEXT __objc_methname App          # 十六进制看串池
nm -m App | grep 'objc_methtype' | wc -l     # 有无元数据
xcrun swift-demangle '_$s18ModuleName10TypeNameC4loadyyF'
# 无符号时的重建顺序: classlist -> bits -> ro.name -> ro.baseMethods
```

失败分支：若 `classlist` 为空但 `methname` 有内容，说明类表被裁掉或只在运行时构造，改从 selref 的引用点反推，或直接上动态 dump。

### 6. CTF 套路：从字符串到校验函数

校验逻辑常写成类方法 `+[Checker check:]`：调用点是 `objc_msgSend`，`self` 来自 `&OBJC_CLASS___Checker`（或 `[Checker class]` 的返回值），`_cmd` 是 `check:` 的 selref。定位到这对寄存器来源，就等于定位到了校验器。

三步流程：① 在 `__objc_methname` 里找 `check:` 或校验提示串，取其 xref；② 顺着 xref 找到 `__objc_selrefs` 槽位，再找读该槽位的调用点；③ 该调用点的 `rdi`/`x0` 若指向类对象，就跳到对应 `+check:` 的 IMP，跟常量与比较。flag 多半是逐字节运算后与 `__TEXT` 里的数组比对，把常量 dump 出来反推即可。

```javascript
const c = ObjC.classes.Checker;
Interceptor.attach(c['+ check:'].implementation, {
  onEnter(a) { console.log('arg=', new ObjC.Object(a[2]).toString()); },
  onLeave(r) { console.log('ret=', r.toInt32()); }
});
ObjC.enumerateLoadedClassesSync().forEach(n => {   // 类名被抹时扫全部
  const m = ObjC.classes[n] && ObjC.classes[n]['+ check:'];
  if (m) console.log(n, m.implementation);
});
```

失败分支：hook 不到说明方法被内联优化或换成了 C 函数（`+check:` 里直接调静态函数），此时改为在 `objc_msgSend` 上按选择子过滤，或直接对 IMP 地址下断。

## 攻击链与解题流程

### Step 1：判定目标类型与元数据完整度

**目的**：确认是 ObjC 程序，并判断静态路径能不能走通（有无类表、有无符号）。
**命令**：`otool -l Target | grep -E '__objc_(classlist|methname|selrefs|const)'` 配合 `nm -m Target | head`。
**失败分支**：段名一个都不出现时先看是否加壳/加密，或是否为 Swift 主导；用 `strings -a Target | grep -c ':'` 估计选择子规模。

### Step 2：抽取类名、选择子与类型串

**目的**：在没有符号的情况下得到一份可读的方法清单，作为后续定位的索引。
**命令**：`otool -ov Target > target.ov`，再 `grep -E '^\s+name ' target.ov | sort -u`。
**失败分支**：`otool` 报格式不支持时改用 LIEF 手写解析，或 `class-dump --arch arm64` 指定架构重试。

### Step 3：在调用点还原方法名

**目的**：把满屏的 `objc_msgSend` 变成 `[obj method:arg]` 形式，恢复可读控制流。
**命令**：IDA 里对 `objc_msgSend` 批量下 xref，脚本按 `mov rsi, [rip+X]` 取槽位再解引用读串。
**失败分支**：遇到 `performSelector:` 或 selector 由变量拼出时，转 Step 5 用 Frida 打印实际参数。

### Step 4：跟到校验逻辑与常量

**目的**：从校验方法内部找到输入处理链、比较点与常量数组，确定逆推方式。
**命令**：在 IMP 内找 `memcmp`/逐字节循环/`CC_` 加密调用，交叉引用到 `__TEXT` 的常量块后 dump。
**失败分支**：逻辑被拆到多个类或 Block 里时，先按 `invoke` 回调把 Block 边界画出来再串。

### Step 5：动态验证与还原

**目的**：验证静态推断，直接拿到运行时输入输出对应关系。
**命令**：`frida -U -f <bundleid> -l hook.js --no-pause`，在 `+[Checker check:]` 的 onEnter/onLeave 打参数与返回值。
**失败分支**：被反调试拦住时先过检测（参见 `reverse-frida-hooking.md`），或改用 LLDB 在 IMP 地址下断。

## 常见变体与绕过

- arm64e 上 IMP 带指针认证（PAC），`imp` 字段需先 `ptrauth_strip` 才能当地址用，直接跳会崩。
- 相对方法列表在 iOS 15+ 成为默认，遇到 `entsize=12` 且 bit31 置位就按有符号相对偏移解，不要套 24 字节布局。
- 新版 Mach-O 用 chained fixups，`bits` 与 `imp` 在文件里是编码过的链式指针，需按 `dyld_chained_fixups` 格式解码后才是虚拟地址。
- ObjC 混淆器会把选择子拆成多段运行时拼接，静态看不到完整串，改为在 `sel_registerName` 上下断观察。
- Swift 与 ObjC 混编时同一功能可能有两个入口（`_TtC` 类与 `$s` 符号），只跟一个会漏掉真正的校验分支。
- 静态链接 libobjc 或做了 ObjC 裁剪的样本可能只剩 `__objc_methname`，此时以字符串引用关系为主、类结构为辅。

## 工具与脚本模板

第一段：静态元数据速查，确认段布局与选择子规模，输出可直接喂给后续脚本。

    T=./Target
    otool -l "$T" | grep -E 'segname|sectname' | grep -A1 objc
    otool -ov "$T" | grep -E 'name 0x|types 0x|imp 0x' | head -50
    strings -a -t x "$T" | grep -E '[0-9a-f]+ (check|verify|flag)'

第二段：解析 `class_ro_t` 与 `baseMethods`，同时兼容绝对/相对两种方法列表。`buf` 是整份二进制的字节串，`ml_off` 是方法列表的文件偏移，`image_base` 是镜像 VM 基址（如 0x100000000），用来把绝对虚拟地址折成文件偏移。

    import struct
    def read_cstr(buf, off):
        end = buf.index(b"\x00", off)
        return buf[off:end].decode("utf-8", "replace")
    # 列表头是 uint32 entsizeAndFlags + uint32 count，方法项从 +8 开始
    def methods(buf, ml_off, image_base):
        entsize_flags = struct.unpack_from("<I", buf, ml_off)[0]
        count = struct.unpack_from("<I", buf, ml_off + 4)[0]
        entsize, rel = entsize_flags & 0xFFFF, bool(entsize_flags & 0x80000000)
        for i in range(count):
            p = ml_off + 8 + i * entsize
            if rel:
                dn, dt, di = struct.unpack_from("<iii", buf, p)
                yield read_cstr(buf, p + dn), p + dt, p + di
            else:
                n, t, imp = struct.unpack_from("<QQQ", buf, p)
                yield read_cstr(buf, n - image_base), t - image_base, imp - image_base

第三段：Frida 侧按选择子过滤所有派发，适合类名/方法名被抹掉的样本；把 `check:` 换成目标选择子即可。

    Interceptor.attach(Module.findExportByName(null, 'objc_msgSend'), {
      onEnter(a) {
        const name = a[1].readUtf8String();          // SEL 本身就是 C 串指针
        if (name === 'check:') console.log('hit', new ObjC.Object(a[0]).$className, a[2]);
      }
    });

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 selref 槽位地址当成 SEL 字符串 | 读出来的"方法名"是乱码或指向别的段 | 槽位里存的是指针，要再解引用一次才到 `__objc_methname` |
| 把 `bits` 直接当地址解引用 | `name` 字段读到空或崩溃 | 先与 `0x00007ffffffffff8` 相与，再判断是否落在 `__objc_const` |
| 相对方法列表按列表基址算偏移 | 整张表错位一个项宽，方法名全串行 | 每个 offset 相对该字段自身地址，且有符号 |
| 在 `__objc_classlist` 里找类方法 | `+[X check:]` 明明存在却枚举不到 | 类方法在元类，沿 `isa` 跳一层再看 `baseMethods` |
| 把 Block 的 `invoke` 当普通函数调用 | 参数整体错位一位，比较结果永远不对 | `invoke` 第 1 参固定是 block 自身 |
| class-dump 输出为空就判定无 ObjC | 直接放弃或误判成 C++ | 先查 `__objc_methname` 与 `__objc_selrefs`，再换 LIEF/自写解析 |

## 进阶方向

- 研究 objc4 源码里 `lookUpImpOrForward` 的缓存未命中路径，理解为什么 `cache_t` 命中率会改变断点策略。
- 跟进 arm64e 的指针认证在 IMP、`isa`、`superclass` 上的具体签名方式，写一个自动 strip 的 IDA 脚本。
- 学习 `__objc_const` 中 `ivar_list_t`/`property_list_t` 的布局，把类图恢复成带字段与属性的完整头文件。
- 研究 Swift 的 `__swift5_*` 段与 `swift_demangle` 运行时 API，处理"ObjC 壳 + Swift 核"的混合样本。
- 分析 Block 在 `-fblocks` 与 ARC 下的 copy/dispose 调用约定，用于还原异步回调里的校验流程。

## 参考来源

1. Apple Developer Documentation — Objective-C Runtime，https://developer.apple.com/documentation/objectivec ，访问于 2026-12-10
2. apple-oss-distributions/objc4 源码仓库，https://github.com/apple-oss-distributions/objc4 ，访问于 2026-12-10
3. LLVM/Clang 官方文档（ObjC ABI、ARC 与 type encoding 规范入口），https://clang.llvm.org/docs/ ，访问于 2026-12-10
4. class-dump 项目主页，https://github.com/nygard/class-dump ，访问于 2026-12-10
5. Frida 官方网站（动态插桩与 ObjC API 文档入口），https://frida.re/ ，访问于 2026-12-10
6. swiftlang/swift 仓库（mangling 与 demangler 实现），https://github.com/swiftlang/swift ，访问于 2026-12-10
