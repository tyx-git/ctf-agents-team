---
title: CTF Reverse - macOS Mach-O 与 Swift/ObjC 逆向
categories: ["reverse"]
topics:
  - Mach-O
  - dyld
  - Objective-C runtime
  - Swift
  - arm64e
  - code signing
  - class-dump
  - fat binary
signals:
  - "Mach-O"
  - "0xfeedfacf"
  - "0xcafebabe"
  - "LC_SEGMENT_64"
  - "LC_MAIN"
  - "dyld"
  - "Objective-C"
  - "Swift"
  - "swift-demangle"
  - "codesign"
  - "fat binary"
  - "arm64e"
  - "__objc_classlist"
load_when: 附件是 Mach-O/universal binary 或 IPA 内的可执行文件，需要切 fat 架构、恢复 ObjC/Swift 符号、处理签名与 arm64e PAC，或在 Linux 上完成静态分析。
---

# CTF Reverse - macOS Mach-O 与 Swift/ObjC 逆向

> **适用版本**: macOS 10.15–15（Apple Silicon 与 Intel），Xcode 15–16 工具链，Ghidra 11.x，IDA 8.x–9.x，Hopper 4.x
> **最后更新**: 2026-11-29
> **覆盖**: Mach-O 头与 load command、fat binary、dyld 与 shared cache、ObjC 运行时元数据、Swift mangling/metadata/String 布局、arm64e 与 PAC、签名、Linux 侧分析
> **参考**: Apple dyld 源码、Mach-O 格式文档、class-dump/dsdump、swift-demangle、LIEF、jtool2

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [Mach-O 结构](#mach-o-结构)
  - [段与节速查](#段与节速查)
  - [dyld 与 shared cache](#dyld-与-shared-cache)
  - [Objective-C 运行时](#objective-c-运行时)
  - [Swift 逆向](#swift-逆向)
  - [arm64e 与 PAC](#arm64e-与-pac)
  - [工具矩阵与 Linux 路径](#工具矩阵与-linux-路径)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Mach-O 判型只看前 4 字节。CTF 常见三种形态：单架构 stripped 可执行文件、`cafebabe` universal binary、IPA 里 `Payload/*.app/` 的主二进制（常带 FairPlay 加密的 `__TEXT`）。

```bash
file ./chall && xxd -l 16 ./chall
lipo -info ./chall 2>/dev/null
otool -hv ./chall | head
nm -arch arm64 -m ./chall 2>/dev/null | head
codesign -dv --verbose=4 ./chall 2>&1 | head
```

| 观察点 | 命令 | 结论 |
|---|---|---|
| `cf fa ed fe` | `xxd -l 4` | 64 位小端 Mach-O（arm64/x86_64） |
| `ce fa ed fe` | `xxd -l 4` | 32 位小端（i386/armv7） |
| `ca fe ba be` | `xxd -l 4` | fat binary，头为大端 |
| `LC_MAIN` | `otool -l` | 现代入口，`entryoff` 为文件偏移 |
| `__swift5_*` 段 | `otool -l \| grep swift5` | Swift，先 demangle |
| `__objc_classlist` | `otool -l \| grep objc` | ObjC，可 class-dump |
| `cryptid=1` | `otool -l \| grep -A4 LC_ENCRYPTION` | App Store 加密，先脱壳 |

Triage 应产出一句判断，如“arm64e、Swift 5、符号全 stripped、无壳、ad-hoc 签名”，或“fat 含 x86_64+arm64，ObjC 主体，校验在 `-[Checker verify:]`”。判错架构会让后续所有偏移失效。

## 核心知识点

### Mach-O 结构

`mach_header_64` 固定 32 字节：`magic`(4)、`cputype`(4)、`cpusubtype`(4)、`filetype`(4)、`ncmds`(4)、`sizeofcmds`(4)、`flags`(4)、`reserved`(4)。`cputype` 中 `0x0100000c`=arm64、`0x01000007`=x86_64；`filetype` 2=EXECUTE、6=DYLIB、8=BUNDLE、0xc=FILESET；`flags` 的 `0x200000` 是 MH_PIE。之后是紧密排列的 load command，每条以 `cmd, cmdsize` 开头，按 `cmdsize` 步进：

| cmd | 值 | 用途 |
|---|---|---|
| `LC_SEGMENT_64` | 0x19 | 段+节描述，逆向主入口 |
| `LC_MAIN` | 0x80000028 | `entryoff` 相对 `__TEXT` 的文件偏移 |
| `LC_SYMTAB` / `LC_DYSYMTAB` | 0x2 / 0xb | 符号表、动态符号 |
| `LC_LOAD_DYLIB` | 0xc | 依赖库，校验常在自带 dylib |
| `LC_UUID` | 0x1b | 与 dSYM/崩溃日志对齐 |
| `LC_CODE_SIGNATURE` | 0x1d | 签名 blob 在 `__LINKEDIT` 的偏移 |
| `LC_ENCRYPTION_INFO_64` | 0x2c | `cryptid`/`cryptoff`/`cryptsize` |
| `LC_DYLD_CHAINED_FIXUPS` | 0x80000034 | 链式绑定，替代旧 dyld_info |

`segment_command_64` 为 72 字节：`cmd, cmdsize, segname[16], vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags`，随后 `nsects` 个 80 字节 `section_64`：`sectname[16], segname[16], addr, size, offset, align, ...`。收集 `(vmaddr, vmsize, fileoff)` 就得到地址换算表，这是所有静态脚本的第一步。`__TEXT` 通常 `fileoff=0`，因此 `entry_va = __TEXT.vmaddr + entryoff`。

Fat binary 头是**大端**：`magic=0xcafebabe, nfat_arch`，随后每项 20 字节 `cputype, cpusubtype, offset, size, align`（全大端，`cafebabf` 为 64 位变体）。切片的 `offset` 是相对文件起始的绝对偏移，切片内部仍按自身字节序解释。

### 段与节速查

| 段/节 | 内容 | 用途 |
|---|---|---|
| `__TEXT,__text` | 机器码 | 主分析区，r-x |
| `__TEXT,__cstring` | C 字符串 | flag 格式、提示语 |
| `__TEXT,__const` | 只读常量 | 密钥、S-box |
| `__TEXT,__objc_methname` | selector 名 | 交叉引用方法名 |
| `__TEXT,__objc_stubs` | `objc_msgSend$foo:` 桩 | 方法调用的静态锚点 |
| `__DATA,__objc_classlist` | class_t* 数组 | 类列表入口 |
| `__DATA,__objc_selrefs` | SEL 指针数组 | 调用了哪些 selector |
| `__DATA_CONST,__objc_classlist` | 只读类列表 | macOS 11+ 常见 |
| `__LINKEDIT` | 符号/签名/绑定信息 | r--，不执行 |

新版系统把 ObjC 元数据移进 `__DATA_CONST`，脚本按名字匹配时要同时接受两者，否则会“找不到类”。

### dyld 与 shared cache

启动流程：内核解析 Mach-O → 映射段 → 交给 dyld → 递归加载 `LC_LOAD_DYLIB` → rebase 内部指针 → bind 外部符号 → 跑初始化器（`+load`、`__attribute__((constructor))`、C++ 静态构造）→ 跳 `LC_MAIN`。三个推论：

1. constructor 与 `+load` 在 main 前执行，CTF 常把解密/反调试放这里。
2. 现代二进制用 `LC_DYLD_CHAINED_FIXUPS`，绑定编码在链式指针里，`dyld_info -fixups`（macOS 12+）比 `otool -l` 直观；老二进制看 `LC_DYLD_INFO_ONLY` 的 bind/rebase opcode。
3. `LC_MAIN` 缺失时只剩 `LC_UNIXTHREAD`，入口 PC 在线程状态里。

dyld shared cache 把系统库合并成一个大镜像，iOS 上 framework 只在 cache 里，磁盘上没有独立 dylib：

```bash
ls /System/Library/dyld/            # macOS 11+；旧版在 /System/Library/Caches/com.apple.dyld/
dyld_shared_cache_util -extract out/ dyld_shared_cache_arm64e
jtool2 -e UIKit dyld_shared_cache_arm64e
```

新版 cache 拆成 `.symbols`、`.dylddata` 等子文件，只拿主文件会缺符号。cache 的 slide 每次启动随机，但同一 boot 内所有进程共享，因此“泄漏一次、全机可用”是 macOS 利用的常见前提；CTF 依赖系统库时必须用同版本 cache 提取。

### Objective-C 运行时

方法调用在汇编里是 `objc_msgSend(receiver, selector, args...)`：arm64 下 x0=self、x1=_cmd、x2 起为参数。编译器常生成 `adrp x1, selref@PAGE; ldr x1, [x1, selref@PAGEOFF]; bl _objc_msgSend`，所以 `__objc_selrefs` 的交叉引用就是“谁调用了哪个方法”的地图；带 selector 桩的二进制还会出现 `_objc_msgSend$check:` 符号，`nm` 直接可见。

```c
struct objc_class {          // class_t
    uint64_t isa, superclass, cache, vtable, data;  // data 在 +0x20，低 3 位是 flag
};
struct class_ro_t {          // data & ~0x7
    uint32_t flags, instanceStart, instanceSize, reserved;          // +0x00..0x0c
    uint64_t ivarLayout, name, baseMethodList;                      // +0x10, +0x18, +0x20
    uint64_t baseProtocols, ivars, weakIvarLayout, baseProperties;  // +0x28..+0x40
};
```

`data & ~0x7` 才是 `class_ro_t*`。`method_list_t` 为 `uint32 entsizeAndFlags; uint32 count;` 后跟条目：老格式每个 `method_t` 是 3 个指针（24 字节）；macOS 10.15 起流行 relative method list，`entsizeAndFlags` 最高位 `0x80000000` 置位，条目变成 3 个 `int32`，分别相对**字段自身地址**指向 name/types/imp，步长 12 字节。只按 24 字节遍历会读到垃圾，这是手写脚本最常见的翻车点。

恢复顺序：`__objc_classlist` → `class_t` → `class_ro_t` → 类名/方法名 → `__objc_selrefs` 或 `objc_msgSend` 桩找调用点 → 进函数读校验。class-dump 能一次导出头文件，但对 Swift 类、relative method list、加密二进制经常失败；`dsdump` 覆盖更好，仍失败就回到手工链路。

### Swift 逆向

Swift 符号是 mangled 的，Darwin 上以 `_$s` 开头（Swift 5），老编译器是 `_T`/`_T0`。`$s` 后是长度前缀标识符：`4main` 是模块，`5check` 是函数名，尾部编码类型：

| 片段 | 含义 | 示例 |
|---|---|---|
| `C`/`V`/`O`/`P` | class/struct/enum/protocol | `$s4main3FooC` |
| `F` | function | `$s4main5checkyyF` = `main.check() -> ()` |
| `y` | 空元组 `()` | 同上 |
| `SS` | `Swift.String` | `$s4main3barySSF` |
| `Ma` | type metadata accessor | 恢复类型布局的入口 |

```bash
nm -arch arm64 -gU ./chall | xcrun swift-demangle
xcrun swift-demangle '$s4main5checkyyF'
```

Swift 元数据不在 ObjC classlist 里，而在 `__swift5_types`（类型描述符）、`__swift5_fieldmd`（字段名与偏移）、`__swift5_proto`（协议一致性）、`__swift5_reflstr`（反射字符串）、`__swift5_typeref`（类型引用）。这些节大量是 **int32 相对偏移**（相对字段自身），不是绝对指针；手算时 `field_addr + rel`，当指针解会全错。

- `String` 占 16 字节：`_countAndFlagsBits` 与 `_object`。≤15 个 UTF-8 字节走 small-string 内联，第 16 字节带标记位并编码长度（位域随版本有差异，静态读不准时用 lldb `po` 验证）；否则 `_object` 指向堆上 `_StringStorage`，字符在对象尾部。
- `Array<T>` 变量只有一个 8 字节指针，指向 `_ContiguousArrayStorage`；count/capacity 在堆对象头部（紧跟 metadata/refcount），元素内联在尾部。
- `async` 函数被改写成状态机 + 续体：常见 `swift_allocObject`、`swift_task_switch`、`swift_continuation_resume`，栈帧在堆上，CFG 被切成多段，别误判为混淆。
- CTF 校验常落到 `_stringCompare`、逐字节比较或 `elementsEqual`。先确认 `String` 常量是 small-string 内联还是堆对象，再决定从指令立即数还是运行时 dump 取明文。

### arm64e 与 PAC

arm64e 在 arm64 上加指针认证：指针高位存签名，使用前用相同 key/salt 验证。对静态分析的影响：

| 现象 | 含义 | 处理 |
|---|---|---|
| 序言 `pacibsp`、尾声 `autibsp; retab` | 标准 PAC 帧 | 忽略，不影响逻辑 |
| `pacia x0, x1` / `autia x0, x1` | 以 x1 为 salt 签名/验签 | 记 key，跟踪被签名指针 |
| `braa`/`blraa`/`ldraa` | 认证后跳转/加载 | 间接调用目标被隐藏 |
| `__AUTH` / `__AUTH_CONST` 段 | 存认证指针 | 内含 `__auth_got`、`__auth_ptr` |
| arm64e 链式绑定 | 指针带认证位 | 用 `dyld_info -fixups` 解 |

`__AUTH` 里的指针混了签名与 discriminator，不能直接当地址读。Ghidra 对 PAC 语义支持不完整（版本差异，未逐一验证），`pacia/autia` 常被当普通指令，间接调用目标为空。实用做法：把 `autia/autib` 后的 `braa/blraa` 当普通 `br/bl`，目标从上下文 `adrp+add` 或常量 load 推；必要时用 IDA 8.x/Hopper 4.x 加载，或按 arm64 反汇编再手工补。

### 工具矩阵与 Linux 路径

| 目的 | macOS 原生 | Linux/跨平台 |
|---|---|---|
| 头/段/节 | `otool -l`、`vtool -show-build` | `llvm-objdump --macho --private-headers`、`rabin2 -S` |
| 反汇编 | `otool -tvV`、Hopper、IDA | `llvm-objdump --macho -d`、Ghidra、IDA |
| 符号 | `nm -m`、`dyld_info -exports` | `llvm-nm --arch=arm64`、`rabin2 -s` |
| ObjC 头 | `class-dump`、`dsdump` | 自写脚本、`dsdump`（部分平台） |
| Swift demangle | `xcrun swift-demangle` | Swift 工具链的 `swift-demangle` |
| 签名/权限 | `codesign`、`spctl`、`csrutil` | LIEF、`ipsw macho info` |
| shared cache | `dyld_shared_cache_util`、`jtool2 -e` | `ipsw dyld extract` |
| 动态调试 | `lldb` | 无原生方案 |

Mach-O 不能在 Linux 执行，但静态分析完全可行：`llvm-objdump --macho` 读头/反汇编，`rabin2 -I -S -zz` 一次给出架构、段、字符串，`ipsw` 读签名与加密信息，Ghidra/IDA 在 Linux 加载 Mach-O 无障碍（处理器选 AARCH64）。需要执行校验函数时用 Unicorn 按 `vmaddr` 映射 `__TEXT` 后模拟，或把算法翻成 Python；`darling` 能跑部分程序但依赖多，CTF 不实用。动态调试是 macOS 专属：`lldb` 需要宿主 macOS（或 iOS 的 debugserver），Linux 的 lldb 不能附加 Mach-O 进程，方案里不要假设有 lldb。

## 攻击链与解题流程

### Step 1：定架构与切片

`file` + `xxd -l 4` 判魔数，`lipo -info` 看切片。fat 先 `lipo -thin arm64 -output chall.arm64`，后续偏移以切片为单位。`cryptid=1` 时先脱壳，否则反汇编出来是密文。

### Step 2：读头与入口

`otool -l` 找 `LC_MAIN` 的 `entryoff` 与 `__TEXT.vmaddr` 算入口；老二进制找 `LC_UNIXTHREAD` 的 `__pc`。记录 `LC_LOAD_DYLIB`，校验常在题目自带 dylib 里。

### Step 3：判语言与恢复符号

`strings` 找 `Swift`/`objc`/`_$s`/`_T0`，`nm` 看 `_$s` 或 `-[Class sel]`。ObjC 走 class-dump/dsdump，Swift 走 `swift-demangle` + `__swift5_*`，都失败就按字符串交叉引用定位。

### Step 4：找校验函数

从 "Correct"、"Wrong"、"flag{" 反查 `__cstring` 交叉引用；ObjC 从 `__objc_selrefs` 找 `check:`/`verify:`；Swift 从 demangle 后的 `check`/`validate` 入手。注意 constructor 可能先做反调试（macOS 经典 `ptrace(PT_DENY_ATTACH)`、`sysctl` 查 `P_TRACED`）。

### Step 5：还原算法

ObjC 方法读 ivar 偏移（`class_ro_t.ivarLayout` 或 fieldmd）；Swift 读 `__swift5_fieldmd` 的字段偏移与类型。字符串比较注意 small-string 内联，数组注意“单指针 + 头部 count”。加密常量多在 `__TEXT,__const`，按 xref 取。

### Step 6：写脚本并验证

把比较逻辑翻成 Python（异或、查表、CRC、模运算）；`isEqualToString:` 整串比较无法逐字节爆破时改用 z3。用期望输入跑原程序或 Unicorn 模拟校验函数；有反调试先 patch 分支，或注入 `DYLD_INSERT_LIBRARIES` 覆盖检测函数。

## 常见变体与绕过

- **fat 架构差异**：两个切片逻辑可能不同（x86_64 是诱饵），必须都看或确认远端架构。
- **strip 后无符号**：ObjC 仍可靠 classlist 恢复；纯 Swift 靠 `__swift5_*` 与字符串；纯 C 只能靠 xref。
- **ObjC 动态调用**：`NSClassFromString`、`performSelector`、变量 selector 让静态 xref 断链，需动态断 `objc_msgSend` 过滤。
- **App Store 加密**：`__TEXT` 加密段运行时才解密，CTF 附件一般已脱壳，遇到先处理。
- **PT_DENY_ATTACH**：`ptrace(31,0,0,0)` 阻止附加；patch 调用或 hook `ptrace` 返回 0。
- **P_TRACED 检测**：读 `kinfo_proc.kp_proc.p_flag & 0x800`；patch 分支或 hook `sysctl`。
- **dylib 形式校验**：主程序只做 UI，逻辑在 `Frameworks/*.dylib`，先 `otool -L` 找依赖再逐个分析。

## 工具与脚本模板

```bash
file chall && xxd -l 16 chall && lipo -info chall
lipo -thin arm64 -output chall.arm64 chall
otool -l chall.arm64 | grep -A4 -E "LC_MAIN|LC_SEGMENT_64|LC_ENCRYPTION"
nm -arch arm64 -gU chall.arm64 | xcrun swift-demangle | grep -iE "check|flag|verify"
class-dump -H -o headers chall.arm64 2>/dev/null
codesign -d --entitlements :- chall.arm64 2>/dev/null
```

```python
# 段表 + vmaddr→fileoff + ObjC 类名/方法名（64 位单架构）
import struct
d = open('chall.arm64', 'rb').read()
segs, sects, off = [], [], 32
for _ in range(struct.unpack_from('<I', d, 16)[0]):
    cmd, size = struct.unpack_from('<II', d, off)
    if cmd == 0x19:
        segs.append(struct.unpack_from('<QQQ', d, off + 24))      # vmaddr,vmsize,fileoff
        for i in range(struct.unpack_from('<I', d, off + 64)[0]):  # nsects
            s = off + 72 + i * 80
            sects.append((d[s:s+16].rstrip(b'\0').decode(), *struct.unpack_from('<QQI', d, s + 32)))
    off += size
def foff(a):
    for vm, vs, fo in segs:
        if vm <= a < vm + vs: return fo + a - vm
    raise KeyError(hex(a))
def q(a): return struct.unpack_from('<Q', d, foff(a))[0]
def cs(a):
    o = foff(a); return d[o:d.index(b'\0', o)].decode('utf-8', 'replace')
cl = next(s for s in sects if s[0] == '__objc_classlist')
for i in range(cl[2] // 8):
    ro = q(q(cl[1] + i * 8) + 0x20) & ~0x7
    print(cs(q(ro + 0x18)))
    ml = q(ro + 0x20)
    if not ml: continue
    ef, cnt = struct.unpack_from('<II', d, foff(ml))
    rel, step = bool(ef & 0x80000000), 12 if ef & 0x80000000 else 24
    for j in range(cnt):
        e = foff(ml) + 8 + j * step
        sel = cs(ml + 8 + j * step + struct.unpack_from('<i', d, e)[0]) if rel else cs(q(ml + 8 + j * step))
        print('   ', sel)
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `otool` 报 not a Mach-O | fat 头未切/字节序错 | 先 `lipo -thin` 或加 `-arch` |
| 类名全乱码 | `data` 未 `& ~0x7` | 去掉低 3 位 flag |
| 方法名每 12 字节错位 | relative method list | 按最高位判断，步长 12 |
| `class-dump` 空输出 | Swift-only/加密 `__TEXT` | 改用 `__swift5_*` 或先解密 |
| metadata 地址全错 | 相对偏移当绝对指针 | `field_addr + int32` |
| 字符串读不到 | small-string 内联 | 看指令立即数，不在 `__cstring` |
| 一附加就退出 | `PT_DENY_ATTACH`/`P_TRACED` | patch 或 hook `ptrace`/`sysctl` |
| 找不到 main | 只有 `LC_UNIXTHREAD` | 读线程状态里的 PC |

验证标准：恢复的类名/方法名与行为一致；脚本算出的输入能让原程序输出成功；地址换算在 `__TEXT` 与 `__DATA` 各验一个已知符号。

## 进阶方向

- relative method list 与 chained fixups 的完整解析（含 `__auth_got`）。
- arm64e PAC 的 key/discriminator 静态推导。
- 用 Unicorn 直接执行 Mach-O 校验函数，替代 lldb。

## 参考来源

- [Apple dyld 开源实现](https://github.com/apple-oss-distributions/dyld) — 访问于 2026-11-29
- [Mach-O universal/fat binary 解析](https://www.symbolcrash.com/2019/02/26/mach-o-universal-fat-binaries/) — 访问于 2026-11-29
- [class-dump](https://github.com/nygard/class-dump) — 访问于 2026-11-29
- [dsdump（ObjC/Swift 元数据导出）](https://github.com/DerekSelander/dsdump) — 访问于 2026-11-29
- [Swift 名称修饰规范](https://github.com/swiftlang/swift/blob/main/docs/ABI/Mangling.rst) — 访问于 2026-11-29
- [LIEF](https://lief.re/) — 访问于 2026-11-29
- [jtool2](https://newosxbook.com/tools/jtool2.html) — 访问于 2026-11-29
- [iOS dyld 与 shared cache](https://tin-z.github.io/ios-exploit-starterpack/en/dyld-linking/) — 访问于 2026-11-29
