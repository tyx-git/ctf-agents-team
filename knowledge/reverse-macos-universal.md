---
title: "CTF Reverse - macOS Universal 二进制与 dyld 缓存"
categories: ["reverse"]
topics:
  - "fat/universal 头解析与 lipo 拆片"
  - "Mach-O 加载命令与段/节布局"
  - "dyld shared cache 结构与镜像提取"
  - "@rpath、LC_LOAD_DYLIB 与 dylib 注入面"
  - "代码签名、entitlements 与 arm64e PAC"
  - "Objective-C 运行时元数据与 Swift 段定位"
signals:
  - "文件头 magic 为 cafebabe 且首字段 nfat_arch 在 1–8 之间"
  - "lipo -info 输出 x86_64 arm64 双架构"
  - "Mach-O load command 含 LC_LOAD_DYLIB 指向 @rpath/ 或 @executable_path/"
  - "出现 dyld_v1 开头的 16 字节 magic 或 dyld_shared_cache_* 文件名"
  - "段列表含 __objc_classlist/__objc_methname/__swift5_types"
  - "codesign -d 输出 adhoc 或 entitlements 含 disable-library-validation"
  - "反汇编出现 pacibsp/autibsp/braa 等 arm64e 指令"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - macOS Universal 二进制与 dyld 缓存

> **适用版本**：macOS 10.15–15.x、iOS 13–18 的 Mach-O（含 chained fixups、arm64e）；dyld 852 起的 `dyld_info` 与统一缓存布局
> **最后更新**：2026-12-13
> **覆盖**：fat 头拆片、Mach-O 加载命令、dyld 共享缓存提取、dylib 注入、签名与 PAC、ObjC/Swift 元数据
> **参考**：Apple dyld 源码、osx-abi-macho-file-format-reference、Apple 代码签名与 entitlements 文档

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

macOS 题的第一个岔路是「单架构 Mach-O」还是「fat 容器」，第二个岔路是「题目逻辑在可执行文件里」还是「在共享缓存里的系统库中」。前两个判断做错，后面所有工具的参数都是错的。

**判据（看到 X 说明 Y）**

- 文件头前 4 字节是 `ca fe ba be`，紧接着的 `nfat_arch` 是小整数（1–8），说明是 fat/universal Mach-O，不是 Java class（class 文件该位置是版本号 0x0000003x）。
- 前 4 字节是 `cf fa ed fe`（小端 `feedfacf`），说明是单架构 64 位 Mach-O；`ce fa ed fe` 则是 32 位。
- `lipo -info` 输出两个架构（常见 `x86_64 arm64` 或 `arm64 arm64e`），说明必须分别分析每一片的逻辑，两片行为可能不同。
- `otool -l` 里出现 `LC_LOAD_DYLIB` 且名字带 `@rpath/`、`@executable_path/`、`@loader_path/`，说明库查找依赖运行时路径变量，静态里看不到真实绝对路径。
- `LC_RPATH` 出现相对路径（如 `@executable_path/../Frameworks`），说明存在 dylib 劫持/注入的分析面。
- `otool -L` 列出的某个 dylib 在系统里不存在，说明程序依赖已被卸载的三方库，运行时必然失败，题目可能靠它做反调试。
- 段名出现 `__objc_classlist`、`__objc_methname`、`__objc_selrefs`，说明是 Objective-C 程序，业务方法名可直接从元数据还原，不必读汇编。
- 段名出现 `__swift5_types`、`__swift5_proto`、`__swift5_fieldmd`，说明是 Swift 程序，方法名是 mangled 符号，需要 demangle（详见 Swift demangle 篇）。
- `codesign -dvvv` 输出 `Signature=adhoc`，说明二进制被改签名或本身就是本地构建，patch 后必须重新 ad-hoc 签名才能运行。
- `codesign -d --entitlements -` 出现 `com.apple.security.cs.disable-library-validation`，说明该进程允许加载不同 Team ID 的 dylib，是注入的明确入口。
- 文件只有几十 KB 且大量符号是 `dyld_stub_binder`，说明真正逻辑在系统库，需要从共享缓存里取镜像。
- 出现 `__TEXT,__stubs` 与 `__DATA_CONST,__got` 成对且地址落在共享缓存范围，说明该二进制用了 chained fixups，指针是编码过的，不能直接当地址读。

**决策（看到 X → 下一步）**

- 是 fat → 先 `lipo -thin` 拆出与目标运行环境一致的架构（CTF 常见 arm64），再开始分析；不要直接在 fat 上跑反编译器。
- 是单架构 arm64e（cpusubtype 2）→ 先确认 PAC 指令密度，静态分析照常，但动态 hook 前要 patch 掉 `pacibsp/autibsp` 或使用支持 PAC 的 Frida。
- 有 `LC_CODE_SIGNATURE` 且计划 patch → 先 `codesign -d --entitlements :-` 存档 entitlements，patch 后 `codesign -f -s - --entitlements` 重签，否则内核拒绝执行。
- 只有 dylib 没有主程序 → 用 `otool -L` 反推它依赖的框架，再找调用方；必要时写一个最小 C 宿主 `dlopen` 它。
- 逻辑疑似在系统库里 → 从 `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/`（macOS 13+）或 `/System/Library/dyld/` 取缓存，用 `ipsw dyld extract` 或 `dyld_shared_cache_util -extract` 提镜像。
- 出现 ObjC 类名但方法体为空 → 可能是 `objc_msgSend` 动态派发，需要在 `__objc_methname` 找 selector 再追 `__objc_const` 的方法列表。
- 程序在 Linux 上无法运行 → 不要尝试 `qemu-user`（不支持 Mach-O），转纯静态 + LIEF 解析，或找一台 macOS/CI runner。

**补测清单（按序执行，命中即止）**

1. `file` 与 `xxd -l 32` 看 magic，区分 fat / 64 位 / 32 位 / Java class 误判。
2. `lipo -info` 列出架构；`lipo -thin <arch> -output slice.bin` 拆片。
3. `otool -hv` 看 filetype、flags（`MH_PIE`、`MH_TWOLEVEL`）与 ncmds。
4. `otool -l` 过滤 `LC_LOAD_DYLIB|LC_RPATH|LC_MAIN|LC_CODE_SIGNATURE|LC_ENCRYPTION_INFO`。
5. `otool -L` 列依赖；`nm -m` 或 `nm -u` 看导入符号，判断逻辑是否外置。
6. `codesign -dvvv --entitlements :- 目标` 存档签名信息与权限。
7. `strings -a` 抓 `flag`、`correct`、`wrong`、`%s` 等提示，ObjC 程序额外抓 selector。
8. 若依赖系统库，确认缓存文件存在并提取对应镜像后再决定是否深入。

## 核心知识点

### fat 头与 lipo 拆片

- `fat_header` 为 `{ uint32 magic; uint32 nfat_arch; }`，**大端**存储；`fat_arch` 为 `{ cputype, cpusubtype, offset, size, align }` 各 4 字节，同样大端。
- 64 位 fat 用 `FAT_MAGIC_64 = 0xcafebabf`，条目变成 `fat_arch_64`（offset/size 为 8 字节）。
- `cputype`：`CPU_TYPE_X86_64 = 0x01000007`、`CPU_TYPE_ARM64 = 0x0100000c`、`CPU_TYPE_ARM64_32 = 0x0200000c`；`cpusubtype` 低 8 位为 `CPU_SUBTYPE_ARM64E = 2`，高位 `0x80000000` 表示 capability。
- 切片按 `align` 对齐（通常 2^12 或 2^14），所以 fat 文件体积大于两片之和，差值不是隐藏数据。
- `lipo -thin arm64 -output out.bin fat.bin` 拆片；`lipo -create a b -output fat` 合并；`lipo -archs` 只列架构。
- 同一个 fat 里不同 slice 可以是完全不同的程序（少见但 CTF 出现过），必须逐片对比 `strings` 与入口。
- 有些样本在 fat 头后填充垃圾或伪造第三片，`lipo -info` 报错但 `otool -f` 能列出；以 `otool -f` 的 offset/size 为准。
- 拆片后仍然可能带 `LC_CODE_SIGNATURE`，但签名只对原 fat 偏移有效，拆片会让签名失效，仅影响运行不影响静态分析。

```bash
lipo -info ./target
xxd -l 64 ./target
lipo -thin arm64 -output target.arm64 ./target
otool -hv target.arm64 | head -5
```

### Mach-O 加载命令与段布局

- `mach_header_64`：`magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved`，共 32 字节。
- `filetype`：`MH_EXECUTE=2`、`MH_DYLIB=6`、`MH_BUNDLE=8`、`MH_OBJECT=1`、`MH_DSYM=10`；CTF 主程序几乎都是 2 或 6。
- `flags`：`MH_PIE=0x200000`、`MH_NOUNDEFS=0x1`、`MH_TWOLEVEL=0x80`、`MH_WEAK_DEFINES`；PIE 决定加载基址随机，静态地址需加 slide。
- `LC_MAIN`（0x80000028）给 `entryoff`（相对 `__TEXT` 的偏移），比老式 `LC_UNIXTHREAD` 更常见；`entryoff + __TEXT.vmaddr` 才是入口虚拟地址。
- 段用 `LC_SEGMENT_64` 描述，`segname` 常见 `__PAGEZERO`（不可访问）、`__TEXT`（r-x）、`__DATA`（rw-）、`__DATA_CONST`（r--，签名后只读）、`__LINKEDIT`（符号/签名/重定位）。
- 节名带段前缀：`__TEXT,__text`、`__TEXT,__cstring`、`__TEXT,__const`、`__DATA,__data`、`__DATA_CONST,__got`、`__DATA,__la_symbol_ptr`。
- 符号表由 `LC_SYMTAB` 给出 `symoff/stroff`，`nlist_64` 的 `n_type` 中 `N_STAB=0xe0` 为调试符号，`N_SECT=0x0e` 为段符号，`N_EXT=0x01` 为外部符号。
- `LC_FUNCTION_STARTS` 给出 ULEB128 编码的函数起始地址增量表，strip 后仍然存在，是恢复函数边界的关键。
- `LC_DYLD_CHAINED_FIXUPS`（macOS 12+/iOS 14+）取代 `LC_DYLD_INFO` 的 rebase/bind 表，指针被编码成「next 偏移 + 绑定 ordinal」，`otool -dyld_info` 在旧系统上看不到内容。
- `__LINKEDIT` 里的 `LC_DYLD_EXPORTS_TRIE` 保存导出符号的 trie，`dlsym` 实际查的就是它。

```bash
otool -hv ./target
otool -l ./target | grep -A4 -E 'LC_SEGMENT_64|LC_MAIN|LC_RPATH' | head -60
nm -m ./target | grep -E '\(__TEXT,__text\)' | head
```

### dyld shared cache：结构与提取

- 缓存文件在 macOS 11–12 为 `/System/Library/dyld/dyld_shared_cache_arm64e`，macOS 13+ 迁到 `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/`；同目录还有 `.symbols`、`.map`、`.dylddata`。
- 头部 `dyld_cache_header` 以 16 字节 magic 开头（`dyld_v1  arm64e`），随后是 `mappingOffset/mappingCount`、`imagesOffsetOld/imagesCountOld`、`imagesOffset/imagesCount`、`dyldBaseAddress`、`codeSignatureOffset/Size`、`uuid`、`cacheType`、`branchPoolsOffset` 等。
- 镜像不是连续的 Mach-O：每个 `dyld_cache_image_info` 只记录 `address`、`modTime`、`inode`、`pathFileOffset`、`pad`，提取时要按 `mapping` 重建段。
- arm64e 缓存里有 branch islands（`__TEXT,__branch_stubs`），函数调用会绕道 stub，静态跟踪要跟过去。
- 提取工具：`dyld_shared_cache_util -extract /tmp/out cache`、`ipsw dyld extract cache -o /tmp/out`、旧版 `dsc_extractor.bundle`；`ipsw dyld symaddr cache _malloc` 可直接查符号地址。
- 提取出的镜像默认带 chained fixups，反编译器需要 decoder；IDA 的 dyld cache loader 能直接挂整个缓存，保留跨镜像引用，比拆单镜像更好用。
- `dyld_info -fixups`（macOS 12+）能打印每个指针的绑定目标，是核对 stub 指向的最快方式。
- 题目若自带 `dyld_shared_cache_*` 文件（CTF 常见「给一个缓存片段」），优先用它而不是系统缓存，因为版本必须与题目二进制匹配。
- 缓存里的 ObjC/Swift 元数据与普通 Mach-O 相同，提取后 class-dump 仍可用。

```bash
# 提取单个镜像并定位符号
ipsw dyld extract dyld_shared_cache_arm64e -o /tmp/dsc
ipsw dyld symaddr dyld_shared_cache_arm64e _objc_msgSend
dyld_info -fixups /tmp/dsc/usr/lib/libSystem.B.dylib | head -40
```

### @rpath、LC_LOAD_DYLIB 与注入面

- `LC_LOAD_DYLIB` 的 `dylib.name` 是安装名（install name），可以是绝对路径或 `@rpath/...`；`LC_ID_DYLIB` 是自身安装名。
- `@rpath` 展开顺序：遍历所有 `LC_RPATH`（按加载命令顺序），替换 `@rpath` 后逐条尝试；`@loader_path` 是加载者所在目录，`@executable_path` 是主程序目录。
- 优先级：`DYLD_LIBRARY_PATH`/`DYLD_FRAMEWORK_PATH` 只在非 SIP 保护进程生效；硬链接防护（hardened runtime）下还需 `com.apple.security.cs.allow-dyld-environment-variables`。
- `DYLD_INSERT_LIBRARIES` 注入需要 `disable-library-validation` 或未启用 hardened runtime；否则 dyld 直接拒绝并打印 `code signature invalid`。
- 缺失 dylib 时 dyld 报 `Library not loaded: @rpath/xxx.dylib`，这个报错串本身就是判断依赖链的入口。
- `install_name_tool -change 旧 @rpath/新` 改依赖、`-add_rpath` 加搜索路径；改完必须重签名。
- CTF 里常见「二进制被 patch 成加载不存在的 dylib，运行即崩」的反调试手法，解法是把该 `LC_LOAD_DYLIB` 改成系统库或用 `install_name_tool` 指向一个空 stub。
- 另一种变体是「同名 dylib 放在 `@executable_path` 优先位置」，需要在打包目录里放一个同名恶意库；动态分析时可用它 hook 目标函数。

```bash
otool -L ./target
otool -l ./target | awk '/LC_RPATH/{getline;getline;print}'
install_name_tool -change @rpath/libfoo.dylib /usr/lib/libSystem.B.dylib ./target
codesign -f -s - ./target
```

### 代码签名、entitlements 与 arm64e PAC

- `LC_CODE_SIGNATURE` 指向 `__LINKEDIT` 里的超级块，magic `0xfade0cc0`；内含 `CSSLOT_CODEDIRECTORY(0)`、`CSSLOT_REQUIREMENTS(2)`、`CSSLOT_ENTITLEMENTS(5)`、`CSSLOT_SIGNATURESLOT(0x10000)`。
- CodeDirectory magic 为 `0xfade0c02`，字段含 `flags`、`hashOffset`、`identOffset`、`nCodeSlots`、`hashType`（1=sha1、2=sha256、3=sha256-truncated）、`pageSize`（log2，通常 12）。
- 签名标志：`CS_ADHOC=0x2`、`CS_HARD=0x100`（hardened runtime）、`CS_RESTRICT=0x800`、`CS_GET_TASK_ALLOW=0x4`、`CS_INSTALLER=0x2000`。
- ad-hoc 签名（`codesign -s -`）没有证书链，只保证页哈希自洽；patch 任意字节都会让 `codesign -v` 失败，必须重签。
- hardened runtime + library validation 会拒绝加载不同 Team ID 的 dylib；`com.apple.security.cs.disable-library-validation` 是唯一例外。
- `get-task-allow` 决定能否被调试器 attach；CTF 样本若带它，`lldb -p` 可直接挂。
- arm64e 的 PAC：函数序言 `pacibsp`、尾声 `autibsp`，间接调用 `braa/blraa`，返回 `retab`；`ptrauth` 用 `IA`/`IB` 密钥与 16 位 discriminator 签名指针。
- patch arm64e 函数的常见做法：把 `pacibsp` 改成 `nop`、`autibsp` 改成 `nop`、`retab` 改成 `ret`，再 ad-hoc 重签；否则手工构造的返回地址会被 PAC 校验失败。
- iOS 上还需 `ldid -S` 或 `codesign -s - --entitlements` 处理，且 `AMFI` 会检查 CDHash 是否在信任集内（越狱设备例外）。

```bash
codesign -dvvv ./target 2>&1 | grep -E 'Identifier|TeamIdentifier|Signature|flags'
codesign -d --entitlements :- ./target 2>/dev/null
codesign -f -s - --entitlements ent.plist ./target
codesign -v ./target && echo "signature ok"
```

### Objective-C 运行时元数据

- `__objc_classlist` 是 `class_t*` 数组；`class_t` 为 `{ isa, superclass, cache, vtable, data }`，`data` 指向 `class_ro_t`。
- `class_ro_t`：`flags, instanceStart, instanceSize, reserved, ivarLayout, name, baseMethods, baseProtocols, ivars, weakIvarLayout, baseProperties`。
- 方法列表 `method_list_t` 的 `entsize` 高位置位（`0x80000000`）表示使用**相对**方法列表（macOS 11+/iOS 14+），此时 `method_t` 是三个 32 位相对偏移，不是三个指针。
- 经典 `method_t` 为 `{ SEL name; const char *types; IMP imp; }`；`types` 是 ObjC 类型编码（如 `v24@0:8@16`），可用于恢复参数类型。
- selector 字符串集中在 `__TEXT,__objc_methname`，类名在 `__TEXT,__objc_classname`，类型编码在 `__TEXT,__objc_methtype`；`__objc_selrefs` 是指向 selector 的指针数组。
- `otool -ov` 能直接打印类/方法/协议结构，是最快的只读手段；class-dump 输出可编译的 `.h`。
- Swift 类的 ObjC 互操作会让 `@objc` 方法同时出现在 ObjC 元数据里，可借此绕过 Swift demangle。
- 段 `__objc_catlist`（分类）、`__objc_protolist`（协议）、`__objc_superrefs` 也是恢复结构的重要来源；分类方法常被用来「补丁式」改写校验。

```bash
otool -ov ./target | grep -E 'name|method|imp' | head -40
class-dump -H ./target -o /tmp/headers 2>/dev/null | head
nm -m ./target | grep -i objc | head
```

### 与 iOS / dyld 版本的容易踩空处

- macOS 与 iOS 的 Mach-O 结构相同，但 iOS 二进制通常加密（`LC_ENCRYPTION_INFO_64` 的 `cryptid=1`），需先解密才能静态分析；macOS 上几乎没有。
- macOS 13+ 的系统二进制在 `dyld` 缓存内不再单独存在于文件系统，直接 `find /System -name binary` 找不到属正常。
- 新版 Xcode 链接出的二进制大量使用 chained fixups，旧版 Hopper/IDA 打开会显示乱指针，必须升级工具或先用 `dyld_info -fixups` 解码。
- `__DATA_CONST` 段在签名后被标记只读，动态 patch 该段需要 `mprotect` 或改 `__DATA`；静态 patch 后重签即可。
- 同一程序在不同架构切片上常量可能不同（字节序、指针宽度），跨片比较 `strings` 会出现偏移错位。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 不知道从哪片开始 | `lipo -archs` 两片 | 选与题目环境一致的片，另一片做差异对比 |
| 依赖库缺失 | `otool -L` 有不存在路径 | `install_name_tool -change` 指向系统库后重签 |
| 逻辑在系统库 | 主程序几乎全是 stub | 从缓存提取镜像，IDA 直接挂缓存 |
| patch 后无法运行 | 内核报 `code signature invalid` | ad-hoc 重签，必要时补 entitlements |
| 动态 hook 崩 | arm64e PAC 校验失败 | patch PAC 指令或换支持 PAC 的注入框架 |

## 攻击链与解题流程

### Step 1 判定容器形态并拆片

**目的**：把「一个未知文件」变成「一个有确定架构、确定 filetype 的 Mach-O」，后续所有工具参数由这一步决定。

**命令**：

```bash
file ./target && xxd -l 32 ./target
lipo -info ./target 2>/dev/null || echo "thin binary"
lipo -thin arm64 -output ./target.arm64 ./target 2>/dev/null
otool -hv ./target.arm64 | head -3
```

**失败分支**：`lipo` 报 `is not a fat file` 时确认 magic 是否 `feedfacf`（单架构）；若 magic 是 `cafebabe` 但 `lipo` 失败，用 `xxd` 读 `nfat_arch`，超过 8 多半是伪造头，按 `otool -f` 的实际条目手工 `dd` 切。

### Step 2 静态恢复符号、字符串与类结构

**目的**：在打开反编译器前先拿到「函数名、类名、方法名、提示字符串」四类线索，把逆向范围缩到几个方法。

**命令**：

```bash
nm -m ./target.arm64 2>/dev/null | grep -v ' *UND' | head -50
strings -a -n 5 ./target.arm64 | grep -iE 'flag|correct|wrong|invalid|%s'
otool -ov ./target.arm64 2>/dev/null | grep -E 'name |imp ' | head -40
otool -l ./target.arm64 | grep -A3 LC_FUNCTION_STARTS
```

**失败分支**：全 strip 且无 ObjC 元数据时，改用 `LC_FUNCTION_STARTS` 的 ULEB128 表恢复函数边界，再在反编译器里按边界手动建函数；若连该命令都没有，退化为扫描 `__TEXT,__text` 的 `ret`/序言模式。

### Step 3 定位校验逻辑（ObjC/Swift 两条路）

**目的**：找到「读输入 → 比较 → 分支」的具体方法，而不是在 `__text` 里线性翻。

**命令**：

```bash
# ObjC：从 selector 反查方法
otool -ov ./target.arm64 | grep -B3 -A8 'checkFlag'
# Swift：先 demangle 再匹配
nm ./target.arm64 | grep '\$s' | swift-demangle | grep -i check
# 反编译器内
# IDA: 搜索字符串 "wrong" 的 xref，向上找调用者
```

**失败分支**：方法名被混淆成 `a`/`b` 时，改从字符串 xref 入手；若字符串也被加密，则在 `objc_msgSend` 处下断，运行时打印 selector（`po $x1`），从动态侧反推。

### Step 4 动态验证与注入

**目的**：确认静态推断的算法在运行时确实被走到，并观察中间值。

**命令**：

```bash
codesign -d --entitlements :- ./target 2>/dev/null   # 先看能否注入
lldb ./target
(lldb) b objc_msgSend
(lldb) run
(lldb) po $x1          # arm64 下 selector 在 x1
(lldb) register read x0 x1 x2
```

**失败分支**：`lldb` 报 `process exited with status 1` 且无输出，多半是签名/依赖问题，先跑 `DYLD_PRINT_LIBRARIES=1 ./target` 看加载到哪一步失败；无法 attach 时改用 `DYLD_INSERT_LIBRARIES` 注入一个只 `printf` 的 dylib，前提是 entitlements 允许。

### Step 5 patch、重签并回验

**目的**：把校验分支改成恒定成功，或把解密后的明文导出，形成可交付的结论。

**命令**：

```bash
# 例：把条件跳转取反（地址按实际替换）
printf '\x1f\x20\x03\xd5' | dd of=./target.arm64 bs=1 seek=$((0x1234)) conv=notrunc
codesign -f -s - ./target.arm64
codesign -v ./target.arm64 && ./target.arm64
```

**失败分支**：重签后仍报 `Killed: 9`，说明触发了 hardened runtime 的库校验或 CDHash 白名单，改为不打补丁、直接用 lldb 改寄存器/内存；若目标是 arm64e 且崩溃在 `retab`，按前述把 PAC 指令一并 patch。

## 常见变体与绕过

- **双架构逻辑分叉**：两个 slice 的校验常量不同；判据是 `strings` 在 x86_64 片有 `correct` 而 arm64 片没有，需逐片分析。
- **伪造 fat 头**：`nfat_arch` 与实际条目不匹配，`lipo` 拒绝处理；判据是 `otool -f` 能列条目而 `lipo -info` 报错，按 `otool -f` 的 offset 手工切。
- **dylib 劫持型题目**：主程序通过 `@rpath` 加载一个不在系统里的库，题目把该库单独给出；判据是 `otool -L` 的路径含 `@rpath` 且文件缺失，需自己放同名库到搜索路径。
- **依赖缺失反调试**：故意 `LC_LOAD_DYLIB` 一个不存在的路径，正常启动即崩；判据是 dyld 报 `Library not loaded`，用 `install_name_tool -change` 改指向后重签。
- **加密的 iOS 二进制**：`LC_ENCRYPTION_INFO_64` 的 `cryptid=1`；判据是 `otool -l` 出现该命令且 `cryptoff/cryptsize` 非零，需 dump 解密后的内存镜像。
- **chained fixups 老工具误读**：指针显示为 `0x8000000xxxxxxx`；判据是 `LC_DYLD_CHAINED_FIXUPS` 存在且 `otool -dyld_info` 输出为空，换新版工具或先解码。
- **共享缓存内的目标**：主程序只是壳，真正逻辑在 `/usr/lib/libSystem.B.dylib`；判据是主程序 `.text` 极小、大量 `__stubs`，必须提取缓存镜像。
- **arm64e PAC 保护**：函数返回地址被签名，Frida hook 直接崩；判据是反汇编出现 `pacibsp`/`retab`，patch 或换 PAC 感知框架。
- **ObjC 相对方法列表**：`method_list_t.entsize` 高位为 1，老版 class-dump 解析出垃圾；判据是方法名乱码而 `__objc_methname` 内容正常，换新版工具或手工按相对偏移算。
- **静态链接的 ObjC 运行时**：`__objc_classlist` 存在但无 `libobjc` 依赖，说明运行时被静态链入；判据是 `otool -L` 无 libobjc 而段仍存在，元数据解析方式不变。

## 工具与脚本模板

| 工具/命令 | 用途与关键参数 |
| --- | --- |
| `file` / `xxd -l 32` | 判 magic，区分 fat / thin / Java class |
| `lipo -info / -thin / -create` | 列架构、拆片、合并 |
| `otool -hv / -l / -L / -ov / -f` | 头信息、加载命令、依赖、ObjC 结构、fat 条目 |
| `nm -m` | 按段显示符号，`-m` 带 N_SECT 信息 |
| `codesign -dvvv / -d --entitlements :-` | 读签名与 entitlements |
| `codesign -f -s -` | ad-hoc 重签，patch 后必做 |
| `install_name_tool` | 改 `LC_LOAD_DYLIB` 指向、加 `LC_RPATH` |
| `lldb` | 原生调试，`po $x1` 看 selector，`register read` 看参数 |
| `class-dump` | 从 ObjC 元数据导出 `.h` |
| `dyld_shared_cache_util -extract` | 从缓存批量提镜像 |
| `ipsw dyld extract / symaddr` | 新版缓存提取与符号查址 |
| `dyld_info -fixups` | 解码 chained fixups 的绑定目标 |
| `LIEF`（`pip install lief`） | Python 解析 fat/Mach-O/签名，跨平台可用 |
| `jtool2` | `-l` 列加载命令，`--objc` 打元数据 |
| `ghidra`/`ida` | 挂 dyld cache 直接分析，保留跨镜像引用 |

最小可复制脚本（依赖 `pip install lief`，跨平台，不需要 macOS）：

```python
#!/usr/bin/env python3
"""列出 fat/Mach-O 的架构、依赖、RPATH 与 ObjC 类名，Linux 上也能跑。"""
import sys
import lief

path = sys.argv[1]
fat = lief.MachO.parse(path)
if fat is None:
    print("[-] not a Mach-O"); sys.exit(1)

for i, bin_ in enumerate(fat):
    print(f"[+] slice {i}: {bin_.header.cpu_type} "
          f"filetype={bin_.header.file_type} ncmds={bin_.header.nb_cmds}")
    for lib in bin_.libraries:
        print("    dylib:", lib.name)
    for cmd in bin_.commands:
        if cmd.command == lief.MachO.LoadCommand.TYPE.RPATH:
            print("    rpath:", cmd.path)
    names = [c.name for c in bin_.objc_classes] if bin_.has_objc_metadata else []
    print("    objc classes:", names[:15])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `lipo -info` 报不是 fat，但 `xxd` 看到 `cafebabe` | 可能是 Java class 或伪造头 | 读第 5–8 字节：`nfat_arch` 是小整数才是 fat；class 是版本号 |
| 反编译器里指针全是 `0x80000000xxxxxxxx` | 未解码 chained fixups | 用新版 IDA/Ghidra 或先跑 `dyld_info -fixups` |
| patch 后 `codesign -v` 失败，程序被内核杀 | 页哈希与 CDHash 不匹配 | `codesign -f -s -` 重签；必要时补 entitlements |
| `otool -ov` 方法名乱码 | 相对方法列表（entsize 高位 1）不被旧工具支持 | 换新版 class-dump/IDA，或按 32 位相对偏移手工解析 |
| `install_name_tool` 后程序仍加载旧库 | 改完没重签，或 `LC_RPATH` 顺序里旧路径优先 | 重签并检查 `LC_RPATH` 顺序 |
| Swift 符号 `$s...` 直接搜 `check` 搜不到 | 名字被 mangled，明文不存在 | `swift-demangle` 或 `nm | swift-demangle | grep check` |
| 在 Linux 上跑 `qemu-arm64 ./target` 失败 | qemu-user 不支持 Mach-O | 只能静态分析，或换 macOS 环境 |
| 从缓存提取的 dylib 打不开 | 单镜像缺段/重定位，未重建 | 用 IDA 直接挂整份缓存，或 `ipsw dyld extract` 而非手工切 |

验证：

- 验证拆片正确：拆出的 slice 用 `otool -hv` 能读出 filetype 且 `__TEXT` 段存在，才算成功；「文件非空」不算。
- 验证签名状态：`codesign -v` 必须无输出且退出码 0；`codesign -dvvv` 的 `Signature=adhoc` 与 `flags=0x2(adhoc)` 需一致。
- 验证符号恢复：`nm` 输出的函数地址必须落在 `__TEXT,__text` 的 `vmaddr–vmaddr+filesize` 区间内，落在 `__LINKEDIT` 的只是重定位占位。
- 验证缓存匹配：提取出的镜像 `uuid` 必须与缓存头 `uuid` 一致，否则说明取错了缓存版本。
- 验证 patch 生效：改后反汇编目标字节确实变了，且重签后 `codesign -v` 通过、程序行为发生预期变化，三者同时成立才算完成。
- 验证 ObjC 解析：导出的类名必须能在 `__objc_classname` 里找到对应字节串，方法 IMP 必须落在合法段内。

## 进阶方向

- 写一个 fat 头容错解析器：对 `nfat_arch` 与实际条目不符的样本仍能定位切片，并用 `LC_SEGMENT_64` 校验每片完整性。
- 实测 chained fixups 的编码：构造一个最小 arm64e dylib，用 `dyld_info -fixups` 与 LIEF 双向核对 `DYLD_CHAINED_PTR_ARM64E` 的 next/bind 位域。
- 在 dyld 源码里定位 `@rpath` 展开函数，验证 `LC_RPATH` 顺序与 `@loader_path` 替换的真实优先级，形成可复用结论。
- 对比同一程序 arm64 与 x86_64 切片的反编译结果，量化「常量差异」与「控制流差异」的出现频率，用于判断是否需要双片分析。
- 研究 arm64e PAC 的 discriminator 生成规则，尝试从 `pacibsp` 上下文恢复被签名指针的原值，验证在无调试器条件下的可行边界。
- 用 ObjC 相对方法列表写一个独立解析脚本，与 class-dump 输出做 diff，确认新版格式解析无遗漏。
- 在缓存中定位一个带 Swift 元数据的系统框架，验证 `__swift5_proto` 的协议一致性表能否完整还原 witness table。

## 参考来源

- Apple dyld 开源实现（缓存格式、`@rpath` 展开、chained fixups）：https://github.com/apple-oss-distributions/dyld （访问于 2026-12-13）
- Mach-O 文件格式参考（加载命令与结构体定义）：https://github.com/aidansteele/osx-abi-macho-file-format-reference （访问于 2026-12-13）
- Apple 代码签名指南（CodeDirectory、adhoc 与 hashType）：https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Introduction/Introduction.html （访问于 2026-12-13）
- Apple entitlements 文档（hardened runtime 与 disable-library-validation）：https://developer.apple.com/documentation/bundleresources/entitlements （访问于 2026-12-13）
- `ipsw` 工具（dyld 缓存提取与 Mach-O 解析）：https://github.com/blacktop/ipsw （访问于 2026-12-13）
- LIEF（跨平台解析 fat/Mach-O/签名）：https://github.com/lief-project/LIEF （访问于 2026-12-13）
- class-dump（ObjC 元数据导出）：https://github.com/nygard/class-dump （访问于 2026-12-13）
- LLVM `llvm-objdump` 文档（`--macho` 选项，Linux 上替代 otool）：https://llvm.org/docs/CommandGuide/llvm-objdump.html （访问于 2026-12-13）
