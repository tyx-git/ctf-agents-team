---
title: "CTF Mobile - iOS IPA 解密与二进制提取"
categories: ["mobile"]
topics:
  - "FairPlay 加密与 LC_ENCRYPTION_INFO 判定"
  - "dumpdecrypted/frida-ios-dump/bagbak 原理"
  - "解密后 Mach-O 修复与重签名"
  - "IPA 重打包与 App Extension 提取"
  - "Swift 符号恢复与静态分析衔接"
signals:
  - "otool -l 输出 LC_ENCRYPTION_INFO_64 且 cryptid 为 1"
  - "IPA 内存在 SC_Info/ 目录与 .sinf 文件"
  - "Payload/*.app 下 Frameworks/、PlugIns/ 含多个 Mach-O"
  - "class-dump 输出极少，符号形如 $s6Target..."
  - "重签后安装报 0xe8008015 或 invalid signature"
  - "二进制 __TEXT 段熵接近随机、字符串区不可读"
load_when: "拿到 iOS IPA 需要判断是否加密、砸壳、修复重签或提取 Extension/Swift 符号时加载本文"
---

# CTF Mobile - iOS IPA 解密与二进制提取

> **适用版本**：iOS 12–18 的 App Store 加密（FairPlay）与越狱砸壳工具链；arm64/arm64e 单架构 IPA；dumpdecrypted 在 iOS 14+ 已基本失效，改用 Frida 系工具
> **最后更新**：2026-12-13
> **覆盖**：加密判定、砸壳原理、Mach-O 修复、重签名、IPA 重打包、Extension 与 Swift 符号提取
> **参考**：Apple Platform Security、frida-ios-dump、dumpdecrypted、bagbak、class-dump、apple-oss-distributions/dyld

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

App Store 下发的 IPA 不是明文：`__TEXT` 段被 FairPlay 加密，只有拿到设备上的解密密钥（与购买账号、设备绑定）才能在运行时还原。CTF 里给的 IPA 可能是「已砸壳」的，也可能是原始加密包——**先判定，再动手**，否则会在 Ghidra 里对着一堆高熵字节浪费一小时。

看到下列特征时的判读：

1. `otool -l App | grep -A5 LC_ENCRYPTION_INFO_64` 中 `cryptid 1` → 未砸壳，`__TEXT` 的 `[cryptoff, cryptoff+cryptsize)` 区间是密文。
2. `cryptid 0` → 已解密（或从未加密，如自己编译的 App），可以直接静态分析，不必再 dump。
3. IPA 内有 `SC_Info/<App>.sinf` → App Store 购买产物，FairPlay 密钥信息在此，基本可判定为加密包。
4. `strings -a App | head` 几乎全是乱码、`__TEXT` 熵接近 8 → 加密段未解密，别急着找字符串。
5. `class-dump` 只出零星几个类，但 `nm` 能看到大量 `$s...` 符号 → Swift 为主，需要 `swift-demangle`，不是「没符号」。
6. `Payload/App.app/PlugIns/*.appex` 存在 → 业务可能在扩展里，扩展是**独立的 Mach-O**，要单独判定 `cryptid`。
7. `Payload/App.app/Frameworks/*.framework` 里的二进制同样可能加密，dump 主二进制不会顺带解开它们。
8. 重签后安装报 `0xe8008015`（invalid signature）或 `0xe8008001` → 嵌套二进制未逐个签名，或 entitlements 与描述文件不匹配。
9. `file App` 显示 `Mach-O 64-bit executable arm64` 但 `otool -h` 的 `ncmds` 异常 → 被做过 load command 注入/patch，先备份原文件。
10. IPA 解压后只有 `Payload/` 没有 `SwiftSupport/` → App Store thinning 后的包，Swift 运行库在系统里，重打包不要再塞。
11. `LC_ENCRYPTION_INFO_64` 的 `cryptsize` 为 0 但 `cryptid` 为 1 → 头部字段异常，多为被 patch 过的包，先验证 `__TEXT` 是否可读再决定是否 dump。
12. `class-dump` 有输出但方法体全是空实现 → 命中的是协议或桩类，真正逻辑在别处，别在此处打转。

看到 X 之后的第一步动作：

- `cryptid 1` → 准备越狱设备 + frida-server，走 Frida dump；没有设备就只能做「非 `__TEXT` 部分」的静态分析（`__DATA`、字符串表在部分实现里也可能加密，别假设）。
- `cryptid 0` → 直接进 Ghidra/IDA，先 `class-dump` + `swift-demangle` 建立符号地图。
- 有 `SC_Info` 但 `cryptid 0` → 已被前人砸壳，`SC_Info` 是残留，可以删掉再重打包。
- 有 `PlugIns` → 对每个 `.appex` 单独跑一遍 `otool -l`，不要只看主二进制。
- 重签失败 → 从内到外逐层 `codesign`，先框架后主包。
- 符号被剥离 → 用 `__objc_classlist`/`__swift5_types` 段恢复，而不是硬找字符串。

按序执行的补测清单（命中即止）：

1. `unzip -l app.ipa | head -30` 看包结构（Payload、PlugIns、Frameworks、SC_Info）。
2. `otool -l Payload/App.app/App | grep -A5 LC_ENCRYPTION_INFO`。
3. `find Payload -type f -perm +111 | xargs file | grep Mach-O` 找出全部 Mach-O。
4. `ls Payload/App.app/SC_Info 2>/dev/null` 看 FairPlay 残留。
5. `nm -nm App | head` 与 `strings -a App | head` 判断符号与字符串是否可读。
6. `codesign -dv --verbose=4 App.app` 看现有签名与 entitlements。

## 核心知识点

### 1. FairPlay 加密与 Mach-O 结构

- App Store 下发的可执行文件用 FairPlay DRM 加密，`LC_ENCRYPTION_INFO_64`（`cmd=0x2C`）描述加密区间：`cryptoff`（文件偏移）、`cryptsize`（字节数）、`cryptid`（1=加密）。
- 加密区间通常是 `__TEXT` 的头部若干页，按页对齐；arm64 页大小 `0x4000`，armv7 为 `0x1000`，`cryptoff`/`cryptsize` 必须是页大小的整数倍。
- 解密发生在进程加载时：dyld 调用内核/`FairPlay` 相关路径把密文页替换为明文页，之后内存里就是可执行代码。
- 因此「砸壳」的本质是：让 App 在设备上跑起来，从内存把已解密的 `__TEXT` 读出来写回文件。
- `SC_Info/*.sinf` 保存 FairPlay 的加密密钥素材，与购买账号和设备绑定；换设备/换账号无法复用。
- 只有 `__TEXT` 被加密，`__DATA`、`__LINKEDIT`、符号表通常明文；但部分加固方案会自行加密字符串，另说。
- `LC_ENCRYPTION_INFO`（`0x21`）是 32 位老格式，分析 32 位 IPA 时才会遇到。
- 已解密的二进制可以重签后在其他越狱设备运行；未解密的不行，因为缺 FairPlay 密钥。
- IPA 里每个 Mach-O（主程序、Extension、Framework）各自有独立的加密状态，必须逐个检查。
- App Store 的 IPA 经过 thinning，只含目标设备架构；从 ipsw 里提取的系统二进制则是另一种来源。
- `cryptoff`/`cryptsize` 通常覆盖 `__TEXT` 起始的若干连续页，不是整个段；`cryptsize` 小于文件长度是正常的。
- 加固方案可能只加密 `__text` 而把 `__cstring` 留在明文，因此 `strings` 可读不能反推 `cryptid` 为 0。

```bash
# 判定一个 IPA 里所有 Mach-O 的加密状态；依赖 otool（Xcode CLT）
unzip -q app.ipa -d app_x
find app_x/Payload -type f -perm +111 | while read -r f; do
  if file "$f" | grep -q Mach-O; then
    cid=$(otool -l "$f" | awk '/LC_ENCRYPTION_INFO/{f=1} f&&/cryptid/{print $2; exit}')
    echo "${cid:-none}  $f"
  fi
done
```

### 2. dumpdecrypted 的原理与失效原因

- `dumpdecrypted` 是一个 dylib，靠 `DYLD_INSERT_LIBRARIES` 注入目标进程，`+load` 时读取自身镜像的 `__TEXT` 并写盘。
- 它依赖两个前提：能注入（未加 `__RESTRICT`）与能拿到可写的输出目录（通常写 `/var/mobile/Containers/Data/Application/<uuid>/Documents/`）。
- 注入的 dylib 与被解密的目标在同一进程，直接从内存复制 `__TEXT` 即可，不需要额外密钥。
- iOS 14 起对第三方 dylib 注入与 `DYLD_*` 环境变量限制变严，`dumpdecrypted` 在新系统上经常直接不加载，这是它「失效」的主因，不是算法问题。
- 即使注入成功，App 若有反调试/完整性校验，dump 出来的文件可能不完整或被提前终止。
- 输出的 `.decrypted` 文件需要手工把 `cryptid` 置 0 并修正 `LC_CODE_SIGNATURE`，否则 `codesign` 会报结构错误。
- 它只处理主二进制，不处理 Extension/Framework，多 Mach-O 场景要重复注入。
- 现代替代是 Frida 系工具（attach 而非注入 dylib），不受 `DYLD_*` 限制。

### 3. frida-ios-dump 与 bagbak

- `frida-ios-dump` 通过 Frida attach 目标进程，用 JS 枚举 `LC_ENCRYPTION_INFO`，`Memory.readByteArray` 读出解密后的 `__TEXT`，再在 host 侧重组成 Mach-O 并打包 IPA。
- 核心参数：`-l` 列可 dump 的 App、`-u <bundleid>` 指定目标、`-o out.ipa` 输出、`-H <host:port>` 连远程 frida-server。
- 它需要目标进程可 attach：越狱设备最稳；非越狱只能靠 Gadget 注入的 App。
- `bagbak` 同样基于 Frida，支持按 bundle id dump 并自动处理多架构与 Extension，输出目录结构更接近原始包。
- dump 的完整性取决于 `cryptsize` 是否覆盖全部加密页；若 App 有分段加密或自解密，工具只还原标准 FairPlay 部分。
- dump 后工具一般会把 `cryptid` 写成 0，但仍建议手工复核 `otool -l`。
- 大 App（>200 MB）dump 时注意 Frida 脚本超时与设备内存，必要时调大 `--timeout`。
- 目标若在启动阶段就退出，用 `frida -f` spawn 后立刻 dump，或先 hook 反调试。

### 4. 修复、重签名与重打包

- 修复三件事：`cryptid=0`、`LC_CODE_SIGNATURE` 的 `dataoff/datasize` 与新文件一致、`__LINKEDIT` 偏移正确；工具通常自动做，手改要用能重算的编辑器。
- 重签顺序：先 `Frameworks/*.framework`、`PlugIns/*.appex`、`Watch/*`，最后主 App；漏一层就报 `0xe8008015`。
- `codesign -f -s - --entitlements ent.plist <target>`：`-` 表示 ad-hoc 签名，越狱设备可用；真机调试要开发者证书。
- entitlements 必须与描述文件匹配：`application-identifier`、`com.apple.developer.team-identifier`、`keychain-access-groups` 三件套最容易错。
- 重打包：`zip -qry out.ipa Payload`，注意 `Payload` 目录层级，多一层或少一层都装不上。
- 删掉 `SC_Info` 不影响运行（已解密时），但保留也无害；`_CodeSignature/` 必须随重签更新。
- `ldid -S ent.plist` 可在无 Apple 证书时做伪签名，仅越狱环境；它不做严格的结构校验，出错时更难排查。
- 重签后 `codesign -dv --verbose=4` 应显示 `Signature=adhoc` 且 `Identifier` 与 `Info.plist` 的 `CFBundleIdentifier` 一致。
- 安装前用 `codesign --verify --deep --strict <bundle>` 自检；`--deep` 只做浅层递归，嵌套 bundle 仍需逐个确认。

```bash
# 重签一个已解密 IPA 的最小流程（越狱设备 ad-hoc）
unzip -q out.ipa -d repack && cd repack
find Payload -name "*.framework" -o -name "*.appex" -o -name "*.dylib" | while read -r b; do
  codesign -f -s - --timestamp=none "$b" 2>/dev/null
done
codesign -f -s - --entitlements ent.plist Payload/App.app
zip -qry ../resigned.ipa Payload
cd .. && unzip -l resigned.ipa | head
```

### 5. App Extension 与多 Mach-O 提取

- `PlugIns/*.appex/` 是独立 bundle，`Contents` 在 iOS 上就是平铺的 `.appex/`，内含自己的 `Info.plist` 与 Mach-O。
- Extension 的 `CFBundleIdentifier` 是主 App 的前缀加后缀（如 `com.x.y.ShareExtension`），`NSExtensionPointIdentifier` 说明类型。
- CTF 中 flag 逻辑常在 Share/Widget/Notification Extension 里，因为主 App 只做壳；必须单独 dump 与反编译。
- `Watch/` 下的 watchOS App 是另一套架构（arm64_32），工具链不同，一般不是 CTF 重点。
- `Frameworks/` 里的动态库在加载时才映射，dump 主二进制不会包含它们；若逻辑在框架里，要 attach 后按模块 dump。
- 提取顺序：先 `find` 出全部 Mach-O，再按 `cryptid` 分类，最后逐个 dump/分析。
- 打包回 IPA 时 Extension 的签名必须与其 entitlements 匹配，主 App 的 `NSExtension` 配置不能丢。
- `.appex/Info.plist` 里的 `NSExtension.NSExtensionPointIdentifier` 决定系统何时拉起扩展（share、widget、notification 等）。
- 扩展二进制名通常与 `.appex` 目录名相同，`file` 识别后要单独看 `cryptid`，别默认它已随主包解密。
- 扩展若依赖主 App 的 `Frameworks`，dump 与重签时要把框架一起处理，否则扩展加载失败且日志只报「找不到镜像」。

### 6. Swift 符号恢复与静态分析衔接

- Swift 符号是 mangled name，`$s` 前缀（旧格式 `_T`），`swift-demangle` 可还原成 `Module.Type.method()`。
- `__swift5_types`、`__swift5_proto`、`__swift5_fieldmd`、`__swift5_methname` 段保存类型与成员元数据，是恢复 Swift 结构的入口。
- `nm -nm App | swift-demangle | grep -i login` 比盲搜字符串有效得多。
- `class-dump` 对纯 Swift 类基本无效（它们不注册 ObjC runtime），别把「输出为空」当成「没有逻辑」。
- Ghidra/IDA 需要装 Swift demangler 插件或用 `--demangle` 选项；否则函数名全是 `$s...`。
- 字符串恢复：`strings -a -n 6` 对明文 `__TEXT` 有效；加密段解完后同样的命令才有意义。
- `__objc_classlist`/`__objc_methname` 可恢复 ObjC 类与方法名，即使 `class-dump` 因格式问题失败。
- 分析顺序建议：砸壳 → 修 `cryptid` → 符号 demangle → 字符串交叉引用 → 反编译关键函数。
- `otool -Iv` 能列出间接符号表（stub 指向），在 `nm` 信息不全时用来补调用关系。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（FairPlay 加密区间与 Mach-O 的 `LC_ENCRYPTION_INFO_64` 语义）｜L2 实现/库层（dumpdecrypted、frida-ios-dump、bagbak 的 dump 原理与局限）｜L3 工具/环境层（越狱窗口、重签与安装器版本、Developer Mode）｜L4 题型/出题层（加密判定、砸壳、修复重签、符号恢复）；先判定再动手，encrypted 与 decrypted 两条路的代价差一个数量级。
- **L1｜`LC_ENCRYPTION_INFO_64` 的语义**：仍然成立。`cryptoff`/`cryptsize`/`cryptid` 三元组、arm64 页大小 `0x4000`、加密区间按页对齐，这些从 iOS 9 延续到 iOS 18/26 未变；`cryptsize` 小于文件长度是正常的，只覆盖 `__TEXT` 起始若干页，别据此判「包被弄坏了」。
- **L1｜只有 `__TEXT` 被 FairPlay 加密**：仍然成立。`__DATA`、`__LINKEDIT` 与符号表通常明文，所以「`strings` 能读出可读字符串」不能反推 `cryptid=0`；加固方案会自行加密字符串，这一层要和应用层加密分开判，正文「FairPlay 加密与 Mach-O 结构」一节的判据仍然有效。
- **L2｜`dumpdecrypted`**：已失效（iOS 14+）。它靠 `DYLD_INSERT_LIBRARIES` 注入、在 `+load` 里拷 `__TEXT`，iOS 14 起对第三方 dylib 注入与环境变量限制变严，新系统上经常直接不加载，所以 2023 年后的题不该再把它当主路径，只在老系统或无 Frida 环境时考虑。
- **L2｜`frida-ios-dump` 与 `bagbak`**：条件可用。两者都靠 attach 后按 `cryptoff/cryptsize` 读解密页（`Memory.readByteArray`）再重组 Mach-O；前者原仓库是 Python 2、实际要用社区 Python 3 分支，`-l/-u/-o/-H` 四个参数够用，后者对多架构与 Extension 的支持更好但绑定 Node 版本，老 Node 上跑到一半断开是常见坑，含 Extension 的包两支都要单独 dump。
- **L2｜dump 后的三处修复**：仍然成立。`cryptid` 置 0、`LC_CODE_SIGNATURE` 的 `dataoff/datasize` 与新文件一致、`__LINKEDIT` 偏移正确，缺一处 `codesign` 就报 `main executable failed strict validation`；工具通常自动做，手改必须用能重算的工具。
- **L3｜重签与安装**：条件可用。由内到外签（`Frameworks` → `PlugIns/*.appex` → 主 App），漏一层报 `0xe8008015`；ad-hoc（`codesign -f -s -`）只在越狱设备可用，非越狱真机要有开发者证书且设备 UDID 在 profile 内，`ideviceinstaller` 在新系统上还要求配对记录匹配。
- **L3｜越狱与砸壳的可行性**：窗口收窄。砸壳依赖可 attach 的越狱设备，iOS 15–16.6.1 有 Dopamine、checkm8 机型可到 17/18，A12 及以后在 iOS 17+ 无公开越狱，所以 2024 年后的「真砸壳」题基本给旧机型或现成解密包，具体以工具发布说明为准。
- **L3｜App Store thinning 与 SwiftSupport**：仍然成立。商店包只含目标架构、Swift 运行库在系统里，解包后没有 `SwiftSupport/` 属正常，重打包不要再塞回去；FAT 包要先 `lipo -thin` 定架构，架构不匹配会表现为「dump 了但工具打不开」。
- **L3｜Swift 符号恢复**：仍然成立。`$s` 前缀自 Swift 5（2019）固定，`nm -nm App | swift-demangle` 比盲搜字符串有效，`class-dump` 对纯 Swift 类基本无效；`__swift5_types` 与方法名段在符号被 strip 后仍是恢复入口，Ghidra 需装 demangler 插件。
- **L4｜题型窗口收窄**：窗口收窄。2018–2021 的题常给原始商店包让你砸壳，2023 年后多数直接给 `cryptid=0` 的包，考的是「判定 + 修复 + 符号恢复」；真砸壳题需要越狱机，成本高，出现频率明显下降但判据没变。
- **验证**：`unzip -q app.ipa -d x` 后对 `Payload` 下每个可执行文件跑 `otool -l | grep -A3 LC_ENCRYPTION_INFO`，记录 `cryptid`；dump 后再跑一遍确认全为 0，接着 `strings -a App | head` 能读出可读符号且 Ghidra 打开无 `invalid program`，才算砸壳闭环。

## 攻击链与解题流程

五步是硬依赖：加密状态判错，后面全白做；dump 不完整，静态分析得到的是残缺代码。

### Step 1

**目的**：判定 IPA 是否加密、有哪些 Mach-O、业务可能落在哪个二进制。
**命令**：`unzip -l app.ipa; find Payload -type f -perm +111 | xargs file | grep Mach-O`，再对每个结果跑 `otool -l | grep -A5 LC_ENCRYPTION_INFO`。
**失败分支**：`otool` 缺失 → 用 `jtool2 -l` 或 Python 解析 Mach-O header；`file` 认不出 → 直接看前 4 字节 `cafebabe`/`feedfacf` 判定 FAT/64 位。

### Step 2

**目的**：搭好可 attach 的环境（越狱设备 + frida-server 或 Gadget），并让目标跑起来。
**命令**：`frida-ps -Uai | grep -i <name>`；`frida -U -f <bid> --no-pause` 确认能 attach；必要时先注入反调试绕过脚本。
**失败分支**：attach 报权限 → 目标有 `ptrace(PT_DENY_ATTACH)`，改 spawn + 早期 hook；无越狱设备 → 只能找现成已解密 IPA 或做非加密段分析。

### Step 3

**目的**：把内存中解密后的 `__TEXT` 完整落盘，得到可分析的 Mach-O。
**命令**：`python3 dump.py -u <bid> -o out.ipa`（frida-ios-dump）或 `bagbak <bid>`；dump 后立刻 `otool -l | grep cryptid` 复核。
**失败分支**：dump 出的文件 `cryptid` 仍为 1 → 工具没覆盖全部加密页，改用 bagbak 或手写 Frida 脚本按 `cryptoff/cryptsize` 读；目标中途退出 → 先绕过反调试再 dump。

### Step 4

**目的**：修复 Mach-O 结构并重签，使文件既能被静态工具打开，也能装回设备验证。
**命令**：确认 `cryptid 0` 后用 `codesign -f -s - --entitlements ent.plist Payload/App.app`，由内到外逐层签，再 `zip -qry out.ipa Payload`。
**失败分支**：`codesign` 报 `main executable failed strict validation` → `LC_CODE_SIGNATURE` 偏移未修，换工具重 dump；安装报 `0xe8008015` → 有嵌套二进制漏签，`find` 全量重签。

### Step 5

**目的**：在明文二进制上完成题目要求的提取（算法、密钥、flag 逻辑），并给出可复现结论。
**命令**：`class-dump -H App -o hdr/`；`nm -nm App | swift-demangle | grep -iE "flag|login|decrypt"`；Ghidra 导入后按字符串交叉引用定位。
**失败分支**：关键函数仍在加密段 → 说明 dump 区间不全，回到 Step 3；符号全被 strip → 用 `__swift5_*` 段与字符串 xref 恢复，或动态 hook 反推。

## 常见变体与绕过

- **已砸壳 IPA**：`cryptid 0` 但保留 `SC_Info`；判据是 `strings` 直接可读、`class-dump` 有输出。
- **只加密主二进制**：Extension/Framework 明文；判据是主程序 `cryptid 1` 而 `PlugIns/*.appex` 为 0。
- **Extension 独立加密**：判据是主程序已解密但扩展仍高熵，需单独 dump。
- **dumpdecrypted 失效**：iOS 14+ 注入受限；判据是 `DYLD_INSERT_LIBRARIES` 设置后 `_dyld_image_count` 不变。
- **反调试阻止 dump**：启动即退出；判据是 attach 后进程立刻消失，syslog 有 `ptrace` 记录。
- **分段自解密**：运行时才解密部分页；判据是 dump 后某些函数仍是乱码，但内存里可执行。
- **32 位老 IPA**：页大小 `0x1000`，`LC_ENCRYPTION_INFO`（非 `_64`）；判据是 `file` 显示 `armv7`。
- **FAT 多架构包**：一个文件含多份 Mach-O；判据是 `file` 显示 `Mach-O universal binary`，需按架构分别处理。
- **重签后闪退**：entitlements 与描述文件不匹配；判据是 `codesign -d --entitlements :-` 与 `embedded.mobileprovision` 解析结果不一致。
- **Swift 符号被 strip**：`nm` 只剩少量符号；判据是 `__swift5_types` 段仍存在，可从元数据恢复。
- **FAT 多架构包**：一个文件含多份 Mach-O；判据是 `file` 显示 `Mach-O universal binary`，先 `lipo -thin` 再处理。
- **`cryptsize` 为 0 但 `cryptid` 为 1**：头部异常，多为 patch 残留；判据是 `__TEXT` 可直接读出可读字符串。

## 工具与脚本模板

- `otool -l`：读 load commands，判定 `cryptid` 与 `LC_CODE_SIGNATURE`。
- `jtool2 -l`：不依赖 Xcode 的 Mach-O 查看/修改工具，支持 `-e` 提取段。
- `frida-ios-dump`（`dump.py`）：Frida 砸壳主力，`-l/-u/-o/-H` 四个参数够用。
- `bagbak`：另一套 Frida dump 实现，对 Extension 与多架构支持更好。
- `dumpdecrypted`：老工具，仅老系统/无 Frida 环境时考虑。
- `class-dump`：导 ObjC 头文件，Swift 目标无效。
- `swift-demangle`：Swift 符号还原，常与 `nm` 管道连用。
- `nm -nm`：列符号与地址，配合 demangle 建立符号地图。
- `strings -a -n 6`：明文段的字符串提取。
- `codesign -f -s - --entitlements`：重签，注意由内到外。
- `ldid -S`：越狱环境伪签名。
- `unzip`/`zip -qry`：IPA 解包与重打包，注意 `Payload/` 层级。
- Ghidra/IDA：反编译主力，需装 Swift demangler。
- `lipo -info` / `lipo -thin arm64`：查看与拆分 FAT 包，确保 dump 与分析的架构一致。

```python
# 检查 IPA 内所有 Mach-O 的 cryptid，并输出可读的加密区间；仅用标准库
import struct, sys, zipfile, io

LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C

def walk(data):
    magic = struct.unpack(">I", data[:4])[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):          # FAT
        n = struct.unpack(">I", data[4:8])[0]
        for i in range(n):
            off, size = struct.unpack(">II", data[8 + i * 20 + 8: 8 + i * 20 + 16])
            yield from walk(data[off:off + size])
        return
    if magic not in (0xFEEDFACF, 0xFEEDFACE):
        return
    is64 = magic == 0xFEEDFACF
    ncmds = struct.unpack("<I", data[16:20] if is64 else data[16:20])[0]
    p = 32 if is64 else 28
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[p:p + 8])
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            off, size, cid = struct.unpack("<III", data[p + 8:p + 20])
            yield (cid, off, size)
        p += cmdsize

z = zipfile.ZipFile(sys.argv[1])
for n in z.namelist():
    if n.endswith(".app/") or not n.startswith("Payload/"):
        continue
    b = z.read(n)
    try:
        hits = list(walk(b))
    except Exception:
        continue
    if hits:
        print(n, hits)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `cryptid 0` 但仍看到高熵数据 | 应用层自行加密字符串/资源，与 FairPlay 无关 | 静态找解密函数，别继续砸壳 |
| dump 出的文件一打开就崩 | `LC_CODE_SIGNATURE` 偏移未修 | 换 frida-ios-dump/bagbak，或重算 load command |
| 重签后安装报 `0xe8008015` | 嵌套二进制漏签或 entitlements 不匹配 | 由内到外全量重签，核对三件套 |
| `class-dump` 输出为空 | Swift-only 或符号剥离 | 改 `nm + swift-demangle`，看 `__swift5_*` 段 |
| `dump.py` 找不到 App | bundle id 写错或进程未运行 | `-l` 列全部，再 `-u` 精确匹配 |
| IPv6 网络下连不上 frida-server | 走的是 usbmuxd 而非 IP | 用 `-U`，不要写 `-H 127.0.0.1` |
| 解包后重打包装不上 | `Payload` 目录层级错 | `zip -qry` 从含 `Payload` 的目录执行 |
| 32 位 IPA 按 64 位解析失败 | `LC_ENCRYPTION_INFO` 结构不同 | 按 `file` 结果分支处理 |
| `cryptsize` 为 0 但 `cryptid` 为 1 | 头部字段异常，多为 patch 残留 | 按未加密处理，先验证 `__TEXT` 是否可读 |
| 重签后扩展不加载 | 扩展依赖的 Framework 未签或未更新 | 按依赖顺序由内到外全部重签 |

验证判据（达到才算通过）：

- 验证：dump 后 `otool -l` 显示 `cryptid 0`，且 `strings` 能读出可读的 ObjC/Swift 符号，才算砸壳成功。
- 验证：Ghidra 打开无 «invalid program» 报错，函数列表数量与原包规模相当，才算 Mach-O 结构完整。
- 验证：重签后的 IPA 能 `ideviceinstaller -i` 安装并启动，才算重签闭环。
- 验证：`codesign -dv --verbose=4` 的 `Identifier` 与 `CFBundleIdentifier` 一致，才算签名对象正确。
- 验证：Extension 的 `cryptid` 也归零且能被 `nm` 读出符号，才算多 Mach-O 全部处理完。
- 验证：`lipo -info` 输出单一架构或已按架构拆分，才算 dump 目标明确、结论可复现。

## 进阶方向

- 对比 frida-ios-dump 与 bagbak 在含 Extension 的包上的输出差异，量化「漏 dump」的判定方法。
- 研究 `__swift5_types` 元数据布局，写一个不依赖 demangler 的类型名恢复脚本。
- 在 iOS 16/17 上验证 `DYLD_INSERT_LIBRARIES` 的实际限制边界，给出 dumpdecrypted 可行的最后版本。
- 分析 `LC_CODE_SIGNATURE` 与 `__LINKEDIT` 的耦合，手工修一个被截断的 dump 并验证可加载。
- 研究 App Store thinning 对 IPA 架构的影响，比较 ipsw 提取与商店下载两条来源的差异。
- 构建自动化流水线：解包 → 逐 Mach-O 判定 → dump → 重签 → 符号恢复，输出可复现报告。
- 对比不同工具在「只加密部分页」的包上的输出差异，给出「dump 是否完整」的静态判据（`cryptsize` 与文件页数比对）。

## 参考来源

- frida-ios-dump：https://github.com/AloneMonkey/frida-ios-dump （访问于 2026-12-13）
- dumpdecrypted：https://github.com/stefanesser/dumpdecrypted （访问于 2026-12-13）
- bagbak：https://github.com/ChiChou/bagbak （访问于 2026-12-13）
- class-dump：https://github.com/nygard/class-dump （访问于 2026-12-13）
- apple-oss-distributions/dyld：https://github.com/apple-oss-distributions/dyld （访问于 2026-12-13）
- Apple Platform Security：https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- ipsw.me（固件与系统镜像）：https://ipsw.me/ （访问于 2026-12-13）
- Ghidra：https://github.com/NationalSecurityAgency/ghidra （访问于 2026-12-13）
