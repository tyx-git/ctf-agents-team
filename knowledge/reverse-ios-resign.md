---
title: "CTF Reverse - iOS 重签名：entitlements 与签名校验"
categories: ["reverse"]
topics:
  - "IPA 结构与重打包"
  - "代码签名超块与 cdhash"
  - "描述文件与设备授权"
  - "entitlements 提权与越狱检测"
signals:
  - "目标为 .ipa，Payload/*.app/ 内含 embedded.mobileprovision 与 _CodeSignature/CodeResources"
  - "Mach-O 有 LC_CODE_SIGNATURE（0x1D），__LINKEDIT 尾部出现 CodeDirectory 魔术 0xfade0c02"
  - "strings 出现 get-task-allow、application-identifier、com.apple.security.application-groups"
  - "启动即闪退，控制台有 invalid signature 或 killed: 9"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - iOS 重签名：entitlements 与签名校验

> **适用版本**：iOS 12–18 的 arm64 / arm64e 二进制，Xcode 14–16 的 codesign 与 security 工具，ldid 2.1.5-procursus7，insert_dylib / optool / frida-ios-dump 常见发行版
> **最后更新**：2026-12-10
> **覆盖**：IPA 与 App bundle 结构、代码签名超块的四个子 blob、描述文件解码与三类分发差异、逐层重签名流程、entitlements 提权与越狱/反调试检测的绕过
> **参考**：Apple Code Signing Guide、Apple Entitlements 文档、ldid 与 insert_dylib 源码、Mach-O 加载命令定义、iOS 应用安全公开笔记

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

**信号一：容器就是 IPA，而不是普通压缩包**

`unzip -l` 的输出里出现 `Payload/` 前缀，其下只有一个（严格说至少一个）`*.app/` 目录，目录内并列 `Info.plist`、与目录同名的主二进制、`_CodeSignature/CodeResources`。只要看到 `embedded.mobileprovision`，就说明这是非 App Store 渠道分发的包，描述文件决定了它能装到哪些设备、带哪些能力。若没有 `Payload/` 而是直接给出 `*.app` 目录，按同样结构处理，只是少了打包一步。

**信号二：签名段存在且可定位**

`otool -l` 里出现 `LC_CODE_SIGNATURE`（cmd 值 `0x1D`），它的 `dataoff/datasize` 指向 `__LINKEDIT` 段内的签名 blob，blob 开头是超级块魔术 `0xfade0cc0`。用 `xxd` 在 `__LINKEDIT` 尾部搜 `fade0c02` 能找到 CodeDirectory 本体。没有 `LC_CODE_SIGNATURE` 的 Mach-O 是未签名的裸二进制，重签名时属于“首次签名”而非“替换签名”。

**信号三：entitlements 与描述文件可直接读出**

`strings -a` 主二进制能命中 `get-task-allow`、`application-identifier`、`com.apple.security.application-groups`，说明 entitlements 以 XML plist 形式嵌在签名里。`security cms -D -i embedded.mobileprovision` 能解出明文 plist，里面同样有一份 `Entitlements`，两份必须相容。这两处都能读到时，题目基本就是“重签名 + 改能力”路线。

**信号四：运行期错误码指向签名而不是逻辑**

App 一启动就退出，`idevicesyslog` 或 Xcode 控制台出现 `invalid signature`、`killed: 9`、`Code Signature Invalid`，或是安装阶段报 `A valid provisioning profile for this executable was not found`。这类报错说明校验发生在加载/安装路径上，改代码逻辑没用，必须处理签名、描述文件或 entitlements 三者之一。

## 核心知识点

### 1. IPA 结构：zip 里的 Payload 树

IPA 本质是一个 zip，根下 `Payload/` 目录里放 `*.app` bundle，bundle 内部才是真正的可执行体与资源。

- `Info.plist`：两态。首 8 字节为 `bplist00` 是二进制 plist，以 `<?xml` 开头是文本 plist；`plutil -convert xml1` 与 `plutil -convert binary1` 可互转，改完必须重签。
- 主二进制：文件名以 `CFBundleExecutable` 为准，不一定等于 `.app` 目录名，混淆包常在这两者上做手脚。
- `Frameworks/`：Swift 标准库与三方 `.framework` / `.dylib`，每个都是独立待签的 Mach-O，重签名时逐个处理。
- `PlugIns/`：`.appex` 扩展（分享、通知、键盘），是嵌套 bundle，需单独签名。
- `Watch/`：watchOS 配套 app，再嵌套一层 `.app`，同样要签。
- `Assets.car`：编译后的 asset catalog，`assetutil --info` 可列出里面的图片名与元数据，flag 有时藏在这里。
- `_CodeSignature/CodeResources`：资源哈希清单，记录每个资源文件的 SHA 与规则，主包签名时生成。
- `SC_Info/`：FairPlay 加密包的密钥信息，出现它多半意味着二进制被加密，`cryptid` 非 0。
- `PkgInfo`、`*.lproj/`：无关紧要但会进资源封条，删资源后必须重签。

判据：`unzip -l target.ipa | grep -c 'Payload/'` 大于 0 且存在 `_CodeSignature`，即可确认这是可重打包的 IPA。

### 2. 代码签名结构：一个超级块，四个子 blob

`LC_CODE_SIGNATURE` 的 `dataoff` 指向 `__LINKEDIT` 内一段连续区域，区域首部是 big-endian 的超级块：

```
0xfade0cc0  SuperBlob: magic, length, count，随后 count 个 {u32 type, u32 offset}
  0xfade0c02  CodeDirectory    ← cdhash 的来源，内核与 amfid 只看这块
  0xfade0c01  Requirements     ← designated requirement，描述“谁签的才算数”
  0xfade0c00  ResourceDir      ← 资源封条，指向 CodeResources 的哈希
  0xfade7171  Entitlements     ← XML plist，能力声明
  0xfade7172  DER entitlements ← iOS 15+ 的二进制编码，校验更严
```

CodeDirectory 的关键字段：`version`、`flags`、`hashOffset`、`identOffset`、`nSpecialSlots`、`nCodeSlots`、`codeLimit`、`hashSize`、`hashType`（1=SHA1，2=SHA256）、`pageSize`（log2，`0xC` 即 4 KB）、`teamOffset`。高版本还追加 `execSegBase/execSegLimit`、`runtime`、`linkage*` 等字段，解析时按 `version` 分支读。

哈希覆盖范围分两类：特殊槽从 -1 开始向前排（-1 是 Info.plist、-2 是 Requirements、-3 是 ResourceDir），代码槽按 `pageSize` 对 `__TEXT` 逐页哈希，`codeLimit` 界定被哈希的字节上限（通常到签名区之前）。

`cdhash` 是对整个 CodeDirectory blob 再做一次哈希得到，`codesign -dvvv` 里显示为 `CDHash=`，Xcode 与内核用同一套值索引签名缓存；`Team ID` 是 `teamOffset` 指向的 10 字符团队标识，同时出现在签名证书的 OU 字段里。最外层是 CMS（PKCS#7 SignedData），用 Apple 签发的证书对 CodeDirectory 的哈希签名，证书链决定“是否被 Apple 认可”。

### 3. 描述文件：CMS 包着的授权清单

`embedded.mobileprovision` 不是 plist 文件，而是 PKCS#7 SignedData，内部 payload 才是 XML plist。`security cms -D -i` 解密展开后可直接看字段：

```
AppIDName / ApplicationIdentifierPrefix / TeamIdentifier / TeamName
UUID / Name / CreationDate / ExpirationDate / TimeToLive / Version
ProvisionedDevices        ← 允许安装的设备 UDID 列表，企业包与商店包没有
ProvisionsAllDevices      ← true 表示企业内部分发，不限设备
DeveloperCertificates     ← 允许签名的证书（base64 DER）
Entitlements              ← 该描述文件授予的能力上限
```

三类分发的差异决定重签名能不能成功：开发描述文件有 `ProvisionedDevices` 且 `get-task-allow=true`，可调试；Ad Hoc 有设备列表但通常 `get-task-allow=false`；企业描述文件 `ProvisionsAllDevices=true`、无设备列表，任何设备可装；App Store 描述文件无设备列表、无 `get-task-allow`，只能走商店安装。

安装期校验链：描述文件未过期 → 设备 UDID 在列表内（或企业/商店包跳过）→ App 的 entitlements 是描述文件 `Entitlements` 的子集 → 签名证书在 `DeveloperCertificates` 内。任一条不满足，`installd` 直接拒绝，报错文本会指明是哪一条。

判据：`ExpirationDate` 过期是最常见的“改了没反应”，先查时间再查逻辑。

### 4. 重签名流程：由内向外，最后封主包

重签名的顺序由签名语义决定：主 `.app` 的签名会生成 `_CodeSignature/CodeResources`，把当时目录下所有资源的哈希封进去。所以必须先签完所有嵌套 Mach-O，最后签主包，反过来会让封条与被封内容对不上。

- 先删旧的 `_CodeSignature/` 与旧 `embedded.mobileprovision`，避免残留哈希干扰。
- 替换成自己的描述文件，或干脆走 ad-hoc 不依赖描述文件（需越狱机）。
- 逐个签 `Frameworks/` 下的 `.framework` 与 `.dylib`，再签 `PlugIns/*.appex`、`Watch/*.app`，每个都用 `codesign -f -s <身份> --timestamp=none`。
- 需要额外能力时用 `--entitlements ent.plist` 注入，注意注入内容必须是描述文件 `Entitlements` 的子集，否则安装期被拒。
- 主包最后签：`codesign -f -s <身份> --entitlements ent.plist MyApp.app`。
- ad-hoc 路线：`codesign -f -s -` 或 `ldid -S`，`ldid -S ent.plist` 可一步嵌入 entitlements，不需要描述文件。
- 验证用 `codesign -dvvv --entitlements :- MyApp.app` 与 `codesign --verify --deep --strict`；`--deep` 只用于验证，不要用它签名。
- 重新打包：`zip -qry out.ipa Payload`，注意保持 `Payload/` 在 zip 根。

顺序错误的典型症状是安装成功但启动闪退，日志给 `invalid signature`——因为嵌套库的哈希已被主包的旧封条固定。

### 5. 越权绕过：get-task-allow、调试与检测点

`get-task-allow` 是整条链上最值钱的一个布尔值：它为 true 时任务端口对调试器开放，`debugserver`、`lldb`、`frida` 才能 attach。它必须同时出现在签名 entitlements 和描述文件 `Entitlements` 里，缺一处都无效。

反调试在用户态通常用 `ptrace(PT_DENY_ATTACH, 0, 0, 0)`，一旦调用，后续 attach 直接被内核拒绝；绕法是 hook `ptrace` 让其返回 0，或直接 patch 调用点。

越狱检测的常见探针：

- 文件路径：`/Applications/Cydia.app`、`/Library/MobileSubstrate/MobileSubstrate.dylib`、`/bin/bash`、`/usr/sbin/sshd`、`/private/var/lib/apt`、`/etc/apt`。
- `fork()`：沙盒内正常 App 无法 fork，返回大于等于 0 即判定越狱。
- `sysctl(KERN_PROC, KERN_PROC_PID, getpid())` 读 `kinfo_proc.kp_proc.p_flag`，与 `P_TRACED`（`0x800`）按位与，非 0 说明被调试。
- `canOpenURL:` 探测 `cydia://` 之类私有 scheme。
- 遍历 `_dyld_image_count` / `_dyld_get_image_name`，看是否加载了 Substrate、FridaGadget、libhooker。
- 尝试往 `/private/jailbreak.txt` 写文件，成功即越狱。
- `dlopen` 白名单：只允许加载系统库时，检测私有库能否被打开。

对抗手段是同一层替换：hook `stat`/`access`/`fopen`/`fileExistsAtPath:` 让路径探测全部失败，hook `fork` 返回 -1，hook `sysctl` 抹掉 `P_TRACED` 位，或者静态 patch 掉检测分支与字符串。静态检测改字符串即可，动态检测必须 hook，两者混用时优先断在检测函数入口看返回值。

### 6. 常见题型：改哪里、为什么闪退、flag 在哪

- 改 `Info.plist` 绕过设备限制：改 `MinimumOSVersion`、`UIRequiredDeviceCapabilities`、`UISupportedDevices` 后必须重签，否则 slot -1 的哈希对不上，安装期就报签名无效。
- 重签名后 Keychain 读不到：`keychain-access-groups` 随签名变化，旧数据属于原团队前缀；要么在 entitlements 里补上原 group 并让描述文件允许，要么直接读 App 自己写入的新条目。
- 静态检测与动态检测的绕过方式不同：前者改二进制里的路径字符串或比较常量，后者必须 hook 运行时函数，改字符串毫无作用。
- patch `__TEXT` 后 `cdhash` 变化：内核按页校验，改一个字节就整页失配，进程被 `SIGKILL`（日志 `killed: 9`）；ad-hoc 重签可让新哈希自洽。
- 给的是 App Store 加密包：`LC_ENCRYPTION_INFO_64` 的 `cryptid` 为 1，静态看不到真实指令，必须先砸壳再分析。
- flag 位置：`Assets.car`、`Info.plist` 自定义键、`Documents/` 下的 plist、Keychain 条目、`NSUserDefaults` 的 plist，四类覆盖大多数题。

## 攻击链与解题流程

### Step 1：解包并测绘 bundle 树

**目的**：确认是 IPA、找出主二进制与所有嵌套 Mach-O，避免漏签导致启动失败。
**命令**：`unzip -o target.ipa -d work && find work/Payload -name '*.app' -maxdepth 2`，再 `find work -name '*.dylib' -o -name '*.framework' -o -name '*.appex'`。
**失败分支**：没有 `Payload/` 说明给的是裸 `.app` 或已解包目录，直接在 `.app` 上操作；`unzip` 报错则试 `7z x` 或 `ditto -x -k`。

### Step 2：读出签名与 entitlements

**目的**：拿到 `CDHash`、签名身份、Team ID 和当前能力集，判断是“改代码”还是“改能力”。
**命令**：`codesign -dvvv --entitlements :- Payload/App.app`，配合 `otool -l App | grep -A4 LC_CODE_SIGNATURE` 定位 `dataoff/datasize`。
**失败分支**：报 `code object is not signed at all` 说明裸二进制，直接进 Step 4 做首次签名；entitlements 为空则从描述文件里取。

### Step 3：解描述文件，核对三类授权

**目的**：确认设备列表、过期时间与能力上限，决定能否复用原描述文件。
**命令**：`security cms -D -i Payload/App.app/embedded.mobileprovision > profile.plist`，再 `plutil -p profile.plist` 看 `ProvisionedDevices`、`ExpirationDate`、`Entitlements`。
**失败分支**：`security: CMS_decoder` 报错说明文件被截断或不是 CMS，用 `openssl pkcs7 -inform DER -print_certs` 兜底；过期就换自己的描述文件。

### Step 4：由内向外逐层重签

**目的**：让所有 Mach-O 的签名自洽，并把需要的能力注入进去。
**命令**：先 `codesign -f -s "$IDENT" --timestamp=none Frameworks/*.dylib`，再签 `.appex`、`Watch`，最后 `codesign -f -s "$IDENT" --entitlements ent.plist --timestamp=none Payload/App.app`。
**失败分支**：`code object is not signed at all` 出现在嵌套库上说明漏签，回到 `find` 结果补签；`errSecInternalComponent` 多为钥匙串未解锁，`security unlock-keychain` 后重试。

### Step 5：验证并动态确认

**目的**：确认签名链完整、能力生效、程序能跑起来。
**命令**：`codesign --verify --deep --strict --verbose=2 Payload/App.app`，装机后 `idevicesyslog | grep -iE 'signature|amfid|kill'` 观察启动日志。
**失败分支**：`invalid signature` 优先查签名顺序与残留 `_CodeSignature`；能装但闪退且无签名报错，转去查越狱检测与反调试。

## 常见变体与绕过

- **企业证书不可用时的 ad-hoc**：`codesign -f -s -` 或 `ldid -S` 生成无证书签名，只能装越狱机；优点是无需描述文件，`get-task-allow` 可任意注入。
- **只改资源不改代码**：改 `Assets.car`、本地化字符串、`Info.plist` 键值，仍需重签主包，否则资源封条失配。
- **注入动态库**：`insert_dylib` 往 `LC_LOAD_DYLIB` 插一条加载命令，`optool` 做同样的事但支持 arm64e；注入后必须重签，且 `--entitlements` 要保留原能力。
- **砸壳后再重签**：App Store 包先 `frida-ios-dump` 从内存 dump 出解密段，替换原二进制后重签，`cryptid` 归零。
- **越狱检测静态 patch**：把 `Cydia` 字符串改成等长垃圾、把 `fork` 返回值比较改成恒假，改完重签。
- **越狱检测动态 hook**：Frida 脚本 hook `stat`、`access`、`fork`、`sysctl`、`-[NSFileManager fileExistsAtPath:]`，一把拦掉全部探针。
- **描述文件伪造**：把 `ProvisionedDevices` 加上自己设备 UDID 再自签，仅对越狱机或已破 amfid 的环境有效，正常机校验证书链会失败。
- **改 `Info.plist` 绕最低版本**：降 `MinimumOSVersion` 让老系统可装，代价是要连带处理新 API 的可用性判断。

## 工具与脚本模板

解包与结构测绘：

    unzip -o target.ipa -d work
    APP=$(find work/Payload -maxdepth 1 -name '*.app' | head -1)
    find "$APP" -maxdepth 2 -type d | sort
    plutil -p "$APP/Info.plist" | head -40

读签名与能力：

    codesign -dvvv --entitlements :- "$APP" 2>&1 | head -60
    codesign -d --requirements - "$APP"
    otool -l "$APP/$(plutil -extract CFBundleExecutable raw "$APP/Info.plist")" | grep -A4 LC_CODE_SIGNATURE
    xxd -s $((DATAOFF)) -l 64 "$BIN"

解描述文件：

    security cms -D -i "$APP/embedded.mobileprovision" > profile.plist
    plutil -p profile.plist | grep -E 'ExpirationDate|ProvisionedDevices|get-task-allow'
    openssl pkcs7 -inform DER -in "$APP/embedded.mobileprovision" -print_certs -noout

重签与注入：

    codesign -f -s "$IDENT" --timestamp=none "$APP/Frameworks/"*.dylib
    codesign -f -s "$IDENT" --entitlements ent.plist --timestamp=none "$APP"
    ldid -S ent.plist "$BIN"          # ad-hoc，直接嵌 entitlements
    ldid -e "$BIN"                    # 导出已嵌入的 entitlements
    insert_dylib --inplace --weak @executable_path/Frameworks/hook.dylib "$BIN"
    optool install -c load -p @executable_path/Frameworks/hook.dylib -t "$BIN"

静态分析与 dump：

    frida-ios-dump -H 127.0.0.1 -u root -p 22 com.example.app
    class-dump -H "$BIN" -o headers/
    nm -m "$BIN" | grep -i 'jailbreak\|ptrace\|sysctl'

越狱与反调试拦截（Frida）：

    ptrace = Module.findExportByName(null, "ptrace")
    Interceptor.replace(ptrace, new NativeCallback(() => 0, "int", ["int", "int", "void*", "int"]))
    Interceptor.replace(Module.findExportByName(null, "fork"), new NativeCallback(() => -1, "int", []))
    Interceptor.attach(Module.findExportByName(null, "stat"), { onEnter(args) { log("stat " + args[0].readUtf8String()) } })

反编译：Hopper 直接 Open 选 Mach-O，Ghidra 用 `File > Import` 选 `iOS Mach-O` loader，两者都能识别 `__TEXT`/`__DATA_CONST` 与 ObjC 元数据；arm64e 的指针认证在 Hopper 里显示为 `ptrauth` 注解，交叉引用可能断，遇到时改用 Ghidra 并关闭指针认证解释。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 安装报 "A valid provisioning profile" 找不到 | 描述文件被删或与签名证书不匹配 | 重新放回 `embedded.mobileprovision`，确认证书在 `DeveloperCertificates` 内 |
| 装上了但一启动就 `killed: 9` | 改过 `__TEXT` 或资源，`cdhash` 与页面哈希失配 | 对整个 `.app` 重新签名，别只手改二进制 |
| `codesign -d` 读不到 entitlements | 二进制是 ad-hoc 且未嵌入，或签名被破坏 | 用 `ldid -e` 导出，或从描述文件 `Entitlements` 反推 |
| 重签后 Keychain 读旧数据为空 | `keychain-access-groups` 随签名身份变化 | 在 entitlements 补原 group，或改读 App 新写入的条目 |
| `security cms -D` 输出为空 | 文件不是 CMS，可能是纯 plist 或被截断 | `file` 看类型，`openssl pkcs7` 兜底解析 |
| Frida attach 失败 | `get-task-allow` 为 false 或 `ptrace(PT_DENY_ATTACH)` 生效 | 重签时注入 `get-task-allow=true`，并 hook `ptrace` 返回 0 |

验证顺序建议固定为：`codesign --verify --deep --strict` 通过 → 装机成功 → 启动不闪退 → `idevicesyslog` 无签名相关报错。任一步失败都回到对应层，不要在逻辑层猜。

## 进阶方向

- 读 ldid 源码里 CodeDirectory 的序列化顺序，手写一个最小签名器，理解 `hashOffset` 与 `nSpecialSlots` 的排布。
- 研究 amfid 的校验路径与 `cdhash` 缓存机制，解释为什么 ad-hoc 签名在越狱机上能过。
- 用 `codesign -d --entitlements` 对比同一 App 在开发包与商店包中的能力差异，归纳哪些能力只在企业证书下可用。
- 分析 arm64e 的指针认证对重签名的影响：`__AUTH` 段与 `__auth_got` 的签名指针是否会因重签失效。
- 把越狱检测探针做成可复用的 Frida 拦截脚本集，按“文件、进程、调试、镜像”四类归档。
- 关注 Swift 运行时与 `Frameworks/` 内动态库的重签顺序，嵌套层级越深越容易漏签。

## 参考来源

- Apple Developer Documentation：Code Signing Guide 与 Entitlements 参考页
- Apple Developer Documentation：Provisioning Profile 与 App 分发方式说明
- ldid 项目源码与其对 CodeDirectory 字段的解析实现
- insert_dylib 与 optool 项目源码中的 Mach-O 加载命令改写逻辑
- Frida 官方文档中 iOS 注入与 `frida-ios-dump` 的使用说明
- 《iOS Application Security》与公开的越狱检测探针清单整理
