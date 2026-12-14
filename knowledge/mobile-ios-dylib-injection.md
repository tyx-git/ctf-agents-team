---
title: "CTF Mobile - iOS dylib 注入与重签名"
categories: ["mobile"]
topics:
  - "Mach-O load command 结构与 LC_LOAD_DYLIB 修改"
  - "DYLD_INSERT_LIBRARIES 的生效条件与 __RESTRICT 限制"
  - "codesign/entitlements 重签名流程与嵌套签名顺序"
  - "FridaGadget 与自定义 dylib 两条注入路线"
  - "注入检测、iOS 14+ 限制与注入后调试"
signals:
  - "二进制存在 LC_ENCRYPTION_INFO_64 且 cryptid=1"
  - "存在 __RESTRICT 段或 __restrict 节"
  - "codesign -d --verbose 显示 CS_RESTRICT/CS_HARD 标志"
  - "Frameworks 目录存在第三方 dylib 而 otool -L 未列出"
  - "otool -L 出现 @executable_path/Frameworks/ 形式的加载项"
  - "App 启动即 dyld 报 code signature invalid"
  - "embedded.mobileprovision 与 bundle id/Team 不匹配"
load_when: "目标需要注入动态库、补环境或绕过检测但缺少调试入口时加载本文"
---

# CTF Mobile - iOS dylib 注入与重签名

> **适用版本**：iOS 9–18（iOS 13+ dyld3 共享缓存、iOS 14 起签名校验收紧、iOS 15+ dyld4 启动路径变化）
> **最后更新**：2026-12-13
> **覆盖**：Mach-O 注入点、dyld 注入条件、重签名与 entitlements、FridaGadget 打包、注入检测与调试
> **参考**：Apple Code Signing Services、Apple Platform Security、dyld 开源实现、Frida Gadget 文档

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

拿到 ipa 后先判断「这个包能不能注入、注入后能不能跑」，再动手改 Mach-O：

- **看到 `LC_ENCRYPTION_INFO_64` 且 `cryptid=1`**：二进制仍被 App Store 加密，直接改 load command 会破坏 FairPlay 页，必须先解密。
- **看到 `__RESTRICT` 段 / `__restrict` 节**：说明编译时加了反注入标记，`DYLD_INSERT_LIBRARIES` 对该二进制失效，只能改文件加载项。
- **`codesign -d --verbose=4` 显示 `CS_RESTRICT` 或 `CS_HARD`**：说明是平台二进制或被 AMFI 标记，运行期注入基本不可行。
- **看到 `Frameworks/` 下已有第三方 dylib**：说明工程本来就用动态库，注入点可复用既有 `LC_LOAD_DYLIB` 与签名结构。
- **`otool -L` 出现 `@executable_path/Frameworks/`、`@rpath/` 前缀**：说明加载路径可预测，新增一条同类加载项最不容易踩坑。
- **看到 `embedded.mobileprovision` 的 `application-identifier` 与目标 bundle id 不一致**：说明包被改过，重签前要先对齐 Team 与 bundle id。
- **启动即报 `code signature invalid` 或 `dyld: Library not loaded`**：分别对应签名链断裂与路径写错，处理顺序是先修加载路径再补签。
- **看到 App 内做了 `_dyld_image_count` 巡检**：说明注入会被运行时发现，需要同时准备隐藏或改名策略。
- **看到 `LC_LOAD_WEAK_DYLIB` 加载自家 SDK**：说明弱加载模式可用，注入时同样用 weak 可避免库缺失导致启动失败。
- **看到 Swift 项目且 `Frameworks` 含 `libswift*`**：注入库若也依赖 Swift 运行时，要注意版本冲突与 `@rpath` 解析。

命中后的决策路径：

- 加密未解 → 先走解密（dumpdecrypted/frida-ios-dump），别在密文上打补丁。
- 有 `__RESTRICT` 或 `CS_RESTRICT` → 放弃运行期注入，改「重签名 + 静态插 dylib」。
- 只想调试不落地 → 用 FridaGadget 打包，省去自己写加载逻辑。
- 需要绕过某个检测 → 优先写小 dylib 只 hook 一个方法，减少被完整性与镜像巡检发现。
- 没有开发者证书 → 用 TrollStore 或企业证书路线，但注意版本与设备约束。
- 只拿到 `.app` 没 ipa → `xcrun simctl` 装模拟器验证逻辑，再回真机做签名验证。

按序执行的补测清单（命中即止）：

1. `unzip -l target.ipa | head` 看结构与 `Payload/*.app/Frameworks`。
2. `otool -l Payload/*.app/<bin> | grep -A4 -E 'LC_ENCRYPTION_INFO|__RESTRICT|LC_LOAD_DYLIB'`。
3. `codesign -d --entitlements :-` 与 `codesign -dvvv` 看签名与 flags。
4. `security cms -D -i embedded.mobileprovision | plutil -p -` 看 Team、bundle id、有效期。
5. `otool -L` 对照 `Frameworks/*.dylib`，确认加载路径实际指向。
6. 模拟器先跑一次：`xcrun simctl install booted out/Payload/Target.app`，把逻辑问题与签名问题分开。

## 核心知识点

### Mach-O 结构与 load command 注入点

- 64 位 Mach-O 魔数 `0xFEEDFACF`（文件头字节 `CF FA ED FE`），FAT 包为 `0xCAFEBABE`；`file` 命令可直接区分。
- 头部 `ncmds`/`sizeofcmds` 与新加载项强相关：手工插入命令必须同步改这两个字段，否则 dyld 解析错位。
- `LC_LOAD_DYLIB`（0xC）是"启动即加载"，`LC_LOAD_WEAK_DYLIB`（0x80000018）缺失时不报错，`LC_REEXPORT_DYLIB`（0x8000001F）用于转发符号。
- 每条 dylib 命令内含 `dylib.name` 的 `lc_str` 偏移，字符串本体放在命令尾部的填充区，改路径时要连长度一起改。
- `LC_RPATH`（0x8000001C）决定 `@rpath` 的展开顺序；注入到 `Frameworks/` 时通常只需 `@executable_path/Frameworks/x.dylib`，不必加 rpath。
- `LC_CODE_SIGNATURE`（0x1D）指向签名数据，任何字节改动都会让它失效，改完必须重签。
- `LC_ENCRYPTION_INFO_64`（0x2C）的 `cryptid` 为 1 表示加密，`cryptoff/cryptsize` 给出加密区间；直接在加密区打补丁会产出无法加载的二进制。
- `LC_MAIN`（0x80000028）指向入口，与注入无关但常被用来定位 `main` 做 patch。
- `LC_DYLD_INFO_ONLY`（0x80000022）与 `LC_DYLD_CHAINED_FIXUPS` 决定绑定信息位置；手改 Mach-O 时不要动这些段的大小字段。
- `otool -l` 输出的 `cmdsize` 必须 8 字节对齐，插入命令时按 8 向上取整，否则整体偏移全错。

```bash
otool -l Payload/Target.app/Target | grep -A5 -E 'LC_LOAD_DYLIB|LC_RPATH|LC_ENCRYPTION_INFO_64'
otool -L Payload/Target.app/Target          # 直接看依赖列表与路径
jtool2 -l Payload/Target.app/Target         # 逐条命令 + 文件偏移，便于手改
```

### DYLD_INSERT_LIBRARIES 的生效条件

- 环境变量注入依赖 dyld 在三处检查：目标进程是否带 `__RESTRICT`、是否被 AMFI 标记 `CS_RESTRICT`、是否启用了 hardened runtime。
- iOS 上 App Store 分发的二进制由 AMFI 标记为平台受限，`DYLD_INSERT_LIBRARIES` 被忽略；模拟器不校验，所以「模拟器能注入、真机不行」是常态。
- `__RESTRICT` 段的 `__restrict` 节是最早的反注入手段，dyld 读到即跳过所有插入库；用 `otool -l | grep -A2 __RESTRICT` 一秒判断。
- 越狱设备通过 patch `amfid` 与关闭签名校验，让 `DYLD_INSERT_LIBRARIES` 对所有进程生效，这也是 `frida-server` 依赖的环境。
- 非越狱设备上唯一稳定路线是「静态插入 `LC_LOAD_DYLIB` + 完整重签」，运行时改环境变量基本走不通。
- `DYLD_PRINT_LIBRARIES=1` 可在模拟器上确认注入是否发生，输出里能看到每个被加载镜像的路径。
- `DYLD_FRAMEWORK_PATH`/`DYLD_LIBRARY_PATH` 会改变搜索顺序，可用于在模拟器里替换系统库做实验，但真机同样受限。

### 重签名流程与嵌套顺序

- 顺序永远是「最内层先签」：`Frameworks/*.dylib` → `Frameworks/*.framework` → `PlugIns/*.appex` → 主 `.app`，反了会被外层签名覆盖。
- 每个 dylib 需要有效签名，`codesign -f -s "Apple Development: xxx" --timestamp=none Frameworks/x.dylib`；用 `-` 做 ad-hoc 仅越狱机可用。
- 主 App 签名必须带 `--entitlements`，且 entitlement 必须是 provisioning profile 的子集，否则安装报 `Entitlements not matching`。
- bundle id 改了就同步改 profile 与 entitlements，`application-identifier` 必须等于 `TeamID.BundleID`。
- `embedded.mobileprovision` 要一起放进 `Payload/App.app/`，且其中的 `ProvisionedDevices` 必须包含目标设备 UDID。
- `security cms -D -i embedded.mobileprovision` 可解出 plist，检查 `ExpirationDate`、`TeamIdentifier`、`get-task-allow`。
- 调试用 `get-task-allow=true`，但 App Store 分发版本是 false；重签时若保留 false，`lldb` attach 会被拒。
- `ldid -S ent.plist` 生成伪签名，只对越狱/关闭校验的设备有效，优点是无需证书、可脚本化。
- iOS 14 起对 App 内嵌动态库的 Team 一致性校验更严，跨 Team 的 dylib 直接导致启动失败，注入库必须用同一证书签。
- 重签后 `codesign --verify --deep --strict` 应无输出；`--deep` 会递归检查，是验证嵌套顺序的最快手段。

```bash
# 嵌套重签：由内到外，最后验签
APP=Payload/Target.app
codesign -f -s "$CERT" "$APP/Frameworks/inject.dylib"
for f in "$APP"/Frameworks/*.framework; do codesign -f -s "$CERT" "$f"; done
codesign -f -s "$CERT" --entitlements ent.plist "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
```

### 注入方式：静态加载项与 Gadget 打包

- `insert_dylib --inplace --weak @executable_path/Frameworks/inject.dylib <bin>`：直接新增弱加载命令，失败不阻塞启动，是最常用的静态注入。
- `optool install -c load -p @executable_path/Frameworks/inject.dylib -t <bin>`：另一套实现，支持 `-c load/weak` 切换命令类型。
- 手工路线：追加命令 → 改 `ncmds`/`sizeofcmds` → 修正 `__LINKEDIT` 偏移 → 重签；任何一步错位都会 `dyld: malformed mach-o`。
- `install_name_tool -add_rpath @executable_path/Frameworks <bin>` 只在需要 `@rpath` 解析时使用，滥用会让签名段错位。
- FridaGadget 路线：把 `FridaGadget.dylib` 放进 `Frameworks/`，插入 `LC_LOAD_DYLIB`，再放 `FridaGadget.config`（`interaction: listen` + 端口）。
- Gadget 的优点是自带 JS 运行时，注入后无需另起 `frida-server`；缺点是库体积大、特征明显，易被镜像巡检发现。
- IPAPatch 类工具把上述步骤脚本化：解包 → 注入 → 重签 → 打包，适合批量做题。
- 只改 `Info.plist`（如 `UIFileSharingEnabled`）不算注入，但常与注入组合使用以便导出文件。

### 注入检测与运行期可见性

- 注入后 `_dyld_image_count()` 会增加，遍历 `_dyld_get_image_name` 能看到 dylib 路径，这是最基础的检测。
- 检测常用关键字：`FridaGadget`、`frida`、`inject`、`substrate`、`cycript`；也可以检测镜像数量是否超出白名单。
- 完整性检测会重算 `__TEXT` 的哈希或比对 `LC_CODE_SIGNATURE`，静态插库必然改变这些值。
- 检测 `__RESTRICT` 是否被移除、`CS_RESTRICT` 是否被改，也是常见反注入手段。
- 绕过思路：注入库改名 + 改 `LC_ID_DYLIB` 内的 install name；或把代码塞进已有框架而不是新增镜像。
- 越狱环境下可用 `fishhook` 在 `dyld` 层隐藏镜像，但实现复杂且对 dyld4 兼容性差。
- 若 App 在校验失败时只降级功能而不退出，可用「先绕过检测再注入」的顺序，避免启动即崩。

### iOS 14+ 限制与注入后调试

- iOS 14 起设备对「未与主程序同 Team 签名」的内嵌库拒绝加载，错误通常表现为 `code signature invalid` 而非 `library not loaded`。
- iOS 15+ 使用 dyld4，启动闭包（closure）预计算与缓存机制变化，手工改 Mach-O 后可能需要清缓存或重装才能生效。
- 开发模式（Developer Mode，iOS 16+ 需在设置里开启）与 `get-task-allow` 是 `lldb` attach 的前提。
- 调试命令：`xcrun devicectl device process launch --console --device <UDID> <bundle>`；attach 用 `lldb` + `process attach --name Target`。
- 越狱机可直接 `debugserver`；非越狱机只能靠重签带 `get-task-allow` 的包。
- `os_log`/`NSLog` 输出用 `idevicesyslog` 或 Console.app 观察，比反复重启快。
- 注入库崩溃常见原因是构造函数过早使用 ObjC 运行时，`+load` 里只做注册、把逻辑延迟到 `main` 之后更稳。

### 签名、AMFI 与启动校验链

- 启动校验顺序：内核加载 Mach-O → AMFI 校验 CMS 签名 → dyld 解析依赖 → 校验内嵌库 Team 一致性 → 进入 `main`。
- `codesign -dvvv` 的 `flags=0x…` 要按位读：`CS_RESTRICT`、`CS_HARD`、`CS_KILL` 决定进程能否被调试与注入。
- 签名覆盖所有非 `__LINKEDIT` 段，任何指令改动都会让 `LC_CODE_SIGNATURE` 失效，app 变体必须整体重签。
- 资源文件（`Assets.car`、`Info.plist`）也在签名清单内，改 plist 后不能只改文件、必须重签。
- `--deep` 本质是递归调用 `codesign`，对旧格式不完全可靠，最终以设备安装结果为准。
- ad-hoc 签名（`-s -`）没有证书链，只有关闭校验的越狱设备接受；开发者证书则要求 profile 覆盖设备 UDID。
- 企业证书签的包能装到任意设备，但证书吊销会让已装包失效，CTF 环境里要留后手。
- 出现 `code signature invalid` 时先跑 `codesign --verify --deep --strict`，再看设备日志里 AMFI 的具体拒绝原因。

```bash
codesign -dvvv Payload/Target.app 2>&1 | grep -E 'flags|Identifier|TeamIdentifier'
spctl -a -vvv -t install Payload/Target.app 2>&1 | head -5   # macOS 上预检
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Mach-O load command 与 dyld 的加载、`__RESTRICT` 判定、AMFI 启动校验顺序）｜L2 实现/库层（insert_dylib、optool、codesign、ldid 的具体行为）｜L3 工具/环境层（iOS 14+ 的 Team 校验、dyld4 启动闭包、Developer Mode、越狱与签名方案）｜L4 题型/出题层（静态插库、Gadget 打包、注入检测对抗）；先判「能不能注入」，再动手改二进制。
- **L1｜Mach-O load command 常量**：仍然成立。`LC_LOAD_DYLIB`(0xC)、`LC_LOAD_WEAK_DYLIB`(0x80000018)、`LC_RPATH`(0x8000001C)、`LC_CODE_SIGNATURE`(0x1D)、`LC_ENCRYPTION_INFO_64`(0x2C) 的编号与 8 字节对齐要求从 iOS 9 延续到 iOS 18/26 未变，正文「Mach-O 结构与 load command 注入点」的手工流程照用；新增的难点是 `LC_DYLD_CHAINED_FIXUPS` 让 `__LINKEDIT` 偏移修正更复杂。
- **L1｜`__RESTRICT` 阻断环境变量注入**：仍然成立。dyld 读到非空 `__restrict` 就跳过 `DYLD_INSERT_LIBRARIES`，但不阻止已链接的 `LC_LOAD_DYLIB`，所以「清段」与「静态插库」是两条互不替代的路径；这条判定在 iOS 17/18 上依旧有效，用 `otool -l | grep -A2 __RESTRICT` 一秒可判。
- **L2｜`insert_dylib` / `optool`**：条件可用。两个工具都多年未大更新，对 arm64e 与新式 chained fixups 的包需要人工复核 `cmdsize` 与 `__LINKEDIT` 偏移，`insert_dylib` 还常见 `no space` 报错；替代路径是用 LIEF 或自写脚本插命令，能显式控制对齐，出错也好回退。
- **L2｜嵌套重签顺序**：仍然成立。`Frameworks/*.dylib` → `*.framework` → `PlugIns/*.appex` → 主 `.app`，顺序反了会被外层签名覆盖；`codesign --verify --deep --strict` 无输出才算过，而 `--deep` 本身只是浅递归，嵌套 bundle 仍要逐层确认。
- **L2｜`ldid -S` 伪签名**：条件可用。只对关闭校验的越狱设备有效，优点是免证书、可脚本化；iOS 15+ 的 rootless 越狱要签 `/var/jb` 下的二进制，路径与 entitlement 都要跟着改，直接沿用老脚本会签错对象。
- **L3｜iOS 14 起的内嵌库 Team 一致性**：仍然成立。未与主程序同 Team 签名的 dylib 会被拒载，报 `code signature invalid` 而不是 `library not loaded`，所以注入库必须用同一证书签；这条比 `__RESTRICT` 更常成为「改完却没生效」的真实原因。
- **L3｜dyld4 的启动闭包（iOS 15+）**：窗口收窄。dyld4 预计算 launch closure，手工改 Mach-O 后可能出现闭包缓存与文件不一致，表现为「改了没反应」或「启动即崩」，需要重装或等系统重建缓存才生效；老 writeup 里「改完直接跑」的步骤在新系统上不可靠，失败先怀疑缓存而不是改错。
- **L3｜Developer Mode 与调试权**：仍然成立。真机 `lldb` attach 要求设置里开启 Developer Mode（iOS 16+）且包带 `get-task-allow`，重签时保留 `false` 会被直接拒；`xcrun devicectl`（Xcode 15，2023）已取代大部分 `ios-deploy` 用法，安装与带控制台启动都能一条命令完成。
- **L3｜TrollStore 与企业证书**：窗口收窄。TrollStore 依赖 CoreTrust 漏洞，支持的 iOS 区间固定且早已被修，属「特定版本 + 特定机型」窗口；企业证书在 2023 年后被大规模吊销，两条都不该当默认路线，用前先查工具的发布说明与支持矩阵。
- **L4｜题型窗口收窄**：窗口收窄。真机注入题基本要求越狱机或旧版本系统，2024 年后更常见的是「给已解密 IPA，要求插一条加载项并说明签名顺序」的静态题，以及「给 Gadget 包问为什么启动失败」的排错题；纯环境变量注入题只在模拟器上还成立。
- **验证**：`otool -l Payload/Target.app/Target | grep -A4 -E "LC_LOAD_DYLIB|LC_LOAD_WEAK_DYLIB"` 确认加载项与路径可解析，`codesign --verify --deep --strict Payload/Target.app` 无输出，再 `xcrun devicectl device process launch --console --device <UDID> <bundle>` 起进程并在 `lldb` 的 `image list` 里看到注入库，三步都过才算成立。

## 攻击链与解题流程

### Step 1 判断是否加密与是否可注入

**目的**：排除 FairPlay 加密与反注入标记，避免在不可行的包上浪费时间。

**命令**：

```bash
otool -l Payload/Target.app/Target | grep -A4 -E 'LC_ENCRYPTION_INFO_64|__RESTRICT'
codesign -dvvv Payload/Target.app 2>&1 | grep -E 'flags|Authority'
```

**失败分支**：`cryptid=1` → 先用 `frida-ios-dump` 或 `dumpdecrypted` 解密再继续；有 `__RESTRICT` 但只是弱标记 → 尝试 `install_name_tool` 后重签验证是否仍被拒。

### Step 2 选择注入点与加载路径

**目的**：确定把 dylib 放哪、用哪种 load command，保证路径在运行时能解析。

**命令**：

```bash
ls Payload/Target.app/Frameworks | head
otool -L Payload/Target.app/Target | grep -E '@executable_path|@rpath'
```

**失败分支**：无 `Frameworks` 目录 → 新建并同步改 `Info.plist` 无需；若原包全静态链接，改用 `@executable_path/` 根目录放库，避免 rpath 配置。

### Step 3 修改 Mach-O 并放入注入库

**目的**：让 dyld 在启动时加载目标库，且不破坏其他加载项。

**命令**：

```bash
insert_dylib --inplace --weak @executable_path/Frameworks/inject.dylib Payload/Target.app/Target
otool -l Payload/Target.app/Target | grep -A3 LC_LOAD_WEAK_DYLIB
```

**失败分支**：`insert_dylib` 报 `no space` → 用 `optool` 或先 `install_name_tool` 腾出 header 空间；若改完 `dyld: malformed mach-o`，回退并用 `jtool2 -l` 对照 `sizeofcmds`。

### Step 4 嵌套重签并安装

**目的**：让签名链完整、entitlement 匹配 profile，从而通过 AMFI 校验。

**命令**：

```bash
codesign -f -s "$CERT" Payload/Target.app/Frameworks/inject.dylib
codesign -f -s "$CERT" --entitlements ent.plist Payload/Target.app
codesign --verify --deep --strict Payload/Target.app
xcrun devicectl device install app --device <UDID> Payload/Target.app
```

**失败分支**：安装报 `ApplicationVerificationFailed` → 用 `security cms -D` 核对 profile 的 Team/UDID/过期时间；报 `code signature invalid` → 检查是否漏签嵌套 framework，或 Team 不一致。

### Step 5 启动、调试与隐藏

**目的**：确认注入生效且不被检测发现，能稳定复现。

**命令**：

```bash
xcrun devicectl device process launch --console --device <UDID> com.example.app
lldb -o 'process attach --name Target' -o 'image list' -o 'continue'
frida -U -n Target -l hook.js
```

**失败分支**：启动即退 → `idevicesyslog` 看是否签名/镜像检测；attach 被拒 → 补 `get-task-allow`；注入库不进 `image list` → 检查加载路径与 `LC_LOAD_DYLIB` 是否被写坏。

## 常见变体与绕过

- **弱加载注入**：`LC_LOAD_WEAK_DYLIB` 在库缺失时不阻塞启动；判据是删掉 dylib 后 App 仍能启动。
- **替换既有库**：不改 load command，直接覆盖 `Frameworks/` 下同名 dylib；判据是 `otool -L` 路径不变但行为改变。
- **Framework 注入**：把代码塞进已有 `.framework` 的可执行文件；判据是镜像列表中不出现新条目。
- **Gadget 打包**：用 `FridaGadget.dylib` 替代自写库；判据是启动后 27042 端口可连。
- **TrollStore 永久签名**：利用 CoreTrust 绕过签名校验，免重签安装（支持版本随漏洞变化，以工具文档为准）；判据是未签名包可直接安装运行。
- **企业证书分发**：用企业 profile 重签，绕过 UDID 限制；判据是任意设备可装但证书易被吊销。
- **`@rpath` 间接加载**：先把 dylib 放 `Frameworks/`，再 `-add_rpath`；判据是 `otool -L` 显示 `@rpath/x.dylib` 且能解析。
- **构造函数延迟**：把逻辑放 `__attribute__((constructor))` 之外的 `main` hook；判据是 `+load` 阶段崩溃消失。
- **改名隐藏**：修改 `LC_ID_DYLIB` 的 install name 与文件名；判据是镜像巡检按关键字匹配不到。
- **注入到 Extension**：改 `.appex` 而非主二进制；判据是主 App 无新镜像但 Extension 行为被改。
- **移除 `__RESTRICT`**：删除该段后重签以允许环境变量注入；判据是 `DYLD_INSERT_LIBRARIES` 在模拟器/越狱机上生效。

## 工具与脚本模板

- `otool -l` / `otool -L`：列 load command 与依赖路径，一切改动的基准。
- `jtool2 -l`：带文件偏移的 load command 视图，手改必备。
- `insert_dylib --inplace --weak`：一条命令插入加载项，自动处理对齐。
- `optool install -c load -p <path> -t <bin>`：另一种插入实现，适合 header 空间不足时。
- `install_name_tool -change` / `-add_rpath`：改依赖路径与 rpath 展开顺序。
- `codesign -f -s <cert>` / `codesign -d --entitlements :-`：重签与读签名。
- `ldid -S<ent.plist>`：伪签名，越狱机免证书。
- `security cms -D -i embedded.mobileprovision`：解 profile，核对 Team/UDID/过期。
- `codesign --verify --deep --strict`：验签嵌套顺序是否正确。
- `xcrun devicectl device install/launch`：真机安装与带控制台启动。
- `frida-ios-dump`：解密 App Store 二进制，注入前的前置步骤。
- `ipsw`：取系统 dyld 缓存与符号，确认目标库/符号是否存在于共享缓存。
- `insert_dylib` 之外还可 `python3 -c "import lief"` 之类库改 Mach-O，但 iOS 上更常用现成 CLI。

```python
# macho_probe.py：只读探测加密状态、__RESTRICT、已加载 dylib（依赖：pip install lief）
import lief, sys

def probe(path):
    b = lief.parse(path)
    if b is None:
        raise SystemExit("not a mach-o")
    print("magic:", hex(b.header.magic), "cpu:", b.header.cpu_type)
    print("cryptid:", getattr(b, "has_encryption_info", None))
    segs = [s.name for s in b.segments]
    print("__RESTRICT:", "__RESTRICT" in segs)
    for cmd in b.commands:
        if isinstance(cmd, lief.MachO.DylibCommand):
            print("dylib:", cmd.name)

if __name__ == "__main__":
    probe(sys.argv[1])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `dyld: Library not loaded` | 加载路径写错或 `@rpath` 未配置 | 改用 `@executable_path/Frameworks/x.dylib`，确认文件真实存在 |
| 启动即 `code signature invalid` | 漏签嵌套库或 Team 不一致 | 由内到外重签，`--deep --strict` 验证 |
| 改完 Mach-O 无法解析 | `ncmds`/`sizeofcmds` 未同步或未 8 字节对齐 | 回退，用 `jtool2 -l` 对照偏移重做 |
| 真机不加载、模拟器正常 | `DYLD_INSERT_LIBRARIES` 被 AMFI/`__RESTRICT` 拦截 | 走静态注入 + 重签，不要依赖环境变量 |
| 安装报 Entitlements 不匹配 | entitlement 不是 profile 子集 | 用 `security cms -D` 比对后裁剪 entitlements |
| attach 被拒 | `get-task-allow=false` | 重签时置 true（仅测试包） |
| 注入成功但功能异常 | 构造函数过早使用运行时 | 延迟到 `main` 之后或 `+load` 只做注册 |
| 加密二进制改后崩 | FairPlay 密文被破坏 | 先解密再注入 |

- **验证**：`otool -L` 能列出目标 dylib 且路径可解析，才算加载项写对。
- **验证**：`codesign --verify --deep --strict` 无输出，且设备安装成功并启动，才算签名链完整。
- **验证**：`lldb` 的 `image list` 出现注入库，或 `frida-ps` 能 attach，才算运行期注入生效。
- **验证**：删除注入库后 App 仍能启动（弱加载场景），才证明没有破坏原有依赖。
- **验证**：冷启动三次均稳定，且无新增崩溃日志，才算可交付。

## 进阶方向

- 研究 dyld4 闭包（launch closure）与手工改 Mach-O 的交互，验证哪些改动需要清缓存。
- 分析 `CS_RESTRICT`/`CS_HARD` 的实际判定位置（AMFI 与内核），做一张「哪些包可注入」的判定表。
- 对比 `insert_dylib`、`optool`、手工注入在 `__LINKEDIT` 偏移处理上的差异，找出最不容易损坏签名的路径。
- 研究把代码注入既有 framework 而不新增镜像的可行性，评估对镜像巡检的隐蔽性。
- 测量不同 iOS 版本对「同 Team 但不同 provisioning」内嵌库的接受度，形成兼容矩阵。
- 把注入与重签做成可重放脚本，接入 CTF 题目的自动化环境准备流程。

## 参考来源

- Apple Developer — Code Signing Services https://developer.apple.com/documentation/security/code-signing-services （访问于 2026-12-13）
- Apple Platform Security Guide（代码签名与 AMFI 章节） https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- apple-oss-distributions/dyld（dyld 加载与 `__RESTRICT` 处理） https://github.com/apple-oss-distributions/dyld （访问于 2026-12-13）
- Frida 官方文档 — Gadget https://frida.re/docs/gadget/ （访问于 2026-12-13）
- IPAPatch（注入与重签的完整实现参考） https://github.com/naituw/IPAPatch （访问于 2026-12-13）
- insert_dylib（Mach-O 插入加载项工具） https://github.com/Tyilo/insert_dylib （访问于 2026-12-13）
- optool（另一套 load command 修改实现） https://github.com/alexzielenski/optool （访问于 2026-12-13）
- Mach-O 文件格式参考 https://github.com/aidansteele/osx-abi-macho-file-format-reference （访问于 2026-12-13）
