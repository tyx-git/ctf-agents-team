---
title: "CTF Misc - Play Integrity 判定绕过"
categories: ["misc"]
topics: ["Play Integrity API", "IntegrityToken 判定链", "DroidGuard 与 GMS", "MEETS_* verdict", "nonce 与 requestHash 校验", "Frida 与 maps 检测"]
signals: ["dex 中出现 com/google/android/play/core/integrity/IntegrityManager", "抓包看到 playintegrity.googleapis.com 的 decodeIntegrityToken 调用", "logcat 出现 DroidGuard、IntegrityService 或 IntegrityTokenRequest 关键字", "deviceRecognitionVerdict 只返回 MEETS_BASIC_INTEGRITY", "appRecognitionVerdict 为 UNRECOGNIZED_VERSION", "ro.build.tags=test-keys 且 ro.debuggable=1", "/proc/self/maps 出现 frida-agent、gum-js-loop 或 memfd 可执行段", "同一个 nonce 在两次请求中重复出现"]
load_when: "题目出现 Play Integrity 校验、MEETS_* 判定、IntegrityToken 解析，或需要判断 root/模拟器隐藏是否足以拿到设备完整性档位时加载。"
---

# CTF Misc - Play Integrity 判定绕过

> **适用版本**：Android 8.0（API 26）– Android 16（API 36）；Play Integrity API 自 2021 年起替代 SafetyNet，SafetyNet Attestation 已于 2025-01 完全关闭。
> **最后更新**：2026-12-14
> **覆盖**：IntegrityToken 的请求与判定链、classic/standard 两套接口、MEETS_* 四档 verdict、nonce 与 requestHash 的服务端校验点、设备侧隐藏与检测面。
> **参考**：Google Play Integrity 官方文档与 SafetyNet 下线时间线、OWASP MASTG、Magisk/Zygisk 开源实现与 issue 讨论。
> **边界**：`knowledge/mobile-android-emulator-detection.md` 讲模拟器与 root 的通用检测特征（Build 字段、传感器、CPU 特征）；本文只讲 IntegrityToken 判定链本身，以及围绕 token/verdict 的绕过与校验对抗。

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

Play Integrity 题的第一问不是"怎么过"，而是"服务端到底信什么"。按下面这张表先把证据摆好，再决定要不要做设备侧隐藏。

| 观测点 | 典型观测 | 判读 |
|---|---|---|
| 依赖与类名 | `IntegrityManager`、`StandardIntegrityManager`、`IntegrityTokenRequest` | 出现 standard 接口说明 token 由服务端解密，本地 hook 只能改 UI |
| HTTP 请求 | `POST https://playintegrity.googleapis.com/v1/<包名>:decodeIntegrityToken` | 服务端在解 token，真正判定不在客户端 |
| logcat | `IntegrityService`、`DroidGuard`、`IntegrityErrorCode`、`IntegrityServiceException` | 客户端异常分支，常被 App 拿来"降级放行" |
| token 形态 | 几百到几千字符的 base64url，本地解不出 JSON | 加密加签名，字段不可改 |
| verdict 结构 | `requestDetails`/`appIntegrity`/`deviceIntegrity`/`accountDetails`/`environmentDetails` 五块 | 任一块缺失都可能是自造响应 |
| 设备完整性 | 数组里只有 `MEETS_BASIC_INTEGRITY` | 非认证设备、GMS 被冻结或系统分区被改 |
| 应用完整性 | `UNRECOGNIZED_VERSION` 且 `certificateSha256Digest` 非空 | 重签包，证书摘要不在 Play 记录里 |
| root/注入痕迹 | `/proc/self/maps` 有 `[anon:libzygisk.so]`、`[anon:frida-agent]` | 先修隐藏再谈 verdict，否则请求根本到不了 Google |
| 构建属性 | `ro.build.tags=test-keys`、`ro.secure=0`、`ro.kernel.qemu=1` | AOSP 或模拟器镜像 |
| 服务端行为 | 同一个 token 提交两次都返回 200 | 服务端没做 nonce 一次性校验，绕过点在这里 |

- 先完整跑一次请求，把"客户端返回"和"服务端返回"分开记录：很多人把客户端的 `Task` 成功当成通过，实际服务端早就拒了。
- 如果 verdict 里 `timestampMillis` 与设备当前时间差超过 60 秒，先怀疑设备时钟被改过，再怀疑 token 被缓存复用。
- 如果 App 在捕获 `IntegrityServiceException` 后直接放行，这类题根本不需要伪造 token，只需要制造异常（见变体 3、变体 7）。
- 题目若同时要求"服务端日志干净"，就不能用异常降级，必须让一次真实请求返回目标 verdict。

## 核心知识点

### 判定链：从 requestIntegrityToken 到 verdict

- 请求路径是 客户端 → Google Play 商店 / Play services → Google 服务端 → 设备侧采集（DroidGuard）→ 生成 verdict 或加密 token → App 或 App 的服务端。
- **classic 请求**：`IntegrityManagerFactory.create(context)` 拿 `IntegrityManager`，构造 `IntegrityTokenRequest`（`setNonce`、`setCloudProjectNumber`），`requestIntegrityToken()` 返回 `Task<IntegrityTokenResponse>`，token 在 `token()` 里。官方文档明确 classic 延迟较高（平均数秒），并且"某些攻击的缓解责任在开发者"。
- **standard 请求**：`StandardIntegrityManagerFactory.create(context)` → `prepareIntegrityToken(PrepareIntegrityTokenRequest)` 拿 `StandardIntegrityTokenProvider` → `provider.request(StandardIntegrityTokenRequest)`，用 `setRequestHash` 绑定业务请求。token 必须由服务端调 Google Play Developer API 解密，客户端拿不到明文。
- 两套接口的差别决定了攻击面：classic 时代可以在客户端 hook 到结构化数据，standard 时代客户端只有密文。

一个 verdict 的字段形状如下（值为示意，不是真实 token）：

```json
{
  "requestDetails": {"requestPackageName": "com.example.app", "timestampMillis": "1765000000000", "nonce": "base64url", "requestHash": "hex"},
  "appIntegrity": {"appRecognitionVerdict": "PLAY_RECOGNIZED", "packageName": "com.example.app", "certificateSha256Digest": ["AB:CD:..."], "versionCode": "1234"},
  "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]},
  "accountDetails": {"appLicensingVerdict": "LICENSED"},
  "environmentDetails": {"appAccessRiskVerdict": {"appsDetected": []}, "playProtectVerdict": "NO_ISSUES"}
}
```

判读顺序建议：`requestDetails` 对账 → `appIntegrity` 对账 → `deviceIntegrity` 是否含目标档 → `accountDetails` → `environmentDetails` 的附加信号。

### MEETS_* 四档与门槛

| 档位 | 最低条件 | 常见拿不到的原因 | 在题里的分量 |
|---|---|---|---|
| `MEETS_BASIC_INTEGRITY` | Android 6.0（API 23）以上 | 系统分区被改、SELinux 关闭、内核异常 | 最低门槛，模拟器也能过 |
| `MEETS_DEVICE_INTEGRITY` | Android 8.0（API 26）以上、认证设备、Play services 正常 | 非认证设备、GMS 被冻结、解锁痕迹明显 | 绝大多数题的实际门槛 |
| `MEETS_STRONG_INTEGRITY` | Android 13（API 33）以上、安全补丁在一年内、TEE 可用 | 补丁过期、无硬件密钥、自编译内核 | 银行/支付类题，模拟器基本无解 |
| `MEETS_VIRTUAL_INTEGRITY` | 带 Play 商店的虚拟设备（模拟器、Google Play Games on PC） | 用了无 Play 的 AOSP 镜像 | 说明"模拟器也可能拿到一档" |

- verdict 是**数组**，服务端通常判"是否包含某档"。四档之间不是包含关系：拿到 `MEETS_STRONG_INTEGRITY` 的题面里仍可能要求单独检查 `MEETS_DEVICE_INTEGRITY`。
- 只出现 `MEETS_BASIC_INTEGRITY` 说明设备基本干净但没被 Google 认定为认证设备，问题在设备指纹库，不在你的隐藏技巧。
- 只出现 `MEETS_VIRTUAL_INTEGRITY` 说明走的是虚拟设备通道，DEVICE 档不会同时出现。
- 四档由 Google 服务端依据设备证书链、Play 商店安装记录、系统补丁级别与安全元件状态综合给出，客户端没有任何输入口。
- 题面常见的误导是把 `MEETS_BASIC_INTEGRITY` 当成"未 root"的证据，它其实只排除最基本的系统篡改。
- `MEETS_STRONG_INTEGRITY` 带时间条件（补丁在一年内），同一台机器隔一年重跑同一题，结果可能从通过变成不通过。
- Android 14（API 34）/15（API 35）/16（API 36）上四档的判定逻辑未变，但虚拟设备通道的识别在收紧（以官方 release notes 为准）。

### DroidGuard 与原生判定面

- DroidGuard 是 Google 的混淆虚拟机，实体是 GMS 里的 `libdroidguard.so` 加字节码，采集逻辑不随 APK 下发，APK 里通常只有调用点。
- 采集面覆盖 `Build` 字段、启动状态、SELinux 状态、mount 信息、包签名与安装来源、CPU/传感器特征、`/proc` 可见性等；这些值最终由服务端交叉判断，而不是客户端返回一个布尔值。
- 因此 hook `IntegrityManager` 只能改本地分支，改不了 Google 的判定；而直接改 DroidGuard 的采集值，反而会因为"信号互相矛盾"被判得更可疑。
- Frida 仍是主要检测目标：`frida-server` 默认监听 27042、线程名 `gum-js-loop`、库名 `frida-agent`/`linjector`、以及注入后的匿名可执行段，都是 DroidGuard 与自研壳会扫的点。
- 结论：DroidGuard 侧的工作是"减少可疑信号"（隐藏注入、对齐 props、清理 maps），不是"伪造 verdict"。
- DroidGuard 随 Play services 更新，不随 App 更新；同一个 APK 在不同 GMS 版本上可能拿到不同 verdict，这是复现失败最常见的原因。
- 采集走 GMS 的 binder 服务，HTTP 抓包看不到；要观察它的行为只能在 GMS 进程侧下手，成本很高。
- 它会自查进程是否被 ptrace、是否加载了非系统库、socket 对端是否异常，这几项与 Frida 的默认特征高度重合。
- 对 CTF 的意义：题目若只要求"本地判定通过"，DroidGuard 可以完全不碰；若要求"服务端 verdict 为绿"，就只能让设备真的达标。
- 反过来说，凡是宣称"一行 hook 过 Play Integrity"的方案，基本都只改了客户端分支。

- `libdroidguard.so` 的完整性由 GMS 自己校验，改写它通常直接落到 `UNEVALUATED`，而不是"通过"。
- DroidGuard 的字节码带版本号，Google 每次更新会调整"哪些信号组合更可疑"，去年有效的隐藏脚本今年可能反而加分可疑度。
- 实战取舍：先跑一次真实请求，把原始 verdict 与 `environmentDetails` 记下来，再决定要不要动 DroidGuard——多数题根本不需要。
- 它的判定与 Play Integrity 服务端是两套东西：DroidGuard 负责采集，verdict 由服务端规则产出，所以"骗过采集"不等于"拿到目标档"。

### 服务端校验点：nonce、requestHash、时间窗

- `nonce` 是 base64url、解码后 16–500 字节，设计上一次性。服务端应当落库并在校验后删除，否则同一 token 可无限重放。
- `requestHash` 是 standard 接口里客户端提交的摘要，用于把 token 绑定到"这一次具体业务请求"（比如转账参数）。不校验它，token 就能从低价值接口挪到高价值接口。
- `timestampMillis` 应当用服务端时间做窗口判断（常见 60–300 秒）。设备时钟可被随意修改，所以拿它当唯一时间源等于没校验。
- `decodeIntegrityToken` 需要启用 Play Integrity API 的 Cloud 项目、有权限的服务账号，并且 token 与项目号匹配。classic 与 standard 混用项目号是最常见的 `400` 来源。
- 典型校验顺序错误：先返回 verdict 再拒 nonce。这样攻击者能通过响应差异探测服务端到底验了哪几项，把"绕过"降级成"试错"。
- `accountDetails.appLicensingVerdict` 依赖 Play 账号与安装来源，侧载包即使登录同一账号也可能被判 `UNLICENSED`。
- `environmentDetails` 的 `appAccessRiskVerdict` 反映"是否有可捕获屏幕或控制输入的应用"，模拟器与远控环境常在这里露。
- 服务端还应核对 `requestPackageName` 与 `certificateSha256Digest` 是否等于自家签名，否则任何能拿到 token 的 App 都能冒用。
- nonce 的落库与删除要原子：先写后用、用完即删，避免并发请求撞进同一个重放窗口。
- 校验失败时返回统一错误，不要按"哪一项没过"给出不同提示，否则等于把校验逻辑送给攻击者。

- classic 与 standard 必须使用同一个 Cloud 项目号，混用会得到 `IntegrityServiceException`（错误码随客户端版本变化，以官方错误码表为准）。
- 解密后若 `requestDetails` 与本次请求的 nonce/hash 对不上，应返回与"判定失败"完全一致的响应，否则攻击者能用响应差异逐项试探。
- 日志只记 nonce 摘要与 verdict，不要整段打印 token：token 在过期窗口内仍可对外重放。

### 可伪造与不可伪造的边界

| 对象 | 设备侧可否伪造 | 代价与残留 |
|---|---|---|
| `Build`/`ro.*` 属性 | 可以（resetprop、Zygisk 模块） | 与 DroidGuard 采集的其他信号不一致 |
| `/proc/self/maps` 与 mount 信息 | 可以（DenyList、Shamiko、内核级 unshare） | 要同时覆盖 maps、mountinfo、`stat` 多面 |
| 应用签名 | 不可以（改签后摘要必变） | `UNRECOGNIZED_VERSION` |
| Play 安装记录 | 不可以 | `appLicensingVerdict=UNLICENSED` |
| `deviceRecognitionVerdict` | 只能让设备"真的达标" | keybox 类方案依赖未吊销密钥与匹配机型 |
| token 内容 | 不可以（签名 + 加密） | 本地改 token 在解密处直接失败 |
| 服务端判定逻辑 | 不可以（自建 mock 服务端除外） | 只对 CTF 自建后端有效 |

- 这张表决定投入产出比：能伪造的字段，通常也正是最容易被交叉校验的字段。
- 真正稳的路线是让设备满足条件（真机 + 未吊销密钥 + 匹配机型），而不是逐个伪造字段。
- 若题目只检查客户端返回值，表里"不可伪造"的几项都不成立——先确认判定位置，再决定要不要动设备。

### 时效性：当前版本窗口与失效分层

| 状态 | 机制 | 版本/年份锚点 |
|---|---|---|
| 仍然成立 | SafetyNet 已退场，Play Integrity 是唯一官方通道 | SafetyNet Attestation 于 2025-01 完全关闭；2026 的官方文档只讲 Play Integrity |
| 仍然成立 | classic 与 standard 两套请求并存 | 官方文档到 2026 仍分别维护 classic 与 standard 两页 |
| 仍然成立 | verdict 五块结构稳定，新字段向后兼容 | 2024–2026 只增字段，不改既有块 |
| 条件可用 | props/keybox 组合可拿到 DEVICE 档 | 取决于 keybox 是否被吊销、机型是否在 Google 设备库；STRONG 档还要 Android 13+ 且补丁在一年内 |
| 条件可用 | 只 hook 客户端就能过关的题 | 仅限判定逻辑全在本地、且没有服务端解密的旧题 |
| 窗口收窄 | 模拟器冲 DEVICE 档 | `MEETS_VIRTUAL_INTEGRITY` 单独成档后，虚拟设备与认证设备被显式区分 |
| 窗口收窄 | 用旧版 Play 商店/Patch 版本触发降级分支 | 新版 GMS 对 `API_NOT_AVAILABLE` 的处理更严格，降级分支常被服务端标记 |
| 已失效 | MagiskHide 隐藏 root | Magisk v24.0（2022）移除 MagiskHide，DenyList 只隐藏 Magisk 自身挂载 |
| 已失效 | 只改 `ctsProfileMatch`/`basicIntegrity` 的 SafetyNet JSON | SafetyNet 关闭后这些字段不再产生 |
| 仅历史题 | 依赖 `SafetyNet.SafetyNetApi.attest` 的旧 APK | 2025-01 之后调用直接失败，只能作为题面背景 |
| 窗口收窄 | 只 hook 客户端 `IntegrityManager` 就想过服务端校验 | 2025–2026 的题普遍在服务端解密后比对 nonce/hash，纯客户端伪造失效 |

## 攻击链与解题流程

### Step 1：静态定位判定入口与依赖

**目的**：判断判定发生在客户端还是服务端，决定后面是"改分支"还是"改设备"。

**命令**：

```bash
jadx -d out app.apk
grep -rn "IntegrityManager\|StandardIntegrityManager\|requestIntegrityToken" out/sources | head -20
grep -rn "playintegrity.googleapis.com\|decodeIntegrityToken\|requestHash" out
unzip -l app.apk | grep -E "lib/(arm64-v8a|armeabi-v7a)/.*\.so"
strings lib/arm64-v8a/*.so | grep -iE "droidguard|integrity" | head
```

**失败分支**：`jadx` 抛 `DexException` 或只解出壳的 `StubApp`，说明加了壳（`libDexHelper.so`、`libjiagu.so` 一类），先脱壳再静态看；`grep` 全空且 so 里也没有 `droidguard` 字样，说明判定封装在自研 native 或远端配置里，直接跳到 Step 2 抓真实请求。

### Step 2：运行时捕获 token 与请求

**目的**：拿一次真实的 verdict 或 token，确认字段与请求参数。

**命令**：

```bash
adb shell "logcat -c; monkey -p <包名> -c android.intent.category.LAUNCHER 1"
adb shell "logcat -v time -d" | grep -iE "integrity|droidguard|nonce" | head -40
mitmproxy --mode regular --listen-port 8080    # 设备代理指向 PC，装系统级 CA
```

classloader 隔离导致类找不到时，用枚举而不是直接 `Java.use`：

```javascript
Java.enumerateClassLoaders({
  onMatch(loader) {
    try { console.log(loader.findClass('com.google.android.play.core.integrity.IntegrityManager')); } catch (e) {}
  }
});
```

**失败分支**：脚本报 `ClassNotFoundException` 或 `TypeError: not a function`，原因是多 classloader 或类被内联，改为枚举加载器；抓包全是 `SSL handshake failed`/`ClientHello` 后断开，说明有证书绑定或 CA 没进系统区（Android 7 起用户证书默认不被信任），先解决 pinning；`logcat` 完全没有相关行，说明判定在 native 线程走了 binder 而非 HTTP，改 hook `dlopen`/`connect`。

### Step 3：解码 verdict

**目的**：拿到结构化的 verdict，别根据 UI 表现猜。

**命令**：

```bash
  # standard 接口：先用服务账号换 access token，再解 token
curl -s -X POST \
  "https://playintegrity.googleapis.com/v1/<包名>:decodeIntegrityToken" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"integrity_token":"<token>"}' | jq .
```

**失败分支**：`403 PERMISSION_DENIED` 表示 Play Integrity API 没在 Cloud 项目启用，或服务账号没有被授权，去 Cloud Console 启用并对服务账号授权；`400 INVALID_ARGUMENT` 多数是 token 属于另一个 Cloud 项目（classic 的 `setCloudProjectNumber` 与解密用的项目不一致）；`401` 是 access token 过期，重新签发即可。

### Step 4：判定服务端校验强度

**目的**：找出可重放、可挪用、可降级的位置。

**命令**：

```bash
  # 同一个 token 连续提交两次，看第二次的状态码
for i in 1 2; do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://<target>/verify" \
    -H "Content-Type: application/json" -d @token_body.json
done
```

再把 `requestHash` 改成另一个业务参数的摘要重试，观察是被拒还是被接受。

**失败分支**：第二次仍返回 `200`，说明服务端没做 nonce 一次性，直接重放即可；返回 `400` 且提示 hash 不匹配，说明绑定生效，转而找"异常降级"分支；返回 `500`，去看服务端日志里的解密异常，通常是 token 与包名不匹配。

### Step 5：设备侧对齐到目标 verdict

**目的**：让 `deviceRecognitionVerdict` 里真的出现题目要求的那一档。

**命令**：

```bash
adb shell getprop ro.build.tags
adb shell getprop ro.debuggable
adb shell getprop ro.build.version.security_patch
adb shell getprop ro.product.model
adb shell "cat /proc/self/mountinfo" | grep -iE "magisk|overlay|debug_ramdisk"
adb shell "su -c 'magisk --denylist ls'"
```

**失败分支**：`magisk: not found` 说明机器不是 Magisk 方案，改查 KernelSU/APatch 的痕迹；`DenyList is not enforced` 说明 Zygisk 或强制 DenyList 没开，先在 Magisk App 里打开；隐藏都做了仍只有 BASIC，检查 GMS 是否被冻结、`ro.build.fingerprint` 是否属于认证机型、bootloader 解锁状态是否被采集到。

## 常见变体与绕过

### 变体 1：只 hook 客户端 `IntegrityManager`

机制：把 `requestIntegrityToken` 的返回替换成自造的 `IntegrityTokenResponse`。检测差异：客户端放行，但服务端根本没收到 token 或解密失败，服务端日志出现"无 token/解密异常"。

### 变体 2：Smali 改 verdict 比较点

机制：把 `deviceRecognitionVerdict.contains("MEETS_DEVICE_INTEGRITY")` 的分支改成恒真。检测差异：只对纯本地判定有效；重签后 `certificateSha256Digest` 变化，服务端返回 `UNRECOGNIZED_VERSION`。

### 变体 3：异常降级

机制：制造 `IntegrityServiceException`，利用 App 的 catch 分支默认放行。检测差异：logcat 有负值 `IntegrityErrorCode`，服务端收到 0 次请求；题面若要求"服务端无异常"就露馅。

### 变体 4：token 重放

机制：缓存一次成功 token 反复提交。检测差异：nonce 一次性、时间窗、requestHash 三道里任何一道生效都会被拒；全部缺失时可长期重放。

### 变体 5：token 挪用

机制：把低价值接口拿到的 token 用到高价值接口。检测差异：绑定 `requestHash` 的服务端能识别业务参数不一致；只验签名不验绑定则可挪用。

### 变体 6：响应体替换

机制：中间人把 verdict JSON 改成全绿。检测差异：standard 的 token 解密失败；classic 的 `requestDetails` 与本地请求的 nonce/包名对不上。

### 变体 7：降级 Play 商店/GMS

机制：冻结或卸载 Play 商店，让请求抛 `API_NOT_AVAILABLE`，触发 App 的"无 Play 环境"分支。检测差异：logcat 有明确错误码，App 走 fallback；这是现实中最常见的可用绕过，也是最容易被服务端日志抓到的。

### 变体 8：模拟器 + Play 商店镜像

机制：用带 Play 商店的 AVD 拿 `MEETS_VIRTUAL_INTEGRITY`。检测差异：DEVICE 档仍缺；题面若只判"是否模拟器"会被反向误导。

### 变体 9：keybox 与 props 组合

机制：注入未吊销的硬件密钥、对齐 props，让 DEVICE 档成立。检测差异：`verifiedBootState`、补丁级别、机型与 Google 设备库交叉校验；STRONG 档还要补丁在一年内。

### 变体 10：自建 mock 服务端

机制：改 hosts 与证书，把 `decodeIntegrityToken` 指到自己的服务。检测差异：只对 CTF 自建后端有效；真 Google 域名下证书无法伪造，替换会直接导致 TLS 失败。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `jadx` / `jadx-gui` | 反编译找判定入口 | 加固包要先脱壳 |
| `apktool` | 资源与 smali 修改 | 重打包后必须重签 |
| `apksigner` | 校验与重签 | `verify --print-certs` 看证书摘要 |
| `frida` / `frida-tools` | 运行时枚举与 hook | 版本要与设备上的 server 匹配 |
| `objection` | 快速跳过 SSL pinning | 参数以 `--help` 为准 |
| `mitmproxy` / HTTP Toolkit | 抓 decode 请求 | Android 7 起需系统级 CA |
| `adb` | 设备取证 | `getprop`、`dumpsys package` |
| `Magisk` / `Zygisk Next` | 注入与隐藏 | DenyList 只管 Magisk 自身挂载 |
| `Shamiko` / `susfs` | 更深的 mount 隐藏 | 依赖模块或内核支持 |
| keybox 注入类工具 | 让 DEVICE 档成立 | 依赖未吊销密钥，机型必须匹配 |
| `Ghidra` / `IDA` | 看 `libdroidguard.so` | 混淆重，投入产出比低 |
| `jq` / `curl` | 解 JSON、重放请求 | 记录每次的状态码 |
| `openssl` | 看证书链与 pinning | 只用于定位，不改 token |

只读的 verdict 体检脚本（不联网、不改文件，只输出证据）：

```python
#!/usr/bin/env python3
import json, sys, time, re

def main(path):
    v = json.load(open(path))
    problems = []
    for blk in ("requestDetails", "appIntegrity", "deviceIntegrity", "accountDetails"):
        if blk not in v:
            problems.append(f"缺少块 {blk}")
    rd = v.get("requestDetails", {})
    nonce = rd.get("nonce", "")
    if not (16 <= len(nonce) <= 500):
        problems.append(f"nonce 长度异常: {len(nonce)}")
    ts = int(rd.get("timestampMillis", "0")) / 1000
    if abs(time.time() - ts) > 300:
        problems.append(f"时间偏差 {abs(time.time()-ts):.0f}s")
    rh = rd.get("requestHash", "")
    if rh and not re.fullmatch(r"[0-9a-fA-F]{64}", rh):
        problems.append("requestHash 不是 64 位 hex")
    devs = v.get("deviceIntegrity", {}).get("deviceRecognitionVerdict", [])
    if not devs:
        problems.append("deviceRecognitionVerdict 为空")
    print("verdicts:", devs)
    print("problems:", problems or "none")
    return 1 if problems else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 本地 hook 成功但 App 仍拒绝 | 服务端二次校验 | 抓包确认 `decodeIntegrityToken` 是否发生、返回码是什么 |
| `decodeIntegrityToken` 返回 403 | API 未启用或服务账号无权限 | Cloud Console 查启用状态与 IAM 授权 |
| token base64 解出乱码 | standard token 是密文 | 不要本地解，走官方 decode 接口 |
| 重签后仍显示 `PLAY_RECOGNIZED` | App 缓存了旧 verdict 或旧 token | 清应用数据后重新请求，核对 `certificateSha256Digest` |
| 模拟器拿到 DEVICE 档 | 用了云真机或真机镜像 | 查 `ro.kernel.qemu`、`ro.hardware`、`/dev/kvm` |
| `MEETS_STRONG_INTEGRITY` 缺失 | 补丁超过一年或系统低于 Android 13 | `getprop ro.build.version.security_patch` |
| Frida 一挂上 App 就退出 | DroidGuard 或自研反调试 | 看 tombstone 与 `logcat` 的 signal 行，换 gadget 注入 |
| 抓包看不到 Play 流量 | 走了 binder 而非 HTTP | 用 Frida hook `IntegrityService` 的 binder 调用 |

## 进阶方向

- 把官方 verdicts 文档里的四档门槛改写成可执行断言，逐条对照自己的测试机。
- 对比 Key Attestation（硬件密钥证书链）与 Play Integrity（Google 设备库）的信任根差异，理解为什么一个能本地伪造、一个不能。
- 设计 requestHash 的"挪用"实验：固定 token、只改业务参数，观察服务端在哪一层拒绝。
- 在离线设备上观察 `timestampMillis` 的取值，验证"时间窗只能由服务端兜底"这一结论。
- 在 Android 16（API 36）上重跑 Step 5，记录 `/proc` 可见性与 mount 命名空间的变化。
- 用 OWASP MASTG 的完整性测试章节做交叉对照，补齐自研壳的检测点清单。

## 参考来源

- [Play Integrity API overview](https://developer.android.com/google/play/integrity/overview)（访问于 2026-12-14）
- [Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts)（访问于 2026-12-14）
- [Make a classic API request](https://developer.android.com/google/play/integrity/classic)（访问于 2026-12-14）
- [Make a standard API request](https://developer.android.com/google/play/integrity/standard)（访问于 2026-12-14）
- [SafetyNet deprecation timeline](https://developer.android.com/privacy-and-security/safetynet/deprecation-timeline)（访问于 2026-12-14）
- [OWASP MASTG](https://mas.owasp.org/MASTG/)（访问于 2026-12-14）
- [Magisk releases](https://github.com/topjohnwu/Magisk/releases)（访问于 2026-12-14）
- [Frida Android documentation](https://frida.re/docs/android/)（访问于 2026-12-14）
