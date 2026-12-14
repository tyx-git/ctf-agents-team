---
title: "CTF Mobile - AndroidManifest 导出组件与权限面"
categories: ["mobile"]
topics:
  - "exported 默认值语义与 targetSdk 分界"
  - "permission 与 protectionLevel 权限面判定"
  - "taskAffinity 与 launchMode 的任务栈副作用"
  - "debuggable/allowBackup/usesCleartextTraffic 开关面"
  - "aapt2 与 apkanalyzer 静态提取清单"
  - "组件枚举脚本与 adb 复现路径"
signals:
  - "AndroidManifest.xml 中 android:exported=\"true\" 且该组件无 android:permission"
  - "组件带 <intent-filter> 但未写 android:exported，且 minSdkVersion/targetSdkVersion <= 30"
  - "安装时出现 INSTALL_PARSE_FAILED_MANIFEST_MALFORMED"
  - "自定义 <permission> 的 android:protectionLevel 为 normal 或 signature"
  - "release 包中 android:debuggable=\"true\""
  - "android:allowBackup=\"true\" 且没有 android:fullBackupContent"
  - "android:usesCleartextTraffic=\"true\" 或 network_security_config 放行明文"
  - "activity 声明含 taskAffinity 与 launchMode=\"singleTask\"/\"singleInstance\""
load_when: "拿到 APK 先读清单、需要枚举可被外部拉起的组件、判断权限面是否可越权时加载本文"
---

# CTF Mobile - AndroidManifest 导出组件与权限面

> **适用版本**：Android 5.0（API 21）–Android 15（API 35）；exported 默认值在 targetSdk 31 处分界，Android 12/14 又叠加了显式声明与隐式 Intent 两条限制
> **最后更新**：2026-12-13
> **覆盖**：exported 三条判定路径、permission/protectionLevel 权限面、taskAffinity 与 launchMode 副作用、debuggable/allowBackup/cleartext 开关、aapt2 与 apkanalyzer 提取、组件枚举脚本
> **参考**：Android Developers《App manifest》《Activity element》《Permission element》、Android 12 与 14 行为变更、aapt2 与 apkanalyzer 文档、OWASP MASTG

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

- 看到 `android:exported="true"` 且组件没有 `android:permission` → 任意第三方应用都能拉起它，攻击面成立，下一步找它的参数入口。
- 看到组件只有 `<intent-filter>`、没有 `android:exported`，且 `targetSdkVersion <= 30` → 隐式导出，语义等价 `exported="true"`；这是老题最常被漏掉的一类。
- 同样的写法但 `targetSdkVersion >= 31` → 该 APK 根本装不上（`INSTALL_PARSE_FAILED_MANIFEST_MALFORMED`），说明题目包是按新 SDK 构建的，别再往"隐式导出"上走。
- 看到 `protectionLevel="normal"` 的自定义权限 → 任何应用只要 `<uses-permission>` 就拿到，权限面等于零，可以放心直接调。
- 看到 `protectionLevel="signature"` 或 `"signatureOrSystem"` → 必须同签名或系统特权；除非能找到同签名的兄弟包或预装路径，否则这条调用链是死路。
- 看到 `android:debuggable="true"` → `adb shell run-as <pkg>` 直接可读写 `/data/data/<pkg>`，不用 root 就能改配置、注入 DB。
- 看到 `android:allowBackup="true"` 且没有 `fullBackupContent` → 旧目标包可 `adb backup` 整包拉数据；targetSdk>=31 时这条路基本失效，别把时间砸在上面。
- 看到 `usesCleartextTraffic="true"` 或 `network_security_config` 里 `cleartextTrafficPermitted="true"` → 能中间人抓非 TLS 流量，配合 `iptables` 透明代理收益更高。
- 看到 `taskAffinity` 为空字符串或与包名不一致，且 `launchMode="singleTask"` → 存在任务栈复用前提，可关联任务劫持思路，但 Android 10+ 已收紧。
- 看到 `<activity-alias>` → 别名可能单独声明了 `exported`/`permission`，与 `targetActivity` 的声明无关，必须单独枚举。
- 看到 `android:enabled="false"` → 默认关闭不等于不可用，存在 `pm enable`、`setComponentEnabledSetting`、`COMPONENT_ENABLED_STATE_ENABLED` 三条打开路径。
- 看到 `<provider android:grantUriPermissions="true">` 且 `exported="false"` → 单看 provider 是死路，但它常与 intent 侧的 URI 授权联动，先记下来别丢。
- 看到 `android:sharedUserId` → 同签名应用共享 uid，权限判定退化成"同进程"，`signature` 权限对兄弟包不再生效。
- 看到 `android:process=":remote"` → 该组件跑在独立进程，`frida -f` 附着的是主进程，需 `frida-ps -Uai` 找到另一个 pid 再 attach。

**决策：看到 X 就做 Y**

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 组件可导出 | `exported="true"` 且无 permission | `adb shell am start -n <pkg>/<cmp>` 直接打，观察是否抛出参数缺失异常 |
| 仅隐式导出 | 有 filter、无 exported、targetSdk<=30 | 用 `am start -a <action> -d <uri>` 走隐式解析，不要用 `-n` |
| 权限为 normal | `protectionLevel="normal"` | 清单里加 `uses-permission` 后重打包，或直接 `am` 调（normal 权限不拦跨应用调用） |
| 权限为 signature | `protectionLevel` 含 `signature` | 先找同签名 APK / 预装包 / 系统共享 uid，再谈调用 |
| 组件 default 关闭 | `android:enabled="false"` | 有 shell 或 debuggable 时 `pm enable`；否则找 `setComponentEnabledSetting` 的调用点 |
| 清单读不出 | 仅见二进制乱码或 `resources.arsc` 被改 | 换 `apkanalyzer` 或 `androguard` 交叉验证，不要单点相信 apktool |

**补测清单（按序执行，命中即止）**

1. `aapt2 dump badging app.apk` 先拿 package/launchable-activity/minSdk/targetSdk 四个基准值。
2. `aapt2 dump xmltree app.apk --file AndroidManifest.xml | grep -E "exported|permission|taskAffinity|launchMode"` 抓显式声明。
3. 对每个组件跑 `adb shell dumpsys package <pkg>` 交叉核对实际生效的权限与状态（清单可能被动态改写超集）。
4. 对 `exported=true` 的 Activity 依次 `am start`、对 Service 依次 `am start-foreground-service`、对 Receiver 依次 `am broadcast -n`，记录哪一种返回 `Permission Denial`。
5. `adb shell pm dump <pkg> | grep -A3 "granted=true"` 看当前 shell 已持有哪些运行时权限，决定是否要 `pm grant`。
6. 若组件报 `does not exist`，说明被 `activity-alias` 或动态 feature 替换，回头枚举别名与 `split` 包。
7. 若 shell 无权 `am start`，先试 `adb root`；不可用时用 `run-as` 包内 helper 或 drozer agent 代发，别直接放弃。
8. 把每个组件的 `android:enabled` 与 `exported` 终值记成表，后面每次动态调用结果都回填对照。

## 核心知识点

### exported 的三条判定路径

- 路径一：显式 `android:exported="true|false"`，任何 targetSdk 下都以此为准，优先级最高。
- 路径二：未声明 `exported` 但存在 `<intent-filter>`，且 `targetSdkVersion <= 30` → 默认 `true`；这是历史行为的兼容逻辑，写在 `PackageParser` 的 `parseActivityOrAlias` 里。
- 路径三：既无 `exported` 也无 `intent-filter` → 默认 `false`，无论 targetSdk 多少，一律不可跨应用拉起。
- Android 12（API 31）起，targetSdk>=31 且组件带 `intent-filter` 却未声明 `exported`，`aapt2 link` 阶段直接报错，安装期报 `INSTALL_PARSE_FAILED_MANIFEST_MALFORMED`。
- `android:exported` 对 provider 有额外含义：`exported="false"` 时还要看 `grantUriPermissions`，两者是"能否直接连"与"能否被临时授权"的区别。
- `application` 级的 `android:exported` **不存在**，只有组件级生效，别被某些反编译工具的行号误导。
- 组件可通过 `android:enabled="false"` 关闭，但 `PackageManager.setComponentEnabledSetting` 可绕过静态开关，条件是调用方持有 `CHANGE_COMPONENT_ENABLED_STATE`。
- 增量下发（Dynamic Feature / split APK）里的组件在主 `AndroidManifest.xml` 里看不到，要 `aapt2 dump xmltree --file split_feature.xml` 或直接遍历 `apk.get_split_names()`。
- 判定顺序建议固定为：显式 exported → 是否带 filter → targetSdk → permission → enabled，这条链能覆盖 95% 的清单题。
- `exported` 的读取发生在 `PackageParser` 解析阶段，之后 `PackageManager` 缓存的是解析结果；`am` 报错里的 `not exported from uid` 用的就是这个值。
- 系统应用（`com.android.settings`、`com.android.permissioncontroller`）的清单不可改，但 `cmd package query-activities` 能列出它们对外开放的入口，常被当作提权跳板。

### permission 与 protectionLevel 的权限面

- `protectionLevel` 基础值只有四类可用：`normal`（自动授予）、`dangerous`（运行时弹窗）、`signature`（同签名授予）、`internal`（仅系统）。
- 组合标志决定附加条件：`|privileged`（需在 `/system/priv-app`）、`|development`（debug 包可用）、`|appop`（需 appops 授权）、`|installer`（由安装器授予）、`|pre23`（旧应用兼容）。
- `signatureOrSystem` 自 API 23 起标记为 deprecated，实际等价于 `signature|privileged`。
- 声明在 `<application android:permission="X">` 上会作用于全部子组件，但只要某个组件自己声明了 `android:permission`，组件级覆盖应用级。
- 权限判定发生在 `ActivityManagerService` 的 `checkComponentPermission`：`exported=true` 且 `permission=null` 才是真正无门槛。
- 攻击侧最常利用的是 `normal`：任何应用写一行 `<uses-permission>` 即可，甚至无需安装自己的包——`adb shell am` 以 shell uid 调用时若权限是 normal 也会被放行。
- `signature` 权限的绕过点通常不在权限本身，而在"是否存在同签名的另一个 APK"或"目标把校验写在了 Java 层"。
- `android:permission` 只对跨应用调用生效；同 uid（`sharedUserId`）或同进程组件互调不受限。
- 自定义权限若在 `AndroidManifest.xml` 里只 `uses-permission` 而未 `<permission>` 声明，安装会静默失败在 `INSTALL_FAILED_DUPLICATE_PERMISSION` 或直接不授予。
- `normal` 权限安装即授予，不需要 `pm grant`；只有 `dangerous` 才走运行时弹窗或 `adb shell pm grant`。
- 别按权限名猜语义：`com.example.permission.ADMIN` 完全可能是 `normal`，必须读 `protectionLevel` 字面值。

### taskAffinity 与 launchMode 的任务栈副作用

- `taskAffinity` 决定 Activity 归属哪个任务；默认值是包名，空字符串表示"不归属任何任务"，必须配 `FLAG_ACTIVITY_NEW_TASK` 才有独立任务。
- `launchMode="singleTask"` + 非默认 `taskAffinity` → 该 Activity 独占一个任务，且后续同 affinity 的 Intent 会复用已有实例并回调 `onNewIntent`。
- `launchMode="singleInstance"` 更极端，独占任务且不允许其它 Activity 进入，返回栈行为与常规完全不一致。
- `allowTaskReparenting="true"` 允许 Activity 从启动它的任务迁移到 affinity 匹配的任务，这是任务劫持（StrandHogg 类）的静态前提之一。
- Android 10（API 29）起限制后台启动 Activity，`startActivity` 在无可见窗口时被拦截；但 `singleTask` 的复用路径与 `PendingIntent` 仍可绕过部分限制。
- 复现时用 `dumpsys activity activities` 看 `taskAffinity=` 与 `mResumedActivity`，比只看清单更可靠。
- `launchMode` 还会影响 `onNewIntent` 是否触发：`singleTop` 只在栈顶复用时触发，`singleTask` 在任何位置复用都触发。
- `FLAG_ACTIVITY_CLEAR_TOP`、`FLAG_ACTIVITY_SINGLE_TOP` 这两个 Intent flag 会覆盖清单里的 launchMode，动态路径要一起看。
- `android:excludeFromRecents="true"` 的 Activity 不出现在最近任务列表，但仍是独立 task 的成员，`dumpsys activity recents` 照样能看到。
- `android:noHistory="true"` 会在离开时销毁实例，依赖"拉起后回读界面状态"的利用方式会失效，要改成 hook 返回值。

### debuggable / allowBackup / usesCleartextTraffic 三个开关

- `android:debuggable="true"` 的生产后果：`run-as` 可用、JDWP 端口可 attach、`am set-debug-app` 可挂载；等于把 `/data/data/<pkg>` 完全打开。
- `run-as` 依赖包名与 uid 映射，多用户或 work profile 下要加 `--user <id>`，否则读到的是另一个 profile 的空目录。
- `android:allowBackup` 默认值是 `true`（未声明时即允许备份），配合 `android:backupAgent` 可自定义备份内容。
- `android:fullBackupContent="@xml/backup_rules"` 用 `<include domain="sharedpref" path="."/>` 白名单控制，只写 include 不写 exclude 时其余域默认不备份。
- Android 12（API 31）起 `adb backup` 对 targetSdk>=31 的应用不再打包其数据（非 debuggable 时），备份提取路线只在旧包或 debuggable 包上有效。
- `usesCleartextTraffic` 默认值：targetSdk<=27 为 `true`，targetSdk>=28 为 `false`；显式写 `true` 才算放行明文。
- `network_security_config` 优先级高于 `usesCleartextTraffic`，`<base-config cleartextTrafficPermitted="true">` 可整体放行，`<domain-config>` 可按域放行。
- `android:extractNativeLibs="false"` 会让 so 直接从 APK 映射，`/data/app/.../lib/` 下没有实体文件，脱壳脚本会扑空。
- `usesCleartextTraffic` 与 `network_security_config` 同时存在时以 config 为准，config 未覆盖的域回落到 `base-config`。
- `allowBackup="false"` 也可能被厂商备份通道或 `adb backup -shared` 部分绕过，不要当成绝对屏障。

### 静态提取：aapt2 / apkanalyzer / androguard

- `aapt2 dump badging` 只给 package、versionCode、launchable-activity、sdkVersion 这些摘要，不展开组件树。
- `aapt2 dump xmltree app.apk --file AndroidManifest.xml` 输出带节点缩进的 AST，是判 exported 最快的命令行方式。
- `apkanalyzer manifest print app.apk` 直接输出可读 XML，遇到 `aapt2` 版本不匹配（`failed to load include path`）时换它最省事。
- `apkanalyzer manifest permissions app.apk` 一次列出所有 `uses-permission`，比 grep 清单更稳。
- `apktool d -f -o out app.apk` 产出 `AndroidManifest.xml` 与 `res/xml/`，适合需要看 `backup_rules`、`network_security_config` 的场景。
- `jadx -d out app.apk` 反编译 Java 层，`grep -rn "setComponentEnabledSetting\|getParcelableExtra"` 定位动态行为。
- `androguard` 的 `APK.get_android_manifest_xml()` 返回 lxml Element，可编程遍历，适合批量题。
- 二进制清单被混淆时（`resources.arsc` 换表、字符串加密），`aapt2` 仍能读出属性名因为属性 ID 固定，值可能被替换成资源引用 `@string/x`，要回 `resources.arsc` 解。
- 校验清单完整性：对同一 APK 分别跑 `aapt2` 与 `apkanalyzer`，两者组件数量不一致说明有 split 或动态 feature。

```bash
# 最小提取流水线：清单 + 权限 + 导出组件数，一条命令链跑完
apktool d -f -s -o out app.apk                       # -s 不反编译 dex，只解资源与清单
aapt2 dump badging app.apk | grep -E "package:|sdkVersion|targetSdkVersion|launchable"
aapt2 dump xmltree app.apk --file AndroidManifest.xml > m.txt
apkanalyzer manifest permissions app.apk              # 全部 uses-permission
grep -c 'android:exported="true"' m.txt               # 显式导出的组件数
grep -B3 -A8 'exported="true"' m.txt | head -40       # 看导出组件的上下文
```

### minSdk/targetSdk 行为差异速查

| 能力 | 旧 targetSdk（<=30） | 新 targetSdk（>=31） |
| --- | --- | --- |
| 隐式导出 | 有 filter 即 `exported=true` | 必须显式声明，否则安装失败 |
| 隐式 Intent 启动自有组件 | 允许 | Android 14 起禁止，需显式 component |
| PendingIntent 可变性 | 可省略 flag | 必须 `FLAG_IMMUTABLE`/`FLAG_MUTABLE` |
| 动态注册 Receiver | 默认导出 | Android 14 起须 `RECEIVER_EXPORTED`/`NOT_EXPORTED` |
| 包可见性 | 可任意查询 | 需 `<queries>` 或特定 intent 才能看到别的包 |
| `adb backup` | 可用 | 对 targetSdk>=31 失效（非 debuggable） |

- `minSdkVersion` 影响的是安装门槛与 API 可用性，不改变导出语义；但 `minSdk<24` 的包在 `am start` 参数校验上更松。
- `targetSdkVersion` 才是行为开关，同一份代码换 targetSdk 重打包，导出判定与 Intent 解析结果都会变。
- `maxSdkVersion` 在 `<uses-permission>` 上会让权限在新系统上自动失效，读清单时容易忽略。
- `compileSdkVersion` 不可从 APK 直接读出，别把 `aapt2 dump badging` 里的 sdkVersion 当成编译版本。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/平台策略层（Android 版本对 manifest 语义的强制要求）｜L2 工具链层（aapt2、apkanalyzer、androguard、apksigner 的版本行为）｜L3 运行时/环境层（设备 API 级别、Play 政策、CTF 镜像）｜L4 题型/出题层（题目 APK 的 targetSdk 决定你看到的是新行为还是旧行为）。
- **L1｜`android:exported` 强制声明**：仍然成立。Android 12（API 31，2021-10）起，带 `<intent-filter>` 的 activity/service/receiver 必须显式写 `android:exported`，缺失时 targetSdk 31+ 直接编译/安装失败；这让 2021 年前后的大量老题 APK 在 Android 12+ 设备上装不上，分析时要用 `--bypass-low-target-sdk-block` 或直接静态解析。
- **L1｜Android 14（API 34）隐式 intent 限制**：窗口收窄。2023-10 起，发往应用内部组件的隐式 intent 只投递给 exported 组件，未导出组件收不到；本文 Step 4 里"用隐式 intent 打未导出组件"的路径在 API 34+ 目标上失效，必须换显式 intent（`-n pkg/.Cls`）或深链。
- **L1｜动态注册 receiver 的导出标志**：仍然成立。Android 13（API 33，2022-08）起 targetSdk 33+ 调 `registerReceiver` 必须带 `RECEIVER_EXPORTED`/`RECEIVER_NOT_EXPORTED`，否则运行时抛 `SecurityException`；题目里如果有自定义广播验证，先在 smali 里搜这两个常量确认它没被 Android 13 打挂。
- **L1｜PendingIntent 可变性**：仍然成立。Android 12（API 31）起创建 `PendingIntent` 必须显式指定 `FLAG_IMMUTABLE` 或 `FLAG_MUTABLE`，漏写直接 `IllegalArgumentException`；涉及通知/快捷方式的题在 12+ 设备上要先确认这行有没有补。
- **L3｜Play 的 targetSdk 门槛**：窗口收窄。2024-08-31 起新应用与更新须 targetSdk ≥34，2025-08-31 起须 ≥35；这决定了真实 App 的行为基线，而 CTF 题目 APK 常年停在 targetSdk 29–31，本文"minSdk/targetSdk 行为差异速查"必须以 APK 里的实际值判定，不能按当前设备版本推断。
- **L3｜aapt2 / apkanalyzer**：仍然成立。`aapt2 dump xmltree/badging` 在 build-tools 34/35 上行为不变，是本文 Step 1 最稳的路径；`apkanalyzer` 依赖 cmdline-tools 且 2023 年后默认输出更啰嗦，脚本里建议优先 aapt2，解析失败再退回 androguard。
- **L2｜androguard 4.x（2021 起）**：条件可用。4.0 重写了 `APK` 解析，Python 3.8+ 可用，但对 split APK 只认传入的单个 APK，遇到 `base.apk` + `split_config.*` 要逐个解析再合并组件表；老脚本里的 `apk.get_activities()` 在 4.x 仍可用，`get_permissions()` 返回结构有变。
- **L2｜apksigner 与签名方案**：仍然成立。Android 11（API 30）起只认 v2+ 签名，v1-only 的题包在 11+ 装不上；重打包后用 `apksigner verify --verbose` 确认 v2/v3 都在，再 `adb install -r -t`。
- **L4｜题型变化**：仍然成立。早期题以"导出 activity 直接拿 flag"为主，2023 年后更多是"未导出组件 + 深链/app link + 权限组合"，本文 Step 3 的权限面判定比枚举更重要；Android 14 的行为变化反而成了新题点（让选手解释为什么老 payload 不生效）。
- **验证**：`aapt2 dump xmltree --file AndroidManifest.xml base.apk | grep -E 'exported|permission|targetSdk'` 先拿到静态事实；再 `adb shell cmd package resolve-activity --brief -a <action> -d <uri>` 确认隐式 intent 在当前设备上是否还能解析到目标组件。

## 攻击链与解题流程

下面五步是依赖关系：上一步的产物就是下一步的输入，跳步会得到"能装不能调"的错误结论。

```bash
# 一条最小复现链，先跑通用再按组件类型分叉
adb install -r -t app.apk
adb shell pm list packages -3 | grep -i <pkg>
adb shell cmd package resolve-activity -a android.intent.action.MAIN -c android.intent.category.LAUNCHER <pkg>
adb shell am start -W -n <pkg>/<cmp> --es p /data/data/<pkg>/files/x
adb logcat -d -s ActivityManager:I | tail -20
```

### Step 1 — 还原可读清单

**目的**：拿到组件树、导出标记、权限声明与 SDK 版本这四个基准，后面所有判定都建立在这份清单上。
**命令**：`aapt2 dump xmltree app.apk --file AndroidManifest.xml > manifest.txt && aapt2 dump badging app.apk | head -5`
**失败分支**：`aapt2` 报版本不匹配或输出为空时，改用 `apkanalyzer manifest print app.apk`；仍失败则 `apktool d -f -o out app.apk` 读 `out/AndroidManifest.xml`，再不行用 `androguard` 直接解析二进制。

### Step 2 — 枚举导出组件并按类型分组

**目的**：把 `exported=true`（含隐式导出）的 Activity/Service/Receiver/Provider 分成四组，决定每组的触发命令不同。
**命令**：`grep -nE "<(activity|service|receiver|provider)" manifest.txt`，配合下文枚举脚本一次性产出 CSV。
**失败分支**：组件名是 `@string/xxx` 资源引用时 grep 不到字面量，用 `aapt2 dump resources app.apk | grep -A2 xxx` 反查，或直接跑脚本读属性引用。

### Step 3 — 判定权限面

**目的**：确认目标组件前面到底有没有一堵墙，避免把 `signature` 权限当成可绕过的普通校验。
**命令**：`aapt2 dump xmltree app.apk --file AndroidManifest.xml | grep -B2 -A6 "protectionLevel"`，再用 `adb shell dumpsys package <pkg> | grep -A2 permission` 核对实际授予。
**失败分支**：权限声明在框架/系统包（如 `android.permission.INTERACT_ACROSS_USERS`）里，清单中只有 `uses-permission`；改用 `adb shell pm list permissions -g -d` 或 `dumpsys package <pkg> | grep requested` 反查 protectionLevel。

### Step 4 — 实际触发组件

**目的**：验证"清单可导出"与"运行时可调用"是否一致，这是本题是否成立的分水岭。
**命令**：`adb shell am start -n <pkg>/<activity> --es key value`；Service 用 `am start-foreground-service -n <pkg>/<svc>`；Receiver 用 `am broadcast -a <action> -n <pkg>/<rcv>`；Provider 用 `content query --uri content://<authority>/<path>`。
**失败分支**：返回 `Permission Denial: not exported from uid` → 组件实际非导出，回头查是否被 `activity-alias` 覆盖；返回 `does not exist` → 类名被 proguard 改名或组件在 split 包里；返回 `SecurityException: Unable to find explicit activity class` → 用 `cmd package resolve-activity` 确认真实入口。

### Step 5 — 确认越权结果并固化

**目的**：把"能拉起"升级成"能读到/改到数据"，产出一条可复现的证据链而不是一次成功的 `am start`。
**命令**：`adb logcat -c && adb shell am start -n <pkg>/<cmp> --es path /data/data/<pkg>/shared_prefs/x.xml && adb logcat -d | grep -iE "exception|denied|<pkg>"`，配合 `adb shell run-as <pkg> cat /data/data/<pkg>/shared_prefs/x.xml` 比对内容变化。
**失败分支**：logcat 无回显（release 包关闭日志）→ 改用 `adb shell dumpsys activity top` 看实际栈，或用 `frida -U -f <pkg> -l hook.js --no-pause` 在 `startActivity` 处下断观察参数；写文件失败 → 检查 SELinux 上下文 `ls -Z` 与 `run-as` 是否真的切换了 uid。

## 常见变体与绕过

- **隐式导出漏判**：清单没写 `exported` 但带 filter，旧 targetSdk 下即为 true；判据是 `aapt2 dump badging` 的 `sdkVersion:'30'` 与组件存在 filter 同时成立。
- **activity-alias 覆盖**：别名单独声明 `exported`/`permission`，与目标 Activity 不同；判据是 `am start -n pkg/.Alias` 成功而 `pkg/.Real` 报 not exported。
- **application 级权限误读**：`<application android:permission>` 被当成组件权限；判据是组件自身 node 上没有 `android:permission` 属性即继承应用级。
- **signature 权限的兄弟包**：目标检查 `checkSignatures` 而非清单权限；判据是拿不到权限但同签名的另一个包能直接调。
- **normal 权限自提权**：重打包时补一行 `<uses-permission>` 即可；判据是重签名后安装成功且调用不再报 `Permission Denial`。
- **enabled=false 动态开启**：组件默认关闭但代码里有 `setComponentEnabledSetting`；判据是 `pm dump` 显示 `enabled=true` 与 `enabledSetting=1` 并存。
- **split/动态 feature 藏组件**：主清单无该组件，`aapt2 dump xmltree --file <split>.xml` 才有；判据是 `pm path <pkg>` 返回多条 APK 路径。
- **Provider 的 URI 授权旁路**：provider 非导出但 `grantUriPermissions=true`，配合外层 Activity 的 `FLAG_GRANT_READ_URI_PERMISSION` 可读；判据是 `content query` 直连被拒但经 Activity 转发成功。
- **taskAffinity 任务复用**：`singleTask` + 空 affinity 让攻击者 Activity 落到目标任务；判据是 `dumpsys activity activities` 中出现跨包同名 taskAffinity。
- **debuggable 直接改配置**：不绕权限，直接 `run-as` 改 SharedPreferences 让校验分支短路；判据是 `run-as <pkg> ls /data/data/<pkg>` 可列目录。
- **provider 路径前缀错配**：`grantUriPermissions` 与 `<path-permission>` 覆盖范围不一致时可越权读子目录；判据是 `content read --uri content://<auth>/files/../shared_prefs/x.xml` 返回非空。
- **独立进程导致的假阴性**：目标组件在 `:remote` 进程，`am start` 成功但主进程日志无输出；判据是 `ps -A | grep <pkg>` 出现两个 pid。

## 工具与脚本模板

- `aapt2 dump badging app.apk`：拿 package、launchable-activity、sdkVersion，先建立包级基准。
- `aapt2 dump xmltree app.apk --file AndroidManifest.xml`：输出 AST，`-A` 不展开属性时可加 `--no-values` 提速。
- `apkanalyzer manifest print app.apk`：清单转可读 XML，兼容性最好的一档。
- `apkanalyzer manifest permissions app.apk`：一次性列出 `uses-permission`，省掉 grep。
- `apktool d -f -o out app.apk`：解出 `res/xml/`，看 `network_security_config.xml` 与 `backup_rules.xml`。
- `jadx -d out app.apk --show-bad-code`：反编译 Java，配合 `grep -rn "getParcelableExtra\|startActivity(getIntent"`。
- `adb shell dumpsys package <pkg>`：看运行时组件状态、granted 权限、`enabledSetting`，是清单的运行时超集。
- `adb shell cmd package resolve-activity -a <action> -d <uri>`：验证隐式解析最终落到哪个组件。
- `adb shell am start -W -n <pkg>/<cmp>`：`-W` 等结果返回 `Status: ok` 或异常，比盲发好判。
- `adb shell run-as <pkg> sh`：debuggable 包直接拿应用沙箱 shell。
- `drozer` 的 `app.package.attacksurface <pkg>`：自动统计导出组件数量，适合快速摸底。
- `mobsf` 的 `manifest` 分析：图形化列出 exported/permission，适合写记录。
- `adb shell pm enable <pkg>/<cmp>`：打开 `android:enabled="false"` 的组件，需要 `CHANGE_COMPONENT_ENABLED_STATE`。
- `adb shell cmd package query-activities -a <action>`：列出能响应某 action 的全部组件，用来找隐式入口。

```python
# 依赖：pip install androguard；用于批量枚举 APK 的导出面
from androguard.core.apk import APK

NS = "{http://schemas.android.com/apk/res/android}"  # androguard 返回带命名空间的 lxml 元素
apk = APK("app.apk")
mf = apk.get_android_manifest_xml()
print("pkg=%s target=%s" % (apk.get_package(), apk.get_target_sdk_version()))
for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
    for el in mf.iter(tag):
        name = el.get(NS + "name")
        exp = el.get(NS + "exported")
        perm = el.get(NS + "permission")
        n_f = len(list(el.iter("intent-filter")))
        # 隐式导出：有 filter 且未显式声明，targetSdk<=30 时实际为 true
        implicit = exp is None and n_f > 0
        print("%-14s %-55s exported=%-5s perm=%-38s filters=%d implicit=%s"
              % (tag, name, exp, perm, n_f, implicit))
```

- 如果上面的 `name` 全为 `None`，说明该版本 androguard 的属性没有加命名空间，把 `NS` 置为空串再跑一次。
- 结果落 CSV：`... | tee enum.csv`，再 `sort -t= -k2` 按 exported 排序，优先看 `exported=True` 且 `perm=None` 的行。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `am start` 报 `does not exist` | 类名被 proguard 混淆或组件在 split 包 | 用 `cmd package resolve-activity` 反查，或 `pm path` 确认 split |
| 清单显示 exported=true 但仍被拒 | 组件声明的 `android:permission` 为 signature | `dumpsys package` 看 `requested permissions` 的 protectionLevel |
| `aapt2 dump xmltree` 输出为空 | aapt2 版本与 APK 编译版本不兼容 | 换 `apkanalyzer manifest print`，或升级 build-tools |
| 同一个 APK 两次解析组件数不同 | 有 `<activity-alias>` 或动态 feature | 分别用 `iter` 与 `get_activities()` 两套 API 交叉核对 |
| `run-as` 报 `package not debuggable` | release 包 `debuggable=false` | 重打包改 `android:debuggable="true"` 并重签名；注意 v2 签名会因篡改失效 |
| `adb backup` 输出 0 字节 | targetSdk>=31 的备份限制 | 改走 `run-as` 或直接 `adb pull /data/data/<pkg>`（需 root） |
| 明文流量抓不到 | 应用 pin 了证书或走了 QUIC | 先看 `network_security_config` 有无 pin-set，再考虑禁用 QUIC |
| `am start` 成功但界面无变化 | 目标在 `:remote` 进程或被 `excludeFromRecents` 隐藏 | `dumpsys activity top` 看 resumed 的组件名与 pid |
| 重打包后报 `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 只改了清单没重签名 | `apksigner sign --ks debug.keystore app.apk` 后重装 |

- 验证：`aapt2 dump badging` 与 `apkanalyzer manifest print` 得到的组件总数一致，才算清单还原正确。
- 验证：`am start` 返回 `Status: ok` 且 `dumpsys activity top` 中出现目标 Activity，才算真正拉起而非被杀。
- 验证：`dumpsys package <pkg>` 中该组件的 `enabled=true` 且 `exported=true` 同时成立，才算运行时确认可导出。
- 验证：越权读取的结果与 `run-as`/备份得到的原始内容逐字节一致，才算数据面打通。
- 验证：同一 payload 在重装一次后仍复现，才排除掉"上次手工改过配置"的假象。
- 验证：`dumpsys package` 里 `enabledSetting` 为 `0`（DEFAULT）或 `1`（ENABLED）且与 `am` 实测一致，才算排除"静态可导出、动态被禁"的误判。

## 进阶方向

- 用 `androguard` + `lief` 批量扫 100+ APK，统计 targetSdk 与隐式导出并存的比例，验证"老包才吃隐式导出"这一假设。
- 对比 `PackageParser` 在 API 28/31/34 三个分支的 `parseActivityOrAlias` 源码，找出 `exported` 默认值的确切判定行号。
- 构造一个 targetSdk=30 但运行在 Android 14 上的包，测试系统对"新平台 + 旧目标"的兼容层究竟放宽了哪些调用。
- 研究 `sharedUserId` 的实际生效条件（签名一致 + 同 installed 顺序），验证跨包同 uid 是否真的免权限。
- 用 `dumpsys activity activities` 采集任务栈快照，量化 `singleTask` + 空 affinity 在 Android 10/12/14 上的行为差异。
- 把清单枚举脚本接到 CI：对每个 APK 输出"导出且无权限"的组件列表，观察是否有回归。
- 研究 `device_config` 中 `package_manager_service` 相关开关，看能否在测试机上复现不同 targetSdk 的解析语义。
- 用 `cmd package dump` 对比 ART 解释执行与 AOT 编译下组件解析结果，验证"清单只解析一次"这一假设。

## 参考来源

- Android Developers《App manifest》总览：https://developer.android.com/guide/topics/manifest/manifest-intro （访问于 2026-12-13）
- Android Developers《`<activity>`》元素，含 exported/launchMode/taskAffinity 语义：https://developer.android.com/guide/topics/manifest/activity-element （访问于 2026-12-13）
- Android Developers《`<permission>`》元素与 protectionLevel 取值：https://developer.android.com/guide/topics/manifest/permission-element （访问于 2026-12-13）
- Android 12 行为变更（exported 显式声明、PendingIntent 可变性）：https://developer.android.com/about/versions/12/behavior-changes-12 （访问于 2026-12-13）
- Android 14 行为变更（隐式 Intent 与非导出组件、动态 Receiver 导出）：https://developer.android.com/about/versions/14/behavior-changes-14 （访问于 2026-12-13）
- Android Developers aapt2 命令行参考：https://developer.android.com/studio/command-line/aapt2 （访问于 2026-12-13）
- Android Developers apkanalyzer 参考：https://developer.android.com/tools/apkanalyzer （访问于 2026-12-13）
- OWASP MASTG（移动应用安全测试指南，含平台交互测试项）：https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- androguard 文档（APK 解析 API）：https://androguard.readthedocs.io/en/latest/ （访问于 2026-12-13）
