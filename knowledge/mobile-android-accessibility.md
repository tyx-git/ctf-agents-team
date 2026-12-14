---
title: "CTF Mobile - Android 无障碍服务滥用"
categories: ["mobile"]
topics:
  - "AccessibilityService 声明与系统绑定"
  - "事件流与窗口内容读取"
  - "performAction 与手势注入"
  - "Android 13 受限设置与侧载限制"
  - "恶意无障碍链与 CTF 自动化 bot"
signals:
  - "service 声明 android:permission=\"android.permission.BIND_ACCESSIBILITY_SERVICE\""
  - "meta-data android:name=\"android.accessibilityservice\" 指向 @xml 配置"
  - "配置 XML 含 canRetrieveWindowContent=\"true\" 或 canPerformGestures=\"true\""
  - "accessibilityEventTypes=\"typeAllMask\" 且未限定 packageNames"
  - "settings get secure enabled_accessibility_services 返回目标包名"
  - "dumpsys accessibility 出现该包的 bound service 与 eventTypes"
  - "manifest 同时申请 SYSTEM_ALERT_WINDOW 与 RECEIVE_BOOT_COMPLETED 且无启动图标"
load_when: "目标 APK 声明无障碍服务、题目需要自动点击/读屏/自动化 bot，或样本行为表现为代点与界面窃取时加载本文"
---

# CTF Mobile - Android 无障碍服务滥用

> **适用版本**：Android 5.0（API 21）– Android 15（API 35）；`isAccessibilityTool` 自 API 31 引入，Android 13 起侧载应用受"受限设置"约束，Android 14 起对非无障碍工具类服务加强提示
> **最后更新**：2026-12-13
> **覆盖**：服务声明与配置 XML、事件与节点树读取、performAction/手势、adb 开关、受限设置、恶意链与 bot 自动化
> **参考**：Android Developers（AccessibilityService、无障碍服务指南、Settings.Secure、Android 13/14 行为变更）、AOSP frameworks/base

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

无障碍滥用的判据集中在"服务声明 + 系统开关 + 运行时事件"三层。CTF 里它有两个常见身份：恶意样本的窃密组件，或题目自带的自动化 bot（帮你点按钮、读屏幕）。先分清是哪一种，再决定逆向还是利用。

- 看到 `service` 上 `android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"` → 这是系统级绑定权限，只有系统能 bind，应用自己不能直接启动该服务。
- 看到 `android:exported="true"` 且带 `android.accessibilityservice.AccessibilityService` 的 intent-filter → 服务可被系统发现，缺一不可。
- 看到 `meta-data android:name="android.accessibilityservice"` → 真正的能力写在它指向的 `res/xml/*.xml` 里，只看清单会漏判。
- 看到配置里 `canRetrieveWindowContent="true"` → 能读取当前窗口的完整节点树，包括其他应用的输入框文本。
- 看到 `accessibilityEventTypes="typeAllMask"` 且 `packageNames` 为空 → 监听全系统事件，正常辅助功能极少这样声明。
- 看到 `canPerformGestures="true"` → 可注入手势（点击、滑动），等价于"代用户操作"。
- 看到 `canRequestFilterKeyEvents="true"` 且 `accessibilityFlags` 含 `flagRequestFilterKeyEvents` → 可截获按键，密码输入存在被记录的风险。
- 看到 `settings get secure enabled_accessibility_services` 输出目标包名 → 服务已被启用，这是运行时最硬的证据。
- 看到 `dumpsys accessibility` 里有该包且 `eventTypes` 很宽 → 服务正在收事件，可进一步看它处理了哪些类型。
- 看到应用只有无障碍服务、没有 launcher Activity、图标还被 `activity-alias` 隐藏 → 典型恶意驻留形态。
- 看到 `accessibilityFlags` 含 `flagRetrieveInteractiveWindows` → 能遍历所有窗口，悬浮窗与输入法窗口里的内容也会被读走。
- 看到 `notificationTimeout="0"` 或极小值 → 追求事件实时性，正常辅助功能不需要这么高频。
- 看到 `android:packageNames` 只列了银行/支付包名 → 定向窃取，范围越窄越说明是定向样本。

判读之后按"看到 X → 下一步"推进：

- 看到 BIND 权限但没找到配置 XML → 用 `aapt2 dump xmltree` 定位 `meta-data` 的 `resource`，再 `aapt2 dump xmltree --file res/xml/xxx.xml` 读配置。
- 看到 `canRetrieveWindowContent` → 直接去 dex 里搜 `getRootInActiveWindow`、`findAccessibilityNodeInfosByText`、`getText`。
- 看到 `typeAllMask` → 追踪 `onAccessibilityEvent` 里对 `TYPE_VIEW_TEXT_CHANGED` 的处理，凭据往往从这里落地。
- 看到服务已被启用 → 立刻 `dumpsys accessibility` 与 `logcat` 双查，确认事件是否真的在流。
- 看到受限设置提示 → 说明是侧载安装，Android 13+ 需要用户手动"允许受限设置"后才能开启。
- 看到 bot 语义（题目要求自动提交、验证码点击）→ 优先考虑用 adb `input`/uiautomator 复现，而不是复刻无障碍服务。
- 看到 `flagRetrieveInteractiveWindows` → 检查是否调用 `getWindows()` 遍历悬浮窗，覆盖攻击常靠它读密码键盘。
- 看到 `packageNames` 定向 → 把包名列表和题目目标对齐，判断样本的窃取目标。

补测清单，命中即止：

1. `apkanalyzer manifest print app.apk | grep -n -A6 "BIND_ACCESSIBILITY_SERVICE"`。
2. `aapt2 dump xmltree app.apk --file res/xml/accessibility_service_config.xml`。
3. `adb shell settings get secure enabled_accessibility_services`。
4. `adb shell dumpsys accessibility | sed -n '/Bound services/,/^$/p'`。
5. `adb shell uiautomator dump /sdcard/ui.xml && adb pull /sdcard/ui.xml` 对照节点树。
6. `adb logcat | grep -iE "AccessibilityService|TYPE_VIEW_TEXT_CHANGED"`。

## 核心知识点

### 声明、绑定与系统校验

- 服务必须由系统 bind，应用侧只能通过 `Settings.ACTION_ACCESSIBILITY_SETTINGS` 引导用户开启，无法自行 `startService`。
- 绑定三要素：`BIND_ACCESSIBILITY_SERVICE` 权限、`AccessibilityService` 的 intent-filter、`meta-data` 指向的配置 XML，缺一项系统就不会列出该服务。
- 系统在 `AccessibilityManagerService` 里维护启用列表，持久化在 `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES`，格式为 `包名/类名:包名/类名`。
- `AccessibilityService.onServiceConnected()` 在绑定成功后回调，`onUnbind()` 在关闭时回调，样本常在 `onServiceConnected` 里注册屏幕状态监听。
- `AccessibilityServiceInfo` 是运行时的能力快照，`getServiceInfo()` 可读回 `eventTypes`、`flags`、`notificationTimeout`。
- `android:description` 会显示在系统设置里，恶意样本常写"系统服务""电池优化"之类文案。
- 服务默认进程与应用同进程，被 `android:process` 拆分后仍受同一 UID 约束，权限不会因此扩大。
- `BIND_ACCESSIBILITY_SERVICE` 是 `signature|privileged` 级权限，第三方应用声明它只是为了通过系统校验，本身不获得额外权力。
- 服务的 `android:exported` 必须为 true 系统才会解析，但即使为 true，普通应用也无法 bind，权限拦在前面。
- `AccessibilityServiceInfo` 的 `flags` 可以在运行时用 `setServiceInfo()` 改写，样本常用它临时扩大监听范围。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 服务是否真的启用 | `enabled_accessibility_services` 含该包 | 继续看 dumpsys 的 bound 状态 |
| 是否能读屏 | 配置 `canRetrieveWindowContent=true` | 搜 `getRootInActiveWindow` 调用 |
| 是否能代点 | 配置 `canPerformGestures=true` 或调用 `performAction` | 找 `ACTION_CLICK`/`dispatchGesture` |
| 是否在偷按键 | `canRequestFilterKeyEvents=true` + `flagRequestFilterKeyEvents` | 搜 `onKeyEvent` |
| 是否隐藏自身 | 无 launcher 或 `activity-alias` 禁用 | 查 `pm list packages` 与 `dumpsys package` |

```xml
<!-- res/xml/accessibility_service_config.xml 的最小恶意配置 -->
<accessibility-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:accessibilityEventTypes="typeAllMask"
    android:accessibilityFeedbackType="feedbackGeneric"
    android:accessibilityFlags="flagReportViewIds|flagRetrieveInteractiveWindows|flagRequestFilterKeyEvents"
    android:canPerformGestures="true"
    android:canRequestFilterKeyEvents="true"
    android:canRetrieveWindowContent="true"
    android:description="@string/acc_desc"
    android:notificationTimeout="100"
    android:isAccessibilityTool="false" />
```

### 事件类型与窗口内容读取

- `TYPE_VIEW_TEXT_CHANGED` 携带 `AccessibilityEvent.getText()`，密码框在多数输入法下仍会以明文进入事件（取决于 `password` 标记与输入法实现）。
- `TYPE_WINDOW_STATE_CHANGED` 给出当前 `packageName` 与 `className`，是判断"用户切到了哪个应用"的主要信号。
- `TYPE_VIEW_CLICKED` 的 `getSource()` 指向被点节点，配合 `getText()` 可还原"点了哪个按钮"。
- `TYPE_WINDOW_CONTENT_CHANGED` 在列表滚动与动态刷新时高频触发，样本通常在这里做去抖（`notificationTimeout`）。
- `TYPE_NOTIFICATION_STATE_CHANGED` 能读到通知的 `Parcelable` 内容，短信验证码常从这里被截走。
- `getRootInActiveWindow()` 返回 `AccessibilityNodeInfo` 树，`findAccessibilityNodeInfosByViewId`/`ByText` 是定位控件的常用入口。
- 节点树默认过滤"不重要"的 view，要拿到完整层级必须加 `flagIncludeNotImportantViews`。
- `flagRetrieveInteractiveWindows` 允许遍历所有可交互窗口（`getWindows()`），多窗口/悬浮窗场景必须开。
- `AccessibilityNodeInfo.getText()` 只对可见文本有效，密码框返回的是掩码或空串，别把"读不到"当成"没输入"。
- 节点树是跨进程快照，`refresh()` 之后句柄可能失效，遍历时要检查 `isVisibleToUser()` 与节点是否 stale。
- `AccessibilityEvent.getText()` 返回 `List<CharSequence>`，多段文本要按顺序拼接才能还原完整输入。
- `getSource()` 返回的节点可能为 null（窗口已销毁），遍历前必须判空，否则样本会静默丢事件。

### performAction 与手势注入

- `performAction(ACTION_CLICK)` 直接触发控件点击，不经过触摸屏，不受 `FLAG_SECURE` 之外的坐标限制。
- `ACTION_SET_TEXT` 可以直接改写 `EditText` 内容，配合 `ACTION_FOCUS` 使用；很多"自动填表"的 bot 走这条路。
- `ACTION_SCROLL_FORWARD`/`ACTION_SCROLL_BACKWARD` 用于列表翻页，比手势注入稳定。
- `dispatchGesture()` 走真实手势注入，需要 `canPerformGestures="true"`，可用于划动验证码、图案锁。
- `performGlobalAction(GLOBAL_ACTION_BACK/HOME/RECENTS)` 可模拟系统导航，`GLOBAL_ACTION_LOCK_SCREEN` 在部分版本需要设备管理配合。
- 手势注入的坐标是屏幕绝对坐标，多分辨率适配要用 `AccessibilityNodeInfo.getBoundsInScreen()` 动态算。
- 点击失败最常见原因是节点不可点击（`isClickable()==false`），需要向上找可点击祖先或直接用手势点坐标。
- 无障碍注入的事件会带 `FLAG_INJECTED`，部分应用会据此拒绝操作（反自动化），这是绕过检测的切入点。
- `dispatchGesture` 的回调 `GestureResultCallback` 在取消时返回 `onCancelled`，样本常用它判断是否被系统拦截。
- `ACTION_SET_TEXT` 需要节点 `isEditable()` 为真，否则返回 false 且不抛异常，失败是静默的。

### 开启、关闭与 adb 操控

- 开关键：`accessibility_enabled=1` 与 `enabled_accessibility_services` 同时正确才算真正启用，只改一个不生效。
- `settings put secure enabled_accessibility_services com.x/com.x.Svc` 需要 `WRITE_SECURE_SETTINGS`，普通 shell 通过 adb 可写。
- 多个服务用 `:` 分隔；清空用 `settings put secure enabled_accessibility_services ""` 并置 `accessibility_enabled 0`。
- `adb shell dumpsys accessibility` 能看到 `Bound services`、`eventTypes`、`feedbackType` 与当前 `mIsEnabled`。
- `adb shell cmd accessibility` 只在部分版本提供子命令，兼容性差，不如直接读写 secure settings。
- 关闭路径：系统设置 → 无障碍 → 已下载的服务 → 关闭；应用被卸载时系统会自动清理启用记录。
- 强制停止（`am force-stop`）会解绑服务，重启后若 `accessibility_enabled` 仍为 1，系统会尝试重新绑定。
- 监听 `AccessibilityManager.AccessibilityStateChangeListener` 可以感知开关变化，样本常用来做自愈（被关后重新引导开启）。
- `settings put` 写入后系统通过 `ContentObserver` 异步生效，脚本里要留 1–2 秒再断言。
- 部分 ROM 把启用列表存在厂商自定义键里，adb 写入标准键后必须回读 `dumpsys` 确认。

```bash
# 启用（包名/类名必须是清单里的完整形式）
adb shell settings put secure enabled_accessibility_services com.demo/.SpyService
adb shell settings put secure accessibility_enabled 1
adb shell dumpsys accessibility | grep -A12 "Bound services"
# 关闭并清理
adb shell settings put secure accessibility_enabled 0
adb shell settings put secure enabled_accessibility_services ""
```

### Android 13/14 的限制与检测

- Android 13 起，"受限设置"（restricted settings）对侧载安装的应用生效：无障碍、通知监听等敏感授权需用户先进入应用信息页点"允许受限设置"。
- 该限制按安装来源判定（session installer 来源），`adb install` 与商店安装的行为可能不同，测试时要记录安装方式。
- Android 14 起，声明 `isAccessibilityTool="false"` 的服务在开启时会收到更强的系统警告，且部分能力受审计。
- `isAccessibilityTool` 自 API 31 引入，语义是"该服务是否真的用于辅助残障用户"，与能否读屏无直接技术绑定，但影响系统提示与商店政策。
- 系统设置里会显示服务名与描述，恶意样本靠伪装文案降低警惕，取证时应记录 `description` 字符串。
- 检测面：`dumpsys accessibility` 的 bound 列表 + `settings` 的启用记录 + 应用是否具备 launcher 入口三者交叉。
- 卸载残留一般不存在：包被移除后系统会从 `enabled_accessibility_services` 中剔除对应项。
- OEM ROM 可能额外要求"后台弹窗""自启动"权限，复现失败时先排查厂商限制。
- 受限设置入口在"应用信息 → 右上角菜单 → 允许受限设置"，各 ROM 文案不同但路径一致。
- 声明 `isAccessibilityTool="true"` 的服务开启提示更弱，样本会滥用这个标记，检测时应视为可疑信号。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（无障碍服务的系统绑定模型是否仍成立）｜L2 实现/库层（`AccessibilityServiceInfo`、节点树、手势注入的框架版本行为）｜L3 工具/环境层（adb、secure settings、ROM 受限设置与平台策略）｜L4 题型/出题层（CTF 里还出不出、出成恶意样本还是自动化 bot）；越靠 L1 失效越慢，L3 最容易被一次系统升级整体带走。
- **L1｜无障碍服务的系统绑定模型**：仍然成立。服务只能由系统 bind，`BIND_ACCESSIBILITY_SERVICE` 是 `signature|privileged` 级权限、应用无法 `startService` 自启，这套模型从 API 21 到 Android 16（API 36，2025-06）没有变化；因此任何"复刻服务"的题都必须落到设置页或 adb 写 secure settings 两条路，别指望应用内直接拉起。
- **L2｜`AccessibilityServiceInfo` 与 `isAccessibilityTool`**：条件可用。`isAccessibilityTool` 自 API 31（Android 12）引入，Android 14（API 34，2023-10）起 targetSdk 34 且声明 false 的服务在开启时会收到更强的系统提示、部分 ROM 追加二次确认；能力判定仍以 `dumpsys accessibility` 读回的 flags 为准，不看清单文案。
- **L2｜`getRootInActiveWindow` 与节点树读取**：仍然成立。API 21–36 的方法签名未变，`findAccessibilityNodeInfosByText`/`ByViewId` 仍是定位控件的入口；但节点树只覆盖可见窗口，密码框 `getText()` 返回掩码的现状在 Android 14/15 上依旧，要拿明文只能 hook `getText()` 或改走 `onKeyEvent`（需 `canRequestFilterKeyEvents`）。
- **L2｜`dispatchGesture` 与 `performAction`**：条件可用。`dispatchGesture` 自 API 24 引入、Android 16 上仍可用，`ACTION_SET_TEXT` 对非 editable 节点静默返回 false；Android 14 起部分厂商 ROM 对注入事件打 `FLAG_INJECTED` 检测，坐标点击比节点点击更脆，用 `getBoundsInScreen()` 动态算坐标是必要步骤。
- **L3｜adb 写 `secure` 表启用服务**：条件可用。`settings put secure accessibility_enabled 1` 与 `enabled_accessibility_services` 必须同时写，写入后经 `ContentObserver` 异步生效，脚本要留 1–2 秒再断言；Android 13（API 33）起侧载应用还要过"受限设置"，Android 15/16 的部分 ROM 把启用列表迁到厂商自定义键，必须回读 `dumpsys` 才能确认。
- **L3｜Android 13 受限设置与 Android 16 高级保护**：窗口收窄。2022-08 的 Android 13 起，非商店安装的应用开启无障碍前需在应用信息页手动"允许受限设置"；Android 16（API 36）的 Advanced Protection 模式默认收紧侧载与敏感授权（细节以 Android 16 发布说明为准），预置该模式的比赛镜像会让 adb 直改 settings 失效，只能回 UI 路径。
- **L3｜`dumpsys accessibility` 作为绑定证据**：条件可用。`Bound services` 段在 Android 12–16 的字段基本稳定，但 OEM 会裁剪或改名；稳妥判据是 `settings get secure enabled_accessibility_services` 回读加 `logcat -s AccessibilityService` 双查，只有配置 XML 里的声明不能算绑定成功。
- **L3｜`uiautomator dump` 作为无障碍替代**：仍然成立。Android 16 上 `uiautomator dump /sdcard/ui.xml` 仍可用，是无障碍开关被平台策略挡住时的首选替代；但它只给静态快照，验证码类动态界面仍需 `input tap` 加截图循环，别指望一次 dump 拿全。
- **L4｜题型重心迁移**：仍然成立但重心变了。2023–2026 年"自己写一个无障碍服务代点"的题明显减少，更多是给一个已启用的恶意样本让你还原它读了什么（`dumpsys` + `logcat` + Frida hook）；题目若只要求自动提交，优先用 adb `input`/`uiautomator` 复现，不必复刻服务。
- **验证**：`adb shell settings get secure enabled_accessibility_services`、`adb shell dumpsys accessibility | sed -n '/Bound services/,/^$/p'` 与 `adb logcat -s AccessibilityService` 三处同时出现目标包名与事件输出，才算本文主路径在当前镜像成立；只有清单与配置 XML 声明不能作为证据。

## 攻击链与解题流程

### Step 1：定位服务与配置

**目的**：确认样本是否声明了无障碍服务，以及它申请了哪些能力。
**命令**：`apkanalyzer manifest print app.apk | grep -B2 -A8 "BIND_ACCESSIBILITY_SERVICE"`
**失败分支**：清单被混淆或服务名动态拼接时，改用 `aapt2 dump xmltree app.apk --file AndroidManifest.xml` 搜 `accessibilityservice`；仍找不到则 `jadx` 搜 `AccessibilityService` 子类，从代码反推声明。

### Step 2：读取配置 XML 定能力

**目的**：拿到 `eventTypes`、`flags`、`canRetrieveWindowContent`、`canPerformGestures` 的真实取值。
**命令**：`aapt2 dump xmltree app.apk --file res/xml/acc_config.xml`
**失败分支**：路径不确定时先 `aapt2 dump xmltree app.apk --file AndroidManifest.xml | grep -A3 "accessibilityservice"` 取 `resource` 引用；资源被压缩则解包后 `grep -r "canRetrieveWindowContent" res/xml/`。

### Step 3：确认当前启用状态

**目的**：判断服务是否已经在跑，避免把"声明了"误当成"生效了"。
**命令**：`adb shell settings get secure enabled_accessibility_services && adb shell dumpsys accessibility | grep -i "com.demo"`
**失败分支**：`settings` 返回 `null` 时用 `adb shell settings list secure | grep accessibility` 全量看；无权限读则改在应用进程内 hook `AccessibilityManager.getEnabledAccessibilityServiceList`。

### Step 4：启用并观察事件流

**目的**：让服务真正收到事件，验证它能读到什么。
**命令**：`adb shell settings put secure enabled_accessibility_services com.demo/.SpyService && adb shell settings put secure accessibility_enabled 1 && adb logcat -s AccessibilityService`
**失败分支**：Android 13+ 侧载被"受限设置"拦截时，先在应用信息页手动允许，或改用 `adb install -i com.android.vending` 伪装来源；服务不绑定则检查 intent-filter 与 `exported`。

### Step 5：复现窃取或自动化

**目的**：形成"输入 → 事件 → 落地"的完整证据链，或完成题目要求的自动交互。
**命令**：`adb shell input text "flag{test}"` 后 `adb logcat | grep -i "TYPE_VIEW_TEXT_CHANGED"`，同时 `adb exec-out screencap -p > state.png`
**失败分支**：事件没打印时用 frida hook `AccessibilityService.onAccessibilityEvent` 直接 dump `event.getText()`；若目标是自动化点击，改用 `uiautomator dump` + `input tap` 绕开无障碍。

## 常见变体与绕过

- **按键过滤窃取**：开 `flagRequestFilterKeyEvents` 后在 `onKeyEvent` 里记录按键；判据是 `dumpsys accessibility` 的 flags 含该位且 dex 里有 `onKeyEvent` 重写。
- **通知监听联动**：无障碍读屏 + `NotificationListenerService` 截短信验证码；判据是清单同时声明两个 BIND 权限。
- **悬浮窗叠加**：无障碍负责点击、`SYSTEM_ALERT_WINDOW` 负责画假界面；判据是 `dumpsys window` 出现该包的 overlay 层。
- **图标隐藏驻留**：用 `activity-alias` 默认 disabled 隐藏入口；判据是 `pm list packages` 有包但 launcher 里没有图标。
- **多服务串联**：主服务只做守护，检测到被关闭就拉起另一个服务重新引导开启；判据是 `enabled_accessibility_services` 里出现同一包的两个类名。
- **bot 作为 oracle**：题目给你的自动化脚本本身就是无障碍服务，用它代替人点验证码；判据是题目附件里出现 `AccessibilityService` 子类且逻辑全是 `performAction`。
- **受限设置绕过**：诱导用户手动"允许受限设置"后再开启服务；判据是首次开启被系统弹窗拦截，二次进入设置页才成功。
- **剪贴板读取**：无障碍读屏配合 `ClipboardManager` 抓复制内容；判据是代码里同时出现 `getPrimaryClip` 与节点遍历。
- **adb 直启替代**：不启用无障碍，直接用 `input tap`/`uiautomator` 完成自动化；判据是没有任何无障碍声明但行为一致。
- **无障碍按钮快捷开关**：`flagRequestAccessibilityButton` 在系统导航栏生成快捷入口；判据是配置含该 flag 且设置页出现对应按钮。
- **通知代点**：监听通知事件后直接 `performAction(ACTION_CLICK)` 点掉"允许"；判据是 `TYPE_NOTIFICATION_STATE_CHANGED` 分支里出现 performAction。
- **输入法协同**：无障碍读屏 + 自研输入法截获按键；判据是清单同时声明 `InputMethodService` 与无障碍服务。

## 工具与脚本模板

- `aapt2 dump xmltree app.apk --file res/xml/acc.xml`：读配置 XML 的原始属性，最可靠。
- `apkanalyzer manifest print app.apk`：快速定位 service 段与 meta-data。
- `adb shell settings get secure enabled_accessibility_services`：看启用列表。
- `adb shell settings put secure accessibility_enabled 1`：配合上一条完成启用。
- `adb shell dumpsys accessibility`：看 bound 服务、eventTypes、当前开关。
- `adb shell uiautomator dump /sdcard/ui.xml`：导出节点树，作为无障碍读屏的对照。
- `adb shell input tap X Y`：不依赖无障碍的点击替代方案。
- `adb shell input text "..."`：向焦点输入框注入文本，复现窃取链。
- `jadx-gui app.apk`：定位 `onAccessibilityEvent`、`performAction`、`dispatchGesture` 调用点。
- `frida -U -f com.demo -l acc.js`：hook 事件回调，dump 文本与包名。
- `objection -g com.demo explore`：快速看 Activity/Service 与当前环境。
- `scrcpy`：实时观察界面变化，配合录屏取证。
- `adb shell settings list secure | grep -i access`：全量列出 secure 键，排查厂商自定义项。
- `frida-trace -U -f com.demo -j "*Accessibility*!*"`：批量跟踪无障碍相关方法。
- `adb shell am force-stop com.demo`：解绑服务，用于验证重绑定与自愈行为。

```javascript
// deps: frida-server 已部署；frida -U -f com.demo -l acc.js --no-pause
Java.perform(function () {
  var Svc = Java.use("android.accessibilityservice.AccessibilityService");
  Svc.onAccessibilityEvent.implementation = function (ev) {
    try {
      var pkg = ev.getPackageName();
      var cls = ev.getClassName();
      var type = ev.getEventType();
      var txt = "";
      if (ev.getText() !== null) txt = ev.getText().toString();
      console.log("[acc] type=" + type + " pkg=" + pkg + " cls=" + cls + " text=" + txt);
    } catch (e) {}
    return this.onAccessibilityEvent(ev);
  };
});
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 清单有服务但系统设置里看不到 | 缺 intent-filter 或 meta-data 指向错误 | 三项声明逐条核对，`aapt2` 看原始 XML |
| 改了 settings 但服务没启动 | `accessibility_enabled` 未置 1 或类名写错 | 用 `包名/完整类名`，并同时置开关 |
| `dumpsys` 有服务但收不到事件 | `packageNames` 限制了范围或 `eventTypes` 不含该类型 | 读配置 XML，必要时 hook `setServiceInfo` 改运行时值 |
| 读不到密码框文本 | 节点是 password 类型，`getText` 返回掩码 | 改看 `onKeyEvent` 或输入法侧日志 |
| Android 13 上无法开启 | 侧载触发"受限设置" | 应用信息页手动允许，或换安装来源 |
| 点击无效 | 目标节点 `isClickable=false` | 向上找可点击祖先，或按 `getBoundsInScreen` 用坐标手势 |
| 卸载后仍显示启用 | 卸载未完成或系统缓存未刷新 | `pm list packages` 确认，必要时重启系统服务 |
| 事件里 `getText()` 为空 | 控件是 password 或文本未提交 | 改看 `onKeyEvent` 或输入法日志 |
| `dispatchGesture` 无反应 | 未声明 `canPerformGestures` 或坐标越界 | 补配置并校验坐标范围 |

验证：`dumpsys accessibility` 的 Bound services 里出现该包且 `eventTypes` 非零，才算服务真正绑定。
验证：`logcat` 或 frida 输出中事件带目标应用包名与文本，才算读屏生效，配置文件声明不算。
验证：`settings get secure enabled_accessibility_services` 返回的字符串包含 `包名/类名` 才算启用，只看 `accessibility_enabled=1` 不够。
验证：点击后目标界面确实发生状态变化（截图对比或 `uiautomator dump` 差异），才算 `performAction` 成功。
验证：自动化脚本在关闭无障碍后仍能完成任务，说明它走的是 adb/uiautomator 路线，不能作为无障碍证据。
验证：`getWindows()` 返回的窗口列表包含目标应用窗口，才算具备跨窗口读取能力，单看 `canRetrieveWindowContent` 不够。

## 进阶方向

- 研究 `AccessibilityManagerService` 的绑定校验顺序，找出 OEM 上"已启用但未绑定"的具体条件。
- 对比 `flagIncludeNotImportantViews` 开关前后节点树的差异，量化哪些控件默认不可见。
- 在 Android 13/14 上复现"受限设置"的判定依据（安装来源、sessionId），验证 `adb install -i` 是否能绕过。
- 分析 `dispatchGesture` 注入事件在 `MotionEvent` 上的标记，评估应用侧反自动化检测的可靠性。
- 把无障碍读屏与 `uiautomator dump` 的输出做结构化对比，做一个"能力探测"脚本。
- 研究无障碍服务的自愈链（被关闭后重新引导开启）在真实恶意样本中的实现差异。
- 对比 `performAction` 与 `dispatchGesture` 在目标应用 `MotionEvent` 上的差异，评估反自动化检测的覆盖面。
- 研究运行时改写 `AccessibilityServiceInfo` 能否绕过系统对 `canRetrieveWindowContent` 的静态校验。

## 参考来源

- Android Developers: 创建无障碍服务 — https://developer.android.com/guide/topics/ui/accessibility/service （访问于 2026-12-13）
- Android Developers: `AccessibilityService` 参考 — https://developer.android.com/reference/android/accessibilityservice/AccessibilityService （访问于 2026-12-13）
- Android Developers: `AccessibilityServiceInfo` — https://developer.android.com/reference/android/accessibilityservice/AccessibilityServiceInfo （访问于 2026-12-13）
- Android Developers: `AccessibilityNodeInfo` — https://developer.android.com/reference/android/view/accessibility/AccessibilityNodeInfo （访问于 2026-12-13）
- Android Developers: `Settings.Secure` — https://developer.android.com/reference/android/provider/Settings.Secure （访问于 2026-12-13）
- Android Developers: Android 13 行为变更 — https://developer.android.com/about/versions/13/behavior-changes-13 （访问于 2026-12-13）
- Android Developers: Android 14 行为变更 — https://developer.android.com/about/versions/14/behavior-changes-14 （访问于 2026-12-13）
- Android Developers: adb 工具 — https://developer.android.com/tools/adb （访问于 2026-12-13）
- AOSP frameworks/base 源码 — https://android.googlesource.com/platform/frameworks/base/ （访问于 2026-12-13）
