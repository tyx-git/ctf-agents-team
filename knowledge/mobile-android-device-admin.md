---
title: "CTF Mobile - Android Device Admin 与设备管理器"
categories: ["mobile"]
topics:
  - "DeviceAdminReceiver 与 BIND_DEVICE_ADMIN"
  - "device_admin.xml 策略声明"
  - "DevicePolicyManager 能力矩阵"
  - "Device Owner 与 adb dpm 操控"
  - "锁屏勒索与残留检测"
signals:
  - "receiver 声明 android:permission=\"android.permission.BIND_DEVICE_ADMIN\""
  - "meta-data android:name=\"android.app.device_admin\" 指向 @xml 策略文件"
  - "策略 XML 含 wipe-data / reset-password / force-lock 节点"
  - "dumpsys device_policy 的 Active Admins 列表出现目标包"
  - "adb shell dpm set-device-owner 返回 Success 或账号占用报错"
  - "intent-filter 含 android.app.action.DEVICE_ADMIN_ENABLED"
load_when: "目标 APK 声明设备管理器、题目涉及锁屏/擦除/密码策略，或需要判断 admin 是否已激活与如何停用时加载本文"
---

# CTF Mobile - Android Device Admin 与设备管理器

> **适用版本**：Android 5.0（API 21）– Android 15（API 35）；`resetPassword` 自 API 26 起废弃，Android 9 起官方推荐 Device Owner/Profile Owner 替代传统 admin，Android 10 起多处策略收紧
> **最后更新**：2026-12-13
> **覆盖**：admin 声明三段式、uses-policies 策略解析、DevicePolicyManager 能力、dpm 命令、勒索形态、停用与残留
> **参考**：Android Developers（Device administration、DevicePolicyManager、DeviceAdminReceiver、DeviceAdminInfo）、AOSP frameworks/base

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

设备管理器（device admin）是 Android 早期的企业管控机制，能力全部围绕"锁屏、密码、擦除"三件事。CTF 里它通常以两种形式出现：样本用 admin 做锁屏勒索，或者题目要求你判断某个 APK 激活后能干什么、怎么在不触发擦除的前提下停用。

- 看到 `receiver` 带 `android:permission="android.permission.BIND_DEVICE_ADMIN"` → 这是 admin 接收器的标志，系统通过该权限发放管控指令。
- 看到 `meta-data android:name="android.app.device_admin"` → 真正的能力清单在它指向的 XML 里，必须继续解析。
- 看到 `android.app.action.DEVICE_ADMIN_ENABLED` 的 intent-filter → 系统在激活后广播，样本常在这里做初始化（藏图标、起服务）。
- 看到策略 XML 里有 `<wipe-data/>` → 该应用可以在指令下执行恢复出厂设置，属于最高危能力。
- 看到 `<reset-password/>` 与 `<limit-password/>` → 可强行改锁屏密码或限制密码复杂度，勒索锁屏的典型组合。
- 看到 `<force-lock/>` → 可立即锁屏，配合改密可把用户挡在门外。
- 看到 `<disable-camera/>` 或 `<encrypted-storage/>` → 企业管控语义，恶意样本较少声明，说明它可能是从 DPC 模板改的。
- 看到 `dumpsys device_policy` 的 Active Admins 出现目标包 → 该 admin 已激活，此时任何移除操作都要先确认 `onDisableRequested` 的返回值。
- 看到 `dpm set-device-owner` 返回 `Success` → 设备已经是该应用的 Device Owner，权限远大于普通 admin。
- 看到应用声明 admin 却没有任何业务 UI → 纯管控/勒索型样本，代码重点在 `DeviceAdminReceiver` 的回调。
- 看到 `android:testOnly="true"` → 可被 `dpm remove-active-admin` 直接移除，说明样本考虑了反复调试。
- 看到策略里同时有 `<watch-login/>` 与 `<wipe-data/>` → 失败计数擦除的前置条件齐了，测试时必须先关掉这条策略。

判读之后按"看到 X → 下一步"推进：

- 看到 BIND 权限但找不到策略 XML → 解析 `meta-data` 的 `resource` 引用，再去 `res/xml/` 按名查找。
- 看到 `<wipe-data/>` → 后续所有实验都先备份/用快照机，任何"移除失败后重试"的操作都可能触发擦除。
- 看到 `<reset-password/>` → 去 dex 搜 `resetPassword`、`setPasswordQuality`，确认改密触发条件。
- 看到 Active Admins 已包含目标包 → 先读 `onDisableRequested` 返回值，再决定用 `dpm remove-active-admin` 还是 UI 卸载。
- 看到 `dpm` 报账号占用 → 说明设备已配置账号，`set-device-owner` 必须恢复出厂后重试。
- 看到 admin 无 UI → 把分析重心放到 `DeviceAdminReceiver` 的 `onPasswordFailed`/`onDisabled` 回调上。
- 看到 `testOnly` → 优先用 `dpm` 而不是走 UI 激活/停用，排错路径更短。
- 看到 `<watch-login/>` + `<wipe-data/>` 同时出现 → 任何密码输入实验都在快照机做，禁止连续试错。

补测清单，命中即止：

1. `apkanalyzer manifest print app.apk | grep -B3 -A10 "BIND_DEVICE_ADMIN"`。
2. `aapt2 dump xmltree app.apk --file res/xml/device_admin.xml`。
3. `adb shell dumpsys device_policy | sed -n '/Active Admins/,/^$/p'`。
4. `adb shell dumpsys device_policy | grep -i "device owner"`。
5. `adb shell dpm set-active-admin com.x/.Admin` 观察返回码。
6. `adb shell am start -a android.app.action.ADD_DEVICE_ADMIN --es android.app.extra.DEVICE_ADMIN com.x/.Admin`。

## 核心知识点

### 声明三段式与激活流程

- 第一段是 `receiver` 的 `android:permission="android.permission.BIND_DEVICE_ADMIN"`，确保只有系统能发管控广播。
- 第二段是 `meta-data`，`android:name` 固定为 `android.app.device_admin`，`android:resource` 指向策略 XML。
- 第三段是 `intent-filter` 里的 `android.app.action.DEVICE_ADMIN_ENABLED`，系统在激活成功后发送。
- 激活入口是 `DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN`（字符串 `android.app.action.ADD_DEVICE_ADMIN`），配套 extra `EXTRA_DEVICE_ADMIN`（`Parcelable`）与 `EXTRA_ADD_EXPLANATION`。
- 用户必须点"激活"才会真正生效，应用无法静默激活自己；唯一的静默路径是 Device Owner 预配置（adb/NFC/QR）。
- 激活成功后 `DevicePolicyManager.isAdminActive(component)` 返回 true，`getActiveAdmins()` 列表里出现该组件。
- 停用只能由 admin 自身或 Device Owner 发起：`removeActiveAdmin(component)`，普通应用无法移除别人的 admin。
- 卸载一个已激活的 admin 应用，系统会先走 `onDisableRequested`，返回的 `CharSequence` 会作为警告展示给用户。
- `DeviceAdminReceiver` 的回调包括 `onEnabled`、`onDisabled`、`onDisableRequested`、`onPasswordChanged`、`onPasswordFailed`、`onPasswordSucceeded`、`onLockTaskModeEntering`。
- 部分 ROM 会在"设备管理器"设置页显示应用名与描述，取证时要记录 `android:description`。
- 接收器类必须继承 `DeviceAdminReceiver`，否则激活时系统会判定组件无效。
- `android:exported` 在 Android 12+ 必须显式声明，admin 接收器通常为 true 才能接收系统广播。

```xml
<!-- AndroidManifest.xml 片段 -->
<receiver android:name=".EvilAdmin"
    android:permission="android.permission.BIND_DEVICE_ADMIN"
    android:exported="true">
    <meta-data android:name="android.app.device_admin"
        android:resource="@xml/device_admin" />
    <intent-filter>
        <action android:name="android.app.action.DEVICE_ADMIN_ENABLED" />
    </intent-filter>
</receiver>
```

### 策略 XML 与 uses-policies

- 根节点固定为 `<device-admin xmlns:android="...">`，可带 `android:visible="false"` 让应用在设备管理器列表里隐藏（旧版本有效）。
- 子节点 `<uses-policies>` 内的每个标签对应 `DeviceAdminInfo.USES_POLICY_*` 常量，声明了才允许调用对应 API。
- `<limit-password/>`、`<watch-login/>`、`<reset-password/>`、`<force-lock/>`、`<wipe-data/>`、`<expire-password/>`、`<encrypted-storage/>`、`<disable-camera/>`、`<disable-keyguard-features/>` 是常用九项。
- 声明了策略不等于一定会用，检测时要回到 dex 找 `DevicePolicyManager` 的实际调用点。
- 若调用未声明的策略，API 会抛 `SecurityException`，这是判断"声明与行为是否一致"的直接手段。
- `<wipe-data/>` 对应 `wipeData(0)`；传 `DevicePolicyManager.WIPE_EXTERNAL_STORAGE` 会连外部存储一起清。
- `<disable-keyguard-features/>` 可关闭锁屏上的相机、通知等特性，常被用来降低用户求助能力。
- 策略 XML 是编译期资源，改它需要重打包；但运行时行为仍受 `targetSdk` 与系统版本约束。
- 策略节点的书写顺序不影响能力，系统按标签名解析而非位置，别按行号推断优先级。
- 同一策略重复声明不会叠加效果，但会让 XML 更难读，分析时按集合去重后再映射 API。

### DevicePolicyManager 能力矩阵

| 能力 | 关键 API | 所需策略/身份 | 风险 |
| --- | --- | --- | --- |
| 立即锁屏 | `lockNow()` | `<force-lock/>` | 中 |
| 改锁屏密码 | `resetPassword(String)` | `<reset-password/>`，API 26 起废弃 | 高 |
| 密码复杂度 | `setPasswordQuality(int)` | `<limit-password/>` | 中 |
| 失败次数擦除 | `setMaximumFailedPasswordsForWipe(int)` | `<watch-login/>` + `<wipe-data/>` | 高 |
| 恢复出厂 | `wipeData(int)` | `<wipe-data/>` | 极高 |
| 禁用相机 | `setCameraDisabled(boolean)` | `<disable-camera/>` | 低 |
| 强制加密 | `setStorageEncryption(...)` | `<encrypted-storage/>` | 中 |
| 关闭状态栏 | `setStatusBarDisabled(...)` | Device Owner | 高 |
| Kiosk 锁定 | `setLockTaskPackages(...)` | Device Owner | 高 |
| 隐藏应用 | `setApplicationHidden(...)` | Device Owner | 中 |

- `PASSWORD_QUALITY_*` 取值：`UNSPECIFIED=0`、`SOMETHING=0x10000`、`NUMERIC=0x20000`、`ALPHABETIC=0x40000`、`ALPHANUMERIC=0x50000`、`COMPLEX=0x60000`。
- `resetPassword` 自 API 26（Android 8.0）起标记废弃，实际效果在非 Device Owner 场景下被大幅削弱。
- `setMaximumFailedPasswordsForWipe` 与 `<wipe-data/>` 组合是最危险的"自毁"配置，测试时切勿在真机上连续输错。
- `setKeyguardDisabled`、`setStatusBarDisabled`、`setLockTaskPackages` 需要 Device Owner 或 Profile Owner 身份。
- 普通 admin 的能力边界止于锁屏/密码/擦除，不能静默装应用、不能读其他应用数据。
- `setPasswordQuality` 只约束新设置的密码，不改已有密码；要立即生效必须再调 `resetPassword`。
- `wipeData(0)` 清内部存储，传 `WIPE_EXTERNAL_STORAGE` 会连外置存储一起清，两者都不可逆。
- 权限校验发生在调用瞬间，`SecurityException` 的 message 会直接指出缺失的 uses-policy，是定位能力的好线索。

```bash
# 查看当前策略状态与 Owner 身份
adb shell dumpsys device_policy | sed -n '1,80p'
adb shell dumpsys device_policy | grep -iE "Device Owner|Profile Owner|Active Admins"
```

### Device Owner 与 Profile Owner

- Device Owner（DO）是设备级最高管控身份，只能在一台"无账号、未配置"的设备上设置，通常通过 adb、NFC 或 QR 预配置。
- Profile Owner（PO）作用于工作资料或单个用户，可在已配置设备上通过 `dpm set-profile-owner` 设置。
- `adb shell dpm set-device-owner com.x/.Admin` 的成功输出是 `Success: Device owner set to package ComponentInfo{...}`。
- 常见失败：`Not allowed to set the device owner because there are already some accounts on the device`，需移除账号或恢复出厂。
- 另一类失败：`because device owner is already set` 或 `because the device is already provisioned`，只能恢复出厂后重试。
- DO 可以静默安装/卸载、隐藏应用、禁用状态栏、配置 WiFi 与 VPN，能力远超传统 admin。
- 普通 admin 被移除不影响 DO 身份；DO 的移除基本只能靠 `dpm remove-active-admin`（testOnly）或恢复出厂。
- `dpm remove-active-admin` 对非 testOnly 的 admin 会报 `Attempt to remove non-test admin`，这是判断组件属性的快捷方式。
- DO 身份在 `dumpsys device_policy` 的 `Device Owner:` 段，PO 在 `Profile Owner` 段，两者可以同时存在。
- `set-profile-owner` 要求目标用户已有工作资料或为空用户，向主用户设置会直接失败。

### adb dpm 与测试专用标志

- `dpm set-active-admin <component>`：免 UI 激活 admin，适合批量复现。
- `dpm set-device-owner <component>`：设置 DO，要求设备干净。
- `dpm set-profile-owner <component> --user <id>`：设置 PO。
- `dpm remove-active-admin <component>`：移除 admin，仅对 `android:testOnly="true"` 或 debuggable 应用有效。
- `android:testOnly="true"` 的应用无法从商店安装，但可 `adb install -t`，是 CTF 样本常见标记。
- `dumpsys device_policy` 的 `mAdminList` 与 `Active Admins` 是判断激活状态的第一手材料。
- 移除后 `getActiveAdmins()` 不再包含该组件，但应用数据目录与已下发的策略可能残留。
- 策略下发后即使 admin 被移除，部分设置（如密码质量）在部分版本上不会自动回滚，需要手动确认。
- `dpm` 的输出直接反映系统判定，报错文本比 logcat 更可靠，排错先看它。
- `dpm set-active-admin` 只完成激活，不会自动拉起应用，需要另行 `am start`。

### 滥用形态：锁屏勒索与"自毁"

- 锁屏勒索套路：激活 admin → `setPasswordQuality(COMPLEX)` + `resetPassword(随机串)` → `lockNow()`，用户无法解锁。
- 变种是配合 `setMaximumFailedPasswordsForWipe`，输错若干次直接触发擦除，形成"付钱或丢数据"的二选一。
- 另一种是纯 `wipeData()` 的破坏型样本，激活后倒计时擦除，分析时必须在快照环境里跑。
- 部分样本在 `onDisableRequested` 返回恐吓文案（"停用将清除数据"），利用系统弹窗阻止用户停用。
- 隐藏图标 + admin 组合让用户难以找到卸载入口；系统设置里的"设备管理器"页是唯一入口。
- 企业 DPC 与恶意样本在技术上同源，区别只在签名、分发渠道与用户知情，这也是取证要记录安装来源的原因。
- 勒索样本常把解锁校验写在 `onPasswordFailed` 里，静态分析重点看计数阈值与比对逻辑。
- 只声明 `<force-lock/>` 的样本破坏性有限，按"骚扰型"处理即可，不要为它上擦除实验。
- 取证时应记录激活时间、策略字段与 `description` 文案，三者合起来能还原攻击意图。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/语义层（admin 三段式声明与激活模型是否仍成立）｜L2 实现/库层（`DevicePolicyManager` 各 API 的版本可用性与废弃节奏）｜L3 工具/环境层（`dpm` 命令、shell 权限、testOnly 与卸载策略）｜L4 题型/出题层（锁屏勒索题是否还常见）；L1 不动，L2 从 Android 9 起持续向 Device Owner 收敛。
- **L1｜admin 三段式声明**：仍然成立。`BIND_DEVICE_ADMIN`（signature|privileged）、`meta-data android.app.device_admin` 指向策略 XML、`DEVICE_ADMIN_ENABLED` 的 intent-filter，三件套在 Android 16（API 36）仍是激活前提；缺任一项系统就不会列出该 admin，这是最先要核准的事实。
- **L2｜`resetPassword` 的废弃**：窗口收窄。API 26（Android 8.0）起 deprecated，Android 14/15 上非 Device Owner 调用基本无效或被静默忽略；勒索型样本的"改密锁屏"在 2023 年后的镜像里只剩 `setPasswordQuality` 加 `lockNow` 的部分效果。
- **L2｜Device Owner 与 Profile Owner**：条件可用。`dpm set-device-owner` 到 Android 16 仍要求设备无账号、未配置，失败文案仍是 `already some accounts on the device`；`set-profile-owner` 仍是工作资料场景唯一入口，向主用户设置必然失败。
- **L2｜`wipeData` 与失败计数擦除**：仍然成立（能力本身）。`<wipe-data/>` 加 `setMaximumFailedPasswordsForWipe` 组合在 Android 16 上仍可触发，声明与调用不匹配则抛 `SecurityException`；所有验证必须在快照机做，且先关掉计数擦除。
- **L2｜Android 14 的 DPM 废弃项**：窗口收窄。`setStatusBarDisabled`/`setKeyguardDisabled` 一类在 API 34 起标注 deprecated（以 API 34 参考文档的标注为准），替代是 lock task 模式；老样本照抄这些 API 在 14+ 上会静默无效，分析时要区分"没生效"与"没调用"。
- **L3｜`dpm` 命令族**：仍然成立。`set-active-admin` 与 `remove-active-admin` 在 Android 16 的 shell 上仍可用，`remove-active-admin` 仍只对 testOnly 或 debuggable 生效；报 `Attempt to remove non-test admin` 即判死，改走 UI 停用。
- **L3｜`dumpsys device_policy` 字段稳定性**：仍然成立。Active Admins / Device Owner / Profile Owner 三段仍是权威判据，Android 14/15 上字段顺序有调整但段名未变；用 `sed -n '/Active Admins/,/^$/p'` 按段取，比按行号截取稳。
- **L3｜`android:testOnly` 与 `adb install -t`**：仍然成立。2023 年后 CTF 样本仍常带 testOnly 方便反复调试与移除，`dumpsys package` 的 TEST_ONLY flag 与 `pm list packages -d` 可交叉确认，这条决定了能否用 `dpm` 快速清理。
- **L3｜admin 卸载与策略残留**：条件可用。Android 15/16 上已激活 admin 的应用卸载前仍需先停用，且密码质量、相机禁用等策略移除后不一定回滚；取证要逐项回读 `dumpsys device_policy`，不能假设卸载即清理。
- **L4｜题型**：仅历史题（作为主考点）。2023–2026 年以"激活 admin 锁屏勒索"为主题的 CTF 题明显减少，更多是恶意样本分析题里的一段行为；判据仍是策略 XML 与 dex 调用点是否一一对应，只看 XML 会高估样本。
- **验证**：`adb shell dumpsys device_policy | sed -n '/Active Admins/,/^$/p'` 出现目标组件，且 `aapt2 dump xmltree app.apk --file res/xml/device_admin.xml` 里确有对应 `uses-policies` 节点、运行时调用不抛 `SecurityException`，才算能力判定成立；Device Owner 身份只认 dumpsys 的 `Device Owner:` 段。

## 攻击链与解题流程

### Step 1：定位 admin 接收器

**目的**：确认样本是否注册了设备管理器，以及接收器类名。
**命令**：`apkanalyzer manifest print app.apk | grep -B2 -A10 "BIND_DEVICE_ADMIN"`
**失败分支**：清单被混淆时用 `aapt2 dump xmltree app.apk --file AndroidManifest.xml` 搜 `device_admin`；仍找不到则 `jadx` 搜 `extends DeviceAdminReceiver`，从类反推声明。

### Step 2：解析策略 XML 定能力

**目的**：列出 `uses-policies` 的全部节点，映射成实际可调用的 API。
**命令**：`aapt2 dump xmltree app.apk --file res/xml/device_admin.xml`
**失败分支**：资源名不确定时先从 `meta-data` 的 `resource` 引用取路径；资源被压缩或重命名则解包 APK 后 `grep -rl "uses-policies" res/`。

### Step 3：确认激活状态与身份

**目的**：区分"只是声明"与"已经激活"，并判断是普通 admin 还是 DO/PO。
**命令**：`adb shell dumpsys device_policy | grep -iE "Active Admins|Device Owner|Profile Owner" -A4`
**失败分支**：`dumpsys` 无输出时用 `adb shell dumpsys device_policy --proto` 落盘；或 hook `DevicePolicyManager.getActiveAdmins()` 在应用进程内取列表。

### Step 4：按最小风险激活并验证能力

**目的**：在不触发擦除的前提下验证某个策略是否真的生效。
**命令**：`adb shell dpm set-active-admin com.evil/.EvilAdmin` 后 `adb shell dumpsys device_policy | grep -A3 "com.evil"`
**失败分支**：报 `Unknown admin` 说明组件名或导出属性不对，核对 `<receiver>` 的 `android:name`；被权限拒绝则改用 `am start -a android.app.action.ADD_DEVICE_ADMIN` 走 UI 激活。

### Step 5：停用、取证与残留检查

**目的**：安全移除 admin 并确认没有残留策略，形成结论。
**命令**：`adb shell dpm remove-active-admin com.evil/.EvilAdmin` 然后 `adb shell dumpsys device_policy | grep -c "com.evil"`
**失败分支**：报 `Attempt to remove non-test admin` 时只能走 UI 停用或卸载（先读 `onDisableRequested` 的返回值）；若是 DO 身份则需 `dpm remove-active-admin` 配合 testOnly 或恢复出厂，切勿直接 `pm uninstall` 后假设策略已清除。

## 常见变体与绕过

- **隐藏管理器**：策略 XML 加 `android:visible="false"`，设备管理器列表不显示；判据是 `dumpsys device_policy` 有该 admin 但设置页看不到。
- **testOnly 调试包**：`android:testOnly="true"` 便于 `dpm` 移除；判据是 `dumpsys package` 的 flags 含 TEST_ONLY。
- **自毁倒计时**：激活后延时调用 `wipeData(0)`；判据是 dex 里出现 `Handler.postDelayed` 与 `wipeData` 同函数。
- **密码策略锁死**：`setPasswordQuality(COMPLEX)` + `resetPassword` 组合；判据是 `dumpsys device_policy` 的 password quality 被改写且锁屏立即变化。
- **失败计数擦除**：`setMaximumFailedPasswordsForWipe(3)`；判据是该字段在 dumpsys 中非 0，测试时严禁连续输错。
- **DO 静默接管**：通过 `dpm set-device-owner` 预配置后静默装包/隐藏应用；判据是 dumpsys 显示 Device Owner 为该包。
- **多 admin 共存**：样本注册两个 receiver，移除一个另一个仍在；判据是 Active Admins 列表长度大于 1。
- **伪装 DPC**：冒用企业管理文案诱导激活；判据是 `android:description` 出现"公司设备""IT 部门"等字样但签名非企业。
- **仅声明不使用**：策略齐全但代码从不调用，属于"吓唬型"样本；判据是 dex 交叉引用里 `DevicePolicyManager` 方法调用数为 0。
- **策略声明残缺**：只声明 `<force-lock/>` 却调用 `wipeData`；判据是运行时抛 `SecurityException` 且 dumpsys 无擦除记录。
- **双接收器**：一个负责激活、一个接收 `DEVICE_ADMIN_ENABLED` 做初始化；判据是清单里两个 receiver 都带 BIND 权限。
- **DO 隐藏应用**：用 `setApplicationHidden` 让检测工具看不到自身；判据是 `pm list packages` 查不到但 `dumpsys device_policy` 有记录。

## 工具与脚本模板

- `apkanalyzer manifest print app.apk`：快速定位 receiver 与 meta-data 段。
- `aapt2 dump xmltree app.apk --file AndroidManifest.xml`：看未解析的原始属性，排查混淆。
- `aapt2 dump xmltree app.apk --file res/xml/device_admin.xml`：读 uses-policies 全量节点。
- `jadx-gui app.apk`：交叉引用 `DevicePolicyManager`、`wipeData`、`resetPassword`。
- `adb shell dumpsys device_policy`：看 Active Admins、DO/PO 身份、已下发策略。
- `adb shell dpm set-active-admin com.x/.Admin`：免 UI 激活，复现用。
- `adb shell dpm set-device-owner com.x/.Admin`：设置 DO，需干净设备。
- `adb shell dpm remove-active-admin com.x/.Admin`：移除 admin，受 testOnly 限制。
- `adb shell am start -a android.app.action.ADD_DEVICE_ADMIN --es android.app.extra.DEVICE_ADMIN com.x/.Admin`：走正常激活 UI。
- `apktool d app.apk -o out`：改 `testOnly` 或策略 XML 做对照实验后重打包。
- `frida -U -f com.evil -l dpm.js`：hook `DevicePolicyManager` 记录每次策略调用。
- `adb shell pm list packages -d`：确认被禁用的包，辅助判断 DO 隐藏行为。
- `adb shell dumpsys package com.evil | grep -iE "testOnly|DEBUGGABLE"`：确认可调试与测试标志，决定能否用 dpm 移除。
- `adb shell pm uninstall com.evil`：已激活 admin 的应用卸载前必须先停用，否则部分 ROM 直接拒绝。
- `aapt2 dump badging app.apk`：一次拿到包名、label、minSdk/targetSdk，先判断版本面。

```python
# deps: pip install androguard
from androguard.core.apk import APK

NS = "{http://schemas.android.com/apk/res/android}"
apk = APK("target.apk")
root = apk.get_android_manifest_xml()

for rec in root.iter("receiver"):
    perm = rec.get(NS + "permission", "") or ""
    if "BIND_DEVICE_ADMIN" not in perm:
        continue
    print("[*] admin receiver:", rec.get(NS + "name"),
          "exported=", rec.get(NS + "exported"))
    for md in rec.iter("meta-data"):
        if md.get(NS + "name") == "android.app.device_admin":
            print("    policy resource:", md.get(NS + "resource"))
            # 资源引用形如 @xml/device_admin，需再用 aapt2 dump xmltree 展开
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 声明了 admin 但无法激活 | 缺 `DEVICE_ADMIN_ENABLED` intent-filter 或 BIND 权限写错 | 三段式声明逐条核对 |
| 调 API 抛 SecurityException | 策略 XML 没声明对应 `uses-policy` | 补声明并重打包，或改分析结论 |
| `dpm remove-active-admin` 失败 | 非 testOnly 且非 debuggable | 走 UI 停用/卸载，先读 `onDisableRequested` |
| `set-device-owner` 报账号占用 | 设备已有账号或已配置 | 移除账号或恢复出厂后重试 |
| 测试中设备被擦除 | 触发了 `wipeData` 或失败计数清零 | 只在快照机测试，永久关闭该策略 |
| 移除 admin 后策略仍在 | 部分策略不回滚 | 逐项核对 `dumpsys device_policy` |
| 误把 DO 当普通 admin | 两者能力与移除路径不同 | 先看 dumpsys 的 Device Owner 段 |
| `dpm` 报 Unknown admin | 组件名与清单不一致或未导出 | 用 `aapt2` 核对完整类名 |
| 激活后无任何变化 | 样本只在特定广播后执行策略 | 查 `onEnabled` 与 `DEVICE_ADMIN_ENABLED` 处理 |

验证：`dumpsys device_policy` 的 Active Admins 列表出现该组件才算激活，`isAdminActive` 返回值只能作辅助。
验证：策略 XML 中确有对应节点、且运行时调用不抛 `SecurityException`，才算该能力可用。
验证：`dpm remove-active-admin` 返回成功且 Active Admins 不再包含该组件，才算停用完成。
验证：Device Owner 身份以 dumpsys 的 `Device Owner:` 段为准，`set-device-owner` 的历史输出不算。
验证：擦除类能力只在快照/可恢复环境验证，且验证前后对比 `dumpsys device_policy` 的策略字段。
验证：策略 XML 声明与 dex 调用一一对应，才算能力判断完成，只看 XML 会高估样本。

## 进阶方向

- 对比 Android 7/9/10/12/14 上 `resetPassword` 与 `setMaximumFailedPasswordsForWipe` 的实际生效条件，画出能力退化曲线。
- 在 AOSP 的 `DevicePolicyManagerService` 里定位策略校验函数，验证"声明缺失即拒绝"的具体分支。
- 研究 DO 预配置的 NFC/QR 流程，评估无 adb 场景下静默接管的可行性。
- 分析 `setApplicationHidden` 与 `setUninstallBlocked` 在勒索样本中的组合用法，构建检测规则。
- 用 frida 记录一个 DPC 应用的完整策略调用序列，与官方 DPC 模板做差异对比。
- 研究 admin 移除后策略残留的清理边界，给出可复现的残留清单。
- 对比不同 `targetSdk` 下 `resetPassword` 的实际返回值，验证"废弃"是否等于"不可用"。
- 研究 `setUninstallBlocked` 与 `setApplicationHidden` 组合对分析流程的影响，给出安全的样本处置顺序。

## 参考来源

- Android Developers: Device administration 指南 — https://developer.android.com/guide/topics/admin/device-admin （访问于 2026-12-13）
- Android Developers: `DevicePolicyManager` 参考 — https://developer.android.com/reference/android/app/admin/DevicePolicyManager （访问于 2026-12-13）
- Android Developers: `DeviceAdminReceiver` — https://developer.android.com/reference/android/app/admin/DeviceAdminReceiver （访问于 2026-12-13）
- Android Developers: `DeviceAdminInfo` — https://developer.android.com/reference/android/app/admin/DeviceAdminInfo （访问于 2026-12-13）
- Android Developers: 构建 DPC 应用 — https://developer.android.com/work/dpc/build-dpc （访问于 2026-12-13）
- Android Developers: Android 10 行为变更 — https://developer.android.com/about/versions/10/behavior-changes-10 （访问于 2026-12-13）
- Android Developers: adb 工具 — https://developer.android.com/tools/adb （访问于 2026-12-13）
- Android Developers: apkanalyzer — https://developer.android.com/studio/command-line/apkanalyzer （访问于 2026-12-13）
- AOSP frameworks/base 源码 — https://android.googlesource.com/platform/frameworks/base/ （访问于 2026-12-13）
