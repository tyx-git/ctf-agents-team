---
title: "CTF Mobile - Android 广播接收器劫持与有序广播"
categories: ["mobile"]
topics:
  - "exported receiver 与 intent-filter 判定"
  - "动态注册的可见性与 Android 14 导出标志"
  - "有序广播的 priority 与结果篡改"
  - "广播 extra 中的敏感数据提取"
  - "粘性广播残留与历史值读取"
  - "adb am broadcast 验证与权限限制"
signals:
  - "AndroidManifest 中 <receiver> 带 android:exported=\"true\" 与 intent-filter"
  - "receiver 的 intent-filter 只有自定义 action（如 com.t.app.PUSH）且无 permission"
  - "代码里 registerReceiver 未带 RECEIVER_EXPORTED/RECEIVER_NOT_EXPORTED 常量"
  - "出现 sendOrderedBroadcast / setResultData / abortBroadcast 调用"
  - "sendBroadcast 的 Intent 里 putExtra 携带 token、otp、flag 字段"
  - "出现 sendStickyBroadcast 或 registerReceiver(null, filter) 取粘性值"
  - "logcat 出现 am_broadcast 相关事件或 SecurityException: Permission Denial: broadcasting"
  - "dumpsys activity broadcasts 中 ReceiverList 含 exported=true"
load_when: "目标 APK 含 BroadcastReceiver、需要判断能否从外部触发或篡改广播数据时加载本文"
---

# CTF Mobile - Android 广播接收器劫持与有序广播

> **适用版本**：Android 4.4–15（API 19–35）；Android 8.0 起静态隐式广播受限，Android 13/14 对动态注册强制导出标志
> **最后更新**：2026-12-13
> **覆盖**：静态/动态注册可见性、有序广播篡改、extra 泄露、粘性广播残留、am broadcast 验证、后台限制
> **参考**：Android Developers Broadcasts 指南、Context/Intent API 文档、Android 14 行为变更、OWASP MASTG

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

### 判读：看到 X 说明 Y

- 看到 `<receiver android:exported="true">` 且 `intent-filter` 里只有自定义 action：任何应用 `sendBroadcast` 一个临时 Intent 就能触发其 `onReceive`，无需组件名。
- 看到 `<receiver>` 没有 `android:exported` 但带 `intent-filter`：API 31 以下默认导出（有 filter 即 true），Android 12+ 若不显式声明会直接安装失败，反推题目 targetSdk。
- 看到 `android:permission="X"` 且 `protectionLevel="normal"`：发送方只要声明 X 即可广播，等于裸奔；只有 `signature` 级别能挡住异签名应用。
- 看到 receiver 的 `onReceive` 里 `intent.getStringExtra("cmd")` 后直接 `exec` 或拼 SQL：广播就是命令通道，构造 extra 即 RCE 或注入。
- 看到 `registerReceiver(receiver, filter)` 且没有第三个参数（flags）：Android 14 上 targetSdk 34 会在运行时抛 `SecurityException`，说明题目要么运行在低版本，要么已被修过。
- 看到 `registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)`：动态注册对外可见，任意应用可发；反之 `RECEIVER_NOT_EXPORTED` 只能同 uid 或系统发（系统广播仍可收）。
- 看到 `sendOrderedBroadcast` 且 receiver 有 `android:priority`：存在「高优先级接收者先拿到，调用 `setResultData` 改写后传给下一棒」的篡改面。
- 看到 `sendStickyBroadcast` 或 `registerReceiver(null, filter)`：粘性广播会留在系统里，任何人注册同 action 都能拿到最后一次的值，历史数据也可能是 flag。
- 看到广播 Intent 里 `putExtra("token", ...)` / `putExtra("flag", ...)`：`logcat`、`dumpsys activity broadcasts` 与恶意 receiver 三处都能截获。
- 看到 `PendingIntent.getBroadcast(..., FLAG_MUTABLE)`：持有者可以改写 Intent 的 action/extras，把广播重定向到自己的 receiver。
- 看到 `LocalBroadcastManager`：进程内广播，外部 `am broadcast` 打不到，只能 hook 或 patch；但常被误用为「安全通道」而承载敏感数据。

### 决策：看到 X → 下一步做什么

- 看到 exported=true 的自定义 action → 直接 `am broadcast -a <action>` 打一发，观察 `logcat` 与 UI 变化，再补 `--es` 参数。
- 看到 receiver 只导出但无明显 action → 用 `-n <pkg>/<cls>` 显式组件广播，绕过 action 匹配。
- 看到 permission=signature → 放弃直发，改找「系统事件触发」（`BOOT_COMPLETED`、`USER_PRESENT`）或同 uid 转发。
- 看到有序广播 → 自建第二 APK 以更高 `priority` 抢占，或用 Frida hook `setResultData` 观察原值。
- 看到粘性广播 → 先 `registerReceiver(null, filter)` 取历史 Intent，再 `am broadcast` 覆盖后再取一次对比。
- 看到动态注册 → 确认 flags 与 `RECEIVER_EXPORTED` 常量，若为 NOT_EXPORTED 则转 hook 路线，别在 `am broadcast` 上耗时间。
- 看到 `FLAG_MUTABLE` 的 PendingIntent → 找谁持有它，改写 `data`/`extras` 后 `send()`，把广播引导到攻击者组件。

### 补测清单（按序执行，命中即止）

1. `aapt2 dump xmltree app.apk --file AndroidManifest.xml | grep -A 10 "<receiver"`：列出全部静态 receiver 与 action。
2. `adb shell dumpsys activity broadcasts | grep -B 2 -A 6 <action>`：确认系统里是否存在该广播的历史与接收者。
3. `adb shell am broadcast -a <action>`：最小触发，看 `logcat` 是否出现 `onReceive` 日志或崩溃。
4. `adb shell am broadcast -n <pkg>/<cls> -a <action> --es k v`：显式组件 + extra 注入。
5. `adb logcat -b events -s broadcast` 与 `adb logcat | grep -i <pkg>`：确认广播被投递。
6. 若返回 `Permission Denial: not exported`，立刻转动态注册/`PendingIntent` 侧，不再加重试次数。

## 核心知识点

### 1. 静态 receiver 的 exported 与权限面

- `<receiver>` 的 `android:exported` 默认值由 intent-filter 决定：有 filter 默认 true，无 filter 默认 false；API 31+ 带 filter 必须显式写。
- 无 filter 但 `exported="true"` 时，只能通过**显式组件**（`-n pkg/cls` 或 `setComponent`）触发，action 匹配不到。
- `android:permission` 约束的是**发送方**必须持有该权限，不是接收方；写成 `normal` 级权限等于不设防。
- `intent-filter` 的 `action` 是自由字符串，但系统保留 `android.intent.action.*` 命名空间，自定义 action 通常形如 `com.pkg.PUSH`。
- Android 8.0（API 26）起，targetSdk≥26 的应用**不能**在 manifest 注册大多数隐式广播（例外：`BOOT_COMPLETED`、`LOCALE_CHANGED` 等白名单），必须改动态注册。
- Android 12（API 31）起，带 intent-filter 的组件缺少 `android:exported` 会导致 `INSTALL_PARSE_FAILED_MANIFEST_MALFORMED`，这是判断题目年代的快捷信号。
- 静态 receiver 的 `onReceive` 运行在主线程，超过 10 秒 ANR；所以重活通常转 `goAsync()` 或 `startService`，这两处也是注入点。
- 多 receiver 抢同一 action 时，`android:priority` 只在**有序广播**生效，普通广播的投递顺序不确定。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 完全裸奔 | exported=true + 自定义 action + 无 permission | `am broadcast -a` 直打 |
| 需要显式 | exported=true 但无 filter | `am broadcast -n pkg/cls` |
| 权限可申请 | permission 且 protectionLevel=normal | 自建 APK 声明权限后发送 |
| 系统级保护 | permission 为 signature/privileged | 找系统事件或同 uid 转发 |
| 不可见 | exported=false | 转 PendingIntent 或 hook |

### 2. 动态注册：可见性与 Android 13/14 的导出标志

- `registerReceiver(receiver, filter)` 两参重载在 API 33 前默认「导出」，任何应用都能发；这是大量历史漏洞的根源。
- API 33 引入 `Context.RECEIVER_EXPORTED`（0x2）与 `RECEIVER_NOT_EXPORTED`（0x4），三参/四参重载必须显式传一个。
- Android 14（targetSdk 34）起，对**非系统广播**未带标志的 `registerReceiver` 会抛 `SecurityException: One of RECEIVER_EXPORTED or RECEIVER_NOT_EXPORTED should be specified`。
- 收系统广播（`Intent.ACTION_BOOT_COMPLETED` 一类）时可以不传标志，系统按保护级别自行处理，因此「不报错」不等于「已导出」。
- 动态注册的 receiver 生命周期跟随注册者：Activity 销毁前不 `unregisterReceiver` 会 `Leaked IntentReceiver` 报错，也会让攻击窗口变长。
- 动态 receiver 无法被 `am broadcast -n` 指定组件（没有组件名），只能靠 action 匹配，因此 action 是否可猜是可达性的关键。
- `RECEIVER_NOT_EXPORTED` 仍能收到同 uid 与系统广播，所以「内部通知」场景应优先用它，而不是指望 action 保密。
- 注册时传 `permission` 参数（四参重载）等价于要求发送方持权，比在 `onReceive` 里手写校验可靠。

```java
// 危险：两参重载，任意应用可触发
registerReceiver(syncReceiver, new IntentFilter("com.t.app.SYNC"));

// 安全：显式声明不导出（API 33+；targetSdk 34 强制）
registerReceiver(syncReceiver, new IntentFilter("com.t.app.SYNC"),
        Context.RECEIVER_NOT_EXPORTED);
```

### 3. 有序广播：priority、结果改写与中断

- `sendOrderedBroadcast(intent, receiverPermission, resultReceiver, scheduler, initialCode, initialData, initialExtras)` 是完整签名；`resultReceiver` 在所有接收者跑完后收到最终结果。
- 接收顺序按 `android:priority` 从高到低（取值 -1000–1000），同优先级按注册顺序；动态注册的 priority 通过 `IntentFilter.setPriority` 设置。
- 每个接收者可调用 `setResultCode(int)`、`setResultData(String)`、`setResultExtras(Bundle)` 改写结果，下一棒通过 `getResultData()` 读到的是被改写后的值。
- `abortBroadcast()` 让后续接收者收不到；`getResultExtras(true)` 在无 extras 时会新建 Bundle，`false` 则返回 null，实现差异会导致 NPE 型崩溃。
- 在**非有序广播**里调用 `setResultData` 会抛 `RuntimeException: BroadcastReceiver trying to return result during a non-ordered broadcast`，这是判断广播类型的可靠信号。
- 篡改前提是「攻击者 receiver 优先级更高」，而 `android:priority` 只在静态注册的 filter 上生效；动态注册的优先级在 API 19 后被忽略于 manifest 之外但仍影响同类排序。
- 系统有序广播（如 `SMS_RECEIVED`）常被恶意应用抢占并 abort，这是 Android 恶意软件的经典手法；CTF 里对应「中间人改写验证码」题型。
- `resultReceiver` 若由发送方传入且是 exported 组件，会成为二次注入面：攻击者可通过它观察全部中间结果。

```bash
# 触发有序广播并注入初始数据，观察返回的最终结果
adb shell am broadcast -a com.t.app.ORDERED --es otp 000000
adb shell am broadcast -n com.t.app/.OrderedReceiver -a com.t.app.ORDERED --ei code 1
```

### 4. 广播 extra 与序列化面

- `Intent.putExtra` 支持基本类型、`String`、`Bundle`、`Parcelable`、`Serializable`；`getSerializableExtra` 会触发**接收方**反序列化，是经典的利用点。
- 恶意构造的 `Serializable` 在 `getSerializableExtra` 时执行 `readObject`，历史上对应 `Bundle` 反序列化链（需目标 classpath 有 gadget）。
- `Parcelable` 由 `CREATOR.createFromParcel` 还原，字段未校验时可构造越界或负数长度触发异常，用于探测实现。
- `Bundle` 的 `getParcelable` 在类型不匹配时抛 `BadParcelableException`，这个差异可用于判断接收方读取的是哪个 key。
- 敏感 extra 的泄露面有三处：`logcat`（应用自己打的日志）、`dumpsys activity broadcasts`（历史队列）、任意可接收同 action 的第三方应用。
- `am broadcast --es` 只能传字符串，`--ei/--el/--ez/--ef/--ed` 分别对应 int/long/boolean/float/double，`--eia` 传 int 数组。
- `Intent.setClipData` 可携带 URI 与授权，配合 `FLAG_GRANT_READ_URI_PERMISSION` 把文件读权限随广播递出（与 Content Provider 篇的授权链同源，这里只作交叉入口）。
- 广播体积受 Binder 事务限制（约 1 MB），超出抛 `TransactionTooLargeException`，fuzz 时注意别把 payload 堆太大。

### 5. 粘性广播与残留数据

- `sendStickyBroadcast(Intent)` 自 API 21 起 deprecated，但仍可用（需 `android.permission.BROADCAST_STICKY`，normal 级）；系统会把最后一个 Intent 留存。
- `registerReceiver(null, filter)` 返回该 action 的粘性 Intent，无需真正注册接收者即可读取，是取历史值最省事的方式。
- `removeStickyBroadcast(intent)` 才能清除；多数应用从不清理，导致 token、最后一次定位、最后一次输入长期残留。
- `sendStickyOrderedBroadcast` 同时具备粘性与有序两个特性，篡改面叠加。
- 粘性广播的 Intent 在系统进程里保存，`dumpsys activity broadcasts` 可见其 extras，取证与 CTF 都靠这条。
- 从 Android 5.0 起，普通应用发送粘性广播仍被允许，但接收方需 `BROADCAST_STICKY`？实际读粘性需要注册时带 `RECEIVER_...`；判据是 `registerReceiver(null, filter)` 返回非 null。
- 粘性广播是「跨进程共享状态」的反模式，现代替代是 `LiveData`/`Flow` 或 `SharedPreferences`，遇到老代码可以放心怀疑。
- `dumpsys activity broadcasts` 的 sticky 段会列出系统当前留存的 Intent，即使没人注册接收者也能看到其 action 与 extras，是判断「有没有残留可捡」最快的入口。

### 6. 本地广播、后台限制与替代通道

- `LocalBroadcastManager`（androidx 已 deprecated）只在进程内分发，不经过 AMS，因此 `am broadcast` 打不到，只能用 Frida hook `sendBroadcast` 或直接调用目标方法。
- `sendBroadcast` 与 `sendBroadcastAsUser` 的差别在多用户场景：`--user 0`/`--user 10` 决定投递给哪个用户空间，工作资料（profile）常是盲区。
- Android 8.0 后台执行限制不仅限静态隐式广播，也影响 `startService`；`onReceive` 里 `startService` 在后台会抛 `IllegalStateException`。
- 前台广播（`FLAG_RECEIVER_FOREGROUND`）与后台广播的队列不同，前者超时 10 秒、后者 60 秒，fuzz 慢的原因常在这里。
- `sendBroadcast(Intent, String receiverPermission)` 要求接收者持有权限，是「只让特定应用收」的正确写法；反过来 `registerReceiver(..., permission, ...)` 约束发送方。
- `Intent.FLAG_RECEIVER_REGISTERED_ONLY` 让广播只投递给动态注册者，静态 receiver 收不到，可用于判断题目用的是哪种注册方式。
- 显式广播（`setComponent`/`setPackage`）不受隐式广播限制，也不受 `exported` 之外的 action 过滤影响，是打靶最稳的形态。
- `Intent.FLAG_RECEIVER_REPLACE_PENDING` 会替换队列中同 action 的待处理广播，批量 fuzz 时加上它可避免队列堆积导致的投递延迟。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/语义层（广播的三类投递语义是否还成立）｜L2 实现/库层（`exported`、`RECEIVER_EXPORTED`、priority 与结果改写的框架版本行为）｜L3 工具/环境层（`am broadcast`、shell 权限、后台限制、`dumpsys` 可见性）｜L4 题型/出题层（"导出 receiver 直打"还是"授权链转发"）；L1 最稳，L2 在 targetSdk 33/34 两道坎上被改写过一次。
- **L1｜广播投递模型**：仍然成立。隐式/显式、有序/普通、粘性三类语义在 Android 16（API 36）未变，`registerReceiver(null, filter)` 取粘性值仍是公开 API，只是 `sendStickyBroadcast` 自 API 21 起 deprecated；CTA 里的判断顺序（先看有没有 filter、再看 priority）不受版本影响。
- **L2｜`android:exported` 强制声明**：仍然成立。Android 12（API 31）起带 intent-filter 的 receiver 不写 exported 会直接 `INSTALL_PARSE_FAILED_MANIFEST_MALFORMED`；2023 年后编译的包基本都显式声明，这条仍是判断 APK 年代最快的方法。
- **L2｜动态注册的导出标志**：条件可用。API 33（Android 13）引入 `RECEIVER_EXPORTED`/`RECEIVER_NOT_EXPORTED`，Android 14（API 34，2023-10）起 targetSdk 34 的应用对非系统广播不传标志会抛 `SecurityException`；打靶前先看 targetSdk，否则会把"应用崩溃"误当成"利用成功"。
- **L2｜有序广播的 priority 与 `setResultData`**：条件可用。priority 只在静态注册且有序广播下生效，API 19+ 动态注册的 priority 被忽略；Android 14/15 上要复现"中间人改写验证码"，攻击包必须静态注册并设 `android:priority="1000"`，否则抢不到第一棒。
- **L2｜粘性广播残留**：窗口收窄。`sendStickyBroadcast` deprecated 多年，2023 年后新应用基本改用 LiveData/Flow，`dumpsys activity broadcasts` 的 sticky 段常为空；老题仍能捡到 token，但别默认有残留。
- **L3｜`am broadcast` 与 shell 权限**：仍然成立。shell uid 2000 在 Android 16 上仍能向 exported receiver 发广播，`--es/--ei/--ez/--el/--ef/--ed` 的类型映射未变；`Permission Denial: not exported from uid 2000` 仍是最可靠的"此路不通"信号，出现即换路线。
- **L3｜Android 14 的隐式 mutable PendingIntent 限制**：窗口收窄。targetSdk 34 起，隐式 Intent 加 `FLAG_MUTABLE` 的 PendingIntent 在构造或发送时抛 `IllegalArgumentException`；靠 PendingIntent 改写广播的链在 14+ 镜像上必须显式指定 package/component 才有戏。
- **L3｜Android 15 的后台启动与广播限制**：窗口收窄。Android 15（API 35）起 `BOOT_COMPLETED` 一类广播里拉起前台服务受更严限制，`onReceive` 里 `startService` 的行为随之收窄；本文 Step 3 的"广播到起服务"链条在 15/16 上要先确认目标 targetSdk。
- **L3｜`dumpsys activity broadcasts` 的可见性**：条件可用。Android 12 起部分 ROM 裁剪历史队列，非 root 只看得到最近条目；替代是 `dumpsys activity receivers` 看注册列表，或 Frida hook `sendBroadcast` 打印 action 与 extras。
- **L4｜题型**：仍然成立。2023–2026 的题仍以"exported=true + 自定义 action + extras 塞 cmd"为主，但越来越多改用 `LocalBroadcastManager`/Flow 让 `am broadcast` 打空；先判可达性再逆逻辑，能省一半时间。
- **验证**：`adb shell am broadcast -a <action> --es k v` 后，`adb logcat -b events -s broadcast` 出现该 action 与目标 uid，且 `adb shell dumpsys activity receivers` 里该 ReceiverList 的 exported 与静态分析一致，才算本文主路径成立；只有 `Broadcast completed: result=-1` 不算送达。

## 攻击链与解题流程

### Step 1：静态枚举 receiver 与 action

**目的**：把所有可被外部触发的入口列成表（组件名、action、permission、priority），决定先打哪一个而不是逐个盲试。  
**命令**：

```bash
aapt2 dump xmltree target.apk --file AndroidManifest.xml | grep -A 12 "<receiver"
jadx -d out target.apk && grep -rn "registerReceiver\|sendOrderedBroadcast\|sendStickyBroadcast" out/sources | head -40
```

**失败分支**：manifest 被加固/混淆导致 `<receiver>` 缺失时，用 `adb shell dumpsys activity broadcasts` 与 `dumpsys package <pkg> | grep -i receiver` 从运行时反查；`jadx` 反编译失败则退回 `apktool d` + `strings classes*.dex | grep -i receiver`。

### Step 2：判定可达性

**目的**：区分「导出可发」「需权限」「不可见」三种状态，避免在打不通的 action 上反复尝试。  
**命令**：

```bash
adb shell dumpsys activity receivers | grep -A 4 "com.t.app"
adb shell am broadcast -a com.t.app.SYNC ; echo "exit=$?"
adb shell am broadcast -n com.t.app/.SyncReceiver -a com.t.app.SYNC
```

**失败分支**：`Permission Denial: not exported from uid` 说明 receiver 不可见，转 Step 5 的 PendingIntent 或 hook 路线；`Broadcast completed: result=-1` 但没有反应，多半是 action 对了而 extra key 不对，用 `strings` 搜 `getStringExtra` 的常量名。

### Step 3：构造 payload 触发副作用

**目的**：把「能发到」升级成「能控制」，用最小 extra 集确认参数名与类型，再放大到命令执行或数据改写。  
**命令**：

```bash
adb shell am broadcast -a com.t.app.SYNC --es cmd "id" --es path "/data/local/tmp/x"
adb shell am broadcast -n com.t.app/.CmdReceiver -a com.t.app.CMD --es cmd "cat /data/data/com.t.app/files/flag"
adb logcat -c && adb shell am broadcast -a com.t.app.CMD --es cmd whoami && adb logcat -d | tail -50
```

**失败分支**：`onReceive` 里做了 `getAction().equals(...)` 之外的校验（如校验 `getPackage()` 或签名）时，改用 `am broadcast --user 0` 或从同签名的另一个应用转发；若 extra 类型不符导致 `ClassCastException`，按 `--ei/--ez/--el` 逐个类型重试。

### Step 4：有序广播的结果篡改

**目的**：在「接收但不执行」的场景里，通过优先级抢占或结果改写把数据导向攻击者，而不是硬攻目标逻辑。  
**命令**：

```bash
# 自建 APK：intent-filter android:priority="1000"，onReceive 里读 getResultData 再 setResultData
adb install -r attacker.apk
adb shell am broadcast -a com.t.app.ORDERED --es otp 123456
adb shell dumpsys activity broadcasts | grep -A 5 "com.t.app.ORDERED"
```

**失败分支**：目标在 API 19+ 忽略了 manifest 的 priority（或广播本身是普通广播）时，改 hook：`frida -U -f com.t.app -l hook_ordered.js`，在 `setResultData` 上打日志拿到原值，再在 `getResultData` 返回处返回伪造值。

### Step 5：数据提取与落地

**目的**：把广播通道里流动的敏感数据（token、otp、flag）固化下来，形成可提交的证据。  
**命令**：

```bash
adb shell am broadcast -a com.t.app.STICKY_READ   # 先看是否有粘性残留
adb logcat -b events | grep -i "broadcast\|am_"  | tail -30
adb shell dumpsys activity broadcasts | grep -i "extra\|flag" | head
```

**失败分支**：`dumpsys` 被 ROM 裁剪时，用 Frida hook `android.content.Intent.getExtras` 与 `android.os.Bundle.getString` 做全量打印；粘性广播取不到时，确认发送方是否真的调用了 `sendStickyBroadcast`（`strings` 搜符号）。

## 常见变体与绕过

- **系统广播白名单**：targetSdk≥26 仍可在 manifest 注册 `BOOT_COMPLETED`；判据是 `dumpsys package` 里该 receiver 未被标记为受限，且重启后 `onReceive` 有日志。
- **priority 失效**：API 19+ 动态注册的 priority 被忽略，仅 manifest 生效；判据是攻击者 receiver 明明 priority=1000 却排在后面，`dumpsys` 里顺序可验证。
- **`RECEIVER_EXPORTED` 误用**：开发者想「只收系统广播」却传了 EXPORTED；判据是第三方应用 `am broadcast` 能触发，而代码注释写着「内部」。
- **两参重载在低 targetSdk 上**：targetSdk≤32 时两参 `registerReceiver` 不报错且默认导出；判据是 Android 14 设备上不崩但可被外部触发。
- **PendingIntent 可变性**：`FLAG_MUTABLE` 允许改写 action，把原本发给 A 的广播导向攻击者 B；判据是 `dumpsys activity intents`（或 hook `PendingIntent.send`）里 action 与预期不符。
- **abortBroadcast 抢占**：高优先级 receiver 直接 `abortBroadcast()`，让目标收不到短信验证码；判据是目标 `onReceive` 无日志而攻击者有。
- **粘性广播覆盖**：先读原值再 `sendStickyBroadcast` 覆盖，诱导目标读到伪造值；判据是两次 `registerReceiver(null, filter)` 的 extras 不同。
- **`--user` 多用户绕过**：默认投递到 current user，工作资料里的同 action receiver 收不到；判据是加 `--user 10` 后出现新的日志。
- **显式广播绕过 filter**：`-n pkg/cls` 跳过 action 匹配，只要组件导出就能进 `onReceive`；判据是无 filter 的 receiver 也能被触发。
- **LocalBroadcastManager 假安全**：进程内分发但 extras 明文，hook 即可全量读取；判据是 `am broadcast` 无效而 Frida 能打日志。
- **有序广播的 resultReceiver 二次注入**：发送方传入的 `resultReceiver` 若导出，攻击者可观察全部中间结果；判据是 `dumpsys activity broadcasts` 里出现攻击者包名。
- **`FLAG_RECEIVER_REGISTERED_ONLY`**：只投递动态注册者，静态 receiver 静默不响；判据是同一 action 静态注册无日志、动态注册有日志。

## 工具与脚本模板

- `aapt2 dump xmltree app.apk --file AndroidManifest.xml`：一次性列出 `<receiver>` 的 action、permission、priority、exported。
- `adb shell am broadcast -a <action> --es k v`：最常用的触发命令，`--es/--ei/--ez/--el/--ef/--ed` 对应不同类型。
- `adb shell am broadcast -n <pkg>/<cls>`：显式组件广播，绕过 action 过滤，验证「无 filter 但导出」的组件。
- `adb shell am broadcast --receiver-permission <perm>`：以持权身份发送，测试 receiver 的 `android:permission` 是否真的生效。
- `adb shell dumpsys activity broadcasts`：查看广播历史队列与已注册 receiver 列表，含 action 与接收者。
- `adb shell dumpsys activity receivers`：只看动态注册的 ReceiverList 及其所属进程，判断是否 exported。
- `adb logcat -b events -s broadcast`：events buffer 里的广播事件，比 main buffer 更干净。
- `drozer`：`run app.broadcast.info -a <pkg>` 枚举、`run app.broadcast.send` 构造发送、`run app.broadcast.sniff` 嗅探。
- `frida -U -f <pkg> -l hook_bc.js`：hook `sendBroadcast` 与 `onReceive`，拿到全部 extras 与调用栈。
- `jadx -d out app.apk`：搜 `onReceive`、`registerReceiver`、`setResultData` 定位逻辑分支。
- `apktool d -s app.apk`：改 manifest 的 `exported`/`priority` 后重打包，用于构造对照组。
- `adb shell cmd package resolve-activity` / `pm dump <pkg>`：确认 receiver 是否被系统标记为受限组件。

```javascript
// hook_bc.js —— 依赖 frida；打印所有发出的广播与收到的 extras
Java.perform(function () {
  var CW = Java.use("android.content.ContextWrapper");
  ["sendBroadcast", "sendOrderedBroadcast"].forEach(function (m) {
    CW[m].overloads.forEach(function (ov) {
      ov.implementation = function () {
        var it = arguments[0];
        try {
          console.log("[send] " + m + " action=" + it.getAction() +
                      " extras=" + it.getExtras() + "\n" + Java.use("android.util.Log").getStackTraceString(Java.use("java.lang.Throwable").$new()));
        } catch (e) { console.log("[send] " + e); }
        return ov.apply(this, arguments);
      };
    });
  });
  var BR = Java.use("android.content.BroadcastReceiver");
  BR.onReceive.implementation = function (ctx, intent) {
    console.log("[recv] " + this.getClass().getName() + " action=" + intent.getAction());
    return this.onReceive(ctx, intent);
  };
});
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `am broadcast` 返回 `Broadcast completed: result=-1` 但目标无反应 | action 正确但 extras key/类型不符，或被 `getPackage()` 校验拦下 | hook `onReceive` 打印 `getExtras()`，按真实 key 与类型重发 |
| 报 `Permission Denial: not exported from uid 2000` | 目标 receiver 未导出，shell 不属于其 uid | 转 `PendingIntent` 转发、同 uid 应用或 Frida hook，不要重试同一命令 |
| Android 14 上 `SecurityException: One of RECEIVER_EXPORTED...` | targetSdk 34 且动态注册未传标志 | 这是应用崩溃点而非攻击点；改测静态 receiver 或低版本设备 |
| 有序广播里攻击者没有先收到 | priority 写在动态注册上（API 19+ 不生效）或广播其实是普通广播 | 改静态注册并设 `android:priority="1000"`，先用 `setResultData` 是否抛异常判断广播类型 |
| `setResultData` 抛 `RuntimeException` | 该广播不是有序广播 | 改用 `sendOrderedBroadcast` 触发路径，或直接读 `getExtras` |
| 粘性广播取到 null | 发送方用的是普通 `sendBroadcast`，或已调用 `removeStickyBroadcast` | 先 `dumpsys activity broadcasts` 确认是否存在，再决定是否 hook 发送点 |
| `am broadcast` 无输出且无日志 | 广播被 `FLAG_RECEIVER_REGISTERED_ONLY` 或后台限制拦截 | 加 `--user 0`、确认应用在前台，或改用显式组件广播 |

- 验证：`logcat -b events` 中出现该 action 的投递事件，且目标进程 uid 匹配，才算广播真的送达。
- 验证：hook 打印的 extras 与 `am broadcast` 传入的 key/类型逐一对应，才算参数通道打通。
- 验证：`dumpsys activity receivers` 中该 ReceiverList 的 `exported` 值与静态分析一致，才算可达性判定无误差。
- 验证：攻击者 receiver 的 `onReceive` 在目标之前被调用（看时间戳或日志顺序），才算 priority 抢占成功。
- 验证：粘性广播两次读取的 bundle 内容不同，才算「写入—覆盖」链路成立。
- 验证：把 `-n` 去掉后同一 payload 失效，才算确认命中的是显式组件而非 action 匹配。

## 进阶方向

- 研究 Android 14 的 `RECEIVER_EXPORTED` 强制检查在系统广播与自定义广播上的边界，构造「不传标志也不崩」的最小复现，确认白名单规则。
- 用 Frida Stalker 跟踪 `BroadcastQueue` 的投递顺序，量化 priority 与注册顺序的真实影响，验证 API 19 之后的优先级语义。
- 复现 `Bundle` 反序列化链在 `getSerializableExtra` 上的触发条件，确认目标 classpath 需要哪些 gadget 才能形成可用链。
- 测试 `PendingIntent` 的 `FLAG_MUTABLE` 与 `FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT` 组合，观察隐式 PendingIntent 在 Android 14 上的新限制。
- 对 `sendOrderedBroadcast` 的 `resultReceiver` 做生命周期实验：发送方进程死亡后结果是否仍会投递，用 `dumpsys` 采样。
- 把粘性广播当持久化存储审计：穷举应用所有 action，逐个 `registerReceiver(null, filter)` 读取历史 extras，形成「残留数据清单」。
- 研究 `LocalBroadcastManager` 被弃用后，`Flow`/`SharedFlow` 替代方案在 hook 视角下的可观测性差异。

## 参考来源

- Android Developers：Broadcasts 指南（发送、接收、有序与粘性广播），https://developer.android.com/guide/components/broadcasts （访问于 2026-12-13）
- Android Developers：`Context.registerReceiver` 与 `RECEIVER_EXPORTED`/`RECEIVER_NOT_EXPORTED` 常量，https://developer.android.com/reference/android/content/Context （访问于 2026-12-13）
- Android Developers：`<receiver>` manifest 元素（exported/permission/intent-filter），https://developer.android.com/guide/topics/manifest/receiver-element （访问于 2026-12-13）
- Android Developers：Android 14 行为变更（动态注册导出标志强制要求），https://developer.android.com/about/versions/14/behavior-changes-14 （访问于 2026-12-13）
- Android Developers：Android 8.0 后台执行限制与隐式广播限制，https://developer.android.com/about/versions/oreo/background （访问于 2026-12-13）
- Android Developers：`Intent` 参考（FLAG_RECEIVER_* 与 extra 类型），https://developer.android.com/reference/android/content/Intent （访问于 2026-12-13）
- AOSP 源码：`frameworks/base/services/core/java/com/android/server/am/BroadcastQueue.java` 投递与有序广播逻辑，https://android.googlesource.com/platform/frameworks/base/ （访问于 2026-12-13）
- OWASP MASTG：Android 平台测试指南（IPC/广播测试章节），https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
