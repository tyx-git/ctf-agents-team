---
title: "CTF Mobile - Android Intent 重定向与隐式 Intent 劫持"
categories: ["mobile"]
topics:
  - "不可信 Intent 转发的三种代码形态"
  - "PendingIntent 可变性与 FLAG_MUTABLE/IMMUTABLE"
  - "显式/隐式解析优先级与 intent-filter 匹配"
  - "getParcelableExtra 类型混淆与 Serializable 反序列化"
  - "ClipData 与 URI 临时授权"
  - "adb am start 与 Frida 构造嵌套 Intent"
signals:
  - "反编译代码出现 getParcelableExtra(\"android.intent.extra.INTENT\") 后直接 startActivity"
  - "onCreate/onNewIntent 中直接 startActivity(getIntent()) 或 startService(getIntent())"
  - "logcat 出现 Targeting S+ requires FLAG_IMMUTABLE or FLAG_MUTABLE"
  - "Activity 的 intent-filter 只有 android.intent.action.VIEW 且代码内无 package 校验"
  - "代码调用 Intent.parseUri(getIntent().getStringExtra(...), 1)"
  - "清单中目标组件 android:exported=\"false\" 但存在同名 proxy Activity 可导出"
  - "startActivityForResult 的返回 Intent 被原样转发给下一个组件"
  - "Intent 携带 FLAG_GRANT_READ_URI_PERMISSION 但未调用 setClipData"
load_when: "目标 Activity/Service 接收外部 Intent 并二次转发、或需要劫持 PendingIntent/隐式 Intent 时加载本文"
---

# CTF Mobile - Android Intent 重定向与隐式 Intent 劫持

> **适用版本**：Android 5.0（API 21）–Android 15（API 35）；PendingIntent 可变性在 API 31 强制、隐式 Intent 只能到导出组件在 API 34 落地
> **最后更新**：2026-12-13
> **覆盖**：不可信 Intent 转发形态、PendingIntent 可变性、显式/隐式解析优先级、类型混淆、ClipData 授权、adb 与 Frida 复现
> **参考**：Android Developers《Intents and intent filters》《PendingIntent》《Intent》、Android 12/14 行为变更、OWASP MASTG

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

- 看到 `startActivity((Intent) getIntent().getParcelableExtra("x"))` → 典型不可信转发，内层 Intent 的 `component` 完全由调用方决定，攻击面直接成立。
- 看到 `Intent.parseUri(str, Intent.URI_INTENT_SCHEME)` 后只改了 `action` 没清 `component` → 解析出的 `component=pkg/.Private` 会被保留，等于给出一个任意组件跳转器。
- 看到 `PendingIntent.getActivity(ctx, 0, intent, 0)` 且没有 `FLAG_IMMUTABLE`/`FLAG_MUTABLE` → 老 targetSdk 编译的包，在 Android 12+ 运行时会抛 `IllegalArgumentException`，反过来说明它可能允许填充。
- 看到 `FLAG_MUTABLE` + 内层 `intent` 未设 component → 发送方可把 `component` 补成任意导出组件，是可利用形态。
- 看到 `onNewIntent(Intent intent)` 里调用 `setIntent(intent)` 后又 `startActivity(intent)` → 二次分发，且 `singleTask` 下外部可直接命中该路径。
- 看到目标组件 `android:exported="false"` 但同一包内有导出 proxy → 重定向链存在，但需要经过 proxy 传递，别急着判死。
- 看到 `intent-filter` 的 `android:priority` 高于 0 且 action 是通用字符串（`VIEW`、`SEND`）→ 隐式劫持可与原应用竞争，优先级高者先被解析。
- 看到 `getSerializableExtra` 强转到业务类 → 可注入同包或系统类触发 `ClassCastException` 之外的逻辑，也要看 `Bundle` 是否直接 `get()` 后使用。
- 看到 `setClipData` 缺失而依赖 `FLAG_GRANT_READ_URI_PERMISSION` → 转发后 URI 授权可能丢失，读不到说明是授权链断了而不是路径错。
- 看到 `intent.setSelector(...)` 或 `PackageManager.resolveActivity` 的结果被当作可信 → selector 的优先级在解析时高于主 Intent，是绕过白名单的常见点。
- 看到 `android:exported="true"` 的 Activity 直接 `finish()` 并带 `RESULT_OK` 回传 → 结果 Intent 可能被用来再次启动私有组件，沿 `onActivityResult` 追。
- 看到 `am start -n <pkg>/<cmp>` 后应用崩溃栈里有 `ClassCastException: java.lang.String cannot be cast to android.content.Intent` → 说明该 extra 位置接受任意类型，正是类型混淆入口。
- 看到 `startActivity` 前只做了 `if (intent.getExtras() != null)` 判空 → 没有任何安全语义，可直接投递构造好的内层 Intent。
- 看到 Activity 声明 `launchMode="singleTask"` 且实现 `onNewIntent` → 外部可以在任意时刻把 Intent 打进一个已存在的实例，转发点的前置校验可能被绕过。

**决策：看到 X 就做 Y**

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 内层 Intent 透传 | `getParcelableExtra` 后直接 start | 用 helper/Frida 塞 `component=<私有组件>`，观察是否被拉起 |
| PendingIntent 可控 | `FLAG_MUTABLE` 且内层无 component | 调用方用 `send()` 携带 `fillInIntent` 覆盖 component |
| 隐式 Intent 竞争 | 目标 action 通用且自身未设 component | 装一个声明同 action、`priority` 更高的包，观察谁被拉起 |
| parseUri 白名单 | 代码只校验 action/scheme | 在 URI 尾部拼 `;component=pkg/.Private;end` 试探是否被保留 |
| URI 授权丢失 | 拿不到 `content://` 数据 | 检查是否 `setClipData`，改用带 ClipData 的转发路径 |
| 目标组件非导出 | `am start -n` 报 `not exported` | 找 proxy Activity 或 PendingIntent 作为跳板，不要重打包硬闯 |

**补测清单（按序执行，命中即止）**

1. `aapt2 dump badging app.apk` 确认入口 Activity 名与 `exported` 状态，排除"入口都进不去"的题。
2. `jadx -d out app.apk` 后 `grep -rn "getParcelableExtra\|parseUri\|startActivity(getIntent" out/sources` 定位转发点。
3. 对每个转发点看它前面的校验：`getCallingPackage()`、`checkSignatures`、`packageName.equals`、action 白名单，缺一即可疑。
4. 用 `adb shell am start -W -n <pkg>/<proxy> --es x y` 试参数是否被回显到日志或界面，确认可控面。
5. 构造嵌套 Intent（helper APK 或 Frida），把 `component`、`action`、`data` 三个字段分批改，定位哪一个是过滤对象。
6. 若目标私有组件需要 signature 权限，改用 PendingIntent 侧或 `ClipData` 授权侧，绕权限而非绕导出。
7. 每次成功拉起后回填"是否 resumed、是否有日志、是否读到数据"三列，避免把"没崩"当成成功。
8. 换一台 API 34 设备重跑同一 payload，确认限制是版本行为还是代码校验。

## 核心知识点

### 不可信 Intent 转发的三种代码形态

- 形态一（最常见）：`Intent inner = getIntent().getParcelableExtra("android.intent.extra.INTENT"); startActivity(inner);`，key 常写成常量 `Intent.EXTRA_INTENT`。
- 形态二：`Intent i = Intent.parseUri(getIntent().getStringExtra("url"), 0); startActivity(i);`，字符串入口让攻击者不需要安装包就能构造。
- 形态三：`onActivityResult` 里 `startActivity(data)`，把被调方返回的 Intent 原样转发，链式利用时更隐蔽。
- 三种形态的共同根因是"把外部可控对象当作已赋值的类型"，修复方式统一为 `inner.setComponent(null); inner.setSelector(null); inner.setFlags(inner.getFlags() & ~FLAG_GRANT_READ_URI_PERMISSION)`。
- 只校验 `inner.getPackage()` 不够：攻击者可以设 `package=None` 但 `component` 指向具体类，`getPackage()` 会返回 component 的包名，看起来"合法"。
- 只校验 `inner.getAction()` 也不够：`Intent` 的 `action` 与 `component` 同时存在时，`component` 优先，action 被忽略但仍能被读到。
- 转发前若调用 `inner.addFlags(FLAG_ACTIVITY_NEW_TASK)`，会让原本需要栈内上下文的调用变成立即启动，攻击者受益。
- 代码里出现 `startActivityForResult(inner, 0x1337)` 时，注意返回栈：私有 Activity 的结果会回到攻击者可控的 proxy，形成双向通道。
- Android 14 起，"隐式 Intent 只能投递给导出组件"生效，但这只限制 `component` 为空的情形，显式 `component` 指向非导出组件仍然由系统按调用方权限判定，转发链并未失效。
- 修复模板的四个动作必须齐全：清 component、清 selector、清 `FLAG_GRANT_*_URI_PERMISSION`、重设 `FLAG_ACTIVITY_NEW_TASK`；漏掉 selector 是实战中最常见的"修了但没修住"。
- 转发点若在 `Service` 里，`startService(inner)` 的攻击面等价于 `startActivity`，只是看不出 UI，判定要靠 `dumpsys activity services`。

| 转发形态 | 攻击者可控字段 | 利用前提 | 判据 |
| --- | --- | --- | --- |
| EXTRA_INTENT 透传 | component/action/data/flags | 入口导出且未清 component | 私有组件被拉起 |
| parseUri 字符串 | 同上，且无需安装包即可构造 | 只校验 action/scheme | hook 到的 component 非空 |
| onActivityResult 转发 | 结果 Intent 全字段 | 存在可调用的被调方 | resultCode 被继续传递 |
| PendingIntent.send | 仅未设置的字段（不含 extras） | FLAG_MUTABLE 且内层无 component | send 后目标被拉起 |
| selector 注入 | selector.component | 转发前只清了 component | getSelector() 非空 |

```java
// 目标代码里的危险写法与最小修复（对比记忆）
Intent inner = getIntent().getParcelableExtra(Intent.EXTRA_INTENT);
startActivity(inner);                     // 危险：component/selector/flags 全可控

Intent safe = new Intent(inner);
safe.setComponent(null);                  // 关键 1
safe.setSelector(null);                   // 关键 2
safe.setFlags(safe.getFlags() & ~(Intent.FLAG_GRANT_READ_URI_PERMISSION
        | Intent.FLAG_GRANT_WRITE_URI_PERMISSION));
safe.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
startActivity(safe);
```

### PendingIntent 可变性：FLAG_MUTABLE 与 FLAG_IMMUTABLE

- `PendingIntent.getActivity/getBroadcast/getService` 的第四个参数是 flags，`0` 在老版本等价"可填充"。
- `FLAG_IMMUTABLE`（API 23 引入）冻结除 extras 外的所有字段；`FLAG_MUTABLE`（API 31）显式允许发送方填充。
- 填充逻辑在 `Intent.fillIn(fillInIntent, 0)`：只补"目标为空"的字段（action、data、type、package、component、categories、flags），**extras 不做覆盖**，这是最容易想错的一点。
- 所以 `FLAG_MUTABLE` 的攻击价值在于"改写 component/action/data"，不在于"改 extras"；extras 想注入只能靠目标代码自己合并。
- Android 12（API 31）起，targetSdk>=31 创建 PendingIntent 必须显式给 `FLAG_IMMUTABLE` 或 `FLAG_MUTABLE`，否则 `IllegalArgumentException`。
- Android 14（API 34）起，禁止用 `FLAG_MUTABLE` + 隐式 Intent 创建 PendingIntent，抛 `IllegalArgumentException`；这条反而把"可变且隐式"这一最强利用形态限制住了。
- `FLAG_ONE_SHOT` 只能发一次，`FLAG_CANCEL_CURRENT` 会作废旧对象，逆向时看这些 flag 能判断"是否值得留到最后一步再触发"。
- `FLAG_NO_CREATE` 让 `getActivity` 在不存在时返回 null，代码若因此走降级分支，等于给出一条不被 PendingIntent 复用的旁路。
- 从 manifest 拿不到 PendingIntent，只能从代码或 `dumpsys activity intents`（部分版本可用）观察；实际做题更常靠 Frida hook `PendingIntent.send` 看参数。
- `PendingIntent` 的"身份"是创建者：即使攻击者发送，系统仍按创建者的 uid 校验目标组件权限，所以它能打到私有组件而不是"越权到系统"。
- `getActivity` 的 `requestCode` 会与实际启动的 requestCode 做异或，固定传 0 时结果码可预测，逆向时可用来看结果回传给谁。

### 显式/隐式解析优先级与 intent-filter 匹配

- 显式 `setComponent/setClassName` 直接命中目标，跳过所有 filter 匹配，也不要求目标导出——是否允许取决于调用方权限（同 uid 或系统）。
- 隐式解析走 `PackageManagerService.queryIntentActivities`，按 `android:priority` 降序；同优先级时按 `IntentFilter` 的匹配质量与包名稳定排序，不保证跨设备一致。
- `startActivity` 隐式调用要求目标 filter 含 `android.intent.category.DEFAULT`，缺它则"能查到但起不来"，这是 `resolveActivity` 返回非空却 `ActivityNotFoundException` 的常见原因。
- `<data>` 的匹配维度是 scheme/host/port/path/mimeType 五元的交集；`path` 精确、`pathPrefix` 前缀、`pathPattern` 支持 `*` 与 `.` 通配（`.*` 匹配任意串）。
- action 必须完全相等（区分大小写），category 是"目标 filter 必须是超集"语义，多给 category 不会失败、少给会失败。
- 隐式 Intent 带 `mimeType` 时，`<data android:mimeType>` 与 `scheme` 必须同时匹配，单独声明 scheme 的 filter 接不到带 type 的 Intent。
- `<intent-filter>` 的 `android:priority` 只在隐式解析时有意义，范围 -1000..1000，超出会被截断。
- `resolveActivity(pm, MATCH_DEFAULT_ONLY)` 与 `queryIntentActivities` 的结果可能不同，做题时用前者判断"能不能起"、后者判断"有几个候选"。
- 隐式 Intent 在 Android 11+ 受包可见性约束：没见过 `queries` 声明的包，`queryIntentActivities` 可能返回空，但 `startActivity` 仍可能成功，判据要看实际拉起结果。
- 隐式 Intent 的 `selector` 优先级最高：若 Intent 带 selector，解析只用 selector 的字段，主 Intent 的 action/data 只作补充观感。
- `setPackage()` 会把隐式 Intent 限制在指定包内，但传空串或 null 时等于不限制，代码里 `setPackage(getCallerPackage())` 拿到 null 就白设了。
- 显式 component 命中后即使 filter 完全不匹配也会启动，所以"filter 写得很严"不能作为安全判据。

### getParcelableExtra 类型混淆与 Serializable

- `getParcelableExtra(String)` 在 API 33 起 deprecated，推荐 `getParcelableExtra(String, Class)`；旧签名内部是 `Bundle.get` 后强转，泛型擦除让"期望 Intent 却拿到 Bundle/String"在运行期才炸。
- `Bundle.get()` 返回 `Object`，字段名相同、类型不同时不一定抛异常：有的业务代码会 `instanceof` 后走另一分支，反而制造逻辑绕过。
- `getSerializableExtra` 走 `readSerializable`，用应用自己的 ClassLoader 反序列化；能注入的类必须在目标进程可加载（同包、系统类、框架类），不能加载任意远程字节码。
- Serializable 的 `readObject` 在反序列化期执行，若目标类自定义了 `readObject/readResolve`，可控字段会直接进入其方法体，属于危险 sink。
- Parcel 的 `readParcelable` 依赖类加载器，跨进程传自定义 Parcelable 时 attacker 无法提供目标不认识的类，所以这条路的利用点通常在"目标代码用错类"而非"塞新类"。
- 数组类型也会混淆：`getParcelableArrayExtra` 返回 `Parcelable[]`，业务若强转 `Intent[]` 并对每个元素 `startActivity`，就是批量转发。
- `Bundle` 的 `get` 与 `getParcelable` 对 key 的缺失行为不同：前者返回 null，后者在某些版本抛 `BadParcelableException`，用来做"崩溃即证明"的判据。
- `Intent.getExtras()` 返回的 Bundle 可能被 `setExtrasClassLoader` 影响，跨包时类加载器为目标的，构造 payload 时要考虑类可见性。
- `getParcelableArrayListExtra` 的返回值是 `ArrayList`，业务若 `for` 循环逐个 `startActivity`，就是一次投递多个组件的能力，适合做"批量探测"。
- 混淆过的包上类名不可读时，先看 `ClassCastException` 的栈顶类名，它往往直接暴露业务期望的类型。

### ClipData 与 URI 授权

- `FLAG_GRANT_READ_URI_PERMISSION` 只对 Intent 的 `data` 和被 `setClipData` 绑定的 URI 生效，且在 Intent 被消费时一次性授予接收方。
- 从 Android 4.4 起，`ClipData` 成为唯一可靠的授权载体（旧 `EXTRA_STREAM` 会被 `migrateExtraStreamToClipData` 自动迁移，但仅限已知 action/type 组合）。
- 授权是"随 Intent 走"的：接收方若把 data 换成另一个 URI、或把 Intent 复制后设了新 data，原授权不跟随。
- `FLAG_GRANT_PERSISTABLE_URI_PERMISSION` 需要接收方调用 `takePersistableUriPermission` 才能持久化，否则进程结束后失效。
- `grantUriPermission(pkg, uri, mode)` 是显式授权通道，攻击者若能让目标调用它（例如通过一个导出 Activity 的"分享"逻辑），就能拿到对私有 provider 的读权限。
- `FLAG_GRANT_WRITE_URI_PERMISSION` 与读权限分开授予，只给读时无法覆盖文件，别把"可读"误判成"可写"。
- `Intent.setClipData` 未调用而只调 `putExtra(EXTRA_STREAM, uri)` 时，接收方在某些 targetSdk 上拿不到授权，现象是 `SecurityException: Permission Denial: opening provider`。
- 反向利用：如果目标把收到的 Intent 重新打包转发（新 Intent + 只复制 data），授权令牌丢失，但目标自己持有的权限会让它读成功——这时攻击面变成"读回来的内容"，不是"调用成功"。
- 判断授权是否还在，用 `adb shell dumpsys activity providers | grep -i grant` 看不到就说明只存在于进程内，需要 hook `checkUriPermission` 才能确认。

### Intent 重定向到私有组件

- 私有组件（`exported="false"`）只能被同 uid 或系统拉起；但要绕的是"调用方权限"，不是"组件可见性"，所以 proxy Activity 是常规跳板。
- proxy 的典型形态是"分享/打开"入口：`startActivity(getIntent().getParcelableExtra(EXTRA_INTENT))`，攻击者把 component 指向私有组件即可。
- `PendingIntent` 是另一条：目标在创建时给了 `FLAG_MUTABLE`，攻击者作为发送方调用 `send(context, 0, fillIn)` 就能把 component 补成私有组件，系统按 PendingIntent 创建者的身份执行。
- Android 14 后 mutable + implicit 被禁，但 mutable + explicit 仍允许——此时攻击者只能改 action/data，不能改 component，需去找目标代码里"按 action 分发"的 switch。
- 组件重定向的下游常常是 `WebView.loadUrl(intent.getDataString())`，即 Intent 重定向与 WebView 注入的接缝，两条链要连着看。
- 判断重定向是否成功，看 `dumpsys activity top` 里 resumed 的组件名，而不是看应用是否"有反应"（很多私有组件被拉起后无 UI）。
- proxy 若自己也做了 `getCallingPackage()` 校验，可尝试用 `am start` 的 `--user` 或 `run-as` 改变调用身份，但多数情况下这条路走不通，应尽早转向 PendingIntent。

```bash
# 重定向三连：直连被拒 → 经 proxy → 看落点
adb shell am start -n <pkg>/<pkg>.PrivateActivity        # 预期 Permission Denial
adb shell am start -n <pkg>/<pkg>.ProxyActivity \
  --es url 'intent:#Intent;component=<pkg>/.PrivateActivity;end'
adb shell dumpsys activity top | grep -E "ACTIVITY|<pkg>"
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 平台语义层（Intent 解析优先级、`fillIn` 的字段覆盖规则、导出判定）｜L2 框架/库层（Android 12/14 的 PendingIntent 校验、`getParcelableExtra` 弃用、androidx 组件）｜L3 工具/环境层（API 34 设备、`am` 命令、Frida 注入、包可见性）｜L4 题型层（给导出组件让你跳私有组件，还是给 PendingIntent 让你填字段）。
- **L1｜`EXTRA_INTENT` 透传**：仍然成立。这是代码形态问题而不是版本问题：`getParcelableExtra(Intent.EXTRA_INTENT)` 后直接 `startActivity`，内层 `component` 完全由调用方决定；Android 14（API 34）的「隐式 Intent 只能投递给导出组件」只约束 `component` 为空的情形，显式 component 仍按调用方权限判定，转发链没有被堵死。
- **L1｜`Intent.fillIn` 的覆盖语义**：仍然成立。它只补目标为空的字段（action、data、type、package、component、categories、flags），extras 不做覆盖；所以 `FLAG_MUTABLE` 的攻击价值在改 component/action，不在注入 extras，把「改 extras」当成主路径是最常见的误判。
- **L1｜显式与隐式解析优先级**：仍然成立。显式 `setComponent` 直接命中、跳过 filter 匹配；隐式按 `android:priority` 降序，同优先级按匹配质量与包名排序，跨设备不保证一致；`selector` 的字段优先于主 Intent，这一层语义从 API 21 到 API 35 未变。
- **L2｜PendingIntent 可变性**：窗口收窄。Android 12（API 31，2021-10）起 targetSdk ≥ 31 必须显式给 `FLAG_IMMUTABLE` 或 `FLAG_MUTABLE`，否则 `IllegalArgumentException`；Android 14（API 34，2023-10）起禁止 `FLAG_MUTABLE` 加隐式 Intent，剩下可变加显式，只能改 action/data 不能改 component，利用点要往「按 action 分发的 switch」上找。
- **L2｜`getParcelableExtra(String)` 弃用**：窗口收窄。API 33（Android 13）起该重载 deprecated，推荐带 `Class` 参数的版本，返回值不再靠泛型擦除在运行期炸；旧签名在 API 34 上仍可用，所以「类型混淆」判据不变，只是新编译的包会多出编译告警，别把告警当行为变化。
- **L2｜`Intent.parseUri` 保留 component**：仍然成立。`URI_INTENT_SCHEME` 解析会把 `component=` 原样带进来，只校验 scheme 或 action 的白名单形同虚设；最小修复是 `setComponent(null)` 加 `setSelector(null)`，只清 component 不清 selector 是实战中最常见的「修了没修住」。
- **L3｜包可见性与 `resolveActivity`**：条件可用。Android 11（API 30）起未在 `queries` 中声明的包可能查不到，`queryIntentActivities` 返回空但 `startActivity` 仍可能成功；所以「resolveActivity 为 null」不能判死刑，判据要看 `dumpsys activity top` 的实际 resumed 组件。
- **L3｜ClipData 与 URI 授权**：仍然成立。授权随 Intent 走，接收方换 data 或复制 Intent 都不继承原授权；只 `putExtra(EXTRA_STREAM, uri)` 而不 `setClipData` 会在新 targetSdk 上抛 `SecurityException: Permission Denial`，这条在 Android 14 上依旧成立，是区分「授权链断了」与「路径写错」的关键。
- **L3｜`am` 命令的投递能力**：条件可用。`am start --es` 只能传原始类型，塞不进 `Parcelable`，所以 `EXTRA_INTENT` 型转发点必须写 helper APK 或用 Frida 在进程内构造；Android 12 起 `am` 对非导出组件的报错文案从 `Permission Denial` 变成 `not exported`，排查时按新文案 grep。
- **L4｜题型重心**：条件可用。2019–2023 的主流是「导出 Activity + `EXTRA_INTENT`」，2023 年后更多题把入口放在 PendingIntent 填充、selector 绕过与 provider URI 授权上；判据从「能不能拉起私有组件」变成「能不能在权限边界内改到一个字段」，先确认入口再选形态。
- **验证**：先 `adb shell am start -n <pkg>/.PrivateActivity` 确认直连报 `not exported`，再经 proxy 投同一个 component，最后 `adb shell dumpsys activity top | head -30` 看 resumed 是否为私有组件；两条路径结果不同才算重定向成立，只有「没崩溃」不算。

## 攻击链与解题流程

### Step 1 — 定位接参点与转发点

**目的**：确认哪个导出组件接收外部 Intent，以及它是否把内层 Intent 转发出去，这是整条链是否成立的前提。
**命令**：`jadx -d out app.apk && grep -rn "getParcelableExtra\|parseUri\|startActivity(getIntent" out/sources | head -30`
**失败分支**：代码被加固或 dex 被抽取（`grep` 只命中少量类）→ 改用 `frida -U -f <pkg> -l trace.js` hook `Activity.startActivity` 动态抓；仍是空 → 用 `apkanalyzer dex packages` 看是否只有壳 dex，转去脱壳。

### Step 2 — 判定入口可导出与校验强度

**目的**：确认"能进来"和"进来之后有没有拦住 component"，避免把白名单当成不存在。
**命令**：`aapt2 dump xmltree app.apk --file AndroidManifest.xml | grep -B5 -A10 "<activity"`，再对照 Step 1 的转发点看 `getCallingPackage()`/`checkSignatures`。
**失败分支**：入口非导出但存在 proxy → 换 proxy 试；有 `getCallingPackage` 校验 → 说明必须伪装调用方包名，改用 PendingIntent 侧或 `ClipData` 侧绕。

### Step 3 — 构造并投递嵌套 Intent

**目的**：把内层 Intent 的 `component/action/data` 三个字段变成可控，验证哪一个被过滤。
**命令**：`adb shell am start -n <pkg>/<proxy> --es url 'intent:#Intent;component=<pkg>/.Private;end'`，若走 `getParcelableExtra` 则用 helper APK 或下文 Frida 脚本。
**失败分支**：`am` 只能传原始类型，塞不进 `Parcelable` → 写一个 20 行的 helper APK 用 `putExtra(EXTRA_INTENT, inner)`；不想装包则用 `frida -U -f <pkg>` 在目标进程内直接构造并调用。

### Step 4 — 重定向到私有目标组件

**目的**：把可控 component 指到 `exported="false"` 的 Activity/Service/Provider，拿到越权效果。
**命令**：`adb shell am start -n <pkg>/<privateActivity>` 先确认直连被拒（应报 `not exported`），再经 proxy 发同一 component，对比是否成功。
**失败分支**：proxy 也被同一过滤器拦住 → 换 `PendingIntent.send` 路径（hook 拿到 PendingIntent 对象后直接 send）；若目标要求 signature 权限 → 放弃直连，改从 provider 的 URI 授权或 debug 开关侧面进。

### Step 5 — 确认落点并取证

**目的**：证明私有组件真的被启动、且产生了可观察的数据效果，而不是"没崩溃就算成功"。
**命令**：`adb shell dumpsys activity top | head -30`，加 `adb logcat -d | grep -iE "<pkg>|ActivityTaskManager|SecurityException"`，必要时 `adb shell dumpsys activity activities | grep -A2 mResumedActivity`。
**失败分支**：resumed 仍是 proxy 说明内层 Intent 没生效（component 被清空或被改）→ hook `startActivity` 打参数确认；权限异常则回到 Step 2 复查权限面；无任何日志时用 `frida-trace -U -f <pkg> -i "android.content.Intent!*"`。

## 常见变体与绕过

- **EXTRA_INTENT 直接透传**：内层 Intent 由调用方完整控制；判据是 `--es` 传入 `intent:#Intent;component=...;end` 后目标组件被拉起。
- **parseUri 保留 component**：`Intent.parseUri` 解析出的 component 未被清空；判据是 URI 中 `component=` 段在 hook 到的 Intent 里仍非空。
- **selector 覆盖**：转发前只清 `component` 没清 `selector`，selector 的 component 仍然生效；判据是 `intent.getSelector() != null` 且解析落到 selector 的目标。
- **PendingIntent 填充**：`FLAG_MUTABLE` + 无 component 的内层 Intent；判据是 `send(ctx,0,fillIn)` 后目标组件被拉起，且创建方无感知。
- **priority 抢占**：安装同 action 且 `priority` 更高的包；判据是 `cmd package query-activities -a <action>` 中自己的包排第一。
- **类型混淆降级分支**：`getParcelableExtra` 收到 String 后走 `instanceof` 的 else 分支；判据是日志出现 `ClassCastException` 之外的业务错误码。
- **Serializable gadget**：`getSerializableExtra` 强转目标类并触发 `readObject`；判据是序列化流里出现目标类名且进程内可加载。
- **ClipData 授权转移**：目标把收到的 URI 用新 Intent 转发，授权丢失但目标自身可读；判据是 `content read` 在 proxy 侧失败、在目标侧成功。
- **proxy 二次分发**：导出 Activity 只负责 `finish()`，真正启动在 `onActivityResult`；判据是 `startActivityForResult` 的 resultCode 被原样继续传递。
- **显式 component 指向非导出**：Android 14 仍允许显式调用，只是按调用方权限判定；判据是 `am start -n` 在 34 设备上仍报 `not exported`（权限未变），说明限制在权限不在可见性。
- **onNewIntent 二次投递**：`singleTask` 实例复用绕过"只在 onCreate 校一次"的校验；判据是应用已在前台时发同一 Intent 仍触发转发逻辑。
- **Service 型转发**：`startService(inner)` 无 UI，容易被漏测；判据是 `dumpsys activity services <pkg>` 中出现新建的 service 记录。

## 工具与脚本模板

- `jadx -d out app.apk`：反编译，`grep -rn` 定位转发点最快。
- `apktool d -f -o out app.apk`：需要改清单试 export 状态时用。
- `aapt2 dump xmltree app.apk --file AndroidManifest.xml`：确认入口与 proxy 的导出状态。
- `adb shell am start -W -n <pkg>/<cmp>`：`-W` 等结果，`Status: ok` 才是真启动。
- `adb shell am start -a <action> -d <uri> -c android.intent.category.BROWSABLE`：隐式入口探测。
- `adb shell am broadcast -a <action> --es k v`：广播型转发点。
- `adb shell dumpsys activity top`：看当前 resumed 组件，判定重定向落点。
- `frida -U -f <pkg> -l hook.js --no-pause`：进程内构造 Intent、绕过 `am` 只能传原始类型的限制。
- `frida-trace -U -f <pkg> -i "android.content.Intent!*"`：先看 Intent 全生命周期调用，再决定 hook 哪个。
- `drozer` 的 `app.activity.start --component <pkg> <cmp> --extra string k v`：免写 helper 时用。
- `objection -g <pkg> explore` + `android intent launch_activity`：快速手工试。
- `apkanalyzer dex packages app.apk`：确认是否只有壳 dex，决定要不要先脱壳。
- `adb shell cmd package query-activities -a <action>`：看隐式 action 的候选全集，判断抢占是否可行。
- `adb shell dumpsys activity services <pkg>`：验证 Service 型转发是否真的创建了实例。

```javascript
// Frida：在目标进程内构造嵌套 Intent 并调用 startActivity（需 frida-server/可调试包）
Java.perform(function () {
    var Intent = Java.use("android.content.Intent");
    var Activity = Java.use("android.app.Activity");
    var cur = Java.use("android.app.ActivityThread").currentActivityThread();
    var act = cur.getApplication().getApplicationContext();
    // 1) 构造内层 Intent：component 指向私有组件
    var inner = Intent.$new();
    inner.setClassName("<pkg>", "<pkg>.PrivateActivity");
    inner.putExtra("from", "redirect");
    // 2) 构造外层 Intent：把内层塞进 EXTRA_INTENT
    var outer = Intent.$new();
    outer.setClassName("<pkg>", "<pkg>.ProxyActivity");
    outer.putExtra("android.intent.extra.INTENT", inner);
    outer.addFlags(0x10000000); // FLAG_ACTIVITY_NEW_TASK
    act.startActivity(outer);
    console.log("[*] redirect sent");
});
```

- 依赖：`pip install frida-tools`，设备侧需 `frida-server` 同版本；加固包上先确认 hook 未被检测。
- 若 `ActivityThread.currentActivityThread()` 在混淆后拿不到，改用 `Java.choose("android.app.Activity", {onMatch: ...})` 取当前实例再 `startActivity`。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `am start --es` 传的 Intent 没生效 | `am` 只支持原始类型，String 不会变成 Parcelable | 用 helper APK 或 Frida 在进程内构造 |
| 内层 Intent 的 extras 没覆盖成功 | `Intent.fillIn` 不覆盖 extras | 改攻击面到 component/action/data，或找目标自己合并 extras 的代码 |
| `not exported from uid` | 目标组件真非导出，且未借 proxy | 找 proxy 或 PendingIntent 路径，别重打包硬改 |
| `ActivityNotFoundException` 但 `resolveActivity` 非空 | 缺 `CATEGORY_DEFAULT` 或包可见性过滤 | 补 category，或改用显式 component |
| Android 12 上 PendingIntent 抛异常 | targetSdk>=31 未给可变性 flag | 说明包较新，利用点转向其他转发形态 |
| 重定向成功但读不到数据 | URI 授权未随新 Intent 传递 | 检查 `setClipData` 与 `FLAG_GRANT_READ_URI_PERMISSION` |
| 编译期 `ClassCastException` 出现在业务代码 | 类型混淆命中降级分支 | 换类型（String/Bundle）重试，记录分支差异 |
| `am start` 报 `Bad component name` | `-n` 的包/类分隔写法错，或类名前带前导点 | 用 `pkg/.Class` 或 `pkg/pkg.Class` 两种写法各试一次 |
| Frida 脚本报 `cannot find ActivityThread` | 加固包替换了框架类或 hook 时序太早 | 改 `Java.choose` 取 Activity 实例，或延后到 `onCreate` 之后注入 |

- 验证：`dumpsys activity top` 的 resumed 组件等于目标私有组件，才算重定向成功。
- 验证：直连同一组件时报 `not exported`，经 proxy 成功，才排除"其实本来就导出"的误判。
- 验证：Frida hook 到的内层 Intent `getComponent().getClassName()` 与预期一致，才算参数真的传进去了。
- 验证：同一 payload 在冷启动与热启动（`singleTask` 复用）下都能复现，才算绕过返回栈差异。
- 验证：日志中无 `SecurityException` 且有业务侧输出，才算权限面通过而不只是没崩。
- 验证：把 proxy 的 `android:exported` 改成 false 重打包后同 payload 失效，才算证明走的是 proxy 而非其它入口。

## 进阶方向

- 对比 Android 12/13/14 三个版本的 `PendingIntent` 校验分支，找出"mutable + explicit"仍可用的确切条件。
- 用 Frida 枚举进程内所有 PendingIntent（hook `getActivity/getBroadcast/getService` 记录），统计哪些是可变且隐式的。
- 研究 `Intent.migrateExtraStreamToClipData` 的触发条件表，验证哪些 action/type 组合能自动补 ClipData。
- 构造 selector 与 component 同时存在的 Intent，验证 `queryIntentActivities` 与 `resolveActivity` 的差异是否可用来绕过白名单。
- 在 Android 11+ 的包可见性下测试"查询为空但启动成功"的比例，判断 `resolveActivity` 判空是否可靠。
- 把 `Intent.parseUri` 的 fuzz 语料（`;component=`、`;end`、二次编码）做成回归集，验证修复是否完整。
- 统计真实 APK 里 `EXTRA_INTENT` 的命名变体（`inner_intent`、`next_intent`、`target`），验证按常量搜索是否会漏。

## 参考来源

- Android Developers《Intents and intent filters》：https://developer.android.com/guide/components/intents-filters （访问于 2026-12-13）
- Android Developers《Intent》API 参考（含 fillIn、ClipData、flags）：https://developer.android.com/reference/android/content/Intent （访问于 2026-12-13）
- Android Developers《PendingIntent》API 参考（FLAG_MUTABLE/IMMUTABLE）：https://developer.android.com/reference/android/app/PendingIntent （访问于 2026-12-13）
- Android Developers《`<intent-filter>`》元素（priority、data 匹配）：https://developer.android.com/guide/topics/manifest/intent-filter-element （访问于 2026-12-13）
- Android Developers《`<data>`》元素（path/pathPrefix/pathPattern）：https://developer.android.com/guide/topics/manifest/data-element （访问于 2026-12-13）
- Android 12 行为变更（PendingIntent 可变性强制）：https://developer.android.com/about/versions/12/behavior-changes-12 （访问于 2026-12-13）
- Android 14 行为变更（mutable+implicit 禁止、隐式 Intent 只到导出组件）：https://developer.android.com/about/versions/14/behavior-changes-14 （访问于 2026-12-13）
- OWASP MASTG（Intent 与 IPC 测试项）：https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
