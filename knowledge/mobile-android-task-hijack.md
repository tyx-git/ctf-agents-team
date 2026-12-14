---
title: "CTF Mobile - Android 任务劫持与 Activity 覆盖攻击"
categories: ["mobile"]
topics:
  - "StrandHogg 1.0 重父化劫持"
  - "StrandHogg 2.0 多任务注入"
  - "taskAffinity 与 allowTaskReparenting"
  - "launchMode 与返回栈拓扑"
  - "Activity 覆盖钓鱼与凭据窃取"
signals:
  - "AndroidManifest.xml 中出现 android:taskAffinity=\"<受害包名>\""
  - "清单里同时出现 allowTaskReparenting=\"true\" 与 launchMode=\"singleTask\""
  - "aapt2 dump 显示 excludeFromRecents=\"true\" 且无 intent-filter 的 exported activity"
  - "adb shell dumpsys activity activities 里同一 taskId 下混有两个不同包名的 ActivityRecord"
  - "按返回键后落到非当前应用的界面"
  - "dumpsys activity recents 的 baseIntent 指向他包 launcher 组件"
  - "Activity 声明 relinquishTaskIdentity=\"true\" 或 documentLaunchMode=\"always\""
load_when: "目标 APK 清单出现 taskAffinity/allowTaskReparenting 异常，或题目描述提到覆盖界面、钓鱼登录、任务栈劫持时加载本文"
---

# CTF Mobile - Android 任务劫持与 Activity 覆盖攻击

> **适用版本**：Android 6.0（API 23）– Android 15（API 35）；StrandHogg 类问题在 Android 9 及以下可稳定复现，Android 10 起系统收紧后台启动与跨任务重父化，Android 12 起 exported 必须显式声明
> **最后更新**：2026-12-13
> **覆盖**：任务栈拓扑判读、taskAffinity 重父化、launchMode 语义、钓鱼界面 PoC 复现、清单字段检测、dumpsys 动态验证
> **参考**：Android Developers（Tasks and back stack、activity 元素、ActivityInfo、Android 10/12 行为变更）、AOSP frameworks/base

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

先判"是不是任务层的问题"。任务劫持的判据都在清单属性和运行时栈形态上，和 dex 里的业务逻辑无关；如果反编译只看到空壳 Activity，八成就是这一类。

- 看到 `android:taskAffinity` 的值不是本应用包名 → 说明该 Activity 想去认领别人的任务，正常业务几乎不会这样写。
- 看到 `allowTaskReparenting="true"` 且 affinity 指向他包 → StrandHogg 1.0 的核心开关齐了，可以直接走重父化复现。
- 看到某个 Activity 同时 `launchMode="singleTask"` 与 `excludeFromRecents="true"` → 隐藏任务根的典型写法，目的是让任务不出现在最近任务里。
- 看到 `documentLaunchMode="always"` 或 `"intoExisting"` → 2.0 风格的多任务注入，同一 Activity 会被复制成多个任务。
- 看到没有 intent-filter 却 `exported="true"` 的 Activity → 供外部显式启动的"影子界面"，正常应用极少这么声明。
- 看到 `android:label` 是银行/支付/系统更新字样，但包名是随机字符串 → 覆盖钓鱼界面，下一步应去 `res/` 找对应布局。
- 看到 `dumpsys activity activities` 中一个 `Task{...}` 下出现两个不同包名的 `ActivityRecord` → 已经发生任务合并，说明劫持在运行时生效。
- 看到 `relinquishTaskIdentity="true"` → 该 Activity 启动下一个界面时会把任务身份让出去，返回栈的根会被替换。
- 看到 `clearTaskOnLaunch`、`finishOnTaskLaunch` 都缺失而 `alwaysRetainTaskState="true"` → 任务会长期驻留，便于二次覆盖。
- 看到应用启动后最近任务列表里找不到它 → `excludeFromRecents` 生效，注意这本身不是漏洞，只是隐藏手段。
- 看到 `android:noHistory="true"` 的 Activity 被当作主入口 → 该界面一离开就销毁，常用于"看一眼就消失"的覆盖页。
- 看到 `<activity-alias>` 指向主 Activity 且 `enabled="false"` → 入口可被动态启用/禁用，样本用它在安装后隐藏图标。
- 看到 `android:taskAffinity` 引用了 `@string/` 资源 → 真实值要去 `resources.arsc` 里取，直接读清单会误判为无害。

判读之后按"看到 X → 下一步"收敛，不要一上来就写 Frida 脚本：

- 看到 affinity 等于受害包 → 用 `aapt2 dump xmltree` 取全量属性，确认有没有 `allowTaskReparenting`，这决定了是 1.0 还是 2.0 路线。
- 看到 exported 且无 filter → 先 `adb shell am start -n 包/类` 直连，确认组件可达，再谈劫持。
- 看到 `singleTask` → 立刻关注 `onNewIntent`：复用实例意味着上一次的输入/凭据可能还留在控件里。
- 看到隐藏任务 → `dumpsys activity activities` 里按 `taskId` 和 `realActivity` 对齐，别只看 `Hist #` 顺序。
- 看到伪装 label → 把 `resources.arsc` 里的字符串和 drawable 拉出来，和受害应用做逐字节比对。
- 看到 2.0 特征（`documentLaunchMode`、`relinquishTaskIdentity`）→ 检查多任务归属，不要再用 1.0 的单一字段判据。
- 看到 `noHistory` 主入口 → 检查它是否只在特定 Intent 下启用，避免把正常启动页误判为覆盖页。
- 看到 affinity 是资源引用 → 先还原字符串再比较包名，不要按字面量下结论。

补测清单，按序执行、命中即止：

1. `apkanalyzer manifest print target.apk` 打全量清单，先看 activity 段。
2. `aapt2 dump xmltree target.apk --file AndroidManifest.xml` 看原始属性与命名空间，排除资源引用干扰。
3. `adb shell dumpsys activity activities | grep -n "Task{"` 找当前任务 id 与 affinity。
4. `adb shell am start -n <pkg>/<activity>` 触发后按 `KEYCODE_BACK`，观察落点是否跳出本应用。
5. `adb shell dumpsys activity recents` 核对 `baseIntent` 归属。
6. 真机与模拟器各跑一遍：部分 OEM 改过 `ActivityTaskManager` 的重父化实现。

## 核心知识点

### 任务、返回栈与 ActivityRecord

- Task 是一组按启动顺序排列的 Activity，系统用 `taskId` 标识；`dumpsys` 输出里 `Task{...#123 type=standard A=com.x}` 的 `A=` 就是 affinity。
- 未声明 `android:taskAffinity` 时，`ActivityInfo.taskAffinity` 由应用包名填充，因此同包 Activity 默认同任务。
- `FLAG_ACTIVITY_NEW_TASK` 才是"找或建任务"的开关；不带该 flag 的 `startActivity` 永远进当前任务，这是很多 PoC 失败的原因。
- `FLAG_ACTIVITY_MULTIPLE_TASK` 与 `documentLaunchMode` 可以绕过"同 affinity 复用"，制造出多个同名任务。
- `ActivityRecord` 挂到哪个 `Task` 决定返回栈位置；重父化只改挂载点，不重建实例、不重走 `onCreate`。
- `am start` 支持 `--activity-new-task`、`--activity-clear-task`、`--activity-reorder-to-front`，可手工构造想要的栈形态。
- affinity 匹配是字符串比较，大小写、首尾空格、`@string` 解析结果都会影响匹配，CTF 里常被用来做"看似相等实则不等"。
- `excludeFromRecents` 只影响最近任务列表，不影响栈内可见性；任务依然可以被 `am` 或返回键唤起。
- `relinquishTaskIdentity` 让 Activity 在启动下一个界面时把任务身份交给对方，根 Activity 的 `taskAffinity` 随之被替换。
- 多用户与工作资料下 taskId 空间独立，跨 profile 的栈不能直接观察，需要 `--user` 切换。
- `dumpsys activity activities` 的 `Hist #` 从栈顶往下编号，同一 `Task` 块内的顺序与返回键弹出顺序一致。
- `am stack list` 在 Android 10 之后逐步被 `dumpsys activity` 取代，沿用旧脚本要注意兼容。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 疑似 1.0 重父化 | affinity=受害包 + `allowTaskReparenting=true` | 走清单复现，先启恶意再启受害 |
| 疑似 2.0 注入 | `documentLaunchMode` 非 none 或 `relinquishTaskIdentity` | 重点看多任务归属与根身份 |
| 组件可达性未知 | `exported=true` 且无 filter | `am start -n` 直连验证 |
| 任务已合并 | 同 taskId 出现两个包名 | 截 `dumpsys` 作为证据 |
| 界面被覆盖 | label/icon 与包名语义不符 | 对比 `res/` 资源与截图 |

```bash
# 静态取 activity 段（两种工具互为备份）
apkanalyzer manifest print target.apk | sed -n '/<activity/,/<\/activity>/p'
aapt2 dump xmltree target.apk --file AndroidManifest.xml \
  | grep -E "taskAffinity|allowTaskReparenting|launchMode|documentLaunchMode|relinquishTaskIdentity"
# 运行时看任务拓扑
adb shell dumpsys activity activities | grep -E "Task\{|Hist #|realActivity"
```

### taskAffinity 与重父化

- 重父化触发点：某 Activity 所在任务即将进入前台，且系统中存在 affinity 相同、`allowTaskReparenting=true` 且尚无归属任务的 Activity。
- 攻击者把自己的 Activity 的 affinity 改成受害包名，就等价于"认领"受害应用接下来启动的 Activity。
- `allowTaskReparenting` 是 activity 属性，也可写在 `<application>` 上作为默认值被继承，检测时两级都要看。
- 1.0 的复现三件套：affinity=受害包、`allowTaskReparenting=true`、恶意 Activity 常配 `excludeFromRecents` + `noHistory`。
- 重父化完成后，受害 Activity 的 `getTaskId()` 会返回攻击者任务的 id，这是最硬的运行时证据。
- 返回键行为由栈决定而不是由 launcher 决定，所以"按返回跳到了钓鱼页"是重父化的典型外部表现。
- Android 10 起对后台启动 Activity 加了限制，但用户点击链路上的启动仍被允许，因此诱导点击仍能触发。
- `ActivityManager.getRunningTasks` 自 API 21 起对普通应用只返回自身任务，判断栈形态只能靠 `dumpsys` 或 system_api 的 `ActivityTaskManager`。
- `taskAffinity=""` 是合法值，表示不归属任何任务，效果是该 Activity 单独成栈，常被用来隔离钓鱼页。
- 重父化发生时不会回调 `onCreate`，只改 `ActivityRecord.task` 指向，用生命周期日志判断会漏。
- 若目标 Activity 是 `singleTask`，重父化与新建任务的判定会叠加，需先用最小 demo 把两种效果分开。
- `<application android:taskAffinity>` 会被子 Activity 继承，检测时不能只看 activity 节点。

### launchMode 与栈语义

- `standard`：每次启动新建实例，进入调用者所在任务；不会因为 affinity 而换任务。
- `singleTop`：仅当实例已在栈顶时复用并回调 `onNewIntent`，不新建任务。
- `singleTask`：系统在 affinity 对应任务中找实例，没有就新建任务并置于根；这是劫持最常借用的模式。
- `singleInstance`：Activity 独占一个任务，栈内只有它，返回键会直接暴露它下面的界面。
- `FLAG_ACTIVITY_CLEAR_TOP` 配 `singleTask` 会销毁中间 Activity 并回调 `onNewIntent`，可用于清掉受害界面。
- `documentLaunchMode` 取 `none`/`intoExisting`/`always`/`never`，与 `FLAG_ACTIVITY_MULTIPLE_TASK` 组合决定任务复制行为。
- `autoRemoveFromRecents` 与 `excludeFromRecents` 组合决定任务在最近列表里的残留形态，两者语义不同不要混用。
- `alwaysRetainTaskState` 阻止系统在长时间离开后回收任务，配合隐藏根可让钓鱼页长期待命。
- `FLAG_ACTIVITY_NEW_TASK` 与 `singleTask` 同时存在时，系统优先在已有任务中找实例，找不到才新建。
- `finishOnTaskLaunch` 会在任务被重新启动时销毁已有实例，语义与 `alwaysRetainTaskState` 正好相反。

### StrandHogg 1.0 的攻击结构

- 恶意应用只声明一个 Activity，不需要任何内存破坏或提权，纯清单配置即可完成。
- 时序是固定的：先启动恶意应用建立任务 → 再启动受害应用 → 受害 launcher Activity 被重父化进恶意任务。
- 恶意 Activity 位于栈底，用户正常使用时看不到；按返回或触发特定 Intent 后才被展示。
- 常见用途是伪造登录页与权限授权弹窗，用户以为仍在受害应用内，从而输入凭据或点"允许"。
- 复现不需要 root，API 28 的模拟器最稳定；API 29 以上需要 targetSdk 较低或依赖未修补的 ROM。
- 静态判据就是 affinity + `allowTaskReparenting` 两个字段，动态判据是同 taskId 跨包。
- CTF 常见问法：给一个恶意 APK，问它劫持了哪个组件、会窃取哪类输入、证据在哪个 dumpsys 字段。
- 由于不涉及代码执行，查杀主要靠清单启发式与安装时扫描，这也是它反复出现在恶意样本分析题里的原因。
- 复现顺序不能反：先启动恶意应用建立任务，再启动受害应用；反过来不会触发重父化。
- 恶意 Activity 通常保持 `exported="true"`，因为系统在任务恢复时要能按组件名实例化它。

### StrandHogg 2.0 与多任务注入

- 2.0 不再依赖 `allowTaskReparenting`，改用 `launchMode` 与 `documentLaunchMode` 制造"同名任务"。
- 核心手法是让攻击者 Activity 与受害 Activity 共享 affinity，再用 `singleTask` 让系统把新实例拉进攻击者任务。
- `relinquishTaskIdentity` 让任务根身份被替换，返回栈的"归属"在运行时发生迁移。
- 与 1.0 的判据差异很关键：清单里 `allowTaskReparenting` 可能为 `false`，只看这一个字段会漏判。
- 可劫持的目标不止 launcher，任何会被外部拉起的 Activity 都可能成为入口。
- 复现需要精确控制启动顺序与 `FLAG_ACTIVITY_NEW_TASK`，`am start --activity-new-task` 是最省事的手工手段。
- 检测重心从静态清单转到实时栈形态：`dumpsys activity activities -a` 的 `mTask` 与根 Activity 身份。
- 防御侧通常要求校验调用方包名/签名，或在敏感界面前用 `getCallingActivity` 做归属判断（对同任务启动无效，需配合 `getTaskId` 比对）。

### Android 10+ 的收紧与残余面

- Android 10 引入后台启动 Activity 限制，但"用户可见的点击链路"仍是豁免路径，社工式触发不受影响。
- Android 12 起 `android:exported` 必须显式声明，隐式导出的"影子组件"大幅减少，但显式导出的仍可被 `am start`。
- Android 13/14 没有对 `taskAffinity` 本身增加限制，重父化依旧是清单可控行为，只是触发窗口更窄。
- OEM ROM 常自行改写 `ActivityTaskManager` 的判定，同一 APK 在不同机器上结论可能相反，必须实测。
- 残余面包括同签名的 `sharedUserId` 应用、系统预装应用、以及用无障碍/悬浮窗替代的覆盖路径。
- 与 overlay 攻击的区别要分清：overlay 用 `SYSTEM_ALERT_WINDOW` 画在其他应用之上，完全不改任务栈；任务劫持改的是栈归属。
- 检测脚本应同时覆盖两类：清单里的 affinity 异常 + 运行时同 taskId 跨包。
- Android 11 起的包可见性（package visibility）会影响 `queryIntentActivities`，枚举他包组件前要在清单声明 `<queries>`。
- 复现环境优先用 API 28/29 镜像，API 30+ 需要额外处理后台启动限制，否则容易误判为"不复现"。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Android framework 的 Task、返回栈、ActivityRecord 挂载语义）｜L2 实现/库层（allowTaskReparenting、documentLaunchMode、relinquishTaskIdentity 与 AOSP ActivityTaskManager 的实际判定）｜L3 工具/环境层（后台启动限制、exported 强制、dumpsys 输出格式、OEM 补丁）｜L4 题型/出题层（样本清单判读、dumpsys 取证、真机复现）；任务劫持不看 dex 业务逻辑，判据全在清单属性与运行时栈形态上。
- **L1｜Task 与 affinity 的绑定规则**：仍然成立。`ActivityInfo.taskAffinity` 未声明时回落到包名、`FLAG_ACTIVITY_NEW_TASK` 才是「找或建任务」的开关、重父化只改 `ActivityRecord.task` 指向而不重建实例，这三条从 API 21 到 Android 15（API 35）/16（API 36）都没改，正文「任务、返回栈与 ActivityRecord」一节的判读方法照用。
- **L2｜StrandHogg 1.0 的 `allowTaskReparenting`**：窗口收窄。Android 10（API 29，2019）的后台启动限制堵掉了静默拉起受害应用的大半路径，但「用户点击链路」仍属豁免，所以 2023 年后仍能在 API 28/29 模拟器上稳定复现；真机则要看 targetSdk 与 OEM 补丁，别指望在 Android 14/15 上原样复刻。
- **L2｜2.0 的 `relinquishTaskIdentity` + `documentLaunchMode`**：条件可用。这套不依赖 reparent 的多任务注入在 Android 12–15 上仍无系统级封堵，判据从「affinity 等于受害包」变成「`dumpsys activity recents` 里多条同 `realActivity`、任务根身份与首个 Activity 不一致」；静态只看 `allowTaskReparenting` 会漏判，这是 2.0 题最常见的扣分点。
- **L2｜`android:exported` 必须显式声明**：已失效（隐式导出的影子组件）。Android 12（API 31，2021-10）起带 intent-filter 的组件不写 `exported` 直接安装失败，靠隐式导出白嫖入口的写法消失；但显式 `exported="true"` 且无 filter 的组件仍可被 `am start -n` 直连，检测逻辑必须保留这一条。
- **L3｜`am stack list`**：已失效。Android 10 起逐步被 `dumpsys activity activities` 取代，Android 12/13 上多数机型直接报未知命令；老 writeup 里那一行要换成 `dumpsys activity activities | grep -E "Task\{|Hist #"`，并准备 `--proto` 落盘兜底解析。
- **L3｜`dumpsys activity activities` 的输出格式**：窗口收窄。`Task{...#id type=standard A=<affinity>}` 与 `Hist #` 的编号在 Android 9–13 基本稳定，Android 14/15 引入了 `RootTask`、`mVisibleRequested` 等字段，按固定列切片的脚本会错位；改用 `realActivity` 与 `taskId` 做关键字匹配更稳。
- **L3｜`ActivityManager.getRunningTasks`**：仍然成立。API 21 起对普通应用只返回自身任务，读栈只能靠 `dumpsys` 或 `ActivityTaskManager` 的 system_api；Android 15/16 没有放宽这条，root 环境下走 system_api 仍是唯一稳定的自动化路径。
- **L3｜包可见性 `<queries>`**：条件可用。Android 11（API 30）起枚举他包组件前必须在清单声明 `<queries>`，否则 `queryIntentActivities` 返回空，动态普查脚本会把「没权限查」误报成「没有组件」；纯 APK 静态分析不受影响，`aapt2 dump` 与 `apkanalyzer` 照常出结果。
- **L3｜OEM 改写 ActivityTaskManager**：仍然成立。同一 PoC 在原生镜像上结论一致，在国产 ROM 上常因厂商补丁而失效，2024 年后新机型上这条差异更明显；正文「真机与模拟器各跑一遍」的补测清单不能省，单机结论只能当参考。
- **L4｜题型静态化**：窗口收窄。StrandHogg 类在 2021–2023 的样本分析题里高频，2024 年后更多转成「给恶意样本清单，问你劫持了哪个组件、证据落在哪个 dumpsys 字段」；真机复现题基本要求 API 28/29 模拟器，成本高所以占比下降，但判据没变。
- **验证**：先 `aapt2 dump xmltree target.apk --file AndroidManifest.xml | grep -E "taskAffinity|allowTaskReparenting|launchMode|documentLaunchMode|relinquishTaskIdentity"` 列可疑属性，再依次 `adb shell am start -n com.evil/.Phish` 与 `adb shell am start -n com.victim/.Main`，最后 `adb shell dumpsys activity activities | grep -B2 -A6 "Task{"`，同一 taskId 下出现两个包名才算复现成立，单看日志与截图都不算。

## 攻击链与解题流程

### Step 1：静态提取清单与组件

**目的**：拿到所有 Activity 的 affinity、reparent、launchMode 原始值，先判断有没有劫持配置。
**命令**：`apkanalyzer manifest print target.apk | sed -n '/<activity/,/<\/activity>/p'`
**失败分支**：`apkanalyzer` 不在 PATH 时用 `aapt2 dump xmltree target.apk --file AndroidManifest.xml`；两者都失败则 `pip install androguard` 后用 `APK(path).get_android_manifest_xml()` 解析，注意命名空间 `{http://schemas.android.com/apk/res/android}`。

### Step 2：归类 1.0 还是 2.0

**目的**：确定攻击模式，避免用错复现路径。
**命令**：`aapt2 dump xmltree target.apk --file AndroidManifest.xml | grep -A3 -E "taskAffinity|documentLaunchMode|relinquishTaskIdentity"`
**失败分支**：属性值是 `@string/xxx` 资源引用时，用 `aapt2 dump resources target.apk` 反查真实字符串；若被加固壳混淆，改为运行时 hook `ActivityInfo.taskAffinity` 读取。

### Step 3：构造启动序列

**目的**：先建立攻击者任务，再触发受害组件被重父化。
**命令**：`adb shell am start -n com.evil/.PhishActivity && sleep 1 && adb shell am start -n com.victim/.MainActivity`
**失败分支**：报 `unable to resolve Intent` 说明组件未导出或类名错，补 `-a`/`-c` 或核对 `--user 0`；被 SELinux 或权限拦截时换 debuggable 构建，或在已 root 环境用 `su 0 am start`。

### Step 4：动态确认任务合并

**目的**：拿到劫持生效的硬证据（同 taskId 跨包、根身份被替换）。
**命令**：`adb shell dumpsys activity activities | grep -E "Task\{|Hist #|realActivity|taskAffinity"`
**失败分支**：输出被 OEM 裁剪时改用 `adb shell dumpsys activity activities --proto` 落盘，再 `adb shell dumpsys activity recents` 看 `baseIntent`；仍无结果则在 frida 里 hook `Activity.getTaskId()` 打印。

### Step 5：提取窃取面并固化结论

**目的**：证明凭据/输入会被恶意界面拿到，形成可写进 writeup 的证据链。
**命令**：`adb logcat -s ActivityTaskManager ActivityManager | grep -i task` 与 `adb exec-out screencap -p > hijack.png`
**失败分支**：logcat 被清空时 hook `Activity.onNewIntent` 与 `TextView.getText` 记录输入；截图黑屏改用 `adb shell screenrecord --time-limit 10 /sdcard/h.mp4` 后 `adb pull`。

## 常见变体与绕过

- **空 affinity 隔离栈**：`taskAffinity=""` 让 Activity 单独成栈，不认领任何任务；判据是 `dumpsys` 里该任务 `A=` 为空且根 Activity 就是它。
- **伪装 label/icon 的登录页**：用 `android:label` 冒充受害应用名；判据是 `res/mipmap` 与 `strings.xml` 中出现受害品牌串，且包名不符。
- **singleInstance 独占栈**：钓鱼页独占一个任务，返回键直接暴露；判据是按返回后任务栈瞬间清空并回到上一层。
- **documentLaunchMode=always 多任务轰炸**：同一 Activity 反复生成新任务；判据是 `dumpsys activity recents` 出现多条同 `realActivity` 记录。
- **relinquishTaskIdentity 身份转移**：把任务根身份交给下一个界面；判据是新任务根的 `affinity` 与首个 Activity 不一致。
- **悬浮窗覆盖**：`SYSTEM_ALERT_WINDOW` 绘制假界面，不改任务栈；判据是 `dumpsys window` 出现非本应用包名的 overlay 层。
- **隐式 Intent 中转**：用 exported 的代理 Activity 转发到私有组件，规避直接暴露；判据是代理 Activity 的 `getIntent()` 在运行时被改写。
- **多用户/工作资料跨 profile**：在 profile 内建立同名任务；判据是 `am start --user 10` 后主用户栈无变化但 profile 内出现记录。
- **无障碍服务辅助覆盖**（详见 mobile-android-accessibility）：用 `performAction` 代点而非改栈；判据是清单只有 `BIND_ACCESSIBILITY_SERVICE` 而无 affinity 异常。
- **`<activity-alias>` 动态入口**：主 Activity 通过 alias 暴露，安装后 `setComponentEnabledSetting` 改状态；判据是 `dumpsys package` 里 alias 为 disabled 但组件名仍可被 `am start` 指定。
- **同签名 sharedUserId 复用**：与受害应用共享 UID 时可直接启动其非导出组件；判据是 `dumpsys package` 中两者的 `sharedUserId` 相同。
- **返回栈压制**：栈底 Activity 设 `noHistory`，受害者按返回时界面已被销毁；判据是 `dumpsys` 中该记录消失但任务仍在。

## 工具与脚本模板

- `apkanalyzer manifest print app.apk`：最快出全量清单，输出已解析资源引用，适合首轮。
- `aapt2 dump xmltree app.apk --file AndroidManifest.xml`：看原始属性与命名空间，排查资源引用干扰。
- `aapt2 dump resources app.apk`：把 `@string/task_affinity` 之类引用还原成字面量。
- `adb shell dumpsys activity activities`：看 `Task{}/Hist #/realActivity`，任务拓扑的唯一可信来源。
- `adb shell dumpsys activity recents`：看最近任务的 `baseIntent` 与实际归属。
- `adb shell am start -n pkg/.Act --activity-new-task`：手工构造新任务，复现多任务注入。
- `adb shell input keyevent KEYCODE_BACK`：验证返回落点，是重父化最直观的外部判据。
- `adb shell screenrecord --time-limit 10 /sdcard/h.mp4`：录制劫持过程，作为 writeup 证据。
- `frida -U -f com.evil -l hook_task.js`：运行时打印 `getTaskId`/`onNewIntent`，绕过静态混淆。
- `jadx-gui app.apk`：确认恶意 Activity 的业务代码是否只是加载 WebView 钓鱼页。
- `apktool d app.apk -o out`：改清单后 `apktool b` 重打包，做对照实验。
- `objection -g com.evil explore`：快速枚举 Activity 与当前栈信息。
- `adb shell dumpsys activity activities -a`：加 `-a` 输出全部字段，定位 `mTask` 与真实的 `taskAffinity`。
- `adb shell pm dump <pkg> | sed -n '/Activity Resolver Table/,/^$/p'`：看该包对外的 intent 解析表。
- `androguard` 的 `APK.get_activities()`：批量列出 Activity，配合自定义属性解析做普查。

```python
# deps: pip install androguard lxml
from androguard.core.apk import APK

NS = "{http://schemas.android.com/apk/res/android}"
apk = APK("target.apk")
pkg = apk.get_package()
root = apk.get_android_manifest_xml()

for node in root.iter("activity"):
    name = node.get(NS + "name", "")
    aff = node.get(NS + "taskAffinity")
    rep = node.get(NS + "allowTaskReparenting")
    mode = node.get(NS + "launchMode")
    doc = node.get(NS + "documentLaunchMode")
    rel = node.get(NS + "relinquishTaskIdentity")
    # 只报"疑似认领他包任务"或"隐藏任务根"的组合
    if (aff and not aff.startswith(pkg)) or (rep == "true" and aff):
        print(f"[!] {name} affinity={aff} reparent={rep} "
              f"launchMode={mode} docMode={doc} relinq={rel}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `am start` 成功但栈没变化 | 缺 `FLAG_ACTIVITY_NEW_TASK`，Activity 进了调用者任务 | 加 `--activity-new-task` 或改用 `singleTask` 目标 |
| 静态看到 affinity 异常但复现失败 | Android 10+ 后台启动限制或 OEM 补丁 | 走用户点击链路触发，换低版本模拟器对照 |
| `dumpsys` 里找不到 `Task{` | 输出格式随版本变化或命令被裁剪 | 用 `dumpsys activity activities -a`，或 `--proto` 落盘解析 |
| 重父化后 `onCreate` 没重跑 | 重父化只换挂载点不重建实例 | 用 `getTaskId()` 与 `onNewIntent` 判断，不要等日志 |
| 以为 `excludeFromRecents` 等于不可见 | 它只影响最近任务列表 | 用 `am start` 或返回键直接唤起验证 |
| 把 overlay 当成任务劫持 | 两者机制完全不同 | 查 `dumpsys window` 是否有 `SYSTEM_ALERT_WINDOW` 层 |
| 资源引用导致 affinity 判错 | `@string/xxx` 未解析 | `aapt2 dump resources` 还原后重新比较 |
| 返回键跳出本应用 | 栈底是攻击者 Activity | 对齐 taskId 与 realActivity |
| `am start` 报 Permission Denial | 组件未导出或受 permission 保护 | 查 `android:permission` 与调用者 UID |

验证：`dumpsys activity activities` 中同一 `taskId` 出现两个不同包名的 `ActivityRecord` 才算栈合并，单看日志不算。
验证：受害 Activity 的 `getTaskId()` 返回值等于攻击者任务 id 才算重父化成功，`onCreate` 是否重跑不能作为判据。
验证：`dumpsys activity recents` 的 `baseIntent` 指向攻击者组件才算任务归属被篡改，界面相似度不算。
验证：`am start -n` 返回 `Starting: Intent` 且 `dumpsys` 出现对应记录才算组件可达，清单里 `exported=true` 只是必要条件。
验证：截图/录屏中钓鱼页出现时，`logcat` 同时有攻击者包名的 Activity 生命周期日志，才算覆盖真实发生。
验证：`pm dump` 的 Activity Resolver Table 中出现目标组件且 `exported=true`，才算可被外部解析，仅清单声明不够。

## 进阶方向

- 用 `ActivityTaskManager` 的 system_api 在 root 环境直接读 `RootTaskInfo`，绕开 `dumpsys` 文本解析的版本差异。
- 对比 Android 9/10/12/14 四个版本上同一 PoC 的 `dumpsys` 输出，画出限制生效的精确分界。
- 研究 `relinquishTaskIdentity` 与 `documentLaunchMode` 组合下的任务根替换条件，构造不依赖 affinity 的 2.0 变体。
- 在 AOSP `ActivityStarter`/`Task` 源码里定位重父化判定函数，验证 OEM 改动点。
- 探索"任务劫持 + 无障碍点击"的组合链，评估仅靠栈检测能否发现。
- 对比 overlay 与任务劫持在 `dumpsys window`/`dumpsys activity` 两类输出中的指纹差异，做自动化分类器。
- 用 `am instrument` 跑 UI 自动化，对比不同 `launchMode` 下任务栈的演化差异。
- 研究 Android 12 之后 `<queries>` 可见性限制对组件枚举脚本的影响，给出兼容写法。

## 参考来源

- Android Developers: Tasks and back stack — https://developer.android.com/guide/components/activities/tasks-and-back-stack （访问于 2026-12-13）
- Android Developers: `<activity>` 元素 — https://developer.android.com/guide/topics/manifest/activity-element （访问于 2026-12-13）
- Android Developers: `ActivityInfo` 参考 — https://developer.android.com/reference/android/content/pm/ActivityInfo （访问于 2026-12-13）
- Android Developers: `Intent` 标志位 — https://developer.android.com/reference/android/content/Intent （访问于 2026-12-13）
- Android Developers: Android 10 行为变更 — https://developer.android.com/about/versions/10/behavior-changes-10 （访问于 2026-12-13）
- Android Developers: Android 12 行为变更（exported 强制）— https://developer.android.com/about/versions/12/behavior-changes-12 （访问于 2026-12-13）
- Android Developers: adb 工具 — https://developer.android.com/tools/adb （访问于 2026-12-13）
- Android Developers: apkanalyzer — https://developer.android.com/studio/command-line/apkanalyzer （访问于 2026-12-13）
- AOSP frameworks/base 源码 — https://android.googlesource.com/platform/frameworks/base/ （访问于 2026-12-13）
