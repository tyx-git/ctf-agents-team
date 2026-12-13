---
title: "CTF Reverse - macOS launchd 持久化"
categories: ["reverse"]
topics:
  - "LaunchAgents 与 LaunchDaemons 的位置与权限模型"
  - "RunAtLoad / KeepAlive / StartInterval 的调度语义"
  - "launchctl bootstrap 的域语义与生命周期"
  - "BTM（后台任务管理）在 Sequoia 后的可见性"
  - "统一日志与 sfltool 的检测与取证"
  - "SMAppService 与 legacy plist 的差别"
signals:
  - "~/Library/LaunchAgents 或 /Library/LaunchDaemons 出现近期创建的 plist"
  - "launchctl print 的输出里出现非 Apple 的 Label 且 state=running"
  - "plist 中 Program 指向 /tmp、~/Downloads、~/.local 等非常规路径"
  - "plist 含 KeepAlive=true 且进程反复重启、runs 计数快速增长"
  - "统一日志出现 Path had bad ownership/permissions 或只跑 0 秒的记录"
  - "系统设置「登录项与扩展」出现未预期的后台项并弹过通知"
  - "sfltool dumpbtm 的条目里 url 指向用户可写目录"
  - "进程父 PID 为 1（launchd）但可执行文件不在 /Applications 或 /usr"
load_when: "怀疑 macOS 样本用 launchd 建立持久化、需要判断某条目在当前系统上能否加载与是否会被用户看见时加载本文，按域、权限、调度语义逐层验证。"
---

# CTF Reverse - macOS launchd 持久化

> **适用版本**：macOS 15 Sequoia (Darwin 24) / macOS 14 Sonoma (Darwin 23) / macOS 13 Ventura (Darwin 22)；launchctl 用系统内置版本（`launchctl version` 随系统），BTM 相关能力从 macOS 13 起存在、macOS 15 起显著加强
> **最后更新**：2026-12-14
> **覆盖**：LaunchAgents/LaunchDaemons 的位置与权限、plist 调度键语义、launchctl 域与 bootstrap 生命周期、BTM 可见性变化、统一日志与 sfltool 检测；不覆盖 XPC 服务滥用、SIP 绕过、TCC 绕过与代码签名绕过
> **参考**：Apple 归档文档《Creating Launch Daemons and Agents》、Apple Developer 的 SMAppService 与 ServiceManagement 文档、MITRE ATT&CK T1543.001/T1543.004、Objective-See 与 osquery 的检测实现
> **边界**：与 `knowledge/misc-macos-endpointsecurity.md` 分工：该文讲 EndpointSecurity 框架的事件模型与 EDR 实现，本文只讲 launchd 这一条持久化路径的配置语义、可见性与验证方法；XPC 服务的发现与信任校验见 `knowledge/reverse-macos-xpc-abuse.md`，本文不重复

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

八条信号按「目录 → 域 → 运行态 → 用户可见性」排列。前三条静态可得，中间三条要看运行时，最后两条只在 Sequoia 之后才有意义。

1. **`~/Library/LaunchAgents` 有近期创建的 plist**
   - 看到：`ls -leO@ ~/Library/LaunchAgents` 里出现非已知软件的 `.plist`，修改时间与样本执行时间接近。
   - 意味着：用户级 agent，登录后按用户会话加载；不需要 root，也不需要用户确认。
   - 下一步：`plutil -p <plist>` 看 `Program` 与触发条件，再 `launchctl print gui/$(id -u)/<Label>`。

2. **`/Library/LaunchDaemons` 出现 root 之外所有者的 plist**
   - 看到：`ls -l` 显示 owner 不是 `root:wheel`，或权限含 group/other 可写位。
   - 意味着：launchd 会拒绝加载，日志里留 `Path had bad ownership/permissions`；这不代表样本没执行，只代表这条持久化没生效。
   - 下一步：`log show --last 30m --predicate 'eventMessage CONTAINS "bad ownership"'` 确认拒绝时间点。

3. **`launchctl print` 里出现异常 Label**
   - 看到：`launchctl print gui/$(id -u)` 的输出中，某个 `Label` 形如 `com.vendor.updater` 但下面的 `path` 指向用户目录。
   - 意味着：条目已进入运行时域，`state`、`pid`、`runs` 三个字段直接说明它现在是否在跑。
   - 下一步：`launchctl print gui/$(id -u)/<Label>` 单查，记录 `runs` 与 `last exit code`。

4. **`Program` 指向非常规路径**
   - 看到：`Program` 是 `/tmp/x`、`~/Downloads/a`、`~/.local/bin/b` 或 `~/.cache` 下的可执行文件。
   - 意味着：不是正规安装产物；正规包的二进制通常在 `/Applications/<App>.app/Contents/MacOS/` 或 `/Library/PrivilegedHelperTools/`。
   - 下一步：`codesign -dv --verbose=4 <path>` 与 `xattr -l <path>` 一起看签名与隔离属性。

5. **`KeepAlive=true` 导致高频重启**
   - 看到：`launchctl print` 里 `runs` 增长很快，或 `log show` 里同一 Label 每隔十秒出现一次启动记录。
   - 意味着：`KeepAlive` 生效且进程立刻退出，`ThrottleInterval` 默认 10 秒在压制频率；这是典型的「脚本自身失败但被无限拉起」。
   - 下一步：看 `StandardErrorPath` 指向的文件，或 `launchctl print` 的 `last exit code`。

6. **`StartInterval` 的轮询周期**
   - 看到：plist 里 `StartInterval` 是 60、300、3600 这类整数。
   - 意味着：定时轮询型持久化，进程只在触发时短暂存在，静态排查容易漏（`ps` 抓不到）。
   - 下一步：`launchctl print` 里看 `next fire` 一类调度字段，或按周期采样 `ps`。

7. **用户弹出「已添加后台项」通知**
   - 看到：菜单栏通知「Background Items Added」，或在系统设置「通用 → 登录项与扩展」里看到陌生条目。
   - 意味着：macOS 15 起 BTM 会把新登记的后台项显式告知用户，这是与旧版本最大的可见性差异。
   - 下一步：`sudo sfltool dumpbtm` 取全量条目，按 `disposition` 判断是启用还是被用户关掉。

8. **`sfltool dumpbtm` 中 url 指向用户目录**
   - 看到：条目字段 `url` 或可执行路径落在 `~/Library`、`/tmp`、`~/Downloads`。
   - 意味着：BTM 只负责登记与展示，不负责阻止；合法条目与可疑条目的区别在路径与签名。
   - 下一步：把 `url` 与 `launchctl print` 的 `path` 对齐，两边不一致说明存在多份 plist 或已被替换。

## 核心知识点

### 位置与权限模型：Agent 与 Daemon

四个目录，权限与加载时机完全不同：

- `~/Library/LaunchAgents`：当前用户，GUI 登录后加载，只能影响本用户。用户可写，无需授权。
- `/Library/LaunchAgents`：所有用户的 GUI 会话各加载一份，需要 root 写入，但作用于用户上下文。
- `/Library/LaunchDaemons`：系统域，开机即加载，以 root 运行，不依赖任何用户登录。
- `/System/Library/LaunchAgents|LaunchDaemons`：Apple 自带，位于签名的系统卷上，SIP 保护，第三方无法写入。

launchd 对 `/Library` 下的 plist 有硬性要求：owner 必须是 `root:wheel`，且不能被 group/other 写。违反时不是报错退出，而是**拒绝加载并在统一日志里写一行**，plist 静静躺在目录里。这一点在做「样本为什么没生效」的判断时极其关键——文件存在不等于已加载。`~/Library/LaunchAgents` 没有这层限制，这也是它成为首选落点的原因：用户对自己主目录有写权限，且现代 macOS 会在登录时自动扫这个目录，不需要显式 `launchctl load`。

### plist 的调度语义：RunAtLoad、KeepAlive、StartInterval

`launchd` 的 plist 是「声明式」的：你描述期望状态，它负责拉起与拉起后的重启。几个键的语义互相影响，必须一起读：

- `RunAtLoad`：加载时立即运行一次。agent 在登录时触发，daemon 在开机时触发。
- `KeepAlive`：布尔或字典。布尔为真表示「只要没在跑就拉起」；字典形态可按 `SuccessfulExit`（退出码为 0 时是否重启）、`Crashed`、`NetworkState`、`PathState`、`OtherJobEnabled` 细化。
- `StartInterval`：每 N 秒触发一次，与 `RunAtLoad` 独立。
- `StartCalendarInterval`：按 `Minute`/`Hour`/`Day`/`Weekday`/`Month` 触发，可给数组表示多个时刻。
- `ThrottleInterval`：两次拉起的最小间隔，默认 10 秒。它让 `KeepAlive` 的失败循环看起来「没那么频繁」，也是最容易误判的地方。
- `WatchPaths` / `QueueDirectories`：路径变化即触发，属于事件驱动型。
- `LimitLoadToSessionType`：限定会话类型（`Aqua`、`LoginWindow`、`Background`、`System`），决定 agent 是否只在 GUI 会话里跑。
- `ProcessType`：调度优先级提示（`Background`/`Standard`/`Adaptive`/`Interactive`），影响资源竞争而不是是否运行。

### 登记与生命周期：launchctl 的域与 bootstrap

现代 launchctl 的核心概念是「域」（domain）。常用域：

- `system`：系统域，daemon 所在，需 root。
- `gui/<uid>`：用户 GUI 域，对应 `~/Library/LaunchAgents` 与 `/Library/LaunchAgents` 在登录会话中的实例。
- `user/<uid>`：用户域，比 GUI 域更早，不依赖图形会话。

关键子命令：

- `bootstrap <domain> <plist-path>`：把 plist 登记进域并加载。
- `bootout <domain>/<label>`：注销并停止。
- `enable` / `disable`：改持久化的启用位，影响下次登录是否加载。
- `kickstart -k <domain>/<label>`：强制重启（`-k` 先杀再起）。
- `print <domain>` / `print <domain>/<label>`：查看域或单个 job 的完整状态。

`launchctl load`/`unload` 是 10.10 之前的老接口，现在仍可用但语义映射到 bootstrap/bootout，且对域的推断依赖调用上下文，经常出现「load 返回 0 但没加载」。判断真实状态一律用 `print`。

还有一个容易忽略的点：`bootstrap` 可以直接指定任意路径的 plist（不限于四个标准目录），但**这种登记不持久**——重启后不恢复。要持久必须落到标准目录。分析时看到「非标准路径的 plist 也跑起来了」，说明攻击者只是临时加载，没打算长期驻留。

### BTM：Sequoia 之后的可见性变化

macOS 13 引入 Background Task Management（`backgroundtaskmanagementd`），统一登记 login item、launch agent、launch daemon 等后台项。macOS 15 在此基础上把「新增后台项」显式通知给用户，并在系统设置里给出统一列表（「通用 → 登录项与扩展」）。

对分析的影响有三条：

1. **登记不等于阻止**。BTM 是可见性层，条目仍会加载；用户需要在设置里手动关闭。
2. **存在第二份真相**。`launchctl print` 反映运行时域，`sfltool dumpbtm` 反映 BTM 数据库，两者可能不一致（被用户关掉的条目仍在 plist 目录里）。
3. **通知会重复**。同一 Label 被修改后重新登记，会再次触发通知，这在时间线上是有用的锚点。

`sfltool dumpbtm` 输出的字段名随版本有差异，稳定可用的是「名称 / 开发者 / 类型 / 处置状态 / 路径 / 标识」这几类信息。取证时应保留原始输出而不是只留摘要，字段顺序与命名在不同 Darwin 版本上确实会变。

### SMAppService：新接口与旧 plist 的关系

macOS 13 起 Apple 提供 `SMAppService`，用代码注册后台项：`agent(plistName:)` 注册 LaunchAgent、`daemon(plistName:)` 注册 LaunchDaemon、`loginItem(identifier:)` 注册登录项、`mainApp` 指主应用自身。注册后 `status` 返回 `enabled`/`notRegistered`/`notFound`/`requiresApproval` 之一。

它与 legacy plist 的关系是「同一套 launchd 后端，两套登记入口」：

- SMAppService 注册的 agent 仍以 plist 形式落到 `Contents/Library/LaunchAgents/`，由系统代为登记，因此**不需要用户对 `~/Library/LaunchAgents` 有写权限**。
- 对分析者的实际差别：SMAppService 的 plist 藏在 app bundle 内部，目录扫描容易漏；必须把「app 内的 LaunchAgents/LaunchDaemons 目录」也纳入枚举。
- `requiresApproval` 状态意味着条目已登记但等用户在设置里批准，这是 Sequoia 之后常见的中间态。

### 时效性：当前版本窗口与失效分层

- **目录与权限模型（未变）**：四个目录、root:wheel 644、用户可写 `~/Library/LaunchAgents`，从 10.x 到 15 一路稳定。这一层不会失效。
- **legacy load/unload（已废弃但仍可用）**：10.10 起被 bootstrap/bootout 取代，`load` 仍能工作但域推断不可靠；新脚本不应依赖它。当前状态：**可用但语义模糊**。
- **BTM（2023 起引入，2024 起加强）**：macOS 13 建库，macOS 15 把新增项显式通知并集中到设置页。当前状态：**不阻止、但强可见**。这是本主题最重要的时效性结论：launchd 持久化在 Sequoia 上仍能建立，但用户有更大概率看到并关掉。
- **审批门槛（收紧中）**：Sequoia 对部分后台项要求用户批准后才生效，`requiresApproval` 状态就是证据。哪些类型必须批准随 15.x 小版本变化，**精确门槛未验证**，需按补丁版本实测。
- **失效原因归类**：①权限不符被静默拒绝（最常见，且不报错）；②会话类型不匹配（agent 在没有 GUI 会话时永不触发）；③用户经 BTM 关闭；④条目被 SIP 保护路径拦截（写入 `/System/Library` 直接失败）。按这四层排查，不要一上来就怀疑样本逻辑。

### 检测面：launchctl print、统一日志与 sfltool

三条线互补：

- **运行时**：`launchctl print gui/$(id -u)` 与 `launchctl print system`，看 `Label`、`path`、`state`、`pid`、`runs`、`last exit code`。`runs` 快速增长比 `state=running` 更能说明问题。
- **日志**：统一日志子系统 `com.apple.xpc.launchd`。重点关注三类消息：权限被拒（`Path had bad ownership/permissions`）、服务只跑了几秒就退出、以及 job 被 `bootout`。
- **登记库**：`sudo sfltool dumpbtm`，看 BTM 里有哪些条目、`disposition` 是启用还是被禁用。

## 攻击链与解题流程

### Step 1 判定系统版本与保护状态

**目的**：先确定「这个版本上哪些路径能写、哪些可见性机制存在」，避免在 Sequoia 上套用 Ventura 的结论。

**命令**：

```bash
sw_vers                       # 产品版本与构建号
uname -a                      # Darwin 内核版本，24.x=Sequoia
csrutil status                # SIP 状态
ls -ld /System/Library/LaunchDaemons /Library/LaunchDaemons ~/Library/LaunchAgents
```

**失败分支**：`csrutil status` 报 `unknown` → 可能处于恢复模式或系统被改动，改用 `nvram csr-active-config` 交叉确认；`ls -ld` 报权限不足 → 当前用户不是管理员，后面的 `/Library` 操作都做不了，先切 sudo；Darwin 版本与 `sw_vers` 不一致 → 记录两者，内核与用户态版本错配本身就是异常信号。

### Step 2 枚举现有持久化面

**目的**：建立基线。没有基线就无法判断「新增」还是「本来就有」，也无法解释 BTM 通知。

**命令**：

```bash
# 目录侧：注意 @ 表示扩展属性，e 表示 ACL
ls -leO@ ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons
# 运行时侧
launchctl print gui/$(id -u) | grep -E "^\s+(path|state|runs|Label)" | head -80
sudo launchctl print system | grep -E "Label|path" | head -80
# 登记库侧
sudo sfltool dumpbtm > /tmp/btm_before.txt; wc -l /tmp/btm_before.txt
```

**失败分支**：`sfltool dumpbtm` 无输出 → 需要 sudo，或该版本改用了别的子命令，改用 `sudo sfltool dumpbtm 2>&1` 看错误；`launchctl print` 输出过长 → 用 `launchctl list` 拿 Label 列表再逐个 `print`；`ls` 没显示扩展属性 → 该文件系统不支持或未挂载相应选项，改用 `xattr -l` 逐个查。

### Step 3 构造最小 plist 并验证加载

**目的**：用只写日志的探针验证「这台机器在这个目录上到底放不放行」，把权限问题与样本问题分开。探针不执行任何外部命令。

**命令**：

```bash
# 探针脚本：只追加一行到临时文件
printf '#!/bin/sh\ndate >> /tmp/launchd_probe.log\n' > /tmp/launchd_probe.sh
chmod +x /tmp/launchd_probe.sh
cat > /tmp/probe.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.probe.agent</string>
  <key>ProgramArguments</key><array><string>/tmp/launchd_probe.sh</string></array>
  <key>RunAtLoad</key><true/>
  <key>StandardErrorPath</key><string>/tmp/launchd_probe.err</string>
</dict></plist>
EOF
plutil -lint /tmp/probe.plist
launchctl bootstrap gui/$(id -u) /tmp/probe.plist
launchctl print gui/$(id -u)/com.probe.agent
```

**失败分支**：`bootstrap` 报 `Bootstrap failed: 5: Input/output error` → plist 语法或域不对，`plutil -lint` 先过一遍；报 `Service is already loaded` → 先 `bootout` 再 bootstrap；加载成功但日志没写入 → 脚本没有执行权限或 `ProgramArguments` 用了相对路径；`print` 里 `last exit code` 非 0 → 看 `StandardErrorPath`。

### Step 4 观察遥测与可见性

**目的**：确认「已加载」之外的三件事：是否被 BTM 登记、用户是否收到通知、日志里留下什么。这决定结论是「静默」还是「高可见」。

**命令**：

```bash
# launchd 自身日志
log show --last 10m --predicate 'subsystem == "com.apple.xpc.launchd"' --style compact
# BTM 前后对比
sudo sfltool dumpbtm > /tmp/btm_after.txt
diff /tmp/btm_before.txt /tmp/btm_after.txt
# 文件写入实时观察（另开窗口，Ctrl-C 结束）
sudo fs_usage -w -f filesys | grep -i launchagents
```

**失败分支**：`log show` 无匹配 → 谓词写错或日志被裁剪，先用 `log show --last 5m --predicate 'process == "launchd"'` 兜底；BTM 无差异 → 该条目可能未登记（例如只 bootstrap 未落标准目录），这本身是结论；`fs_usage` 需要 root 但当前无 sudo → 改用 `sudo eslogger` 或直接记录文件 mtime。

### Step 5 版本矩阵与检测固化

**目的**：把「这个版本上能否加载、是否可见、是否需批准」写成矩阵，并给出可复用的检测项。

**命令**：

```bash
# 检测基线：非 Apple 签名的 launchd 条目
for f in ~/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do
  [ -f "$f" ] || continue
  prog=$(/usr/libexec/PlistBuddy -c "Print :Program" "$f" 2>/dev/null)
  [ -z "$prog" ] && prog=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$f" 2>/dev/null)
  [ -n "$prog" ] && [ -e "$prog" ] && echo "$f -> $prog -> $(codesign -dv "$prog" 2>&1 | head -1)"
done
# 禁用位查询
launchctl print-disabled gui/$(id -u) | head -40
```

**失败分支**：`PlistBuddy` 读不到 `Program` → 用 `ProgramArguments` 数组，或 plutil 转 json 后取；`codesign` 报 `code object is not signed at all` → 记未签名，这在小脚本型持久化里很常见，不能单独作为恶意判据；`print-disabled` 输出为空 → 该域没有显式禁用条目，不代表没有禁用，去 `system` 域再看一遍。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价/检测面 |
|---|---|---|---|
| `~/Library/LaunchAgents` | 当前用户可写 | 无需 root，登录即加载 | 目录扫描必查，BTM 可见 |
| `/Library/LaunchAgents` | 有 root 写入 | 每个 GUI 用户各跑一份 | 权限检查严格，写入留痕 |
| `/Library/LaunchDaemons` | 有 root 写入 | 开机即跑，不依赖登录 | root:wheel 644 硬要求 |
| `StartInterval` 轮询 | 只需周期性动作 | 进程短暂存在，`ps` 难抓 | 日志按周期出现，可计数 |
| `KeepAlive` 常驻 | 需要持续存在 | 退出即被拉起 | `runs` 激增，10s 节流 |
| `WatchPaths` 触发 | 需要事件驱动 | 监控目录变化即跑 | 依赖被监控路径仍存在 |
| `MachServices` 注册 | 需要被其他进程调用 | 同时暴露 XPC 入口 | XPC 连接审计可查 |
| `SMAppService` 注册 | macOS 13+，有 app bundle | plist 藏 app 内，系统代登记 | 需 app 签名与结构完整 |
| Login Item 形态 | 只需用户登录时起 | 与 agent 机制不同，更早出现 | 设置页直接可见 |

`SMAppService` 与 legacy agent 的差别值得强调：前者注册的 plist 在 `App.app/Contents/Library/LaunchAgents/` 下，目录扫描只扫 `~/Library/LaunchAgents` 会整条漏掉。分析 app 型样本时，解包后必须检查这个路径。

## 工具与脚本模板

1. **launchctl**：`print`、`bootstrap`、`bootout`、`kickstart -k`、`enable`/`disable`、`print-disabled`。`print` 的单 job 输出信息量最大。
2. **plutil**：`-lint` 校验语法、`-p` 人类可读输出、`-convert xml1` 统一格式，分析前先跑 lint 能省掉一半误判。
3. **PlistBuddy**：`/usr/libexec/PlistBuddy -c "Print :KeepAlive"`，脚本里按字段取值比正则稳。
4. **sfltool**：`dumpbtm` 导出 BTM 全量条目，需要 sudo；输出字段随版本变化，保留原始文本。
5. **log**：`log show` / `log stream`，谓词用 `subsystem == "com.apple.xpc.launchd"` 最准。
6. **fs_usage**：`-w -f filesys` 实时看文件系统调用，抓 launchd 目录写入的首选。
7. **codesign**：`-dv --verbose=4` 看签名主体与 Team ID，`--verify --deep --strict` 校验完整性。
8. **spctl**：`-a -vv -t exec <path>` 看 Gatekeeper 评估结果，注意它不等于 launchd 的加载判定。
9. **xattr**：`-l` 列扩展属性，`com.apple.quarantine` 是否存在决定首次执行是否被拦。
10. **osquery**：`SELECT * FROM launchd;` 直接给 name/path/program/run_at_load/keep_alive 等字段，适合批量盘点。

最小体检脚本：只读扫描三个目录的 plist，输出调度语义与权限问题；不加载、不修改。

```python
#!/usr/bin/env python3
# launchd_triage.py —— launchd 持久化体检：只读 plist，不执行 bootstrap
import os, sys, stat, plistlib, pwd, grp

DIRS = [
    os.path.expanduser("~/Library/LaunchAgents"),
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
]
KEYS = ("Program", "ProgramArguments", "RunAtLoad", "KeepAlive",
        "StartInterval", "StartCalendarInterval", "WatchPaths",
        "MachServices", "LimitLoadToSessionType", "ThrottleInterval")

def owner(p):
    st = os.stat(p)
    try:
        u, g = pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        u, g = str(st.st_uid), str(st.st_gid)
    return f"{u}:{g}", stat.S_IMODE(st.st_mode)

def check(path, is_daemon):
    try:
        with open(path, "rb") as f:
            d = plistlib.load(f)
    except Exception as e:                     # 解析失败本身就是信号
        return {"plist": path, "error": str(e)}
    o, mode = owner(path)
    prog = d.get("Program") or (d.get("ProgramArguments") or [None])[0]
    problems = []
    if is_daemon:
        if o != "root:wheel":
            problems.append(f"owner={o} (需 root:wheel，launchd 会拒载)")
        if mode & 0o022:
            problems.append(f"mode={oct(mode)} 含 group/other 写位")
    if prog and not os.path.exists(prog):
        problems.append(f"Program 不存在: {prog}")
    if prog and any(prog.startswith(x) for x in ("/tmp", "/private/tmp")):
        problems.append("Program 位于 /tmp")
    return {
        "plist": path, "label": d.get("Label"), "owner": o, "mode": oct(mode),
        "program": prog, "keys": {k: d[k] for k in KEYS if k in d},
        "problems": problems,
    }

for base in DIRS:
    if not os.path.isdir(base):
        continue
    is_daemon = base.endswith("LaunchDaemons")
    for name in sorted(os.listdir(base)):
        if not name.endswith(".plist"):
            continue
        r = check(os.path.join(base, name), is_daemon)
        print(f"[{r.get('label') or 'NOLABEL'}] {r['plist']}")
        if "error" in r:
            print("  !! 解析失败:", r["error"])
            continue
        print(f"  owner={r['owner']} mode={r['mode']} program={r['program']}")
        for k, v in r["keys"].items():
            print(f"  {k} = {v}")
        for p in r["problems"]:
            print("  !!", p)
```

判读：`owner` 不是 `root:wheel` 说明 daemon 那条会被静默拒绝；`KeepAlive` 与短 `StartInterval` 并存说明会高频拉起；`Program` 不存在说明是残留条目（文件已删、plist 未删），这种残留恰恰证明它曾经存在过。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
|---|---|---|
| `launchctl load` 返回 0 但没加载 | 老接口域推断不可靠 | 改用 `bootstrap gui/$(id -u)`，再用 `print` 确认 |
| daemon plist 存在却从不运行 | owner/权限不符，被静默拒绝 | 日志搜 `bad ownership`；`ls -l` 对齐 `root:wheel 644` |
| 改了 plist 行为不变 | launchd 缓存了旧内容，未重新登记 | `bootout` 后 `bootstrap`，再 `print` 对比 `path` 与时间 |
| `KeepAlive` 进程狂重启但日志稀疏 | `ThrottleInterval` 默认 10s 在抑制 | `launchctl print` 看 `runs` 增量，而不是看日志条数 |
| `sfltool dumpbtm` 看不到条目 | 需要 sudo，或条目仅在运行时域 | `sudo sfltool dumpbtm`；再与 `launchctl print` 交叉 |
| `plutil -lint` 通过但不加载 | 缺 `Label`，或 `Program`/`ProgramArguments` 都没有 | 用 `PlistBuddy` 逐个字段确认，别只看 lint 结果 |
| 系统设置里关掉后仍会运行 | 只改了 BTM 展示，未 `bootout` | `launchctl print-disabled` 查禁用位，必要时 `disable` |

## 进阶方向

- **Sequoia 审批门槛的精确边界**：哪些 `ProcessType` 或扩展类型必须用户批准、`requiresApproval` 会持续多久，随 15.x 小版本变化，**未验证**，需要按补丁号构造对照。
- **SMAppService 与 legacy plist 的去重规则**：同一 Label 同时存在于 app bundle 与 `~/Library/LaunchAgents` 时谁生效，Apple 未明确文档化，**未验证**。
- **BTM 数据库的取证价值**：条目删除后数据库是否保留墓碑记录、保留多久，直接影响「曾装过什么」的取证结论，需要破坏性实验验证。

## 参考来源

- [Creating Launch Daemons and Agents (Apple 归档文档)](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) （访问于 2026-12-14）
- [SMAppService (Apple Developer Documentation)](https://developer.apple.com/documentation/servicemanagement/smappservice) （访问于 2026-12-14）
- [ServiceManagement 框架](https://developer.apple.com/documentation/servicemanagement) （访问于 2026-12-14）
- [MITRE ATT&CK T1543.001 Create or Modify System Process: Launch Agent](https://attack.mitre.org/techniques/T1543/001/) （访问于 2026-12-14）
- [MITRE ATT&CK T1543.004 Create or Modify System Process: Launch Daemon](https://attack.mitre.org/techniques/T1543/004/) （访问于 2026-12-14）
- [Apple Platform Security 指南](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-14）
- [BlockBlock 官方仓库](https://github.com/objective-see/BlockBlock) （访问于 2026-12-14）
- [osquery 官方仓库](https://github.com/osquery/osquery) （访问于 2026-12-14）
- [Santa 官方仓库](https://github.com/google/santa) （访问于 2026-12-14）
