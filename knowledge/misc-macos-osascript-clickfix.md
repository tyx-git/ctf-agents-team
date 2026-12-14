---
title: "CTF Misc - macOS osascript 与 Script Editor ClickFix"
categories: ["misc"]
topics: ["macOS ClickFix", "osascript", "Script Editor", "TCC AppleEvents", "applescript URL scheme", "剪贴板诱导"]
signals: ["终端或浏览器父进程下出现 osascript 子进程且参数含长串 base64", "applescript://com.apple.ScriptEditor.id 前缀的 URL 被打开后 Script Editor 在无前台窗口时启动", "TCC.db 出现 kTCCServiceAppleEvents 且 indirect_object_identifier 指向 System Events", "tccd 日志出现 kTCCServiceAppleEvents 的 AUTHREQ 事件", "进程树 Terminal/Safari -> osascript -> /bin/sh -> curl", "zsh_history 出现 do shell script 或 curl 管道到 bash", "Script Editor 进程无用户点击却执行 do shell script", "xattr 显示 quarantine 的 AgentName 为浏览器且时间戳与 osascript 启动接近"]
load_when: "遇到 macOS 钓鱼页剪贴板诱导、osascript 或 Script Editor 执行链样本，或需要判读 TCC 自动化授权残留时加载本文。"
---

# CTF Misc - macOS osascript 与 Script Editor ClickFix

> **适用版本**：macOS 10.14 Mojave（AppleEvents 授权提示引入）– macOS 26 Tahoe（2025-09）；2026 年大版本的编号与行为以 Apple 发布说明为准
> **最后更新**：2026-12-14
> **覆盖**：`applescript://` URL scheme 拉起 Script Editor、`osascript -e 'do shell script …'` 的载荷形态、TCC AppleEvents 授权残留与 tccd 日志判读
> **参考**：Apple 平台安全指南、AppleScript 语言指南、The Art of Mac Malware、MITRE ATT&CK T1059.002
> **边界**：与 `knowledge/web-clickfix-fake-captcha.md` 的分工：它讲浏览器侧假验证码页与 ClickFix 的社会工程结构，本文讲落到 macOS 之后的执行入口、TCC 归属与主机侧残留；与 `knowledge/misc-macos-tcc-appleevents.md` 的分工：它讲 AppleEvents 授权子系统本身，本文只讲其在 ClickFix 链里被消费的方式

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

macOS 侧的 ClickFix 与 Windows 版共用同一套社会工程外壳（「修复失败」「验证你是人类」），差别全在落地段：没有 PowerShell，取而代之的是 `osascript`、Script Editor 与 Terminal 剪贴板。判据分三线——进程树、TCC 记录、日志与 shell 历史——任两条对上即可定性。

- 进程树出现 `Terminal`/`Safari`/`Finder` → `osascript` → `/bin/sh` → `curl` 或 `bash` 的五层结构；`osascript` 的父进程若是 `launchd`（PID 1）而非终端，则更可能是持久化或 `RunAtLoad` 触发。
- `ps -Ao pid,ppid,comm,args` 中 `osascript -e` 后接超过 400 字节的单行，或 `-e` 出现多次拼装（`-e` 每段一条语句），是脚本化投递的典型形态。
- `log show --predicate 'process == "osascript"'` 有 exec 记录，但 `/var/folders/**/T/` 下找不到对应的 `.scpt` / `.applescript`，说明走的是纯 `-e` 内存链（不落盘）。
- 用户 TCC 库 `~/Library/Application Support/com.apple.TCC/TCC.db` 的 `access` 表出现 `service='kTCCServiceAppleEvents'`，且 `indirect_object_identifier` 为 `com.apple.systemevents`、`com.apple.finder` 之一。
- `log show --predicate 'process == "tccd"'` 中出现 `kTCCServiceAppleEvents` 的 AUTHREQ 系列事件，时间与 `osascript` 启动相差不超过数秒。
- `~/Library/Preferences/com.apple.LaunchServices/com.apple.LaunchServices.QuarantineEventsV2` 里存在 `applescript://` 或 `.dmg` 的打开记录，`AgentName` 字段指向浏览器。
- `com.apple.ScriptEditor2` 在 `WindowServer` 侧无前台窗口的情况下被拉起（`lsappinfo list | grep -i script`），随后出现 `osascript` 子进程。
- `xattr -l` 显示 `com.apple.quarantine`，其 `AgentName` 为 Safari/Chrome，时间戳与第一次 `osascript` exec 相差在分钟级。
- `~/.zsh_history`、`~/.bash_history` 出现 `do shell script`、`osascript -e`、`curl -fsSL … | bash` 的整行，且与题目给定的时间窗吻合。
- 统一的 shell 侧证据：`/var/log/system.log` 已不再记录这类事件（自 10.12 起统一日志），必须用 `log show`，`grep /var/log` 只会得到空结果。
- `eslogger exec`（需 root 与 EndpointSecurity 授权）可抓到 `osascript` 的 `exec` 与 `fork`，以及 `do shell script` 派生的 `/bin/sh`。
- 网络侧出现由 `curl` 发起的短连接，URL 常带 `?v=`/`?id=` 一类机器标识参数，UA 为 `curl/8.x`。

## 核心知识点

### 1. 三条执行入口与它们落盘与否

macOS 上「执行一段 AppleScript」有三条互不等价的路径，取证价值差别很大：

| 入口 | 形态 | 是否落盘 | 默认是否触发 TCC |
| --- | --- | --- | --- |
| `osascript` | `/usr/bin/osascript -e '…'` 或读 `.scpt` | `-e` 不落盘；文件模式落盘 | 只有向别的 app 发事件才触发 AppleEvents |
| Script Editor | `/System/Applications/Script Editor.app`，bundle id `com.apple.ScriptEditor2` | 未保存文档在内存，`~/Library/Autosave Information` 有残片 | 同上 |
| 宿主进程内嵌 OSA | `NSAppleScript` / `OSAScript` | 不落盘 | 同上，且受宿主 entitlement 约束 |

`osascript` 支持 `-l JavaScript` 切到 JXA（JavaScript for Automation），此时 `Application('Finder')` 这类调用会经 ObjC bridge 转成 AppleEvent，argv 特征从 `-e 'tell …'` 变成 `-e 'Application("…")'`。同一台机器上 `osascript` 的 exec 只留一条统一日志记录，argv 长度上限受 `ARG_MAX`（约 1 MB）约束，所以长载荷通常拆成 `-e` 多段或从 stdin 读入。

### 2. `do shell script` 的身份与 TCC 归属

`do shell script "…"` 由 `osascript` 进程 fork 出 `/bin/sh -c` 执行，身份是调用者的 euid，不做任何提权；环境被裁剪为 `PATH=/usr/bin:/bin:/usr/sbin:/sbin`、`cwd=/`、无 TTY，因此依赖 `$HOME` 相对路径或交互式别名的载荷会直接失败。

关键在授权归属：TCC 记录的是 **responsible process**（责任进程），不是 `osascript` 本身。从 Terminal 里跑 `osascript -e 'tell application "System Events" …'`，弹出的授权框写的是「Terminal 想要控制 System Events」，TCC.db 里的 `client` 也是 `com.apple.Terminal`。这带来两个后果：

- 终端一旦授权过某个目标 app，后续任何在该终端里启动的 `osascript` 都继承该授权，不再弹窗；
- 反过来，把 `osascript` 塞进一个没有 bundle 的 launchd 任务，TCC 只能用路径（`client_type=1`）记账，且后台会话弹不出窗口，事件直接以 `-1744` 失败。

`with administrator privileges` 是另一条线：它走 Authorization Services，由 `SecurityAgent` 呈现密码框，和 TCC 无关；用户取消返回 `-128`（`userCanceledErr`）。

### 3. `applescript://` URL scheme 的激活链

Script Editor 在 `Info.plist` 的 `CFBundleURLTypes` 里注册了 `applescript` scheme，形如 `applescript://com.apple.ScriptEditor.id.<脚本名>?action=…`。打开它时链路是：

1. 浏览器把 URL 交给 LaunchServices；
2. LaunchServices 按 scheme 找到 `com.apple.ScriptEditor2` 并拉起；
3. Script Editor 收到 `kAEGetURL`（`GURL`）事件，按 URL 里的名字新建或定位文档；
4. 文档内容仍需用户点「运行」，这一步是纯 GUI 闸门，没有自动化 API 能替用户点。

`?action=` 的取值与最终行为随版本有差异，写样本时以本机 Script Editor 实测为准，不要照抄社区里的取值。它的价值不在「自动执行」，而在**让用户看到一个已经填好的脚本窗口**——比让人手动打开终端粘贴更像「官方修复工具」。检测上要抓的是 LaunchServices 的打开记录与 Script Editor 的启动，而不是脚本内容。

### 4. AppleEvents 授权的键与粒度

TCC 对自动化授权的记账键是二元组 `(client, indirect_object_identifier)`：授权「Terminal 控制 System Events」不会顺带授权「Terminal 控制 Finder」。所以一个载荷如果先 `tell application "System Events"` 再 `tell application "Finder"`，用户可能被弹两次。

`AEDeterminePermissionToAutomateTarget(target, eventClass, eventID, askUserIfNeeded)` 是唯一不触发界面的状态查询入口：

- 返回 `noErr`：已有授权；
- 返回 `-1743`（`errAEEventNotPermitted`）：被拒绝，或客户端被 entitlement 拦下；
- 返回 `-1744`（`errAEEventWouldRequireUserConsent`）：尚未决定，`askUserIfNeeded=false` 时就是这个值；
- 返回 `-600`（`procNotFound`）：目标进程没在跑。

Hardened Runtime 的 app 想发事件，必须同时具备 `com.apple.security.automation.apple-events` entitlement 和 `NSAppleEventsUsageDescription`；缺 entitlement 时事件在客户端就被拦成 `-1743`，**连弹窗都不会出现**，这也是「为什么样本在测试机上静默失败」的最常见原因。

### 5. 残留面：从进程到数据库

一次完整的 ClickFix 落地会留下七类证据，按可靠性排序：

- **TCC.db 行**：`client`、`indirect_object_identifier`、`auth_value`、`csreq`、`last_modified`，最硬；
- **tccd 日志**：`AUTHREQ_*` 系列，能还原「谁在什么时候请求了哪个目标」；
- **统一日志中的 exec/exit**：`osascript` 与 `/bin/sh` 的启动、退出码；
- **LaunchServices 的打开记录**：`applescript://`、`.dmg`、`.pkg` 的来源与 AgentName；
- **shell 历史**：用户手动粘贴的痕迹，攻击者通常忘了清；
- **进程 argv**：只有进程还活着时可见，`ps` 与 `lsof` 都能取；
- **网络侧**：`curl` 的目标与 UA，走代理时还要看代理日志。

### 时效性：当前版本窗口与失效分层

| 分层 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | `osascript -e 'do shell script …'` 以调用者身份执行，TCC 记到 responsible process | 10.14（2018）–26（2025） |
| 仍然成立 | AppleEvents 授权按 `(client, 目标 app)` 逐对记账，跨目标不复用 | 同上 |
| 条件可用 | `applescript://` 拉起 Script Editor，前提是目标机保留 Script Editor 且未被 MDM 限制 | 15 Sequoia（2024-09）/ 26 Tahoe（2025-09） |
| 条件可用 | `do shell script … with administrator privileges` 仍弹 SecurityAgent，但必须有可用管理员凭据 | 10.7 起至今 |
| 窗口收窄 | 15 Sequoia 起后台 app 的授权提示与登录项（BTM）审计更严，纯后台会话基本弹不出框 | 2024-09 / 2025-09 |
| 已失效 | 系统自带 Python 2.7 解释器随 12.3 移除，`python -c` 载荷必须依赖 Xcode CLT | 2022-03 |
| 已失效 | macOS 10.15 及更早用 `/var/log/system.log` 对账 AppleEvents 的做法 | ≤10.15 |
| 仅历史题 | `AuthorizationExecuteWithPrivileges` 提权路径，10.7 起废弃但仍能弹框 | 10.7 起 |

## 攻击链与解题流程

下面的五步按「先取证、后复现」排列，全部命令都可只读执行；破坏性动作留在隔离测试机上做。

### Step 1：只读盘点自动化授权

**目的**：先确认「谁能控制谁」，拿到 TCC 记录再谈进程。

**命令**：

```bash
# 用户库；需要当前终端已获「完全磁盘访问权限」
DB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
sqlite3 -readonly "$DB" \
  "select client, indirect_object_identifier, auth_value, auth_reason, datetime(last_modified,'unixepoch')
     from access where service='kTCCServiceAppleEvents';"
```

**失败分支**：报 `Error: unable to open database file` 时先确认路径带空格已整体加引号；报 `Operation not permitted` 说明终端没有完全磁盘访问权限，改走 Step 4 的日志线；报 `no such table: access` 说明连到了别的库，用 `.tables` 先看结构。

### Step 2：复现 `applescript://` 激活链

**目的**：确认目标机上 scheme 是否仍有处理器，以及拉起后是否自动执行。

**命令**：

```bash
open "applescript://com.apple.ScriptEditor.id.ctf-probe"
sleep 2
lsappinfo list | grep -i -A2 'ScriptEditor'
log show --last 5m --predicate 'eventMessage CONTAINS "ScriptEditor"' --style compact
```

**失败分支**：终端打印 `LSOpenURLsWithRole() failed with error -10810`，说明没有 app 认领该 scheme（Script Editor 被移除或被配置描述文件禁用），改用 `open -a "Script Editor"` 或直接 `osascript` 走第二条链；若 Script Editor 起来了但没有文档，看 URL 里的标识名是否带非法字符。

### Step 3：区分 responsible process

**目的**：判定事件归属，决定 TCC 里该查哪个 client。

**命令**：

```bash
osascript -e 'do shell script "ps -o pid,ppid,comm -p $PPID; id -un"'
log show --last 2m --predicate 'process == "tccd" AND eventMessage CONTAINS "AppleEvents"' --info
```

**失败分支**：返回 `execution error: Not authorized to send Apple events to System Events. (-1743)` 说明已被拒绝或 entitlement 缺失，用 `tccutil reset AppleEvents com.apple.Terminal` 重置后重试并盯弹窗；返回 `-1744` 说明当前会话弹不出框（SSH、launchd），必须切到已登录的图形会话；返回 `-25211` 是辅助功能（Accessibility）没给，和自动化是两件事。

### Step 4：核验授权状态而不触发弹窗

**目的**：在不动用户界面的前提下确认某对 client/target 的状态。

**命令**：

```bash
# 先用日志流观察，再发一次真实事件
log stream --style compact --predicate 'process == "tccd"' > /tmp/tcc.log 2>&1 &
STREAM=$!
osascript -e 'tell application id "com.apple.finder" to get name of home'
sleep 1; kill $STREAM
grep -i -E 'AppleEvents|AUTHREQ' /tmp/tcc.log | head -20
```

**失败分支**：日志为空时先加 `--info --debug`，默认级别会丢掉提示类事件；若事件成功且无 AUTHREQ 记录，说明已有授权（缓存命中）；若报 `-1743` 又没有任何日志，基本可判定是 Hardened Runtime 缺 entitlement，此时换一个未签名的测试二进制复现。

### Step 5：还原完整执行链与出网证据

**目的**：把进程、日志、网络三条线拼成时间线。

**命令**：

```bash
log show --last 1h --style syslog \
  --predicate 'process == "osascript" OR process == "sh" OR process == "curl"' | tail -80
lsof -nP -iTCP -sTCP:ESTABLISHED | head -30
sqlite3 -readonly "$HOME/Library/Preferences/com.apple.LaunchServices/com.apple.LaunchServices.QuarantineEventsV2" \
  "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), LSQuarantineAgentName, LSQuarantineDataURLString from LSQuarantineEvent order by 1 desc limit 10;"
```

**失败分支**：`lsof` 返回空说明连接已关闭，改查 DNS 缓存与代理访问日志；quarantine 库报 `no such table` 是表名随版本变化（有的版本叫 `LSQuarantineEvent`，字段名一致），用 `.schema` 确认；`log show` 无记录通常是时间窗太小，放宽到 `--last 24h` 并配合 `--start`。

## 常见变体与绕过

### 变体 1：纯终端一行式

机制：页面把 `osascript -e 'do shell script "curl … | bash"'` 放进剪贴板，用户粘进 Terminal。检测：`~/.zsh_history` 与 osascript 的 exec 记录几乎同时出现。

### 变体 2：`applescript://` 直拉 Script Editor

机制：不要求用户开终端，直接把脚本窗口摆到面前。检测：LaunchServices 打开记录 + Script Editor 启动 + 无前台窗口。

### 变体 3：stdin 传载荷

机制：`osascript -` 从标准输入读脚本，argv 里看不到内容。检测：进程的 stdin 是管道或 heredoc，`lsof -p` 能看到无名 pipe。

### 变体 4：分段 `-e` 拼装

机制：把一条长脚本拆成多条 `-e`，规避命令行长度限制与简单字符串匹配。检测：`ps` 里连续多个 `-e` 参数，且单条都很短。

### 变体 5：JXA 通道

机制：`osascript -l JavaScript` 走 ObjC bridge，语法与 AppleScript 完全不同，静态特征库常漏。检测：argv 出现 `-l JavaScript` 或 `Application(`。

### 变体 6：借 `open -a` 二次落地

机制：先落一个 `.app` 或 `.scpt` 到 `~/Library/Application Support/`，再用 `open -a` 执行，链条变成 LaunchServices。检测：quarantine 传播 + `codesign -dv` 无签名。

### 变体 7：`tell application "Terminal" to do script`

机制：用 AppleEvents 让 Terminal 自己开新标签执行，规避「用户粘贴」这一步。检测：Terminal 的 AppleEvents 授权行 + 新标签的 `login` 进程。

### 变体 8：Shortcuts / Automator 中间层

机制：把动作包成 `.shortcut` 或 `.workflow`，由 `shortcuts run` 触发，执行身份是 Shortcuts 而非终端。检测：`shortcuts list` 与 `~/Library/Shortcuts` 的写入时间。

### 变体 9：伪装安装器

机制：`do shell script` 里调 `installer -pkg … -target /` 或 `hdiutil attach`，把恶意段藏进 pkg 的 postinstall。检测：`/var/log/install.log` 与 pkgutil receipt 时间线。

## 工具与脚本模板

- `osascript` — 执行 AppleScript/JXA，`-e` 单行、`-l` 选语言、`-` 读 stdin；参数以 `man osascript` 为准。
- `Script Editor` — `/System/Applications/Script Editor.app`，验证 `applescript://` 行为的唯一 GUI 参照。
- `tccutil` — `tccutil reset AppleEvents [bundle-id]` 重置自动化授权，是实验对照的关键动作。
- `sqlite3` — 以 `-readonly` 打开 TCC.db 与 quarantine 库，避免污染取证对象。
- `log` / `log stream` — 统一日志检索，`--info --debug` 才能看到提示类事件。
- `lsappinfo` — 枚举运行中的 app 及其 bundle id，定位 `com.apple.ScriptEditor2`。
- `ps` / `lsof` — argv、父子关系、打开的文件与 socket。
- `xattr` — 读 `com.apple.quarantine` 的 flags、时间戳与 AgentName。
- `codesign` — `codesign -dv --verbose=4` 看签名与 entitlements。
- `spctl` — 评估 Gatekeeper 判定，`--type execute`。
- `defaults` / `PlistBuddy` — 读 LaunchServices 与 app 的 plist，注意二进制 plist 要用 `plutil -p`。
- `eslogger` — root 下抓 exec/fork，能补上统一日志缺的 argv 细节。

只读审计脚本（输出证据，不改任何状态）：

```python
#!/usr/bin/env python3
"""tcc_ae_audit.py - 只读枚举 AppleEvents 授权与疑似 osascript 残留。"""
import os, sqlite3, subprocess, sys

def q(db, sql):
    uri = f"file:{db}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True)
        return con.execute(sql).fetchall()
    except sqlite3.Error as exc:
        print(f"[!] {db}: {exc}", file=sys.stderr)
        return []

user_db = os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db")
rows = q(user_db, "select client, indirect_object_identifier, auth_value, "
                  "datetime(last_modified,'unixepoch') from access "
                  "where service='kTCCServiceAppleEvents' order by last_modified desc")
for client, target, auth, ts in rows:
    print(f"[AE] {ts}  client={client}  target={target}  auth_value={auth}")

proc = subprocess.run(["ps", "-Ao", "pid,ppid,comm,args"], capture_output=True, text=True)
for line in proc.stdout.splitlines():
    if "osascript" in line and "tcc_ae_audit" not in line:
        print("[PROC]", line[:300])

print(f"[+] 共 {len(rows)} 条 AppleEvents 授权；进程证据见上方 [PROC] 行")
```

脚本要点：用 `mode=ro` 打开库，避免在取证机上产生 WAL 写入；没有完全磁盘访问权限时错误会打印到 stderr 而不是崩溃。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `osascript` 报 `-1743` 但系统设置里看不到任何条目 | Hardened Runtime 缺 `com.apple.security.automation.apple-events`，事件在客户端被拦 | `codesign -d --entitlements - /path/to/bin` 看有无该键 |
| TCC.db 读出来是空的 | 终端没有完全磁盘访问权限，sqlite 以只读打开仍返回空结果而不报错 | 换 `sudo` 或先给终端 FDA，再用 `select count(*)` 对照 |
| `applescript://` 打开后什么也没发生 | 该 scheme 的处理器被移除，或 URL 里的脚本名非法 | `open` 的返回码 + `lsappinfo list` 是否出现 ScriptEditor |
| 弹窗只出现一次，之后任何 app 都不再弹 | 授权按 `(client, target)` 记账，且缓存与 responsible process 绑定 | 用另一个未授权的 app 触发同一目标，观察是否重新弹窗 |
| 脚本在 SSH 里跑就失败 | 后台会话无法呈现 TCC 授权框，事件以 `-1744` 结束 | `launchctl asuser $(id -u) …` 切到图形会话后复测 |
| `do shell script` 里 `$HOME` 为空 | 执行环境被裁剪，`cwd=/` 且环境变量极少 | 脚本里 `printenv` 打全量环境对照 |
| 统一日志里完全没有 osascript | 默认日志级别过滤了 info 级事件 | 加 `--info --debug`，或改用 `log stream` |
| shell 历史里没有粘贴痕迹 | 用户用的是无历史的 shell（`zsh -f`）或历史已被清 | 用 LD/ES 日志替代，查 `eslogger exec` |

## 进阶方向

- 用 `AEDeterminePermissionToAutomateTarget` 写一个最小 CLI，测出「未决定/已拒绝/已授权」三态在日志里的差异。
- 对同一台机器做「授权后重签名」实验：改 `codesign` 签名再跑，观察 `csreq` 不匹配时 TCC 是否重新弹窗。
- 研究 responsible process 的判定算法（`responsible_pid` 的继承规则），验证经 `open`、`launchctl`、`osascript` 三条路径启动时归属差异。
- 在 EndpointSecurity 客户端里挂钩 `ES_EVENT_TYPE_NOTIFY_EXEC`，对比 `osascript` 与内嵌 OSA 的 app 在 argv 与签名上的差别。
- 复现 JXA 的 ObjC bridge 路径，确认 `Application('System Events')` 是否与 AppleScript 走同一套 TCC 记账。
- 把本文与 `knowledge/misc-macos-tcc-appleevents.md` 的探测脚本合并，做成一份「授权状态 + 日志 + 数据库」三源对账模板。

## 参考来源

- [Protecting against malware in macOS（Apple 平台安全指南）](https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web)（访问于 2026-12-14）
- [在 macOS 中防范恶意软件（中文版同一章节）](https://support.apple.com/zh-cn/guide/security/sec469d47bd8/web)（访问于 2026-12-14）
- [NSAppleEventsUsageDescription（Apple Developer）](https://developer.apple.com/documentation/bundleresources/information-property-list/nsappleeventsusagedescription)（访问于 2026-12-14）
- [com.apple.security.automation.apple-events entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.automation.apple-events)（访问于 2026-12-14）
- [MITRE ATT&CK T1059.002 Command and Scripting Interpreter: AppleScript](https://attack.mitre.org/techniques/T1059/002/)（访问于 2026-12-14）
- [The Art of Mac Malware（taomm.org）](https://taomm.org/)（访问于 2026-12-14）
- [Objective-See 博客与工具列表](https://objective-see.org/blog.html)（访问于 2026-12-14）
- [Apple 安全更新索引](https://support.apple.com/en-us/100100)（访问于 2026-12-14）
