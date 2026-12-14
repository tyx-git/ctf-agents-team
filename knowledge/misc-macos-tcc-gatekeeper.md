---
title: "CTF Misc - macOS TCC 与 Gatekeeper 绕过"
categories: ["misc"]
topics:
  - "TCC.db 路径与 auth_value 语义"
  - "kTCCServiceSystemPolicyAllFiles 授权粒度"
  - "com.apple.quarantine 四段格式"
  - "spctl 评估与公证强制窗口"
  - "csreq 与应用替换复用授权"
  - "tccd 统一日志与 ES TCC_MODIFY"
signals:
  - "`xattr -p com.apple.quarantine` 返回 `0081;...;Safari;...` 四段串"
  - "`spctl --assess --type execute -vv` 输出 `rejected` 并带 `source=` 字段"
  - "`sqlite3 TCC.db` 报 `Error: unable to open database file`"
  - "`log show` 中 tccd 出现 `TCCAccessRequest` 且带 `service=` 字段"
  - "`codesign -dv --verbose=4` 显示 `flags=0x2(adhoc)` 且无 TeamIdentifier"
  - "`csrutil status` 返回 `System Integrity Protection status: disabled`"
  - "TCC.db 中 `auth_value=2` 且 `client_type=1`（按绝对路径授权的 CLI 工具）"
  - "目标文件有 `com.apple.provenance` 但没有 `com.apple.quarantine`"
load_when: "目标 macOS 需要访问摄像头、屏幕录制、全盘文件等受 TCC 保护的资源，或要运行未公证的二进制，需要判断当前版本哪条授权路径还可用、会留下什么日志时加载"
---

# CTF Misc - macOS TCC 与 Gatekeeper 绕过

> **适用版本**：macOS 12 Monterey / 13 Ventura / 14 Sonoma / 15 Sequoia；Xcode 15–16 的 codesign 与 notarytool；TCC.db schema 以 10.15 之后为准
> **最后更新**：2026-12-13
> **覆盖**：TCC 数据库字段与保护层、服务名与授权粒度、quarantine 四段格式与 Gatekeeper 判定链、CodeDirectory 偏移与签名标志、应用替换/责任进程归因等可用面、tccd 与 EndpointSecurity 检测
> **参考**：Apple Platform Security、Apple Platform Deployment（PPPC）、notarization 官方文档、EndpointSecurity 框架文档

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

macOS 上的“授权”与“拦截”是两套东西：TCC 管隐私资源（摄像头、屏幕、全盘），Gatekeeper 管首次启动的可信性（签名、公证、quarantine）。判断顺序永远是“先看文件从哪来（quarantine），再看进程有没有授权（TCC），最后看签名能不能撑住（codesign）”。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `~/Library/Application Support/com.apple.TCC/TCC.db` 可读 | 当前进程已有完全磁盘访问（FDA），或其父进程有 | `sqlite3` 直接查 `access` 表，这是最强的授权证据 |
| `sqlite3 TCC.db` 报 `unable to open database file` | TCC.db 被自己保护：无 FDA 时 root 也打不开 | 不要反复重试，改从 tccd 日志与 API 侧判授权 |
| `/Library/Application Support/com.apple.TCC/TCC.db` | 系统级授权库，受 SIP 保护 | `ls -lO` 看 `restricted` 标志，写操作必然失败 |
| `xattr -p com.apple.quarantine <file>` 有值 | 文件来自“隔离感知”的下载器，首次启动会走 Gatekeeper | 看第二段时间戳与第三段下载者 bundle id |
| 文件无 quarantine 但有 `com.apple.provenance` | 由非隔离感知的进程写入（curl、脚本、解包），Gatekeeper 不会评估 | 这是最常见的“绕过”形态，转而看进程来源与签名 |
| `spctl --assess --type execute -vv <app>` 返回 `rejected` | 签名/公证不满足当前策略，双击会被拦 | 看 `source=` 与 `origin=` 判断缺的是公证还是签名 |
| `spctl --status` 返回 `assessments disabled` | Gatekeeper 被整体关闭（`spctl --master-disable`） | 少见但强信号，`csrutil status` 一起看 |
| `csrutil status` 为 `disabled` | SIP 关闭，`/System` 与受保护路径可写 | 此时 TCC.db 直接改写重新变得可能，但仍需 FDA 之外的条件 |
| `codesign -dv --verbose=4` 显示 `flags=0x2(adhoc)` | 临时签名，无 Team ID，无法公证 | 该二进制只能在没有 quarantine 的前提下运行 |
| `log show` 中 tccd 出现 `AUTHREQ_ATTRIBUTION` | 授权判定被归因到某个责任进程 | 记录 `responsible=` 字段，这是“子进程继承父进程授权”的关键 |
| `launchctl print gui/$UID` 出现陌生 `LimitLoadToSessionType` 项 | 用户级 LaunchAgent 常驻 | 结合 `sfltool dumpbtm` 与 FSEvents 看落地时间 |
| TCC.db 中 `client_type=1` | 授权对象是绝对路径而非 bundle id | 该路径被替换后授权可能被继承，是应用替换面的入口 |

## 核心知识点

### TCC 数据库：位置、保护层与字段语义

TCC 有两份库：用户级 `~/Library/Application Support/com.apple.TCC/TCC.db`，系统级 `/Library/Application Support/com.apple.TCC/TCC.db`。前者受“TCC 保护自己”的机制约束——**没有 FDA 的进程（包括 root）打开它会被拒绝**，报错是 `Error: unable to open database file` 而不是权限拒绝，这是最容易误判的一点；后者在 SIP 保护的 `/Library` 下，写操作直接被内核拦。

核心表是 `access`，关键列为：

| 列 | 含义 | 判读要点 |
| --- | --- | --- |
| `service` | 受保护服务名，如 `kTCCServiceScreenCapture` | 与 `kTCCService*` 常量逐字对应 |
| `client` | 被授权对象：bundle id 或绝对路径 | 与 `client_type` 配对解释 |
| `client_type` | 0=bundle id，1=绝对路径 | 1 表示按路径授权，替换二进制可能继承 |
| `auth_value` | 0=拒绝，2=允许，3=受限（13+ 的照片等） | 3 不是“允许全部”，按服务解释 |
| `auth_reason` | 授权来源（用户点击/系统策略/MDM） | 取值随版本变化，读 `.schema` 与实机核对，不要硬编码 |
| `csreq` | 代码要求（Code Requirement）二进制 blob | 非空表示 TCC 会校验签名，替换二进制会失效 |
| `indirect_object_identifier` | 间接对象，如 AppleEvents 的目标 app | 缺它时授权不生效，是常见的“授权了还是不行” |
| `last_modified` | Unix 秒级时间戳 | 与统一日志里的授权时间对得上才算自洽 |

字段语义决定了三条结论：其一，授权的最小单位是 `(service, client, indirect_object)` 三元组；其二，`csreq` 非空时 TCC 会在每次使用时校验签名，替换二进制即失效；其三，`auth_value=2` + `csreq` 为空 + `client_type=1` 的组合，才是“替换即可复用”的窗口。

### 服务名与授权粒度

TCC 的服务名是字符串常量，写脚本时要逐字匹配，写错一个字母就是“授权了但没生效”。常用的一组：

| 服务名 | 覆盖的能力 | 备注 |
| --- | --- | --- |
| `kTCCServiceSystemPolicyAllFiles` | 完全磁盘访问（FDA） | 没有公开的 preflight API，只能靠实际读取受保护路径验证 |
| `kTCCServiceSystemPolicyDesktopFolder` | 桌面目录 | 与 FDA 是独立授权，有 FDA 不代表有它 |
| `kTCCServiceSystemPolicyDocumentsFolder` | 文稿目录 | 同上，按目录粒度 |
| `kTCCServiceSystemPolicyDownloadsFolder` | 下载目录 | 首次访问即弹窗 |
| `kTCCServiceSystemPolicyRemovableVolumes` | 外置卷 | U 盘/移动盘 |
| `kTCCServiceSystemPolicyNetworkVolumes` | 网络卷 | SMB/NFS 挂载点 |
| `kTCCServiceScreenCapture` | 屏幕录制 | 10.15 起从“辅助功能”独立出来 |
| `kTCCServiceAccessibility` | 辅助功能（控制其他 app） | 与 `PostEvent` 常一起出现 |
| `kTCCServiceAppleEvents` | 自动化控制其他 app | 必须有 `indirect_object_identifier` |
| `kTCCServiceCamera` / `kTCCServiceMicrophone` | 摄像头/麦克风 | 首次调用即弹窗 |
| `kTCCServiceSystemPolicyAppBundles` | 修改/删除其他 app | 13+ 更严格 |
| `kTCCServiceSystemPolicyAppData` | 其他 app 的容器数据 | 13+ 引入，常被忽略 |
| `kTCCServiceEndpointSecurityClient` | 安装 ES 客户端 | 与 EDR 部署相关，见另一篇 |

粒度上有一个反直觉点：授权绑定的是**发起请求的责任进程（responsible process）**，不是调用 API 的那个进程。Terminal 获得 FDA 后，从中启动的 `python3`、`bash`、编译出来的二进制都继承该授权，tccd 日志里会记 `AUTHREQ_ATTRIBUTION` 并把 responsible 指向 Terminal。这解释了为什么“在终端里能读 TCC.db，写个 app 双击就不能”。

### Gatekeeper 判定链与 quarantine 格式

Gatekeeper 不是常驻拦截器，它只在**带 quarantine 标志的文件首次启动**时被触发：下载器（Safari、Chrome、Mail、AirDrop）写入 `com.apple.quarantine` 扩展属性 → 用户双击 → LaunchServices 询问 `syspolicyd` → `syspolicyd` 检查签名与公证票据 → `amfid` 校验 cdhash → 不通过则弹“无法打开，因为无法验证开发者”。

quarantine 的值是分号分隔的四段：`<flags>;<hex 时间戳>;<下载者 bundle id>;<UUID>`，例如 `0081;5f2b1c9e;Safari;6F1D...`。首段是位图，浏览器下载常见 `0081`，不同下载器取值不同，**位定义没有完整公开文档，不要只凭首段判断来源**；第二段是 Unix 时间戳的十六进制，可反推下载时间；第三段是写入者；第四段用于追踪同一次下载的多个文件。

关键结论：**没有 quarantine 就没有 Gatekeeper**。`curl`、`python3 -c urllib`、`scp`、`tar` 解包都不会写这个属性，因此“下载后直接执行”在本地完全不触发公证检查。`xattr -d com.apple.quarantine <path>` 只是把已有标志去掉，等价于宣布“这个文件是我自己造的”，对本地已落地文件有效，对“文件从哪来”的取证毫无帮助。

macOS 15 Sequoia 起，Finder 的“右键→打开”快捷豁免被移除，用户必须到“系统设置 → 隐私与安全性 → 仍要打开”里手动放行（以 15.x 实机为准）。这提高了社工成本，但没有改变“无 quarantine 不评估”的机制。

### 签名、公证与 CodeDirectory 里的运行时标志

`codesign -dv --verbose=4` 的输出里，`flags=` 是 CodeDirectory 的 flags 字段，`TeamIdentifier` 来自证书主题，`Runtime Version` 表示 hardened runtime 的最低版本。CodeDirectory 是签名 blob 的核心，磁盘上是 big-endian，头部 44 字节的布局（用于手工解析或写检测规则）：

| 偏移 | 字段 | 宽度 | 说明 |
| --- | --- | --- | --- |
| 0 | `magic` | 4 | 固定 `0xfade0c02`，用于在二进制里定位 |
| 4 | `length` | 4 | 整个 blob 长度 |
| 8 | `version` | 4 | 0x20400 表示带 Team ID 的格式 |
| 12 | `flags` | 4 | `0x2`=adhoc，`0x10000`=runtime（hardened） |
| 16 | `hashOffset` | 4 | 到 code slot 哈希的偏移 |
| 20 | `identOffset` | 4 | 到签名标识字符串的偏移 |
| 24 / 28 | `nSpecialSlots` / `nCodeSlots` | 4 / 4 | 特殊槽与代码槽数量 |
| 32 | `codeLimit` | 4 | 被签名的代码页字节数 |
| 36 / 37 / 38 / 39 | `hashSize` / `hashType` / `platform` / `pageSize` | 1×4 | 哈希算法与页大小（pageSize 是 2 的幂） |

公证（notarization）是另一层：`notarytool submit --wait` 把包送 Apple 扫描，通过后票据可以 `stapler staple` 钉在 app 上，离线也能校验。强制窗口是 2019 年起对 Developer ID 分发软件默认要求公证，10.15 Catalina 起未公证的下载应用被 Gatekeeper 拦。**公证要求 hardened runtime**，所以 `codesign --options runtime` 是前置条件；反过来，adhoc 签名（`codesign -s -`）永远拿不到公证，只能靠“无 quarantine”活下来。

`--deep` 是个陷阱：它递归签名嵌套代码，但 Apple 文档明确不建议用它做分发签名（会掩盖嵌套组件签名错误），在检测上反而留下“外层签名与内层不一致”的破绽。

### 授权面的可用性盘点

| 手法 | 前置条件 | 版本窗口 | 当前状态 | 检测证据 |
| --- | --- | --- | --- | --- |
| 直接写 `~/.../TCC.db` | 进程已有 FDA，或 SIP 关闭 | 10.13 及更早无需 FDA；10.14 起受保护 | 已失效（对无 FDA 者） | tccd 无 `TCCAccessRequest` 但库里多出记录；ES `NOTIFY_TCC_MODIFY` |
| 直接写 `/Library/.../TCC.db` | SIP 关闭 + root | 10.13 及更早 | 已失效（SIP 开启时内核拒绝） | `csrutil status`、`ls -lO` 的 `restricted` |
| 替换已授权 app 内的二进制 | 目标 app 可写、`csreq` 为空或校验宽松 | 全版本，取决于 `csreq` | 条件可用 | 同一 `client` 的 cdhash 变化但无新授权事件 |
| 责任进程归因（从已授权 Terminal 派生） | 能向已授权进程投递执行 | 全版本 | 条件可用（最实用） | tccd 日志 `AUTHREQ_ATTRIBUTION` 的 `responsible=` |
| AppleEvents 自动化 | 目标 app 的 `indirect_object_identifier` 已授权 | 全版本 | 始终需要用户点击 | `kTCCServiceAppleEvents` 的授权记录 |
| 辅助功能 API（`AXIsProcessTrusted`） | 用户手动勾选“辅助功能” | 全版本 | 始终需要用户操作 | `kTCCServiceAccessibility` 记录 + TCC 弹窗截图 |
| MDM PPPC 描述文件 | 设备受管、能安装配置描述文件 | 10.15+ | 合法管理面，非漏洞 | `profiles show -type configuration` 可见 PayloadType |
| 用户社工点击允许（ClickFix 类） | 能诱导用户操作 | 全版本 | 始终可用 | tccd 日志中的用户授权事件与时间 |

这张表的用法是排除法：先看有没有 FDA（能读 TCC.db 就是有），再看目标 app 的 `csreq` 是否为空（能否替换），最后才考虑需要用户交互的路径。把“需要点击”的方案当成首选，通常说明前面的判断没做。

### 检测面：tccd 日志、ES 事件与 syspolicy

统一日志是 TCC 的主要取证面。`log show --last 1h --predicate 'process == "tccd"'` 能看到 `TCCAccessRequest`（谁在请求什么服务）、`AUTHREQ_ATTRIBUTION`（归因到哪个责任进程）、以及授权结果。字段是结构化的，按 `service=`、`client=`、`responsible=` 过滤比全文搜关键字可靠。

EndpointSecurity 提供 `ES_EVENT_TYPE_NOTIFY_TCC_MODIFY`（10.15+），在 TCC 数据库被修改后触发，`es_event_tcc_modify_t` 里带服务名与授权结果；它是**通知型**事件，只能记录不能阻止。ES 客户端还需要 `com.apple.developer.endpoint-security.client` entitlement 与 TCC 批准，这本身就是一条“谁在监控我”的线索（见 EndpointSecurity 一篇）。

Gatekeeper 侧的日志在 `syspolicyd` 与 `launchservicesd`：`log show --predicate 'process == "syspolicyd"'` 能看到评估请求与被拒原因；`spctl --assess -vv` 的输出是同一判定的同步版本，适合写进报告当证据。文件层面则看 `ls -l@` 与 `xattr -l`，`com.apple.quarantine` 的有无、`com.apple.provenance` 的有无，构成“这个文件是怎么来的”的最小证据链。

还有两个弱信号值得记：SIP 状态变化会写进 `system.log`（`csrutil` 操作需要重启进恢复模式，但 `nvram` 里的 `csr-active-config` 可查）；`spctl --master-disable` 会把评估状态改成 disabled，`spctl --status` 立刻可见。两者都不隐蔽，但常被忽略。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/机制层（quarantine 判定链、TCC 授权三元组这类机制是否还成立）｜L2 实现/库层（TCC.db 的 access 表 schema、codesign 的 CodeDirectory flags、notarytool 的接口）｜L3 工具/环境层（macOS 14 Sonoma 与 15 Sequoia 的默认策略、SIP、FDA 默认拒绝）｜L4 题型/出题层（CTF 还考不考"改库拿权限"）；机制层几乎不动，掉得最快的是工具与默认策略。
- **L1｜无 quarantine 就不评估**：仍然成立。Gatekeeper 只在带 com.apple.quarantine 的文件首次启动时被 LaunchServices 拉起，curl、scp、python3 写出的文件不带该属性，因此根本不进评估路径；macOS 15 Sequoia（2024-09）移除右键打开的快捷豁免只提高了社工成本，没有改变这条机制。
- **L2｜TCC.db 的 access 表 schema**：窗口收窄。auth_value 的 3（受限）是 13 起才有的语义，auth_reason 取值随版本变动，硬编码枚举值必错；12 到 15 的正确做法是先 sqlite3 跑 .schema access 再按列名取值，15 上还出现过新增列，跨版本脚本必须容错。
- **L2｜csreq 与指定要求**：仍然成立。csreq 非空的授权在每次使用时都校验签名，替换二进制即失效，判据仍是 codesign -d -r- 看 designated requirement 是否只有 identifier 加 anchor apple generic；这条从 10.15 到 15 没变。
- **L3｜完全磁盘访问（FDA）读 TCC.db**：仍然成立。10.14 起 TCC 自保护，没有 FDA 的进程（含 root）打开用户库会报 unable to open database file 而不是权限拒绝，14/15 上依旧如此；能读库本身就是 FDA 已生效的最省事判据。
- **L2｜codesign --deep**：已失效（作为分发手段）。Apple 文档明确不建议用 --deep 做嵌套签名，Xcode 15/16 的 notarytool 会因内层签名不一致直接拒；检测侧反而能靠"外层过了、codesign --verify --deep --strict 不过"抓出破绽，交付前必须逐层签。
- **L2｜notarytool**：仍然成立。2023-11 起 altool 不再支持公证上传，Xcode 15/16 时代唯一入口是 xcrun notarytool submit --wait 加 stapler；老 writeup 里的 altool 命令已是仅历史题写法，照抄只会拿到 "altool is no longer supported"。
- **L3｜SIP 关闭后改系统 TCC.db**：已失效。SIP 开启时内核对 /Library 下的系统库直接拒绝写入，11.0 起的签名密封卷（SSV）让改系统卷更不可行；只有在恢复模式 csrutil disable 的实机上才谈得上，而这会留下 csr-active-config 的 nvram 痕迹。
- **L3｜责任进程归因**：条件可用。授权绑定的是 responsible process 而非调用 API 的进程，从已授权的 Terminal 派生仍是最实用的一条；但 14/15 对 LaunchAgent 与 SSH 会话的归因更严，tccd 日志里 responsible= 指向谁必须实测，不能照抄旧结论。
- **L3｜spctl 与 --master-disable**：条件可用。spctl --assess --type execute -vv 仍能给出同步评估结论用于报告，但只对 .app 目录有意义；--master-disable 关闭全局评估仍生效且立刻能从 spctl --status 看到，属于"能用但最响"的路径。
- **L4｜题型重心**：仍然成立但明显迁移。2023 年后 TCC 题更多给"tccd 日志 + 授权数据库片段"让你做归因与时间线还原，纯"改库提权"已基本绝迹，答题先交 responsible 归因再谈利用。
- **验证**：sqlite3 "$HOME/Library/Application Support/com.apple.TCC/TCC.db" '.schema access' 确认列名与 auth_value 语义，xattr -p com.apple.quarantine 与 spctl --assess --type execute -vv 对照文件是否真的进过评估，最后 log show --last 10m --predicate 'process == "tccd"' 看 responsible= 指向哪个进程。

## 攻击链与解题流程

### Step 1 指纹与保护面确认

**目的**：在动手前确定 SIP、Gatekeeper、TCC 三层的当前状态，避免把“策略拦截”误判成“技术不可行”。

**命令**：

```bash
sw_vers; uname -m
csrutil status
spctl --status
ls -lO "/Library/Application Support/com.apple.TCC/" 2>&1
xattr -l /Applications/Safari.app 2>&1 | head
ls -l@ ~/Downloads 2>/dev/null | head
```

**失败分支**：`csrutil: command not found` 说明在恢复模式外但 PATH 异常，用 `/usr/bin/csrutil status` 绝对路径；`ls -lO` 报 `Operation not permitted` 说明当前 shell 无 FDA，先去“系统设置 → 隐私与安全性 → 完全磁盘访问”里确认是谁被授权；`xattr` 无输出说明该 app 没有扩展属性，属正常，不代表 Gatekeeper 关闭。

### Step 2 判断授权现状（不能读库时用日志与 API）

**目的**：在拿不到 TCC.db 的情况下，用可观测信号推断某个服务是否已授权。

**命令**：

```bash
# 触发一次无害的屏幕捕获请求，观察 tccd 日志（不会真的截屏）
log stream --style compact --predicate 'process == "tccd"' &
LOGPID=$!
screencapture -x /tmp/tcc_probe.png 2>&1 | head -3
sleep 2; kill $LOGPID
ls -l /tmp/tcc_probe.png 2>/dev/null || echo 'no file: 未授权或已被拦'
# 用公开 API 做 preflight（需自行编译，示例为 ObjC 调用名）
# CGPreflightScreenCaptureAccess() -> bool；CGRequestScreenCaptureAccess() -> 触发弹窗
```

**失败分支**：`log stream` 报 `log: Invalid predicate` 多为引号被 shell 吃掉，改用单引号包裹整个 predicate 并转义内部双引号；`screencapture` 返回 0 但文件不存在，通常是写到受保护目录而非授权问题；`CGPreflightScreenCaptureAccess` 恒返回 false 但系统设置里显示已勾选，说明归因到了另一个责任进程（父进程不同），换由 GUI app 触发再测。

### Step 3 选择授权路径并计算代价

**目的**：把“要什么权限”映射到“哪条路径可行”，并明确每条路径留下的证据。

**命令**：

```bash
# 1) 目标 app 的指定要求（决定能否用替换复用授权）
codesign -d -r- /Applications/SomeApp.app 2>&1
codesign -dv --verbose=4 /Applications/SomeApp.app 2>&1 | grep -E 'Identifier|TeamIdentifier|flags'
# 2) 查是否受 MDM 管理（存在 PPPC 就不必社工）
profiles status -type enrollment 2>/dev/null; profiles show -type configuration 2>/dev/null | head -30
# 3) 查现有 LaunchAgents 与登录项（持久化面）
ls -l ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null
sfltool dumpbtm 2>/dev/null | head -30
```

**失败分支**：`codesign -d -r-` 输出 `designated => identifier "..." and anchor apple generic` 这类强要求，说明替换二进制一定失效，改走社工或 MDM；`profiles` 报 `There are no configuration profiles installed` 说明非受管设备，PPPC 路线不通；`sfltool` 在 12 以下不可用，改用 `launchctl list` 与目录枚举。

### Step 4 最小验证：让一次真实访问成功并被记录

**目的**：用最小动作确认“授权已生效”，同时抓住检测侧会看到的那条日志。

**命令**：

```bash
# 以受 TCC 保护的真实资源做一次读写，验证 FDA（读 TCC.db 是最小判据）
sqlite3 "$HOME/Library/Application Support/com.apple.TCC/TCC.db" \
  "select service,client,auth_value from access limit 10;" 2>&1 | head
# 若成功，再验证 quarantine 与 Gatekeeper 的实际判定
xattr -w com.apple.quarantine "0081;$(printf '%x' $(date +%s));com.example.test;0000-0000" /tmp/probe.bin
spctl --assess --type execute -vv /tmp/probe.bin 2>&1 | head -5
# 清理探针
xattr -d com.apple.quarantine /tmp/probe.bin 2>/dev/null; rm -f /tmp/probe.bin
```

**失败分支**：`sqlite3` 仍报 `unable to open database file`，说明 FDA 未生效或归因错了进程，改用 GUI app 包裹再试；`spctl` 对普通文件返回 `rejected`（`the code is valid but does not seem to be an app`）属预期，要测 app 请用 `.app` 目录；`xattr -w` 报 `Operation not supported` 说明目标在 FAT/exFAT 卷上，换 APFS 路径。

### Step 5 检测对齐与收尾

**目的**：把攻击面转成检测面，交付可复现的日志查询与清理清单，而不是只留一个“能跑”的脚本。

**命令**：

```bash
# 1) 授权变更审计
log show --last 30m --style compact --predicate 'process == "tccd"' 2>/dev/null \
  | grep -E 'TCCAccessRequest|AUTHREQ_ATTRIBUTION|TCCAccessChanged' | tail -20
# 2) Gatekeeper 判定审计
log show --last 30m --style compact --predicate 'process == "syspolicyd"' 2>/dev/null | tail -20
# 3) 落地物清点
xattr -lr ~/Downloads 2>/dev/null | grep -c quarantine
ls -l ~/Library/LaunchAgents 2>/dev/null
# 4) 清掉自己的探针与临时授权
tccutil reset ScreenCapture com.example.test 2>/dev/null
rm -f /tmp/tcc_probe.png
```

**失败分支**：`log show` 报 `log: failed to open stream` 通常是权限或日志已被轮转，改用 `--last 5m` 缩小窗口；`tccutil reset` 报 `No such bundle identifier` 说明 bundle id 写错，这不影响其他清理；`xattr -lr` 在大目录上很慢，限定到具体子目录再跑。

## 常见变体与绕过

1. **无 quarantine 落地（curl/脚本写出）** → 适用条件：本地 shell 可执行；差异：完全不触发 Gatekeeper，`spctl --assess` 只在你手动调用时才评估，检测面从“下载者”转到“谁写入了这个文件”。
2. **`xattr -d com.apple.quarantine` 去标志** → 适用条件：文件已在本地；差异：只对当前文件生效，`ls -l@` 会显示属性被移除过（若 agent 记录 FSEvents/xattr 变更），对“来源”没有帮助。
3. **责任进程归因（从已授权 Terminal 派生）** → 适用条件：能向已授权进程投递命令；差异：不需要任何新授权，tccd 把请求算在 Terminal 头上，日志里 `responsible=` 指向父进程，是最难拦的一条。
4. **替换已授权 app 的二进制** → 适用条件：目标 app 可写且 `csreq` 为空；差异：授权记录不变、cdhash 变了，TCC 不重新弹窗，检测要看“同一 client 的哈希变化”。
5. **借用 `indirect_object_identifier` 缺失的 AppleEvents 授权** → 适用条件：目标 app 已有 AppleEvents 授权但未绑定对象；差异：脚本可以控制授权范围外的 app，日志里出现“同一 service、不同 indirect object”的组合。
6. **MDM PPPC 下发** → 适用条件：设备受管；差异：完全合法、无弹窗、`profiles show` 可见，属于“管理面绕过”而非漏洞，评估时要先确认是否受管。
7. **降级到旧版本系统或恢复旧 TCC.db** → 适用条件：有 Time Machine 快照或安装介质；差异：SIP 会拦系统库替换，用户库可能被 tccd 内存缓存覆盖，且在 `last_modified` 上留下时间倒流。
8. **用 `open` 启动而非直接执行** → 适用条件：需要通过 LaunchServices；差异：`open` 会把 quarantine 判定完整走一遍，比直接 exec 更容易被拦，方向正好相反，常用于验证“是否真的被 Gatekeeper 管”。
9. **把 payload 藏进已公证 app 的资源包并由其加载** → 适用条件：该 app 无库验证（`disable-library-validation`）或加载的是脚本/插件；差异：外层签名有效，内层代码未签名，检测要靠 `AUTH_MMAP`/`NOTIFY_MMAP` 与 `cs_invalidated`。
10. **用 `osascript` 借用户之手点允许** → 适用条件：能显示对话框；差异：授权是真的、记录是干净的，唯一异常是弹窗时机与来源 app 不匹配，属社工面而非技术绕过。
11. **关闭 SIP 后直接改系统库** → 适用条件：可进恢复模式并 `csrutil disable`；差异：`csr-active-config` 与 `system.log` 留痕，且重启后 `nvram` 可查，是“最响”的一条路。
12. **用 `tccutil reset` 制造“重新授权”窗口** → 适用条件：能执行 `tccutil`；差异：重置本身不弹窗，但下一次访问会弹，等于把“已有授权”换成“需要用户点”，通常不利于攻击方。

## 工具与脚本模板

1. **sqlite3**：`sqlite3 TCC.db '.schema access'` 与 `select service,client,auth_value from access`，读库即证明 FDA 存在。
2. **xattr**：`-p` 读、`-w` 写、`-d` 删、`-l` 列、`-r` 递归，quarantine 与 provenance 都靠它。
3. **spctl**：`--assess --type execute -vv` 做单次评估，`--status` 看总开关，`--master-disable` 是危险操作（会留痕）。
4. **codesign**：`-dv --verbose=4` 看签名与 flags、`-d -r-` 看指定要求、`--options runtime` 加 hardened runtime。
5. **csrutil**：`status` 查 SIP；`disable`/`enable` 需恢复模式，属于高噪声操作。
6. **tccutil**：`reset <service> <bundle>`、`reset All`，用于清理测试残留授权。
7. **log**：`show --predicate` 与 `stream --predicate`，按 `process == "tccd"`、`subsystem == "com.apple.TCC"` 过滤。
8. **sfltool**：`dumpbtm` 导出后台任务管理数据库（登录项），13+ 上比翻目录更全。
9. **profiles**：`status -type enrollment`、`show -type configuration`，判定设备是否受管、有无 PPPC。
10. **launchctl**：`print gui/$UID`、`list`、`bootstrap/bootout`，看用户级常驻项与日志。
11. **otool / vtool**：`otool -l` 看 `LC_CODE_SIGNATURE` 与 `LC_LOAD_DYLIB`，定位签名 blob 在文件中的偏移。
12. **fs_usage / opensnoop**：`fs_usage -w -f filesys` 观察受保护路径的打开行为，验证 FDA 是否真的生效。
13. **notarytool**：`xcrun notarytool submit --wait`、`stapler staple/validate`，判断“能否走合法公证”而不是绕过。

可复制的盘点脚本（Python 3，调用系统自带命令，不写 TCC.db；输出三段：quarantine 判定、Gatekeeper 评估、TCC 可读性）：

```python
#!/usr/bin/env python3
# tcc_triage.py —— macOS 授权与隔离属性盘点（只读，不修改系统状态）
# 输入: argv[1:] 为待检查路径，缺省检查 ~/Downloads 与 /Applications/Safari.app
# 输出: 每个路径一行结论；另附 SIP/Gatekeeper 总状态
# 依赖: macOS 自带 /usr/bin/xattr、/usr/sbin/spctl、/usr/bin/csrutil
import os, subprocess, sys, plistlib

def run(*args):
    """统一封装：返回 (rc, stdout+stderr)，不抛异常，便于把失败当结论"""
    p = subprocess.run(args, capture_output=True, text=True, timeout=20)
    return p.returncode, (p.stdout + p.stderr).strip()

def sip_state() -> str:
    rc, out = run("/usr/bin/csrutil", "status")
    return out.splitlines()[0] if out else f"unknown(rc={rc})"

def gk_state() -> str:
    rc, out = run("/usr/sbin/spctl", "--status")
    return out.splitlines()[0] if out else f"unknown(rc={rc})"

def quarantine(path: str) -> str:
    rc, out = run("/usr/bin/xattr", "-p", "com.apple.quarantine", path)
    if rc != 0:
        # 无属性时 xattr 报 "No such xattr"，这正是“不走 Gatekeeper”的信号
        prov = run("/usr/bin/xattr", "-p", "com.apple.provenance", path)[0]
        return "none" + ("+provenance" if prov == 0 else "")
    parts = out.split(";")
    if len(parts) >= 4:
        try:
            when = int(parts[1], 16)          # 第二段是十六进制 Unix 时间戳
            return f"flags={parts[0]} ts={when} agent={parts[2]} uuid={parts[3][:8]}"
        except ValueError:
            return f"flags={parts[0]} ts=unparsed agent={parts[2]}"
    return out

def assess(path: str) -> str:
    if not path.endswith(".app") and not os.path.isdir(path):
        return "skip(not an app bundle)"
    rc, out = run("/usr/sbin/spctl", "--assess", "--type", "execute", "-vv", path)
    for line in out.splitlines():
        if "source=" in line or "origin=" in line or "rejected" in line:
            return line.strip()
    return out.splitlines()[0] if out else f"rc={rc}"

def tcc_readable() -> str:
    """能读到用户 TCC.db 就等于进程已有 FDA；这是最省事的判据"""
    db = os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db")
    if not os.path.exists(db):
        return "db-missing"
    try:
        with open(db, "rb") as fh:
            fh.read(16)
        return "readable(FDA granted)"
    except PermissionError:
        return "denied(no FDA)"

def main() -> int:
    targets = sys.argv[1:] or [os.path.expanduser("~/Downloads"),
                               "/Applications/Safari.app"]
    print(f"SIP        : {sip_state()}")
    print(f"Gatekeeper : {gk_state()}")
    print(f"TCC.db     : {tcc_readable()}")
    for t in targets:
        print(f"\n{t}")
        print(f"  quarantine : {quarantine(t)}")
        print(f"  assess     : {assess(t)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

输出解读：`quarantine: none` 说明该文件从未被隔离感知的下载器写入，Gatekeeper 不会评估；`assess` 出现 `rejected` 说明策略层面不通过；`TCC.db: readable(FDA granted)` 说明当前 shell 的责任进程已获 FDA，后续所有由它派生的操作都继承该授权。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 用 root 直接读 TCC.db 以为能过 | `Error: unable to open database file` | `sudo -i` 后仍失败即证明是 TCC 保护而非 Unix 权限；只有 FDA 能解 |
| 把 `xattr -d` 当成“绕过 Gatekeeper”的完整方案 | 本地能跑，换台机器/重新下载又不行 | 在另一台机器用 `curl` 重新下载后直接 `open`，观察是否弹窗 |
| 以为有 FDA 就有屏幕录制权限 | `screencapture` 无输出但无报错 | 分别查 `kTCCServiceSystemPolicyAllFiles` 与 `kTCCServiceScreenCapture` 两条记录 |
| 授权后子进程仍被拒 | 弹窗对象与预期不符 | `log show --predicate 'process == "tccd"'` 看 `responsible=`，确认归因进程 |
| 替换二进制后授权失效 | 同一路径的 app 突然要求重新授权 | `codesign -d -r-` 看指定要求；`csreq` 非空即会校验签名 |
| 认为 `codesign --deep` 能救回嵌套签名 | 外层通过、内层 `codesign --verify --deep --strict` 失败 | `codesign --verify --deep --strict --verbose=4 <app>` 逐层看 |
| 在 FAT/exFAT 卷上测 quarantine | `xattr -w` 报 `Operation not supported` | `diskutil info <vol> \| grep 'File System Personality'` 确认 APFS |
| `spctl --assess` 对普通可执行文件报 rejected | 误判为“被拦” | 该命令只对 app bundle 有意义，用 `.app` 目录重测 |
| 以为 `spctl --master-disable` 只影响下载软件 | 全局评估关闭，后续所有评估都过 | `spctl --status` 立刻可见，且 `system.log` 有记录 |
| 关 SIP 后仍改不动系统 TCC.db | 内核仍拒绝写入或写入无效 | `ls -lO` 看 `restricted` 标志，`csrutil status` 与重启后的 `nvram csr-active-config` 对照 |

## 进阶方向

1. **TCC 归因模型**：读 Apple 平台安全指南中“责任进程”相关章节，并用 `AUTHREQ_ATTRIBUTION` 日志做实验，搞清 GUI app、LaunchAgent、SSH 会话三种父进程的归因差异。
2. **CodeDirectory 与 csreq**：用 `otool -l` 定位 `LC_CODE_SIGNATURE` 偏移，按本文的 44 字节头部手工解析 flags 与 Team ID，再与 `codesign -d -r-` 的指定要求对照，理解“为什么替换二进制有时有效”。
3. **PPPC 描述文件**：读 Apple Platform Deployment 的隐私偏好策略负载（`com.apple.TCC.configuration-profile-policy`），理解 `IdentifierType`、`CodeRequirement`、`StaticCode` 三个字段如何决定“谁被预先授权”。
4. **EndpointSecurity 的 TCC 事件**：`ES_EVENT_TYPE_NOTIFY_TCC_MODIFY` 与 `es_event_tcc_modify_t` 的字段随 SDK 演进，值得写一个最小 ES 客户端把本机授权变更全部打出来，作为检测基线。
5. **macOS 15 的策略变化**：Sequoia 移除了 Control-click 豁免，并把登录项统一到“登录项与扩展”，值得对比 14 与 15 的 `spctl`/`sfltool` 输出差异，更新检测规则。

## 参考来源

- [Apple Platform Security Guide](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-13）
- [Apple Platform Deployment Guide — 隐私偏好策略（PPPC）与 MDM](https://support.apple.com/guide/deployment/welcome/web) （访问于 2026-12-13）
- [Notarizing macOS software before distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) （访问于 2026-12-13）
- [EndpointSecurity Framework](https://developer.apple.com/documentation/endpointsecurity) （访问于 2026-12-13）
- [com.apple.security.cs.disable-library-validation entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.disable-library-validation) （访问于 2026-12-13）
- [google/santa — 基于 EndpointSecurity 的二进制授权实现](https://github.com/google/santa) （访问于 2026-12-13）
- [apple-oss-distributions — XNU 与 Security 框架源码](https://github.com/apple-oss-distributions) （访问于 2026-12-13）
- [Apple Open Source — 历史版本源码归档](https://opensource.apple.com/) （访问于 2026-12-13）
