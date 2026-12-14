---
title: "CTF Misc - macOS EndpointSecurity 与公证规避"
categories: ["misc"]
topics:
  - "EndpointSecurity 客户端 entitlement 与批准"
  - "AUTH 阻塞事件与 NOTIFY 观察事件"
  - "es_process_t 的 cdhash 与 is_es_client"
  - "hardened runtime 与库验证绕过"
  - "dylib hijack 与 LC_LOAD_WEAK_DYLIB"
  - "launchd 与 BTM 持久化检测"
signals:
  - "`es_new_client` 返回 `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`"
  - "`systemextensionsctl list` 出现 `com.apple.system_extension.endpoint_security` 类别"
  - "`codesign -d --entitlements :-` 输出含 `com.apple.developer.endpoint-security.client`"
  - "`otool -l` 显示 `LC_LOAD_WEAK_DYLIB` 且路径为 `@rpath/...`"
  - "`spctl --assess` 通过但 `codesign -dv` 显示 `flags=0x2(adhoc)`"
  - "`log stream` 中 `subsystem == \"com.apple.xpc.launchd\"` 出现 bootstrap 记录"
  - "`sfltool dumpbtm` 列出新条目且 `Disposition` 为 enabled"
  - "ES `exec` 事件里 `is_platform_binary=0` 且 `signing_id` 为空、`team_id` 为空"
load_when: "目标 macOS 部署了 EndpointSecurity 型 EDR，需要评估它的授权面与订阅盲区，或要在不触发 Gatekeeper/公证的前提下落地未签名或 adhoc 代码时加载"
---

# CTF Misc - macOS EndpointSecurity 与公证规避

> **适用版本**：macOS 12 Monterey / 13 Ventura / 14 Sonoma / 15 Sequoia；EndpointSecurity 框架 10.15+（BTM 事件 13+）；Apple Silicon 强制签名要求自 11.0 起
> **最后更新**：2026-12-13
> **覆盖**：ES 客户端 entitlement 与批准、AUTH/NOTIFY 语义与 deadline fail-open、es_message_t/es_process_t 字段、hardened runtime 与库验证、Mach-O 载入命令与 dylib hijack、launchd/BTM 持久化、公证规避的边界
> **参考**：Apple EndpointSecurity 文档、Platform Security Guide、Platform Deployment Guide、XNU 源码、Google Santa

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

EndpointSecurity（ES）不是“杀软 API”，而是内核向用户态安全产品暴露的事件总线：客户端订阅事件，AUTH 类可以阻塞并裁决，NOTIFY 类只能事后知道。绕过评估的核心问题因此变成三个：它订阅了什么、它能不能拦住、它拦的依据是什么。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `systemextensionsctl list` 有 `endpoint_security` 条目 | 本机装了基于系统扩展的安全产品 | 记下 bundle id 与版本，`codesign -d --entitlements` 确认 entitlement |
| 某守护进程的 entitlements 含 `com.apple.developer.endpoint-security.client` | 它是 ES 客户端，能拿到 AUTH 事件 | 看它的 `Info.plist` 里订阅的 event mask，决定哪些动作会被拦 |
| `es_new_client` 返回 `ERR_NOT_ENTITLED` | 自己写的客户端没被授权（缺 entitlement 或未批准） | 不要继续调试代码，先解决签名与 TCC 批准 |
| ES `exec` 事件的 `is_platform_binary=0` | 被执行的不是 Apple 平台二进制 | 结合 `signing_id`/`team_id`/`cdhash` 判断是第三方还是自签 |
| `codesign -dv` 显示 `flags=0x2(adhoc)` | 只有临时签名，无 Team ID，永不可能公证 | 该二进制必须靠“无 quarantine”才能绕过 Gatekeeper |
| `codesign -dv` 显示 `flags=0x10000(runtime)` | 启用了 hardened runtime | 检查是否同时有 `disable-library-validation` entitlement |
| `otool -l` 出现 `LC_LOAD_WEAK_DYLIB` | 弱链接库缺失时进程继续启动 | 这正是 dylib hijack 的入口，看路径是否落在可写目录 |
| `log show` 出现 `EndpointSecurity` 订阅或被拒日志 | 客户端加载/授权过程留痕 | 用 `subsystem` 过滤，抓 `es_new_client` 结果与订阅 mask |
| `launchctl print gui/$UID` 多出陌生 label | 用户级持久化已生效 | 对照 `sfltool dumpbtm` 与 `~/Library/LaunchAgents` 的创建时间 |
| `/var/db/com.apple.backgroundtaskmanagement/` 下 `.btm` 文件增大 | 后台任务数据库被写入，登录项变更 | `sfltool dumpbtm` 导出可读视图，与 plist 落地时间对齐 |
| `spctl --assess` 通过但无公证票据 | 评估只对“带 quarantine 的首次启动”有意义 | 用 `xattr -p com.apple.quarantine` 确认是否根本没走评估 |
| `eslogger` 能输出事件流 | 本机有 Apple 自带的事件观察工具（12+，需 root） | 用它做“我的动作在 EDR 眼里长什么样”的自测 |

## 核心知识点

### ES 客户端模型：entitlement、批准与两类事件

一个进程要成为 ES 客户端，必须同时满足三件事：代码签名里带 `com.apple.developer.endpoint-security.client` entitlement（该 entitlement 由 Apple 授权给安全厂商，不能自己随便加）、以 root 运行、并通过 TCC 的 `kTCCServiceEndpointSecurityClient` 批准（MDM 可用 PPPC 预批准）。三者缺一，`es_new_client` 就返回 `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED` 或 `ERR_NOT_PERMITTED`。

事件分两类，语义完全不同：

- **AUTH 类**（`ES_EVENT_TYPE_AUTH_EXEC`、`AUTH_OPEN`、`AUTH_MMAP`、`AUTH_SIGNAL`、`AUTH_KEXTLOAD`、`AUTH_MOUNT`）：内核在动作发生**前**把消息投给客户端，客户端必须调用 `es_respond_auth_result(client, msg, ES_AUTH_RESULT_ALLOW/DENY, cache)` 裁决，动作才会继续或回滚。
- **NOTIFY 类**（`NOTIFY_EXEC`、`NOTIFY_OPEN`、`NOTIFY_FORK`、`NOTIFY_EXIT`、`NOTIFY_MMAP`、`NOTIFY_CS_INVALIDATED`、`NOTIFY_TCC_MODIFY`、`NOTIFY_GATEKEEPER_USER_OVERRIDE`、`NOTIFY_XPC_CONNECT`、`NOTIFY_BTM_LAUNCH_ITEM_ADD/REMOVE`（13+））：动作已经发生，客户端只能记录。

这个划分决定了“绕过”的方向：AUTH 面要么让它判对（改名、换签名、走它放行的路径），要么让它判不了（超时、崩溃、订阅缺口）；NOTIFY 面不存在“绕过”，只有“减少可观测性”。

订阅是逐事件的，客户端在 `es_new_client` 后调用 `es_subscribe(client, events, count)` 指定感兴趣的 mask。**没订阅的事件对它完全不存在**——这是评估 EDR 覆盖面的第一个抓手：一个只订了 `AUTH_EXEC` 的产品，对 `open`、`mmap`、`unlink` 一无所知。

### 关键事件与结构体字段

`es_message_t` 是事件信封，关键字段（顺序随 ABI 版本增加，编码时按字段名访问，不要按偏移硬编码）：

| 字段 | 类型 | 用途 |
| --- | --- | --- |
| `version` | `uint32_t` | 消息 ABI 版本，用于分支处理新字段 |
| `time` | `struct timeval` | wall clock 时间，写报告用 |
| `mach_time` | `uint64_t` | mach 绝对时间，与 `deadline` 同基准 |
| `event_type` | `es_event_type_t` | 事件类型常量 |
| `process` | `es_process_t *` | 发起动作的进程 |
| `seq_num` | `uint64_t` | 全局序号，用于跨事件排序 |
| `action` | `es_action_type_t` | AUTH / NOTIFY / NOTIFY_EXIT 的裁决类型 |
| `deadline` | `uint64_t` | AUTH 事件的响应截止时间（mach 绝对时间） |

`es_process_t` 里最有取证价值的是这几项：`audit_token`（8 个 `uint32`，共 32 字节，含 pid/uid/gid），`ppid` 与 `original_ppid`（区分“真正的父进程”与“被 launchd 收养前的父进程”），`cdhash`（**固定 20 字节**，`CS_CDHASH_LEN`），`is_platform_binary`（是否 Apple 平台二进制），`is_es_client`（该进程自己是不是 ES 客户端），以及 `signing_id`/`team_id`（`es_string_token_t`）。

`es_string_token_t` 是 `{ size_t length; const char *data; }`，**不以 NUL 结尾**。这是写 ES 客户端最常见的崩溃点，也解释了为什么某些检测逻辑会把 `path` 比较错——用 `strcmp` 而不是按 `length` 比较，末尾残留字节会让“路径白名单”误判。

事件里还有一个容易忽略的字段：`es_file_t.path_truncated`。路径过长被截断时它为 true，检测方若拿截断路径做白名单/黑名单匹配，就可以被“超长路径前缀”绕过。

### AUTH 的时序、缓存与 fail-open

AUTH 事件的裁决有超时。客户端必须在 `deadline` 之前响应，**超时未响应时内核按放行处理（fail-open）**，这是官方文档明确的语义。由此推出一条评估结论：把 ES 客户端卡住（`SIGSTOP`、`ptrace` 挂起、让它陷入长时间 IO），比“绕过它的规则”更有效——前提是能对它发信号，而 EDR 通常有自我保护（`ptrace` 被拒、`kill` 被拦、进程被 launchd 守护）。

第二个机制是缓存：`es_respond_auth_result(..., cache = true)` 会把“同 inode、同操作”的裁决缓存下来，后续相同动作直接走缓存，不再投递消息。对攻击方的好消息是“同一个文件反复执行只被判定一次”，坏消息是“第一次就被判死”；对防守方则是“缓存可能被滥用成白名单”。`es_clear_cache(client)` 能清缓存，但只有客户端自己会调用。

第三个机制是 `action`：`ES_ACTION_TYPE_AUTH` 表示必须裁决，`ES_ACTION_TYPE_NOTIFY` 表示只通知，`ES_ACTION_TYPE_NOTIFY_EXIT` 表示进程退出后才通知。写检测规则时按 `action` 分流，比按事件名硬编码稳。

### 公证规避：quarantine、hardened runtime 与库验证

公证（notarization）只对**带 quarantine 标志的首次启动**生效。`curl`、`scp`、`python3`、`tar` 解包写出的文件没有 `com.apple.quarantine`，LaunchServices 不会调 `syspolicyd`，也就没有“未公证被拦”这回事。所以“公证规避”的第一性原理不是伪造票据，而是**让文件根本不进入被评估的路径**。

第二个边界在签名本身。Apple Silicon 上内核要求所有可执行代码至少有有效签名（adhoc 也算），所以“完全未签名”在 M 系列上跑不起来，表现为 `Killed: 9`；x86_64 上则允许未签名二进制直接执行。adhoc 签名的正确姿势是 `codesign --force --sign - <bin>`，它满足内核的签名存在性检查，但不满足 Gatekeeper 的公证要求——两者互不替代。

第三个边界是 hardened runtime 与库验证。`--options runtime` 让进程带上 `CS_RUNTIME`（0x10000）标志，配合 `CS_REQUIRE_LV`（0x20）会启用 library validation：只允许加载与主二进制同 Team ID 或 Apple 签名的库。此时 dylib 注入类手法全部失效，除非目标带 `com.apple.security.cs.disable-library-validation` entitlement。检查方法：

```bash
codesign -d --entitlements :- /Applications/SomeApp.app 2>/dev/null \
  | grep -E 'disable-library-validation|allow-dyld-environment-variables'
codesign -dv --verbose=4 /Applications/SomeApp.app 2>&1 | grep -E 'flags|Runtime'
```

`flags=0x10000(runtime)` 且没有 `disable-library-validation`，说明库验证生效，`DYLD_INSERT_LIBRARIES` 会被内核剥掉（对平台二进制与 hardened 进程），注入路线要换成“目标主动加载的插件/脚本”。

### dylib hijack 与 Mach-O 载入命令

Mach-O 的载入命令决定了 dyld 去哪里找库。`LC_LOAD_DYLIB`（0xc）是强依赖，找不到就启动失败；`LC_LOAD_WEAK_DYLIB`（0x80000018）是弱依赖，找不到就跳过；`LC_RPATH`（0x8000001c）往 `@rpath` 搜索列表里加目录；`LC_REEXPORT_DYLIB`（0x8000001f）重新导出；`LC_CODE_SIGNATURE`（0x1d）指向签名 blob。`0x80000000` 这一位表示“链接器命令”，不是必须由内核处理。

64 位 Mach-O 头是 32 字节：`magic`（0xfeedfacf）在偏移 0、`cputype` 4、`cpusubtype` 8、`filetype` 12、`ncmds` 16、`sizeofcmds` 20、`flags` 24、`reserved` 28；随后是 `ncmds` 个载入命令，每个命令头 8 字节：`cmd` 在 +0、`cmdsize` 在 +4。带路径的命令（`LC_LOAD_DYLIB`/`LC_LOAD_WEAK_DYLIB`/`LC_RPATH`）在 +8 处放一个 `lc_str`（相对本命令起点的偏移），+12 起是版本与时间戳。**这个偏移是写扫描器的基础**，也是判断“这个弱链接到底指向哪”的唯一可靠办法。

hijack 的三个条件同时成立才有效：目标存在弱链接且路径可控（`@rpath` 落在用户可写目录，或绝对路径缺失）、目标没有 library validation、进程以足够权限运行。典型场景是老版本 app 的 `@rpath` 里包含 `~/Library/...` 或 `/tmp`，或者内嵌框架的 `LC_RPATH` 指向相对路径。检测上，`NOTIFY_MMAP`/`AUTH_MMAP` 会记录每一次库映射，`NOTIFY_CS_INVALIDATED`（`CS_OPS` 层面签名失效）能抓到“进程被替换/注入后签名不再有效”的情况。

`DYLD_PRINT_LIBRARIES=1`、`DYLD_PRINT_RPATHS=1` 能看到实际搜索过程，但平台二进制会剥离 `DYLD_*` 环境变量（SIP 行为），对第三方 app 才有效；这也是判断“目标是不是平台二进制”的一个旁证。

### 持久化面：launchd、BTM 与 FSEvents

macOS 的用户态持久化几乎都绕不开 launchd。四个位置按权限分级：`~/Library/LaunchAgents`（用户级，无需 root）、`/Library/LaunchAgents`（所有用户，需 root）、`/Library/LaunchDaemons`（root 守护进程）、`/System/Library/LaunchDaemons`（SIP 保护，改不了）。plist 的关键键：`Label`（唯一标识）、`ProgramArguments`、`RunAtLoad`、`KeepAlive`（可写字典做条件重启）、`StartInterval`、`StartCalendarInterval`、`MachServices`、`LimitLoadToSessionType`。

装载用 `launchctl bootstrap gui/<uid> <plist>`（现代写法），卸载用 `bootout`；老写法 `load`/`unload` 仍可用但语义不同（`load -w` 会改 overrides 数据库）。统一日志里 `subsystem == "com.apple.xpc.launchd"` 会记录 bootstrap/bootout 与失败原因，是持久化落地的直接证据。

13+ 起，登录项统一由 Background Task Management（BTM）管理，数据库在 `/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v*.btm`（版本号随系统演进），`sfltool dumpbtm` 导出可读视图。这条数据链的意义在于：**即使 plist 被删除，BTM 记录与统一日志仍能证明它曾经存在**。

文件系统层面还有 FSEvents：`/.fseventsd` 保存历史的文件事件（默认保留数周），删掉 plist 不会消除“它曾被创建”的记录。这条对反取证是硬伤，对检测方是免费的历史。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/框架层（EndpointSecurity 的 AUTH/NOTIFY 语义与消息 ABI 是否变化）｜L2 实现/库层（es_new_client 的 entitlement、es_message_t 字段、codesign 里 CodeDirectory 的 flags）｜L3 工具/环境层（macOS 12 到 15 Sequoia 的版本窗口、SIP、系统扩展模型、eslogger 是否自带）｜L4 题型/出题层（CTF 里还考不考 EDR 绕过）；越靠 L1 越稳，一次系统大版本升级就能整条带走 L3 的工具链。
- **L1｜AUTH 事件的 deadline fail-open**：仍然成立。官方文档从 10.15 引入 EndpointSecurity 起就写明超时未裁决按放行处理，macOS 12 Monterey 到 15 Sequoia 的窗口内没有改过这一语义；所以"卡住客户端"仍比"骗过规则"便宜，前提是它能被信号打断，而 EDR 的自我保护通常先堵住这条路。
- **L2｜es_message_t 的 version 字段分支**：窗口收窄。12→15 每个大版本都在 ESTypes.h 里增字段，按结构体偏移硬编码的客户端一升级就崩，必须按 version 分支处理；而 es_string_token_t 不以 NUL 结尾这一点从 10.15 至今未变，仍是路径白名单比较写错的第一大来源。
- **L2｜com.apple.developer.endpoint-security.client entitlement**：仍然成立。该 entitlement 只能由 Apple 授权给安全厂商，自签二进制加不上，MDM 的 PPPC 只能预批准 TCC 那一层；CTF 里"自己写一个 ES 客户端"的路线因此只在关闭 SIP 的实机实验环境可行，题目若要求交付客户端必须说明这一点。
- **L3｜系统扩展模型（systemextensionsctl）**：已失效（kext 路线）。Apple Silicon 自 11.0 起不再接受第三方 kext，12 起 ES 产品统一走 System Extension，枚举入口只剩 systemextensionsctl list 与 /Library/LaunchDaemons 的 plist 对照，老的 kextstat 判据在 14/15 上拿不到有效输出。
- **L3｜eslogger**：条件可用。它是 Apple 签名的平台二进制，12 起自带、需要 root，能直接打出 exec/open/mmap 事件流做"我的动作在 EDR 眼里长什么样"的自测；但可订阅集合随系统版本增加，13 之前看不到 BTM 类事件，别拿它当完整覆盖证明。
- **L3｜Apple Silicon 的签名存在性检查**：仍然成立。11.0 起内核要求所有可执行代码至少带有效签名，adhoc（codesign --force --sign -）能过内核检查但过不了公证；macOS 15 Sequoia（2024-09）移除 Finder 右键打开的豁免之后，"adhoc 签名 + 无 quarantine"仍是成本最低的落地组合。
- **L2｜hardened runtime 与 library validation**：条件可用。带 0x10000(runtime) 且无 disable-library-validation 时 DYLD_INSERT_LIBRARIES 会被内核剥掉，这条在 12–15 上没变；但 LC_LOAD_WEAK_DYLIB 的弱链接 hijack 不吃这一套，只要 @rpath 落在用户可写目录就仍可打，检测上靠 AUTH_MMAP 的路径。
- **L1｜Mach-O 载入命令常量**：窗口收窄。LC_LOAD_WEAK_DYLIB=0x80000018、LC_RPATH=0x8000001c 这些常量没变，但 Xcode 13 起链接器默认生成 chained fixups（LC_DYLD_CHAINED_FIXUPS），改完 load command 再重签比旧版麻烦，扫描器要同时认这组新命令，否则会把正常二进制误判成可投毒。
- **L3｜BTM 与统一日志的持久化证据**：条件可用。13 起登录项统一进 BackgroundItems-v*.btm，sfltool dumpbtm 能导出可读视图，但 14/15 上它对权限更敏感，拿不到输出时退回 log show --predicate 'subsystem == "com.apple.xpc.launchd"' 加 FSEvents 三件套，别单凭一个工具下结论。
- **L4｜出题形态**：仍然成立但重心迁移。2023 年之后这类题更多给"一份 EDR 部署清单 + 一段日志"让你找订阅盲区，而不是给二进制让你写逃逸；纯 dylib hijack 已降为送分项，答题时先交订阅面结论再补 hijack。
- **验证**：先 codesign -dv --verbose=4 看目标二进制的 flags 与 TeamIdentifier，再 systemextensionsctl list 确认有无 endpoint_security 条目，最后 log show --last 5m --predicate 'subsystem CONTAINS "endpointsecurity"' 对照本机是否真有 ES 客户端，三步都无输出说明本文的 AUTH 面在这台机器上不存在。

## 攻击链与解题流程

### Step 1 枚举 ES 客户端与 EDR 能力

**目的**：先确定“有没有 EDR、是哪一家、订了哪些事件”，再决定是否值得绕。

**命令**：

```bash
systemextensionsctl list 2>/dev/null | grep -i -E 'endpoint|security' 
ls /Library/LaunchDaemons /Library/LaunchAgents 2>/dev/null | grep -i -E 'edr|mdm|sec|sensor'
for p in /Library/LaunchDaemons/*.plist; do
  bin=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$p" 2>/dev/null) || continue
  codesign -d --entitlements :- "$bin" 2>/dev/null \
    | grep -q 'endpoint-security.client' && echo "ES CLIENT: $p -> $bin"
done
ps -axo pid,comm | grep -i -E 'santa|falcon|crowdstrike|carbonblack|sentinel|defender' 
```

**失败分支**：`systemextensionsctl` 不存在（12 以下）就退化为遍历 `kextstat` 与 `/Library/Application Support` 目录；`PlistBuddy` 报 `Unable to read` 说明 plist 是二进制或路径不存在，改用 `plutil -convert xml1 -o -`；entitlements 输出为空说明该二进制没有 entitlement，不是 ES 客户端，别在这条线上浪费时间。

### Step 2 探测订阅面：哪些动作真的会被拦

**目的**：用行为测试反推事件 mask，而不是猜产品文档。

**命令**：

```bash
# 基线：同一动作在不同路径/不同签名下是否被拦
mkdir -p /tmp/es_probe && cd /tmp/es_probe
printf 'int main(void){return 0;}\n' > t.c && clang -o t_signed t.c 2>/dev/null
codesign --force --sign - t_signed 2>/dev/null; codesign -dv t_signed 2>&1 | grep -E 'flags|Signature'
cp t_signed t_copy; xattr -w com.apple.quarantine "0081;$(printf '%x' $(date +%s));com.test;0000" t_copy 2>/dev/null
./t_signed; echo "adhoc no-quarantine rc=$?"
./t_copy 2>&1 | head -3; echo "quarantined rc=$?"
# 观察 ES 事件流（若本机有 eslogger）
sudo /usr/bin/eslogger exec 2>/dev/null | head -5 &
sleep 3; kill %1 2>/dev/null
```

**失败分支**：两个都正常执行，说明 EDR 未订阅 exec 或该路径被放行，转而测 `open`（读写受保护路径）与 `mmap`（加载外部库）；`t_copy` 被 Gatekeeper 拦说明 quarantine 生效，正好证明“无 quarantine 才是关键”；`eslogger` 不存在就改用 `log stream --predicate 'subsystem CONTAINS "endpointsecurity"'`，可能拿不到事件细节，属正常。

### Step 3 选择落地形态：签名与隔离属性

**目的**：在 Apple Silicon 强制签名与 Gatekeeper 之间找到可行组合，并明确检测证据。

**命令**：

```bash
# 形态 A：adhoc 签名 + 无 quarantine（Apple Silicon 必需签名，x86_64 可选）
codesign --force --sign - --timestamp=none /tmp/es_probe/t_signed
xattr -c /tmp/es_probe/t_signed 2>/dev/null   # 清掉全部扩展属性，确认无 quarantine
xattr -l /tmp/es_probe/t_signed; codesign -dv --verbose=4 /tmp/es_probe/t_signed 2>&1 | grep flags
# 形态 B：把 payload 作为已公证 app 的资源/插件被其加载（绕过外层评估）
ls -ld /Applications/SomeApp.app/Contents/Frameworks 2>/dev/null
# 形态 C：用户级 LaunchAgent（先只写文件，不 bootstrap）
cat > ~/Library/LaunchAgents/com.example.probe.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.probe</string>
  <key>ProgramArguments</key><array><string>/tmp/es_probe/t_signed</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
plutil -lint ~/Library/LaunchAgents/com.example.probe.plist
```

**失败分支**：`codesign` 报 `code object is not signed at all` 正常，加 `--force` 即可；Apple Silicon 上仍 `Killed: 9`，说明签名未被内核接受（常见于从网络复制导致 xattr 异常），用 `xattr -c` 后再签；`plutil` 报 `Unexpected character` 说明 heredoc 被 shell 变量污染，改用单引号 heredoc 或直接写文件。

### Step 4 执行并同步观测

**目的**：在动作发生的同时抓取 ES/统一日志/文件系统三侧证据，形成“能否被发现”的结论。

**命令**：

```bash
# 终端 A：统一日志观察 launchd 与 ES
log stream --style compact --predicate 'subsystem == "com.apple.xpc.launchd" OR subsystem CONTAINS "endpointsecurity"' &
# 终端 B：装载并验证
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.probe.plist
launchctl print gui/$(id -u)/com.example.probe 2>&1 | head -20
# 终端 C：文件与 BTM 证据
sfltool dumpbtm 2>/dev/null | grep -A3 -i probe
ls -l ~/Library/LaunchAgents/
log show --last 2m --predicate 'process == "launchd"' 2>/dev/null | grep -i probe | tail -10
```

**失败分支**：`bootstrap` 报 `Bootstrap failed: 5: Input/output error` 多为 plist 权限或路径不可执行，`ls -l` 查权限后重试；`launchctl print` 报 `Could not find service` 说明 bootstrap 未成功，先 `bootout` 再重来；`sfltool` 无输出说明 12 以下或 BTM 未收录该类型，改看 `~/Library/LaunchAgents` 与 `log show`。

### Step 5 检测对齐与清理

**目的**：把攻击面转成检测规则，交付可复现的查询，并把测试残留清干净。

**命令**：

```bash
launchctl bootout gui/$(id -u)/com.example.probe 2>/dev/null
rm -f ~/Library/LaunchAgents/com.example.probe.plist
xattr -c /tmp/es_probe/t_signed 2>/dev/null; rm -rf /tmp/es_probe
# 交付给防守方的三条查询
log show --last 1h --predicate 'process == "syspolicyd" OR process == "amfid"' 2>/dev/null | tail -20
log show --last 1h --predicate 'subsystem == "com.apple.TCC"' 2>/dev/null | grep -i endpointsecurity | tail
sfltool dumpbtm 2>/dev/null | grep -c Disposition
```

**失败分支**：`bootout` 报 `No such process` 说明服务已卸载或 label 写错，不影响清理；`rm` 后 `launchctl print` 仍能找到是 launchd 缓存，注销或重启后消失；日志查询为空不代表没发生，可能是 `log` 的保留窗口（默认按大小滚动）已经过期。

## 常见变体与绕过

1. **adhoc 签名 + 无 quarantine** → 适用条件：能本地写文件（Apple Silicon 必须有签名）；差异：不触发 Gatekeeper、不产生公证请求，ES 只看到 `is_platform_binary=0` 的一次 exec，检测面最小。
2. **借已公证 app 加载未签名插件** → 适用条件：目标 app 无 library validation 或加载脚本/资源；差异：外层签名有效，`NOTIFY_MMAP` 能看到未签名库被映射，`cs_invalidated` 可能不触发。
3. **dylib hijack（弱链接缺失）** → 适用条件：`LC_LOAD_WEAK_DYLIB` 指向可控路径、无 LV；差异：不产生新的 exec 事件，只在 `mmap` 事件里出现一次库映射，进程签名不变。
4. **`@rpath` 目录投放** → 适用条件：`LC_RPATH` 含用户可写目录；差异：与 hijack 同源但不需要“路径缺失”，只要搜索顺序里你的目录更靠前，检测要看 `DYLD_PRINT_RPATHS` 或 `AUTH_MMAP` 的路径。
5. **`DYLD_INSERT_LIBRARIES` 注入** → 适用条件：目标未启用 hardened runtime 或带 `allow-dyld-environment-variables`；差异：平台二进制与 hardened 进程会剥离 `DYLD_*`，成功率取决于目标 flag，属“条件可用”。
6. **让 ES 客户端超时（fail-open）** → 适用条件：能对客户端发信号或制造长时间阻塞，且它没有自我保护；差异：不触发任何规则判定，靠 deadline 过期放行，日志里表现为“事件无裁决记录”。
7. **命中 AUTH 缓存** → 适用条件：同一 inode 已被判过 ALLOW 且客户端用了 `cache=true`；差异：同一文件重复执行不再投递消息，换 cdhash（重新编译/重签）才能重置。
8. **launchd 用户级持久化** → 适用条件：有用户会话写权限；差异：无需 root，`bootstrap gui/$UID` 即可，证据集中在统一日志与 BTM，比 LaunchDaemon 噪声小。
9. **LaunchDaemon + KeepAlive** → 适用条件：root；差异：系统级、开机即起，但 `/Library/LaunchDaemons` 写入需要 root，且 launchd 会记录失败重试，噪声更大。
10. **利用 `path_truncated` 绕过路径白名单** → 适用条件：目标检测器按路径字符串比对且不检查截断标志；差异：超长路径前缀可让黑名单失配，属于检测实现缺陷，需实测目标产品的匹配逻辑。

## 工具与脚本模板

1. **codesign**：`-dv --verbose=4` 看 flags/TeamIdentifier、`-d --entitlements :-` 看 entitlement、`-d -r-` 看指定要求、`--force --sign -` 做 adhoc。
2. **spctl**：`--assess --type execute -vv` 做 Gatekeeper 单次评估，`--status` 看总开关。
3. **otool**：`-l` 列载入命令（找 `LC_LOAD_WEAK_DYLIB`/`LC_RPATH`/`LC_CODE_SIGNATURE`），`-L` 看依赖列表。
4. **launchctl**：`bootstrap`/`bootout`/`print`/`list`，用户级用 `gui/$UID`，系统级用 `system`。
5. **sfltool**：`dumpbtm` 导出后台任务与登录项，13+ 的主要持久化证据源。
6. **systemextensionsctl**：`list` 看系统扩展（含 endpoint security 类别）与激活状态。
7. **log**：`stream`/`show` 配合 `--predicate`，按 `subsystem` 与 `process` 过滤，是 ES 与 launchd 的主证据面。
8. **eslogger**：Apple 自带的事件观察工具（12+，需 root），`eslogger exec open mmap` 直接看事件流（以本机存在为准）。
9. **lsof**：`-p <pid>` 看进程打开的库与文件，确认 hijack 是否真的被加载；`+L1` 顺带找未链接文件。
10. **xattr**：`-l`/`-p`/`-w`/`-c`，quarantine 与 provenance 的读写都靠它。

可复制的 Mach-O 弱链接扫描器（Python 3，只用标准库；输入一个 Mach-O 或 app 内二进制，输出所有 dylib 载入命令并标出“弱链接且路径可疑”的候选）：

```python
#!/usr/bin/env python3
# macho_weak_dylib.py —— 扫描 Mach-O 的 dylib 载入命令，找 dylib hijack 候选
# 输入: argv[1] = Mach-O 文件路径（fat/thin 均可）
# 输出: 每条 dylib 一行，含 cmd、路径、是否绝对路径存在、是否弱链接
# 说明: 只读取文件，不执行、不修改；偏移基于 64 位 Mach-O 规范
import struct, sys, os

MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC_32 = 0xFEEDFACE
FAT_MAGIC = 0xCAFEBABE
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x1D

def cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\x00", off)
    return buf[off:end if end >= 0 else len(buf)].decode("utf-8", "replace")

def slice_thin(buf: bytes, base: int):
    """返回 (cputype, [ (cmd, payload_offset, cmdsize) ... ])，base 是切片起点"""
    magic = struct.unpack_from(">I", buf, base)[0]
    if magic == FAT_MAGIC:                       # fat 头：大端，nfat_arch 在 +4
        n = struct.unpack_from(">I", buf, base + 4)[0]
        for i in range(n):
            off = base + 8 + i * 20               # fat_arch 每项 20 字节
            _cputype, _sub, offset, size, _align = struct.unpack_from(">5I", buf, off)
            yield from slice_thin(buf, offset)
        return
    magic = struct.unpack_from("<I", buf, base)[0]
    if magic not in (MH_MAGIC_64, MH_MAGIC_32):
        raise ValueError(f"not a Mach-O at 0x{base:x} (magic=0x{magic:08x})")
    header = 32 if magic == MH_MAGIC_64 else 28
    ncmds, sizeofcmds = struct.unpack_from("<II", buf, base + 16)
    pos = base + header
    end = pos + sizeofcmds
    if end > len(buf):
        raise ValueError("sizeofcmds 越界，文件可能被截断")
    while pos < end:
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        if cmdsize < 8:
            raise ValueError(f"cmdsize 非法: {cmdsize} @0x{pos:x}")
        yield cmd, pos, cmdsize
        pos += cmdsize

def main() -> int:
    if len(sys.argv) != 2:
        print("usage: macho_weak_dylib.py <macho>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    buf = open(path, "rb").read()
    weak, rpath, sig = [], [], None
    for cmd, off, size in slice_thin(buf, 0):
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            name_off = struct.unpack_from("<I", buf, off + 8)[0]   # lc_str 相对本命令
            name = cstr(buf, off + name_off)
            entry = (cmd, name)
            if cmd == LC_LOAD_WEAK_DYLIB:
                weak.append(entry)
            print(f"{'WEAK' if cmd == LC_LOAD_WEAK_DYLIB else 'STRONG':6} {name}")
        elif cmd == LC_RPATH:
            name_off = struct.unpack_from("<I", buf, off + 8)[0]
            path_str = cstr(buf, off + name_off)
            rpath.append(path_str)
            print(f"RPATH  {path_str}")
        elif cmd == LC_CODE_SIGNATURE:
            dataoff, datasize = struct.unpack_from("<II", buf, off + 8)
            sig = (dataoff, datasize)

    print("\n--- hijack 候选 ---")
    for cmd, name in weak:
        abs_missing = name.startswith("/") and not os.path.exists(name)
        rel_tmp = name.startswith("@rpath") or name.startswith("@loader_path") \
            or name.startswith("@executable_path")
        print(f"{'绝对路径缺失' if abs_missing else '相对/存在'} : {name}")
        if abs_missing or rel_tmp:
            print("  -> 可投放在 rpath/相对路径或补上缺失文件（需目标无 library validation）")
    if rpath:
        print("\nrpath 搜索列表（按顺序）：", " | ".join(rpath))
    if sig:
        print(f"\nLC_CODE_SIGNATURE offset=0x{sig[0]:x} size={sig[1]}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

输出解读：`WEAK` 行是弱链接（缺失不致命，适合投毒）；`绝对路径缺失` 表示系统升级后残留的旧依赖，是最经典的 hijack 点；`rpath` 列表里出现 `/Users/`、`/tmp`、`./` 说明搜索路径可控；`LC_CODE_SIGNATURE` 的偏移与大小用于进一步解析 CodeDirectory 的 flags（`0x10000` 即 hardened runtime）。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 以为有 entitlement 就能建 ES 客户端 | `es_new_client` 恒返回 `ERR_NOT_ENTITLED` | `codesign -d --entitlements :-` 确认 entitlement 真的签进去了，再看 TCC 是否批准 |
| 把 NOTIFY 当 AUTH 用来阻断 | 规则写了但动作照常发生 | 检查事件 action：`ES_ACTION_TYPE_NOTIFY` 无法返回 DENY |
| 在 Apple Silicon 上跑未签名二进制 | `Killed: 9`，无其他日志 | `codesign -dv` 看 `code object is not signed at all`，补 `codesign -s -` |
| 以为 adhoc 签名等于通过 Gatekeeper | 本地能跑，重下载后被拦 | `xattr -p com.apple.quarantine` 确认有无隔离属性，再 `spctl --assess -vv` |
| 用 `strcmp` 比较 `es_string_token_t` | 路径匹配偶发失败/崩溃 | 改成按 `token->length` 与 `memcmp` 比较，构造超长路径测试 |
| 忽略 `path_truncated` | 白名单被超长前缀绕过 | 用 >1024 字节路径触发，检查客户端是否处理该标志 |
| 以为删 plist 就清了持久化 | BTM 与统一日志仍有记录 | `sfltool dumpbtm` 与 `log show --predicate 'process == "launchd"'` 复查 |
| 在平台二进制上测 `DYLD_INSERT_LIBRARIES` | 注入无效，无任何报错 | `codesign -dv` 看 `is_platform_binary` 与 `runtime`，平台二进制会剥离该变量 |
| 忽略 library validation | 弱链接投毒成功但库不加载 | `codesign -d --entitlements :-` 查 `disable-library-validation`，再 `log stream` 看 dyld 拒绝 |
| `bootstrap` 用错域 | `Bootstrap failed: 5` 或服务不可见 | 用户级用 `gui/$(id -u)`，系统级用 `system`，`launchctl print` 确认域 |

## 进阶方向

1. **ES 事件与内核实现**：读 XNU 中 EndpointSecurity 相关源码与 `bsd/` 下的 hook 点，理解哪些 syscall 能产生事件、哪些根本不在总线里（例如纯内存操作）。
2. **`es_message_t` ABI 演进**：对比 macOS 12→15 的 `ESTypes.h` 字段增减，写一个带 `version` 分支的最小客户端，避免“换系统就崩”。
3. **library validation 的绕过边界**：研究 `disable-library-validation` 与 `CS_REQUIRE_LV` 的组合、以及 dyld 对 `@rpath` 的搜索顺序，实测“同 Team ID 才允许加载”的具体判定。
4. **BTM 数据库**：`BackgroundItems-v*.btm` 是二进制格式，解析它比解析 plist 更难也更有价值，可作为持久化取证的核心素材。
5. **公证与 Gatekeeper 的策略演进**：从 10.15 强制公证到 15 取消 Control-click 豁免，梳理每一版的变化点，形成“当前版本还能怎么落”的决策表。

## 参考来源

- [EndpointSecurity Framework](https://developer.apple.com/documentation/endpointsecurity) （访问于 2026-12-13）
- [com.apple.developer.endpoint-security.client entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client) （访问于 2026-12-13）
- [Notarizing macOS software before distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) （访问于 2026-12-13）
- [Apple Platform Security Guide](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-13）
- [Apple Platform Deployment Guide — 系统扩展与 PPPC](https://support.apple.com/guide/deployment/welcome/web) （访问于 2026-12-13）
- [com.apple.security.cs.disable-library-validation entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.disable-library-validation) （访问于 2026-12-13）
- [google/santa — 基于 EndpointSecurity 的授权实现](https://github.com/google/santa) （访问于 2026-12-13）
- [apple-oss-distributions/xnu — 内核源码](https://github.com/apple-oss-distributions/xnu) （访问于 2026-12-13）
