---
title: "CTF Mobile - iOS XPC 与 Mach 服务"
categories: ["mobile"]
topics:
  - "launchd plist 与 MachServices 声明"
  - "XPC 消息模型与 NSXPCConnection"
  - "服务枚举与私有 Mach 服务发现"
  - "audit token/pid 校验缺陷与提权链"
  - "沙盒 mach-lookup 限制与越狱差异"
signals:
  - "Info.plist 或 LaunchDaemons plist 中出现 MachServices 字典"
  - "二进制字符串含 xpc_connection_create_mach_service、NSXPCListener"
  - "launchctl print system 列出 com.apple.* helper 且 UserName 为 root"
  - "entitlements 含 com.apple.security.exception.mach-lookup.global-name"
  - "崩溃日志出现 EXC_BAD_INSTRUCTION 于 xpc_dictionary_get_string 调用处"
  - "存在 XPCService 目录或 .xpc bundle（Contents/MacOS/服务名）"
load_when: "目标 iOS 应用或越狱环境存在 helper/XPC 服务，需要枚举私有 Mach 服务、复现客户端消息或分析校验缺陷时加载本文"
---

# CTF Mobile - iOS XPC 与 Mach 服务

> **适用版本**：iOS 12–18 的 launchd/XPC 实现；macOS 侧工具链 13–15 可复用；越狱（rootful `/Library/LaunchDaemons` 与 rootless `/var/jb/Library/LaunchDaemons`）两种布局
> **最后更新**：2026-12-13
> **覆盖**：服务声明解析、消息结构与连接建立、私有服务枚举、audit token 校验缺陷、沙盒 mach-lookup 边界、本地提权链
> **参考**：Apple XPC 文档、NSXPCConnection 文档、apple-oss-distributions/xnu、launchd、Apple Platform Security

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

iOS 的 XPC 与 macOS 同源：`launchd` 是 pid 1，服务在 plist 里用 `MachServices` 声明一个 bootstrap 名字，客户端用这个名字向 launchd 要一个 `mach_port`，之后所有消息都走这个端口。CTF 里出现 XPC，通常意味着「有一个以更高权限运行的 helper，校验写漏了」。

看到下列特征时的判读：

1. 任意 plist 含 `MachServices` 字典 → 该 plist 描述的是一个可由 `launchd` 按名字拉起的服务，键名即 bootstrap 名（不是 bundle id）。
2. 二进制字符串含 `xpc_connection_create_mach_service` → 这是客户端；含 `xpc_connection_create` + `xpc_connection_set_event_handler` → 这是服务端监听。
3. 字符串含 `NSXPCListener`、`NSXPCInterface`、`shouldAcceptNewConnection` → 走 Foundation 封装，消息是 `NSKeyedArchiver` 编码的对象图，白名单类决定攻击面。
4. `launchctl print system` 里某服务 `UserName = root` 且 `Program` 指向 App 容器外 → 该服务是提权目标。
5. entitlements 含 `com.apple.security.exception.mach-lookup.global-name` → 沙盒放行了特定 Mach 服务查询，列表本身就是可攻击的端口清单。
6. 目录里存在 `*.xpc` bundle 或 `XPCServices/` → 服务被嵌在 App 内，由 `launchd` 以 App 身份拉起，权限通常等同 App。
7. `ps -A` 中某进程的命令行带 `-launchd` 或由 `launchd_sim` 启动 → 模拟器/守护进程，注意其真实 uid。
8. 消息处理函数直接 `xpc_dictionary_get_string(msg, "cmd")` 而不判 NULL → 空指针解引用，至少能打崩服务，能否利用看后续 `strcmp` 的位置。
9. 校验用 `xpc_connection_get_pid()` 拿 pid 再 `proc_pidpath` 比对 → 存在 pid 复用与 TOCTOU，正确做法是 audit token。
10. 服务只在收到特定通知后才注册 → 直接连接返回 `MIG_SERVER_DIED` 或 `Connection invalid`，需要先触发注册。
11. 同一个 key 在代码里既用 `xpc_dictionary_get_string` 又用 `get_uint64` 取 → 服务端没做类型协商，发错类型即崩溃，是最省力的突破口。
12. plist 的 `ProgramArguments` 里出现 `/var/mobile/` 等用户可写路径 → daemon 会执行攻击者可控的文件，属于配置型提权，不需要内存漏洞。

看到 X 之后的第一步动作：

- 有 `MachServices` → 把 `launchctl print system/<name>` 的 `program` 与 `arguments` 抄下来，判断二进制路径与启动参数。
- 有 `NSXPCListener` → 先 `class-dump` 找 `NSXPCInterface` 的 `setClasses:forSelector:` 白名单，白名单之外的类型就是越权入口。
- 服务未运行 → `launchctl kickstart -k system/<label>` 手动拉起，再用 `launchctl print` 看 `state`。
- 沙盒挡住查询 → 检查客户端 entitlements 是否含 `mach-lookup` 例外，越狱环境可直接改 plist 后 `launchctl bootstrap`。
- 消息格式未知 → 在服务端 hook `xpc_dictionary_get_string`/`xpc_dictionary_get_value`，按 key 打印真实结构。
- 校验用 pid → 直接尝试在目标进程内以调用方身份发送，或用 audit token 伪造实验验证。
- 服务名带 `com.apple.` 但二进制在 `/var/jb` → 按第三方服务对待，重点看它对 audit token 的处理。

按序执行的补测清单（命中即止）：

1. `ls /System/Library/LaunchDaemons /Library/LaunchDaemons` 列出全部声明文件。
2. `plutil -p <plist> | grep -A5 MachServices` 确认服务名与 label。
3. `launchctl print system | grep -B2 -A8 'com\.'` 看已注册服务的 uid 与状态。
4. `otool -L <daemon>` 与 `codesign -d --entitlements :- <daemon>` 看依赖与权限。
5. `strings -a <daemon> | grep -iE "xpc|service|cmd"` 先摸协议关键词。
6. `frida-trace -U -m "-[NSXPCConnection initWithMachServiceName:*]"` 观察谁在连谁。

## 核心知识点

### 1. launchd 与 MachServices 声明

- iOS 上 `launchd` 是 pid 1，负责 bootstrap 命名空间；用户态进程通过 `bootstrap_look_up` 拿到服务的 `mach_port_t`。
- plist 关键键：`Label`（唯一标识）、`Program`/`ProgramArguments`、`MachServices`（字典，键为服务名）、`RunAtLoad`、`KeepAlive`、`UserName`、`POSIXSpawnType`、`EnvironmentVariables`。
- `MachServices` 的键才是客户端传入的名字，形如 `com.apple.example.helper`；`Label` 只用于 `launchctl` 管理，两者可以不同。
- `RunAtLoad=true` 表示随系统启动；`KeepAlive=true` 表示退出即重启；`KeepAlive` 写成字典时可按条件（如 `SuccessfulExit=false`）重启。
- 按需启动（on-demand）：没有 `RunAtLoad` 时，第一次有人 `bootstrap_look_up` 才拉起进程，所以「服务没在跑」不等于「服务不存在」。
- `launchctl bootstrap system <plist>` 加载、`bootout` 卸载、`kickstart -k` 强制重启；iOS 越狱上这套命令可用，非越狱不可用。
- rootless 越狱把第三方 daemon 放在 `/var/jb/Library/LaunchDaemons`，plist 里的 `Program` 也必须写 `/var/jb/...` 路径。
- App 内嵌的 `XPCServices/*.xpc` 由 `launchd` 以 App 的沙盒与 uid 启动，不能跨 App 提权，但能拿到 App 的容器与钥匙串访问组。
- `launchd` 会校验 plist 属主与权限：属主必须是 root、权限不得 group/other 可写，否则拒绝加载（越狱环境常见踩坑）。
- `launchd` 对同一 Label 的崩溃重启有节流，调试时 `kickstart` 可能看起来「没反应」，等十秒再试。
- `EnvironmentVariables` 与 `StandardOutPath` 常被写进 `/tmp`，是观察 daemon 行为最省事的窗口。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 服务常驻 | `launchctl print` 中 `state = running` | 直接连，先抓消息 |
| 按需启动 | 无 `RunAtLoad`，`state = not running` | 先 `kickstart` 或触发客户端调用 |
| 服务在 App 内 | 路径含 `XPCServices` | 只能同 App 或同组访问，提权价值低 |
| 服务以 root 跑 | plist 中 `UserName` 为 `root` | 重点审计消息校验 |
| 沙盒拒绝 | 连接返回 `MIG_SERVER_DIED`/`denied` | 查 `mach-lookup` 例外或走越狱 |

```xml
<!-- 最小 MachServices 声明：注意 Label 与服务名可以不同 -->
<key>Label</key><string>com.example.helper</string>
<key>Program</key><string>/usr/libexec/example-helper</string>
<key>MachServices</key>
<dict><key>com.example.helper.xpc</key><true/></dict>
<key>RunAtLoad</key><true/>
<key>UserName</key><string>root</string>
```

### 2. XPC 消息模型

- XPC 消息是一棵有类型的对象树：dictionary、array、string、data、int64/uint64、bool、double、UUID、fd（`xpc_fd_create`）。
- 发送用 `xpc_connection_send_message`，同步等回复用 `xpc_connection_send_message_with_reply_sync`，异步用 `..._with_reply` + `xpc_connection_set_event_handler`。
- 消息字典没有 schema，全靠约定 key；服务端 `xpc_dictionary_get_string(msg, "cmd")` 是典型入口，key 名通常能在 `strings` 里直接找到。
- `xpc_dictionary_get_value` 返回 `xpc_object_t`，类型不符时返回 NULL；`xpc_get_type` 可判定，服务端漏判就会走错分支。
- `xpc_copy_description(msg)` 能把整棵树打成文本，是逆向消息格式最省力的手段（在 hook 里直接调用）。
- 客户端连接对象也有事件 handler，服务端崩溃时 handler 收到 `XPC_ERROR_CONNECTION_INVALID`，这决定了服务端能否被打崩后重连。
- 线格式不是标准 plist，是 Apple 私有的紧凑序列化；不要试图用 `plistlib` 解析流量，改用 `xpc_copy_description` 或 hook。
- `xpc_dictionary_set_data` 传二进制，长度由参数给出；`xpc_data_get_bytes_ptr` 取指针，越界读写的 bug 多出在长度校验。
- fd 传递通过 `xpc_dictionary_set_fd`，接收方拿到的 fd 是复制品，可用来绕过沙盒的文件路径检查（拿到已打开的 fd）。
- `NSXPCConnection` 在其上再包一层：selector 作为消息 key，参数用 `NSKeyedArchiver` 归档，回复用 reply block。

| 消息值类型 | 服务端取值函数 | 判错表现 |
| --- | --- | --- |
| string | `xpc_dictionary_get_string` | 传 int 时返回 NULL，易触发空指针 |
| int64/uint64 | `xpc_dictionary_get_int64` | 传 string 返回 0，逻辑走默认分支 |
| data | `xpc_dictionary_get_data` | 需同时传长度指针，长度不校验即越界 |
| fd | `xpc_dictionary_get_fd` | 拿到的是复制 fd，可绕过路径检查 |
| dictionary/array | `xpc_dictionary_get_value` | 不判 `xpc_get_type` 就强转，类型混淆 |

### 3. NSXPCConnection 与类白名单

- `NSXPCInterface` 的 `setClasses:forSelector:argumentIndex:ofReply:` 决定允许反序列化的类；白名单过宽（如放了 `NSObject`）等于任意对象注入。
- `NSXPCListener` 的 `listener:shouldAcceptNewConnection:` 是唯一校验点，返回 YES 前必须检查 audit token，否则任何进程都能连。
- 常见错误：只检查 `connection.processIdentifier` 或 `auditToken` 但用 `pid` 反查签名，反查期间进程已可被替换（TOCTOU）。
- `NSXPCConnection` 的 `remoteObjectInterface` 与 `exportedInterface` 不对称时，调用方可以传服务端未预期的类，触发 `NSSecureCoding` 之外的路径。
- `NSXPCInterface` 支持 `+interfaceWithProtocol:`，协议方法签名决定 selector 集合；`class-dump` 出协议就能还原完整调用面。
- 越狱环境下可以直接 `dlopen` 目标框架并构造 `NSXPCConnection`，不必重打包客户端。
- 服务端若实现 `- (void)handleMessage:(NSDictionary *)dict`，字典里的对象仍受白名单限制，但键值语义完全由服务端自行解释，容易出类型混淆。
- 协议方法的参数个数与类型必须与服务端实现一致，不一致时调用方直接抛 `NSInvalidArgumentException`，可用来探测 selector 是否存在。
- `exportedObject` 若直接暴露内部对象，调用方可调任意 selector，等价于把整个对象图交出去。

### 4. audit token 与服务端校验

- `xpc_connection_get_pid(conn)`、`get_euid`、`get_egid` 是老三样，pid 可复用、uid 可伪造（越狱 setuid），单独使用都不安全。
- `xpc_connection_get_audit_token(conn, &token)`（iOS 12+）返回 `audit_token_t`，含 pid、euid、egid、asid 与 pidversion，pidversion 能识别 pid 复用。
- 正确校验链：audit token → `SecCodeCreateWithAuditToken` → `SecCodeCopySigningInformation` → 比对 team id / bundle id / entitlement。
- 只比对 `proc_pidpath` 的路径，攻击者可以把二进制放到同路径（越狱下可直接覆盖），路径校验必须配合签名。
- 服务端若用 `geteuid()==0` 判断「调用方是 root」，在越狱环境里任何 root 进程都能通过，提权链只需先拿到 root。
- 反向场景：低权限服务校验过严，但同一 App 组的另一个服务不校验，形成旁路。
- `SecCodeCopySigningInformation` 要配合 `kSecCSSigningInformation` 才返回 entitlements，只比对 `identifier` 仍然可以被人用同名二进制绕过。
- 越狱环境下可先 `dlopen` `Security.framework`，在同一个进程里构造合法 audit token 做对照实验，验证校验逻辑。
- 服务端缓存「已验证连接」而不断开时，攻击者可在验证后替换进程（execve 保留 pid），判据是校验发生在 `resume` 之前且之后不再复核。
- 校验函数若在 `dispatch_queue` 异步执行，`shouldAcceptNewConnection` 已经返回 YES，此时消息可能先于校验被处理。

### 5. 私有服务枚举与沙盒

- 枚举入口：`/System/Library/LaunchDaemons`、`/Library/LaunchDaemons`、`/var/jb/Library/LaunchDaemons`、`/System/Library/LaunchAgents`（用户态）。
- `launchctl print system` 输出含 `program`、`arguments`、`mach service name`、`pid`、`state`，比读 plist 更接近运行时真相。
- 二进制里搜 `com.apple.` 前缀字符串，能捞出未在 plist 中显式出现、但客户端会连的服务名。
- 沙盒的 `mach-lookup` 操作按名字授权，profile 里形如 `(allow mach-lookup (global-name "com.apple.foo"))`；未授权的查询返回 `MIG_SERVER_DIED` 或直接 `deny`。
- `com.apple.security.exception.mach-lookup.global-name` 是常见例外 entitlement，值为字符串数组，审计它等于拿到「这个 App 能连谁」的地图。
- 越狱后沙盒仍生效（不是全关），只是多了 `platform-application` 等豁免；写 plist 起服务前先确认 `launchd` 是否接受该路径。
- 模拟器（CoreSimulator）的 launchd 是用户态 `launchd_sim`，MachServices 命名空间独立，宿主机的 `launchctl` 看不到。
- 服务名可以从 `bootstrap_look_up` 的调用参数里直接抓：hook 该函数并打印 `service_name`，比翻 plist 更全。
- 第三方服务常用 `com.apple.` 前缀伪装，遇到「系统名但二进制在 `/var/jb`」的组合要额外警惕。
- 同一服务名在不同 launchd domain（system/user）可以重复注册，连错 domain 会得到 `Unknown service`。

```bash
# 枚举所有声明过的 Mach 服务并标出来源，越狱设备直接可跑
for d in /System/Library/LaunchDaemons /Library/LaunchDaemons /var/jb/Library/LaunchDaemons; do
  [ -d "$d" ] || continue
  for p in "$d"/*.plist; do
    svc=$(plutil -extract MachServices json -o - "$p" 2>/dev/null | tr -d '{}"' | cut -d: -f1)
    [ -n "$svc" ] && printf '%-45s %s\n' "$svc" "$(basename "$p")"
  done
done
```

### 6. 从 XPC 到本地提权

- 典型链：App（mobile）→ 连 root daemon（MachServices）→ 消息校验缺失 → 让 daemon 以 root 执行文件操作或加载 dylib。
- 常见原语：`xpc_dictionary_get_string(msg,"path")` 拼进 `system()`/`posix_spawn`；用 `..` 穿越到 `/private/var`；用 fd 传递绕过路径检查。
- 第二类原语：daemon 支持「安装/更新」子命令，把攻击者可控的 plist 写到 `/Library/LaunchDaemons` 并 `bootstrap`，等于持久化 root。
- 第三类：daemon 用 `NSKeyedUnarchiver` 反序列化，白名单含 `NSObject`，可构造对象图触发任意方法调用。
- 提权成功后动作要可验证：`id` 输出 `uid=0`，或写入 `/private/var/root/proof` 并回读，而不是「应该成功了」。
- 防御视角：`shouldAcceptNewConnection` + audit token 校验 + 参数白名单，三者缺一即构成可利用面。
- 提权常见落点是「写配置」而非「执行命令」：daemon 以 root 把消息内容写进 `/Library/LaunchDaemons` 或 `/etc/hosts`，等于免代码执行拿到持久化。
- 只读型原语也有价值：读 `/private/var/root` 下的 flag、读其他 App 容器、读 `keychain-2.db`，很多题目只要求读。
- 利用后要清理痕迹（删除测试 plist、恢复被改文件），否则第二次复现时行为会漂移。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（bootstrap 名字空间、XPC 消息树模型、audit token 校验链这些「系统契约」是否仍成立）｜L2 实现/库层（libxpc 与 Foundation 封装、`NSXPCInterface` 白名单、`launchctl` 子命令行为）｜L3 工具/环境层（iOS 版本、rootful 与 rootless 布局、沙盒 `mach-lookup` 例外、机型与越狱可用性）｜L4 题型/出题层（CTF 里还考不考 iOS 原生 XPC 提权）；层越靠上越稳，L3 里 rootless 布局一次调整就能让「照抄路径」全线失效。
- **L1｜`MachServices` 与 bootstrap 名字空间（正文「1. launchd 与 MachServices 声明」）**：仍然成立。`MachServices` 的键才是客户端 `bootstrap_look_up` 传入的名字、`Label` 只用于 `launchctl` 管理，两者可以不同，这条在 iOS 18（2024-09）与 iOS 26（2025-09）的 launchd 上未变；无 `RunAtLoad` 时首次查询才拉起，所以「服务没在跑 ≠ 服务不存在」仍是最常见的误判。
- **L1｜XPC 消息树与 key 约定（正文「2. XPC 消息模型」）**：仍然成立。iOS 18（2024-09）上消息仍是一棵带类型的对象树、无 schema、全靠约定 key，线格式仍是 Apple 私有紧凑序列化而非 plist；`xpc_copy_description` 仍是逆向消息结构最省力的手段，`xpc_dictionary_get_string` 收到 int 返回 NULL 导致空指针的路径也仍在。
- **L1｜audit token 校验链（正文「4. audit token 与服务端校验」）**：仍然成立。`xpc_connection_get_audit_token`（iOS 12+）到 `SecCodeCreateWithAuditToken` → `SecCodeCopySigningInformation` 的链路在 iOS 18 上未变，`pidversion` 仍是识别 pid 复用的唯一字段；只比 `getpid`/`geteuid` 或只比 `proc_pidpath` 仍然不安全，正文的 TOCTOU 结论继续有效。
- **L2｜`NSXPCInterface` 类白名单**：仍然成立。iOS 18（2024-09）上 `setClasses:forSelector:argumentIndex:ofReply:` 仍是允许反序列化的唯一开关，白名单含 `NSObject` 仍等于任意对象注入；`NSXPCListener` 的 `shouldAcceptNewConnection:` 仍是唯一校验点，异步校验会让消息先于校验被处理的坑也还在。
- **L2｜`launchctl print` / `kickstart` 的可用范围**：条件可用。越狱机上 `launchctl print system`、`kickstart -k`、`bootstrap system` 在 iOS 15–18 仍可用，非越狱机完全不可用；rootless 布局把第三方 daemon 放 `/var/jb/Library/LaunchDaemons` 且 `Program` 必须写 `/var/jb` 前缀，路径写错表现为 `launchctl bootstrap` 报 `Input/output error`。
- **L3｜越狱机型与 iOS 覆盖（决定 Step 5 能否真机验收）**：窗口收窄。palera1n 官网（2026-12 仍在维护）覆盖 A8–A11 与 T2、iOS 15 及以上，checkra1n 停在 A11 与 iOS 14；A12 及更新机型在 iOS 17/18 上无公开完整越狱。正文「适用 iOS 12–18」里的 17/18 只能做静态与模拟器验证，真机提权验收仍以 iOS 12–16 为主，具体以各工具 release 说明为准。
- **L3｜沙盒 `mach-lookup` 例外**：仍然成立。iOS 18（2024-09）上 `com.apple.security.exception.mach-lookup.global-name` 仍是按名字放行，未授权查询仍返回 `MIG_SERVER_DIED` 或直接 deny；越狱后沙盒并未全关，只多出 `platform-application` 等豁免，所以「提权链第一步仍是拿到能连的容器或 root 进程」这一判断未变。
- **L3｜模拟器的 `launchd_sim` 命名空间**：仍然成立。Xcode 16（2024-09）与 Xcode 26（2025-09）的 CoreSimulator 里 launchd 仍是用户态 `launchd_sim`、MachServices 命名空间与真机隔离，宿主机 `launchctl print` 看不到目标服务，需 `xcrun simctl spawn booted launchctl print system`；这条差异决定了模拟器上的连接成功不能迁移到真机结论。
- **L2｜Frida 17 对 XPC 挂钩脚本的影响（正文 Step 4）**：条件可用。`frida-trace -m "xpc_dictionary_get_*"` 按导出符号通配仍可用，但 Frida 17.0.0（2025-05）移除静态 `Module.findExportByName` 后，自写脚本要改 `Module.getGlobalExportByName` 或 `Process.getModuleByName`；服务端符号被 strip 时仍只能按地址 hook，这条限制没有变化。
- **L4｜题型判据迁移**：窗口收窄。真实 iOS 上「第三方 XPC 服务校验缺失 → 提权」的题在 2023 年后明显减少，CTF 里更多以 macOS 二进制、自实现 mach service 或与 `XPCServices` 内嵌服务混出的形式出现；判据是 plist 里有 `MachServices` 且 `UserName` 为 root，不满足就不要按正文 Step 5 直接打。
- **验证**：越狱机上 `launchctl print system/<label>` 的 `program` 与 plist 一致且 `state = running`，接着跑正文最小客户端收到字典类型回复（`xpc_copy_description` 输出不是 error 对象），最后把同一 key 从 string 改成 int 再发一次、观察服务是否崩溃或走不同分支——三步都成立，才说明本文「类型混淆可打」在当前系统上仍成立。

## 攻击链与解题流程

五步是递进的：不枚举就不知道服务名，不知道服务名就构造不出连接；不拿到消息结构就无法构造利用消息。

### Step 1

**目的**：把设备上所有 Mach 服务与对应二进制列全，找出以 root 运行且非系统自带的目标。
**命令**：`ls /System/Library/LaunchDaemons /Library/LaunchDaemons; plutil -p /Library/LaunchDaemons/*.plist | grep -B3 -A6 MachServices`
**失败分支**：目录不可读 → 走越狱 ssh 或从 IPA 里找内嵌 `XPCServices`；plist 是二进制格式 → `plutil -convert xml1` 转文本再读。

### Step 2

**目的**：确认服务的运行身份、启动方式与可连接性，排除「按需启动导致连不上」的假故障。
**命令**：`launchctl print system/com.example.helper; launchctl kickstart -k system/com.example.helper; ps -A -o pid,uid,comm | grep helper`
**失败分支**：`Could not find service` → label 拼错或未 bootstrap，用 `launchctl list | grep -i helper` 找真实 label；`kickstart` 报权限 → 非越狱环境无法管理，改从客户端触发。

### Step 3

**目的**：写一个最小客户端，能向目标服务发出消息并收到回复，确认协议可用。
**命令**：越狱机上编译 `xpc_test.m`（见工具节），或 `frida -U -p <pid> -e 'var x = new ObjC.classes.NSXPCConnection...'` 直接构造连接。
**失败分支**：连接返回 invalid → 名字错或沙盒禁止，先用 `xpc_copy_description` 打印错误对象；客户端被沙盒拦 → 把测试二进制放进已授权容器或用越狱 root 进程。

### Step 4

**目的**：还原消息字典的 key 与类型，找出未校验的字段。
**命令**：`frida-trace -U -f /usr/libexec/example-helper -m "xpc_dictionary_get_*"`；配合 `class-dump` 与 `strings -a` 交叉验证 key 名。
**失败分支**：trace 不到 → 服务用 `NSXPCConnection`，改 hook `-[NSXPCConnection initWithMachServiceName:]` 与 `NSKeyedUnarchiver`；符号被剥离 → 用 Ghidra 找 `xpc_dictionary_get_string` 的 xref，按调用点推 key。

### Step 5

**目的**：构造越权消息完成题目目标（读 root 文件 / 写入受保护路径 / 触发命令执行），并留下可验证证据。
**命令**：`xpc_test --service com.example.helper.xpc --cmd read --path /private/var/root/flag`；或用 python ctypes 调 `xpc_connection_create_mach_service`。
**失败分支**：返回 `unknown command` → key 名或类型错（int64 与 string 不通用）；命令执行但无输出 → 结果走异步 reply，需注册 handler 并 `dispatch_main` 等待。

## 常见变体与绕过

- **按需启动服务**：无 `RunAtLoad`，首次查询才拉起；判据是 `launchctl print` 显示 `state = not running` 但 `kickstart` 后立刻 running。
- **App 内嵌 XPCService**：服务在 `XPCServices/*.xpc/Contents/MacOS/`，uid 与 App 相同；判据是 `launchctl print` 的 `path` 落在 App 容器内，提权无效但可读 App 数据。
- **NSXPC 而非裸 XPC**：消息是归档对象；判据是流量中出现 `NSKeyedArchiver` 的 `$classname`/`$classes` 键。
- **audit token 校验但用 pid 反查**：存在 TOCTOU；判据是校验函数里先 `xpc_connection_get_pid` 再 `SecCodeCreateWithPID`，中间无 pidversion 比对。
- **只校验 euid**：越狱下任何 root 进程可连；判据是 `geteuid()==0` 分支早于任何签名检查。
- **fd 传递绕过路径检查**：服务端收 fd 而非路径；判据是消息里有 `xpc_dictionary_set_fd`，且服务端对 fd 直接 `read`。
- **类型混淆**：`xpc_dictionary_get_string` 收到 int64 返回 NULL 后被当字符串用；判据是发送 `{"cmd": 1}` 后服务崩溃但发送 `{"cmd": "1"}` 正常。
- **rootless 布局差异**：第三方服务在 `/var/jb`，plist 内路径必须同步；判据是 `launchctl print` 里 `path` 带 `/var/jb` 前缀。
- **模拟器命名空间**：`launchd_sim` 与真机隔离；判据是宿主机 `launchctl print` 看不到目标服务，但 `xcrun simctl spawn` 内可见。
- **服务名伪装**：用 `com.apple.` 前缀但二进制在 `/var/jb`；判据是 `launchctl print` 的 `path` 与名字前缀不符。
- **异步校验**：校验在 `dispatch_async` 里做，消息先到；判据是连续快速发送时第一条消息被处理而后续被拒。
- **Label 与服务名不一致**：客户端必须用 `MachServices` 的键；判据是 `launchctl print` 里两者不同且用 Label 连接失败。

## 工具与脚本模板

- `launchctl print system/<label>`：看服务路径、参数、uid、state，最权威的运行时视图。
- `launchctl list`：列出所有 label 与 pid，快速定位第三方服务。
- `launchctl kickstart -k system/<label>`：强制重启服务，用于触发按需启动。
- `plutil -p <plist>`：把 plist 打成可读结构，二进制 plist 也可直接读。
- `otool -L <binary>`：看链接的框架，确认是裸 XPC 还是 Foundation 封装。
- `codesign -d --entitlements :- <binary>`：导出 entitlements，找 `mach-lookup` 例外。
- `class-dump -H <binary> -o out/`：还原 `NSXPCInterface` 协议与 selector 集合。
- `strings -a -n 6 <binary> | grep -i xpc`：捞服务名、消息 key。
- `frida-trace -U -m "xpc_dictionary_get_*"`：按导出符号批量挂钩，自动打印参数。
- `idevicesyslog -p <process>`：看服务端拒绝连接时的具体错误。
- `jtool2 -l <binary>`：不依赖 Xcode 查 load command 与加密状态。
- `ldid -S ent.plist <binary>`：越狱环境给测试客户端补 entitlements。
- `xcrun simctl spawn booted launchctl print system`：模拟器内查服务，验证命名空间假设。
- `nm -nm <binary>`：确认 `xpc_connection_create_mach_service` 等符号是否被动态链接保留。
- `otool -ov <binary>`：查看 ObjC 段方法名，辅助确认 NSXPC 协议的实现类。

```objc
// 最小 XPC 客户端：只依赖 libxpc，越狱机 clang -framework Foundation -lxpc 编译
#include <xpc/xpc.h>
#include <stdio.h>
int main(int argc, char **argv) {
  xpc_connection_t c = xpc_connection_create_mach_service(
      "com.example.helper.xpc", NULL, 0);
  xpc_connection_set_event_handler(c, ^(xpc_object_t e) {
    if (xpc_get_type(e) == XPC_TYPE_DICTIONARY)
      printf("%s\n", xpc_copy_description(e));
    else
      printf("error: %s\n", xpc_copy_description(e));
  });
  xpc_connection_resume(c);
  xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_string(msg, "cmd", "read");
  xpc_dictionary_set_string(msg, "path", "/private/var/root/flag");
  xpc_connection_send_message(c, msg);
  dispatch_main();   // 等待异步 reply，服务端崩溃时 handler 会收到 error 对象
  return 0;
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `xpc_connection_create_mach_service` 返回但消息无响应 | 服务按需启动尚未拉起，或名字写成了 Label | 用 `launchctl print` 核对 `mach service name`，先 kickstart |
| 连接立刻 invalid | 沙盒 `mach-lookup` 未授权 | 检查客户端 entitlements，或改用越狱 root 进程发送 |
| hook 不到 `xpc_dictionary_get_string` | 符号被 strip 或服务用 Foundation 封装 | 按地址 hook（Ghidra 找 xref），或改 hook NSXPC 路径 |
| 发送 int 崩溃、发送 string 正常 | 服务端未判 NULL 就解引用 | 先确认崩溃点，再决定是否可控制后续指针 |
| `launchctl bootstrap` 报 `Input/output error` | plist 属主/权限不合规或路径不在白名单 | `chown root:wheel`、`chmod 644`，rootless 用 `/var/jb` 路径 |
| 提权后 `id` 仍是 mobile | 服务实际以 App uid 运行 | 看 plist `UserName` 与 `launchctl print` 的 uid 字段 |
| 模拟器上一切正常、真机失败 | `launchd_sim` 命名空间与真机隔离 | 真机复测，别用模拟器结论下判断 |
| `launchctl print` 显示服务但连不上 | 服务名写成了 Label，或 domain 不同 | 用 `mach service name` 字段，别用 Label |
| 发送后无任何回调 | 未 `dispatch_main()` 或未 `resume` 连接 | 补 `xpc_connection_resume` 与事件循环 |
| `kickstart` 后服务秒退 | plist 属主/权限不合规或二进制缺执行位 | `chown root:wheel`、`chmod 755` 后重试 |

验证判据（达到才算通过）：

- 验证：`launchctl print system/<label>` 输出的 `program` 与 `mach service name` 与 plist 一致，才算定位到真实服务。
- 验证：最小客户端能收到字典类型回复（非 error 对象），才算协议握手成功。
- 验证：修改某个 key 的类型后服务行为出现可观测差异（崩溃/走不同分支），才算找到了未校验字段。
- 验证：利用后 `id -u` 为 0 或能读到仅 root 可读的文件，才算提权链闭环。
- 验证：删除测试用的 plist 与二进制后服务不再出现，才算没有误判为系统服务。
- 验证：用错误服务名连接得到明确错误码而非崩溃，才算连接路径本身无副作用。

## 进阶方向

- 研究 `xpc_connection_get_audit_token` 在 iOS 各版本的可用性与 `pidversion` 语义，构造 pid 复用实验。
- 用 `NSKeyedUnarchiver` 白名单缺陷做对象图注入，量化「白名单含 NSObject」时的可达方法集合。
- 对比 rootful 与 rootless 越狱下 `launchd` 对 plist 路径与权限的校验差异。
- 在 Corellium/真机上抓 XPC 流量，验证私有序列化格式的字段边界（不做逆向结论，只做可复现解析）。
- 分析 `XPCServices` 与 App Group 的权限继承，回答「内嵌服务能否读主 App 容器」。
- 构建自动化枚举脚本，把 `LaunchDaemons` 里的 root 服务按「是否校验 audit token」排序。
- 研究 `bootstrap_register` 与 `bootstrap_look_up` 的权限差异，验证普通 App 能否注册同名服务抢占。

## 参考来源

- Apple XPC 文档：https://developer.apple.com/documentation/xpc （访问于 2026-12-13）
- NSXPCConnection 文档：https://developer.apple.com/documentation/foundation/nsxpcconnection （访问于 2026-12-13）
- apple-oss-distributions/xnu：https://github.com/apple-oss-distributions/xnu （访问于 2026-12-13）
- apple-oss-distributions/launchd：https://github.com/apple-oss-distributions/launchd （访问于 2026-12-13）
- Apple Platform Security：https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- libimobiledevice：https://github.com/libimobiledevice/libimobiledevice （访问于 2026-12-13）
- Frida 官方文档：https://frida.re/docs/home/ （访问于 2026-12-13）
