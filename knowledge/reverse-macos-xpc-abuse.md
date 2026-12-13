---
title: "CTF Reverse - macOS XPC 服务滥用"
categories: ["reverse"]
topics:
  - "mach service 注册与 bootstrap 命名空间"
  - "NSXPC 接口暴露与类白名单"
  - "audit token 与代码签名校验缺口"
  - "XPC 提权与沙箱逃逸路径"
  - "统一日志与 launchd 检测面"
signals:
  - "launchctl print 输出里出现 mach-services 与 privileged helper 路径"
  - "二进制字符串含 NSXPCConnection 或 xpc_connection_create_mach_service"
  - "客户端连接返回 XPC_ERROR_CONNECTION_INVALID 或 NSCocoaErrorDomain 4099"
  - "服务端 shouldAcceptNewConnection: 校验失败后静默断开"
  - "codesign 显示 helper 带 app-sandbox、get-task-allow 或 mach-lookup 例外"
  - "统一日志出现 com.apple.xpc 子系统的 service 崩溃与反复重启"
  - "SIP 开启时 /System 不可写而 /Library/LaunchDaemons 仍可写"
load_when: "当目标出现注册了 mach service 的 helper、沙箱应用跨进程调用或连接后立即断开的现象时加载本文，用于判断信任校验缺口、构造最小客户端复现并选择日志检测面"
---

# CTF Reverse - macOS XPC 服务滥用

> **适用版本**：macOS 13 Ventura (22.x)、macOS 15 Sequoia (24.x)、macOS 26 Tahoe；具体构建号以 `sw_vers -buildVersion` 为准
> **最后更新**：2026-12-14
> **覆盖**：launchd 的 MachServices 注册与作用域、NSXPC 接口暴露与参数解码面、audit token 与签名校验缺口、提权与沙箱逃逸的判定路径、统一日志取证；不覆盖 Mach 消息手工编解码的完整实现，也不覆盖 EndpointSecurity 客户端开发
> **参考**：Apple XPC Services Programming 归档文档、apple-oss-distributions 的 libxpc/launchd 源码、MITRE ATT&CK T1559 Inter-Process Communication
> **边界**：与 `knowledge/misc-macos-endpointsecurity.md` 分工——该文讲 EndpointSecurity 客户端、ES 事件模型与系统扩展的签权流程；本文只讲 XPC 服务的注册、连接、信任校验与消息面，不重复 ES 授权与系统扩展落地步骤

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

XPC 面在 macOS 上几乎等同于「进程间调用」，判断顺序永远是：先确认名字注册在哪个 bootstrap 命名空间，再确认服务端有没有校验调用方，最后才谈接口。下面每一条都给「看到什么 → 意味着什么 → 下一步」。

| 观测 | 含义 | 下一步 |
| --- | --- | --- |
| `launchctl print system \| grep -A4 mach-services` 有输出 | 系统域里存在注册的 mach service | `launchctl print system/<label>` 取 service 名与 program 路径 |
| `plutil -p /Library/LaunchDaemons/*.plist` 出现 `MachServices` | 第三方 root 服务以 mach service 形式暴露接口（非普通常驻进程） | 记录 service 名、`Program` 或 `ProgramArguments[0]` |
| `launchctl print gui/$UID/<label>` 有输出而 `system/<label>` 没有 | 作用是 per-user，登录会话建立后才可 lookup | 必须在用户会话内连接，ssh 会话常拿不到 |
| `strings -a helper \| grep -E 'shouldAcceptNewConnection\|interfaceWithProtocol'` 命中 | 服务端用 NSXPC 暴露自定义接口，存在 `exportedObject` | 转为枚举协议名与 selector |
| `otool -ov helper` 里出现 `name 0x... setData:withReply:` | Objective-C 方法名直接可见，调用面等于 selector 列表 | 按 selector 签名构造最小调用 |
| `codesign -d --entitlements :- helper` 见 `com.apple.security.app-sandbox` | 服务自身受限，能力来自例外 entitlement | 检查 `temporary-exception.mach-lookup.global-name` |
| 客户端 invalidationHandler 立刻触发、code 3 | `XPC_ERROR_CONNECTION_INVALID`：名字未注册或作用域错 | 两个域都查一遍，别只查 `system` |
| 客户端报 `NSCocoaErrorDomain Code=4099` | 端口存在但服务当前没运行（launchd 尚未拉起） | 看 `launchctl print system/<label>` 的 `pid` 与 `state` |
| `log stream --predicate 'subsystem == "com.apple.xpc"'` 见 `Service only ran for 0 seconds` | 服务启动即退出，常见于校验失败或依赖缺失 | 转看 `/Library/Logs/DiagnosticReports` 与用户级崩溃目录 |
| `ls -lO /Library/PrivilegedHelperTools` 有 `restricted` 之外的普通文件 | SMJobBless 装出的 helper 就在此目录，常带 root+固定 teamID | 用 `codesign -dvvv` 核对 TeamIdentifier 与 designated requirement |

补充判据：`sudo launchctl print system | grep -c mach-services` 的数量级本身就有意义——一台干净的个人 Mac 通常远少于装了多款安全软件/企业代理的机器；数量异常时优先看第三方目录而不是 `/System/Library/LaunchDaemons`。

## 核心知识点

### mach service 的注册与作用域

launchd 在每个 bootstrap 命名空间（system、`gui/<uid>`、`user/<uid>`、`loginwindow`）里维护名字表。plist 的 `MachServices` 是一个字典：key 是客户端 lookup 用的名字，value 通常是 `true`，也可以是 `{ ResetAtClose = true; HideUntilCheckIn = true; }` 这类控制位。服务端要么由 launchd 通过 check-in 把 fd 传进来（`xpc_connection_create_mach_service(name, queue, XPC_CONNECTION_MACH_SERVICE_LISTENER)`），要么自己 `xpc_connection_create_mach_service(name, queue, 0)` 主动去 connect 别人的端口。

```bash
# 看某个 label 注册了哪些 mach service、当前是否在跑
launchctl print system/com.vendor.helper | sed -n '/mach-services/,/^$/p'
# 直接取 plist 里的键，避免被 launchctl 输出格式变化影响
plutil -extract MachServices json -o - /Library/LaunchDaemons/com.vendor.helper.plist
```

关键语义：`MachServices` 存在即「按需启动」，第一次 lookup 才 fork 服务进程；`RunAtLoad`/`KeepAlive` 只改启动时机，不改注册关系。因此「服务没在跑」不等于「名字不存在」，这也是 4099 与 code 3 的区别所在。

### 客户端与服务端的信任校验缺口

launchd 不限制谁能连：同一命名空间内能 lookup 到名字的进程都能建立连接，校验责任全在服务端。服务端手里只有三档材料：

1. `xpc_connection_get_pid()` / `get_euid()` / `get_egid()`：只能做弱校验，PID 在「校验时刻」与「消息到达时刻」之间可被复用。
2. audit token：`audit_token_t` 是 8 个 u32（auid、euid、egid、ruid、rgid、pid、asid、pidversion），其中 `pidversion` 用于消除 PID 复用。较新 SDK 在 `NSXPCConnection` 上提供 `auditToken` 属性，libxpc 侧对应 `xpc_connection_get_audit_token`（可见性以本机 SDK 头文件为准）。
3. 把 token 换成 `SecCode`：`SecCodeCopyGuestWithAttributes` + `kSecGuestAttributeAudit`，再 `SecCodeCheckValidity` 加一条 `SecRequirement`（teamID、bundle id、anchor apple），这才是完整校验。

```objc
- (BOOL)listener:(NSXPCListener *)l shouldAcceptNewConnection:(NSXPCConnection *)c {
    audit_token_t tok = c.auditToken;                 // 新 SDK 提供；老 SDK 只能拿 pid
    NSData *blob = [NSData dataWithBytes:&tok length:sizeof(tok)];
    NSDictionary *attrs = @{ (__bridge NSString *)kSecGuestAttributeAudit : blob };
    SecCodeRef code = NULL;
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs,
                                       kSecCSDefaultFlags, &code) != errSecSuccess) return NO;
    SecRequirementRef req = NULL;
    SecRequirementCreateWithString(CFSTR("anchor apple generic and identifier \"com.vendor.helper\""),
                                   kSecCSDefaultFlags, &req);
    OSStatus st = SecCodeCheckValidity(code, kSecCSDefaultFlags, req);
    if (st != errSecSuccess) { CFRelease(code); return NO; }
    c.exportedObject = self.worker;
    c.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(HelperProto)];
    [c resume];
    return YES;
}
```

缺了这段的 helper 就是缺口：攻击者只需要能连上，就能调用 `exportedObject` 上的全部方法。

### NSXPC 的接口暴露与参数解码面

`NSXPCInterface` 决定「哪些类允许被解码」：`setClasses:forSelector:argumentIndex:ofReply:`。没有声明的类在解码时会被拒（表现为断开或抛 `NSInvalidArgumentException`），所以枚举 selector 与参数类型是复现的第一步。常见暴露面：

- 服务端用同一个 protocol 覆盖所有 selector，且没有为集合类声明白名单，导致服务端按 `NSSecureCoding` 反序列化客户端可控对象树。
- 参数里出现 `NSFileHandle`：服务端把高权限 fd 传给客户端，是沙箱逃逸的经典原语。
- 服务端把 `NSXPCListenerEndpoint` 回传给客户端：连接方向反转，客户端变成被连的一方。
- `exportedObject` 直接暴露内部管理对象，绕过业务层的权限判断。

```bash
# selector 与协议名：-ov 输出 ObjC 段，strip 过的二进制改用 class-dump/jtool2
otool -ov /Library/PrivilegedHelperTools/com.vendor.helper | grep -E 'name +0x[0-9a-f]+' | awk '{print $NF}' | sort -u
nm -m /Library/PrivilegedHelperTools/com.vendor.helper | grep -i -E 'NSXPC|xpc_connection'
# Swift 服务：先还原符号再找 @objc 暴露的方法名
nm -m helper | awk '{print $NF}' | swift-demangle -simplified | grep -i xpc
```

### 提权与沙箱逃逸的两条路径

路径 A：root daemon 未校验客户端，且对外提供文件写、配置修改或命令包装接口——直接以 root 身份写入 SIP 未保护的系统外路径（`/Library`、`/usr/local`、`/private/var` 的部分子目录）；注意 SIP 仍然挡住 `/System` 与 kext。

路径 B：沙箱内应用通过 `com.apple.security.temporary-exception.mach-lookup.global-name` 例外连到高权限服务，把「网络 / 全盘访问 / 受保护文件」能力转嫁给服务端。判定方法是把客户端 entitlement 与服务端能力对齐：客户端不该有的能力，若服务端有且接口可控，就构成逃逸。

路径 C（安装面）：`SMJobBless` 注册的 privileged helper——helper 与主 app 需同 teamID、`SMAuthorizedClients` 校验、安装时一次用户授权。装好之后，helper 的 XPC 接口就是稳定的持久提权面；新 SDK 里 `SMJobBless` 已被标记弃用（以 `ServiceManagement/ServiceManagement.h` 的可用性标注为准），但存量机器上大量存在。

### 消息面的可观测性：统一日志、launchd 状态与 ES

10.12 起统一日志取代 ASL，`/var/log/system.log` 不再是权威来源。可用面：

- `subsystem == "com.apple.xpc"` 与 `com.apple.xpc.launchd`：服务拉起、退出、check-in 失败、requirement 校验失败。
- `launchctl print <domain>/<label>`：`state`、`pid`、`runs`、`last exit code`，一次输出即可判断「刚崩过」还是「从没跑起来」。
- 崩溃报告：`/Library/Logs/DiagnosticReports/*.ips`（系统级）与 `~/Library/Logs/DiagnosticReports`（用户级），IPS 头是 JSON，栈里出现 `_xpc_connection_mach_message_send` 说明消息体本身有问题。
- EndpointSecurity 的事件枚举里没有「XPC 消息正文」这一类事件（以本机 `EndpointSecurity/ESTypes.h` 为准），所以 EDR 对 XPC 的可见性主要来自 launchd 日志、进程树与服务自身日志。

```bash
log show --last 10m --predicate 'subsystem == "com.apple.xpc"' --info | grep -i -E 'invalid|requirement|only ran'
sudo log config --status --subsystem com.apple.xpc    # 看该子系统是否被降级/关闭
```

### 时效性：当前版本窗口与失效分层

- 依赖：launchd + libxpc 的 MachServices 模型，自 OS X 10.6 引入，macOS 13–26 语义未变；本文所有命令在 13/15 上可直接跑，26 上需按 `launchctl print` 输出字段名微调。
- 当前状态分层：注册与连接模型——**可用**；「无校验 helper」——**条件可用**，取决于第三方实现而非系统版本；「改 `/System/Library/LaunchDaemons` 下的 plist」——**已失效**，SSV 只读快照。
- 失效原因：Sealed System Volume（Catalina 起）让 `/System` 成为只读封印卷，改动只落在数据卷同名路径；SIP 保护 `/System` 与 Apple 自带 LaunchDaemons；Sequoia 15 的后台任务管理（BTM）把新增 LaunchAgent/Daemon 显式提示给用户，但**不阻止** mach service 注册，因此它影响的是「静默持久化」，不是「XPC 调用」。
- 近 24 个月（2024–2026）变化：Sequoia 的 BTM 与登录项 UI 合并，新增后台项首次运行即可见；Tahoe 延续收紧系统写路径；TCC 的责任进程（responsible process）判定更严，helper 代客户端访问用户数据时授权可能不再继承。结论必须带版本限定：任何「某版能用」的结论都要在 `sw_vers` 指定的机器上复测，不能推广成通用结论。

## 攻击链与解题流程

### Step 1：枚举 mach service 与作用域

**目的**：确认 label、service 名、program 路径与命名空间，避免在错误的域里 lookup。

**命令**：

```bash
sudo launchctl print system | grep -B3 -A8 'mach-services' | head -100
for f in /Library/LaunchDaemons/*.plist; do
  plutil -extract MachServices json -o - "$f" >/dev/null 2>&1 && echo "== $f"
done
```

**失败分支**：`launchctl print system` 报 `Could not find domain` → 需要 root，且部分受限会话里 system 域不可读，改从 plist 目录反推；`plutil -extract` 报 key 不存在 → 该 plist 走 `Sockets`/`StartInterval`，不是 XPC 面，转去看 `ProgramArguments` 直接启动的进程。

### Step 2：确认服务端是否校验调用方

**目的**：把「能连上」与「服务端接受请求」分开，避免把连接成功误判为可利用。

**命令**：

```objc
NSXPCConnection *c = [[NSXPCConnection alloc] initWithMachServiceName:@"com.vendor.helper"
                                                              options:NSXPCConnectionPrivileged];
c.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(HelperProto)];
c.invalidationHandler = ^{ NSLog(@"invalidated"); };
c.interruptionHandler = ^{ NSLog(@"interrupted"); };
[c resume];
id proxy = [c remoteObjectProxyWithErrorHandler:^(NSError *e) { NSLog(@"err %@", e); }];
```

**失败分支**：`invalidationHandler` 立刻触发（code 3）→ 名字或作用域错，回 Step 1；`interruptionHandler` 触发 → 服务端主动断开，多半是 `shouldAcceptNewConnection:` 返回 NO，此时不要改 payload，先看 `log stream` 里服务端打印的拒绝原因，或确认是否需要 `NSXPCConnectionPrivileged`（root 服务通常需要）。

### Step 3：枚举 selector 与参数类型

**目的**：把调用面缩到「有副作用且参数可控」的少数 selector，减少无效尝试。

**命令**：

```bash
BIN=/Library/PrivilegedHelperTools/com.vendor.helper
otool -ov "$BIN" | grep -E 'name +0x[0-9a-f]+' | awk '{print $NF}' | sort -u | head -60
otool -l "$BIN" | grep -A2 LC_BUILD_VERSION   # 看部署目标，判断可用 API
```

**失败分支**：`otool -ov` 无输出（strip 或纯 Swift）→ 用 `class-dump`/`jtool2 --objc`；仍为空则在 `lldb` 里断 `-[NSXPCInterface setClasses:forSelector:argumentIndex:ofReply:]`，运行时能直接看到服务端注册的 selector 与允许的类。

### Step 4：构造最小调用并验证原语

**目的**：先打无副作用 selector（`version`/`ping`）拿到返回值，再升级到有副作用调用，确认参数类型与错误路径。

**命令**：

```objc
[proxy getVersionWithReply:^(NSString *v) { NSLog(@"v=%@", v); }];
NSData *probe = [@"ok" dataUsingEncoding:NSUTF8StringEncoding];
[proxy writeFileAtPath:@"/tmp/xpc_probe" data:probe withReply:^(BOOL ok) { NSLog(@"ok=%d", ok); }];
```

**失败分支**：抛 `NSInvalidArgumentException` 或在 `initWithCoder:` 里崩 → 参数类不在服务端白名单，改用基础类型（`NSString`/`NSData`/`NSDictionary`）或服务端声明的自定义 `NSSecureCoding` 类；方法返回 `errSecAuthFailed` → 服务端在方法内部二次校验了调用者，回 Step 2 用 audit token 视角重新判断。

### Step 5：取证与检测面核对

**目的**：留下可复核证据（日志、launchctl 状态、崩溃报告），证明「尝试了什么、被谁拒绝」。

**命令**：

```bash
log show --last 5m --predicate 'process == "com.vendor.helper"' --info | tail -40
sudo launchctl print system/com.vendor.helper | grep -E 'state|pid|runs|last exit'
ls -lt /Library/Logs/DiagnosticReports | head -5
```

**失败分支**：日志为空 → 统一日志级别不够或缺 `--info/--debug`，改用 `--predicate 'eventMessage CONTAINS "com.vendor.helper"'` 放宽；崩溃报告不在 `/Library` → 用户级服务写在 `~/Library/Logs/DiagnosticReports`，两处都要查。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价与检测面 |
| --- | --- | --- | --- |
| system LaunchDaemon 的 mach service | 服务落在 `/Library/LaunchDaemons` 且 root 运行 | 客户端必须用 `NSXPCConnectionPrivileged` 才能连 | launchd 日志按 label 全量可见 |
| per-user LaunchAgent | 服务只需用户权限 | 命名空间为 `gui/<uid>`，登出即消失 | 低；但无法在 ssh 会话里复现 |
| SMJobBless privileged helper | helper 与主 app 同 teamID、已公证 | 安装时一次性授权，之后调用稳定 | 需要用户输密码；签名与 `SMAuthorizedClients` 可审计 |
| 沙箱应用内的 XPC | app 带 `app-sandbox` entitlement | 需要 `temporary-exception.mach-lookup.global-name` | 例外直接写在签名里，静态可查 |
| `NSXPCListenerEndpoint` 反向通道 | 服务端把 endpoint 回传给客户端 | 连接方向反转，客户端成为被连方 | 客户端必须提供 listener，时序敏感 |
| Mach port 手工编解码 | 服务端不用 NSXPC（纯 libxpc 或 MIG） | 绕过 NSXPC 类白名单，需自行拼 `mach_msg` | 结构不符直接 `EXC_BAD_ACCESS`，调试成本高 |
| 分布式通知唤醒 + XPC | 服务只由 `NSDistributedNotificationCenter` 通知触发 | 通知名可枚举，先触发再连 | 通知面本身无鉴权，只影响启动时机 |
| `launchctl bootstrap` 注入自定义 plist | 目标机 root 且 `/Library` 可写 | 新增一个带 `MachServices` 的 label | 动的是持久化面，BTM/EDR 会提示 |
| URL scheme / `open -a` 触发 | 应用注册了 `CFBundleURLTypes` | 先由 LaunchServices 拉起进程，再走 XPC | 需要用户交互或 `open`，链路更长 |
| `Sockets` 字典的 socket activation | 服务用 unix/tcp socket 而非 mach port | 连接面变为路径或端口，可用 `lsof` 枚举 | 端口/路径可被扫描，暴露面更明显 |

选型建议：CTF 里优先找 per-user LaunchAgent——无需 root 即可注册，且 `~/Library/LaunchAgents` 可写；生产评估里优先看 SMJobBless helper，因为它跨重启稳定存在。

## 工具与脚本模板

1. `launchctl`：`print <domain>/<label>` 看 `mach-services`/`state`/`runs`；`bootstrap gui/$UID <plist>` 与 `bootout` 做注册与卸载；`print-disabled system` 看是否被禁用。所有写操作在 SIP 开启时只对 `/Library` 与 `~/Library` 生效。
2. `plutil`：`-p` 打印、`-extract MachServices json -o -` 精确取键、`-lint` 校验；比 `defaults read` 更适合二进制 plist。
3. `codesign`：`-dvvv` 看 Authority/TeamIdentifier/CDHash；`--entitlements :-` 导出 entitlement；`-r-` 打印 designated requirement；`--verify --deep --strict` 校验完整性。
4. `otool`：`-ov` 输出 ObjC 类与方法、`-l` 看 load commands（含 `LC_BUILD_VERSION`）、`-L` 看动态库依赖。
5. `nm`：`-m` 看 Objective-C 符号、`-u` 看未定义符号判断是否链接 libxpc、`-arch arm64` 指定切片。
6. `class-dump` / `jtool2 --objc`：strip 过的二进制还原类与方法名，前者对老式 ObjC 更友好，后者支持 arm64e。
7. `swift-demangle -simplified`：Swift 符号还原后 grep `xpc`，找 `@objc` 暴露面。
8. `log`：`stream --predicate` 实时、`show --last 10m --info` 回溯、`collect` 打包取证；子系统名比进程名更稳定。
9. `lldb`：`process attach --pid` 后断 `objc_exception_throw` 与 `-[NSXPCInterface setClasses:forSelector:argumentIndex:ofReply:]`，可看到运行时注册的 selector。
10. `fs_usage -w -f filesys <proc>`：确认 helper 实际写了哪些路径、是否被 `EPERM` 拦下（需 root）。
11. `eslogger`：macOS 13+ 随系统提供（路径以 `which eslogger` 为准），用 `eslogger exec open` 建进程/文件基线，补齐 launchd 日志看不到的行为。
12. `dtrace -n 'pid$target::xpc_connection_send_message*:entry'`：SIP 开启时对系统进程受限，仅实验室自编译目标可用。

下面这个脚本做「XPC 面盘点」：只读 plist、不调用外部命令、不改任何文件，用来快速判断哪台机器上存在可利用的 helper。

```python
#!/usr/bin/env python3
"""XPC 面体检：列出 launchd 注册的 MachServices 与其可执行文件属性。只读，不改系统。"""
import os
import plistlib
import stat
from pathlib import Path

DIRS = [
    Path("/System/Library/LaunchDaemons"),
    Path("/Library/LaunchDaemons"),
    Path("/Library/LaunchAgents"),
    Path.home() / "Library/LaunchAgents",
]

def load_job(path: Path):
    """解析 plist；二进制/损坏文件直接跳过，不让体检脚本中断。"""
    try:
        with path.open("rb") as f:
            return plistlib.load(f)
    except Exception as exc:                      # noqa: BLE001 - 体检要跑完全部文件
        print(f"[skip] {path}: {exc}")
        return None

def main() -> None:
    for root in DIRS:
        if not root.is_dir():
            continue
        for plist in sorted(root.glob("*.plist")):
            job = load_job(plist)
            if not isinstance(job, dict) or "MachServices" not in job:
                continue
            args = job.get("ProgramArguments") or []
            prog = job.get("Program") or (args[0] if args else "?")
            st = os.stat(plist)
            print(f"{plist}")
            print(f"  label={job.get('Label')} program={prog}")
            print(f"  owner_uid={st.st_uid} world_writable={bool(st.st_mode & stat.S_IWOTH)}")
            for name, cfg in (job["MachServices"] or {}).items():
                print(f"  mach-service: {name} cfg={cfg}")
            if prog != "?" and not Path(prog).exists():
                print("  [!] program 不存在：SIP 保护路径、已卸载或相对路径")

if __name__ == "__main__":
    main()
```

判读方式：`mach-service` 出现在第三方 label 且 `program` 位于 `/Library/PrivilegedHelperTools`，基本就是 SMJobBless helper；`world_writable=True` 的 plist 属于配置错误，值得单独记录。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 客户端 invalidation 立刻触发，code 3 | 名字未注册或作用域错（system 与 gui 混用） | 两个域各跑一次 `launchctl print <domain>/<label>` 对比 |
| 连接建立后马上 interrupted | `shouldAcceptNewConnection:` 返回 NO（校验失败） | `log stream --predicate 'process == "helper"'` 看服务端拒绝日志 |
| 报 `NSCocoaErrorDomain 4099` | 端口在但服务进程没起来 | `launchctl print system/<label>` 的 `pid`/`state` 为空 |
| 调用返回成功但文件没写 | 不是 XPC 问题，是 helper 自身被沙箱或权限挡住 | `sudo fs_usage -w -f filesys helper` 看是否有 `EPERM` |
| 崩溃栈停在 `_xpc_connection_mach_message_send` | 消息体与协议不符（类型/长度错） | `lldb` 里 `po xpc_get_type(msg)` 与协议定义对比 |
| 抛 `NSInvalidArgumentException` 于 `initWithCoder:` | 参数类不在 `NSXPCInterface` 白名单 | 服务端断 `classesForSelector:argumentIndex:ofReply:` |
| 改了 `/System` 下 plist 但行为不变 | SSV 只读，改动落在数据卷同名路径 | `mount | grep ' / '` 看 sealed，`ls -lO` 看 `restricted` |
| 签名校验通过但仍被拒 | 用 PID 校验遇到复用，或 requirement 写的是旧 bundle id | 改用 audit token 的 `pidversion`，`codesign -r-` 复核 requirement |

## 进阶方向

- Sequoia 15 的 BTM 提示是否覆盖「已存在但被替换内容」的 plist（新增可见、替换是否可见）——**未验证**，需要在 15.x 上做替换实验并对比系统设置条目。
- EndpointSecurity 后续版本是否补上 XPC 级事件——**未验证**，以 `EndpointSecurity/ESTypes.h` 的枚举为准，不要凭博客结论下判断。
- Swift 并发服务里 actor 隔离与 XPC 回调重入对竞争窗口的影响，尤其是 `exportedObject` 上的异步方法——**未验证**。
- TCC 责任进程变更后，helper 代客户端访问用户数据时授权是否随父进程重置——**未验证**，需要在 15/26 上分别测。
- 大量第三方安全软件用同一个 helper 承载多种能力，其 selector 面随版本变化极快，值得建立「版本 → selector 集合」的对照表。

## 参考来源

- [NSXPCConnection - Apple Developer Documentation](https://developer.apple.com/documentation/foundation/nsxpcconnection) （访问于 2026-12-14）
- [Creating XPC Services - Apple 归档文档](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html) （访问于 2026-12-14）
- [Creating Launch Daemons and Agents - Apple 归档文档](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) （访问于 2026-12-14）
- [apple-oss-distributions/libxpc](https://github.com/apple-oss-distributions/libxpc) （访问于 2026-12-14）
- [apple-oss-distributions/launchd](https://github.com/apple-oss-distributions/launchd) （访问于 2026-12-14）
- [MITRE ATT&CK T1559 - Inter-Process Communication](https://attack.mitre.org/techniques/T1559/) （访问于 2026-12-14）
- [MITRE ATT&CK T1543.001 - Launch Agent](https://attack.mitre.org/techniques/T1543/001/) （访问于 2026-12-14）
- [Apple Platform Security Guide](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-14）
