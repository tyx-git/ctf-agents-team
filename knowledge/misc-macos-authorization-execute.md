---
title: "CTF Misc - AuthorizationExecuteWithPrivileges 提权"
categories: ["misc"]
topics: ["Authorization Services", "AuthorizationExecuteWithPrivileges", "security_authtrampoline", "authd 日志", "SMJobBless 与 SMAppService"]
signals: ["二进制导入 _AuthorizationExecuteWithPrivileges", "进程树出现 /usr/libexec/security_authtrampoline", "authd 记录 system.privilege.admin 请求", "helper 位于用户可写目录", "osascript 带 with administrator privileges", "SecurityAgent 授权框由后台进程触发", "同一 right 在 timeout 窗口内复用"]
load_when: "遇到 macOS app 或 pkg 以管理员授权执行 helper、需要判断 AuthorizationExecuteWithPrivileges 当前是否仍可用、或要定位 authd 与 SecurityAgent 证据时加载。"
---

# CTF Misc - AuthorizationExecuteWithPrivileges 提权

> **适用版本**：macOS 10.7–15（Sonoma 14 / Sequoia 15）；macOS 26 Tahoe 的可用性以实测为准
> **最后更新**：2026-12-14
> **覆盖**：Authorization Services 授权流、AEWP 的 trampoline 执行链、可写 helper 的利用条件、authd 与 SecurityAgent 取证
> **参考**：Apple Security 框架文档、MITRE ATT&CK 与 2023–2026 公开研究；具体版本行为以本机实测为准
> **边界**：与 `knowledge/misc-macos-tcc-gatekeeper.md` 的分工是该文讲 TCC/Gatekeeper/quarantine 的用户授权面，本文只讲 Authorization Services 的 root 执行链；`knowledge/misc-macos-osascript-clickfix.md` 讲 osascript 诱导链，本文不重复 ClickFix。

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

先确认「是不是 AEWP」，再确认「谁在什么路径上以 root 执行」。两者都成立才有提权面；只看 API 名会把普通安装器误判成漏洞。

1. 目标 Mach-O 的未定义符号里出现 `_AuthorizationExecuteWithPrivileges`、`_AuthorizationCreate`、`_AuthorizationCopyRights`（`nm -u` 或 `otool -Iv`）。
2. 运行期进程树出现 `/usr/libexec/security_authtrampoline`，父进程是普通用户态 app，而不是 `installer` 或 `softwareupdated`。
3. 统一日志中 `authd` 记录对 `system.privilege.admin` 的请求，或出现 `AuthorizationExecuteWithPrivileges` 字样（`log show --predicate 'process == "authd"'`）。
4. `/var/log/install.log` 在提权动作前后出现安装记录，但当前动作并非 `installer` 发起（install.log 只覆盖 Installer 路径）。
5. 被执行的 helper 落在 `/tmp`、`/Users/Shared`、`~/Library/Application Support`、`/Applications/*.app/Contents/Resources` 等用户可写位置。
6. helper 的父目录 world-writable（`drwxrwxrwx`），或 helper 本身属于当前用户（`ls -l` 显示属主非 root）。
7. app 的脚本、Info.plist 或内嵌 AppleScript 中出现 `with administrator privileges`，且没有链接 Authorization 符号。
8. 授权弹窗文案是 “wants to make changes”，但发起进程没有前台窗口、不是 System Settings 或 Installer。
9. 同一 right 在短时间内连续成功两次，第二次没有弹窗（授权缓存窗口内复用）。
10. `SecurityAgent` 进程存在但当前没有可见的授权对话框（后台触发或窗口在另一会话）。

## 核心知识点

### 授权原语：AuthorizationRef 与 right

Authorization Services 的核心不是“弹窗”，而是 right 的申请与授予。调用方先拿 `AuthorizationRef`，再对具体 right 调 `AuthorizationCopyRights`，最后由 API 消费这个授权。

- `AuthorizationCreate` 只创建引用，不授予任何权限；`kAuthorizationFlagDefaults` 表示先不做交互。
- `AuthorizationCopyRights` 用 `kAuthorizationFlagInteractionAllowed` 允许弹窗，用 `kAuthorizationFlagExtendRights` 请求尚未持有的 right，用 `kAuthorizationFlagPreAuthorize` 预授权。
- 常见 right 是 `system.privilege.admin`；自定义 right（如 `com.example.installer`）可在 authdb 里定义 `class`、`rule`、`timeout`。
- 授权成功后 right 会缓存在 `AuthorizationRef` 与会话中；`AuthorizationFree(authRef, kAuthorizationFlagDestroyRights)` 可主动销毁。
- authdb 的 right class 常见有 `allow`、`deny`、`rule`、`evaluate-mechanisms`；`rule` 再引用 `authenticate-admin` 等规则。
- 只读查看：`security authorizationdb read system.privilege.admin`，输出是 plist，字段以本机为准。

AEWP 不是“绕过授权”，而是“用已获得的授权以 root 执行一个工具”。因此题目的关键通常在：授权是否已经发生、目标工具路径是否可控、执行时有没有二次校验。

### AuthorizationExecuteWithPrivileges 的执行链

调用 `AuthorizationExecuteWithPrivileges(authRef, toolPath, options, argv, &pipe)` 后，真正的 root 执行由 Apple 的 trampoline 完成，而不是调用进程自己 `setuid`。

1. 调用进程把 tool 路径、argv 和 AuthorizationRef 交给系统。
2. 系统拉起 `/usr/libexec/security_authtrampoline`，由它与 `authd` 核对 right。
3. 核对通过后，trampoline 以 root 身份 `exec` 目标工具；工具的 stdout 可通过返回的 `FILE *` 读取。
4. 目标工具继承调用方的环境变量与当前工作目录（是否剥离 `DYLD_*` 取决于目标二进制的 setuid/受限标志，需实测）。
5. 目标工具退出后 trampoline 结束；调用方仍需 `AuthorizationFree` 释放引用。

Apple 文档明确提醒该函数 deprecated，且**不对目标二进制做校验**。这既是它仍被大量 updater 使用的原因，也是“可写 helper”类问题的根因：授权弹窗保护的是“这一次 root 执行”，不是“这个路径未来还是不是同一个文件”。

### 授权数据库与缓存窗口

授权策略落在 `/var/db/auth.db`，日常通过 `security authorizationdb` 读写，不要直接改 SQLite。

- `security authorizationdb read <right>` 输出 plist；`write` 从 stdin 接收新 plist，需要 root。
- `system.privilege.admin` 常引用 `authenticate-admin` 规则；`timeout` 字段决定授权复用窗口，语义与单位以 `man authorizationdb` 为准。
- 同一 right 在窗口内再次请求通常不再弹窗；这解释了“第一次有框、第二次静默 root”的现象。
- `class = evaluate-mechanisms` 的 right 会走 SecurityAgent 插件机制链，属于另一条面（见相邻登录插件文档）。
- 修改 authdb 会影响全机授权行为，CTF 中应先备份 `security authorizationdb read <right> > right.plist`。
- `authd` 是授权判断与缓存的观察点；`SecurityAgent` 是 UI 与机制执行点，两者日志要分开看。

排查“为什么没弹窗”时，先看 right 是否已缓存，再看调用方是否用了 `kAuthorizationFlagPreAuthorize`，最后才怀疑 API 失效。

### 可写 helper 的利用条件

AEWP 本身不检查 helper 的属主、签名或路径。只要下面任一条成立，就存在“授权一次、执行任意内容”的窗口。

- helper 直接位于用户可写目录，例如 `~/Library/Application Support/<vendor>/updater`。
- helper 所在目录可写，攻击者可先删后建同名文件（目录权限比文件权限更关键）。
- helper 是指向用户可写路径的符号链接，或路径中间某级目录可被替换。
- helper 是脚本，`#!` 解释器或脚本内 `source` 的相对路径落在可写目录。
- helper 通过 `@rpath`/`@loader_path` 加载同目录 dylib，而该目录可写。
- 调用方在授权后、exec 前有可观测的时间窗（下载、解压、校验），可被替换或竞态。

约束同样明确：仍然需要一次成功的授权（用户输入管理员密码或已缓存 right）；SIP 开启时 root 也改不了 `/System`、`/usr` 等受保护路径；TCC 保护的资源仍受 TCC 约束。AEWP 给的是 root，不是 SIP/TCC 豁免。

### 时效性：当前版本窗口与失效分层

| 状态 | 机制或说法 | 年份/版本锚点 | 判定 |
|---|---|---|---|
| 仍然成立 | AEWP 仍能弹 SecurityAgent 管理员授权并执行 root | 10.7（2011）标记 deprecated；Sonoma 14（2023）、Sequoia 15（2024）公开测试仍可用 | 以本机运行时符号与实测为准，Apple 未宣布移除 |
| 仍然成立 | `security_authtrampoline` 仍是执行链的一环 | 10.7–15 | 进程树与 authd 日志可直接观察 |
| 条件可用 | 可写 helper 替换 | 全版本 | 需要一次授权或窗口内已缓存 right；路径必须可写 |
| 条件可用 | 自定义 right + `evaluate-mechanisms` 静默放行 | 10.7+ | 需 root 改 authdb；属于配置面而非 API 漏洞 |
| 窗口收窄 | 新软件用 AEWP 会被公证/评审质疑 | macOS 13（2022）起 SMAppService 成为首选 | 不是硬阻断，但默认路径转向 launchd helper |
| 已失效 | 直接改 `/etc/authorization` 明文 plist 的旧写法 | 10.7 起迁移到 auth.db | 旧题脚本照抄会读不到策略 |
| 仅历史题 | 假设 AEWP 无需任何用户交互即可 root | 10.7 之前的部分示例 | 现代系统必须有授权或预授权 |

### 与 SMJobBless、SMAppService 的分界

三者都能拿到 root 执行，但生命周期和取证点完全不同，CTF 里别混。

- AEWP：一次性执行，不安装常驻 job；证据在 `security_authtrampoline`、`authd`、调用方进程树。
- SMJobBless：安装 launchd privileged helper，helper 需签名且与宿主同 team；证据在 `/Library/LaunchDaemons/*.plist`、`launchctl print system/<label>`。
- SMAppService（macOS 13+）：`daemon(plistName:)` 或 `agent` 注册；证据在 launchd 域、app 的注册状态与 `launchctl print`。
- `osascript ... with administrator privileges`：由 AppleScript 触发授权，调用方通常不链接 Authorization 符号；证据在 `osascript` 的 argv。
- `installer`/pkg 的 `postinstall`：走 Installer 授权；证据在 `/var/log/install.log` 与 `installer` 进程。

若目标用了 SMJobBless/SMAppService，去找 plist 与签名，而不是继续在二进制里搜 AEWP。

## 攻击链与解题流程

### Step 1：静态确认 AEWP 调用面

**目的**：确认目标是否真的链接 Authorization Services，以及调用发生在哪个可执行文件。

**命令**：

```bash
APP="/Applications/Target.app"
BIN="$APP/Contents/MacOS/Target"
nm -u "$BIN" | grep -i authorization
strings -a "$BIN" | grep -E 'security_authtrampoline|administrator privileges|system\.privilege\.admin'
codesign -dv --entitlements :- "$APP" 2>&1 | head -40
```

**失败分支**：`nm: no symbols` 说明二进制被 strip 或为 fat 包，改用 `lipo -info` 选架构后 `otool -arch arm64 -Iv`，或直接 `strings -a`；完全没有 Authorization 符号时转查 `osascript`、`installer`、`SMAppService` 三条路径。

### Step 2：定位 helper 路径与权限

**目的**：找出授权后真正被 root 执行的文件，判断路径是否可控。

**命令**：

```bash
strings -a "$BIN" | grep -E '^/(tmp|Users|Applications|Library)/' | sort -u
# 对每个候选路径
ls -ldO "/path/to/helper" "/path/to/parent"
stat -f '%Su %Sp %N' "/path/to/helper"
```

**失败分支**：路径在运行时拼接、strings 看不到时，用 `sudo fs_usage -w -f filesys | grep -i target` 或 `log stream` 配合触发一次更新；只看到 `@rpath` 时用 `otool -l` 查 `LC_RPATH`，判断是否落在可写目录。

### Step 3：复现授权并抓执行链

**目的**：在隔离环境触发一次授权，确认 trampoline、SecurityAgent、authd 的实际顺序。

**命令**：

```bash
sudo log stream --predicate 'process == "authd" OR process == "SecurityAgent"' --info --debug &
open -a "$APP"
ps -axo pid,ppid,user,command | grep -E 'security_authtrampoline|SecurityAgent' | grep -v grep
```

**失败分支**：日志被隐私保护而看不到参数时，改用 `ps` 进程树与 `sudo log show --last 5m --info`；完全没有 `security_authtrampoline` 但确实 root 执行，说明走的是 `sudo`、`osascript`、launchd 或 Installer，回到 Step 1 重新分类。

### Step 4：在靶场验证可写性

**目的**：确认“授权后执行的是路径上的当前文件”，而不是内置校验过的副本。仅在隔离 VM、授权范围内做。

**命令**：

```bash
mkdir -p /tmp/aewp-lab
cp /usr/bin/id /tmp/aewp-lab/helper
chmod 755 /tmp/aewp-lab/helper
# 触发目标 app 的更新/安装动作，观察弹窗后 helper 是否以 root 运行
ps -axo pid,ppid,user,command | grep aewp-lab
```

**失败分支**：返回 `-60031`（`errAuthorizationToolExecuteFailure`）多为路径不可执行、架构不符或文件不存在，用 `file` 与 `ls -l` 核对；返回 `-60005` 是策略拒绝，查 `security authorizationdb read`；弹窗后仍以当前用户运行，说明 helper 只是被调用方 fork，不是 AEWP 执行。

### Step 5：取证与对账

**目的**：把进程树、授权日志、安装日志对齐到同一时间线，形成可复现结论。

**命令**：

```bash
log show --last 15m --info --predicate 'process == "authd"' | grep -iE 'privilege|authoriz'
ps -axo pid,ppid,user,command | grep -E 'security_authtrampoline|Target'
ls -lO /var/log/install.log 2>/dev/null
csrutil status
```

**失败分支**：`install.log` 不存在或无记录，说明不是 Installer 路径，不要硬把它当证据；时间线对不上时先校准时区（`sudo systemsetup -gettimezone`）与日志窗口，再查是否被日志轮转覆盖。

## 常见变体与绕过

### 变体 1：osascript 管理员执行

机制差异：不直接链接 AEWP，而是 `osascript -e 'do shell script "..." with administrator privileges'`，由 AppleScript 触发同一类授权 UI。检测差异：看 `osascript` 的 argv 与父进程，而不是看目标 app 的导入符号。

### 变体 2：预授权 right 静默执行

机制差异：调用方先用自定义 right 完成一次授权，后续 AEWP 在同一 `AuthorizationRef` 上不再弹窗。检测差异：authdb 中出现非系统 right，且 authd 日志显示该 right 被重复消费。

### 变体 3：SMJobBless 常驻 helper

机制差异：安装 launchd privileged helper，后续由 launchd 拉起，不再经过 AEWP。检测差异：`/Library/LaunchDaemons` 新 plist、`launchctl print system/<label>`、helper 与宿主 team 是否一致。

### 变体 4：SMAppService 注册 daemon

机制差异：macOS 13+ 用 `SMAppService.daemon(plistName:)` 注册，安装与启动分离。检测差异：app 的注册状态、launchd 域中的 job、以及是否需要用户批准登录项。

### 变体 5：Installer postinstall

机制差异：pkg 的 `postinstall` 由 Installer 以 root 执行，不经过 AEWP。检测差异：`/var/log/install.log`、`installer` 进程、pkg 的签名与 notarization。

### 变体 6：sudo + SUDO_ASKPASS

机制差异：无 TTY 场景用 `sudo -A` 配合图形 askpass，弹窗来自 askpass 而非 SecurityAgent。检测差异：`sudo` 进程、`SUDO_ASKPASS` 环境、`/etc/sudoers` 时间戳。

### 变体 7：脚本型 helper

机制差异：AEWP 目标是 `#!/bin/sh` 脚本，root 执行的是解释器，脚本内容与相对路径都可被替换。检测差异：`/bin/sh` 子进程的 argv 指向可写脚本，且父进程是 trampoline。

### 变体 8：helper 的 dylib 劫持

机制差异：helper 自身签名合法，但从可写目录加载 `@rpath` 依赖。检测差异：`otool -L` 的 `@rpath` 解析结果落在用户目录，`fs_usage` 可见 open 顺序。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `nm -u` / `otool -Iv` | 查 Authorization 未定义符号 | fat 包先 `lipo -info` |
| `strings -a` | 找 helper 路径、提示语、right 名 | 结合 `sort -u` 降噪 |
| `codesign -dv --entitlements :-` | 看签名、team、entitlements | 判断是否沙箱、是否可加载插件 |
| `spctl -a -vv` | 评估 Gatekeeper 状态 | 与提权面分开看 |
| `security authorizationdb read` | 读 right 策略 | 只读，先备份再改 |
| `log stream/show` | authd、SecurityAgent 时间线 | 需 `--info --debug` |
| `ps -axo` | trampoline 与子进程 | 注意 PPID 链 |
| `fs_usage` | 运行时文件访问 | 需 root，输出量大 |
| `launchctl print` | SMJobBless/SMAppService 对账 | `system/<label>` 域 |
| `plutil -p` | 解析 plist | 读 authdb 导出的 plist |
| Hopper / Ghidra | 逆向调用点 | 关注 AEWP 前后的路径构造 |
| `csrutil status` | SIP 状态 | 解释“root 仍 EPERM” |

只读扫描脚本（不执行目标，只调用 `nm`/`strings`/`stat`）：

```python
#!/usr/bin/env python3
"""只读扫描 app bundle：Authorization 符号 + 可疑 helper 路径。"""
import os
import re
import subprocess
import sys

def out(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return ""

def writable_parent(path):
    d = os.path.dirname(path)
    while d and d != "/":
        try:
            if os.stat(d).st_mode & 0o002:
                return d
        except OSError:
            pass
        d = os.path.dirname(d)
    return None

app = sys.argv[1]
for root, _, files in os.walk(app):
    for name in files:
        path = os.path.join(root, name)
        if "/Contents/MacOS/" not in path and not path.endswith(".dylib"):
            continue
        undef = out("nm", "-u", path)
        hits = [l for l in undef.splitlines() if "Authorization" in l]
        text = out("strings", "-a", path)
        tra = "security_authtrampoline" in text
        if hits or tra:
            print(f"[+] {path}")
            for h in hits:
                print(f"    sym: {h.strip()}")
            for p in sorted(set(re.findall(r"/(?:tmp|Users|Applications|Library)/[^\s\"']+", text))):
                wp = writable_parent(p)
                if wp:
                    print(f"    path: {p}  (writable parent: {wp})")
```

用法：`python3 scan_aewp.py /Applications/Target.app`。脚本只读，不触发授权、不修改文件。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 第一次弹窗，第二次静默 root | right 在 timeout 窗口内被缓存 | `security authorizationdb read system.privilege.admin` 看 `timeout`；authd 日志看复用 |
| 返回 `-60005` | 策略拒绝（deny 或 rule 不满足） | 读对应 right 的 `class`/`rule`，确认调用者是否 admin |
| 返回 `-60006` | 用户取消授权 | 看 SecurityAgent 日志与弹窗关闭时间 |
| 返回 `-60031` | 目标工具无法 exec（路径、权限、架构） | `file`、`ls -l`、`lipo -info` 三项交叉 |
| root 执行成功但写 `/System` 失败 | SIP 保护，AEWP 不豁免 | `csrutil status`；`ls -ldO /System`；预期 `Operation not permitted` |
| 看到弹窗但进程树无 trampoline | 走的是 osascript/Installer/launchd | `ps` 找 `osascript`、`installer`、`launchd` 父链 |
| 替换 helper 后仍执行旧逻辑 | 目标被缓存、复制到临时目录或校验后使用 | `fs_usage` 看真实 open 路径；查 app 是否先拷贝到 `/private/var/folders` |
| 签名后 AMFI 仍拒绝 | 目标宿主启用 library validation，插件/库签名不匹配 | `codesign -dv`；`log show` 搜 `AMFI` |

## 进阶方向

1. 在隔离 VM 对比 macOS 14、15、26 上 AEWP 的弹窗文案、authd 日志字段与缓存时长，形成版本矩阵。
2. 用 EndpointSecurity 的 `ES_EVENT_TYPE_NOTIFY_EXEC` 观察 trampoline → helper 的 exec 链，验证 PPID 与签名信息。
3. 研究 SMJobBless 与 SMAppService 的注册差异，比较两者的授权 UI、launchd 域与卸载残留。
4. 分析一个真实 updater 的授权 right 设计，判断它是否把“安装”与“每次更新”拆成不同 right。
5. 复现“可写目录 + 符号链接”类竞态，记录授权到 exec 之间的时间窗与可观测事件。
6. 阅读 Apple 的 Authorization Services 文档与 authdb 的 plist 结构，整理 right class 的判定顺序。

## 参考来源

- [MITRE ATT&CK T1548.004 — Elevated Execution with Prompt](https://attack.mitre.org/techniques/T1548/004/)（访问于 2026-12-14）
- [AuthorizationExecuteWithPrivileges | Apple Developer Documentation](https://developer.apple.com/documentation/security/1540038-authorizationexecutewithprivileg)（访问于 2026-12-14）
- [Death by 1000 installers; it's all broken! — Patrick Wardle](https://speakerdeck.com/patrickwardle/defcon-2017-death-by-1000-installers-its-all-broken)（访问于 2026-12-14）
- [Tearing Apart the Undetected (OSX) Coldroot RAT — Objective-See](https://objective-see.com/blog/blog_0x2A.html)（访问于 2026-12-14）
- [New macOS Malware Variant of Shlayer (OSX) Discovered — VMware Carbon Black](https://blogs.vmware.com/security/2020/02/vmware-carbon-black-tau-threat-analysis-shlayer-macos.html)（访问于 2026-12-14）
- [STPrivilegedTask — GitHub](https://github.com/sveinbjornt/STPrivilegedTask)（访问于 2026-12-14）
- [ServiceManagement | Apple Developer Documentation](https://developer.apple.com/documentation/servicemanagement)（访问于 2026-12-14）
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web)（访问于 2026-12-14）
