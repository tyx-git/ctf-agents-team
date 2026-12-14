---
title: "CTF Misc - DirectoryService 插件加载"
categories: ["misc"]
topics: ["DirectoryService 插件", "dsplug", "opendirectoryd", "dspluginhelperd", "Open Directory 节点"]
signals: ["/Library/DirectoryServices/PlugIns 出现 .dsplug", "dspluginhelperd 进程加载第三方 bundle", "opendirectoryd 日志报插件加载失败", "dscl 查询出现合成用户或节点", "插件 bundle 签名或架构异常", "开机后新增本地目录节点", "插件二进制含目录服务 API 符号"]
load_when: "遇到 /Library/DirectoryServices/PlugIns 下的 .dsplug、opendirectoryd/dspluginhelperd 异常加载、或需要判断 macOS 目录服务插件持久化面时加载。"
---

# CTF Misc - DirectoryService 插件加载

> **适用版本**：macOS 10.6–15（旧插件由 opendirectoryd/dspluginhelperd 兼容层承载，接管版本以本机实测为准）；macOS 26 Tahoe 以实测为准
> **最后更新**：2026-12-14
> **覆盖**：dsplug bundle 结构、opendirectoryd 与 dspluginhelperd 的加载链、节点注册与查询触发、持久化取证
> **参考**：Elastic 检测规则、Apple 平台安全文档、2024–2026 公开研究
> **边界**：与 `knowledge/misc-macos-securityagent-plugins.md` 的分工是该文讲登录授权机制链与 SecurityAgent 插件，本文讲目录服务节点插件；`knowledge/misc-macos-endpointsecurity.md` 讲 ES 遥测框架，本文不重复。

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

DirectoryService 插件是“目录节点提供者”，不是登录 UI。它被加载后可以响应用户/组查询，因此检测点集中在目录、进程与查询结果三处。

1. `/Library/DirectoryServices/PlugIns` 下出现新的 `.dsplug`，或已有 bundle 的 mtime 与系统更新时间不符。
2. `ps -axo` 出现 `/usr/libexec/dspluginhelperd`，且其子进程/加载路径指向第三方 bundle。
3. 统一日志中 `opendirectoryd` 或 `dspluginhelperd` 出现加载第三方插件的路径、bundle 名或失败原因。
4. `dscl /Search -list /Users` 或 `dscacheutil -q user` 出现本机没有创建过的用户。
5. `dscl localhost -list /` 出现陌生节点名，或 `odutil show modules` 列出非系统模块。
6. 插件 bundle 的签名缺失、team 异常，或可执行文件架构与当前系统不符（`file`/`lipo -info`）。
7. 插件可执行文件包含目录服务 API、XPC、`CFBundle` 相关字符串，或直接引用 `/Library/DirectoryServices`。
8. 开机后 `opendirectoryd` 的启动时间与插件加载日志紧邻，且此前没有用户登录。
9. 删除插件后节点/用户仍存在一段时间，说明缓存或未重启导致旧状态残留。
10. 插件 bundle 内出现网络客户端、凭据读取或写文件逻辑，而不是纯目录查询。

## 核心知识点

### 目录服务架构：opendirectoryd 与插件

macOS 的目录查询由 `opendirectoryd` 统一承接，第三方插件是它的一种“节点后端”。

- 10.6 及更早：`DirectoryService` 守护进程在进程内加载 `.dsplug`，插件崩溃会拖垮目录服务。
- 现代版本：`opendirectoryd` 承接目录查询，系统模块改为 XPC 服务，第三方旧插件通过 `dspluginhelperd` 以独立进程承载（接管发生的具体版本以本机实测为准）。
- 旧插件路径仍是 `/Library/DirectoryServices/PlugIns/*.dsplug`，由 helper 扫描并加载，加载失败不会直接杀死 `opendirectoryd`。
- 系统自带模块位于 `/System/Library/OpenDirectory/Modules`（以本机为准），受 SIP 保护，第三方不应写这里。
- `opendirectoryd` 负责调度与缓存；`dspluginhelperd` 负责把旧 ABI 插件隔离到独立进程。
- Apple 长期将 DirectoryService 插件标为 deprecated，兼容层一直保留到 2024–2026 的版本。

### dsplug 的 bundle 结构与加载条件

`.dsplug` 本质是可加载 bundle，名字和内部可执行文件必须匹配，否则 helper 找不到入口。

- 目录：`<Name>.dsplug/Contents/MacOS/<Name>` 与 `Contents/Info.plist`；`CFBundlePackageType` 常见为 `BNDL`。
- `Info.plist` 至少要有 `CFBundleIdentifier`、`CFBundleExecutable`、`CFBundlePackageType`；缺 `CFBundleExecutable` 时按 bundle 名推断，容易失败。
- 插件导出目录服务工厂符号，由 `dspluginhelperd` 在加载时解析；具体符号名随 SDK 版本变化，以 `nm -gU` 与旧版头文件为准。
- 加载时机：系统启动时扫描目录；`opendirectoryd` 崩溃重启后也会重新扫描。
- 触发时机：插件注册节点后，只有当查询命中该节点时才可能执行到查询回调；纯加载回调则在加载时运行。
- 插件运行身份是 root（helper 由系统拉起），但受 helper 的 library validation/签名策略约束。
- 不是 launchd job，不出现在 `launchctl list`；也不会被 `pluginkit` 管理。

### 节点、查询与代码触发点

理解“什么时候执行”比“怎么编译”更重要，CTF 里经常是懒加载导致“放了但没跑”。

- 插件在加载时向 `opendirectoryd` 注册节点名；节点名由插件自身决定，冲突时后加载者可能失败。
- 查询路径：`dscl`/`dscacheutil`/系统 API → `opendirectoryd` → 命中节点 → helper 中的插件回调。
- `dscl .` 只查本地节点；要看全部节点用 `dscl /Search` 或 `dscl localhost`。
- `dscacheutil -q user -a name <name>` 会触发按名查询，比全量 `-list` 更适合验证单点。
- 缓存会掩盖变化：`dscacheutil -flushcache` 可清缓存，但不会重新加载插件。
- 若插件只在加载回调里执行，重启/重启目录服务即可触发；若在查询回调里执行，必须构造命中查询。
- 插件返回的记录会进入系统用户/组解析，可能影响 `id`、`sudo`、文件属主显示。

### 与 PAM、SecurityAgent 插件的差异

三者都能接触认证/身份，但钩子点完全不同，别拿 PAM 经验硬套 macOS。

- PAM：可堆叠的认证模块，服务在认证时显式调用 `pam_*`；macOS 的 `loginwindow` 不走 PAM，PAM 主要服务 `sshd`、`sudo` 等（以 `/etc/pam.d` 为准）。
- SecurityAgent 插件：参与授权 right 的机制链，在登录窗口/授权对话框里运行，见相邻文档。
- DirectoryService 插件：提供目录节点与记录查询，影响“系统认为有哪些用户/组”，不直接画登录 UI。
- 组合面：dsplug 可以伪造一个用户，SecurityAgent 插件可以改授权流程，两者叠加会同时改变“身份”和“授权”。
- 检测面：PAM 看 `/etc/pam.d` 与 `pam.d` 配置；SecurityAgent 看 authdb；dsplug 看插件目录、helper 进程与目录查询结果。

### 时效性：当前版本窗口与失效分层

| 状态 | 机制或说法 | 年份/版本锚点 | 判定 |
|---|---|---|---|
| 仍然成立 | `/Library/DirectoryServices/PlugIns` 仍是旧插件扫描路径 | 10.6–15；2025 年的 Elastic 规则仍以此路径为检测点 | 目录存在即说明兼容层未移除 |
| 仍然成立 | 第三方插件由 `dspluginhelperd` 独立进程承载 | 现代版本 | `ps` 与日志可直接观察 |
| 条件可用 | 开机自动加载并执行插件代码 | 全版本 | 需 root 写入、签名/架构可被接受 |
| 条件可用 | 通过查询回调触发恶意逻辑 | 全版本 | 需命中节点；懒加载会误导“没执行” |
| 窗口收窄 | 往系统模块目录写 XPC 模块 | SIP 开启时 | `/System` 受保护，需关闭 SIP，CTF 外不可行 |
| 已失效 | 10.6 时代 DirectoryService 进程内加载的假设 | 现代版本 | 现代系统看不到 `DirectoryService` 守护进程 |
| 仅历史题 | 依赖未签名 bundle 在 SIP 开启系统上加载 | 10.11+ SIP、后续 AMFI 强化 | 现代版本需实测，很多环境直接拒绝 |

### 权限、签名与 SIP

dsplug 的“能写进去”和“能被加载”是两件事，失败时要分开排查。

- 写 `/Library/DirectoryServices/PlugIns` 需要 root；普通用户安装器必须先提权。
- 该路径不属于 SIP 的 `/System` 保护区，root 可以创建文件；但 helper 可能启用 library validation，要求插件签名与预期一致。
- Apple Silicon 上还要匹配 arm64/arm64e 架构；只带 x86_64 的旧插件在纯 arm64 进程里加载失败。
- 插件的依赖库若使用 `@rpath` 且落在可写目录，可能先于签名校验被解析，形成二次面。
- 加载失败通常只影响该插件，不会让整机目录服务崩溃；这使攻击者可以反复试错而不易被发现。
- 取证时要同时看文件层（谁写的、签名、mtime）、进程层（helper 是否加载）与结果层（目录里多了什么）。

## 攻击链与解题流程

### Step 1：枚举插件目录与 helper

**目的**：确认兼容层是否存在、当前有没有第三方插件、helper 是否在跑。

**命令**：

```bash
ls -la /Library/DirectoryServices/PlugIns 2>/dev/null
file /usr/libexec/dspluginhelperd 2>/dev/null
ps -axo pid,ppid,user,command | grep -E 'dspluginhelperd|opendirectoryd' | grep -v grep
```

**失败分支**：目录不存在说明该系统已移除兼容层，转查 XPC 模块；`dspluginhelperd` 不存在时不要假设插件一定不加载，先看 `opendirectoryd` 日志；`ps` 无输出但目录有插件，可能尚未到加载时机，重启后再看。

### Step 2：解析 bundle 与签名

**目的**：判断插件是否具备被 helper 接受的结构与签名条件。

**命令**：

```bash
P="/Library/DirectoryServices/PlugIns/Vendor.dsplug"
plutil -p "$P/Contents/Info.plist"
file "$P/Contents/MacOS/Vendor"
nm -gU "$P/Contents/MacOS/Vendor" 2>/dev/null | head -40
codesign -dv --verbose=4 "$P" 2>&1
codesign --verify --deep --strict "$P" 2>&1
```

**失败分支**：`code object is not signed at all` 表示无签名，SIP 开启环境可能被 AMFI 拒绝；`nm: no symbols` 说明被 strip，改用 `strings` 找 bundle/节点相关字符串；`Bad CPU type in executable` 是架构不匹配，用 `lipo -info` 核对。

### Step 3：确认加载日志

**目的**：证明插件确实被 `dspluginhelperd` 加载，而不是只躺在目录里。

**命令**：

```bash
sudo log show --last 10m --info --debug \
  --predicate 'process == "dspluginhelperd" OR process == "opendirectoryd"' \
  | grep -iE 'plugin|dsplug|load|error' | tail -60
```

**失败分支**：日志中没有插件名，可能日志级别不足或加载发生在更早的启动阶段，改用 `log show --last 1h` 并去掉 grep 限定；出现加载失败但无原因时，先核对架构与签名，再看 helper 是否有崩溃报告（`/Library/Logs/DiagnosticReports`）。

### Step 4：构造查询触发插件

**目的**：区分“加载即执行”和“查询才执行”，确认代码路径。

**命令**：

```bash
dscl localhost -list / 2>/dev/null
dscacheutil -q user -a name testuser
dscacheutil -flushcache
# 需要观察文件/网络行为时
sudo fs_usage -w -f filesys | grep -iE 'dsplug|Vendor'
```

**失败分支**：查询返回 `No such key` 或空结果，说明节点未注册或查询没命中，先用 `dscl /Search -list /Users` 确认节点可见；`dscacheutil` 结果被缓存时先 `-flushcache`；插件只在加载回调执行时，重启 `opendirectoryd` 或整机再观察。

### Step 5：取证与隔离

**目的**：固定文件、进程、目录结果三条证据链，并能在 VM 中安全回滚。

**命令**：

```bash
stat -f '%Sm %Su %Sp %N' /Library/DirectoryServices/PlugIns/* 2>/dev/null
shasum -a 256 /Library/DirectoryServices/PlugIns/Vendor.dsplug/Contents/MacOS/Vendor
log show --last 1h --info --predicate 'process == "dspluginhelperd"' | tail -40
dscl /Search -list /Users | sort > /tmp/users-after.txt
```

**失败分支**：删除 bundle 后查询仍返回旧记录，说明缓存未清或节点由别处提供，重启后复查；无法确认是哪个插件提供节点时，逐个移出目录并重启，做二分定位，不要直接改系统目录结构。

## 常见变体与绕过

### 变体 1：加载即执行

机制差异：把逻辑放在插件加载/初始化回调里，系统启动扫描时即运行，不依赖查询。检测差异：helper 启动后立刻出现文件/网络行为，目录查询本身无异常。

### 变体 2：查询触发

机制差异：逻辑挂在用户/组查询回调，只有命中特定名字才执行。检测差异：`dscacheutil -q user -a name X` 才触发，普通 `dscl -list` 可能不触发。

### 变体 3：合成用户注入

机制差异：插件返回一个本不存在的用户记录，使系统在 `dscl`/`id` 中“看见”它。检测差异：`dscl /Search -list /Users` 多出账号，但 `/etc/passwd` 与本地用户数据库没有对应项。

### 变体 4：认证记录拦截

机制差异：旧式 DS 插件可参与认证记录查询，观察或替换密码校验路径。检测差异：认证相关查询命中第三方节点，日志中出现非系统模块名。

### 变体 5：XPC 原生模块

机制差异：不使用 dsplug，而是在 10.9+ 的 Open Directory XPC 模块目录放模块，由 `opendirectoryd` 直接拉起。检测差异：模块位于 `/System/Library/OpenDirectory/Modules`，需要 SIP 关闭，文件路径与 dsplug 完全不同。

### 变体 6：签名宿主 + 可写依赖

机制差异：dsplug 主体签名合法，但从可写目录加载依赖库。检测差异：`otool -L` 的 `@rpath` 解析到用户目录，`fs_usage` 可见异常 open。

### 变体 7：同名替换

机制差异：保留既有厂商 bundle 名，替换内部可执行文件，节点名与配置都不变。检测差异：签名、哈希、mtime 变化；加载日志仍显示同一路径。

### 变体 8：与 launchd 组合

机制差异：插件只负责在启动早期拉起一个 LaunchDaemon，后续逻辑交给常驻进程。检测差异：插件目录新增文件的同时，`/Library/LaunchDaemons` 也出现新 plist。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `ls -la` | 枚举插件目录 | 关注 `.dsplug` 与 mtime |
| `plutil -p` | 解析 Info.plist | 确认 `CFBundleExecutable` |
| `file`/`lipo -info` | 架构核对 | Apple Silicon 重点 |
| `nm -gU` | 导出符号 | 找插件工厂符号 |
| `otool -L` | 依赖与 rpath | 判断可写依赖 |
| `codesign -dv/--verify` | 签名与 team | `--deep` 递归 |
| `log show/stream` | helper/opendirectoryd 时间线 | 需 `--info --debug` |
| `ps -axo` | helper 与父进程 | 确认是否加载 |
| `dscacheutil` | 查询用户/组并触发回调 | `-flushcache` 清缓存 |
| `dscl` | 枚举节点与记录 | `/Search` 看全部节点 |
| `odutil` | 查看模块/统计 | 参数以 `odutil --help` 为准 |
| `fs_usage` | 运行时文件访问 | 需 root |

只读巡检脚本（不重启服务、不修改目录）：

```python
#!/usr/bin/env python3
"""只读枚举 DirectoryServices 插件与相关进程。"""
import os
import plistlib
import subprocess

PLUGINS = "/Library/DirectoryServices/PlugIns"

def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return ""

ps = run("ps", "-axo", "pid,ppid,user,command")
for line in ps.splitlines():
    if "dspluginhelperd" in line or "opendirectoryd" in line:
        print(f"[proc] {line.strip()}")

if not os.path.isdir(PLUGINS):
    print("[!] 插件目录不存在，兼容层可能已移除")
else:
    for name in sorted(os.listdir(PLUGINS)):
        if not name.endswith(".dsplug"):
            continue
        path = os.path.join(PLUGINS, name)
        info_path = os.path.join(path, "Contents", "Info.plist")
        info = {}
        try:
            with open(info_path, "rb") as fh:
                info = plistlib.load(fh)
        except Exception:
            print(f"[!] {name}: Info.plist 解析失败")
        exe = info.get("CFBundleExecutable", name[:-7])
        binary = os.path.join(path, "Contents", "MacOS", exe)
        cd = run("codesign", "-dv", "--verbose=2", path)
        print(f"[+] {name} id={info.get('CFBundleIdentifier')} exe={exe} "
              f"signed={'Authority=' in cd} exists={os.path.exists(binary)}")
```

用法：`python3 audit_dsplugins.py`。脚本只读，不重启 `opendirectoryd`。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 放入插件后毫无反应 | 系统未重启，扫描尚未发生 | 重启后看 helper 日志；或 `killall opendirectoryd`（仅 VM） |
| 重启后仍无加载 | 架构不符或签名被拒 | `file`/`lipo -info`、`codesign --verify`、AMFI 日志 |
| helper 在跑但插件没执行 | 懒加载，未命中查询 | `dscacheutil -q user -a name <name>` 定向触发 |
| `dscl` 看不到新用户 | 节点未注册或查询走了缓存 | `dscl /Search -list /Users`、`dscacheutil -flushcache` |
| 插件加载后目录服务变慢 | 查询回调阻塞或死循环 | `fs_usage`/`sample` 观察 helper，移出插件对比 |
| 删除插件后记录仍在 | 缓存或另一节点提供者 | 重启后复查，二分移出其它插件 |
| 改了 PAM 但登录行为不变 | loginwindow 不走 PAM | 查 `/etc/pam.d` 与登录链路，改看 authdb |
| 写入目录失败 | 非 root 或路径受限 | `id`、`ls -ldO /Library/DirectoryServices` |

## 进阶方向

1. 在 VM 中对比 macOS 14、15、26 上 `dspluginhelperd` 是否存在、是否仍扫描旧目录。
2. 写一个最小 dsplug，只打印加载与查询回调，观察节点注册与懒加载时序。
3. 研究 10.9+ Open Directory XPC 模块的 Info.plist 与启动方式，对比 dsplug 的隔离差异。
4. 用 `odutil` 与 `opendirectoryd` 日志还原一次完整查询链路，标出插件回调位置。
5. 分析合成用户对 `id`、`sudo`、文件属主解析的影响，构造可复现的检测用例。
6. 阅读 Apple 归档的 Open Directory 插件文档，整理旧 ABI 与现代 XPC 模块的映射。

## 参考来源

- [Persistence via DirectoryService Plugin Modification | Elastic](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/macos/persistence_directory_services_plugins_modification)（访问于 2026-12-14）
- [Elastic detection-rules | GitHub](https://github.com/elastic/detection-rules)（访问于 2026-12-14）
- [Boot or Logon Autostart Execution | MITRE ATT&CK T1547](https://attack.mitre.org/techniques/T1547/)（访问于 2026-12-14）
- [System Integrity Protection — Apple Platform Security](https://support.apple.com/guide/security/secb7ea06b49/web)（访问于 2026-12-14）
- [App code signing process — Apple Platform Security](https://support.apple.com/guide/security/sec3ad8e6e53/web)（访问于 2026-12-14）
- [Security | Apple Developer Documentation](https://developer.apple.com/documentation/security)（访问于 2026-12-14）
