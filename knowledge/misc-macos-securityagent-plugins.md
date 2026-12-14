---
title: "CTF Misc - SecurityAgent 登录插件"
categories: ["misc"]
topics: ["SecurityAgent", "AuthorizationPluginCreate", "system.login.console", "authdb 机制链", "SFAuthorizationPluginView"]
signals: ["/Library/Security/SecurityAgentPlugins 出现新 bundle", "system.login.console 含非 builtin/loginwindow 机制", "SecurityAgent 日志加载第三方插件", "登录前出现自定义授权 UI", "插件 bundle 未签名或 team 不一致", "authd 记录异常机制链", "登录窗口崩溃后反复重启"]
load_when: "遇到 macOS 登录窗口出现陌生授权界面、authdb 的 system.login.console 被改写、或需要分析 /Library/Security/SecurityAgentPlugins 下的插件时加载。"
---

# CTF Misc - SecurityAgent 登录插件

> **适用版本**：macOS 10.7–15（Sonoma 14 / Sequoia 15）；macOS 26 Tahoe 的加载与签名行为以实测为准
> **最后更新**：2026-12-14
> **覆盖**：SecurityAgent 授权插件模型、authdb 机制链、插件 bundle 结构与签名门槛、登录前上下文的取证
> **参考**：Apple Security 框架与平台安全文档、Apple 开源 Security 实现、2024–2026 公开研究；具体签名行为以本机实测为准
> **边界**：与 `knowledge/misc-macos-authorization-execute.md` 的分工是该文讲运行期 AEWP/trampoline 的 root 执行链，本文讲登录前由 SecurityAgent 加载的插件与机制链；`knowledge/misc-macos-tcc-gatekeeper.md` 讲 TCC/Gatekeeper 的用户授权面，本文不重复。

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

登录插件的行为发生在 `loginwindow` 拉起 `SecurityAgent` 之后、用户会话建立之前。排查时先看“装了没有”，再看“机制链有没有被改”，最后看“插件到底跑了什么”。

1. `/Library/Security/SecurityAgentPlugins` 下出现非 Apple 的 `.bundle`，或 bundle 的修改时间与系统更新不一致。
2. `security authorizationdb read system.login.console` 的 `mechanisms` 数组里出现 `Vendor:Mechanism` 形式，而不是 `builtin:` 或 `loginwindow:` 前缀。
3. 同一数组里第三方机制排在 `loginwindow:login` 之前，或带 `,privileged` 标志。
4. `SecurityAgent` 统一日志出现 `Location /Library/Security/SecurityAgentPlugins/<name>`，说明该 bundle 被实际加载。
5. 登录界面在密码框之前多出一步自定义 UI（额外字段、同意按钮、进度页），且不是系统更新界面。
6. `codesign -dv` 显示插件签名 team 与宿主 app 不一致，或直接 `code object is not signed at all`。
7. 登录窗口崩溃后反复重启，`/Library/Logs/DiagnosticReports` 出现 `SecurityAgent` 的崩溃报告。
8. `authd` 日志在登录阶段出现非默认机制名，或同一 right 的机制链长度异常。
9. 登录成功后出现计划外的 admin 用户、异常的 sudoers 改动或新的 LaunchDaemon。
10. 插件 bundle 内出现 `SFAuthorizationPluginView` 子类、密码字段或网络请求字符串。

## 核心知识点

### 授权插件模型与加载位置

SecurityAgent 是登录窗口与授权对话框的宿主进程，插件是加载进它地址空间的 bundle，而不是独立守护进程。

- 系统级安装路径固定为 `/Library/Security/SecurityAgentPlugins/<Name>.bundle`；用户目录下的同名 bundle 不会在登录前被加载。
- 插件由 `SecurityAgent` 在需要评估某个 right 时按 authdb 的机制链加载，load 发生在登录窗口上下文。
- 插件代码运行在 SecurityAgent 进程内，继承其权限；登录前通常是 root，且没有已登录用户的 TCC 会话。
- 插件不是 launchd job，不会出现在 `launchctl list`；`pluginkit` 也不管理它。
- 卸载不是删文件就结束：authdb 里残留的机制引用会导致登录时找不到机制，进而拒绝登录或回退。
- 因此排查顺序是：先读 authdb，再核对 bundle 名，最后才看二进制。

### 机制链：authdb 如何调用插件

authdb 的 right 定义“用哪些机制、按什么顺序、是否 privileged”。登录面最常被改的是 `system.login.console`。

- `security authorizationdb read system.login.console` 输出 plist，核心是 `mechanisms` 数组。
- 数组元素形如 `builtin:prelogin`、`loginwindow:login`、`VendorName:MechanismName`；冒号前是 bundle 名（去掉 `.bundle`），冒号后是机制名。
- 机制名后可跟逗号标志，常见的是 `,privileged`，表示该机制以更高权限运行。
- `class = evaluate-mechanisms` 的 right 才会走机制链；`class = allow/deny/rule` 不加载插件。
- 修改方式：`security authorizationdb read` 导出 plist，编辑 `mechanisms`，再 `security authorizationdb write <right> < plist`。
- 写入需要 root；写错会导致登录界面直接拒绝所有用户，必须先备份并在 VM 里演练。
- 机制返回值参与授权判定：返回 deny 会中断链，返回 success 才继续；异常返回值可能让 loginwindow 重启。

### 插件 bundle 与导出符号

一个可加载的授权插件至少要有 bundle 结构、正确的导出符号和机制实现。

- 目录：`<Name>.bundle/Contents/MacOS/<Name>`、`Contents/Info.plist`；`CFBundlePackageType` 通常是 `BNDL`。
- 必须导出 `AuthorizationPluginCreate`；SecurityAgent 通过它拿到插件接口与机制工厂。
- 插件接口通常包含 `PluginDestroy`、`MechanismCreate`、`MechanismInvoke`、`MechanismDeactivate`、`MechanismDestroy` 等回调。
- `MechanismCreate` 收到机制 id，插件据此决定实例化哪个机制；未知 id 应返回失败而不是崩溃。
- 自定义 UI 走 `SFAuthorizationPluginView` 子类，由机制在 `MechanismInvoke` 中挂到授权窗口。
- 插件可以通过 `AuthorizationCallbacks` 读写授权上下文、请求额外 right、与后续机制共享状态。
- 用 `nm -gU` 确认导出符号，用 `otool -L` 确认依赖；缺符号的 bundle 会被 SecurityAgent 静默跳过。

### 安装、签名与 SIP/AMFI 门槛

“把 bundle 拷进去”只是第一步，能否被加载取决于签名与宿主的安全策略。

- `/Library/Security/SecurityAgentPlugins` 需要 root 写入；普通用户安装器必须提权。
- SIP 保护的是系统路径与预装内容，不是整个 `/Library`；但 SecurityAgent 自身的 library validation/AMFI 会检查被加载 bundle 的签名。
- 2024–2026 的开发者案例显示：SIP 开启的 Sonoma 上，未签名或签名不匹配的授权插件会触发 AMFI 拒绝，日志含 code signature / library validation 关键字。
- 生产插件通常使用 Developer ID 签名并公证；ad-hoc 签名在开发机可试，但在 SIP 开启的目标机上不保证可加载。
- `codesign --verify --deep --strict` 与 `spctl -a -vv` 只能证明签名结构，不证明 SecurityAgent 一定接受；最终以加载日志为准。
- 修改 authdb 本身是受支持的 root 操作，但错误的机制链会让机器无法登录，属于高风险变更。

### 时效性：当前版本窗口与失效分层

| 状态 | 机制或说法 | 年份/版本锚点 | 判定 |
|---|---|---|---|
| 仍然成立 | 第三方授权插件仍从 `/Library/Security/SecurityAgentPlugins` 加载 | 10.7–15（2023–2025 仍有 Jamf Connect 类产品） | 目录与 authdb 机制链可直接验证 |
| 仍然成立 | 通过 `system.login.console` 插入自定义机制 | 10.7–15 | 读 authdb 即可看到，写入需 root |
| 条件可用 | 自定义登录 UI 采集凭据 | 全版本 | 取决于机制插入位置与用户是否输入 |
| 条件可用 | 未签名/ad-hoc 插件加载 | Sonoma 14.6（2024）案例显示 AMFI 拒绝 | 需 Developer ID 或关闭相关校验，以实测为准 |
| 窗口收窄 | 用插件绕过 TCC/用户授权 | macOS 10.14+ TCC 强化后 | 登录前无用户会话，很多受保护资源不可达 |
| 已失效 | 往 `~/Library/Security/SecurityAgentPlugins` 放插件 | 现代版本 | 登录前不扫描用户目录，路径无效 |
| 仅历史题 | 依赖 10.6 时代无签名校验的插件写法 | 10.7 之前 | 现代 SecurityAgent 会拒绝加载 |

### 登录前上下文的攻击面与限制

登录插件的价值在于“在用户会话之前拿到 root 代码执行”，但它的限制同样明显。

- 可访问：系统文件、authdb、launchd 系统域、其他用户的公开目录。
- 不可直接访问：已登录用户的 Keychain 解锁态、用户会话的 TCC 授权、受 SIP 保护的路径。
- 网络：登录前网络可能尚未就绪，插件内的联网逻辑要处理超时与失败，不能假设 Wi-Fi 已关联。
- UI：只有 SecurityAgent 提供的授权窗口可用；自己弹窗、调用 AppKit 复杂界面容易破坏登录流程。
- 凭据：若机制排在密码输入之前，可以自建 UI 采集；排在之后则只能看到机制上下文，不一定拿得到明文。
- 稳定性：插件崩溃会拖垮 SecurityAgent，表现为登录界面重启；先保证异常路径返回失败而不是 crash。

## 攻击链与解题流程

### Step 1：枚举插件与机制链

**目的**：确认是否存在第三方插件，以及 authdb 是否引用了它。

**命令**：

```bash
ls -la /Library/Security/SecurityAgentPlugins
security authorizationdb read system.login.console | plutil -p -
security authorizationdb read system.login.screensaver 2>/dev/null | plutil -p -
```

**失败分支**：`security authorizationdb read` 报 `The authorization right ... does not exist` 说明 right 名写错或系统版本不同，改用 `security authorizationdb read system.login.console` 的原始输出核对键名；`plutil` 解析失败时先 `security authorizationdb read ... > /tmp/right.plist` 再检查文件是否为空。

### Step 2：核对 bundle 结构与签名

**目的**：判断插件是否具备被 SecurityAgent 加载的基本条件。

**命令**：

```bash
P="/Library/Security/SecurityAgentPlugins/Vendor.bundle"
ls -la "$P/Contents" "$P/Contents/MacOS"
plutil -p "$P/Contents/Info.plist"
codesign -dv --verbose=4 "$P" 2>&1
codesign --verify --deep --strict "$P" 2>&1
nm -gU "$P/Contents/MacOS/Vendor" | grep AuthorizationPluginCreate
```

**失败分支**：`code object is not signed at all` 表示无签名，SIP 开启的目标机大概率加载失败；`nm: no symbols` 可能是 strip 或架构不符，用 `file` 与 `lipo -info` 核对；`AuthorizationPluginCreate` 缺失说明它可能只是资源 bundle，不是授权插件。

### Step 3：把机制名映射回插件

**目的**：确认 authdb 里的 `Vendor:Mechanism` 到底由哪个 bundle 提供，避免被同名目录误导。

**命令**：

```bash
security authorizationdb read system.login.console \
  | plutil -extract mechanisms json -o - - 2>/dev/null
# 对每个非 builtin/loginwindow 项，取冒号前的 bundle 名
ls -d /Library/Security/SecurityAgentPlugins/<Vendor>.bundle
```

**失败分支**：`plutil -extract` 报 `Could not extract value` 说明该 right 没有 `mechanisms` 键（可能是 `rule` 类），改用完整 plist 阅读；bundle 名对不上时注意大小写与空格，机制前缀用的是 bundle 文件名而不是 `CFBundleIdentifier`。

### Step 4：在隔离 VM 触发一次登录加载

**目的**：确认插件真的被加载、机制真的被调用，而不是只躺在目录里。

**命令**：

```bash
sudo log stream --predicate 'process == "SecurityAgent"' --info --debug &
# 另开一个会话执行注销/登录，或锁屏后解锁
sudo log show --last 5m --info --predicate 'process == "SecurityAgent"' | grep -i plugin
```

**失败分支**：日志里完全没有插件路径，先确认登录面 right 是否用了该机制；出现 `Location /Library/Security/SecurityAgentPlugins/...` 但随后报错，按 AMFI/签名继续查；如果登录界面直接重启，去 `/Library/Logs/DiagnosticReports` 找 SecurityAgent 崩溃报告。

### Step 5：取证与回滚

**目的**：把“谁改的、什么时候改的、改了什么”固定下来，并能恢复登录。

**命令**：

```bash
stat -f '%Sm %Su %Sp %N' /Library/Security/SecurityAgentPlugins/* 2>/dev/null
sudo security authorizationdb read system.login.console > /tmp/login-console.plist
shasum -a 256 /tmp/login-console.plist
log show --last 1h --info --predicate 'process == "authd" OR process == "SecurityAgent"' | tail -80
```

**失败分支**：回滚时 `security authorizationdb write` 返回授权错误，通常是当前会话没有 root 或 authdb 被锁定，改用恢复模式/单用户；没有备份时对比同版本干净机的 `system.login.console`，不要凭记忆手写机制数组。

## 常见变体与绕过

### 变体 1：自定义授权 UI 采集

机制差异：用 `SFAuthorizationPluginView` 在系统密码框之前插入自己的界面，采集输入后再交给后续机制。检测差异：登录界面出现非系统控件，插件二进制含视图类与文本字段。

### 变体 2：静默放行机制

机制差异：`MechanismInvoke` 直接返回成功，让某个 right 不再要求真实认证。检测差异：authdb 机制链变短或出现陌生机制，authd 日志中该 right 无认证记录。

### 变体 3：插在 `loginwindow:login` 之前

机制差异：在真实密码校验前拿到执行机会，可读取机制上下文或替换后续流程。检测差异：机制数组顺序异常，第三方机制排在 `loginwindow:login` 前。

### 变体 4：`,privileged` 机制

机制差异：声明 privileged 让机制以更高权限运行，扩大可操作范围。检测差异：机制字符串带 `,privileged`，且插件并非 Apple 签名。

### 变体 5：屏幕解锁面

机制差异：改 `system.login.screensaver` 相关 right，在锁屏解锁时触发，而不是首次登录。检测差异：解锁时出现额外 UI，对应 right 的机制链被修改。

### 变体 6：后台登录面

机制差异：改 `system.login.background` 一类 right，在网络/后台认证路径触发，用户不一定看到界面。检测差异：无交互的 authd 记录、机制链中出现第三方前缀。

### 变体 7：与 AEWP 组合

机制差异：插件先为自定义 right 完成授权，后续 AEWP 调用直接复用，达到静默 root。检测差异：authdb 出现自定义 right，authd 显示该 right 被跨进程复用。

### 变体 8：同名插件替换或降级

机制差异：保留 bundle 名替换内部实现，authdb 无需改动。检测差异：bundle 的签名、mtime、哈希变化；SecurityAgent 日志可能显示从暂存路径回退加载旧版本。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `security authorizationdb` | 读写 right 与机制链 | 改前必须备份 |
| `plutil -p/-extract` | 解析 authdb 导出的 plist | 只读 |
| `codesign -dv/--verify` | 签名、team、entitlements | `--deep` 递归检查 |
| `spctl -a -vv` | Gatekeeper 评估 | 不等于 SecurityAgent 接受 |
| `log stream/show` | SecurityAgent/authd 时间线 | 需 `--info --debug` |
| `nm -gU` | 确认插件导出符号 | 关注 `AuthorizationPluginCreate` |
| `otool -L` | 依赖与 rpath | 判断是否加载外部库 |
| `file`/`lipo -info` | 架构核对 | Apple Silicon 上尤其重要 |
| `ls -lO` | restricted 标志与属主 | 解释写入失败 |
| `fs_usage` | 运行时文件访问 | 需 root，输出量大 |
| `ps -axo` | SecurityAgent 与父进程 | 登录窗口上下文 |
| Hopper/Ghidra | 逆向机制实现 | 关注 MechanismInvoke |

只读巡检脚本（不写 authdb、不加载插件）：

```python
#!/usr/bin/env python3
"""只读检查 SecurityAgentPlugins 与登录机制链。"""
import os
import plistlib
import subprocess

PLUGINS = "/Library/Security/SecurityAgentPlugins"

def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return ""

raw = run("security", "authorizationdb", "read", "system.login.console")
try:
    plist = plistlib.loads(raw.encode())
    mechs = plist.get("mechanisms", [])
except Exception:
    mechs = []
    print("[!] authdb 输出无法解析，先手动导出 plist")

if os.path.isdir(PLUGINS):
    for name in sorted(os.listdir(PLUGINS)):
        if not name.endswith(".bundle"):
            continue
        path = os.path.join(PLUGINS, name)
        prefix = name[:-7]
        used = [m for m in mechs if str(m).split(":")[0] == prefix]
        cd = run("codesign", "-dv", "--verbose=2", path)
        signed = "Authority=" in cd
        print(f"[+] {name} signed={signed} mechanisms={used}")
        if not used:
            print("    [-] authdb 未引用该插件（可能仅残留）")
else:
    print("[!] 插件目录不存在")
```

用法：`python3 audit_securityagent.py`。只读，不修改 authdb，不触发登录。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 插件已拷贝但登录无变化 | authdb 机制链没引用它 | `security authorizationdb read system.login.console` 找前缀 |
| 机制名对但加载失败 | bundle 文件名与机制前缀不一致 | 用 bundle 名（去 `.bundle`）对照，不要用 `CFBundleIdentifier` |
| 日志无插件路径 | 改动的是 `rule` 类 right，不走机制链 | 确认 right 的 `class` 为 `evaluate-mechanisms` |
| 登录界面反复重启 | 插件崩溃或返回异常值 | 查 `/Library/Logs/DiagnosticReports/SecurityAgent*` |
| 写入 authdb 失败 | 无 root、SIP/权限限制或 authdb 被占用 | `sudo` 重试，查 `ls -lO /var/db/auth.db` |
| 签名有效但仍被拒 | library validation/AMFI 不接受该 team | `log show` 搜 AMFI，换 Developer ID 签名 |
| 卸载后无法登录 | authdb 仍引用已删除的机制 | 恢复模式回滚 authdb 或补回 bundle |
| 替换后仍跑旧逻辑 | SecurityAgent 从暂存副本加载 | 查日志中的实际 `Location` 路径 |

## 进阶方向

1. 在干净 VM 中对比 macOS 14、15、26 的 `system.login.console` 默认机制数组，记录版本差异。
2. 用 `SFAuthorizationPluginView` 写一个只读演示插件，观察机制在登录窗口中的挂载位置与返回值影响。
3. 研究 `AuthorizationCallbacks` 的上下文共享，判断后续机制能否看到前序机制写入的值。
4. 对比 SecurityAgent 插件与 DirectoryService 插件的加载进程、签名校验与崩溃隔离差异。
5. 用 EndpointSecurity 观察登录阶段 `SecurityAgent` 的文件访问与 exec 行为。
6. 阅读 Apple 的 Authorization Plugin 文档，整理机制返回值到授权结果的映射。

## 参考来源

- [Security | Apple Developer Documentation](https://developer.apple.com/documentation/security)（访问于 2026-12-14）
- [System Integrity Protection — Apple Platform Security](https://support.apple.com/guide/security/secb7ea06b49/web)（访问于 2026-12-14）
- [App code signing process — Apple Platform Security](https://support.apple.com/guide/security/sec3ad8e6e53/web)（访问于 2026-12-14）
- [macOS app security — Apple Platform Security](https://support.apple.com/guide/security/secf826eff27/web)（访问于 2026-12-14）
- [Security — apple-oss-distributions](https://github.com/apple-oss-distributions/Security)（访问于 2026-12-14）
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web)（访问于 2026-12-14）
