---
title: "CTF Misc - Safari Web Extension 注入"
categories: ["misc"]
topics: ["Safari Web Extension", "SFSafariExtension", "PlugInKit", "content script 注入", "native messaging"]
signals: ["pluginkit 列表出现第三方 Safari 扩展", "appex 的 NSExtensionPointIdentifier 为 com.apple.Safari.web-extension", "Safari 设置出现陌生扩展", "~/Library/Containers 新增扩展容器", "manifest.json 请求 all_urls 或 cookies", "后台页或 native handler 出现网络请求", "Safari 加载非 Apple 签名的 appex"]
load_when: "遇到 Safari 扩展包、appex、pluginkit 注册异常，或需要分析 content script/native messaging 注入与扩展取证时加载。"
---

# CTF Misc - Safari Web Extension 注入

> **适用版本**：Safari 14–18（macOS 11–15）与 Safari 26（macOS 26 Tahoe）；新增 API 以 Safari 版本发布说明为准
> **最后更新**：2026-12-14
> **覆盖**：WebExtension 与旧 Safari App Extension 的 appex 结构、PlugInKit 注册、content script/background/native messaging 注入面、容器取证
> **参考**：Apple Safari Extensions 文档、MDN WebExtensions、WebKit 博客与 2024–2026 公开研究
> **边界**：与 `knowledge/pwn-webkit-safari.md` 的分工是该文讲 WebKit 内存破坏与利用，本文只讲扩展打包、注册、注入与取证，不涉及浏览器内核漏洞。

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

Safari 扩展是“装在 app 里的 appex”，不是独立进程。先确认注册状态与扩展点类型，再看它请求了什么权限、往哪些页面注入。

1. `pluginkit -m -p com.apple.Safari.web-extension` 列出第三方扩展，路径指向 `/Applications` 或 `~/Applications`。
2. appex 的 `Contents/Info.plist` 中 `NSExtensionPointIdentifier` 为 `com.apple.Safari.web-extension`（WebExtension）或 `com.apple.Safari.extension`（旧 App Extension）。
3. `Contents/Resources/manifest.json` 存在，且 `manifest_version`、`permissions`、`content_scripts` 与扩展功能明显不匹配。
4. Safari 设置的扩展页出现陌生条目，或某扩展的网站访问权限从“询问”变为“始终允许”。
5. `~/Library/Containers/<bundle-id>` 新增目录，或容器内出现与本机使用习惯不符的 WebKit 数据。
6. manifest 请求 `cookies`、`tabs`、`webRequest`、`nativeMessaging`、`<all_urls>` 等高权限组合。
7. 后台页/service worker 或 native handler 出现周期性网络请求，即使没有打开对应网站。
8. 页面 DOM 中出现扩展注入的隐藏 iframe/script，或 `window` 上出现陌生全局对象。
9. Safari 的统一日志出现非 Apple 签名的 appex 加载、扩展启用/禁用事件。
10. 扩展容器或 app 内出现打包的凭据、外带脚本、混淆过的 JS，而不是正常的扩展资源。

## 核心知识点

### 两种扩展模型：WebExtension 与 Safari App Extension

Safari 目前同时存在两套扩展 ABI，题目里先分清是哪一种，后面的注册与调试路径完全不同。

- Safari App Extension（旧）：用 `SFSafariExtensionHandler`、`SFSafariPage` 等原生 API，扩展点是 `com.apple.Safari.extension`；Safari 14 起被 WebExtension 取代，但旧工程仍可能兼容。
- Safari Web Extension（新）：标准 `manifest.json` + `browser.*` API，扩展点是 `com.apple.Safari.web-extension`，由包含它的 macOS app 携带。
- WebExtension 不能单独安装，必须作为一个 `.app` 的 `Contents/PlugIns/*.appex` 存在。
- 旧 App Extension 的注入逻辑写在 Swift/Objective-C 的 handler 里；WebExtension 的注入逻辑写在 content script 与 background 里。
- 两者都通过 PlugInKit 注册，但扩展点标识不同，`pluginkit -p` 过滤时不要混用。
- 题目若只给一个 `.appex` 目录，先读 Info.plist 判断类型，再决定看 `manifest.json` 还是二进制。

### appex 结构与 PlugInKit 注册

扩展的“安装”本质是让 PlugInKit 认识这个 appex，Safari 才能在设置里列出它。

- 典型路径：`/Applications/Foo.app/Contents/PlugIns/Foo Extension.appex`，appex 内有 `Contents/Info.plist`、`Contents/MacOS/<exe>`、`Contents/Resources/manifest.json`。
- `NSExtension` 字典里除了扩展点标识，还可能有 `NSExtensionPrincipalClass`（旧 App Extension 用）与 `SFSafariWebsiteAccess` 等键。
- `pluginkit -a <path>` 可手动注册 appex；`pluginkit -r <path>` 移除注册，常用于调试残留。
- 注册信息缓存在 PlugInKit 数据库，移动/重命名 app 后可能出现“幽灵扩展”，需要重新注册。
- 扩展的 bundle id 通常形如 `com.vendor.app.extension`，容器目录与沙箱权限按它划分。
- 签名与公证影响能否在普通用户环境启用；开发阶段可用 Safari 的“允许未签名扩展”绕过。

### 注入面：content script、background 与 native messaging

扩展的权限边界由三处决定：能注入哪些页面、后台能调什么 API、能否逃出浏览器沙箱找宿主 app。

- content script：manifest 的 `content_scripts` 声明 `matches`、`js`、`css`、`run_at`、`all_frames`；运行在隔离世界，能读写 DOM，但看不到页面的 JS 全局变量。
- 隔离世界不是安全边界：content script 仍可通过 DOM 事件、`postMessage`、`web_accessible_resources` 与页面脚本交互；页面 CSP 可能阻止注入 `<script>`。
- background：MV2 用后台页，MV3 用 service worker；负责跨标签页状态、网络请求与消息路由。
- `browser.scripting.executeScript` 可按需注入；`world: "MAIN"` 之类的主世界能力随 Safari 版本与 API 变化，先查支持矩阵。
- native messaging：manifest 声明 `nativeMessaging`，JS 调 `browser.runtime.sendNativeMessage`，由宿主 app 的 `SafariWebExtensionHandler` 接收。
- native handler 在宿主 app 的沙箱/权限内运行，是“从网页到本地能力”的关键跳板；它返回的数据会回到扩展。
- `web_accessible_resources` 决定页面能否直接加载扩展内资源；暴露越多，页面脚本可利用的面越大。

### 权限、容器与数据落点

扩展拿到的权限在安装/启用时由用户授予，之后的数据落在容器里，取证要按 bundle id 找。

- manifest 的 `permissions` 与 `host_permissions` 决定 API 与站点范围；`<all_urls>` 是最高风险的站点权限。
- Safari 按站点询问访问权限，用户可改为“始终允许”；企业/MDM 环境可能有不同的默认值。
- 扩展与宿主 app 的容器在 `~/Library/Containers/<bundle-id>`；WebExtension 的存储、缓存落在容器内的 WebKit 数据目录，子路径随版本变化。
- `browser.storage.local` 的数据在容器内，卸载扩展不保证立即清除；取证时应先拷贝容器再操作。
- 旧式 `.safariextz` 位于 `~/Library/Safari/Extensions`（Safari 12 及更早），现代版本不再走这条路径。
- 扩展更新可能保留旧容器与权限；对比 bundle id 相同但签名/版本不同的 appex，是发现替换的常用方法。

### 时效性：当前版本窗口与失效分层

| 状态 | 机制或说法 | 年份/版本锚点 | 判定 |
|---|---|---|---|
| 仍然成立 | WebExtension 以 appex 形式随宿主 app 安装，PlugInKit 注册 | Safari 14（2020）–Safari 18（2024）/26（2025） | `pluginkit` 与 appex 结构可直接验证 |
| 仍然成立 | content script 默认隔离世界，可读写 DOM | 全版本 | 页面全局变量不可见，需 postMessage 桥接 |
| 条件可用 | native messaging 逃出浏览器沙箱 | 全版本 | 需宿主 app 实现 handler 且用户启用扩展 |
| 条件可用 | 未签名扩展本地加载 | 开发模式 | 需开启“允许未签名扩展”，退出 Safari 后失效 |
| 窗口收窄 | 旧 Safari App Extension | Safari 14 起被 WebExtension 取代 | 新工程不应再用，旧工程逐步失效 |
| 已失效 | `.safariextz` 双击安装 | Safari 12 之后 | 现代 Safari 不识别该分发方式 |
| 仅历史题 | 依赖无沙箱、可直接读任意文件的扩展 | 早期 Safari | 现代 appex 受沙箱与 TCC 约束 |

### 分发、签名与“允许未签名扩展”

扩展能不能跑起来，取决于分发路径与 Safari 的开发开关，不同路径的取证点也不同。

- App Store/公证分发：用户从商店或已公证 app 安装，扩展随 app 注册，签名链完整。
- 本地开发：Xcode 构建后运行一次宿主 app 完成注册；Safari 需在“开发”菜单勾选“允许未签名扩展”。
- “允许未签名扩展”是会话级开关，退出 Safari 后通常失效；它不改变系统对 app 的 Gatekeeper 评估。
- `safari-web-extension-converter` 可把 Chrome/Firefox 扩展转成 Xcode 工程，转换后仍需签名与启用。
- 企业分发可绕过商店，但仍受公证/Gatekeeper 与用户确认约束；不要假设“企业签”等于静默。
- 取证时同时看 app 签名、appex 签名、PlugInKit 注册路径与 Safari 的启用状态，缺一不可。

## 攻击链与解题流程

### Step 1：枚举已注册扩展

**目的**：确认系统里有哪些 Safari 扩展、它们的真实路径与扩展点类型。

**命令**：

```bash
pluginkit -mAvvv -p com.apple.Safari.web-extension
pluginkit -mAvvv -p com.apple.Safari.extension
find /Applications ~/Applications -path '*Contents/PlugIns/*.appex' -maxdepth 6 2>/dev/null
```

**失败分支**：`pluginkit: no matches` 说明未注册或扩展点写错，改用 `pluginkit -mAvvv | grep -i safari` 全量看；路径在 `/Library/Application Support` 等非标准位置时，用 `mdfind` 或 `find / -name '*.appex'`（只读，注意耗时）。

### Step 2：解析 appex 与 manifest

**目的**：判断扩展类型、入口、权限与注入目标。

**命令**：

```bash
A="/Applications/Foo.app/Contents/PlugIns/Foo Extension.appex"
plutil -p "$A/Contents/Info.plist"
python3 -m json.tool "$A/Contents/Resources/manifest.json" | head -80
codesign -dv --entitlements :- "$A" 2>&1
```

**失败分支**：`manifest.json` 不存在说明是旧 App Extension，转看 `NSExtensionPrincipalClass` 与二进制；`json.tool` 报错说明 manifest 被压缩/混淆，先 `file` 判断是否 gzip，再解压后解析；`codesign` 报 `not signed at all` 表示本地开发包，需开发模式。

### Step 3：映射权限与注入面

**目的**：把 manifest 的声明落到具体页面与 API，判断能否读到目标数据。

**命令**：

```bash
python3 - <<'PY'
import json
p = "/Applications/Foo.app/Contents/PlugIns/Foo Extension.appex/Contents/Resources/manifest.json"
m = json.load(open(p))
print("mv:", m.get("manifest_version"))
print("perms:", m.get("permissions"), m.get("host_permissions"))
for cs in m.get("content_scripts", []):
    print("cs:", cs.get("matches"), cs.get("js"), cs.get("run_at"), cs.get("all_frames"))
print("bg:", m.get("background"))
print("native:", "nativeMessaging" in (m.get("permissions") or []))
PY
```

**失败分支**：`permissions` 为空但扩展仍能读页面，检查 `optional_permissions` 与运行时 `permissions.request`；`content_scripts` 为空时看 `browser.scripting` 动态注入；`background` 是 service worker 时不要去找后台页 HTML。

### Step 4：在 Safari 中复现注入

**目的**：确认扩展在真实浏览器里启用、注入并产生可观察行为。

**命令**：

```bash
# 1. 打开 Safari 设置 → 扩展，启用目标扩展
# 2. 开发菜单 → 允许未签名扩展（本地构建时）
# 3. 打开测试页，用 Web Inspector 看 content script 与后台上下文
log stream --predicate 'process == "Safari"' --info | grep -i extension
```

**失败分支**：扩展列表不出现，先用 `pluginkit -a` 注册并重启 Safari；出现但无法启用，检查签名/公证与“允许未签名扩展”；启用后不注入，核对 `matches` 与站点权限（可能是“询问”且未授权）；后台页看不到，确认是 MV3 service worker 还是 MV2 后台页。

### Step 5：取证与隔离

**目的**：固定扩展文件、注册信息、容器数据与网络行为，形成可复现结论。

**命令**：

```bash
A="/Applications/Foo.app/Contents/PlugIns/Foo Extension.appex"
shasum -a 256 "$A/Contents/Resources/manifest.json" "$A/Contents/MacOS/"*
ls -la ~/Library/Containers/<bundle-id> 2>/dev/null
pluginkit -mAvvv -p com.apple.Safari.web-extension | grep -i foo
log show --last 1h --info --predicate 'process == "Safari"' | grep -iE 'extension|foo' | tail -40
```

**失败分支**：容器不存在说明扩展从未启用或 bundle id 猜错，用 `pluginkit` 输出里的路径反查；日志无扩展名时提高日志级别或改用 Web Inspector 的 network/console；卸载后仍残留注册，用 `pluginkit -r` 清理并重启 Safari。

## 常见变体与绕过

### 变体 1：旧 Safari App Extension

机制差异：用 `SFSafariExtensionHandler` 原生代码注入，扩展点是 `com.apple.Safari.extension`。检测差异：没有 `manifest.json`，注入逻辑在 Mach-O 里，需逆向 handler 类。

### 变体 2：MV2 后台页

机制差异：常驻后台页持有跨标签状态与网络连接。检测差异：扩展进程/后台页长期存在，Web Inspector 可直接看到后台上下文。

### 变体 3：MV3 service worker

机制差异：后台逻辑按事件唤醒，空闲时退出，行为更隐蔽。检测差异：没有常驻后台页，需在 service worker 控制台与日志里抓事件。

### 变体 4：native messaging 跳板

机制差异：content script 把数据发给宿主 app 的 `SafariWebExtensionHandler`，由本地进程完成外带或读写。检测差异：扩展容器之外出现宿主 app 的网络/文件行为，messages 在 handler 处落地。

### 变体 5：web_accessible_resources 注入

机制差异：把脚本/样式暴露给页面，再由页面脚本加载执行，绕过部分 CSP 限制。检测差异：页面出现指向 `safari-web-extension://` 的资源请求，manifest 暴露了不必要资源。

### 变体 6：动态 scripting 注入

机制差异：不写 `content_scripts`，运行时按标签页 URL 调 `browser.scripting.executeScript`。检测差异：manifest 看不到静态匹配，行为只在特定页面出现。

### 变体 7：同名扩展替换

机制差异：保留 bundle id 与扩展名，替换 appex 内部实现，用户权限沿用。检测差异：签名/team、版本号、manifest 哈希变化；PlugInKit 注册路径可能不变。

### 变体 8：开发模式未签名加载

机制差异：本地构建、勾选“允许未签名扩展”，不经过公证。检测差异：appex 无有效签名链，Safari 开发菜单开关处于开启状态，退出后失效。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `pluginkit` | 枚举/注册/移除 appex | `-p` 按扩展点过滤 |
| `plutil -p` | 读 Info.plist | 确认扩展点与 principal class |
| `python3 -m json.tool` | 格式化 manifest | 也可用 `jq` |
| `codesign -dv/--verify` | 签名与 entitlements | `--deep` 检查嵌套 |
| `spctl -a -vv` | Gatekeeper 评估 | 与 Safari 启用状态分开看 |
| `log show/stream` | Safari 扩展加载日志 | 需 `--info` |
| `find`/`mdfind` | 定位 appex 与容器 | 只读 |
| `ls -la` | 容器与资源目录 | 关注 mtime |
| `shasum` | 文件基线 | 对比替换前后 |
| `safari-web-extension-converter` | Chrome/Firefox 扩展转换 | 需 Xcode |
| Web Inspector | 看 content/background 上下文 | 开发菜单开启 |
| `nm`/`strings` | 旧 App Extension 逆向 | 找 handler 类与 URL |

只读扫描脚本（不注册、不启动 Safari）：

```python
#!/usr/bin/env python3
"""只读扫描 Safari 扩展 appex：类型、权限、注入面。"""
import json
import os
import plistlib
import subprocess
import sys

def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return ""

roots = sys.argv[1:] or ["/Applications"]
seen = 0
for root in roots:
    for dirpath, dirnames, _ in os.walk(root):
        for d in list(dirnames):
            if not d.endswith(".appex"):
                continue
            appex = os.path.join(dirpath, d)
            info_path = os.path.join(appex, "Contents", "Info.plist")
            try:
                info = plistlib.load(open(info_path, "rb"))
            except Exception:
                continue
            ext = (info.get("NSExtension") or {}).get("NSExtensionPointIdentifier", "")
            if "Safari" not in ext:
                continue
            seen += 1
            manifest = os.path.join(appex, "Contents", "Resources", "manifest.json")
            perms = []
            if os.path.exists(manifest):
                try:
                    m = json.load(open(manifest))
                    perms = (m.get("permissions") or []) + (m.get("host_permissions") or [])
                except Exception:
                    perms = ["<manifest parse error>"]
            print(f"[+] {appex}\n    point={ext}\n    perms={perms}")
print(f"[=] safari appex found: {seen}")
```

用法：`python3 scan_safari_ext.py /Applications`。脚本只读，不修改 PlugInKit 数据库。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| `pluginkit` 看不到扩展 | 未注册或扩展点写错 | `pluginkit -a` 注册；核对 `NSExtensionPointIdentifier` |
| 扩展列表出现但无法启用 | 签名/公证不满足 | `codesign --verify`、`spctl -a -vv`、Safari 开发开关 |
| 启用后页面无变化 | `matches` 不覆盖当前 URL 或未授权站点 | 看站点权限；用 `about:blank` 与目标 URL 对比 |
| 看不到后台页 | MV3 是 service worker | Web Inspector 选 service worker，而非后台页 |
| native messaging 无响应 | 未声明权限或 handler 未实现 | 查 manifest `nativeMessaging` 与宿主 app 的 handler 类 |
| 页面 CSP 阻止注入 | 页面策略拦截 `<script>` | 看 console 的 CSP 报错，改用隔离世界 API |
| 卸载后扩展仍在 | PlugInKit 注册残留 | `pluginkit -r <path>` 后重启 Safari |
| 容器找不到 | bundle id 猜错或从未启用 | 用 `pluginkit` 输出反查真实路径与 id |

## 进阶方向

1. 对比 Safari 18 与 Safari 26 的 WebExtension API 支持矩阵，整理 MV2/MV3 差异。
2. 写一个最小 WebExtension，分别用 content script 与 `scripting.executeScript` 注入，比较隔离世界行为。
3. 实现一个 `SafariWebExtensionHandler`，观察 native messaging 的沙箱边界与可访问路径。
4. 用 PlugInKit 数据库与统一日志还原“注册 → 启用 → 注入”的完整时间线。
5. 研究 `web_accessible_resources` 与页面 CSP 的交互，构造只读的检测用例。
6. 分析旧 Safari App Extension 的 `SFSafariExtensionHandler`，对比其权限模型与 WebExtension 的差异。

## 参考来源

- [Safari Extensions | Apple Developer](https://developer.apple.com/safari/extensions/)（访问于 2026-12-14）
- [SafariServices | Apple Developer Documentation](https://developer.apple.com/documentation/safariservices)（访问于 2026-12-14）
- [SFSafariExtension | Apple Developer Documentation](https://developer.apple.com/documentation/safariservices/sfsafariextension)（访问于 2026-12-14）
- [WebExtensions | MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions)（访问于 2026-12-14）
- [content_scripts | MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/content_scripts)（访问于 2026-12-14）
- [Native messaging | MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging)（访问于 2026-12-14）
- [WebKit Blog](https://webkit.org/blog/)（访问于 2026-12-14）
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web)（访问于 2026-12-14）
