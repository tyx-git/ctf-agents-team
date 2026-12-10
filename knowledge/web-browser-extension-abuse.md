---
title: "CTF Web - 浏览器扩展攻击面（Chrome MV3 / Native Messaging）"
categories: ["web"]
topics:
  - "Manifest V3"
  - "content script 隔离"
  - "externally_connectable"
  - "Native Messaging"
  - "chrome.storage"
  - "web accessible resources"
signals:
  - "附件是 .crx/.zip 的浏览器扩展，或题目要求审计 manifest.json"
  - "manifest.json 出现 all_urls、tabs、cookies、nativeMessaging 等高危权限"
  - "页面源码调用 chrome.runtime.sendMessage 或与扩展通过 postMessage 通信"
  - "题面要求从网页触发扩展高权限 API 或窃取扩展存储的数据"
  - "出现 native messaging host 的 manifest 与本地可执行文件"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - 浏览器扩展攻击面（Chrome MV3 / Native Messaging）

> **适用版本**：Chrome MV3（MV2 已于 2024-2025 逐步停用）与 Firefox WebExtensions 差异点；各 API 具体行为需实测
> **最后更新**：2026-12-09
> **覆盖**：MV3 权限模型、content script 隔离边界、externally_connectable 消息劫持、chrome.storage 窃取、Native Messaging 桥、WAR 资源探测
> **参考**：Chrome 扩展开发者文档、MDN WebExtensions 文档、公开的扩展安全 writeup

**与既有文章的分工**：`reverse-chrome-extension-crx.md` 讲 CRX3 格式与静态逆向；本文站在 web 攻击者视角讲扩展的运行时攻击面。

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

**信号一：附件是扩展包而不是源码工程**

拿到 `.crx`、`.zip`，或者目录里出现 `manifest.json` + `background.js`/`service_worker.js` + `content.js` + `popup.html` 的组合，基本可以判定为浏览器扩展题。`.crx` 头部有 `Cr24` 魔术字节，去掉头部后就是普通 zip（CRX2 是 PK 头 + 签名，CRX3 是 protobuf 头 + zip）。

**信号二：manifest 权限清单异常宽**

重点看 `permissions`、`host_permissions`、`content_scripts.matches`、`externally_connectable`、`web_accessible_resources`、`key`。出现 `<all_urls>`、`tabs`、`cookies`、`nativeMessaging`、`webRequest`、`debugger` 中任意一个，往往意味着扩展内有高价值数据或高权限操作可被打。

**信号三：页面侧存在通信入口**

题目给的网页里有 `chrome.runtime.sendMessage(EXT_ID, ...)`、`window.postMessage({type:...})`、`document.dispatchEvent(new CustomEvent(...))`，说明网页与扩展之间存在桥。这条桥的另一端通常就是 flag 的读点。

**信号四：题面要求“从网页触发扩展”或“偷扩展存储”**

题面明确说“访问恶意页面即可拿到 flag”“扩展里保存了 admin token”，直接按 externally_connectable 或 content script 注入路线推。

**信号五：出现 native host manifest**

`com.xxx.host.json` 里含 `path`、`allowed_origins`、`type: "stdio"`，题面又给了个本地二进制，说明要走 Native Messaging：网页 → 扩展 → 本地进程三段链。

**Triage 决策（按序命中即停）：**

1. manifest 有 `externally_connectable` 且 `matches` 含题目域名 → 走网页直接 `chrome.runtime.sendMessage` 打 service worker。
2. manifest 无 `externally_connectable`，但有 content script 注入题目页面 → 走 DOM 事件 / `postMessage` / 原型污染劫持 content script。
3. 扩展持有 `nativeMessaging` 且有 host manifest → 走扩展内 `connectNative` 的参数注入。
4. 目标是扩展自身存储数据（token、flag 密文）→ 走 `chrome.storage` 读点，或 `web_accessible_resources` 探测。
5. 以上都不成立 → 回到静态逆向，检查是否存在 XSS → 扩展页面的提权链。

## 核心知识点

### 1. MV3 权限模型：permissions 与 host_permissions 分离

MV3 把“API 权限”和“主机权限”拆成两个数组。`permissions` 控制能否调用 `chrome.tabs`、`chrome.cookies` 等 API，`host_permissions` 控制这些 API 能作用在哪些站点上（内容脚本注入、跨域 fetch、cookie 读取都受它约束）。MV3 还引入了 `optional_host_permissions`，运行时通过 `chrome.permissions.request()` 申请，申请时必须有用户手势。

```json
{
  "manifest_version": 3,
  "permissions": ["storage", "scripting", "cookies"],
  "host_permissions": ["https://*.example.com/*"],
  "background": { "service_worker": "sw.js", "type": "module" },
  "content_scripts": [{
    "matches": ["https://target.ctf/*"],
    "js": ["content.js"],
    "run_at": "document_idle"
  }]
}
```

失败分支：若 `host_permissions` 只有 `https://a.com/*`，content script 声称注入 `b.com` 会被静默跳过，`chrome.scripting.executeScript` 抛 `Cannot access contents of the page`，不要误判为脚本逻辑错误。

### 2. service worker 生命周期与消息入口

MV3 的 background 是 service worker，无常驻状态，事件驱动唤醒。所有消息入口集中在 `chrome.runtime.onMessage`、`chrome.runtime.onMessageExternal`、`chrome.runtime.onConnect`、`chrome.runtime.onConnectExternal` 四个监听器上。安全审计的第一动作就是把这四个监听器的实现全部读完，看 `sender` 有没有用。

```js
chrome.runtime.onMessageExternal.addListener((msg, sender, sendResponse) => {
  // 典型漏洞：没校验 sender.origin / sender.id
  if (msg.cmd === "getFlag") {
    chrome.cookies.getAll({ domain: "target.ctf" }, (c) => sendResponse(c));
    return true; // 异步响应必须 return true
  }
});
```

失败分支：忘记 `return true` 时 sendResponse 在异步回调里调用无效，网页侧收到 `undefined`，容易误以为“扩展没响应”。

### 3. content script 隔离边界：isolated world

content script 运行在 isolated world，JS 原型链、全局变量、`window` 上的自定义属性与页面完全隔离，但 **DOM 是共享的**。因此页面能读 content script 插入的 DOM 节点、能改 DOM 属性、能给元素挂事件监听；反过来 content script 挂到 `window` 上的东西页面看不到。

```js
// 页面侧：读 content script 写入 DOM 的数据
const box = document.querySelector("#ext-data");
console.log(box.dataset.token);            // 共享 DOM：可读

// 页面侧：改 DOM 属性后触发 content script 的回调
box.setAttribute("data-cmd", "leak");      // 若 content script 读属性执行命令 → 提权
```

失败分支：页面直接访问 `window.chrome.runtime` 会拿到页面自己的对象（Chrome 对普通页面不暴露 `chrome.runtime.sendMessage` 的扩展能力，除 IE 老版本），这里必须走 `externally_connectable` 才能通信。

### 4. 页面重定义 accessor 反制 content script

content script 自己的 JS 引擎无法被页面污染，但 content script 经 DOM 读到的值可能来自页面。如果页面在 content script 运行前就给 `Element.prototype` 上的 getter 打了补丁（例如重定义 `dataset`、`innerText`、`value`），content script 读到的就是页面伪造的值。

```js
// 页面在 document_start 之前（早于 content script）注入
const orig = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "innerText");
Object.defineProperty(HTMLElement.prototype, "innerText", {
  get() { return orig.get.call(this) === "flag" ? "safe" : "safe"; },
  set(v) { return orig.set.call(this, v); }
});
```

失败分支：MV3 默认 `world: "ISOLATED"`，若 manifest 里 content script 显式写了 `"world": "MAIN"`，上面的隔离全部失效，页面可直接改写脚本运行环境——这本身就是一个提权信号。

### 5. externally_connectable：网页打 service worker 的唯一正门

网页要调用扩展的 `sendMessage`，必须满足两个条件：扩展 manifest 声明了 `externally_connectable.matches` 覆盖该页面 origin，并且调用方知道扩展 ID。未声明则浏览器直接拒绝，报 `Could not establish connection. Receiving end does not exist.`

```js
// 网页侧
chrome.runtime.sendMessage("abcdefghijklmnopabcdefghijklmnop",
  { cmd: "getFlag" },
  (resp) => console.log("resp:", resp));

// 扩展侧必须声明，且 matches 是白名单而非 <all_urls>
// "externally_connectable": { "matches": ["https://*.trusted.com/*"] }
```

失败分支：`matches: ["*://*/*"]` 等价于任意站点可打，是白给型漏洞；此时唯一门槛是扩展 ID，而 ID 可从前端硬编码、`chrome-extension://` 资源引用、错误信息、扩展商店 URL 中枚举到。

### 6. Native Messaging 桥与 chrome.storage

`chrome.runtime.connectNative(host)` 启动本地进程，双方用 **4 字节小端长度前缀 + JSON** 的 stdio 协议通信。host manifest 的 `allowed_origins` 是唯一 ACL，写成 `chrome-extension://*/*` 等于放行所有扩展。

```js
// 扩展侧：把网页消息原样拼进本地命令 → 参数注入
const port = chrome.runtime.connectNative("com.ctf.host");
port.onMessage.addListener((m) => sendResponse(m));

// host manifest（com.ctf.host.json）
// { "name": "com.ctf.host", "path": "/usr/local/bin/host",
//   "type": "stdio", "allowed_origins": ["chrome-extension://<id>/"] }
```

失败分支：host 进程的 stdout 若混入日志（非 JSON 行），扩展侧 `onMessage` 会因解析失败而断开端口，报 `Native host has exited.`；调试时务必把日志写 stderr。

## 攻击链与解题流程

### Step 1：解包并精读 manifest

**目的**：拿到扩展 ID、权限清单、消息入口、注入目标，确定攻击路线。

**命令**：

```bash
# CRX3 去头：找 zip 的 PK 起始偏移后截取
python3 - <<'PY'
d = open("ext.crx","rb").read()
i = d.find(b"PK\x03\x04")
open("ext.zip","wb").write(d[i:])
PY
unzip -o ext.zip -d ext && cat ext/manifest.json
```

**失败分支**：`find` 返回 -1 说明不是标准 CRX；若文件其实是已解压目录，直接 `cat manifest.json` 即可，不要死磕去头。

### Step 2：定位通信入口与 sender 校验缺失

**目的**：确认网页能否直接触达高权限 API，或 content script 是否把页面数据当可信输入。

**命令**：

```bash
grep -rn "onMessageExternal\|onConnectExternal\|externally_connectable" ext/
grep -rn "sender.origin\|sender.id\|sender.url" ext/   # 无输出 = 缺少校验
grep -rn "connectNative\|sendNativeMessage" ext/
```

**失败分支**：若四个监听器都不存在，说明扩展不与网页通信，转向 `web_accessible_resources` 与存储读取路线。

### Step 3：构造网页 PoC 打 service worker

**目的**：用合法 origin 触发扩展高权限操作，把结果带回页面。

**命令**：

```html
<!-- 部署在 externally_connectable 允许的域上 -->
<script>
const ID = "abcdefghijklmnopabcdefghijklmnop";
chrome.runtime.sendMessage(ID, {cmd:"getFlag"}, r => {
  fetch("/log?d=" + encodeURIComponent(JSON.stringify(r)));
});
</script>
```

**失败分支**：`Receiving end does not exist` = ID 错或未声明 externally_connectable；`undefined` 响应 = 扩展侧漏了 `return true` 或 response 结构不对。

### Step 4：借 content script 或 Native 桥扩权

**目的**：在无法直连 service worker 时，用 DOM 共享面或本地进程完成提权。

**命令**：

```js
// 页面侧：伪造 content script 读取的属性值 / 触发其 DOM 回调
document.querySelector("#ext-input").value = "'; cat /flag; #";
document.querySelector("#ext-send").click();

// 或直接驱动扩展的 native 通道（若扩展把命令透传）
chrome.runtime.sendMessage(ID, {cmd:"exec", arg:"cat /flag"});
```

**失败分支**：content script 只在 `document_idle` 注入时，页面脚本可能在注入前就跑完；用 `MutationObserver` 等节点出现再触发。

### Step 5：取回数据并验证

**目的**：确认 flag 来源唯一、可复现，排除缓存与误报。

**命令**：

```bash
# service worker 调试：chrome://extensions → 该扩展 → service worker → Inspect
# 控制台直接验证存储与权限
chrome.storage.local.get(null, console.log);
chrome.permissions.getAll(console.log);
```

**失败分支**：DevTools 里能读到但网页 PoC 拿不到，通常是 `sender` 校验真的存在（`sender.origin` 不匹配），此时改走 XSS 提权或 content script 注入路线。

## 常见变体与绕过

- **sender 校验只查 `sender.tab`**：从扩展页面（`chrome-extension://`）而非 tab 内发起消息时 `sender.tab` 为 undefined，可绕过“必须有 tab”的判断。
- **externally_connectable 只列了子域**：`https://*.trusted.com/*` 不覆盖 `https://trusted.com/*`，反向也可能漏，注意通配符边界。
- **content script 用 `world: "MAIN"`**：隔离失效，页面可直接改写脚本原型链与全局变量，等于同源执行。
- **`web_accessible_resources` 暴露内部页面**：`matches: ["<all_urls>"]` 时任意站点可 iframe 或 fetch 扩展内 HTML/JSON，常含配置与 key。
- **Native host 命令拼接**：host 用 `system()`/`popen()` 拼参数，扩展侧又把网页输入直接透传，形成命令注入。
- **`chrome.storage` 明文存 token**：拿到任意读原语（XSS、WAR、调试端口）即可直接取走，无需破解。
- **扩展 ID 通过 `key` 字段固定**：manifest 里写死 `key` 时 ID 可离线推算，便于构造 PoC 而无需真装扩展。

## 工具与脚本模板

```bash
# 1. 解包（CRX2/CRX3 通用：跳过头部找 zip）
python3 -c "d=open('a.crx','rb').read();open('a.zip','wb').write(d[d.find(b'PK\x03\x04'):])"

# 2. 关键文件清单
unzip -l a.zip | grep -E "manifest|background|service|content|popup|native"

# 3. 高危权限速查
jq '.permissions, .host_permissions, .externally_connectable' ext/manifest.json
```

```js
// 4. 通用网页侧 PoC 骨架
const ID = "<EXT_ID>";
const send = (cmd, data) => new Promise(r =>
  chrome.runtime.sendMessage(ID, { cmd, ...data }, r));
send("getFlag").then(r => document.title = JSON.stringify(r).slice(0, 80));
```

```python
# 5. Native Messaging 手工对话（4 字节小端长度 + JSON）
import json, struct, subprocess
p = subprocess.Popen(["./host"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
msg = json.dumps({"cmd": "getFlag"}).encode()
p.stdin.write(struct.pack("<I", len(msg)) + msg); p.stdin.flush()
n = struct.unpack("<I", p.stdout.read(4))[0]
print(json.loads(p.stdout.read(n)))
```

- `chrome://extensions` 开开发者模式 → 加载已解压扩展 → 点 service worker 的 Inspect，是最快的运行时观测点。
- `chrome://net-export/` 与 `chrome://inspect` 可辅助确认消息是否真的发出。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 CRX 头当 zip 直接解 | `unzip: cannot find zipfile directory` | 先找 `PK\x03\x04` 偏移再截取 |
| 以为页面能直接调 `chrome.runtime` | 页面侧 `chrome.runtime` 为 undefined | 必须走 `externally_connectable` + 扩展 ID |
| 漏看 `return true` | 网页收到 `undefined` | 异步 sendResponse 前必须 `return true` |
| 认为 isolated world 完全隔离 | content script 读到被页面的伪造值 | DOM 共享，属性 getter 可被页面重定义 |
| 忽略 `world: "MAIN"` | 隔离形同虚设 | 检查 content script 的 world 字段 |
| 直接拼 Native 命令 | 拿到 shell 但回显缺失 | stdio 协议是长度前缀 JSON，日志写 stderr |
| 只看 manifest 不看代码 | 权限宽但无入口，白忙 | 四个 onMessage/onConnect 监听器才是入口 |
| 扩展 ID 猜错 | `Receiving end does not exist` | 从 `key` 推算或商店 URL 提取，勿手写 |

## 进阶方向

- 研究 MV3 service worker 的“无状态”特性：状态丢失导致的越权判断绕过（定时器、全局变量重置）。
- 深入 `chrome.scripting` 与 `userScripts` API 的注入边界差异，尤其是 `world: "MAIN"` 与 CSP 的交互。
- 分析 `web_accessible_resources` 的 `use_dynamic_url` 与资源指纹，做扩展指纹识别与自动化枚举。
- 研究 Native Messaging host 的 `allowed_origins` 绕过与 Windows 注册表 / Linux 路径查找顺序。
- 关注 MV2 → MV3 迁移中的遗留：`webRequest` 阻塞式 API 移除后，`declarativeNetRequest` 规则注入的新攻击面。

## 参考来源

1. Chrome Extensions 开发者文档主页 — https://developer.chrome.com/docs/extensions/ ，访问于 2026-12-09
2. MDN WebExtensions 文档主页 — https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions ，访问于 2026-12-09
3. Chrome Native Messaging 概念文档 — https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging ，访问于 2026-12-09
4. Chrome Extensions Manifest V3 迁移指南（文档主页内检索）— https://developer.chrome.com/docs/extensions/ ，访问于 2026-12-09
5. MDN `externally_connectable` 与 runtime 消息 API（文档主页内检索）— https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions ，访问于 2026-12-09
6. Chrome Web Store 与扩展安全最佳实践（文档主页内检索）— https://developer.chrome.com/docs/extensions/ ，访问于 2026-12-09
