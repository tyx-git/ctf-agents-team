---
title: CTF Reverse - Electron 应用逆向：asar、fuses 与运行时开关
categories:
  - reverse
topics:
  - Electron
  - asar 容器
  - electron fuses
  - NODE_OPTIONS
  - ASAR integrity
  - contextIsolation
signals:
  - app.asar
  - resources/app
  - Electron
  - package.json
  - fuses
  - nodeIntegration
load_when: 题目给出 Electron 桌面程序、resources/app.asar 或打包后的前端资源，需要解包、判断 fuses 限制、绕过运行时校验或定位主进程校验逻辑时加载。
---

# CTF Reverse - Electron 应用逆向：asar、fuses 与运行时开关

> **适用版本**: Electron 22–40（2024–2026 为主），Node.js 18–24，@electron/fuses 1.8+，@electron/asar 3.2+
> **最后更新**: 2026-12-14
> **覆盖**: asar 容器结构与偏移计算、integrity 块、fuses 位表与改写、NODE_OPTIONS/--inspect/--remote-debugging-port 前提、preload 边界、JS 解混淆、主进程校验点定位
> **参考**: Electron 官方安全文档、@electron/fuses 源码、@electron/asar、Electronegativity、webcrack
> **边界**: 纯浏览器端 JS 解混淆与 XSS 侧见 `knowledge/web-client-side-xss.md`；Node 服务端 RCE 见 `knowledge/web-node-python-rce.md`；WASM 模块见 `knowledge/reverse-wasm-js.md`。

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

Electron 应用在外观上和普通桌面程序无异，但目录结构高度固定：

```text
App/
├── App.exe                 # 主程序（改名后的 electron.exe）
├── resources/
│   ├── app.asar            # 前端 + 主进程 JS
│   ├── app.asar.unpacked/  # 原生模块与二进制
│   └── electron.asar       # 默认菜单/预加载（旧版本）
├── locales/
├── icudtl.dat
├── v8_context_snapshot.bin
└── *.dll                   # ffmpeg.dll / libEGL.dll / vk_swiftshader.dll
```

判据排序：`resources/app.asar` 存在 > `*.dll` 里有 `ffmpeg.dll`/`libEGL.dll` > 目录里有 `locales/*.pak` > 进程名带 `electron`。其中 `app.asar` 最硬——几乎不可能被别的框架使用。

### 三分钟判定脚本

```bash
#!/usr/bin/env bash
d="$1"
ls -la "$d/resources" 2>/dev/null
xxd -l 16 "$d/resources/app.asar" 2>/dev/null
strings -a "$d/App.exe" 2>/dev/null | grep -m3 -E 'electron|Electron'
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `resources/app.asar` 存在 | 标准打包 | 先解包，看 `package.json` 的 `main` |
| `resources/app/` 目录存在 | 未打包（开发模式） | 直接读源码，注意可能是 asar 解包后的残留 |
| `app.asar` 头部 JSON 里有 `integrity` | 开了 ASAR 完整性校验 | 先确认 fuse 是否启用，再决定改包还是打补丁 |
| 主程序体积 < 1 MB 且大量 `.dll` | 典型的 Electron 发行版 | 版本可从 `version` 资源或 `chrome_100_percent.pak` 推断 |
| 目录里有 `app.asar.unpacked/*.node` | 含原生模块 | 原生模块通常承载核心校验 |
| 只有单个大 exe，无 resources | 单文件打包（electron-builder portable / squirrel） | 先解自解压，或在临时目录找解包结果 |

判读要点：`app.asar.unpacked` 里的 `.node` 文件是「不受 asar 封装」的原生扩展，很多商业应用把 license 校验、加密算法放在这里。CTF 里如果 `app.asar` 里的 JS 看起来「什么都没做」，先看 `unpacked` 目录。

## 核心知识点

### 1. asar 容器：pickle 头与偏移计算

asar 不是压缩包，而是一段 JSON 头 + 连续的原始文件数据。头部沿用 Chromium 的 Pickle 格式：

| 偏移 | 长度 | 内容 |
| --- | --- | --- |
| 0x00 | 4 | pickle 长度（通常是 `headerSize + 4`） |
| 0x04 | 4 | 头部 JSON 的字节长度 `N` |
| 0x08 | N | UTF-8 JSON，形如 `{"files":{"main.js":{"size":123,"offset":"0"}}}` |
| 0x08+N | 0–3 | 4 字节对齐填充 |
| 对齐后 | — | 文件数据区，按 `offset` 字段定位 |

**为什么这么排**：前 8 字节是 Pickle 的「长度 + 载荷长度」双前缀，读法固定；JSON 头必须整体读出才能拿到每个文件的 `offset`（相对数据区起点，字符串形式）；对齐填充是因为 Chromium 的 Pickle 按 4 字节对齐；数据区放最后，因为文件内容长度不定。做题时先用前 8 字节算 `dataStart = 8 + N + pad`，再用 JSON 里的 `offset` 加 `dataStart`，两步都不能省。

`integrity` 字段是 Electron 30 之后加进 JSON 头的：

```json
"integrity": {
  "algorithm": "SHA256",
  "hash": "base64...",
  "blockSize": 4194304,
  "blocks": ["base64...", "..."]
}
```

`hash` 是整个 asar 的摘要，`blocks` 是分块摘要（每 4 MB 一块）。校验是否执行由 fuse `EnableEmbeddedAsarIntegrityValidation` 决定，不是「有 integrity 字段就一定校验」。

常用解包方式：

```bash
npx @electron/asar extract resources/app.asar out/
npx @electron/asar list resources/app.asar | head -50
```

手写解析器的价值在于「asar 被轻微改坏、标准工具拒绝解析」的场景：工具会校验 `offset` 连续性，人工解析可以忽略。CTF 里偶尔会把某个文件的 `offset` 改成负数或越界，逼你手工算。

一个细节：asar 里路径分隔用 `/`，目录项没有 `size`/`offset`，只有 `files` 子对象。写递归提取时先判断「有没有 `files` 键」，有就是目录。

### 2. fuses：位表、哨兵与改写

fuses 是编译进 Electron 二进制的「开关字节」，用来收紧运行时行为。@electron/fuses 的 wire 格式是：32 字节哨兵 `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX` + 1 字节格式版本 + 每个 fuse 1 字节（`0x30`=关，`0x31`=开）。

| fuse | 开启含义 | 对逆向的影响 |
| --- | --- | --- |
| `RunAsNode` | 允许 `ELECTRON_RUN_AS_NODE=1` 以纯 Node 运行 | 关掉后不能用 Node 直接跑主进程脚本 |
| `EnableCookieEncryption` | Cookie 用 OS 密钥加密 | 关掉可直接读 Cookies sqlite |
| `EnableNodeOptionsEnvironmentVariable` | 尊重 `NODE_OPTIONS` | 关掉后 `--require` 注入失效 |
| `EnableNodeCliInspectArguments` | 尊重 `--inspect`/`--inspect-brk` | 关掉后主进程无法附加调试器 |
| `EnableEmbeddedAsarIntegrityValidation` | 校验 asar 的 integrity 块 | 开着时改 asar 会启动失败 |
| `OnlyLoadAppFromAsar` | 只从 asar 加载，忽略 `app/` 目录 | 开着时「解包成目录」的绕过失效 |
| `LoadBrowserProcessSpecificV8Snapshot` | 浏览器进程用独立快照 | 影响 V8 堆布局与快照提取 |
| `GrantFileProtocolExtraPrivileges` | `file://` 拥有额外权限 | 开着时本地文件读取面更大 |

**为什么这么排**：前三个是「进程形态」开关（怎么启动、读什么环境），中间两个是「完整性」开关（能不能改包），最后三个是「特权与快照」开关。做题时按这个顺序检查：先看能不能用 `ELECTRON_RUN_AS_NODE` 或 `NODE_OPTIONS` 拿到执行环境（成本最低），不行再看完整性校验（要打补丁），最后才动快照与协议特权。

读 fuses 的最稳方式是 `npx @electron/fuses read --app App.exe`；手写解析就搜哨兵字节，向后偏移 32 字节读版本，再逐字节读 `0x30/0x31`。改写同理，把对应字节改成 `0x31` 即可——但要注意：**切换 `EnableEmbeddedAsarIntegrityValidation` 之后，改过的 asar 会被拒绝**，两个动作要么都做（关校验 + 改包），要么都不做。

`OnlyLoadAppFromAsar` 是 CTF 里最常见的「防解包目录」手段：把 asar 解包成 `resources/app/` 后，Electron 仍只读 asar，改了目录不生效。对策是先确认这个 fuse 的字节值，关闭后再用目录形式启动。

还有一个容易忽略的点：fuses 存在**每个** Electron 二进制里（主程序、helper 进程可能各有一份），某些打包工具只改主程序。检查 helper（如 `App Helper.exe`）可能发现没改的副本。

### 3. 运行时开关：NODE_OPTIONS、--inspect 与远程调试

Electron 的调试入口有三类，前提各不相同：

| 开关 | 作用面 | 前提 | 典型用途 |
| --- | --- | --- | --- |
| `ELECTRON_RUN_AS_NODE=1` | 整个进程降级为 Node | fuse `RunAsNode` 开启 | 直接 `node -e` 跑主进程逻辑 |
| `NODE_OPTIONS=--require x.js` | 主进程启动前注入 | fuse `EnableNodeOptionsEnvironmentVariable` 开启 | 注入 hook、dump 内存、改校验函数 |
| `--inspect=9229` / `--inspect-brk` | 主进程 Node 调试器 | fuse `EnableNodeCliInspectArguments` 开启 | 断点、调用栈、`Runtime.evaluate` |
| `--remote-debugging-port=9222` | 渲染进程 Chromium DevTools | 多数发行版默认允许 | 看页面、执行 JS、抓网络 |
| `--remote-debugging-pipe` | 渲染进程，走 stdio | 同端口方式，但无监听端口 | 容器内、无网络时调试 |

**为什么这么排**：第一行是「换运行时」，第二行是「在运行时之前插代码」，第三、四、五行是「附加调试器」，作用面从主进程到渲染进程。做题顺序也照此：能用 `RunAsNode` 就直接把主进程脚本当普通 Node 跑（最省事）；不行用 `NODE_OPTIONS` 注入；再不行才附加调试器——因为调试器需要 fuse 允许且会改变时序。

`NODE_OPTIONS=--require` 的现实限制比文档写的多：打包后的应用里，Electron 会过滤部分选项，且 `--require` 要求路径可解析。稳妥做法是把 hook 脚本放到应用目录内，用绝对路径，并确认 fuse 字节为 `0x31`。

`--remote-debugging-port` 与 `--inspect` 的区别常被混淆：前者开的是 Chromium 的 DevTools 协议端口，能看渲染进程的页面、DOM、网络；后者开的是 Node 的 inspector 协议，能看主进程的 JS 调用栈与模块。两者端口不同、协议不同，主进程的校验逻辑只在后者可见。

若两个端口都被封，还可以用 `--enable-logging --v=1` 拿到 Chromium 日志，或用 `ELECTRON_ENABLE_LOGGING=1` 看主进程 `console.log`。日志往往直接打印校验失败原因，比调试器更快。

### 4. ASAR integrity：校验时机与失败行为

integrity 校验不是「启动时全量哈希」，而是分块校验、按需触发：

| 场景 | 是否校验 | 失败表现 |
| --- | --- | --- |
| fuse 关闭 | 否 | 无 |
| fuse 开启 + Windows | 是，读 asar 时按块校验 | 启动即崩，事件日志有 integrity 错误 |
| fuse 开启 + macOS | 是，配合代码签名 | 签名不匹配直接拒绝启动 |
| 只改 asar 尾部追加数据 | 是，整包哈希变化 | 启动失败 |
| 只改 `app.asar.unpacked` 内文件 | 否（不在 asar 内） | 正常启动 |
| 用目录形式（`app/`）且 `OnlyLoadAppFromAsar` 关闭 | 否 | 正常启动 |

**为什么这么排**：前两行是「开关状态」，决定有没有校验；中间两行是「平台差异」，Windows 用分块哈希、macOS 还叠了签名；后两行是「绕过面」——`unpacked` 与目录形式都不在 asar 哈希范围内。做题时先查 fuse，再决定改哪里：改 `unpacked` 最安全，改 asar 本体必须同时关校验。

平台差异值得展开：macOS 上 asar 的哈希被写进代码签名的 sealed resources，改 asar 会让签名失效，Gatekeeper 直接拒绝；Windows 没有等价机制，所以 Electron 自己实现了 integrity 块。这也是为什么同一个应用在两个平台上的绕过手法不同。

失败行为也有区别：Windows 上通常是主进程抛异常后退出，日志里出现 `Integrity check failed`；macOS 上是启动器层面拒绝，根本进不到 JS。Linux 上 Electron 不实现 integrity 校验，即使 JSON 头里有字段也被忽略——所以同一个包在 Linux 上能改、在 Windows 上崩，是正常现象，不要误判成「改坏了」。CTF 环境多为 Linux/Windows，关注前者即可。

若必须改 asar 又不想关 fuse，可以试「重算哈希」：integrity 块在 JSON 头里，改完文件后按同样算法重算 `hash` 与 `blocks` 再写回。前提是能改 JSON 头且长度不变（或同步改 `headerSize`），工程量大但可行。

### 5. preload 与渲染进程边界

Electron 的安全模型由 `webPreferences` 决定，逆向时这张表决定了「能从渲染进程拿到什么」：

| 配置 | 默认值（Electron 20+） | 逆向含义 |
| --- | --- | --- |
| `contextIsolation` | `true` | preload 与页面隔离，页面拿不到 Node |
| `nodeIntegration` | `false` | 渲染进程无 `require` |
| `sandbox` | `true`（渲染进程） | preload 只能用受限 API |
| `webSecurity` | `true` | 同源策略生效 |
| `allowRunningInsecureContent` | `false` | 不加载混合内容 |
| `preload` | 由应用指定 | 唯一的桥，通常 `contextBridge.exposeInMainWorld` |
| `enableRemoteModule` | 已移除 | 老版本的 `remote` 模块不再可用 |

**为什么这么排**：前三行是「隔离强度」，默认全开时渲染进程几乎无权限；中间两行是「网络与内容策略」；最后两行是「桥接面」——`preload` 是唯一合法的越界通道，`remote` 已废弃。做题时先读 `package.json` 与主进程的 `BrowserWindow` 构造参数，确认哪些默认被改过；被改成 `contextIsolation:false` + `nodeIntegration:true` 的应用，渲染进程里直接有 `require`，等于把 Node 暴露给页面。

`contextBridge` 暴露的 API 是攻击面：常见写法 `exposeInMainWorld('api', { readFile, exec })`，如果 `exec` 直接转发 `child_process.exec` 且不过滤参数，页面就能执行命令。CTF 里这类「桥太宽」比内存破坏更常见。

`preload` 脚本本身在渲染进程启动前执行，能访问 Node（若 sandbox 关闭）。逆向时先找 `preload.js`，它通常包含 IPC 通道名与参数校验，是「主进程能力」的清单。

IPC 通道是另一条线索：`ipcMain.handle('verify', ...)` 注册的通道名会以字符串出现在 asar 里，顺着通道名能找到主进程的处理函数。

`sandbox: true` 与 `contextIsolation: true` 是两件事，别合并判断：前者限制 preload 能用哪些 Node API（文件、子进程都被裁掉），后者限制页面能否看到 preload 的对象。常见错误组合是 `contextIsolation: true` + `sandbox: false`——页面仍看不到 Node，但 preload 有完整 Node 权限，桥一旦暴露 `exec` 就等于命令执行。

`utilityProcess` 是 Electron 22 之后新增的「子进程」形态，用它跑的校验逻辑不在渲染进程也不在主进程的常规调用栈里，抓主进程调试器会漏掉。遇到「校验结果对但找不到比较点」时，检查有没有 `utilityProcess.fork`。

### 6. JS 解混淆：string array、控制流平坦化与打包器

Electron 应用的 JS 常被商业混淆器处理，识别器比手工还原更重要：

| 混淆器 | 特征 | 还原思路 |
| --- | --- | --- |
| javascript-obfuscator / obfuscator.io | 字符串数组 + `_0x` 前缀、`atob`/RC4 解码器 | 提取数组，按索引重放解码函数 |
| 控制流平坦化 | `switch` + 状态变量、`while(true)` | 用 angr 式符号执行或 AST 简化 |
| 死代码注入 | 大量 `if (false)`、永不执行的函数 | 常量折叠后 DCE |
| eval 打包器 | 单个大字符串 + `eval`/`Function` | 动态执行并 dump 参数 |
| jscrambler | 自校验、域锁定、`debugger` 陷阱 | 先 patch 自校验与 `debugger` |
| bytenode | `.jsc` 文件、V8 字节码 | 用对应 V8 版本加载，或反编译字节码 |

**为什么这么排**：前四行是「源码级混淆」，输入仍是 JS，可用 AST 工具处理；后两行是「运行时级保护」，输入已是字节码或有反调试，必须先解决执行环境。做题时先判断「拿到的是 JS 还是字节码」——`.jsc` 直接归到 bytenode 分支，不要再套 AST 工具。

`webcrack` 是目前最省事的一站式工具：能解 obfuscator.io 的字符串数组、还原 `eval` 打包、反编译部分 bytenode。用法 `npx webcrack input.js -o out/`，它会输出「可读版本 + 诊断信息」。

手工还原 string array 的步骤：找到数组变量与解码函数（通常形如 `function _0x1234(a, b) {...}`），在 Node 里 `require` 该片段或 `eval`，把数组元素逐个解码成明文，再全局替换。关键是先确认解码函数无副作用（不依赖 `window`、不检测环境）。

控制流平坦化不要硬读：把状态变量与 `switch` 分支抽出来，按「状态转移表」重建基本块顺序，比逐行读快得多。若分支里还有 opaque predicate（恒真/恒假），先用常量传播消掉。

`debugger` 陷阱的处理：在 DevTools 里右键「Never pause here」，或在加载前 patch 掉 `debugger` 语句（AST 层面删除）。

### 7. 定位主进程校验逻辑

Electron 的校验通常落在四类位置：

| 位置 | 特征 | 绕过方式 |
| --- | --- | --- |
| asar 内 JS | 明文函数名如 `verifyLicense` | 直接改 JS 后重打包 |
| preload + IPC | 通道名 `verify`/`activate` | 改 preload 或模拟 IPC 返回 |
| 原生模块 `.node` | `app.asar.unpacked` 下的二进制 | 逆向或替换为恒真实现 |
| 远程校验 | 启动时请求服务器 | 抓包改响应，或本地 mock |

**为什么这么排**：前三行是「本地校验」，按封装深度递增——JS 最浅、preload 居中、原生模块最深；最后一行是「远程校验」，不在本地代码里，但可用网络层拦截。做题时从最浅的开始：先读 asar 内的 JS，找不到再读 preload，再找不到才逆 `.node`，最后才考虑抓包。

定位技巧：在 asar 解包目录里 `grep -rn "flag\|license\|verify\|activate"`；关注 `package.json` 的 `main` 指向的入口，从入口追 `app.whenReady()` 之后的初始化链。校验往往在 `whenReady` 里同步执行，失败则 `app.quit()`。

若校验在原生模块，先看导出函数名（`nm -D module.node`），再用 IDA 看参数；很多模块只是把「字符串比较」包了一层，patch 掉 `strcmp` 的返回值即可。

远程校验的判据：启动时出现网络请求、失败提示「网络错误」而非「key 错误」。此时用 mitmproxy 拦包，改响应体里的 `valid:false` 为 `true`。

判断「校验在哪一层」有个省事的办法：把 asar 解包后整目录替换成一份「只打印 `require` 了哪些模块」的探针入口，看应用还能不能启动。若直接崩，说明校验在入口之前（preload 或原生模块）；若能进到窗口，说明校验在入口之后，顺着 `whenReady` 的回调往下找即可。这一步比逐层 grep 快得多。

原生模块的参数常常不好读，但从「谁调用它」入手可以绕开：在 asar 里找到 `require('...node')` 的位置，看传参的字符串是不是就是用户输入；若是，直接在 JS 侧替换该模块为 `{ verify: () => true }`，比逆二进制省时间。前提是模块没做自校验。

最后别忘了 `package.json` 里的 `main` 可能不是唯一入口：`build` 段、`files` 段会揭示打包时包含/排除了什么，`asarUnpack` 字段则直接列出哪些文件在 `unpacked` 目录，是最快的「核心逻辑在哪」索引。

## 攻击链与解题流程

### Step 1：判定打包形态

**前置条件**：拿到应用目录；有 `file`、`xxd`。

**命令**：

```bash
ls -la app/resources
xxd -l 16 app/resources/app.asar
strings -a app/resources/app.asar | head -20
```

**预期输出**：`app.asar` 前 8 字节可读出 pickle 长度与 JSON 长度，`strings` 里出现 `package.json`、`main` 等键名，确认是标准 asar。

**失败分支**：

- 没有 `app.asar` 但有 `app/` 目录 → 未打包或已解包，直接读源码。
- 单个 exe 无 resources → 单文件打包，先解自解压或在 `%TEMP%` 找解包目录。
- asar 头部不是合法 pickle → 被自定义封装，按魔数搜 JSON 起点。

### Step 2：解包并读主进程入口

**前置条件**：已定位 asar；有 Node 环境。

**命令**：

```bash
npx @electron/asar extract app/resources/app.asar out/
cat out/package.json
sed -n '1,80p' "out/$(python -c "import json;print(json.load(open('out/package.json'))['main'])")"
```

**预期输出**：`package.json` 的 `main` 指向主进程入口（如 `main.js`），入口里有 `app.whenReady()` 与校验调用。

**失败分支**：

- 标准工具拒绝解析 → 手写 pickle 解析，忽略 offset 连续性检查。
- `main` 指向的文件不存在 → asar 被裁剪，按 `files` 列表找实际入口。
- 入口全是混淆代码 → 先过 Step 5 的解混淆。

### Step 3：读 fuses 与完整性状态

**前置条件**：已定位主程序二进制。

**命令**：

```bash
npx @electron/fuses read --app app/App.exe
xxd -l 64 app/resources/app.asar | head
```

**预期输出**：列出 8 个 fuse 的开/关状态；若 `EnableEmbeddedAsarIntegrityValidation` 为开，asar 头部能看到 `integrity` 字段。

**失败分支**：

- 工具报找不到哨兵 → 非标准打包或已 patch，手工搜 `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`。
- 读到的 fuse 与行为不符 → 检查 helper 进程二进制，可能只改了主程序。
- `read` 输出全为默认值 → 二进制里根本没有 fuse wire（旧版本 Electron），改包无需顾虑完整性。

### Step 4：选择执行环境

**前置条件**：已知 fuse 状态。

**命令**：

```bash
ELECTRON_RUN_AS_NODE=1 ./App.exe -e "console.log(process.versions)"
NODE_OPTIONS="--require $(pwd)/hook.js" ./App.exe
./App.exe --inspect=9229
```

**预期输出**：第一条打印 Node 版本（说明 `RunAsNode` 开）；第二条加载 hook（说明 `NODE_OPTIONS` 未被禁）；第三条输出 `Debugger listening on ws://...`。

**失败分支**：

- 第一条无输出 → `RunAsNode` 关，改用第二条或第三条。
- 第二条被忽略 → fuse 关，直接改 asar。
- 第三条无监听 → `EnableNodeCliInspectArguments` 关，改用 `--remote-debugging-port` 看渲染进程。

### Step 5：改包或 patch 并验证

**前置条件**：已定位校验函数；已确认完整性校验状态。

**命令**：

```bash
# 改 JS 后重打包（先确认 integrity fuse 已关）
npx @electron/asar pack out/ app/resources/app.asar
# 或原地 patch 二进制里的比较指令
python - <<'PY'
data = bytearray(open('App.exe','rb').read())
i = data.find(b'\x74\x0f')  # 示例：把 je 改成 jne
print(hex(i))
PY
```

**预期输出**：改包后应用正常启动，校验通过；或 patch 后比较分支被反转，任意输入都通过。

**失败分支**：

- 启动报 integrity 错误 → 先关 fuse 或重算哈希块。
- 改包后白屏 → 检查 asar 内 `offset` 是否因重打包错位。
- patch 后崩溃 → 目标指令不是分支而是函数返回，需看上下文。

## 常见变体与绕过

- **`OnlyLoadAppFromAsar` 开启**：目录形式无效，先改 fuse。
- **integrity 开启**：改 `unpacked` 或重算哈希块。
- **`RunAsNode` 关闭**：改用 `NODE_OPTIONS` 或调试端口。
- **`NODE_OPTIONS` 被禁**：改 asar 内的 preload。
- **单文件打包**：先解自解压或在临时目录抓解包结果。
- **asar 二次封装**：自定义头 + 加密数据，按魔数找真实载荷。
- **原生模块校验**：`.node` 里做 license 检查，patch 导出函数。
- **远程校验**：mitmproxy 改响应。
- **V8 字节码（bytenode）**：用对应 Node 版本加载 `.jsc`，或 `bytenode` 反编译。
- **`debugger` 陷阱 + 自校验**：先 patch，再调试。
- **Electron 老版本 `remote` 模块**：渲染进程直接调主进程，找 `require('@electron/remote')`。
- **`contextIsolation:false` + `nodeIntegration:true`**：渲染进程即 Node，直接在页面里执行。

## 工具与脚本模板

- **`@electron/asar`**：解包、打包、列表。
- **`@electron/fuses`**：读写 fuse 位。
- **`webcrack`**：一站式 JS 解混淆与 bytenode 反编译。
- **`deobfuscator`**：obfuscator.io 专用还原。
- **`Electronegativity`**：配置面审计（找危险 `webPreferences`）。
- **`asar` 手工解析脚本**：见下，读头部与文件偏移。
- **`mitmproxy`**：拦远程校验。
- **`chrome://inspect`**：接 `--remote-debugging-port`。
- **`node --inspect`**：接主进程调试器。
- **`objdump` / `IDA`**：原生模块逆向。
- **`7z`**：解 electron-builder 的 NSIS/portable 包。
- **`strings`**：快速找通道名与错误提示。

```python
#!/usr/bin/env python3
"""只读解析：输出 asar 头部 JSON 摘要与每个文件的偏移，不解包。"""
import json
import struct
import sys

def main(path: str) -> None:
    with open(path, "rb") as fh:
        head = fh.read(8)
        pickle_len, json_len = struct.unpack("<II", head)
        raw = fh.read(json_len)
    meta = json.loads(raw.decode("utf-8"))
    data_start = 8 + json_len
    data_start += (-data_start) % 4
    print(f"pickle={pickle_len} json={json_len} data_start={data_start:#x}")
    if "integrity" in meta:
        print("integrity:", meta["integrity"].get("algorithm"), meta["integrity"].get("hash", "")[:16])
    for name, node in meta.get("files", {}).items():
        if "offset" in node:
            print(f"{name:40} off={data_start + int(node['offset']):#x} size={node['size']}")
        else:
            print(f"{name:40} <dir>")

if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 忽略对齐填充 | 文件内容错位 1–3 字节 | `data_start` 按 4 字节对齐 |
| 把 `integrity` 当必然校验 | 改包后正常启动 | 先读 fuse 状态 |
| 只改 asar 不关校验 | 启动即崩 | 关 `EnableEmbeddedAsarIntegrityValidation` |
| 混淆当加密 | 解出的 JS 仍是乱码 | 区分源码混淆与字节码 |
| `.jsc` 用 AST 工具 | 工具报解析失败 | 换 bytenode 路线 |
| `--inspect` 无响应 | 端口不监听 | 检查 fuse 或改用 `--remote-debugging-port` |
| 只看主程序 | fuse 与行为不符 | 检查 helper 进程 |
| 忘记 `unpacked` | 改了 asar 但行为不变 | 核心逻辑可能在 `.node` |

## 进阶方向

- asar integrity 重算与签名伪造。
- bytenode 字节码反编译与版本适配。
- Electron IPC 通道的静态提取与 fuzz。
- 基于 `utilityProcess` 的多进程校验链。
- V8 快照提取与堆内字符串恢复。

## 参考来源

- [Electron 安全文档](https://www.electronjs.org/docs/latest/tutorial/security) — 访问于 2026-12-14
- [Electron fuses 文档](https://www.electronjs.org/docs/latest/tutorial/fuses) — 访问于 2026-12-14
- [@electron/fuses](https://github.com/electron/fuses) — 访问于 2026-12-14
- [@electron/asar](https://github.com/electron/asar) — 访问于 2026-12-14
- [Electronegativity](https://github.com/doyensec/electronegativity) — 访问于 2026-12-14
- [webcrack](https://github.com/j4k0xb/webcrack) — 访问于 2026-12-14
- [Electron ASAR Integrity 公告](https://www.electronjs.org/blog/asar-integrity) — 访问于 2026-12-14
- [Chromium Pickle 格式](https://chromium.googlesource.com/chromium/src/+/main/base/pickle.h) — 访问于 2026-12-14
