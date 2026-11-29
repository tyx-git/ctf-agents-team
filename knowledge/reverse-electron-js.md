---
title: CTF Reverse - Electron 应用逆向与 JS 解混淆
categories:
  - reverse
topics:
  - Electron
  - asar
  - electron fuses
  - NODE_OPTIONS
  - javascript obfuscation
  - devtools
signals:
  - app.asar
  - resources/app
  - Electron
  - package.json
  - nodeIntegration
  - 桌面应用
load_when: 题目给出 Electron 桌面程序、resources/app.asar 或大量混淆的 JS，需要提取源码、绕过校验或利用渲染进程。
---

# CTF Reverse - Electron 应用逆向与 JS 解混淆

> **适用版本**: Electron 20 – 40（2023 – 2026），Node.js 16 – 24
> **最后更新**: 2026-11-29
> **覆盖**: asar 解包、app.asar.unpacked、electron fuses、ASAR integrity、NODE_OPTIONS/--inspect 滥用、JS 混淆还原、渲染进程 RCE
> **参考**: Electron 官方文档、@electron/fuses、Electronegativity、webcrack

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

- 安装目录有 `resources/app.asar`、`app.asar.unpacked/`、`electron.exe`/`Electron.app`。
- `package.json` 里有 `"main": "main.js"`、`electron` 依赖。
- 程序是桌面 GUI，但题目要求输入 license/flag，或存在“打开链接”“加载插件”功能。
- JS 文件被 `javascript-obfuscator` 处理：字符串数组、`_0x` 前缀、控制流平坦化。

### 5 分钟检查清单

```bash
# 1. 找 asar
find . -name "app.asar" -o -name "*.asar"
ls resources/

# 2. 解包
npx @electron/asar extract resources/app.asar app_extracted
# 或
npx asar extract resources/app.asar app_extracted

# 3. 看入口与依赖
cat app_extracted/package.json
ls app_extracted/node_modules | head

# 4. 看 fuses（是否禁用 RunAsNode / inspect）
npx @electron/fuses read --app ./electron.exe
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `resources/app.asar` 存在 | 源码就在里面，先解包 |
| `app.asar.unpacked/` 有 `.node` | 原生模块，需 IDA/Ghidra |
| `RunAsNode` 开启 | 可用 `ELECTRON_RUN_AS_NODE=1` 执行任意 JS |
| `EnableNodeCliInspectArguments` 开启 | 可 `--inspect` 调试/注入 |
| JS 全是 `_0x` 变量 | 混淆，先 AST 还原字符串 |
| 有 `license`/`verify` 函数 | 定位校验点，patch 或写 keygen |

## 核心知识点

### 1. Electron 目录结构

```text
app/
├── electron.exe            # 或 Electron.app/Contents/MacOS/Electron
├── resources/
│   ├── app.asar            # 打包后的应用代码
│   ├── app.asar.unpacked/  # 原生模块等未打包文件
│   └── electron.asar       # 老版本内置脚本（新版本无）
├── locales/
└── *.dll / *.so / *.dylib
```

`app.asar` 是自定义归档：头部 8 字节 + JSON 目录 + 文件内容。解包后就是普通的 Node 项目。

### 2. asar 解包与重打包

```bash
npx @electron/asar extract app.asar app_extracted
npx @electron/asar list app.asar
npx @electron/asar pack app_extracted app_new.asar
```

若 asar 被加密或损坏：

- 看头部 JSON 是否可读；部分题目会改 magic。
- `app.asar.unpacked` 里的文件可直接读。
- 用 `strings`/`binwalk` 找 JS 源码片段。

### 3. electron fuses

fuses 是编译进二进制的开关，位于文件尾部，sentinel 为 `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`，后跟版本、数量与每个 fuse 的字节（`0x30` 关闭 / `0x31` 开启 / 其他为移除）。

常见 fuse：

| Fuse | 作用 | 利用 |
| --- | --- | --- |
| `RunAsNode` | 允许 `ELECTRON_RUN_AS_NODE=1` 当 Node 用 | 直接执行任意 JS |
| `EnableNodeOptionsEnvironmentVariable` | 允许 `NODE_OPTIONS` | `--require` 注入代码 |
| `EnableNodeCliInspectArguments` | 允许 `--inspect` | 附加调试器、执行代码 |
| `EnableEmbeddedAsarIntegrityValidation` | 校验 asar 哈希 | 阻止改包，需一并关掉 |
| `OnlyLoadAppFromAsar` | 只从 asar 加载 | 不能用 app 目录替换 |

读写 fuses：

```bash
npx @electron/fuses read --app ./electron.exe
npx @electron/fuses write --app ./electron.exe RunAsNode=off
```

CTF 中若 fuses 未加固，最快路径是：

```bash
ELECTRON_RUN_AS_NODE=1 ./electron.exe -e "console.log(require('fs').readFileSync('/flag'))"
```

### 4. ASAR integrity

Electron 30+ 支持 asar 完整性校验：构建时把 asar 的哈希写进二进制，运行时校验。开启后改 `app.asar` 会导致启动失败。

绕过思路：

- 翻转 `EnableEmbeddedAsarIntegrityValidation` fuse。
- 改 `app.asar.unpacked` 中未纳入哈希的文件（如果校验只覆盖 asar）。
- 找校验代码的调用点 patch 掉。

### 5. JS 混淆与还原

`javascript-obfuscator` 的典型特征：

- 字符串数组 + 旋转函数（`_0x1234`）。
- 字符串用 base64/RC4 解密。
- 控制流平坦化（`switch` + 状态变量）。
- 死代码注入、不透明谓词。

还原步骤：

1. 用 `webcrack` 自动解包/解混淆（支持字符串数组、control flow）。
2. 手动：定位字符串数组，写 Node 脚本在本地执行解密函数，批量替换。
3. 用 Babel 做 AST 变换，把 `_0xabc(0x12)` 替换成字面量。
4. 控制流平坦化用 `deobfuscator` 或符号执行恢复。

```bash
npx webcrack app_extracted/main.js -o deobf
```

### 6. 运行时分析

```bash
# 打开 devtools
./electron.exe --remote-debugging-port=9222
# 浏览器访问 http://127.0.0.1:9222

# Node 主进程调试
./electron.exe --inspect=9229
# chrome://inspect 附加
```

若程序禁用 devtools：

- 改 `app.asar` 里的 `main.js`，重新打包（注意 integrity）。
- 用 `--remote-debugging-port` 不一定被禁用。
- 在 `preload.js` 注入 `console.log`。

### 7. 渲染进程 RCE 面

Electron 安全配置：

```js
new BrowserWindow({
  webPreferences: {
    nodeIntegration: true,      // 危险
    contextIsolation: false,    // 危险
    sandbox: false,             // 危险
    preload: path.join(__dirname, "preload.js"),
  },
});
```

若 `nodeIntegration: true` 且能注入 HTML/JS（XSS、`shell.openExternal`、加载远程页面），就能 `require('child_process').execSync(...)`。

CTF 常见：题目给一个“浏览器”功能，让输入 URL，内部用 `shell.openExternal` 或 `<webview>` 加载，从而 RCE。

## 攻击链与解题流程

### Step 1：解包与找入口

```bash
npx @electron/asar extract resources/app.asar app
cat app/package.json
grep -R "flag\|license\|verify\|decrypt" app --include=*.js -n
```

### Step 2：判断是否需要动态调试

- 纯静态能读逻辑 → 直接逆。
- 有 native 模块/加密 → 动态调试 + hook。
- 有 license 校验 → 找比较点，patch 或求逆。

### Step 3：处理 fuses/完整性

```bash
npx @electron/fuses read --app ./electron.exe
```

若 `RunAsNode` 或 `EnableNodeCliInspectArguments` 开启，优先走运行时路径，绕过静态校验。

### Step 4：还原 JS

- 先 `webcrack`，再人工看关键函数。
- 字符串解密：在 Node 里 `require` 混淆文件，调用解密函数打印结果。
- 控制流平坦化：动态执行记录分支，或 AST 化简。

### Step 5：拿 flag

- 静态：找到解密函数，直接调用。
- 动态：`ELECTRON_RUN_AS_NODE` 执行读文件。
- 漏洞：渲染进程 XSS → `require('child_process')`。

## 常见变体与绕过

- **asar 加密**：自定义头部/异或；找加载器中的解密函数。
- **fuses 全关**：不能 `--inspect`/`RunAsNode`，只能静态逆或 patch 二进制。
- **ASAR integrity**：翻转 fuse 或 patch 校验调用。
- **V8 字节码**：`v8-compile-cache`/`bytenode` 的 `.jsc`，用 `bytenode` 反编译或找源码映射。
- **原生模块**：`.node` 用 IDA/Ghidra 逆，注意 Node-API 符号。
- **反调试**：检测 `--inspect`、`ELECTRON_RUN_AS_NODE`，patch 检测函数。
- **多进程**：主进程只做窗口，逻辑在渲染进程/utility process，注意 `--inspect` 端口不同。

## 工具与脚本模板

### 解包 + 搜索

```bash
npx @electron/asar extract app.asar app
grep -RIn --include=*.js -E "flag|license|serial|decrypt|atob|Buffer\.from" app | head -50
```

### 用 Node 跑解密函数

```js
// 假设混淆文件导出了 decrypt
const m = require("./obf.js");
console.log(m.decrypt("密文"));
```

### 读取 fuses

```bash
npx @electron/fuses read --app ./electron.exe
```

### 注入 preload（改包）

```js
// app/preload.js 末尾追加
require("fs").writeFileSync("/tmp/injected.txt", "hit");
```

### 远程调试

```bash
./electron.exe --remote-debugging-port=9222 --inspect=9229
curl http://127.0.0.1:9222/json
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 只解 asar 没看 unpacked | 缺原生模块 | 同时看 `app.asar.unpacked` |
| 改 asar 后启动失败 | integrity 校验 | 关 fuse 或 patch |
| 混淆 JS 直接读 | 全是 `_0x` | 先跑 webcrack |
| `--inspect` 无反应 | fuse 关闭 | 读 fuses 确认 |
| 忽略渲染进程 | 主进程没逻辑 | 看 `BrowserWindow` 配置 |
| 用错 Node 版本 | 语法/模块不兼容 | 看 `package.json` engines |

## 进阶方向

- `bytenode`/V8 字节码逆向。
- Electron 的 utility process 与沙箱逃逸。
- 自定义 asar 加密格式的逆向。
- 结合 Chromium 漏洞的渲染进程利用。
- 用 Frida 注入 Electron 进程做动态 hook。

## 参考来源

- [Electron 官方文档](https://www.electronjs.org/docs/latest/) — 访问于 2026-11-29
- [Electron fuses 文档](https://www.electronjs.org/docs/latest/tutorial/fuses) — 访问于 2026-11-29
- [ASAR Integrity](https://www.electronjs.org/docs/latest/tutorial/asar-integrity) — 访问于 2026-11-29
- [@electron/fuses](https://github.com/electron/fuses) — 访问于 2026-11-29
- [@electron/asar](https://github.com/electron/asar) — 访问于 2026-11-29
- [Electronegativity](https://github.com/doyensec/electronegativity) — 访问于 2026-11-29
- [webcrack](https://github.com/j4k0xb/webcrack) — 访问于 2026-11-29
- [javascript-obfuscator](https://github.com/javascript-obfuscator/javascript-obfuscator) — 访问于 2026-11-29
