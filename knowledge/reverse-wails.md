---
title: CTF Reverse - Wails/Electron 混合应用逆向
categories: ["reverse"]
topics:
  - "Wails v2/v3 运行时、Go 绑定与前端资源嵌入"
  - "go:embed 资源在二进制中的定位与提取"
  - "Go buildinfo、pclntab 与符号恢复"
  - "Electron asar 结构、fuses 与 bytenode 字节码"
  - "WebView2/Chromium 调试端口与 IPC 协议"
  - "两类框架的指纹判定与载荷提取路径"
signals:
  - "resources/app.asar 与 snapshot_blob.bin、icudtl.dat 同目录"
  - "go version -m 输出含 github.com/wailsapp/wails/v2 或 wails/v3"
  - "PE 导入表出现 WebView2Loader.dll 或 Microsoft.Web.WebView2.Core.dll"
  - "二进制 strings 中出现 <!DOCTYPE html>、wailsjs、window.runtime"
  - "目录中有 locales/*.pak、chrome_100_percent.pak（Electron）"
  - "package.json 的 main 指向 electron-main.js 或 main/index.js"
  - "asar 内出现 .jsc 文件且 require('bytenode')"
load_when: "目标是桌面客户端、命中 asar/WebView2/Go buildinfo 特征、需要判断该拆 asar 还是拆 Go 二进制时加载本文"
---

# CTF Reverse - Wails/Electron 混合应用逆向

> **适用版本**：Wails v2.0–v2.10（Go 1.18+）、Wails v3 alpha；Electron 22–38（Chromium 108–140）；WebView2 Evergreen Runtime
> **最后更新**：2026-12-13
> **覆盖**：框架指纹、asar/embed 资源提取、Go 符号与 pclntab 恢复、IPC 与绑定定位、调试端口打开、bytenode 与混淆变体
> **参考**：Wails 官方文档、Electron 文档、asar 格式说明、Go 官方文档、WebView2 文档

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

### 判读：看到这些特征说明什么

- 看到 `resources/app.asar` 与 `snapshot_blob.bin`、`icudtl.dat`、`locales/*.pak` 同目录，说明是标准 Electron 打包，前端与主进程代码都在 asar 里。
- 看到 `resources/app/` 目录而不是 `app.asar`，说明是未打包的开发态或 `asar: false` 构建，直接读源码，不必解包。
- 看到 `go version -m app.exe` 能打印 `path` 与 `mod` 列表，说明是 Go 二进制，且 buildinfo 未被剥离，可直接读出模块、依赖与构建参数。
- 看到 buildinfo 里出现 `github.com/wailsapp/wails/v2`，说明是 Wails v2 应用，前端资源以 `go:embed` 嵌在 PE 的 `.rdata` 里。
- 看到 buildinfo 里出现 `github.com/wailsapp/wails/v3`，说明是 v3 应用，改用 `application.New` 与服务注册，绑定方式与 v2 不同。
- 看到导入表含 `WebView2Loader.dll`，说明 Windows 端跑的是 WebView2，可用 `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` 打开远程调试。
- 看到二进制内 `<!DOCTYPE html>`、`index.html`、`wailsjs`、`window.runtime` 等字符串，说明前端是内嵌明文（未压缩时会成片出现），可以直接 carving。
- 看到 `window.go.main.App` 形式的方法代理，说明 Wails 绑定已生成，后端方法名就是 Go 侧的结构体方法名，是定位校验逻辑的入口。
- 看到 `package.json` 的 `devDependencies` 里有 `electron`，`main` 指向 `main.js`，说明是 Electron 工程；若还有 `electron-builder` 配置则打包后 asar 在 `resources/`。
- 看到 `.jsc` 文件且代码里 `require('bytenode')`，说明主进程被编译成 V8 字节码，需同版本 Electron 才能加载，静态反编译基本不可行。
- 看到二进制被 `UPX!` 包裹或节区名 `UPX0/UPX1`，说明加壳，先 `upx -d`，失败再内存 dump。
- 看到 `tauri.conf.json` 或 Rust 符号 `tauri::` 字符串，说明是 Tauri 而非 Wails，前端同样内嵌，但后端是 Rust，符号规则完全不同。
- 看到 `wails build` 产出的 `build/bin/*.exe` 旁有 `wailsjs/` 目录，说明拿到的是开发目录而非安装包，直接在 `frontend/` 里读源码即可。
- 看到二进制里 `assets/index-` 后跟一串 hash，说明是 Vite 构建，hash 与内容绑定，改脚本会连带改引用。
- 看到 `resources/app.asar` 大小异常小（几 MB），说明前端可能远程加载，业务逻辑不在包内。
- 看到 `.node` 文件与 `.dll` 混在 `app.asar.unpacked` 下，说明核心算法可能下沉到原生层，需转 C++ 逆向。

### 决策：看到 X 先做 Y

- 看到 `app.asar`：先 `npx asar list` 看结构，再 `extract`，重点看 `package.json` 的 `main` 与 `preload`。
- 看到 Wails 且资源内嵌：先用 `binwalk` 扫，再用 `strings` 定位 `<!DOCTYPE html>` 的偏移，按 HTML/JS 边界 carving。
- 看到 Go buildinfo 带 `-ldflags="-s -w"`：符号被剥但 pclntab 仍在，改用 `GoReSym` 或 `gore` 恢复函数名，不要直接放弃。
- 看到 `-obfuscate` 或不认识的无意义函数名：怀疑 garble，字符串常量可能被编码，需在运行期 dump 或动态跟踪解码函数。
- 看到 Electron fuses 打开 `OnlyLoadAppFromAsar`：改了 asar 会启动失败，需先用 `@electron/fuses` 关掉再调试。
- 看到 devtools 被禁用：主进程加 `--inspect`，渲染进程加 `--remote-debugging-port`，或在 WebView2 上用环境变量注入参数。
- 看到前端逻辑明显被压缩/混淆：先找 sourcemap（`*.js.map`）与 `//# sourceMappingURL`，比硬读混淆代码快一个数量级。
- 看到 Go 侧方法名与前端调用对不上：先怀疑绑定对象被包装过（`window.go.main.App` 只是其中一层），在 `runtime.js` 里找代理生成逻辑。
- 看到 asar 里只有 `index.html` 与打包后的 JS、没有业务代码：检查是否有 `loadURL` 远程地址或运行时 `fetch` 拉取脚本。

### 场景-判据-动作速查

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| Wails v2 明文前端 | 二进制内有成片 HTML/JS | `binwalk`/carving 提取 `index.html` 与 assets |
| Wails + garble | 函数名无意义、字符串乱码 | 运行期 hook 解码函数或断点 dump |
| Electron 标准包 | `app.asar` + `icudtl.dat` | 解 asar，读 `main`/`preload` |
| Electron + bytenode | asar 内 `.jsc`、依赖 bytenode | 同版本 Electron 加载或 V8 层 dump |
| 加壳客户端 | `UPX0` 节或熵接近 8 | 先脱壳再判框架 |

### 补测清单（按序执行，命中即止）

1. `go version -m app.exe`（或 `strings app.exe | grep -m1 "Go buildinf"`）判定是否 Go 及构建参数。
2. `ls resources/` 判 `app.asar` 存在与否，`file app.asar` 确认 Chromium pickle 头。
3. `binwalk -e app.exe` 找内嵌 zip/HTML/JS 偏移，若命中直接用 `dd` 切。
4. `strings -n 8 app.exe | grep -Ei "wails|electron|asar|webview2"` 交叉确认框架。
5. 启动程序并检查是否有 `--remote-debugging-port` 或 devtools 快捷键可用。
6. 对可疑方法名（`Login`、`Verify`、`Check`）在 Go 侧下断点或用 Frida hook。

## 核心知识点

### Wails v2 的运行时与绑定

- 入口是 `wails.Run(&options.App{...})`，关键字段：`AssetServer`、`Bind`、`OnStartup`、`OnBeforeClose`、`Windows`、`Mac`。
- `Bind: []interface{}{app.NewApp()}` 把 Go 结构体暴露给前端，导出的方法必须是首字母大写，参数与返回值受 JSON 序列化约束。
- 构建时生成 `frontend/wailsjs/go/<pkg>/<Struct>.js`，内容形如：

```js
export function Login(user, pass) {
  return window['go']['main']['App']['Login'](user, pass);
}
```

- 运行时把 `window.go` 装成代理树，调用最终落到 `window.WailsInvoke`（Windows 走 `chrome.webview.postMessage`，Linux/macOS 走各自 WebView 桥）。
- 消息格式是内部协议：请求带方法名与参数数组，响应带 call id 与结果；hook 这两个方向就能看到全部前后端交互。
- `runtime.EventsEmit` / `runtime.EventsOn` 走事件通道，与调用通道共用同一套消息封装，事件名是明文字符串。
- v2 的 `assetserver` 从 `embed.FS` 读文件，支持 `Handler` 包装；自定义 middleware 会改变响应头，可作为识别特征。
- `-tags desktop,production` 决定是否启用生产模式资源服务；开发模式会连 `localhost:34115` 的 Vite dev server。
- 窗口配置里的 `Debug: options.Debug{OpenInspectorOnStartup: true}` 是官方开 devtools 的方式，release 构建通常为 false。
- v2 的绑定是编译期代码生成，所以二进制里一定能找到方法名字符串与对应的 Go 函数符号，二者可交叉定位。
- `options.App` 的 `OnStartup` 常用来注册服务、读配置、校验授权，是业务初始化的高价值下断点。
- 前端的 `wailsjs/runtime` 还导出窗口控制（最小化、全屏、拖拽），这些调用会暴露在消息流里，可作为协议样本。
- `-tags production` 构建时资源服务走 `assetserver` 内置实现，不带开发服务器地址，字符串里找不到 `localhost:34115`。

### 前端资源在 Go 二进制中的形态

- Wails 用 `//go:embed all:frontend/dist` 把整个构建目录嵌进二进制，`all:` 前缀保证 `.` 开头的文件也被包含。
- Go 的 embed 默认不压缩，HTML/JS/CSS 以原始字节串存进 `.rdata`/`.rodata`，因此 `strings` 能读到完整标签与代码片段。
- 嵌入文件表与数据分离：`embed.FS` 的目录项记录名字与偏移，数据区按文件顺序连续存放，carving 时以文件头尾特征切分。
- 常见构建产物是 Vite 打包后的 `index.html` + `assets/index-<hash>.js` + `assets/index-<hash>.css`，hash 每次构建都变，不能按名硬编码。
- `index.html` 的 `<script type="module" crossorigin src="/assets/index-xxx.js">` 给出入口文件名，顺藤摸瓜找业务代码。
- 若构建时开了 gzip/brotli 预压缩，数据区会出现 `1F 8B` 或 `CE B2 CF 81` 头，需先解压再读。
- 前端代码里的 `window.go` 调用点就是后端方法清单，`grep -o "go\.main\.App\.[A-Za-z]*"` 能一次列全。
- `wails build -upx` 会用 UPX 压整个 exe，此时 `.rdata` 不可直接读，必须先脱壳。
- `-webview2 embed` 只影响 WebView2 运行时安装策略，不改变资源嵌入方式。
- 资源有时被 `-tags production` 下的自定义 `AssetServer` 加密，此时需在 `GetAsset` 实现里找解密 key。
- `embed.FS` 的文件名是构建时的相对路径（如 `frontend/dist/index.html`），按名检索比按内容切更可靠。
- 若前端目录被整体 zlib 压缩后再 embed，数据区会出现单个 `78 9C` 块，先解压再按 HTML 切。
- 嵌入资源的文件顺序与 `dist/` 目录遍历顺序一致，多文件 carving 时可用前一个文件尾部定位下一个起点。

### Go buildinfo 与 pclntab

- Go 1.18 起 buildinfo 有固定魔数 `FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A`（`\xff Go buildinf:`），`go version -m` 与 `debug/buildinfo` 都按此解析。
- buildinfo 记录：Go 版本、模块路径、依赖模块及版本、`-ldflags`、`-tags`、VCS 修订号；这是最快的“这程序用什么写的”判据。
- `-ldflags="-s -w"` 去掉符号表与 DWARF，但 **pclntab 仍在**，函数名与文件路径保留在 `runtime.pclntab`。
- pclntab 魔数随版本变化：Go 1.18/1.19 为 `0xFFFFFFF0`，Go 1.20+ 为 `0xFFFFFFF1`，据此可判 Go 版本区间。
- pclntab 含函数名表、文件表、行号表；`GoReSym`、`gore`、`redress` 都能从裸二进制恢复出 `main.checkFlag` 这类名字。
- 恢复后可把地址批量导入 Ghidra/IDA 重命名，逆向效率提升主要来自这一步。
- 字符串常量集中在 `.rodata`，`strings -n 5` 通常能捞到业务提示、URL、错误信息；短字符串可能与其他数据拼接。
- `garble` 混淆会把包路径与方法名改成无意义标识符，但 pclntab 结构仍在，仍能恢复函数边界，只是名字不可读。
- `-trimpath` 会把源码路径改成模块相对路径，文件表仍能看出项目结构（如 `internal/auth/check.go`）。
- Go 的调用约定是栈传参 + 寄存器辅助，`main.main` 的参数只有 `argc/argv`，定位业务入口靠调用图而非签名。
- buildinfo 里的 `build vcs.revision` 能对上开源项目 commit，若目标是公开项目，可直接拿源码对照函数偏移。
- 依赖列表里出现 `github.com/wailsapp/wails/v2 v2.x.y` 的版本号，可直接推断运行时行为差异（如 WebView2 初始化方式）。
- `-ldflags` 里若含 `-X main.version=...`，说明有版本注入，字符串表里能搜到对应值。

### Electron asar 结构与解包

- asar 文件头是 Chromium pickle：前 4 字节为常量 4，接着 4 字节是 JSON 头长度，随后是 4 字节对齐的 JSON 目录，最后是文件数据区。
- JSON 头里每个条目记录 `{offset, size, executable}` 或子目录，`offset` 是相对数据区起点的偏移，不是绝对偏移。
- `npx asar list app.asar`、`npx asar extract app.asar out`、`npx asar extract-file app.asar main.js` 是标准三板斧。
- `app.asar.unpacked/` 存放不能进 asar 的原生模块（`.node`）与部分二进制，解包时要一并看。
- `package.json` 的 `main` 决定主进程入口，`preload` 在 `BrowserWindow` 的 `webPreferences` 里，决定渲染进程能拿到哪些能力。
- Electron fuses 会限制行为：`OnlyLoadAppFromAsar` 阻止加载外部 app 目录，`EnableEmbeddedAsarIntegrityValidation` 校验 asar 哈希，`RunAsNode` 允许 `ELECTRON_RUN_AS_NODE`。
- 用 `npx @electron/fuses read --app app.exe` 读开关，`write` 可改，但会破坏签名，需同时处理签名校验或换开发版。
- `snapshot_blob.bin` 与 `v8_context_snapshot.bin` 是 V8 快照，可能预编译了启动代码；`icudtl.dat` 是 ICU 数据，只是体积大不代表有逻辑。
- asar 内文件不加密，只是打包；真正的保护来自 bytenode、V8 字节码、原生 addon 与远程拉取代码。
- 若 `resources/` 下同时有 `app.asar` 与 `app/`，Electron 优先 asar，`app/` 可能是残留或调试用。
- asar 的 JSON 头用 `{"files": {...}}` 嵌套表示目录，叶子节点才有 `offset`/`size`，写解析器时按层级递归。
- `offset` 起点是数据区（8 + 对齐后的头长度），不是文件开头，手工切文件必须加这个基址。
- `npx asar extract` 不会解 `app.asar.unpacked`，需要单独拷贝该目录，否则原生模块缺失。
- asar 里没有压缩，`strings app.asar` 能直接读到 JS 片段，快速定位入口文件名很有效。

### 主进程调试、IPC 与 bytenode

- 主进程加 `--inspect=5858` 或 `--inspect-brk`，用 Chrome DevTools 连 `chrome://inspect` 调试 Node 侧。
- 渲染进程加 `--remote-debugging-port=9222`，访问 `http://127.0.0.1:9222/json` 拿到页面列表与 WebSocket 调试地址。
- `ELECTRON_RUN_AS_NODE=1 app.exe script.js` 可把 Electron 当 Node 用，绕过 asar 直接跑解出的脚本（需 fuses 未禁）。
- IPC 两条链路：`ipcMain/ipcRenderer`（`invoke/handle` 或 `send/on`）与 `contextBridge.exposeInMainWorld` 暴露的 API，后者决定渲染层能调什么。
- 恶意或校验逻辑常在 `preload` 里做环境检测（`process.platform`、`app.isPackaged`、调试端口探测）。
- bytenode 的 `.jsc` 是 V8 的 code cache（`v8::ScriptCompiler::CreateCodeCache`），与 Node/Electron 的 V8 版本和编译 flag 强绑定。
- 加载 `.jsc` 时必须 `require('bytenode')` 且 V8 版本匹配，否则报 `Invalid or incompatible cached data`。
- 因此静态反编译 `.jsc` 不现实，实务做法是：找同版本 Electron 直接 `require` 加载并打印导出，或 hook `v8::Script::Run` 拿 source。
- `--js-flags="--no-lazy"` 等 flag 会改变字节码，跨环境复用缓存常失败，别把版本问题误判为加密。
- 主进程若用 `pkg`/`nexe` 打包，会看到 `snapshot_blob` 与虚拟文件系统，处理方式更接近 Go 的 embed。
- `contextIsolation: true` + `contextBridge` 时，渲染进程只能看到显式暴露的 API，逆向重点在 preload 的暴露清单。
- `nodeIntegration: true` 的老应用可以直接在渲染进程 `require('fs')`，调试时省去主进程转发。
- 主进程的调试端口若被 `--inspect-brk` 打开，程序会停在第一行，适合抢在环境检测前接管。
- `app.commandLine.appendSwitch('remote-debugging-port', '9222')` 写在代码里时，命令行参数可能被覆盖，需以代码为准。

### Wails 与 Electron 的判定对比

| 维度 | Wails | Electron |
| --- | --- | --- |
| 后端语言 | Go（编译进主 exe） | Node.js（JS 在 asar 内） |
| 资源位置 | Go embed，`go:embed` 进二进制 | `resources/app.asar` |
| 文件体积 | 单文件约 8–20MB | 通常 150MB+ |
| 符号线索 | buildinfo、pclntab、`wails.io` | `electron` 字符串、`icudtl.dat`、`.pak` |
| 调试入口 | WebView2 环境变量注入 | `--inspect` / `--remote-debugging-port` |
| 逻辑定位 | Go 函数符号 + 绑定方法名 | asar 内 JS + preload |

- 实操判据：`go version -m` 成功即为 Go 系（Wails/Tauri 除外），失败再看 `resources/` 是否有 asar。
- 两者可能共存于一个安装包（Electron 壳 + Go 子进程），此时按 `resources/` 与子进程可执行文件分别处理。
- 体积不是可靠判据：Wails 加上 WebView2 固定版运行时也能到 100MB 以上，先看目录结构再凭体积猜。
- 启动日志能反向确认框架：Wails 会打印 `wails: ...`，Electron 打印 `Electron Security Warning` 与 GPU 初始化信息。
- 进程名与窗口类名也是判据：Wails 的窗口类通常沿用 `wails` 前缀，Electron 窗口类含 `Chrome_WidgetWin`。
- 退出码与崩溃信息可区分：WebView2 缺失时 Wails 弹安装提示，Electron 缺 dll 直接退出。
- 若写题人混用两种壳（Wails 主程序 + Electron 更新器），优先跟主程序的资源，更新器里通常只有版本号。
- 判定表只用于分流，最终以能否提取出可读前端与可命名后端为准。

```python
# 解析 asar 头并列出条目（依赖：无）
import json, struct, sys
raw = open(sys.argv[1], "rb").read()
assert struct.unpack("<I", raw[:4])[0] == 4
hdr_len = struct.unpack("<I", raw[4:8])[0]
base = 8 + hdr_len
hdr = json.loads(raw[8:base].decode("utf-8"))
def walk(node, prefix=""):
    for name, meta in node.get("files", {}).items():
        path = prefix + name
        if "files" in meta:
            walk(meta, path + "/")
        else:
            print(hex(base + int(meta["offset"])), meta["size"], path)
walk(hdr)
```

## 攻击链与解题流程

### Step 1 判定框架与打包形态

**目的**：先确定拆哪一层，避免在 200MB 的 Electron 目录里找 Go 符号。

**命令**：

```bash
go version -m app.exe 2>/dev/null || strings -a app.exe | grep -m1 "Go buildinf"
ls -la resources/ 2>/dev/null; file app.asar 2>/dev/null
strings -n 8 app.exe | grep -Ei "wails|electron|asar|webview2" | head
```

**失败分支**：若 `go version -m` 报错但二进制明显是 Go（有 `runtime.` 字符串），用 `GoReSym -t` 直接扫 pclntab；若 `resources/` 不存在，检查安装目录是否被拆分到 `%LOCALAPPDATA%`。

### Step 2 提取前端资源

**目的**：拿到可读的 HTML/JS，确定入口与后端方法名。

**命令**：

```bash
binwalk -e app.exe            # 内嵌 HTML/JS/zip
npx asar extract resources/app.asar out && ls out
npx asar extract-file resources/app.asar package.json
```

**失败分支**：若 binwalk 只给出偏移不给文件，用 `dd if=app.exe bs=1 skip=<off> count=<len>` 手切；若 asar 头损坏，按 pickle 结构手工解析 JSON 头重算 offset。

### Step 3 还原符号与业务入口

**目的**：把 Go 函数名恢复到地址上，定位 `main`、`check`、`Login` 等业务函数。

**命令**：

```bash
GoReSym -t -d app.exe > syms.json
grep -iE "main\.(main|check|verify|login)" syms.json | head -20
```

**失败分支**：若符号被 garble 改名，改用字符串交叉引用（方法名字符串 → 唯一 xref）定位；若二进制加了 UPX，先 `upx -d`，失败则从内存 dump 未压缩镜像。

### Step 4 动态调试确认数据流

**目的**：验证静态定位的校验函数确实处理输入，并拿到运行期解密的字符串。

**命令**：

```bash
set WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222
app.exe        # 然后访问 http://127.0.0.1:9222/json
app.exe --inspect=5858      # Electron 主进程
```

**失败分支**：若端口未开（fuses 禁用或参数被过滤），改用 Frida attach 进程 hook `postMessage`/IPC；若程序有反调试，先 patch 检测点或换注入时机（`frida -f` 抢先）。

### Step 5 复现算法或直接取 flag

**目的**：在本地等价环境跑通校验，或从内存/资源里直接取到 flag。

**命令**：

```bash
node -e "const f=require('./out/main.js'); console.log(f.check('test'))"
grep -rn "flag\|secret\|token" out/ | head -20
```

**失败分支**：若依赖 Electron API 无法在纯 Node 跑，打桩 `electron` 模块（`app`、`BrowserWindow`、`ipcMain`）后再跑；若逻辑在 Go 侧，按 Step 3 的地址在 Ghidra 里复刻伪代码。

### 步骤依赖与回退点

| 当前步骤 | 依赖上一步的产出 | 失败时的回退 |
| --- | --- | --- |
| Step 2 | Step 1 判出的框架与资源位置 | 回 Step 1 用目录结构重判 |
| Step 3 | Step 2 提取的前端入口与方法名 | 无方法名则从字符串 xref 反推 |
| Step 4 | Step 3 的函数地址或文件名 | 断点打不上则改 hook IPC |
| Step 5 | Step 4 的输入输出样本 | 无样本则转纯静态复刻 |

## 常见变体与绕过

- **Wails + garble 混淆**：标识符被重命名、字符串可被编码；判据是 pclntab 能恢复函数边界但名字无意义，`strings` 里中文/URL 变成乱码或短片段。
- **Wails + UPX**：整 exe 压缩；判据是节区名 `UPX0`/`UPX1` 或 `UPX!` 魔数，`upx -d` 可能因改动失败，需内存 dump。
- **Wails v3**：改用 `application.New` 与服务注册；判据是 buildinfo 含 `wails/v3` 且符号里出现 `application.`，绑定名不再是 `window.go`。
- **Electron + bytenode**：主进程编译为 `.jsc`；判据是 asar 内 `.jsc` 与 `require('bytenode')`，加载报缓存不兼容。
- **Electron fuses 加固**：禁 `RunAsNode`、强制 asar 完整性；判据是 `ELECTRON_RUN_AS_NODE` 无效、改 asar 后启动即退。
- **Electron + 原生 addon**：核心逻辑在 `.node`；判据是 `app.asar.unpacked` 下有 `.node`，`strings` 见 C++ 符号。
- **Electron 远程加载页面**：asar 只是壳，真实界面从 URL 拉取；判据是主进程里有 `loadURL('https://...')` 且本地无业务 JS。
- **Tauri（Rust 壳）**：前端内嵌、后端 Rust；判据是 `tauri.conf.json` 残留或符号含 `tauri::`，无 Go buildinfo。
- **WebView2 固定版本运行时**：安装目录带 `Microsoft.WebView2.FixedVersionRuntime`；判据是子目录里有 `msedgewebview2.exe`，调试参数走该目录的通道。
- **单文件自解压**：外层 7z SFX 包着 Electron/Wails 程序；判据是 `7z l` 能列出 `$PLUGINSDIR` 或内层 exe。
- **资源加密的 AssetServer**：Wails 自定义 handler 解密资源；判据是 carving 出的 HTML 是密文，需在 `GetAsset`/`ServeHTTP` 下断。
- **多进程架构**：Electron 壳拉起 Go 服务；判据是安装目录同时有 `app.asar` 与独立 exe，端口监听可用 `netstat` 验证。
- **Wails dev 模式残留**：二进制里出现 `localhost:34115`；判据是启动时报连不上 Vite，说明拿到的是开发构建。
- **Electron 更新器分离**：`resources/app-update.yml` 指向远端；判据是包内无业务代码，只有更新逻辑。
- **V8 快照预编译**：`v8_context_snapshot.bin` 里含启动代码；判据是 asar 很小但启动逻辑完整，需从快照里找入口。

## 工具与脚本模板

- `go version -m app.exe`：读 buildinfo，输出模块、依赖、构建参数，是 Go 系第一命令。
- `GoReSym -t -d app.exe`：从 pclntab 恢复函数名与类型，strip 后仍有效。
- `gore -syms app.exe`：GoReSym 的替代，输出可读符号表。
- `binwalk -eM app.exe`：递归找内嵌文件，配合 `--dd` 指定类型更干净。
- `upx -d app.exe -o unpacked.exe`：标准脱壳，失败说明头被改，需手修或内存 dump。
- `npx asar list/extract/extract-file`：asar 三件套，`extract-file` 适合只取 `package.json`。
- `npx @electron/fuses read --app app.exe`：读 fuses 开关，判断能否改 asar/开调试。
- `npx webcrack out/ -o deob`：批量还原被混淆的 Electron 前端，自动处理常见 obfuscator。
- `strings -a -n 6 app.exe | grep -E "go\.main|/assets/"`：抓绑定方法名与前端入口路径。
- `rabin2 -zz app.exe`：带偏移的字符串表，便于在反汇编器里跳转。
- `Frida` + `frida-trace -p <pid> -i "*postMessage*"`：跟踪 IPC 调用，确认消息格式。
- `Ghidra` + `GoReSym` 导出的符号脚本：批量重命名，恢复调用图。
- `curl http://127.0.0.1:9222/json`：列 DevTools 目标，拿 `webSocketDebuggerUrl` 直连。
- `node --inspect-brk` / `ELECTRON_RUN_AS_NODE=1`：把 Electron 当 Node 跑解出的脚本。
- `wails doctor`：检查 WebView2/依赖是否齐全，也可用于识别目标机器是否具备运行条件。
- `sigcheck -e -a app.exe`：查签名与熵，熵接近 8 说明被压缩或加密，先脱壳再分析。
- `7z l installer.exe`：SFX/NSIS 外壳包一眼看穿，`7z x` 可直接取出内层可执行文件。

最小可复制脚本：从可执行文件里按 HTML/JS 边界 carving 出内嵌前端（无外部依赖）。

```python
# 用法：python carve_front.py app.exe outdir
# 依赖：无（标准库）。按 <!DOCTYPE html> 与 </html> 切 HTML，按常见 JS 起止切片段
import os, re, sys
data = open(sys.argv[1], "rb").read()
out = sys.argv[2]; os.makedirs(out, exist_ok=True)
n = 0
for m in re.finditer(rb"<!DOCTYPE html", data, re.I):
    end = data.find(b"</html>", m.start())
    if end < 0:
        continue
    blob = data[m.start():end + 7]
    open(os.path.join(out, f"page_{n}.html"), "wb").write(blob)
    n += 1
for m in re.finditer(rb"(?:const|let|var|function)\s+[\w$]+\s*[=(]", data):
    end = data.find(b"\x00", m.start())
    end = len(data) if end < 0 else end
    seg = data[m.start():end]
    if 200 < len(seg) < 2_000_000 and (b"window.go" in seg or b"ipcRenderer" in seg):
        open(os.path.join(out, f"chunk_{n}.js"), "wb").write(seg)
        n += 1
print("carved", n, "files ->", out)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `go version -m` 无输出 | 二进制不是 Go，或 buildinfo 被裁掉 | 转查 `resources/app.asar` 与 Electron 特征 |
| `GoReSym` 报错 | pclntab 版本不匹配或文件被加壳 | 先脱壳，再按 Go 版本换工具参数 |
| asar 解出目录但缺文件 | 文件在 `app.asar.unpacked` | 两个目录合并后再分析 |
| 改了 asar 启动失败 | fuses 开启完整性校验 | 先 `@electron/fuses write` 关闭校验 |
| `.jsc` 加载报 incompatible | V8 版本或编译 flag 不匹配 | 换同版本 Electron，勿混用 Node |
| carving 出的 JS 无法运行 | 片段被截断或含二进制粘连 | 按 `sourceMappingURL`/文件边界重切 |
| 绑定方法名搜不到 | garble 改了标识符 | 用字符串常量与调用图反推 |
| 调试端口打不开 | 参数被 fuses 或启动器过滤 | 直接改命令行或 hook 启动参数 |
| carving 出多个 HTML 片段 | 内嵌的不止一个页面（含 WebView 页面） | 按文件名/入口引用挑主页面 |
| `asar` 解出 JSON 但读不出文件 | 手工解析用了绝对偏移 | 加数据区基址 `8 + 对齐后头长` |
| Frida attach 后程序退出 | 有反调试或完整性校验 | 抢先注入、patch 检测或改运行环境 |

- 验证：`go version -m` 能打印出 `mod` 与 `-ldflags`，才算确认 Go 系与构建参数，而不是只看 `runtime.` 字符串。
- 验证：asar 解包后 `package.json` 的 `main` 指向的文件真实存在且可解析，才算解包完整。
- 验证：carving 出的 HTML 能被浏览器正常渲染（含闭合标签），才算切分正确。
- 验证：动态 hook 到的后端方法名能在符号表或字符串表里找到对应项，才算定位到真实绑定，而非同名噪音。
- 验证：本地复现的校验函数对正确/错误输入分别给出预期结果，才算还原成功。
- 验证：调试端口返回的页面标题与目标窗口标题一致，才算连对渲染进程。
- 验证：从符号表恢复的函数被反汇编器识别为函数起点（有完整 prologue），才算符号映射正确。

## 进阶方向

- garble 的 `-literals` 解码：定位运行期字符串解密函数，批量还原常量，替代逐条手读。
- Wails v3 的服务化绑定与 v2 的差异映射：以官方示例编译两份对照，建立符号/协议对照表。
- bytenode 字节码的静态提取：研究 V8 code cache 头与常量池布局，尝试不依赖运行时还原字符串。
- Electron fuses 与签名链：分析修改 asar 后的签名校验路径，形成可复用的 patch 流程。
- Wails AssetServer 加密资源的通用解密：hook `ServeHTTP`/`GetAsset` 抓明文响应，做通用 dump 插件。
- 多进程架构下的 IPC 抓包：同时 attach Electron 主进程与 Go 子进程，重建跨进程协议。
- Tauri 对照分析：比较 WebView2 内嵌资源与 Wails 的差异，扩展判定表。
- Go embed 的通用 carving：基于目录项偏移而非内容特征提取，减少误切与漏切。

## 参考来源

- Wails 官方文档：https://wails.io/ （访问于 2026-12-13）
- Wails 源码仓库：https://github.com/wailsapp/wails （访问于 2026-12-13）
- Electron 官方文档：https://www.electronjs.org/docs/latest/ （访问于 2026-12-13）
- asar 仓库与格式说明：https://github.com/electron/asar （访问于 2026-12-13）
- Electron fuses：https://github.com/electron/fuses （访问于 2026-12-13）
- Go buildinfo 包文档：https://pkg.go.dev/debug/buildinfo （访问于 2026-12-13）
- GoReSym 仓库：https://github.com/mandiant/GoReSym （访问于 2026-12-13）
- WebView2 文档：https://learn.microsoft.com/microsoft-edge/webview2/ （访问于 2026-12-13）
- webcrack 仓库：https://github.com/j4k0xb/webcrack （访问于 2026-12-13）
