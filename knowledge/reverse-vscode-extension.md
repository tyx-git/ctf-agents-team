---
title: "CTF Reverse - VS Code 扩展逆向"
categories: ["reverse"]
topics:
  - "VSIX 包结构与清单解析"
  - "package.json 贡献点与激活事件"
  - "扩展宿主权限与信任边界"
  - "webpack/混淆代码还原与 sourcemap"
  - "扩展宿主调试与运行时观测"
signals:
  - "样本为 .vsix 或解包出现 extension.vsixmanifest"
  - "解包后 extension/package.json 含 engines.vscode"
  - "out 目录为 webpack 打包的单文件扩展"
  - "activationEvents 含 * 或 onStartupFinished"
  - "扩展目录出现 .node 原生模块"
  - "代码含 child_process/https.request/eval"
  - "已安装路径为 .vscode/extensions/publisher.name-version"
load_when: "目标出现上述信号、需要还原 VSIX 内 JS 逻辑、判断扩展权限或调试扩展宿主时加载本文"
---

# CTF Reverse - VS Code 扩展逆向

> **适用版本**：VS Code 1.60–1.9x 扩展宿主模型，vsce 2.x/3.x 打包行为，webcrack 2.x 与 Node 18/20 调试接口
> **最后更新**：2026-12-13
> **覆盖**：VSIX 结构、清单与贡献点、激活机制、信任边界、代码还原、扩展宿主调试、供应链与 marketplace 元数据
> **参考**：VS Code 官方 API 文档、vsce 仓库、webcrack、Open VSX、Node.js 调试文档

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

### 判据：看到 X 说明 Y

- 看到 `.vsix` 后缀或解包后出现 `extension.vsixmanifest` 与 `[Content_Types].xml`：这是 OPC/ZIP 格式的 VS Code 扩展包，不是普通压缩包命名习惯。
- 看到 `extension/package.json` 中 `engines.vscode` 字段：扩展声明的最低宿主版本，决定后续能否在本地版本运行。
- 看到 `main` 指向 `./out/extension.js` 且同目录没有 `.map`：压缩或混淆后的 webpack 单文件产物。
- 看到 `activationEvents` 含 `*` 或 `onStartupFinished`：VS Code 启动即激活，动态观察的黄金窗口。
- 看到 `capabilities.untrustedWorkspaces` 为 `limited` 或 `disabled`：受限模式（Restricted Mode）下行为会变化，测试时不要忽略。
- 看到 `extensionKind` 含 `workspace`：代码在远程/WSL/容器侧的扩展宿主执行，本机目录里可能没有真正逻辑。
- 看到扩展目录内出现 `.node` 文件或 `node_modules`：捆绑原生模块，与平台架构和 Node ABI 强相关。
- 看到代码中出现 `child_process`、`https.request`、`eval`、`new Function`：动态执行或外联候选，优先审计。
- 看到打包产物尾部有 `//# sourceMappingURL=` 或 `webpack://` 字样：sourcemap 被一并发布，可直接还原原始 TypeScript。
- 看到 marketplace 页面版本与本地 `package.json` 的 `version` 不一致：样本来自其他渠道或被手工替换。
- 看到 `~/.vscode/extensions/` 下目录名形如 `<publisher>.<name>-<version>`：已安装实例，包名与版本可直接读出。
- 看到 `extensions.json` 的 metadata 与磁盘目录对不上：手工放置、降级或篡改的痕迹。

### 决策：看到 X → 下一步做什么

- 有 `.map` 或 `sourcesContent` → 先还原源码，再谈反混淆，成本最低。
- 无 sourcemap 且代码高度混淆 → `webcrack` 解包 webpack 模块 + 反混淆，再人工读关键函数。
- 只想要 flag 或字符串 → 全目录 `grep -a`、base64/hex 解码、`strings -el`，不急着跑代码。
- 需要真实行为 → 用 `--inspect-extensions` 挂 DevTools，或在 `activate` 下断点。
- 逻辑在远程侧 → 去 `~/.vscode-server/extensions` 找同一 publisher/name 目录。
- 怀疑原生模块 → 先 `file` 看架构与 ABI，再决定是否在匹配环境运行。
- 怀疑供应链投毒 → 用 marketplace `extensionquery` 拉元数据，比对版本发布时间与依赖。
- 混淆中有字符串数组解密 → 定位解密函数，写脚本批量还原常量，不要逐条手抄。
- 扩展被禁用或报错 → 检查 `engines.vscode` 与本地版本、`extensionDependencies` 是否满足。

### 补测清单（命中即止）

1. `file sample.vsix; unzip -l sample.vsix`：确认 ZIP 结构与条目数量。
2. `unzip -o sample.vsix -d vsix && find vsix -maxdepth 3 -type f`：落地并看目录树。
3. `jq . vsix/extension/package.json`：读 `main`、`activationEvents`、`contributes`、`engines`。
4. `grep -a -n -E 'child_process|https?://|eval\\(|Buffer.from' -r vsix`：快速定位外联与动态执行。
5. `find vsix -name '*.map' -o -name '*.node'`：确认 sourcemap 与原生模块是否存在。
6. `npx @vscode/vsce ls sample.vsix`：对照发布清单，发现被 `.vscodeignore` 漏掉的文件。
7. `code --install-extension sample.vsix --extensions-dir ./ext`：隔离目录安装，避免污染本机配置。
8. `code --inspect-extensions=9229 --extensions-dir ./ext`：启动可调试的扩展宿主。
9. `strings -el vsix/extension/out/extension.js | head`：Unicode 字符串常被内联为 UTF-16。

## 核心知识点

六个子节按「包结构 → 清单模型 → 权限边界 → 代码还原 → 动态调试 → 供应链」推进，前三节决定「它是什么、能做什么」，后三节决定「怎么把逻辑读出来、跑起来、验真伪」。

### VSIX 包结构与清单解析

- `.vsix` 是 OPC 容器，本质为 ZIP，根目录含 `[Content_Types].xml` 与 `extension.vsixmanifest`。
- `extension.vsixmanifest` 是 XML，`Identity` 给出 `Id`、`Publisher`、`Version`，`Assets` 声明包内文件类型。
- 扩展本体在 `extension/` 子目录：`package.json` 是清单，代码、资源、`node_modules` 都在其下。
- `extension/package.json` 与 `vsixmanifest` 的版本必须一致，不一致说明包被改过或打包工具异常。
- `vsce` 打包时会按 `.vscodeignore` 过滤文件，配置失误会把 `.env`、测试用例、sourcemap 一起发出去。
- `targetPlatform` 决定 VSIX 是通用包还是平台专用包（`win32-x64`、`linux-arm64`、`darwin-arm64`）。
- 平台专用包只在匹配平台可安装，遇到「不兼容」提示先看 manifest 的 `TargetPlatform`。
- `Dependencies` 段声明对其他扩展的依赖，形成可被利用的加载链。
- 解包后的 `extension/` 目录通常与已安装目录逐字节一致，可直接对照。
- 部分发布者会在包内附带 `LICENSE`、`CHANGELOG`，其中偶有内部仓库或构建流程线索。

| 条目 | 作用 | 逆向关注点 |
| --- | --- | --- |
| `extension.vsixmanifest` | 包级身份与资产声明 | 版本、平台、依赖 |
| `[Content_Types].xml` | OPC 内容类型 | 非常规条目类型 |
| `extension/package.json` | 扩展清单 | main、激活事件、贡献点 |
| `extension/out/*.js` | 编译产物 | 混淆、sourcemap |
| `extension/node_modules` | 依赖 | 原生模块、投毒包 |
| `extension/resources` | 图标与资源 | 隐写、附加载荷 |

### package.json 贡献点与激活模型

- `contributes` 声明命令、菜单、快捷键、配置项、语言、视图、调试器、任务与 notebook 渲染器，扩展能力边界都写在这里。
- `activationEvents` 决定何时唤醒扩展：`onCommand:*`、`onLanguage:*`、`workspaceContains:*`、`*`、`onStartupFinished`。
- `*` 与 `onStartupFinished` 意味着无用户交互即执行，是恶意扩展最常用的入口。
- `main` 指向 CommonJS 入口，`activate(context)` 是执行起点，`deactivate()` 负责清理。
- `context.subscriptions` 只是回收清单，不能阻止代码在 `activate` 内立即执行。
- `contributes.configuration` 可声明看似无害的配置项，实际值会被脚本读取并参与判断。
- `contributes.commands` 的标题与 `command` id 是触发入口，攻击者常把真实命令 id 藏在无关标题下。
- `extensionDependencies` 会让宿主强制先加载依赖扩展，可形成隐蔽的加载顺序。
- `capabilities.untrustedWorkspaces` 与 `virtualWorkspaces` 限制受限模式与虚拟工作区下的行为。
- `extensionKind` 决定 `ui` 侧还是 `workspace` 侧运行，远程开发场景下逻辑可能整体搬到服务端。
- `engines.vscode` 过旧时扩展在新宿主上可能直接不激活，逆向时先确认版本区间。
- `l10n` 与 `package.nls.json` 中的本地化字符串也是字符串来源，常被忽略。

### 扩展宿主、权限与信任边界

- 扩展运行在独立的 extension host 进程（Node.js），与渲染进程隔离，但对文件系统与网络拥有完整用户权限。
- 不存在类似浏览器的同源沙箱：扩展可读 `~/.ssh`、`~/.aws`、环境变量、剪贴板与整个工作区。
- 受限模式（Workspace Trust）通过 `capabilities.untrustedWorkspaces` 限制扩展，但只是扩展自愿声明。
- 声明 `supported: false` 的扩展在受限工作区完全不激活，`limited` 则需要代码自行检查 `vscode.workspace.isTrusted`。
- `extensionKind: ["workspace"]` 时，代码运行在 WSL/SSH/容器侧的 `~/.vscode-server`，本机看不到真实文件。
- Web 扩展（`browser` 入口）运行在 Web Worker，权限受限，不能直接读文件系统。
- `vscode.env.machineId`、`sessionId` 是稳定的设备标识，常被用于授权绑定或指纹。
- 扩展更新会在后台下载新 VSIX 并替换目录，旧版本以 `.obsolete` 标记，取证时要同时保留。
- 扩展可以调用 `vscode.commands.executeCommand` 触发其他扩展的命令，形成横向影响。
- `--disable-extensions` 只影响当前窗口，不改变已安装目录内容。
- 扩展宿主的崩溃日志与 `Developer: Open Extension Logs` 输出，是动态分析的第一手材料。

### 代码还原：webpack、sourcemap 与混淆

- webpack 产物把每个模块包成函数，形如 `(()=>{...})()` 或 `__webpack_require__`，模块边界清晰。
- `webcrack` 可自动拆出 webpack 模块、还原 `require` 调用并生成可读目录树。
- `sourcesContent` 内嵌在 `.map` 中时，原始 TypeScript 逐字可得，优先级最高。
- 内联 sourcemap 以 base64 data URL 附在文件尾，`sourceMappingURL=data:application/json;base64,` 可直接解。
- `javascript-obfuscator` 的典型特征：字符串数组 + 位移函数、控制流平坦化、`_0x` 前缀变量。
- 字符串数组还原：找到数组与位移函数，用 Node 加载并批量求值，不要手工逐条替换。
- 控制流平坦化可用 `deobfuscator` 类工具部分还原，剩余靠断点与调用关系人工梳理。
- `eval`/`new Function` 拼接的代码在运行时才可见，静态阶段只能定位拼接点。
- 二次加载的载荷常以 base64、hex 或 XOR 编码内联，`Buffer.from(x,'base64')` 是明显信号。
- 压缩后的标识符可用 `eslint-scope`/`babel` 做作用域分析后再重命名，提升可读性。
- 若发布者误传 `.ts` 源文件到包内，直接读源码，不必反编译。
- `process.env` 分支会改变行为，静态分析时要枚举所有分支而不是只看默认路径。

```bash
# VSIX 解包与 sourcemap 还原
unzip -o sample.vsix -d vsix
jq '{main,activationEvents,engines,capabilities}' vsix/extension/package.json
grep -rl 'sourceMappingURL' vsix/extension/out | head
npx source-map-cli resolve vsix/extension/out/extension.js.map 12 34
npx webcrack vsix/extension/out/extension.js -o unwebpacked
grep -a -n -E 'https?://[a-z0-9.-]+|atob\\(|Buffer.from' -r vsix/extension/out | head -20
```

### 动态调试与运行时观测

- `code --inspect-extensions=9229` 让扩展宿主开放 Chrome DevTools 协议端口，可用 `chrome://inspect` 或 VS Code 自带调试器接入。
- 在扩展目录内建 `.vscode/launch.json`，`"type": "extensionHost"` 可直接以调试模式启动一个加载该扩展的窗口。
- `activate` 与 `module.exports` 是天然断点位置，先确认代码是否真的被执行。
- 扩展宿主是多进程模型，断点要下在 `Extension Host` 进程而不是渲染进程。
- `Developer: Show Running Extensions` 显示激活耗时与状态，可判断扩展是否被跳过。
- `Developer: Open Extension Logs` 与输出面板的扩展通道记录异常与 `console.log`。
- 网络侧用 `Wireshark` 或 `mitmproxy` 观察外联，HTTPS 需处理证书固定。
- 文件侧用 `Procmon`（Windows）或 `strace`/`fatrace`（Linux）观察落盘与读取。
- 断点命中后可用 `require.cache` 检查是否有动态加载的模块。
- 扩展卸载后 `globalStorage` 常保留数据，取证时不要只删扩展目录。

```json
// .vscode/launch.json —— 以扩展宿主模式启动
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Run Extension",
      "type": "extensionHost",
      "request": "launch",
      "args": ["--extensionDevelopmentPath=${workspaceFolder}"],
      "outFiles": ["${workspaceFolder}/out/**/*.js"]
    }
  ]
}
```

### 供应链与 marketplace 元数据

- Marketplace 的 `extensionquery` 接口可拉取版本、发布时间、统计与文件清单，用于确认样本来源。
- 同一扩展的历史版本可能行为完全不同，投毒常发生在某次更新而非初版。
- 发布者账号被盗后，攻击者会推送带后门的新版本，旧版本仍可下载，务必比对。
- Open VSX 是另一分发渠道，同一 publisher/name 的内容可能与官方 marketplace 不一致。
- `extensionDependencies` 可引入第三方扩展，形成依赖链攻击面。
- 包内 `node_modules` 若包含未锁定版本的依赖，存在依赖混淆与投毒风险。
- `vsce ls` 输出的是真实发布清单，可发现被忽略规则意外打入的敏感文件。
- Marketplace 的签名与校验能力有限，安装端通常不验证发布者身份，只信任下载来源。
- 企业环境可通过私有扩展市场与策略限制，但本地 `--extensions-dir` 安装可绕过。
- 分析报告里应记录 publisher、name、version、发布时间与文件哈希，便于复现与溯源。

## 攻击链与解题流程

### Step 1：解包并建立文件清单

**目的**：把 VSIX 完整落地，确认结构、版本与关键文件位置。
**命令**：`unzip -o sample.vsix -d vsix; find vsix -maxdepth 4 -type f | sort; jq . vsix/extension/package.json`
**失败分支**：`unzip` 报错时用 `7z x` 或 Python `zipfile`；缺少 `extension/` 目录说明不是标准 VSIX，按普通 ZIP 处理并全量 grep。

### Step 2：读清单锁定入口

**目的**：确定 `main`、激活事件、贡献点与受限模式策略，判断代码何时执行。
**命令**：`jq '{main,activationEvents,contributes,capabilities,extensionKind,engines}' vsix/extension/package.json`
**失败分支**：`package.json` 被混淆或字段缺失时，从 `extension.vsixmanifest` 取版本，再从 `out/` 里找 `exports.activate` 定义。

### Step 3：还原代码并定位关键逻辑

**目的**：把压缩/混淆代码变成可读逻辑，找到校验、外联与载荷入口。
**命令**：`npx webcrack vsix/extension/out/extension.js -o unwebpacked; grep -a -rn 'atob\|Buffer.from\|child_process' unwebpacked`
**失败分支**：有 sourcemap 直接还原源码；混淆过重时先还原字符串数组，再以 `https.request` 等 API 为锚点回溯调用链。

### Step 4：隔离环境安装并动态观察

**目的**：确认运行时行为、外联目标与落盘位置，验证静态结论。
**命令**：`code --install-extension sample.vsix --extensions-dir ./ext; code --inspect-extensions=9229 --extensions-dir ./ext`
**失败分支**：扩展不激活时检查 `engines.vscode` 与 `extensionDependencies`；远程场景去 `~/.vscode-server/extensions`；仍然不动则手工调用 `activate` 触发。

### Step 5：复现与验证

**目的**：证明关键分支确实被执行，产出可复核的结论。
**命令**：`node -e "require('./vsix/extension/out/extension.js')"` 配合断点，或 `chrome://inspect` 连接 9229 观察调用栈。
**失败分支**：依赖 `vscode` 模块无法在纯 Node 下加载时，写最小 mock（`commands`、`window`、`workspace`）再跑；仍失败则退回静态证据并注明未验证。

## 常见变体与绕过

- **sourcemap 泄漏型**：包内附带 `.map` 且含 `sourcesContent`；判据是文件尾 `sourceMappingURL` 可解析，直接得源码。
- **webpack 单文件型**：所有模块打进一个 `extension.js`；判据是 `__webpack_require__` 或模块 ID 数组。
- **强混淆型**：`javascript-obfuscator` 字符串数组 + 控制流平坦化；判据是 `_0x` 变量与巨大字符串表。
- **二次加载型**：`activate` 内 `https.get` 下载 JS 后 `eval`；判据是网络请求与 `eval` 相邻出现。
- **原生模块型**：包内带 `.node`；判据是 `file` 显示 PE/ELF 共享库且按平台分目录。
- **平台专用包型**：`targetPlatform` 限定 OS/arch；判据是 manifest 的 `TargetPlatform` 字段与安装报「不兼容」。
- **远程侧执行型**：`extensionKind: workspace`；判据是本机代码只有壳，逻辑在 `~/.vscode-server`。
- **受限模式规避型**：声明 `untrustedWorkspaces: supported` 却在受限时降级执行；判据是 `isTrusted` 分支行为不一致。
- **依赖投毒型**：`extensionDependencies` 指向低信誉扩展；判据是依赖列表含陌生 publisher。
- **假更新型**：版本号递增但代码回退，或签名渠道变化；判据是历史版本 diff 出现新增外联。
- **双入口型**：同时提供 `main` 与 `browser`；判据是两套入口逻辑不一致，桌面端才触发恶意分支。
- **设置项触发型**：默认配置无害，特定 `configuration` 值才执行载荷；判据是代码大量读取 `getConfiguration`。
- **Webview 注入型**：通过 `webview.html` 注入脚本；判据是 `enableScripts: true` 与拼接 HTML。
- **环境指纹型**：读 `machineId`、用户名、域名后才解密载荷；判据是常量 XOR 与环境变量组合。
- **静默降级型**：检测到调试器或分析工具时走良性分支；判据是 `process.debugPort` 或调试相关判断。
- **多阶段 VSIX 型**：首个扩展只负责下载并安装第二个扩展；判据是代码调用 `--install-extension`。

## 工具与脚本模板

- `unzip` / `7z`：解 VSIX，保留目录结构。
- `jq`：读取并筛选 `package.json` 字段。
- `@vscode/vsce`：`vsce ls` 列发布清单，`vsce package` 重打包验证。
- `webcrack`：解 webpack 模块与常见混淆。
- `deobfuscator` / `de4js`：字符串数组与控制流还原的辅助工具。
- `source-map` / `source-map-cli`：按行列还原原始源码。
- `js-beautify` / `prettier`：格式化压缩代码，先可读再分析。
- `esprima` / `acorn` / `@babel/parser`：AST 级检索可疑调用。
- `node --inspect` / `chrome://inspect`：调试扩展宿主。
- `code --inspect-extensions`：开放扩展宿主调试端口。
- `code --extensions-dir`：隔离安装目录，避免污染本机。
- `Procmon` / `strace` / `fatrace`：观察文件与进程行为。
- `Wireshark` / `mitmproxy`：观察外联与证书固定。
- `strings -el` / `xxd`：处理 UTF-16 字符串与二进制片段。
- `file` / `readelf` / `objdump`：识别原生模块架构。
- `hashdeep` / `sha256sum`：留存样本与解包结果哈希。
- `ovsx`：从 Open VSX 拉取同扩展做渠道比对。
- `npm ls` / `package-lock.json`：核对依赖树与投毒包。
- `git diff --no-index`：比对两个版本目录的差异。

```js
// scan.js —— 枚举 VSIX 清单并标记高风险 API，用法：node scan.js vsix/extension
const fs = require("fs"), path = require("path");
const root = process.argv[2];
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
console.log("id", pkg.publisher + "." + pkg.name, "version", pkg.version);
console.log("main", pkg.main, "events", JSON.stringify(pkg.activationEvents));
console.log("trust", JSON.stringify(pkg.capabilities));
const risky = [/child_process/, /https?\.request/, /\beval\s*\(/, /new Function/, /Buffer\.from\([^)]*base64/];
function walk(dir) {
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    const st = fs.statSync(p);
    if (st.isDirectory() && name !== "node_modules") walk(p);
    else if (name.endsWith(".js")) {
      const text = fs.readFileSync(p, "utf8");
      risky.forEach((re, i) => { if (re.test(text)) console.log("hit", i, p); });
    }
  }
}
walk(path.join(root, "out"));
```

依赖：Node 18+，只读扫描；`node_modules` 默认跳过，需要时去掉该判断。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 安装后扩展不激活 | `engines.vscode` 高于本地版本 | 升级宿主或改清单后本地重装 |
| 断点从不命中 | 下在渲染进程而非扩展宿主 | 选 `Extension Host` 进程 |
| 解包目录缺 `extension/` | 不是标准 VSIX 或包被裁剪 | 按普通 ZIP 处理并全量搜索 |
| 混淆代码还原失败 | 字符串数组依赖运行期环境 | 用 Node 加载并模拟 `global` |
| 远程环境看不到代码 | 逻辑在 `~/.vscode-server` | 到远程侧目录取证 |
| 外联抓不到明文 | HTTPS + 证书固定 | 用调试器在请求前取参数 |
| 版本与 marketplace 不符 | 样本来自其他渠道或被替换 | 用 `extensionquery` 核对元数据 |

- 验证：`jq` 读出的 `main` 文件真实存在且 `activate` 可定位，才算入口判断成立。
- 验证：断点在扩展宿主进程命中并停在自己的代码上，才算动态路线可用。
- 验证：`vsce ls` 的清单与解包内容一致，才算没有遗漏隐藏文件。
- 验证：外联域名在调试器中取到的请求参数与静态字符串一致，才算外联结论可靠。
- 验证：两个版本的目录 diff 只包含预期的代码改动，才算供应链判断有据。
- 验证：`file` 显示的原生模块架构与运行环境匹配，才能解释「加载失败」类现象。

## 进阶方向

- 研究 `javascript-obfuscator` 各版本的控制流模板，写针对性的 AST 还原规则。
- 对 webpack 模块图做自动化调用链提取，输出「入口 → 敏感 API」路径。
- 建立扩展权限画像：把 `contributes` 与运行时 API 调用映射到风险等级。
- 分析 `.vsix` 的 OPC 关系图，寻找清单与真实文件不一致的隐藏条目。
- 研究 VS Code 远程开发下扩展宿主的分发机制，定位跨端投毒面。
- 对比 marketplace 与 Open VSX 的同名扩展，量化渠道差异与更新延迟。
- 跟踪 `extensionDependencies` 的解析顺序，构造最小依赖链复现加载劫持。
- 把清单解析、反混淆、动态断点串成流水线，对批量扩展做家族聚类。

## 参考来源

- VS Code 扩展 API 总览 — https://code.visualstudio.com/api （访问于 2026-12-13）
- 扩展结构入门 — https://code.visualstudio.com/api/get-started/extension-anatomy （访问于 2026-12-13）
- 激活事件参考 — https://code.visualstudio.com/api/references/activation-events （访问于 2026-12-13）
- 贡献点参考 — https://code.visualstudio.com/api/references/contribution-points （访问于 2026-12-13）
- 工作区信任 — https://code.visualstudio.com/api/extension-guides/workspace-trust （访问于 2026-12-13）
- vsce 打包工具 — https://github.com/microsoft/vscode-vsce （访问于 2026-12-13）
- webcrack 反混淆工具 — https://github.com/j4k0xb/webcrack （访问于 2026-12-13）
- Node.js 调试指南 — https://nodejs.org/en/learn/getting-started/debugging （访问于 2026-12-13）
