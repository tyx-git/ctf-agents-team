---
title: "CTF Reverse - Electron ASAR 加载"
categories: ["reverse"]
topics:
  - "ASAR 物理结构与头部解析"
  - "Electron 应用的加载顺序与入口"
  - "改包路径与 fuses 约束"
  - "Windows 签名与 macOS 公证的差异"
  - "ASAR 哈希、fuse 与运行时检测面"
signals:
  - "安装目录存在 resources/app.asar，旁边是同名主程序"
  - "resources/app 目录与 app.asar 同时存在"
  - "ASAR 头部 JSON 可读，但 package.json 的 main 指向异常路径"
  - "app.asar 的修改时间晚于主程序签名时间"
  - "文件大小大于头部计算出的最大 offset，尾部有多余数据"
  - "macOS 包内 _CodeSignature/CodeResources 与 asar 内容不符"
  - "fuse 显示 EnableEmbeddedAsarIntegrityValidation 已开启"
  - "app.asar.unpacked 中出现新增的 .node 或脚本文件"
load_when: "样本是 Electron 应用、app.asar 被改过或需要判断改包后签名与 fuses 是否仍然成立时加载本文。"
---

# CTF Reverse - Electron ASAR 加载

> **适用版本**：Electron 28+（2024 起的稳定主线，最新版以官方 releases 为准）；Windows 11 24H2（26100）/ macOS 15 / Ubuntu 24.04
> **最后更新**：2026-12-14
> **覆盖**：ASAR 结构与解析、Electron 加载顺序、改包与 fuses 约束、Windows Authenticode 与 macOS 公证差异、检测面；不覆盖 Chromium 渲染进程漏洞与 JS 逆向基础
> **参考**：Electron ASAR Archives、Electron Fuses、Electron Code Signing、Apple Notarization 文档
> **边界**：与 `knowledge/reverse-electron-js.md` 的分工：该文讲 JS 代码还原与混淆，本文只讲打包容器与加载链；与 `knowledge/web-devtools-cdp-electron.md` 的分工：该文讲 DevTools/CDP 调试面，本文只在变体里提到调试参数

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

Electron 应用的资源布局高度固定：主程序（`app.exe`/`App.app`）+ `resources/app.asar`。判断“是否被改过”的关键不是文件是否存在，而是 asar 头、fuse 状态与签名三者是否自洽。

1. **存在 `resources/app.asar`** → 基本可判定 Electron 应用 → `Get-ChildItem resources`，再看主程序同目录是否有 `chrome_100_percent.pak`、`icudtl.dat` 等 Chromium 资源。
2. **`resources/app` 目录与 `app.asar` 并存** → 可能是开发态残留，也可能是旁路加载的落点 → 比较两者 `package.json` 的 `main` 与修改时间。
3. **asar 头部 JSON 可读，`package.json` 的 `main` 指向 `../../` 或绝对路径** → 入口被改到应用目录之外，属于高可疑信号 → 用本文脚本打印 `main` 字段并核对文件是否存在。
4. **`app.asar` 修改时间晚于主程序签名时间** → 打包后被改动过（安装器解包也会造成时间差，需结合哈希）→ 取签名时间 `Get-AuthenticodeSignature` 与文件 `LastWriteTime` 对比。
5. **文件大小 > 头部计算的最大 offset** → 尾部有未纳入文件树的数据，可作为载荷载体 → 脚本输出 `trailing` 字节数，再 `xxd` 看尾部熵。
6. **macOS `_CodeSignature/CodeResources` 与 asar 实际哈希不符** → 包被改过，签名已失效 → `codesign --verify --deep --strict` 会直接报错。
7. **fuse `EnableEmbeddedAsarIntegrityValidation` 开启** → 改 header 会导致启动失败，改包前必须先读 fuses → `npx @electron/fuses read --app <dir>`。
8. **`app.asar.unpacked` 出现新增 `.node`/`.js`** → 原生模块或预加载脚本被替换，且可能不受 asar 头哈希覆盖 → 对比安装包清单与文件哈希。
9. **进程命令行出现 `--inspect`、`ELECTRON_RUN_AS_NODE=1`、`NODE_OPTIONS=--require`** → 走了调试/Node 模式入口，需确认对应 fuse 是否允许 → 查 fuses 的 `RunAsNode`、`EnableNodeOptionsEnvironmentVariable`、`EnableNodeCliInspectArguments`。

## 核心知识点

### ASAR 的物理结构与解析

ASAR 不是压缩包，而是“JSON 头 + 顺序拼接的文件数据”。开头 8 字节分两段：前 4 字节是 Pickle 负载长度，后 4 字节是 JSON 头长度；JSON 从偏移 8 开始，之后按 4 字节对齐就是数据区。每个文件在 JSON 里有 `offset`/`size`，`offset` 相对数据区起点；`unpacked: true` 的文件不在包内，实体在 `app.asar.unpacked/`。

```text
+0   uint32  pickle 负载长度（约等于 JSON 长度 + 4）
+4   uint32  JSON 头长度
+8   JSON 头（UTF-8）
+8+align4(json_len)  文件数据区，按 header 中的 offset/size 切片
```

这个结构决定了三件事：第一，头部是明文，`strings` 就能看到文件树；第二，修改文件内容只要不改 `offset`/`size`，头部可以完全不动；第三，头部之后、最后一个文件结束之后的空间不被任何索引覆盖，可以塞东西而不破坏解析。很多“asar 里藏了东西”的题，考的就是第二、第三点。

```bash
npx @electron/asar list resources/app.asar | head -30
npx @electron/asar extract-file resources/app.asar package.json
```

注意 `extract-file` 输出的是文件内容，不是路径；`extract` 会重建目录树，但重打包后文件顺序与对齐可能变化，哈希必然改变。

### 加载顺序与入口解析

Electron 启动时先确定 app 路径：`resources/app.asar` 存在则优先用它，否则用 `resources/app` 目录（`OnlyLoadAppFromAsar` fuse 开启时禁止目录回退）。随后读 asar 内的 `package.json`，取 `main` 字段作为主进程入口；没有 `main` 时默认 `index.js`。渲染进程的 `preload` 脚本、`webPreferences` 里的路径同样从 asar 或 unpacked 目录解析。

```text
app.exe
  -> resources/app.asar/package.json
  -> main: "main.js"（相对 asar 根）
  -> require 链：主进程模块、preload、原生 .node
```

`app.getAppPath()` 返回 asar 路径（形如 `...\resources\app.asar`），`process.resourcesPath` 指向 `resources`。主进程里 `require('./x')` 会被 Electron 的 asar 补丁重定向到包内；`fs.readFileSync` 同样支持 asar 路径。这意味着只要拿到主进程代码执行，就能用 `process.mainModule`、`require.cache` 枚举已加载模块。

`app.asar.unpacked` 是给原生模块用的：`.node` 无法从 asar 内直接 `dlopen`，打包器会把它们标记为 `unpacked`。加载时 Electron 把路径重写到 unpacked 目录，因此“只改 `.node` 不改 asar 头”在不少应用上可行。

### 改包路径与 fuses 约束

改包有两条路：改 asar 本身，或绕过 asar。改 asar 的流程是 `extract` → 改文件 → `pack`，但要注意 `pack` 会重排数据区，头部哈希与文件偏移都变；若 `EnableEmbeddedAsarIntegrityValidation` 开启，Electron 在启动时校验头部，改包直接失败。绕过 asar 则利用加载顺序：放一个 `resources/app` 目录、替换 `app.asar.unpacked` 里的原生模块、或用 `ELECTRON_RUN_AS_NODE` 走 Node 入口。

fuses 是编译期写进二进制的开关，不是配置文件。与加载相关的至少有五个：`RunAsNode`（允许 `ELECTRON_RUN_AS_NODE`）、`EnableNodeOptionsEnvironmentVariable`（允许 `NODE_OPTIONS`）、`EnableNodeCliInspectArguments`（允许 `--inspect`）、`OnlyLoadAppFromAsar`（禁止目录回退）、`EnableEmbeddedAsarIntegrityValidation`（校验 asar）。它们的状态可以用官方 CLI 读出，不能靠猜。

```bash
npx @electron/fuses read --app "C:\Program Files\SomeApp"
# 输出形如：RunAsNode: Enabled / OnlyLoadAppFromAsar: Disabled ...
```

要注意“fuse 开启”不等于“绝对安全”：完整性校验的具体覆盖范围（只校验头部，还是覆盖全部文件内容）在官方文档里没有逐字节说明，需要按版本实测；这也是下面变体表里“改内容不改头”仍然值得尝试的原因（未验证）。

### 签名与公证：Windows 与 macOS 的差异

Windows 上 Authenticode 只签 PE 文件，`app.asar` 是外部资源，不在签名覆盖范围内。因此改 asar 之后 `Get-AuthenticodeSignature` 仍然可能显示 `Valid`——签名有效只能证明 exe 没被换，不能证明应用没被改。这是 Windows 侧最常见的误判。

macOS 相反：codesign 对整个 bundle 的资源做封存，`_CodeSignature/CodeResources` 里记录 `app.asar` 的哈希；改一个字节就会让 `codesign --verify` 失败。分发还需要公证（notary）与 stapling，用户侧 Gatekeeper 会检查。重签可以用 ad-hoc（`codesign --force --deep -s -`）让本机跑起来，但 ad-hoc 没有公证，不能代表“未被篡改”，且会留下签名主体变化。

```bash
# macOS 验证链
codesign --verify --deep --strict --verbose=2 SomeApp.app
spctl --assess --type execute --verbose SomeApp.app
```

Windows 侧若要在实验环境验证“改包后签名仍有效”，用自签证书签一个测试 exe 即可；不要用来源不明的证书。签名时间与文件修改时间的矛盾，往往比签名状态本身更有信息量。

### 检测面：哈希、fuse 与运行时

静态检测按可靠性排序：asar 头解析（结构性）> 文件哈希对比（需要基线）> fuse 状态（版本相关）> 尾部数据（启发式）。头部解析能直接给出文件树、入口与尾部空洞；哈希对比需要厂商提供的清单或安装包原始文件；fuse 状态只能说明“是否可能被拦”，不能说明“是否被改”。

动态检测关注三件事：主进程是否 `require` 了 asar 之外的文件；是否 spawn 了子进程或加载了 `app.asar.unpacked` 里的 `.node`；是否开启了远程调试端口。`--inspect` 会监听本地端口，`--remote-debugging-port` 会开 CDP，两者都能从命令行与监听端口看到。

```powershell
# Windows 侧快速体检
Get-AuthenticodeSignature .\SomeApp.exe | Format-List Status, TimeStamperCertificate
Get-FileHash .\resources\app.asar -Algorithm SHA256
```

尾部数据检测很简单：按头部算出最后一个文件结束位置，与文件实际大小比较。多出来的字节不属于任何文件，`xxd` 看是否高熵、是否含 `MZ`/`PK`/URL。Electron 不会因为尾部有数据而拒绝启动，这是它作为“载体”的价值。

### 时效性：当前版本窗口与失效分层

- **依赖窗口**：Electron 28（2023-12）之后的稳定主线；fuses 机制自 Electron 26 前后引入并保持；Windows 11 26100 与 macOS 15 对 asar 格式没有影响。
- **当前状态**：改 asar 在“未开 integrity fuse”的应用上“可用”；开了 fuse 的应用“条件可用”（取决于校验覆盖范围，未验证）；改 `app.asar.unpacked` “条件可用”；macOS 改包“已失效”（签名与公证都会失败，除非重签并让用户绕过 Gatekeeper）；Windows 上“改 asar 后 exe 签名仍有效”仍然成立。
- **失效原因**：`EnableEmbeddedAsarIntegrityValidation` 把头部哈希写进二进制，改包即启动失败；macOS 的 CodeResources 封存资源，任何字节改动都破坏签名；Apple 在 2023-11 停用 `altool` 公证接口，2024 年后只能用 `notarytool`，公证链更严格。
- **近 24 个月变化（2024–2026）**：Electron 主线持续升级 Chromium/Node，asar 容器格式未变；官方模板与打包工具更常见地默认开启 asar integrity 与 `OnlyLoadAppFromAsar`（默认值随工具版本不同，未逐版本验证）；macOS 公证与 Gatekeeper 评估更严格，改包后的“本机可跑”与“可分发”差距更大。
- **检测面残留**：即使 asar 被加密/混淆，头部仍是明文 JSON（除非另加壳），文件树与入口可读；尾部数据、unpacked 目录、子进程与调试端口都是容器层留下的痕迹。

## 攻击链与解题流程

### Step 1：确认 Electron 与资源布局

**目的**：确定目标是不是 Electron、asar 在哪、有没有 unpacked 目录与开发态残留。

**命令**：
```powershell
Get-ChildItem .\resources | Select Name, Length, LastWriteTime
Get-ChildItem .\resources\app.asar.unpacked -Recurse -ErrorAction SilentlyContinue |
  Select FullName, Length
```

**失败分支**：没有 `resources` 目录，可能是单文件打包或安装到用户目录；用 `Get-ChildItem -Recurse -Filter app.asar` 全盘找，或看主程序同目录的 `*.pak`/`icudtl.dat` 判断。

### Step 2：读 fuses，确定改包可行性

**目的**：在动手前知道 integrity、目录回退、Node 模式、调试参数是否被允许。

**命令**：
```bash
npx @electron/fuses read --app "C:\Program Files\SomeApp"
```

**失败分支**：CLI 报“不是 Electron 应用”，可能是改了产品名或裁剪了 fuses 元数据；改用二进制搜索 fuse 字符串/特征，或直接按 Step 3 解析 asar 后做实验性启动验证。

### Step 3：解析 asar 头与尾部数据

**目的**：拿到文件树、入口、unpacked 清单与“索引之外”的字节数。

**命令**：
```bash
python asar_audit.py resources/app.asar
npx @electron/asar list resources/app.asar | wc -l
```

**失败分支**：JSON 解析失败，说明头部被加密/压缩或文件被截断；从偏移 8 开始 `xxd` 看前 256 字节，确认是否仍是 `{` 开头，再决定是否要动态 dump。

### Step 4：验证改包与加载路径

**目的**：在实验副本上确认“改哪一层会被拦”，不要把生产副本改坏。

**命令**：
```bash
cp -r SomeApp /tmp/lab && cd /tmp/lab
npx @electron/asar extract resources/app.asar app_unpacked
# 修改后重打包到副本，再启动观察退出码与日志
npx @electron/asar pack app_unpacked resources/app.asar
```

**失败分支**：启动即退出且无窗口，优先怀疑 integrity fuse；查 Electron 主进程 stderr、`--enable-logging` 输出；仍无信息则改用 `app.asar.unpacked` 或目录回退路径验证。

### Step 5：取证与检测固化

**目的**：把“是否被改、改在哪一层、签名是否仍有效”写成可复核的结论。

**命令**：
```powershell
Get-FileHash .\resources\app.asar -Algorithm SHA256
Get-AuthenticodeSignature .\SomeApp.exe | Format-List Status
# macOS
codesign --verify --deep --strict --verbose=2 SomeApp.app
```

**失败分支**：没有原始哈希基线，无法证明“被改”；退化为结构性证据（尾部数据、unpacked 新增、时间线矛盾），并在结论里标注“无基线”。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| 直接改 asar 重打包 | integrity fuse 关闭 | 文件树与顺序重排，哈希必变 | 头部可解析；哈希对比即暴露 |
| 改内容不改 offset/size | 只想替换同长度文件 | 头部不变，可能绕过头部校验 | 文件哈希仍变；大小相同是弱信号 |
| 覆盖 `app.asar.unpacked` 的 `.node` | 应用带原生模块 | 不触碰 asar 头 | unpacked 目录哈希与清单可查 |
| 放 `resources/app` 目录 | `OnlyLoadAppFromAsar` 关闭 | 目录回退优先于缺失的 asar | 双目录并存本身就是信号 |
| `ELECTRON_RUN_AS_NODE=1` | `RunAsNode` fuse 开启 | 以 Node 模式执行任意 JS | 环境变量与命令行可见 |
| `NODE_OPTIONS=--require` | 对应 fuse 开启 | 在主进程启动前注入模块 | 环境变量、子进程参数可查 |
| `--inspect`/远程调试端口 | 对应 fuse 开启 | 直接连 DevTools/CDP | 监听端口与命令行暴露 |
| 尾部附加数据 | 任意 asar | 不被文件树索引，Electron 忽略 | 文件大小与最大 offset 不符 |
| macOS ad-hoc 重签 | 本机运行 | 绕过 Gatekeeper 的签名检查 | 无公证、签名主体变化 |
| 替换整个 `resources` 目录 | Windows 安装目录可写 | 保留原签名 exe | 目录时间线与哈希对比 |

## 工具与脚本模板

- **@electron/asar**：官方打包/解包 CLI，`list`/`extract`/`extract-file`/`pack`；重打包前先备份。
- **@electron/fuses**：`read --app` 读 fuse 状态，`write` 改 fuse（需重签，实验环境用）。
- **electron-builder / Electron Forge**：看打包配置里的 `asar`、`asarUnpack`、integrity 选项，判断默认行为。
- **sigcheck**：`-a -q` 看 Windows 签名、版本资源与哈希，适合批量对比安装包。
- **Get-AuthenticodeSignature**：Windows 自带，看 `Status`、签名时间与证书链。
- **codesign**：`--verify --deep --strict` 验证 bundle，`-d --verbose=4` 看签名详情。
- **spctl**：`--assess --type execute` 模拟 Gatekeeper 评估。
- **stapler**：`validate`/`staple` 检查与附加公证票据。
- **osslsigncode**：跨平台查看/验证 Authenticode，实验环境可自签测试。
- **7-Zip**：部分 asar 变体可被识别；标准 asar 需专用工具，不要假设能直接解。
- **Process Monitor**：看主进程读取了哪些 asar 外路径、是否加载 unpacked 的 `.node`。
- **Frida**：hook `fs.readFileSync`/`require`，观察 asar 内模块解析（实验环境）。
- **DevTools/CDP**：`--inspect` 或远程调试端口连主进程，验证入口与 `process.mainModule`。
- **pe-sieve**：确认主进程内存里是否有 asar 之外的 JS/原生模块。

```python
#!/usr/bin/env python3
# asar_audit.py —— 只读体检 app.asar：头完整性、入口、unpacked 与尾部数据
# 用法: python asar_audit.py resources/app.asar
import json
import os
import struct
import sys


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def walk(node, prefix=""):
    """递归展开 header.files，产出 (路径, 元数据)"""
    for name, meta in node.get("files", {}).items():
        path = f"{prefix}/{name}" if prefix else name
        if "files" in meta:
            yield from walk(meta, path)
        else:
            yield path, meta


def main(path):
    blob = open(path, "rb").read()
    if len(blob) < 16:
        print("[-] 文件过短，不是有效 asar")
        return 1

    pickle_size = u32(blob, 0)
    json_size = u32(blob, 4)
    if json_size == 0 or 8 + json_size > len(blob):
        print(f"[-] 头部长度异常: pickle={pickle_size} json={json_size}")
        return 1

    try:
        header = json.loads(blob[8:8 + json_size])
    except json.JSONDecodeError as e:
        print(f"[-] JSON 头解析失败（可能被加密/压缩）: {e}")
        return 1

    base = 8 + ((json_size + 3) & ~3)  # 数据区 4 字节对齐
    files = list(walk(header))
    unpacked, max_end, tops = [], 0, set()
    for p, meta in files:
        tops.add(p.split("/")[0])
        if meta.get("unpacked"):
            unpacked.append(p)
            continue
        off, size = int(meta.get("offset", 0)), int(meta.get("size", 0))
        max_end = max(max_end, base + off + size)

    trailing = len(blob) - max_end
    pkg = header.get("files", {}).get("package.json", {})
    entry = None
    if pkg and not pkg.get("unpacked") and "offset" in pkg:
        o, s = base + int(pkg["offset"]), int(pkg["size"])
        try:
            entry = json.loads(blob[o:o + s]).get("main")
        except json.JSONDecodeError:
            entry = None

    print(f"[+] 文件: {path}  大小: {len(blob)} 字节")
    print(f"[+] pickle={pickle_size} json={json_size} 数据区起点={base}")
    print(f"[+] 条目: {len(files)} 个  顶层: {', '.join(sorted(tops))}")
    print(f"[+] 入口 main: {entry or '（未声明，回落 index.js）'}")
    print(f"[+] unpacked: {', '.join(unpacked) if unpacked else '（无）'}")
    print(f"[+] 尾部空洞: {trailing} 字节" if trailing > 0 else "[+] 尾部空洞: 0")
    if trailing > 0:
        tail = blob[max_end:max_end + 16]
        print(f"[!] 尾部样本: {tail.hex()}  可能是附加载荷")
    if entry and (entry.startswith("/") or ".." in entry):
        print("[!] main 指向包外/上级目录，入口可疑")
    if os.path.isdir(path + ".unpacked"):
        print("[+] 存在 app.asar.unpacked 目录，注意与 header 对账")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]) if len(sys.argv) == 2 else print("用法: python asar_audit.py <app.asar>"))
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解包重打包后应用不启动 | integrity fuse 校验头部，打包顺序变了 | `npx @electron/fuses read` + 对比 header 哈希 |
| Windows 签名仍显示 Valid 就认为没被改 | Authenticode 不覆盖 app.asar | 对 asar 单独做 SHA-256 并与基线对比 |
| macOS 重签后仍被 Gatekeeper 拦 | 重签不等于公证，票据缺失 | `spctl --assess` 看 `source=` 与 `notarized=` |
| 改了 `.node` 却没生效 | 应用从 asar 内加载了另一份，或路径重写 | 看 `app.asar.unpacked` 与进程加载的模块路径 |
| 头部 JSON 解析失败 | 头部被加密/压缩或文件截断 | `xxd` 看偏移 8 是否 `{`，核对总长度 |
| 尾部数据被当成“损坏” | Electron 忽略索引外字节 | 按 header 算 max offset，与文件大小比较 |
| 认为 `list` 的结果就是全部文件 | 头部之外的尾部数据不在文件树里 | 用脚本算 trailing，再 `binwalk`/`xxd` |
| 把 `ELECTRON_RUN_AS_NODE` 当成漏洞 | 它是 fuse 控制的功能开关 | 读 `RunAsNode` fuse 状态再判断 |

## 进阶方向

- `EnableEmbeddedAsarIntegrityValidation` 到底覆盖头部还是全部文件内容，需要按 Electron 版本做差分实验（未验证）。
- `app.asar.unpacked` 是否参与同一套完整性校验，官方文档没有逐项说明（未验证）。
- 不同打包工具（Forge/electron-builder）写入 integrity 元数据的位置与格式差异（未验证）。
- macOS 公证票据与 asar 哈希的绑定关系，在重签场景下的行为（未验证）。
- Electron 新版本对 `utilityProcess`/`preload` 加载路径的约束是否扩大了检测面（未验证）。

## 参考来源

- [Electron ASAR Archives](https://www.electronjs.org/docs/latest/tutorial/asar-archives) （访问于 2026-12-14）
- [Electron Fuses](https://www.electronjs.org/docs/latest/tutorial/fuses) （访问于 2026-12-14）
- [Electron Code Signing](https://www.electronjs.org/docs/latest/tutorial/code-signing) （访问于 2026-12-14）
- [Electron Security](https://www.electronjs.org/docs/latest/tutorial/security) （访问于 2026-12-14）
- [@electron/asar](https://github.com/electron/asar) （访问于 2026-12-14）
- [electron/electron](https://github.com/electron/electron) （访问于 2026-12-14）
- [Electron app API](https://www.electronjs.org/docs/latest/api/app) （访问于 2026-12-14）
- [Apple: Notarizing macOS Software](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) （访问于 2026-12-14）
