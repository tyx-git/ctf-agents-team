---
title: "CTF Reverse - ClickOnce 部署与清单分析"
categories: ["reverse"]
topics:
  - "ClickOnce 部署清单与应用清单结构"
  - ".application 载荷提取与 .deploy 还原"
  - "%LOCALAPPDATA%\\Apps\\2.0 安装缓存取证"
  - "Mage 重签名与 Authenticode 校验链"
  - "启动时序、更新机制与静态还原"
signals:
  - "目录或压缩包内出现扩展名 .application 的 XML 清单"
  - "清单含 urn:schemas-microsoft-com:asm.v1 与 dependentAssembly 节点"
  - "文件以 .deploy 结尾，或 URL 形如 App.application?FullUrl="
  - "报错原文 has a different computed hash than specified in manifest"
  - "%LOCALAPPDATA%\\Apps\\2.0 下出现随机 token 目录与 .cdf-ms 文件"
  - "字符串含 dfshim.dll、System.Deployment 或 mage.exe"
  - "清单含 publisherIdentity、Signature 或 deploymentProvider 节点"
  - "开始菜单存在 .appref-ms 快捷方式文件"
load_when: "目标出现上述信号、需要判断 ClickOnce 载荷位置与校验路线时加载本文"
---

# CTF Reverse - ClickOnce 部署与清单分析

> **适用版本**：.NET Framework 2.0–4.8 的 ClickOnce（mage.exe 4.x / .NET SDK 10.x），不覆盖 .NET Core 单文件发布与 MSIX
> **最后更新**：2026-12-13
> **覆盖**：部署/应用清单字段、哈希与 `.deploy` 机制、缓存目录取证、Mage 签名与绕过、启动时序、静态还原路线
> **参考**：Microsoft Learn ClickOnce 文档、Mage.exe 手册、XMLDSIG 规范、ILSpy、Sigcheck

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

- 看到扩展名 `.application`、首行是 `<?xml`、根元素为 `assembly`：这是 **ClickOnce 部署清单**，纯文本可直接读，不要当二进制样本处理。
- 看到 `*.exe.manifest` 或 `*.dll.manifest` 且含 `<assemblyIdentity>` 与 `<file name=... hash=...>`：这是**应用清单**，逐文件哈希、入口点、依赖都在这里。
- 只有 `setup.exe`，但 `strings -el` 能搜到 `System.Deployment`、`dfshim`、`deploymentProvider`：这是 **bootstrapper**，真正的 `.application` 通常在 PE 资源或同目录中。
- 清单中 `<dependentAssembly dependencyType="install" codebase="...">` 指向 `.deploy` 文件：载荷是**按需下载**的，安装目录里缺 DLL 时先回头读这里。
- 运行报 `File, ..., has a different computed hash than specified in manifest`：清单哈希与文件字节不符，改过文件就必须同步改哈希。
- 安装后 `%LOCALAPPDATA%\Apps\2.0\` 出现两层随机 token 目录、`.cdf-ms`、`*.manifest`：缓存已落地，可从缓存直接拷原始文件。
- 开始菜单存在 `.appref-ms`（纯文本，含激活 URL、identity、公钥 token）：可据此还原原始部署地址与身份。
- 清单含 `<Signature>` 与 `<publisherIdentity name="CN=...">`，且证书 Subject 不同：任何修改都会触发签名/发布者校验。
- `<trustInfo>` 中 `requestedExecutionLevel level="requireAdministrator"`：安装/启动会弹 UAC，`asInvoker` 则不会。
- `.deploy` 文件 `file` 识别为 PE、zip 或文本而非 unknown：`.deploy` 只是发布后缀，去掉即可还原原始文件。
- 清单 `<file>` 路径出现 `..\` 或绝对路径：发布目录被手工拼装过，解包时要防路径穿越覆盖主机文件。
- `Apps\2.0` 有缓存但开始菜单无快捷方式：可能是在线模式或快捷方式被清理，入口仍可用 `.appref-ms` 重建。
- 清单被压缩成单行且带 BOM：多为工具二次生成，先 `xmllint --format` 规范化再比对字段。

### 决策：看到 X → 下一步做什么

- 有 `.application` 但无可执行文件 → 解析 `<dependentAssembly>` 的 `codebase`，按相对路径拼 URL 下载，得到应用清单后再逐文件取。
- 只有 `setup.exe` 且没有独立清单 → `7z l` 看资源段，`strings -el` 抓 `http(s)://` 与 `*.application` 字样。
- 需要动态调试 → 先 `mage -Verify` 验证结构，再用 `rundll32 dfshim.dll,ShOpenVerbApplication <manifest>` 启动。
- 报哈希错误 → 优先 `mage -Update` 重算；不能重算时手改 `<hash>`，或删 `<Signature>` 并确认未签名清单仍被接受。
- 需要复现更新行为 → 本地起 HTTP 服务，把 `deploymentProvider codebase` 改成 `http://127.0.0.1:8000/App.application` 观察请求序列。
- 只想拿 flag → 直接静态反编译 `<file>` 列出的程序集，跳过安装器，避免触发 dropper 与联网。
- 安装后找不到落点 → 查 `%LOCALAPPDATA%\Apps\2.0`、`%TEMP%\Deployment`、开始菜单 `.appref-ms` 三处。
- 提示框架版本不满足 → 看 `<targetFrameworkVersion>` 与 `<dependentAssembly>` 中的 `.NET Framework` 版本，而不是改机器环境硬跑。
- 清单 `<file>` 数量少于目录实际文件 → 多余文件不参与校验，可能是 dropper 释放物，优先分析它们。
- 缓存里存在两个版本目录 → 先比对 `<assemblyIdentity version>`，flag 可能被故意放在旧版本。
- 部署地址已失效且无缓存 → 用 `strings -el` 在 bootstrapper 里找残留 URL，再试 Wayback 或同目录镜像。

### 补测清单（命中即止）

1. `head -c 256 App.application`：确认是否 XML、编码是否 UTF-8/UTF-16。
2. `strings -el setup.exe | grep -i -E 'application|deploymentProvider|dfshim'`：定位内嵌清单或激活 URL。
3. `7z l setup.exe`：看 PE 资源里是否藏有 `.application`/`.manifest`。
4. `mage -Verify App.application`：退出码 0 说明结构完整，非 0 时先修结构。
5. `find "$LOCALAPPDATA/Apps/2.0" -name '*.manifest' -o -name '*.cdf-ms'`：确认是否已安装。
6. `signtool verify /pa /v setup.exe`：确认 bootstrapper 与清单的签名状态。
7. `cat <开始菜单>.appref-ms`：一次性拿到部署 URL、identity 与 publicKeyToken。
8. `procmon` 过滤 `Apps\2.0` 与 `%TEMP%\Deployment`：确认激活失败发生在下载、哈希还是信任阶段。
9. `grep -a -i 'flag' <Apps\2.0 下所有文件>`：静态优先，避免运行不可信安装器。

## 核心知识点

六个子节按「清单结构 → 哈希 → 缓存 → 签名 → 时序 → 静态还原」排列：前四节决定样本能不能跑起来，后两节决定 flag 藏在哪一层。

### 部署清单与应用清单的字段语义

- 部署清单根为 `<assembly xmlns="urn:schemas-microsoft-com:asm.v1">`；应用清单常混用 `asm.v2` 与 `asm.v3`，手改时必须保留命名空间前缀。
- `<assemblyIdentity name version processorArchitecture publicKeyToken language>` 是应用身份，必须与 `.appref-ms`、缓存目录身份、应用清单三者一致。
- `<deploymentProvider codebase="http://host/App.application">` 指定更新源；缺失时退化为清单自身 URL。
- `<subscription><update>` 决定更新检查时机：`beforeApplicationStartup`、`afterApplicationStartup`、`background` 三种取值。
- `<dependentAssembly dependencyType="install" codebase="App.exe.manifest" size="N">` 指向应用清单，`codebase` 可带 `.deploy` 后缀。
- 应用清单 `<file name="App.exe" size="N" hash="BASE64">` 的 `hash` 是**摘要的 base64**，不是十六进制字符串。
- `<entryPoint><commandLine file="App.exe" parameters="/x"/></entryPoint>` 决定真正启动的命令行，入口可能不是主 exe。
- `<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">` 内的 `requestedExecutionLevel` 决定 UAC 与沙箱级别。
- `<compatibility>`、`<targetFrameworkVersion>` 影响 CLR 版本选择，版本不匹配会直接拒绝启动。
- `xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"` 下 `<DigestMethod Algorithm>` 决定哈希族，`<DigestValue>` 存 base64 摘要。
- `<publisherIdentity name="CN=..." issuer="...">` 必须与清单签名证书匹配，否则报发布者不一致。
- `<description>` 与 `<deploymentProvider>` 的 `codebase` 既可为绝对 URL 也可为相对路径，相对时以清单自身 URL 为基准解析；`processorArchitecture` 必须匹配进程位数（`x86` 在 64 位系统走 WOW64）。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 只有 `.application` | 清单可读、`codebase` 相对路径 | 按 URL 下载应用清单 |
| 只有缓存目录 | 出现 `.cdf-ms` 与 `*.manifest` | 从缓存拷原件，跳过下载 |
| 清单被改过 | 报 hash mismatch | `mage -Update` 或脚本重算 |
| 签名不匹配 | `publisherIdentity` 与证书 Subject 不同 | 重签或删 `<Signature>` 走未签名分支 |
| 需要提权 | `requireAdministrator` | 以管理员启动，或改清单后重签 |

### 哈希校验、`.deploy` 与清单重算

- 发布时默认为每个文件追加 `.deploy`（`MapFileExtensions`），客户端下载后去后缀再校验，**摘要基于原始文件字节**。
- 因此不能对下载到的 `*.deploy` 直接算哈希，必须先 `mv x.dll.deploy x.dll`。
- 摘要覆盖完整文件，不是压缩流；修改任意一个字节都会导致 mismatch。
- 早期 `mage` 默认 SHA-1（`http://www.w3.org/2000/09/xmldsig#sha1`），.NET 4.5 之后可用 SHA-256，但算法由 `DigestMethod` 决定而非推断。
- `mage -Update <manifest>` 会按目录内实际文件重写 `<file>` 的 `size` 与 `hash`；`-AppManifest` 参数用于同时刷新应用清单引用。
- `size` 参与校验：只改文件不改 `size` 也可能被截断读取后判为 mismatch。
- 只删除 `<hash>` 节点不会跳过校验，`System.Deployment` 会当作清单损坏。
- 典型异常类型为 `System.Deployment.Application.InvalidDeploymentException`，错误码 `-2146233036` 一类会在事件日志出现。
- 重算脚本必须保留原 XML 命名空间，否则 `mage` 解析失败。
- `mage -Update` 只扫描清单同目录，文件在子目录时必须先 `cd` 进去或显式给 `-Path`。
- 手工改完先 `xmllint --noout` 检查良构，再交给 `mage -Verify`，否则两类错误会互相掩盖。

```python
# 重算应用清单中每个 <file> 的 size 与 base64(sha256)
import base64, hashlib, sys
import xml.etree.ElementTree as ET

path = sys.argv[1]
tree = ET.parse(path)
root = tree.getroot()
NS2 = "{urn:schemas-microsoft-com:asm.v2}"
DSIG = "{http://www.w3.org/2000/09/xmldsig#}"
for f in root.iter(NS2 + "file"):
    data = open(f.get("name"), "rb").read()
    f.set("size", str(len(data)))
    dv = next(f.iter(DSIG + "DigestValue"))
    dv.text = base64.b64encode(hashlib.sha256(data).digest()).decode()
tree.write(path, encoding="utf-8", xml_declaration=True)
```

### 安装缓存、`.appref-ms` 与离线取证

- `%LOCALAPPDATA%\Apps\2.0\` 是 ClickOnce 存储根，内部两层目录名是哈希/短名 token，不可按语义猜。
- 缓存中 `.cdf-ms` 是部署清单副本，`*.manifest` 是应用清单，其余为实际程序集与依赖。
- 开始菜单 `Programs\<name>.appref-ms` 是纯文本，含激活 URL、identity 与 `publicKeyToken`，是最快的溯源入口。
- `rundll32 dfshim.dll,CleanOnlineAppCache` 清空在线应用缓存，相当于卸载所有在线 ClickOnce 应用。
- `rundll32 dfshim.dll,ShOpenVerbApplication <path>` 可绕过快捷方式直接激活指定清单。
- 下载失败的残留通常在 `%TEMP%\Deployment\`，可从中恢复半个载荷或日志。
- 注册表 `HKCU\Software\Classes\Software\Microsoft\Windows\CurrentVersion\Deployment` 下保存配额与运行状态值。
- 卸载项在 `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<identity>`，可据此确认安装身份。
- 同一应用可并存多个版本，按 `<assemblyIdentity version>` 排序取目标版本，不要取目录名最新者。
- 取证顺序建议：`.appref-ms` → `Apps\2.0` → `Uninstall` 注册表 → 事件日志中的 .NET Runtime 错误。
- `.cdf-ms` 与部署清单内容基本一致，但它是缓存落盘后的副本，可用来比对运行时是否被二次改写。
- 缓存文件保留发布时的修改时间，时间戳明显晚于其余文件的，通常是后加的 dropper 或补丁。

### Mage 签名与 Authenticode 信任链

- `mage.exe` 随 .NET Framework SDK/VS 分发，典型路径 `C:\Program Files (x86)\Microsoft SDKs\Windows\v10.0A\bin\NETFX 4.8 Tools\mage.exe`。
- 清单操作：`mage -New Application`、`mage -New Deployment`、`mage -Update`、`mage -Sign`、`mage -Verify`、`mage -ClearApplicationCache`。
- `mage -Sign app.application -CertFile cert.pfx -Password pass` 生成 `<Signature>`；也可用 `signtool sign /fd sha256` 对 PE 签名。
- `publisherIdentity` 由签名证书 Subject 派生，证书与身份不一致会导致安装被拒绝。
- Authenticode 在带 RFC 3161 时间戳时，证书过期后仍可验证；无时间戳则可能直接失败。
- 强名称（`publicKeyToken`）与 Authenticode 是两套独立机制：前者进 `assemblyIdentity`，后者进 `<Signature>`。
- 未签名清单会被 `mage -Verify` 报 `The manifest is not signed.`，但运行与否取决于策略与信任提示。
- `mage -Verify` 退出码 0 表示结构+签名均通过；失败信息在 stderr，先修结构再谈签名。
- `signtool verify /pa /v setup.exe` 校验 PE 的 Authenticode；PowerShell 等价命令是 `Get-AuthenticodeSignature`。
- bootstrapper 的签名与内部清单签名互不替代，必须分别校验。
- `mage -Sign` 会把 `<Signature>` 插到清单末尾；手工拼接位置错误时 `mage` 会直接报解析异常。
- 证书链不受信时 `mage -Verify` 仍可能返回 0（只验结构），真正的信任判定发生在安装阶段的信任提示。

### 启动时序、更新与沙箱边界

- 激活链路：`.appref-ms` → `dfshim.dll` 读 URL → 下载 `.application` → 校验部署清单 → 下载应用清单 → 按 `<file>` 拉文件并校验哈希 → 建立激活上下文 → 启动入口 exe。
- 抓包会看到三类请求：`*.application`、`*.manifest`、`*.deploy`，顺序固定，可在本地 HTTP 服务上完整复现。
- `beforeApplicationStartup` 会阻塞启动直到更新完成；`background` 则在后台轮询，CTF 中常被用来做二次下载。
- `deploymentProvider` 是唯一外联点，把它改到 `127.0.0.1` 即可离线复现且不触发真实 C2。
- 失败时 `%TEMP%\Deployment` 留残片，事件日志留 `System.Deployment` 异常，两者结合可定位是哈希、签名还是网络问题。
- 未请求完全信任的应用运行在部分信任沙箱中，文件系统与注册表访问受限，读 flag 可能直接抛 `SecurityException`。
- .NET 4 下仍使用独立 `AppDomain` 与 `ActivationContext`，调试时需附加到子进程而非 bootstrapper。
- 更新模式下旧版本目录可能保留，若 flag 在旧版本里，检查 `Apps\2.0` 下的历史版本目录。
- 清单里 `<file>` 的路径是相对部署根，大小写不敏感但分隔符固定为正斜杠。
- `afterApplicationStartup` 的更新在工作线程执行，断点应下在 `ApplicationDeployment.CheckForUpdate` 而非 `Main`。
- 部分信任模式下 `ApplicationDeployment.CurrentDeployment` 仍可读，但 `DataDirectory` 写入会被重定向到隔离区。
- 断网重放时把 DNS 指向本机并复用原端口，可避免清单里的绝对 URL 触发证书/主机名校验差异。

### 静态还原：从清单到 flag

- `<file>` 列表就是完整载荷清单，逐个按后缀判断：`.dll`/`.exe` 用 dnSpy 或 ILSpy 打开。
- `app.config` 在 ClickOnce 中发布为 `<app>.exe.config.deploy`，去后缀后是标准 XML。
- `<entryPoint>` 指向的 exe 才是业务逻辑入口，不要只分析 setup 或 bootstrapper。
- 资源以 `<name>.resources` 存在，dnSpy 的 `Assembly.GetManifestResourceNames()` 可枚举，`strings` 也能命中明文。
- 若程序集被 ConfuserEx/.NET Reactor 处理，先脱壳再找校验函数，直接搜字符串通常只得到密文。
- C++/CLI 混合程序集中，native DLL 需单独用 IDA/Ghidra 分析，托管侧只看到 P/Invoke 桩。
- `monodis --manifest App.exe` 可快速列出程序集引用与模块，适合命令行环境。
- 找 flag 的最快路径：`grep -a -i 'flag{' App.dll`，未加密时常直接命中。
- 若字符串在运行时解密，需在解密函数返回处下断点再 dump 内存。
- 静态读清单还能发现第二跳 URL 或备用 C2，dropper 类题目常把真实载荷放在 `<dependentAssembly>` 之外。
- 批量还原用 `ilspycmd -o out App.exe` 导出工程，再 `grep -r` 检索校验逻辑，比逐个双击程序集快。
- `<entryPoint>` 指向 `Launcher.exe` 时以清单为准，业务逻辑可能在 launcher 或它加载的 DLL 中，别只盯主 exe。

## 攻击链与解题流程

五步有严格依赖：没有清单就无从定位载荷，没有载荷就无法静态还原，校验修复失败则必须转动态。每步的失败分支都指向下一步的替代入口。

### Step 1：定位清单与身份

**目的**：确认样本是 ClickOnce、拿到部署清单与应用清单，建立身份三元组。
**命令**：`file App.application; head -c 300 App.application; mage -Verify App.application; cat "$APPDATA/Microsoft/Windows/Start Menu/Programs/App.appref-ms"`
**失败分支**：若 `.application` 不存在，改跑 `strings -el setup.exe | grep -iE 'application|deploymentProvider'`，并从 `7z l setup.exe` 的资源里导出；仍无线索则按普通 .NET 安装器处理。

### Step 2：提取应用清单与载荷

**目的**：拿到 `<file>` 全量列表与真实入口，下载或从缓存复制所有载荷。
**命令**：`curl -O http://host/App.exe.manifest; curl -O http://host/App.exe.deploy && mv App.exe.deploy App.exe; find "$LOCALAPPDATA/Apps/2.0" -name '*.manifest'`
**失败分支**：服务器已下线时从 `%LOCALAPPDATA%\Apps\2.0` 与 `%TEMP%\Deployment` 找副本；仍缺文件则用 `7z`/`binwalk` 在 bootstrapper 里找内嵌归档。

### Step 3：修复或绕过校验

**目的**：让修改后的载荷能通过哈希与签名检查，或确认可以跳过执行直接静态分析。
**命令**：`mage -Update App.exe.manifest; mage -Sign App.application -CertFile self.pfx -Password pass; mage -Verify App.application`
**失败分支**：`mage` 版本不匹配导致解析失败时，用 Python 脚本直接改 `DigestValue`；若清单被强签名保护，删 `<Signature>` 与 `<publisherIdentity>` 后测试未签名路径；两条都失败则放弃运行，转 Step 4 静态分析。

### Step 4：静态还原业务逻辑

**目的**：在 dnSpy/ILSpy 中定位校验函数、解密函数与 flag 比较点。
**命令**：`monodis --manifest App.exe; grep -a -i 'flag' App.exe; dnSpy.exe App.exe`（GUI 中搜 `Main`、`Verify`、`Decrypt`）
**失败分支**：程序集被混淆时先用 de4dot 还原；若是 native 依赖，改 IDA 分析导出函数；字符串全密文则在 Step 5 动态 dump。

### Step 5：动态验证与 flag 提取

**目的**：在隔离环境跑通激活流程，确认静态结论并抓取运行时解密结果。
**命令**：`python -m http.server 8000`（目录内放改好的清单），再 `rundll32 dfshim.dll,ShOpenVerbApplication C:\tmp\App.application`，用 Procmon 过滤 `Apps\2.0` 写入。
**失败分支**：激活被签名策略挡住时改用 `App.exe` 直接启动（跳过 dfshim）；仍失败则在 dnSpy 中把入口设为启动项目调试；最后手段是内存 dump 后 `strings -el` 搜索。

## 常见变体与绕过

下列变体按「分发方式 → 校验强度 → 载荷形态」分组，判据都能在清单或缓存中直接观察到，不需要先跑样本。

- **在线激活型**：只有 `.appref-ms` 或 URL，没有本地清单；判据是 URL 直接返回 `application/x-ms-application` 或 XML。
- **bootstrapper 内嵌型**：`setup.exe` 把 `.application` 放进 PE 资源；判据是 `7z l` 的资源列表出现 `APPLICATION` 类型条目。
- **关闭 `.deploy` 映射**：发布时 `MapFileExtensions=false`，服务器上就是原始后缀；判据是清单 `codebase` 不带 `.deploy` 且能直接下载到 PE。
- **双重签名**：清单 Authenticode + 程序集强名称；判据是 `assemblyIdentity` 有 `publicKeyToken` 且清单含 `<Signature>`。
- **更新劫持型**：`deploymentProvider` 指向可写的 HTTP 目录；判据是清单里出现内网/明文 `http://` 地址且无 HSTS 约束。
- **清单嵌入 exe 资源且无独立文件**：判据是 `strings` 命中 `<assemblyIdentity` 但目录里没有 `.manifest`。
- **伪装成 ClickOnce 的 .NET 单文件**：有 `.application` 但 `main` 实际是自解压；判据是 exe 体积远大于清单 `size` 且 PE 含 `bundle` 特征。
- **SHA-1 旧清单**：`DigestMethod` 为 xmldsig#sha1；判据是 `mage -Update` 后摘要长度仍为 20 字节。
- **多语言附属程序集**：`en-US\App.resources.dll` 子目录；判据是清单 `<file>` 路径含文化名，flag 可能只在其中之一。
- **部分信任沙箱**：`<trustInfo>` 未请求完全信任；判据是运行时抛 `SecurityException` 且文件写入被拒。
- **清单版本降级**：服务端保留旧 `.application`；判据是 `deploymentProvider` 目录可枚举且旧清单 `version` 更低。
- **多语言资源分离**：`<assemblyIdentity language>` 与资源目录联动；判据是 `zh-Hans\App.resources.dll` 存在，且主程序缺资源时回退到中性资源。
- **双清单嵌套**：部署清单指向另一个部署清单；判据是 `<dependentAssembly>` 的 `codebase` 以 `.application` 结尾而不是 `.manifest`。

## 工具与脚本模板

先静态后动态：能只靠清单与程序集读出结论时，不要执行安装器。下列命令默认在样本所在目录运行。

- `mage.exe -Verify <manifest>`：校验清单结构与签名，退出码即结论；`-Update` 重算哈希。
- `signtool verify /pa /v setup.exe`：校验 PE Authenticode，`/pa` 走默认策略。
- `7z l setup.exe`：列 PE 资源与内嵌文件，用于找 bootstrapper 中的清单。
- `unzip -o App.application -d out`：部分清单是 OPC/ZIP 容器时可直接展开（普通 XML 会报错，属正常）。
- `strings -el <file>`：提取 UTF-16LE 字符串，.NET 清单与 URL 常以此编码存在。
- `dnSpy` / `ILSpy`：托管程序集反编译、资源枚举、运行时调试。
- `monodis --manifest`：命令行列出程序集清单与引用，适合无 GUI 环境。
- `pefile`（Python）：读 PE 资源、overlay、节表，脚本化提取内嵌清单。
- `Procmon`：过滤 `Apps\2.0`、`%TEMP%\Deployment`，观察激活过程的真实落盘。
- `Fiddler` / `mitmproxy`：抓 `.application`/`.manifest`/`.deploy` 三类请求，重放更新流程。
- `osslsigncode`：Linux 下签/验 PE，替代 signtool。
- `Get-AuthenticodeSignature`（PowerShell）：快速看签名状态与时间戳。
- `rundll32 dfshim.dll,CleanOnlineAppCache`：清缓存，保证复现从零开始。
- `xmllint --format`：格式化并校验清单 XML，手改后的良构问题一秒定位。
- `ilspycmd -p -o out App.exe`：命令行反编译为工程，便于全文检索与批量 grep。
- `de4dot`：去除 ConfuserEx/.NET Reactor 常见混淆，输出可再次用 dnSpy 打开。

```python
# 递归导出 .application 中的 codebase 与 hash 算法，生成下载清单
import sys, xml.etree.ElementTree as ET
A1 = "{urn:schemas-microsoft-com:asm.v1}"
A2 = "{urn:schemas-microsoft-com:asm.v2}"
root = ET.parse(sys.argv[1]).getroot()
for dep in root.iter(A1 + "dependentAssembly"):
    print("DEP", dep.get("codebase"), dep.get("size"))
for f in root.iter(A2 + "file"):
    dm = f.find(".//{http://www.w3.org/2000/09/xmldsig#}DigestMethod")
    print("FILE", f.get("name"), f.get("size"), dm.get("Algorithm") if dm is not None else "?")
```

依赖：Python 3.8+ 标准库即可；先在清单同目录执行，输出可直接喂给 `curl -O` 或 `wget -i`。

## 易错点与验证

下表按出现频率排序；每条都给出可观测现象，便于在复现时快速对号入座。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 对 `.deploy` 直接算哈希始终 mismatch | 摘要基于去后缀的原始文件 | 先 `mv` 去后缀再算 |
| 手改 XML 后 `mage` 解析失败 | 命名空间前缀或顺序被破坏 | 用原文件做文本替换，不重建树 |
| 改了 DLL 但报 size 不符 | `<file size>` 未同步 | 脚本同时更新 `size` 与 `hash` |
| 签名后仍报发布者不一致 | `publisherIdentity` 未随证书更新 | 用 `mage -Sign` 重新生成而非手写 |
| `mage -Verify` 一直非 0 | 用了不匹配的 .NET Framework 版本工具 | 换 `NETFX 4.8 Tools` 下的 mage |
| 缓存目录里找不到 exe | 只装了部分信任/在线模式 | 查 `%TEMP%\Deployment` 与事件日志 |
| 启动无反应也无报错 | 被 UAC 或信任提示拦截 | 用管理员运行并看事件日志 |
| `.appref-ms` 打开提示找不到应用 | 缓存被清理但快捷方式残留 | 重新下载清单激活，或删除快捷方式 |

- 验证：`mage -Verify` 退出码为 0，且 stderr 无 `hash`/`signature` 关键字，才算清单修复完成。
- 验证：重算后 `base64(sha256(file))` 与清单 `<DigestValue>` 逐字节相等，才算哈希正确。
- 验证：`find %LOCALAPPDATA%\Apps\2.0 -name '*.cdf-ms'` 能列出目标应用，才算安装确实发生。
- 验证：断网后仍能从本地 HTTP 源激活成功，才算 `deploymentProvider` 改写生效。
- 验证：dnSpy 能加载入口程序集并显示 `<Module>`，才算载荷完整而非被截断。
- 验证：`cat` 出的 `.appref-ms` 中 identity 与清单 `assemblyIdentity` 完全一致，才算拿对了部署身份。

## 进阶方向

- 研究 `System.Deployment` 的版本回滚：构造旧版本清单让客户端降级，观察 `Apps\2.0` 多版本目录的取舍规则。
- 对比 `MapFileExtensions` 开/关两种发布，验证服务端请求序列与缓存文件名的差异，形成可复现实验。
- 分析 `.appref-ms` 的签名与 URL 校验，测试把激活 URL 指向局域网 HTTP 服务时的信任提示行为。
- 用 ETW/Procmon 跟踪 `dfshim.dll` 的注册表访问，定位配额与信任状态的具体键值。
- 在 .NET 4.8 与 4.0 两个运行时下重跑同一清单，比较 `targetFrameworkVersion` 缺失时的回退行为。
- 研究 ClickOnce 与 MSIX 的包身份差异，验证同一 payload 在两种分发下的哈希/签名校验路径。
- 对 dropper 型样本做静态清单图分析，把 `<dependentAssembly>` 与 `<file>` 关系画成下载 DAG，寻找隐藏的第三跳。

## 参考来源

- Microsoft Learn：ClickOnce security and deployment — https://learn.microsoft.com/en-us/visualstudio/deployment/clickonce-security-and-deployment （访问于 2026-12-13）
- Microsoft Learn：ClickOnce deployment manifest — https://learn.microsoft.com/en-us/visualstudio/deployment/clickonce-deployment-manifest （访问于 2026-12-13）
- Microsoft Learn：ClickOnce application manifest — https://learn.microsoft.com/en-us/visualstudio/deployment/clickonce-application-manifest （访问于 2026-12-13）
- Microsoft Learn：Mage.exe（Manifest Generation and Editing Tool） — https://learn.microsoft.com/en-us/dotnet/framework/tools/mage-exe-manifest-generation-and-editing-tool （访问于 2026-12-13）
- Microsoft Learn：Strong-named assemblies — https://learn.microsoft.com/en-us/dotnet/standard/assembly/strong-named （访问于 2026-12-13）
- Microsoft Sysinternals：Sigcheck — https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck （访问于 2026-12-13）
- IETF RFC 3161：Time-Stamp Protocol (TSP) — https://www.rfc-editor.org/rfc/rfc3161 （访问于 2026-12-13）
- ILSpy 仓库 — https://github.com/icsharpcode/ILSpy （访问于 2026-12-13）
- Microsoft Learn：Windows Installer 文档 — https://learn.microsoft.com/en-us/windows/win32/msi/ （访问于 2026-12-13）
