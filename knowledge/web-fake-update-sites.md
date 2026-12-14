---
title: CTF Web - 假更新站与仿冒软件供应链
categories: ["web"]
topics:
  - 假更新站
  - 仿冒软件供应链
  - Authenticode 签名对账
  - 域名与证书画像
  - 安装包投递链
signals:
  - 页面出现「Chrome 需要更新」「驱动过期」文案，但域名与官方更新域名不一致
  - 下载按钮指向 .msi/.iso/.zip/.lnk，且响应头 Content-Disposition 为 attachment
  - 安装包 Authenticode 签名为空、证书主体与产品厂商不符或签名后被追加数据
  - 更新器回连域名不是 update.googleapis.com、*.windowsupdate.com 等官方域
  - 站点域名注册时间短于 90 天并使用免费 DV 证书，证书 SAN 覆盖多个不相关品牌
  - 页面 JS 依据 UA/Referer/时区决定是否展示下载逻辑，直接访问却返回正常内容
  - 同一 C 段托管大量「品牌名+update/setup/download」子域
load_when: 遇到仿冒 Chrome、驱动、输入法或办公插件更新页，需要判断下载链、安装包签名与厂商归属是否自洽，或要把页面、证书、文件三层证据串成时间线时加载。
---

# CTF Web - 假更新站与仿冒软件供应链
> **适用版本**：与站点语言/框架无关；覆盖 2024–2026 主流浏览器（Chrome/Edge/Firefox）与 Windows 10/11 安装包生态。
> **最后更新**：2026-12-14
> **覆盖**：假更新页三种形态、域名与证书画像、MSI/ISO/ZIP/LNK 下载链、Authenticode 与更新器域名对账、取证与检测点。
> **参考**：SocGholish/ClearFake 公开分析、MITRE ATT&CK T1036/T1189、Sysinternals Sigcheck 文档。
> **边界**：与 `knowledge/misc-windows-container-delivery.md` 的分工：该文讲 ISO/IMG/VHD 容器如何装载与执行，本文讲仿冒更新站如何把用户骗到下载页，以及安装包签名、更新器域名与厂商归属的对账方法。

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

1. **文案与域名不一致**：页面标题写「Chrome 已过期，请更新」，但 Host 是 `chrome-update[.]xyz`、`google-chrome[.]top` 一类拼装域 → 指向仿冒更新站；官方 Chrome 由浏览器自带更新器完成，正常不会让你下载 MSI。
2. **下载响应头可疑**：`Content-Type: application/octet-stream`、`Content-Disposition: attachment; filename=ChromeSetup.msi`，而文件体积与官方安装器相差数倍 → 指向非官方分发链。
3. **证书画像年轻**：`openssl s_client -connect <host>:443 -servername <host>` 显示 DV 证书、issuer 为 Let's Encrypt/ZeroSSL、Not Before 距访问日不足 90 天 → 指向一次性投放域名。
4. **签名缺失或错位**：`sigcheck -a` 输出 `Signed: no`，或 signer 主体与产品厂商明显不符 → 指向仿冒安装包。
5. **签名后追加数据**：`7z l sample.bin` 显示 PE 末尾存在额外 overlay，且 `sigcheck` 仍报有效签名 → 指向「借用合法签名 + 追加载荷」的二次打包。
6. **更新器域名漂移**：安装后进程访问的更新地址不是 `update.googleapis.com`、`*.windowsupdate.com`、`aus5.mozilla.org` 等官方域 → 指向更新链被劫持。
7. **条件渲染（cloaking）**：同一 URL 不带 Referer 返回正常业务页，带搜索引擎 Referer 或特定 UA 时返回下载页 → 指向按访客分流的假更新投放。
8. **域名批量特征**：RDAP 显示注册日期新、注册商廉价、隐私保护，且解析 IP 与多个「品牌+update」域同段 → 指向批量化投放基础设施。
9. **容器型投递**：下载物是 `.iso`/`.img`，挂载后只有一个 `.lnk` 或 `setup.exe`，且镜像本身无签名 → 指向用容器绕过 Mark-of-the-Web 的投递。
10. **时间线自相矛盾**：证书 Not Before 早于域名注册日，或 PE 编译时间晚于签名时间戳 → 指向拼装/伪造证据链。

残留证据/检测点：Web 侧看访问日志中的 `Referer`、`User-Agent`、下载路径与响应字节数；终端侧看浏览器下载目录的 `Zone.Identifier` 备用数据流与文件创建时间；网络侧看 TLS SNI 与证书序列号。

## 核心知识点

### 三种页面形态与成本差异

- **静态仿冒站**：整站复制官方下载页，只改品牌与下载链接。部署最快、生命周期最短，常见于一次性域名。残留证据/检测点：页面静态资源引用官方 CDN 但下载链接指向第三方域，`Last-Modified` 与域名注册时间接近。
- **被黑合法站注入**：在 WordPress/织梦等站点植入一段外链 JS，按 UA、Referer、地理与时区决定是否弹出更新层（SocGholish/ClearFake 系）。域名与证书完全合法，邮件网关和 URL 信誉都难以拦截。残留证据/检测点：页面源码尾部多出 `<script src="https://...">`、`wp_options` 中被写入混淆选项、服务器上出现近期修改的 `wp-includes/*.js`。
- **广告落地页**：通过搜索广告或恶意广告把流量导向中间页，页面可同时承载正常业务与更新弹层。残留证据/检测点：落地页带 `gclid`/`utm_*` 参数、Referer 为搜索引擎、同一域名在不同 GEO 下内容不同。

三种形态的共同点是「页面只是诱饵」，真正需要取证的是下载链和安装包本体；只截页面截图无法证明供应链归属。

### 下载链与文件格式选择

| 格式 | 优势 | 主要障碍 | 取证要点 |
| --- | --- | --- | --- |
| `.msi` | Windows Installer 原生执行、可挂 CustomAction | 未签名时 SmartScreen 强提示 | `ProductCode`/`UpgradeCode`、CustomAction 表、`Binary` 表内嵌 DLL |
| `.iso`/`.img` | 挂载后文件可能不带 MOTW（旧版本） | 新版 Windows 对挂载镜像内文件也打标记 | 镜像内文件清单、`setup.exe` 签名、镜像生成工具痕迹 |
| `.zip` + `.lnk` | 压缩包易过邮件网关，LNK 双击即执行 | 解压后仍受 MOTW 约束 | LNK 的 `TargetIDList`、`CommandLineArguments`、图标来源 |
| `.msix`/`.appx` | 安装体验正规 | 必须可信签名，否则无法安装 | 包签名证书链、`AppxManifest.xml` 能力声明 |
| `.exe`（自解压） | 兼容性最好 | 静态特征最明显 | 自解压 stub、内嵌 cab、释放路径 |

选择逻辑通常是「先过网关，再过用户点击，最后过系统默认策略」。`.iso` 在 2022–2023 年被大量使用，正是因为挂载后的文件一度不继承 MOTW；Windows 11 22H2 之后该缝隙收窄，具体以版本窗口为准。

### 签名与信任链对账

Authenticode 验证四件事：文件摘要是否匹配、证书链是否到受信根、证书是否在有效期内、是否带可信时间戳。攻击者常用三种伪装：

1. **完全无签名**：最容易被 `Get-AuthenticodeSignature` 判为 `NotSigned`。
2. **借用/窃取证书**：签名有效但证书主体是无关公司，或证书已被吊销。必须查 CRL/OCSP，并核对 signer 与产品厂商是否一致。
3. **签名后追加数据**：PE 的签名只覆盖到证书表之前的内容，overlay 可以追加；`sigcheck -a` 会显示额外数据。

驱动类还有一层：Windows x64 默认强制驱动签名，未通过 WHQL/Attestation 的驱动在启用安全启动时无法加载，因此「假驱动更新」多数会退回用户态服务或 DLL 侧加载。这是判断「假驱动页是否真能落地」的关键前提。

### 更新器语义伪装

正规更新器通常具备：固定官方域名、证书固定或公钥固定、版本清单签名（如 Omaha 协议的签名校验）、独立于主程序的更新服务。仿冒更新器往往：

- 把更新地址写死在资源段或配置文件，域名与厂商无关；
- 用计划任务或 `Run` 键做持久化，任务名模仿 `GoogleUpdateTaskMachine`；
- 更新包下载后不校验签名，直接 `CreateProcess`。

残留证据/检测点：`schtasks /query /fo LIST /v` 中的任务作者与命令行、注册表 `Run` 键的发布者字段、进程树中「更新器 → 子进程」的一次性关系。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 静态仿冒下载页 | 长期存在 | 域名未被封、用户直接访问 | 可用（单域生命周期常小于 72 小时） |
| 被黑站 JS 注入（SocGholish 系） | 2017 起 | 站点可写、按 UA/Referer 分流 | 可用（2025 年仍居恶意软件家族前列） |
| ClearFake 式假更新层 | 2023 起 | 入侵 WordPress、注入外链 JS | 可用（2025 年报告覆盖约 7.4 万站点） |
| 未签名 MSI 直投 | Windows 7 时代 | 用户忽略 SmartScreen | 条件可用（未知发布者强提示） |
| ISO/IMG 容器绕过 MOTW | Windows 10 1803+ | 挂载后直接运行其中文件 | 条件可用（Win11 22H2 起收窄，以版本窗口为准） |
| 窃取证书签恶意包 | 长期 | 证书未吊销、时间戳有效 | 条件可用（吊销与信誉拦截生效快） |
| 无签名内核驱动加载 | Windows Vista x64 起 | 关闭驱动签名强制/测试模式 | 已失效（默认强制签名 + 安全启动） |
| 仿冒 `update.googleapis.com` 域名 | — | 依赖用户不看地址栏 | 已失效（HSTS preload + 证书透明） |

### 三层证据：页面、证书、文件

单层证据都可伪造，三层交叉才可靠：

- **页面层**：HTML 哈希、外链 JS 哈希、cloaking 对照（不同 UA/Referer 的响应差异）。
- **证书层**：叶子证书指纹、SAN、签发者、Not Before/Not After、CT 日志条目。
- **文件层**：SHA-256、PE 编译时间戳、签名者、overlay 大小、内嵌 URL/域名。

残留证据/检测点：三层时间必须能互相解释——证书签发应早于投放、域名注册应早于证书、PE 编译应早于签名。任一倒置都说明证据被拼装。

## 攻击链与解题流程

### Step 1 页面快照与域名画像

**目的**：确认页面是否按访客分流，并在同一时刻固定页面、证书、DNS 三份证据。

**命令**：

```bash
curl -sS -D headers_direct.txt -o page_direct.html "http://<host>/"
curl -sS -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0" \
     -e "https://www.google.com/" -o page_ref.html "http://<host>/"
sha256sum page_direct.html page_ref.html
openssl s_client -connect <host>:443 -servername <host> </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256
```

**失败分支**：两次响应一致，说明分流依据不是 UA/Referer，可能按 IP、时区或 Cookie；改用不同出口 IP 或带 `Accept-Language` 重试，仍一致则转入 JS 源码分析，不要反复重放同一请求。

### Step 2 下载链跟踪与样本落地

**目的**：拿到真实下载地址、跳转链与文件哈希，区分「页面域名」与「文件托管域名」。

**命令**：

```bash
curl -sSIL "http://<host>/download/ChromeSetup.msi" | tee redirect_chain.txt
curl -sS -o sample.bin "http://<host>/download/ChromeSetup.msi"
file sample.bin && sha256sum sample.bin && stat -c '%s bytes' sample.bin
```

**失败分支**：返回 403 或跳转到空白页，通常是缺少 Referer/Cookie 或已按 IP 限流；用浏览器开发者工具导出 HAR，从 `Network` 面板取最后一次 200 响应的真实 URL，而不是继续猜路径。

### Step 3 安装包静态检查

**目的**：在不执行样本的前提下判断文件类型、签名状态与打包结构。

**命令**：

```bash
sigcheck -a -h -q sample.bin
osslsigncode verify -in sample.bin
7z l sample.bin | head -40
```

Windows 环境可用等价命令：

```powershell
Get-AuthenticodeSignature .\sample.bin | Format-List Status,StatusMessage,SignerCertificate,TimeStamperCertificate
Get-FileHash .\sample.bin -Algorithm SHA256
```

**失败分支**：`sigcheck`/`osslsigncode` 不可用或输出 `no signature` 时，不要直接判定「无签名即恶意」；先确认文件是否被截断（`file` 应显示 `PE32` 且大小合理），再换 `pefile` 读取证书表偏移。

### Step 4 更新器域名与内嵌资源对账

**目的**：找出安装包运行时真正回连的更新地址，与厂商官方域比对。

**命令**：

```bash
strings -n 8 sample.bin | grep -Eio 'https?://[a-z0-9./?=_%:-]+' | sort -u | head -50
strings -n 8 sample.bin | grep -Ei 'update|upgrade|setup|\.dll|\.exe' | head -50
```

**失败分支**：加壳或字符串加密时 `strings` 几乎没有可读结果；此时不要在现场硬脱壳，改用隔离沙箱抓 DNS/HTTP，或对内存 dump 做字符串提取，并在报告中标注「静态不可得，动态待验证」。

### Step 5 证据固化与结论输出

**目的**：把页面、证书、文件三层证据固化为可复核的清单，并给出「仿冒/合法」的判定依据。

**命令**：

```bash
sha256sum page_direct.html page_ref.html sample.bin > evidence.sha256
stat -c '%n | %s | %y' page_direct.html page_ref.html sample.bin > evidence.stat
openssl x509 -in leaf.pem -noout -fingerprint -sha256 >> evidence.stat
```

**失败分支**：文件 mtime 明显被 `touch` 改过时，不要用 mtime 排序；改用 PE `TimeDateStamp`、证书时间戳与 CT 日志时间三者的最早值作为时间锚点，并在结论里注明「mtime 不可信」。

残留证据/检测点：`evidence.sha256` 中页面与样本哈希必须同批采集；下载目录的 `Zone.Identifier` 内容（`ZoneId=3`）能证明文件来自 Internet；DNS 缓存与 TLS 证书序列号能定位同一基础设施上的其他仿冒域。

## 常见变体与绕过

1. **静态整站仿冒**：复制官方页面与文案，只替换下载链接。差异点在资源引用仍指向官方 CDN，下载域却是第三方；取证时对比页面内 `href` 与 `src` 的域名分布即可。
2. **被黑站注入（SocGholish 系）**：不托管下载页，只在合法站注入 JS，由 JS 动态拉取载荷。域名信誉极高，检测重点是页面尾部新增的外链脚本与 `wp_options` 异常。
3. **ClearFake 式假更新层**：在 WordPress 站点注入混淆 JS，弹出「浏览器需更新」覆盖层，点击后跳转。页面主体仍是正常业务，适合用「同 URL 多 UA 对照」识别。
4. **假驱动更新**：页面声称「显卡驱动过期」，下载物是带签名的安装器壳。由于内核驱动签名强制，实际落地多在用户态服务或 DLL 侧加载；判断时要看是否真的加载了驱动。
5. **假输入法/办公插件**：面向中文用户，安装包常带正常输入法组件作掩护，附带计划任务。差异点是安装目录同时存在合法组件与陌生服务。
6. **ISO/IMG 容器投递**：把 LNK 或 EXE 放进镜像，利用挂载路径执行。变体包括 `setup.exe` 同目录放 `autorun.inf`；新版 Windows 会继承 MOTW，需以版本窗口为准。
7. **ZIP + LNK**：压缩包内只放一个同名 LNK，参数指向 `powershell -w hidden`。LNK 的 `CommandLineArguments` 是最直接的取证字段。
8. **广告落地页（malvertising）**：搜索广告买品牌词，落地页先展示正常内容，再按 Referer 弹更新层。差异点是 URL 带广告参数、页面加载第三方统计脚本。
9. **同形字/子域仿冒**：用 `rn` 代替 `m`、用 `-` 拼接品牌词，证书 SAN 覆盖多品牌。判断靠证书 SAN 与域名编辑距离，而不是页面文案。
10. **更新器白利用**：借用正规更新器的命令行参数下载任意包（如某些厂商更新器支持 `--url`）。差异点是父进程是合法签名程序、子进程却是陌生二进制。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/输出 |
| --- | --- | --- |
| `curl` | 抓页面、跟踪跳转、比对 UA/Referer 分流 | `-D` 存响应头，`-L` 跟随跳转，`-A`/`-e` 模拟访客 |
| `openssl s_client` | 取叶子证书与链 | `-servername` 必须显式指定，避免拿到默认 vhost |
| `whois`/RDAP | 域名注册时间与注册商 | 优先用 RDAP JSON，字段可比对 |
| `dig` | A/NS/MX/TXT 与历史解析 | `+short` 便于脚本化 |
| `sigcheck` | Authenticode 与证书链 | `-a -h -q` 输出详细签名信息 |
| `osslsigncode` | 跨平台验签 | `verify -in` 可读 PE/CAB/MSI |
| `7z` | 查看安装包内部结构 | `l` 列表、`x` 解包（在隔离目录） |
| `strings` | 提取 URL/域名/路径 | `-n 8` 过滤短噪声 |
| `Get-AuthenticodeSignature` | Windows 原生验签 | 关注 `Status` 与 `SignerCertificate.Subject` |
| `Playwright` | 复现 cloaking、导出 HAR | 固定 UA/时区/语言做对照组 |
| `pefile` | 解析 PE 证书表与 overlay | `OPTIONAL_HEADER.DATA_DIRECTORY[4]` |
| `YARA` | 批量匹配家族特征 | 规则只做检测，不执行样本 |

只读巡检脚本（不执行样本，仅读取文件字节并输出哈希、魔数、证书表偏移与内嵌 URL）：

```python
#!/usr/bin/env python3
# 用法: python triage_update_artifact.py sample.bin
# 只读：不加载、不执行样本，仅解析文件头与可打印字符串
import hashlib
import re
import struct
import sys
from pathlib import Path

MAGIC = {
    b"MZ": "PE/EXE",
    b"PK\x03\x04": "ZIP/MSIX",
    b"7z\xbc\xaf\x27\x1c": "7Z",
    b"Rar!\x1a\x07": "RAR",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_magic(head: bytes) -> str:
    for magic, name in MAGIC.items():
        if head.startswith(magic):
            return name
    return "unknown"


def pe_cert_offset(data: bytes) -> int:
    """返回 PE 安全目录（证书表）的文件偏移，非 PE 返回 -1。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return -1
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return -1
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dd = opt + (0x70 if magic == 0x10B else 0x80)  # PE32 / PE32+
    rva, size = struct.unpack_from("<II", data, dd + 4 * 8)
    return rva if size else -1


def main() -> int:
    if len(sys.argv) != 2:
        print("用法: python triage_update_artifact.py <file>")
        return 2
    path = Path(sys.argv[1])
    data = path.read_bytes()
    print(f"file      : {path}")
    print(f"size      : {len(data)} bytes")
    print(f"sha256    : {sha256(path)}")
    print(f"magic     : {detect_magic(data[:16])}")
    print(f"cert_off  : {pe_cert_offset(data)}")
    urls = sorted(set(re.findall(rb"https?://[\w./?=_%:&+-]{6,120}", data)))
    print(f"url_count : {len(urls)}")
    for u in urls[:20]:
        print("  " + u.decode("utf-8", "replace"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

只读脚本的价值在于「先固定事实再下判断」：哈希、魔数、证书表偏移都是可复核的客观字段，避免把页面文案当作结论。

残留证据/检测点：脚本输出的 `cert_off > 0` 说明存在签名表；若 `7z l` 显示 overlay 大于签名表长度，则存在签名后追加数据的可能；把脚本输出与 `sigcheck` 输出一起归档，可避免「只看签名结论、不看文件结构」。

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 看到「无签名」就断定恶意 | 大量正常内部工具也无签名 | 结合下载链、域名年龄、更新器域名三项交叉判断 |
| 只看页面截图 | 页面可按 UA/Referer 分流，截图只代表一个视图 | 用两组 UA/Referer 做对照，比较响应哈希 |
| 把 DV 证书当恶意证据 | 大量正常小站也用免费 DV | DV 只作为「域名年轻」的辅助信号，不单独定性 |
| 认为签名有效即安全 | 证书可能被盗用、签名后可追加数据 | 核对 signer 主体与厂商、检查 overlay、查 CRL/OCSP |
| 用 mtime 排时间线 | mtime 可被 `touch` 任意修改 | 改用 PE TimeDateStamp、证书时间、CT 日志时间 |
| 直接双击样本验证 | 可能在分析机上执行恶意代码 | 全程静态检查，动态分析放隔离沙箱并抓网络 |
| 把 `.iso` 一律当绕过 MOTW | 新版 Windows 已收窄该行为 | 在目标版本上实测 `Get-Item -Stream Zone.Identifier` |
| 忽略下载域名与页面域名不同 | 页面可能只是跳板，文件在另一套基础设施 | 记录完整跳转链与最终 URL 的证书 |

## 进阶方向

1. **证书透明日志溯源**：用 CT 日志按证书指纹反查同一批域名，能把单站事件扩展成投放集群。
2. **页面 JS 的静态去混淆**：对 ClearFake/SocGholish 注入脚本做 AST 还原，提取域名生成算法与分流条件。
3. **安装包差分**：把仿冒 MSI 与官方 MSI 做表级差分（CustomAction、Binary、Shortcut），定位恶意注入点。
4. **更新器协议逆向**：分析 Omaha 等更新协议的签名校验字段，判断仿冒更新器能否通过正规更新链。
5. **时间线交叉验证**：把 DNS、CT、证书、PE 时间戳、文件系统时间统一到 UTC，构造可复核的投放时间线。

## 参考来源

1. [MITRE ATT&CK T1036 Masquerading](https://attack.mitre.org/techniques/T1036/)（访问于 2026-12-14）
2. [MITRE ATT&CK T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/)（访问于 2026-12-14）
3. [MITRE ATT&CK T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/)（访问于 2026-12-14）
4. [Red Canary Threat Detection Report SocGholish](https://redcanary.com/threat-detection-report/threats/socgholish)（访问于 2026-12-14）
5. [Silent Push Unmasking SocGholish](https://silentpush.com/blog/socgholish)（访问于 2026-12-14）
6. [GoDaddy Annual Cybersecurity Report](https://godaddy.com/resources/news/godaddy-annual-cybersecurity-report)（访问于 2026-12-14）
7. [CloudSEK ClearFake 分析](https://cloudsek.com/knowledge-base/clearfake)（访问于 2026-12-14）
8. [Microsoft Sysinternals Sigcheck](https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck)（访问于 2026-12-14）
9. [RFC 5280 PKIX Certificate Profile](https://www.rfc-editor.org/rfc/rfc5280)（访问于 2026-12-14）
