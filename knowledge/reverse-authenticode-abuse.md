---
title: "CTF Reverse - Authenticode 签名滥用与窃取"
categories: ["reverse"]
topics:
  - "Authenticode PKCS#7 结构"
  - "SpcIndirectDataContent 摘要覆盖"
  - "签名窃取与证书表追加"
  - "目录签名与嵌入签名差异"
  - "时间戳、吊销与过期链"
  - "EV 证书与 SmartScreen 信誉"
signals:
  - "sigcheck -a 显示 Verified: Signed 但证书 CN 与版本资源 CompanyName 不符"
  - "signtool verify /pa 返回 0x80096010（TRUST_E_BAD_DIGEST）"
  - "Get-AuthenticodeSignature 返回 Status: NotSigned 而 SECURITY 目录非空"
  - "Security 目录 dwLength 与证书表实际可用长度不一致"
  - "签名时间戳晚于当前时间或早于证书 NotBefore"
  - "signtool verify /kp 报目录签名成员哈希不匹配"
  - "osslsigncode verify 失败但资源管理器属性页仍显示数字签名"
  - "文件带 Zone.Identifier 且签名为有效 EV 证书但仍弹 SmartScreen"
load_when: "需要在没有私钥的情况下借既有签名提升信任，或判断加壳、补丁、追加数据后签名是否仍然可验证时加载"
---
# CTF Reverse - Authenticode 签名滥用与窃取

> **适用版本**：Windows 10 22H2 / Windows 11 23H2–24H2 的 WinVerifyTrust 策略；signtool 10.0.22621 与 osslsigncode 2.7；对照 SHA-256 摘要（SHA-1 仅存于旧产物）
> **最后更新**：2026-12-13
> **覆盖**：WIN_CERTIFICATE / PKCS#7 SignedData / 摘要覆盖范围 / 签名窃取边界 / 目录签名 / 时间戳与吊销 / EV 与 MOTW；PE 头结构见 pe-header 篇
> **参考**：Microsoft Authenticode 与 SignTool 文档、WinVerifyTrust API、RFC 3161、osslsigncode 2.7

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

签名问题的第一步不是“有没有签名”，而是“哪一层在验”：嵌入签名看文件摘要，目录签名看 CTL 成员哈希，驱动加载看 CI 的内核策略。三层的输入不同，能做的事也完全不同。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `sigcheck -a` 的 `Verified` 为 `Signed` 且 `Signing date` 早于版本资源日期 | 时间线错位，常见于签名窃取后的拼装 | 用 `signtool verify /pa /v` 看是摘要失败还是链失败 |
| `signtool verify /pa` 返回 `0x80096010` | 文件内容与签名摘要不一致 | 说明改过哈希覆盖区；对 `--append-after-cert` 做一次对照实验 |
| 返回 `0x800B0100` | 完全没有可用签名（目录为空或 `dwLength` 为 0） | 检查数据目录第 4 项是否为 0，再看是否靠 `.cat` 覆盖 |
| 返回 `0x800B0101` | 证书过期且无有效时间戳 | 读 `1.3.6.1.4.1.311.3.3.1` 计数签名是否存在、TSA 时间是否落在有效期内 |
| 返回 `0x800B0109` | 根证书不在目标机信任库 | 自签/私有 CA 的典型结果，不代表摘要错误 |
| 返回 `0x800B010C` | 证书被吊销 | 检查 CRL/OCSP 可达性与缓存，离线环境可能返回 `0x800B010E` 而非吊销 |
| `Security` 目录项的 `dwLength` 小于文件尾到证书表起点的距离 | 证书表之后被追加了数据 | 追加段不进摘要，验证仍可能成功，但大小不一致是可疑点 |
| `signtool verify /kp /c x.cat x.sys` 失败而 `/pa` 成功 | 目录签名与嵌入签名结论相反 | 内核加载走 CI + catalog 路径，必须以 `/kp` 为准 |
| 证书 Subject 为知名厂商但 PE 版本资源 `CompanyName` 为空或是拼写近似 | 资源与签名主体不匹配 | Sysmon EID 1 的 `Company` 与 `Signature` 字段并排比对 |
| 文件属性页显示“数字签名正常”但 `osslsigncode` 失败 | 校验器实现差异（部分只检查证书链） | 以 WinVerifyTrust 与 `signtool /pa` 为准，属性页不作为证据 |

判定顺序：**先分嵌入签名与目录签名 → 再看摘要是否匹配 → 再看链/时间/吊销 → 最后看资源与签名主体的一致性**。CTF 里常见的题面是“给了你一个签过名的宿主和一个需要加载的载荷”，此时真正要判断的是“宿主哪部分代码不参与哈希”，而不是“怎么伪造签名”。

## 核心知识点

### 1. 容器结构：WIN_CERTIFICATE 与 PKCS#7 SignedData

嵌入签名挂在数据目录第 4 项（index 4，Security）。此处 `VirtualAddress` 是**文件偏移**而不是 RVA，指向一个 `WIN_CERTIFICATE`：`dwLength`(4)、`wRevision`(2，0x0200)、`wCertificateType`(2，0x0002 表示 PKCS_SIGNED_DATA)，随后是 `dwLength-8` 字节的 PKCS#7 blob，整体按 8 字节对齐。

PKCS#7 是 `SignedData`：`version`、`digestAlgorithms`、`contentInfo`（内容类型 OID `1.3.6.1.4.1.311.2.1.4`，即 SPC_INDIRECT_DATA）、`certificates`、`signerInfos`。内层 `SpcIndirectDataContent` 只有两块：`SpcAttributeTypeAndOptionalValue`（类型 OID `1.3.6.1.4.1.311.2.1.15`，即 SPC_PE_IMAGE_DATA，值里可带 PE 标志位）与 `DigestInfo`（摘要算法 OID + 摘要值）。

摘要算法 OID 对照：SHA-1 `1.3.14.3.2.26`，SHA-256 `2.16.840.1.101.3.4.2.1`。Win10 1607 之后的新签名基本要求 SHA-256；只写 SHA-1 的签名在 Win11 24H2 上仍可验证但会触发 `signtool` 的算法告警，且不符合微软 2022 年后的驱动签名要求。

| 结构 | 位置 / OID | 说明 |
| --- | --- | --- |
| `WIN_CERTIFICATE.dwLength` | 证书表首 4 字节 | 含 8 字节头的整条长度，按 8 字节对齐 |
| `wRevision` / `wCertificateType` | +4 / +6 | 固定 0x0200 / 0x0002（PKCS_SIGNED_DATA） |
| SPC_INDIRECT_DATA | `1.3.6.1.4.1.311.2.1.4` | SignedData 的内容类型，摘要在其中 |
| SPC_PE_IMAGE_DATA | `1.3.6.1.4.1.311.2.1.15` | 属性类型，值里带 PE 标志位 |
| SPC_SP_OPUS_INFO | `1.3.6.1.4.1.311.2.1.12` | 程序名/链接，窃取签名时残留源程序名 |
| SHA-256 / SHA-1 | `2.16.840.1.101.3.4.2.1` / `1.3.14.3.2.26` | 摘要算法标识 |

`SpcSpOpusInfo`（OID `1.3.6.1.4.1.311.2.1.12`）是可选的“程序名/更多信息”字段，取证价值高：它由签名者填写，通常与 ProductName 一致，而窃取签名时这一字段仍保留源程序的名字，与目标 PE 的资源直接矛盾。

### 2. 摘要覆盖范围与“签名后追加”的可行性

Authenticode 摘要排除三段且仅排除这三段：可选头内 `CheckSum` 字段（偏移 0x40，4 字节）、数据目录第 4 项条目本身（8 字节）、证书表及其之后的全部字节。注意第三段是**从证书表起点到文件尾**，不是“只排除证书表”。

推论一：改 `CheckSum` 不影响验证，签名后重算校验和是合法的。
推论二：在证书表之后追加任意数据，摘要不变，`signtool verify /pa` 仍返回成功——但 `WIN_CERTIFICATE.dwLength` 与文件实际尾部不再对应，微软文档没有为这种布局背书，部分 EDR 的文件信誉模块与自实现的哈希比对会因此告警。
推论三：任何落在证书表之前的修改（加节、改入口、改资源、改节名、改导入）都会改变摘要，签名必然失效。

所以“加壳后签名还能否验证”的答案是唯一的：**先签名后加壳必然失效**；要么壳在签名之前完成（即对壳产物签名，需要私钥），要么走“签名外壳”路线——保留被签名的宿主字节不动，把载荷放到不参与哈希的位置，由宿主自己加载。后者不是伪造签名，而是利用签名主体的既有代码，检测侧看的是“签名有效但行为异常”。

### 3. 签名窃取（sigthief 类）的真实边界

常规做法：从源文件读出证书表，追加到目标文件尾部（或覆盖目标已有的空证书表），再把目标 Security 目录的偏移/大小改成新位置。结构上完全合法，`pefile` 能解析，资源管理器甚至能显示签名者名称。

失效点在于 `DigestInfo` 是**源文件**内容的摘要。WinVerifyTrust 会对目标文件按第 2 节的规则重算摘要并比对，结果恒为 `TRUST_E_BAD_DIGEST`（0x80096010）。因此“窃取”只在这三类检查器前有效：只判断 Security 目录是否非空的自研校验；只解析证书链、不做摘要比对的老工具；以及把文件当作目录签名成员、按成员哈希另行校验前的中间环节。

能让它“真的通过”的唯一条件是源与目标被哈希的字节完全一致——那就不是窃取，而是同一文件的重命名。公开工具 SigThief 的 README 也把适用面限定在“不校验摘要的场景”，实际渗透中它更多用于绕过只看证书存在性的白名单逻辑。

检测侧：`signtool` 的 HRESULT、PowerShell `Get-AuthenticodeSignature` 的 `Status` 为 `HashMismatch`（注意不是 `NotSigned`）、Sysmon EID 1/7 的 `SignatureStatus` 非 `Valid`，三者任一出现即可判定摘要不匹配；此外签名者 Subject 与版本资源 `CompanyName` 同时比对，可覆盖“偷来的签名看起来正常”的展示层欺骗。

### 4. 目录签名与嵌入签名：两套校验入口

目录签名（catalog，`.cat`）是一个 PKCS#7 签名的 CTL（Certificate Trust List，内容类型 OID `1.3.6.1.4.1.311.10.1`），成员以哈希形式列出。Windows 通过 `CryptCATAdminCalcHashFromFileHandle` 计算文件哈希（Win8+ 的 `...2` 版本可指定算法，新目录用 SHA-256，老目录仍可能是 SHA-1），再用 `CryptCATAdminEnumCatalogFromHash` 在已安装目录库中查找匹配成员。目录库位于 `C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}`，`CatRoot2` 同名子目录用于更新中的暂存。

嵌入签名随文件走，目录签名随系统走。这解释了两个常见困惑：驱动 `.sys` 自身没有嵌入签名却能被加载，是因为它的哈希在微软签名的 `.cat` 里；反过来，把文件改名或改一个字节，目录签名立刻失效，而嵌入签名只要不进哈希区就仍然有效。

内核加载路径只认“嵌入签名 + 目录签名”的组合结论：CI 先看镜像嵌入签名，再回退到 catalog 校验，最后按策略（包括 HVCI 与驱动黑名单）裁决。验证命令必须用内核策略：`signtool verify /kp /c driver.cat driver.sys`，用 `/pa` 检查驱动会给出误导性的成功。

### 5. 时间戳、过期与吊销

时间戳是签名者向 TSA 请求的计数签名，Authenticode 风格 OID 为 `1.3.6.1.4.1.311.3.3.1`，RFC 3161 风格为 `1.2.840.113549.1.9.16.2.14`。它的作用只有一个：证明“签名发生在证书有效期内”。有有效时间戳时，证书过期后签名仍判有效；没有时间戳则直接 `CERT_E_EXPIRED`（0x800B0101）。

因此伪造时间戳没有意义：TSA 的签名覆盖了待签数据，改动时间字段会破坏 TSA 签名，`signtool` 会报 `TRUST_E_TIME_STAMP`（0x80096005）。能做的只有“补一个真时间戳”，而这需要私钥。

吊销检查依赖 CRL/OCSP 可达性。离线或出网受限时 WinVerifyTrust 可能返回 `0x800B010E`（CERT_E_REVOCATION_FAILURE）而不是吊销结论；`signtool verify /pa /all` 会强制检查整条链的吊销状态。样本分析环境里最常见的误判是“沙箱里验证失败 = 签名无效”，实际是吊销服务器不可达。

时间线三角仍然是最稳的检测：PE `TimeDateStamp`（链接时间）、TSA 时间（签名时间）、文件系统 `CreationTime`/`LastWriteTime`（落盘时间）。正常顺序单调不减；窃取签名 + 重打包经常出现“签名时间早于链接时间”“落盘时间远晚于签名时间但 PE 时间戳被改成同日”这类矛盾。

### 6. EV 证书、MOTW 与 SmartScreen 信誉

EV 代码签名证书的卖点是“立即获得信誉”，但微软在 2019–2021 年间逐步取消了这一差别：SmartScreen 的应用信誉按文件哈希与证书累积计算，新签名的 EV 文件同样会弹“未知发布者”。判断依据不要看证书类型，要看 `smartscreen` 的实际提示与文件是否带 MOTW。

MOTW 保存在 NTFS 备用数据流 `Zone.Identifier` 中（`[ZoneTransfer]` 段，`ZoneId=3` 表示 Internet）。它不参与 Authenticode 摘要，也不影响 `signtool`，但会改变 SmartScreen 与 Office 的打开行为；下载来的签名文件仍会被拦，本地编译的无签名文件反而可能直接运行。取证命令 `Get-Item .\x.exe -Stream Zone.Identifier` 或 `dir /r`。

```ini
[ZoneTransfer]
ZoneId=3
ReferrerUrl=https://example.invalid/
HostUrl=https://example.invalid/app.exe
```

对免杀工程的含义：签名解决“发布者是谁”，不解决“这个文件是否可信”；MOTW 决定“文件从哪来”。两者叠加才是 SmartScreen 的输入。CTF 场景里若题面强调“双击被拦”，优先检查 MOTW 与文件哈希信誉，而不是去伪造证书链。

## 攻击链与解题流程

### Step 1 取证现有签名与覆盖区间

**目的**：确认文件是否带嵌入签名、证书表位置与长度、摘要算法，以及是否存在证书表之后的追加数据。

**命令**：

```bash
python auth_probe.py sample.exe
osslsigncode verify -in sample.exe -CAfile ca-bundle.pem
signtool verify /pa /v sample.exe
```

**失败分支**：`osslsigncode` 报 `No signature found` 而 `signtool` 能读到，通常是 Security 目录偏移指向了非 `WIN_CERTIFICATE` 结构，用 `pefile` 打印 `DIRECTORY_ENTRY_SECURITY` 的 `struct.address/size` 复核；`signtool` 报 `0x800B0109` 说明链不完整，改用 `-CAfile` 指定根证书再验。

### Step 2 判定可改面

**目的**：用“单字节实验”确定哪些区域在哈希内，避免凭记忆改文件。

**命令**：

```bash
cp sample.exe t1.exe
python -c "d=bytearray(open('t1.exe','rb').read());d[0x200]^=1;open('t1.exe','wb').write(d)"
signtool verify /pa /v t1.exe   # 预期 0x80096010，证明代码段在哈希内
python auth_probe.py sample.exe --pad 64 --out t2.exe
signtool verify /pa /v t2.exe   # 预期成功，证明证书表之后可追加
```

**失败分支**：改 0x200 后仍验证通过，说明该位置落在证书表之后或文件根本没有签名，先回到 Step 1 确认；`--pad` 之后验证失败，说明证书表不是文件最后一段（存在其他覆盖数据），需按 `auth_probe` 打印的实际 `cert_end` 重新定位。

### Step 3 选择路线

**目的**：在“签名包壳、重签、追加、目录签名”四条路里选一条，并明确它的检测代价。

**命令**：

```powershell
# 路线 A：宿主不动，载荷外置（无需私钥）
Copy-Item signed_host.exe loader.exe
# 路线 B：有证书时重签（会改变哈希区，必须整体重签）
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
  /f cert.pfx /p $env:PFX_PASS app.exe
# 路线 C：目录签名验证（判断驱动/系统组件是否靠 cat 覆盖）
signtool verify /kp /c driver.cat driver.sys
```

**失败分支**：路线 B 报 `SignTool Error: No certificates were found that meet all the given criteria`，多为 `/f` 指向的 pfx 缺私钥或 CN 过滤条件过严，用 `certutil -dump cert.pfx` 确认；路线 C 报 `0x800B0100` 说明该文件不在这个 cat 的成员表中，换 `CryptCATAdminEnumCatalogFromHash` 全库枚举。

### Step 4 修正结构并验证链

**目的**：把证书表、目录项、对齐修正到解析器一致，并确认链、时间戳、吊销三态。

**命令**：

```bash
python auth_probe.py patched.exe --fix        # 校正 Security 目录 Size，哈希不变
signtool verify /pa /all /v patched.exe.fixed
openssl asn1parse -inform DER -in cert.der | grep -E "1.3.6.1.4.1.311|2.16.840"
```

**失败分支**：`--fix` 后仍报 `0x80096010`，说明 Size 校正只解决布局问题、不解决摘要不匹配，回 Step 2 重新定位被改字节；若报 `0x80096005`（TRUST_E_TIME_STAMP），是时间戳计数签名被破坏，回退到未改版本；`asn1parse` 找不到 `1.3.6.1.4.1.311.2.1.4`，说明 blob 不是 Authenticode 容器（可能是纯 X.509 证书），需要重新从 PE 中按 `WIN_CERTIFICATE` 解包。

### Step 5 检测面回归

**目的**：以防守方视角确认“签名展示”与“签名验证”不再矛盾。

**命令**：

```powershell
Get-AuthenticodeSignature .\patched.exe | Format-List Status,StatusMessage,SignerCertificate
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 20 |
  Where-Object Id -in 1,7 | Select-Object TimeCreated,Id,Message
Get-MpThreatDetection | Select-Object -First 3
```

**失败分支**：`Status` 为 `UnknownError` 多为链构建超时，改在联网环境重跑；Sysmon 无 `SignatureStatus` 字段说明版本低于 13.30，升级或改用 `Get-AuthenticodeSignature` 批量扫描。

## 常见变体与绕过

1. **尾部追加**：证书表之后写载荷或配置。条件是宿主已签名且只读不改；与主线差异是摘要不变、验证通过，但文件长度与证书表记录脱节。
2. **签名外壳**：保留合法签名的宿主，把恶意逻辑放进资源/外部文件由宿主加载。条件是有可用的、行为可被利用的签名程序；差异是不涉及任何签名伪造，检测面转向行为。
3. **自签 + 本地信任库**：把自签根证书装进目标机 Root/Trusted Publishers。条件是已获得管理员权限；差异是目标机之外一律 `0x800B0109`。
4. **目录签名冒充**：复用厂商 `.cat` 或自建 cat 覆盖改动后的文件。条件是目录库可写或能安装 cat；差异是成员哈希一改即失效，且必须走 `/kp` 才能验证真实结论。
5. **双签/追加签名**：用 `signtool /as` 在已有签名上追加第二个签名。条件是有第二张证书；差异是旧签名仍保留，验证器按策略择一，容易造成“某些机器通过、某些失败”。
6. **时间戳补签**：对已签名文件补 TSA 计数签名。条件是有私钥（重签）或原签名者提供了未加时间戳的签名；差异是无法对他人签名补时间戳。
7. **SHA-1 残留**：沿用旧算法签名。条件是对端仍接受 SHA-1；差异是在 Win11 24H2 与新版策略下会被拒或被标记，属于正在消失的面。
8. **证书链降级**：用已过期但带有效时间戳的证书。条件是时间戳真实存在；差异是 `0x800B0101` 不再出现，但吊销状态仍需可达。
9. **PE 拼接**：把签名宿主与载荷拼成一个文件，靠头部只解析第一个镜像。条件是加载器与校验器对“文件尾”的理解不同；差异是摘要必然变化，除非载荷放在证书表之后。

## 工具与脚本模板

- **signtool 10.0.22621**：签名与验证；`/fd SHA256`、`/tr`（RFC3161）、`/td`、`/as`（追加签名）、`/pa` 用户态策略、`/kp` 内核策略、`/all` 全链吊销检查。
- **osslsigncode 2.7**：跨平台签名/验证/时间戳；`verify -in f -CAfile ca.pem`、`sign -certs c.pem -key k.pem`、`-ts` 走 RFC3161。
- **SigThief**：演示证书表搬运；`-i signed.exe -t target.exe -o out.exe`，输出仅结构合法，摘要不匹配。
- **Sigcheck 2.9+**：`-a -h` 一次给出 Verified、签名者、时间戳、哈希，用于批量初筛。
- **certutil**：`-dump` 解出嵌入 PKCS#7 与证书链，`-verify` 校验单张证书，`-urlfetch` 抓 CRL。
- **Get-AuthenticodeSignature**：PowerShell 验证，`Status` 取值 `Valid`/`HashMismatch`/`NotSigned`/`UnknownError`，适合批量。
- **Set-AuthenticodeSignature**：用本机证书库中的证书重签，`-TimestampServer` 指定 TSA。
- **OpenSSL 3.x**：`asn1parse`、`cms -verify` 解析与验证 PKCS#7，定位 OID 与摘要算法。
- **pefile 3.2.x**：`DIRECTORY_ENTRY_SECURITY` 直接给证书表的文件偏移与长度，脚本化首选。
- **LIEF 0.15.x**：`binary.signatures` 读写签名，跨格式校验结构是否被破坏。
- **Inf2Cat / makecat**：生成 `.cat`（WDK 组件），`Inf2Cat /driver:dir /os:10_X64`，新版 WDK 已不推荐 makecat。
- **Sysmon 15.x**：EID 1/7 的 `Signed`、`Signature`、`SignatureStatus` 字段，是终端侧最直接的签名可见性来源。

```python
# auth_probe.py —— 计算 Authenticode 覆盖摘要并检查证书表布局
# 输入: PE 路径; 输出: 证书表偏移/长度、摘要覆盖区间、SHA256
# 开关: --pad N 演示证书表后追加不改摘要; --fix 校正 Security 目录 Size
import hashlib
import struct
import sys


def ranges(data, opt, sec_entry, cert_off, cert_len):
    """返回参与摘要的区间列表(按偏移升序)，排除 CheckSum、Security 目录项、证书表及其后数据"""
    excl = [(opt + 0x40, opt + 0x44), (sec_entry, sec_entry + 8)]
    if cert_off and cert_len:
        excl.append((cert_off, len(data)))
    excl.sort()
    out, pos = [], 0
    for s, e in excl:
        if s > pos:
            out.append((pos, s))
        pos = max(pos, e)
    if pos < len(data):
        out.append((pos, len(data)))
    return out


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dd = opt + (0x60 if magic == 0x10B else 0x70)   # 数据目录起始偏移
    sec_entry = dd + 4 * 8                          # 第 4 项: Security
    cert_off, cert_len = struct.unpack_from("<II", data, sec_entry)
    h = hashlib.sha256()
    for s, e in ranges(data, opt, sec_entry, cert_off, cert_len):
        h.update(data[s:e])
    print(f"magic={'PE32' if magic == 0x10B else 'PE32+'}")
    print(f"cert_table=0x{cert_off:x} len=0x{cert_len:x}")
    print(f"auth_hash_sha256={h.hexdigest()}")
    if "--fix" in sys.argv:
        # 把 Security 目录的 Size 校正为 WIN_CERTIFICATE.dwLength；该字段不参与摘要，故哈希不变
        wc_len = struct.unpack_from("<I", data, cert_off)[0] if cert_off else 0
        fixed = bytearray(data)
        struct.pack_into("<I", fixed, sec_entry + 4, wc_len)
        out = path + ".fixed"
        open(out, "wb").write(fixed)
        print(f"fixed cert size -> 0x{wc_len:x}, out={out}")
    if "--pad" in sys.argv:
        n = int(sys.argv[sys.argv.index("--pad") + 1])
        out = sys.argv[sys.argv.index("--out") + 1]
        open(out, "wb").write(data + b"\x00" * n)   # 追加在文件尾，即证书表之后
        print(f"padded {n} bytes -> {out} (摘要应保持不变)")


if __name__ == "__main__":
    main()
```

脚本 I/O：唯一必需参数是 PE 路径；`--pad N --out FILE` 在文件尾追加 N 字节并写出新文件，用于验证“证书表之后不参与摘要”这一边界。它只做计算，不改原文件；摘要输出可直接与 `openssl asn1parse` 从 `SpcIndirectDataContent` 里取出的值比对。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 Security 目录的 `VirtualAddress` 当 RVA | `signtool` 报证书表无效或 0x80096010 | `pefile` 打印 `DIRECTORY_ENTRY_SECURITY.struct`，偏移必须小于文件长度且指向 `0x0200` revision |
| 在证书表之前追加数据 | 摘要变化，验证失败 | `python auth_probe.py --pad` 对照；正常追加点只能是 `cert_off + cert_len` |
| 认为改 CheckSum 会破坏签名 | 白改一通还引发校验和不匹配 | 摘要排除 `opt+0x40` 四字节，重算后 `signtool verify /pa` 仍通过 |
| 只看“Signed”字段判定签名可用 | 窃取签名在展示层正常、验证失败 | `Get-AuthenticodeSignature` 必须看 `Status`，`HashMismatch` 才是结论 |
| 用 `/pa` 验证驱动签名 | 得出“驱动可用”的错误结论 | 驱动必须 `signtool verify /kp /c driver.cat driver.sys` |
| 断言过期证书一定有签名问题 | 离线环境下把链错误当吊销 | `signtool verify /pa /all /v` 看 HRESULT 是 0x800B0101 还是 0x800B010E |
| 自签证书装进 Root 后本地通过 | 换机器全部失败 | 在干净快照上用 `Get-AuthenticodeSignature` 复验链 |
| 修改 `.cat` 后未重装目录库 | `/kp` 仍按旧成员表校验 | `CryptCATAdminEnumCatalogFromHash` 枚举，或删除 `CatRoot2` 缓存后重试 |

## 进阶方向

1. **PKCS#7 与 CTL 深挖**：把 `SpcIndirectDataContent`、`SpcSpOpusInfo`、计数签名逐个字段画出来，读微软 `wintrust` 相关文档与 osslsigncode 的 ASN.1 定义。
2. **目录签名的哈希算法演进**：`CryptCATAdminCalcHashFromFileHandle2` 的算法选择、CatRoot 与 CatRoot2 的同步机制，参考 Windows Internals 与驱动签名文档。
3. **WDAC/AppLocker 发布者规则**：签名主体如何被转成策略规则、证书被吊销后策略行为，读微软应用控制文档中的 publisher rule 章节。
4. **信誉体系与 MOTW**：SmartScreen 的应用信誉如何随哈希与证书累积，读微软应用信誉说明与 Defender SmartScreen 文档。

## 参考来源

- [Microsoft Authenticode 文档](https://learn.microsoft.com/en-us/windows/win32/seccrypto/authenticode) （访问于 2026-12-13）
- [PE 格式：Attribute Certificate Table](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-attribute-certificate-table-image-only) （访问于 2026-12-13）
- [SignTool 文档](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) （访问于 2026-12-13）
- [WinVerifyTrust 函数](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) （访问于 2026-12-13）
- [osslsigncode 仓库](https://github.com/mtrojnar/osslsigncode) （访问于 2026-12-13）
- [SigThief 仓库](https://github.com/secretsquirrel/SigThief) （访问于 2026-12-13）
- [RFC 3161：时间戳协议](https://www.rfc-editor.org/rfc/rfc3161) （访问于 2026-12-13）
- [目录文件（catalog）文档](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files) （访问于 2026-12-13）
- [Authenticode 时间戳](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures) （访问于 2026-12-13）
