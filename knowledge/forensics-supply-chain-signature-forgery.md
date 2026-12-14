---
title: "CTF Forensics - 供应链签名与构建日志伪造"
categories: ["forensics"]
topics:
  - "Authenticode 与 RFC 3161 时间戳链"
  - "Sigstore 透明日志与 keyless 签名"
  - "SLSA 构建证明与产物哈希绑定"
  - "构建日志与产物的跨层一致性"
  - "伪造破绽与验证顺序"
signals:
  - "PE 的 Authenticode 验证通过，但 RFC 3161 时间戳时间晚于产物 mtime"
  - "证书表 size 被改为 0，sigcheck 显示 Unsigned 而构建日志声称已签名"
  - "cosign verify 通过但 bundle 的 logIndex 在公开 Rekor 中查不到对应条目"
  - "provenance 的 builder.id 与构建日志里的 CI 系统不是同一个平台"
  - "SBOM 列出的组件版本在二进制导入表或版本资源中找不到对应串"
  - "证书的 SCT 数量为 0，或 SCT 时间落在证书 notBefore 之前"
  - "构建日志的 commit 与 provenance 的 resolvedDependencies 摘要不一致"
  - "签名有效但证书表之后被追加了数据，且 PE 校验和为 0"
load_when: "题目给出签名产物、构建日志、SBOM 与透明日志导出，需要判断签名链、构建证明或日志哪一层被伪造时加载"
---

# CTF Forensics - 供应链签名与构建日志伪造

> **适用版本**：Windows 7–11 24H2/25H2 与 Server 2012–2025 的 Authenticode 验证器；cosign v2.2–v3.x、Rekor v1 与 v2（2026-06 起公共实例仍默认 v1）；SLSA provenance v0.2/v1.0/v1.1。细粒度行为以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：签名层（Authenticode/PKCS#7）、时间戳层（RFC 3161 与 legacy countersignature）、透明日志层（Rekor）、构建证明层（SLSA/DSSE）、产物层（哈希、SBOM、二进制字符串）的五层交叉验证与伪造定位。
> **参考**：文末 9 条一手文档（RFC、Microsoft Learn、Sigstore/SLSA 官方规范），全部访问于 2026-12-14。
> **边界**：本文只写攻击方如何伪造或剥离供应链证据、取证方如何按层反推；证书解析、信任锚与吊销细节见 `misc-pki-certificate-forensics.md`，包管理器投毒、依赖混淆与仓库侧劫持见 `misc-supply-chain-package.md`。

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

供应链题的证据通常打包成 `artifact + build.log + provenance.json + bundle.json + sbom.json`。先判断「哪一层是软证据、哪一层是密码学证据」，再决定验证顺序：密码学层失败即结论，软证据只在密码学层通过后用于解释过程。

| 现象 | 指向的层 | 首查字段/命令 |
| --- | --- | --- |
| `signtool verify /pa /v` 返回 `0x80096010`（TRUST_E_BAD_DIGEST） | 产物被改或证书表被挪动 | 对比 `SpcIndirectDataContent` 摘要与文件实际哈希 |
| 返回 `0x800B0100`（TRUST_E_NOSIGNATURE）但日志声称已签 | 签名被整段剥离 | 读 optional header 的 Security 目录项 offset/size |
| 证书链 OK、时间戳报 `0x800B0101`（CERT_E_EXPIRED） | 时间戳缺失或 TSA 时间越界 | `osslsigncode verify -TS`，看 unauthenticated 属性 |
| `cosign verify-blob` 通过但 `rekor-cli get` 无此条目 | 离线 key 或伪造 bundle | `tlogEntries[0].logIndex`、`integratedTime`、inclusion proof |
| provenance 的 `builder.id` 与日志中的 runner 不符 | 构建证明与日志不同源 | `runDetails.builder.id`、`metadata.invocationId` |
| SBOM 组件在二进制里找不到版本串 | SBOM 是手写或旧版 | `syft` 重扫 + `strings`/导入表比对 |
| `jarsigner -verify` 输出 jar verified 但有未签名条目 | JAR 部分签名 | `META-INF/MANIFEST.MF` 每节是否有 digest |
| 证书表之后还有字节，签名仍通过 | 尾部追加的载荷不在摘要内 | 文件大小减去 `certOffset+certSize` |
| 多个日志的 sha256 一致但下载页哈希不同 | 分发端替换 | 发布页、CDN 缓存、包索引三方对账 |

Triage 的优先顺序固定为：**验签 → 验时间戳 → 验透明日志 → 验证明 → 比哈希**。原因很实际：前四层任何一层失败都不需要再看日志文本，只有全部通过时，日志才升级为「解释性证据」，此时矛盾才指向「构建过程被污染」而非「签名被伪造」。

## 核心知识点

### Authenticode 的三段式结构与可篡改面

PE 的签名不在节表里：`IMAGE_OPTIONAL_HEADER` 的数据目录第 4 项（`IMAGE_DIRECTORY_ENTRY_SECURITY`）给出一个文件偏移与长度，指向 `WIN_CERTIFICATE` 结构（`dwLength` 4 字节、`wRevision` 2 字节、`wCertificateType` 2 字节、随后是 PKCS#7 `SignedData` 的 DER）。关键坑：这一项的 `VirtualAddress` 字段存的**是文件偏移不是 RVA**，长度也不计入 `SizeOfImage`，所以 PE 加载器完全不校验它。

签名覆盖范围由 `SpcIndirectDataContent` 里的 `DigestInfo` 定义，算法是对文件做「Authenticode hash」：跳过 optional header 的 `CheckSum` 字段、跳过数据目录里的证书表项本身，按 `PointerToRawData` 升序哈希各节原始数据，最后把证书表之前的额外数据一并哈希。这解释了三种典型篡改：

- 改任何一节的字节 → 摘要失配，`0x80096010`；
- 把 Security 目录的 size 写成 0 → 签名「消失」但文件其余部分不动，`sigcheck` 显示 Unsigned；
- 在**证书表之后**追加数据 → 不在哈希范围内，验签照样通过，但加载器也不读它，属于「挂羊头」而非代码注入。

时间戳有两种，强度不同：legacy countersignature 是 PKCS#9 的 `countersignature` 属性，内含 `signingTime`，由 TSA 对签名值再签；RFC 3161 时间戳是 unauthenticated 属性里 OID `1.3.6.1.4.1.311.3.3.1` 的 `TimeStampToken`，带 TSA 证书链与 `messageImprint`。前者在实现不严的校验器上可被重放，后者要求 `messageImprint` 与被签摘要逐字节一致。校验顺序必须是：文件摘要 → 签名者证书链 → 时间戳 token 的 TSA 链 → 时间戳时间是否落在签名证书有效期内。

### 透明日志：Rekor 的条目、包含证明与 2026 现状

Rekor 把「某签名在何时被记录」变成可公开验证的 append-only 事实。v1 的条目类型包括 `hashedrekord`、`rekord`、`intoto`、`dsse`、`rfc3161`、`jar`、`rpm` 等，每条有 UUID（叶哈希前缀）、单调 `logIndex` 与日志签名的 `integratedTime`，客户端拿到的是 inclusion proof + signed checkpoint。

2025-10-10 Rekor v2 正式 GA：后端换成 tile-backed（Tessera），只保留 `hashedrekord` 与 `dsse` 两种条目，暴露单一 `POST /api/v2/log/entries`，不再随证明返回签名时间戳（改由独立 TSA 提供），并移除了搜索索引与 attestation 存储。2026-06-28 Sigstore 官方公告改变了路线：**sigstore.dev 公共实例继续以 Rekor v1 为默认日志**，v2 在生产可用但需要显式 SigningConfig 才启用，原因是 v2 与后续 PQC 迁移都会带来客户端破坏性变更。分片 URL 形如 `log2025-1.rekor.sigstore.dev`，经 TUF 分发且会轮换，客户端不得硬编码。

取证含义：条目「查不到」有三种完全不同的解释——用了 v2 分片、用了私有/离线 Rekor、或者 bundle 是伪造的。必须先用 `cosign initialize` 拉 TUF 元数据确认受信日志集合，再判断。伪造 bundle 的破绽通常不在签名本身，而在 `logIndex` 与同批次其它产物乱序、`integratedTime` 早于产物构建完成时间、或 inclusion proof 的 root hash 对不上该 shard 的 checkpoint。

### SLSA provenance 与 DSSE：字段级矛盾

in-toto Statement（`_type: https://in-toto.io/Statement/v1`）把「产物」与「构建事实」绑定：`subject[].digest.sha256` 是产物哈希，`predicateType: https://slsa.dev/provenance/v1` 下的 `buildDefinition.buildType`、`externalParameters`、`resolvedDependencies`、`runDetails.builder.id`、`metadata.invocationId`、`startedOn`/`finishedOn` 描述过程。外层是 DSSE envelope（`payloadType`、base64 的 `payload`、`signatures[]`），签名对象是 PAE 编码 `DSSEv1 <len(type)> <type> <len(payload)> <payload>`。

可伪造与不可伪造的分界很清楚：`subject.digest` 谁都能改（重算 sha256 即可），但改完必须重签 DSSE；而 `builder.id` 是 URI，要与签发者 OIDC 身份一致，`invocationId` 要能在 CI 平台侧查到对应 run。SLSA v1.1 对 `buildDefinition` 与 `resolvedDependencies` 的语义做了收紧，v0.2 的 `materials` 字段在迁移期仍常见——两种 schema 混用时，字段缺失本身可能就是伪造痕迹。

最隐蔽的一类不是伪造证明，而是**滥用真实证明**：攻击者拿到 workflow 写权限，用合法 OIDC 身份为一份被投毒的产物签出完全真实的 provenance。此时五层全部自洽，唯一的矛盾在「源码 commit 的内容」与「产物行为」之间，只能靠可复现构建或二进制 diff 发现。

### 构建日志与产物内嵌时间：谁给谁作证

三者的证据强度是递进的：产物哈希是硬绑定，provenance 是密码学软绑定（绑定哈希但不绑定语义），构建日志是纯软证据（可任意编辑）。因此日志的作用不是「证明构建发生过」，而是「在密码学层通过后解释构建参数」。

时间线判据可以直接写成不等式：`startedOn ≤ 产物 mtime ≤ finishedOn ≤ integratedTime`。任一倒挂都要给出解释：容器化构建的 mtime 可能是打包时刻而非编译时刻；`SOURCE_DATE_EPOCH` 会把产物内嵌时间钉死到源码提交时间；`integratedTime` 是入日志时间，必然晚于签名时刻。真正异常的是 `integratedTime` 早于 `finishedOn`——那意味着产物还没构建完就被「记录」了。

日志侧的硬字段是 `invocationId`（GitHub Actions 的 run id、GitLab 的 job id）、runner 名称、`GITHUB_SHA`/`CI_COMMIT_SHA`。把它们拿去平台 API 对账，比看日志正文有效得多：正文可以编，run 记录编不了。

### 产物哈希一致性与「同哈希不同语义」

哈希一致只证明字节相同，不证明来源可信，也不证明行为安全。三类常见误区：

- 发布页只给 sha256 而不签名 → 页面与哈希可被一起替换，哈希失去锚点；
- 可复现构建被当成信任背书 → 可复现只说明「同源码同环境同产物」，不说明源码干净；
- 只比对文件哈希而不比对「哈希算法与编码」→ base64 的 digest 与 hex 的 digest 被当成同一个值比较。

在 CTF 里，这一层常被用来制造「看似矛盾其实自洽」的陷阱：产物哈希在三个日志里完全一致，但 provenance 的 `subject.name` 指向另一个文件名，说明证明是从别的产物上「借」来的。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Authenticode + RFC 3161（2000s 起） | Windows 上最广的信任锚，离线可验 | 仍有效；SHA-1 证书链在 2016 后被主流拒绝，实际只剩 SHA-256 |
| 无时间戳的 Authenticode | 证书过期后验证失败，无法证明「签名时有效」 | 仍大量存在，CTF 高频考点 |
| Rekor v1（2021-01 起） | 公共实例默认日志，条目类型多 | 2026-06 公告继续作默认；未来冻结上传会提前一年公告 |
| Rekor v2（2025-10 GA） | tile-backed，仅 hashedrekord/dsse，无搜索索引 | 生产可用但非默认，需 cosign ≥2.6/3.0 与显式 SigningConfig |
| SLSA provenance v1.0（2023）/v1.1（2025） | 字段语义收紧，v0.2 仍见 | v1.1 为当前版本，混用 schema 是可疑信号 |
| Sigstore keyless（Fulcio 短证书约 10 分钟） | 无长期私钥，靠透明日志证明时间 | 有效；离线验证必须带 bundle 与 TUF trusted root |
| JAR 多签名（`jarsigner`） | 可对部分条目签名，未签名条目不被校验 | 仍在；「jar verified」不等于全量覆盖 |
| 平台侧 attestation（GitHub 2024 起） | 平台代签并存证 | 可用，`gh attestation verify` 可离线校验 |

## 攻击链与解题流程

### Step 1 固定证据面与哈希基线

**目的**：在分析前锁定每个文件的字节边界与哈希，避免后续「边看边改」导致结论不可复现。

**命令**：

```powershell
Get-ChildItem -Recurse -File | ForEach-Object {
  [pscustomobject]@{
    Path = $_.FullName
    Size = $_.Length
    SHA256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    MTime = $_.LastWriteTimeUtc.ToString('o')
  }
} | Export-Csv evidence-hashes.csv -NoTypeInformation -Encoding UTF8
```

**失败分支**：若目录里有符号链接或挂载点，`Get-ChildItem -Recurse` 会重复计数甚至越界；改用 `-Attributes !ReparsePoint` 过滤，并单独记录 reparse point 目标。若哈希在两次计算间变化，说明有进程仍在写，先做只读挂载或停机取证。

### Step 2 验签与时间戳分层

**目的**：把「签名是否覆盖当前字节」与「签名时刻是否可信」拆成两个独立结论。

**命令**：

```powershell
signtool verify /pa /v /tw artifact.exe
osslsigncode verify -in artifact.exe -TS -CAfile roots.pem
python -c "import pefile;pe=pefile.PE('artifact.exe');d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[4];print(hex(d.VirtualAddress),d.Size,pe.get_overlay_data_start_offset())"
```

**失败分支**：`0x80096010` 说明摘要失配，先确认是否只是证书表被整体挪位（用上面的 pefile 输出对比 `certOffset+certSize` 与文件长度）；`0x800B0109` 是根不受信，需要显式提供根证书而不是关掉校验；`-TS` 报 `messageImprint` 不匹配，说明时间戳 token 是从别的文件重放来的，此时不要继续看日志，直接判定时间戳层伪造。

### Step 3 透明日志与 bundle 对账

**目的**：确认「这份签名确实在某个公开日志里、且在声称的时间被收录」。

**命令**：

```bash
cosign initialize
cosign verify-blob --bundle sigstore.json \
  --certificate-identity "$EMAIL" --certificate-oidc-issuer "$ISSUER" artifact.bin
jq -r '.verificationMaterial.tlogEntries[0] | {logIndex, integratedTime, logId}' sigstore.json
rekor-cli get --log-index "$(jq -r '.verificationMaterial.tlogEntries[0].logIndex' sigstore.json)" --format json
```

**失败分支**：`rekor-cli` 报 entry not found 时先分辨三种原因——v2 分片（查 TUF SigningConfig 里的 `rekorTlogUrls`）、私有日志（bundle 的 `logId` 不在受信集合里）、伪造（inclusion proof 的 root 对不上 checkpoint）。若客户端版本过旧无法验 v2 bundle，升级 cosign 而不是跳过验证。

### Step 4 provenance、SBOM 与二进制交叉

**目的**：把「证明里说的」与「二进制里实际有的」对齐，找出语义层矛盾。

**命令**：

```bash
slsa-verifier verify-artifact artifact.bin --provenance-path provenance.json \
  --source-uri github.com/org/repo --source-branch main
syft dir:. -o spdx-json > sbom-rescan.json
python - <<'PY'
import json,subprocess
d=json.load(open('provenance.json'))
st=d['dsseEnvelope']['payload']
print(json.dumps(json.loads(__import__('base64').b64decode(st)),ensure_ascii=False)[:800])
PY
strings -a artifact.bin | grep -Eo 'openssl[ -][0-9.]+[a-z]*' | sort -u
```

**失败分支**：`slsa-verifier` 报 builder 不匹配时，先确认是否跨了 `builder.id` 的 URI 规范化（末尾斜杠、大小写）；`syft` 重扫与 SBOM 差异巨大时，不要立刻判伪造——先排除 SBOM 是 SPDX 2.2 与 2.3 的字段差异；`strings` 找不到版本串可能只是被 strip，改用版本资源或导入表。

### Step 5 时间线重建与结论落点

**目的**：把五层结论收敛成一句可辩护的判断，而不是罗列「都有问题」。

**命令**：

```bash
jq -r '.dsseEnvelope.payload' provenance.json | base64 -d \
  | jq -r '{started: .predicate.runDetails.metadata.startedOn,
            finished: .predicate.runDetails.metadata.finishedOn,
            invocation: .predicate.runDetails.metadata.invocationId}'
jq -r '.verificationMaterial.tlogEntries[0].integratedTime' sigstore.json
stat -c '%n %y %z' artifact.bin build.log provenance.json
```

**失败分支**：若时间戳只能精确到秒而事件密集在同一秒内，不要用「先后」下结论，改用「同秒内不可能完成 N 次操作」这类吞吐判据；若产物 mtime 被打包工具统一改写（tar/zip 解包），改用 `$UsnJrnl` 或构建缓存里的原始时间。

## 常见变体与绕过

1. **剥离而非伪造**：删掉证书表并声称「这是开发版未签名产物」。破绽是构建日志仍在、CI 缓存里留有签名步骤的输出，且 `$UsnJrnl` 记录过对同一路径的写入与截断。
2. **时间戳重放**：把一份合法 TSA token 挪到新文件上。RFC 3161 的 `messageImprint` 会立刻暴露；legacy countersignature 在弱校验器上可能蒙混，需手工比对被签的摘要。
3. **双签名嵌套**：外层签名有效、内层（旧的、被污染的）签名被剥离。用 `openssl pkcs7 -print_certs` 数证书数量，并与构建日志中的签名次数对账。
4. **目录签名（.cat）替代单文件签名**：文件本身无签名但 catalog 覆盖其哈希。检查 `Get-AuthenticodeSignature` 的 `IsOSBinary` 与 catalog 是否随包分发。
5. **JAR 部分签名**：只给部分条目签名，未签名条目在运行时仍被加载。逐节检查 `MANIFEST.MF` 是否有 `SHA-256-Digest`。
6. **自签或内部 CA + 手动信任**：证书链在题目环境里「看起来」有效，因为根被预置。检查 `certutil -store Root` 与镜像里的证书存储。
7. **私有 Rekor / 离线模式**：制造「无法公开验证」的灰区，把不可验证包装成「内网合规」。看 bundle 的 `logId` 是否在公共受信集合中。
8. **证明借用**：把 A 产物的 provenance 改 `subject.name` 指向 B，哈希不动。此时 digest 仍指向 A，`subject.name` 与文件名不一致就是破绽。
9. **构建日志补写**：日志文本完美但 `invocationId` 在平台侧不存在。用平台 API 拉 run 记录，或比对 runner 的时区与日志时区。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/输出 |
| --- | --- | --- |
| `signtool` | Windows 验签与时间戳 | `/pa /v /tw`，错误码即结论 |
| `osslsigncode` | 跨平台验签、导出 PKCS#7 | `verify -TS -CAfile` |
| `sigcheck` | 批量看签名状态与版本资源 | `-h -a -e` |
| `cosign` | 验 blob/bundle、keyless | `verify-blob --bundle --certificate-identity` |
| `rekor-cli` | 查条目、包含证明 | `get --log-index` |
| `slsa-verifier` | 验 provenance 与 source | `verify-artifact --source-uri` |
| `gh attestation verify` | 验平台侧 attestation | `--owner --repo` |
| `syft` / `trivy` | 重扫 SBOM | `-o spdx-json` |
| `jarsigner` | JAR 签名覆盖检查 | `-verify -verbose -certs` |
| `openssl pkcs7` | 拆 SignedData、数证书 | `-inform DER -print_certs` |
| `pefile` | 读 Security 目录与 overlay | `DATA_DIRECTORY[4]` |
| `rekor-monitor` | 监控日志条目 | 需配置身份过滤 |

只读探针脚本（不写目标文件，仅打印结构矛盾）：

```python
#!/usr/bin/env python3
# 只读检查 PE 证书表边界：签名覆盖到哪里、尾部是否有未覆盖数据
import struct, sys, os

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

def probe(path):
    size = os.path.getsize(path)
    with open(path, "rb") as f:          # 只读打开，绝不写回
        head = f.read(0x400)
        if head[:2] != b"MZ":
            return print(f"{path}: 不是 PE")
        pe = u32(head, 0x3C)
        f.seek(pe); nt = f.read(0x108)
        if nt[:4] != b"PE\0\0":
            return print(f"{path}: PE 签名缺失")
        nsec, optsz = u16(nt, 6), u16(nt, 20)
        opt = pe + 24
        magic = u16(nt, 24)
        ddoff = opt + (96 if magic == 0x10B else 112)
        sec_off, sec_size = u32(nt, ddoff + 32), u32(nt, ddoff + 36)
        f.seek(opt + optsz); raw = f.read(40 * nsec)
        end = max((u32(raw, i * 40 + 20) + u32(raw, i * 40 + 16)) for i in range(nsec))
        csum = u32(nt, 24 + 64)
    print(f"file={path} size={size} checksum=0x{csum:08x}")
    print(f"cert_off=0x{sec_off:x} cert_size={sec_size} sections_end=0x{end:x}")
    if sec_off and sec_size:
        tail = size - (sec_off + sec_size)
        print(f"[!] 证书表之后仍有 {tail} 字节，签名不覆盖" if tail > 0 else "[+] 证书表位于文件末尾")
    elif sec_off == 0:
        print("[!] Security 目录为空：签名可能被整段剥离")

for p in sys.argv[1:]:
    probe(p)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把验签通过当成「文件未改」 | 证书表后追加了数据仍通过 | 算 `size-(certOff+certSize)`，非零即未覆盖 |
| 把 `rekor-cli` 查不到当成「没签过」 | v2 分片或私有日志也查不到 | 先 `cosign initialize` 拉 TUF，比 `logId` |
| 把 provenance 通过当成「源码可信」 | 证明只绑定 digest 与 builder | 拉 commit 做可复现构建或二进制 diff |
| 用本地时间验时间戳 | 时区/时钟偏差导致误判过期 | 只看 token 内 TSA 时间与证书有效期 |
| 只比 hex 哈希 | base64 digest 被当作不同值 | 统一编码后比较，注意 `sha256:` 前缀 |
| 认为 `jarsigner` 通过即全量签名 | 未签名条目照常加载 | 逐节查 `MANIFEST.MF` 的 digest |
| 忽略 PE 校验和被清零 | 常是打包/改写工具的副作用 | 用 `signtool` 与 `pefile` 双验，不单看 checksum |
| 把 mtime 当成编译时间 | 解包会重置 mtime | 查 `$UsnJrnl`、构建缓存或 tar 头 |

## 进阶方向

1. **可复现构建的对抗**：`SOURCE_DATE_EPOCH`、`-ffile-prefix-map` 与容器层哈希如何被用来制造「同哈希不同源码」的错觉（未验证：需按具体工具链实测）。
2. **透明日志监控**：用 `rekor-monitor` 对特定 identity 做持续监控，把「首次出现」变成告警而非事后取证。
3. **PQC 迁移窗口**：Sigstore 已公开提到 PQC 会带来客户端破坏性变更，签名算法的迁移期会出现「新旧并存」的验证歧义。
4. **证明的语义空洞**：SLSA 只约束构建，不约束源码评审；如何用 `resolvedDependencies` 的缺失反推「依赖被内联」。
5. **Windows 目录签名的批量比对**：`Get-AuthenticodeSignature` 对 catalog 的判定与文件哈希的偏差（未验证：依赖 catalog 版本）。
6. **供应链题的反向出题**：给定五层证据，构造「只有一层矛盾」的最小题目，训练单点定位而非全面怀疑。

## 参考来源

- [RFC 3161: Time-Stamp Protocol (TSP)](https://www.rfc-editor.org/rfc/rfc3161) （访问于 2026-12-14）
- [Microsoft Learn: Authenticode](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode) （访问于 2026-12-14）
- [Microsoft Learn: SignTool.exe](https://learn.microsoft.com/en-us/dotnet/framework/tools/signtool-exe) （访问于 2026-12-14）
- [Sigstore Blog: Rekor v2 GA](https://blog.sigstore.dev/rekor-v2-ga) （访问于 2026-12-14）
- [Sigstore Blog: sigstore.dev and Rekor evolution（2026-06-28）](https://blog.sigstore.dev/rekor-evolution) （访问于 2026-12-14）
- [SLSA Specification v1.1: Provenance](https://slsa.dev/spec/v1.1/provenance) （访问于 2026-12-14）
- [in-toto Attestation Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) （访问于 2026-12-14）
- [sigstore/cosign](https://github.com/sigstore/cosign) （访问于 2026-12-14）
- [slsa-framework/slsa-verifier](https://github.com/slsa-framework/slsa-verifier) （访问于 2026-12-14）
