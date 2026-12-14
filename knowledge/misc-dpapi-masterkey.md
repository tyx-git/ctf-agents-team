---
title: "CTF Misc - DPAPI 主密钥与凭据解封"
categories: ["misc"]
topics: ["dpapi", "masterkey", "cryptunprotectdata", "credential-manager", "sid", "backup-key"]
signals: ["%APPDATA%\\Microsoft\\Protect\\<SID> 下出现新的 GUID 文件或 Preferred 的 mtime 变化", "Security 日志出现 4693（DPAPI master key 恢复尝试），带 MasterKeyId 字段", "%LOCALAPPDATA%\\Microsoft\\Credentials 或 Vault 目录被批量复制", "文件中出现 01 00 00 00 + df9d8cd0-1501-11d1-8c7a-00c04fc297eb 的 DPAPI blob 头", "同一用户目录下 Protect 与 Credentials 被一起打包，但 SECURITY/SYSTEM hive 缺失", "Chrome/Edge 的 Local State 中 os_crypt.encrypted_key 被单独取出", "域内 SECURITY hive 被导出，随后出现 G$BCKUPKEY_* 的解析痕迹", "解出的 hash 无法打开同机 master key，或换机器后解封失败"]
load_when: "加载本文的条件：题目给出 Protect 目录、Credential/Vault 文件、浏览器 Local State 或域内 SECURITY hive，要求判断 DPAPI 密钥链哪一层缺失、用口令或备份密钥解封、并解释 4693 与文件访问证据时。"
---

# CTF Misc - DPAPI 主密钥与凭据解封

> **适用版本**：Windows 10 1809–11 25H2 / Server 2019–2025；master key 文件 v1/v2 布局自 Win8 起稳定；域备份密钥路径在 2016 功能级别以上一致。
> **最后更新**：2026-12-14
> **覆盖**：master key 文件与 Preferred 的关系、DPAPI blob 头解析、口令/域备份密钥/DPAPI_SYSTEM 三条解密输入、Credential/Vault/浏览器消费者与 4693 取证。
> **参考**：Microsoft Learn 的 CryptProtectData/CryptUnprotectData 与 DPAPI 审计事件文档（4693 页含 master key 路径与字段）、mimikatz/pypykatz/impacket 的开源实现。
> **边界**：与 `knowledge/misc-browser-forensics.md` 分工：那篇讲浏览器库文件（History/Cookies/Login Data）的字段与时间线，本文讲这些库背后的 DPAPI 密钥链与解封条件；与 `knowledge/misc-password-cracking.md` 的分工是：那篇讲 hash 的离线爆破，本文只讨论「拿到口令之后怎么解」。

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

1. **Protect 目录结构**：`%APPDATA%\Microsoft\Protect\<SID>\` 下有一组无扩展名的 GUID 文件（每个 400–500 字节左右）加一个 `Preferred`；`<SID>` 是用户的字符串 SID，不是用户名。
2. **Preferred 语义**：`Preferred` 按行列出当前用户可用的 master key GUID；题目里它常被删掉，只留 GUID 文件——此时要靠 blob 头里的 `guidMasterKey` 反查哪个文件。
3. **blob 头**：任何 `CryptProtectData` 产物前 4 字节是 `01 00 00 00`，紧跟 16 字节 provider GUID `df9d8cd0-1501-11d1-8c7a-00c04fc297eb`；用 `Format-Hex -Count 32` 一眼可辨。
4. **Credential 文件**：`%LOCALAPPDATA%\Microsoft\Credentials\*`（每用户）与 `%APPDATA%\Microsoft\Credentials\*`（漫游/旧版），文件名是随机串，内容首部含 target 名与 DPAPI blob。
5. **Vault 文件**：`%LOCALAPPDATA%\Microsoft\Vault\<GUID>\Policy.vpol` 与 `*.vcrd`；`Policy.vpol` 内含 VAULT_SCHEMA 与受保护字段，整目录被复制是最常见残留。
6. **浏览器侧**：Chrome/Edge 的 `Local State` 里 `os_crypt.encrypted_key` 是 base64，解码后以 ASCII `DPAPI` 开头再接 blob；`Login Data`/`Cookies` 的 v80+ 记录用 AES-GCM，密钥来自该 blob。
7. **审计事件**：开启「审核 DPAPI 活动」后，域内或本机出现 `4693`（master key 恢复尝试，字段含 `MasterKeyId`、`RecoveryServer`）；`4694`/`4695` 只在 blob 带 `CRYPTPROTECT_AUDIT (0x10)` 时才记。
8. **旁路材料**：SECURITY hive 的 `Policy\Secrets\DPAPI_SYSTEM`、`G$BCKUPKEY_PREFERRED`、`G$BCKUPKEY_<GUID>` 被导出，说明攻击者走的是「不猜口令」的路径。
9. **跨机失败**：把 Protect 目录整体拷到另一台机器后解封失败，说明 master key 绑定的是原机的用户口令/SID，不是文件本身。
10. **时间线矛盾**：Protect 目录的 mtime 早于 Credentials 的读取时间，但 4693 出现在读取之前，说明有第三份材料（备份密钥或内存中的已解封 key）参与。

## 核心知识点

### 三层密钥链：口令 → master key → 数据 blob

DPAPI 不是「一个密码加密一个文件」，而是三段式：

| 层 | 存放位置 | 保护者 | 作用 |
| --- | --- | --- | --- |
| 用户口令派生密钥 | 不落盘 | 用户口令（UTF-16LE 的 SHA1 → PBKDF2） | 解开 master key |
| master key（64 字节随机） | `%APPDATA%\Microsoft\Protect\<SID>\<GUID>` | 上层的口令派生密钥，或域备份密钥 | 解开具体 blob |
| 数据 blob | 各应用目录（Credentials/Vault/浏览器） | 某个 master key（头里记 GUID） | 实际密文 |

- master key 文件头大致是：`DWORD 版本`、`GUID`、`DWORD flags`、带长度前缀的描述串、`ALG_ID`、迭代次数、salt、HMAC 相关字段，之后才是「被口令派生密钥加密的 master key」本体；具体字段顺序以 `[MS-DPAPI]` 与实测为准，不要按固定绝对偏移硬编码。
- blob 头（`[MS-DPAPI]` 2.2.1）字段顺序固定为：`dwVersion`、`guidProvider`、`dwMasterKeyVersion`、`guidMasterKey`、`dwFlags`、`dwDescriptionLen` + 描述、`algCrypt` 及其参数、`algHash`、`dwDataLen` + 密文、HMAC。
- 因此「解题缺什么」可以精确定位：有 blob 无 master key → 缺中间层；有 master key 无口令 → 缺第一层；两者都有但跨机 → 绑定了别的 SID/口令。
- `CRYPTPROTECT_LOCAL_MACHINE (0x4)` 的 blob 用机器作用域密钥（SYSTEM 的 master key），与用户 Protect 目录无关；题目里给的是 `S-1-5-18` 时先分清这一点。
- 版本差异：v1 常见 DES/3DES + SHA1，v2（Win8 起）为 AES-256-CBC + HMAC-SHA512；`algCrypt` 字段直接告诉你走哪条。

### master key 文件与 Preferred 的解析要点

- `Preferred` 不是密钥，只是「用哪个」的提示；新版以 base64 编码按行存放 GUID，需要解码后还原成 `xxxxxxxx-xxxx-...` 形式再与文件名比对（编码细节随版本有差异，以实测为准）。
- 文件名就是 master key 的 GUID（大写、带连字符）；blob 头里的 `guidMasterKey` 与之逐字对应，这是唯一可靠的匹配键。
- 一枚用户可能同时存在多枚 master key：老 key 用于旧 blob，新 key 在改密后生成。只解一枚就断言「解不出」是常见错误。
- 改密会重加密 master key，但不会改 GUID；因此「同一个 GUID 在不同时间点的文件内容不同」是正常现象，比对时要看 mtime 而不是名字。
- 域用户的 master key 还可由域备份密钥解开；本地用户没有这条路，只能靠口令或已解封的内存副本。
- 备份：`Protect` 目录里还可能出现 `BK-<GUID>` 形式的备份密钥文件（配合密码重置盘），题目里出现 `BK-` 时应优先考虑「用备份密钥而不是口令」。

### 凭据消费者：Credential Manager、Vault 与浏览器

- **Credential Manager**：`CredEnumerate` 读的是 `%LOCALAPPDATA%\Microsoft\Credentials` 下的 blob，结构是「头 + target 名 + DPAPI blob」；`cmdkey /list` 只显示 target，不显示密文。
- **Vault**：`Policy.vpol`（schema + 策略）与 `*.vcrd`（条目）分开存放；每个条目的 secret 字段是独立 DPAPI blob，解封需要同一用户的 master key。
- **Chromium 系**：`Local State` 的 `os_crypt.encrypted_key` 解出 32 字节 AES key 后，才能解 `Login Data`/`Cookies` 的 v80+ 记录；这台机器的 DPAPI 只保护那把 key，不保护每条记录。
- **Chrome 127（2024-07）起的 App-Bound Encryption**：cookie 的加密密钥改为由提权服务绑定应用身份保护，`Local State` 里的 `app_bound_encrypted_key` 不能用「当前用户 DPAPI 解封 + AES-GCM」的老路径直接还原。2024–2026 的题若给的是 127+ 的 profile，要么给了解密服务侧材料，要么题目本意就是考「老脚本为什么失效」。
- **Firefox**：`key4.db` + `logins.json` 走 NSS，不是 DPAPI；把 Firefox 当 DPAPI 题做会全盘走错。
- **Windows Hello / NGC**：`%LOCALAPPDATA%\Microsoft\Ngc` 里的容器由 TPM/PIN 保护，复制到别的机器即失效，不属于「有口令就能解」的 DPAPI 路径。

### 两条旁路：域备份密钥与 DPAPI_SYSTEM

- **域备份密钥**：域控上每个域有一对 RSA 密钥，私钥以 LSA secret 形式存在 `SECURITY\Policy\Secrets\G$BCKUPKEY_PREFERRED` 与 `G$BCKUPKEY_<GUID>`；它能把任意用户的 master key 解开，无需用户口令。
- 使用前提是「SECURITY hive + SYSTEM hive（取 bootkey）」；只给 SECURITY 时 `Policy\Secrets` 里的密文解不开，这是 CTF 里最常见的缺失项。
- 导出后的私钥通常是 PVK 格式；工具链把 PVK 与 master key 文件配对即可解密，不需要域内在线。
- **DPAPI_SYSTEM**：`Policy\Secrets\DPAPI_SYSTEM` 里存的是机器密钥与 SYSTEM 用户密钥；`CRYPTPROTECT_LOCAL_MACHINE` 的 blob、部分服务账户凭据靠它。
- **已解封缓存**：LSASS 会缓存解开的 master key；拿到 LSASS 内存时可以跳过口令这一层（与 `knowledge/misc-lsass-manual-rebuild.md` 的重建结果互补）。
- 判据：题目给了 `ntds.dit` 但没给 SECURITY，走不通备份密钥；给了 SECURITY+SYSTEM 但没给 Protect，也走不通——两条材料必须成对。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 版本/年份锚点与判据 |
| --- | --- | --- |
| master key v1/v2 文件格式 | 仍然成立 | 2023–2026 的 Win10/Win11/Server 均沿用；v2 为 AES-256 + HMAC-SHA512 |
| 用户口令解 master key | 条件可用 | 需要口令或其等价派生输入；单有 NTLM 哈希通常不够（DPAPI 取的是口令的 SHA1） |
| 域备份密钥旁路 | 仍然成立 | 需 SECURITY+SYSTEM 成对；2023–2026 域内 `G$BCKUPKEY_*` 的读取是重点监控项 |
| `DPAPI_SYSTEM` 解机器作用域 | 条件可用 | 只覆盖 `CRYPTPROTECT_LOCAL_MACHINE` 与 SYSTEM 账户；用户 blob 不适用 |
| Chromium 老路径（Local State + AES-GCM） | 窗口收窄 | Chrome 127（2024-07）引入 App-Bound Encryption，cookie 密钥不再由纯 DPAPI 保护 |
| 4694/4695 审计事件 | 条件可用 | 仅当调用方传 `CRYPTPROTECT_AUDIT (0x10)`；未传就只有 4693 与文件访问证据 |
| WDigest 明文 → 直接取口令 | 已失效 | Win8.1/Server 2012 R2 起默认关闭，2024 后基本不可见 |
| LSASS 直读拿已解封 key | 已失效（新装机） | Win11 22H2+ 默认 LSA 保护与 Credential Guard，改走离线镜像 |

判断顺序：先看材料是否成对（Protect + 口令 / SECURITY + SYSTEM），再看目标是 Chrome 127+ 还是旧版，最后才决定是否需要内存镜像。

### 检测与取证：4693、文件访问与进程链

- **4693(S,F)**：子类别「Audit DPAPI Activity」，字段有 `SubjectUserSid`、`MasterKeyId`、`RecoveryReason`、`RecoveryServer`；正常域机在改密/漫游时会偶发，异常点是「同一 MasterKeyId 高频恢复」或「RecoveryServer 指向非域控」。
- **4694/4695**：分别对应「对可审计保护数据执行保护/解除保护」，只有带审计标志的 blob 才产生；解题时若见到它们，说明调用方显式要求审计。
- **文件访问**：`Protect` 目录与 `Credentials` 目录的读取本身不产生默认事件，需要 SACL + `4663`；没有 SACL 时只能靠 `Sysmon 11 (FileCreate)` 看「有没有新文件被写出」。
- **进程链**：`cmdkey.exe`、`vaultcmd.exe`、`rundll32 keymgr.dll` 是合法消费者；非系统目录的进程读 `Protect` 目录才是信号。
- **产物侧**：解封后的明文常被写成 `.txt/.json`；`Sysmon 11` + 文件熵值可以定位落盘点。
- **浏览器侧**：`Local State` 与 `Login Data` 被复制到临时目录，通常是「先拷后解」的工具行为；对应进程的命令行里常带 `--user-data-dir`。

### 解密输入的边界：口令、哈希与备份密钥

- master key 的密钥派生输入是**口令**（UTF-16LE 编码后 SHA1，再 PBKDF2 加盐迭代）；这解释了为什么「只有 NTLM 哈希」时常解不开用户 master key。
- 例外与替代：SYSTEM 作用域可用 `DPAPI_SYSTEM`；域用户可用备份密钥；活体可用 LSASS 内的已解封缓存。三条路都不需要口令。
- 若题目只给 NTLM 哈希：先在题目环境里找口令来源（配置文件名、脚本、浏览器保存的密码），或用哈希做横向后从目标机内存取缓存；把哈希直接喂给 master key 解密工具通常报「decrypt failed」。
- 口令正确但解封仍失败，常见原因是 SID 不匹配（把别的用户 Protect 目录当成本用户的）；工具参数里的 `SID` 必须是目录名那个字符串。
- 一个实用判据：同一 SID 下多枚 master key，逐枚尝试直到 blob 的 `guidMasterKey` 命中；不要在第一枚失败时就下结论。

## 攻击链与解题流程

### Step 1：清点材料，判断缺哪一层

**目的**：先建立「blob / master key / 解密输入」三者的对应关系，避免一上来就跑解密工具。

**命令**：

```powershell
# 只读：枚举 Protect、Credentials、Vault 与浏览器 profile
$sid = (New-Object System.Security.Principal.NTAccount($env:USERNAME)).Translate([System.Security.Principal.SecurityIdentifier]).Value
Get-ChildItem "$env:APPDATA\Microsoft\Protect\$sid" -Force -ErrorAction SilentlyContinue |
  Select-Object Name, Length, LastWriteTime
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Credentials" -Force -ErrorAction SilentlyContinue |
  Select-Object Name, Length, LastWriteTime
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Vault" -Recurse -Force -ErrorAction SilentlyContinue |
  Select-Object FullName, Length
```

```powershell
# 只读：确认哪些文件是 DPAPI blob（前 20 字节含 provider GUID）
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Credentials" -File -ErrorAction SilentlyContinue |
  ForEach-Object { $b = [IO.File]::ReadAllBytes($_.FullName)[0..31]; [pscustomobject]@{ Name=$_.Name; Head=($b -join ' ') } }
```

**失败分支**：

- `Protect\<SID>` 不存在：用户从未用过 DPAPI，或题目给的是 SYSTEM/服务账户的 profile（`C:\Windows\System32\config\systemprofile\...`）。
- 目录存在但只有 `Preferred` 没有 GUID 文件：master key 被删除或题目只给了提示文件，此时只能走备份密钥或内存缓存。
- `Credentials` 为空但 `cmdkey /list` 有条目：条目可能落在 `%APPDATA%\Microsoft\Credentials`（漫游路径），换目录再找。

### Step 2：解析 blob 头，锁定 master key GUID

**目的**：从任意一个 blob 里读出 `guidMasterKey`，把「要解哪个文件」变成确定值。

**命令**：

```powershell
# 只读：打印 blob 头字段（脚本见「工具与脚本模板」）
python .\dpapi_blob_info.py "$env:LOCALAPPDATA\Microsoft\Credentials"
```

```text
file=DF01A2...  version=1 provider=df9d8cd0-1501-11d1-8c7a-00c04fc297eb
masterkey=3f2a1c9e-5b7d-4e21-9a3c-8d1f0b6e2a44 flags=0x0 desc=Windows Credential Manager
```

**失败分支**：

- 输出 `not a dpapi blob`：前 4 字节不是 1，可能是 Chromium 的 v10/v11 前缀（`v10`/`v11` 是 AES-GCM 记录，不是 DPAPI blob）。
- provider GUID 不是 `df9d8cd0-...`：说明是第三方 provider 或文件被截断；按原始字节打印再判断。
- `desc` 是乱码：`dwDescriptionLen` 被读成字符数而不是字节数，注意该字段是字节长度。

### Step 3：拿到解密输入（口令 / 备份密钥 / 内存缓存）

**目的**：明确本轮用哪条链，准备且只准备这一条链所需的材料。

**命令**：

```powershell
# 只读：判断是否有域备份密钥材料（需要 SECURITY + SYSTEM 两个 hive）
reg save HKLM\SECURITY .\SECURITY.hiv /y
reg save HKLM\SYSTEM   .\SYSTEM.hiv /y
Get-Item .\SECURITY.hiv, .\SYSTEM.hiv | Select-Object Name, Length
```

```powershell
# 只读：确认 SYSTEM 作用域材料是否存在（DPAPI_SYSTEM）
python .\dpapi_lsa_secrets.py --security .\SECURITY.hiv --system .\SYSTEM.hiv --filter DPAPI_SYSTEM
```

**失败分支**：

- `reg save` 报 `拒绝访问`：需要 SYSTEM 权限；CTF 里通常直接给 hive 文件，跳过此步。
- 只有 `SECURITY.hiv`：`Policy\Secrets` 的密文需要 bootkey，缺 SYSTEM 解不开，报「LSA key not found」——回到题目找 SYSTEM。
- 有口令但工具报 `decrypt failed`：核对 SID 字符串与 master key 文件名，不要把 `S-1-5-21-...` 写成用户名。

### Step 4：解 master key 并导出

**目的**：把 `Protect\<SID>\<GUID>` 变成 64 字节明文 master key，作为后续解 blob 的输入。

**命令**：

```powershell
# 只读：离线解 master key（参数以工具 --help 为准；此处仅示意参数形状）
python -m pypykatz dpapi masterkey ".\Protect\S-1-5-21-...\3f2a1c9e-5b7d-4e21-9a3c-8d1f0b6e2a44" `
  --sid "S-1-5-21-..." --password "<用户口令>" > .\mk.json
```

```powershell
# 只读：用域备份密钥（PVK）解同一枚 master key
python -m impacket.dpapi masterkey --pvk .\backup.pvk `
  --masterkey ".\Protect\S-1-5-21-...\3f2a1c9e-5b7d-4e21-9a3c-8d1f0b6e2a44" > .\mk_bk.json
```

**失败分支**：

- 报 `invalid masterkey` / `HMAC mismatch`：口令错、SID 错，或该文件是 `BK-` 备份密钥而不是 master key。
- 用备份密钥时报 `not a RSA private key`：PVK 导出的是公钥或格式不对；重新导出私钥（带私钥的 PVK）。
- 解出的 key 长度不是 64 字节：命中了 pref 文件或截断文件，确认输入是 GUID 文件名那个。

### Step 5：解 blob 并做交叉验证

**目的**：把 master key 用于真实 blob，验证解出的凭据与题目其他证据（登录日志、浏览器记录）一致。

**命令**：

```powershell
# 只读：解 Credential 文件，打印 target 与用户名（不打印完整明文）
python -m pypykatz dpapi credential ".\Credentials\DF01A2..." --masterkey .\mk.json |
  Select-String -Pattern 'target|username|password' -Context 0,0
```

```powershell
# 交叉验证：同一 master key 能否解开另一类 blob（Vault 或 Local State）
python -m impacket.dpapi unprotect -file ".\Vault\...\Policy.vpol" -masterkey .\mk.json 2>&1 |
  Select-Object -First 5
```

**失败分支**：

- 解出的用户名与 4624 里的账户不一致：master key 属于另一个 profile，注意同一台机器多用户。
- `Policy.vpol` 解不开但 Credential 能解：Vault 的 secret 字段有独立的 blob，需要按条目逐个解，不是整文件解。
- 全部成功但明文是乱码：字段是 UTF-16LE，工具默认按 UTF-8 输出时会出现 `\x00` 间隔，按字节重新解码。

## 常见变体与绕过

### 变体 1：只给 Protect 目录，不给口令

材料不完整，正确解法是判断「缺第一层」，转而从题目其它位置找口令（脚本、配置文件、浏览器保存项）或说明该题不可解。

### 变体 2：给 SECURITY + SYSTEM，不给 Protect

备份密钥能解 master key，但没有 master key 文件就无从下手；此时要么从 ntfs 未分配空间恢复 `Protect` 目录，要么改用 `DPAPI_SYSTEM` 解机器作用域 blob。

### 变体 3：`BK-` 备份密钥文件

用户做过「密码重置盘」时会生成备份密钥；此时不需要用户口令，直接用备份密钥文件解 master key，检测点是 `Protect` 目录里多出的 `BK-` 条目。

### 变体 4：Chrome 127+ 的 App-Bound Encryption

cookie 密钥由服务侧保护，老脚本「Local State → DPAPI → AES-GCM」直接失败；题目若考这个，重点在解释「为什么 2024-07 之后失效」以及还有哪些数据仍可用旧路径（如保存的密码）。

### 变体 5：Edge/Chromium 的 v10/v11 前缀

`v10`/`v11` 是 Chromium 自己的记录前缀，不是 DPAPI 版本号；把它当 blob 头去解析会得到错误的 provider GUID。

### 变体 6：Firefox 的 NSS 路径

`key4.db` + `logins.json` 与 DPAPI 无关；正确解法是 NSS 的 `pkcs11` 解密，检测点也完全不同（没有 Protect 目录访问）。

### 变体 7：SYSTEM 上下文里解

以 SYSTEM 运行工具时，`%APPDATA%` 变成系统 profile 的路径；很多人「解不开」其实是读错了目录，`Protect\S-1-5-18` 才是目标。

### 变体 8：跨机器复制后解封

master key 与用户口令/SID 绑定，拷到另一台机器必须同时伪造 SID 与口令；否则只能走备份密钥。题目常以此考「DPAPI 不是文件级加密」。

### 变体 9：从 LSASS 缓存跳过口令

拿到 LSASS 内存（见 LSASS 篇）后直接取已解封的 master key 或 Kerberos 票据，绕过第一层；检测面从「读 Protect」变成「读 lsass」。

### 变体 10：只给 4693 日志与一段 blob

不给任何密钥文件，考的是「从事件字段反推 MasterKeyId 与恢复来源」；此时答案应落在取证结论而不是解出明文。

## 工具与脚本模板

1. **mimikatz**：`dpapi::masterkey`、`dpapi::cred`、`dpapi::blob`、`dpapi::backupkey`，参数以模块内 `::` 帮助为准。
2. **pypykatz**：`dpapi masterkey`、`dpapi credential`，纯 Python，便于在 Linux 上跑。
3. **Impacket**：`dpapi.py masterkey|unprotect|backupkeys`，适合处理 PVK 与域备份密钥。
4. **hashcat**：有 DPAPI masterkey 模式，可用于「已知密文 + 弱口令」场景；模式编号以 `hashcat --help` 为准。
5. **secretsdump.py**：`-sekurlsa`/`-just-dc` 侧取材料，配合 SECURITY/SYSTEM 使用。
6. **reg.exe**：`reg save HKLM\SECURITY`、`reg save HKLM\SYSTEM`，离线取 hive 的标准入口。
7. **cmdkey / vaultcmd**：合法消费者，用来确认 target 名与条目存在性（不显示密文）。
8. **Sysinternals Autoruns/Procmon**：观察 `rundll32 keymgr.dll`、`vaultcmd` 的加载与文件访问。
9. **Volatility 3**：`windows.registry.hivelist`、`windows.hashdump`，从内存镜像取 hive 与缓存。
10. **Chrome/Edge 取证脚本**：读 `Local State` 与 `Login Data`，注意 127+ 的 ABE 分支。
11. **YARA**：对可疑文件扫 DPAPI provider GUID 与 master key 文件特征，快速分流。
12. **只读核查脚本**（Python，解析 DPAPI blob 头并打印 master key GUID）：

```python
#!/usr/bin/env python3
"""dpapi_blob_info.py：只读扫描目录下的 DPAPI blob，打印 master key GUID 与描述。
不尝试解密，不写任何文件。"""
import os
import struct
import sys
import uuid

PROVIDER = uuid.UUID("df9d8cd0-1501-11d1-8c7a-00c04fc297eb")


def parse(path):
    with open(path, "rb") as f:
        head = f.read(64)
        if len(head) < 48:
            return None
        version, = struct.unpack_from("<I", head, 0)
        if version != 1:
            return None
        provider = uuid.UUID(bytes_le=head[4:20])
        if provider != PROVIDER:
            return None
        mkver, = struct.unpack_from("<I", head, 20)
        masterkey = uuid.UUID(bytes_le=head[24:40])
        flags, = struct.unpack_from("<I", head, 40)
        dlen, = struct.unpack_from("<I", head, 44)
        desc = f.read(dlen).decode("utf-16-le", "replace") if dlen else ""
        return masterkey, mkver, flags, desc


def main(root):
    for dirpath, _, names in os.walk(root):
        for name in names:
            path = os.path.join(dirpath, name)
            try:
                info = parse(path)
            except OSError:
                continue
            if info:
                mk, mkver, flags, desc = info
                print("%-56s masterkey=%s mkver=%d flags=0x%x desc=%r"
                      % (path[-56:], mk, mkver, flags, desc))


if __name__ == "__main__":
    main(sys.argv[1])
```

> 脚本只读文件头并打印字段；遇到 Chromium 的 `v10`/`v11` 记录会自然跳过，因为版本字段不是 1。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把用户名当 SID | 工具报 SID 不匹配 | Protect 目录名是字符串 SID | 用 `Translate([SecurityIdentifier])` 求 SID |
| 只解一枚 master key | 个别 blob 解不开 | 用户有多枚 key，blob 头指定了哪枚 | 按 blob 的 `guidMasterKey` 逐个匹配 |
| 用 NTLM 哈希解 master key | `decrypt failed` | 派生输入是口令的 SHA1，不是 NTLM | 换口令、备份密钥或 LSASS 缓存 |
| 只有 SECURITY 没有 SYSTEM | `LSA key not found` | `Policy\Secrets` 需要 bootkey | 补 SYSTEM hive，或改走内存镜像 |
| 把 `v10` 当 blob 头 | provider GUID 对不上 | Chromium 记录前缀不是 DPAPI 版本 | 按前 4 字节与 provider GUID 双重判断 |
| 用 Chrome 老路径解 127+ cookie | AES-GCM 校验失败 | 2024-07 起 App-Bound Encryption | 查 `Local State` 是否有 `app_bound_encrypted_key` |
| 以 SYSTEM 跑工具 | 找不到 Protect 目录 | `%APPDATA%` 指向系统 profile | 显式指定 `C:\Windows\System32\config\systemprofile\...` |
| 把 `Preferred` 当密钥 | 解出长度不对的内容 | 它只是 GUID 列表 | 输入必须是 GUID 命名的 master key 文件 |
| 以为 4694/4695 一定会有 | 日志里只有 4693 | 仅 `CRYPTPROTECT_AUDIT` 的 blob 才记 | 检查调用方是否传 0x10 标志 |
| 忽略 Vault 的分散结构 | `Policy.vpol` 解出空 | secret 字段是独立 blob | 按 `*.vcrd` 条目逐个解 |

## 进阶方向

- **master key 版本对照**：收集 19041/22621/26100 的样本，验证 v1/v2 头字段与迭代次数的实际差异，做一张解析表。
- **域备份密钥的离线链**：从 SECURITY+SYSTEM 到 PVK 再到任意用户 master key，把每步的失败码整理成排错手册。
- **Chrome ABE 的边界**：确认 127+ 之后哪些数据仍走纯 DPAPI（保存的密码、autofill），哪些不再走。
- **DPAPI 与 Credential Guard**：研究 CG 开启时「已解封 key 是否还在 LSASS」，解释为什么内存路径也会失效。
- **审计可见性实验**：开启「审核 DPAPI 活动」后，对比正常应用与批处理解封在 4693/4694/4695 上的差异。
- **CTF 出题**：给 Protect 目录 + 一份 4693 日志 + 一个跨机复现失败的说明，要求选手写出「缺哪一层」的结论。

## 参考来源

1. [Microsoft Learn — CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)（访问于 2026-12-14）
2. [Microsoft Learn — CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata)（访问于 2026-12-14）
3. [Microsoft Learn — 4693(S, F): Recovery of data protection master key was attempted](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4693)（访问于 2026-12-14）
4. [Microsoft Learn — CNG DPAPI 概览](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi)（访问于 2026-12-14）
5. [MITRE ATT&CK — T1555 Credentials from Password Stores](https://attack.mitre.org/techniques/T1555/)（访问于 2026-12-14）
6. [gentilkiwi/mimikatz](https://github.com/gentilkiwi/mimikatz)（访问于 2026-12-14）
7. [skelsec/pypykatz](https://github.com/skelsec/pypykatz)（访问于 2026-12-14）
8. [fortra/impacket](https://github.com/fortra/impacket)（访问于 2026-12-14）
