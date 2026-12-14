---
title: "CTF Misc - LSA Secrets 离线读取"
categories: ["misc"]
topics: ["SECURITY hive 解析", "bootkey 推导", "PolEKList 解密", "DPAPI_SYSTEM 机器密钥", "服务账户口令取证"]
signals: ['题面或镜像给出 SECURITY 与 SYSTEM hive（或 reg export 的 .hiv）', 'SECURITY\Policy\Secrets 下出现 CurrVal/OldVal/CupdTime 结构', 'Policy\PolEKList 或 Policy\PolSecretEncryptionKey 存在', 'SYSTEM\CurrentControlSet\Control\Lsa 下 JD/Skew1/GBG/Data 的类名可读', 'secretsdump 输出含 $MACHINE.ACC、DPAPI_SYSTEM 或 _SC_ 条目', 'hive 头 regf 的 Sequence1/Sequence2 不相等，旁边有 .LOG1/.LOG2', '服务以域账户运行，服务配置 StartName 指向域用户', '解出的 DPAPI_SYSTEM 为 44 字节（4 字节头 + 20 + 20）']
load_when: "题目给出 SECURITY/SYSTEM hive、注册表导出、bootkey 或 DPAPI 机器密钥，需要离线解出 LSA secret、服务账户口令与机器密钥时加载。"
---

# CTF Misc - LSA Secrets 离线读取

> **适用版本**：Windows XP/2003–11 25H2 与 Server 2003–2025；`PolRevision` 1.9（Vista 起）与 1.10（Win7 起）的加密结构不同，XP/2003 为旧的 MD5+RC4/DES 结构，具体以目标镜像实测为准
> **最后更新**：2026-12-14
> **覆盖**：SECURITY hive 的 `Policy\Secrets` 布局、SYSTEM 四个 class 名推导 bootkey、`PolEKList` 的 AES-256 解密、`CurrVal` 结构、`DPAPI_SYSTEM` 与服务账户 secret、hive 日志重放与时间线对账
> **参考**：Passcape 的 LSA Secrets 分析、Impacket、mimikatz、regipy、Volatility 3、Microsoft CNG DPAPI 文档
> **边界**：本文只讲「离线 SECURITY hive 里的 LSA secrets」；LSASS 进程内存读取的三条句柄面（`OpenProcess`、`PssCaptureSnapshot`、`VirtualQueryEx`+`NtReadVirtualMemory`）见 `knowledge/misc-lsass-manual-rebuild.md` 与 `knowledge/misc-psscapturesnapshot-lsass.md`，两者证据形态与工具链不同，不要混用结论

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

LSA secrets 题的现场通常只有两个没有扩展名的 hive 文件（`SECURITY`、`SYSTEM`）和一句「找出服务账户口令」。先确认 hive 完整、版本可辨，再决定用工具一键出结果还是手算 bootkey。

1. 题面给的是 `SECURITY` 与 `SYSTEM`（常见于 `C:\Windows\System32\config\` 的拷贝），或 `reg export` 出来的 `.hiv`/`.reg`；只有 `SECURITY` 而没有 `SYSTEM` 时，bootkey 必须另行给出或从内存镜像取。
2. `SECURITY\Policy\Secrets` 下有若干子键，每个子键含 `CurrVal`、`CupdTime`、`OldVal`、`OupdTime`、`SecDesc`；hive 不干净时还会多一个 `PolMod`。
3. `SECURITY\Policy\PolEKList`（Vista 起）或 `SECURITY\Policy\PolSecretEncryptionKey`（Vista 前）存在，前者是「可多把钥匙」的新结构，后者是单一主密钥。
4. `SYSTEM\CurrentControlSet\Control\Lsa` 下的 `JD`、`Skew1`、`GBG`、`Data` 四个子键，其「类名」（class name）是 bootkey 的原始字节串；这四个键没有值，用注册表编辑器看「类」字段才读得到。
5. `secretsdump.py -security SECURITY -system SYSTEM LOCAL` 的输出里出现 `$MACHINE.ACC`、`DPAPI_SYSTEM`、`_SC_<服务名>` 这类条目名，说明解出的正是 LSA secret 集合。
6. hive 头（`regf`）里 `Sequence1` 与 `Sequence2` 不相等，或同目录存在 `SECURITY.LOG1/.LOG2`，说明有未重放的日志；直接用会读到旧快照。
7. 某个服务以域账户运行（`HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ObjectName` 或 `StartName` 指向 `CORP\svc`），对应 secret 名通常是 `_SC_<服务名>`。
8. 题面直接给出 16 字节 bootkey 的十六进制，或在镜像里放了 `SAM` 供交叉验证，说明预期是手算而不是一键工具。
9. `CupdTime` 是 FILETIME，能和 7045（服务安装）、4697、4624 类型 5 的时间对齐；时间对不上时优先怀疑日志未重放。
10. 解出的 `DPAPI_SYSTEM` 若是 44 字节（`0x2C`），结构应为 4 字节头 + 20 字节机器密钥 + 20 字节用户密钥；长度不对说明 key/IV 或填充用错了。
11. 题面给的是 `reg save HKLM\SECURITY` 的导出文件，或整盘镜像里 `config` 目录被单独打包；先看同目录有没有 `SYSTEM` 与 `.LOG1/.LOG2`，缺一个都会改变解法。
12. secret 数量明显偏少（新系统通常含 `DPAPI_SYSTEM`、若干 `_SC_*`、`NL$KM`），说明 hive 被裁剪或导出时权限不足，结论只能限定在「已解出的部分」。

## 核心知识点

### 存储布局：SECURITY hive 与 Policy\Secrets

`SECURITY` 是独立 hive，默认只有 `SYSTEM` 权限可读，所以离线解析比在线读取更常见：

- 根下 `Policy` 容纳所有策略：`Secrets`（LSA secret）、`PolEKList`/`PolSecretEncryptionKey`（主密钥）、`PolAcDmS`、`PolPrDmS` 等（账户/主域策略）。
- `Policy\Secrets\<name>` 的默认值是该 secret 的名字；子值里 `CurrVal` 是当前密文，`OldVal` 是上一版密文，`CupdTime`/`OupdTime` 是对应的 FILETIME。
- `SecDesc` 是 secret 的安全描述符，`PolMod` 只在 hive 损坏/部分写入时出现，可用来判断镜像是否被强行断电。
- secret 名字有约定：`_SC_<service>` 是服务账户口令，`$MACHINE.ACC` 是机器账户口令（域控上才有），`DPAPI_SYSTEM` 是机器级 DPAPI 密钥，`NL$KM` 是缓存凭据加密密钥。
- 值都是 `REG_BINARY`，`CurrVal` 的前若干字节是版本/钥匙标识，不是纯密文；直接拿整段做 AES 解密必然失败。

判读顺序：先确认 `Policy\Secrets` 存在（说明是 SECURITY hive 而非 SAM），再看有没有 `PolEKList`（决定用新结构还是旧结构），最后逐个 secret 解。

- `Policy\Secrets` 的默认值是该 secret 名；默认值为空但子键名可读时，仍以子键名为准。
- `CupdTime`/`OupdTime` 是 8 字节 FILETIME，换算时区差异会造成数小时错位，先统一到 UTC 再对齐事件。
- `SecDesc` 是自相对安全描述符，读 ACL 要先处理控制位；不读它也能解 secret，但取证题常追问「谁能读这个 secret」。
- `Policy` 下还有 `PolAcDmS`、`PolPrDmS` 等策略键，它们不是 secret，别当成口令来源。

### bootkey：从 SYSTEM 的四个 class 名到 AES 密钥

bootkey（又称 syskey）不是存在某个值里，而是藏在四个注册表键的「类名」中：

1. 读 `SYSTEM\CurrentControlSet\Control\Lsa\JD`、`Skew1`、`GBG`、`Data` 四个键的 class name（每段是十六进制字符串，如 `8d9a...`）。
2. 按 `JD + Skew1 + GBG + Data` 顺序拼接成 32 个十六进制字符（16 字节）。
3. 按固定的「置换表」（permutation）重排这 16 字节，得到 bootkey。
4. `bootkey` 本身不进 AES；Vista 起的 `PolEKList` 用 `SHA-256(bootkey)` 作为 AES-256 的密钥，XP/2003 则用 MD5+RC4 派生。

`ControlSet00x` 的选择取决于 `SYSTEM\Select\Current`；镜像里常有 `ControlSet001` 与 `ControlSet002`，选错会得到不同 bootkey。类名读取失败（返回空）通常是用普通 API 读了值而不是类，需要 `NtQueryKey` 或注册表解析库的 class 接口。

- 类名是大写十六进制字符串，拼接前去掉工具的 `0x` 前缀与空白。
- 置换表是固定的 16 字节索引数组，实现差异只在「读四个键的顺序」，结果应当唯一。
- bootkey 与本机 SYSTEM hive 绑定，换一台机器的 SYSTEM 去解同一份 SECURITY 必然失败——这是判断 hive 混用最快的方法。
- 镜像被裁剪、没有 `Select` 键时，按 `ControlSet001` 试；若解出乱码再试 `ControlSet002`，并把尝试记录写进结论。

### PolEKList 与 PolSecretEncryptionKey：两代结构

- **Vista 起（PolRevision 1.9/1.10）**：`Policy\PolEKList` 的默认值是一段二进制：4 字节版本、16 字节 key id、4 字节算法 ID、4 字节 flags，随后是密文。算法 ID `3` 对应 SHA-256 + AES-256；解密后再按内部结构取出真正的 LSA key（可有多把，按 key id 索引）。
- **Vista 前（PolRevision 1.7，XP/2003）**：`Policy\PolSecretEncryptionKey` 用 MD5(bootkey + 固定串) 派生 RC4 密钥解出主密钥，再用 DES 解 secret；这条链在现代镜像里基本绝迹，只出现在老题。
- 两代结构的共同点：bootkey 只用于解「主密钥」，主密钥再解每个 secret；所以 bootkey 错一位，所有 secret 都是乱码。
- `PolRevision` 存在 `Policy` 的默认值或 `Policy\PolRevision` 中，读到 `1.9`/`1.10` 就按新结构走，读到 `1.7` 按旧结构走；读不到时以「能否解出合理的 DPAPI_SYSTEM 长度」反推。
- `PolEKList` 头部的 4 字节版本若明显异常，多半是把 key id 当成了版本，回头核对偏移。
- key id 是 16 字节 GUID；secret 头部的 key id 必须能在列表里找到，找不到说明该 secret 由旧 key 加密，去 `OldVal` 里找。
- `PolSecretEncryptionKey` 时代的 RC4 密钥由 `MD5(bootkey + 固定盐)` 派生，盐值固定，不要与新版 `SHA-256(bootkey)` 混用。
- `PolEKList` 解出的明文里前 16 字节是二进制 key id，不是 GUID 文本；按字节读，别用 `strings` 找。
- 多把 LSA key 轮换期间，新 key 解 `CurrVal`、旧 key 解 `OldVal`；一把解不出全部 secret 是正常现象。
- 解出的 LSA key 是 32 字节 AES-256 密钥；长度不对说明选错 key id，或把密文当成了 key。
- 旧结构只有一把 key，`PolSecretEncryptionKey` 的值没有 key id 字段，套用新结构头会整体错位。
- 两代键同时存在时以 `PolEKList` 为准，`PolSecretEncryptionKey` 多为升级残留。

### CurrVal 解密：AES-256-CBC 与 secret 结构

新结构下每个 secret 的解密步骤固定：

1. 用 LSA key 解 `CurrVal`：`CurrVal` 去掉头部后的密文以 AES-256-CBC 解密，前 16 字节是 IV，尾部按 PKCS#7 去填充。
2. 解出的明文再按 secret 自身结构解析：前 4 字节是版本，随后是数据长度与内容；不同 secret 的载荷格式不同（字符串、二进制、DPAPI blob）。
3. 服务账户口令是可打印字符串，`DPAPI_SYSTEM` 是固定 44 字节结构，`NL$KM` 是 64 字节随机密钥，`$MACHINE.ACC` 是机器账户的密码材料。
4. 若 `CurrVal` 解不出可打印内容，改解 `OldVal`：轮换过程中旧值可能仍有效，题目也常把口令留在旧值里。
5. 工具（`secretsdump`/`mimikatz`）已封装上述步骤，但手算题要求写出 bootkey、LSA key、每个 secret 的中间值；只报最终口令通常拿不到分。

- `CurrVal` 的密文长度必须是 16 的倍数，否则先怀疑值被截断（hive 未重放时最常见）。
- `DPAPI_SYSTEM` 44 字节里前 4 字节是版本，后两段各 20 字节；把 20 字节当 UTF-16 解只会得到乱码。
- 服务账户口令解码前先按 PKCS#7 去填充，再按 UTF-16LE 转字符串，直接 `strings` 容易漏掉短口令。
- `NL$KM` 与 `$MACHINE.ACC` 是二进制材料，硬转字符串只会得到噪声，按 hex 保存再解释。

### 时效性：当前版本窗口与失效分层

| 状态 | 判定依据 | 2023–2026 锚点 |
| --- | --- | --- |
| 仍然成立 | 离线 hive 的 `PolEKList` + `Secrets` 结构未变，bootkey 推导规则未变 | Vista 起的 1.9/1.10 结构沿用至今，2023–2025 的镜像仍可直接解 |
| 条件可用 | 只有 SECURITY 无 SYSTEM，或 hive 带未重放日志 | 需从内存镜像/VSS 取 bootkey，或先重放 `.LOG1`；否则解出乱码 |
| 窗口收窄 | 新版系统默认启用 Credential Guard/VBS，在线读取被拦 | 2023 年后企业镜像常见 VBS，离线 hive 仍是主要路径，在线 `lsadump` 成功率下降 |
| 已失效 | XP/2003 的 MD5+RC4/DES 结构在新镜像中不存在 | 2008 年后的镜像不再使用 `PolSecretEncryptionKey`，老脚本会报键不存在 |
| 仅历史题 | 依赖已被清除的 secret 或已轮换的口令 | 轮换后的旧值只在 `OldVal` 保留一代，超出后无法恢复 |
| 结构兼容 | 新工具可读老 hive，老脚本读不了新结构 | 2023 年后 `secretsdump` 仍能解 1.9/1.10；旧脚本遇到 `PolEKList` 直接报键不存在 |
| 权限受限 | 在线读取需 SYSTEM，离线解析不需要 | 2023–2025 的企业镜像普遍收紧 `reg save`，题面因此更多直接给离线副本 |

判断时先看 `PolRevision` 与 `PolEKList` 是否存在，再看 hive 是否完整；「某版本一定解不出」不成立，VBS 影响的是在线读取而不是离线 hive。

- 2026 年若题面给的是 Windows 11 24H2/25H2 镜像，`PolRevision` 仍为 1.10，离线结构与老镜像一致。

### 取证与验证：hive 日志重放、DPAPI_SYSTEM 与时间线

- **日志重放**：`regf` 头里 `Sequence1/2` 不等说明有脏页未落盘，必须先用 `.LOG1/.LOG2` 重放（`regipy` 的 recovery、`yarp`、或 `reg load` 后系统自动重放）再解析，否则读到旧值。
- **结构校验**：`DPAPI_SYSTEM` 解出必须恰为 44 字节；不是 44 就说明 LSA key 或 IV 错，不要继续硬解其它 secret。
- **交叉验证**：`SAM` 里机器账户/本地账户的 hash 与 `$MACHINE.ACC` 的口令可互相印证；服务账户口令可与 7045 的服务安装时间对齐。
- **时间线**：`CupdTime` 是 secret 更新时间，`SecDesc` 的修改会另行记录；把 `CupdTime` 与事件日志、`$MFT` 的 hive 写入时间三点对齐，能判断口令是何时被写入/轮换的。
- **完整性**：`SECURITY` 与 `SYSTEM` 必须来自同一台机器同一时刻；混用不同镜像的两个 hive 会得到「能解但无意义」的结果。
- `$MFT` 里 `SECURITY` 的 `$STANDARD_INFORMATION` 与 hive 内部 `LastWrite` 可能不一致，判断写入时间以 hive 内部为准。
- `SecDesc` 与 `CupdTime` 由不同操作触发：前者改 ACL，后者改内容，混为一谈会错判时间线。
- 题面同时给内存镜像与磁盘 hive 时，优先用磁盘 hive 解，内存镜像用于补 bootkey 或做校验。
- 日志重放只处理事务日志，不修复被清零的页；页损坏时换 `yarp` 或 `libregf` 交叉验证。
- 解出的 machine key 要与 `%SystemRoot%\System32\Microsoft\Protect\<SID>\...` 下的 master key 文件做一次 `dpapi.py masterkey` 验证。
- 服务账户 secret 名形如 `_SC_<服务名>`，与 `Services\<名>\ObjectName` 对照可确认归属。
- `NL$KM` 长度固定，按 hex 保存；把它当口令解只会得到噪声。
- 题面同时给 `SECURITY` 与 `SAM` 时，先用 SAM 的机器账户 hash 验证 bootkey 是否来自同一台机器。

## 攻击链与解题流程

### Step 1：只读盘点 hive、版本与结构

**目的**：确认手里是不是 SECURITY hive、有没有 PolEKList、日志是否需要重放。

**命令**：

```bash
python3 -c "from regipy.registry import RegistryHive; h=RegistryHive('SECURITY'); print(h.root.header.sequence1, h.root.header.sequence2)"
xxd -l 16 SECURITY
regipy-dump -f SECURITY -o security.json
secretsdump.py -security SECURITY -system SYSTEM LOCAL
```

**失败分支**：`RegistryHive` 抛 `Not a registry hive` 说明文件被截断或加密，先看文件头是否 `regf`；`regipy-dump` 报 `Invalid header` 同上；`secretsdump.py` 报 `Unable to read Policy\PolEKList` 时不要放弃，改查 `Policy\PolSecretEncryptionKey`（老结构）或确认该 secret 是否被删除。

### Step 2：提取 bootkey 并校验

**目的**：从 SYSTEM 的四个 class 名还原 16 字节 bootkey，并用已知结构验证它是对的。

**命令**：

```bash
python3 - <<'PY'
from regipy.registry import RegistryHive
h = RegistryHive('SYSTEM')
base = r'\ControlSet001\Control\Lsa'
# 拼接顺序固定为 JD + Skew1 + GBG + Data
parts = []
for k in ('JD', 'Skew1', 'GBG', 'Data'):
    nk = h.get_key(base + '\\' + k)
    parts.append(nk.header.class_name)
print(''.join(parts))
PY
```

**失败分支**：`class_name` 返回空串说明解析库没读到类名（部分实现只读值），换 `python-registry` 的 `Key.classname`，或用 `mimikatz lsadump::secrets` 输出里的 SysKey 对照；拼接后不是 32 个十六进制字符说明某段读错（`Data` 段常被误读成值）；选错 `ControlSet00x` 会得到另一个能解但解出乱码的 bootkey，用 `SYSTEM\Select\Current` 对齐。

### Step 3：解 PolEKList 得到 LSA key

**目的**：用 `SHA-256(bootkey)` 解出主密钥，并取出可用的 LSA key 列表。

**命令**：

```bash
secretsdump.py -security SECURITY -system SYSTEM LOCAL -debug
python3 -m pypykatz registry SECURITY --system SYSTEM
mimikatz.exe "lsadump::secrets /system:SYSTEM /security:SECURITY" "exit"
```

**失败分支**：`secretsdump` 报 `Could not decrypt PolEKList` 常见于 bootkey 错、hive 来自不同机器，或镜像未重放日志；`mimikatz` 只输出 `OK` 但没有 secret 说明 `Policy\Secrets` 为空或被裁剪；解出的 LSA key 全为 0 说明 AES key 派生环节走错（把 bootkey 当成了 AES key）。

### Step 4：解指定 secret 并做结构验证

**目的**：拿到目标 secret 的明文，并用 `DPAPI_SYSTEM` 的 44 字节做正确性自检。

**命令**：

```bash
secretsdump.py -security SECURITY -system SYSTEM LOCAL | grep -E 'DPAPI_SYSTEM|_SC_|\$MACHINE.ACC'
ls -l SECURITY SYSTEM SECURITY.LOG1 2>/dev/null
python3 -c "from impacket.dcerpc.v5 import lsa; print('import ok')"
```

**失败分支**：`DPAPI_SYSTEM` 解出不是 44 字节，先停下检查 LSA key/IV，不要继续解服务口令；`_SC_` 条目为空说明该服务用内置账户（`LocalSystem`/`NetworkService`）运行，本来就没有域口令；`$MACHINE.ACC` 只在域控 hive 里有，普通成员机解不到是正常的。

### Step 5：重放日志、对齐时间线并交叉验证

**目的**：把「解出口令」升级为「能证明何时写入、与哪些事件对应」的结论。

**命令**：

```bash
regipy-recover SECURITY recovered.hive
reg save "HKLM\SECURITY" security_copy.hiv /y
reg load HKLM\TempSecurity recovered.hive
reg query "HKLM\TempSecurity\Policy\Secrets" /s
reg unload HKLM\TempSecurity
```

**失败分支**：`regipy-recover` 报 `no logs found` 说明镜像里没有 `.LOG1/.LOG2`，只能接受旧快照；`reg load` 报 `Access is denied` 需要管理员权限，离线环境可改用解析库；`reg unload` 报 `The device is not ready` 通常是句柄未释放，先关闭所有查询再卸载。

## 常见变体与绕过

1. **Vista+ 单钥匙 PolEKList**：只有一把 LSA key，直接解全部 secret。检测差异是 `PolEKList` 里只有一条 key 记录。
2. **Win7+ 多钥匙**：`PolEKList` 含多把 key，按 secret 头部的 key id 选择。检测差异是不同 secret 用不同 key 解，工具需支持 key 索引。
3. **XP/2003 旧结构**：`PolSecretEncryptionKey` + MD5/RC4 + DES。检测差异是该键存在而 `PolEKList` 不存在，`PolRevision` 为 1.7。
4. **损坏 hive 的 PolMod**：secret 下多出 `PolMod`，说明写入未完成。检测差异是值数量为 6 个而非 5 个，`CurrVal` 可能不完整。
5. **未重放日志**：`Sequence1/2` 不等，解析到旧值。检测差异是解出的口令与现网不一致，重放后变化。
6. **服务账户 secret**：`_SC_<service>` 明文对应服务配置里的 `StartName`。检测差异是 secret 名与服务名一一对应，可交叉验证。
7. **DPAPI_SYSTEM 派生**：解出的机器/用户密钥再去解 DPAPI master key。检测差异是后续解密需要 `protect` 目录与 `masterkey` 文件，范围超出单个 hive。
8. **域控 `$MACHINE.ACC`**：机器账户口令材料，可用于进一步的票据攻击。检测差异是 secret 名带 `$`，且只在 DC 的 SECURITY hive 中出现。
9. **只给 SECURITY 不给 SYSTEM**：bootkey 需从内存镜像或题面常量获取。检测差异是题面出现「bootkey=...」或额外给 `SYSTEM` 的内存转储。
10. **VSS/快照里的 hive**：从 `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy*` 取出的副本。检测差异是路径含 `HarddiskVolumeShadowCopy`，时间戳与现网有偏差。
11. **`reg save` 导出的单 hive**：不含日志，`Sequence1/2` 相等但内容可能滞后于现网。检测差异是文件时间与现网时间差。
12. **`Policy` 被裁剪的 SECURITY 副本**：只剩 `Policy\Secrets` 空壳或键数量异常少，需向题面要完整 hive 或从内存镜像补。检测差异是 `Policy` 下的键远少于正常镜像。

## 工具与脚本模板

1. `secretsdump.py`（Impacket）：`-security`/`-system`/`LOCAL` 离线模式一条命令解全部 secret，是首选。
2. `mimikatz`：`lsadump::secrets`（同时打印 SysKey）、`dpapi::masterkey`，Windows 侧对照验证。
3. `pypykatz`：纯 Python 实现，适合只有 Python 的题面环境。
4. `regipy`：读 hive 结构、类名与时间戳，`regipy-dump`/`regipy-recover` 覆盖重放。
5. `python-registry`：`Registry`/`Key.classname`，读类名的另一条路径。
6. `libregf`：底层解析库，能处理异常 hive 与日志段。
7. `Registry Explorer`（Eric Zimmerman）：图形化浏览 SECURITY hive，快速定位 `Policy\Secrets`。
8. `Volatility 3`：`hivelist`/`dumpregistry` 从内存镜像提取 hive，适合只有内存镜像的题。
9. `hivexsh`：Linux 下的只读 hive 命令行，适合批量脚本。
10. `reg.exe`：`reg load`/`reg save` 做挂载与导出，注意 `reg unload` 释放句柄。
11. `yarp`：另一套 hive 日志重放工具，`regipy-recover` 失败时可作为备选。
12. `xxd`/`hexdump`：校验 hive 头 `regf`、`Sequence1/2` 与值长度，排除截断。
13. `regipy` 的 `recover` 模块：脚本化重放 `.LOG1/.LOG2`，适合批量处理多份镜像。
14. `strings -el`：快速定位 UTF-16LE 明文口令，仅作启发式线索，不能替代真正解密。

```python
# enum-lsa-secrets.py —— 只读：列出 SECURITY hive 里的 secret 名、时间与长度，不解密
from regipy.registry import RegistryHive

hive = RegistryHive('SECURITY')
root = hive.get_key(r'\Policy\Secrets')
for sub in root.iter_subkeys():
    vals = {v.name: v for v in sub.iter_values()}
    curr = vals.get('CurrVal')
    print(
        f"{sub.name:24s} "
        f"cur={len(curr.value) if curr else 0:5d}B "
        f"old={'OldVal' in vals!s:5s} "
        f"polmod={'PolMod' in vals!s:5s} "
        f"mtime={sub.header.last_modified}"
    )
```

- 脚本只读，不涉及 bootkey 与解密；输出用于判断「哪些 secret 存在、长度是否合理、是否带 PolMod」，再决定是否值得解。`CurrVal` 长度为 0 说明该 secret 只剩元数据。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 报 `Unable to read Policy\PolEKList` | 老结构只有 `PolSecretEncryptionKey`，或该键被删 | 查 `Policy` 下实际键名与 `PolRevision` |
| 解出的全是乱码 | bootkey 错、AES key 用成了 bootkey 本身 | 用 `DPAPI_SYSTEM` 是否 44 字节自检，再回头核 class 名顺序 |
| `DPAPI_SYSTEM` 长度不是 44 | LSA key/IV 或填充处理错 | 换 `secretsdump` 对照，确认 hive 来自同一机器 |
| 服务口令为空 | 服务用内置账户运行，或 secret 只剩 OldVal | 查服务 `StartName`，再解 `OldVal` |
| `$MACHINE.ACC` 解不到 | 成员机没有该 secret，域控才有 | 确认 hive 来源主机角色 |
| 时间线对不上 | 日志未重放，解析到旧快照 | 比较 `Sequence1/2`，重放 `.LOG1` 后重解 |
| 两个 hive 混用后能解但无意义 | SECURITY 与 SYSTEM 来自不同机器 | 校验 hive 内主机名/域信息与题面一致 |
| 解出二进制而非口令 | 该 secret 本就是二进制（如 `NL$KM`） | 按 hex 输出，对照 secret 名判断用途 |
| `reg save` 后 hive 打不开 | 导出被截断或复制时被占用 | `xxd -l 16` 看 `regf` 魔数与文件长度 |
| 同一 secret 解出两组值 | `CurrVal` / `OldVal` 都有效（轮换窗口内） | 分别解两组，用 `CupdTime`/`OupdTime` 判断新旧 |

## 进阶方向

- 把 `DPAPI_SYSTEM` 的机器/用户密钥接上 DPAPI master key 解密链，覆盖浏览器凭据与凭据管理器。
- 研究 `NL$KM` 与缓存凭据（`NL$1..10`）的关系，理解离线恢复缓存域凭据的边界。
- 对比 VBS/Credential Guard 开启后在线 `lsadump` 的失败模式，明确离线 hive 仍是主路径。
- 用 `$MFT` 与 hive 内部 `LastWrite` 对 `CupdTime` 做三方时间线，识别「口令被临时替换后复原」的痕迹。
- 研究 CA 私钥类 secret（如 `CERT_*`）与证书服务的交互，扩展到 ADCS 取证。
- 把 hive 重放与解析写成流水线，支持损坏镜像的一键恢复与结构校验。
- 对比 `.LOG1/.LOG2` 重放算法在 regipy、yarp 与 libregf 中的实现差异，处理「脏页未落盘」的半写镜像。
- 把 LSA secret 与 `SAM`、`SECURITY\Cache`、DPAPI master key 组合成一张凭据图，回答「从这份镜像能推出哪些身份与哪些系统的登录能力」。

## 参考来源

- [LSA Secrets（Passcape 文档）](https://www.passcape.com/index.php?section=docsys&cmd=details&id=23)（访问于 2026-12-14）
- [Impacket（fortra）](https://github.com/fortra/impacket)（访问于 2026-12-14）
- [mimikatz（gentilkiwi）](https://github.com/gentilkiwi/mimikatz)（访问于 2026-12-14）
- [regipy（mkorman90）](https://github.com/mkorman90/regipy)（访问于 2026-12-14）
- [python-registry（williballenthin）](https://github.com/williballenthin/python-registry)（访问于 2026-12-14）
- [libregf（libyal）](https://github.com/libyal/libregf)（访问于 2026-12-14）
- [Volatility 3（volatilityfoundation）](https://github.com/volatilityfoundation/volatility3)（访问于 2026-12-14）
- [CNG DPAPI（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi)（访问于 2026-12-14）
- [Registry（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry)（访问于 2026-12-14）
