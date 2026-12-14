---
title: "CTF Forensics - TPM 与 Measured Boot 日志篡改"
categories: ["forensics"]
topics:
  - "TCG 度量日志结构与 PCR 重放对账"
  - "TPM quote、nonce 与 AK 信任链"
  - "MeasuredBoot 目录删除与 vTPM 快照回滚"
  - "SRTM/DRTM 的 PCR 分层与伪造边界"
  - "BitLocker 保护器配置与度量缺口的关联"
signals:
  - "PCR 值为非零但 System32/LogFiles/MeasuredBoot 目录为空或只剩 0 字节日志"
  - "度量日志重放结果与 tpm2_pcrread 实测值在 PCR[0]/[4]/[7] 处失配"
  - "TPMS_ATTEST 中的 nonce 与取证方现场下发值不等，或 quote 时钟早于采集开始"
  - "EV_SEPARATOR 事件缺失、事件序号断裂或条目数少于 lastEventNumber"
  - "同一 vTPM 两次采集 PCR[11] 由非零回退到启动初值"
  - "BitLocker 保护器从 TPM+PIN 降为仅 TPM，或存在挂起保护的记录"
  - "系统日志出现 TPM 清除动作后紧跟 AK 证书变更"
  - "UsnJrnl 中出现 MeasuredBoot 下 .log 的删除记录但 MFT 无对应项"
load_when: "遇到 PCR 与度量日志对不上、MeasuredBoot 目录异常为空、quote 中的 nonce 不可信或 vTPM 有回滚迹象，需要判定缺口是删除、裁剪还是回滚造成时加载本文"
---

# CTF Forensics - TPM 与 Measured Boot 日志篡改

> **适用版本**：Windows 10 1809 之后（Measured Boot 日志落盘 + TPM 2.0 成为硬性要求）、Windows 11 22H2–24H2（默认同时开 VBS 与度量启动）、Hyper-V/VMware 的 vTPM 场景；Linux 侧对应 tpm2-tools 5.x 与 tpm2_eventlog。
> **最后更新**：2026-12-14
> **覆盖**：度量日志（WBCL/TCG 事件流）的字节结构、重放算法、quote 的 nonce 语义、删日志/改字段/回滚/清除 TPM 四类缺口的残留与反推；不含 BitLocker 密钥恢复与 Secure Boot 证书链细节。
> **参考**：go-attestation 的 event-log-disclosure、Windows 侧 BootViewer 的实现、tpm2-tools 与 tpm2_eventlog 的命令行语义、TCG PC Client 事件类型枚举。
> **边界**：Secure Boot 证书与固件签名链信任判定见 `knowledge/misc-secureboot-firmware-trust.md`；Windows 事件日志本体与通道清除见 `knowledge/forensics-windows.md`；SPI 与固件卷解析在本文只讲顺序与残留。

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

先按「PCR 在不在、日志在不在」两维切分，再看两者是否互相解释。这是本类题唯一稳定的入口。

| 现象 | 判读 |
| --- | --- |
| PCR 非零、日志目录为空 | 日志被删或目录被重定向；PCR 无法伪造，缺口在文件侧 |
| PCR 全零、日志有内容 | TPM 被清除或换过、或采集到的是 vTPM 新实例；日志来自别的平台 |
| 日志可重放、重放值等于实测 PCR | 日志自洽，只能说明 digest 链完整，**不能**说明 EventData 未被改 |
| 日志可重放但某 PCR 差一个 extend | 少了一条或多了一条事件；差值可用来反推被删事件的 digest |
| digest 字段与 `H(eventData)` 不等 | EventData 被改写（最常见的手改点），digest 没动所以 PCR 仍然对得上 |
| 事件编号不连续、lastEventNumber 偏大 | 尾部裁剪或中间删除；尾部裁剪会破坏重放，中间删除只破坏编号 |
| 只有当前一次启动的日志 | 属正常设计（每次启动新文件），需与 `BootId`、启动事件数交叉 |
| BitLocker 已解锁但没有任何度量日志 | 保护器被挂起（suspend）后解锁不校验 PCR，属主动规避而非删除 |
| 两次采集 PCR 值变小 | vTPM 回滚或快照恢复；物理 TPM 的 PCR 只增不减（extend 不可逆） |
| quote 里 extraData 为空 | 采集方没下 nonce，该 quote 可被重放到任意机器，证明力降级 |

三条经验判据：`MeasuredBoot` 下每个文件对应一次启动（文件名是 GUID），其 mtime 与 `Kernel-Boot` 启动事件相差数秒以上即为拷贝；`EV_NO_ACTION`（0x03）按规范不参与 extend，删除它不破坏重放；`EV_IPL`、`EV_PLATFORM_CONFIG_FLAGS` 的 `EventData` 是可读字符串，人工可改而 digest 不变。

## 核心知识点

### 度量日志结构与重放算法

Windows 把度量结果落成 `C:\Windows\System32\LogFiles\MeasuredBoot\<GUID>.log`，文件以 ASCII `WBCL` 开头（Windows Boot Configuration Log），后接头部，再接一段 TCG PCClient 事件流。头部长度随版本变化，稳妥做法是用事件结构自校验定位流起点，而不是硬编码偏移。

单条事件的字段顺序（PCClient 格式）：

| 偏移 | 宽度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 4 | PCRIndex | 0–23，越界即说明定位错了 |
| 0x04 | 4 | EventType | `EV_NO_ACTION`=3、`EV_SEPARATOR`=4、`EV_IPL`=13 |
| 0x08 | 20 或 32 | Digest | SHA-1 库给 20 字节，SHA-256 库给 32 字节 |
| 0x08+len | 4 | EventSize | 后续 EventData 的字节数，通常 < 0x10000 |
| 0x0C+len | EventSize | EventData | 可读描述，**不参与哈希** |

重放规则只有一行：

```
PCR[i] = H( PCR[i] || digest )      // PCR[i] 初值为全零
```

所以"日志能重放通过"等价于"digest 序列与 TPM 里的值一致"，与 EventData 写的是什么毫无关系。校验器若只重放 digest 就直接比对 PCR，那么把 `EventData` 从 `"Windows Boot Manager"` 改成任意字符串都不会被发现——这是 2024 年后多数公开校验工具的盲区，也是 CTF 里最常考的一处。

### quote、nonce 与 AK 信任链

`TPM2_Quote` 返回的 `TPMS_ATTEST` 结构里，`magic` 固定 `0xFF544347`，`type` 为 `TPM_ST_ATTEST_QUOTE`，`extraData` 就是调用方给的 nonce，`attested` 段带 `TPML_PCR_SELECTION` 和 `TPML_DIGEST`（选中 PCR 的拼接哈希）。签名用 AK，验证需要 AK 公钥，进一步绑定需要 AK 的 attestation certificate。

取证含义有三条：

1. nonce 必须由取证方现场生成、当场记录、事后无法复用；空 nonce 的 quote 等价于一张可无限复制的截图。
2. quote 的 `clockInfo` 是 TPM 自己的时钟（`resetCount`/`restartCount`），与系统时间不同源，跨机比对会错位。
3. 只验签不比对 PCR 选择集是常见误判：攻击者可以只 quote PCR[7]，让缺失的 PCR[0..6] 不被覆盖。

命令行最小集合：

```bash
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,11,14
tpm2_quote -c ak.ctx -l sha256:0,1,2,3,4,5,6,7,11,14 -q "$(openssl rand -hex 16)" -m quote.msg -s quote.sig -o quote.pcr -g sha256
tpm2_checkquote -u ak.pub -m quote.msg -s quote.sig -f quote.pcr -q "$NONCE"
```

### PCR 分层：SRTM、DRTM 与 BitLocker

| PCR | 典型度量对象 | 伪造难度 |
| --- | --- | --- |
| 0–3 | 固件代码、固件配置、option ROM | 需重刷 SPI 才能改，且会连锁改变 PCR[4..7] |
| 4 | 启动管理器与 IPL 代码 | 换 bootmgr 即变，常被拿去"解释"异常启动 |
| 5 | GPT/分区表结构 | 分区变动即变，与磁盘取证结论强相关 |
| 6 | 事件与厂商专用 | 多数平台留空，留空本身是基线 |
| 7 | Secure Boot 策略与证书库 | 关 Secure Boot 立刻归零，最容易被当借口 |
| 8–10 | 启动加载器与 OS 组件 | DRTM 场景下语义改变 |
| 11 | BitLocker 访问控制（UEFI 默认组合之一） | 与保护器配置绑定，见下 |
| 12–14 | 启动策略、调试开关、附加模块 | 调试口打开会在这里留痕 |
| 17–22 | DRTM（TXT/SKINIT）度量 | 需 CPU 特性与固件支持，多数 CTF 环境为 0 |

具体分配随 TCG PC Client 规范版本与厂商实现漂移，实战中应以**事件类型反推**而不是背表：看到 `EV_EFI_VARIABLE_DRIVER_CONFIG` 就在 PCR[7]，看到 `EV_EFI_BOOT_SERVICES_APPLICATION` 多半在 PCR[4]。

BitLocker 的默认 PCR 组合（UEFI 下通常是 7 与 11）决定了"改什么会触发恢复模式"。攻防双方都盯着这里：攻击者只要 `manage-bde -protectors -disable C: -rebootcount 3`，接下来三次启动完全不校验 PCR，密码学上没有任何痕迹，但注册表与事件日志会留下保护器状态变更；防守方则把"解锁成功 + 无度量事件"当作强指标。

### 三个篡改面的残留对照

| 篡改面 | 手法 | 留下的矛盾 | 取证方能拿到的残留 |
| --- | --- | --- | --- |
| 删文件 | 直接清空 MeasuredBoot 目录 | PCR 非零但无日志可解释 | MFT 记录与 `$UsnJrnl:$J` 的 FILE_DELETE、目录 mtime 突变、卷影副本 |
| 改内容 | 只改 EventData，保留 digest | 重放通过、PCR 对得上 | `H(eventData) != digest`；字符串长度变化导致后续偏移错位 |
| 裁尾部 | 删最后 N 条事件 | 重放值比实测少若干次 extend | 文件长度与 `lastEventNumber` 不一致；可用差值反推被删 digest 的个数 |
| 换平台 | 用另一台机器的日志顶替 | PCR 选择集或事件序列与本机固件版本不匹配 | 日志里的固件版本、CPU 型号、`EV_EFI_VARIABLE` 内容与 `dmidecode` 矛盾 |
| 清 TPM | `Clear-Tpm` / `tpm2_clear` | PCR 归零、AK 变更、BitLocker 进恢复 | TPM 管理事件、SRK/AK 证书的创建时间、恢复密钥提示事件 |
| 回滚 | 恢复 vTPM 快照 | PCR 变小（物理 TPM 不可能） | 宿主侧快照时间线、VM 配置文件 mtime、guest 启动计数 |

### 日志可写、PCR 不可写：唯一可靠的破绽

这是本主题的物理基础：**磁盘上的日志是普通文件，TPM 里的 PCR 是单向累加器**。攻击者能改前者的一切字节，改不了后者的历史。由此推出三条不可绕过的结论：

1. 想删除**参与 extend** 的事件，必然使重放值偏离实测值；偏离量等于"少 extend 了几次"，且无法用伪造 digest 弥补（需要 SHA-1/SHA-256 原像）。
2. 删除 `EV_NO_ACTION` 不影响重放，因此"日志条数变少"本身不是硬证据，必须结合事件类型统计。
3. `EventData` 与 `Digest` 解耦，攻击者可以在完全通过重放校验的前提下把载荷改成任意叙述，例如把一次异常 IPL 描述成"固件更新"。

防守侧因此需要两级校验：先重放 digest 链对齐 PCR（证明序列没删），再逐条验证 `H(eventData) == digest`（证明叙述没改），最后把事件里的固件版本/CPU/变量名与独立来源（`dmidecode`、`Get-CimInstance Win32_BIOS`、SPI dump 里的 FFS 版本）对齐。

### 获取顺序：quote → 日志 → SPI dump，以及两层「不可见」

现场顺序由"可重放性"决定，而不是由"重要性"决定：

1. **先取 quote 与 PCR 值**。这是唯一带一次性 nonce、事后无法补造的证明；一旦重启，PCR 就进入新纪元，旧值永久丢失。
2. **再取度量日志文件与它所在卷的 MFT/USN**。文件可再读，但删除记录会被后续写入覆盖，越晚越薄。
3. **再做内存镜像**（若怀疑 vTPM 或驱动层交互），因为 ACPI 表、TPM 驱动状态只在内存里。
4. **最后取 SPI dump**。需要离线或硬件夹具，且一旦重刷就失去原物；它要回答的是"PCR[0..3] 对应的固件代码现在还是不是当初那份"。

必须区分两种"看不见"：

- **主机不可见**：TPM 内部的扩展历史（只有当前值，没有逐次记录，除非日志在）；SMM 内发生的动作；DMA 读（见 `knowledge/misc-hardware-implant-dma.md`）。这些在操作系统里没有任何 API 能读回来，只能靠外部观测或日志旁证。
- **采集器不可见**：SPI 描述符之外的 ME/CSME 区域、PCH 私有寄存器区、TPM NV 中未授权的索引、vTPM 回滚前的历史 PCR。软件采集器读不到，不是"没有证据"，而是"取证工具的能力边界"；报告必须把两类分开陈述，否则会把工具限制误判成攻击者抹除。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Windows 10 1809 起默认落盘 MeasuredBoot 日志 | 才有"删日志"这个攻击面 | 仍有效，路径未变 |
| Windows 11 22H2+ 默认开启 VBS/HVCI 与度量启动 | PCR[7] 与 DRTM 相关项更敏感，改固件更容易触发恢复 | 主流环境默认开启 |
| TPM 2.0 强制（Win11 硬件要求） | SHA-1 与 SHA-256 双库并存，解析器必须按事件长度判库 | 新机基本只有 SHA-256 库 |
| 独立 TPM 模块（dTPM）的总线监听 | 物理接触可观察/干扰 LPC-SPI 总线上的度量流量 | 2026 年有论文重新强调该攻击面对度量启动的固有威胁 |
| vTPM（Hyper-V/VMware） | 快照即回滚 PCR，物理 TPM 的单调性假设失效 | 云与实验环境普遍，CTF 高频 |
| 仅重放 digest 的公开校验工具 | 无法发现 EventData 被改写 | 2024 年后仍有工具如此实现，需自行补 `H(eventData)` 校验 |
| `manage-bde -protectors -disable` 挂起保护 | 若干次启动内完全不校验 PCR | 仍可用，属配置面规避而非密码学绕过 |

## 攻击链与解题流程

### Step 1 固定易失侧证据：先 quote 再读 PCR

**目的**：在任何人有机会重启之前，拿到带一次性 nonce 的 TPM 自证，以及当前 PCR 快照。这一步决定了后面所有推理能否成立。

**命令**：

```powershell
# 取证方现场生成 nonce 并留档（nonce 必须进入报告）
$nonce = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Max 256) })
$nonce | Out-File .\nonce.txt -Encoding ascii
Get-Tpm | Format-List TpmPresent,TpmReady,TpmEnabled,TpmActivated,ManufacturerIdTxt
# Linux 侧等价物
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,11,14 > pcr_before.txt
tpm2_quote -c ak.ctx -l sha256:0,1,2,3,4,5,6,7,11,14 -q $nonce -m q.msg -s q.sig -o q.pcr -g sha256
```

**失败分支**：

- `Get-Tpm` 报 `TpmReady=False` 或 `tpm2_pcrread` 返回 `TSS2_RC_LAYER_TPM` 权限错误：TPM 被占用或被策略禁用，改走日志侧 + 声明"无 quote"。
- 只有 `sha1` 库可读说明是老平台或固件裁了 SHA-256 库，重放须按 20 字节 digest 解析；虚拟机无 vTPM 时 `tpm2_pcrread` 直接失败，PCR 类结论一律标注"不存在"，不要用全零代替"没测到"。

### Step 2 取度量日志并做结构自校验

**目的**：把日志当成二进制对象固定下来（哈希、长度、事件计数），并确认它是不是 WBCL 容器、事件流从哪里开始。

**命令**：

```powershell
$mb = "$env:SystemRoot\System32\LogFiles\MeasuredBoot"
Get-ChildItem $mb -Force | Select-Object Name,Length,CreationTime,LastWriteTime
Get-FileHash "$mb\*.log" -Algorithm SHA256
# 用卷影副本绕过被占用的句柄
vssadmin list shadows
Copy-Item "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\LogFiles\MeasuredBoot\*.log" .\mb\
# 落盘后立刻用只读解析器跑一遍结构校验
python3 tcg_replay.py --log .\mb\xxxx.log --pcr .\pcr_before.txt --bank sha256
```

**失败分支**：

- 目录为空但 `Get-ChildItem -Force` 能看到隐藏项：检查是否是重定向符号链接（`fsutil reparsepoint query`）。
- 文件存在但首 4 字节不是 `WBCL`：可能是纯 TCG log（Linux 侧常见）或已被裁剪掉头部，用自校验定位器扫描前 0x400 字节；事件计数为 0 或解析立刻越界则是文件被截断，记录"长度 < 最小事件长度"后转 Step 4 定性。

### Step 3 重放对账：digest 链 vs 实测 PCR

**目的**：判断"序列有没有被删"，并量化缺口。重放只吃 digest，因此这一步对 EventData 的改动完全免疫；实现上必须跳过 0x03、按库选哈希、只对参与 extend 的事件累加，否则会误判。

**命令**：

```bash
# 官方实现做交叉验证，避免自写解析器的偏差
tpm2_eventlog --eventlog-version=2 ./mb/xxxx.log > events.txt
tpm2_eventlog_yaml ./mb/xxxx.log > events.yaml 2>/dev/null
grep -c "EV_NO_ACTION" events.txt
grep -n "EV_SEPARATOR" events.txt
```

**失败分支**：

- 全线失配（所有 PCR 都不等）：库选错（把 SHA-256 的 32 字节当 SHA-1 解析）或日志与机器不是同一台，先做长度与固件版本比对。
- 只有 PCR[4] 差：启动管理器被换过（双启动、UEFI shell、外置介质），这在"解释异常启动"时反而是有效证据；若差值恰好等于一条事件的 extend 结果却无法定位是哪条，用"删除第 k 条后重放"的批量试算定位（事件数通常几百条，可暴力）。

### Step 4 定性缺口：删除、裁剪还是回滚

**目的**：把"日志没了"细分为可归因的动作，并给出时间窗口。这一步靠文件系统元数据与系统事件，而不是靠 TPM。

**命令**：

```powershell
fsutil usn readjournal C: csv | Select-String -Pattern "MeasuredBoot" -Context 0,2
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Kernel-Boot'; StartTime=(Get-Date).AddDays(-7)} |
  Select-Object TimeCreated,Id,Message -First 20
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-TPM-WMI'} -MaxEvents 50
manage-bde -status C:
manage-bde -protectors -get C:
```

**失败分支**：

- USN 也被清（`fsutil usn queryjournal` 返回空或极小 `NextUsn`）：退化到 `$MFT` 的 slack/未使用项与卷影副本，结论强度降级为"疑似"。
- 系统日志被清（1102）：见 `knowledge/forensics-windows.md`，本步只需记录"该通道无记录"而不是"未发生"。
- 只有一次启动的日志且时间正常：可能确实只启动过一次，禁止把"日志少"直接写成"被删"。

### Step 5 到固件层：SPI dump 与签名链闭合

**目的**：回答"PCR[0..3] 度量的那段固件代码现在是否还是原物"。这是唯一能区分"日志缺失"与"固件被换"的手段，也是跨层结论的收口。

**命令**：

```bash
# 只读优先，先确认锁状态再决定是否需要外部编程器
sudo chipsec_util spi info
sudo chipsec_util spi dump spi.bin
sudo flashrom -p internal -r flashrom.bin    # 失败则改用外部编程器/夹具
# 拆固件卷，核对 FFS 文件与版本字符串
UEFITool -extract 0 spi.bin fv0.ffs
uefi-firmware-parser -b -o out spi.bin
strings -el spi.bin | grep -iE "insyde|ami|edk2|version"
```

**失败分支**：

- `chipsec` 报 `BIOS Lock`/`FLOCKDN` 已置位：内部路径不可写也不可 dump，需外部编程器；报告中写"未取得固件原物"。
- dump 长度与 IFD 描述符声明的 Flash Region 总长不符：芯片容量读错或存在 HPA 类隐藏（见 `knowledge/misc-disk-forensics.md`）。
- 固件签名校验通过但版本字符串与日志里的 `EV_EFI_VARIABLE` 记录不符：说明日志被换过，回到 Step 3 的重放结论对齐时间线。

## 常见变体与绕过

1. **只删日志、不动 TPM**：最省事也最容易露；PCR 非零 + 目录空即为判据，不要去找"更深的痕迹"。
2. **删 EV_NO_ACTION 充数**：删除后条数变少但重放仍通过，专门骗只看"条数是否等于 lastEventNumber"的脚本。
3. **只改 EventData**：把异常启动描述改成"固件更新"，digest 原封不动；靠 `H(eventData)` 复核击破。
4. **尾部裁剪 + 同步改 lastEventNumber**：需要同时改文件头，改完往往与长度字段不一致，检查 `长度 - 头部 - Σ(事件长度)` 是否为零。
5. **跨机日志顶替**：拿同型号干净机的日志替换；破绽在固件版本、CPU 微码版本、`EV_EFI_VARIABLE` 里的 Secure Boot 证书序列。
6. **挂起 BitLocker 保护**：`manage-bde -protectors -disable` 后若干次启动不校验 PCR，日志照常生成但"解锁事件与 PCR 变更"脱钩。
7. **清 TPM 重来**：`Clear-Tpm` 让 PCR 归零、AK 重建；痕迹是 SRK/AK 证书创建时间晚于系统安装时间、BitLocker 进恢复模式。
8. **vTPM 快照回滚**：恢复检查点即把 PCR 拨回旧值；物理 TPM 不可能出现的"PCR 变小"就是判据。
9. **双启动/外置介质旁路 + 关 Secure Boot 再打开**：让 PCR[4]、PCR[7] 的变化有合理解释，从而掩盖真正的 bootkit；靠 GPT 变更、`EV_EFI_BOOT_SERVICES_APPLICATION` 路径与"关闭期间没有进 PCR 链"的中间态对账。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `Get-Tpm` / `tpmtool.exe getdeviceinformation` | 确认 TPM 存在与就绪状态 | 先确认 `TpmReady`，否则后续全废 |
| `tpm2_pcrread` | 读当前 PCR | 必须显式指定库与索引集合 |
| `tpm2_quote` / `tpm2_checkquote` | 取带 nonce 的自证并验签 | nonce 一次性、留档 |
| `tpm2_eventlog` / `tpm2_eventlog_yaml` | 官方事件流解析 | 作为自写解析器的基准 |
| `manage-bde -status/-protectors` | 保护器与挂起状态 | 判断"解锁是否校验过 PCR" |
| `Get-WinEvent`（Kernel-Boot / TPM-WMI） | 启动与 TPM 事件时间线 | 与日志文件 mtime 对齐 |
| `fsutil usn readjournal` | 删除记录 | 也给出 `NextUsn` 判断是否被重置 |
| `vssadmin list shadows` | 取卷影副本里的旧日志 | 绕过占用句柄 |
| `chipsec_util spi dump` / `flashrom -p internal -r` | SPI 固件转储 | 先看锁状态（BIOS Lock/FLOCKDN），再决定内部或外部读取 |
| `UEFITool` / `uefi-firmware-parser` | 固件卷与 FFS 解析 | 提取版本字符串做跨层比对 |
| `tcg_replay.py`（下文，只读） | 重放 digest 链并对比实测 PCR | 不写盘，输出差异表 |

只读重放脚本（只 `open(..., 'rb')`，不产生任何写入）：

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读：定位 TCG 事件流 → 重放 digest 链 → 与 tpm2_pcrread 实测值比对。
用法: python3 tcg_replay.py --log mb.log --pcr pcr.txt --bank sha256
--pcr 每行形如 '0 3d4a...' 或 'sha256:0 3d4a...'，多余字段自动忽略。"""
import argparse, hashlib, struct

DLEN = {'sha1': 20, 'sha256': 32}

def locate(buf):
    """WBCL 头部长度随版本变化，用事件结构自校验定位事件流起点。"""
    for off in range(0, min(len(buf) - 32, 0x400)):
        for dlen in (20, 32):
            pcr, etype = struct.unpack_from('<II', buf, off)
            if pcr > 23 or etype > 0x80000000:
                continue
            esz = struct.unpack_from('<I', buf, off + 8 + dlen)[0]
            if 0 < esz < 0x10000 and off + 12 + dlen + esz <= len(buf):
                return off, dlen
    raise SystemExit('未能定位事件流：可能不是 TCG 日志，或头部已被裁剪')

def replay(buf, off, dlen, bank):
    pcrs = {i: bytes(hashlib.new(bank).digest_size) for i in range(24)}
    n = skipped = 0
    while off + 12 + dlen <= len(buf):
        pcr, etype = struct.unpack_from('<II', buf, off)
        if pcr > 23 or etype > 0x80000000:
            break
        digest = buf[off + 8:off + 8 + dlen]
        esz = struct.unpack_from('<I', buf, off + 8 + dlen)[0]
        if etype == 3:                       # EV_NO_ACTION 按规范不 extend
            skipped += 1
        else:
            pcrs[pcr] = hashlib.new(bank, pcrs[pcr] + digest).digest()
        n += 1
        off += 12 + dlen + esz
    return pcrs, n, skipped

def load_real(path, dlen):
    real = {}
    for line in open(path, encoding='utf-8', errors='ignore'):   # 只读
        parts = line.replace(':', ' ').split()
        if len(parts) >= 2 and parts[-2].isdigit():
            real[int(parts[-2])] = bytes.fromhex(parts[-1][:dlen * 2])
    return real

a = argparse.ArgumentParser()
a.add_argument('--log', required=True)
a.add_argument('--pcr', required=True)
a.add_argument('--bank', default='sha256', choices=DLEN)
a = a.parse_args()
buf = open(a.log, 'rb').read()                                   # 只读
off, dlen = locate(buf)
pcrs, n, skipped = replay(buf, off, dlen, a.bank)
print(f'起点=0x{off:x} digest={dlen} 事件数={n} 跳过NO_ACTION={skipped}')
real, bad = load_real(a.pcr, dlen), 0
for i in sorted(set(pcrs) & set(real)):
    ok = pcrs[i] == real[i]
    bad += not ok
    print(f'PCR[{i:02d}] {"一致" if ok else "失配"} 重放={pcrs[i].hex()[:16]}… 实测={real[i].hex()[:16]}…')
print(f'失配 {bad} 条；EventData 是否被改需另行校验 H(eventData)==digest')
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"重放通过"当作"日志未被改" | 结论写成"日志完整，可信" | 补做 `H(eventData)==digest` 逐条校验，EventData 不参与 extend |
| 哈希库选错 | 全 PCR 失配，误判日志被换 | 按事件长度判库；SHA-1 20 字节、SHA-256 32 字节 |
| 忽略 EV_NO_ACTION | 条数与 lastEventNumber 对不上就断言裁剪 | 统计事件类型，删除 0x03 不破坏重放 |
| 用全零 PCR 代表"无 TPM" | 报告自相矛盾 | 无 TPM 时明确写"不存在"，不要输出 0 值行 |
| 目录为空即判删除 | 忘记可能是从未启用度量启动 | 查组策略/注册表开关与 `Kernel-Boot` 事件，再下结论 |
| 只看 PCR[7] | 漏掉固件层（PCR 0–3）改动 | quote 的选择集必须是完整集合，报告里写明选了哪些 |
| 把 vTPM 回滚当物理篡改 | 归因错误 | 物理 TPM 的 PCR 单调不减；出现变小即虚拟化场景 |

## 进阶方向

1. **离散 TPM 的总线侧观测**：LPC/eSPI 上的度量流量可被逻辑分析仪抓取，从而在完全不依赖日志的情况下重建 extend 序列；需要硬件，未验证。
2. **DRTM 覆盖 SRTM 结论**：用 TXT/SKINIT 建立动态信任根后，PCR[17–22] 的语义与 0–7 完全不同，跨平台比较会误判；需按平台单独建模。
3. **`EventData` 语义漂移检测**：同一固件版本下事件字符串应稳定，可用跨机基线做异常检测，属于 2025 年后才有人系统化的方向。
4. **vTPM 状态的独立取证**：Hyper-V/VMware 把 vTPM 状态随检查点保存，若能定位该文件即可直接观察"PCR 被回滚"，具体路径随产品版本（未验证）。

## 参考来源

- [go-attestation: TPM event log disclosure](https://github.com/google/go-attestation/blob/master/docs/event-log-disclosure.md) （访问于 2026-12-14）
- [TheCruZ/BootViewer: Windows Measured Boot viewer & TPM verifier](https://github.com/TheCruZ/BootViewer) （访问于 2026-12-14）
- [TPM 2.0 PCRs Explained: What Each PCR Measures and the Boot Event Log](https://safeguard.sh/resources/blog/tpm-2-0-pcrs-explained-what-each-pcr-measures-and-how-to-read-the-event-log) （访问于 2026-12-14）
- [Not Discrete Enough: On the Inherent Insecurity of dTPMs for Measured Boot](https://arxiv.org/html/2608.14736) （访问于 2026-12-14）
- [tpm2-software/tpm2-tools](https://github.com/tpm2-software/tpm2-tools) （访问于 2026-12-14）
- [chipsec/chipsec](https://github.com/chipsec/chipsec) （访问于 2026-12-14）
- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) （访问于 2026-12-14）
- [MITRE ATT&CK T1070: Indicator Removal](https://attack.mitre.org/techniques/T1070/) （访问于 2026-12-14）
