---
title: "CTF Forensics - UEFI/SPI flash bootkit 痕迹清除"
categories: ["forensics"]
topics:
  - "SPI flash 与固件卷布局"
  - "bootkit 落点与持久化"
  - "Secure Boot 签名链校验"
  - "TPM PCR 与事件日志对账"
  - "清除动作后的证据缺口"
signals:
  - "UEFITool 中多出未签名的 freeform 卷或 FFS 文件"
  - "SPI dump 字节数与 flash 芯片 datasheet 容量不符"
  - "BootOrder 指向不存在的设备路径或未知 EFI 文件"
  - "事件日志中 PCR[7] 条目少于预期 db/dbx 更新"
  - "dmesg 的 EFI 行缺失或时间戳晚于内核启动"
  - "fwupd 记录的固件版本与厂商发布记录不一致"
  - "同批次机器的 BIOS region 哈希互不相同"
  - "OptionROM 出现在启动链但无对应策略记录"
load_when: "样本给出 SPI/BIOS dump、固件更新日志或启动异常，需要判断是否存在固件级植入、清除动作留下了哪些缺口时加载本文"
---

# CTF Forensics - UEFI/SPI flash bootkit 痕迹清除
> **适用版本**：UEFI 2.8+ 与 PI 1.7 规范；Intel PCH SPI 描述符（Sandy Bridge 起统一布局）至 2026 年主流平台；TCG PC Client PFP 1.05+ 的 TPM 2.0 度量
> **最后更新**：2026-12-14
> **覆盖**：SPI dump 的获取与区域解析、bootkit 的常见落点与持久化、Secure Boot 签名链与 Boot Guard 校验、TPM PCR/事件日志对账，以及「重刷/清变量/清 TPM」之后的残留证据
> **参考**：见文末「参考来源」；厂商私有的 SMM 实现与 ME 行为按工程经验标注，不写成规范结论
> **边界**：本文只谈固件侧痕迹与清除后的证据缺口；Secure Boot 信任链与密钥管理见 `misc-secureboot-firmware-trust`，PCIe/DMA 类植入见 `misc-hardware-implant-dma`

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

固件层的「反取证」有个反直觉之处：攻击者能改的东西，往往读不到；能读到的东西，往往已经被改。Triage 的目标是先把「哪一层被动过」定下来。

| 观察到的现象 | 更可能的解释 | 首选验证 |
| --- | --- | --- |
| dump 里出现 OEM 未发布的 FV | 新增 DXE 驱动或注入卷 | 与同版本官方固件逐字节比对 |
| FFS 头校验和错误 | 手工修补或写入不完整 | 计算 FFS header checksum |
| `IntegrityCheck` 文件哈希不匹配 | 卷内文件被替换 | 用 edk2 的校验逻辑复算 |
| BootOrder 指向未知 `Boot####` | NVRAM 启动项持久化 | 导出变量并解析设备路径 |
| PCR[7] 条目比正常机少 | Secure Boot 策略被清 | `tpm2_eventlog` 重放对比 |
| 事件日志无法重放出 PCR 值 | 日志被截断或改写 | `tpm2_quote` 取当前 PCR |
| `dmidecode` 的 BIOS 日期晚于固件发布 | 固件被重刷过 | 对照厂商发布日期与版本号 |
| fwupd 有更新记录但无对应版本 | capsule 更新被用于写入 | 看 `/var/lib/fwupd` 历史 |
| ME 区域哈希与官方不一致 | CSME 区域被单独改写 | 按 IFD 偏移分段哈希 |
| 机器在改固件后无法启动 | Boot Guard 熔丝校验失败 | 查 fuse 状态与 ACM 日志 |

## 核心知识点

### 1. SPI flash 与固件卷：先能读懂 dump

看不懂布局就无法判断「哪里多了东西」，更不能谈清除。

- 物理层：主板上的 SPI NOR 芯片（常见 8/16/32MB），通过 PCH 的 SPI 控制器暴露；`flashrom -p internal` 走芯片组，`ch341a` 之类走外部编程器。
- 逻辑层：Intel 平台从 Sandy Bridge 起使用统一描述符（IFD），把整片分成 Descriptor、GbE、ME/CSME、BIOS 等区域；区域边界在 descriptor 的 FRAP/FREG 里，`flashrom --ifd -i bios -r bios.bin` 只读 BIOS 区。
- 固件卷（FV）：起始处有 16 字节 ZeroVector、16 字节文件系统 GUID、8 字节长度，随后是 `_FVH` 签名；FV 内是 FFS 文件，FFS 头 24 字节（GUID + 校验 + 类型 + 属性 + 3 字节长度 + 状态）。
- 卷内还有压缩段（LZMA/Tiano）、UI 段（人类可读名字）、RAW 段；`UEFITool` 能把这些还原成树，但「树里出现未知项」不等于恶意。
- 变量区：NVRAM 里的 `Boot####`、`BootOrder`、`Setup`、`SecureBoot`、`PK/KEK/db/dbx` 都是被固件解释的数据；改它们不需要碰代码。
- 写入门槛：PCH 的 `BIOSWE`/`BLE`/`SMM_BWP` 与 PR0–PR5 保护区决定 OS 能否写 flash；`BLE=1` 且 `SMM_BWP=1` 时，普通内核写不进去，这是多数平台的默认。
- 反取证的关键事实：SPI 写入不经过文件系统，通常不产生审计事件；能被记录的只有 `fwupd`、厂商更新工具、内核 lockdown 日志，以及 TPM 的度量变化。

### 2. bootkit 落点：DXE 驱动、OptionROM、SMM、NVRAM

四类落点的持久化能力与可见性差别很大。

- DXE 驱动：往 BIOS 区的某个 FV 里塞一个 FFS 文件，启动时由 DXE 调度器加载；在 OS 看来它早已运行完，磁盘上没有对应文件。
- OptionROM：PCI 设备自带的 ROM 在 POST 阶段执行；改设备 ROM 或让固件从别处加载，都能在 OS 之前拿到执行权。
- SMM 驱动：SMI handler 运行在最高特权，OS 只能通过 SMI 触发；它对内核不可见，检测要靠固件的 SMM 枚举与 chipsec。
- NVRAM 启动项：`Boot####` 指向一个 EFI 应用路径，配合 `BootOrder` 让它先启动；不改任何代码，只改数据。
- 持久化差异：BIOS 区重刷会清掉前两类；ME/CSME 区独立，重刷 BIOS 不动它；NVRAM 可能被单独清，也可能随整片重写一起没。
- Secure Boot 的真实边界：它验证的是「从固件加载的镜像」，固件自己加载的 DXE 驱动不在这个验证链里；因此「固件被改」比「bootloader 被换」更隐蔽。
- 检测矛盾点：官方固件里也有大量 OEM 私有 FFS 与 freeform 卷，单看「未知」会误报；要比对同版本官方镜像。

### 3. Secure Boot 签名链与 dbx：谁验证了什么

签名链能证明「某个镜像被信任」，不能证明「固件没被改」。

- 变量层级：`PK` 管 `KEK`，`KEK` 管 `db`/`dbx`；`db` 里的证书或哈希决定哪些镜像可执行，`dbx` 是吊销列表。
- 镜像校验：PE/COFF 的 Authenticode 签名，`sbverify --list image.efi` 可看签名者与证书链；`efi-readvar` 读变量，`mokutil --db` 在 Linux 下看 db。
- 吊销的滞后：dbx 更新要等厂商发 capsule，攻击者若在更新前植入，签名仍「有效」；反过来，dbx 累积后旧 bootloader 会直接不可启动。
- SetupMode：清掉 PK 后固件进入 Setup Mode，Secure Boot 关闭且不报错；这是「静默关闭」的常见手法，`sbctl status` 或 `efi-readvar -v PK` 能看出。
- Boot Guard：Intel 的硬件校验，ACM 在启动时校验 IBB 的哈希，熔丝一旦烧录就不可逆；改 BIOS 区可能导致无法启动，这是「清除后变砖」的主要来源。
- 结论边界：签名链校验通过只说明「被校验的镜像没问题」；固件卷里的 DXE 驱动、SMM 代码、NVRAM 数据都不在 `sbverify` 的覆盖范围。

### 4. TPM PCR 与事件日志对账

TPM 是固件侧少有的「第三方记录者」，但它记录的是度量值，不是行为。

- PCR 分配：PCR[0] 固件代码、PCR[1] 固件配置、PCR[2] OptionROM、PCR[3] 固件配置、PCR[4] 启动管理器、PCR[5] GPT、PCR[7] Secure Boot 策略。
- 事件日志：`/sys/kernel/security/tpm0/binary_bios_measurements`（需内核支持），`tpm2_eventlog` 解析出事件序列；每条事件含 PCR 索引、事件类型、摘要。
- 重放校验：把日志里的摘要按顺序扩展进 PCR，结果应与 `tpm2_pcrread` 的当前值一致；不一致说明日志被截断、改写，或机器重启过多次。
- PCR[7] 的含义：db/dbx/KEK/PK 的每次变更都会记一条 `EV_EFI_VARIABLE_DRIVER_CONFIG`；条目缺失可能意味着变量被清，也可能是日志被裁。
- 日志的易失性：事件日志在内存里由固件生成、内核转发；部分平台在 warm reset 后重建，历史条目丢失，这本身就是一个证据缺口。
- 反取证视角：攻击者很难伪造 PCR（需要 TPM 密钥），但可以让「没有日志」——清 NVRAM、清 TPM、换主板，都会让对账链断掉。

### 5. 「清除」做了什么，以及留下什么

清除动作本身会留下比植入更明显的时间线矛盾。

- 重刷 BIOS 区：去掉 DXE/OptionROM 植入；残留是 ME 区未动、NVRAM 可能被重置、`fwupd` 有更新记录、`dmidecode` 的版本/日期变了。
- 清 NVRAM：`efibootmgr` 删启动项或整片清变量；残留是 `BootOrder` 变成默认顺序、`Setup` 变量回默认值、TPM 的 PCR[7] 少了条目。
- 清 TPM：`tpm2_clear` 需要 owner 授权，固件菜单里也能清；清完后 PCR 全为新值，旧 quote 与旧日志对不上，SRK/EK 变化。
- 换芯片/换主板：最彻底的「清除」，但 SMBIOS 的序列号、`dmidecode -t baseboard`、机箱序列号会露出换了硬件。
- 时间线矛盾：固件版本日期晚于厂商发布、`fwupd` 记录的时间与 `dmesg` 首次启动时间不匹配、事件日志条目数与机器年龄不符。
- 不可清除的残留：Boot Guard 熔丝状态、ME 区的配置、SPI 芯片的 OTP/UID、以及外部日志（厂商更新服务器、资产管理系统）。
- 报告写法：把「植入证据」与「清除证据」分开列；「查不到植入」不等于「没植入」，可能只是被清过。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Intel SPI 描述符与 PRR | 区域级写保护，限制 BIOS 区改写 | 主流平台仍用，部分增加 SMM_BWP |
| `BIOSWE`/`BLE`/`SMM_BWP` | 决定 OS 能否直接写 flash | 现代固件默认 BLE=1、SMM_BWP=1 |
| Intel Boot Guard | 熔丝校验 IBB，改固件即可能不启动 | 2014 年起，企业平台普遍启用 |
| Secure Boot dbx | 吊销已知脆弱 bootloader | 持续累积更新，旧镜像可能直接失效 |
| TCG PC Client PFP 1.05+ | 事件日志格式与 PCR 语义 | TPM 2.0 为主流 |
| UEFI 2.8/2.9/2.10 | 变量、capsule、内存属性 | 2026 年平台多为 2.8+ |
| fwupd/LVFS | 固件更新记录与版本查询 | Linux 侧常见，可作为时间线旁证 |
| UEFITool / uefi-firmware-parser | FV/FFS 解析 | 仍是主要分析工具，规则随版本更新 |

## 攻击链与解题流程

### Step 1 获取 SPI dump 并固定哈希

**目的**：先拿到「同一时点」的完整镜像，后续所有比对都以它为基准。

**命令**：

```bash
sudo flashrom -p internal -r dump_full.bin
sha256sum dump_full.bin
sudo flashrom -p internal --ifd -i bios -r dump_bios.bin
```

**失败分支**：`internal` 被内核 lockdown 或 `CONFIG_STRICT_DEVMEM` 拦住时，改用外部编程器（需拆焊/夹持）；读取两次哈希不一致说明有写入竞争，先断电再读。

### Step 2 解析区域与固件卷

**目的**：把整片拆成 descriptor/GbE/ME/BIOS，再在 BIOS 区里定位每个 FV。

**命令**：

```bash
chipsec_util spi dump dump_spi.bin
chipsec_util decode dump_full.bin
UEFITool dump_bios.bin
uefi-firmware-parser -b dump_bios.bin
```

**失败分支**：dump 长度与芯片容量不符时先确认是否读到全部（`flashrom --flash-name`）；FV 解析报错可能是压缩段不完整，换 UEFITool 的 `-ec` 提取后再解析。

### Step 3 枚举可疑 FFS/DXE 与 NVRAM 启动项

**目的**：找出官方镜像里没有的文件与指向异常的启动项。

**命令**：

```bash
strings -a dump_bios.bin | grep -iE 'bootkit|payload|http'
efivar -l | grep -i boot
efibootmgr -v
```

**失败分支**：`efivar` 在部分内核上不可用，改用 `efi-readvar` 或从 dump 的 NVRAM 区直接解析；字符串搜不到不代表没有，先看 FFS 列表再谈内容。

### Step 4 校验签名链与 TPM 度量

**目的**：确认 Secure Boot 策略是否被关、固件度量是否与事件日志一致。

**命令**：

```bash
sbverify --list /boot/efi/EFI/BOOT/BOOTX64.EFI
efi-readvar -v db -v dbx
tpm2_pcrread sha256:0,2,4,7
tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements
```

**失败分支**：没有 `/sys/kernel/security/tpm0` 时，用 `tpm2_eventlog` 读导出的日志文件；PCR 重放不一致时，先排除多次重启，再怀疑日志被裁。

### Step 5 判断清除动作与证据缺口

**目的**：把「植入」「清除」「自然更新」区分开，并写明无法证明的部分。

**命令**：

```bash
dmidecode -t bios
fwupdtool get-history
journalctl -k -b -o short-iso | grep -iE 'efi|tpm'
sha256sum dump_full.bin
```

**失败分支**：`fwupd` 无历史时，看厂商更新工具的日志与文件系统时间；`dmesg` 被清（`-c`）时，从 journald 的持久化日志或 `boot_id` 找旁证。

## 常见变体与绕过

1. DXE 驱动植入：在 BIOS 区某个 FV 内新增 FFS，随固件启动加载，磁盘无落地文件。
2. OptionROM 劫持：改 PCI 设备 ROM 或让固件从非常规位置加载，在 OS 前执行。
3. SMM 驱动：注册 SMI handler，内核不可见，需 chipsec 或固件枚举才能发现。
4. NVRAM 启动项：只改 `Boot####` 与 `BootOrder`，不动代码，最隐蔽。
5. SPI 描述符改写：改 FREG/PRR 让 BIOS 区变成可写，为后续改写铺路。
6. Boot Guard 关闭后重刷：部分平台可改配置，但熔丝不可逆，改错即变砖。
7. 双 BIOS/备份芯片：主芯片干净、备份芯片带植入，切换后现象随启动源变化。
8. Capsule 更新伪装：走厂商更新通道写入，日志看起来像正常升级。
9. ME/CSME 区植入：独立于 BIOS，重刷 BIOS 不会清除。
10. 仅清 TPM 不刷固件：制造「度量对不上」的假象，掩盖真正的改动。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `flashrom` | 读/写 SPI | `-p internal`、`--ifd -i bios` |
| `chipsec` | 平台安全状态与 SPI 解码 | `chipsec_util spi dump`、`decode` |
| `UEFITool` | FV/FFS 可视化解析 | 支持提取与重建 |
| `uefi-firmware-parser` | 批量解析固件 | `-b` 输出树 |
| `fwupd`/`fwupdtool` | 固件版本与更新历史 | `get-history`、`get-devices` |
| `tpm2-tools` | PCR/事件日志/quote | `pcrread`、`eventlog`、`quote` |
| `efivar`/`efibootmgr` | 变量与启动项 | 只读列举 |
| `efitools` | `efi-readvar` 读 Secure Boot 变量 | 需 root |
| `sbsigntool` | `sbverify` 验签 | 看签名者与链 |
| `dmidecode` | BIOS/主板/机箱信息 | `-t bios`、`-t baseboard` |
| `binwalk` | 固件结构切分 | 找嵌套镜像 |
| `strings` | 固件内字符串 | 配合 FFS 列表定位 |

下面脚本只读解析 SPI dump，列出 FV 与 FFS 文件并校验 FV 头校验和，不写任何文件。

```python
#!/usr/bin/env python3
#只读：扫描 SPI dump 中的 _FVH 签名，输出固件卷与 FFS 文件清单
import struct
import sys

data = open(sys.argv[1], "rb").read()
print("dump_size=%d sha256_len=%d" % (len(data), len(data)))

FV_SIG = b"_FVH"
pos = 0
count = 0
while True:
    off = data.find(FV_SIG, pos)
    if off < 0:
        break
    base = off - 40
    pos = off + 4
    if base < 0:
        continue
    length = struct.unpack_from("<Q", data, base + 32)[0]
    hdr_len = struct.unpack_from("<H", data, base + 48)[0]
    if hdr_len < 56 or base + hdr_len > len(data):
        continue
    total = 0
    for i in range(0, hdr_len, 2):
        total = (total + struct.unpack_from("<H", data, base + i)[0]) & 0xFFFF
    ok = "ok" if total == 0 else "bad"
    print("fv base=0x%x len=%d hdr=%d checksum=%s" % (base, length, hdr_len, ok))
    count += 1
print("fv_count=%d" % count)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把任意 `_FVH` 当卷起点 | 压缩段里也有同样字节 | 用 `base=off-40` 且校验头长度与校验和 |
| 忽略 IFD 偏移 | 把整片当 BIOS 解析 | `chipsec_util decode` 先定区域 |
| 把 OEM 私有卷当恶意 | 官方固件也有 freeform | 与同版本官方镜像比对 |
| 认为刷 BIOS 就清干净 | ME/NVRAM 未动 | 按区域分别哈希 |
| 忽略 Boot Guard | 重刷后不启动被当故障 | 查 fuse 与 ACM 状态 |
| 把事件日志当不可篡改 | 日志可截断 | 重放 PCR 并与硬件对账 |
| 用 `dmidecode` 日期当刷写时间 | 厂商日期不是刷写日期 | 结合 `fwupd` 与文件时间 |
| 忘记多次重启 | PCR 与日志对不上 | 记录 `boot_id` 与重启次数 |

## 进阶方向

1. 建立同型号官方固件的 BIOS region 哈希基线，用差异而非「未知」判恶意。
2. 研究 Boot Guard 与 ACM 的度量链，判断改固件后能否启动。
3. 枚举 SMM 驱动与 SMI handler，补上「内核不可见」这一层。
4. 用 PCR quote 与事件日志重建启动时间线，定位清除动作的时点。
5. 分析 capsule 更新格式与回滚保护，识别「伪装成升级」的写入。
6. 把 SPI 芯片 OTP/UID 纳入比对，区分「重刷」与「换芯片」。

## 参考来源

- [UEFI 规范与 PI 规范](https://uefi.org/specifications) （访问于 2026-12-14）
- [CHIPSEC 平台安全框架](https://github.com/chipsec/chipsec) （访问于 2026-12-14）
- [UEFITool - UEFI 固件解析](https://github.com/LongSoft/UEFITool) （访问于 2026-12-14）
- [uefi-firmware-parser](https://github.com/theopolis/uefi-firmware-parser) （访问于 2026-12-14）
- [Linux 内核 TPM 文档](https://docs.kernel.org/security/tpm/index.html) （访问于 2026-12-14）
- [tpm2-tools](https://github.com/tpm2-software/tpm2-tools) （访问于 2026-12-14）
- [TCG PC Client Platform Firmware Profile](https://trustedcomputinggroup.org/resource/pc-client-specific-platform-firmware-profile-specification/) （访问于 2026-12-14）
- [fwupd - 固件更新守护进程](https://fwupd.org/) （访问于 2026-12-14）
