---
title: "CTF Forensics - DMA/PCIe 采集对抗"
categories: ["forensics"]
topics:
  - "IOMMU/SMMU 与 ACPI DMAR/IVRS 证据面"
  - "采集设备被阻断的四种形态"
  - "短读、CRC 失配与采集器日志归因"
  - "Kernel DMA Protection 与 Thunderbolt 授权"
  - "固件、TPM、IOMMU、内存的采集顺序"
signals:
  - "外部采集卡插入后 lspci 不枚举或枚举后 BAR 全为 0xFF"
  - "DMA 读取返回定长 0xFF/0x00 且物理地址连续成片"
  - "两次采集同一地址区间 CRC32 不同但目标系统无写入"
  - "dmesg 出现 DMAR: [DMA Read] Request device ... fault"
  - "Windows 报告 Kernel DMA Protection 已开启且采集端口被限制"
  - "IOMMU group 内同时存在采集设备与目标设备，隔离不足"
  - "ACPI DMAR 表覆盖范围小于实际物理内存上限"
  - "Thunderbolt 设备的 authorized 为 0 或 security 为 none"
load_when: "需要判断外部 DMA 采集为何被阻断、短读与哈希不一致如何归因、或要固定 IOMMU 与内存采集的先后顺序时加载本文"
---

# CTF Forensics - DMA/PCIe 采集对抗

> **适用版本**：Intel VT-d 与 AMD-Vi（AMD I/O Virtualization）在 Linux 5.x–6.x 与 Windows 10 1803–11 24H2 上的默认行为；Thunderbolt 3/4 安全级别；Windows Kernel DMA Protection 与 VBS/HVCI；2026 年仍在用的 pcileech/LeechCore 采集栈。
> **最后更新**：2026-12-14
> **覆盖**：DMA 采集的使能条件、被阻断的形态识别、短读与完整性归因、IOMMU 证据的固定采集顺序；不含具体板卡固件开发与漏洞利用。
> **参考**：Microsoft 的 Kernel DMA Protection 与 OEM 指南、Linux 内核 Thunderbolt 管理文档、Apple 平台的 DMA 保护说明、pcileech/LeechCore/MemProcFS 项目文档。
> **边界**：硬件植入物本身的结构与固件分析见 `knowledge/misc-hardware-implant-dma.md`；内存镜像的解析见 `knowledge/forensics-windows-memory.md`；虚拟化层证据面见 `knowledge/forensics-hypervisor-log-gap.md`。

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

DMA 采集题的现场判据集中在"设备能不能被看见"和"数据能不能被完整读出"两件事上，二者失败原因完全不同。

| 现象 | 判读 |
| --- | --- |
| 采集卡插入后 `lspci` 完全看不到 | 固件层拒绝枚举：PCIe 端口被禁、Thunderbolt 未授权、或平台不支持外部热插拔 |
| 看得见设备但 BAR 读回全 `0xFF` | 设备未完成枚举/驱动未绑定，或固件把该槽位隔离 |
| 能绑定驱动但 DMA 读全 `0x00` | IOMMU 映射缺失或被拦截，返回零填充而非错误 |
| 读到部分数据后长度不足 | 短读：跨入未映射/受保护区（SMRAM、MMIO hole、加密内存） |
| 两次读取 CRC32 不一致 | 目标区域在变（缓存/轮询/写回），或读出路径被重定向 |
| `dmesg` 有 `DMAR: [DMA Read] Request device` 故障行 | IOMMU 生效并记录了越界访问，是最硬的宿主证据 |
| Windows 显示 Kernel DMA Protection 已启用 | 热插拔 DMA 被 OS 层阻断，只有"设备已授权"或内置槽位才可能绕过 |
| `thunderboltctl` 或 `/sys/bus/thunderbolt/.../authorized=0` | 设备未获授权，PCIe 隧道未建立 |
| IOMMU group 里出现多个不相关设备 | 隔离粒度为组而非设备，组内任一设备都拿到同组 DMA 权限 |
| 采集器日志只有 `device not found` | 属枚举失败而非读取失败，别混为"被 IOMMU 拦" |

补充两条：`lspci -vv` 里 `Capabilities: [xx] Access Control Services` 缺失，说明该桥不支持 ACS，下游设备只能与上游共享组；采集设备若挂在 PCH 而非 CPU 直连端口，可用带宽与延迟会明显不同，短读率也随之变化——这不是被阻断，只是性能特征。

## 核心知识点

### DMA 采集的三层使能条件

外部 DMA 读取能在目标机上跑通，必须同时满足三层，任何一层不满足都会表现为"读不到"或"读不全"：

| 层 | 条件 | 失败时的现象 |
| --- | --- | --- |
| 固件 | PCIe 端口使能、Thunderbolt 安全级别允许、VT-d/AMD-Vi 的实际配置 | 不枚举、隧道不建立、DMAR 表缺失 |
| OS | IOMMU 驱动加载方式（直通 vs 翻译）、Kernel DMA Protection 策略、VBS/HVCI | 设备可见但 DMA 被拒、映射为空 |
| 硬件 | 端口拓扑、PCIe switch 与 ACS、功能级隔离 | 能读但读到别的设备内存、组内共享 |

关键认知：**IOMMU 开启不等于采集失败**。IOMMU 只拒绝"未映射区域"的访问；如果采集设备被放进一个允许直通的 domain（很多平台对"可信"设备或特定端口这样做），IOMMU 不会阻止。反过来，**IOMMU 关闭也不等于采集成功**：SMRAM、MMIO hole、加密内存这些区域即使没有 IOMMU 也读不到或读到密文。

### IOMMU、设备树与 ACS：证据的物理含义

IOMMU 的证据面分三块，三块要一起看：

1. **固件表**：ACPI 的 `DMAR`（Intel）或 `IVRS`（AMD）描述哪些设备在哪个 DRD/domain、保留区域（RMRR）和 IOMMU 单元。表被裁剪（比如只覆盖低 4 GiB）会让高地址 DMA 直接不经过翻译。
2. **OS 状态**：Linux 的 `/sys/class/iommu/`、`dmesg` 里的 `DMAR: IOMMU enabled`、启动参数（`intel_iommu=on` 是否带 `iommu=pt` 直通模式）；Windows 的 `!dma` 扩展与 Kernel DMA Protection 状态。
3. **设备拓扑**：`lspci -t` 的树、每个设备的 IOMMU group（`/sys/kernel/iommu_groups/N/devices/`）、桥的 ACS 能力。

三者关系：固件表决定"翻译能不能启用"，OS 状态决定"翻译对哪些设备生效"，拓扑与 ACS 决定"隔离粒度"。CTF 里最常见的前提是"VT-d 已开但 `iommu=pt` 直通"，此时 IOMMU 存在却不翻译，采集毫无阻碍——这时 IOMMU 相关证据的价值在于**证明平台的配置意图**，而不是证明阻断。

IOMMU 故障记录是最有价值的宿主证据：`DMAR: [DMA Read] Request device [BDF] fault addr ...` 同时给出 BDF、访问类型与故障地址，能把"某时刻某设备试图读某物理地址"钉死。缺了它，只能说"没读到"，不能说"没尝试"。

### 采集设备被阻断的四种形态

把"失败"拆成四种形态，归因才不会错：

1. **不枚举**：设备根本没出现在 PCI 配置空间。原因在固件/端口/授权。
2. **枚举但不可映射**：设备可见、BAR 可读，但无法建立 DMA 映射（内核拒绝、IOMMU group 冲突、驱动缺失）。
3. **映射但短读**：能读一部分，遇到受保护区或物理地址空洞就停。表现为读取长度小于请求长度。
4. **读取成功但数据不可信**：读回定值（全 0/全 FF）、两次不一致、或数据被重映射。这是最能伪装成"成功"的形态。

四者的取证含义完全不同：1 和 2 是**能力问题**（做不到），3 是**边界问题**（部分做到），4 是**完整性问题**（做到了但不可信）。报告里混写会让结论失去可验证性。

### 短读与 CRC 失配的归因

短读的技术来源是物理地址空间不连续：内存映射里夹着 MMIO hole（典型在 3–4 GiB 之间）、保留区、以及未映射的 PCIe 窗口。采集器按大块连续读时，跨过这些区域就会被截断或返回填充值。

CRC 失配的来源更多，按可排除性排序：

- **目标在变**：缓存在写回、内核在轮询、被采集进程在跑。判据是同一秒内两次读取差异集中在少数页。
- **读路径有副作用**：读 MMIO 寄存器可能清零中断状态或推进 FIFO，导致第二次读不同。判据是差异总出现在设备 BAR 区。
- **翻译不一致**：两次读走了不同映射（例如中途 IOMMU domain 变更）。
- **采集器自身**：日志缓冲、超时重试、对齐补齐。

实践上先做**分段哈希**：把镜像按固定大小分块算哈希，两次采集对齐比较，差异块的位置直接指向原因类别。不要只算整镜像一个哈希——失配时它什么信息都不给。

采集器日志（pcileech 的 verbose、LeechCore 的设备信息与错误码）要按"枚举→映射→读→校验"四段归档，缺哪段就知道失败在哪一段。

### 主机不可见与采集器不可见

DMA 方向这两个概念尤其容易混：

- **主机侧不可见**：采集动作发生在目标 OS 的视野之外（不走系统调用、不落文件、不产生进程），所以目标机的 `Sysmon`、审计日志、EDR 都看不到"有人在读内存"。能看见的只有 IOMMU 故障、PCIe 热插拔事件、固件日志。
- **采集器不可见**：采集器看不到目标机的"语义层"——它只有物理地址，没有进程/文件/对象；也不知道哪些页是加密的、哪些被 IOMMU 拒绝（除非平台回报错误）。

| 证据 | 目标机内可见? | 采集器可见? | 说明 |
| --- | --- | --- | --- |
| IOMMU 故障（DMAR fault） | 是（`dmesg`/事件日志） | 否 | 采集器不读目标日志，除非事后另采 |
| PCIe 热插拔/链路事件 | 是（固件/OS 日志） | 部分 | 依赖设备与驱动是否上报 |
| 物理内存内容 | 否（对应用不可见） | 是（能读到的部分） | 受 IOMMU 与保护区域限制 |
| 进程/文件语义 | 是 | 否 | 需另一路内存解析才能重建 |
| 加密内存明文 | 否 | 否 | TME/SME/SEV 下 DMA 得密文 |
| 采集器自身错误码 | 否 | 是 | 只能从采集侧日志获得 |

这张表解释了为什么"目标机日志干净"不能证明"没有被 DMA 采集"：DMA 本来就不经过 OS。反过来，"采集器没报错"也不能证明"读到的都是真实内存"。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Windows 10 1803 起 Kernel DMA Protection | 热插拔 DMA 设备默认阻断 | 10/11 均默认，新设备尤其严格 |
| Windows 10 1903 起对内置/新端口策略收紧 | 部分端口默认拒绝新 DMA 设备 | 11 24H2 仍有效 |
| VBS/HVCI 与 Device Guard | 内存完整性与 DMA 策略联动 | 企业镜像常开，家庭版默认关 |
| Linux `intel_iommu=on` 默认 strict 翻译 | 未映射访问被拒并记 fault | 5.x 起支持 `iommu.strict=0` 懒刷新，判据需区分 |
| Thunderbolt Security Level（none/user/secure） | 决定外部 PCIe 是否需授权 | 固件默认值因厂商而异，须现场读 |
| Apple Silicon 的 DMA 保护 | 外部 PCIe 设备受限更严 | 2026 年仍以平台策略为准，公开细节少（未验证） |
| AMD SEV / Intel TDX 加密内存 | DMA 读到密文，镜像"可读不可解" | 云上普遍，需结合平台侧密钥 |
| IOMMU 惰性刷新（lazy flush） | 故障记录可能延迟或不出现 | 仍有效，别把"无 fault"当"无访问" |

## 攻击链与解题流程

### Step 1 固定顺序：先取不可再生的证据

**目的**：DMA 采集会改变 PCIe 拓扑与内存状态，顺序错了就拿不到"采集前"的平台证据。

**命令**：

```bash
# 1) SPI/固件只读 dump（确认授权后再执行；chipsec 只读模块）
sudo python3 chipsec_main.py -m common.spi_desc,common.spi_lock -n
# 2) TPM quote（新鲜 nonce，先于任何重启或设备插拔）
tpm2_quote -c 0x81000003 -l sha256:0,1,2,3,4,5,6,7 -q "$(openssl rand -hex 16)" -m quote.msg -s quote.sig -o pcr.bin
# 3) IOMMU/DMAR 与设备树（必须在插采集卡之前）
sudo dmesg | grep -iE 'DMAR|IOMMU|AMD-Vi' > dmar_dmesg.txt
sudo lspci -tvv > lspci_tree.txt
for g in /sys/kernel/iommu_groups/*; do echo "== $g"; ls "$g/devices"; done > iommu_groups.txt
```

```powershell
# Windows 侧：先记录 DMA 保护状态与设备树
Get-CimInstance -ClassName Win32_DeviceGuard | Select-Object -ExpandProperty SecurityServicesRunning
msinfo32 /report "$env:TEMP\msinfo.txt"
Get-PnpDevice -PresentOnly | Export-Csv .\pnputil.csv -NoTypeInformation
```

**失败分支**：

- 无权限读 `/sys/kernel/iommu_groups`：改用 `dmesg` 的 DMAR 行与 `lspci -vv` 推断组关系，标注"组边界不可得"。
- TPM 设备不可用（无 TPM 或已被占用）：记录"quote 不可得"，并把 PCR 证据降级为 event log 单侧。
- chipsec 需要内核模块且平台不支持：只做 ACPI 表读取（`/sys/firmware/acpi/tables/DMAR`），并在报告中说明。

### Step 2 读出平台侧 DMA 策略

**目的**：判断"阻断"到底来自固件、OS 还是拓扑，这决定后续是换端口、换设备还是放弃。

**命令**：

```bash
# IOMMU 是否启用、是否直通
cat /proc/cmdline; dmesg | grep -iE 'DMAR: (IOMMU|Intel)|AMD-Vi:'
ls /sys/class/iommu/ 2>/dev/null
# 每个设备所在组与 ACS
for d in /sys/bus/pci/devices/*; do echo "$d -> $(readlink -f $d/iommu_group 2>/dev/null)"; done | head -20
sudo lspci -vv -s "$BDF" | grep -iE 'Access Control Services|ACS'
```

```powershell
# Kernel DMA Protection 与 Thunderbolt 状态
(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard).SecurityServicesConfigured
Get-PnpDevice -Class System | Where-Object { $_.FriendlyName -match 'Thunderbolt|USB4' } | Select-Object Status,FriendlyName
```

**失败分支**：

- `iommu_group` 链接为空：该设备未绑定 IOMMU（可能固件未覆盖），此时 DMA 不受翻译限制。
- `lspci -vv` 无 ACS 能力：隔离粒度不足，采集设备可能与目标设备同组，读取行为会互相干扰。
- Windows 侧 `SecurityServicesRunning` 为空：VBS 未运行，DMA 保护可能仅由固件端口策略承担。

### Step 3 枚举与映射采集设备

**目的**：确认设备是否真的拿到总线主控能力，并把"看得见"与"能用"分开。

**命令**：

```bash
# 插入后：设备是否枚举、驱动是否绑定、BAR 是否可用
sudo lspci -nn | tail -5
sudo lspci -vv -s "$BDF" | grep -E 'Control:|Region|Kernel driver'
# 只读：读厂商/设备 ID 与 BAR 大小，可选只读寄存器
sudo setpci -s "$BDF" 0.w
```

```powershell
# 采集栈侧：设备信息与自检（只读，不做写测试）
.\pcileech.exe probe
.\pcileech.exe info -vv
```

**失败分支**：

- 设备不枚举：换端口（CPU 直连优先）或检查 Thunderbolt 授权；不要反复热插拔，链路事件会污染日志。
- 枚举但 `Kernel driver` 为空：OS 把设备当未知设备，需按采集栈文档绑定其专用驱动/服务。
- `pcileech probe` 报 no device：区分"设备不存在"与"设备存在但被策略拒绝"，看 `dmesg` 是否有对应拒绝记录。

### Step 4 读取并做分段完整性校验

**目的**：把"读到了"升级为"读得对"，并让不可读区域显式化。

**命令**：

```bash
# 先读低地址小段，确认路径通；再按段读，每段算哈希
.\pcileech.exe dump -min 0x1000 -max 0x200000 -out seg0.raw
sha256sum seg0.raw
# 同一段读两次，比较；差异块即可疑区
.\pcileech.exe dump -min 0x1000 -max 0x200000 -out seg0b.raw
cmp -l seg0.raw seg0b.raw | head
```

**失败分支**：

- 读到定长 `0xFF`：多为未映射 MMIO/保留区，跳到下一个可读边界，不要把它当内存内容。
- 短读（返回长度 < 请求）：按页边界二分定位断点，记录断点地址作为"保护区边界"证据。
- 两次差异集中在同一大块：可能是目标在写（如轮询缓冲），先冻结目标侧活动再重读，或在报告中标注该区不稳定。

### Step 5 归因与结论分级

**目的**：把失败形态映射到具体层，给出可复核的结论，而不是一句"采集失败"。

**命令**：

```bash
# 汇总：故障记录、组关系、短读边界、CRC 差异块
grep -iE 'DMAR.*fault' dmar_dmesg.txt | tail -20
awk '{print $1}' shortread_boundaries.txt | sort -u | head
# 只读校验：把差异块地址与已知保护区（MMIO hole/保留区）对照
python3 - <<'PY'
holes = [(0xC0000000, 0x100000000)]  # 典型 3-4GiB MMIO hole，按实际 DMAR 修正
print([hex(a) for a in range(0xC0000000, 0xC0001000, 0x1000)][:3])
PY
```

**失败分支**：

- 无 DMAR 故障记录：可能 IOMMU 未生效或惰性刷新，结论写"未观测到拒绝"，不写"未被拒绝"。
- 差异块落在 MMIO hole：属预期，剔除后再评估剩余差异。
- 目标机已关机：运行时证据消失，只能出"配置层结论"。

## 常见变体与绕过

1. **`iommu=pt` 直通模式**：IOMMU 启用但不翻译，采集无阻；证据价值转为"配置意图"，需与固件表对照。
2. **裁剪 DMAR 表**：表只覆盖低地址，高地址 DMA 绕过翻译；破绽是表声明的地址范围与实际内存上限不一致。
3. **ACS 关闭的桥**：下游多设备共享组，隔离失效；判据是 `lspci -vv` 无 ACS 能力且组内多于一个设备。
4. **Thunderbolt 安全级别为 none**：外部 PCIe 直接建隧道，无需授权；判据是固件设置与 `authorized` 文件。
5. **Kernel DMA Protection 只对新设备生效**：已授权设备或内置槽位可能不受限；判据是设备首次连接时间与策略生效时间先后。
6. **加密内存**：SEV/TDX/TME 下 DMA 读到密文，镜像可读不可解；判据是平台加密状态与内存熵。
7. **用 MMIO 读副作用伪造**：读清寄存器导致第二次读不同，制造"数据在变"的假象；判据是差异集中在 BAR 区。
8. **SMRAM/保留区截断**：读到这里必断，形成固定短读边界；判据是边界地址与固件保留区声明一致。
9. **采集器限速/超时**：大块读超时后重试，造成重复段与错位；判据是镜像中出现周期性的重复块。
10. **虚拟机内做 DMA 采集**：嵌套场景下 IOMMU 是二层的，故障记录落在宿主；判据是 guest 内看不到 fault 而宿主有。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `pcileech` / `LeechCore` | 外部 DMA 采集栈 | 先 probe 再 dump，逐段校验 |
| `MemProcFS` | 把物理内存映射成文件视图 | 解析需匹配符号表 |
| `chipsec` | SPI/IOMMU/固件检查 | 用只读模块，避免改 NVRAM |
| `lspci -tvv` | 拓扑与 ACS 能力 | 判隔离粒度 |
| `/sys/kernel/iommu_groups/` | 组关系（只读） | 组内多设备即共享权限 |
| `dmesg` DMAR 行 | IOMMU 是否生效与故障 | 最硬的宿主侧证据 |
| `/sys/firmware/acpi/tables/DMAR` | 固件表原文 | 可离线解析覆盖范围 |
| `tpm2_quote` | PCR 证据（带 nonce） | 必须早于重启与插拔 |
| `Get-CimInstance Win32_DeviceGuard` | VBS/HVCI 状态 | Windows 侧 DMA 策略来源 |
| `thunderboltctl` / `authorized` | 隧道授权状态 | 只读查询即可 |
| `setpci -s BDF 0.w` | 只读读配置空间 | 不要写配置空间 |
| `iommu_group_check.py`（下文，只读） | 解析 lspci 与组关系 | 只读文本输入，不碰硬件 |

只读组关系检查脚本（输入是 `lspci -tvv` 与组目录清单的文本，不接触硬件）：

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读：从 lspci -tvv 文本与 iommu_groups 清单里找出共享组的设备与缺 ACS 的桥。
用法: python3 iommu_group_check.py lspci_tree.txt iommu_groups.txt
输入均为文本快照，脚本不访问 /dev/mem，不做任何写入。"""
import re, sys, pathlib

BDF = re.compile(r'^[-\s|+\\]*([0-9a-f]{2}:[0-9a-f]{2}\.[0-7])\s+(.*)$')
ACS = re.compile(r'Access Control Services', re.I)

def parse_tree(path):
    """返回 {bdf: 描述}，顺带记录每行是否声明 ACS。"""
    devs, acs = {}, {}
    for line in pathlib.Path(path).read_text(errors='ignore').splitlines():
        m = BDF.match(line)
        if m:
            devs[m.group(1)] = m.group(2).strip()[:80]
        if m and ACS.search(line):
            acs[m.group(1)] = True
    return devs, acs

def parse_groups(path):
    """解析形如 '== /sys/kernel/iommu_groups/7' + 设备行 的清单。"""
    groups, cur = {}, None
    for line in pathlib.Path(path).read_text(errors='ignore').splitlines():
        if line.startswith('=='):
            cur = line.split()[-1].rstrip('/').split('/')[-1]
            groups.setdefault(cur, [])
        elif cur and line.strip():
            groups[cur].append(line.strip().split('/')[-1])
    return groups

def main():
    devs, acs = parse_tree(sys.argv[1])
    groups = parse_groups(sys.argv[2])
    print(f'设备 {len(devs)} 个，IOMMU 组 {len(groups)} 个')
    for gid, members in sorted(groups.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0):
        if len(members) > 1:
            print(f'[共享组 {gid}] ' + ', '.join(f'{b}({devs.get(b,"?")})' for b in members))
    for bdf, desc in devs.items():
        if bdf not in acs and ('bridge' in desc.lower() or 'PCIe' in desc):
            print(f'[无 ACS] {bdf} {desc}')
    print('提示：共享组 + 无 ACS 同时成立时，隔离只能到组粒度')
    return 0

if __name__ == '__main__':
    sys.exit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"IOMMU 开启"当"采集被阻" | 结论写成"平台阻止了 DMA" | 查 `/proc/cmdline` 是否 `iommu=pt`，查 DMAR 故障记录 |
| 把全 `0xFF` 当内存内容 | 镜像里出现大段 FF | 对照物理地址图，FF 段多落在 MMIO/保留区 |
| 只算整镜像哈希 | CRC 失配时无法定位 | 改分段哈希，差异块对齐原因 |
| 先插采集卡再记 IOMMU | 设备树里出现采集设备 | 固定顺序：先设备树与 DMAR，再插板 |
| 读 MMIO 当普通内存 | 第二次读数据不同 | 差异集中在 BAR 区即判副作用 |
| 无 fault 记录即"未尝试" | 结论过强 | 惰性刷新下 fault 可能不出现，改"未观测" |
| 把短读当采集失败 | 丢弃整段数据 | 二分定位边界，边界本身是证据 |
| 在 Thunderbolt `none` 级别下谈"授权绕过" | 前提不成立 | 先读固件安全级别与 `authorized` 值 |

## 进阶方向

1. **DMAR 表离线解析**：把 `/sys/firmware/acpi/tables/DMAR` 按 ACPI 结构拆开，核对 DRD 覆盖的设备范围与实际内存上限。
2. **IOMMU 故障时序建模**：把 fault 地址序列与采集时间对齐，反推"哪些地址被尝试读过"。
3. **加密内存的可用性边界**：SEV/TDX 下哪些区域仍为明文（如共享页），决定镜像能解出多少（未验证）。
4. **PCIe 拓扑指纹**：端口数量、switch 层级、链路速率可作为"是否为同一平台"的判据，用于识别换机。
5. **固件日志补位**：部分平台的固件带 DMA 保护审计事件，需按厂商工具导出，公开细节因平台而异。

## 参考来源

- [Kernel DMA Protection for Thunderbolt (Microsoft)](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt) （访问于 2026-12-14）
- [Kernel DMA Protection for OEMs (Microsoft)](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-kernel-dma-protection) （访问于 2026-12-14）
- [Linux Thunderbolt 管理文档](https://kernel.org/doc/html/v5.1/admin-guide/thunderbolt.html) （访问于 2026-12-14）
- [Direct memory access protections (Apple Platform Security)](https://support.apple.com/guide/security/direct-memory-access-protections-seca4960c2b5/web) （访问于 2026-12-14）
- [ufrisk/pcileech: DMA attack toolkit](https://github.com/ufrisk/pcileech) （访问于 2026-12-14）
- [ufrisk/LeechCore: memory acquisition library](https://github.com/ufrisk/LeechCore) （访问于 2026-12-14）
- [ufrisk/MemProcFS: physical memory as a file system](https://github.com/ufrisk/MemProcFS) （访问于 2026-12-14）
- [CHIPSEC: platform security assessment framework](https://github.com/chipsec/chipsec) （访问于 2026-12-14）
- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) （访问于 2026-12-14）
