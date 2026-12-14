---
title: "CTF Forensics - SSD 固件隐藏区与 OP 区"
categories: ["forensics"]
topics:
  - "over-provisioning 与保留块"
  - "HPA/DCO 容量伪装"
  - "Identify 与 SMART 容量对账"
  - "芯片级读取与采集阶梯"
  - "FTL 映射与固件元数据"
signals:
  - "smartctl 的 User Capacity 与 NAND 标称差值接近 7%"
  - "分区表最后 LBA 小于块设备可寻址扇区数"
  - "hdparm -N 的 max sectors 小于 IDENTIFY 的 LBA 总数"
  - "nvme id-ns 的 nsze 与 ncap 不相等"
  - "镜像文件大小与 blockdev --getsize64 不一致"
  - "SMART 属性 5/187/197 增长但文件系统无坏块记录"
  - "USB 桥接后容量被取整到 GiB 边界"
  - "固件版本 fr 与厂商发布记录不符"
load_when: "样本给出 SSD 镜像、smartctl 输出或设备容量异常，需要判断差异来自 OP 区、HPA/DCO 伪装、桥接截断还是单位换算时加载本文"
---

# CTF Forensics - SSD 固件隐藏区与 OP 区
> **适用版本**：ATA-4/ATA-6 引入的 HPA/DCO；NVMe 1.4 起的 TNVMCAP/UNVMCAP 字段；smartmontools 7.x、nvme-cli 2.x，至 2026 年现行版本
> **最后更新**：2026-12-14
> **覆盖**：OP 区与固件保留块的不可寻址性、HPA/DCO 的主机侧伪装、Identify/SMART/分区表三面容量对账、从写阻塞到芯片级读取的采集阶梯与结论边界
> **参考**：见文末「参考来源」，芯片级结论标注为工程经验，未把厂商未公开行为写成规范
> **边界**：本文只讨论 SSD 内部隐藏容量与采集面；文件系统与分区雕复见 `misc-disk-forensics`，PCIe/DMA 类硬件植入见 `misc-hardware-implant-dma`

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

SSD 的「隐藏区」在取证上分三类：主机可见但被裁剪的、主机不可见但控制器可写的、以及只在固件内部存在的。判据必须能区分它们，否则会把单位换算写成隐藏区。

| 观察到的现象 | 更可能的解释 | 首选验证 |
| --- | --- | --- |
| 标签 500GB，镜像 465GiB | 十进制与二进制换算 | 用字节数对齐，别用 GiB 比 GB |
| `User Capacity` 比 NAND 标称少约 7% | 厂商预留 OP | 用原始 NAND 容量算比值 |
| 分区表最后 LBA 小于设备总扇区 | 尾部有未分区空间 | `parted unit s print` 与 `blockdev` |
| `hdparm -N` 报告 max sectors 偏小 | HPA 生效 | `hdparm -N` 与 `--dco-identify` |
| `nvme id-ns` 的 `ncap` 小于 `nsze` | namespace 级容量裁剪 | 与 `id-ctrl` 的 `tnvmcap` 对账 |
| `blockdev --getsize64` 小于镜像文件 | 镜像被截断或设备被缩容 | `stat` 镜像大小与 `dd` 计数 |
| SMART 5/187/197 增长但无坏块 | 重映射发生在 FTL 层 | 看 `media_errors` 与错误日志 |
| USB 桥接后容量取整 | 桥接芯片不透传真实容量 | 换直连 SATA/NVMe 复测 |
| 固件版本 `fr` 与厂商发布不符 | 固件被改或设备是拼装 | `nvme id-ctrl` 的 `mn`/`sn`/`fr` |
| 同一型号两块盘 OP 比例不同 | 企业级与消费级配置差异 | 对比 `tnvmcap` 与 `nsze` |
| 同一盘两次 Identify 容量不同 | HPA 被设置或移除 | `hdparm -N` 与 `--dco-identify` 复测 |
| 镜像两次采集哈希不同 | 后台 GC 或 SLC 缓存回收 | 写阻塞后重采并记录时间 |

## 核心知识点

### 1. 三种「看不见」：HPA/DCO、OP 区、固件元数据

先把三个概念拆开，它们的取证含义完全不同。

- HPA（Host Protected Area）：ATA 的 SET MAX ADDRESS 机制，把可用 LBA 上限压到真实容量之下；主机侧看是「盘变小了」，但 `hdparm -N` 能读出被压的上限，`--dco-identify` 可看 DCO 是否也参与。
- DCO（Device Configuration Overlay）：比 HPA 更底层，可屏蔽容量与特性；`hdparm --dco-identify` 显示真实配置，恢复需 `--dco-restore`，属于破坏性操作。
- OP 区（over-provisioning）：控制器内部保留的 NAND 块，用于坏块替换、GC 与磨损均衡；主机没有任何 ATA/NVMe 命令能按 LBA 读取，消费级常见 7%，企业级更高。
- 固件元数据：FTL 映射表、坏块表、SLC 缓存索引、SMART 日志、掉电保护计数，存放在保留区或独立 NOR，主机同样不可见。
- 判别顺序：先看容量差是否能被 HPA/DCO 解释（主机命令可读），再看是否只是 OP（只有比值与 SMART 可证），最后才是固件私有区（需芯片级或厂商通道）。
- 反取证视角：OP 区不是「垃圾桶」。GC 会持续搬移有效页并擦除旧块，写入越活跃，OP 里的历史数据越少；「OP 里一定有删除文件」是错误前提。
- 概念别混：spare blocks 是坏块替换池，OP 是给 GC 留的余量，两者在固件里可能重叠管理，但报表口径不同，不能互相换算。
- 主机侧没有任何标准命令能按物理地址读 NAND；所有「读 OP」的说法都必须落到厂商通道或芯片级，否则只是推测。
- HPA 被移除后容量会「变大」，反向使用也是检测信号：同一设备前后两次 Identify 的容量不一致，先怀疑 HPA/DCO 被动过。

### 2. 容量对账：从 IDENTIFY 到分区表

所有结论都要落在字节数上，扇区数只是中间量。

- ATA IDENTIFY：word 60–61 是 LBA28 可寻址扇区数，word 100–103 是 LBA48；`smartctl -i` 的 `User Capacity` 与 `hdparm -I` 的 `LBA48 user addressable sectors` 应一致。
- NVMe Identify Namespace：`nsze`（命名空间大小）、`ncap`（容量）、`nuse`（已用）；`nvme id-ns /dev/nvme0n1` 直接给出。
- NVMe Identify Controller：`tnvmcap`（总 NVM 容量）与 `unvmcap`（未分配容量）在 NVMe 1.4 起可选上报；有值时可用 `tnvmcap - nsze` 估算预留，但厂商可以不报。
- 块设备层：`blockdev --getsize64` 给字节数，`lsblk -b` 给字节数，`cat /sys/block/<dev>/size` 给 512 字节扇区数。
- 分区层：`parted unit s print` 与 `mmls` 给最后可用 LBA；GPT 备份头在盘尾，若镜像被截断，备份头缺失会先于分区表暴露。
- 单位陷阱：厂商标称 500GB 是 500×10^9 字节，`lsblk` 显示 465.8GiB；直接拿 465 与 500 相减会得到「35GB 隐藏区」的假结论。
- 合理差值：消费级 7% OP 对应 `(raw - user) / user ≈ 7%`；企业级常见 28%，但同一型号不同固件也可能不同，必须以 `tnvmcap` 或厂商 datasheet 为准。
- 桥接陷阱：USB-SATA/NVMe 桥接可能按自己的固件上报容量，`/sys/block` 的 size 来自桥接而非盘体；此时只有 `smartctl -d sat` 的 Identify 才是盘体真实值。

### 3. SMART 与厂商日志能证明什么

SMART 能证明「这块盘被怎么用过」，不能证明「某个 LBA 上曾有什么」。

- SATA 关键属性：5 Reallocated_Sector_Ct、9 Power_On_Hours、12 Power_Cycle_Count、173/177 磨损、187 Reported_Uncorrect、197 Current_Pending_Sector、231 SSD_Life_Left（厂商自定义）、233 Media_Wearout、241/242 LBAs 读写。
- NVMe SMART/Health（log page 0x02）：`critical_warning`、`avail_spare`、`spare_thresh`、`percent_used`、`data_units_read/written`、`power_cycles`、`power_on_hours`、`unsafe_shutdowns`、`media_errors`、`num_err_log_entries`。
- `nvme fw-log` 给出固件槽与 revision；`nvme error-log` 给出错误条目与 LBA（若控制器填了）；`nvme effects-log` 可看命令支持集。
- 能证明：使用强度、掉电次数、重映射趋势、固件版本；这些与「设备是否被换过」「镜像是否来自这块盘」直接相关。
- 不能证明：OP 区内容、已 TRIM 的数据、GC 之后的旧页；`percent_used` 只反映寿命消耗，不反映数据分布。
- 反取证视角：攻击者无法直接改 SMART，但可以通过大量写入把 `data_units_written` 拉高、把旧块擦掉；因此「写入量异常大」本身就是痕迹。

### 4. 采集面阶梯：从写阻塞到芯片级

每往下一层，证据更全，但设备状态改变更多，必须在报告里写明层级。

- 第 0 层：写阻塞直连（SATA/NVMe 转 USB 桥接 + 只读器）。阻止主机写入，但上电后控制器仍可能做 GC，TRIM 标记的页仍会被回收。
- 第 1 层：逻辑镜像。`ddrescue` 处理坏道，`dc3dd` 带哈希，`guymager`/`ewfacquire` 产出 E01；必须记录 `blockdev --getsize64` 与镜像字节数。
- 第 2 层：厂商通道。部分厂商提供工厂模式或诊断命令，可读保留区；这是「厂商未公开行为」，结论要标注来源与不确定性。
- 第 3 层：芯片级。BGA 拆焊、NAND 读卡器、ECC 校验、XOR 去扰、FTL 重组；需要同型号主控的映射算法，成本最高。
- 第 4 层：固件调试。JTAG/UART 进主控，读 RAM 中的映射表；只在实验室环境下可行，CTF 里多为「给出 dump 让分析」。
- 铁律：任何一层都要先记录设备身份（`mn`/`sn`/`fr`、容量、SMART），再动数据；否则后面无法证明「分析的是同一块盘」。

### 5. CTF 里的容量差证据链

CTF 常把「容量差」做成一条可验证的链，而不是真去拆芯片。

- 第一步固定三个数：设备可寻址字节数、镜像字节数、分区表最后 LBA；三者不一致就是缺口。
- 第二步算比值：`(raw - user) / user`；接近 7% 或 28% 时优先解释为 OP，而不是「被隐藏的分区」。
- 第三步看 SMART：`percent_used` 高、`data_units_written` 大，说明 OP 被反复擦写，里面残留概率低；反之则可能有旧页。
- 第四步看固件：`fr` 与厂商发布记录不符、`mn` 与外壳标签不符，说明设备被改过，容量差可能是伪装而非 OP。
- 第五步给结论边界：能证明「存在不可寻址容量」，不能证明「其中有什么」；把「不可证」写进报告，比编一个隐藏分区更专业。
- 报告里按「可寻址 / 不可寻址 / 未采集」三档写，比二分的「有/无隐藏区」更接近事实，也方便复核者判断采集层级。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| HPA（ATA-4）与 DCO（ATA-6） | 主机可见的容量裁剪，可读可恢复 | 消费级 SSD 多不支持或桥接不透传，企业盘仍可能保留 |
| OP 区（厂商设定 7%/28%） | 主机完全不可寻址 | 消费级约 7%，企业级更高，具体以 datasheet 为准 |
| NVMe 1.4 的 `tnvmcap`/`unvmcap` | 控制器可上报总容量与未分配量 | 可选字段，部分盘返回 0，不能强依赖 |
| TRIM/discard | 释放映射，后台 GC 擦除 | 主流 OS 默认开启，删除后残留窗口以分钟到小时计 |
| TCG Opal 2.0 | 加密擦除与锁定 | 企业级常见，消费级少 |
| `nvme format --ses=1/2` | 用户数据擦除/加密擦除 | 命令仍在，厂商实现差异大 |
| USB-SATA/NVMe 桥接 | 容量与命令透传受限 | 新桥接芯片改善有限，取证仍建议直连 |
| smartmontools 7.x | 属性与 NVMe 日志解析 | 仍是主要只读工具，厂商属性需对照文档 |

## 攻击链与解题流程

### Step 1 设备识别与只读接入

**目的**：先确认「这块盘是什么」，再谈容量；身份错了一切对账都无意义。

**命令**：

```bash
lsblk -b -o NAME,SIZE,TYPE,MODEL,SERIAL
smartctl -i /dev/sdX
nvme id-ctrl /dev/nvme0n1 | grep -E 'mn|sn|fr|tnvmcap|unvmcap'
```

**失败分支**：USB 桥接不返回完整 Identify 时，换 `smartctl -d sat`，仍失败则拆盘直连；设备被锁（Opal）时先确认是否有管理员密钥，否则只能做逻辑镜像。

### Step 2 容量三面对账

**目的**：把设备、镜像、分区表三组数字统一到字节，定位差值来源。

**命令**：

```bash
blockdev --getsize64 /dev/sdX
stat -c '%s' image.dd
parted -s /dev/sdX unit s print
mmls image.dd
```

**失败分支**：镜像被压缩或稀疏时 `stat` 不可信，用 `du --apparent-size` 与 `qemu-img info` 复核；分区表损坏时以 GPT 备份头与文件系统超级块交叉验证。

### Step 3 SMART 与日志页采样

**目的**：判断设备使用强度与固件状态，为「OP 是否有残留」提供概率判断。

**命令**：

```bash
smartctl -a /dev/sdX
nvme smart-log /dev/nvme0n1
nvme fw-log /dev/nvme0n1
nvme error-log /dev/nvme0n1
```

**失败分支**：NVMe admin passthrough 被驱动或桥接拦截时，换 Linux 直连或厂商工具；只拿到摘要时，用 `percent_used` 与 `data_units_written` 做相对比较，不给绝对结论。

### Step 4 探测 HPA/DCO 与 namespace 裁剪

**目的**：确认容量差是主机侧伪装（可恢复）还是控制器内部保留（不可读）。

**命令**：

```bash
hdparm -N /dev/sdX
hdparm --dco-identify /dev/sdX
nvme id-ns /dev/nvme0n1
nvme list
```

**失败分支**：`hdparm -N` 报不支持不代表没有 HPA，可能是桥接不透传；换直连复测。`nvme id-ns` 的 `ncap` 与 `nsze` 相等也不能排除 OP，只是没有 namespace 级裁剪。

### Step 5 判定采集层级与结论边界

**目的**：在「能读到什么」和「能证明什么」之间划清界限。

**命令**：

```bash
sha256sum image.dd
ddrescue -n /dev/sdX image.dd mapfile
python3 -c "print((raw-user)/user)"  # 代入字节数，算 OP 比例
```

**失败分支**：无芯片级设备时，不要声称读过 OP 区；只能给出「存在不可寻址容量 + SMART 佐证」的结论。镜像与设备哈希不一致时，先排查桥接与缓存，再谈篡改。

## 常见变体与绕过

1. HPA 缩容伪装：把盘压小后放入伪装的「小容量」分区表，主机侧只看到缩减后的容量；`hdparm -N` 是主要破绽。
2. DCO 屏蔽：比 HPA 更隐蔽，可屏蔽容量与特性；`--dco-identify` 能读出真实配置。
3. USB-SATA 桥接截断：桥接芯片按 28-bit LBA 或固定表上报，容量被取整；直连即恢复。
4. 多 namespace：NVMe 把容量拆成多个 namespace，只看 `nvme0n1` 会漏掉其他 namespace；`nvme list` 全列。
5. SED/Opal 锁定：未解锁时读不到数据，容量正常但内容全密文；先确认锁定状态再谈隐藏区。
6. TRIM 后 OP 残留误判：删除后控制器很快擦除，看到「OP 里有旧数据」多半是缓存页而非被删文件。
7. SLC 缓存区动态变化：写入初期数据先落 SLC 缓存，容量与映射随时变化；同一镜像两次采集可能不同。
8. Flex capacity 类隐藏区：厂商可动态调整可见容量，隐藏部分对主机不可见；学术研究已给出攻击模型，但量产实现因厂商而异。
9. 虚拟磁盘 thin provision：qcow2/vhdx 的「虚拟容量」大于实际占用，和 SSD OP 是两件事，别混为一谈。
10. 4Kn 与 512e 混用：扇区换算错误会制造「容量差」，用字节数复核即可排除。
11. 固件降级回滚：刷回带漏洞的旧版本再投放，版本号看起来合法但低于当前基线，需对照发布历史。
12. 保留区擦除工具误用：厂商工具清 OP 时整片擦除，残留归零，别把「擦得干净」当成「没有动过」。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `smartctl` | Identify 与 SMART | `-i`、`-a`、`-x`；桥接用 `-d sat` |
| `nvme` | NVMe 日志与 namespace | `id-ns`、`id-ctrl`、`smart-log`、`fw-log` |
| `hdparm` | HPA/DCO 读取 | `-N` 只读；`--dco-identify` 只读 |
| `lsblk` | 容量与拓扑 | `-b` 输出字节数 |
| `blockdev` | 设备字节数 | `--getsize64` |
| `parted` | 分区与最后 LBA | `unit s print` |
| `mmls` | 镜像分区布局 | Sleuth Kit，只读 |
| `ddrescue` | 坏道镜像 | 先 `-n` 快速扫，再精修 |
| `dc3dd` | 带哈希的镜像 | 输出校验值 |
| `guymager` | 图形化采集 | 生成 E01 与日志 |
| `ewfacquire` | E01 采集 | 记录元数据 |
| `binwalk` | 固件/镜像结构 | 找嵌套容器 |
| `strings` | 固件版本与标识 | 与 `fr` 字段对照 |
| `hexdump`/`xxd` | 扇区与页级查看 | 只读，配合偏移换算 |

下面脚本只读汇总容量三面数据并计算 OP 比例，不调用任何写命令。

```bash
#!/usr/bin/env bash
#只读：对账块设备、镜像与分区表的容量，输出 OP 比例与不一致项
set -u
DEV="${1:-/dev/sdX}"
IMG="${2:-}"

dev_bytes=$(blockdev --getsize64 "$DEV" 2>/dev/null || echo 0)
echo "device_bytes=$dev_bytes"

if command -v smartctl >/dev/null 2>&1; then
  smartctl -i "$DEV" 2>/dev/null | grep -E 'User Capacity|Sector Size|Total NVM Capacity' || true
fi

if command -v nvme >/dev/null 2>&1; then
  nvme id-ns "${DEV}" 2>/dev/null | grep -E '^nsze|^ncap|^nuse' || true
fi

if [ -n "$IMG" ] && [ -f "$IMG" ]; then
  img_bytes=$(stat -c '%s' "$IMG")
  echo "image_bytes=$img_bytes"
  if [ "$img_bytes" -ne "$dev_bytes" ]; then
    echo "warn: 镜像与设备字节数不一致，差值=$((dev_bytes - img_bytes))"
  fi
fi
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 OP 当可恢复分区 | 容量少 7% 就去找隐藏分区 | 算比值并看 SMART，确认不可寻址 |
| 用 GiB 比 GB | 500GB 对 465GiB 得出 35GB 缺口 | 统一换算成字节 |
| 用镜像大小代表设备容量 | 镜像被截断却以为盘变小 | `blockdev --getsize64` 与 `stat` 对比 |
| 把桥接报错容量当隐藏区 | 换桥接容量就变 | 直连复测 |
| 认为 secure erase 一定清 OP | 擦除后仍检出旧数据 | 看 `percent_used` 与 GC 状态，标注不确定 |
| 忽略 TRIM 的时间差 | 删除后立刻镜像，残留很多 | 记录采集与删除的时间间隔 |
| 把属性 231 当统一寿命 | 不同厂商数值含义不同 | 对照厂商文档，不跨型号比较 |
| 忽略 GPT 备份头 | 盘尾被截断但分区表仍可读 | `gdisk -v` 与 `mmls` 检查备份头 |
| 把 spare 区当 OP 区 | 两个概念混用导致结论错位 | 分别算可用备用块与 OP 比例 |

## 进阶方向

1. 对同型号多块盘建立 `tnvmcap/nsze` 基线，识别异常裁剪而非默认 OP。
2. 用 SMART 的写入量与掉电次数建立「设备使用画像」，辅助判断镜像是否来自该盘。
3. 研究 Flex capacity 类动态隐藏区的取证可复现性，区分学术模型与量产实现（部分结论未验证）。
4. 芯片级流程标准化：拆焊、读 NAND、ECC、XOR、FTL 重组的每一步都留哈希与照片。
5. 对 NVMe 多 namespace 与 ZNS 设备建立单独的采集脚本，避免只抓 `n1`。
6. 把采集层级写进报告模板，明确「未读取 OP 区」与「OP 区为空」不是一回事。

## 参考来源

- [smartmontools - SMART 与设备信息](https://www.smartmontools.org/) （访问于 2026-12-14）
- [nvme-cli - NVMe 用户态工具](https://github.com/linux-nvme/nvme-cli) （访问于 2026-12-14）
- [NVM Express - Specifications](https://nvmexpress.org/specifications/) （访问于 2026-12-14）
- [SNIA - SMART 标准与 twist](https://www.snia.org/tech_activities/standards/curr_standards/smart) （访问于 2026-12-14）
- [T13 - ATA 规范（HPA/DCO）](https://www.t13.org/) （访问于 2026-12-14）
- [Forensic Issues and Techniques to Improve Security in SSD with Flex Capacity Feature](https://arxiv.org/abs/2112.13923) （访问于 2026-12-14）
- [ElcomSoft - Life after Trim: Factory Access Mode](https://blog.elcomsoft.com/2019/01/life-after-trim-using-factory-access-mode-for-imaging-ssd-drives/) （访问于 2026-12-14）
- [JEDEC - 存储标准文档](https://www.jedec.org/standards-documents) （访问于 2026-12-14）
