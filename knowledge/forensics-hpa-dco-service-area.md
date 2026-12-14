---
title: "CTF Forensics - HPA/DCO 与服务区隐藏"
categories: ["forensics"]
topics:
  - "ATA SET MAX ADDRESS 与 HPA 的可逆性"
  - "DCO 与设备配置覆盖对容量与特性的裁剪"
  - "容量、分区表、镜像长度三处对账"
  - "服务区与固件模块为何在 LBA 之外"
  - "取证侧先探后恢复再镜像的采集顺序"
signals:
  - "`hdparm -N` 输出中 current 小于 native，或直接标注 HPA is enabled"
  - "`hdparm --dco-identify` 的 Real max sectors 大于 Current max sectors"
  - "`dmesg` 出现 `HPA detected: current ..., native ...`"
  - "`parted` 报 backup GPT table is not at the end of the disk"
  - "镜像最后一个 LBA 小于 GPT 主头记录的 AlternateLBA"
  - "分区表最后分区的结束扇区超出镜像末尾"
  - "`blockdev --getsz` 的扇区数小于 `smartctl -i` 的 User Capacity 换算值"
  - "同一个盘直连 SATA 与经 USB 桥接时报告容量不同"
load_when: "镜像或设备报告的容量比预期少、分区表与镜像长度对不上、或怀疑尾部存在隐藏分区与厂商服务区时加载"
---

# CTF Forensics - HPA/DCO 与服务区隐藏

> **适用版本**：ATA-6 至 ACS-5 的 PATA/SATA 设备、Linux 内核 2.6 至 6.x 的 libata、sg3_utils 1.4x、hdparm 9.5x；NVMe 上无同名机制，等价物见核心知识点
> **最后更新**：2026-12-14
> **覆盖**：HPA/DCO 的识别命令与容量对账、分区表矛盾判读、服务区边界、恢复顺序与采证风险、现代设备的等价机制
> **参考**：T13 的 ATA 规范、hdparm 与 sg3_utils 文档、GNU Parted 手册、NVMe 规范、NIST SP 800-88 Rev.2
> **边界**：只写"容量被裁掉与如何证明"这一层，磁盘整体布局与分区解析见 `misc-disk-forensics`，RAID 与 LVM 的卷层结构见 `forensics-raid-lvm`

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

HPA 与 DCO 的共同点是"设备自报的容量比物理容量小"，区别在于改的是哪一层记录。识别时先问"少掉的那部分在谁的报告里消失"。

| 看到 | 说明 |
| --- | --- |
| `hdparm -N` 显示 `max sectors = 小/大, HPA is enabled` | HPA 生效，尾部被裁掉，可逆 |
| `hdparm -N` 显示两个值相等且 `HPA is disabled` | 没有 HPA，容量差异要从别处找 |
| `--dco-identify` 的 `Real max sectors` 大于 `Current max sectors` | DCO 裁掉了容量或禁用了特性 |
| `--dco-identify` 报 checksum 错误 | 配置区被改坏或读取方式不对，先别下结论 |
| `dmesg` 有 `HPA detected: current X, native Y` | 内核在探测时已发现差异，最省事的判据 |
| `parted` 报 backup GPT table is not at the end of the disk | 备份头位置与设备容量不符，典型 HPA 症状 |
| 镜像最后 LBA 小于 GPT 主头的 AlternateLBA | 镜像被截断或设备容量被裁剪，二者必居其一 |
| 分区表最后分区的结束扇区超出镜像末尾 | 分区表按"原容量"写的，镜像却按"现容量"采的 |
| 直连 SATA 与经 USB 桥接容量不同 | 桥接芯片吞掉了 ATA 直通命令，USB 下看不到 HPA |
| 镜像总扇区数比同型号盘少 1 至 2 GB | 常见于"裁一个分区大小"的隐藏手法 |

这里最容易犯的错是"只看操作系统报告的容量"。HPA 生效时 IDENTIFY DEVICE 本身就返回裁剪后的值，所以 `lsblk`、`Get-Disk`、`smartctl -i` 全都一致地"少报"——三处一致不代表容量正确，只能说明裁剪发生在比它们更底层的地方。

## 核心知识点

### HPA：改的是"上报容量"，不是数据

HPA（Host Protected Area）通过 ATA 的 SET MAX ADDRESS 命令把设备可寻址的 LBA 上限改小。之后：

- IDENTIFY DEVICE 返回的 LBA 总数变成裁剪后的值，操作系统据此建盘。
- 被裁掉的尾部**数据一个字节都没动**，只是不再被 LBA 寻址。
- 该设置可逆：把上限改回原生值，尾部立刻重新可见。

因此 HPA 是"隐藏"而不是"擦除"。经典的 CTF 设定是：先把盘用满、写一个文件系统，再裁掉末尾 1 GB，然后在正常容量里放一个看起来干净的卷。恢复容量后，尾部那个文件系统连同里面的文件完整可读。

判据只有一条真正可靠：让设备自己报出原生容量并对比。`hdparm -N` 就是干这个的，它输出的 `current/native` 两个值不等即说明存在 HPA。注意 `-N` 不带参数是查询，带参数是**修改**——取证时手滑一次就把证据改了。

### DCO：比 HPA 更低一层的裁剪

DCO（Device Configuration Overlay）作用于设备配置层，能做两件事：裁剪上报容量、禁用特性集（如 48 位寻址、某些命令）。它的优先级高于 HPA：DCO 决定"设备最大能报多少"，HPA 在此基础上再裁。

识别路径是 DEVICE CONFIGURATION IDENTIFY 子命令，`hdparm --dco-identify` 的输出里有 `Real max sectors`、`Current max sectors` 与 `DCO Revision`。`Real max sectors` 大于 `Current max sectors` 时，说明 DCO 把容量压小了。

两点必须记住：

1. DCO 修改通常要求设备处于解锁状态，且部分厂商要求先解 HPA 才能动 DCO。
2. `--dco-restore` 会把 DCO 恢复成出厂默认，**同时可能把被裁剪的容量与特性一起恢复**——这一步在取证上是"让证据重新可见"，在分析机上对副本执行才安全。

### 容量对账的三处：IDENTIFY、分区表、镜像长度

任何"容量不对"的怀疑，都用这三处交叉：

| 对账点 | 取值来源 | 异常表现 |
| --- | --- | --- |
| 设备层 | `hdparm -N` 的 native、`--dco-identify` 的 Real max sectors | 原生值明显大于当前上报值 |
| 分区表层 | GPT 主头的 AlternateLBA 与 LastUsableLBA、MBR 的 0x1C6 起始 LBA + 扇区数 | 声明范围超出镜像末尾 |
| 镜像层 | 文件大小 ÷ 512（或 4096） | 不是常见容量档位，或比同型号盘小一档 |

三者关系可以推出四种结论：

```text
设备层正常 + 分区表不越界 + 镜像完整      → 容量无异常
设备层正常 + 分区表越界 + 镜像偏小        → 镜像采集时被截断，证据不足
设备层异常 + 分区表越界 + 镜像等于现容量  → HPA/DCO 生效，尾部未采
设备层异常 + 分区表正常 + 镜像完整        → 隐藏区被重新分区过，或分区表被改写过
```

第三行是最常见的 CTF 形态：分区表还按原容量写着，镜像却按裁剪后的容量采的，`parted` 一句话就把矛盾点出来了。

### 服务区：LBA 之外的那块地

服务区（service area）是厂商保留的、不被 LBA 寻址的区域，通常存固件模块、缺陷表（P-list/G-list）、SMART 日志与校准参数。它与 HPA 的区别在于：

- HPA 裁掉的部分仍属用户数据区，只是"不报告"，恢复上限即可读。
- 服务区不在用户数据区里，任何 LBA 级命令都读不到；访问需要厂商专用 ATA 命令或直接读 NAND 芯片。

服务区的存在会带来两个取证后果：

1. **容量差不一定等于隐藏数据**。部分盘的原始容量与用户容量差就是服务区与 OP，属正常现象；把它当 HPA 会得出错误结论。
2. **固件级隐藏可以做到"LBA 完全正常但盘上有第二份数据"**。这类题目在 CTF 里极少见，通常只作为"为什么 LBA 层结论不完整"的边界说明。

判断是不是服务区而非 HPA，看 `hdparm -N`：HPA 会明确报告 current/native 差异，服务区不会。

### 恢复顺序：先探、再恢复、最后镜像

HPA/DCO 的恢复本身是对设备配置的写操作，顺序错了会丢证：

1. **先探**：在任何写操作之前记录 `hdparm -N`、`--dco-identify`、`smartctl -i`、`sg_readcap -l` 的原始输出。这份输出是"设备当时状态"的唯一快照，恢复后再也拿不回来。
2. **再算**：用 native 容量与当前镜像大小算出差值，预估被隐藏的扇区数，判断尾部是否值得恢复。
3. **后恢复**：在副本设备或经授权的原件上执行 `hdparm -N p<native>` 或 `--dco-restore`，并记录执行时间与操作者。
4. **再镜像**：从 LBA 0 重新采到新的 native 上限，不要只补采尾部——文件系统元数据可能跨边界。
5. **交叉验证**：拿新镜像与旧镜像的公共前缀做哈希比对，确认恢复动作没改变已采部分。

只补采尾部是常见错误：GPT 的备用头在尾部，主头在头部，只补尾部会得到一个"备份头存在但主头记录的 AlternateLBA 还没更新"的矛盾镜像。

### 检测侧补洞：裁剪动作会留下什么

HPA/DCO 的隐蔽性来自"设备自报"，但它仍留下痕迹：

1. **内核探测日志**：libata 在发现 HPA 时会打印 current/native 差异，这是最直接的证据。
2. **分区表与镜像长度的矛盾**：上面三处对账，任何一处越界都指向容量被裁。
3. **SMART 与设备计数**：部分盘记录上电时间、写入量，与"容量应有的写入量"对不上时说明有隐藏区。
4. **固件版本与型号对照**：同型号盘的公开容量档位是固定值，少了 1 GB 就不正常。
5. **采集日志**：正规流程会记录 `hdparm -N` 输出，缺这一项本身就是采集缺陷。
6. **GPT 备份头缺失**：只采到现容量时备份头必然不在末尾，`parted`/`sgdisk -v` 会直接报错。

对攻击方来说，HPA 的弱点不是"能被发现"而是"改了就留下 current≠native 这个状态"——只要取证方想到去查，一分钟就能确认。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| ATA SET MAX ADDRESS（ATA-4 起） | HPA 的标准实现，可裁容量、可逆 | 仍有效；新盘固件普遍支持，但部分 OEM 盘锁定 |
| SET MAX ADDRESS EXT（48 位，ATA-6 起） | 大容量盘上的 HPA | 2 TB 以上盘必须走这条 |
| DCO（ATA-5 起） | 设备配置覆盖，可裁容量与禁用特性 | 仍有效；`hdparm --dco-identify` 可读 |
| libata 的 HPA 探测（Linux 2.6 起） | `dmesg` 直接给 current/native | 仍保留，是 Linux 侧最快的判据 |
| USB-SATA 桥接 | 多数桥接芯片不转发 ATA 直通 | 仍普遍，导致 USB 下 HPA"看不见" |
| NVMe 的 namespace 容量 | 用 namespace 大小与 NVMcap 的差异实现类似效果 | 现代等价物，见进阶方向 |
| NIST SP 800-88 Rev.1 | 服务区与重映射区的处置建议 | 2025-09-26 撤下，Rev.2 取代，引用旧版会显得过时 |
| 厂商级工具（PC-3000 一类的固件级设备） | 服务区与固件模块访问 | 仍依赖商业硬件，公开可得性低 |

结论：HPA/DCO 是"上世纪的机制、2026 年仍然有效"的典型。它的防护价值极低（一条命令就能查），但在 CTF 里作为"容量异常"的设定仍然常见。

## 攻击链与解题流程

### Step 1 探设备能力与原生容量

**目的**：在做任何写操作前，把设备自报的当前容量、原生容量、特性集全部记录下来。

**命令**：

```bash
hdparm -N /dev/sdb
hdparm --dco-identify /dev/sdb
hdparm -I /dev/sdb | grep -i -E "max sectors|HPA|DCO|48-bit"
```

```bash
sg_readcap -l /dev/sdb
smartctl -i /dev/sdb
blockdev --getsz /dev/sdb
```

**失败分支**：

- `hdparm -N` 报 `HDIO_DRIVE_CMD failed`：设备被 USB 桥接或不支持 ATA 直通，换直连 SATA 重试。
- `--dco-identify` 报 checksum 错误：可能读取被中断，重试一次；仍失败则记录"未验证"。
- 设备处于 frozen 状态：BIOS 已锁安全命令，需热插拔或换口，先记录现状再动手。

### Step 2 三处对账

**目的**：用设备层、分区表、镜像长度三方交叉，确认"少掉的容量"在哪一层消失。

**命令**：

```bash
fdisk -l image.dd
sgdisk -v image.dd
parted image.dd unit s print
```

```bash
python gpt_len_check.py image.dd
```

**失败分支**：

- `parted` 报备份 GPT 不在末尾：这是 HPA 的典型症状，但也可能是镜像截断，用设备层输出区分。
- 镜像是 MBR：改用 0x1C6 的分区起始 LBA 与扇区数手算结束 LBA，再与镜像长度比。
- 分区表本身加密或损坏：退到扇区级特征扫描，看尾部是否有文件系统 magic。

### Step 3 恢复原生容量

**目的**：把被裁掉的尾部重新变成可寻址区域，为重新采证做准备。

**命令**：

```bash
hdparm -N p<native_max> /dev/sdb
hdparm --dco-restore /dev/sdb
hdparm -N /dev/sdb
```

**失败分支**：

- `-N p<value>` 报错：值必须正好等于 native，或先解 DCO 再设 HPA，顺序不能反。
- `--dco-restore` 执行后容量反而变小：DCO 恢复了出厂裁剪值，需再设一次 HPA。
- 恢复被拒绝（frozen 或厂商锁定）：只能记录"未能恢复"，结论限制在当前容量内。

### Step 4 重新镜像并验证

**目的**：按原生容量重新采集，并确认新镜像与旧镜像的公共前缀一致。

**命令**：

```bash
ddrescue -f /dev/sdb full.dd full.log
dd if=full.dd bs=512 count=100000 2>/dev/null | sha256sum
dd if=old.dd   bs=512 count=100000 2>/dev/null | sha256sum
```

**失败分支**：

- 公共前缀哈希不一致：恢复动作动了数据或采集期间有写入，整份镜像的可采性要降级。
- 新镜像尾部全零：尾部可能从未写过，隐藏区假设不成立。
- 采集速度异常慢：尾部的坏道或固件重映射区，先看 `dmesg` 有无重试记录。

### Step 5 尾部分区与结论分层

**目的**：确认尾部是否藏有文件系统，并给出"隐藏了什么、藏在哪一层"的分层结论。

**命令**：

```bash
parted full.dd unit s print
testdisk full.dd
fls -o <tail_offset_sectors> -r full.dd
```

结论矩阵模板：

```text
结论                  | 支撑证据                              | 反证/改判
尾部存在隐藏分区      | native 恢复后分区表重现 + 文件系统可挂 | 若尾部全零则改判为容量虚标
只是镜像采集被截断    | 设备层无 current/native 差异           | 见 Step 1 的 -N 输出
服务区而非用户区      | -N 无差异，容量差等于固件保留          | 需厂商工具确认，标注未验证
```

**失败分支**：

- 尾部有分区但文件系统损坏：用 `testdisk` 重建分区表，或按 magic 雕复。
- 恢复后分区表仍显示旧容量：GPT 主头的 LastUsableLBA 未更新，备份头与主头矛盾，需手工修正结论而非镜像。
- 采集设备本身不支持大容量：镜像在尾部被再次截断，换设备重采。

## 常见变体与绕过

1. **只裁一个分区大小**：把 500 GB 盘裁到 499 GB，尾部正好藏一个 1 GB 的小分区，`lsblk` 看不出任何异常。
2. **HPA 与 DCO 叠加**：先用 DCO 压下设备最大容量，再用 HPA 在其上裁一刀，两层都要恢复才能看全。
3. **SET MAX FREEZE LOCK**：锁定后续 SET MAX 命令，让"恢复容量"直接失败；只能靠断电或厂商工具解锁。
4. **隐藏第二套分区表**：正常容量内放一套干净分区表，被裁掉的尾部放另一套，恢复后两套并存。
5. **USB 桥接造成的假阴性**：分析机上所有命令都报"无 HPA"，换直连 SATA 才发现差异——采集环境的坑比技术本身更常见。
6. **虚拟磁盘的容量裁剪**：qcow2 的 virtual size 与 actual size 不一致，看起来像 HPA，实为稀疏文件。
7. **NVMe namespace 缩小**：现代等价物，`id-ns` 的 NVMcap 大于当前 namespace 容量。
8. **尾部不分区、直接写裸数据**：隐藏区没有文件系统，只能靠熵与 magic 扫描，`testdisk` 帮不上。
9. **固件重映射导致容量略减**：坏块替换会让可用容量小幅变化，属自然现象，别一律判成 HPA。
10. **恢复后仍用旧镜像分析**：忘了重采，结论停留在裁剪前的视图，最常见的流程性错误。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `hdparm -N` | 查/设 HPA 上限 | 不带参数是查询，带 `p<value>` 是修改 |
| `hdparm --dco-identify` | 读 DCO 配置 | 看 Real max sectors 与 checksum |
| `hdparm --dco-restore` | 恢复 DCO 默认 | 可能一并恢复容量与特性，需授权 |
| `hdparm -I` | IDENTIFY 全量解析 | 看特性位与当前容量 |
| `sg_readcap -l` | READ CAPACITY(16) | 与 `blockdev --getsz` 对照 |
| `smartctl -i/-A` | 容量与 SMART | User Capacity 是裁剪后的值 |
| `blockdev` | 扇区数 | `--getsz` 与镜像长度对账 |
| `parted` / `sgdisk -v` | 分区表一致性 | 备份 GPT 位置是核心判据 |
| `testdisk` | 分区恢复 | 对尾部的可疑区域做重建 |
| `ddrescue` | 重采镜像 | 断点续采，适合坏盘 |
| `fls` | 指定偏移枚举 | `-o` 给尾部分区的起始扇区 |
| `nvme id-ns` | NVMe namespace 容量 | NVMcap 与当前大小的差异 |
| `dmesg` | 内核探测日志 | `HPA detected` 是最快判据 |

只读校验脚本（GPT 主头声明的备份头位置 vs 镜像实际末尾）：

```python
#!/usr/bin/env python3
"""只读：核对 GPT 主/备头与镜像长度是否自洽，识别容量被裁剪的迹象。"""
import struct
import sys

SECTOR = 512


def main(path):
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        last = size // SECTOR - 1
        print("镜像 %d 字节, %d 扇区, 最后 LBA %d" % (size, size // SECTOR, last))

        f.seek(SECTOR)
        hdr = f.read(92)
        if len(hdr) < 92 or hdr[:8] != b"EFI PART":
            print("LBA1 无 EFI PART：不是 GPT，或镜像不足以容纳 GPT 头")
            return

        alt_lba = struct.unpack_from("<Q", hdr, 32)[0]
        first_usable, last_usable = struct.unpack_from("<QQ", hdr, 40)
        print("主头 AlternateLBA=%d，期望=%d" % (alt_lba, last))

        if alt_lba > last:
            print("矛盾：备份头声明位置超出镜像末尾 → 镜像被截断或容量被 HPA/DCO 裁剪")
        if last_usable > last:
            print("矛盾：主头声明的最后可用 LBA 超出镜像末尾")

        if alt_lba * SECTOR + 92 <= size:
            f.seek(alt_lba * SECTOR)
            bak = f.read(92)
            if bak[:8] == b"EFI PART":
                my_lba = struct.unpack_from("<Q", bak, 24)[0]
                print("备份头签名正常，自报 LBA=%d，声明位置=%d" % (my_lba, alt_lba))
            else:
                print("备份头位置无签名：%r" % bak[:8])
        else:
            print("备份头位置越过 EOF，无法读取")


if __name__ == "__main__":
    main(sys.argv[1])
```

脚本只读、只解释结构，不修分区表也不改镜像。输出里出现任一"矛盾"行，就回到 Step 1 用设备层命令确认是截断还是 HPA。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只看操作系统报告的容量 | `lsblk`/`Get-Disk`/`smartctl` 三处一致 | 三处都来自 IDENTIFY，必须用 `hdparm -N` 看 native |
| 把服务区当 HPA | 容量差 1 至 2 GB 且无法恢复 | `-N` 无 current/native 差异即非 HPA |
| 用 USB 桥接做取证 | 所有 ATA 命令报错或"无 HPA" | 换直连 SATA，记录桥接型号 |
| 先恢复再取基线 | 恢复后拿不到 original 输出 | 任何写操作前先存 `-N`/`--dco-identify` 输出 |
| 只补采尾部 | 新镜像备份头与主头仍矛盾 | 从 LBA 0 全量重采，比对公共前缀哈希 |
| 把 `-N` 当查询用 | 不小心改了上限 | 不带参数才查询；写操作前确认设备与授权 |
| 认为 `--dco-restore` 一定变大 | 恢复后容量可能不变或更小 | 恢复后再查 `-N`，按实际值重算 |
| 把稀疏虚拟盘当 HPA | 镜像比 virtual size 小 | `qemu-img info` 看 virtual size 与 disk size |

## 进阶方向

- NVMe 的 namespace 管理：`id-ns` 的 NVMcap 与当前 namespace 大小差，是 HPA 在现代盘上的等价机制（未验证具体型号的可设置范围）。
- 服务区的厂商命令：不同厂商的固件模块访问协议差异极大，公开资料零散，建议按具体型号查（未验证）。
- 坏块重映射表的取证意义：G-list 增长会改写 LBA 映射，可能让"已覆盖"的块重新出现在别的物理位置（未验证）。
- 虚拟化层的容量伪装：qcow2/VDI 的 virtual size 与宿主文件大小差异，取证结论必须写明用的是哪一个。
- 与 SSD TRIM 的叠加：裁剪后尾部的数据不经 TRIM，恢复后可能比主区更完整（见 `forensics-ssd-trim-gc-window`）。

## 参考来源

- [T13 - AT Attachment standards](https://www.t13.org/) （访问于 2026-12-14）
- [hdparm project page](https://sourceforge.net/projects/hdparm/) （访问于 2026-12-14）
- [sg3_utils - SCSI/ATA command utilities](https://sg.danny.cz/sg/sg3_utils.html) （访问于 2026-12-14）
- [smartmontools](https://www.smartmontools.org/) （访问于 2026-12-14）
- [GNU Parted Manual](https://www.gnu.org/software/parted/manual/) （访问于 2026-12-14）
- [TestDisk - CGSecurity](https://www.cgsecurity.org/wiki/TestDisk) （访问于 2026-12-14）
- [diskpart | Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskpart) （访问于 2026-12-14）
- [NVM Express Specifications](https://nvmexpress.org/specifications/) （访问于 2026-12-14）
- [SP 800-88 Rev.2 Guidelines for Media Sanitization | NIST](https://csrc.nist.gov/pubs/sp/800/88/r2/final) （访问于 2026-12-14）
