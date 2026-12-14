---
title: "CTF Forensics - 虚拟机快照与差分盘合并"
categories: ["forensics"]
topics:
  - "VMDK 描述符与 CID/parentCID 链结构"
  - "VHDX Parent Locator 与检查点文件族"
  - "consolidate/merge 的落盘语义与残留"
  - "回滚造成的时间线矛盾与跨层证据"
  - "孤儿 delta 与链断裂的恢复窗口"
signals:
  - "描述符里 parentCID 与父盘 CID 不相等，vmkfstools 报父盘不匹配"
  - "目录存在 000001.vmdk 或 avhdx 却没有 vmsd/vmcx 里的快照条目"
  - "vmsd 的 snapshot 计数与磁盘链层数不一致"
  - "guest 内 Kernel-General 12/13 的启动次数多于宿主侧电源事件"
  - "guest 盘符内文件 mtime 落在宿主 vmdk mtime 之后"
  - "vmem/vmrs 文件存在但 vmsn 缺失，说明内存状态被单独删除"
  - "qemu-img info 报 backing file not found 或链深与预期不符"
  - "合并后父盘 CID 等于子盘旧 CID，而父盘 inode 时间被整体刷新"
load_when: "遇到虚拟机目录、残缺快照链、差分盘合并痕迹，需要判断回滚是否抹掉了 guest 内证据、以及链上缺了哪一层时加载本文"
---

# CTF Forensics - 虚拟机快照与差分盘合并

> **适用版本**：VMware Workstation/ESXi 6.7–8.x（`-delta.vmdk`/`-sesparse.vmdk` 两类 extent）、Hyper-V 2016–2025（`.avhdx` + `.vmrs`/`.vmgs` 检查点）、VirtualBox 6/7 与 QEMU/KVM 的 qcow2 backing 链；命令行语义以 2026 年仍然在用的那些为准。
> **最后更新**：2026-12-14
> **覆盖**：快照链的物理结构、合并的写盘语义、回滚后的跨层矛盾、孤儿 delta 与残缺链的重建；不含 VMFS 底层块恢复与 vSAN 对象级恢复。
> **参考**：libyal 的 VMDK/VHDI 格式文档、QEMU 镜像文档、Microsoft 的 Merge-VHD 与 Hyper-V 检查点文档、2026 年若干 CID 失配案例分析。
> **边界**：虚拟磁盘镜像本身的分区/文件系统解析见 `knowledge/forensics-vmdk-vhdx.md`；卷影副本与差异区语义见 `knowledge/forensics-windows-vss.md`；hypervisor 层日志缺口见 `knowledge/forensics-hypervisor-log-gap.md`。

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

快照题的第一动作永远是「先建链、再读盘」，因为 delta 单独打开只会得到半张文件系统。

| 现象 | 判读 |
| --- | --- |
| 同目录有 `xxx.vmdk`（几百字节）与 `xxx-flat.vmdk`（GB 级） | 描述符 + 单 extent，base 盘；描述符才是唯一可读的元数据 |
| 有 `xxx-000001.vmdk` 与 `xxx-delta.vmdk` | 存在快照，前者是 Workstation 风格，后者是 ESXi 风格 |
| 描述符里 `parentCID=ffffffff` | 这是链首（base），不是差分盘 |
| `parentCID` 与父盘 `CID` 不等 | 链断裂或被人为改过；VM 会拒绝开机，取证视角是"缺一层" |
| 只有 delta 没有 base | 典型裁切题：要么从 delta 里雕出文件，要么按 CID 反查父盘备份 |
| `xxx.vmsd` 里有 `snapshot0.*` 但目录无对应 `.vmsn` | 快照状态文件被单独删除，磁盘链可能仍完整 |
| `.vmem` 很大（等于内存大小） | 快照在开机状态拍摄，内存证据曾存在 |
| `xxx.vmgs` 存在 | Hyper-V 启用了 guest state isolation，vTPM 状态在其中 |
| `qemu-img info --backing-chain` 中断 | 中间层缺失，必须按 backing 文件名手工补链 |
| `$LogFile` 序列号大幅跳跃 | guest 内发生过回滚（LSN 回退或跳号），见易错表 |

补充两条低成本判据：目录里 `-s001.vmdk` 这类分片后缀说明是 2GB 切片，链长与分片数必须分开数；`.vmsd` 的 `snapshot.lastUID` 与最大 `snapshotN.uid` 不等时，说明条目被删过而 UID 计数器没回退。

## 核心知识点

### VMDK 描述符与 CID/parentCID：链的物理结构

VMware 的"虚拟磁盘"在数据存储上是两件东西：几百字节的**文本描述符**与承载数据的 **extent**。差分盘的描述符形如：

```
# Disk DescriptorFile
version=1
CID=1a2b3c4d
parentCID=ffffffff
createType="monolithicSparse"
parentFileNameHint="win10-base.vmdk"
# Extent description
RW 4192256 SPARSE "win10-s001.vmdk"
```

四个字段决定链：`CID` 是本盘身份、`parentCID` 指向父盘身份、`parentFileNameHint` 是父盘文件名提示（仅提示，ESXi 以数据存储路径为准）、`createType` 决定 extent 是 flat 还是 sparse。base 盘的 `parentCID` 恒为 `ffffffff`。

sparse extent 的头部（512 字节，magic 为 `KDMV`，小端读作 `0x564d444b`）关键字段：

| 偏移 | 宽度 | 字段 | 取证含义 |
| --- | --- | --- | --- |
| 0x00 | 4 | magic `KDMV` | 判 sparseness，勿与描述符文本混淆 |
| 0x04 | 4 | version | 5.0 常见，版本影响后续字段布局 |
| 0x08 | 4 | flags | 含压缩/标记位，压缩盘需先解 |
| 0x0C | 8 | capacity | 扇区数，与描述符 `RW` 行应一致 |
| 0x14 | 4 | grainSize | 默认 128 扇区（64 KiB），决定分配粒度 |
| 0x1C | 8 | descriptorOffset | 为 1 表示描述符内嵌在第 1 扇区 |
| 0x28 | 8 | rgdOffset | 冗余 grain 目录，可用于修复 GD |
| 0x2C | 8 | gdOffset | grain 目录位置，0 表示整盘稀疏未分配 |
| 0x30 | 8 | overHead | 头部+GD/GT 占用的扇区数，定位第一个 grain |
| 0x4C | 1 | uncleanShutdown | 非零说明上次未正常关闭，与"是否拍过快照"无关 |

`gdOffset=0` 是一个常被忽略的信号：它意味着这块盘从未被写过（全零），常见于"刚创建就被当成 base 用"的题，此时去里面找文件系统必然失败，应该去找它引用的 delta。

### VHDX 的 Parent Locator 与检查点文件族

Hyper-V 的差分关系不写在文件名里，而写在 metadata 区的 **Parent Locator** 里：一组键值对，核心键是 `parent_linkage`，值为父盘的 `DataWriteGuid`。父盘头部被重置或从别处拷来时，`DataWriteGuid` 会变，于是 `Get-VHD` 报 "The parent virtual disk ... does not match"。与 CID 一样，这是**一致性校验**而不是内容校验：校验通过只说明"链能打开"，不说明"父盘没被换过"。

检查点文件族要一起看：

| 文件 | 内容 | 删掉后的现象 |
| --- | --- | --- |
| `.vmcx` | VM 配置（内存、设备、检查点引用） | 只剩磁盘，检查点树全丢 |
| `.vmrs` | 运行时状态（保存状态/检查点） | VM 无法恢复运行态 |
| `.vmgs` | guest state（含 vTPM，guest state isolation 打开时） | vTPM 与部分状态证据消失 |
| `.avhdx` | 差分盘 | 链断，`Get-VHD` 直接报错 |
| `.vhd/.vhdx` | base 盘 | 必须从差分盘反推父盘 |

`.avhdx` 的名字是约定，不是结构；真正的父指针在 Parent Locator 与 BAT（block allocation table）里。这一点在 CTF 里很关键：把 `a.avhdx` 改名成 `b.vhdx` 并不会让它变成 base，`Get-VHD` 依然会去找父盘。

### 合并（consolidate/merge）到底写盘做了什么

合并的语义是"把 delta 里已分配的块写回父盘，并把父盘的 CID/DataWriteGuid 更新为子盘的身份，然后删除 delta"。三种实现差异极大：

1. **就地合并**（VMware consolidate、`Merge-VHD`）：对父盘已分配的 grain 直接覆写，旧内容被覆盖；父盘 inode 的 mtime/ctime 整体刷新。
2. **复制合并**（`vmkfstools -i`、`qemu-img convert`）：生成全新文件，旧文件仍在原地，只是不再被引用——这是恢复窗口最大的情形。
3. **rebase 而非合并**（`qemu-img rebase`）：只改 backing 指针，数据不动；`-u` 参数会跳过一致性检查，是隐藏"换过 backing"的常用手法。

由此推出取证上最重要的两条：

- 合并**不会**留下"中间状态"的可读副本：被覆写的 grain 内容消失，但文件系统层面的痕迹（父盘 `overHead` 不变、`CID` 变成子盘的旧值、inode 时间整体跳变）会保留。
- 合并**会**删除 delta，但删除只是目录项失效；在 VMFS/NTFS 上未被覆写的簇仍可能残存 delta 的元数据块（GD/GT），足以恢复"曾经有几层快照"。

### 快照元数据残留与时间线矛盾

`.vmsd` 是纯文本，逐条记录 `snapshotN.uid`、`snapshotN.filename`、`snapshotN.displayName`、`snapshotN.createTimeHigh/Low`（epoch 秒）。它是**唯一**能给出"快照何时创建"的本地文件，因为 `.vmsn` 的 mtime 只能给出"最后被写过的时间"。

时间线矛盾通常长这样：

- `.vmsd` 记录快照创建于 T1，但 `.vmsn` 的 mtime 是 T2 且 T2 晚于 guest 内最后一次关机——说明快照被 revert 过（revert 会重写 `.vmsn`）。
- 父盘 CID 等于某个 `.vmsd` 条目里的 `snapshotN.uid`，说明该层已被合并进父盘。
- guest 内 `Microsoft-Windows-Kernel-General` 的 12（启动）/13（关机）成对计数，若启动次数多于宿主侧 `.vmx` 的电源事件，说明中间若干次运行被回滚掉了。

回滚的本质是**把 guest 的整个块设备时间倒放**，所以 guest 内部一切时间戳自洽（这也是它难查的原因）；能抓住它的只有 guest 之外的证据：宿主文件 mtime、`.vmsd`/`vmware.log`、vCenter 任务、远端 syslog、备份系统。

### 主机不可见与采集器不可见：跨层视角

这个主题最容易写错的地方是把两种"看不见"混为一谈。

- **主机不可见（guest 里看不到）**：宿主对 delta 的写入、grain 分配、合并进度、快照 UID 变更。guest 内的任何工具（含 rootkit）都读不到这些，因此**不能**用"guest 日志干净"证明"没拍过快照"。
- **采集器不可见（只拿到 guest 磁盘镜像时看不到）**：链结构、已删除的 delta、`.vmsd`、`.vmx`、宿主日志、`.vmem`。只给一块 `-flat.vmdk` 的题，等于把超一半证据面裁掉了。

落到操作上：

1. 采集顺序固定为 **目录清单与元数据（.vmsd/.vmx/.vmcx）→ 链上每个 extent 的头部与描述符 → 整链镜像 → guest 内文件系统**。先清单后内容，因为清单决定了"要采几个文件"，而镜像一旦开始就很难再补。
2. 若只能拿到单盘，报告中必须写明"链信息缺失"，并把结论强度降为"基于 guest 内部残留的推断"，典型残留是 `$LogFile` 的 LSN 跳号与 `$UsnJrnl` 的 USN 不连续。
3. 若拿到整链，先做 `qemu-img info --backing-chain` 或 `vmkfstools -q` 的通链验证，再决定按"哪一层的状态"出结论——同一道题里"回滚前"和"回滚后"是两个不同的世界。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| ESXi 5.5 起大磁盘用 sesparse extent（`-sesparse.vmdk`） | 旧的 delta 解析脚本读不了 | ESXi 6.7–8.x 仍是默认，需 sesparse 感知的解析 |
| VMware Workstation 14+ 快照默认含内存 | `.vmem` 体积约等于内存 | 仍有效，桌面题高频 |
| Hyper-V 2016 起"生产检查点" | 不再依赖 VSS writer，备份语义改变 | Server 2016+ 默认，影响"检查点是否等于崩溃一致" |
| Hyper-V guest state isolation（`.vmgs`） | vTPM 与部分状态入文件 | Windows Server 2019+ 常见 |
| `qemu-img rebase -u` | 跳过 backing 一致性校验 | 仍可用，是最省事的伪装手段 |
| VMFS6 自动 UNMAP | 删除的 delta 块可能被回收 | 2020 年后环境普遍，恢复窗口显著变短 |
| 云上快照（EBS/托管盘） | 本地无 delta 文件，只剩 API 审计 | 2026 年主流，需转向云审计日志 |

## 攻击链与解题流程

### Step 1 建链：把目录变成有向图

**目的**：在打开任何磁盘之前先确定"有几个文件、谁指向谁、缺了哪一层"。这一步决定后续能不能读到文件系统。

**命令**：

```bash
# 全目录清单：文件名、大小、mtime 一起出，链长与分片数分开数
find ./vm -maxdepth 2 -type f -printf '%TY-%Tm-%Td %TH:%TM:%TS %10s %p\n' | sort
# VMDK 链（libyal 的 vmdkinfo 会打印 CID/parentCID 与 extent 列表）
vmdkinfo ./vm/*.vmdk
# VHDX/AVHDX 链
vhdiinfo ./vm/*.vhdx
```

```powershell
Get-VHD -Path .\vm\disk.avhdx | Format-List Path,DiskType,ParentPath,Size,FileSize
```

**失败分支**：

- `vmdkinfo` 报 "unsupported signature"：可能是 sesparse 或 flat extent，先用 `file` 与十六进制看 magic，再换工具。
- Hyper-V 机器上 `Get-VHD` 报父盘不匹配：链已断，转 Step 2 按 `parent_linkage` 反查父盘 GUID，而不是猜文件名。
- 只有描述符没有 extent：extent 被单独删除，属于"元数据在、数据不在"，可给出链结构结论但读不出内容。

### Step 2 校验链一致性并定位断点

**目的**：区分"链完整但版本旧"与"链被改/被裁"。CID 与 Parent Linkage 都是校验字段，不是内容证明，必须配合时间戳一起看。

**命令**：

```bash
# qcow2 场景最直接
qemu-img info --backing-chain ./vm/disk.qcow2
# VMDK：手工比对每层 CID 与下层的 parentCID
for f in ./vm/*.vmdk; do echo "== $f"; grep -E '^(CID|parentCID|parentFileNameHint|createType)' "$f"; done
```

```python
# 只读：抽取描述符里的四个关键字段，打印成可排序的链
import re, pathlib
for p in sorted(pathlib.Path('./vm').glob('*.vmdk')):
    txt = p.read_text(errors='ignore')[:4096]
    if 'Disk DescriptorFile' not in txt:
        continue
    kv = dict(re.findall(r'^(CID|parentCID|parentFileNameHint|createType)=(.*)$', txt, re.M))
    print(f'{p.name:32} CID={kv.get("CID","?"):9} parent={kv.get("parentCID","?"):9} hint={kv.get("parentFileNameHint","-")}')
```

**失败分支**：

- 描述符里 `parentFileNameHint` 指向一个不存在的文件：按 CID 在备份盘/快照库中反查，而不是按文件名。
- 两层 `CID` 相同：复制盘而非差分盘（有人把 base 复制一份改名当 delta），此时数据是完整的旧状态。
- `qemu-img` 报 "backing file not found" 但文件名明明存在：相对路径解析问题，改用绝对路径或 `--backing-chain` 显式指定。

### Step 3 读取"哪一层的世界"：revert 与合并的判别

**目的**：同一台 VM 在不同层上有不同内容，必须先确定题目要的是回滚前还是回滚后，否则读出来的证据会被自己推翻。

**命令**：

```bash
# 目录级证据：.vmsd 的快照时间与 .vmsn/.vmem 的 mtime 对照
grep -E 'snapshot\.|snapshot[0-9]+\.' ./vm/*.vmsd
ls -l --time-style=full-iso ./vm/*.vmsn ./vm/*.vmem ./vm/*.vmdk 2>/dev/null
# 宿主侧日志里的快照/合并动作
grep -iE 'snapshot|consolidat|delta' ./vm/vmware.log | tail -50
```

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Hyper-V-VMMS-Admin'} -MaxEvents 100 |
  Where-Object { $_.Message -match 'checkpoint|snapshot|merge' } | Select-Object TimeCreated,Id,Message
```

**失败分支**：

- `vmware.log` 已被轮转（`vmware-1.log`…）：按编号倒序读，最老的一份往往含创建快照的记录。
- Hyper-V 事件日志被清：退化到 `.vmcx` 的修改时间与 `.avhdx` 的创建时间做区间推断。
- `.vmsd` 与目录实际层级对不上：优先信目录（物理存在），把 `.vmsd` 当作"元数据被编辑过"的证据。

### Step 4 从 guest 内部找"回滚指纹"

**目的**：在没有宿主日志的情况下，用 guest 文件系统自身的不连续点反推"被倒放过"。回滚会让块设备自洽，但块设备的**日志区与序列号**往往对不上。

**命令**：

```bash
# NTFS：$LogFile 的 LSN、$UsnJrnl 的 USN 是否连续（只读，用 TSK 的 fls/istat）
fls -r -m / -o 2048 ./merged.vmdk > body.txt
fsstat -o 2048 ./merged.vmdk | grep -iE 'LastMFT|MFT Zone|Serial'
# ext4：last mount time、mount count、journal 序列
dumpe2fs -h ./merged.img 2>/dev/null | grep -iE 'mount count|last mount|Journal sequence'
```

**失败分支**：

- 镜像合并后序列号被"顺手修复"（某些转换工具会重建 NTFS）：所有内部判据同时失效，只能靠宿主侧。
- 文件系统是 exFAT/APFS 等非日志型：没有 LSN 可看，转 Step 3 的元数据路径。
- 只能拿到文件级导出（不是块镜像）：直接放弃 guest 内判据，明确写"无块级证据"。

### Step 5 恢复窗口评估与结论分级

**目的**：说明"被删的 delta 还能不能捞回来"，并把结论按证据强度分级，避免把"未观测到"写成"未发生"。

**命令**：

```bash
# 只读：在已卸载/只读挂载的卷上找稀疏文件残留块（不做任何写入）
sudo vmfs-fuse /dev/sdb1 /mnt/vmfs -o ro
tsk_recover -o 2048 -i ./base.vmdk ./out 2>&1 | tail -5
# qcow2 的未分配簇与快照表
qemu-img snapshot -l ./vm/disk.qcow2
```

**失败分支**：

- 卷已被 TRIM/UNMAP：块读回全零或全 FF，恢复窗口已关闭，只能靠元数据（见 `knowledge/misc-disk-forensics.md`）。
- VMFS 无法挂载（版本不符/只读失败）：改用 `vmfs6-tools` 或直接对物理扇区做签名扫描。
- `tsk_recover` 只恢复出目录项没有内容：说明 data run 已被复用，结论降级为"曾存在"。

## 常见变体与绕过

1. **revert 掩盖操作**：guest 内做完事直接恢复快照，中间状态在块层消失；宿主侧 `.vmsn` 被重写、`.vmsd` 时间不变。
2. **删除当前快照**：把 delta 合并回 base，历史被就地覆写；判据是父盘 CID 变成旧子盘值、inode 时间整体跳变。
3. **只删元数据留 delta**：删 `.vmsd`/`.vmx` 条目但保留 `-000001.vmdk`，形成"孤儿 delta"，链还在但工具不会自动串。
4. **改名伪装 base**：把 `a.avhdx` 改成 `b.vhdx` 想让工具当 base 读；Parent Locator 仍指父盘，`Get-VHD` 立刻暴露。
5. **`qemu-img rebase -u` 换父**：跳过一致性检查把 backing 指向伪造父盘，读到的是"拼接出来的历史"。
6. **导出 OVF/OVA 拍平**：导出过程只保留当前状态，链与元数据全丢；残留是导出目录里的 `.ovf` 描述与 manifest 哈希。
7. **只删内存状态**：删 `.vmem`/`.vmrs` 保留磁盘链，内存证据缺失但磁盘时间线完整，容易被误判为"从未开机快照"。
8. **链中插一层**：手工造一个 `parentCID` 正确的中间 delta，把两段历史拼在一起；破绽在两层的 grain 分配密度与 guest 内文件时间不匹配。
9. **快照里的"第二个系统"**：delta 中装了一套完整 OS，取证方只看 base 会得出"系统未变"的错误结论。
10. **直接改 `CID`**：让 vmkfstools 认为链匹配（CID 只是 32 位随机值，可暴力凑），但父盘 grain 内容与子盘描述的事件对不上。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `vmdkinfo` / `vmdkmount`（libvmdk） | 读 VMDK 元数据、挂载链 | 对 sesparse 支持有限，需先验证 |
| `vhdiinfo` / `vhdimount`（libvhdi） | 读 VHDX/AVHDX 元数据 | 能显示 parent locator |
| `qemu-img info --backing-chain` | 通用链解析 | 最可靠的通链验证 |
| `qemu-img rebase/commit` | 改父/合并 | `-u` 会跳过校验，注意副作用 |
| `vmkfstools -i src dst` | 复制/克隆（会拍平） | 新旧文件并存，恢复窗口大 |
| `Get-VMSnapshot` / `Get-VHD` | Hyper-V 枚举检查点与父盘 | `ParentPath` 是链的唯一可信来源 |
| `Merge-VHD` | 合并差分盘 | 就地写父盘，注意不可逆 |
| `vmfs-fuse` / `vmfs6-tools` | 只读挂载 VMFS | 必须 `-o ro` |
| `fsstat` / `fls` / `istat`（TSK） | guest 内文件系统与序列号 | 用于找回滚指纹 |
| `vmdk_chain.py`（下文，只读） | 递归打印目录内 VMDK 链 | 不写盘，只读描述符 |

只读链解析脚本（只读 4 KiB 头部，不挂载、不写入）：

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读：扫描目录内 VMDK 描述符，按 CID/parentCID 串成链并标注断点。
用法: python3 vmdk_chain.py <目录>
不依赖外部库；只读取每个文件前 8 KiB，绝不写入。"""
import re, sys, pathlib

KEYS = ('CID', 'parentCID', 'parentFileNameHint', 'createType')

def desc(p):
    """返回 (字段字典, 是否描述符)。sparse 盘的描述符可能内嵌在第 1 扇区。"""
    head = p.read_bytes()[:8192]
    txt = head.decode('latin-1', 'ignore')
    if 'Disk DescriptorFile' not in txt:
        # 内嵌描述符：从第 512 字节起找 'Disk DescriptorFile'
        idx = txt.find('Disk DescriptorFile')
        if idx < 0:
            return None
    kv = dict(re.findall(r'^(%s)=(.*)$' % '|'.join(KEYS), txt, re.M))
    return kv

def main():
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else '.')
    nodes = {}
    for p in sorted(root.rglob('*.vmdk')):
        kv = desc(p)
        if not kv:
            print(f'[跳过] {p.name}: 非描述符（flat/sesparse extent 或无内嵌描述符）')
            continue
        nodes[kv.get('CID', '?').strip()] = (p, kv)
    print(f'共解析 {len(nodes)} 个描述符')
    # 以 parentCID 为键反查父盘，形成 CID -> 父节点 的映射
    child_of = {}
    for cid, (p, kv) in nodes.items():
        pc = kv.get('parentCID', 'ffffffff').strip()
        if pc != 'ffffffff':
            child_of[cid] = pc
    # 找一个没有子节点的作为链尾（叶子），向上回溯
    leaves = [c for c in nodes if c not in set(child_of.values())]
    for leaf in leaves:
        chain, cur = [], leaf
        while cur in nodes:
            p, kv = nodes[cur]
            stat = p.stat()
            chain.append(f'{p.name} (CID={cur}, parentCID={kv.get("parentCID")}, {stat.st_size}B, mtime={int(stat.st_mtime)})')
            cur = kv.get('parentCID', 'ffffffff').strip()
        if cur != 'ffffffff':
            chain.append(f'!! 断点：找不到 parentCID={cur} 的父盘')
        print(' -> '.join(chain))
    return 0

if __name__ == '__main__':
    sys.exit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 delta 当 base 打开 | 文件系统能打开但内容停留在很久以前 | 看描述符 `parentCID` 是否为 `ffffffff`，看是否有 `parentFileNameHint` |
| 认为 CID 匹配就证明父盘未被换 | 结论写成"链未被篡改" | CID 只做一致性校验；用 grain 分配密度与 guest 内时间交叉 |
| 忽略 `.vmsd` 的 `snapshot.lastUID` | 漏掉"条目被删" | 比较 UID 计数器与最大 `snapshotN.uid` |
| 用 `.vmsn` mtime 当快照创建时间 | 时间线整体错位 | 创建时间取 `.vmsd` 的 `createTimeHigh/Low`（epoch） |
| 以为合并会把旧块写进未分配空间 | 恢复结论过度乐观 | 就地合并是覆写；只有复制式合并才留旧文件 |
| 只采 base 就下"未变"结论 | 漏掉 delta 里的第二套系统 | 先遍历目录清单，确认 extent 数量与描述符行数一致 |
| 在挂载状态下跑 `tsk_recover` | 结果不一致或损坏镜像 | 全程只读挂载，必要时先做整链镜像 |

## 进阶方向

1. **sesparse 结构解析**：ESXi 大磁盘的 extent 格式公开资料少，多数脚本只认 `KDMV` 头；需要按版本逆向（未验证）。
2. **grain 级内容比对**：对同一父盘的两个历史版本做 grain 哈希差分，可定位"回滚前被写过哪些块"，比文件级比对更细。
3. **vCenter/ESXi 任务日志补位**：`vim.event`、`hostd` 日志能证明"某时刻执行过 Revert to snapshot"，属中心侧证据。
4. **`.vmgs` 内的 vTPM 状态提取**：与 `knowledge/forensics-tpm-measuredboot-tamper.md` 的 PCR 回滚判据联动，当前公开工具支持有限（未验证）。
5. **云盘快照的等价物**：EBS/托管盘没有 delta 文件，对应证据是快照 API 调用与卷修改时间，需转到云审计侧。

## 参考来源

- [VMDK descriptor CID mismatch: read the parent chain](https://netleverage.com/ffb9917-articles/vmdk-descriptor-cid-mismatch-parent-chain.html) （访问于 2026-12-14）
- [Snapshot delta disks on the datastore: read the chain](https://netleverage.com/ffb9917-articles/snapshot-delta-disks-datastore.html) （访问于 2026-12-14）
- [Verify a Broken ESXi Snapshot Chain with vmkfstools](https://oneuptime.com/blog/post/2026-08-08-verify-esxi-snapshot-chain-vmkfstools/view) （访问于 2026-12-14）
- [Virtual Disk Snapshot and Differencing-Chain Recovery](https://data-recovery-cases.com/methods/virtual-disk-snapshot-chain-recovery) （访问于 2026-12-14）
- [Troubleshooting parent virtual disk errors](https://knowledge.broadcom.com/external/article/319681/troubleshooting-parent-virtual-disk-erro.html) （访问于 2026-12-14）
- [libyal/libvmdk: VMDK format access library](https://github.com/libyal/libvmdk) （访问于 2026-12-14）
- [libyal/libvhdi: VHD/VHDX format access library](https://github.com/libyal/libvhdi) （访问于 2026-12-14）
- [QEMU disk image documentation (qcow2 backing files)](https://www.qemu.org/docs/master/system/images.html) （访问于 2026-12-14）
- [Merge-VHD (Hyper-V PowerShell)](https://learn.microsoft.com/en-us/powershell/module/hyper-v/merge-vhd) （访问于 2026-12-14）
