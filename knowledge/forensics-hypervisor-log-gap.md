---
title: "CTF Forensics - Hypervisor 日志缺失与 VM escape 痕迹"
categories: ["forensics"]
topics:
  - "宿主层证据面：配置、日志、运行时、设备树、时序"
  - "虚拟设备与 hypercall 的可观测面"
  - "guest 侧不可见与采集器不可见的区分"
  - "宿主日志被清空、截断、轮转后的缺口判读"
  - "固件与虚拟化证据的固定采集顺序"
signals:
  - "只提供 guest 的 vmdk/qcow2，没有 vmx/vmcx 与 vmware.log"
  - "vmware.log 时间戳在案发区间出现整段空洞但文件未被轮转"
  - "vmksummary.log 的开关机记录少于 guest 内 Kernel-General 12/13 计数"
  - "guest 内 lspci 出现与 vmx 配置不符的 PCI 设备"
  - "hostd.log/vpxd.log 里 vMotion 或 Reconfigure 任务缺失却存在对应磁盘状态变化"
  - "QEMU 进程存在 qemu.log 但 -d 未开启，日志为空文件"
  - "guest 内 MSR 0x40000000 签名与题目声称的平台不一致"
  - "宿主 dmesg 出现 kvm_exit 异常退出或 QEMU 段错误的时间点"
load_when: "题目只给 guest 侧产物却要求判断宿主发生过什么、或日志出现无法解释的空洞、需要区分宿主证据与 guest 证据时加载本文"
---

# CTF Forensics - Hypervisor 日志缺失与 VM escape 痕迹

> **适用版本**：VMware Workstation 16/17 与 ESXi 7.0–8.0（`vmware.log`、`hostd.log`、`vpxd.log`、`vmksummary.log`）、QEMU 6–9 与 libvirt 7–10（`/var/log/libvirt/qemu/*.log`、`-d` 日志）、Hyper-V Server 2016–2025（VMMS/Worker 事件通道）。
> **最后更新**：2026-12-14
> **覆盖**：宿主层证据的位置与语义、虚拟设备与 hypercall 的可观测面、日志缺口的判读、固件与虚拟化证据的固定采集顺序；不含具体漏洞的利用构造。
> **参考**：Linux KVM 文档、Hyper-V PowerShell 与事件通道文档、MITRE ATT&CK 的 T1070、QEMU 与 libvirt 的运行日志约定。
> **边界**：快照链与合并的落盘语义见 `knowledge/forensics-vm-snapshot-merge.md`；guest 内存镜像的取法与解析见 `knowledge/forensics-windows-memory.md`；虚拟磁盘格式细节见 `knowledge/forensics-vmdk-vhdx.md`。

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

这类题的核心矛盾是「你只有 guest，但问题问的是宿主」。判读顺序永远是把产物按层归类，再看哪一层是空的。

| 现象 | 判读 |
| --- | --- |
| 目录里只有 `disk.vmdk`/`disk.qcow2`，无 `.vmx`/`.vmcx`/`.xml` | 配置层缺失，虚拟设备清单只能从 guest 内反推 |
| 有 `vmware.log` 但大小异常小（几 KB） | 被截断或刚轮转过，最老的一份在 `vmware-1.log` |
| `vmksummary.log` 存在 | ESXi 的开关机总账，能钉死"某 VM 某时刻上电" |
| 有 `hostd.log` 无 `vpxd.log` | 单机 ESXi 而非 vCenter 管理，任务审计上限就在 hostd |
| `/var/log/libvirt/qemu/<name>.log` 为空 | `-d` 未开或 logrotate 清过，不等于"没发生过事件" |
| `/sys/kernel/debug/kvm/` 有计数但无 trace | KVM 在跑，但未开 kvm tracepoint，退出原因不可回溯 |
| guest 内 `systemd-detect-virt` 与题面平台不一致 | 平台被换过（迁移/重打包），属高价值矛盾点 |
| QEMU 进程的 core 文件存在 | 宿主侧崩溃，与 escape 尝试强相关 |
| `dmesg` 里有 `kvm: ...` 异常与 guest 内时间对齐 | 逃逸类事件的宿主侧落点 |
| 题目要求"证明宿主上发生过 X"但只给 guest 内存 | 采集范围不足，结论必须分级为"guest 内可见的旁证" |

补充两条：Hyper-V 的 `.vmcx` 是二进制配置，`Get-VM`/`(Get-VM).Notes` 与 `Export-VM` 产出的 XML 才是可读面；VMware 的 `.vmsd` 只记快照，不记电源事件，别拿它当活动记录。

## 核心知识点

### 宿主层到底留下什么：五类证据面

| 证据面 | 典型位置 | 稳定性 | 能否从 guest 内看到 |
| --- | --- | --- | --- |
| 配置 | `.vmx`/`.vmcx`/`domain.xml`、`virsh dumpxml` | 只在关机或重配时写 | 否（设备树是投影） |
| 日志 | `vmware.log`、`hostd.log`、`vpxd.log`、`vmksummary.log`、`/var/log/libvirt/qemu/*.log`、Hyper-V VMMS 通道 | 轮转/截断即可丢 | 否 |
| 运行时 | QEMU/VMX 进程内存、VMCS/EPT、vCPU 线程、KVM 统计 | 断电即失 | 否 |
| 设备 | 宿主 PCI 设备树、IOMMU 组、虚拟设备后端（tap/vhost/SPICE） | 热插拔会变 | 仅见前端投影 |
| 时序 | 宿主文件 mtime、atime、cgroup 记账、`/proc/<pid>` 创建时间 | 采集动作本身会改 | 否 |

这张表的用法是**反向排除**：题面若只给 guest 产物，那么"配置/日志/运行时/时序"四层全部为空，任何关于宿主的结论都只能来自设备层的前端投影与 guest 内部旁证。

### 虚拟设备与 hypercall：escape 的原语与可观测面

VM escape 在 CTF 里通常被简化成"guest 能读写宿主某结构"。从取证角度看，更该记的是**它会在哪一层留下痕迹**：

- **设备模拟**（网卡、USB、显示、virtio 各设备）：利用点在前端驱动 → 后端处理路径。宿主侧痕迹是 QEMU 进程崩溃、`dmesg` 里的 `kvm_exit` 异常、core dump、以及对应设备的 MMIO/PIO 访问日志（若开了 `-d`）。
- **hypercall / vmexit 滥用**：guest 主动陷入宿主。默认不记录，只有开 kvm tracepoint 才有 `kvm_exit` 原因分布；否则只能靠宿主崩溃与时间对齐。
- **共享内存/环形队列**（virtio）：后端轮询线程的 CPU 时间异常升高是可观测的宿主侧旁证。
- **工具通道**（VMware Tools、Hyper-V IC、SPICE guest agent）：宿主侧有独立进程与日志，guest 内只能看到通道设备。

关键判据是**不对称**：guest 内能伪造设备描述（改 INF、改 DMI），但不能伪造宿主侧的崩溃栈与 trace。所以"guest 记录与宿主记录冲突"时，永远先信宿主——前提是宿主记录真的存在，这就是日志缺口题的立足点。

### guest 侧不可见与采集器不可见

两个词在本专题里必须区分，写混了结论就会错：

- **guest 侧不可见**：证据物理存在于宿主，guest 内的任何权限（含 ring0、含 rootkit）都读不到。例如 VMCS 内容、QEMU 进程内存、`hostd.log`、vMotion 任务。它证明的是"guest 干净不能推出宿主干净"。
- **采集器不可见**：证据存在，但你这次采集范围没覆盖到。例如只采了 guest 磁盘，就没采 `.vmx`、`vmware.log`、`vmem`。

| 场景 | guest 侧不可见? | 采集器不可见? | 处置 |
| --- | --- | --- | --- |
| 只给 `disk.vmdk`，问宿主是否被逃逸 | 是 | 是 | 结论只能是"guest 内旁证"，写明采集范围 |
| 给了 `vmware.log` + `.vmx` 但没给内存 | 部分是 | 是（运行时层） | 用日志时序替代运行时，标注"无运行时证据" |
| 给了 guest 内存镜像 | 是（宿主侧） | 需要看是否含宿主内存 | 若只是 guest 物理内存，宿主结构不在其中 |
| 给了宿主内存镜像 | 否 | 否（范围够） | 可直接找 VMCS/QEMU 结构与宿主进程 |
| 给了 Hyper-V `.vmgs` | 部分是 | 否（对 guest state 而言） | vTPM 与保存状态在内，宿主日志仍需另采 |

第三条最容易被误判：guest 内存镜像里有 `VMX` 相关字符串，看起来像宿主证据，其实是 guest 内驱动/工具的残留文本。判据是结构合法性——真 VMCS 有固定 revision ID 与字段布局，文本匹配不算证明。

### 宿主日志族的字段与轮转会吃掉什么

| 日志 | 关键字段/行 | 能证明什么 |
| --- | --- | --- |
| `vmware.log` | `vmx| ... PowerOn/PowerOff`、`Snapshot`、`Consolidate`、`MonitorLoop` | 单 VM 的生命周期与快照动作 |
| `vmksummary.log` | 带 `=~=~=~=~=` 分隔的周期性摘要、VM on/off 行 | ESXi 主机的开关机总账，抗单 VM 日志被删 |
| `hostd.log` | 任务（task）、`vim.fault`、`Reconfigure` | 单机管理面动作，谁能下发什么 |
| `vpxd.log` | 任务 ID、调用方、目标对象 | 中心侧审计，最接近"谁在何时做了什么" |
| `libvirt qemu log` | QEMU 参数回显、错误、`-d` 输出 | 启动参数（是否开日志、是否开嵌套） |
| Hyper-V VMMS/Worker | 事件 ID + 任务名 | 检查点、迁移、配置变更 |

轮转与截断的差别就在**连续性**：轮转后旧文件仍在（`vmware-1.log`），只是文件名变了；截断（`truncate -s 0`）或 `unlink` 后句柄仍打开（进程继续写但目录项已消失，直到重启或重新打开），表现为"文件很小且第一条时间戳远晚于应有起点"。日志缺口的取证价值不在"缺了什么"，而在**缺口边界恰好对齐某次动作**。

### 采集顺序：固件、TPM、IOMMU、日志、内存、guest

宿主类证据一旦开始采集就会互相影响，顺序必须固定且给出理由：

1. **SPI/固件镜像 dump（可选，需先确认是否允许）**：最慢变的一层，且 dump 本身不改变固件内容；先取可避免后续内存采集时的 SMM/SPI 访问干扰。
2. **TPM quote（带新鲜 nonce）与 event log**：quote 必须在 nonce 生成后尽快执行，因为 PCR 只增不减；quote 之后再拍固件或重置 TPM 都会让该 quote 失效，无法二次比对。
3. **IOMMU/DMAR 表与宿主设备树**（`dmesg` 的 DMAR、`/sys/class/iommu/`、`lspci -t`）：属运行态，热插拔即变；**必须在插入采集设备之前记录**，否则采集器自身的设备会出现在设备树里（观察者效应）。
4. **宿主日志**：只读拷贝，顺序放在设备树之后，避免日志读取动作本身改变 atime 干扰时序结论（若已 mount `noatime` 则无所谓，但要说明）。
5. **宿主内存**：会触发页错误与可能的换页，且体积大；放在日志之后，因为它对时序的影响最不可控。
6. **guest 内存与 guest 磁盘**：最后取，因为前者依赖宿主状态稳定，后者体量大且不影响其它层。

顺序错的典型后果：先插采集卡再记 IOMMU，会得到"采集设备存在"的假象；先拍内存后 quote，PCR 已被 SMM 影响而无法归因。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| ESXi 7.0 起 `vmware.log` 默认详细度下调 | 部分 Snapshot 细节不再落盘 | 7.0–8.0 仍需靠 `vmksummary.log` 补齐 |
| ESXi 8.0 的 vCenter 审计与 `vpxd.log` 分离 | 中心侧证据更多在 vCenter，不在主机 | 云/集中管理环境必须两端都采 |
| QEMU 6.0+ 默认 `-d` 关闭 | 无 `qemu.log` 属正常，不是反取证 | 仍有效，别把空日志当证据 |
| libvirt 7.x 起 JSON 状态文件（`/var/lib/libvirt/qemu/*.xml` 与 `.json`） | 运行态快照可读 | 9/10 仍有，注意 `.json` 易被忽略 |
| KVM tracepoint 默认不启用 | `kvm_exit` 原因不可回溯 | 仍有效，需事前开启，事后无解 |
| Hyper-V 2019+ guest state isolation | `.vmgs` 承载 vTPM 与状态 | 2026 年主流，别漏采 |
| 云上实例无宿主日志 | 只剩控制面 API 审计 | 2026 年主流，转向云审计 |

## 攻击链与解题流程

### Step 1 产物分层：先建"哪一层为空"的表

**目的**：在动手分析前固定采集范围，避免把"没采到"写成"没发生"。

**命令**：

```bash
# 按层归类：配置 / 日志 / 运行时 / 磁盘 / 内存
find . -type f | sed -E 's/.*\.([A-Za-z0-9]+)$/\1/' | sort | uniq -c | sort -rn
# ESXi 单机取证常取的日志清单
ls -l /var/log/{vmware.log,hostd.log,vpxd.log,vmksummary.log,vmkernel.log} 2>/dev/null
# libvirt 场景
virsh dumpxml "$VM" > /evidence/$VM.xml; ls -l /var/log/libvirt/qemu/
```

```powershell
Get-WinEvent -ListLog *Hyper-V* | Select-Object LogName,RecordCount,IsEnabled
```

**失败分支**：

- `find` 结果里扩展名混乱（`vmdk` 分片 `-s001`）：按"同一 VM 前缀"分组，不要按扩展名统计。
- Hyper-V 通道 `IsEnabled=False`：该通道从未记录，属"结构性缺口"，比被清空更硬。
- libvirt 无 XML 但 VM 在跑：用 `virsh dumpxml` 现场导出，并在报告里注明"导出时间晚于事件"。

### Step 2 从 guest 内反推虚拟设备与平台

**目的**：配置层缺失时，guest 内是唯一能重建"宿主给了什么设备"的地方，也是发现平台被换过的入口。

**命令**：

```bash
# 平台指纹与虚拟设备
systemd-detect-virt -v; lspci -nn | head -40; dmidecode -s system-product-name 2>/dev/null
# hypervisor CPUID 签名（0x40000000）
grep -m1 hypervisor /proc/cpuinfo; dmesg | grep -iE 'hypervisor|kvm|vmware' | head
```

```powershell
(Get-CimInstance Win32_ComputerSystem).Model
Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match 'VMware|Virtual|Hyper-V|QEMU|VirtIO' } |
  Select-Object Name,DeviceID,Service
```

**失败分支**：

- `dmidecode` 需 root 且容器内不可用：退化到 `/sys/class/dmi/id/*` 读文件。
- guest 内 DMI 被改过（有人刷了假厂商串）：与 MSR 0x40000000 签名、ACPI 表（`/sys/firmware/acpi/tables/`）交叉，三者不一致即矛盾点。
- Windows 侧 `Win32_PnPEntity` 无结果：可能是最小化镜像缺 WMI provider，改用 `pnputil /enum-devices`。

### Step 3 宿主日志时间线与缺口判读

**目的**：把日志变成"有事件的时间轴"，再把空洞单独标出来——空洞边界与事件的对齐关系就是结论。

**命令**：

```bash
# 时间戳归一后排序，缺口用 awk 标出（相邻事件间隔 > 阈值）
grep -hE '^[0-9]{4}-[0-9]{2}-[0-9]{2}' /evidence/vmware*.log | sort > vm_tl.txt
awk 'NR>1{d=$1" "$2; split(d,a,"[-: ]"); t=mktime(a[1]" "a[2]" "a[3]" "a[4]" "a[5]" "a[6]); if(t-p>600) print "GAP "p" -> "t" ("t-p"s)"; p=t}' vm_tl.txt
# ESXi 总账：VM 开关机
grep -iE 'vm on|vm off|powered' /evidence/vmksummary.log | tail -50
```

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Hyper-V-VMMS-Admin';StartTime=(Get-Date).AddDays(-7)} |
  Sort-Object TimeCreated | Select-Object TimeCreated,Id,LevelDisplayName,Message | Format-Table -Wrap
```

**失败分支**：

- `mktime` 在 busybox awk 里不可用：改用 `date -d` 逐行转换，或直接用 Python 解析。
- 日志有多套时间格式（本地时间 vs UTC）：先确认每份日志的时区声明，混排会造出假缺口。
- 只拿到被截断的尾部：向文件开头找第一条完整记录，把"起点不可知"写进结论。

### Step 4 运行时层：宿主内存与崩溃痕迹

**目的**：当日志被清空时，运行时层是唯一没被"编辑过"的证据，但采集代价高、易污染。

**命令**：

```bash
# 只读：定位 QEMU/VMX 进程与其内存映射，不 attach、不写
ps -eo pid,lstart,etime,rss,cmd | grep -E '[q]emu|[v]mx'
cat /proc/<pid>/maps | head -20
# KVM 统计与 tracepoint 是否开启
grep -l . /sys/kernel/debug/tracing/events/kvm/*/enable 2>/dev/null | head
dmesg | grep -iE 'kvm_exit|BUG:|Oops' | tail -20
```

```powershell
# Hyper-V 宿主侧：worker 进程与虚拟化事件
Get-Process vmwp,vmms -ErrorAction SilentlyContinue | Select-Object Id,StartTime,CPU
Get-WinEvent -ProviderName 'Microsoft-Windows-Hyper-V-Worker' -MaxEvents 50
```

**失败分支**：

- 无权限读 `/proc/<pid>/maps`（Yama/container）：退回 `dmesg` 与 cgroup 记账，并在报告里写"运行时细节不可得"。
- 进程已退出、core 未开：只剩日志，转 Step 3；不要用"没有 core"推断"没有崩溃"。
- KVM trace 未开：说明"退出原因未记录"，而不是"没有异常退出"。

### Step 5 关联与结论分级

**目的**：把 guest 侧、宿主日志侧、运行时侧三路证据对齐到同一时间线，并按证据强度给出分级结论，避免把"未观测"写成"未发生"。

**命令**：

```bash
# 三路时间线合并（统一 UTC，保留来源列）
{ awk '{print $1" "$2" guest "$0}' guest_tl.txt; awk '{print $1" "$2" host "$0}' host_tl.txt; } | sort -k1,2 > merged.txt
# 交叉核对：guest 内某次操作前后 60 秒内宿主有无对应事件
awk '$3=="guest"{print}' merged.txt | while read -r d t _ rest; do
  grep -c "$d" host_tl.txt >/dev/null || echo "NO-HOST-EVENT $d $t $rest"; done | head -20
```

**失败分支**：

- 两侧时区不同且无 UTC 标注：只能用相对顺序，不能用绝对差值，结论降级。
- guest 时钟被改（`timedatectl`/注册表伪造）：以宿主时间为准，guest 时间只作序不作点。
- 三路里两路缺失：仍可出"单侧结论"，但必须写明缺哪一路、缺它意味着什么。

## 常见变体与绕过

1. **清空 `vmware.log`**：`truncate -s 0` 后进程继续写，表现为"文件小、首条时间戳晚"；`vmksummary.log` 仍在，形成跨文件矛盾。
2. **只删当前日志留轮转档**：`vmware-1.log` 反而保留最完整的一段，按编号倒序读就能还原。
3. **关闭 QEMU `-d`**：日志为空文件属"结构性无记录"，不是被删；区分标志是文件存在但 0 字节、无轮转档。
4. **revert 快照掩盖 guest 侧动作**：宿主侧 `.vmsn` 被重写而 `.vmsd` 时间不变（详见 `knowledge/forensics-vm-snapshot-merge.md`）。
5. **vMotion 换宿主**：`hostd.log`/`vpxd.log` 有迁移任务，源宿主的 `vmware.log` 在此处截断，形成"合理解释的空洞"。
6. **改 guest 时钟制造时间线**：所有 guest 事件前移/后移，与宿主侧文件 mtime、日志时间产生固定偏移量——偏移量本身是特征。
7. **嵌套虚拟化**：guest 内有完整 hypervisor，`/proc/cpuinfo` 出现嵌套标志，宿主日志只剩外层 VM 的记录。
8. **只给 guest 内存**：宿主侧全部缺失，只能做"guest 内是否出现宿主结构残留"的弱结论。
9. **Hyper-V 通道被禁用**：`IsEnabled=False` 是配置层证据，比"日志被清"更难伪造。
10. **打包成 OVA 交付**：拍平后配置层只剩 `.ovf`，链与日志全丢；`.ovf` 的 `VirtualSystemType` 与磁盘容量是仅存线索。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `vmware.log` + `vmware-N.log` | 单 VM 生命周期 | 按编号倒序读，最老的在最大编号 |
| `vmksummary.log` | ESXi 主机总账 | 抗单 VM 日志删除 |
| `hostd.log`/`vpxd.log` | 管理面任务审计 | 中心侧证据优先 |
| `virsh dumpxml` | 现场导出 VM 配置 | 导出时间晚于事件需注明 |
| `/var/log/libvirt/qemu/*.log` | QEMU 参数与错误 | 空文件 = 未开 `-d` |
| `ps`/`/proc/<pid>/maps` | 运行时定位（只读） | 不 attach、不 ptrace |
| `/sys/kernel/debug/tracing/events/kvm/` | kvm_exit 是否可回溯 | 默认关闭，事后无解 |
| `dmesg` | 宿主内核异常 | 与 guest 时间对齐 |
| `Get-WinEvent`（Hyper-V 通道） | 检查点/迁移事件 | 先 `-ListLog` 看是否启用 |
| `Export-VM`/`Get-VMSnapshot` | 配置与检查点导出 | 产出为可读 XML |
| `volatility3` | 宿主/guest 内存解析 | 需匹配符号表 |
| `chipsec` | 固件与 SPI/IOMMU 检查 | 只读模式运行，避免改 NVRAM |
| `host_timeline.py`（下文，只读） | 合并日志并标缺口 | 只读文件，不写盘 |

只读时间线脚本（只读日志，输出到 stdout）：

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读：合并 vmware.log / vmksummary.log 的事件，标出超过阈值的空洞。
用法: python3 host_timeline.py <日志目录> [缺口阈值秒,默认600]
只读取文件，绝不写入；时间一律按日志原样字符串排序（不做时区推断）。"""
import re, sys, pathlib, datetime

TS = re.compile(r'^(\d{4}-\d{2}-\d{2})(?:T|\s)(\d{2}:\d{2}:\d{2})')
KEYS = re.compile(r'(PowerOn|PowerOff|Snapshot|Consolidat|vm on|vm off|Reboot|Migrat)', re.I)

def parse(dt):
    return datetime.datetime.strptime(dt, '%Y-%m-%d %H:%M:%S')

def main():
    root = pathlib.Path(sys.argv[1])
    gap = int(sys.argv[2]) if len(sys.argv) > 2 else 600
    events = []
    for p in sorted(root.rglob('*.log')):
        for line in p.read_text(errors='ignore').splitlines():
            m = TS.match(line)
            if not m or not KEYS.search(line):
                continue
            events.append((f'{m.group(1)} {m.group(2)}', p.name, line.strip()[:140]))
    events.sort()
    print(f'共 {len(events)} 个事件')
    prev = None
    for ts, src, text in events:
        if prev:
            delta = (parse(ts) - parse(prev[0])).total_seconds()
            if delta > gap:
                print(f'--- GAP {int(delta)}s: {prev[0]}({prev[1]}) -> {ts}({src})')
        print(f'{ts} [{src}] {text}')
        prev = (ts, src)
    return 0

if __name__ == '__main__':
    sys.exit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把空日志当"日志被删" | `qemu.log` 0 字节 | 看文件是否存在+有无轮转档+`-d` 是否在启动参数里 |
| 用 guest 时间当绝对时间 | 与宿主事件差固定整数小时 | 检查 guest 时区与时钟源，取宿主时间为主轴 |
| 认为 guest 干净即宿主干净 | 报告中写"未发现逃逸" | 明确列出未采的层（配置/日志/运行时） |
| 忽略 `vmksummary.log` | 单 VM 日志被清后无时间锚 | 该文件是主机级总账，总在 |
| 把轮转当空洞 | 中间无事件但文件连续 | 检查 `vmware-N.log` 是否存在，合并后缺口常消失 |
| 采 IOMMU 前先插采集设备 | 设备树里出现自己的采集卡 | 固定顺序：先记设备树与 DMAR，再插设备 |
| 只采 guest 内存却下宿主结论 | 出现"VMX"字样即认定逃逸 | 校验结构（revision/字段布局），文本匹配不算 |
| 把禁用事件通道当"无事件" | `IsEnabled=False` | 查通道配置，写明结构性缺口 |

## 进阶方向

1. **VMCS/EPT 结构识别**：从宿主内存里定位 VMCS 区域（revision ID + 字段布局），比字符串搜索可靠；具体偏移随 CPU 世代变化（未验证）。
2. **kvm_exit 分布分析**：事前已开 tracepoint 的环境，可用退出原因直方图区分"正常 IO 陷入"与"异常陷入"。
3. **virtio 后端线程侧信道**：轮询线程的 CPU 时间异常与 guest 内驱动行为对齐，可作为逃逸尝试的弱旁证。
4. **vCenter 与主机日志对账**：`vpxd.log` 有任务而 `hostd.log` 无对应执行，指向"任务被下发但未落盘执行"或日志被删。
5. **云环境等价物**：无宿主日志时，用控制面 API 审计（创建/快照/换密钥）与实例元数据时间戳重建时间线。

## 参考来源

- [Linux KVM 文档索引](https://docs.kernel.org/virt/kvm/index.html) （访问于 2026-12-14）
- [Linux 内核树中的 KVM 文档目录](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/virt/kvm) （访问于 2026-12-14）
- [Get-VMSnapshot (Hyper-V PowerShell)](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmsnapshot) （访问于 2026-12-14）
- [Export-VM (Hyper-V PowerShell)](https://learn.microsoft.com/en-us/powershell/module/hyper-v/export-vm) （访问于 2026-12-14）
- [MITRE ATT&CK T1070: Indicator Removal](https://attack.mitre.org/techniques/T1070/) （访问于 2026-12-14）
- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) （访问于 2026-12-14）
- [volatility3: memory forensics framework](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
- [CHIPSEC: platform security assessment framework](https://github.com/chipsec/chipsec) （访问于 2026-12-14）
