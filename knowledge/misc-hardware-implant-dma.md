---
title: "CTF Misc - 物理入口与 DMA/外设植入"
categories: ["misc"]
topics:
  - "Thunderbolt/USB4 攻击面"
  - "IOMMU 与 DMA"
  - "PCIe 设备枚举"
  - "BadUSB/HID 注入"
  - "DMA 内存读取"
  - "固件级植入检测"
signals:
  - "题目给出笔记本电脑/工作站与未知外设或扩展坞，要求还原攻击"
  - "出现 Thunderbolt/USB4 控制器 Drom、PCIe 配置空间 dump"
  - "日志中出现 IOMMU/DMAR fault、未知 PCIe 设备 BDF 枚举记录"
  - "需要判断某 USB 设备是存储、网卡还是伪装的 HID"
  - "内存 dump 中出现 DMA 通道写入的异常区域"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - 物理入口与 DMA/外设植入

> **适用版本**：Linux 5.x/6.x（Thunderbolt ACL 与 IOMMU 行为随内核版本变化，需实测）；Windows VT-d 情形需单独实测
> **最后更新**：2026-12-09
> **覆盖**：USB 设备类别伪装、Thunderbolt/USB4 与 PCIe 链路、IOMMU 限制与绕过、DMA 读取内存路径、BadUSB/HID 注入、取证侧检测
> **参考**：内核 Thunderbolt 文档、USB-IF 与 PCIe 规范、公开的 Thunderspy/硬件植入研究

**与既有文章的分工**：`misc-usb-hid-traffic.md` 讲 USB 存储取证视角，`pwn-hypervisor-qemu.md` 讲虚拟化；本文专攻"物理接入 + DMA/外设"这一硬件攻击面，补齐 misc 方向的物理入口。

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

这类题目的入口不是 URL、不是文件，而是一条"物理链路"。第一件事永远是区分：目标设备是通过 USB 枚举进来的（走 USB 栈，最多做 HID 注入），还是通过 PCIe/Thunderbolt 枚举进来的（是真 DMA 主控，能力高一个量级）。判错这一层，后面的分析全废。

**信号一：题面出现"忘在会议室的外设""维修人员插过一个扩展坞""笔记本合盖时被人碰过"这类物理接触描述**

明确指向 evil-maid 模型。攻击者拿到的只是短暂接触时间，因此倾向用无需用户交互的路径：Thunderbolt DMA（锁屏也能读内存）优于 BadUSB（依赖驱动加载与 HID 注入）。看到"锁屏/睡眠状态下数据被读走"，直接按 DMA 走。

**信号二：日志里有 IOMMU/DMAR fault、或者出现了一个"没装过驱动"的 PCIe 设备**

DMAR fault 是 DMA 被拦住留下的铁证，说明设备确实发起过内存访问且被重映射单元拒绝；反过来，如果日志里完全没有 fault 而内存却被动过，说明当时 IOMMU 处于关闭/直通状态（`iommu=off`、`intel_iommu=off`、`iommu=pt`），这是 CTF 里最常见的"裸 DMA"设定。关注 `DMAR: [DMA Read] Request device [xx:xx.x] fault addr ...` 中括号里的 BDF。

**信号三：给出 `lspci` / `lsusb` 输出、PCIe 配置空间 hexdump、或 Thunderbolt sysfs 目录树**

说明题目要求你在设备层面做判断。此时不要急着翻内存 dump，先把设备身份确认清楚：设备的 vendor/device ID 是否属于该厂商常见产品、class code 是否是"伪装"（例如 class 0x020000 的网卡却只有一个 BAR、或 class 0xff0000 的厂商自定义设备带大块 MMIO）。

**信号四：内存 dump 里出现规律性、成块、非页对齐的重复结构**

DMA 读取是物理地址直读，不经过页表与文件系统缓存，因此 dump 里可能出现：物理上连续的大块数据、重复出现的页表项、与已知内核版本符号不匹配的"影子"结构。相反，DMA 写入常在低物理地址、或紧贴 `System` 进程页表附近留下痕迹。

**信号五：给出 HID 描述符、报告描述符原始字节，或要求"复现一个键盘输入序列"**

进入 BadUSB 分支。重点是报告描述符解析：判断该设备声称自己是键盘（usage page 0x01, usage 0x06）、鼠标、还是厂商自定义（usage page 0xFF00 起），以及 REPORT_COUNT/REPORT_SIZE 定义的报文长度。伪装成"键盘 + 存储"的复合设备是典型陷阱。

**信号六：要求判断"固件是否被改过"、给出 NVRAM/EFI 变量列表或控制器固件版本号**

进入固件级植入取证。思路是三方比对：设备自称版本 vs 厂商发布版本 vs 内核报错痕迹（安全模式、`nvm_authenticate` 非 0）。Thunderspy 一类攻击的标志是"BIOS 里设置的安全级别与实际生效的安全级别不一致"。

Triage 决策（按序命中即停）：

1. 有物理接触描述 + 锁屏/睡眠期间数据外泄 + 存在 PCIe/Thunderbolt 链路证据 → 走 DMA 读取内存路径（第 6、7 节，Step 3–4）。
2. 没有 PCIe 链路但要求还原键盘输入/执行命令 → 走 BadUSB/HID 注入路径（第 3 节，Step 5）。
3. 只有 `lsusb`/描述符且无内存 dump → 走 USB 类别伪装识别（第 1、2 节）。
4. 只有 `lspci` 与配置空间 → 走 PCIe 枚举与 BAR 分析（第 5 节），确认是否具备 bus master 能力。
5. 只给日志与固件/NVRAM 元数据 → 走取证侧结论题（第 8 节），输出"植入类型 + 时间线 + 证据链"。
6. 信息不足以区分 USB 与 PCIe → 先做设备树重建（`lsusb -t` 与 `lspci -tv` 同时出），再回到第 1 条。

## 核心知识点

### 1. USB 描述符与类别伪装（bDeviceClass vs bInterfaceClass）

USB 类别码是三元组 Base Class / SubClass / Protocol，可以出现在设备描述符，也可以出现在接口描述符。关键规则：`bDeviceClass = 0x00` 表示"类别看接口"，`0x09`（Hub）只能出现在设备描述符，`0x03`（HID）、`0x08`（Mass Storage）、`0x0A`（CDC-Data）只能出现在接口描述符，`0x02`（CDC）与 `0xFF`（Vendor Specific）两处都能用。伪装的第一层就是把设备描述符写成 0x00，把真实意图藏在某个接口里。

```python
import usb.core  # pip install pyusb

dev = usb.core.find(find_all=True)
for d in dev:
    print("dev %04x:%04x class=%02x sub=%02x proto=%02x" % (
        d.idVendor, d.idProduct,
        d.bDeviceClass, d.bDeviceSubClass, d.bDeviceProtocol))
    # bDeviceClass == 0 时必须逐接口看
    for cfg in d:
        for itf in cfg:
            print("  itf %d alt %d class=%02x sub=%02x proto=%02x" % (
                itf.bInterfaceNumber, itf.bAlternateSetting,
                itf.bInterfaceClass, itf.bInterfaceSubClass, itf.bInterfaceProtocol))
```

失败分支：`usb.core.find` 抛 `NoBackendError` 说明缺 libusb，改用 `lsusb -v` 直接读；若接口 class 读出来是 0x00 且 sub/proto 也是 0x00，那是"null class triple"，必须去看 class-specific 描述符与 endpoint 类型才能定性。

### 2. lsusb 字段解读与复合设备判定

`lsusb` 默认行只给 VID:PID 与厂商字符串，字符串可被任意伪造，不能作为身份依据。真正要读的是：`bNumInterfaces`、每个接口的 class、以及端点类型（`Transfer Type` 为 Interrupt 通常意味着 HID；Bulk 意味着存储或自定义；Isochronous 意味着音视频）。CDC-ECM 网卡的指纹是"一个 0x02/0x06/0x00 的控制接口 + 一个 0x0A 的数据接口 + 两个 Bulk 端点"，伪装成网卡时这两个接口缺一不可。

```bash
lsusb                                # 只给 VID:PID，字符串不可信
lsusb -t                             # 拓扑：看清挂在哪个 root hub / 端口
lsusb -v -d 1d6b:0104 2>/dev/null | \
  grep -E 'bDeviceClass|bInterfaceClass|bInterfaceSubClass|bNumInterfaces|Transfer Type'
# 复核：内核视角的真实驱动绑定
for d in /sys/bus/usb/devices/*/; do
  [ -f "$d/idVendor" ] || continue
  echo "$(basename $d) $(cat $d/idVendor):$(cat $d/idProduct) driver=$(basename $(readlink -f $d/driver 2>/dev/null))"
done
```

失败分支：`lsusb -v` 需要 root 才打印完整描述符，非 root 只会给出部分字段；若 `driver=` 为空但设备有 HID 接口，说明驱动尚未绑定，`hid-generic` 可能在后续插拔中才加载——这种"延迟绑定"本身就是伪装设备的常见时序特征。

### 3. BadUSB/HID 注入：报告描述符与按键注入

HID 设备不需要驱动签名，系统会无条件信任它"是键盘"。注入的本质是主机按报告描述符解释固定长度的输入报文：Boot 键盘协议下报文是 8 字节 `[modifier, reserved, key1..key6]`，modifier 位掩码 0x01=LCtrl、0x02=LShift、0x04=LAlt、0x08=LGUI。只要设备自称键盘，主机就会把报文当按键处理，与设备是否真的有人按无关。屏幕锁绕过依赖这一点：多数系统的锁屏界面接受 HID 输入，攻击者用 GUI+R 或 Ctrl+Alt+F2 之类组合切出可用上下文。

```python
import hid, time  # pip install hidapi

kbd = hid.device()
kbd.open(0x1d50, 0x6089)          # 换成目标设备的 VID/PID

def tap(mod, code):
    kbd.write([0x00, mod, 0x00] + [code] + [0x00] * 5)   # 按下
    time.sleep(0.02)
    kbd.write([0x00, 0x00, 0x00] + [0x00] * 6)           # 释放

tap(0x08, 0x15)   # GUI + r，打开运行框
time.sleep(0.5)
for k in (0x0b, 0x08, 0x15):   # h e l ... 按 HID usage 表映射
    tap(0x00, k)
```

失败分支：`hid.device().open()` 报权限错误时需 udev 规则或 root；若报文发出去主机无反应，检查报告描述符里 REPORT_SIZE/REPORT_COUNT 是否与你的报文长度一致——很多伪装设备用自定义 64 字节报文，需要先补零到该长度，而不是发 8 字节 Boot 报文。

### 4. Thunderbolt/USB4：Drom、ACL 与安全级别

Thunderbolt 设备在 sysfs 里以 `domainX` 与 `X-Y` 形式出现，设备身份（vendor、device、device_name、unique_id）来自控制器读取的 DROM。安全级别由连接管理器决定，内核文档给出的取值是 `none`、`user`、`secure`、`dponly`、`usbonly`、`nopcie`：`none` 表示固件自动连通（BIOS 里的 Legacy mode），`user`/`secure` 需要用户授权后才建立 PCIe 隧道，`dponly`/`usbonly`/`nopcie` 则直接禁止 PCIe 隧道。真正决定"能不能 DMA"的是 `iommu_dma_protection`：它为 1 时，安全级别变成冗余，隔离由 IOMMU 承担。

```bash
# 当前安全级别（domain 通常每个控制器一个）
cat /sys/bus/thunderbolt/devices/domain0/security          # none/user/secure/dponly/usbonly/nopcie
cat /sys/bus/thunderbolt/devices/domain0/iommu_dma_protection   # 1 = 由 IOMMU 兜底
cat /sys/bus/thunderbolt/devices/domain0/deauthorization        # 1 = 支持反向取消授权

# 设备身份与授权状态
for d in /sys/bus/thunderbolt/devices/*-*; do
  echo "$d authorized=$(cat $d/authorized) uid=$(cat $d/unique_id 2>/dev/null)"
done

# 手动授权（仅 user/secure 级别；secure 级别还需写 key 后写 2 做挑战）
echo 1 > /sys/bus/thunderbolt/devices/0-1/authorized
```

失败分支：写入 `authorized` 返回 `EINVAL` 通常是因为安全级别为 `dponly`/`usbonly`/`nopcie`，此时隧道被策略层禁掉，写 1 无效；若 `security` 读出 `none` 但设备仍不出现 PCIe 设备，检查是否 `nopcie` 被 BIOS 以另一种形式表达，或控制器处于 safe mode（`nvm_version` 读失败、设备识别信息缺失）。

### 5. PCIe 枚举：BDF、BAR 与配置空间

PCIe 用 BDF（`domain:bus:device.function`）定位设备，配置空间前 64 字节是标准头（vendor/device ID、class code、header type、6 个 BAR），0x100 起是 capability 链。判断一个设备是否"能 DMA"，看两点：命令寄存器（offset 0x04）的 Bus Master Enable 位（bit 2），以及是否被绑定到正常驱动。BAR 的低 4 位是类型标记：bit0=1 表示 I/O 空间，bit0=0 且 bit2:1=10b 表示 64 位内存 BAR（此时相邻 BAR 共同构成 64 位基址）。

```bash
lspci -tvnn                       # 树形拓扑 + 数字 ID，看设备挂在哪个桥后面
lspci -vvv -s 03:00.0             # BAR 大小、capability、Kernel driver in use
# 完整配置空间（前 256 字节；ECAM 可用时支持 4KB 扩展空间）
dd if=/sys/bus/pci/devices/0000:03:00.0/config bs=1 count=256 2>/dev/null | xxd
# 只改命令寄存器打开 bus master（危险：真实环境会直接放开 DMA）
setpci -s 03:00.0 COMMAND=0x0007
```

失败分支：`dd` 读 `config` 返回 `Input/output error` 说明设备已被热移除或处于 D3cold；`lspci` 里 `!!! Unknown header type 7f` 表示配置空间读回全 FF，设备实际不在链路上，此时任何 BDF 推断都不可靠。

### 6. IOMMU/VT-d/AMD-Vi 与 DMA remap

IOMMU 把设备发出的 DMA 地址（IOVA）翻译成物理地址，未映射的访问会触发 fault 而不是落到内存。内核把设备按"可隔离性"分组，落在同一 `iommu_group` 里的设备互相不可隔离——这是 Thunderspy/Thunderclap 类研究反复利用的结构性弱点：只要组里有一个设备被授权，组内其它功能就可能绕过预期边界。VFIO 明确把 group 作为最小归属单位，也说明"按设备隔离"并不总是成立。

```bash
# 是否启用、用哪种模式
dmesg | grep -iE 'DMAR|AMD-Vi|IOMMU' | head -30
# 直通模式（iommu=pt）下设备几乎裸奔，只有 1:1 映射
cat /proc/cmdline | tr ' ' '\n' | grep -E 'iommu|intel_iommu|amd_iommu'

# 分组情况：同组设备视为一个信任域
for g in /sys/kernel/iommu_groups/*/; do
  echo "group $(basename $g): $(ls $g/devices | tr '\n' ' ')"
done

# DMAR fault 原始记录（注意 BDF 与 fault reason）
journalctl -k | grep -i 'DMAR:' | tail -20
```

失败分支：`/sys/kernel/iommu_groups` 为空目录说明 IOMMU 未启用或内核未编入该支持，此时所有具备 bus master 能力的设备都能直读物理内存；若 fault 大量集中在同一 BDF，可能是设备在做地址扫描（典型的 DMA 攻击探针行为），而不是正常驱动越界。

### 7. DMA 读取内存：pcileech 与 FPGA 模拟设备

pcileech 类工具的思路是：用一块 FPGA 板卡在目标机看来"就是一张普通 PCIe 设备"，通过 BAR 暴露一个命令接口，主机侧软件把"读物理地址/写物理地址/取页表项"的请求写进 BAR，FPGA 侧据此发起 DMA 事务。因为读的是物理地址，操作系统、文件系统加密、页表隔离都失去意义——Full Disk Encryption 保护的是磁盘上的静态数据，而 DMA 读的是解密后的内存。定位目标结构通常靠特征扫描：在物理内存里找页表基址（CR3 指向的 PML4）、找进程结构签名、或直接搜索文件头魔数。

```bash
# 设备探测（确认 FPGA 板卡被识别、BAR 可访问）
pcileech probe
pcileech -device fpga probe

# 读物理内存（范围按题目给的 dump 大小裁剪，避免长时间挂起目标机）
pcileech dump -min 0x0 -max 0x100000 -out lowmem.raw
pcileech -device fpga dump -min 0x10000000 -max 0x10100000 -out region.raw

# 在目标机物理内存中搜索特征串，并取对应页表项
pcileech search -s "MZ" -max 0x20000000
pcileech getpte -a 0x1a2b3000
```

失败分支：`probe` 能识别但读写全返回 0xFF，通常是 BAR 映射失败或设备被 IOMMU 拦住（此时 dmesg 会有对应 DMAR fault）；若读取引发目标机蓝屏/死机，说明访问了不该碰的 MMIO 或设备固件区域，应缩小范围并优先读 RAM 区间。

### 8. 取证侧：dmesg、Secure Boot、NVRAM 与固件版本

取证目标不是"复现攻击"，而是"用不可伪造的痕迹证明攻击发生过"。可信度排序：硬件侧的固件版本与安全级别读数 > 内核日志的时间线 > 用户态日志。Secure Boot 状态可以从 efivars 读出；NVRAM 里的 BootOrder/BootNext 异常、以及 `db`/`dbx` 之外的未签名条目，都是植入痕迹。Thunderbolt 控制器固件的关键判据是"BIOS 设定值 vs 运行时生效值"是否一致——不一致意味着配置被绕过。

```bash
# Secure Boot 与固件平台
mokutil --sb-state 2>/dev/null || od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
cat /sys/firmware/efi/efivars/BootOrder-* 2>/dev/null | xxd | head

# Thunderbolt 控制器固件（主机侧是 0-0）
cat /sys/bus/thunderbolt/devices/0-0/nvm_version
cat /sys/bus/thunderbolt/devices/0-0/nvm_authenticate    # 非 0x0 = 上次校验失败
ls /sys/bus/thunderbolt/devices/0-0/ | grep nvm_

# 内核时间线：设备插入、驱动绑定、异常断开
dmesg -T | grep -iE 'usb [0-9]-|thunderbolt|pcieport|new (high|full)-speed'
```

失败分支：`/sys/firmware/efi` 不存在说明系统以 Legacy BIOS 启动，Secure Boot 相关结论一律不可下；`nvm_version` 读取返回 `ENODATA` 说明控制器处于 safe mode（NVM 未通过认证或缺失），这本身就是"固件被动过"的强证据，而不是命令写错了。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范层（USB 类别码、PCIe 配置空间、HID 报文格式是否仍这样规定）｜L2 实现层（内核 thunderbolt 驱动、IOMMU 分组、`iommu=pt` 的具体行为）｜L3 环境层（Windows 的 Kernel DMA Protection、Secure Boot 与 lockdown、USB 授权）｜L4 题型层（真做 DMA 的题还剩多少、是否变成日志加设备树的结论题）；规范层几乎不动，失效压力集中在平台默认策略。
- **L1｜USB 类别三元组**：仍然成立。`bDeviceClass` 为 `0x00` 表示「类别看接口」、`0x03`（HID）与 `0x08`（存储）只能出现在接口描述符，这条规则由 USB-IF 定义且多年未改版；伪装的本质仍是设备描述符写 0x00、真实意图藏在某个接口，判据是逐接口读 class、sub、proto。
- **L1｜PCIe 配置空间与 Bus Master 位**：仍然成立。前 64 字节标准头、命令寄存器 bit2（Bus Master Enable）、BAR 低 4 位的类型标记在 PCIe 6.0（2022）规范里未变，判断「这设备能不能 DMA」仍只看这两位，与操作系统版本无关。
- **L1｜HID Boot 键盘报文**：仍然成立。8 字节 `[modifier, reserved, key1..key6]` 与 usage 表自 USB HID 1.11 未变，BadUSB 仍按这个报文构造；变的是主机侧对新键盘的授权策略，不是报文格式本身。
- **L2｜Thunderbolt `security` 与 `iommu_dma_protection`**：仍然成立。`none`、`user`、`secure`、`dponly`、`usbonly`、`nopcie` 这组枚举在 Linux 6.6 LTS（2023-10）与 6.12 LTS（2024-11）的 thunderbolt 驱动里仍是同一套；`iommu_dma_protection` 读出 1 时安全级别让位于 IOMMU。
- **L2｜IOMMU group 与 `pcie_acs_override`**：条件可用。`iommu_group` 仍是 VFIO 的最小归属单位，「同组设备不可隔离」的结构性问题没有解决；`pcie_acs_override` 一直是下游补丁，Arch 与 Proxmox 内核带、mainline 不带，不要假设发行版通用。
- **L2｜`iommu=pt` 直通模式**：仍然成立。6.x 内核里 `iommu=pt` 仍给设备建 1:1 映射，等于把整段物理内存暴露给该设备，这正是「裸 DMA」题的默认设定；判据是 `/proc/cmdline` 里出现 `iommu=pt` 或 `intel_iommu=off`。
- **L3｜Kernel DMA Protection**：窗口收窄。Windows 10 1803 起对新机型默认启用，Windows 11 24H2（2024-10）的整机默认配置里仍在，锁屏期间的 DMA 读取会被重映射单元挡下；题面若写「锁屏被读内存」，必须假定该机型没开这个功能或 IOMMU 被关。
- **L3｜Secure Boot 与内核 lockdown**：条件可用。开 Secure Boot 且内核进入 `lockdown=confidentiality` 后，`/dev/mem`、`ioperm` 与未签名模块全被禁，用户态 DMA 工具链直接失效；CTF 的内存 dump 多来自关掉 Secure Boot 的机器或虚拟机。
- **L3｜USB 设备授权（`usbguard`、`authorized_default`）**：条件可用。企业镜像里常见「新设备默认不授权」，未授权的 HID 不会绑定驱动，BadUSB 第一跳就被挡住；判定看 `/sys/bus/usb/devices` 下各设备的 `authorized` 值与 `usbguard list-devices`。
- **L4｜题型重心**：仍然成立。2023 年后这类题以「日志加设备树 dump 的结论题」为主，真给一台机器做 DMA 的极少；答案落在植入类型、时间线与证据链，本文的 Triage 顺序仍是主干。
- **验证**：分别跑 `lspci -tvnn` 与 `lsusb -t` 确认设备挂在 PCIe 桥还是 root hub，再 `cat /proc/cmdline` 看 IOMMU 参数、`dmesg` 里 grep `DMAR` 看有无 fault；四项拼起来能区分「USB 类伪装」与「真 DMA」两条路线，缺一项就先补日志再下结论。

## 攻击链与解题流程

### Step 1：从题面与日志确定物理入口

**目的**：先分清"USB 栈"还是"PCIe/Thunderbolt 栈"，这决定了后面能不能谈 DMA。

**命令**：

```bash
dmesg -T | grep -iE 'usb|thunderbolt|pci ' | head -40
lsusb -t
lspci -tvnn
# 判断是否存在 Thunderbolt 域
ls /sys/bus/thunderbolt/devices/ 2>/dev/null
```

**失败分支**：两个栈都只有"内置设备"记录，说明题面描述的外设根本没被当前系统枚举——要么日志是另一台机器的，要么设备在枚举前就被拔掉（此时应转向 dump 取证，而不是继续等枚举日志）。

### Step 2：判定设备真实类别

**目的**：识破类别伪装，确定该设备"声称是什么"与"实际能做什么"。

**命令**：

```bash
lsusb -v -d <VID>:<PID> 2>/dev/null | \
  grep -E 'bDeviceClass|bInterfaceClass|bInterfaceSubClass|bInterfaceProtocol|bNumEndpoints'
lspci -vvv -s <BDF> | grep -E 'Class|BAR|Capabilities|Kernel driver'
```

**失败分支**：描述符自相矛盾（设备描述符写 0x08 存储，接口却全是 0x03 HID）时不要二选一，按"接口优先"定性，并在结论里明确指出矛盾点——CTF 判分点往往就是这处矛盾。

### Step 3：确认 DMA 能力与 IOMMU 状态

**目的**：判断该设备是否处于"可自由访问物理内存"的状态。

**命令**：

```bash
# bus master 是否打开
setpci -s <BDF> COMMAND
# IOMMU 是否在管这个设备
readlink -f /sys/bus/pci/devices/<BDF>/iommu_group
cat /sys/bus/thunderbolt/devices/domain0/iommu_dma_protection 2>/dev/null
dmesg | grep -i 'DMAR:' | tail
```

**失败分支**：`iommu_group` 链接不存在而 IOMMU 全局是开的，说明该设备被显式排除（`iommu=pt` 或驱动设置 `driver_managed_dma`），此时它的 DMA 是裸的，可以直接按物理地址解读。

### Step 4：还原读取路径或在 dump 中定位写入区

**目的**：把"设备能 DMA"落成"读到了什么/写了什么"的具体证据。

**命令**：

```bash
pcileech probe && pcileech dump -min 0x0 -max 0x2000000 -out head.raw
# dump 侧定位：找页表项密集区与重复结构
python3 - <<'PY'
data = open("head.raw", "rb").read()
page = 0x1000
for off in range(0, len(data), page):
    blk = data[off:off + page]
    if blk.count(b"\x00") < page * 0.3:      # 非全零页
        hits = sum(1 for i in range(0, page, 8)
                   if int.from_bytes(blk[i:i+8], "little") & 0x7 == 0x3)
        if hits > 64:
            print("candidate page table @ phys %#x entries=%d" % (off, hits))
PY
```

**失败分支**：候选页全是 0 或全是 0xFF，说明 dump 区间取错（低端保留区或 MMIO 空洞），换区间重取；若页表项特征命中但解析出的物理地址越界，注意是否为大页（bit7=1）需要按 2MB/1GB 展开。

### Step 5：写出结论或 HID 载荷并验证

**目的**：把分析固化成可判分的产物：要么是"植入类型 + 时间线 + 证据"的结论，要么是可执行的注入脚本。

**命令**：

```bash
# 载荷侧：确认设备已枚举为键盘，再发第一个报文
ls /dev/hidraw* ; lsusb | grep -i 'keyboard\|HID'
python3 -c "import hid; d=hid.device(); d.open(0x1d50,0x6089); d.write([0,0,0x15]+[0]*5); print('sent')"
# 结论侧：把证据链落盘，逐条对应时间戳
dmesg -T | grep -iE 'usb|thunderbolt|DMAR' > timeline.txt
```

**失败分支**：`/dev/hidraw*` 不存在但 `lsusb` 能看到设备，说明 HID 驱动未绑定（可能需要 `modprobe hid-generic`）；若报文成功写出但无按键效果，检查是否有另一个 HID 接口在抢占（复合设备常见），需按 interface 号打开而非按 VID/PID。

## 常见变体与绕过

- **变体一：安全级别被降级为 none**。BIOS 里设的是 `user`，实际 `security` 读出 `none`。这不是配置错误，而是 ACL/固件被改写。判据是"设定值与生效值不一致"，Thunderspy 类研究正是靠这一点证明攻击持久化。
- **变体二：只允许 USB/DP 隧道的系统被强行拉回 PCIe**。`usbonly`/`dponly` 下 PCIe 链路本应被移除，若日志里出现下游 PCIe 设备枚举，说明隧道策略被绕过或设备伪造了 dock 身份。
- **变体三：复合设备障眼法**。同一物理设备同时暴露 Mass Storage（诱饵，里面放"证据"文件）与 HID（真正的攻击通道）。取证时若只看了存储分区就会漏掉注入路径。
- **变体四：IOMMU 直通（iommu=pt）下的"合法"越界**。设备被允许 1:1 映射，DMA 看起来完全正常，没有 fault。此时只能靠"设备读取的物理区间超出其驱动应有范围"来定性。
- **变体五：固件写保护造成"无法修复"的持久化**。SPI flash 被置为只读后，安全级别改动不会反映到 BIOS，固件更新也会静默失败。检测手段是反复设置并重启比对，而不是查更新日志。
- **变体六：把物理入口伪装成供应链问题**。题面给的是"新采购的扩展坞"，实际是出厂前植入。此时时间线要从设备首次枚举时间反推，而不是从用户操作时间反推。
- **变体七：Windows 侧 VT-d 与 Kernel DMA Protection**。同一硬件在 Windows 上可能因驱动不支持 DMA remap 而禁用保护，导致行为与 Linux 完全相反；跨平台题目必须分别实测，不能套用 Linux 结论。

## 工具与脚本模板

USB 类别速查（把 `lsusb -v` 输出压成判定表）：

```bash
#!/usr/bin/env bash
# 用法: ./usbclass.sh <VID>:<PID>
lsusb -v -d "$1" 2>/dev/null | awk '
  /^Device Descriptor/            {ind=0}
  /bDeviceClass/                  {printf "DEV  class=%s ", $NF; ind=1}
  /bDeviceSubClass/               {printf "sub=%s ", $NF}
  /bDeviceProtocol/               {printf "proto=%s\n", $NF}
  /bInterfaceNumber/              {printf "  ITF %s ", $NF}
  /bInterfaceClass/               {printf "class=%s ", $NF}
  /bInterfaceSubClass/            {printf "sub=%s ", $NF}
  /bInterfaceProtocol/            {printf "proto=%s\n", $NF}
'
```

DMAR fault 归类（把 fault 地址按 2MB 对齐聚类，快速看出扫描模式）：

```python
import re, collections, sys

pat = re.compile(r"DMAR:.*Request device \[([0-9a-f:.]+)\].*fault addr ([0-9a-f]+)")
bucket = collections.Counter()
for line in sys.stdin:
    m = pat.search(line)
    if not m:
        continue
    bdf, addr = m.group(1), int(m.group(2), 16)
    bucket[(bdf, addr >> 21)] += 1          # 2MB 粒度
for (bdf, blk), n in bucket.most_common(10):
    print("%s 2MB-block %#010x faults=%d" % (bdf, blk << 21, n))
```

物理内存区域扫描（找 DMA 写入的可疑连续块）：

```python
import sys

def scan(path, chunk=1 << 20):
    prev = None
    with open(path, "rb") as f:
        off = 0
        while True:
            data = f.read(chunk)
            if not data:
                break
            # 熵极低的块常是 DMA 清零/填充写入
            if data.count(b"\x00") > len(data) * 0.95:
                print("zero-filled  %#x - %#x" % (off, off + len(data)))
            # 反复出现同一 16 字节模式，可能是 DMA 回环写入
            if prev is not None and data[:16] == prev[-16:]:
                print("pattern repeat %#x" % off)
            prev = data
            off += len(data)

scan(sys.argv[1])
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `lsusb` 里的厂商字符串当身份 | 字符串写着 "Logitech USB Keyboard"，但 VID 是陌生厂商 | 只看 VID:PID 与描述符字段；字符串由设备固件任意填写，无验证机制 |
| 只看设备描述符的 class | `bDeviceClass=0x00` 就断言"无类别" | 0x00 表示类别在接口描述符中，必须遍历所有 interface 才能定性 |
| 认为有 IOMMU 就一定安全 | 全局 IOMMU 开启，但该设备 `iommu_group` 为空 | 检查是否 `iommu=pt`、设备是否 `driver_managed_dma`；直通模式下等于裸 DMA |
| 把 Thunderbolt 的 `authorized=1` 当成"安全" | 设备已授权、PCIe 隧道已建立 | 授权只表示用户同意建立隧道，不限制设备后续的 DMA 行为，隔离靠 IOMMU |
| 用安全级别代替 IOMMU 判断 | `security=none` 就下结论"必然可 DMA" | `iommu_dma_protection=1` 时安全级别是冗余的，实际能否 DMA 要看 IOMMU 是否放行 |
| 把 DMA dump 的 0xFF 当数据 | 读回整片 0xFF 还继续解析 | 0xFF 是 PCIe 读失败/未映射的返回值，应先 `probe` 确认链路再 dump |
| 用页大小假设解析页表 | 按 4KB 展开后地址错乱 | 先看 bit7（PS）区分 2MB/1GB 大页，再决定展开粒度 |
| 固件版本比对只查更新日志 | 日志显示"已是最新"，实际 flash 被写保护 | 直接读 `nvm_version` 与 BIOS 设定值比对；更新失败可能被静默吞掉 |
| 忽略复合设备的第二个接口 | 只分析了存储接口，漏掉 HID 注入通道 | 统计 `bNumInterfaces`，逐个接口看 class 与端点类型 |

## 进阶方向

- 深入 PCIe ACS（Access Control Services）与 IOMMU group 的关系：理解为什么某些拓扑下"设备级隔离"根本不成立，这是重定向类攻击的理论基础。
- 研究 Thunderbolt 连接管理器的两种实现（固件 CM 与软件 CM）在安全级别处理上的差异，特别是软件 CM 只支持 `user` 且依赖 IOMMU 的设计取舍。
- 掌握 VFIO 的 no-IOMMU 模式（`/sys/module/vfio/parameters/enable_unsafe_noiommu_mode`）与 IOMMUFD 新接口，它们在 CTF 里常被用来"合法地"构造裸 DMA 环境。
- 学习物理内存取证的结构定位方法：页表遍历、进程结构签名扫描、以及如何区分"DMA 写入"与"内核正常写回"的痕迹差异。
- 关注固件供应链方向：SPI flash 写保护、NVM 认证失败状态、以及"设定值与生效值不一致"这类可检测的持久化痕迹。

## 参考来源

1. [USB4 and Thunderbolt — The Linux Kernel documentation](https://www.kernel.org/doc/html/latest/admin-guide/thunderbolt.html)，访问于 2026-12-09
2. [VFIO - "Virtual Function I/O" — The Linux Kernel documentation](https://www.kernel.org/doc/html/latest/driver-api/vfio.html)，访问于 2026-12-09
3. [Thunderspy: When Lightning Strikes Thrice — Breaking Thunderbolt 3 Security](https://www.thunderspy.io/)，访问于 2026-12-09
4. [Defined Class Codes | USB-IF](https://www.usb.org/defined-class-codes)，访问于 2026-12-09
5. [Human Interface Devices (HID) Specifications and Tools | USB-IF](https://www.usb.org/hid)，访问于 2026-12-09
6. [ufrisk/pcileech: Direct Memory Access (DMA) Attack Software](https://github.com/ufrisk/pcileech)，访问于 2026-12-09
