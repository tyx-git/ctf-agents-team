---
title: "CTF Pwn - Option ROM 与 PCI 扩展：固件初始化期的执行面"
categories: ["pwn"]
topics:
  - "PCI Option ROM 的 0x55AA 签名、PCIR 结构与 image 链"
  - "UEFI 下的 option ROM 加载（EFI_PCI_IO 与 LoadImage）"
  - "legacy BIOS 的 PnP 初始化向量与 F000 段映射"
  - "ROM 内容校验缺口与签名强制策略"
  - "虚拟机/QEMU 的 option ROM 注入面"
signals:
  - "PCI 配置空间 0x30 处为 Expansion ROM BAR 且非零"
  - "dump 出的 ROM 前两字节是 55 AA 且 0x18 处 PCIR 签名"
  - "QEMU 启动参数含 -device ...,romfile= 或 rombar=1"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Option ROM 与 PCI 扩展：固件初始化期的执行面

> **适用版本**：PCI Firmware Specification 3.1、UEFI Specification 2.4 及以上、SeaBIOS 1.16、EDK2 稳定分支、QEMU 7.x–9.x
> **最后更新**：2026-12-10
> **覆盖**：Expansion ROM 结构、UEFI 与 legacy BIOS 两条加载路径、校验缺口、QEMU 注入与验证手法
> **参考**：PCI Firmware Specification、UEFI Specification、Plug and Play BIOS Specification、SeaBIOS 与 EDK2 源码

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

**信号：配置空间 0x30 非零。**
先读 4 字节再判属性：bit0 为 ROM 使能，bit11 起是基址；使能位为 0 时设备仍可能有 ROM，只是没被解码。

**信号：dump 首两字节 55 AA。**
再看第三字节的块数与 0x18 处的 `PCIR`；两者都在，就是一张 PCI Expansion ROM，可直接按结构解析。

**判读：CodeType 决定路线。**
`0x00` 走 legacy 实模式、`0x03` 走 UEFI；混在一张 ROM 里的多 image 链要逐张确认，别只看第一张。

**信号：固件把设备驱动从 ROM 而不是固件卷加载。**
UEFI 的驱动列表里出现来源不在 FV 的镜像，基本可以确定 OPROM 是执行面。

**信号：QEMU 参数带 romfile 或 rombar。**
`romfile=` 指向自定义文件、`rombar=1` 显式开启，说明这条注入路径已经在用；比对默认 ROM 就能看出改了什么。

**判读：真机先看是否可回滚。**
有外部编程器、双 BIOS 或写保护跳线才适合动 SPI；否则把实验限制在虚拟机，避免变砖。

## 核心知识点

### 1. Expansion ROM 的物理入口与 0x55AA 签名

- ROM 以内存映像形式暴露，入口是配置空间 `0x30` 的 Expansion ROM BAR（4 字节，bit0 为 ROM 使能）。
- 探测大小：向 BAR 写 `0xFFFFFFFF` 再读回，屏蔽低 11 位后取反加一，即得对齐尺寸，最小 2 KiB。
- 头部三字节是硬约定：`0x00`=0x55、`0x01`=0xAA、`0x02`=以 512 字节为单位的块数，为 0 时按 1 块兜底。
- 扫描按块首进行，签名必须落在 2 KiB 边界，错开一个字节整段都会被跳过。
- 偏移 `0x18` 是 `PCIR` 结构（`50 43 49 52`），它把 PCI ROM 与 ISA ROM 区分开。
- `0x03` 起是实模式入口，常见 `E9`（近跳）或 `EB`（短跳），反汇编要从跳转目标开始。
```
0x00  55 AA 40        签名 + 块数（0x40 块 = 16 KiB）
0x18  50 43 49 52     "PCIR"
0x1C  86 80 0E 10     VendorID 0x8086 / DeviceID 0x100E
0x28  40 00           ImageLength = 0x40 块
0x2D  80              Indicator，bit7 = 链尾
```
- PCIR 内相对偏移 `0x04`/`0x06`/`0x10`/`0x15` 依次是 VendorID、DeviceID、ImageLength、Indicator，加 0x18 得绝对偏移。
- 整段 image 字节累加的低 8 位应为 0，这是唯一的强制校验项。
- 读回基址前先与 `0xFFFFF800` 相与：bit0 是使能位，不属于地址；按位当地址用会读飞到别的映射。
- ROM 被禁用时 BAR 读回 0，但映像仍在设备上，重新置 bit0 就能读到同一段内容。

### 2. image 链：ImageLength、Indicator 与 CodeType

- 一张 ROM 可容纳多张 image，链式排布：下一张起点 = 当前起点 + ImageLength × 512。
- 遍历终止靠 Indicator 的 bit7；置 1 表示这是链上最后一张。
- 置位过早会截断链：后面的合法 image 永远不会被枚举，这是最省事的"屏蔽"手法。
- ImageLength 是 2 字节块数，为 0 或超过容器剩余长度时，解析行为与固件实现相关。
- 有的固件用 `ImageLength` 步进，有的按 `StructureLength` 跳过头部再按 512 对齐，两套尺度不一致时会错位。
- StructureLength 描述 PCIR 结构自身长度，常见 0x18 与 0x1C 两种，解析器按它定位数据区。
- VendorID 与 DeviceID 在 `0x1C`/`0x1E`，固件据此判断这张 image 是否属于当前设备。
- DeviceListOffset 指向附加设备列表，每项 4 字节（2 字节 VendorID + 2 字节 DeviceID），`0xFFFF` 结尾。
- CodeType 决定执行者：`0x00` 为 x86/PC-AT 实模式，`0x01` Open Firmware，`0x02` PA-RISC，`0x03` EFI。
- 同一链上放一张 legacy、一张 EFI 是常规做法，两种固件各取所需。
- 每张 image 有独立校验和，坏一张通常只跳过这一张，链继续向下走。
- 最后一张的 ImageLength 必须正好覆盖到容器尾，否则尾部字节被当成填充。
- 0x02 的块数字段只约束第一张 image，后续按 ImageLength 步进，两者不一致时以哪个为准由固件决定。
- 把设备列表写成通配是变体手法：让 image 在任意设备上都匹配，绕开型号绑定。
- 链结构完全从 ROM 内容推出来，固件不核对链总长是否等于 BAR 尺寸，多出的字节被忽略。
- 链上每一环都是潜在落点，改任意一张都不必动头部签名。
- dump 时按 BAR 尺寸一次读满，比按 image 分段读可靠，链的边界只有连续字节流才能验证。

### 3. UEFI：EFI_PCI_IO 与 LoadImage 路径

- 上电后 PCI Bus 驱动枚举总线，为设备分配 ROM BAR 并在内存空间映射。
- 它通过 `EFI_PCI_IO_PROTOCOL` 的 `RomImage`（缓冲区指针）与 `RomSize` 拿到整段 ROM。
- 对 CodeType=`0x03` 的 image，驱动把 `RomImage`/`RomSize` 作为 `LoadImage` 的源缓冲传入。
- `LoadImage` 检查 PE32+ 头与 Subsystem：11 为 BOOT_SERVICE_DRIVER，12 为 RUNTIME_DRIVER，其它值拒绝。
- 成功后 `StartImage` 调用入口，驱动在 DXE 阶段获得执行：可注册协议、挂事件、改 Boot 变量。
- 这条路径不经过固件卷解析，只验固件卷的完整性策略覆盖不到它。
- 缓冲区是内存中的一段映像，PE 解析器全程处理攻击者可控字段（节表、重定位、入口偏移）。
- OVMF 下可用 `-device ...,romfile=payload.rom` 直接喂一张 EFI 镜像，复现最快。
- 驱动是否被真正 dispatch，取决于依赖表达式能否满足，缺依赖时镜像加载成功但停在 pending。
- 同一设备的 ROM 里若同时有 legacy 与 EFI 两张，UEFI 固件只会取 CodeType=`0x03` 的那张。
```c
Status = gBS->LoadImage(FALSE, ImageHandle, DevicePath,
                        RomImage, RomSize, &ChildHandle);
if (!EFI_ERROR(Status)) {
    gBS->StartImage(ChildHandle, NULL, NULL);
}
```

### 4. legacy BIOS：扫描、shadow 与 PAM

- 传统扫描窗是物理 `0xC0000–0xEFFFF`（C000:0000 起），多数实现只扫到 `0xE0000`。
- 扫描步长 2 KiB，只在块首看 `55 AA`，块中间的签名不算数。
- 命中后按 0x02 的块数算出映像长度，整段拷进 RAM，这一步叫 shadow。
- shadow 必须在执行前完成：ROM 读带宽远低于 RAM，直接在 ROM 上跑实模式代码慢到不可用。
- 拷贝目标通常就是源地址本身，把 ROM 空间重映射成可写 RAM，于是"源地址 = 执行地址"。
- 初始化调用是 far call，`AX` 传位置：`AH`=总线号，`AL`=设备号<<3 | 功能号，全在实模式寄存器里。
- 返回后 BIOS 继续扫下一块；失败的 ROM 直接 `retf`，不留痕迹。
- PnP 头以 `$PnP` 签名标记，带 BCV（Boot Connection Vector）与 BEV（Boot Entry Vector）两个可选入口。
- BCV 在引导阶段被回调，典型用途是挂 INT 13h 接管磁盘；BEV 面向整机引导入口。
- 这就是持久化面：初始化期挂钩中断，之后每次磁盘或显示调用都会进 payload。
- `F000` 段（物理 `0xF0000–0xFFFFF`）是 BIOS 自身，扫描与派发代码都在那里。
- option ROM 落在 F000 下方的 C/D/E 段，物理上紧邻 BIOS，共享同一套地址空间属性控制。
- 影子区读写属性由芯片组 PAM 寄存器控制，常见位置是 `0:0.0` 的 `0x59–0x5F`。
- 每个 PAM 字节管两段 16 KiB，低半字节管低段、高半字节管高段，RE/WE 位分别控制可读与可写。
- PAM 把某段设成只读后，运行期改不了 shadow，只能在 shadow 前改源，或先解除写保护。
- 上电顺序决定可见性：ROM 必须在扫描前就位，晚于扫描只能靠热插或固件重扫。
- 开源固件会把扫描顺序写进调试日志，对照日志能确认你的 ROM 是第几个被处理、有没有被跳过。

### 5. 校验缺口与签名强制

- 强制校验只有一条：整张 image 字节累加的低 8 位为 0。
- 第二道是 VendorID/DeviceID 与当前设备匹配，但字段就写在 ROM 里，抄目标设备的值即通过。
- 固件不验来源、不验签名、不比对已知哈希，这是 legacy 路径的常态。
- UEFI 路径上 `LoadImage` 会走安全架构协议，Secure Boot 开启时由镜像验证库决定放行与否。
- OPROM 的验签策略由平台配置项控制（如 `PcdOptionRomImageVerificationPolicy` 一类），默认值偏兼容。
- 是否真正启用取决于厂商配置，整机与 DIY 主板差异很大，必须以实测为准。
- 实测判据：塞一张未签名但 PE 头合法的 EFI 驱动，能 `StartImage` 就说明策略放行。
- 校验和被改坏的典型表现是整张 image 被跳过，日志里只有长度不匹配一行，容易误判成"没扫到"。
- 有的固件只校验第一张 image，后续 image 直接信任，改后续那张能躲过校验。
- 有的固件校验失败仍把 image 映射进地址空间却不执行，这段可读可写的映射本身也是信息面。
- 测量启动（TPM）是否覆盖 OPROM 因平台而异，未覆盖时可作为绕过完整性度量的入口。
- 签名强制通常只覆盖固件卷里的 DXE 驱动，不覆盖从缓冲加载的 OPROM，这是两条不同的信任链。
- db/dbx 的更新不会追溯已经写进设备的 ROM，换 ROM 比动证书容易得多。
- 自签名证书入 db 需要平台开放用户模式更新，绝大多数消费级主板不提供这个入口。
- 校验和属于完整性而非真实性，能挡住传输损坏，挡不住刻意构造。
- 判断固件是否验签，最快的办法是同一张 ROM 带签名与不带签名各跑一次，比对日志差异。
- 哈希白名单式校验在消费级固件里几乎见不到，别预设它一定会拦住你。

### 6. QEMU 的注入面与实验搭建

- `-device <dev>,romfile=payload.rom` 覆盖默认 ROM；`romfile=`（空值）表示移除。
- `rombar=1` 是默认值，`rombar=0` 让 BAR 读回 0，客户机侧看不到 ROM。
- `-option-rom payload.rom` 走 ISA 路径，映像被放进 `0xC0000` 附近的传统窗口。
- `vfio-pci` 直通设备同样支持 `romfile=`，这是覆盖真实显卡 ROM 的标准做法。
- QEMU 把 romfile 补齐到 2 的幂再挂 BAR，文件尾的填充字节也会被客户机读到。
- 客户机侧 OVMF 读 BAR、映射、`LoadImage`；SeaBIOS 读 BAR、shadow 到 C 段、far call，两条路都能复现。
- ROM blob 随设备状态参与迁移，改 romfile 需要重启进程而不是热迁移。
```
qemu-system-x86_64 -m 2G \
  -drive file=disk.img,format=raw \
  -device virtio-net-pci,romfile=payload.rom,rombar=1 \
  -debugcon file:debug.log -global isa-debugcon.iobase=0x402 \
  -S -s
```
- 调试面：`-d in_asm` 与 debugcon 日志能证明执行发生在初始化期，而不是后来被重新调起。
- 默认 ROM 在 QEMU 内置镜像目录里，先跑一遍不带的版本，才能分清哪些行为来自自定义 ROM。
- `-trace "pci*"` 能看到 BAR 分配与 ROM 映射的时序，判断"到底有没有挂上去"比读日志快。

## 攻击链与解题流程

以下五步以"目标已具备可注入的 ROM 入口"为前提；若第一步就不成立，整条链改走别的面。
每一步的失败分支都指向"换路径"而不是"调参数"，因为固件行为可观测性差，硬调参数很难收敛。

### Step 1：定位并确认 Expansion ROM

**目的**：确认设备实现了 ROM BAR、当前是否使能、对齐尺寸多大。
**命令**：`lspci -s 00:03.0 -vvv` 看 Expansion ROM 行；`setpci -s 00:03.0 30.l=FFFFFFFF` 后回读 `setpci -s 00:03.0 30.l`，反推尺寸。
**失败分支**：读回全 0 或全 F 说明设备不实现 ROM BAR，改用 `-option-rom` 的 ISA 窗口，或换一个有 ROM 的设备。

### Step 2：dump 原始 ROM 并解析链

**目的**：拿到字节流，确认 `55 AA`、`PCIR`、每张 image 的边界与 CodeType。
**命令**：`echo 1 > /sys/bus/pci/devices/0000:00:03.0/rom` 后 `dd if=/sys/bus/pci/devices/0000:00:03.0/rom of=dev.rom bs=4096 count=4`，再 `xxd -l 0x40 dev.rom` 对头部。
**失败分支**：sysfs 没有 rom 节点时，用 `setpci` 读回基址后直接读映射窗口，或在 QEMU monitor 里 `xp /64xb 0xfe000000` 取同样内容。

### Step 3：按 CodeType 构造镜像

**目的**：做出一张能被目标固件认下的 image：字段自洽、校验和为零、入口正确。
**命令**：legacy 用 `nasm -f bin` 汇编 16 位 stub；EFI 用 `clang -target x86_64-unknown-windows-gnu -subsystem:efi_boot_service_driver` 链接；最后用脚本重算头部与累加和。
**失败分支**：固件不执行多半是 0x02 的块数与 ImageLength 跟实际长度不符，或签名没落在 2 KiB 边界，逐项回读头部即可定位。

### Step 4：注入到初始化路径

**目的**：让固件在 ROM 扫描或 LoadImage 阶段读到并执行这张镜像。
**命令**：`qemu-system-x86_64 ... -device virtio-net-pci,romfile=payload.rom,rombar=1`；真机走 SPI 刷写或 `vfio-pci` 的 romfile 覆盖。
**失败分支**：日志里完全没有 ROM 相关行，先查 rombar 是否被置 0、romfile 是否被默认 ROM 顶掉、设备是否真的枚举到。

### Step 5：确认执行并固化

**目的**：证明代码在初始化期跑过，并把它变成可重复触发的钩子。
**命令**：`gdb -ex 'target remote :1234' -ex 'hb *0xC0000'` 断 shadow 入口；UEFI 侧在 `LoadImage`/`StartImage` 下断；debugcon 日志里 grep 驱动名。
**失败分支**：断点没命中说明 shadow 地址被改或镜像被跳过，改用监视点扫 `0xC0000–0xE0000` 找 `55 AA` 出现的位置。

## 常见变体与绕过

按触发点归类：前四条卡在"ROM 被看见"，后四条卡在"ROM 被执行"。

1. ROM BAR 被固件隐藏：0x30 读回 0，设备看似无 ROM。对策是改用 ISA 窗口注入，或先写全 1 再置使能位重试。
2. CodeType 与目标路径不匹配：只做了 EFI 镜像而目标跑 legacy。对策是在同一 ROM 里排两张 image，链上先 legacy 后 EFI。
3. 链被截断：把 Indicator 的 bit7 提前置位，让后续合法 image 不被枚举。对策是对比链长与设备数量，判断是否少了镜像。
4. 设备匹配失败：VendorID/DeviceID 与目标不符。对策是从目标 dump 的 PCIR 抄字段，或用通配设备列表。
5. 校验和不过：整张 image 被跳过且日志只有一行。对策是末尾补 `0x100 - sum`，改完重算，别只改单字节。
6. shadow 后有写保护：PAM 把 C 段设成只读，运行期补丁失败。对策是在初始化入口里先改 PAM，或在 shadow 之前改源。
7. 平台开启验签：未签名 EFI 镜像被拒。对策是换一张已受信任的 ROM 作载体，或转去 DMA、管理引擎等别的面。
8. 尺寸被补齐：QEMU 把 3 KiB 补到 4 KiB，尾部内容被客户机读走。对策是按 2 的幂对齐构造，别在尾部放敏感常量。

## 工具与脚本模板

先用系统自带命令定位，再上专用工具；每条都只验证一个前提，串起来就是完整判据。

    - lspci -vvv -xxx：读 0x30 与 Expansion ROM 行，确认 BAR 与使能位。
    - setpci：改写配置空间，写全 1 测尺寸，切换 ROM 使能位。
    - sysfs rom 节点：`echo 1` 之后直接 dd 出整段 ROM，无需自己算地址。
    - rom-parser：逐张打印 PCIR 链，输出 CodeType、ImageLength、Indicator。
    - UEFITool：拆固件卷，确认目标驱动来自 FV 还是 OPROM。
    - CHIPSEC：`chipsec_util pci dump` 看配置空间，`spi dump` 取固件镜像。
    - flashrom 与 ifdtool：真机 dump SPI 并解析布局，定位 ROM 空洞与引导块。
    - pev 与 llvm-objdump：解析 PE32+ 的 EFI 镜像头、节表与入口地址。
    - rizin：反汇编 16 位 legacy 入口与 EFI 入口，交叉看两条路径。
    - python struct：自带二十行的 PCIR 解析脚本，比第三方工具更可控。
    - QEMU 加 gdb：`-S -s` 起客户机，按物理地址下断点看 shadow 时机。
    - SeaBIOS debugcon：`-debugcon file:...` 收 BIOS 日志，看 ROM 扫描顺序与失败原因。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 0x30 读回 0 | 设备未实现 ROM BAR 或 rombar=0 | 换设备，或改用 ISA 窗口注入 |
| 签名在但固件不认 | 55 AA 未落在 2 KiB 边界 | 头部补 padding，重排入口偏移 |
| 整张 image 被跳过 | 校验和不为 0 | 末尾补 `0x100 - sum`，改后重算 |
| 链只枚举到第一张 | Indicator bit7 提前置位 | 清 bit7，或重排 image 顺序 |
| EFI 镜像 LoadImage 失败 | Subsystem 不是 11/12 | 重新链接并指定 efi_boot_service_driver |
| legacy 入口跑飞 | 从 0x03 直接反汇编，漏了跳转 | 跟随 E9/EB 到真实入口再分析 |

验证要点：

- 改完重新 dump，用脚本核对每张 image 的校验和、ImageLength 与实际长度三者自洽。
- QEMU 里同时开 `-d in_asm` 与 debugcon，确认执行发生在初始化期而不是被后续阶段调起。
- 真机实验前先备份 SPI，确认有外部编程器或双 BIOS 可回滚，再动写入。
- 把"固件读到了 ROM"和"固件执行了 ROM"分开验证，别拿映射成功当执行成功。
- 换一张干净 ROM 做对照，确认现象差异确实来自你的改动而不是缓存或默认镜像。

## 进阶方向

按"信任边界 → 绕过手段 → 持久化 → 检测"的顺序推进，比从工具反推问题更省时间。

- 固件卷与 OPROM 的信任边界：哪些镜像走 FV 验签、哪些走缓冲加载，差在哪一步。
- 安全启动下的策略面：配置项、db/dbx 与镜像验证库三者如何交互。
- IOMMU 关闭时的 DMA 路径：能否绕过 ROM BAR 的只读属性直接改写缓冲。
- 芯片组 PAM 与 BIOS 写保护寄存器的完整清单，以及从 SMM 之外改写的可行性。
- 虚拟化层：ROM blob 的加载顺序、romfile 缓存、迁移时的状态处理。
- 持久化对比：OPROM 钩子、SPI 引导块、UEFI 变量注入三条路的存活期与检测难度。
- 检测侧：从启动日志、PCR 度量值、固件哈希三处发现被替换的 OPROM。
- 与 BMC/管理引擎的交叉面：设备固件里的 OPROM 是否参与主机初始化。

## 参考来源

- PCI Firmware Specification（PCI-SIG 规范，扩展 ROM 与 PCIR 结构的权威定义）
- UEFI Specification（UEFI Forum，EFI_PCI_IO_PROTOCOL 与 LoadImage 语义）
- Plug and Play BIOS Specification（PnP 扩展头、BCV 与 BEV 的定义出处）
- SeaBIOS 源码（optionroms 与 pciroms 相关模块，legacy 扫描与 shadow 的实现）
- EDK2 MdeModulePkg（PciBusDxe 与镜像验证相关库，UEFI 侧的加载实现）
- QEMU 源码（hw/pci 下的 option ROM 加载与 romfile 处理逻辑）
