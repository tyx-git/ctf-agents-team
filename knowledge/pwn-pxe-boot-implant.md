---
title: "CTF Pwn - PXE 与网络引导：DHCP/TFTP 链上的固件入口"
categories: ["pwn"]
topics:
  - "DHCP/PXE 选项（66/67/43）与 boot server 发现"
  - "TFTP 传输的 block 编号与窗口大小（RFC 1350/2347）"
  - "UEFI HTTP Boot 与 grub 的链式加载"
  - "initrd/kernel 命令行的注入面"
  - "PXE 引导期的信任缺口与持久化"
signals:
  - "网络抓包出现 DHCP Discover 且 option 60 为 PXEClient"
  - "TFTP 目录里存在 grubx64.efi 或 pxelinux.0"
  - "启动日志出现 'Start PXE over IPv4' 或卡在 DHCP..."
  - "DHCP 重传间隔为 4/8/16/32 秒，TFTP 首包 DATA 块号为 1、默认 512 字节"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - PXE 与网络引导：DHCP/TFTP 链上的固件入口

> **适用版本**：PXE 2.1、UEFI 2.5 及以上（HTTP Boot）、RFC 1350/2132/2347/2348/2349/4578/7440、syslinux 6.x、GRUB 2.06、iPXE 1.21、dnsmasq 2.90
> **最后更新**：2026-12-10
> **覆盖**：DHCP/PXE 选项与 boot server 发现、TFTP 块协议与选项协商、UEFI HTTP Boot 与 grub/iPXE 链式加载、命令行与 initrd 注入面、信任缺口与持久化
> **参考**：PXE Specification 2.1、DHCP 与 TFTP 系列 RFC、UEFI Specification、syslinux 与 GRUB 手册、iPXE 文档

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

**信号：option 60 为 PXEClient。**
DISCOVER 里带 `PXEClient:Arch:00007:UNDI:003001` 就说明客户端在找网络引导；Arch 段直接决定该投 pxelinux.0 还是 grubx64.efi。

**信号：option 93 的架构码。**
0 是 x86 BIOS、6 是 32 位 UEFI、7 是 x64 UEFI、0x0B 是 ARM64；投错架构的表现通常是客户端拿到了文件却停在 "Booting from file"。

**信号：TFTP 目录里有 NBP。**
`pxelinux.0` 与 `grubx64.efi` 并存说明两条链都在用；接着看 `pxelinux.cfg/` 与 `grub.cfg` 指向哪个内核，那才是真正的落点。

**判读：卡在 "Start PXE over IPv4"。**
先分清是拿不到租约还是拉不到文件：67/68 无来回是前者，69 只有 RRQ 没有 DATA 是后者。

**信号：第二台 DHCP 或 4011 端口有流量。**
proxyDHCP 只补引导参数、`yiaddr` 为 0；4011 上的 DHCP REQUEST 就是 boot server 发现，抢答点在这里。

**判读：Secure Boot 开着但配置没签名。**
固件只验 NBP 本身，配置、命令行、独立 initrd 都不在验签范围，这条缝比找 NBP 的解析漏洞省事得多。

## 核心知识点

### 1. DHCP/PXE 选项与 boot server 发现

- DHCP 报文固定头 236 字节：`siaddr` 在 0x14、`sname` 在 0x2C、`file` 在 0x6C，随后 4 字节 magic cookie `63 82 53 63`，从 0xF0 起是选项。
- `siaddr` 与 option 66（TFTP server name）等价，`file` 与 option 67（bootfile name）等价；老服务器只填固定头，新服务器两处都写。
- option 60 是厂商类标识，PXE 客户端发 `PXEClient`，后面常跟 `:Arch:00007:UNDI:003001` 细分串，服务端按整串匹配分流。
- option 93 是 16 位架构码列表：0x00 x86 BIOS、0x06 x86 UEFI、0x07 x64 UEFI、0x0B ARM64 UEFI、0x10 x64 HTTP Boot。
- option 94 描述 UNDI 类型与版本，option 97 是 16 字节机器 GUID；RFC 4578 要求两者随包发送，可用来稳定认定同一台机器。
- option 43 是厂商封装：子选项 6/7 控制发现方式，8 给 boot server 列表（类型 + IP），9/10 是引导菜单与提示。
```
0x00 op(1) 0x04 xid(4) 0x14 siaddr(4) 0x1C giaddr(4)
0x2C sname(64) 0x6C file(128) 0xEC cookie(4) 0xF0 options
option 60  PXEClient:Arch:00007:UNDI:003001
option 43  06 01 07（禁用多播/广播发现）| 08 给 boot server 列表
option 66  <tftp-server>        option 67  <nbp-filename>
option 93  00 07                option 97  00 00 + 16 字节 GUID
```
- 发现流程是 DISCOVER → OFFER → REQUEST → ACK；proxyDHCP 的 OFFER 里 `yiaddr` 为 0，只补引导参数，不参与地址分配。
- 拿到地址后还要向 boot server 再发一轮 DHCP REQUEST：广播走 67，单播与多播走 4011。
- EDK2 判定 BOOTP offer 的条件是缺 option 53 但带 option 67；只填 `file` 字段的服务器也能被接住。
- 谁先答谁赢：同一广播域里第二台 DHCP 不必伪造地址池，只答引导参数就能换掉整条链。

### 2. TFTP 的 block、选项协商与重传

- 请求发到 UDP 69，之后服务端从自己挑的临时端口（TID）回包；客户端后续 ACK 必须发往该端口，发回 69 会收到 ERROR 5（unknown TID）。
- 操作码固定 6 个：RRQ 1、WRQ 2、DATA 3、ACK 4、ERROR 5、OACK 6；DATA 与 ACK 都带 2 字节块号。
- 块号从 1 开始、16 位回绕；最后一块小于 blksize 即结束，正好整数倍时要补 0 字节 DATA；WRQ 的第一块由客户端发，服务端先回 ACK 0。
- 默认 blksize 512；RFC 2348 允许 8–65464 且必须为 8 的倍数，1468 是常见的以太网安全值（1500 减 IP/UDP 头与余量）。
- 选项在 RRQ 里以 `blksize\0 1468\0 tsize\0 0\0` 形式追加，服务端用 OACK 逐项确认；回 ERROR 8 表示拒绝协商。
- RFC 2349 的 `tsize` 让客户端先拿到文件长度，`timeout` 定重传秒数；窗口大小是后来 RFC 7440 的 `windowsize`，取值 1–65535，常被笼统归进 2347 的协商框架。
- 无窗口时是停等协议，一块一个 RTT；窗口开到 4–16 才能把高延迟链路的吞吐拉起来。
- 重传只靠超时，没有序号窗口；ACK 丢失会让服务端重发同一块，客户端重复 ACK 会诱发 Sorcerer's Apprentice 式的风暴。
- `netascii` 会做换行转换，二进制镜像必须用 `octet`，否则 PE 头与 ELF 头会被改坏。
```
C -> S:69   RRQ "grubx64.efi" octet blksize=1468 tsize=0
S -> C:tid  OACK blksize=1468 tsize=1048576
C -> S:tid  ACK 0
S -> C:tid  DATA 1（1468 字节）
C -> S:tid  ACK 1
S -> C:tid  DATA 700（412 字节，小于 1468，结束）
```

### 3. UEFI HTTP Boot 与 grub 的链式加载

- HTTP Boot 把"下载文件名"换成 URL：客户端 option 60 发 `HTTPClient`，option 93 用 0x10（x64）、0x0F（x86）、0x12/0x13（ARM32/ARM64）。
- 服务端在 option 67 里回完整 URL，固件用 UEFI TCP/TLS 栈取回后按 PE 镜像 `LoadImage`；设备路径形如 `MAC(...)/IPv4(...)/Uri(...)`。
- 部分 EDK2 构建默认只放行 https，明文 http 要编译期开关；https 的信任锚来自平台预置 CA，空的证书库会让自签服务端一律失败。
- grub 侧：`grub-mknetdir` 生成网络目录，`grub-mkimage -O x86_64-efi --prefix='(tftp)/grub'` 把 `tftp`、`efinet`、`normal` 编进 core，NBP 才能自己拉配置。
- Secure Boot 下由 shim 先验签再转 grub；发行版通常另带一份签过名的网启专用 grub，直接拿普通 grubx64.efi 会被拒。
- `grub.cfg` 里 `set root=(tftp)` 之后，`linux /vmlinuz` 与 `initrd /initrd.img` 都相对该设备解析，路径写错的表现是 file not found 而不是签名错误。
- `chainloader /ipxe.efi` 走固件 `LoadImage`，被加载的 EFI 应用同样要过 Secure Boot；`configfile` 只换配置，不换执行体。
- iPXE 的 `chain` 拉的是脚本，脚本里的 `kernel`/`initrd`/`boot` 决定后续；这一层没有签名检查，脚本来源就是执行面。
- iPXE 起来后会再发一次 DHCP，服务器此时把 option 67（或 175）换成脚本 URI，option 77 的 user-class 可用来区分两次请求。
- 纯 UEFI 环境里 `pxelinux.0` 跑不了：它是 16 位实模式 NBP，只能给 BIOS 或 CSM 用，两种架构不要共用一份配置。
```
# grub.cfg 放在 (tftp)/grub/ 下，由 NBP 按 prefix 自动加载
set root=(tftp)
linux  /vmlinuz console=ttyS0 rd.break
initrd /initrd.img
boot
```
- 每一跳都是可控点：DHCP 指谁、NBP 拉什么配置、配置指向哪个内核；三者有一环在手就够，不必攻破 NBP 本身。

### 4. initrd/kernel 命令行的注入面

- 传统 PXE 里 `APPEND` 行的 `initrd=` 是引导器自己消费的指令，用来额外拉一个 initrd，其余参数原样进内核命令行。
- 命令行是内核与 initramfs 的公共输入：`init=`/`rdinit=` 换 1 号进程，`root=`/`nfsroot=` 决定根文件系统。
- dracut 认 `rd.break`（在指定阶段停下）、`rd.shell`、`rd.debug`、`rd.neednet=1`；Debian 的 initramfs-tools 用 `break=premount|mount`。
- systemd 系的 initramfs 可开 `systemd.debug_shell=1` 直接掉进 shell，`rd.systemd.break` 同理。
- 拿到 root 之后，`nokaslr`、`iomem=relaxed`、`module.sig_enforce=0`、`ima_appraise=off`、`selinux=0` 用来拆掉内核侧限制。
- Secure Boot 开着时 `lockdown=integrity` 会顶掉一部分参数：未签名模块仍被拒，`/dev/mem` 与 kexec 受限。
- initramfs 是 cpio `newc`（magic `070701`）再套 gzip/xz/zstd；解开重打就能改 `/init`、塞模块、留后门。
- 重打要保留属主与设备节点，`cpio -o -H newc --owner root:root` 缺了它 `/init` 可能不可执行。
- 内核不验 initrd：签名只覆盖 PE 引导器，内核与 initrd 的哈希只进 measured boot 的 PCR，供事后比对而不拦截。
- 统一内核镜像（UKI）把 `.cmdline`、`.initrd`、`.linux` 打进一个 PE，Secure Boot 才真正覆盖到命令行与 initrd。
- 攻击面排序：能改命令行 > 能换 initrd > 能换内核，前者成本最低且留下的日志最少。
- 命令行长度有上限（传统 2 KiB 量级，EFI stub 下更宽），塞长脚本要分片或写进 initramfs。
```
# pxelinux 的 APPEND 行：initrd= 被引导器消费，其余进 /proc/cmdline
APPEND initrd=initrd.img console=ttyS0 ip=dhcp root=/dev/nfs rd.break
# 重打 initramfs：保留属主与设备节点，否则 /init 可能不可执行
(cd initrd-root && find . -print0 | cpio --null -o -H newc --owner root:root | gzip -9) > initrd.new
```

### 5. PXE 引导期的信任缺口与持久化

- DHCP 无认证：任何能应答 67 或 4011 的主机都能改引导参数，地址池有没有被污染并不重要。
- TFTP 无认证无完整性：UDP 明文、无会话、无签名，读哪个文件完全由 RRQ 里的名字决定。
- Secure Boot 的验证对象是 PE 镜像：shim/grub/NBP 被验，配置、菜单、命令行、独立 initrd 都不被验。
- 因此"已签名 grub + 未签名配置"是最常见的缺口：改配置就能让签过名的引导器加载任意内核。
- iPXE 默认放行未签名镜像，`imgverify`/`imgtrust` 要显式编进脚本；脚本自身不签名时，校验链仍然断在第一步。
- 持久化第一条是固件变量：把网络设备项写进 `BootOrder` 或 `BootNext`，重装系统不会清 NVRAM。
- 持久化第二条是网卡 option ROM：把 iPXE 刷进 NIC flash，开机即执行，换盘、格盘、重装都不影响。
- 持久化第三条是 ESP 里的 chainloader：本地引导器再去拉网络载荷，但未签名的那一跳会被 Secure Boot 拦。
- 持久化第四条是带外通道：BMC/Redfish 的 boot override 可强制下一次 PXE，且常常不写进主机 BootOrder。
- 检测面：DHCP snooping 与授权服务器白名单、4011 的异常应答、TFTP 访问日志、BootOrder 变更审计。
- 度量面：PCR 4 记录引导管理器与加载的镜像，GRUB 的 tpm 模块另把命令行与加载文件记进 PCR 8/9，靠事件日志比对。
- 清理时按"变量 → ROM → ESP → 带外"逐层查，只删 BootOrder 往往留下 ROM 或 BMC 侧的口子。
```
变量层  BootOrder / BootNext / Boot####   重装系统不失效
ROM 层  网卡 option ROM                     换盘、格盘不失效
ESP 层  chainloader 拉网络载荷              受 Secure Boot 约束
带外层  BMC boot override                   下一次启动生效，主机侧不可见
```

### 6. 最小复现环境与观测点

- 单机最快的是 QEMU 用户态网络：slirp 自带 DHCP 与只读 TFTP，`-netdev user,tftp=/srv/tftp,bootfile=grubx64.efi` 就能跑通整条链。
- 要复现抢答与 proxyDHCP，换成 socket 网络加独立 dnsmasq，把 DHCP 与 TFTP 拆开观察。
- OVMF 用一对 pflash 盘：只读 CODE 加可写 VARS，才能反复改 BootOrder 做持久化实验。
- 串口是最可靠的观测点：`-nographic` 配 `console=ttyS0`，固件与内核的输出落在同一条流里。
- 抓包口放在客户端一侧，过滤 `udp port 67 or 68 or 69 or 4011`，一次把四段握手收全。
- TFTP 侧开 `--log-dhcp` 与 tftp-hpa 的 `-v`，能看到客户端请求的文件名，据此判断它走到了配置的哪一级。
- 判断"配置到底是谁给的"：在 OFFER 里把 `siaddr` 指向不同主机，看客户端跟谁走。
- 复现 Secure Boot 差异时先关 SB 跑通链路，再开 SB 看 NBP 是否被拒，两次日志一对比就能定位信任断点。
- 时间基准要对齐：DHCP 重传是 4/8/16/32 秒，抓包窗口短于 60 秒容易误判成"没有响应"。
- 关掉 IPv6 或显式只测 IPv4，避免 RA 把客户端带到另一条链上，白抓一轮包。
- 虚拟机里验证过再上真机：真机改 NVRAM 与刷 ROM 的代价不对称，回滚方案要先准备好。
```
qemu-system-x86_64 -m 2G -nographic \
  -drive if=pflash,format=raw,file=OVMF_CODE.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.fd \
  -netdev user,id=n0,tftp=/srv/tftp,bootfile=grubx64.efi \
  -device virtio-net-pci,netdev=n0
```

## 攻击链与解题流程

以下五步假定攻击者与目标在同一广播域，或至少能改写 DHCP/TFTP 的一侧应答；不具备这个前提时，整条链退化成只读分析。
顺序按"确认谁在答 → 抢答 → 投载荷 → 拿执行 → 固化"排，每一步失败都优先换面，而不是继续调参数。

### Step 1：抓包确认 PXE 链与可控点

**目的**：确认客户端架构、boot server 地址、NBP 文件名，以及自己能否在链上插话。
**命令**：`tcpdump -ni eth0 -s0 -w pxe.pcap 'udp port 67 or udp port 68 or udp port 69 or udp port 4011'`，再 `tshark -r pxe.pcap -V -Y 'dhcp'` 展开 option 60/66/67/93/97。
**失败分支**：只看到 DISCOVER 没有 OFFER，说明服务器不在本段或被 DHCP snooping 丢弃；改到镜像口抓，或对 TFTP 服务器手测 `tftp> get`。

### Step 2：用 proxyDHCP 抢引导参数

**目的**：只接管引导参数、不碰地址池，避免和真服务器抢租约把目标弄断网。
**命令**：`dnsmasq --no-daemon --port=0 --interface=eth1 --dhcp-range=192.168.56.0,proxy --dhcp-boot=grubx64.efi --enable-tftp --tftp-root=/srv/tftp --log-dhcp`。
**失败分支**：目标已缓存租约且不再广播，改 spoof boot server 的 4011 应答，或 ARP 顶掉 TFTP 服务器地址。

### Step 3：投递 NBP 与二级配置

**目的**：让目标引导器加载我们指定的内核与 initrd，或 chain 到自己的 iPXE 脚本。
**命令**：`grub-mkimage -O x86_64-efi -o /srv/tftp/grubx64.efi --prefix='(tftp)/grub' normal tftp efinet linux`，再在 `/srv/tftp/grub/grub.cfg` 写 `linux`/`initrd` 行。
**失败分支**：Secure Boot 拒签就换成签名 grub 只改配置；TFTP 卡在首块就降 blksize 或查 69 端口过滤。

### Step 4：在命令行或 initramfs 上落地执行

**目的**：拿到目标机 root 执行，或让 initramfs 在挂根之前跑我们的脚本。
**命令**：命令行加 `rd.break` 或 `init=/bin/sh`；要持久就 `unmkinitramfs initrd.img out` 解包，改 `out/init` 后用 `cpio -H newc` 重打。
**失败分支**：`VFS: Unable to mount root` 说明 root= 或 nfsroot= 不对；`rd.break` 无效说明不是 dracut，换 `break=premount`；被 SELinux 拦就加 `selinux=0`。

### Step 5：确认执行并固化入口

**目的**：证明代码在目标上跑过，并把网络入口留成可重复触发的路径。
**命令**：`console=ttyS0` 收输出；`efibootmgr -v` 找到 PXE 项后 `efibootmgr -o 0003,0000` 把它排到首位，或把 iPXE 刷进网卡 ROM。
**失败分支**：BootOrder 被固件重置或被管理面覆盖，改用 `BootNext` 或 BMC 的 `chassis bootdev pxe`；NVRAM 只读就把 chainloader 放进 ESP。

## 常见变体与绕过

1. 双应答：真 DHCP 与 proxyDHCP 的 OFFER 同时到达。→ 只答引导参数不碰地址池，抓包看 `yiaddr` 是否为 0。
2. 大镜像走 MTFTP：单播 TFTP 太慢，服务器改用多播。→ 从 4011 拿到 MTFTP 参数后跟多播组走，或禁多播逼回单播。
3. 纯 HTTP Boot：option 60 是 `HTTPClient`、option 93 是 0x10，链上没有 TFTP。→ 改 option 67 的 URL 或劫持 DNS，别再盯 69 端口。
4. iPXE 二次 DHCP：第一跳是厂商 PXE，第二跳带 option 175 要脚本。→ 在 option 175 里回自己的脚本 URI，脚本内容就是执行面。
5. 只给一次机会：`BootNext` 指向网络，第二次启动就回本地盘。→ 改 BootOrder 或让 BMC 每次强制，别指望下一次。
6. BOOTP-only 服务器：没有 option 53，只填 `siaddr` 与 `file`。→ 按 BOOTP 构造应答，EDK2 会当 BOOTP offer 接住。
7. Secure Boot 已开且只有签名 NBP：能下不能改。→ 改未签名的配置、菜单或命令行，或利用独立 initrd 不在验签范围这一点。
8. 网卡只有 IPv4 option ROM 而固件只跑 UEFI：两套栈看到的选项不同。→ 按 option 93 分流投不同 NBP，别用同一份配置。

## 工具与脚本模板

先用系统自带命令确认链路，再上专用工具；每条只验证一个前提，串起来就是完整判据。

    - tcpdump 与 tshark：抓 67/68/69/4011，展开 DHCP 选项与 TFTP 块号，最省事的全局视图。
    - dnsmasq：一体化 DHCP + TFTP + proxyDHCP，`--log-dhcp` 直接打出选项交互。
    - tftp-hpa 与 atftp：手工 RRQ 测 blksize、tsize，验证服务端是否真的按 OACK 回包。
    - syslinux/pxelinux：经典 BIOS NBP，`pxelinux.cfg/` 的命名规则是最常见的踩坑点。
    - grub-mknetdir 与 grub-mkimage：生成带 `(tftp)` 前缀的 EFI NBP 与最小模块集。
    - iPXE 源码：`make bin/undionly.kpxe`、`make bin-x86_64-efi/ipxe.efi`，用 `EMBED=` 把脚本编进镜像。
    - unmkinitramfs 与 lsinitramfs：拆解发行版 initrd，确认它用的是 dracut 还是 initramfs-tools。
    - cpio 与 gzip/xz/zstd：重打 initramfs，注意保留属主与设备节点。
    - QEMU（slirp 内置 DHCP/TFTP）：最小复现，`-netdev user,tftp=...,bootfile=...` 一行起链。
    - OVMF：复现 UEFI 侧差异，可写 VARS 盘是做持久化实验的前提。
    - efibootmgr 与 bcfg：读写 BootOrder/BootNext，验证持久化是否真的生效。
    - ipmitool：`chassis bootdev pxe` 走带外强制网启，用于主机侧不可见的场景。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 只发 DISCOVER 收不到 OFFER | 服务器跨段，或交换机开了 DHCP snooping | 同段部署或配 option 82 中继，抓 67 双向确认 |
| 有 OFFER 但 TFTP 一直超时 | `siaddr`/66 指向不可达地址，或 69 被过滤 | 先手测 RRQ，再核对 next-server 与 option 66 是否一致 |
| 传输中途出现重传风暴 | 丢包叠加重复 ACK，块号来回跳 | 降 blksize、开 windowsize=1，核对块号连续性 |
| 引导器起来但找不到配置 | `pxelinux.cfg` 命名与 MAC/IP 不匹配 | 用 `01-<MAC>` 或 `default` 兜底，看 TFTP 日志里的请求名 |
| grub 报 file not found | `(tftp)` 前缀写错，或模块没编进 core | 重编 core 带 `tftp`/`efinet`，路径写设备内绝对路径 |
| Secure Boot 下 NBP 被拒 | 镜像未签名，或签名不在 db | 换签名 grub + shim，或先关 SB 复现链路再定位 |

验证要点：

- 抓包核对 DISCOVER/OFFER/REQUEST/ACK 四步，以及 option 60/93/97 是否齐全。
- 手拉一次 NBP，确认 1468 字节块与最后的短块，排除 MTU 与分片干扰。
- 串口日志里确认内核与 initrd 的来源地址和文件名，而不是本地盘上的同名文件。
- 改完配置重放，用 TFTP 日志确认没有回落到 `default` 分支。
- Secure Boot 状态用 `mokutil --sb-state` 或固件页确认，别把"关了 SB"当成绕过。

## 进阶方向

- UEFI IPv6 PXE：DHCPv6 的 option 59（Boot File URL）、16（Vendor Class）、61（Client Architecture）与 IPv4 的对应关系。
- UKI 与 PE 签名的边界：`.cmdline`、`.initrd`、`.linux` 打进一个镜像后，信任面如何收缩。
- measured boot：PCR 4 与 PCR 8/9 的测量点、事件日志结构与远程证明的落地方式。
- BMC/Redfish：boot override、虚拟介质与带外固件更新三条路径的差异。
- 网卡 option ROM 刷写：iPXE ROM 的生成、签名与回滚，以及主板对 ROM 的写保护。
- 检测工程：DHCP snooping、RA guard、TFTP 白名单、BootOrder 审计四类控制的组合。
- 供应链面：provisioning 服务器上的 answer file、kickstart 与 cloud-init 里的凭据泄漏。
- iPXE 的安全配置：`imgverify`、`imgtrust --permanent` 与 HTTPS 脚本的组合能否真正闭环。

## 参考来源

- PXE Specification 2.1（Intel，DHCP 选项与 boot server 发现的原始定义）
- RFC 2132（DHCP 选项与 BOOTP 厂商扩展，option 60/66/67 的出处）
- RFC 4578（PXE 客户端 option 93/94/97 的线格式）
- RFC 1350、2347、2348、2349、7440（TFTP 协议与选项协商、窗口）
- UEFI Specification（PXE Base Code Protocol、HTTP Boot 与 LoadImage 语义）
- syslinux 与 GNU GRUB 手册、iPXE 文档（NBP、配置语法与镜像校验）
