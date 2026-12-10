---
title: "CTF Reverse - initramfs 与 cpio：从启动镜像还原用户态"
categories: ["reverse"]
topics:
  - "newc/crc 格式头（070701 / 070702）与对齐规则"
  - "压缩格式串联：gzip/xz/zstd/lz4 的识别与解包"
  - "init 脚本、procd 与 systemd 在 initramfs 里的差异"
  - "内核自带 initramfs 与外部 initrd 的拼接位置"
  - "重建与回封：保留权限、符号链接与设备节点"
signals:
  - "文件头是 070701 或 gzip 后解出 cpio 魔数"
  - "内核镜像尾部含 TRAILER!!! 字符串"
  - "题目要求从启动镜像里取脚本或密钥"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - initramfs 与 cpio：从启动镜像还原用户态

> **适用版本**：Linux 4.19–6.12 的 initramfs/cpio 解析路径、GNU cpio 2.13–2.15、initramfs-tools 0.142、dracut 059、OpenWrt 23.05 的 procd、QEMU 8.2；厂商内核常裁剪 CONFIG_RD_*，以实际配置为准
> **最后更新**：2026-12-10
> **覆盖**：从 bzImage、裸 Image、legacy uImage、FIT 与 Android boot 镜像中定位 cpio，逐层解压，解析 newc/crc 头，还原 init 脚本与密钥，再回封启动验证
> **参考**：Linux 内核文档 ramfs-rootfs-initramfs 与 initrd 章节、x86 boot protocol、GNU cpio 手册、initramfs-tools 与 dracut 文档、U-Boot legacy multi-image 说明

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

**信号：魔数直接命中**：`xxd -l 6` 得到 ASCII `070701` 或 `070702`，说明是无压缩 newc/crc；得到 `1F 8B 08`、`FD 37 7A 58 5A 00`、`28 B5 2F FD`、`04 22 4D 18`，则先按对应压缩层解一次，再看是否落到 cpio 魔数。

**信号：内核尾部有锚点**：`grep -abo 'TRAILER!!!' image` 能直接命中，说明 cpio 未压缩且拼在镜像尾部；若只在解压后的 vmlinux 里命中，则是内建 initramfs，需先从 bzImage 抽 vmlinux。

**判读：bzImage 先看 HdrS**：偏移 0x202 为 `HdrS`（0x53726448）才是 x86 bzImage；0x1F1 的 setup_sects 决定保护模式代码起点，0x250 与 0x254 的 payload_offset、payload_length 给出压缩内核段，先抽段再找 cpio。

**判读：uImage/FIT/Android 分流**：0x27051956 是 legacy uImage，ih_type 为 3 是 ramdisk、4 是 multi；0xd00dfeed 是 FIT 或裸 DTB；`ANDROID!` 开头则 ramdisk_size 在偏移 0x10，这三类切包方式完全不同。

**判读：initrd 可能是混合体**：`file` 报 ASCII cpio 但 `cpio -it` 很快结束，且文件大小远大于条目总和，说明前面是 early microcode cpio、后面还压着主镜像；用 `unmkinitramfs` 拆分，而不是反复 `cpio -i`。

**判读：题眼位置决定路线**：要找脚本、口令、LUKS keyfile，静态解包加 grep 即可；要观察 `switch_root` 前后的行为，才需要 QEMU 带 `-initrd` 复现，先定落点能省掉一半工作。

## 核心知识点

### 1. newc/crc 格式头与对齐规则

newc 与 crc 共用 110 字节 ASCII 头：6 字节魔数 `070701` 或 `070702`，随后 13 个 8 位十六进制字段，全大写、无分隔。字段依次是 c_ino、c_mode、c_uid、c_gid、c_nlink、c_mtime、c_filesize、c_devmajor、c_devminor、c_rdevmajor、c_rdevminor、c_namesize、c_check；c_namesize 含结尾 NUL，c_check 在 `070702` 里是文件数据的逐字节无符号累加和（模 2^32），不是 CRC32。

```text
0  070701   6  c_ino    14 c_mode    22 c_uid     30 c_gid
38 c_nlink  46 c_mtime  54 c_filesize 62 c_devmajor 70 c_devminor
78 c_rdevmajor 86 c_rdevminor 94 c_namesize 102 c_check
110 文件名（c_namesize 字节，含 NUL）→ 补 0 到 4 字节 → 数据 → 补 0 到 4 字节
```

读取顺序是硬规则：110 字节头、名字补齐、数据补齐，下一段头必须从 4 字节边界开始。若切的起点本身不是 4 的倍数，后面每个条目都会错位，表现为 c_mode 看似合法而文件名是乱码。

c_mode 同时承载类型与权限：`S_IFMT` 0170000 取类型，0100000 普通文件、0040000 目录、0120000 符号链接、0020000 字符设备、0060000 块设备、0010000 FIFO、0140000 socket。符号链接的 c_filesize 是目标串长度，数据区就是目标路径本身，不带 NUL。

`TRAILER!!!` 条目的 c_filesize 为 0，见到它只代表“这一个归档结束”；内核与 `unmkinitramfs` 会继续解析其后的下一个 cpio，所以拼接镜像里的第一个 TRAILER 不是文件末尾。硬链接共享 c_ino 且 c_nlink 大于 1，数据通常只写在其中一个条目，单独抽出其余条目会得到 0 字节文件。

字段值全是 ASCII 十六进制，解析时用 `int(x, 16)`，而不是按小端读整数；也正因如此，同一份 newc 在任意宿主上解析结果一致，手写容错解析器比处理二进制 cpio 省事。

**判据**：`xxd -l 110` 能逐字段对上 Magic 与长度，且从偏移 0 连续解析能正好落在 `TRAILER!!!` 上，才算偏移与对齐都对。

### 2. 压缩格式串联：gzip/xz/zstd/lz4 的识别与解包

initramfs 允许压缩，内核按首字节选解压器：gzip、bzip2、lzma、xz、lzo、lz4、zstd 分别由 CONFIG_RD_GZIP、CONFIG_RD_BZIP2、CONFIG_RD_LZMA、CONFIG_RD_XZ、CONFIG_RD_LZO、CONFIG_RD_LZ4、CONFIG_RD_ZSTD 控制，未编译的格式会在启动时报 `rootfs image is not initramfs`。识别顺序永远从外到内，直到出现 `070701`。

- gzip：`1F 8B 08`，可多成员拼接；`gzip -dc` 一次解完所有成员。
- bzip2：`42 5A 68`（BZh）；`bzip2 -dc`。
- xz：`FD 37 7A 58 5A 00`；lzma 单独流常见 `5D 00 00`；分别用 `xz -dc` 与 `xz --format=lzma -dc`。
- zstd：`28 B5 2F FD`；lz4：`04 22 4D 18`（frame）或 `02 21 4C 18`（legacy）；lzo：`89 4C 5A 4F 00 0D 0A 1A 0A`。

嵌套压缩在 CTF 里很常见：外层 gzip 解开后可能还是 xz，而内核只剥一层，手工要循环到魔数变成 cpio 为止；`file` 只看第一层，不能当作终点判据。

混合归档要特别处理：Debian 的 initrd 常以未压缩 cpio 存放 early microcode，之后紧跟 gzip 主镜像；第一个 `TRAILER!!!` 只是 early 段结束，`unmkinitramfs` 会把它们分到 early 与 main 两个目录。

解压前先估大小，`zstd -l`、`gzip -l` 能给出解压后长度；对来源不明的包限制输出大小，避免把内存打满。解压后立刻用 `xxd -l 6` 确认是 cpio，而不是又一个压缩头。

`binwalk` 的签名表能给出压缩段偏移，但多段拼接或厂商头在场时，`unblob` 的嵌套结果更可靠；两者都失败就按魔数手写 `dd` 切，切完再验 `070701`。

压缩流尾部允许 0 填充，多数解压器会容忍；但 `c_filesize` 之和与解压长度差得离谱时，说明切多了或切少了，回到上一层的 trailer 重新对齐。

**判据**：`file` 的结果、`xxd -l 16` 的魔数、解压后的 `070701` 三者能串成一条链；任何一环对不上，就回到上一层重新切偏移。

### 3. init 脚本、procd 与 systemd 的差异

内核在 initramfs 里找 init 的顺序是固定的：`rdinit=` 指定的路径优先，否则 `/init`；`/init` 不存在才退到 `/sbin/init`、`/etc/init`、`/bin/init`、`/bin/sh`，全失败则 panic `No init found`。`init=` 只作用于 switch_root 之后的真实根，调 initramfs 行为要用 `rdinit=`。

BusyBox 系（含多数路由器与嵌入式设备）把逻辑写进 `/init`：挂 `/proc`、`/sys`、`/dev`，跑 `mdev -s`，按 `root=` 找根设备，最后 `exec switch_root /newroot /sbin/init`。脚本里常硬编码解密命令、rootfs 校验与恢复模式分支，是题目最直接的入口。

Debian initramfs-tools 用脚本目录而不是单一 `/init`：`/scripts/init-top`、`/scripts/init-premount`、`/scripts/local`、`/scripts/init-bottom` 按阶段执行，`/conf/conf.d` 放配置；`break=premount`、`break=mount` 可在对应阶段丢 shell，调试时比改脚本快。

dracut 与 systemd 系把 initramfs 当一个小系统跑：存在 `/usr/lib/systemd/systemd`、`/usr/lib/systemd/system/initrd.target`、`/usr/lib/dracut/dracut-lib.sh` 就是这一路。`initrd.target` 拉 `sysroot.mount`，再由 `initrd-switch-root.service` 切根；`rd.break` 与 `rd.systemd.debug_shell` 是现成的调试口。

OpenWrt 的 procd 不是 systemd：`/sbin/init` 指向 procd，启动脚本在 `/etc/init.d`，用 `USE_PROCD=1` 与 `procd_open_instance` 注册服务，`/etc/preinit` 与 `/lib/preinit/` 负责早期挂载。initramfs 版的 OpenWrt 恢复镜像里，`/init` 往往只做 overlay 挂载与 `switch_root`。

判断路线只需三条命令：`ls init`、`ls usr/lib/systemd/systemd`、`grep -rn "switch_root" .`。前者决定入口，中者决定是不是 systemd，后者给出切根点与真实根设备，顺着它就能找到题面要的脚本或密钥。

systemd 镜像可离线枚举 unit：`systemctl --root=rootfs list-units --type=target` 不依赖宿主运行 systemd，但版本差太大时直接读 unit 文件与 wants 链接更稳。

procd 的 `respawn` 参数（阈值、超时、重试）决定服务被杀后是否回来，initramfs 里的守护进程常靠它保活；`/etc/inittab` 的 `::askconsole:` 行则直接给串口 shell。

**判据**：`readlink -f init` 与 `head -40 init` 能说清“谁在什么时候挂什么、切到哪”，再决定是静态读还是起 QEMU。

### 4. 内核自带 initramfs 与外部 initrd 的拼接位置

内建 initramfs 编进内核：构建时 `usr/initramfs_data.cpio.*` 被链进 vmlinux 的 `.init.ramfs` 段，再随 vmlinux 一起压缩成 bzImage。所以 bzImage 里 grep 不到明文 `TRAILER!!!`，要先 `scripts/extract-vmlinux bzImage > vmlinux`，再在 vmlinux 里找。

外部 initrd 由 bootloader 放进内存并回填指针。x86 的 boot protocol 字段固定在 setup header：

```text
0x1F1 setup_sects（0 表示 4）   0x202 "HdrS"
0x218 ramdisk_image（4 字节）   0x21C ramdisk_size（4 字节）
0x250 payload_offset（4 字节）  0x254 payload_length（4 字节）
```

保护模式内核起点是 `(setup_sects ? setup_sects : 4) * 512`，压缩段从这里加 payload_offset 开始、长度 payload_length；抽出的 vmlinux 里再找 cpio。QEMU 的 `-initrd`、U-Boot 的 `bootm` 最终都落到 0x218 与 0x21C 这对字段。

ARM64 不走 setup header：外部 initrd 由 DTB 的 `/chosen/linux,initrd-start` 与 `linux,initrd-end` 传递；裸 Image 也可能在尾部直接拼 cpio，此时从文件末尾向前找 `TRAILER!!!`，再向前验证 `070701` 链是否连续。层叠顺序要记清：内核先展开内建 initramfs，再展开 bootloader 传入的 initrd，同名路径以后者为准；题目若在两层放了同名文件，先出现的那份会被覆盖，取证时必须把两层都留下。

legacy uImage 的 multi 类型（ih_type=4）在 64 字节头后放一张大端长度表，以 0 结尾，各段按 4 字节对齐，第二段通常就是 initrd；FIT 在 `/images/ramdisk` 节点下用 `data` 属性存放，`dumpimage -T flat_dt -p 1` 可直接取出；Android 的 ramdisk 由偏移 0x10 的 ramdisk_size 描述，v3/v4 与 vendor_boot 还要先读 header_version。

**判据**：能从“镜像类型 → 偏移字段 → 解压后 cpio 起点”三段复述出这条链，且每一段都有 `xxd` 偏移佐证。

### 5. 重建与回封：保留权限、符号链接与设备节点

解包要在专用空目录里做：`mkdir rootfs && cd rootfs && cpio -idmu --no-absolute-filenames < ../initramfs.cpio`。`-m` 保留 mtime，`-u` 无条件覆盖，遇到同名条目才看得到“后者覆盖前者”的真实结果；绝对路径条目要拒绝，避免写到宿主根。

权限与属主不是解包的全部：`find . -type l -ls` 看符号链接目标，`find . \( -type b -o -type c \) -ls` 看设备节点，`find . -perm -4000` 看 suid。普通用户解包会丢属主、建不出设备节点，用 `fakeroot` 包住整个解包与回封流程。

回封的核心是顺序与格式：`find . -print0 | cpio --null -o -H newc > ../new.cpio`，`find` 先出目录再出子项，cpio 才能按路径重建；`-H newc` 明确格式，别让工具按扩展名猜。属主可用 `--owner root:root` 统一，或在 spec 里逐项写。

需要精确控制设备号、属主、FIFO 时，用内核自带的 `gen_init_cpio` 写 spec：`dir`、`file`、`nod`、`slink`、`pipe` 各一行，设备号写成 `nod /dev/console 0600 0 0 c 5 1`，比解包再打包更可控。

压缩层要按目标内核的 CONFIG_RD_* 选：老内核只认 gzip，新内核可用 zstd；回封后 `file new.cpio.gz` 与 `xxd -l 6` 双重确认，避免“压缩了两层”或“根本没压”。

若外层是 uImage、FIT 或 Android，回封后还要更新长度与校验：legacy uImage 的 ih_size 与 dcrc、FIT 的 hash、Android 的 ramdisk_size 与签名；cpio 本身没有整包校验，但外层容器有，漏掉就启动失败。

打包时 `cpio -R` 或 `--owner` 只写归档里的属主字段，不改磁盘文件；解包时它反而会对目标文件 chown，两种用法别混。要连 mtime 一起固定，先 `touch -d` 再打包，否则两次构建的哈希对不上。

newc 的 c_filesize 只有 8 位十六进制，单文件上限 4 GiB 减 1；超限只能换格式或拆分，别指望内核接受溢出的长度。

**判据**：`cpio -itv < new.cpio` 的 uid、gid、mode、size 与原始包逐行 diff，除目标条目外应完全一致；`ls -l` 能看到同样的符号链接与设备号。

### 6. 运行期验证、重复条目与题眼提取

cpio 允许同一路径出现多次，内核按顺序展开，后者覆盖前者；`cpio -idmu` 也只留最后一份。要取证被覆盖的旧版本，得自己顺序解析：每读到一个条目就把数据另存为“名字.序号”，不要只信解包目录。

这也是“flag 被删了”的常见解法：文件可能先写入、后被同名空文件覆盖，或先放密钥、后被启动脚本改写；按条目序号全部落盘再 diff，往往能捞回第一版。

QEMU 验证分两步：先 `qemu-system-x86_64 -m 512 -kernel bzImage -initrd new.cpio.gz -append "console=ttyS0 rdinit=/bin/sh" -nographic` 确认内核认包并能起 shell；再去掉 `rdinit=` 让 `/init` 自己跑，观察 switch_root 是否成功。ARM64 换成 `-M virt -cpu cortex-a57 -kernel Image`，console 用 `ttyAMA0`。

`rdinit=/bin/sh` 只证明包能被解析，不证明 `/init` 逻辑正确；若脚本依赖 `/proc`、`/sys` 已挂载，先进 shell 手工挂载再执行，能把“脚本错误”和“内核没解包”分开。

题眼常在四处：`/init` 与 `/scripts` 里的解密命令、`/etc/crypttab` 与 keyfile 的路径、dropbear-initramfs 的 `authorized_keys` 与网络配置、以及被 base64 或 openssl 包了一层的脚本。先 `grep -rn` 再谈反编译。

`switch_root` 要求新根是挂载点，并会删掉 initramfs 里的文件；脚本通常先 `mount --move /proc /newroot/proc` 再切根，漏了这一步常表现为切根后 `/proc` 是空的。

若 flag 只在运行期生成，用 `rdinit=/bin/sh` 进 shell 后手工执行 `/init`，或在脚本开头加 `set -x` 并把输出重定向到串口；直接改二进制往往破坏校验。

要判断 `/init` 是否真被内核执行，可在首行加 `echo BOOT-INITRAMFS > /dev/console`；串口没有这行，说明内核走的是内建层或找错了入口。

**判据**：QEMU 串口能看到 `/init` 自己打印的日志，且 `cat /proc/cmdline` 与宿主传入的 append 一致，才算运行期复现成立。

## 攻击链与解题流程

主线是“先定位容器，再切出 cpio，最后才谈脚本”；容器认错会让后面所有偏移都错。下面假设题目给的是单个启动镜像，flag 或密钥在 initramfs 内。

时间分配上，Step 1 与 Step 3 最关键：前者决定切包偏移，后者决定你有没有看全条目。Step 5 只在需要证明“改包可启动”时做。

如果题目同时给了内核与独立 initrd，先分别 `file` 与 `xxd`，不要假设它们同层；很多题把 flag 放在内建层，而启动参数只加载外置层。

只给 `rootfs.cpio` 而没有内核时直接跳到 Step 3；反过来只给内核时，Step 2 的 `extract-vmlinux` 是必经步骤，别在 bzImage 上硬搜字符串。

### Step 1：识别镜像类型与压缩层

**目的**：确定这是 bzImage、裸 Image、uImage、FIT 还是 Android boot，给出第一刀的偏移。
**命令**：`file boot.img`；`xxd -l 0x260 boot.img`；`binwalk boot.img`；`grep -abo 'TRAILER!!!' boot.img`。
**失败分支**：`file` 只报 data 且无签名，按熵与字符串找厂商头；`grep` 无命中不等于没有 cpio，可能被压缩，转 Step 2。

### Step 2：逐层解压到 cpio 魔数

**目的**：把外层 gzip、xz、zstd、lz4 剥掉，拿到可解析的 `070701` 流。
**命令**：`binwalk -eM boot.img`；`zstd -dc x.zst > x.cpio`；`xz -dc x.xz > x.cpio`；`unmkinitramfs initrd.img out`。
**失败分支**：解压报 unexpected end 说明截断，按 `TRAILER!!!` 反推可用长度；出现 early cpio 前缀时用 `unmkinitramfs`，而不是反复 `cpio -i`。

### Step 3：安全解包并盘点条目

**目的**：在隔离目录里还原文件树，拿到符号链接、设备节点、suid 与全部重复条目。
**命令**：`mkdir rootfs && cd rootfs && cpio -idmu --no-absolute-filenames < ../x.cpio`；`find . \( -type l -o -type b -o -type c \) -ls`；`cpio -itv < ../x.cpio | sort | uniq -d`。
**失败分支**：`premature end of file` 用 `bsdtar -xf` 或自写解析器兜底；设备节点建不出就套 `fakeroot`，别用 sudo 污染宿主。

### Step 4：读 init 链与题眼

**目的**：找到启动入口、解密逻辑、凭据与密钥文件，判断是静态题还是运行期题。
**命令**：`sed -n '1,80p' init`；`grep -rn "switch_root\|cryptsetup\|askpass\|base64" .`；`ls etc/dropbear* etc/crypttab 2>/dev/null`。
**失败分支**：脚本被 openssl 或自研二进制包裹，先 `strings` 再按架构进 Ghidra；`/init` 只是壳，真实逻辑在 `/scripts` 或 `/lib/preinit`。

### Step 5：改包回封并在 QEMU 验证

**目的**：证明修改后的 initramfs 能被内核接受，且脚本按预期执行到取 flag。
**命令**：`fakeroot sh -c 'find . | cpio -o -H newc | gzip -9 > ../new.cpio.gz'`；`qemu-system-x86_64 -kernel bzImage -initrd new.cpio.gz -append "console=ttyS0" -nographic`。
**失败分支**：内核报 not initramfs 就查压缩格式与魔数；能起但行为没变，查是否被内建层覆盖、`-initrd` 是否真传入、`rdinit` 是否指错路径。

## 常见变体与绕过

- **early microcode 加主镜像**：开头是未压缩 cpio，第一个 `TRAILER!!!` 后紧跟 gzip；用 `unmkinitramfs` 拆 early 与 main，别在第一个 trailer 停下。
- **内建与外置同名覆盖**：内核先解内建、再解外置，后者覆盖前者；两层都提取，按条目顺序比对，flag 可能只在被覆盖的那层。
- **uImage multi 段**：64 字节头后是大端长度表，第二段常为 initrd；用 `dumpimage` 或 `mkimage -l` 定位，别把整包当内核。
- **FIT 签名**：`/images/ramdisk` 带 hash 或 signature 节点；无 secure boot 时删签名重打包，有熔丝就转调试口。
- **Android vendor_boot**：v3/v4 把 ramdisk 拆到 vendor 分区，头部字段与 v0 不同；先读 header_version，再用对应 unpack 工具。
- **旧格式 070707（odc）与二进制 cpio**：odc 字段是 6 位八进制且不做 4 字节补齐；二进制 cpio 共用魔数但按 2 字节对齐；用 `bsdtar` 自动识别，自写解析器必须分支。
- **包外层再套加密**：openssl、gpg 或厂商 XOR；先找 `/init` 里的解密命令或内核 cmdline 里的 key，别硬爆破。
- **截断或错位**：cpio 报错但头部字段看似正常；以 `TRAILER!!!` 为锚向前找 4 字节对齐的 `070701`，再逐条验证 c_namesize。

## 工具与脚本模板

按“识别 → 解压 → 解包 → 回封 → 验证”排列，下面缩进项即清单：

    - file / xxd：看魔数与头部字段，先定容器再谈解包。
    - binwalk / unblob：签名扫描与递归切包，后者对嵌套压缩更稳。
    - gzip / bzip2 / xz / zstd / lz4 / lzma：按魔数逐层解压，直到出现 cpio。
    - cpio：用 `-itv` 列表、`-idmu` 解包、`-o -H newc` 回封。
    - bsdtar / 7z：cpio 解包备胎，对截断与非标准条目更宽容。
    - unmkinitramfs / lsinitramfs：Debian 系 initrd 的 early/main 拆分与列表。
    - lsinitrd：dracut 镜像列表、取单个文件、确认 systemd 是否存在。
    - scripts/extract-vmlinux：从 bzImage 抽 vmlinux，供找内建 initramfs。
    - dumpimage / mkimage：FIT 与 legacy uImage 的拆段、校验与重打包。
    - gen_init_cpio：按 spec 生成设备节点、属主与符号链接。
    - fakeroot：非 root 下保留 uid/gid 与设备节点。
    - qemu-system-x86_64 / qemu-system-aarch64：带 `-initrd` 复现启动与调试。

要固定构建结果，把 `find | cpio` 换成 `gen_init_cpio` 的 spec，并把压缩参数写进脚本；否则 uid、mtime 与文件顺序会让两次打包的哈希不同。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `cpio: premature end of file` | 镜像被截断，或切包起点错位 | 以 `TRAILER!!!` 为锚反推可用长度，再用 `bsdtar` 或自写解析器兜底 |
| 解出的文件全是 0 字节 | 硬链接的数据只写在另一个条目里 | 按 c_ino 分组取有数据的条目，或用 `cpio -idmu` 完整解包 |
| 设备节点或符号链接丢失 | 普通用户解包，属主与 mknod 权限不足 | 整个流程套 `fakeroot`，解完用 `find -type l` 与 `find -type c` 复核 |
| 回封后内核报 not initramfs | 压缩格式内核不支持，或头部根本不是 cpio | 按 CONFIG_RD_* 选格式，解压后先用 `xxd -l 6` 确认 `070701` |
| 只看到 early cpio，没有主镜像 | 第一个 `TRAILER!!!` 后还有压缩流 | 用 `unmkinitramfs` 拆分，或按 trailer 偏移继续切下一段 |
| 改了 `/init` 但启动行为没变 | 外置 initrd 覆盖内建层，或 QEMU 没传 `-initrd` | 核对启动参数与两层镜像，确认实际执行的是哪一份 |

**验证要点**：

- `find -type l`、`find \( -type b -o -type c \)`、`find -perm -4000` 三份清单要与 `cpio -itv` 的输出对得上。
- 回封后 `cpio -itv < new.cpio | tail` 要能看到 `TRAILER!!!`，条目数与原包一致。
- 能在 `rdinit=/bin/sh` 下进 shell，只说明内核认包；还要不带 `rdinit` 启动一次，证明 `/init` 能走到 switch_root。
- 对比原始包与重建包的 `cpio -itv` 输出，差异应只有你改动的条目。
- 若题目只给内核，`grep -abo 'TRAILER!!!'` 的偏移要能在解压出的 vmlinux 里复现。

## 进阶方向

- 读 `init/initramfs.c` 的解析状态机，理解重复条目、硬链接延迟与路径清理的边界。
- 用 `gen_init_cpio` 做可复现构建，把设备节点、属主、符号链接写成 spec 并纳入版本管理。
- 对 dracut 或 systemd initrd 做 unit 依赖分析，找 `initrd.target` 前后的注入点。
- 把 initramfs 里的解密脚本与 LUKS keyfile 关联，复原全盘加密的密钥路径。
- 用 QEMU 加 gdb stub 调内核解包路径，观察 `populate_rootfs` 与 `initrd_start` 的实际值。
- 研究 Android vendor_boot v4 的 ramdisk 分段与签名，比较与 boot v0 的差异。
- 写容错 cpio 解析器，处理截断、错位、非标准字段宽度与超长文件名。
- 对比不同厂商内核的 initramfs 解包日志，归纳 CONFIG_RD_* 裁剪对启动失败的具体表现。

## 参考来源

- Linux 内核文档中 ramfs-rootfs-initramfs 与 initrd 章节
- Linux x86 boot protocol 文档中的 setup header 字段说明
- GNU cpio 手册的 newc、crc、odc 格式章节
- initramfs-tools 的 unmkinitramfs 与 lsinitramfs 手册页
- dracut 与 lsinitrd 的官方文档
- U-Boot 文档中的 legacy multi-image 与 FIT 章节