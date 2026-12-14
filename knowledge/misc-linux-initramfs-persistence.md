---
title: "CTF Misc - initramfs 启动前持久化"
categories: ["misc"]
topics: ["initramfs", "update-initramfs", "early cpio", "switch_root", "启动前执行", "镜像对账"]
signals: ["/boot/initrd.img-* 的 mtime 晚于 /var/lib/initramfs-tools/<kver> 标记文件", "lsinitramfs 列出 scripts/ 或 hooks/ 下的非发行版路径", "initramfs 内出现非 busybox 的静态链接 ELF 且 strings 命中 socket 或 cryptsetup", "cpio 条目 mtime 集中在同一分钟且 uid/gid 全为 0", "镜像体积比同内核版本基线大出固定 KB 数", "dracut 镜像里能打出 /etc/systemd/system 下不存在的 unit", "update-initramfs 无对应 dpkg 日志记录但镜像已更新", "UKI 的 .initrd section 与 /boot/initrd.img-<ver> 的 sha256 不一致"]
load_when: "题目给出 /boot 下的 initrd.img、要求分析根文件系统挂载之前的执行面，或在取证镜像里发现 initramfs 与包管理器记录不一致时加载。"
---

# CTF Misc - initramfs 启动前持久化

> **适用版本**：Debian 11–13（initramfs-tools 0.140–0.151）、Ubuntu 22.04–24.04、RHEL 9–10 / Fedora 40–42（dracut 059–103，2024 年后另有 dracut-ng 分叉）、Arch（mkinitcpio 37–39）；内核 5.15–6.15（2025 年主线为 6.12 LTS 与 6.15）。
> **最后更新**：2026-12-14
> **覆盖**：initramfs 的多段容器格式、三家构建器的注入点、重打包与可引导性冒烟、以及 mtime/包归属/体积三条对账线；不展开 cpio 逆向拆解。
> **参考**：内核 Documentation 的 ramfs-rootfs-initramfs 与 early userspace 两篇、Debian initramfs-tools 源码与 man、dracut 与 mkinitcpio 上游仓库、发行版 wiki。
> **边界**：`knowledge/reverse-initramfs-cpio.md` 讲 cpio 结构与镜像拆解重组（逆向视角），本文讲“改完之后系统还要能起来”的落地顺序与痕迹控制；`knowledge/misc-linux-ld-so-cache-poison.md` 讲用户态动态链接期的库替换，本文讲根文件系统挂载前的执行面。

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

现象层要落到“文件 + 时间 + 归属”三件套，下面每条都能直接跑命令验证：

- `/boot/initrd.img-$(uname -r)` 的 `stat` mtime **晚于** `/var/lib/initramfs-tools/<kver>` 这个空标记文件——该目录下的空文件由 `update-initramfs` 在重建成功后 touch，两者时间线错位说明镜像在“最后一次正规重建”之后被单独改过。
- `lsinitramfs /boot/initrd.img-...` 输出里出现 `scripts/local-top/<name>`、`scripts/init-premount/<name>`、`conf/conf.d/<name>` 这类发行版不会生成的路径；Debian 自带脚本名可对照 `/usr/share/initramfs-tools/scripts/` 的基线列表。
- 镜像内存在**非 busybox** 的静态 ELF：`lsinitramfs -l` 按大小排序后，`bin/`、`sbin/` 下出现几 MB 的新面孔，`file` 报 `ELF 64-bit LSB executable ... statically linked`，`strings` 命中 `socket`/`connect`/`cryptsetup`/`/dev/kmsg`。
- cpio 条目 `mtime` 集中在同一分钟、`uid/gid` 全为 0、`nlink` 异常：正常构建的条目时间继承源文件，分布很散；手工 `cpio -o` 重打包会把这些全部压平。
- 镜像体积比同内核版本、同 `MODULES` 配置的基线大出固定 KB 数（分片载荷、二次压缩载荷的典型特征），或 `/boot` 分区剩余空间突然告急。
- dracut 系统上出现“镜像里有、系统里没有”的配对：`lsinitrd -f /etc/systemd/system/<x>.service` 能打出内容，但宿主机 `/etc/systemd/system/<x>.service` 不存在。
- `/var/log/dpkg.log`、`/var/log/apt/history.log` 里没有内核/驱动/initramfs-tools 变更，但 `/boot` 下镜像已更新——镜像更新缺少“上游原因”。
- UKI 场景：`/boot/efi/EFI/Linux/*.efi` 的 `.initrd` section 与 `/boot/initrd.img-<ver>` 的 sha256 不一致（`objcopy --dump-section .initrd=/tmp/x` 后比对）。
- 启动耗时异常：`systemd-analyze` 的 `initrd` 段明显长于基线，或 `dmesg` 在 `Run /init as init process` 之后出现非发行版的 `echo` 输出。
- 测量类：`/sys/kernel/security/tpm0/binary_bios_measurements` 或 `systemd-measure` 记录的 PCR 9 值与已知良好镜像不符。
- 取证侧：`/var/lib/initramfs-tools/` 下缺少当前内核对应的空文件，但 `/boot/initrd.img-<kver>` 存在——说明镜像是手工 `mkinitramfs` 生成的，没走 `update-initramfs`。

## 核心知识点

### 启动时序：从 bootloader 到 switch_root 的四个可写窗口

bootloader（GRUB / BLS / systemd-boot）把 `vmlinuz` 与 `initrd.img` 一起交给内核；内核把 initramfs 解到 **rootfs（ramfs/tmpfs）**，把 `/init` 当 PID 1 执行；`/init` 挂 `/proc`、`/sys`、`/dev`，按需 `modprobe`，用 `cryptsetup`/`lvm`/`mdadm` 组装根设备，挂到 `/root`，最后 `switch_root /root /sbin/init`。

这条链上“可写”的只有四个窗口：

1. **early cpio 段**：CPU 微码用的未压缩归档，最先被解；主归档的“后写覆盖”能盖掉同名路径（顺序反过来则不生效）。
2. **主 cpio 的脚本目录**：`/init` 按固定顺序 `run_scripts`——`scripts/init-top` → `scripts/init-premount` →（挂根阶段）`scripts/local-top` / `local-block` / `local-premount` → `scripts/init-bottom`。
3. **镜像内二进制**：`/bin/busybox`、`/sbin/*` 都是可替换执行面，替换后由既有脚本调用，不需要新增脚本文件。
4. **镜像内配置**：`conf/conf.d/*`、`/etc/crypttab`、`/etc/fstab` 的副本，被脚本解析后拼成 `cryptsetup` / `mount` 参数。

前两个窗口的价值在**时序**：此时 auditd 未起、journald 未起、SELinux 策略未加载（AppArmor 的早期策略可能已生效），能留证据的只有内核 console 与 `dmesg`。rootfs 是内存文件系统，重启即无——这正是“启动前执行、重启后无痕”的机制来源。

### 镜像容器格式：early cpio、主 cpio 与压缩层

现代 initrd 是**多个归档拼接**的：2019 年起各发行版把微码放进未压缩的 early 段，压缩的主段跟在后面。内核逐段解包，后解包的条目覆盖先前的同名文件。

- cpio “newc”头：6 字节 magic `070701`（带校验的是 `070702`）+ 13 个 8 字符十六进制字段（ino、mode、uid、gid、nlink、mtime、filesize、devmajor、devminor、rdevmajor、rdevminor、namesize、check）+ 文件名 + NUL 填充到 4 字节对齐 + 数据填充到 4 字节对齐；头部固定 110 字节。
- 压缩魔数：gzip `1f 8b`、xz `fd 37 7a 58 5a 00`、zstd `28 b5 2f fd`、lz4 `04 22 4d 18`。
- `file` 只描述**第一段**：报 `ASCII cpio archive` 往往只是 early 微码段，主段仍可能压缩；因此不能拿 `file` 的结论当“镜像未压缩”的证据。
- 分段工具：initramfs-tools 的 `unmkinitramfs`（early/main 分开解）、dracut 的 `lsinitrd`、mkinitcpio 的 `lsinitcpio`，底层都是 cpio 解析。
- 体积约束：initramfs 常驻 RAM，发行版默认 `MODULES=most`（initramfs-tools）或 `hostonly`（dracut）裁剪，因此“多出几 MB”本身就是信号。

### 构建系统差异：initramfs-tools / dracut / mkinitcpio

| 维度 | initramfs-tools（Debian/Ubuntu） | dracut（RHEL/Fedora） | mkinitcpio（Arch） |
|---|---|---|---|
| 配置 | `/etc/initramfs-tools/initramfs.conf` | `/etc/dracut.conf.d/*.conf` | `/etc/mkinitcpio.conf` 的 `HOOKS` |
| 扩展点 | `hooks/` 构建期拷贝、`scripts/<stage>/` 运行期 | `modules.d/NNname/module-setup.sh` 的 `install()` | `install/` 拷贝 + `hooks/` 运行 |
| 重建 | `update-initramfs -u -k all` | `dracut -f` | `mkinitcpio -P` |
| 列出 | `lsinitramfs -l` | `lsinitrd -m` 或 `-f <path>` | `lsinitcpio -a` |
| 状态标记 | `/var/lib/initramfs-tools/<kver>` | 无，按 mtime 判断 | 无，按 mtime 判断 |

三个坑：dracut 2024 年后分出 `dracut-ng`，模块路径与包名可能不同，以 `rpm -qi dracut` 与 `ls /usr/lib/dracut/modules.d` 为准；initramfs-tools 的 `MODULES=dep` 只带挂根必需模块，手塞 `.ko` 容易让 `depmod` 依赖漏项；mkinitcpio 的 `HOOKS` 顺序即执行顺序，插在 `block` 之前的 hook 拿不到根设备。

### 注入点分层：从“正规扩展”到“直接改字节”

按落盘位置分五层，代价与可发现性并不同向变化：

1. **构建期 hook**——文件进镜像，脚本留在 `/etc`；镜像内看着干净，`/etc` 是单点。
2. **运行期 boot script**——只改镜像，`/etc` 无痕；镜像一重建就丢。
3. **强制加载模块**——`/etc/initramfs-tools/modules` 或 `--add-drivers`，最早拿到内核态，但 `.ko` 会出现在镜像清单里。
4. **二进制替换**——换 busybox 或 `/init` 调用链里的程序；对“只看脚本目录”的检测不敏感，但对版本/ABI 最敏感。
5. **配置驱动**——不动代码，只改 `conf/conf.d` / `crypttab` 让既有脚本把外部路径当参数执行；最像“配置错误”，前提是脚本里真有对应分支。

选择原则：**能改配置就不改脚本，能改镜像就不改 `/etc`**——取证对账的第一顺位是“包之外的路径”（`dpkg -S`/`rpm -qf` 查不到），第二顺位才是镜像内容。

### 时效性：当前版本窗口与失效分层

| 能力 | 状态 | 版本/年份锚点 |
|---|---|---|
| 直接改 `/boot/initrd.img-*` 的 cpio 内容 | 仍然成立 | 2023–2026 各发行版仍以 cpio 为唯一格式，内核 6.1–6.15 未改解析逻辑 |
| early 微码段前置、主段压缩 | 仍然成立 | 2019 年起默认，6.x 一致；改动必须保留该前缀，否则微码更新失效 |
| `/var/lib/initramfs-tools/<kver>` 标记文件对账 | 仍然成立（Debian/Ubuntu） | initramfs-tools 0.140–0.151 |
| 手改镜像后再跑 `update-initramfs -u` | 窗口收窄 | 重建覆盖；`-k all` 会对所有内核重建，改动即丢 |
| klibc 精简镜像做注入 | 仅历史题 | 现代 initramfs-tools 默认 `BUSYBOX=auto`，klibc 不再是默认路径 |
| UKI 内嵌 initrd | 条件可用 | RHEL 9.4+、Ubuntu 24.04+ 提供 UKI；启用 Secure Boot + TPM 测量后改动会改变 PCR 9 |
| Secure Boot 下加载未签名模块 | 已失效 | lockdown 或 `CONFIG_MODULE_SIG_FORCE` 下 `insmod` 返回 `Operation not permitted` |
| 换 busybox 静态二进制 | 条件可用 | 需与镜像内 busybox 版本/调用参数一致，否则 `/init` 在 `switch_root` 处失败 |

### 对账面：mtime、包数据库与体积

- **标记文件**：`/var/lib/initramfs-tools/<kver>` 是空文件，重建成功后 touch；镜像 mtime 比它新即可疑。
- **包归属**：`dpkg -S <path>` / `rpm -qf <path>` 对自建路径返回无归属，是最强单点证据；但 `/boot/initrd.img-*` 本来就是生成物，查不到属主不算证据。
- **校验和**：`debsums -c`、`rpm -Va` 只覆盖包内文件，**不覆盖 initrd 生成物**——“校验全过”不能证明镜像干净。
- **体积**：与同内核版本、同 `MODULES` 配置的基线比；`lsinitramfs -l | sort -k2 -n | tail` 找异常大条目。
- **测量**：UKI + Secure Boot + TPM 组合下，`systemd-measure` 或 PCR 9 的值随 initrd 变化，属于“改了就一定被发现”。
- **启动日志**：`dmesg` 里 `Run /init as init process` 之后的自定义输出只有 console 与 `/dev/kmsg` 两条路，取证时这条字符串往往直接定案。

## 攻击链与解题流程

### Step 1：识别生成器与镜像格式（只读）

**目的**：先确定“该改谁”，避免在 dracut 系统上照搬 initramfs-tools 的命令。

**命令**：

```bash
cat /etc/os-release; uname -r
command -v update-initramfs dracut mkinitcpio unmkinitramfs lsinitrd lsinitcpio
dpkg -l initramfs-tools dracut 2>/dev/null | tail -n +6
rpm -q dracut mkinitcpio 2>/dev/null
file /boot/initrd.img-$(uname -r) 2>/dev/null || file /boot/initramfs-$(uname -r).img
xxd -l 16 /boot/initrd.img-$(uname -r)
```

**失败分支**：`file` 报 `ASCII cpio archive (SVR4 with no CRC)` 只说明第一段未压缩、且很可能就是微码段，不能推断主段；报 `Zstandard compressed data` 也只是描述第一段。换 `xxd -l 16` 看魔数后再分层：`28 b5 2f fd` 用 `zstd -dc`，`1f 8b` 用 `gzip -dc`，`fd 37 7a 58 5a 00` 用 `xz -dc`；`xxd: command not found` 用 `od -An -tx1 -N16` 代替。

### Step 2：展开镜像并定位 early init 执行链

**目的**：拿到 `/init` 与脚本目录的真实内容，确认在哪一“段”插入，而不是拍脑袋改 `/etc`。

**命令**：

```bash
mkdir -p /tmp/ird && cd /tmp/ird
unmkinitramfs /boot/initrd.img-$(uname -r) /tmp/ird     # initramfs-tools
lsinitrd /boot/initramfs-$(uname -r).img -f /init        # dracut：直接打印 /init
grep -nE 'run_scripts|for x in|/scripts/' /tmp/ird/main/init
ls /tmp/ird/main/scripts /tmp/ird/main/conf 2>/dev/null
```

**失败分支**：`cpio: premature end of archive` 说明把压缩流当 cpio 读了，先解压再 `cpio -it`；`unmkinitramfs: not a valid initramfs format` 说明镜像已被改过或只剩单段，改用手工 `zstd -dc img | cpio -itv` 逐段试；`lsinitrd: command not found` 是 initramfs-tools 系统，换 `lsinitramfs`。

### Step 3：在最小侵入点插入并保留原脚本语义

**目的**：让“执行”这件事发生在挂根之前，同时不改动既有脚本的返回值（否则后续 `mount`/`switch_root` 会连锁失败）。

**命令**：

```bash
install -d -m 0755 /etc/initramfs-tools/scripts/init-premount
cat > /etc/initramfs-tools/scripts/init-premount/zz-probe <<'EOF'
#!/bin/sh
# 只做“证明执行”的最小动作：写内核环形缓冲，不依赖任何外部工具
echo "initramfs-arm: $(cat /proc/uptime)" > /dev/kmsg 2>/dev/null
exit 0
EOF
chmod 0755 /etc/initramfs-tools/scripts/init-premount/zz-probe
update-initramfs -u -k "$(uname -r)" -v
```

**失败分支**：`update-initramfs: failed for /boot/initrd.img-... with 1` 多半是脚本缺执行位，或脚本里某个命令在 `set -e` 下返回非 0；`sh -x` 在镜像内跑一遍定位。`mkinitcpio: ... hook 'x' not found` 说明 `install/` 与 `hooks/` 两个文件缺一。写入 `/dev/kmsg` 在部分内核上被 `dmesg_restrict=1` 限制，改为写 `/dev/console`。

### Step 4：重打包并做可引导性冒烟

**目的**：在不动真机的前提下验证“镜像还能起来、脚本确实在挂根前跑了”。

**命令**：

```bash
lsinitramfs /boot/initrd.img-$(uname -r) | grep -E 'zz-probe|scripts/init-premount'
qemu-system-x86_64 -kernel /boot/vmlinuz-$(uname -r) \
  -initrd /boot/initrd.img-$(uname -r) \
  -append "console=ttyS0 rd.debug root=/dev/vda1 ro" -nographic -m 2048
```

**失败分支**：`Kernel panic - not syncing: No working init found` 是 `/init` 丢了、模式位不对或架构不符；`switch_root: failed to execute /sbin/init: No such file or directory` 是 `root=` 指错或存储驱动没进镜像（`MODULES=dep` 时常见）；卡在 `Waiting for root device /dev/vda1` 是设备名不匹配（virtio 为 `vda`，SCSI/SATA 为 `sda`），换 `-drive if=virtio` 复测。

### Step 5：清点残留并对账

**目的**：把“改了什么”收敛成可复核的清单，避免把 `/etc` 里的脚本留在现场。

**命令**：

```bash
stat -c '%n %s %y' /boot/initrd.img-$(uname -r) /var/lib/initramfs-tools/$(uname -r)
sha256sum /boot/initrd.img-* > /tmp/ir.baseline
find /boot -newermt '-2 hours' -type f -printf '%p %s %TY-%Tm-%Td %TH:%TM\n'
dpkg -S /etc/initramfs-tools/scripts/init-premount/zz-probe
lsinitramfs -l /boot/initrd.img-$(uname -r) | sort -k2 -n | tail -n 5
```

**失败分支**：`dpkg-query: no path found matching pattern /etc/...` 说明该脚本非包管理所有，是最强的单点证据，必须删除或改成包内文件；`find: -printf: unknown primary` 出现在 busybox/BSD find 上，改 `-exec ls -l {} +`；`sha256sum` 报 `Permission denied` 说明 `/boot` 权限收紧（部分发行版 0700），先确认不是 LSM 拦截。

## 常见变体与绕过

### 变体 1：构建期 hook（`/etc/initramfs-tools/hooks/*`）

机制上最“正规”：hook 在镜像构建时把文件 `cp` 进 `$DESTDIR`，运行时由既有 `/init` 自然拉起。检测差异在 `/etc`：hook 脚本本身无包归属，`debsums` 不覆盖，是单点暴露面。

### 变体 2：只改镜像、不碰 `/etc`

解包—改—重打包，`/etc` 完全干净。检测差异转移到时间线：`/var/lib/initramfs-tools/<kver>` 比镜像旧，且下一次 `update-initramfs -u` 会把改动抹掉。

### 变体 3：`/etc/initramfs-tools/modules` 强制早期加载自定义模块

模块在挂根前被 `modprobe`，拿到内核态的时间点比任何脚本都早。检测差异：`lsinitramfs | grep '\.ko'` 出现非 `kernel/drivers` 路径，`modules.dep` 里没有该模块条目，`dmesg` 缺签名校验行。

### 变体 4：dracut 自定义模块

`/usr/lib/dracut/modules.d/99x/module-setup.sh` 里 `install()` 拷贝、`cmdline()` 注册参数，镜像内由生成的 systemd unit 拉起。检测差异：`lsinitrd -m` 会列出模块名，`/etc/dracut.conf.d` 的 `add_dracutmodules` 是配置级证据。

### 变体 5：mkinitcpio 双文件 hook

`/etc/initcpio/install/x` 负责拷贝、`/etc/initcpio/hooks/x` 负责运行，`HOOKS` 数组加一项。检测差异：`/etc/mkinitcpio.conf` 的 `HOOKS` 行本身就是证据，且 `mkinitcpio -P` 会把它刷进镜像。

### 变体 6：改 `switch_root` 目标或 `init=` 参数

不动 initramfs，只改 bootloader 配置或 `conf/conf.d` 里的 `root=`/`init=`. 检测差异：`/boot/grub/grub.cfg`、`/etc/default/grub`、BLS 片段（`grubby --info=ALL`）的 mtime 与内容。

### 变体 7：early 微码段注入

把文件塞进未压缩的 early cpio，靠“主归档后写覆盖”的反向利用——若目标路径不被主归档包含，则早期文件存活到 `/init`。检测差异：`unmkinitramfs` 会把早期段解到单独的 `early/` 目录，与 `main/` 对账即可见。

### 变体 8：UKI 内嵌 initrd

`ukify build --initrd=` 或 `objcopy --update-section .initrd=` 把镜像塞进 PE section，systemd-stub 启动时交给内核。检测差异：`.efi` 体积、`.initrd` section 的 sha256 与 `/boot/initrd.img-*` 不一致，`ukify inspect` 可直接列出 section。

### 变体 9：追加第二个 cpio 归档

内核按顺序解包多个 cpio，后解压的条目覆盖先前的同名文件；在压缩流后面直接接一段新 cpio 即可覆盖任意文件。检测差异：`lsinitramfs` 出现重复路径，按 `070701` 偏移扫描能看到多个归档头。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
|---|---|---|
| `lsinitramfs` | 列 initramfs 内容 | `-l` 带大小；`-v` 详细信息 |
| `unmkinitramfs` | 按 early/main 分段展开 | 参数为 `<镜像> <目标目录>` |
| `lsinitrd` | dracut 镜像清单与取文件 | `-f <path>` 打印单文件；`-m` 列模块 |
| `lsinitcpio` | mkinitcpio 镜像清单 | `-a` 全量；`-x` 解包 |
| `cpio` | 打包/解包 newc | `-o -H newc`、`-idmv --no-absolute-filenames` |
| `zstd` / `xz` / `gzip` / `lz4` | 压缩层处理 | 参数以各命令 `--help` 为准 |
| `file` / `od` / `xxd` | 判断段与压缩魔数 | 只看第一段，结论需二次确认 |
| `binwalk` | 扫描内嵌归档与压缩流 | 对多段拼接镜像有效 |
| `qemu-system-x86_64` | 冒烟引导 | `-kernel`/`-initrd`/`-append console=ttyS0` |
| `update-initramfs` / `dracut` / `mkinitcpio` | 三家重建 | 分别 `-u -k`、`-f`、`-P` |
| `objcopy` / `ukify` | UKI 的 section 读写 | `--dump-section`、`--update-section` |
| `debsums` / `rpm -V` | 包完整性对账 | 不覆盖 initrd 生成物 |

只读扫描脚本（解析 cpio 段与条目，不写任何文件）：

```python
#!/usr/bin/env python3
"""只读：扫描 initrd 里的 cpio 段与条目，输出路径/大小/模式，不改文件。"""
import sys

MAGICS = (b"070701", b"070702")

def walk(data, start):
    p, n = start, 0
    while data[p:p + 6] in MAGICS:
        hdr = data[p + 6:p + 110]
        if len(hdr) < 104:
            break
        f = [int(hdr[8 * k:8 * k + 8], 16) for k in range(13)]
        mode, size, namesize = f[1], f[6], f[11]
        name = data[p + 110:p + 110 + namesize - 1].decode("utf-8", "replace")
        print(f"  {mode:06o} {size:>9} {name}")
        p += 110 + ((namesize + 3) & ~3) + ((size + 3) & ~3)
        n += 1
    return p, n

def main(path):
    data = open(path, "rb").read()
    off, seg, total = 0, 0, 0
    while True:
        i = data.find(b"070701", off)
        j = data.find(b"070702", off)
        i = min([x for x in (i, j) if x >= 0], default=-1)
        if i < 0:
            break
        seg += 1
        print(f"[seg {seg}] off=0x{i:x}")
        end, n = walk(data, i)
        total += n
        off = max(end, i + 6)
    print(f"segments={seg} entries={total} bytes={len(data)}")

if __name__ == "__main__":
    main(sys.argv[1])
```

注意这是**分诊脚本**而非完整解析器：它在整文件里找 magic，文件内容恰好包含 `070701` 时会误报段；把它当“有几段、条目长什么样”的快速证据即可。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| `Kernel panic - not syncing: No working init found` | `/init` 丢失、权限不对、或重打包时漏了 `/init` | `lsinitramfs -l \| grep ' ./init'`，在 qemu 里复现 |
| `cpio: premature end of archive` | 把压缩流当 cpio 解析 | `od -An -tx1 -N8` 看魔数，先解压再 `cpio -it` |
| 改完开机仍执行旧逻辑 | 内核加载的是另一个镜像（UKI、BLS 片段、`/boot` 与 `/boot/efi` 双份） | `cat /proc/cmdline`、`ls -l /boot/efi/EFI/Linux/` |
| 镜像体积暴涨 | 把依赖目录整棵拷入，或漏了 `--strip`/压缩 | `lsinitramfs -l \| sort -k2 -n \| tail` 定位 |
| `modprobe: FATAL: Module x not found` | 模块未进 `modules.dep`，镜像内没跑 `depmod` | `lsinitramfs \| grep modules.dep`，`MODULES=dep` 时补 `depmod -b` |
| 重建后改动消失 | `update-initramfs -u` / `dracut -f` / `mkinitcpio -P` 覆盖 | 重建前后 `sha256sum` 对比，查 `/var/lib/initramfs-tools` 标记 |
| `insmod: ERROR: could not insert module: Operation not permitted` | lockdown 或 `CONFIG_MODULE_SIG_FORCE` | `mokutil --sb-state`、`cat /sys/kernel/security/lockdown` |
| qemu 停在 `Waiting for root device` | 存储/文件系统驱动未进镜像 | `-append rd.debug`（dracut）或 `debug` 看加载日志 |

## 进阶方向

- 研究 UKI + TPM 的测量链：`systemd-measure` 如何把 `.linux`/`.initrd` section 折进 PCR 9，能否用 `--pcr-private-key` 造出“看起来对”的签名。
- 读 `initramfs-tools` 的 `mkinitramfs` 与 `init` 两份脚本，把“脚本目录执行顺序”落到确切行号，避免凭记忆写错阶段名。
- 用 dracut-ng 的 `module-setup.sh` 写一个只依赖 `inst_multiple` 的模块，观察 `lsinitrd -m` 与 `/etc/dracut.conf.d` 的双向证据。
- 分析 LUKS + TPM/clevis 解锁路径：`cryptsetup luksOpen` 的参数由哪个脚本拼接，注入点在哪一层最不容易被 `crypttab` 校验拦住。
- 在只读根（`/usr` 只读、`systemd-sysext`）的发行版上复现同一手法，量化“必须 remount”带来的额外痕迹。
- 取证方向：从内存 dump 或 hibernation 镜像里还原 initramfs 解包后的 rootfs，验证“重启无痕”的边界。

## 参考来源

- [Debian Wiki: initramfs](https://wiki.debian.org/initramfs)（访问于 2026-12-14）
- [initramfs.conf(5) — Debian manpages](https://manpages.debian.org/initramfs.conf.5.en.html)（访问于 2026-12-14）
- [Kernel docs: Ramfs, rootfs and initramfs](https://www.kernel.org/doc/html/latest/filesystems/ramfs-rootfs-initramfs.html)（访问于 2026-12-14）
- [Kernel docs: Early userspace support](https://www.kernel.org/doc/html/latest/driver-api/early-userspace/early_userspace_support.html)（访问于 2026-12-14）
- [dracut 上游仓库](https://github.com/dracutdevs/dracut)（访问于 2026-12-14）
- [ArchWiki: mkinitcpio](https://wiki.archlinux.org/title/Mkinitcpio)（访问于 2026-12-14）
- [Debian Sources: initramfs-tools](https://sources.debian.org/src/initramfs-tools/)（访问于 2026-12-14）
- [systemd: Unified Kernel Image](https://systemd.io/UKI/)（访问于 2026-12-14）
