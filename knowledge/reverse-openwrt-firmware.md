---
title: "CTF Reverse - OpenWrt 固件：镜像格式、启动脚本与漏洞面"
categories: ["reverse"]
topics:
  - "OpenWrt 镜像族：squashfs、jffs2、UBI 与 sysupgrade 包"
  - "固件头（uImage/FIT/TRX）与校验和"
  - "/etc/config、rc.local 与 procd 的启动链"
  - "dropbear、uhttpd、luci 的配置与默认凭据"
  - "从固件到模拟：qemu-system 跑 MIPS/ARM rootfs"
signals:
  - "镜像含 'OpenWrt' 字符串或 0x27051956 的 uImage 魔数"
  - "文件系统里有 /etc/openwrt_release 与 opkg 数据库"
  - "题目要求找到后门脚本或默认口令"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - OpenWrt 固件：镜像格式、启动脚本与漏洞面

> **适用版本**：binwalk 2.3.4 与 3.x、squashfs-tools 4.6、mtd-utils 2.1、u-boot-tools 的 mkimage、QEMU 8.x、OpenWrt 18.06 至 23.05 的镜像布局；厂商定制分支会改布局，偏移以实测为准
> **最后更新**：2026-12-10
> **覆盖**：OpenWrt 系固件从镜像识别、rootfs 解包、启动脚本与 uci 配置分析到 QEMU 全系统模拟的完整路线，落点在默认凭据、后门脚本与服务接口
> **参考**：OpenWrt 官方文档（Image Builder、sysupgrade、procd、uci）、OpenWrt 源码 targets 与 package 目录、mtd-utils 与 UBI 规范、U-Boot 的 FIT 文档、binwalk 签名表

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

**信号：镜像里出现发行版指纹**：`grep -a -c "OpenWrt" fw.bin` 直接命中，或解包后有 `etc/openwrt_release`（内含 `DISTRIB_TARGET`、`DISTRIB_ARCH`、`DISTRIB_RELEASE`），即判定为 OpenWrt 系；同目录的 `openwrt_version` 与 `banner` 常被保留，先读它们定版本，再决定用哪套工具。

**信号：两种头部魔数**：`xxd -l 0x40` 前四字节是 `27 05 19 56`（0x27051956，大端）为 uImage；是 `d0 0d fe ed`（0xd00dfeed）则是 FIT 或裸 DTB。两者意味着 64 字节头或设备树头，偏移算法与裸镜像完全不同，先认清再切段。

**判读：文件系统按魔数分工**：看到 `hsqs` 用 `unsquashfs`；出现 `85 19` 的 jffs2 节点魔数用 `jefferson`；看到 `UBI#`（0x55424923）说明是 NAND 的 UBI 容器，里面还可能再套 UBIFS。魔数定错，会白解半小时并得到一堆空白块。

**判读：sysupgrade 包先当 tar 看**：`tar tvf fw.bin` 若列出 `./sysupgrade-<board>/CONTROL`、`kernel`、`root`，就是标准 sysupgrade 包，`tar -xf` 直接拿段，不必让 binwalk 猜偏移。

**判读：opkg 数据库是版本指纹**：`usr/lib/opkg/status` 列出全部已装包与版本，`etc/opkg.conf` 给出 feed 地址；包版本能反推 OpenWrt 小版本，比 `openwrt_release` 更细，也更容易对上公开的包级差异。

**判读：题面落点决定主线**：要"后门、默认口令、flag 字符串"，走纯静态解包加 grep；要"打某个接口 getshell"，才需要起 QEMU 打 uhttpd 与 LuCI。先定落点，能省掉大半模拟工作。

## 核心知识点

### 1. 镜像族：squashfs、jffs2、UBI 与 sysupgrade 包

OpenWrt 的 rootfs 有三种落盘形态，选错工具是新手最常踩的坑。squashfs 只读，魔数 `hsqs`（0x73717368），块大小常见 64 KiB 或 256 KiB，压缩多用 xz/lzma；jffs2 整块可写，是 NOR flash 时代的默认，节点魔数 0x1985，dirent、inode、cleanmarker 的 nodetype 分别是 0xE001、0xE002、0x2003；UBI 是 NAND 的容器层，EC 头 `UBI#`（0x55424923）、VID 头 `UBI!`（0x55424921），里面才是 UBIFS，超级块魔数 0x06101831。

    unsquashfs -d rootfs root.sqsh
    jefferson -d jffs2_out fs.jffs2
    ubireader_extract_files -o out ubi.img
    tar -xf fw.bin -C sysup

sysupgrade 包本质是 tar，布局固定为 `./sysupgrade-<board>/CONTROL`、`kernel`、`root` 三个条目。CONTROL 是 `key=value` 文本，含 `BOARD=`、`VERSION=`、`IMAGE=`、`SUPPORTED_DEVICES=`，`/sbin/sysupgrade` 逐项比对，任何一项不符就拒绝刷机，加 `-F` 可跳过版本检查但不能跳过板型检查。

overlay 结构必须一起看：`/rom` 是只读 lower，`/overlay` 是可写 upper，挂载后 `/` 由 `overlayfs:/overlay` 合成。所以"改文件"只有两个方向——改 `/rom` 里的内容再重打包，或往 `/overlay/upper` 放同路径文件；直接改运行中的 `/` 下文件，重启就丢。

大端机器上的 squashfs 魔数字节序是 `sqsh`，与常见的小端 `hsqs` 互为正反读；只认一种会漏掉一部分老镜像。`unsquashfs -o` 可指定偏移，直接从整包里读文件系统而不必先切段。

sysupgrade 包与配置备份包长得像但用途不同：固件包里是 `kernel` 与 `root`，备份包（`sysupgrade -b` 生成）里只有 `etc` 等列入备份清单的路径，别把备份当固件解，也别拿它当 rootfs。

判断 squashfs 是否被改过，用 `unsquashfs -s` 看超级块里的块大小、压缩算法与 inode 数，与同版本官方镜像对比，多出来的 inode 往往就是后门文件。

**判据**：`mount | grep overlay` 与 `cat /proc/mtd` 能还原分区语义；`unsquashfs` 报版本不支持时换 `sasquatch`，它对非标准块大小与 lzma 更宽容。

### 2. 固件头与校验和：uImage、FIT、TRX

uImage 是 64 字节头加负载，字段全部大端，改任何一处都要按规则重算校验。

```
0x00 magic   0x27051956     0x04 hcrc   头校验
0x08 time                   0x0C size   负载长度
0x10 load    加载地址        0x14 ep     入口地址
0x18 dcrc    负载校验        0x1C os     单字节，与 0x1D arch 相邻
0x1E type    0x1F comp       0x20 name[32]
0x40 之后是负载，头长固定 64 字节
```

hcrc 只覆盖这 64 字节（计算时把 hcrc 字段置 0），dcrc 覆盖负载；改负载只重算 dcrc，改头字段则两者都要重算。`mkimage -l uImage` 看头，`dumpimage -l` 看 FIT，重打包用 `mkimage -A mips -O linux -T kernel -C none -a 0x80000000 -e 0x80000400 -d vmlinux uImage`。

FIT 是设备树容器：`0xd00dfeed` 开头，0x04 处是全树长度，每个 image 节点带 `data`、`load`、`entry`，签名时在 `signature@1` 下挂 `algo = "sha256,rsa2048"` 与 `key-name-hint`。校验发生在 U-Boot 的 `fit_check_sign`；没有 secure boot 熔丝的机器，删掉 signature 节点重打包即可通过，有熔丝就只能走调试口或另找启动入口。

TRX 是 28 字节头（`HDR0`），0x08 的 crc32 从 0x0C 起算，0x10 起是三个段偏移且为相对包首的绝对地址，不是相对段尾。官方发布侧的校验在 `sha256sums` 与 `profiles.json` 里；镜像内部的校验就是 CONTROL 与 uImage/TRX 头两处，改完必须同步，否则刷机被拒。

**判据**：`mkimage -l` 报 `Bad Magic Number` 说明偏移读错，可能前面还有厂商私有头；hcrc 对得上而 dcrc 对不上，就是负载被改过。

### 3. 启动链：preinit、rc.d、procd 与 rc.local

从内核交出控制权开始，OpenWrt 的有效顺序是固定的：

```
/etc/preinit           挂 /proc /sys，判 failsafe，挂 overlay
/etc/init.d/rcS        按名执行 /etc/rc.d/S[0-9][0-9]*
/etc/rc.d/S*           各服务的 boot 或 start 入口
/etc/init.d/done       S99，最后执行 /etc/rc.local
```

`/etc/rc.d/` 里全是 `enable` 生成的符号链接，`S` 开头是启动、`K` 是停止，两位编号决定顺序，`ls /etc/rc.d` 比读任何文档都准。`/etc/init.d/<svc> enable` 建链接，`disable` 删链接；服务是否自启只看这一层。

procd 是服务管理器：脚本里写 `USE_PROCD=1`，在 `start_service()` 内用 `procd_open_instance`、`procd_set_param command`、`procd_set_param respawn` 注册。`respawn` 形如 `3600 5 0`（阈值、超时、重试次数），后门常靠它保活——杀了进程几秒后自己回来，就是这里在起作用。

`/etc/uci-defaults/` 是"首次启动跑一次"的脚本目录，跑完自动删除，但镜像里还留着，是最干净的后门位置；`/etc/hotplug.d/{block,iface,button}/` 由事件触发；`/etc/crontabs/root` 是 busybox cron 的表，`/etc/init.d/cron` 不 enable 就永远不执行。

failsafe 是合法的"拿 shell"入口：启动时按 reset 键或串口输入 `f`，系统以 192.168.1.1 起网并开无密码 telnet（23），逻辑挂在 `/etc/preinit` 的 failsafe 分支；`/etc/inittab` 的 console 行决定串口是否直接给 shell，改它比改 shadow 更快拿到 root。

**判据**：`grep -rn "telnetd\|/bin/sh\|wget\|nc " /etc/rc.d /etc/init.d /etc/rc.local /etc/uci-defaults` 一遍扫完，多数后门题到这一步就结束。

### 4. 配置面：/etc/config 与 uci

语法很简单：`config <type> '<name>'` 起一个 section，下面用 `option key 'value'` 或 `list key 'value'`。单引号是约定不是强制，但值里带空格必须引，这决定了能不能把注入串原样塞进去。

常看的包有 `network`、`wireless`、`dhcp`、`firewall`、`dropbear`、`uhttpd`、`system`、`luci`；服务脚本几乎都从同名包读配置，所以"配置即攻击面"。读法：`uci show network`、`uci get network.lan.ipaddr`，匿名 section 用 `uci get uhttpd.@uhttpd[0].listen_http` 这种下标形式。

写回分两步：`uci set` 之后要 `uci commit <pkg>`；commit 之前改动只在 `/tmp/.uci/` 里，重启即失。procd 托管的服务还要 `/etc/init.d/<svc> reload` 才重读配置，只 commit 不 reload 表现为"文件变了服务没变"。

    uci show uhttpd
    uci export uhttpd > uhttpd.bak
    uci changes

`@类型[序号]` 的下标按配置文件的书写顺序算，中间插入一个匿名 section 会让后面所有下标整体位移，脚本里的引用随之错位，这是定制固件里最常见的坑。

注入面集中在会被拼进 shell 的选项：`option domain`、`option hostname`、`option ifname`、PPPoE 用户名、`list server`。老版本 netifd 与 dnsmasq 的 hotplug 脚本不加引号，值里带 `;`、`$()`、反引号即可执行，是最常见的一类命令注入。

`/etc/config/firewall` 的 `option input ACCEPT`、`option forward ACCEPT` 与 `config redirect` 段决定端口是否可达；`option enabled '0'` 能把服务整个关掉，遇到"端口不通"先看这里，别急着怀疑模拟环境。

**判据**：`uci show | grep -iE "pass|secret|key|enable"` 能一次捞出配置里的凭据与开关；`grep -rn "eval\|system(" /etc /lib` 能捞出脚本侧的 sink。

### 5. 服务与默认凭据：dropbear、uhttpd、LuCI

账号先看 `/etc/shadow`：`root::0:0:99999:7:::` 是空密码；`$1$` 是 md5crypt、`$5$` 是 sha256crypt、`$6$` 是 sha512crypt，hashcat 对应模式 500、7400、1800。`/etc/passwd` 里多出来的 UID 0 行就是后门账号，比看 hash 更快。

dropbear 由 `/etc/config/dropbear` 驱动，`option PasswordAuth 'on'` 与 `option RootPasswordAuth 'on'` 决定能否用密码登；`/etc/dropbear/` 下是主机密钥，`authorized_keys` 里带 `command="..."` 的行是强制命令后门，隐蔽性高于改密码。

uhttpd 由 `/etc/config/uhttpd` 驱动：`option listen_http '0.0.0.0:80'`、`option home '/www'`、`option cgi_prefix '/cgi-bin'`、`option ubus_prefix '/ubus'` 决定文档根与 CGI 前缀；`option rfc1918_filter '1'` 只拦私网来源，不拦 127.0.0.1，从本地打不受限。

LuCI 链路是 shell 包装加 lua：`/www/cgi-bin/luci` 最终跑 `/usr/lib/lua/luci/` 下的 controller，菜单项用 `entry({"admin","system","..."}, ...)` 注册，`/usr/share/rpcd/acl.d/*.json` 控制 ubus 权限。会话走 ubus：`ubus call session login '{"username":"root","password":"x"}'` 拿 `ubus_rpc_session`，再带它调 `ubus call uci get`。

rpcd 没起时 LuCI 登录会一直转圈，手动 `/etc/init.d/rpcd start`；CGI 侧的自研脚本把 `QUERY_STRING`、`CONTENT_LENGTH` 直接拼进 `os.execute` 或 `system` 是常见 sink，二进制 CGI 按架构丢进 Ghidra。

出厂默认：官方镜像 root 无密码，但 ssh 与 LuCI 都限制来源或拒绝空密码；厂商定制镜像常写死 `root:admin` 一类口令，先 `grep -ri "password\|passwd\|admin" /etc/config` 再猜。

`/etc/config/luci` 的 `option mediaurlbase`、`option resourcebase` 决定主题静态资源的目录，指向别处等于给出任意目录的静态文件读取；`/etc/config/uhttpd` 的 `option cert`、`option key` 若可读，私钥就是现成的。

`/etc/config/dropbear` 的 `option Port` 被改到非 22 时，扫端口别只扫 22；`option Interface` 限定监听网卡，绑在 `lan` 上的实例从 `wan` 打不进来，模拟时先把网卡名对上。

**判据**：`grep -rn "PasswordAuth\|RootPasswordAuth\|listen_http" /etc/config` 与 `ls /etc/uci-defaults` 两处交叉，能判断"能不能登"和"谁改过"。

### 6. 从固件到模拟：qemu-system 跑 MIPS/ARM rootfs

先定架构：`file rootfs/bin/busybox` 给出 `MIPS32 big endian`（mips）、`MIPS32 LSB`（mipsel）、`ARMv7`（arm）、`AArch64`（aarch64）；再 `readelf -l` 看 interp 是 `/lib/ld-musl-mipsel.so.1` 还是 uClibc 的 `ld-uClibc.so.0`，这决定后面 `-L` 要塞哪个 rootfs 根。

用户态先跑通再上全系统：`qemu-mipsel -L rootfs rootfs/bin/busybox sh` 能进 shell，说明链接器与 `lib/` 齐了；再跑目标服务 `qemu-mipsel -L rootfs rootfs/usr/sbin/uhttpd -h rootfs/www`，缺库用 `-strace` 看最后一次 open。

全系统要内核：镜像里的 `kernel` 或 `vmlinux` 直接喂 QEMU，小端 MIPS 用 `qemu-system-mipsel -M malta`，大端用 `qemu-system-mips -M malta`，ARM 用 `qemu-system-arm -M virt`。

    qemu-system-mipsel -M malta -kernel vmlinux -hda rootfs.img \
      -append "root=/dev/sda rootfstype=ext4 console=ttyS0" -nographic

rootfs 若还是 squashfs，内核带 squashfs 时可 `rootfstype=squashfs` 直接挂；更稳的是先解包再打 ext4：`mkfs.ext4 -d rootfs -b 1024 rootfs.img 64M`，`-d` 会把目录内容直接铺进去，省掉 loop 挂载。

网络用 user 模式最省事：`-netdev user,id=n0,hostfwd=tcp::8080-:80 -device e1000,netdev=n0`，guest 内按 `/etc/config/network` 设 192.168.1.1，宿主 `curl 127.0.0.1:8080` 即可；ARM 的平台设备名不同，`virt` 机器常用 `-device virtio-net-pci`。

起不来先看串口：`-append "console=ttyS0"`（ARM 是 `ttyAMA0`），内核 panic 第一行通常就是缺 `root=` 或设备名不符；要进调试 shell，在 append 里加 `init=/bin/sh` 跳过全部启动脚本，但这只用于本地分析，不能当题解。

镜像里的启动脚本会等 `mtdblock` 设备，纯 QEMU 环境没有真实 flash，常见表现是卡在 preinit 不动；此时用 `init=/bin/sh` 先拿 shell，再手工补挂载。

**判据**：`curl -o /dev/null -w "%{http_code}"` 返回 200 或 401 才算服务真起来；只有 404 是文档根或 `cgi_prefix` 配错，不是模拟失败。

## 攻击链与解题流程

整条链的时间大头在 Step 1 与 Step 4：镜像族认错会白解一遍，服务定位错会把时间耗在无关二进制上。下文假设 flag 在文件系统或运行期服务里；若题面要求写 exploit，再回到知识点 5 与 6 展开。

若 flag 只在运行期存在，Step 3 与 Step 4 的先后可以互换：静态扫不到就别硬撑，早点进 Step 5 起进程，用运行时行为反过来定位代码，比对着二进制猜快。

### Step 1：认镜像族与架构

**目的**：确定容器、文件系统与 CPU 架构，一次选对解包与模拟工具。
**命令**：`file fw.bin`；`xxd -l 0x40 fw.bin`；`binwalk fw.bin`；`tar tvf fw.bin | head`。
**失败分支**：`binwalk` 无输出且熵接近 8.0，转加密或私有头路线；tar 报错但 strings 能出 `OpenWrt`，说明是裸 rootfs，直接按魔数切。

### Step 2：解包出可 grep 的 rootfs

**目的**：拿到完整文件系统，包括只读的 `/rom` 与可写的 overlay 层。
**命令**：`unsquashfs -d rootfs root.sqsh`；`ubireader_extract_files -o out ubi.img`；`tar -xf fw.bin -C sysup`。
**失败分支**：`Bad magic` 说明切偏，按 `hsqs` 的实际偏移前后各挪 0x10 到 0x100 重切；UBI 报页大小不符时显式指定 PEB 与子页（常见 0x20000 与 0x800）。

### Step 3：指纹、凭据与后门扫描

**目的**：确认发行版版本、已装包、账号与服务配置，先覆盖"纯静态可解"的题。
**命令**：`cat rootfs/etc/openwrt_release`；`cat rootfs/etc/shadow`；`ls rootfs/etc/rc.d`；`grep -rniE "wget|curl|nc |telnetd|base64" rootfs/etc`。
**失败分支**：shadow 是 `$1$`/`$6$` 就上 hashcat 对应模式；grep 无果转 `/www` 与 `/usr/lib/lua`，后门常在 Web 侧不在启动侧。

### Step 4：定位服务与漏洞面

**目的**：把题面的"接口、口令、后门"落到具体文件或二进制，确定注入 sink。
**命令**：`cat rootfs/etc/config/uhttpd`；`ls rootfs/www/cgi-bin`；`grep -rn "os.execute\|system(\|popen" rootfs/www rootfs/usr/lib/lua`；`strings -n 6 rootfs/usr/sbin/uhttpd | head -40`。
**失败分支**：LuCI 是编译过的字节码就用 `luac -l` 反汇编，必要时找 unluac 一类工具；CGI 是 ELF 就按架构丢 Ghidra，MIPS 记得选对大小端。

### Step 5：模拟验证并取 flag

**目的**：让服务在 QEMU 里跑起来，验证口令、注入或直接读运行期文件。
**命令**：`qemu-system-mipsel -M malta -kernel vmlinux -hda rootfs.img -append "root=/dev/sda console=ttyS0" -nographic`；`curl -v "http://127.0.0.1:8080/cgi-bin/x?cmd=id"`。
**失败分支**：内核 panic 就换 `init=/bin/sh` 或核对 `root=` 设备名；服务 404 就查 uhttpd 的 `-h` 文档根与 `cgi_prefix`，不是没起来。

## 常见变体与绕过

- **只给裸 squashfs，没有内核**：题面只给 rootfs 段时不要找内核，宿主 `mount -t squashfs -o loop` 或 `unsquashfs` 直接解，静态题到此为止。
- **sysupgrade 包套两层**：外层 tar 里的 `root` 本身还是 squashfs，只解一层会得到 `root` 文件而不是目录，两层都解再合并。
- **厂商改过 uImage 头**：头部魔数不是 0x27051956 时，按负载起点反推头长——在 0x40 附近找 `1F 8B`（gzip）或 `hsqs`，头长就是它们的偏移。
- **FIT 带签名**：先 `dumpimage -l` 看有没有 `signature` 节点；无 secure boot 时删节点重打包即可，有熔丝就转去找 U-Boot 环境变量与串口。
- **rootfs 整体加密**：从 `/dev/mtd` dump 出来的内容熵满格，去 `/lib/preinit`、内核模块或升级程序里找解密例程，再用已知明文 `hsqs` 反推 key。
- **overlay 里有后加文件**：后门可能只在 `/overlay/upper` 而不在 `/rom`，两边都要看；只 `ls /` 会漏，`diff -r rom overlay/upper` 最快。
- **服务被 uci 关掉**：端口不通先查 `/etc/config/*` 的 `option enabled '0'`，改完 `uci commit` 再 `/etc/init.d/<svc> start`，别直接怀疑模拟环境。
- **默认口令被首次启动脚本改过**：`/etc/uci-defaults/` 里的脚本会 `uci set` 改密码并自删，镜像里仍留原文，读它就知道"改成了什么"。

## 工具与脚本模板

按"先解包、再定架构、最后模拟"的顺序列，四空格缩进项即清单：

    - binwalk -eM：递归提取并落盘各段，先粗扫签名再精切。
    - unsquashfs / sasquatch：squashfs 解包，非标准块大小与 lzma 用后者。
    - ubireader_extract_images / ubireader_extract_files：UBI 容器与其中 UBIFS 的解包。
    - jefferson：jffs2 解包，注意它按节点类型还原目录而非按 inode 链表。
    - mkimage / dumpimage：uImage 与 FIT 的查看、拆包、重打包与签名节点检查。
    - tar 加 CONTROL：读 sysupgrade 的 BOARD/VERSION/IMAGE，判断能否直接刷。
    - qemu-system-mips / mipsel / arm / aarch64：全系统模拟，机器选 malta 或 virt。
    - qemu-mipsel -L：用户态跑单个 busybox 或服务，验证动态链接是否完整。
    - uci：命令行读写 `/etc/config`，`uci export` 一把导出全部配置。
    - mkfs.ext4 -d：把解包后的 rootfs 目录直接做成可挂的 ext4 镜像。
    - Ghidra：MIPS/ARM 反编译，载入时选对大小端与基址。
    - hashcat：`$1$`/`$5$`/`$6$` 口令爆破，模式 500/7400/1800。

一个组合流程，从镜像一路到可跑的服务：

    binwalk -eM fw.bin && ls _fw.bin.extracted/squashfs-root
    file _fw.bin.extracted/squashfs-root/bin/busybox
    cp /usr/bin/qemu-mipsel _fw.bin.extracted/squashfs-root/usr/bin/
    sudo chroot _fw.bin.extracted/squashfs-root /usr/bin/qemu-mipsel -L / /bin/ash

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `unsquashfs` 报 Bad magic | 切段偏移错，或头长不是 28/64 字节 | 用 `xxd` 对齐 `hsqs` 真实偏移重切，别照文档硬套 |
| 解出目录但 `/etc` 是空的 | 只解了 kernel 段或解到了填充区 | 按 tar 的 `root` 条目或 TRX 第三段偏移重解 |
| UBI 报 PEB 或子页大小不符 | 页大小参数与目标 NAND 不匹配 | 显式指定 PEB 0x20000、子页 0x800 一类实际值 |
| QEMU 内核 panic 找不到 root | `root=` 设备名与磁盘类型不符 | MIPS 试 `/dev/sda`、ARM virt 试 `/dev/vda`，补 `rootfstype` |
| LuCI 登录一直转圈 | rpcd 没起或缺 ACL | `/etc/init.d/rpcd start`，查 `/usr/share/rpcd/acl.d` |
| 改完 `/etc/config` 重启失效 | 只 `uci set` 没 `commit`，或 overlay 不可写 | `uci commit` 后 reload 服务，确认 `/overlay` 挂载可写 |

**验证要点**：

- 保留原始镜像，重打包后对比段长与 CRC，避免"改完刷不进"。
- 服务是否真起来以 `curl -o /dev/null -w "%{http_code}"` 的 200 或 401 为准，只有 404 是路径问题。
- 凭据有效看能否拿到会话或读回文件，不以"配置里写了密码"为准。
- chroot 内跑通的服务要用宿主 curl 再打一次，排除只在 chroot 里可用的假象。

## 进阶方向

- 从 sysupgrade 的 CONTROL 与发布侧 sha256sums 反推厂商签名流程，做离线重打包。
- 研究 procd 与 ubus 的接口面，`ubus call service`、`ubus call uci` 的权限错配常能提权。
- 追 LuCI 的 ACL 与 rpcd 会话模型，找跨用户越权与 session 复用。
- 用 ImageBuilder 造最小 OpenWrt 镜像，做"改一个配置看一个行为"的差分实验。
- 对 uhttpd 的 CGI 做符号执行，自动求命令注入的可行输入。
- 固件差分：两个版本解包后 `diff -r`，补丁点往往就是题目的漏洞点。
- 逆向 MIPS/ARM 内核模块，`.ko` 里的 ioctl 与 proc 节点是固件题的第二层。

## 参考来源

- OpenWrt 官方文档的 Image Builder、sysupgrade、procd、uci 章节
- OpenWrt 源码树的 `target/linux`、`package` 与 `scripts` 目录中的镜像生成规则
- mtd-utils 与 UBI/UBIFS 规范文档
- U-Boot 文档中的 uImage、FIT 与 mkimage 用法
- squashfs-tools 与 binwalk 的格式签名表说明
- FirmAE 与 firmadyne 论文及仓库中的固件模拟方法