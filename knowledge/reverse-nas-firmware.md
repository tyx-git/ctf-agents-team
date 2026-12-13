---
title: "CTF Reverse - NAS 固件解包与私有服务还原"
categories: ["reverse"]
topics:
  - "厂商固件容器与加密封包"
  - "rootfs 解包与初始化脚本"
  - "Web 管理面与 API 认证"
  - "RAID/加密卷与数据恢复"
signals:
  - "目标是 Synology/QNAP/群晖/威联通等 NAS 的 .pat/.img 固件"
  - "固件前 0x100 有厂商 magic，或内嵌 squashfs/ubifs/cpio"
  - "设备暴露 5000/8080/443 管理口与 CGI/API 路径"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - NAS 固件解包与私有服务还原

> **适用版本**：DSM 6.x/7.x 的 `.pat`、QTS 4.4/5.x 的 `.img` 与 `.qfix`、squashfs-tools 4.6、ubi_reader 1.4、binwalk 2.3.4 与 3.x、cryptsetup 2.6、mdadm 4.x；厂商私有头逐型号变化，偏移一律以实测为准
> **最后更新**：2026-12-10
> **覆盖**：`.pat`/`.img` 容器识别与手工定位、squashfs/ubifs/cpio 解包链、初始化脚本与默认凭据、`SYNO.API.Auth` 与 QNAP CGI 认证面、鉴权缺陷与路径穿越、mdadm/LVM/dm-crypt 卷重建
> **参考**：Synology 固件升级包格式说明、QNAP QTS 固件映像结构、squashfs 与 ubifs 内核文档、ubi_reader 手册、mdadm 与 cryptsetup 手册页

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

**判读一**：先分清「固件题」与「设备题」。手上只有一个几十到几百 MB 的 `.pat`/`.img` 文件，是纯离线解包逆向；手上是一个活着的管理口和登录页，固件只是服务行为的对照物，主战场在请求构造。

**判读二**：`.pat` 的价值在根文件系统里的 PHP/CGI 与 `synoinfo.conf` 的默认值，题目多考认证与 API 越权；`.img` 的价值在 ext4 里的 `/etc/init.d` 与服务二进制，题目多考命令注入、后门脚本与硬编码密钥。

**判读三**：flag 只有三种落点——解包后 `grep` 即得、必须把服务跑起来打请求才吐、封在加密卷里要还原密钥。先判断属于哪一种，再决定要不要为第二层包和加密段付出时间。

**判读四**：`binwalk` 认签名不认偏移，NAS 固件几乎都给载荷套了厂商头，所以「分解出 0 个文件」是常态而非坏包，下一步必须手工扫签名定位。

**判读五**：先确认给的是「出厂固件」还是「从设备 dump 出来的镜像」。前者结构规整、签名完整；后者常带 OOB、分区表残片与未擦除的用户数据，解包策略完全不同。

**信号一**：`xxd -l 0x100` 首行既不是 `hsqs` 也不是 `QNAP`，而 0x100 之后紧跟 `78 9C`，说明这是带 0x100 头的老式群晖包，下一步 `dd` 掉前 0x100 字节直接 inflate。

**信号二**：文件尾 256 字节里出现 ASCII 型号串（形如 `Synology_DS920+`），说明载荷未整体加密或只加密了前半段，下一步先 `strings -t x -n 16` 找 tar 边界再按 `ustar` 切段。

**信号三**：`binwalk -E` 的熵图在中段出现锯齿状平台而不是 7.99 的纯随机，说明是分块压缩而非加密，下一步按块长字段逐块解压再拼。

**信号四**：解包根目录同时有 `etc/synoinfo.conf`、`usr/syno/synoman`、`webapi`，判为群晖 rootfs；同时有 `etc/config/uLinux.conf`、`mnt/HDA_ROOT`、`cgi-bin/authLogin.cgi`，判为 QNAP。

**信号五**：目标开放 5000/5001 且 `/webapi/entry.cgi` 回 JSON，说明 DSM 的 WebAPI 面完整暴露，下一步枚举 `SYNO.API.Auth` 的 `version` 与未鉴权的 `api` 名。

**信号六**：端口表只有 5000 和 22，但固件里 `sshd_config` 写着 `PermitRootLogin yes`，说明 SSH 只是被服务管理器关了，下一步去 `synoservice` 的服务位和 `/etc/init.d` 的启动顺序里找开关。

## 核心知识点

### 1. 固件容器：`.pat`、`.img`、裸镜像与手工定位

NAS 固件的第一现场永远是前 0x200 字节。群晖 `.pat` 是 0x100 字节厂商头加随后载荷，头的字段名在公开工具里统一叫 `magic`/`version`/`checksum`/`size`，但宽度与顺序逐 DSM 版本变化，读之前先用 `xxd -l 0x100` 对齐，别套用别版本的常量去校验。

```
0x00  magic       32 位常量，不同主版本取值不同
0x04  version     构建号，与文件名里的 build 数字对应
0x08  checksum    头部自校验，改任何偏移后必须重算
0x0C  size        64 位，解包后 tar 的字节长度
0x14  offset      载荷起点，常见 0x100 或 0x200
0x80  cipher      非零表示 0x100 之后是加密段而非 zlib
```

载荷正常情况下是 `78 9C` 开头的 zlib 流，deflate 展开后是一个 tar，文件名形如 `Synology_<model>_<build>.tar`。老机型是明文 tar，新机型在 tar 外包一层 AES，密钥来自型号与构建号派生的常量，硬编码在官方升级工具的校验脚本里，逆向该工具比爆破快得多。

QNAP 的 `.img` 以 ASCII `QNAP` 起头，头里带型号、构建号与 md5，之后是分块 zlib：每块先 4 字节长度再跟一块 `78 9C` 流，逐块 inflate 拼出 ext4 镜像；`.qfix` 是 Qfinder 用的升级封装，外层是 tar.gz，里面再套一段签名块，往往只需跳过签名取 tar 即可。

TrueNAS、OpenMediaVault 一类多半没有私有头，直接就是裸 `hsqs` 的 squashfs、ext4 镜像，甚至一个带 iso9660 的安装 ISO。这类包 `binwalk` 能中，但「命中」不等于「解对」，同一偏移可能同时有内层压缩的假阳性。

`binwalk -e` 命不中时的下一步是手写签名扫描：`grep -aob` 比签名表可靠，把 `hsqs`、`UBI#`、`070701`、`XZ` 全部标出来，再按偏移从小到大逐个切；偏移不是 2 的幂或不在 512 边界上是家常便饭，`unsquashfs -o` 就是为这种非对齐偏移准备的。

还有一个反向校验：把 `cipher` 字段与文件熵图对照，字段非零但熵图平坦，说明所谓「加密段」其实只是压缩，先按 zlib 试一遍再决定要不要动密钥。

### 2. 解包链：squashfs、ubifs 与 cpio 三套动作

NAS rootfs 极少是单一体，典型组合是「uImage 内核 + 一个 squashfs 根 + 一个 ubifs 数据分区 + 一个 cpio initramfs」。先把每个签名都标出来再动手，按偏移从小到大处理，否则很容易拿错段。

```
grep -aob $'\x68\x73\x71\x73' fw.bin   # hsqs: squashfs
grep -aob 'UBI#'              fw.bin   # ubifs 镜像
grep -aob '070701'            fw.bin   # newc cpio
grep -aob $'\xFD7zXZ\x00'     fw.bin   # XZ 压缩内核
grep -aob $'\x1F\x8B\x08'     fw.bin   # gzip 段
```

`squashfs` 用 `unsquashfs -o <offset> -d rootfs fw.bin`，`-o` 吃的是相对文件头的绝对偏移；压缩算法由 superblock 自描述，但 xz/lz4/zstd 分别要求工具编译时带对应库，报 `Unsupported compressor` 是工具缺能力，不是镜像坏了。

`ubifs` 不能直接解，先 `ubireader_extract_images -o ubi fw.bin` 拆出 `*.ubifs`，再 `ubireader_extract_files -o rootfs ubi/*.ubifs` 出目录树；若报 `bad magic`，多半是整个 NAND dump 带 OOB 数据，按 2048 或 4096 页大小对齐、每页尾部剥 64 或 128 字节后再试。

`cpio` 的 newc 格式以 `070701` 起头，`cpio -idmv --no-absolute-filenames -D out < initrd`；注意 newc 里文件名长度、文件大小都是 8 位十六进制字符而非十进制，手工解析时按字符读而不是按整数读。

同一个 `hsqs` 可能在固件里出现两次：一次是内核 initramfs 内的临时根，一次是尾部真正的根分区。用 `unsquashfs -s` 看 `inode count` 与 `block size` 区分，inode 数多的那个才是主根。

最后用 `/etc/fstab` 与 initramfs 里的 `mount` 调用把分区和挂载点对齐：很多配置在数据分区而不是根分区，只解根分区会以为「配置文件不存在」，其实是找错了层。

解完先做一次自检：`du -sh` 与 superblock 的 `bytes used` 对不上，说明 `-o` 偏移偏了几个块，往里再挪 0x4000 重试往往就对了。

### 3. 初始化、默认凭据与服务开关

启动链决定「改什么能生效」，先看清楚谁在什么时候拉起谁，再决定改动放在哪一层。

- **群晖的启动顺序**：`/etc/init.d/rcS` 之后按 `/etc/synoinfo.conf` 的服务位拉起进程，`support_sshd="yes"` 只表示型号允许 SSH，不代表已启用。
- **群晖的服务开关**：运行态由 `synoservice` 维护，`synoservice --enable sshd` 加 `--restart sshd` 才生效；只改 `/etc/ssh/sshd_config` 会被下次 `rcS` 覆盖。
- **QNAP 的持久化点**：DOM 分区上的 `/mnt/HDA_ROOT/.config/autorun.sh` 每次启动都被执行，是最干净的持久化位置，CTF 里也常作为既有后门出现。
- **QNAP 的配置中心**：`/etc/config/uLinux.conf` 存放服务开关与系统参数，改完要重启对应服务，光改文件不重载进程等于没改。
- **账号面与口令面**：`/etc/passwd` 只有账号，哈希在 `/etc/shadow`；群晖的 `admin` 是 `$6$` SHA-512，老固件是 `$1$` md5crypt。
- **默认口令**：QNAP 老固件 `admin/admin` 直接可登，新固件首启强制改密；群晖老机型默认口令与序列号相关，某些型号干脆固定 `admin`。
- **非标准哈希**：廉价 NAS 常在 CGI 里自做异或、base64 或 `md5(盐|明文)`，`john` 不认识这种格式，先用 `strings` 找比较函数再判断。
- **只读根**：DSM 7 部分机型的根分区是只读镜像，改动要落到 overlay 或直接重打包，别指望就地写文件。
- **权限前提**：DSM 的 `synoscgi` 与 nginx worker 以 `root` 运行，走 `/webapi` 的路径穿越或命令拼接等价于 root RCE；QNAP 的 `authLogin.cgi` 同样由高权限进程拉起。
- **时间线佐证**：`ls -l --time-style=full-iso /etc/init.d` 的 mtime 与构建号对齐，能区分哪些脚本是厂商原生的、哪些是出题人塞进去的。
- **判定落地**：看到服务进程属主是 `root`，就别再纠结提权，把目标直接定为读 `/etc/shadow` 或往 `/etc/init.d` 写脚本。

### 4. Web 管理面：`entry.cgi`、`authLogin.cgi` 与备份 API

DSM 的 Web 面全部收敛到 `/webapi/entry.cgi`，认证走 `SYNO.API.Auth`：`method=login` 带 `account`/`passwd`/`session`/`format`，成功返回 `sid`，之后请求要么带 `_sid` 查询参数，要么带 `id` cookie，写操作还要带 `SynoToken` 头过 CSRF。

```
GET /webapi/entry.cgi?api=SYNO.API.Auth&version=6&method=login
    &account=admin&passwd=<pwd>&session=webui&format=cookie
→ {"data":{"sid":"...","synotoken":"..."},"success":true}
```

- **`version` 是分水岭**：同一 `method` 在 version 1 与 6 下的参数校验、错误码、返回结构都不同，遇到 400 先降版本重试。
- **`api` 名就是攻击面清单**：`strings entry.cgi | grep -o 'SYNO\.[A-Za-z.]*'` 能拉出全部可调接口，比读官方文档快得多。
- **QNAP 的认证面**：`/cgi-bin/authLogin.cgi` 收 `user` 与 `passwd`，但 `passwd` 是明文口令先 base64 再 URL 编码，不是哈希；成功回 XML，里面带 `auth_sid`。
- **QNAP 的会话**：后续请求带 `SID` cookie 或 `sid` 参数；`/cgi-bin/QTS.cgi` 用 `subfunc` 分发子功能，白名单常年缺失。
- **备份 API 是洞最多的地方**：`SYNO.Backup.*`、`SYNO.FileStation.List`、`SYNO.FileStation.Upload` 普遍收 `path`/`dest_folder`/`folder_path` 参数。
- **路径穿越的三种形态**：`../` 直接穿越、软链接跟穿（先建链接再读）、以及把路径拼进 `rsync`/`tar` 命令行的参数注入。
- **授权错位**：`entry.cgi` 只查 `_sid` 是否存在，具体 `api` 服务不再查权限，低权 `sid` 能调管理员接口；枚举 `api` 比爆破口令高效。
- **响应差异**：未鉴权通常回 `{"error":{"code":119}}`，拿到 `sid` 后同一请求回 `success:true`，这个差异是判断鉴权是否真被执行的最快方式。
- **CSRF 与 `_sid` 的优先级**：部分版本里只要带 `_sid` 而 `SynoToken` 为空就直接放行写操作，抓包对比带与不带的结果即可确认。

### 5. 认证与鉴权缺陷：参数面、会话面与逻辑越权

认证与鉴权要分开看：前者证明「你是 admin」，后者证明「你被允许做这件事」，NAS 固件里出错的大多是后者。

- **口令溢出**：`SYNO.API.Auth` 的 `account`/`passwd` 历史上无长度上限，超长口令在 md5crypt 的栈缓冲上溢出，登录口即 RCE。
- **`did` 可伪造**：设备标识只做 base64，服务端把它当第二因素时直接伪造，绕过「新设备二次验证」。
- **`session` 常量**：多个版本的 `session` 取值来自固定枚举，除 `webui` 之外的值可能绕过单会话限制。
- **`_sid` 校验缺失**：诊断、日志、`SYNO.Core.*` 一类端点匿名 GET 就回数据，判据是拿掉 cookie 后响应体只少了「未登录」文案。
- **端口分离绕过**：5000 走会话、5001 的某些 `/webapi` 走 Basic 或干脆不鉴权，扫描时 80/5000/5001 都要试。
- **只在前端隐藏**：UI 里普通用户看不到「创建用户」「装套件」「计划任务」，对应 `api` 与 `method` 仍可直连，重放即越权。
- **QNAP 参数注入**：`authLogin.cgi` 的 `user` 会进日志与 shell，`QTS.cgi` 的 `subfunc` 缺白名单，`;`、`$()`、反引号都能拼接。
- **错误码泄漏**：`101` 是参数错、`103` 是会话失效、`119` 是未登录，错误码的差异能区分「接口存在但拒绝」与「接口根本不存在」。
- **时序枚举**：用户名不存在时服务端仍算一次假哈希再返回，毫秒级时序差足够枚举账号，比响正文更稳。
- **`passwd` 编码差异**：DSM 收明文、QNAP 收 base64，混用会一直回 `400`，先确认编码再谈绕过。
- **布尔差分**：同一 `api` 分别用存在与不存在的方法名各打一次，错误码不同即说明分发在鉴权之前，可据此枚举全部 `method`。
- **判据**：注入用 `; sleep 5` 看延迟或用 `;id` 看回显，别凭一次 500 就下结论；越权用低权 `sid` 调管理员 `api` 看 `success` 字段。

### 6. 数据与恢复：mdadm、LVM 与私有加密卷

取证顺序只有一条铁律：先 `dd` 全盘镜像再操作，永远不要在原盘上 `mdadm --assemble` 或 `fsck`。

- **镜像**：`dd if=/dev/sdb of=disk.img bs=1M conv=noerror,sync`，之后所有动作都在镜像上做，原盘只读保留。
- **超级块版本**：`0.90` 在成员盘末尾 64 KiB 内且无 UUID；`1.0` 在末尾、`1.1` 在盘首、`1.2` 在盘首 4 KiB 处，偏移全不同。
- **组阵列**：`mdadm --assemble --scan --force --readonly`；认不到成员时用 `mdadm --build /dev/md0 --level=5 --raid-devices=4 --chunk=64` 硬组。
- **几何验证**：`--examine` 的 `Array UUID`、`Create Time`、`Data Offset` 在各成员上必须一致，不一致就是拼错了盘。
- **RAID 5 缺盘**：少一块时用 `--assume-clean --force` 组出降级阵列先读，缺的块按校验重算，别急着重写。
- **LVM**：`pvscan`、`vgchange -ay`、`lvscan`；报 `No PV found` 时用 `--config 'devices/scan=/dev/md0'` 指到阵列设备上。
- **标准 LUKS**：卷首 6 字节 `4C 55 4B 53 BA BE`，`cryptsetup luksDump` 能读槽位，`cryptsetup open --key-file` 直接开。
- **私有 dm-crypt**：群晖共享文件夹加密用私有头，`luksDump` 报 `not a valid LUKS device`，密钥槽布局要按固件里的 `cryptsetup` 变体逆向。
- **ecryptfs**：`ecryptfs-add-passphrase` 加 `mount -t ecryptfs`，参数在 `/root/.ecryptfs` 或用户主目录的配置文件里。
- **只读挂载**：`losetup -r` 或 `mount -o ro,norecovery`，带日志的文件系统被写过一次就可能丢掉恢复所需的元数据。
- **顺序**：先组阵列、再激活 LVM、最后解密卷，跳过任何一步都会拿到「不认识的超级块」。

## 攻击链与解题流程

### Step 1：容器识别与切段

**目的**：确定载荷起点、是否加密、有几段，避免把厂商头当坏包直接放弃。
**命令**：`xxd -l 0x120 fw.pat; binwalk -E fw.pat; grep -aob $'\x68\x73\x71\x73' fw.pat`
**失败分支**：熵图全高且无任何签名，说明整包加密，转去 `strings -t x -n 8` 找 `ustar`、`Synology_`、`QNAP` 等明文锚点，或直接逆向官方升级工具的解密例程。

### Step 2：解包与 rootfs 画像

**目的**：拿到可 `grep` 的文件系统树，建立「这是什么系统、有哪些服务」的画像。
**命令**：`unsquashfs -o <off> -d rootfs fw.bin; ls rootfs/etc; cat rootfs/etc/synoinfo.conf rootfs/etc/config/uLinux.conf`
**失败分支**：`unsquashfs` 报压缩不支持就换带 lz4/zstd 的构建；偏移切错时会出现「能解但树是空的」，用 `unsquashfs -s` 读 superblock 的 `inode count` 与 `block size` 反证。

### Step 3：服务与入口定位

**目的**：找出真正处理请求的二进制或脚本，而不是把时间花在资源文件上。
**命令**：`find rootfs \( -name '*.cgi' -o -name 'entry.cgi' \) | head; grep -rl 'SYNO.API.Auth' rootfs/usr/syno; file rootfs/bin/busybox`
**失败分支**：CGI 是 stripped 且无符号，改用 `strings` 抓 API 名与错误文案定位函数，或直接在 QEMU 里起服务、边打请求边 `strace -f`。

### Step 4：认证面还原与利用

**目的**：把「登录—取 `sid`—调 API」这条链跑通，再逐条试越权与注入。
**命令**：`curl -s -c ck 'target:5000/webapi/entry.cgi?api=SYNO.API.Auth&version=6&method=login&account=admin&passwd=x&session=webui&format=cookie'`
**失败分支**：返回 `error.code=400` 就降 `version` 重试；返回 `403` 但页面能开说明走的是另一端口或需要 `SynoToken`，从浏览器抓包对齐头部再重放。

### Step 5：重打包与验证

**目的**：证明改动真的生效（改脚本、开后门、换密钥），而不是只改了本地文件。
**命令**：`mksquashfs rootfs new.sqfs -comp xz -b 128K -noappend; cmp -l old.sqfs new.sqfs | head`
**失败分支**：刷机后设备进恢复模式，说明校验和不匹配或文件系统选项与原镜像不同，回去对齐 `unsquashfs -s` 的全部字段，不要只对齐压缩算法。

## 常见变体与绕过

- **双段 `.pat`**：头 0x100 是明文、0x100 之后是 AES 段，判据是 0x100 处既非 `78 9C` 也非 `1F 8B`，而熵值瞬间到 7.99。
- **分块 zlib 大小端翻转**：`.img` 的块长字段被改成大端，判据是按小端读出的长度远大于文件剩余长度，解压直接报 `incomplete`。
- **嵌套 squashfs**：根镜像里还有一层 `hsqs`，判据是 `grep -aob 'hsqs'` 在 rootfs 内又命中一次，需要二次 `unsquashfs`。
- **带 OOB 的 NAND dump**：整片 dump 每页尾带 64 或 128 字节 ECC，判据是 `UBI#` 位置按页对齐总是差固定字节数。
- **cpio 里套 LZMA 内核**：initramfs 解出后 `file` 报 `LZMA compressed data`，判据是内核段开头为 `5D 00 00`。
- **QNAP `autorun.sh` 后门**：把命令写进 DOM 分区 `autorun.sh`，判据是 `/mnt/HDA_ROOT/.config/` 下有非官方签名脚本。
- **前端隐藏的管理 API**：UI 无入口但 `SYNO.Core.*` 可直调，判据是低权 `sid` 调管理员 API 返回 `success:true`。
- **私有 dm-crypt 头**：卷首不是 LUKS 而是厂商结构，判据是 `cryptsetup luksDump` 报 `not a valid LUKS device` 但扇区 0 明显非随机。

## 工具与脚本模板

    - `binwalk -eM --dd='.*' fw.pat`：粗扫并保留未识别块，先用它拿到偏移候选而不是最终产物
    - `xxd -l 0x200` / `hexdump -C -n 512`：对齐厂商头，确认 0x100 处是 `78 9C` 还是加密段
    - `grep -aob $'\x68\x73\x71\x73'`：手工定位 squashfs，绕开 binwalk 的签名表与假阳性
    - `unsquashfs -o <off> -d rootfs fw.bin`：按绝对偏移解 squashfs，比先 `dd` 再解少一次拷贝
    - `ubireader_extract_images` + `ubireader_extract_files`：ubifs 两段式解包，先出 ubi 镜像再出目录树
    - `cpio -idmv --no-absolute-filenames`：解 newc initramfs，防止镜像里的绝对路径覆盖宿主
    - `mksquashfs rootfs out.sqfs -comp xz -b 128K -noappend`：重打包，参数必须与 `unsquashfs -s` 的输出逐项对齐
    - `qemu-x86_64 -L rootfs` / `chroot rootfs`：跑起 CGI 做动态验证，比纯静态推断快得多
    - `cryptsetup luksDump` / `dmsetup table`：区分标准 LUKS 与私有头，前者能读槽位后者不能
    - `mdadm --examine` / `mdadm --build --level=5 --chunk=64`：读超级块并硬组阵列，几何靠它交叉验证
    - `curl -b ck --data-urlencode`：复现 WebAPI 会话，验证 `_sid` 与 `SynoToken` 两条校验各自的作用
    - `dmsetup table --showkeys` / `cryptsetup luksHeaderBackup`：导出私有卷映射表并备份头部，避免实验把唯一副本改坏

```
# 切头 -> inflate -> tar，不依赖 binwalk 的签名表
python3 - <<'PY'
import sys, zlib, tarfile, io
d = open(sys.argv[1], 'rb').read()
off = int.from_bytes(d[0x14:0x18], 'little') if d[0x14:0x18].strip(b'\0') else 0x100
raw = zlib.decompress(d[off:]) if d[off:off+2] == b'\x78\x9c' else d[off:]
tarfile.open(fileobj=io.BytesIO(raw)).extractall('rootfs')
PY
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `binwalk -e` 报分解出 0 个文件 | 载荷偏移不是 0，签名前有厂商头 | 手工 `grep -aob` 扫 `hsqs`/`UBI#` 拿绝对偏移再切 |
| `unsquashfs` 报 `Unsupported compressor` | 工具编译时没带 lz4/zstd | 换发行版包或自编 squashfs-tools，别怀疑镜像损坏 |
| `ubireader` 报 `bad magic` | 整个 NAND dump 含 OOB 数据 | 按 2048/4096 页大小对齐，每页尾剥 64/128 字节 |
| 登录成功但后续 API 全 401 | 缺 `SynoToken` 头或 `_sid` 放错位置 | 从登录响应取 `synotoken` 加进请求头，`_sid` 走 query |
| 加密卷 `cryptsetup` 认不出 | 私有 dm-crypt 头不是 LUKS | 先 `xxd -l 0x200` 确认头结构，按固件里的密钥槽取 key |
| `mdadm --assemble` 认不到成员 | 超级块 0.90/1.x 偏移不同或顺序错 | 先 `--examine` 确认版本，再 `--force` 或 `--build` |

- 验证：解包后 `file rootfs/bin/busybox` 的架构与目标一致、`readelf -h` 无量级错误，说明切段没切错。
- 验证：`grep -rl "SYNO.API.Auth" rootfs` 能命中处理请求的二进制，说明拿到的是可执行面而不是同类资源文件。
- 验证：`unsquashfs -s old.sqfs` 与 `unsquashfs -s new.sqfs` 的 block size、compressor、inode 数逐项相同，再刷回。
- 验证：`mdadm --examine` 输出的 `Array UUID`、`Create Time`、`Data Offset` 在全部成员盘上一致，才允许组装。
- 验证：命令注入用 `; sleep 5` 观察响应延迟或用 `;id` 看回显，不要只凭单次 500 就判定成功。

## 进阶方向

- `.pat` 里 AES 段的密钥派生：型号与构建号如何进入 KDF，官方升级工具的哪个函数负责解密。
- `synoscgi` 的 CGI 分发协议：除 `QUERY_STRING` 外还认哪些 `HTTP_` 头，`_sid` 与 `SynoToken` 分别在哪个环节校验。
- `SYNO.Backup` 的真实命令拼接路径：`rsync`/`tar` 的参数从哪个结构体取值，能否注入选项。
- ubifs 的 LEB 与 lprops 结构：镜像损坏时如何手工重建超级块并挂载。
- QNAP `.qfix` 的签名链与降级包校验：能否用旧版签名包装新版载荷。
- 私有 dm-crypt 卷头的密钥槽布局：多个共享文件夹是否共用主密钥，密钥存哪。
- mdadm 1.x 元数据与 `bitmap` 文件：RAID 重建后如何判断数据偏移而不是按 chunk 猜。
- DSM 7 的只读根与 overlay 叠加：改动落在哪一层、为何升级后整段丢失。

## 参考来源

- Synology DSM 固件升级包与 `.pat` 容器格式说明
- QNAP QTS 固件映像与 `.qfix` 升级封装结构
- Linux 内核文档中的 squashfs、ubifs 与 initramfs 章节
- ubi_reader 与 squashfs-tools 的手册页
- mdadm 手册中 0.90 与 1.x 超级块偏移的说明
- cryptsetup 与 LUKS 磁盘格式规范
