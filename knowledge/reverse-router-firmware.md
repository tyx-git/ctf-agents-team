---
title: "CTF Reverse - 路由器固件逆向：Web 服务、NVRAM 与加密包"
categories: ["reverse"]
topics:
  - "固件容器与加密包解包"
  - "Web 服务二进制与 CGI 分发"
  - "NVRAM 键表与启动脚本"
  - "QEMU 模拟与重打包验证"
signals:
  - "固件首字节为 HDR0（TRX）或 0x2A23245E 头，字符串中有 TP-LINK、D-Link、NETGEAR"
  - "binwalk 报 TRX firmware header、uImage、squashfs 或 CramFS 签名"
  - "解包后存在 /etc/nvram.default、/sbin/rc、/usr/sbin/httpd、/www/"
  - "/bin/busybox 是 MIPS32 小端 ELF，file 报 MIPS32 LSB executable"
  - "固件尾部有 0x100 字节高熵 blob、CS 签名头或 encrpted_img 字样"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 路由器固件逆向：Web 服务、NVRAM 与加密包

> **适用版本**：binwalk 2.3.4 与 3.x、squashfs-tools 4.6、firmware-mod-kit 滚动版、FirmAE 与 firmadyne 主干、QEMU 8.x 用户态、Ghidra 11.x；厂商私有头逐型号变化，偏移需实测
> **最后更新**：2026-12-10
> **覆盖**：家用路由器固件从容器识别、解包还原、Web 服务与 NVRAM 分析到 QEMU 动态验证的完整逆向路线，含 TRX/Netgear/D-Link 加密包处理
> **参考**：binwalk 官方 wiki、squashfs-tools 源码、OpenWrt 镜像文档、FirmAE 论文与仓库、firmware-mod-kit 说明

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

**信号一：容器头就是第一现场**：路由固件几乎都以容器开头，`xxd -l 0x40` 首行出现 `48 44 52 30`（ASCII `HDR0`）即 TRX，出现 `5E 24 23 2A` 即 Netgear 的 `0x2A23245E` 头。若首字节是 `27 05 19 56`（`IH_MAGIC`，大端）则是 uImage，64 字节头后才是压缩内核。三者对应三套完全不同的切段逻辑，先定容器再谈解包。

**信号二：解包后的目录画像**：能 `file` 出 `bin/busybox` 为 MIPS32 小端，且 `etc/nvram.default`、`sbin/rc`、`usr/sbin/httpd`、`www/` 同时存在，基本可判定是 Broadcom/MediaTek 系的家用路由固件。这类固件的 Web 逻辑不在脚本里，而在一个 stripped 的 `httpd` 里，逆向重点立刻转向该二进制。

**信号三：加密与签名残留**：`binwalk -E` 熵曲线在某个偏移突然从 7.x 跳到 7.99，且该处没有已知签名；或文件尾部固定有 0x100 字节高熵块、`CS` 开头的签名头、`encrpted_img` 字符串。这三种是固件包被整体或分段加密的直接证据，必须先解包再谈文件系统。

**信号四：题型收敛**：路由器题通常只有五类落点——硬编码凭据、CGI 命令注入、`nvram` 注入、升级包校验绕过、隐藏后门账号。先判断 flag 是躺在文件系统里（解包即可 `grep`），还是只存在于服务运行期（必须起 QEMU 打请求），这决定后面走静态还是动态主线。

## 核心知识点

### 1. 固件容器：TRX、Netgear、D-Link 与 uImage

TRX 是 28 字节头加多段载荷，字段顺序固定，段偏移为相对包首的绝对地址，常见三段：loader、linux 内核、rootfs。头里的 `flags`/`version` 两个 16 位字段厂商常自行解释，某些机型把段号写成 `0x0A`，不要当成固定常量校验。

```
0x00  magic     "HDR0"
0x04  len       整包长度（含头）
0x08  crc32     从 0x0C 起算
0x0C  flags     2 字节
0x0E  version   2 字节
0x10  offset[3] loader / linux / rootfs
```

切段前先验自洽：`offset[0]` 通常等于 0x1C，三个偏移递增且都小于 `len`。若 `offset[0]` 不是 0x1C，说明头部比 28 字节长，存在厂商扩展字段，要按首段真实签名的位置反推头长，别直接按 0x1C 硬切。

Netgear 的 `0x2A23245E` 头后跟 board_id、版本与载荷长度，body 用头字段派生的 key 做 XOR 或简单流加密；`board_id` 往往就是密钥种子，跨型号刷机解不开多半卡在这里。D-Link 的 `encrpted_img`（厂商拼写如此）后接 4 字节长度，密钥常与型号字符串绑定。uImage 是 64 字节头，`ih_size`、`ih_load`、`ih_ep` 决定解压后加载地址，`ih_hcrc` 只校验头本身，`ih_dcrc` 才是载荷校验。

**判据**：`len` 与文件大小相差不足 0x1000 说明头部可信；差得远则先找尾部追加块，那往往就是签名或第二段固件。

### 2. 解包链：先切段，再还原文件系统

`binwalk -eM` 能递归提取，但它对 TRX 只做粗切，段间填充与对齐常导致偏移错位。稳妥做法是读头拿 offset，用 `dd` 按段切出，再对每段单独 `binwalk`；确认是 squashfs 后 `unsquashfs`，CramFS 用 `cramfsck -x`，JFFS2 用 `jefferson`，UBI 用 `ubireader_extract_files`。

    binwalk -eM firmware.bin
    dd if=firmware.bin of=rootfs.sqsh bs=1 skip=$((0x1C))
    unsquashfs -d rootfs rootfs.sqsh
    binwalk -E firmware.bin

加密包不要硬啃：先在 `rcS`、升级处理函数、`lib*.so` 中找 `decrypt`/`xor`/`aes` 字样，或直接在二进制里找与密文等长的常量表，用已知明文（squashfs 的 `hsqs`）反推 key 最省时间。

熵值能区分压缩与加密：7.2–7.6 多是压缩，接近 8.0 才是加密；把高压缩比误判成加密，会把一条 `unsquashfs` 就能解决的路走成逆向解密。非标准块大小或 lzma 压缩的 squashfs 用 `sasquatch` 兜底，它比官方工具多认几种变体。

段与段之间常夹 0x1000 对齐填充或 0xFF 空白，`binwalk` 会把这些填充算进上一段长度。切段时以 `offset[i+1] - offset[i]` 为准，再用 `len` 校验，否则会把填充当数据喂给 `unsquashfs`。

**判据**：`unsquashfs` 报 `Bad magic` 说明切偏了，把 skip 前后各挪 0x10 再试；解出目录但 `bin/` 为空，说明切到了内核段。

### 3. Web 服务二进制：分发表就是入口

家用固件的 Web 服务多为 goahead、lighttpd 或厂商自研 httpd。goahead 用 `websDefineHandler`/`websFormDefine` 把 URI 注册到函数指针表，表附近就是全部可用接口；lighttpd 走 `mod_cgi`，重点在 `cgi-bin` 白名单与 `.cgi` 后缀映射；自研 httpd 常见 `sprintf`/`strcpy` 把 `Content-Length`、`Cookie`、`SOAPAction` 拼到栈缓冲区。

```
// goahead 风格：URI 到 handler 的静态分发表
{ "login",   form_login   },
{ "upgrade", form_upgrade },
{ "diag",    form_diag    },
```

定位手法是先 `strings` 拿 URI 与错误串，再在 Ghidra 里对这些字符串取交叉引用，回溯到 handler 的参数来源。凡是从 socket 读进固定长度栈数组、又只检查上限不检查下界的，优先怀疑栈溢出；凡是把参数拼进 `system`/`popen` 的，优先怀疑命令注入。

鉴权分支要一并看：`Authorization`、`Cookie: sessionid` 的比较若散落在各 handler 而非统一入口，常能用 `../` 路径、大小写变形或空字节绕过。部分固件把管理员判断写成 `strstr(uri, "admin")`，换成 `/ADMIN` 或 `/admin/..%2f` 就失效。

看溢出先看栈帧：MIPS 函数开头常见 `addiu $sp, -N`，溢出偏移就是 `N - 保存的 $ra/$s* 大小`，反编译里表现为固定长度 `char buf[N]`。缓冲区若是全局 `.bss` 而非栈，多半是越界写或格式化串，不是返回地址覆盖。

**判据**：`strings -el httpd | grep -i cgi` 能出中文或 UTF-16 提示串，说明是深度定制固件，字符串表就是功能地图；`readelf -h` 确认 MIPS32 LSB 与入口地址后，再决定用 Ghidra 还是 IDA 的 MIPS 模块。

### 4. NVRAM 与启动脚本：默认值在文件，覆盖在脚本

NVRAM 是 key=value 的持久存储，用户态通过 `nvram get <key>`、`nvram set`、`nvram commit` 访问，底层是 flash 上一段带 CRC 的配置分区。键的全集来自 `/etc/nvram.default` 与二进制里的字符串常量；`/etc/init.d/rcS` 按序执行，通常先 `nvram boot` 恢复默认，再拉起 `httpd`、`miniupnpd`、`telnetd`。

    nvram boot              # 默认值装入运行态
    nvram get http_passwd
    nvram set telnet_enable=1
    nvram commit            # 写回 flash 配置分区

默认口令在 `/etc/passwd`、`/etc/shadow` 或 nvram 的 `http_passwd`、`admin_password` 键里；UPnP 行为由 `miniupnpd` 与 `/etc/upnpd.conf` 决定，`secure_mode`、`allow 1024-65535` 这类行值得逐条看，它们决定外网能否直接打到内网端口。

启动顺序是判断"哪份配置最终生效"的唯一依据：`rcS` 里后执行的 `nvram set` 会覆盖 `nvram.default` 的初值，所以要以脚本跑完后的值为准，而不是只看默认文件。

键名有长度上限（常见 16–32 字节），超长 key 会被 `nvram set` 截断；构造注入串时先确认截断后的尾巴还能不能闭合引号或拼出命令，否则 payload 在提交阶段就废了。

`nvram commit` 才写 flash，只 `set` 不 `commit` 的重启即失效；但 Web 后端往往直接读运行态内存，所以运行期注入只需 `set`，持久化后门才需要 `commit`。

**判据**：`grep -r "nvram get" etc/ | sort -u` 能拿到脚本侧键全集，再与 `strings httpd` 的键取交集，交集就是 Web 真正读写的配置面。

### 5. 动态验证：QEMU 用户态先跑通，再上全模拟

用户态模拟最快：`qemu-mipsel -L ./rootfs ./rootfs/usr/sbin/httpd`，`-L` 指向 rootfs 根，动态链接器与 `lib/` 就都能找到。缺 `/dev/nvram` 会 `ENOENT`，用 `-strace` 看具体 open 路径，必要时 `mknod` 补节点或用 `LD_PRELOAD` 打桩。

    mknod ./rootfs/dev/nvram c 90 0
    qemu-mipsel -L ./rootfs -strace ./rootfs/usr/sbin/httpd -h /www -p 80
    curl -v http://127.0.0.1/cgi-bin/login

`-L` 的语义是"把 rootfs 根拼到 ELF 里的 interp 路径前"，若 `readelf -l` 显示 interp 为 `/lib/ld-uClibc.so.0`，就必须有 `rootfs/lib/ld-uClibc.so.0`；缺 `NEEDED` 库用 `readelf -d` 列出来再逐个补，别指望系统库能兼容 uClibc。

改完文件用 firmware-mod-kit 重打包，注意重算 TRX 的 `crc32` 与段长；`build-firmware.sh` 默认按原分区表回填，换块大小不同的机型会失败，此时只能手工拼段。

全模拟用 FirmAE/firmadyne：它自带内核与网络命名空间，能直接给 Web 服务分配 IP，比手工拼 `qemu-system-mipsel` 省事。判据是 `curl -v http://127.0.0.1/` 返回厂商登录页；若 404，先查 httpd 的 `-h` 文档根参数是否指向 `/www`。

FirmAE 跑不通的常见原因是固件要求特定 flash 布局或 `nvram` 分区，此时看它生成的 `scratch/*/qemu.final.serial.log`，里面通常有内核 panic 或 `init` 退出的第一现场。

**判据**：`curl -o /dev/null -w "%{http_code}"` 拿到 200/401 才算服务真正起来；只有 404 通常是文档根或 URI 前缀不匹配，不是模拟失败。

### 6. 常见题型：五类落点

硬编码凭据靠 `strings` 加交叉引用，重点看 `admin`、`root`、`password`、`token` 附近的赋值语句；CGI 命令注入看 `system`/`popen` 前的拼接，`;`、`|`、`$()`、反引号是否被过滤；`nvram` 注入看 `set` 的值是否最终进了 shell 或 `eval`。

升级包校验绕过分两种：只比 CRC 的，改完重算即可；带 RSA/ECDSA 签名的，要找 `verify` 返回值并 patch 成恒真，或改从调试口刷入。隐藏后门账号多在 `/etc/passwd` 追加行、`rcS` 里写死的 `telnetd -l /bin/sh`，或 httpd 里一个把 `Cookie` 当口令用的 magic 参数。

判断顺序建议：先 `grep -ri flag rootfs/`，命中就是纯解包题；不命中再看 Web 鉴权分支，最后才考虑内存破坏利用。多数路由器题止步于第二步，过早进入 ROP 会浪费大半时间。

还有两类容易漏：flag 存在 nvram 值里，需要从 `/dev/nvram` 或 `nvram show` 的全量 dump 中按 key 找；flag 由服务在启动时写入 `/tmp` 或 `/var/run`，只在运行期存在，必须起模拟后读文件或打接口。

MIPS 上做栈溢出要注意指令缓存：写入 shellcode 后需 `cacheflush` 或跳回可执行段，且多数固件栈不可执行，实际路线是 ROP 到 `system` 或直接调 `execve`，先确认目标二进制有没有开 NX。

若附件只给固件而题面要求提交字符串，优先静态：解包后 `grep -ri` 与 `strings` 两轮就能覆盖大部分出题方式；只有文件系统里搜不到、题面又强调"设备在线"时才必须起模拟。

**判据**：`grep -c ":" etc/passwd` 与正常 busybox 镜像对比，多出的那一行通常就是后门；`grep -rn "telnetd\|/bin/sh" etc/` 能直接暴露调试入口。

## 攻击链与解题流程

整条链的耗时大头在 Step 1 与 Step 3：容器认错会白解一遍，handler 定位错会把时间耗在无关二进制上。下面假设 flag 在文件系统或运行期服务里，若题面明确要求写 exploit，再回到知识点 3 与 6 展开。

### Step 1：定容器与切段

**目的**：确认容器类型，拿到每段偏移与长度，避免盲切。
**命令**：`xxd -l 0x40 fw.bin`；`binwalk fw.bin`；`binwalk -E fw.bin`。
**失败分支**：首字节既非 `HDR0` 也非 `0x2A23245E` 且熵接近 8.0，转加密路线；只出 gzip，先 `zlib-flate` 解一层再扫。

### Step 2：还原 rootfs 并建画像

**目的**：拿到可 `grep`、可反编译的完整文件系统。
**命令**：`dd` 切段后 `unsquashfs -d rootfs rootfs.sqsh`；`file rootfs/bin/busybox`；`ls rootfs/{etc,www,sbin,usr/sbin}`。
**失败分支**：`Bad magic` 就前后挪偏移重试；解出空目录说明切到内核，回到 Step 1 读 offset 表。

### Step 3：定位 Web 服务与 handler

**目的**：把 URI 映射到函数，找到参数进入栈或命令的路径。
**命令**：`strings -n 6 rootfs/usr/sbin/httpd | grep -iE "cgi|soap|auth"`；Ghidra 载入后对 URI 取 xref。
**失败分支**：httpd 是脚本（lua/php），改看 `www/cgi-bin/` 与 `lighttpd.conf`；二进制被 UPX 压过先 `upx -d`。

### Step 4：查 NVRAM 键与凭据

**目的**：确认鉴权用的键、默认口令来源与可注入点。
**命令**：`cat rootfs/etc/nvram.default`；`grep -rn "nvram get" rootfs/etc/`；`cat rootfs/etc/passwd`。
**失败分支**：`nvram.default` 被裁掉，就从 httpd 的字符串常量反推键名；口令是 hash 就上 hashcat 对应模式。

### Step 5：QEMU 起服务动态验证

**目的**：让 Web 真正跑起来，验证注入或溢出，取运行期 flag。
**命令**：`qemu-mipsel -L ./rootfs ./rootfs/usr/sbin/httpd -h /www -p 80`；`curl -v http://127.0.0.1/cgi-bin/x`。
**失败分支**：缺库用 `-strace` 定位后补 `lib/`；仍失败改 FirmAE 全模拟，注意它需要 root 建网桥。

## 常见变体与绕过

- **整包加密无明文头**：TRX 头也被加密，`binwalk` 全无输出；从升级程序或 bootloader 里找解密例程，用已知 squashfs 魔数 `hsqs` 做已知明文攻击。
- **A/B 双镜像**：同一固件里两份 rootfs，改了一份设备仍启动旧版；按 `flags` 或镜像序号确认活动槽，两份都要改。
- **尾部 0x100 块不是加密**：那是签名或校验尾，去掉会导致升级被拒；保留原块，只改主体再重算 CRC。
- **非标准 squashfs**：块大小、压缩算法被改（lzma/lzo），官方 `unsquashfs` 报版本不支持；换 `sasquatch` 或 binwalk 自带解压器。
- **uImage 里套 FIT**：`IH_TYPE_FIT` 时 64 字节头后是设备树，节点里才是各镜像；先 `dumpimage -l` 列组件再逐个提。
- **Web 服务不是 httpd**：部分机型用 `lighttpd + lua` 或 `goahead`，逻辑在 `.so` 或 lua 脚本里；按 `/www` 的引用关系反查。
- **签名只在升级路径校验**：bootloader 不验、Web 升级验，改 rootfs 后只要绕过 `verify_firmware` 的返回值即可。
- **默认口令被 rcS 覆盖**：`nvram.default` 里的密码在启动时被 `nvram set` 改写；以 `rcS` 执行后的最终值为准。

## 工具与脚本模板

一键体检与切段：

    file fw.bin; ls -l fw.bin; xxd -l 0x40 fw.bin
    binwalk fw.bin | tee bw.txt
    binwalk -eM --dd='.*' fw.bin
    dd if=fw.bin of=seg1.bin bs=1 skip=$((0x1C)) count=$((0x200000))
    unsquashfs -d rootfs seg1.bin

字符串与交叉引用：

    strings -n 6 rootfs/usr/sbin/httpd > s.txt
    strings -el rootfs/usr/sbin/httpd | head -40
    objdump -d -m mips:isa32 rootfs/usr/sbin/httpd | head -80
    ghidraRun      # Import 时 Processor 选 MIPS:LE:32

QEMU 用户态起 Web：

    cp /usr/bin/qemu-mipsel ./rootfs/usr/bin/
    sudo chroot ./rootfs /usr/bin/qemu-mipsel -L / /usr/sbin/httpd -h /www
    qemu-mipsel -L ./rootfs -strace ./rootfs/usr/sbin/httpd

重打包与校验：

    extract-firmware.sh fw.bin
    build-firmware.sh -n rootfs
    # 段长变化后同步改 0x04 的 len，再重算 0x08 的 crc32
    python3 -c "import zlib;d=open('new.bin','rb').read();print(hex(zlib.crc32(d[0x0C:])))"

全模拟：

    sudo ./run.sh -r <arch> fw.bin
    sudo ./sources/extractor/extractor.py -b <vendor> -sql 127.0.0.1 -nk fw.bin

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `unsquashfs` 报 Bad magic | TRX 头长度读错或段偏移未加头长 | 用 `xxd` 核对 offset 表，skip 前后各试 0x10 |
| `binwalk -e` 只出一个 gzip | 外层是压缩容器，内层才是固件 | 先解压再扫，别在同一文件上反复递归 |
| 解出 rootfs 但 `bin/busybox` 是 0 字节 | 切到了内核段或填充区 | 看段表第三段，按 `offset[2]` 重切 |
| QEMU 报 `No such file or directory` | 缺 MIPS 动态链接器或 `lib/` 路径错 | `-L` 指向 rootfs 根，`file` 确认 interp 路径 |
| httpd 起不来但无报错 | 依赖 `/dev/nvram`、`/tmp` 或网卡 ioctl | `-strace` 看最后一次 open/ioctl，用桩替换 |
| 改完固件刷入变砖 | CRC 或签名未重算，或改了只读 squashfs 的 inode 表 | 只改文件内容不动结构，重打包后校验长度与 CRC |

**验证要点**：每次改动前留一份原始镜像，重打包后用 `binwalk` 与新包对比段表；QEMU 起来后先访问首页再打接口，确认服务不是半启动状态。判据以"返回预期状态码且页面内容对得上"为准，不以进程存在为准。

## 进阶方向

- 逆向厂商的升级协议，抓 `curl`/`wget` 请求还原签名算法，做离线伪造包。
- 用 angr 或 Unicorn 对单个 handler 做符号执行，自动求命令注入的可行输入。
- 研究 `miniupnpd` 与 `dnsmasq` 在旧固件里的配置注入面，串成无鉴权 RCE 链。
- 对 MIPS 大端机型补一套 `qemu-mips` 工具链，注意 `$gp` 与延迟槽对反编译的影响。
- 用 FirmAE 的批量模式跑固件语料，统计 httpd 家族与已知漏洞的对应关系。
- 用差分刷机法定位 nvram 键的语义：单键改动后对比 Web 行为，逐步建出键到功能的映射表。

## 参考来源

- binwalk 官方 wiki 与源码中的签名表（`magic` 目录）
- squashfs-tools 源码与 squashfs 格式文档
- OpenWrt 镜像与 TRX 格式说明、Broadcom 参考设计资料
- FirmAE 论文与 firmadyne 仓库的模拟架构说明
- firmware-mod-kit 的 extract/build 脚本与重打包流程
- Ghidra 官方文档中 MIPS 处理器模块与反编译器说明