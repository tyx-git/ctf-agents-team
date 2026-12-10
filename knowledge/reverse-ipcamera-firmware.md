---
title: "CTF Reverse - 网络摄像头固件：私有协议与 P2P 逆向"
categories: ["reverse"]
topics:
  - "IPC 固件"
  - "私有协议"
  - "P2P 穿透"
  - "固件解密"
signals:
  - "strings 命中 dvrdvs、hikvision、dahua、IPC、DVRIP、DHIP 或 onvif 等字符串"
  - "配置或 httpd 常量中出现 37777、34567、8000 端口"
  - "解包后 /usr/bin/ 下有 dvr、Sofia、netsurveillance 等私有守护进程"
  - "固件尾部有 0x100 字节 CS 签名段，或头部出现 0x04030201 标记"
  - "binwalk 只切出高熵加密块、没有 squashfs 签名，熵曲线贴近 8.0"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 网络摄像头固件：私有协议与 P2P 逆向

> **适用版本**：binwalk 2.3.x 与 3.x、squashfs-tools 4.x、QEMU 用户态 8.x、Ghidra 11.x、Wireshark 4.x；海康 DAV、大华 DH 头、XiongMai 与 Sofia 三代格式差异大，偏移以实测为准
> **最后更新**：2026-12-10
> **覆盖**：IPC 固件从容器识别、加密头解密、SoC 架构判定到 DVRIP 与 DHIP 协议还原、P2P 信令分析的完整逆向路线
> **参考**：hiktools 文档、OpenIPC 的 python-dvr 与 python-dhip 仓库、DahuaWiki、binwalk wiki、Wireshark 显示过滤器文档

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

**信号一：字符串与端口先定家族**：`strings -n 6 fw.bin | grep -iE "dvrdvs|hikvision|dahua|IPC|DVRIP|DHIP|onvif"` 一次就能把固件分成海康、大华与 XiongMai/Sofia 三条路线；配置或 httpd 常量里同时出现 `37777`、`34567`、`8000`，说明固件同时带 Web、私有协议与 SDK 三套入口。端口本身就是家族指纹：`37777` 多为大华 DVRIP，`34567` 是 XiongMai 的 NetSurveillance/Sofia，`8000` 是海康 SDK，`554` 是 RTSP。命中任一字符串就不必先解包，直接按家族取对应的解密与协议资料。

**信号二：目录画像把固件切成“Web 壳 + 协议核”**：解包后 `/usr/bin/dvr`、`/usr/bin/Sofia`、`/usr/bin/netsurveillance` 这类命名说明业务逻辑在单个 stripped 守护进程里，Web 只是薄壳。看到 `lighttpd.conf`、`goahead`、`boa` 与 `www/cgi-bin` 同时存在，重点应立刻转到 CGI 与私有协议二进制，而不是继续翻网页模板。

**信号三：头与尾决定能不能解包**：首 0x100 字节出现 `dvrdvs`（`64 76 72 64 76 73`）或 `DH` 加 `01 02 03 04`（小端即 `0x04030201`），说明是厂商私有容器而不是裸 squashfs；尾部固定 0x100 字节、以 `CS` 开头的块是签名或校验段，改动主体后必须一并处理。`binwalk` 对这些包通常只报一个高熵块，别当成“解包失败”，那是加密层还在。

**信号四：先判断答题面**：IPC 题基本落在四处——登录算法、协议解析越界、硬编码凭据、固件内私钥与证书。先 `grep -ri flag rootfs/` 确认 flag 是否随包躺在文件系统里；不在，再决定是复现登录（写客户端）还是打协议解析（构造畸形帧），两条主线需要的证据完全不同。

## 核心知识点

### 1. IPC 架构：SoC + 双分区 + Web 壳 + 协议核

IPC 不是小型 Linux 服务器，而是三段式：SoC、双分区 flash、一个 Web 壳加若干私有协议守护进程。SoC 决定指令集：海思（Hi3516/Hi3519 系）与安霸、GrainMedia 多为 ARMv7，老的 XiongMai 与部分国产方案是 MIPS；`file rootfs/bin/busybox` 是第一个要跑的命令，它直接决定后面用 `qemu-arm` 还是 `qemu-mipsel`。

flash 通常分 uboot、kernel、rootfs（squashfs 或 cramfs）、config（jffs2/ubi）与备份槽；升级先写非活动槽再翻标志位，所以“只改一份就刷”的题会在重启后回滚——要么两份都改，要么改槽标志。`/etc/init.d/rcS` 决定谁先启动、带什么参数，参数里常藏着配置目录与监听端口。

业务不在 Web 页面上，而在 `/usr/bin` 的守护进程：大华 `dvr` 监听 37777，XiongMai 的 `Sofia` 与 `netsurveillance` 对应 34567 与 Web/CGI，海康由 SDK 侧进程监听 8000。判据是三者自洽：`file` 出架构、`cat rcS` 出启动顺序、`strings` 出端口常量，对不上就说明还没找到真正的入口进程。

配置面独立于 rootfs：`/etc/passwd`、`/etc/init.d/rcS` 与 Web 服务的配置文件决定账号和对外接口，而型号、序列号、端口常在独立的 config 分区或 `nvram` 一类键值存储里；镜像里找不到就顺着 rcS 的 mount 行找挂载点，别把“没有配置文件”当成没有配置。

双分区还有一个坑是校验分层：uboot 通常只认槽标志与头校验，rootfs 内的升级脚本才验 `CS` 签名；改固件前先确认校验发生在哪一层，否则主体改对了也刷不进去。

### 2. 固件解密：dvrdvs 头、DH 头与 CS 尾

海康升级包是 digicap.dav，头部 0x6C 字节用 16 字节循环密钥 XOR，hiktools 里写死为 `ba cd bc fe d6 ca dd d3 ba b9 a3 ab bf cb b5 be`；解出后是 9 个 32 位字段加文件索引，`header_length` 指向索引结束，`files` 是条目数。

```
0x00  magic            头部标记（dvrdvs 系）
0x04  header_checksum  常为 0，不参与校验
0x08  header_length    文件索引结束偏移，按它切
0x0C  files            条目数量
0x10  language         语言/地区码
0x14  device_class     设备类别
0x18  oem_code         机型/校验种子
0x1C  signature        签名或校验字段，0x20 features 是特性位
0x24  index[]          文件索引表（条目字段随代际变化）
```

索引条目给出每个内嵌镜像的名字偏移、长度、校验与数据偏移；按条目切出来后逐个 `binwalk` 或解压，常见是 LZMA、gzip 包着的 squashfs。旧代或部分 OEM 包头是明文，`strings` 能直接看到 `dvrdvs`，新代要解完头才出现——用这个现象判代际，比硬猜密钥快。

大华的包以 `DH` 开头，随后是 `01 02 03 04`（小端即 `0x04030201`）标记；长度与 CRC 在头、段、尾三处交叉校验，尾部固定 0x100 字节的 `CS` 段覆盖主体，只改一处过不了升级器。解密路线先看熵：`binwalk -E` 单峰贴近 8.0 说明整段加密，用已知明文——squashfs 魔数 `68 73 71 73`（`hsqs`）、gzip 的 `1f 8b`、UBI 的 `55 42 49 23`——反推 XOR 流；若遇到 RC4 或 AES 变体，就必须去 bootloader、升级工具或 `Sofia` 里找密钥派生。判据是解密后头 4 字节为上述任一魔数、且长度字段自洽，只是“看起来像二进制”不算。

### 3. 私有协议：DVRIP 与 DHIP

两类私有协议同源但不同代：老式 DVRIP 是 20 或 32 字节头加 JSON 体，新式 DHIP 是 32 字节头加二进制 RPC2。先看第一帧魔数：`ff 00 00 00` 走 DVRIP，`44 48 49 50`（ASCII `DHIP`，小端读作 `0x50494844`）走 DHIP（新库默认 5000，老设备也可能复用 37777），不要靠端口猜协议。DVRIP 的 20 字节头字段顺序固定：0x00 魔数、0x04 session（登录前为 0）、0x08 sequence、0x0C payload 长度、0x10 通道与帧类型、0x14 起是 JSON 体（`{"method`）；新固件把头扩到 32 字节，多出 4 字节 padding 与 12 字节尾部，先在包里搜 `7b 22 6d 65 74 68 6f 64` 再倒推头长。

登录是两段式：先发 `userName` 加空 `password` 与 `clientType:"Web3.0"`，服务端回 `params.realm`、`params.random`、`params.encryption`，客户端做两层 MD5：第一层 `MD5(user:realm:pass)`，第二层把结果与 `random` 拼接再取 MD5（十六进制大写），然后发第二帧；两层之间的拼接顺序各固件有差异，以抓到的成功帧为准。返回的 session 之后每帧都要带；大华错误码 268632079 是“挑战”（正常现象），268632080 才是用户名或口令错。DHIP 的 32 字节头是 8 个小端 32 位字段，顺序固定：

```
0x00  size           恒 32
0x04  magic          "DHIP" = 0x50494844
0x08  session        登录后服务端下发并复用
0x0C  requestID      对应 JSON 里的 id
0x10  packageLength  messageLength + dataLength
0x14  packageIndex   分片序号
0x18  messageLength  JSON 段长度
0x1C  dataLength     二进制段长度（快照/升级流）
```

DHIP 的登录摘要顺序是 `MD5(user:random:MD5(user:realm:pass))`，里外两层拼接顺序与大小写错一处就只会得到 268632080。`packageLength`、`messageLength`、`dataLength` 三个长度字段是越界题的高发点：解析端常只校验前两个，第三个直接进 `memcpy`。判据是能用脚本走完空密码、挑战、摘要、登录四步并读到设备信息，协议才算还原成功。

### 4. P2P 与穿透：信令、STUN/TURN 与设备 ID

IPC 默认只出不进：设备上电后主动连厂商云，靠 P2P 信令建立通道，所以“扫不到端口”不等于设备不在线。固件里搜 `P2P`、`XQP2P`、`easy4ip`、`Hik-Connect` 等字符串，能定位信令客户端与硬编码域名；域名常在 `/etc/` 配置或某个 `lib*.so` 的常量区。

    上电读序列号 → 解析信令域名 → HTTPS/SOAP 注册（带 device ID） → STUN 探测 NAT → 保活/中继

穿透分两段：先用 STUN 拿到 NAT 后的公网映射，对称 NAT 打不通就退回厂商中继（TURN 式转发）；信令多用 SOAP 或 JSON over HTTPS，包里能看到 device ID、token 与 relay 地址。抓到设备到云的注册帧，就等于拿到云侧视角的入口。

注册帧里能看到型号、固件版本、序列号与若干校验字段；同时抓两台不同序列号的设备做逐字节 diff，就能反推哪些字节由序列号派生、哪些是固定盐，改 ID 的脚本正是这么写出来的。设备 ID 不是随机数：序列号由型号段、批次/日期、流水号与校验位拼成，P2P 码多直接取序列号或做固定置换（大华的序列号就兼作 P2P 码）；改完能骗过注册，但视频仍走原设备的密钥。判据是 `grep -rn "P2P\|stun\|turn\|deviceId" rootfs/etc rootfs/usr/lib` 有命中，且 `lib*.so` 里能找到信令 URL。

### 5. 逆向手段：切包、仿真、反编译与抓包

解包用 `binwalk -eM` 打底，但它对私有头只做粗切；真正可靠的是先算出 `hsqs` 偏移，再用 `dd` 切出并 `unsquashfs`。切出的 rootfs 先 `file` 判架构，再决定 qemu 变体，这一步错后面全错。

守护进程优先用用户态 qemu 跑：`qemu-mipsel -L ./rootfs -strace ./rootfs/usr/bin/dvr`，`-L` 指向 rootfs 根，缺 `/dev`、`/tmp` 节点时按 strace 的 ENOENT 补桩；ARM SoC 换 `qemu-arm`。起不来也可以只跑解析函数，用 `-g` 挂 gdb 单步，或在 Ghidra 里静态逆推后再回来验证。

缺设备节点时用 `mknod` 补 `/dev` 下的字符设备，或用 `LD_PRELOAD` 把 `ioctl` 与 `open` 打桩；只想验证解析逻辑时，可以把反编译出的函数抄成一个独立小程序喂输入，比全进程仿真快得多。

静态侧从 `recv`/`recvfrom`/`read` 的交叉引用进入协议循环，再沿 `memcpy`/`memmove` 的长度参数回溯到包头字段；字符串 `DVRIP`、`DHIP`、`global.login`、`login failed` 是快速定位解析入口的锚点。抓包侧先用显示过滤器收敛，再 Follow TCP Stream 把 JSON 帧复制出来重放；自写 Lua dissector 只在帧结构稳定、需要批量统计时才值得做。

判据是能在 Ghidra 里把“读头、校验长度、分发处理”这条链完整标出来，并对应到 qemu 里的实际连接，静态与动态互相印证才算走通。

### 6. 常见题型：登录、越界、后门与私钥

登录算法题给 pcap 或给固件，要求还原 challenge-response：考点不在 MD5 本身，而在拼接顺序、大小写、随机数是否复用；两端 digest 对不上，就先检查 realm 与 random 是否取自第一帧。

协议越界读题通常在长度字段上做文章：负数长度、超长 length、channel 越界、JSON 缺字段导致 `strcpy`/`memcpy` 读穿缓冲区；返回包里多出来的那段往往就是 flag 或内存里的证书。

硬编码与后门题靠 `grep`：`/etc/passwd` 多出的账号、`rcS` 里的 `telnetd -l /bin/sh`、Web 里认 `Cookie` 的 magic 参数、`debug` 与 `backup` 分支；注意后门可能被 `nvram` 覆盖，以启动脚本执行后的值为准。

私钥与证书题先 `grep -rn "BEGIN .*PRIVATE KEY" rootfs/`，再 `openssl x509 -text` 看签发者与用途；私钥常被用来签固件包、签云侧 token 或解 JWT，拿到就能伪造升级包或冒充设备注册。

最后一类是纯解包题：flag 就在 rootfs 里，先 `grep` 再谈逆向；顺序反了会把时间全花在仿真和协议上。

## 攻击链与解题流程

### Step 1：定家族、容器与加密层

**目的**：动手解包前确认厂商、SoC 架构与是否加密，避免在错误工具链上耗时间。
**命令**：`file fw.bin`；`xxd -l 0x40 fw.bin`；`strings -n 6 fw.bin | grep -iE "dvrdvs|DHIP|DVRIP|Sofia|onvif"`；`binwalk -E fw.bin`。
**失败分支**：`binwalk` 全无签名且熵贴近 8.0，直接进 Step 2 的解密路线；只出 gzip 就先解一层再扫。

### Step 2：解头、切段、还原 rootfs

**目的**：把加密头解成可读字段，按索引或魔数切出 squashfs 并解开。
**命令**：用 XOR16 解前 0x6C 字节；`grep -abo` 找 `hsqs` 偏移；`dd` 切段后 `unsquashfs -d rootfs`。
**失败分支**：`Bad magic` 就把偏移前后各挪 0x10 重试；解出空目录说明切到内核段，回去读头里的长度字段。

### Step 3：建画像

**目的**：确认 qemu 变体、业务进程与协议入口，决定走 Web 还是走私有协议。
**命令**：`file rootfs/bin/busybox rootfs/usr/bin/*`；`cat rootfs/etc/init.d/rcS`；`grep -rn "37777\|34567\|8000\|5000" rootfs/etc`。
**失败分支**：rcS 被裁掉就看 `/etc/inittab` 与 `lib*.so` 的字符串；端口全非默认就以抓包或反连结果为准。

### Step 4：协议还原与登录复现

**目的**：把两段式登录写成可重放客户端，拿到 session 后驱动后续请求。
**命令**：Ghidra 对 `recv` 取 xref；`tcpdump -i any -s0 -w p.pcap port 37777`；用 `socket` + `struct` 发两帧。
**失败分支**：一直返回 268632079 说明第一帧没带空密码或漏取 realm 与 random；摘要对不上就打印两层中间值逐段比对。

### Step 5：动态验证与取物

**目的**：在真跑起来的进程上验证越界或后门，或从证书私钥侧完成伪造。
**命令**：`qemu-mipsel -L ./rootfs -strace ./rootfs/usr/bin/dvr`；`python3 poc.py 127.0.0.1`；`openssl x509 -text`。
**失败分支**：进程起不来改用 chroot 加 qemu 静态跑；仍失败就只做静态逆推，把协议字段与偏移写进 poc 注释里留证。

## 常见变体与绕过

- **整包 AES、头也加密**：`binwalk` 只剩一个高熵块；密钥在 bootloader 或厂商升级工具里，先逆工具再谈解包。
- **DAV 头 XOR 密钥换代**：同厂不同代际换 KEY_XOR，用旧密钥解出的头长度不自洽；以解出后是否出现 `hsqs` 为准，别迷信常量。
- **DVRIP 头长度漂移**：20 字节与 32 字节头并存，固定偏移解析会读错 body；用 `{"method` 的实际位置反推头长。
- **DHIP 端口不在 37777**：新库默认 5000，老设备 37777 上却是 JSON 帧；按第一帧魔数分派，不按端口分派。
- **登录摘要层级不同**：有固件用单层 MD5，有固件在摘要后再套 HMAC 或时间戳；先抓一次成功登录的包做对照。
- **P2P 只走云端**：设备不监听任何端口，扫不出来；转去分析注册帧与序列号规则，或伪造 device ID 骗中继。
- **双分区与备份槽**：升级写非活动槽，重启回滚；改完要同时处理槽标志或两份镜像。
- **尾 CS 段被删**：删掉 0x100 尾段再刷，校验必失败；保留原段结构，重算主体后再核对。

## 工具与脚本模板

解包与定位：

    file fw.bin; xxd -l 0x40 fw.bin; binwalk -E fw.bin
    binwalk -eM --dd='.*' fw.bin
    grep -abo $'\x68\x73\x71\x73' fw.bin        # 找 squashfs 魔数偏移
    dd if=fw.bin of=root.sqsh bs=1 skip=$OFF
    unsquashfs -d rootfs root.sqsh
    strings -n 6 fw.bin | grep -iE "dvrdvs|DHIP|DVRIP|Sofia|netsurveillance"

用户态仿真：

    qemu-mipsel -L ./rootfs -strace ./rootfs/usr/bin/dvr
    qemu-mipsel -L ./rootfs -g 1234 ./rootfs/usr/bin/Sofia
    qemu-arm -L ./rootfs ./rootfs/usr/bin/dvr     # 海思/安霸/GrainMedia 多为 ARM
    qemu-mipsel -L ./rootfs -strace -D trace.log ./rootfs/usr/bin/dvr
    chroot ./rootfs /usr/bin/qemu-mipsel -L / /usr/bin/netsurveillance

Wireshark 与 tshark 过滤：

    tcp.port == 37777 && tcp.len > 0
    tcp contains "DHIP"
    tcp contains "global.login"
    tcp.flags.syn == 1 && tcp.flags.ack == 0
    tshark -r ipc.pcap -Y 'tcp.port == 34567' -x

Python 客户端骨架（DVRIP 两段式登录）：

    import socket, struct, json, hashlib
    def md5u(s): return hashlib.md5(s.encode()).hexdigest().upper()
    s = socket.create_connection(("127.0.0.1", 37777), 5)
    body = json.dumps({"method": "global.login", "params": {"userName": "admin", "password": "", "clientType": "Web3.0", "loginType": "Direct"}, "id": 1}).encode()
    hdr = b"\xff\x00\x00\x00" + struct.pack("<III", 0, 1, len(body)) + b"\x00" * 4
    s.sendall(hdr + body)
    rh = s.recv(20); n = struct.unpack_from("<I", rh, 12)[0]
    resp = json.loads(s.recv(n)); print(resp.get("params"))   # realm / random / session
    # 第二帧 password = 两层 MD5（DHIP 为 md5u(user:random:MD5(user:realm:pass))，DVRIP 以抓包核对）

帧与摘要的快速核对：

    tshark -r ipc.pcap -Y 'tcp contains "global.login"' -T fields -e tcp.payload
    xxd -s 0x0C -l 4 -e fw.bin               # 小端读长度字段
    python3 -c "import hashlib;print(hashlib.md5(b'admin:realm:pass').hexdigest().upper())"
    python3 -c "d=open('fw.bin','rb').read();print(d[:16].hex())"

Ghidra 定位顺序：

    Search → For Strings：DVRIP / DHIP / global.login / login failed
    References → Show References to 定位解析入口
    recv / recvfrom / read 的 xref 进协议主循环
    memcpy / memmove 长度参数回溯到包头字段
    ARM 选 ARM:LE:32:v7，MIPS 选 MIPS:LE:32:default

证书与私钥：

    grep -rn "BEGIN .*PRIVATE KEY" rootfs/
    openssl x509 -in rootfs/etc/ssl/cert.pem -text -noout
    openssl rsa -in key.pem -check -noout
    openssl asn1parse -in blob.der -i

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `binwalk` 只报一个 `data` 块 | 固件整包或头区加密，签名被抹掉 | 转解密路线：熵曲线加已知明文魔数反推 XOR |
| `unsquashfs` 报 `Bad magic` | 切段偏移错，或没扣掉头长 | 用 `hsqs` 实际偏移重切，前后各试 0x10 |
| qemu 报 `Illegal instruction` | 架构选错，把 ARM 当成 MIPS | `file` 确认架构，海思与安霸换 `qemu-arm` |
| 登录始终返回 268632079 | 漏了第一帧空密码探测，或没带 realm 与 random | 按两段式重放：先取 challenge，再算摘要 |
| 摘要算完仍返回 268632080 | 拼接顺序或大小写与固件不一致 | 打印两层中间值，对照抓包里成功摘要 |
| 改固件刷入被拒 | 尾 `CS` 签名段或头 CRC 没重算 | 保留原签名段结构，先重算 CRC 再比对 |

## 进阶方向

- 写 Wireshark Lua dissector 把 DVRIP 与 DHIP 字段结构化，批量统计登录帧与异常长度。
- 用 angr 或 Unicorn 对 `recv` 后的解析函数做符号执行，自动求越界读的可行输入。
- 全系统仿真加网桥，伪造云端注册，观察设备在 P2P 失败时的回退行为与重连节奏。
- 固件差分：同型号相邻版本的解析函数对比，定位被修补的长度校验，反推可用的一日链。
- 还原 SADP 与 ONVIF 发现协议及 `sofia_hash` 变体，做局域网设备识别与弱口令批量验证。
- 提取 ISP 与 NPU 侧的附属镜像（`.ko` 与算法参数），补全 SoC 侧攻击面与标定数据的利用。

## 参考来源

- hiktools 文档与源码，包含 digicap.dav 头字段、XOR16 常量与索引切分逻辑
- OpenIPC 的 python-dvr 与 python-dhip 仓库，DVRIP 与 DHIP 的帧格式与两段式登录实现
- DahuaWiki 关于序列号与 Device ID 的条目，P2P 码与序列号的对应关系
- binwalk 官方 wiki，签名表与熵扫描的用法
- Wireshark 显示过滤器与 TCP 流跟踪的官方文档
- Ghidra 官方文档，MIPS 与 ARM 反编译及交叉引用操作
