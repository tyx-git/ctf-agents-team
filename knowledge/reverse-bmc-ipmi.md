---
title: "CTF Reverse - BMC 与 IPMI：带外管理固件逆向"
categories: ["reverse"]
topics: ["BMC 固件", "IPMI 协议", "Web 管理面", "固件更新校验"]
signals: ["固件里出现 IPMI、ipmitool、OpenBMC、AMI MegaRAC、RomPager 等字符串", "623/udp 相关字符串与 RMCP 头 06 00 FF 07", "squashfs/jffs2 解包后 /usr/local/bin/ 下出现 ipmid、webs、lighttpd", "Web 目录出现 index.html 与 /cgi/、.cgi 脚本", "更新包内出现 image.bin 与紧随其后的签名/校验块"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - BMC 与 IPMI：带外管理固件逆向

> **适用版本**：AMI MegaRAC SPx、OpenBMC（phosphor 服务栈）、ASPEED AST2400–AST2600，ipmitool 1.8.x
> **最后更新**：2026-12-10
> **覆盖**：从固件解包到 IPMI 会话、Web 管理面与更新校验的完整逆向定位与利用路线
> **参考**：IPMI v2.0 规范、OpenBMC 官方文档、ipmitool 手册、binwalk 文档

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

**信号一：管理栈专有字符串**
固件或更新包里出现 `IPMI`、`ipmitool`、`OpenBMC`、`AMI MegaRAC`、`RomPager` 之一，基本可判定为服务器带外管理固件。
`RomPager` 与 `Allegro-Software` 是 MegaRAC 早期 Web 服务的 banner 残留，`phosphor-` 前缀直接指向 OpenBMC 的 systemd 服务栈，`MegaRAC` 则常成对出现在 Web 模板与 JS 注释里。
先用 `strings -a -n 6` 对整包扫一遍，再对解包后的 `/usr/local/bin/` 目录二次确认，两处都命中时基本可锁定是 BMC 而非普通嵌入式固件。
若还看到 `ipmi_si`、`KCS`、`SMI` 字样，说明镜像里同时含 host 侧驱动源码或调试符号，可一路顺到内核配置。

**信号二：RMCP 魔数与 623/udp**
镜像中出现 `06 00 FF 07` 这 4 字节 RMCP 头，或代码里硬编码 623（0x026F）端口、IPMI 消息类 0x06，说明该二进制实现了 IPMI over LAN。
若没有网络栈但仍有 0xCA0 段 I/O 端口访问代码，则走的是 KCS/SMIC 的 host 到 BMC 通道，方向应转为 host 侧驱动、ACPI 表与 BIOS 里的 SMM 处理。
反编译时把 623 与 `0x06 0xFF` 组合搜索，比搜索字符串更快命中发包函数，socket 与 sendto 的调用点就是协议入口。
拿到入口后先看它读哪几个全局变量，通常就是会话状态与 cipher suite 的存放处。

**信号三：解包后的目录骨架**
squashfs（魔数 `hsqs`）或 jffs2（`85 19`）解包后，`/usr/local/bin/` 下同时出现 `ipmid`、`webs`、`lighttpd` 三者，即可判定为双面结构：IPMI 走 623，Web 走 443/80。
`/lib/systemd/system/phosphor-*` 直接给出服务启动顺序与配置路径，比猜目录高效；`/etc/init.d/` 下的脚本则暴露厂商自定义的启动参数。
若只有单个 `webs` 而无 `ipmid`，多半是精简过的 MegaRAC，重点转向 CGI 与 RPC 接口，IPMI 面可以直接跳过。
注意 `ipmid` 可能改名成 `ipmi_sim`、`ipmid-wrapper` 或厂商前缀，用 `file` 配合 ARM 架构过滤更稳。

**信号四：Web 根与 CGI 入口**
Web 根目录里 `index.html` 与 `/cgi/` 目录、`.cgi` 扩展名共存，说明是 CGI 风格管理面（MegaRAC 或旧版 OpenBMC 的 lighttpd + lua）。
若只有 `/redfish/v1/` 与静态 `js/` 资源，则是 bmcweb，重点转到 Redfish 会话创建与 PATCH 请求的鉴权字段。
两者常并存于同一固件，题目给的端口决定先打哪一面；也可以从 `lighttpd.conf` 的 `url.rewrite` 反推路由与鉴权边界。
再确认 `.cgi` 是 ELF 还是脚本：ELF 直接进 Ghidra，脚本则先找解释器与它调用的 shell 命令。

## 核心知识点

### 1. BMC 架构：SoC、LPC/PCIe 与 KCS/SMI
BMC 是独立于 host 的基板管理控制器，主控多为 ASPEED AST2400/AST2500/AST2600（ARM1176 或 Cortex-A7），由待机电源供电，host 关机甚至无 CPU 时仍在运行。
它与 host 的通道有三类：LPC/eSPI（承载 KCS、BT、SMIC 接口）、PCIe VDM、SMBus；带外网络则经 NC-SI 或独立 PHY 出网口。
KCS 是同步消息接口：host 写命令字节到数据端口，再写状态端口触发，BMC 侧 `ipmid` 从 `/dev/ipmi0` 取出请求并回写响应，一次事务约 4 次端口读写。
host 侧 Linux 由 `ipmi_si` 平台驱动加 `ipmi_kcs_sm` 状态机实现，`dmesg | grep -i ipmi` 能看到 `ipmi_si ... KCS` 的探测记录与中断号。
BMC 侧常见组件与职责：

    /usr/bin/ipmid              命令分发与 NetFn 路由
    /usr/bin/ipmbbridged        D-Bus 与 IPMI 命令互转
    /usr/share/ipmi-providers   FRU/SDR/SEL 描述文件
    /lib/systemd/system/phosphor-ipmi-net@.service   623 网络侧

OpenBMC 是 Yocto 构建的发行版，核心服务为 `phosphor-ipmi-host`（host 桥接）、`phosphor-ipmi-net`（网络侧）、`bmcweb`（Redfish）、`phosphor-software-manager`（更新）。
BMC 的 SPI flash 常被映射成 `/dev/mtd0`（firmware）与 `/dev/mtd1`（u-boot-env），host 侧则经 firmware hub 看到另一份 BIOS flash，两者不要混淆。
启动链是 BootROM → u-boot → kernel → init，u-boot 环境变量里的 `bootslot`、`bootcount` 决定从哪个镜像启动，也是回滚绕过的入口。
host 侧 ACPI 的 DSDT 里若有 `IPI0001` 设备节点，说明 BIOS 暴露了 IPMI 系统接口，可据此反推 KCS 的 I/O 资源与中断。
判据：rootfs 里同时存在上述路径与服务单元，即为标准 OpenBMC 布局，可直接按开源代码对照逆向。

### 2. IPMI 协议：RMCP、RAKP 与 Cipher Suite
IPMI over LAN 的报文以 RMCP 头开始，前 4 字节固定 `06 00 FF 07`，第 5 字节是消息类（0x06 为 IPMI、0x07 为 ASF），第 6 字节是序列号。
```
06 00 FF 07 | 06 | seq            RMCP 头，共 6 字节
auth type   | payload type | len  IPMI 2.0 走 RMCP+
session id  | session seq  | authcode | payload
```
IPMI 1.5 在 RMCP 头后直接放 auth type（0 无认证、1 MD2、2 MD5、4 口令），2.0 则用 auth type 0x06 标记 RMCP+。
RMCP+ 的 payload type：0x10 IPMI 消息、0x11 SOL、0x12 建会话请求、0x13 建会话响应、0x14 RAKP1、0x15 RAKP2、0x16 RAKP3、0x17 RAKP4。
会话建立：先发 `Get Channel Authentication Capabilities`（NetFn 0x06、Cmd 0x38），从返回的 8 字节能力字段读 byte1 的 bit0/bit1，判断是否允许无认证登录。
然后 Open Session Request 协商权限与 Cipher Suite，服务器回 session id 与 32 字节 challenge；接着 RAKP Message 1 送 16 字节 client random 与请求的角色。
RAKP Message 2 由 BMC 返回 16 字节 server random、16 字节 BMC GUID 和 HMAC-SHA1，密钥是用户口令——这给了离线爆破口令的全部材料，握手包就是字典攻击的输入。
RAKP Message 3/4 完成双向证明。Cipher Suite 0 表示 auth/integrity/confidentiality 全为 none，报文完全明文；若 BMC 同时允许 NULL user，就能匿名拿到 ADMIN 权限。
常用 NetFn：0x00 Chassis、0x01 Bridge、0x04 Sensor/Event、0x06 App、0x07 Firmware、0x0A Storage、0x2C OEM/Group，OEM 段最容易藏未鉴权命令。
Cipher Suite 编号速记：0 = 无认证无加密、1 = HMAC-SHA1 认证不加密、3 = HMAC-SHA1 加 AES-CBC-128 加密，另有 17 等 OEM 扩展，题目里几乎只出现 0 与 3。
认证口令为空且实现允许 NULL user 时，RAKP2 的 HMAC 密钥就是空串，服务端仍校验通过，这就是匿名登录在协议层的根因。
若握手在 RAKP1 之后直接跳到 RAKP4，说明服务端跳过了客户端证明，属于实现缺陷型绕过，可直接重放该序列。
判据：`ipmitool -I lanplus -H <ip> -U "" -C 0 chassis status` 若返回电源状态而非 `Invalid user name`，即认证绕过成立。

### 3. Web 管理面：MegaRAC webs 与 Redfish
MegaRAC 的 HTTP 服务是 `webs`（Boa 衍生，早期 banner 为 `Allegro-Software-RomPager`），CGI 脚本挂在 `/cgi/`，登录后下发 `QSESSIONID` cookie。
旧版登录入口为 `/rpc/WEBSES/create.asp`，新版多为 `/cgi/login.cgi`；两者都用 `sprintf` 拼 SQL 或口令比较，是注入与硬编码口令的高发点。
OpenBMC 侧由 lighttpd 反代 `bmcweb`（C++ 实现）提供 `/redfish/v1/`，静态资源由 lighttpd 直出，旧 webui 则用 `/api/` 的 REST 端点。
Redfish 会话走 `POST /redfish/v1/SessionService/Sessions`，请求体带 `UserName` 与 `Password`，成功返回 `X-Auth-Token` 与 `Location`；Ansible 一类自动化工具也走这条路，所以测试环境里它通常默认开启：

```
POST /redfish/v1/SessionService/Sessions HTTP/1.1
Host: 10.0.0.1
Content-Type: application/json

{"UserName":"admin","Password":"admin"}
```

`QSESSIONID` 若没有 `HttpOnly`/`Secure` 属性，XSS 与中间人可直接取走；某些版本把权限级别编码在 cookie 明文段里，改一位即提权。
Redfish 的 token 本身不带权限信息，服务端每次查会话表，所以改 token 无效，但可重放未过期的 token 做横向。
鉴权绕过常见点：`/cgi/` 前缀白名单未校验大小写（`/CGI/`）、`..;/` 与 `%2e%2e` 的路径归一化差异、`/api/` 只判断 cookie 存在不判断角色、`Referer` 用 `strstr` 做包含匹配。
默认口令：MegaRAC 常见 `admin/admin`、`root/superuser`，OpenBMC 常见 `root/0penBmc`，部分白牌机为 `ADMIN/ADMIN`。
判据：`grep -rn "QSESSIONID\|X-Auth-Token" rootfs/` 能直接定位会话校验函数，顺着它上溯就能找到权限判断的分支。

### 4. 固件更新：A/B 分区与签名校验
SPI flash 典型布局为 `u-boot`、`u-boot-env`、`kernel0`、`rootfs0`、`etc0`、`kernel1`、`rootfs1`、`persistent`，A/B 两套由 u-boot 环境变量 `bootslot` 切换。
更新包是 tar.gz，根目录含 `image.bin`（或 `image-bmc.tar`）、`MANIFEST`（JSON，带 sha256 与版本号）、`*.sig`（RSA 或 ECDSA 签名）。
校验链通常三段：整包 MD5（明文写进 `MD5SUMS`，最弱，可直接改）、分段 sha256、对 MANIFEST 的签名验证（`PKCS7_verify` 或 `EVP_DigestVerify`）。
MANIFEST 里一般有 `version`、`purpose`、`targets`、每个镜像的 `sha256` 与 `size`，改包时字段必须与实测一致，否则在解压阶段就被拒。
回滚保护靠三处：OTP 里烧录的最低固件版本、`bootcount` 计数超限回退到旧 slot、签名清单里的 version 单调比较。
OpenBMC 的 `phosphor-software-manager` 把镜像版本暴露在 D-Bus 的 `/xyz/openbmc_project/software`，更新流程是 `RequestedActivation` 置位后由 u-boot 下次引导切换。
`flashrom -p internal:bus=spi -w image.bin` 直接写 SPI；题目若给的是 dump 而非真机，就用 `--layout` 只改目标区域，再对整片重算 CRC。
校验函数常见名字：`verify_image_sig`、`check_manifest`、`secure_verify`、`rsa_verify`，用 Ghidra 的字符串引用交叉定位最快。
A/B 切换状态写在 `u-boot-env` 分区的纯文本里，`strings` 就能看到 `bootslot=a`、`bootcount=0` 这类键值，改这里比改镜像更省事。
若更新包带 `MANIFEST.sig`，先确认验签公钥在哪：常见于 u-boot 的 `bootcmd` 环境或 rootfs 的 `/etc/keys/`，公钥可替换时整条信任链就失效了。
`flashrom --layout` 的布局文件格式是 `起始地址 长度 名字` 三列，写错一字节就会覆盖 u-boot，务必先用 `-r` 备份整片。
更新服务的网络入口通常只对本机或内网开放，题目若给了 BMC 的 shell，直接调 `/usr/bin/update -f pkg.tar.gz` 最快。
判据：更新二进制里出现 `flashcp`、`open("/dev/mtd")`、上述校验名之一，说明校验逻辑就在该服务内，patch 点也在这里。

### 5. 逆向手段：binwalk、Ghidra、qemu 与 ipmi_sim
解包首选 `binwalk -eM`，`-M` 开启递归；squashfs 魔数 `68 73 71 73`（即 `hsqs`），jffs2 为 `85 19`，UBI 为 `UBI#`。
squashfs 用 `unsquashfs -d out` 手动解，遇到 lzma/xz/zstd 变体时 binwalk 自带版本可能失败，改用主机上的新版本按 offset 解。
遇到整片高熵又无魔数时，先跑 `binwalk -E` 看熵曲线，若平台区平直说明只是压缩，若全程接近 1 则是加密镜像，必须回二进制找密钥。
AST2500 是 ARM1176，Ghidra 导入选 `ARM:LE:32:v6`；AST2600 是 Cortex-A7，选 `ARM:LE:32:v7`。固件二进制多为静态链接 uClibc，没有 PLT，函数识别靠 `_start` 与字符串交叉引用。
`qemu-arm -L ./rootfs ./ipmid -d /tmp/ipmi.sock` 可跑起 BMC 侧守护进程；缺设备节点时用 OpenIPMI 的 `ipmi_sim` 提供纯用户态 BMC。
`ipmi_sim` 需要两个配置：`lan.conf` 定义监听地址与用户表（含 `NULL` 用户），`ipmi_sim.conf` 定义 MC 的 SDR/FRU；起好后 `ipmitool -I lan -H 127.0.0.1` 即可会话。
抓包用 `tcpdump -i eth0 -w ipmi.pcap udp port 623`，在 Wireshark 里按 `rmcp` 过滤，对照 auth type 与 payload type 判断走的哪条认证路径。
真机验证用 `ipmitool -I lanplus -H <ip> -U <user> -P <pass> -C <suite>`，`-C 0` 试明文、`-C 3` 试标准套件、`-I lan` 试 1.5。
cramfs 与 MPFS 是少数老机型使用的只读文件系统，魔数分别为 `45 3d cd 28` 与 `28 cd 3d 45`，binwalk 未识别时按 offset 手工解。
调试符号若未剥离，`arm-linux-gnueabi-nm` 能直接列出 `ipmi_netfn_*`、`session_*` 符号，省掉大半静态分析工作量。
`ipmi_sim` 的日志落在 `-d` 指定目录，`openipmi` 的 SOL 会话也能连上，适合复现串口重定向相关题目。
重复解包前记得清理 `_*.extracted` 目录，binwalk 的 `-r` 会在结束时自动删除，避免磁盘被中间产物塞满。

### 6. 常见题型：从硬编码口令到签名 patch
硬编码凭据题：`unsquashfs` 后读 `/etc/shadow`，`$1$`/`$5$`/`$6$` 哈希用 john 爆破；也能在 `webs` 里找到 `strcmp(user, "ADMIN")` 这样的直接比较。
注意 OpenBMC 默认账号的哈希有时被换成固定值，直接比对公开默认值即可，不必真爆破。
Cipher 0 认证绕过题：题干给一段 `ipmitool` 输出或抓包，要求判断能否匿名登录，答题要点是 capability 字段的 bit0 与用户表里 NULL user 的 enable 状态。
Web 命令注入题：`ping.cgi`、`tftp.cgi`、`ntp.cgi` 里 `sprintf(cmd, "ping -c 1 %s", ip)` 后接 `system`，注入 `;` 或 `|` 即可，前提是参数直接取自 query。
更新签名校验题：Ghidra 定位 `verify_signature`，把 `if (ret != 0)` 的分支指令 NOP 掉，或让函数直接 `return 1`，重算外层 CRC 后重打包。
协议逆向题：给自定义二进制协议（OMAPI、eSPI 转发、私有 TCP 端口），要求写脚本复现 setter/getter，重点是把长度字段与校验和搞对。
这类题常给一段 pcap 作提示，先按长度字段切包，再对齐字段偏移，比直接读代码快。
藏 flag 题：flag 常在 `persistent` 分区、SMBIOS 的 OEM 字段或 SEL 日志里，用 `ipmitool sel elist` 读出十六进制再转 ASCII，或直接 `hexdump` 分区。
固件里"看似无用"的 base64 常量常是默认密钥或备份口令，`strings` 之后统一做一次 base64 解码扫描往往有意外收获。
有些题把 flag 切成多段分别放在 u-boot-env、SEL 与 Web 静态资源里，缺一段都拼不出来，先列清单再动手。
最后一类是把 BMC 当跳板：题目给一个 Web RCE，要求从 BMC 的 LPC 通道读 host 内存，这时要回到知识点 1 的通道细节。

## 攻击链与解题流程

### Step 1：判型与解包
**目的**：确认是 BMC 固件，并拿到可浏览的 rootfs 目录树。
**命令**：`binwalk -eM image.bin` 后 `unsquashfs -d rootfs _image.bin.extracted/*.sqsh`。
**失败分支**：若只有 `UBI#` 或 jffs2，改用 `ubireader_extract_images` 与 `jefferson`；若整段高熵无魔数，说明镜像加密，转 Step 2 在二进制里找解密密钥。
**判据**：解出的 rootfs 里能列出 `/usr/local/bin/` 且文件大小合理，说明解包成功而非只切了流。

### Step 2：定位管理面二进制
**目的**：找出 `ipmid`、`webs`、`bmcweb` 与更新服务，确定攻击面。
**命令**：`strings -a rootfs/usr/local/bin/webs | grep -iE "cgi|QSESSIONID|redfish"`，再对 `ipmid` 重跑一次。
**失败分支**：strings 无有效输出说明被 strip 且字符串混淆，改用 Ghidra 看 `.rodata` 交叉引用，或 `qemu-arm` 跑起来观察网络行为。
**判据**：能定位到至少一个入口函数（登录、CGI 分发、更新校验），否则回到 Step 1 确认是否解到了正确分区。

### Step 3：提取凭据与校验线索
**目的**：从 shadow、配置文件、二进制常量里取出可用口令与鉴权逻辑。
**命令**：`grep -rniE "0penBmc|ADMIN|superuser" rootfs/etc/ rootfs/usr/local/`。
**失败分支**：哈希爆破不出就不要再耗时间，直接走 IPMI Cipher 0 匿名路径（Step 4），认证绕过往往比口令更快。
**判据**：拿到明文口令或确认存在 NULL user，二者之一即可进入下一步。

### Step 4：动态验证
**目的**：在没有真机的条件下复现 IPMI 会话或 Web 鉴权绕过。
**命令**：`ipmi_sim -c lan.conf` 起本地 BMC，再 `ipmitool -I lanplus -H 127.0.0.1 -U "" -C 0 user list`。
**失败分支**：`ipmi_sim` 版本不支持 RAKP 时，改为 `qemu-arm` 跑固件自带 `ipmid` 加一个小 UDP 转发；仍不行就按协议字段手写 Python 发包。
**判据**：本地会话能返回真实数据（用户表、SDR、电源状态），说明协议层已复现成功。

### Step 5：写利用并取证
**目的**：产出可复现的 exploit 或读出 flag。
**命令**：`python3 pwn_bmc.py --host 127.0.0.1 --cmd "user list"`，再把返回的 SEL 记录转 ASCII。
**失败分支**：若题目落在更新链上，回到 Step 2 patch 校验函数，用 `flashrom -w` 写回自造 dump 验证，注意只动待机 slot。
**判据**：脚本在干净环境重跑一次仍成功，且不依赖手工中间产物，才算闭环。

## 常见变体与绕过

- **Cipher Suite 0 匿名登录**：BMC 允许 NULL user 且 capability 字段 bit0 为 1 时，`-C 0 -U ""` 直接拿最高权限，无需任何口令。
- **RAKP 降级**：把建会话请求里的权限字段改成 ADMIN，部分实现只校验 HMAC 不校验请求的角色，导致提权。
- **webs 的 CGI 路径穿越**：`/cgi/..;/` 或 `%2e%2e%2f` 绕过前缀判断，直接读 `/etc/shadow` 或执行未授权脚本。
- **Redfish 会话复用**：删除用户后旧 token 不失效，或 `SessionService` 在未认证时可枚举账号，配合弱口令横向。
- **更新包 MD5 明文比对**：`MD5SUMS` 与包体同目录，改 `image.bin` 后重算 MD5 写回即可过校验，是最常见的白给点。
- **双镜像回滚**：只校验目标 slot 的签名，把旧版镜像写进另一个 slot 并改 `bootslot`，实现版本降级。
- **硬编码 HMAC 密钥**：RAKP 用的密钥不是用户口令而是固件常量，从 `.rodata` 直接取出即可伪造任意用户的认证。
- **jffs2/UBI 只读提取**：镜像只给 MTD 分区 dump 时，先用 `ubireader` 拆 volume，再按 `-o` 落到本地目录，别对着整块 flash 跑 strings。

## 工具与脚本模板

    # 解包与文件系统提取
    binwalk -eM firmware.bin
    binwalk -Me --dd='.*' firmware.bin
    binwalk -E firmware.bin                      # 熵曲线，判断是否加密
    unsquashfs -d rootfs _firmware.bin.extracted/0.sqsh
    ubireader_extract_images -o ubi firmware.bin
    jefferson -d jffs2_out rootfs.jffs2

    # IPMI 探测（由弱到强）
    ipmitool -I lanplus -H 10.0.0.1 -U "" -C 0 chassis status
    ipmitool -I lanplus -H 10.0.0.1 -U admin -P admin -C 3 mc info
    ipmitool -I lanplus -H 10.0.0.1 -U admin -P admin user list
    ipmitool -I lan -H 10.0.0.1 -U admin -P admin sdr list
    ipmitool -I lanplus -H 10.0.0.1 -U admin -P admin sel elist
    ipmitool -I lanplus -H 10.0.0.1 -U admin -P admin raw 0x06 0x38 0x0e 0x04
    ipmiutil discover -b
    ipmiutil cmd -H 10.0.0.1 -U admin -P admin 06 38 0e 04
    nmap -sU -p 623 --script ipmi-version,ipmi-cipher-zero 10.0.0.1

    # 模拟、抓包与固件写入
    ipmi_sim -c lan.conf -f ipmi_sim.conf
    tcpdump -i eth0 -w ipmi.pcap udp port 623
    tshark -r ipmi.pcap -Y rmcp -x
    flashrom -p internal:bus=spi --flash-name
    flashrom -p internal:bus=spi -r dump.bin
    flashrom -p internal:bus=spi -w patched.bin
    flashrom -p internal:bus=spi -l layout.txt --image=rootfs0 -w rootfs.bin

    # Redfish 会话（curl）
    curl -sk -X POST https://10.0.0.1/redfish/v1/SessionService/Sessions \
         -H 'Content-Type: application/json' \
         -d '{"UserName":"admin","Password":"admin"}'
    curl -sk -H "X-Auth-Token: <token>" https://10.0.0.1/redfish/v1/Managers/bmc

    # 静态分析
    strings -a -n 6 rootfs/usr/local/bin/webs | grep -iE 'bmc|ipmi|cgi'
    arm-linux-gnueabi-objdump -d rootfs/usr/local/bin/ipmid | head -80
    analyzeHeadless /tmp/ghidra proj -import ipmid -postScript DumpRefs.java
    # Ghidra 导入后选 ARM:LE:32:v6（AST2500）或 ARM:LE:32:v7（AST2600）

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| binwalk 解出一堆 0 字节文件 | 只识别到 squashfs 切点但未真正解压 | 用 `unsquashfs -o <offset>` 手动解，或换新版 binwalk |
| `ipmitool` 报 `Unable to establish IPMI v2 / RMCP+ session` | BMC 只开 1.5，或 Cipher Suite 不匹配 | 换 `-I lan` 或从 `-C 0` 到 `-C 17` 逐个试 |
| `user list` 显示 `ID 1 ... false` | 用户被 disable，不代表不存在 | 用 `user list 1` 看字段，同时试 `-C 0` 匿名路径 |
| qemu-arm 跑 ipmid 立刻段错误 | 缺 `/dev/ipmi0` 且未指定库路径 | 加 `-L rootfs`，并用 `ipmi_sim` 提供设备节点 |
| Ghidra 反编译全是乱码函数 | 静态链接 uClibc 且 `-Os`，符号已剥离 | 从 `_start` 与字符串交叉引用反推函数边界 |
| 改完 `image.bin` 刷入变砖 | 未重算 CRC 或写错 slot | 只写待机 slot，保留原始 dump，刷后 `flashrom -v` 校验 |

**验证要点**：每次改动后用 `flashrom -v` 或 `sha256sum` 对整个分区复核；IPMI 侧用 `ipmitool mc info` 确认版本号确实变化；Web 侧必须用全新的未登录会话重放，否则命中的是缓存而不是绕过。
三项都过了再写结论，只有一项过时优先怀疑"数据没落盘"或"服务未重启"，而不是漏洞不成立。

## 进阶方向

- 读透 IPMI v2.0 规范的会话章节，能凭抓包手推 RAKP 各字段偏移，是绕过类题目的分水岭。
- 研究 Redfish 的 `SessionService` 与 `AccountService` 交互，注意 PATCH 时的角色提升与 token 生命周期。
- 跟进 OpenBMC 的 `phosphor-software-manager` 源码，理解 MANIFEST 校验、A/B 切换与回滚计数三者的配合。
- 学习 SPI flash 的硬件侧：`flashrom` 的 layout 文件、`/dev/mtd` 分区表、以及 ghost SPI 的 host 侧利用。
- 关注 BMC 的 SMM/BIOS 交互面：KCS 之外的 BT、SMIC、以及 OEM NetFn 里未做权限检查的命令。
- 尝试在 QEMU 里跑通整条 OpenBMC 镜像，用 `ipmi_sim` 与真实 `ipmitool` 对打，比单看静态代码理解快得多。

## 参考来源

- IPMI v2.0 Specification（Intel、HP、NEC、Dell 联合发布），会话与 RMCP+ 章节是协议逆向的第一手依据。
- OpenBMC 官方文档与 `phosphor-ipmi-host`、`bmcweb` 仓库，服务栈与 Redfish 端点以源码为准。
- ipmitool 项目源码与手册页，`-I lanplus` 的参数组合与 Cipher Suite 编号可直接对照实现。
- binwalk 项目文档，squashfs/jffs2/UBI 的魔数与递归解包参数。
- NIST SP 800-193 平台固件韧性指南，用于理解签名校验与回滚保护的威胁模型。
- 公开会议中关于 BMC 硬件与固件安全的演讲资料，可补充 MegaRAC 与 AST2500 的实战细节。
