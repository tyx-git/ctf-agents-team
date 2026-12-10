---
title: "CTF Reverse - SoC BootROM 与启动链：从掩膜 ROM 到 U-Boot"
categories: ["reverse"]
topics: ["BootROM", "启动链", "镜像头", "签名校验"]
signals: ["固件开头是 eGON.BT0 / BootStrap / BOOT 一类启动魔术串", "0x00000000 处有栈指针 + 复位向量，按裸机镜像加载才对得上", "strings 出现 sunxi / rk33 / imx / brom / maskrom", "出现 U-Boot SPL 或 U-Boot 20xx.xx 版本串", "镜像头为 magic + 长度 + 校验和；签名块含 RSA 公钥或 SHA-256 摘要"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - SoC BootROM 与启动链：从掩膜 ROM 到 U-Boot

> **适用版本**：Allwinner A10/A20/H3/H6、Rockchip RK3288/RK3399/RK3568、NXP i.MX6/7/8 一类 ARM SoC；U-Boot 2016.05 及以后的主线版本，mkimage/FIT 行为以 dtc 1.4+ 为准
> **最后更新**：2026-12-10
> **覆盖**：BootROM 到 U-Boot proper 的启动链拆解、各家镜像头解析、签名校验定位，以及固件题里常见的 patch 与注入路线
> **参考**：U-Boot 官方文档、sunxi-tools、imx_usb_loader、rkdeveloptool、各 SoC 参考手册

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

**信号一：启动头魔术串。**
固件开头直接出现 `eGON.BT0`、`BootStrap`、`BOOT`、`RKNS` 这类 ASCII 串，说明它是 BootROM 能直接识别的第一级镜像，而不是文件系统镜像。配合 `binwalk` 在 0x0、0x8000（LBA 64）、0x400 这几个偏移切出多段 ARM 代码，基本可以确定题目想让你还原"谁读谁、谁校验谁、校验失败走哪"。

**信号二：裸向量表与入口点。**
文件起始 8 字节是两个 4 字节对齐的指针，一个像栈顶、一个像复位向量，且按某个基址加载后字符串和跳转才自洽，这就是裸机二进制。常见基址是 0x00000000（Allwinner BROM 与低端 SRAM）和 0xFFFF0000 附近（Rockchip MaskROM），试错往往比翻手册快，但结论要拿手册核对。

**信号三：启动日志与版本串。**
`strings` 里出现 `sunxi`、`rk33`、`imx`、`brom`、`maskrom` 能直接锁定芯片家族；出现 `U-Boot SPL` 或 `U-Boot 20xx.xx` 说明镜像是多阶段拼接，且 proper 也在里面。串口日志里的 `BootROM`、`Trying to boot from`、`checksum error` 是最可靠的分阶段标尺。

**信号四：签名材料残留。**
镜像尾部有 256/512 字节的高熵块，或 FIT 里出现 `algo = "sha256,rsa2048"`、`key-name-hint`、`/signature` 节点，说明存在验签链路。此时第一件事不是 patch，而是判断公钥摘要是否烧进了 OTP——烧了就只能打解析逻辑，没烧才有绕过空间。

判读顺序：先用头定家族（信号一），再用基址试反汇编（信号二），然后从字符串确认阶段数（信号三），最后才判断验签是否真的在跑（信号四）。顺序颠倒会在错误的阶段上浪费大量时间，尤其别在还没确认家族前就去猜签名算法。

## 核心知识点

### 1. 启动链各阶段职责与内存边界

上电后 CPU 从固定复位地址取指，执行的是 SoC 内固化的 BootROM（mask ROM / iROM / BROM）。它没有 DRAM 可用，只能跑在片上 SRAM，因此每一步都受体积约束：按 fuse 与 GPIO 决定的顺序探测启动介质，把第一级镜像读进 SRAM、算校验、跳转，全部失败就落到 USB 下载模式。

    BootROM    固化在片内，跑 SRAM，只认自家镜像头；一切失败都落到 FEL / MaskROM / SDP
    SPL/TPL    仍跑 SRAM（几十 KB 量级），职责是 DDR 训练 + 把 U-Boot proper 搬进 DRAM
    U-Boot     跑 DRAM，带驱动、环境变量、文件系统，负责加载 kernel 与 dtb
    kernel     解压后接管 MMU 与外设，最后 exec init 并挂载 rootfs

四个阶段的交接物是"镜像 + 入口地址"而不是函数调用：上一阶段把控制和参数塞进寄存器后直接跳过去，所以任何一段被换掉，后面整条链都会失效。

内存预算决定镜像形态：SPL 必须塞进 SRAM，`CONFIG_SPL_MAX_SIZE` 就是这条硬约束的产物，所以它只做 DDR 初始化和搬运；proper 没有体积焦虑，才有环境变量、USB、网络和文件系统。部分平台在两者之间再插一层 TPL，把装不下的初始化拆出去。

判断题目卡在哪一环，先数镜像里有几个阶段：只有一个头加一段代码说明只到 SPL，出现 `bootcmd`/`bootargs`/`ext4load` 才说明 proper 在内。

判据：中段出现大量写同一基址的 `str`（DDR 控制器寄存器序列）通常是 SPL；出现 `bootcmd`、`bootargs`、`dhcp` 字符串则是 U-Boot proper。

### 2. BootROM 行为与各家启动头

BootROM 是攻击面最集中的地方：它解析的镜像头完全由攻击者控制，而多数消费级固件只做校验和、不做签名。三家常见形态差异很大，头结构互不兼容，别拿一家的偏移表套另一家。

- Allwinner：偏移 0x00 是 8 字节 `eGON.BT0`，0x04 是 32 位校验和，0x08 是含头总长，0x0C 是 `SPL` 标记加版本。校验和等于从 0x0C 到 length 的所有 32 位小端字累加（模 2^32）。校验不过就进 FEL（USB 下载模式），可用 `sunxi-fel` 读内存、写内存、直接执行。
- Rockchip：`idbloader.img` 通常写在 LBA 64（0x8000 偏移），由 DDR init blob 与 SPL 拼接，头部带 `RKNS` 标签，部分 loader 的头部字段经过 RC4 混淆。MaskROM 模式用 `rkdeveloptool` 通信，升级包用 `boot_merger` 合并。
- NXP i.MX：镜像偏移 0x400 处是 IVT（tag 0xD1，大端），含 entry、DCD 指针、boot data 与 CSF；DCD 在跳转前把 DDR 配好。只有开了 HAB 才有 RSA 验签，公钥哈希烧在 OCOTP。

判据：先定位头再定家族。`eGON.BT0` 出现就不要去找 Rockchip 的扇区偏移，i.MX 的 0xD1 也不会出现在 Allwinner 镜像里。

```
0x00  "eGON.BT0"        8 字节启动魔术
0x04  checksum          u32，0x0C..length 的字累加
0x08  length            u32，含头总长
0x0C  "SPL" + version   u32 标记
i.MX IVT @0x400 : tag=0xD1 | length | entry | dcd | boot_data | csf
Rockchip idbloader @LBA64 = ddr.bin + spl，头部标签 "RKNS"
```

### 3. U-Boot 侧镜像格式

`u-boot.bin` 是链接后的裸二进制，加载地址由链接脚本和板级配置决定，谁读它谁负责放到正确地址；`u-boot.img` 在外面套了一层 legacy uImage 头（64 字节，magic `0x27051956`，含头 CRC32、载荷长度、load/entry 地址、OS/arch/type/comp 与 32 字节名字），SPL 读的通常是这一层。较新的平台改用 FIT（`u-boot.itb`），一个容器里打包多个 dtb 与配置，并挂 hash/签名节点。

SPL 靠 `__image_copy_start`/`__image_copy_end` 这对符号实现"把自己搬进 DRAM 再继续跑"；它的设备树来源是 `CONFIG_SPL_OF_CONTROL`，dtb 要么编进二进制的 `.dtb` 段（`CONFIG_OF_EMBED`），要么追加在文件尾部（`CONFIG_OF_SEPARATE`）。`mkimage -T` 的类型字段决定载荷解释方式，`kernel`、`ramdisk`、`flat_dt`、`firmware`、`script`、`filesystem` 各不相同，类型与内容不匹配往往就是复现失败的根因。

判据：`mkimage -l` 能列出头就是 legacy uImage；`dumpimage -T flat_dt` 能解出节点则是 FIT；两者都不认就回到裸二进制猜测。

```
u32 magic   = 0x27051956
u32 hcrc    头部 CRC32
u32 time
u32 size    载荷长度
u32 load    加载地址
u32 ep      入口地址
u32 dcrc    载荷 CRC32
u8  os / arch / type / comp
char name[32]
```

### 4. 签名与校验

FIT 的验签是两层结构：`hash-*` 节点保证"内容没坏"，`signature-*` 节点保证"内容是我签的"。签名节点的 `algo` 决定算法族：`sha256,rsa2048` 是 PKCS#1 v1.5，带 `-pss` 后缀是 PSS，`sha256,ecdsa256` 是 ECDSA；`key-name-hint` 只是给 `fit_check_sign` 找公钥的提示，不是信任根本身。真正做验签要求 U-Boot 编进 `CONFIG_FIT_SIGNATURE` 以及对应的 `CONFIG_RSA`/`CONFIG_ECDSA`，且公钥被编译进控制 DTB 的 `/signature` 节点。

关键判据：如果 U-Boot 里只有 hash 没有公钥，删掉 `signature` 节点或改小被签范围都能让镜像"合法"，这往往是题目留的口子；反之若 eFuse 的 secure boot 位已烧，BootROM 会在 SPL 之前用烧死的公钥验 RSA，改镜像必然失败，只能转去打头解析而不是绕签名。

```
images {
  kernel-1 {
    data = /incbin/("Image");
    hash-1 { algo = "sha256"; };
  };
};
configurations {
  conf-1 {
    kernel = "kernel-1";
    signature-1 { algo = "sha256,rsa2048"; key-name-hint = "dev"; };
  };
};
```

### 5. 逆向手段

拿到 BootROM 本体后（从手册标注的地址段 dump，或题目直接给），静态分析的第一要务是**基址**。Ghidra 用 raw binary 导入，Language 选 `ARM:LE:32:v7`，Base Address 按芯片填（Allwinner 常见 0x00000000，Rockchip MaskROM 在 0xFFFF0000 一带，具体以手册为准）；基址错了，字符串引用和跳转表会整体错位，看起来像一堆数据。

入口靠结构体而不是符号表：USB 设备描述符以 `0x12 0x01` 开头、长度 18 字节，顺着描述符指针能逆到端点处理函数；`FEL`/`BROM`/`MaskROM` 字符串与 `checksum error`、`bad magic` 之类报错文本直接标出关键分支；命令分发则表现为一段密集的 `cmp` 加跳转表。

动态侧最省事的是 `sunxi-fel`：读 BROM 版本、读写物理内存、跳到任意地址执行，等于白送一个调试器。硬件路线是 UART（115200 8N1 抓完整启动日志，能看清每次校验失败后的落点）和 JTAG/SWD（OpenOCD 在复位向量处 halt，比猜基址可靠）。

没有硬件时用 Unicorn 只映射头解析与比较那几百字节，把外设轮询的返回值打桩；别试图跑完整 BROM，第一次读外设寄存器就会卡死在轮询里。

定位校验循环的土办法是搜常量：镜像长度会以立即数形式出现在比较指令附近，`0x27051956` 与 `eGON` 的 ASCII 也会被当成立即数引用；顺着引用找到循环，再看谁在做 32 位累加并与头里 0x04 偏移处的字比较，那段几乎必然是校验函数。

别忽略异常向量表：BROM 的向量表通常就排在基址开头，一条条 `b` 或 `ldr pc, ...` 顺序排下来，从向量表跳到处理函数再找 `memcpy`，是定位"读头"代码最快的路线。

判据：能连续找到"读头 → 算校验和 → 比较 → 跳转或落 FEL"这四个动作，主线就算握住了。

### 6. 常见题型

- 校验函数 patch：改掉 `cmp`/`b.ne`，或让校验函数直接返回 0，使篡改后的载荷通过 BootROM 或 SPL 的检查。
- 头部字段混淆：把 `length` 改小，让校验只覆盖前缀，恶意代码放在"不参与校验但仍会被加载"的尾部。
- BootROM 命令注入：命令解析用 `strcpy`/`sprintf` 写进固定大小栈缓冲，超长参数直接覆盖返回地址。
- FEL/SDP 协议越界：`FEL_WRITE` 的地址与长度缺少边界检查，可以写到 SRAM 之外或覆盖协议栈上的返回地址。
- U-Boot 环境变量注入：串口下 `setenv bootargs ... init=/bin/sh`，或环境分区无签名时直接改 `bootcmd`。
- 签名降级：镜像同时提供签名与未签名配置时，改 `default` 指向未签名配置，让 `bootm` 只做 hash 校验。
- 头部长度溢出：`length` 大于实际文件时读越界、小于实际时截断，两种都能让校验覆盖不到恶意段。
- 双份镜像取其一：`u-boot.img` 与 `u-boot.bin` 同时存在时，改哪一份取决于 SPL 的加载路径，改错了等于没改。
- 校验和回绕：32 位累加会回绕，构造增量补丁时按模 2^32 反推需要补的差值，比整段重算省事。

判据：题目给的写入原语落在哪个阶段（SPL 的 USB、U-Boot 的串口、kernel 的 ioctl），决定你用哪套工具复现；先确认"谁能写、写哪里"，再决定是 patch 还是打内存破坏。

## 攻击链与解题流程

### Step 1：识别容器与阶段切分

**目的**：确定镜像是裸 SPL、带 legacy 头的 `u-boot.img`、FIT 容器，还是整片 flash dump，并数出包含几个启动阶段。
**命令**：`binwalk -e fw.bin`；`mkimage -l u-boot.img`；`strings -a fw.bin | grep -Ei 'egon|rkns|u-boot|spl|brom'`
**失败分支**：binwalk 切不出东西时改用 `xxd` 手工看 0x0/0x400/0x8000；魔术串被截断就按长度字段反推真实起点。

### Step 2：解析头部并与校验逻辑对齐

**目的**：把 magic、length、checksum、load/entry 地址抄下来，算出校验覆盖区间，确认签名块是否落在区间外。
**命令**：`dumpimage -l u-boot.img`；`fdtget -l u-boot.itb /images`；自写 Python 按 u32 小端切字段打印
**失败分支**：校验和对不上别急着判镜像损坏，先把 checksum 字段按 0 代入重算——很多格式是"字段清零后累加"。

### Step 3：定位加载地址并反汇编关键阶段

**目的**：给 Ghidra 正确基址，让函数边界与字符串引用自洽，找出校验比较点。
**命令**：`arm-none-eabi-objdump -D -b binary -marm --adjust-vma=0x0 spl.bin`；Ghidra raw binary + `ARM:LE:32:v7`
**失败分支**：反汇编一片 `.word` 说明基址或指令集选错，换基址、加 `-Mforce-thumb` 再试。

### Step 4：复现校验与跳转分支

**目的**：确认校验失败究竟跳到哪，为 patch 锁定唯一需要修改的指令。
**命令**：`sunxi-fel -v version`；`sunxi-fel read 0x00000000 0x8000 brom.bin`；Unicorn 映射 SRAM 后单步到比较指令
**失败分支**：硬件不在手边就用 Unicorn 只跑头解析片段；若卡在外设轮询，跳过轮询直接把比较结果寄存器打桩。

### Step 5：构造绕过并端到端验证

**目的**：让篡改后的镜像真的启动，而不是只让某个函数返回 1。
**命令**：改完重算 checksum → `mkimage -f x.its x.itb` 重打包 → 上板或模拟器看串口是否打出 `U-Boot 20xx.xx`
**失败分支**：仍失败就找第二处校验（SPL 验 U-Boot、U-Boot 验 kernel），单点 patch 往往只过第一关。

## 常见变体与绕过

- **校验和与长度耦合**：同一个 `length` 字段既决定"读多少"又决定"校验多少"，改它会同时挪动两条边界，要么补零保持累加不变，要么改比较的目标值。
- **头在扇区对齐处**：Rockchip 的 idbloader 在 LBA 64、i.MX 的 IVT 在 0x400，从 0x0 直接解析必然失败，先用 `xxd -s 0x8000` 扫对齐点。
- **A/B 双槽回退**：BootROM 或 SPL 会回退到备份槽，而备份槽往往没跟着升级签名策略，天然降级通道。
- **FIT 多配置**：`configurations` 里同时存在签名与未签名配置，谁被 `default` 指向决定了验不验签。
- **环境变量分区无签名**：改 `bootargs`/`bootcmd` 比改代码省事，一行 `init=/bin/sh` 就能换到 shell。
- **OTP 未烧写**：secure boot 使能位没烧时，同一份固件走的是"只校验和不验签"分支，开发板与量产机的差异常是题眼。
- **Thumb/ARM 混编**：SPL 常以 Thumb 编译，向量表最低位为 1 表示 Thumb 入口，反汇编要跟着切模式。
- **头部 CRC 与签名共用一个长度字段**：改内容后必须同步重算 CRC，否则连第一道 hash 都过不去。

## 工具与脚本模板

    # 0. 先判类型：看头 4~8 字节，再决定走哪条链
    xxd -l 64 firmware.bin
    file firmware.bin

    # 1. 容器与切片
    binwalk -e firmware.bin
    binwalk -A firmware.bin                # 按指令密度扫 ARM/Thumb 段
    binwalk -e --dd='.*' u-boot.img

    # 2. U-Boot legacy 头与载荷
    mkimage -l u-boot.img
    dumpimage -l u-boot.img
    dumpimage -T flat_dt -p 0 -o ctrl.dtb u-boot.itb

    # 3. FIT 验签复核
    fit_check_sign -f u-boot.itb -k u-boot.dtb
    fdtget -l u-boot.itb /images

    # 4. Allwinner 侧（FEL / eGON）
    sunxi-fel version
    sunxi-fel read 0x00000000 0x10000 brom.bin
    sunxi-fel -v write 0x40000000 spl.bin
    sunxi-fel exec 0x40000000

    # 5. Rockchip / i.MX 侧
    rkdeveloptool ld loader.bin
    rkdeveloptool rd 0x00000000 0x8000 maskrom.bin
    imx_usb_loader -v u-boot.imx

    # 6. 反汇编：基址按手册填，Thumb 段加 -Mforce-thumb
    arm-none-eabi-objdump -D -b binary -marm --adjust-vma=0x0 brom.bin

    # 7. 校验和：checksum 字段清零后累加 0x0C..length（mod 2^32）
    python chksum.py spl.bin

    # 8. 调试接入
    openocd -f interface/ftdi/ft2232.cfg -f target/sunxi.cfg
    # 串口 115200 8N1，看 "Trying to boot from" 判断卡在哪一阶段

    # 9. 环境变量分区（无签名时最省事的入口）
    fw_printenv -c fw_env.config
    mkenvimage -s 0x20000 -o env.bin env.txt

    # 10. 裸二进制里搜常量
    strings -a -t x brom.bin | grep -Ei 'egon|rkn|spl'

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `mkimage -l` 报 Bad Magic Number | 文件其实是裸 `u-boot.bin` 或 FIT | 先 `file` 加 `xxd` 看头 4 字节，FIT 改用 `dumpimage -T flat_dt` |
| 反汇编全是 `.word` | 基址或 ARM/Thumb 模式选错 | 换基址重试，并给 objdump 加 `-Mforce-thumb` |
| 校验和怎么算都不对 | 算法是"字段清零后累加"或按大端累加 | 把 checksum 字段置 0 重算，再试大端与小端两种读法 |
| patch 后校验仍失败 | 存在第二级校验或镜像二次封装 | 分别定位 SPL 验 U-Boot、U-Boot 验 kernel 的两处比较点 |
| 改完长度镜像不启动 | 长度字段同时被搬运与校验使用 | 保持总长不变，用填充字节或等长替换 |
| `fit_check_sign` 通过但板子拒启 | 公钥摘要与 OTP 中的不一致 | 比对控制 DTB 的 `/signature` 节点与 eFuse 内容，别只信本地公钥 |

验证要点：patch 之后不要只看"函数返回 1"，要把改过的镜像按原加载路径重新走一遍——校验和的输入区间、签名的覆盖范围、搬运的长度三者必须同时自洽。最省事的自证方式是先在模拟器里跑到跳转指令且寄存器里的入口地址正确，再上板看串口是否越过 `U-Boot SPL` 那道打印。

## 进阶方向

- 用 Unicorn 搭最小 BROM 模拟器：映射 SRAM、给 USB 端点打桩，跑通 FEL 命令分发表。
- 顺着 OTP 公钥摘要追到 U-Boot 控制 DTB，画出完整信任根传递路径。
- 对比同一 SoC 不同 BootROM 版本的差异，补丁常集中在描述符解析与长度校验上。
- 按源码把 `bootm` 的校验流程走一遍，标出无签名时被跳过的分支。
- 对照 ARM Trusted Firmware 的 BL1/BL2/BL31 分层，理解 BootROM 与固件安全启动的职责边界。
- 研究 DDR 训练失败时的降级路径：部分 BootROM 会退回低速模式并重试，这条分支常被忽略。

## 参考来源

- U-Boot 官方文档中 uImage.FIT 目录下的 signature、verified-boot 与 mkimage 说明
- sunxi-tools 源码及其 FEL 协议、eGON 头相关说明
- rkdeveloptool、upgrade_tool 的镜像格式说明与 rkbin 固件仓库
- NXP i.MX 参考手册的 Boot 章节（IVT、DCD、HAB）
- ARMv7-A 架构参考手册中的异常向量与启动约定
- Ghidra 官方文档的 raw binary 导入与 ARM 处理器模块说明
