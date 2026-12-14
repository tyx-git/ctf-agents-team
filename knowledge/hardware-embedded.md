---
title: CTF Hardware - 嵌入式设备、固件与总线协议
categories: ["misc"]
topics:
  - UART
  - JTAG/SWD
  - SPI/I2C
  - 固件提取
  - squashfs/UBIFS
  - 逻辑分析仪
  - 侧信道与故障注入
signals:
  - uart
  - jtag
  - swd
  - spi
  - i2c
  - binwalk
  - unsquashfs
  - ubireader
  - flashrom
  - openocd
  - pulseview
  - sigrok
  - side-channel
  - glitch
  - router firmware
  - iot
load_when: 题目给出固件镜像（.bin/.img/.trx）、逻辑分析仪抓包（.sal/.sr/.vcd）、板子照片/排针/网口，或要求从 UART/JTAG/SPI/I2C 接口、固件解包、侧信道与故障注入里取 flag。
---

# CTF Hardware - 嵌入式设备、固件与总线协议

> **适用版本**: binwalk 2.3.x / 3.x, squashfs-tools 4.6, OpenOCD 0.12, sigrok-cli 0.7+, PulseView 0.4.x, ChipWhisperer 5.6+
> **最后更新**: 2026-11-28
> **覆盖**: UART/JTAG/SWD/SPI/I2C 识别接线、固件 dump 与解包、路由器/IoT 服务分析、逻辑分析仪协议解码、侧信道/故障注入入门
> **参考**: binwalk 官方仓库, sigrok 协议解码器列表, OpenOCD 文档, ChipWhisperer 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [接口识别与接线（UART/JTAG/SPI/I2C）](#接口识别与接线uartjtagspii2c)
  - [固件提取与文件系统还原](#固件提取与文件系统还原)
  - [路由器与 IoT 服务分析](#路由器与-iot-服务分析)
  - [逻辑分析仪与协议解码](#逻辑分析仪与协议解码)
  - [侧信道与故障注入入门](#侧信道与故障注入入门)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：侦察与题型判定](#step-1侦察与题型判定)
  - [Step 2：接口定位与接线](#step-2接口定位与接线)
  - [Step 3：固件 dump](#step-3固件-dump)
  - [Step 4：解包与文件系统还原](#step-4解包与文件系统还原)
  - [Step 5：静态与服务分析](#step-5静态与服务分析)
  - [Step 6：验证与取 flag](#step-6验证与取-flag)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

硬件题的输入只有四种形态，先看清形态再动手，不要拿到板子就找串口：

| 输入形态 | 第一动作 | 目标产物 |
|----------|----------|----------|
| `.bin`/`.img`/`.trx`/`.chk` 单文件 | `file` + `binwalk` | 可挂载的 rootfs |
| `.sal`/`.sr`/`.vcd`/`.logicdata` 抓包 | 用 PulseView 或 Logic 2 打开 | 解出的字节流 |
| 板子 + 排针/焊盘 | 万用表定 GND，再定 TX | UART console / JTAG halt |
| 板子 + 网口 | `nmap -sV -p-` | shell 或 Web 后台 |
| 板子 + 芯片（25Q 系列） | SOIC-8 夹子 + flashrom | 完整 flash 镜像 |

五分钟内按顺序做完：

1. `file artifact && xxd -l 64 artifact` —— 头部 magic 决定后续工具链（见下表）。
2. 单文件固件先 `binwalk artifact | head -30`，盯 `squashfs`/`UBI`/`JFFS2`/`gzip` 的偏移。
3. 抓包文件先数通道：只有 1 条线且空闲高电平 → UART；有连续时钟 → SPI/JTAG；两条都空闲高 → I2C。
4. 有网口先扫端口和默认口令，比拆固件快得多。
5. 拿到 shell 后第一件事是 `cat /proc/mtd`、`mount`、`nvram show`，确认 flag 在哪个分区。

固件头 magic 速查：

| magic / 字符串 | 容器 | 处理 |
|----------------|------|------|
| `hsqs` | squashfs 小端 | `unsquashfs -d out img` |
| `sqsh` | squashfs 大端 | `sasquatch` |
| `UBI#` | UBI 镜像 | `ubireader_extract_images` |
| `HDR0` | Netgear TRX | `binwalk -e` 切出各段 |
| `CSYS`/`CHK` | D-Link 封装 | 找内层 squashfs 偏移 |
| `\x27\x05\x19\x56` | uImage | `dd` 跳过 64 字节头 |
| `\x85\x19` | JFFS2 | `jefferson` |

## 核心知识点

### 接口识别与接线（UART/JTAG/SPI/I2C）

**UART** 是硬件题第一入口：3.3V TTL、空闲高电平、8N1、无时钟线。常见波特率 115200/57600/38400/9600。

- 定 GND：万用表通断档，一端接屏蔽罩/螺丝孔/大面积覆铜，另一端逐脚试，响的就是 GND。
- 定 TX：上电瞬间用示波器或逻辑分析仪看哪根线有 3.3V 突发脉冲；板子的 TX 在启动时会吐大量日志。
- 接线：USB-TTL 的 GND 先接，再 `RX←板TX`、`TX→板RX`（交叉）。只想看日志就只接 GND + RX 两根，最安全。
- 不要接 USB-TTL 的 VCC：板子自己供电时两路电源互顶，轻则乱码重则烧稳压。

判断波特率有两个办法：一是试标准值；二是抓最短脉宽，`baud ≈ 1 / 最短位宽`，115200 对应 8.68 µs。

```bash
ls /dev/ttyUSB*; dmesg | tail -5
python3 -m serial.tools.miniterm /dev/ttyUSB0 115200
screen /dev/ttyUSB0 115200
```

**JTAG**（IEEE 1149.1）用 TCK/TMS/TDI/TDO，可选 TRST/VREF。识别特征：TCK 上有连续时钟，TMS 在 TCK 上升沿变化；引脚数 4–20 不等。JTAG 的最大价值是**在系统启动前 halt CPU**，不依赖登录，可直接读 flash、改 PC。

```bash
openocd -f interface/ftdi/ft232h.cfg -f target/stm32f1x.cfg
# 另开一个终端
telnet localhost 4444
> halt
> dump_image flash.bin 0x08000000 0x100000
> reg pc
> mdw 0x08000000 8
```

**SWD** 是 ARM Cortex-M 的两线版（SWDIO/SWCLK），OpenOCD 里 `transport select swd` 即可，接线比 JTAG 少一半，CTF 里更常见。

**SPI flash**（25Q/25X 系列，8-pin SOIC）是固件本体：CS/CLK/MOSI/MISO + VCC/GND。板子**必须断电**再用夹子，否则芯片和 SoC 抢总线会读出脏数据。

```bash
flashrom -p ch341a_spi -r spi_dump.bin
flashrom -p ch341a_spi -w patched.bin
```

**I2C** 是 SCL/SDA 两线、开漏、需要 4.7k 上拉，7 位地址。在设备上直接 `i2cdetect -y 1`；离线只能靠逻辑分析仪解。24Cxx EEPROM 里常放 MAC、序列号和出厂口令。

| 观察到 | 结论 |
|--------|------|
| 单线空闲 3.3V，启动瞬间密集窄脉冲 | UART TX |
| 一条恒定方波 + 一条随 CS 拉低成组变化 | SPI |
| 两线空闲高，时钟成 9 脉冲一组突发 | I2C |
| 4–5 线，TCK 连续，TMS 有规律跳变 | JTAG |
| 两线，一条时钟，一条双向半双工 | SWD |

### 固件提取与文件系统还原

两条路：**从设备 dump**（拿到的是完整 flash，含 bootloader 与环境变量）或**用厂商镜像**（干净但可能被裁掉分区）。

现场 dump 的三条命令链：

```bash
# 1) U-Boot 阶段（启动时按任意键打断）
sf probe 0
sf read 0x80000000 0x0 0x1000000
md.b 0x80000000 0x40
tftpboot 0x80000000 full_dump.bin

# 2) Linux 内（已有 shell）
cat /proc/mtd
dd if=/dev/mtd0 of=/tmp/mtd0.bin
nanddump -f /tmp/nand.bin /dev/mtd2

# 3) 离线（夹子 + 编程器）
flashrom -p ch341a_spi -r spi_dump.bin
```

离线解包标准流程：

```bash
binwalk firmware.bin | head -30         # 只看签名与偏移
binwalk -e firmware.bin                 # 提取到 _firmware.bin.extracted/
binwalk -E firmware.bin                 # 熵图：接近 1.0 的平坦段通常加密/高压缩
```

`-Me`（递归 matryoshka）是 binwalk 2.x 的选项，3.x 重写后行为有差异，逐层手动 `-e` 最稳。

各文件系统的正确工具：

```bash
unsquashfs -l rootfs.squashfs | head    # 先列目录，确认没解错
unsquashfs -d rootfs rootfs.squashfs
unsquashfs -no-xattrs -d rootfs rootfs.squashfs   # 宿主机 xattr 报错时
sasquatch -d rootfs_be rootfs_be.squashfs         # 大端 / LZMA 变种
ubireader_extract_images firmware.bin             # UBI 卷 → ubifs 镜像
ubireader_extract_files -o ubifs_out ubifs.img
jefferson -d jffs2_out rootfs.jffs2
cramfsck -x cramfs_out rootfs.cramfs
```

UBI 不能直接当文件系统解：它由 2048 字节页 + 64 字节 EC 头组成，且逻辑块与物理块有映射表。先 `ubireader_extract_images` 拆出卷，再对卷做 `ubireader_extract_files`；需要挂载时走 `ubiattach` + `mount -t ubifs`。

解包后立刻做四件事：读 `/etc/shadow`、`grep -rn "password\|admin\|flag" etc/`、看 `/etc/init.d/` 启动脚本、找 `httpd`/`cgi-bin`/`nvram` 二进制。

### 路由器与 IoT 服务分析

固件解出来后，优先级是「能跑起来 > 能读源码 > 硬啃汇编」。

```bash
file rootfs/usr/sbin/httpd
checksec --file=rootfs/usr/sbin/httpd
qemu-mipsel -L rootfs rootfs/usr/sbin/httpd      # 用户态仿真，最快
nmap -sV -p- 192.168.1.1
```

- **用户态仿真**优先：`qemu-mipsel -L rootfs` 把 `-L` 指到解包目录，动态链接器就能找到库。缺库时 `LD_LIBRARY_PATH` 或直接 chroot。
- **全系统仿真**用 firmadyne/firmAE，代价高但能跑起完整 init，适合跟启动流程。
- **Web 侧**看 `cgi-bin` 里的二进制，Ghidra 选对处理器（MIPS little-endian / ARM），重点找 `system`、`popen`、`strcpy` 的调用点，参数是否来自 `QUERY_STRING`。
- **硬编码凭据**：`strings -n 6 rootfs/usr/sbin/httpd | grep -iE "admin|pass|root"`；`/etc/shadow` 里 `$1$` 是 MD5 crypt，用 `john` 跑。
- **NVRAM**（Broadcom 平台）是键值库，默认口令与 flag 常在里面：`nvram show | grep -i flag`。

### 逻辑分析仪与协议解码

抓包题的胜负手是**采样率**和**触发**，不是软件。

- 采样率至少 4× 目标速率：UART 115200 用 1 MS/s 足够；SPI 跑 50 MHz 就得上 200 MS/s，多数廉价分析仪做不到，此时只能降速或只解低速总线。
- 一定要用边沿触发（如 CS 下降沿）而不是自由跑，否则长抓包里对齐全靠猜。
- 解码失败先查三件事：波特率、位序（UART 是 LSB first）、电平是否反相（经 RS232 电平转换后极性翻转）。

```bash
sigrok-cli -d fx2lafw --config samplerate=1m --time 5 -C D0,D1 -o cap.sr
sigrok-cli -i cap.sr -P uart:rx=D0:baudrate=115200 -A uart=rx_data
sigrok-cli -i cap.sr -P spi:clk=D0:mosi=D1:miso=D2:cs=D3 -A spi=mosi-data
```

Saleae 的 `.sal` 本质是 zip，可以 `unzip -l capture.sal` 看结构，但通常直接用 Logic 2 打开并导出 CSV/VCD，再喂给 sigrok。PulseView 的 PD 里 `uart`/`spi`/`i2c`/`jtag`/`swd`/`spiflash` 都可直接叠：先解 `spi`，再把其输出接到 `spiflash`，能直接把 flash 读命令还原成字节流。

时长换算：115200 8N1 下每字节约 87 µs，1 MB 固件要抓约 87 秒，务必先触发再长时间抓。

### 侧信道与故障注入入门

CTF 里这条线分两种：**给真机**（ChipWhisperer 之类）和**给 trace 数据**（numpy 数组 + 明文），后者更常见。

**功耗分析（CPA/DPA）**：对 AES 第一轮 S-box 输出建 Hamming weight 模型，与每条 trace 的每个采样点求相关系数，峰值最大的猜测就是密钥字节。要点是 trace 必须对齐（用 trigger 或对已知模式做互相关对齐），否则相关性会被抹平。

```python
import numpy as np
HW = np.array([bin(i).count("1") for i in range(256)])
SBOX = np.array([...])                      # 标准 AES S-box，256 字节
traces = np.load("traces.npy")              # (N, L) float
pts = np.load("plaintexts.npy")             # (N, 16) uint8
for b in range(16):
    hyp = HW[SBOX[pts[:, b][:, None] ^ np.arange(256)[None, :]]]   # (N, 256)
    corr = np.corrcoef(hyp.T, traces)[:256, 256:]                  # (256, L)
    print(b, hex(int(np.abs(corr).max(axis=1).argmax())))
```

**故障注入（glitch）**：在密码比较或签名校验的瞬间拉低电压/打短时钟，让 `if (strcmp(...))` 走错分支。ChipWhisperer 的关键参数是 `glitch_width`、`glitch_offset`、`ext_trigger`，靠扫参数网格找「设备复位但不崩」的窗口。CTF 里更常见的是让你分析一段已知 glitch 参数下的 trace，判断哪一拍被打断。

真机题的物理前提：能找到 trigger 引脚（GPIO 在关键操作时拉高）、能稳定供电、能重复复位。三者缺一就别在侧信道上耗时间。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/电气层（UART、JTAG、SPI、I2C 的时序与 squashfs/UBI 容器布局）｜L2 实现/库层（binwalk、flashrom、OpenOCD、unsquashfs 的版本行为）｜L3 工具/环境层（发行版打包、udev 规则、qemu-user、板级供电）｜L4 题型/出题层（真机接线题是否还办得起来）。
- **L1｜UART 8N1 与 JTAG/SPI/I2C 电气语义**：仍然成立。115200/57600 波特率、空闲高电平、只接 GND 与 RX 的两线接法、IEEE 1149.1 的 TCK/TMS/TDI/TDO、SPI 的 CS/CLK/MOSI/MISO、I2C 的 7 位地址加 4.7k 上拉都是物理层约定，正文"先万用表定 GND 再定 TX"仍是唯一稳妥入口，不随工具升级变化。
- **L1｜squashfs/UBI/JFFS2 容器布局**：仍然成立。`hsqs` 与 `sqsh` 的大小端、`UBI#` 的 2048 字节页加 64 字节 EC 头、JFFS2 的 magic 都是冻结格式，squashfs-tools 4.6（2023）仍能解；例外是固件用 zstd 压缩块时老版 `unsquashfs` 会报不支持的压缩器，需换新构建。
- **L2｜binwalk 3.x 的 Rust 重写**：窗口收窄。2.3.4 之后的 3.1.0 是完整 Rust 重写且 CLI-only，`import binwalk` 的 Python API 与插件机制整体消失，`-Me` 合并写法要拆成 `-M` 与 `-e`，解包目录层级也与 2.x 不同；正文"逐层手动 -e 最稳"这句反而更该保留，或装 binwalk3 兼容层。
- **L2｜flashrom 与 ch341a_spi**：条件可用。编程器名 `ch341a_spi` 在 1.3、1.4 未变，SOIC-8 夹子离线读 25Q 系列仍是标配；但新的打包方式把 udev 规则拆到独立包，非 root 直接跑会报找不到设备，题场要先确认规则装没装。
- **L2｜OpenOCD 0.12 的配置路径**：条件可用。`interface/ftdi/ft232h.cfg` 这类写法在 0.12 之后按 adapter 驱动重组，0.11 时代的部分路径名已对不上；SWD 必须显式 `transport select swd`，否则默认走 JTAG 连 Cortex-M 会直接失败。
- **L3｜qemu-user 的 -L 用户态仿真**：窗口收窄。`qemu-mipsel -L rootfs rootfs/usr/sbin/httpd` 仍是最快路径，但新发行版的 qemu-user 要装 `qemu-user-static` 并注册 binfmt 才能透明执行；全系统仿真改用 firmAE 或 EMBA，firmadyne 长期停更，别再照老教程装。
- **L3｜ChipWhisperer 与 trace 数据**：条件可用。给 numpy trace 的题仍是主流，Hamming weight 加 `np.corrcoef` 的 CPA 流程不变；坑在 numpy 2.0（2024-06）移除了 `np.float_` 等别名，抄来的脚本会直接 AttributeError，改 `np.float64` 即可。
- **L4｜题型结构的变化**：条件可用。真机接线题要物流与硬件，2023 年后主要出现在线下赛；线上赛更多给"单文件固件加加密段"，此时 `binwalk -E` 的熵图与 `file`、`xxd` 的头部判据，比写解包脚本更关键。
- **验证**：`binwalk --help` 看是否只剩 CLI 选项且出现 `--matryoshka`（是则 3.x），`unsquashfs -s` 与 `openocd --version` 对一次版本，最后在 `flashrom -L` 的输出里确认 `ch341a_spi` 这一项仍在支持列表中。

## 攻击链与解题流程

### Step 1：侦察与题型判定

```bash
file artifact.bin
xxd -l 64 artifact.bin
binwalk artifact.bin | head -30
strings -n 8 artifact.bin | grep -iE "version|admin|console|uart|baud" | head
```

先回答三个问题：是纯文件还是真机？有没有网口/排针？固件是否加密（熵接近 1.0）？答案决定后面走哪条支线。

### Step 2：接口定位与接线

```bash
ls /dev/ttyUSB*; dmesg | tail -5
python3 -m serial.tools.miniterm /dev/ttyUSB0 115200
```

没输出就换波特率、交换 TX/RX、检查是否只接了 RX。拿到 U-Boot 提示符后先 `printenv` 和 `bdinfo`，这两条命令会告诉你 flash 布局和启动参数，比猜快十倍。

### Step 3：固件 dump

```bash
# U-Boot
sf probe 0; sf read 0x80000000 0x0 0x1000000; tftpboot 0x80000000 dump.bin
# Linux
cat /proc/mtd; dd if=/dev/mtd0 of=/tmp/mtd0.bin; nanddump -f /tmp/nand.bin /dev/mtd2
# 离线
flashrom -p ch341a_spi -r spi_dump.bin
```

优先拿全片镜像（含 U-Boot 环境变量），很多题的 flag 就藏在 `bootargs` 或 `nvram` 里，根本不用解文件系统。

### Step 4：解包与文件系统还原

```bash
binwalk -e firmware.bin
cd _firmware.bin.extracted
unsquashfs -d rootfs *.squashfs
# UBI 路线
ubireader_extract_images firmware.bin
ubireader_extract_files -o ubifs_out ubifs-root/*.ubifs
```

解完先 `du -sh rootfs` 和 `ls rootfs`，确认不是空壳（有些固件 squashfs 只是升级包的一部分）。

### Step 5：静态与服务分析

```bash
grep -rn "flag\|password\|admin" rootfs/etc/ | head -20
cat rootfs/etc/shadow
find rootfs -name "httpd" -o -name "*.cgi" -o -name "nvram"
qemu-mipsel -L rootfs rootfs/usr/sbin/httpd -p 8080
curl -s "http://127.0.0.1:8080/cgi-bin/diagnostic.cgi?host=;id"
```

命令注入点集中在「诊断/ ping / DNS 查询」这类页面，参数名常是 `host`、`ip`、`domain`、`cmd`。仿真跑通后先在本地打通，再上真机。

### Step 6：验证与取 flag

```bash
cat /flag; find / -name "flag*" 2>/dev/null
nvram show | grep -i flag
strings rootfs/usr/sbin/httpd | grep -i "flag{"
```

拿到候选值要回填验证：能 `cat` 到的才是真 flag，`strings` 命中的多半是测试残留。

## 常见变体与绕过

- **没有丝印/焊盘被封**：万用表找 GND，剩几个焊盘逐个当 TX 试；查主控 datasheet 的 UART 引脚定义。
- **UART 只出不进**：板子 RX 未接或固件关了 getty。只读日志也常含版本、崩溃栈、甚至 flag；要交互就改 `/etc/inittab` 加 `ttyS0::respawn:/bin/sh` 再回写 flash。
- **非标准波特率**：逻辑分析仪测最短脉宽反推；或在 U-Boot 里 `setenv baudrate 115200; saveenv`。
- **固件加密**：熵接近 1.0 时找 U-Boot 里的解密函数，key 通常硬编码在 bootloader；已知明文头（`hsqs`）可反推 AES-CBC 首块。
- **文件系统不认识**：`file -k`、`xxd` 看头；大端用 `sasquatch`，JFFS2 用 `jefferson`，cramfs 用 `cramfsck`。
- **只有签名 OTA 包**：找未签名分区、降级攻击、或环境变量注入（`bootargs` 加 `init=/bin/sh`）。
- **电平不匹配**：1.8V 主控直连 3.3V USB-TTL 会烧；用 TXS0108 之类电平转换。
- **看门狗复位**：抓日志时保持喂狗，或在 U-Boot 阶段打断，别让 Linux 起来重启。
- **读保护（RDP/security fuse）**：故障注入打掉保护，或从同一封装内的另一个核/调试口读。

## 工具与脚本模板

```bash
# Debian/Kali 一次装齐
sudo apt install binwalk squashfs-tools mtd-utils u-boot-tools picocom \
     flashrom sigrok-cli pulseview python3-serial openocd
pip install ubireader
```

| 工具 | 用途 | 一句话 |
|------|------|--------|
| binwalk | 签名扫描/提取/熵图 | 固件第一刀 |
| unsquashfs / sasquatch | squashfs 解包 | 大端/LZMA 用后者 |
| ubireader | UBI/UBIFS 拆解 | 不要直接解 ubifs 镜像 |
| flashrom + CH341A | SPI flash 读写 | 断电夹，别带电 |
| OpenOCD + JTAGulator | JTAG/SWD 扫描与 halt | 20 脚自动扫 |
| sigrok / PulseView | 逻辑分析与 PD 解码 | 采样率 ≥4× |
| qemu-user / firmadyne | 固件仿真 | 先用户态再全系统 |
| Ghidra | 多架构反编译 | 选对 processor |

串口波特率扫描与日志保存：

```python
import serial, time
for baud in (115200, 57600, 38400, 19200, 9600):
    try:
        with serial.Serial('/dev/ttyUSB0', baud, timeout=0.5) as s:
            time.sleep(0.3); s.reset_input_buffer(); s.write(b'\r\n')
            data = s.read(4096)
            print(baud, data[:120])
            if data: open(f'uart_{baud}.log', 'wb').write(data)
    except Exception as e:
        print(baud, e)
```

OpenOCD 读 flash 的最小配置：

```bash
openocd -f interface/jlink.cfg -c "transport select swd" -f target/nrf52.cfg \
        -c "init; halt; dump_image fw.bin 0x0 0x80000; shutdown"
```

`.sal` 转 VCD 后用 sigrok 批量解码：

```bash
unzip -o capture.sal -d cap_sal          # 内含 digital-*.bin 与元数据
# 用 Logic 2 导出 VCD，再：
sigrok-cli -i cap.vcd -P uart:rx=D0:baudrate=115200 -A uart=rx_data
sigrok-cli -i cap.vcd -P i2c:scl=D0:sda=D1 -A i2c=data-write
```

固件 fuzz 起手式（仿真跑通之后）：

```bash
afl-fuzz -Q -i seeds -o out -- ./rootfs/usr/sbin/httpd @@
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| UART 全是乱码 | 波特率错 / 电平反相 | 换 115200→57600；PD 里加 invert |
| 能收不能发 | TX/RX 没交叉 | 交换两根信号线 |
| 板子接上就不启动 | USB-TTL 的 VCC 顶了板子电源 | 只接 GND/TX/RX |
| `binwalk -e` 只出碎片 | 加密或自定义头 | 看 `-E` 熵；找 bootloader 解密 |
| `unsquashfs` 报 bad magic | 大端或 LZMA 变种 | 换 `sasquatch` |
| ubifs 挂载失败 | 少了 UBI 层/页大小不符 | 先 `ubireader_extract_images` |
| `qemu-mipsel` 报 not found | 架构或解释器路径错 | `readelf -h` 看 ELF；`-L rootfs` |
| SPI 解不出字节 | 采样率不足或 CPOL/CPHA 错 | 提高采样率；四种模式都试 |
| `.sal` 打不开 | 需要 Logic 2 | 让队友导 VCD/CSV |

验证顺序固定：**物理层**（有波形）→ **协议层**（出可读 ASCII）→ **数据层**（能挂载/能执行）→ **语义层**（找到 flag）。任何一步不通就退回上一步，不要在语义层硬猜数据层的问题。

## 进阶方向

- 固件仿真完整化：firmadyne / firmAE / FAT，跑起完整 init 后打 Web 与 UPnP。
- 仿真 + fuzz：`afl-fuzz -Q` 配合 Ghidra 定位的解析函数，或 `qemu-mipsel -g` + `gdb-multiarch` 动态调 MIPS。
- 侧信道系统训练：ChipWhisperer 的 SCA101 / Fault101 课程，从 AES CPA 打到 glitch 参数扫描。
- 私有无线协议逆向见 `knowledge/rf-sdr.md`；固件里的二进制逆向见 `knowledge/reverse-static-analysis.md` 与 `knowledge/reverse-dynamic-analysis.md`；拿到 shell 后的提权见 `knowledge/linux-privesc.md`。
- 练习顺序：binwalk 解包 → unsquashfs 读 shadow → qemu 用户态仿真 → 命令注入 → UART 抓 console → SPI dump → 逻辑分析仪解码 → 侧信道。

## 参考来源

- [binwalk 官方仓库（ReFirmLabs）](https://github.com/ReFirmLabs/binwalk) — 访问于 2026-11-28
- [squashfs-tools 官方仓库](https://github.com/plougher/squashfs-tools) — 访问于 2026-11-28
- [sigrok 协议解码器列表](https://sigrok.org/wiki/Protocol_decoders) — 访问于 2026-11-28
- [sigrok 项目主页](https://sigrok.org/wiki/Main_Page) — 访问于 2026-11-28
- [OpenOCD 官方网站](https://openocd.org/) — 访问于 2026-11-28
- [ChipWhisperer 文档：Getting Started](https://chipwhisperer.readthedocs.io/en/latest/getting-started.html) — 访问于 2026-11-28
- [ChipWhisperer 官方仓库](https://github.com/newaetech/chipwhisperer) — 访问于 2026-11-28
- [JTAGulator 官方仓库](https://github.com/grandideastudio/jtagulator) — 访问于 2026-11-28
- [flashrom 官方网站](https://www.flashrom.org/) — 访问于 2026-11-28
- [HackTricks: Firmware Analysis](https://hacktricks.wiki/en/hardware-physical-access/firmware-analysis/index.html) — 访问于 2026-11-28
- [HTB 硬件题 writeup（UART 与逻辑分析仪）](https://blog.bkisc.com/blog/bkisc/htb2023-hw/) — 访问于 2026-11-28
- [HTB Debugging Interface writeup（.sal 抓包解码）](https://cornfield.sh/htb-debug_interface/) — 访问于 2026-11-28
