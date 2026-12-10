---
title: "CTF Reverse - U-Boot 与嵌入式 bootloader 逆向"
categories: ["reverse"]
topics:
  - "U-Boot 镜像格式与加载地址"
  - "设备树 DTB 解析"
  - "启动脚本与环境变量"
  - "裸机固件的符号恢复"
signals:
  - "附件是 u-boot.bin/uImage/Image.itb/boot.scr"
  - "存在 0x27051956（uImage）或 0xD00DFEED（DTB）魔数"
  - "固件中能搜到 U-Boot 版本串与 bootcmd"
  - "题面提到路由器/摄像头/IoT 设备"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - U-Boot 与嵌入式 bootloader 逆向

> **适用版本**：U-Boot 2016.07 以后（FIT 与 `fw_setenv` 行为基本稳定）、dtc 1.6+、binwalk 3.x、Ghidra 11.x；板级差异尤其是环境变量存储偏移需实测
> **最后更新**：2026-12-10
> **覆盖**：镜像容器（legacy uImage/FIT）、设备树 DTB、启动脚本与环境变量、U-Boot 自身校验分支、裸机固件的基址与符号恢复
> **参考**：U-Boot 官方文档、DENX wiki、devicetree.org 规范、binwalk 与 Ghidra 仓库

**与既有文章的分工**：`reverse-firmware-extraction.md` 负责通用固件解包与文件系统还原，`reverse-uefi-bios-firmware.md` 负责 UEFI/BIOS 与 SPI Flash 结构；本文只处理 U-Boot 引导链（uImage/FIT/boot.scr/DTB）以及裸机镜像的静态还原。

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

**信号一：容器魔数直接命中**
附件偏移 0 处是 `27 05 19 56`（大端 0x27051956）即 legacy uImage；是 `d0 0d fe ed` 则是裸 DTB。两者都说明手里是"引导产物"而不是普通 ELF，后续所有地址计算必须以头部字段为准。

**信号二：FIT 的字符串侧写**
文件里能搜到 `images`、`configurations`、`kernel@1`、`fdt@1` 这类节点名，且开头也是 DTB 魔数，基本可判定为 `.itb`。`binwalk` 会把每个内嵌载荷都列出来，注意区分内联 `data` 与外置 `data-offset`。

**信号三：U-Boot banner 与 bootcmd**
`strings -t x` 命中 `U-Boot 2021.10`、`bootcmd=`、`bootargs=`，说明固件带完整 U-Boot 与环境变量区。优先去捞明文口令与 `setenv` 行，而不是先啃反汇编。

**信号四：脚本型镜像**
`boot.scr` 常被命名成 `boot.scr.uimg`，`mkimage -l` 会显示 `Type: Script`。去掉 64 字节头后是纯文本 U-Boot 命令，题目的校验逻辑（`if test` 比较某个变量）经常整段写在这里。

**信号五：无容器的高位地址代码**
既无 ELF 头也无镜像头，但偏移 0 附近是 `27 bd ff e0`（MIPS 的 `addiu sp,sp,-0x20`）或 ARM 向量表，属于裸机固件。需要先猜基址（0x80000000、0x9FC00000、0x08000000）再在 Ghidra 里建内存映射。

Triage 决策（按序命中即停）：

1. 偏移 0 是 `0x27051956` → legacy uImage，按 `ih_load`/`ih_ep` 建内存映射后反汇编载荷。
2. 偏移 0 是 `0xD00DFEED` → 裸 DTB，直接 `dtc -I dtb -O dts` 读 `/chosen` 与 `/memory`。
3. DTB 中出现 `images`/`configurations` 节点 → FIT，按 `/configurations` 的 default 选 kernel/fdt/ramdisk 组合。
4. 有 `U-Boot 20xx.xx` banner 或 `bootcmd=` → 走环境变量与启动脚本路线，先捞明文。
5. 全是高位地址指令且无容器头 → 裸机镜像，按 0x80000000/0x9FC00000 试基址并核对 `$gp`。

## 核心知识点

### 1. uImage 与 FIT：容器头决定加载与入口

legacy uImage 是 64 字节大端头加原始载荷：`ih_load` 是载荷应被搬到的运行地址，`ih_ep` 是跳转入口，两者都不是文件偏移。FIT（`.itb`）本质是一棵 DTB，`/images` 下按 `kernel@1`、`fdt@1`、`ramdisk@1` 分节点，`/configurations` 决定默认组合与可选签名。

```python
import struct
raw = open("uImage", "rb").read()
hdr = raw[:64]
magic, hcrc, t, size, load, ep, dcrc, os_, arch, typ, comp, name = \
    struct.unpack(">7I4B32s", hdr)
print(hex(magic), hex(load), hex(ep), typ, name.rstrip(b"\0"))
# hcrc 覆盖"ih_hcrc 置 0"后的完整 64 字节头
```

FIT 的每个镜像节点要么内联 `data`，要么用 `data-offset`/`data-position` 指向外部文件；`/configurations` 的 `default` 属性决定 `bootm` 默认使用哪套组合，带签名的镜像还会多一个 `/signature` 节点。

失败分支：把 `ih_load` 当成文件内偏移去建映射，导致全部绝对引用错位；应先按 `ih_size` 切出载荷，再把载荷基址设成 `ih_load`。

### 2. DTB 结构与 bootargs

DTB 头 40 字节，`FDT_MAGIC` 0xD00DFEED 之后依次是 `totalsize`、`off_dt_struct`、`off_dt_strings`、`off_mem_rsvmap`。struct block 是 token 流（`BEGIN_NODE`=1、`END_NODE`=2、`PROP`=3、`NOP`=4、`END`=9），属性名全部通过 strings block 的偏移引用。`/chosen/bootargs` 与 `/memory/reg` 往往直接给出内核启动参数与内存布局。

```bash
fdtdump board.dtb | head -n 30
dtc -I dtb -O dts -o board.dts board.dtb
fdtget -t s board.dtb /chosen bootargs
fdtget -t x board.dtb /memory reg
```

dts 里优先全文搜 `bootargs`、`stdout-path`、`/aliases` 三处：前两者给出内核命令行与控制台，后者把 `mmc0`/`nand0` 映射到具体控制器，便于回推真正的启动设备。

失败分支：DTB 在 NAND 中带 OOB 或 ECC 交错，`dtc` 报 "Bad magic"；需先去交错、去 OOB 再解析，而不是怀疑文件损坏。

### 3. 启动脚本与环境变量

`boot.scr` 是一个 `ih_type=6`（Script）的 legacy uImage，去掉 64 字节头即 U-Boot 命令行脚本（`setenv`、`fatload`、`bootm`）。持久化环境变量不是文本文件，而是一段 `CRC32(4B) + key=value\0...`；开启冗余时再存第二份并带 flags，`fw_setenv` 按 `/etc/fw_env.config` 描述的偏移、大小与 `sizeof(env)` 改写。

```python
import zlib
d = open("u-boot-env.bin", "rb").read()
crc, body = d[:4], d[4:]
print("crc_ok", zlib.crc32(body) == int.from_bytes(crc, "big"))
print(body.replace(b"\x00", b"\n").decode("utf-8", "replace"))
```

冗余环境（`CONFIG_ENV_OFFSET_REDUND`）里两份数据各自带 CRC 与 flags，CRC 都合法时按 flags 判断谁最新；只读第一份很常见地读到被废弃的旧配置。

失败分支：把环境变量区当普通字符串读，前 4 字节 CRC 会被当成乱码混进第一条变量名；正确做法是先校验再按 `\0` 切分。

### 4. U-Boot 自身：版本串与校验分支

`u-boot.bin` 通常在 `CONFIG_SYS_TEXT_BASE`（常见 0x80000000、0x80800000）链接，启动时由 `board_init_f` 完成 DRAM 初始化并被重定位到 RAM 顶端。`do_bootm` 依次做 `image_check_hcrc`、`image_check_dcrc` 再解压跳转，题目"校验不过就失败"的分支就落在这些比较指令与其后的条件跳转上。

```bash
strings -t x u-boot.bin | grep -E "U-Boot 20[0-9]{2}\.[0-9]{2}"
strings -t x u-boot.bin | grep -iE "checksum|bad magic|bootcmd"
arm-none-eabi-objdump -D -b binary -m arm --adjust-vma=0x80000000 u-boot.bin
```

重定位后的副本地址由 `gd->relocaddr` 决定（一般是 RAM 顶端减去 U-Boot 自身大小），因此运行期地址与文件里的链接地址差一个固定偏移；静态分析一律按链接地址建映射，别把两者混用。

失败分支：stripped 镜像里按 `do_bootm` 符号名根本搜不到函数，只能靠 banner 与错误串的偏移反查引用点，或用 `CONFIG_SYS_TEXT_BASE` 对齐后的调用图推断。

### 5. 裸机入口与 $gp

ARM 裸机入口在向量表基址，MIPS 则在 kseg0 0x80000000 或 kseg1 0x9FC00000，复位向量跳到 `_start`。Ghidra 导入必须手填 Language 与 Base Address，否则所有绝对地址引用全错；MIPS 的 `$gp` 小数据寻址（`lw $v0,-0x7f30($gp)`）还需先确定 `$gp` 值才能解析到变量。

```text
Ghidra: File > Import File > u-boot.bin
  Language = MIPS:BE:32:default      (ARM 用 ARM:LE:32:v7)
  Options > Base Address = 0x9FC00000 (kseg1) 或 0x80000000 (kseg0)
  然后 Script Manager 里 setRegisterValue("gp", 0x...) 再重新分析
```

ARM 还要分 ARM/Thumb：以 `push {r4, lr}` 开头的多是 Thumb 代码（Thumb 编码常见 `b5 10`，小端存储为 `10 b5`），入口地址最低位为 1 同样表示 Thumb 状态；MIPS 的 `$gp` 一般在 `_start` 里由 `la gp, _gp` 设定，跟着这条指令取常量即可。

失败分支：MIPS 大端固件按小端加载，反汇编满屏是 `sll`/`jr` 等无意义指令，误判成加密；先核对字节序与 4 字节对齐再换语言。

### 6. 实战取 flag 的静态路线

先用 `binwalk -e` 拆容器，再按魔数回切 DTB、内核与 rootfs；`bootargs` 常常泄漏 root 密码、console 参数或 flag 传递路径。最后在 `u-boot.bin` 里用 `strings -t x` 拿到 `flag`/`password` 的偏移，回 Ghidra 做交叉引用，判断是否真被引用。

```bash
binwalk -e firmware.bin
grep -aob $'\xd0\x0d\xfe\xed' firmware.bin      # DTB 偏移
grep -aob $'\x27\x05\x19\x56' firmware.bin      # uImage 偏移
strings -a -n 6 firmware.bin | grep -iE "flag|passwd|root:|admin"
```

拆出的 rootfs 里 `etc/init.d`、`etc/config`、`www/` 常与环境变量里的口令互相印证：U-Boot 侧看到的 `rootpw` 往往就是 Web 登录口令，交叉验证比单看一处可靠。

失败分支：全盘 `strings | grep flag` 只命中内核里的 `%s: flag=0x%x` 调试格式串，误当成答案；必须看该串是否被脚本、环境变量或 Web 配置真正赋值。

## 攻击链与解题流程

整条链的性价比排序是明文（脚本/环境变量/DTB）→ 容器结构 → 反汇编；多数题在前两步就结束，剩下才需要动 Ghidra。

### Step 1：定容器并切出载荷

**目的**：确认附件属于 legacy uImage、FIT、裸 DTB 还是裸机 bin，并把每一段载荷按偏移切出来。
**命令**：`binwalk -e firmware.bin`；随后 `grep -aob $'\x27\x05\x19\x56' firmware.bin` 列出所有 uImage 起点。
**失败分支**：`binwalk` 只给一个总偏移却没切出目录，多半是载荷被 LZMA/gzip 二次压缩，改用 `binwalk -eM` 递归或手动 `7z x`。

### Step 2：解析 DTB 拿 bootargs

**目的**：从 `/chosen/bootargs` 与 `/memory/reg` 读出内核命令行、内存基址，确认后续加载地址是否与镜像头一致。
**命令**：`dtc -I dtb -O dts -o board.dts board.dtb` 后 grep `bootargs`，或直接 `fdtget -t s board.dtb /chosen bootargs`。
**失败分支**：`/chosen` 不存在，说明板子走 ATAGS 老路径，需到内核入口处按 `ATAG_CMDLINE`（0x54410009）搜标签链表。

### Step 3：读启动脚本与环境变量

**目的**：把 `boot.scr` 与持久化环境变量里的明文口令、校验比较、`setenv` 分支全部捞出来。
**命令**：`mkimage -l boot.scr` 确认类型后 `dd if=boot.scr bs=1 skip=64 | strings`；环境变量区按 CRC + `\0` 切分。
**失败分支**：脚本被 `-C gzip` 压缩，`strings` 只看到乱码；先按 `ih_comp` 字段解压，再读明文。

### Step 4：定位校验分支或隐藏口令

**目的**：在 `u-boot.bin` 里找到 `image_check_dcrc` 之后的比较与条件跳转，判断能否静态改掉校验结果。
**命令**：`strings -t x u-boot.bin | grep -iE "checksum|Bad Magic"` 取偏移，回 Ghidra 对该字符串做 xref。
**失败分支**：xref 指向的是错误打印分支而非校验分支，需顺着打印调用点往前找实际比较（通常是比较 `crc32()` 返回值与 `ih_dcrc`）。

### Step 5：还原裸机镜像并交叉引用

**目的**：给无符号镜像设对基址与架构，恢复 `_start` 到主逻辑的调用链，定位 flag 的构造与写入点。
**命令**：Ghidra 手填 Language 与 Base Address（0x80000000/0x9FC00000），ARM 用 `objdump -b binary -m arm` 先粗看入口。
**失败分支**：函数识别为零、全部当数据，通常是基址错或 ARM/Thumb 状态判断错；用入口处的 `push {..}`/`addiu sp` 模式反推真实基址。

## 常见变体与绕过

- FIT 多配置：`/configurations` 有多套且 `default` 指向非预期组合，需按 `default` 属性展开，别只看第一个 `/images` 节点。
- 签名 FIT：`/configurations` 带 `signature` 子节点，`required` 与 `algo` 决定是否强制验签；题面"校验失败"常来自这里而非 CRC。
- 冗余环境变量：`ENV_REDUND` 下两份都带 CRC 与 flags，只读第一份会拿到旧值，需比较 flags 取激活的一份。
- 两段式引导：SPL 加主 U-Boot，`u-boot.bin` 前面还有一段 DDR 初始化代码，先解 SPL 再拼主镜像。
- 二次压缩：`u-boot.bin.gz`、`u-boot.bin.lzma` 或厂商自定义头，`binwalk` 能识别但偏移要手工校正。
- 老式 ATAGS：内核不接收 DTB 而接收 `r2` 指向的 tag 链表，命令行藏在 `ATAG_CMDLINE` 里。

## 工具与脚本模板

### 一键拆容器并读 bootargs

    # 魔数定位 + 回切 + 反编译设备树
    binwalk -e firmware.bin
    grep -aob $'\xd0\x0d\xfe\xed' firmware.bin
    dd if=firmware.bin of=board.dtb bs=1 skip=<dtb_off> count=<dtb_size>
    dtc -I dtb -O dts -o board.dts board.dtb
    fdtget -t s board.dtb /chosen bootargs

`skip` 用魔数偏移，`count` 取 DTB 头里的 `totalsize`；`fdtget -t s` 表示按字符串读取，读 `reg` 时改成 `-t x`。

大文件不要用 `dd` 逐字节搬，改成 `python -c "d=open('fw.bin','rb').read(); open('b.dtb','wb').write(d[off:off+sz])"` 更快；`off`/`sz` 仍要从魔数偏移和 `totalsize` 取。

### 校验并切出 uImage 载荷

    import struct, zlib
    raw = open("uImage", "rb").read()
    hdr, size = raw[:64], struct.unpack(">I", raw[12:16])[0]
    m, hcrc, _, _, load, ep, dcrc, *_ = struct.unpack(">7I4B32s", hdr)
    pay = raw[64:64 + size]
    hc = zlib.crc32(hdr[:4] + b"\x00\x00\x00\x00" + hdr[8:]) & 0xffffffff
    print(hex(m), hex(load), hex(ep), hc == hcrc, (zlib.crc32(pay) & 0xffffffff) == dcrc)
    open("payload.bin", "wb").write(pay)   # Ghidra 基址填 load

`hdr[4:8]` 是 `ih_hcrc`，算头校验前必须清零；`pay` 的 CRC 对应 `ih_dcrc`，两者都过才说明镜像没被动过。

### 裸镜像快速反汇编

    # 无 ELF 头时按二进制反汇编，先确认架构再定基址
    arm-none-eabi-objdump -D -b binary -m arm --adjust-vma=0x80000000 u-boot.bin | head -n 60
    # MIPS 大端把 -m 换成 mips:isa32、基址换成 0x9FC00000 或 0x80000000
    xxd -l 64 u-boot.bin   # 先看前 8 条指令的字节模式

`--adjust-vma` 就是把文件偏移映射到运行地址，填错会看到一堆指向 0 的引用；`xxd` 开局用于肉眼判断字节序与指令集。

`head -n 60` 只是先看入口，真正定位函数还要配 `--start-address`；`-m` 的取值随 BFD 版本变化，报错时用 `objdump -i` 查当前支持的架构名。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把镜像起点当载荷起点 | 反汇编首条指令就明显不合理 | 先减 64 字节头，再按 `ih_load` 设载荷基址 |
| 头 CRC 过了就认为镜像完整 | 载荷被替换但题目仍"通过" | 头 CRC 只覆盖 64 字节头，必须同时校验 `ih_dcrc` |
| DTB 不在偏移 0 | `dtc` 报 "Bad magic" 或读空 | 用 `grep -aob` 找 `d0 0d fe ed` 真实偏移再 `dd` |
| 环境变量区直接当文本读 | 第一条变量名开头是乱码 | 跳过 4 字节 CRC（冗余区 5 字节 flags）再按 `\0` 切 |
| MIPS 固件按小端导入 | 反汇编满屏 `sll`/`jr` 等无效指令 | 改 BE，核对 kseg0/kseg1 基址后再分析 |
| 以为 flag 一定在内核里 | `strings` 命中调试格式串 | 用 xref 确认该串被脚本或变量真正赋值 |

## 进阶方向

- 用 QEMU 直接跑 U-Boot（`-M virt` 或 `versatilepb`），配 gdb stub 单步 `board_init_f`，观察重定位前后的地址变化。
- 逆向 SPL 与 DDR 初始化表，理解 `CONFIG_SPL_TEXT_BASE` 与主 U-Boot 的衔接方式。
- 分析 FIT 签名链：`/signature` 的 `algo`、`required`、公钥节点，找公钥可替换或 `required` 被置 0 的绕过。
- U-Boot 命令行注入：环境变量被拼进 `run` 命令时，`hush` shell 对 `;`、`$()`、引号的处理差异。
- 逐级信任链：BootROM → BL1/BL2 → U-Boot，定位第一级未验签的跳转作为切入点。

## 参考来源

1. U-Boot 官方文档 https://docs.u-boot.org/en/latest/ 访问于 2026-12-10
2. DENX U-Boot wiki https://www.denx.de/wiki/U-Boot 访问于 2026-12-10
3. Devicetree Specification https://www.devicetree.org/specifications/ 访问于 2026-12-10
4. binwalk https://github.com/ReFirmLabs/binwalk 访问于 2026-12-10
5. Ghidra https://github.com/NationalSecurityAgency/ghidra 访问于 2026-12-10
6. dtc（device-tree-compiler）https://git.kernel.org/pub/scm/utils/dtc/dtc.git 访问于 2026-12-10