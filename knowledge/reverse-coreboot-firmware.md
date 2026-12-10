---
title: "CTF Reverse - coreboot 与 LinuxBoot：开源固件的启动链还原"
categories: ["reverse"]
topics:
  - "coreboot 的 romstage/ramstage/payload 三段结构"
  - "CBFS 容器格式与 master header 字段"
  - "FSP、ME/TXE 与 blobs 的边界识别"
  - "LinuxBoot 的 u-root initramfs 与 kexec 链"
  - "SPI 布局（IFD）、flashmap 与写保护的绕过面"
signals:
  - "镜像开头是 0x4C4C4142（'BALL'）或 CBFS master header"
  - "含 coreboot 版本串或 build.h 信息"
  - "SPI dump 里存在 IFD 的 0x5AA5F00F 签名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - coreboot 与 LinuxBoot：开源固件的启动链还原

> **适用版本**：coreboot 4.x 主线（FMAP + CBFS，元数据大端）与旧式 master-header 镜像、ifdtool 1.2、flashrom 1.3、LinuxBoot/u-root 主线
> **最后更新**：2026-12-10
> **覆盖**：bootblock → romstage → ramstage → payload 启动链、CBFS/FMAP 二进制结构、IFD 与 ME/TXE blobs、LinuxBoot+kexec、SPI 写保护绕过面
> **参考**：coreboot 官方 CBFS/Flashmap 文档、cbfs_serialized.h 与 ifdtool.h 的结构定义、Intel FSP 2.x 规范、LinuxBoot 与 u-root 文档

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

**信号：镜像开头是 0x4C4C4142，或能搜到 CBFS master header**
0x4C4C4142 的磁盘字节是 42 41 4C 4C（ASCII "BALL"），只能当"疑似 coreboot 系构建产物"的弱信号；真判据是随后在 64 字节对齐处连续命中 LARCHIVE，或命中 master header 的 "CBRO"。

**信号：strings 里出现 coreboot 版本串或 build.h 信息**
coreboot 给每个 stage 都编进版本串与构建时间，`strings -a rom.bin | grep -Ei 'coreboot|ramstage|build\.h'` 命中基本坐实；版本号还能反推 CBFS 元数据该按大端还是小端解。

**判读：偏移 0x10 命中 0x5AA5F00F**
磁盘上是 0F F0 A5 5A，这是 Intel Flash Descriptor 签名；命中说明整个 dump 是有描述符的 SPI 布局，BIOS 只是其中一段，先跑 ifdtool 而不是直接看 strings。

**判读：命中 "__FMAP__"**
镜像按 flashmap 分区，CBFS 通常落在 COREBOOT 区；先 `cbfstool layout` 读区表，再 `cbfstool print -r COREBOOT`，别拿整片 dump 去 print。

**判读：只有孤立的 LARCHIVE、没有版本串**
多是被裁剪或重打包的 payload 残片，也可能是厂商换掉了 coreboot 的 stage；按 CBFS 走一遍拿文件名清单，再决定值不值得继续。

**信号：镜像最后 4 字节是负数**
老式 x86 镜像把 master header 的位置存成"相对镜像末尾的负偏移"；`tail -c 4 rom.bin | xxd` 读出来减去它即可定位，不必全片搜索。

```bash
xxd -l 0x20 rom.bin                        # 前 32 字节：BALL / 裸 bootblock
grep -abo $'\x0f\xf0\xa5\x5a' rom.bin      # IFD 签名 0x5AA5F00F
grep -abo 'LARCHIVE' rom.bin | head -5     # CBFS 文件头
grep -abo '__FMAP__' rom.bin               # flashmap 头
tail -c 4 rom.bin | xxd                    # master header 的负偏移
strings -a rom.bin | grep -Ei 'coreboot|ramstage|FSPH|\$FPT' | head
```

## 核心知识点

### 1. 启动链：bootblock → romstage → ramstage → payload

- x86 复位向量在 0xFFFFFFF0（4 GiB 顶端），flash 被映射到地址空间顶部，所以 bootblock 必须放在镜像最高地址、覆盖复位向量。
- bootblock 在 CBFS 里是 type 0x01 的文件（名字通常就是 bootblock），它跑起来时 DRAM 还不存在。
- 没有 RAM 就用 cache-as-RAM（CAR）：把 MTRR 指向 L2/L3 的一段、配成 write-back 并禁止逐出，拿它当栈和 .bss。
- verstage（可选，开 CONFIG_VBOOT 时）：在 bootblock 之后做 vboot 校验（GBB、firmware body hash），失败走 recovery 分支。
- romstage：仍在 CAR 上跑，唯一硬任务是内存初始化——Intel 走 FSP-M，AMD 与老平台走原生 raminit，结果与 S3 状态写进 romstage_handoff。
- postcar（部分 x86 平台）：DRAM 可用后关掉 CAR、把自身搬到 DRAM，再跳 ramstage。
- ramstage：PCI 枚举与资源分配、ACPI/SMBIOS 生成、SMM 安装、CPU MP init，最后 payload_load()。
- payload：SeaBIOS、GRUB、depthcharge、TianoCore、LinuxBoot；coreboot 按 SELF 段把 payload 搬进内存后直接跳。
- 三段之间的名字是约定：bootblock、fallback/romstage、fallback/ramstage、fallback/payload；名字可被 -n 改掉，先 print 看真名。
- stage 之间不是函数调用而是"搬过去、跳过去、不再回来"，所以每段都要重新建立自己的运行环境。
- payload 接口只保证跳转时把 coreboot tables 的指针作为第一个参数传过去，其余全由 payload 自己处理。
- S3 resume 是另一条链：bootblock → romstage(s3) → ramstage(s3) → payload 恢复；把它当冷启动读会得出错误结论。
- 每段都能用 STAGEHEADER 属性定位：loadaddr 是搬运目标，entry_offset 是相对 loadaddr 的入口，memlen 含 BSS。
- 判断镜像走了哪条路，最快是看有没有 verstage/postcar 的字符串与对应 CBFS 条目，而不是猜平台。
- flag 通常在 payload 或 blobs 里而不是 coreboot 自身；先确认 stage 清单，再决定挖哪一段。
- bootblock 体量最小、逻辑最直白（CAR 设置加 CBFS 解码），是最适合当逆向入口的一段。

### 2. CBFS 容器：64 字节对齐的追加式归档

- 现代镜像 = FMAP 分区 + COREBOOT 区里的 CBFS；CBFS 没有索引，只能从区首按 64 字节步进找 LARCHIVE，命中后再校验 len/offset 是否越界。
- 文件头字段顺序：magic[8]="LARCHIVE"、len、type、attributes_offset、offset、filename[]（内联 NUL 结尾字符串）；header 加 attributes 合计不超过 256 字节。
- 数据从"文件起点 + offset"开始、长度为 len；文件 64 字节对齐；删除槽与空槽用特殊 type 占位，只有 cbfstool compact 才会把洞合并。
- 字节序：新镜像元数据一律大端；老镜像（FMAP 之前）多为小端。同一条 LARCHIVE 用两种字节序解 len/offset，取能通过范围校验的那个。
- type 值：0x01 bootblock、0x02 CBFSHEADER、0x11 STAGE、0x20 SELF payload、0x21 FIT payload、0x30 option ROM、0x50 RAW、0x53 microcode、0x54 INTEL_FIT、0x60 FSP、0x80 AMDFW、0xaa CMOS_DEFAULT、0x1aa CMOS_LAYOUT。
- 压缩是文件属性：0 none、1 LZMA、2 LZ4、3 ZSTD；SELF payload 例外，按段压缩，段头 type 取 0x434F4445（CODE）、0x44415441（DATA）、0x42535320（BSS）、0x454E5452（ENTR）。
- legacy master header 是 0x24 字节结构：magic 0x4F524243（磁盘字节 "CBRO"）、version、romsize、bootblocksize、align、offset、architecture，只出现在 FMAP 之前的 x86 镜像里。

```python
import struct
b = open("rom.bin", "rb").read()
for i in range(0, len(b) - 0x40, 64):
    if b[i:i+8] != b"LARCHIVE":
        continue
    for e in ("<", ">"):
        ln, ty, ao, off = struct.unpack_from(e + "4I", b, i + 8)
        if off < 0x20 or ln > len(b) - i - off:
            continue
        name = b[i + 0x18:].split(b"\0")[0].decode("latin1")
        print(f"0x{i:08x} {e} type=0x{ty:02x} len=0x{ln:x} off=0x{off:x} {name}")
```

### 3. FSP、ME/TXE 与 blobs 的边界

- coreboot 对 FSP 只做 wrapper：FSP-M 在 romstage 里做内存初始化，FSP-S 在 ramstage 里做硅片初始化，二者都是 Intel 发布的二进制 blob。
- FSP 2.x 的信息头固定在 blob 内偏移 0x94，签名 "FSPH"；ImageId[8] 不保证 NUL 结尾，必须按 8 字节定长读。
- 头内偏移：signature 0x00、header_length 0x04、spec_version 0x0A、header_revision 0x0B、image_revision 0x0C、image_id 0x10、image_size 0x18、image_base 0x1C。
- 继续：image_attribute 0x20、component_attribute 0x22、cfg_region_offset 0x24、cfg_region_size 0x28、temp_ram_init_entry 0x30、notify_phase_entry 0x38。
- 入口偏移再接：fsp_memory_init_entry 0x3C、temp_ram_exit_entry 0x40、fsp_silicon_init_entry 0x44、multi_phase_si_init_entry 0x48。
- image_attribute 决定 blob 角色：1 = FSPT（TempRamInit）、2 = FSPM（MemoryInit）、3 = FSPS（SiliconInit）；三者都叫 FSPH，只能靠这个字段与入口偏移区分。
- 入口地址是 image_base + *_entry_offset，不是绝对地址；wrapper 加载时还会重定位 image_base，静态分析别把 image_base 当死值。
- CBFS 里 type 0x60 的条目就是 FSP，常见名字 fsp.bin/fspt.bin/fspm.bin/fsps.bin；先读 ImageId 与 image_size，再用 header_length 做一致性校验。
- FSP 1.x 的头位置与 2.x 不同，别硬套 0x94：老镜像先全片搜 "FSPH"，再看 header_length 与 image_size 是否落在同一个 blob 内。
- ME 是 IFD 的 region 2，区首一般是 "$FPT"（24 46 50 54）分区目录，子项有 "$CPD"（代码分区目录）、"FTPR"（recovery 代码）、"FLOG" 等。
- TXE 是 Atom 与低功耗平台对 ME 的替代，同样是 "$FPT" 目录，但组件少得多，常常只剩 TXE 代码与少量微码。
- me_cleaner 一类工具会抹掉 ME 的大部分模块并置 HAP 位；镜像上表现为 $FPT 还在、子项 size 归零或被 0xFF 填满，这是"blob 边界"最典型的形态。
- blobs 边界的实用判据是"签名 + 大小 + 版本串"三件套，任一条对不上就说明解析偏了，回头重扫比硬拆省时间。
- 有些平台把 FSP 放在独立 FMAP 区而不是 CBFS 里，先看区表再按名字找。
- AMD 平台是另一套：blobs 挂在 "PSP" 目录（签名 "$PSP"）下，与 Intel 的 IFD 结构无关，看到 $PSP 就别用 ifdtool。
- ME 区内部是自家的文件系统，条目自带头字段与校验，手工改容易先卡在条目校验上，所以先跑现成工具再谈改。
- 判 blob 边界只看三样：签名对得上、字段自洽（size 不越区）、版本串能读出厂商与型号；任一条不符就回头重扫。
- CTF 里 blobs 多数只需"知道它到哪结束、跳过它"，把时间留给 coreboot stage 与 payload。

### 4. LinuxBoot：u-root initramfs 与 kexec 链

- LinuxBoot 的做法是把 coreboot 的 payload 换成一个 Linux 内核加极小 initramfs，由这个内核 kexec 起真正的操作系统。
- 构建时 u-root 的 Go 用户态被 cpio 打进 initramfs（CONFIG_INITRAMFS_SOURCE），内核与 initramfs 一起作为 fallback/payload 写进 CBFS。
- 启动后内核把 initramfs 当 rootfs，跑 /init → u-root 的 uinit → boot 流程：枚举块设备、找可引导分区、组出 kexec 参数。
- kexec 分两步：kexec -l 只做加载（kexec_load 或 kexec_file_load 系统调用），kexec -e 才真正切内核，中间由 purgatory 校验并换栈。
- 拦截点就在加载参数里：内核路径、initrd、append 的 cmdline 通常是明文，改成 init=/bin/sh 或 single 往往直接拿到 shell。
- 从镜像侧认它：CBFS 里几 MB 到十几 MB 的 fallback/payload，解出来要么是 SELF/ELF 内核，要么是带 "HdrS" 的 bzImage。
- bzImage 特征：0x202 处是 "HdrS"、0x1FE 处是 0xAA55；setup 段里的版本串能直接对上内核版本。
- initramfs 是 newc cpio：找 ASCII "070701"（或 "070702"），从该偏移切到文件尾再用 cpio -idm 解；外面还可能套一层 ZSTD 或 LZ4。
- u-root 的 applet 是静态 Go 二进制（ls/cat/ip/dhclient/kexec/boot），没有 libc 依赖，反汇编时按 Go 的 pclntab 恢复函数名。
- 若 payload 是 ELF，cbfstool 已把它转成 SELF：先按段头（CODE/DATA/BSS/ENTR）把段拼回内存布局，再反汇编。
- 内核与 initramfs 也可能被压成一个自解压文件，先 binwalk -eM 再判断层级，别急着当裸 bzImage 解。
- 加固版 Heads 在 LinuxBoot 上叠了 TPM 度量、/boot 校验与 HOTP，绕过点变成"让校验目标和实际启动目标错位"。
- 常见打法：改 initramfs 里的 flag 检查脚本或某个 applet，cbfstool 替换 payload，重算元数据后仿真启动。
- 排查顺序建议：payload 类型 → 内核版本 → initramfs 里的 /init 与 boot 配置 → kexec 参数，四步能定位绝大多数题。
- initramfs 里的 /init 往往只是薄壳，真正逻辑在 u-root 的 boot 命令里，先 grep 'kexec' 与 flag 字符串再决定读哪。

### 5. SPI 布局：IFD、flashmap 与写保护

- 有描述符的 Intel flash，前 4 KiB 是 IFD（ifdtool 里 IFD_SIZE = 4096），签名 0x5AA5F00F 在偏移 0x10，之后才是各功能区。
- 区索引固定：0 DESC、1 BIOS、2 ME、3 GbE、4 PDR、5 DEV_EXP1、6 BIOS2、7 保留、8 EC，再往后是 IE/10GbE/PTT；ifdtool -x 按这个索引命名输出文件。
- 0x10 起是 fdbar：flvalsig、flmap0、flmap1、flmap2（500 系之后还有 flmap3）；FLMAP0 的 FRBA/FCBA 指向 flreg 数组与 component 段（flcomp/flill/flpb），FLMAP1 指向 pch strap，FLMAP2 指向 master（flmstr1–6）。
- flreg[] 每区一项，base/limit 以 4 KiB 为单位，base ≤ limit 表示该区存在；`ifdtool -d` 直接把 base/limit/size 打出来，别自己按位拆。
- 主控权限在 flmstr1–6：每个 master 一对 RD/WR 掩码；ifdtool.h 里 FLMSTR_WR_SHIFT_V1=24、RD_SHIFT_V1=16，V2 是 20/8，判断"CPU 能不能写 BIOS 区"就看 flmstr1。
- 描述符末尾还有 256 字节 OEM 段留给厂商，调整布局时别覆盖它。
- 描述符里另有两套表：PCH strap 决定 ME/HAP 等平台行为，processor strap 决定 CPU 侧配置，两者都不参与区划分但会影响启动路径。
- flashmap 是另一层：签名 "__FMAP__"、ver_major/ver_minor（当前 1.1）、base(8)、size(4)、name[32]、nareas(2)，随后每区 offset/size/name[32]/flags，全部小端。
- FMAP 区名是路标：COREBOOT（主 CBFS）、FMAP、GBB（vboot 公钥与 flag）、RO_VPD/RW_VPD、RW_SECTION_A/B（A/B 槽）、WP_RO。
- 写保护四层：descriptor 的 FLOCKDN 锁位、PCH 的 PR0–PR4 保护范围、BIOS_CNTL 的 BIOSWE/BLE/SMM_BWP（LPC 配置空间 0xDC）、flash 芯片自身的 BP0–BP5 与 SRWD/WP#。
- BIOSWE=1 且 BLE=0 才能从 OS 直写 flash；BLE=1 时置 BIOSWE 会触发 SMI，SMM 一般会把 BIOSWE 清回去，这条路就封了。
- SMM_BWP=1 时非 SMM 的写访问被拒；公开研究里绕它靠的是 SMI 处理器的竞态与校验缺陷，而不是硬碰寄存器。
- PR 范围通常覆盖 bootblock 与只读区，FLOCKDN 一旦置位只能整机复位清除，两者叠加后 OS 侧基本写不动。
- 实测流程：`flashrom -p internal --ifd -i bios -r bios.bin` 先读；读得动不代表写得动，写之前先看 BIOS_CNTL 与 PR。
- 外部编程器（ch341a_spi、dediprog）绕开全部软件写保护；CTF 多数只要求改 dump，不要求真刷。
- 布局自检：各区 base/limit 必须从 0 一路拼到容量末尾，拼不满说明 dump 被截断或换过 flash 芯片。

### 6. 重打包与校验：改完还能启动

- CBFS 默认不校验数据；开启 CBFS_VERIFICATION 后，每个文件带 HASH 属性，bootblock 里嵌 metadata_hash_anchor，覆盖 FMAP 与只读 CBFS 的元数据哈希。
- 也就是说改文件数据要同步改 HASH 属性，改 FMAP 要连带改 bootblock 里的锚点，否则启动第一步就失败。
- cbfstool 的日常操作：print 清单、extract 取出（-U 不解压）、add/add-payload/add-stage 写入、remove 标记删除、compact 合并空洞。
- 写入时对齐与压缩都要显式给：-a 64 保对齐，-c lzma/lz4/zstd 决定压缩；换算法后 COMPRESSION 属性里的解压后大小必须同步。
- stage 的 STAGEHEADER 也要跟着改：memlen 含 BSS，写小了会被后一段覆盖，写大了会踩到别的段。
- 老式 master header 镜像：改完要重算 romsize/offset，并保证最后 4 字节的负偏移仍指向新的 master header。
- 整片镜像改法：ifdtool -x 拆区 → 改 BIOS 区 → cbfstool 重建 CBFS → ifdtool -f layout 写回 → 再核对区表。
- 别顺手改 ME/EC/GBB 区：越界会破坏区表，而且这些区往往有独立校验，改完整片起不来。
- 想"看起来启动成功但走别的分支"时，优先改 payload 而不是 stage，因为 stage 更可能被锚点哈希覆盖。
- 校验一：`cbfstool print` 能从区首走到区尾且无 invalid 警告，每个文件末端不越过区尾。
- 校验二：IFD 各区拼满容量、FMAP 各区不重叠、COREBOOT 区确实落在 BIOS 区内部。
- 校验三：QEMU 用 -bios 起镜像看串口输出，能打印到 stage 名与 payload 加载信息；改坏通常停在 bootblock 之后。
- 留证据：改动前的 `ifdtool -d`、`cbfstool print`、文件哈希各存一份，写题解与回滚都用得上。
- add 与 add-payload 必须显式给加载地址与入口：-l 填 loadaddr、-e 填 entry，漏了这两个参数 cbfstool 会直接报错而不是猜。
- 重打包后所有偏移都变了，任何写死的绝对偏移（脚本、题解、断点）都要按新的 print 结果重算，别复用旧值。

## 攻击链与解题流程

### Step 1：判镜像层级

**目的**：分清拿到的是整片 SPI dump、只含 BIOS 区的 coreboot.rom，还是被裁过的 payload 残片。
**命令**：`file rom.bin; xxd -l 0x20 rom.bin; grep -abo $'\x0f\xf0\xa5\x5a' rom.bin; grep -abo 'LARCHIVE' rom.bin | head; tail -c 4 rom.bin | xxd`
**失败分支**：偏移 0x10 没有 0x5AA5F00F 且首 4 字节是 0x4C4C4142，说明只是裸 payload；改为从第一个 LARCHIVE 命中处按 64 字节回退当 CBFS 起点，或按尾部负偏移找 master header。

### Step 2：解析 IFD 与 FMAP 区表

**目的**：拿到区表，确定 BIOS 区（以及内部 COREBOOT 区）在整片里的绝对偏移与长度。
**命令**：`ifdtool -d dump.bin; ifdtool -x dump.bin; cbfstool coreboot.rom layout; cbfstool coreboot.rom print -r COREBOOT`
**失败分支**：ifdtool 报签名不符，说明不是 Intel 描述符布局（AMD 或裸镜像）；cbfstool 报找不到 FMAP，说明是老式 master header 镜像，用尾部负偏移定位 master header 后再 print。

### Step 3：拉出 stage 与 blobs 清单

**目的**：把 bootblock、romstage、ramstage、payload 与 FSP/GBB/ME 这类 blob 分开，决定逆向优先级。
**命令**：`cbfstool coreboot.rom print; for n in bootblock fallback/romstage fallback/ramstage fallback/payload; do cbfstool coreboot.rom extract -n "$n" -f "out_${n##*/}"; done`
**失败分支**：extract 出来是压缩流，说明属性里的压缩算法没解，换 `-c` 指定算法或看 `print -v` 的 COMPRESSION 属性；名字猜不中就直接用 print 里 type 为 0x11/0x20 的条目名。

### Step 4：定位 LinuxBoot 的内核与 initramfs

**目的**：确认 payload 是 SELF/ELF/bzImage，拿到内核与 initramfs，找 flag 检查逻辑或 kexec 配置。
**命令**：`binwalk -eM payload.bin; grep -abo 'HdrS' payload.bin; grep -abo '070701' payload.bin; mkdir -p irfs && (cd irfs && cpio -idm < ../initramfs.cpio)`
**失败分支**：binwalk 解不出，说明是自定义 SELF，先按段头 0x434F4445 手工拼段；cpio 解出 0 个文件，说明外面套了 ZSTD/LZ4，先解压再按 070701 切。

### Step 5：改包、重打包、验证

**目的**：把改过的 payload 或文件写回，重算必要元数据，验证镜像仍可解析并启动到目标分支。
**命令**：`cbfstool rom remove -n fallback/payload; cbfstool rom add-payload -f new.elf -n fallback/payload -c lz4 -a 64; cbfstool rom print; ifdtool -i bios bios.bin dump.bin`
**失败分支**：cbfstool 报空间不足，先 compact 再试，或换更小的压缩；重打包后启动失败，回头核对 STAGEHEADER 的 memlen、64 字节对齐与 FMAP 区是否重叠。

## 常见变体与绕过

- 变体：只给 BIOS 区（4–8 MB，无 IFD）→ 当成 coreboot.rom 直接走 CBFS/FMAP，不要调 ifdtool。
- 变体：有 IFD 但 BIOS 区被裁掉半截 → 用 flreg 的 base/limit 校验大小，被裁就只分析现有部分，别信镜像自称的容量。
- 变体：payload 换成 depthcharge 或 TianoCore → 按 SELF 段或 ELF 头走，别去找 cpio 和 kexec。
- 变体：CBFS 元数据是小端（老镜像）→ 同一条 LARCHIVE 双字节序试解，取能落在区内且对齐的那个。
- 变体：开了 CBFS_VERIFICATION 或 vboot → 改数据后同步 HASH 属性与锚点，或直接走 recovery/开发模式，题目一般不拦。
- 变体：ME/TXE 区被 me_cleaner 裁过 → $FPT 还在但子项 size 为 0 或全 0xFF，说明被清空，不影响 BIOS 区分析。
- 变体：A/B 两份 CBFS（COREBOOT 与 COREBOOT_B）→ 先搞清启动槽选择机制（top swap、vboot slot），改错那份等于没改。
- 变体：整片签名或加密（Boot Guard、TXT）→ CTF 给的镜像多为未签名或 QEMU 仿真；真机别刷，改一字节就验签失败或变砖。

## 工具与脚本模板

    - cbfstool：`print` 列文件、`extract` 取出、`add-payload`/`add-stage` 写入、`compact` 收洞，默认只动 COREBOOT 区。
    - ifdtool：`-d` 打印区表与主控权限，`-x` 按区索引拆文件，`-f` 按 layout 把各区写回，`-i` 单区注入。
    - flashrom：`-p internal --ifd -i bios -r/-w` 读写 BIOS 区；`-p ch341a_spi`、`-p dediprog` 走外部编程器。
    - fmaptool：把 FMD 文本布局编译成二进制 FMAP，用来看/改区名与区边界。
    - binwalk：找压缩流与文件系统，`-eM` 递归解，适合 payload 初筛。
    - cpio：解 u-root 的 newc initramfs，配 `grep -abo 070701` 定位起点。
    - zstd 与 lz4：解压被二次压缩的 initramfs 与 CBFS 文件属性里声明的压缩流。
    - me_cleaner：制造或判读"被裁过的 ME/TXE 区"，也用来确认 $FPT 被清空后的形态。
    - Ghidra 或 IDA：stage 是 flat binary，按 STAGEHEADER 的 loadaddr 建段、entry_offset 定入口。
    - QEMU：`-bios coreboot.rom` 起镜像，串口输出直接给出 stage 进度与失败点。
    - `cbfstool print -v`：显示属性与压缩算法，核对 COMPRESSION/HASH 是否与重建时一致。
    - `cbfstool read` 与 `write`：按 CBFS 内绝对偏移直接读写一段区域，适合只替换一小块数据。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 小端解 CBFS 得到越界 len/offset | 新镜像元数据是大端，只有老镜像才是小端 | 两种字节序都试，取能通过范围校验且 64 字节对齐的那个 |
| cbfstool 报 not a valid CBFS | 喂进去的是整片 dump，不是 COREBOOT 区 | 先 ifdtool -x 或按 FMAP 切出 COREBOOT 区，再用 -r 指定区名 |
| 改完 payload 启动停在 bootblock 之后 | CBFS_VERIFICATION 的 HASH 属性或锚点没同步 | 重算 HASH 属性与 bootblock 锚点，或换未开校验的镜像 |
| ifdtool 找不到 0x5AA5F00F | 不是 Intel 描述符布局（AMD、裸 BIOS 区、被裁 dump） | 改用 __FMAP__/LARCHIVE 判层，直接上 cbfstool |
| 换 flash 容量后区表拼不满 | flreg 的 base/limit 与物理容量不一致 | 按 dump 实际大小重算布局，别照抄原厂 layout |
| stage 反汇编全是垃圾指令 | 把 flat binary 按 ELF 基址加载了 | 按 STAGEHEADER 的 loadaddr 建段、entry_offset 定入口 |

**验证要点**

- 结构闭环：`cbfstool print` 无 invalid 警告，且每个文件的数据末端都不越过所在区尾。
- 布局闭环：IFD 各区从 0 拼到容量末尾，FMAP 各区不重叠，COREBOOT 落在 BIOS 区内。
- 启动闭环：QEMU 串口能看到 stage 名与 payload 加载信息，改坏时能定位到停在哪一段。
- 内容闭环：新写入的字符串能在 `strings` 里找到，未改动的 stage 版本串仍在原处。
- 字节闭环：改前改后逐字节 diff 只应包含预期改动，其余差异要能解释成对齐填充、元数据长度或压缩后尺寸。

## 进阶方向

- 按 STAGEHEADER 做 stage 级符号恢复：先建段，再用字符串与调用约定还原函数边界。
- 用 cbfstool 造最小镜像（只留 bootblock 与 payload），在 QEMU 里单步 CAR 初始化与 DRAM 切换。
- 研究 coreboot 的 ACPI/SMBIOS 生成路径，把固件侧表结构迁移到 UEFI 侧分析。
- 分析 vboot 的 GBB 与 body hash，构造"校验通过但内容不同"的镜像。
- LinuxBoot + Heads：TPM 度量、/boot 校验与 kexec 校验的组合绕过。
- IFD 方向：FLMSTR 主控权限、PR 范围、SMM_BWP 的组合，复现 SPI 写保护绕过。
- FSP 方向：cfg region 解析与 header fuzz，理解 Intel 平台内存初始化的参数面。
- 横向对比 coreboot、U-Boot、UEFI 的启动链，固化"阶段-容器-校验"三层判读法。

## 参考来源

- coreboot 官方文档的 CBFS 与 Flashmap 章节（含文件格式、属性与 legacy master header 说明）
- coreboot 源码中的 cbfs_serialized.h、ifdtool.h 结构定义（CBFS 文件头、IFD 与区索引）
- Intel Firmware Support Package External Architecture Specification（FSP 2.x，信息头与 API 入口）
- Intel 芯片组数据手册的 SPI 与 Flash Descriptor 章节（FLREG、FLMSTR、BIOS_CNTL）
- LinuxBoot 项目与 u-root 官方文档（initramfs 构建、boot 与 kexec 流程）
- flashrom 官方文档与 cbfstool/ifdtool 用法说明（内部编程器与外部编程器路径）
