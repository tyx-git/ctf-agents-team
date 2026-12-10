---
title: "CTF Pwn - ACPI 表与 AML：解释器、SMM 与固件数据面"
categories: ["pwn"]
topics:
  - "RSDP/XSDT/DSDT/SSDT 的发现链与校验和"
  - "AML 命名空间、OperationRegion 与 Field 的任意 I/O 表达"
  - "从 ACPI 表到 SMM 调用（SMI 命令码与 SMM 侧分发）"
  - "ACPI 表注入面：OVMF 变量、initrd 覆盖、QEMU -acpitable"
  - "NVRAM 变量与 S3 恢复路径上的持久化"
signals:
  - "固件 dump 里出现 RSD PTR 签名或 XSDT 且指向非常规地址"
  - "QEMU 启动参数含 -acpitable 或 -global ICH9-LPC.disable_s3=0"
  - "题目要求从 ACPI 侧触发 SMI 或改写 SMM 行为"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - ACPI 表与 AML：解释器、SMM 与固件数据面

> **适用版本**：ACPI 6.5+（1.0 表头 + 2.0 扩展头）、ACPICA/iasl 2023+、Linux 5.15–6.12、QEMU 7–9 的 `-acpitable`
> **最后更新**：2026-12-10
> **覆盖**：表发现与校验、AML 结构与命名空间、OperationRegion/Field 的 I/O 表达、ACPI→SMM 桥接、注入与持久化
> **参考**：ACPI 规范第 5/6/19 章、ACPICA 参考实现、Linux ACPI 文档、QEMU 文档

**边界**：固件镜像的提取与 FFS 布局归固件逆向主题，SMM 内的 handler 原语归 SMM/SMI handler 主题；本文只处理“ACPI 表 → AML → SMI/OS 数据面”这一段。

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

**信号一：交付物是固件 dump 或 ACPI 表，不是内核模块**

题目给 `.fd`/`.bin` 固件、`acpidump` 产物或一个可登录的 QEMU guest，flag 在 rootfs 或内核里；`ls /sys/firmware/acpi/tables/` 有内容而 `/lib/modules` 是空的，说明入口在表不在驱动。

**信号二：启动参数里出现 `-acpitable` 或 S3 开关**

`-acpitable sig=...` 表示出题人自己就在注入表，guest 里那张表多半带后门方法；`-global ICH9-LPC.disable_s3=0` 说明 S3 路径被特意打开，要连 `_PTS`/`_WAK` 一起看。

**判读一：`dmesg` 有表覆盖或升级记录**

启动早期出现 `Table Upgrade`、`Override`，或打印的 `ACPI: DSDT ... (v02 ...)` 与镜像里的版本不一致，说明表在 initrd 阶段被换过，先去查 `kernel/firmware/acpi/`。

**判读二：`OperationRegion` 的 `Offset` 来自 `Arg`**

方法参数直接喂给 `SystemMemory` 区域，等于把物理地址交给调用者；这类方法通常还伴随 `_DSM`，是最短的一条任意读写路线。

**信号三：题目要求“从 ACPI 触发 SMI”**

描述里出现 SMI、SMM、`0xB2`、SwSMI 或“固件在 Ring -2 校验”，却没给 SMM 驱动二进制，说明入口是 AML 里的 `Store`，不是用户态的 `out` 指令。

```
acpidump -b                         # 每张表落一个 .dat
ls /sys/firmware/acpi/tables/       # 运行期视图，dynamic/ 是后装的
grep -a -b "RSD PTR " firmware.bin  # 在裸镜像里定位 RSDP 的文件偏移
dmesg | grep -iE "acpi: (dsdt|ssdt|table upgrade|override)"
iasl -d dsdt.dat && grep -n "OperationRegion\|_DSM\|0xB2" dsdt.dsl
```

## 核心知识点

### 1. 发现链：RSD PTR → XSDT → FADT → DSDT/SSDT

固件只承诺两件事：RSDP 在 16 字节边界上，且位于 EBDA 开头 1 KiB（物理 `0x40E` 处的段指针，常见 `0x9FC00`）或 `0xE0000–0xFFFFF` 的 ROM 区。
OS 逐 16 字节比对 `"RSD PTR "`，命中后先算校验和再顺指针走；校验和不过就跳下一个候选，别在这里“修表”。

RSDP 前 20 字节是 1.0 布局：签名 0–7、校验和偏移 8（前 20 字节求和 mod 256 为 0）、`RsdtAddress` 偏移 16。
`Revision ≥ 2` 时 `Length` 在偏移 20、`XsdtAddress` 在偏移 24、扩展校验和在偏移 32（覆盖 36 字节）；优先用 XSDT，项宽 8 字节、项数 `(Length - 36) / 8`。

XSDT 里通常只有 SSDT、SRAT、MADT；**DSDT 不在任何表列表里**，由 FADT（签名 `FACP`）指出：偏移 40 的 32 位 `DSDT` 与偏移 140 的 64 位 `X_DSDT`，两者不等时取后者；SSDT 按 XSDT 顺序安装，同名命名空间节点后装者覆盖先装者——注入表想生效，就得排在后面。

```
0x00 char     Signature[8];   /* "RSD PTR " */
0x08 uint8_t  Checksum;       /* 前 20 字节和为 0 */
0x09 char     OemId[6];
0x0F uint8_t  Revision;       /* 0 = 1.0；2 = 2.0+ */
0x10 uint32_t RsdtAddress;
0x14 uint32_t Length;         /* rev2 起为 36 */
0x18 uint64_t XsdtAddress;
```

### 2. 表头：36 字节定长前缀决定了解析器信什么

每张表都以同一 36 字节头开始：签名 0–3、`Length` 4–7、`Revision` 8、`Checksum` 9、`OEMID` 10–15、`OEM Table ID` 16–23、`OEM Revision` 24–27、`Creator ID` 28–31、`Creator Revision` 32–35。
校验只有一条：`Length` 范围内所有字节求和 mod 256 为 0；伪造表必须重算偏移 9 这一字节，否则加载器直接拒绝——这是最好过的第一关，也是最容易忘的一关。

`Length` 同时是边界和信任声明：解析器只信这个值，既不核对它是否越过所在内存页，也不核对 `Revision` 与字段宽度是否自洽。
改大而 buffer 更小，越界读发生在解析循环里；改小则后续字段被截断，上层按旧布局解析时读到相邻内存。

`Revision` 不只是注释：DSDT 的 revision 决定 AML 整数位宽（1.0 是 32 位，2.0+ 是 64 位），把 1.0 表标成 2.0 会让解释器按 64 位读常量，后续字节整体错位。

`FADT` 的 `Length` 决定扩展字段是否存在：`X_DSDT` 在偏移 140、到 148 结束，读它之前先确认 `Length ≥ 148`，否则读到的是相邻表的内容。
`SMI_CMD` 那组字段同理，越界读不会报错，只会把邻接字段当成命令值——这也是伪造 FADT 最省事的一招。

`OEM Table ID` 是 8 字节、右侧补 `0x20`；`-acpitable` 与 OVMF 的表安装路径都拿它做去重键，同名表可能被静默忽略。
注入不生效时先看这里和 `Length`，不要先怀疑校验和——`dmesg` 里的 ignored/duplicate 比猜快。

Linux 侧可观测点：`/sys/firmware/acpi/tables/` 每张表一个文件（文件名即签名），`dynamic/` 是运行时装的表，`data/` 是原始字节。

### 3. AML：自描述长度的树，不是线性字节码

AML 每个对象以操作码开头，后跟 `PkgLength` 声明整个对象占多少字节（**含 PkgLength 自身**）。
首字节高 2 位是后续字节数：0 → 低 6 位即长度；1 → 低 4 位加下 1 字节左移 4；2、3 分别扩到 20、28 位。递归下降的边界全靠它，手写解析第一个坑就在这里。

命名空间加载是“先建节点、后执行方法体”：表安装时遍历顶层 TermList，`Device`/`Scope`/`Name`/`Method` 建节点；`Method` 只登记 flags 低 3 位的 `ArgCount`、bit 3 的 `SerializeFlag`、高 4 位的 `SyncLevel` 与字节码起点。
真正执行要等 OS 调 `_INI`、`_STA`、`_DSM` 或驱动 `acpi_evaluate_object`，所以改方法体不会在启动瞬间崩，只会在调用点崩——先找谁调它。

常用操作码：`0x08` NameOp、`0x10` ScopeOp、`0x14` MethodOp、`0x5B 0x82` DeviceOp、`0x5B 0x80` OperationRegionOp、`0x5B 0x81` FieldOp、`0x70` StoreOp、`0x72` AddOp、`0x86` NotifyOp；NameString 用 `0x5C` 表根、`0x5E` 表父级，四字符一个 NameSeg、不足补 `_`，`0x2E` 是 DualNamePrefix、`0x2F` 是 MultiNamePrefix、`0x00` 是 NullName。

```
5B 80            OperationRegionOp
0A               PkgLength = 10（含本字节起算）
41 50 4D 43      NameString "APMC"
01               RegionSpace = SystemIO
0A B2            RegionOffset = 0xB2（BytePrefix 0x0A）
0A 01            RegionLength = 1
                 → OperationRegion(APMC, SystemIO, 0xB2, 1)
```

### 4. OperationRegion 与 Field：把表变成 I/O 描述

`OperationRegion(Name, Space, Offset, Length)` 只声明一段可寻址空间，本身不读不写；产生 I/O 的是 `Field` 把它切成位域，再由 `Store`/方法体访问。
Space：0 `SystemMemory`、1 `SystemIO`、2 `PCI_Config`、3 `EmbeddedControl`、4 `SMBus`、5 `SystemCMOS`、6 `PciBarTarget`、7 `IPMI`、8 `GeneralPurposeIo`、9 `GenericSerialBus`，0x80–0xFF 留给 OEM。

`FieldFlags` 低 4 位是 `AccessType`（0 Any、1 Byte、2 Word、3 DWord、4 QWord、5 Buffer），bit 4–5 是 `LockRule`，bit 6–7 是 `UpdateRule`（0 Preserve、1 WriteAsOnes、2 WriteAsZeros）。
`UpdateRule` 决定读改写：`Preserve` 只改目标位，`WriteAsOnes` 会把同字节其余位置 1——在只读寄存器上这就是“写坏”，也是识别人为埋点的线索。

FieldList 里 `NamedField` 是 `NameSeg + PkgLength(位宽)`，`0x00` 开头是保留位、`0x01` 是 `AccessField`、`0x03` 是 `ExtendedAccessField`；位宽按 **bit** 计，跨字节按位拼接，`Field(..., 8)` 才是 1 字节。

危险点在 `SystemMemory`：执行 `Store` 时只按 `Offset/Length` 做地址运算，不核对这段物理内存归谁所有。
能否落地取决于内核映射层是否放行该区间（`acpi_os_map_iomem` 这一层），所以先做一次**读**验证，再考虑写；把 `Offset` 指到内核镜像就是任意物理读写。

```
OperationRegion(APMC, SystemIO, 0x00B2, 0x01)
Field(APMC, ByteAcc, NoLock, Preserve) { CMD, 8 }

Method(_DSM, 4, NotSerialized) { Store(Arg0, CMD); Return(Zero) }
```

### 5. 从 ACPI 到 SMM：SMI_CMD、0xB2 与分发键

FADT 的 `SMI_CMD`（偏移 48，4 字节 I/O 端口）是 OS 让固件切 ACPI 模式的通道：写 `ACPI_ENABLE`（偏移 52 的字节，常见 `0xA0` 或 `0xF1`，以厂商为准），SMM 收到 SMI 后置 `SCI_EN`；反方向 `ACPI_DISABLE` 在偏移 53。
这说明“切模式”本身就是一次 SMM 调用，参数只有一字节——固件在 Ring -2 里解析这次端口写入。

更通用的是 `0xB2`（`APM_CNT`）：`out 0xB2, cmd` 触发 SMI，`AL` 是分发键，SMM 按 `SwSmiInputValue` 查注册表，`AH` 常被当附加参数。
AML 里通常写成 `OperationRegion(APMC, SystemIO, 0xB2, 1)` + `Field` + `Store`，OS 调 `_DSM`/`_PTS`/`_WAK` 时顺手触发——这就是“从 ACPI 侧打 SMM”的标准入口。

`_DSM` 的参数固定：`Arg0` 是 UUID 的 Buffer、`Arg1` 是 Revision、`Arg2` 是 Function index、`Arg3` 是参数 Package，返回值可为整数/Buffer/Package。
厂商把命令塞进 `Arg2`，SMM handler 再按它分发——**ACPI 只是搬运工，校验在 SMM 里**，收益是把任意数据送进 Ring -2，而不是在 AML 里执行代码。

`_OSI` 会改变方法行为：OS 用它宣告支持的能力（如 `Windows 2020`、`Linux`），方法体按返回值走不同分支，改表前先确认目标内核走的是哪一支。
若 `_OSI` 返回全 0，某些固件会整段跳过厂商命令——这种“改完没反应”不是注入失败，而是分支没走到。

失败分支：写完 `0xB2` 无反应，先查 `SMI_EN`/`APMC_EN`（南桥 `PMBASE+0x30`）是否置位，再反编译确认 `Store` 真在当前表里，最后枚举 `AL` 的合法值。
很多 handler 只认一个固定字节，穷举之前先读 SMM 驱动里的 `Register` 常量。

### 6. 注入面与持久化：initrd、OVMF、-acpitable、S3

四条路按“离 OS 多远”排：`-acpitable` 在 QEMU 启动时塞表；initrd 在 `CONFIG_ACPI_TABLE_UPGRADE` 下覆盖同名表；OVMF 把表当数据存进 pflash 的 VARS 区；运行期 `custom_method`（`CONFIG_ACPI_CUSTOM_METHOD=y`）让 root 直接装一段 AML。
前三条都在内核解析表之前生效，第四条在之后，稳定性与隐蔽性依次下降。

`-acpitable` 接受 `sig=`、`rev=`、`oem_id=`、`oem_table_id=`、`file=`、`data=`、`data_fmt=` 等键，blob 进 `etc/acpi/tables` 并列入 RSDT/XSDT。
**签名写 `SSDT` 最稳**：它追加进命名空间，`Scope(\_SB)` 可直接补方法；写 `DSDT` 是否替换固件自带表取决于版本与固件路径，启动后比对 `/sys/firmware/acpi/tables/DSDT` 校验和再下结论。

initrd 路径：内核解压后扫描 `kernel/firmware/acpi/`，按文件头的 4 字节签名匹配并替换或新增表（文件名习惯按签名命名）。
意义是：只改 initrd、不动内核与 rootfs，就能在**表解析之前**换掉任意一张表——最干净的启动前注入。

OVMF 侧：变量在 pflash 的 VARS 区（QEMU 是两块 `if=pflash`，CODE 只读、VARS 可写），DXE 驱动可能读变量再 `InstallAcpiTable`；变量存储有长度与状态字段，手改字节容易让固件判损坏并回滚。
S3 恢复从 `FACS` 的 `FirmwareWakingVector`（偏移 12）与 `XFirmwareWakingVector`（偏移 24）进入，`_PTS`/`_WAK` 在睡眠前后执行；但 NVS 只在 S3 期间保留，冷启动会重置——真持久化只能写 NVRAM 或刷固件。

```
qemu-system-x86_64 -machine q35 -acpitable sig=SSDT,oem_id=CTF,oem_table_id=EVIL,file=evil.aml -global ICH9-LPC.disable_s3=0
```

## 攻击链与解题流程

### Step 1：把表从固件或 guest 里捞完整

**目的**：拿到 RSDP 链上的全部表与字节级副本，确认 DSDT/SSDT 可改。
**命令**：`acpidump -b`；`ls /sys/firmware/acpi/tables/`；`binwalk -eM firmware.bin`。
**失败分支**：`acpidump` 报无表 → guest 没挂 `/sys/firmware/acpi`，改用 `chipsec_util acpi dump` 或直接在镜像里搜 `RSD PTR `。

### Step 2：反编译，定位危险方法与调用者

**目的**：找出 `OperationRegion` + `Store` 的方法，以及谁会调它、参数是否可控。
**命令**：`iasl -e dsdt.dat -d ssdt.dat`；`grep -n "OperationRegion\|Store\|_DSM" ssdt.dsl`；`acpiexec -b "evaluate \_SB.PCI0._DSM"`。
**失败分支**：`iasl` 报 unresolved external → 用 `-e` 把所有依赖表一起喂；AML 被混淆 → 先 `acpiexec -d` 看它自己怎么解析。

### Step 3：本地复现一次合法调用

**目的**：在 QEMU 里确认方法真能执行、参数真能到 I/O 层，而不是纸上分析。
**命令**：`qemu-system-x86_64 -acpitable sig=SSDT,file=evil.aml ...`；guest 内 `cat /sys/firmware/acpi/tables/dynamic/SSDT*`、`dmesg | grep -i acpi`。
**失败分支**：表被 ignored → 换 `oem_table_id` 避开去重；方法不执行 → 补 `_INI` 或把 `Store` 放进 `_DSM`。

### Step 4：把可控参数变成原语

**目的**：用 `SystemMemory` 区域拿到任意物理读写，或把参数送进 `0xB2` 触发 SMM。
**命令**：`cat evil.aml > /sys/kernel/debug/acpi/custom_method`；`dmesg -w` 盯 `ACPI Error` 与 `BUG`。
**失败分支**：`custom_method` 不存在 → 内核没开 `CONFIG_ACPI_CUSTOM_METHOD`，改走 initrd；写物理内存 panic → 先读后写，改数据页不动代码页。

### Step 5：持久化与收尾

**目的**：让改动跨 S3 或冷启动存活，并恢复现场避免二次复现失败。
**命令**：guest 内 `echo mem > /sys/power/state` 触发 S3；改 NVRAM 前先 `cp VARS.fd VARS.bak`。
**失败分支**：S3 后表复原 → 改的是 NVS 不是 NVRAM；变量被固件判损坏 → 用工具重写存储头，别手改字节。

## 常见变体与绕过

- **只有 RSDT 的老固件**：`Revision=0`、没有 XSDT → 项宽按 4 字节解析，改表时别塞 64 位指针。
- **`DSDT` 与 `X_DSDT` 不一致**：两个指针指向不同副本 → 以 `X_DSDT` 为准，另一份可能是固件留给 S3 的旧表。
- **同名 `OEM Table ID` 被去重**：注入表在 `dmesg` 里被标 ignored → 换 8 字节 ID，或在 `-acpitable` 里显式给 `oem_table_id=`。
- **`LoadTable` 运行期装载**：AML 用 `LoadTable` 从 Buffer 装 SSDT（需 `ACPI_LOAD_TABLE`）→ 表可以完全来自内存或变量，绕过 initrd 检查。
- **`Field` 位宽与 `AccessType` 冲突**：`Store` 被拆成多次访问或直接 `AE_AML_OPERAND_TYPE` → 按 AccessType 对齐，或改 `BufferAcc` 整块读写。
- **S3 与冷启动的持久化差异**：S3 后表还在、冷启动消失 → 改的是 NVS，要真持久化得落到 NVRAM 或固件。
- **SMM 只认固定 `AL`**：`0xB2` 写完无反应 → 从 SMM 驱动或 `SMI_EN` 反推合法字节，别穷举。
- **校验和其实被跳过**：改完能加载但行为不对 → 不是校验和问题，去看 `Revision` 与字段宽度。

## 工具与脚本模板

- **静态采集与反编译**
    - `acpidump -b`：把 RSDP 链上所有表落成二进制，省去手扫内存。
    - `iasl -e dsdt.dat -d ssdt.dat`：带外部符号反编译 SSDT，输出可搜索的 ASL。
    - `iasl -tc evil.dsl`：ASL 编译成 AML，并自动算好表头校验和。
    - `acpixtract -a dump.txt`：从文本 dump 批量拆表，没装 `acpidump` 时的替代。
    - `uefi-firmware-parser -b firmware.bin`：从整块固件里抠出 ACPI 表与变量区，比手扫快。
    - `acpiexec -b "evaluate \_SB.PCI0._DSM"`：用户态解释器离线执行方法，不碰内核。
- **注入、运行与验证**
    - `qemu-system-x86_64 -acpitable sig=SSDT,...`：启动期注入，配合 `-d in_asm` 看执行流。
    - `chipsec_main -m common.bios_smi`：读 `SMI_EN`，确认 `APMC_EN` 是否放行 `0xB2`。
    - `virt-fw-vars --input VARS.fd --output out.fd`：改 OVMF 变量存储并重写头部。
    - `efivar -l` / `efivar -w`：guest 内枚举与写入 UEFI 变量，验证变量注入链路。
    - `grep -a "RSD PTR " fw.bin`：在裸镜像里定位 RSDP，确认表副本的物理位置。
    - `acpidbg`（内核 debugfs）：boot 参数加 `acpi.debug_layer=0x...` 后看 AML 执行轨迹。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 改表后加载报长度错误 | 表头 `Length` 与实际 buffer 不等，校验和仍按旧值算 | 用 `iasl -tc` 重编，或按新 `Length` 重算偏移 9 的校验和 |
| 注入的 SSDT 在 `dmesg` 里被 ignored | 8 字节 `OEM Table ID` 与已有表重名，被去重 | 换 ID，或 `-acpitable` 显式给 `oem_table_id=`，再看 `dynamic/` |
| `Store` 到 `SystemMemory` 直接 panic | 目标物理页是保留区或只读，或映射层拒绝 | 先做一次读验证，改数据页（`cred` 一类）而不是代码页 |
| `iasl -d` 报 unresolved external | SSDT 依赖 DSDT 定义的符号 | `iasl -e dsdt.dat -d ssdt.dat`，把所有依赖表一起喂 |
| `out 0xB2` 后毫无反应 | `APMC_EN` 没开，或 `AL` 不是 handler 认的值 | `chipsec_main -m common.bios_smi` 看 `SMI_EN`，再枚举 `AL` |
| 冷启动后改动消失（S3 还在） | 改的是 NVS 内存，只在 S3 期间保留 | 把改动落到 NVRAM 变量或固件镜像，别停在 NVS |

**验证要点**

- 改表前后各跑一次 `acpidump -b` 并 `sha256sum`，确认只有预期字节变化。
- 看 `dmesg` 的 install/override 记录，而不是只看 `/sys/firmware/acpi/tables/` 里文件存在。
- 方法行为先在 `acpiexec` 里离线复跑，避免把内核 panic 当成“利用成功”。
- S3 与冷启动各验一次，确认持久化层级是 NVS、NVRAM 还是固件。
- 顺带比对 `Revision` 与 `Creator ID`：注入表在这两个字段上常与原生表对不齐。

## 进阶方向

- **PCC 与 `_DSM` 组合**：ACPI 6.x 的 Platform Communications Channel 把 mailbox 当共享内存，是新的参数通道。
- **`LoadTable` 无文件注入**：AML 从 `Buffer` 装载 SSDT，表来源可以是变量、内存甚至 `_DSM` 返回值。
- **`acpiexec` 差分**：同一方法在改表前后各跑一次，比较命名空间与返回值，定位副作用。
- **OVMF 的 `InstallAcpiTable` 路径**：与 `-acpitable` 谁进 XSDT、谁只进 fw_cfg，决定注入表的可见性。
- **S3 恢复向量**：`FACS` 的实模式入口与 `_PTS`/`_WAK` 的执行顺序，是睡眠路径上更深的攻击面。
- **EC 与 `_Qxx`**：`EmbeddedControl` 区域的查询方法常把命令直接写进 EC，是另一个命令注入面。
- **measured boot 冲突**：TPM 事件日志会度量 ACPI 表，改表会不会破坏度量链值得先算清楚。
- **QEMU 的 `aml-build` 与手写 AML**：看懂 `PkgLength`/校验和的自动生成逻辑，才判得清哪些字节可以安全手改。

## 参考来源

1. **ACPI Specification 6.5**：第 5 章表结构、第 6 章配置空间、第 19 章 AML 语法与编码。
2. **ACPICA 参考实现与 iasl**：`acpiexec`、`acpidump` 与 AML 解释器的行为基准。
3. **Linux 内核 ACPI 子系统文档**：initrd 表覆盖、`custom_method`、`SystemMemory` 区域处理。
4. **QEMU 文档**：`-acpitable` 选项、pflash 变量盘、ICH9-LPC 的 S3 属性。
5. **UEFI 规范**：`EFI_ACPI_TABLE_PROTOCOL` 与变量服务。
6. **Intel SDM Vol.3**：SMI/SMM、端口 I/O 与 SMRAM 保护。
