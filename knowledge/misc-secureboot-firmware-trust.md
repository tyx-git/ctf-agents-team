---
title: "CTF Misc - Secure Boot 与固件信任链"
categories: ["misc"]
topics:
  - "UEFI Secure Boot"
  - "db/dbx/MOK"
  - "TPM 度量"
  - "BootKit"
  - "固件卷解析"
  - "信任链取证"
signals:
  - "附件是 UEFI 固件镜像或 uefi-firmware-parser 输出"
  - "题面要求分析 db/dbx/PK/MOK 变量或 shim/grub2 信任链"
  - "目标机器存在 BootKit 类持久化，需还原植入位置"
  - "要求伪造或绕过 Secure Boot 校验（测试模式、MOK 导入）"
  - "TPM PCR 度量序列与实际启动组件对不上"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - Secure Boot 与固件信任链

> **适用版本**：UEFI 2.x 与 TCG PC Client TPM 2.0；各 OEM/发行版 shim 与 MOK 实现差异需实测
> **最后更新**：2026-12-09
> **覆盖**：Secure Boot 变量与信任链、shim/MOK 机制、固件卷解析、TPM PCR 度量、BootKit 持久化、取证与绕过路线
> **参考**：UEFI Forum 规范、TCG TPM 2.0 规范、shim 官方仓库

**与既有文章的分工**：`reverse-uefi-bios-firmware.md` 讲 UEFI 取证基础，`reverse-firmware-extraction.md` 讲嵌入式 bootloader 逆向；本文专攻 Secure Boot 信任链本身的攻防与取证。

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

**信号一：附件是固件镜像或解包目录**。文件名形如 `*.bin`、`*.fd`、`*.rom`、`firmware.fd`，十六进制里能看到 `_FVH` 魔数（`5F 46 56 48`）；或者附件直接就是 `uefi-firmware-parser` 输出的树状目录，含 `volume-*`、`section-*`、`*.pe32`。这类题先做卷结构 Triage，再找陌生 FFS 文件。

**信号二：题面点名 Secure Boot 变量**。出现 PK、KEK、db、dbx、MOK、`MokList`、shim、grub2、SBAT、`Setup Mode` 等关键词，说明考点在信任链而非固件代码本身。此时应优先清点变量内容与签名者，而不是反编译 PE。

**信号三：存在 BootKit 类持久化**。表现为系统重装后异常仍在、ESP 里有非预期 `.efi`、`efibootmgr` 出现指向自定义路径的启动项。这类题要求还原"植入位置 + 生效路径"，答案通常是一段路径加一个变量名。

**信号四：要求伪造或绕过校验**。题面给出自定义签名密钥、要求"让自编译内核通过校验"、或提示测试模式 / MOK 导入，本质都是把自己插入信任链的某个环节。要先判断插入点是在固件层、shim 层还是内核层。

Triage 决策（按序命中即停）：

1. 有完整固件镜像 → 走固件卷解析路线（知识点 4 + Step 3）。
2. 只有变量 dump / `efivar` 输出 → 走变量与签名分析（知识点 1、2）。
3. 只有 ESP 与启动项 → 走 BootKit 持久化路线（知识点 6）。
4. 给了 PCR 值与 event log → 走度量重放路线（知识点 5 + Step 4）。
5. 要求"让某组件通过校验" → 走绕过路线（常见变体第 1-3 条）。

## 核心知识点

### 1. Secure Boot 变量体系

Secure Boot 的全部策略都落在 UEFI 变量里，角色分工固定：

- **PK**（Platform Key）：自签根，唯一；存在即表示非 Setup Mode。
- **KEK**（Key Exchange Key）：负责签名 db/dbx 的更新。
- **db**：允许启动的签名者，含 X509 证书与 SHA256 哈希条目。
- **dbx**：吊销列表，优先级高于 db，命中即拒。
- 辅助：**DBT/DBX** 管 UEFI 镜像时间戳吊销，**dbr** 用于恢复。

变量值是 `EFI_SIGNATURE_LIST` 数组：`SignatureType`（GUID 区分 X509 / SHA256）+ `SignatureListSize` + `SignatureHeaderSize` + `SignatureSize`，其后是逐条 `EFI_SIGNATURE_DATA`（`SignatureOwner` + 签名体）。

写入受 `EFI_VARIABLE_AUTHENTICATION_2` 保护：时间戳 + 证书 + 签名，校验失败返回 `EFI_SECURITY_VIOLATION`。若某变量没有 auth 头，通常是题目人为构造，或平台处于 Setup Mode。

### 2. 信任链：shim → grub2 → kernel

固件只认 db 里的 CA，发行版并不持有微软签名，于是多出 shim 这一层：

1. 固件用 db 中的 Microsoft 第三方 CA 校验 `shimx64.efi`。
2. shim 用内置发行版 CA（如 Red Hat CA）校验 `grubx64.efi`。
3. grub2 加载内核，校验模块与内核签名，并触发 lockdown。

关键认知：**shim 是信任的二次分发点**，它把"固件信任"降级为"发行版信任 + MOK 信任"。因此拿到 shim 内置证书即可伪造后续任意组件，这是多数题目的突破口。

**SBAT**（Secure Boot Advanced Targeting）用 generation 号吊销有漏洞的 shim/grub，元数据在 `.sbat` 段、不依赖签名。若报错指向 sbat，说明是吊销生效而非证书链断裂，处理方向是降级版本而非换证书。

### 3. MOK：MokList、mokutil 与 Setup Mode

MOK（Machine Owner Key）是 shim 维护的用户自签证书列表，完全绕过固件 db：

- `MokList`：已登记证书；`MokListRT`：运行时快照；`MokListX`：吊销列表。
- 导入：`mokutil --import key.der` 只写一条待处理请求，重启进 MokManager 人工确认后才落入 MokList。
- 枚举：`mokutil --list-enrolled`、`mokutil --list-new`、`mokutil --sb-state`。

**Setup Mode** 是另一条路：PK 被清除后固件进入 Setup Mode，所有 Secure Boot 变量可无签名写入，此时能自行 enroll 平台密钥，接管整条链。

注意 MOK 只在 shim 之后生效：用它伪造 kernel/grub 有效，伪造 shim 无效——shim 本身仍要过固件 db 校验。题目若要求"签名任意 EFI 应用"，先确认该应用由谁加载。

### 4. 固件镜像解析：FV / FFS / Section

UEFI 固件是三层容器，定位植入物的顺序固定：

- **FV**（Firmware Volume）：靠 `_FVH` 签名定位，头含卷长度与属性。
- **FFS**（Firmware File System）：文件头含 GUID、类型（`EFI_FV_FILETYPE_DRIVER` / `APPLICATION`）与大小。
- **Section**：`EFI_SECTION_PE32` 是可执行体，`EFI_SECTION_USER_INTERFACE` 给名字，`EFI_SECTION_GUID_DEFINED` 多为压缩（LZMA / Tiano）。

NVRAM 变量区是独立 FV，变量头含 `VariableName`、`VendorGuid`、`Attributes`、`DataSize`，PK/db 就存在这里；BootKit 常改写 `BootOrder` 与 `Boot####` 指向恶意 ESP 路径。

```text
_FVH 起始: 0x28 处为文件系统 GUID(16) | FV 长度(8)
FFS 头   : Name GUID(16) | Integrity(2) | Type(1) | Attr(1) | Size(3)
```

`uefi-firmware-parser -b -O out/ firmware.bin` 批量解包，UEFITool 做 GUI 定位与重组。两者对同一镜像的 FV 数量应一致，不一致说明存在未展开的嵌套压缩卷。

### 5. TPM 度量：PCR 0-7 与 event log

Secure Boot 状态被静态度量进 PCR，这是"启动是否被篡改"的硬证据：

- **PCR0**：固件代码（CRTM + DXE）；**PCR1**：固件配置与策略。
- **PCR2 / PCR3**：Option ROM 与可选固件。
- **PCR4**：Boot Manager 代码与启动项，BootKit 改 BootOrder 会在此暴露。
- **PCR5**：GPT 分区表；**PCR6**：厂商自定义事件。
- **PCR7**：Secure Boot 策略（PK/KEK/db/dbx 哈希），判断 SB 状态最直接。

度量过程写入 **TCG event log**（`/sys/kernel/security/tpm0/binary_bios_measurements`），每条含 PCR 索引、事件类型、摘要与事件数据。`tpm2_pcrread` 读当前值，`tpm2_eventlog` 重放 log 得期望值；两者不符说明有组件绕过度量或 log 被截断。

CTF 常见考法：给 log 与 PCR 值让选手重放定位差异条目，差异条目的事件数据往往直指恶意 EFI 文件路径。

### 6. BootKit 持久化：ESP 与启动项劫持

BootKit 落点只有两类，取证也只需查这两处：

- **ESP 文件层**：`/boot/efi/EFI/BOOT/BOOTX64.EFI`（默认回退路径）最受欢迎，其次是替换 `EFI/<vendor>/grubx64.efi`，或塞入近似同名的 `.efi` 副本。查哈希、签名者、时间戳，与发行版原版比对。
- **NVRAM 启动项层**：新增 `Boot0001` 指向自定义路径，或改写 `BootOrder` 把恶意项提前；也可能注册 `Driver####` 在 DXE 阶段加载驱动。

高级形态是 **DXE driver 注入固件卷**，即刷写 SPI Flash：此时 ESP 干净，但固件镜像里存在未知 FFS 文件，必须 dump 固件与 OEM 原版 diff 才能发现。

检测清单：`efibootmgr -v` 看启动项路径与顺序、`efivar -l` 列全部变量找异常 GUID、ESP 全量哈希、固件卷逐文件比对。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范层（UEFI 的 PK/KEK/db/dbx 变量语义、`EFI_SIGNATURE_LIST` 布局、TCG 的 PCR 分配）｜L2 实现层（shim 的信任二次分发、MOK、SBAT 与 dbx 的实际内容）｜L3 工具/环境层（uefi-firmware-parser、UEFITool NE、tpm2-tools、OVMF 加 swtpm）｜L4 题型层（给固件镜像做 diff vs 只给变量 dump 判信任链）；规范层十年只增不改，真正把老方法带走的是 dbx 名单与解析器的维护状态。
- **L1｜Secure Boot 变量体系与签名列表结构**：仍然成立。PK/KEK/db/dbx 的角色分工与 `SignatureType`/`SignatureListSize`/`SignatureHeaderSize`/`SignatureSize` 四字段布局自 UEFI 2.3.1 引入 Secure Boot 以来未变；解析时先剥掉 `EFI_VARIABLE_AUTHENTICATION_2` 的 16 字节时间戳加 4 字节属性加证书，否则会把 auth 头当证书解。
- **L1｜PCR 0-7 的度量分配**：仍然成立。PCR0 固件代码、PCR4 Boot Manager、PCR7 Secure Boot 策略这套分配仍是 TCG PC Client 规范的口径；"直接拿 PCR 值跨机比对"永远不成立，必须用同机 event log 重放后再比，跨固件版本比 PCR4 天然不同。
- **L2｜shim 与 SBAT 吊销**：窗口收窄。2023 年 BlackLotus 之后各发行版把 SBAT generation 与 dbx 更新做成常态，"用旧版 grub 绕过"在打过 2024 年后 dbx 的机器上直接失败；判据是报错指向 sbat 段而非证书链，此时降版本无效，只能换信任根（Setup Mode 自签或 MOK 导入）。
- **L2｜MOK 与 `mokutil`**：仍然成立。`mokutil --import` 只写一条待处理请求、重启进 MokManager 人工确认后才落 `MokList` 的两段式流程没变，`--list-enrolled` 与 `--sb-state` 的输出格式也稳定；但"MOK 只在 shim 之后生效"这条边界常被题面带偏，签 kernel/grub 有效、签 shim 无效。
- **L2｜dbx 对旧组件的覆盖**：条件可用。"找 dbx 未收录的旧版本组件"作为思路仍可行，但必须现场核对 dbx 内容而不是背年份：dbx 里既有 X509 证书也有 SHA256 哈希条目，命中哈希的二进制即使签名有效也会被拒，结论要写成"被哈希吊销"而不是"签名失效"。
- **L3｜uefi-firmware-parser 的维护状态**：窗口收窄。这个 Python 解析器多年没有大版本更新，对 2023 年后固件里的嵌套压缩（`GUID_DEFINED` 加 LZMA/Tiano）经常只展开一层，解出的 PE32 是空的；稳妥用法是只用它出 FV/FFS 批量清单，压缩 section 交给 UEFITool NE 的 `Extract as is` 再手工解。
- **L3｜tpm2-tools 的读取与重放**：仍然成立。`tpm2_pcrread sha256:0,1,4,7` 与 `tpm2_eventlog` 的子命令名在 5.x 内稳定，event log 的 `PCRIndex`/`EventType`/摘要结构也没变；注意 PCR 全 0 说明 TPM 未启用、题目数据必为构造，此时按 log 内容推断即可，不必纠结实测值。
- **L3｜OVMF 加 swtpm 复现环境**：条件可用。想在本地跑通 Setup Mode 自签与 MOK 导入，需要变量区可写的 OVMF（`sbvars.fd` 一类）加 swtpm，发行版默认的 OVMF 变量区只读，`mokutil --import` 会静默失败；环境搭不起来就按题目给的变量 dump 静态推，别在虚拟机上耗掉整场比赛。
- **L4｜题型从"绕过校验"迁到"定位植入"**：仍然成立。2023 年后多数题给的是"固件镜像加 OEM 原版"两份做 diff，答案落在某个 FFS 文件的 Name GUID 或某个 `Boot####` 路径上；要求真刷机、真让自编译内核过校验的题基本只在硬件赛道出现，遇到先确认是不是只考变量分析。
- **验证**：`mokutil --sb-state` 与 `efibootmgr -v` 各跑一次确认 SB 状态与启动项路径；再把被测镜像与 OEM 原版分别 `uefi-firmware-parser -b -O fw_out/ firmware.bin`、`-O oem_out/ oem-firmware.bin`，`diff -rq fw_out/ oem_out/` 能稳定列出"仅存在于被测镜像"的 pe32/section 文件，才算定位链条可复现。

## 攻击链与解题流程

### Step 1：现场固定与证据获取

**目的**：拿到可离线比对的两类证据——启动层文件与固件层数据。

**命令**：`efibootmgr -v` 记录启动项；`mokutil --sb-state` 记录 SB 状态；`dd if=/dev/sda1 of=esp.img` 备份 ESP；有权限时 `flashrom -p internal -r firmware.bin` 或从题目附件直接取镜像。

**失败分支**：`flashrom` 被内核锁（`/dev/mem` 受限）则放弃在线 dump，改用附件镜像；ESP 未挂载则先 `lsblk -f` 找 FAT32 分区再只读挂载，不要写入。

### Step 2：变量与信任链清点

**目的**：确认信任根是谁，判断是否已被篡改或处于 Setup Mode。

**命令**：`efivar -l | grep -iE 'PK|KEK|db|Mok'` 列出变量；`efivar -n <GUID>-<Name> -p` 导出原始值；用 `sig-list` 类脚本或 `uefi-firmware-parser` 的签名解析把 `EFI_SIGNATURE_LIST` 展开成证书清单，记录每个条目的 Subject 与指纹。

**失败分支**：导出值为空但变量存在，多为 auth 头解析错位，按 `EFI_VARIABLE_AUTHENTICATION_2` 长度（16 字节时间戳 + 4 字节 attr + 证书）重新切分。

### Step 3：固件卷解析与植入定位

**目的**：在固件镜像里找出非 OEM 原生的 FFS 文件。

**命令**：`uefi-firmware-parser -b -O out/ firmware.bin` 解包；`UEFITool` 打开镜像，按类型过滤 `DXE driver` 与 `PE32`；对每个 FFS 文件记录 Name GUID + 大小，与 OEM 原版镜像做 diff。

**失败分支**：解出的 PE32 全是压缩乱码，说明 `GUID_DEFINED` section 未展开，换 UEFITool 的 `Extract as is` 后手工 LZMA 解压，或直接用支持嵌套的解析器。

### Step 4：TPM 度量重放比对

**目的**：用 event log 重放证明某组件确实参与了启动，或证明被跳过。

**命令**：`tpm2_pcrread sha256:0,1,4,7` 取当前值；`tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements` 导出事件；逐条累加摘要重算 PCR，比对第 4 条与第 7 条是否与实测一致。

**失败分支**：PCR 全 0 说明 TPM 未启用或未做度量，题目数据必为构造，直接按 log 内容推断即可，不必纠结实测值。

### Step 5：复现、绕过与结论固化

**目的**：把分析结论落成可复现的路径与变量名。

**命令**：在隔离虚拟机中恢复镜像，`mokutil --import` 导入自签证书验证 MOK 链路；或用 `sbctl enroll-keys --microsoft` 在 Setup Mode 下自建密钥；最后用 `efibootmgr -c` 复现启动项劫持。

**失败分支**：虚拟机 UEFI 固件不支持自定义密钥，改用 OVMF + `sbvars.fd` 可写版本；导入 MOK 后重启未进 MokManager，检查是否走了非 shim 路径。

## 常见变体与绕过

1. **Setup Mode 直接接管**：PK 为空时无签名写变量，自建 PK/KEK/db 后用自己的证书签全部组件。判定点是 `mokutil --sb-state` 显示 disabled 且变量可写。
2. **MOK 导入型**：持有目标机 root 时 `mokutil --import`，重启确认后即获得与发行版 CA 同等的签名能力，对 kernel/grub 有效。
3. **shim 证书提取伪造**：从 `shimx64.efi` 中抽出内置 CA 私钥（题目常直接给出），签恶意 grub 或 kernel，绕开需固件配合的环节。
4. **dbx 未覆盖的旧组件**：用被 SBAT 吊销但 dbx 未收录的旧版 grub，利用版本差绕过，考点是版本号与 `.sbat` 内容比对。
5. **BootOrder 劫持 + 同名伪装**：新增启动项指向 `/EFI/Microsoft/Boot/bootmgfw.efi` 之外的路径，或反之以合法名字放恶意体，需靠哈希而非路径判断。
6. **测试模式 / 自签固件**：题目允许刷写自签固件时，可完全替换信任根，此时结论应写成"信任根被替换"而非"签名被绕过"。

## 工具与脚本模板

取证快照（只读，按序执行）：

```bash
efibootmgr -v > boot-entries.txt
mokutil --sb-state > sb-state.txt
mokutil --list-enrolled > mok.txt
efivar -l > vars.txt
dd if=/dev/sda1 of=esp.img bs=1M
sha256sum esp.img > esp.sha256
```

固件解包与比对：

```bash
uefi-firmware-parser -b -O fw_out/ firmware.bin
uefi-firmware-parser -b -O oem_out/ oem-firmware.bin
diff -rq fw_out/ oem_out/
# 关注仅存在于 fw_out 的 *.pe32 与 section 文件
```

TPM 度量重放：

```bash
tpm2_pcrread sha256:0,1,4,7
tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements > evlog.txt
grep -E 'PCRIndex|EventType|Event' evlog.txt | head -40
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 dbx 当普通黑名单 | 只看 db 不看 dbx，结论"签名有效" | dbx 优先级高于 db，必须两边都查 |
| 忽略 auth 头 | 变量值开头几个字节被当证书解析 | 先按 `EFI_VARIABLE_AUTHENTICATION_2` 去掉 16+4+证书长度 |
| 混淆 MOK 与 db | 认为导入 MOK 就能让固件直接加载 PE | MOK 仅在 shim 之后生效，链路位置要写清 |
| 解包只展开一层 | 只找到 FV 没有 PE32，误判无植入 | 检查 `GUID_DEFINED` 压缩 section 是否展开 |
| 用 PCR 值直接比对 | 不同固件版本 PCR4 天然不同 | 必须用同机 event log 重放后再比对 |
| 路径即结论 | 见到 `bootmgfw.efi` 就判定合法 | 以哈希与签名者为准，名字可伪装 |

## 进阶方向

- 研读 UEFI 规范第 32 章 Secure Boot 与第 8 章变量服务，把 `EFI_SIGNATURE_LIST` 各字段吃透。
- 搭建 OVMF + swtpm 实验环境，完整跑一遍 Setup Mode 自签与 MOK 导入，形成可复现脚本。
- 学习 shim 源码中 `handle_image` 与 `.sbat` 校验逻辑，理解信任二次分发的实现细节。
- 掌握 TCG PC Client Platform Firmware Profile，弄清 PCR 分配与 event log 的规范要求。
- 研究固件卷压缩与 NVRAM 存储格式，做到能手写脚本改启动项而不依赖 GUI 工具。

## 参考来源

1. [UEFI Specifications](https://uefi.org/specifications) — UEFI 与 PI 规范官方入口，Secure Boot 与变量服务章节，访问于 2026-12-09
2. [rhboot/shim](https://github.com/rhboot/shim) — shim 官方仓库，含 MOK 与 SBAT 实现，访问于 2026-12-09
3. [tpm2-software](https://tpm2-software.github.io/) — tpm2-tools/tss 文档入口，访问于 2026-12-09
4. [edk2-pytool-library](https://tianocore.github.io/edk2-pytool-library/) — EDK II Python 工具库文档，访问于 2026-12-09
5. [tianocore/edk2](https://github.com/tianocore/edk2) — EDK II 主仓库，固件卷与 FFS 定义来源，访问于 2026-12-09
6. [GNU GRUB](https://www.gnu.org/software/grub/) — GRUB 官方主页，启动链与模块签名说明，访问于 2026-12-09
