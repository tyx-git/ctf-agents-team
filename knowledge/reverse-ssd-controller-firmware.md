---
title: "CTF Reverse - SSD 主控固件与 FTL 逆向"
categories: ["reverse"]
topics:
  - "主控固件容器与加载方式"
  - "FTL 映射表与磨损均衡"
  - "S.M.A.R.T. 与厂商命令"
  - "加密与安全擦除"
signals:
  - "目标是 SSD/UFS/eMMC 主控固件 dump 或厂商升级包"
  - "镜像里出现 FTL、L2P、S.M.A.R.T. 或主控厂商字样"
  - "设备暴露 NVMe/UFS 厂商命令或调试串口"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - SSD 主控固件与 FTL 逆向

> **适用版本**：NVMe 1.3–2.0、UFS 2.1–4.0、eMMC 5.1、AHCI 1.3.1；主控覆盖面以 SM2258/SM2263、PS3111/PS5012-E12、88SS1092、SF-2281 的公开 dump 为准
> **最后更新**：2026-12-10
> **覆盖**：主控与固件形态、FTL 映射结构、镜像与命令收集、固件静态分析、SED 与安全擦除、NAND 裸片取证恢复
> **参考**：NVM Express Base Specification、JEDEC JESD84 eMMC 标准、JEDEC UFS Specification、TCG Opal SSC、OpenSSD 开源固件项目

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

**判读句**

- 拿到的是"整盘逻辑镜像"还是"主控固件"，决定完全不同的路线：前者做文件系统与 NAND 裸片恢复，后者做容器解包与代码审计。
- 镜像开头出现 `PC30`（SandForce）、慧荣签名块或 `PS3111` 版本串，说明这是主控固件而不是用户数据区。
- 扇区 0 是标准 MBR/GPT 且文件系统完好，通常只涉及逻辑层取证，不需要动 FTL。
- 同一逻辑页号在多次采样中对应不同物理偏移，说明 FTL 正在搬运（GC 或磨损均衡），按物理地址硬对齐必然错位。
- S.M.A.R.T. 里 `Percentage Used` 与 `Media Errors` 同时暴涨，多半是固件被改写或映射表被刷坏的征兆。
- 只有上电最初几秒能进调试口、之后被固件关闭，说明存在 bootloader 阶段的调试开关，抓日志必须在窗口内完成。

**信号与下一步**

- 看到题目给的是厂商 `updater.exe` 或可引导 `.iso`：先用资源段提取器剥壳，定位内嵌固件 bin 与 `FW Slot` 描述，再确认是否带签名校验。
- 看到 `L2P`、`P2L`、`valid page count` 字样：说明镜像保留了 FTL 元数据，下一步按页大小切分并寻找映射表基址。
- 看到 `S.M.A.R.T.` 属性表或 Log Page `0x02`：说明可以从健康日志反推写入放大与掉电次数，据此估计 GC 触发点。
- 看到 `nvme id-ctrl` 的 `oaes`/`ctratt` 位异常，或 UFS descriptor 的 `bUFSFeaturesSupport` 超出规范：说明存在厂商扩展命令，优先看未定义的 opcode。
- 看到板上有 4 pin 排针、丝印 `UART`/`DBG`/`JTAG`：先用 115200 与 921600 两档扫串口，固件常把 FTL 日志直接打在这里。
- 看到 eMMC 的 `EXT_CSD` 中 `PARTITION_SETTING_COMPLETED` 被清零：说明分区可重写，可尝试把 boot 分区换成自己的 bootloader。
- 看到 `fw-download` 抓包里出现多段 TLV：说明有 boot code 与 runtime 之分，只改一段会被版本串一致性检查挡下。
- 看到镜像高熵且无任何可读字符串：先判断是盘内 SED 加密还是固件自身压缩，两者后续手段相反。
- 看到 `spare` 区出现规则递增的 4 字节值：大概率是 `LPN` 字段，可直接进入映射重建而无需先找映射表。

## 核心知识点

### 1. 主控与固件形态

- 消费级主控：慧荣 `SM2258`/`SM2263`（无 DRAM 版带 `XT` 后缀）、群联 `PS3111`/`PS5012-E12`、Marvell `88SS1092`、三星 `Phoenix`、SandForce `SF-2281`。
- 企业盘多为双核异构：Cortex-R 处理前端协议与命令解析，CEVA/Tensilica 专用核跑 ECC 与读写通道，两者固件分开加载。
- 固件分两层：ROM 内固化的 bootloader 不可改，负责从 NAND 保留块或 SPI NOR 载入主体并做签名/CRC 校验。
- FTL 主体在 NAND 保留块或板载 SPI NOR，实现映射表、GC、磨损均衡、坏块管理与厂商命令分发。
- 层次判断：偏移 `0x0` 直接出现向量表并立即跳 `main` 的，通常是映射到地址 0 的 SPI NOR bootloader 区。
- 升级包形态一：厂商 Windows 工具内嵌 bin，从 PE 资源段或 overlay 尾部提取，常见 LZMA 压缩与尾部 CRC32。
- 升级包形态二：可引导 `.iso`，多为 FreeDOS 引导扇区加裸 bin，`unblob` 能按签名直接切出多段。
- 升级包形态三：NVMe `FW Slot`，用 `fw-download`/`fw-commit` 下发，容器多为 TLV 或厂商自定义头。
- TLV 容器常分 boot code / runtime / overlay 三段，各段独立版本号与签名，只换一段会让版本串对不上。
- 版本串一般就是 `id-ctrl` 的 `fr` 字段，8 字节 ASCII，改固件时必须同步改容器头与段内两处版本号。
- 签名判定：容器头附近找 RSA-2048 或 ECDSA P-256 的定长字段与公钥指纹，代码里找 `memcmp` 后紧跟死循环的失败分支。
- 主控识别四要素：`lspci -nn` 的 vendor/device ID、`id-ctrl` 的 `mn`/`fr`、板载丝印、升级工具里的字符串，四者互证。
- 部分主控把主体加密后才写 NAND，dump 到的是密文；此时先从 bootloader 找解密例程与 IV 生成方式（常见用块号做 IV）。
- SATA 盘走 AHCI，`lspci -vv` 的 BAR0 是 ABAR，寄存器按 1.3.1 布局，位于 `0x70` 之后的厂商私有区常被忽略。
- 早期混合盘把 FTL 放在主机驱动里，盘上只剩纯 NAND 通道，逆向对象因此变成驱动而非固件。
- 固件里通常带一张 `Flash ID` 表，标出支持的颗粒厂商与容量编码，换颗粒必须重写它，也是判断固件适配范围的入口。
- 三星与西数把 boot code 与 FTL 分开存放，boot code 常映射为只读，patch 只能落在 FTL 段或 overlay 段。
- 若固件取自 `fw-download` 抓包，注意传输单位是 dword、字节序为小端，最后一帧可能缺一次补齐。

### 2. FTL 核心结构

- 核心映射：`L2P[LPN] = PPN`，LPN 由 `LBA / 每页扇区数` 得出，PPN 打包 die/channel/plane/block/page 五级地址。
- 大容量盘为省 SRAM 采用分层映射：顶层按 block 粒度粗映射，叶层才精确到页，本质是多级页表。
- `P2L` 反向表记录每个物理页当前属于哪个 LPN，GC 用它判有效，重建 L2P 时它是唯一可信来源。
- `valid page count`（VPC）按块维护，低于阈值即进入 GC 候选，阈值与预留空间共同决定写入放大。
- `open block` 是当前追加写的块，通常每 plane 一个；掉电后其内部页可能只写一半，需靠日志页判定有效边界。
- GC 把多个低 VPC 块的有效页搬进新块再整块擦除，同一 LPN 的物理位置因此周期性漂移，静态快照必然过期。
- 掉电保护靠超级电容把映射表刷入 NAND 日志区，重启时重放日志；无电容方案只能全盘扫描重建。
- `SLC cache` 把 TLC 块当 SLC 用（只写低页，速度快容量小），写满后触发 fold，把数据搬进 TLC 块并重新映射。
- 因此同一 LBA 在 cache 期与 fold 后对应两个 PPN，dump 里能看到两份数据，旧份被标失效但内容仍在。
- 磨损均衡分动态与静态：动态只均衡空闲块，静态会主动搬冷数据，后者让"冷数据长期不动"的假设彻底失效。
- 映射表物理布局常见为 `u32` 数组，高低位分别打包 die/channel/plane/block/page，也有按 bitfield 结构体存的。
- 表项常带标志位：最高位标"已失效"，次高位标"压缩/未压缩"，重建前必须先剥离标志再取地址。
- 映射表存在 NAND 保留块（通常每 die 首块或末块），带自己的头、版本号、序列号与 CRC。
- 保留块采用乒乓写：两份交替更新，掉电时至少一份完整，重建要取序列号更大且 CRC 通过的那份。
- 判断表项宽度：按 4 字节步进扫描，若解出的 block 号单调落在 NAND 容量内且 page 号不越界，即可确认。
- `spare` 区里的 `LPN` 是另一条线索：表被擦掉时物理页自带的 LPN 仍能反推映射，这是取证的主入口。
- `TRIM`/`DISCARD` 只把表项置失效，物理页要等 GC 才擦除，所以"删除后立刻镜像"往往仍能恢复。
- 写入放大 `WA = NAND 写入量 / 主机写入量`，可用 S.M.A.R.T. 的写入计数与 NAND 侧计数估算，反推 GC 频率。

### 3. 镜像与命令收集

- NVMe 基础：`nvme id-ctrl` 给 `mn`/`sn`/`fr`/`oaes`，`nvme id-ns` 给 `nsze`/`nuse`/`lbaf`/`npc`。
- `oaes` 位表示支持的异步事件，`ctratt` 中的位能判断是否支持 host memory buffer 等厂商常用特性。
- 日志页：`get-log 0x01`（Error Info）、`0x02`（SMART/Health）、`0x03`（FW Slot Info），Slot 页直接给出各槽版本与激活位。
- 厂商日志页常在 `0xC0`–`0xFF`，用 `get-log --log-id=0xC0 --log-len=4096` 逐个试，返回非零且结构规整的就是有效页。
- `smartctl -a` 兼容 SATA 与 NVMe；SATA 的厂商属性号各厂自定义，`0xE9` 常为剩余寿命、`0xF1` 为总写入量。
- `lspci -vv -s <bdf>` 读 BAR 大小、MSI-X 表项数与链路宽度，判断是否存在可被滥用的 DMA 窗口。
- UFS：`query` 读 `descriptor`（Device/Configuration/Geometry），`bUFSFeaturesSupport` 暴露 WriteBooster 等厂商特性。
- UFS 的 `flag`（`fDeviceInit`、`fPurgeEnable`）能直接改设备行为，`fPurgeEnable` 常被用来触发内部擦除。
- UFS 的 `attribute`（如 `bCurrentPowerMode`）比 descriptor 更易被忽略，其中常藏调试位与低功耗状态。
- eMMC：`CMD8` 读 `EXT_CSD`，重点看 `PARTITION_CONFIG`、`SECURE_REMOVAL_TYPE`、`BOOT_BUS_WIDTH`、`RPMB_SIZE_MULT`。
- eMMC 的 `CMD56` 是厂商自定义读写通道，参数最高位定方向，很多盘用它透传 FTL 调试命令。
- 串口：先扫 115200/921600/1500000 三档，再抓上电前 3 秒输出，bootloader 阶段常打印 NAND ID 与坏块表。
- JTAG/SWD：Cortex-M 可用 `openocd` 直接 halt，读 `0x00000000` 确认向量表是否映射在 SPI NOR 零偏移。
- 物理抓包：SATA 用差分探头抓帧，NVMe 用 PCIe 分析仪或内核 tracepoint，能看到厂商命令的原始 dword。
- 从设备侧取原始数据：拆 BGA 颗粒上编程器读，或用厂商 log page 把物理页搬到用户区，后者不破坏原盘。
- 固定收集清单：`id-ctrl`、`id-ns`、全部 log page、`smartctl -x`、`lspci -vv`、串口日志、升级包哈希，缺一项难复现。
- 只给固件不给设备时，先 `binwalk`/`unblob` 加 `strings`，再从命令分发表反推支持的 opcode 全集。
- 设备身份先记全：`nvme list` 或 `lsblk -o NAME,SERIAL,MODEL`，后续命令都显式带设备路径，避免误写主机盘。

### 4. 固件分析

- 入口定位：Cortex-M 在 `0x0` 放初始 SP 与 `Reset_Handler`；Cortex-R/A 的向量表基址可能重映射，要按 `VBAR` 找。
- SPI NOR 引导：镜像偏移 `0x0` 就是向量表说明被映射到地址 0，反汇编基址设 `0x00000000` 或厂商给的 alias 地址。
- 专用核（CEVA/Tensilica）无通用反汇编器，只能从 ARM 侧写入的寄存器序列推断其固件加载地址与长度。
- 压缩段识别：`binwalk -e`/`unblob` 找 LZMA（`5D 00 00`）、LZO、zlib（`78 9C`）头，解压后长度常写在前 4 字节。
- 字符串是最快入口：搜 `S.M.A.R.T.`、`L2P`、`GC`、`wear`、`bad block` 与厂商名，能直接落到功能函数附近。
- 命令分发表：找连续的函数指针数组，索引即 opcode，交叉引用该表可一次列出所有支持的厂商命令。
- 映射表基址：搜 NAND 容量常量或 `L2P` 字符串的引用，回溯到初始化函数，再找实际写入位置。
- 结构体还原：`u32` 打包表项常伴随 `>> 16`、`& 0xFFFF`、`* 4` 这类位运算，可作为识别特征。
- 校验函数：CRC16/CRC32 表多为 256 项常量数组，找到它就能划定各段的完整性校验范围。
- 签名校验：`memcmp` 的返回值被 `test` 后接条件跳转，目标是死循环或错误打印，即失败分支，可用于定位 patch 点。
- 调试后门：搜 `debug`、`factory`、`manufacture` 与串口命令表，很多主控留了未文档化的命令行。
- 版本串布局：`fr` 在固件里通常是 8 字节 ASCII 加填充，改版本要把容器头与段内两处一起改。
- ARM 反汇编用 Ghidra 或 IDA 配对应架构，向量表手动建；裸 bin 先定加载基址，再分析绝对地址引用。
- 若固件被压缩，先解压再分析；解压失败就看 bootloader 的解压例程，按其算法重写解压器（常见带自定义字典的 LZ）。
- 动态验证：用 Unicorn 或 QEMU 单步跑初始化函数，喂构造的 NAND 镜像观察 L2P 构建过程，不必上硬件。
- 大小端混用常见：映射表项小端、返回主机的协议字段大端，反汇编时注意 `rev`/`rev16` 指令。
- 符号缺失时按调用图聚类：初始化链、命令分发链、GC 链三层最清晰，先标这三段再逐层展开。
- 段边界靠对齐常量判断：函数多按 16 或 256 字节对齐，扫描这类对齐空洞能较快找到段表。

### 5. 加密与安全

- `SED` 在盘内做 AES-256 加解密，主机看到的始终是明文，密钥不出主控，拔颗粒读到的是密文。
- `TCG Opal` 是 SED 管理规范：`AdminSP` 管生命周期，`LockingSP` 管加解锁，用 `method` 调用完成授权。
- `PSID` 是印在盘标签上的恢复码，`PSID revert` 会清空密钥并重建加密边界，是这类题里最常见的"合法后门"。
- 判断密钥位置：`id-ctrl` 的 `oacs`、`security send/recv` 是否可用、是否支持 Opal，决定密钥在盘内还是主机侧。
- `BitLocker`/`LUKS` 是主机侧加密，FTL 完全不知明文；Opal 是盘内加密，两种盘的取证路线完全不同。
- 安全擦除：`nvme format --ses=1` 是用户数据擦除（销毁密钥），`--ses=2` 是加密擦除，都不保证物理覆写。
- 因此 SED 上"擦除后仍可恢复"是伪命题：密钥销毁后残留密文即噪声；密钥还在，数据就还在。
- `devslp` 与 `power disable`（`set-feature 0x0C`）能让盘进入低功耗或断电，常被用来绕过上电自检后的锁定。
- 厂商后门：部分主控的 vendor specific log page 支持按物理地址读写 NAND，等价于任意块访问能力。
- 这类命令 opcode 常在 `0xC0`–`0xFF`，用 `admin-passthru --opcode=0xCx --cdw10=...` 逐个试，注意副作用。
- 写保护：`set-feature 0x83`（Write Protect）与 `0x01`（Arbitration）可让区域只读，绕过前先确认 `oncs` 位。
- 固件降级：`fw-commit` 到旧槽可回滚到有漏洞的版本，前提是槽未设只读且签名校验允许旧版本。
- 若签名只覆盖部分段，可把恶意代码塞进未覆盖的 overlay 段，由已签名的 runtime 在运行时跳转过去。
- Opal 的 `LockingSP` 授权失败有 `TryLimit`，暴力试 PIN 会触发 revert 保护，脚本必须先读该属性再决定策略。
- 取证时先做全盘镜像再谈解密；密文镜像可做熵分析，元数据区通常低熵且结构规整，能据此定位表所在块。
- 若题目给的是"已解密镜像"，先用已知明文（如 GPT 头 `EFI PART`）反推分组模式与 IV 构造。
- 密钥可能固化在 OTP/eFuse 区，主控读它做解密；代码里能看到对固定地址的读，但读不到密钥本身。
- 支持 `sanitize` 的盘上，`crypto erase` 与 `block erase` 语义不同，题目常靠这点区分"真擦除"与"只改密钥"。

### 6. 取证与恢复

- 全盘镜像后按 `4K+spare` 切页：TLC 常见 4K 数据加数百字节 spare，MLC 可能 2K，页大小由 NAND ID 查手册确定。
- `spare` 不是纯 ECC：典型布局是 ECC 校验字节加 `LPN` 加标志位，`LPN` 可能只有 4 字节且自带 CRC。
- 找 `LPN` 位置：在 spare 区按 4 字节滑动，若解出的值连续递增且落在容量范围内，即为该字段。
- 有 `LPN` 就能重建 L2P：每个物理页取 `(LPN, PPN, 序列号)`，按序列号取最新写入，丢弃失效页。
- 序列号缺失时用块内页序加块写序号近似；open block 最后一页常是掉电中断点，按 ECC 是否可纠正剔除。
- `TRIM` 后数据仍在：TRIM 只标失效，物理页要等 GC 才擦，镜像越早恢复率越高。
- 加密盘先分清 Opal（盘内）与 BitLocker/LUKS（主机侧）：前者需密钥或 `PSID`，后者只需恢复密钥或内存中的 VMK。
- 只有 NAND dump 没有主控时，先看保留块里映射表是否完整，不完整才退回按 `LPN` 重建。
- 重建验证：随机抽 LBA 与原始镜像比对，或用文件系统解析器挂载重建结果，能挂上即结构正确。
- 坏块表（BBT）通常在块 0 或每 die 首块，格式为位图；重建必须跳过坏块，否则页号整体错位。
- 交织：多 die/多 channel 按 stripe 分布，重建前要确定 stripe 大小与起始 die，否则相邻页不属于同一逻辑区。
- 磨损均衡让冷数据散落全盘，按地址顺序扫描没有意义，只能全量建索引再排序。
- 工具链：`nanddump` 取原始页、`nandsim` 在 QEMU 里模拟、`binwalk` 切段、`fls`/`photorec` 做文件级恢复。
- 结论要可复现：页大小、spare 布局、LPN 偏移、序列号来源、跳过块列表，缺一项别人无法复现。
- 只给部分 dump 时先算有效页覆盖率，覆盖率低就先恢复元数据区，再谈用户数据。
- 多份 dump 交叉验证：同一 LPN 出现两份数据时按序列号与 ECC 状态择一，冲突处单独记录。
- 最终产物应是线性镜像加一份映射报告，报告给出总页数、有效页数、坏块数与重建耗时。
- 页边界可由文件系统反推：已知某 LBA 的文件头时，按候选页大小在 dump 里搜同一段字节，命中位置即边界。

## 攻击链与解题流程

数据来源分三叉：纯逻辑镜像、固件升级包、NAND 裸片 dump。下面按"先判来源、再解容器、后建映射"推进，每步都可独立收敛。

### Step 1：确认识别面与数据来源

**目的**：判定拿到的是固件包、逻辑盘镜像还是 NAND 裸片 dump，决定走容器分析还是映射重建。
**命令**：`file` 与 `ent` 看类型和熵，`binwalk`/`unblob` 试切，设备侧补 `nvme id-ctrl`、`smartctl -a`、`lspci -vv`。
**失败分支**：`file` 只报 `data` 时改看熵，高熵段先当压缩或加密、低熵段按结构体扫描；设备不可用就只做升级包分析。

### Step 2：拆升级包并定位加载路径

**目的**：从厂商工具、`.iso` 或 `FW Slot` 里取出固件主体，确定 bootloader 从哪里读、校验什么。
**命令**：`7z l` 或 `unblob` 列段，`strings -n 6` 找版本串，`xxd` 对头，Ghidra 设基址后看 `Reset_Handler`。
**失败分支**：段与段不连续时按 TLV 头长度重切；签名校验失败则转向找未覆盖段或已知的弱校验点。

### Step 3：定位 FTL 元数据与映射表

**目的**：在 NAND 保留块或固件数据段里找到 L2P 基址、表项宽度与版本号，确认重建所需字段。
**命令**：`strings` 搜 `L2P`/`GC`/`valid page` 并交叉引用定位初始化函数；dump 侧按 `4K+spare` 切页后扫 spare。
**失败分支**：表被擦或加密时退回扫 spare 里的 `LPN`；字段宽度不确定就按 2/4/8 字节各试一轮看单调性。

### Step 4：重建映射并恢复数据

**目的**：把物理页按序列号回填成线性 LBA 镜像，验证结构正确后做文件级恢复。
**命令**：脚本按 `(LPN, PPN, seq)` 建索引取最新，`fls`/`photorec` 解析结果，`cmp` 抽 20 个 LBA 比对。
**失败分支**：挂载失败先查坏块是否跳过、stripe 是否重排；冲突页过多则改按块写序号而非页序号排序。

### Step 5：处理加密、签名与写保护

**目的**：确认数据是否盘内加密、固件能否被改写、擦除是否真的销毁了密钥。
**命令**：`id-ctrl` 看 `oacs`，`security send/recv` 试 Opal，`fw-download` 加 `fw-commit` 验签名，`format --ses` 验擦除语义。
**失败分支**：`PSID` 未知且 `TryLimit` 耗尽时放弃 revert，改从主机内存或休眠文件取密钥；写保护则先解 feature。

## 常见变体与绕过

- **纯逻辑镜像题**：只给 `dd` 出的盘镜像，不涉及 FTL，直接文件系统取证；判据是镜像能被 `mmls`/`fls` 直接解析。
- **固件容器题**：给 exe、iso 或 TLV 包，要求提取并分析；判据是 `unblob` 能切出多段且每段有独立版本串。
- **NAND 裸片题**：给按页切好的 dump，要求重建 L2P；判据是 spare 区能解出连续递增的 `LPN`。
- **命令注入题**：设备暴露厂商串口或 NVMe 命令且输入未校验，导致越界读写；判据是解析函数里有裸 `strcpy`/`memcpy`。
- **签名绕过题**：校验只覆盖部分段或使用弱 CRC；判据是校验函数只对头部几十字节做 `memcmp`。
- **加密擦除题**：要求从 Opal 盘恢复数据；判据是 `security send/recv` 可用但 `PSID` 与用户 PIN 都未知。
- **仿真题**：只给固件不给硬件，要求在 QEMU/Unicorn 里跑通初始化；判据是初始化序列不依赖真实硬件握手。
- **降级回滚题**：允许 `fw-commit` 到旧槽；判据是 `FW Slot` 日志显示多槽可写且无最低版本限制。

## 工具与脚本模板

    - `nvme-cli`：`id-ctrl`/`id-ns`/`get-log`/`fw-download`/`fw-commit` 全链路，厂商命令走 `admin-passthru`。
    - `smartmontools`：`smartctl -x -d nvme` 取全部属性页，SATA 盘改用 `-d sat`。
    - `pciutils`：`lspci -vv -s <bdf>` 看 BAR、MSI-X 与链路，定位可能的 DMA 窗口。
    - `binwalk`：`-e` 切压缩段，配 `-A` 看熵曲线，用于区分加密与压缩。
    - `unblob`：按签名切 TLV、PE、ISO 容器，处理多层嵌套比 binwalk 稳。
    - `Ghidra`：裸 bin 先设加载基址，从 `Reset_Handler` 起手，手动建向量表。
    - `Unicorn`：模拟初始化函数，喂构造的 NAND 镜像观察 L2P 构建，适合无硬件场景。
    - `nanddump`/`nandsim`：读原始页并在 QEMU 里模拟 NAND，验证 spare 布局假设。
    - `fls`/`photorec`：对重建出的线性镜像做文件级恢复，先 `mmls` 看分区表。
    - `openocd`：SWD/JTAG 挂 Cortex-M，halt 后读 `0x0` 验证向量表与加载基址。
    - `nvme sanitize`：对比 `crypto erase` 与 `block erase` 语义差异，判断擦除是否只换了密钥。

```python
def cut(img, page=4096, spare=256):
    step = page + spare
    return [(img[i:i+page], img[i+page:i+step]) for i in range(0, len(img)-step+1, step)]
def guess_lpn_offset(pages, limit=4096):
    for off in range(0, 256 - 8, 4):
        vals = [int.from_bytes(s[off:off+4], "little") for _, s in pages[:limit]]
        hits = sum(1 for a, b in zip(vals, vals[1:]) if b == a + 1)
        if hits > limit * 0.3:
            return off
    return None
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 切出的页 ECC 全失败 | 页大小猜错（2K 当 4K） | 查 NAND ID 手册，按 `4K+spare` 与 `2K+spare` 各试一轮 |
| LPN 解出不连续 | 字节序或偏移错，或该字段带 CRC | 用已知文件头（如 `EFI PART`）反推真实偏移 |
| 重建镜像挂载失败 | 漏跳坏块导致页号整体错位 | 先解析 BBT，再按 die/channel 顺序重排 |
| 同一 LBA 恢复出两份内容 | SLC cache 与 TLC fold 各留一份，序列号判错 | 取序列号最大者为最新，失效页直接丢弃 |
| `fw-commit` 返回无效参数 | 版本串长度或槽号越界 | 对齐 8 字节 ASCII，槽号先查 `get-log 0x03` |
| 加密盘 dump 全高熵 | 盘内 SED 加密且密钥不可得 | 转 `PSID revert`，或从主机内存与休眠文件取密钥 |

- 验证：随机抽 20 个 LBA，把重建结果与原始逻辑镜像逐字节比对，必须完全一致。
- 验证：重建出的线性镜像交给文件系统解析器，能列出根目录且文件名可读，说明 L2P 无系统性偏移。
- 验证：改版本串后重跑 `fw-download` 与 `fw-commit`，`id-ctrl` 的 `fr` 必须回读一致。
- 验证：对 TRIM 区域先恢复再统计非零页占比，结果应显著高于"全零"假设。
- 验证：在串口日志里确认映射表重建完成的时间点，与主控上电自检通过时间吻合。

## 进阶方向

- 分层映射表的叶层索引如何定位：从固件里 L2P 初始化链的分配大小反推层数与每层表项数。
- SLC cache 的 fold 触发条件：结合 S.M.A.R.T. 写入量与 open block 状态，构造可复现的 fold 场景。
- 签名校验的最小覆盖集：用差分 patch 逐字节改镜像，二分出签名实际覆盖的字节范围。
- 厂商 log page 的副作用面：哪些 opcode 会触发 GC、哪些会清空映射，需要在不破坏证据的前提下枚举。
- Opal 的 `TryLimit` 与 revert 语义：失败计数存在哪、是否随断电重置，决定暴力测试是否可行。
- 多 die 交织下 stripe 大小的自动推断：用已知文件头在候选 stripe 下做命中率搜索。
- 坏块表与映射表的一致性：BBT 标坏但映射表仍指向它时固件如何处理，是恢复错位的主要来源。
- 专用核固件的提取：从 ARM 侧寄存器写入序列还原加载地址，再对 BLOB 做特征反汇编。

## 参考来源

- NVM Express Base Specification，Admin Command Set 与 Log Page 定义
- JEDEC JESD84 eMMC 电气标准，`EXT_CSD` 与 `CMD56` 章节
- JEDEC UFS Specification，query、descriptor 与 flag 定义
- TCG Opal Security Subsystem Class Specification，AdminSP 与 LockingSP 方法集
- OpenSSD 与 OpenBlock 开源固件项目及其 FTL 研究论文
- SandForce SF-2281 与慧荣 SM2258 的公开固件分析资料（社区逆向成果）
