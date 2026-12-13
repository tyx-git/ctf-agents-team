---
title: "CTF Reverse - 显卡 VBIOS 与固件逆向"
categories: ["reverse"]
topics:
  - "VBIOS 镜像结构与 PCI 选项 ROM"
  - "AtomBIOS/NVGI 表与命令流"
  - "显存时序与风扇曲线表"
  - "签名与刷写校验"
signals:
  - "目标是 .rom/.bin 显卡固件或含 PCI ROM 的 dump"
  - "镜像以 0x55 0xAA 开头且 0x18 处指向 PCIR 结构"
  - "能搜到 ATOM、NVGI、POWERPLAY 或 vgabios 字样"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 显卡 VBIOS 与固件逆向

> **适用版本**：AMD Polaris/Navi 系列（AtomBIOS V1.1–V2.1）、NVIDIA Kepler–Ada（NVGI/BIT）、UEFI 2.x 选项 ROM
> **最后更新**：2026-12-10
> **覆盖**：PCI 选项 ROM 容器、legacy x86 入口、AtomBIOS 表体系、NVGI BIT 流、显存与风扇表、签名与刷写校验、跨段拼接镜像
> **参考**：PCI Firmware Specification、UEFI Specification 选项 ROM 附录、AtomBIOS 结构头文件、Nouveau 的 BIT 与 devinit 实现、AMD PowerPlay 表说明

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

先做五项判读，再决定这份镜像值不值得深挖：

- 判读一：首两字节是 `55 AA` 且总长是 512 的整数倍 → 这是 PCI 选项 ROM 镜像，不是裸固件容器；长度对不上先按芯片容量（128K/256K）补尾。
- 判读二：0x18 处的 u16 小端指针落在镜像内且指向 `PCIR` → 有完整 PCI 数据结构，可按 `image_length` 逐段切分。
- 判读三：全文搜得到 `ATOM` / `BIT` / `POWERPLAY` → 厂商表结构可解析，能直接定位时钟、电压、风扇、显存参数。
- 判读四：存在 `EFI BC` 或 code_type 为 `0x0EF1` 的段 → 镜像同时有 UEFI 与 legacy 两套入口，两条路径都要评估。
- 判读五：段尾出现 `$PS1`（AMD）或 `HS` 签名头（NVIDIA）→ 有签名保护，改表后要先确认校验方式，否则只能做分析题。

信号到动作：

- 看到 `55 AA` 且 0x18 指向 `PCIR`：说明是标准选项 ROM，下一步按 `vendor_id` 确认厂商并按 `image_length` 切段。
- 看到 `PCIR` 后紧跟 `0x1002` 或 `0x10DE`：说明分别是 AMD 与 NVIDIA，下一步换对应厂商解析器。
- 看到 `ATOM` 且在 ROM 头后有 master list 项：说明是 AMD AtomBIOS，下一步遍历 `ATOM_MASTER_LIST` 第一项。
- 看到成对的 `0x7F`/`0x80` 与 `BIT` 字样：说明是 NVIDIA BIT token 流，下一步按 devinit 解释器顺序解码。
- 看到 `$PS1` 或 `HS`：说明有固件签名目录，下一步先查校验覆盖范围再决定改哪一段。

## 核心知识点

### 1. 容器与 PCI 结构

显卡固件在镜像层面是「一串 PCI 选项 ROM」，解析入口固定且极其廉价：

- 偏移 0x00 是 `0x55`、0x01 是 `0xAA`，0x02 起是 u8 的块数（以 512 字节计），0x03 起是初始化入口的相对偏移。
- 偏移 0x18 是 u16 小端指针，指向 `PCIR` 结构；这是判断「是不是显卡 ROM」最快的一步。
- `PCIR` 之后：+4 为 `vendor_id`（AMD 0x1002、NVIDIA 0x10DE），+6 为 `device_id`，+0x10 为 `image_length`（单位 512 字节），+0x14 为 `indicator`。
- `indicator` 的 bit7 表示「最后一段」，低 7 位是镜像序号；多段解析必须按 bit7 停，不能按文件长度停。
- 每段起点 = 上一段起点 + `image_length * 512`；`image_length` 为 0 或越界是裁剪、拼接镜像的典型症状。
- UEFI 段在数据结构 code_type 处标 `0x0EF1`，段内以 `EFI BC` 为头魔数，其后是 UEFI 可直接执行的 PE 镜像。
- 现代卡 legacy 段常只有几百字节到几 KB，真正的时钟/风扇表多在 EFI 段，或由两者共同指同一份数据。

| 字段 | 偏移 | 宽度 | 判读要点 |
| --- | --- | --- | --- |
| signature | 0x00 | 2 字节 | 必须是 `55 AA`，反过来读就是字节序搞错了 |
| pcir_ptr | 0x18 | u16 | 指向 `PCIR`，越界即非标准 dump |
| vendor_id | +4 | u16 | 0x1002=AMD、0x10DE=NVIDIA |
| image_length | +0x10 | u16 | 乘 512 得本段长度，用于跳下一段 |
| indicator | +0x14 | u8 | bit7=最后一段，低 7 位为序号 |

### 2. x86 兼容层

legacy 段是给 BIOS POST 与 DOS 用的 16 位实模式代码，逆向目的是找入口与跳转关系，而不是读完整段：

- ROM 被 POST 映射到 `0xC0000`，调用约定是 far call 到段内偏移，入口常在 0x03 附近且第一条指令是 `jmp`。
- ROM 执行后自行挂接 `int 10h`，服务表由它维护；常见功能号 0x00 设模式、0x0F 取当前模式、0x4F 取 VBE 信息。
- VBT（Video BIOS Table）记录 `VgaInit` 入口偏移、面板时序与时钟值，找到它常能跳过 16 位代码直接读表。
- 现代卡的 legacy 段多为 stub：只写几个 PCI 配置寄存器，然后把控制权交给 `VgaInit`。
- 反汇编起点固定取 0xC0000 起 1–2 KB，识别 `int 10h` / `int 15h` 与 0x3C0–0x3DF 端口访问即可判定是否 stub。
- 若 stub 里出现 0xCF8/0xCFC 读写，说明它在直接改 PCI 配置空间，这个偏移往往就是厂商私有补丁点。
- `int 10h` 返回约定是 AH=功能号，失败时 AH=0x86 或进位标志置位，用这两个特征可反推函数边界。
- 反汇编时按「段:偏移」而非文件偏移思考；ROM 内代码常用 `0xC000` 作为段基址硬编码跳转。

| 观察点 | 位置 | 含义 |
| --- | --- | --- |
| `55 AA` | 0x00 | 选项 ROM 签名 |
| 段内 jmp | 0x03 附近 | POST 初始化入口 |
| int 10h 向量 | 运行时 | 服务表已被 ROM 重定向 |
| VgaInit 偏移 | VBT 内 | 真正的初始化入口 |

### 3. AtomBIOS（AMD）

AMD 把寄存器初始化数据化，核心是 ROM 头 + master list + 一批自描述表：

- `ATOM_ROM_HEADER` 起始即 `ATOM_COMMON_TABLE_HEADER`：`usStructureSize`(u16)、`ucTableFormatRevision`、`ucTableContentRevision`。
- 紧随其后 4 字节是 `uaFirmWareSignature`，内容为 `ATOM`，可在任意 dump 中用来定位头部起点。
- 之后依次是 `usBiosRuntimeSegmentAddress`（legacy 运行时段地址）、`usProtectedModeInfoOffset`（保护模式入口信息）、`usConfigFilenameOffset`、`usCrtcInitParamOffset`。
- `ATOM_MASTER_LIST` 是偏移表：`usNumOfEntries` + `usTableSize`，随后每项 4 字节，即 `usStructureSize` 与 `usTableOffset`。
- `usTableOffset` 一般相对镜像基址；若解出的表头明显不合理，改按 master list 起点试算，两种约定在不同版本中都出现过。
- 每张子表同样以 `ATOM_COMMON_TABLE_HEADER` 起头，`usStructureSize` 既是自身长度，也是跳到下一张表的步长。
- `PowerPlayInfo` 是时钟/电压策略总表：状态数、每档引擎时钟与显存时钟、电压索引都在这条链上。
- PowerPlay 子表之间靠对象 ID 互指（时钟信息、电压信息、风扇信息），先从总表取 ID 再去 master list 查位置。
- 风扇曲线以「温度点 + PWM 值」成对出现，改曲线是最常见的软改目标，且不碰代码段。
- `VRAM_INFO` 给出显存类型、总线宽度与时序参数组，是显存超频改表的落点。
- `ucTableFormatRevision`/`ucTableContentRevision` 决定字段布局，跨版本必须按 revision 分支解析，不要硬套同一组偏移。
- 解析前先打印每张表的前 12 字节人工确认 revision，再写字段级解析器，比一次写全更省时间。

### 4. NVGI（NVIDIA）

NVIDIA 的固件同样数据化，但组织方式是 BIT 段加一套自解释的 token 流：

- `BIT`（Built-In Test）容器以 `BIT` 签名开头，后接版本与段表；段表给出每段的类型、偏移与长度。
- token 流以首字节为 opcode，条件分支用成对的起止 opcode 表示，寄存器写分为 I/O 与 MMIO 两类。
- 具体 opcode 表随芯片代号与 BIT 版本变化，不要跨代套用；先用同代官方镜像对照才有意义。
- `Pmu` 与 `Falcon` 是卡上的管理协处理器，其微码段单独存放，头部带 `HS` 标识，属于签名覆盖区。
- `devinit` 表是指针链：先读板型相关寄存器，再按条件表选择分支，条件值来自 `strap` 表。
- `strap` 表描述板型、显存配置与时钟档位，决定了同一份固件在不同 SKU 上走哪条分支。
- `POWER_BUDGET` 与 `THERMAL` 表给出功耗预算、温度阈值与降频策略，改这两张表能直接影响性能曲线。
- PCI 配置空间覆盖表成对记录「配置空间偏移 + 值」，在设备树里常以 `nvidia,` 前缀的属性出现。
- `PMC_BOOT_0`（偏移 0x000000）读出芯片代号与版本，是确认代际最快的方式，比看文件名可靠。
- 段表里的类型字段决定解码方式：寄存器脚本、微码、配置各有各的长度语义，类型未知时先按原始字节导出。
- 解析顺序建议：先定位 BIT 段表，再按段类型分派，最后才解码 token，否则容易在填充区迷失。

### 5. 表与命令流解析

表解析的关键是「自描述长度」，命令流解析的关键是「TLV」：

- 所有 `ATOM_*` 表都是定长结构加偏移链，遍历时只用 `usStructureSize` 推进，不要假设表是连续的。
- `ATOM_GPIO_I2C_ASSIGNMENT` 给出 GPIO 与 I2C 引脚分配，读懂它才能把风扇、温度传感器与寄存器对上。
- `DisplayDetection` 表给出连接器与编码器的映射，改分辨率或强制输出时常要动它。
- 命令流是 TLV：opcode + 长度 + 参数，长度含头部自身，按 `ATOM_CMD_*` 解码即可得到寄存器写入序列。
- 解码时先建立「opcode → 处理函数」的表，未知 opcode 只记录不解释，避免整条流被一个字节打断。
- 命令流里的延时与轮询命令决定初始化时序，做仿真时不能省，否则后续读回值全是 0。
- 同一份表在 legacy 段与 EFI 段可能各有一份副本，改表要同步改两处，否则行为取决于启动路径。

```text
while off < table_end:
    op = buf[off]                  # ATOM_CMD_* opcode
    n = buf[off + 1]               # 含头部的总长度
    emit(op, buf[off + 2: off + n])
    off += n                       # 长度非法时立刻报错退出
```

### 6. 签名与刷写

改表只是第一步，能不能被接受取决于签名与校验：

- AMD 侧有 `PSP` 签名段，`$PS1` 是签名目录，目录项给出各段偏移、长度与类型。
- NVIDIA 侧的 Falcon 微码与 `HS` 段带独立签名，覆盖范围由段头描述，改到这些段必然失败。
- `atiflash` 用 `-c` 校验整镜像，`nvflash` 用 `--check`；两者都会检查块校验与结构完整性。
- 块校验的经典约定是「整段字节和模 256 为 0」，`0x55 + 0xAA` 只是其中两项，改任何字节都要重算。
- 0x02 处的块数与各段 `image_length` 必须同步，否则下一段起点错位，工具会报长度不一致。
- UEFI 安全启动要求 EFI 段内是合法 PE 且有可信签名，签名缺失的段在 POST 阶段直接被跳过。
- 部分版本在镜像尾部附加 CRC32 表，改表后要么同步重算，要么整段保持原值以规避差异。
- 判断路线的最快方法是拿原镜像过一遍官方校验工具：能过说明工具链对，再谈改。
- 校验一旦确认，写成脚本对整段做「和归零」，不要逐字段手算，漏一个字节就前功尽弃。
- 刷写前留存原镜像，并额外核对段数与长度：强校验工具可能直接跳过结构检查，把问题留到开机时才暴露。

## 攻击链与解题流程

先按信号选路线，再沿下面五步推进；每步命令用单行反引号给出，可直接粘贴执行。

| 观察 | 走的路线 | 首个产出 |
| --- | --- | --- |
| `55 AA` 加 `PCIR` | 容器解析 | 段表与厂商 ID |
| 出现 `ATOM` | AtomBIOS 表解析 | 时钟/风扇/时序偏移 |
| 出现 `BIT` 与 token 流 | NVGI 解码 | devinit 寄存器序列 |
| 出现 `$PS1` 或 `HS` | 签名评估 | 只读分析的参数 |

### Step 1：确认容器与代际

**目的**：判断镜像是否完整、属于哪家哪一代，决定后面用哪套解析器。
**命令**：`xxd -l 64 rom.bin` 看头，再用 `od -An -tu2 -j 24 -N 2 rom.bin` 读 0x18 处指针。
**失败分支**：指针越界或首字节不是 `55 AA` → 搜 `PCIR` 反推基址，或按 128K/256K 补尾对齐。

### Step 2：切段与定位表区

**目的**：按 `image_length` 切出 legacy 与 EFI 段，拿到厂商表所在区间。
**命令**：自写脚本累加 `image_length` 打印每段起止，再 `grep -abo 'ATOM' rom.bin` 定位表区。
**失败分支**：只有一段且搜不到厂商签名 → 纯 legacy 或裁剪镜像，转 Step 5 的只读分析路线。

### Step 3：解析厂商表

**目的**：定位 PowerPlay/Fan/VRAM 或 devinit/strap，确认哪些字段可改。
**命令**：遍历 `ATOM_MASTER_LIST` 打印每表 `usStructureSize` 与 revision，NVIDIA 侧遍历 BIT 段表。
**失败分支**：revision 与手头结构不匹配 → 按 `usStructureSize` 走通用遍历，先出偏移再对字段。

### Step 4：改字段并重建镜像

**目的**：改时钟、风扇、时序或 PCI 覆盖表，产出候选镜像。
**命令**：结构化 patch 后重算块校验与 `image_length`，用 `cmp -l rom.bin mod.bin` 核对改动面。
**失败分支**：块校验算错（整段和不为 0）→ 先用原镜像验证算法，原镜像必须能过再套用。

### Step 5：校验与刷写验证

**目的**：确认镜像能被原厂工具接受，且行为与预期一致。
**命令**：`atiflash -c mod.bin` 与 `nvflash --check mod.bin` 各跑一遍，再挂到虚拟机里看 POST。
**失败分支**：签名校验失败 → 只改未被签名覆盖的数据段，或放弃刷写转为运行时寄存器写路径。

## 常见变体与绕过

- **仅 EFI 段**：legacy 段被裁掉，只剩 UEFI 入口；判据是 code_type 出现 `0x0EF1` 且能搜到 `EFI BC`。
- **多卡拼接镜像**：一个文件里塞多张卡 ROM；判据是 `55 AA` 在多个偏移重复出现，按出现点各自解析。
- **外层厂商容器**：真正镜像前有长度+CRC 的包装头；判据是 0x00 不是 `55 AA` 但内部能搜到 `PCIR`。
- **驱动内嵌寄存器表**：目标不是固件而是驱动的二进制；判据是存在 IOCTL 分发与 MMIO 写序列，按结构体对齐解析。
- **运行时 dump**：来自 sysfs 的 rom 节点或通用工具导出；判据是尾部全 0xFF 或长度小于官方镜像。
- **压缩表段**：表区被 LZ 类算法压过；判据是段内出现高位熵块与索引表，需先解压再解 TLV。
- **只改风扇曲线**：不触碰签名区，落在纯数据段；判据是目标字段在非签名段内且长度不变。
- **强签名整镜像**：PSP/Falcon 签名覆盖全部可改区；判据是任意字节改动都过不了校验，此时题目只要求读表算参数。

## 工具与脚本模板

- 容器与结构层：
    - `xxd`/`hexdump -C`：看头 64 字节、`0x18` 指针与 `PCIR` 字段，零成本第一步。
    - `binwalk`：扫嵌套 PE 与压缩块，`-e` 提取，适合确认 EFI 段是否被压缩。
    - `uefi-firmware-parser`：拆 EFI 段与 PE 头，核对 `EFI BC` 与节表。
    - 自写 `struct` 脚本：按 `PCIR` + `image_length` 切段，最可控。
    - `objdump -D -b binary -m i8086`：反汇编 legacy 段，定位 `int 10h` 与入口跳转。
    - `strings -t x`：按偏移列出厂商字样与版本文本，快速圈定表区范围。
- 厂商表层：
    - AtomBIOS 遍历脚本：从 master list 起逐表打印 `usStructureSize` 与 revision。
    - BIT 段表解析：按段类型分派，先出 token 流再解码。
    - `atiflash`：`-i` 读信息、`-c` 校验、`-f` 强制刷写（仅在本地实验环境用）。
    - `nvflash`：`--list` 看设备、`--check` 校验镜像结构。
- 动态验证层：
    - QEMU 的 `romfile=` 选项：把候选 ROM 挂给虚拟设备，观察 POST 与初始化日志。
    - `lspci -xxx` 与 `setpci`：对比 PCI 配置空间覆盖表生效前后的寄存器值。

```python
import struct
d = open('rom.bin', 'rb').read()
off = seg = 0
while off + 0x1a <= len(d) and d[off:off + 2] == b'\x55\xaa':
    p = off + struct.unpack_from('<H', d, off + 0x18)[0]
    vendor, dev = struct.unpack_from('<HH', d, p + 4)
    ln = struct.unpack_from('<H', d, p + 0x10)[0] * 512
    ind = d[p + 0x14]
    print(seg, hex(vendor), hex(dev), ln, bin(ind))
    if ind & 0x80:
        break
    off, seg = off + ln, seg + 1
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 只解出第一段，后面全空 | 按文件长度而非 indicator 的 bit7 停 | 用 image_length 累加，遇 bit7 停 |
| master list 解出乱码 | 偏移基准取错（基址与表起点两种约定） | 两种基准都试，用 structure_size 合理性自检 |
| 改表后工具报校验错 | 未重算块校验（整段字节和应为 0） | 先用原镜像反推算法，再套到新镜像 |
| 刷入后不显示 | 表与 revision 不匹配，字段错位 | 一次只改一项且保持长度不变 |
| EFI 段不执行 | PE 头或签名缺失，安全启动拒绝 | 保留原签名区，只改数据表 |
| dump 比官方镜像小 | 尾部填充被裁，长度字段仍指原大小 | 按 512 对齐补齐或改用官方镜像 |

- 验证：原镜像先过一遍官方校验工具，通过才说明工具链与算法正确。
- 验证：改后二进制差异只落在一个连续区间，没有意外改动代码段。
- 验证：各段 `image_length` 之和等于文件长度，且 0x02 块数一致。
- 验证：QEMU 加载候选 ROM 后 POST 不报 ROM 校验错误。
- 验证：解出的风扇曲线在温度升高时 PWM 单调不减，符合原厂逻辑。

## 进阶方向

- PSP 与 Falcon 签名的实际覆盖范围，是否存在可降级到未签名模式的老固件。
- AtomBIOS 命令流到寄存器写的完整映射，尤其是电源状态切换路径。
- 显存时序表中的训练参数与稳定性边界，以及不同颗粒的差异来源。
- BIT token 解释器的完整 opcode 语义与跨代差异，能否写通用反编译器。
- 不刷写、改由驱动 IOCTL 直接写寄存器的可行性与权限要求。
- 选项 ROM 在 UEFI 与 legacy 双路径下的一致性校验，为何同一张表要存两份。
- 多镜像串联时每段是否各自独立签名与校验，只改非末段能否绕过校验。
- 风扇曲线与温度传感器的标定关系，改曲线后如何在不实测的情况下估算噪声。

## 参考来源

- PCI Firmware Specification（选项 ROM、PCIR 与多镜像串联）
- UEFI Specification（EFI 选项 ROM 与安全启动要求）
- AtomBIOS 结构定义头文件（ATOM_ROM_HEADER 与 master list、PowerPlay 表）
- Nouveau 的 BIT 段与 devinit 解析实现
- AMD PowerPlay 表说明与开源刷写工具文档
