---
title: "CTF Reverse - Windows CE：ROM 镜像、NK 结构与 XIP 模块还原"
categories: ["reverse"]
topics:
  - "Windows CE ROM 的 NK 分区与 TOC 结构"
  - "XIP 模块与 pdata 重定位表"
  - "ARM/X86 目标下的调用约定与 API 集"
  - "注册表 hive 与文件系统还原"
signals:
  - "镜像头出现 4E 4B 00 00（NK）或 Sony/HP 等厂商 ROM 魔数"
  - "偏移 0x40 起是 TOC 记录，第 0 条 type 为 0x01（XIP）"
  - "二进制中出现 coredll.dll、device.exe、filesys.exe 字符串"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Windows CE：ROM 镜像、NK 结构与 XIP 模块还原

> **适用版本**：Windows CE 4.0 / CE 5.0 / Windows Embedded CE 6.0（ARMV4/ARMV4I/ARMV4T、X86），Windows Embedded Compact 7 仅在变体一节讨论
> **最后更新**：2026-12-10
> **覆盖**：ROMHDR 与 TOC 记录、指针的相对偏移语义、XIP 与 pdata 重定位、copy section、ARM/x86 调用约定与 coredll 序号、四个关键进程、注册表 hive、对象存储与 FATFS 挂载、工具链最小路线
> **参考**：Windows CE 平台公开头文件 `romldr.h`、dumprom 工具源码、PE/COFF 规范、ARM AAPCS、注册表 hive 格式说明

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

先做三件事：判容器、判架构、判是否 XIP。三者任一判错，后面的偏移全部作废。

- 容器决定读法：`.nb0` 可以直接按偏移读结构；`NK.bin` 是 `B000FF` 记录流，必须先拼回线性镜像；`.nbh`/`.nb` 是厂商外层，得先拆包再谈 NK。
- 头四个字节是 `4E 4B 00 00`（ASCII 的 `NK\0\0`）说明这是 NK 映像或其分区：按小端 DWORD 读得 `0x00004B4E`，很多文档写成 `0x4E4B`，两种写法指的是同一串字节，搜的时候别只搜一种。
- 偏移 0x40 起出现等宽记录（28 或 32 字节）、首条属性为 `0x01`、文件名为空 → 这就是 TOC 起点，第一条通常是 ROMHDR/内核自身，属 XIP。
- 出现 `coredll.dll`、`device.exe`、`filesys.exe`、`gwes.exe`、`default.hv` 之一，基本可判定 CE 5/6 的用户态 ROM；CE 6 还会多出 `kernel.dll` 与 `kernelk.dll`。
- 整块熵接近 8、几乎无可读串 → 加密或强压缩，先找 bootloader 的解密/解压例程，别急着解析 TOC。

看到信号后的下一步：

- 看到 `4E 4B 00 00` 说明可能是 NK 分段，下一步读紧随其后的 `ptoc` 并换算成文件偏移（纯 `.nb0` 里二者相等）。
- 看到 0x40 处连续记录且第一条 `dwFileAttributes == 0x00000001`，说明 TOC 已被定位，下一步用 `nummods + numfiles` 限定扫描范围，别无限扫。
- 看到 `ulE32Offset` 落在 `physfirst..physlast` 区间内，说明该记录是 XIP 模块，下一步去该偏移读 e32 头的 `e32_vbase` 与 `e32_objcnt`。
- 看到 `ulDataOffset != ulLoadOffset`，说明该模块/文件需要搬运，下一步找 ROMHDR 的 `ulCopyOffset`，看 copy section 里有没有对应条目。
- 看到 `MZ`/`PE\0\0` 但节表明显错位，说明你拿到的是「半重组」的模块，下一步按 e32 的段表重建节头，而不是直接丢进 IDA。
- 看到 `regf`，说明这是可直接用 hive 解析器打开的注册表，下一步读 0x24 处的 root cell 偏移。

厂商外层头没有统一标准：Samsung 机型常见 `ECEC` 引导签名，部分 Sony/HP 设备在 0x00–0x40 放 ASCII 厂商标识或版本串。判断依据是「这四个字节是否可打印」，不要背魔数表。

## 核心知识点

### 1. 三层结构：容器层、ROMHDR 层、TOC 层

Windows CE 的可执行 ROM 不是 PE 文件，而是一块「按物理地址排好序的映像 + 一张目录」。读它之前先分清三层：

- 容器层：`.nb0` 是 Flash 的线性 dump，偏移即物理地址；`NK.bin` 是 `B000FF` 记录流（每条记录带 4 字节地址、4 字节长度、可选校验），要先按记录拼回线性镜像；`.nbh`/`.nb` 是厂商再包一层。
- ROMHDR 层：镜像起始的定长头，描述 RAM 布局与目录位置。
- TOC 层：一张变长记录表，描述映像里每一个模块（XIP 模块）和文件（未压缩资源）。

ROMHDR 的关键字段（以 ARM 的 CE 5/6 XIP 镜像为例）：

| 字段 | 语义 | 常见取值 |
| --- | --- | --- |
| magic | 映像签名，字节序列 `4E 4B 00 00` | 写作 `0x4E4B` 或 `0x4B4E` |
| `ptoc` | TOC 相对映像起点的偏移 | 常见 `0x40` 或紧随 ROMHDR 之后 |
| `physfirst`/`physlast` | 映像覆盖的物理地址区间 | 与 XIP 基址一致 |
| `ulRAMStart` | 可写 RAM 起始 | 内核启动后由 OEM 决定 |
| `ulRAMFree` | 首个空闲 RAM 地址 | 决定后续模块加载到哪里 |
| `ulProfileLen`/`ulProfileOffset` | 性能采样缓冲区的长度与偏移 | 无采样时常为 0 |
| `nummods`/`numfiles` | TOC 中模块数 / 文件数 | 二者之和 ≤ TOC 记录数 |

读 ROMHDR 时不要假设字段连续固定：CE 4→5→6 之间尾部字段有增删（`usCPUType`、`usMiscFlags`、`pExtensions`、`ulTrackingStart`、`ulTrackingLen` 只出现在较新版本），所以一律「按字段名取值，按 `ptoc` 跳转」，绝不按硬编码偏移直读第 20 个 DWORD。

### 2. TOC 记录与指针的相对偏移语义

TOC 是「记录数组 + 字符串池」的混合体：定长头部里放的是**相对映像起点的 32 位偏移**，不是绝对地址，也不是文件偏移。

- 每条记录以 `dwFileAttributes` 开头，紧跟 8 字节 `ftTime`（FILETIME，1601 起点的 100ns 计数），然后是 `lpszFileName`。
- `lpszFileName` 为 0 表示「无名记录」，通常就是 ROMHDR 自己或纯 XIP 的内核模块；非 0 时它是一个指向字符串池的偏移。
- `ulE32Offset` 指向模块的 e32 头（ROM 里的 PE 头变体）；`ulO32Offset` 指向 o32（可选数据/重定位辅助头），文件类记录这两项为 0。
- `ulDataOffset` 是该记录数据在 ROM 中的起点；`ulLoadOffset` 是加载器把这段数据搬到的目标位置（RAM 地址或 XIP 区地址）。
- 属性位低几位编码 XIP/压缩/文件/目录，各家 BSP 有差异；实践里用「`ulE32Offset != 0` 且落在 `physfirst..physlast` 内」判 XIP，比只信属性位稳。

三条最容易踩的语义：

1. TOC 内部的指针全是**相对映像基址**，把文件整体读进 `buf` 后直接用 `buf + offset`；若你已经按记录解包成多段，注意换算基准。
2. `pO32`/`pO64` 这类「指向指针的指针」在多级间接中表示「此处存的是另一个相对偏移」，解引用一次得到的仍是偏移，不是宿主地址。
3. 记录表长度不是无限扫描：按 `nummods + numfiles` 停，或遇到连续全 0 记录停，否则会把后面的 `.data` 当记录读出一堆垃圾。

记录里四类偏移的指向关系（以 32 位 ARM 镜像为例）：

| 字段 | 指向的对象 | 解引用后得到 |
| --- | --- | --- |
| `lpszFileName` | 字符串池中的名字 | 模块名或文件名，遇 `\0` 结束 |
| `ulE32Offset` | e32 头（`e32_objcnt`、`e32_vbase`、`e32_entryrva`） | 段表，决定模块怎么铺开 |
| `ulO32Offset` | o32 头（导入、导出、`pdata` 指针） | 更细的资源位置 |
| `ulDataOffset` | 原始数据（压缩或未压缩） | 文件内容或待解压的模块体 |

注意 `ulO32Offset` 为 0 不等于「没有导入」：纯 XIP 的内核模块可以既没有 o32 也没有导入表，此时判断依据是它没有 `coredll` 字符串。

### 3. XIP 与重定位：pdata、copy section、两套 offset

XIP（eXecute In Place）的含义是：模块的代码段在 ROM 里就地执行，不复制到 RAM。代价是它必须按 XIP 基址预链接，运行期不能再搬。

- 加载器启动时依次处理：把 ROM 线性映射 → 校验 ROMHDR → 按 `ulCopyOffset`/`ulCopyEntries` 做 copy section → 修正 XIP 模块内的绝对地址 → 挂载 filesys。
- copy section 是一张 `COPYentry` 数组，每条三个 DWORD：`ulSource`（ROM 偏移）、`ulDest`（RAM 目标地址）、`ulLength`。可写 `.data`、DLL 全局变量、filesys 的只读区都靠它搬到 RAM。
- 这正是 `ulDataOffset` 与 `ulLoadOffset` 必须分开的原因：前者回答「这段字节在 ROM 的哪里」，后者回答「运行期它应该在哪个地址」。两者相等 = 纯 XIP；不等 = 需要搬运或解压。
- `pdata` 是模块里的重定位条目数组（ARM 上常与异常表 `.pdata` 同段，别被同名误导）。每条 8 字节：首 DWORD 高 30 位是待修正位置的 RVA，低 2 位是类型（绝对地址、相对差量、段边界或终止）；次 DWORD 是原值或目标值。
- 修正公式：相对型写 `*(DWORD*)(loadbase + rva) = value - oldbase + newbase`；绝对型直接写 `value`。被修正的位置通常在 `.data` 与导入跳转桩上。
- 若 `pdata` 缺失或长度为 0，说明该模块按位置无关方式编译（ARM 上常见相对寻址），此时不要强行按固定表修正，否则会把正常代码改坏。

判断顺序：先看 e32 头的 `e32_vbase` 与 ROMHDR 的 XIP 基址是否一致；一致 → 纯 XIP，只需修 `pdata`；不一致 → 先在 RAM 里按 `e32_vbase` 铺开再修。

几个只在真机上才暴露的细节：

- 顺序不能反：必须先做 copy section 再做 `pdata` 修正。`.data` 的初值来自 ROM，若先修地址后拷贝，拷贝会用旧值把刚修好的字覆盖掉，表现是「静态修完的模块一跑就崩」。
- 混合型模块确实存在（部分段 XIP、部分段需拷贝），判据是同一条记录里 `ulDataOffset` 与 `ulLoadOffset` 的高位段号不同，别一刀切成纯 XIP。
- 自检信号：修完的地址应当落在 `ulRAMStart..ulRAMEnd` 或 XIP 区间内；若大量落在 0 附近，说明 `newbase` 取成了 0，或 `e32_vbase` 根本不是基址字段。
- 导入跳转桩被修正后常表现为「跳到一段没有指令的地址」，那不是解析错，而是桩后的字面地址指向被搬到 RAM 的 IAT；按 `ulLoadOffset` 去 RAM 区取才对得上。
- 条目类型枚举只是惯例：不同 CE 版本与工具链对低 2 位的解释有出入，逆向时以 dumprom 的实现为准，别照抄教科书的枚举名。

### 4. 代码识别：ARMv4/v5、Thumb 混合与 x86 变体

同一份 CE 源码可以编出完全不同的机器码，判错架构的代价是后面所有分析作废。

- ARM 变体：`ARMV4`/`ARMV4I`（CE 4/5 主流）、`ARMV4T`（Thumb 混合，带 T 变体才允许 Thumb）。函数入口常见 `STMFD SP!, {R4-R11,LR}` 或 `PUSH {R4,LR}`；长立即数用 `LDR R0, [PC, #imm]` 从字面池取。
- Thumb 与 ARM 混在一起时，靠 `BL` 后的模式切换与地址最低位（Thumb 地址 bit0 = 1）判断；反汇编器把 Thumb 当 ARM 解会得到一堆非法条件码，看到 `0x4770`（`BX LR`）密集出现就该切 Thumb。
- x86 变体：`X86`/`X86EM`（模拟器），代码段按 32 位平坦模型，调用约定以 `__stdcall` 为主（Win32 API 出身），内部函数常见 `__cdecl`。区分方法：`__stdcall` 由被调方 `ret 8` 清栈，`__cdecl` 由调用方 `add esp, 8`。
- 调用约定的实际影响：跟到 API 边界时，`__stdcall` 的参数从 `[ebp+8]` 起、返回值在 `eax`；`__cdecl` 的变参函数（如 `wsprintf`）必须由调用方清栈，栈帧里参数个数不定。
- ARM 遵循 AAPCS：`r0–r3` 传前四个参数，多余入栈，`r0` 返值，`r12` 为 scratch，栈 8 字节对齐；WinCE 的 ARM 导出有时额外用 `r12` 传「当前进程槽」，这是 CE 特有的 shadow 约定。
- API 集：用户态几乎全部落到 `coredll.dll`（`CreateFileW`、`RegOpenKeyExW`、`VirtualAlloc` 都在这里）。ROM 模块的导入常按**序号**而非名字，导出表里因此出现 `coredll.dll` + `#123` 形式的条目；遇到只给序号的导入，去同版本 `coredll.dll` 的导出表反查名字。
- 内核态模块（`nk.exe` 内部）不导 `coredll`，走 `NK` 前缀的系统调用表；在 ROM 里看到 `NK` 开头的导出名，说明这是内核或 OEM 层，别按用户态 API 去找。
- 识别技巧：`coredll` 字符串附近通常紧跟 4 字节对齐的函数指针数组，那就是 IAT；ARM 上 IAT 条目是 `LDR PC, [PC, #-4]` 跳转桩 + 紧随的字面地址。
- 函数边界比指令模式更难判：ARM 上用「`B`/`BL` 的目标 + 字面池边界 + `pdata` 条目」三者互相印证，`pdata` 的条目边界几乎就是函数边界，先用它切函数再反编译。
- 编码分层：TOC 里的模块名是 ASCII，而导入表里的 DLL 名是 UTF-16LE，`strings` 要同时跑 `-el` 与默认模式，只跑一种会漏掉一半线索。
- x86 的 CE 模块通常有 `.text`/`.rdata`/`.data`/`.reloc` 四段；`.reloc` 被剥掉说明已按 XIP 预链接、基址不可改，硬改基址必然错位。

### 5. 关键进程与注册表 hive

CE 的「进程」概念比桌面窄，但 ROM 里四个可执行文件几乎必现：

- `nk.exe`：内核本身，含调度、内存管理、系统调用分发与 `pdata` 修正逻辑；ARM 上它常是 XIP 且导入表极小。
- `filesys.exe`：对象存储（object store）的实现者，负责注册表持久化、文件 API 与数据库；ROM 里的 `default.hv`/`user.hv` 由它挂载。
- `device.exe`：设备管理器，加载驱动并初始化；驱动是普通 DLL，由它转发调用，所以同一段驱动代码可能跑在 `device.exe` 的上下文里。
- `gwes.exe`：图形、窗口与事件子系统；CTF 里少见但字符串特征明显（`GWE_`、`GWES_` 前缀）。

注册表在 ROM 里是两个（有时三个）hive 文件，格式与 NT 的 `regf` 同源：

- `default.hv` → `HKLM`，`user.hv` → `HKCU`，CE 5 起另有 `boot.hv` 承载 `HKLM\Init`（启动顺序、依赖、`Launch` 命令行）。
- 结构：0x1000 字节 `regf` 头 → 若干 0x1000 对齐的 `hbin` 块 → 块内 `nk`（键）/`vk`（值）/`sk`（安全）/`lf`/`li`（子键索引）单元；空闲单元签名 `free`，删除痕迹常留在这里。
- 值类型：`REG_SZ`(1)、`REG_BINARY`(3)、`REG_DWORD`(4)、`REG_MULTI_SZ`(7)。CE 的字符串默认 UTF-16LE，`RegQueryValueEx` 拿到的字节数含结尾的 `\0\0`。
- 取证价值：`HKLM\Init` 的 `Launch`/`Depend` 决定开机跑什么；`HKLM\Drivers\BuiltIn` 决定加载哪些驱动；`Comm`、`ControlPanel` 下常埋厂商定制参数与默认口令。
- 手工解析顺序：搜 `regf` → 读头里 0x24 处的 root cell 偏移 → 到 `hbin` 里定位 `nk` → 递归 `lf`/`li` 子键表 → 用 `vk` 的 data offset 取值。全程所有「偏移」都以 hive 文件起点为基，不是绝对指针。
- 还有第三条持久化路径：`filesys.exe` 的数据库卷（CEDB）同样能存键值，CTF 里偶见把配置或校验种子塞进 CEDB 而不是 hive，hive 里找不到线索时去卷里刨。
- 版本差异：CE 4 可能根本没有 `user.hv`（用户配置在 RAM 里重建），CE 6 则几乎必带 `boot.hv`；判据是全局搜 `regf` 数个数，别假设一定是两个。

### 6. 文件系统与「从 ROM 到 PE」的最小路线

`.nb0` 只是搬运格式，真正决定内容的是 filesys 的文件表与模块表。

- 对象存储（object store）：注册表 + 文件 + 数据库共用一个卷，CE 5 的卷头带 `CE5` 标识与 `FATFS` 挂载信息；纯 ROM 设备上它可以是只读的，写操作落到 RAM 的影子区（`ulRAMStart` 之后）。
- `FATFS` 挂载：`filesys.exe` 把 ROM 中的文件区当作只读 FAT 挂到根下（`\Windows`、`\Program Files`），因此从 ROM 里抽出的「文件」其实是 TOC 记录，不是 FAT 目录项。
- `.nb0` 与 XIP 的关系：XIP 区 = `physfirst..physlast`，里面既有模块（代码）也有未压缩文件；`.nb0` 就是这段区间的裸 dump，所以「`.nb0` = XIP 区」在多数机器上成立，但头部可能被 OEM 加了 0x00–0x40 的引导壳。
- 提取顺序：容器解包 → 找 ROMHDR → 走 TOC → 按 `dwFileAttributes` 分流（模块走 e32→PE 重组，文件按 `ulDataOffset` 与长度直切）→ 校验产物是不是 PE（`MZ` + `PE\0\0`）或 hive（`regf`）。

工具链最小路线：

1. `viewbin` 看记录表与 ROMHDR 摘要，确认是不是压缩容器。
2. `osnbtool -d` 或 `imgfsfromnb` 把厂商外层拆成 `.nb0`。
3. `dumprom -5 -d out` 按 TOC 把模块与文件全倒出来（`-5` 指定 CE 5 语义，CE 6 用 `-6`）。
4. IDA 按 `ARM little-endian` 或 `x86` 载入单个模块，手动建段；Ghidra 用 `Windows CE` 相关符号库辅助。
5. 定位校验逻辑：先搜 `coredll` 导入（`CreateFileW`/`ReadFile`/`RegOpenKeyExW`），从导入交叉引用倒推「读什么、比什么」，再回到字符串与常量比较点。

两个容易忽略的落地细节：

- 记录本身不带独立长度字段，文件类记录的长度要靠「下一条记录的 `ulDataOffset` 减去本条」反推；最后一条则用 `physlast` 兜底。切多或切少几乎都源于这里。
- 在 dump 里搜 `CE5` 与 `FATFS` 可确认对象存储的卷信息；两者都搜不到，说明该设备是「纯 ROM 文件系统 + RAM 影子」的配置，文件只存在于 TOC 记录里，别再去等一个 FAT 目录项。

## 攻击链与解题流程

### Step 1：判容器并还原线性镜像

**目的**：把各种外层包装统一成「偏移即地址」的线性 buffer，后续所有结构解析都建立在它上面。
**命令**：`viewbin firmware.bin` 看记录表；确认是 `B000FF` 后按记录头的 `addr`/`len` 自行拼接，或 `osnbtool -d firmware.bin 1 img.nb0`。
**失败分支**：若 `viewbin` 报错或记录长度越界，说明外层还有厂商头，先在 0x00–0x200 内找 ASCII 厂商标识与整块长度字段，手写切分。

### Step 2：定位 ROMHDR 与 TOC

**目的**：拿到 `ptoc`、`physfirst`、`nummods`/`numfiles`，建立「记录 → 文件偏移」映射。
**命令**：`python -c "b=open('img.nb0','rb').read();print(b[:4].hex(),b[4:8].hex())"` 确认 magic 与 `ptoc`，再按 `ptoc` 逐条读 32 字节记录。
**失败分支**：若 `ptoc` 指向的区域不像记录表（属性位全 0 或文件名偏移越界），改在前 0x1000 字节内暴力搜 24/28/32 字节步长的候选表，用「至少 3 条记录的文件名都能解出可打印串」筛。

### Step 3：按属性分流并提取

**目的**：模块走「e32 → PE 重组」，文件走「按 offset 与长度直切」，两类产物分开存放。
**命令**：`dumprom -5 -d out img.nb0`；或自写脚本按 `dwFileAttributes` 与 `ulO32Offset` 是否为 0 分流。
**失败分支**：`dumprom` 只吐出文件不吐模块，通常是版本参数错（CE 6 用 `-6`）或镜像尾部被裁掉；用 `nummods` 与实得模块数对比确认。

### Step 4：重建 PE 并载入反汇编器

**目的**：让 IDA/Ghidra 认得出段、导入表与函数边界，而不是一片 `db`。
**命令**：IDA 选 `ARM Little-endian`（或 `x86`）→ 手工建段，`e32_vbase` 作基址，按 `e32_objcnt` 的节表填 `start`/`end`；导入表按 `coredll` 序号补名。
**失败分支**：若反汇编出现大量非法条件码或 `UNDEFINED`，先确认 ARM/Thumb 模式与基址；若导入全是 `#序号`，去同版本 `coredll.dll` 的导出表批量反查。

### Step 5：定位校验逻辑并验证

**目的**：从「读输入」到「比常量」的路径上找到唯一分支，产出可复现的输入或补丁。
**命令**：在导入表里找 `CreateFileW`/`ReadFile`/`RegOpenKeyExW`，对交叉引用做「谁调用它 → 返回值流向哪个比较」的回溯；ARM 上重点看 `CMP`/`BEQ` 与紧跟的字面池常量。
**失败分支**：若校验被拆到 `device.exe` 的驱动里，改从 `HKLM\Drivers\BuiltIn` 找入口；若逻辑在 `filesys.exe`，说明校验对象是对象存储而非文件，需先把 hive 与卷结构还原出来再断点。

## 常见变体与绕过

- **厂商外层头（`.nbh`/`.nb`）**：厂商在裸镜像前再包一层带签名的分区块，`osnbtool -d` 按块头拆；判据是 0x00 处不是 `4E 4B` 而是 ASCII 厂商标识或块头魔数。
- **CE 6 的内核拆分**：CE 6 起内核拆成 `kernel.dll` + `kernelk.dll`，`nk.exe` 只剩壳，TOC 里模块数明显变多；判据是同时出现 `kernel.dll` 与 `coredll` 的大量导入。
- **多分区（XIP + IMGFS）**：部分机型把模块放 XIP、把文件放压缩的 IMGFS 段，两者基址不同；判据是 TOC 后半段记录的 `ulDataOffset` 落在另一段连续区间且该区间熵更高。
- **加密或签名 ROM**：厂商对整块做 AES 或 RSA 签名校验，裸 dump 出来是随机字节；判据是熵接近 8 且完全无 ASCII 串，先找 bootloader 里的解密例程。
- **Thumb-2 / ARMv7 机型**：Windows Embedded Compact 7 起出现 ARMv7 与 Thumb-2，`BL` 编码变化会让老的 ARMv5 反汇编器整体错位；判据是 `F000 F800` 形式的 32 位 Thumb `BL` 对。
- **MIPS/SH4 变体**：老设备（路由器、PDA）可能是 MIPS 或 SH4；判据是字节序与指令模式对不上 ARM/x86，此时先读 ROMHDR 的 `usCPUType` 再选架构。
- **只给 `.bin` 不给 `.nb0`**：`B000FF` 记录流里既有 XIP 段也有 LOAD 段，需按记录头的地址与长度逐段拼；判据是 0x00 处为 `B0 00 FF` 而非 `4E 4B`。

## 工具与脚本模板

- **提取与解包**
    - **viewbin**：列出 `.bin`/`.nb0` 的记录表、ROMHDR 摘要与 TOC 概览，最先跑它确认容器类型与基址。
    - **dumprom**：按 TOC 批量导出模块与文件，`-5`/`-6` 指定 CE 版本语义，`-d out` 指定输出目录，`-o` 可只导模块。
    - **osnbtool**：拆厂商 `.nbh`/`.nb` 外层，`-d` 导出分区、`-c` 重组；配套 `imgfsfromnb` 处理 IMGFS 段。
    - **imgfsfromnb** / **imgfstodump**：把 IMGFS 段转成可浏览的 dump 目录，处理「模块在 XIP、文件在 IMGFS」的机型。
    - **binwalk -e**：对付没有文档的厂商固件，先按签名切块，再回头看哪一段具备 NK 头。
- **浏览与反汇编**
    - **Romain**：图形化浏览 NK 分区、按 TOC 树展开，适合快速确认某个偏移「到底是什么东西」。
    - **IDA Pro**：`ARM Little-endian` / `ARMel` 处理器、`e32_vbase` 作加载基址、手动建段；配合 `coredll` 的 FLIRT 或序号表补函数名。
    - **Ghidra**：`ARM:LE:32:v5` 语言加 `Windows CE` 相关符号库；多模块镜像用「导入 e32 → 手工 Section」的方式建工程。
    - **arm-none-eabi-objdump**：`-D -b binary -m armv5te --adjust-vma=<base>`，无 IDA 时的快速反汇编与基址对齐。
- **注册表与字符串**
    - **hivex** / **regipy**：直接打开 `default.hv`/`user.hv`，`hivexsh` 可交互浏览键树，适合验证 `boot.hv` 的启动项。
    - **strings -el**：CE 字符串以 UTF-16LE 为主，`-el` 比默认 `-e l` 更能捞出注册表路径与 API 名。

```python
import struct
buf = open("xip.nb0", "rb").read()
magic, ptoc = struct.unpack_from("<II", buf, 0)      # 4E 4B 00 00 -> 0x4B4E
off = ptoc
for i in range(64):
    attr = struct.unpack_from("<I", buf, off)[0]
    if attr == 0:
        break
    n, e32, o32, data, load = struct.unpack_from("<IIIII", buf, off + 12)
    name = buf[n:buf.index(b"\0", n)].decode("latin1") if n else "(romhdr)"
    print(i, hex(attr), name, hex(e32), hex(o32), hex(data), hex(load))
    off += 32
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 搜 `4E4B` 搜不到或到处误命中 | 文件里是字节序列 `4E 4B 00 00`，按小端 DWORD 读是 `0x00004B4E` | 按字节序列搜，或同时匹配两种 DWORD 写法 |
| ROMHDR 字段全部错位，数值毫无意义 | 套用了别的 CE 版本的 ROMHDR 布局 | 只用 `ptoc` 定位目录，字段按版本表逐项核对 |
| 切出的「模块」不是 PE | 直接把 `ulDataOffset` 处当成 PE 文件头 | XIP 模块只有 e32 头，需按段表补 `MZ`/`PE` 与节对齐后重组 |
| 反汇编全是垃圾指令与非法条件码 | ARM/Thumb 模式或字节序判错（ARMeb 当成 ARMel） | 看 `0x4770`/`BX LR` 密度与地址 bit0，先试 ARMel 再试 Thumb |
| hive 打不开或键树断裂 | 拿到的是 `boot.hv`，或旧版 CE 私有格式无 `regf` 头 | 先搜 `regf`；缺失则查 CE 3.0 私有布局，或从内存镜像里找已挂载的 hive |
| `dumprom` 报 TOC 越界 | 容器仍是 `B000FF` 压缩流未解包，或 OEM 头导致基址偏移 | 先 `viewbin` 确认容器，再对 `physfirst` 做基址修正 |

- 验证：用 `dumprom` 导出的模块数量与 ROMHDR 的 `nummods` 对比，差 1–2 个属正常（无名记录），差很多说明分流条件写错。
- 验证：任意切出的模块用 `file` 或十六进制看前两字节，XIP 模块应是 `MZ` 或至少 e32 头的 `objcnt` 合理（小于 64）。
- 验证：把 `pdata` 修正前后的模块各反汇编一次，函数入口应仍落在 `STMFD`/`PUSH` 上；若偏移整体漂移，说明 `oldbase`/`newbase` 取错。
- 验证：hive 解析后用 `regipy` 与 `hivexsh` 互相对照键数，两个工具结果一致才可信。
- 验证：`boot.hv` 里 `HKLM\Init` 的 `Launch` 值应与 ROM 中实际存在的 exe 名对得上，对不上说明 hive 与镜像不是同一版本。

## 进阶方向

- `pdata` 与 `.pdata` 异常表的区分：同一段名在 CE 里承担重定位与栈展开两种角色，值得用真实镜像对比两者的条目步长与终止标记。
- CE 6 的 `kernel.dll` 拆分对导入解析的影响：`coredll` 的数百个序号如何映射到 CE 6 的新导出，能否建一张跨版本序号→名字对照表。
- object store 的写时复制：`ulRAMStart` 之后影子区的分配算法，能否从 dump 里还原「哪些文件被改过」。
- `boot.hv` 的启动依赖图：把 `Depend` 与 `Launch` 解析成 DAG，用于判定某驱动的初始化顺序与可攻击窗口。
- ARM 上的 `r12` shadow 约定与 SEH 链：CE 的结构化异常在 ARM 上如何用 `pdata` 二分查找，异常处理劫持的入口在哪。
- 厂商 IMGFS 压缩算法（XPRess 一类）：从 ROM 里恢复被压缩模块，需要先定位解压例程再照着实现。
- `.nb0` 与 NAND 坏块管理：真实 Flash dump 里的 spare area 与 ECC 会打乱线性假设，如何重排后再解析。

## 参考来源

- Microsoft Windows CE 5.0 / Windows Embedded CE 6.0 公开头文件 `romldr.h`：ROMHDR、TOCentry、COPYentry 的定义
- `dumprom` 工具源码：CE ROM 的 TOC 遍历与模块重组实现
- Microsoft PE/COFF 规范：e32 头与节表结构的来源
- ARM Architecture Reference Manual（ARMv5/ARMv7）：AAPCS 调用约定与 `.pdata` 异常表布局
- Windows NT/CE 注册表 hive 格式说明：`regf` 头与 `hbin`/`nk`/`vk` 单元结构
- `viewbin`、`osnbtool` 的用法文档与 Windows Mobile ROM 解包实践
