---
title: "CTF Reverse - Wii 与 GameCube：PowerPC 主机二进制逆向"
categories: ["reverse"]
topics: ["DOL/ELF 容器", "PowerPC 代码", "资源格式", "模拟器调试"]
signals: ["文件头 00 00 01 00 且 0xE0 处是非零入口点（DOL），或 7F 45 4C 46 的 ELF 头里 e_machine=20 即 Machine: PowerPC", "二进制里残留 __start、OSInit、__OSThreadInit、DVDRead 等 SDK 符号名", "数据区出现 RARC、55 AA 38 2D（U8）或 BRRES 魔数", "GCM 镜像 0x18 处是 4 字节 Wii 魔术 5D 1C 9E A3，0x00 起是 6 字节 game code，0x1C 处是 C2 33 9F 3D", "反汇编出现 lis/ori 拼 0x8xxxxxxx 地址、lwz/stw 与 bctrl 间接调用"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Wii 与 GameCube：PowerPC 主机二进制逆向

> **适用版本**：GameCube DOL/GCM 与 Wii DOL/分区镜像；dtk、dolphin-tool、wiimms-iso-tools 当前版本；Ghidra 11.x 的 PowerPC 处理器；devkitPPC 与 libogc 系二进制
> **最后更新**：2026-12-10
> **覆盖**：DOL/GCM 容器识别、PowerPC 代码读法、SDK 运行时与 RARC/U8/BRRES 资源解包，到模拟器动态验证的完整链路
> **参考**：WiiBrew 的 disc 与 DOL 词条、YAGCD（Yet Another GameCube Documentation）、dolphin 与 dtk 源码、PowerPC 32-bit 用户手册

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

**信号一：文件头两秒定容器**。GameCube 的 `main.dol` 前 4 字节是 `00 00 01 00`，这其实是 `textOffset[0] = 0x100` 的裸小端数值，不是"版本号"，紧跟的 0x100 字节里排着 7 个 text 段与 11 个 data 段的偏移/地址/长度三元组。若文件头是 `7F 45 4C 46`，则用 `readelf -h` 看 `Machine` 一行，`PowerPC`（`e_machine=20`）就是同族，`Data: big endian` 说明按大端建工程。两者都不成立时才考虑别的平台。

**信号二：符号残名比指令更早暴露**。`strings -a` 一旦出现 `__start`、`OSInit`、`__OSThreadInit`、`DVDRead`、`__OSReport`、`__check_pad3` 这类名字，基本可以确定是 libogc 生态编译出来的原版或改版程序，函数命名可以直接沿用，省掉一轮重命名。整串符号被 strip 时，退而求其次找 `OSReport` 的格式串（`%s`、`%d`、`\n` 结尾的多行文本），它们通常紧贴在校验逻辑旁边。

**信号三：资源魔数决定要不要先解包**。在数据区（`0x80003100` 之上对应的文件偏移）搜 `RARC`、`55 AA 38 2D`（U8 归档）、`BRRES`，任何一个命中都意味着真正的逻辑可能不在 DOL 里，而在模型/地图/文本资源包中。反过来的判据也成立：DOL 的 `.data` 段小得可疑、且代码里大量 `memcpy` 与长度参数，几乎一定是运行时解包。

**信号四：镜像级判断回到盘片结构**。GCM 镜像 `0x18` 处是 4 字节 Wii 魔术 `5D 1C 9E A3`，`0x1C` 处是 GameCube 魔术 `C2 33 9F 3D`，`0x00` 起 6 字节是 game code（4 字节 ID + 2 字节厂商码）；Wii 盘还会在 `0x40000` 放 4 项分区表，每项 8 字节（分区偏移右移 2 位 + 分区类型）。`0x2440` 处的 apploader 负责加载 DOL，它本身也是 PowerPC 代码，改镜像时经常被顺手 patch。

## 核心知识点

### 1. 容器格式：DOL 的 18 个 section 与 bss

DOL 没有段表，取而代之的是一张固定 0x100 字节的头，表项按 text（7 个）与 data（11 个）分开排列，文件里段的物理顺序可以任意，靠偏移字段定位。加载时 `textAddress[i]` 是目标虚拟地址，`textOffset[i]` 是文件内偏移，`textSize[i]` 是拷贝长度；`bssAddress`/`bssSize` 只清内存不占文件，是"文件比内存小"的原因。

```text
0x00  u32 textOffset[7]     0x1C  u32 dataOffset[11]
0x48  u32 textAddress[7]    0x64  u32 dataAddress[11]
0x90  u32 textSize[7]       0xAC  u32 dataSize[11]
0xD8  u32 bssAddress        0xDC  u32 bssSize
0xE0  u32 entryPoint        0xE4  保留到 0xFF
```

- `main.dol` 的惯例加载基址是 `0x80003100`，入口点通常也等于它；重定位模块（`.rel`、DOL 形式的 overlays）会被搬到 `0x80500000` 以上的地址。
- 段偏移为 0 表示该表项不存在，遍历时必须跳过，否则会把文件头当代码反汇编。
- GCM 盘片头里 `0x420` 是 `main.dol` 偏移、`0x424` 是 FST 偏移、`0x428` 是 FST 大小；Wii 盘先在 `0x40000` 读分区表，再进分区头拿 TMD 与数据区，DOL/FST 偏移记在 TMD 尾部的偏移字段里，具体值用 `wit extract` 的输出对照最稳。
- apploader 在 `0x2440`，是 DOL 之前的第一个 PowerPC 程序，负责读盘与跳转，题目若改过 loader 往往从这里露馅。
- 判据：文件长度与"最后一个段偏移 + 长度"吻合、且头 0x100 字节里没有 ASCII 字符串，就基本可以确认是 DOL 而不是被砍头的 ELF。

### 2. PowerPC 代码要点：命令式拼地址与小端陷阱

PPC 指令定长 4 字节，立即数只有 16 位，所以任何 32 位地址都要两条指令拼出来：`lis` 取高 16 位（低 16 位清零），`ori` 补低 16 位（零扩展），`addi` 则是符号扩展。反汇编里成对出现的 `lis`+`ori` 就是硬编码地址，直接换算就能定位到 `.data` 里的字符串或函数指针表。

```text
lis   r3, 0x8000      # r3 = 0x80000000
ori   r3, r3, 0x3100  # r3 = 0x80003100, ori 零扩展
lwz   r4, 0(r3)       # 大端读 4 字节
mtctr r3
bctrl                 # 间接调用, 返回地址写进 LR
```

- 访存助记符自成一套：`lwz/stw` 是 32 位、`lbz/stb` 是 8 位、`lhz/sth` 是 16 位，`z` 表示不做符号扩展；`lwzu/stwu` 带更新（先算地址再写回基址），常见于压栈与遍历。
- 函数序言固定是 `mflr r0` → `stwu r1,-N(r1)` → `stw r0,4(r1)`，返回是 `lwz r0,4(r1)` → `mtlr r0` → `blr`；`stwu` 的 N 就是栈帧大小。
- 间接调用一律 `mtctr` + `bctrl`（写 LR）或 `bcctr`（不写 LR），虚函数表、回调、`switch` 跳表都长这样，交叉引用断在这里时要手动追 CTR 的来源。
- 字节序陷阱：主机是大端，但题目附带的资源文件、存档、配置常常是小端（在 PC 上生成），于是 `lwz` 读出来的数值是反的。看到"长度字段大得离谱"或"校验和永远对不上"，先怀疑是不是少做了一次 `bswap`；PPC 专门提供了 `lwbrx/stwbrx` 做字节反转加载。
- 比较与分支：`cmpwi` 有符号、`cmplwi` 无符号，`beq/bne/blt` 默认读 `cr0`；`andi.`、`add.` 末尾的点表示顺手刷新 `cr0`，别当成独立运算。
- 判据：连续出现 `lis/ori` 且高半字是 `0x80xx`，说明在引用固定地址；若高半字是 `0x0000` 则多半是立即数常量，不要误当指针。

### 3. SDK 与运行时：从 __start 到 OSReport

`entryPoint` 指向的 `__start` 是运行时入口，它按固定顺序调用 `__init_registers`、`__init_hardware`、`__init_data`（把 `.data` 从 ROM 拷到 RAM 并清 bss）、`__init_cpp`，最后进 `main`。这段代码在所有 libogc 程序里长得几乎一样，是识别"原版 SDK 还是被改过"的基准线。

- `OSInit` 负责中断与线程系统，内部调 `__OSThreadInit` 建立线程表与当前上下文；`OSCreateThread`/`OSResumeThread` 的参数字符串常暴露题目逻辑的层次。
- `DVD` 相关（`DVDRead`、`DVDReadAbsAsyncPrio`、`__DVDInterruptHandler`）走 `0xCC006000` 起的 DI 寄存器组，`VI` 在 `0xCC002000`，改分辨率/消隐的 patch 常出现在反调试题里。
- `OSReport` 是 printf 家族的门面，最终经格式化函数写到调试字符设备；Dolphin 把它显示在日志窗口，所以"程序什么都不输出"往往只是输出被换到了别的设备。
- 内存卡接口是 `CARDInit`/`CARDOpen`/`CARDRead`/`CARDWrite`，一个块 0x2000 字节，块头含游戏码与校验和，改档必须重算。
- `__check_pad3`、`PADRead` 这类手柄轮询常被用来做"按键序列即密码"的题面。
- 异常与中断：`__OSExceptionVector` 在低地址固定位置，`OSSetInterruptHandler` 维护一张处理函数表，题目用定时器做自毁逻辑时一定动过这张表。
- 时间接口：`OSGetTime`、`OSGetTick`、`OSTicksToMilliseconds` 是唯一可信的计时来源，任何"必须 N 秒内完成"的题面都要回到这三条调用。
- 堆管理：`OSAlloc`/`OSFree` 家族与 `__OSHeapHandle` 决定资源指针的来源；看到 `lis/ori` 拼出的地址落在堆区间，说明那段数据是运行时生成的。
- 缓存维护：自修改代码必须跟 `DCStoreRange`/`ICInvalidateRange`（或 `__dcbf`/`__icbi` 内联版本）成对出现，缺了就会执行到旧指令，这本身是识别自解压段的强判据。
- 线程结构：`OSThread` 里 state/priority/stack 字段的偏移固定，`OSCreateThread` 的调用点往往是题目逻辑的分层边界。
- 判据：符号名带 `OS`、`DVD`、`VI`、`CARD`、`PAD` 前缀的调用簇，就是 SDK 边界；跨过边界之后的用户代码才是要逆的部分。

### 4. 资源容器：RARC、U8 与 BRRES

任天堂第一方资源格式高度同构：一个魔数 + 一张偏移表 + 一棵"目录/文件"节点树 + 一张字符串表。RARC 是 GameCube 时代最典型的归档，U8 是 Wii 菜单与部分第一方工具链的归档，BRRES 是 Wii 的模型/贴图/动画容器，内部再套 MDL0、TEX0、SRT0 等子块。

```text
0x00  "RARC"    0x04 u32 文件总长   0x08 u32 头长度(恒 0x20)
0x0C  u32 数据偏移(相对头尾)        0x10 u32 数据长度
0x20  u32 节点数  0x24 u32 节点表偏移
0x28  u32 条目总数 0x2C u32 条目表偏移
0x30  u32 字符串表长 0x34 u32 字符串表偏移
节点 0x10: char[4] 标识 + u32 名偏移 + u16 哈希 + u16 条目数 + u32 首条目
条目 0x14: u16 索引 + u16 哈希 + u16 类型 + u16 名偏移 + u32 数据/节点 + u32 长度
类型 0x0200 目录 / 0x1100 文件; 名偏移相对字符串表; 哈希 = 累乘 3 再加字符
```

- U8 的头是 `55 AA 38 2D`（`0x55AA382D`），`0x04` 是根节点偏移（恒 `0x20`）、`0x08` 是头长度、`0x0C` 是数据偏移；节点 12 字节：`u16` 类型（`0x0000` 文件 / `0x0100` 目录）、`u16` 名称偏移（实为 u24）、数据偏移、大小，名称全在字符串表里，目录节点的"大小"字段其实是本目录最后一个条目的编号。
- BRRES 头是 `BRRES` 加版本与文件大小，后面是若干"组"，每组 0x10 字节头（`MDL0`、`TEX0`、`SRT0`、`PAT0`、`CLR0`、`ANM0`），组内再按偏移表索引；BMD/BDL 是模型本体，顶点数据按 GX 的顶点描述符（位置/法线/UV/颜色各占几个字节）打包，解包要按描述符算步长。
- 解包工具思路：读魔数 → 读头长度与偏移表 → 递归遍历节点树 → 用"父目录 + 名称"拼输出路径；不要假设节点是连续的。
- 判据：字符串表里出现 `.bmd`、`.brres`、`.bti`、`.szs` 之类后缀，或节点名是 `arc`、`res`、`data` 这类短词，就是归档无疑。

### 5. 模拟与调试：Dolphin、wiimms 与 Ghidra

静态看 DOL 只能看到一半，GameCube/Wii 的很多逻辑依赖内存里的解包结果与硬件寄存器，动态验证是标配。Ghidra 建工程时选 `PowerPC:BE:32:default`（部分版本另有 GameCube 专用变体），基址填 `0x80003100`，语言选错会导致整片代码无法识别。

- Dolphin 启动加 `-d` 进调试器，可以下内存断点、看寄存器、单步 PowerPC；想看 SDK 输出就开日志窗口，`OSReport` 的文字会带时间戳滚出来。
- Dolphin 的日志等级要调到 info 以上，否则 `OSReport` 默认被吞；`-e` 直接指定要跑的文件，省去进菜单。
- `wiimms-iso-tools`（`wit`、`wwt`、`wsz`）负责镜像级操作：`wit extract` 拆盘与解分区、`wit list` 列文件、`wsz` 处理压缩镜像；它们会把加密分区自动解密成可用文件树。
- `doltool` 做 DOL 与 ELF 的互转与段信息打印，`dtk`（dolphin-toolkit）做 `dtk dol split`、`dtk elf split`、`dtk shasum`、`dtk rizin` 这类流水线操作，二者配合能把"裸 DOL"变成可 diff 的段文件。
- `objdump -D -b binary -m powerpc -EB` 可以直接反汇编裸段，`binwalk` 用来找内嵌的压缩流；rizin 里先 `e asm.arch=ppc` 再 `e cfg.bigendian=true`，否则助记符会错位。
- 裸段导入 Ghidra 要用 Raw Binary 选择器加载，再手动按段表建 memory block；直接拖整个 DOL 会得到一块连续内存，段间空洞全变成零字节。
- JIT 与解释器行为不同：JIT 下自修改代码可能已经在缓存里，断点打不中；换解释器或对目标地址下"内存写断点"更稳。
- 改完的镜像要用 `wit copy` 重新打包回 ISO 才能被 Dolphin 识别，直接覆盖文件常因 FST 偏移不对而黑屏。
- `dolphin-tool`（或 `doltool -i`）能列出每个段的偏移/地址/大小，与自写解析器交叉验证，能避免"自己算错了还以为题目改了头"。
- 判据：调试器里 `0x80003100` 处是 `b __start` 之类的跳转、且栈上出现 `__start` 帧，说明基址与入口点都对上了。

### 6. 常见题型：从容器到校验的常见套路

主机题的核心不是"跑起来"，而是"在不跑起来的前提下把校验逻辑讲清楚"，因为镜像动辄几百 MB，全量模拟既慢又容易卡在图形初始化。

- **压缩/加密资源**：DOL 只做壳，真逻辑在 RARC/U8 里且被 LZ77 或自研 XOR 处理；先找解压函数的长度参数，再 dump 解压后的内存。
- **内存卡存档校验**：给一个 0x2000 整块的存档，要求改出合法成绩；重点是块头校验和与游戏码字段。
- **代码里拼 flag**：flag 不落地成字符串，而是 `li` + `stb` 逐字节写栈；静态搜不到，必须跟写内存的循环。
- **OSReport 打印被重定向**：输出函数被替换，Dolphin 日志里什么都没有，但格式串还在 `.rodata`。
- **自解压段**：`__start` 之后先跑一段解包器，把真代码写到 `0x80004000` 以上再跳过去，静态只看到 loader。
- **入口点/段表被篡改**：`entryPoint` 指向一段壳，真正的 `main` 在别处；按 `bl` 链和 `lis/ori` 交叉引用找到原始入口。
- **手写汇编校验**：作者绕过编译器，用 `rlwinm` 做位域抽取、`mtctr` 做循环计数，反汇编里看不出函数边界；按"读写同一块栈区的指令簇"圈定范围最有效。
- **多 overlay 拼装**：主 DOL 只负责调度，真正的校验分散在若干重定位模块里，按加载顺序与跳转表还原调用次序。

## 攻击链与解题流程

### Step 1：识别容器与架构

**目的**：在动手反汇编前确定"这是 DOL、ELF 还是整盘镜像"，以及大端 PPC 的基址。

**命令**：`file` 看描述；`xxd -l 0x100` 看头；ELF 用 `readelf -h`；镜像用 `binwalk` 与 `wit list` 交叉确认。

**失败分支**：`file` 报 `data` 说明头被改过，改用"前 4 字节是否为 `00 00 01 00` + 0xE0 处入口点是否落在 `0x80xxxxxx`"来判定；都不符合再考虑 RARC/U8 直接当归档解。

### Step 2：拆分 DOL 段并映射地址

**目的**：把文件偏移统一换算成 `0x80003100` 起的虚拟地址，后续所有交叉引用才有意义。

**命令**：`dtk dol split main.dol` 得到段文件，或写 12 行 Python 读 18 组偏移/地址/长度；Ghidra 里按段建 block。

**失败分支**：段偏移为 0 或长度越界时，说明头被 patch 过，按"文件长度 - 头长度"反推最后一段，并把越界项当 bss 处理。

### Step 3：在代码里定位校验入口

**目的**：从 `__start` 或 `main` 顺着调用链找到读输入、比对、给结论的那一段。

**命令**：Ghidra 里对 `OSReport`/`strcmp`/`memcmp` 下引用，回溯到 `main`；符号被 strip 时按"字符串常量 xref → 函数 → 调用者"两跳定位。

**失败分支**：交叉引用为零通常是基址或端序选错，回到 Step 1 换 `PowerPC:BE:32` 重建工程；确认无误仍为零，则是自解压段，先动态 dump。

### Step 4：解包资源并还原数据

**目的**：拿到被压缩/加密的文本、模型或配置，其中往往直接藏着 flag 片段。

**命令**：按魔数分支调 `RARC`/U8/`BRRES` 解析器，`binwalk -e` 兜底扫内嵌流，解压后先看长度字段是否自洽。

**失败分支**：解压后仍是高熵，说明是自研加密；回代码里找异或密钥或查表，优先看循环里出现的 8 位立即数。

### Step 5：模拟器里动态验证

**目的**：确认静态推断的输入格式与校验路径，并拿到运行时才生成的数据。

**命令**：Dolphin `-d` 下断点于校验函数，改内存试输入；必要时用 `-e` 直接跑改过的 DOL。

**失败分支**：断点打不上多半是地址没加基址或 JIT 重编译导致，改用内存写断点；图形初始化卡死就换解释器模式或 patch 掉 VI 初始化。

## 常见变体与绕过

- **DOL 包成 ELF**：devkitPPC 直接产出 ELF，头是 `7F 45 4C 46` 且 `e_machine=20`，段表与符号表齐全时优先按 ELF 逆，最后再用 `doltool` 转回 DOL 验证。
- **镜像套镜像**：Wii 分区是 AES 加密的高熵数据，直接十六进制看只有噪声；先用 `wit extract` 解密分区，再对里面的 DOL 下手。
- **资源二次压缩**：RARC 内文件是 LZ77/Yaz0 变体或 XOR，魔数被抹掉后 `binwalk` 只剩一片熵高原；判据是"解压长度字段远大于压缩长度"。
- **flag 逐字节构造**：`li r3,0x66` 加 `stb r3,0(r31)` 循环写栈，静态搜字符串必然落空，只能跟循环边界与栈偏移。
- **输出被重定向**：`OSReport` 被换成自写函数，Dolphin 日志空白但格式串还在；直接读 `.rodata` 里的长文本更快。
- **校验和门禁**：存档或镜像改一字节就启动失败，需要重算块头 CRC；先确认是"整块和"还是"逐扇区和"。
- **入口与段表被篡改**：`entryPoint` 指向壳，真 `main` 藏在别处；按 `bl` 链与 `lis/ori` 拼出的地址做交叉引用，通常两跳就回到原始入口。
- **DOL 被切成 overlay**：主程序只保留加载器，逻辑在 `.rel` 或独立 DOL 里按场景换入；静态分析时先恢复加载顺序表，再逐段逆向。

## 工具与脚本模板

    静态：file / xxd / readelf -h / objdump -D -b binary -m powerpc -EB
    段处理：dtk dol split、dtk elf split、doltool、dtk shasum
    镜像：wit list、wit extract、wwt、wsz（wiimms-iso-tools）
    动态：Dolphin -d 调试器、-e 直接启动、日志窗口看 OSReport
    反汇编：Ghidra 处理器 PowerPC:BE:32:default，基址 0x80003100
    扫描：binwalk -e、strings -a -n 6、rizin 的 /R 搜魔数

    # 读 DOL 段表的骨架（文件偏移 -> 虚拟地址）
    import struct, sys
    d = open(sys.argv[1], "rb").read()
    assert d[:4] == b"\x00\x00\x01\x00", "not a DOL"
    off = lambda o: struct.unpack_from(">I", d, o)[0]
    for i in range(7):                       # text
        o, a, s = off(0x00 + i*4), off(0x48 + i*4), off(0x90 + i*4)
        if o and s: print("text", i, hex(o), "->", hex(a), hex(s))
    for i in range(11):                      # data
        o, a, s = off(0x1C + i*4), off(0x64 + i*4), off(0xAC + i*4)
        if o and s: print("data", i, hex(o), "->", hex(a), hex(s))
    print("bss", hex(off(0xD8)), hex(off(0xDC)), "entry", hex(off(0xE0)))

    # 魔数分发：先认容器再解，避免对高熵数据做无谓解析
    def dispatch(blob):
        if blob[:4] == b"RARC": return "rarc"
        if blob[:4] == b"\x55\xAA\x38\x2D": return "u8"
        if blob[:5] == b"BRRES": return "brres"
        if blob[:4] == b"\x00\x00\x01\x00": return "dol"
        if blob[:4] == b"\x7FELF": return "elf"
        return "unknown"

    # RARC 遍历：信息块里的偏移都相对 0x20，节点树与条目表分开走
    import struct
    u32 = lambda b, o: struct.unpack_from(">I", b, o)[0]
    u16 = lambda b, o: struct.unpack_from(">H", b, o)[0]
    def walk(blob, base=0x20):
        assert blob[:4] == b"RARC"
        node_off, entry_off = u32(blob, 0x24), u32(blob, 0x2C)
        str_off = u32(blob, 0x34)
        for i in range(u32(blob, 0x20)):          # 节点 0x10 字节
            p = base + node_off + i * 0x10
            n = base + str_off + u32(blob, p + 4)
            print("NODE", blob[n:blob.index(b"\x00", n)].decode())
        for j in range(u32(blob, 0x28)):          # 条目 0x14 字节
            q = base + entry_off + j * 0x14
            n = base + str_off + u16(blob, q + 6)
            print("0x%04X" % u16(blob, q + 4), blob[n:blob.index(b"\x00", n)].decode())

    # 交付前的顺序：段表 -> 基址 -> 字符串 -> 资源 -> 动态，别跳步
    dtk shasum main.dol && doltool -i main.dol      # 先记录，改完对比
    wit extract game.iso -o out/ && wit list game.iso # 镜像级先解分区
    rizin -a ppc -b 32 -e cfg.bigendian=true main.dol # 快速看交叉引用

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| Ghidra 里全是 `Illegal instruction` | 语言选成小端或 x86 | 改 `PowerPC:BE:32:default`，基址 `0x80003100` 重建 |
| 段地址全是 `0x100` 之类的小数 | 把文件偏移当虚拟地址 | 用 `textOffset`/`textAddress` 成对换算，别混用 |
| 反汇编第一条就是 `00 00 01 00` | 把 DOL 头当代码 | 从 `entryPoint` 或 `textOffset[0]` 处开始反汇编 |
| 字符串搜得到但交叉引用为零 | 字符串被逐字节拼进栈 | 跟 `stb` 循环与栈偏移，别只搜常量 |
| 解包后长度字段荒谬 | 资源是小端写在 PC 上生成的 | 先 `bswap` 再解析，或换 `lwbrx` 思路 |
| 改了字节就启动失败 | 存档/镜像有校验和 | 定位校验函数重算，必要时 patch 掉比较 |

## 进阶方向

- 把 DOL 段表与 GCM 的 FST 串起来，写一个"给虚拟地址就还原文件路径"的映射工具。
- 研究 libogc 的线程与中断模型，理解为什么断点有时打不上、为什么 `OSReport` 会丢日志。
- 复现 GX 的顶点描述符解码，把 BMD/BDL 模型转成通用格式，顺带找模型里藏的字符串。
- 用 Unicorn 或自定义解释器只模拟目标函数，绕开图形与音频初始化，做纯算法级验证。
- 对比不同版本 SDK 的 `__start` 与运行时序列，建立编译器/SDK 指纹库，用于判断题目产线。
- 把 Dolphin 的调试协议接到脚本里做批量实验，按输入长度/字节位自动收敛出合法 flag。

## 参考来源

- WiiBrew 的 Wii disc 与 DOL 词条：盘片头、分区表、DOL 段表字段的权威描述
- YAGCD（Yet Another GameCube Documentation）：GCM 布局、apploader、FST 与 SDK 库函数
- dolphin 模拟器源码：DOL/GCM 加载、`OSReport` 输出路径与调试器实现
- dtk（dolphin-toolkit）与 doltool 源码：段拆分、ELF/DOL 互转的具体行为
- wiimms-iso-tools 文档：`wit`/`wwt`/`wsz` 的镜像操作与分区解密流程
- PowerPC 32-bit 用户手册与 libogc 头文件：指令语义、寄存器与 SDK 接口
