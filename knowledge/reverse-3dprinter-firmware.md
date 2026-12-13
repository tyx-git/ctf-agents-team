---
title: "CTF Reverse - 3D 打印机固件与 G-code 攻击面"
categories: ["reverse"]
topics:
  - "Marlin/Klipper 固件结构"
  - "G-code 方言与命令注入"
  - "SD 卡与串口协议解析"
  - "运动控制参数与安全限制绕过"
signals:
  - "固件里含 Marlin、Klipper、RepRap 或 MarlinSerial 字样"
  - "设备暴露串口、USB CDC 或 5000/7125 端口接受 G-code"
  - "存在 SD 卡上的 .gco/.gcode 文件被直接执行"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 3D 打印机固件与 G-code 攻击面

> **适用版本**：Marlin 1.1.x–2.1.x、Klipper 0.9–0.13、Moonraker 0.7–0.9；AVR ATmega2560、ARM STM32F4/LPC1768
> **最后更新**：2026-12-13
> **覆盖**：Marlin/Klipper 固件结构、G-code 方言与解析器、串口与 Moonraker 协议、SD 卡执行路径、运动与热保护边界、EEPROM 结构逆向
> **参考**：Marlin Firmware 文档、Klipper 文档、Moonraker API 文档、RepRap G-code 词表

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

打印机题的第一判据不是型号，而是"命令通道在哪"：串口 G-code、SD 卡自动执行、还是 Moonraker 的 HTTP。
二进制里出现 `Marlin`/`MarlinSerial`/`klippy` 说明手上是固件本体；出现 `printer.gcode.script`/`server/files/upload` 说明是主机侧入口。
固件版本只说明基线，`M115` 的 `Cap:` 列表才说明哪些能力真的被编译进来（EEPROM、EMERGENCY_PARSER、AUTOREPORT_TEMP）。
不要把"能读串口"当成"能控制运动"：很多题只要求证明注入或读出 EEPROM，真加热反而会让环境不可用。

看到固件里含 `Marlin`、`Klipper`、`RepRap` 或 `MarlinSerial` 字样，说明镜像就是打印机固件，下一步查 `Configuration.h`/`Configuration_adv.h` 的宏与命令分派表。
看到设备暴露串口、USB CDC 或 5000/7125 端口接受 G-code，说明已经越过认证边界，下一步发 `M115` 取能力表并确认 EEPROM/网络命令是否存在。
看到 SD 卡上的 `.gco`/`.gcode` 被直接执行，说明文件系统就是代码路径，下一步查 `M23`/`M24`/`M32` 与启动自动脚本。

| 通道 | 默认端口/设备 | 首条探测 |
| --- | --- | --- |
| 串口 CDC | `/dev/ttyACM0`，115200/250000 | `M115` |
| OctoPrint | TCP 5000 | `/api/version` |
| Moonraker | TCP 7125 | `printer.info` |
| SD 卡 | 根目录 `.gcode` | `M20` 列目录 |

---

## 核心知识点

### 1. 固件与构建：宏决定二进制形态

- **编译期定型**：Marlin 的功能表由宏决定——`MOTHERBOARD` 选 `pins/pins_*.h` 的引脚映射，`EXTRUDERS` 决定温度/步进数组长度，温度夹具是 `HEATER_0_MAXTEMP`/`BED_MAXTEMP`（旧版常写作 `MAX_TEMP`）。
- **保护宏**：`Configuration_adv.h` 的 `WATCH_TEMP_PERIOD`（秒）、`WATCH_TEMP_INCREASE`（摄氏度）不是调参，而是热保护存在的证据；`THERMAL_PROTECTION_HOTENDS`/`THERMAL_PROTECTION_BED` 被注释掉后，二进制里就少一组比较状态机，可作为静态判据。
- **产物格式**：AVR（ATmega2560/RAMPS）出 Intel HEX，`avr-objdump -D -m avr` 可直接反汇编；ARM（STM32F4、LPC1768）出裸 `.bin`，没有容器头，需要自己指定加载基址。
- **ARM 基址**：裸 `.bin` 的加载基址是 `0x08000000`；Ghidra 用 "Raw Binary" 导入时必须改这个值，否则中断向量表被当数据，所有绝对地址整体偏移。
- **基址判据**：`.bin` 前两个字就是证据——首字是初始栈顶（落在 `0x2000xxxx` RAM 区），第二字是 `Reset_Handler`（落在 `0x0800xxxx` Flash 区），对得上才说明基址选对。
- **Klipper 分工**：MCU 只跑 `klipper.bin`（只负责步进时序与 ADC 的协议端），G-code 解析、加热判定、限位逻辑都在主机 Python 的 `klippy/` 里。
- **逆向对象**：因此"逆 Klipper"通常不是逆二进制，而是审 `klippy/extras/*.py` 与 `printer.cfg`；只有判断 MCU 协议或引脚时才需要碰 `klipper.bin`。
- **版本指纹**：`M115` 回 `FIRMWARE_NAME:Marlin 2.1.x`、`PROTOCOL_VERSION:1.0`、`MACHINE_TYPE`、`EXTRUDER_COUNT`、`UUID`，以及一串 `Cap:` 能力位，是最快的指纹来源。
- **AVR 字符串**：这些字符串由 `PSTR()` 放进 `.progmem.data`，读取靠 `lpm`（`Z` 指针），反汇编里看到成对 `ldi r30`/`ldi r31` 紧跟 `lpm` 就是在取它，等价于 `pgm_read_byte`。
- **flag 藏点**：题目常把 flag 写进 `MACHINE_TYPE` 或 `UUID` 这类"只读元数据"字段，一条 `M115` 就能取到，不需要真正跑打印。
- **判读**：ELF 入口在 `0x08000000+`、无动态段、段表只有 `.text/.data/.bss` → 裸机固件；出现 `klippy`/`moonraker`/`printer.cfg` 字样 → 主机侧 Python，优先读源码。
- **反向判读**：主机侧题目只给了 `klipper.bin` 时，重点在 MCU 协议的帧头（`0x1a` 同步字节、消息 ID）与步进配置，而不是 G-code 语义。
- **错板题**：`MOTHERBOARD` 与实际引脚不一致时，加热或 `M42`（直接写引脚）会落到别的针脚，题目可借此构造"看起来正常、实际错板"的行为，静态对引脚表即可发现。
- **构建版本**：PlatformIO 产物常把 `STRING_DISTRIBUTION_DATE` 之类的版本串留在 `.rodata`/`.progmem.data`，可用来对上具体发布版本，从而套用该版本的 `Configuration.h` 默认值。

### 2. G-code 方言：命令面与解析器

- **常用命令面**：`G0/G1` 直线运动，`G28` 归零，`G29` 床面探测，`M104` 设温不等，`M109` 设温并等待，`M500` 存 EEPROM，`M501` 重载，`M502` 出厂默认，`M851` 探针 Z 偏移，`M115` 能力上报。
- **方言差异**：编号大致兼容，扩展参数却不同（`M204` 的 `S`/`T`、`G29` 的探测模式、`M851` 的 `S`），跨固件的脚本不能假设行为一致。
- **解析入口**：`parser.c` 先取 `command_letter`，再把后续数字累加进 `codenum`；参数用 `parser.seen('X')` 的位标志记录"是否出现"，取值用 `parser.value_linear_units()`/`value_int()`。
- **标志语义**：`seen()` 只证明参数出现，不证明值合法；合法性检查散落在各命令实现里，有的用 `constrain()`，有的只在 `if` 里比较。
- **检查顺序**：先 `value_*` 完成解析，再在目标层做范围判断。若中间用 `int16_t` 承接，`G1 X40000` 会先绕成负数，后面的 `if (target > MAX)` 永远不成立。
- **注入边界**：这不需要引号或分号，只需要一个超出类型宽度的十进制数；回显里看到 `X-25536` 这类值，就是整数绕回的直接证据。
- **回显**：未知命令通常回 `echo:Unknown command`（版本不同前缀有差异）；`M111 S6` 打开调试后会把命令字、参数、状态都打给主机，是题内最好的信息泄漏点之一。
- **EEPROM 原语**：`MarlinSettings` 是 EEPROM 的镜像结构，前部附近有 `EEPROM_VERSION`；`M503` 全量回显、`M501` 重载、`M502` 恢复默认，正好对应读/载/重置三条原语。
- **写回**：`M500` 按结构体字段顺序逐字节写，不做范围复核；把 `M92` 步数或 `M203` 速度写成极端值再 `M500`，重启后仍是坏值。
- **Klipper 方言**：`SAVE_CONFIG` 把运行期参数写回 `printer.cfg` 并重启，`RESTART`/`FIRMWARE_RESTART` 复位，`SET_HEATER_TEMPERATURE`、`SET_PRESSURE_ADVANCE` 等 `SET_*` 系列只在 Klipper 存在。
- **分派结构**：ARM 固件里 `G`/`M` 的分派常被编译成两级跳表（先按字母，再按编号），跳表长度就是该固件支持的最大命令号；AVR 上则是 `rjmp` 表加范围比较。
- **利用排序**：拿到命令表后按"能改什么状态"排序——只读（`M115/M503`）→ 改运行参数（`M92/M203/M211`）→ 改持久化（`M500`）→ 换固件（`M997`）。
- **注释边界**：Marlin 不把 `;` 当命令分隔符，`;` 之后整行是注释；把 `M112` 写进注释不会执行，这是判断注入是否真的到达解析器的第一道边界。
- **状态探针**：`M114` 回当前位置、`M119` 回限位状态，不发加热命令就能验证"命令被解析且状态机在跑"，比 `M115` 更能证明执行链通。

### 3. 注入与滥用：文件、固件与回显

- **文件名即参数**：`M32`（选 SD 文件并立即开始）、`M23`（选文件）+`M24`（开始/继续）把文件名变成攻击面，名字来自 `parser.string_arg`，受 `MAX_CMD_SIZE`（默认 96 字节）限制。
- **截断**：超长文件名被截断而不是报错，截断点可能把 `../` 截成合法路径、或把 `.gcode` 后缀截掉，是路径穿越与后缀绕过的常见入口。
- **写文件**：`M28`（开始写 SD 文件）/`M29`/`M30`（删除）常被忽略，`M28`+逐行数据+`M29` 等于给固件一个任意写文件原语。
- **换固件**：`M997` 在支持的板子上进入 bootloader，把"打印机"降级成"可烧写目标"；能否刷入取决于板子的 DFU/ISP 是否锁死。
- **改网络**：`M552`/`M553`/`M554` 配 IP/掩码/网关；改成不可达网段是零成本拒绝服务，改到攻击者网段则可做中间人（若流量未加密）。
- **回显注入**：`M118` 把任意字符串回显给主机，OctoPrint 终端面板与串口日志会原样显示，可注入 ANSI 转义序列或伪造 `ok`/`Done printing` 之类的协议行。
- **伪造协议行**：主机端脚本若按行匹配 `ok`/`T:` 温度上报，一条 `M118 ok` 就能打乱状态机，却不触发任何固件告警，隐蔽性高于直接执行。
- **持久化链**：`M503` 读出 → 改字段 → `M500` 写回，重启不消失；把 `M92` 改错会让尺寸全错，把 `M203` 改到 0 会让运动"卡死"。
- **Klipper 主机面**：`printer.gcode.script` 可跑任意 G-code/宏，`server.files.upload` 落盘后配合 `SDCARD_PRINT_FILE` 执行，`SAVE_CONFIG` 直接改写 `printer.cfg`。
- **配置即代码**：`SAVE_CONFIG` 把 `[gcode_macro]`、探针偏移等写进配置并重启，是持久化代码执行；比改固件更容易在题里复现。
- **危害分级**：回显/信息（`M115`、`M118`）< 运动参数（`M92/M203/M211`）< 热保护（编译期或 `M305`）< 固件替换（`M997`/DFU）。
- **能力判据**：拿到回显先看 `Cap:` 是否含 `EMERGENCY_PARSER`、`EEPROM`、`AUTOREPORT_TEMP`；有 EEPROM 才谈得上持久化，有 EMERGENCY_PARSER 才能随时急停。
- **执行前提**：`M32` 只要能读到文件就会开始解析，`M24` 在无 SD 时回 `Not SD printing`；这两条回显可用来确认路径是否可达，而不必真的让机器动起来。
- **引脚直写**：`M42 P<pin> S<value>` 需要 `DIRECT_PIN_CONTROL`，在错板或引脚被改的题里是把信号打到任意针脚的最短路径。

### 4. 串口与网络协议

- **行协议**：串口是严格一问一答——主机发一行，固件执行后回 `ok`；忙时先回 `busy: processing`，队列空再补 `ok`。不等 `ok` 连发是脚本 bug 的主要来源。
- **缓冲上限**：`MAX_CMD_SIZE`（默认 96）限制单行长度，`BUFSIZE`（旧版默认 4）限制排队命令数；超出时固件截断或丢命令，表现为"偶发不执行"。
- **接收环**：`MarlinSerial` 的 `RX_BUFFER_SIZE` 是中断写、主循环读的环形缓冲（AVR 常见 128 字节）；溢出时新字节被静默丢弃，不报错。
- **丢命令**：超长行加高速连发可以让某条关键命令（如急停）被吞；调试时先降速、加 `M400`（等待运动完成）再发下一条。
- **急停旁路**：`EMERGENCY_PARSER` 让 `M112`（急停）、`M108`（中断加热/取消）、`M410`（快速停止）在字符到达时立即执行，绕过命令队列；未开该宏时它们只是普通队列命令。
- **急停判据**：`M112` 发出去立刻断加热 → 开了 EMERGENCY_PARSER；要等队列跑完才生效 → 没开。
- **Moonraker**：Klipper 主机侧是 JSON-RPC 2.0，Moonraker 默认监听 7125，HTTP POST `/printer/gcode/script` 与同端口 WebSocket 都能发命令。
- **只读方法**：`printer.info`、`printer.objects.query`、`server.info` 用于指纹；写方法 `printer.gcode.script`、`printer.print.start`、`server.files.upload` 才是攻击面。
- **上传**：`server.files.upload` 是 multipart，字段名 `file`，落盘目录由 `[virtual_sdcard] path` 决定；默认允许 `.gcode`/`.gco`。
- **执行**：上传后发 `SDCARD_PRINT_FILE FILENAME=...`（或 `M23`+`M24`）让 Klipper 读取并执行，这条链不要求打印任务真实存在。
- **鉴权**：Moonraker 的授权由 `[authorization] trusted_clients` 控制，默认未配置时本机/内网直通；CTF 里常见"7125 裸奔"。
- **端口速查**：5000 OctoPrint（`/api/version` 可无鉴权读，上传需 API key），7125 Moonraker，80 Fluidd/Mainsail 前端（部分厂商改用 4408 等高位端口）。
- **判读**：能连上但无回显，先确认波特率（115200/250000）与行尾（`\n` 还是 `\r\n`），再确认主机端是否在用 `M110` 行号协议。
- **等温边界**：`M400` 只等运动完成、不等加热；要等温度到再发下一条必须用 `M109`/`M190`，否则脚本会在加热未完成时继续。

### 5. 运动与安全边界

- **默认值**：`DEFAULT_MAX_FEEDRATE`、`DEFAULT_MAX_ACCELERATION`、`DEFAULT_ACCELERATION` 是编译期默认，运行期由 `M203`（各轴最大速度）、`M201`（最大加速度）、`M204`（打印/空驶加速度）覆盖。
- **持久化**：这些值经 `M500` 落 EEPROM 后持久化；把 `M203` 写成极大值，规划器会算出超过步进电机与驱动器能力的步频，表现为丢步、异响甚至堵转。
- **软限位**：`M211 S0` 关闭软件限位，`M211 S1` 打开；前提是固件编入了 `MAX_SOFTWARE_ENDSTOPS`，该宏被注释掉就根本没有软限位可关。
- **越行程**：关闭软限位后 `G1` 可把喷头/平台推出物理行程，撞限位开关或撞框架；这是"能动但会坏"的典型，也是设备被锁死的常见成因。
- **热端保护**：`THERMAL_PROTECTION_HOTENDS` 开启后，要求 `WATCH_TEMP_PERIOD` 秒内升够 `WATCH_TEMP_INCREASE` 度，否则报 `Heating failed` 并关加热。
- **床温保护**：`THERMAL_PROTECTION_BED` 配 `WATCH_BED_TEMP_PERIOD`/`WATCH_BED_TEMP_INCREASE`，只关热端不关床，仍会在床温异常时停机。
- **伪造读数**：绕保护的正路不是"关掉它"，而是让读数看起来正常——`M305` 可自定义热敏电阻的 `R`/`T` 系数，把整条温度曲线拉偏。
- **持久伪造**：`M305` 配合 `M500` 后安全阈值被架空而固件仍"以为"自己在保护，比直接改固件隐蔽，也更容易复现。
- **温度夹具**：目标温度通常被截断（如 `constrain(target, 0, HEATER_0_MAXTEMP - 15)`），`M109 S999` 不会真的到 999 度；要超上限只能改固件或改传感器模型。
- **冷挤出**：`M302 S1` 允许低温送丝，配合关限位可做"不加热的干测试"，也是判断固件是否限制运动的快速探针。
- **步数参数**：`M92`（步/毫米）与 `M350`（微步）是另一组隐蔽参数，改错不报错，但所有尺寸按比例失真，适合做"数据被篡改"的取证题。
- **判读**：只给"能发 G-code"时，先发 `M211`、`M302`、`M503` 三个查询，回显就能看出软限位、冷挤出、EEPROM 是否编入。
- **安全底线**：改温、关保护、超行程都应先在 `simavr`/`qemu` 或断电空机上验证；题目要求"证明危害"时用回显而不是真加热。

### 6. 逆向要点：从字符串到命令表

- **先定位命令表**：Marlin 的 `process_parsed_command()` 是 `switch (parser.command_letter)` 里再 `switch (parser.codenum)`，大 switch 常被优化成跳表。
- **跳表边界**：跳表项是 `.text` 内的绝对地址（AVR 是 `rjmp` 相对表），表长 = 最大命令号 + 1；按表长反推支持到 `M` 几，比逐条试命令快得多。
- **AVR 字符串**：`PSTR()` 生成到 `.progmem.data`，读取必须 `pgm_read_byte`/`lpm`；IDA 里需手工把 `Z` 指针常量当字符串，Ghidra 可在 `lpm` 处按 `r30:r31` 建引用。
- **ARM 裸镜像**：Ghidra 用 "Raw Binary" 导入并设基址 `0x08000000`，先看向量表第二字是否落在 `0x0800xxxx` 确认，再让自动分析按 Thumb 跑。
- **结构体题**：`MarlinSettings` 是天然的结构体题，`EEPROM_VERSION` 在结构体前部，字段顺序与 `settings.cpp` 的偏移宏一一对应；拿到 EEPROM dump 后按版本号对字段。
- **版本错位**：版本不匹配会整体错位，先用 `M503` 的回显顺序反推布局，再回到 dump 里按字段切，比盲搜特征值可靠。
- **Klipper 不需要反汇编**：`grep -r "register_command" klippy/extras/` 找命令注册，再看 `printer.cfg` 的 `[gcode_macro]` 与 `[gcode_shell_command]`。
- **MCU 帧**：Klipper 的 MCU 协议帧以 `0x1a` 同步字节开头，后跟长度、序列号、消息 ID；要逆 MCU 端就从这个帧头切入。
- **动态更省力**：AVR 用 `simavr` + `avr-gdb` 单步（QEMU 无 AVR 目标）；STM32 可用 `qemu-system-arm` 的近亲板跑初始化，再与真实固件对比。
- **判据**：`strings` 里 `M112`/`M115`/`M500` 密集出现的区域就是命令核心；`MarlinSerial` 附近是串口状态机；`planner`/`stepper` 附近是运动规划。
- **只有 HEX**：`avr-objcopy -I ihex -O binary` 转裸镜像后按 `0x0000` 基址加载，中断向量表在最低地址，字符串在 `.progmem.data` 的高地址区。
- **OTA 包头**：若 `.bin` 前多出几十字节自定义头，先找魔数与长度字段剥离，再按 `0x08000000` 加载，别让头部把向量表顶偏。
- **有符号表时**：先按 `process_parsed_command`、`parser`、`MarlinSerial` 三个符号切块，再向无符号区域扩散，能省掉大半时间。

---

## 攻击链与解题流程

从"确认固件"到"证明可控"的最短路径，五步即可闭环；每步都留下可复现的回显。

### Step 1：判定固件族与加载基址

**目的**：确定手上是 Marlin、Klipper 还是主机侧 Python，并选对反汇编基址，避免整份分析建立在错误偏移上。
**命令**：`strings -n 4 fw.bin | grep -aiE "Marlin|Klipper|RepRap|klippy"`；`xxd -l 16 fw.bin`；`binwalk fw.bin`
**失败分支**：字符串被压缩或加密时，改看熵分布与节表；只有 HEX 时先 `avr-objcopy -I ihex -O binary` 转裸镜像再判族。

### Step 2：静态定位命令表与配置宏

**目的**：找到 G/M 分派跳表、`M115` 版本串和 EEPROM 结构，建立"命令 → 处理函数"的映射。
**命令**：`avr-objdump -D -m avr fw.elf | grep -n "M115\|MarlinSettings\|process_parsed"`；`r2 -A -b 0x08000000 fw.bin`
**失败分支**：自动分析把 Thumb 识别成 ARM 时，手动设 `asm.bits=16`，并对向量表第二字建函数再重新分析。

### Step 3：建立命令通道

**目的**：确认串口或网络可用并拿到能力表，决定后续走文件执行、参数持久化还是回显注入。
**命令**：`python3 -c "import serial;s=serial.Serial('/dev/ttyACM0',115200,timeout=3);s.write(b'M115\n');print(s.read(4096))"`；`curl -s 127.0.0.1:7125/printer/info`
**失败分支**：无回显先换波特率与行尾；7125 被拒则试 5000 OctoPrint 与 80 前端，确认是否已有鉴权。

### Step 4：选择利用面并最小验证

**目的**：在文件执行、参数持久化、回显注入中选危害最小且可复现的一条，先证明可控再谈利用。
**命令**：`M23 /tmp/x.gcode` → `M24`；或 `M503` 后 `M92 E9999` + `M500`；Moonraker 用 `server.files.upload` + `printer.gcode.script`
**失败分支**：`M23` 回 `open failed` 说明路径不可达或 SD 未挂载；`M500` 回 `EEPROM disabled` 说明该板无 EEPROM，改走运行期参数。

### Step 5：取数、恢复与留证

**目的**：取出 flag 或证据后把设备恢复到可用状态，避免把"改坏即成功"误判成利用成功。
**命令**：`M503` 对比改动前后，`M502` 恢复默认再 `M500` 写回；删除上传文件并 `FIRMWARE_RESTART`
**失败分支**：`M502` 无效说明坏值已进入固件默认或被别的路径写入，改用重刷原始固件恢复。

---

## 常见变体与绕过

- **纯 HEX 无符号**：只给 Intel HEX，没有 ELF/符号；按 `0x0000` 加载后靠 `M115` 字符串与跳表边界恢复命令表，别指望函数名。
- **OTA 头偏移**：`.bin` 前多出几十字节头，向量表整体偏移；判据是首字不像 RAM 栈顶，剥离头部后 `Reset_Handler` 才落回 Flash 区。
- **Klipper 主机镜像**：给的是树莓派镜像或 `klippy` 源码；直接 `grep register_command`、读 `printer.cfg` 与 `[gcode_macro]`，不必反汇编。
- **Moonraker 无鉴权**：7125 直接可达；判据是 `server.info` 的授权项为空，或 `trusted_clients` 含过宽网段。
- **OctoPrint 密钥泄漏**：5000 端口加上配置文件里的 `api_key`；判据是 `/api/version` 无鉴权可读，且带 key 时 `/api/files` 返回列表。
- **SD 自动执行**：Marlin 启动时会尝试 SD 根目录的自动脚本（`auto0.g` 一类约定），Klipper 由 `[virtual_sdcard]` 指定目录；判据是重启后无主机命令也有动作。
- **EEPROM 版本错位**：dump 的 `EEPROM_VERSION` 与固件不匹配导致字段全错位；判据是按某版本解析出的 `M92` 值明显不合理，换版本重解。
- **参数整数溢出**：`G1 X40000` 之类超 `int16_t` 的值绕回负数；判据是回显里出现负坐标/负速度，且后续范围检查被绕过。

---

## 工具与脚本模板

按"识别 → 交互 → 网络 → 动态"四组使用，每条命令都能单独跑通。

- 固件识别与反汇编：
    - `file fw.bin && strings -n 4 fw.bin | grep -aiE "Marlin|Klipper|RepRap|M115"`：判族与版本串。
    - `avr-objdump -D -m avr fw.elf > fw.asm`：AVR 全段反汇编，配合 `grep -n "lpm"` 找字符串读取。
    - `r2 -A -b 0x08000000 fw.bin`：ARM 裸镜像按 Flash 基址加载，`afl` 看函数。
- 串口交互：
    - `python3 -m serial.tools.miniterm /dev/ttyACM0 115200`：手工发 G-code，逐条等 `ok`。
    - `socat -d -d file:/dev/ttyACM0,b115200,raw,echo=0 -`：把串口转成管道，便于脚本读写。
- 网络侧：
    - `curl -s 127.0.0.1:7125/printer/info | jq .`：Moonraker 指纹。
    - `curl -s -F "file=@x.gcode" 127.0.0.1:7125/server/files/upload`：上传，再用 `printer.gcode.script` 执行。
    - `nmap -p 5000,7125,80,4408,4409 <target>`：端口面速查。
- 动态与仿真：
    - `simavr -m atmega2560 -f 16000000 fw.elf`：AVR 指令级仿真，可接 `avr-gdb`。
    - `qemu-system-arm -M netduinoplus2 -kernel fw.bin -nographic`：STM32 近亲板跑初始化。
    - `ghidraRun` 加 "Raw Binary" 导入：基址 `0x08000000`，再确认 Thumb。

```python
import serial
ser = serial.Serial('/dev/ttyACM0', 115200, timeout=5)
def cmd(line):
    ser.reset_input_buffer()
    ser.write((line + '\n').encode())
    out = []
    while True:
        ln = ser.readline().decode(errors='replace').strip()
        out.append(ln)
        if ln.startswith('ok') or ln.startswith('Error'):
            return out
print('\n'.join(cmd('M115')))
```

---

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 反汇编全是无效指令 | ARM 裸 bin 按 ARM 模式解析，实际是 Thumb | 设 `asm.bits=16`，用向量表第二字建函数 |
| 字符串搜不到 `Marlin` | AVR 字符串在 `.progmem.data`，未被当字符串 | 按 `lpm` 的 `Z` 指针建引用，或 `avr-objdump -s -j .progmem.data` |
| `M115` 无回显 | 波特率/行尾不对，或主机在用行号协议 | 依次试 115200/250000 与 `\n`/`\r\n`，必要时先发 `M110 N0` |
| `M500` 回 `EEPROM disabled` | 该板未焊 EEPROM 或宏未开 | 只做运行期利用，别把持久化写进结论 |
| `M23` 回 `open failed` | 路径不在 SD 根、大小写不符或未挂载 | 先用 `M20` 列目录，再按回显的真实名字发 `M23` |
| 改了 `M203` 后设备不动 | 值超出规划器/驱动器能力，触发保护或丢步 | 用 `M502` 复位，改小步长验证，再逐步放大 |

- 验证：同一条命令在改动前后各发一次，比较 `M503` 回显的字段差异，确认改的是目标字段而不是相邻字段。
- 验证：持久化类改动必须断电重启后再读一次 `M503`，只在一个会话里生效的是运行期参数，不是 EEPROM。
- 验证：文件执行链要看 `M24` 后的开始打印回显与进度，只有 `M23` 成功不足以下结论。
- 验证：Moonraker 链在删除上传文件后重放一次，确认执行依赖文件内容而非残留状态。
- 验证：所有回显类结论都留一份原始串口日志或 HTTP 响应，避免把主机端 UI 的转述当成固件真实回复。

---

## 进阶方向

- 从 `MarlinSettings` 的 EEPROM dump 反推完整结构体：用多次 `M500` 的单字段差异做差分定位，比读源码更贴近题目给的二进制。
- 写一个 G-code 方言模糊测试器：对 `M`/`G` 编号与参数组合发包，按回显分类（接受/截断/越界），自动找未文档化命令。
- 研究 `M305` 传感器模型与热保护状态机的交互：构造"读数正常但实际过热"的可复现实验。
- 逆向 Klipper MCU 协议：从 `0x1a` 帧头解析消息 ID 与时钟，复原步进时序，判断无主机时能否驱动电机。
- 分析 OTA/固件签名：多数消费级主板不校验签名，验证"上传即执行"的最短路径与可恢复性。
- 把 Moonraker 鉴权模型做成检查表：`trusted_clients`、API key、CORS、上传白名单，逐项判定暴露面。
- 用 `simavr` 做指令级 trace，配合跳表恢复命令处理函数，形成"无符号固件 → 命令表"的半自动流程。
- 把 Marlin 的 `Cap:` 能力位与 `Configuration.h` 的宏做映射表：从 `M115` 回显反推编译选项，形成"只有串口也能判断固件配置"的方法。

---

## 参考来源

- Marlin Firmware 文档（G-code 命令表与 Configuration 宏说明）
- Klipper 文档（`klippy` 架构、`printer.cfg` 参考、MCU 协议）
- Moonraker 文档（JSON-RPC API、文件上传与授权配置）
- RepRap G-code 词表（RepRap Wiki 的命令编号与参数约定）
- OctoPrint 文档（REST API 与应用密钥）
