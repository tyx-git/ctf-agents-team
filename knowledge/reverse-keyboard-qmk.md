---
title: "CTF Reverse - 键盘固件与 QMK/VIA 配置还原"
categories: ["reverse"]
topics:
  - "QMK 固件结构与键位表还原"
  - "VIA/Vial 动态配置协议"
  - "宏与 Tap-Hold 行为的静态解析"
  - "RGB/OLED 与自定义功能的逆向"
signals:
  - "目标是键盘/宏键盘固件或 .hex/.bin 烧录文件"
  - "via 或 raw HID 报文里出现 0xFE 开头的命令帧"
  - "固件里能搜到 keymap、layer、tap_dance 之类字符串残留"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 键盘固件与 QMK/VIA 配置还原

> **适用版本**：QMK 0.14–0.28、VIA 协议 9–12、Vial 0.7.x；ATmega32U4、STM32F072/F103、RP2040、nRF52840
> **最后更新**：2026-12-13
> **覆盖**：HEX/DFU/UF2 容器、QMK 键位表布局、VIA/Vial 命令帧、Tap-Hold 与宏、从固件还原语义、HID 描述符与配置改写
> **参考**：QMK Firmware 文档、VIA 协议规范、Vial 文档、USB HID 1.11 规范、Intel HEX 格式说明、UF2 文件格式说明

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

键盘题的第一判据是“固件还是配置”：给 `.hex`/`.bin`/`.uf2` 的是固件题，只给 raw HID 流量或设备的是配置题。
第二判据是“键位表在不在代码里”：VIA-only 固件的默认 keymap 在 `.rodata`，用户改过的覆盖层在 EEPROM，两者要分开看。
第三判据是“主机侧能不能读”：能打开 usage page `0xFF60` 就先用 VIA 协议把 keymap 读出来，比硬逆快一个数量级。
第四判据是“这键盘有没有第二形态”：RGB、OLED、旋钮、分体无线都会引入独立的数组与任务，别只盯 keymap。
第五判据是“版本与符号”：有 QMK 版本串不代表有符号，`-Os` 下函数常被内联，先确认 `strings` 里有没有 `keymaps` 或 `vial`。
不要看到 `keymap` 字符串就认定逻辑在固件里：它可能只是版本串或调试输出，真正的表要看 16 位数组的周期。

看到目标是键盘/宏键盘固件或 `.hex`/`.bin` 烧录文件，说明要先判容器与芯片族，下一步查 Intel HEX 记录类型、UF2 魔数或 DfuSe 签名。
看到 via 或 raw HID 报文里出现 `0xFE` 开头的命令帧，说明设备暴露了配置通道，下一步用 32 字节帧读 `protocol_version` 与 keycode。
看到固件里能搜到 `keymap`、`layer`、`tap_dance` 之类字符串残留，说明功能被编入，下一步按字符串交叉引用定位表与状态机。
看到 UF2 的三个魔数或 `DfuSe` 签名，说明是 ARM 键盘，下一步先定 `0x08000000`/`0x10000000` 基址再反汇编。

| 容器 | 判据 | 加载地址 |
| --- | --- | --- |
| Intel HEX | 首行 `:`，记录类型 00/01/02/04/05 | AVR `0x0000`，ARM 按 04 记录 |
| 裸 bin | 无头，长度是 flash 容量整数倍 | STM32 `0x08000000` |
| DfuSe | 头 5 字节 `DfuSe` | 元素表内地址 |
| UF2 | 块首 `0x0A324655`、块尾 `0x0AB16F30` | `targetAddr` |
| ELF | 头 4 字节 `\x7fELF`，有段表 | 段表 `paddr` |

## 核心知识点

### 1. 固件容器：HEX、DFU、UF2 与加载基址

AVR 键盘的交付物几乎都是 Intel HEX：每行 `:LLAAAATT…CC`，`LL` 是字节数、`AAAA` 是 16 位地址、`TT` 是记录类型，末尾 `CC` 是校验和。
记录类型只有五种：`00` 数据、`01` 文件结束、`02` 扩展段地址（左移 4 位）、`03` 起始段地址、`04` 扩展线性地址（左移 16 位）、`05` 起始线性地址。
校验和是整行除 `:` 外所有字节之和的二进制补码：`(0x100 - (sum & 0xFF)) & 0xFF`；手改 HEX 最常见的错误就是忘了重算它。
AVR 的 HEX 记录用字节地址、每字小端；`.eeprom` 段常以类型 `02` 的 `0x8100` 段基址混在同一文件里，转裸镜像时会被写到 `0x810000` 附近。
fuse 与 lock 不在 HEX 里，是芯片内的独立字节；ATmega32U4 的 Arduino/Caterina 基线是 lfuse `0xFF`、hfuse `0xD8`、efuse `0xCB`、lock `0x3F`。
lfuse 的 `CKSEL` 选时钟源（`1111` 为外部 16MHz 晶振），`BOOTRST` 决定复位是否进 bootloader；题目说“刷完不启动”，先查这两项而不是业务代码。
bootloader 区也在这份 HEX 里：Caterina 占 4KB，落在 `0x7000` 起的尾部，题目问“整片 flash”时不能裁掉，问“用户程序”时又必须先切掉。
ARM 键盘出裸 `.bin`（链接到 `0x08000000`）或 DfuSe 的 `.dfu`：`DfuSe` 5 字节签名 + 版本 + 总长，后接 `Target` 段与元素表（起始地址、长度、数据）。
`.dfu` 里每个元素自带目标地址，升级文件可以分段写到不同 flash 区；反解时按元素表切，不要当成连续镜像。
RP2040 的 `.uf2` 是 512 字节块，32 字节头 + 476 字节载荷；三个魔数 `0x0A324655`、`0x9E5D5157`、`0x0AB16F30` 分别在块首、块首 +4 与块尾。
UF2 头里的 `targetAddr`、`payloadSize`、`blockNo`、`numBlocks` 足以把块重排成连续镜像，`familyID` 用来判定板型。
RP2040 的 flash 从 `0x10000000` 起，前 256 字节是 boot2，向量表在 `0x10000100`；直接按 `0x10000000` 反汇编会把 boot2 当代码、把向量当数据。
nRF52840 的 UF2 从 `0x00000000` 起，但 SoftDevice 与 bootloader 各占固定区，应用偏移不是 0；先核对 `familyID` 与 `numBlocks` 再定基址。
Intel HEX 记录里的地址是字节地址，而 AVR 的 `JMP`/`LPM` 用字地址；工具输出把两者混排时，差一倍是最常见的错位来源。
只有 HEX 没有 ELF 时，先 `avr-objcopy -I ihex -O binary` 转裸镜像再包 ELF，别直接在 HEX 文本上做十六进制搜索。
Intel HEX 的单条数据记录通常 16 字节，允许 `0x00`–`0xFF` 的任意长度；出现超长记录或地址倒退，说明文件被拼接或手工改过。
判读口诀：先看魔数定容器，再看容器里的地址定加载基址，最后才反汇编；顺序错了，后面所有交叉引用都会整体偏移。

### 2. 键位表结构：uint16 矩阵与 LAYOUT 宏

QMK 的 `keymaps` 是 `uint16_t keymaps[][MATRIX_ROWS][MATRIX_COLS]`，按层、行、列连续排布，每项 2 字节小端。
基本键码直接复用 HID usage：`KC_A` 是 `0x0004`、`KC_1` 是 `0x001E`、`KC_ENTER` 是 `0x0028`、`KC_ESC` 是 `0x0029`。
修饰键与特殊键在高层：`KC_LCTL` 是 `0x00E0`，`KC_TRNS` 是 `0x0001`，`KC_NO` 是 `0x0000`；一层里出现大量 `0x0001` 说明它在透明转发。
功能键码按区间编码：`QK_LAYER_TAP` 在 `0x4000`、`QK_MOMENTARY` 是 `0x5100`、`QK_TOGGLE_LAYER` 是 `0x5300`、`QK_TAP_DANCE` 是 `0x5700`、`QK_MOD_TAP` 在 `0x6000`、`QK_MACRO` 在 `0x7700`。
按位拆：`0x51xx`/`0x53xx` 的低字节是层号，`0x4LKK` 里 `L` 是层号、`KK` 是键码，`0x6MKK` 里 `M` 是修饰位图、`KK` 是键码。
`LAYOUT_*` 宏只做物理位置到矩阵位的重排，展开后仍是同一个二维数组；`LAYOUT_60_ansi` 与 `LAYOUT_60_iso` 的差别只体现在宏参数顺序。
`LAYOUT` 的参数顺序与 `info.json` 的 `matrix` 坐标一一对应；只有宏没有 JSON 时，按宏参数顺序与物理排列做一次“眼验”，常能发现行列转置。
反推 stride：先猜 `MATRIX_ROWS × MATRIX_COLS`，用“数组长度能被它整除、且每层重复出现相同高频键码”来验证，不行再试相邻组合。
`matrix_init_user` 只管上电初始化，`matrix_scan_user` 每次扫描后调用；真正的扫描在 `matrix_scan()` 里按 `MATRIX_ROW_PINS`/`MATRIX_COL_PINS` 逐行拉低、逐列读取。
`DIODE_DIRECTION` 决定方向：`COL2ROW` 是列驱动、行读取，`ROW2COL` 相反；方向搞反时按下的键会映射到镜像位置。
矩阵里每个键是“第几行第几列”的坐标，不是物理位置；要还原“按了哪个键”，必须同时有矩阵尺寸、二极管方向与 `LAYOUT` 宏的映射表。
直连键盘没有矩阵，用 `DIRECT_PINS` 把每个键接到独立引脚，`MATRIX_ROWS`/`COLS` 退化成 1，键位表仍按同样顺序排。
分体键盘的 `keymaps` 只在主手生效，从手通过 TRRS 或无线把矩阵状态传过来；`EE_HANDS`/`MASTER_LEFT` 决定哪半边是主手。
`MATRIX_ROWS` 在分体键盘里常写成两半之和，`MATRIX_ROWS_PER_HAND` 才是单边行数；两者混用会让 keymap 长度算错一倍。
旋钮不是矩阵键，`encoder_map[layers][2]` 单独存顺时针/逆时针的键码，`ENCODER_MAP_ENABLE` 打开后才编进固件。
判读：一段连续 `0x0004`–`0x00FF` 的 16 位值、长度是 `rows*cols` 的整数倍、且按固定周期重复，基本就是 keymap；周期就是单层大小。

### 3. VIA/Vial 协议：命令帧与 EEPROM 覆盖层

VIA 走 raw HID：usage page `0xFF60`、usage `0xFF61`，报文定长 32 字节，首字节常见 `0xFE`（有的实现前面还有一字节 report id）。
紧随其后的是命令号与两字节 `protocol_version`；固件回包同样 32 字节，未用字节填 0。
命令面覆盖 get/set keycode、layer count、macro buffer、lighting value、encoder 与 buffer；`set` 类命令直接写 EEPROM，不改固件。
`protocol_version` 是双向协商：主机先报自己的版本，固件回支持的最高协议号；两者不匹配时 VIA 会禁用部分面板，而不是直接断开。
`VIA_FIRMWARE_VERSION` 是另一个编译期常量，只标识固件版本；读回时不要把协议号与固件版本当成同一字段，字节位置通常不同。
`get_keycode(layer, row, col)` 返回该矩阵位的 16 位键码；把整层按行列读一遍，就等于把固件里的 keymap 在线 dump 出来。
`set_keycode` 写入的是 EEPROM 里的覆盖层，优先级高于固件默认 keymap；所以“改了键位但重刷固件后复原”说明改的是配置区，不是代码。
`dynamic_keymap` 的存储布局由 `DYNAMIC_KEYMAP_LAYER_COUNT`、`MATRIX_ROWS`、`MATRIX_COLS` 决定，默认层数常为 4，超出的层回绕或拒绝。
Vial 在 VIA 之上扩展：`0xEE` 用于读取动态 keymap 的尺寸与定义，`vial.json` 描述矩阵、物理布局与可选配列，固件会把这份 JSON 编进二进制。
因此 Vial 固件可以“零反汇编”还原：在镜像里搜 `"matrix"`、`"layouts"`、`"vial"` 的 JSON 片段，直接拿到行列数与物理映射。
VIA 的 EEPROM 布局以一个 4 字节 magic 开头，`VIA_EEPROM_MAGIC` 常写作 `0x56494100`，落到 EEPROM 里就是 ASCII 的 `56 49 41 00`（“VIA”加结尾 0）。
magic 不匹配时固件会整段重置为默认值，所以 dump 出来的前 4 字节不是 `56 49 41 00`，说明这块配置从没被 VIA 写过。
默认层由 EEPROM 里的 `default_layer` 字节决定，`DF(1)` 之类键码只改运行期状态；题里“重启后仍是第二层”要去 EEPROM 找这个字节。
lighting 子协议按通道（backlight、underglow、rgb matrix）与 value id 读写，effect、brightness、color 都能单独设，常被用来藏提示或做侧信道。
`get_keyboard_value` 还包含 `layout_options` 与矩阵状态：前者决定分裂空格、ISO 回车等配列，后者是当前按下的矩阵位图，可用来反推扫描顺序。
判读：抓到 32 字节定长、首字节 `0xFE`、第二字节像命令号的 HID 报文，先按 VIA 帧解；能读出与物理按键一致的 keycode 就确认是配置通道。

### 4. 行为与大宏：Tap-Hold、Tap Dance、Leader、Combo、Macro

Tap-Hold 的核心参数是 `TAPPING_TERM`（默认 200ms）：按下后在窗口内释放算 tap，超时或有其他键按下算 hold。
`PERMISSIVE_HOLD` 允许“按下即触发 hold”，`HOLD_ON_OTHER_KEY_PRESS` 在第二个键按下时立刻定稿，`IGNORE_MOD_TAP_INTERRUPT` 让 mod-tap 在按住期间不被后续按键打断。
这些宏只改判定顺序，不改状态机本身；反汇编里表现为对 `timer_elapsed(timer)` 与 `TAPPING_TERM` 常量的比较，常量值就是编译期的毫秒数。
`RETRO_TAPPING` 让“按住再松开但没按别的键”仍算 tap，`QUICK_TAP_TERM` 决定连击窗口；两者组合会让同一个按键在不同时序下产生不同键码。
`TAPPING_TERM_PER_KEY` 允许每个键单独设超时，表由 `get_tapping_term(keycode, record)` 或 `tapping_term` 数组提供，看到按 keycode 分支返回不同常量就是它。
Tap Dance 是显式状态机：`tap_dance_state_t` 里 `count` 记录连击次数、`interrupted` 记录是否被其他键打断、`pressed` 记录当前是否按住。
`ACTION_TAP_DANCE_FN_ADVANCED` 的 `finished`/`reset` 两个回调分别在“判定完成”和“状态清零”时调用，按这两个回调的交叉引用就能定位整张 dance 表。
表本身是 `tap_dance_action_t tap_dance_actions[]`，下标就是 `TD(0)` 的编号；`QK_TAP_DANCE` 的 `0x5700` 加编号即键码。
Leader 是序列匹配：`leader_start_user` 开始记录，`leader_sequence[5]` 最多缓存 5 个键，`LEADER_TIMEOUT`（默认 300ms）超时清零。
`leader_end_user` 里按 `leader_sequence_one_key`/`two_keys`/`three_keys` 比较，序列常量就是明文键码数组，反汇编里能看到连续的 `KC_*` 值。
Combo 把多个键的“同时按下”合成一个键码：`COMBO_TERM`（默认 50ms）是窗口，`combo_t key_combos[]` 存 `keys[]` 与 `keycode`。
组合键的匹配在 `process_combo_event`，`COMBO_LEN` 是表长；把 `keys[]` 的 16 位值读出来就能还原“哪几个键一起按会出什么”。
宏是 16 位序列：普通项是 keycode，`SS_TAP_CODE`/`SS_DOWN_CODE`/`SS_UP_CODE` 是前缀，后跟一个 keycode；`SS_DELAY_CODE` 后跟两字节毫秒数。
`QK_MACRO` 区间（`0x7700` 起）加编号选中宏，`macros[]` 表按编号索引；宏里可以混 `KC_*` 与 `SS_*`，所以按 16 位步长扫表即可。
动态宏（`DYNAMIC_MACRO`）是另一套：录制时把用户的按键写进 EEPROM，`QK_DYNAMIC_MACRO_RECORD_START`/`STOP`/`PLAY` 控制，逆向要看 EEPROM 而不是 `.rodata`。
`CAPS_WORD`、`AUTOCORRECT`、`REPEAT_KEY` 也挂在 `process_record_user` 之前，反汇编里表现为对 `record->keycode` 的改写；看到“键码被替换”而不是“被上报”，先怀疑这一层。
判读：固件里成片出现 `0x00C8`（200）与 `0x012C`（300）常量、附近有定时器读取，多半是 tap/hold/leader 的超时；再往上找比较分支就能定位状态机。

### 5. 从固件还原语义：数组、状态与分支

有符号时先抓 `keymaps`、`layer_state`、`default_layer_state`、`tap_dance_actions`、`macros` 五个符号，围绕它们切块，再向无符号区扩散。
无符号时按“密度 + 周期”找 keymap：16 位对齐、值大多落在 `0x0000`–`0x00FF` 与 `0x4000`–`0x77FF`、长度是 `rows*cols` 的整数倍。
找到候选后不要立刻下结论：把同一段按不同 stride 切分，选“每层里 `KC_TRNS` 位置合理、且存在一整层几乎全 `KC_TRNS`”的那种。
`layer_state` 是 32 位位图，`default_layer_state` 是上电默认层；两者在 `layer_state_set_user`/`default_layer_state_set_user` 里被读写，交叉引用能确认层号。
`update_tri_layer_state` 用两个层同时打开来激活第三层，`TRI_LAYER_ENABLE` 打开后才编入；这是“按两个键出第三层”的静态证据。
`process_record_user` 是最大的自定义分支：编译器常把 `switch (keycode)` 变成跳表，跳表项是 `.rodata` 里的相对/绝对地址，表长就是 case 数。
先认 `record->event.pressed` 与 `record->tap.count` 的访问模式，再顺着 `keycode ==` 常量比较找业务分支；`-Os` 下短分支会被内联，别指望函数边界整齐。
`#define` 不会进二进制，但 `QMK_VERSION`、`QMK_BUILDDATE`、`VIA_FIRMWARE_VERSION`、键盘名与 `USB_DEVICE_PRODUCT` 字符串会留在 `.rodata`。
`-Os` 通常保留字符串字面量：搜 `tap_dance`、`leader`、`combo`、`rgb`、`oled` 只说明功能被编入，不说明行为，别把字符串当结论。
Vial 的 `vial.json` 是编译进固件的 JSON 字符串，搜 `"matrix"` 与 `"layouts"` 往往比找 keymap 更快，拿到后行列数与物理映射直接确定。
`keyboard.json`/`info.json` 是构建期文件，不进固件；但 `rules.mk` 里的 `VIA_ENABLE`、`VIAL_ENABLE`、`NKRO_ENABLE` 会决定二进制里有没有对应代码段。
编码器表、OLED 任务、RGB 矩阵配置都是独立数组：`encoder_map`、`oled_task_user` 的字符串表、`rgb_matrix_led_map`，按符号或按结构体特征找。
有符号时 `keymaps` 的类型是 `uint16_t [n][r][c]`，Ghidra 里按数组类型导入后交叉引用会自动带上下标，比手工算偏移可靠。
符号名可能是 `keymaps` 也可能是 `keymaps_raw`，找不到就 `nm -S` 按大小筛出 `rows*cols*layers*2` 字节的目标，再回到交叉引用。
判读：keymap 候选段前后若紧邻 `0x0000` 填充与一个小函数（`keymap_init`/`layer_state_set_user`），基本可以确认；孤立的高密度 16 位段更可能是字库或 CRC 表。

### 6. 动态侧信道与改写：HID 描述符、VIA 写入与宏重放

BadUSB 式改写的第一步是 HID report descriptor：改 usage 与 report 结构，键盘就能在主机眼里变成鼠标、消费键或复合设备。
键盘的 boot report 固定 8 字节（修饰字节 + 保留 + 6 个键码），report protocol 下可以是 16/32 字节的 NKRO 位图；两者描述符不同。
`NKRO_ENABLE` 打开后固件要处理 `SET_PROTOCOL(boot)`：主机进 BIOS 时只认 8 字节 boot report，固件不回退就会“进系统能用、进 BIOS 没反应”。
逆向时先看 `keyboard_protocol` 全局与 report descriptor 的 `bInterfaceProtocol`（1 为 boot、0 为 report），再决定按哪种格式解析抓包。
不改固件的改键路线是 VIA/Vial：用 `hidraw` 或 `hidapi` 打开配置接口，按命令帧逐位 `set_keycode`，写入 EEPROM 后立即生效。
这条路线的好处是可逆：记下原始 keycode 就能写回；坏处是只能改键位/灯效/宏，改不了 report descriptor 与扫描逻辑。
重放宏也走同一条通道：`set_macro_buffer` 写入 16 位序列，再用 `QK_MACRO` 键触发；比刷固件隐蔽，且不破坏签名。
纯主机侧还可以用 `uhid`/`usb-gadget` 伪造一个键盘设备，把抓到的报文原样重放；这种方式不碰目标固件，适合验证“报文即行为”。
RGB/OLED 是常见的侧信道：`rgblight_set` 的颜色、`oled_write` 的字符都能编码数据，题目可能只要求“读出屏幕上的 flag”。
屏幕内容不一定要跑起来才能拿：OLED 字库与初始化序列在固件里是常量，按 `oled_write` 的交叉引用回溯格式化字符串即可静态还原。
自定义功能的入口通常在 `process_record_user` 的某个键码分支：先找未在 keymap 里出现的 `QK_KB_*` 常量，再顺着分支看它读写哪些外设。
判读：抓包看到 8 字节报告说明走 boot protocol，看到 16 字节以上且高位是位图说明 NKRO；两种格式的键码位置不同，别混用解析器。
同一块键盘在 boot 与 report 之间切换时，抓包日志里会出现主机发 `SET_PROTOCOL` 的时刻；按这个时刻切分日志，前后不要用同一解析器。
若只有 HID 抓包没有设备，先按报告长度与 usage 还原 report descriptor 的字段顺序：长度 8 基本是 boot，长度 16/32 且键码分散在多个字节就是 NKRO 位图。
风险边界：改 report descriptor 可能让设备在枚举阶段被主机拒绝，先备份原始描述符，再逐字段改，一次只改一个 usage。

## 攻击链与解题流程

从判容器到证明可控，五步闭环；每步都留下可复现的 dump、报文或补丁。

### Step 1：判定容器与加载基址

**目的**：确认是 HEX、DfuSe、UF2 还是裸 bin，定芯片族与加载地址，避免整份分析建立在错误偏移上。
**命令**：`file fw.hex fw.bin fw.uf2`；`xxd -l 64 fw.bin`；`avr-objcopy -I ihex -O binary fw.hex fw.bin`
**失败分支**：`file` 只报 data 时按魔数判：`0x0A324655` 是 UF2、`DfuSe` 是 DfuSe、首行 `:` 是 HEX；都不是就按裸镜像分别试 `0x08000000` 与 `0x10000000`。

### Step 2：反汇编并定位键位表

**目的**：找到 keymap 数组、层状态与 `process_record_user`，建立“矩阵位 → 键码”的映射。
**命令**：`avr-objdump -D -m avr:5 fw.elf > fw.asm`；`r2 -a arm -b 16 -m 0x08000000 fw.bin`；在 `.rodata` 搜 16 位密度段
**失败分支**：反汇编满屏无效指令说明基址或 Thumb 选错；keymap 找不到就先搜 `vial.json` 的 `"matrix"` 片段，用行列数反推 stride。

### Step 3：在线读配置

**目的**：通过 raw HID 把当前 keymap、层数、宏读出来，用运行期结果校验静态结论。
**命令**：`python3 via_dump.py --vid 0xFEED --pid 0x0000 --layer 0`（脚本见工具节）；或直接用 `hidraw` 写 32 字节帧
**失败分支**：打不开设备先确认 usage page `0xFF60`；能打开但回包全 0，说明固件没编 `VIA_ENABLE`，转静态或找自定义 raw HID 协议。

### Step 4：还原行为与宏

**目的**：把 tap-hold、tap dance、leader、combo、macro 的常量与表读成可执行语义。
**命令**：在 `TAPPING_TERM` 常量上找比较；对 `tap_dance_actions` 做交叉引用；按 16 位步长扫 `macros[]`
**失败分支**：表被内联或常量被拆散时改用动态：在 `process_record_user` 入口下断，打印 `keycode` 与 `record->tap.count`。

### Step 5：改写与验证

**目的**：用 VIA 改键、重放宏或 patch 固件，证明可控并留下可复现证据。
**命令**：`set_keycode` 写入后重新 `get_keycode` 比对；或改 report descriptor 后用 `lsusb -v` 看新 usage
**失败分支**：写入不生效先查 `default_layer` 与 EEPROM magic；设备枚举失败说明描述符长度/字段不合法，回滚原始描述符再逐字段改。

## 常见变体与绕过

- **Caterina/Pro Micro**：4KB bootloader 占 `0x7000`–`0x7FFF`，复位后 8 秒内可刷；判据是 `.hex` 尾部有一段独立代码且 `hfuse` 的 `BOOTRST` 为 0。
- **DfuSe（STM32）**：`.dfu` 用 `DfuSe` 签名与元素表；判据是文件头 5 字节为 `DfuSe`，且每个元素都带起始地址。
- **RP2040 UF2**：512 字节块、boot2 在 `0x10000000`、向量表在 `0x10000100`；判据是三个 UF2 魔数与 `familyID` 为 RP2040。
- **nRF52840（nice!nano）**：UF2 从 `0x00000000` 起但应用在 SoftDevice 之后；判据是按 0 基址反汇编落在 MBR，且 `familyID` 与板型不符。
- **Vial 固件**：`vial.json` 被编进二进制，keymap 可能是动态的；判据是镜像里能搜到 `"matrix"`/`"layouts"` 的 JSON，优先读它而不是找数组。
- **VIA-only 固件**：没有 `vial.json`，默认 keymap 在 `.rodata`、覆盖层在 EEPROM；判据是 raw HID 能读 keycode 但读不到 JSON 定义。
- **分体键盘**：主手扫描两半矩阵，`EE_HANDS` 决定主手；判据是 keymap 尺寸是单手的 2 倍而物理按键数只有一半。
- **自定义 raw HID**：厂商自己定义命令号，不是 VIA；判据是 32 字节帧首字节不是 `0xFE`、且 `set` 后重启失效（写的是 RAM 不是 EEPROM）。

## 工具与脚本模板

按“镜像 → 交互 → 逆向”三组取用，每条都能单跑；模板只演示帧结构，命令号以目标固件为准。

- 镜像与容器：
    - `avr-objcopy -I ihex -O binary fw.hex fw.bin`：HEX 转裸镜像，`.eeprom` 段要单独 `-j .eeprom`。
    - `avr-objdump -D -m avr:5 fw.elf > fw.asm`：AVR 全段反汇编，`-m avr:5` 对应 32U4。
    - `binwalk -e fw.bin`：拆内嵌压缩段与文件系统，一体机固件里常见，纯键盘一般只有裸代码。
    - `dfu-util -d 0483:df11 -a 0 -s 0x08000000:leave -D fw.bin`：DfuSe 写入并复位。
    - `picotool info -a fw.uf2`：读 family、块数与目标地址，也接受 ELF。
- 交互与抓包：
    - `pyhidapi` 打开 usage page `0xFF60`：读写 32 字节 VIA 帧，`get_keycode`/`set_keycode` 都走它。
    - `tshark -i usbmon1 -Y "usbhid.data" -T fields -e usbhid.data`：抓 HID 报文，按 32 字节切帧。
    - `lsusb -v -d VID:PID`：看 report descriptor 与 `bInterfaceProtocol`，判 boot 与 NKRO。
- 逆向与动态：
    - `r2 -a arm -b 16 -m 0x08000000 fw.bin`：ARM 键盘按 Thumb 与 flash 基址加载。
    - `simavr -m atmega32u4 -f 16000000 fw.elf`：AVR 指令级仿真，可接 `avr-gdb`。
    - `avrdude -c usbasp -p m32u4 -U flash:r:fw.bin:r -U eeprom:r:ee.bin:r -U lfuse:r:-:h`：读 Flash/EEPROM/fuse，需 ISP 接线；走 bootloader 时换 `-c avr109`。
    - `qmk info -kb <keyboard>`：有源码时直接拿矩阵引脚、布局与 `LAYOUT` 宏。

```python
import hid
dev = hid.device(); dev.open(0xFEED, 0x0000)
def via(cmd, *args, size=32):
    buf = [0xFE, cmd, 0x00, 0x0C] + list(args)   # 0xFE 为配置帧标记，0x0C 为 protocol_version
    dev.write(bytes(buf + [0] * (size - len(buf))))
    return dev.read(size, 200)
for layer in range(4):
    for pos in range(32):                        # rows*cols，按实际矩阵改
        r = via(0x04, layer, pos)                # 0x04 = get_keycode
        print(layer, pos, hex(r[4] | (r[5] << 8)))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| HEX 转出的镜像比芯片 Flash 大/小 | 类型 02/04 的段基址没参与地址计算 | 按 `(base << 16) + addr` 重算，越界记录单独剔除 |
| 反汇编全是无效指令 | ARM 键盘按 ARM 模式解析或基址选错 | 设 Thumb（`-b 16`）、核对 `0x08000000` 与 `0x10000100` |
| keymap 搜到但层数不对 | stride 取错，把相邻两层当成一层 | 用 `KC_TRNS` 的重复周期反推 `rows*cols`，再整数除法验证 |
| VIA 能连上但读回全 0 | 固件未编 `VIA_ENABLE` 或 usage page 不对 | 查 `0xFF60/0xFF61` 与描述符，改走静态或自定义协议 |
| 改了键位重启后复原 | 写的是运行期状态而非 EEPROM | 查 `VIA_EEPROM_MAGIC`、`default_layer` 与写保护 |
| 刷入后不进系统/不进 BIOS | NKRO 描述符或 `SET_PROTOCOL` 处理缺失 | 用 `lsusb -v` 看协议字段，回退 boot report 验证 |

- 验证：把静态解出的 keymap 用 VIA 逐位读一遍，两层以上完全一致才认为 stride 正确。
- 验证：`set_keycode` 写入后立刻 `get_keycode` 读回，再断电重启读一次，区分 RAM 覆盖与 EEPROM 持久化。
- 验证：UF2/DFU 解包后按块地址重排，长度应等于 `numBlocks × payloadSize`，且末尾不越出 flash 容量。
- 验证：tap-hold 的 `TAPPING_TERM` 用两组只差 50ms 的按键时序各测一次，行为翻转点即常量值。
- 验证：改 report descriptor 后重新枚举，确认 `lsusb -v` 里 usage 与报告长度都变了，而不只是主机侧解析变化。

## 进阶方向

- 从 `process_record_user` 的跳表反推全部自定义键码，建立“键码 → 外设动作”的映射，找出题人藏的调试后门。
- 研究 Vial 的 `vial.json` 与动态 keymap 的压缩格式，写一个不依赖 Vial 客户端的离线解析器。
- 对分体键盘的无线链路做抓包：看矩阵状态是按位图还是按事件传输，判断能否注入按键或重放。
- 把 RGB/OLED 当带外信道：测一帧屏幕刷新能编码多少 bit，评估“只读显示”能否完整渗出 flag。
- 分析 QMK 的 `-Os` 与 LTO 对 keymap 布局的影响，建立“符号缺失时按周期与密度恢复”的通用脚本。
- 比较 VIA 与 Vial 的协议差异，做一个兼容两代的 fuzz 器，找未文档化命令与越界写。
- 研究 USB 复合设备下的描述符重写：键盘与存储/HID 一起枚举时，主机侧信任边界在哪里。
- 把 keymap 还原与固件差分结合：两版固件只改一个键时，差异点就是出题人想藏的开关。

## 参考来源

1. QMK Firmware 文档（Quantum Keycodes、Raw HID、VIA 支持）
2. VIA 协议规范（命令帧、protocol version 与 lighting 子协议）
3. Vial 文档（动态 keymap、vial.json 与固件内嵌定义）
4. USB HID 1.11 规范（Report Descriptor、Boot Protocol）
5. Intel Hexadecimal Object File Format Specification（记录类型与校验和）
6. Microsoft UF2 文件格式说明（块结构与 familyID）
