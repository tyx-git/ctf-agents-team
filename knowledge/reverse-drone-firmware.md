---
title: "CTF Reverse - 无人机固件：PX4/ArduPilot 参数表、MAVLink 与开机脚本"
categories: ["reverse"]
topics:
  - "PX4/ArduPilot 固件结构与参数元数据表"
  - "MAVLink v1/v2 帧格式与消息 ID"
  - "启动脚本、mixer 与校准参数的落盘位置"
  - "从参数表到解锁/起飞条件的判定"
signals:
  - "固件里有 MAVLink 的 0xFE/0xFD 起始字节与 msgid，字符串含 MAV_CMD_、PX4_ 或 ArduCopter"
  - "文件系统镜像里出现 /fs/microsd、params.txt、init.d/ 或 startup 脚本"
  - "二进制尾部有 px4fmu 或 .apj 封包（JSON 头 + 0x0A 分隔 + 镜像）"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 无人机固件：PX4/ArduPilot 参数表、MAVLink 与开机脚本

> **适用版本**：PX4 v1.12–v1.15（FMUv2–FMUv6X 板卡）、ArduPilot Copter 4.3–4.6、MAVLink v1 与 v2、STM32F4/F7/H7
> **最后更新**：2026-12-10
> **覆盖**：镜像结构与向量表、参数元数据与落盘、MAVLink 帧格式、启动脚本与 mixer、解锁与飞行条件、封包校验与重打包
> **参考**：MAVLink 开发者指南、PX4 用户指南、PX4 开发指南、ArduPilot 开发文档、ARMv7-M 架构参考手册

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

- 第一步永远判"交付物形态"：单个 `.apj`、裸 flash bin、还是含文件系统的整机镜像。形态决定先解包还是先反汇编。
- 第二步判"架构与基址"：Cortex-M 没有 MMU，向量表第一项是初始 SP、第二项是 Reset_Handler，这两项合法就说明找到了装载点。
- 第三步判"题目要什么"：让飞机解锁起飞、伪造地面站指令、还是从参数元数据里抠出 flag。三条路线工具链完全不同。
- 不要一上来就丢 Ghidra：飞控固件动辄几 MB，先 `strings` 把版本、板卡、脚本路径摸清，再决定只反汇编哪一段。
- 判据优先级是"脚本路径 > 参数元数据 > 协议字节 > 反汇编"，前两者几乎直接给出出题意图，反汇编留到最后。

逐条信号对照：

- 看到 `0xFE` 且后随 len 与单字节 msgid（0/11/23/76 常见），说明是 MAVLink v1 端点，下一步按 `crc_extra` 手算 CRC16 并解 payload。
- 看到 `0xFD` 且 msgid 占 3 字节、flags 在 len 之后，说明是 MAVLink v2，下一步确认签名位与 trailing zero 截断。
- 看到 `/fs/microsd`、`params.txt`、`init.d/rcS` 或 `startup` 字符串，说明固件把 SD 卡当可写配置面，下一步把 SD 卡当入口而不是数据。
- 看到 `px4fmu` 或 `.apj` 封包（JSON 头 + `0x0A` + bin），说明是 PX4 发布形态，下一步先解 JSON 拿 `board_id` 与 `image_size`。

## 核心知识点

### 1. 镜像结构与向量表

```
.apj 封包布局（PX4 与 ArduPilot 一致）
[ 一行 JSON 描述 ] 0x0A [ 原始 bin ... ]
JSON 关键字段：board_id / image_size / image_maxsize / git_identity / summary.image_crc
```

- PX4 发布两种形态：`.px4` 是交给 bootloader 的原始镜像，`.apj` 是交给地面站的封装，镜像体相同、封装不同。
- `.apj` = 一行 JSON + 单个 `0x0A` 分隔字节 + 原始 bin；分隔字节只有一个，不能用 `xxd | grep 0a` 随便切。
- JSON 里至少含 `board_id`、`image_size`、`image_maxsize`、`git_identity`、`summary`（内含 `image_crc`），解包用 JSON 解析器读首行，不要正则。
- ArduPilot 同时发布 `.apj` 与 `ardupilot.hex`：hex 是 Intel HEX，按地址记录分段落盘，适合还原被 bootloader 预留段切开的地图。
- 向量表判据：偏移 0 处 4 字节解成 `0x2000xxxx`（SRAM）、偏移 4 处解成 `0x08xxxxxx` 且最低位为 1，则是裸镜像，基址 `0x08000000`。
- 若偏移 0 处不是 SRAM 值而偏移 `0x200` 处是，说明前段被 bootloader 占了，应用向量表在 `0x200`，加载基址要相应加上。
- 部分板子 bootloader 区更大（FMUv2 常见 `0x2000` 一类），判据始终是"哪一段同时满足 SP∈SRAM 且 Reset_Handler 指向 flash"。
- 段布局大致是 `.isr_vector`、`.text`、`.rodata`、`.data`、`.px4_metadata`、符号表；`binwalk` 只认压缩段，看不出这些。
- STM32F4 的 flash 扇区不均匀：16 KB ×4、64 KB ×1、128 KB ×7，跨扇区改写必须整扇区擦除再回写。
- STM32H7 是 128 KB 等大扇区且常开 ECC，写前必须擦除，否则表现为读回全 `0xFF` 或直接总线错误。
- `board_types.txt` 是板卡清单，`board_id` 与编译期 `BOARD_TYPE` 一一对应；刷错板子的表现是 bootloader 拒收，不是跑飞。
- `PX4_GIT_TAG`、`BOARD_TYPE`、编译时间等常量以明文留在 rodata，`strings` 捞一次就能定版本区间。
- ROMFS 常紧邻 `.text` 之后，内含 `etc/init.d/`；它是只读挂载，定位靠 `rcS` 字符串回推而不是靠文件系统魔数。
- 判据：`file` 报 "ARM, EABI5" 且 `strings` 含 `PX4FMU`/`ArduCopter` 说明是飞控固件；只含 `STM32` 则是通用裸机，另按普通 Cortex-M 题处理。
- `.data` 段在 bin 里只是初值、运行时由启动代码拷到 SRAM，反汇编里对 `0x20000000` 的批量写多来自这段拷贝循环，不是业务逻辑。

### 2. 参数系统：元数据表与落盘位置

- PX4 的参数表是编译期元数据，落在 `.px4_metadata` 段：以 ASCII `px4_metadata` 魔数开头，后跟结构版本与整段 CRC。
- 每条参数是 `struct param_info_s`：`name[17]`（最长 16 字符 + NUL）、`type`（1 字节枚举）、`value`、`default`，按 4 字节对齐排布。
- 名字定长 17 字节是最好用的锚：在 rodata 找连续 17 字节、字符集 `[A-Z0-9_]`、以 NUL 结尾的串，回退 4 字节即条目头。
- 类型枚举常见 INT32、FLOAT、INT8；读到不认识的 type 就说明对齐错了，别硬解，先检查是否从段首起读。
- ArduPilot 走另一条路：参数定义写在源码的 `@Param` 注释块（名字、范围、默认值、单位），构建期生成参数表与 pdef 描述。
- 也就是说 ArduPilot 元数据带范围与单位、PX4 元数据带 CRC；前者适合"合法性校验"题，后者适合"改值破校验"题。
- 运行时值落盘分两类：PX4 有卡时写 `/fs/microsd/params.txt`（纯文本，一行 `NAME VALUE`），无卡写 FRAM/EEPROM。
- 加载顺序是 ROMFS 默认值 → EEPROM → `params.txt`，最终值以文本文件为准，所以删卡等于回滚到出厂配置。
- ArduPilot 默认写 EEPROM，`param show`/`param save` 能导出文本，但启动时不会主动读 SD 上的同名文件。
- 关键参数：`SYS_AUTOSTART`（机型脚本号）、`MAV_SYSID`/`MAV_TYPE`（身份）、`COM_ARM_*`（解锁阈值）、`SYS_HITL`（HIL 旁路）。
- 校准类 `CAL_ACC*`/`CAL_GYRO*`/`CAL_MAG*` 未完成时多数机型直接拒绝解锁，这常是题目故意埋的坑。
- 参数名被压缩到 16 字符以内，读懂缩写靠元数据里的长描述字段，别硬猜（`WO` = without、`CHK` = check）。
- 判据：`strings` 同时出现 `SYS_AUTOSTART` 与 `COM_ARM_WO_GPS` 说明表完整；只剩零星几个说明被裁剪，需从 `px4_metadata` 魔数整段提取。
- EEPROM/FRAM 里的参数是紧凑二进制且自带 CRC，直接改要重算校验，改 `params.txt` 反而更省事。
- 同一参数常带 `_MIN`/`_MAX` 元数据，越界写入会被静默截断，"改了没反应"先查范围元数据。
- 参数名大小写敏感且严格截断到 16 字节，改错一个字符等于新增一个未使用条目，固件照收但不生效。
- `params.txt` 行数少于元数据条目数是正常的（只落非默认值），不要据此误判参数表被裁剪。

### 3. MAVLink v1/v2 帧格式

```
v1: FE | len | seq | sysid | compid | msgid(1) | payload(len) | crc16(2)
v2: FD | len | incompat | compat | seq | sysid | compid | msgid(3) | payload(len) | crc16(2) [| sig(13)]
crc16 = CRC-16/X25(多项式 0x1021, 初值 0xFFFF)，除起始字节外全字段参与，先喂 crc_extra 再喂数据
```

- 起始字节 `0xFE` 是 v1、`0xFD` 是 v2；混流时先扫这两个字节，按 len 跳 payload 再验 CRC，验过才算一帧。
- CRC-16/X25 参数：多项式 0x1021、初值 0xFFFF、输入输出反射、末异或 0xFFFF，且每条消息先喂一个 `crc_extra` 字节做种子。
- `crc_extra` 来自消息定义表自身的 CRC，写解析器时按 msgid 查表；查不到就跳过而不是猜一个值。
- v2 的 payload 尾部连续 0 会被截断，解析要按消息定义补齐到固定长度，不能把帧里的 len 当结构体大小。
- v2 若 incompat 的签名位为 1，尾部再跟 13 字节：link id(1) + timestamp(6) + signature(6)，伪造帧会被拒。
- 常见 msgid：`HEARTBEAT=0`、`SET_MODE=11`、`PARAM_SET=23`、`MISSION_ITEM_INT=73`、`COMMAND_LONG=76`。
- `HEARTBEAT` 的 `base_mode` 位 7（`MAV_MODE_FLAG_SAFETY_ARMED`）为 1 表示已解锁，是判断"飞机真动没动"的直接依据。
- `COMMAND_LONG` 的 `command=400` 即 `MAV_CMD_COMPONENT_ARM_DISARM`，`param1=1` 解锁、`param1=0` 上锁。
- `PARAM_SET` 改参数要等目标回 `PARAM_VALUE` 才算成功，只看发出去不看回包是最常见的误判。
- `SET_MODE` 的 `base_mode` 与 `custom_mode` 是两套编号，PX4 与 ArduPilot 的 custom_mode 含义不同，不能混用。
- sysid/compid 决定归属：sysid=1 通常是飞控、255 是地面站，`COMMAND_LONG` 里另有 target 字段决定谁执行。
- `MISSION_ITEM_INT` 的 `x`/`y` 是经纬度 ×1e7 的整数，航点题常把坐标藏在参数或任务文件里而不是协议里。
- 判据：能按上述规则切出连续合法帧且 CRC 全过才算真正对齐；偶发一帧过、下一帧就崩，说明偏移错位需要重新同步。
- v2 的扩展字段（extension fields）追加在旧字段之后，老解析器按自己那版的定义截断长度即可兼容，不必整体重写。
- 频率也是特征：1 Hz 的 `HEARTBEAT` 叠加十几 Hz 的 `ATTITUDE`/`GLOBAL_POSITION_INT`，这种分布几乎只出现在飞控链路。

### 4. 启动脚本、mixer 与 SD 覆盖

- PX4 的启动入口是 ROMFS 里的 `/etc/init.d/rcS`，按序 source `rc.board_defaults`、`rc.sensors`、`rc.mavlink`、`rc.interface`。
- `rcS` 开头通常先挂 SD 卡，再检测 `/fs/microsd/etc/init.d/rcS` 是否存在，存在就 source——这是官方留的正规覆盖口子。
- 覆盖语义是"叠加"而非替换：SD 的 `etc/` 整个目录盖到 ROMFS 上，`etc/config.txt`、`etc/mixers/` 都能被替换。
- 也就是说改 SD 卡即可改启动行为，不必重刷固件；题目若给 SD 卡镜像，优先从这条路找后门。
- `SYS_AUTOSTART` 决定加载哪个机型的启动脚本与 mixer，改它等于换整机配置，解锁条件随之变化。
- mixer 文件把 PWM/执行器通道映射到电机，混控矩阵写错的表现是"能解锁但一推油门就翻"。
- `rc.board_defaults` 里按 `BOARD_TYPE` 分支，不同板子走不同路径，反汇编时注意这条 switch 别只看一支。
- 脚本里的 `set -e`/`set +e` 决定 `param set` 失败是否中断，这直接影响"错一个参数后还能不能起"。
- ArduPilot 不用 rcS，用板级 `startup` 脚本加载机型，`@SYS/` 前缀日志写进 `/fs/microsd/APM/LOGS`。
- `@SYS` 日志能回答"谁在什么时候改了参数、解锁失败卡在哪一步"，比反汇编快一个数量级。
- 启动阶段的 `param set` 若与 `safety_button`、`arm` 字样同时出现，说明解锁被绑定在启动流程而不是地面站指令。
- 判据：`strings -t x` 找到 `rcS` 偏移后向前回推几十字节，常见自研 ROMFS 头或 `hsqs`；能提取出脚本文本即算成功。
- ROMFS 无标准魔数时按"连续可打印 + 0 填充"扫边界：脚本段结尾通常是 NUL 对齐，后接下一段魔数。
- PX4 的 ROMFS 由 `genromfs` 生成，头部特征很弱，别指望 `binwalk` 认出来，靠 `rcS` 字符串反推边界更稳。
- `etc/config.txt` 里 `param set` 改的是飞控参数，`set` 定义的只是脚本变量，两者别混为一谈。
- 脚本可以 `source` 另一段脚本，覆盖链可能三跳以上，追后门要顺着 `source` 一路跟到底再下结论。
- 判据：脚本里出现 `if [ -f /fs/microsd/etc/... ]` 说明该版本明确支持外部覆盖，这是最省力的入口。

### 5. 解锁与飞行条件

- 解锁判定在 arming 状态机里逐项过检查表：安全开关、prearm、GPS fix、EKF 收敛、电池电压、遥控信号。
- prearm 失败会回一条 `STATUSTEXT`（msgid 253），文本直接写明缺什么，是最省事的解题线索。
- 解锁指令是 `COMMAND_LONG`、`command=400`、`param1=1`；真正的结论看 `COMMAND_ACK`（msgid 77）的 result 字段。
- `COM_ARM_*` 家族控制门槛：`COM_ARM_WO_GPS`、`COM_ARM_CHK_*`、`COM_ARM_MAG_STR`，置 0 是绕过 prearm 的标准做法。
- 但 `COM_ARM_CHK_*` 只关软件检查，实体安全开关（`safety_switch`）关不掉，除非改硬件抽象层或走 SITL。
- `SYS_HITL=1` 或 SITL 构建会整体旁路真实传感器与安全开关，题目里出现 `SITL` 字符串先试这条路。
- EKF 状态看 `ESTIMATOR_STATUS`（msgid 230）的 flags 位，未收敛时本地位置无效，起飞直接拒绝。
- GPS 看 `GPS_RAW_INT`（msgid 24）的 `fix_type`，≥3 才是 3D fix；`GPS_TYPE` 参数决定驱动与串口。
- 模式切换常是前置条件：`OFFBOARD` 需要先有心跳流，`AUTO` 需要有效任务，`POSCTL` 需要位置估计可用。
- 电池与遥控是隐形门槛：`BAT_CRIT_THR` 过低触发 failsafe，`RC_MAP_*` 缺失则报"无遥控"。
- 磁力计一致性检查与 `CAL_MAG` 偏差相关，改大 `COM_ARM_MAG_STR` 阈值比重做校准省事得多。
- 判据链：能否解锁 → 模式前置是否满足 → prearm 具体报什么 → 最后才怀疑安全开关与硬件故障。
- 若题目只给日志，按 `STATUSTEXT` 时间线重建"参数改动 → 检查失败 → 拒绝解锁"的因果，比盲猜参数快。
- 遥控检查由 `RC_MAP_*` 与 `COM_RC_IN_MODE` 决定，没有真遥控时放宽 `COM_RC_IN_MODE` 比伪造遥控通道简单。
- `MAV_CMD_COMPONENT_ARM_DISARM` 的 `param2=21196` 是强制解锁魔数，部分版本允许在 prearm 失败时强解。
- 还要过 `CBRK_*` 断路器，`CBRK_SUPPLY_CHK` 关掉电源检查是常见绕过，但改错会让飞控直接不启动。
- 判据：`COMMAND_ACK` 的 `result` 为 0 才算接受，1 临时拒绝、2 拒绝、4 不支持，"回了包"不等于成功。

### 6. 校验与改包

- PX4 可选 `secure_boot`：镜像尾部带签名块，bootloader 用内置公钥校验，覆盖镜像头与整段镜像。
- board 的 `BOARD_TYPE` 必须与包的 `board_id` 匹配，不匹配 bootloader 直接拒收，表现为"无响应/连不上"。
- `.apj` 的 JSON 要同步 `image_size` 与 `summary.image_crc`，只改 bin 不改 JSON 会在 100% 处报错。
- `image_crc` 的具体算法随版本变（CRC32，覆盖范围可能是全镜像或去头镜像），稳妥做法是让工具重算再写回。
- QGC 升级流程：读板卡信息 → 选包 → 校验 JSON → 擦除 → 写入 → 回读校验；任何一步失败都中止，不会半写。
- ArduPilot 的 `.apj` 校验较松，但 bootloader 仍检查长度与板卡；hex 形态则由地址记录决定写入位置。
- 只给文件系统镜像（squashfs/ext4）的题，改脚本比重刷固件省事：改 `etc/init.d/rcS` 重打包即可生效。
- squashfs 重打包要保持块大小与压缩算法一致（如 `-comp xz -b 131072`），否则刷进去挂不上。
- 若镜像尾部 16 字节与头部某字段互为 CRC 关系，说明加了完整性校验，先定位算法覆盖范围再改包。
- 校验点常见于三处：包封装（JSON）、引导（bootloader）、运行时（参数表段 CRC），绕过必须逐层来。
- 改固件前先做基线 diff：拿同版本官方包对比，能立刻看出出题人改了哪几个字节。
- 运行时参数表 CRC 只在加载时校验，改 `params.txt` 根本不触发它，这条路径通常最省事。
- 判据：改一个字节观察 CRC 是否变化可定位覆盖范围；不变说明该段未被校验，可直接改。
- bootloader 本身常是被忽略的目标：它负责校验却自身少签名，改它的比较分支通常比破解签名容易。
- 双镜像（bootloader + app）先确认擦除范围，只写 app 段不动引导区，反过来则会变砖。
- 判据：`binwalk` 见两段同架构 ARM 代码且第二段起始是合法向量表，说明是引导 + 应用的双段结构。

## 攻击链与解题流程

五步按"先定型、再取镜像、再定攻击面、最后验证"推进，任一步失败就退回上一步换路线，别在错基址上硬啃反汇编。

### Step 1：确认固件类型与加载基址

**目的**：把交付物归类为 PX4、ArduPilot 或通用 Cortex-M，并算出加载基址，避免反汇编整体错位。
**命令**：`file fw.bin; strings -n 6 fw.bin | grep -E 'PX4|ArduCopter|px4fmu|board_id'`
**失败分支**：若无命中，改看前 8 字节向量表；SP 落在 SRAM、第二项指向 flash 即按裸镜像处理，基址 `0x08000000`。

### Step 2：解封包取出原始镜像

**目的**：从 `.apj` 切出 bin 并记下 `board_id`、`image_size`、`image_crc`，作为后续重打包的基线。
**命令**：`python3 -c "d=open('fw.apj','rb').read(); j,img=d.split(b'\n',1); print(j[:200], len(img))"`
**失败分支**：若切出的长度比 `image_size` 多 1，说明分隔符后还有 `\r`，按 `\r\n` 再切一次。

### Step 3：定位参数元数据

**目的**：拿到参数名、类型、默认值，判断题目是"改值绕过检查"还是"从参数元数据里抠 flag"。
**命令**：`grep -abo 'px4_metadata' fw.bin` 拿到偏移后按 `param_info_s` 逐条解 17 字节名字。
**失败分支**：找不到魔数说明是 ArduPilot，改从 `@Param` 生成的结构体表或板级 pdef 描述入手。

### Step 4：解 MAVLink 或改启动脚本

**目的**：选一条最短路径——要么伪造地面站指令解锁，要么改 SD 卡脚本让固件自己在启动时动手。
**命令**：`python3 mavparse.py --pcap link.pcap --crc-extra mavlink_crc.json --dump COMMAND_LONG`
**失败分支**：CRC 全错先查 `crc_extra` 种子与 v2 截断补零；仍不对说明是私有方言，按 msgid 与长度反推字段。

### Step 5：改包、重算校验并验证

**目的**：把修改写回封包并通过三层校验，最后用日志或回包确认行为真的变了。
**命令**：`python3 repack_apj.py --in fw.apj --patch offset=0x1234:deadbeef --out out.apj`
**失败分支**：刷写到 100% 报错说明 JSON 的 size/CRC 未同步；bootloader 直接拒收则是 `board_id` 不匹配。

## 常见变体与绕过

- **裸 bin 无封包**：只给 flash 镜像没有 JSON 头；判据是偏移 0 即合法向量表且全文找不到 `0x0A` 分隔特征。
- **secure_boot 签名**：镜像尾带签名块、bootloader 验公钥；判据是尾部高熵且与头部无 CRC 关系，只能打 SITL 或改 bootloader。
- **ArduPilot hex 分段**：hex 含 bootloader 与 app 两段，直接反汇编会跨段；判据是地址记录在 `0x08000000` 与 `0x08020000` 之间跳变。
- **SD 卡覆盖后门**：不改固件只放 `etc/init.d/rcS`；判据是镜像里存在 `/fs/microsd/etc` 的检测与 source 逻辑。
- **MAVLink v2 签名流**：带 13 字节签名、伪造帧被拒；判据是 incompat 位 0 置 1 且每帧尾部固定多 13 字节。
- **参数表裁剪**：只保留少量参数、元数据魔数缺失；判据是参数名不成体系，需从结构体边界反推条目。
- **文件系统镜像替换**：只给 squashfs、要求改脚本；判据是 `hsqs` 魔数出现在镜像中段而非文件头。
- **私有方言**：msgid 不在标准表；判据是用标准 `crc_extra` 永远不匹配，需按长度与出现频率猜字段语义。

## 工具与脚本模板

下列命令按解题顺序排列，缩进形式保持清单可读：

    - `binwalk -e fw.bin`：先看是否含 squashfs/LZMA 段，`-e` 自动提取，别对几 MB 固件跑递归提取。
    - `strings -t x -n 5 fw.bin | grep -E 'MAV_|PX4_|ArduCopter|rcS|params'`：带偏移扫描，偏移就是回推结构的锚点。
    - `jq -R 'split("\u000a")[0] | fromjson' fw.apj`：解 `.apj` 首行 JSON，取 `board_id`/`image_size`/`summary`。
    - `python3 -c "d=open('fw.apj','rb').read(); open('fw.bin','wb').write(d.split(b'\n',1)[1])"`：按 `0x0A` 切出裸镜像。
    - `pymavlink` 的 `mavutil.mavlink_connection('udp:127.0.0.1:14550')`：连 SITL 收帧，`recv_match(type='HEARTBEAT')` 起手。
    - `mavproxy.py --master=udp:127.0.0.1:14550 --console`：交互发 `arm`/`param set`，验证脚本里的结论。
    - `objdump -D -b binary -m arm -M force-thumb --adjust-vma=0x08000000 fw.bin`：无符号表时的快速反汇编。
    - Ghidra 新建 Cortex-M 工程：语言选 `ARM:LE:32:Cortex`，基址填向量表地址，必须开 Thumb 否则全是错位指令。
    - `unsquashfs -d rootfs root.sqsh`：解文件系统，重点看 `etc/init.d/`、`etc/mixers/`、`params.txt`。
    - `mtd_debug read /dev/mtd0 0 0x100000 flash.bin`：从设备节点或整机镜像抠裸 flash 再分析。
    - QGC 的 Console/Application Output 日志留了每次升级的 `board_id` 与校验结果，比猜升级流程准。
    - `diff <(xxd official.bin) <(xxd given.bin)`：与官方同版本对比，直接定位出题人改动的字节区间。

```python
# 极简 MAVLink v1 切帧：只验起始字节与长度，够用于 CTF 快速定位
d = open('link.bin', 'rb').read()
i = 0
while i < len(d) - 8:
    if d[i] == 0xFE:
        n = d[i + 1]
        if i + 8 + n <= len(d):
            print(hex(i), 'msgid', d[i + 5], 'len', n)
            i += 8 + n
            continue
    i += 1
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `strings` 里搜不到参数名 | 参数元数据被裁剪或压缩进 `.px4_metadata` | 用 `px4_metadata` 魔数定位段首，按结构逐条解 |
| 解出的 MAVLink 帧 CRC 永远不对 | 漏喂 `crc_extra` 种子或未补 v2 截断的尾零 | 按消息定义表补 payload 到固定长度再算 CRC |
| Ghidra 反汇编满屏 undefined | 加载基址错，向量表其实在 `0x200` 偏移处 | 用 SP 与 Reset_Handler 两项反推基址再重建工程 |
| 改包后刷写在 100% 处报错 | `.apj` 的 `image_size`/`image_crc` 没同步 | 重算镜像 CRC 并同时改写 JSON 首行 |
| 参数改了重启又变回去 | SD 卡 `params.txt` 覆盖了 EEPROM 里的值 | 两处同改，或删卡让固件回落到默认值 |
| 解锁回 ACK 成功但电机不转 | 安全开关未闭合或 prearm 仍失败 | 读 `STATUSTEXT` 文本定位具体检查项 |

- 验证：切帧器输出的每个 msgid 都应能在标准表里查到，出现连续未知 msgid 说明偏移没对齐。
- 验证：改一个参数字节后重算的 CRC 必须同时改变；不变说明改在了未被覆盖的填充区。
- 验证：重打包后 `image_size` 必须等于实际写出的 bin 长度，差 1 就会在刷写末尾失败。
- 验证：基址正确时反汇编第一条应是压栈或跳转，若出现 `b.n` 自跳多半是基址偏了 `0x200`。
- 验证：脚本类改动要在日志里看到对应 `param set` 行，否则说明 SD 覆盖没生效。

## 进阶方向

- 如何从 `.px4_metadata` 段反推 `param_info_s` 的真实对齐与填充规则，并处理不同版本的版本号差异。
- MAVLink v2 签名的 timestamp 单调性与密钥分发，能否在只抓包的情况下判定签名是否真的启用。
- PX4 的 ROMFS 自研格式在缺少魔数时如何自动切段，能否用熵扫描替代人工回推。
- ArduPilot 的 `@Param` 到运行时结构体的生成链路，范围与单位字段在固件里是否保留。
- SITL 构建与真实固件的行为差异清单，哪些检查只在 SITL 被旁路、哪些仍然生效。
- 从 `.apj` 的 `git_identity` 反查上游版本并做官方 diff，如何自动化建立基线。
- 飞控 bootloader 的 secure_boot 绕过面：公钥存储位置、校验时机、回滚保护是否可降级。
- 文件系统镜像与固件双镜像并存时，启动顺序与覆盖优先级如何被参数或引脚改变。

## 参考来源

- MAVLink 开发者指南（帧格式、CRC_EXTRA 与消息定义）
- PX4 用户指南（参数参考、固件升级与 SD 卡配置）
- PX4 开发指南（启动脚本、ROMFS 与参数元数据）
- ArduPilot 开发文档（参数定义流程与 SITL 仿真）
- ARMv7-M 架构参考手册（向量表、异常模型与 Thumb 指令集）
- QGroundControl 用户指南（固件升级流程与日志位置）
