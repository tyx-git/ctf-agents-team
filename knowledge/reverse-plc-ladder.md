---
title: "CTF Reverse - PLC 程序：梯形图与工程文件逆向"
categories: ["reverse"]
topics:
  - "PLC 梯形图与结构化文本"
  - "IEC 61131-3 语言与数据模型"
  - "TIA Portal/RSLogix/CODESYS 工程文件"
  - "逻辑还原与寄存器映射"
signals:
  - "附件后缀为 .ap16/.acd/.project/.gxw/.pou/.scl/.st/.ld"
  - "解包后目录里有 POU、DataBlock、OB1 命名的条目"
  - "strings 命中 TON、CTU、MOVE、CONV、S7、Modbus 等助记符或协议字样"
  - "zip 内是 XML 或 SQLite：XML 含 PlcProgram/AddNetwork，SQLite 头为 `SQLite format 3`"
  - "题面给寄存器映射表、I/O 时序，或要求改写某个 M 位解锁"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PLC 程序：梯形图与工程文件逆向

> **适用版本**：TIA Portal V16–V19（`.ap16`–`.ap19`）、Studio 5000 的 `.L5X` 导出、CODESYS V3.x、GX Works2/3；格式细节随版本变化，需实测
> **最后更新**：2026-12-10
> **覆盖**：PLC 工程文件怎么剥层、梯形图与 ST 逻辑怎么还原、怎样用寄存器映射与在线协议验证
> **参考**：IEC 61131-3 规范、TIA Portal 与 Studio 5000 文档、matiec/Beremiz、OpenPLC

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

**信号一：工程文件整个给到手**。后缀是 `.ap16`/`.acd`/`.project`/`.gxw`，或者解出来目录平铺 `POU`、`DataBlock`、`OB1`。先 `file` 判型再按容器剥层，拿到块清单之前不要上反编译器。

**信号二：剥出来是 XML 或 SQLite**。`.L5X` 与 TIA 导出的 XML 用 `PlcProgram`、`AddNetwork`、`Rung` 标语言与梯级；`.project` 内层常见 `SQLite format 3` 头，`pou`/`variable` 表就是源码库。这两种结构可以直接读文本，不用猜指令。

**信号三：只剩二进制工程库或编译产物**。`strings` 能搜到 `TON`、`CTU`、`MOVE`、`CONV`、`S7`、`Modbus`，说明助记符表或协议栈还在；变量名、块名往往藏在常量池与注释表里，比指令流好找。

**信号四：题面强调 I/O 与寄存器**。给了 `%IW`/`%MW` 映射表、Modbus 地址表或一段输入输出序列，说明要按扫描周期逐拍模拟；静态表达式解不出跨周期的保持行为。

命中两条以上时，以能直接拿到块清单的那条为准；一条都不中，说明这不是工程文件题，回到固件或协议方向。

Triage 决策（按序命中即停）：

1. 能当 zip 解开 → `7z l` 看目录，找 `Blocks/` 与 XML，直接跳 Step 3。
2. 文件头是 `SQLite format 3` → `sqlite3 .tables`，查 `pou`/`variable`，跳 Step 4。
3. 私有二进制 → `binwalk -e` 找内嵌对象，再用 `strings` 恢复块名与变量名。
4. 只有源码导出（`.st`/`.scl`/`.pou`）→ 纯文本直接读，跳 Step 4。
5. 只有梯形图截图 → 人工按 rung 转写后进 Step 5。

## 核心知识点

### 1. IEC 61131-3 语言：LD、ST、FBD、SFC

LD 是梯级图：常开触点 `[ ]` 串联为 AND、并联为 OR，常闭 `[/]` 为 NOT，线圈 `( )` 赋值、`(S)`/`(R)` 置位复位，`TON`/`CTU` 这类功能块带实例与引脚。ST 是类 Pascal 文本，`IF`/`CASE`/`FOR` 控制流，`:=` 赋值，`MOD`/`DIV` 与 C 语义不同。FBD 按块引脚连线读，SFC 是步与转移组成的顺序状态机。变量按 `VAR_INPUT`/`VAR_OUTPUT`/`VAR`/`VAR_IN_OUT` 分段，`AT %IW0` 把变量绑到物理输入字，`AT %Q0.0` 绑输出位。

```pascal
FUNCTION_BLOCK Valve
VAR_INPUT  cmd, fb : BOOL; END_VAR
VAR_OUTPUT open : BOOL; END_VAR
VAR        err : BOOL; END_VAR
    open := cmd AND NOT err;
    err  := cmd AND NOT fb;   (* 静态量跨周期保持 *)
END_FUNCTION_BLOCK
```

判据：看 `<body>` 子元素标签或导出后缀区分语言；同名线圈在两个 rung 都出现就是双线圈，后写覆盖前写。

### 2. 数据模型：OB/FB/FC/DB 与 I/Q/M 寻址

OB 是入口（`OB1` 主循环、`OB100` 启动、`OB35` 定时中断），FB 有背景 DB 存静态变量，FC 无静态存储，DB 分全局与背景；`Retain`/`Non-Retain` 决定掉电后值是否保留。DB 内变量按声明顺序紧凑排布，BOOL 占字节内一位，改一个 BOOL 只动一位。I/Q/M 是三块过程映像区：`%M10.3` 是 M 区第 10 字节第 3 位，`%MW10` 是字（2 字节），`%MD10` 是双字（4 字节），`%MW10` 与 `%M10.0`–`%M11.7` 是同一片字节的两种读法。

    OB1            主循环，每个扫描周期执行一次
    OB100          暖启动初始化，只在首拍执行
    FB + 背景 DB   静态变量存实例 DB，跨周期保持
    FC             无静态存储，纯函数/纯逻辑
    DB 偏移        按声明顺序紧凑排布，BOOL 占字节内一位
    %M10.3/%MW10/%MD10   位/字(2B)/双字(4B)，同址可重叠解释

判据：改输入后输出不变时，先查是不是写到了背景 DB 的副本，而不是过程映像。

### 3. 工程文件格式：四种典型载体

| 平台 | 典型后缀 | 内部结构 | 定位点 |
|---|---|---|---|
| Siemens TIA Portal | `.ap16`/`.ap19`、`.zap16` | zip 或 SQLite 复合容器，内含 XML/`.db` 对象（版本相关） | `Blocks/`、`PlcProgram` |
| Rockwell Studio 5000 | `.L5X`（导出）、`.ACD`（工程） | L5X 为纯 XML，ACD 为私有二进制 | `<Routine>`、`<Rung>`、`<Tag>` |
| CODESYS / Beremiz | `.project`、`.st`/`.ld` 导出 | SQLite（`SQLite format 3`）或纯文本 | `pou`、`variable` 表 |
| Mitsubishi GX Works | `.gxw`/`.gx3` | 私有容器/二进制 | device 表、软元件注释 |

判据是"能解压先看目录、有 SQLite 头先 `.tables`、都不行再看魔术字节"。`.pou`/`.scl`/`.st`/`.ld` 多是源码导出，可直接当文本读；`.scl` 是 Siemens 的 ST 源，`.st` 是 CODESYS 风格 ST 源，语法接近但不完全等价。

版本差异同样要判：`.ap16` 只是 V16 的扩展名约定，`.zap16` 才是归档包；Studio 5000 的 `.L5X` 是纯文本导出，`.ACD` 需要原 IDE 才能完整打开；CODESYS 把工程、库、编译信息分开存，缺库时 body 能读但类型解析会不全。立项前先 `file` 加 `xxd -l 32` 各看一眼，再决定按哪种格式读。

### 4. 还原手段：XML、SQLite、二进制

XML 用 XPath 取 `<Rung>` 的 CDATA，TIA 解压后按 `Blocks/` 下对象逐个读；SQLite 直接 `sqlite3` 查表；二进制先 `binwalk -e` 找内嵌 zip/XML/数据库，再 `strings` 找变量名与块名。LD 转布尔：每个 rung 编号，串联 AND、并联 OR、常闭 NOT、线圈赋值，`(S)`/`(R)` 额外加一个跨周期状态。ST 可用 matiec 编译成 C，读生成代码或直接运行验证。

    unzip -o chal.ap16 -d tia/ && ls tia/
    xmllint --xpath '//Rung/text()' chal.L5X
    sqlite3 chal.project '.tables' '.dump pou'
    binwalk -e lib.gxw && strings -n 4 -a lib.gxw | grep -i 'TON|CTU|Modbus'
    iec2c check.st && sed -n '1,120p' POUS.c

判据：能拿到可读 ST 或 rung 文本就别碰指令流；只有二进制时才走符号恢复。

### 5. 运行时交互：Modbus、S7comm 与模拟器

三条路验证逻辑：Modbus TCP 读写保持寄存器/线圈改输入；S7comm 用 `Read Var`/`Write Var` 直接读写 DB；本地起模拟器（OpenPLC、ModbusPal）把工程跑起来。核心是建立"变量名 → 协议地址"的映射：PLC 侧 `%MW10` 常映射到保持寄存器 10 或 9，映射差一位就读错地址。改一个输入后读输出线圈，逐拍比对即可确认布尔链还原得对不对。

```python
from pymodbus.client import ModbusTcpClient
import snap7
mb = ModbusTcpClient("10.0.0.5", port=502); mb.connect()
mb.write_register(10, 1, slave=1)              # 改 %MW10，相当于改输入
print(mb.read_holding_registers(0, 4, slave=1).registers)
plc = snap7.client.Client(); plc.connect("10.0.0.5", 0, 1)
print(list(plc.db_read(1, 0, 8)))               # S7comm: DB1 前 8 字节
```

失败分支：写寄存器没反应时，先核从站号、0/1 基址与字序（word swap），再确认写的是过程映像还是 DB。

### 6. 常见题型与判据

- **判定链藏 flag**：一排比较指令或 `CASE step OF` 逐字符比较，把比较常量按顺序拼回明文。
- **CRC/校验和由 PLC 算**：算法在 ST 里，移植成 Python 后直接对候选输入算校验，不必逐位模拟。
- **寄存器映射表藏字符串**：每个寄存器存两字节 ASCII，按表偏移拼接；注意大小端与字序。
- **改某个 M 位解锁**：找到 `M10.3` 之类解锁位，用 Modbus 线圈或 S7 写位把它置 1，再读输出。
- **ST 算法移植**：注意 `INT` 是 16 位、`DINT` 是 32 位，溢出回绕与负数取余都按目标平台实现走。
- **定时器/计数器序列**：`TON`/`CTU` 按扫描周期计数，题面给的是拍数而不是墙钟秒数。
- **状态机与步序**：`CASE step OF` 或 SFC 的步号本身就是隐藏变量，要按转移条件反推每步的输入。

## 攻击链与解题流程

五步从判型推到在线验证；任何一步已经拿到可读 ST 或 XML rung，可以直接跳到 Step 4 或 Step 5。

### Step 1：判型与剥层

**目的**：确定是 XML、SQLite 还是私有二进制，选对读法。
**命令**：`file chal.ap16`、`7z l chal.ap16`、`binwalk chal.acd`、`xxd -l 16 chal.project`。
**失败分支**：`file` 只报 data 且 7z 列不出条目时，换 `binwalk -e` 找内嵌对象；仍不行就从设备侧导出 `.L5X` 或用 IDE 另存。

### Step 2：列块清单与入口

**目的**：找出 `OB1`/主任务绑定的 POU 及其调用闭包，排除库块与无用 FB。
**命令**：`grep -o '<pou name="[^"]*"' tia/Blocks/*`、`sqlite3 p.project '.dump pou' | grep -i name`。
**失败分支**：没有 XML/SQLite 时按 `strings` 里的 `__PRG`/`__FB` 符号恢复；符号被剥则用常量池交叉引用缩小范围。

### Step 3：还原变量与地址映射

**目的**：把符号名、DB 偏移、`%M`/`%MW` 地址对齐，后面才能按协议读写。
**命令**：`strings -n 4 chal.bin | grep -E 'M[0-9]+[.][0-7]|DB[0-9]+'`，再 `xxd` 对照偏移。
**失败分支**：地址对不上时优先怀疑字节序与 0/1 基址；DB 号与背景 DB 编号混淆也会差一位。

### Step 4：LD/ST 转可计算形式

**目的**：把梯级或 ST 统一成 Python/布尔表达式，标注保持量与边沿。
**命令**：`python3 rungs2bool.py chal.L5X`，逐 rung 打印 `rung_no`、线圈与表达式。
**失败分支**：出现 `(S)`/`(R)` 或 `TON` 时单拍对、序列错，补跨周期状态再跑。

### Step 5：模拟与在线验证

**目的**：用题面 I/O 序列或协议读写验证还原结果，定位隐藏常量。
**命令**：`python3 sim.py --seq in.txt --obs out.txt`；有设备时用 `pymodbus`/`snap7` 直接读写。
**失败分支**：序列对不上按"首拍初值 → 扫描周期 → 定时器 tick"顺序排查，不要先改算术。

## 常见变体与绕过

变体大多只是逻辑藏得更深或换了表达形式，处理原则仍是先拿块清单、再定入口、最后模拟。

- **只有梯形图截图**：按 rung 从上到下人工转写，串联 `AND`、并联 `OR`、常闭 `NOT`，先忽略注释与交叉引用。
- **逻辑全在 FB 里**：同一 body 多实例复用，实例 DB 初值不同；逐实例代入，不能只算一次。
- **工程被裁剪只剩 `.scl`/`.st` 导出**：没有变量段时按首次引用顺序反推类型，`BOOL` 与 `INT` 混用要从上下文猜。
- **双线圈与跳转**：同一线圈在多个 rung 出现时后写覆盖前写；有 `JMP`/`LBL` 时先画控制流再算数据流。
- **间接寻址**：`%MW[index]` 或指针型 DB 访问要用映射表还原，不能按静态偏移硬读。
- **校验和藏在 PLC 里**：把 ST 算法抄成 Python 比逆指令快，注意字长与回绕。
- **在线模式被禁用**：只能离线仿真时用 OpenPLC 加载 ST 复现，协议层验证改成本地回环。
- **XML 命名空间不同**：XPath 要带命名空间前缀，直接 `//Rung` 会取不到节点。

## 工具与脚本模板

五段覆盖剥层、读源码、梯级转布尔、在线读写与离线仿真；路径与文件名按题目改。

    # 1) 判型与剥层
    file chal.ap16 chal.acd chal.project chal.gxw
    7z l chal.ap16 | head -n 20          # zip: 找 Blocks/ 与 XML
    binwalk -e chal.acd                  # 私有二进制: 找内嵌 zip/SQLite
    xxd -l 32 chal.project               # 看是否 'SQLite format 3'

第二段按载体分别取源码；`xmllint` 对 `.L5X` 最省事，SQLite 先 `.tables` 再 `.dump`：

    # 2) 读源码: XML / SQLite / 二进制字符串
    unzip -o chal.ap16 -d tia/
    find tia -name '*.xml' | head
    xmllint --xpath '//Rung/text()' chal.L5X | head -n 40
    sqlite3 chal.project '.tables'
    sqlite3 chal.project 'select name from pou;'
    strings -n 4 -a chal.gxw | grep -Ei 'TON|CTU|MOVE|CONV|Modbus'

第三段把梯级里的指令与操作数拉平，输出可以手工串成 AND/OR/NOT：

    # 3) L5X 梯级转布尔表达式
    import re, sys
    xml = open(sys.argv[1], encoding="utf-8").read()
    for i, rung in enumerate(re.findall(r"<Rung[^>]*>(.*?)</Rung>", xml, re.S), 1):
        ops = re.findall(r"<(\w+)\s+Operand=\"([^\"]+)\"", rung)
        print(i, " ".join(f"{k}({v})" for k, v in ops))

第四段在线改写与回读；`pymodbus` 3.x 用 `slave=` 指定从站：

    # 4) 在线读写: Modbus 改输入, S7 读 DB
    from pymodbus.client import ModbusTcpClient
    c = ModbusTcpClient("127.0.0.1", port=502); c.connect()
    c.write_register(10, 1, slave=1)                    # 改 %MW10
    print(c.read_holding_registers(0, 4, slave=1).registers)
    import snap7; p = snap7.client.Client(); p.connect("127.0.0.1", 0, 1)
    print(list(p.db_read(1, 0, 8)))                     # DB1 前 8 字节

第五段做 ST 编译与离线仿真；没有真机时用它把序列跑出来：

    # 5) ST 编译与离线仿真
    iec2c check.st && sed -n '1,80p' POUS.c   # matiec 在当前目录生成 C
    # OpenPLC: 浏览器进 127.0.0.1:8080 上传 ST 程序
    # 起 runtime 后按周期读 %IW0 / 看 %QW0, 与题面序列逐拍比对

五段的黏合点是地址：`%MW10` 在 Modbus 侧常是保持寄存器 10 或 9，先读一遍基线再写，否则改错位置还以为逻辑还原错了。

## 易错点与验证

下表六条按出现频率排序，前两条几乎每道 PLC 工程题都会踩一次。

| 现象 | 原因 | 对策 |
|---|---|---|
| `unzip` 报错但 IDE 能打开 | 工程是私有容器而非 zip | 先 `file`/`xxd` 判型，再 `binwalk` 找内嵌对象 |
| 改了 POU 输出不变 | 入口不是它，或逻辑在 FB 实例里 | 查 Task/OB1 绑定与背景 DB 初值 |
| Modbus 写寄存器无反应 | 从站号、0/1 基址或字序不对 | 先读基线，再试从站号/基址/word swap 三种组合 |
| 单拍对、序列错 | 漏了 `(S)`/`(R)`、`TON`、`CTU` 的跨周期状态 | 显式引入状态变量并按扫描周期更新 |
| 整型运算结果异常 | `INT` 16 位、`DINT` 32 位，溢出会回绕 | 按目标类型掩码，负数取余按平台实测 |
| SQLite 里查不到逻辑 | 工程只存声明，body 在另一张表或对象里 | `.dump` 全库搜 `ST`/`LD` 关键字，别只看 `pou` 表 |

## 进阶方向

以下方向按投入产出排序，前两条最适合在比赛现场快速加分。

- PLCopenXML 批量解析：写通用转换器把 LD/FBD 统一成 ST，现场省掉手抄。
- 安全 PLC 与 F 块：安全程序单独编译，校验点常藏在安全任务与签名块里。
- 工业协议横向对照：S7comm、Modbus、EtherNet/IP、OPC UA 的地址模型决定从哪层读写最快。
- 运行时复现：把 OpenPLC/Beremiz 跑在容器里离线仿真，比找真机快得多。
- 符号恢复自动化：用常量池 + 调用图 + 交叉引用做半自动命名，减少人工读指令。

## 参考来源

只列稳定入口，深链与具体版本页容易失效，需要时从这些入口再往下点。

- IEC 61131-3 标准与规范入口（PLCopen 组织） — https://www.plcopen.org/ （访问于 2026-12-10）
- Siemens TIA Portal 产品文档与支持入口 — https://support.industry.siemens.com/ （访问于 2026-12-10）
- Rockwell Studio 5000/Logix 文档，`.L5X` 导出格式说明 — https://www.rockwellautomation.com/ （访问于 2026-12-10）
- CODESYS 官方文档与在线帮助 — https://www.codesys.com/ （访问于 2026-12-10）
- matiec/Beremiz：IEC 61131-3 开源编译器与 IDE — https://github.com/beremiz/matiec （访问于 2026-12-10）
- OpenPLC 开源运行时与 `pymodbus`/`python-snap7` 文档 — https://www.openplcproject.com/ 、https://pymodbus.readthedocs.io/ （访问于 2026-12-10）
