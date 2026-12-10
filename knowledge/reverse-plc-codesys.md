---
title: "CTF Reverse - PLC 与 CODESYS 工程：程序组织单元与在线逻辑"
categories: ["reverse"]
topics:
  - "CODESYS 工程与编译产物"
  - "IEC 61131-3 程序结构"
  - "在线下载与运行时"
  - "逻辑还原与校验点"
signals:
  - "附件是 .project/.library/.app 或 PLC 导出的 xml"
  - "题面提到 PLC/工业控制/IEC 61131"
  - "有 ST/LD/FBD 源码片段或梯形图截图"
  - "二进制里有 `CODESYS`/`3S` 相关字符串"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PLC 与 CODESYS 工程：程序组织单元与在线逻辑

> **适用版本**：CODESYS V3.x 工程、PLCopenXML 2.0/2.01 导出；容器格式与运行时端口行为需实测
> **最后更新**：2026-12-10
> **覆盖**：PLC 工程怎么拆、逻辑在哪、CTF 常见的校验点
> **参考**：CODESYS 官方文档与 PLCopen IEC 61131-3 规范入口

**与既有文章的分工**：本文只处理带工程语义的 PLC/CODESYS 目标；裸固件怎么切、怎么找文件系统见 `reverse-firmware-extraction.md`，带签名与分片的升级包怎么解见 `reverse-firmware-ota.md`。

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

**信号一：附件是工程容器**。后缀是 `.project` 或 `.library`，`file` 常报 data 或 Zip archive，而 IDE 能正常打开。先按容器剥层读出内部对象，不要直接上二进制反编译器。

**信号二：导出的是 PLCopenXML**。附件是 `.xml`，根元素含 `PLCopen`，内部有成排 `<pou>`、`<variable>`、`<body>`。这类目标逻辑基本裸奔，直接读 body 的语言标签即可。

**信号三：只有编译产物**。附件是 `*.app`、`*.compileinfo` 或设备 dump，`strings` 能搜到 `CODESYS`、`3S`、`Cmp` 字样。此时符号表与指令模式是主线索，变量名往往比代码好找。

**信号四：题面给 I/O 序列**。题面给"输入 X 得到 Y"的时序表，或一段按键/传感器日志。说明要按扫描周期逐拍模拟，而不是解一条静态表达式。

**信号五：只有梯形图截图**。附件是图片或 PDF，能看到触点、线圈与 rung 编号。只能人工转写为 ST，先还原拓扑，再补变量含义。

以上五条按命中顺序判断即可，不需要全部满足；同时命中两条时，以能直接拿到 POU 清单的那条为准。

Triage 决策（按序命中即停）：

1. 有 XML 导出 → 直接解析 `<pou>`，跳过剥层，跳到 Step 4。
2. 有 `.project`/`.library` → `file` 判型，能解压就剥层，找 `*.compileinfo` 与内嵌 XML。
3. 只有 `.app`/dump → 先按符号表恢复 POU 名与变量偏移，再读指令。
4. 已给 I/O 序列 → 先建扫描周期模型并写复刻脚本，再谈约束求解。
5. 只有截图 → 人工转写 ST 后进 Step 5，用序列反推隐藏常量。

## 核心知识点

### 1. 工程载体：容器、库与 PLCopenXML

`.project` 是 CODESYS 的专有工程容器，不同版本可能是 ZIP、复合文档或纯二进制，必须先 `file` 判型再剥层。`.library` 是已编译的库对象，通常与工程同源的元数据但代码已固化；`.compileinfo` 是编译期元数据，常为 XML，里面有设备型号、编译器版本与块清单。最省事的路径是让 IDE 导出 PLCopenXML——它是标准交换格式，POU 用 `<pou>` 包住，`<body>` 的语言标签（`ST`/`LD`/`FBD`）直接告诉你该用什么读法。

判型顺序固定为 `file` → 看魔数 → 试 `7z l`/`unzip -l` → 失败再 `binwalk`；反过来容易把私有容器误当压缩包，白跑一轮。

```xml
<pou name="Check" pouType="program">
  <interface><localVars><variable name="key">
    <type><INT/></type></variable></localVars></interface>
  <body><ST><![CDATA[ ok := key MOD 7 = 0; ]]></ST></body>
</pou>
```

失败分支：`file` 报 data 且 7z 列不出条目时，不要硬解私有容器，回到 IDE 导出或从设备侧取 `.app` 与符号信息。

### 2. IEC 61131-3 结构与任务入口

POU 分三类：`PROGRAM` 有静态实例、`FUNCTION_BLOCK` 可多实例、`FUNCTION` 无状态。变量按 `VAR`、`VAR_INPUT`、`VAR_OUTPUT`、`VAR_IN_OUT` 分段声明，段内默认初值就是运行时首拍的值。真正的入口不是名字像 main 的 POU，而是 Task 配置里绑定的 POU 或 FB 实例；Task 决定扫描周期与调用顺序，也决定哪些保持量跨周期生效。

```pascal
PROGRAM Main
VAR
    acc : INT;
END_VAR
VAR_INPUT
    x : BOOL;
END_VAR
acc := acc + 1;
END_PROGRAM
```

失败分支：找到 `PROGRAM` 但改它不影响输出时，检查 Task 绑定的是不是 FB 实例，或逻辑在另一个 Task 的调用闭包里。

### 3. 语言变体：ST、LD 与 FBD 的语义

ST 的 `MOD` 是取余，`DIV` 是整除；`AND`/`OR`/`XOR` 在 `BOOL` 上是逻辑运算，在整型上是按位运算，混用时类型由操作数决定。负数取余的符号随具体编译器实现，跨版本要实测。LD 把串联读成 `AND`、并联读成 `OR`、常闭读成 `NOT`；线圈 `-( )-` 是赋值，`-(S)-`/`-(R)-` 是置位/复位，跨扫描周期保持。FBD 按块引脚连线读，左侧输入右侧输出，取反引脚画小圆圈。

读 LD 时先给每个 rung 编号，再按"从左到右、从上到下"展开成表达式；rung 之间有跳转或标签时，先画控制流再补数据流。

```pascal
(* 串联=AND, 并联=OR, 常闭=NOT *)
q := i0 AND NOT i1;
lamp := (a OR b) AND NOT stop;
(* -(S)- / -(R)- 有记忆, 不能当组合逻辑 *)
run := (run OR start) AND NOT stop;
```

失败分支：把 SET/RESET 直接翻成组合表达式后，单拍对、序列错，说明漏了保持变量，需补一个跨周期状态。

### 4. 编译产物：.app、Application 与符号表

在线下载到设备的是编译后的中间码与数据段，工程里的 `Application` 对象对应设备上的一个应用实例。符号表把 POU 名、变量名映射到段内偏移，`Check__PRG` 这类名字常在字符串区可见；找到偏移后，运行时按偏移读写，不再需要名字。反推顺序是：先 `strings` 找符号，再按调用图与常量定位代码段，最后把指令序列写成伪 ST。

定位常量时优先看比较指令附近的立即数：校验逻辑通常表现为"输入变换后与常量比较"，这个常量往往就是 flag 变换后的结果。

```text
$ strings -n 4 Application.app | grep -E '(__PRG|__FB|__FUN)'
Check__PRG
Main__PRG
$ grep -aob 'Check__PRG' Application.app
```

失败分支：符号被剥干净时，先用常量池和错误串恢复候选名，再用交叉引用缩小范围，不要一上来就逐条读指令。

### 5. 运行时与协议：网关、Cmp 与下载流程

CODESYS V3 的在线链路通常先经网关（TCP 1217）协商通道，再转到设备侧在线端口（常见 11740）。运行时由一组 `Cmp` 组件分工：网关负责路由与认证，`CmpApp` 管应用装载与启停，`CmpSettings` 管参数读写。CTF 里不需要构造攻击流量，只需要把抓包中的块长度、序号、读写地址与工程侧编译产物逐项对照，就能判断哪段逻辑被下发、哪些变量被在线改写。

抓包侧只需三样东西：通道建立、块下发、变量读写；把这三段的长度与地址列成表，和工程侧的段表并排放，缺哪边补哪边。

```text
$ tcpdump -i any -n 'tcp port 1217 or tcp port 11740'
# 1217: 网关握手与通道协商; 11740: 设备在线通道
# 对照点: 抓包块长度/序号 <-> 工程编译产物的段表
# 登录后 CmpApp/CmpSettings 的读写, 逐条贴回 POU 变量
```

失败分支：端口被改或被 NAT 时，按握手特征串与报文长度规律识别，不要只盯默认端口。

### 6. CTF 实战：三步还原与最短验证

典型题面是"给你 PLC 工程或导出 xml，加一段 I/O 序列，还出 flag"。流程固定为三步：解工程拿到 POU 清单，找 Task 绑定的入口 POU（含其调用闭包），按扫描周期模拟 I/O。最短验证是用 Python 复刻 POU 的算术与保持量，拿题面序列逐拍比对；对上就缩小候选常量，对不上先怀疑周期与初值，而不是怀疑算术。

若只给输出不给输入，就把序列反过来当约束：未知量是隐藏常量与首拍初值，逐拍展开成方程组再解。

```python
def pou(key, i, acc=0):
    acc = (acc + i + key) & 0xFFFF
    return acc

seq = [3, 5, 8, 13]          # 题面给的 I/O 序列
obs = [0x1D, 0x22, 0x2A]     # 对应输出
for k in range(0x10000):
    if [pou(k, i) for i in seq][:len(obs)] == obs:
        print(hex(k)); break
```

失败分支：小范围暴力无解时，把 `key` 拆成多字节分别枚举，或改用 z3 把 `MOD`/位运算编码成约束。

## 攻击链与解题流程

五步按"先判型、再定位、后模拟"推进；任何一步已经拿到可直接计算的 ST，就可以提前收束到 Step 5。

### Step 1：判型与剥层

**目的**：确定附件是容器、XML 还是编译产物，选对后续路线。
**命令**：`file x.project`、`7z l x.project`、`strings -n 6 x.project | grep -Ei 'PLCopen|<pou'`。
**失败分支**：`file` 报 data 且 7z 列不出条目时，转 IDE 导出 PLCopenXML，或从设备侧取 `.app` 与符号表。

### Step 2：捞出 POU 与变量声明

**目的**：建立"名字 → 逻辑 → 变量类型"的索引，避免在无关块上耗时间。
**命令**：`grep -o '<pou name="[^"]*"' export.xml`、`grep -n '<localVars>' export.xml`。
**失败分支**：没有 XML 时用 `strings` 找 `__PRG`/`__FB` 符号；符号被剥则按常量与调用模式重建清单。

### Step 3：定位 Task 绑定的入口

**目的**：确定执行顺序与扫描周期，知道哪一拍读哪个输入。
**命令**：`grep -n '<task' export.xml`，看 `pouInstance` 与 `interval` 字段。
**失败分支**：绑定的是 FB 实例时，入口是 FB body 加实例初值；先把实例 DB 的初值表还原出来。

### Step 4：统一翻成 ST 或伪代码

**目的**：把 LD/FBD/ST 收敛成同一种可计算形式，标注保持量与边沿触发。
**命令**：`python3 extract_pou.py export.xml`，逐 POU 打印语言标签与 body。
**失败分支**：体量太大时只翻 Task 直接调用的 POU 及其闭包，其余等验证需要再补。

### Step 5：按扫描周期复刻并求解

**目的**：让复刻脚本逐拍跑出与题面一致的输出，从而反推隐藏常量或输入。
**命令**：`python3 sim.py --seq seq.txt --obs obs.txt`，先小范围暴力，再上 z3。
**失败分支**：序列对不上时，优先查定时器 tick、FB 保持值、首拍初始化这三个偏差来源。

## 常见变体与绕过

变体大多只是逻辑藏得更深或表达形式换了皮，处理原则仍是先拿 POU、再定入口、最后模拟。

- 只有梯形图截图：按 rung 从上到下转写，串联写 `AND`、并联写 `OR`、常闭写 `NOT`，先忽略注释文字。
- 逻辑藏在 FB 里：同一 body 被多个实例复用，实例初值不同；必须逐实例代入，不能只算一次。
- 状态机型 POU：把 `CASE step OF` 展开成状态转移表，`step` 本身是隐藏输入，要与 I/O 序列对齐。
- 定时器/计数器：`TON`/`CTU` 按扫描周期计数而非墙钟时间；先把序列离散成周期数。
- 符号被剥：先用常量池与字符串恢复候选名，再用调用图约束，最后才硬读指令流。
- 导出 xml 被裁剪：只剩 `<body>` 没有 `<interface>` 时，按变量首次引用顺序反推声明。

## 工具与脚本模板

下面三段覆盖剥层、提取与模拟，路径与文件名按题目改，段后一句说明输出怎么读。

    # 1) 判型与剥层
    file challenge.project && xxd challenge.project | head -n 2
    7z l challenge.project          # 能列条目就按 zip/复合文档继续
    binwalk challenge.project       # 不认得容器时看内嵌偏移
    strings -n 6 challenge.project | grep -Ei 'PLCopen|<pou|compileinfo'
    # 2) 从导出 xml 抓 POU 名、变量段与 body 语言
    grep -o '<pou name="[^"]*"' export.xml
    grep -c '<localVars>' export.xml

第二段逐 POU 打印 `pouType` 与 body 语言；`lang` 为 `ST` 可直接读，为 `LD`/`FBD` 就先转写：

    import xml.etree.ElementTree as ET
    root = ET.parse("export.xml").getroot()
    for pou in root.iter("pou"):
        name, kind = pou.get("name"), pou.get("pouType")
        body = pou.find("body")
        lang = body[0].tag if body is not None and len(body) else "?"
        text = (body[0].text or "").strip()
        print(f"[{kind}] {name} ({lang})")
        for ln in text.splitlines()[:8]:
            print("   ", ln.strip())

第三段是扫描骨架：`state` 存保持量，`cycles` 对应 Task 周期数，`pou` 返回新的 state：

    def scan(pou, inputs, cycles=1, state=None):
        """pou(state, inputs) -> new_state; cycles 为 Task 周期数"""
        state = {} if state is None else state
        for _ in range(cycles):
            state = pou(state, inputs)
        return state

三段的黏合点是变量名：剥层得到的 POU 名要能在提取结果和模拟脚本里对上，对不上就回补符号表。

## 易错点与验证

下表六条按出现频率排序，前两条几乎每道 PLC 题都会踩一次。

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `.project` 当纯 zip | unzip 报错但 IDE 能开 | 先 `file` 判型，非 zip 走 IDE 导出或 PLCopenXML |
| 把同名 PROGRAM 当入口 | 改了 POU 输出不变 | 查 Task 绑定与 FB 实例调用链 |
| 把整型 `AND` 当逻辑与 | 位运算结果与预期完全不符 | 整型按位、`BOOL` 才按逻辑，按操作数类型区分 |
| 忽略负数取余符号 | 边界输入差一 | 跨版本实测，或把域统一到正数 |
| SET/RESET 当组合逻辑 | 单拍对、多拍序列错 | 引入保持变量，按扫描周期更新 |
| 用墙钟时间跑定时器 | 序列节拍对不上 | 按扫描周期 tick 计数并按周期离散化 |

## 进阶方向

以下方向按投入产出排序，前两条最适合在比赛现场快速加分。

- 多任务与优先级：不同 Task 周期不同，共享变量要按临界区语义还原。
- OPC UA 信息模型：节点名与类型往往直接暴露 POU 组织，比抓包更省事。
- Cmp 组件边界：`CmpApp`/`CmpSettings` 的读写语义决定哪些变量可被在线改写。
- 真实设备与仿真差异：扫描抖动、掉电保持、首拍初值都会改变序列结果，需实测。
- 安全 PLC 的分层：安全程序与标准程序分开编译，校验点常藏在安全任务这一层。

## 参考来源

只列稳定入口，深链与具体版本页容易失效，需要时从这些入口再往下点。

1. CODESYS 官网（产品与文档总入口） — https://www.codesys.com/ （访问于 2026-12-10）
2. CODESYS Online Help（POU、Task 与在线帮助） — https://help.codesys.com/ （访问于 2026-12-10）
3. CODESYS Store（库与文档分发入口） — https://store.codesys.com/ （访问于 2026-12-10）
4. PLCopen 官网（IEC 61131-3 标准入口） — https://www.plcopen.org/ （访问于 2026-12-10）
5. WAGO 官网（控制器与 CODESYS 文档入口） — https://www.wago.com/ （访问于 2026-12-10）
6. Beckhoff Information System（IEC 61131-3 参考文档） — https://infosys.beckhoff.com/ （访问于 2026-12-10）
