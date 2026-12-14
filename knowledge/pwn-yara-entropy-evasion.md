---
title: "CTF Pwn - YARA/熵/字符串规则规避"
categories: ["pwn"]
topics:
  - "YARA 的四个匹配面：字节串、统计量、结构、元数据"
  - "math 模块统计量的口径与阈值语义"
  - "全局熵与局部熵：熵的形状比数值重要"
  - "xor 修饰符与 StringMatchInstance 的明文恢复"
  - "评分式条件与多指标叠加的规避代价"
signals:
  - "规则集里出现 math.entropy、serial_correlation 或 monte_carlo_pi"
  - "规则用 xor 修饰符定义字符串，或使用 all of them"
  - "本地跑 yara -s 时命中位置集中在 payload 头部或字符串段"
  - "规则条件里有 filesize、section 名或节属性约束"
  - "题目给的扫描目标是活进程（yara TARGET 支持 pid）"
  - "同一份 payload 在 payload.bin 上命中、在载荷文件里不命中"
  - "规则集是开源签名库（signature-base 一类），需要逐条对照"
  - "规避后文件体积或可打印比例明显异常"
load_when: "当规则依赖熵、math 统计量、xor 字符串或文件结构，需要先判定命中面是字节串还是统计量，再决定拆分、编码还是重塑分布时加载本文"
---

# CTF Pwn - YARA/熵/字符串规则规避
> **适用版本**：YARA 4.2.0–4.6.0（2026-10-27 发布 4.6.0）；Windows 10 1809–11 24H2 与 Linux 通用
> **最后更新**：2026-12-14
> **覆盖**：YARA 规则的匹配面、math 模块统计量口径、熵塑形、字符串拆分与 xor 面，以及规避带来的副作用
> **参考**：YARA 4.6.0、yara-python、signature-base
> **边界**：本文只处理静态规则与进程规则的统计面；内存区域属性那一面见 `pwn-moneta-evasion.md`，模块一致性见 `pwn-image-mismatch-evasion.md`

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

YARA 与内存扫描器的最大差别：它没有「理解」能力，只有模式与数值。因此「被规则命中」永远可以拆成「命中了哪一类模式或哪一个数值」，而不是一个黑箱结论。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 规则条件含 `math.entropy(...) >= 7` | 你的数据被判为「接近随机」，通常来自加密或压缩 | 先量全局熵，再量 4KB 块熵，判断是整体随机还是局部随机 |
| 规则含 `serial_correlation(...) < 0.2` | 相邻字节几乎不相关，是加密/压缩的伴随特征 | 与熵一起看：只调一个指标通常不够 |
| 规则含 `0 of ($a*)` 或 `all of ($s*)` | 按字符串族做组合判断，单条字符串改名无效 | 拆族：让每组都无法凑齐 all 的条件 |
| 字符串带 `xor` 修饰符且规则命中 | 单字节 XOR 已被规则作者直接覆盖，甚至能反推明文 | 换多字节或位置相关密钥；只用单字节 XOR 等于没编码 |
| 命中 offset 全在文件头 | 命中的是 PE 结构（MZ、节表、导入表）而不是逻辑 | 改结构与导入面，别改 payload 字节 |
| 规则里出现 `filesize < 1024` 一类约束 | 规则在圈定小样本区间 | 填充或换载体，让体积落在规则之外 |
| 只在 `.bin` 上命中、放进 `.exe` 后不命中 | 规则依赖文件结构，负载被外壳改变了上下文 | 反过来利用：把命中串挪到结构不同但语义不变的位置 |
| 目标写成 pid 且命中 | 进程扫描规则，比较的是内存布局而非文件 | 换到「内存里长什么样」的视角，见区域类文档 |
| `yara -s` 输出里 `$s1` 命中但你找不到明文 | 该串是 xor 修饰符匹配，明文被编码过 | 用 yara-python 的 `plaintext()` 还原，确认命中的真实内容 |

两条补充判据：规则作者的阈值通常是「从样本里试出来的」，不是数学常数，所以同一份数据换一个签名库结论就可能相反；另外，`-s` 打印字符串会显著变慢，调试时用，验收时别用。

## 核心知识点

### 四个匹配面：字节串、统计量、结构、元数据

一条规则命中的东西，归根到底只有四类：

- **字节串**：`$a = { 4D 5A }`、文本串、带修饰符（`xor`、`wide`、`nocase`、`fullword`）的串。可精确规避，代价是改内容。
- **统计量**：`math.entropy`、`math.serial_correlation`、`math.monte_carlo_pi`、`math.mean`、`math.deviation`。它们只看数值，不看语义，所以「改语义不改分布」是无效的。
- **结构**：`filesize`、`uint16(0) == 0x5A4D`、节名、节数、入口点偏移、`pe` 模块的各种字段。可精确规避，代价是改布局。
- **元数据**：规则名、标签、`meta` 描述只影响报告，不影响匹配，但会影响「命中后告警的严重度」，比赛里常被忽略。

识别命中面是第一步，因为四类的解法互不通用：改字节、改分布、改布局，三种动作不能混。

### math 模块统计量的口径

math 模块 3.3.0 起提供，是「熵类规则」的底座。几个函数的语义必须分清：

- `math.entropy(offset, size)`：香农熵，单位 bit/byte，取值 0–8。文档示例阈值是 `>= 7`。
- `math.serial_correlation(offset, size)`：相邻字节的线性相关系数，取值 0–1，随机数据接近 0，文档示例阈值是 `< 0.2`。
- `math.monte_carlo_pi(offset, size)`：用字节序列估算 π 再算偏差，文档示例阈值是 `< 0.07`；它对小样本很敏感。
- `math.mean(offset, size)` 与 `math.deviation(offset, size, mean)`：均值与标准偏差，`math.MEAN_BYTES` 是常数 127.5。均匀随机字节相对 127.5 的标准偏差约 73.9（这是数学性质，不是规则阈值）。
- `math.in_range`、`math.max`/`math.min`（3.8.0）、`math.count`/`math.percentage`/`math.mode`（4.2.0）：用于把统计量组织成条件。

关键点：这些阈值是**示例**，不是规范。规则作者完全可以写 `>= 6.8` 或 `>= 7.4`，所以「刚好压到 6.999」这种做法很脆弱。

### 熵的形状：全局熵与局部熵

同一个全局熵可以来自完全不同的分布，规则作者知道这一点，所以现代规则常用分块：

- 全局熵高（接近 8）但块间方差小：整体是加密/压缩，典型。
- 全局熵高但块间方差大：只有部分块随机，常见于「壳 + 明文配置」或「部分编码的 payload」。
- 规则用 `math.entropy(offset, size)` 可以只量头部 N 字节或某个区段，量到哪就暴露哪。
- 塑形思路是让每块都落在「像正常代码/数据」的区间，而不是把整体拉到某个数字。
- 副作用：降低熵通常意味着引入规律性（重复字节、填充模式），而重复性本身会被 `serial_correlation`、`math.count` 或字节串规则抓到。两个指标是拉扯关系，不能同时压到「像正常二进制」之外。

### 字符串面：xor 修饰符与明文恢复

单字节 XOR 曾经是最省事的字符串隐藏方式，YARA 早就把它变成规则语言的一部分：

- `$s = "VirtualAlloc" xor` 表示「用任意单字节密钥 XOR 后的结果」。规则作者不需要知道密钥。
- yara-python 的 `StringMatchInstance`（4.3.0 起）直接给出 `offset`、`matched_data`、`xor_key`、`is_xor()` 与 `plaintext()`：命中后可以还原出明文。
- 也就是说，单字节 XOR 只是「让 `strings` 看不见」，对 YARA 几乎透明；而且一旦规则命中，攻击者用的密钥也会被打印出来。
- 有效方向是**多字节或位置相关**的编码（例如每字节用不同密钥、按偏移取密钥），这类编码不属于 `xor` 修饰符的语义范围。
- 但要注意：多字节编码会让熵上升，从而反向撞上统计量规则。这是本文最核心的取舍。

### 评分式条件与多指标叠加

4.1.0 引入 `math.to_number(bool)`，让规则可以打分：

- 形如 `math.to_number($a) * 60 + math.to_number($b) * 40 > 80` 的条件，意味着「不需要全中，只要加权过线」。
- 这打破了过去「消掉一条字符串就过」的直觉：你消掉权重 40 的那条，另一条 60 的仍然能独立过线。
- 规避策略因此从「逐个消」变成「先把权重最大的那条找出来」，再决定是否值得为一个 60 分的特征做结构性改动。
- 打分式规则也让「阈值」变得连续：多留一点余量比精确压线更可靠。

### 时效性：当前版本窗口与失效分层

- **math 模块 3.3.0 起**：熵与相关系数成为规则语言的一等公民，「加密 = 不可见」这条老经验从此失效。
- **4.1.0 起 `to_number`**：打分式条件普及，单点消除的效果被稀释。
- **4.2.0**：新增 `console` 模块（规则内打日志，便于调试）、`count`/`percentage`/`mode` 统计函数、CLI 的 `-z`（跳过超大文件），规则工程化程度提高。
- **4.3.0 起 `StringMatchInstance`**：`plaintext()`、`xor_key`、`is_xor()` 让单字节 XOR 的明文可被还原。结论：「单字节 XOR 隐藏字符串」在当前版本下应按已失效处理。
- **4.6.0（2026-10-27）**：当前版本；规则语法与 math 口径与 4.2/4.3 一致，本文数值以该版本为准。
- **当前分层**：字节串层「可精确改，成本最低」；xor 层「单字节已失效，多字节可用但抬高熵」；统计层「只能重塑分布，不能精确控制」；结构层「可改，但改布局会引入新的可疑项」。
- **被谁取代**：静态 `strings` 时代早已被规则语言取代；单字节 XOR 被 `xor` 修饰符取代；「把熵拉到 7.x 就安全」被分块熵与多指标组合取代。

## 攻击链与解题流程

规则类题目的正确起点是「先复现命中」，而不是先改 payload。没有命中就没有反馈，改什么都靠猜。

### Step 1：建立规则基线

**目的**：在本地用题目同一份规则跑出完整命中，确认规则集是否开源、版本是否一致。
**命令**：`yara -s -r rules/ target.bin`（`-s` 打印命中的字符串与偏移，`-r` 递归目录）
**失败分支**：若完全不命中而题目说会命中，先检查规则是否需要用 `yarac` 编译（`yara -C`），以及目标是不是目录而非单个文件。
**判据**：命中条目的字符串编号（`$s1`、`$a2`）必须能对应到规则文本，对应不上说明规则集被改过。

### Step 2：定位命中面

**目的**：把每条命中归到「字节串 / 统计量 / 结构 / 元数据」四类之一。
**命令**：`yara -s rules/ target.bin` 后看命中是否带字符串列表；不带字符串的命中一律按统计量或结构处理。
**失败分支**：若命中只给出规则名与 offset 而没有任何字符串，说明条件里只有数值或结构判断，直接跳到 Step 3 的统计面。
**判据**：每条命中都能写出「因为哪个字段/哪条字符串」；写不出就是还没定位。

### Step 3：按面改，不改语义

**目的**：用最小改动消掉命中，同时不引入新的可疑项。
**命令**：改完立刻重跑 Step 1；统计面用工具节的 `entropy_audit.py` 量化：`python entropy_audit.py target.bin`
**失败分支**：若消掉字符串命中后统计量命中出现，说明你把问题从「可见」换成了「随机」，需要重新平衡而不是继续加压。
**判据**：`-s` 输出里既没有字符串命中，`entropy_audit.py` 的各指标也都落在「像正常二进制」的区间。

### Step 4：复测覆盖不同扫描方式

**目的**：文件规则与进程规则是两套，必须分别过。
**命令**：`yara rules/ target.bin`、`yara -f rules/ payload.exe`（fast 模式，只报首个匹配）、以及针对活进程的 `yara rules/ <pid>`。
**失败分支**：若文件不命中而进程命中，说明规则里有内存形态判断（可执行区、PE 头位置），这类问题不属于规则工程，回到区域类文档。
**判据**：三种扫描方式都不命中，且 `-f` 与全量扫描结论一致。

### Step 5：副作用审计

**目的**：确认「通过规则」不是因为文件已经变得不像一个能用的载荷。
**命令**：`python entropy_audit.py target.bin` 看熵与可打印比例，`ls -l` 看体积，`dumpbin /headers` 看节布局。
**失败分支**：若体积或节布局已经离谱（例如为了压熵填了几十 KB 的 0xCC），说明规避手段本身成了新特征。
**判据**：体积、节数、可打印比例、熵四项都落在「普通二进制」的常见区间内，而不是某个指标的极端值。

## 常见变体与绕过

1. **单字节 XOR 字符串**：被 `xor` 修饰符覆盖，且能被 `plaintext()` 还原；失效条件是规则作者没开 xor 语义（很少见）。
2. **多字节/位置相关编码**：绕过 `xor` 修饰符，但抬高熵；失效条件是规则改用分块熵或相关系数。
3. **全局熵压线**：把整体熵降到 7 以下；失效条件是规则用 `math.entropy(offset, size)` 只看某一段。
4. **分块塑形**：让每 4 KB 块都落在正常区间；代价是引入重复模式，可能被 `count`/`mode` 类规则抓到。
5. **字符串拆分与运行时拼接**：把 `VirtualAlloc` 拆成两段再加偏移拼接；失效条件是规则用 `all of them` 组合短串。
6. **导入表规避**：不静态导入敏感 API，改为运行时解析；失效条件是规则直接查 PE 导入表或导出名。
7. **结构规整**：把载荷塞进一个结构完全正常的 PE；失效条件是规则用 `filesize`、节数或异常节名做漏斗。
8. **填充与体积控制**：把体积推离规则圈定的区间；失效条件是规则不设 `filesize` 约束。
9. **进程规则**：规则用 `yara <pid>` 扫内存；此时文件层规避无效，需要内存布局层面的处理。
10. **多规则叠加**：不同签名库对同一特征给出不同阈值；只能按最严格的那一版设计，而不是逐库调参。

## 工具与脚本模板

| 工具 | 用法要点 |
| --- | --- |
| `yara` | `-s` 打印命中字符串、`-f` fast、`-C` 用编译规则、`-r` 递归、`-z` 跳过超大文件（4.2.0） |
| `yarac` | 把规则编译成二进制，避免每次重解析；`yara -C` 加载 |
| `yara-python` | `rules.match(pid=…)` 扫活进程；`StringMatchInstance.plaintext()` 还原 xor 明文 |
| `pefile` | 解析节表、导入表，判断结构类规则在查什么 |
| `capstone` | 反汇编载荷，确认「代码段」与「数据段」的边界 |
| `Detect It Easy` | 图形化看熵与壳特征，快速判断是否已成「高熵块」 |
| `binwalk` | 看压缩/加密段的位置，与块熵结果对照 |
| `xxd` | 十六进制查看命中偏移附近的内容 |
| `signature-base` | 开源规则库，可用来对照「主流规则会怎么写」 |
| `yarGen` | 从样本生成规则，反向理解规则作者的取串逻辑 |
| `jq` | 处理 yara-python 导出的 JSON 结果，做批量回归 |

下面脚本用标准库复刻 math 模块的几个统计口径，直接告诉你「这份数据会撞哪些熵类阈值」。它只读输入，不写文件，适合放进每次改动后的回归。

```python
#!/usr/bin/env python3
# entropy_audit.py — 按 YARA math 模块口径量化一个 blob，预判会撞哪些统计规则
# 用法: python entropy_audit.py <file> [--block 4096]
# 依赖: 仅标准库；只读
import math
import sys

HIGH_ENTROPY = 7.0        # YARA 文档 math.entropy(0, filesize) >= 7 的示例阈值
LOW_SERIAL = 0.2          # math.serial_correlation 文档示例阈值
PRINTABLE_RATIO = 0.90    # 经验值，非规则阈值
UNIFORM_SD = 73.9         # 均匀随机字节相对 127.5 的标准差（数学性质）
MEAN_BYTES = 127.5        # 对应 math.MEAN_BYTES


def entropy(data):
    """香农熵，bit/byte，最大 8"""
    n = len(data)
    if not n:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def serial_correlation(data):
    """相邻字节的线性相关系数，随机数据接近 0（YARA 同形公式）"""
    n = len(data) - 1
    if n < 2:
        return 0.0
    sx = sum(data[i] for i in range(n))
    sy = sum(data[i + 1] for i in range(n))
    sxx = sum(data[i] * data[i] for i in range(n))
    sxy = sum(data[i] * data[i + 1] for i in range(n))
    denom = n * sxx - sx * sx
    if denom == 0:
        return 0.0
    return (n * sxy - sx * sy) / denom


def mean_and_deviation(data):
    """均值与相对 MEAN_BYTES 的标准偏差"""
    n = len(data)
    if not n:
        return 0.0, 0.0
    mean = sum(data) / n
    var = sum((b - MEAN_BYTES) ** 2 for b in data) / n
    return mean, math.sqrt(var)


def monte_carlo_pi(data):
    """用 6 字节一组估算 pi，返回 (估计值, 相对误差百分比)"""
    total = len(data) // 6
    if not total:
        return 0.0, 100.0
    inside = 0
    scale = float(0x1000000)
    for i in range(total):
        o = i * 6
        x = (data[o] << 16 | data[o + 1] << 8 | data[o + 2]) / scale
        y = (data[o + 3] << 16 | data[o + 4] << 8 | data[o + 5]) / scale
        if x * x + y * y <= 1.0:
            inside += 1
    est = 4.0 * inside / total
    return est, abs(est - math.pi) / math.pi * 100.0


def block_entropies(data, block):
    """按块切分后各块的熵，用于看「熵的形状」而不只是全局值"""
    return [entropy(data[i:i + block]) for i in range(0, len(data), block)]


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__ or "usage: entropy_audit.py <file> [--block 4096]")
        return 2
    block = 4096
    for a in sys.argv[1:]:
        if a.startswith("--block="):
            block = int(a.split("=", 1)[1], 0)
    data = open(args[0], "rb").read()

    h = entropy(data)
    sc = serial_correlation(data)
    mean, dev = mean_and_deviation(data)
    est, err = monte_carlo_pi(data[:1 << 20])
    blocks = block_entropies(data, block) or [0.0]
    printable = sum(1 for b in data if 0x20 <= b <= 0x7E) / max(len(data), 1)

    print(f"文件            : {args[0]}  ({len(data)} 字节)")
    print(f"全局熵          : {h:.3f} bit/byte   {'>= ' + str(HIGH_ENTROPY) + ' 会撞高熵规则' if h >= HIGH_ENTROPY else '低于示例阈值'}")
    print(f"块熵 min/max    : {min(blocks):.3f} / {max(blocks):.3f}  (块 {block} 字节，共 {len(blocks)} 块)")
    print(f"高熵块占比      : {sum(1 for b in blocks if b >= HIGH_ENTROPY) / len(blocks):.1%}")
    print(f"相邻相关系数    : {sc:.4f}   {'< ' + str(LOW_SERIAL) + ' 会撞随机性规则' if sc < LOW_SERIAL else '高于示例阈值'}")
    print(f"均值 / 标准偏差 : {mean:.1f} / {dev:.1f}（均匀随机约 {MEAN_BYTES} / {UNIFORM_SD}）")
    print(f"π 估计 / 误差   : {est:.4f} / {err:.3f}%")
    print(f"可打印占比      : {printable:.1%}  {'> 90% 更像字符串段' if printable > PRINTABLE_RATIO else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

注意：`monte_carlo_pi` 的误差口径是本脚本的实现，与 YARA 内部实现不完全等价；它适合用来判断「量级是否异常」，不适合用来精确复现某条规则的通过与否。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 消掉字符串后规则仍命中 | 规则是打分式（`to_number`）或统计量条件 | 看条件里有没有数字权重或 math 调用 |
| 单字节 XOR 后 `strings` 看不到，YARA 仍命中 | `xor` 修饰符本身就是为这种情况设计的 | 用 yara-python 打印 `xor_key` 与 `plaintext()` |
| 熵压到 7 以下仍命中 | 规则用分块熵或只量某一段 | 用脚本按 4 KB 块输出 min/max |
| 换签名库后结论反转 | 阈值是经验值，不同库不同 | 用两份规则集分别跑，按最严的结论设计 |
| `yara -s` 很慢 | `-s` 要打印每个命中的字符串与偏移 | 调试开 `-s`，验收关掉 |
| 规则加载报错 | 规则需要 `yarac` 编译后 `-C` 加载，或版本不兼容 | 先 `yara -C` 跑一次，看报错行号 |
| 进程扫描命中而文件扫描不命中 | 进程规则看内存布局（可执行区、PE 头位置） | 用 `yara rules/ <pid>` 复现，再换内存视角 |
| 规避后文件体积暴涨 | 为压熵做了大量填充或重排 | 与原始体积对比，超过数倍就要重新设计 |

## 进阶方向

- 规则工程的反向阅读：从 `signature-base` 里挑几十条规则，按「字节串 / 统计量 / 结构」分类，统计哪一类最多，能直观看出检测方的成本结构。
- 熵与壳的交叉：`Detect It Easy` 的熵图与本文脚本的块熵可以互相校验，用来判断「高熵是编码带来的还是压缩带来的」。
- 打分式规则可以用线性规划的思路应对：先枚举各条特征的权重，再选代价最小的一组消掉，而不是凭直觉改。
- 进程规则属于另一个面，与 `pwn-moneta-evasion.md` 的区域判定互补：前者看内容，后者看属性。
- 若题目给的是「自研规则引擎」，先确认它支持哪些修饰符与模块；不支持 `xor` 的实现会让单字节编码重新变得有效，但这类实现的分布统计往往更粗糙。

## 参考来源

1. [YARA 文档：math 模块](https://yara.readthedocs.io/en/stable/modules/math.html)（访问于 2026-12-14）
2. [YARA 文档：Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html)（访问于 2026-12-14）
3. [YARA 文档：Command-line interface](https://yara.readthedocs.io/en/stable/commandline.html)（访问于 2026-12-14）
4. [YARA 文档：yara-python](https://yara.readthedocs.io/en/stable/yarapython.html)（访问于 2026-12-14）
5. [YARA releases（4.6.0）](https://github.com/VirusTotal/yara/releases)（访问于 2026-12-14）
6. [signature-base 开源规则库](https://github.com/Neo23x0/signature-base)（访问于 2026-12-14）
7. [PE-sieve Wiki: 4.10. Detect obfuscated areas](https://github.com/hasherezade/pe-sieve/wiki/4.10.-Detect-obfuscated-areas-(obfusc))（访问于 2026-12-14）
8. [Moneta — live usermode memory analysis](https://github.com/forrest-orr/moneta)（访问于 2026-12-14）
