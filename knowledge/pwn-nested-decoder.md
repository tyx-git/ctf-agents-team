---
title: "CTF Pwn - 嵌套解码器"
categories: ["pwn"]
topics:
  - "层容器：魔数、深度、长度与密钥四类字段"
  - "长度自描述与终止符陷阱"
  - "层间写区间隔离与解码顺序"
  - "深度预算：头开销、递归栈与体积"
  - "通用容器与专用解码器的取舍"
signals:
  - "输入缓冲区极小（< 32 字节），单层放不下完整载荷"
  - "载荷解出来后仍是编码过的，需要再解一层"
  - "多阶段：第一阶段只负责把第二阶段读进来"
  - "层与层之间使用不同编码（异或、base64、压缩）"
  - "需要通用容器支持任意深度，而不是写死两层"
  - "解码器自身也需要被解码（解码器链条）"
  - "长度靠终止符判断，导致 0x00 被禁时整条链失效"
load_when: "当单层编码无法同时满足长度与字符集约束、需要设计层容器与解码顺序、或需要支持任意深度的嵌套载荷时加载本文"
---

# CTF Pwn - 嵌套解码器

> **适用版本**：Linux 6.12/6.18 LTS 与 7.x；Windows 10 22H2、Windows 11 23H2–26H2；x86-64 与 AArch64；pwntools 4.15.1；capstone 6.0.0-Alpha11
> **最后更新**：2026-12-14
> **覆盖**：多阶段载荷的层容器设计、长度自描述、解码顺序与深度预算
> **参考**：pwntools、Intel SDM、RFC 1951
> **边界**：本文只管「层与层之间的结构与顺序」；单层字节是否合法见 `pwn-shellcode-z3-constraints.md`；解码后要执行时见 `pwn-smc-self-decoder.md`；元字符约束见 `pwn-shellcode-meta-safe.md`

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

先判断「是不是真的需要分层」，再判断「层与层之间怎么交接」。绝大多数嵌套题其实是单层就能解决，只是长度算错了。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 可用缓冲区 < 32 字节 | 单层载荷物理上放不下 | 两阶段：先读入第二阶段，再跳转 |
| 解码后仍是明显编码过的字节 | 存在第二层，且第一层只是搬运 | 从第一层的输出直接推导第二层格式 |
| 输入里有固定魔数（4 字节） | 层容器有显式头 | 按魔数定位层表，先解析再解码 |
| 长度靠扫描 `\x00` 终止 | 该层不能容忍 0x00，且长度不可自描述 | 换成显式长度字段，否则链必然断 |
| 第二阶段长度未知 | 需要自描述长度或固定上限 | 优先 2 字节小端长度，其次固定 4KB 缓冲 |
| 解码器自身在数据段里 | 解码器也需要被解码（链条） | 先解出解码器，再让它解数据 |
| 层数随输入变化 | 深度是变量，需要循环而非展开 | 写成循环 + 深度计数，别写死两层 |
| 每层使用不同算法 | 需要一张层属性表（算法、密钥、长度） | 建表，按表驱动而不是硬编码 |
| 栈空间紧张 | 递归会爆栈 | 改成迭代，用同一块缓冲区原地解 |
| 崩溃在第 N 层之后 | 第 N-1 层的写区间越界覆盖了后续数据 | 打印每层的 `[base, base+len)` 核对 |
| 一层成功、两层失败 | 层间写区间重叠 | 强制每层只写自己的区间，验证地址不交叠 |

## 核心知识点

### 层容器的最小字段

- **魔数**：4 字节，用于确认「这里开始是容器」，而不是把任意数据当容器解析。CTF 里常用可打印魔数，便于塞进字符受限的入口。
- **深度**：1 字节即可（最多 255 层，实际远小于此）。深度必须可信，否则解析器会读到数据区当层表。
- **长度**：每层 2 字节小端最划算（单层上限 64KB），比 4 字节省一半头开销。
- **密钥**：每层 1 字节异或密钥足够；需要更强时改用 2 字节，但头开销翻倍。
- 四类字段合计 6 + 3×depth 字节；depth=4 时约 18 字节，这在 32 字节缓冲区里已经是奢侈，所以小缓冲区必须换「固定深度 + 隐式长度」的紧凑变体。

### 长度自描述与终止符陷阱

- 用终止符判断长度的层，等价于要求载荷里不能出现该终止符；当黑名单恰好包含 0x00 时，这条链在第一步就断了。
- 自描述长度的好处是可校验：解析器能算出「剩余字节数」，从而在越界前报错，而不是静默读到垃圾。
- 自描述长度的代价是头开销与「长度字段本身也要合法」：长度字段的两个字节同样落在字符受限入口的约束里。
- 折中：长度用「字符数」而非字节数表示（例如把长度编码成两个可打印字符），代价是解析时要做一次映射。

### 层间隔离：每层只写自己的区间

- 每层解码必须遵守「只写 `[base, base+len)`」：一旦越界，就改变了下一层要读的字节，表现为「第 N 层莫名其妙解出垃圾」。
- 最稳的布局是层与层**从外到内**顺序排列，每层解完原地覆盖自己的区间，后续层读的是更靠后的地址。
- 另一种布局是「全部解到同一块 scratch 缓冲区」，优点是写区间唯一、易验证，缺点是缓冲区要足够大。
- 无论哪种，都要在解析阶段就能打印出每层的 `[base, base+len)`，否则调试时只能靠猜。

### 解码顺序：逆序解码与正序解码

- 编码是「由内向外」套的：先有明文，再包第一层，再包第二层……所以解码必须**由外向内**，即逆序。
- 若把顺序搞反，第一层解出来的会是「还没被外层还原的字节」，表面看是乱码，实际是顺序错了。
- 判断顺序的快速方法：对最外层做一次解码，看输出是否以魔数开头；是则顺序正确，否则反过来。
- 多阶段题里「正序」也有用武之地：第一阶段解码器只负责把第二阶段读进内存，第二阶段才是真正逆序解容器的那个。

### 时效性：当前版本窗口与失效分层

- **可用**：显式长度头 + 逆序解码这套结构不依赖任何运行时特性，2026 年在 Linux 6.12/6.18 LTS 与 Windows 11 26H2 上行为一致，是跨平台最稳的选择。
- **可用**：pwntools 4.15.1 的 `pwnlib.util.packing`（`p16`/`p32`/`u16`）与 `cyclic` 仍是构造与验证层表的最短路径；不要手写字节拼接。
- **条件可用**：用压缩（RFC 1951 的 deflate）做最内层。压缩能显著降低体积，但需要目标侧有解压能力；仅当目标链接了 zlib 或你能自带解压器时成立。
- **条件可用**：`memfd_create` + 多阶段读取的「无文件」路线，受 `noexec` 挂载与 seccomp 限制（详见 `pwn-smc-self-decoder.md`）。
- **已封堵**：依赖 0x00 终止符判断长度的写法。现代字符串处理与字符受限入口普遍把 0x00 列为坏字符，这条链在 2026 年的主流题面上基本直接失效。
- **被谁取代**：固定深度 + 隐式长度的紧凑容器取代了「通用可变深度容器」在极小缓冲区场景里的地位；可变深度只在缓冲区充裕时才有意义。
- **版本锚点**：pwntools 4.15.1（2026-11-17）、capstone 6.0.0-Alpha11（2026-09-21）、Linux man-pages 6.20（2026-02-11）。

### 深度预算：头开销、递归栈与体积

- 头开销是 `6 + 3×depth` 字节；在 32 字节预算下，depth 最多 8 层就会把头吃光，实际可用层数通常 2–3。
- 递归实现每层占一帧栈，深度大时会爆栈；改成迭代 + 显式栈（或用同一缓冲区原地解）可以消掉这个风险。
- 体积不是线性的：每层至少加 3 字节头，且外层编码会再次膨胀内层（如 base64 把 3 字节变 4 字节）。两层 base64 就是 16/9 倍。
- 预算公式：`sum(每层头 3) + 明文长度 × 各层膨胀系数乘积 ≤ 可用空间`；先算这个不等式，再决定层数与算法。

## 攻击链与解题流程

### Step 1 —— 数层数，而不是猜层数。

**目的**：用可观测特征（魔数、熵、长度字段）确定真实层数，避免多解一层或少解一层。

**命令**：

```python
import math, collections
def entropy(b):
    c = collections.Counter(b)
    return -sum((n / len(b)) * math.log2(n / len(b)) for n in c.values())
for name, blob in [("raw", open("payload.bin", "rb").read())]:
    print(name, len(blob), round(entropy(blob), 3))
```

**失败分支**：熵接近 8 且无魔数，说明最外层是纯异或或压缩；改用已知明文（例如内层必然以魔数开头）做密钥恢复，而不是继续猜。

### Step 2 —— 建立层表。

**目的**：把「层」从概念变成可打印的数据结构，便于逐层核对。

**命令**：

```python
import struct
buf = open("payload.bin", "rb").read()
depth = buf[4]
off, table = 6, []
for _ in range(depth):
    ln, key = struct.unpack_from("<HB", buf, off); off += 3
    table.append((key, ln))
print("depth =", depth, "table =", table, "data_off =", off)
```

**失败分支**：`depth` 明显超出合理范围（例如 200），说明魔数位置判断错，或头不是这个格式；退回 Step 1 用已知明文重新定位。

### Step 3 —— 实现通用解码骨架（迭代，不递归）。

**目的**：用同一段代码支持任意深度，避免为每道题重写两层逻辑。

**命令**：

```python
def decode(buf, layers):
    """layers 由外向内；每层只写自己的区间。"""
    out = bytearray(buf)
    pos = 0
    for key, ln in layers:
        base = pos
        for i in range(ln):
            out[base + i] ^= key
        pos = base + ln
    return bytes(out)
```

**失败分支**：解出的字节明显乱码且熵仍高，说明顺序反了；把 `layers` 反转后重试，并观察首 4 字节是否变成魔数。

### Step 4 —— 验证长度不变量。

**目的**：在真正执行前就发现「层表长度之和 ≠ 实际数据长度」这类结构性错误。

**命令**：

```python
assert sum(ln for _, ln in table) + off == len(buf), "长度不变量被破坏"
# 逐层打印区间，人工核对是否交叠
p = off
for i, (key, ln) in enumerate(table):
    print(f"layer {i}: [{p:#06x}, {p + ln:#06x}) key={key:#04x}")
    p += ln
```

**失败分支**：断言失败，说明存在尾部填充或某层长度字段被写坏；把差值单独打印出来，通常能直接对上缺失的填充字节。

### Step 5 —— 回放与端到端核对。

**目的**：确认「解析 → 解码 → 校验」整条链在真实入口下仍然成立。

**命令**：

```bash
python3 layer_container.py payload.bin   # 解析 + 审计 + round-trip 断言
```

**失败分支**：本地通过但目标失败，检查入口是否对容器做了二次转义（转 `pwn-shellcode-meta-safe.md`），以及目标侧读取长度是否被 32 位截断。

## 常见变体与绕过

1. **两层固定容器**：最常见，第一层异或、第二层 base64；失效条件是总长度超出缓冲区。
2. **可变深度通用容器**：本文主线，头开销 `6 + 3×depth`；失效条件是缓冲区小于 20 字节。
3. **隐式深度**：不写深度字段，固定解 2 层；省 1 字节，代价是失去通用性。
4. **链式解码器**：每层解出的不是数据而是下一段解码器；失效条件是某层解码器体积超过缓冲区。
5. **原地解码**：所有层解到同一块 scratch，写区间唯一；失效条件是 scratch 小于最大中间结果。
6. **外层压缩**：最内层用 deflate，外层再套异或；失效条件是目标无解压能力。
7. **长度编码成可打印字符**：长度字段用两个 ASCII 字符表示，天然满足字符受限入口；失效条件是解析端不做映射。
8. **分阶段读取**：第一阶段只负责 `read` 第二阶段，容器解析在第二阶段做；失效条件是第一次 `read` 长度不可控。
9. **归零式层表**：层表在数据之后（尾部），从后往前解；失效条件是尾部被截断。
10. **自校验容器**：每层头带 1 字节 checksum，解完立即校验；代价是每层多 1 字节，但能把「解错」变成显式报错而不是后续崩溃。

## 工具与脚本模板

| 工具/命令 | 用途 |
| --- | --- |
| `python struct` | 层表的打包与解析，避免手写字节 |
| `pwntools p16/p32/u16` | 定长整数互转，比 struct 更短 |
| `xxd` | 逐字节核对层边界 |
| `binwalk` | 快速识别嵌套的压缩/归档头 |
| `file` | 判断某层输出是否变成已知格式 |
| `zlib` / `gzip` | 验证压缩层是否可解 |
| `capstone` | 解出的解码器片段做反汇编核对 |
| `qemu-x86_64` | 无目标环境时验证多阶段读取 |
| `gdb`（`watch`） | 监视层间写区间是否越界 |
| `python -m trace` | 跟踪解析器执行路径，定位层数错乱 |
| `radare2` / `rizin` | 对解出的二进制继续分析 |
| `ent` / 自写熵函数 | 判断某层是否仍是高熵数据 |

可直接运行的层容器实现与校验（只做结构 round-trip，不生成载荷）：

```python
#!/usr/bin/env python3
# layer_container.py —— 嵌套层容器的最小实现、解析与审计
import struct
import sys

MAGIC = b"PWNL"
BAD = set(b"\x00\x0a\x0d%&=")


def overhead(depth):
    """固定开销：魔数 4 + depth/reserved 2 + 每层 (u16 长度 + u8 密钥) 3。"""
    return 6 + 3 * depth


def build(layers):
    """layers 由外向内：[(key, blob), ...]；返回容器字节。"""
    body, table = b"", b""
    for key, blob in layers:
        body += blob
        table += struct.pack("<HB", len(blob), key)
    return MAGIC + struct.pack("<BB", len(layers), 0) + table + body


def parse(buf):
    """解析容器，返回 (层表, 数据区偏移, 数据区)。"""
    if buf[:4] != MAGIC:
        raise ValueError("magic 不匹配")
    depth = buf[4]
    off, layers = 6, []
    for _ in range(depth):
        ln, key = struct.unpack_from("<HB", buf, off)
        off += 3
        layers.append((key, ln))
    data = buf[off:]
    if sum(ln for _, ln in layers) != len(data):
        raise ValueError("长度不变量被破坏")
    return layers, off, data


def audit(layers, data):
    """逐层打印区间与坏字符命中情况。"""
    pos = 0
    for i, (key, ln) in enumerate(layers):
        chunk = data[pos:pos + ln]
        bad = sorted({hex(b) for b in chunk if b in BAD})
        print(f"layer {i}: [{pos:#06x}, {pos + ln:#06x}) key={key:#04x} "
              f"len={ln} bad={bad}")
        pos += ln


def rebuild(layers, data):
    """按层表把数据区重新拼回容器，用于 round-trip 断言。"""
    pos, out = 0, []
    for key, ln in layers:
        out.append((key, data[pos:pos + ln]))
        pos += ln
    return build(out)


def main(argv):
    path = argv[1] if len(argv) > 1 else None
    if path:
        buf = open(path, "rb").read()
    else:                                    # 无文件时用内置样例自测
        buf = build([(0x41, b"\x90\x91\x92"), (0x5a, b"hello!!"), (0x33, b"ABCD")])
    layers, off, data = parse(buf)
    print(f"depth={len(layers)} data_off={off:#x} size={len(buf)} "
          f"overhead={overhead(len(layers))}")
    audit(layers, data)
    assert rebuild(layers, data) == buf, "round-trip 失败"
    print("round-trip ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 第一层解出乱码 | 解码顺序反了（正序当逆序） | 反转层表重试，看首 4 字节是否变魔数 |
| 第 N 层解出垃圾且熵不降 | 上一层写越界覆盖了本层输入 | 打印每层 `[base, base+len)` 查交叠 |
| 层表长度之和与文件长度不等 | 尾部填充未计入或长度字段写坏 | 断言 `sum(len)+off == filesize` |
| 深度字段读到 200+ | 魔数位置判断错 | 用已知明文定位魔数，而非假定偏移 0 |
| 32 字节缓冲区放不下容器 | 头开销 `6+3×depth` 被忽略 | 先算 overhead，再决定深度 |
| 递归实现深链时爆栈 | 每层占一帧 | 改迭代 + 同一缓冲区原地解 |
| 两层 base64 后长度爆掉 | 膨胀系数相乘（16/9） | 用乘积公式预判，而非逐层试 |
| 本地解通、目标解不通 | 入口二次转义或长度被截断 | 抓目标侧原始字节，核对头 6 字节 |

## 进阶方向

- 设计「自校验层」：每层带 1 字节 checksum，把「解错」从后续崩溃提前成显式错误。
- 把层容器当成有限状态机：每层是一个 `(parse, transform)` 对，用表驱动替换 if/else 分支，天然支持任意深度。
- 研究极小缓冲区（< 32 字节）下的紧凑变体：隐式深度、单字节长度、密钥复用，把开销压到 4 字节以内。
- 压缩与加密的次序权衡：先压缩后加密体积更小，但解压需要额外代码；把两者当成本函数一起算。
- 与 SMC 合流：每层解完是否需要刷新指令缓存，取决于该层输出是否直接执行，把「可执行」做成层属性。
- 检测侧：高熵 + 多层头 + 固定魔数是可观测组合特征，可作为分析时反向定位层表的线索。

## 参考来源

- pwntools 4.15.1 文档 — 汇编与打包工具（访问于 2026-12-14）：https://docs.pwntools.com/en/stable/util/packing.html
- pwntools 4.15.1 文档 — pwnlib.encoders（访问于 2026-12-14）：https://docs.pwntools.com/en/stable/encoders.html
- RFC 1951 — DEFLATE Compressed Data Format Specification（压缩层格式）（访问于 2026-12-14）：https://www.rfc-editor.org/rfc/rfc1951.html
- Capstone 6.0.0-Alpha11 发布页（2026-09-21）（访问于 2026-12-14）：https://github.com/capstone-engine/capstone/releases/tag/6.0.0-Alpha11
- Linux man-pages — `memfd_create(2)`（多阶段无文件载体）（访问于 2026-12-14）：https://man7.org/linux/man-pages/man2/memfd_create.2.html
- Linux man-pages — `mmap(2)`（映射与长度语义）（访问于 2026-12-14）：https://man7.org/linux/man-pages/man2/mmap.2.html
- Intel 64 and IA-32 Architectures Software Developer's Manual（解码后的指令语义）（访问于 2026-12-14）：https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
