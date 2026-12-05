---
title: WebAssembly 二进制逆向与反编译
categories: ["reverse"]
topics: ["wasm", "binary-format", "decompile", "leb128", "emscripten"]
signals: ["\0asm", "wasm2wat", "call_indirect", "name section", "wasm-decompile"]
load_when: 拿到 .wasm 文件、前端校验被 WebAssembly 接管，或需要把 wasm 还原成可读伪代码时加载。
---

# WebAssembly 二进制逆向与反编译

> **适用版本**：WebAssembly Core 1.0 / 2.0（bulk-memory、reference-types、multi-value 已并入 2.0）；WABT 1.0.36、Binaryen 119、Emscripten 3.1.74、wasmtime 27
> **最后更新**：2026-12-04
> **覆盖**：模块头与段框架、LEB128、类型/导入/函数/代码/数据段、指令编码与栈机语义、name 段与 sourceMappingURL、wat 文本、反编译工具链、混淆对抗
> **参考**：文末「参考来源」共 9 条，链接均于 2026-12-04 复核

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

**第一信号**：文件前 8 字节为 `00 61 73 6d 01 00 00 00`。magic 是字符串 `\0asm`（0x00 0x61 0x73 0x6D），version 为小端 uint32，规范只定义 1。`.wasm` 之外还要留意两类载体：JS 里 `Uint8Array([0,97,115,109,...])` 的字节数组，以及 base64 字符串（解码后首 4 字节为 `\0asm`，明文前缀是 `AGFzbQ`）[已验证]。

**5 分钟命令清单**（bash）：

```bash
file chall.wasm && xxd -l 16 chall.wasm       # 期望: 0061 736d 0100 0000
strings -a -n 4 chall.wasm | head -40         # 导出名 / 源码路径 / 断言文本
wasm-objdump -h chall.wasm                    # 段清单：id / name / size
wasm-objdump -x chall.wasm | head -80         # 类型、导入、导出、函数索引
wasm2wat --enable-all chall.wasm -o chall.wat && wc -l chall.wat
wasm-decompile chall.wasm -o chall.dcmp       # 伪 C 视图，先看 @export 函数
grep -c 'call_indirect\|br_table' chall.wat   # 混淆强度粗筛
```

**现象→推断表**：

| 现象 | 推断 | 依据 |
| --- | --- | --- |
| `strings` 出现 `env.emscripten_memcpy_big`、`__stack_pointer` | Emscripten 产物，优先找 `.wasm.map` 源映射 | 导入区 + 全局变量指纹 |
| 导出只有 `memory` 与 `_start`、导入 `wasi_snapshot_preview1` | WASI 可执行模块，可本地直接跑 | 导入模块名 |
| 单个大 `br_table` 加数十个只被间接调用的函数 | 控制流平坦化 + 函数表混淆 | 分发器结构 |
| 名称段缺失、函数全为 `$var0` | 已 strip，需自建函数索引表 | 无 id 0 custom 段 |
| `i64.const` 出现 64 位魔数并被反复异或 | 自写哈希/加密常量，重点跟数据流 | 立即数值域 |

## 核心知识点

### 1. 模块头与 13 个段（id 0–12）

模块 = 8 字节头 + 段的串接。每个段 = `1 字节 id` + `uleb128 载荷长度` + 载荷。除 custom（id 0）外，每个 id 最多出现一次且必须按 id 升序；custom 段可重复、可出现在任何位置 [已验证，规范明文]。

| id | 名称 | 内容 | 逆向价值 |
| --- | --- | --- | --- |
| 0 | custom | 段名字符串 + 任意字节 | 唯一可复现来源：name、`sourceMappingURL` |
| 1 | type | `vec<functype>`，每项 `0x60` 前缀 | 全部函数签名都在此 |
| 2 | import | 模块名、字段名、kind、描述 | 索引空间起点，决定 funcidx 偏移 |
| 3 | function | `vec<typeidx>` | 与 code 段一一对应 |
| 4 | table | 引用表（funcref/externref） | `call_indirect` 的跳板，混淆核心 |
| 5 | memory | limits（页，1 页 = 64 KiB） | 判断静态内存大小 |
| 6 | global | 全局变量与初始化表达式 | 栈指针、密钥常量 |
| 7 | export | 名字 + kind + 索引 | 逆向的真正入口 |
| 8 | start | funcidx | 实例化即执行，常藏反调试 |
| 9 | element | 表项初始化 | 函数表内容 → 解间接调用 |
| 10 | code | `vec<code>`，函数体 | 主战场 |
| 11 | data | 内存初始镜像 | 明文字符串、S-box |
| 12 | datacount | bulk-memory 新增 | 出现即用了 `memory.init` |

### 2. LEB128：长度与立即数的编码

- **无符号（uleb128）**：每字节低 7 位有效，最高位是续位。`42 → 2a`；`624485 → e5 8e 26`；段长度、vec 长度、索引全用它。
- **有符号（sleb128）**：高位按符号扩展。`-1 → 7f`；`-123456 → c0 bb 78`；`i32.const` 用它，最多 5 字节。
- 冗余编码合法但有上限：`80 80 80 80 00` 解码为 0 且仍占 5 字节，超过 `ceil(N/7)` 字节的编码验证器应拒绝 [需实测，各引擎对 overlong 容忍度不同]。
- **浮点立即数不做 LEB**：`0x43 f32.const` 后跟 4 字节小端 IEEE754，`0x44 f64.const` 后跟 8 字节，按 `struct` 直接解包即可。

### 3. 索引空间与 type/import/function/code 四段协同

- 函数索引空间 = **导入函数在前**，本地函数随后。所以 `call 3` 可能指向一个 `env.putchar`，而不是你自己数到的第 3 个函数体。
- type 段：`0x60` 表示 func，随后 `vec<valtype>` 参数、`vec<valtype>` 返回。值类型：`7f` i32、`7e` i64、`7d` f32、`7c` f64、`7b` v128、`70` funcref、`6f` externref。
- function 段第 i 项 = 第 i 个 code 条目的类型；两者条数不等即为畸形文件（本文脚本把这条断言写进了代码）。
- code 条目 = `size(u32)` + `locals` + 表达式 + `0x0b`。locals 是 `count valtype` 的向量，展开后局部索引接在参数之后：先参数（0..n-1），再按声明顺序编号。

### 4. 指令编码与栈机语义

| opcode | 助记符 | 立即数 | 语义 |
| --- | --- | --- | --- |
| `0x00` | unreachable | — | 陷入，混淆里常作默认分支 |
| `0x02/0x03/0x04` | block/loop/if | blocktype | 结构化跳转目标 |
| `0x0b` | end | — | 结束块或函数 |
| `0x0c/0x0d` | br/br_if | 相对深度 | 0 = 最内层块 |
| `0x0e` | br_table | `vec<depth>` + default | 分发器 / switch |
| `0x10/0x11` | call/call_indirect | funcidx / typeidx+tableidx | 直接 / 间接调用 |
| `0x20–0x22` | local.get/set/tee | idx | tee 赋值并保留栈顶 |
| `0x28/0x36` | i32.load/i32.store | align, offset（两个 uleb） | memarg 后即访存 |
| `0x41/0x43/0x44` | i32/f32/f64.const | sleb / 4B / 8B | 常量池 |
| `0x6a/0x6c/0x6e/0x73` | i32.add/mul/div_u/xor | — | 算法主干 |

blocktype 有三种形态：`0x40` 空、单字节值类型、或 s33 编码的 typeidx（多返回值）。操作数栈是隐式的，函数调用按签名弹压，所以手工反汇编时**必须先查 type 段拿签名**，否则 `call` 之后的栈高度会算错 [已验证]。

### 5. 内存模型与 data 段

- memory 段：`limits` = `0x00 min` 或 `0x01 min max`，单位是页；无 memory 段的模块只能用导入的内存。
- data 段三态：`0x00` → 隐式 memidx 0 + 偏移表达式；`0x01` → passive（配 `memory.init`）；`0x02` → 显式 memidx + 偏移表达式。
- 偏移表达式通常是 `i32.const N; end`，读 4 字节小端就是起始地址；把 data 载荷按此地址贴到内存镜像上，静态字符串就出来了。
- 用到 `memory.init`/`data.drop` 的模块必然带 id 12 的 datacount 段；看到 id 12 就是 bulk-memory 特征。

### 6. name 段、sourceMappingURL 与调试残留

- name 段是 custom 段的一种：载荷 = `name 字符串（vec<byte>）` + 子段序列，子段格式为 `subid(1B) + size(uleb) + 载荷`。`subid 1` = 函数名表（`vec<(funcidx, name)>`），`subid 2` = 局部名表。
- Emscripten 生产构建仍可能带 `sourceMappingURL` custom 段，内容是 `.wasm.map` 路径；把 map 里的 `sourcesContent` 解出来就是原始 C/C++ [已验证，前提是 map 被一起发布]。
- 其他残留：`producers`（编译器版本）、`target_features`（用到的扩展）、`linking`/`dylink.0`（动态链接元数据）。这些能反推构建命令，比函数体本身更快给出思路。

## 攻击链与解题流程

### Step 1 · 定性：确认是不是标准 wasm

- **目的**：排除「ELF 内嵌 wasm」「压缩/加密壳」「base64 载荷」三种伪装，确定 version 与体积。
- **命令**：

```bash
file chall.wasm; xxd -l 8 chall.wasm; ls -l chall.wasm
```

- **前提**：拿到原始字节且未被截断（体积应等于 8 + 各段大小之和）。
- **失败分支**：magic 不符 → 转「常见变体」的裁剪/内嵌小节；version ≠ 1 → 旧草案或人工构造，可按 1 解析但预期出现未知段 [仅推测]。

### Step 2 · 骨架优先：段表 + 导出表

- **目的**：先拿到「入口在哪、有几个函数、内存多大」，再决定读不读函数体。
- **命令**：

```bash
wasm-objdump -h chall.wasm
wasm-objdump -x chall.wasm | sed -n '1,120p'
```

- **前提**：段顺序合法；若段被人工打乱，`wasm-objdump` 可能报错而 python 解析器仍能跳过。
- **失败分支**：工具拒绝解析但 python 能过 → 用本文脚本兜底（见「最小可复现示例」），按 id/size 直接切。

### Step 3 · 反编译成可读形式

- **目的**：把栈机指令折叠成表达式树，让「比较 + 异或 + 查表」这类校验一目了然。
- **命令**：

```bash
wasm2wat --enable-all chall.wasm -o chall.wat
wasm-decompile chall.wasm -o chall.dcmp
wasm2c chall.wasm -o chall.c && gcc -O0 chall.c -o /dev/null 2>&1 | head
```

- **前提**：无自定义加密段；体积在数 MB 以内。
- **失败分支**：`wasm2wat` 报 `unexpected section` → 补 `--enable-all`；`wasm2c` 报缺 `wasm-rt.h` → 换 `wabt` 源码自带的 `wasm2c`，或放弃 C 路线直接读 wat。

### Step 4 · 定位校验函数并复现算法

- **目的**：把 `export` 里的 `check/verify/decrypt` 翻成 Python，跑通「输入 → 比较」全链路。
- **命令**：

```bash
grep -n 'export' chall.wat | head
grep -n 'i32.xor\|i32.eq\|i32.ne' chall.wat | head -30
```

- **前提**：已确定输入形态（从 `index.html` 调用点或导出名反推）。
- **失败分支**：逻辑依赖 memory 堆布局 → 改为逐条模拟栈，别读折叠后的 wat；依赖 `Date.now` 计时 → 见「常见变体」的时序反调试。

### Step 5 · 构造输入验证 / 直接跑通

- **目的**：用引擎真实执行，确认复现出的算法与原始一致，再回填 flag。
- **命令**：

```bash
wasm-interp --run-all-exports chall.wasm
wasmtime run --invoke check chall.wasm "test-input"
```

- **前提**：模块无环境依赖；有 `env.*` 导入时需自备 stub。
- **失败分支**：报 `unknown import` → 用 `wasm2wat` 加 `(import "env" "x" (func ...))` 的 wat stub，再 `wat2wasm` 重编后执行。

## 常见变体与绕过

- **控制流平坦化**：主循环 `loop` + `br_table` 分发，真实基本块被打散成 case。绕过：按 `br_table` 的深度向量恢复 CFG，再按数据依赖重排块。
- **间接调用表**：`table` + `element` 段把函数重排，`call_indirect` 只给表索引。绕过：先由 element 段得到 `index → funcidx` 映射，把 `call_indirect typeidx, 0` 静态化为 `call funcidx`。
- **字符串加密**：data 段密文，解密循环逐字节异或。绕过：在 wat 里找 `i32.load8_u` 与 `i32.xor` 的紧邻模式，直接 python 复算。
- **内嵌/裁剪**：base64（`AGFzbQ` 前缀）或 JS 里的 `Uint8Array` 数组。绕过：抽出数组后拼回 `bytes`；被截断的 wasm 按段表长度手工补齐。
- **时序反调试**：`performance.now()` 差值判定单步。绕过：定位 `start` 段里的检查函数，把 `br_if` 条件改成常量后 `wat2wasm` 重编。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| wabt（wasm2wat / wasm-objdump / wasm2c / wasm-interp） | 1.0.36 | 主力反编译与执行 | apt `wabt` 或 cmake 自建 |
| binaryen（wasm-dis / wasm-opt） | 119 | 结构查看、`-O0` 化简 | `wasm-opt --print` 也能反汇编 |
| wasm-decompile | 1.0.36 起内置 | 伪 C 视图 | 只读不写，别指望能重编 |
| wasm-tools | 1.219.1 | `print`/`objdump`/`validate` | Rust 实现，报错更细 |
| wasmtime | 27.0.0 | 执行 WASI / 裸模块 | `--invoke` 直接调函数 |
| python3 | 3.12 | 自写解析器 | 本文脚本零依赖 |

### 最小可复现示例

纯标准库的段框架解析器：内联一段 47 字节的最小模块（导出 `f: () -> i32`，返回 42，带 name 段），打印段列表并与函数段/代码段条数交叉校验。换真实文件时只需把 `bytes.fromhex(...)` 改成 `open("chall.wasm","rb").read()`。

```python
#!/usr/bin/env python3
# 纯标准库：解析 WASM 段框架，并交叉校验 function / code 段条数
import struct

MOD_HEX = (
    "0061736d01000000"            # magic(4B) + version=1(4B)
    "0105016000017f"              # id1 type    : () -> i32
    "03020100"                    # id3 function: [typeidx 0]
    "07050101660000"              # id7 export  : "f" -> func 0
    "0a06010400412a0b"            # id10 code   : i32.const 42 ; end
    "000b046e616d65010401000166"  # id0 custom  : "name" -> func 0 名 "f"
)
SECTION = {0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
           5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
           10: "code", 11: "data", 12: "datacount"}

def uleb(buf, pos):
    """无符号 LEB128 -> (值, 新偏移)"""
    val = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        val |= (byte & 0x7F) << shift
        if byte < 0x80:
            return val, pos
        shift += 7

blob = bytes.fromhex(MOD_HEX)
assert blob[:4] == b"\x00asm", "magic 不匹配"
version = struct.unpack("<I", blob[4:8])[0]
print("magic=ok version=%d total=%dB" % (version, len(blob)))

pos, idx, counts = 8, 0, {}
while pos < len(blob):
    sid = blob[pos]; pos += 1
    size, pos = uleb(blob, pos)          # 载荷长度也是 uleb128
    body = blob[pos:pos + size]
    name = SECTION.get(sid, "unknown")
    print("[%d] id=%-2d %-8s off=0x%02x size=%-2d %s"
          % (idx, sid, name, pos, size, body[:8].hex(" ")))
    if sid in (1, 3, 7, 10):
        counts[name], _ = uleb(body, 0)  # 段首即 vec 长度
    pos += size
    idx += 1

print("sections=%d" % idx)
for key in ("type", "function", "export", "code"):
    print("  %-8s count=%s" % (key, counts.get(key)))
assert counts["function"] == counts["code"], "函数段与代码段条数必须一致"
print("cross-check: function == code  ->  PASS")

# 期望输出:
# magic=ok version=1 total=47B
# [0] id=1  type     off=0x0a size=5  01 60 00 01 7f
# [1] id=3  function off=0x11 size=2  01 00
# [2] id=7  export   off=0x15 size=5  01 01 66 00 00
# [3] id=10 code     off=0x1c size=6  01 04 00 41 2a 0b
# [4] id=0  custom   off=0x24 size=11 04 6e 61 6d 65 01 04 01
# sections=5
#   type     count=1
#   function count=1
#   export   count=1
#   code     count=1
# cross-check: function == code  ->  PASS
```

需要高层对象模型时可用 lief，标准库替代就是上面那段：

```python
# needs: lief==0.16.1        # 标准库替代：上文 uleb + 段循环，零依赖
import lief
binary = lief.parse("chall.wasm")                      # lief.Wasm.Binary
print([(s.id, s.name, s.size) for s in binary.sections])  # 需实测
```

## 易错点与验证

| 现象 | 原因 | 验证 / 修正 |
| --- | --- | --- |
| 解析在第二个段就错位 | 把段载荷长度当成固定 4 字节 | 长度是 uleb128；用 `xxd -l 32` 与脚本输出逐个对偏移 |
| `call 5` 反汇编出完全不相关的签名 | 忘了导入函数占前若干个 funcidx | 用 `wasm-objdump -x` 的 import 条数先减掉 |
| 手工反汇编后栈高度对不上 | 未按 type 段签名弹压操作数 | 先查 `type[funcidx]`，`call` 前后栈差 = 参数数 - 返回数 |
| `wasm2wat` 报非法段序 | 文件被人工改过，段乱序或重复 | python 按 id/size 跳过即可，不必信任工具的顺序假设 |
| 明明有 data 段却读不到字符串 | 载荷被压缩/异或，或偏移不是 `i32.const` | 打印全部 data 段的 offset 表达式与熵值，别只看首段 |
| `name` 段解析出乱码 | 子段未按 `subid + size` 递进 | 段名先读 `vec<byte>` 长度，再进子段循环 |

## 进阶方向

- **符号执行**：把 wat 的栈机语义写成转移函数，用 Z3 解 `i32.eq` 分支直接求逆 —— 对纯算术校验最省时间。
- **结构化提升**：按 `block/loop/if` 嵌套深度重建 AST，把 `br` 深度翻成 `break/continue` 标签，产出接近 `wasm-decompile` 的伪代码。
- **类型恢复**：从 `i32.load offset` 的偏移聚类推断结构体布局，配合 `dylink` 元数据还原 C 结构名 [仅推测]。
- **混淆对抗**：识别 OLLVM 式 `br_table` 分发器与 MBA（mixed boolean-arithmetic）恒等式，先用 `wasm-opt -O3` 化简再读。

## 参考来源

1. [WebAssembly Specification — Binary Format](https://webassembly.github.io/spec/core/binary/index.html)
2. [WebAssembly Specification — Binary Modules（段顺序与 id 表）](https://webassembly.github.io/spec/core/binary/modules.html)
3. [WebAssembly Specification — Binary Instructions（操作码与立即数）](https://webassembly.github.io/spec/core/binary/instructions.html)
4. [WebAssembly Specification — Custom Sections / Name Section](https://webassembly.github.io/spec/core/appendix/custom.html)
5. [WebAssembly/wabt（wasm2wat / wasm-objdump / wasm2c / wasm-interp）](https://github.com/WebAssembly/wabt)
6. [wabt decompiler 文档（wasm-decompile 输出语义）](https://github.com/WebAssembly/wabt/blob/main/docs/decompiler.md)
7. [WebAssembly tool-conventions — Linking（dylink 元数据）](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md)
8. [Emscripten — Compiling to WebAssembly](https://emscripten.org/docs/compiling/WebAssembly.html)
9. [MDN — Understanding the WebAssembly text format](https://developer.mozilla.org/en-US/docs/WebAssembly/Understanding_the_text_format)

访问于 2026-12-04
