---
title: CTF Reverse - AI 模型文件逆向（ONNX / Safetensors / TFLite / PyTorch）
categories: ["reverse"]
topics:
  - ONNX ModelProto / GraphProto / TensorProto 字段级解析
  - Safetensors 头部 JSON 与 __metadata__ 藏匿
  - TFLite FlatBuffers 与 TFL3 魔数
  - PyTorch ZIP 归档与 pickle 反序列化风险
signals:
  - 附件后缀为 .onnx / .pb / .safetensors / .tflite / .pt / .pth / .pt2
  - 文件前 16 字节能读出 "onnx"、PK\x03\x04、或 offset 4 处的 "TFL3"
  - 十六进制里出现大段高熵裸字节，但紧邻可见 JSON 文本头
  - strings 命中 GraphProto、initializer、data.pkl、__metadata__
load_when: 题目给的是模型权重/图文件而不是可执行体，需要从权重、图结构或元数据里挖 flag 时。
---

# CTF Reverse - AI 模型文件逆向（ONNX / Safetensors / TFLite / PyTorch）

> **适用版本**：onnx 1.14–1.19、onnxruntime 1.17+、safetensors 0.4+、TensorFlow 2.15–2.19（TFLite schema v3）、torch 1.13–2.7
> **最后更新**：2026-12-08
> **覆盖**：ONNX protobuf 字段号与 TensorProto 裸字节、Safetensors 头部布局、TFLite FlatBuffers vtable、PyTorch legacy/new ZIP 归档、五类「模型藏 flag」手法
> **参考**：ONNX `docs/IR.md`、Hugging Face `safetensors` 仓库、TFLite `schema.fbs`、Python `pickletools` 文档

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

模型文件是「结构化容器 + 裸权重」的组合，逆向的第一目标是分清哪一层在承载信息：protobuf 的字段号与字符串、容器的 JSON 头、还是 `raw_data` 里的字节序列。先跑 `file`/`xxd`/`binwalk`，确认容器类型，再决定走 `onnx.load()` 的高层 API 还是手写 protobuf 解析。

| 题目特征 | 推断 |
| --- | --- |
| `xxd -l 64` 显示 `08 07 12 ...` 且中段有 `onnx`，无 `PK` 头 | 未压缩 ONNX protobuf，ModelProto 第 7 字段是 graph |
| 前 8 字节是一个小整数（如 `00 04 00 00 00 00 00 00`），紧跟 `{"` | Safetensors，8 字节 LE header 长度 + JSON |
| offset 4 处是 `54 46 4C 33`（`TFL3`） | TFLite FlatBuffer，offset 0 是 root table 的 u32 偏移 |
| `PK\x03\x04` 开头，解压后见 `data.pkl` / `data/0` / `version` | PyTorch 1.6+ 新 ZIP 序列化格式 |
| `PK\x03\x04` 开头，解压后见 `model.json` / `.data/` 目录 | PyTorch 2.6+ `.pt2`（torch.export）归档 |
| `tar` 头（`ustar`），内含 `*.pkl` + `*.data` | PyTorch 1.5 及更早的 legacy pickle 流，或自定义打包 |
| 字符串里有 `subgraph`、`operator_codes`、`FULLY_CONNECTED` | TFLite 的 schema 字段名残留 |
| 权重张量形状正常但某个 initializer 名字是乱码 | 名字即密文，常见 base64/hex 混排在 `name` 字段 |

Triage 时优先做三件事：`strings -n 6` 抓可见串、看文件尾部是否有 append 数据、把 `initializer`/tensor 名按字母序排一遍看异常项。注意 ONNX 的 `.pb` 与 TFLite 的 `.tflite` 都可能是 protobuf/FlatBuffer 的裸格式，没有压缩，直接 `xxd` 就能看到结构。

## 核心知识点

### ONNX：ModelProto 的顶层字段号

ONNX 是标准 protobuf，字段号稳定且必须按号读，不能按名字猜。`ModelProto` 关键字段：

| 字段号 | 名字 | 说明 |
| --- | --- | --- |
| 1 | `ir_version` | 常见 7/8/9/10；CTF 里可能被改小以触发旧解析器分支 |
| 2 | `producer_name` | 通常 `"pytorch"` / `"tf2onnx"` / `"onnxruntime"` |
| 3 | `producer_version` | 版本串，可被塞入可疑字符串 |
| 4 | `domain` | 默认空串 |
| 5 | `model_version` | int64 |
| 7 | `graph` | `GraphProto`，真正的内容 |
| 8 | `opset_import` | `OperatorSetIdProto`，含 `domain` 与 `version` |
| 14 | `metadata_props` | `StringStringEntryProto`，`key`/`value` 自由文本 |

`GraphProto`：`node = 1`、`name = 2`、`initializer = 5`、`doc_string = 10`、`input = 11`、`output = 12`、`value_info = 13`、`quantization_annotation = 14`、`sparse_initializer = 15`。

`NodeProto`：`input = 1`（repeated）、`output = 2`、`name = 3`、`op_type = 4`、`attribute = 5`、`doc_string = 6`、`domain = 7`。

`AttributeProto` 的字段号是乱序的，这一点很容易踩坑：`name = 1`、`f = 2`、`i = 3`、`s = 4`、`t = 5`（TensorProto）、`g = 6`（GraphProto）、`floats = 7`、`ints = 8`、`strings = 9`、`tensors = 10`、`graphs = 11`、`doc_string = 13`、`type = 20`、`ref_attr_name = 21`、`sparse_tensor = 22`。`type = 20` 与 `ref_attr_name = 21` 是后期追加的字段，用老 schema 解析会直接丢字段。

`s = 4` 是 UTF-8 字节串，`strings = 9` 是 repeated bytes——藏 base64 最常落在这两个位置。

### TensorProto 与 raw_data 的裸字节

`TensorProto`：`dims = 1`（repeated int64）、`data_type = 2`、`segment = 3`、`float_data = 4`（packed float）、`int32_data = 5`、`string_data = 6`、`int64_data = 7`、`name = 8`、`raw_data = 9`（bytes）、`double_data = 10`、`uint64_data = 11`、`external_data = 13`、`data_location = 14`。

`data_type` 枚举直接决定解码方式：

| 值 | 类型 | numpy dtype（小端） | 字节宽 |
| --- | --- | --- | --- |
| 1 | FLOAT | `<f4` | 4 |
| 2 | UINT8 | `u1` | 1 |
| 3 | INT8 | `i1` | 1 |
| 6 | INT32 | `<i4` | 4 |
| 7 | INT64 | `<i8` | 8 |
| 9 | BOOL | `u1` | 1 |
| 10 | FLOAT16 | `<f2` | 2 |
| 11 | DOUBLE | `<f8` | 8 |
| 16 | BFLOAT16 | 无原生 dtype | 2 |

`raw_data` 是 little-endian 裸字节，行主序展平；`dims` 给出形状，`numpy.frombuffer(raw, dtype).reshape(dims)` 就是张量本体。若 `data_location = 1`（EXTERNAL），权重在外部文件里，`external_data` 记录 `location` 与 `offset`/`length`——CTF 里常把 flag 藏在 `location` 指向的旁路文件。

`onnx.load()` + `onnx.helper.printable_graph(model.graph)` 一行就能 dump 出「节点 + 形状 + 属性」的可读文本，是最高性价比的入口；但它不打印 `raw_data`，也不打印 `metadata_props`。

### Safetensors：8 字节长度 + JSON + 数据区

布局硬性规定：

1. 前 8 字节是 **little-endian u64** 的 header 长度 `N`。
2. 接着 `N` 字节是 UTF-8 JSON；总长 `8 + N` 必须是 8 的倍数，不足时用 **空格** 补齐（JSON 允许尾随空白），所以直接 `json.loads` 不会失败。
3. 剩余部分是数据区，每个张量按 `data_offsets = [start, end]` 在数据区内的相对偏移切片。

header 是 `{"tensor_name": {"dtype": "F32", "shape": [..], "data_offsets": [s, e]}, ...}`，外加可选的 `"__metadata__": {"k": "v"}`。`__metadata__` 的值必须是字符串到字符串的映射，官方实现会拒绝非字符串值——但解析方往往不校验，所以这里既能藏明文 flag，也能藏 base64 后的密钥。

`dtype` 取值是字符串：`F64/F32/F16/BF16/I64/I32/I16/I8/U64/U32/U16/U8/BOOL/F8_E4M3/F8_E5M2`。没有 `data_offsets` 越界检查的第三方解析器可以被构造的 header 打崩，这也是 CTF 里「解析器 pwn」的常见入口。

20 行 Python 就能完整拆包，不需要 `safetensors` 库。

### TFLite：FlatBuffers 与 TFL3

TFLite 是 FlatBuffers 序列化，文件头不是魔数开头：offset 0 是 **u32 root table 偏移**，offset 4–7 才是文件标识 `TFL3`（`54 46 4C 33`）。FlatBuffers 的表结构靠 vtable 间接寻址：

- 表首 4 字节是有符号偏移 `soffset`，`vtable = table_pos - soffset`。
- vtable 开头是 `u16 vtable_size`、`u16 table_size`，随后每个字段一个 `u16 offset`（0 表示缺省）。
- `Model` 字段：`version = 1`（常见 3）、`operator_codes = 2`、`subgraphs = 3`、`description = 4`、`buffers = 5`、`metadata_buffer = 6`、`metadata = 7`、`signature_defs = 8`。
- `SubGraph`：`tensors = 1`、`inputs = 2`、`outputs = 3`、`operators = 4`、`name = 5`。
- `Tensor`：`shape = 1`、`type = 2`、`buffer = 3`、`name = 4`、`quantization = 5`。
- `Buffer`：`data = 1`（`[ubyte]`，权重裸字节）。
- `OperatorCode`：`deprecated_builtin_code = 1`、`custom_code = 2`、`version = 3`、`builtin_code = 4`。

`custom_code` 是字符串，`CUSTOM = 32` 的算子把语义交给外部 delegate，CTF 常在这里放 `"flag_decoder"` 之类的名字暗示解法。

### PyTorch：ZIP 归档与 pickle 执行风险

1.6+ 的默认序列化是一个 ZIP：

```
archive/
  data.pkl        # pickle 流，存张量元数据与重建指令
  data/0, data/1  # 每个张量的裸字节
  version         # "3\n"
  byteorder       # "little"
```

`data.pkl` 的 opcode 里会出现 `GLOBAL`（导入 `torch._utils._rebuild_tensor_v2`）、`BINPERSID`（按 persistent id 取 `data/N`）。**不要用 `torch.load` 打开不可信文件**：它走 `pickle.load`，`GLOBAL` + `REDUCE` 即可任意代码执行。即使 `weights_only=True`，2.5.1 及更早仍存在绕过（CVE-2025-32434），2.6 起默认值才改为 `True`。

静态看用 `pickletools.dis(data.pkl)`：只反汇编不执行，能直接读出所有 `GLOBAL`、字符串常量和 `BINPERSID` 的张量键。legacy 格式（1.5 及更早）是纯 pickle 流，没有 ZIP 外壳，`pickletools.dis` 一样适用。

2.6+ 的 `.pt2` 是 `torch.export` 归档：ZIP 内含 `version`、`model.json`（图与算子）、`.data/` 外部权重。`model.json` 是明文 JSON，节点里带 `target`（ATen 算子名）与 `inputs`，比 pickle 好读得多。

### 模型即解密器：forward 作为一步运算

当静态提取只得到「看似随机」的权重时，考虑模型本身就是解密程序：把密文塞进输入张量，跑一次 `session.run()`，输出再做 `xor`/取整/阈值化。典型形态是「输入 32 字节 → 若干 `MatMul` + `Add` + `Relu` → 输出 32 字节」，等价于一个可逆（或近似可逆）的线性变换。

判断依据：`graph.input` 的最后一维恰好等于 flag 长度、输出形状与输入一致、`initializer` 里存在单位矩阵附近的权重。此时不需要理解全部算子，只要保证输入 dtype 与 shape 对齐即可。

## 攻击链与解题流程

### Step 1：容器指纹与字符串收割

> **目的**：在不装载任何库的前提下确定格式，并抓到第一批可疑串。
> **命令**：`file challenge.bin; xxd -l 64 challenge.bin; strings -n 6 challenge.bin | head -50`
> **失败分支**：若 `file` 只报 `data`，改看 offset 4 是否有 `TFL3`、前 8 字节是否像长度；若整体高熵无结构，先 `binwalk` 找内嵌 ZIP/gzip。

### Step 2：按格式走高层 API

> **目的**：用官方 loader 拿到图/张量对象，避免手写解析出错。
> **命令**：`python -c "import onnx;m=onnx.load('a.onnx');onnx.helper.printable_graph(m.graph)"`
> **失败分支**：`onnx.load` 报 `DecodeError` 说明字段被裁剪或魔数被改，退回 Step 3 手写 protobuf；Safetensors 不需要库，直接读 8 字节长度。

### Step 3：元数据与名字优先

> **目的**：flag 在 `metadata_props`、`__metadata__`、`initializer.name`、`custom_code` 的概率远高于权重。
> **命令**：`for p in m.metadata_props: print(p.key, p.value)`；Safetensors 打印 `hdr['__metadata__']`。
> **失败分支**：全部为空则把所有权重名按长度排序，异常短名/异常长名单独看。

### Step 4：裸字节层扫描

> **目的**：在 `raw_data`/`data/N`/`Buffer.data` 里找明文、LSB、xor 掩码。
> **命令**：遍历 `initializer`，按 `data_type` 解码后统计字节分布，同时直接对 `raw_data` 做可见字符过滤。
> **失败分支**：若字节均匀分布，转 LSB 提取（每个 float32 的最低位拼位流），或对整段做单字节 xor 爆破并看 `flag{`/`CTF{` 命中。

### Step 5：动态执行验证

> **目的**：确认模型语义，或把模型当作解密函数。
> **命令**：`onnxruntime.InferenceSession(path).run(None, {input_name: arr})`。
> **失败分支**：算子不支持（自定义 op / 新 opset）时改用 `onnx.reference.ReferenceEvaluator`，仍失败则按节点手工实现 `MatMul`/`Add`。

### Step 6：拼装与提交

> **目的**：把碎片串成完整 flag，并校验长度/字符集与题目描述一致。
> **命令**：`python -c "print(bytes(x).decode())"`，必要时按题目给的 `flag{...}` 模板对齐。
> **失败分支**：若解出的是中间密钥，回到 Step 4 用它 xor 权重区；若是哈希，检查是否还需一次 `md5`/`sha256` 截断。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| metadata 藏 flag | `metadata_props` 非空 | 直接读 `key`/`value` | 最基础，先查再谈别的 |
| initializer 名即密文 | 名字含 `=`/非 ASCII | base64 拼接后解码 | 名字顺序可能被打乱 |
| 权重 LSB stego | 张量值集中在 0/1 附近 | 取 float32 最低位拼字节 | 需先确认是 IEEE754 位模式 |
| 单字节 xor 掩码 | 全文件字节分布偏向某值 | 对 `raw_data` 做 0–255 爆破 | 命中 `flag{` 即停 |
| 自定义 op 携带数据 | `op_type` 不在标准集 | 读 `attribute.s`/`strings` | opset 里会声明自定义 domain |
| 外部权重旁路 | `data_location=1` | 按 `external_data.location` 找文件 | 常与目录穿越组合 |
| 模型即解密器 | 输入输出同形状 | `InferenceSession.run` 后 xor | 权重近似单位矩阵 |
| Safetensors 头伪造 | header 长度异常大/小 | 手工切 JSON 与数据区 | 用空格补齐是合法行为 |
| TFLite `Buffer.data` 明文 | `custom_code` 指向解码器 | 直接扫 `Buffer` 段 | 权重可能未量化 |
| `.pt2` 的 `model.json` 明文 | ZIP 内有 `model.json` | 读 `target` + 常量 | 2.6+ 才有 |
| pickle 反序列化 RCE | `data.pkl` 含 `GLOBAL` | `pickletools.dis` 静态看 | 切勿 `torch.load` 未审文件 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| `onnx` | 1.16+ | `load` / `printable_graph` / `numpy_helper` |
| `onnxruntime` | 1.17+ | 动态执行、算子覆盖检查 |
| `netron` | 7.x | 图形化看 ONNX/TFLite 图结构 |
| `flatc` | 23.x+ | 按 `schema.fbs` 把 TFLite 转 JSON |
| `pickletools`（标准库） | Python 3.8+ | `dis()` 静态反汇编 `data.pkl` |
| `zipfile`（标准库） | 任意 | 列 PyTorch 归档成员 |
| `numpy` | 1.24+ | `frombuffer` 解码 `raw_data` |
| `binwalk` | 2.3+ | 找内嵌 ZIP/gzip/外部权重 |

第一段：ONNX 全量导出（元数据 + 图 + 权重量化统计 + 可见串扫描）。

```python
import onnx, numpy as np
from onnx import numpy_helper

DT = {1: "<f4", 2: "u1", 3: "i1", 6: "<i4", 7: "<i8",
      9: "u1", 10: "<f2", 11: "<f8"}

m = onnx.load("challenge.onnx")
print("ir", m.ir_version, "producer", m.producer_name, m.producer_version)
for p in m.metadata_props:
    print("META", repr(p.key), "=", repr(p.value))

for n in m.graph.node:
    if n.op_type not in {"Conv", "MatMul", "Add", "Relu", "Reshape"}:
        print("NODE", n.op_type, n.name, list(n.input), list(n.output))
        for a in n.attribute:
            print("  ATTR", a.name, "s=", a.s[:64], "i=", a.i, "ints=", list(a.ints))

for t in m.graph.initializer:
    arr = numpy_helper.to_array(t)
    raw = t.raw_data
    if not raw and arr.size == 0:
        continue
    printable = bytes(b for b in raw if 32 <= b < 127)[:80]
    print(t.name, t.data_type, list(t.dims), "min/max",
          float(arr.min()) if arr.size else 0, float(arr.max()) if arr.size else 0,
          "ascii=", printable)
```

第二段：从任意张量里抽 LSB 与可见串（float32 / uint8 双路径）。

```python
import numpy as np

def lsb_bytes(raw, dtype="<f4", out_bits=8):
    v = np.frombuffer(raw, dtype=dtype).view(np.uint32)
    bits = (v & 1).astype(np.uint8)
    n = len(bits) // out_bits * out_bits
    packed = np.packbits(bits[:n].reshape(-1, out_bits)[:, ::-1].reshape(-1))
    out = packed.tobytes()
    return bytes(b for b in out if b != 0)

def xor_scan(raw):
    for k in range(256):
        s = bytes(b ^ k for b in raw[:4096])
        if b"flag{" in s or b"CTF{" in s:
            print("xor key", hex(k), s[:80])
            return k
```

第三段：Safetensors 20 行拆包（含 `__metadata__`）。

```python
import json, struct

def st_tensors(path):
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        hdr = json.loads(f.read(n))
        base = 8 + n
        meta = hdr.pop("__metadata__", {})
        print("META", meta)
        for name, info in hdr.items():
            s, e = info["data_offsets"]
            f.seek(base + s)
            yield name, info["dtype"], info["shape"], f.read(e - s)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 protobuf 字段号当顺序读 | 解析出乱码 op_type | 用 `onnx.load` 回读并比对 `ir_version` |
| 误判 `AttributeProto.type = 20` | 旧脚本取不到属性 | 打印 `a.type` 与 `a.ref_attr_name` |
| `raw_data` 当大端解 | 浮点全是 NaN/极小值 | `arr.min()/max()` 应在合理区间 |
| 忘记 `dims` 行主序 | reshape 报 size 不匹配 | `arr.size == prod(dims)` 断言 |
| Safetensors 头长度按大端读 | `json` 解析立即失败 | 前 8 字节按 `<Q` 解出小整数 |
| 忽略 8 字节对齐填充 | 数据区整体偏移 1–7 字节 | `(8 + N) % 8 == 0` 检查 |
| 把 `TFL3` 当文件开头 | `xxd` 前 4 字节不是魔数 | 魔数在 offset 4–7 |
| `torch.load` 直接跑 | 无输出/被植入文件 | 改用 `pickletools.dis` 静态看 |
| `weights_only=True` 视为安全 | 2.5.1 及更早仍可 RCE | 核对 torch 版本 ≥ 2.6 |
| LSB 位序反了 | 解出字节全乱 | 同时试 MSB-first 与 LSB-first |
| 外部权重路径当相对路径 | 找不到文件 | 按模型所在目录解析 `location` |

## 进阶方向

- ONNX Runtime 的 `graph_optimizer` 会重写图，比较优化前后 `initializer` 差异可发现隐藏节点。
- 量化模型（INT8/FP8）里 `scale`/`zero_point` 是天然的低带宽信道，适合藏短 flag。
- `onnx.reference.ReferenceEvaluator` 可逐节点执行并打印中间张量，用于逆向自定义算子。
- 对 `.pt2` 的 `model.json` 做 ATen 算子级反编译，可还原出接近源码的计算图。
- Safetensors 的 header 是攻击面：构造超大 `data_offsets` 可让不校验的解析器越界读。

## 参考来源

1. [ONNX IR and Opset Specification](https://github.com/onnx/onnx/blob/main/docs/IR.md) — 访问于 2026-12-08
2. [ONNX 官方站点](https://onnx.ai/) — 访问于 2026-12-08
3. [onnx/onnx 仓库（onnx.proto3）](https://github.com/onnx/onnx) — 访问于 2026-12-08
4. [Hugging Face safetensors 仓库](https://github.com/huggingface/safetensors) — 访问于 2026-12-08
5. [Safetensors 文档](https://huggingface.co/docs/safetensors/index) — 访问于 2026-12-08
6. [FlatBuffers 官方文档](https://flatbuffers.dev/) — 访问于 2026-12-08
7. [TFLite schema.fbs](https://github.com/tensorflow/tensorflow/blob/master/tensorflow/lite/schema/schema.fbs) — 访问于 2026-12-08
8. [Python pickletools 文档](https://docs.python.org/3/library/pickletools.html) — 访问于 2026-12-08
9. [torch.load 文档](https://pytorch.org/docs/stable/generated/torch.load.html) — 访问于 2026-12-08
10. [Netron 模型查看器](https://github.com/lutzroeder/netron) — 访问于 2026-12-08
