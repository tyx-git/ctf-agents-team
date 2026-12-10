---
title: "CTF Reverse - 机器学习模型逆向：权重提取、图结构与后门分析"
categories: ["reverse"]
topics:
  - "模型容器格式与序列化"
  - "计算图还原成伪代码"
  - "权重里藏数据的提取"
  - "后门与触发条件定位"
signals:
  - "附件是 .pt/.pth/.onnx/.h5/.tflite/.pkl"
  - "题目提到神经网络、分类器或推理"
  - "模型文件体积异常大或权重分布怪异"
  - "存在自定义算子或 pickle 反序列化"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 机器学习模型逆向：权重提取、图结构与后门分析

> **适用版本**：torch 1.13–2.7（ZIP 序列化自 1.6 起，2.6 起 `weights_only` 默认为真）、onnx 1.14–1.19、onnxruntime 1.17+、TensorFlow Lite 2.15–2.19，自定义算子与 opset 覆盖需实测
> **最后更新**：2026-12-10
> **覆盖**：PyTorch / ONNX / TFLite 三类容器解析、计算图到伪代码的还原、权重复用为数据通道、量化反量化、后门神经元与触发条件定位、pickle 反序列化审计
> **参考**：ONNX 官方文档与 IR 规范、PyTorch 文档、TensorFlow Lite 文档、Netron 项目页、Python pickle 与 pickletools 文档

**与既有文章的分工**：Python 字节码与 `.pyc` 的还原在 `reverse-python-bytecode.md`，模型服务端（推理服务）的 RCE 在 `pwn-ml-model-rce.md`；本文只处理模型文件本身——容器结构、计算图语义、权重里藏的数据与后门。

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

模型文件是「结构化容器 + 裸权重」的组合，逆向的第一目标是分清哪一层在承载信息：容器的元数据、图节点的属性、还是 `initializer` 里的数值。先按后缀和文件头确定容器类型，再决定走框架高层 API 还是手写解析。

**信号一：附件后缀直接暴露容器**
`.pt/.pth` 是 PyTorch，`.onnx/.pb` 是 protobuf 图，`.tflite` 是 flatbuffer，`.h5/.keras` 是 HDF5，`.pkl` 是裸 pickle。先按后缀定解析路径，再用 `file` 与 `xxd -l 32` 复核，因为出题人常故意改后缀。改过后缀时以文件头为准：`PK\x03\x04` 走 ZIP，offset 4 处的 `TFL3` 走 flatbuffer。

**信号二：题面出现神经网络词汇**
「分类器」「推理」「训练」「权重」「accuracy」这类词一出现，基本可以确定要读 `initializer`。题面若给出输入格式（32 字节、32×32 灰度图、词表大小），说明输入就是 flag 的载体，可直接进入复现前向的路线。

**信号三：体积与权重分布异常**
正常小模型权重近似高斯分布，藏了数据的张量会出现大段 0、只取 0/1、或取整后集中落在可打印区间。一个只有几百 KB 的 `.onnx` 却配着几十层描述，往往说明图是幌子、数据在权重里。

**信号四：存在自定义算子或 pickle 反序列化**
`op_type` 不在标准算子集、`domain` 非空，说明语义被搬到代码里，要么读 `attribute` 里的 `s`/`strings`，要么直接执行。`data.pkl` 里出现 `GLOBAL` 加 `REDUCE` 时，先当恶意样本审计，再决定是否运行。

**信号五：题目给了输入输出对**
给出一组 `(input, output)` 样例时，模型就是黑盒函数，可用它校准你自己的 numpy 复现；只给输出要求反推输入时，这是一道解方程题，从前向复现切入最快。两种情况都不需要读汇编。

Triage 决策（按序命中即停）：

1. 文件头是 `PK\x03\x04` 且成员含 `data.pkl` → PyTorch 归档，先审计 pickle 再谈权重。
2. 文件头含 `onnx` 或能用 `onnx.load` 打开 → protobuf 图，先打图再打权重。
3. offset 4 是 `TFL3` → flatbuffer，用 `schema.fbs` 或 `tflite` 解释器取 `Buffer.data`。
4. 裸 pickle 且反汇编出现 `REDUCE` → 先隔离环境静态阅读，必要时在容器里执行。
5. 以上都不成立但题面说「模型」→ 找同目录的 `.npy/.h5/.json` 旁路文件与外部权重。

## 核心知识点

### 1. 三种容器的入口：ZIP、protobuf、flatbuffer

PyTorch 的 `.pt/.pth` 从 1.6 起是一个 ZIP，固定成员为 `data.pkl`、`data/0`、`data/1`……、`version`、`byteorder`，张量元数据写在 `data.pkl` 里，裸字节写进 `data/N`。ONNX 是标准 protobuf，图和权重分别是 `graph.node` 与 `graph.initializer`，两者都不压缩。TFLite 是 flatbuffer，`TFL3` 标识在 offset 4，权重在 `Buffer.data`。三者的共同点是：不装深度学习框架也能拆开。

```python
import zipfile, onnx
z = zipfile.ZipFile("m.pt")                     # 1.6+ 的 .pt/.pth 就是普通 ZIP
print(z.namelist()[:6])                         # data.pkl, data/0, version, byteorder
m = onnx.load("m.onnx")                         # 没装 onnx 时可用 protobuf 手解
print([t.name for t in m.graph.initializer])    # 权重张量名
print([n.op_type for n in m.graph.node])        # 算子序列
```

失败分支：`onnx.load` 抛 `DecodeError` 说明字段被裁剪或魔数被改，退回用 `protobuf` 按字段号裸解；`zipfile` 报 `BadZipFile` 说明是 1.5 及更早的 legacy pickle 流，直接用 `pickletools` 读整份文件。

### 2. 图结构：把 op_type 串成 DAG 再写成伪代码

ONNX IR 规定 `graph.node` 必须按拓扑序排列、节点名是 SSA 形式，所以顺序读一遍就是执行顺序，不需要自己排序。把出现在 `initializer` 里的输入名替换成 `W[...]` 常量，其余输入保留原名，打印出来就是一份可直接阅读的伪代码。CTF 小模型九成只用到 `MatMul`/`Add`/`Relu`/`Softmax`，剩下的 `Reshape`/`Flatten`/`Concat` 只影响形状，不影响语义。

```python
import onnx
g = onnx.load("m.onnx").graph
const = {t.name for t in g.initializer}
for n in g.node:                                # 规范要求已按拓扑序排列
    ins = [i if i not in const else "W[%s]" % i for i in n.input]
    print("%s = %s(%s)" % (",".join(n.output), n.op_type, ", ".join(ins)))
```

失败分支：若打印出的算子名是 `ai.onnx.ml` 之类的自定义 domain，读 `n.attribute` 的 `s`/`strings`/`t` 三个字段，自定义语义通常直接写在属性里，不执行也能看懂。

### 3. 权重即数据：float 取整转 ASCII，int8 先反量化

`raw_data` 是小端裸字节，用 `np.frombuffer(..., "<f4")` 得到 float32 数组，再四舍五入成整数、`chr` 还原，这是 CTF 里最高频的一条通道。量化模型（int8/uint8）的值是整数而非实数，必须先按 `(q - zero_point) * scale` 反量化，否则读到的永远是 0–255 的乱码。TFLite 的 `scale`/`zero_point` 在 `Tensor.quantization` 里，ONNX 则在 `QuantizeLinear`/`DequantizeLinear` 节点的输入常量里。

```python
import numpy as np, onnx
m = onnx.load("m.onnx")
for t in m.graph.initializer:
    a = np.frombuffer(t.raw_data, dtype="<f4")      # 小端 float32 裸字节
    txt = "".join(chr(int(round(v))) for v in a if 32 <= round(v) < 127)
    print(t.name, list(t.dims), txt[:64])
```

失败分支：全为可打印噪声时，改试每个 float 的最低位拼位流、或对整段 `raw_data` 做单字节 xor 爆破；若数值全落在 0/1，直接按位流读取并同时试 MSB-first 与 LSB-first。

### 4. 后门：触发条件藏在阈值或输入前缀，用激活分析定位

后门模型的标志是「干净输入分类 A、带触发器输入分类 B」，触发器通常落在两处：输入前 N 字节的固定前缀，或某个内部神经元的激活阈值。权重侧的线索是少数输出通道的 L∞ 范数远大于同层其它通道；行为侧的线索是逐层截断，看哪一层的激活已经能决定最终分类——决定点之后就是触发器与目标类绑定的地方，再对那层逐神经元消融即可锁定具体通道。

```python
import numpy as np
logits = lambda h: h @ Wo + bo
acts = capture(x)                       # 任意框架都能 hook 到最后一层的激活
base = int(logits(acts).argmax())
for j in range(acts.size):              # 逐神经元消融：谁一走分类就翻
    a = acts.copy(); a[j] = 0
    if int(logits(a).argmax()) != base:
        print("关键神经元", j, acts[j])
```

失败分支：消融后分类不变说明触发点在更浅的层，把 `capture` 改到第 1、2 层重复；若所有输入输出同一类，说明后门已把正常分支彻底覆盖，转而只做静态通道范数排序。

### 5. pickle 反序列化：既是漏洞也是捷径

`.pkl` 与 `.pt` 里的 `data.pkl` 都是 pickle 流：`GLOBAL` 导入一个可调用对象，`REDUCE` 调用它，`BUILD` 用状态初始化，于是 `__reduce__` 返回 `(os.system, ("sh",))` 就能在 `torch.load` 时执行任意命令。CTF 里这有两面：不可信附件必须先静态审计；反过来，出题人自己塞的构造器往往直接算出 flag，审完再跑是允许的捷径。审计工具只用 `pickletools`，它只反汇编不执行。

```python
import io, pickletools, zipfile
blob = zipfile.ZipFile("m.pt").read("data.pkl")   # legacy .pkl 直接 read()
for op, arg, pos in pickletools.genops(io.BytesIO(blob)):
    if op.name in ("GLOBAL", "STACK_GLOBAL", "REDUCE", "BUILD", "BINPERSID"):
        print(pos, op.name, arg)
```

失败分支：`genops` 在第 N 字节抛 `ValueError` 说明流被截断或拼接了非 pickle 数据，用 `pickletools.dis` 打印到出错位置前的全部指令，同样能看到已出现的 `GLOBAL` 目标。

### 6. 实战：看图 → 导出权重 → 复现前向 → 反推输入

多数 CTF 模型是 3–5 层全连接，前向就是若干次 `x @ W + b` 再接 `relu`，用 numpy 十几行就能复现，不需要装任何框架。复现之后题目从「逆向」变成「解方程」：输出是已知的 one-hot 或目标向量，输入按字节逐个求解即可。这比读汇编快一个数量级的原因是模型里没有控制流，全部语义都在数据（权重与图）里，读数据比读指令直接得多。

```python
import numpy as np
def net(x, Ws, bs):
    for W, b in zip(Ws[:-1], bs[:-1]):
        x = np.maximum(x @ W + b, 0)
    return x @ Ws[-1] + bs[-1]
flag = np.zeros(48)
for p in range(48):                                  # 逐字节求解，其余位固定
    err = [abs(net(np.r_[flag[:p], c / 255, flag[p + 1:]], Ws, bs) - target).sum()
           for c in range(256)]
    flag[p] = np.argmin(err) / 255
print(bytes(np.round(flag * 255).astype(int)))
```

失败分支：逐字节最优但整条向量不对，说明相邻字节强耦合，改用整条向量做梯度下降，或先对最后一层 `MatMul` 做 `np.linalg.lstsq` 解出线性解再向前做 relu 逆。

## 攻击链与解题流程

本节按「容器 → 图 → 权重 → 前向 → 后门」推进，每步都能独立产出可复用的中间结果；卡在哪一步就回退到前一步补证据，不要跳步猜。

### Step 1：容器指纹与成员清单

**目的**：在装载任何库之前确定容器类型，并列出全部张量名与文件成员。
**命令**：`file m.bin; xxd -l 32 m.bin; python -c "import zipfile;print(zipfile.ZipFile('m.pt').namelist())"`
**失败分支**：前 4 字节既不是 `PK` 也不含 `onnx` 时，检查 offset 4 是否为 `TFL3`；仍不识别就 `binwalk` 找内嵌归档或追加在尾部的第二份文件。

### Step 2：图结构还原成伪代码

**目的**：确认模型到底在算什么，把算子序列变成可读逻辑。
**命令**：`netron m.onnx` 图形化对照，或跑核心知识点 2 的打印脚本；`onnx.helper.printable_graph(g)` 能一次打印节点、形状与属性。
**失败分支**：出现非标准 `op_type` 时，先读 `attribute` 里的字符串；仍看不懂就用 `onnx.reference.ReferenceEvaluator` 逐节点跑一遍，对比中间张量猜语义。

### Step 3：按「元数据 → 名字 → 数值」三级扫权重

**目的**：明文最可能在前两级，不在数值里。
**命令**：读 `metadata_props` 与 `__metadata__`；把 `initializer.name` 按字母序排一遍找乱码项；对 `raw_data` 做 `round`→`chr`、LSB、单字节 xor 三类扫描。
**失败分支**：三级全空则转量化反量化，或直接考虑「模型是解密器」——把密文喂进输入张量跑一次前向。

### Step 4：复现前向，把模型变成方程组

**目的**：拿到可求导、可求逆的函数，从输出反推输入。
**命令**：按图顺序加载 W/b，逐层 `x @ W + b` 接 relu，末端按需接 softmax；然后对输入做逐字节搜索或整条梯度下降。
**失败分支**：算子不认识时用 `ReferenceEvaluator` dump 每个节点的中间张量，用它校准自己的实现，逐个算子替换直到输出对齐。

### Step 5：后门判定与提交

**目的**：区分「正常模型逆不出」与「模型带后门」，并拼出最终 flag。
**命令**：逐层截断加神经元消融；同时统计每层 `np.abs(W).max(axis=0)`，异常大的通道即嫌疑人；最后按题目模板校验长度与字符集。
**失败分支**：找不到触发前缀时检查输入布局，`Flatten`/`Reshape` 之后触发器可能落在被展平的某一维上；若解出的是中间密钥，回到 Step 3 用它 xor 权重区。

## 常见变体与绕过

变体大多在「权重能否直接读」和「图是否真实」这两点上做手脚，先判断属于哪一类再决定用哪种工具。

- 权重被对称加密：`initializer` 数值均匀且无任何结构时，找同目录的密钥文件，或图里那个「看起来多余」的 `MatMul` 常数矩阵——它常常就是解密器。
- 量化模型：int8 权重直接当 ASCII 读一定是乱码，先反量化；`scale` 常为 2 的幂，可用来快速验证是否走对了路。
- 权重被压成二进制位：值只取 0/1 时按位流读取，MSB-first 与 LSB-first 都要试，位宽也可能是 7 位而非 8 位。
- 图被拆成多文件：`data_location = 1` 时权重在 `external_data.location` 指向的旁路文件里，缺文件会让解析失败，需按 `offset`/`length` 自己切片。
- 模型只是幌子：flag 在 `data.pkl` 的常数字符串、`doc_string` 或自定义算子的属性里，权重是随机数；这类题 `strings -n 8` 往往直接出货。
- 后门模型的输出恒定：所有输入都归到同一类时，直接对权重做通道范数排序，最大的几个通道就是触发器，再顺着它反推输入前缀。

## 工具与脚本模板

三段脚本按「先指纹、再导出、最后筛查」的顺序跑，前一段的输出是后一段的输入；只需 `onnx` 与 `numpy`，不需要安装推理框架。

第一段：容器指纹，三条命令覆盖 ZIP、protobuf 与可见串。

    file m.bin && xxd -l 48 m.bin
    python -c "import zipfile,sys;print('\n'.join(zipfile.ZipFile(sys.argv[1]).namelist()))" m.pt
    strings -n 8 m.bin | grep -Ei "flag|meta|scale|zero_point"

第二段：把 ONNX 的全部权重导出成 `.npz`，后续用 numpy 直接读，不必每次开框架。`numpy_helper.to_array` 会按 `data_type` 自动选 dtype 并处理 `raw_data`。

    import onnx, numpy as np
    from onnx import numpy_helper
    m = onnx.load("m.onnx")
    np.savez("w.npz", **{t.name: numpy_helper.to_array(t) for t in m.graph.initializer})
    for t in m.graph.initializer:
        print(t.name, t.data_type, list(t.dims))

第三段：后门通道筛查，按输出通道的最大绝对值排序，比值越大越可疑。`col.max() / col.mean()` 是归一到自身尺度的无量纲指标，不同层之间可直接比较。

    import numpy as np
    z = np.load("w.npz")
    for k in z.files:
        a = z[k]
        if a.ndim != 2:
            continue
        col = np.abs(a).max(axis=0)
        print(k, a.shape, "top", np.argsort(col)[-3:], col.max() / (col.mean() + 1e-9))

## 易错点与验证

排查时先固定「输入 → 中间张量 → 输出」三处观测点，再逐项对照下表，避免一次改多个变量。

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 用 `torch.load` 直接打开陌生 `.pt` | 无提示地执行了构造器 | 先 `pickletools.genops` 审计 `data.pkl`，确认没有 `REDUCE` 链再加载 |
| 把 `raw_data` 按 float64 解 | 数值全是 1e-300 级或 NaN | 按 `data_type` 选 dtype，float32 固定用 `<f4` |
| int8 权重直接 `chr` | 得到 0–255 的乱码 | 先 `(q - zero_point) * scale` 反量化，再取整转字符 |
| 只看权重不看元数据 | 明明有 flag 却找不到明文 | `metadata_props`、张量名、`doc_string` 三级都要扫 |
| 逐字节求解忽略耦合 | 每字节单独最优、整条向量不对 | 改整条向量求解，或先 `lstsq` 解最后一层线性方程 |
| 把后门当普通模型逆 | 所有输入都输出同一类 | 做逐层截断与通道消融，先确认分类由哪一层决定 |

## 进阶方向

以下方向按投入产出比排序，前两条已经覆盖了绝大多数带后门或量化的实战题目。

- 量化感知逆向：把 `scale`/`zero_point` 当作低带宽信道，短 flag 常以 4 bit 或 8 bit 量化误差的形式藏在这里。
- 稀疏化后门：`sparse_initializer` 与剪枝掩码会让异常通道被稀释，需要按非零元素密度而非绝对值排序。
- 图级混淆：把常量折叠、恒等 `Identity`、无用分支插进图里，验证方法是逐节点删除后看输出是否变化。
- 非线性可逆性：`Relu` 丢掉负半轴信息，若输出可逆说明网络在负半轴被设计成恒等，这本身就是一个强提示。
- 框架原生 IR 下钻：TorchScript 的 `graph` 文本、`.pt2` 的 `model.json` 都比 ONNX 更接近源码，值得单独建工具链。

## 参考来源

1. [ONNX 官方站点](https://onnx.ai/) — 访问于 2026-12-10
2. [onnx/onnx 仓库（IR 规范与 onnx.proto）](https://github.com/onnx/onnx) — 访问于 2026-12-10
3. [PyTorch 官方文档](https://pytorch.org/docs/stable/) — 访问于 2026-12-10
4. [TensorFlow Lite 官方文档](https://www.tensorflow.org/lite) — 访问于 2026-12-10
5. [Netron 模型查看器](https://github.com/lutzroeder/netron) — 访问于 2026-12-10
6. [Python pickle / pickletools 文档](https://docs.python.org/3/library/pickle.html) — 访问于 2026-12-10
