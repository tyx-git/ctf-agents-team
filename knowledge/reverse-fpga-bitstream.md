---
title: "CTF Reverse - FPGA 比特流逆向与硬件逻辑恢复"
categories: ["reverse"]
topics:
  - "比特流容器格式（.bit/.bin/.sof）"
  - "LUT 与布线资源的映射"
  - "开源工具链 prjxray/prjtrellis"
  - "从比特流恢复状态机"
signals:
  - "题目给 .bit/.bin 文件且文件头有 Xilinx/Intel 魔数"
  - "字符串出现 part、design name、UserID"
  - "逻辑分析仪波形或时序图作为附件"
  - "题面提到 LUT、CLB、IOB、slice"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - FPGA 比特流逆向与硬件逻辑恢复

> **适用版本**：Vivado 2018.1–2024.x 与 ISE 14.7 产出的 7-series / Spartan-6 位流；Quartus 18.0–24.x 的 Cyclone 系列 `.sof`；prjxray（f4pga/prjxray master）、prjtrellis（YosysHQ/prjtrellis，ECP5）、Yosys 0.20+。UltraScale 系公开数据库不完整，只做帧级差分（需实测）
> **最后更新**：2026-12-10
> **覆盖**：`.bit`/`.bin`/`.sof` 容器解析、器件识别与帧长选择、LUT/FF/布线位到资源的映射、bit2fasm 与 fasm2bels 的恢复路径、CTF 里的降维打法与等价性验证
> **参考**：Project X-Ray 文档站与 prjxray 仓库、Project Trellis 仓库、Xilinx UG470、Yosys 文档、f4pga-xc-fasm2bels

**与既有文章的分工**：`reverse-firmware-extraction.md` 处理固件容器与文件系统解包，`reverse-stm32-cortexm.md` 处理 MCU 指令集逆向；本文的输入不是可执行代码，而是「配置位」——恢复目标是 LUT 真值表、FF 与布线组成的网表，没有指令流可以反汇编。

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

**信号一：文件头就是容器指纹。** Xilinx `.bit` 前 13 字节固定为 `00 09 0f f0 0f f0 0f f0 0f f0 00 00 01`，其后是 `a`–`e` 五个 TLV 字段；`.bin` 没有头，直接从 `ff ff ff ff aa 99 55 66` 开始；Lattice ECP5 的 `.bit` 开头有一段 ASCII 前导；Intel `.sof` 的头部是 Quartus 私有的版本加器件名结构。`xxd -l 48` 一眼就能分家。

**信号二：明文元数据直接给出型号与工程名。** `strings -a` 能读到 design 名、part 型号（`xc7a35tcsg324-1`、`xcku040-ffva1156-2-e`、`EP4CE22F17C6` 这类）、构建日期与时间，Vivado 还会写 UserID。有 part 就等于拿到了数据库选择权。

**信号三：附件是波形或时序图而不是文件。** 题面给 Saleae/DSView 导出的 `.csv`、VCD，或一张标注了时钟与数据线的时序图，说明考点在「从协议或状态机反推」，位流本身可能根本不给。

**信号四：题面关键词落在器件资源上。** 出现 LUT、CLB、slice、IOB、BRAM、PIP、frame 这些词，基本可以判定是配置位层面的题，而不是软核固件题。

**信号五：体积与熵对得上配置阵列。** 裸位流是「几 MB 量级、熵接近随机、只有头部可读」，大小约等于帧数 × 帧长 × 4 字节（7-series 单帧 101 字）。这种「高熵大文件 + 明文小头」的组合就是位流的常态。

Triage 决策（按序命中即停）：

1. 有 `.bit` 且 part 是 `xc7*`：直接进 prjxray `bit2fasm`，这是唯一能出可读特征的路线。
2. part 是 ECP5（`LFE5U-*` / `LFE5UM-*`）：走 prjtrellis 的 `ecpunpack`。
3. 是 `xc7*` 但 `bit2fasm` 报 part 不认识：看 IDCODE 里的大型号，换同 family 的近似数据库试（结论标注需实测）。
4. 只有 `.sof`：先 `quartus_cpf` 转 rbf；压缩段解不开就直接按帧切，别在容器上耗时间。
5. 附件是波形/时序图而非位流：跳过本文主体，按协议解析加状态机拟合走。

## 核心知识点

### 1. 容器与包格式：.bit / .bin / .sof

两条事实要先分清：Xilinx 的 `.bit` 只是给裸位流套了个 TLV 头，`.bin` 才是裸流；同步字之后的每个 32 位大端字都是配置包，包头为 type[31:29]、opcode[28:27]（00 NOP / 01 Read / 10 Write）、addr[26:13]、wc[10:0]。

`30022000` 按此规则解出 type=1、Write、addr=0x11（TIMER）、wc=0——零字写只把地址预置给随后的 Type 2 包；同寄存器写 1 字是 `30022001`，写 CMD 的经典包头是 `30008001`（addr=0x04、wc=1）；文件尾的 `e0000000` 的 type 位是 111，不是有效包类型，属于填充/结束字，真正让器件退出编程态的是 `30008001 0000000d`（DESYNC）。

Intel 侧：`.sof` 是 Quartus 的 SRAM Object File，头部是含版本与器件家族的明文结构，配置位在数据段；`quartus_cpf -c in.sof out.rbf` 把它转成裸 rbf。Quartus 可对数据段启用压缩，压缩流由器件侧配置逻辑解压，公开工具链没有完整解码器——压缩题优先找未压缩的同工程产物，或从器件/波形侧取解压后的帧（需实测）。

```python
d = open('chall.bit', 'rb').read()
i = 13                                  # 13 字节魔数之后是 TLV 字段
while i < len(d):
    key = d[i]; i += 1
    if key == 0x65:                     # 'e'：u32 长度 + 原始位流
        n = int.from_bytes(d[i:i + 4], 'big'); i += 4
        raw = d[i:i + n]; break
    n = int.from_bytes(d[i:i + 2], 'big'); i += 2
    print(chr(key), n, d[i:i + n].rstrip(b'\x00')); i += n
print(len(raw), raw[:8].hex())          # ffffffffaa995566
```

失败分支：文件开头 13 字节不是 `00 09 0f f0 0f f0 0f f0 0f f0 00 00 01` 这段魔数，说明不是 `.bit` 而是 `.bin` 或被裁过头——改用 `d.find(b'\xaa\x99\x55\x66')` 定位同步字再按 32 位对齐；`e` 字段长度大于文件剩余说明文件被截断，只解析现有部分并在结论里标注「帧数据不完整」。

### 2. 器件识别：part 字段、IDCODE 与帧长

`.bit` 的 `b` 字段是最省事的判据（`xc7a35tcsg324-1`、`xcku040-ffva1156-2-e`），但不能全信：CTF 常把 part 字符串改成假型号让工具报错。硬判据是位流自己写的 IDCODE（寄存器 `0x0C`）：XC7A50T 为 `0x0362c093`，IDCODE 是 part 级而非 family 级。

第二层判据是帧长：7-series 每帧 101 字、UltraScale 123、UltraScale+ 93、Spartan-6 65。帧长选错，帧边界会整体漂移，后续 fasm 全是垃圾。prjxray 的数据库以 7-series 为主，UltraScale 系没有公开的完整数据库，遇到 `xcku*`/`xcvu*` 基本只能做帧级差分。

```python
import struct
d = open('payload.bin', 'rb').read()
w = struct.unpack('>%dI' % (len(d) // 4), d)
i = list(w).index(0xAA995566) + 1
while i < len(w):
    h = w[i]; t, op = h >> 29, (h >> 27) & 3
    a, c = (h >> 13) & 0x3FFF, h & 0x7FF
    if t == 2: i += 1 + c; continue       # Type2 复用上一 Type1 的地址
    if op == 2 and c: print(f'addr={a:#04x} wc={c} d={w[i+1]:#010x}'); i += 1 + c
    else: i += 1                          # 只处理写包，读包不出现在 .bit 里
```

失败分支：切出来的写包里找不到 addr=`0x0c`，说明位流是从 CMD 的 MID 起被裁过的片段，退回同步字处完整重切；若 addr 出现大于 `0x1f` 的值，说明字对齐错了（7-series 只用地址低 5 位）。

### 3. LUT 的 INIT 就是真值表

7-series 的一个 LUT6 有 6 个输入、64 位 `INIT`：`INIT[i]` 就是输入向量 `i`（`i0` 为最低位）对应的输出。所以不需要任何反编译——从 fasm 里抄下 `LUT6.INIT` 值，枚举 0 到 63 就得到完整布尔函数。slice 里的 LUT 还能拆成两个 LUT5（`INIT` 高 32 位走 `O6`、低 32 位走 `O5`，由 bit[5] 选择），当两张 5 输入表读即可。

FF 侧还要看初值与输入来源那族配置位（`FFSYNC`/`FFINIT`/`FFMUX` 一类）；布线侧每个 PIP 占一位，`INT` tile 的 segbits 就是「位 → PIP 名」的表。prjxray 的数据库正是 fuzzer 建出来的：只改一个参数生成 specimen、交给 Vivado 出位流、再用 segmatch 做差分相关，所以 `clb-lutinit`、`clb-ffconfig`、`pip-seed`、`tilegrid` 这些 fuzzer 名直接对应数据库的目录结构。

```python
init = 0x8000000000000000        # fasm: CLBLL_L_X2Y47.SLICE_X0.LUT6.INIT
tt = [(init >> i) & 1 for i in range(64)]
print('ones =', sum(tt), 'minterm =', [i for i, v in enumerate(tt) if v])
for vec in (0b000000, 0b100000, 0b111111):
    print(format(vec, '06b'), '->', (init >> vec) & 1)
print('LUT5 低半', hex(init & 0xFFFFFFFF), '高半', hex(init >> 32))
```

失败分支：同一 slice 出现两个 `LUT6.INIT` 而 `O5` 未接出，说明 LUT 被拆成 LUT5 使用，按 `INIT[31:0]` 与 `INIT[63:32]` 分别当 5 输入表读；`INIT` 全 0 或全 1 说明该 LUT 被常量折叠，真正的逻辑在别处。

### 4. 恢复路径：bit2fasm → fasm → 网表

7-series 走 `bit2fasm`：底层先调 `bitread` 把帧展开成 `bit_<frame>_<word>_<bit>` 文本，再查 segbits 与 tilegrid 数据库翻译成 FASM（每行 `tile.site.feature value`）。ECP5 走 prjtrellis，`ecpunpack` 是同一角色，`ecppack` 反向出位流。跑之前要 `source settings/<family>.sh` 设好 `XRAY_DATABASE_DIR` 与 `XRAY_PART`。

从 fasm 到网表还差一步：`fasm2bels`（f4pga-xc-fasm2bels）把 FASM 转成 techmapped Verilog 加锁位置的 TCL，交给 Vivado 仿真或做等价性检查；Yosys 的 `write_json` 给的是综合后 cell 连接，只能拿来和恢复出的 LUT/FF 图比功能——两边结构必然不同（LUT 已 techmap、常量被折叠）。

```python
import collections
lut, ff = collections.Counter(), 0
for ln in open('chall.fasm'):
    line = ln.strip()
    if not line or line.startswith('#'): continue
    feat = line.split()[0]
    if feat.endswith(('.LUT6.INIT', '.LUT5.INIT')):
        lut[feat.rsplit('.', 2)[0]] += 1
    if '.FF' in feat: ff += 1
print('LUT', sum(lut.values()), 'FF 特征行', ff, lut.most_common(3))
```

失败分支：`bit2fasm` 报 part not found，说明数据库里缺该 part 的 `tilegrid.json`，换同 family 的近似型号并标注需实测；fasm 里全是 `INT` 行而没有 `CLBLL`/`CLBLM` 行，说明帧长或 part 选错，回第 2 节重来。

### 5. CTF 降维打法：直读与差分

真题几乎不需要完整网表。两条最省力的路：**直读**——`grep 'LUT6.INIT'` 把真值表全抄出来，按 slice 分组，人工找出常量比较那一组；**差分**——同一工程编译两份（改一个字符、改一个分支），两份位流逐字 XOR，差异落在哪帧哪位，查 tilegrid 得 tile、查 segbits 得 feature，差异点就是校验分支或常量表。

差分比全量恢复快一个数量级，且不依赖数据库完整：帧坐标加上 part 布局就能定位资源。只有一份位流时走第三条路——找「常量 LUT」：某组 LUT 只在输入等于一个固定值时输出 1，几级串起来就是逐字节比较的骨架。

```python
a = open('orig.bin', 'rb').read(); b = open('patched.bin', 'rb').read()
wa = [int.from_bytes(a[i:i+4], 'big') for i in range(0, len(a) - 3, 4)]
wb = [int.from_bytes(b[i:i+4], 'big') for i in range(0, len(b) - 3, 4)]
diff = [(i, x ^ y) for i, (x, y) in enumerate(zip(wa, wb)) if x != y]
for i, d in diff[:20]:
    bits = [k for k in range(32) if d >> k & 1]
    print(f'word {i:7d} off {i * 4:#08x} xor {d:#010x} bits {bits}')
print('差异字数', len(diff))
```

失败分支：两份位流差异遍布全片，说明出题人改了综合种子或布局约束，差分失效，改用直读法；差异集中在头部而非 FDRI 段，说明只改了 part 或时间戳，没有逻辑差异。

### 6. 验证：等价性对照

恢复出的真值表必须能被验证，否则判断不了「这是校验分支还是无关逻辑」。最轻的验证是 Python 建模后跑题面给的测试向量；重一点用 iverilog 把抽出的 LUT/FF 写成最小网表跑全枚举，与 INIT 展开的表逐项比对；最硬的是 `xc7frames2bit` 从 fasm 重建位流，与原文件除 CRC 包外逐字节一致——能对上说明恢复没有丢位。

```verilog
module recovered(input [5:0] i, output o);
  assign o = &i;              // INIT=64'h8000_0000_0000_0000
endmodule
module tb;
  reg [5:0] i; wire o;
  recovered dut(.i(i), .o(o));
  initial begin
    for (i = 0; i < 64; i = i + 1) #1 $display("%b %b", i, o);
    $finish; end
endmodule
```

失败分支：重建位流与原文件差在 CRC 包属正常（改位流时应删掉 CRC 写包或重算）；差在 FDRI 段之外的寄存器写包，说明 FAR/CMD 顺序还没对齐，逐包比对定位。

## 攻击链与解题流程

### Step 1：判容器与器件
**目的**：分清 `.bit`/`.bin`/`.sof`，剥头拿到裸位流，读出 part 与 IDCODE 决定用哪套数据库。
**命令**：`xxd -l 48 chall.bit`；`strings -a chall.bit | head`；`python3 -c "d=open('chall.bit','rb').read();print(d.find(b'\xaa\x99\x55\x66'))"`
**失败分支**：找不到同步字说明是压缩位流或非 Xilinx 产物，转 `.sof`/Lattice 分支，或退回波形题。

### Step 2：对齐成 32 位字并解包
**目的**：拿到寄存器写序列，确认 IDCODE、FDRI 段长度、是否存在二次配置。
**命令**：用第 2 节脚本切包；`xxd -s <payload_off> -l 256` 重点看 addr=`0x0c`（IDCODE）与 addr=`0x02`（FDRI）。
**失败分支**：FDRI 写包总字数与「帧数 × 帧长」明显不符，说明帧长选错或位流被裁剪，回第 2 节。

### Step 3：跑 bit2fasm 出特征
**目的**：把位翻译成 `tile.site.feature`，这是后续一切分析的地基。
**命令**：`source settings/artix7.sh` 后 `python3 utils/bit2fasm.py --part xc7a35tcsg324-1 --db-root prjxray-db/artix7 chall.bit > chall.fasm`
**失败分支**：报 part 不存在就用 `--part` 显式指定近似型号；`bitread` 崩溃多半是 frame_range 越界或文件截断。

### Step 4：抽 LUT/FF 还原逻辑
**目的**：把 fasm 收敛成「每个 slice 一张真值表 + FF 连接」的可读模型。
**命令**：`grep -c 'LUT6.INIT' chall.fasm`；`grep 'LUT6.INIT' chall.fasm | head -40`；按 tile 前缀聚合。
**失败分支**：LUT 数量远超题面逻辑规模，是因为未用 slice 也有默认 INIT，先按「接了 `O6` 且 `INIT` 非全零」过滤。

### Step 5：验证与差分定位
**目的**：确认找到的逻辑就是校验，或在两份位流间定位差异。
**命令**：`diff <(sort a.fasm) <(sort b.fasm) | head`；或用第 5 节的字级 XOR 脚本；最后用 Python/iverilog 跑测试向量。
**失败分支**：diff 为空但功能不同，说明差异落在无数据库覆盖的位，回头做帧级 XOR，直接看帧地址与位号。

## 常见变体与绕过

- **只给 `.bin` 不给 `.bit`**：省掉剥头一步，从 `aa995566` 起按 32 位对齐；缺 part 信息时靠 IDCODE 反查型号。
- **part 被改成假型号**：以 IDCODE 与帧长为准，别信 `b` 字段；假 part 会让 `bit2fasm` 在加载数据库时直接报错，这是最明显的提示。
- **UltraScale / UltraScale+**：公开数据库不完整，别指望 fasm；帧长 123/93，只做帧级差分与常量 LUT 直读。
- **ECP5 / Lattice**：走 prjtrellis，`.bit` 有 ASCII 前导需先剥；`ecpunpack` 出 fasm 后同样按 LUT INIT 读，路径与 Xilinx 一致。
- **位流被压缩或加密**：Vivado 的位流压缩作用在配置数据段、由器件侧解压，包头仍是明文，只是 FDRI 段不能直读；真正的位流加密要器件密钥，此时只能从动态或波形侧解题。
- **附件是波形/时序图**：先按协议解出符号序列，再用状态机拟合或穷举输入，别去逆位流——两条路成本差两个数量级。

## 工具与脚本模板

**一、统一入口**：把「剥头 → 出 fasm → 资源统计」串成一条流水线。`bit_header.py` 就是第 1 节那段解析片段存成的文件，`chall.bit` 是输入、`payload.bin` 是剥出的裸流；`$PART` 从 `b` 字段抄（如 `xc7a35tcsg324-1`），`$DB` 指向 `prjxray-db/<family>`（如 `prjxray-db/artix7`），两者都由第 1、2 节读出来。

    python3 bit_header.py chall.bit payload.bin
    python3 utils/bit2fasm.py --part "$PART" --db-root "$DB" chall.bit > chall.fasm
    grep -c '\.LUT6\.INIT' chall.fasm; grep -c '\.FF' chall.fasm

**二、fasm → 每个 slice 的真值表画像**：`ones` 是输出为 1 的输入向量个数，全与门为 1、全或门为 63；等值比较器会呈现 `ones` 很小而 minterm 分散的特征，这是筛校验逻辑的快捷方式。

    import collections, re
    tbl = collections.defaultdict(dict)
    for ln in open('chall.fasm'):
        m = re.match(r'(\S+?)\.LUT6\.INIT', ln)
        if m: tbl[m.group(1)]['INIT'] = int(ln.split()[-1].replace("64'h", ''), 16)
    for site, d in sorted(tbl.items())[:10]:
        init = d['INIT']; print(f'{site:30} ones={bin(init).count("1"):2d} {init:#018x}')

**三、字级差分 + 帧反查**：输出是每个差异字的偏移与前后值。字偏移除以帧长（101 × 4 字节）得帧序号，再按 FAR 编码换算帧地址，用 `tilegrid.json` 的 `baseaddr`/`frames` 区间反查 tile。

    import sys
    a = open(sys.argv[1], 'rb').read(); b = open(sys.argv[2], 'rb').read()
    n = min(len(a), len(b)) // 4
    for i in range(n):
        x = int.from_bytes(a[i*4:i*4+4], 'big'); y = int.from_bytes(b[i*4:i*4+4], 'big')
        if x != y: print(hex(i*4), f'{x:08x} -> {y:08x}')

用法 `python3 bitdiff.py a.bin b.bin`：两份输入都要先剥成裸位流，长度不一致时脚本按短的截断。

## 易错点与验证

| 易错点 | 现象 | 正确做法 |
| --- | --- | --- |
| 把 `.bit` 整文件当裸位流 | 帧边界全错、fasm 里全是噪声 | 先剥 13 字节魔数与 TLV 头，从 `aa995566` 起切 |
| 帧长按错架构 | 帧整体漂移、tile 全错位 | 7-series 101、UltraScale 123、UltraScale+ 93、Spartan-6 65 |
| 以为 INIT 高位对应 `i0` | 真值表镜像颠倒、模型全错 | `INIT[i]` 对应输入向量 `i`，`i0` 是最低位 |
| 用 7-series 数据库跑别家器件 | `part not found` 或 segbits 键位缺失 | 数据库按 family 分目录，part 与帧长同时对齐 |
| 改位流后不处理 CRC | 器件拒绝加载、仿真对不上 | 删掉 CRC 写包，或用 `xc7patch` 重算 |
| 把 `fasm2bels` 产物当源码看 | 逻辑等价但结构不可读、无从分析 | 它只用于仿真对照，阅读走 fasm 直读 |

## 进阶方向

- **自建 fuzzer**：照 `clb-lutinit` 的套路，只改一个参数出两份位流做差分，能把数据库外的新器件特性补出来。
- **状态机提取**：把 FF 的 `D`/`Q` 与 `FFMUX` 连成图，用图同构或 SAT 求最小状态机，比人工读 fasm 快得多。
- **`xc7frames2bit` 闭环**：从 fasm 重建位流并与原文件比对，是判定恢复完整性的硬标准，适合做脚本化回归。
- **RapidWright 与 Interchange**：需要器件级物理视图时用它们替代 fasm，能直接读出 site 与 BEL 名，省掉反查。
- **波形与位流联合**：有逻辑分析仪波形时，用波形约束反推 LUT 输入顺序，比从帧坐标反推更稳。

## 参考来源

1. Project X-Ray 文档站（位流格式、fuzzer 流程、数据库结构）— [https://f4pga.readthedocs.io/projects/prjxray/en/latest/](https://f4pga.readthedocs.io/projects/prjxray/en/latest/)，访问于 2026-12-10
2. prjxray 仓库（`utils/bit2fasm.py`、`tools/bitread.cc`、segmatch）— [https://github.com/f4pga/prjxray](https://github.com/f4pga/prjxray)，访问于 2026-12-10
3. Project Trellis 仓库（ECP5 数据库与 `ecppack`/`ecpunpack`）— [https://github.com/YosysHQ/prjtrellis](https://github.com/YosysHQ/prjtrellis)，访问于 2026-12-10
4. Xilinx UG470《7 Series FPGAs Configuration User Guide》（包格式与编程序列）— [https://www.xilinx.com/support/documentation/user_guides/ug470_7Series_Config.pdf](https://www.xilinx.com/support/documentation/user_guides/ug470_7Series_Config.pdf)，访问于 2026-12-10
5. Yosys 仓库（`write_json` 与综合/等价性脚本）— [https://github.com/YosysHQ/yosys](https://github.com/YosysHQ/yosys)，访问于 2026-12-10
6. f4pga-xc-fasm2bels（FASM 转 techmapped Verilog 与 BEL 锁定）— [https://github.com/chipsalliance/f4pga-xc-fasm2bels](https://github.com/chipsalliance/f4pga-xc-fasm2bels)，访问于 2026-12-10
