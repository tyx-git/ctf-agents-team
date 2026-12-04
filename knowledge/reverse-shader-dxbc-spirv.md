---
title: CTF Reverse - 图形着色器逆向（DXBC/DXIL 与 SPIR-V）
categories: ["reverse"]
topics:
  - DXBC 容器与 4CC chunk
  - SM4/SM5 token 流与 opcode
  - DXIL 与 LLVM bitcode
  - SPIR-V word 流解码
  - HLSL/GLSL 产物对照
  - shader 藏 flag 的手法
signals:
  - dxbc
  - dxil
  - shex
  - spir-v
  - "0x07230203"
  - ps_5_0
  - glsl
  - 3dmigoto
load_when: 题目给 .cso/.dxbc/.dxil/.spv/.vert/.frag 或游戏目录里的 ShaderFixes，或需要在 RenderDoc 抓帧里找 flag 时使用。
---

# CTF Reverse - 图形着色器逆向（DXBC/DXIL 与 SPIR-V）

> **适用版本**: Shader Model 4.0–6.8、DXBC 容器、SPIR-V 1.0–1.6、DXC 1.8+、glslang 14+、SPIRV-Cross 2024+、RenderDoc 1.3x
> **最后更新**: 2026-12-04
> **覆盖**: DXBC 头与 4CC chunk、SM4/SM5 token 流、DXIL/SM6、SPIR-V 二进制布局、HLSL/GLSL 对照、动态抓帧、flag 藏点
> **参考**: SPIR-V 规范 1.6 rev8、DirectXShaderCompiler、SPIRV-Headers、SPIRV-Cross、RenderDoc、3Dmigoto

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

### 第一信号

- 文件开头 `DXBC`（`44 58 42 43`），后跟 16 字节校验和，体积 1–200 KB；SPIR-V 则是 `03 02 23 07`（小端 0x07230203）。
- 文件开头 `BC C0 DE`（LLVM bitcode wrapper），可能是裸 `.dxil`。
- 扩展名 `.cso`/`.dxbc`/`.dxil`/`.spv`/`.vert`/`.frag`/`.comp`。
- 游戏目录有 `d3d11.dll` + `ShaderFixes/` + `d3dx.ini`，是 3Dmigoto 抓取环境。
- 题目给 `.rdc` 抓帧，或"跑起来截图就能看到 flag"。

### 5 分钟检查清单

```bash
file shader.bin; xxd -l 64 shader.bin
strings -a shader.bin | head -30
grep -abo 'DXBC\|SHEX\|SHDR\|RDEF\|ISGN\|OSGN\|STAT' shader.bin
spirv-dis shader.spv | head -60 || spirv-val shader.spv
which dxc dxbc2txt spirv-cross renderdoccmd
```

DXBC 优先看 `RDEF`（常量缓冲名与默认值）和 `STAT`（指令数），这两个 chunk 经常直接暴露 flag 或密钥。

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 头 `DXBC`，chunk 含 `SHEX` | SM5 容器 | 切出 SHEX 交 dxc/spirv-cross |
| 含 `SHDR` 而非 `SHEX` | SM4（D3D10）容器 | 按 SM4 语义解析，长度字段不同 |
| 含 `DXIL` chunk 或裸 `BC C0 DE` | SM6 的 LLVM bitcode | `dxc -dumpbin` 或 `llvm-dis` |
| 头 `03 02 23 07` | SPIR-V（Vulkan/GL） | `spirv-dis` 出汇编 |
| `strings` 出现 `glslang`/`glsl450` | 由 GLSL 编译 | `spirv-cross --hlsl` 反向对照 |
| 全浮点常量数组、无纹理采样 | 纯计算/校验 shader | 常量按 IEEE754 解释拼 ASCII |

## 核心知识点

### 1. DXBC 容器与 4CC chunk

DXBC 只是容器，代码在 chunk 里。头固定 32 字节：

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 4 | Magic | `DXBC`（内存 DWORD 0x43425844） |
| 0x04 | 16 | Checksum | MD5 类摘要，覆盖范围见下 |
| 0x14 | 4 | 版本/未知 | 常见 1 |
| 0x18 | 4 | TotalSize | 容器总字节 |
| 0x1C | 4 | ChunkCount | 偏移表项数 |
| 0x20 | 4×N | ChunkOffsets | 每 chunk 起始偏移（相对文件头） |

每个 chunk 是 `FourCC(4) + Size(4) + Data(Size)`。常见 4CC：`RDEF`（资源定义、常量缓冲名与默认值）、`ISGN`/`OSGN`/`PSGN`（签名语义名）、`ISG1`/`OSG1`（SM5 扩展签名）、`SHDR`（SM4 token 流）、`SHEX`（SM5 token 流）、`STAT`（指令数/资源数）、`SPDB`（调试信息，常含 PDB 路径）、`DXIL`（SM6 bitcode）。

Checksum 覆盖范围各工具实现有出入（常见说法是"头之后全部字节的 MD5"），**需实测**：改一字节后重算，看 `dxc -dumpbin` 是否报错即可确认。CTF 一般不需重算，只有回灌游戏/驱动时才要修。

### 2. SM4/SM5 指令 token 流

`SHDR`/`SHEX` 载荷以 **shader 版本 token** 开头：高位 16 bit 为程序类型（0 像素、1 顶点、2 几何、3 hull、4 domain、5 compute），低 16 bit 为 `major<<4 | minor`，例如 `0x00000040`=ps_4_0、`0x00000050`=ps_5_0、`0x00000051`=ps_5_1。

之后每条指令一个 **opcode token**（DWORD）：bits[10:0] opcode 号；bits[23:11] 指令总长（DWORD 数）；bits[27:24] 操作数个数（SM5 常用，SM4 语义需实测）；bit 30 置位表示紧随 **extended opcode token**（扩展号在低 6 bit，如 `sample_l`、`ld`、`gather4`）；操作数 token 的 bits[1:0] 是类型（0 临时寄存器、1 输入、2 输出、3 索引寻址），其余位编码寄存器号与 swizzle/写掩码。

常用 opcode 号（SM5 取值，写脚本时用反汇编器输出交叉验证）：`add`=0、`discard`=13、`dp4`=17、`itof`=26、`ftoi`=27、`loop`=30、`if`=31、`endif`=32、`break`=34、`mov`=54、`mul`=56、`ret`=62、`sample`=69（扩展）。

**关键认知**：SM4/SM5 是"寄存器 + 定长操作数"的伪汇编，控制流只有 if/loop/switch，无函数调用栈；手工解析极易在长度字段翻车，**优先用现成工具**，只在工具失败时手写解析器。

### 3. DXIL 与 SM6

SM6 不再用 SHEX token，而是编译成 **LLVM bitcode**，塞进 DXBC 容器或被拆成裸 `.dxil`。判别：容器含 `DXIL` 4CC；文件以 `BC C0 DE`（小端 0xDEC04342）开头；`strings` 能看到 `dx.` 前缀 intrinsic 与 `!dx.valver`/`!dx.entryPoints` 元数据。DXIL 1.0–1.8 对应 SM6.0–6.8，由 `-T ps_6_6` 之类目标决定。

处理路径：`dxc -dumpbin` 反汇编回 DXIL IR，或 `llvm-dis` 出 `.ll`。DXIL 是 SSA 形式，比 SM5 token 流更接近 C，反而好读。

### 4. SPIR-V word 流

32 位字流，头部 5 个字：

| 字偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0 | Magic | `0x07230203`（见 `0x03022307` 说明字节序反了） |
| 1 | Version | `0x00010000`=1.0、`0x00010300`=1.3、`0x00010600`=1.6 |
| 2 | Generator | 高 16 位工具 ID、低 16 位版本，glslang=(8,0) |
| 3 | Bound | ID 上界 |
| 4 | Schema | 恒 0 |

之后每条指令首字为 `(wordCount << 16) | opcode`，余下 `wordCount-1` 个操作数。核心 opcode：`OpCapability`=17、`OpMemoryModel`=14、`OpEntryPoint`=15、`OpTypeInt`=21、`OpTypeFloat`=22、`OpTypeVector`=23、`OpTypeStruct`=30、`OpTypePointer`=32、`OpConstant`=43、`OpConstantComposite`=44、`OpFunction`=54、`OpFunctionEnd`=56、`OpVariable`=59、`OpLoad`=61、`OpStore`=62、`OpAccessChain`=65、`OpDecorate`=71、`OpLabel`=248、`OpBranch`=249、`OpBranchConditional`=250、`OpReturn`=253。

找 flag 的两个高价值位置：`OpConstant`（浮点常量按 IEEE754 解释后常能拼字符）与 `OpDecorate` 的 `Location`/`Binding`/`BuiltIn`（判断哪个 uniform 是"密钥"）。`OpTypeInt` 第二操作数是位宽，遇 64 位常量说明一个值占两个字。

### 5. HLSL / GLSL 编译产物对照

| 概念 | HLSL/DXBC | SPIR-V |
| --- | --- | --- |
| 入口 | 版本 token + 单一入口 | `OpEntryPoint`（每 stage 一个） |
| 常量缓冲 | `cb0`、`RDEF` 列变量与默认值 | `OpVariable` + Uniform 存储类 + Block 装饰 |
| 纹理采样 | `sample`/`sample_l` 扩展 opcode | `OpImageSampleImplicitLod`/`ExplicitLod` |
| 控制流 | if/loop/switch + `endif`/`endloop` | `OpLabel` + `OpBranchConditional` + merge 块 |
| 数学库 | 直接 opcode（`dp4`/`rsq`/`rcp`） | `OpExtInstImport "GLSL.std.450"` + `OpExtInst` |
| 调试名 | `SPDB` chunk 带 PDB 路径 | `OpName`/`OpMemberName`（可 strip） |

GLSL 的 `mod`/`pow`/`smoothstep` 落到 GLSL.std.450 扩展指令集，指令号与函数名一一对应；不认识的 `OpExtInst` 号去该表查。

### 6. shader 里藏 flag 的常见手法

- **常量缓冲默认值**：`RDEF` 里"未使用"的 float4 其实是密文或密钥，运行时根本没上传。
- **死代码 / 比较链**：`if (0)` 恒假分支仍保留解密逻辑；逐字符 `if (input[i] == 0x66) score += 1;` 常量即明文。
- **纹理隐写**：shader 采样贴图当字节按 UV 遍历，flag 在资源里不在代码里。
- **渲染到画面**：flag 编码为像素坐标/颜色，必须跑起来截图。
- **数值混淆**：flag 拆进 float 尾数，或按 `x*255` 转字节，需按位模式还原。
- **签名与密码学参数**：`ISGN` 语义名被改成 `FLAG_PART1`；两段大常量 + `%`/`^` 可能是 RSA 的 n/e 或 AES 轮密钥。

## 攻击链与解题流程

### Step 1：判定格式并切片

**前提**：只有二进制，不知是 DXBC / DXIL / SPIR-V。**命令**：

```bash
python3 - <<'EOF'
import struct
d = open('shader.bin','rb').read(); print('size', len(d), 'head', d[:8].hex())
if d[:4] == b'DXBC':
    n = struct.unpack_from('<I', d, 0x1c)[0]
    for o in struct.unpack_from('<%dI' % n, d, 0x20):
        print(d[o:o+4].decode('latin1'), hex(o), struct.unpack_from('<I', d, o+4)[0])
elif d[:4] in (b'\x03\x02\x23\x07', b'\x07\x23\x02\x03'): print('SPIR-V')
EOF
```

**失败分支**：chunk 偏移越界说明容器被裁剪或加了自定义头；改为全文搜 4CC 再向回找 32 字节对齐的头。

### Step 2：反汇编

**前提**：已知容器与 shader 模型。**命令**：

```bash
dxc -dumpbin -Fc out.asm shader.bin 2>/dev/null || dxbc2txt shader.bin > out.asm
spirv-dis shader.spv -o out.spvasm
spirv-cross shader.spv --output out.frag
spirv-cross shader.spv --hlsl --shader-model 50 --output out.hlsl
dxc -dumpbin out.dxil > out.ll.txt ; llvm-dis out.dxil -o out.ll
```

**失败分支**：`Invalid SPIR-V magic number` → 检查是否被 zstd/LZ4 压缩（Vulkan pipeline cache 的 blob 常带自定义头），按 `0x07230203` 搜偏移再切。

### Step 3：静态找数据

**前提**：已有可读汇编。**命令**：

```bash
grep -nE 'd\(|cb0|imm|0x[0-9a-f]{6,}' out.asm | head -40
strings -a shader.bin | grep -iE 'flag|key|pass|secret'
python3 -c "
import re,struct
for m in re.findall(r'0x([0-9a-fA-F]{8})', open('out.asm',errors='ignore').read()):
    f=struct.unpack('<f', bytes.fromhex(m)[::-1])[0]
    print(m, f) if 1e-6 < abs(f) < 1e6 else None"
```

**失败分支**：常量全 0 或 1.0 → 数据不在代码里，转 Step 5。

### Step 4：还原算法

**前提**：已定位比较/异或/查表逻辑。**命令**：

```bash
python3 -c "vals=[0x41,0x43,0x54,0x46];print(bytes(vals).decode('latin1'))"   # 从反汇编填入
```

**失败分支**：逻辑依赖纹理/输入，无法纯静态还原 → 必须动态。

### Step 5：动态抓帧

**前提**：有可运行程序（DX11/12/Vulkan）。**命令**：

```bash
renderdoccmd capture -c "app.exe" -w out.rdc
renderdoccmd replay out.rdc --python dump.py
# 3Dmigoto：d3d11.dll 放 exe 旁，d3dx.ini 设 hunting=1，进游戏按小键盘 0 抓 draw call
```

**失败分支**：程序有反调试或崩溃 → 换 Nsight / apitrace；Vulkan 可用 `vkconfig` 开 validation 层 dump pipeline。

### Step 6：校验答案

**前提**：得到候选 flag。**命令**：`python3 -c "s='flag{x}';print(len(s), all(32<=ord(c)<127 for c in s))"`

**失败分支**：看着对但校验失败 → 回 Step 3 查字节序（大小端、`.xyzw` 分量序）与 `ftoi` 截断方向。

## 常见变体与绕过

- **shader 被加密**：`.cso` 用自定义异或头加密，`DXBC` magic 不出现。搜 `SHEX`/`RDEF` 4CC 逆推密钥，或用 3Dmigoto 在 `CreatePixelShader` 断点 dump 解密后内存。
- **chunk 乱序或重复 / 签名被 strip**：按 4CC 而非顺序解析；只有 `SHEX` 时靠 opcode 里的 `cb0` 索引推变量。
- **SM6 裸 `.dxil`**：无 DXBC 头，直接 `BC C0 DE`。
- **GLSL 手工混淆**：变量名 `_0x1234`、大量 `mix`/`step` 恒等式，先 `spirv-opt --strip-debug` 再看控制流。
- **浮点转字符失败**：可能是 `double`（两 word）或定点数（`x/65536`），按位宽判断。
- **flag 在贴图 / 只给 `.spvasm` 文本**：前者先导出纹理，后者用 `spirv-as` 回转二进制。

## 工具与脚本模板

### DXBC chunk 提取与版本识别

```python
import struct, sys
d = open(sys.argv[1], 'rb').read()
assert d[:4] == b'DXBC', 'not DXBC'
total, n = struct.unpack_from('<II', d, 0x18)
print(f'total={total} chunks={n} size={len(d)}')
for o in struct.unpack_from('<%dI' % n, d, 0x20):
    cc, sz = d[o:o+4].decode('latin1'), struct.unpack_from('<I', d, o + 4)[0]
    print(f'  {cc} off=0x{o:x} size=0x{sz:x}')
    if cc in ('SHDR', 'SHEX'):
        v = struct.unpack_from('<I', d, o + 8)[0]
        print(f'    type={v >> 16} ver={(v & 0xff) >> 4}.{v & 0xf}')
```

### SPIR-V 常量抽取拼 ASCII

```python
import struct, sys
d = open(sys.argv[1], 'rb').read()
w = list(struct.unpack('<%dI' % (len(d) // 4), d))
assert w[0] == 0x07230203, hex(w[0])
print('version=%08x generator=%08x bound=%d' % (w[1], w[2], w[3]))
i, out = 5, bytearray()
while i < len(w):
    cnt, op = w[i] >> 16, w[i] & 0xffff
    if cnt == 0: break
    if op == 43 and cnt >= 3: out.append(struct.pack('<I', w[i+3])[0])   # OpConstant
    i += cnt
print(bytes(b for b in out if 32 <= b < 127))
```

### 批量扫描 shader 目录

```bash
find . -type f \( -name '*.cso' -o -name '*.dxbc' -o -name '*.spv' -o -name '*.dxil' \) -print0 |
while IFS= read -r -d '' f; do
  head -c 4 "$f" | xxd -p | grep -qE '44584243|03022307|bcc0de' && echo "== $f"
  strings -a "$f" | grep -iE 'flag|secret|key' | head -3
done
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 从 chunk 起点解析 SHEX | 漏掉 8 字节 `FourCC+Size` 头 | 前 4 字节应是版本 token 而非 ASCII |
| 按长度推进后 opcode 全乱 | SM4/SM5 长度语义不同或漏扩展 token | 与 `dxc -dumpbin` 行数对齐 |
| SPIR-V 报 magic 错误 | 字节序反了或被压缩 | `xxd -l 8` 确认后解压 |
| 浮点转字符乱码 | 字节序/分量序没对 | 同时试大端与四种分量轮转 |
| `strings` 没 flag 就放弃 | flag 在常量或纹理里 | 走 Step 3 常量扫描 + Step 5 抓帧 |
| IDA 直拖 DXBC / 改字节后加载失败 | IDA 不认 token 流；未重算 checksum | 先转文本/IR；用 `dxc` 重编 |

确认顺序：结构（chunk 表）→ 指令（反汇编）→ 数据（常量/纹理）→ 动态。任一层对不上就先停，别在错误前提下推算法。

## 进阶方向

- 写最小 SM5 token 解释器，把 shader 当纯函数在 CPU 跑，自动爆破输入（逐字符校验题极快）。
- DXIL 的 LLVM IR 交给 `opt`/`lli` 或符号执行（Triton/miasm）求解。
- 解析 Vulkan pipeline cache：`VkPipelineCacheHeaderVersionOne` 头内含多个 SPIR-V blob。
- 用 RenderDoc Python API 批量导出所有 draw call 的 shader 与常量缓冲做自动 diff。

## 参考来源

- [SPIR-V 规范（Khronos，1.6 rev8）](https://registry.khronos.org/SPIR-V/specs/unified1/SPIRV.html)（访问于 2026-12-04）
- [SPIRV-Headers（opcode 与枚举权威表）](https://github.com/KhronosGroup/SPIRV-Headers)（访问于 2026-12-04）
- [SPIRV-Cross（反编译到 GLSL/HLSL/MSL）](https://github.com/KhronosGroup/SPIRV-Cross)（访问于 2026-12-04）
- [DirectXShaderCompiler（DXC，DXIL 与 SM6 参考实现）](https://github.com/microsoft/DirectXShaderCompiler)（访问于 2026-12-04）
- [DXC Wiki（DXIL 版本与 SM6.x 目标）](https://github.com/microsoft/DirectXShaderCompiler/wiki)（访问于 2026-12-04）
- [3Dmigoto（D3D11 shader 抓取/替换）](https://github.com/bo3b/3Dmigoto)（访问于 2026-12-04）
- [RenderDoc（图形调试器与抓帧 API）](https://github.com/baldurk/renderdoc)（访问于 2026-12-04）
- [HLSL 常量缓冲打包规则（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/direct3dhlsl/dx-graphics-hlsl-packing-rules)（访问于 2026-12-04）