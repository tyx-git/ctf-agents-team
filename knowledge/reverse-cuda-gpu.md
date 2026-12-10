---
title: "CTF Reverse - CUDA 与 GPU kernel 逆向：PTX、SASS 与 fatbin"
categories: ["reverse"]
topics:
  - "fatbin/cubin 容器结构"
  - "PTX 与 SASS 的对应"
  - "kernel 参数与内存模型"
  - "反编译到伪 C"
signals:
  - "附件是 .cubin/.fatbin 或 ELF 里含 .nv_fatbin 段"
  - "字符串出现 .version/.target/.entry 或 sm_86 等架构"
  - "题目要求还原 GPU 上的校验逻辑"
  - "存在 cudaMalloc/cudaMemcpy 调用"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - CUDA 与 GPU kernel 逆向：PTX、SASS 与 fatbin

> **适用版本**：CUDA 11.x–12.x、PTX ISA 7.x–8.x、sm_50–sm_90；sm_100+（Blackwell 及以后）的新指令需更新版 toolkit，需实测
> **最后更新**：2026-12-10
> **覆盖**：fatbin 与 cubin 容器解析、PTX/SASS 阅读、kernel 参数与内存模型、立即数取 flag、CTF 降维打法
> **参考**：CUDA Binary Utilities、PTX ISA、CUDA C++ Programming Guide、Nsight Compute 文档、NVIDIA 开发者博客（均为官方入口）

**与既有文章的分工**：本文只做 CUDA kernel 的静态逆向（容器、PTX/SASS、参数布局与内存模型）；GPU 驱动与内核侧的攻击面见 `pwn-gpu-driver-attack.md`，SIMD 向量化指令的还原见 `reverse-simd-vector.md`。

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

**信号一：`readelf -h` 的 Machine 显示 `NVIDIA CUDA architecture`**。这对应 `e_machine = 190`（`EM_CUDA`），是 cubin 的硬特征，与扩展名无关——题目常把 cubin 改名成 `kernel.bin` 或塞进 `.so`。宿主还是 x86 ELF 时，改看段表里有没有 `.nv_fatbin` 与 `.nvFatBinSegment`，两个段同时出现基本可以确定是 nvcc 产物。

**信号二：hexdump 头命中两个魔数之一**。偏移 0 读到 `50 ed 55 ba` 是 fatbin blob 本体（magic `0xBA55ED50`）；读到 `b1 43 62 46` 是 `.nvFatBinSegment` 里的 wrapper（`0x466243b1`，`FbC\xb1` 家族），它只是一张指针表，顺着第三个字段的指针才到真载荷。`xxd -l 16` 一眼分辨，千万别在 wrapper 里按条目表解析，会立刻越界。

**信号三：PTX 文本与架构串**。`.version 7.8`、`.target sm_86`、`.address_size 64`、`.visible .entry`、`.reg .b32 %r<` 是 PTX 的指纹，纯文本、`file` 只会说 ASCII text。条目被压缩过时 `strings` 可能只剩 `sm_86`、`.nv.info` 之类残片，仍足够推断架构与工具链版本。

**信号四：宿主侧 CUDA API 符号**。出现 `cudaMalloc`、`cudaMemcpy`、`cudaLaunchKernel`、`__cudaRegisterFatBinary`、`__cudaPushCallConfiguration`，或 `ldd` 能见 `libcudart.so*`、`libcuda.so.1`，说明确实有 kernel 要跑。注意 `cuModuleLoadData` 的入参可能在堆上，此时 `.nv_fatbin` 里是空的。

**信号五：校验逻辑“不像 CPU 代码”**。输入被 `cudaMemcpy` 拷进显存、kernel 里逐字节比较、宿主只看返回值判对错；附件很小，x86 侧没有长循环，反汇编里找不到逐字符比较。这类题的 flag 往往就是 kernel 里的立即数或 `__constant__` 表初值。

Triage 决策（按序命中即停）：

1. `file`/`readelf -h` 定容器：`e_machine=190` 或含 `.nv_fatbin` 就走容器解析；纯 PTX 文本直接跳到 Step 3。
2. `cuobjdump -lelf`/`-lptx` 列出全部条目，把出现的 arch 记下来，避免只分析一个变体。
3. 先 `cuobjdump -xelf all` 落盘，再 `strings` 与立即数粗扫；命中 flag 形态就停手。
4. 有 PTX 就读 PTX 恢复参数与比较链；只有 cubin 时才 `nvdisasm` 全反汇编。
5. 静态走不通再找 GPU 做动态验证；纯静态分析自始至终不需要显卡。

## 核心知识点

### 1. fatbin 容器：0x10 头与条目表

`.nv_fatbin` 段（部分材料写作 `__nv_fatbin`）里是一串 fatbin blob，每个 blob 开头固定 0x10 字节：magic `0xBA55ED50`、u16 version（现为 1）、u16 header_size（通常 0x10）、u64 fatbin_size（含头的总长）。条目表从 `header_size` 处开始，每条自带 `kind`（1=PTX 文本、2=cubin/ELF）、`header_size`、`padded_payload_size`（含对齐填充，决定下一条起点）与 `payload_size`，载荷紧跟条目头。驱动按“精确匹配 arch 的 cubin 优先、否则 JIT 最新 PTX”选一条，所以同一容器里可能有多份行为不同的代码，必须逐个抽。

```text
00000000  50 ed 55 ba 01 00 10 00  <8B 总长>  |P.U.....|
          magic 0xBA55ED50  ver=1  header_size=0x10
00000010  <u16 kind> <u16 ver> <i32 hdr> <i64 padded> <i32 payload>
          kind 1=PTX 文本，2=cubin(ELF)；padded 决定下一条位置
00000020  ... <u32 arch，86=sm_86> ... <u64 bin_info，平台/调试/压缩>
```

`bin_info` 的压缩位是社区逆向出来的取值（zlib `0x1000`、LZ4 `0x2000`/`0x4000`、zstd `0x8000`），CUDA 13 起基本只剩 zstd，**需实测**。`cuobjdump -xelf all` 会自动解压落盘，手写解析器得先解压再当 ELF 读。

失败分支：`readelf -S` 查不到 `.nv_fatbin` → 附件多半是被裁过的裸 cubin 或加了壳，改从字符串/魔数搜偏移再切。

### 2. cubin 的 ELF 特征

cubin 是标准 ELF64，但 `e_machine` 为 `EM_CUDA`(190)，`EI_OSABI` 也是非标准值（CUDA 12 常见 `0x33`、CUDA 13 常见 `0x41`，属观察值而非规范），`e_flags` 低位编码目标 SM，具体含义**需实测**对照。它按 kernel 分节而非合并成一个 `.text`：`.text.<mangled>` 是指令、`.nv.info.<mangled>` 是 kernel 元数据（含 `EIATTR_KPARAM_INFO`，记录的参数 ordinal/offset/size 直接给出参数布局）、`.nv.constant0.<mangled>` 是该 kernel 的常量 bank 0（参数就落在这里）、`.nv.shared.<mangled>` 是静态 shared 大小。因此“有哪些 kernel”只要列节名，比读符号表更可靠。

```bash
readelf -h k.cubin | grep -E 'Machine|Flags|OS/ABI'
readelf -S k.cubin | grep -E 'nv.info|nv.constant0|\.text'
nvdisasm -c k.cubin > k.sass          # 全反汇编，-c 只出代码段
nvdisasm -c -fun _Z5checkPKc k.cubin  # 只出指定 kernel
cuobjdump -sass app | sed -n '1,80p'
```

失败分支：`nvdisasm` 报 unknown architecture 或输出为空 → arch 超出该工具链支持范围，或拿到的是压缩载荷；先 `-xelf` 解开再试。

### 3. PTX：.entry/.param/.reg 与参数顺序

PTX 是虚拟 ISA 文本，头三行 `.version`/`.target`/`.address_size` 固定，`.visible .entry` 定义一个 kernel，参数按声明顺序逐个 `.param`。函数体的 `.reg .b32 %r<6>` 是**声明上界**（编号 0..5 的虚拟寄存器池），不是“用了 6 个寄存器”。要还原函数签名和参数顺序，`ld.param` 是唯一权威：每个 `ld.param` 必带一个 `.param` 名，顺序与宿主 `<<<>>>` 展开时压入的一致。同一件事在 SASS 里退化成 constant bank 0 的读取——`LDC`，或被折叠成 `MOV R1, c[0x0][0x160]` 之类（参数区起点随架构变化，Ampere 常见 `0x160`、Hopper 常见 `0x210`，需实测）。别把 `ld.param` 与 `ld.global` 混了：前者进常量 bank，后者才是 `LDG`。

```ptx
.version 7.8
.target sm_86
.address_size 64
.visible .entry _Z5checkPKcj(
    .param .u64 _Z5checkPKcj_param_0,
    .param .u32 _Z5checkPKcj_param_1)
{
    .reg .b32 %r<6>;
    .reg .b64 %rd<2>;
    ld.param.u64 %rd1, [_Z5checkPKcj_param_0];
    ld.param.u32 %r1, [_Z5checkPKcj_param_1];
```

失败分支：PTX 条目缺失（只给了某 arch 的 cubin）→ 参数顺序改从 `.nv.info` 的 KPARAM 表或 `c[0x0]` 的读取偏移反推。

### 4. 线程与内存模型

`%tid.x` 是 CTA 内线程号，`%ntid.x` 是 blockDim，`%ctaid.x`/`%nctaid.x` 是 blockIdx/gridDim，`%laneid` 是 warp 内 0–31。内存空间分四类：`.global`（`cudaMalloc`，SASS 的 `LDG`/`STG`）、`.shared`（`__shared__`，`LDS`/`STS`）、`.local`（寄存器溢出，物理仍在 global，`LDL`/`STL`）、`.const`（`__constant__`，`LDC`）。`__syncthreads` 落成 `bar.sync 0`，SASS 里是 `BAR.SYNC 0x0`。

对逆向的意义是一句话：**数据并行把控制流抹平了**。每个线程跑同一段标量代码，你看到的比较/分支只是“单线程视角”；长度 N 的逐字节校验通常由 N 个线程各比一个字节，索引来自 `tid` 而非常量，于是“flag 顺序”藏在地址计算里。

```ptx
    mov.u32 %r1, %tid.x;        // 线程号
    mov.u32 %r2, %ntid.x;       // blockDim.x
    mov.u32 %r3, %ctaid.x;      // blockIdx.x
    shl.b32 %r4, %r1, 2;        // i * 4
    st.shared.u32 [%r5], %r6;
    bar.sync 0;                 // __syncthreads
```

失败分支：看到 `%laneid`、`shfl.sync`、`redux.sync` → 存在 warp 内规约，单线程建模失效，必须按 32 通道整体还原。

### 5. SASS 阅读与立即数搜索

SASS 是每架构的真实机器码，`nvdisasm` 输出“地址 + 指令 + 操作数 + 数据流注记”。高频组合：`IMAD.MOV.U32 R1, RZ, RZ, Rx` 等价 MOV；`IMAD R2, R4, 0x4, R1` 是基址+索引*4；`ISETP.NE.AND P0, PT, R4, 0x66, PT` 是比较；`@P0 BRA 0x90` 条件跳转；`SHF.L.U32` 移位；`PRMT` 按字节重排，字符打包题必见；`LDC`/`LDG.E` 分别取常量 bank 与显存。CTF 里最值钱的是立即数：`MOV R0, 0x666c6167` 就是四个字符，64 位常量由两条 `MOV`/`MOV32I` 拼出。

```python
import re, sys
pat = re.compile(r'0x([0-9a-fA-F]{8,16})')
for ln in open(sys.argv[1], errors='ignore'):
    for h in pat.findall(ln):
        chunks = [h[i:i+8] for i in range(len(h) - 8, -1, -8)]
        s = b''.join(bytes.fromhex(c)[::-1] for c in chunks)
        if len(s) >= 4 and all(32 <= x < 127 for x in s):
            print(repr(s.decode()),
                  '|', ln.strip()[:56])
```

失败分支：立即数全是 `0x0`/`0xffffffff`，或只剩 `RZ` → 比较值来自常量 bank 或 shared；改扫 `c[0x0][...]` 偏移，并找先写后读的 `STG`/`STS` 初始化点。

### 6. CTF 降维顺序

固定三级台阶：`strings` + 立即数 → PTX → SASS 全反汇编。理由是信息密度倒挂：SASS 里地址、寄存器复用、谓词执行把语义打散，PTX 还带 SSA 味、接近 C，而多数 CTF kernel 就是“逐字节比较 + 异或/查表”，第一级就够。静态分析完全不需要 GPU：`nvcc`、`ptxas`、`nvdisasm` 都只吃文件；只有要验证输入输出、或 kernel 依赖 `__constant__` 表/纹理时才需要真卡，装驱动即可，不必装完整 toolkit 运行时。

```bash
strings -a -n 4 app | grep -iE 'flag|ctf|sm_[0-9]+|\.version|\.target'
cuobjdump -lelf app; cuobjdump -lptx app   # 先列清单，别急着抽
cuobjdump -xelf all app                    # 落盘每个 cubin（自动解压）
cuobjdump -ptx app > a.ptx                 # 可读性最好的一层
nvdisasm -c k.sm_86.cubin > k.sass
```

失败分支：`strings` 只剩架构串、`cuobjdump -ptx` 空 → 说明只嵌了 cubin；按 arch 从新到旧逐个 `nvdisasm`，先用节名最短的 kernel 试。

## 攻击链与解题流程

### Step 1：定容器并列出条目

**目的**：确认是 fatbin 容器、裸 cubin 还是纯 PTX，并列出全部 arch 变体，避免只分析一个。

**命令**：

    file app; readelf -S app | grep -iE 'nv_fatbin|nvFatBin|nv.info'
    cuobjdump -lelf app; cuobjdump -lptx app

**失败分支**：`cuobjdump` 报 not a CUDA binary → 文件被壳包过（常见异或头或自定义段），回 Triage 信号二按魔数搜偏移。

### Step 2：抽出 cubin 并锁定架构

**目的**：拿到能反汇编的 ELF，并确定 sm 号以选对工具链。

**命令**：

    cuobjdump -xelf all app      # 产出 a.1.sm_86.cubin 一类文件
    readelf -h a.1.sm_86.cubin | grep -E 'Machine|Flags'

**失败分支**：只抽出 `.ptx` 没有 cubin → 直接走 Step 3；抽出的 cubin 零字节说明该条目是压缩 + 头部声明不一致，改用 `-xelf` 单条指定编号。

### Step 3：读 PTX 恢复签名与逻辑

**目的**：用 `.param`/`ld.param` 还原参数顺序与类型，用 `ld/st` 的空间后缀判断数据流向。

**命令**：

    cuobjdump -ptx app > a.ptx
    grep -nE '\.entry|\.param|ld\.param|st\.global' a.ptx | head -40

**失败分支**：PTX 是压缩条目而 `cuobjdump` 解不开 → 跳过这一级，用 SASS 的 `c[0x0]` 读取偏移配合 `.nv.info` 反推签名。

### Step 4：SASS 取常量拼 flag

**目的**：从 `ISETP` 的比较值、`MOV` 的 32/64 位立即数、常量表里直接读出明文或密钥。

**命令**：

    nvdisasm -c k.sm_86.cubin > k.sass
    grep -nE 'ISETP|MOV|LDC|PRMT|SHF' k.sass | head -60

**失败分支**：比较值来自 shared/纹理 → 找写它的初始化 kernel 或 `__constant__` 表，转 Step 5。

### Step 5：复现校验并验证

**目的**：把 kernel 逻辑重写成 Python/C 跑一遍，喂候选 flag 验证；有卡则直接起原程序。

**命令**：

    nvcc -arch=sm_86 -cubin check.cu -o check.cubin   # 编译不需要 GPU
    nvcc -arch=sm_86 -o check check.cu && ./check      # 这一步才要真卡
    compute-sanitizer --tool memcheck ./check          # 旧名 cuda-memcheck

**失败分支**：无 GPU 且原程序无法运行 → 用 `ptxas` 重编手改的 PTX 做对照实验，别在动态上死磕。

## 常见变体与绕过

- **只有 PTX 没有 cubin**：驱动在目标卡上 JIT 出 SASS，静态就以 PTX 为准；注意 `.target` 影响指令选择，同一 PTX 在不同 sm 上可生成不同比较链。
- **条目被压缩**：`bin_info` 标了算法，`cuobjdump -xelf` 会自动解；手解时 CUDA 13 起按 zstd 处理，先 `zstd -d` 再当 ELF。
- **多架构行为不一致**：同一 fatbin 里 sm_86 与 sm_90 的常量可能不同（架构特化或故意埋雷），必须逐 arch 抽出来对比。
- **校验表在常量区**：用户定义的 `__constant__` 数组多在 `.nv.global`，kernel 自己的常量在 `.nv.constant0.<kernel>`；两处都用 `readelf -x` dump，比追 `LDC` 快得多。
- **运行时才解密**：宿主先解壳再 `cuModuleLoadData`，二进制只存在于堆上；静态无解，改 hook `cuModuleLoadData` 抓入参。
- **带 `-lineinfo` 编译**：`nvdisasm -g` 能插入源码行号，几乎白给；CTF 少见，但值得先试一次。

## 工具与脚本模板

### fatbin 条目遍历与载荷落盘

传入从 `.nv_fatbin` 切出的 blob（或裸 `.fatbin`）。`p` 是条目起点，`padded` 含对齐填充，所以推进用 `padded` 而不是 `hdr+payload`；载荷从 `p+hdr` 起、长 `payload` 字节。

    import struct, sys
    d = open(sys.argv[1], 'rb').read()
    assert struct.unpack_from('<I', d, 0)[0] == 0xBA55ED50, '不是 fatbin blob'
    ver, hsz, total = struct.unpack_from('<HHQ', d, 4)
    p = hsz
    while p + 0x20 <= min(total, len(d)):
        kind, _, hdr, padded, size = struct.unpack_from('<HHiqi', d, p)
        body = d[p + hdr:p + hdr + size]
        ext = 'ptx' if kind == 1 else 'cubin'
        open('entry_%x.%s' % (p, ext), 'wb').write(body)
        print('kind=%d hdr=0x%x payload=0x%x' % (kind, hdr, size))
        p += padded or (hdr + size)

注意：`size` 是压缩后的字节数，本脚本不负责解压；要可读 PTX 就改用 `cuobjdump -xptx`。

### 批量抽取与反汇编

`-lelf` 只列清单不动磁盘，`-xelf all` 才落盘；`nvdisasm -c` 只出代码段，省掉 ELF 头噪声。

    app=$1
    cuobjdump -lelf "$app"; cuobjdump -lptx "$app"
    cuobjdump -xelf all "$app"
    for c in *.cubin; do nvdisasm -c "$c" > "${c%.cubin}.sass"; done
    grep -l 'ISETP' *.sass

`grep -l` 用来快速定位“有比较链”的那份，通常是校验 kernel。

### 无 GPU 侧的编译与对照

`-cubin` 只做编译链接、不需要显卡；`cuobjdump -sass` 用它验证自己对同一段 C 的预期是否与编译器产物一致。

    nvcc -arch=sm_86 -cubin check.cu -o check.cubin
    cuobjdump -sass check.cubin | grep -E 'ISETP|MOV' | head -40
    ptxas -arch=sm_86 edited.ptx -o edited.cubin   # 手改 PTX 后重编

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `0x466243b1` 当载荷头 | 在 `.nvFatBinSegment` 里按条目解析，立刻越界 | 它是 wrapper 指针表；真头在 `.nv_fatbin`，magic 是 `0xBA55ED50` |
| IDA 直接拖 `.cubin` | 能看到 ELF 结构，反汇编区空白或乱码 | IDA 不认 `EM_CUDA` 指令集，用 `nvdisasm` 或 `cuobjdump -sass` |
| 按 x86 习惯找参数 | 以为参数在栈上或 `rdi`/`rsi` 里 | kernel 参数在 constant bank 0；PTX 看 `ld.param`，SASS 看 `c[0x0][...]` |
| 只抽了一个 arch | 分析 sm_86 却没看 sm_90，常量对不上 | 先 `cuobjdump -lelf` 列全，逐 arch 抽出来对比 |
| 把 `%r5` 当第 5 号寄存器 | 以为寄存器编号固定，跨 kernel 套用 | `.reg .b32 %r<6>` 只是声明上界，编号是虚拟的、可重排 |
| 立即数字节序读反 | 拼出的字符串是倒序或半对半错 | SASS 常量按小端落位；64 位要按两段从低位向高位读 |

验证顺序：容器（魔数/条目）→ 条目（arch 与 kind）→ 指令（PTX 或 SASS）→ 数据（立即数/常量表）。任一层对不上就先停，不要在错误前提下推算法；flag 候选要过一遍“可打印 + 长度 + 前缀”三项自检。

## 进阶方向

- 给 fatbin/cubin 写最小解析器，把每个 arch 的 kernel 抽成独立文件并做哈希比对，专门抓“多架构行为不一致”。
- 用 Triton/miasm 对 SASS 的比较链做符号执行，逐字节求解输入，全程不碰显卡。
- 写 ptx→C 的转换器：PTX 是扁平的三地址码（`%r` 虚拟寄存器可重赋值，但形态接近 SSA），比 SASS 好处理得多，产出的伪 C 可直接喂给 z3。
- 用 LD_PRELOAD 或 eBPF uprobe hook `cuModuleLoadData`，抓取运行时才出现的 cubin，覆盖“堆上加载”类题目。
- 跟进 Blackwell 起的 sm_100+ 新指令与 Tensor Core 相关 opcode，老工具链认不出，需要新版 `nvdisasm` 与对应 PTX ISA 章节。

## 参考来源

1. CUDA Binary Utilities（`cuobjdump`/`nvdisasm` 官方手册）：https://docs.nvidia.com/cuda/cuda-binary-utilities/index.html （访问于 2026-12-10）
2. PTX ISA（版本、指令语义与 `.param`/`ld.param` 定义）：https://docs.nvidia.com/cuda/parallel-thread-execution/index.html （访问于 2026-12-10）
3. CUDA C++ Programming Guide（执行模型、内存层次与 `__syncthreads`）：https://docs.nvidia.com/cuda/cuda-c-programming-guide/index.html （访问于 2026-12-10）
4. Nsight Compute 文档入口（SASS 与源码对照、性能计数器）：https://docs.nvidia.com/nsight-compute/ （访问于 2026-12-10）
5. NVIDIA Developer Blog（架构与工具链文章入口）：https://developer.nvidia.com/blog/ （访问于 2026-12-10）
6. NVIDIA/cuda-samples（可本地编译的最小 kernel 参考）：https://github.com/NVIDIA/cuda-samples （访问于 2026-12-10）
