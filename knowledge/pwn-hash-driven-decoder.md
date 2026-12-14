---
title: CTF Pwn - 哈希驱动按需解码
categories: ["pwn"]
topics:
  - 逐字节密钥流 key_i = H(seed, offset, counter)
  - 哈希选型：CRC32/FNV/BLAKE2 的强度与成本
  - 按需解码的粒度、缺页与失败分支
  - 种子体积与自校验设计
  - 已知明文反推与 GF(2) 线性弱点
signals:
  - 样本里没有长密钥表，只有 8/16/32 字节常量
  - 解码循环里 imul/rol/xor 混合且带递增计数器
  - 每解 4/8/16 字节就回到同一个函数
  - 同一 payload 在不同偏移处密文互不相同（位置相关）
  - 解码后长度恰等于明文长度、无填充
  - 静态熵接近 7.9，运行后内存出现低熵明文页
  - 换 1 bit 种子整段密文全变（雪崩）
load_when: 当样本没有可提取的长密钥表、解码看似依赖位置与计数，需要判断是否为哈希派生密钥流并决定重建还是反推时加载本文
---

# CTF Pwn - 哈希驱动按需解码

> **适用版本**：Windows 10/11 x64 与 Linux 5.x–6.x 用户态解码器；与具体哈希实现无关
> **最后更新**：2026-12-14
> **覆盖**：密钥流构造、哈希选型与线性弱点、按需解码粒度、种子体积与自校验、已知明文反推
> **参考**：CRC32/FNV/BLAKE2 规范、YARA 与 PE-sieve 的检测口径
> **边界**：本文只讲密钥派生与解码调度，不涉及编码器本体与执行链；编码器形态见 `pwn-shellcode-rolling-xor.md`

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

哈希驱动解码的伪装目标是“看起来像普通校验/解密代码”。判读时先回答三个问题：密钥是查表还是派生、派生是否与位置绑定、解码粒度多大。下面 10 条是静态与动态两侧最常见的第一手信号。

| 看到的现象 | 意味着 | 下一步 |
|---|---|---|
| 全样本搜不到长密钥表，只有 8/16/32 字节常量 | 密钥由哈希派生，常量就是 seed | 找该常量的引用点，确认编码期还是解码期使用 |
| 解码循环里 `imul`/`rol`/`xor` 紧邻一个递增寄存器 | FNV/xxHash 内联实现 | 认常量：`0x01000193` 是 FNV 素数 |
| 每解 4/8/16/32 字节就回到同一个函数 | 块级派生，粒度已确定 | 记录粒度 N，检查与页/节边界的对齐 |
| 同一段明文放在不同偏移，密文全不同 | 密钥与 offset 绑定（位置相关） | 确认 offset 是文件偏移、节内偏移还是 VA |
| 密文长度等于明文长度、无填充块 | 流式 XOR，无分组填充 | 可按字节重建密钥流，不必逆分组 |
| 静态熵接近 7.9，运行后内存出现低熵页 | 按需解码已发生，明文只存在于运行期 | 在解码函数返回处 dump 该页 |
| 改 1 bit seed 后整段密文全变 | 强雪崩（BLAKE2/SipHash/ChaCha） | 放弃穷举，走已知明文或动态 dump |
| 改 1 bit seed 只有局部字节变化 | 弱扩散（CRC/FNV） | 尝试 GF(2) 仿射拟合，可能连 seed 都不用 |
| 解码失败时不报错、静默退出或死循环 | 失败分支是设计的一部分 | 找校验点（checksum/HMAC），把它当“解码正确”的判定器 |
| 同一解码函数被多个调用点复用、参数不同 | 按需解码，offset 由调用方传入 | 逐个调用点记录传入的 offset 区间 |

## 核心知识点

### 密钥流构造的三种写法

（1）逐字节：`key_i = H(seed ‖ LE32(offset+i) ‖ LE32(i)) & 0xff`。最贵，但位置绑定最紧，改一个字节只影响一小段。

（2）块级：`K_b = H(seed ‖ LE32(block))`，一次出 16/32 字节。BLAKE2/ChaCha 的典型用法，调用次数降到 1/16–1/32。

（3）链式：`k_0 = H(seed)`，`k_i = H(k_{i-1})`。没有 counter，状态只有一个哈希值，适合“边解边用”，但无法随机访问。

三个最容易混淆的参数：
- offset 语义：文件偏移 / 节内偏移（RVA）/ 虚拟地址，三者差一个基址，选错会“前对后错”。
- counter 语义：字节计数 / 块计数 / 页计数；页边界处是否重置，是 triage 里最快的证据。
- domain separation：不同节用 `H(tag ‖ …)` 区分，tag 常数往往就是第二个“seed”。

代码形状识别：SSE4.2 的 `crc32` 指令（CRC32C，Castagnoli 多项式）出现在解码循环里，基本可直接判定为 CRC 派生；`imul eax, eax, 0x01000193` 是 FNV；`imul` 加 `rol/ror` 更接近 xxHash。

### 哈希选型：强度与成本（本机实测）

密钥流的安全性完全取决于 H 的非线性。CRC 家族在 GF(2) 上是仿射函数：输出的每一位都是输入位的异或组合再加一个常数，因此已知明文足够多时可以把整张映射解出来，seed 再长也没用。

| 算法 | GF(2) 仿射 | 96 组观测可预测位数 | 4096B 生成耗时（本机） | 速率 |
|---|---|---|---|---|
| CRC32（zlib） | 是 | 8/8 | 0.6–0.7 ms | 5–6 MB/s |
| FNV-1a 32 | 否，只泄漏低 2 位 | 2/8 | 2.7–3.1 ms | 1.3–1.5 MB/s |
| BLAKE2s（块级 32B） | 否 | 0/8 | 0.06–0.07 ms | 55–70 MB/s |

拟合方法：把 `(seed‖i)` 当 64 位输入、常数项占第 65 位，用 96 组随机 64 位消息做 GF(2) 高斯消元，再预测 32 个未参与训练的位置（脚本见“工具与脚本模板”）。逐位可预测意味着“换 seed 也拦不住”，因为攻击者学到的是函数本身，而不是某个种子。

成本结论：Python 里逐字节调用哈希的开销远大于压缩函数本身，块级一次出 32 字节把调用次数降到 1/32，实测差一个数量级。真实样本多为 C 内联、绝对值更快，但“逐字节 vs 块级”的比例关系不变——这也是“无表”样本的 CPU 曲线常呈阶梯状的原因：解码按块推进。

### 按需解码的粒度与缺页处理

粒度有六级：1 / 4 / 8 / 16 / 32 / 页（4096）。粒度越大静态空间越省，但对齐与尾块处理越麻烦；16 字节对齐常见于把哈希输出直接当前 16 字节用。

lazy 解码的三种实现：
- 哨兵位：页首保留“已解码”标记，首次访问翻转。
- bitmap：独立位图按页索引。
- 二次加密：未访问页保持密文，访问时原地替换。

失败路径是 triage 的分水岭：解码失败时原样返回密文（后续执行崩溃）更像“正常校验”，直接 `exit` 或死循环更像“反调试”。两者都说明作者预期“换环境会失败”，这通常指向环境绑定密钥（见第 16 篇）。

跨页与跨节：若 counter 在页边界重置，页尾会解出错误明文，表现为“每 4096 字节出现一段乱码”。这是定位 counter 语义最快的证据。

### 种子体积与自校验

种子来源按出现频率排序：
1. 编译期常量（4–32 字节），最常见。
2. 资源节 / Overlay / 证书尾部（几十到几百字节）。
3. PE 头冗余字段（TimeDateStamp、Checksum、Rich header）。
4. 环境派生（见 `pwn-env-bound-key.md`）。

体积权衡：32 位 seed 只有 2^32 空间，现代多核加 GPU 是小时级甚至分钟级，号称“无表”却用 32 位种子的样本可以直接爆破；64 位起才勉强，128/256 位才对得起“无表”的设计。很多“无表”只是把表换成了可枚举的种子。

自校验：解码后对明文做 checksum/HMAC，不匹配就走失败分支、不落明文。反推时先找校验点——它同时给出“正确解码”的判定标准和失败分支的位置；有些样本的校验和本身也被编码，需要先解出来再比对。

### 已知明文反推与线性弱点

已知明文来源：PE 头 `MZ`、固定 stub 串、零填充、DLL/API 名字符串。拿到任意 8–32 字节明文，就能恢复对应位置的密钥流片段。

位置相关的两条代数事实：
- 同一明文在位置 i、j 的密文异或等于密钥流异或：`c_i ⊕ c_j = k_i ⊕ k_j`，与明文无关。
- 若 H 仿射，任意位置的密钥都可由 65 组观测线性组合得出；实测 CRC32 为 8/8 位、预测 32/32 命中。

周期检测：找最小的 p 使 `k_{i+p} = k_i`。周期往往来自“块号被截断”或“counter 高位丢弃”的省成本写法，一旦找到周期，整段明文可直接解。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入 / 窗口 | 当前状态（2026-12） | 被谁取代或压制 |
|---|---|---|---|
| 逐字节 XOR 密钥流 | 长期 | 条件可用 | 静态熵阈值会被 YARA 加熵规则标记；运行期页被 PE-sieve v0.4.1.1 一类工具 dump |
| CRC32/FNV 派生 | 长期 | 条件可用（密码学上已破） | 已知明文加 GF(2) 拟合，无需 seed |
| 块级 BLAKE2/ChaCha 派生 | 长期 | 可用 | key 仍要落内存；nonce 复用直接致命 |
| 页级 lazy 解码 | 长期 | 条件可用 | 2025-06 Elastic 的调用栈归因把“解码”与“执行”串起来（`unbacked_rwx`、`image_rwx` 标签） |
| 环境绑定 seed | 长期 | 条件可用 | 换机即失效，克隆环境是软肋（见第 16 篇） |
| 自解密加反调试 | 长期 | 已弱化 | 硬件断点与 DR 寄存器检测；ETW-TI 在内核侧，用户态补丁无效 |

2025–2026 检测侧的变化值得单独记一笔：arXiv:2511.21764（2025-11-25）对 8 类变异行为（含数据编码、打包）做了每类 11 个惰性变体的测试，AV 平均检出仅 34%、YARA/Sigma 74%、EDR 76%，三层融合约 92%（FPR 3.5%）。结论不是“编码没用”，而是“单独一层都不够”——解题时也应把静态熵、动态 dump、调用栈三路证据一起看。

## 攻击链与解题流程

以下五步默认在隔离样本上进行，命令以 Linux 侧静态分析加 Windows 侧动态为主，Python 只做离线计算。

### Step 1 判“表”还是“派生”

**目的**：用静态证据排除“长密钥表”假设，确认密钥是派生出来的。

**命令**：

```bash
rabin2 -zz ./sample.bin | wc -l
python3 -c "import collections,math;d=open('sample.bin','rb').read();c=collections.Counter(d);print('entropy',-sum(v/len(d)*math.log2(v/len(d)) for v in c.values()))"
rizin -A -q -c 'afl~dec' ./sample.bin
```

**失败分支**：若确实存在 256 字节以上的高熵表，说明是查表型，转编码器方向（见 `pwn-shellcode-rolling-xor.md`），本文流程不适用。

### Step 2 定位 seed 与 counter 的来源

**目的**：把哈希调用点的两个输入（种子、位置/计数）追到具体字节。

**命令**：

```bash
objdump -d -M intel ./sample.bin | sed -n '/<decode>:/,+60p'
gdb -q ./sample.bin -ex 'b *0x401234' -ex run -ex 'info registers rsi rdi rcx'
```

**失败分支**：寄存器里是地址而非值，说明 seed 在堆/栈上，先对该地址下硬件读断点；若 counter 是常量，说明是链式派生，改用“从初始状态顺序复算”的路线。

### Step 3 重建密钥流并离线解码

**目的**：不改样本，直接用 Python 复算密钥流，得到明文。

**命令**：

```bash
python3 -c "import struct,zlib;seed,off=0x1337C0DE,0x2400;ct=open('payload.bin','rb').read();ks=bytes(zlib.crc32(struct.pack('<II',seed,off+i))&0xff for i in range(len(ct)));open('plain.bin','wb').write(bytes(a^b for a,b in zip(ct,ks)))"
```

**失败分支**：解出乱码但熵明显下降，多半是 offset 用了 RVA 而非文件偏移，或 counter 按块而非按字节；回 Step 2 核对常量。

### Step 4 验证解码正确性

**目的**：证明重建正确，而不是“看起来像明文”。

**命令**：

```bash
python3 -c "d=open('plain.bin','rb').read(); print(d[:2], len(d), d[:16].hex())"
python3 -c "import collections,math;d=open('plain.bin','rb').read();c=collections.Counter(d);print(-sum(v/len(d)*math.log2(v/len(d)) for v in c.values()))"
strings -n 6 plain.bin | head
```

**失败分支**：头部不是 `MZ` 或 `\x7fELF` 且熵仍大于 7.5，回 Step 2；熵降到 5–6 但仍成片乱码，说明粒度或 counter 语义错，重点查页边界。

### Step 5 最小 stub 复现（只解码、不执行）

**目的**：把重建逻辑固化成可复跑的离线解码器，供后续所有静态分析使用。

**命令**：

```python
import hashlib, pathlib, struct
def ks(seed, off, n, blk=32):
    return b"".join(hashlib.blake2s(struct.pack("<II", seed, off // blk + b)).digest()
                    for b in range((n + blk - 1) // blk))[:n]
ct = pathlib.Path("payload.bin").read_bytes()
pathlib.Path("plain.bin").write_bytes(bytes(a ^ b for a, b in zip(ct, ks(0x1337C0DE, 0x2400, len(ct)))))
```

只写文件，不 `mmap`、不 `mprotect`、不跳转。把它固化成 `decode.py <sample> <seed> <off>`，后续分析全部基于 `plain.bin`。

**失败分支**：stub 结果与样本不一致，说明样本用了内联变体（例如 `H(seed ^ i)`），回 Step 2 抄函数体而不是猜公式。

## 常见变体与绕过

### 变体 1 块级派生

一次哈希出 16/32 字节，块号当 counter。识别点：内层是 32 次 XOR 而不是一次；失败点：块边界与页边界不重合时的尾部处理。

### 变体 2 位置混合

`k_i = H(i) ^ offset`。哈希部分与位置无关，offset 单独异或。识别点：改 offset 后密文整体平移；破解点：先恢复 `H(i)` 序列，再算 offset。

### 变体 3 domain separation

不同节/不同用途用 `H(tag ‖ seed ‖ i)`，tag 是第二个常量。识别点：同一函数被不同 tag 调用；破解点：tag 通常在调用点压栈，静态可见。

### 变体 4 种子藏在 PE 头/资源/Overlay

种子不在代码段，而在 `TimeDateStamp`、资源目录或证书尾部。识别点：解码函数从 `PE+0x08` 或资源 API 读值；破解点：`pefile` 一键取出，常与编译时间相关。

### 变体 5 页级 lazy 加 bitmap

只在首次访问时解码整页。识别点：解码函数入参是页号；破解点：在解码返回处下断点 dump，或跑完再整段 dump。

### 变体 6 解码与执行分离

解码到堆，`VirtualProtect`/`mprotect` 后跳转。识别点：RW 分配 → 解码 → 改 RX 三连；破解点：在改权限返回处 dump，此时明文已完整。

### 变体 7 失败分支伪装

校验失败走“假解码”（输出全 0 或固定串）或静默退出。识别点：校验点后有两个明显分支；破解点：把校验点当 oracle，改一个字节看输出是否变化。

### 变体 8 环境绑定 seed

seed 由 CPUID/MAC/卷序列号派生，换机即失效。识别点：解码前有一串环境查询 API；破解点：打补丁固定返回值，或直接在克隆环境里跑（见 `pwn-env-bound-key.md`）。

## 工具与脚本模板

| 工具 | 用途 | 最小命令 / 接口 |
|---|---|---|
| `rabin2` | 列字符串与导入，快速排除长表 | `rabin2 -zz ./sample` |
| `rizin` | 交叉引用定位 seed 常量 | `rizin -A -qc 'axt @ 0x401000'` |
| `objdump` | 反汇编解码循环 | `objdump -d -M intel ./sample` |
| Ghidra | 反编译看 counter 语义 | 反编译 `decode` 函数 |
| x64dbg | Windows 动态取 seed | 在解码函数下断 |
| gdb + pwndbg | Linux 动态取 seed | `b *decode` / `info registers` |
| `pefile` | 读 PE 头/资源/Overlay 找种子 | `pefile.PE(p).OPTIONAL_HEADER.TimeDateStamp` |
| capstone | 反汇编识别循环形状 | `Cs(CS_ARCH_X86, CS_MODE_64)` |
| unicorn | 模拟执行解码函数抽密钥流 | `uc.hook_add(UC_HOOK_CODE, cb)` |
| angr | 符号化求 seed | `p.factory.call_state(...)` |
| PE-sieve | dump 已解码页 | `pe-sieve64.exe /pid N /dmode 3` |
| hollows_hunter | 进程外扫描加密 shellcode | `hollows_hunter64.exe /obfus 3` |
| YARA | 匹配常量与循环形状 | `yara rule.yar ./sample` |

### 可跑脚本：哈希密钥流基准与线性弱点验证

```python
"""hash_stream.py —— 哈希密钥流：成本基准 + GF(2) 线性弱点验证（纯标准库，只读）。"""
import hashlib
import random
import struct
import time
import zlib

SEED = 0x1337C0DE


def fnv1a32(data, h=0x811C9DC5):
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def key_crc(seed, i):
    """每字节一次 CRC32：最常见的“无表”写法。"""
    return zlib.crc32(struct.pack("<II", seed, i)) & 0xFF


def key_fnv(seed, i):
    return fnv1a32(struct.pack("<II", seed, i)) & 0xFF


def ks_block(seed, n):
    """块级：一次 BLAKE2s 出 32 字节，调用次数降到 1/32。"""
    out = bytearray()
    for blk in range((n + 31) // 32):
        out += hashlib.blake2s(struct.pack("<II", seed, blk)).digest()
    return bytes(out[:n])


def solve_gf2(rows, rhs, nvar):
    """GF(2) 高斯消元，返回解掩码；方程组不一致时返回 None。"""
    mat = [[r, b] for r, b in zip(rows, rhs)]
    where, r = [-1] * nvar, 0
    for c in range(nvar):
        sel = next((k for k in range(r, len(mat)) if (mat[k][0] >> c) & 1), None)
        if sel is None:
            continue
        mat[r], mat[sel] = mat[sel], mat[r]
        for k in range(len(mat)):
            if k != r and (mat[k][0] >> c) & 1:
                mat[k][0] ^= mat[r][0]
                mat[k][1] ^= mat[r][1]
        where[c] = r
        r += 1
    if any(mask == 0 and b for mask, b in mat[r:]):
        return None
    return sum(1 << c for c in range(nvar) if where[c] >= 0 and mat[where[c]][1])


def fit_bit(key_fn, bit, rng, samples=96):
    """把 key 的第 bit 位拟合成 (seed||i) 的仿射函数，第 64 位为常数项。"""
    rows = [rng.getrandbits(64) | (1 << 64) for _ in range(samples)]
    rhs = [(key_fn(m & 0xFFFFFFFF, (m >> 32) & 0xFFFFFFFF) >> bit) & 1 for m in rows]
    return solve_gf2(rows, rhs, 65)


def predict_hits(mask, key_fn, bit, rng, n=32):
    """用拟合结果预测 n 个未参与训练的位置，返回命中数（32 表示完全可预测）。"""
    if mask is None:
        return 0
    return sum(((bin(m & mask).count("1") & 1) ==
                ((key_fn(m & 0xFFFFFFFF, (m >> 32) & 0xFFFFFFFF) >> bit) & 1))
               for m in (rng.getrandbits(64) | (1 << 64) for _ in range(n)))


def main():
    print("[*] 4096 字节密钥流的生成成本（越小越便宜）")
    for name, f in (("crc32", lambda n: bytes(key_crc(SEED, i) for i in range(n))),
                    ("fnv1a", lambda n: bytes(key_fnv(SEED, i) for i in range(n))),
                    ("blake2s", lambda n: ks_block(SEED, n))):
        t = time.perf_counter()
        data = f(4096)
        dt = time.perf_counter() - t
        print(f"    {name:8} {dt * 1000:6.2f} ms  {len(data) / dt / 1e6:6.2f} MB/s")

    rng = random.Random(1)
    print("[*] 96 组观测逐位拟合，再预测 32 个未见位置")
    for name, fn in (("crc32", key_crc), ("fnv1a", key_fnv)):
        good = [b for b in range(8) if predict_hits(fit_bit(fn, b, rng), fn, b, rng) == 32]
        print(f"    {name:8} 可线性预测 {len(good)}/8 位 {good}")


if __name__ == "__main__":
    main()
```

本机输出（Python 3.12.6 / Windows 11，单次运行，量级参考）：

```text
crc32 0.64 ms（6.45 MB/s）| fnv1a 3.12 ms（1.31 MB/s）| blake2s 块级 0.07 ms（62.92 MB/s）
可线性预测：crc32 8/8 位 [0..7]；fnv1a 2/8 位 [0, 1]
```

把 `key_crc` 换成目标样本的派生式即可复用；脚本只读常量、只打印，不执行任何解码。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 解出全是 `0x00` 或 `0x41` | offset 用错（VA 与文件偏移混用） | 打印两者差值后重解，看头部是否回到 `MZ` |
| 每 4096 字节出现一段乱码 | counter 在页边界重置 | 在解码函数里打印 `counter @ page`，观察是否归零 |
| 熵仍是 7.9 | 只解了头部，或长度算错 | 按页统计熵，定位第一段低熵页 |
| 换机器后解码失败 | seed 环境绑定 | 对比 CPUID/卷序列号（见第 16 篇） |
| 拟合预测失败 | H 非线性，或漏了 domain tag | 换输出位重拟，检查调用点的 tag 常量 |
| 解码成功但执行崩溃 | 尾块填充/长度未对齐 | 检查末尾 16 字节与明文长度字段 |
| 脚本运行后挂起 | 样本反调试（ptrace/DR 检测） | 先静态解，或改用硬件断点并跳过检测点 |
| 校验和通过但明文错 | 校验和也参与编码 | 先解校验和字段，再比对其覆盖范围 |

## 进阶方向

- 用 unicorn 模拟解码函数，hook 内存写直接抽密钥流，绕开公式猜测。
- angr 符号化求 seed：约束“明文以 `MZ` 开头”“长度字段自洽”，让求解器反推种子。
- 把 GF(2) 拟合工具化，区分 CRC32/CRC32C/CRC64 的多项式，自动识别仿射派生。
- 研究 nonce 复用：ChaCha20/CTR 下同一 nonce 两段密文异或即明文异或。
- 与环境绑定密钥组合：先破绑定（补丁或克隆环境），再按本文流程复算。
- 检测侧用 YARA 写“常量 + 循环形状”规则，比纯熵规则更抗变形。
- 跨架构：ARM64 的 `crc32` 指令族同样是 GF(2) 线性的，拟合方法可直接迁移。

## 参考来源

1. Elastic Security Labs，John Uhlmann，《Call Stacks: No More Free Passes For Malware》（2025-06-12）：调用栈归因可区分 `unbacked_rwx`、`image_rwx` 等解码后执行形态。https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware （访问于 2026-12-14）
2. arXiv:2511.21764，《Adaptive Detection of Polymorphic Malware...》（2025-11-25）：8 类变异各 11 个惰性变体，AV 34%、YARA/Sigma 74%、EDR 76%、三层融合约 92%。https://arxiv.org/abs/2511.21764 （访问于 2026-12-14）
3. MITRE ATT&CK，T1480.001 Execution Guardrails: Environmental Keying（v2.0，2026-05-12）：环境派生密钥的攻防实例与检测策略 DET0474。https://attack.mitre.org/techniques/T1480/001/ （访问于 2026-12-14）
4. hasherezade，PE-sieve v0.4.1.1：dump 已解码页与 shellcode 扫描的字段口径。https://github.com/hasherezade/pe-sieve/releases/tag/v0.4.1.1 （访问于 2026-12-14）
5. YARA 官方文档，《Writing YARA rules》：字符串、熵与模块化规则的语法。https://yara.readthedocs.io/en/stable/writingrules.html （访问于 2026-12-14）
6. Python 文档，《zlib — Compression compatible with gzip》：`zlib.crc32` 的接口与初值语义。https://docs.python.org/3/library/zlib.html （访问于 2026-12-14）
7. BLAKE2 官方站点，《BLAKE2 — fast secure hashing》：BLAKE2s/b 规格、RFC 7693 与性能数据。https://www.blake2.net/ （访问于 2026-12-14）
8. Landon Curt Noll，《Fowler–Noll–Vo hash function》：FNV-1/FNV-1a 的素数常量与算法描述。https://www.isthe.com/chongo/tech/comp/fnv/index.html （访问于 2026-12-14）
