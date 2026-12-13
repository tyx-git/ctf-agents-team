---
title: "CTF Pwn - 加密 Shellcode Loader"
categories: ["pwn"]
topics:
  - "RC4 与 AES-CTR 载荷加密"
  - "ChaCha20 无表实现"
  - "密钥来源与硬编码拆分"
  - "解密后就地执行与页权限"
  - "反射式 PE 加载与重定位"
  - "载荷熵值与解密窗口"
signals:
  - "磁盘或流量中的载荷熵值高于 7.5 bits/byte"
  - "内存高熵块在执行前突降为低熵"
  - "出现 aesenc/aeskeygenassist 或常量 0x61707865"
  - "VirtualProtect 序列 RW 写入后立刻改 RX 并起线程"
  - "样本带 MZ 头却没有导入表（反射加载器）"
  - "进程内出现模块列表之外的第二份 PE 映像"
  - "栈上短生命周期明文，函数返回后未擦除"
load_when: "载荷在磁盘或流量中被按特征匹配、需要判断是加密壳还是普通压缩时加载；也用于评估解密窗口、密钥硬编码强度，以及反射式加载会被哪一层检测抓住。"
---

# CTF Pwn - 加密 Shellcode Loader

> **适用版本**：Windows 10 19041–19045 / Windows 11 22621–26100（AES-NI 自 Westmere 起可用）；Ubuntu 22.04/24.04 x86_64；OpenSSL 3.x
> **最后更新**：2026-12-13
> **覆盖**：RC4/AES-CTR/ChaCha20 在 shellcode 内的实现与体积、密钥来源、解密窗口与页权限、反射式 PE 加载偏移、熵与静态扫描、检测侧证据
> **参考**：NIST SP 800-38A、RFC 8439、Microsoft PE 格式规范、MITRE ATT&CK T1027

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

加密 loader 的识别核心是"熵的突变"：静态高熵、运行期解密、执行前权限翻转，三者构成一条可观测链。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 载荷整体熵 > 7.5，且前 64 字节无合法指令 | 加密或压缩 | 分块算熵，找熵最低的头部（可能是解密 stub） |
| 头部熵低、尾部熵高，交界处有循环 | stub + 密文 | 反汇编 stub，找 256 次迭代或 16 字节块循环 |
| 出现 `aesenc`/`aesdec`/`aeskeygenassist` | AES-NI 硬实现 | 确认 `CPUID.1:ECX[25]`，并定位轮密钥与计数器 |
| 出现 `61 70 78 30`/`33 22 64 6e` 等常量 | ChaCha20 的 "expand 32-byte k" | 按 64 字节块找计数器累加点 |
| 有 `MZ` 但导入表为空、节表异常 | 反射式加载器 | 查 `e_lfanew`、重定位表与 `DllMain` 调用 |
| `VirtualProtect` 出现 RW → RX 两次调用 | 解密后提权执行 | 抓 `NtProtectVirtualMemory` 的 `NewProtect` 与长度 |
| 进程内出现第二份 `PE` 映像但不在模块列表 | 手动映射 | `PE-sieve` 的 "unmapped"/"replaced" 检测 |
| 内存高熵区在 1 秒内变低熵 | 解密动作发生 | 定时采样（200ms）抓熵曲线，定位解密时刻 |
| `CPUID.1:ECX[25]`（AES-NI）是否置位 | 决定能否用 `aesenc`，否则必须走软件实现 | `coreinfo -f` 或自写 `cpuid` 检查 `ECX bit 25` |

补充判据：stub 里出现 `rep stosb` 清零 + 一段 `xor` 循环 → 常见的"解密并清 key"模式；`RtlZeroMemory` 调用在解密后紧跟 → 作者意识到残留问题；反之没有任何清零动作的样本，密文解密后 key 长期留在栈上，是最容易做内存取证的。

## 核心知识点

### 3.1 三种原语的体积与实现代价

| 原语 | 解密 stub 体积（x64） | 吞吐 | 是否需要 CPUID 检查 | 静态特征 |
| --- | --- | --- | --- | --- |
| 单字节/多字节 XOR | 15–30 B | 极高 | 否 | 循环 + 固定 key，YARA 秒杀 |
| RC4 | 70–110 B | 中 | 否 | 256 次 KSA 循环 + `& 0xFF` 掩码 |
| AES-128-CTR（AES-NI） | 90–140 B | 极高（~1 B/cycle） | 是（`ECX[25]`） | `aesenc` 指令族 + 16 字节计数器 |
| ChaCha20 | 200–300 B | 高（纯整数） | 否 | 常量 `0x61707865` + `rol 16/12/8/7` |
| TEA/XTEA | 120–180 B | 中 | 否 | 常量 `0x9E3779B9` |

RC4 的 KSA 是唯一能让静态扫描器"看懂"的部分：`for (i=0;i<256;i++)` 的 256 次循环、`j = (j + S[i] + key[i%len]) & 0xFF`、两次交换，这四个动作的组合在 YARA 里对应"RC4 实现"规则（如 `RC4_KSA` 一类），所以 RC4 的价值只在"让载荷在传输/落盘时不可读"，不在躲检测。AES-NI 版本反而更隐蔽：`aesenc` 是正常软件（磁盘加密、TLS 库）也在用的指令，单看指令不构成告警，要结合"解密后立刻改页权限"才成立。

```asm
; AES-128-CTR 的关键三步（概念骨架，密钥扩展略）
    movdqu xmm0, [rsi]        ; 载入 16 字节计数器块
    aesenc xmm0, [r15]        ; 第 1 轮，r15 指向轮密钥
    ; ... 第 2-9 轮 aesenc，第 10 轮 aesenclast
    pxor   xmm0, [rdi]        ; 与密文异或
    movdqu [rdx], xmm0        ; 写回明文
    ; 计数器只递增低 64 位，且按大端，注意 bswap
```

ChaCha20 的优势是不依赖 CPU 特性（老 Xeon 无 AES-NI 也能跑），代价是 20 轮 × 4 个 32 位加/异或/循环移位，体积约为 AES-NI 版的两倍。CTF 里如果目标机 CPU 未知，ChaCha20 是更稳的选择。

### 3.2 密钥从哪来：四种来源的强度排序

| 来源 | 提取难度 | 典型实现 | 失效原因 |
| --- | --- | --- | --- |
| 硬编码单串 | 极低 | `db "MySecretKey123"` | `strings` 直接出，YARA 按 key 匹配 |
| 硬编码拆分立 | 低 | 分 4 段存不同节，运行期拼接 | 内存断点/Dump 一次就拿到完整 key |
| 环境变量/argv | 中 | `GetEnvironmentVariableA("K")` | 进程环境块可读，`PEB->ProcessParameters` |
| 网络握手派生 | 高 | ECDH/X25519 或简单 XOR 流 | 需要抓握手包；离线样本无法解密 |

"拆分立"只能提高静态提取成本：把 key 拆成 4 段、每段与一个常量异或后再拼接，静态分析要跟 4 条数据流；但运行期在栈上一定出现完整 key，内存断点（`ba r4 <addr>`）一挂就现形。真正有强度的是握手派生——密钥不在样本里，代价是 loader 必须联网，而联网本身就是 ATT&CK T1071 的检测面。

硬编码 key 还有一个常被忽略的坑：`db "key"` 会被编译器/汇编器放在 `.rdata`，而 `.rdata` 在 dump 时是完整可见的；用 `push imm32` 逐段压栈能躲过 `strings`，但会留下"栈上出现过 4 个可疑立即数"的模式。

### 3.3 解密窗口：原地解密与页权限

最省事的写法是"分配 RW → 解密 → `VirtualProtect(RX)` → 跳转"，窗口期（明文可写）通常只有几百微秒。另一种是"分配 RWX → 解密 → 跳转"，省一次调用，但 RWX 页在 `VirtualQuery` 扫描里是第一优先级。

| 步骤 | API | 参数要点 | 失败码 |
| --- | --- | --- | --- |
| 分配 | `VirtualAlloc(NULL, size, MEM_COMMIT\|MEM_RESERVE, PAGE_READWRITE)` | `size` 向上取整到 4 KiB | `NULL` + `ERROR_NOT_ENOUGH_MEMORY (8)` |
| 解密 | 直接写内存 | 目标页必须可写，否则 `0xC0000005` | 访问违例 |
| 提权 | `VirtualProtect(base, size, PAGE_EXECUTE_READ, &old)` | `old` 必须是有效指针 | `ERROR_INVALID_PARAMETER (87)` |
| 执行 | `CreateThread`/回调/`jmp` | 入口 = `base + entry_off` | 线程退出码 `0xC0000005` |

"解密窗口"的检测价值在于：EDR 的内存扫描是周期性的（常见 100–500ms），窗口期短的样本可能躲过一次扫描，但只要扫描恰好落在窗口内，看到的是一整块明文。对抗思路不是缩短窗口，而是**让明文只存在极短时间且立刻被再次覆盖**——例如分块解密、执行完一块就重新加密回去（自修改代码），代价是每次执行都要解密，且需要处理 I-cache。

```c
// 分块解密 + 执行后回加密（概念，省略错误处理）
for (DWORD off = 0; off < len; off += 0x1000) {
    DWORD n = min(0x1000, len - off);
    decrypt(buf + off, n, key, iv + off);          // 只解密即将执行的一页
    VirtualProtect(buf + off, n, PAGE_EXECUTE_READ, &old);
    ((void(*)(void))(buf + off))();                // 执行该页入口
    VirtualProtect(buf + off, n, PAGE_READWRITE, &old);
    encrypt(buf + off, n, key, iv + off);          // 立即回加密
}
```

### 3.4 反射式 PE 加载：必须记住的偏移

反射加载器要自己做"映射节 → 修复重定位 → 修复导入 → 调入口"四步，每一步都依赖 PE 头的固定偏移。写错一个偏移就是 `0xC0000005`，且崩在很后面，极难定位。

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `e_lfanew` | DOS+`0x3C` | 指向 `IMAGE_NT_HEADERS64` |
| `NumberOfSections` | NT+`0x06` | 节数量，节表遍历次数 |
| `SizeOfOptionalHeader` | NT+`0x14` | 节表起点 = NT+`0x18`+该值 |
| `AddressOfEntryPoint` | Opt+`0x10` | 入口 RVA |
| `ImageBase` | Opt+`0x18` | 首选基址，重定位基准 |
| `SizeOfImage` | Opt+`0x38` | 映射总大小 |
| `DataDirectory` | Opt+`0x70` | 导入表 index 1、重定位 index 5 |
| 节表项 | 每项 40 字节 | `VirtualAddress` +`0x0C`，`SizeOfRawData` +`0x10`，`PointerToRawData` +`0x14`，`Characteristics` +`0x24` |

重定位表的结构是"块头 8 字节 + 若干 2 字节项"：块头 `VirtualAddress`(4) + `SizeOfBlock`(4)，项的高 4 位是类型、低 12 位是页内偏移；x64 只需要处理类型 10（`IMAGE_REL_BASED_DIR64`），类型 3（`HIGHLOW`）是 32 位遗留。delta = 实际基址 − `ImageBase`，逐项 `*(u64*)(base+rva+off) += delta`。

导入修复要遍历 `IMAGE_IMPORT_DESCRIPTOR`（每项 20 字节）：`OriginalFirstThunk`（+`0x00`）指向名字表，`Name`（+`0x0C`）是 DLL 名 RVA，`FirstThunk`（+`0x10`）是 IAT。按 `OriginalFirstThunk` 逐项取函数名（`IMAGE_THUNK_DATA` 最高位为 0 表示按名），`GetProcAddress` 后写进 `FirstThunk`——就地把 IAT 覆盖成真实地址，这是"无导入表"的最终形态。

最后调入口：DLL 走 `DllMain(hinst, DLL_PROCESS_ATTACH=1, NULL)`，EXE 直接调 `AddressOfEntryPoint`。调用前必须保证映像页是 RX、`.data` 是 RW，且栈 16 字节对齐（`sub rsp, 0x28`），否则 `DllMain` 里的 `movaps` 会崩。

### 3.5 熵：静态扫描的第一道筛子

香农熵按 1024 字节窗口计算，`H = -Σ p(x)·log2 p(x)`，取值范围 0–8。经验阈值：正常 PE 的 `.text` 约 5.8–6.5，压缩过的资源 7.0 左右，加密数据 7.9 以上。多数 AV 的"packed"启发式阈值设在 7.2，超过就加分。

| 内容类型 | 典型熵 | 判读 |
| --- | --- | --- |
| 明文 x64 代码 | 5.5–6.5 | 正常 |
| UPX 压缩后 | 7.7–7.9 | 高度可疑 |
| AES/ChaCha20 密文 | 7.95–8.0 | 几乎必然加密 |
| Base64 文本 | 6.0 左右 | 编码而非加密 |
| 单字节 XOR 后 | 与原熵接近 | 熵不变，得靠频率分析 |

对抗熵检测的常见做法是"先压缩再加密"——压缩会降低冗余，加密后再压就压不动，所以顺序应该是"压缩 → 加密"，熵还是 7.9，没有意义。真正降熵的是"只加密关键片段、其余保留明文结构"，或者用低熵编码（如把密文映射到可打印 ASCII 的 base85）把熵压到 6.5 左右，代价是体积膨胀 25%。

```python
import math, collections
def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = collections.Counter(b)
    n = len(b)
    return -sum((v/n) * math.log2(v/n) for v in c.values())
```

### 3.6 检测侧：谁在什么层看到解密

| 层 | 证据 | 触发条件 |
| --- | --- | --- |
| 静态文件 | 熵 > 7.2、导入表稀疏、节名异常 | 落盘即被扫 |
| 内存扫描 | `MEM_PRIVATE` + `PAGE_EXECUTE_*`、PE 头在私有区 | 扫描周期 100–500ms |
| ETW-TI | `NtProtectVirtualMemory` 的调用方与 `NewProtect` | 需要开 ETW-TI 会话 |
| 内核回调 | 映像加载通知、线程创建通知 | `PsSetLoadImageNotifyRoutine` |
| 行为规则 | "改权限 + 起线程 + 无文件来源"组合 | EDR 规则引擎 |
| Linux | `mprotect` 带 `PROT_EXEC`、`/proc/pid/exe` 指向 `memfd` | auditd/seccomp |

为什么"加密"这层常常不够：解密后的明文必须进入可执行页，而"进程内出现新的可执行页"这个事实与加密无关。`PE-sieve` 的判定不看熵，它枚举 `VirtualQuery` 区域，对 `MEM_PRIVATE` + 可执行 + 含 `MZ` 头的区域直接报 "unmapped PE"；对 `MEM_IMAGE` 区域则把内存与磁盘文件逐节比对，不一致就报 "patched"。加密只是让静态文件扫描失效，运行期照样现形。

反过来，真正有效的规避是让"可执行页"看起来属于正常模块：把解密结果写进已加载 DLL 的 `.text` 空隙（不改节权限，因为本来就是 RX），或者用 `NtCreateSection(SEC_IMAGE)` 映射一个合法签名的宿主。前者会被 "patched" 检测抓，后者受 HVCI/CI 限制（未签名映像在开 HVCI 的 Win11 上返回 `0xC0000428`）。

## 攻击链与解题流程

### Step 1 选原语并算体积

**目的**：根据目标环境（有无 AES-NI、字节预算、是否需要联网）选定加密方案。

**命令**：

```bash
python3 - <<'PY'
# 输入：字节预算与目标 CPU 特性；输出：可选方案表
budget, has_aesni, need_net = 200, True, False
opts = [("xor", 25), ("rc4", 95), ("aes-ctr-ni", 130), ("chacha20", 260)]
for name, sz in opts:
    if name == "aes-ctr-ni" and not has_aesni:
        continue
    print("%-12s %4d B  %s" % (name, sz, "OK" if sz <= budget else "超预算"))
PY
```

**失败分支**：全部超预算 → 退到"仅头部加密"（只加密前 512 字节，其余明文），或改用编码器方案（见 `pwn-shellcode-encoder-stub.md`）；目标 CPU 未知 → 默认按无 AES-NI 处理，选 ChaCha20 或 RC4。

### Step 2 加密载荷并生成 stub 数据

**目的**：产出密文 + 轮密钥/计数器，格式能被 stub 直接消费。

**命令**：

```bash
python3 encrypt.py stage2.bin --alg aes-ctr --key 00112233445566778899aabbccddeeff > payload.asm
nasm -f bin -o stage2.enc.bin payload.asm
xxd stage2.enc.bin | head -4
```

**失败分支**：`openssl enc` 报 `bad decrypt` → 确认 `-K` 是十六进制、`-iv` 与 stub 里的初值一致；密文长度不是 16 的倍数 → CTR 是流模式本不需要填充，出现非整倍数说明拿 CBC 的参数跑了 CTR。

### Step 3 本地验证解密正确性

**目的**：在注入前确认 stub 解出来的字节与原文逐字节一致。

**命令**：

```bash
# 用同一份 stub 的解密逻辑在宿主上跑一遍，比对哈希
python3 - <<'PY'
import hashlib
a = open("stage2.bin","rb").read()
b = open("stage2.dec.bin","rb").read()
print("plain ", hashlib.sha256(a).hexdigest()[:16])
print("dec   ", hashlib.sha256(b).hexdigest()[:16])
print("equal ", a == b)
PY
```

**失败分支**：长度相同但内容全错 → 计数器初值/字节序错（CTR 常见是把小端计数器当大端用）；只有尾部错 → 末块长度没按实际剩余字节处理，多异或了填充区。

### Step 4 注入并观察页权限与熵

**目的**：确认解密页在执行前是 RX、执行后熵曲线符合预期，且没有明文残留。

**命令**：

```python
import ctypes, math, collections
k = ctypes.windll.kernel32
# 假设已拿到 base/size（可由 Process Hacker 读，或在本进程内自测）
buf = ctypes.string_at(base, size)
c = collections.Counter(buf); n = len(buf)
H = -sum((v/n)*math.log2(v/n) for v in c.values())
print("entropy after decrypt: %.3f" % H)   # 明文应在 5.5-6.5
```

**失败分支**：熵仍 > 7.5 → 解密根本没执行（跳转到了错误偏移）或密钥错；熵 < 4 → 解出了一大段 0，说明密文/长度对不上，检查 `len` 是否含头部。

### Step 5 检测侧复核

**目的**：确认这份加密 payload 在目标机上会被哪一层抓到，以及哪些证据无法消除。

**命令**：

```bash
# 自带 YARA 自检：拿公开规则打自己的样本
yara -r rules/ stage2.enc.bin
# Linux 侧看可执行映射与来源
cat /proc/self/maps | grep -E "rwx|memfd"
strace -f -e trace=mprotect,mmap,execve ./loader 2>&1 | tail -20
```

**失败分支**：`yara: error scanning` → 规则里有不支持的模块（`pe.` 用在 raw blob 上）；无命中不代表安全，行为层规则（改权限 + 起线程）与静态特征无关，必须用 ETW/Sysmon 侧验证。

## 常见变体与绕过

1. **单字节 XOR + 滚动 key**：`buf[i] ^= key[i % 8]`。体积最小（15 字节），但频率分析可直接还原，只适合"防肉眼"不适合"防扫描"。
2. **RC4 变体（S-box 预置）**：跳过 KSA 直接用预计算的 S 盒，省 60 字节。静态上失去 256 次循环特征，但预置 S 盒是 256 字节高熵数据，反而更显眼。
3. **AES-CTR + AES-NI**：90–140 字节，吞吐最高。适用条件是 `CPUID.1:ECX[25]=1`；不检查就直接 `aesenc` 在老 CPU 上 `SIGILL`。
4. **ChaCha20 纯整数**：200–300 字节，无 CPU 依赖。差异是实现复杂度高，寄存器压力大，容易写错 `rol` 的立即数（16/12/8/7 顺序固定）。
5. **分段加密、按需解密**：每 4 KiB 独立 key/IV，执行到哪解到哪。差异是必须配合自修改代码与 `FlushInstructionCache`，且解密函数本身不能加密。
6. **握手派生密钥**：`recv` 32 字节随机数后 `XOR`/`HMAC` 派生 key。差异是完全离线不可解，代价是联网与握手时序特征。
7. **压缩后加密的伪降熵**：先 `RtlCompressBuffer` 再加密。差异是无意义（熵仍 7.9），但能缩小体积约 40%，对 stager 预算有用。
8. **反射式 DLL 加载**：解密出完整 PE，手动映射并调 `DllMain`。差异是不落盘、无导入表，但 `PE-sieve` 的 "unmapped PE" 专抓这种。
9. **写进已有模块的 `.text` 空隙**：不解密到新页，直接复用 RX 段。差异是避开"私有可执行页"检测，代价是 "patched" 检测与节校验。
10. **Linux `memfd` 承载**：`memfd_create`(319) 写入 → `fexecve`/`execveat`(322, `AT_EMPTY_PATH=0x1000`)。差异是 `/proc/pid/exe` 显示 `/memfd:name (deleted)`，这是明确证据。

## 工具与脚本模板

- **OpenSSL 3.x**：`openssl enc -aes-128-ctr -K <hex> -iv <hex> -in plain -out enc`，注意 `-K` 大写表示 hex。
- **pycryptodome**：`Crypto.Cipher.AES.new(key, AES.MODE_CTR, nonce=...)`，与 stub 侧计数器对齐。
- **nasm 2.16+**：把密文以 `db` 形式并入 stub，`-f bin` 保证无重定位。
- **xxd / hexdump**：核对轮密钥与计数器初值。
- **objdump / rizin**：反汇编 stub，找 `aesenc` 与 256 次循环。
- **YARA 4.x**：`yara -r rules/ sample`，写熵规则需配合 `math.entropy` 模块。
- **PE-sieve**：`/dm` 报 `unmapped`/`patched`，看解密后的映像是否被发现。
- **capa**：`capa -f sample`，识别 "encrypt/decrypt data" 与 "execute shellcode" 组合。
- **Process Hacker**：看目标进程可执行私有区、线程起始地址。
- **Sysmon 15+**：事件 8/10 与映像加载（7）联合定位。
- **Ghidra 11+**：反编译 stub，跟 key 的数据流（`Ctrl+Shift+F` 找常量）。
- **auditd**：`-a always,exit -F arch=b64 -S mprotect`，抓 Linux 侧 RX 提权。

加密 + 校验 + 熵报告一体脚本（Python 3，纯标准库，RC4 实现无依赖）：

```python
#!/usr/bin/env python3
# 用途：RC4 加密 stage2，输出 nasm 可用的 db 段 + 熵报告
# 输入：stage2.bin、16 字节十六进制 key
# 输出：stdout 的 asm 片段；stderr 打印熵与体积
import math, sys, collections

def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):                      # KSA：静态扫描的经典特征
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):              # PRGA
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[n] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)

def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = collections.Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())

if __name__ == "__main__":
    plain = open("stage2.bin", "rb").read()
    key = bytes.fromhex(sys.argv[1]) if len(sys.argv) > 1 else b"\x00" * 16
    enc = rc4(key, plain)
    print("; key=%s len=%d entropy=%.3f -> %.3f" %
          (key.hex(), len(plain), entropy(plain), entropy(enc)), file=sys.stderr)
    # 每行 16 字节，方便与 asm 中的偏移一一对应
    for i in range(0, len(enc), 16):
        print("    db " + ",".join("0%02x" % b for b in enc[i:i+16]))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 密钥写成单条字符串 | `strings` 直接可见 | `strings -a sample \| grep -i key` |
| 解密前未确认页可写 | 写内存时 `0xC0000005` | 断点看 `VirtualProtect` 是否在解密前调用 |
| CTR 计数器字节序反了 | 首块正确、后续全乱 | 服务端与 stub 各打印第 2 块密文，逐字节比对 |
| 密文长度未含头部 | 尾部多解出 12 字节垃圾 | 解密后长度应等于 `len(payload)`，不含 12 字节头 |
| AES-NI 未做 CPUID 检查 | 老 CPU 上 `SIGILL`（非法指令） | `cpuid` 后查 `ECX bit 25`，为 0 时走软件实现 |
| 解密后忘了清 key/S 盒 | 内存取证直接 dump 出密钥 | 解密后 `rep stosb` 覆盖 key 区，再 `FlushInstructionCache` |
| 反射加载偏移用 32 位值 | `SizeOfImage` 读成垃圾，映射长度错 | 用 `dumpbin /headers` 对照 `Opt+0x38` 的值 |
| 重定位类型只看 3 | x64 上 DIR64 项没修，跳转崩 | 遍历时判 `(entry >> 12) == 10`，类型 3 只在 32 位处理 |

## 进阶方向

1. **白盒式密钥隐藏**：把 key 拆进控制流（每个字节参与一次分支），读 `White-box cryptography` 的公开综述，理解为什么纯软件白盒在 CTF 里通常只能拖时间。
2. **反射加载的检测对抗**：读 hasherezade 的 pe-sieve 源码里 `hollowing`/`unmapped` 的判定，理解"PE 头 + 私有页"组合为什么必然被抓。
3. **AES-NI 微架构特征**：`aesenc` 的功耗/时序侧信道，以及为什么"解密函数本身"也可能成为特征（指令序列指纹）。
4. **HVCI 与签名策略**：`CiValidateImageHeader` 在内核的介入点，理解 Win11 开启内存完整性后 `SEC_IMAGE` 路线的失效边界。
5. **Linux 侧替代**：`memfd_create` + `fexecve` 与 `userfaultfd` 延迟解密，读 `man 2 memfd_create` 与 `userfaultfd` 的文档。

## 参考来源

- [NIST SP 800-38A — 分组密码工作模式（CTR 定义）](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) （访问于 2026-12-13）
- [RFC 8439 — ChaCha20 and Poly1305](https://www.rfc-editor.org/rfc/rfc8439) （访问于 2026-12-13）
- [Microsoft — PE 格式规范（节表与数据目录偏移）](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [Microsoft — VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect) （访问于 2026-12-13）
- [MITRE ATT&CK — T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) （访问于 2026-12-13）
- [VirusTotal/yara — 规则语法与 math 模块](https://github.com/VirusTotal/yara) （访问于 2026-12-13）
- [hasherezade/pe-sieve — 内存映像比对实现](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [OpenSSL — enc 命令文档（-K/-iv 语义）](https://docs.openssl.org/master/man1/openssl-enc/) （访问于 2026-12-13）
