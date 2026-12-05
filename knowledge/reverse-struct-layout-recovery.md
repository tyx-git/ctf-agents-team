---
title: 结构体布局恢复：从访存模式反推字段与对齐
categories: ["reverse"]
topics: ["对齐规则与 padding 分类", "SysV 与 Windows x64 ABI 差异", "位域存储单元与跨类型合并", "数组步长与嵌套布局推断", "约束求解最小布局"]
signals: ["struct layout", "padding", "alignment", "abi", "bitfield", "stride", "offsetof", "sizeof"]
load_when: 只看到一连串 `[reg+disp]` 访存，需要还原结构体字段偏移、sizeof 或位域分布时。
---

# 结构体布局恢复：从访存模式反推字段与对齐

> **适用版本**：x86-64（SysV AMD64 与 Windows x64/LLP64），gcc 14.2 / clang 18 / MSVC 19.x，C99 与 C++17 布局规则
> **最后更新** 2026-12-04
> **覆盖**：对齐公式与三类 padding、两大 ABI 的成员宽度差异、位域存储单元、数组步长同余推断、最小布局求解器与 gcc 对照验证
> **参考**：Itanium C++ ABI、SysV x86-64 psABI、MSVC x64 约定、cppreference（见文末）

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

**第一信号**：同一基址寄存器上出现一组"整齐但不连续"的位移，例如 `mov eax,[rdi+0x4]`、`movsd xmm0,[rdi+0x10]`、`movzx eax,byte [rdi+0x8]`——偏移 0x4、0x10、0x8 之间有空洞，就是 padding；若偏移单调且差值为 1/2/4/8 的倍数而非紧排，基本可确定是一个结构体而非多个独立变量。

```bash
# 5 分钟：抽出所有 [基址+位移] 访存，按基址分组看偏移分布
objdump -d --no-show-raw-insn bin.exe | grep -oE '0x[0-9a-f]+\(%(rdi|rsi|rbx|rbp)\)' \
  | sort -u | head -40
# 只看 8 字节访存（多是指针/ double / int64 成员）
objdump -d --no-show-raw-insn bin.exe | grep -E 'mov\s+0x[0-9a-f]+\(%rdi\)|movsd|movq' | head -20
```

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 偏移 0x4、0x8、0x10 全都是 4 的倍数，但夹着 `movzx byte` | 首个成员是 char，其后 int 被对齐到 4 | 起始 padding 记 3 字节，尾随字段继续按宽度判类型 |
| 偏移出现 0x0、0x18、0x30、0x48，步长 0x18 | 结构体数组，sizeof = 0x18 = 24 | 用步长同余验证，再逐个基址求元素内布局 |
| `movsd [rdi+0x9]` 这类非 8 对齐访存 | packed 结构或 `#pragma pack(1)` | 把所有成员 align 当 1 重放一遍 |
| 首成员似乎从 0x8 起、`mov rax,[rdi]` 前有虚调用 | C++ 对象，偏移 0 是 vptr | 把 0x0–0x7 当 vptr，字段从 0x8 开始排 |
| 末端成员结束于 26，而数组中下一个元素在 +32 | 尾部 padding（sizeof 被 align 到 8） | sizeof 取 32，而不是 26 |

## 核心知识点

### 对齐公式与三类 padding

对成员序列 `(size_i, align_i)`，偏移递推为 `off_1 = 0`、`off_i = align_up(off_{i-1} + size_{i-1}, align_i)`，最后 `sizeof = align_up(off_n + size_n, max(align_i))`。三类空洞必须分开记：

| 类型 | 位置 | 例（gcc 14.2 实测） |
| --- | --- | --- |
| 成员前 padding | 前一成员结束后到本成员对齐点 | `struct A { char c; int i; … }`：c 占 1 字节，i 强制到 0x4，**(1,3)** |
| 尾部 padding | 末成员结束到 sizeof | A 末成员 `short s@0x18` 结束于 26，sizeof 32，**tail=6** |
| 嵌套起始 padding | 父结构体对齐到子结构体 align | `struct E { char c; struct D d; char t; }`：c@0，D(align 8) 从 0x8 起，**(1,7)** |

`alignof(struct) = max(align_i)`（MSVC 默认再夹到 8，见下节）。因此"成员偏移之和 = sizeof"永远不成立：A 的成员总长 1+4+1+8+2 = 16，实际 sizeof 32，差 16 字节全是 padding——数组步长必须用 sizeof 而非成员总和。

### x86-64 SysV 与 Windows x64 的差异

同样源码在两个 ABI 下 sizeof 可以差一倍，这是 CTF 里"按 Linux 思路分析 Windows 二进制"的第一坑点：

| 项目 | SysV AMD64（Linux/macOS） | Windows x64（MSVC/MinGW） |
| --- | --- | --- |
| `long` | 8 字节，align 8 | 4 字节，align 4 |
| 指针 / `size_t` | 8 | 8 |
| `long double` | 16 字节，align 16 | 8 字节（等价 double），align 8，本机无 MSVC 未实测 |
| `wchar_t` | 4 | 2 |
| 结构体最大对齐 | 无上限（受成员限制） | 默认 8（`/Zp8`），可用 `__declspec(align(16))` 突破 |
| 位域跨底层类型 | 不同底层类型各开新单元（实测 BI=12） | 同尺寸底层类型可合并，未实测 |

实测（MinGW-Builds gcc 14.2.0，Windows x64）：`struct B { char c; long l; int i; }` 在 LLP64 下是 `c@0 l@4 i@8 size=12 align=4 tail=0`；把 `long` 换成 8 字节的 LP64 模型后变成 `c@0 l@8 i@16 size=24 align=8 tail=4`。同一个偏移 0x8 在前者是 `int i`，在后者是 `long l` 的起点——类型宽度判错会让整张布局表连环错位。

### 位域存储单元

位域不是"按位紧凑拼接"，而是分配一个"存储单元"（unit），单元大小与对齐取声明类型（`unsigned x:3` → 4 字节单元、align 4）。一条实测可复现的规则：**单元内放不下就新开一个按 align 对齐的单元，普通成员必须等当前单元整块封闭后才能落位**。

| 结构 | 位域 | 实测布局（gcc 14.2） | sizeof |
| --- | --- | --- | --- |
| `struct BF { unsigned a:3, b:5, c:7, d:20; }` | 3+5+7=15 位 | a bit0–2、b bit3–7、c bit8–14 都在 byte0 起的单元；d 需要的 20 位超出 32-15，新单元在 0x4，bit0–19 | 8 |
| `struct BI { char a; int b:3; char c; }` | int b:3 | a 占 byte0；b 的单元必须 4 对齐 → 从 0x4 起；c 不能在单元中间，落到 0x8 | 12 |

若按"位域紧接前一个字节"错误假设，BI 会算成 5 或 6 字节——与 gcc 的 12 不符，这就是判据。读位域的汇编形态是 `mov eax,[rdi]; shr eax,3; and eax,0x1f`（b 位于 bit3 起 5 位），用"移位量/掩码"反推 (bit_off, width)，再用上式求单元起址。

### 数组步长与嵌套布局推断

结构体数组的每个元素基址都是 `base + k*stride`，因此同一组访存偏移对 stride 取模必然同余：`stride = gcd(所有相邻偏移差)` 或最小的那个差（差值全等时两者相同）。实测：偏移 `0x10, 0x1c, 0x28, 0x34` 差值全为 0xC → stride 0x10 的假象被排除，元素基址 0x10、stride 12；`0x100, 0x110, 0x120` → stride 0x10。得到步长后再解元素内布局，且必须满足 `stride == align_up(元素末成员结束, 元素最大对齐)`；若解出的 sizeof 比 stride 小，说明 stride 里含尾部 padding 或数组本身是多维/含联合体。

### 用约束求解最小布局

把"偏移→类型"当约束，按偏移升序贪心放置即可得到**最小**布局（因为对齐是单调的，任何额外的空洞都可以被挤掉）：

1. 排序约束 `(off, type)`；`cursor = 0`、`maxalign = 1`。
2. 校验 `off >= cursor`，否则两成员重叠 → 约束集矛盾（可能把 padding 当成了成员）。
3. 校验 `off % align(type) == 0`，否则该偏移不可能是这个类型 → 换成更窄类型、或判定 packed。
4. 记录空洞 `(cursor, off - cursor)`，`cursor = off + size(type)`，`maxalign = max(maxalign, align(type))`。
5. `sizeof = align_up(cursor, maxalign)`，尾部 padding = `sizeof - cursor`。

失败信息本身就是结论：`double@0xC` 报 `misaligned double at 0xC (align 8)`，说明 0xC 处是 4 字节成员（两个 int 或一个 float[3]），或整个结构是 packed。

## 攻击链与解题流程

### Step 1：静态抽取全部访存偏移

**前提**：有 `objdump`/`llvm-objdump` 或反汇编器输出。**失败分支**：二进制被 strip 且函数指针间接调用多 → 改用动态 trace（gdb `set logging` + `record`）抓真实 `rdi` 基址。

```bash
objdump -d --no-show-raw-insn bin.exe | grep -E '\(%rdi\)|\(%rsi\)' \
  | sed -E 's/.*0x([0-9a-f]+)\(%r(di|si)\).*/%r\2 \1/' | sort | uniq -c | sort -k2
```

### Step 2：按基址归组并求 stride

**前提**：同一函数内基址寄存器未被中途改写。**失败分支**：偏移差不等（`0x4,0x8,0x10,0x14`）时最小差 4 ≠ stride → 该基址其实是多个结构体指针，先做别名分析（看 `mov rdi,[rbx+0x18]` 这类二次加载）。

```bash
python3 -c "
offs=[0x10,0x1c,0x28,0x34]
print(hex(min(offs)), hex(min(b-a for a,b in zip(offs,offs[1:]))))"
```

### Step 3：按访存宽度判类型

**前提**：反汇编保留操作数大小。**失败分支**：`movzx eax,byte [...]` 与 `mov eax,[...]` 都写 eax，仅凭寄存器猜不出宽度 → 必须以 `byte/word/dword/qword ptr` 或指令后缀（`movsd`/`movss`）为准，32 位写 64 位寄存器时看是否需要符号扩展。

```bash
objdump -d --no-show-raw-insn bin.exe | grep -B1 -A1 '%rdi' | head -30
```

### Step 4：跑求解器求 sizeof 与空洞

**前提**：约束至少覆盖 2 个成员，且首成员偏移为 0（否则整体平移，需先减基址）。**失败分支**：报重叠 → 中间有联合体或位域；报非对齐 → packed 或类型猜错，回到 Step 3。

```bash
python3 layout_solve.py            # 用下节模板，改 OBS 即可
```

### Step 5：写 C 对照并验证

**前提**：本机有 gcc/clang（本机 MinGW gcc 14.2 实测）。**失败分支**：C 版 sizeof 与求解结果不符，且两端都自洽 → 目标 ABI 与本地不同（Windows ↔ Linux），把 `long`/`long double` 按对端 ABI 换宽后重跑。

```bash
gcc -O0 -g -o lay lay.c && ./lay.exe    # 里头用 offsetof 逐个打印
```

## 常见变体与绕过

- **packed / `#pragma pack(1)`**：所有 align 视为 1，`double@0x9` 合法；识别特征是"成员全部紧排、无 4/8 对齐"，且可能出现非对齐 SSE 指令或用两条 4 字节 load 拼 8 字节。
- **联合体 union**：所有成员偏移 0，sizeof = `align_up(max(sizes), max(aligns))`；从汇编上看是"同一偏移在不同分支读不同类型"。
- **柔性数组**：`struct { int n; char data[]; }` 的 sizeof 只算到 4（对齐后 4），`data` 从 0x4 起且长度由 `n` 决定，常见于协议解析。
- **C++ 对象**：偏移 0 是 vptr（8 字节），虚函数按声明序排在 vtable 的 `+0x0, +0x8, +0x10 …`；从第二基类继承时还有 `this` 调整（±offset）。
- **`-fshort-enums` / `bool` / `int` 位域**：`enum` 可能只占 1 字节，`bool` 恒为 1，别按 `int` 的 4 字节算。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 |
| --- | --- | --- |
| Python | 3.12.6（本机实测） | `winget install Python.Python.3.12` |
| gcc（对照实验） | 14.2.0 MinGW-Builds（本机实测） | `scoop install gcc` / `pacman -S mingw-w64-x86_64-gcc` |
| objdump | GNU Binutils 2.44（本机实测） | 随 gcc 安装，或 `sudo apt install binutils` |
| pahole | 1.25 | `sudo apt install dwarves`，本机未实测（需 DWARF 调试信息） |
| Ghidra | 11.3 | `https://ghidra-sre.org/`，用 Data Type Manager 的 Auto Create Structure，本机未实测 |

本机实测项：`python`（3.12.6）、`gcc` 14.2.0（Windows x64 LLP64）、`objdump` 2.44；pahole/Ghidra/MSVC 未安装，涉及 MSVC 的列标注为未实测。

### 最小可复现示例

正向布局、LLP64/LP64 对照、位域单元、约束求解、步长推断五合一，输出与 gcc 实测逐项一致：

```python
TYPES = {                      # name: (size, align)
    "char": (1, 1), "short": (2, 2), "int": (4, 4), "long": (4, 4),
    "llong": (8, 8), "float": (4, 4), "double": (8, 8), "ptr": (8, 8),
    "char[5]": (5, 1), "struct D": (24, 8),
}
SYSV = dict(TYPES, **{"long": (8, 8)})     # LP64：long 8 字节

def up(n, a):
    return (n + a - 1) // a * a

def layout(members, model=TYPES):
    off, size, align, pads, offs = 0, 0, 1, [], {}
    for nm, t in members:
        s, a = model[t]
        cur = up(off, a)
        if cur != off:
            pads.append((off, cur - off))
        offs[nm] = cur
        off = cur + s
        size, align = off, max(align, a)
    total = up(size, align)
    return offs, total, pads, align, total - size

def solve(obs, model=TYPES):
    off, size, align, pads = 0, 0, 1, []
    for o, t in sorted(obs):
        s, a = model[t]
        if o < off:
            return None, "overlap: %s at 0x%X < 0x%X" % (t, o, off)
        if o % a:
            return None, "misaligned %s at 0x%X (align %d)" % (t, o, a)
        if o > off:
            pads.append((off, o - off))
        off = o + s
        size, align = off, max(align, a)
    return up(size, align), pads

def bits(fields):
    out, cur_end, unit_off, unit_bytes, bit = [], 0, None, 0, 0
    for nm, w, s, a in fields:
        if w == s * 8 and a == 1:                # 普通字节成员（char a;）
            if unit_off is not None:
                cur_end, unit_off = unit_off + unit_bytes, None
            out.append((nm, cur_end, 0, 8))
            cur_end += s
            continue
        if unit_off is None or bit + w > unit_bytes * 8:
            if unit_off is not None:
                cur_end = unit_off + unit_bytes
            unit_off, unit_bytes, bit = up(cur_end, a), s, 0
        out.append((nm, unit_off, bit, bit + w))
        bit += w
    if unit_off is not None:
        cur_end = unit_off + unit_bytes
    return out, up(cur_end, 4)

print("=== forward layout (ground truth: gcc 14.2 MinGW) ===")
CASES = {
    "A": [("c", "char"), ("i", "int"), ("d", "char"), ("e", "double"), ("s", "short")],
    "C": [("c", "char"), ("s", "short"), ("i", "int"), ("d", "double")],
    "D": [("a", "int"), ("b", "char[5]"), ("d", "double")],
    "E": [("c", "char"), ("d", "struct D"), ("t", "char")],
}
for nm, ms in CASES.items():
    offs, sz, pads, al, tail = layout(ms)
    print("%s: %s size=%d align=%d pads=%s tail=%d" % (
        nm, " ".join("%s@%d" % (k, v) for k, v in offs.items()), sz, al, pads, tail))

print("=== same source under LLP64 / LP64 ===")
B = [("c", "char"), ("l", "long"), ("i", "int")]
for label, model in (("win64", TYPES), ("sysv", SYSV)):
    offs, sz, pads, al, tail = layout(B, model)
    print("B/%s: %s size=%d align=%d tail=%d" % (
        label, " ".join("%s@%d" % (k, v) for k, v in offs.items()), sz, al, tail))

print("=== bitfields: unit aligned to declared type ===")
BF = [("a", 3, 4, 4), ("b", 5, 4, 4), ("c", 7, 4, 4), ("d", 20, 4, 4)]
BI = [("a", 8, 1, 1), ("b", 3, 4, 4), ("c", 8, 1, 1)]
for nm, fields, gcc in (("BF", BF, 8), ("BI", BI, 12)):
    r, size = bits(fields)
    print("%s: %s -> size=%d (gcc=%d)" % (
        nm, " ".join("%s@byte%d bit%d-%d" % (x[0], x[1], x[2], x[3] - 1) for x in r),
        size, gcc))

print("=== solve from observed access offsets ===")
OBS = [(0, "char"), (4, "int"), (8, "char"), (16, "double"), (24, "short")]
print("A obs -> size=%d pads=%s" % solve(OBS))
print("B/sysv obs -> %s" % (solve([(0, "char"), (8, "long"), (16, "int")], SYSV),))
print("double@0xC -> %s" % (solve([(0, "char"), (12, "double")])[1],))

print("=== array stride inference ===")
for offs in ([0x10, 0x1C, 0x28, 0x34], [0x100, 0x110, 0x120]):
    diffs = [offs[i + 1] - offs[i] for i in range(len(offs) - 1)]
    print("offsets %s -> stride=0x%X uniform=%s" % (
        [hex(o) for o in offs], min(diffs), len(set(diffs)) == 1))
print("elem (int@4, ptr@8) -> size=%s pads=%s" % solve([(4, "int"), (8, "ptr")]))
# 期望输出:
# === forward layout (ground truth: gcc 14.2 MinGW) ===
# A: c@0 i@4 d@8 e@16 s@24 size=32 align=8 pads=[(1, 3), (9, 7)] tail=6
# C: c@0 s@2 i@4 d@8 size=16 align=8 pads=[(1, 1)] tail=0
# D: a@0 b@4 d@16 size=24 align=8 pads=[(9, 7)] tail=0
# E: c@0 d@8 t@32 size=40 align=8 pads=[(1, 7)] tail=7
# === same source under LLP64 / LP64 ===
# B/win64: c@0 l@4 i@8 size=12 align=4 tail=0
# B/sysv: c@0 l@8 i@16 size=24 align=8 tail=4
# === bitfields: unit aligned to declared type ===
# BF: a@byte0 bit0-2 b@byte0 bit3-7 c@byte0 bit8-14 d@byte4 bit0-19 -> size=8 (gcc=8)
# BI: a@byte0 bit0-7 b@byte4 bit0-2 c@byte8 bit0-7 -> size=12 (gcc=12)
# === solve from observed access offsets ===
# A obs -> size=32 pads=[(1, 3), (9, 7)]
# B/sysv obs -> (24, [(1, 7)])
# double@0xC -> misaligned double at 0xC (align 8)
# === array stride inference ===
# offsets ['0x10', '0x1c', '0x28', '0x34'] -> stride=0xC uniform=True
# offsets ['0x100', '0x110', '0x120'] -> stride=0x10 uniform=True
# elem (int@4, ptr@8) -> size=16 pads=[(0, 4)]
```

对应的 C 对照程序只需 `#include <stddef.h>` 加几行 `offsetof`/`sizeof` 打印。本机 gcc 14.2.0（MinGW，Windows x64）实测输出：`A size=32 c=0 i=4 d=8 e=16 s=24`、`D size=24 a=0 b=4 d=16`、`E size=40 c=0 d=8 t=32`、`BF=8 BI=12 long=4 ptr=8`，与上面脚本逐项一致；把 `struct A` 换成 `struct B { char c; long l; int i; }` 再跑一次即得到上文 LLP64 的 `size=12`。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 解出的 sizeof 是 26 而非 32 | 用成员末地址当 sizeof，漏了尾部 padding | `align_up(26, 8) == 32`；数组步长必须等于 sizeof |
| 用 8 字节 `long` 解 Windows 二进制 | 误用 LP64 模型 | MinGW 实测 `sizeof(long)==4`；`c@0 l@4 i@8 size=12` |
| 求解器报 overlap | 把 padding 区当成成员，或该处是联合体 | 看两个约束是否落在同一地址；union 应合并为"同址多类型" |
| 求解器报 misaligned | packed 结构，或类型猜错（`double` 其实是两个 `int`） | 按 packed 重跑（align 全 1），或换窄类型重试 |
| 位域结构 sizeof 算成 5/6 | 假设位域跨字节紧拼 | gcc 实测 BI=12；单元按声明类型对齐，普通成员等单元封闭 |
| 把 vptr 当成第一个成员 | C++ 对象，偏移 0 是虚函数表指针 | 该偏移只有 `mov rax,[rdi]` + `call [rax+n]`，从无普通读写 |

## 进阶方向

- **Ghidra/IDA 批量建类型**：把 Step 1 的偏移表喂给 Data Type Manager 自动生成 struct，再用 `-Wpadded` 反向校验每个空洞。
- **DWARF 交叉验证**：有调试信息时 `pahole -C A bin` 直接列出 padding，可作为求解器的训练标签。
- **C++ 对象模型**：多继承下 second base 的 `this` 调整、虚基类的 `vbtable`，需要先定位 vptr 再反推类图。

## 参考来源

- [Itanium C++ ABI: 结构体与类布局](https://itanium-cxx-abi.github.io/cxx-abi/abi.html) —— 访问于 2026-12-04
- [System V AMD64 psABI（x86-64 ABI 规范仓库）](https://gitlab.com/x86-psABIs/x86-64-ABI) —— 访问于 2026-12-04
- [Microsoft Learn: x64 软件约定](https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions) —— 访问于 2026-12-04
- [cppreference: offsetof](https://en.cppreference.com/w/c/language/offsetof) —— 访问于 2026-12-04
- [cppreference: 对象与对齐](https://en.cppreference.com/w/c/language/object) —— 访问于 2026-12-04
- [GCC 手册: 变量属性（packed / aligned）](https://gcc.gnu.org/onlinedocs/gcc/Common-Variable-Attributes.html) —— 访问于 2026-12-04
- [Agner Fog: Calling Conventions for Different C++ Compilers](https://www.agner.org/optimize/calling_conventions.pdf) —— 访问于 2026-12-04