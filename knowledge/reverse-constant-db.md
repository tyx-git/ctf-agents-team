---
title: "CTF Reverse - 常量表与魔数提取：S 盒、CRC 表与大整数"
categories: ["reverse"]
topics:
  - "常量表识别"
  - "S 盒提取"
  - "魔数指纹"
  - "数据结构还原"
signals:
  - ".rodata 出现 256 字节、每字节唯一且在 0–255 内排列的块"
  - "出现连续 32 位 0x77073096、0xEE0E612C 开头的表"
  - "出现 64 字节疑似大整数（RSA 模数）且首字节非零"
  - "二进制里连续 8 个 32 位常量形如 0x428A2F98、0x71374491"
  - "代码里用 and eax,0FFh 后紧跟 movzx 查表"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 常量表与魔数提取：S 盒、CRC 表与大整数

> **适用版本**：Linux ELF（x86-64/ARM64）与 Windows PE（PE32/PE32+）；GNU Binutils 的 readelf/objdump/objcopy、Rizin 0.9.x、Ghidra 11.x；算法参数以 FIPS 197、FIPS 180-4 与 zlib 为准
> **最后更新**：2026-12-10
> **覆盖**：常量表类型学、静态定位与导出、由表反推算法、魔数指纹、校验题的复用与验证闭环
> **参考**：NIST FIPS 180-4、FIPS 197、RFC 4648、RFC 1321、zlib 手册、Rizin 文档，共 6 条，见文末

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

**信号一：`.rodata` 里的 256 字节全排列块**：一段 256 字节、每个值恰好出现一次、覆盖 0–255 的块，是 S 盒、逆 S 盒或 Base 变体字母表的第一候选。判据是"零重复 + 全域覆盖"：`len(set(blob)) == 256`；随机数据在 256 次抽样下期望约 128 次碰撞，几乎不可能满足。AES 的 S 盒开头是 `63 7C 77 7B F2 6B 6F C5`，逆 S 盒开头是 `52 09 6A D5 30 36 A5 38`，SM4 的 S 盒开头是 `D6 90 E9 FE`。

**信号二：连续的 32 位常量表**：`.rodata` 中每 4 字节一项、连续 256 项的表，若前三项是 `0x77073096,0xEE0E612C,0x990951BA`，基本就是 CRC32 查表；若连续 8 项是 `0x428A2F98,0x71374491,0xB5C0FBCF,0xE9B5DBA5`，则是 SHA-256 的 64 项轮常量 K。**注意端序**：x86 上 `0x77073096` 落盘为 `96 30 07 77`，直接搜字符串 `77073096` 会漏。

**信号三：64 字节的大整数**：一段 64/128/256 字节、首字节非零（常见 `>= 0x80`）、没有长零串、熵很高的数据，多半是 RSA 模数或大素数。它通常与 `0x10001`、`pow`/`modmul` 循环相邻出现；先看它参与的是模幂、模逆还是比较，再决定要不要分解。

**信号四：`and eax,0FFh` 后查表**：反汇编里先用 `and eax,0FFh`（或 `movzx eax,al`）把索引夹到 0–255，紧接着 `movzx eax,byte ptr [rbx+rax]` 或 `mov eax,dword ptr [rbx+rax*4]`，说明代码正在用 256 项的表做代换。顺着基址回溯 `lea rbx,[rip+0x...]` 就能拿到表地址；若索引来自输入字节、输出又进入下一轮，基本可判定为分组/流密码的轮函数。

Triage 顺序（命中即停）：

1. `strings -a` 与 `xxd` 先看可读字母表和 base64/hex 串，能直接定编码层。
2. 按 256 字节窗口扫 `.rodata` 做唯一性判定；按 1024 字节窗口按 32 位解释找 CRC/T 表。
3. 按 64/128/256 字节扫大整数，结合 `0x10001` 与模幂调用定性 RSA。
4. 对候选表地址做交叉引用，找到读取代码后确认索引宽度、项数与轮数。

## 核心知识点

### 1. 常量表类型学：项宽、项数与首项指纹

逆向题里值得单独抠出来的表只有几类，识别时按"项宽 × 项数 → 首项指纹"问三个问题，命中一类就停：

| 表 | 项宽 × 项数 | 首项指纹 | 典型用途 |
| --- | --- | --- | --- |
| S 盒 / 逆 S 盒 | 1B × 256 | `63 7C 77 7B` / `52 09 6A D5` | AES、SM4、自定义代换 |
| P 盒 / 置换 | 1B × 64（值 0–63） | 值域 0–63 且互异 | DES 的 IP/FP、E 扩展 |
| CRC32 表 | 4B × 256 | `0x77073096`（第 0 项为 0） | 校验、文件格式、协议 |
| AES T 表 | 4B × 256 × 4 | `0xC66363A5` | 快速 AES、白盒实现 |
| SHA-256 K | 4B × 64 | `0x428A2F98` | SHA-256 轮常量 |
| MD5 T | 4B × 64 | `0xD76AA478` | MD5 轮常量 |
| 哈希 IV | 4B × 4/5/8 | `0x67452301`、`0x6A09E667` | MD5/SHA-1/SHA-256 初值 |
| Base 字母表 | 1B × 64 | 全部可打印且互异 | Base64/Base32 变体 |
| 大整数 | 64/128/256B | 首字节非零、高熵 | RSA 模数、素数、曲线参数 |

S 盒和 P 盒的差别在值域：P 盒存位置编号，值必然小于项数；S 盒是代换结果，值覆盖整个字节。同一张表可能被拆段或与别的常量交错，项数要按使用处的索引范围验证。

### 2. 定位方法：特征字节、长度、唯一性与交叉引用

- **特征字节**：已知算法直接搜首项落盘字节；`0x77073096` 在小端文件里是 `96 30 07 77`，用 `rizin -q -c "/x 96300777" ./chall` 或 Python `find(bytes.fromhex("96300777"))` 都能定位。
- **长度与结构**：256 字节窗口测全排列；1024 字节窗口按 32 位解释，验证 CRC 递推；2048 字节看是否四张互为旋转的 T 表。
- **唯一性与熵**：S 盒/字母表零重复，唯一性是硬判据；CRC 表的值域是 32 位、必有重复，字节熵接近 8，只能辅助定性。
- **交叉引用**：拿到地址后找 `lea reg,[rip+disp]`，再看索引运算与 `movzx`，确认它按 256 项使用，而不是被当字符串或密钥。

```python
import sys
b = open(sys.argv[1], "rb").read()
for i in range(len(b) - 255):
    if len(set(b[i:i + 256])) == 256:
        print("perm256 @", hex(i))
```

静态扫不到就转动态：在初始化函数返回后 dump 内存，或直接复现表的生成算法。

### 3. 导出与重建：段偏移、objcopy 与脚本读取

三种路线按环境选，目标是拿到"文件偏移 → 字节块"的可靠映射：

- **段级 dump**：`readelf -SW` 拿 `.rodata` 的 `Off`/`Size`，`readelf -x .rodata` 直接看 hex；`objcopy --dump-section .rodata=ro.bin` 最干净。PE 用 `objdump -h` 看 `PointerToRawData`，或 `objdump -s -j .rdata`。
- **脚本级**：不装 pyelftools 就用 `struct` 手解：ELF64 的 `e_shoff` 在 `0x28`、`e_shentsize` 在 `0x3A`、`e_shnum` 在 `0x3C`；节头 `sh_offset` 在 `+0x18`、`sh_size` 在 `+0x20`（均 8 字节）。PE32+ 节表从 `e_lfanew + 0x18 + SizeOfOptionalHeader` 开始，`PointerToRawData` 在节头 `+0x14`。
- **反编译器级**：Ghidra 的 `Bytes` 视图选中后 Copy Special 可直接出 Python 列表；脚本里用 `getMemory().getBytes(addr, buf)` 读出的数据保留虚拟地址，便于和伪代码里的 `DAT_0040a000` 对齐。

```bash
readelf -SW ./chall | grep '\.rodata'
objcopy --dump-section .rodata=ro.bin ./chall
xxd -s 0x1200 -l 256 ./chall
```

段被压缩（UPX 等）时先脱壳再 dump，否则拿到的是压缩流；`readelf` 报 `not an ELF` 则换 `objdump -h` 或 `binwalk -e` 先剥容器。

### 4. 由表反推算法：项数、索引宽度与循环次数

表的形状决定算法骨架，先看"项宽 × 项数 × 每轮查表次数"，再看索引从哪来：

- **1B × 256 + 16 字节状态 + 10/12/14 轮**：AES 类。每轮 16 次查表，末轮少一次 `MixColumns`；若出现四张 4B × 256 表且首项 `0xC66363A5`，是 T-table 实现，查表结果还要按字节旋转后异或。
- **4B × 256 + 每字节一次**：CRC32 或同类按字节更新，代码形态是 `crc = (crc >> 8) ^ tab[(crc ^ b) & 0xFF]`；右移 4 位、表 16 项则是半字节 CRC。
- **1B × 64、值域 0–63**：位置置换（P 盒），DES 的 IP/FP 都是 64 项，E 扩展是 48 项；DES 的 8 张 S 盒是 8 × 64 个 4 位值（按 nibble 打包 256 字节，按一字节一项展开 512 字节）。
- **4B × 64、首项 `0xD76AA478`**：MD5 的 T 表，配合四个 32 位 IV 与 64 轮；首项 `0x428A2F98` 且 64 项则是 SHA-256 的 K。
- **8B × 80**：SHA-512 的轮常量；SHA-1 只有 4 个 4B K（`0x5A827999`、`0x6ED9EBA1`、`0x8F1BBCDC`、`0xCA62C1D6`），别把 80 项表当 SHA-1。

| 观察 | 推断 |
| --- | --- |
| 16 次/轮、10 轮、1B 表 | AES（或 SM4，看 S 盒首项） |
| 1 次/字节、4B 表、右移 8 | CRC32 |
| 64 项、值 < 64、无算术 | DES 置换 |
| 80 项、8B 常量 | SHA-512 |

判据是把项数与循环上界对齐：循环 64 次而表 64 项，通常"每轮一项"；循环 10 次而表 256 项，表是代换而非轮常量。索引宽度也要对：`and eax,0xFF` 配字节表，`[rbx+rax*4]` 配 32 位表，用错宽度会整体错位。

### 5. 魔数常量的含义：从立即数叫出算法名

把常量当"算法指纹"背下来，读第一屏反汇编时能省掉大量试错：

| 常量 | 算法 | 含义与注意点 |
| --- | --- | --- |
| `0x9E3779B9` | TEA/XTEA/XXTEA | `floor(2^32/φ)`，轮数推进用的 delta |
| `0x61C88647` | TEA 变体 | `-0x9E3779B9 mod 2^32`，加法改减法的实现 |
| `0x5A827999` | SHA-1 | K0 = `floor(2^30·√2)`；后三个是 `0x6ED9EBA1`、`0x8F1BBCDC`、`0xCA62C1D6` |
| `0x67452301` | MD5/SHA-1 | IV0；连同 `0xEFCDAB89`、`0x98BADCFE`、`0x10325476` 是经典四初值 |
| `0xEDB88320` | CRC32 | 反射多项式，正常形式是 `0x04C11DB7` |
| `0x428A2F98` | SHA-256 | K0；`0x6A09E667` 是 H0 |
| `0xD76AA478` | MD5 | T[0]，64 项轮常量表的第一项 |
| `0x243F6A88` | Blowfish | P[0]，来自 π 的小数 |
| `0x10001` | RSA | 公钥指数 65537，常与大整数模数相邻 |

编译器可能把常量拆成两条 `mov` 或经 `movabs` 加载，搜立即数时按"高 16 位 + 低 16 位"两段搜命中率更高。常量出现在栈上（`mov dword ptr [rsp+8],0x9E3779B9`）比出现在 `.rodata` 更常见，别只盯数据段。

### 6. 校验类题目的复用：把表搬进脚本

1. 按字节 dump 出表，存成 `table.bin`（256/1024/2048 字节），用 `struct.unpack("<256I", blob)` 还原。
2. 把反编译出的更新公式照抄成 Python，注意 32 位掩码、逻辑右移与初值/末次取反。
3. 用题目的已知输入-输出对验证；对不上先查端序，再查初值与末次取反。
4. 通过后问题变成"求满足校验的输入"：CRC 用线性性质构造，哈希小空间爆破，AES 用库解密。

```python
import struct
tab = struct.unpack("<256I", open("table.bin", "rb").read())
crc = 0xFFFFFFFF
for b in b"flag{test}":
    crc = (crc >> 8) ^ tab[(crc ^ b) & 0xFF]
print(hex(crc ^ 0xFFFFFFFF))
```

这比在反编译器里逐行标注快得多，也让"改表、改初值、改轮数"的参数枚举变成几行代码。

## 攻击链与解题流程

### Step 1：划定表所在区间

**目的**：先确认表在文件里的偏移，而不是在反编译器里凭地址猜。
**命令**：`readelf -SW ./chall` 看 `.rodata` 的 `Off/Size`；PE 用 `objdump -h`；`xxd -s <offset> -l 512` 粗看熵与可打印比例。
**失败分支**：段名被去掉或节被合并 → 用 `rz-bin -S`/`objdump -h` 遍历全部节，按"高熵且无代码特征"筛候选。

### Step 2：扫描候选表

**目的**：从候选区间里找出 256 项全排列、256 项 32 位表、64 字节大整数。
**命令**：用第 2 节的 Python 扫描；补一条 32 位窗口的 CRC 递推校验；`rizin -q -c "/x ..."` 做已知首项定位。
**失败分支**：全被加密/压缩 → 在解密函数返回处下断点，`dump memory` 后对内存重新扫描。

### Step 3：定性并交叉引用

**目的**：把"像表的块"变成"确定用途的表"，拿到索引宽度与轮数。
**命令**：比对首项指纹（`63 7C 77 7B`、`0x77073096`、`0x428A2F98`）；在 Ghidra 对表地址 `Show References`，看 `lea` 与 `movzx`。
**失败分支**：引用它的代码是 `memcpy` 而不是索引查表 → 该块可能是密钥/字符串，换下一个候选。

### Step 4：导出并复现

**目的**：得到可复用的表文件与一段可验证的 Python 实现。
**命令**：`objcopy --dump-section` 或 Ghidra 脚本导出；`struct.unpack` 还原；用已知向量（标准 S 盒、`zlib.crc32`）对齐。
**失败分支**：复现值不一致 → 依次查端序、表基址、初值、末次取反，四项各试一次。

### Step 5：复用或反解

**目的**：不再逆完整逻辑，直接用表算答案或构造输入。
**命令**：CRC 用线性性质构造，AES 用表配库解密，RSA 用小模数分解或 `pow` 反推；最后回原程序验证。
**失败分支**：变换不可逆 → patch 比较分支，或把表代入 Z3/angr 只解最后一步。

## 常见变体与绕过

- **表被加密或压缩**：`.rodata` 里是密文或压缩流 → 在解密/解压函数返回后下断点 dump 内存，或 hook `memcpy`/`mprotect` 后取明文。
- **表被拆开存放**：256 字节被拆成多段、与其它常量交错 → 按使用处的索引范围重建，别假设文件里连续。
- **运行时生成表**：初始化函数按 GF(2^8) 或递推现场算表 → 复现生成算法，或在初始化完成后 dump，别在静态数据里找完整表。
- **表做过仿射/掩码变换**：S 盒与随机常量异或、或整体做仿射 → 用输入-输出对拟合，别硬认首项。
- **索引被扩展**：`movzx` 后还加基址或查两次表 → 看完整寻址表达式，别只盯 `and 0FFh`。
- **多表拼接**：AES 的 4 张 T 表、DES 的 8 张 S 盒 → 按 4/8 的块大小切分，验证块间旋转或置换关系。
- **Base 字母表变体**：64 项可打印但顺序被打乱 → 用索引映射重建，再用填充字符（`=` 或自定义）与已知明文校验。
- **大整数以十进制字符串出现**：不是二进制模数，而是 `"123456789..."` → `int()` 解析后当模数，注意前导零与位数。

## 工具与脚本模板

先定位再导出：`readelf` 看段头，`objcopy` 按段落盘，`xxd` 按偏移复核。

    readelf -SW ./chall | grep '\.rodata'
    readelf -x .rodata ./chall | head -40
    objcopy --dump-section .rodata=ro.bin ./chall
    objdump -s -j .rodata ./chall | head -40
    xxd -s 0x1200 -l 256 ./chall

rizin 用于快速搜字节与看数据；注意 `-z` 是"不加载字符串"，`-zz` 才是强制加载，`rz-bin -z` 才是列字符串。

    rizin -z ./chall                  # 跳过字符串加载，-zz 才强制加载
    rizin -q -c "iz" ./chall
    rizin -q -c "/x 96300777" ./chall
    rizin -q -c "/x 637c777b" ./chall
    rizin -q -c "px 1024 @ 0x402000" ./chall

Python 识别 256 项全排列与 32 位表，`struct` 按项宽还原：

    import struct, sys
    b = open(sys.argv[1], "rb").read()
    for i in range(0, len(b) - 1023):
        if len(set(b[i:i + 256])) == 256:
            print("perm256 @", hex(i))
        t = struct.unpack_from("<256I", b, i)
        if t[0] == 0 and t[1] == 0x77073096:
            print("crc32 @", hex(i))

候选 CRC 表不必依赖首项验证：用多项式重算 256 项逐项比对，能同时确认反射方向与项宽。

    def crc_table(poly=0xEDB88320):
        t = []
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ (poly & -(c & 1))
            t.append(c)
        return t

    t = crc_table()
    print(hex(t[1]), hex(t[2]))      # 期望 0x77073096 0xee0e612c

Ghidra 的 `Bytes` 视图（Window → Memory）可选中一段后 Copy Special 出 Python 列表；批量用脚本：

    mem = currentProgram.getMemory()
    base = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x402000)
    buf = bytearray(256)
    mem.getBytes(base, buf)
    print(" ".join("%02x" % (x & 0xff) for x in buf))

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 搜 `77073096` 搜不到 | 忘了小端落盘顺序 | 搜 `96 30 07 77`，或 `struct.pack("<I", 0x77073096)` 生成字节串 |
| 256 字节块当 S 盒但 AES 向量算不对 | 拿成了逆 S 盒或 Base 字母表 | 看首项是 `63 7C` 还是 `52 09`，并检查值是否全可打印 |
| dump 出来的表错位 | 文件偏移与虚拟地址混用 | 文件读用 `readelf -SW` 的 `Off`，VA 只用于反编译器定位 |
| CRC 复算与程序不一致 | 初值、末次取反或反射方向不同 | 用两组已知数据反推；先试 `zlib.crc32` 再试自实现 |
| 大整数当模数却解不出 | 可能是十进制字符串或带前导零 | 打印长度与 `int.from_bytes` 结果，确认位宽和端序 |
| 四张 T 表只 dump 了一张 | 只看到第一张 1KB 表 | 按 1024 字节窗口切 4 份，验证 `Te1 = ror(Te0,8)` |

Ghidra 里读到负数不是数据错，是 Java `byte` 有符号，`& 0xFF` 后再拼；验证闭环则是"标准向量 → 题目数据 → 原程序"三步都过。

## 进阶方向

- **S 盒代数指纹**：把 256 项表当 GF(2^8) 上的映射，检验是否为逆函数加仿射变换，可区分 AES 原表、等价表与随机置换。
- **白盒密码**：T-box 提取与 BGE 攻击；表被外部编码时先做差分再解线性层。
- **动态重建**：用 Unicorn/Qiling 在查表指令处插桩，自动记录 `(index, value)`，运行时生成的表也能重建。
- **反编译器插件**：写 Ghidra/IDA 脚本自动识别 256 项全排列表并标注数组类型，批量样本时收益明显。
- **大整数后续**：导出模数后接 `yafu`、`cado-nfs` 或 Sage 做分解/离散对数；先判断是否为弱素数或共享因子。
- **表加密对抗**：在 `mprotect`/`VirtualProtect` 改权限后下断，或直接 hook 解密函数拿明文。

## 参考来源

- [NIST FIPS 180-4：Secure Hash Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf) — 访问于 2026-12-10
- [NIST FIPS 197：Advanced Encryption Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf) — 访问于 2026-12-10
- [RFC 4648：Base16/32/64 编码](https://www.rfc-editor.org/rfc/rfc4648) — 访问于 2026-12-10
- [RFC 1321：MD5 消息摘要算法](https://www.rfc-editor.org/rfc/rfc1321) — 访问于 2026-12-10
- [zlib 手册：crc32 与 CRC 表](https://zlib.net/manual.html) — 访问于 2026-12-10
- [Rizin 手册与文档](https://rizin.re/) — 访问于 2026-12-10
