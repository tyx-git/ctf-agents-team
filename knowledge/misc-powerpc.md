---
title: "CTF Misc - PowerPC 逆向与 CTF 二进制"
categories: ["misc"]
topics:
  - "PPC32/PPC64 寄存器与 ABI 约定"
  - "lis/ori/rlwinm/bctrl 指令模式识别"
  - "大小端与字节序陷阱"
  - "Ghidra/IDA 加载与处理器变体选择"
  - "典型校验函数的调用约定还原"
  - "GameCube/Wii/Xbox 360/PS3 容器格式"
signals:
  - "ELF e_machine 为 20（EM_PPC）或 21（EM_PPC64）"
  - "反汇编里所有指令等宽 4 字节、无前缀字节"
  - "出现 lis + ori 成对拼装常量的指令序列"
  - "出现 mflr r0 / stw r0, 0x24(r1) 的固定序言"
  - "出现 mfctr/mtctr + bctrl 的间接调用"
  - "文件头为 XEX2 或 SCE\\0 或 DOL 段偏移表"
  - "objdump -d 报 unknown architecture 或输出全为 .long"
  - "程序在老 macOS/AIX 上运行、依赖 __eabi 符号"
load_when: "目标出现上述信号、需要判断是否为 PowerPC 并按 PPC ABI 还原逻辑时加载本文"
---

# CTF Misc - PowerPC 逆向与 CTF 二进制

> **适用版本**：PowerPC 2.06/2.07 与 Power ISA 3.x；ELFv1（大端，`.opd` 函数描述符）与 ELFv2（小端，无描述符）；Ghidra 10.x–11.x、IDA 7.x–9.x
> **最后更新**：2026-12-13
> **覆盖**：寄存器与 ABI、典型指令模式、大小端陷阱、容器格式（DOL/XEX/SELF）、反编译还原与校验函数重建
> **参考**：OpenPOWER ISA 规范、OpenPOWER ELFv2 ABI、Ghidra 项目、QEMU 用户模式文档、binutils 手册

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

### 判读信号：看到 X 说明 Y

- 看到 `file` 输出 `ELF 32-bit MSB executable, PowerPC`，说明是大端 PPC32，直接按 ELFv1 处理，注意 `.opd` 节里的函数描述符。
- 看到 `ELF 64-bit LSB executable, PowerPC64`，说明是 ELFv2（小端 ppc64le），无 `.opd`，全局函数入口要求 r12 指向函数地址。
- 看到反汇编每条指令固定 4 字节、没有任何 x86 那种 1–15 字节变长，说明是 RISC 定长编码，`objdump` 的地址列步长应为 4。
- 看到 `lis r3, 0x????` 紧跟 `ori r3, r3, 0x????`，说明这是在拼一个 32 位常量：`lis` 装载高 16 位到 0x????0000，`ori` 补低 16 位。
- 看到 `mflr r0` + `stw r0, 0x24(r1)` 开头的固定序言，说明这是标准 PPC 栈帧，`r1` 是栈指针、返回地址存在栈上而非 `[rsp]`。
- 看到 `mtctr r12` 后紧跟 `bctrl`，说明是函数指针/虚调用；`bctrl` 等价于「跳 CTR 并写 LR」，是本平台唯一常见的间接调用形式。
- 看到 `rlwinm r3, r3, 0, 24, 31`，说明是在取低 8 位（掩码语义），等价 x86 的 `and eax, 0xff`；`26, 31` 则是取低 6 位。
- 看到文件头是 `XEX2`，说明是 Xbox 360 的 XEX 容器（可能被 LZX 压缩），需先解包再按 PPC64 BE 反汇编。
- 看到文件头是 `SCE\0`（`53 43 45 00`），说明是 PS3 的 SELF 封装，CTF 一般会给解密后的 ELF，直接按 ppc64 BE 处理。
- 看到 `objdump` 输出整片 `.long 0x...` 或 IDA 提示 `Cannot find processor`，说明架构未识别，需手动指定 `powerpc:common` / `PowerPC:BE:32:default`。

### 决策：看到 X → 下一步做什么

- 架构未知 → 先读 ELF header 的 `e_machine`（20/21）与 `EI_DATA`（1=大端、2=小端），再决定 BE/LE。
- 大端 32 位 → Ghidra 选 `PowerPC:BE:32:default`；若是嵌入式 e200/e500 核（带 SPE/APU）改选 `4xx` 变体。
- 指令流出现 16 位指令混排 → 说明是 VLE 编码，Ghidra 选 `PowerPC:BE:32:VLE`，否则反编译整体错位。
- 无法本地运行 → 用 `qemu-ppc`（32 位 BE）或 `qemu-ppc64`（64 位 BE），配 `-L` 指向交叉编译 sysroot。
- 常量看起来「高低位颠倒」 → 检查是否把 `lis` 的立即数当成完整 32 位；`lis r3,0x1234` 实际是 `0x12340000`。
- 字符串提取失败 → 按 4 字节一组反转字节序再查 ASCII，PPC 大端下字符串常量常以字为单位存放。
- 校验函数读不懂 → 先定位 `bl`/`bctrl` 之前的 r3–r10 赋值，参数按序落在这些寄存器，返回值在 r3。

### 补测清单（按序执行，命中即止）

1. `readelf -h` 看 `e_machine`、`EI_DATA`、`e_flags`（EF_PPC64_ABI 标志位区分 ELFv1/v2）。
2. `readelf -S` 查是否存在 `.opd`、`.toc`、`.sdata`，这三者基本坐实 ELFv1 大端。
3. `objdump -D -b binary -m powerpc -EB` 强制按 PPC 大端反汇编，看是否出现可读的 `bl`/`lis` 序列。
4. Ghidra 载入后用 `Auto Analyze`，若函数边界错乱，手动在 `_start` 与 `blr` 处 `Create Function`。
5. `strings -el` 与 `strings -eb` 各跑一次，确认字符串是单字节还是宽字符存放。
6. 尝试 `qemu-ppc -strace ./chall`，能跑通就直接动态调试，省去静态还原。

## 核心知识点

### 寄存器与 ABI 约定

- 通用寄存器 32 个：`r0`–`r31`；`r1` 是栈指针（向下增长），`r2` 是 TOC 指针（64 位 ABI），`r13` 在 Linux 上是线程指针（TLS）。
- 参数寄存器 `r3`–`r10`，返回值在 `r3`（64 位返回值用 `r3:r4` 对），`r11`/`r12` 是调用者的易失暂存（r12 在 ELFv2 中承载全局入口地址）。
- `r31` 常被编译器用作帧指针或保存的 callee-saved 值；`r14`–`r31` 属 callee-saved，函数必须原样恢复。
- 特殊寄存器：`LR`（链接寄存器，存返回地址）、`CTR`（计数寄存器，间接跳转用）、`CR`（8 个条件域 CR0–CR7）、`XER`（溢出/进位）。
- 函数调用不是 `call`，而是 `bl target`：把下一条指令地址写 LR 并跳转；返回是 `blr`（跳 LR）。
- 叶子函数可以完全不建栈帧（不碰 r1），这让「小函数没有 `stwu`」成为正常现象，不要误判为内联。
- 标准序言：`stwu r1, -0x20(r1)`；`mflr r0`；`stw r0, 0x24(r1)`；`stw r31, 0x1c(r1)`；`mr r31, r1`。
- 标准尾声：`lwz r0, 0x24(r1)`；`mtlr r0`；`addi r1, r1, 0x20`；`blr`。
- `mr rA, rS` 是伪指令，真身是 `or rA, rS, rS`；`li rD, imm` 真身是 `addi rD, 0, imm`。
- ELFv1（大端）用 `.opd` 里的函数描述符（entry/toc/env 三元组），符号表指向描述符而非代码；ELFv2 取消描述符，符号直接指向代码。
- `e_flags` 里 `EF_PPC64_ABI` 为 1 表示 ELFv1、2 表示 ELFv2，这是判断 ABI 最可靠的字节级依据。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 判断 32/64 位 | `e_machine` = 20 或 21 | 选 Ghidra 32/64 位语言 |
| 判断字节序 | `EI_DATA` = 1(大端)/2(小端) | 反汇编器加 `-EB`/`-EL` |
| 判断 ABI | `.opd` 存在 / `EF_PPC64_ABI` | ELFv1 需跟随描述符跳转 |
| 判断参数 | `bl` 前 r3–r10 的赋值 | 按序映射为 arg0..arg7 |
| 判断返回值 | `blr` 前 r3 的值 | 该表达式即函数返回值 |

### 指令集要点与常见模式

- 主操作码在指令最高 6 位（`opcode = insn >> 26`），扩展操作码在低位；`addis` 主码 15、`ori` 主码 24、`rlwinm` 主码 21、`cmpwi` 主码 11。
- 常量装载三步走：`lis rX, hi` → `ori rX, rX, lo` 得 32 位；64 位再加 `sldi`/`oris` 组合。
- `rlwinm rA, rS, SH, MB, ME`：先循环左移 SH 位，再与 MB..ME 的掩码相与；编译器用它同时完成移位与取位。
- 取低字节用 `rlwinm r3, r3, 0, 24, 31`；取低 16 位用 `rlwinm r3, r3, 0, 16, 31`；除以 2 的幂用 `srawi`/`srwi` 而非 `divw`。
- 条件判断：`cmpwi r3, 0` 设置 CR0，随后 `beq`/`bne`/`blt`/`bgt` 直接读 CR0；带 `cr6` 前缀的形式表示比较结果写入 CR6。
- 乘法：`mullw` 取低 32 位，`mulhw`/`mulhwu` 取高 32 位（有/无符号），64 位乘用 `mulld`。
- 加载/存储：`lwz`/`stw`（字）、`lbz`/`stb`（字节）、`lhz`/`sth`（半字）、`ld`/`std`（双字）；`lha` 是唯一常见的有符号加载半字。
- 字节反转加载：`lwbrx`/`lhbrx`/`stwbrx` 在加载/存储时交换字节序，是处理网络序的关键指令。
- 条件传送不存在，编译器用「分支 + 同一目标」或 `isel`（Power ISA 2.03+）实现三元表达式。
- `bctrl` = 跳 CTR 并把返回地址写 LR；`bcctr` 不带 link；`bclr` 即 `blr` 的通用形式。
- 位域插入 `rlwimi` 常用于把几个字节拼进同一个寄存器，是手工解包字符串的常见形态。

```bash
# 手工反汇编：强制 PPC 大端、32 位，绕过 ELF 头损坏
objdump -D -b binary -m powerpc -EB --adjust-vma=0x10000000 ./blob.bin | head -40
# 交叉工具链（Debian/Ubuntu 包 gcc-powerpc-linux-gnu）
powerpc-linux-gnu-objdump -d -M powerpc ./chall | less
```

### 大小端与内存访问

- PPC 默认大端：`0x12345678` 在内存里是 `12 34 56 78`，因此从 `strings` 直接看到的字节序就是「人类可读」的正序。
- 指令本身也是大端存放，`00 00 00 01` 之类字节开头在二进制里很常见；小端 ppc64le 则相反。
- 立即数字段与指令编码同样是按大端解码，手改机器码时改的是「按位域」而不是「按字节反转」。
- `lis r11, 0x666c` / `ori r11, r11, 0x6167` 得到 `0x666c6167`，即 ASCII `"flag"`；这是 CTF 里出现频率最高的常量形态。
- 当一个 32 位立即数在反编译器里显示成 `0x67616c66` 而期望是 `"flag"`，说明该字段被当作小端数据读取，需要 `bswap`。
- 浮点常量走 `.rodata` 的 8 字节大端编码，`struct.unpack('>d', ...)` 才是正确解码方式。
- 网络协议字段通常已是网络序（大端），PPC 大端下无需转换，这也是老式网络设备大量用 PPC 的原因。
- 混合端序场景（如读取 x86 生成的数据文件）必须用 `lwbrx` 或手动 `bswap`，否则解出的数值会整体错位。

```python
# 从机器码里回收 lis/ori 拼装的 32 位常量（大端）
def decode_lis_ori(hi16, lo16):
    return ((hi16 & 0xFFFF) << 16) | (lo16 & 0xFFFF)

def try_ascii(v):
    b = v.to_bytes(4, "big")
    return b if all(32 <= c < 127 for c in b) else None

print(try_ascii(decode_lis_ori(0x666C, 0x6167)))   # b'flag'
```

### 平台与容器格式

- 经典 Mac OS（PowerPC 时代）用 PEF 容器与 CFM，不是 ELF；CTF 里少见，但 `file` 会显示 `PEF executable`。
- GameCube 用 DOL：文件头是若干段的文件偏移/内存地址/长度三元组，入口固定 `0x80003100`，CPU 为 Gekko（PPC 750CXe 衍生）。
- Wii 同样用 DOL（`main.dol`），CPU 为 Broadway，与 Gekko 指令集兼容，额外有 MEM1/MEM2 内存分区。
- Xbox 360 用 XEX2：魔数 `XEX2`，含 LZX 压缩的基本块与导入表，CPU 为 Xenon（三核 PPC64 BE，带 VMX128 扩展）。
- PS3 的 `EBOOT.BIN` 是 SELF 封装，魔数 `SCE\0`，内部才是 ppc64 BE 的 ELF；CTF 一般直接给解密后的 ELF。
- 嵌入式设备（路由器、基站、车机）常用 PPC 4xx/e500 核，可能启用 VLE 变长编码与 SPE/APU 扩展。
- AIX 的可执行文件是 XCOFF（`file` 显示 `XCOFF executable`），节区命名与 ELF 不同但 ABI 思想一致。
- 判断容器只需看前 8 字节；容器 ≠ 架构，解包后仍需按 ELF/裸二进制重新判定。
- DOL 段表结构：先 7 个 text 段的偏移（0x00–0x1C），再 11 个 data 段的偏移（0x1C–0x48），零项表示该段不存在，段地址写在文件头之后。
- XEX2 的 `XEX2` 之后是头部大小与安全信息偏移，压缩标志位在 opt header 的 `FileFormatInfo` 里，别把整个文件直接丢给反汇编器。

### 反编译还原：调用约定与栈帧

- Ghidra 载入后先在 `Options → Processor` 里锁定 `PowerPC:BE:32:default`，语言选错会导致所有立即数与偏移整体错乱。
- 函数入口识别：以 `blr`/`bctr` 结尾、且被 `bl` 目标引用的地址即为函数起点；无符号时先批量 `Create Function` 再分析。
- 参数还原顺序：在 `bl` 指令前回溯 `r3`–`r10` 的最后一次定义；跨基本块时要沿支配边界回溯。
- 返回值还原：`blr` 前对 `r3` 的最后一次写入即返回值，若 `r3` 来自 `lwz r3, 0x8(r31)` 则是结构体字段。
- 全局变量访问：ELFv1 走 `r2`（TOC）加偏移，ELFv2 走 `r2` 加 GOT 偏移；看到 `lwz r3, -0x7f00(r2)` 就是取全局。
- 栈上局部变量用负偏移访问（`-0x10(r31)`），`r31` 指向帧基址时偏移为正。
- 结构体成员偏移在 `lwz r3, 0x10(r3)` 这类链式访问中暴露，可据此重建 `struct`。
- 内联 `memcpy` 常见形态是 4 字节 `lwz`/`stw` 对连续展开，别误判为数组访问。
- 尾调用优化表现为 `b target`（非 `bl`）且不恢复 LR，还原时要标记为 tail call 否则调用图会断裂。
- VMX/AltiVec 向量指令（`lvx`/`stvx`/`vperm`）出现在优化过的字符串处理里，Ghidra 对 `vperm` 的反编译质量较差，需手工读汇编。

### 典型校验函数还原

- 逐字节校验：`lbz r3, 0(r31)` → `xor`/`addi` → `cmpwi`，循环变量用 `addi r31, r31, 1` 自增。
- 分组校验：一次 `lwz r3, 0(r31)` 读 4 字节，与 `lis/ori` 拼出的常量 `cmpw`，失败即 `li r3, 0` 返回。
- 位运算校验：`rlwinm` 家族连续出现说明在做位域提取/拼接，把 `MB/ME` 换算成掩码即可还原。
- 查表校验：`addi r3, r3, table@l` 后 `lbzx r3, r3, r4`，即 `table[base + idx]`，表在 `.rodata` 里连续 256 字节。
- 校验和循环常见 `mullw` + `add` + `cmpwi` 三段式，还原成 `sum = (sum + x * k) & 0xffffffff`。
- 字符串比较不一定调 `strcmp`，小函数常被内联成 4 字节一组的 `lwz`/`cmpw` 循环，注意 `lwz` 的对齐要求会让末尾不足 4 字节走单独分支。
- 布尔返回约定：失败路径常是 `li r3, 0`（返回 0），成功是 `li r3, 1`；把 `cmpwi` 后的 `beq` 分支方向搞反是最高频错误。
- 关键常量优先抄成 Python 字典，再逐条翻译成语义等式，比在汇编里逐位推演快得多。
- `lwz` 要求 4 字节对齐，未对齐的尾部字节会走 `lbz` 逐字节分支，这条分支往往是「长度必须是 4 的倍数」的真正来源。

### 运行与调试环境

- Debian/Ubuntu 上 `apt install qemu-user gcc-powerpc-linux-gnu gdb-multiarch` 即可获得完整的 BE PPC32 运行链。
- `qemu-ppc -L /usr/powerpc-linux-gnu ./chall`：`-L` 指向交叉 sysroot，缺库时报 `Could not open '/lib/ld.so.1'`。
- `qemu-ppc -strace ./chall`：不带 gdb 时的最快动态观察手段，能直接看到 `read`/`write` 的字节内容。
- 远程调试：`qemu-ppc -g 1234 ./chall`，另一终端 `gdb-multiarch -q ./chall` → `set architecture powerpc:common` → `target remote :1234`。
- 64 位目标要换 `qemu-ppc64`（大端）或 `qemu-ppc64le`（小端），架构字符串相应改成 `powerpc:common64`。
- 静态编译的样本不依赖 sysroot，`qemu-ppc` 可直接跑；动态样本缺库时先 `readelf -d` 看 `NEEDED`。
- 断点要注意 PPC 的「指令地址对齐 4」，`b *0x10001236` 这类非对齐地址会让 QEMU 直接报错。
- 看条件码用 `p/x $cr0`：EQ 是 bit 1（值 0x2），GT 是 bit 2（值 0x4），LT 是 bit 3（值 0x8）。
- 改寄存器用 `set $r3 = 1` 即可模拟「校验通过」，这是绕过本地校验最快的手段。
- Dolphin 的 debugger 需要 debug build，普通 release 版没有断点面板，别在 release 上死找。

```bash
# 一条命令起 QEMU + gdb 服务端，适合批量样本
qemu-ppc -g 1234 -L /usr/powerpc-linux-gnu ./chall &
gdb-multiarch -q -ex 'set architecture powerpc:common' \
  -ex 'target remote :1234' -ex 'b *0x10001234' -ex 'c' ./chall
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（Power ISA 的定长编码与 `lis`/`rlwinm` 语义、ELFv1/ELFv2 的 `.opd` 与 `r12` 约定、寄存器与栈帧布局）｜L2 实现/库层（Ghidra 的 `PowerPC:BE:32:default` 语言 ID、binutils 的 `-m powerpc`、Capstone/radare2 的 PPC 解码器）｜L3 工具/环境层（QEMU 用户模式与 sysroot、发行版给的交叉工具链、DOL/XEX2/SELF 容器封装）｜L4 题型/出题层（固件逆向、老主机游戏文件、裸机器码还原）。L1 由 ISA 向后兼容保证，L3 才是每年会变的那层。
- **L1｜「所有指令等宽 4 字节」这一前提**：条件可用。Power ISA 2.x 与 ELFv1/v2 的经典编码确实定长 4 字节、主操作码在最高 6 位，正文的步长判据在绝大多数固件样本上仍成立；但 Power ISA 3.1（随 POWER10，2021 年）引入 PREFIX 前缀指令，首 6 位为 1 的前缀字与随后 4 字节合成 8 字节指令并携带 34 位立即数，遇到开始位是 1 的字就别再按 4 字节切。
- **L1｜寄存器、ELFv1/ELFv2 与 `.opd`**：仍然成立。`r1` 栈指针、`r3`–`r10` 传参、`r3` 返回、LR/CTR、`bl` 写 LR 而 `blr` 跳回，以及大端 ELFv1 的 `.opd` 函数描述符与 `EF_PPC64_ABI`（1=ELFv1、2=ELFv2）判据从 PowerPC 2.06 到 Power ISA 3.x 都没改；这是字节级事实，2023 年后的老固件一样适用。
- **L1｜`lis`/`ori` 拼常量与 `rlwinm` 掩码**：仍然成立。`lis rX,hi` 装载的是 `hi<<16`、低 16 位必须由 `ori` 补，`rlwinm rA,rS,SH,MB,ME` 是「循环左移再与掩码」，取低字节即 `0,24,31`；这套语义不随反汇编器变化，正文提取 `0x666c6167` 得 `"flag"` 的启发式仍是 PPC 题性价比最高的捷径。
- **L2｜Ghidra 的 PPC 语言 ID**：仍然成立。`PowerPC:BE:32:default`、`PowerPC:LE:64:default`、`PowerPC:BE:32:VLE`、`4xx`（SPE）这些变体名在 Ghidra 10.x 到 11.x 之间未被重命名，选错变体的症状仍是「步长非 4、指令显示 bad」；若样本含 PREFIX 指令而反编译错乱，先升级 Ghidra 再看，具体支持版本以发布说明为准。
- **L2｜binutils 与交叉工具链**：条件可用。`objdump -D -b binary -m powerpc -EB --adjust-vma=...` 与 `powerpc-linux-gnu-objdump -d` 的用法多年未变，交叉工具链能正确解析 `.opd` 与 `R_PPC_ADDR32` 重定位；较新的 binutils 对裸二进制仍推荐显式给 `-m powerpc` 加 `-EB`/`-EL`，报 unknown architecture 时应检查是否装的是只有 x86 后端的精简 binutils。
- **L2｜QEMU 用户模式与 `gdb-multiarch`**：仍然成立。`qemu-ppc -L <sysroot>` 跑 32 位大端、`qemu-ppc64`/`qemu-ppc64le` 跑 64 位、`-g 1234` 起 gdb 服务端、`-strace` 观察系统调用，这套组合在 QEMU 8.x 到 10.x 之间没有破坏性变化；`set architecture powerpc:common` 与 `p/x $cr0`（EQ=0x2、GT=0x4、LT=0x8）的 CR 位编号同样稳定。
- **L3｜容器格式：DOL / XEX2 / SELF**：仍然成立。GameCube/Wii 的 DOL 段偏移表、Xbox 360 的 `XEX2` 魔数与 LZX 压缩块、PS3 的 `SCE\0` SELF 封装都是十年前冻结的格式，出题与工具链（`xextool`、`binwalk`）都没动；「容器 ≠ 架构」这条判据依旧关键，解包后仍要按 ELF 头或裸码重新定字节序。
- **L3｜发行版里的 PPC 工具链供给**：窗口收窄。Debian 系在 2023 年后把 32 位大端 powerpc 从官方发布架构中移出（只剩 ppc64el），`gcc-powerpc-linux-gnu`/`qemu-user` 作为交叉包通常还在，但个别镜像源可能缺包；以发行版发布说明为准，装不上就改用静态编译样本或容器镜像，别在 apt 上纠缠。
- **L3｜模拟器与调试器**：条件可用。Dolphin 的 debugger 只在内置了调试支持的构建里可用，官方发行版的调试面板可用性以发布说明为准；Xbox 360 与 PS3 没有可用的通用用户态模拟器，遇到 XEX/SELF 基本只能静态还原，所以「先找能不能跑，跑不了立刻转静态」的取舍比在模拟器上试错更省时间。
- **L4｜题型重心迁移**：窗口收窄。2018 年前后 PPC 题以「路由器固件 + 硬编码校验」为主，2023 年后更多是裸机器码（无 ELF 头、需 `-b binary` 强解）、老主机文件（DOL/XEX2）、以及故意用去符号静态链接提高门槛的样本；同时 CSPRNG 化的新固件让「找常量」比「找算法」更划算，题面给了 `lis/ori` 痕迹就优先抽常量。
- **验证**：`readelf -h ./chall` 的 `Machine`（PowerPC/20、PowerPC64/21）与 `Data`（MSB/LSB）必须和你选的反汇编变体一致；把 `lis/ori` 还原出的常量按大端转字节应能打印可读 ASCII（`0x666c6167` → `flag`）；最后在 `qemu-ppc -g` 下于比较指令处 `p/x $r3` 与 `p/x $r4`，两值相等且程序走到成功分支，才算调用约定与输入构造同时正确。

## 攻击链与解题流程

### Step 1：判定架构与字节序

**目的**：在反汇编器里选对语言，避免后续所有分析建立在错误的解码上。
**命令**：`readelf -h ./chall | egrep 'Machine|Data|Flags'`；裸二进制用 `xxd -l 64 ./blob.bin` 人工看头部。
**失败分支**：若 `readelf` 报 `Not an ELF`，改用 `file -k` 与 `binwalk ./blob.bin` 找内嵌的 ELF/DOL/XEX，解包后再回到本步。

### Step 2：建立可读的反汇编视图

**目的**：把枯燥的字节流变成可 grep 的指令清单，先定位「比较」与「常量」两类锚点。
**命令**：Ghidra 载入后 `Auto Analyze`；或 `objdump -D -b binary -m powerpc -EB ./blob.bin > dis.txt`，再 `grep -n 'cmpwi\|lis\|rlwinm' dis.txt`。
**失败分支**：若函数边界全乱，说明是 VLE 或数据段被当代码，改选 `PowerPC:BE:32:VLE` 或先用 `binwalk -e` 切出代码段。

### Step 3：还原校验语义

**目的**：把汇编里的比较链翻译成 Python 参考实现，并能用错误输入复现原程序的拒绝行为。
**命令**：在 gdb 里 `b *0x10001234`（比较指令地址），`c` 后 `p/x $r3`、`p/x $r4`、`p/x $cr0`，逐轮记录参与比较的值。
**失败分支**：若无法运行（缺 QEMU），改用纯静态：把 `lis/ori` 常量抄进脚本，按 `rlwinm` 掩码逐条重放，用「错误输入应产生不一致」自检。

### Step 4：按 ABI 重建调用关系

**目的**：确认校验函数被谁调用、参数从哪里来、返回值如何被使用，避免漏掉二次校验。
**命令**：`grep -n 'bl .*<check>' dis.txt` 找调用点；对每个调用点回溯 `r3`–`r5` 的赋值，画出「输入缓冲区 → 长度 → 常量表」三参数模型。
**失败分支**：若调用点是通过 `mtctr r12` / `bctrl` 的间接调用，先找 `lis/ori` 给 r12 赋的函数地址，再反查该地址对应函数。

### Step 5：构造输入并回验

**目的**：产出满足校验的输入（通常是 key 或 flag 载荷），并在真实/模拟环境中跑通。
**命令**：`python3 gen.py > in.bin`，再 `qemu-ppc -L /usr/powerpc-linux-gnu ./chall < in.bin`；有网络交互时 `nc host port < in.bin`。
**失败分支**：若程序仍拒绝，用 gdb 在比较点 `watch` 内存，对比「程序实际读到的字节」与「你构造的字节」，常见原因是长度字段或字节序写反。

## 常见变体与绕过

- **ELFv1 描述符跳转**：符号表条目指向 `.opd` 三元组而非代码；判据是 `.opd` 节存在且 `readelf -s` 的函数值落在数据段，需再解引用一次取入口。
- **VLE 变长编码**：指令在 16/32 位之间混排；判据是反汇编出现半条指令错位、地址步长非 4，换 `VLE` 处理器变体即可。
- **小端 ppc64le**：`EI_DATA` 为 2；判据是同一个常量在内存中字节反序，语言选 `PowerPC:LE:64:default`。
- **XEX2 + LZX 压缩**：`XEX2` 魔数后跟压缩块；判据是 `binwalk` 识别出 LZX 流，用 `xextool`/`xex1tool` 解包后才是可反汇编代码。
- **SELF 封装**：`SCE\0` 魔数、内部才是 ELF；判据是文件比 ELF 大且头部有段描述表，多数 CTF 会直接给解包结果。
- **DOL 裸镜像**：无 ELF 头，只有段偏移表；判据是前 4 字节为文本段文件偏移且后续段地址落在 `0x8000xxxx`，按基址 `0x80003100` 加载。
- **SPE/APU 扩展**：出现 `evaddw`/`evldw` 等嵌入式向量指令；判据是 Ghidra 默认变体把指令显示为 `bad`，改选 `4xx` 变体。
- **VMX128（Xbox 360）**：向量寄存器扩到 128 个；判据是出现 `vor128`/`lvx128` 之类非标准助记符，标准 Ghidra 变体不支持，需手工读。
- **静态链接 + 去符号**：无 `.dynsym`、入口直接是 `_start`；判据是 `readelf -s` 为空，只能从 `__eabi`/`main` 的调用特征反推。
- **PEF/CFM（经典 Mac OS）**：容器为 PEF；判据是 `file` 显示 `PEF`，需先抽取 code section 再按 PPC 反汇编。
- **AIX XCOFF 可执行文件**：节区命名与 ELF 不同但 ABI 同源；判据是 `file` 显示 `XCOFF`，需用 `dump -X32/-X64` 看节表。
- **重定位未应用**：`.rela.text` 里全是 `R_PPC_ADDR32`；判据是反汇编中大量 `0` 立即数本该是地址，需先按基址应用重定位再读。

## 工具与脚本模板

- `readelf -h/-S/-s`：读 `e_machine`、`EI_DATA`、`e_flags`、节表与符号表，是判定 ABI 的第一手证据。
- `objdump -D -b binary -m powerpc -EB`：对裸二进制强制按 PPC 大端反汇编，`--adjust-vma` 设置加载基址。
- `powerpc-linux-gnu-objdump -d`：交叉工具链版，能正确解析 `.opd` 与重定位。
- Ghidra：语言选 `PowerPC:BE:32:default`，必要时 `4xx`（SPE）或 `VLE`；用 `Create Function` 手动补边界。
- IDA Pro：`ppc` 处理器模块内置，`Alt+G` 改基址，`P` 定义函数；对 DOL 用 `binary file` 加载并手填基址。
- radare2：`r2 -a ppc -b 32 -e cfg.bigendian=true ./blob.bin`，`aaaa` 后 `pdf` 看函数，适合快速 grep。
- capstone：`Cs(CS_ARCH_PPC, CS_MODE_BIG_ENDIAN | CS_MODE_32)`，可脚本化批量反汇编。
- unicorn：`UC_ARCH_PPC` 可模拟执行小段校验函数，配合 hook 取中间值。
- QEMU 用户模式：`qemu-ppc -L /usr/powerpc-linux-gnu ./chall`（32 位 BE）、`qemu-ppc64`、`qemu-ppc64le`。
- gdb-multiarch：`set architecture powerpc:common`，配 `target remote :1234` 远程调试 QEMU。
- Dolphin 模拟器：内置 debugger，可断点/看寄存器/内存，用于 GameCube/Wii 的 DOL。
- binwalk：识别内嵌 ELF/DOL/XEX 与压缩流，`-e` 自动提取。

```python
# deps: 标准库；用途：把反汇编里成对的 lis/ori 还原成 32 位常量并猜测语义
import re, struct

PAIR = re.compile(r"lis\s+r(\d+),\s*0x([0-9a-fA-F]+).*?ori\s+r\1,\s*r\1,\s*0x([0-9a-fA-F]+)", re.S)

def recover(dis_text):
    out = []
    for reg, hi, lo in PAIR.findall(dis_text):
        v = ((int(hi, 16) & 0xFFFF) << 16) | (int(lo, 16) & 0xFFFF)
        raw = v.to_bytes(4, "big")
        tag = "ascii" if all(32 <= c < 127 for c in raw) else "const"
        out.append((f"r{reg}", hex(v), raw, tag))
    return out

sample = "lis r11, 0x666c\nori r11, r11, 0x6167\n"
for reg, val, raw, tag in recover(sample):
    print(reg, val, raw, tag)      # r11 0x666c6167 b'flag' ascii
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 所有立即数都「大得离谱」 | 把 `lis` 的 16 位当成了完整常量 | 记住 `lis r3,0x1234` = `0x12340000`，低 16 位由 `ori` 补 |
| 反汇编地址步长不是 4 | 语言选错或数据被当代码 | 切到 VLE 变体，或先用 binwalk 切出代码段 |
| 函数体读到一半突然变成 `.long` | 函数边界未正确创建 | 在 `blr` 处 `Create Function`，并检查是否有尾调用 `b` |
| 参数对不上源码逻辑 | 忽略了 `r3` 也用于返回值的复用 | 以 `bl` 前最后一次定义为准，别用 `blr` 后的 r3 推参数 |
| 字符串全是乱码 | 按单字节读了大端宽字符或反之 | 同时试 `strings -el` 与 `-eb`，或按 4 字节 `bswap` 后再查 |
| QEMU 报 `Invalid ELF image` | 用了 64 位模拟器跑 32 位程序 | 32 位用 `qemu-ppc`，64 位 BE 用 `qemu-ppc64`，LE 用 `qemu-ppc64le` |
| Xbox 360 样本无法反汇编 | XEX2 内的 LZX 压缩未解 | 先 `xextool -u` 解包，再对解出的 PE/裸码按 PPC64 BE 分析 |

- 验证：`readelf -h` 的 `Machine` 与 `Data` 必须与你选择的 Ghidra 语言一致，否则后续所有常量都可能错位。
- 验证：把 `lis/ori` 还原出的常量按大端转字节，能打印出可读 ASCII 才算还原正确（如 `0x666c6167` → `flag`）。
- 验证：在 QEMU 里跑一个已知正确输入，gdb 在比较点停住时 `r3`/`r4` 应相等；不相等说明模型或输入构造有误。
- 验证：反汇编函数地址步长恒为 4（VLE 除外），出现非 4 步长即代表解码错位。
- 验证：还原出的调用图里每个 `bl` 目标都应落在函数起点，落在函数中部说明漏识别了函数边界。

## 进阶方向

- 写一个 lis/ori/rlwinm 三件套的自动还原脚本，输入 objdump 文本，输出「常量 + 掩码 + 语义猜测」列表，在多个样本上测召回率。
- 对比 Ghidra 默认变体与 `4xx`/`VLE` 变体在同一固件上的反编译质量，量化误判指令比例。
- 用 unicorn 模拟单个校验函数，与 QEMU 全程序执行的结果做差分，验证「函数级仿真」是否足以复现语义。
- 研究 Xbox 360 XEX2 的 LZX 解压实现，对比 `xextool` 与自写解压器的输出哈希是否一致。
- 对同一份源码分别用 ELFv1（大端）与 ELFv2（小端）编译，观察 `.opd` 与 `r12` 约定的差异，形成判据清单。
- 尝试在 angr 中对 ppc32 做符号执行，测出「能跑通的最小样例」与路径爆炸的临界规模。
- 用 `objdump` 与 Capstone 分别反汇编同一段字节，diff 助记符差异，找出 Capstone 对 `rlwinm` 别名展开不一致的地方。
- 对某款 PPC 路由器固件做全量 `lis/ori` 常量抽取，统计「可读 ASCII 常量」占比，验证该启发式在真实固件上的召回率。

## 参考来源

- OpenPOWER 基金会 ISA 规范（Power ISA 指令与寄存器定义）：https://openpowerfoundation.org/specifications/isa/ （访问于 2026-12-13）
- OpenPOWER ELFv2 ABI 规范（ELFv2 调用约定与 TOC）：https://openpowerfoundation.org/specifications/64bitelfabi/ （访问于 2026-12-13）
- Ghidra 官方仓库（处理器模块与语言定义）：https://github.com/NationalSecurityAgency/ghidra （访问于 2026-12-13）
- Ghidra 官方文档站：https://ghidra.re/ （访问于 2026-12-13）
- QEMU 用户模式文档（跨架构运行与 `-L` sysroot）：https://www.qemu.org/docs/master/user/main.html （访问于 2026-12-13）
- GNU binutils 文档（objdump 架构与字节序选项）：https://sourceware.org/binutils/docs/binutils/ （访问于 2026-12-13）
- radare2 仓库（`-a ppc` 与 `cfg.bigendian`）：https://github.com/radareorg/radare2 （访问于 2026-12-13）
- Capstone 反汇编框架（PPC 架构支持）：https://github.com/capstone-engine/capstone （访问于 2026-12-13）
- angr 文档（ppc32 架构与符号执行）：https://docs.angr.io/ （访问于 2026-12-13）
