---
title: "CTF Reverse - PlayStation 1/2 与 PSP：MIPS 主机二进制逆向"
categories: ["reverse"]
topics:
  - "PS-EXE 格式"
  - "MIPS R5900"
  - "PSP ELF"
  - "模拟器调试"
signals:
  - "文件头 8 字节是 PS-X EXE，且文件总长度是 2048 的倍数（CD 扇区对齐）"
  - "反汇编出现 lui $v0,0x8001、jal、jr $ra，跳转后跟 nop 延迟槽"
  - "PS2 ELF 的 e_machine 是 EM_MIPS(8) 且 e_flags 含 EF_MIPS_ABI_EABI32(0x3000)"
  - "PBP 容器头魔术 \\0PBP（字节序列 00 50 42 50）"
  - "ISO9660 扇区 16 出现 CD001，SYSTEM.CNF 内有 BOOT = cdrom:"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PlayStation 1/2 与 PSP：MIPS 主机二进制逆向

> **适用版本**：PS-EXE 与 ISO9660/Mode 2 规范；PS1、PS2 EE/IOP 硬件，PSP 6.60/6.61 固件；Ghidra 11.x、pcsx-redux、DuckStation、PPSSPP 近期版本
> **最后更新**：2026-12-10
> **覆盖**：PS-EXE 头与加载语义、R3000/R5900 指令与延迟槽、A0/B0/C0 表与 GP0、PBP/ISO9660/IRX 容器、模拟器调试与常见题型
> **参考**：nocash PSX 技术参考、psx.dev 工具链、PCSX-Redux、pspdev 与 PPSSPP、ps2sdk、jPSXdec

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

**信号一：`PS-X EXE` 魔术与 0x800 字节头。**
偏移 0 处出现 `50 53 2D 58 20 45 58 45`（ASCII 即 `PS-X EXE`），第 8 字节允许空格或 `\0`。
紧接着 0x10、0x14、0x18 的三个 u32 通常都落在 `0x800xxxxx`，那是 `pc0`/`gp0`/`sp0` 的取值区间。
判据是「文件长度减去 0x800 能被 2048 整除」——这是 CD 扇区对齐留下的指纹，不满足只说明打包工具没补齐，并不说明它不是 PS-EXE。

**信号二：小端 MIPS 的指令纹理。**
`lui $v0,0x8001` 后接 `ori $v0,$v0,0x0004`、`jal 0x8002xxxx` 后紧跟 `nop`、函数尾部 `jr $ra` 加一条 `addiu $sp,$sp,0x18`，这三组组合出现基本可以锁定 R3000 家族。
出现 `sq`/`lq`/`pcpyld` 就升级到 R5900（PS2 的 EE 核），出现 `mfv`/`mtv`/`vadd.q` 说明已经进了 VU 微码层。
x86/ARM 的题不会同时出现 `syscall` 立即数与 `mtc0`/`mfc0` 访问协处理器 0 的写法。

**信号三：PSP 的三层容器。**
文件头 `00 50 42 50` 就是 `\0PBP`，说明外面还套着一层 PBP；第 7 段 `DATA.PSP` 是 ELF，`e_machine=8`、`e_entry` 常落在 `0x08804000` 附近。
若这段以 `7E 50 53 50`（`~PSP`）开头，则是 KL3 签名后的加密体，静态只能拿到 `PARAM.SFO` 的元信息。
第 8 段 `DATA.PSAR` 是升级包，题型里经常要把真正的校验逻辑从里面再挖一层。

**信号四：镜像层先于二进制层。**
只给 `.bin`/`.cue`/`.iso` 时先看 ISO9660：PVD 在扇区 16，`CD001` 与 `CD-XA001` 同时出现就是 PS1 碟。
根目录里的 `SYSTEM.CNF` 用一行 `BOOT = cdrom:\SLPS_012.34;1` 直接给出主程序名，`STACK = 801FFF00` 直接给出 `sp0`。
先解镜像再逆向，比对着 2352 字节的原始扇区猜偏移省几个小时。

```bash
xxd -l 0x40 ./main.exe; file ./main.exe
binwalk -e ./disc.bin                  # 粗切容器，先确认 2352 还是 2048
isoinfo -i ./disc.iso -f | head        # 列 ISO9660 文件树
isoinfo -i ./disc.iso -x '/SYSTEM.CNF;1'
strings -n 6 ./EBOOT.PBP | head
```

## 核心知识点

### 1. PS-EXE：0x800 字节头 + 裸 MIPS 映像

头固定 0x800 字节，映像从文件偏移 0x800 开始，长度由头里的 `s_size` 给出，末尾补到 2048 的倍数；下列字段全是小端 u32：

- 0x00 起 8 字节 `PS-X EXE` 魔术，第 8 字节允许空格或 `\0`
- 0x10 `pc0` 入口，常见 `0x80010000`
- 0x14 `gp0` 全局指针，所有 `gp` 相对寻址的基址
- 0x18 `sp0` 栈顶，常见 `0x801FFF00`
- 0x24 `s_size` 需要加载的字节数
- 0x28 `s_addr` 加载地址，通常 `0x80010000`

```text
00000000  50 53 2d 58 20 45 58 45   "PS-X EXE" + 4 字节填充
00000010  00 00 01 80  00 00 00 00  f0 ff ff 80   pc0/gp0/sp0
00000024  -- s_size -- 00 00 01 80               s_size / s_addr
```

判据：`s_addr == pc0` 且落在 `0x80010000` 是标准 PSYQ 构建；两者相差很远，说明有引导壳在 RAM 里二次搬运。
BSS 不占文件体积，`s_addr + s_size` 之后那段要靠 crt0 的清零循环（`_bss_start`/`_bss_end` 成对出现）才有效，静态分析时别把它当成未初始化空洞。
RAM 只有 2 MB（`0x80000000`–`0x801FFFFF`），`0xBFC00000` 是 BIOS ROM，`s_addr + s_size` 越界的映像一定不可信。

### 2. MIPS R3000/R5900：别名、立即数与延迟槽

寄存器别名按 o32 ABI：`$a0-$a3`=r4-r7 传参、`$v0-$v1`=r2-r3 返回值、`$t0-$t9`=r8-r15 与 r24-r25 易失、`$s0-$s7`=r16-r23 被调用者保存、`$k0/$k1`=r26-r27 留给内核、`$gp`=r28、`$sp`=r29、`$fp`=r30、`$ra`=r31。
`$at`=r1 是汇编器临时寄存器，`li`/`la` 展开时会用到，不要当成变量。

32 位常量靠 `lui`（高 16 位左移 16）加 `ori`（零扩展低 16）拼；低 16 位 ≥ `0x8000` 时编译器改用 `addiu`（符号扩展），此时高半要减 1。
延迟槽是 MIPS I 的硬约束：`jal`/`jr`/`beq` 后面那条指令在跳转生效之前执行，反编译器把它算给调用者还是被调用者，会直接改变控制流图。

```text
80010000  lui   $v0, 0x8001
80010004  addiu $v0, $v0, 0x0004    # 拼出 0x80010004
80010008  jal   0x80010200
8001000c  addiu $a0, $zero, 0x41    # 延迟槽：先于跳转执行
80010200  jr    $ra
80010204  nop                       # 被调函数的返回槽
```

R5900（PS2 EE）在 MIPS III 上叠了 MMI：GPR 变成 128 位，`lq`/`sq` 一次搬 16 字节，`paddw`/`pmulth`/`pcpyld` 按 4×32 或 2×64 分道运算。
再往上是 VU0/VU1 的微码，`vcallms` 与 VIF 解包把顶点数据喂进去，那是另一套指令集。

### 3. 平台运行时：A0/B0/C0 表与 sceKernel 桩

PS1 的系统调用走 `syscall` 立即数：`0x3C` 进 A0 表（`0x000000A0`，libc/libapi）、`0x3D` 进 B0 表（`0x000000B0`，内核）、`0x3E` 进 C0 表（`0x000000C0`）。
表项只有 4 字节，存的是目标函数在 BIOS 内的低 20 位地址，高 8 位由内核补成 `lui` —— 直接当指针读必然得到 `0x0000xxxx` 的假地址，正确姿势是用模拟器 trace 出真实跳转。

GPU 侧看两个寄存器：`GP0 = 0x1F801810` 收命令与数据（`0x02` 填充矩形、`0xA0` 上传图像、`0xC0` 回读 VRAM），`GP1 = 0x1F801814` 管显示模式与显存坐标。
flag 若由绘制指令画出来，静态分析永远看不到明文，只能抓帧或从 `0xC0` 把 VRAM 读回来。

PSP 没有 `jal` 式导入，每个外部函数是 16 字节桩：

```text
08804000  03 e0 00 08   jr $ra
08804004  00 00 00 0c   syscall 0        ; 导入桩固定形状
08804008  <nid 表项>                      ; .rodata.sceNid
```

库标识（NID）放在 `.rodata.sceNid` 与 `.sceLib.stub` 里，加载器按 NID 解析后回填，导出的库则记录在 `.sceLib.ent`。

### 4. 容器与资源：ISO9660、SYSTEM.CNF、PBP、IRX

PS1 碟是 Mode 2，每扇区长 2352 字节：12 字节同步 + 4 字节头 + 8 字节子头 + 2048 用户数据 + 280 字节 EDC/ECC。
`.iso` 是剥掉外壳后的裸 2048，`.bin` 是原样，`.cue` 只是索引；用 `binwalk` 或 `isoinfo` 前先确认拿到哪一种，否则所有偏移会差 0x18 的整数倍。

ISO9660 的 PVD 在扇区 16（裸 2048 镜像里偏移 `0x8000`），第 0 字节是类型 1，1–5 字节是 `CD001`；PS1 碟的系统区还会出现 `CD-XA001`。
`SYSTEM.CNF` 是纯文本：`BOOT = cdrom:\SLPS_012.34;1` 给主程序名，`STACK = 801FFF00` 给 `sp0`，`TCB`/`EVENT` 给线程参数。

PSP 的 PBP 头 0x28 字节 = `\0PBP` + 版本 + 8 个 u32 段偏移，依次是 PARAM.SFO、ICON0.PNG、ICON1.PMF、PIC0.PNG、PIC1.PNG、SND0.AT3、DATA.PSP、DATA.PSAR。
题型常说的「五段」是头 + SFO + 图标 + DATA.PSP + DATA.PSAR，实际偏移表有 8 项，跳过空段是按 `offset[i+1] - offset[i]` 算长度。
PS2 碟同样用 ISO9660，但 `SYSTEM.CNF` 写的是 `BOOT2 = cdrom0:\SLUS_200.62;1`；IOP 侧驱动是 IRX 模块，头部 4 字节之后跟 8 字节模块名（`iomanX`、`fileio`、`cdvdman`），据此能从一堆 `data` 块里认出驱动。

### 5. 模拟与调试：让断点落在正确的地址上

`pcsx-redux -debugger` 是最省事的组合：断点、单步、内存与寄存器面板、MIPS 汇编内联改写、BIOS 调用 trace。
把 `pc0` 对应的映像按 `s_addr` 映射进符号表，就能直接 `break 0x80010234`；它的 GDB stub 还能接 `gdb-multiarch`。

`DuckStation` 的调试构建强在 VRAM 浏览器与纹理查看，判断「flag 是不是画出来的」几乎必用。
PSP 侧用 `PPSSPP` 的 debugger 构建：反汇编、断点、内存搜索都有，日志里能看到模块加载与 NID 解析结果，也能直接跑解密后的 `EBOOT.PBP`。

静态侧 Ghidra 选 `MIPS:LE:32:default`，手工把 image base 设成 `s_addr`。
遇到 R5900 的 MMI 或 PSP 的 VFPU 指令会显示成 `bad instruction`，此时换 IDA 的 `ps2`/`psp` 处理器模块，或只对纯 MIPS 段做分析。
`qemu-mipsel -L ./rootfs ./elf` 只能跑用户态 MIPS32 ELF；PS-EXE 不是 ELF，直接喂进去只会 SEGV。

### 6. 常见题型：控制流、字符串、调用表、NID

延迟槽误读是最常见的坑：`jal` 后面那条 `addiu $a0,$zero,0x41` 看起来像被调函数的序言，其实是调用者传参。
反编译器把它挂错父节点之后，校验函数就「没人调用」了；对策是关掉自动延迟槽归并，按 `jal` 目标逐个函数重建。

`lui` + `ori` 拼地址是把字符串表拆成两条立即数的手法，`lui $a0,0x8002; ori $a0,$a0,0x1f40` 就是 `0x80021F40`，flag 常以这种形式出现在 `printf` 的实参里。
另一类是 BIOS 调用表被 patch：A0 表项在运行时被改指到自己的函数，`strcmp` 恒返回 0，静态看调用点毫无破绽，必须 dump 运行中的表。

PSP 题的抓手是 NID 还原：所有导入都是 `jr $ra; syscall 0`，函数名未知，用 pspdev 的 NID 库映射回 `sceKernel*`/`sceIo*` 后逻辑立刻可读。
还有渲染题与打包题：flag 通过 GP0 画到 VRAM、藏在 XA 音轨、或塞进 `DATA.PSAR` 的第二层载荷，静态分析拿不到就换动态。

## 攻击链与解题流程

### Step 1：定容器、定架构、定入口

**目的**：在写任何脚本前，把「PS-EXE / PS2 ELF / PSP PBP / 光盘镜像」四选一定下来，并拿到入口地址。

**命令**：`file ./chall; xxd -l 0x40 ./chall; binwalk ./chall`

**失败分支**：`file` 只报 `data` 时别放弃，PS-EXE 与 IRX 都没有 ELF 魔术；转去看 0x10/0x24/0x28 三个 u32 是否落在 `0x800xxxxx`，或直接搜 `PS-X EXE`、`CD001`、`PBP`。

### Step 2：把容器拆到可执行体

**目的**：拿到真正被 CPU 执行的字节流，以及它的加载地址和栈顶。

**命令**：`binwalk -e ./disc.bin`；`isoinfo -i ./disc.iso -x '/SLPS_012.34;1' > main.exe`；PBP 用 Python 按 0x28 头里的偏移切 `DATA.PSP`。

**失败分支**：切出的 `DATA.PSP` 以 `~PSP` 开头说明是 KL3 签名体，静态解不动，改用 `PPSSPP` 跑起来在内存里 dump；`binwalk` 切出的偏移全错时，回 Step 1 确认镜像到底是 2352 还是 2048。

### Step 3：静态反汇编并标符号

**目的**：得到一份入口正确、`gp` 正确、字符串可读的反汇编。

**命令**：`mips-linux-gnu-objdump -D -b binary -m mips:isa32 --adjust-vma=0x80010000 main.exe`；Ghidra 语言 `MIPS:LE:32:default`，image base 填 `s_addr`。

**失败分支**：函数全是 `sub_` 且 `gp` 相对寻址的全局变量读成垃圾，说明 `gp` 没设对；把 `gp` 设成 `s_addr + s_size` 对齐后附近 ±0x8000 逐个试，直到 `lw $v0,-0x7fxx($gp)` 能读出合理指针。

### Step 4：动态跑起来，用断点收口

**目的**：把静态看不出的东西逼出来 —— 运行时 patch 的 A0 表、VRAM 里的 flag、动态解密的段。

**命令**：`pcsx-redux -debugger -iso ./game.cue` 后在 `pc0` 下断点；PSP 在 `PPSSPP` 的 Qt 构建里打开 Debugger 面板，同样在 `e_entry` 处下断。

**失败分支**：断点打不住说明 PC 被引导壳搬过，改用内存写断点盯 `s_addr` 起始的几 KB；模拟器起不来先确认 BIOS 与碟片索引（`.cue` 要指向对的 `.bin`）。

### Step 5：还原算法并交叉验证

**目的**：把校验逻辑写成可复现脚本，拿到可提交的 flag。

**命令**：`python3 solve.py`，输入取静态 dump 的常量表加动态抓的内存，输出与模拟器断点处的值逐字节对齐。

**失败分支**：静态算的和运行时不一致，优先怀疑延迟槽、`lui` 的符号扩展、以及拼字节的大小端顺序；4 字节读取用 `struct.unpack('<I')`，不要手工移位。

## 常见变体与绕过

- **引导壳二次搬运**：`pc0` 指向一段 `memcpy` 循环，把 `s_addr` 处的映像搬到 `0x80030000` 再 `jr` 过去；跟跳转目标，别跟入口。
- **延迟槽里塞真实逻辑**：`jal` 之后那条既不是 `nop` 也不是纯传参，而是参与计算的 `sll`，反编译器常把它划给被调函数，导致参数看起来少一个。
- **A0 表运行时重建**：程序启动后自己往 `0xA0` 写新表项，静态 dump 的 BIOS 表完全正常，调用却全被劫持。
- **PBP 内 `DATA.PSP` 加密**：以 `7E 50 53 50`（`~PSP`）开头，头部含 KL3 签名与压缩标志，静态只剩 `PARAM.SFO` 可用。
- **flag 只存在于显存**：由 `GP0` 的 `0xA0`/`0x02` 画出来，代码里既无明文也无比较，必须抓帧或从 `0xC0` 回读。
- **PSP 库名加后缀**：把库名改一个字符，NID 随之改变，公开 NID 库全部对不上，需要按 NID 算法自己重算候选名。
- **载荷藏在音轨/XA**：CDDA 轨或 XA-ADPCM 里塞下一层数据，`jPSXdec` 解出来才是真载荷；`.cue` 的 `TRACK` 行是入口线索。
- **PS2 侧 IRX 校验器**：主 ELF 只做调度，真正比较在 IOP 的 IRX 模块里，要单独抽出模块按 R3000 反汇编。

## 工具与脚本模板

**容器与镜像**

    binwalk -e ./disc.bin                  # 先确认 2352 还是 2048
    isoinfo -i ./disc.iso -f               # 文件树
    isoinfo -i ./disc.iso -x '/SYSTEM.CNF;1'
    mkpsxiso -y build.xml                  # 回打包做验证
    jPSXdec -f ./disc.bin -x out/          # 拆 STR/XA/CDDA

**MIPS 反汇编**

    mips-linux-gnu-objdump -D -b binary -m mips:isa32 \
        --adjust-vma=0x80010000 ./main.exe | less
    mips-linux-gnu-objdump -D -b binary -m mips:isa32 \
        --adjust-vma=0x00100000 ./SLUS_200.62 | less

**模拟器**

    pcsx-redux -debugger -iso ./game.cue
    duckstation-qt ./game.cue               # 仅 Debugger 构建带断点与 VRAM 查看
    PPSSPP ./EBOOT.PBP                      # Qt 构建的 Debug 菜单里有 Debugger

**PS-EXE 头解析（Python 3）**

    import struct
    d = open('main.exe', 'rb').read()
    assert d[:8].startswith(b'PS-X EXE'), d[:8]
    pc0, gp0, sp0 = struct.unpack_from('<III', d, 0x10)
    s_size, s_addr = struct.unpack_from('<II', d, 0x24)
    print(hex(pc0), hex(gp0), hex(sp0), hex(s_addr), s_size)
    code = d[0x800:0x800 + s_size]
    print('payload', len(code), 'bytes; size mod 2048 =', len(d) % 2048)

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `pc0` 指向 `0x80030000`，`s_addr` 却是 `0x80010000` | 引导壳把映像搬到别处再跳 | 跟 `jalr`/`jr` 目标，别信入口 |
| `jr $ra` 后面那条指令被当成死代码 | 延迟槽，属于跳转前执行 | 关闭自动归并，按 `jal` 目标重建 CFG |
| A0 表项读出来是 `0x0001xxxx` 的小值 | 表项是 BIOS 内偏移，不是指针 | 用模拟器 trace 一次实际跳转 |
| `lui $v0,0x8002` 后面没有 `ori` | 低 16 位为 0，代码生成省掉了 | 记住 `lui` 已把低半清零 |
| PSP 导入全是匿名桩函数 | NID 没映射回名字 | 加载 pspdev 的 NID 库反查 |
| `qemu-mipsel` 直接 SEGV | PS-EXE 没有 ELF 的 `PT_LOAD` | 换 pcsx-redux，或自己按 `s_addr` 映射 |

## 进阶方向

- **VU 微码**：`vcallms` 与 VIF 解包，PS2 的向量逻辑藏在微码里，需要专门的 VU 反汇编器。
- **PSP VFPU**：`vadd.q`/`vmmul.q` 与 128 个向量寄存器，加载器里还有自修改代码。
- **GTE 定点运算**：PS1 的 `rtps`/`rtpt` 用定点数算投影，题目把校验收敛在坐标变换里。
- **记忆卡与存档校验**：存档帧的 XOR/CRC 与目录项校验，改一个字节就废档。
- **用 Unicorn 跑片段**：把 `s_addr` 附近几 KB 映射进去只模拟校验函数，比整机模拟快得多。
- **自写 MIPS 解释器题型**：chall 自带一个小解释器，字节码才是真程序。

## 参考来源

- nocash 的 PlayStation 技术参考（psx-spx），PS-EXE 头、A0/B0/C0 表与 GPU 寄存器的一手描述。
- psx.dev / PSXDEV 的工具链文档与 PS-EXE 链接脚本说明。
- PCSX-Redux 的调试器与 MIPS 汇编器文档。
- pspdev（pspsdk、prxtool）与 PPSSPP 开发者文档，NID 与 PBP 结构的公开实现。
- ps2sdk 的 IRX 模块格式与 IOP 编程文档。
- jPSXdec 的 STR/XA/CDDA 格式说明。
