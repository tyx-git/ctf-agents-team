---
title: "CTF Reverse - 设备树 DTB：结构块、strings 与固件里的硬件描述"
categories: ["reverse"]
topics:
  - "FDT 头（magic 0xD00DFEED）与三个块的布局"
  - "structure block 的 token 编码（BEGIN_NODE/PROP/END）"
  - "strings block 与属性名复用"
  - "/chosen、/memory 与 bootargs 的注入面"
  - "DTB overlay（.dtbo）与 U-Boot 的 fdt 命令"
signals:
  - "文件以 D0 0D FE ED 大端魔数开头"
  - "固件里出现 /soc/ 或 compatible = 字符串"
  - "题目要求从硬件描述里取出地址或中断号"
  - "结构块首 4 字节为 00 00 00 01，头偏移 0x14 处 version 为 17"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 设备树 DTB：结构块、strings 与固件里的硬件描述

> **适用版本**：dtc 与 libfdt 1.6+（version 17 的 40 字节头）、Linux 5.10–6.x 生成的 DTB、U-Boot 2020.01 之后的 `fdt` 子命令；老镜像可能是 version 16 的 36 字节头，解析前必须先读 version
> **最后更新**：2026-12-10
> **覆盖**：FDT 头字段、mem_rsvmap/structure/strings 三块布局、token 流逐字节解析、/chosen 与 /memory、overlay 语义、从 reg 与 interrupts 还原地址与中断号
> **参考**：Devicetree Specification、dtc 与 libfdt 项目、Linux 内核 devicetree 绑定文档、U-Boot 的 fdt 命令章节

**分工说明**：本文只讲 DTB 本体，即字节布局、token 语义、属性名寻址、overlay 合并与取数规则。镜像容器切分、启动脚本、环境变量以及裸机镜像的反汇编不在本文展开，遇到这类附件先解决"切出 DTB"再回来。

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

**信号一：偏移 0 处的四个字节**
`D0 0D FE ED` 是大端魔数，只证明"这里有一棵 DTB"，不证明从文件 0 开始就有意义。固件里常同时存在多份：U-Boot 自带一份、内核随镜像带一份、板级参数又一份，必须按各自的 `totalsize` 判断哪份完整。

**信号二：头里的 totalsize 与文件长度对不上**
头 `0x04` 处的 `totalsize` 大于剩余字节，说明被截断或仍在压缩容器里；小于文件长度，说明后面还粘着别的载荷。先按 `totalsize` 切出来再解析，不要直接把整个固件喂给 `dtc`。

**信号三：strings 块的文本侧写**
`strings` 能看到 `compatible`、`#address-cells`、`interrupt-parent`、`interrupts` 这类词，并且扎堆出现在某个偏移之后，说明这是正常的属性名池而不是二进制噪声，后面可以按属性名反查节点。

**信号四：题面问的是地址或中断号**
要求"内核把 flag 读到哪里""哪个中断触发第几个 handler"，答案基本落在 `/memory`、`/soc/*` 的 `reg`、`interrupts`、`ranges` 上，属于纯静态解码，不需要先反汇编任何代码。

**信号五：手里的只有一个 .dtbo**
魔数正常但根节点只有 `fragment@0` 与 `__overlay__`、没有 `/memory`，说明它是补丁树，必须叠加到某份 base DTB 才有语义，别单独对着它推理硬件。

**信号六：能解析但节点残缺**
`dtc` 顺利输出却只有根节点与 `/chosen`、没有 `/soc`，说明这是一棵被裁剪过的最小树（FIT 里的 fdt 常见这种形态）；真实外设地址得去固件里另找一份完整树。

Triage 决策（按序命中即停）：

1. `totalsize` 合法且能解析到 `FDT_END`（token 9）→ 直接 `dtc -I dtb -O dts`，先读 `/chosen` 与 `/memory`。
2. 命中多份 DTB → 逐个反编译，取节点最全的那份；U-Boot 自带的通常保留完整 `/soc` 与串口配置。
3. 只有 `.dtbo` → 先去附件/固件里找 base DTB，找不到就按 `target-path` 反推基树形状。
4. 解析在某个 token 处崩掉 → 回退到逐字节遍历，先确认头长（version）与块边界，再怀疑数据被改过。

## 核心知识点

### 1. 40 字节 FDT 头：先算出三个块的边界

头是定长大端结构：`0x00` magic、`0x04` totalsize、`0x08` off_dt_struct、`0x0C` off_dt_strings、`0x10` off_mem_rsvmap、`0x14` version、`0x18` last_comp_version、`0x1C` boot_cpuid_phys、`0x20` size_dt_strings、`0x24` size_dt_struct。

只有 version 17 才有完整的 40 字节；version 16 及更早是 36 字节（v2 为 32、v1 为 28），没有 `size_dt_struct` 这个字段。前五个字段的位置从 v1 起就没变过，所以按 `0x00–0x10` 切三个块永远安全，出问题的只会是对头长的假设。

三个块由头字段切分：`off_mem_rsvmap` 处是 `(u64 addr, u64 size)` 数组，全零项结束，每项 16 字节；`off_dt_struct` 起是 token 流，长度由 `size_dt_struct`（v17）或 `totalsize - off_dt_struct` 兜底；`off_dt_strings` 起是属性名池，长度 `size_dt_strings`。

```python
import struct
d = open("board.dtb", "rb").read()
magic, total, off_struct, off_str, off_rsv, ver, lastc, cpuid, sz_str = struct.unpack(">9I", d[:36])
print(hex(magic), total, hex(off_struct), hex(off_str), hex(off_rsv))
print("version", ver, "last_comp", lastc, "strings_len", sz_str)
if ver >= 17:
    print("struct_len", struct.unpack(">I", d[36:40])[0])
```

失败分支：把 40 字节头当固定长度硬读，遇到 v16 时 `0x24` 处读到的是保留内存表首项的地址低位（通常为 0），拿它当 `size_dt_struct` 会让遍历直接空转或越界。

### 2. structure block 的 token 语言

流里每个元素都以一个 u32 大端 token 开头：`1` 是 `FDT_BEGIN_NODE`、`2` 是 `FDT_END_NODE`、`3` 是 `FDT_PROP`、`4` 是 `FDT_NOP`、`9` 是 `FDT_END`，字节序永远是 big-endian，与目标 CPU 无关，ARM 小端板子上也一样。

`BEGIN_NODE` 后面跟 NUL 结尾的节点名，根节点名是空串（只剩一个 `\0`），整段补齐到 4 字节；`PROP` 后面先跟 `u32 len` 与 `u32 nameoff`，再是 len 字节的值，同样补齐到 4 字节；`FDT_END` 之后不应再有内容。`FDT_NOP` 可任意插入，解析器必须原样跳过，它也是"就地腾位置或抹掉属性"的常用手段。

```python
import struct
d = open("board.dtb", "rb").read()
o, off_str = struct.unpack(">2I", d[8:16])
t = 0
while t != 9:
    t = struct.unpack(">I", d[o:o+4])[0]; o += 4
    if t == 1:
        z = d.index(b"\0", o); print("NODE", d[o:z].decode()); o = (z + 4) & ~3
    elif t == 3:
        ln, no = struct.unpack(">II", d[o:o+8]); o += 8
        print(" PROP", d[off_str+no:].split(b"\0")[0].decode(), d[o:o+ln].hex()); o = (o + ln + 3) & ~3
```

失败分支：读 `PROP` 的值时忘了补到 4 字节就继续走，后面所有 token 全部错位；`reg` 这类长度 8/16 的属性恰好对齐，一旦遇到 `compatible` 这类长度不是 4 倍数的字符串值就开始踩坑。

### 3. strings block 与属性名复用

属性名不放在 structure block 里，`nameoff` 是从 `off_dt_strings` 起算的偏移，不是文件绝对偏移。同一棵树里 `compatible`、`reg`、`status`、`phandle` 会被上百个节点共用，所以 strings 块通常只有几 KB，而 structure block 可以是它的几十倍。

反过来说，改值比改结构便宜，前提是长度不变：把 `status` 的值从 `okay` 换成 `fail` 只覆盖 4 个字节，`len`、补齐与 `totalsize` 都不用动，设备立刻失效；换成更长的 `disabled` 就要连带改 `len` 与其后的所有偏移。另一处容易误判：属性名在 strings 块里是共享的，动名字会同时影响所有引用同一 `nameoff` 的节点。

```bash
off=$((0x$(xxd -s 0x0c -l 4 -p board.dtb)))   # off_dt_strings
len=$((0x$(xxd -s 0x20 -l 4 -p board.dtb)))   # size_dt_strings
dd if=board.dtb bs=1 skip=$off count=$len 2>/dev/null | tr '\0' '\n' | nl
```

节点名与属性名的存放位置不同：节点名内联在 structure block 里，属性名才走 strings 块。所以在 `strings` 输出里搜到 `serial` 时它可能是节点名的一段，也可能是属性名，只能靠位置区分：落在 `[off_dt_strings, off_dt_strings + size_dt_strings)` 区间内的才算属性名。

失败分支：直接在文件里 `grep -aob compatible` 拿到一个偏移，看着"能用"，但只要树被别的工具重打包、strings 块被重排，这个偏移立刻失效；脚本里必须走 `off_dt_strings + nameoff` 两步。

### 4. /chosen、/memory 与 bootargs 的注入面

`/chosen` 是引导期一次性参数的约定节点，常见属性有 `bootargs`（内核命令行）、`stdout-path`（控制台设备）、`linux,initrd-start` 与 `linux,initrd-end`（物理地址，宽度随 `#address-cells`）。`/memory` 用 `device_type = "memory"` 加 `reg = <base size>` 描述可用 RAM。

`reg` 的拆分完全由父节点的 `#address-cells` 与 `#size-cells` 决定：arm32 常见 1/1，arm64 常见 2/2，也就是 `reg = <0x0 0x80000000 0x0 0x8000000>` 表示从 0x80000000 起 128 MiB。段数等于 `len / ((ac + sz) * 4)`，除不尽就说明 cell 数猜错了。

命令行的拼接顺序是"内核内置 CONFIG_CMDLINE → bootloader 传入 → /chosen/bootargs"，越靠后越能覆盖同名参数，`root=`、`console=`、`earlycon=` 都是常见覆盖点。U-Boot 侧对应 `fdt chosen` 与 `fdt set /chosen bootargs ...`，题目要求改变根文件系统或让内核去某个地址取数据时，改这里往往一步到位。

```bash
dtc -I dtb -O dts -o board.dts board.dtb
fdtget -t s board.dtb /chosen bootargs
fdtget -t x board.dtb /memory reg
fdtget -l board.dtb /            # 列根节点下真实节点名，确认 @ 地址后缀
```

`/aliases` 把 `serial0`、`mmc0` 这类短名映射到真实节点路径，`/chosen/stdout-path` 就是用别名写的（形如 `serial0:115200n8`）；题目给的串口参数最终落在哪个 UART，顺着 `/aliases` 与 `stdout-path` 两处交叉确认最快。

失败分支：`/memory` 的真实节点名带单元地址（如 `/memory@80000000`），直接查 `/memory` 会返回 `FDT_ERR_NOTFOUND`（错误码 1）；名字里的地址必须与 `reg` 的 base 一致才对得上。

### 5. DTB overlay（.dtbo）

overlay 是补丁树：根下若干 `fragment@N`，每个 fragment 用 `target = <&label>`（编译期 phandle）或 `target-path = "/soc/i2c@..."` 指定落点，`__overlay__` 子节点里才是真正要合并的属性与子节点。

编译时加 `dtc -@` 会在 base 里生成 `__symbols__`（label 到路径的映射），overlay 里的 `__fixups__` 记录"哪些位置的 phandle 需要按 label 重定位"。应用时 libfdt 先查 `__symbols__` 再回填 phandle，查不到就返回 `FDT_ERR_BADPHANDLE`（错误码 6）。

U-Boot 侧的操作序列是 `fdt addr ${fdt_addr_r}` 选基树、`fdt resize` 扩出空间、`fdt apply ${overlay_addr}` 合并，之后 `bootm` 才会用上新树。overlay 的典型用途是把 `reg` 改小、把 `status` 从 `disabled` 改成 `okay`、把中断号挪到另一个控制器。

合并语义是"按路径覆盖"：`__overlay__` 里的同名属性替换 base 的值，同名子节点递归合并，新节点直接挂上。`fragment@N` 的编号只是约定，真正决定结果的是节点在树里的先后顺序，同一属性被改两次时后应用的赢，所以看到冲突要先排顺序。

`target` 与 `target-path` 二选一：前者写 phandle（由 `&label` 在编译期展开），后者写绝对路径；同一 fragment 里两个都写属于非法结构，`dtc` 回编时会直接报错。

失败分支：只有 `.dtbo` 而没有 base 时，`target = <0x1e>` 里的 phandle 无法解释，`dtc` 只会把它当普通整数打印出来；此时只能靠 `target-path` 或题面给的基树去对齐，不要试图从数字反推节点。

### 6. 从硬件描述取地址与中断号

`reg` 解出的是总线地址，不一定是物理地址：子节点的地址要经父节点的 `ranges` 翻译，`ranges` 是一组"子地址、父地址、长度"三元组，每段的 cell 数分别由子节点的 `#address-cells`、父节点的 `#address-cells` 与子节点的 `#size-cells` 决定；`ranges` 缺失或为空表示父子 1:1 透传。跨两级总线时要把每一层的 `ranges` 依次套上去。

中断的编码取决于 `interrupt-parent` 指向的控制器。ARM GIC v2/v3 的 `#interrupt-cells = <3>`，三个 cell 是"类型（0 = SPI，1 = PPI）、SPI 编号、触发方式（4 = level high）"，而 GIC 的 INTID 等于 32 加 SPI 编号，所以 `interrupts = <0 33 4>` 对应 INTID 65。

RISC-V PLIC 的 `#interrupt-cells` 常见 1 或 2，旧绑定 `riscv,plic0` 只写中断源号，`sifive,plic-1.0.0` 是"源号 + 优先级"两项，例如 `interrupts = <10 1>`；PLIC 里源号本身就是 1–1023 的 ID，不需要再加 32。

```python
import struct
ac, sz, reg = 2, 2, b"\x00\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00"
v = struct.unpack(">%dI" % (len(reg) // 4), reg)
for i in range(0, len(v), ac + sz):
    a = s = 0
    for x in v[i:i+ac]: a = (a << 32) | x
    for x in v[i+ac:i+ac+sz]: s = (s << 32) | x
    print(hex(a), hex(s))
```

失败分支：把 `interrupts` 的第二个 cell 直接当 Linux 的 IRQ 号交卷，GIC 上要比 INTID 少 32、PLIC 上又恰好相等，语义混淆是这类题最常见的失分点。

## 攻击链与解题流程

顺序是"先证明它是完整 DTB，再读成人能看的形式，最后按 cell 规则把整数还原成地址与中断号"。多数题在前两步就出答案，剩下两步只用于自证。

每一步的产物都落盘并命名清楚：原始切片、反编译出的 dts、解码后的地址表各留一份，最后要改参数时才能原路回退，不至于把唯一一份固件写坏。

### Step 1：确认是 DTB 并按 totalsize 切出来

**目的**：从整块固件里精确切出一个可解析的 DTB，避免把前后粘着的其它载荷带进来导致解析失败。
**命令**：`grep -aob $'\xd0\x0d\xfe\xed' fw.bin` 列出所有候选偏移，读该处 `0x04` 的 `totalsize`，再用 python 按偏移加长度切片落盘。
**失败分支**：多处命中且 `totalsize` 都合法，说明固件里有多份树；逐个反编译，取能完整走到 `FDT_END` 且节点最全的那份，不要默认第一份就是目标。

### Step 2：反编译成 dts 并通读关键节点

**目的**：把 token 流还原成文本，先建立板级全貌：根节点 `model` 与 `compatible`、`/chosen` 的启动参数、`/memory` 的内存布局。
**命令**：`dtc -I dtb -O dts -o board.dts board.dtb`，随后 `grep -nE "model|compatible|bootargs|stdout-path|reg =" board.dts`。
**失败分支**：`dtc` 报 `incorrect magic number`（`fdtdump` 报 `Bad magic number`），多半是切分起点或长度错了；若固件来自 NAND，还要先去 OOB 与 ECC 交错再解析。

### Step 3：按 token 流复核可疑属性

**目的**：`dtc` 会规范化输出（重排、补 phandle、吞掉 NOP），需要逐字节确认原始值，尤其是长度异常或字符串被截断的属性。
**命令**：用遍历脚本打印每个 `PROP` 的 `name` 与 `value.hex()`，再与 dts 里的写法逐项比对。
**失败分支**：脚本在某处越界或死循环，先看是否漏了值为 4 的 `FDT_NOP`，以及 `PROP` 的值有没有补到 4 字节；两者都对，再怀疑块长度字段被改过。

### Step 4：把 reg 与 interrupts 解码成题目要的数值

**目的**：按父节点的 `#address-cells`/`#size-cells` 展开 `reg`，按 `ranges` 做总线翻译，按 `#interrupt-cells` 展开 `interrupts`，得到题目要的物理地址与 INTID。
**命令**：`fdtget -t x board.dtb /soc/serial@10000000 reg` 取原始 cell，再用解码脚本按父节点 cell 数切段并逐段打印。
**失败分支**：解出的地址是 0 或明显过大，通常是按 1 个 cell 拆了 64 位 `reg`；段数算出来是小数，说明 `#size-cells` 用错，先回父节点确认。

### Step 5：改 DTB 并回归验证

**目的**：在需要"换地址、换参数、让设备生效"时原地改值，同时保证改完的树仍能被 libfdt 正常解析。
**命令**：字符串用 `fdtput -t s board.dtb /chosen bootargs "console=ttyS0"`，整数用 `fdtput -t x`；空间不足时先用 libfdt 的 `fdt_open_into` 换到更大的缓冲再写。
**失败分支**：`fdtput` 返回 `FDT_ERR_NOSPACE`（错误码 3），说明原树没留扩容空间；直接截断字符串虽然能写进去，但会破坏后续属性的对齐，正确做法是整树重打包。

## 常见变体与绕过

- version 16 的 36 字节头（v1/v2 更短）：`dtc` 仍能读，自写解析器若按 40 字节取 `size_dt_struct` 会越界，先读 `0x14` 的 version 再决定头长。
- DTB 被封在容器里：FIT 的 `fdt@1` 节点可能是内联 `data`，也可能被 gzip/LZMA 二次压缩，按节点 `data` 长度切出后先解压再解析。
- 保留内存表非空：`off_mem_rsvmap` 里有有效项时，通常放的是 ATF、OP-TEE 或 ramoops 的保留区，flag 或密钥可能正躺在这些物理页里。
- 64 位地址被当 32 位：arm64 上 `#address-cells = <2>`，`reg = <0x0 0x80000000 0x0 0x8000000>` 里前两个 cell 合起来才是地址（高位在前），别把第二个当成长度。
- overlay 找不到 label：`target = <&foo>` 但 base 没有 `__symbols__`，改走 `target-path`，或用 `dtc -@` 重编 base 生成符号表。
- `interrupts-extended` 替代 `interrupts`：每一项是 `<phandle 中断 cell...>`，一个节点可以挂到多个控制器，必须按 phandle 找到目标控制器的 `#interrupt-cells` 再拆。
- `status = "disabled"` 的节点：只影响内核是否 probe，不影响静态分析取地址；题目问"为什么设备不工作"时先查这里。
- 厂商私有属性：`qcom,msm-id`、`rockchip,grf` 这类带前缀的属性不参与通用解析，但常常直接写着型号与寄存器基址，值得全量 dump 一遍。

## 工具与脚本模板

### 常用命令与脚本

    - dtc：`-I dtb -O dts` 反编译、`-I dts -O dtb` 回编、`-@` 生成 `__symbols__` 供 overlay 使用
    - fdtdump：不做规范化，直接按 token 打印整棵树，最适合确认属性的原始字节
    - fdtget：按路径读属性，`-t s` 字符串、`-t x` 十六进制、`-l` 列子节点、`-p` 列属性名
    - fdtput：按路径改属性，`-t s`/`-t x`；空间不足返回 `FDT_ERR_NOSPACE`，不会自动扩容
    - fdtgrep：按 compatible 或路径筛子树，用来只保留 `/soc` 或单独导出某块外设
    - xxd：`-s 0x0c -l 4 -p` 读 strings 偏移，`-s 0x20 -l 4 -p` 读 strings 长度
    - strings 加 tr：`tr '\0' '\n'` 把 strings 块拆成一行一个属性名，配合 `nl` 看序号
    - python struct：`>9I` 读 40 字节头，`>2I` 读 struct/strings 偏移，比任何 CLI 都快且精确到字节
    - grep -aob：把魔数当十六进制串批量定位固件里所有 DTB 起点，比逐个 `dd` 试偏移快得多
    - pylibfdt：官方绑定，用 `fdt_path_offset` 与 `fdt_getprop` 批量遍历，省掉手写 token 循环
    - U-Boot 运行时：`fdt addr`、`fdt print`、`fdt resize`、`fdt apply`、`fdt chosen`、`fdt set`
    - QEMU：`-M virt -dtb board.dtb` 验证改过的树还能被内核正常解析，最快的一次回归

清单里的命令按"先只读、后改写"排序：`fdtdump` 与 `fdtget` 不会动文件，`fdtput` 与 `dtc` 回编会重排整棵树，改写前先留一份原始副本。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `fdtget` 报 `FDT_ERR_NOTFOUND` | 节点名带单元地址（`memory@80000000`），少写 `@...` 就查不到 | 先 `fdtget -l <dtb> /` 列真实节点名，或直接查反编译出的 dts 路径 |
| `reg` 解出 0 或超过 4 GB | 按 1 个 cell 拆，实际父节点 `#address-cells = <2>` | 读父节点的 `#address-cells`/`#size-cells`，按 `(ac + sz) * 4` 切段 |
| 属性名读出来是乱码 | 把 `nameoff` 当成文件绝对偏移 | 加上头 `0x0C` 处的 `off_dt_strings` 再取，读到 `\0` 为止 |
| `dtc` 报 magic 不正确 | 切分起点错了，或 DTB 在 NAND 里带 OOB 交错 | 用魔数偏移加 `totalsize` 切；带 OOB 的先按页去交错 |
| INTID 与固件里的中断号差 32 | GIC 的第二个 cell 是 SPI 编号，INTID = 32 + SPIn | 报数前确认控制器类型：GIC 加 32，PLIC 直接用源号 |
| 改完的树内核不认 | 只改了值没更新 `totalsize`/`size_dt_struct`，或字符串长度变了 | 用 `fdtput` 让它维护头字段；需要扩容先 `fdt_open_into` |

验证要点：

- 用 `fdtdump` 与 `dtc` 双读同一棵树，属性值必须一致；不一致说明原始树含 `dtc` 规范化掉的内容（NOP、重复 phandle），以逐字节结果为准。
- 遍历时必须确认最后一个 token 是 `9`，且游标恰好等于 `off_dt_struct + size_dt_struct`，否则块长度字段有误。
- 对每个 `reg` 校验 `len / 4` 能被 `ac + sz` 整除，除不尽就说明 cell 数取错了，别急着报地址。
- 改写后的 DTB 至少再过一次 `dtc -I dtb -O dts` 与 `fdtget`，两者都通过再交付；只过其中一个容易漏掉尾部截断。
- 报中断号前把 `interrupt-parent` 沿父链一路继承到根，确认最终的控制器的确支持该 cell 数；节点自己不写 `interrupt-parent` 时全靠继承，漏掉就会拿错编码。

## 进阶方向

- 精读 libfdt 的 `fdt_open_into` 与 `fdt_pack`，理解为什么原地改属性容易越界：所有偏移都相对头字段，扩容后必须整树重打包。
- 对比 ACPI 与 DT 两条路径：arm64 服务器走 ACPI，没有 `/chosen` 时内核命令行来自 UEFI 的 load options，遇到 DSDT 要换思路。
- 研究 FIT 里 `fdt@1` 的签名节点，`/configurations` 决定哪份树被验签，绕过点常在 `required` 被置 0 或公钥节点可替换。
- 用 QEMU 的 virt 机器做对照实验：同一份 dts 在不同机器上中断号映射不同，可用来验证 GIC 与 PLIC 的 cell 语义。
- 拆解 overlay 的应用顺序：先查 `__symbols__`、再回填 phandle、最后合并节点，构造一个指向不存在 label 的补丁树观察报错。
- 把 DTB 当注入面：在 `bootargs` 里追加 `init=` 或替换 `console=`，在 QEMU 中实测命令行覆盖优先级与内核的参数解析顺序。
- 拿一份真实开发板的 dts 与它的二进制 DTB 对照，手工算出每个属性的 `nameoff` 与填充字节，让对齐规则从纸面变成可复现的数字。
- 研究 U-Boot 的 `fdtcontroladdr` 与它自带的那棵 control dtb：同一块板子上常同时存在两份树，把地址对上却算出错值，多半就是混淆了这两份。

## 参考来源

1. Devicetree Specification v0.4，第 3 章为 DTB 的扁平化格式与三个块的定义
2. dtc（device-tree-compiler）项目，含 `dtc`、`fdtdump`、`fdtget`、`fdtput`、`fdtgrep` 与 libfdt
3. Linux 内核 `Documentation/devicetree` 目录，覆盖 binding 约定与 overlay 机制
4. U-Boot 文档的 fdt 命令章节与 `CONFIG_OF_LIBFDT`、`CONFIG_OF_CONTROL` 说明
5. ePAPR 1.1 规范，DTB 格式的历史来源，version 与 reserved memory 语义最早在此定义
6. QEMU 文档中 `-dtb` 选项与 virt 机器的设备树说明
