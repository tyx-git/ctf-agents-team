---
title: "CTF Reverse - GDB stub 与远程调试协议：自研靶机与模拟器接入"
categories: ["reverse"]
topics:
  - "GDB Remote Serial Protocol 的包格式、校验与 ack"
  - "qXfer/memory map 与 target description 的协商"
  - "断点实现：Z0 软件断点与 Z1 硬件断点"
  - "在 QEMU/Unicorn/自研 VM 上实现 stub"
  - "多线程、寄存器组与 stop reply 语义"
signals:
  - "题目给了自定义 CPU 或模拟器，需要接 gdb"
  - "网络端口按 RSP 协议应答 '+' 与 $...#xx"
  - "需要单步/断点但没有现成调试器支持"
  - "抓包见 5 字节的 $g#67 或 $?#3f，校验和为载荷字节和的低 8 位"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - GDB stub 与远程调试协议：自研靶机与模拟器接入

> **适用版本**：GDB 9–16 的 remote 协议（RSP），对端可为 gdbserver、QEMU gdbstub、OpenOCD 或自研 stub
> **最后更新**：2026-12-10
> **覆盖**：包格式与 ack、qSupported 与 qXfer 协商、Z0/Z1 断点语义、QEMU/Unicorn/自研 VM 接入、多线程 stop reply
> **参考**：GDB 官方手册 Remote Protocol 附录、QEMU gdbstub 文档、OpenOCD 用户手册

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

**信号：题目给了一台「假机器」。**
附件只有一段字节数组解释器、一份没有栈帧的 VM 源码，或 `file` 无法识别、IDA 按 raw 打开，说明目标 CPU 不在任何真实架构里。
判据：入口点前几条指令是「取 opcode 数组 → 查表 → 跳转」的固定三层结构，而不是真实的 `push rbp`。

**判据：某个端口有规律的短应答。**
连上去没有 banner，随便发几个字节回来 `+` 或者 `$...#xx`，且 `#` 后两位随内容变化。
这基本就是 RSP，直接 `target remote` 接管即可，不必先把协议逆向完。

**判据：gdb 连上就报 `Remote connection closed` 或 `Truncated register`。**
前者说明 stub 把不认识的包当致命错误断开；后者说明 `g` 回复的长度与 target.xml 的寄存器总宽不符。
两种都说明「协议骨架在了，语义没对齐」，属于本文中段要解决的事。

**信号：题目要求单步或下断点，但没有任何现成调试器支持。**
这通常意味着自研 stub 是唯一路线；先确认模拟器是否已暴露「执行 N 条指令」的接口，有就几乎不用改内核。

**信号：换一个 CPU 型号题目就换一套寄存器名。**
`info registers` 里全是 `$1`、`$2`，反汇编窗口空白，说明缺少 target description。
补一份 target.xml 往往比写反汇编器便宜得多，也是判断「值不值得继续逆向」的分水岭。

**判据：内存读写必须按块而不是按字节。**
自研 VM 的 `m` 请求只能返回 4 字节对齐的数据、或只支持 0x1000 的整页，说明其内存模型与真实 MMU 不同。
这类差异会直接影响断点插入与单步，越早发现越好。

## 核心知识点

### 1. 包格式：`$payload#xx` 与 `+`/`-` 应答
RSP 的包以 `$` 开头、`#` 加两位十六进制校验和结尾，校验和是 payload 所有字节算术和的低 8 位，不含 `$` 与 `#`。
最短的两个包是 `$g#67` 与 `$?#3f`，都只有 5 字节；寄存器号同样按十六进制，`$p0#a0` 读 0 号寄存器，`$G#47` 写全部寄存器。

接收方每收到一个包回 `+` 表示校验通过、回 `-` 表示要重传；`QStartNoAckMode` 之后不再发 ack，但校验和仍要算。
payload 里出现 `$`、`#`、`}`、`*` 时必须转义：写 `}` 再写「原字节 XOR 0x20」，例如 `#` 变成 `}` 加 0x03。

连续重复字节用游程编码，`0*20` 表示 0x30 重复 0x20 次，`g` 包回复里的大量零就是这么省下来的。
单独的 0x03 字节是中断请求，不带 `$`，用来打断正在跑的 `c`。

```python
def pack(payload: bytes) -> bytes:
    return b"$" + payload + b"#%02x" % (sum(payload) & 0xFF)

def checksum_ok(buf: bytes) -> bool:
    return int(buf[-2:], 16) == sum(buf[1:-3]) & 0xFF
```

内存读写成 `$m400000,10`，地址与长度都不带 `0x`、回 16 字节十六进制；算出的校验和恒差一个常量，多半是把 `$` 或 `#` 也加进去了。
`+` 与 `-` 是裸字节、不带 `$`，解析时若把它们当成新包的开头，就会在第二包之后整体错位。

### 2. `qSupported` 协商与能力位
连上之后 gdb 发的第一个实质包是 `qSupported`，形如 `qSupported:multiprocess+;swbreak+;hwbreak+;vContSupported+`，真实串更长。
stub 的回复是一串 `名字=值;` 与 `名字+;`，冒号前的能力有的用 `=` 给值、有的用 `+` 表示支持，格式错 gdb 会静默忽略整条。

必须回的有 `PacketSize=<hex>`：决定一次 `m` 能读多少，缺省会退到一个很小的包长，设得小会让大内存 dump 变成成百上千次往返。
`qXfer:features:read+` 表示支持读 target description，缺了它 gdb 只能用内置架构表，自定义 ISA 一定错位。
`swbreak+`/`hwbreak+` 表示 stub 能正确报告断点命中来源；一旦声明，stop reply 里就必须带 `swbreak:;` 或 `hwbreak:;`。

`vContSupported+` 让 gdb 改用 `vCont;s` / `vCont;c:1;c:2`，多线程下这是唯一能表达「只让某个线程跑」的写法。
`multiprocess+` 决定线程号是否写成 `p<pid>.<tid>`，不写就永远只有单进程视图。
`QStartNoAckMode+` 只是「允许对方要求关 ack」，真关是 gdb 再发一个 `QStartNoAckMode` 并收到 `OK` 之后。

`qSupported` 里没列出的包 gdb 一律当作不支持并不再尝试，少写一项的代价是整条功能永久消失。
回错一项比不回更糟：声明了 `swbreak+` 却从不发 `swbreak:;`，gdb 会按「已回退 PC」处理，单步立刻错位。

`PacketSize` 不是越大越好：串口或自研传输层的丢包率随包长上升，一次重传的代价高于把请求拆成两包。
能力位区分大小写，`qXfer` 写成 `QXfer` 等价于没写，gdb 会当成不支持并静默降级。

判据：`set debug remote 1` 里看 gdb 是否发 `vCont`；若它坚持发 `c`/`s`，说明 `vContSupported+` 没被解析。
另一个判据是 `show remote` 里的 `swbreak`/`hwbreak` 状态，它直接反映协商结果。

### 3. `qXfer` 与 target.xml：让 gdb 认识自定义 CPU
XML 类查询统一走 `qXfer:<object>:read:<annex>:<offset>,<length>`，应答首字符 `m` 表示还有后续、`l` 表示最后一块；典型请求 `qXfer:features:read:target.xml:0,fff`，之后按 `0x1000` 递增偏移直到收到 `l`。

```xml
<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target version="1.0">
  <architecture>riscv:rv32</architecture>
  <feature name="org.gnu.gdb.riscv.core">
    <reg name="pc" bitsize="32" type="code_ptr" regnum="0"/>
    <reg name="x1" bitsize="32" type="data_ptr" regnum="1"/>
  </feature>
</target>
```

`<architecture>` 必须是 gdb 认识的名字（`i386`、`arm`、`aarch64`、`riscv:rv32`、`mips`），否则报 `Undefined architecture`；`<reg>` 的出现顺序就是 `g` 包的槽位顺序，`regnum` 可跳号，`bitsize` 决定槽宽。

`qXfer:memory-map:read::0,fff` 给 flash/ram 区间让 gdb 禁写 ROM，`qXfer:threads:read::0,fff` 给线程表；不给也能跑，写 ROM 时由 `M` 返回 `E01` 兜底。

判据：x86-64 的 `g` 只有 24 个 8 字节槽（192 字节、384 个十六进制字符），st/xmm 走 `p`；多回一个槽就是 `Remote 'g' packet reply is too long`。

### 4. 断点：`Z0` 软件断点与 `Z1` 硬件断点
`Z0,<addr>,<kind>` 的 `kind` 是**该处指令的字节数**而不是固定 1：x86 是 1，ARM 是 4、Thumb 是 2，RISC-V 是 4。
陷阱指令按架构换：x86 `int3`（0xCC）、ARM `BKPT`（0xE1200070）、Thumb `BKPT`（0xBE00）、AArch64 `BRK #0`（0xD4200000）、RISC-V `EBREAK`（0x00100073）。

命中后 PC 位置是唯一要点：声明了 `swbreak+` 就带 `swbreak:;` 且**不要**动 PC，没声明就必须自己把 PC 减回断点地址，两者只能选一个。
gdb 单步跨断点是它自己的活：先 `z0` 删掉、发 `s` 单步、再 `Z0` 插回，所以你的 `s` 必须真的只执行一条指令，否则会一次跳过整个循环。

```python
def insert_z0(self, addr, kind):
    orig = self.mem.read(addr, kind)      # 按 kind 取，不是固定 1 字节
    self.mem.write(addr, self.trap[kind])
    self.bps[addr] = orig
    return b"OK"

def on_trap(self):
    self.pc -= self.kind_at(self.pc)      # 未声明 swbreak+ 才需要回退
    return b"T05thread:1;"
```

`Z1` 不写内存，适合自修改代码与 ROM，真机只有 4 个（x86 的 DR0–DR3），模拟器里可退化成「每块结束比较 PC」；`z0`–`z4` 是删除，地址须与插入时逐字节一致，`Z2`–`Z4` 是 watchpoint，仅 `qSupported` 支持时 gdb 才试。

### 5. 在 QEMU/Unicorn/自研 VM 上实现 stub
先用现成的：`qemu-system-riscv32 -s -S -kernel fw.bin`，其中 `-s` 等价于 `-gdb tcp::1234`，`-S` 表示启动即冻结等人 attach。
QEMU 的 gdbstub 已实现 `qXfer`、`vCont`、多核线程（每个 CPU 一个 thread id）与 `qRcmd`，`qRcmd,73797374656d5f7265736574` 就是十六进制编码的 `system_reset`。

只有「自定义指令集」或「题目只给模拟器源码」时才需要自己写；骨架是 accept → 读包 → 分发 → 回包，两百行以内够用，先跑通 `g`/`m`/`c`/`s` 再补 `Z0`，最后补 `qXfer`。

```python
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 1234)); srv.listen(1)
conn, _ = srv.accept()
while True:
    pkt = recv_packet(conn)              # 处理 $ / # / } 转义与 ack
    if pkt is None: break
    conn.sendall(b"+")                   # 先 ack 再处理
    conn.sendall(pack(dispatch(pkt)))    # g / m / Z0 / vCont ...
```

Unicorn 没有内置 stub：单步用 `UC_HOOK_CODE` 或 `emu_start(addr, until, count=1)`，内存读写映射到 `mem_read`/`mem_write`，断点就是 hook 里比较 `address`；每条指令一次 Python 回调太慢，用 `count=N` 批量跑能把 10^6 条指令从分钟级压下来。
自研 VM 的 stub 要点是状态可快照：寄存器组、内存、PC 三者能在任意时刻一致地取出，`g`/`m` 才不会读到半更新状态。

### 6. 多线程、寄存器组与 stop reply 语义
线程枚举是 `qfThreadInfo` 回 `m1,2,3`，再发一次 `qsThreadInfo` 回 `l` 表示结束；线程 id 由 stub 定义，QEMU 直接用 CPU 序号。
`Hc<tid>` 指定「继续/单步用哪个线程」，`Hg<tid>` 指定「其他操作用哪个线程」，`Hc-1` 表示全部，这是 `vCont` 之前的旧写法。

`vCont;c`、`vCont;s:2`、`vCont;c:1;c:2` 是现代形态，一次包能表达每个线程各自的动作，多核同步调试靠它。
stop reply 只有两种：`S05` 与 `T05thread:1;swbreak:;`，`T` 形式是一串 `键:值;`，规范里每项都以 `;` 收尾。

常用键是 `thread:`、`core:`、`swbreak:`、`hwbreak:`、`watch:<addr>`、`rwatch:`、`awatch:`，多进程时 thread 写成 `p<pid>.<tid>`。
进程退出用 `W<status>`（两位十六进制）或 `X<signal>`，`k` 是杀进程、`D` 是 detach，`qAttached` 回 `1` 表示 attach 而非 remote launch。

`QNonStop:1` 之后每个 stop reply 都要带完整线程号，且 gdb 不再假设「停了就是全停」，断点日志会变成多线程交错输出。
寄存器组两套接口必须一致：`g`/`G` 是整组快照，`p<N>`/`P<N>=<hex>` 是单寄存器，索引都来自 target.xml 的 `regnum`。

`Hc` 切换线程会让 gdb 的寄存器缓存失效并重发 `g`，stub 必须保证两次 `g` 之间状态没被悄悄改过。
`QThreadEvents` 打开后，线程创建与退出要主动发 `T` 事件，否则 gdb 的线程表会与 target 长期不一致。
多核下 `c` 的语义是「全部继续」，只想跑一个核必须用 `vCont;c:<tid>`，这也是多核靶机最常见的「断点不生效」来源。
`k` 与 `D` 之后 stub 必须真的释放 target，否则 gdb 重连会拿到上一个会话的残留状态。

判据：`set $pc = 0x80000000` 之后 `x/i $pc` 不变，就是 `G`/`P` 把宽度算错了，通常少乘了 `bitsize/8` 常数。
另一个判据是 `info threads` 的线程数与 `qfThreadInfo` 不一致，说明 `l` 没补齐或事件没上报。

## 攻击链与解题流程

先把「对端是什么」钉死，再逐步加能力：每一步都以「gdb 能否稳定复现」为通过标准，任何一步不稳就退回上一步，不要带着错误语义继续叠功能。

### Step 1：确认对端是不是 RSP
**目的**：把「自定义二进制协议」与「标准 RSP」分开，决定是接 gdb 还是自己写客户端。
**命令**：`nc host 1234` 后手工发 `$g#67`，期望先回 `+` 再回一串十六进制；再发 `$?#3f`，期望 `+` 与 `S05`/`T05`。
**失败分支**：没有任何 `+` 就先用 `xxd` 看原始字节，确认有没有 `$`/`#`；只回 `+` 不回数据说明 `g` 未实现，改发 `qSupported` 探能力。

### Step 2：把 gdb 接上去，先只读不写
**目的**：拿到寄存器与内存视图，同时避免一上来就 `Z0` 把 stub 的代码段写坏。
**命令**：`gdb -q -ex "set architecture riscv:rv32" -ex "target remote host:1234"`，随后 `info registers`、`x/16i $pc`、`maintenance packet qSupported`。
**失败分支**：`Truncated register` 说明 `g` 比 target.xml 窄，用 `p0`、`p1` 逐个试出宽度；`Remote 'g' packet reply is too long` 则是多回了槽位。

### Step 3：补齐 target description
**目的**：让 gdb 认识寄存器名、宽度与架构，否则反汇编窗口空白、`info registers` 全是 `$1`。
**命令**：`maintenance packet qXfer:features:read:target.xml:0,fff` 手工取；本地有 XML 时用 `set tdesc filename cpu.xml`；全程 `set debug remote 1` 对照。
**失败分支**：`Undefined architecture` 说明 `<architecture>` 写了自造名字，必须借一个已注册值；`m`/`l` 分块接错会报 XML 解析错，检查偏移是否每轮加实际长度。

### Step 4：落断点并验证命中语义
**目的**：确认「命中后 PC 停在哪」，这是自研 stub 最常卡住的地方，比断点本身更容易错。
**命令**：`b *0x80000000` 后 `c`；也可 `maintenance packet Z0,80000000,4` 与 `z0,80000000,4` 直接验；命中后 `si` 看 PC 是否只前进一条指令。
**失败分支**：`si` 又停回同一条，说明没声明 `swbreak+` 却也没回退 PC（或反之退回两次），语义只能二选一；命中即报 `Cannot access memory` 说明断点写进了只读页，改 `Z1`。

### Step 5：扩到多线程与退出路径
**目的**：把「单核能跑」扩到多核，并让 `continue` 到结束能正常收到退出包，否则脚本永远挂住。
**命令**：`info threads`、`thread 2`、`set scheduler-locking on`；协议层用 `maintenance packet qfThreadInfo` 与 `maintenance packet vCont;s:2` 验。
**失败分支**：`info threads` 只有一个线程，查 `qfThreadInfo` 是否回了 `m1,2` 再 `l`；`continue` 后 gdb 不返回，是退出时没发 `W00`，先补退出路径再加 `timeout` 兜底。

## 常见变体与绕过

- **传输层不是 TCP**：串口、UDP、pty 都承载同一套 RSP，把 socket 换成对应设备即可 `target remote /dev/ttyUSB0`，不要重写协议。
- **对端声称支持 `vCont` 却处理不了多线程串**：症状是 `continue` 永久挂起，先从 `qSupported` 回复里删掉 `vContSupported+`，让 gdb 退回 `Hc` + `c` 的老路。
- **断点预算只有 4 个**：`hbreak` 会耗尽硬件槽，改用 `break`（即 `Z0`），或先 `set remote hardware-breakpoint-limit 4` 让 gdb 提前报错而不是静默失败。
- **自修改代码或 flash 上的断点被覆盖**：`Z0` 写入的陷阱会被后续写回抹掉，换 `Z1`，或在模拟器里用「每块结束比对 PC」实现不落字节的断点。
- **Thumb 与 ARM 混排**：地址最低位或 `$cpsr` 的 T 位决定指令宽度，`kind` 用错只会替换 2 字节并破坏相邻指令，断点前后各反汇编一次确认。
- **只回 `S05` 不回 `T05`**：gdb 拿不到线程号与断点类型，多线程下会停错线程、单步与断点分不清，至少补 `thread:` 与 `swbreak:`。
- **`m` 请求跨未映射页**：整包回 `E14` 会让 gdb 认为整段不可读，按页边界切分请求，坏页单独返回错误而不是整包失败。
- **对端前面还有一层握手或 TLS**：先起一个 `socat` 或自写 relay 把裸 RSP 暴露到本地端口，再 `target remote`，别在 gdb 里折腾。

## 工具与脚本模板

    - `nc`：手工发 `$g#67`、`$?#3f`，确认对端是否按 RSP 应答，比任何脚本都快
    - `gdb -ex "target remote host:port"`：接入任意符合 RSP 的端点，没有符号表也能读寄存器
    - `set debug remote 1`：把每个收发包原样打印，是判断「谁理解错了」的唯一可靠手段
    - `maintenance packet <pkt>`：绕过 gdb 命令层直接发裸包，用于验证 `Z0`、`qXfer`、`vCont` 的确切字节
    - `set tdesc filename cpu.xml`：绕过 `qXfer` 直接加载寄存器描述，用来区分「XML 错」还是「传输错」
    - `set architecture riscv:rv32`：接裸 stub 时没有 ELF 可读，架构必须手动指定
    - `x/16i $pc` 与 `x/32gx $sp`：确认代码段映射与栈布局，避免把数据当指令
    - `set pagination off` + `set confirm off`：批处理必备，否则 `quit` 会停在确认提示上
    - `timeout 30 gdb -batch ...`：stub 卡死时能自动收尸，CI 里尤其重要
    - `tcpdump -i lo -X port 1234`：抓原始字节流，转义与游程编码只有在这一层才看得见
    - `socat TCP-LISTEN:1235,reuseaddr,fork TCP:target:1234`：透传一层，顺手记录完整会话
    - `xxd -g1`：看对端到底吐了哪些字节，十六进制与 ASCII 并排，比 `od` 直观

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 连上后立刻 `Remote connection closed` | 未知包被当成致命错误，stub 直接断连 | 对不认识的包回空 payload（`$#00`）或 `E01`，不要关连接 |
| `Truncated register 25` | `g` 回复的字节数少于 target.xml 声明的总宽 | 用 `sum(bitsize)//8` 核对，x86-64 是 192 字节、384 个 hex |
| 断点命中后 `si` 又停在同一条 | 未声明 `swbreak+` 却没回退 PC，或声明了又回退 | 二选一：带 `swbreak:;` 且不动 PC；否则 PC 减去 `kind` |
| `continue` 之后 gdb 永不返回 | 进程退出路径没发 `W00`/`X00`，gdb 在等 stop reply | 在 exit 处补发退出包，并用 `timeout` 包住批处理 |
| `info threads` 只有一个线程 | `qfThreadInfo` 只回了单线程，或没回 `l` 结束 | 先 `m1,2` 再 `l`，并确认 `qSupported` 回了 `multiprocess+` |
| `m` 读内存回 `E14` 但地址可读 | 长度按十进制解析，或请求跨了未映射页 | 全程按十六进制解析，跨页请求按页拆开逐段读 |

**验证要点**

- 先用 `nc` 或 20 行 Python 把 `$g#67`、`$?#3f` 跑通，再上 gdb，否则分不清是协议错还是 gdb 配置错。
- 打开 `set debug remote 1`，把 gdb 发出的包与 stub 日志逐行对齐，差的往往就是一个 `;` 或一个大小写。
- 断点用「命中 → `si` → 再 `c`」三步验证，PC 每次只前进一条指令才算语义正确。
- 多线程场景先只验证 `vCont;s:1` 单线程形式，再扩成多线程串，避免一次引入两个变量。
- 最终答案必须在脱开 gdb 的条件下重跑一遍，防止把调试器改写内存的副作用当成解法。

## 进阶方向

- 实现 `vFile:` 系列，让 target 通过 RSP 读宿主文件，模拟器就能直接加载题目附件而不用重打包。
- 用 `qRcmd` 暴露自定义 monitor 命令（快照、内存差异、opcode 统计），把 stub 变成题目自带的取证工具。
- 把 stub 与确定性重放结合：记录输入与所有中断点，支持「反向单步」而不用整段重跑。
- 只实现 `qXfer:features:read` 与 `g`/`m`/`Z0`/`c`/`s` 五个包，就能覆盖九成 CTF 场景，其余包按需再补。
- 对没有 MMU 的裸机 target，用 `qXfer:memory-map:read` 明确标 ROM，能省掉大量 `M` 失败的排查。
- 把断点命中日志与指令轨迹导出成 JSON，交给上层脚本做覆盖率与路径约束分析。
- 用 `qCRC` 或 `qSearch:memory` 做内存比对，替代把整段 dump 回宿主再 `cmp` 的低效路径。
- 在 stub 里内置「指令计数上限」，单步失控时能自动中断并回一个可读的错误包，而不是把靶机跑死。

## 参考来源

- GDB 官方手册：Remote Protocol 附录，包格式、`qSupported`、`Z`/`z`、stop reply 的规范定义
- GDB 源码中的 remote 与 gdbserver 两个目录，是各包实际行为的最终判据
- QEMU 文档：GDB usage 与 gdbstub，含多核 thread id 与 `qRcmd` 的具体约定
- LLDB 的 GDBRemoteCommunication 实现，可作为第二份独立的 RSP 服务端参考
- OpenOCD 用户手册：GDB 与 target 之间的 RSP 层及 `monitor` 命令映射
- Unicorn Engine 官方文档：`UC_HOOK_CODE` 与 `emu_start` 的 count 参数，用于自建单步循环
