---
title: "CTF Reverse - VxWorks 固件与符号恢复"
categories: ["reverse"]
topics:
  - "VxWorks 镜像格式、加载地址与压缩封装"
  - "符号表结构还原与函数命名"
  - "任务、消息队列与 WIND 内核对象"
  - "WDB 调试代理与 target shell"
  - "MIPS/PowerPC 代码特征与函数识别"
  - "binwalk 提取与 Ghidra/QEMU 分析链"
signals:
  - "镜像中出现 VxWorks5.5.1、VxWorks 6.9、VxWorks7 等版本串"
  - "出现 Copyright 1984-20xx Wind River Systems 或 WIND version"
  - "字符串含 wdbSock、wdbTask、WDB、target agent 等调试代理名"
  - "出现 tExcTask、tLogTask、tNetTask、tShell、tRtp 等 t 前缀任务名"
  - "存在 '-> ' shell 提示符与 '0x' 十六进制帮助串"
  - "符号名成对出现且带下划线前缀，名字表与值表在镜像尾部相邻"
  - "启动参数串形如 ata=0,0(0,0)host: 或 boot device : ..."
  - "代码段为 MIPS/PPC 大端，熵分布不均，尾部有 CRC 或填充"
load_when: "拿到路由/IoT/工控固件，发现 VxWorks 版本串或 WDB 调试代理痕迹，需要恢复符号表并定位校验逻辑时加载本文"
---

# CTF Reverse - VxWorks 固件与符号恢复

> **适用版本**：VxWorks 5.4/5.5（含 5.5.1）、6.x（6.6–6.9）、7.x；MIPS 24Kc/34K、PowerPC 405/440、ARM 目标；镜像含 gzip/LZMA 压缩与 romfs 变体
> **最后更新**：2026-12-13
> **覆盖**：镜像与加载地址、符号表二次解引用、任务与内核对象、WDB 代理、处理器差异、提取与验证
> **参考**：Wind River 官方文档、binwalk、Ghidra、radare2、QEMU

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

- 看到字符串 `VxWorks5.5.1`、`VxWorks 6.9`、`VxWorks7` → 直接锁定系统与代际，5.x 与 6.x 的镜像布局、符号表格式、任务 API 差异明显，选错版本会全盘错位。
- 看到 `Copyright 1984-20xx Wind River Systems` 或 `WIND version` → VxWorks 特征确认，且版本串附近通常就是 `sysModel()`/`sysBspRev()` 等 BSP 信息函数。
- 看到 `wdbSock`、`wdbTask`、`WDB`、`target agent` → 该镜像带 WDB 调试代理，说明设备可能在 UDP 上开放调试通道，这是动态分析的最佳入口。
- 看到 `tExcTask`、`tLogTask`、`tNetTask`、`tShell`、`tRtp` → 这些是 VxWorks 固定系统任务，字符串表里出现即意味着内核已把任务名编进镜像，可据此定位 `taskSpawn` 调用点。
- 看到 `-> ` 提示符与 `help`/`i`/`lkup` 等 shell 命令串 → 带 target shell，`lkup` 能查符号，说明符号表大概率还在镜像里。
- 看到镜像尾部有成对出现的 4 字节指针数组，其中一半指向 NUL 结尾的 ASCII 名 → 是 VxWorks 符号表，按「名字指针 + 值指针」的成对结构切，别当普通字符串表。
- 看到启动参数 `ata=0,0(0,0)host:`、`boot device`、`unit number` → 是 bootline，位于镜像固定偏移（常与 `BOOT_LINE_ADRS` 相关），可反推 BSP 与加载地址。
- 看到代码段首指令是 `addiu sp, sp, -0x??` → MIPS o32 ABI 的大端代码；若是 `stwu r1, -0x??(r1)` 则是 PowerPC，两者反汇编器不能混用。
- 看到镜像熵在 0x6–0x8 之间且 binwalk 报 gzip/LZMA → 是自解压压缩镜像，必须先解压再找向量表（VxWorks 大多无传统向量表，入口由 bootrom 跳转）。
- 看到厂商自定义头（magic + 长度 + CRC）包住 VxWorks 镜像 → 需要先剥离头部，头部长度常写成大端 32 位。
- 看到启动串里有 `boot device` 与一串十六进制地址 → 是 bootline 被打印，`BOOT_LINE_ADRS` 附近的字符串可反推加载地址、网络配置与 BSP 型号。
- 看到 `sysModel`、`sysBspRev`、`sysProcNumGet` 等符号名 → 是 BSP 信息函数，返回值常被拼进版本横幅，也是定位 `usrRoot` 的锚点。
- 看到 `intConnect`、`intLock`、`excVecBase` 相关字符串 → 中断框架在位，中断处理函数要从 `intConnect` 的调用点反查，而不是扫全镜像。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 裸 vxWorks 镜像 | 有版本串、无文件系统 magic | 直接按 load address 映射，找 `_start`/`sysInit` |
| 压缩镜像 | binwalk 报 gzip/LZMA | 先解压，再对解压结果重新 triage |
| 带符号表 | 尾部有指针对数组 | 写脚本 carve 符号，Ghidra 导入重命名 |
| 符号被剥离 | 尾部无指针对但代码完整 | 靠字符串 xref + 编译器特征识别函数 |
| 带 romfs | 出现 `romfs` 或目录名串 | 先解 romfs 拿配置与网页资源 |
| 带 WDB | `wdbSock`/`wdbTask` 存在 | 尝试网络侧调试端口，或静态分析代理协议 |

补测清单（按序，命中即停）：`strings -n 5` 找版本串；`binwalk` 看压缩与嵌套；`xxd -l 64` 看是否有厂商头；对 4 种常见基址各做一次「指针自洽性」测试；最后才决定是否手工 carve 符号表。

## 核心知识点

### 镜像格式与加载地址

- VxWorks 可执行镜像（`vxWorks`）是扁平二进制，没有 ELF 头；入口由 bootrom 的 `sysInit`/`usrInit` 决定，加载地址写死在 BSP 的 `romInit.s` 与链接脚本中。
- 常见加载地址：MIPS 路由器多在 `0x80000000`/`0x80100000`，PowerPC 在 `0x00000000` 或 `0x00010000`，ARM 在 `0x8000`/`0x80000000`，具体以镜像内绝对地址引用的自洽性判断。
- bootrom 镜像（`bootrom.bin`）与 `vxWorks` 镜像常被拼在一起：前者负责初始化与下载，后者从 `0x??` 开始，二者的版本串可能不同。
- 压缩镜像是自解压格式（`vxWorks.st` 被压缩后用 `binwalk` 可见 gzip 的 `1F 8B`），解压后的长度常写在压缩头附近，部分厂商用 LZMA（`5D 00 00`）。
- 镜像尾部通常紧跟符号表、字符串常量与 `0x00`/`0xFF` 填充；`binwalk` 输出的最后一个高熵块往往就是符号区。
- VxWorks 7 起改用 ELF/容器化形态（VxWorks 7 的 kernel 与 RTP 都是 ELF），若看到 `\x7fELF` 就不要再套 5.x 的扁平镜像规则。
- 6.x 引入 RTP（Real-Time Process），RTP 是标准 ELF，可与 kernel 镜像分开存放；题目常只给 kernel，需注意 `.vxe`/`.out` 后缀。
- 加载地址判定最可靠的方法：抽取代码中的绝对地址常量，若大量落在 `0x8000xxxx` 且能对上 RAM 大小，则基址为 `0x80000000`。
- 厂商经常在镜像前加 `0x??` 字节头（magic + size + crc），剥离后才是真正的 VxWorks 镜像；头部长度常是大端 32 位且等于文件总长。
- 判定入口不要找「向量表」：VxWorks 没有 Cortex-M 那种向量表，入口是链接脚本里的 `_start`，通常紧跟在头部之后一小段偏移。

### 符号表结构与恢复

- VxWorks 符号表是「名字指针 + 值指针」成对排列的数组：每项 8 字节（32 位目标），前半指向字符串表里的名字，后半指向镜像中存放该符号真实地址的 4 字节单元。
- 这意味着符号地址需要**二次解引用**：先读到 `value_ptr`，再读 `*(uint32*)value_ptr` 才是函数地址；直接把 `value_ptr` 当函数地址会让所有符号偏移全错。
- 表项通常以 `name_ptr` 升序（或按哈希桶）排列，字符串表与之相邻；用「第一项名字指针落在可打印区、值指针落在镜像内」两个条件即可定位表起点。
- 部分 5.x 镜像在符号表前还有哈希桶数组（`hashTbl`），其元素是链首下标；要恢复完整符号，必须按桶遍历而不是线性扫描。
- 符号名有编译器约定：C 符号多为原名，汇编/内部符号带 `_` 前缀（如 `_sysInit`），`__` 双下划线的是 libgcc/编译器内建。
- 名字长度通常 ≤ 数十字节，若 `name_ptr` 指向的内容不是可打印 ASCII 或长度异常，说明表起点判错。
- 符号表大小可由「表头指针 + 表长」推出，但更多时候靠尾部的字符串表边界反推；两个方向的估算结果应一致，否则重定位。
- 恢复后按函数地址重命名，能把「未知函数」变成 `taskSpawn`、`msgQCreate`、`usrAppInit`，分析效率提升最大。
- 若符号表被裁剪，仍可从字符串表里残留的 `t*Task` 名与 `wind` 相关串反推系统调用点，但函数边界要靠编译器特征。
- 符号表也可能被厂商工具加密/压缩；若尾部高熵且无指针结构，先怀疑压缩而不是剥离。

```python
# vxsym.py —— 从扁平镜像里 carve VxWorks 符号表（名字指针 + 值指针）
# 依赖：仅标准库；用法: python vxsym.py vxWorks.bin 0x80000000
import struct, sys
data = open(sys.argv[1], 'rb').read()
base = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0

def ok_str(off):
    if off <= 0 or off >= len(data):
        return None
    end = data.find(b'\x00', off, off + 64)
    if end < 0:
        return None
    s = data[off:end]
    if 2 <= len(s) and all(32 <= c < 127 for c in s):
        return s.decode('ascii')
    return None

out = []
for off in range(0, len(data) - 8, 4):
    nptr, vptr = struct.unpack('<II', data[off:off + 8])
    if nptr in (0, 0xFFFFFFFF) or vptr in (0, 0xFFFFFFFF):
        continue
    name = ok_str(nptr)
    if not name:
        continue
    if vptr + 4 > len(data):
        continue
    addr = struct.unpack('<I', data[vptr:vptr + 4])[0]
    if 0 < addr < 0x10000000:          # 未加基址的偏移，可按需去掉判断
        addr += base
        out.append((addr, name))
for a, n in out[:80]:
    print('0x%08x  %s' % (a, n))
print('total:', len(out))
```

### 任务、内核对象与 shell

- 任务用 `taskSpawn(name, prio, options, stackSize, entry, arg1..arg10)` 创建，参数固定 10 个；反汇编里连续 6 个以上参数入栈即高度可疑。
- 任务名传统上限制在 10 字符以内（老版本 `VX_TASK_NAME_LEN`），所以名字短且带 `t` 前缀是 VxWorks 风格；名字存在 `WIND_TCB` 的 `name` 字段。
- `WIND_TCB` 是任务控制块，包含 `taskId`、`priority`、`pStackBase`、`pStackEnd`、`status`、`entry`，链表串起全部任务，可顺着遍历。
- 消息队列 `msgQCreate(maxMsgs, maxMsgLength, options)` 返回 `MSG_Q_ID`，结构里有 `msgQ` 环形缓冲与 `freeQ`，消息体是定长拷贝，常用来传校验用缓冲区。
- 信号量分 `semBCreate`（二值）、`semMCreate`（互斥）、`semCCreate`（计数），互斥信号量带优先级继承标志，结构体字段能区分类型。
- `usrAppInit` 是应用层入口（5.x/6.x 约定），`usrRoot` 完成系统初始化后调用它；从 `usrAppInit` 往下追最容易到达业务逻辑。
- `taskDelay(sysClkRateGet()/N)` 是常见节拍等待，`sysClkRateGet` 返回值常被内联成常量，可据此识别轮询循环。
- target shell 的命令表里能看到 `lkup`、`lkAddr`、`printErrno`、`memShow`、`i`，出现在字符串表说明 shell 可交互，也能反推 shell 解析函数。
- `windSh` 是宿主侧 shell，`targetShell` 在目标侧；固件里的 `wdbTask` 负责与 host 的 WDB 协议通信。
- 对象名（`objName`/`objId`）在 6.x 里通过 `objNameToId` 解析，字符串型对象名可能直接给出业务命名。

### WDB 调试代理与动态面

- WDB agent 是 VxWorks 的调试代理，走 UDP，端口与配置由 `wdbSock`、`wdbCommType`、`wdbTaskPriority` 决定，字符串表里能看到这些参数名。
- agent 支持读写内存、设断点、读写寄存器，因此一旦网络可达且未做访问控制，等同于远程调试器；CTF 中常作为「拿运行时内存找 key」的捷径。
- WDB 协议是私有二进制格式，但包结构稳定（类型 + 长度 + 负载），抓一次自身流量即可对照实现。
- 若固件开了 `INCLUDE_WDB` 之外的 `INCLUDE_DEBUG`，还可能带 `debug` 命令与符号查询，能直接 `lkup` 出函数地址。
- 静态分析时，找到 `wdbTask` 的入口就能定位整个 agent 的状态机，再顺着命令分发找到 `memRead`/`memWrite` 实现。
- 2019 年 Armis 披露的 URGENT/11 影响 VxWorks 的 IPnet 协议栈（6.5 及更早受影响最广），涉及多个 TCP/IP 组件；分析老固件时应把 IPnet 版本纳入判断。
- 动态调试优先用 QEMU 用户态/系统态跑，但 VxWorks 依赖 BSP 外设，纯 QEMU 常常卡在串口初始化；更实用的是 Unicorn 只模拟目标函数。
- 若设备可联网，先用 `nmap -sU` 扫 UDP 高位端口并结合 `wdbSock` 配置缩小范围，再决定是否值得逆向协议。

### 处理器差异与函数识别

- MIPS o32：函数序言 `addiu sp, sp, -N`，返回 `jr ra` + `nop`（延迟槽），叶子函数可能只用 `jr ra` 不建栈帧。
- MIPS 大端下指令字节序为 `00 00 00 00` 形式的高位在前，若按小端反汇编会得到满屏 `sw`/`lw` 乱序，这是最常见的错误。
- PowerPC：序言 `stwu r1, -N(r1)` + `mflr r0`，返回 `blr`；EABI 用 `r3` 传返回值，参数从 `r3` 起。
- ARM：序言 `push {r4, lr}` 或 `stmdb sp!, {...}`，返回 `bx lr`；若为 Thumb 需切指令集。
- VxWorks 全静态链接、无 PLT/GOT，外部调用就是直接 `jal`/`bl` 到绝对地址，因此 xref 图非常干净，适合做调用图。
- 编译器内建符号可作锚点：`__divdi3`、`__udivdi3`、`bcopy`、`bzero`、`memcpy`、`strcmp`，认出它们就能定位字符串处理与校验。
- 6.x 之后部分库函数被编译成 PIC 或走 `_func_` 间接跳转，看到 `lw t9, ...; jalr t9` 说明是间接调用，需要追表。
- 字符串常量在 `.rodata` 里连续排放，xref 到字符串的函数往往就是日志/校验函数；先 `printf` 家族再回溯调用者。
- 大端镜像里的立即数在反汇编器里会自动处理，但手工看 hex 时要注意字节序，别把 `0x24020001` 读成 `0x01000224`。

| 特征 | MIPS | PowerPC | ARM |
| --- | --- | --- | --- |
| 序言 | `addiu sp,sp,-N` | `stwu r1,-N(r1)` | `push {..,lr}` |
| 返回 | `jr ra` + `nop` | `blr` | `bx lr` / `pop {pc}` |
| 参数寄存器 | a0–a3 | r3–r10 | r0–r3 |
| 常见坑 | 大端/小端 | 指令对齐 4 字节 | Thumb 位 |

## 攻击链与解题流程

### Step 1 剥离外层封装

**目的**：把厂商头、CRC、压缩层去掉，得到真正的 VxWorks 镜像。
**命令**：`binwalk -e firmware.bin`；若认出 gzip 则 `binwalk -e --dd='gzip:.*' firmware.bin`，再 `file` 确认解压结果。
**失败分支**：binwalk 无输出但熵很高时，改看头部 16 字节是否有长度字段（试大端/小端各读一次，与文件大小比对）；仍不对就用 `unblob` 的分片提取，或按已知 magic 手写剥离脚本。

### Step 2 确定加载基址

**目的**：让绝对地址引用自洽，后续 xref 才有意义。
**命令**：`python -c "import sys;d=open('vxWorks.bin','rb').read();print(d[:64].hex())"`，再抽样统计 4 字节对齐常量落在哪个段。
**失败分支**：几个候选基址都能自洽时，用「字符串 xref」交叉验证：取 `usrAppInit` 或 `tShell` 的引用地址，看反推的偏移是否落在镜像内且指向代码起点；仍不确定就把候选基址各做一份 Ghidra 工程，比较哪个的 `jal` 目标更集中。

### Step 3 恢复符号表

**目的**：把裸地址变成有语义的函数名。
**命令**：`python vxsym.py vxWorks.bin 0x80000000 > syms.txt`，再在 Ghidra 里用脚本批量 `createFunction` + `setName`。
**失败分支**：脚本产出 0 条符号时，先确认是 32 位还是 64 位目标（64 位表项为 16 字节）、再确认是否被压缩；若确实无符号，转为「字符串 xref + 库函数签名」路线。

### Step 4 定位业务逻辑

**目的**：从 `usrAppInit`/`usrRoot` 走到读输入、做比较的代码。
**命令**：Ghidra 里对 `usrAppInit` 做 `References -> Show References to`，逐层跟进；同时 `strings -t x vxWorks.bin | grep -iE "flag|pass|key|admin"` 取地址做 xref。
**失败分支**：`usrAppInit` 为空壳（业务在中断或网络回调）时，改从 socket 相关串（`bind`、`recvfrom`、`listen`）的 xref 入手；若业务在 RTP 里，则去解压后的 ELF 而不是 kernel 镜像。

### Step 5 求解或动态取值

**目的**：拿到 flag 或复现校验算法。
**命令**：写 `solve.py` 复现比较逻辑；或在 Unicorn 中映射代码段+数据段，从校验函数入口执行并读回结果。
**失败分支**：逻辑依赖真实外设（RTC、Flash 序列号）时，改为在 QEMU 里 stub 掉外设读取函数；若 key 由硬件唯一 ID 派生，则需要从设备 dump 该 ID 或按公开算法重算。

## 常见变体与绕过

- **gzip 自解压镜像**：头部有 `1F 8B 08`，解压后才是真镜像；判据是 binwalk 报告 gzip 且解压长度与文件大小不符。
- **LZMA 压缩镜像**：头部 `5D 00 00`，需 `xz --format=lzma -d`；判据是解压前熵接近 8，解压后出现版本串。
- **带符号 vs 剥离**：尾部有指针对数组即有符号；判据是 `vxsym.py` 输出 > 100 条且地址集中在代码段。
- **PowerPC 大端目标**：序言 `stwu r1`；判据是首指令按 PPC 解码合理而按 MIPS 解码为乱码。
- **VxWorks 7 ELF 形态**：文件头 `7F 45 4C 46`；判据是 readelf 能读出段表，直接用 ELF 流程，不要套扁平镜像规则。
- **6.x 带 RTP**：镜像里出现第二个 ELF 或 `.vxe` 文件；判据是 `binwalk` 报 ELF 且其 `PT_LOAD` 落在用户态地址。
- **厂商双镜像（bootrom + vxWorks）**：同一文件里两段版本串；判据是 `strings` 出现两个不同版本号，需分别映射。
- **符号表被截断**：只有部分符号可解；判据是 carve 结果在某个偏移后突然为 0，按截断点之前的部分使用。
- **代码段二次加密**：解压后仍无有效指令；判据是反汇编成功率极低但字符串表明文可读，说明只有代码被加密。
- **romfs 内嵌资源**：出现 `romfs` magic 与目录名；判据是 binwalk 报 romfs，解出后常含配置、证书与网页。

## 工具与脚本模板

- `binwalk -e`：识别 gzip/LZMA/romfs/ELF 嵌套，VxWorks 固件的第一道筛子。
- `unblob`：对带自定义头的固件分片更稳，能处理多段嵌套。
- `strings -t x -n 5`：拿版本串与任务名的文件偏移，是最快的定位手段。
- `Ghidra`：raw binary 加载 + 自定义基址，配合脚本批量重命名符号。
- `radare2`：`r2 -a mips -b 32 -e cfg.bigendian=true -m 0x80000000 vxWorks.bin`，快速验证字节序。
- `IDA Pro`：若有 VxWorks 加载器可直接载入符号表；否则用 `mipsb`/`ppc` 处理器手工映射。
- `mips-linux-gnu-objdump -D -b binary -m mips:isa32 -EB`：命令行反汇编对照，`-EB` 指定大端。
- `powerpc-linux-gnu-objdump -D -b binary -m powerpc`：PPC 目标对照。
- `QEMU`：`qemu-system-mips -M malta -kernel vxWorks.bin` 可尝试跑通部分镜像。
- `Unicorn`：只模拟校验函数，绕开外设初始化。
- `nmap -sU`：配合 `wdbSock` 定位调试端口（仅限授权环境）。
- `xz`：处理 LZMA 压缩镜像，`xz --format=lzma -dc img > out.bin`。

```python
# solve_template.py —— 复现 VxWorks 校验逻辑的骨架
# 依赖：无（需要 z3 时 pip install z3-solver）
def check(inp: bytes) -> bool:
    if len(inp) != 32:
        return False
    acc = 0
    for i, ch in enumerate(inp):
        acc = (acc * 33 + ch) & 0xFFFFFFFF
    return acc == 0xDEADBEEF          # 换成反汇编里读到的立即数

# 若逻辑是逐字节比较，直接按常量表还原：
target = bytes.fromhex("00112233")     # 从 .rodata 抄出的期望值
print("flag{" + target.decode("latin-1") + "}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 反汇编满屏乱码 | 把大端当小端，或 MIPS 当 PPC | 用 `-EB` 重试，并对照序言指令确认架构 |
| 符号全是错的地址 | 忘了二次解引用值指针 | 读 `*(uint32*)value_ptr`，不要直接用 `value_ptr` |
| 符号表 carve 出 0 条 | 目标是 64 位，表项 16 字节 | 按 16 字节步长与 8 字节指针重写脚本 |
| 基址选错导致 xref 全断 | 加载地址与镜像不匹配 | 用字符串引用地址反推偏移，验证落在代码段 |
| 解压后仍无有效代码 | 只有代码段被二次加密 | 找解密循环的密钥表，或从运行时 dump |
| `usrAppInit` 是空函数 | 业务在 RTP/中断/网络回调里 | 换入口：socket 串 xref 或第二个 ELF |
| 改了输入校验仍通过 | 校验基于 CRC/HMAC 而非明文比较 | 定位 CRC 表与多项式，重算而非改值 |
| QEMU 起不来 | BSP 外设模型缺失 | 改用 Unicorn 单函数模拟 |

- 验证：`vxsym.py` 输出的符号里有 `usrAppInit`、`taskSpawn`、`msgQCreate` 这类名字，且地址落在代码段，才算符号表恢复正确。
- 验证：对任意符号名做 xref，能追到一条合理的 `jal`/`bl` 调用点，才算基址正确。
- 验证：反汇编前 64 字节的序言与所选架构匹配（`addiu`/`stwu`/`push`），才算架构判定正确。
- 验证：解压后的镜像里 `VxWorks` 版本串与题目描述的时代一致，才算解压链正确。
- 验证：在 Unicorn 里执行校验函数，输入已知正确值时返回 1、错误值时返回 0，才算算法复原正确。

## 进阶方向

- 写一个通用符号表识别器：不依赖固定基址，用「指针指向可打印区 + 指针指向代码段」的双约束做聚类，评估在 5.x/6.x 上的召回率。
- 复现 WDB 协议的最小客户端：在 QEMU 里跑起镜像后，用 UDP 包读取内存，验证 `memRead` 路径。
- 对比 MIPS/PPC/ARM 三种目标的编译器指纹，建立「序言→架构」的自动判定表，减少人工试错。
- 研究 IPnet 协议栈在 5.5 与 6.9 的差异，用二进制比对定位补丁点，理解 URGENT/11 的修复面。
- 分析 RTP 与 kernel 的通信（`rtpSpawn`、消息通道），找到用户态校验被 kernel 拦截的边界。
- 探索 VxWorks 7 的 ELF 加载与容器化，验证「同一套符号恢复脚本能否直接复用」。
- 用差分固件（同一 BSP 的两个版本）定位业务代码增量，评估「版本 diff 找 flag 逻辑」的可行性。

## 参考来源

- Wind River VxWorks 产品页：https://www.windriver.com/products/vxworks （访问于 2026-12-13）
- Wind River 文档中心：https://docs.windriver.com/ （访问于 2026-12-13）
- binwalk：https://github.com/ReFirmLabs/binwalk （访问于 2026-12-13）
- Ghidra：https://github.com/NationalSecurityAgency/ghidra （访问于 2026-12-13）
- radare2：https://github.com/radareorg/radare2 （访问于 2026-12-13）
- QEMU：https://www.qemu.org/ （访问于 2026-12-13）
- Unicorn Engine：https://github.com/unicorn-engine/unicorn （访问于 2026-12-13）
- NVD 漏洞库（查 IPnet/URGENT-11 相关条目）：https://nvd.nist.gov/ （访问于 2026-12-13）
