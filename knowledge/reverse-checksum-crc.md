---
title: "CTF Reverse - 自校验与修复：CRC、哈希与完整性检查"
categories: ["reverse"]
topics:
  - "完整性校验"
  - "CRC 重算"
  - "补丁后修复"
  - "校验点定位"
signals:
  - "程序用 /proc/self/exe、argv[0] 或 GetModuleFileName 打开自身镜像后循环读字节"
  - "改动任一字节后启动即退出，报 file corrupted、checksum mismatch 或 tampered"
  - "常量里出现 0xEDB88320（CRC32 反射多项式）或 0x04C11DB7，或 256 项 32 位常量表"
  - "IDA/Ghidra 里有一段只含 xor、shr 与查表的大循环，循环次数等于文件大小"
  - "二进制里能搜到 integrity、adler、fnv 字样，或 16/20/32 字节摘要常量"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 自校验与修复：CRC、哈希与完整性检查

> **适用版本**：ELF/PE/Mach-O 用户态二进制；zlib 1.2.x、Python 3.8+ 的 zlib/hashlib、CRC RevEng 3.x、rizin 0.7.x、IDA 7.x/9.x、Ghidra 11.x；加壳对照 UPX 4.x
> **最后更新**：2026-12-10
> **覆盖**：校验族识别、自读入口与覆盖区间定位、CRC 参数反推、补丁后重算与比较点改写、分段与加壳场景
> **参考**：CRC RevEng 与 CRC catalogue、Ross Williams 的 CRC 指南、zlib/hashlib 文档、rizin 与 Ghidra 手册，见文末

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

**信号一：程序在读自己**：`open("/proc/self/exe")`、`fopen(argv[0],"rb")`、`GetModuleFileNameA`、`_NSGetExecutablePath` 是四条最常见的自读入口，读完后的字节数往往紧接着与 `st_size`/`GetFileSizeEx` 交叉验证。静态链接程序会绕过 libc 直接发 `openat`/`read`，`ltrace` 抓不到时改看 `strace`。这类调用若返回值只用来决定是否继续，基本可断定是完整性校验而非配置加载。

**信号二：改一字节即退出**：把 `.text` 里任意一个字节改掉（哪怕只是把一条指令换成 `nop`），程序立刻打印 `file corrupted`、`checksum mismatch` 或 `tampered` 并 `exit(1)`。若退出发生在 `main` 之前、或在一段与业务无关的启动代码里，说明校验被 `constructor`/TLS callback/加载器 stub 提前调用。

**信号三：常量暴露算法**：反汇编里出现 `0xEDB88320`（CRC-32 反射多项式）、`0x04C11DB7`（正向）、`0x811C9DC5`（FNV offset）或 `0x67452301`（MD5 初始字）之一，通常可直接定族。256 项 32 位常量表更直白：反射表的 `table[0x80]` 正是 `0xEDB88320`，`table[1]` 是 `0x77073096`。

**信号四：循环形状**：图形视图里一条长回边、循环体只有 `xor`/`shr`/`movzx` 加一次表索引，计数来自文件长度；或 `memcmp(buf, expected, 16)` 后紧跟 `test eax,eax; jz ok`。前者是 CRC/哈希，后者是比较点，记下地址即可。

Triage 顺序（命中任一信号即按此推进）：

1. 跑一遍，记录退出码与最后一行输出；退出在 `main` 之前就先去查构造函数与 TLS 回调。
2. `strace`/Procmon 抓自读调用，确认读的是磁盘文件、内存映射还是 `argv[0]`。
3. 反汇编里找"读文件后的第一个大循环"，记下缓冲区、长度与循环上界。
4. 用空输入与 `123456789` 反查算法族，参数不全再用 `reveng` 补。
5. 决定修复路线：能重算就重算，重算与自指冲突再改比较或返回。

核心原则是**先取证、后动手**：参数没定就改字节，只会把"校验失败"变成"校验失败且再也拿不到原值"。

## 核心知识点

### 1. 常见校验族：先看宽度与常量，再定参数

| 族 | 关键参数 | 识别特征 |
| --- | --- | --- |
| CRC-32/ISO-HDLC | 反射多项式 `0xEDB88320`，初值 `0xFFFFFFFF`，xorout `0xFFFFFFFF` | 与 `zlib.crc32` 同款，表项 `table[0x80] == 0xEDB88320` |
| CRC-16/ARC、CCITT-FALSE | `0xA001`（反射）、`0x1021`（正向） | 2 字节比较，256 项 16 位表 |
| Adler-32 | `A=1,B=0`，模 `65521` | 循环里有 `% 65521` 两路累加，典型大端落盘 |
| FNV-1a | offset `0x811C9DC5`，prime `0x01000193` | 每字节先 xor 再乘，无查表 |
| MD5/SHA-1/SHA-256 | 摘要 16/20/32 字节 | 常量 `0x67452301`/`0x5A827999`，末尾大段 `memcmp` |
| 自定义 | 字节和、全量 XOR、加权和 | 无表无常量，循环只有 `add`/`xor`，比较值随输入线性变化 |

判据顺序：先看比较宽度（4 字节多为 CRC-32/Adler，2 字节多为 CRC-16，16 字节以上是哈希），再看循环里有无乘法与查表。同一参数可以用查表版与位运算版互验：`zlib.crc32(b"") == 0`、`zlib.adler32(b"") == 1`，这两个空输入值最适合用来排除初值猜错。

Adler-32 没有多项式可认，只看模数 `65521` 与初值 `A=1,B=0`；它的 4 字节结果在 zlib 流里按大端追加，文件尾出现与 `zlib.adler32` 大端结果相同的 4 字节时优先怀疑它。FNV 相反，没有表也没有模，只有一次乘法，`imul` 后跟 `xor` 的字节循环基本只有它。

失败分支：算出来与程序常量差一个固定值，多半是 init/xorout 弄反（或把大端当小端读）；差得毫无规律则是覆盖区间不对，回到 Step 2 重算区间。

### 2. 校验点定位：从文件 API 倒推覆盖区间

自校验的入口几乎总是"拿到自身字节"。Linux 侧看 `fopen`/`open` 后是否跟 `fstat` 或 `lseek(fd,0,SEEK_END)`，再 `malloc(st_size)` 全量读；Windows 侧是 `GetModuleFileNameA` → `CreateFileA` → `GetFileSizeEx` → `ReadFile`，或 `CreateFileMapping`/`MapViewOfFile` 直接映射；Mach-O 用 `_NSGetExecutablePath`。这些 API 的交叉引用通常只有一两个，比通读 `main` 快得多。

覆盖区间必须从文件头算到段尾：PE 用 `PointerToRawData + SizeOfRawData`，ELF 用 `p_offset + p_filesz`，Mach-O 用 `LC_SEGMENT_64` 的 `fileoff/filetsize`。**不要拿 `VirtualAddress` 当文件偏移**，两者只在当前节区按页对齐且未被重定位时才偶然相等；PE 里 `SizeOfRawData` 还常大于 `VirtualSize`，末尾填充字节也在校验范围内。

比较点有两种：`memcmp`/`strcmp` 返回 0，或 `cmp eax, imm32` 直接比常量。失败分支通常汇聚到同一个 `puts`/`MessageBoxW`，顺着它反查引用就能把全部校验点列完。若校验在 `main` 之前跑，查 `.init_array`/`__attribute__((constructor))`、TLS callback 与 `DllMain`；驱动类样本还要看 `DriverEntry` 之前由加载器做的校验。

另一种写法是分块读：`read(fd, buf, 4096)` 循环到 EOF，边读边更新校验值。反汇编里表现为"读返回 0 才退出"，循环上界不是文件大小，但缓冲区很小、函数里反复出现 `4096`/`8192` 这类常量，比全量读更隐蔽，别只按 `st_size` 找。

    # 快速确认"谁在读自己"
    strace -f -e trace=openat,read,pread64,fstat,exit_group ./chall 2>&1 | grep -E 'self/exe|chall'
    ltrace -e 'fopen+fread+fseek+ftell+malloc' ./chall
    # 反汇编侧：找读文件后第一个循环上界等于文件大小的函数
    rizin -A -q -c "aaa; axt @ sym.imp.fopen; axt @ sym.imp.GetModuleFileNameA" ./chall

失败分支：完全看不到文件 API，说明用的是 `mmap` 映射自身或读 `/proc/self/maps` 后再 `open`；两者都没有时，按"循环计数与 `stat` 结果相关"扫全函数，或在 `exit` 上下断点看调用栈。

### 3. 修复策略：重算、改比较、改返回的成功值

优先级从低风险到高风险：**重算写回**（只改数据，不动代码）、**改比较**（`jz` 0x74 与 `jnz` 0x75 互转，`sete` 0x94 与 `setne` 0x95 互转）、**改函数返回**（`xor eax,eax; ret` 即 31 C0 C3，表示"相等"）、**改调用点**（把 `call check` 换成等长的 `xor eax,eax` 加 `nop` 填充）。改返回前先确认调用方怎么用返回值：`memcmp` 语义下 0 才代表成功，返回 1 反而失败。

重算前必须先拿到"原值"：在未修改的样本上跑，断在校验函数返回处读 `eax`/`rax`；或直接喂 `b"123456789"` 拿到 check 值。原值到手后，改一个字节 → 重算 → 写回 → 再跑；若程序还有第二处校验，这一步就会暴露。

只能改数据时，把期望常量改成实际摘要（`.rdata` 里的 16 字节或 hex 字符串）通常比改跳转稳：不碰控制流，也不怕后面有 SIMD 批量比较。代价是常量可能被拷贝到栈上、被异或后再比，或同时参与密钥派生——最后一种一旦 NOP 比较，后续解密会拿到错误密钥而崩溃。

覆盖面最广的是**函数级返回**：把校验函数首指令改成 `xor eax,eax; ret`（ARM64 是 `mov w0,#0; ret`），所有调用点一次性通过。代价是该函数若兼做解密初始化，会被一起跳过，表现为过了校验但输出乱码，所以改之前先看它有没有副作用。

失败分支：写回后仍报错，先确认校验值本身是否落在被校验区间内（自指，见变体一节），再确认字节序与比较宽度；程序崩溃则检查是否破坏了指令长度或栈对齐。

### 4. CRC 的反向工程：表、位运算与参数

查表实现是两层循环：外层按字节、内层固定 8 次。反射表的构造与更新都围绕 `0xEDB88320`，因此 `table[0x80]` 恰好等于该多项式；位运算实现则把多项式写成立即数，循环体只有一条条件异或。参数（宽度、poly、init、refin/refout、xorout）可以用标准串 `123456789` 的 check 值反查：CRC-32/ISO-HDLC 为 `0xCBF43926`，CRC-16/ARC 为 `0xBB3D`，CCITT-FALSE 为 `0x29B1`，XMODEM 为 `0x31C3`。

```python
POLY, tab = 0xEDB88320, []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ POLY if c & 1 else c >> 1
    tab.append(c)
crc = 0xFFFFFFFF
for b in data: crc = tab[(crc ^ b) & 0xFF] ^ (crc >> 8)
print(hex(crc ^ 0xFFFFFFFF))     # 与 zlib.crc32(data) 一致
```

参数不全时用 `reveng` 反推：搜索模式要求文件内容是"消息 ‖ CRC"的拼接，所以先从样本里切出消息、把程序存的 CRC 按正确字节序附在尾部，再 `-w` 指定宽度、`-s` 让工具搜索 init/xorout/反射。单条样本通常只能定出 poly 与反射方向，两条不同长度的样本才能把 init 与 xorout 分开。

失败分支：`reveng` 报无解，多半是 CRC 在文件里的存储字节序反了（32 位 CRC 常见大端存储），把尾部 4 字节翻转后重试；仍无解则说明它不是标准 CRC 模型，转去读循环里的魔改（比如每轮额外异或长度）。

### 5. 哈希校验的绕过：改常量比改跳转稳

哈希比较有三种形态：`memcmp` 比 16/20/32 字节、`strcmp` 比十六进制字符串、或手写循环逐字节 `cmp` 累加 `sete`。前两种改跳转最省事；第三种要找到循环外那个决定成败的累加器，改它后面的 `test`/`jz` 往往比改循环体稳。

改期望值优于改控制流：`.rdata` 里的摘要常量通常只被校验函数引用，改成实际摘要后程序"真的认为"文件完好，后续任何复用该摘要的逻辑也不会崩。若摘要是运行时解密的（异或了固定 key），要先定位解密循环再写明文，否则下次启动又变回错误值。

十六进制字符串比较最好办：把 `.rdata` 里 32/40/64 个 ASCII 字符替换成实际摘要的 hex，长度不变、代码不动，连 `strcmp` 的短路特性都不用管。二进制摘要则要注意 `memcmp` 的参数顺序，有的是 `memcmp(expected, actual, n)`，改错一侧会变成永远不等。

最危险的是摘要参与密钥派生：`key = sha256(file ‖ salt)` 之后拿 key 解 `.text`，此时 NOP 比较只能骗过判定，解密出来仍是垃圾。这种结构必须让摘要真正相等——改期望常量或构造输入，不能跳。同理，比较长度由 `memcmp` 的第三个参数决定，只改前 8 字节而比较 16 字节照样失败。

失败分支：改了常量仍失败，检查是否还有一份副本（栈上展开、`.data` 里二次拷贝、或 hex 字符串形式）；用 `grep -a` 在文件里搜摘要的两种字节序，能快速发现重复副本。

### 6. 多段与增量校验：一次修不完的第二道门

分段校验把文件切成固定块（常见 512/4096 字节），每块一个 CRC 存在表里，最后一块长度单独处理；修改某段只需更新对应表项，但表项本身可能也在被校验范围内。流式实现只在最后输出一个值，中间 `update` 不落盘，这种反而好修——按整体重算即可。若程序保存的是中间状态（不是最终值），改一个字节会影响其后所有块。

增量实现还有个坑：分块大小常以常量写死（4096/8192），一旦 patch 改变了文件长度，最后一包的长度与偏移全变，逐块期望值必须整体重排；如果程序把分块中间值也算进最终值，重排后连算法都要重推。

加载器级校验分两类：PE 可选头 `CheckSum`（偏移 0x40）与 `Imagehlp` 的 `CheckSumMappedFile`/`MapFileAndCheckSum`；前者 Windows 只对驱动和部分安装器强制，后者是程序自己调用的，必须重算。ELF 没有校验和字段，但 `build-id` 常被误当校验值，它其实不参与验证。Mach-O 的 `LC_CODE_SIGNATURE` 在签名校验开启时才是真门。

加壳样本的校验通常发生在两处：stub 解压前校验压缩数据，解压后校验内存里的 `.text`。`upx -d` 拿到原程序后 patch 再回填，比原地改压缩数据可靠；VMProtect/Themida 一类在运行时校验解密后的代码页，磁盘 patch 无效，只能在 `mprotect` 之后断点改内存，并关掉校验线程。

失败分支：过了一处又退出，直接看退出点调用栈有几层校验函数；若栈里出现同一函数被 `constructor` 与主流程各调一次，说明存在"磁盘 + 内存"双份校验，只修磁盘必然在第二阶段失败。

## 攻击链与解题流程

五步的顺序不能乱：前两步只取证，第三步才下结论，第四步动手，第五步要用差异字节数证明"只改了预期字节"。任何一步跳过取证，后面都在猜。

### Step 1：复现并抓住触发时机

**目的**：确认退出发生在 `main` 之前还是之后，拿到自读与校验的 API/系统调用序列。
**命令**：`strace -f -e trace=openat,read,pread64,fstat,exit_group ./chall`；Windows 用 Procmon 过滤 `Path contains chall.exe`；或在 `gdb` 里对 `exit` 下断点看调用栈。
**失败分支**：`strace` 里看不到自身路径，说明走的是 `readlink("/proc/self/exe")` 或 `argv[0]`，改 `ltrace -e 'readlink*+fopen*'`；静态链接程序则直接按 syscall 号扫 `syscall` 指令附近。

### Step 2：定位校验函数与覆盖区间

**目的**：找到读文件后的第一个大循环，确认它按哪段区间、以什么长度计算。
**命令**：IDA 里 `Ctrl+X` 查 `fopen`/`CreateFileA`/`GetModuleFileNameA` 的交叉引用；rizin 用 `axt @ sym.imp.fopen`；把循环上界与 `ftell`/`GetFileSizeEx` 的结果对照。
**失败分支**：没有文件 API，改查 `mmap`/`MapViewOfFile`；再没有就按"循环次数等于文件大小"扫全函数，或对 `exit` 的调用者逐个下断点。

### Step 3：判定算法族与参数

**目的**：确定宽度、多项式、初值、反射、xorout 或摘要长度，否则重算出的值没有意义。
**命令**：看 `0xEDB88320`/`0x04C11DB7`/`0x811C9DC5` 等常量；用 `b"123456789"` 调一次校验函数，对 catalogue 的 check 值；多组"消息 ‖ CRC"样本喂 `reveng -w 32 -s`。
**失败分支**：函数被内联、常量被拆散时，直接用 `reveng` 从"原文件 + 原 CRC"反推；还不唯一就补一组不同长度的样本，或改用位运算版逐参数暴力。

### Step 4：选择修复路线并落地

**目的**：让 patch 后的程序通过校验，且不破坏后续逻辑（解密、派生密钥、二次校验）。
**命令**：优先 `python fixcrc.py` 重算写回；不行再改比较跳转（0x74↔0x75）或函数返回（31 C0 C3）；写回用 `rizin -w -c "wx ..."`，IDA 用 `Edit > Patch program > Apply patches to input file`。
**失败分支**：写回后仍失败，检查自指、字节序、第二处校验；崩溃则检查指令是否等长、`jmp` 目标是否落在指令中间。

### Step 5：回归与记录

**目的**：证明只改了预期字节，程序行为正确，远程环境同样通过。
**命令**：`cmp -l orig patched | wc -l` 核对差异字节数；`objdump -d --start-address=... --stop-address=...` 复核改点；本地跑通 flag 输出后再远程验证一次。
**失败分支**：差异字节多于预期，说明工具顺手重写了头部校验和或对齐填充；改用 `dd` 只回写单点字节，或导出后手工合并。

## 常见变体与绕过

- **自指 CRC（校验值在区间内）**：改字节后重算写回，写回本身又改变 CRC。解法是把校验字段当未知数解方程（4 字节即 32 个未知数、32 个方程），或干脆改比较常量而不动数据。
- **分段/分节校验**：每个 section 一个期望值，改一段只更新对应项，注意表项自身可能也在被校验范围内，以及 section 末尾的填充字节。
- **双重校验（磁盘 + 内存）**：stub 校验文件、解包后校验内存镜像；只修磁盘会在第二阶段挂掉，需在 `mprotect` 后断点改内存或关掉第二阶段。
- **摘要参与密钥派生**：NOP 比较会让后续解密拿到错误密钥；此时必须让摘要真正匹配（改期望值或构造输入），不能跳。
- **SIMD 批量比较**：`pcmpeqb` 加 `pmovmskb` 一次比 16 字节，改单个跳转不如直接改 `.rdata` 里的期望常量。
- **哈希内联/白盒化**：MD5 常量表被拆散成等价表达式，按 `0x67452301`/`0xEFCDAB89` 系列常量定位轮函数，再重建比较点。
- **argv[0] 路径依赖**：换目录、软链接或 `exec -a` 会触发误报；用绝对路径启动，或把读到的路径改回原值。
- **加壳后自校验**：UPX 用 `-d` 解包再 patch，别在压缩数据上改；重打包会改变布局，通常直接留未打包版本。

## 工具与脚本模板

第一段是 triage：先确认程序读的是自己，再直接算几个候选值去和反汇编里的常量对。`zlib.crc32` 在 Python 3 返回无符号值，和 C 侧 `uint32_t` 直接可比。

    # 1) 是否读自身 + 读了多大
    strace -f -e trace=openat,read,fstat ./chall 2>&1 | grep -E 'self/exe|chall'
    ltrace -e 'fopen+fread+fseek+ftell' ./chall
    # 2) 候选值速算（整文件、.text、去头 0x1000 后）
    python -c "import zlib;d=open('chall','rb').read();print(hex(zlib.crc32(d)&0xffffffff),hex(zlib.adler32(d)&0xffffffff))"

第二段是参数反推与验证。`reveng` 的搜索模式要求样本文件是"消息 ‖ CRC"，所以要先把程序里的 CRC 按正确字节序拼回去；`crcmod.predefined` 适合快速试遍常见命名。

    # 3) 反推参数（每条样本 = 消息 ‖ CRC）
    reveng -w 32 -s samples/msg1_crc.bin samples/msg2_crc.bin
    reveng -w 16 -p 1021 -i ffff -x 0000 -c blob.bin      # 已知参数时直接算
    # 4) Python 侧交叉验证
    python -c "import crcmod.predefined as p;print(hex(p.mkCrcFun('crc-32')(b'123456789')))"
    python -c "from hashlib import md5;print(md5(b'123456789').hexdigest())"

第三段是写回与验证。所有 patch 前先备份；`wx` 只写指定地址的等长字节，不会重排段表，比整文件重写安全。

    # 5) 等长写回
    cp chall chall.bak
    rizin -w -q -c "s 0x401234; wx 31c0c39090; s 0x402000; wx 1f8b0800" ./chall
    # 6) IDA：Edit > Patch program > Change byte / Assemble，最后 Apply patches to input file
    #    Ghidra：右键 Patch Instruction；File > Export Program 选 Original File 落盘
    objdump -d --start-address=0x401230 --stop-address=0x401250 ./chall

第四段是重算模板：区间与偏移必须按 Step 2 的结论改，字节序按校验函数的比较方式改，写完立刻回跑。

```python
import sys, zlib
p = sys.argv[1]
d = bytearray(open(p, "rb").read())
lo, hi, off = 0x400, 0x1200, 0x1234          # 覆盖区间与 CRC 存放偏移
new = zlib.crc32(d[lo:hi]) & 0xFFFFFFFF
d[off:off + 4] = new.to_bytes(4, "little")   # 大端存储时换成 "big"
open(p, "wb").write(d)
print(hex(new))
```

哈希型校验再补一段：先确认比较长度与存储形态（二进制摘要还是 hex 字符串），再决定改常量还是改跳转；`grep -aobE` 会同时给出偏移，方便直接换算到 `.rdata` 地址。

    # 7) 哈希比较：长度、存储形态与副本
    grep -aobE '[0-9a-f]{32,64}' ./chall | head
    python -c "import hashlib;d=open('chall','rb').read();print(hashlib.sha1(d).hexdigest())"
    # 二进制摘要按小端/大端各写一遍试；hex 串整段替换，长度必须一致

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| patch 后仍提示损坏 | 校验值本身落在被校验区间内（自指） | 解自指方程或改比较常量，不要盲目重算 |
| 重算结果差一个固定值 | init/xorout/反射猜错，或大端当小端 | 用空串、单字节与 `123456789` 三点校准 |
| 用内存镜像算的 CRC 对不上 | 加载时重定位/解密改变了字节 | 一律按文件偏移算磁盘字节 |
| 只改一处仍退出 | 存在第二处校验（内存态/分段/双份） | 搜全部比较点与 `memcmp` 引用，逐个过 |
| 改完比较点程序崩溃 | 指令不等长，或返回值寄存器未定义 | 等长 `nop` 填充，跳转前显式赋值 |
| 改摘要后解密失败 | 摘要参与密钥派生 | 不能 NOP，必须让摘要与期望真正相等 |

验证顺序：先确认 patch 后程序能跑到原失败点之后，再看 `cmp -l` 的差异字节是不是只有预期那几个，最后换一台干净环境（不同路径、不同 ASLR）再跑一次，避免 `argv[0]` 依赖造成的假通过。

## 进阶方向

- **GF(2) 解自指 CRC**：把"修正字段 4 字节"当未知数，利用 CRC 的仿射性列 32 元线性方程组，一次解出使整文件 CRC 命中目标的填充值。
- **分段拼接**：用 C 侧 `crc32_combine`（Python 标准库未暴露，可 `ctypes` 调用）合并分段 CRC，反推被删掉或替换的块。
- **符号执行求补丁字节**：把校验循环翻译成位向量约束，交给 z3/angr 直接解出"改哪几个字节能过校验"，适合自定义累加类。
- **动态跟踪提取参数**：用 Unicorn/Triton 跑校验循环，记录每轮中间值，自动拟合宽度、poly 与初值，免去手工读表。
- **壳与驱动的边界**：区分"加载器强制校验"（驱动签名、PE CheckSum 强制场景）与"程序自校验"，前者 patch 文件无效，只能走签名或测试模式。
- **内存 dump 后重建**：对 Themida 类样本，dump 解密后的镜像、修复 IAT 与重定位，再在离线副本上做静态 patch。

## 参考来源

1. [CRC RevEng（参数反推工具与 CRC catalogue）](https://reveng.sourceforge.io/) — 访问于 2026-12-10
2. [A Painless Guide to CRC Error Detection Algorithms（Ross Williams）](https://zlib.net/crc_v3.txt) — 访问于 2026-12-10
3. [Python 标准库 zlib（crc32/adler32 语义与无符号返回）](https://docs.python.org/3/library/zlib.html) — 访问于 2026-12-10
4. [Python 标准库 hashlib（摘要与截断比较）](https://docs.python.org/3/library/hashlib.html) — 访问于 2026-12-10
5. [crcmod（自定义 poly/init/refin/xorout 的 Python 实现）](https://pypi.org/project/crcmod/) — 访问于 2026-12-10
6. [rizin（`-w` 写回与 `wx` 十六进制补丁）](https://rizin.re/) — 访问于 2026-12-10
