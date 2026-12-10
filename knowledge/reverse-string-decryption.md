---
title: "CTF Reverse - 运行时字符串解密：从静态密文到明文恢复"
categories: ["reverse"]
topics:
  - "字符串加密"
  - "解密桩识别"
  - "自动化 dump"
  - "密钥恢复"
signals:
  - ".rodata 里成片高熵数据，长度都是 16 的倍数"
  - "初始化函数里出现 xor byte ptr [rax+i], cl 之类的逐字节循环"
  - "静态 strings 抓不到敏感串，gdb 断下来时内存里却有明文"
  - "程序启动后堆上出现 flag{ 或 URL 片段"
  - "符号表残留 decrypt/decode/rc4/xtea 之类名字"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 运行时字符串解密：从静态密文到明文恢复

> **适用版本**：glibc 2.31–2.40、MSVC 2019–2022、Android NDK r25–r27；GDB 13+、Frida 16.x、rizin 0.6.x、binwalk 2.3.x、Unicorn 2.x
> **最后更新**：2026-12-10
> **覆盖**：密文定位、解密桩的静态与动态识别、RC4/TEA/AES/Base64 特征、gdb/Frida/Unicorn 三条 dump 路线、密钥恢复与多层延迟解密
> **参考**：GDB 与 Frida 官方文档、FIPS-197、RFC 4648、TEA 原始论文，共 6 条，见文末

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

二进制里所有可读字符串都被加密时，静态 `strings` 会干净得像被洗过，但程序运行时总要消费明文——解密一定发生在某个可观测的时刻。这类题的核心判据是"静态密文与动态明文之间的时间差"：抓住时间差，就能从几万行反汇编里筛出那一小段解密桩。

**信号一：`.rodata` 成片高熵且长度整齐**：`objdump -s -j .rodata ./chall` 看到大段没有 ASCII 对照的十六进制，且这些块长度是 16 的倍数（分组密码）或与某个数组长度严格相等（流密码等长），基本可直接判定是密文表。再用 `binwalk -E` 看熵图，正常字符串区约 4–5 bits/byte，密文区逼近 8。

**信号二：初始化函数里就有异或循环**：`readelf -d ./chall | grep INIT_ARRAY` 非空，或 Android 的 `JNI_OnLoad`、Windows 的 `DllMain` 里出现 `xor byte ptr [rax+i], cl` 这类"取一字节、异或、写回、自增、比较"的五段式循环，说明解密在 `main` 之前就跑完了。这种桩的反汇编形态高度固定：`movzx` 取字节、`xor` 混入密钥、`mov [mem]` 写回、`inc` 自增、`cmp/jb` 回边。

**信号三：静态与动态对不上**：`strings -a -n 6 ./chall` 抓不到 `flag`/`http`，但 `gdb` 在 `main` 断下来后 `x/s $rdi` 或 `find` 能直接读到明文。这个"静态无、动态有"的落差本身就是解密已经发生的证据，不用等找到解密函数。

**信号四：堆上的明文残渣**：程序跑过一轮后 `gcore` 或扫 `/proc/<pid>/mem`，能在堆区翻出 `flag{` 开头或 URL 片段。出现这种情况说明明文生命周期很短，必须在消费点抓而不是在解密点抓。

边界也要先划清：`strings` 直接就能读出 `flag{` 的题不属于这一类，去读静态逻辑；整体被 UPX/Themida 加壳的先脱壳，壳的数据段也会呈现高熵；如果是 base64 硬编码在代码里的伪加密，静态解码即可，不必开调试器。本文只覆盖"密文在文件里、明文只在运行时出现"这一种形态。

Triage 顺序（命中即停）：

```bash
readelf -SW ./chall | grep -E 'rodata|data|init'   # 段大小、可写性、初始化数组
objdump -s -j .rodata ./chall | head -40           # 高熵块 + ASCII 对照
strings -a -n 6 ./chall | grep -iE 'flag|http|decrypt|rc4|xtea|base64'
binwalk -E ./chall                                 # 熵图，定位密文区边界
objdump -d ./chall | grep -cE 'xor.*%al'           # 异或循环密度粗估
```

## 核心知识点

### 1. 解密桩的静态识别：循环形态与执行时机

解密桩的共同骨架是"一个长度已知的循环 + 一次内存写回"。按循环体里的运算分四类，每类的判据不同：单字节 XOR 只有一个 `xor` 且另一操作数是循环不变量或 `imm8`；加减常量表现为 `add byte ptr [reg+idx], imm8`，常与 `lea`/`sub` 成对出现，全程无 `xor`；表驱动则在循环里多一条 `movzx eax, byte ptr [table+rax]` 的二次索引，本质是查置换表。

| 模式 | 汇编特征 | 判据 |
| --- | --- | --- |
| 单字节 XOR | `xor al, dl` 后紧跟 `mov [rbx+rcx], al` | 密钥在循环外只加载一次 |
| 加减常量 | `add byte [rax+rcx], 0xNN` | 无 `xor`，常量以 `imm8` 出现 |
| 多字节循环密钥 | `xor al, [key + rdx]` 且 `rdx` 每轮自增 | `rdx` 对密钥长度取模 |
| 表驱动 | `movzx eax, [tab+rax]` 两次索引 | 表长 64/256，首字节决定算法 |

执行时机决定你该在哪里下断。ELF 走 `.init_array`（`__attribute__((constructor))`、C++ 全局对象）早于 `main`；PE 走 `DllMain(DLL_PROCESS_ATTACH)` 或 TLS 回调，比 `main` 还早；Android 走 `JNI_OnLoad`，`System.loadLibrary` 后立刻执行。判据是密文所在段与写回目标是否同一块内存，以及该函数是否在 `main` 之前被调用。

### 2. 常见算法与识别特征

先认常量，再读代码，能把定位时间从半小时压到两分钟。四个字节序列足以覆盖多数赛题：

```text
RC4   : 循环 256 次填 S[i]=i，swap 三条指令，两次 & 0xff
TEA   : delta = 0x9E3779B9，小端存为 B9 79 37 9E，32 轮 sum += delta
AES   : S 盒首字节 0x63，前 8 字节 63 7C 77 7B F2 6B 6F C5
Base64: 字母表 ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/
```

RC4 的 KSA 是 `j = (j + S[i] + key[i % len]) & 0xff` 后交换 `S[i]`/`S[j]`，PRGA 每字节再做一次交换并取 `S[(S[i]+S[j]) & 0xff]`；密文长度严格等于明文长度，这是它与分组密码最省事的区分点。TEA/XTEA 的 `delta` 就是黄金分割常数 `floor(2^32/φ)`，XTEA 的轮函数里 `(v0<<4)+k0`、`v0+sum`、`(v0>>5)+k1` 三段异或，`>>5` 与 `<<4` 的移位对是显著特征。

AES 认 S 盒起步的 `0x63` 与轮常量 `01 02 04 08 10 20 40 80 1B 36`（`0x1B` 来自 GF(2^8) 的 xtime 约简）；密文长度是 16 的倍数且最后一轮没有 MixColumns。Base64 认 64 字节字母表与 `=` 填充，自定义表只改第 62/63 位（标准是 `+`/`/`，即 `0x2B`/`0x2F`），把字母表 dump 出来和标准表比对，差异位置就是变体点。

再补两条省事的判据：AES 的密钥长度几乎总是 16 或 32（AES-128/256），`.rodata` 里紧邻密文的 16/32 字节高熵块优先当 key 试；AES 若是 ECB 模式，相同明文分组在密文里会重复出现，用 `xxd` 数一遍 16 字节块的重复率就能判模式，CBC 则看不到这种重复。

### 3. 动态 dump 三法

**在解密函数返回处断点**：最直接。定位写回循环后的那条 `ret`，断下来后按 x86-64 SysV 取 `$rax`（返回值即明文指针），ARM64 取 `$x0`。窗口期很短，若后面还有一层处理，`ret` 处拿到的可能只是中间态。

**在 libc 消费点下断**：`memcmp`/`strcmp`/`strlen`/`printf` 是明文的必经之路，断在 PLT 桩（`break memcmp@plt`）比断实现更稳，命中后 `$rdi`/`$rsi` 就是缓冲区。缺点是命中次数多，要加条件（`break memcmp if $rdx > 8`）或用 `commands` 过滤。

**整体 dump 后 carve**：`gcore <pid>` 或读 `/proc/<pid>/mem` 拿全量镜像，再按 `flag{`、`http`、可打印比例切出候选块；gdb 里可直接 `find 0x400000, 0x600000, "flag{"`。适合明文存活时间极短、断点又插不进去的场景。

三法要互相印证：单靠一种容易拿到未解密的中间缓冲或已清零的残骸。判据是同一段明文在"解密返回处"和"消费点"两次读到的字节完全一致。

断点位置比断点数量重要：优先选"写回循环结束、明文第一次被读之前"的那几条指令，通常就是函数尾部的 `ret` 或紧接着的 `call memcpy`；多线程目标要加 `set scheduler-locking on`，否则断点可能在别的线程命中，`$rax` 与当前密文毫无关系。

### 4. 密钥恢复

密钥来源决定恢复路线，先归类再动手。**常量表**：`.rodata` 里 16/32 字节的高熵块常常紧邻密文，直接取来当 key 试；**运行时输入**：`argv`、`getenv`、`read` 的字节参与派生，要跟数据流；**机器相关**：CPUID、MAC、`/etc/machine-id`、Android 的 `Build.FINGERPRINT`，本地复现时得伪造同样的值；**输入派生**：key 由用户输入 hash 而来，此时题目重心在输入约束而非解密。

已知明文攻击在这类题里命中率最高：密文里几乎必然含 `flag{`、`http://`、`This program`、`GLIBC_2.`。单字节 XOR 直接拿已知明文异或出 key；多字节重复密钥按位置对齐，每个位置独立解出 1 字节；分组密码则只能靠算法本身还原。

爆破只对单字节或极短密钥有意义，判据用可打印字符比例（>0.9）加 `flag{` 前缀双条件，避免误报。若发现密钥与数据在内存上重叠（自密钥、链式 XOR），先确认 `key[i]` 取的是原文还是已解密字节，否则整条链都会算错。

爆破前先估成本：单字节 256 次在 Python 里秒出；RC4 想反推 key 得先取到前 256 字节 keystream（用已知明文异或即得），key 短时还能在 KSA 上爆，key 长就基本无解；TEA 的 128 位 key 没有已知明文可解的闭式，赛题基本会把 key 写成常量或由输入派生。因此"密钥恢复"在实战里八成是"找到密钥在哪"，而不是"算出来"。

### 5. 自动化脚本

**gdb Python** 适合离线批量：继承 `gdb.Breakpoint` 并让 `stop()` 返回 `False`，就能在不中断程序的前提下每次命中都落盘；`dump binary memory FILE START END` 的 `END` 是排他上界，写成长度会多读。`gdb.selected_inferior().read_memory(addr, n).tobytes()` 比解析 `x` 的输出干净得多。

**Frida** 适合 Android 与带反调试的目标：`Interceptor.attach(base.add(off), {onEnter, onLeave})`，在 `onEnter` 存下出参指针，在 `onLeave` 用 `hexdump(ptr, {length: 64, ansi: false})` 打印，再 `Memory.readUtf8String` 取字符串。它不靠调试器附加进程，对 `TracerPid` 自检与 `mprotect` 监控的耐受度比 gdb 高。

**Unicorn** 适合把解密函数从二进制里"抠"出来离线跑：`uc.mem_map` 映射代码与数据、`uc.mem_write` 写入密文、`emu_start(base, base+size)` 执行、`uc.mem_read` 取回结果。难点是外部调用，遇到 `memcpy`/`malloc` 要么 hook `UC_HOOK_CODE` 打桩，要么把相关 GOT 项改写成自实现的地址。三条路线的输出必须逐字节一致才算还原成功。

三条路线各有边界：gdb Python 里 `dump binary memory` 的地址参数可以写表达式，但 `parse_and_eval` 返回的 `Value` 要先 `int()` 再拼进去；Frida 对已被内联或去符号的函数无能为力，动手前用 `Module.enumerateSymbols`/`Module.findExportByName` 确认目标真实存在；Unicorn 用 `UC_HOOK_MEM_READ` 在解密读 key 时打印来源地址，比事后猜密钥稳得多，代价是要把依赖的 libc 调用逐个打桩。

### 6. 多层与延迟解密

**首次使用时解密**：`if (!done) { decrypt(); done = 1; }`，密文落在 `.data`（可写）而不是 `.rodata`，因为要原地改；这一条也是"`.data` 里出现高熵块"的解释。

**按索引惰性解**：`get(i)` 时才解 `buf[i]`，只解被访问到的部分。此时断点只能拿到零散字节，必须驱动程序走完全部分支——用 fuzz 灌输入，或 hook 索引函数把所有下标跑一遍。

**反 dump 的用完即清**：解密后立刻 `memset(buf, 0, len)`，或把它改成只读/不可访问（`mprotect`、`VirtualProtect`）甚至直接 `munmap` 掉，有的还会 `mlock` 防换出。对策是把抓取点前移到消费点（`memcmp`/`printf` 入口），那是明文唯一必然存在的瞬间。

**多层套娃**：base64 → RC4 → 单字节 XOR 是常见三层。每层长度特征不同，base64 后长度是 4 的倍数、RC4 前后等长、XOR 不变长；dump 出的明文若仍含大量非打印字节，说明还有一层没剥。

层数判断先看长度与字符集，比肉眼猜快：

| 层 | 长度特征 | 判据 |
| --- | --- | --- |
| Base64 | 4 的倍数，尾部常有 `=` | 字符集封闭在 64 字节字母表内 |
| RC4 | 与下层明文等长 | 无填充、无分组边界 |
| 单字节 XOR | 长度不变 | 换一个字节后整段可打印比例 >0.9 |
| AES/分组 | 16 的倍数 | 末尾常见零填充或 PKCS#7 填充，块间有重复 |

## 攻击链与解题流程

### Step 1：确认密文在哪、谁在解它

**目的**：把"可疑的高熵块"钉成"确定的密文表"，并找到引用它的函数。
**命令**：`readelf -SW ./chall | grep -E 'rodata|data'`；`objdump -s -j .rodata ./chall | head -40`；`strings -a -n 6 ./chall`；在 Ghidra/IDA 里对密文首地址按 `x` 看交叉引用。
**失败分支**：`.rodata` 干净、`strings` 直接出明文，说明本题不加密字符串，转通用静态分析；符号被 strip 则改用 `objdump -d` 搜 `xor` 循环密度。

### Step 2：静态还原算法与密钥

**目的**：确定算法族与密钥来源，决定是直接算还是必须动态抓。
**命令**：`rizin -A -q -c '/x 9e3779b9' ./chall` 搜 TEA delta；`rizin -A -q -c '/x 637c777b' ./chall` 搜 AES S 盒；`objdump -d --no-show-raw-insn ./chall | grep -B4 -A6 'xor.*%al'` 看循环上下文。
**失败分支**：常量一个都搜不到，说明密钥在运行时生成（argv/env/机器码），跳到 Step 3 动态抓；若只有表驱动而无明显常量，先把那张表 dump 出来当 S 盒用。

### Step 3：在解密返回处断点 dump

**目的**：拿到第一手明文，验证静态推断。
**命令**：`gdb -q ./chall`，`starti` 后 `info proc mappings` 取基址，`b *<base+0x11f0>`，命中后 `finish`、`x/64bx $rax`、`dump binary memory dec.bin $rax $rax+0x40`。
**失败分支**：断点永不命中，多半是 PIE 下硬编码了文件偏移，换成基址加偏移；或解密在 `main` 之前完成，改断 `__libc_start_main` 与 `init_array` 里的函数指针。

### Step 4：在消费点交叉验证

**目的**：排除"抓到的只是中间态"，确认明文完整且未被截断。
**命令**：`b memcmp`、`b strlen`、`b printf`，命中后 `x/s $rdi`、`x/32bx $rsi`；命中过多时加条件 `b memcmp if $rdx > 8` 或用 `commands` 自动打印后 `continue`。
**失败分支**：消费点读到的是空串或全零，说明之前已被 `memset` 清过，把抓取点再往前挪到解密刚写完的那条指令之后。

### Step 5：脚本化批量导出并还原

**目的**：把逐次手工断点变成一次跑完，处理惰性解密与多层套娃。
**命令**：gdb Python 断点脚本批量落盘；Android 目标改用 Frida hook；需要离线重放时用 Unicorn 把解密函数抠出来跑；导出后 `xxd dec.bin`、按 `\x00` 切分候选串。
**失败分支**：导出内容仍含非打印字节，说明还有一层（先试 base64 再试单字节 XOR）；长度明显短于预期，检查 `dump binary memory` 的上界是否写成了长度。

## 常见变体与绕过

- **构造函数里解密并原址清零**：`.init_array`/`DllMain` 解完就 `memset` 密文区，静态只能看到高熵块；对策是把断点下在 `__libc_start_main` 之前，或在 `main` 入口直接扫栈与 `.data`。
- **按索引惰性解密**：只解被访问的字节，断点拿到的永远不完整；对策是 hook 索引函数把所有下标跑一遍，或用符号执行约束驱动。
- **密文分块加置换**：块序被打乱（存了一个 256 字节的置换表），解出来的明文顺序是错的；先 dump 置换表再逆排列，别急着怀疑密钥。
- **密钥来自机器指纹**：`cpuid`、MAC、`machine-id`、`Build.FINGERPRINT` 参与密钥派生，换机器就解不出；对策是 patch 掉取值点喂固定值，或在同一环境里跑。
- **多层套娃**：base64 → RC4 → XOR 三层，每层都留了长度线索；按 4 的倍数、等长、可打印比例逐层判断，别一次性硬猜。
- **反 dump 组合拳**：`mprotect(PROT_NONE)` + 用完清零 + `mlock`，断在解密后必崩；把抓取点前移到 `memcmp`/`printf` 的入口。
- **表驱动替换而非运算**：循环体里只有两次查表，没有 `xor`，容易被误判成"数据搬运"；看表长（64/256）与表首字节，基本能认出 Base64 或自定义 S 盒。
- **字符串拆散存放**：每个字符单独常量、运行时拼进栈缓冲，`strings` 只会看到碎片；在拼接点（`strcat`/`sprintf`）下断最省事。

## 工具与脚本模板

第一段是 gdb 的 `commands` 自动化工位：先 `starti` 拿基址，再按基址加偏移下断，命中即落盘并继续跑，适合解密函数被调用多次的场景。

    gdb -q ./chall
    (gdb) set pagination off
    (gdb) starti
    (gdb) info proc mappings            # 取 PIE 基址，后续地址都要加它
    (gdb) b *0x5555554011f0
    (gdb) commands
    > silent
    > dump binary memory dec.bin $rax $rax+0x40
    > x/64bx $rax
    > continue
    > end
    (gdb) run

第二段是 gdb Python：`stop()` 返回 `False` 表示不中断，用来在循环里反复抓取；`read_memory` 直接拿字节，不经过 `x` 的文本格式化。

    import gdb
    class DumpRet(gdb.Breakpoint):
        def stop(self):
            buf = int(gdb.parse_and_eval("$rax"))
            n = int(gdb.parse_and_eval("$rdx")) or 0x40
            data = gdb.selected_inferior().read_memory(buf, n).tobytes()
            open("dec.bin", "ab").write(data)
            return False          # 不中断，继续跑
    DumpRet("*0x4011f0")
    gdb.execute("run")

第三段是 Frida：`onEnter` 存出参指针、`onLeave` 打印，`hexdump` 的 `ansi: false` 保证输出可重定向到文件。

    const base = Module.findBaseAddress("libnative.so");
    Interceptor.attach(base.add(0x1a2c), {
      onEnter(args) { this.out = args[0]; },      // 出参缓冲区
      onLeave(ret) {
        console.log(hexdump(this.out, { length: 64, ansi: false }));
        console.log(Memory.readUtf8String(this.out));
      }
    });

第四段是静态侧的三件套：`objdump` 出十六进制与 ASCII 对照，`rizin` 按字节串搜常量，`binwalk` 出熵图定位密文区边界。

    objdump -s -j .rodata ./chall | head -40        # 十六进制 + ASCII 对照
    objdump -s -j .data ./chall | grep -i 'flag'    # 可写段里的残留
    rizin -A -q -c '/x 9e3779b9' ./chall            # TEA delta
    rizin -A -q -c '/x 637c777b' ./chall            # AES S 盒首 4 字节
    binwalk -E ./chall                              # 熵图
    binwalk -e ./chall                              # 递归抽取内嵌数据

第五段是 Unicorn 离线重放：把解密函数抠成一段 blob 映射到 `0x400000`，密文放 `0x600000` 当第一个参数传进去，跑完直接读回缓冲区，全程不依赖原进程与反调试。

    import unicorn, unicorn.x86_const as x86
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    for base, size in ((0x400000, 0x1000), (0x600000, 0x1000), (0x700000, 0x2000)):
        uc.mem_map(base, size)
    blob = open("cipher.bin", "rb").read()
    uc.mem_write(0x400000, open("stub.bin", "rb").read())    # 抠出的解密函数
    uc.mem_write(0x600000, blob)                             # 密文放数据段
    uc.reg_write(x86.UC_X86_REG_RDI, 0x600000)               # 第 1 参数：缓冲区
    uc.reg_write(x86.UC_X86_REG_RSI, len(blob))              # 第 2 参数：长度
    uc.reg_write(x86.UC_X86_REG_RSP, 0x700000 + 0x1000)      # 栈顶
    uc.emu_start(0x400000, 0x401000)                         # 跑到映射末尾
    print(uc.mem_read(0x600000, 0x40).hex())

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 断点命中但 `$rax` 只有 0x10 之类的小值 | 断在了解密循环内部，`rax` 还是计数器 | 断在 `ret` 上或先 `finish`，按 ABI 取返回值 |
| dump 出的文件尾部全是 `00` | `dump binary memory` 的 END 写成了长度 | END 是排他上界，写成 `START+LEN` |
| 静态 `strings` 干净、动态也断不到 | 解密在 `init_array`/`DllMain`，早于 `main` | 在 `__libc_start_main` 之前下断，或直接 `starti` |
| 抓到的明文一读就崩或全是乱码 | 缓冲区尚未解密完，或已被 `memset` 清零 | 在 `memcmp`/`printf` 消费点抓 |
| PIE 下断点地址永远不命中 | 硬编码了文件偏移而非运行时地址 | `starti` 加 `info proc mappings` 取基址相加 |
| XOR 循环跑过但密文区没变 | 写回目标是栈或堆副本，`.rodata` 只读 | 顺着 `memcpy` 的去向找可写副本 |

## 进阶方向

- **符号执行驱动惰性解密**：把索引函数与解密桩建模给 angr，让它自动求出能覆盖全部下标的输入，补齐手工断点抓不全的字节。
- **污点追踪密钥来源**：用 Triton 从密文写回点反向污点回溯到 `argv`/`getenv`/`cpuid`，把"密钥从哪来"变成可自动回答的问题。
- **插件化桩识别**：给 IDA 或 Ghidra 写 pass，匹配"单内存写 + 循环 + 常量表引用"的函数签名，批量标出所有解密桩。
- **硬件断点追清除时机**：对可疑缓冲区下 `watch` 写断点，看谁在解密后第一个把它清零，比读反汇编快。
- **移动端通用 hook**：Android 上 hook `RegisterNatives` 与 `JNI_OnLoad`，把 native 层字符串加密的解密结果统一导出，适合 App 类赛题。
- **特征库沉淀**：把见过的解密桩编译成 YARA 或 FLIRT 签名，下次遇到同族样本直接命中。

## 参考来源

- [GDB 官方文档（断点、`dump binary memory`、Python API）](https://sourceware.org/gdb/current/onlinedocs/gdb/) — 访问于 2026-12-10
- [Frida 官方文档（Interceptor、Memory、hexdump）](https://frida.re/docs/home/) — 访问于 2026-12-10
- [rizin 官方文档（`-A` 分析、`/x` 字节搜索）](https://rizin.re/) — 访问于 2026-12-10
- [binwalk（熵分析与固件抽取）](https://github.com/ReFirmLabs/binwalk) — 访问于 2026-12-10
- [FIPS-197：AES 标准（S 盒与轮常量）](https://csrc.nist.gov/pubs/fips/197/final) — 访问于 2026-12-10
- [RFC 4648：Base16/32/64 编码（字母表与填充）](https://www.rfc-editor.org/rfc/rfc4648) — 访问于 2026-12-10
