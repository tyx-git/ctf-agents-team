---
title: "CTF Reverse - 嵌入式固件：静态链接库与符号恢复"
categories: ["reverse"]
topics:
  - "静态链接"
  - "符号恢复"
  - "库识别"
  - "跨架构"
signals:
  - "`readelf -SW` 只剩 .text/.rodata/.data/.bss，没有 .symtab；`readelf -h` 的 Machine 是 MIPS 或 ARM、Class 是 ELF32"
  - "`strings -a` 命中 uClibc、musl、BusyBox、OpenSSL 1.0.2、libcurl/7、deflate 1.2.11 一类库版本串"
  - "函数序言是固定字节序列，如 MIPS 小端的 e0 ff bd 27（addiu sp,sp,-0x20）、Thumb 的 10 b5（push {r4,lr} 的半字 0xB510）"
  - "Entry point 指向的函数没有名字，反汇编里却把参数装进 a0/r0 后 jal/bl 到 __uClibc_main 或 __libc_start_main"
  - "满屏 jalr t9、lw v0,xxx(gp) 或 ldr pc,[pc,#imm] 的间接调用与跳板，符号表里对应的名字全空"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 嵌入式固件：静态链接库与符号恢复

> **适用版本**：uClibc-ng 1.0.x、musl 1.1/1.2、glibc 2.2x–2.3x、BusyBox 1.2x–1.3x、OpenSSL 1.0.2/1.1.1、binutils 2.3x–2.4x、Ghidra 10.x–11.x、IDA 7.x–9.x、qemu-user 6.x–9.x
> **最后更新**：2026-12-10
> **覆盖**：裸机与 uClibc/musl 固件里被 strip 的 ELF 如何判断静态链接形态、恢复库函数名、识别库版本、并按 MIPS/ARM 架构差异完成还原与验证
> **参考**：uClibc-ng 与 musl 启动源码、BusyBox applet 机制、Ghidra Function ID 与 IDA FLAIR 文档、MIPS/ARM 架构手册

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

**信号一：段表干净得可疑。** `readelf -SW` 只列出 `.text`、`.rodata`、`.data`、`.bss`，`readelf -s` 返回空表，说明链接时带了 `-s` 或事后被 `strip` 过。此时 `readelf -h` 里的 `Machine`（MIPS/ARM）、`Class`（ELF32）、`Data`（2's complement, little endian）就是最可靠的架构线索，先把它记下来再谈别的。

**信号二：库的版本串没被抹掉。** 静态链接会把库的 `.rodata` 整段搬进可执行文件，`strings -a` 往往还能捞到 `uClibc`、`musl libc`、`BusyBox v1.3x`、`OpenSSL 1.0.2k`、`libcurl/7.x`、`deflate 1.2.11 Copyright`。这些串比符号表更值钱，直接决定该准备哪一版签名库。

**信号三：入口不是 main。** `readelf -h` 的 `Entry point` 落在一个没有名字的函数上，它先把 `main` 的地址放进 `$a0`（MIPS）或 `r0`（ARM），再 `jal`/`bl` 到 `__uClibc_main`、`__libc_start_main`。`main` 本身在符号表里不存在，只能从这个传参点顺着调用边反推。

**信号四：调用图里全是跳板。** MIPS 的 `jalr $t9` 与 `lw $t9, %call16(...)($gp)`、ARM 的 `ldr pc, [pc, #imm]`、Thumb 的 32 位 `bl` 对，都是 PIC 静态链接的间接调用形式。它们指向的多半是库函数，本题逻辑藏在这些跳板后面。

Triage 四条跑完，先回答"该不该做符号恢复、签名从哪一版取"，再决定要不要上模拟器：

    file ./firmware_bin; readelf -hW ./firmware_bin | grep -E 'Class|Data|Machine|Entry'
    readelf -SW ./firmware_bin | grep -E 'symtab|text|rodata|init_array'
    strings -a ./firmware_bin | grep -m8 -E 'uClibc|musl|BusyBox|OpenSSL|libcurl|deflate'
    objdump -d ./firmware_bin | head -40

    判读：.symtab 为空而 .init_array 有内容 → 静态链接的 libc 启动代码还在
    判读：串里有 uClibc 或 __uClibc_main → 走 uClibc 系列签名，别拿 glibc 的硬套
    判读：入口前几条是 lui/addiu 装 a0 再 jal → 顺着这条链找 main

`objdump` 最好用交叉版（`mipsel-linux-gnu-objdump`、`arm-linux-gnueabi-objdump`），宿主机自带的那个多半不认这两种架构；没有交叉工具链时用 `llvm-objdump --triple=mipsel` 顶上。

## 核心知识点

### 1. 静态链接形态：库函数就长在 .text 里

非 PIE 的静态可执行文件没有 `.plt`、`.interp`、`.dynamic`，所有 libc 函数体被复制进 `.text`，`printf`、`strlen`、`memcpy` 都以普通函数的形式存在；PIC 静态链接下外部调用仍走 `.got`，但重定位在链接期就解析完了。下面这段是 o32 的传参示意，寄存器顺序以目标 crt1 的实际反汇编为准。

- 启动链固定：`_start` → `__libc_start_main`（glibc/musl）或 `__uClibc_main`（uClibc）。前者的参数是 `(main, argc, argv, init, fini, rtld_fini, stack_end)`，uClibc 版是 `(main, argc, argv, app_init, app_fini, rtld_fini, stack_end)`；无论哪种，第一个参数永远是 `main`。
- glibc 2.34 之前，`_start` 会把 `__libc_csu_init`/`__libc_csu_fini` 一并传进去：前者先调 `_init` 再顺序遍历 `.init_array`，后者倒序遍历 `.fini_array`；2.34 起换成 `__libc_start_call_main`，这两个符号消失，其有无本身就是版本指纹。
- `atexit` 不是静态表：`__exit_funcs` 是一条在堆上增长的 `exit_function_list` 链表，`atexit`/`__cxa_atexit` 往里挂节点，`__run_exit_handlers` 逆序执行；而 `.init_array` 是链接期就定死的函数指针数组，两者别混。
- 判据：`readelf -x .init_array` 能读出若干 4 字节地址，逐个反汇编都是短函数；`__libc_csu_init` 的循环体里能看到 `call [reg+index*8]` 配 `add index, 1`。

```asm
_start:
    la    $a0, main               # 参数 1 = main
    lw    $a1, 0($sp)             # argc
    addiu $a2, $sp, 4             # argv
    la    $t9, __uClibc_main
    jalr  $t9                     # 延迟槽里常是 nop
```

### 2. 符号恢复：把 sub_XXXX 换成库名

剥符号后能依靠的信息只剩"字节形态 + 字符串 + 调用图"，恢复顺序应当是"先套签名，再按字符串 xref 手工补，最后按序言模式修边界"。

- FLIRT：从同版本 `libc.a` 生成 `.pat`/`.sig`，靠"前缀字节模式 + 通配位图 + 尾部校验"认领函数；MIPS/ARM 的静态库都能签，前提是编译器版本、优化级别、端序、ABI 四者一致。
- Ghidra FunctionID：`fid -create lib.a lib.fidb` 造库，CodeBrowser 里用 `File → Parse File By FID` 套用；Ghidra 自带一批常见库的 fidb，uClibc 与 MIPS 版 musl 通常需要自己造。
- rizin/radare2 的 `zignatures`：`zign` 命令族，从带符号样本生成再套到剥符号目标上；特征含函数字节与图结构，容错比 FLIRT 宽，适合"同一框架、不同编译选项"的批量题。
- BinDiff/Diaphora：拿一道已命名的旧题当 reference，把名字迁移到新题；同一出题人的固件往往连库版本都没换。
- 字符串 xref 反推：`strerror` 的错误串表、`printf` 的格式串（`%s: %d\n`）、`/etc/passwd` 这类路径串都是强锚点；顺着引用能一路摸到 `vfprintf`、`fopen` 这些库函数。
- 序言/尾声模式：MIPS 以 `addiu $sp, -N` 开头、以 `lw $ra; jr $ra; addiu $sp` 结尾；ARM 以 `push {.., lr}` 开头、`pop {.., pc}` 结尾；按这两个模式重扫，可修复被反汇编器并错或切碎的函数边界。
- 判据：恢复后 `sub_XXXX` 数量明显下降，且新名字能在库的 `nm` 输出里逐条对上字节，而不是"看着像"。

    pcf  libc.a libc.pat
    sigmake libc.pat libc.sig      # 有冲突会写 libc.exc，改完重跑
    注：MIPS/ARM 必须用交叉工具链编出的 libc.a，且与目标同优化级别

### 3. 库版本识别：一条字符串只能算线索

版本判定的价值在于"决定用哪套签名、按哪套 ABI 读参数"，单凭一条字符串容易撞车，至少要有"版本串 + 该版本独有的函数形态"两条同向证据。

- glibc 与 uClibc 的 `printf` 差异：glibc 走 `_IO_file_xsputn` 与 `_IO_2_1_stdout_` 这套 FILE 结构；uClibc 用 `__stdout`、`__stdio_init` 和一层更薄的 `vfprintf`，符号命名体系完全不同。
- musl：`__libc_start_main` 存在但参数里没有 `init/fini`，并且有 `__stdio_exit`、`__stdout_FILE`、`__libc` 这些独有全局量；musl 的写路径更薄，`__stdout_write` 直接落到 write 系统调用，不像 glibc 那样经 `_IO_file_xsputn` 分层。
- BusyBox：`.rodata` 里有一大坨 NUL 分隔的 applet 名（`applet_names`），紧邻着与之一一对应的函数指针数组 `applet_main`；索引即 applet 编号，`busybox_main` 通过 `find_applet_by_name` 查表分发。
- OpenSSL：`SSLeay_version(0)` 返回版本串，常量 `OpenSSL 1.0.2k  26 Jan 2017` 常留在 `.rodata`；`SSLv3_method`、`ssl3_ciphers` 表是它区别于 mbedTLS/wolfSSL 的指纹。
- libcurl 与 zlib：`curl_version()` 返回的整串 `libcurl/7.68.0 OpenSSL/1.1.1` 就躺在 `.rodata`；zlib 的 `deflate 1.2.11 Copyright`、`inflate 1.2.11`，libpng 的 `libpng version 1.6.37`，连补丁号都直接给出。
- ARM 固件还有一层指纹：`.ARM.attributes` 段里的 `aeabi`、`Tag_CPU_arch`、`Tag_ABI_VFP_args` 能读出指令集（ARMv5TE/ARMv7-A/Thumb-2）与浮点 ABI，直接决定反汇编该选哪个处理器模块。
- BusyBox 的版本串通常长成 `BusyBox v1.35.0 (2022-01-01 12:00:00 UTC) multi-call binary.`，连编译时间一起给；被保留的 `CONFIG_` 串还能反推编译期的特性开关。
- 判据：版本串命中的同时，再找到一条该版本独有的实现特征（例如 musl 的 `__stdio_exit`），才敢定版并据此选签名。

### 4. 跨架构要点：调用约定决定读法

同一份源码在 MIPS 与 ARM 上的函数边界、参数位置、返回方式都不同，先认清"这是哪套约定"，再看指令，否则读三遍也读不通。

- MIPS o32：参数 `$a0–$a3`，返回 `$v0/$v1`，`$t0–$t9` 临时、`$s0–$s7` 被调者保存、`$ra` 返回地址、`$sp/$fp` 栈与帧、`$gp` 全局指针；第 5 个及以后的参数走栈，`printf` 的可变参数也从栈上取。
- PIC 调用：外部调用一律经 `$t9`，`jalr $t9` 之前先把目标装进 `$t9`；函数序言里 `lui $gp, %hi(_gp_disp); addiu $gp, $gp, %lo(_gp_disp); addu $gp, $gp, $t9` 三条建立 `$gp`，之后 `lw $v0, %got(sym)($gp)` 才成立。
- 延迟槽：`jal`/`jr`/分支之后的那条指令总会被执行；静态固件里常塞 `nop`，但也可能塞一条有用的 `move`，读反汇编时不能当它不存在。
- ARM：`bl` 是直接调用（`0xEB` 开头），长距离跳转用 veneer `ldr pc, [pc, #imm]` 加紧随其后的地址字；返回是 `bx lr`，小端落盘为 `1e ff 2f e1`；Thumb 下 `push {r4, lr}` 是半字 `0xB510`，落盘 `10 b5`。
- Thumb 混合：Thumb 函数地址是奇数（`st_value & 1`），`blx` 在两种状态间切换；Thumb 的 `bl` 展开成两条 16 位指令（首半字 `f0xx` 开头），按 32 位 ARM 解会整体错位。
- 大小端与压缩指令：MIPS 大端 `mips` 与小端 `mipsel` 字节序相反（`jr $ra` 是 `03 e0 00 08` 对 `08 00 e0 03`）；MIPS16/microMIPS 用 16 位压缩编码，靠 ELF `e_flags` 的 ASE 位区分，反汇编器不认就整段解成垃圾。

```text
MIPS  jr $ra            03 e0 00 08 (BE)   08 00 e0 03 (LE)
      addiu $sp,$sp,-0x20   27 bd ff e0 (BE)   e0 ff bd 27 (LE)
ARM   bx lr             1e ff 2f e1
Thumb push {r4,lr}      10 b5  （半字 0xB510，小端落盘）
```

### 5. 还原手段：跑起来比静态猜快

固件里大量逻辑依赖真实 libc 行为（`printf` 缓冲、`getenv`、`/proc` 读取），纯静态读容易在库函数边界上卡死；能跑就先跑，跑不动再退回函数级模拟。

- qemu-user：`qemu-mipsel -L ./rootfs ./bin` 指定 sysroot；纯静态固件其实不需要 `-L`，但 `-strace` 能看到它打开哪些文件、读哪份配置，`-g 1234` 起 gdb stub。
- gdb-multiarch：`set architecture mips:isa32r2`、`set endian little`，再 `target remote :1234`；`gef` 对 MIPS 的寄存器窗口支持有限，`$gp`、`$t9` 要手动看。
- Ghidra：处理器模块选 `MIPS32R2 (LE)` 或 `ARM:LE:32:v7`；裸固件用 `Raw Binary` 导入并手工填 base address，基址错一位，所有绝对地址引用全部错位。
- objdump 交叉参考：交叉 `objdump -d` 与 Ghidra 逐条对照，反编译说不通的地方以机器码为准；`objdump -t` 在剥符号目标上返回空表，这本身就是一条 triage 结论。
- unicorn：`UC_ARCH_MIPS` 加 `UC_MODE_MIPS32|UC_MODE_LITTLE_ENDIAN`，映射 `.text` 与栈，在 `UC_HOOK_CODE` 里记寄存器；注意延迟槽由引擎执行，别在 branch 指令上强行改 PC。
- qiling/angr：要跑完整 libc 调用（`printf`、`malloc`）时用 qiling 带 rootfs 更省事；angr 适合对单个校验函数做符号执行，不适合整固件。
- `-static` 与 `-static-pie` 要分清：后者入口仍是 `_start`，但 `readelf -d` 非空、取址统一走 GOT，模拟时必须先定好加载基址再灌内存，否则全局访问全错。

### 6. 常见题型：六类高频套路

嵌入式 reverse 的题眼通常不在算法，而在"库函数被替换"和"调用约定读错"这两件事上，先按题型归位能省一半时间。

- 剥符号固件里找校验函数：入口链 → 引用输入缓冲的函数 → 循环里逐字节异或或查表的那一个，通常就在 `main` 往下两三层。
- 库函数被改过：`strcmp` 永远返回 0、`memcmp` 永远相等，静态链接下你以为是库，其实是被 patch 过的；判据是字节模式与真库对不上。
- MIPS 下 `printf` 的 varargs 偏移：o32 里前 4 个整型参数在 `$a0–$a3`，第 5 个起在栈上，`va_list` 起点算错就读到垃圾；格式串里 `%s` 与 `%d` 的个数要与压栈顺序对齐。
- BusyBox applet 分发找后门：定位 `applet_names` 与 `applet_main` 两张表，按名字取索引，再看对应函数里有没有多余的 `system`/`execve` 调用。
- 加密函数判定：AES 看 S-box（`63 7C 77 7B`）与 `Te0` 表，RSA 看 `BN_mod_exp` 与 Montgomery 常数，先判断它用的是 OpenSSL 的哪一层 API，再决定逆算法还是直接 hook。
- 恢复出 `main` 仍读不懂：先确认基址与函数边界，再按"输入 → 变换 → 比较"三段切分，别一上来就逐条啃汇编。

## 攻击链与解题流程

### Step 1：定架构、端序、基址与入口

**目的**：把"这是什么文件、该用哪个反汇编器、代码从哪开始"三件事钉死，后面的所有判断都建立在这上面。

**命令**：`file ./bin`、`readelf -hW ./bin`、`readelf -SW ./bin`、`readelf -x .init_array ./bin`，再用 `objdump -d --start-address=<entry>` 看入口前 40 条。

**失败分支**：`file` 报 `data` 说明是裸镜像而非 ELF，改问出题人基址或用 Ghidra 的 `Raw Binary` 加常见基址（0x400000、0x80000000、0x10000）逐个试，直到字符串引用能对上。

### Step 2：让目标跑起来并抓行为

**目的**：拿到真实打开的文件、打印的字符串、崩溃点，这些信息比静态阅读更快定位主逻辑。

**命令**：`qemu-mipsel -L ./rootfs -strace ./bin`；需要断点就 `qemu-mipsel -g 1234 ./bin` 配 `gdb-multiarch -ex 'target remote :1234'`。

**失败分支**：报 `Invalid ELF image` 是架构或端序选错（`mips` 大端、`mipsel` 小端）；报 `No such file` 是动态加载器缺失，而静态固件不该出现这条，出现了就说明它其实没静态链接，回去重看 `.interp`。

### Step 3：套签名恢复库函数名

**目的**：把成百上千的 `sub_XXXX` 收敛成库名，让本题逻辑从噪声里浮出来。

**命令**：`pcf libc.a libc.pat && sigmake libc.pat libc.sig`；Ghidra 用 `fid -create libc.a libc.fidb` 后在 CodeBrowser 里套用；rizin 用 `zign -g` 生成、`zign -a` 套用。

**失败分支**：命中率低于 10% 就是库版本或优化级别不对，按 `strings` 里的版本串换一版 `libc.a` 重签；连试两轮不涨就停手，转 Step 4 的字符串 xref 手工命名。

### Step 4：从字符串 xref 反向锁定 main

**目的**：签名覆盖不到本题逻辑，得靠"谁引用了提示串、谁读了输入缓冲"把主函数圈出来。

**命令**：在 Ghidra 里对 `Enter`、`Wrong`、`flag{`、`%s` 做 `References → Show References to`；或用 rizin 的 `izz~flag` 加 `axt @ <addr>` 反查引用点。

**失败分支**：字符串全被加密时改看输入路径——`read`/`fgets`/`scanf` 的调用点在哪，谁把缓冲区传给下一个函数；MIPS 上注意 `$a0` 到 `$a3` 的装载顺序，别把参数看反。

### Step 5：验证还原结论并写 exp

**目的**：证明"这个函数就是校验函数"而不是"看起来像"，避免在错误假设上写脚本。

**命令**：在 unicorn 里单步跑该函数、把输入换成已知明文对；或 qemu 下 patch 掉校验后跑一遍看是否接受任意输入。

**失败分支**：模拟结果与真实运行不一致时，先查延迟槽与 `$gp` 初始化，再查栈上 varargs 的读取位置；两者都对还不对，就说明函数边界切错了，回 Step 3 重切。

## 常见变体与绕过

- **变体一：musl 静态固件**——`__libc_start_main` 同名但参数更少，且带 `__stdio_exit`、`__libc` 这类独有全局量；拿 glibc 签名去套必然零命中，要先按字符串确认是 musl。
- **变体二：uClibc 与 uClibc-ng 混用**——老 uClibc 的 `__uClibc_main` 参数个数与新版不同，`app_init/app_fini` 的位置会差一格；按入口处压栈的参数个数判断，别默认七个全在。
- **变体三：MIPS16/microMIPS 压缩指令**——反汇编器按 32 位解出来全是非法指令或成对错位，`e_flags` 的 ASE 位会明说；换支持压缩指令的处理器模块，或先按 16 位重新切函数。
- **变体四：Thumb/ARM 混合加 veneer**——`ldr pc, [pc, #imm]` 后面紧跟一个地址字，被当成指令解就全乱；看到近似随机四字节就按字面量读，并检查 `st_value` 的奇偶。
- **变体五：`--gc-sections` 裁过的库**——库函数被切成残片，签名只剩前半段；这类函数当"半库"处理，只信前缀命中的部分，别指望整函数识别。
- **变体六：LTO 把库函数内联进调用者**——`memcpy`、`strlen` 直接展开成几条指令，库里根本没有对应函数体；签不上是正常的，改按指令模式识别。
- **变体七：UPX 或自解压 stub 包过的固件**——入口是一段解压代码而非 `_start`，`.text` 熵值异常；先脱壳拿到干净镜像，再谈库识别。
- **变体八：BusyBox 表被改过的后门题**——`applet_names` 里的名字与 `applet_main` 的索引不再一一对应，多出来或挪位的那个就是后门；按 `find_applet_by_name` 的真实 stride 重算，别硬套原始索引。

## 工具与脚本模板

    # 1) 静态侦察：先定架构、端序、基址、入口
    file ./bin; readelf -hW ./bin
    readelf -SW ./bin | grep -E 'text|rodata|symtab|init_array|comment'
    objdump -t ./bin            # 剥符号时返回空，本身就是结论
    mipsel-linux-gnu-objdump -d ./bin | head -60

    # 2) 跑起来：用户态模拟与远程调试
    qemu-mipsel -L ./rootfs -strace ./bin
    qemu-mipsel -g 1234 ./bin &
    gdb-multiarch ./bin -ex 'set architecture mips:isa32r2' -ex 'target remote :1234'

    # 3) 反编译与签名
    #    Ghidra: 处理器 MIPS32R2 (LE) / ARM:LE:32:v7；File → Parse File By FID 套 libc.fidb
    fid -create libc.a libc.fidb
    rizin -e anal.hasnext=true -A ./bin      # hasnext 让分析跨过数据区继续找函数
    bindiff ./old.BinExport ./new.BinExport  # 跨固件版本对函数做差分

    # 4) FLIRT 生成链（MIPS/ARM 用交叉工具链编出的 libc.a）
    pcf libc.a libc.pat
    sigmake libc.pat libc.sig               # 冲突写 libc.exc，'+' 保留 '-' 排除

    # 5) unicorn 函数级模拟骨架
    from unicorn import *
    from unicorn.mips_const import *
    mu = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 + UC_MODE_LITTLE_ENDIAN)
    mu.mem_map(0x400000, 0x200000); mu.mem_write(0x400000, open('bin','rb').read())
    mu.reg_write(UC_MIPS_REG_SP, 0x5FF000); mu.reg_write(UC_MIPS_REG_A0, 0x500000)
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: print(hex(a)))
    mu.emu_start(0x400100, 0x401000)

    交付前自查
    1) 架构与端序和 readelf -h 一致      2) 基址与入口对得上第一条指令
    3) 库版本串与所用签名版本一致        4) 抽样 5 个新命名函数与库字节核对
    5) 校验函数已在模拟器里验证过         6) 结论写清"哪些是猜的、哪些验过"

## 易错点与验证

| 现象 | 原因 | 对策 |
|------|------|------|
| `qemu-mipsel` 报 `Invalid ELF image for this architecture` | 端序或位数选错，`mips` 是大端、`mipsel` 是小端 | `readelf -h` 看 `Data` 与 `Class`，换对应 `qemu-*` 前缀 |
| `readelf -s` 空表但反编译有一片 `FUN_` | `.symtab` 被 strip，文件本身没坏 | 走签名与字符串 xref 路线，别反复怀疑文件损坏 |
| 反汇编成对错位、`jr $ra` 解不出来 | MIPS16/microMIPS 或 Thumb 被按 32 位解码 | 看 `e_flags` 的 ASE 位与 `st_value` 奇偶，换处理器模块 |
| `jalr $t9` 的目标显示为 0 或垃圾 | `$gp`/`$t9` 未初始化，缺 PIC 序言 | 在入口手工设 `$gp`，或 qemu 跑起来读真实寄存器 |
| 套完 FLIRT 命中率接近 0 | 库版本、ABI、优化级别、端序任一不符 | 用同版本 `libc.a` 同 flag 重生成，先 `nm` 验证符号存在 |
| `printf` 输出乱码或参数全错位 | MIPS o32 的 varargs 从栈上取，前 4 个在 `$a0–$a3` | 核对 `va_list` 起点与格式串顺序，必要时手动压栈模拟 |

验证要点：任何一条"这是 `strcmp`""这是 `main`"的结论，都要落到可比对的东西上——新名字与库成员的字节逐条对得上，或模拟器里换了输入后行为随之改变。另注意"命名正确"与"命名有用"是两回事：把 800 个 `sub_*` 变成 800 个 `libc.a::*` 但主逻辑仍读不懂，说明版本对了而重点没放对，该回去找引用输入缓冲的那几个函数。

## 进阶方向

- 用 Qiling 把整段固件启动流程跑在用户态，配 hook 记录每一次库调用，直接得到动态调用表。
- 自建 MIPS/ARM 的签名库，按"libc 家族 + 版本 + ABI"归档，配套脚本从 `.a` 自动生成并跑回归。
- 把 `applet_main` 表恢复脚本化：自动定位 NUL 串块、找等长指针数组、再用交叉引用验证，几分钟出后门结论。
- 研究 MIPS16/microMIPS 的反汇编修复，写脚本重切函数并重建调用图。
- 用 BinDiff 做跨固件版本的补丁差分，定位厂商改过的那几个函数，这类改动往往就是漏洞点。
- 把函数级 unicorn 模拟接到 pwn 场景，先验证校验函数能否被绕过，再决定写 shellcode 还是写 keygen。

## 参考来源

- uClibc-ng 官方文档及其启动源码中 `__uClibc_main` 的参数与初始化顺序说明。
- musl libc 官方文档与 `crt/crt1.c`、`src/env/__libc_start_main.c` 的公开源码。
- BusyBox 源码树里 `applets/applets.c` 对 `applet_names`、`applet_main` 两张表的定义与 `find_applet_by_name` 的实现。
- Ghidra 官方 Function ID（FID）文档与 `fid` 工具说明；Hex-Rays FLAIR 的 `pcf`、`sigmake`、`idb2pat` 文档。
- MIPS32/MIPS64 架构手册卷一（指令集）与 ARM Architecture Reference Manual 的 AAPCS 调用约定章节。
- 《Reverse Engineering for Beginners》静态链接与交叉架构章节；qemu-user、unicorn、rizin 的官方文档。
