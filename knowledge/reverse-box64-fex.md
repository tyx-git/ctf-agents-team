---
title: "CTF Reverse - 二进制翻译层：Box64/FEX/QEMU 用户态"
categories: ["reverse"]
topics:
  - "x86-64 → ARM64 的翻译单元与 block 缓存"
  - "Box64 的 dynarec 与 native 库直通（wrapper）"
  - "FEX 的 JIT、IR 与 thunk 机制"
  - "qemu-user 的 ld.so 替换与 syscall 转发"
  - "在翻译层里做逆向：如何区分宿主码与 guest 码"
signals:
  - "进程 maps 含 libx86_64 / FEXCore / qemu-x86_64"
  - "程序是 x86-64 ELF 却运行在 ARM 设备上"
  - "崩溃栈里出现 DynaRec / JIT 相关帧"
  - "readelf -h 的 e_machine 为 0x3e（EM_X86_64），但 uname -m 返回 aarch64"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 二进制翻译层：Box64/FEX/QEMU 用户态

> **适用版本**：box64 0.3 系列、FEX-Emu 2407 之后的 main 分支、QEMU 9.0–11.x 的 linux-user；具体行为以各项目上游文档与源码为准，环境变量名大小写敏感。
> **最后更新**：2026-12-10
> **覆盖**：x86-64 guest 在 ARM64 宿主上的用户态翻译（dynarec/JIT、库直通与 thunk、ld.so 替换与 syscall 转发），以及在此类进程里定位宿主码与 guest 码的调试方法；不含内核态模拟与 GPU 直通。
> **参考**：box64 的 README 与 USAGE、FEX-Emu 的源码结构说明与 ThunkLibs 文档、QEMU 的 user-mode emulation 手册与 linux-user 源码。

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

**信号：`/proc/<pid>/maps` 里同时出现 `qemu-x86_64`（或 `box64`、`FEXInterpreter`）与 `/usr/x86_64-linux-gnu/libc.so.6` 这类文件后备段**
**判读**：这是用户态模拟进程的典型混排布局，解释器是 aarch64、被解释的代码是 x86-64；`uname -m` 只会返回 `aarch64`，别用操作系统架构给目标定性。

**信号：`readelf -h ./chal` 的 `e_machine` 是 `0x3e`（EM_X86_64），`/proc/<pid>/exe` 却指向 `qemu-x86_64` 或 `box64`**
**判读**：目标本身是 x86-64 ELF，真正在跑的进程是解释器；先决定要调 guest 面还是宿主面，再决定用哪个 gdb 附着点。

**信号：进程里有 `rwxp` 的匿名段，或 `bt` 中出现 `DynaRec`、`JIT`、`FEXCore` 相关帧且 `info symbol` 解不出名字**
**判读**：崩溃发生在已翻译的宿主副本里；先按核心知识点第 6 节的三条判据给 PC 分类，再谈漏洞语义，否则整个分析对象都是错的。

**信号：同一条输入两次运行崩溃地址不同，或程序在板子上能跑、在主机上跑不动**
**判读**：多半是内存序或块失效策略的近似结果；先用 `BOX64_DYNAREC_STRONGMEM=4`、FEX 的 TSO 开关、QEMU 的 `-one-insn-per-tb` 各复现一次，把翻译层噪声排掉。

**信号：栈里出现宿主的 `libGL.so`、`libX11.so`、`libSDL2` 帧，却看不到 guest 的算法函数**
**判读**：这条路径被 wrapper 或 thunk 直通了，算法不在 guest 二进制里；box64 查 `src/library_list.h`，FEX 查 rootfs 里被替换掉的那个符号链接。

**信号：直接 `./chal` 能跑，加 `qemu-x86_64 ./chal` 却报找不到 `ld-linux-x86-64.so.2`**
**判读**：系统用 binfmt_misc 注册了带固定 `-L` 的条目；`cat /proc/sys/fs/binfmt_misc/qemu-x86_64` 看 interpreter 与 flags，想换 rootfs 必须显式加 `-L`。

```text
$ readelf -h ./chal | grep -E 'Class|Machine'
  Class:   ELF64    Machine: Advanced Micro Devices X86-64
$ awk '{print $2, $6}' /proc/$PID/maps | sort -u
r-xp /usr/x86_64-linux-gnu/libc.so.6     ← guest 代码
rwxp                                     ← JIT / TB / dynablock
r-xp /lib/aarch64-linux-gnu/libc.so.6    ← 宿主库
```

## 核心知识点

### 1. 从 guest 指令到宿主块：TB / dynablock / fragment 的三种粒度

三个实现做的是同一件事：把一段 x86-64 指令翻译成一段 aarch64 指令并缓存起来，之后再遇到同一个 guest PC 就直接跳进缓存副本；QEMU 把这份缓存叫 translation block（`accel/tcg/translate-all.c` 管分配与链接），Box64 叫 dynablock（`src/dynarec/dynablock.c`），FEX 叫 block，并在其上再包一层 fragment。

QEMU 的 TB 在遇到分支、系统调用、跨页取指时截断，块尾直接链到下一条 TB，所以 TB 边界与 guest 的跳转目标高度重合；打开 `-one-insn-per-tb` 后每个 TB 只含一条 guest 指令，`-d in_asm` 的日志与 PC 一一对应，适合小范围对齐。
Box64 的入口是 `dynablock_t* DBGetBlock(x64emu_t* emu, uintptr_t addr, int create, int is32bits)`，`is32bits` 把 32/64 位 guest 分到不同块；未命中且不创建时返回哨兵 `SEARCHED_NO_DYNABLOCK`（`((dynablock_t*)-1ULL)`），这个返回值是判断"某地址是否已被翻译"最直接的钩子。
一次翻译多少条由 `BOX64_DYNAREC_BIGBLOCK`（0–3，默认 2）决定，`BOX64_DYNAREC_FORWARD` 只接受 0/128/256/512/1024，控制为合并而容忍的最大前向字节间隔；两个值调大性能更好，也会让块边界远离 guest 的分支目标，逆向时块边界不再等于函数边界。
FEX 的 Frontend 先切 basic block，再把若干 basic block 组成 fragment（可以覆盖一整个 guest 函数），块数据库在 `Interface/Core/LookupCache.cpp`；`Core.cpp` 是 mainloop，把 Frontend → OpcodeDispatcher → IR → PassManager → JIT → LookupCache → 派发串起来。

```text
QEMU   TB        : 以分支结尾的指令序列，-one-insn-per-tb 可退化为单条
Box64  dynablock : DBGetBlock 命中即执行，未命中才编译
FEX    fragment  : 若干 basic block，可覆盖整个 guest 函数
```

块缓存的一致性靠写时失效：guest 代码页被写时宿主必须丢掉对应块，否则执行的是旧翻译；Box64 在 `src/custommem.c` 里模拟 `mmap`/`mprotect`，借页粒度做保护与失效，`ClearCache(void* start, size_t len)` 与 `MarkRangeDynablock` 是这套机制的公开接口。

热路径之外还有持久化：Box64 把编译结果写进 DynaCache，目录为 `$XDG_CACHE_HOME/box64` 或 `~/.cache/box64`，`BOX64_DYNACACHE` 取 0/1/2 表示关闭、默认启用、只读复用，`BOX64_DYNACACHE_LIMIT` 默认 2048 MiB，`BOX64_DYNACACHE_MIN` 默认 30 KB，`BOX64_DYNACACHE_COMPRESS` 默认用 zlib。

逆向含义：同一个 guest 函数第二次执行时，断在文件后备段上根本不会命中，真正执行的是匿名 rwx 段里的宿主副本；要么用硬件断点跟到副本，要么用 `BOX64_NODYNAREC=0x401000-0x402000` 让该区间退回解释器逐条跑。

### 2. Box64 的 DynaRec：块查找、失效与调试钩子

DynaRec 主循环在 `src/dynarec/dynarec_native.c`（约 45 KB），后端按架构放在 `src/dynarec/arm64/`，另有 `la64/`、`rv64/`、`ppc64le/`；翻译一趟走 `dynarec_native_pass.c`，块元信息在 `dynablock_private.h` 与 `dynarec_private.h`，寄存器分配与 native 锁在 `native_lock.h`。

宿主地址与 guest 地址的互查是官方能力：`getX64Address(db, native_addr)` 由块内偏移回 guest 地址，`getX64AddressInst(db, x64pc)` 反查指令下标，`getX64InstAddress(db, inst)` 正查，`FindDynablockFromNativeAddress(void* addr)` 从任意宿主地址找回所属块——从函数名就能看出这是给调试器准备的。
`BOX64_DYNAREC=0` 关掉整个 DynaRec 退回解释器，`BOX64_NODYNAREC=0xA-0xB` 只让某地址区间走解释器（配 `BOX64_NODYNAREC_DELAY` 延后生效），这是把一段混淆壳打回逐条执行的最省事手段。

看翻译结果：`BOX64_DYNAREC_DUMP` 取 1/2/3 逐级加详，`BOX64_DYNAREC_DUMP_RANGE=0x401000-0x401fff` 把输出限定在目标区间，`BOX64_DYNAREC_TRACE` 打每条 guest 指令，`BOX64_DYNAREC_LOG` 0–3 调日志级别。

语义近似集中在几个开关上：`BOX64_DYNAREC_STRONGMEM`（0–4，4 等于模仿 QEMU 的 x86 TSO 强内存序）、`BOX64_DYNAREC_SAFEFLAGS`（标志位保守实现）、`BOX64_DYNAREC_CALLRET`（默认 2，用跳转表优化 call/ret 配对）、`BOX64_DYNAREC_DIV0` 与 `BOX64_DYNAREC_PAUSE` 分别处理除零与自旋。

崩溃现场：`BOX64_SHOWBT=1` 同时打印 native 与 emulated 两份栈，`BOX64_SHOWSEGV=1` 额外打故障地址附近内存，`BOX64_JITGDB` 取 1/2/3 分别进 gdb、起 gdbserver（127.0.0.1:1234）、进 lldb；`BOX64_NOSIGSEGV` 与 `BOX64_NOSIGILL` 让 box64 不再代管对应信号，交还 guest 自己的 handler。

进 gdb 后先执行 `set waiting=0` 放行；栈里带 `my_box64signalhandler` 的那个线程才是真正吃信号的线程，其它只是被暂停的模拟线程，这条判据在十来个线程的进程里几乎是唯一的定位方式。

想直接在 gdb 里看 JIT 段，需要 `-DGDBJIT=ON` 构建并设 `BOX64_DYNAREC_GDBJIT=1..3`，gdb 侧 `jit-reader-load /usr/local/lib/libbox64gdbjitreader.so`；只想喂 perf 则设 `BOX64_DYNAREC_PERFMAP=1`，`/tmp/perf-<pid>.map` 会把每个块映射到 guest 符号。

日志面：`BOX64_LOG` 0–3 控整体日志，`BOX64_TRACE` 可写符号名或 `0xA-0xB` 地址区间，`BOX64_TRACE_START` 指定从哪条指令开始记，`BOX64_TRACE_FILE` 落文件，`BOX64_ROLLING_LOG=1` 保留最近 16 条 wrapped 调用，库直通路径的调用序列靠它回放。

配置分层：`~/.box64rc` 与 `/etc/box64.box64rc` 都是 ini，`BOX64_RCFILE` 指定替代文件，优先级是用户 rc > 系统 rc > 环境变量；段落支持 `[*]`、`[程序名]`、通配 `[*setup*]`，也能按库名写 `[/libstdc++.so.6]`，逆向别人的机器时先看这两个文件。

### 3. Box64 的 native 直通：wrapper、library 与 elfloader

box64 不是纯模拟器：绝大部分 libc、libm、SDL、GL、Vulkan、GTK 调用被直接转成宿主 aarch64 库的调用，`src/wrapped/` 里每个 lib 一个 wrapper（32 位 guest 走 `src/wrapped32/`），`src/librarian/` 管库对象与符号查找，`src/libtools/` 放桥梁代码。

guest ELF 由 `src/elfs/elfloader.c`（约 97 KB）加载，`elfparser.c` 解析段与动态信息，`elfdwarf_private.c` 读 DWARF，`elfhash.c` 算符号哈希；`src/library_list.h` 是一张"guest 库名 → 用哪个 wrapper 或原生库"的总表，想知道某个 so 会不会走原生，查它最快。
直通的核心难题是 ABI：guest 传的是 x86-64 System V 的参数布局与 `x64emu_t` 寄存器上下文，wrapper 负责把参数搬进宿主寄存器并回写返回值，浮点与结构体返回最容易出偏差。

地址空间由 `src/custommem.c`（约 133 KB）与 `src/custommmap.c` 自己实现：box64 要让 guest 的 `mmap`/`mprotect` 返回它期望的布局（32 位程序尤其如此），所以宿主的 `mmap` 被包了一层，`BOX64_MMAP32` 与 `BOX64_RESERVE_HIGH` 是这套布局的两个旋钮。

选库策略：`BOX64_PREFER_WRAPPED` 优先 wrapper，`BOX64_PREFER_EMULATED` 优先跑 guest 原库，`BOX64_EMULATED_LIBS` 点名某些库强制走模拟版，`BOX64_LD_LIBRARY_PATH` 是 guest 库搜索路径，`BOX64_ALLOWMISSINGLIBS` 允许缺库继续跑。

注入面：`BOX64_LD_PRELOAD` 预载 guest 库、`BOX64_FORCE_LD_PRELOAD` 强制预载、`BOX64_ADDLIBS` 补库，`BOX64_WRAP_EGL`、`BOX64_LIBGL`、`BOX64_NOVULKAN`、`BOX64_NOGTK` 直接换掉图形栈；这些变量既是兼容性开关，也是"让二进制加载你自己的库"的现成入口。

CPUID 伪装：`BOX64_CPUTYPE`（0 Intel / 1 AMD）、`BOX64_AVX`（ARM64 上默认 2）、`BOX64_SSE42`、`BOX64_AES`、`BOX64_SHAEXT`、`BOX64_PCLMULQDQ` 决定 guest 看到的 CPU 能力，`BOX64_MAXCPU` 与 `BOX64_SKIPCPU` 改核数，`BOX64_RDTSC_1GHZ` 与 `BOX64_RDTSC_INV` 改时间戳语义。

性能档 `BOX64_PROFILE` 取 safest/safe/default/fast/fastest，本质是批量改上面那批开关；逆向时把它当"作者预期的语义档位"，比逐个变量猜更省事。

进程与入口：`box64 -k` 杀掉所有模拟进程（残留进程会持锁影响下一次运行），`box64-bash` 与 `BOX64_BASH` 提供 guest shell，`BOX64_PATH` 改 guest 的 PATH，`BOX64_NOBANNER` 去掉启动 banner，而 banner 本身带版本与检测结果，是极好的环境指纹。

逆向含义：若某函数体只有一条 `call` 一条 `ret`、而 `/proc/<pid>/maps` 里对应地址落在宿主 so 上，那就是 wrapper 直通——guest 侧的"算法"根本不在 guest 二进制里，得去宿主库或 box64 的 wrapper 实现里找。

### 4. FEX 的 IR 与 thunk：0xF 0x3F 上的两次跨界

FEX 的分层最清楚：Frontend 解码 x86 指令并切 basic block，OpcodeDispatcher 把指令转成 IR，IR 过若干 pass（含寄存器分配与冗余标志消除），最后由 Splatter 后端拼出 arm64；术语上 Splatter 指"把可配置宏拼起来、不做指令选择"的代码生成后端，IR 则是松散建模 arm64 的高层操作码表示。
表驱动是骨架：`Interface/Core/X86Tables/` 下按 opcode 空间分 BaseTables、DDDTables、H0F38Tables、H0F3ATables、PrimaryGroupTables、SecondaryGroupTables、SecondaryModRMTables、SecondaryTables、VEXTables、X87Tables，其中 PrimaryGroup 与 SecondaryGroup 就是 x86 里以 ModRM 分组的那些 opcode 扩展。

`OpcodeDispatcher.cpp` 加上 `Flags.cpp`、`Vector.cpp`、`AVX_128.cpp`、`Crypto.cpp`、`X87.cpp`、`X87F64.cpp` 构成指令语义的全部实现；要弄清一条怪指令怎么被近似，从 opcode 查表跳到对应 `Emit*` 函数最快。
后端在 `Interface/Core/JIT/`：`JIT.cpp` 与 `JITClass.h` 是框架，`ALUOps`、`MemoryOps`、`BranchOps`、`AtomicOps`、`VectorOps`、`MoveOps`、`ConversionOps`、`EncryptionOps`、`MiscOps` 分门别类，`Arm64Relocations.cpp` 处理跨块地址修正；JIT 缓冲区由 `SharedCodeBufferManager.h` 管理，所以宿主侧看到的是匿名可执行映射。
IR 层可观察：`Interface/IR/IR.json` 定义全部 opcode，`IREmitter.cpp` 生成，`IRDumper.cpp` 打印，`PassManager.cpp` 串 pass，`IRDumperPass.cpp` 是最容易打开的观察点，`IRValidation.cpp` 在 debug 构建里校验 IR 合法性。

```text
guest 侧                        FEX 侧                          宿主库
0xF 0x3F + "lib:fn"  ───────►  ThunkHandler_impl::LoadLib  ──► dlopen 真实符号
guest packer → struct(guest 栈) → host unpacker 拆包并写回返回值
host 想回调 → ThunkHandler_impl::CallCallback → Context::HandleCallback
```

参数不在寄存器间直接搬：guest packer 把参数与返回值打包成 guest 栈上的 struct，host unpacker 拆包调用实现再写回；生成器解析 `libX_interface.cpp` 里特化的 `fex_gen_config`，产出 `thunks.inl`、`function_packs.inl`、`function_unpacks.inl`、`ldr.inl`、`tab_function_unpacks.inl`，构建目标 `guest-libs` 与 `host-libs` 分别落到 `$BUILDDIR/Guest` 与 `$BUILDDIR/Host`。

部署侧：rootfs 里把 `libX11.so.6` 之类的原生库换成指向 guest thunk 库的符号链接，再用 `-t /Host/Libs/Path` 或 `FEX_THUNKHOSTLIBS=$BUILDDIR/Host` 指宿主库目录；已 thunk 的库覆盖 libGL、libEGL、libSDL2、libvulkan、libasound、libdrm、libwayland-client 与 libfex_malloc，回调范例看 libX11，无回调范例看 libasound。
逆向含义：栈上出现"host 帧 → guest 帧 → host 帧"的锯齿形状就是 thunk 在来回穿；想在 guest 侧下断点却总停在宿主库里，说明这个函数被 thunk 掉了，去 `$BUILDDIR/Guest` 找对应的 packer 与 thunk 桩。

### 5. qemu-user：ld.so 替换、syscall 转发与 TB

`qemu-x86_64` 自己就是 loader：它读 guest ELF 的 PT_INTERP，把 `-L` 前缀拼到解释器路径前面，加载那个 x86-64 的 `ld.so` 再交给它；所以 guest 的 `ld-linux-x86-64.so.2` 必须真的存在，`-L` 不是"忽略解释器"的开关。

命令行形如 `qemu-x86_64 [-h] [-d] [-L path] [-s size] [-cpu model] [-g endpoint] [-B offset] [-R size] program [args]`：`-L` 是 x86 elf interpreter prefix，`-s` 是栈大小且默认 524288 字节，`-E var=value` 与 `-U var` 增删环境变量，`-cpu help` 列可用 CPU 型号。
没装前缀时用环境变量等价物：`QEMU_LD_PREFIX` 等价 `-L`，`QEMU_STRACE` 直接出 syscall 轨迹，`QEMU_LOG` 等价 `-d`，`QEMU_CPU` 等价 `-cpu`，`QEMU_GDB` 等价 `-g`；binfmt_misc 的注册项只能靠这些变量带参数。

syscall 转发在 `linux-user/syscall.c`：通用翻译器先按目标架构调字节序与 32/64 位参数宽度，再调宿主同名 syscall，`ioctl` 还要按设备做额外调整；宿主不支持的 flag（`clone` 的 namespace 类就是典型）会被吞掉或直接返回 `EINVAL`。

信号与线程：guest 的除零之类异常由 qemu 合成 `SIGFPE`，宿主信号也可转发给 guest handler；线程用 `clone` 实现，每个 guest 线程对应一个真实宿主线程，所以 `ps -T` 看到的 tid 与 guest 视角的 tid 对不上。

内存模型：文档明说宿主与 guest 的内存序差异会让依赖原子性的程序出问题，这是"本机能跑、模拟器偶发失败"类赛题的直接来源，排查前先把这一层近似记住。

TB 与调试：块管理在 `accel/tcg/translate-all.c`，`-d in_asm` 打 guest 指令、`-d op` 打 TCG 中间码、`-d exec` 打每个块入口，`-one-insn-per-tb` 让三者逐条对齐；`-g 1234` 起 gdbstub，gdb 用 x86-64 视角看 guest，这是唯一能单步 guest 指令的方式。

两个调试面必须分清：`gdb -p <qemu pid>` 看到的是宿主 aarch64 的 qemu（能看 TB 链表与 `do_syscall` 的翻译过程），`gdb -ex 'target remote :1234'` 看到的是 guest x86-64（看不到 qemu 内部结构）；混用会把"guest 断点不命中"误判成程序问题。

binfmt：`scripts/qemu-binfmt-conf.sh` 往 `/proc/sys/fs/binfmt_misc/` 注册 `qemu-x86_64` 条目，`F`（fix binary）标志让内核在注册时打开解释器并持有，因此解释器必须是 static 版；Debian 类发行版用 `/usr/libexec/qemu-binfmt/x86_64-binfmt-P` 作启动器并固定 `-L /etc/qemu-binfmt/x86_64`。

逆向含义：直接 `./chal` 能跑而 `qemu-x86_64 ./chal` 报找不到 ld.so，说明系统走的是 binfmt 加固定 `-L`；反过来，想临时换 rootfs 必须显式加 `-L`，并先处理 binfmt 那个 `F` 条目。

### 6. 在翻译层里做逆向：宿主码与 guest 码的区分

翻译层进程里只有三类地址空间：guest 代码（文件后备的 x86-64 ELF）、翻译产物（匿名 rwx 段）、宿主自身（box64 或 qemu-x86_64 或 FEXInterpreter，以及 `/lib/aarch64-linux-gnu/` 下的 so）；所有判断都归约成"这个 PC 落在哪一类"。
第一判据是反汇编视角：`x/i $pc` 出来若是 `udf #0`、`.inst 0x...` 或明显错位的指令流，说明你在用 aarch64 视角读 x86-64 字节；`set architecture i386:x86-64` 后同一地址读出合法指令，即可确认是 guest 码。
第二判据是符号归属：`info symbol $pc` 落到 `box64`、`qemu-x86_64`、`FEXCore` 或 aarch64 系统库符号，那是宿主或 JIT 胶水；落到匿名段且权限 `rwx`，那是翻译产物；落到文件后备的 x86-64 so 或可执行文件，那才是 guest 本体。
第三判据是映射来源：带 `/usr/x86_64-linux-gnu/`、`/lib/x86_64-linux-gnu/` 或 rootfs 前缀的段是 guest，带 `/lib/aarch64-linux-gnu/` 的是宿主，没有文件名的 `rwxp` 段是 JIT 与 TB 缓存。

```text
x/i 合法 + 文件后备 x86-64    → guest 原始指令
x/i 垃圾 + anon rwxp           → 翻译产物（JIT / TB / dynablock）
x/i 合法 + aarch64 so          → 宿主库（wrapper 或 thunk 目标）
bt 里 box64 / qemu / FEXCore   → 胶水层，不是 guest 逻辑
```

box64 专用的互查接口：`FindDynablockFromNativeAddress(addr)` 给宿主地址回块，`getX64Address(db, native_addr)` 给块内偏移回 guest 地址，`getX64AddressInst(db, x64pc)` 反查指令下标；`BOX64_SHOWBT=1` 与 `BOX64_DYNAREC_GDBJIT`、`BOX64_DYNAREC_PERFMAP` 就是这三个函数的现成外壳。
qemu 侧：`-d in_asm` 的日志行以 guest PC 开头（`0x400000` 或 PIE 自己的基址），而 gdb 附到 qemu 进程看到的 PC 是宿主 `0x7f...` 区间；两组数字对不上时，先确认你抓的是哪一面。
断点策略随面而变：guest 侧断点在文件后备段上有效（`-g` 或 `hbreak`），JIT 副本上要么用硬件断点跟地址，要么在块首次编译时断（`DBGetBlock` 返回 `SEARCHED_NO_DYNABLOCK` 的那一次），要么直接关掉该区间的翻译让代码退回解释器。
还有一个反向坑：反汇编器读 JIT 段时会把宿主指令按 guest 架构解出一堆看似合法的垃圾，`objdump` 不报错但语义全错；判据是同一段字节换架构解出的指令长度序列不连续，用 `x/4i` 对比两次输出即可。

## 攻击链与解题流程

### Step 1：确认是谁在执行

**目的**：在动手脱壳或下断点之前，把"宿主架构、guest 架构、解释器进程"三者钉死，避免拿操作系统架构给目标定性。
**命令**：`readelf -h ./chal | grep -E 'Class|Machine'`；`uname -m`；`ls -l /proc/<pid>/exe`；`head -1 /proc/<pid>/maps`。
**失败分支**：若 `readelf` 显示 `e_machine` 是 AArch64，说明抓错了对象（那是解释器本身）；回到 `/proc/<pid>/exe` 找 `box64`、`qemu-x86_64` 或 `FEXInterpreter`，再顺着它的 `cmdline` 找真正的 guest ELF。

### Step 2：把 maps 切成三类段

**目的**：把进程地址空间分成 guest 文件后备段、翻译产物匿名段、宿主库段，后面所有断点与内存读写都按类下。
**命令**：`awk '{print $1, $2, $6}' /proc/<pid>/maps | sort -u | grep -E 'rwx|libx86_64|x86_64-linux-gnu'`。
**失败分支**：若整段 rwx 都带文件名，说明这不是 JIT 段——DynaRec、TB 与 dynablock 一定来自匿名 mmap；别在宿主 so 里找翻译代码，改去找 `[anon]` 或 `[heap]` 附近的映射。

### Step 3：选对调试面

**目的**：确定要断的是 guest 指令流，还是翻译器自身的编译与派发路径。
**命令**：guest 面用 `qemu-x86_64 -g 1234 ./chal` 配 `gdb-multiarch -ex 'target remote :1234'`；宿主面用 `gdb -p $(pgrep -f qemu-x86_64)`；box64 用 `BOX64_JITGDB=2 BOX64_SHOWBT=1 ./box64 ./chal`。
**失败分支**：`-g` 连上后单步不动，多半是 binfmt 抢先接管（`/proc/sys/fs/binfmt_misc/qemu-x86_64` 存在时直接执行 ELF 会走注册项），改用显式 `qemu-x86_64` 启动并清掉 `QEMU_GDB` 之类冲突变量。

### Step 4：建立宿主 PC 与 guest PC 的映射

**目的**：崩溃栈里只有匿名段地址时，把它还原成 guest 的可执行段偏移，才能对应回反汇编。
**命令**：box64 侧 `BOX64_DYNAREC_GDBJIT=2` 加 `jit-reader-load /usr/local/lib/libbox64gdbjitreader.so`，或 `BOX64_DYNAREC_PERFMAP=1` 后读 `/tmp/perf-<pid>.map`；qemu 侧用 `-d in_asm,exec` 让日志直接打 guest PC。
**失败分支**：perf map 为空或有段无条目，说明该进程没走 dynarec（`BOX64_DYNAREC=0` 或该区间被 `BOX64_NODYNAREC` 排除），改用 `BOX64_TRACE=0x401000-0x401100` 直接抓 guest 指令轨迹。

### Step 5：关优化复现差异

**目的**：区分"程序自身逻辑"与"翻译层语义近似"造成的异常。
**命令**：`BOX64_DYNAREC_STRONGMEM=4` 或 `BOX64_DYNAREC_BIGBLOCK=0`、`BOX64_NODYNAREC=0x401000-0x402000`；qemu 加 `-one-insn-per-tb`；FEX 把 `~/.fex-emu/Config.json` 里的 TSO 开关关掉后重跑同一输入。
**失败分支**：三档全开与全关结果一致，说明问题不在内存序，回到 guest 代码本身；这时开 `BOX64_LOG=1` 与 `BOX64_DYNAREC_MISSING=1`，看是否卡在未实现的 opcode 或未 thunk 的库上。

## 常见变体与绕过

- **变体**：发行版用包装脚本或动过 `cmdline` 的启动器把 `qemu-x86_64 -L` 藏起来 → **应对**：不看 `ps` 的命令名，直接 `tr '\0' ' ' < /proc/<pid>/cmdline` 与 `ls -l /proc/<pid>/exe`。
- **变体**：binfmt_misc 用 `F` 标志固定了解释器，换成自己的 qemu 也不生效 → **应对**：`cat /proc/sys/fs/binfmt_misc/qemu-x86_64` 看 interpreter 与 flags，需要自定时用 `echo -1 > .../qemu-x86_64` 反注册或显式带解释器启动。
- **变体**：容器镜像里 guest 依赖被 rootfs 内符号链接替换成 thunk 库 → **应对**：`ls -l` 一遍 rootfs 里的 so，指向 `$BUILDDIR/Guest` 或带 `-guest.so` 后缀的就是 thunk 化的库。
- **变体**：wrapper 直通让 `memcpy`、`strcmp`、`pow` 之类的实现落到宿主库里 → **应对**：`BOX64_PREFER_EMULATED=1` 或 `BOX64_EMULATED_LIBS` 强制走 guest 原库，行为差异就是直通证据。
- **变体**：JIT 段被 `mprotect` 成不可执行或临时 `rw-p`，软件断点写不进去 → **应对**：用硬件断点 `hbreak`，或在 `mprotect`/`mmap` 上先拦一次拿最终地址。
- **变体**：guest 是静态链接，没有 PT_INTERP，`-L` 完全不起作用 → **应对**：`readelf -l ./chal | grep -A1 INTERP` 确认；静态目标直接换 rootfs 无效，只能改 guest 自己的路径逻辑或预置文件到镜像根。
- **变体**：多线程程序崩在一个没有符号的线程上 → **应对**：`thread apply all bt` 找带 `my_box64signalhandler` 的线程，guest 线程与宿主 tid 不必一一对应。
- **变体**：自解压壳在堆上写出代码再跳过去，静态断点永不命中 → **应对**：在 `mprotect` 返回后对目标页下硬件断点，或把该区间加入 `BOX64_NODYNAREC` 让解释器逐条执行。

## 工具与脚本模板

- **通用三件套**
    - **readelf**：`-h` 看 `e_machine`（`0x3e` 才是 x86-64）与 `e_type`，`-l` 看 `PT_INTERP`；无 INTERP 即静态，`-L` 不参与。
    - **gdb-multiarch**：唯一能同时理解 aarch64 与 x86-64 的 gdb，用 `set architecture` 在两侧视角间切换。
    - **objdump 与 aarch64-linux-gnu-objdump**：同一段字节按两边各反汇编一次，输出成垃圾的那一侧就是错的视角。
- **Box64 侧**
    - **box64 -k**：杀掉残留模拟进程，避免旧 dynablock 与锁干扰下一次运行。
    - **BOX64_DYNAREC_DUMP 与 BOX64_DYNAREC_DUMP_RANGE**：只 dump 目标区间生成的宿主指令，配合 `BOX64_DYNAREC_LOG` 调级别。
    - **BOX64_SHOWBT**：崩溃时同时给 native 与 emulated 两份栈，是判断"崩在 guest 还是胶水"最快的一步。
    - **BOX64_JITGDB 与 BOX64_DYNAREC_GDBJIT**：前者起 gdb/gdbserver/lldb，后者把 JIT 段注册给 gdb 的 jit-reader。
    - **BOX64_DYNAREC_PERFMAP**：生成 `/tmp/perf-<pid>.map`，把 JIT 地址还原成 guest 符号后喂给 perf。
- **FEX 侧**
    - **FEXRootFSFetcher 与 FEXConfig**：拉取 x86-64 rootfs、改 `~/.fex-emu/Config.json`（含 TSO 与多块优化开关）。
    - **FEX_THUNKHOSTLIBS 或 -t**：指定 thunk host 库目录，用来复现或排除 thunk 路径。
- **QEMU 侧**
    - **qemu-x86_64 -d in_asm,exec -D /tmp/q.log -one-insn-per-tb**：日志里全是 guest PC，逐条对齐用。
    - **QEMU_LD_PREFIX**：与 `-L` 等价，适合塞进 binfmt 注册或 CI 脚本里改 rootfs。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `x/i $pc` 全是 `udf` 或 `.inst` | 断在 guest 段却用 aarch64 视角反汇编 | `set architecture i386:x86-64` 后重看，或换 gdb-multiarch |
| `bt` 只有匿名地址没有符号 | 帧在 JIT 段，没有对应 ELF 符号表 | 开 perf map 或 `BOX64_SHOWBT=1` 取双份栈 |
| 软件断点打了永不命中 | guest 代码已被翻译，执行的是 dynablock 副本 | 硬件断点，或在 `DBGetBlock` 未命中分支上断，或 `BOX64_NODYNAREC` 关该区间 |
| `-L` 指了 rootfs 仍报找不到 ld.so | 目标静态链接无 PT_INTERP，或前缀下缺 `lib64/ld-linux-x86-64.so.2` | `readelf -l` 确认 INTERP，按 `-L` 路径补齐动态加载器 |
| 并发逻辑在 PC 上跑不出预期行为 | 宿主内存序不等于 x86 的 TSO | box64 设 `BOX64_DYNAREC_STRONGMEM=4`，FEX 开 TSO 后再复现 |
| guest 看到的 `mmap` 地址与预期不符 | box64 用 `src/custommem.c` 自实现布局，宿主 maps 不代表 guest 地址空间 | 用 `BOX64_MMAP32`、`BOX64_RESERVE_HIGH` 调布局，别按宿主 maps 推 guest 地址 |

验证要点：

- `readelf -h` 的 `e_machine` 与 `uname -m` 必须成对记录，只记一项，复现时会丢掉最关键的前提。
- 三类 maps 段各取一个样本地址，分别用两种架构视角 `x/i` 一次，把差异写进报告而不是只写结论。
- 断点命中次数要与 `-d exec` 或 `BOX64_TRACE` 打出的指令条数对齐，命中为 0 就说明断在了副本而非实际路径。
- 关优化与开优化各跑一次同一输入，比对崩溃地址；地址变而行为不变，说明只是抽象层抖动。
- 结论里必须给宿主 PC、guest PC、映射来源（perf map、dynablock 接口、`-d` 日志之一）三件套，缺一项则不可复现。

## 进阶方向

- 读 box64 的 `src/dynarec/dynablock.c` 与 `X31_hash_code`，理解块查找在热路径上的代价与哈希冲突后的回退。
- 用 `-DGDBJIT=ON` 自建 box64，生成自己的 jit-reader，把 JIT 段变成 gdb 眼里带符号的代码。
- 走一遍 FEX 的 IR：从 `IREmitter.cpp` 到 `RegisterAllocationPass.cpp`，看一条 `mov` 如何变成 SSA 再落到 arm64。
- 改一个 `libX_interface.cpp` 里的 `fex_gen_config`，观察 packer 与 unpacker 的栈布局变化，理解 thunk 的 ABI 边界。
- 对齐 qemu 的 `-d in_asm,op,out_asm` 三段日志，逐条看 x86 → TCG → aarch64 的膨胀比。
- 把 `linux-user/syscall.c` 的翻译表当 API 文档读：哪些 flag 被丢弃，那里就是逃逸面。
- 做反模拟检测：`cpuid` 叶子、`rdtsc` 抖动、`/proc/cpuinfo` 与 `uname -m` 的矛盾点，是 guest 侧识别翻译层最便宜的探针。
- 把 box64 的 DynaCache 当历史记录：同一二进制多次运行的块集合差异，能反推出程序的分支热点。

## 参考来源

- ptitSeb 的 box64 项目：官方 README 与 USAGE 文档，DynaRec、DynaCache、wrapper 与全部 `BOX64_*` 环境变量的权威说明。
- FEX-Emu 项目的源码结构说明与 ThunkLibs 文档：Frontend、IR、Splat 后端的分层，以及 guest 与 host 之间 thunk 调用约定的第一手材料。
- QEMU 官方文档的 user-mode emulation 章节：`qemu-x86_64` 的全部命令行开关，以及 linux-user 的 syscall 与信号语义。
- QEMU 源码树的 linux-user 与 accel 目录：elfload、syscall 翻译与 TB 管理的实现细节，比文档更贴近实际行为。
- 各发行版的 binfmt_misc 注册脚本与 qemu-user-static 打包说明：`F` 标志与固定 `-L` 前缀在真实系统里的落地方式。
- 动态二进制翻译的经典教材章节与综述文章：TB、块链、自修改代码失效的通用模型，用来解释三家实现为何在细节上分叉。