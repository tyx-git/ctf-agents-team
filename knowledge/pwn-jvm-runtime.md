---
title: "CTF Pwn - JVM 运行时漏洞：HotSpot 内存破坏与解释器逃逸"
categories: ["pwn"]
topics:
  - "JVM 对象头与 Klass 指针"
  - "数组长度与类型混淆"
  - "JIT 代码缓存与 RWX"
  - "从 Java 层到原生执行"
signals:
  - "题目给 JAR/class 并要求内存破坏或命令执行"
  - "允许加载自定义 class 或使用 Unsafe/反射"
  - "崩溃落在 libjvm.so 符号附近"
  - "题目提供 JDK 版本与启动参数"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - JVM 运行时漏洞：HotSpot 内存破坏与解释器逃逸

> **适用版本**：JDK 8–25 的 HotSpot（x86-64 为主，AArch64 的 W^X 与紧凑对象头差异单独点名）；对象头、`nmethod`、code cache 的偏移逐版本变化，全部需按题目镜像实测
> **最后更新**：2026-12-10
> **覆盖**：HotSpot 对象与数组布局、可达破坏点与 Unsafe 原语、Klass 伪造与类型混淆、CodeCache 与 `nmethod` 利用、从 Java 层逃逸到原生、jhsdb/gdb 调试环境
> **参考**：OpenJDK 源码树与 HotSpot Group 文档、JEP 索引、`jhsdb` 手册、`sun.misc.Unsafe` javadoc

**与既有文章的分工**：`reverse-jvm-bytecode.md` 讲 class 文件结构、反编译与去混淆，`reverse-jvm-languages.md` 讲 Kotlin/Scala 等多 JVM 语言的运行差异；本文不碰字节码语义，只处理 HotSpot 运行时的内存破坏，以及"从 Java 层拿到原生执行"这一段。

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

JVM 题的"逃逸"分两层：Java 层的沙箱逃逸（SecurityManager、自定义 ClassLoader、反射与反序列化链）和运行时的内存破坏（对象头、klass、code cache）。后者才是本文主题，但 Triage 第一步永远是排除前者——能用 `Runtime.exec`、`System.loadLibrary` 或直接读文件，就不该去算 klass 偏移。另一个现实是：真正给 HotSpot 本体挖漏洞的题很少（那要改 `libjvm.so` 或写 JNI），CTF 更常见的是给一个 JNI 库的溢出、把 `Unsafe` 直通给选手，或者干脆给一个仿 HotSpot 对象布局的简化运行时；先确认是哪一种，再决定读源码还是背偏移。

**信号一：题面给的是 JAR/class 而不是 ELF。** 附件是 `.jar`、`.class`、`Main.java`，运行方式是 `java -jar` 或 `java -cp .`，要求"读 flag/命令执行"而不只是"求输入"。这类题的破坏点通常在 JVM 运行时或题目附带的 JNI 库里，Java 代码只是触发器。先确认提交面：交 class、交源码，还是通过 socket 发序列化数据，三种形态的入口完全不同。

**信号二：允许加载自定义 class，或把 Unsafe/反射摆出来。** 题面给 `--add-opens`、允许 `ClassLoader.defineClass`，或干脆包了一层 `sun.misc.Unsafe` 给选手用。这时"任意读写"可能已经是白送的能力，考点变成"目标地址在哪、怎么把读写变成执行"。反过来，若反射被强封装挡住，先找 `jdk.internal.misc.Unsafe`、`MethodHandles.Lookup` 或 JNI 入口，别在 `setAccessible` 上反复试。

**信号三：崩溃落在 `libjvm.so` 与 `JVM_*`/`Java_*` 符号附近。** `hs_err_pid*.log` 里 `Problematic frame` 是 `V`（VM 内部）或 `C`（native），栈顶是 `Klass::`、`JVM_GetArrayLength`、`Java_*` 一类帧，gdb 的 `bt` 也落在 `libjvm.so`。这说明破坏已经越过 Java 语义层，进入对象头、klass 或 code cache，可以按 HotSpot 布局算偏移；若帧首字母是 `J`，说明已经在执行 JIT 生成的代码。

**信号四：题面给出 JDK 版本与一串 `-XX` 启动参数。** 启动脚本里有 `-XX:-UseCompressedOops`、`-XX:ReservedCodeCacheSize=...`、`-Xint`、`-XX:+PrintCompilation`。这些参数不是装饰：关压缩指针意味着字段宽度回到 8 字节，改 code cache 上限意味着 JIT 页位置变化，`-Xint` 则把攻击面拉回解释器。把参数原样抄进本地复现命令，别用默认 JDK 猜偏移。

**信号五：exec 与文件读被明确禁止。** 题面写"禁止 `Runtime.exec`/`ProcessBuilder`"，或 seccomp 只放行少数 syscall，或 `SecurityManager` 拦了文件与进程。这是最硬的信号：合法逃逸路径被堵死，必须走内存破坏（改 `nmethod` 入口、C++ 虚表、GOT）或绕过 Java 层的权限字段。

Triage 决策（按序命中即停）：

1. 能 `exec`、`System.loadLibrary` 或读文件 → 直接拿 flag，不写一行偏移。
2. 给了 Unsafe 且能 `getAddress`/`getObject` → 先建"读任意地址"，再把泄露源固定下来。
3. 有数组越界或长度可控 → 改 `length` + 堆喷，做 addrof/fakeobj。
4. 崩溃在 `libjvm.so` 且能稳定复现 → 按 klass 或 code cache 偏移做类型混淆、改 `nmethod` 入口。
5. 上述都不通 → 退回 JNI/native 库自身的漏洞，或先确认运行时不是 HotSpot。

## 核心知识点

### 1. 对象布局：mark word、Klass* 与数组 length

64 位 HotSpot 的实例对象是 `mark word`（8 字节）+ `Klass*`（默认 4 字节压缩，关掉压缩类指针时 8 字节）+ 字段；数组对象在 klass 之后多 4 字节 `int length`，所以数据区首址是 16 字节（压缩类指针）或 24 字节。字段按宽度重排（long/double 先、父类在前、子类补洞），源码里的字段顺序推不出偏移，一律用 `objectFieldOffset` 打印。

`mark word` 里挤着 31 位 identity hash、4 位 GC 年龄、2 位锁标记，JDK 8 还塞了 54 位偏向线程 ID 与 2 位 epoch（JDK 15 起偏向锁默认关闭，JEP 374）；改它等于同时改 `hashCode()` 与锁语义。数组边界检查读的就是 `length`，而元素地址 = 数据区首址 + `index << log2(element_size)`，元素宽度来自 klass 的 `_layout_helper`，数组对象自己并不保存它。`-XX:-UseCompressedOops` 只把引用字段拉回 8 字节（`ARRAY_OBJECT_INDEX_SCALE` 由 4 变 8），klass 指针宽度另由压缩类指针开关决定，多数构建会连带关掉；klass 本体在 metaspace，`java.lang.Class` 对象里存着指回它的引用。

```java
Unsafe u = theUnsafe();                                  // 反射拿，见工具节
System.out.println(Unsafe.ARRAY_BYTE_BASE_OFFSET);       // 16（压缩 klass）或 24
System.out.println(Unsafe.ARRAY_OBJECT_INDEX_SCALE);     // 4（压缩 oops）或 8
System.out.println(Unsafe.ARRAY_INT_INDEX_SCALE);        // 4，与指针压缩无关
long lenOff = Unsafe.ARRAY_BYTE_BASE_OFFSET - 4;         // length 就在数据区前 4 字节
long fieldOff = u.objectFieldOffset(Target.class.getDeclaredField("next"));
```

失败分支：照抄博客上的固定偏移会在第一次 `putInt` 就写坏邻接对象（JDK 8 的 12/16、JDK 17 的压缩类指针、JDK 25 的紧凑头全不一样）；固定流程是先打印 `ARRAY_*_BASE_OFFSET`、`ARRAY_OBJECT_INDEX_SCALE` 和每个字段的 `objectFieldOffset`，再算所有偏移。

### 2. 可达原语：Unsafe 与数组长度改写

`sun.misc.Unsafe` 的 `getAddress`/`putAddress`/`getObject`/`putObject`/`copyMemory`/`setMemory` 本身就是任意读写，题目常常直接把 `theUnsafe` 送到手里；真正难的是"目标地址是多少"。ASLR 下先要泄露源：`/proc/self/maps`（JVM 进程内可读，除非被拦）、`hashCode()` 落进 mark word 的值、异常栈、或 `Class` 对象里的 klass 指针。没有泄露的任意写等于随机崩溃。

最便宜的升级路径是改数组长度：把 `byte[]` 的 `length` 改成 `0x7ffffff0`，越界窗口就从"几个字节"变成"整个堆"，够你读邻接对象的 klass 与字段、再写回去。配合堆喷（连续 `new` 同尺寸的 `long[]`，让目标落在可预测位置）才稳定；`-XX:TLABSize`、`-XX:-UseTLAB` 与 GC 选型（G1 的分区回收会搬对象）都会改变布局，复现时固定这些参数。注意 `Unsafe.allocateMemory` 拿的是堆外 malloc 内存，和 Java 堆不连续，不要拿它当堆喷用。

```java
for (int i = 0; i < 0x4000; i++) pad[i] = new long[6];   // 先堆喷，固定布局
byte[] a = new byte[0x100];
int lenOff = Unsafe.ARRAY_BYTE_BASE_OFFSET - 4;          // 实测通常是 12
u.putInt(a, lenOff, 0x7ffffff0);                         // 长度变成 2G-16
long oob = Unsafe.ARRAY_BYTE_BASE_OFFSET + 0x100;        // 第一个越界偏移
long victimKlass = u.getInt(a, oob + 8) & 0xffffffffL;   // 读邻接对象的 klass
u.putInt(a, oob + 8, (int) victimKlass);                 // 写回，做类型混淆
```

失败分支：JDK 16+ 强封装默认拒绝 `setAccessible`，`theUnsafe` 会抛 `InaccessibleObjectException`；先加 `--add-opens jdk.unsupported/sun.misc=ALL-UNNAMED`（`jdk.internal.misc.Unsafe` 则是 `--add-opens java.base/jdk.internal.misc=ALL-UNNAMED`），拿不到就换题目给的 JNI 漏洞做原语。

### 3. 类型混淆：伪造 Klass 与 MethodHandle 内部字段

类型混淆有两条常用路线。第一条是换 `klass`：把受害对象的 klass 指针改成伪造 Klass（或另一个真实 Klass），得到"同一块内存、两种解释"，再配合 `getObject`/`putLong` 做 addrof/fakeobj。伪造 Klass 至少要填 `_layout_helper`（数组长度与元素宽度）、`_super_check_offset`/`_secondary_supers`（`checkcast` 快路径）和 vtable 段，缺一个就在第一次类型检查或虚调用时崩。

第二条是打 `java.lang.invoke` 的内部字段：`MethodHandle.form`（`LambdaForm`）里的 `vmentry` 是 `MemberName`，其中存着 `Method*`/`vmtarget` 一类的原生入口；`VarHandle.vform` 决定访问宽度，改它就能把"按 int 读"变成"按 long 读"。这些字段声明成 `final`，但 `Unsafe` 不看 `final`，改完 `invokeExact` 会带着合法签名跳到任意入口。要留个心眼：真实 HotSpot 的 `checkcast` 判定主要在 klass 的继承关系字段上，`_layout_helper` 更多影响长度与元素宽度；只有题目自己写的简化运行时才拿 `_layout_helper` 当类型标记。

```java
long klassBase = ...;                             // gdb 读 _narrow_klass._base
long fakeKlass = ...;                             // 可控内存里伪造的 Klass
int narrow = (int) ((fakeKlass - klassBase) >> 3); // shift 一般 3，需核对
u.putInt(buf, 12, narrow);                        // buf 头部写入伪造 klass
Object fake = u.getObject(buf, 16);               // 把 buf[0] 当引用读：fakeobj
u.putLong(fake, 16, 0x4141414141414141L);         // 按伪造类的布局写内存
```

失败分支：只换 klass 不补 `_super_check_offset`/`_secondary_supers`/vtable，第一次 `checkcast` 或虚调用就在 `Klass::is_assignable_from` 里 SIGSEGV；压缩类指针关闭时 klass 字段是 8 字节，偏移与写入宽度都要 +4，用 `putInt` 只会改掉一半指针。

### 4. JIT：CodeCache、nmethod 与入口劫持

`CodeCache` 是 JVM 自己 mmap 的可执行内存，`-XX:ReservedCodeCacheSize` 定上限（64 位 JDK 8 默认 48 MB，JDK 9 起默认 240 MB），JDK 9 的 `SegmentedCodeCache` 把它切成 non-nmethod / profiled / non-profiled 三段，`jcmd <pid> Compiler.codecache` 能读出每段 `start/end`。每个编译产物是一个 `nmethod`（`CodeBlob` 子类），头部有 size、frame size、`verified_entry_point`/`entry_point`、relocation 段与依赖的 Klass 列表；入口偏移随版本变，别背常量。

劫持就两条：改 `entry_point`（或 `verified_entry_point`）让下一次 Java 调用直接进你的代码；或改 relocation 段里某个 `call` 的目标，让编译代码里的原生调用落到 libc。x86-64 上 code cache 长期是 RWX，AArch64 与部分发行版走 W^X，写之前先看 `/proc/<pid>/maps` 的权限位。触发编译最稳的是 `-Xcomp`（全编译，启动慢）或 `-XX:CompileCommand=compileonly,<类>::<方法>`，其次才是把方法跑热（`Tier3/Tier4` 阈值随版本变，`PrintFlagsFinal` 可查）。

```sh
jcmd $PID Compiler.codecache         # 每段 code heap 的 start/end/used
jcmd $PID Compiler.codelist          # 已编译方法清单（老版本看 PrintCompilation）
grep -i codecache /proc/$PID/maps    # 确认 rwxp 还是 r-xp
gdb -p $PID -batch -ex 'x/16gx 0x<code_start>'   # 读 nmethod 头找 entry
```

失败分支：改了入口不生效，多半是方法被内联进调用者或已 deopt，调用根本没走这个 `nmethod`；用 `-XX:-Inline`、`-XX:CompileCommand=dontinline,<类>::<方法>`，或改 `verified_entry_point` 并保证同一轮里立刻调用。

### 5. 逃逸到原生：exec 是合法路径，内存破坏是备选

先说结论：`Runtime.getRuntime().exec()`、`ProcessBuilder`、`System.loadLibrary` + JNI 都是"合法"逃逸，只要题目没禁，直接执行读 flag 就是最短路径。被禁之后只剩三条：① 任意读写改控制流（`nmethod` 入口、C++ 虚表、`libjvm.so` 的 GOT）；② 改 Java 层的权限判定字段（老的 `System.security`、`AccessControlContext`、`ProtectionDomain`）；③ 走 JNI 注册一个新 native 方法，本质仍是调 libc。其中 ② 在 JDK 17 已废弃、JDK 24 起永久禁用（JEP 411/JEP 486），别把它当主路线。

地址这样拿：`/proc/self/maps` 在 JVM 进程内可读，一行就有 `libjvm.so`/`libc.so` 的基址；读不到就拿 `Unsafe.getAddress` 从某个对象的 klass 指针反推模块基址（页对齐向下扫 ELF 头）。拿到 `system` 后注意调用约定：x86-64 的第一个参数在 RDI，别按 32 位栈传参的老套路拼；`hs_err_pid*.log` 的 `Problematic frame` 与寄存器快照是验证"打到了哪"的最快证据。

```java
// 禁 exec 之后要拿到的两类地址
String maps = Files.readString(Path.of("/proc/self/maps")); // 先确认没被拦
long libcBase = parseBase(maps, "libc.so.6");
long sysOff = 0;                       // nm -D libc.so.6 | grep ' system$' 现查
long system = libcBase + sysOff;       // 不要抄网上的 glibc 偏移
// 接着把 system 写进 nmethod 入口或虚表，让下一次调用落到它
```

失败分支：老 exp 改 `System.security` 在 JDK 17+ 已经不可靠（`setSecurityManager` 默认抛 `UnsupportedOperationException`，JDK 24 起彻底移除），字段没了直接 `NoSuchFieldException`；换 `nmethod`/vtable/GOT 路线，别在 Java 层权限字段上耗时间。

### 6. 环境：符号、jhsdb 与固定镜像

`libjvm.so` 导出的符号分两类：`JVM_*` 是 JNI 规范入口（如 `JVM_GetArrayLength`），`Java_*` 是 JDK 自带 native 方法的实现（`Java_<类>_<方法>`，类名里的 `_` 转义成 `_1`）。崩溃栈落在这些符号上，说明破坏已经越过 Java 语义层。`jhsdb`（JDK 9+ 自带）有 `clhsdb` 命令行与 `hsdb` 图形两种模式，`--pid` 挂活进程、`--exe`+`--core` 挂 core；官方文档明确警告 attach 会让进程挂住甚至崩掉，所以优先拿 core 离线看。

CTF 更常见的形态是"固定 JDK 镜像 + 提交 `Main.java` 或 `.class`"，启动脚本里那串 `-XX:` 就是出题人的提示：关了压缩指针就按 8 字节算字段，加了 `-XX:+PrintCompilation` 就是在提醒你 JIT 是攻击面。`hs_err_pid*.log` 的 `Problematic frame` 用字母标层：`J` 是 JIT 生成代码，`j` 是解释器，`V` 是 VM 内部，`C` 是 native；这四个字母决定你下一步翻哪本手册。

```sh
nm -D --defined-only "$JAVA_HOME/lib/server/libjvm.so" | grep -E ' (JVM|Java)_' | head
readelf -lW "$JAVA_HOME/lib/server/libjvm.so" | grep LOAD    # 段权限
java -XX:+UnlockDiagnosticVMOptions -XX:+PrintFlagsFinal -version 2>&1 | grep -iE 'CodeCacheSize|Compressed'
printf 'universe\nquit\n' | jhsdb clhsdb --pid $PID          # 需 ptrace 与 SA 符号
```

失败分支：`jhsdb` 在容器里常因 `ptrace_scope=1`、缺 SA 符号或 JDK 自带模块裁剪而失败；退到 `gdb -p` 加 `hs_err_pid*.log` 的 `Registers`/`Stack` 段，别把时间花在让 `jhsdb` 跑起来上。

## 攻击链与解题流程

五步的顺序不能颠倒：先证明合法路径不通，再固定环境，然后才建原语、选劫持点。跳步最常见的结果，是拿一个还不稳定的写原语去做地址推算，越算越偏。

### Step 1：先走合法路径

**目的**：证明 `exec`/文件读真的不通，避免把送分题做成内存题。
**命令**：`new ProcessBuilder("/bin/sh","-c","cat /flag").start()`；`Files.readString(Path.of("/flag"))`；`System.getenv()`。
**失败分支**：抛 `SecurityException`/`AccessControlException`，或子进程被 seccomp 杀——记下被拦的调用点，它往往就是题目想让你绕的那一层。

### Step 2：固化环境

**目的**：让 JDK 版本、启动参数、崩溃点可复现，后面所有偏移都以这个镜像为准。
**命令**：`java -XX:+PrintCommandLineFlags -version`；`jcmd $PID VM.command_line`；`grep libjvm /proc/$PID/maps`。
**失败分支**：本机 JDK 与题目镜像不同（默认 code cache 大小、压缩指针、字段偏移都会变）——用题目镜像 `docker run`，不要拿本机 JDK 的偏移硬套。

### Step 3：先读后写

**目的**：先拿到"读任意地址"，再升级"写任意地址"；顺序反了只会白写。
**命令**：`u.getAddress(addr)`/`u.getInt(obj, off)` 读，`u.putAddress`/`u.putInt` 写；泄露源优先 `/proc/self/maps`。
**失败分支**：读一个猜的地址就崩——换泄露：`hashCode()` 后的 mark word、异常栈里的地址、`Class` 对象里的 klass 指针、JIT 代码页里的常量。

### Step 4：选劫持点

**目的**：在 `nmethod.entry`、C++ 虚表、`libjvm.so` 的 GOT、`MethodHandle` 的 vmtarget 里挑一个"改完立刻会被调用"的点。
**命令**：`jcmd $PID Compiler.codelist` 找热点方法 → 读 `nmethod` 头 → 偏移用 `jhsdb`/gdb 确认。
**失败分支**：改完不触发（被内联、已 deopt、调用走了解释器）——用 `-XX:-Inline`、`-XX:CompileCommand=dontinline,...`，或改 `verified_entry_point` 并在同一轮调用。

### Step 5：写入并验证

**目的**：在 RWX code cache 写 `execve`/`system("cat /flag")`，或改 GOT 后 ROP 到 libc。
**命令**：`u.copyMemory(payload, null, Unsafe.ARRAY_BYTE_BASE_OFFSET, codeAddr, len)` 写 code cache，再调用被改的方法。
**失败分支**：写得进但不执行（页是 `r-xp`/W^X）——看 `/proc/$PID/maps` 与 `readelf -lW`，改走 ROP 复用已有可执行段，或先 `mprotect` 再写。

## 常见变体与绕过

- **关掉压缩指针**：`-XX:-UseCompressedOops`（多数构建连带关 `UseCompressedClassPointers`）让引用字段回到 8 字节、`ARRAY_OBJECT_INDEX_SCALE` 变 8，klass 字段也可能变 8 字节，所有偏移重算。
- **紧凑对象头**：JDK 24 实验、JDK 25 转正（Project Lilliput，`-XX:+UseCompactObjectHeaders`），mark 与 klass 各 4 字节，identity hash 的存放方式也变了，旧的 8/12/16 偏移全部作废。
- **只给白名单 Unsafe**：包装类只暴露 `getInt`/`putInt` 时，用 `MethodHandles`/`VarHandle`/JNI 找第二条原语，或直接打包装函数自己的边界检查。
- **禁 exec 又禁文件**：只能 mmap 写 shellcode 或 ROP，flag 用 `open/read/write` 读；先 `strace` 确认 seccomp 放行了哪些 syscall，别默认 `openat` 一定可用。
- **非 HotSpot 运行时**：OpenJ9、GraalVM native-image、Android ART 的对象布局与 code cache 实现都不同，`java -version` 先确认实现，本文偏移不适用。
- **容器 ptrace 限制**：`jhsdb`/`gdb -p` 需要 `SYS_PTRACE` 与 `ptrace_scope=0`，否则只能靠 `hs_err` 与 core dump 离线分析。

## 工具与脚本模板

**模板一：环境与参数探测**（先跑一遍，确定可玩的能力边界）：

    java -version 2>&1
    java -XX:+PrintCommandLineFlags -version 2>&1 | head -3
    jcmd $PID VM.command_line
    jcmd $PID VM.flags | tr ' ' '\n' | grep -E 'Compressed|CodeCache|TLAB|Tier'
    jcmd $PID Compiler.codecache
    grep -E 'libjvm|libc|rwxp' /proc/$PID/maps | head

`VM.flags` 一行能看出压缩指针、code cache 上限、是否 `-Xint`；`Compiler.codecache` 给出三段 code heap 的起止地址，后面算 JIT 页偏移全指着它；`VM.command_line` 与 `java -XX:+PrintCommandLineFlags` 对照可发现脚本里被覆盖的参数。

**模板二：Java 侧原语骨架**（先读后写、用完改回，是防"改错偏移把堆写炸"的唯一习惯）：

    Field f = Unsafe.class.getDeclaredField("theUnsafe");
    f.setAccessible(true);                        // JDK 16+ 需 --add-opens
    Unsafe u = (Unsafe) f.get(null);
    long base = Unsafe.ARRAY_BYTE_BASE_OFFSET;    // 16 或 24
    long lenOff = base - 4;                       // 压缩 klass 下的 length 偏移
    byte[] a = new byte[0x100];
    int oldLen = u.getInt(a, lenOff);             // 先读，确认偏移没错
    u.putInt(a, lenOff, 0x2000);                  // 再改，越界窗口 0x1f00 字节
    u.putInt(a, lenOff, oldLen);                  // 用完改回去，避免 GC 崩

`ARRAY_BYTE_BASE_OFFSET` 随压缩指针开关变化，别硬编码 16；`setAccessible` 之后的 `get(null)` 才是 `theUnsafe` 实例，JDK 16 之前不需要 `--add-opens`。

**模板三：崩溃现场与符号**（先看 `hs_err`，再决定要不要 attach）：

    grep -B1 -A4 'Problematic frame' hs_err_pid*.log
    nm -D --defined-only $JAVA_HOME/lib/server/libjvm.so | grep -c ' T JVM_'
    printf 'universe\nquit\n' | jhsdb clhsdb --pid $PID
    gdb -p $PID -batch -ex 'info proc mappings' -ex 'bt'

`Problematic frame` 的字母决定路线（`J`=JIT、`j`=解释器、`V`=VM、`C`=native）；`nm -D` 的 `JVM_*` 计数用来确认调试符号在不在；`jhsdb` 失败就退回 `gdb`，两者都拿不到再看 core dump。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 照搬博客上的固定偏移 | 第一次 `putInt` 就写坏邻接对象 | 先打印 `ARRAY_*_BASE_OFFSET`、`ARRAY_OBJECT_INDEX_SCALE` 与 `objectFieldOffset`，偏移现算 |
| 把 klass 指针按 8 字节写 | 只改了半个指针，对象类没变 | 看 `UseCompressedClassPointers`，4 字节就 `putInt`，8 字节才 `putAddress` |
| 越界写之后立刻 `new` | 新对象分配在别处，覆盖无效 | 先堆喷固定布局，或 `-XX:-UseTLAB` 让分配走共享路径 |
| 改了 `nmethod` 入口但不生效 | 调用照常返回旧结果 | 方法被内联或已 deopt，用 `-XX:-Inline`/`CompileCommand`，或改 `verified_entry_point` |
| code cache 写得进却不执行 | 没有 SIGSEGV 也没有 shell | 页是 `r-xp`/W^X，先看 `/proc/<pid>/maps`，必要时 `mprotect` 或改走 ROP |
| 直接用 `jhsdb hsdb --pid` | 进程挂住甚至退出 | 官方文档说明 attach 会让进程 hang，改用 core dump 离线分析 |

## 进阶方向

- 紧凑对象头（Project Lilliput）下重做对象头原语：4 字节 mark 里还剩什么，identity hash 去了哪。
- 读 `src/hotspot/share/oops/klass.hpp` 与 `arrayOopDesc`，把 `_layout_helper` 的位域画出来，验证自己算的元素宽度。
- JIT 代码注入：用 `-XX:+PrintAssembly` 对照 `nmethod` 的 relocation 段，找"能被数据影响的 call 目标"。
- 真实逃逸链：在 OpenJDK JBS 里搜 `MethodHandle` 与沙箱相关的 reproducer，看真实漏洞怎么绕过 `checkcast`。
- 用 `rr` 录 JVM 崩溃现场做确定性回放，注意 JIT 代码与 `rdtsc` 在重放下的限制需实测。

## 参考来源

1. OpenJDK JDK 源码仓库（`src/hotspot` 是对象布局与 code cache 的一手依据）—— https://github.com/openjdk/jdk，访问于 2026-12-10。
2. OpenJDK HotSpot Group（Runtime Overview、Serviceability 等文档入口）—— https://openjdk.org/groups/hotspot/，访问于 2026-12-10。
3. OpenJDK JEP 索引（偏向锁、分段 code cache、SecurityManager 等变更的出处）—— https://openjdk.org/jeps，访问于 2026-12-10。
4. `jhsdb` 命令手册（JDK 21，attach 与 core dump 两种用法）—— https://docs.oracle.com/en/java/javase/21/docs/specs/man/jhsdb.html，访问于 2026-12-10。
5. `sun.misc.Unsafe` javadoc（JDK 21，绝对地址读写与数组偏移常量的语义）—— https://docs.oracle.com/en/java/javase/21/docs/api/jdk.unsupported/sun.misc/Unsafe.html，访问于 2026-12-10。
6. Java 虚拟机规范 SE 21（字节码语义基线，解释器行为对照用）—— https://docs.oracle.com/javase/specs/jvms/se21/html/index.html，访问于 2026-12-10。