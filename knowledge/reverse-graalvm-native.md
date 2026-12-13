---
title: "CTF Reverse - GraalVM Native Image 逆向"
categories: ["reverse"]
topics:
  - "SubstrateVM 镜像布局与 ELF 节区"
  - "方法元数据与代码段定位"
  - "镜像堆常量池与字符串 xref"
  - "反射/资源可达性元数据残留"
  - "Ghidra 与 gdb 下的校验逻辑还原"
signals:
  - "二进制中出现 `com.oracle.svm.core` / `org.graalvm.nativeimage` / `SubstrateVM` 字符串"
  - "`file` 显示 statically linked、`ldd` 报 not a dynamic executable，但 `strings` 命中大量 `java/lang/*` 类名"
  - "`readelf -d` 无 `NEEDED libjvm.so`，`nm -D` 却有 `graal_create_isolate` / `graal_isolatethread_t`"
  - "`nm` 或 `.dynsym` 中出现 `Java_pkg_Class_method` 形式的 JNI 导出符号"
  - "`strings -n 5` 命中 `svm_heap`、`graal_isolatethread_t`、`com.oracle.svm.core.heap` 任一"
  - "报错文本含 `UnsupportedFeatureError` 或 `No instances of ... are allowed in the image heap`"
  - "体积 15–80MB、冷启动 <100ms，`-Xmx` 与 `JAVA_TOOL_OPTIONS` 完全不生效"
  - "DWARF 中函数名形如 `com.example.Main.check`，或带 `Java_` 前缀"
load_when: "样本是单文件原生可执行或 `-shared` 库且命中上述 GraalVM/SubstrateVM 特征，需要定位 Java 方法、还原常量与校验逻辑时加载本文"
---

# CTF Reverse - GraalVM Native Image 逆向

> **适用版本**：GraalVM CE/EE 21.x–24.x（JDK 11/17/21/24），SubstrateVM 结构在 22.3 后有小幅调整；JDK 8 遗产镜像已少见
> **最后更新**：2026-12-13
> **覆盖**：镜像布局与节区判读、方法元数据与符号面、镜像堆常量池 xref、反射可达性残留、Ghidra 重建、gdb 动态验证
> **参考**：GraalVM Native Image 参考手册、oracle/graal 仓库、ELF gABI、JNI 规范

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

先解决"这是什么"。Native Image 把 Java 程序提前编译成普通原生 ELF/PE/Mach-O，JVM 不在运行时里，所以 `java -jar`、`javap`、`jdeps` 这一套全部失效。判读按下面顺序做，命中一条就换对应路线。

- 看到 `file` 报 `ELF 64-bit LSB pie executable, statically linked`，`ldd` 报 `not a dynamic executable`，而 `strings` 里有成片 `java/lang/String`、`java/util/HashMap` → 静态链接的 AOT Java 运行时，优先怀疑 Native Image，其次才是 Go/Rust（Go 有 `go:buildid`、`runtime.main`；Rust 有 `core::panicking`、`.rustc`）。
- 看到 `.dynsym` 有 `graal_create_isolate`、`graal_isolatethread_t`、`graal_tear_down_isolate` → 这是 `native-image -shared` 产出的共享库，Java 逻辑经 C ABI 的 isolate 进入，不是 JNI 库。
- 看到 `nm -D` 里有 `Java_com_example_Main_check` → JNI 入口，符号名直接给出类与方法，可以跳过堆扫描，直接按 JNI 调用约定反汇编。
- 看到 `strings` 命中 `com.oracle.svm.core.jdk.UnsupportedFeatureError`、`Runtime reflection is not supported` → SubstrateVM 的错误路径被编进了镜像，说明构建时没有完整配置反射，运行期一旦走到这些分支就会抛异常。
- 看到 `strings` 命中 `com.oracle.svm.core.heap`、`svm_heap`、`HeapImpl` 之类 → 镜像堆实现，字符串常量在堆里以 Java 对象形式存在。
- 看到 `.debug_info` 非空且 `DW_AT_name` 是 Java 全限定名 → 这是带 `-g`/`-H:+SourceLevelDebug` 的调试构建，可以白拿方法名与行号，逆向成本骤降。
- 看到程序对 `-Xmx`、`-XX:+UseSerialGC`、`JAVA_TOOL_OPTIONS` 全部无反应、只认 `--vm.` 前缀参数 → 无 JVM，参数解析在 C 层。
- 看到二进制体积 15–80MB、`main` 里只有薄薄一层 `InitializeIsolate` 就跳进 `JavaMainWrapper` → Native Image 的 exe 形态。
- 看到 `.note.gnu.build-id` 存在、`.comment` 里有 `GCC` 或 `GraalVM` 版本串 → 可在版本串里直接读出构建工具链版本，用于对齐 GraalVM 版本与已知行为差异。

决策（看到 X → 下一步做什么）：

- 有 `graal_*` 导出 → 先 `nm -D` 列全导出，把 `graal_create_isolate` 当库入口，Java 侧逻辑在 isolate 初始化后的 `Java_*` 或 `@CEntryPoint` 符号里。
- 有 `Java_*` 导出 → 按 JNI 约定读参数（`(JNIEnv*, jobject, ...)`），返回类型看方法签名，优先反汇编这些函数而不是从 `main` 往下追。
- 全 stripped、无 debug → 主路径是"字符串地址 → 代码里的 8 字节立即数 → 候选函数"，直接进第 3 节 xref 流程。
- 有 DWARF → 先 `objdump --dwarf=info` 导出全部函数名，在 Ghidra 里按地址回贴名字，再找 `check`/`verify` 类命名。
- 字符串在文件里可见但代码里搜不到引用 → 引用的是 `String` 对象而非 `char[]` 首地址，先解一层对象头再搜。
- 静态字段有值、看不到 `<clinit>` 调用 → 类在构建期已初始化，常量已固化进堆，直接在 `.data` 侧找结果，别追初始化代码。
- 运行期报 `ClassNotFoundException`/反射错误 → 反射配置缺失导致该路径不可用，题目可能靠这条死路诱导，改找替身的直接比较逻辑。

补测清单（按序执行，命中即止）：

1. `file ./chall && ldd ./chall`，确认是否静态链接。
2. `strings -a -n 6 ./chall | grep -E 'com\.oracle\.svm|SubstrateVM|org\.graalvm' | head`。
3. `readelf -S -W ./chall | grep -Ei 'debug|symtab'`，判断符号/调试信息是否被剥。
4. `nm -C ./chall 2>/dev/null | grep -E ' (T|t|W) (Java_|graal_)'`。
5. `readelf --debug-dump=info ./chall 2>/dev/null | grep -m5 DW_AT_name`。
6. `strings -a -n 5 ./chall | grep -i 'image heap\|UnsupportedFeature\|isolate'`。

## 核心知识点

### 镜像三段式布局与运行时最小化

- Native Image 的产物固定分三块：代码段（Java 方法编译出的机器码，落在 `.text`）、镜像堆（构建期序列化好的对象图，含字符串、类对象、静态字段）、元数据（`Hub`、方法描述、异常表、GC 映射），三者一起被静态链接成单个可执行文件。
- 运行时是 SubstrateVM（包名 `com.oracle.svm.core`），没有解释器、没有 JIT、没有字节码加载器；动态类加载、运行期字节码生成、未配置的反射在默认配置下都不可用。
- 入口链是 `main`（C）→ `com.oracle.svm.core.JavaMainWrapper.run` → 用户 `main`；`-shared` 构建则改为 `graal_create_isolate` → 线程附着 → 用户入口。
- 默认 GC 是 Serial GC；22.x 起可用 `--gc=G1`，也提供 `--gc=epsilon`（不回收）用于极小镜像。GC 的存在意味着代码里会有 safepoint 轮询，读的是一个全局标志。
- 镜像堆的基址在构建期由链接脚本固定，因此代码对对象/字符串的引用经常是**直接的 8 字节地址立即数**，而不是 GOT 间接寻址——这是 Native Image 逆向最重要的抓手。
- 对象头按 SVM 的约定：8 字节 mark word + 4 字节 hub（压缩类指针）；数组对象随后是 4 字节 length，元素从对齐后的偏移开始。读堆时必须按这个布局解，不能当 C 结构体。
- 字符串是 Java 9+ 的紧凑布局：`String` 对象持有 `byte[] value` 与 `byte coder`，所以 `strings` 命中的是数组内容，不是以 `\0` 结尾的 C 字符串，长度信息在数组对象头里。
- 类元数据（`Hub`，即 class 对象）里有 vtable、itable、方法级 `CodeInfo`/`MethodMetadata`（版本间命名有差异，22.3 前后字段有调整），它把"元数据条目"和"代码段地址"绑在一起。
- 构建选项会明显改变产物：`-H:+ReportUnsupportedElementsAtRuntime` 把构建期报错推迟到运行期（错误串因此留在镜像里）、`-H:ReflectionConfigurationFiles`/`-H:ConfigurationFileDirectories` 决定反射可达性、`-H:+JNI` 决定 JNI 入口是否导出。
- `native-image` 默认做较激进的优化（内联、去虚化、常量折叠），方法边界经常被抹平；`-O0` 能显著保留方法结构，用于"重构建后对照理解"。
- 与 JVM 字节码的对应关系只剩语义层：一条 `String.equals` 可能被内联成十几个指令的比较循环，找"函数"不如找"数据流"。

下面三条命令依次看文件形态、运行时指纹与符号面，是这套路线的固定开场。

```bash
file ./chall && ldd ./chall 2>&1 | head -3
readelf -h ./chall | sed -n '1,12p'
strings -a -n 6 ./chall \
  | grep -Eio 'com\.oracle\.svm[a-zA-Z0-9_.]*|substratevm|org\.graalvm[a-zA-Z0-9_.]*' \
  | sort | uniq -c | sort -rn | head
nm -C ./chall 2>/dev/null | grep -E ' (T|t|W) (Java_|graal_)' | head -20
readelf -d ./chall 2>/dev/null | grep -c NEEDED
```

### 方法元数据、代码段与符号恢复

- 构建时加 `-g`（或 `-H:GenerateDebugInfo=1`、`-H:+SourceLevelDebug`）会在 ELF 里生成 DWARF，函数名可能是点号形式的 Java 全限定名，也可能是下划线形式，随版本与后端不同；先看一条 `DW_AT_name` 再决定匹配规则。
- 即使 `strip` 过，JNI 入口 `Java_<mangled>` 与 `-shared` 的 `graal_*` 仍可能在 `.dynsym` 里，这两类符号是"免费的命名"。
- 方法边界识别：SVM 在方法入口与循环回边插入栈溢出检查与 safepoint 轮询（读全局页/标志后比较跳转），这类固定模式可用 Ghidra 的 pattern search 批量标记候选函数入口。
- 字符串常量的典型引用形态：`lea rax, [rip+off]`（PIE）或 `movabs rax, 0x...`（固定基址），随后常跟一条 `mov`/`add` 去取 `byte[]` 首地址；只看第一条 `lea` 会停在对象头而不是字符数据。
- `String.length()`、`charAt`、`equals` 被内联后表现为"读数组长度 + 逐字节 `movzx`/`cmp` + 边界检查 `jae`"，所以校验循环在反汇编里通常是一段密集的比较块。
- 反射调用的目标方法必须可达：`Method.invoke` 只能命中被反射配置登记过的方法，因此 `Class.forName("...")` 的字符串与配置项可交叉验证某个类是否真的会被用到。
- 泛型与 lambda 会生成合成方法（名字含 `$`、`lambda$`），`-O0` 构建里这些方法边界最清楚，适合当"命名锚点"。
- 元数据里方法名以 UTF-8 存在堆中；如果 `strings` 能看到类名但 Ghidra 里找不到引用，先确认是不是通过 `Hub` 的 vtable 间接调用（虚调用在 AOT 后常变成表项加载 + 间接 `call`）。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 带调试构建 | `readelf -S` 中 `.debug_info` 非空 | 先导出方法名清单，再回贴 Ghidra |
| 仅 JNI 导出 | `.dynsym` 命中 `Java_*` | 直接按 JNI 约定反汇编该函数 |
| `-shared` 库 | 命中 `graal_create_isolate` | 从 isolate 入口进入，找注册的入口方法 |
| 全 stripped | 无 `.symtab`、无 debug | 走字符串 → 立即数 xref，不依赖符号 |
| 只有 vtable 调用 | 无直接 `call` 目标 | 追 `Hub` 的表项初始化，按 slot 索引映射 |

### 镜像堆：常量池与字符串 xref

- 第一步是划出镜像堆的范围：`readelf -S -W` 拿到每个节的 `Addr/Off/Size`，把 `strings -t x` 的偏移换算成虚拟地址，看命中落在哪个节，那个节就是堆或堆的一部分。
- 第二步是把"字符串数据地址"和"String 对象地址"分开：代码多数时候先引用 `String` 对象（或直接引用其 `byte[]`），两者相差 `String` 对象头（12 或 16 字节）加一个字段偏移，需要试。
- 第三步是在 `.text` 里搜 8 字节小端立即数。命中位置通常是 `movabs reg, imm64` 或 RIP 相对 `lea` 目标附近，反汇编一看就能确认。
- 第四步是把候选函数标出来：同一个字符串被多处引用时，往往一处是错误提示、一处是校验比较，两个 xref 都在同一函数内就基本锁定了。
- 运行时验证：`gdb` 里对候选地址 `x/4gx`，前两个字是 mark word 与 hub，第三/四个字才是 `value` 引用和 `coder`；再 `x/40bx` 看数组内容，能直接读出明文。
- 编码问题：ASCII 串在 LATIN1 下就是一个 `byte[]`，`x/s` 能直接出；含中文/emoji 的串会切到 UTF16，`strings` 默认看不到，要 `strings -e l`。
- 堆里不只有字符串：格式串、类名、异常消息、正则表达式、Base64 表、AES S-box 都可能以数组形式存在，扫这些比扫提示语更接近算法核心。
- 写个遍历器（按 8 字节对齐、校验 hub 指针落在镜像堆/元数据范围内）能恢复"对象地址 → 类型 → 内容"，比 `strings` 的裸偏移好用得多。

在 gdb 里读一个 Java String 的关键是先确认对象头，再解 `byte[]` 引用：

```bash
gdb -q ./chall \
  -ex 'set pagination off' \
  -ex 'b *0x4012a0' \
  -ex 'run < in.txt' \
  -ex 'x/4gx $rdi' \
  -ex 'x/48bx *(void**)($rdi+16)+16'
```

### 可达性元数据：反射、资源与 JNI 残留

- 反射元数据不是磁盘上的 `reflect-config.json`，而是被编进镜像堆的注册表；配置文件的"效果"是某些类/方法/字段被保留，类名字符串因此仍在堆里。
- 定位反射点的最好线索是 `Class.forName` 的实参：这些字符串必然在镜像里，找到它的 xref 就找到了反射调用点，再看后续 `getDeclaredMethod`/`invoke` 的常量。
- 资源文件（`resource-config.json` 登记的）会以 `byte[]` 形式嵌入堆；如果题目把 `/flag` 之类的路径编进去，堆里能搜到路径字符串，代码里能看到长度与校验。
- 序列化配置影响 `ObjectInputStream` 的可用类；看到 `serialVersionUID`、`java/io/ObjectInputStream` 字符串，说明走的是 Java 反序列化路径，攻击面在数据而不是比较逻辑。
- 代理配置（`proxy-config.json`）决定 `java.lang.reflect.Proxy` 能否生成；看到 `$Proxy`、`InvocationHandler` 字符串可判断。
- 若堆里出现 `META-INF/native-image/` 路径或 `reachability-metadata.json` 里的类名，说明构建用了 23.1+ 的仓库元数据机制，可按该机制推断哪些库被使用。
- 反向排除法很有用：`Class.forName` 的类若不在元数据里，那个分支在构建后就不可能成功，是纯诱饵，不必浪费时间去逆。
- JNI 配置决定字段偏移与访问器；`jni-config.json` 未登记的字段无法被 JNI 访问，所以导出函数能操作的字段是有限的，这能帮你缩小数据流范围。

### 构建期初始化：校验逻辑"消失"的根源

- `--initialize-at-build-time` 让 `<clinit>` 在构建期跑完：静态 final 常量、预计算表、甚至"校验结果"都直接落进镜像堆，运行期只剩一次字段读取。
- 典型症状：代码里找不到比较循环，只有一个全局字节/布尔被 `test` 后分支；而 `.data` 里躺着一段看起来像密文/摘要的常量。
- 这种题的解法不是"逆比较"，而是把常量提取出来，识别编码（Base64/hex/自定义字母表），再反推输入生成算法；必要时用 `-O0` 重构建把 `<clinit>` 追回来。
- `--initialize-at-run-time=<类>` 是相反配置，会把初始化推迟到运行期，此时 `<clinit>` 的调用点会保留在代码里，是重新找到算法入口的捷径。
- 构建期执行还会把 `MessageDigest`/`SecureRandom` 之类的对象实例序列化进堆，代码里只有一次虚调用；看到堆里有大块"状态"而代码里没有初始化逻辑，就该怀疑这一点。
- `-H:+TraceClassInitialization`（构建期选项）能打印哪些类在构建期初始化，如果有构建脚本或 CI 日志，这是最快的确认方式。
- 判据：如果同一段逻辑在 JVM 版本（如果有 `.class`/`jar` 对照）里存在、在 AOT 版本里消失，几乎可以断定是被构建期求值折叠了。
- 堆里若出现固定长度的 `byte[]`/`int[]` 且代码只读不写（S-box、CRC 表、置换表），基本就是构建期算好的查找表；用"长度 + 8 字节对齐 + 只读引用"三个特征可以快速把它们与普通字符串区分开。

### Ghidra 与 gdb 的分析路线

- Ghidra 用 ELF loader 直接导入，程序头布局与 `sh_addr` 对齐，不需要手工设基址；重点是把镜像堆所在节在 Listing 里标成数据，让指针分析器去建引用。
- 先跑一次自动分析，再用 `Search > For Strings` 找提示语；Ghidra 默认不把 SM 里的裸字节当字符串，必要时用 `Defined Strings` 手工圈。
- 导入 DWARF：Ghidra 11 的 DWARF 分析器能吃 `.debug_info`，函数名与行号会自动落到对应地址，这是性价比最高的一步。
- 对 `movabs` 引用的地址，用 `Set Equate` 把地址变成可读注释，反编译输出会立刻从 `0x5a1b20` 变成有意义的串。
- ARM64 变体要换搜索策略：取址是 `adrp xN, page` + `add xN, xN, #lo12`，按页地址搜 `adrp`，再在同一条附近的 `add` 里核对低 12 位，直接搜 8 字节立即数会漏。
- decompiler 对 SVM 的 `Object` 引用不友好，手工建一个 `String` 结构体（mark、hub、value、coder）并把关键引用 Retype，伪代码可读性会明显提升。
- 动态侧用 `gdb` 打断点验证候选函数：断点命中 + 输入变化能改变寄存器里的比较值，才算真正定位；只靠静态猜测容易把"错误提示构造"当成"校验"。
- 静态链接二进制里 `strace` 仍然有效（syscall 直接内联），用 `strace -e trace=read,write` 找输入读取点与输出点，能快速界定"从读入到判定"的窗口。

## 攻击链与解题流程

### Step 1 判定运行时与构建形态

**目的**：确认是不是 Native Image、是 exe 还是 `-shared`、符号与调试信息还剩多少，决定后续走符号路线还是堆扫描路线。

**命令**：

```bash
file ./chall; ldd ./chall 2>&1 | head -2
strings -a -n 6 ./chall | grep -c 'com.oracle.svm'
readelf -S -W ./chall | grep -E 'debug_info|symtab'
nm -D ./chall 2>/dev/null | grep -E 'graal_|Java_' | head
```

**失败分支**：`strings` 里没有任何 SVM 特征 → 先排除 Go（`go:buildid`、`runtime.main`）与 Rust（`.rustc`、`core::panicking`）；若确认是 Java 但不匹配，考虑是 JVM 打包（有 `libjvm.so`）或 Kotlin/Native。若 `nm` 报 `no symbols`，跳过符号路线，直接进 Step 2。

### Step 2 建立字符串锚点并划定镜像堆

**目的**：得到"内容—文件偏移—虚拟地址—所在节"的四元组，确认堆边界，为 xref 做准备。

**命令**：

```bash
strings -a -t x -n 5 ./chall | grep -iE 'flag|wrong|correct|input|denied|key' | head -40
readelf -S -W ./chall | awk '$0 ~ /\[/ {print $2, $4, $5, $6}' | head -20
strings -a -e l -n 5 ./chall | grep -iE 'flag|correct' | head -20
```

**失败分支**：文件里完全没有明文 → 用 `-e l` 试 UTF-16；仍无 → 判为运行期解密/压缩，改在 `gdb` 里 `b read` 后 dump 堆再搜。若字符串只在 `.rodata` 且没有 xref，考虑它被 `-H:+...` 特殊处理或压根是死数据。

### Step 3 由地址找代码引用

**目的**：把字符串（或其对象）地址当作立即数在 `.text` 里搜，得到候选指令偏移，再换算成虚拟地址。

**命令**：

```bash
python3 - <<'PY'
import struct
d = open('chall', 'rb').read()
for tgt in (0x5a1b20, 0x5a1b40):
    pat = struct.pack('<Q', tgt)
    i = d.find(pat)
    while i != -1:
        print(hex(tgt), '-> file off', hex(i))
        i = d.find(pat, i + 1)
PY
```

**失败分支**：零命中 → 先确认目标是不是 `String` 对象地址（换成数组地址再试）；仍是零 → 用 `objdump -d --no-show-raw-insn ./chall | grep -E 'movabs.*0x5a1b'` 搜部分字节，或改搜 4 字节低位（压缩引用场景）。ARM64 上改搜 `adrp` 页地址。

### Step 4 在 Ghidra 中重建并命名

**目的**：把候选函数变成可读的控制流与数据流，定位"读输入—变换—比较—分支"的骨架。

**命令**：

```bash
$GHIDRA/support/analyzeHeadless /tmp/gh proj1 -import ./chall \
  -postScript HeapStringXref.py -scriptPath ./scripts -deleteProject
```

**失败分支**：反编译结果被内联得无法阅读 → 用 `-O0` 重构建样本（若有构建脚本/源码线索）再看同位置；或改看 ARM64/汇编级模式。若 DWARF 存在但 Ghidra 没导入名称，手工跑一次 DWARF analyzer 再重命名。

### Step 5 动态验证与打补丁

**目的**：确认断点处就是校验点，并恢复输入或直接绕过。

**命令**：

```bash
gdb -q ./chall \
  -ex 'set disassembly-flavor intel' \
  -ex 'b *0x401abc' \
  -ex 'run < /tmp/in' \
  -ex 'x/16bx $rsi' -ex 'p $rdx' -ex 'c'
```

**失败分支**：断点不命中 → 用 `strace -f -e trace=read,write` 找真实输出点回推；或直接在 Step 4 找到的比较跳转上打补丁（`set {unsigned char}0x401abe = 0x90`），跑通后再反推正确输入。若补丁后崩溃，说明跳过了必要的副作用（如长度校验后的解密），退回上一个分支点。

## 常见变体与绕过

- **默认 exe 构建**：单一 ELF，`main` 只是壳；判据是 `readelf -h` 的 `Type` 为 `DYN`/`EXEC` 且无 `.dynamic` 中的 JVM 依赖。
- **`-shared` 共享库**：导出 `graal_create_isolate`/`graal_isolatethread_t`；判据是 `nm -D | grep graal_create_isolate` 命中。
- **JNI 入口库**：导出 `Java_pkg_Class_method`；判据是符号名里带 `_` 转义（`_1` 表示 `_`，`_00024` 表示 `$`）。
- **带 DWARF 的调试构建**：`.debug_info` 非空且函数名可读；判据是 `readelf -S | grep debug_info` 有内容。
- **`-O0` 构建**：方法边界规整、函数数量偏多、内联少；判据是对比同源码 `-O3` 产物时函数数量差一个量级。
- **静态链接 glibc**：`ldd` 报 `not a dynamic executable`，但 syscall 仍可被 `strace` 观察；判据是 `readelf -d` 无 `NEEDED`。
- **Windows PE 构建**：`file` 报 `PE32+ executable (console) x86-64`，无 GNU 符号；改用 `dumpbin /exports`、`PEBear` 看导入与节。
- **macOS Mach-O 构建**：`file` 报 `Mach-O 64-bit executable arm64`，入口在 `LC_MAIN`；用 `otool -l` 看 `__TEXT/__DATA_CONST` 布局。
- **UPX 加壳尝试**：Native Image 的节区布局常让 `upx -t` 失败；判据是 `readelf -S` 无 `UPX0/UPX1`，但文件熵高、`upx -d` 报错。
- **多语言镜像（GraalPy/GraalJS）**：堆里出现 `python3`、`polyglot`、`graalpython` 字符串；判据是 `strings | grep -i polyglot`。
- **Kotlin 编译后 AOT**：残留 `kotlin.Metadata` 注解字符串，方法名含 `$lambda`；判据是 `strings | grep -c 'kotlin/'` 明显偏高。

## 工具与脚本模板

- `file` / `ldd` / `readelf -hSsd`：判定文件类型、节区、动态依赖、符号表，是所有后续步骤的输入。
- `nm -C` / `objdump -T`：列出导出与局部符号，重点看 `Java_*`、`graal_*`。
- `strings -a -t x -n 5`：带偏移的字符串提取，配合节区表换算虚拟地址。
- `strings -a -e l`：UTF-16LE 提取，用于 Java 字符串字面量与宽字符常量。
- `objdump -d --no-show-raw-insn`：快速确认某地址是否为 `movabs`/`lea` 引用。
- `gdb`：断点、寄存器/内存检查、运行期对象解引用（`x/4gx`、`x/48bx`）。
- Ghidra：ELF loader + DWARF analyzer + 自定义 script，主力反编译环境。
- `rizin -w` / `radare2`：轻量 patch 与快速跳转，适合改一两个字节验证猜想。
- `pyelftools`：解析节区、符号、重定位，写 xref 扫描脚本的基础库。
- `capstone`：反汇编片段，用于批量识别 `movabs`/`adrp` 模式。
- `native-image` 本体：若有源码/构建参数线索，用 `-O0 -g` 重构建一份对照，能极大降低阅读难度。
- `strace` / `ltrace`：静态链接下仍可观察 syscall；动态构建下 `ltrace` 可看库调用。

下面这个脚本用 `pip install pyelftools` 装好依赖后可直接跑，负责把"字符串所在地址"翻译成"代码里的 8 字节立即数引用"：

```python
import re
import struct
import sys
from elftools.elf.elffile import ELFFile

path, needle = sys.argv[1], sys.argv[2].encode()
with open(path, 'rb') as f:
    elf = ELFFile(f)
    text = elf.get_section_by_name('.text')
    data = text.data()
    text_va = text['sh_addr']
    hits = []
    for sec in elf.iter_sections():
        if sec['sh_type'] == 'SHT_NOBITS':
            continue
        for m in re.finditer(re.escape(needle), sec.data()):
            hits.append((sec.name, sec['sh_addr'] + m.start()))
    for name, va in hits:
        pat = struct.pack('<Q', va)
        i = data.find(pat)
        while i != -1:
            print(f'{needle.decode()!r} @ {name}+{va:#x} <- text {text_va + i:#x}')
            i = data.find(pat, i + 1)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `strings` 有明文，代码里搜不到立即数 | 引用的是 `String` 对象或 `byte[]`，与字符数据差一层对象头 | 先解引用到数组地址，再用数组地址搜 8 字节立即数 |
| 断点打在 `main` 上很快就返回 | `main` 只是 isolate 初始化壳，逻辑在 `JavaMainWrapper.run` 之后 | 在 `read`/`write`/`exit` 上下断点回推调用栈 |
| `-Xmx`、`JAVA_TOOL_OPTIONS` 全部无效 | 没有 JVM，参数解析在 C 层 | 改用 `--vm.` 前缀参数或直接改堆上限常量 |
| Ghidra 里变量全是 `undefined8` | 无类型信息、无 DWARF，SVM 对象不是 C 结构 | 手工建 `String`/`byte[]` 结构体并逐处 Retype |
| 重构建的二进制布局与原文件完全不同 | 优化级别、GraalVM 版本、构建参数不一致 | 重构建只用于理解构造，地址以原文件为准 |
| `objdump` 报无符号 | 被 strip 且未带 `-g` | 转 DWARF 检查；无则走字符串 → 立即数 xref |
| ARM64 上搜不到 8 字节立即数 | 取址用 `adrp`+`add` 两指令拼页地址 | 按页地址搜 `adrp`，再在同函数内匹配低 12 位 |
| 误判成 Go 二进制 | 两者都静态链接、都带大字符串表 | 搜 `go:buildid`/`runtime.main`；GraalVM 搜 `com.oracle.svm` |

验证（满足才算完成）：

- 验证：候选地址在 `gdb` 下断点命中，且改变输入能让该处比较的寄存器值变化，才算定位到真正的校验点。
- 验证：补丁后程序走的是"正确输入"该走的分支（输出/退出码一致），而不是靠跳过导致崩溃，才算绕过成功。
- 验证：`readelf -S` 里字符串的 `sh_addr` 落在所判定的堆节范围内，锚点才算有效。
- 验证：Ghidra 中候选函数的 xref 同时引用提示串与比较指令，逻辑链才算闭环。
- 验证：脚本输出的 `text` 地址用 `objdump -d` 回看确实是一条 `movabs`/`lea`，脚本偏移才算无误差。
- 验证：补丁只改必要的 1–2 字节且未越过指令边界，才算可复现（记录下来给 writeup）。

## 进阶方向

- 写一个 SVM 对象图遍历器：按 8 字节对齐扫描堆，用 hub 指针合法性判类型，输出"对象地址—类名—内容"，比 `strings` 提供更强的语义锚点。
- 对比 `-O0` 与默认优化、`--gc=epsilon` 与 Serial GC 的产物，量化内联与 GC 轮询对函数边界的影响，形成"函数识别启发式"。
- 研究 `CodeInfo`/`MethodMetadata` 的实际布局，写 Ghidra analyzer 直接恢复方法名与参数类型，摆脱对 DWARF 的依赖。
- 研究 PGO（`--pgo`）对分支布局的改变，评估它对静态 patch 稳定性的影响。
- 研究 `-H:+SourceLevelDebug` 生成的信息能否逐行映射回 Java 源码，构造一个 AOT→Java 的 source map 工具。
- 研究 `-shared` 的 C ABI（`graal_isolate_t`/`graal_isolatethread_t`），写 harness 直接调用 Java 逻辑（对纯算法题往往比逆向更快）。
- 研究 LLVM 后端（`-H:CompilerBackend=llvm`）产物与默认后端在调用约定、栈帧上的差异，检验现有启发式的可迁移性。

## 参考来源

- GraalVM Native Image 参考手册：https://www.graalvm.org/latest/reference-manual/native-image/ （访问于 2026-12-13）
- GraalVM Reachability Metadata（反射/资源/JNI 配置规范）：https://www.graalvm.org/latest/reference-manual/native-image/metadata/ （访问于 2026-12-13）
- GraalVM Native Image 指南索引（静态链接、静态可执行文件等）：https://www.graalvm.org/latest/reference-manual/native-image/guides/ （访问于 2026-12-13）
- oracle/graal 仓库（SubstrateVM 源码，含 `com.oracle.svm.core`）：https://github.com/oracle/graal （访问于 2026-12-13）
- System V ABI / ELF 规范（gABI 4.1）：https://refspecs.linuxfoundation.org/elf/elf.pdf （访问于 2026-12-13）
- JNI 规范（`Java_*` 符号名转义规则）：https://docs.oracle.com/javase/8/docs/technotes/guides/jni/spec/jniTOC.html （访问于 2026-12-13）
- Ghidra 仓库（ELF/DWARF 分析与脚本接口）：https://github.com/NationalSecurityAgency/ghidra （访问于 2026-12-13）
- pyelftools（节区/符号/重定位解析）：https://github.com/eliben/pyelftools （访问于 2026-12-13）
