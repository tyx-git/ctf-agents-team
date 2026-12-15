---
title: CTF Reverse - Dart / Flutter 逆向：AOT snapshot、ObjectPool 与 blutter
categories:
  - reverse
topics:
  - Dart AOT
  - Flutter engine
  - libapp.so
  - blutter
  - reFlutter
  - kernel_blob
  - ObjectPool
signals:
  - libapp.so
  - libflutter.so
  - flutter_assets
  - kernel_blob.bin
  - Dart snapshot
load_when: 题目是 Flutter/Dart 应用，或需要在 libapp.so 中定位 Dart 函数、对象池与字符串。
---

# CTF Reverse - Dart / Flutter 逆向：AOT snapshot、ObjectPool 与 blutter

> **适用版本**: Flutter 3.10–3.32、Dart 2.19–3.9；blutter 对 Dart 3.x 支持以 README 的 dart 版本表为准
> **最后更新**: 2026-12-14
> **覆盖**: Flutter 产物结构、libapp.so ELF 与 snapshot 头、blutter/reFlutter、ObjectPool、CodeSourceMap、kernel_blob 与 dill、Frida hook、字符串恢复
> **参考**: Dart SDK vm/snapshot、blutter、reFlutter、OWASP MASTG Flutter
> **边界**: 本文只看 Flutter/Dart 自身的产物与快照；Unity/IL2CPP 见 `knowledge/reverse-unity-il2cpp.md`，原生 so 的通用 ELF 分析见 `knowledge/reverse-ida-ghidra-automation.md`，APK 结构见 `knowledge/reverse-apk-signing.md`。

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- APK 里同时出现 `lib/*/libflutter.so`（engine，C++）与 `lib/*/libapp.so`（Dart AOT 产物）：这是 release 包的稳定特征，两者缺一往往说明被壳改过。
- `assets/flutter_assets/` 下有 `AssetManifest.json`、`FontManifest.json`、`NOTICES.Z`，资源路径就是 Dart 业务逻辑的线索。
- `assets/flutter_assets/kernel_blob.bin` 存在 → debug 或 profile 构建，Dart 代码是 dill 内核而不是机器码，分析难度骤降。
- iOS IPA 里是 `Frameworks/App.framework/App`（arm64 Mach-O）+ `Frameworks/Flutter.framework/Flutter`；macOS/Windows/Linux 桌面版是 `data/flutter_assets/` 加 `libapp.so`/`app.so`。
- `strings libapp.so | grep "Dart VM version"` 能直接读出版本字符串，这决定了后面所有工具的选型。

### 5 分钟检查清单

```bash
unzip -l app.apk | grep -E "libflutter|libapp|flutter_assets|kernel_blob"
unzip -p app.apk lib/arm64-v8a/libapp.so > libapp.so
strings -a libapp.so | grep -m3 "Dart VM version"
xxd -l 128 libapp.so
readelf -S libapp.so | head -30
strings -a libapp.so | grep -iE "flag|ctf|correct|wrong" | head -20
```

第一条命令确认产物形态；第二条抽出 Dart 产物；第三条拿版本；第四条看 ELF 头与节表是否完整（有没有被整体加密）；第五条看 `.rodata` 里是否直接躺着 snapshot；最后一条做一次明文检索，运气好时 flag 逻辑的提示串就在这里。

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 只有 `libapp.so`，Java 层干干净净 | 业务逻辑全在 Dart AOT，走 blutter |
| 有 `kernel_blob.bin` | debug/profile 构建，走 dill 反编译路线 |
| `libapp.so` 的 `readelf -S` 报错或节名乱码 | 被加固/整体加密，需先脱壳 dump |
| `strings` 里出现 `Dart VM version: 3.x` | 版本可用，blutter 大概率直接支持 |
| `libapp.so` 无 `Dart VM version` 但能跑 | 自定义 engine 或版本串被抹，需手工比对 snapshot 哈希 |
| 函数名全是 `a`/`b` 这类短名 | 开启了 `--obfuscate`，但结构仍在，按调用图恢复 |
| Frida 附加即崩 | 有完整性校验或反调试，先 patch 再 hook |

## 核心知识点

### 1. Flutter 产物结构与构建类型

Flutter 应用的 Dart 代码在三种构建下以三种形态存在，先分清形态再选工具，否则所有后续步骤都会跑偏：

| 构建类型 | Dart 产物 | 位置 | 可直接读到什么 |
| --- | --- | --- | --- |
| debug | kernel（dill） | `assets/flutter_assets/kernel_blob.bin` | 完整 AST：类名、函数名、字符串、行号 |
| profile | kernel + AOT 混合 | `kernel_blob.bin`（可能保留）+ `libapp.so` | 大部分符号，部分优化 |
| release | AOT snapshot | `libapp.so` 的 `.rodata` | 机器码 + 对象池，无源码结构 |
| release（拆分符号） | AOT + `app.android-arm64.symbols` | 与 APK 并列 | 函数名与行号映射 |

`kernel_blob.bin` 只在 JIT 运行时存在：Flutter 在 debug 模式下由 VM 直接加载 dill，release 模式则由 `gen_snapshot` 把 dill 编译成 AOT 指令与堆快照，打包进 `libapp.so`。所以「release 包里找 kernel_blob」一定是白费力气，除非题目特意拼了一个假包。

`libapp.so` 本身是标准 ELF shared object：ELF 头 + 节表，`.text` 是 Dart 代码（AOT 编译产物），`.rodata` 里是 Dart snapshot，`.data`/`.bss` 是运行时数据。release 包会 strip 掉 symtab，但 `.dynsym` 里仍可能残留少量导出符号（比如 `_kDartVmSnapshotData`、`_kDartIsolateSnapshotData` 这类 entry point 标记），这是判断「是不是标准 Flutter 产物」的可靠依据。

桌面端产物略有差异：Windows 是 `data/app.so` + `flutter_windows.dll`，Linux 是 `lib/libapp.so` + `libflutter_linux_gtk.so`，macOS 是 `.app/Contents/Frameworks/App.framework/Versions/A/App`。iOS 的 `App.framework/App` 是 Mach-O，blutter 不支持，只能走 IDA + 对象池手工分析，或者先在越狱设备上 dump 出内存再做符号恢复。

还有一个容易忽略的判定依据是「入口导出符号」。标准产物里 `libapp.so` 会导出 `_kDartVmSnapshotData`、`_kDartVmSnapshotInstructions`、`_kDartIsolateSnapshotData`、`_kDartIsolateSnapshotInstructions` 四个符号（有的版本被 strip，但字符串仍在 `.dynstr` 里）。它们分别指向 VM 快照数据、VM 指令、isolate 快照数据、isolate 指令。用 `readelf --dyn-syms libapp.so | grep Dart` 能列出来；如果四个都在，说明产物结构完整，可以直接按「数据/指令」两段来规划 dump；如果只剩一两个，说明被壳改过，得先还原加载流程。

体积也是线索：debug 包里 `libapp.so` 往往只有几百 KB（甚至没有），release 包随业务代码增长到 5–30 MB；若 release 包的 `libapp.so` 只有 1 MB 且 `readelf` 正常，多半是「壳里塞了一个空壳 so，真实快照在别处」。这种时候优先找 assets 下的加密文件或自定义扩展名（`.bin`、`.dat`、`.dex` 之外的 blob），而不是继续啃 so。

### 2. libapp.so 的 snapshot 头与版本字段

`libapp.so` 的 `.rodata` 起始处是一段 Dart snapshot 头，格式随 SDK 版本演进但前几个字段稳定：

```text
offset 0x00  u32  magic        0xf5f5dcdc（full AOT snapshot）
offset 0x04  u32  length       快照总长度（含头）
offset 0x08  u32  kind         kFullAOT / kFull / kKernel 之一
offset 0x0c  ...  version string "Dart VM version: 3.7.2 (stable) ..."
```

版本串是最有价值的一行：blutter、reFlutter、dill 解析器都要求版本匹配，因为 ObjectPool 的 entry 编码、类布局、字符串头在不同 Dart 版本间改过多次。判定方法：

```bash
strings -a libapp.so | grep -m1 "Dart VM version"
strings -a libflutter.so | grep -m1 "Dart VM version"
xxd -s 0 -l 64 libapp.so
```

如果两条命令给出的版本不一致，说明 `libapp.so` 与 `libflutter.so` 不是同一次构建的产物（被替换过 engine），此时以 `libapp.so` 里的版本为准——AOT 快照由 `gen_snapshot` 生成，它的版本才是对象池布局的权威来源。

snapshot 头之后是若干 section，AOT 里典型有四块：Instructions（代码，按函数连续排布）、Rodata（只读对象与对象池）、Isolate snapshot（初始堆：类、全局变量、常量）、以及可选的 CodeSourceMap（行号与内联信息）。这四块在 ELF 里通常映射到 `.text` 与 `.rodata` 两节，所以 `readelf -S` 看起来平平无奇，真正的结构要靠解析头才能展开。

若 `.rodata` 开头不是 `0xf5f5dcdc`，说明快照被加密或搬运过：要么是商业壳，要么是题目自定义的加载器。此时先在设备上跑起来，用 Frida 在 `dlopen` 之后 dump `libapp.so` 的内存镜像，再按同样的偏移找 magic。

头之后的 section 布局由「长度 + 对齐」串起来，读法比记偏移更稳：先读 magic、length、kind，再读 version 串长度，跳过版本串（含 NUL 终止与对齐填充），随后是 Instructions 段的长度与数据、Rodata 段的长度与数据。各段都按 8 或 16 字节对齐，所以「长度不对齐」本身就是信号——说明前面某个字段读错了，通常是 kind 判错导致紧随其后的字段语义变化。

`kind` 字段值得单独记：`kFull`（JIT 全快照）、`kFullAOT`（AOT，release 产物）、`kKernel`（dill 内核）。CTF 里偶尔会遇到把三种包混装的情况，比如 release 的 `libapp.so` 里塞了 `kKernel` 段作为提示。判定方式是看 kind 值是否与文件实际内容一致：`kKernel` 段的特征是开头有 kernel 二进制版本号与 `kernel` 魔数，而不是机器码。

还有一个「版本兜底」技巧：当版本串被抹掉时，用 snapshot 里的对象池条目数、类数量、字符串表长度与已知 SDK 版本的统计特征比对（例如某版本固定有 1,200 个 core 库类），配合 `dart --version` 的发布节奏推断最接近的版本，再拿 blutter 逐个试。

### 3. blutter 的版本匹配与输出解读

blutter 是目前最好用的开源 Dart AOT 反汇编器：它解析 snapshot 头、恢复对象池、把每个 Dart 函数反汇编成带对象池注释的汇编，并输出类/函数/字符串索引。

```bash
git clone https://github.com/worawit/blutter
cd blutter && python3 scripts/install_deps.py
python3 blutter.py path/to/lib/arm64-v8a out_dir
```

它需要 `libapp.so` 与同目录的 `libflutter.so`（后者用于交叉校验版本），输出三件套：

- `asm/`：每个 Dart 函数一个 `.asm` 文件，行内注释形如 `PP+0x1a2b`，表示该指令引用的对象池项。
- `pp.txt`：对象池全量转储，含字符串、类型、类名、函数名（若未混淆）。
- `objs.txt`：按地址列出的对象详情，便于反查。

版本匹配是最大的坑。Dart 3.x 内部又分多个快照格式小版本，blutter 的 README 维护了一张「Dart 版本 ↔ 支持状态」表；版本差一两个小版本通常还能跑，差一个大版本（比如 2.19 vs 3.7）会直接解析错位，表现为字符串全乱、函数边界错乱。判定是否匹配的简单办法：`pp.txt` 里字符串是否可读、`asm/` 里函数数量是否与 `objs.txt` 的 Code 对象数接近。若字符串可读但函数少一半，多半是 CodeSourceMap 解析失败，而不是版本不匹配。

blutter 输出的是汇编级结果，阅读顺序建议：先在 `pp.txt` 里搜业务关键词（`flag`、`check`、`decrypt`），拿到字符串地址；再在 `asm/` 里 `grep` 该地址对应的 `PP+0x...`；最后顺着引用找到函数。对象池项是「按索引」引用的，`asm` 里的注释已经把索引翻译成偏移，直接搜偏移即可。

安装阶段最容易卡在依赖上：`install_deps.py` 会拉 Dart SDK 的一个精简副本（`dartsdk/`）与 `capstone`，网络受限时表现为「下载超时」而不是报错退出。离线场景可以手工准备同版本 SDK 放到 `dartsdk/`，再跳过该脚本。`blutter.py` 的第二个参数是输出目录，必须是空目录或不存在，否则旧输出会混进新结果，`grep` 时容易把上一轮的偏移当成这一轮的。

判读结果时注意 `asm/` 的命名：未混淆包文件名就是 `Class.method`（带 `_` 分隔），混淆包是 `a.b` 这种短名。函数体内的注释除了 `PP+0x...`，还会标出 `call` 的目标函数偏移，顺着 `call` 链能快速从「入口函数」走到「校验函数」。若某个函数体里出现大量 `ldrb`/`strb` 与 `cmp` 交替，基本就是逐字符比较，可以直接在 `pp.txt` 里找对应的常量字节串。

### 4. ObjectPool 布局与字符串/类型恢复

AOT 代码不直接内联字符串，而是用固定寄存器 PP（arm64 上是 x27，x86-64 上是 r15）指向对象池，再用「索引」寻址。对象池是「项数组」，每项有类型标记：

| Entry 类型 | 含义 | 在汇编里的样子 |
| --- | --- | --- |
| Tagged object | 指向堆对象（String、Type、Class、Code…） | `ldr x0, [PP, #0x1a2b]` |
| Immediate | 内联立即数（int32/int64 常量） | `mov w1, #0x2a` 或从池里取 |
| Native entry | FFI/native 函数入口 | `NativeFunction` 包装 |

字符串对象在 arm64 上是 `OneByteString`/`TwoByteString`：头 8 字节含 tags（低位标记类型）、hash、length，紧随其后是字符数据。长度 > 64 的字符串会存成 `TwoByteString` 或外部数据。手工从 `objs.txt` 读到地址后，可以直接在 `libapp.so` 里按「头 + 数据」的布局 dump 出整串，这是绕过 `--obfuscate` 的最快方式：混淆只改名字，不改对象池里的字符串内容。

类型恢复更麻烦一些：`Type` 对象引向 `Class`，`Class` 引向名称字符串。未混淆时 `pp.txt` 里会直接给类名；混淆后类名变成 `a`、`b`，但「哪个类有 `decrypt` 方法」「哪个类的字段被反复读写」这类结构信息仍然保留，配合调用图可以恢复出「这大概是 AES 封装类」的语义。

arm64 调用约定要记牢：参数在 `x0`–`x7`，返回值 `x0`，PP 是 x27、THR 是 x26（线程寄存器，指向 Isolate 组）。Frida 里读参数时，指针值带 tag（低位标记），打印前要 `& ~0x7` 之类的去标记，否则 `readUtf8String` 会崩。

对象池的索引是「无符号小整数」，`ldr x0, [PP, #0x1a2b]` 里的 `0x1a2b` 是**字节偏移**而不是项号，项号 = 偏移 / 8（arm64 每项 8 字节）。blutter 的注释已经把两者对齐，但手工读 IDA 时要用除法换算，否则会定位到相邻项。池里还有一类「间接对象」：项的值不是对象指针，而是指向另一块 data 的偏移（例如大常量数组），这类项在 `objs.txt` 里显示为 `[indirect]` 或多层引用，读字符串时要注意跟着跳一次。

`--obfuscate` 对对象池的影响只有「名字字符串内容」，不影响结构。所以恢复语义的可靠顺序是：先恢复字符串（内容不变）→ 再按字符串引用关系聚类函数 → 最后才猜类名。很多题目的 flag 校验只需要前三步，不需要完整类名。

### 5. CodeSourceMap、符号与栈回溯

CodeSourceMap 是 AOT 快照里的「地址 → 源码位置」映射，Dart 的异常栈与 `--obfuscate` 之前的行号信息都靠它。它不参与执行，但对逆向极有价值：

- 未混淆包：CodeSourceMap 能把机器码地址映射回 `lib/xxx.dart:行号`，直接告诉你「这段代码来自哪个文件」。
- 混淆包：文件名与函数名被替换成短串，但 CodeSourceMap 的**结构**仍在，行号连续区间能帮你切分函数边界。
- 拆分符号的包：`app.android-arm64.symbols` 与 CodeSourceMap 互补，前者给函数名，后者给行号。

工具侧，blutter 会尽力解析 CodeSourceMap 并把行号注释进 `asm/`；若输出里没有行号，多半是这个版本（如 Dart 3.4+）改了 CodeSourceMap 编码，需要换 blutter 分支或用 `dart` SDK 自带的 `pkg/vm/bin/dump_kernel.dart` 之类工具交叉验证。

另一个「符号」来源是 engine 的导出表：`libflutter.so` 里保留了 `dart::`、`Dart_` 前缀的大量符号（即使 strip 过，`dynsym` 里仍有部分），可以用 `nm -D` 或 `readelf --dyn-syms` 找回「Dart 运行时初始化」「snapshot 加载」等关键函数，用于定位 VM service 启动点或 SSL 校验点。

栈回溯的实操价值在于「动态定位」：在 Frida 里 hook `Dart_Invoke` 或异常处理函数，打印调用栈，再用 CodeSourceMap（或 blutter 的地址表）把 PC 映射回 Dart 函数名，这比静态翻几百个 asm 文件快得多。

CodeSourceMap 还有一个反直觉的用途：它能暴露「哪些代码是框架生成的」。Flutter 的 widget build 方法、`_WidgetsFlutterBinding` 之类的框架代码会占据大量行号区间，业务代码的行号区间通常很窄且连续。按区间宽度做一次统计，宽度最小、又引用了业务字符串的那批函数，就是题目自定义逻辑，优先级最高。

另外，String 常量在 AOT 里可能被「规范化」：同一内容的字符串只存一份，多个函数共享同一个对象池项。这意味着在 `pp.txt` 里某个字符串只有一处，但引用它的 `asm` 文件可能有十来个。判读时要看引用者的调用关系，而不是假设「唯一引用」——这是漏掉关键函数的常见原因。

### 6. kernel_blob.bin 与 dill 路线

拿到 debug/profile 包时，`kernel_blob.bin` 是完整的 Dart kernel（dill），包含 AST、类型、常量、甚至源码级行号。这条路线的核心工具是 Dart SDK 自带的 kernel 工具：

```bash
# 需要与包同版本的 Dart SDK
dart --version
dart pkg/vm/bin/dump_kernel.dart kernel_blob.bin kernel.dill.txt
```

输出是可读的 kernel 文本，类、方法、字符串常量、控制流都在里面。若 SDK 里没有该脚本（版本差异），可以用 `pkg/kernel/bin/` 下的 dump 工具，或直接用 `dart pkg/front_end` 的 API 写一个十行脚本遍历 `Component`。dill 是二进制格式，但格式自带版本号，SDK 版本不匹配会报 `Invalid kernel binary format version`，这时换对应版本的 SDK 即可。

kernel 路线还有两个衍生用法：一是 `kernel-service` 可以拿 dill 做增量编译实验；二是把 dill 里的字符串表整表导出（`strings` 也能凑合），配合反混淆脚本还原 `--obfuscate` 后的名字映射——混淆包如果同时带了 dill（profile），名字映射就是现成的。

真正 release 包里没有 dill，但题目有时会把 dill 塞进 assets 作为「提示」或自定义加载器的输入。遇到自定义加载器时，先 `strings` 找 `.dill`、`kernel_blob`、`isolate_snapshot` 等关键字，再顺着加载函数看它把数据喂给哪个 API。

自己写解析器时记住 dill 的入口结构：文件头是 `magic` + `formatVersion`，随后是若干 `Component` 段（program、libraries、constant table、metadata）。`Component` 里的 `Library` 按 URI 组织，`Class` 挂着 `Procedure` 与 `Field`，`Procedure` 的 `FunctionNode` 才是语句体。写递归遍历时只需要关心这五层，其余都是为优化服务的附属信息；十来行代码就能把「类名 + 方法名 + 字符串常量」全部导出成 JSON，用于后续脚本化搜索。

还有一个常见的坑：`kernel_blob.bin` 可能是被再压缩或加密的 dill（开头不是 kernel magic），此时先看 assets 里有没有对应的解密代码，或者找 `flutter_assets` 之外的兄弟文件（同一目录下的 `.json`、`.bin` 常是密钥与配置）。

### 7. reFlutter 重打包、VM service 与 SSL 校验 patch

reFlutter 的思路是「换 engine」：把 `libflutter.so` 换成 patch 过的版本，开启 Dart VM service 并关掉 TLS 校验，然后重打包 APK。

```bash
pip install reflutter
reflutter app.apk
# 选择 release/rebuild，输出 repacked.apk
adb install -r repacked.apk
# 启动后看 logcat 里的 "Dart VM service is listening on"
```

patch 点主要有两类。第一类是 VM service：release engine 默认不监听调试端口，patch 后会强制开启（reFlutter 约定端口 8888，实际以 logcat 输出为准）。第二类是 TLS：BoringSSL 的证书链校验函数（`ssl_crypto_x509_session_verify_cert_chain`，部分版本经 `ssl_verify_cert_chain` 包装）被改成直接返回 1，于是中间人抓包不受证书错误阻断。

这条路线的前提是「重打包能跑」：签名校验、完整性校验、SafetyNet/Play Integrity 都会让改包闪退。CTF 里常见做法是先 patch 校验函数（`signatures` 比对、`PackageInfo` 哈希），再重打包；或者干脆不重打包，用 Frida 在运行时 hook 同样的校验点。

VM service 一旦可用，收益是「看得到 Dart 层的运行时」：`flutter attach` 或 DevTools 可以列出 isolate、类、实例，甚至改字段。对 CTF 来说，最实用的两个操作是「在 check 函数上设断点看参数」和「直接读全局变量里的 flag 中间态」。

重打包的工程细节决定成败：`reflutter` 会保留原 APK 的 `AndroidManifest.xml` 与资源，只替换 `libflutter.so` 并重新签名，因此目标若校验「签名摘要」而不是「证书链」，改包会被识别。稳妥做法是先 `apktool d` 拆包、给 `libflutter.so` 打补丁、再用 `apksigner` 以原证书重签（拿到原证书时）；拿不到原证书就只能 patch 校验点。校验点的常见位置是 `PackageManager.getPackageInfo(...).signatures` 的哈希比对、`SafetyNet`/`Play Integrity` 的返回处理、以及自定义的 `libapp.so` 完整性检查。

补丁本身的证据链也值得记录：patch 前后各跑一次 `strings -a libflutter.so | grep -E "vm-service|Dart VM service"`，看端口串是否从无到有；patch 后启动，`adb logcat -s flutter` 应出现 `The Dart VM service is listening on ...`；若日志里没有但端口可连，说明 patch 用了硬编码端口，用 `ss -ltnp` 配合 `adb forward` 验证。

## 攻击链与解题流程

### Step 1：判定构建类型与产物完整性

**前置条件**：拿到 APK/IPA/桌面安装目录；有 `unzip`、`readelf`、`strings`。

**命令**：

```bash
unzip -l app.apk | grep -E "libapp|libflutter|kernel_blob|flutter_assets"
unzip -p app.apk lib/arm64-v8a/libapp.so > libapp.so
readelf -h libapp.so && readelf -S libapp.so | grep -E "text|rodata"
xxd -s 0 -l 32 libapp.so
```

**预期输出**：`readelf` 正常列出节表，`.rodata` 起始处能看到 `dc dc f5 f5`（小端 0xf5f5dcdc）或至少一段高熵数据；若 `readelf` 报错或节名异常，说明产物被处理过。

**失败分支**：

- `readelf: Error: ... not a valid ELF` → 原因：`libapp.so` 被整体加密 → 下一步：在设备上跑起来，Frida hook `android_dlopen_ext` 拿加载后的内存镜像。
- 有 `readelf` 但没有 `libflutter.so` → 原因：壳把 engine 改名或内置 → 下一步：搜 `strings` 里的 `Dart VM version` 定位真正的 engine。

### Step 2：读版本并选工具

**前置条件**：已抽出 `libapp.so`，可执行 `strings`。

**命令**：

```bash
strings -a libapp.so | grep -m1 "Dart VM version"
strings -a libflutter.so | grep -m1 "Dart VM version"
strings -a libapp.so | grep -m5 -E "kernel_blob|isolate_snapshot|_kDart"
```

**预期输出**：形如 `Dart VM version: 3.7.2 (stable) ...`。两条命令版本一致 → blutter 直接用；不一致 → 以 `libapp.so` 为准，并怀疑 engine 被替换。

**失败分支**：

- 两条都没有版本串 → 原因：字符串被抹或加密 → 下一步：用 snapshot 头的 kind/magic 反推大版本，或直接尝试 blutter 的多个分支。
- 有 `kernel_blob` 相关串但没有 dill 文件 → 原因：自定义加载器 → 下一步：找加载函数，看数据来源（assets/网络）。

### Step 3：blutter 反汇编并定位候选函数

**前置条件**：Dart 3.x；有 Python 3.10+；能联网装依赖（或离线拷贝 blutter 的 deps）。

**命令**：

```bash
python3 blutter.py lib/arm64-v8a blutter_out 2>&1 | tail -20
grep -n -iE "flag|check|verify|decrypt" blutter_out/pp.txt | head -20
ls blutter_out/asm | wc -l
```

**预期输出**：`pp.txt` 里出现业务字符串及其对象池偏移；`asm/` 函数数量与 `objs.txt` 的 Code 对象数同量级；关键字符串旁能看到引用它的偏移。

**失败分支**：

- `pp.txt` 字符串全是乱码 → 原因：Dart 版本不匹配 → 下一步：按版本换 blutter 分支，或用 `--dart-version` 显式指定。
- 函数数量远少于预期 → 原因：CodeSourceMap/Code 对象解析失败 → 下一步：换版本，或改用 `objs.txt` 里的地址直接反汇编。

### Step 4：从对象池回到算法

**前置条件**：已定位候选字符串/类；能读 `asm/` 与 `pp.txt`。

**命令**：

```bash
grep -rn "PP+0x1a2b" blutter_out/asm | head
sed -n '1,80p' blutter_out/asm/<候选函数>.asm
grep -n "0x1a2b" blutter_out/objs.txt
```

**预期输出**：找到引用该偏移的函数，asm 里能看到 `ldr`、`cmp`、循环跳转；`objs.txt` 确认该偏移对应哪个对象（字符串/类/常量表）。

**失败分支**：

- 搜不到引用 → 原因：字符串由运行时拼接或解密 → 下一步：hook 字符串构造函数或解密函数，动态取返回值。
- 函数被内联成一大坨 → 原因：AOT 内联优化 → 下一步：按 CodeSourceMap 的地址区间切分，找独立的小函数。

### Step 5：动态验证与算法还原

**前置条件**：设备可跑应用；能 Frida attach（或 reFlutter 重打包成功）。

**命令**：

```js
// 地址来自 blutter asm 的函数入口
const base = Module.findBaseAddress("libapp.so");
const fn = base.add(0x123456);
Interceptor.attach(fn, {
  onEnter(args) { console.log("arg0", args[0], "arg1", args[1]); },
  onLeave(ret) { console.log("ret", ret); },
});
```

**预期输出**：输入 `flag{test}` 时打印出参数与返回值，能看出「逐字符比较」或「分组变换」的中间值；与静态读出的常量表互相印证。

**失败分支**：

- attach 即崩 → 原因：完整性校验/反调试 → 下一步：先 hook `fopen("/proc/self/maps")`、`ptrace`，或直接用 reFlutter 的 patch engine。
- 打印出的指针不可读 → 原因：Dart 指针带 tag → 下一步：`args[0].and(ptr("-1").shl(3).not())` 去标记后再读。
- 结果是加密的 → 原因：动态解密后才比较 → 下一步：在 `leave` 处读返回的明文，而不是在 `enter` 处读密文。

## 常见变体与绕过

- **`--obfuscate` 混淆**：名字变短但结构不变，按调用图与字符串恢复语义。
- **字符串运行时解密**：静态搜不到明文，hook 解密函数返回值。
- **`libapp.so` 整体加密**：内存 dump 后在 dump 上找 snapshot magic。
- **自定义 engine**：版本串被改，blutter 识别失败，需手工比对 snapshot 布局。
- **iOS 产物**：`App.framework/App` 是 Mach-O，blutter 不支持，IDA + 对象池手工分析。
- **arm32/x86 包**：blutter 主干只支持 arm64，arm32 需用分支或手工。
- **拆分符号包**：`app.android-arm64.symbols` 可直接给函数名，优先用它而不是硬啃 asm。
- **多 ABI 包**：只分析设备实际加载的那个 ABI，其余是干扰。
- **壳 + Flutter**：先脱壳拿到原始 `libapp.so`，再走本文流程。
- **FFI/native 插件**：Dart 层只是壳，逻辑在 `libxxx.so`，转 IDA。
- **假 kernel_blob**：release 包里塞入的 dill 可能是诱饵，校验版本与内容一致性。
- **Dart 2.x 老包**：对象池编码不同，必须用对应版本的 blutter 分支。

## 工具与脚本模板

- **blutter**：Dart AOT 反汇编，输出 `asm/`、`pp.txt`、`objs.txt`。
- **reFlutter**：patch engine，开 VM service + 关 TLS 校验。
- **Frida**：动态 hook，配合 blutter 地址。
- **IDA Pro / Ghidra**：原生 so 与手工对象池分析。
- **`readelf`/`nm`/`objdump`**：ELF 结构与导出符号。
- **`strings`**：明文与版本串的第一手来源。
- **`apktool`/`unzip`**：拆包取产物。
- **`dart` SDK**：`dump_kernel.dart` 解析 dill。
- **DevTools / `flutter attach`**：连 VM service 看 isolate。
- **`jnitrace`**（可选）：FFI 调用链追踪。
- **自写 Python**：见下，按 snapshot 头粗解析版本与 section 边界。

```python
#!/usr/bin/env python3
"""只读解析：从 libapp.so 的 .rodata 里找 snapshot 头与版本串，不做任何修改。"""
import struct
import sys
from pathlib import Path

MAGIC = 0xF5F5DCDC

def scan(path: Path) -> None:
    data = path.read_bytes()
    off = data.find(struct.pack("<I", MAGIC))
    print(f"file={path.name} size={len(data)} magic_off={off:#x}" if off >= 0 else f"{path.name}: magic 未找到")
    if off < 0:
        return
    length, kind = struct.unpack_from("<II", data, off + 4)
    print(f"snapshot_len={length} kind={kind:#x}")
    tail = data[off:off + 512]
    for enc in ("ascii", "utf-8"):
        try:
            text = tail.decode(enc, "ignore")
        except UnicodeDecodeError:
            continue
        idx = text.find("Dart VM version")
        if idx >= 0:
            print("version:", text[idx:idx + 100].split("\x00")[0])
            break

for p in sys.argv[1:]:
    scan(Path(p))
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 拿 release 包找 `kernel_blob` | 翻遍 assets 也没有 | release 是 AOT，直接上 blutter |
| 版本差一个大版本 | 字符串可读但函数全错位 | 按 `Dart VM version` 换 blutter 分支 |
| 只看 Java 层 | 找不到任何业务逻辑 | 逻辑在 `libapp.so`，用 blutter |
| Frida 地址用文件偏移 | attach 即崩 | 用 `Module.findBaseAddress` + 相对偏移 |
| 指针不去 tag | `readUtf8String` 崩溃 | 先 `and ~0x7` 去标记 |
| 把混淆当加密 | 以为无法分析 | 混淆只改名字，字符串仍在池里 |
| 忽略多 ABI | 分析了 arm64 但设备加载 arm32 | 按设备 ABI 取 so |
| 重打包后闪退 | 签名/完整性校验 | 先 patch 校验或改用 Frida |
| 直接改 `libapp.so` | 加载失败 | 先修 ELF 校验或走内存 patch |
| 把 CodeSourceMap 当符号表 | 找不到函数名 | 它只给行号，名字靠 dill 或 symbols |

## 进阶方向

- Dart VM service 协议：直接发 JSON-RPC 取类、实例与字段。
- AOT 伪代码恢复：把 blutter 的 asm 提升为可读伪 Dart。
- FFI 与 platform channel 的跨层追踪。
- 自定义 engine 的 snapshot 布局差分（同版本不同构建）。
- 用 `dart` SDK 自己写 dill 解析器，替代第三方工具。

## 参考来源

- [blutter](https://github.com/worawit/blutter) — 访问于 2026-12-14
- [reFlutter](https://github.com/Impact-I/reFlutter) — 访问于 2026-12-14
- [Dart SDK - vm/snapshot.cc](https://github.com/dart-lang/sdk/blob/main/runtime/vm/snapshot.cc) — 访问于 2026-12-14
- [Dart SDK - object pool](https://github.com/dart-lang/sdk/blob/main/runtime/vm/object_pool.h) — 访问于 2026-12-14
- [OWASP MASTG - Flutter 逆向](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0156/) — 访问于 2026-12-14
- [Flutter 官方文档 - 构建模式](https://docs.flutter.dev/testing/build-modes) — 访问于 2026-12-14
- [Flutter 官方文档 - 混淆与符号](https://docs.flutter.dev/deployment/obfuscate) — 访问于 2026-12-14
- [Dart kernel 格式文档](https://github.com/dart-lang/sdk/blob/main/pkg/kernel/binary.md) — 访问于 2026-12-14
