---
title: "CTF Reverse - build-id 与出处追踪：从二进制回推到构建链"
categories: ["reverse"]
topics:
  - "build-id 的生成与 .note.gnu.build-id 结构"
  - "调试符号服务器与 debuginfod 检索"
  - "编译器/链接器版本与指纹提取"
  - "嵌入路径与源码树还原"
  - "跨样本同源判定"
signals:
  - "题目二进制未 strip，或带 .comment/.note 段"
  - "存在绝对路径字符串（/home/xxx/build/...）或构建机用户名"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - build-id 与出处追踪：从二进制回推到构建链

> **适用版本**：binutils 2.34–2.42（`--build-id` 默认 sha1）、GCC 9–13、Clang 10–18、MSVC 2019/2022（v142/v143）、elfutils 0.188+、GDB 12+、Go 1.18–1.22；具体版本以题目产物为准
> **最后更新**：2026-12-10
> **覆盖**：从 `.note.gnu.build-id` 取产物身份、经 debuginfod 与 debug 目录换回符号、抽 `.comment`/Rich 头/版本符号判定工具链，最终还原构建路径并做同源判定
> **参考**：GNU ld 手册的 `--build-id` 一节、elfutils 与 debuginfod 文档、GDB 手册的 Separate Debug Files 一章、DWARF 5 规范、Microsoft PE/COFF 规范、Go 命令文档的 buildinfo 说明，共 6 条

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

**信号：`file` 输出里带 `BuildID[sha1]=`**：说明链接器开了 `--build-id`，这串十六进制就是查符号的钥匙。补一条 `readelf -n` 确认 `descsz`：`0x14` 是 sha1，`0x10` 是 md5 或 uuid，其他长度是自定义十六进制串。

**信号：`readelf -S` 里 `.comment`、`.note.gnu.build-id`、`.gnu_debuglink` 仍在**：说明没被 `--strip-all` 连段删掉，优先走"换符号"而不是硬反汇编。只剩 `.dynsym` 而没有 `.symtab` 才叫真剥离。

**信号：字符串里出现 `/home/<user>/...`、`/build/...` 绝对路径或构建机用户名**：DWARF 或 assert 串没被清，直接进第 4 节做路径抽取，能拼回源码目录结构。

**信号：`.text` 开头是 `endbr64` 且 `.note.gnu.property` 带 IBT/SHSTK 位**：Ubuntu 19.10 之后默认 `-fcf-protection` 的产物，构建环境至少是那一代之后的发行版，可据此收窄年份。

**信号：build-id 以 `160000` 这类前缀出现**：40 位十六进制串的前 8 位只是哈希片段，不能当版本号读；真正有用的是"段是否存在"与"descsz 长度"，长度比前缀更能说明 style。

**信号：`.comment` 里同时出现两条不同发行版的 GCC 行**：说明至少有一个目标文件来自别的构建环境（第三方静态库或预编译的 crt），主程序编译器要按"出现次数 + 与主逻辑的优化风格是否一致"来判，不能取第一行。

## 核心知识点

### 1. build-id 的生成规则与 `.note.gnu.build-id` 结构

命令行侧只有两个开关：`-Wl,--build-id`（等价 `-Wl,--build-id=sha1`）与 `-Wl,--build-id=none`；style 还可写 `md5`、`uuid`、`0x…` 十六进制串，GNU ld 手册标注 `sha1` 为默认。Debian/Ubuntu 与 Fedora 的 gcc specs 本就带 `--build-id`，所以随手编一个也几乎总有这个段。

```text
$ readelf -n ./chall | sed -n '/build-id/,+2p'
  Owner                Data size    Description
  GNU                  0x00000014   NT_GNU_BUILD_ID (unique build ID bitstring)
    Build ID: 160000...（40 位十六进制）
```

note 本体是 `SHT_NOTE` 段，4 字节对齐，头部三个 `Elf_Nhdr` 字：`namesz=4`、`descsz`、`type=3`，随后是 `"GNU\0"`，再是哈希字节。`descsz` 直接暴露 style：20 字节对应 sha1，16 字节对应 md5 或 uuid，其他长度就是自定义串（`--build-id=0x1122` 只有 2 字节）。

`-z separate-code` 成为默认之后，note 段一般落在第一个只读段里，文件偏移与虚拟地址只差一个常量；要把 offset 换算成 vaddr 就先 `readelf -l` 取映射，别把文件偏移直接当地址用。

- **计算窗口**：ld 在所有段布局定稿后对整个输出做哈希，计算时 desc 视为全零，写回 desc 不改布局。所以 build-id 是"整份产物"的函数，改一行源码、换一个路径、换链接顺序都会变。
- **strip 不删它**：它不是符号表，`strip`/`objcopy --strip-all` 之后仍在，是发布二进制仅剩的"身份"。
- **uuid 不可复现**：`--build-id=uuid` 取 128 位随机值，每次构建都不同，只能当单次构建的序列号，不能做内容比对。
- **读取入口**：`readelf -n`、`objdump -s -j .note.gnu.build-id`、`file`（打印 `BuildID[sha1]=`）、`eu-readelf -n`（elfutils 版），PE 与 Mach-O 侧分别对应 `Rich` 头与 `LC_UUID`。
- **缺段的判读**：note 缺失无非两种原因，链接时给了 `--build-id=none`，或链接脚本把 `.note.*` 排除；此时按 build-id 换符号的路线直接作废，转 `.comment` 与版本符号。
- **事后改动不重算**：`objcopy` 改内容、打补丁都不会重算 build-id，它标记的是"ld 那一次链接"，不能用它发现后期补丁。
- **短串与固定串**：`--build-id=0x…` 可以写死常量，可复现构建流水线常这么干，这种短串的价值是"同一构建配置"的标记，不是内容校验。
- **判据**：先看 descsz 定 style，再看段是否落在 `PT_NOTE`（`readelf -l | grep NOTE`），最后才拿它去查符号。

### 2. 用途一：按 build-id 匹配调试符号与源码

拿到 stripped 二进制，第一反应不该是反汇编，而是拿 build-id 去换 `.debug`。GDB 的查找顺序是 `.gnu_debuglink` 指向的文件、同目录 `.debug/`、全局 `debug-file-directory`；有 build-id 时还会按固定路径规则拼出文件名。

```text
/usr/lib/debug/.build-id/3f/0a1b2c3d4e5f60718293a4b5c6d7e8f9001122.debug
                     ^^ 前两位十六进制做一级目录，其余 38 位做文件名
$ eu-unstrip -o ./chall.unstripped ./chall ./chall.debug
$ DEBUGINFOD_URLS=<server-url> gdb ./chall
```

- **debuginfod**：elfutils 的按 build-id 分发服务，`DEBUGINFOD_URLS` 给出服务器列表（空格分隔），`debuginfod-find debuginfo <buildid>` 取符号、`debuginfod-find source <buildid> <路径>` 取源码，命中后落盘到 `DEBUGINFOD_CACHE_PATH`（默认 `~/.cache/debuginfod_client`）。
- **gdb 侧开关**：`set debuginfod enabled on`、`set debug-file-directory /usr/lib/debug`、`show debug-file-directory`；`.gnu_debugaltlink` 指向 dwz 的补充文件，必须与主符号文件放在一起。
- **拆分侧**：`objcopy --only-keep-debug ./chall ./chall.debug` 再 `objcopy --add-gnu-debuglink=./chall.debug ./chall`，debuglink 里是文件名加 CRC32，改名就失效。
- **失败分支**：build-id 在但服务器没收录（自编译题最常见），退回按 debuglink 文件名手工找；仍无就放弃符号，转第 3 节的指纹路线。
- **`.debug` 文件自身也带 build-id**：值与主二进制相同，读一遍就能确认它确实是这颗二进制的符号，避免张冠李戴。
- **CRC 与 ID 双校验**：debuglink 里的 CRC32 只保证文件名与内容对得上，build-id 是内容寻址；两者冲突时以 build-id 为准。
- **多目录搜索**：`set debug-file-directory` 支持冒号分隔的多条路径，容器里符号常放在 `/usr/lib/debug` 之外，先用 `show debug-file-directory` 看默认值再追加。
- **符号与源码分开取**：debuginfo 里只有 DWARF，源码要另走 `debuginfod-find source`；不少服务器只索引前者，别以为"拉到了"就一定有源码。
- **补充文件别漏拷**：`dwz -m` 生成的补充文件走 `.gnu_debugaltlink`，只拷主文件会缺一半类型信息，容器里要按目录整体带走。
- **判据**：`readelf -S | grep -E 'debug|gnu_debuglink'` 有 `.debug_info` 就直接读，只有 debuglink 就走上面的路径规则。

### 3. 编译器与构建链指纹：`.comment`、Rich 头、`.go.buildinfo`

`.comment` 是链接期把各目标文件的同名段并起来的并集，常见行是 `GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0`、`clang version 15.0.7`、`rustc version 1.75.0`。并集意味着"有 GCC 行"不等于主程序由 GCC 编译，crt 与 libc 可能是另一套工具链的产物。

PE 侧没有 `.comment` 段，取而代之的是 Rich 头与 `.rdata` 里的 `Microsoft Visual C++` 版本串；MinGW 交叉编译出的 PE 反而带 ELF 那套 `.comment`，所以"GCC 行 + PE 容器"要立刻想到交叉编译，而不是怀疑认错了编译器。

```text
$ readelf -p .comment ./chall
String dump of section '.comment':
  [     0]  GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0
$ go version -m ./bin | head -4
./bin: go1.21.5
        path    example.com/chall
        mod     example.com/chall    (devel)
```

- **MSVC 的 Rich 头**：PE 里从 `DanS`（`0x536E6144`）到 `Rich`（`0x68636952`）之间是 XOR 过的 8 字节条目，密钥紧跟 `Rich`；每项由 `comp.id` 与引用次数组成，`comp.id` 高 16 位是产品 ID、低 16 位是 build 号，配合公开映射表可还原 VS 版本与链接顺序，也证明这个 PE 出自 MSVC 而非 MinGW。
- **Go**：`.go.buildinfo` 存 Go 版本、模块路径与构建设置，`go version -m` 直接打印；构建设置里出现 `-trimpath` 就说明路径已被清掉。
- **Rust**：版本串落在 `.comment`（部分工具链另有 `.rustc` 段），符号被 mangle，先用 `rustfilt` 还原再谈同源。
- **ELF 附带 note**：`.note.ABI-tag` 给出 `OS: Linux, ABI: 3.2.0` 一类最低 ABI；`.note.gnu.property` 的 IBT/SHSTK 位对应 `-fcf-protection`，与编译器家族无直接关系。
- **静态库会带出多条版本行**：静态链接时每个 `.o` 的 `.comment` 都并入，行数多说明静态依赖重，主程序的版本行要靠出现次数与上下文认。
- **C++ 的旁证**：`.gcc_except_table`、`.eh_frame` 的规模能区分是否 `-fno-exceptions`，与编译器家族无关，但常与 SDK 和发行版绑定。
- **判据**：`.comment` 多行并存时，用"哪一行与主程序的优化级别、栈帧风格一致"投票；PE 侧无 `.comment`，只能靠 Rich 头加 `__scrt_*`、`__security_cookie` 交叉确认。

### 4. 路径与源码线索：`__FILE__`、assert、`DW_AT_comp_dir`

未 strip 的二进制一半价值在路径字符串里。`__FILE__` 展开成命令行写的路径（`-ffile-prefix-map` 会重写），`assert` 失败串由 glibc 的 `__assert_fail(assertion, file, line, function)` 打印，四个参数全是编译期常量，把调用点 xref 出来就能拿到源码文件名与行号。

- **DWARF 三件套**：`DW_AT_name`（`0x03`）文件名、`DW_AT_comp_dir`（`0x1b`）编译时工作目录、`DW_AT_producer`（`0x25`）完整编译器命令行，后者常带 `-g -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2`。
- **`.GCC.command.line`**：由 `-frecord-gcc-switches` 生成，逐字保存整条 gcc 命令行，是构建脚本的直接证据；Fedora 默认开 `-grecord-gcc-switches`，所以 producer 里常能看到全部 flags。
- **重写选项的痕迹**：`-fdebug-prefix-map=old=new`、`-ffile-prefix-map=...`、clang 的 `-fdebug-compilation-dir`。看到 `/build/`、`.`、`/src` 说明做过重写，看到 `/home/alice/proj` 说明没做。
- **Rust/Go 的等价物**：panic message 里的 `src/main.rs:12:5` 是编译期常量；Go 的 `-trimpath` 把路径清成模块路径，缺绝对路径本身就是强信号。
- **行号表更完整**：`.debug_line` 的 file table 列出所有参与编译的源文件与头文件，比零散的 `__FILE__` 残留更全，能直接答"这个二进制由哪些 .c/.h 编成"。
- **时间戳也是线索**：`__DATE__`/`__TIME__` 字符串会把构建时间写进 `.rodata`，与路径、版本串组合可锁定构建批次。
- **源码树还原**：把绝对路径全部抽出、取公共前缀、按目录深度排序，可拼回 `src/`、`crypto/`、`util/` 的结构，再用 DWARF line table 的文件列表补全没出现在字符串里的头文件。
- **`-g1` 的判读**：有 `.debug_line` 却没有 `.debug_info` 说明只开了最低档调试信息，能恢复文件与行号、恢复不了类型；别因为看不到变量就断定没调试信息。
- **`.debug_str` 是富矿**：变量名、类型名、宏名都在这里，`strings` 抽不到的引用信息也在，按前缀聚类能看出模块划分。
- **编译单元边界**：每个 CU 对应一个源文件，`DW_TAG_compile_unit` 依次列出，顺序大致对应链接时的目标文件顺序，可反推构建脚本的排列。

```text
$ readelf --debug-dump=info ./chall | grep -E 'DW_AT_(name|comp_dir|producer)' | head -6
$ strings -a ./chall | grep -E '^/(home|build|src|workspace)' | sort -u
```

### 5. 依赖与版本符号：从 `DT_NEEDED` 反推发行版

`readelf -d` 的 `NEEDED` 是链接时真正用到的库，`SONAME` 是库自己的身份，两者合起来能画出目标运行环境。

```text
$ readelf -d ./chall | grep -E 'NEEDED|SONAME|RPATH|RUNPATH'
 0x0000000000000001 (NEEDED)   Shared library: [libcrypto.so.3]
$ readelf -V ./chall | grep -E 'GLIBC_2\.|GLIBCXX_'
  0x0010:   Name: GLIBC_2.34  Flags: none  Version: 5
```

- **版本符号**：`.gnu.version_r` 里的 `GLIBC_2.34`、`GLIBCXX_3.4.30` 是硬下界，`readelf -V` 或 `objdump -T` 可读。`GLIBC_2.34` 对应 glibc 2.34（Ubuntu 21.10 与 22.04 一档），`GLIBCXX_3.4.30` 对应 GCC 12 的 libstdc++，版本号直接锁定年代。
- **导入符号组合**：`nm -D --undefined-only` 的符号集能指纹化某个库版本，例如 `OPENSSL_3.0.0` 版本节点、`curl_easy_*` 的成组出现，比单看库名精确得多。
- **链接选项残留**：开启 `--as-needed` 后未直接使用的 NEEDED 会被删，出现"没直接用却依赖"的库说明链接时用了 `--no-as-needed`；`RPATH`/`RUNPATH` 则暴露构建机上的库路径。
- **别用 `ldd`**：老 `ldd` 会执行程序，CTF 样本不可信，一律改用 `readelf -d` 或 `objdump -p`。
- **静态链接残留**：静态链接时 `.comment` 并入 libc.a 的构建者版本，`strings | grep 'GNU C Library'` 与 `__libc_csu_init` 的有无可定 glibc 大版本。
- **pkg-config 时代残留**：`pkg-config --cflags` 的 `-D` 宏（如 `-DOPENSSL_API_COMPAT=0x10100000L`）与 `-I/usr/include/...` 常进 producer 或 `.GCC.command.line`，可反推依赖库与 ABI 档位。
- **版本表要整段扫**：`GLIBC_2.34` 只是"用到的最高版本"，不是全部；只看一条会低估年代，把 `readelf -V` 的版本表整段过一遍。
- **musl/Alpine 不适用**：musl 没有 glibc 版本符号，`DT_NEEDED` 只写 `libc.musl-x86_64.so.1`，这类样本不能套 glibc 年代表，改看 `musl` 字符串与静态链接形态。
- **静态 PIE 的判读**：既静态链接又 PIE 时没有 `DT_NEEDED`，`.comment` 与 `__libc_csu_init` 是少数线索，别把"无 NEEDED"当成依赖被裁剪。

### 6. 同源判定：build-id 只管"同一份文件"

build-id 相等只说明字节级是同一产物（或复现构建成功），它不能证明同源码；反过来 build-id 不同也不代表代码不同。

判定顺序直接决定结论可信度：先钉死"是不是同一份字节"，再退到"是不是同一份代码"，最后才是"是不是同一类实现"。反过来先做函数相似度，结论容易被编译器差异带偏。

- **`.text` 哈希**：`objcopy --dump-section .text=text.bin` 后算 sha256。两份样本 `.text` 一致而 build-id 不同，说明代码同一份、包装不同（不同 style、不同 debug 段、不同链接顺序）。
- **分向量比对**：`.comment` 行集合、Rich 的 `comp.id` 表、`DT_NEEDED` 集合、`.rodata` 常量，以及字符串池（排序去重后哈希，先剔除路径与版本串）。
- **模糊哈希**：`ssdeep` 抗小改动，`tlsh` 抗块重排，适合"只改了几个函数"的变体；`diaphora`/BinDiff 做函数级图匹配，给出重合函数数与相似度。
- **常量比代码更稳**：S 盒、密钥、错误串这类数据段内容换编译器也不变，按偏移排序后哈希，专抓"换壳不换算法"的题。
- **符号集合比对**：`nm -D --defined-only` 的导出集合差异能区分"改了几行"与"重写"，成本比函数级 diff 低得多。
- **注意 strip 的不对称**：一边有符号一边没有时，先把有符号侧的函数表当锚点对齐，再做地址无关的哈希，否则两边根本对不上。
- **分层判据**：字节 sha256、段级哈希、字符串池、函数级相似度、还原后的算法对拍，逐层下降；只有前一层判"不同"才降级，别一上来跑 diaphora。
- **构建可复现**：同镜像加 `SOURCE_DATE_EPOCH` 与 `-ffile-prefix-map` 重编，能复现出相同 build-id 才算真同源，这是最硬的证据。
- **SIMD 差异要单列**：AVX 与 SSE 版本的 `.text` 必然不同但算法等价，同源前先用 `-march=x86-64` 基线重编或改比常量，别把向量化差异误判成不同源码。
- **样本集合聚类**：把 `.comment`、`NEEDED`、字符串池哈希组成三元组，对一批题目排序，重复出现的组合往往来自同一出题人或同一构建镜像。

## 攻击链与解题流程

整条链路只有一句话：先把"产物身份"钉死，再用它换符号，最后用符号与版本信息反推构建环境。五步里任何一步失败，都往下一层退，不要在一个已证实不可得的资源上死磕。

### Step 1：固化容器并盘点 note 段

**目的**：确定 ELF/PE/Mach-O、位数与 note 集合，决定后面按哪套路径查符号。
**命令**：`file ./chall`；`readelf -hSW ./chall | grep -E 'note|comment|debug'`；`readelf -n ./chall`；PE 用 `pefile` 遍历 `RICH_HEADER` 与 `DEBUG` 目录。
**失败分支**：`file` 只报 `data`，先 `binwalk -E` 定位、`upx -d` 脱壳，拿到原始容器再回来；note 全缺说明 `--build-id=none`，跳到 Step 3。

### Step 2：把 build-id 换成符号与源码

**目的**：stripped 二进制带 build-id 时，换回 `.debug` 比反汇编省一个数量级的时间。
**命令**：`readelf -n ./chall | grep 'Build ID'`；按 `.build-id/xx/yyy.debug` 规则拼路径；`DEBUGINFOD_URLS=... debuginfod-find debuginfo <id>`；`eu-unstrip -o out ./chall ./chall.debug`。
**失败分支**：服务器没收录（自编译题的常态），改查 `.gnu_debuglink` 的文件名；仍无就放弃符号，转 Step 3。

### Step 3：抽编译器与构建环境

**目的**：确定编译器家族、版本与优化级别，决定反编译时按哪套栈帧与异常模型读。
**命令**：`readelf -p .comment`；`strings -a | grep -iE 'gcc|clang|rustc|go1\.'`；`go version -m ./bin`；PE 用 `richprint` 或 `pefile` 解 Rich 头。
**失败分支**：`.comment` 被删或只剩壳的版本，改用 `.note.ABI-tag`、`.note.gnu.property`、版本符号与序言风格反推，结论标注"低置信"。

### Step 4：还原路径与源码树

**目的**：把绝对路径拼回目录结构，定位题目逻辑所在文件与构建脚本位置。
**命令**：`readelf --debug-dump=info | grep DW_AT_comp_dir`；`strings -a ./chall | grep -E '^/(home|build|src|workspace)' | sort -u`；xref `__assert_fail` 或 `rust_begin_unwind` 的字符串参数。
**失败分支**：路径被 `-ffile-prefix-map` 重写成 `.` 或 `/build`，改用 `.GCC.command.line` 与 producer flags 反推构建方式。

### Step 5：同源与依赖收敛并写结论

**目的**：判定题目与已知样本是否同一源码，并给出可复现的构建假设。
**命令**：`objcopy --dump-section .text=t.bin ./chall && sha256sum t.bin`；`readelf -V` 取版本符号；`ssdeep`/`tlsh` 对比；`diaphora` 出函数级相似度。
**失败分支**：样本被混淆或加壳，只能给"构建环境假设 + 证据链"，并在笔记里明确哪些是推测。

## 常见变体与绕过

- **发布版 strip 但保留 build-id**：直接走 debuginfod 或 `.build-id` 路径；题目若自带 `.debug` 文件，先 `eu-unstrip` 再读，比在汇编里找算法快得多。
- **`--build-id=none` 的老工具链或自定义链接脚本**：note 全缺，改用 `.comment`、`.note.ABI-tag`、版本符号三路合判，别在"找不到 build-id"上纠缠。
- **交叉编译的 ARM/RISC-V 固件**：没有 build-id 概念，改看 `.ARM.attributes`/`.riscv.attributes` 里的架构、ABI 与 FPU 标记，同样能锁定工具链。
- **Go 静态二进制**：`.go.buildinfo` 是主证据，`go version -m` 一步到位；`-trimpath` 有无决定路径线索是否还存在。
- **Rust 二进制**：rustc 版本加 panic 路径（`src/main.rs:行号`），先 `rustfilt` 还原符号再谈同源，否则 mangle 名对不上。
- **Docker 多阶段构建**：路径常形如 `/home/user/build`，用 `GLIBC_2.34` 一类版本符号反推基础镜像，能推出构建时的发行版档位。
- **加壳/UPX/自解压**：build-id 属于壳层，脱壳后重算 `.text` 哈希；壳的 note 不能当原程序身份，先 `upx -d` 或内存 dump。
- **伪造 note 的题**：`.note.gnu.build-id` 是普通段、没有签名，任何人都能写；必须用 `.text` 哈希与版本符号交叉证伪，别信单一 note。

## 工具与脚本模板

先按"一条命令解决一件事"列清单，再补一段字符串池脚本；所有命令只读段头与字符串，几 MB 的样本也是毫秒级。

    - readelf -n：一次读出 build-id、ABI-tag、property 三类 note
    - file / diec：快速看 BuildID 与编译器签名，决定下一步路线
    - objcopy --dump-section：把 note 或 `.text` 原样导出做哈希
    - eu-readelf / eu-unstrip：elfutils 版读取与符号合回
    - debuginfod-find：按 build-id 取 debuginfo 与源码文件
    - gdb 的 set debug-file-directory：验证拆分符号是否被正确加载
    - go version -m：直接打印 `.go.buildinfo` 的版本与模块
    - richprint / pefile：解析 Rich 头还原 MSVC 工具链版本
    - readelf -V / objdump -T：版本符号反推 glibc 与 libstdc++ 年代
    - ssdeep / tlsh：两档模糊哈希，做样本聚类
    - diaphora / BinDiff：函数级图匹配，给出同源置信度
    - readelf -l / -SW：确认 note 落在哪个段、文件偏移与 vaddr 如何换算

字符串池指纹要先把路径与版本串剔掉，否则重编一次换台机器哈希就全变：

```python
import hashlib, re, subprocess
raw = subprocess.run(["strings", "-a", "-n", "6", "./chall"],
                     capture_output=True, text=True).stdout
keep = [s for s in raw.splitlines()
        if not re.match(r"^(/|\.\.?/|[A-Za-z]:\\)", s) and "GCC:" not in s]
pool = "\n".join(sorted(set(keep)))
print(len(keep), hashlib.sha256(pool.encode()).hexdigest()[:16])
```

清单之外还有两条习惯：先 `readelf -hSW` 再看内容，避免把 `.symtab` 当 `.dynsym` 读错结论；每一步的中间产物（note 字节、`.text`、字符串集）统一落盘命名，后面比对同源时直接复用。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| strip 后以为没有 build-id | `.note.gnu.build-id` 不是符号表，剥离不删 | 补跑 `readelf -n`，再看 `readelf -l` 里有无 `PT_NOTE` |
| build-id 相同就判同源码 | 相等只代表字节级同一产物 | 同源码要靠 `.text` 哈希加函数级比对，build-id 只做"同一文件"证据 |
| 看到一行 `GCC:` 就定编译器 | `.comment` 是链接期并集，crt 与 libc 可能来自别的工具链 | 结合多行、序言风格、Rich 头或 `.note.gnu.property` 投票 |
| 对不可信样本跑 `ldd` | 老 `ldd` 会实际执行程序 | 一律用 `readelf -d` 或 `objdump -p` 读 `NEEDED` |
| 在 PIE 样本里按固定基址算地址 | 文件偏移与虚拟地址混用 | 用 `readelf -l` 的段映射换算，或直接在反编译器里按 vaddr 看 |
| build-id 拉不到符号就判没调试信息 | `DEBUGINFOD_URLS` 未设、网络隔离或服务器未收录 | 手工按 `.build-id/xx/yyy.debug` 拼路径找本地文件 |

验证要点：

- **note 结构自证**：`readelf -n` 报的 descsz 与 `xxd` 导出的段长度一致，才说明读到的不是被伪造的段。
- **符号链路可复现**：按 build-id 拼出的路径在文件系统里真实存在，或 `debuginfod-find` 返回非空，否则标记"符号不可得"。
- **编译器结论三方一致**：`.comment`、序言与异常表、版本符号三者指向同一发行版档次，才算定案。
- **同源结论留分层证据**：字节哈希、字符串池、函数级相似度三层结果都写进笔记，冲突时以低层证据为准。
- **每条结论写置信度**：区分"观察到的事实"与"由事实推出的假设"，题目复现时优先验证假设。

## 进阶方向

- **复现构建**：锁死镜像、编译器版本与 `SOURCE_DATE_EPOCH`，重编后比对 build-id 是否逐字节相同，这是同源判定里最硬的实验。
- **自建 debuginfod**：用 elfutils 的服务端给团队做符号池，把比赛产物与自编译样本统一索引，换符号从"碰运气"变成"固定流程"。
- **Rich 头全表维护**：把 `comp.id` 与 VS 版本、工具顺序的映射表做成可更新数据，老 PE 溯源会准很多。
- **DWARF 5 的替代信息**：`DW_AT_producer`、`DW_LNCT_MD5` 与 line table 中的文件表，能补出被 `-ffile-prefix-map` 抹掉的原始路径。
- **跨格式对照**：Mach-O 的 `LC_UUID`、PE 的 Rich 头、ELF 的 build-id 三者语义不同，做跨平台溯源时要分别建模而非套用同一套判据。
- **供应链视角**：`DT_NEEDED` 加版本符号等于一份最小 SBOM，能回答"这个样本依赖哪个年代的库"，与出处追踪互相印证。
- **时间线回溯**：`__DATE__`/`__TIME__`、`.comment` 版本与 note 段布局组合，能给出"哪一年、哪个发行版"的粗粒度窗口，先把范围缩到一年内再细查。
- **反取证题目**：有些题故意写假 `.comment` 或假 Rich 头，练的是"多源交叉证伪"，结论要把矛盾点单独列出。

## 参考来源

- GNU Binutils 官方手册，ld 的 `--build-id` 选项与 ELF note 布局
- elfutils 项目文档，debuginfod 服务端与 `debuginfod-find`、`eu-unstrip` 用法
- GDB 官方手册，Separate Debug Files 与 build-id 路径查找规则
- DWARF 5 规范，`DW_AT_comp_dir`、`DW_AT_producer` 与 line table 文件表
- Microsoft PE/COFF 规范，Rich 头与 COFF 符号、调试目录
- Go 官方命令文档，`go version -m` 与 `.go.buildinfo` 的构建设置字段
