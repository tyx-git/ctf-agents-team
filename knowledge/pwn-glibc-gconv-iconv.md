---
title: "CTF Pwn - glibc gconv/iconv 模块加载劫持与字符集转换利用"
categories: ["pwn"]
topics:
  - "GCONV_PATH 与 gconv 模块搜索顺序"
  - "iconv 转换导致的堆溢出（CVE-2024-2961 类）"
  - "gconv 缓存文件与缓存投毒"
  - "dlopen 路径注入与 setuid 场景"
  - "字符集转换表指针与可控输出长度"
signals:
  - "程序调用 iconv_open/iconv 或 setlocale 处理用户输入"
  - "报错含 gconv 或 Conversion from ... is not supported"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - glibc gconv/iconv 模块加载劫持与字符集转换利用

> **适用版本**：glibc 2.17–2.39（x86_64 与 aarch64），Debian/Ubuntu 的 gconv 目录为 `/usr/lib/x86_64-linux-gnu/gconv`；CVE-2024-2961 影响 2.39 及更早版本。
> **最后更新**：2026-12-10
> **覆盖**：gconv 模块体系与搜索顺序、`GCONV_PATH` 劫持、setuid 限制与替代注入点、ISO-2022-CN-EXT 越界写原语（CVE-2024-2961 类）、堆布局与收尾路线、定位与调试手法。
> **参考**：glibc `iconv/` 源码（`gconv_conf.c`、`gconv_db.c`、`gconv_cache.c`、`gconv_dl.c`）、glibc 手册字符集处理章节、Ambionics 关于 CVE-2024-2961 的公开研究。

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

**信号：符号层面出现 iconv/gconv**：`readelf -s`、`nm -D` 命中 `iconv_open`、`iconv`、`iconv_close`、`__gconv_find_transform`、`__gconv_find_shlib` 中的任意一个。
判读：说明用户数据会经过运行期加载的转换模块，同时具备"配置劫持"和"缓冲区越界"两条独立利用面。

**信号：报错文本带 gconv 字样**：如 `Conversion from X is not supported`、`cannot open gconv module`、`failed to load gconv module`，或直接把 `gconv-modules` 的绝对路径打进日志。
判读：这类报错等于免费泄漏模块目录与实际尝试加载的文件名，优先去同名位置投放伪造配置或同名模块，比挖内存破坏便宜得多。

**信号：进程以 setuid/setgid 身份运行**：`ls -l` 看到 suid 位，或代码里出现 `setresuid`、`seteuid` 提升回 root 的片段。
判读：`GCONV_PATH` 会被 `secure_getenv` 直接忽略，环境变量路线作废，必须转向配置文件、缓存文件或程序自身的可写目录。

**信号：程序接受字符集名或编码参数**：请求里出现 `charset=`、`encoding=`、`from=`/`to=` 之类字段，且能自由指定。
判读：如果字符集名由攻击者指定，就能把转换强制导向昂贵或易出错的模块（如 ISO-2022-CN-EXT），控制 `outbuf` 尺寸与转换次数。

**信号：内存/日志出现 `160000` 量级数值**：堆上出现形如 `0x160000` 的 chunk size，或转换缓冲区长度被记录成 `160000` 上下的值。
判读：多半是批量转换一次性分配的大缓冲区，意味着 `outbuf` 与相邻对象的位置关系稳定，是排布溢出的好起点；先量出它与后一个 chunk 的间距再动手。

**信号：转换发生在多线程/多进程服务里**：如 FPM、CGI、`fork` 后处理请求的模型。
判读：每请求一次 `iconv_open`/`iconv_close` 就有一轮 `malloc`/`free`，堆状态可预测；但断点必须跟到子进程，否则看到的全是父进程的空转。

## 核心知识点

### 1. gconv 模块体系与配置文件格式

glibc 的字符集转换不是编译进 libc 的静态表，而是运行期从模块目录 `dlopen` 出来的共享对象：`iconv_open` 只登记字符集对，真正的转换函数在模块 `.so` 的 `gconv_functions` 表里。
模块目录由编译期常量固定，Debian/Ubuntu x86_64 上是 `/usr/lib/x86_64-linux-gnu/gconv`，老发行版是 `/usr/lib/gconv`；目录里并存文本配置 `gconv-modules`、二进制缓存 `gconv-modules.cache`、以及 `ISO2022CN.so`、`UTF-8.so`、`GB18030.so` 等模块本体。
解析逻辑在 `iconv/gconv_conf.c`：`read_conf_file` 逐行读配置，把 `alias`、`module` 行翻译成 `struct gconv_module`，`insert_module` 把新模块挂进按字符集名分桶的模块链，供 `find_derivation` 检索。
`module` 行语法是 `module FROM// TO// FILENAME COST`，后缀 `//` 表示"字符集集合"而不是单个编码，`INTERNAL` 是 glibc 的内部中间表示，`COST` 参与最短转换路径的代价比较。
`FILENAME` 就是后面 `dlopen` 用的模块名：既可以是裸名（由 glibc 在目录下拼成 `<name>.so`），也可以带相对路径；`insert_module` 把目录与文件名拼成整体存进模块链，这就是"改配置即改 `dlopen` 实参"的根源。
`struct gconv_module` 的字段决定了后面所有攻击面：`from_name`/`to_name` 是字符集名，`from_pattern`/`to_pattern` 标记是否通配，`module_name` 直接进 `dlopen`，`cost` 参与路径竞争，`next` 构成同桶链表。
所有模块挂在 `__gconv_modules_db` 的哈希桶数组里，`find_derivation` 先从 `from` 桶广度搜索到 `INTERNAL`，再从 `INTERNAL` 桶搜到 `to`，因此一次 `iconv_open` 往往要加载两个模块。
`gconv-modules.cache` 由 `iconvconfig` 生成，一旦存在，glibc 只读缓存、完全跳过文本配置，所以缓存里的字符串才是真正生效的模块名。
缓存骨架：19 字节 magic `gconv-modules.cache`（结尾无 NUL）→ 头部字段（模块条数、字符串表长度，较新版本还有记录版本号）→ 若干条 `struct gconv_cache_record`，每条四个 `uint32_t`：`from_offset`、`to_offset`、`module_offset`、`cost`，偏移指向文件尾部字符串表。

```text
# gconv-modules 节选
alias   ISO2022CN//        ISO-2022-CN//
module  ISO-2022-CN-EXT//  INTERNAL        ISO2022CN  2
module  INTERNAL           ISO-2022-CN-EXT ISO2022CN  2
module  UTF-8//            INTERNAL        UTF-8      1
```

`gconv-modules.d` 允许分包投放配置，`read_conf_file` 会一并读取，"只能改一个文件"的假设经常不成立，先列目录再下结论。
`gconv_cache.c` 用 `mmap` 把缓存整块映射进进程，命中后不再有第二次 `open`；"改了文件但进程没重启"是另一类经典假象。
`alias` 行不是模块：它只写进 `__gconv_alias_db` 哈希表，`iconv_open` 先做名字归一化再进模块检索，所以伪造 alias 只能改名字解析，不能让 `dlopen` 加载你的库。
读源码时顺手把 `__gconv_modules_db` 的桶数记下来：桶数固定时字符集名的哈希碰撞关系稳定，可以据此推断某对名字会不会走同一条转换链。

### 2. 搜索顺序、`GCONV_PATH` 与路径拼接

`__gconv_path_elem` 是进程内的目录数组，元素是"路径 + 长度"对，`add_path` 负责按冒号切分 `GCONV_PATH` 并逐项追加。
顺序上攻击者目录排在编译期默认目录之前，同名模块总是攻击者的副本先命中，这与 `LD_PRELOAD` 的直觉一致。
`GCONV_PATH` 只在非安全模式生效：`__libc_enable_secure` 为真时 glibc 走 `secure_getenv`，环境变量整体失效，这是"本地能打、远程打不通"的第一大原因。
被忽略的只有环境变量，不是配置内容：只要程序自己从可写目录读了一份 `gconv-modules`（当前目录进了搜索路径、插件目录、`--config` 参数），`module` 行的相对路径仍能把 `dlopen` 指向攻击者的 `.so`。
相对路径的分量比看上去大——`insert_module` 的拼接是纯字符串操作，没有规范化、没有白名单，`../` 与绝对路径都能原样活到 `dlopen`。
同一台机器上 `GCONV_PATH` 会同时影响 `iconvconfig`，所以"配置是新的、缓存是旧的"这种错位很常见；先确认生效顺序再构造 payload。
setuid 场景下上面前提全部失效，等价替代是：写程序会读到的那份配置、写缓存文件、或利用程序自身把用户输入当路径。

```text
GCONV_PATH=/tmp/evil:/tmp/evil2   # 冒号分隔，逐项前插
/tmp/evil/gconv-modules           # 伪造配置（相对路径可指向任意 .so）
/tmp/evil/evil.so                 # 伪造模块，构造函数即可执行
默认目录：/usr/lib/x86_64-linux-gnu/gconv
```

`LOCPATH`、`NLSPATH` 一类同族变量在非 setuid 下同样能把 `dlopen`/`fopen` 的目标改到别处，是 `GCONV_PATH` 不通时最常被忽略的备胎。
搜索路径里出现空项（如 `GCONV_PATH=:`）等价于当前目录，这个细节在本地复现里经常是"为什么系统配置先被读到"的答案。
`__gconv_path_elem` 是惰性构造的：第一次需要转换时才 `__gconv_get_path` 求值并缓存，之后再改环境变量不会生效，必须在 `iconv_open` 之前设定。
模块名的 `.so` 后缀由 glibc 自己补，配置里写 `ISO2022CN` 与写 `ISO2022CN.so` 都能命中同一个文件，篡改时别被这一点误导。
`secure_getenv` 依赖内核在 exec setuid 程序时置上的 `AT_SECURE`，因此"通过 sudo 跑"和"二进制带 suid 位"两种场景的行为可能不同，判断时必须看实际进程属性。
`iconvconfig` 生成缓存时同样会读 `GCONV_PATH`，所以在镜像构建阶段注入的环境变量会在缓存里留下痕迹，这是一条被低估的持久化注入点。
目录元素末尾带斜杠会拼出双斜杠，`dlopen` 不在意，但 `strace` 里的路径会和配置文本对不上，排查时先想到这点。

### 3. CVE-2024-2961 类：ISO-2022-CN-EXT 的越界写

问题出在出向转换函数：把内部表示回写成 ISO-2022-CN-EXT 时需要在输出流里插转义序列切换字符集，而函数在"剩余空间不足"时仍把这几个字节写下去。
涉及的三条序列是 `ESC $ ) A`（切 GB2312）、`ESC $ ) G`（切 CNS 11643-1）、`ESC $ * H`（切 CNS 11643-2），字节即 `1b 24 29 41`、`1b 24 29 47`、`1b 24 2a 48`。
当输入恰好在需要切字符集处截断、且 `outbuf` 只剩 1–3 字节时，函数写出 4 字节，越界量 1–3 字节；"最多 4 字节"只是上限，实际上限取决于调用方给的余量与当前转换状态。
越界字节只能取转义序列的取值范围（`1b 24 28 29 2a 41 47 48`），不是任意值——这是"受限字节集的短溢出"，写不了完整指针，只能改相邻对象的低字节字段。
调用方通常按"输入长度 × 倍率"分配输出缓冲区，把这块 `outbuf` 精确对齐到某个 chunk 的头部，几字节就越过边界落进后一个 chunk 的 `size` 低字节。
`size` 被改写后，下一次 `malloc`/`free` 会按被改过的边界切分，得到与目标 chunk 重叠的新块（overlap），这才是把"3 字节溢出"升级成"可控越界读写"的关键一步。
典型收尾是：先用 overlap 改写紧随其后的 `zend_string`/`std::string` 的 `len` 或 capacity 拿到越界读泄漏，再用同一条溢出改指针字段拿任意写。
`0x1b` 这类值改 `size` 低字节会把 chunk 边界推向更小或更大的量级，选择哪个序列取决于你要"缩小"还是"放大"边界。
同一漏洞在 PHP 里表现最直接：`php://filter/convert.iconv.*` 让攻击者完全控制输入流、转换次数与缓冲区长度，是公开利用的最佳载体。
不要把它当成"只有 PHP 有"：任何自己调 `iconv` 并自行分配 `outbuf` 的程序都有同样的越界，只是溢出量与可控度需要现场测。
`__gconv` 的出参是分层的：`outbufp` 与 `outleftp` 在每轮转换后被逐次改写，gdb 里盯 `outleftp` 比盯 `outbufend` 更能反映"这一轮还剩多少"，也更容易算准临界点。
写入与检查的先后顺序是关键：转换函数先落字节、调用方之后才看 `outleft`，因此"余量不足仍写 4 字节"不会被内部一致性检查拦下，这是整个缺陷能成立的前提。
越界起点等于 `outbuf + 已写入长度`，所以只有把 `outbuf` 尺寸压到"恰好装下合法输出"，起点才会贴住 chunk 边界；尺寸留得越宽松，溢出落点越飘。
同一份输入想复用转换状态，必须自己持有 `mbstate` 并在多次调用间传递，否则第二轮从初始状态重新解析转义序列，触发的临界点会整体平移。
触发的前提是"输入在需要切换字符集的瞬间被截断"，所以构造输入时要在待转换字节**之前**布置一个两字节以上、跨在缓冲区末尾的字符，让它只能被写一半。
转换比不是 1:1：GB2312 侧每两字节输入最多产出两字节，而每次切换要多写 4 字节转义，因此 `outbuf` 取 `输入长度 + 4` 这类"看起来宽松"的尺寸，恰恰会在切换点上余量不足。
判定某台机器是否可打，看 glibc 版本比看发行版更可靠：`ldd --version` 拿到主次版本号，再把该版本源码里出向转换函数的"先写后检"顺序对一遍，就能确认缺陷是否还在。
被修掉之后的实现会先比较剩余空间再落字节，于是同一个输入只会返回 `E2BIG` 而不是越界，这个行为差异可以直接当"打没打上补丁"的探针。
除了 ISO-2022-CN-EXT，其他带状态机的编码（如 ISO-2022-JP 系列）也有类似的多字节转义，值得顺手测一遍，别默认只有这一条路。
这条缺陷的价值不在溢出量小，而在于它**不需要任何越界读前置**就能稳定改写相邻 chunk 头，省掉了信息泄漏这一整轮。

### 4. 利用原语：把溢出量变成可控变量

触发点的自由度只有三个：溢出字节值（由序列决定）、溢出长度（1–3 字节）、溢出发生的时机（第几次转换）。
溢出长度由"输入截断位置"与"`outbuf` 剩余量"共同决定：把输入按 4 字节边界切段，让最后一次 `iconv` 调用时 `outbuf` 只剩 1、2 或 3 字节，就能选 1/2/3 的越界量。
想让溢出重复生效，需要让同一块 `outbuf` 反复被填到临界位置——典型做法是循环调用 `iconv` 并每轮把 `outbuf` 复位，而不是指望一次调用写穿多行。
堆风水上先做"灼烧"：连续 `iconv_open`/`iconv_close` 或大缓冲区分配/释放若干轮，把 tcache 与 unsorted 整理成稳定形态，再让目标对象落在 `outbuf` 后面。
目标对象按版本分：老 glibc 打 `__malloc_hook`/`__free_hook`，2.34 以后这两个符号已移除，改打 `_IO_2_1_stdout_` 一类 FILE 结构或应用层回调指针。
每轮转换都会带来额外的 `malloc`/`free` 噪声，所以"能一次触发就别触发两次"：把所有布局工作前置，最后一次转换只负责写坏字段。
用 `0x1b 0x24 0x29 0x41` 打开 GB2312 状态后，后续字节能以 2 字节为单位稳定推进，转换比（输出/输入）随之变化，这是把 `outbuf` 消耗速率调到你想要值的手段。
若只能改 `size` 的末字节，优先考虑 `0x41`（把 `0x...00` 变成 `0x...41`）这类"小幅增大"效果，配合下一次分配把块切到目标对象上。
若目标字段是 `len` 而不是 `size`，`0x47`/`0x48` 之类的值更容易命中"刚好越界几字节"的甜蜜点，先算差值再挑序列。
算余量时可以套一个固定模板：`malloc_chunk` 头 8 字节、用户数据起点比 chunk 头晚 16 字节，于是"最后一次合法写入"要停在 `chunk_size - 0x10 - n` 处，`n` 就是你能接受的越界量。
别忘了 `size` 的最低位是 `PREV_INUSE`：改末字节必然连带改它，若前一个块是空闲块，这个标志位翻转会改变 `free` 的合并路径，可能先把布局搞崩再谈利用。
把相邻块的 `size` 改大后不要立刻 `free` 它：先 `malloc` 一个略小的请求，让分配器按被放大的边界从该块切出"超出原块"的新用户区，这比直接触发合并好控制。
若目标是 tcache 里的块，改 `size` 几乎没用（tcache 只按精确尺寸取），这时应转而改 `next` 指针的低字节，把链指到你想要的位置。
溢出只能写 1–3 字节时，优先挑那些"高字节天然为 0"的字段：堆指针、字符串长度、引用计数都符合，改完不需要再修高位就能用。
判断一次溢出是否"干净"的标准是程序还能继续响应：若触发后立刻 abort，多半是写坏了带校验的字段，退回上一步换落点，而不是加大溢出量硬冲。

### 5. 模块劫持路线与 setuid 的现实约束

最省事的路线只需要三个文件：当前目录一份伪造 `gconv-modules`、一个最小 `evil.so`、启动时带上 `GCONV_PATH=.`。
`evil.so` 不必实现任何转换函数，构造函数里干活即可——`dlopen` 只负责加载，构造函数在加载时就会跑，此时进程权限已是目标权限。
setuid 下 `GCONV_PATH` 被 `secure_getenv` 忽略，但配置文件里的相对路径不受此限制；多数真实入口是"程序自己把某个可写目录放进了搜索路径"，而不是环境变量。
缓存投毒是另一条路：`gconv-modules.cache` 可写时，改 `module_offset` 指向的字符串（或整份替换）就能指定任意模块名，且完全绕过文本配置。
缓存投毒的额外好处是绕过"配置目录只读"：只要缓存文件可写，配置是否可写就不再重要。
`LOCPATH`、`NLSPATH` 是 `GCONV_PATH` 不通时最常被忽略的备胎：二者在非 setuid 下同样能改写后续 `dlopen`/`fopen` 的目标路径。
判断走哪条路只需一条命令：`find / -name 'gconv-modules*' -writable 2>/dev/null`，有可写结果就走配置/缓存，没有就回到内存破坏路线。
还有一条容易被忽略：程序若把用户输入拼进模块路径（插件式加载），根本不需要 `GCONV_PATH`，直接给绝对路径即可。
`GCONV_PATH=.` 常被判定"没生效"，其实是系统缓存抢在前面：只要 `gconv-modules.cache` 存在且校验通过，glibc 直接走缓存、不再扫目录，伪造文本配置必须配合删缓存或改缓存。
相对模块名不会按配置文件所在目录解析，而是依次拼到每个搜索路径元素后重试，所以把伪造模块放进"排在前面且可写"的目录，比改写配置更稳。
若配置可写但模块目录只读，用符号链接互换：在目标目录放一个指向自己文件的链接，比整份复制省字节，也更容易绕过只读挂载的校验。

### 6. 定位与调试

`strace -f -e trace=openat,open` 过滤 `gconv`，能看到程序实际打开的配置与模块，第一条命中通常就是生效目录。
`ldd` 对 gconv 模块无效（它们是 `dlopen` 出来的），要看模块基址只能在加载后读 `/proc/<pid>/maps`，或用 gdb 的 `info sharedlibrary`。
gdb 断 `__gconv_find_transform` 看请求的字符集对，断 `__gconv_find_shlib` 看最终拼出的模块文件名——这两处是"配置到底有没有生效"的唯一可信判据。
断 `__gconv` 本身则用来看 `outbuf` 的剩余量与写出长度，配合 `watch` 监视相邻 chunk 头，可以确认越界量到底是 1 还是 3。
CGI/FPM 模型下必须 `set follow-fork-mode child` 与 `set detach-on-fork off`，否则断点落在父进程，永远看不到子进程里的转换。
确认溢出落点最好用硬件观察点盯 chunk 头地址，而不是盯 `outbuf`：前者会在越界瞬间命中，后者只会不停报告正常写入。
用 `set environment GCONV_PATH=.` 在 gdb 内部设变量，能保证"这次调试用的路径"和 shell 里残留的旧值不互相污染；对照组一律用 `env -i` 起干净环境。
libc 加载模块失败后不会立刻放弃，而是换下一个路径元素重试，所以日志里真正有价值的是"最后一个被尝试的路径"，那是所有候选都失败的位置。
校准阶段可以用 `iconv -f X -t Y` 命令行先探字符集是否存在，但别把命令行结果当库行为的证据：命令行自带缓冲策略与库调用不同，越界与否要回 gdb 里看。

```text
gdb -q ./target -ex 'set follow-fork-mode child' \
  -ex 'b __gconv_find_transform' -ex 'b __gconv_find_shlib' \
  -ex 'b __gconv' -ex 'run'
# 命中后：p (char*)$rdi / p $rsi 看字符集名
#        info sharedlibrary 确认模块基址
#        watch *(long*)($outbuf_end) 看越界瞬间
```

## 攻击链与解题流程

### Step 1：确认转换面是否真的可达

**目的**：确认用户输入能走到 `iconv_open`/`iconv`，并拿到字符集名的控制权。
**命令**：`strace -f -e trace=openat ./target` 配正常请求，`grep gconv` 看是否真的加载模块。
**失败分支**：若完全没有 gconv 打开记录，说明转换走静态表或未触发，退回符号层核对 `nm -D | grep iconv`，别在死路上做堆风水。

### Step 2：判定运行身份与可写注入点

**目的**：决定走"配置/缓存劫持"还是"内存破坏"，这一步选错后面全白做。
**命令**：`ls -l ./target; find / -name 'gconv-modules*' -writable 2>/dev/null; ls -ld /usr/lib/x86_64-linux-gnu/gconv`。
**失败分支**：无 suid 且存在可写 gconv 目录 → 直接模块劫持；有 suid 且无可写目录 → 转入 CVE-2024-2961 类溢出。

### Step 3：最小复现，先拿到"能写出去"的证据

**目的**：用几十行 harness 在本机复现越界写或模块加载，确认版本与输出倍率。
**命令**：`gcc -g harness.c -o harness && gdb -q ./harness -ex 'b __gconv' -ex run`，在 `outbuf` 边界设硬件观察点。
**失败分支**：若溢出量为 0，说明 `outbuf` 余量没对齐，把输入长度按 4 的倍数增减；若模块没被加载，检查缓存是否覆盖了文本配置。

### Step 4：堆布局，把目标对象摆到 `outbuf` 之后

**目的**：让受限字节的短溢出落在真正有价值的字段上（chunk `size`、字符串 `len`、回调指针）。
**命令**：`python3 -c 'print(payload)' | ./target` 配 gdb 的 `heap`/`bins` 观察，先灼烧 tcache 再触发最后一次转换。
**失败分支**：若目标对象位置漂移，改用固定尺寸的中间分配占位，或把触发点挪到最后一次 `iconv_open` 之前。

### Step 5：收尾并验证权限

**目的**：把越界读写换成执行流或直接拿 shell，并确认不是"崩了但没打通"。
**命令**：本地 `cat flag`、远程 `id`；必要时代码里 `execve("/bin/sh", ...)` 后回连验证。
**失败分支**：若只有 SIGSEGV，回 Step 3 核对越界量；若权限未提升，检查是否打在了已废弃的 hook 符号上。

## 常见变体与绕过

1. **变体：只给 suid、没有可写 gconv 目录** → 放弃环境变量，转 `gconv-modules.cache` 投毒或程序自带配置目录，二者都不受 `secure_getenv` 约束。
2. **变体：静态链接或 musl** → gconv 体系不存在，`iconv` 为内置实现，路线整体换成"字符集处理逻辑自身的越界/整数溢出"。
3. **变体：PHP 的 `php://filter/convert.iconv.*` 链** → 转换在过滤器里反复发生，天然提供多次触发与可控 `outbuf`，是该漏洞最经典的真实入口。
4. **变体：只有 `setlocale` 没有显式 iconv** → locale 数据同样走文件加载，`LOCPATH` 与 locale 归档可作注入点，先看 `strace` 的打开落点。
5. **变体：字符集名由用户完全指定** → 可强制选 ISO-2022-CN-EXT 这类状态机编码，把"是否触发"从概率问题变成确定问题。
6. **变体：转换发生在 fork 出的子进程** → 堆布局在 fork 后是父进程副本，可在父进程预整理堆，子进程里只做一次触发。
7. **变体：容器内 glibc 与题目 libc 不一致** → 用题目自带 libc 起同版本容器，模块目录与输出倍率都要重测，否则本地结论不可迁移。
8. **变体：只读文件系统、无处可写** → 放弃写文件类注入，纯内存路线（溢出改堆、改 FILE 结构）反而是唯一可行解，别再纠结环境变量。

## 工具与脚本模板

- `iconv`：命令行转码器，`iconv -l | grep -i 2022` 直接确认本机是否支持 ISO-2022-CN-EXT。
- `iconvconfig`：重建 `gconv-modules.cache`，用来验证"缓存优先于文本配置"的行为。
- `strace`：`-f -e trace=openat` 过滤 gconv，确认实际加载的目录与模块文件名。
- `gdb`：断 `__gconv_find_transform`、`__gconv_find_shlib`、`__gconv`，量 `outbuf` 余量与越界写。
- `readelf`/`nm`：确认目标是否真链接 iconv 符号，以及是否导入了 `secure_getenv`。
- `xxd`：现场核对缓存 magic、头部字段与记录数组偏移，别照着记忆改字节。
- `patchelf`：给自编译的伪造模块补 `SONAME` 与依赖，避免 `dlopen` 因版本符号失败。
- `gcc -shared -fPIC`：最小模块模板，构造函数里 `setuid(0)` 后起 shell 即可验证劫持成立。
- `ltrace`：观察 `iconv_open`/`iconv` 的实参，快速拿到字符集名与缓冲区长度。
- `pwninit`：把题目二进制固定到指定 libc，保证 gconv 目录、版本与远程一致。
- `python3`：生成 ISO-2022-CN-EXT 触发串与堆风水输入，按字节精确控制每次转换长度。
- `checksec`：先看 RELRO 与 PIE，决定收尾打 GOT、打 FILE 结构还是打堆上回调。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 设了 `GCONV_PATH` 毫无反应 | setuid 下 `secure_getenv` 返回 NULL，环境变量被整体忽略 | 先看 suid 位，改走配置文件、缓存文件或程序自带目录 |
| 改了文本配置仍加载系统模块 | `gconv-modules.cache` 存在时文本配置被完全跳过 | 删除或同步改写缓存，或让 `iconvconfig` 重新生成 |
| 伪造模块被 `dlopen` 却没执行 | `dlopen` 只加载不调用，构造顺序或导出符号对不上 | 把动作放进构造函数，或按 `gconv_functions` 表补齐入口符号 |
| 溢出只写 1 字节就崩 | `outbuf` 余量与转义边界没对齐，写到了不该写的字段 | 用 gdb 量出实际余量，把输入长度按 4 的倍数微调 |
| 触发两次后堆布局全乱 | `iconv_open`/`iconv_close` 内部自带 `malloc`/`free` 噪声 | 用"灼烧 + 复位"稳定 tcache，把溢出压到最后一次转换 |
| 本地打通远程不通 | 远程 libc 版本或编译选项不同，倍率与模块目录都变了 | 用题目 libc 起同版本容器，重测倍率、目录与符号 |

验证要点：
1. `strace` 里必须看到**你自己那份** gconv 配置被打开，而不是系统目录里的同名文件。
2. `info sharedlibrary` 或 `/proc/<pid>/maps` 里要出现伪造模块的路径，才算劫持真正生效。
3. 越界写要用 `x/8gx` 明确看到目标 chunk 头被改成预期字节，而不是"程序崩了"这种间接证据。
4. 每次改输入长度后重跑一遍 `heap`/`bins`，确认布局没有随版本变化而漂移。
5. 最终权限校验用 `id` 或读真实 flag，别用"弹了 shell"当唯一判据。

## 进阶方向

- 系统读 `iconv/gconv_conf.c` 与 `gconv_cache.c`，把 `insert_module` 的拼接逻辑与缓存记录结构逐字段对上。
- 研究 `find_derivation` 的代价搜索：可控 `COST` 意味着能强行让转换走某条特定模块链。
- 复现 CVE-2024-2961 的公开利用链，重点看"如何把 3 字节溢出换成越界读"那一步。
- 把同一套思路迁移到 locale 与消息目录（`LOCPATH`、`NLSPATH`）的加载路径上。
- 在 PHP-FPM 场景下研究 `php://filter` 链如何稳定控制 `outbuf` 尺寸与触发次数。
- 关注 glibc 后续对 gconv 的裁剪趋势（部分模块内联进 libc），评估老套路在新版本上的存活率。
- 写一个自动化脚本：给定 libc 版本，输出可用字符集对、输出倍率与候选收尾目标。
- 对比 aarch64 与 x86_64 的模块目录与字节序差异，验证 payload 是否真的跨架构可迁移。

## 参考来源

- glibc 源码树 `iconv/` 子目录（`gconv_conf.c`、`gconv_db.c`、`gconv_cache.c`、`gconv_dl.c`、`gconv_charset.h`）
- glibc 手册 Character Set Handling 章节与 `iconv_open`、`iconv`、`iconvconfig` 手册页
- Ambionics 关于 CVE-2024-2961 的公开技术分析（ISO-2022-CN-EXT 越界写）
- PHP 官方文档 `php://filter` 过滤器与 iconv 扩展说明
- `iconvconfig` 生成的 `gconv-modules.cache` 文件格式说明（发行版打包文档）
