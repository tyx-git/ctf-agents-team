---
title: "CTF Pwn - 归档解析器与 libarchive 漏洞面"
categories: ["pwn"]
topics:
  - "tar/zip/7z/rar 格式头与校验"
  - "解压路径与符号链接处理"
  - "流式解包与内存分配"
  - "多格式探测与降级链"
signals:
  - "目标接受 zip/tar/7z/rar 上传并解包"
  - "程序链接 libarchive、unzip、7z 或 bsdtar"
  - "崩溃落在 archive_read_/archive_write_ 系列符号"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 归档解析器与 libarchive 漏洞面

> **适用版本**：libarchive 3.0–3.7.x、bsdtar 3.7、Info-ZIP unzip 6.0、p7zip 16.02/21.x、Python 3.x 的 tarfile/zipfile
> **最后更新**：2026-12-10
> **覆盖**：tar/PAX/GNU 扩展头、zip 中央目录与 ZIP64、7z/RAR 魔数探测、路径与符号链接逃逸、流式解包与稀疏文件、内存分配与溢出、多实现差异验证
> **参考**：libarchive 的 archive_read/archive_write 手册、POSIX pax 交换格式、PKWARE ZIP APPNOTE、GNU tar 手册、Info-ZIP 发行说明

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

- 先看入口形状：接受上传并"解包后处理"的题，十有八九把畸形归档当成唯一输入面。
- 再看二进制依赖：动态链接 `libarchive` 的题重点在库的容错分支，静态内联或自写解析的题重点在长度计算。
- 再看报错文本：`Unexpected end of file`、`Truncated tar archive`、`Damaged zip archive` 分别指向流截断、tar 读越界、zip 目录损坏三条不同路线。
- 最后看崩溃栈：栈里有 `archive_` 前缀就是库内缺陷，栈里只有 `memcpy`/`strlen` 而参数来自条目名，则是调用方拼路径的锅。
- 记住一个默认值：大多数题不会直接考"库的 0day"，而是考"程序信任了库返回的 size/name"这一层。
- 兜底判断：如果目标只接受单个文件上传、解包后立刻 `exec` 或读文件，优先按"逃逸写盘"而非"内存破坏"规划路线。

- 看到目标接受 `zip`/`tar`/`7z`/`rar` 上传并解包，说明输入会被多格式探测器分流，下一步查它用哪个库、允许多少种格式。
- 看到程序链接 `libarchive`、`unzip`、`7z` 或 `bsdtar`，说明同一畸形包会在不同实现上产生不同视图，下一步用两种工具列同一份样本比对条目。
- 看到崩溃落在 `archive_read_`/`archive_write_` 系列符号，说明已经进入库内部解析路径，下一步打印 `archive_format_name()` 与版本号，确认走的是哪个格式模块。

排查顺序：

- 先确认解析器身份与版本，再决定是打解析缺陷还是打调用方的长度假设。
- 先构造只改一个字段的最小样本，再叠加第二个字段，避免一次改多处导致归因失败。
- 先把样本在 `bsdtar`、`unzip`、`7z` 三个视图下对齐，分歧点就是最省力的攻击面。
- 先验证路径逃逸能否落地，再考虑内存破坏，因为前者通常离 flag 更近。

## 核心知识点

### 1. 格式头与探测：tar / zip / 7z / rar

- tar 以 512 字节块为头，`magic` 位于偏移 257 共 8 字节，分三派：`ustar\0` 加 `00` 是 POSIX ustar，`ustar  \0`（两空格加 NUL）是 GNU tar，magic 全空则按 v7 处理。
- 只有 POSIX ustar 才有 `prefix[155]` 字段；GNU 用 `././@LongLink` 加 `typeflag` 为 `L`（长名）/`K`（长链接）的数据块承载超长名字，v7 两者都没有，拼接规则完全看实现。
- PAX 扩展头是 `typeflag` 为 `x`（单条目）或 `g`（全局）的普通 tar 条目，数据体是 `键=值\n` 记录，`path`、`linkpath`、`size`、`uid`、`mtime` 最常被伪造。
- PAX 的 `size=` 可以合法表示超过 8GiB 的文件，而头内八进制 `size` 字段会被截断成窄值，二者不一致是最常见的第一个分歧点。
- zip 本地文件头是 `PK\x03\x04`，只给出本地视图；权威元数据在中央目录 `PK\x01\x02`；EOCD `PK\x05\x06` 才含条目总数与中央目录偏移。
- ZIP64 使用 `PK\x06\x06`（EOCD64）与 `PK\x06\x07`（locator），只有条目数达到 `0xFFFF`、偏移达到 `0xFFFFFFFF` 才启用，很多解析器只看 32 位字段。
- 7z 魔数 `37 7A BC AF 27 1C` 后紧跟 2 字节版本与 4 字节 `StartHeaderCRC`，改一个字节就整体拒收，但 CRC 之后的结构仍可任意编排。
- RAR4 魔数为 `Rar!\x1A\x07\x00`，RAR5 为 `Rar!\x1A\x07\x01\x00`；RAR5 的块头长度字段是 vint 编码，续位处理是常见越界点。
- libarchive 的 `archive_read_support_format_all` 并非按注册顺序硬试，而是让每个 bidder 打分后排序；`raw` 格式的 bid 恒为 1，永远垫底兜底。
- 错误格式回退的后果：一旦 `raw` 兜底成功，任何字节都能"解出"一个无名条目，真实解析失败被静默掩盖。
- tar 头校验和用 6 位八进制加 NUL 加空格，计算时把 `chksum` 字段当作 8 个空格；手写解析器漏掉这点就会被伪造头骗过。
- zip 的 `PK\x07\x08` 数据描述符允许把 `crc` 与 `size` 放到数据之后，并让本地头相应字段置 0，流式写出的包几乎都带这种结构。
- 判据：`file` 认成 `data` 而 `bsdtar -tf` 能列出条目，说明探测器靠启发式接受，样本正处在多格式模糊区。
- 判据：同一文件 `unzip -l` 与 `7z l` 的条目数不同，直接指向 EOCD 计数与中央目录实际内容不一致。
- 判据：`archive_format_name()` 返回 `raw`，说明所有真实格式都 bid 失败，样本多半被截断或加密。
- zip 的中央目录末尾可选数字签名 `PK\x05\x05`，存在时目录偏移要跳过它，跳过逻辑写错就会定位到错误条目。
- rar 与 7z 的头部都带 CRC，但只校验头部自身，数据区 CRC 要等解压阶段才比对，头部通过不代表数据合法。

### 2. 字段校验缺陷：size、name、计数

- `size` 与实际数据不符分两类：声明大而实际短是截断，读取提前 EOF；声明小而实际长是超长，剩余字节会被当作下一个头继续解析。
- 截断路径上 `archive_read_data` 返回 `ARCHIVE_FATAL` 还是 `ARCHIVE_WARN` 取决于格式模块，很多调用方只判 `< 0` 而放过 `WARN`。
- zip 的本地头与中央目录可以给出不同的 `name`、`size`、`compression method`；`unzip` 以中央目录为准，某些绑定库以本地头为准。
- 中央目录偏移可以指向自身或与数据区重叠，造成解析器递归解引用，自引用目录是"先崩一下"的入门构造。
- EOCD 的 `total entries` 是 16 位字段，超过 65535 必须走 ZIP64；解析器若不校验，计数循环就会读到目录外数据。
- tar 的 `checksum` 只覆盖 512 字节头，数据块完全不校验，所以校验和正确不代表内容合法。
- `name[100]` 与 `prefix[155]` 都不保证 NUL 终止，拼接依赖 `strnlen` 或 `memchr`，越界读一位就是常见的信息泄漏起点。
- 八进制字段允许前导空格与内嵌 NUL，部分实现改用 `strtol` 解析，遇到 `-` 号或 `0x` 前缀会得到意外值。
- `mtime`、`uid`、`gid` 常被忽略，但在 `archive_write_disk` 里 `uid=0` 加上 setuid 位会触发权限变更路径。
- zip 的 general purpose bit 0 置位表示加密，解析器会先算密钥再走数据路径，头部结构仍会被完整解析一遍。
- 判据：`unzip -t` 报 `bad CRC` 却仍然写出文件，说明写入路径没有校验数据完整性，可继续在内容上做文章。
- 判据：ASAN 报 `heap-buffer-overflow` 落在 `archive_string_append`，优先怀疑名字字段缺少 NUL 终止。
- 判据：中央目录条目数 N 与 EOCD 声明 M 不等时，`unzip -l` 打印 M 行而 `7z l` 按实际目录走 N 行，差异即计数缺陷。
- 利用顺序：先让解析器相信一个假 `size`，再让分配逻辑按另一个 `size` 走，两者之差就是越界长度。
- 压缩方法编号空间是开放的：`0`/`8`/`9`/`12`/`14`/`93`/`95`/`98` 都可能出现，未知 method 应报错，部分实现却退化成 stored 直接拷贝数据。
- `archive_entry_set_size` 的负值在 64 位下有符号扩展风险，`uint64_t` 与 `la_int64_t` 混用是跨平台题的隐藏坑。

### 3. 路径与链接：穿越、符号链接、硬链接

- `../` 穿越最基础，但现代抽取器常做 `realpath` 前缀比较；比较前未规范化 `..`、大小写、尾随点号都可能被绕过。
- 绝对路径在 `ARCHIVE_EXTRACT_ABSOLUTE` 未置位时应被拒绝，一旦置位就直接按包内路径落盘。
- Windows 盘符、UNC 前缀 `\\?\`、NTFS 备用数据流 `file.txt:stream` 是跨平台抽取器的额外面，Linux 宿主上常被忽略。
- tar 的 `typeflag`：`0` 或 `\0` 普通文件，`1` 硬链接（`linkname` 指向已有条目），`2` 符号链接，`5` 目录，`3`/`4` 字符与块设备。
- zip 没有独立类型位，靠外部属性高 16 位的 `S_IFLNK` 标记，或依赖 `unix_mode` 扩展字段。
- 符号链接逃逸的时序：先写 `a -> /tmp`，再写 `a/b`，若第二步只检查条目名而不解析已存在链接，实际写入落在 `/tmp/b`。
- `ARCHIVE_EXTRACT_SECURE_SYMLINKS` 与 `SECURE_NODOTDOT` 是两个独立开关，只开一个仍可能被组合绕过。
- `archive_write_disk` 默认对已存在路径做 `lstat`，但"先建目录、后解链接"的中间态构成 TOCTOU 窗口。
- 硬链接可以指向包外已存在 inode（按路径解析），在容器里常能借此读到镜像层里的文件。
- 目录条目与文件条目同名时，先后顺序决定最终类型；tar 允许同路径多次出现，后出现者覆盖前者。
- PAX 的 `GNU.sparse.name` 与真实 `path` 不同时，落盘名字取后者，只审计前者会漏掉真实写入路径。
- 判据：解包后 `ls -l` 出现指向包外的超链接，或文件时间戳全部变成头里伪造的 `mtime`。
- 判据：`bsdtar -x` 报 `Cannot extract` 但文件已创建，说明检查发生在写入之后，逃逸其实已经成立。
- 判据：`strace -f -e trace=openat` 出现包外路径的真实 `openat`，以系统调用为准，不信程序自报的路径。
- `symlink(2)` 的第二个参数是目标字符串，包内 `linkname` 超长时部分抽取器用固定缓冲拷贝目标，溢出落在栈上。
- 目录条目以 `/` 结尾是惯例而非强制，缺失尾斜杠的目录条目在部分实现里会被当普通文件创建。
- 解包根目录靠 `chdir` 还是前缀拼接决定：前者可被 `..` 逃出，后者可被绝对路径绕过，两条路都要试。

### 4. 流式解包：block、过滤器、稀疏

- `archive_read_open_filename` 以块读取，`archive_read_data` 循环取数；`archive_read_data_block` 返回格式模块给出的连续区间，不保证与条目边界对齐。
- 过滤器链由 `archive_read_support_filter_all` 注册，gzip/bzip2/xz/lz4/zstd 可以层层叠加，`archive_filter_count` 与 `archive_filter_name` 可枚举层数。
- 压缩炸弹常靠嵌套过滤器：外层 gzip 里再套 xz，解压比近乎线性放大，总量在 `archive_read_data` 阶段才爆炸。
- `archive_read_open_memory` 不复制缓冲区，调用方必须保证内存在整个读取期有效，提前释放再读就是典型 UAF。
- `archive_read_open_fd` 与 `open_filename` 的差异在 seek 能力：不可 seek 的 fd 会让 zip 先把整个中央目录缓冲进临时内存。
- 稀疏支持让 tar 用 `GNU.sparse.map` 声明空洞，`archive_read_data_block` 返回稀疏区间列表，未校验时按声明逐个 `seek` 写。
- 解压后实际大小与头里 `size` 不符时，`archive_entry_size` 仍返回旧值，调用方据此 `malloc` 就会短分配。
- `archive_read_data_skip` 用于跳过不关心的条目，但跳过仍需完整解压该条目，对炸弹没有任何防护作用。
- 部分程序先 `archive_entry_size` 预分配再读，这种"先信 size 后读"的模式是最稳的堆溢出入口。
- 未设置 `archive_read_set_seek_callback` 时 zip 退化为顺序读，EOCD 搜索靠尾部回读窗口，尾部伪造 EOCD 可诱导错误偏移。
- 判据：`archive_read_data` 返回 0 但 `archive_entry_size` 远大于已读字节，说明格式模块在流尾静默截断。
- 判据：进程 RSS 在解包阶段单步暴涨而磁盘占用不涨，是内存型炸弹而非磁盘型炸弹。
- 判据：`/proc/<pid>/status` 的 `VmPeak` 远高于所有条目声明大小之和，说明存在隐藏放大（过滤器或稀疏）。
- `archive_read_header_position` 只对可 seek 的源有效，gz 压缩的 tar 会返回过滤前偏移，拿它做边界检查必然错位。
- 末块的 `bytes_in_last_block` 若为 0，部分实现按整块读取缓冲区，短读会被当成错误或未初始化数据。
- 块大小也会被条目声明影响：`compressed size` 小于实际数据时，按块回填会越界，构造时让末块小于声明值即可。

### 5. 内存与溢出：名字、转换、生命周期

- 文件名与链接名拼进固定栈缓冲是 C 实现的经典面：`char path[PATH_MAX]` 配 `strcpy`，PAX 的 `path=` 可以无限长。
- `ustar` 的 `name[100]` 与 `prefix[155]` 拼接若不做长度检查，255 字节就足以踩到相邻栈变量。
- PAX 键值对解析中 `strtol` 遇到 `size=-1` 或 `0x` 前缀会得到负值或巨值，随后参与 `malloc` 与循环上界。
- `archive_string_append_from_wcs` 做宽字符转 UTF-8，用单字节表示多字节字符的畸形编码会触发分配放大。
- 常见放大点还有 UTF-16 转换（内部按数倍估算长度）与 base64 解码，编码炸弹不需要大输入。
- `archive_string` 在 `archive_string_ensure` 扩容时若长度计算整数溢出，`malloc` 得到小缓冲而 `memcpy` 写入大长度。
- `archive_entry` 的生命周期由读者持有，`archive_entry_clone` 之后原对象随 `archive_read_free` 释放，克隆体若引用内部字符串即 UAF。
- `archive_write_disk` 的 fixup 阶段在解包完成后统一 chmod/chown/utimes，此时 `entry` 可能已被上层释放。
- 部分语言绑定把 `archive_entry` 指针藏进 GC 不可见的结构，析构与访问顺序一旦颠倒就是双重释放。
- 判据：崩溃栈含 `archive_string_append`、`archive_entry_set_pathname` 或 `__interceptor_strcpy`，优先怀疑名字长度。
- 判据：崩溃栈在 `archive_read_free` 之后又出现 `archive_entry_pathname`，属生命周期问题而非长度问题。
- 判据：ASAN 报 `allocation-size-too-big`，回头找是哪个字段被直接喂给了 `malloc`。
- 防御对照（审计与出题都用得上）：所有长度先与剩余输入比对再分配，名字一律按有界长度截断。
- `archive_entry_copy_stat` 把宿主 `stat` 结构整体拷入，`st_size` 为负或超大时后续分配直接失真。
- 整数回绕常出现在 `n * 512` 这类按块换算：`size` 取 `0xFFFFFFFFFFFFFE00` 附近的值即可让乘积绕过上限检查。
- 多线程程序里 `archive` 对象不是线程安全的，两个线程共享同一 reader 会造成 entry 指针交错释放。

### 6. 利用面与验证：炸弹、UAF、多实现差异

- zip 炸弹：单条目超高压缩比加巨大 `size`，程序若按 `size` 预分配则直接 OOM，不预分配则耗尽 CPU 与时间配额。
- tar 稀疏文件：`GNU.sparse.map` 声明海量空洞，`archive_write_disk` 逐个 `seek` 写，最终文件尺寸远超磁盘配额。
- 嵌套归档：tar 里套 zip、zip 里再套 tar，递归解包函数不设深度上限即可栈溢出或指数放大。
- `archive_entry` 的 UAF 在带 GC 的绑定里更容易稳定触发：GC 时机可控，析构后再次访问的概率高。
- 出题常用最小样本：一个 tar 头加一个伪造 PAX 头再加极短数据，几十行 Python 就能生成，偏移完全可控。
- 验证顺序：先 `bsdtar -tvf` 看 libarchive 视图，再 `unzip -l` 与 `7z l` 看另外两个实现，差异即攻击点。
- ASAN 构建时关闭泄漏检测（`detect_leaks=0`）先抓越界，再单独跑泄漏，避免两类报告互相淹没。
- 自写 30 行驱动直接调用 `archive_read_next_header`，可以绕开目标程序的输入校验，精确定位崩在哪个入口。
- 判据：`bsdtar` 解包成功而 `unzip` 失败（或反之），说明两实现对同一畸形包的容错策略不同，优先打容错弱的一侧。
- 判据：程序静态链接 libarchive 且 `archive_version_number()` 低于 3.6，优先查该版本区间被收紧过的解析分支。
- 判据：`bsdtar` 默认拒绝 `..` 与绝对路径，若逃逸成功，漏洞在程序自写的抽取逻辑而不在库本身。
- 容器题补充：先枚举 `/proc/self/mountinfo` 找可写宿主路径，再试符号链接读挂载点父目录的 flag。
- 判据：`capsh --print` 显示 `CAP_DAC_READ_SEARCH` 时符号链接读取可越过普通权限，读系统文件作为逃逸验证。
- 配额绕过：先写大量小文件耗尽 inode 再写大稀疏文件，判据是 `df -i` 与 `df -h` 的告警顺序不同。
- 符号链接指向 `/proc/self/fd/N` 可读写已打开的描述符，绕开只检查路径前缀的保护。
- 若程序把解包结果再喂给第二次解析（例如解析生成的配置），第一层的畸形字段会成为第二层输入，构造双层样本收益更高。

## 攻击链与解题流程

### Step 1：确认解析器身份与版本

**目的**：确定目标是链接现成库还是自写解析逻辑，从而选择打库缺陷还是打调用方假设。
**命令**：`ldd ./target | grep -Ei 'archive|zip|7z'`，`strings -a ./target | grep -E 'archive_read_|libarchive'`
**失败分支**：静态链接时看不到动态符号，改用 `strings` 搜版本串与错误消息；仍无线索就按自写解析器处理，直接从格式字段下手。
**判据**：出现 `archive_read_support_format_` 家族即 libarchive；只出现 `PK\x03\x04` 常量则基本是自写 zip。

### Step 2：建立多实现基线

**目的**：拿到同一畸形包在不同实现下的行为差异，确定最省力的分歧字段。
**命令**：`bsdtar -tvf sample.tar`，`unzip -l sample.zip`，`7z l sample.7z`，再用 Python 的 tarfile/zipfile 各列一遍。
**失败分支**：环境缺工具时用标准库复现；容器内没有分析工具就把样本带回本地，差异照样成立。
**判据**：条目数、名字、大小、类型任一不一致，即为可利用的解析分歧。

### Step 3：构造最小畸形样本

**目的**：每次只改一个字段，把崩溃精确归因到某一条解析分支。
**命令**：Python 脚本按偏移改 `size`/`name`/`eocd.total`，配 `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0` 跑目标。
**失败分支**：样本被拒收说明前置校验拦住了，先改另一个字段或叠加两个字段；仍被拒就换格式（tar 与 zip 互换）。
**判据**：崩溃可稳定复现且栈顶落在解析函数，样本即可进入下一阶段。

### Step 4：把解析缺陷变成可控内存效果

**目的**：从"能崩"推进到"能控制长度为可控值"或"能泄漏地址"。
**命令**：`gdb -batch -ex 'run < sample' -ex 'bt' -ex 'info registers'`，用 `cyclic` 定位覆盖偏移，用 `vis_heap_chunks` 看堆布局。
**失败分支**：只拿到空指针解引用时，改字段让长度非零；堆布局不稳定就换分配大小相近的相邻对象做搭档。
**判据**：能控制 RIP、能控制一次写长度、或拿到任意地址读写之一，即可进入利用阶段。

### Step 5：落到 flag 或提权链

**目的**：把原语换成可读的 flag，或换成一条稳定的逃逸路径。
**命令**：先试路径穿越写 `/tmp` 落地脚本，再试符号链接读宿主文件；容器题查 `mountinfo` 与 `capsh --print`。
**失败分支**：写盘被禁时改为内存泄漏读进程内 flag；文件系统只读则转向 `/proc/self/environ` 与命令行参数。
**判据**：能读到 flag 文件或环境变量即完成；两者都不行就回 Step 3 换缺陷类型，别在一条路上硬耗。

## 常见变体与绕过

- **PAX 头覆盖**：`x` 头里的 `path=` 覆盖真实文件名，判据是 `tar -tvf` 显示的名字与十六进制里 `name[0:100]` 不一致。
- **中央目录伪装**：本地头与中央目录给出不同的压缩方法与大小，判据是 `unzip -l` 与 `zipdetails` 输出互相矛盾。
- **ZIP64 降级**：把 32 位字段置成 `0xFFFFFFFF` 诱导解析器走 ZIP64 分支，再读越界的 EOCD64 locator。
- **稀疏文件放大**：`GNU.sparse.map` 声明巨量空洞，判据是解包后 `du` 远小于 `ls -l` 显示的尺寸。
- **嵌套过滤器**：gzip 套 xz 再套 bzip2，判据是 `archive_filter_count()` 返回值大于 1。
- **两段式符号链接**：先写 `a -> /tmp` 再写 `a/b`，判据是 `openat` 的目标落在包外目录。
- **硬链接指向包外**：`typeflag=1` 且 `linkname` 指向已存在宿主文件，判据是解包后 inode 与宿主文件相同。
- **同名覆盖换类型**：同一路径多次出现且类型不同，判据是最终 `stat` 的类型与首次出现的条目不符。

## 工具与脚本模板

    - `bsdtar -tvf`：用 libarchive 自身视图列条目，最接近目标程序的行为。
    - `unzip -l` 与 `unzip -t`：Info-ZIP 视图与 CRC 校验，专门发现中央目录与本地头分歧。
    - `7z l -slt`：输出每个条目的完整属性，7z 与 rar 的头部字段一目了然。
    - `zipdetails --scan`：逐字节解释 zip 结构，定位 EOCD、ZIP64 locator 与描述符。
    - `tar --list --verbose --full-time`：GNU tar 视图，PAX 与 GNU 长名的解析差异在这里最明显。
    - `python -c` 调 tarfile/zipfile：标准库对照实现，改字段造样本最快。
    - `gdb` 加 pwndbg：断在 `archive_read_next_header`，观察 entry 结构与分配大小。
    - `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0`：让越界立刻中止，报告不被泄漏淹没。
    - `strace -f -e trace=openat,write,chmod`：验证路径逃逸与权限变更是否真的发生。
    - `binwalk -e`：粗看嵌套归档层数，注意它自己也会递归解包，别在靶机上跑。
    - `xxd` 加手写 patch 脚本：按绝对偏移改单字段，比重新打包可控得多。
    - 自写 `archive_read` 驱动：三十行 C 直接调库，跳过目标程序的输入校验。

```python
import struct, sys
data = bytearray(open(sys.argv[1], 'rb').read())
# tar: size 在偏移 124，12 字节八进制
data[124:136] = b'%011o\x00' % 0x400000
# zip: EOCD 的 total entries 在 EOCD 起点 +10
eocd = data.rfind(b'PK\x05\x06')
struct.pack_into('<H', data, eocd + 10, 0xFFFF)
open(sys.argv[2], 'wb').write(data)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `bsdtar -tf` 能列条目但目标程序解析失败 | 目标用的是自写解析器，根本没走 libarchive | 先 `strings` 确认符号，再按自写逻辑构造字段 |
| 只改 `size` 后程序不崩只报错 | 读取路径先比对了 `size` 与剩余长度 | 同时改 PAX 的 `size=` 与头内八进制字段 |
| 解包成功但产出文件为空 | 过滤器链未读完，`archive_read_data` 返回 0 | 检查 `archive_filter_count` 与 skip 调用位置 |
| ASAN 只报泄漏不报越界 | 走的是 `archive_read_free` 前的错误返回分支 | 关掉 `detect_leaks` 重跑，聚焦越界报告 |
| 崩溃栈在 `memcpy` 但偏移每次不同 | 名字长度依赖堆布局与字符串池状态 | 用 `cyclic` 固定模式，重复三次取偏移交集 |
| 本地能崩、远端不崩 | 版本差异导致 bidder 选中不同格式模块 | 打印 `archive_format_name` 与 `archive_version_string` 对齐环境 |

- 验证：同一畸形包在 `bsdtar`、`unzip`、`7z` 下条目数、名字、大小至少一项不同，才算抓到解析分歧。
- 验证：ASAN 报告必须是越界写或 UAF；只有 `SEGV on unknown address` 时需补栈帧证明可控性。
- 验证：路径逃逸必须从 `strace` 看到包外路径的真实 `openat`，不能只看程序自报的报错文字。
- 验证：炸弹类样本先在小内存 `ulimit -v` 下复现放大曲线，再上目标，避免把靶机直接打死。
- 验证：最终 flag 要么能 `cat` 到，要么在进程环境或命令行里，二者都没有就不算打通。

## 进阶方向

- 逐版本对比 libarchive 3.4 到 3.7 的 zip 中央目录校验分支，找出被收紧过的历史缺陷与可利用窗口。
- 研究 PAX 全局头 `g` 的作用域：它影响其后所有条目，构造跨条目污染是高级题的常见套路。
- 分析 `archive_write_disk` 的 fixup 列表实现，找出 chmod/chown 执行顺序与符号链接的组合窗口。
- 深入 7z 的 `Coders` 链与 `Folder` 结构，看头部字段能否把解码器诱导到非预期的实现分支。
- 研究 RAR5 的 vint 编码边界（`0x80` 续位），越界 varint 是头部解析器的通用软肋。
- 对比 Go 的 `archive/tar`、Rust 的 `zip` crate 与 C 实现在截断处理与长度校验上的差异。
- 用 libFuzzer 对 `bsdtar` 做格式定向 fuzz，把 `LLVMFuzzerTestOneInput` 收敛到单格式入口。
- 研究容器镜像层解包器如何处理白色文件与硬链接，找出跨层路径逃逸与配额绕过。

## 参考来源

- libarchive 的 archive_read(3)、archive_write(3)、archive_entry(3) 手册页
- POSIX pax 交换格式规范（ustar 头与 PAX 扩展头定义）
- PKWARE ZIP APPNOTE（中央目录、ZIP64、数据描述符与加密位）
- GNU tar 手册（GNU 长名 `L`/`K` 与 sparse 扩展）
- Info-ZIP unzip 发行说明与 zipdetails 文档
- RAR 5.0 技术说明（块结构与 vint 编码）
