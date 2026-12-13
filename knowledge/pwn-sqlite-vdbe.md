---
title: "CTF Pwn - SQLite 文件格式与 VDBE 攻击面"
categories: ["pwn"]
topics:
  - "SQLite 数据库文件页结构"
  - "B-tree 与溢出页"
  - "VDBE 字节码与恶意 schema"
  - "扩展加载与 UDF"
signals:
  - "目标以 SQLite 文件为输入或接受 .db/.sqlite 上传"
  - "程序链接 sqlite3、调用 sqlite3_prepare_v2"
  - "崩溃出现在 vdbe、btree 或 pager 相关帧"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - SQLite 文件格式与 VDBE 攻击面

> **适用版本**：SQLite 3.8.0 – 3.46.x，含 Debian/Ubuntu 自带的 3.31/3.37/3.40 系列，以及 Python sqlite3 模块 3.11 起的默认配置
> **最后更新**：2026-12-10
> **覆盖**：数据库文件头与页偏移、B-tree 单元指针与溢出链、sqlite_master schema 重解析、VDBE 指令与 Mem 序列化、扩展加载与 UDF 回调、完整性校验与利用路线判定
> **参考**：SQLite Database File Format 规范、VDBE Opcode 参考手册、SQLite 源码 btree.c 与 vdbe.c、SQLite Quirks and Gotchas 文档、Python sqlite3 模块文档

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

- **判读一**：只要程序把文件喂给 `sqlite3_open` 或 `sqlite3_deserialize`，这个文件就是攻击面，不需要存在 SQL 注入，也不需要目标主动执行写操作。
- **判读二**：崩溃帧落在 `sqlite3VdbeExec`、`accessPayload`、`sqlite3BtreeMovetoUnpacked`，说明走的是文件解析路径而非 SQL 语义路径，可以从二进制侧改文件。
- **判读三**：报出 `malformed database` 说明撞上 btree 一致性检查，这既是拒绝也是探测点，说明改动已经落到检查器看得见的地方。
- **判读四**：报出 `trusted_schema` 相关告警说明 schema 防御已开，逻辑炸弹路线被封死，应转向纯 btree 结构破坏。

- 看到 `.db`、`.sqlite`、`.sqlite3` 上传点或命令行参数，说明解题输入就是数据库文件，下一步用 `xxd -l 128` 读 0x00 的魔数与 0x10 的页大小。
- 看到首 16 字节是 `SQLite format 3\0`，说明文件头合法，下一步核对 0x12/0x13 的读写版本与 0x1C 的页数是否与真实文件长度一致。
- 看到 `sqlite3_prepare_v2` 且返回值未被检查，说明恶意 schema 在 prepare 阶段就会被执行，下一步确认程序是否打开了 `defensive` 或 `trusted_schema`。
- 看到链接表里出现 `sqlite3_load_extension` 或 SQL 里出现 `load_extension(`，说明存在直接代码执行路线，下一步查路径来源是否可控。
- 看到 Python `sqlite3.connect` 且解释器版本 3.11 以上，说明 `trusted_schema` 默认关闭，schema 逻辑炸弹失效，应转向 btree 结构破坏。
- 看到崩溃栈含 `sqlite3VdbeSerialGet` 或 `sqlite3VdbeMemGrow`，说明越界发生在 Mem 复制而非页解析，下一步按 serial type 与长度矛盾构造。
- 看到 `PRAGMA` 输出里 `page_size` 与文件实际长度不能整除，说明文件头被改过而正文没跟着改，下一步按真实页边界重算所有偏移。
- 看到程序把文件读进内存再 `sqlite3_deserialize`，说明长度参数与页数可能脱钩，下一步确认 `szDb` 是否直接取自文件头 0x1C。

## 核心知识点

### 1. 文件头与页：16 字节魔数与偏移表

页是整个格式的最小寻址单位，所有偏移都按「页号 × 页大小」从文件起点计算，1 号页除了 100 字节数据库头之外紧接着自己的 B-tree 页头。

- 0x00–0x0F：魔数 `SQLite format 3\0`，最后一个字节是 0x00；只校验这 16 字节就认为文件可解析。
- 0x10：页大小，2 字节大端；取值为 `1` 表示 65536，其余必须是 512 的幂且落在 512–32768 之间。
- 0x12：写版本，1 为 rollback journal、2 为 WAL；0x13 是读版本，两者与实际日志文件不符时拒绝写入。
- 0x14：每页保留字节数 `reserved`，常见为 0，非 0 时每页可用空间为 `page_size - reserved`。
- 0x15/0x16/0x17：最大内联 payload 比例 64、最小 32、叶子 32，三者共同决定溢出阈值。
- 0x18：file change counter，每次事务提交自增，pager 靠它判断缓存是否失效。
- 0x1C：`page_count`，4 字节大端；与真实文件长度不符会触发截断并落入 malformed 判定。
- 0x28：schema cookie，schema 变更时自增，过期的编译缓存靠它失效。
- 0x38：文本编码，1 为 UTF-8、2 为 UTF-16le、3 为 UTF-16be，非 1 时所有字符串偏移按双字节重算。
- 0x60：写入该文件的 SQLite 版本号，可用来反推目标库版本与可用的校验强度。
- `header_size` 由 0x15 的比例反算，可用空间等于页大小减 reserved；把 reserved 改大不会立刻报错，但会让后续所有 payload 计算整体偏移，是制造「逻辑损坏」的常用手法。
- 页号 1 到 2^30−1 是正常数据区，0x40000000 起的锁字节页由 pager 保留，文件里指向该区间的单元一律视为伪造目标。
- 1 号页的 B-tree 页头从 0x64 开始：0x64 是页类型，0x67 是 `cell_count`，0x69 是内容起始偏移，0x6B 是碎片字节，0x6C 起才是单元指针数组。
- 文件尾若存在 WAL，页缓存会先查 WAL 再查主库，同一页号在两处内容不同时以 WAL 为准，构造时要保证两处一致或让 WAL 生效。

### 2. B-tree 页：类型字节与单元指针数组

每个 B-tree 页以 8 字节页头开始（1 号页为 100 字节数据库头加 8 字节页头），页头之后是 2 字节单元指针数组，数组元素是相对本页起点的偏移。

| 页类型 | 含义 | 单元布局 |
| --- | --- | --- |
| 0x02 | 内部索引页 | 4 字节左子页号 + varint payload + payload |
| 0x05 | 内部表页 | 4 字节左子页号 + varint rowid |
| 0x0A | 叶子索引页 | varint payload + payload |
| 0x0D | 叶子表页 | varint payload + varint rowid + payload |

- 偏移 3：`cell_count`，2 字节大端，决定指针数组长度。
- 偏移 5：`cell_content_offset`，指向单元内容区起点，取 0 视为 65536。
- 偏移 7：`fragmented free bytes`，1 字节，碎片统计，不影响解析但影响完整性检查。
- 偏移 8（1 号页为 108）：单元指针数组，每个指针 2 字节，完全由文件内容决定且不被单独校验。
- 篡改指针数组让元素指向页头之前或页外，`accessPayload` 会按该偏移取长度前缀，形成越界读。
- payload 超过阈值时一部分留在本页、其余进溢出链，链头是 payload 末尾的 4 字节 `next_overflow` 页号。
- 溢出页自身没有页头，前 4 字节即下一页页号，其余 `U - 4` 字节是数据；把页号指向已释放页或 0 可制造短路。
- 阈值先算可用页大小 `U = page_size - reserved`，再取 `maxLocal = U - 35`、`minLocal = ((U - 12) * 32 / 255) - 23`。
- 表叶子本地长度：payload 为 P 且 P ≤ maxLocal 时全部本地，否则取 `minLocal + (P - minLocal) % (U - 4)`，该值超过 maxLocal 时回退为 minLocal。
- 伪造 `cell_count` 大于实际数组长度会读到越界指针，其值继续作为偏移参与寻址，是可稳定重复的原语。
- 内部页的 4 字节子页号同样来自文件，指向自身会形成环，使遍历在有限深度后耗尽栈。

### 3. schema 与 sqlite_master：被重新执行的文本

`sqlite_master` 保存的是原始 SQL 文本，打开或 prepare 时由 `sqlite3InitCallback` 逐行取回并重新送入解析器编译，这一步发生在任何用户 SQL 执行之前。

- 5 列布局：`type`、`name`、`tbl_name`、`rootpage`、`sql`；`type` 取 table/index/view/trigger 之一。
- `rootpage` 是 B-tree 根页号，指向错误页号会在打开时触发 `database disk image is malformed`。
- 解析 `sql` 列时会真正编译 `CREATE TABLE`：类型名、`CHECK` 表达式、`DEFAULT` 表达式、生成列、外键动作全部转成 VDBE 字节码。
- `CHECK` 内可写任意确定性表达式，包括函数调用与算术，编译期就展开成大量 opcode，形成 prepare 阶段的逻辑炸弹。
- 视图与触发器的 `sql` 同样被解析，`CREATE TRIGGER` 里可以引用不存在的表，延迟到实际触发时才报错。
- `sqlite3_prepare_v2` 返回后 schema 已加载完毕，因此只要程序执行任何一条语句，schema 就已被采信。
- schema cookie（0x28）变化会让缓存失效并重读 master 表，等于给攻击者第二次注入机会。
- `PRAGMA writable_schema=ON` 允许直接改写 master 表而跳过校验，构造时开启写入、再关闭即可保持文件看起来合法。
- 防御开关是 `SQLITE_DBCONFIG_DEFENSIVE` 与 `trusted_schema`：前者禁止写 schema，后者关闭时把 schema 内的函数调用直接判为错误。
- Python 3.11 起 `sqlite3.connect` 的 `trusted_schema` 默认取 0，意味着这条路径上 schema 逻辑炸弹被封死。
- 判据：把 schema 改坏后程序在 prepare 阶段崩溃或抛出 schema 相关错误，说明确实走了重新解析路线。
- `sqlite3InitCallback` 取 `sql` 列时会先按记录格式解出字段，因此 schema 行的记录头本身也被采信，serial type 与长度不一致在加载期就会越界。
- 空 `sql` 或非文本 `sql` 会被当成无效行跳过，可用它在 master 表里塞入解析器看不见、但遍历时仍被读取的隐藏行。

### 4. VDBE：opcode 数组与 Mem 序列化

虚拟机按指令数组顺序执行，每条指令是 `{opcode, p1, p2, p3, p4, p5}` 六元组，p2 是跳转目标，p4 是带销毁语义的附加指针。

- 常见入口序列：`OP_Init` → `OP_OpenRead`（取 rootpage）→ `OP_Rewind` → `OP_Column` → `OP_ResultRow` → `OP_Halt`。
- `OP_OpenRead` 的 p1 是游标号、p2 是根页号；把 p2 改成任意页号即可让后续读取落在伪造页上。
- `OP_Column` 按列号把字段解出并写入 `Mem`，越界列号被钳制为 NULL，但底层偏移仍来自记录头。
- `OP_MakeRecord` 反向操作，把若干 `Mem` 序列化回一条记录，是所有写入路径的汇聚点。
- `Mem` 关键字段：`flags`（`MEM_Null`/`MEM_Int`/`MEM_Real`/`MEM_Str`/`MEM_Blob`/`MEM_Dyn`）、`u.i`、`u.r`、`z`、`n`。
- `sqlite3_value` 是 `Mem` 的对外别名，UDF 回调拿到的指针可以直接读写这些字段。
- p4 销毁语义：`P4_DYNAMIC` 由 VDBE 释放，`P4_STATIC` 指向常量区不得释放，`P4_TRANSIENT` 是临时拼装。
- 记录头是 serial type 序列，取值 0–13：0 为 NULL，1–6 为不同宽度整数，7 为 IEEE754 双精度，8/9 为常量 0/1，12 为 BLOB，13 为文本。
- 变长整数（varint）用最高位做续位，最多 9 字节，第 9 字节贡献全部 8 位，因此可表示 64 位有符号数。
- `sqlite3VdbeSerialGet` 按 serial type 决定读取宽度与目标类型，浮点与整数之间的隐式转换在此完成。
- 溢出整数会从 `MEM_Int` 退化为 `MEM_Real`，精度丢失点常被用来绕过数值比较或长度校验。
- 把 serial type 与字段长度做成矛盾（声明 13 却给出超长 payload），越界发生在 `Mem` 复制阶段而不在解析阶段。
- 指令计数与 `OP_Halt` 位置由编译器写入，文件里的 schema 越复杂生成的数组越长，异常跳转的目标也越难预测，先静态导出指令清单再下断点。
- 交互式调试时用 `.eqp` 打印执行计划，可据此推回会被执行的 opcode 序列，省掉一半反向推断。

### 5. 扩展与 UDF：加载入口与额外解析面

扩展加载把任意动态库映射进进程，是 SQLite 场景下最直接的控制流劫持路线，前提是目标没有在编译期或运行时关掉该能力。

- `sqlite3_load_extension(db, path, entry_point, errmsg)`：`entry_point` 为空时依次尝试 `sqlite3_extension_init` 与由文件名推导的符号名。
- 入口签名固定为 `int (*)(sqlite3*, char**, const sqlite3_api_routines*)`，第三个参数是 API 跳转表，可以在不破坏加载流程的前提下替代符号解析。
- SQL 函数 `load_extension(path)` 仅在 `SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION` 打开时可用，且默认对普通连接关闭。
- 编译期 `SQLITE_OMIT_LOAD_EXTENSION` 会彻底移除入口，此时只能走 UDF 或纯格式解析。
- `sqlite3_auto_extension` 注册的初始化函数在每个新连接上自动执行，无需显式调用，是最容易被忽略的加载点。
- `sqlite3_create_function` / `create_function_v2` 注册的 `xFunc`、`xStep`、`xFinal` 直接收到 `sqlite3_value*`，回调内的越界就是可控堆操作。
- 自定义 `collation` 的 `xCmp` 回调同样接受原始指针与长度，常被当作 memcmp 型原语使用。
- 应用自注册的字符串处理、正则、编解码 UDF 往往没有长度校验，是最容易利用的一层。
- `fts3`/`fts5` 有独立分词器与影子表，影子表页结构与主库不同，需要单独构造。
- `rtree` 节点页含浮点边界框，`json1` 解析器对深嵌套与超长键敏感，`dbstat` 等虚拟表也有自定义读取路径。
- 判据：查 `sqlite3_enable_load_extension` 调用点、`.load` 命令支持、以及二进制里是否存在该符号，决定扩展路线是否可行。
- 扩展加载失败会走 `errmsg` 输出路径，这条路径上的格式化字符串本身也是可控输入，可作为泄露栈内容的旁路。
- `SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION` 关闭时 SQL 函数被移除，但 C 接口仍可能可用，两者要分别确认，不能只测 SQL 侧。

### 6. 验证与利用：区分逻辑损坏与可控越界

先用命令行工具判断文件是「不合法」还是「合法但恶意」，这决定后面是修结构还是直接构造利用。

- `sqlite3 file.db ".dbinfo"` 打印页大小、页数、freelist 与编码，是最快的格式自检。
- `PRAGMA integrity_check` 全量遍历 B-tree 并校验单元指针、溢出链与 freelist，报出的第一条错误就是最先被违反的约束。
- `PRAGMA quick_check` 只做子集校验，速度快但会漏掉溢出链问题。
- 逻辑损坏的特征：报 `malformed database`、断言在 `btreeInitPage`、页号越界；这类错误通常直接拒绝加载，没有利用价值。
- 可控越界的特征：`integrity_check` 通过或只报 freelist 计数，但访问特定表时崩溃，说明指针被篡改得刚好落在合法范围内。
- 篡改单元指针把 payload 偏移推到页外，`accessPayload` 会读走相邻页内容；后面若有 `OP_Column`，解出的 `Mem` 会把这块数据复制进堆。
- 长度字段与 serial type 不一致会让 `sqlite3VdbeMemGrow` 按小尺寸分配、按大尺寸拷贝，是典型的堆溢出模型。
- 溢出链可以做成环，让读取循环到可控缓冲区，再配合 `OP_MakeRecord` 的累积写入放大影响。
- 打开 `defensive`（Python 的 `setconfig` 或 `PRAGMA trusted_schema`）后，schema 内写操作与函数调用被禁止，可用于确认路线是否被防御开关封死。
- 判据：同一文件在防御开启后不再崩溃，则漏洞在 schema 解析阶段而非 btree 读取阶段。
- 版本差异：早期版本缺少页内校验，较新版本在 `sqlite3VdbeMemGrow` 等处补了多项长度检查，构造须按目标实际版本调整。
- 若 `integrity_check` 直接段错误而不是返回错误码，说明越界发生在检查器自身内部，攻击面来自检查代码而不是数据读取路径。
- 收尾时把「可行改动」固定成一份补丁脚本，附带校验和与目标版本号，避免手工 dd 时把难得的成功状态改坏。

## 攻击链与解题流程

### Step 1：确认输入确实被当作数据库解析

**目的**：把黑盒输入与解析路径绑定，避免在无关文件上浪费构造时间。
**命令**：`xxd -l 128 challenge.db` 对齐 0x00 的魔数，再 `strings -n 6 challenge.db | head` 看是否出现 `CREATE TABLE` 文本。
**失败分支**：若首 16 字节不是魔数，检查是否存在固定偏移或多文件拼接；若是自定义封装，先在二进制里定位 `sqlite3_open` 调用点确认解包逻辑。

### Step 2：用官方工具复现崩溃或报错

**目的**：确定错误发生在 open、prepare 还是 step 阶段，划清可利用窗口。
**命令**：`sqlite3 challenge.db "PRAGMA integrity_check; .schema"` 以及 `sqlite3 challenge.db "select * from sqlite_master limit 3"`。
**失败分支**：命令行拒绝打开时改用 `sqlite3_open_v2` 写十行左右的 C 或 Python 脚本直接调库，绕过 CLI 的额外校验与超时限制。

### Step 3：在解析入口下断点定位越界点

**目的**：拿到第一处非法读取的页号、页内偏移与调用帧，避免盲改文件。
**命令**：`gdb -q ./chall -ex "b sqlite3_prepare_v2" -ex "b sqlite3VdbeExec" -ex "r challenge.db"`，命中后 `bt` 看是否经过 `accessPayload` 或 `btreeInitPage`。
**失败分支**：断点打不上说明库被静态链接且符号被裁剪，改用 `catch segv` 记录崩溃地址并按页边界反查文件偏移。

### Step 4：按最小改动篡改结构字段

**目的**：一次只改一个字段，保证每次崩溃都能归因到具体偏移。
**命令**：用 `dd` 定点写入，例如 `printf '\x7f\xff' | dd of=challenge.db bs=1 seek=1024 conv=notrunc`，seek 前先用脚本算好目标页的单元指针数组偏移。
**失败分支**：改完立即被拒说明命中一致性检查，退回改 `reserved` 或页大小让阈值整体偏移，效果等价但更隐蔽。

### Step 5：验证控制效果并收尾

**目的**：确认越界可控且可稳定复现，而不是偶发崩溃。
**命令**：连续运行二十次以上比较崩溃地址是否一致，配合 `ASAN_OPTIONS=detect_leaks=0` 观察越界报告的首个非法地址。
**失败分支**：地址随机则检查越界前是否经过 memcpy 长度截断，或改走溢出链让泄露落在固定偏移。

## 常见变体与绕过

- **单元指针越界**：把指针数组元素改成页外偏移，读取时按该偏移取长度前缀；判据是访问指定表即崩溃而 `integrity_check` 仅报 freelist 异常。
- **溢出链伪造**：把 payload 末端的下一页号指向数据页，使读取跨页拼接；判据是 `quick_check` 通过但 `integrity_check` 报溢出页号非法。
- **serial type 矛盾**：声明短类型却给长 payload，触发按小分配大拷贝；判据是栈回溯停在 `sqlite3VdbeMemGrow`。
- **schema 逻辑炸弹**：在 `CHECK` 或 `DEFAULT` 里塞深嵌套表达式，让 prepare 阶段消耗巨量内存；判据是第一条 SQL 执行前进程即被 OOM 或超时。
- **rootpage 重定向**：把 master 表某行的 `rootpage` 指向伪造页，使该表读取落在攻击者布置的结构上；判据是 `.schema` 正常但 `select` 越界。
- **freelist 复用**：把已释放页号串进活页的溢出链，读取时拿到旧内容；判据是同一文件两次读取结果不同。
- **页大小错配**：把 0x10 的页大小从 4096 改成 512，让所有偏移按新单位解释；判据是报错前先出现大量短读且崩溃地址落在页边界。
- **扩展加载注入**：利用可控的 `load_extension` 路径或自注册 UDF 把任意库映射进进程；判据是二进制存在该符号且未做路径白名单。

## 工具与脚本模板

- `xxd` / `hexdump`：按 16 字节对齐看文件头，重点确认 0x10 的页大小与 0x1C 的页数。
    - 关键参数：`-l 128` 限制长度，`-s 0x400` 跳到 1 号页看 B-tree 页头与单元指针数组。
- `sqlite3` CLI：`.dbinfo` 看页信息，`.schema` 导出 master 表，`PRAGMA integrity_check` 做全量校验。
    - 关键参数：`.dbconfig defensive` 开关防御，`-cmd ".timeout 1000"` 控制等待。
- `strings -n 6`：从二进制或数据库里捞出 `CREATE TABLE`、`load_extension(` 等明文线索。
    - 关键参数：`-t x` 输出十六进制偏移，便于回填到文件里定位。
- `PRAGMA page_count` 与 `PRAGMA page_size`：运行时读取真实值，与文件头字段对拍。
    - 关键参数：配合 `PRAGMA freelist_count` 判断是否存在可复用页。
- `gdb`：在 `sqlite3VdbeExec`、`accessPayload` 上断点，记录越界读取的页号与偏移。
    - 关键参数：`catch segv`、`x/32gx $rsi` 观察 Mem 字段布局。
- `pwndbg` / `gef`：heap 视图快速识别 `Mem` 与记录缓冲的相邻关系。
    - 关键参数：`heap chunks`、`vis_heap_chunks`、`telescope`。
- `valgrind` / ASAN 构建：确认越界是读还是写、首个非法地址落在哪一页。
    - 关键参数：`ASAN_OPTIONS=detect_leaks=0:abort_on_error=1`。
- Python `sqlite3` 脚本：用 `setconfig` 切 `defensive` 与 `trusted_schema`，对比两种配置下的行为差异。
    - 关键参数：`sqlite3.SQLITE_DBCONFIG_DEFENSIVE`、`Connection.setconfig`。
- 自写页解析脚本：读出页头、单元指针数组与溢出链，输出成可对比的文本 diff。
    - 关键参数：按大端解 2 字节指针，遇到 0 视为 65536。
- `dd` / `printf`：定点改写单字节或双字节字段，是改文件头与指针数组最快的办法。
    - 关键参数：`bs=1 seek=<偏移> conv=notrunc`，先 `cp` 一份原始文件留作回滚。
- `cmp -l` 逐字节比较：每改坏一次就另存一份，用差异偏移锁定真正起作用的字段。
    - 关键参数：输出「十进制字节位置 原值 新值」，直接对照前面的页偏移表换算。

```python
import struct
d = open("challenge.db", "rb").read()
psz = struct.unpack(">H", d[16:18])[0]
psz = 65536 if psz == 1 else psz
for pg in range(1, len(d) // psz):
    off = pg * psz
    if off + 8 > len(d):
        break
    t = d[off]
    n = struct.unpack(">H", d[off + 3:off + 5])[0]
    print(pg, hex(t), n, [struct.unpack(">H", d[off + 8 + 2 * i:off + 10 + 2 * i])[0] for i in range(min(n, 4))])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 打开即报 malformed database | 页数或 rootpage 与真实结构不符，被 header 校验拦下 | 先只改一个字段，用 `integrity_check` 确认报错位置再继续 |
| 改完指针却完全没反应 | 目标表实际走的是索引页或覆盖索引，没读到被篡改的叶子页 | 用 `.schema` 确认访问路径，同步改索引页与表页 |
| 崩溃地址每次都不同 | 越界前经过长度截断，读到的是随机堆内容 | 改成伪造溢出链，让泄露落在固定页偏移 |
| 命令行能开、目标程序崩 | 程序用了 `deserialize` 或开启了 `defensive` 之外的其他配置 | 直接调库复现，逐步打开配置项定位差异 |
| 篡改后 schema 被忽略 | schema cookie 未变，旧编译结果仍被复用 | 同步加 0x28 的 cookie 值，强制重新解析 |
| 溢出链读到 0 就提前结束 | `next_overflow` 取 0 表示链表终止 | 把链尾指向目标页而不是 0，或让 payload 长度覆盖到目标 |

- 验证：`PRAGMA integrity_check` 通过但访问特定表崩溃，才说明篡改落在「合法但危险」区间，这一步必须先做。
- 验证：同一文件在 `defensive` 开关两种状态下行为不同，可判定漏洞位于 schema 解析还是 btree 读取。
- 验证：连续运行二十次崩溃地址一致，才算稳定原语；不一致要回到长度计算重新推导。
- 验证：用 `page_count` 与实际文件长度对拍，差值非零时先修文件尾，否则所有页号推导都会偏。
- 验证：把最终改动回放一遍——从原始文件出发只跑补丁脚本，确认结果与手工构造的字节完全一致，避免误把缓存里的中间产物当成输入。

## 进阶方向

- 如何用最小改动构造一条跨三页的溢出链，使泄露从固定偏移开始且不触发页号校验。
- `sqlite3VdbeMemGrow` 的分配策略在不同版本间的差异，哪些版本仍允许按声明长度做小分配。
- `fts5` 影子表的段目录结构能否独立伪造，从而绕开主库的 B-tree 校验。
- `sqlite3_deserialize` 路径下 `szDb` 与 `szBuf` 不一致时会走到哪条错误分支，是否存在可控的越界拷贝。
- 索引页与表页混用（0x0A 与 0x0D 互改）能否让同一份 payload 被两种布局解释。
- WAL 文件与主库文件的页号映射关系，能否用伪造的 WAL 覆盖已被校验过的页。
- UDF 回调里 `sqlite3_value_bytes` 与 `sqlite3_value_text` 的读取顺序对缓冲区生命周期的影响。
- 如何用触发器的递归深度把栈耗尽距离转成可控的偏移覆盖。

## 参考来源

- SQLite Database File Format 规范（官方格式文档的页布局与单元结构章节）
- SQLite VDBE Opcode 参考手册（指令语义、p1/p2/p3/p4/p5 定义）
- SQLite 源码 btree.c、vdbe.c、vdbesort.c 与 pager.c（页解码、指令执行、溢出与缓存实现）
- SQLite Quirks, Caveats, and Gotchas 文档（历史行为差异与兼容性说明）
- Python 标准库 sqlite3 模块文档（`setconfig`、`trusted_schema` 与连接级防御开关）
- 公开的 SQLite 攻击面研究（数据库文件作为不可信输入的解析风险与模糊测试结论）
