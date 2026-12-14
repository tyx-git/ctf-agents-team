---
title: CTF Misc - Windows 注册表 hive 深度解析
categories: ["misc"]
topics:
  - regf/hbin/cell 二进制结构
  - nk/vk/sk 与子键索引 cell
  - 大值 big data 与 resident 标志
  - 事务日志 LOG1/LOG2 重放
  - UserAssist 与 Shellbag 语义解码
signals:
  - 附件中出现 SYSTEM、SOFTWARE、NTUSER.DAT、UsrClass.dat 或无扩展名 hive 文件
  - 文件头 4 字节为 regf，偏移 0x1FC 有校验和
  - 字符串搜索出现 hbin、nk、vk 等 ASCII 签名
  - 题目给出 .LOG1/.LOG2 成对文件，或提到「断电后未落盘」
  - 需要还原被删除的注册表键或某个用户的执行痕迹
  - hive 被截断、校验和不匹配、regipy 抛解析异常
load_when: 拿到注册表 hive 或事务日志，需要手工解析 cell、恢复删除项、重放日志或解码 UserAssist/Shellbag 时加载本文
---

# CTF Misc - Windows 注册表 hive 深度解析

> **适用版本**：hive 格式 major 1 / minor 3–6（XP 至 Win11），regipy 3.x–4.x、python-registry 1.3.x、hivex 1.3.x、Registry Explorer 1.6+（各 minor 版本的 cell 行为差异标「需实测」）
> **最后更新**：2026-12-08
> **覆盖**：文件格式层（base block、hbin、cell、nk/vk/sk/lf/lh/li/ri/db）、大值分片、事务日志重放、$MFT 残留恢复、UserAssist/Shellbag 语义解码
> **参考**：Microsoft [MS-RRP]、Joachim Metz 的 Windows Registry file format 笔记、regipy 与 python-registry 源码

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

先说分工，避免和既有文件撞车：`forensics-windows.md` 讲**语义层与全景**——持久化键在哪、`CurrentControlSet` 怎么映射、`Run`/`RunOnce` 的可疑项判读，以及 `$MFT` 的 SI/FN 属性差异（该文 176 行附近）。本文下探到**二进制格式层**：一个 hive 文件为什么能被解析成一棵树、每个 cell 的签名与偏移怎么算、日志怎么重放、被删除的键还能不能捞回来。做题时的分界线很清楚——「这个键什么意思」查那篇，「这个字节为什么解析失败/删除项怎么恢复」查本文。

hive 文件本质是一个**以 cell 为分配单元的堆**，外面套一层 4096 字节的 base block。所有偏移都是「相对 hive bins data 起点」的 32 位无符号数，所以任何一处偏移算错，后面全盘皆错。

| 现象 | 推断 |
| --- | --- |
| 文件头是 `regf`，偏移 0x1FC 处 4 字节与计算值不符 | 文件被截断或手工改过，先修校验和再解析 |
| 偏移 0x1C（file type）为 1 | 这是 `.LOG` 日志而非主 hive，不能当 hive 直接遍历 |
| 搜索到 `hbin` 但 base block 的 root cell 偏移指向空洞 | 主 hive 损坏，需用日志前滚 |
| `regipy` 报 `UnicodeDecodeError` 或负偏移 | 键名长度字段被改，或 cell 跨 bin 边界误读 |
| 同一个键出现两份、时间戳不同 | 事务未提交，`.LOG1`/`.LOG2` 里是更新后的版本 |
| `vk` 的 data size 最高位为 1 | 数据 resident，直接存在 data offset 字段内（≤4 字节） |
| `vk` 指向 `db` 签名 cell | 大值分片，需按段表拼接 |
| 只找到 `regf` 而没有文件名 | 从 `$MFT`/未分配簇 carve 出来的残留，文件名在 base block 0x30 |
| UserAssist 值名像乱码 `P:\YYC` | ROT13 编码，解码后是程序路径 |

## 核心知识点

### base block 与 hbin：两层寻址

base block 固定 4096 字节（Windows 2000 之后；NT 3.51/4.0 为 4096 亦常见，早期有 1024 的情况，需实测）。关键字段偏移：

| 偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0x00 | 4 | 签名 `regf` |
| 0x04 | 4 | 主序列号 primary sequence number |
| 0x08 | 4 | 次序列号 secondary sequence number |
| 0x0C | 8 | 最后写入时间 FILETIME |
| 0x14 | 4 | major version（1） |
| 0x18 | 4 | minor version（3/4/5/6） |
| 0x1C | 4 | file type：0=primary，1=log |
| 0x20 | 4 | file format：1=direct memory load |
| 0x24 | 4 | root cell offset（相对 hive bins data） |
| 0x28 | 4 | hive bins data size |
| 0x2C | 4 | clustering factor |
| 0x30 | 64 | hive file name（UTF-16LE） |
| 0x90 | 4 | flags（0x1 = 脏，需日志恢复） |
| 0x1FC | 4 | checksum：前 0x1FC 字节按 32 位异或 |

校验和算法：把 0x00–0x1FB 当成 127 个 little-endian uint32 做 XOR，结果与 0x1FC 处比较。主/次序列号不相等即表示「写入中途断电」，此时必须结合日志。

hbin 头 32 字节：`hbin` 签名、本 bin 相对 hive bins data 的偏移、bin 大小（通常 0x1000 的整数倍）、保留、时间戳（0x14，8 字节）、保留。bin 内的 cell 首尾相接铺满整个 bin。

cell 的大小字段是 **int32 且含自身 8 字节**：值为负表示已分配（实际大小取绝对值），为正表示空闲。因此 cell 有效载荷 = `abs(size) - 8`，且所有 cell 起点 8 字节对齐。这条规则是手写解析器最容易写错的地方——很多实现忘了减 8，导致签名错位。

### cell 签名族：nk/vk/sk 与索引

| 签名 | 名称 | 作用 | 关键字段 |
| --- | --- | --- | --- |
| `nk` | key node | 一个注册表键 | flags@0x02、last write@0x04、parent@0x10、subkey count@0x14、subkey list@0x1C、value count@0x24、value list@0x28、sk@0x2C、name len@0x48、name@0x4C |
| `vk` | key value | 一个值项 | name len@0x02、data size@0x04、data offset@0x08、type@0x0C、flags@0x10、name@0x14 |
| `sk` | security key | 安全描述符 | flink@0x04、blink@0x08、ref count@0x0C、sd size@0x10 |
| `lf` | fast leaf | 子键索引（带 hint） | count@0x02，随后 (offset, hint) 对，每项 8 字节 |
| `lh` | hash leaf | 子键索引（带哈希） | count@0x02，随后 (offset, hash) 对 |
| `li` | index leaf | 子键索引（仅偏移） | count@0x02，随后每项 4 字节偏移 |
| `ri` | root index | 二级索引 | count@0x02，随后指向 lf/lh/li 的偏移 |
| `db` | big data | 大值段表 | count@0x02、list offset@0x04 |
| `big` | — | 段表本体 | 每项 4 字节，指向各分片 cell |

`nk` 的 flags 位：0x0002 = hive exit（易失根）、0x0004 = hive entry（挂载点）、0x0008 = 无删除、0x0010 = 符号链接、0x0020 = **键名为 ASCII 压缩形式**、0x0040 = 预取。0x20 这一位决定 name 按单字节还是 UTF-16LE 读，读错就得到整片乱码。

`vk` 的 flags 位 0x0001 表示**值名**是 ASCII；数据是否 ASCII 不由它决定，要看 type。数据尺寸字段最高位（0x80000000）为 1 表示 resident：真实长度 = `size & 0x7FFFFFFF`，且 ≤4 字节，内容就在 data offset 字段里，此时 offset 不是偏移而是数据本身。这是 CTF 里藏 4 字节以内 flag 片段的经典位置。

子键遍历：从 `nk.subkey list` 偏移读 cell，若签名 `ri` 则再逐项下钻到 `lf`/`lh`/`li`；`lf` 的 hint 是首字符，可用于加速但不可信（可被伪造）。删除键的常见痕迹是 `nk` 的 parent 指向已释放 cell，或索引项指向 `0xFFFFFFFF`。

### 大值（big data）与 16344 字节分片

当值数据超过 16344 字节（即 0x3FD8），Windows 不再连续存放，而由 `db` cell 管理：`db.count` 为分片数，`db.list offset` 指向段表；段表中每 4 字节一个偏移，指向一个最多 16344 字节的分片 cell。拼接顺序严格按段表顺序，**不是按文件偏移顺序**。

判据：`vk.data size & 0x80000000 == 0` 且 size > 16344 时，`vk.data offset` 必须指向 `db`。若直接把它当数据读，会读出段表字节，表现为「数据开头是奇怪的 4 字节序列」。`REG_BINARY` 型大值（如 `SYSTEM` 里的 `Cache`、事件日志相关 blob）常走这条路。

16344 这个数的来源：单个 cell 载荷上限受 bin 内可用空间约束，Windows 取 `0x4000 - 0x18` 附近作为阈值，实际边界在 minor version 间有差异，写脚本时应以「读到 `db` 就按段表走」为准，不要硬编码阈值。

### 事务日志：.LOG1/.LOG2 与前滚

Windows 8.1 起，注册表使用成对日志 `.LOG1`（主）与 `.LOG2`（辅），二者交替写入。判断哪份最新：读各自 base block 的序列号（0x04/0x08）与时间戳，序列号大的更新；主 hive 的序列号若落后于日志，说明有未提交事务。

日志内容由若干 **Hive Log Entry** 组成，条目签名 `HvLE`（新格式；XP/2003 时代是脏页 + `DIRT` 标记，需实测）。每个条目携带序列号与一组「脏页引用」：目标偏移 + 数据长度 + 数据本体。重放算法：

1. 校验日志 base block 的 `regf` 与 file type=1；
2. 逐条读 `HvLE`，取序列号与脏页表；
3. 对上主 hive 的序列号区间，只应用「序列号大于主 hive 当前值」的条目，按序列号升序；
4. 把每个脏页写入 `hive bins data 起点 + 目标偏移`；
5. 全部应用后把主 hive 的 0x04/0x08 置为最新序列号、清 0x90 的脏标志、重算 0x1FC 校验和。

顺序错了会得到「部分新部分旧」的混合状态，这是 CTF 里最常见的伪影来源。若日志条目 CRC 不符，说明该条目写到一半断电，应整条跳过而不是部分应用。

### 删除恢复与 $MFT 残留

三条路，按成功率排序：

1. **cell 未覆写**：hive 内 cell 释放只是把 size 由负改正，签名 `nk`/`vk` 仍在，遍历时跳过「已释放」但保留内容即可捞出。regipy 的 `recurse` 不返回它们，需自己按 bin 线性扫描。
2. **日志里的旧版本**：`.LOG1` 可能保留被删键的旧页，重放到一个副本上能看到删除前状态。
3. **`$MFT` 残留**：hive 文件被删除后，MFT 记录的 data run 仍指向原簇；只要簇未被复用，按 runlist 读回即可。若 hive 很小（数百字节）可能 resident 在 MFT 记录里，直接读记录属性即可。carve 思路是扫未分配空间找 `regf` + 紧随其后的 `hbin`，再校验 0x1FC。

`$MFT` 记录结构：签名 `FILE`、update sequence array、`$STANDARD_INFORMATION`(0x10) 与 `$FILE_NAME`(0x30) 提供时间戳、`$DATA`(0x80) 提供 runlist。恢复时注意 `$DATA` 的 `non-resident` 标志与 `allocated size` / `real size` 的区别——CTF 常在这里埋「文件被截断但簇里还有旧数据」。

### 语义层速查：持久化与用户痕迹

- `SYSTEM\CurrentControlSet\Services\<name>`：`ImagePath`、`ServiceDll`、`Start`（0=boot、1=system、2=auto、3=manual、4=disabled）、`ObjectName`。`CurrentControlSet` 是指向 `ControlSet00N` 的符号链接，需读 `SYSTEM\Select` 的 `Current` 确定 N。
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` / `RunOnce`：值名任意，数据为命令行；`RunOnce` 执行后自删，所以「存在即近期」。
- `NTUSER.DAT\...\Explorer\UserAssist\{GUID}\Count`：值名 ROT13；GUID `{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}` 对应可执行文件，`{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}` 对应快捷方式。数据布局：0x04 处 uint32 运行次数，0x3C 处 8 字节 FILETIME 为最后一次运行。
- `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\Bags` 与 `BagMRU`：Shellbag，记录资源管理器访问过的目录，路径按层级嵌套，节点名是序号。
- `NTUSER.DAT\...\Explorer\RecentDocs`：`MRUListEx` 是顺序表，`.ext` 子键按扩展名分组。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 文件格式/规范层（MS-RRP 的 base block、hbin、cell 与签名族）｜L2 解析库层（regipy、python-registry、hivex、yarp 的具体版本行为）｜L3 系统/环境层（Win8.1 起的事务日志、NTFS 的 TRIM 与 Storage Sense、Python 3.12 的 distutils 移除）｜L4 题型层（手工解析 cell 还是给日志要求前滚）。格式层二十年未变，环境层一次系统更新就能让删除恢复失效。
- **L1｜regf/hbin/cell 二进制格式**：仍然成立。base block 固定 4096 字节、0x1FC 是前 0x1FC 字节按 32 位异或、cell size 为 int32 且含自身 8 字节，这些从 Windows 2000 到 Win11 24H2 都没改；正文 §两层寻址 的偏移表可以逐字节照抄。
- **L1｜nk/vk 的 ASCII 压缩位**：仍然成立。`nk.flags & 0x20` 决定键名按单字节还是 UTF-16LE 读，改这 1 bit 就能让字符串在树里消失，仍是出题人最爱的手法；解析器不判这一位就会得到整片乱码，正文 §签名族 里专门点过。
- **L2｜regipy 4.0（2024-02）**：窗口收窄。4.0 把最低 Python 提到 3.9 并重排了插件接口，`RegistryHive.get_key` 与 `key.values` 保留，但正文 UserAssist 脚本里的旧导入路径要按 4.x 改；`recurse` 默认仍不返回已释放的 cell，删除恢复仍要自己线性扫。
- **L2｜python-registry 1.3.x**：已失效（安装路径）。最后一个发布停在 2021 年，Python 3.12 移除 distutils 后 `pip install python-registry` 经常失败，装上了也可能在 `pkg_resources` 处崩；需要按 cell 偏移做低层访问时改用 yarp 或直接用 struct 手写。
- **L2｜hivex 1.3.x**：条件可用。libguestfs 项目仍在维护，`hivexsh` 可只读挂载并导出键树；但它不校验 0x1FC，坏 hive 会静默读出垃圾，先跑正文的 check 脚本确认校验和与主次序列号，再交给 hivex。
- **L3｜事务日志 .LOG1/.LOG2**：仍然成立。Win8.1 起的成对日志与 `HvLE` 条目结构在 Win10/11 上沿用，判新旧仍看 0x04/0x08 的序列号，只应用大于主 hive 当前值的条目；重放务必在副本上做，顺序错就会得到半新半旧的混合态。
- **L3｜$MFT 残留恢复**：条件可用。SSD 的 TRIM 会让删除后的簇很快被复用，只有离线镜像（取证赛的 E01/raw 常见）才值得走 §删除恢复 第 3 条；Win11 默认的 Storage Sense 会进一步缩短这个窗口，写盘过的系统盘基本捞不回。
- **L3｜校验和"改一个字节即失效"**：仍然成立。0x1FC 是 127 个 little-endian uint32 的异或而不是求和，校验不过就说明文件被截断或手改过；这是 CTF 里最稳定的第一步判据，也是正文 §易错点 表第一行。
- **L4｜题型**：窗口收窄。纯手工解析 nk/vk 的题在减少，2023 年后更多给"主 hive 加两个 LOG"要求前滚，或要求用 Registry Explorer/RECmd 出 CSV 再分析；但 cell 级视角仍是理解前滚为什么必须按序列号排序的前提。
- **验证**：`xxd -l 64 SYSTEM` 应见 `regf`，再跑 `python check_regf.py SYSTEM`，只有 `ok=True` 且 primary/secondary 序列号相等时才能直接遍历；不等就先重放日志，最后用 `regipy-dump -o SYSTEM | head` 确认键树能正常展开。

## 攻击链与解题流程

### Step 1：确认文件类型与完整性

> **目的**：先把「是不是 hive」「有没有被截断」定下来，避免用错工具。
> **命令**：`xxd -l 64 SYSTEM`；`python check_regf.py SYSTEM`（见脚本）；`file SYSTEM NTUSER.DAT`
> **失败分支**：头不是 `regf` 但字符串里有 `hbin`，说明是 carve 出来的碎片，从第一个合法 base block 起截取再试。

### Step 2：只读解析出键树

> **目的**：拿到可浏览的结构，先看全貌再定位。
> **命令**：`regipy-dump -o SYSTEM`；或 `python-registry` 的 `RegistryRegistryHiveFileSystem`。
> **失败分支**：抛异常时用 `--verbose` 定位到具体偏移，回到 Step 1 手工读该 cell 的 size 字段。

### Step 3：线性扫描未分配 cell

> **目的**：捞出被删除但仍留在文件里的键与值。
> **命令**：跑下方 `carve_cells.py`，输出所有 `nk`/`vk` 签名与其名字、数据。
> **失败分支**：内容被覆写成 0x00 后无法恢复，转向 Step 4 的日志。

### Step 4：重放事务日志

> **目的**：恢复「断电前已提交但未落盘」的更新，通常是题目设置的关键一步。
> **命令**：跑 `replay_log.py`，先在**副本**上做，保留原始文件。
> **失败分支**：日志签名不是 `HvLE`（老系统）时改按脏页 + `DIRT` 结构解析，或直接用 Registry Explorer 的自动恢复。

### Step 5：语义解码定位 flag

> **目的**：把二进制里的字符串变成可读结论。
> **命令**：UserAssist 走 ROT13 脚本；`Run`/`Services` 直接 `strings -el` 兜底；Shellbag 用专用解析器。
> **失败分支**：只找到 ROT13 后的路径而无 flag，检查 `Count` 子键下所有 GUID，以及 `RecentDocs` 的 `MRUListEx` 顺序表。

### Step 6：交叉验证时间线

> **目的**：CTF 常要求「哪个时间点执行了什么」，单点证据不够。
> **命令**：抽取 `nk.last write`、UserAssist 的 FILETIME、`$MFT` 的 SI 时间戳，统一转 UTC 比对。
> **失败分支**：时间戳互相矛盾时，优先信 `nk.last write`（键级）而非 base block 的全局时间。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| 校验和被动过 | 0x1FC 不匹配 | 重算 XOR 后再解析 | 改一个字节即失效 |
| 主次序列号不等 | 0x04 ≠ 0x08 | 必须前滚日志 | 直接解析会得到半新半旧 |
| 日志交替写入 | 有两个 `.LOG` | 比较序列号取新 | 只读 `.LOG1` 可能读到旧事务 |
| 键名 ASCII 位被改 | name 读成乱码 | 检查 `nk.flags & 0x20` | 改这 1 bit 即可藏字符串 |
| resident 小值藏 flag | 值只有 4 字节 | 读 data offset 字段本体而非偏移 | 最易漏的一类 |
| 大值分片乱序 | 数据开头异常 | 按 `db` 段表顺序拼接 | 段表顺序 ≠ 文件顺序 |
| 删除键残留 | 键树里看不到 | 线性扫已释放 cell | regipy 默认不返回 |
| hive 被截断 | 读到一半越界 | 按 bin size 逐段校验，缺尾则停 | 常见于镜像不完整 |
| 挂载点/符号链接 | `nk.flags` 含 0x04/0x10 | 需跟随目标路径解析 | 不跟随会看到空键 |
| 事务日志 CRC 错 | 单条 `HvLE` 校验失败 | 整条跳过 | 部分应用会污染 hive |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| regipy | 3.x–4.x | 高层遍历、插件（UserAssist/Shellbag） |
| python-registry | 1.3.x | 低层 API，可按 cell 偏移访问 |
| hivex / hivexsh | 1.3.x | Linux 下只读挂载与导出 |
| reged (chntpw) | 1.x | 交互式浏览与导出 hive |
| Registry Explorer | 1.6+ | GUI，自动日志恢复与书签 |
| RECmd | 1.x | 批量批处理解析，输出 CSV |
| yarp | 1.x | Python 解析，API 简洁 |
| MFTECmd | 1.x | `$MFT` 解析，配合残留恢复 |

第一段：校验 base block 并手工遍历 `nk`（不依赖第三方库，便于改造）。

```python
import struct, sys

def u32(b, o):  return struct.unpack_from("<I", b, o)[0]
def i32(b, o):  return struct.unpack_from("<i", b, o)[0]
def u64(b, o):  return struct.unpack_from("<Q", b, o)[0]

def check(buf):
    assert buf[:4] == b"regf", "not a hive"
    x = 0
    for o in range(0, 0x1FC, 4):
        x ^= u32(buf, o)
    print("stored=%08x calc=%08x ok=%s" % (u32(buf, 0x1FC), x, x == u32(buf, 0x1FC)))
    print("seq primary=%d secondary=%d dirty=%s" %
          (u32(buf, 4), u32(buf, 8), "yes" if u32(buf, 4) != u32(buf, 8) else "no"))
    print("major=%d minor=%d type=%d root=0x%x size=0x%x" %
          (u32(buf, 0x14), u32(buf, 0x18), u32(buf, 0x1C), u32(buf, 0x24), u32(buf, 0x28)))
    name = buf[0x30:0x30 + 64].decode("utf-16-le", "ignore").split("\x00")[0]
    print("name=%r" % name)
    return u32(buf, 0x24)

def parse_nk(buf, cell_off, base=0x1000):
    """cell_off 相对 hive bins data 起点；base 为 bins data 的文件偏移（通常 0x1000）"""
    p = base + cell_off
    size = i32(buf, p)
    sig = buf[p + 4:p + 8]
    assert sig == b"nk", "expected nk, got %r" % sig
    flags = struct.unpack_from("<H", buf, p + 6)[0]
    nlen = struct.unpack_from("<H", buf, p + 0x48)[0]
    raw = buf[p + 0x4C:p + 0x4C + nlen]
    name = raw.decode("ascii" if flags & 0x20 else "utf-16-le", "ignore")
    return {
        "cell_size": abs(size), "flags": flags, "name": name,
        "parent": u32(buf, p + 0x10),
        "n_subkeys": u32(buf, p + 0x14),
        "subkey_list": u32(buf, p + 0x1C),
        "n_values": u32(buf, p + 0x24),
        "value_list": u32(buf, p + 0x28),
        "last_write": u64(buf, p + 0x04),
    }

if __name__ == "__main__":
    buf = open(sys.argv[1], "rb").read()
    root = check(buf)
    import datetime
    nk = parse_nk(buf, root)
    ft = nk["last_write"]
    print(nk)
    if ft:
        print("last write:", datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10))
```

第二段：线性扫全部 cell，捞已释放的 `nk`/`vk`（删除恢复主力）。

```python
import struct, sys

def cells(buf):
    base, end = 0x1000, 0x1000 + struct.unpack_from("<I", buf, 0x28)[0]
    p = base
    while p + 8 <= end and p + 8 <= len(buf):
        size = struct.unpack_from("<i", buf, p)[0]
        if size == 0:
            break
        n = abs(size)
        if n < 8 or p + n > len(buf):
            p += 8
            continue
        yield p, size, buf[p + 4:p + 8]
        p += n

def main(path):
    buf = open(path, "rb").read()
    for p, size, sig in cells(buf):
        used = "used" if size < 0 else "FREE"
        if sig in (b"nk", b"vk"):
            if sig == b"nk":
                nlen = struct.unpack_from("<H", buf, p + 0x48)[0]
                name = buf[p + 0x4C:p + 0x4C + nlen].decode("utf-16-le", "ignore")
            else:
                nlen = struct.unpack_from("<H", buf, p + 2)[0]
                name = buf[p + 0x14:p + 0x14 + nlen].decode("utf-16-le", "ignore")
            print("%-4s %-4s off=0x%06x size=%6d %r" % (used, sig.decode(), p - 0x1000, abs(size), name))

if __name__ == "__main__":
    main(sys.argv[1])
```

第三段：UserAssist 的 ROT13 解码与运行时间提取。

```python
import codecs, struct, datetime
from regipy.registry import RegistryHive

GUID_EXE = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"

hive = RegistryHive(r"NTUSER.DAT")
key = hive.get_key(rf"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID_EXE}\Count")
for v in key.values:
    name = codecs.decode(v.name, "rot13")
    d = v.value
    if not isinstance(d, (bytes, bytearray)) or len(d) < 0x44:
        continue
    count = struct.unpack_from("<I", d, 0x04)[0]
    ft = struct.unpack_from("<Q", d, 0x3C)[0]
    when = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10) if ft else None
    print(f"{count:6d}  {when}  {name}")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 忘记 cell size 含自身 8 字节 | 签名全部错位 | 用 `abs(size)` 推进，且校验 8 字节对齐 |
| 把相对偏移当文件偏移 | 读到 base block 内部 | 统一加 0x1000（hive bins data 起点） |
| 忽略 resident 标志 | 把 4 字节数据当偏移解引用 | 先判 `size & 0x80000000` |
| 大小值直接线性读 | 数据是段表字节 | 见 `db` 签名即按段表拼接 |
| 只解析已分配 cell | 找不到删除项 | 线性扫时保留 `size > 0` 的 cell |
| 日志重放顺序错 | 结果半新半旧 | 按序列号升序，且只应用大于主 hive 的条目 |
| 只读一个 `.LOG` | 漏掉最新事务 | 比较两份序列号取大者 |
| 校验和算法用累加 | 误判文件被改 | 是 32 位异或，不是求和 |
| 键名 ASCII 位判错 | 名字乱码 | `nk.flags & 0x20` 决定编码 |
| 把 `CurrentControlSet` 当实体键 | 遍历为空 | 先读 `Select\Current` 得 ControlSet 号 |

## 进阶方向

- 写一个「cell 级 diff」：把主 hive 与重放日志后的副本逐 cell 比对，直接定位被改的键，比人工翻树快一个量级。
- 研究 minor version 5/6 在 cell 对齐与大值阈值上的差异，构造跨版本都能解析的实现。
- 把 `$MFT` runlist 解析与 hive carve 串起来，做成「删除后恢复」的一键管线。
- 对 `sk` cell 解析安全描述符，回答「谁改了这个键」——CTF 里少见但取证题会问。
- 关注 `nk` 的符号链接（0x10 标志）在跨 hive 挂载中的解析，`HKLM\SAM` 与 `SECURITY` 的联动是常见盲点。

## 参考来源

1. [Microsoft — Registry (Win32 System Information)](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry) — 访问于 2026-12-08
2. [regipy](https://github.com/mkorman90/regipy) — 访问于 2026-12-08
3. [python-registry](https://github.com/williballenthin/python-registry) — 访问于 2026-12-08
4. [hivex](https://github.com/libguestfs/hivex) — 访问于 2026-12-08
5. [Windows Registry file format (Joachim Metz)](https://github.com/libyal/libregf/blob/main/documentation/Windows%20NT%20Registry%20File%20(REGF)%20format.asciidoc) — 访问于 2026-12-08
6. [Registry Explorer / RECmd (Eric Zimmerman)](https://ericzimmerman.github.io/) — 访问于 2026-12-08
7. [yarp](https://github.com/msuhanov/yarp) — 访问于 2026-12-08
8. [MITRE ATT&CK — Registry Run Keys](https://attack.mitre.org/techniques/T1547/001/) — 访问于 2026-12-08
