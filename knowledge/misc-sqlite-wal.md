---
title: "CTF Misc - SQLite 数据库与 WAL 恢复"
categories: ["misc"]
topics:
  - "SQLite 文件头与页/b-tree 布局"
  - "WAL 与 rollback journal 的恢复语义"
  - "freelist 与 freeblock 中的删除残留"
  - "溢出页、变长整数与记录编码"
  - "SQLCipher 加密库与损坏库处理"
signals:
  - "文件前 16 字节为 `SQLite format 3\\x00`"
  - "偏移 16 的 page size 是 512–65536 之间的 2 的幂"
  - "同目录存在 `<db>-wal` 与 `<db>-shm` 两个伴生文件"
  - "存在 `<db>-journal` 且前 8 字节为 `d9 d5 05 f9 20 a1 63 d7`"
  - "偏移 56 的 text encoding 为 2 或 3（UTF-16）导致 `strings` 搜不到中文"
  - "文件头偏移 32/36 的 freelist 页数非零，说明有整页被删除"
  - "页首字节为 `0d`/`05`/`0a`/`02`（b-tree 页类型）"
  - "文件无 SQLite 头、熵接近随机但查询报 `file is not a database`"
load_when: "拿到 .db/.sqlite/.sqlite3 文件、被删记录的库，或题目提到「数据库被删了/开了 WAL」时加载，用于直接解析页与恢复数据"
---

# CTF Misc - SQLite 数据库与 WAL 恢复

> **适用版本**：SQLite 3.35–3.50 文件格式（格式版本 1–4，`schema format` 偏移 44）；WAL 版本 3007000；SQLCipher 4.x（PBKDF2-HMAC-SHA512，256000 迭代）；rollback journal 格式自 3.7 起稳定
> **最后更新**：2026-12-13
> **覆盖**：100 字节文件头逐字段、b-tree 页与 varint/serial type、freelist 与 freeblock 残留、WAL 32+24 字节结构、rollback journal、SQLCipher 识别与 `sqlite3 .recover`
> **参考**：SQLite 官方 Database File Format、WAL 格式文档、PRAGMA 文档、sqlite3 CLI 文档、SQLCipher 仓库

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

### 头与文件组合

- **magic**：`xxd -l 16 a.db` 为 `53 51 4c 69 74 65 20 66 6f 72 6d 61 74 20 33 00`（`SQLite format 3\0`，16 字节整）→ 未加密的标准库。
- **page size**：偏移 16 的两个字节大端表示页大小，取值必须是 512–32768 的 2 的幂，或值 1 表示 65536；不在这个集合里说明文件损坏或加密。
- **写/读版本**：偏移 18/19 为 1（legacy/rollback）或 2（WAL）；两个都是 2 说明库曾以 WAL 模式打开，即便当前没有 `-wal` 文件。
- **文件大小对齐**：`stat -c %s a.db` 应是 page size 的整数倍；余数非零说明尾部有残页或文件被截断（拷到一半）。
- **伴生文件**：同目录的 `a.db-wal`、`a.db-shm`、`a.db-journal` 是关键；只有 `-wal` 没有 `-shm` 说明是冷拷贝，WAL 里的帧仍可读。
- **UTF-16 库**：偏移 56 为 2（UTF-16LE）或 3（UTF-16BE），此时 `strings a.db` 找不到中文，要用 `strings -el` 或按编码解。
- **freelist**：偏移 32（第一个 trunk 页号）与 36（freelist 页总数）；36 非零说明有整页被释放，删除前的行很可能还在里面。
- **自动清理**：偏移 64 为 `incremental_vacuum` 标志；`auto_vacuum` 打开（偏移 52 非零）时页会搬移，删除残留可能已被覆盖。

### 内容层线索

- `sqlite3 a.db ".tables"` 报 `no such table` 但文件几 MB → 表被 DROP，数据在 freelist 页里，别急着放弃。
- `sqlite3 a.db "select count(*) from sqlite_master"` 正常但目标表不存在 → 查 `sqlite_master` 的 `sql` 字段，可能有被改名的表（`name` 被 UPDATE 过）。
- 查询报 `database disk image is malformed` → 先 `PRAGMA integrity_check`，再 `sqlite3 a.db ".recover"`。
- 查询报 `file is not a database` 但 magic 正确 → 可能是 SQLCipher（头被加密后 magic 也不对）或页大小字段被改。
- 有 `-wal` 且 `-wal` 体积大于主库 → 说明 checkpoint 没做过，最新数据几乎全在 WAL 里，直接读主库会看到旧数据。
- 有 `-journal` → 说明上次事务未提交完成，日志里是页的「前像」，恢复方向是回滚而非前进。

### 按信号选路线

- 标准库 + 表在 → 直接 SQL 查，`ORDER BY rowid` 看有没有异常行。
- 标准库 + 表被删 → 解析 freelist 页与 freeblock，或 `sqlite3 .recover` 出 `.dump`。
- 有 `-wal` → 先 `cp` 一份全套文件，再 `PRAGMA wal_checkpoint(TRUNCATE)`，对比 checkpoint 前后数据。
- 有 `-journal` → 用 `sqlite3` 打开让 SQLite 自己回滚，或手工读 journal 里的前像页。
- 无头高熵 → 先试空密钥 SQLCipher（`PRAGMA key=''`），再试题目给的密钥/常见弱口令。
- 页大小字段异常 → 手工按 4096/1024 各试一遍解析，看哪种能解出合理的 b-tree。

### 补测清单（按序执行，命中即止）

1. `xxd -l 100 a.db`：把 100 字节头打出来，对照偏移表逐字段读。
2. `sqlite3 a.db ".dbinfo"`：一次性输出页大小、页数、freelist、编码、schema 版本。
3. `sqlite3 a.db ".tables"` 与 `"select * from sqlite_master"`：确认表结构与是否被改名。
4. `ls -la`：看 `-wal`/`-shm`/`-journal` 是否存在及其大小。
5. `grep -abo 'flag{' a.db`：直接在原始字节里搜明文，最快的一步。
6. `strings -el a.db | grep -i flag`：UTF-16 库的补充搜索。

## 核心知识点

### 100 字节文件头逐字段

- 偏移 0–15：`SQLite format 3\0`，共 16 字节，缺一不可。
- 偏移 16–17：page size（大端 2 字节）；值 1 表示 65536，其余必须是 512–32768 的 2 的幂。
- 偏移 18：文件格式写版本（1=legacy，2=WAL）；19：读版本；20：每页保留字节数（通常 0）。
- 偏移 21/22/23：最大/最小内嵌 payload 比例与叶子 payload 比例，正常值 64/32/32，被改过会导致 payload 解析错位。
- 偏移 24–27：文件变更计数器，每次写事务 +1；与偏移 92 的 version-valid-for 不一致说明头字段可能过期。
- 偏移 28–31：数据库页数（大端）；与实际文件大小 / page size 不一致说明被截断或有 WAL 未 checkpoint。
- 偏移 32–35：第一个 freelist trunk 页号（0 表示无）；36–39：freelist 总页数。
- 偏移 40–43：schema cookie，schema 变化时 +1；44–47：schema format（1–4），4 表示支持降序索引与布尔表达式。
- 偏移 48–51：默认页缓存大小；52–55：最大根 b-tree 页号（auto_vacuum 开启时非零）。
- 偏移 56–59：文本编码，1=UTF-8、2=UTF-16le、3=UTF-16be；这是「strings 搜不到」的根因。
- 偏移 60–63：user_version（应用自定义）；64–67：incremental vacuum 模式；68–71：application id。
- 偏移 72–91：保留（24 字节 0）；92–95：version-valid-for；96–99：写此文件的 SQLite 版本号（如 3045000 表示 3.45.0）。

| 偏移 | 长度 | 字段 | 判读 |
| --- | --- | --- | --- |
| 0 | 16 | magic | 必须是 `SQLite format 3\0` |
| 16 | 2 | page size | 512–32768 的 2 的幂，或 1=65536 |
| 18 | 1 | write version | 1=rollback，2=WAL |
| 24 | 4 | change counter | 每次事务 +1 |
| 28 | 4 | db size (pages) | 与文件大小一致性校验 |
| 32 | 4 | freelist trunk | 非 0 表示有释放页 |
| 36 | 4 | freelist count | 删除残留的页数 |
| 44 | 4 | schema format | 1–4，4 最常见 |
| 56 | 4 | text encoding | 1=UTF-8，2=UTF-16le，3=UTF-16be |
| 96 | 4 | sqlite version | 如 3045000 |

```python
# 读 100 字节头，打印关键字段
import struct, sys
b = open(sys.argv[1], 'rb').read(100)
assert b[:16] == b'SQLite format 3\x00', '不是标准 SQLite 库'
ps = struct.unpack('>H', b[16:18])[0]
ps = 65536 if ps == 1 else ps
print('page_size   ', ps)
print('write/read  ', b[18], b[19])
print('change_cnt  ', struct.unpack('>I', b[24:28])[0])
print('db_pages    ', struct.unpack('>I', b[28:32])[0])
print('freelist    ', struct.unpack('>I', b[32:36])[0], struct.unpack('>I', b[36:40])[0])
print('encoding    ', struct.unpack('>I', b[56:60])[0])
print('sqlite_ver  ', struct.unpack('>I', b[96:100])[0])
```

### b-tree 页与记录格式

- 页类型（页首第 1 字节）：`0x0d` 表叶子、`0x05` 表内部、`0x0a` 索引叶子、`0x02` 索引内部；页 1 的 b-tree 头从偏移 100 开始（前 100 字节是文件头）。
- 页头字段：1–2 首空闲块偏移、3–4 单元数、5–6 单元内容起始偏移、7 碎片字节数、8–11 最右子页号（仅内部页）。
- 单元指针数组：紧接页头，每项 2 字节偏移，指向该页内的单元；数组按下标升序，但单元内容在页内是倒着放的。
- 表叶子单元：`varint 载荷长度 + varint rowid + 载荷`；载荷超过「本地容量」时，末尾 4 字节是溢出页号，溢出页前 4 字节又指向下一页。
- 表内部单元：`4 字节左子页号 + varint key`，用于二分查找 rowid。
- varint：最多 9 字节，前 8 字节各取低 7 位，第 9 字节取满 8 位，大端拼接；`0x81 0x00` 表示 128。
- 记录头：`varint 头长度 + 一串 serial type`，随后是各列数据；serial type 决定列宽与类型。
- serial type 速查：0=NULL、1=int8、2=int16、3=int24、4=int32、5=int48、6=int64、7=float64、8=整数 0、9=整数 1、10/11=保留、N≥12 且偶=BLOB 长 `(N-12)/2`、N≥13 且奇=TEXT 长 `(N-13)/2`。
- rowid 别名：`INTEGER PRIMARY KEY` 列不占记录里的存储（类型为 NULL），实际值就是 rowid；`WITHOUT ROWID` 表则把主键放回记录里。
- 索引页记录的 key 是索引列编码后的值；唯一索引在比较时忽略末尾 rowid。
- 页内 freeblock：删除记录后留下的空洞，链式串起来（每块前 4 字节是下一块偏移、2 字节大小），这些空洞里仍是旧数据。

```python
# 遍历所有页，按页类型抽取「疑似被删除」的可打印串
import sys, struct, re
data = open(sys.argv[1], 'rb').read()
ps = struct.unpack('>H', data[16:18])[0]; ps = 65536 if ps == 1 else ps
pat = re.compile(rb'[ -~]{6,}')
for pno in range(len(data) // ps):
    page = data[pno*ps:(pno+1)*ps]
    hdr = 100 if pno == 0 else 0
    ptype = page[hdr]
    if ptype not in (0x0d, 0x05, 0x0a, 0x02):
        continue
    ncell = struct.unpack('>H', page[hdr+3:hdr+5])[0]
    content_start = struct.unpack('>H', page[hdr+5:hdr+7])[0]
    hits = pat.findall(page[content_start:])
    if hits:
        print(pno, hex(ptype), 'cells=', ncell, [h[:40] for h in hits[:4]])
```

### freelist、freeblock 与删除残留

- freelist 是「整页被释放」的页链：trunk 页的前 4 字节是下一个 trunk 页号，接着 4 字节是本 trunk 上的叶子页数，之后每 4 字节一个叶子页号。
- 被释放的页内容不会清零（除非 `secure_delete=ON`），所以 `DELETE` 掉的行在 freelist 页里仍是完整 b-tree 页，可以直接按页解析。
- 页内 freeblock 是「行被删但页未空」的碎片；`PRAGMA secure_delete` 默认 OFF，删掉的字节仍在。
- `VACUUM` 会重建整个库并清零 freelist，是恢复的最大敌人；看到文件里有 `VACUUM` 后的特征（页数骤减、freelist=0）就要转去找备份或 `-wal`。
- `auto_vacuum=FULL` 会在提交时搬页，被搬走的页会被零填充；`INCREMENTAL` 只在你手动 `PRAGMA incremental_vacuum` 时才清。
- `DROP TABLE` 只把根页与 schema 行标记为可复用，页内容保留；`sqlite_master` 里那行被删，但 b-tree 页还在，按页类型扫就能捞出表名与行。
- 恢复顺序：先读 `-wal`（最新）→ 再读主库已分配页 → 再读 freelist 页 → 最后扫 freeblock 与未分配区。
- `PRAGMA page_count` 与 `PRAGMA freelist_count` 能快速估计「有多少页可捞」，比值越大越值得做页级恢复。

### WAL 文件格式与恢复

- WAL 头 32 字节：magic `0x377f0682`（校验按小端算）或 `0x377f0683`（大端）、format version `3007000`、page size、checkpoint sequence、salt-1、salt-2、checksum-1、checksum-2。
- 帧结构：24 字节帧头 + 一个完整页。帧头含页号、提交后数据库页数（0 表示该帧不提交）、salt-1、salt-2、两个校验和。
- 事务边界：一个事务的最后一帧的「db size after commit」字段非零，表示到此为止是一个完整提交；之前所有帧属于同一事务，必须整体生效。
- 校验和是累积的：从 WAL 头开始，按 32 位字两两累加，`s0 += x0 + s1; s1 += x1 + s0`（细节见官方文档），字节序由 magic 决定。
- salt 用于判断帧是否属于当前 WAL 代次；WAL 被 reset/checkpoint 后 salt 变化，旧帧自动失效。
- `-shm` 是 WAL 索引（wal-index），存每页在 WAL 中的最新帧号；冷拷贝时通常没用，可忽略，但删除后 SQLite 会重建。
- 恢复顺序：按帧号从小到大重放，只采纳「校验通过且属于已提交事务」的帧；遇到校验失败即停止后续帧（因为累积校验会全挂）。
- 若主库被删只剩 `-wal`，可以用 `sqlite3` 新建空库再把 WAL 头部的 page size 对齐后拼回去；更稳的是手工按帧提取页内容再扫描。
- checkpoint 模式：`PASSIVE` 尽量写但不阻塞，`FULL` 等读者结束，`RESTART` 等所有读者，`TRUNCATE` 写完后把 WAL 截为 0。

```bash
# WAL 头部与帧数速查
xxd -l 32 a.db-wal
python3 -c "
import struct
h=open('a.db-wal','rb').read(32)
magic,ver,ps,ckpt,s1,s2,c1,c2=struct.unpack('>8I',h)
print(hex(magic),ver,ps,'ckpt=',ckpt)
import os;print('frames=',(os.path.getsize('a.db-wal')-32)//(ps+24))"
```

### rollback journal 与崩溃恢复

- journal 头：8 字节 magic `d9 d5 05 f9 20 a1 63 d7`，随后是页数、随机 nonce、初始数据库大小、扇区大小、页大小。
- 之后是「页记录」：4 字节页号 + 一页原始内容（前像）+ 4 字节校验和；回滚就是把前像写回主库。
- `-journal` 存在且有内容 → 上次事务未 commit 完成，SQLite 下次打开会自动回滚；如果你先手工改了主库，回滚会把你的修改覆盖掉。
- 事务已 commit 但 journal 未删（崩溃在删文件前）→ 打开时会检测到「已提交」标记，直接删 journal，数据以主库为准。
- 取证价值：journal 里是「事务前的旧值」，如果题目是「找回被改之前的值」，journal 比主库更有用。
- 手工恢复：只取 header 声明的页数范围内的记录，校验和通过的页写回；页号超出初始 db size 的记录要丢弃。
- `PRAGMA journal_mode=DELETE|TRUNCATE|PERSIST|MEMORY|WAL|OFF` 决定日志形态；`PERSIST` 保留文件但头部清零，`OFF` 完全没有日志（也最危险）。

### SQLCipher 与损坏库处理

- SQLCipher 加密后没有 `SQLite format 3` 头，前 16 字节是随机 salt；页大小信息也被加密，无法从头部读出。
- SQLCipher 4 默认：PBKDF2-HMAC-SHA512、256000 次迭代、页大小 4096、HMAC-SHA512；SQLCipher 3 默认：PBKDF2-HMAC-SHA1、64000 次、HMAC-SHA1。
- 打开方式：`sqlcipher a.db`，然后 `PRAGMA key='口令';`，`PRAGMA cipher_migrate;`（3→4 兼容），成功后 `.tables` 才有输出。
- 判据：文件熵接近 8 bit/byte、无 magic、`file` 报 `data`；`binwalk` 扫不到任何已知结构。
- 弱口令可试：题目名、`password`、`123456`、flag 前缀；`sqlcipher` 没有离线爆破工具，得自己写循环调库或用 hashcat 的自定义模式（不常见）。
- 损坏库三板斧：`.recover`（导出可读行）、`.dump`（结构 + 数据）、`PRAGMA integrity_check`（定位坏页）。
- `.recover` 输出的是 SQL 文本，坏页会被跳过并在注释里标注；对 CTF 来说通常足够。
- 页大小被改（比如把 4096 改成 1024）：所有页偏移全错，表现为「magic 对但读不出表」；按 512/1024/2048/4096/8192 逐个试即可。
- 双库拼接：把两个不同库的页拼在一起会造成 `sqlite_master` 与数据页不匹配，`PRAGMA integrity_check` 会报 `Page N is never used` 或 `fails to match`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/格式层（SQLite 文件格式、WAL、rollback journal 的字节布局是否仍成立）｜L2 实现/库层（sqlite3 CLI 版本、Python `sqlite3` 模块、SQLCipher 4.x 的 KDF 参数与默认值）｜L3 工具/环境层（只读挂载、缺失的 `-shm`、发行版编译开关、Python 版本）｜L4 题型/出题层（真实业务库 vs 手工拼接的合成库）；层越靠 L1 越十年不动，越靠 L3 越容易被一次镜像升级整体带走。
- **L1｜100 字节头与 b-tree 页格式**：仍然成立。SQLite 官方自 3.0 起承诺文件格式冻结，格式版本仍是 1–4，偏移 16 的 page size（值 1 表示 65536）、偏移 56 的 text encoding、偏移 96 的写库版本号语义在 3.45（2024-01）到 3.50（2025）之间没有任何变化，本文「100 字节文件头逐字段」整节可以照抄；唯一的新情况是新库把该字段写成 3045000 这类七位数版本号，别误判为损坏。
- **L1｜WAL 32 字节头与 24 字节帧**：仍然成立。magic `0x377f0682`/`0x377f0683`、format version `3007000`、帧头的「db size after commit」非零即事务结束、累计校验算法自 3.7 定稿后未变，SQLite 3.45（2024-01）的 `PRAGMA wal_checkpoint(TRUNCATE)` 行为与本文 Step 3 描述一致；WAL2 至今仍在实验分支，magic 不是这两个值的文件一律按「非标准日志」走字节扫描，不要硬套帧解析。
- **L2｜`sqlite3` CLI 的 `.recover` 与 `.dbinfo`**：仍然成立。`.recover` 自 3.29（2019-07）加入，3.45（2024-01）之后输出格式没变，仍是删表/坏页场景的第一选择；它只导出能解析的行、把坏页写进注释，所以「`.recover` 出来是空」不等于数据没了，必须回退到本文 Step 4 第二条的 freelist 页扫描与 `grep -abo`。
- **L2｜`secure_delete` 与 `VACUUM` 的默认值**：条件可用。SQLite 3.45（2024-01）仍默认 `secure_delete=OFF`，被删的字节留在 freeblock 里，本文「freelist、freeblock 与删除残留」的判断继续有效；但发行版可在编译期打开 `SQLITE_SECURE_DELETE`，镜像里的行为可能与本机不同，先跑 `PRAGMA secure_delete` 读实际值，再决定值不值得做页级恢复。
- **L2｜SQLCipher 4.x 的 KDF 参数**：窗口收窄。SQLCipher 4 默认 PBKDF2-HMAC-SHA512、256000 次迭代、页大小 4096，4.6 系列（2023 后）未改默认值，所以「无 magic + 高熵就先试 `PRAGMA key`」的判据成立；但单次派生成本比 SQLCipher 3（64000 次 SHA1）高一个量级，离线爆破要把字典收到题目名/flag 前缀这个量级，别指望全量跑 rockyou。
- **L3｜Python `sqlite3` 的默认时间适配器**：窗口收窄。Python 3.12（2023-10）起默认的 `datetime` adapter/converter 被标记弃用，恢复脚本用 `detect_types=PARSE_DECLTYPES` 读时间列会开始抛 `DeprecationWarning`，3.13（2024-10）继续保留但不保证长期存在；脚本里显式注册 adapter，或干脆按整数读。本文的纯 struct 页解析不受影响。
- **L3｜只读目录与缺失的 `-shm`**：条件可用。SQLite 3.45 打开 WAL 库时仍要求同目录可写以重建 wal-index，取证机上把证据挂成只读会直接打开失败；解法是 `cp` 到可写目录再 checkpoint，或用 `file:...?immutable=1` 只读 URI 跳过 WAL，后者看不到 WAL 里的最新帧，报告里要写明「读的是 checkpoint 后的快照」而不是「最新数据」。
- **L4｜题型从「手写页解析」转向「工具链组合」**：仍然成立但重心变化。2023 年后的题更多直接给 `-wal`/`-journal` 伴生文件让你先判恢复方向，而不是让你逐字节解 b-tree；判据仍是偏移 18/19 的写读版本、`-wal` 与主库的体积比、`PRAGMA freelist_count`，先定量再决定是否值得手写扫描器，这比背结构体偏移更快出结论。
- **验证**：`sqlite3 --version` 与 `python3 -c "import sqlite3;print(sqlite3.sqlite_version)"` 各读一次确认 ≥3.29（`.recover` 可用）；再对样本 `cp` 一份，`PRAGMA journal_mode;` 与 `PRAGMA wal_checkpoint(TRUNCATE)` 前后比对 `select count(*)` 和 `md5sum`，差值应等于 `-wal` 中已提交事务数，对不上说明帧被校验丢弃、本文 Step 3 的主路径在该版本上不成立。

## 攻击链与解题流程

### Step 1 判型与备份

**目的**：确认是否标准库、是否加密、有哪些伴生文件，并在任何操作前保留原始证据。
**命令**：

```bash
file a.db; xxd -l 100 a.db
ls -la a.db* ; cp a.db a.db.bak; cp a.db-wal a.db-wal.bak 2>/dev/null
sqlite3 a.db ".dbinfo" 2>&1 | head -20
```

**失败分支**：`file` 报 `data` 且无 magic → 按 SQLCipher 处理，先试 `PRAGMA key=''` 与常见口令；若 `-wal` 存在但 `-shm` 缺失导致打开报错 → 删掉 `-shm`（SQLite 会重建），或用 `cp` 到临时目录操作；若 `.dbinfo` 报 `malformed` → 直接跳到 Step 4 的 `.recover`。

### Step 2 先读「活数据」

**目的**：用最低成本拿到当前可见的表与行，确认目标表是否存在、是否被改名。
**命令**：

```bash
sqlite3 a.db ".tables"
sqlite3 a.db "select type,name,tbl_name,rootpage,sql from sqlite_master;"
sqlite3 a.db "select * from <table> order by rowid limit 20;"
```

**失败分支**：表存在但行数为 0 → 数据在 `-wal` 或 freelist，转 Step 3；`sqlite_master` 里表名奇怪（`t1`、`x`）→ 全表 `select` 一遍，或 `select * from pragma_table_info('t1')` 看列名提示；报 `no such column` → 用 `PRAGMA table_info` 拿真实列名再查。

### Step 3 合并 WAL 与检查点

**目的**：把未 checkpoint 的最新事务合并进主库，避免读到旧快照。
**命令**：

```bash
cp a.db t.db; cp a.db-wal t.db-wal 2>/dev/null; cp a.db-shm t.db-shm 2>/dev/null
sqlite3 t.db "PRAGMA journal_mode; PRAGMA wal_checkpoint(TRUNCATE);"
sqlite3 t.db "select count(*) from <table>;"
xxd -l 64 t.db-wal
```

**失败分支**：`wal_checkpoint` 报 `database is locked` → 确认没有别的 sqlite3 进程占着，或用 `PRAGMA busy_timeout=5000` 重试；若 checkpoint 后数据反而变少 → WAL 里的帧校验失败被丢弃，转手工按帧解析；若 `-wal` 文件头 magic 不是 `0x377f0682/83` → 该文件不是标准 WAL，可能是 WAL2 或已损坏，改走字节扫描。

### Step 4 恢复被删内容

**目的**：从 freelist 页、freeblock 与残余字节中把 `DELETE`/`DROP` 掉的行捞出来。
**命令**：

```bash
sqlite3 a.db ".recover" > recover.sql 2> recover.err
grep -aE 'INSERT|CREATE' recover.sql | head -20
# 页级兜底：直接扫所有可打印串
grep -aboE '[ -~]{8,}' a.db | grep -iE 'flag|ctf|\{'
```

**失败分支**：`.recover` 输出为空 → 库可能被 `VACUUM` 过，转去 `-wal` 或文件系统级 carving（`photorec`/`scalpel` 按 `SQLite format 3` 找页）；若恢复出的行缺列 → 记录头损坏，按 serial type 手工重算列宽；若中文乱码 → 偏移 56 是 2/3，按 UTF-16 解码而不是 UTF-8。

### Step 5 验证与重建

**目的**：确认恢复结果完整、可查询，并把结论固定成可复现的产物。
**命令**：

```bash
sqlite3 recover.db < recover.sql
sqlite3 recover.db "PRAGMA integrity_check; select count(*) from <table>;"
md5sum a.db recover.db; sqlite3 recover.db ".dump" | head -40
```

**失败分支**：`integrity_check` 报 `Page N: never used` → 正常，`-wal` 或 freelist 的残留页未被引用；若建库失败（`no such table`）→ `.recover` 的 SQL 里 CREATE 与 INSERT 顺序被打乱，先只跑 CREATE 再跑 INSERT；若两次恢复结果不同 → 说明有随机 nonce 参与，比较 `-journal` 与主库的 change counter 决定以谁为准。

## 常见变体与绕过

- **整表 DROP**：`sqlite_master` 无记录但 freelist 页仍在；判据是偏移 36 的 freelist 页数 > 0 且页里能扫出旧表名。
- **行 DELETE 未 VACUUM**：页内 freeblock 保留整行；判据是 `PRAGMA freelist_count` 为 0 但页内仍有旧字符串。
- **WAL 未合并**：主库是旧快照，新数据在 `-wal`；判据是 `-wal` 体积 > 0 且 `journal_mode` 为 `wal`。
- **journal 前像**：被改之前的值在 `-journal` 里；判据是文件头 magic `d9 d5 05 f9 20 a1 63 d7` 且事务未提交。
- **表名被改**：`UPDATE sqlite_master SET name=...`；判据是 `sql` 字段里的表名与 `name` 不一致。
- **UTF-16 库**：偏移 56 为 2/3；判据是 `strings` 搜不到但 `strings -el` 能搜到。
- **页大小非默认**：512/1024/8192/65536；判据是 4096 解析出的页类型全是乱值，换值后正常。
- **SQLCipher 加密**：无 magic、高熵；判据是 `PRAGMA key` 后 `.tables` 才有输出。
- **溢出页截断**：大字段（图片、长文本）被截；判据是记录载荷长度 > 本地容量但溢出页号指向 0 或越界。
- **auto_vacuum 搬页**：删除后页被搬走并清零；判据是偏移 52 非零且 freelist=0。
- **WAL2 或自定义日志**：magic 不是 `0x377f0682/83`；判据是 WAL 头前 4 字节异常。
- **内存/临时库残留**：`-shm` 里有页映射信息；判据是只有 `-shm` 没有 `-wal`，可从中读出页号范围。

## 工具与脚本模板

- `sqlite3 a.db ".dbinfo"`：一次打印页大小、页数、freelist、编码、schema 版本。
- `sqlite3 a.db ".recover"`：SQLite 3.29+ 自带，绕过损坏页导出可读行，CTF 首选。
- `sqlite3 a.db ".dump"`：结构 + 数据全量导出，配合 `grep` 找 flag。
- `sqlite3 a.db "PRAGMA integrity_check"`：定位坏页，决定是 `.recover` 还是手写解析。
- `sqlite3 a.db "PRAGMA wal_checkpoint(TRUNCATE)"`：把 WAL 合并进主库并清空 WAL。
- `sqlcipher a.db` + `PRAGMA key=`：打开加密库，`cipher_migrate` 兼容 v3/v4。
- `undark -i a.db -o out`：从 freelist 与未分配区恢复删除行（第三方工具，需另装）。
- `strings -a -n 6` / `strings -el`：UTF-8 与 UTF-16 两路扫描。
- `binwalk` / `foremost` / `scalpel`：文件级 carving，从磁盘镜像里找被删的 `.db`。
- `python3 -c "import sqlite3;..."`：脚本化查询与恢复，`sqlite3.connect` 可直接执行 `.recover` 之外的 SQL。
- `sqlite3_analyzer`：输出页利用率与 freelist 统计，判断恢复价值。
- `DB Browser for SQLite`：图形化浏览，适合快速确认表结构与 BLOB 内容。

```python
#!/usr/bin/env python3
# sqlite_carve.py —— 不依赖 sqlite3 CLI 的页级扫描：按 b-tree 页切分并抽可打印串
# 依赖：仅标准库；用法：python3 sqlite_carve.py a.db
import sys, struct, re

data = open(sys.argv[1], 'rb').read()
if data[:16] != b'SQLite format 3\x00':
    sys.exit('not a plain sqlite db (maybe SQLCipher)')

ps = struct.unpack('>H', data[16:18])[0]
ps = 65536 if ps == 1 else ps
pages = len(data) // ps
print(f'page_size={ps} pages={pages} encoding={struct.unpack(">I", data[56:60])[0]}')

pat = re.compile(rb'[ -~]{6,}')
found = 0
for pno in range(pages):
    page = data[pno * ps:(pno + 1) * ps]
    base = 100 if pno == 0 else 0
    if page[base] not in (0x0d, 0x05, 0x0a, 0x02):
        continue
    ncell = struct.unpack('>H', page[base + 3:base + 5])[0]
    start = struct.unpack('>H', page[base + 5:base + 7])[0]
    if start < base or start >= ps:
        start = base + 8
    for m in pat.finditer(page[start:]):
        s = m.group()
        print(f'page={pno} cell={ncell} off={start + m.start()} {s[:60]!r}')
        found += 1
        if found > 200:
            sys.exit('...truncated')

# 额外：freelist 链
trunk = struct.unpack('>I', data[32:36])[0]
cnt = struct.unpack('>I', data[36:40])[0]
print('freelist trunk=', trunk, 'pages=', cnt)
while trunk and trunk <= pages:
    off = (trunk - 1) * ps
    nxt, nleaf = struct.unpack('>II', data[off:off + 8])
    leaves = struct.unpack(f'>{nleaf}I', data[off + 8:off + 8 + 4 * nleaf]) if nleaf else ()
    print(f'trunk_page={trunk} next={nxt} leaves={leaves[:10]}')
    trunk = nxt
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 直接 `cp a.db` 后数据少了很多 | 最新事务还在 `-wal` 里 | 整套 `db`+`-wal`+`-shm` 一起拷，或先 `wal_checkpoint(TRUNCATE)` |
| `.recover` 输出 SQL 但导入失败 | CREATE 与 INSERT 顺序错乱、表名带引号 | 先只执行 CREATE，再按表分批 INSERT |
| 打开报 `file is not a database` | 是 SQLCipher 或页大小被改 | 先试 `PRAGMA key`，再按 512–8192 逐个试页大小 |
| `strings` 搜不到 flag 但题目说在库里 | UTF-16 编码（偏移 56 为 2/3） | 用 `strings -el` 或按 UTF-16 解码 |
| 页类型全是乱值 | 页大小猜错，页边界全错位 | 从偏移 16 读出真实值；值 1 要当 65536 |
| 恢复出的行少列或多列 | serial type 解析错（varint 或 9 字节边界） | 先打印记录头长度与各 serial type，核对总长 |
| 修改主库后 journal 回滚覆盖了修改 | 有未提交的 `-journal`，打开即自动回滚 | 先备份并删除 `-journal`（确认不需要回滚）再操作 |
| `VACUUM` 后什么都恢复不出 | VACUUM 重建并清零 freelist | 转去找 `-wal`、备份文件或磁盘级 carving |
| WAL 帧校验失败导致 checkpoint 后数据变少 | 帧被截断或 salt 不匹配 | 手工按帧解析，只采纳校验通过的完整事务 |

- 验证：`xxd -l 16` 恰好是 16 字节 magic 且偏移 16 的页大小在合法集合内，才可按标准库解析。
- 验证：`sqlite3 a.db "PRAGMA integrity_check"` 返回 `ok`，或报错页号能被 `page_count` 解释，才算结构判断正确。
- 验证：checkpoint 前后 `select count(*)` 的差值能对应 `-wal` 里的事务数，才算 WAL 合并成功而非丢帧。
- 验证：恢复出的行数与 freelist 页数 × 每页行数的量级一致，才算没有漏页。
- 验证：同一份数据用 `.recover` 与自写脚本两种方式得到的行数一致，才算结果可信。
- 验证：恢复后的库能被 `sqlite3` 正常打开且 `PRAGMA integrity_check` 不再报 `malformed`，才算交付可用。

## 进阶方向

- 写一个 WAL 帧级解析器，按官方校验算法逐帧验证并输出「每个页号的最新有效帧」，与 `wal_checkpoint` 的结果对比，量化两者差异。
- 研究 `secure_delete=ON` 与 `PRAGMA secure_delete` 对 freeblock 的清除粒度：构造实验测「删一行后多少字节被清零」，给出可复现的字节图。
- 量化 `auto_vacuum=FULL/INCREMENTAL/OFF` 三种模式下删除数据的可恢复率，在 100 条样本上统计，形成选择建议。
- 分析 SQLCipher 4 的 KDF 参数对离线爆破成本的影响：固定口令集，测 256000 次迭代下的尝试速率，给出可行性结论。
- 研究 SQLite 的「页搬移」与 `rootpage` 变化：构造 `DROP TABLE` + `CREATE TABLE` 序列，验证旧页是否被复用、复用后残留能存活几次事务。
- 把 `-shm` 的 wal-index 结构解出来，验证能否不依赖 `-wal` 就恢复出「哪些页在 WAL 里有新版本」的映射。
- 对比 `.recover` 与 undark 在同一批损坏库上的恢复完整率与误报率，给出「先跑哪个」的决策表。

## 参考来源

- SQLite 官方 Database File Format（100 字节头、b-tree、记录格式、freelist）：https://www.sqlite.org/fileformat2.html （访问于 2026-12-13）
- SQLite 官方 WAL 格式文档（32 字节头、24 字节帧头、校验算法）：https://www.sqlite.org/walformat.html （访问于 2026-12-13）
- SQLite PRAGMA 文档（`journal_mode`、`wal_checkpoint`、`freelist_count`、`integrity_check`）：https://www.sqlite.org/pragma.html （访问于 2026-12-13）
- sqlite3 命令行文档（`.recover`、`.dump`、`.dbinfo`）：https://www.sqlite.org/cli.html （访问于 2026-12-13）
- SQLite VACUUM 文档（重建与 freelist 清零行为）：https://www.sqlite.org/lang_vacuum.html （访问于 2026-12-13）
- SQLCipher 官方仓库（KDF 参数与 `cipher_migrate`）：https://github.com/sqlcipher/sqlcipher （访问于 2026-12-13）
- DB Browser for SQLite 仓库（图形化查看 BLOB 与页信息）：https://github.com/sqlitebrowser/sqlitebrowser （访问于 2026-12-13）
- Python `sqlite3` 模块文档（脚本化查询与事务行为）：https://docs.python.org/3/library/sqlite3.html （访问于 2026-12-13）
