---
title: CTF Misc - 数据库文件取证与删除记录恢复
categories: ["misc"]
topics:
  - SQLite 页与 b-tree
  - freelist 与 WAL
  - InnoDB 页与 binlog
  - PostgreSQL 页与 WAL
  - LevelDB SST
  - Redis RDB
  - WiredTiger
  - 删除记录恢复
signals:
  - SQLite format 3
  - -wal
  - -shm
  - ibdata1
  - binlog.000001
  - CURRENT
  - dump.rdb
  - .wt
load_when: 附件是数据库文件、数据库目录或 WAL/binlog/journal 残留，需要恢复已删除的记录、还原 schema 或重建操作时间线。
---

# CTF Misc - 数据库文件取证与删除记录恢复

> **适用版本**: SQLite 3.45（`.recover`）、MySQL 8.x、PostgreSQL 16+（pageinspect）、Redis 7.x RDB、LevelDB 1.23、WiredTiger 11
> **最后更新**: 2026-11-29
> **覆盖**: SQLite 页/b-tree/freelist/WAL、InnoDB 页与 binlog、PG 页与 WAL、LevelDB SST、Redis RDB/AOF、WiredTiger、删除恢复与时间线
> **参考**: SQLite fileformat2、InnoDB 页格式、pageinspect、LevelDB table_format、RDB 格式

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [SQLite 文件头与页结构](#sqlite-文件头与页结构)
  - [b-tree 删除恢复与 WAL journal](#b-tree-删除恢复与-wal-journal)
  - [MySQL InnoDB 页与 binlog](#mysql-innodb-页与-binlog)
  - [PostgreSQL 页与 WAL](#postgresql-页与-wal)
  - [LevelDB SST 与 RocksDB](#leveldb-sst-与-rocksdb)
  - [Redis RDB AOF 与 WiredTiger](#redis-rdb-aof-与-wiredtiger)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

数据库题的胜负手是**先判引擎**：同一个"删了记录要恢复"的需求，SQLite 用 `.recover` 就完事，InnoDB 要 page 级 carving，判错则工具全白装。

第一信号：

- 首 16 字节是 `SQLite format 3\0`，或 `file` 报 "SQLite 3.x database"。
- 同名旁挂 `*.db-wal`、`*.db-shm`、`*.db-journal`——这三个才是"最近改了什么"的证据。
- 出现 `ibdata1`、`*.ibd`、`ib_logfile*`、`binlog.000001` / `/var/lib/mysql/` 目录结构。
- `CURRENT` + `MANIFEST-0000xx` + `*.ldb`/`*.sst` + `*.log` 同时存在（LevelDB/RocksDB）。
- 首 5 字节 `REDIS` 的 `dump.rdb`，或 `appendonly.aof`/`appendonly.manifest`。
- `WiredTiger`、`collection-*.wt`、`mongod.lock`（MongoDB）。

五分钟检查清单（可直接复制）：

```bash
file *; xxd -l 32 challenge.db 2>/dev/null; ls -la *.db* 2>/dev/null
sqlite3 db.sqlite '.tables' '.schema' 'select * from sqlite_master' 'pragma freelist_count'
strings -n 8 dump.rdb | head -20; head -c 16 dump.rdb | xxd
python3 -c "import sys;d=open(sys.argv[1],'rb').read(8);print(d)" appendonly.aof
```

| 现象 | 推断 | 首试动作 |
|---|---|---|
| `.db` 能打开但表为空 | 被 DELETE/VACUUM 过 | `.recover` + freelist carving |
| 只有 `-wal` 没有主库 | 主库被删/未拷 | 用 wal 页重建，或合并 |
| `ibdata1` 体积巨大 | 表空间未收缩 | `stream_parser` 抽 page |
| 有 binlog 无数据目录 | 只能从 SQL 回放 | `mysqlbinlog -v --base64-output=DECODE-ROWS` |
| `.ldb` 打不开 | 缺 MANIFEST/CURRENT | 直接按 SST 块解析或 `ldb dump` |
| `dump.rdb` 里 key 没了 | 快照晚于删除 | 查 AOF/`.aof` 历史与备份 |

## 核心知识点

### SQLite 文件头与页结构

文件是页的数组，第 1 页开头有 100 字节头（第 1 页的 b-tree 头从偏移 100 开始，其余页从 0 开始）。关键字段：

| 偏移 | 字段 | 说明 |
|---|---|---|
| 0 | magic | 16 字节 `SQLite format 3\0` |
| 16 | page size | 2B，值 1 表示 65536 |
| 18/19 | write/read version | 1=rollback journal，2=WAL |
| 24/28 | change counter / page count | 页数即库大小 |
| 32/36 | freelist 首 trunk 页 / 空闲页数 | 删除页的入口 |
| 40/44 | schema cookie / schema 格式 | 1–4 |
| 56 | 文本编码 | 1=UTF-8，2/3=UTF-16 |
| 96 | SQLite 版本号 | 生成文件的库版本 |

页类型（b-tree 页头第 0 字节）：`0x0D` 表叶子、`0x05` 表内部、`0x0A` 索引叶子、`0x02` 索引内部。表叶子每格 = 载荷长度 varint + rowid varint + 载荷；载荷超过 `maxLocal` 时溢出到 overflow 页链。

### b-tree 删除恢复与 WAL journal

`DELETE` 只把单元格从 cell pointer array 摘掉、把内容区并入 freeblock 链，**字节通常不擦**；`secure_delete=ON` 才会清零。所以恢复有两条路：解析 freeblock，或整页 carving。

- freelist：头偏移 32 指向首个 trunk 页；trunk 页结构 = 4B 下一 trunk + 4B 叶子数 L + L 个 4B 页号。被整页删除的数据仍在这些页里。
- WAL：文件头 32B（magic `0x377f0682`/`0x377f0683`、格式版本 3007000、页大小、salt）；每帧 24B 帧头（页号 4B + 提交后库大小 4B + salt 8B + 校验 8B）+ 页数据，末帧带提交标志；WAL 里的页比主库新，**恢复顺序是 WAL 覆盖主库**。
- journal：28B 头，magic `d9 d5 05 f9 20 a1 63 d7`，回滚日志里的旧页是"删除前"的内容。
- 现成工具：`sqlite3 db .recover`（3.29+，输出 SQL）、`undark`（页级扫描）、`sqlite3_analyzer`（空间分布）。

实操顺序：先 `cp` 三件套（db/-wal/-shm）再做任何操作——`-shm` 丢了 WAL 可能无法正确回放。

### MySQL InnoDB 页与 binlog

InnoDB 默认页 16KB。FIL 头 38B：space id、page no、prev/next、LSN、page type；常见 type：`2` UNDO、`3` INODE、`5` IBUF_BITMAP、`8` FSP_HDR、`9` XDES、`17855`(0x45BF) INDEX、`17854` RTREE。

INDEX 页在 38 字节后是 PAGE 头（slot 数、heap top、`PAGE_FREE` 空闲链首、记录数），再往后是记录与 free list。`DELETE` 后记录先进 `PAGE_FREE` 链，purge 前数据还在页内——这就是 undrop 的物理基础。

- 工具链：`stream_parser -f ibdata1` 切页 → `c_parser -f pages-xxx -t table.sql` 还原记录（需先有表结构 SQL）。
- 被 DROP 的表：`.ibd` 文件还在时按 space id 找；`ibd2sdi` 可导 8.0 的 SDI 元数据。
- redo log（`ib_logfile*` 或 8.0.30+ 的 `#innodb_redo/`）：`innodb_log_file_size` 决定窗口，可前滚未落盘的页。
- binlog：magic `fe 62 69 6e`，FormatDescription event 在偏移 4；ROW 格式含 before/after image 与列位图，能直接还原被删行。`mysqlbinlog --base64-output=DECODE-ROWS -v binlog.000001` 把 ROW event 解成可读 SQL。

### PostgreSQL 页与 WAL

PG 页 8KB，`PageHeaderData` 24B：`pd_lsn`、checksum、flags、`pd_lower`、`pd_upper`、`pd_special`、pagesize、version、`pd_prune_xid`。`pd_lower` 与 `pd_upper` 之间是空闲区，行指针（itemid，4B：off/flags/len）从 `pd_lower` 之后向上长，元组数据从 `pd_upper` 向下长。

删除行的物理特征：行指针仍在，元组头 `t_xmax` 被设成删除事务 id，**直到 VACUUM 回收**都能读到。用 `pageinspect` 直接看：

```sql
CREATE EXTENSION pageinspect;
SELECT lp, lp_off, t_xmin, t_xmax, t_ctid, t_data
FROM heap_page_items(get_raw_page('t', 0));
SELECT * FROM heap_tuple_infomask_flags(t_infomask, t_infomask2) FROM ...;
```

`heap_page_items` 会返回"对当前 MVCC 快照不可见"的元组，这正是取证要的；WAL 侧配 `pg_waldump`，大字段在 TOAST 表。

### LevelDB SST 与 RocksDB

目录结构：`CURRENT`（指向当前 MANIFEST）、`MANIFEST-00000x`（版本编辑日志）、`00000x.log`（WAL）、`00000x.ldb`/`.sst`（数据表）。

SST 结构：按块排列（data blocks → filter → meta index → index），块内是 key/value + restart point 数组，块尾 1B 压缩类型 + 4B CRC32；文件尾 48B footer 含 meta/index 块句柄、填充、8B magic `57 fb 80 8b 24 75 47 db`（即 0xdb4775248b80fb57 小端）。

要点：数据块默认 Snappy 压缩（RocksDB 可选 zlib/zstd），所以 `strings` 只能捞未压缩残留；`.log` 是最近写入，往往比 `.sst` 更"新"。工具：`ldb dump`（LevelDB 自带）、`leveldbutil`、RocksDB 的 `sst_dump --command=scan`。

### Redis RDB AOF 与 WiredTiger

RDB：头 `REDIS` + 4 位 ASCII 版本号。opcode：`FF` EOF、`FE` SELECTDB、`FD` 秒级过期、`FC` 毫秒过期、`FB` RESIZEDB、`FA` AUX、`F9` MODULE_AUX。长度编码看前 2 bit：`00` 6 位、`01` 14 位、`10` 32 位（大端）、`11` 特殊（0=int8、1=int16、2=int32、3=LZF）。常见 value type：0 string、1 list、2 set、3 zset、4 hash、9 zipmap、10 ziplist、11 intset、12/13 压缩 zset/hash、14 quicklist；RDB v5+ 尾部 8B CRC64。

AOF 是 RESP 文本（`*3\r\n$3\r\nSET...`），保留每次写命令，**删除前的值常留在历史命令里**——RDB 不行时先看 AOF。

WiredTiger（MongoDB）：`collection-*.wt` / `index-*.wt`，页有自身校验和，支持 snappy/zlib/zstd 压缩。流程：`wt salvage`/`wt dump` → BSON 解析；`mongod --repair` 导出的 `*.bson` 用 `bsondump` 看。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（SQLite 页格式、InnoDB 页头、WAL 与 RDB 的字节级布局是否仍成立）｜L2 实现/库层（sqlite3 的 `.recover`、mysqlbinlog、pageinspect、ldb、wt 工具的具体版本行为）｜L3 工具/环境层（发行版打包的 sqlite3、MySQL 8.4 LTS 的默认插件、只读挂载）｜L4 题型/出题层（「删了表要恢复」是否已被「WAL/binlog 时间线重建」替代）；引擎判定永远排在版本判定之前。
- **L1｜SQLite 页与 WAL 帧格式**：仍然成立。100 字节文件头、页类型 0x0D/0x05/0x0A/0x02、WAL 头 magic 0x377f0682 与 0x377f0683、格式版本 3007000，从 3.7.0 起没有修订，2024 年的 3.45/3.46 仍按同一布局写盘；判据是页头偏移 18/19 的 read/write version 为 2，且同目录存在 -wal。
- **L1｜InnoDB 页与 PAGE_FREE 链**：仍然成立。16KB 页、FIL 头 38 字节、INDEX 页 type 17855（0x45BF）与页内 `PAGE_FREE` 链表从 5.7 到 8.0/8.4 未变，DELETE 后记录先挂进空闲链、purge 之前数据仍在页里，这条物理基础就是 undrop 的全部前提；MySQL 8.4 LTS 换掉的是默认认证插件，不是页格式。
- **L2｜sqlite3 的 .recover**：条件可用。3.29 起内置，3.45 之后仍是「尽力而为」地把能解析的 cell 转成 SQL，遇到 overflow 页链断裂或 freelist 被 VACUUM 重用时静默丢行；2024 年后新库按季度发版（3.46/3.47/3.48），靶场里先 `sqlite3 db 'pragma freelist_count'` 看还有多少页可挖，再决定要不要上 undark。
- **L2｜redo log 路径与容量参数**：窗口收窄。8.0.30（2022）把 `ib_logfile0/1` 换成 `#innodb_redo/` 下的 32 个文件，并用 `innodb_redo_log_capacity` 取代 `innodb_log_file_size`；2023 年后按老路径写死的取证脚本在 8.0.30 以上和 8.4 上连文件都找不到，先看目录再决定前滚范围。
- **L2｜mysqlbinlog 解 ROW event**：仍然成立。`mysqlbinlog --base64-output=DECODE-ROWS -v` 在 8.0 与 8.4 上仍是把 before/after image 还原成可读 SQL 的标准手法；但 8.0.20 引入的 `binlog_transaction_compression` 会让事件 payload 变成 zstd 压缩块，直接 grep 只会得到乱码，必须让 mysqlbinlog 自己解。
- **L2｜PostgreSQL 的 t_xmax 与 pageinspect**：仍然成立。删除只把元组头的 `t_xmax` 写成删除事务 id，VACUUM 之前 `heap_page_items` 都能返回对当前快照不可见的元组，PG 16/17（2024-09）没有改这套 MVCC 语义；扩展版本随小版本走（16 的 1.12、17 的 1.13），脚本要按列名取值而不是按列序号。
- **L2｜LevelDB SST 与 Snappy**：条件可用。48 字节 footer、块尾 1 字节压缩类型加 4 字节 CRC32、以及 0xdb4775248b80fb57 的 magic 未变，`ldb dump` 与 sst_dump 仍能读；但 2023 年后 RocksDB 侧 zstd 压缩的 SST 越来越常见，用只编进 snappy 的二进制打开会报 corruption，先 `sst_dump --command=verify` 再解。
- **L2｜Redis RDB 与 multi-part AOF**：窗口收窄。RDB 第 5 到 9 字节的版本号随 Redis 7 变成 0011，写死 `REDIS0009` 的老解析脚本会整体错位；Redis 7（2022）默认开启 multi-part AOF 后数据在 `appendonlydir/` 加 manifest 里，2023 年后只给一个 .aof 附件时先确认它不是老格式。
- **L3｜发行版自带 sqlite3 与只读挂载**：条件可用。Debian/Ubuntu 24.04 的 sqlite3 已是 3.45 以上，`.recover` 可用；但若把「先 cp 三件套」改成直接挂只读目录，`-shm` 可能因权限无法重建，WAL 回放会退化成只读模式，症状是查询结果停在上一次 checkpoint。
- **L4｜题型重心**：仍然成立。2018 到 2021 年的数据库题多是「给一个 .db 恢复被删的行」，2023 年之后明显偏向「给 binlog/WAL 重建时间线」与「给引擎目录快照判引擎」，本文 Triage 表里「先判引擎」这条比任何单个字节偏移都更值钱。
- **验证**：`file db.sqlite` 与 `xxd -l 16 db.sqlite` 确认首 16 字节是 SQLite format 3，`sqlite3 db.sqlite 'pragma journal_mode'` 看是否为 wal，再 `python -c "import sqlite3;print(sqlite3.sqlite_version)"` 确认不低于 3.45；MySQL 侧用 `mysqlbinlog --version` 加 `ls /var/lib/mysql` 一条命令就能判定 redo 是新路径还是老路径。

## 攻击链与解题流程

### Step 1 固化现场

```bash
mkdir work && cp -a db.sqlite db.sqlite-wal db.sqlite-shm work/   # 三件套一起
ls -la work; file work/*
```

前提：拿到原始文件与旁挂文件。失败分支：只有主库时，先查是否有 `.recover` 需要的 WAL 残留；`-shm` 缺失则用 `sqlite3 db "PRAGMA wal_checkpoint"` 前先备份。

### Step 2 正常查询先走一遍

```bash
sqlite3 work/db.sqlite '.tables' '.schema'
sqlite3 work/db.sqlite 'select name,sql from sqlite_master where type="table"'
```

目的：确认 schema 与预期行数，**先记录基线**再恢复，否则分不清恢复出的行是原始还是噪声。

### Step 3 删除记录恢复

```bash
sqlite3 work/db.sqlite '.recover' > recover.sql
undark -i work/db.sqlite -o out/          # 页级扫描，保留 freeblock 残留
grep -n "flag" recover.sql out/* 2>/dev/null
```

失败分支：`.recover` 只出 schema 不出数据 → 说明页被 VACUUM/secure_delete 清了，转 freelist 页 carving（模板见工具节）。

### Step 4 其它引擎换专用工具

```bash
stream_parser -f ibdata1 -t out/          # InnoDB 切页
mysqlbinlog --base64-output=DECODE-ROWS -v binlog.000001 | grep -i flag
pg_waldump pg_wal/000000010000000000000001 | head -50
rdb -c json dump.rdb | grep -i flag
```

失败分支：工具报"页校验失败"先别修文件，用副本重试；InnoDB 缺表结构时用 `ibd2sdi` 先导 SDI。

### Step 5 建时间线与交叉验证

把 WAL/journal/binlog 的时间戳与记录行序对齐，按时间排序得到"谁在什么时候删了什么"。验证：恢复出的行必须能通过 schema 约束（类型、非空、外键），并与 binlog/WAL 里的操作一一对应；对不上就是 carving 出的假阳性。

## 常见变体与绕过

- **SQLCipher 加密库**：头 16 字节变成 salt，页大小与结构仍可见；有密码就用 `sqlcipher`，无密码只能判"是加密库"。
- **secure_delete=ON**：删除内容被清零，只能从 WAL/备份/`-journal` 找旧版本。
- **VACUUM**：整库重写，旧页彻底消失；此时唯一希望是 WAL 或文件系统残留。
- **auto_vacuum**：freelist 被截断，页内容被移走，按页号恢复会错位。
- **WAL 被截断**：`-wal` 只剩最后几帧，前滚只能到该帧。
- **MySQL 8.0.30+ redo**：`#innodb_redo/` 分文件，旧版按 `ib_logfile0/1` 解析会失败。
- **WiredTiger 压缩**：直接 `strings` 捞不到，必须先 `wt dump` 解压。

## 工具与脚本模板

```python
# 1. SQLite freelist + 空闲块捞字符串（无第三方依赖）
import sqlite3, re, sys
con = sqlite3.connect(sys.argv[1])
ps = con.execute("pragma page_size").fetchone()[0]
trunk = con.execute("pragma freelist_count").fetchone()[0]
print("page_size", ps, "freelist_pages", trunk)
raw = open(sys.argv[1], "rb").read()
for m in re.finditer(rb"flag\{[^}]{1,80}\}", raw):
    print("hit@", m.start(), m.group().decode("utf-8", "replace"))
print("pages", len(raw) // ps, "bytes", len(raw))
```

```bash
# 2. SQLite 全流程（官方 .recover + 手工导出）
sqlite3 db .recover > rec.sql
sqlite3 :memory: < rec.sql
sqlite3 db "select * from sqlite_master" | head -20
sqlite3 db "pragma wal_checkpoint(TRUNCATE)"   # 谨慎：会改文件
```

```bash
# 4. 其它引擎
undark -i db.sqlite -o out/            # SQLite 页级恢复
stream_parser -f ibdata1 -t pages/    # 不写 -t 则默认当前目录
mysqlbinlog --base64-output=DECODE-ROWS -v binlog.000001 | less
rdb -c json --escape raw dump.rdb | head -c 2000
ldb dump --db=. 2>/dev/null; wt dump file.wt 2>/dev/null   # 需实测
```

## 易错点与验证

| 易错点 | 后果 | 如何确认假设 |
|---|---|---|
| 只拷 `.db` 丢了 `-wal` | 新数据全丢 | `ls *.db-*`，看 mtime 是否晚于主库 |
| 直接在主库上跑 `.recover` | 破坏原始证据 | 永远先 `cp -a`，只在副本上操作 |
| 用 `strings` 当恢复 | 拿到的是碎片与假阳性 | 恢复行须过 schema/类型校验 |
| 把 freelist 页当数据页 | 页号错位、数据错乱 | 用 `pragma freelist_count` 对账 |
| InnoDB 按 8KB 页解析 | 全页错位 | 确认 `innodb_page_size` 后再切 |
| PG 未装 pageinspect | 只能看文件不能看元组 | `CREATE EXTENSION pageinspect` |
| RDB 版本号当 4 位十进制 | 解析器提前退出 | 用 `redis-check-rdb` 验头 |
| SST 未解压就 carving | 全为乱码 | 用 `ldb dump`，或按块压缩类型解 |

验证准则：恢复结果必须与"旁证"对上——binlog/WAL 的操作记录、schema 的时间列、行数差值三处一致；只有单一来源时按"仅推测"标注。

## 进阶方向

- 写 SQLite b-tree 解析器，直接从 cell pointer array 与 freeblock 链还原行。
- InnoDB `PAGE_FREE` 链与 purge 队列的时序还原。
- PG `pd_prune_xid`/LP_DEAD 的生命周期分析。
- LevelDB MANIFEST 版本回滚以恢复被 compaction 删除的 key。
- RDB LZF/quicklist 编码的完整解码与 AOF 重放差异对比。

## 参考来源

- [SQLite Database File Format](https://www.sqlite.org/fileformat2.html) — 访问于 2026-11-29
- [SQLite CLI .recover](https://www.sqlite.org/cli.html) — 访问于 2026-11-29
- [undark - SQLite deleted record recovery](https://github.com/inflex/undark) — 访问于 2026-11-29
- [TwinDB undrop-for-InnoDB](https://github.com/twindb/undrop-for-innodb) — 访问于 2026-11-29
- [PostgreSQL pageinspect](https://www.postgresql.org/docs/current/pageinspect.html) — 访问于 2026-11-29
- [LevelDB table format](https://raw.githubusercontent.com/google/leveldb/main/doc/table_format.md) — 访问于 2026-11-29
- [Redis RDB file format](https://rdb.fnordig.de/file_format.html) — 访问于 2026-11-29
- [redis-rdb-tools](https://github.com/sripathikrishnan/redis-rdb-tools) — 访问于 2026-11-29
- [MySQL Binary Log](https://dev.mysql.com/doc/refman/8.0/en/binary-log.html) — 访问于 2026-11-29
