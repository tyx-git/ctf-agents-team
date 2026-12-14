---
title: "CTF Mobile - Android 应用数据库与文件取证"
categories: ["mobile"]
topics:
  - "/data/data 目录结构与沙箱路径"
  - "SQLite WAL/rollback journal 恢复"
  - "SharedPreferences 明文与加密"
  - "SQLCipher 识别与解密"
  - "adb backup 的 .ab 解析"
  - "删除记录与未分配区的数据雕刻"
signals:
  - "目标设备存在 /data/data/<pkg>/databases/*.db 与同名 -wal/-shm 文件"
  - "数据库文件头不是 SQLite format 3，前 16 字节为随机值"
  - "shared_prefs/ 下有 XML 且含 password/token 明文键"
  - "存在 .ab 备份文件且前 15 字节为 ANDROID BACKUP"
  - "databases/ 下出现 room_master_table 或 android_metadata 表"
  - "SQLCipher 库存在 PRAGMA cipher_version 输出或 libsqlcipher.so"
  - "应用启用 Auto Backup 且存在 backup_rules.xml 配置"
load_when: "需要从设备、备份或镜像中提取应用数据、恢复被删除记录、或判断数据库是否加密时加载本文"
---

# CTF Mobile - Android 应用数据库与文件取证

> **适用版本**：Android 5.0–16 的 `/data/data` 与 `/data/user_de` 布局；SQLite 3.8–3.45（`.recover` 需 3.29+）；SQLCipher 3.x/4.x（4.x 默认 PBKDF2-HMAC-SHA512 256000 轮）；Auto Backup 自 API 23 起，Android 12 起限制 `adb backup`
> **最后更新**：2026-12-13
> **覆盖**：应用沙箱目录、WAL 与 rollback journal 的字节级恢复、SharedPreferences 明文/加密、SQLCipher 判定与解密、.ab 备份解析、删除记录雕刻与时间线
> **参考**：SQLite 文件格式与 WAL 规范、SQLCipher 文档、Android 应用专用存储与 Auto Backup、ALEAPP、android-backup-extractor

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

- 看到 `databases/` 下有 `.db`、`-wal`、`-shm` 三件套 → 判定数据库启用了 WAL 模式，最新写入可能尚未回写主库，先三件一起拷再查。
- 看到只有 `.db-journal` 而没有 `-wal` → 判定为 DELETE/TRUNCATE 日志模式，journal 里保存的是「修改前的旧页」，可恢复上一条记录。
- 看到 `.db` 前 16 字节为 `SQLite format 3\0` → 判定为明文 SQLite，可直接 `sqlite3` 打开。
- 看到 `.db` 前 16 字节是随机值但文件大小是 4096 的整数倍 → 判定为 SQLCipher 或其他页级加密，需找 key。
- 看到 `shared_prefs/*.xml` 内 `<string name="token">明文</string>` → 判定未使用 EncryptedSharedPreferences，直接读即可。
- 看到 `shared_prefs/*.xml` 的值为长 base64 且同目录有 `security-crypto` 相关类 → 判定为 EncryptedSharedPreferences，密钥在 Android Keystore，需运行时 hook。
- 看到 `room_master_table` 表 → 判定为 Room 生成，`identity_hash` 可用于确认 schema 版本，表名与字段直接对应实体类。
- 看到 `android_metadata` 表且 `locale` 为 `en_US` → 说明是系统级或老式数据库模板，一般由 `SQLiteDatabase` 自动建。
- 看到 `databases/` 下文件数为 0 但应用有明显业务数据 → 判定数据在服务端或内存库（`:memory:`），转抓包或内存取证。
- 看到目录 `/data/user_de/0/<pkg>/` 有内容而同名 `/data/user/0/` 为空 → 判定应用用了设备加密存储（Direct Boot），数据在锁屏前后都可用。
- 看到 `.ab` 文件头 `ANDROID BACKUP` 且第 3 行不是 `none` → 判定备份被密码加密，需 PBKDF2 + AES-256-CBC 解包。
- 看到应用 `allowBackup=false` 且无 root → 判定 `adb backup` 走不通，需 `run-as`（debuggable）或物理镜像。
- 看到 `/sdcard/Android/data/<pkg>/cache/` 有大量缩略图 → 判定为图片/视频类应用，缓存里可能残留已删除媒体的副本。

决策分支（每条对应一个可执行动作）：

- 有 root → `adb shell su -c "tar -cf /sdcard/pkg.tar /data/data/<pkg>"` 整目录打包，保留 mtime 与权限。
- 无 root 但 debuggable → `adb shell run-as <pkg> tar -cf /sdcard/pkg.tar .` 从应用 UID 读取。
- 只有 `adb backup` 可用 → 生成 `.ab` 后用 `abe` 解包成 tar，再按 `apps/<pkg>/db/` 取库。
- 库被加密 → 先 `grep -rn "SQLiteDatabase.openOrCreateDatabase\|SQLiteOpenHelper\|sqlcipher"` 找 key 来源，再 `strings` 搜 32/64 位十六进制。
- WAL 未合并 → 拷齐三件套后用 `sqlite3 db ".recover"`，或 `PRAGMA wal_checkpoint(TRUNCATE)` 后再查。
- 记录被删 → 用 `undark`/`epilog` 扫 freelist 与未分配区，或直接 `strings` 找残留明文。
- 备份被加密 → 从应用内找备份密码（常在 `BackupAgent` 或 `strings.xml`），再 `abe unpack`。
- 应用已卸载 → 查 `/sdcard/Android/data/<pkg>/`、`/data/media/0/` 残留与云备份。

按序补测清单（命中即止）：

1. `adb shell ls -lR /data/data/<pkg>` 先看目录规模与文件类型分布。
2. `file` 与 `xxd -l 16` 逐个判定 magic，区分明文库、加密库、压缩文件。
3. `sqlite3 <db> ".tables"` 与 `".schema"` 看结构，确认是否为业务库。
4. `sqlite3 <db> "PRAGMA journal_mode; PRAGMA page_size; PRAGMA freelist_count;"` 判断可恢复空间。
5. `strings -a <db> | grep -i flag` 先做最廉价的命中检查。
6. `ls -la shared_prefs/` 与 `cat *.xml` 检查明文凭据。
7. `find / -name "*.ab"` 与 `ls /sdcard/*.ab` 检查备份残留。

## 核心知识点

### /data/data 的目录布局与访问路径

- 应用私有根目录自 Android 4.2 起为 `/data/user/0/<pkg>/`，`/data/data/<pkg>` 是指向它的兼容软链。
- Android 7.0 起新增设备加密存储 `/data/user_de/0/<pkg>/`，通过 `createDeviceProtectedStorageContext()` 创建，开机解锁前即可读写。
- 标准子目录：`databases/`、`shared_prefs/`、`files/`、`cache/`、`code_cache/`、`no_backup/`、`lib/`，其中 `no_backup` 不参与 Auto Backup。
- `databases/` 里的配套文件：`<name>.db`（主库）、`<name>.db-wal`（预写日志）、`<name>.db-shm`（WAL 索引）、`<name>.db-journal`（回滚日志）。
- `shared_prefs/<name>.xml` 由 `SharedPreferences` 以 XML 形式落盘，键值对直接可读，除非使用加密实现。
- `cache/` 与 `code_cache/` 的内容可被系统随时清理，但取证时往往是「已删除数据」的唯一残留。
- 应用卸载会删除 `/data/data/<pkg>`，但 `/sdcard/Android/data/<pkg>/` 在部分版本与手动清理场景下会残留。
- `run-as <pkg>` 仅在 `android:debuggable="true"` 时可用，其身份就是应用 UID，等价于应用自身的文件权限。

```bash
# 最小取证采集：保留权限与时间戳
adb shell "su -c 'tar -cf /sdcard/pkg.tar -C /data/data com.target'"
adb pull /sdcard/pkg.tar .
mkdir -p extract && tar -xf pkg.tar -C extract
find extract -name "*.db*" -o -name "*.xml" | xargs ls -l
```

### SQLite 文件格式与 WAL 的字节级结构

- 每个数据库由固定大小页组成，页大小在文件头偏移 16 处（2 字节，常见 4096），页 1 的前 100 字节是数据库头。
- 文件头 magic 为 `SQLite format 3\0`（16 字节），偏移 16 是 page size，偏移 18 是 write/read version（1=legacy，2=WAL）。
- 偏移 24 是 file change counter，偏移 28 是 database size in pages，偏移 44 是 schema cookie，可用于判断 WAL 是否领先于主库。
- WAL 文件头 32 字节：magic `0x377f0682`（小端校验）或 `0x377f0683`，偏移 4 是格式版本 3007000，偏移 8 是页大小。
- WAL 头偏移 12 是 checkpoint sequence，偏移 16/20 是 salt-1/salt-2，偏移 24/28 是头部校验和。
- WAL 帧从偏移 32 开始，每帧 = 24 字节帧头（页号 4、提交后库大小 4、salt-1 4、salt-2 4、校验和 8）+ 一个页的数据。
- 帧头中「提交后库大小」非 0 表示该帧是一个事务的提交点，恢复时按提交点截断，否则会读到未提交数据。
- rollback journal 头 8 字节 magic `d9 d5 05 f9 20 a1 63 d7`，偏移 8 是页数，偏移 12 是随机 nonce，偏移 16 是初始库大小。
- journal 中每个页记录 = 4 字节页号 + 页数据 + 4 字节校验和，保存的是「被修改前的旧页」，因此能还原历史版本。
- `PRAGMA journal_mode` 可取 `delete`/`truncate`/`persist`/`memory`/`wal`/`off`，Android 的 `SQLiteDatabase` 默认为 `persist` 或 `wal`，取决于是否开启 WAL。

| 文件 | magic/特征 | 恢复价值 |
| --- | --- | --- |
| `<db>` | `SQLite format 3\0` | 当前已提交数据 |
| `<db>-wal` | `0x377f0682/683` | 最新未 checkpoint 的事务 |
| `<db>-journal` | `d9d505f920a163d7` | 修改前的旧页（历史版本） |
| `<db>-shm` | 无固定 magic，32KB 起 | 仅 WAL 索引，不含行数据 |

### 恢复策略：checkpoint、.recover 与雕刻

- 三件套齐全时优先让 SQLite 自己合并：`sqlite3 db "PRAGMA wal_checkpoint(TRUNCATE);"`，成功后会清空 WAL 并把数据写回主库。
- 主库损坏或 WAL 与主库不匹配时用 `.recover`（SQLite 3.29+）：它绕过 B-tree 校验，逐页扫描重建 SQL。
- `.recover` 的输出是 SQL 文本，可 `sqlite3 new.db < recovered.sql` 重建，也可直接 grep 关键字段。
- `PRAGMA integrity_check` 判断逻辑损坏，`PRAGMA quick_check` 更快；损坏时 `.dump` 会中途报错，`.recover` 不会。
- 删除记录恢复依赖三处残留：页内 freeblock（`PRAGMA freelist_count` 之外的碎片）、freelist 页、以及从未被复用的 cell 内容区。
- `undark` 扫描 freelist 与被释放 cell，输出可读记录；`epilog` 针对 WAL 做未提交/已回滚事务的回放。
- `VACUUM` 会重写整库并丢弃空闲页，一旦执行，删除恢复的成功率大幅下降；`VACUUM INTO` 只是生成副本，不改原库。
- ext4 上被删除的 `.db` 文件本身可能仍可从未分配块中 carve，`binwalk`/`foremost` 按 `SQLite format 3` 签名扫描镜像。

```bash
# 最小恢复流水线
cp target.db work.db && cp target.db-wal work.db-wal && cp target.db-shm work.db-shm
sqlite3 work.db "PRAGMA wal_checkpoint(TRUNCATE);"
sqlite3 work.db ".recover" | sqlite3 recovered.db
sqlite3 recovered.db ".tables"
sqlite3 recovered.db "SELECT * FROM sqlite_master WHERE type='table';"
```

### SharedPreferences 与加密存储

- 明文 XML 形如 `<map><string name="token">abc</string><int name="uid" value="1001"/></map>`，`cat` 即可读。
- `MODE_WORLD_READABLE`/`MODE_WORLD_WRITEABLE` 自 API 17 废弃、API 24 起直接抛 `SecurityException`，现代应用不会再用。
- `EncryptedSharedPreferences`（androidx.security-crypto）用 AES256-GCM 加密值、AES256-SIV 加密键名，主密钥存在 Android Keystore。
- 加密后的 XML 键名是 base64 的密文，值也是 base64，且每条值带 12 字节 IV 前缀，无法离线解密（密钥在 TEE）。
- 读取加密 Prefs 只有两条路：在应用进程内 hook `SharedPreferences.getString`，或 hook `EncryptedSharedPreferences` 的解密入口。
- `MODE_PRIVATE` 只防其他应用，不防 root、不防 `run-as`、也不防备份，取证视角等同明文。
- `getSharedPreferences` 的文件名与 XML 文件名一一对应，`<name>.xml` 中的 `<name>` 就是调用时传的名字。
- 多进程应用可能对不同进程使用不同 prefs 文件，`ls shared_prefs/` 时不要只取第一个。

### SQLCipher 识别与解密

- SQLCipher 4 默认参数：页大小 4096、PBKDF2-HMAC-SHA512 迭代 256000 次、HMAC-SHA512、每个库独立 salt（前 16 字节）。
- SQLCipher 3 默认：PBKDF2-HMAC-SHA1 迭代 64000 次、HMAC-SHA1，3→4 迁移需 `PRAGMA cipher_migrate`。
- 加密库的文件头默认被随机化（`PRAGMA cipher_plaintext_header_size=0`），因此 `file` 命令会识别为 `data`。
- 若设置了 `cipher_plaintext_header_size=32`，前 32 字节仍是 `SQLite format 3\0`，此时不能凭 magic 判定为明文库。
- 解密 CLI：`sqlcipher enc.db "PRAGMA key='pass'; PRAGMA cipher_page_size=4096; SELECT * FROM sqlite_master;"`。
- 应用侧常见 key 来源：`BuildConfig` 常量、`strings.xml`、native 层 `JNI` 返回、以及从设备信息派生的哈希（IMEI/ANDROID_ID 拼接）。
- 判断是否 SQLCipher：`strings lib/arm64-v8a/*.so | grep -i sqlcipher`，或看 `databases/` 大小是否为 4096 的整数倍且头随机。
- key 未知时可用 `hashcat` 的 `-m 26300`（SQLCipher）离线爆破，但需要已知明文片段（如 `CREATE TABLE`）做校验。

### Auto Backup 与 .ab 的结构

- `android:allowBackup` 默认 `true`，Auto Backup 自 API 23 起把应用数据传到用户 Google Drive，单应用上限 25MB。
- `android:fullBackupContent="@xml/backup_rules"` 控制包含/排除路径，`android:dataExtractionRules`（API 31+）取代部分语义。
- `adb backup -f app.ab -apk com.target` 生成备份；Android 12 起非 debuggable 应用默认不再被 `adb backup` 导出数据。
- `.ab` 头：`ANDROID BACKUP\n` + 版本行（1/2/5）+ 压缩标志（0/1）+ 加密算法（`none` 或 `AES-256`）。
- 加密备份：随后是 user salt（hex）、checksum salt（hex）、PBKDF2 轮数、user IV（hex）、master key blob（hex），算法为 PBKDF2-HMAC-SHA1 + AES-256-CBC。
- 解包命令：`java -jar abe.jar unpack app.ab app.tar [password]`，再用 `tar -tf app.tar` 看结构。
- tar 结构：`apps/<pkg>/db/<name>.db`、`apps/<pkg>/sp/<name>.xml`、`apps/<pkg>/f/`、`apps/<pkg>/r/`、`_manifest`。
- `_manifest` 记录各应用的版本号、APK 签名、备份时间，可用于建立时间线。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（SQLite 文件格式与 WAL/journal 的字节布局是否仍成立）｜L2 实现/库层（sqlite3 CLI、SQLCipher、abe、undark 的具体版本行为）｜L3 工具/环境层（/data/data 布局、adb backup、Auto Backup、分区存储等平台默认值）｜L4 题型/出题层（给镜像、给 .ab、给加密库三种题面各自考什么）；越靠 L1 越稳，越靠 L3 越容易被一次系统升级整体带走。
- **L1｜WAL 的字节级结构**：仍然成立。`SQLite format 3\0` 文件头、偏移 16 的页大小、WAL magic `0x377f0682/683` 与格式版本 `3007000`、32 字节 WAL 头加 24 字节帧头，这套布局在 SQLite 3.45（2024-01）之后的版本里没有改动，正文的帧解析脚本可以照抄；真正会变的是 salt 世代，换过 WAL 后只取当前 salt 的帧。
- **L1｜rollback journal 的 8 字节 magic**：仍然成立。`d9 d5 05 f9 20 a1 63 d7` 这个头从 SQLite 3.x 早期固化至今，DELETE/TRUNCATE 模式下 journal 保存的是「修改前的旧页」，所以它仍是恢复上一条记录最便宜的路；Android 15/16 上应用侧 `SQLiteDatabase` 依旧只可能落 `persist` 或 `wal`，不会出现新日志格式。
- **L2｜`.recover` 命令（SQLite 3.29+）**：仍然成立。3.29 于 2019-07 引入，如今主流发行版与新版 macOS 自带的 `sqlite3` 都已包含，`.dump` 遇坏页会中断而 `.recover` 不会；但部分精简过的 Android 自带 CLI 仍报 unknown command，脚本里先 `sqlite3 --version` 探测再决定走哪条。
- **L2｜SQLCipher 4 的默认参数**：条件可用。4.x 默认 PBKDF2-HMAC-SHA512 迭代 256000、页 4096、每库独立 16 字节 salt，与 3.x 的 SHA1/64000 不同，`PRAGMA cipher_migrate` 仍是 3 升 4 的唯一路径；Android 侧旧的 `android-database-sqlcipher` 已停更，新工程换成 `net.zetetic:sqlcipher-android`（4.5.x 起，2023–2024），库名与初始化方式变了，hook 脚本里的类名要重新对齐。
- **L2｜EncryptedSharedPreferences**：窗口收窄。AES256-GCM 加密值、AES256-SIV 加密键名的结论没变，但 androidx.security-crypto 长期停在 1.1.0 的 alpha 阶段（以发布说明为准），2023 年后的题更常见自己封装的 Keystore + GCM；判据要从「XML 键名是 base64」改成「值前缀带 12 字节 IV、键名不可读」两条一起看。
- **L3｜`adb backup` 与 .ab 解析**：已失效（对非 debuggable 应用）。Android 12（API 31，2021）起 `adb backup` 默认不再导出应用数据，题里还出现「只有 .ab」基本是 2021 年前的材料或应用已开 debuggable；`.ab` 头仍是 `ANDROID BACKUP\n` + 版本行 + 压缩标志 + `none|AES-256`，`abe` 解包流程原样可用，只是来源变少了。
- **L3｜Auto Backup 与 `dataExtractionRules`**：窗口收窄。Auto Backup 自 API 23 起把数据传到云端，Android 12（API 31）用 `android:dataExtractionRules` 取代 `fullBackupContent` 的部分语义；这条路本地拿不到可解包的归档，取证题里它只能告诉你「哪些目录被排除」，替代路径仍是物理镜像或 debuggable + `run-as`。
- **L3｜undark / epilog / bring2lite**：条件可用。三者源码多年未更新、编译依赖旧工具链，在 2024 年后的 SQLite 库上仍能扫 freelist 与未分配 cell，但对 JSON 列、虚拟表和换代后的 WAL 要人工复核；拿不到编译环境时，直接按页解析加 `strings` 兜底往往更快。
- **L3｜`/data/data` 与 `/data/user_de` 双路径**：仍然成立。`/data/data/<pkg>` 是 `/data/user/0/<pkg>` 的兼容软链、Android 7.0 起的设备加密存储落在 `/data/user_de/0/<pkg>`，这两条到 Android 15（API 35）/16（API 36）都没变；Direct Boot 应用的数据只在前者之外，采集时两处都要 tar，漏一处就会得出「应用没存数据」的错结论。
- **L4｜题型重心迁移**：窗口收窄。2018–2021 的题以「给 .db 三件套让你合并 WAL」为主，2023 年后更常见「给镜像 + 加密备份 + key 藏在 BuildConfig 或 native 层」，纯模式识别题明显减少；遇到 targetSdk 34+ 的模拟器题，先确认应用是否还开着 Auto Backup，再决定走备份还是走镜像。
- **验证**：先 `sqlite3 --version` 确认 ≥3.29，`xxd -l 16 target.db` 看是否为 `SQLite format 3\0`，三件套拷齐后 `sqlite3 work.db "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA integrity_check;"`，再 `.recover` 重建并比对 `SELECT count(*)` 与 `PRAGMA freelist_count`，两者对得上才说明「合并 + 恢复」链路在当前离线版本上成立。

## 攻击链与解题流程

### Step 1 取得应用数据

**目的**：把 `/data/data/<pkg>` 或备份完整拿到本地，且保留 WAL、journal 等易失文件。

**命令**：

```bash
adb shell pm path com.target
adb shell "su -c 'tar -cf /sdcard/pkg.tar -C /data/data com.target'"
adb pull /sdcard/pkg.tar . && tar -xf pkg.tar
# 无 root 时
adb shell run-as com.target tar -cf /sdcard/pkg.tar .
# 仅备份可用时
adb backup -f app.ab -apk com.target && java -jar abe.jar unpack app.ab app.tar
```

**失败分支**：`su` 不存在则确认是否 Magisk 且已授权 shell；`run-as` 报 `package not debuggable` 则退回 `.ab`；`adb backup` 输出 0 字节说明 Android 12+ 限制或应用 `allowBackup=false`，改走物理镜像（`dd` 分区）或 Frida hook 直接读文件。

### Step 2 文件分类与加密判定

**目的**：区分明文库、加密库、日志与缓存，决定是否需要找 key。

**命令**：

```bash
find . -type f -printf "%s\t%p\n" | sort -nr | head -20
for f in $(find . -name "*.db*"); do echo "== $f"; xxd -l 16 "$f"; done
strings -a ./databases/*.db | head -20
```

**失败分支**：头随机但文件是 4096 整数倍 → 判定 SQLCipher，转 Step 4；头随机且大小非整数倍 → 可能是压缩包（`xxd -l 2` 看 `1f 8b`）或自定义格式；`strings` 全为乱码说明整体加密。

### Step 3 合并 WAL 并恢复结构

**目的**：把未 checkpoint 的最新事务并入主库，并在结构损坏时重建可查询副本。

**命令**：

```bash
cp target.db work.db; cp target.db-wal work.db-wal; cp target.db-shm work.db-shm
sqlite3 work.db "PRAGMA wal_checkpoint(TRUNCATE);"
sqlite3 work.db "PRAGMA integrity_check;"
sqlite3 work.db ".recover" > rec.sql && sqlite3 rec.db < rec.sql
sqlite3 rec.db ".tables"
```

**失败分支**：`checkpoint` 报 `database is locked` 说明 `-shm` 缺失或只读挂载，改用 `sqlite3 work.db ".recover"` 直接扫；`.recover` 重建后表变空说明 WAL 的 salt 与主库不匹配（被替换过），改用 `epilog` 按帧回放；全库无法打开则回到 Step 2 重新判定是否加密。

### Step 4 查询与删除记录恢复

**目的**：拿到业务数据，并在常规查询无果时从空闲区捞已删记录。

**命令**：

```bash
sqlite3 rec.db "SELECT name FROM sqlite_master WHERE type='table';"
sqlite3 rec.db "SELECT * FROM users ORDER BY rowid DESC LIMIT 20;"
sqlite3 rec.db "PRAGMA freelist_count; PRAGMA page_count;"
undark -i rec.db -o carved/ 2>/dev/null || epilog rec.db
```

**失败分支**：表存在但行数为 0 说明数据被删，改用 `undark` 扫 freelist、`strings` 扫全文件；字段被加密（应用层 AES）则 hook 对应加解密函数；`WITHOUT ROWID` 表无法按 rowid 排序，改用主键列。

### Step 5 建立时间线并定位 flag

**目的**：把数据点按时间排序，锁定提交/登录/答题的关键记录。

**命令**：

```bash
sqlite3 rec.db "SELECT datetime(ts/1000,'unixepoch','localtime'), * FROM events ORDER BY ts;"
sqlite3 rec.db "SELECT name, mtime FROM sqlite_master;" 2>/dev/null
find . -type f -printf "%TY-%Tm-%Td %TH:%TM %p\n" | sort
```

**失败分支**：时间戳为秒而非毫秒则去掉 `/1000`；时区不明则同时输出 UTC 与本地两份比对；关键表被加密则回到 Step 4 的 hook 路线，或在 `files/` 中找导出的 JSON 副本。

## 常见变体与绕过

- **WAL 未 checkpoint**：最新数据只在 `-wal` 中；判据是主库 `file change counter` 小于 WAL 帧头中的提交序号，直接查主库看不到最新记录。
- **rollback journal 残留**：DELETE 模式下崩溃留下旧页；判据是存在 `.db-journal` 且其页数大于 0，能从中提取修改前版本。
- **SQLCipher 加密库**：头随机且大小为 4096 倍数；判据是 `sqlcipher` 用错误 key 打开报 `file is not a database`。
- **明文头 SQLCipher**：`cipher_plaintext_header_size` 非 0；判据是 magic 正常但 `sqlite3` 打开报 `file is encrypted or is not a database`。
- **EncryptedSharedPreferences**：值为 base64 且键名也加密；判据是 XML 中 `<string name="...">` 的 name 是一串 base64 而非可读单词。
- **Room 多库**：业务库与缓存库分离；判据是 `databases/` 下多于一个 `.db` 且 `room_master_table.identity_hash` 不同。
- **数据库分片/分表**：按用户或日期拆成多个 db；判据是多个库的 schema 完全一致、表名带数字后缀。
- **内存数据库**：`:memory:` 或 `SQLiteDatabase.create(null)`；判据是磁盘无 db 文件但接口有数据，只能 hook 或内存 dump。
- **应用层字段加密**：库是明文但字段值是密文；判据是 `SELECT` 出来的字符串为 base64/hex 且长度固定。
- **卸载残留**：`/sdcard/Android/data/<pkg>/` 未随卸载删除；判据是应用已卸载但该目录仍存在。
- **备份加密**：`.ab` 第三行不是 `none`；判据是 `abe unpack` 不带密码时报 `Wrong password or corrupted file`。
- **被 VACUUM 过的库**：空闲页被重写；判据是 `freelist_count=0` 且 `strings` 中找不到历史记录，删除恢复基本无望。

## 工具与脚本模板

- `adb shell run-as <pkg> tar -cf /sdcard/x.tar .`：debuggable 应用的最小采集命令。
- `sqlite3 <db>`：标准 CLI，`/usr/bin/sqlite3` 自带 `.tables`、`.schema`、`.dump`、`.recover`。
- `sqlite3 <db> ".recover"`：绕过 B-tree 损坏重建数据，SQLite 3.29+ 才有。
- `sqlite3 <db> "PRAGMA wal_checkpoint(TRUNCATE);"`：把 WAL 合并进主库并清空。
- `undark -i <db> -o out/`：扫描 freelist 与未分配 cell，导出已删记录。
- `epilog <db>`：回放 WAL/journal 中的历史事务，恢复被回滚的写入。
- `bring2lite`（Python）：解析 freelist 与未分配页，输出结构化记录。
- `sqlcipher <db> "PRAGMA key='...';"`：解密 SQLCipher 库并进入交互 shell。
- `java -jar abe.jar unpack app.ab app.tar [pwd]`：解包 Android 备份，处理 AES-256 加密。
- `ALEAPP -t tar -i extract -o report`：Android 取证解析器，自动抽取库/偏好/时间线。
- `DB Browser for SQLite`：图形化浏览与导出，适合快速确认表结构。
- `binwalk -e image.dd` 与 `foremost`：从磁盘镜像中 carve 被删除的 SQLite 文件。
- `strings -a <db> | grep -i -E "flag|token|passw"`：最廉价的关键字命中检查。
- `frida -U -f <pkg> -l hook_sql.js`：hook `SQLiteDatabase.rawQuery` 打印 SQL 与结果，绕过加密库。

最小可用脚本：解析 WAL 帧并导出最新提交页，用于主库缺失或损坏的场景。

```python
# 依赖: 无（标准库 struct）。用法: python3 wal_dump.py target.db-wal
import struct, sys

path = sys.argv[1]
data = open(path, "rb").read()
magic, version, page_size, ckpt_seq = struct.unpack(">IIII", data[:16])
if magic not in (0x377f0682, 0x377f0683):
    sys.exit(f"not a wal file: {magic:#x}")
print(f"page_size={page_size} version={version} checkpoint={ckpt_seq}")
salt = data[16:24]

off, frames, last_commit = 32, [], None
while off + 24 + page_size <= len(data):
    pgno, dbsize, s1, s2, ck1, ck2 = struct.unpack(">IIIIII", data[off:off + 24])
    if data[off + 16:off + 24] != salt:
        break  # salt 不匹配，后续帧属于别的 WAL 世代
    page = data[off + 24:off + 24 + page_size]
    frames.append((pgno, dbsize, page))
    if dbsize != 0:
        last_commit = len(frames)  # 该帧为提交点
    off += 24 + page_size
frames = frames[:last_commit or 0]
latest = {pgno: page for pgno, _, page in frames}
print(f"committed frames={len(frames)} pages={len(latest)}")
with open("wal_pages.bin", "wb") as out:
    for pgno in sorted(latest):
        out.write(latest[pgno])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 主库查不到最新记录 | 数据还在 `-wal` 中未 checkpoint | 三件套一起拷，`PRAGMA wal_checkpoint(TRUNCATE)` |
| `sqlite3` 报 `file is not a database` | 库被 SQLCipher 加密，或头被改 | 用 `sqlcipher` + key，或核对 `cipher_plaintext_header_size` |
| `.recover` 输出为空 | 版本低于 3.29，或库被整体加密 | 换新版 sqlite3 CLI，先解密再恢复 |
| 恢复出的表结构正常但无数据 | 数据被删除且页已被复用 | 改扫 freelist（undark）与镜像未分配区 |
| WAL 帧解析中断 | salt 变化说明 WAL 已换代 | 只取当前 salt 世代内的帧，或改用 epilog |
| 时间戳对不上 | 秒/毫秒混用或时区错误 | 同时对 `/1000` 与不除两种结果排序比对 |
| 备份解包报密码错误 | `.ab` 加密且密码不对 | 从应用内找 `BackupAgent`/`strings.xml` 中的口令 |
| 目录存在但读不了 | SELinux 或权限限制 | 用 `run-as`、root，或先 `tar` 到 `/sdcard` |

验证清单（每条都可证伪）：

- 验证：`xxd -l 16` 输出 `53 51 4c 69 74 65 20 66 6f 72 6d 61 74 20 33 00`，且 `page_size` 为 1024/2048/4096/8192，才算明文 SQLite。
- 验证：checkpoint 后主库的 `file change counter` 增大且 WAL 小于 32 字节（仅剩头），才算合并成功。
- 验证：`.recover` 重建库的 `SELECT count(*)` 与 `integrity_check` 均通过，才算结构恢复可信。
- 验证：恢复出的记录字段与界面上展示的内容逐字一致，才算命中了正确表而非同名缓存。
- 验证：用正确 key 执行 `PRAGMA cipher_version` 返回版本号，才算 SQLCipher 解密成功。
- 验证：`undark` 输出的记录 rowid 与已存在记录不冲突，才算来自 freelist 而非重复解析。

## 进阶方向

- 构造「WAL 未 checkpoint + 主库被覆盖」的实验，量化仅凭 `-wal` 能恢复多少条记录，并给出帧级完整性判据。
- 对比 SQLCipher 3 与 4 在同一明文库上的密文差异，验证 `cipher_migrate` 前后的可解密性与性能开销。
- 研究 Android 的 `SQLiteDatabase` 在不同 API 上默认 `journal_mode` 与 `synchronous` 的取值，解释「同一应用在不同机型上残留行为不同」。
- 在 ext4 镜像上实验 `VACUUM` 前后被删记录的可恢复率，给出「何时该放弃雕刻」的量化阈值。
- 研究 Room 的 `identity_hash` 生成算法，验证能否仅凭 hash 反推 schema 版本与字段变更历史。
- 分析 `EncryptedSharedPreferences` 的键名加密（AES-SIV）在无 Keystore 的模拟环境下的可复制性，评估离线解密边界。
- 对比 `adb backup`、Auto Backup 云归档、厂商换机助手三条路径下数据完整性差异，建立「取证采集方式选择表」。

## 参考来源

- SQLite, Database File Format: https://sqlite.org/fileformat2.html （访问于 2026-12-13）
- SQLite, Write-Ahead Logging: https://sqlite.org/wal.html （访问于 2026-12-13）
- SQLite, Command-Line Shell: https://sqlite.org/cli.html （访问于 2026-12-13）
- Zetetic, SQLCipher: https://www.zetetic.net/sqlcipher/ （访问于 2026-12-13）
- SQLCipher: https://github.com/sqlcipher/sqlcipher （访问于 2026-12-13）
- Android Developers, App-specific storage: https://developer.android.com/training/data-storage/app-specific （访问于 2026-12-13）
- Android Developers, Auto Backup: https://developer.android.com/guide/topics/data/autobackup （访问于 2026-12-13）
- ALEAPP: https://github.com/abrignoni/ALEAPP （访问于 2026-12-13）
- android-backup-extractor: https://github.com/nelenkov/android-backup-extractor （访问于 2026-12-13）
