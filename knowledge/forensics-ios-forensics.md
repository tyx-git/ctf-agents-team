---
title: "CTF Forensics - iOS 取证：备份解密、Manifest 与时间线"
categories: ["forensics"]
topics:
  - "Manifest.plist / Manifest.db / keybag 构成的三层解密链"
  - "Files 表的 fileID 派生与 NSKeyedArchiver blob 解包"
  - "sms.db 与 AddressBook 的号码归一化 join"
  - "DataUsage.sqlite 的 ZPROCESS 与 ZLIVEUSAGE 关联"
  - "已删短信的 freelist / WAL 恢复与多源时间线合并"
signals:
  - "备份目录里有 `Manifest.plist`、`Manifest.db` 与两位十六进制子目录"
  - "`Manifest.db` 头部不是 `SQLite format 3`，或 `IsEncrypted` 为 true"
  - "`Manifest.plist` 里存在数百字节的 `BackupKeyBag` 与 40 字节的 `ManifestKey`"
  - "题面只给 `sms.db`、`AddressBook.sqlitedb`、`DataUsage.sqlite` 中的一个库"
  - "时间列是 9 位、13 位、16 位或 18 位数字，换算后落在 1970、1992 或 2055 年"
  - "`chat_message_join`、`ZLIVEUSAGE`、`MBFile`、`attributedBody` 等表名或类名出现"
  - "`-wal`、`-shm` 与主库一起给出，删除行只存在于未 checkpoint 的帧里"
  - "备份被裁剪成只剩清单，或行数与磁盘 blob 数明显对不上"
load_when: "题面给出 iOS 本地备份目录、单独一份 Manifest.db/Manifest.plist、keybag 二进制，或单个 sms.db/AddressBook/DataUsage 库时加载；用于判定备份是否加密并解出密钥链、从清单定位目标库与附件、把号码与联系人 join 起来、把多源时间戳并成一条可证伪的时间线"
---

# CTF Forensics - iOS 取证：备份解密、Manifest 与时间线

> **适用版本**：iOS 10–18 的 Finder/iTunes 本地备份（`Manifest.db` 格式，`Manifest.plist` 的 `Version` 普遍为 `10.0`），并给出 iOS 9 及更早 `Manifest.mbdb` 备份的分代判定与降级流程；宿主侧覆盖 macOS 10.15+ 与 Windows 10/11 的两套备份路径。
> **最后更新**：2026-12-14
> **覆盖**：备份形态与加密判定、keybag 的口令到类密钥再到 per-file key 的解密链、`Manifest.db` 行与 blob 的双向对账、`sms.db`/`AddressBook`/`DataUsage.sqlite` 跨库 join、已删记录恢复、四种 epoch 的时间线合并与证伪。
> **参考**：Apple Platform Security 的 Data Protection 与备份章节、NIST SP 800-101 Rev.1、libimobiledevice 与 iphone_backup_decrypt 的实现、SQLite 官方文件格式与 WAL 文档。
> **边界**：Keychain 条目在备份中的可见性、清除后的残留位置由 `knowledge/forensics-ios-backup-keychain-erase.md` 深挖；设备侧 logarchive 与 panic 解析归 `knowledge/forensics-ios-sysdiagnose.md`；Keychain 保护等级与 access group 语义见 `knowledge/mobile-ios-keychain.md`，本文只做到"在备份里把条目取出来"这一步。

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

手里拿到什么，决定第一条命令敲什么。iOS 10 之后的本地备份在宿主上永远是同一个骨架：根目录三份属性列表、一份 SQLite 清单，以及按 fileID 前两位分桶的文件树；iOS 9 及更早是根目录一份二进制 `Manifest.mbdb` 加平铺的 40 位文件名。先分代、再判加密，比直接上解密工具稳得多——工具在错误形态上通常不报错，只输出空目录。

| 输入形态 | 首条命令 | 判定要点 |
| --- | --- | --- |
| 完整备份目录 | `ls -la` 看根上那四个文件 | 有 `Manifest.db` 即 iOS 10+；有 `Manifest.mbdb` 即 iOS 9-；两者并存说明包被拼过，以 db 为准 |
| 只有 `Manifest.db` | `xxd -l 16` | 头是 `SQLite format 3` 可直接查；随机字节说明需要口令 |
| 只有 `Manifest.plist` | `plistlib` 读 `Lockdown` | 能拿到机型、系统版本、`IsEncrypted`、keybag，但没有文件清单 |
| 已解密的文件树 | `find . -maxdepth 2 -type d` | 出现 `HomeDomain`、`MediaDomain`、`AppDomain-*` 即已解包，直接进 Step 5 |
| 单个 `sms.db` / `AddressBook.sqlitedb` / `DataUsage.sqlite` | `PRAGMA table_info` | 先判 epoch 与列名，再想 join |
| `sysdiagnose` tar 包 | `tar tf` | 不在本文范围，走设备侧诊断那篇 |

```bash
B=/cases/ios/00008101-000A1B2C3D4E5F60
ls -la "$B" | head -20
xxd -l 16 "$B/Manifest.db"
python3 - "$B" <<'PY'
import plistlib, sys, pathlib
b = pathlib.Path(sys.argv[1])
m = plistlib.loads((b / "Manifest.plist").read_bytes())
i = plistlib.loads((b / "Info.plist").read_bytes())
s = plistlib.loads((b / "Status.plist").read_bytes())
print("IsEncrypted =", m.get("IsEncrypted"), "| Version =", m.get("Version"))
print("ProductVersion =", m.get("Lockdown", {}).get("ProductVersion"))
print("BackupKeyBag =", len(m.get("BackupKeyBag") or b""), "bytes")
print("ManifestKey =", len(m.get("ManifestKey") or b""), "bytes")
print("LastBackup =", i.get("Last Backup Date"), "| State =", s.get("BackupState"))
PY
```

判据（每条都能独立证伪）：

- 明文还是密文：头 16 字节是 `SQLite format 3\0` 且 `sqlite3` 能 `.tables` 即未加密；头是随机字节且 `IsEncrypted` 为 `true` 即加密。三份 plist 在加密备份里**仍是明文** `bplist00`，所以"能读出机型"永远不能推出"备份没加密"。
- 两代格式：iOS 10+ 的文件落在 `<fileID[0:2]>/<fileID>` 子目录；iOS 9- 的文件平铺在根目录，清单为 `Manifest.mbdb`（magic `mbdb` + 6 字节版本号）。
- 完整性：`Files` 行数与磁盘 blob 数之差约等于 0 才算完整；差值为正说明"有行无 blob"（被裁剪），为负说明有孤儿 blob（行被删过）。
- 时间锚：`Status.plist` 的 `Date` 与 `Info.plist` 的 `Last Backup Date` 取较早者作为时间线上界，任何晚于它的记录都是伪造成本最低的那类错。

失败特征：

- `sqlite3 Manifest.db` 报 `file is not a database`：加密或损坏，先看文件大小是否落在数十 KB 到数 MB 的合理区间。
- `IsEncrypted` 为 `true` 但 `BackupKeyBag` 为空：包被重打过，密钥材料缺失，整条解密链不成立，只能做元数据侧结论。
- 根目录缺 `Info.plist`：只剩清单，别用 `Last Backup Date` 当锚，改用 `Status.plist` 的 `Date`。
- 存在 `Manifest.db-wal` 且比主库新：备份是增量复制的，行数要合并 WAL 之后再统计，否则会少掉最后一批写的行。

## 核心知识点

### 备份的三份元数据与加密前后的目录差异

备份根上的三份 plist 是加密状态下唯一还能读的元数据，任何解密失败时的兜底结论都只能从它们身上来。四者的分工如下，混用会直接写出"备份版本是 iOS 10.0"这类错结论。

| 文件 | 关键键 | 取证价值 |
| --- | --- | --- |
| `Info.plist` | `Device Name`、`Product Version`、`Product Type`、`Serial Number`、`IMEI`、`Last Backup Date`、`iTunes Version` | 设备身份与备份时间上界 |
| `Manifest.plist` | `IsEncrypted`、`BackupKeyBag`、`ManifestKey`、`Version`、`WasPasscodeSet`、`Lockdown`、`Applications` | 加密判定、密钥材料、系统版本、已装应用清单 |
| `Status.plist` | `BackupState`、`Date`、`IsFullBackup`、`SnapshotState`、`UUID` | 备份是否完成、是否全量、备份会话标识 |
| `Manifest.db` | `Files`、`Properties` | 唯一能把 `domain`/`relativePath` 映射到 `fileID` 的索引 |

`Manifest.plist` 的 `Version` 是**备份清单格式版本**（iOS 10 起的样本普遍是 `10.0`），设备真正的系统版本在 `Lockdown.ProductVersion`（例如 `17.4.1`）。把这两个当成同一个字段，是写时间线报告时最常见的事实性错误。

加密不改变目录布局，也不改 `fileID`，变的只有 blob 内容与 `Manifest.db` 自身：

- 未加密：`Manifest.db` 是明文 SQLite；每个 blob 就是原文件，`file` 能直接认出 JPEG、PDF、plist。
- 已加密：`Manifest.db` 是密文；每个 blob 是 AES 密文；三份 plist 仍明文。
- 长度判据：明文 blob 的大小等于清单里的 `Size`，密文 blob 的大小约等于 `Size + 16`（16 字节随机前缀块），这条路不需要 `IsEncrypted` 就能判加密。
- `KeychainDomain` 下的条目形态随版本变（可能是逐条 blob，也可能是单个 `keychain-backup.plist`），拿它的有无去判断备份完整性会误判。

域与路径形态（`relativePath` 不带前导 `/`，目录行也不带尾随 `/`）：

| domain | relativePath 形态 | 典型内容 |
| --- | --- | --- |
| `HomeDomain` | `Library/SMS/sms.db` | 短信库，`Library/AddressBook/AddressBook.sqlitedb` 联系人 |
| `HomeDomain` | `Library/DataUsage/DataUsage.sqlite` | 按进程统计的流量 |
| `HomeDomain` | `Library/Safari/History.db`、`Library/CallHistoryDB/CallHistory.storedata` | 浏览与通话，Cocoa 秒 |
| `CameraRollDomain` | `Media/DCIM/100APPLE/IMG_0001.JPG` | 相机原图，时间看 EXIF |
| `CameraRollDomain` | `Media/PhotoData/Photos.sqlite` | 相册索引与收藏 |
| `MediaDomain` | `Media/Recordings/20240101 120000.m4a` | 录音、图书、iTunes 媒体 |
| `MediaDomain` | `Library/SMS/Attachments/xx/xx/<guid>/<file>` | 短信附件，行没了文件常在 |
| `AppDomain-com.tencent.xin` | `Documents/<32hex>/DB/MM.sqlite` | 微信主库，`<32hex>` 由用户 uin 派生 |
| `AppDomainGroup-group.net.whatsapp.WhatsApp.shared` | `Message/msgstore.db` | WhatsApp 消息库 |
| `SysContainerDomain-*`、`SysSharedContainerDomain-*` | `Library/...` | 系统容器，iOS 17/18 上部分应用数据迁到这里 |
| `RootDomain`、`WirelessDomain`、`DatabaseDomain` | 系统域 | 偏好、无线、系统库 |

拼接时只有一个正确式子：`fileID = SHA1(domain + "-" + relativePath)`。多一个斜杠、少一个字符，fileID 就对不上，而工具通常只是"找不到该文件"，不会提示你算错了。

### Manifest.db 的 Files 表与 NSKeyedArchiver blob 解包

清单库只有两张表，`Files` 是主表，`Properties` 是少量键值（取用前先 `.schema Properties`，不要假设它的内容）。`Files` 的实际建表语句在各版本一致：

```sql
CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT,
                    relativePath TEXT, flags INTEGER, file BLOB);
```

四列的语义与坑：

- `fileID`：40 位小写十六进制，等于 `SHA1(domain + "-" + relativePath)`。这是**唯一**的寻址方式，磁盘上就放在 `<前两位>/<完整 40 位>`。
- `domain`：域名字符串，如 `HomeDomain`、`AppDomain-com.apple.mobilesafari`、`CameraRollDomain`。
- `relativePath`：域内相对路径，文件与目录都不带首尾斜杠。
- `flags`：`1` 文件、`2` 目录、`4` 符号链接。目录行的 `file` 为 `NULL`；符号链接的目标在 blob 的 `Target` 里。
- `file`：`bplist00` 头的 `NSKeyedArchiver` 归档，提供该文件的元数据（未加密备份里它是明文可读的，加密备份里它是**密文**，要先按 per-file key 解）。

一个可自查的例子：`HomeDomain` + `Library/SMS/sms.db` 的 SHA-1 应为 `3d0d7e5fb2ce288813306e4d4636395e047a3d28`，`HomeDomain` + `Library/AddressBook/AddressBook.sqlitedb` 应为 `31bb7ba8914766d4ba40d6dfb6113c8b614be442`。现场先用 `sha1sum` 复算这两条，能立刻排除"路径拼接错"这一整类问题。

blob 的结构是标准归档：`$archiver` 为 `NSKeyedArchiver`，`$top` 指向根对象，`$objects` 是扁平对象表，所有引用都是 `UID`。`MBFile` 对象上常见的键（不同 iOS 版本的键集略有出入，先打印再取）：

| 键 | 含义 | 备注 |
| --- | --- | --- |
| `Size` | 明文长度 | 目录行为 `NULL` |
| `ProtectionClass` | 保护类 1–11 | 决定用哪把类密钥解 `EncryptionKey` |
| `EncryptionKey` | 包装后的 per-file key | 40 字节，未加密备份为 `NULL` |
| `Digest` | 明文 SHA-1 | 解密后逐文件对账的硬判据 |
| `Mode`、`UserID`、`GroupID`、`InodeNumber` | 权限与属主 | 能回答"当时是谁写的" |
| `Birth`、`LastModified`、`LastStatusChange` | `NSDate` 归档对象 | 取 `NS.time` 才是 Cocoa 秒 |
| `Target` | 符号链接目标 | `flags=4` 才有 |

解包的最小实现（只读，`plistlib` 标准库即可）：

```python
import plistlib

def unarchive(blob: bytes) -> dict:
    pl = plistlib.loads(blob)
    objs = pl["$objects"]

    def deref(v):
        if isinstance(v, plistlib.UID):
            v = objs[v.data]
        if isinstance(v, dict) and "NS.time" in v:
            return v["NS.time"]
        return v

    root = objs[pl["$top"]["root"].data]
    return {k: deref(v) for k, v in root.items() if not k.startswith("$")}
```

取时间时最容易踩的坑是直接 `str(obj)`：`NSDate` 在归档里是 `{"$class": UID, "NS.time": <float>}`，不打散引用只会拿到一串 `UID(…)`，整张时间线表全是空值。

失败特征：

- blob 头不是 `bplist00`：说明拿到的是加密态，先去解 per-file key，别在这里解析。
- `file IS NULL` 且 `flags=1`：文件行存在但内容没被备份，属于裁剪，不是解析错误。
- `Size` 与实际解出长度不等：多半是 16 字节前缀块没丢或多丢，用 `Digest` 反查即可定位。
- 同一 `fileID` 出现两套 `domain`/`relativePath`：清单被拼过，先验证哪一套能复算出 `fileID`。

### keybag 解密链：口令、类密钥与 per-file key

`BackupKeyBag` 是 TLV 序列：每段是 4 字节 ASCII 标签、4 字节大端长度、再接该长度的值；整体外面还包一层 DER `30 82 xx xx`。跳过外层长度头之后按 TLV 走，第一条 `UUID` 记录是袋头，之后每条 `UUID` 开一个新的类条目。

| 记录 | 出现位置 | 语义与长度 |
| --- | --- | --- |
| `VERS` | 袋头 | 结构版本，4 字节 |
| `TYPE` | 袋头 | keybag 类型，备份样本常见 `1` |
| `UUID` | 每条 | 16 字节，出现即视为新条目开始 |
| `WRAP` | 袋头与类条目 | 位掩码：bit0 用设备 UID 包裹，bit1 用口令派生的 KEK 包裹 |
| `SALT` | 袋头 | 20 字节，PBKDF2 的盐 |
| `ITER` | 袋头 | 迭代次数，现场样本普遍 `10000` |
| `DPWT` | 袋头 | 默认保护类，备份里常见 `4` |
| `DPIC` | 袋头 | 默认保护类的迭代次数，常见 `10000` |
| `CLAS` | 类条目 | 保护类 1–11 |
| `KTYP` | 类条目 | 密钥类型，`0` 表示 AES |
| `WPKY` | 类条目 | 被包裹的密钥，40 字节（32 字节密钥 + 8 字节完整性校验） |

整条链是五步，每一步都能单独验：

1. 口令 → KEK：`PBKDF2-HMAC-SHA256(password, SALT, ITER, dkLen=32)`。
2. KEK → 类密钥：对每个 `WRAP & 2` 的类条目做 RFC 3394 AES Key Unwrap，输入是 `WPKY`，输出 32 字节，按 `CLAS` 存表。
3. 类密钥 → 清单密钥：`Manifest.plist` 的 `ManifestKey`（40 字节）用 `CLAS=4` 的类密钥 unwrap，得到 `Manifest.db` 的 AES-256 密钥。
4. 清单密钥 → per-file key：`Files.file` 里 `EncryptionKey`（40 字节）用该行 `ProtectionClass` 对应的类密钥 unwrap，得到 32 字节文件密钥。
5. per-file key → 明文：AES-256-CBC（IV 全 0），解出的前 16 字节是随机前缀块，丢掉后按 `Size` 截断。

```python
from cryptography.hazmat.primitives import hashes, keywrap
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def derive_kek(password: str, salt: bytes, iters: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=iters)
    return kdf.derive(password.encode("utf-8"))


def unwrap(kek: bytes, wpky: bytes) -> bytes:
    return keywrap.aes_key_unwrap(kek, wpky)


def cbc(key: bytes, data: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).decryptor()
    return d.update(data) + d.finalize()
```

注意 `iters` 要从 `ITER` 读出来，不能写死 `10000`：硬编码在绝大多数样本上"恰好能跑"，但一旦遇到改过参数的样本（题目常这么干）就整链失败，而且报错点会误导到口令上。

双源对账是判定"链是否正确"的唯一可靠办法，因为解密本身几乎不报错：

- `Manifest.plist` 侧：`Applications` 列出已安装应用的 bundle id 与版本，`Lockdown` 给出设备身份，`BackupKeyBag` 给出密钥材料。
- `Manifest.db` 侧：`select distinct domain from Files` 里应能对上 `AppDomain-<bundleid>`，差一两个属正常（卸载残留、系统应用不在清单里）。
- 硬判据三条：`PRAGMA integrity_check` 返回 `ok`；随机抽 20 个文件 `len == Size` 且 `SHA1(明文) == Digest`；清单内最大文件时间不晚于 `Last Backup Date`。

失败特征：

- unwrap 抛 `InvalidUnwrap` 或 "Incorrect padding"：口令错，或 `SALT`/`ITER` 解析错（把 4 字节长度当成小端读是经典错法）。
- 解出 32 字节但 `Manifest.db` 头不是 `SQLite format 3`：`ManifestKey` 用错了类，应固定用 `CLAS=4`。
- 抽样全对、个别文件错：该文件 `ProtectionClass` 落在 5–11，而脚本把类密钥表硬编码成了 1–4。
- 袋里只有 `WRAP=1` 的条目：密钥只被设备 UID 包裹，离机无解，只能改走设备侧或放弃解密。
- 解出的明文比 `Size` 大 16 字节：前缀块没丢，按 `Size` 截断再用 `Digest` 复核。

### DataUsage.sqlite：ZPROCESS 与 ZLIVEUSAGE 的关联

这是 Core Data 生成的库，表名带 `Z` 前缀，两个实体靠外键连起来：`ZPROCESS` 一行是一个进程，`ZLIVEUSAGE` 一行是一段网络活动。CTF 里它几乎只用来回答一个问题——"某个 app 在那个时刻是否活着并联网"。

| 表 | 关键列 | 说明 |
| --- | --- | --- |
| `ZPROCESS` | `Z_PK`、`ZTIMESTAMP`、`ZFIRSTTIMESTAMP`、`ZPROCNAME`、`ZBUNDLENAME` | `Z_PK` 是主键，`ZBUNDLENAME` 是 bundle id |
| `ZLIVEUSAGE` | `Z_PK`、`ZTIMESTAMP`、`ZWIFIIN`、`ZWIFIOUT`、`ZWWANIN`、`ZWWANOUT`、`ZPROCESS` | `ZPROCESS` 是指向 `ZPROCESS.Z_PK` 的外键 |

```sql
SELECT p.ZBUNDLENAME, p.ZPROCNAME, u.ZTIMESTAMP,
       u.ZWIFIIN + u.ZWIFIOUT AS wifi_bytes, u.ZWWANIN + u.ZWWANOUT AS cell_bytes
FROM ZLIVEUSAGE u JOIN ZPROCESS p ON p.Z_PK = u.ZPROCESS
WHERE p.ZBUNDLENAME LIKE '%whatsapp%'
ORDER BY u.ZTIMESTAMP;
```

时间列是 Cocoa 秒（2001 起），换算见下一节的统一表达式。列名不是稳定的：部分样本里 bundle id 列叫 `ZBUNDLEID`，`ZWIFIIN` 这一类流量列也可能缺；正确姿势是先 `PRAGMA table_info(ZPROCESS)` 取列名集合，再拼 SQL，而不是照抄别人的查询。

另外还有一份更老的 `netusage.sqlite`，表结构相近但语义不同（按接口计费），不要和 `DataUsage.sqlite` 混着 join。`DataUsage.sqlite` 的位置在 `HomeDomain` 的 `Library/DataUsage/DataUsage.sqlite`，加密备份里必须先解密才能打开。

失败特征：

- `no such table: ZLIVEUSAGE`：拿到的是 `netusage.sqlite`，或是被裁剪过的库。
- 查出的 `ZTIMESTAMP` 换算后在 1970 年：列其实是 Unix 秒，别套 Cocoa 偏移。
- `ZBUNDLENAME` 全空：这一段进程只记录了 `ZPROCNAME`，用进程名反查 bundle id（`AppDomain-<bundleid>` 与进程名往往同名）。
- 流量列全 0：iOS 对部分进程只记时间不记字节，别据此说"没联网"，改用 `ZPROCESS.ZFIRSTTIMESTAMP` 与短信时间交叉。

### sms.db 与 AddressBook：号码、联系人、短信的三向 join

短信库在 `HomeDomain` 的 `Library/SMS/sms.db`，是这套备份里结构最稳定、也最常被单独拎出来出题的一个库。它的关系是"三张主表 + 两张连接表"，把连接表当成主表查是新手最常犯的错——`message` 上没有 `chat_id`，会话归属只存在于 `chat_message_join`。

| 表 | 关键列 | 说明 |
| --- | --- | --- |
| `message` | `ROWID`、`guid`、`text`、`attributedBody`、`handle_id`、`service`、`date`、`date_read`、`is_from_me`、`is_read` | `date` 是 2001 起的纳秒 |
| `handle` | `ROWID`、`id`、`service`、`country` | `id` 是号码或 iMessage 邮箱 |
| `chat` | `ROWID`、`guid`、`chat_identifier`、`service_name`、`display_name`、`room_name` | 群聊 `chat_identifier` 形如 `chat123456789` |
| `chat_message_join` | `chat_id`、`message_id`、`message_date` | 会话与消息的多对多 |
| `chat_handle_join` | `chat_id`、`handle_id` | 群成员，`display_name` 为空时靠它 |
| `attachment` | `ROWID`、`guid`、`filename`、`uti`、`mime_type`、`transfer_state` | `filename` 以 `~/Library/SMS/Attachments/` 开头 |
| `message_attachment_join` | `message_id`、`attachment_id` | 消息与附件的连接 |

```sql
SELECT datetime(m.date / 1000000000 + 978307200, 'unixepoch') AS ts_utc,
       m.is_from_me, h.id AS peer, c.chat_identifier, c.display_name,
       COALESCE(m.text, '') AS body
FROM message m
LEFT JOIN handle h ON h.ROWID = m.handle_id
LEFT JOIN chat_message_join j ON j.message_id = m.ROWID
LEFT JOIN chat c ON c.ROWID = j.chat_id
ORDER BY m.date;
```

`text` 在 iOS 16 之后经常是 `NULL`，正文改存 `attributedBody`（`NSArchiver` 归档的 `NSAttributedString`）。它不是 SQLite 能直接查的字段，CTF 里用可打印串启发式就够：把 blob 按 UTF-16LE 扫一遍，正文通常出现在 `NSString` 附近的连续可打印段里。判据是长度——`length(attributedBody) > 0` 而 `text IS NULL` 时不要写"该消息无内容"。

联系人库在 `HomeDomain` 的 `Library/AddressBook/AddressBook.sqlitedb`，三张表就够：

| 表 | 关键列 | 说明 |
| --- | --- | --- |
| `ABPerson` | `ROWID`、`First`、`Last`、`Middle`、`Organization`、`CreationDate`、`ModificationDate` | 时间列是 Cocoa 秒 |
| `ABMultiValue` | `UID`、`record_id`、`property`、`identifier`、`value` | `record_id` 指向 `ABPerson.ROWID` |
| `ABMultiValueLabel` | `ROWID`、`value` | 标签文本（手机、住宅等） |

`ABMultiValue.property` 是属性类型编号，常见取值 `3` 为电话、`4` 为邮箱；不同版本可能追加类型，先 `select distinct property from ABMultiValue` 确认再过滤。

跨库 join 的难点全在号码格式：`handle.id` 可能是 `+8613800138000`、`13800138000`、`138 0013 8000`，`ABMultiValue.value` 又是另一套写法。稳妥做法是双侧都归一化成纯数字，再按后 9 位匹配：

```sql
ATTACH 'AddressBook.sqlitedb' AS ab;
SELECT ab.ABPerson.First || ab.ABPerson.Last AS name,
       ab.ABMultiValue.value AS tel,
       COUNT(m.ROWID) AS msg_count,
       datetime(MAX(m.date) / 1000000000 + 978307200, 'unixepoch') AS last_utc
FROM ab.ABPerson
JOIN ab.ABMultiValue ON ab.ABMultiValue.record_id = ab.ABPerson.ROWID
LEFT JOIN message m ON substr(REPLACE(REPLACE(REPLACE(
         (SELECT id FROM handle WHERE ROWID = m.handle_id), '+', ''), ' ', ''), '-', ''), -9)
       = substr(REPLACE(REPLACE(REPLACE(ab.ABMultiValue.value, '+', ''), ' ', ''), '-', ''), -9)
WHERE ab.ABMultiValue.property = 3
GROUP BY ab.ABPerson.ROWID, ab.ABMultiValue.value
ORDER BY msg_count DESC;
```

失败特征：

- 结果行数远大于联系人数的平方：一个联系人多个号码、一条消息又挂多个 `chat_message_join` 行，用 `DISTINCT m.ROWID` 计数。
- 所有 `name` 为空：匹配到了 `handle` 但 `ABMultiValue.property` 不是 `3`（或是 `null`），改查 `property` 分布。
- 同一号码出现两条联系人：旧记录未删干净，按 `ABPerson.ModificationDate` 取最新。
- `message.date` 与 `chat_message_join.message_date` 不一致：库被改过，这是"伪造聊天记录"题的硬证据。

### 已删短信与记录的恢复面：freelist、WAL、孤儿 blob

删除在 SQLite 里是"标记页可复用"，在备份里是"行没了但 blob 还在"，两条路要分开打。判据先摆出来：`PRAGMA freelist_count` 大于 0 说明有可回收页，`-wal` 非空说明有未 checkpoint 的帧，`Files` 行数与磁盘 blob 数不等说明备份层有残留。

```bash
sqlite3 sms.db "PRAGMA page_size; PRAGMA page_count; PRAGMA freelist_count;"
cp sms.db /tmp/w.db && sqlite3 /tmp/w.db ".recover" > /tmp/recover.sql
grep -c "lost_and_found" /tmp/recover.sql
```

`.recover` 会把 freelist 页与页内未分配空间里的旧 cell 捞出来，落到 `lost_and_found` 表；它不做 WAL 合并，所以副本必须把 `-wal`、`-shm` 一起拷过去，先 `PRAGMA wal_checkpoint(TRUNCATE)` 再 `.recover`。WAL 的结构足够手工解析：32 字节头（offset 8 是页大小，16 与 20 是 salt-1、salt-2，24 与 28 是校验和），之后每帧是 24 字节帧头（页号、commit 后的库页数、salt-1、salt-2、两个校验和）加一页数据，帧头里页号非 0 就代表这一页在事务中的新镜像。

`sqlite_sequence` 只在带 `AUTOINCREMENT` 的表上存在，`sms.db` 多数版本没有这张表，拿它当"删除上限"的证据会直接推错。有这张表的库（自建聊天库常见）里，`seq` 大于现存 `MAX(ROWID)` 就是硬删除证据；没有时用 `freelist_count` 与 WAL 帧替代，别硬编。

备份层的三种残留，价值从高到低：

- 孤儿 blob：磁盘上有 `<前两位>/<40hex>`，但 `Files` 里查不到该 `fileID`。行被删了、文件还在，只能靠内容指纹认领（JPEG 的 EXIF、SQLite 头里的表名、plist 的键名）。
- 有行无 blob：清单被裁剪，属于"证据被拿走"而非"被删除"，结论要写成"缺失"而不是"不存在"。
- 附件残留：`attachment.filename` 里的 `~/Library/SMS/Attachments/xx/xx/<guid>/<file>` 对应 `MediaDomain` 下同路径，消息行没了、图片还在是常态，用 `guid` 目录名把时间反推回去。

失败特征：

- `.recover` 输出为空且 `freelist_count` 为 0：没有删除面，别为了凑结论去过度解读页内字节。
- 页内扫到的旧行 `ROWID` 与现存行冲突：页被复用过，旧数据的可信度低于 WAL 帧。
- 库开启了 `secure_delete`（选项在 `PRAGMA` 里可见）：删除时页内被清零，只剩 WAL 与备份层可查。
- `-wal` 存在但 salt 与主库不一致：WAL 属于另一个库版本，合并会得到错乱结果，先比对 `PRAGMA journal_mode` 与文件 mtime。

### 四种 epoch 的判定与时间线合并

iOS 生态里同时存在四套时间基准，全都以 UTC 计，但起点与单位不同。先把 2024-01-01T00:00:00Z 在四套体系里的样值记住，现场一眼就能归类：

| 体系 | 起点 | 单位 | 2024-01-01 的样值 | 典型列 |
| --- | --- | --- | --- | --- |
| Unix 秒 | 1970-01-01 | 秒 | `1704067200` | 自建库、日志导出 |
| Unix 毫秒 | 1970-01-01 | 毫秒 | `1704067200000` | JS 侧导出、跨平台库 |
| Cocoa / Mac absolute | 2001-01-01 | 秒 | `725760000` | `DataUsage.ZTIMESTAMP`、`History.db.visit_time`、`ABPerson.CreationDate` |
| Cocoa 纳秒 | 2001-01-01 | 纳秒 | `725760000000000000` | `sms.db` 的 `message.date`、`date_read` |
| WebKit / FILETIME | 1601-01-01 | 微秒 | `13348540800000000` | WebKit 缓存、Windows 侧产物 |

```sql
SELECT datetime(1704067200, 'unixepoch')                                AS unix_s,
       datetime(1704067200000 / 1000, 'unixepoch')                      AS unix_ms,
       datetime(725760000 + 978307200, 'unixepoch')                     AS cocoa_s,
       datetime(725760000000000000 / 1000000000 + 978307200, 'unixepoch') AS sms_ns,
       datetime(13348540800000000 / 1000000 - 11644473600, 'unixepoch') AS webkit_us;
```

五列都应输出 `2024-01-01 00:00:00`，把这条查询留在手边当基准，比记公式可靠。判定一个陌生列走四步：看位数（10 位 Unix 秒、13 位毫秒、16 位微秒、18–19 位纳秒）；看同表兄弟列（`message.date` 与 `message.date_read` 单位必然一致）；看边界（iPhone 用户数据不可能早于 2007 年，也不可能晚于 `Last Backup Date`）；最后才看列名语义。9 位是唯一的歧义区——Cocoa 的 2024 年是 7.26e8，Unix 的 1995 年是 7.9e8——用边界一卡就归位。

合并时间线时统一转 UTC ISO8601 再排序，输出至少四列：`ts_utc`、`source`（哪个库哪张表）、`subject`（号码/路径/bundle id）、`detail`。SQLite 的 `datetime()` 默认就是 UTC，一旦写成 `'localtime'` 就会随取证机时区漂移 8 小时，这个偏移在跨源对比里足以把"同一次事件"拆成两次。

失败特征：

- 时间线里出现 `1992-12-31`：把 Cocoa 秒当 Unix 秒用了，差 31 年。
- 出现 `2055-01-01`：把 Unix 秒当 Cocoa 秒又加了 978307200，差 31 年，方向相反。
- `datetime()` 返回 `NULL`：纳秒被当秒喂进去，超出 SQLite 可表示范围，除 `1e9` 再算。
- 所有时间都差整 8 小时：某一步用了 `localtime`，或 Python 侧用了本地 `datetime.fromtimestamp`。
- 同一事件在三个源里差出几分钟且方向一致：其中一源记的是"计划/投递时间"（如 `date_delivered`），不是发生时间。

### 时效性：当前版本窗口与失效分层

| 档位 | 年份与版本锚点 | 结论 |
| --- | --- | --- |
| 仍然成立 | 2016–2025，iOS 10–18 | `Files(fileID, domain, relativePath, flags, file)` 与 `fileID = SHA1(domain + "-" + relativePath)` 未变；`Manifest.plist` 的 `Version` 仍是 `10.0`；加密备份里三份 plist 仍明文 |
| 仍然成立 | 2016–2026，iOS 10–18 | 备份 keybag 仍是 PBKDF2-SHA256 + `ITER`（样本普遍 10000）+ RFC 3394 包裹；`ManifestKey` 仍固定用 `CLAS=4` 解 |
| 条件可用 | 2022–2025，iOS 16–18 | `message.text` 可能为 `NULL`，正文进 `attributedBody`；`DataUsage.sqlite` 的 bundle 列在 `ZBUNDLENAME` 与 `ZBUNDLEID` 之间摇摆，必须先 `PRAGMA table_info` |
| 条件可用 | 2023 年起 | 口令是硬门槛：`IsEncrypted` 为真且缺 `ManifestKey`/`BackupKeyBag` 的包一律判"不可解"，只能出元数据侧结论 |
| 窗口收窄 | 2023–2025，iOS 17/18 | 部分应用数据迁到 `SysContainerDomain-*`、`SysSharedContainerDomain-*`，按 `AppDomain-` 前缀找微信/WhatsApp 会漏，要按 bundle id 全库 `LIKE` |
| 窗口收窄 | 2019–2025，macOS 10.15+ / Windows 10+ | 备份宿主路径三套并存：`~/Library/Application Support/MobileSync/Backup`、`%APPDATA%\Apple Computer\MobileSync\Backup`、MS Store 版 iTunes 的 `%USERPROFILE%\Apple\MobileSync\Backup` |
| 已失效 | 2016 年及以前，iOS ≤9 | `Manifest.mbdb` 平铺 40 位文件名的格式不再产生，本文所有 `Manifest.db` 的 SQL 在那种包上全部不适用 |
| 仅历史题 | 2013–2018 | 依赖明文 `keychain-backup.plist` 的 keychain dump 流程，以及 32 位时代的旧版 `DataUsage.sqlite` 列集 |

版本窗口的判断原则只有一条：**以现场 `PRAGMA table_info` 与 `Manifest.plist` 的 `Version` 为准，不以本文的年份为准**。遇到晚于本文写就窗口的样本，先跑探测查询再决定用哪套列名。

## 攻击链与解题流程

下面六步是一条完整链，每步都给出"做到什么算成功"和"怎么确认失败"。CTF 里真正扣分的不是不会解，而是把"解不出来"写成"不存在"。

### Step 1：判定备份形态、版本与加密状态

**目的**：确定这是 iOS 10+ 的 `Manifest.db` 备份还是 iOS 9- 的 `Manifest.mbdb` 备份，是否加密，清单是否完整。这一步决定后面所有命令，做错等于白跑。

**命令**：

```bash
B=/cases/ios/00008101-000A1B2C3D4E5F60
ls -la "$B"
xxd -l 16 "$B/Manifest.db" 2>/dev/null || echo "no Manifest.db"
python3 - "$B" <<'PY'
import plistlib, sys, pathlib
b = pathlib.Path(sys.argv[1])
m = plistlib.loads((b / "Manifest.plist").read_bytes())
print(m.get("IsEncrypted"), m.get("Version"),
      m.get("Lockdown", {}).get("ProductVersion"),
      len(m.get("BackupKeyBag") or b""), len(m.get("ManifestKey") or b""))
PY
```

**失败分支**：

- 输出 `no Manifest.db` 且根目录有 `Manifest.mbdb`：切 iOS 9- 流程，本文的 SQL 全部作废，改用 mbdb 记录解析。
- `sqlite3` 报 `file is not a database`：加密包，进 Step 2；不要试图用 `strings` 从密文里捞路径。
- `IsEncrypted` 为 `true` 但 `BackupKeyBag` 长度为 0：包被重打，密钥材料缺失，直接判定"不可解"。
- `Files` 行数远大于磁盘 blob 数：清单被裁剪，后续所有"某文件不存在"的结论都要降级为"未备份"。

### Step 2：从口令解出类密钥并落表

**目的**：把 `BackupKeyBag` 解析成 `CLAS → 32 字节类密钥` 的映射，为 `ManifestKey` 与每个文件的 `EncryptionKey` 提供解包材料。

**命令**：

```python
bag = parse_keybag(manifest["BackupKeyBag"])
head, classes = bag[0], bag[1:]
kek = derive_kek(password, head["SALT"], int.from_bytes(head["ITER"], "big"))
keys = {}
for e in classes:
    if int.from_bytes(e.get("WRAP", b"\x00"), "big") & 2:
        keys[int.from_bytes(e["CLAS"], "big")] = unwrap(kek, e["WPKY"])
print(sorted(keys), len(keys[4]))
```

**失败分支**：

- `InvalidUnwrap`：口令错，或 `ITER`/`SALT` 读成了小端、读错了偏移。
- 解出的类密钥表只有 `CLAS` 1、2、3 而没有 4：这个包的清单密钥无法解，`Manifest.db` 打不开，退到元数据侧。
- 解出的密钥长度不是 32：`WPKY` 截断（应 40 字节）或 keybag 里混入了非 AES 条目（`KTYP != 0`）。
- 口令来源不明：先试题面给的字符串、设备名、`Lockdown.DeviceName` 的变体，再考虑爆破；不要假设"空口令"。

### Step 3：解密 Manifest.db 并做行与 blob 的双向对账

**目的**：得到可查询的清单，并确认解密链正确。对账是唯一能证明"解对了"的步骤，因为解密本身几乎不报错。

**命令**：

```bash
python3 decrypt_manifest.py "$B" > /tmp/Manifest.dec.db
head -c 16 /tmp/Manifest.dec.db
sqlite3 /tmp/Manifest.dec.db "PRAGMA integrity_check; select count(*) from Files;"
sqlite3 /tmp/Manifest.dec.db "select count(*) from Files" 
find "$B" -mindepth 2 -maxdepth 2 -type f | wc -l
```

**失败分支**：

- 头 16 字节不是 `SQLite format 3`：`ManifestKey` 用错类（应 `CLAS=4`）或口令错，回 Step 2 复核。
- `integrity_check` 不返回 `ok`：CBC 分块处理错（多块时 IV 递增实现写错），或密文被截断。
- 两份计数差值为正：有行无 blob，备份被裁剪；为负：孤儿 blob，行被删过。
- 抽样文件 `SHA1` 与 `Digest` 不符：`ProtectionClass` 到类密钥的映射错，检查是否把 `CLAS` 当成了行号。

### Step 4：按域导出目标库与附件

**目的**：把 `sms.db`、`AddressBook.sqlitedb`、`DataUsage.sqlite`、附件等真正要分析的文件从备份里取出来并解密成可打开的文件。

**命令**：

```bash
sqlite3 /tmp/Manifest.dec.db -separator '|' \
  "select fileID, domain, relativePath from Files
   where relativePath like '%SMS/sms.db' or relativePath like '%AddressBook.sqlitedb'
      or relativePath like '%DataUsage.sqlite';"
python3 export_by_domain.py "$B" /tmp/Manifest.dec.db /out HomeDomain MediaDomain
file /out/HomeDomain/Library/SMS/sms.db
```

**失败分支**：

- `file` 认不出类型：用了错类密钥，或输出里带着 16 字节前缀块，按 `Size` 截断重试。
- 导出的 SQLite 打开报 `malformed`：解密长度算错（少解了尾块），用 `PRAGMA page_count * page_size` 与文件大小对账。
- 附件路径找不到：`attachment.filename` 的 `~/` 没映射成 `MediaDomain` 相对路径，替换后重试。
- 目标域整个为空：iOS 17/18 上数据可能在 `SysContainerDomain-*`，按 bundle id 全库 `LIKE` 再找一次。

### Step 5：跨库 join 还原号码、联系人、短信

**目的**：把"谁、在什么时间、给谁、发了什么"落成一张可引用的事实表，这是绝大多数 iOS 取证题的最终答案形态。

**命令**：

```bash
sqlite3 /out/HomeDomain/Library/SMS/sms.db <<'SQL'
ATTACH '/out/HomeDomain/Library/AddressBook/AddressBook.sqlitedb' AS ab;
SELECT datetime(m.date / 1000000000 + 978307200, 'unixepoch') AS ts,
       h.id, c.chat_identifier, m.is_from_me, substr(COALESCE(m.text,''), 1, 40)
FROM message m
LEFT JOIN handle h ON h.ROWID = m.handle_id
LEFT JOIN chat_message_join j ON j.message_id = m.ROWID
LEFT JOIN chat c ON c.ROWID = j.chat_id
ORDER BY m.date LIMIT 20;
SQL
```

**失败分支**：

- 正文全空：`text` 为 `NULL`，改从 `attributedBody` 提串，别写"内容被删"。
- 联系人对不上：号码未归一化，双侧都去 `+`、空格、横线后按后 9 位比。
- 群聊没有名字：`chat.display_name` 为空，用 `chat_handle_join` 取成员列表拼出来。
- 时间重复或缺失：同一 `message_id` 有多条 `chat_message_join`，用 `DISTINCT` 收敛。

### Step 6：已删恢复、时间线合并与结论证伪

**目的**：把"删除过什么"和"事件顺序"变成可证伪的结论，并主动找反证——CTF 判分看的是证据链自洽，不是结论惊悚。

**命令**：

```bash
cp sms.db /tmp/w.db && cp sms.db-wal /tmp/w.db-wal 2>/dev/null
sqlite3 /tmp/w.db "PRAGMA wal_checkpoint(TRUNCATE);" && sqlite3 /tmp/w.db ".recover" > /tmp/rec.sql
sqlite3 /tmp/Manifest.dec.db "select max(relativePath) from Files" 
python3 ios_timeline.py sms.db AddressBook.sqlitedb DataUsage.sqlite | sort | head -50
```

**失败分支**：

- `.recover` 无 `lost_and_found` 且 `freelist_count=0`：无删除面，结论只能写"未发现删除痕迹"。
- 时间线出现晚于 `Last Backup Date` 的记录：epoch 判错（最常见）或记录被伪造，先回上一节核对量级。
- 两个源对同一事件给出矛盾时间：保留两源原始值并在报告里标注冲突，别取平均。
- 关键文件只有行没有 blob：写明"清单存在、内容未备份"，不要写成"文件曾被删除"。

## 常见变体与绕过

- **只剩 Manifest.db 的"清单题"**：没有 plist、没有 blob，只能回答"装了什么、有哪些域、哪些路径"。把 `Files` 当目录树查：先 `select domain, count(*) group by domain` 看分布，再对可疑域 `like '%keyword%'` 定位。｜判据：清单里存在不等于内容可取证，报告必须分两层写。
- **fileID 与内容不自洽**：行在但 `SHA1(domain + "-" + relativePath) != fileID`，常见于"删除某条记录"的伪造题。全表复算后拉出不自洽行，再对 `Properties` 与 blob 的 `Size`/`Digest`。｜判据：改行的人通常只改 `relativePath` 忘了 `fileID`，这恰好是最硬的证据。
- **加密备份 + 口令藏在别处**：`IsEncrypted` 为真但题面只给截图、聊天记录或设备名。按 `Lockdown.DeviceName`、`SerialNumber` 后几位、题面串的大小写与全角变体建字典，PBKDF2 只有 10000 轮，本地几十万候选是分钟级。｜判据：口令对了 unwrap 不报错且解出的 `Manifest.db` 头是 `SQLite format 3`。
- **iOS 9 的 Manifest.mbdb 老包**：根目录平铺 40 位文件名、清单是 `mbdb` 开头的二进制。按记录结构解：magic、版本、逐条 `domain`/`path`/`linkTarget`/`dataHash`/`mode`。｜判据：没有 `xx/` 子目录就能一眼分代，别拿 `Manifest.db` 的 SQL 往上套。

- **只给 sms.db 单库**：没有备份上下文就自己造边界，`MIN(date)` 当"开始使用"、`MAX(date)` 当"最后一条"。先 `PRAGMA table_info(message)` 确认列集（是否带 `attributedBody`），再判 epoch，最后 join。｜判据：`handle.id` 格式不统一时，归一化失败会让你误判"没有对应联系人"。
- **第三方 IM 落在 AppDomainGroup 或 SysContainerDomain**：WhatsApp 的 `msgstore.db` 在 `AppDomainGroup-group.net.whatsapp.WhatsApp.shared` 的 `Message/`，微信在 `AppDomain-com.tencent.xin` 的 `Documents/<32hex>/DB/`，iOS 17/18 上部分数据改落 `SysContainerDomain-*`。用 `select distinct domain from Files where domain like '%whatsapp%' or domain like '%tencent%'` 定位，别按前缀猜。｜判据：域名字符串里带 bundle id 或 group id，能直接对回应用。
- **照片与附件题**：`CameraRollDomain` 的 `Media/DCIM/100APPLE/IMG_xxxx.JPG` 是原图，`Media/PhotoData/Photos.sqlite` 是相册索引，`MediaDomain` 的 `Library/SMS/Attachments/` 是短信附件。三处交叉：EXIF 拍摄时间、`Photos.sqlite` 入库时间、`Manifest.db` 的 `LastModified`。｜判据：三者差几秒正常，差几小时说明图片是另存进来的。
- **用 DataUsage 证明"案发时在线"**：`ZLIVEUSAGE.ZTIMESTAMP` 是会话起点、`ZPROCESS.ZFIRSTTIMESTAMP` 是进程首次出现，换算 UTC 后与短信/通话对齐。｜判据：流量列全 0 也可能有会话记录，不能只按字节数判"没联网"。

- **重打包导致的时间倒挂**：`Status.plist.Date` 晚于清单最大文件时间，或 `Last Backup Date` 早于清单记录。把四个锚点列一行比对：`Status.Date`、`Last Backup Date`、`Manifest` 内最大 `LastModified`、备份目录 mtime。｜判据：任何"内容时间晚于备份时间"都指向重打包或伪造，不是时钟漂移。
- **只有 Manifest.plist，没有 blob**：只能做身份与版本，`Lockdown` 给机型/序列号/`ProductVersion`，`Applications` 给安装清单，`WasPasscodeSet` 给锁屏密码状态，与题面其他线索（截图状态栏、Wi-Fi 名）对齐。｜判据：没有 `Manifest.db` 就无法证明任何文件被删，结论必须收在设备层面。
- **单独给出 -wal 与 -shm**：主库旧、WAL 里有最后一批写。放同目录先 `PRAGMA wal_checkpoint(TRUNCATE)` 再查；`-shm` 只是索引，不承载数据。｜判据：WAL 头 offset 8 的页大小必须等于主库 `PRAGMA page_size`，salt 不一致说明 WAL 属于另一个库版本。
- **多设备、多备份混放**：一个 `Backup/` 下多个 UDID，或同设备多份备份。按 `Info.plist` 的 `Last Backup Date` 排序取最接近案件时间的一份，用 `Manifest.plist` 的 `Lockdown.UniqueDeviceID` 与目录名对齐。｜判据：目录名与 `UniqueDeviceID` 不一致的包是手工改名的，优先信 plist。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `sqlite3` CLI | 查 `Files`、`message`，`.recover` 捞删除行 | 只读打开用 `file:...?mode=ro` |
| Python `cryptography` | PBKDF2、AES-KW、AES-CBC | `keywrap.aes_key_unwrap` 即 RFC 3394 |
| `iphone_backup_decrypt` | 整包解密并按域导出 | 需口令，按 `ManifestKey` 走 |
| `iOSbackup` | 备份遍历、按域/按文件导出 | 适合批量导出后二次分析 |
| `libimobiledevice` | `idevicebackup2`/`ideviceinfo` 从设备取新备份 | 取证时优先拿原始包而非二手包 |
| `iLEAPP` | 现成 artifacts 报告（短信、DataUsage 等） | 交叉验证自己写的 SQL |
| `APOLLO` / mac4n6 模块 | 定点 SQL，可直接改成只读查询 | 模块即 SQL 文本，便于审计 |
| `undark` | freelist 页级恢复 | 补 `.recover` 覆盖不到的场景 |
| `plaso` / `log2timeline` | 多源时间线合并 | 输出可排序的超时间线 |
| `exiftool` | 照片与附件 EXIF | 与 `Photos.sqlite` 交叉 |
| `hashcat` | 备份口令爆破 | 模式编号以当前版本 `--example-hashes` 为准 |
| `xxd` / 010 Editor | 字节级核对（头、TLV、帧头） | 判"解没解对"最快的手段 |

不依赖工具的核对只要四条命令：`xxd -l 16 Manifest.db` 看头是不是 `SQLite format 3`；`sqlite3 'file:Manifest.db?mode=ro' "select count(*), count(distinct domain) from Files;"` 看行数与域数；`find . -mindepth 2 -maxdepth 2 -type f | wc -l` 数磁盘 blob；`sqlite3 'file:sms.db?mode=ro' "select min(date), max(date) from message;"` 定时间边界。

只读巡检脚本（不联网、不写目标、只读打开）：

```python
#!/usr/bin/env python3
"""ios_backup_triage.py — 只读巡检：加密状态、清单完整性与 fileID 自洽性。"""
import hashlib
import plistlib
import sqlite3
import sys
from pathlib import Path


def load(path):
    try:
        return plistlib.loads(path.read_bytes())
    except Exception as exc:
        return {"error": str(exc)}


def main(bdir):
    b = Path(bdir)
    if not b.is_dir():
        print(f"not a directory: {b}")
        return 2
    for name in ("Info.plist", "Manifest.plist", "Status.plist"):
        d = load(b / name) if (b / name).exists() else {}
        print(f"{name}: keys={len(d)}")
    man = load(b / "Manifest.plist")
    kb = man.get("BackupKeyBag") or b""
    print(f"encrypted={man.get('IsEncrypted')} keybag={len(kb)} "
          f"manifest_key={len(man.get('ManifestKey') or b'')}")
    db = b / "Manifest.db"
    if not db.exists():
        print("no Manifest.db: maybe a Manifest.mbdb (iOS 9) backup")
        return 0
    if not db.read_bytes()[:16].startswith(b"SQLite format 3"):
        print("Manifest.db is encrypted: need passphrase")
        return 0
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = con.execute("select fileID, domain, relativePath, flags from Files")
    total = bad = missing = 0
    for fid, dom, rp, flags in rows:
        total += 1
        if hashlib.sha1(f"{dom}-{rp}".encode()).hexdigest() != fid:
            bad += 1
        if flags == 1 and not (b / fid[:2] / fid).exists():
            missing += 1
    print(f"files={total} fileID_mismatch={bad} rows_without_blob={missing}")
    blobs = sum(1 for p in b.iterdir() if p.is_dir() and len(p.name) == 2
                for _ in p.iterdir())
    print(f"blobs_on_disk={blobs} orphan_blobs={blobs - (total - missing)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
```

时间线脚本（三库联合，全部 UTC，只读）：

```python
#!/usr/bin/env python3
"""ios_timeline.py — 只读：sms.db + AddressBook + DataUsage 归一成 UTC 时间线。

用法：python ios_timeline.py sms.db AddressBook.sqlitedb DataUsage.sqlite
"""
import sqlite3
import sys
from datetime import datetime, timezone

COCOA = 978307200


def ro(path):
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def utc(value, unit="s"):
    if not value:
        return "-"
    scale = {"s": 1, "ms": 1e3, "ns": 1e9}[unit]
    moment = datetime.fromtimestamp(value / scale + COCOA, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def rows(con, sql):
    try:
        return con.execute(sql).fetchall()
    except sqlite3.Error as exc:
        print(f"skip: {exc}", file=sys.stderr)
        return []


def main(sms, addrbook, datausage):
    con = ro(sms)
    for rid, peer, chat, mine, date in rows(con, """
            select m.ROWID, h.id, c.chat_identifier, m.is_from_me, m.date
            from message m
            left join handle h on h.ROWID = m.handle_id
            left join chat_message_join j on j.message_id = m.ROWID
            left join chat c on c.ROWID = j.chat_id
            order by m.date"""):
        print(f"{utc(date, 'ns')} msg#{rid} from_me={mine} peer={peer} chat={chat}")
    con2 = ro(addrbook)
    for rid, first, last, tel in rows(con2, """
            select p.ROWID, p.First, p.Last, v.value
            from ABPerson p join ABMultiValue v on v.record_id = p.ROWID
            where v.property = 3"""):
        print(f"contact#{rid} {first or ''} {last or ''} tel={tel}")
    con3 = ro(datausage)
    cols = {r[1] for r in rows(con3, "PRAGMA table_info(ZPROCESS)")}
    bundle = "ZBUNDLENAME" if "ZBUNDLENAME" in cols else "ZBUNDLEID"
    for proc, bnd, stamp in rows(con3, f"""
            select p.ZPROCNAME, p.{bundle}, u.ZTIMESTAMP
            from ZLIVEUSAGE u join ZPROCESS p on p.Z_PK = u.ZPROCESS
            order by u.ZTIMESTAMP"""):
        print(f"{utc(stamp)} usage {bnd} proc={proc}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| `sqlite3 Manifest.db` 报 `file is not a database` | 加密备份的清单是密文 | `xxd -l 16` 看头是否 `SQLite format 3`；再比 `IsEncrypted` |
| 抽样文件 `SHA1` 与 `Digest` 不符 | `ProtectionClass` 映射到类密钥时错位 | 打印该行 `ProtectionClass` 与 keybag 的 `CLAS` 集合 |
| 短信正文全空 | iOS 16+ 正文在 `attributedBody` | `select length(text), length(attributedBody)` 看哪列非空 |
| 联系人与号码 join 不上 | `handle.id` 带 `+`、空格、括号 | `select distinct id from handle limit 20` 观察格式后归一化 |
| 时间线出现 `1992-12-31` | Cocoa 秒被当 Unix 秒 | 用 2024-01-01 的四个基准值比对量级 |
| 时间线出现 `2055-01-01` | Unix 秒被当 Cocoa 秒并加了偏移 | 同上，反向验证 |
| `datetime()` 返回 `NULL` | 纳秒/微秒被当秒，超出范围 | 先除 `1e9` 或 `1e6` 再换算 |
| `.recover` 没有 `lost_and_found` | 没有 freelist，页已被复用 | `PRAGMA freelist_count` 与 `page_count` 比值 |
| 附件 `filename` 指向的路径不存在 | `~/` 没映射成 `MediaDomain` 相对路径 | 把 `~/` 替换空串后到 `MediaDomain` 下找 |
| 微信/WhatsApp 的库找不到 | 域已迁到 `SysContainerDomain-*` | `select distinct domain from Files where domain like '%tencent%'` |

## 进阶方向

- 把 `Manifest.db` 的 `LastModified`、`Birth`、`LastStatusChange` 三个字段当作一份独立的**文件级时间线**，与短信、通话、流量三条事件线做三层对齐。很多题目的答案不在任何单个库里，而在"某个文件在案发前后被创建"这个事实里。
- `ProtectionClass` 与 Data Protection 的完整映射（ClassA–ClassD 及 5–11 的备份变体）值得单独吃透：它决定"锁屏状态下哪些文件本来就不该能读"，是判断备份是否为"解锁后全量"的关键，细节见 `knowledge/mobile-ios-data-protection.md`；同一层的结构化存储（`Photos.sqlite` 的收藏与隐藏、`Calendar.sqlitedb` 的参与人、`CallHistory.storedata` 的 `ZCALLTYPE`）能把孤立的一条消息变成有上下文的场景。
- 反取证方向（`VACUUM`、`secure_delete`、手工删 `-wal`、只备份部分域、同时改 `fileID` 与 `relativePath`）每一种都有对应的残留判据，适合整理成"删得干不干净"的检查表；跨设备关联（同一 iCloud 账号下多份备份的 `Lockdown.UniqueDeviceID`、Wi-Fi 名、`Applications` 版本）能拼出"人—设备—账号"的图；最后把 Step 1–6 固化成一条流水线输出 JSON，用同一份 schema 做回归测试。

## 参考来源

1. Apple Platform Security Guide：Data Protection 与备份加密章节 — https://support.apple.com/guide/security/welcome/web（访问于 2026-12-14）
2. NIST SP 800-101 Rev.1：Guidelines on Mobile Device Forensics — https://csrc.nist.gov/pubs/sp/800/101/r1/final（访问于 2026-12-14）
3. SQLite 官方文档：Date And Time Functions — https://sqlite.org/lang_datefunc.html（访问于 2026-12-14）
4. SQLite 官方文档：Database File Format（含 WAL 帧结构） — https://sqlite.org/fileformat2.html（访问于 2026-12-14）
5. SQLite 官方文档：Command-Line Shell 的 `.recover` — https://sqlite.org/cli.html（访问于 2026-12-14）
6. RFC 3394：Advanced Encryption Standard (AES) Key Wrap Algorithm — https://www.rfc-editor.org/rfc/rfc3394（访问于 2026-12-14）
7. libimobiledevice：跨平台 iOS 设备通信库 — https://github.com/libimobiledevice/libimobiledevice（访问于 2026-12-14）
8. iphone_backup_decrypt：加密备份解密实现 — https://github.com/jsharkey13/iphone_backup_decrypt（访问于 2026-12-14）
9. Python 标准库：plistlib（`NSKeyedArchiver` blob 解析） — https://docs.python.org/3/library/plistlib.html（访问于 2026-12-14）


