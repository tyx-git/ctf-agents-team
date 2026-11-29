---
title: CTF Forensics - 移动取证（Android / iOS）
categories:
  - forensics
topics:
  - Android
  - iOS
  - ADB
  - iTunes 备份
  - SQLite
  - Manifest.db
signals:
  - Android
  - iOS
  - APK
  - adb backup
  - iTunes
load_when: 题目给手机镜像/备份/APK/IPA，需要还原聊天、位置、账号等数据。
---

# CTF Forensics - 移动取证（Android / iOS）

> **适用版本**: Android 8–15、iOS 15–18
> **最后更新**: 2026-11-29
> **覆盖**: ADB/备份、分区镜像、SQLite 解码、应用数据、iOS 备份结构、keychain、工具链
> **参考**: ALEAPP/iLEAPP、Andriller、OWASP MASTG、MVT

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

- `.ab`（ADB backup）、`.apk`、`.img`、`.tar`。
- iOS 备份目录含 `Manifest.db`、`Info.plist`、`Status.plist`。
- `data/data/<pkg>/databases/*.db`。
- `*.sqlite`/`*.db-wal`。

### 5 分钟检查清单

```bash
file backup.ab image.img
xxd -l 24 backup.ab            # ANDROID BACKUP
sqlite3 msgstore.db ".tables"
# iOS
plutil -p Info.plist
sqlite3 Manifest.db "select * from Files limit 5;"
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `ANDROID BACKUP` | `adb backup` tar（可能加密） |
| `Manifest.db` | iOS iTunes/Finder 备份 |
| `msgstore.db` | WhatsApp |
| `cache4.db` | Telegram |
| `sms.db` | iOS 短信 |
| `Photos.sqlite` | iOS 照片库 |

## 核心知识点

### 1. Android 数据获取

- **ADB 备份**：`adb backup -apk -shared -all -f backup.ab`；解析用 `android-backup-extractor`（abe）。
- **镜像**：`dd`/`simg2img`（sparse）/`lpunpack`（super 分区）。
- **文件系统**：ext4/f2fs，用 `fsck`/`debugfs`/Autopsy。
- **应用数据**：`/data/data/<pkg>/`（需 root/镜像）。
- **外部存储**：`/sdcard/`，媒体、下载、聊天附件。

```bash
java -jar abe.jar unpack backup.ab backup.tar
tar xf backup.tar
```

### 2. Android 关键 artifact

| 路径 | 内容 |
| --- | --- |
| `/data/system/users/0/accounts.db` | 账号 |
| `/data/system/*.db` | 设置/使用记录 |
| `/data/misc/keystore/` | 密钥 |
| `/data/data/com.android.providers.contacts/` | 联系人 |
| `/data/data/com.android.providers.telephony/` | 短信/通话 |
| `/data/data/com.google.android.gms/` | 位置/活动 |
| `/sdcard/Android/data/<pkg>/` | 应用缓存 |

常见应用：

- WhatsApp：`msgstore.db`（消息）、`wa.db`（联系人）。
- Telegram：`cache4.db`。
- 微信：`EnMicroMsg.db`（需 IMEI 派生密钥）。
- Chrome：`History`、`Login Data`。

### 3. SQLite 取证

```bash
sqlite3 msgstore.db ".tables"
sqlite3 msgstore.db "select * from message limit 5;"
# WAL 未合并
sqlite3 msgstore.db "pragma wal_checkpoint;"
```

删除记录恢复：`sqlite3 .recover`、`undark`、`bring2lite`。

### 4. iOS 备份结构

```text
<UDID>/
  Manifest.db        # 文件表：fileID, domain, relativePath
  Manifest.plist
  Status.plist
  Info.plist
  <fileID 前两位>/<fileID>
```

文件按 SHA1(domain-relativePath) 命名，无扩展名。用 `Manifest.db` 映射：

```bash
sqlite3 Manifest.db "select fileID,domain,relativePath from Files where relativePath like '%sms%';"
```

### 5. iOS 关键 artifact

| 文件 | 内容 |
| --- | --- |
| `sms.db` | 短信/iMessage |
| `CallHistory.storedata` | 通话 |
| `AddressBook.sqlitedb` | 联系人 |
| `Calendar.sqlitedb` | 日历 |
| `Photos.sqlite` | 照片库 |
| `History.db`（Safari） | 浏览 |
| `knowledgeC.db` | 使用行为 |
| `keychain-backup.plist` | 钥匙串（加密） |
| `Manifest.db` | 文件索引 |

加密备份需密码 → `iBackupBot`/`iphone-dataprotection` 解密。

### 6. 时间线

iOS 的 `Mac absolute time`（2001-01-01 起），Android 多用 Unix ms。转换：

```python
from datetime import datetime, timedelta
datetime(2001,1,1) + timedelta(seconds=ts)
```

## 攻击链与解题流程

### Step 1：识别类型

Android 备份/镜像 vs iOS 备份/越狱数据。

### Step 2：解包

- Android：`abe` → tar → 提取。
- iOS：备份目录直接读 `Manifest.db`。

### Step 3：定位应用

按问题找 `msgstore.db`/`sms.db`/`History`/`Photos.sqlite`。

### Step 4：解码与恢复

SQLite 查询、WAL 合并、删除恢复、时区转换。

### Step 5：验证

交叉比对多个 artifact，确认时间线。

## 常见变体与绕过

- **加密备份**：Android `abe` 支持密码；iOS 需 keybag。
- **F2FS**：用 `f2fs-tools` 挂载。
- **微信数据库**：IMEI/uin 派生密钥（`md5(imei+uin)` 前 7 位）。
- **应用沙盒加密**：iOS 数据保护类。
- **Deleted 记录**：WAL/free page 恢复。

## 工具与脚本模板

### Android 备份解包

```bash
java -jar abe.jar unpack backup.ab backup.tar
mkdir data && tar xf backup.tar -C data
find data -name "*.db" | head
```

### iOS Manifest 查询

```bash
sqlite3 Manifest.db "select fileID, relativePath from Files where domain='HomeDomain' and relativePath like '%Library/SMS%';"
```

### SQLite 查询

```bash
sqlite3 sms.db "select datetime(date+978307200,'unixepoch'), text from message order by date desc limit 10;"
```

### ALEAPP/iLEAPP

```bash
python3 aleapp.py -i android_image -o out
python3 ileapp.py -i ios_backup -o out
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 备份加密 | abe 失败 | 提供密码 |
| 时区/纪元错 | 时间差多年 | iOS +978307200 |
| WAL 未读 | 缺最新消息 | 合并 WAL |
| 文件无扩展名 | 打不开 | 按 Manifest/魔数识别 |
| 微信密钥 | 解不开 | 找 IMEI/uin |
| 镜像稀疏 | 挂载失败 | `simg2img` |

## 进阶方向

- 内存镜像中的密钥。
- 应用加密数据库逆向。
- 位置历史与轨迹重建。
- 恶意软件行为分析（MVT）。

## 参考来源

- [ALEAPP](https://github.com/abrignoni/ALEAPP) — 访问于 2026-11-29
- [iLEAPP](https://github.com/abrignoni/iLEAPP) — 访问于 2026-11-29
- [Andriller](https://github.com/den4uk/andriller) — 访问于 2026-11-29
- [OWASP MASTG](https://mas.owasp.org/MASTG/) — 访问于 2026-11-29
- [MVT](https://github.com/mvt-project/mvt) — 访问于 2026-11-29
