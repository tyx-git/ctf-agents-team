---
title: CTF Forensics - macOS 取证
categories:
  - forensics
topics:
  - APFS
  - 统一日志
  - plist
  - TCC
  - 磁盘镜像
  - mac_apt
signals:
  - macOS
  - APFS
  - .dmg
  - unified log
  - plist
load_when: 题目给 macOS 磁盘镜像/日志/用户目录，需要还原用户行为或找隐藏文件。
---

# CTF Forensics - macOS 取证

> **适用版本**: macOS 12–15（Monterey–Sequoia）、APFS/HFS+
> **最后更新**: 2026-11-29
> **覆盖**: 镜像挂载、APFS 结构、统一日志、plist/知识库、浏览器与通信、TCC、时间线、工具链
> **参考**: TryHackMe macOS Forensics、mac_apt、Apple 文档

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

- 镜像 `.dmg`/`.raw`/`.E01`，分区 `Apple_APFS`。
- 目录有 `/Users/<name>/Library/`。
- 文件 `system.log`、`*.tracev3`、`KnowledgeC.db`。
- plist 文件。

### 5 分钟检查清单

```bash
file image.dmg
hdiutil attach -nomount image.dmg        # macOS
# Linux: apfs-fuse / 7z / sleuthkit
mmls image.raw
fsstat -o <offset> image.raw
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| APFS 容器 | 多卷，需找数据卷 |
| `.tracev3` | 统一日志 |
| `KnowledgeC.db` | 应用使用/聚焦记录 |
| `TCC.db` | 权限授予 |
| `fseventsd` | 文件系统事件 |

## 核心知识点

### 1. 镜像与分区

```bash
# macOS 原生
hdiutil attach -nomount -readonly image.dmg
diskutil list
# Linux
mmls disk.raw
apfs-fuse -o allow_other /dev/loop0p2 /mnt/apfs
```

APFS 容器有多个卷（系统/数据/Preboot/VM），用户数据在 `Data` 卷。

### 2. 关键目录

```text
/Users/<user>/Library/
  Preferences/            # plist 配置
  Application Support/    # 应用数据（Chrome/Safari）
  Containers/             # 沙盒应用
  Group Containers/
  Logs/
  Keychains/
/private/var/db/
  knowledgeC.db
  diagnostics/
/private/var/log/
```

### 3. 统一日志（Unified Log）

macOS 10.12+ 用 `.tracev3`，需用 `log` 工具或 `mac_apt` 解析：

```bash
log show --archive system_logs.logarchive --start "2024-01-01" --end "2024-01-02"
# 或
mac_apt -i image.raw -o out -x UNIFIEDLOGS
```

日志含进程启动、网络、USB、认证等。

### 4. plist

```bash
plutil -p Info.plist
python3 -c "import plistlib;print(plistlib.load(open('x.plist','rb')))"
```

二进制 plist 可用 `plutil -convert xml1`。

### 5. 知识库与行为

- `KnowledgeC.db`：应用使用、设备解锁、聚焦查询。
- `TCC.db`：摄像头/麦克风/文件访问授权。
- `QuarantineEventsV2`：下载来源 URL。
- `fseventsd`：文件创建/删除事件（需解析）。
- `.DS_Store`：目录浏览记录。
- Safari `History.db`、Chrome `History`。
- iMessage `chat.db`、Mail `Envelope Index`。
- FaceTime/通话记录。

### 6. 时间线

```bash
# sleuthkit
fls -r -m / -o <offset> image.raw > body.txt
mactime -b body.txt -d > timeline.csv
```

注意 APFS 的创建/修改/访问/备份时间（crtime/mtime/atime）。

### 7. 隐藏与反取证

- 隐藏文件/扩展属性（xattr）。
- 加密 DMG/FileVault。
- 日志删除/时间戳篡改。
- `~/Library` 下的自定义目录。

## 攻击链与解题流程

### Step 1：识别镜像

`file`、`mmls`、`fsstat`，找 APFS 数据卷。

### Step 2：挂载/提取

macOS 用 `hdiutil`，Linux 用 `apfs-fuse`/`tsk_recover`。

### Step 3：按问题找 artifact

| 问题 | artifact |
| --- | --- |
| 用户装了什么 | `KnowledgeC.db`、`/Applications` |
| 浏览了什么 | Safari/Chrome History |
| 下载了什么 | QuarantineEventsV2 |
| 连了什么设备 | 统一日志 USB 事件 |
| 权限 | TCC.db |
| 文件操作 | fseventsd/时间线 |

### Step 4：交叉验证

时间线 + 日志 + 文件系统，避免单点误判。

## 常见变体与绕过

- **FileVault 加密**：需密钥/内存镜像。
- **APFS 快照**：旧版本数据在快照中。
- **统一日志压缩**：需专用解析器。
- **时间戳篡改**：看 crtime 与日志差异。
- **云同步**：iCloud 数据不在本地。

## 工具与脚本模板

### 挂载

```bash
hdiutil attach -readonly -nomount image.dmg
diskutil mount disk3s1
```

### 解析 plist

```bash
find . -name "*.plist" -exec plutil -p {} \; | head
```

### 查 Safari 历史

```bash
sqlite3 History.db "select datetime(visit_time+978307200,'unixepoch'),url from history_items order by visit_time desc limit 20;"
```

### 查 KnowledgeC

```bash
sqlite3 knowledgeC.db "select * from ZOBJECT order by ZCREATIONDATE desc limit 20;"
```

### mac_apt

```bash
mac_apt -i image.raw -o out -x ALL
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 挂错卷 | 看不到用户数据 | 找 Data 卷 |
| 时间基准错 | 时间线乱 | macOS epoch 2001-01-01 |
| plist 二进制 | 读不出 | `plutil`/`plistlib` |
| 日志未解压 | 乱码 | 用 `log`/mac_apt |
| 忽略快照 | 旧数据丢失 | 枚举 APFS 快照 |
| 时区 | 时间差 8 小时 | 统一 UTC |

## 进阶方向

- APFS 快照与文件恢复。
- 内存取证（macOS `volatility3`）。
- 钥匙串解密。
- 统一日志深度解析。

## 参考来源

- [MacForensics（macOS 取证工具与资料）](https://github.com/ydkhatri/MacForensics) — 访问于 2026-11-29
- [mac_apt](https://github.com/ydkhatri/mac_apt) — 访问于 2026-11-29
- [Apple 统一日志文档](https://developer.apple.com/documentation/os/logging) — 访问于 2026-11-29
- [Sleuthkit](https://www.sleuthkit.org/) — 访问于 2026-11-29
- [apfs-fuse](https://github.com/sgan81/apfs-fuse) — 访问于 2026-11-29
