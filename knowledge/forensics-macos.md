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
> **最后更新**: 2026-12-14
> **覆盖**: 镜像挂载、APFS 结构与快照、统一日志、plist/知识库、浏览器与通信、TCC、时间线、工具链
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

### 1. 镜像与 APFS 容器结构

```bash
# macOS 原生
hdiutil attach -nomount -readonly image.dmg
diskutil list
# Linux
mmls disk.raw
apfs-fuse -o allow_other /dev/loop0p2 /mnt/apfs
```

APFS 容器（`NXSB`）下有多个卷（`APSB`）：`System`（只读系统）、`Data`（用户数据，与 System 以 firmlink 组合）、`Preboot`、`VM`、`Recovery`。用户数据全在 `Data` 卷，而 `Data` 卷内的 `/System/Volumes/Data` 是同一个卷的镜像挂载点，别把它当第二个卷。

| 卷 | 角色 | 取证价值 |
| --- | --- | --- |
| `System` | 系统只读，签封 | 版本判定、系统完整性 |
| `Data` | 用户数据 | 全部用户痕迹 |
| `Preboot` | 引导与固件 | 启动项、EFI 痕迹 |
| `VM` | swap/sleepimage | 内存残留 |
| `Recovery` | 恢复分区 | 极少用 |

**为什么这么排**：按「做题时挂载优先级」排序——`Data` 是唯一必须挂的卷，`System` 只用来确认版本（不同版本 artifact 布局不同），`Preboot` 与 `VM` 在高阶题（启动链、内存残留）才会用到，`Recovery` 基本可以直接跳过。相邻行的差异是「是否含用户数据」：`System` 的 `/Applications` 有系统自带应用，`Data` 的 `/Applications` 才是用户装的；同理 `Data` 下的 `/private/var/db` 与 `System` 下的同名路径内容完全不同，挂错卷会让 `KnowledgeC.db` 查到空库。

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

`Containers/<bundle-id>/Data/Library/` 是沙盒应用真正的家目录；微信、QQ、Telegram 这类应用的聊天数据库都在 Containers 下，而不是 `~/Library/Application Support`。`Group Containers/<group-id>/` 放多个应用共享的数据（如 `group.com.apple.notes`）。

### 3. 统一日志（.tracev3）

macOS 10.12+ 的 `logd` 把日志写进 `/private/var/db/diagnostics/`，不是纯文本：

| 文件 | 作用 | 依赖关系 |
| --- | --- | --- |
| `*.tracev3` | firehose 数据块（压缩后的事件流） | 需要 `catalog` 定位 |
| `catalog` | 稀疏索引：uuid → tracev3 偏移 | 单独存在时只能看元数据 |
| `*.uuidtext` / `dsc` | 字符串表（格式串、子系统名） | 事件 ID 反查，缺失则全是数字串 |
| `logdata.statistics` / `logdata.LiveData.tracev3` | 统计与当前写盘块 | 辅助判断截断 |

firehose 的 payload 默认用 lz4 压缩，块头有 `0x10 0x00` 一类标记；直接 `strings` 只能捞出零星明文。正确做法是用 `log show --archive` 处理导出的 `.logarchive`，或用 `mac_apt -x UNIFIEDLOGS` 把 `diagnostics` 目录转成 JSONL：

```bash
log show --archive system_logs.logarchive --start "2024-01-01" --end "2024-01-02" \
  --predicate 'process == "sshd" OR eventMessage CONTAINS "sudo"'
mac_apt -i image.raw -o out -x UNIFIEDLOGS
```

`catalog` 与 `uuidtext` 缺一不可：只给 `.tracev3` 不给 `catalog` 时，`mac_apt` 会报「no catalog」，此时只能退化到 `strings` + 手工解 lz4；只给 `catalog` 不给 `uuidtext` 时，事件能出来但 `formatString` 全是未展开的 `%{public}s` 模板。

### 4. FSEvents（文件系统事件）

`/System/Volumes/Data/.fseventsd/` 下是二进制事件流，文件名形如 `0000000000a1b2c3`：

- **12 字节记录头**：`event_id`（8 字节，该事件的全局编号）、`flags`（4 字节，位图：`ItemCreated` 0x100、`ItemRemoved` 0x200、`ItemModified` 0x1000、`ItemRenamed` 0x800、`ItemIsDir` 0x40000 等）。
- **路径池**：事件里不存完整路径，只存路径 ID；完整字符串在 `/System/Volumes/Data/.fseventsd/fseventsd-uuid` 或同目录的 `*.paths` 池文件里，按 `path_id` 索引。

解析顺序固定：先读 12 字节头拿 `event_id` 与 `flags`，再用 `path_id` 去路径池查字符串，最后按 `event_id` 排序即是文件操作时间线。`event_id` 是单调递增的，跨文件也连续，这一点可以用来判断是否有文件被删除（编号跳跃）。

### 5. TCC.db 三表

`/Users/<user>/Library/Application Support/com.apple.TCC/TCC.db`（以及 `/Library/Application Support/com.apple.TCC/TCC.db` 系统级）：

| 表 | 关键列 | 语义 |
| --- | --- | --- |
| `access` | `service`、`client`、`policy_id`、`auth_value`、`auth_reason` | 某应用对某服务的授权结果 |
| `services` | `service`、`name` | 服务字典（kTCCServiceCamera 等） |
| `access_overrides` | `service`、`policy_id` | 全局覆盖策略 |

`policy_id`：0=用户已允许、1=用户已拒绝、2=未决定；`auth_value` 2=允许、0=拒绝。`service` 是 `kTCCServiceCamera`、`kTCCServiceMicrophone`、`kTCCServiceSystemPolicyAllFiles`（全盘访问）、`kTCCServiceAccessibility`（辅助功能）等。

```bash
sqlite3 TCC.db "select client, service, policy_id, auth_value, datetime(last_modified,'unixepoch') from access order by last_modified desc limit 20;"
```

### 6. APFS 快照与文件恢复

APFS 快照是写时复制的只读根，`tmutil` 与 `diskutil` 都能列：

```bash
tmutil listlocalsnapshots /
diskutil apfs listSnapshots disk3s1
```

每个快照有 `com.apple.TimeMachine.2024-05-01-120000.local` 这样的名字。取证时快照里能看到「被删之前」的文件版本；挂载快照用 `mount_apfs -s <snapshot-name>`（只读）。题目若问「文件被删除前的内容」，先列快照再决定是否恢复，而不是直接对当前卷做 carving。

### 7. KnowledgeC.db 与 QuarantineEventsV2

`/private/var/db/KnowledgeC.db` 两核心表：

- `ZOBJECT`：对象表，一行一个被记录的对象（应用、文件、URL），关键列 `Z_PK`、`ZIDENTIFIER`、`ZTYPE`。
- `ZINTERACTION`：事件流，关键列 `ZSTARTDATE`、`ZENDDATE`、`ZBUNDLEID`、`ZOBJECT`（外键指回 `ZOBJECT.Z_PK`）。

```bash
sqlite3 knowledgeC.db "select datetime(ZSTARTDATE+978307200,'unixepoch'), ZBUNDLEID, ZOBJECT from ZINTERACTION order by ZSTARTDATE desc limit 30;"
```

`ZSTARTDATE` 是 Mac absolute time（自 2001-01-01 起的秒数），加 `978307200` 转 Unix。`QuarantineEventsV2` 同在 `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`，`LSQuarantineTimeStamp` 同样是 Mac absolute time；`LSQuarantineDataURLString` 是下载来源 URL，`LSQuarantineAgentName` 是触发下载的应用（Safari/Chrome/curl）。

### 8. 浏览器、邮件与通信 artifact

绝大多数 macOS 题的落点在聊天记录与浏览历史上，这些库的时间字段单位各不相同：

| Artifact | 路径 | 关键表/字段 | 时间单位 |
| --- | --- | --- | --- |
| Safari 历史 | `~/Library/Safari/History.db` | `history_items.url`、`history_visits.visit_time` | Mac absolute（秒） |
| Safari 下载 | `~/Library/Safari/Downloads.plist` | `DownloadEntryURL`、`DownloadEntryPath`、`DownloadEntryDateFinished` | NSDate 二进制 |
| Chrome 历史 | `~/Library/Application Support/Google/Chrome/Default/History` | `urls.title`、`visits.visit_time` | WebKit（微秒） |
| iMessage | `~/Library/Messages/chat.db` | `message.text`、`message.date`、`handle.id`、`chat.display_name` | Mac absolute（纳秒） |
| WhatsApp | `~/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite` | `ZWAMESSAGE.ZTEXT`、`ZWAMESSAGE.ZDATE` | Mac absolute（秒） |
| 邮件 | `~/Library/Mail/V10/MailData/Envelope Index` | `messages.subject`、`messages.date_received` | Unix（秒） |
| 备忘录 | `~/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite` | `ZICNOTEDATA.ZDATA` | gzip protobuf |

**为什么这么排**：第一列按「是否直接给时间戳」排序——浏览历史、iMessage、WhatsApp 都自带时间列且单位明确，是最省事的起点；邮件要解 `V10` 版本号（不同系统 V9/V10/V11），备忘录要先 gunzip 再解 protobuf，属于「有内容但没有直接时间」。第三列的单位差异是本题最常见的坑：同一份时间线里 Chrome 的微秒值除以 1e6、iMessage 的纳秒值除以 1e9，再统一加 `978307200` 才是 Unix 秒；漏乘除会让导出结果偏到 1970 年附近或几万年后，反而容易察觉。最后一行的备忘录排最后，是因为 `ZDATA` 解出来的 protobuf 里时间藏在 `Note` 文本的 `document` 字段中，需要逐条解，投入产出比最低。

### 9. Keychain、FileVault 与时钟偏移

`~/Library/Keychains/login.keychain-db` 是 SQLite（`genp` 表存通用密码、`inet` 存网络口令、`cert` 存证书），条目用用户登录密码派生的密钥加密，没有密码只能拿到元数据（服务名、账号名、创建时间）。系统级 `System.keychain` 在 `/Library/Keychains/`，FileVault 的卷加密密钥不在这两个库里，而在 Secure Enclave 与 `CryptoUserInfo`；因此「解密整卷」与「解密钥匙串」是两条独立路径，题目给密码时先试钥匙串（`security dump-keychain -d`），再考虑整卷。

时钟偏移同样要吃在核心层：真机上 `fseventsd` 事件时间是内核 uptime 基准，`log` 已转成墙钟，两者相差 boot time；跨镜像比对时先取 `sysctl kern.boottime`（或在 `SystemVersion.plist` 旁找启动日志）把 uptime 归一到墙钟，再与 `KnowledgeC` 的 Mac absolute 对齐。题目若给两个镜像（如主机 + 手机备份），先把两边都折算到 UTC，再算偏移量；常见偏移是 8 小时整（时区未转）或几秒（NTP 校准）。

## 攻击链与解题流程

### Step 1：确认镜像类型与可用工具

**前置条件**：拿到 `.dmg`/`.raw`/`.E01` 之一；本机（Linux 靶场）有 `sleuthkit`，或有一台 macOS 可跑 `hdiutil`。

**命令**：

```bash
file image.dmg image.raw image.E01
mmls image.raw | head -20
fsstat -o <offset> image.raw | head -15
```

**预期输出**：`file` 报告 `Apple Disk Image`/`DOS/MBR`/`EWF`；`mmls` 列出 `Apple_APFS` 分区与起始扇区；`fsstat` 显示 `File System Type: APFS` 与卷名。成功判据：能找到 `Data` 卷的 offset。

**失败分支**：
- `mmls` 报 `Cannot determine partition type` → 是 `.dmg` 的 UDIF 封装，先 `dmg2img image.dmg image.raw` 再 `mmls`。
- `fsstat` 显示 `HFS+` → 老系统（High Sierra 以前），改用 `hfsutils`/`fsstat -f hfs`，artifact 布局照旧但 `fseventsd` 路径在卷根。
- `.E01` 打不开 → 用 `ewfmount image.E01 /mnt/ewf` 挂成 raw 再走 `mmls`。

### Step 2：挂载 Data 卷并确认用户目录

**前置条件**：Step 1 得到 APFS 分区 offset；需要读用户数据。

**命令**：

```bash
# Linux（只读）
apfs-fuse -o allow_other /dev/loop0p2 /mnt/apfs
ls -la /mnt/apfs/Users/
# macOS
hdiutil attach -readonly -noverify image.dmg
diskutil mount disk3s1
ls /Volumes/Data/Users/
```

**预期输出**：`/Users/` 下一个或多个用户名目录，`/private/var/db/` 可见 `knowledgeC.db`、`diagnostics/`、`CoreDuet/`。成功判据：`/Users/<name>/Library/` 非空且 `KnowledgeC.db` 存在。

**失败分支**：
- `apfs-fuse` 报 `unsupported features` → 镜像来自 macOS 14+ 的新特性（如 sealed volume），换 `apfs-fuse -o vol=1` 指定卷号，或用 `libfsapfs`（`fsapfsmount`）。
- 挂载点为空但 `fsstat` 正常 → 挂到了 `System` 卷，重新 `diskutil list` 找 `Data` 的 `diskXsY`。
- 权限拒绝（`/Users` 需 root） → `sudo` 重跑；容器里注意 `--privileged` 与 `FUSE`。

### Step 3：建立统一日志时间线

**前置条件**：`diagnostics/` 目录完整（含 `catalog`、`*.tracev3`、`*.uuidtext`）；需要知道用户登录、USB、网络、sudo 时间。

**命令**：

```bash
# 用导出的 logarchive
log show --archive system_logs.logarchive --start "2024-05-01" --end "2024-05-02" \
  --predicate 'subsystem == "com.apple.securityd" OR process == "sudo"' > log.txt
# 或用 mac_apt 直接解析 diagnostics 目录
mac_apt -i image.raw -o out -x UNIFIEDLOGS
grep -iE 'usb|loginwindow|sudo|ssh' out/UnifiedLogs/*.csv | head -30
```

**预期输出**：CSV/JSONL 行含 `timestamp`、`process`、`eventMessage`、`subsystem`；USB 插入会有 `IOUSBMassStorageDriver` 或 `com.apple.iokit.IOUSBHostFamily` 的 `Device attached`。成功判据：时间戳连续、能看到至少一条与题目相关的进程事件。

**失败分支**：
- `log: Invalid archive` 或 `no catalog` → `.tracev3` 与 `catalog` 不配对（被删或截断），退到 `strings -e l diagnostics/*.tracev3 | grep -i usb`。
- `mac_apt` 报 `KeyError: uuidtext` → 缺 `*.uuidtext`，事件只能出 ID；换 `log show` 在 macOS 上跑。
- 输出为空但文件存在 → 时间范围写错（`--start` 是本地时区），改用 `--last 1d` 或直接 `--style json` 全量导。

### Step 4：按问题类型提取 artifact

**前置条件**：Step 2/3 已挂载卷并确认日志可读；现在按题目问题选表。

**命令**：

```bash
# 装了/用了什么
sqlite3 knowledgeC.db "select datetime(ZSTARTDATE+978307200,'unixepoch'), ZBUNDLEID from ZINTERACTION order by ZSTARTDATE desc limit 50;"
# 下载了什么
sqlite3 QuarantineEventsV2 "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), LSQuarantineAgentName, LSQuarantineDataURLString from LSQuarantineEvent order by LSQuarantineTimeStamp desc limit 50;"
# 授予了哪些敏感权限
sqlite3 TCC.db "select client, service, policy_id, auth_value from access where auth_value=2;"
# 文件何时被删
ls -la .fseventsd/ | head; strings .fseventsd/fseventsd-uuid | head
```

**预期输出**：`ZINTERACTION` 给出按时间的应用使用序列；`Quarantine` 给出下载 URL 与触发应用；TCC 给出相机/麦克风/全盘访问的授权对象；fseventsd 给出文件路径与事件 ID。

**失败分支**：
- `KnowledgeC.db` 为空或缺 `ZINTERACTION` → 系统版本较老（10.14 以前），改用 `~/Library/Application Support/com.apple.spotlight/` 与 `*.recentitems`。
- `QuarantineEventsV2` 打不开 → 可能是二进制 plist（`plutil -p` 先看）。
- TCC 表名报 `no such table: access` → 是系统级 `TCC.db`（表名叫 `access` 但列少），换用户级库。

### Step 5：交叉验证并取 flag

**前置条件**：已收集日志、数据库、文件系统三类证据；flag 可能藏在文件名、URL、聊天记录或快照里。

**命令**：

```bash
# 全局搜 flag 形态
grep -rIl --binary-files=text -E 'flag\{[^}]{4,}\}' /mnt/apfs/Users /mnt/apfs/private/var/db 2>/dev/null
# 快照中找被删版本
tmutil listlocalsnapshots /
# 时间线交叉：把 fsevents 与 log 按时间排序比对
sort -k1,1 log_time.txt fsevents_time.txt | head -40
```

**预期输出**：命中文件路径，或快照中恢复出被删文件；两类日志在事件时间上能对齐（误差 <1s）。成功判据：flag 所在文件与题目提示的用户/应用一致，且至少两条独立来源（日志 + 数据库）能证明同一行为。

**失败分支**：
- grep 全盘无命中 → flag 在 `Containers/` 的沙盒库或 Keychain，改查 `chat.db`、`History.db`、`Cookies.binarycookies`。
- 快照列表为空 → 系统禁用了本地快照（`tmutil disablelocal`），转做当前卷的 unallocated carving（`blkls` + `foremost`）。
- 时间线对不上 → 时区基准错（详见易错点），统一转 UTC 再比。

## 常见变体与绕过

- **FileVault 加密**：需密钥/内存镜像；题目给 `.dmg` 密码时用 `hdiutil attach` 带 `-stdinpass`。
- **APFS 快照**：旧版本数据在快照中，先 `tmutil listlocalsnapshots`。
- **统一日志压缩**：需专用解析器，`strings` 只能捞零碎明文。
- **时间戳篡改**：看 crtime 与日志差异，APFS 的 `crtime` 很难被用户态改。
- **云同步**：iCloud 数据不在本地，`~/Library/Mobile Documents/` 只有存根文件（dataless）。
- **沙盒容器**：应用数据在 `Containers/<bundle-id>/Data/`，主目录里只有软链。
- **日志轮转**：`diagnostics` 只保留最近数天，早期事件要翻 `system_logs.logarchive`。
- **HFS+ 旧镜像**：路径相同但 fseventsd 在卷根，解析器要换。
- **加密 DMG**：`.dmg` 本身带密码，先 `hdiutil attach -stdinpass` 再按 APFS 流程走。

## 工具与脚本模板

- `hdiutil` — 挂载/转换 `.dmg`
- `dmg2img` — `.dmg` 转 raw
- `apfs-fuse` / `fsapfsmount` — Linux 读 APFS
- `sleuthkit`（`mmls`/`fsstat`/`fls`/`icat`） — 分区与文件系统
- `log`（macOS 自带） — 解析 `.tracev3`
- `mac_apt` — 一把梭提取 artifact
- `plutil` / `plistlib` — plist 解析
- `sqlite3` — KnowledgeC/TCC/History
- `fsevents`（python 库） — 解析 fseventsd
- `tmutil` / `diskutil` — 快照管理
- `volatility3` — 内存镜像（若有）

```python
# 只读脚本：把 KnowledgeC 的 ZINTERACTION 与 QuarantineEventsV2 合成统一时间线
import sqlite3
import sys
from datetime import datetime, timedelta

MAC_EPOCH = datetime(2001, 1, 1)

def mac_time(ts):
    if ts is None:
        return ''
    return (MAC_EPOCH + timedelta(seconds=ts)).strftime('%Y-%m-%d %H:%M:%S')

def rows(db, sql):
    con = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()

events = []
for ts, bundle in rows(sys.argv[1], 'select ZSTARTDATE, ZBUNDLEID from ZINTERACTION'):
    events.append((mac_time(ts), 'app', bundle))
for ts, agent, url in rows(sys.argv[2], 'select LSQuarantineTimeStamp, LSQuarantineAgentName, LSQuarantineDataURLString from LSQuarantineEvent'):
    events.append((mac_time(ts), 'download', f'{agent} {url}'))

for t, kind, detail in sorted(events):
    print(f'{t}  {kind:8s} {detail}')
```

脚本以只读 URI 打开两个库（`mode=ro`），不写任何文件，直接输出按时间排序的「应用使用 + 下载来源」时间线，适合先跑一遍建立全局印象。

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 挂错卷 | 看不到用户数据 | 找 `Data` 卷（`diskutil list` 看容量最大的） |
| 时间基准错 | 时间线乱 | macOS epoch 2001-01-01，`+978307200` 转 Unix |
| plist 二进制 | 读不出 | `plutil -p` 或 `plistlib` |
| 日志未解压 | 乱码 | 用 `log show`/`mac_apt` |
| 忽略快照 | 旧数据丢失 | 先 `tmutil listlocalsnapshots` |
| 时区 | 时间差 8 小时 | 统一 UTC 再排序 |
| 沙盒路径 | 找不到聊天库 | 去 `Containers/<bundle>/Data/Library/` |
| fsevents 路径池缺失 | 只有 ID 没有路径 | 找回 `fseventsd-uuid`/`.paths` 池 |

## 进阶方向

- APFS 快照与 unallocated 文件恢复（`blkls` + `foremost`）。
- 内存取证（macOS `volatility3`、`osxpmem`）。
- 钥匙串解密（`securityd` 密钥链 + 登录密码派生）。
- 统一日志深度解析（firehose 块头与 lz4 手工解）。
- TCC 绕过史（`tccutil` 白名单与 SIP 保护的表）。

## 参考来源

- [MacForensics（macOS 取证工具与资料）](https://github.com/ydkhatri/MacForensics) — 访问于 2026-12-14
- [mac_apt](https://github.com/ydkhatri/mac_apt) — 访问于 2026-12-14
- [Apple 统一日志文档](https://developer.apple.com/documentation/os/logging) — 访问于 2026-12-14
- [Sleuthkit](https://www.sleuthkit.org/) — 访问于 2026-12-14
- [apfs-fuse](https://github.com/sgan81/apfs-fuse) — 访问于 2026-12-14
- [libfsapfs](https://github.com/libyal/libfsapfs) — 访问于 2026-12-14
- [fsevents 解析参考](https://github.com/dlcowen/FSEventsParser) — 访问于 2026-12-14
