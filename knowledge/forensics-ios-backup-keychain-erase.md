---
title: "CTF Forensics - iOS 备份与 Keychain 清除"
categories: ["forensics"]
topics:
  - "加密备份的目录结构与三份元数据"
  - "Manifest.db 的行/blob 双向对账"
  - "Keychain 条目在备份中的边界条件"
  - "清除后的可恢复面：freelist、WAL 与孤儿 blob"
  - "iCloud 侧的可见性缺口"
signals:
  - "`Manifest.db` 的 `Files` 表有行，但对应 `<2hex>/<40hex>` blob 不存在"
  - "备份目录存在未被任何行引用的孤儿 blob"
  - "`Manifest.plist` 的 `IsEncrypted` 为 true，但 `KeychainDomain` 下没有 `keychain-backup.plist`"
  - "`Status.plist` 的 `Date` 早于 blob 的最新 mtime"
  - "`Info.plist` 的 `Last Backup Date` 与备份目录 mtime 相差数天"
  - "`Manifest.db` 的 `freelist_count` 占 `page_count` 比例异常，残留 `AppDomain-*` 字符串"
  - "`Manifest.db-wal` 体积大于主库，删改尚未 checkpoint"
  - "`Properties` 与 `Info.plist` 的 `Product Version` 不一致"
load_when: "题面给出 iTunes/Finder 本地备份目录或其中单个文件，需要判断备份是否被裁剪、Keychain 条目为何缺失、以及删除后还能从哪些残留里恢复时加载本文"
---

# CTF Forensics - iOS 备份与 Keychain 清除

> **适用版本**：iOS 10 起使用 `Manifest.db` 的备份格式，覆盖到 2026 年的 iOS 26 系列；备份目录的宿主路径随 macOS/Windows 客户端版本变化
> **最后更新**：2026-12-14
> **覆盖**：备份目录结构、行/blob 对账、Keychain 边界、删除后的恢复面、iCloud 侧缺口
> **参考**：Apple 平台安全文档的 Keychain 与备份章节、备份解密工具实现、SQLite 取证方法
> **边界**：与 `forensics-ios-sysdiagnose` 分工——那篇读设备侧诊断归档，本篇只读宿主上的备份目录；与 `forensics-ios-forensics` 分工——那篇做 iOS 全量取证面、跨库时间线与镜像层级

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

备份目录的判读核心是"三份元数据 + 一个数据库 + 一堆没有扩展名的 blob"。任何一处对不上，都指向不同的动作。

| 看到的现象 | 说明 | 下一步 |
| --- | --- | --- |
| `Files` 有行、blob 文件不存在 | 备份文件被删，或备份中断/传输丢失 | 统计缺失行的 domain 分布，看是否集中 |
| blob 存在、`Files` 无对应行 | 数据库行被删（改过 `Manifest.db`） | 这是"行级裁剪"最直接的证据，导出孤儿 blob 哈希 |
| `KeychainDomain` 整域为空但 `IsEncrypted=true` | 加密备份本应含 keychain，除非设备未设密码 | 与 `WasPasscodeSet` 交叉；否则按裁剪处理 |
| `KeychainDomain` 为空且 `IsEncrypted=false` | 未加密备份本就不含密码类条目 | 不是裁剪，不要误判 |
| `Status.plist` 的 `Date` 早于 blob 最新 mtime | 状态文件没随备份更新，可能被回填 | 与 `Info.plist` 的 `Last Backup Date` 三方对比 |
| `Info.plist` 的备份日期与目录 mtime 差数天 | 目录被整体替换或时间被改 | 看 `Manifest.plist` 的 `Date` 与 `GUID` |
| `freelist_count` 占比大且字符串残留 `AppDomain-*` | 大量行被删且未 VACUUM | `.recover` / `undark` 提取已删行 |
| `-wal` 比主库还大 | 删改还在 WAL 里，未 checkpoint | 连 `-wal`/`-shm` 一起拷贝再读 |
| `Properties` 的版本与 `Info.plist` 不一致 | 两份元数据来自不同时间点 | 判定是否拼接过备份 |
| 目录里的 UDID 与 `Info.plist` 的 `Unique Identifier` 不同 | 目录被改名或换机 | 直接按"来源不一致"降置信度 |

一个容易忽略的点：**备份目录里没有文件名信息**。文件名、域、相对路径全在 `Manifest.db` 里，blob 只以 `fileID` 命名。所以一旦行被删，你连"这里原来是什么"都不知道——除非从 WAL/freelist 或另一份备份里补回来。

## 核心知识点

### 三份元数据各记了什么

| 文件 | 格式 | 关键字段 | 取证价值 |
| --- | --- | --- | --- |
| `Info.plist` | plist | `Device Name`、`Product Version`、`Build Version`、`Serial Number`、`Unique Identifier`、`Last Backup Date`、`Target Type` | 判定"哪台机器、哪个版本、最后一次备份" |
| `Manifest.plist` | plist | `IsEncrypted`、`WasPasscodeSet`、`Version`、`Date`、`SystemDomainsVersion`、`Lockdown`、`BackupKeyBag`（仅加密备份） | 判定加密状态与 keybag 来源 |
| `Status.plist` | plist | `BackupState`、`SnapshotState`、`IsFullBackup`、`Date`、`UUID`、`Version` | 判定这次备份是增量还是全量、完成没完成 |

`BackupKeyBag` 只在加密备份里出现，这是判断 `IsEncrypted` 有没有被改的关键：`IsEncrypted=true` 而无 keybag、或 `IsEncrypted=false` 而有 keybag，都说明 `Manifest.plist` 被编辑过。keybag 里的 `ITER`（PBKDF2 迭代数）与 `SALT` 决定离线破解成本，`ITER` 随版本提高，具体数值以现场为准。

### Manifest.db 的行/blob 双向对账

`Manifest.db` 的核心是两张表：

- `Files(fileID, domain, relativePath, flags, file)`：`fileID` 是 40 位十六进制串（对 `domain` + `relativePath` 的摘要），blob 的路径是 `<fileID 前 2 位>/<完整 fileID>`；`flags` 的位标记里包含"是否目录"；`file` 列对小文件可内联存内容（阈值随版本，约百 KB 级，未验证精确值）。
- `Properties(key, value)`：设备与备份的属性键值。

于是有四种组合，各自对应不同动作：

| 行 | blob | 含义 |
| --- | --- | --- |
| 有 | 有 | 正常 |
| 有 | 无 | 删的是 blob（备份文件），或备份未完成/传输丢失 |
| 无 | 有 | 删的是行（改过数据库），孤儿 blob 仍可恢复 |
| 无 | 无 | 只能从 WAL/freelist/旧备份/云侧找 |

注意 `Files` 表**没有时间戳列**。时间只能从 blob 的文件系统 mtime、三份 plist 的 `Date`、以及 `Manifest.db` 自身的 mtime 取。这点决定了"按时间裁剪"必须动文件系统或元数据，而不是改一行 SQL 就能做到——反而更容易留下痕迹。

### Keychain 条目在备份里的边界条件

- **未加密备份不含密码类条目**。这是设计行为，不是删除。看到未加密备份里没有 `keychain-backup.plist`，正确结论是"该备份类型不包含 Keychain"，不要写成"被清除"。
- **ThisDeviceOnly 类条目不进备份**。保护类为 `ThisDeviceOnly`（含 `WhenPasscodeSetThisDeviceOnly`）的条目不参与迁移与备份，所以某条密码"备份里没有"可能只是它的保护类如此。
- **加密备份里 Keychain 的位置**是 `KeychainDomain` 域下的 `keychain-backup.plist`，条目以 keychain 的短键组织（`acct`/`svce`/`agrp`/`pdmn`/`cdat`/`mdat` 一类，字段以实测为准），`data` 是受保护类密钥包裹的密文，需要用备份口令解出的类密钥再解。
- **iCloud Keychain 与本地备份无关**。同步条目走端到端加密通道，不会出现在 iTunes/Finder 备份里；本地备份里没有它，不构成任何缺口。

所以"Keychain 被清除"这个结论至少要满足：备份是加密的、`WasPasscodeSet` 为真、`KeychainDomain` 里原本应有条目、且现在没有——四条同时成立才谈得上清除。

### 清除的四种路径与残留位置

1. **删备份目录里的 blob**：行还在，`Files` 与磁盘对不上；恢复靠"行里有 fileID、按规则能算出路径"——不行，路径由 fileID 决定，行还在就能定位，只是内容没了。
2. **改 `Manifest.db` 删行**：blob 变孤儿。残留位置是 SQLite 的 free page、WAL 帧、以及未 checkpoint 的 `-wal` 文件；`freelist_count` 会明显偏高。
3. **删整个备份目录**：宿主侧只剩 `MobileSync` 的目录 mtime 与系统日志（macOS 的 `backupd`/`Finder` 记录）。
4. **在设备侧清除**（卸载应用、抹掉内容）：`keychain-2.db` 里的条目消失，宿主备份若已存在则不受影响——**这是本地备份最大的取证价值：设备上删了，备份里还在**。

对应的恢复手段：`sqlite3 .recover`（3.29 起内置）、`undark`（专收已删 SQLite 记录）、直接 `strings` free page、以及从 `-wal` 里读未合并的帧。恢复出来的行能给出 `domain`/`relativePath`，这往往比内容本身更有价值——它证明"这个应用/这个文件曾经存在"。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 变化 | 对缺口的影响 | 2026 年现状 |
| --- | --- | --- | --- |
| `Manifest.mbdb` → `Manifest.db` | iOS 10 起改用 SQLite | 行级删改变得容易，也留下了 free page 证据 | 现网全是 `Manifest.db`，旧工具读不了 |
| 加密备份包含 Keychain | 长期行为 | "缺 keychain"最常见的原因是没加密 | 仍成立 |
| 卸载应用清 Keychain | iOS 10.3 起生效，后续小版本有反复（以实测为准） | 设备侧条目随应用消失，备份侧不受影响 | 以版本实测为准 |
| iCloud Keychain（端到端） | 与本地备份互不相干 | 本地备份里永远看不到同步条目 | 仍不可从本地备份取 |
| 高级数据保护（ADP） | iCloud 备份可端到端加密 | 服务端也拿不到明文，云侧补证更难 | 取决于账户设置 |
| 备份口令 KDF 迭代 | `ITER` 随版本提高 | 离线爆破成本上升 | 以 keybag 字段为准 |
| 无根越狱布局 | 可写区迁到 `/var/jb` | 直接改 `keychain-2.db` 的路径变了 | 需按越狱类型重新定位 |
| 宿主路径 | macOS 15+ / Windows 新版客户端调整过 | 脚本硬编码路径会找不到备份 | 先搜 `MobileSync/Backup` |

失效分层：2015 年式的"`Manifest.mbdb` 删记录 + `mbdx` 索引重建"在今天完全无效（格式已换）；"未加密备份能直接读 Keychain"也不成立；反过来，"备份里没有就是被删"是最常见的错误推论，必须先排除设计上的不包含。表内未逐条实测的版本边界按「以版本窗口为准」处理。

### iCloud 侧的可见性缺口

本地备份目录看不到 iCloud 备份的内容，能拿到的只有间接痕迹：

- 设备侧日志里的备份/上传递相关进程记录（`backupd`、`cloudd` 一类，随版本命名不同）。
- 本地 `MobileSync` 目录的创建/修改时间，能证明"曾经做过本地备份"，不能证明"云侧有没有"。
- 账户与设备设置的状态键（是否开启 iCloud 备份、是否开启 ADP），通常在设备侧偏好或配置描述文件里。

结论要写清楚"云侧不可见"，不要用"本地没有"去否定"云侧存在"。

## 攻击链与解题流程

### Step 1 判定备份类型与来源

**目的**：先确定"这是什么备份、谁的、加密没有"，避免把设计行为当裁剪。

**命令**：

```bash
B="$HOME/Library/Application Support/MobileSync/Backup/<UDID>"
plutil -p "$B/Info.plist" | grep -E 'Product Version|Build Version|Serial|Unique Identifier|Last Backup Date'
plutil -p "$B/Manifest.plist" | grep -E 'IsEncrypted|WasPasscodeSet|Version|Date|BackupKeyBag'
plutil -p "$B/Status.plist"
ls -la "$B" | head
```

**失败分支**：plist 是二进制且 `plutil -p` 报错 → `plutil -convert xml1 -o -`；目录里没有 `Manifest.plist`（老格式或残缺）→ 先按 `Manifest.mbdb` 时代处理并说明；`BackupKeyBag` 存在但 `IsEncrypted=false` → 直接记为"元数据矛盾"，这是后续结论的重要一条。

### Step 2 行/blob 双向对账

**目的**：把"看起来少文件"变成"缺的是哪一类"，定位是删 blob 还是删行。

**命令**：

```bash
# 行数、域分布、freelist 占比
sqlite3 -readonly "$B/Manifest.db" \
  "select count(*) from Files; select domain,count(*) from Files group by domain order by 2 desc limit 20;"
sqlite3 -readonly "$B/Manifest.db" "pragma page_count; pragma freelist_count;"

# 有行无 blob / 有 blob 无行
sqlite3 -readonly "$B/Manifest.db" "select fileID,domain,relativePath from Files" |
  while IFS='|' read -r id dom rel; do
    p="$B/${id:0:2}/$id"
    [ -f "$p" ] || echo "ROW_NO_BLOB $dom $rel"
  done | head -30
```

**失败分支**：`sqlite3` 报 `database is locked` → 先拷贝 `Manifest.db*` 到临时目录（含 `-wal`/`-shm`）再读；`Files` 表结构不同（某些客户端版本有扩展列）→ `pragma table_info(Files)` 先看结构；对账循环太慢 → 用脚本一次读完 `fileID` 集合再与 `find` 结果求差集。

### Step 3 提取 Keychain（按加密状态分流）

**目的**：确认 Keychain 域到底有没有条目，以及能不能解出明文。

**命令**：

```bash
# 加密备份：先用口令解出 keybag，再取 keychain-backup.plist
sqlite3 -readonly "$B/Manifest.db" \
  "select fileID,relativePath from Files where domain='KeychainDomain';"
# 用现成工具解密（示例为通用用法，参数以工具 README 为准）
iphone_backup_decrypt -i "$B" -p '<口令>' -o ./out -f 'KeychainDomain' || true
# 未加密备份：先确认是否真没有该域
sqlite3 -readonly "$B/Manifest.db" "select count(*) from Files where domain='KeychainDomain';"
```

**失败分支**：口令错误 → 工具会报 MAC/填充错误，不要反复试导致误判，换 `mvt-ios decrypt-backup` 复核；`KeychainDomain` 计数为 0 且备份未加密 → 这是设计行为，结论写"该备份类型不含 Keychain"；工具版本不支持当前 iOS 备份格式 → 先 `strings Manifest.plist | grep -i keybag` 确认 keybag 存在，再换工具，别急着写"被清除"。

### Step 4 恢复已删内容

**目的**：从 free page、WAL、孤儿 blob 里把"被删掉的存在性"找回来。

**命令**：

```bash
# 1) SQLite 内置恢复
sqlite3 "$B/Manifest.db" ".recover" > recovered.sql
grep -a 'INSERT INTO' recovered.sql | head -20
# 2) 专收已删记录（undark 类工具），输出到文本后 grep
undark -i "$B/Manifest.db" -o ./undark_out >/dev/null 2>&1 || true
# 3) 孤儿 blob：行里没有的 fileID
comm -23 <(find "$B" -type f -regextype posix-extended -regex '.*/[0-9a-f]{2}/[0-9a-f]{40}' -printf '%f\n' | sort -u) \
         <(sqlite3 -readonly "$B/Manifest.db" "select fileID from Files" | sort -u) | head -20
```

**失败分支**：`.recover` 不存在（老版本 sqlite3）→ 升级或用 `undark`；`-wal` 已被 checkpoint → 恢复面只剩 free page，结论降级为"可能被删"；孤儿 blob 很多且都属同一域 → 更可能是备份中断而不是定向删行，需结合 `Status.plist` 的完成状态判断。

### Step 5 时间线与结论

**目的**：把删除动作放到时间轴上，给出"谁在什么时候动了哪一层"。

**命令**：

```bash
# 三份元数据 + 数据库 + blob 的时间对齐
stat -f '%Sm %N' -t '%Y-%m-%d %H:%M:%S' "$B/Info.plist" "$B/Status.plist" "$B/Manifest.plist" "$B/Manifest.db"
find "$B" -type f -newermt '2026-12-01' -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort | tail -20
# 只读汇总
python3 backup_audit.py --backup "$B" --out audit.md
```

**失败分支**：`find -newermt` 在 BSD find 上不可用 → 用 `stat` 循环加比较；时间全被 touch 改过（全是同一秒）→ 时间线不可用，改用元数据一致性（版本、GUID、UDID）判来源；脚本解析 plist 失败 → 先 `plutil -convert xml1` 转换再喂。

## 常见变体与绕过

1. **只删 blob 不删行**：留一个"有行无 blob"的洞，看起来像传输损坏。痕迹：缺失行集中在某几个域，其余域完好。
2. **只删行不删 blob**：孤儿 blob 是最硬的证据；攻击者往往忘了 `find` 会把它们列出来。
3. **VACUUM 收尾**：把 free page 清干净，`.recover` 失效。痕迹：文件体积骤减、`freelist_count` 归零、页布局与记录数不匹配。
4. **整体替换 `Manifest.db`**：用另一次备份的库顶替。痕迹：`Properties` 与 `Info.plist` 的版本/UDID 不一致、blob 大面积失配。
5. **回填 `Status.plist`**：把 `Date` 改早，制造"备份更早完成"的假象。痕迹：与 blob mtime、`Info.plist` 的 `Last Backup Date` 三方矛盾。
6. **关掉备份加密再重备**：新备份不含 Keychain，看起来"密码全没了"。痕迹：`IsEncrypted` 从 true 变 false、`BackupKeyBag` 消失、备份目录被重建。
7. **在设备侧卸载应用**：设备上的 Keychain 条目随应用消失，但旧备份里还在。痕迹：备份与设备侧状态不一致（需设备侧数据才能看出）。
8. **用另一台设备的备份顶替**：UDID/序列号/机型不符。痕迹：`Info.plist` 的 `Unique Identifier` 与目录名、`Lockdown` 里的设备标识打架。
9. **只保留全量备份、删掉增量**：时间轴上出现"很长的空档 + 突然的全量"。痕迹：`IsFullBackup` 与 `SnapshotState` 的组合、blob mtime 全落在同一天。
10. **改宿主时间**：让所有 mtime 落在同一天。痕迹：与 `Info.plist` 的备份日期、系统日志里的 `backupd` 记录不一致。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `plutil` | 读三份 plist | `-p`、`-convert xml1` |
| `sqlite3 -readonly` | 读 `Manifest.db` | 先拷贝含 `-wal`/`-shm` |
| `sqlite3 .recover` | 恢复已删行 | 3.29 起内置 |
| `undark` | 专收已删 SQLite 记录 | 输出文本后 `grep` 域与路径 |
| `iphone_backup_decrypt` | 解加密备份 | 需口令，参数见 README |
| `iOSbackup` | Python 读备份库 | 适合脚本化遍历 |
| `mvt-ios` | 备份解密与检查 | `decrypt-backup` 子命令 |
| `idevicebackup2` | 命令行做备份 | 可指定全量/增量 |
| `ifuse` | 挂载设备文件系统 | 需越狱/配对，仅取设备侧 |
| `stat` / `find -printf` | mtime 对齐 | BSD 与 GNU 参数不同 |
| `strings` | free page 残留 | `-a`，找 `AppDomain-*` |
| `shasum -a 256` | blob 指纹 | 跨备份比对同一文件 |

只读审计脚本（只读文件、只打印报告）：

```python
#!/usr/bin/env python3
# backup_audit.py —— 只读：备份目录的行/blob 对账与 Keychain 边界检查
# 用法: python3 backup_audit.py --backup "/path/to/Backup/<UDID>" --out audit.md
import argparse, os, plistlib, sqlite3

def load_plist(p):
    """读 plist（xml 或 binary），失败返回空 dict"""
    try:
        with open(p, "rb") as f:
            return plistlib.load(f)
    except Exception:
        return {}

ap = argparse.ArgumentParser()
ap.add_argument("--backup", required=True)
ap.add_argument("--out", default=None)
args = ap.parse_args()
B = args.backup
lines = [f"# 备份审计: {B}", ""]

info = load_plist(os.path.join(B, "Info.plist"))
man = load_plist(os.path.join(B, "Manifest.plist"))
st = load_plist(os.path.join(B, "Status.plist"))
for name, d, keys in (
    ("Info", info, ("Product Version", "Build Version", "Unique Identifier", "Last Backup Date")),
    ("Manifest", man, ("IsEncrypted", "WasPasscodeSet", "Version", "Date")),
    ("Status", st, ("BackupState", "SnapshotState", "IsFullBackup", "Date")),
):
    for k in keys:
        if k in d:
            lines.append(f"- {name}.{k} = {d[k]}")
lines.append(f"- BackupKeyBag 存在: {('BackupKeyBag' in man)}")

db = os.path.join(B, "Manifest.db")
if not os.path.exists(db):
    lines.append("! Manifest.db 不存在，可能是老格式或目录残缺")
else:
    # 拷贝到内存不现实，这里用只读 URI 打开，避免误写
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    cur = con.cursor()
    cur.execute("select count(*) from Files")
    rows_total = cur.fetchone()[0]
    lines.append(f"- Files 行数: {rows_total}")
    cur.execute("select domain,count(*) from Files group by domain order by 2 desc limit 15")
    for dom, c in cur.fetchall():
        lines.append(f"  - {dom}: {c}")
    cur.execute("pragma page_count")
    pc = cur.fetchone()[0]
    cur.execute("pragma freelist_count")
    fc = cur.fetchone()[0]
    lines.append(f"- page_count={pc} freelist_count={fc} (空闲占比 {fc / pc:.1%})" if pc else "- 页统计不可用")
    cur.execute("select count(*) from Files where domain='KeychainDomain'")
    kc = cur.fetchone()[0]
    lines.append(f"- KeychainDomain 行数: {kc}（加密备份才应非 0）")
    cur.execute("select fileID from Files")
    ids = {r[0] for r in cur.fetchall()}
    con.close()

    missing = [fid for fid in ids if not os.path.exists(os.path.join(B, fid[:2], fid))]
    lines.append(f"- 有行无 blob: {len(missing)} / {len(ids)}")
    # 孤儿 blob：目录里存在但不在 ids 中
    orphans = []
    for sub in os.listdir(B):
        d = os.path.join(B, sub)
        if len(sub) == 2 and os.path.isdir(d):
            for n in os.listdir(d):
                if n not in ids:
                    orphans.append(os.path.join(sub, n))
    lines.append(f"- 孤儿 blob: {len(orphans)}")
    for o in orphans[:10]:
        lines.append(f"  - {o}")

lines.append("")
lines.append("结论模板：观察到____；已排除（设计不含/未加密/增量）____；剩余假设____")
report = "\n".join(lines)
print(report)
if args.out:
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report + "\n")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把未加密备份缺 Keychain 当清除 | `KeychainDomain` 为空 | 查 `IsEncrypted`，为 false 即设计行为 |
| 把 ThisDeviceOnly 条目缺失当删除 | 个别密码不在备份里 | 看该条目的保护类，`ThisDeviceOnly` 本就不备份 |
| 用 `Files` 表找时间戳 | 表里没有时间列 | 改用 blob mtime 与三份 plist 的 `Date` |
| 只拷 `Manifest.db` 不拷 `-wal` | 读到的行数偏少、恢复不到最新记录 | 连同 `-wal`/`-shm` 一起拷 |
| 在库上直接 `VACUUM` 或写操作 | 破坏 free page 证据 | 全程只读 URI 打开，或先做镜像 |
| 把孤儿 blob 全归因为"定向删行" | 中断备份也会留孤儿 | 查 `Status.plist` 的完成状态与 `IsFullBackup` |
| 用 UDID 目录名当设备标识 | 目录可被改名 | 以 `Info.plist` 的 `Unique Identifier` 为准 |
| 认为本地备份能反映 iCloud 侧 | 云侧完全不可见 | 结论里显式写"云侧未验证" |

## 进阶方向

- `keychain-backup.plist` 的条目结构与保护类映射在不同 iOS 大版本上的差异（未验证到 2026 年的完整字段表）。
- 备份增量链的还原：多次备份之间 blob 复用率，可用于判断"哪一次备份被动过"。
- SQLite 页级雕刻在 `Manifest.db` 上的召回率：VACUUM 前后对比实验。
- ADP 开启时 iCloud 备份的可见性边界（未验证；取决于账户与区域策略）。
- 无根越狱下 `keychain-2.db` 的删除残留与宿主备份的对照方法。

## 参考来源

- [Keychain data protection | Apple Platform Security](https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web) （访问于 2026-12-14）
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-14）
- [Keychain Services | Apple Developer Documentation](https://developer.apple.com/documentation/security/keychain_services) （访问于 2026-12-14）
- [iphone_backup_decrypt](https://github.com/jsharkey13/iphone_backup_decrypt) （访问于 2026-12-14）
- [MVT - Mobile Verification Toolkit](https://github.com/mvt-project/mvt) （访问于 2026-12-14）
- [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) （访问于 2026-12-14）
- [libimobiledevice](https://github.com/libimobiledevice/libimobiledevice) （访问于 2026-12-14）
- [SQLite Command-Line Interface（`.recover` 等）](https://sqlite.org/cli.html) （访问于 2026-12-14）
