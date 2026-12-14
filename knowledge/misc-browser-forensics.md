---
title: CTF Misc - 浏览器取证
categories: ["misc"]
topics:
  - Chrome forensics
  - Firefox forensics
  - History database
  - Cookies decryption
  - DPAPI
  - Local Storage
  - IndexedDB
  - timeline reconstruction
  - deleted SQLite recovery
  - profile analysis
signals:
  - Chrome
  - Edge
  - Firefox
  - History
  - Cookies
  - Local Storage
  - places.sqlite
  - profile
  - sqlite
  - v10
  - DPAPI
  - sessionstore
  - Bookmarks
  - User Data
load_when: 拿到浏览器 profile 目录、History/Cookies 数据库或 .sqlite 文件，需要还原访问记录、解密凭据或找隐藏 flag 时。
---

# CTF Misc - 浏览器取证

> **适用版本**: Chromium 系（Chrome/Edge/Brave）M80–M13x、Firefox 115 ESR–14x、Safari 17–18
> **最后更新**: 2026-11-29
> **覆盖**: profile 目录结构、History/Cookies/Login Data 解析、v10/v20 加密、Firefox NSS、LevelDB 类存储、时间线、删除恢复
> **参考**: Chromium `components/os_crypt`、SQLite 文件格式、ForensicArtifacts 定义、firefox_decrypt

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [Chrome/Edge 配置目录](#chromeedge-配置目录)
  - [History 库与三类时间戳](#history-库与三类时间戳)
  - [Cookies 与 v10/v20 加密](#cookies-与-v10v20-加密)
  - [Login Data 与 Web Data](#login-data-与-web-data)
  - [Local Storage 与 IndexedDB](#local-storage-与-indexeddb)
  - [Firefox 三件套](#firefox-三件套)
  - [Safari 与其它内核](#safari-与其它内核)
  - [时间线重建](#时间线重建)
  - [已删除记录恢复](#已删除记录恢复)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

拿到一个目录或一批文件时，先定三件事：**哪个浏览器**、**哪个 profile**、**哪个数据库**。

| 观察 | 第一判断 | 第一动作 |
|---|---|---|
| 目录含 `Local State` + `Default/` | Chromium 系 | `jq .os_crypt "Local State"` 看密钥类型 |
| `places.sqlite` + `key4.db` | Firefox | 先拷 `logins.json`、`cookies.sqlite` |
| `History.db` + `Cookies.binarycookies` | Safari | 用 `file` 确认是 SQLite 还是二进制 |
| 只有 `.ldb` / `.log` 文件 | LevelDB（Local Storage/IndexedDB） | `strings -a` 直接捞，别等工具 |
| 数据库 `file` 说 `SQLite 3.x` 但打不开 | 有 `-wal`/`-shm` 伴随文件 | 三个文件一起拷走再开 |
| 文件名是 `History`、`Cookies`、`Login Data` | Chrome 原始库 | 先 `PRAGMA quick_check` 再查询 |

```bash
# 定位浏览器的 User Data 根目录（Windows）
ls "$LOCALAPPDATA/Google/Chrome/User Data" | head
# Linux / macOS
ls ~/.config/google-chrome ~/.config/chromium \
   ~/Library/Application\ Support/Google/Chrome
```

**关键动作：先复制再分析。** 运行中的 Chrome 对 `History`、`Cookies` 持有独占锁（Windows 下是共享锁，SQLite 只读可开但可能读到中间态），复制时会碰到 `-wal` 未合并。用 `sqlite3` 打开副本，或先执行：

```bash
sqlite3 History "PRAGMA wal_checkpoint(TRUNCATE);" 2>/dev/null
```

CI/比赛环境通常只给静态文件，直接 `cp` 即可。Chrome 的 `History` 若被截断（常见于镜像采集），`sqlite3` 会报 `database disk image is malformed`，改用 `undark` 或直接 `strings` 捞 URL。

**五分钟内必须回答**：库能不能开？有多少条 `urls`/`visits`？`encrypted_value` 是否为 `v10/v20` 开头？有没有 `Local State`？这四条决定了后面是纯解析还是必须走 DPAPI 解密。

---

## 核心知识点

### Chrome/Edge 配置目录

Chromium 把「程序配置」和「用户数据」分开，取证价值集中在 `User Data` 下：

| 路径（相对 `User Data/`） | 内容 | 取证价值 |
|---|---|---|
| `Local State` | `os_crypt.encrypted_key`、`os_crypt.audit_enabled` | 解密 Cookies/密码的钥匙来源 |
| `Default/History` | 访问记录、下载、搜索词 | 主时间线 |
| `Default/Cookies` | Cookie 明文/密文 | 会话劫持、flag 常藏在 value |
| `Default/Login Data` | 保存的账号密码（加密） | `origin_url`、`username_value` |
| `Default/Web Data` | 自动填充、信用卡（加密） | 表单里常有 flag |
| `Default/Bookmarks` | JSON 书签树 | 明文，最快的 flag 来源之一 |
| `Default/Local Storage/leveldb/` | 站点 KV（`.ldb`/`.log`） | SPA 的 token/缓存 |
| `Default/IndexedDB/<origin>.indexeddb.leveldb/` | 结构化大对象 | Web 应用离线数据 |
| `Default/Session Storage/` | 会话级 KV | 临时 token |
| `Default/Cache/Cache_Data/` | HTTP 缓存（无扩展名） | 恢复已删页面 |
| `Default/Extensions/<id>/<ver>/` | 扩展代码与 `manifest.json` | 恶意扩展分析 |
| `Default/Sessions/`、`Current Session` | 标签页快照（SNSS 格式） | 崩溃前的页面 |
| `Default/Network/Network Persistent State` | HSTS/QUIC 状态 | 辅助判断访问过哪些域 |

profile 命名：`Default`、`Profile 1`、`Profile 2`…… 与账号的对应关系在 `Local State` 的 `profile.info_cache` 里：

```bash
jq -r '.profile.info_cache | to_entries[] | "\(.key)\t\(.value.name)\t\(.value.user_name)"' "Local State"
```

Edge 的根目录是 `%LOCALAPPDATA%\Microsoft\Edge\User Data`，Brave 是 `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data`，结构完全一致，只是 `Local State` 里多了 `brave` 相关字段。国产套壳浏览器（360、QQ、搜狗）多数沿用 Chromium 布局，但会把 `User Data` 换成 `User Data\Default` 之下的自定义子目录，遇到时先 `find . -name "History" -o -name "Cookies"` 定位。

### History 库与三类时间戳

`History` 是 SQLite，核心表结构（字段随版本增减，下列为 M1xx 常见集合）：

```sql
-- 主表
CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0,
  last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL,
  visit_time INTEGER NOT NULL, from_visit INTEGER,
  transition INTEGER DEFAULT 0, segment_id INTEGER, visit_duration INTEGER);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, current_path LONGVARCHAR,
  target_path LONGVARCHAR, start_time INTEGER NOT NULL, end_time INTEGER,
  received_bytes INTEGER, total_bytes INTEGER, state INTEGER NOT NULL,
  danger_type INTEGER, interrupt_reason INTEGER, tab_url LONGVARCHAR,
  referrer LONGVARCHAR, site_url LONGVARCHAR);
```

常用查询：

```sql
-- 时间线（转本地时间）
SELECT datetime(v.visit_time/1000000-11644473600,'unixepoch','localtime') AS t,
       u.url, u.title, v.transition
FROM visits v JOIN urls u ON u.id = v.url
ORDER BY v.visit_time LIMIT 200;
-- 下载
SELECT datetime(start_time/1000000-11644473600,'unixepoch') AS t,
       target_path, received_bytes, state, tab_url FROM downloads;
-- 搜索词
SELECT datetime(visit_time/1000000-11644473600,'unixepoch'), term
FROM keyword_search_terms;
```

**时间戳坑**：Chrome 用「1601-01-01 起的微秒数」（Windows FILETIME 口径），不是 Unix 纪元。Python 换算：

```python
from datetime import datetime, timedelta
def chrome_time(v):
    return datetime(1601, 1, 1) + timedelta(microseconds=v)   # 直接得 UTC naive
```

三类时间戳同时存在时，优先级：`urls.last_visit_time`（冗余，可能滞后）< `visits.visit_time`（精确到每次访问）< 页面内嵌时间（不可信）。`visits.transition` 的位含义（`CORE_MASK = 0xFF`）能区分「地址栏输入」(0x01 typed)、「链接点击」(0x00 link)、「表单提交」(0x07 form_submit)、「重载」(0x08 reload)、「前进后退」(0x05/0x06)，低位 `0x100` 表示服务端重定向。CTF 里常要求「还原访问顺序」，按 `visit_time` 升序而不是 `id` 升序——`id` 会因删除后复用而乱序。

### Cookies 与 v10/v20 加密

`cookies` 表关键列：`host_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, creation_utc, last_access_utc, samesite, source_scheme`。

- `value` 非空 → 明文，直接读。
- `encrypted_value` 以 `v10`/`v11` 开头 → 旧方案。
- `encrypted_value` 以 `v20` 开头 → Chrome 127+ 的 App-Bound 方案（仅 Windows）。

**v10 解密链**（Windows）：

1. `Local State` → `base64decode(os_crypt.encrypted_key)`，前 5 字节是 `DPAPI` 标记，去掉。
2. `CryptUnprotectData` 解出 32 字节主密钥（用户上下文）。
3. 老版本：`AES-256-CBC`，key = `PBKDF2(master, b"saltysalt", 1, 16)`，IV = 16 个空格；新版本（约 Chrome 80 后）改为 `AES-256-GCM`，`v10` 之后紧跟 12 字节随机 nonce，末尾 16 字节 tag。
4. Linux/macOS 无 DPAPI，key 来自 keyring/Keychain（如 macOS 的 `Chrome Safe Storage`），PBKDF2 迭代次数 1003。

判断该用 CBC 还是 GCM 的实操办法：去掉前缀后长度 = 12 + n + 16 且解密无 padding 异常 → GCM；否则按 CBC 试。不要只写死一种。

**v20 解密链**（Chrome 127+，Windows）：密钥位置变成 `Local State` 的 `os_crypt.app_bound_encrypted_key`，base64 前缀 `APPB`，需要 **(1) SYSTEM 上下文 DPAPI → (2) 用户上下文 DPAPI → (3) 再解一层包裹** 才得到真正用于 AES-GCM 的密钥，且最后一步依赖 Chrome 进程内的验证逻辑。离线分析缺 SYSTEM 权限时，纯脚本路径走不通——需要提权到 SYSTEM（或从内存中 dump 已解包密钥）。Chrome 137+ 又加了 `PostProcessData` 校验层，社区分析仍在推进，具体字段名与版本边界**未验证**。

CTF 里的现实策略：先看是否有 `Local State`；有 `v20` 就优先尝试「SYSTEM DPAPI + 用户 DPAPI」两段式（`runassu/chrome_v20_decryption` 的思路），失败则转向内存镜像或直接放弃解密、从页面缓存/`Local Storage` 找同一份数据。

### Login Data 与 Web Data

`Login Data` 表 `logins`：`origin_url, action_url, username_element, username_value, password_element, password_value, date_created, blacklisted_by_user, times_used`。`password_value` 与 Cookie 同一套 `v10` 加密，解密函数可复用。

`Web Data` 表 `autofill`、`autofill_profiles`、`credit_cards`（卡号 `card_number_encrypted` 同样是 v10）。这两个库经常被忽略，但表单自动填充会记录用户手打的任意文本，包括粘贴过的一次性 flag。

`keyword_search_terms` 与 `segments` 可以把「搜索词 → 访问站点」串起来，是还原「用户想找什么」的最短路径。

### Local Storage 与 IndexedDB

两者都是 LevelDB（Chrome 的 `Local Storage/leveldb/` 下是 `MANIFEST-*`、`*.ldb`、`*.log`）。LevelDB 不是 SQLite，`sqlite3` 打不开。做法：

```bash
strings -a -n 6 "Local Storage/leveldb/000003.log" | grep -iE 'flag|token|auth'
python3 - <<'PY'
from ccl_chromium_reader import ccl_chromium_localstorage  # 需 pip install ccl_chromium_reader
with ccl_chromium_localstorage.LocalStoreDb("Local Storage/leveldb") as db:
    for k, v in db.iter_all():
        print(k, v)
PY
```

`ccl_chromium_reader` 是专门为 Chromium 存储格式写的纯 Python 库，能正确处理 `.ldb` 的 SSTable 与 `.log` 的 WAL，比手搓解析靠谱。没有网络装包时，退化为 `strings` + 观察相邻键名（LevelDB 的 key 前后有长度字节，键名通常可读）。

`IndexedDB` 每个 origin 一个目录：`IndexedDB/https_example.com_0.indexeddb.leveldb/`，里面是「对象存储 → 键值」的二进制编码，`strings` 能捞到 JSON 片段；完整解析用 `ccl_chromium_reader.ccl_chromium_indexeddb`。

### Firefox 三件套

Firefox 的 profile 在 `%APPDATA%\Mozilla\Firefox\Profiles\<随机>.default-release`（Windows）或 `~/.mozilla/firefox/`。

| 文件 | 格式 | 关键表/字段 |
|---|---|---|
| `places.sqlite` | SQLite | `moz_places(url,title,last_visit_date,visit_count)`、`moz_historyvisits(place_id,visit_date,visit_type)`、`moz_bookmarks`、`moz_annos` |
| `cookies.sqlite` | SQLite | `moz_cookies(host,name,value,path,expiry,creationTime,lastAccessed)`，**明文** |
| `logins.json` | JSON | 用户名明文，密码为 NSS 加密串 |
| `key4.db` | NSS | 主密钥库（`password` 为受保护的主口令） |
| `prefs.js` | JS 文本 | `browser.startup.homepage`、下载目录、代理 |
| `formhistory.sqlite` | SQLite | 表单历史（搜索框内容） |
| `sessionstore-backups/recovery.jsonlz4` | mozLz4 | 崩溃前标签页，`lz4` 变体需专用解压 |
| `downloads.json`（旧）/ places 的 `moz_annos` | JSON | 下载记录 |

Firefox 时间戳：`visit_date` 是 **1970 纪元微秒**（PRTime），换算 `datetime(1970,1,1)+timedelta(microseconds=v)`；`cookies.sqlite` 的 `creationTime` 也是 1970 微秒。Safari 则是 2001-01-01 秒（Core Data 纪元）——三个浏览器三种纪元，写脚本时必须先判断再换算，否则时间线整体偏移几十年。

`logins.json` 解密：`key4.db` 里存着主密钥（`password` 表），用 NSS 3DES/AES 对每条 `encrypted` 做解密，密钥用 master password（未设置时为空）派生。工具 `firefox_decrypt` 一条命令搞定：`python3 firefox_decrypt.py /path/to/profile`。

### Safari 与其它内核

- `~/Library/Safari/History.db`：`history_items(url,domain_expansion,visit_count)`、`history_visits(visit_time,history_item,title)`，`visit_time` 是 2001-01-01 起秒数，加上 978307200 变 Unix。
- `~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies`：二进制格式，文件头 `cook`，尾部偏移数组；解析器自己写大约 80 行（读 magic、页数、每页大小、cookie 记录）。
- `~/Library/Safari/Bookmarks.plist`、`Downloads.plist`：plist，`plutil -p` 直接看。
- `~/Library/Safari/LocalStorage/*.localstorage`：SQLite（`key, value` 两列，value 为 UTF-16）。
- 移动端：iOS 备份里的 `Library/Safari/History.db` 与 `AppDomain-com.apple.mobilesafari`；Android Chrome 在 `/data/data/com.android.chrome/app_chrome/Default/`。

### 时间线重建

跨浏览器/跨产物的合并时间线是这类题的最终目标。步骤：

1. 各自换算成 UTC `datetime`，统一成 `(timestamp, source, action, detail)` 四元组。
2. 用 `visits` 补全「访问」、`downloads` 补「下载」、`cookies.creation_utc` 补「首次登录」、`logins.date_created` 补「保存密码」、`Bookmarks.date_added` 补「收藏」。
3. 相邻事件的间隔若集中在 1–3 秒，说明是同一次操作链（打开 → 下载 → 保存），可合并成会话。
4. 会话切分阈值通常取 30 分钟；对 CTF 题（人为构造）常用 5 分钟。

```python
rows = []   # (dt, src, act, detail)
for r in con.execute("SELECT visit_time, url, title FROM visits JOIN urls ON urls.id=visits.url"):
    rows.append((chrome_time(r[0]), "chrome-visit", "open", r[2] or r[1]))
rows.sort(key=lambda x: x[0])
```

### 已删除记录恢复

SQLite 删除记录后：内容仍在页里，只是从页头 cell 指针表移除；`sqlite_sequence` 与 `sqlite_master` 不反映。三条路：

1. **freelist 页扫描**：`PRAGMA freelist_count` 看还有多少空闲页，直接从文件里按页切（页大小在文件头偏移 16，2 字节大端）。
2. **WAL 回放**：`History-wal` 里存着未合并的新页，`sqlite3` 打开时自动回放；若 `-wal` 被单独给出且主库是旧版本，先 `cp` 成同名再打开。
3. **页级工具**：`undark`（按页解析 cell payload，能还原被删行）、`sqlite3_analyzer`（看空洞分布）。

Chrome 还有一层「界面已删、库里还在」的残留：下载记录删除后 `downloads` 行消失，但 `downloads_url_chains` 可能残留；历史删除后 `visits` 行没了，`urls.visit_count` 仍非零。这两个矛盾点经常就是 flag 的入口。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（WebKit 与 Firefox 的时间纪元、SQLite 表结构、AES-GCM 与 DPAPI 的密码学）｜L2 实现/库层（Chromium os_crypt、NSS 与 firefox_decrypt、binarycookies 解析器）｜L3 工具/环境层（浏览器版本策略、profile 路径迁移、WAL 文件、操作系统账户）｜L4 题型/出题层（给静态 profile 还是给内存镜像，要不要真解密）。
- **L1｜三类时间戳纪元**：仍然成立。`History.last_visit_time` 与 `visits.visit_time` 是 1601-01-01 起的微秒数（除以 1e6 再减 11644473600 得 Unix 秒），Firefox 的 `moz_places.last_visit_date` 是 1970 起的微秒数，Safari 用 2001-01-01 起的秒数；在 Python 3.12（2023-10）的 sqlite3 里这三个纪元换算都没变，时间线对不上几乎都是纪元搞错而不是时区。
- **L2｜Cookies 的 v10 与 v20**：窗口收窄。Chrome 127（2024-07）在 Windows 上启用 App-Bound Encryption，加密值前缀从 `v10` 变成 `v20`，密钥绑定 Chrome 自身身份而不是登录用户，同机换进程也解不开；v20 的明文还多一个 32 字节域哈希前缀要先剥掉，旧脚本只判 `v10` 会把 v20 当成明文 base64 处理。
- **L3｜Chrome 96 之前的 Default/Cookies 路径**：已失效。Chrome 96（2021-11）起 `Cookies` 挪到 `Default/Network/Cookies`，`Login Data` 与 `Web Data` 仍在 `Default/` 下，Chrome 121（2024-01）到 13x 都没再挪过；照 2019 年教程直接找 `Default/Cookies` 会扑空，遇到空目录先 `find . -name Cookies -o -name "Login Data"` 定位，别急着判"profile 不全"。
- **L2｜DPAPI 与 Local State 的密钥链**：条件可用。Windows 上 `Local State` 的 `os_crypt.encrypted_key` 是 DPAPI 包过的 AES 密钥，解它需要同一用户的 master key 或域备份密钥，离线镜像还必须配用户密码或 hive；2023 年后的题多给内存镜像或已登录用户的 hive，纯文件镜像若没有 `Protect/` 目录基本解不出。
- **L2｜Firefox 三件套的稳定性**：仍然成立。`places.sqlite`（历史）、`cookies.sqlite`（Cookie 明文，无需解密）、`logins.json` 加 `key4.db`（NSS 加密）这套结构在 Firefox 128 ESR（2024-07）到 140 ESR（2025-06）之间没有变化；`cookies.sqlite` 永远先看，因为 value 是明文，很多题直接把 flag 写进 cookie。
- **L1｜LevelDB 类存储**：仍然成立。Local Storage 与 IndexedDB 都是 LevelDB（`.ldb` 加 `.log`），Chrome 的键名前缀（`META:`、扩展 origin）多年未变；2023 年后的题仍可直接 `strings -a` 捞 flag，装 ldb/plyvel 只在需要还原被压缩的块时才必要。
- **L3｜SQLite WAL 伴随文件**：条件可用。`History` 与 `Cookies` 都是 WAL 模式，只拷主库会丢掉最近事务；必须连同 `-wal`、`-shm` 一起拷走再打开，或在原库上 `PRAGMA wal_checkpoint(TRUNCATE)` 后再读，Python 3.12（2023-10）自带的 sqlite3 在缺少 `-wal` 时只能看到旧快照。
- **L3｜Safari 与 binarycookies**：条件可用。`Cookies.binarycookies` 仍是 `cook` 魔数加大端长度表的结构，解析器多年不用改；Safari 26（2025-09，苹果改用年份式版本号）换了版本体系但文件格式没跟着变，别因为版本号跳变就以为格式换了。
- **L4｜题型迁移**：窗口收窄。2019 年前后是"给 profile 目录，查 History 里的 URL"，2023 年后更多是"给 Windows 镜像加内存镜像，要求解 v20 Cookie 或从 Session 文件还原标签页"；只做 SQL 查询已经不够，得会判加密方案、会恢复未落盘数据。
- **验证**：`file History` 确认是 SQLite 3 且 `PRAGMA quick_check` 通过、`sqlite3 History "select count(*) from urls"` 有数，再谈时间线；Cookie 部分先 `xxd -l 3 Cookies` 或用 Python 读 `encrypted_value[:3]`，看到 `v20` 就别再试 DPAPI 单解，改走 App-Bound 路径或在同机同用户的镜像里解。

## 攻击链与解题流程

**Step 1：清点与哈希。** `find` 出所有 `.sqlite`/无扩展名的已知库名，`sha256sum` 记录，避免分析过程中改坏原件。

**Step 2：判断加密面。** 看 `Local State` 是否存在 `os_crypt.encrypted_key`；看 `Cookies` 的 `encrypted_value` 前缀；看 `Login Data` 是否为空。三者一致：有密钥且有密文 → 必须解；只有密文没密钥 → 找 profile 备份或内存。

**Step 3：明文优先。** 先跑 `Bookmarks`、`Preferences`、`History.urls`、`keyword_search_terms`、`cookies.value`、`Local Storage` 的 `strings`。CTF 中 60% 的 flag 在这一步就出来了，不要一上来死磕 v20。

**Step 4：结构化查询。** 用模板 A 一次性导出 urls/visits/downloads/搜索词/书签，按时间排序。

**Step 5：解密凭据。** v10 走 DPAPI；Firefox 走 `firefox_decrypt`；都失败时回到 Step 3 的缓存与 `Local Storage`，同一份数据往往有非加密副本。

**Step 6：交叉验证。** 用「下载文件名 + 访问 URL + Cookie 域」三者互证；单一产物可能被伪造（`.sqlite` 是文本可编辑的），至少两个来源一致才写进最终答案。

---

## 常见变体与绕过

| 变体 | 现象 | 对策 |
|---|---|---|
| 只给 `History`，不给 `Local State` | 无法解 Cookie | 只做明文分析；尝试 `History` 里的 `downloads.target_path` |
| 数据库被 `VACUUM` | 删除痕迹全无 | 转向 `-wal` 备份、卷影副本、内存镜像 |
| 库被截断 | `malformed` 报错 | `sqlite3 .recover` 或 `strings` 捞 URL |
| 时间戳被清零 | `last_visit_time=0` | 用 `visits.visit_time` 与 `expires_utc` 反推 |
| 多 profile 混放 | 同名库多份 | 按 `Local State` 的 `info_cache` 与修改时间区分 |
| `v20` 无 SYSTEM 权限 | 解不出 | dump `chrome.exe` 内存找已解包密钥；或找页面缓存明文 |
| Chrome 换了 key | 解出乱码 | 检查 `Local State` 是否被替换（时间戳早于库创建时间） |
| 伪装成 Chrome 的 profile | 结构与版本不符 | 查 `Preferences` 的 `profile.created_by_version` |
| LevelDB 只有 `.log` | 无 `.ldb` | 逐条解析 log record（`ccl_chromium_reader` 支持） |

---

## 工具与脚本模板

**模板 A：一次性导出 Chrome 主时间线**

```python
import sqlite3, sys
from datetime import datetime, timedelta

def ct(v):                      # Chrome: 1601 微秒
    return datetime(1601, 1, 1) + timedelta(microseconds=v or 0)

con = sqlite3.connect(sys.argv[1])
q = """SELECT v.visit_time, u.url, u.title, v.transition
       FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.visit_time"""
for t, url, title, tr in con.execute(q):
    print(f"{ct(t):%Y-%m-%d %H:%M:%S}\t{tr:#06x}\t{title[:40]}\t{url[:90]}")
for t, path, rec in con.execute(
        "SELECT start_time, target_path, received_bytes FROM downloads"):
    print(f"{ct(t):%Y-%m-%d %H:%M:%S}\tDOWNLOAD\t{rec}\t{path}")
```

**模板 B：v10 Cookie 解密（GCM/CBC 自适应）**

```python
import base64, json, sqlite3, sys
from Crypto.Cipher import AES
import win32crypt

ls = json.load(open("Local State", encoding="utf-8"))
key = win32crypt.CryptUnprotectData(
        base64.b64decode(ls["os_crypt"]["encrypted_key"])[5:], None, None, None, 0)[1]

def dec(blob):
    if blob[:3] in (b"v10", b"v11"):
        body = blob[3:]
        try:                                   # 新格式：12 字节 nonce + GCM
            c = AES.new(key, AES.MODE_GCM, nonce=body[:12])
            return c.decrypt_and_verify(body[12:-16], body[-16:]).decode()
        except Exception:                      # 老格式：CBC + 空格 IV
            k16 = __import__("hashlib").pbkdf2_hmac("sha1", key, b"saltysalt", 1, 16)
            out = AES.new(k16, AES.MODE_CBC, b" " * 16).decrypt(body)
            return out[:-out[-1]].decode(errors="replace")
    return blob.decode(errors="replace")

con = sqlite3.connect("Cookies")
for host, name, val, enc in con.execute(
        "SELECT host_key, name, value, encrypted_value FROM cookies"):
    print(f"{host}\t{name}\t{val or dec(enc)}")
```

**模板 C：Firefox 全量提取**

```bash
PROFILE="$1"
python3 - <<PY
import sqlite3
con = sqlite3.connect("$PROFILE/places.sqlite")
for v, u, t in con.execute("""SELECT visit_date, url, title FROM moz_historyvisits
                              JOIN moz_places ON moz_places.id=place_id
                              ORDER BY visit_date"""):
    print(v, u, t)
PY
python3 firefox_decrypt.py "$PROFILE"        # 解 logins.json
sqlite3 "$PROFILE/cookies.sqlite" "SELECT host,name,value FROM moz_cookies;"
```

---

## 易错点与验证

- **纪元混用**：Chrome 1601 微秒、Firefox 1970 微秒、Safari 2001 秒，写死转换必错。先 `print` 原始值判断量级（1.3e16 ≈ Chrome，1.7e15 ≈ Firefox）。
- **`-wal` 没拷**：只拷主库会丢掉最近的操作，CTF 里最新那条往往就在 WAL 里。
- **`sqlite3` 打开时改文件**：默认会创建 `-journal`，务必只读打开或先复制。
- **v10 一律用 CBC**：Chrome 80 后大量库是 GCM，硬解得到乱码而非报错。
- **profile 认错**：多账号时 `Default` 未必是主用，看 `Network/TransportSecurity` 的修改时间。
- **`strings` 编码**：Chromium 存储多为 UTF-8，但 `Local Storage/*.localstorage`（Safari）与部分 Windows 产物是 UTF-16LE，需要 `strings -el`。
- **时间线跨时区**：库内是 UTC，`datetime(...,'localtime')` 会把分析机时区带进来，最终报告统一 UTC。
- **伪造判定**：`History` 里的 `title` 与页面内容无关，只信 URL 与 `visits` 计数；`visit_count` 与 `visits` 行数不一致即为编辑痕迹。

---

## 进阶方向

- Chromium 的 SNSS（`Current Session`/`Sessions/Tabs_*`）解析，还原崩溃瞬间的标签页与表单内容。
- 扩展分析：`manifest.json` 的 `permissions` 与 `content_scripts.matches` 能直接定位越权读 cookie 的恶意扩展。
- V8 代码缓存（`Code Cache/js/`）里残留的脚本源码，可用于还原已下线页面逻辑。
- 与 [forensics-windows.md](forensics-windows.md) 联动：DPAPI masterkey、卷影副本、`Amcache` 里的浏览器版本。
- 与 [forensics-linux-memory.md](forensics-linux-memory.md) 联动：Linux 上 Chrome 的密钥在 keyring 里，内存镜像中可直接捞。
- 与 [web-client-side-xss.md](web-client-side-xss.md) 联动：拿到 cookie 后的会话复用路径。

---

## 参考来源

- [Chromium os_crypt 源码目录](https://chromium.googlesource.com/chromium/src/+/main/components/os_crypt/) — 访问于 2026-11-29
- [Google Security Blog: Improving the security of Chrome cookies on Windows](https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html) — 访问于 2026-11-29
- [runassu/chrome_v20_decryption](https://github.com/runassu/chrome_v20_decryption) — 访问于 2026-11-29
- [SQLite: Write-Ahead Logging](https://www.sqlite.org/wal.html) — 访问于 2026-11-29
- [unode/firefox_decrypt](https://github.com/unode/firefox_decrypt) — 访问于 2026-11-29
- [ForensicArtifacts/artifacts（浏览器配置定义）](https://github.com/ForensicArtifacts/artifacts) — 访问于 2026-11-29
- [ElcomSoft: Browser Forensics, App-Bound Encryption and Live Triage](https://blog.elcomsoft.com/2026/01/browser-forensics-in-2026-app-bound-encryption-and-live-triage) — 访问于 2026-11-29