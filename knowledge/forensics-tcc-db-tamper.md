---
title: "CTF Forensics - TCC.db 篡改与授权伪造"
categories: ["forensics"]
topics:
  - "系统库与用户库的权限域差异及 SIP 边界"
  - "access 表字段语义与哪些列可以被伪造"
  - "EndpointSecurity tcc_modify 覆盖与漏报"
  - "WAL/freeblock 里被删授权行的恢复"
  - "Sequoia 之后 responsible process 导致的伪造失效"
signals:
  - "access 表中 auth_value=2 但 csreq 为 NULL"
  - "last_modified 晚于当前 boot 时间或落在未来"
  - "同一 (service, client) 出现两条 auth_value 相反的授权行"
  - "client_type=1 的 client 路径在磁盘上不存在"
  - "auth_reason 取值不在 2/3/4/6 之内（非用户同意/用户设置/系统设置/MDM）"
  - "TCC.db 的 mtime 与 unified log 中 tccd 的最后一条活动时间对不上"
  - "csrutil status 显示 disabled，或 NVRAM 中 csr-active-config 非零"
load_when: "目标出现上述信号、需要判断授权行是伪造还是 tccd 正常写入，或需要从 WAL/空闲页恢复被删授权、从 responsible process 语义反推伪造失效原因时加载本文"
---

# CTF Forensics - TCC.db 篡改与授权伪造
> **适用版本**：macOS 13 Ventura – macOS 27 Golden Gate；`access` 表列集合与 `auth_reason` 枚举随版本增删，所有字段断言以现场 `sqlite3 ... ".schema access"` 为准
> **最后更新**：2026-12-14
> **覆盖**：双库权限域、SIP 与 SSV 边界、可伪造列与不可伪造列、ES `tcc_modify` 的覆盖盲区、WAL/freeblock 恢复、responsible process 语义
> **参考**：文末「参考来源」；`tcc_modify` 的引入版本依据 Apple 开发者论坛讨论，标「未验证」处需实验机复现
> **边界**：TCC 的 GUI 提示与 Gatekeeper 交互见 `knowledge/misc-macos-tcc-gatekeeper.md`；ES 客户端侧的事件订阅与盲区见 `knowledge/misc-macos-endpointsecurity.md`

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

| # | 看到的信号 | 指向的判断 |
|---|---|---|
| 1 | `access` 行 `auth_value=2` 且 `csreq IS NULL` | 未经签名的伪造行：正常用户同意一定带 `csreq` 或可回溯的 `auth_reason` |
| 2 | 行存在但目标 app 从未出现在 `~/Library/Application Support/com.apple.TCC/` 的提示记录里 | 只写库、没走提示流程，`last_reminded` 与 `last_modified` 的差值异常 |
| 3 | `auth_reason` 不在 `2/3/4/6` 范围 | 非「用户同意 / 用户设置 / 系统设置 / MDM 下发」来源，属工具直接写入 |
| 4 | 同一 `(service, client)` 两条记录 `auth_value` 相反且 `last_modified` 只差几秒 | 先插入允许再插入拒绝，或反过来的覆盖式改写 |
| 5 | `client_type=1` 且 `client` 是绝对路径，但该路径不存在或指向 `/tmp` | 典型伪造：把授权绑到一个临时可执行文件 |
| 6 | `last_modified` 大于当前 `kern.boottime` | 时间戳被写成未来，或跨机器复制了库文件 |
| 7 | `boot_uuid` 与当前 boot UUID 不一致 | 库文件来自另一台机器/另一次启动，属于整体复制而非就地修改 |
| 8 | `TCC.db` 的 mtime 变化，但 unified log 里 `tccd` 在该时刻无任何动作 | 绕过 tccd 直接写 SQLite，是「静默篡改」的硬指标 |
| 9 | 用户库里 `access` 行数远少于同类机器，且 `sqlite_sequence` 缺失 | 库被整体删除后由 tccd 重建，历史授权全部清零 |
| 10 | ES 客户端记录了 `tcc_modify` 却没有任何对应 UI 提示事件 | 事件被伪造或客户端订阅不全，需交叉 `AUTH_OPEN` 判读 |

判读要诀：**TCC 是「授权表 + 签名要求」两段式**。只改表不改 `csreq`，或只改 `csreq` 不改表，都会在运行期或日志里露出矛盾。先看 `csreq` 是否为空，再看 `auth_reason`，最后才看时间与 `boot_uuid`。

## 核心知识点

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| macOS 10.15 Catalina | 系统库纳入 SIP 保护，用户库仍需 FDA 才能读写 | 存量镜像里两条库的边界最清晰 |
| macOS 11+ Big Sur | SSV 封印系统卷，`/Library/Application Support` 在 Data 卷但路径受 SIP 保护 | 系统库只能靠关 SIP 或离线挂盘改 |
| macOS 13 Ventura | `csreq` 校验趋严；`client_type=1` 的路径授权要求签名匹配 | 伪造行的「运行期是否生效」开始分叉 |
| macOS 14 Sonoma | 部分服务引入 limited 语义（`auth_value=3`），周期复核变多 | 伪造成「完全允许」反而更容易被复核暴露 |
| macOS 15 Sequoia | TCC 绑定 responsible process：LaunchAgent 的责任进程不是 GUI app，绑到 shell/node 链上的授权不生效 | 伪造行「看起来对、跑起来不生效」，是最新版本的典型陷阱 |
| macOS 15.4+ | ES 新增 `tcc_modify` 事件（据 Apple 开发者论坛讨论） | 覆盖 tccd 路径；**直接 sqlite 写入不触发**，这是已知漏报 |
| macOS 26 Tahoe / 27 Golden Gate | 库结构与列集合继续微调，`REG.db` 仍是多库路径登记入口 | 现状：字段断言必须现场 `.schema` 核对，不能背列名 |
| 关闭 SIP | `csrutil disable` 后可改系统库 | 现状：动作本身在启动记录与 NVRAM 里留痕 |

结论：**2026 年伪造 TCC 的技术难点已经不在「写不进去」，而在「写进去之后运行期是否生效、以及生效时会不会因复核而暴露」**。Sequoia 之后的 responsible process 语义把「能写」和「有用」拆成了两件事。

### 两库一注册表：路径、权限域与谁能写

| 对象 | 路径 | 保护机制 | 谁能写 |
|---|---|---|---|
| 系统库 | `/Library/Application Support/com.apple.TCC/TCC.db` | SIP 路径保护 + 属主 root | 关 SIP 后 root 可写；正常运行期基本写不了 |
| 用户库 | `~/Library/Application Support/com.apple.TCC/TCC.db` | 仅 TCC 自身（需 Full Disk Access） | 拿到 FDA 的进程即可读写 |
| 注册表 | `/Library/Application Support/com.apple.TCC/REG.db` | 同上，系统级 | 只读即可枚举所有 TCC.db 绝对路径 |

关键差异是**保护层级**：系统库是 SIP（内核级封印），用户库是 TCC（策略级门禁）。于是攻击者最省力的路径永远是用户库——只要拿到 FDA，`sqlite3` 一句话就改完了；系统库则需要重启进恢复模式执行 `csrutil disable`，动作痕迹重得多。

实践里常见误判：把「我是 root 却写不了系统库」当成文件损坏。正确解释是 SIP 仍在，`csrutil status` 会直接告诉你答案。

### access 表字段语义与「可伪造 / 不可伪造」分界

```sql
.schema access
SELECT service, client, client_type, auth_value, auth_reason, csreq, last_modified, boot_uuid FROM access LIMIT 5;
```

| 列 | 语义 | 伪造难度 |
|---|---|---|
| `service` | 受保护能力名（如相册、麦克风、完全磁盘访问） | 字符串，随便写；写错服务名则不生效 |
| `client` | bundle id（`client_type=0`）或绝对路径（`client_type=1`） | 随便写 |
| `client_type` | 0=bundle id，1=路径 | 随便写 |
| `auth_value` | 0=拒绝，2=允许，3=受限（版本相关） | 随便写 |
| `auth_reason` | 来源枚举：2 用户同意、3 用户设置、4 系统设置、6 MDM 下发（其余值随版本） | 随便写，但**写错就与 UI 记录矛盾** |
| `csreq` | 代码签名要求二进制块 | **能写但难写对**：需要目标二进制的真实签名要求，且写入内容需与 `client` 实际签名匹配 |
| `last_modified` | Unix 秒 | 随便写，但跨 boot 复制会露 |
| `boot_uuid` | 写入时所处 boot 的 UUID | 跨机器复制时必然不符 |
| `pid`/`pid_version` | 提示发生时请求进程的 pid | 伪造通常留 0 或残留旧 pid |
| `last_reminded` | 上次提示时间 | 与 `last_modified` 的先后关系是判据 |

因此「伪造得出来」的只有一串标量列；`csreq` 才是真正的门槛。把 `csreq` 留空是最常见的偷懒做法，也正是最容易识别的地方——**正常用户同意生成的行几乎不会为空**。

### ES 事件面：tcc_modify 的覆盖与漏报

tccd 是授权表的唯一合法写者。它做的每一次变更理论上都应被观测到：

| 观测手段 | 覆盖范围 | 漏报点 |
|---|---|---|
| ES `tcc_modify`（15.4+） | 经 tccd 的授权增删改 | 直接 `sqlite3` 写入不经过 tccd，**不触发** |
| ES `AUTH_OPEN` / `NOTIFY_OPEN` / `NOTIFY_WRITE` 订阅 TCC.db 路径 | 任何打开库文件的行为 | 需要客户端主动订阅文件事件，且合法读取（备份、tccd 自查）噪声大 |
| unified log 中 `com.apple.TCC` 子系统 | tccd 决策与提示 | 日志可被 `log config` 静音或整体清除 |
| 文件系统 mtime/birthtime | 库被替换或 VACUUM | 只给时间，不给动作 |

所以取证方最稳的组合是：**ES 的 tcc_modify 做「正向白名单」，open 事件做「旁路补充」，unified log 做「内容解释」，mtime 做「时间锚点」**。四条线里任意一条断掉，其余三条仍能给出矛盾点。

反过来，攻击方要真正无痕，必须同时满足：不经 tccd、不在文件系统留 mtime 变化、不改变文件大小、且不触碰订阅了文件事件的 ES 客户端——最后一条在装了 EDR 的机器上基本不可能。这就是「TCC 篡改一定会被看见」的技术理由。

### 删除可恢复：WAL、空闲页与 `.recover`

SQLite 的默认行为是「删除不擦除」：

```bash
cp TCC.db /tmp/TCC.db.copy          # 必须复制，绝不在原文件上操作
sqlite3 /tmp/TCC.db.copy "PRAGMA wal_checkpoint;" 2>/dev/null
sqlite3 /tmp/TCC.db.copy ".recover" | grep -i 'INSERT INTO access' | head
sqlite3 /tmp/TCC.db.copy "PRAGMA freelist_count; PRAGMA page_count;"
```

三层残留，从易到难：

1. **`-wal` 文件**：未 checkpoint 的页镜像里可能包含被删行的旧版本。攻击者删行后若没有正常关闭连接，WAL 里就是完整证据；
2. **空闲页（freelist）**：`DELETE` 只把页标为空闲，内容仍在，直到被复用；
3. **页内槽位**：单条记录被删后，页内未压缩区域仍保留旧字节，`.recover` 之外还可用 `strings` 粗查 `kTCCService` 字样。

真正擦除需要 `PRAGMA secure_delete=ON` 或 `VACUUM`，两者都改变文件形态：`VACUUM` 会重写整库（页数、`page_count` 变化、mtime 跳变），而 `secure_delete` 会把空闲页填零——**「库里没有，但页数明显小于同类机器」也是判据**。

### Sequoia 之后：responsible process 让伪造行「看起来对、跑不起来」

macOS 15 起，TCC 判定不再只看「谁在调用」，还看「责任进程是谁」。这带来两个后果：

1. 把授权绑到 `/bin/sh`、`node`、`python3` 这类解释器上，GUI app 通过 LaunchAgent 拉起时，责任进程链与授权对象不一致，授权**不生效**；
2. 通过 System Settings 授予的授权绑定在 App 上，直接 `sqlite3` 插入的行即使字段齐全，也可能因缺 `csreq` 或责任进程不匹配而被忽略。

这个语义对攻防双方都是陷阱：攻击方以为写成了，取证方以为没写。破解方法是看**运行期证据**而不是库内容——`unified log` 里 `tccd` 是否对该 client 出过「denied」记录，决定了那行到底有没有生效。

## 攻击链与解题流程

### Step 1 定位库文件、权限域与 SIP 状态

**目的**：先确认「有几条库、哪条可写、SIP 是否被关」，这决定了后续所有判据的合法性基线。

**命令**：

```bash
csrutil status
nvram -p | grep -i csr
ls -la "/Library/Application Support/com.apple.TCC/" 2>&1
ls -la "$HOME/Library/Application Support/com.apple.TCC/" 2>&1
sqlite3 "/Library/Application Support/com.apple.TCC/REG.db" "SELECT * FROM sqlite_master WHERE type='table';" 2>&1
```

**失败分支**：`Operation not permitted` 说明终端没有 Full Disk Access，不是库被删——先授权。`REG.db` 打不开时直接用 `find / -name 'TCC.db' 2>/dev/null` 枚举；`csrutil status` 在镜像离线分析时不可用，改查 NVRAM 快照或启动记录。

### Step 2 建 schema 基线并统计可疑比例

**目的**：得到「本机正常行长什么样」，再用它去筛异常。跨版本背列名一定会错，必须现场取 schema。

**命令**：

```bash
cp "$HOME/Library/Application Support/com.apple.TCC/TCC.db" /tmp/u.db
sqlite3 /tmp/u.db ".schema access"
sqlite3 /tmp/u.db "SELECT COUNT(*) AS total, SUM(csreq IS NULL) AS no_csreq, SUM(auth_value=2) AS allowed FROM access;"
sqlite3 /tmp/u.db "SELECT service, COUNT(*) FROM access GROUP BY service ORDER BY 2 DESC LIMIT 10;"
```

**失败分支**：`.schema` 输出为空说明库被加密或文件损坏（TCC.db 明文，出现这种情况通常是文件被截断）；若 `access` 表不存在而只有 `active_policy` 之类，说明版本差异较大，改用 `.tables` 全量枚举后再决定查询哪些表。

### Step 3 筛伪造行：四个正交条件

**目的**：把「可疑」收敛成「可解释」。单看任何一个条件都会误报，四条件同时命中才写结论。

**命令**：

```bash
sqlite3 /tmp/u.db "SELECT service, client, auth_value, auth_reason, last_modified FROM access WHERE csreq IS NULL AND auth_value=2;"
sqlite3 /tmp/u.db "SELECT service, client, COUNT(*) c FROM access GROUP BY service, client HAVING c>1;"
sqlite3 /tmp/u.db "SELECT client FROM access WHERE client_type=1;" | while read -r p; do [ -e "$p" ] || echo "MISSING: $p"; done
sqlite3 /tmp/u.db "SELECT datetime(last_modified,'unixepoch'), service, client FROM access ORDER BY last_modified DESC LIMIT 10;"
```

**失败分支**：`csreq IS NULL` 命中过多（例如整库都是 NULL）时，说明该版本本就不存 `csreq`，此判据失效，退回用 `auth_reason` + `last_modified` + 路径存在性三条件。`client_type=1` 的路径检查在离线镜像上没有意义（路径是宿主机的），此时改用「路径字符串本身是否落在 `/tmp`、`/Users/Shared` 等可疑位置」判断。

### Step 4 从 WAL 与空闲页恢复被删行

**目的**：拿到「被删掉的授权」比拿到「被写入的授权」更有价值——删除动作说明有人不想让你看到某条授权。

**命令**：

```bash
ls -la /tmp/u.db*
sqlite3 /tmp/u.db "PRAGMA freelist_count; PRAGMA page_count;"
sqlite3 /tmp/u.db ".recover" > /tmp/u.recover.sql 2>/dev/null
grep -c 'INSERT INTO access' /tmp/u.recover.sql
strings -a /tmp/u.db | grep -c 'kTCCService'
```

**失败分支**：`.recover` 在旧版 sqlite3 上不可用（报未知命令），改用 `sqlite3 .dump` 或第三方 `undark` 类工具；若 `freelist_count=0` 且 `.recover` 行数与活动行数一致，说明库已被 `VACUUM` 清理过，此时把「页数与同类机器对比」作为辅助判据，不要断言「一定恢复不出」。

### Step 5 交叉定时刻：mtime、ES 事件与 unified log

**目的**：把「有伪造行」升级为「某时刻某人执行了某动作」，这是能写进结论的最小闭环。

**命令**：

```bash
stat -f "%N birth=%SB mtime=%Sm size=%z" /tmp/u.db
log show --last 2d --predicate 'subsystem == "com.apple.TCC"' --info 2>/dev/null | tail -20
log show --last 2d --predicate 'eventMessage CONTAINS "tcc"' 2>/dev/null | tail -10
# ES 客户端侧（需已部署 eslogger 或自研客户端）
eslogger open close write 2>/dev/null | grep -i 'TCC.db' | head
```

**失败分支**：unified log 已清空时，只剩 mtime 与 ES 归档；此时明确写「时间精度受限于文件 mtime，误差可能覆盖整个日志保留窗口」。`eslogger` 需要 root 且需要 TCC 授权（自身也受 TCC 管），拿不到就退回 `fs_usage` 现场观测，或直接声明「无 ES 侧证据」。

## 常见变体与绕过

1. **直接改用户库**：拿到 FDA 后 `INSERT` 一行，`csreq` 留空。最省力也最容易被 `csreq IS NULL` 筛出。
2. **改系统库**：恢复模式 `csrutil disable` 后写入，再开回来。SIP 关闭本身在 NVRAM 与启动记录里留痕。
3. **离线挂盘改**：FileVault 未开时把 Data 卷挂到分析机，直接改两条库，运行期无任何事件。
4. **整体替换库文件**：从另一台机器复制一份「授权齐全」的库。`boot_uuid` 与 `last_modified` 会立刻暴露。
5. **删除用户库让 tccd 重建**：所有授权清零，重建的库 `access` 为空、`sqlite_sequence` 缺失，属于「重置而非伪造」。
6. **`tccutil reset` 单服务**：走 tccd 正路，会留下 `tcc_modify`，隐蔽性最差但最不容易被判定为篡改。
7. **注入已授权进程继承权限**：完全不动库，靠 `task_for_pid`/注入继承 FDA。库无变化，破口在 ES 的 exec/inject 事件与代码签名。
8. **PPPC 描述文件下发**：MDM 推送的授权是「真授权」，不是篡改，只能靠描述文件安装记录与 `profiles show` 判读。
9. **反向伪造（把允许改成拒绝）**：`auth_value` 2→0，制造「工具从未被授权」的假象，用于嫁祸或掩盖。
10. **`VACUUM` 收尾**：清理空闲页残留，代价是库文件被重写、页数与 mtime 变化，形成另一种指纹。

## 工具与脚本模板

| 工具/命令 | 用途 | 注意 |
|---|---|---|
| `sqlite3` | 只读查 `access`、`.schema`、`.recover` | 一律先 `cp`，永不在原件上执行写操作 |
| `sqlite3 "PRAGMA freelist_count"` | 判断空闲页规模 | 与同类机器对比才有意义 |
| `csrutil status` | SIP 状态 | 离线镜像上不可用，需 NVRAM/启动记录替代 |
| `nvram -p` | 读 `csr-active-config` 等变量 | 需要 root；输出可直接作为「SIP 曾被关」证据 |
| `tccutil reset` | 复位授权（仅实验机） | 会经 tccd，留下 `tcc_modify` |
| `codesign -d -r- <bin>` | 导出二进制的签名要求，与 `csreq` 对照 | `csreq` 是 DER 编码，需解码后比 |
| `log show --predicate 'subsystem == "com.apple.TCC"'` | 看 tccd 决策与提示 | 日志可能被 `log config` 静音 |
| `eslogger open close write`（12+） | 现场订阅文件事件 | 自身需要权限与 TCC 授权 |
| `fs_usage` | 观测对 TCC.db 的 open/write | 只在运行中的机器上有效 |
| `mount_apfs -o ro` | 离线只读挂载 Data 卷 | 挂载后绝不写入 |
| `apfs-fuse` | 无 macOS 环境下的只读访问 | 适合 Linux 分析机 |
| `mac_apt` | 批量提取 macOS 制品 | TCC 支持程度随版本变化，需核对输出 |

只读巡检脚本：以只读方式打开 TCC.db，输出伪造候选行（不做任何写入）：

```python
#!/usr/bin/env python3
# 只读巡检：TCC.db 伪造候选行筛查（URI mode=ro，物理上无法写）
# 用法: python3 check_tcc.py /path/to/TCC.db
import os, sys, sqlite3

SUSPICIOUS_REASON = {2, 3, 4, 6}   # 用户同意/用户设置/系统设置/MDM；其余视为异常来源

def main(path):
    if not os.path.exists(path):
        print("文件不存在:", path); return 2
    uri = "file:%s?mode=ro" % path.replace("?", "%3f")
    try:
        con = sqlite3.connect(uri, uri=True)
    except sqlite3.Error as exc:
        print("打开失败（可能被占用）:", exc); return 2

    cols = [r[1] for r in con.execute("PRAGMA table_info(access)")]
    print("access 列:", ", ".join(cols))

    sel = ["service", "client", "auth_value", "auth_reason", "last_modified"]
    for extra in ("csreq", "client_type", "boot_uuid"):
        if extra in cols:
            sel.append(extra)
    rows = list(con.execute("SELECT %s FROM access" % ", ".join(sel)))
    print("总行数:", len(rows))

    hits = 0
    for row in rows:
        rec = dict(zip(sel, row))
        reasons = []
        if "csreq" in rec and rec["csreq"] is None and rec.get("auth_value") == 2:
            reasons.append("允许但 csreq 为空")
        if rec.get("auth_reason") not in (None, *SUSPICIOUS_REASON):
            reasons.append("auth_reason=%s 非标准来源" % rec.get("auth_reason"))
        if "client_type" in rec and rec["client_type"] == 1:
            client = str(rec.get("client") or "")
            if client.startswith(("/tmp/", "/private/tmp/", "/Users/Shared/")):
                reasons.append("路径授权落在临时目录")
        if reasons:
            hits += 1
            print("[?] %s | %s | auth_value=%s | %s" % (rec.get("service"), str(rec.get("client"))[:60],
                                                       rec.get("auth_value"), "; ".join(reasons)))
    print("候选行数:", hits, "（仅为线索，需结合 auth_reason 与真实签名核实）")
    con.close()
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser(
        "~/Library/Application Support/com.apple.TCC/TCC.db")))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 认为 root 就能写系统库 | 报 `Operation not permitted` | `csrutil status` 确认 SIP；未关就要走离线或恢复模式 |
| 把 `csreq` 为空一律当伪造 | 大量误报 | 先看该版本是否普遍存 `csreq`；用同版本干净机做基线 |
| 忽略 `auth_reason` | 漏掉「值合法但来源不对」的行 | 枚举该版本实际取值，超出集合的即异常 |
| 在原件上跑 `.recover` | 可能触发写锁或改变 mtime | 必须先 `cp` 到 `/tmp` 再分析 |
| 把「库没变」当成「没动手」 | 注入已授权进程的手法完全不改库 | 查 ES 的 exec/inject 与代码签名链 |
| 用 GUI 是否弹窗判断授权 | 无头环境不弹窗 | 以库内容 + unified log 中 tccd 决策为准 |
| 跨机器比较 `last_modified` | 时间对不上就断言篡改 | 先比 `boot_uuid` 与系统安装时间，再比具体行 |
| Sequoia 上把伪造行当生效 | 写了但 app 仍然被拒 | 看 `tccd` 的 denied 日志；责任进程是否匹配 |

## 进阶方向

1. **`csreq` 的构造与校验**：研究如何从二进制导出正确的代码签名要求并编码进 `csreq`，以及 tccd 校验时的失败点（未验证在 26/27 上的实现细节）。
2. **`REG.db` 的关系图谱**：把多用户、多容器下的 TCC.db 全量枚举，构建「谁在哪个库里有哪条授权」的图谱，用于发现选择性伪造。
3. **`tcc_modify` 的事件字段级分析**：确定该事件能否区分「UI 同意」与「MDM 下发」，这决定了它能否作为唯一判据（未验证）。
4. **WAL 页级恢复自动化**：把 `.recover` 与页槽位扫描结合，稳定恢复被删授权行及其原始 `last_modified`。
5. **responsible process 链重建**：从 unified log 与进程树还原「责任进程 → 实际执行者」的映射，用于解释伪造行为何不生效。

## 参考来源

- [Apple Platform Security Guide](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-14）
- [MITRE ATT&CK T1548.006 — TCC Manipulation](https://attack.mitre.org/techniques/T1548/006/) （访问于 2026-12-14）
- [Apple Developer Forums — tcc_modify 事件与 sqlite 直改的差异讨论](https://developer.apple.com/forums/thread/792006) （访问于 2026-12-14）
- [Snake & Apple IX — TCC（多库路径与 REG.db）](https://karol-mazurek.medium.com/snake-apple-ix-tcc-ae822e3e2718) （访问于 2026-12-14）
- [Apple Developer — EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity) （访问于 2026-12-14）
- [csrutil(1) man page（xcode-man-pages 镜像）](https://keith.github.io/xcode-man-pages/csrutil.1.html) （访问于 2026-12-14）
- [SQLite CLI 文档（含 .recover）](https://www.sqlite.org/cli.html) （访问于 2026-12-14）
- [mac_apt — macOS 制品解析工具集](https://github.com/ydkhatri/mac_apt) （访问于 2026-12-14）
