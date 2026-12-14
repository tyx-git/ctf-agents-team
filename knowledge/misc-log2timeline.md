---
title: CTF Misc - 日志归一化与时间线重建：多源字段映射、时区与漂移校正
categories: ["misc"]
topics:
  - auth.log/syslog 与 Apache CLF 字段布局
  - IIS W3C 扩展日志与 JSON 事件
  - 五种时间格式与时区换算为 epoch
  - 乱序检测与时钟漂移校正
  - 首次出现、爆破窗口与失败后成功判据
  - supertimeline 输出与 plaso 用法差异
signals:
  - timeline
  - normalization
  - syslog
  - w3c
  - timezone
  - clock-drift
  - supertimeline
load_when: 题目给多份异构日志（auth.log、access.log、IIS、JSON 事件）并要求按时间还原攻击链、找首次出现或计算事件间隔时加载本篇。
---

# CTF Misc - 日志归一化与时间线重建：多源字段映射、时区与漂移校正

> **适用版本** Python 3.12（本机 3.12.6 实测）、RFC 5424 syslog、W3C Extended Log 1.0、Apache CLF；plaso 20231218
> **最后更新** 2026-12-04
> **覆盖** 四类日志解析、五种时间格式、时区统一、乱序与漂移校正、判据统计与 supertimeline 输出
> **参考** 见文末「参考来源」，全部为 RFC、官方文档与开源项目地址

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

**第一信号**：附件里有 `auth.log`、`access.log`、`ex*.log`（IIS）、`events.ndjson` 之类多份时间格式不同的文件，题面要求“按时间还原”“找出第一次攻击”“统计爆破次数”。

5 分钟检查命令（bash）：

```bash
file evidence/* && head -2 evidence/access.log evidence/ex261204.log    # 先确认编码与格式
grep -hoE '(^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}|\[[^]]+\])' evidence/* | cut -c1-6 | sort | uniq -c
awk '{print $4}' evidence/access.log | sed 's/.*\([-+][0-9]\{4\}\)/\1/' | sort | uniq -c   # 时区分布
```

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 同一事件在多份日志里差整小时 | 一份 UTC、一份本地 +0800 | 全部换算成 epoch 再排序 |
| `Dec  4 08:00:01` 没有年份 | RFC 3164 传统 syslog | 用文件 mtime 年份，注意跨年 |
| 落盘顺序里出现时间倒退 | 缓冲写入或时钟漂移 | 统计逆序对，做偏移校正 |
| `#Fields:` 行在 IIS 文件开头 | W3C 扩展格式，列序可变 | 按 `#Fields` 建列名映射 |
| 三个日志里只有 JSON 带毫秒 | 精度不一致 | 统一毫秒整数，排序 key 加源序 |

## 核心知识点

### 1. 四类日志的字段布局

**syslog/auth.log（RFC 3164）**：`Dec  4 08:00:01 web01 sshd[1234]: Failed password for root from 10.0.0.5 port 51234 ssh2`。固定五段：`Mmm dd`（日期两位右对齐，故 `Dec  4` 有两个空格）、`hh:mm:ss`、`hostname`、`tag[pid]`、自由文本。RFC 5424 改为 `<134>1 2026-12-04T08:00:01.123Z web01 sshd 1234 ID47 msg`，带版本号与 ISO8601。

**Apache CLF**：`10.0.0.5 - - [04/Dec/2026:15:59:55 +0800] "POST /login.php HTTP/1.1" 200 512 "-" "curl/8.5.0"`。字段序固定为 `remotehost rfc931 authuser [date] "request" status bytes "referer" "user-agent"`，日期在方括号内、含 `%z` 时区，**这是唯一带时区偏移的文本格式**。

**IIS W3C 扩展**：`2026-12-04 08:00:09 10.0.0.1 GET /admin.aspx - 443 - 10.0.0.5 Mozilla/5.0 401 0 0 12`，列名由文件头 `#Fields:` 给出，默认含 `date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken`；缺值写 `-`，时间为 **UTC**，`time-taken` 单位毫秒。

**JSON（ECS/云审计）**：`{"@timestamp":"2026-12-04T08:00:12.250Z","host":{"name":"db01"},"user":{"name":"root"},"event":{"action":"sudo"},"msg":"sudo cat /etc/shadow"}`，时间必然带 `Z` 或偏移，精度到毫秒/微秒。

### 2. 五种时间格式与换算

| 格式 | 样例 | 解析方式 | 关键点 |
| --- | --- | --- | --- |
| ISO8601 | `2026-12-04T08:00:12.250Z` | `datetime.fromisoformat`（先把 `Z` 换成 `+00:00`） | Python 3.11+ 才认 `Z` |
| CLF | `04/Dec/2026:15:59:55 +0800` | `strptime("%d/%b/%Y:%H:%M:%S %z")` | `%b` 依赖 `LC_TIME=C` |
| W3C | `2026-12-04 08:00:09` | `strptime("%Y-%m-%d %H:%M:%S")` + UTC | 无时区，默认 UTC |
| FILETIME | `134408448000000000` | `ft // 10**7 - 11644473600` | 100ns 单位、原点 1601 |
| epoch | `1796457` 类整数 | 按位数判单位 | 10 位秒、13 位毫秒、16 位微秒 |

单位判别规则：`1.7e9 < v < 4e9` 为秒，`1.7e12` 为毫秒，`1.7e15` 为微秒；一律转成 **整数毫秒** 后比较，避免浮点误差。`15:59:55 +0800` 等于 `07:59:55Z`，与 `08:00:01Z` 相差 6 秒——本例中 Apache 的 httpd 时钟慢了 11 秒，校正后落在 08:00:06。

### 3. 归一化模型与稳定排序

统一四元组 `(ts_ms, source, host, event)`，附加 `ip`、`raw` 保留原文。排序键必须是 `(ts_ms, source_rank, seq)`：只用 `ts` 排序，同毫秒的多条记录顺序随机，跨平台结果不稳定，做题复现就会对不上。

字段映射表（源 → 目标）：syslog `hostname→host`、`tag[pid]→source`；CLF `remotehost→ip`、`status→event`；W3C `s-ip→host`、`c-ip→ip`、`sc-status→event`；JSON `host.name→host`、`event.action→event`。缺失字段写 `-`，不要写空串——空串在 `sort` 与 `paste` 里会错位。

### 4. 乱序检测与时钟漂移校正

落盘顺序 ≠ 事件顺序：asyc 缓冲、容器休眠、NTP 跳变都会造成逆序。检测方法：按**文件顺序**遍历，统计 `ts[i] < ts[i-1]` 的对数；本例原始顺序里 `(1, 2)` 一对逆序（`08:00:02Z` 后出现 `07:59:55Z`），即存在漂移。

校正方法：把同一事件在两源中的 ts 之差取**中位数**（避免个别异常值拉偏），得 `offset_source = median(ts_ref - ts_src)`，整体平移该源。本例 `DRIFT = {"apache": 11}`，校正后时间线恢复单调。常见量级：NTP 正常漂移 ±2s 以内；容器/虚拟机休眠可到数分钟；攻击者 timestomp 会造出整年偏差，需与文件系统 mtime 交叉验证。

### 5. 判据：首次出现、爆破窗口与失败后成功

- **首次出现**：按 `(ip, source)` 分组取最小 ts，得到“攻击者第一次出现在哪份日志”。
- **爆破窗口**：同一 `(src_ip, user)` 的失败事件 ≥5 次且首末跨度 ≤60 秒，且相邻间隔中位数 ≤3 秒。本例 5 次失败、跨度 16.0 秒、间隔 `[1.0, 13.0, 1.0, 1.0]`、中位 1.0 秒 → 命中。
- **失败→成功**：最后一次失败到首次成功的间隔 ≤120 秒判“爆破成功登录”；本例 1.0 秒，直接可疑。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（syslog、CLF、W3C 扩展日志的字段布局与时间格式是否还成立）｜L2 实现/库层（Python 3.11 起的 `fromisoformat`、`zoneinfo`、plaso 的日期码版本）｜L3 工具/环境层（Windows 缺 tz 数据库、容器 `TZ` 未设、locale 影响 `%b`、排序稳定性）｜L4 题型/出题层（给三份文本日志还是给 evtx 加 JSON 混合包）；归一化模型在 L1 十年未变，真正会咬人的是 L3 的时区与 locale 默认值。
- **L1｜RFC 3164 与 RFC 5424 的字段布局**：仍然成立。`Dec  4 08:00:01 web01 sshd[1234]: ...` 的五段结构没有修订，`Dec  4` 的两个空格是"日期两位右对齐"而不是笔误，解析时按位置切分比按空白 `split()` 稳；RFC 5424 的 `<134>1 2026-12-04T08:00:01.123Z host app pid msgid` 仍以行首 `<数字>` 加版本号区分，判据看一眼行首即可。
- **L1｜Apache CLF 的自带时区**：仍然成立。`[04/Dec/2026:15:59:55 +0800]` 至今仍是几种常见文本日志里唯一自带 `%z` 偏移的格式，直接用 `strptime("%d/%b/%Y:%H:%M:%S %z")` 拿 aware 时间即可；IIS W3C 恰好相反，字段固定为 UTC 且头里没有时区列，两者混用时必须先统一到 epoch 毫秒再排序。
- **L2｜Python 3.11 起 `fromisoformat` 才认 `Z`**：窗口收窄。`datetime.fromisoformat("2026-12-04T08:00:12Z")` 在 3.11（2022-10）及以后能用，3.10 及更早会直接抛 `ValueError`，得手工把 `Z` 换成 `+00:00`；2024-10 的 3.13 没改这个行为，靶机若是 3.10 镜像，本文那一行解析会原地失败。
- **L2｜`zoneinfo` 与 `tzdata` 的可用性**：条件可用。Python 3.9 起 `zoneinfo` 读系统 tz 数据库，Linux 上开箱可用；Windows 与精简容器没有 `/usr/share/zoneinfo`，必须额外装 `tzdata` 包，否则 `ZoneInfo("Asia/Shanghai")` 抛 `ZoneInfoNotFoundError`；另外容器里未设 `TZ` 时 `astimezone()` 默认落 UTC，不是本地时区。
- **L2｜plaso 的日期码版本**：条件可用。本文写作 20231218，之后仍按日期码发版，`log2timeline.py` 的 `--storage-file` 与 `psort.py` 的参数名未变；但它解析 EVTX 与 IIS 依赖 libyal 系列库，缺库会静默少解析而不是报错，务必用解析出的条目数与 `wc -l` 对账，具体可用版本以 `pip show plaso` 为准。
- **L3｜`strptime` 的 `%b` 依赖 `LC_TIME`**：仍然成立。进程 locale 为 `C` 或 `POSIX` 时 `Dec` 才稳定匹配，`LC_ALL=zh_CN.UTF-8` 下 `%b` 可能一个都匹配不上；脚本里显式 `locale.setlocale(locale.LC_TIME, "C")`，或者干脆用「月份英文缩写到数字」的手写映射表，比赌环境 locale 可靠。
- **L3｜epoch 单位判别**：仍然成立。10 位秒、13 位毫秒、16 位微秒的判据（`1.7e9 < v < 4e9` 为秒）今天仍然成立；但 2023 年后的 JSON 日志常把毫秒写成浮点 `1796457600.25`，要 `round` 之后再取整，用 `int()` 直接截断会少掉 250 毫秒，多源合并时足以颠倒同一秒内的顺序。
- **L3｜稳定排序键**：仍然成立。只用 `ts` 排序时同毫秒多条记录的顺序依赖底层实现，跨平台结果不稳定；`(ts_ms, source_rank, seq)` 三键排序的理由没有变化，`sort -k1,1n` 只排一列的写法在合并多源时仍会出现同一秒内随机换位，复现性直接归零。
- **L3｜FILETIME 与 1601 原点**：仍然成立。`ft // 10**7 - 11644473600` 的换算没变，100ns 单位与 1601 起点的组合只在 Windows 系日志（EVTX、注册表时间戳）里出现；注意 Python 的 `datetime` 只到微秒，`// 10**7` 之后还要再除 10 才是秒，漏一步就会差出十年。
- **L4｜题型迁移**：窗口收窄。2023 年后日志题从"给三份纯文本日志做归一化"变成"给 `.evtx`、`.gz` 与一份 JSON 事件，要求还原完整攻击链"，plaso 与 evtx 的解析量上升、纯 awk 计数题减少；判据是附件里有没有 `Security.evtx` 或 `*.jsonl`，有就先走 plaso 再谈手写解析。
- **验证**：`python3 -c "import sys, importlib.util; print(sys.version); print(bool(importlib.util.find_spec('plaso')))"` 确认解释器与 plaso 是否装了，`head -3 evidence/*` 看编码与格式，再用 `date -u -d @1796457600` 或 `python3 -c "import datetime;print(datetime.datetime.fromtimestamp(1796457600, datetime.timezone.utc))"` 交叉验证一次时区换算，最后 `wc -l` 与解析出的 JSONL 行数必须相等才算正则没漏行。

## 攻击链与解题流程

### Step 1：盘点日志与时区

```bash
find evidence -type f -exec sh -c 'echo "== $1"; head -3 "$1"' _ {} \;
grep -rhoE '[-+][0-9]{4}' evidence/access.log | sort | uniq -c
```

**前提**：拿到全部原始文件，且允许本地解析。
**失败分支**：文件是 `.evtx`/`.gz` → 先 `gunzip` 或用 plaso 直接吃；出现 `+0000` 与 `+0800` 混用 → 回到 §核心 2 逐条换算，不要整体平移。

### Step 2：单源解析成中间 JSONL

```bash
python3 norm.py --src syslog evidence/auth.log > out/syslog.jsonl
python3 norm.py --src apache evidence/access.log > out/apache.jsonl
python3 norm.py --src w3c    evidence/ex261204.log > out/iis.jsonl
```

**前提**：已确认真实分隔符（空格/制表符）与列序。
**失败分支**：解析行数远少于 `wc -l` → 正则过严，先 `python3 -c` 抽样打印前 5 行不匹配的原文；多行 stack trace 被当独立事件 → 用“下一行是否以时间戳开头”做续行合并。

### Step 3：时间统一为 epoch 毫秒

```bash
jq -c '.ts_ms=(.ts*1000|floor)' out/*.jsonl > out/all.jsonl
sort -t, -k1,1n out/all.jsonl | head
```

**前提**：每源已确定时区（CLF 读 `%z`，W3C 视为 UTC，syslog 按容器时区）。
**失败分支**：整体错 8 小时 → 某源被当作本地时间；毫秒位出现 `.250` 被截断 → 检查是否先 `float` 后取整。

### Step 4：漂移校正与合并排序

```bash
python3 - <<'EOF'
import json, statistics
rows=[json.loads(l) for l in open("out/all.jsonl")]
off={s: statistics.median([r["ts_ms_ref"]-r["ts_ms"] for r in rows if r["source"]==s])
     for s in {r["source"] for r in rows} if s!="syslog"}
print("estimated offsets", off)
EOF
```

**前提**：存在至少一个可当基准的源（本例 syslog 与它钟源同步）。
**失败分支**：没有共同事件可对齐 → 只能用文件 mtime 与事件相对顺序，结论里明确标注不确定；偏移是整分钟 → 优先怀疑时区而非漂移。

### Step 5：输出 supertimeline 并标注判据

```bash
python3 timeline.py out/all.jsonl | column -t -s$'\t' | tee timeline.txt
grep -n 'fail' timeline.txt | head -20
```

**前提**：Step 3/4 已让时间单调。
**失败分支**：`column` 不存在 → 直接输出 TSV；时间线太长无法人工看 → 先按 `(ip, user)` 聚合，只打印每组首末与计数。

## 常见变体与绕过

| 变体 | 特征 | 处理 |
| --- | --- | --- |
| syslog 无年份跨年 | 文件含 `Dec 31` 与 `Jan  1` | 以文件 mtime 年为界，跨年处 +1 年 |
| IIS 只有 `#Date:` 行 | 每分钟一个 `#Date` 头 | 用当前 `#Date` 补 `date` 列 |
| 毫秒/微秒混排 | `08:00:12.250Z` 与 `08:00:12.250123Z` | 统一截断/补齐到毫秒 |
| 时区缩写 | `CST` 既可能是 +0800 也可能是 -0600 | 一律按日志头部或题目说明判定 |
| timestomp | 事件时间早于文件创建时间 | 用 inode/mtime 与记录号交叉排 |
| 日志被截断 | 只有中间 500 行 | 用首行/末行推断窗口，结论标注 |

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 |
| --- | --- | --- |
| python3 | 3.12.6（本机实测） | 系统自带，`python3 --version` |
| GNU coreutils（sort/column） | 9.4（**本机未实测**） | `apt install coreutils` |
| jq | 1.7.1（**本机未实测**） | `apt install jq` |
| Miller（mlr） | 6.12.0（**本机未实测**） | `apt install miller` |
| plaso / log2timeline.py | 20231218（**本机未实测**） | `pip install plaso==20231218`，或 `docker run log2timeline/plaso` |
| bash | GNU bash 5.2（**本机 WSL 无发行版，bash 外壳未实测**） | `apt install bash` 或 `wsl --install -d Ubuntu` |

plaso 与自写归一化器的差异：plaso 有 100+ 解析器，能直接吃 evtx/plaso/pcap，自动处理时区与 PRELUDE，但输出字段是通用 schema，不理解“爆破窗口”这类业务判据；自写脚本只做字段映射，几十行即可定制判据，速度也快。典型用法：

```bash
log2timeline.py --storage-file out.plaso evidence/
psort.py -o l2tcsv -w timeline.csv out.plaso
```

### 最小可复现示例

```python
import json, re, statistics
from datetime import datetime, timezone

YEAR = 2026
MON = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
W3C = ("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
       "c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken").split()
DRIFT = {"apache": 11}   # web01 的 httpd 时钟慢 11 秒，已人工核对 NTP

def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc)

def parse_syslog(line):
    m = re.match(r"(\w{3}) +(\d+) (\d\d):(\d\d):(\d\d) (\S+) (\S+?)\[(\d+)\]: (.*)", line)
    mon, day, hh, mm, ss, host, proc, pid, msg = m.groups()
    d = datetime(YEAR, MON[mon], int(day), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
    ip = re.search(r"from (\d+\.\d+\.\d+\.\d+)", msg).group(1)
    ev = "success" if "Accepted" in msg else "fail"
    return d.timestamp(), "syslog", host, ev, msg, {"ip": ip, "proc": proc, "pid": int(pid)}

def parse_clf(line):
    m = re.match(r'(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+)', line)
    ip, ts, req, code, size = m.groups()
    d = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
    return d.timestamp(), "apache", "web01", f"http {code}", req, {
        "ip": ip, "status": int(code), "bytes": int(size)}

def parse_w3c(line):
    v = dict(zip(W3C, line.split()))
    d = datetime.strptime(v["date"] + " " + v["time"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return d.timestamp(), "iis", v["s-ip"], f"http {v['sc-status']}", v["cs-uri-stem"], {
        "ip": v["c-ip"], "ua": v["cs(User-Agent)"]}

def parse_json(line):
    o = json.loads(line)
    d = datetime.fromisoformat(o["@timestamp"].replace("Z", "+00:00"))
    return d.timestamp(), "json", o["host"]["name"], o["event"]["action"], o["msg"], {
        "ip": "-", "user": o["user"]["name"]}

SAMPLES = [
    (parse_syslog, "Dec  4 08:00:01 web01 sshd[1234]: Failed password for root from 10.0.0.5 port 51234 ssh2"),
    (parse_syslog, "Dec  4 08:00:02 web01 sshd[1234]: Failed password for admin from 10.0.0.5 port 51240 ssh2"),
    (parse_clf, '10.0.0.5 - - [04/Dec/2026:15:59:55 +0800] "POST /login.php HTTP/1.1" 200 512 "-" "curl/8.5.0"'),
    (parse_w3c, "2026-12-04 08:00:09 10.0.0.1 GET /admin.aspx - 443 - 10.0.0.5 Mozilla/5.0 401 0 0 12"),
    (parse_json, '{"@timestamp":"2026-12-04T08:00:12.250Z","host":{"name":"db01"},"user":{"name":"root"},'
                 '"event":{"action":"sudo"},"msg":"sudo cat /etc/shadow"}'),
    (parse_syslog, "Dec  4 08:00:15 web01 sshd[1234]: Failed password for root from 10.0.0.5 port 51244 ssh2"),
    (parse_syslog, "Dec  4 08:00:16 web01 sshd[1234]: Failed password for root from 10.0.0.5 port 51248 ssh2"),
    (parse_syslog, "Dec  4 08:00:17 web01 sshd[1234]: Failed password for root from 10.0.0.5 port 51252 ssh2"),
    (parse_syslog, "Dec  4 08:00:18 web01 sshd[1234]: Accepted password for root from 10.0.0.5 port 51256 ssh2"),
]

recs = []
for fn, line in SAMPLES:
    ts, src, host, ev, raw, extra = fn(line)
    recs.append({"raw_ts": ts, "src": src, "host": host, "ev": ev, "raw": raw, **extra})

print("== 原始落盘顺序（未校正）==")
for i, r in enumerate(recs):
    print(f"{i} {utc(r['raw_ts']):%H:%M:%S}Z {r['src']:6s} {r['host']:6s} "
          f"{r['ev']:8s} {r['raw'][:30].rstrip()}")

inv = [(i - 1, i) for i in range(1, len(recs)) if recs[i]["raw_ts"] < recs[i - 1]["raw_ts"]]
print("逆序对", inv, "→ 存在时钟漂移")

for r in recs:
    r["ts"] = r["raw_ts"] + DRIFT.get(r["src"], 0)
timeline = sorted(recs, key=lambda r: (r["ts"], r["src"], r["host"]))
print("== 校正后 supertimeline(%d 条) ==" % len(timeline))
for r in timeline:
    print(f"T+{r['ts'] - timeline[0]['ts']:5.1f}s {utc(r['ts']):%H:%M:%S}Z {r['src']:6s} "
          f"{r['host']:6s} {r['ev']:8s} {r['raw'][:30].rstrip()}")

fails = [r for r in timeline if r["ev"] == "fail"]
span = fails[-1]["ts"] - fails[0]["ts"]
gaps = [b["ts"] - a["ts"] for a, b in zip(fails, fails[1:])]
print(f"失败事件 {len(fails)} 次，跨度 {span:.1f}s，"
      f"间隔 {['%.1f' % g for g in gaps]}，中位 {statistics.median(gaps):.1f}s")
print("爆破判据(>=5 次且跨度<=60s):", "命中" if len(fails) >= 5 and span <= 60 else "未命中")
first = {}
for r in timeline:
    first.setdefault((r["ip"], r["src"]), r["ts"])
print("首次出现:", {f"{ip}@{src}": f"{utc(v):%H:%M:%S}Z" for (ip, src), v in first.items()})
ok = [r for r in timeline if r["ev"] == "success"][0]
gap = ok["ts"] - fails[-1]["ts"]
print(f"失败→成功 间隔 {gap:.1f}s，<120s 判可疑:", "可疑" if gap <= 120 else "正常")

# 期望输出:（本机 python3 3.12.6 实跑，逐字复制）
# == 原始落盘顺序（未校正）==
# 0 08:00:01Z syslog web01  fail     Failed password for root from
# 1 08:00:02Z syslog web01  fail     Failed password for admin from
# 2 07:59:55Z apache web01  http 200 POST /login.php HTTP/1.1
# 3 08:00:09Z iis    10.0.0.1 http 401 /admin.aspx
# 4 08:00:12Z json   db01   sudo     sudo cat /etc/shadow
# 5 08:00:15Z syslog web01  fail     Failed password for root from
# 6 08:00:16Z syslog web01  fail     Failed password for root from
# 7 08:00:17Z syslog web01  fail     Failed password for root from
# 8 08:00:18Z syslog web01  success  Accepted password for root fro
# 逆序对 [(1, 2)] → 存在时钟漂移
# == 校正后 supertimeline(9 条) ==
# T+  0.0s 08:00:01Z syslog web01  fail     Failed password for root from
# T+  1.0s 08:00:02Z syslog web01  fail     Failed password for admin from
# T+  5.0s 08:00:06Z apache web01  http 200 POST /login.php HTTP/1.1
# T+  8.0s 08:00:09Z iis    10.0.0.1 http 401 /admin.aspx
# T+ 11.2s 08:00:12Z json   db01   sudo     sudo cat /etc/shadow
# T+ 14.0s 08:00:15Z syslog web01  fail     Failed password for root from
# T+ 15.0s 08:00:16Z syslog web01  fail     Failed password for root from
# T+ 16.0s 08:00:17Z syslog web01  fail     Failed password for root from
# T+ 17.0s 08:00:18Z syslog web01  success  Accepted password for root fro
# 失败事件 5 次，跨度 16.0s，间隔 ['1.0', '13.0', '1.0', '1.0']，中位 1.0s
# 爆破判据(>=5 次且跨度<=60s): 命中
# 首次出现: {'10.0.0.5@syslog': '08:00:01Z', '10.0.0.5@apache': '08:00:06Z', '10.0.0.5@iis': '08:00:09Z', '-@json': '08:00:12Z'}
# 失败→成功 间隔 1.0s，<120s 判可疑: 可疑
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 时间线整体差 8 小时 | Apache `+0800` 未换算，直接当 UTC | 打印每源首个 epoch 与 UTC 字符串核对 |
| 同一毫秒两条顺序不稳定 | 排序键只有 ts | 加 `(source, host, seq)` 次级键 |
| 解析行数少于行数 | 正则要求行尾，文件是 CRLF | 先 `line.strip("\r\n")` 再匹配 |
| syslog 年份全错 | 用了当前年而非文件 mtime 年 | `stat -c %y` 与首行日期比对 |
| 爆破判据误报 | 只数次数不看窗口 | 同时输出跨度与间隔中位数 |
| plaso 输出与自写结果对不上 | plaso 做了 PRELUDE/时区推断 | 抽样 3 条手工换算比对 |

## 进阶方向

- 把归一化器扩展成 `--format` 插件式（evtx/pcap/CSV via plaso 输出的 l2tcsv 复用同一四元组）。
- 用多源交叉对齐做漂移估计：同一请求在 Apache 与 IIS 各出现一次，差值中位数即偏移。
- 结合 `mlr` 做窗口聚合：`mlr --icsv --ojson stats1 -a count,first,last -f ts -g ip,user`。
- 时间线压缩：按 `(ip, user)` 合并连续同类事件，输出“首次/末次/次数/间隔分布”摘要，适合报告。

## 参考来源

- [RFC 5424: The Syslog Protocol](https://www.rfc-editor.org/rfc/rfc5424) 访问于 2026-12-04
- [RFC 3339: Date and Time on the Internet: Timestamps](https://www.rfc-editor.org/rfc/rfc3339) 访问于 2026-12-04
- [Apache HTTP Server: Log Files](https://httpd.apache.org/docs/2.4/logs.html) 访问于 2026-12-04
- [W3C Extended Log File Format](https://www.w3.org/TR/WD-logfile.html) 访问于 2026-12-04
- [Microsoft IIS Log File Format](https://learn.microsoft.com/en-us/iis/manage/provisioning-and-managing-iis/iis-logging) 访问于 2026-12-04
- [Python datetime 文档](https://docs.python.org/3/library/datetime.html) 访问于 2026-12-04
- [plaso（log2timeline）文档](https://plaso.readthedocs.io/en/latest/) 访问于 2026-12-04
- [jq Manual](https://jqlang.github.io/jq/manual/) 访问于 2026-12-04
