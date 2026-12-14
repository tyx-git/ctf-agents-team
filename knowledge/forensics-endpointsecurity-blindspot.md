---
title: "CTF Forensics - EndpointSecurity 客户端盲区"
categories: ["forensics"]
topics:
  - "EndpointSecurity AUTH 与 NOTIFY 的事件覆盖差异"
  - "ES 事件缺失的三种成因：订阅缺项、生命周期窗口、静音"
  - "系统扩展激活、deadline miss 与统一日志管道的时间线断口"
  - "OpenBSM audit、FSEvents 与文件元数据的补位"
  - "CTF 题面里 ES 空窗的判读与举证"
signals:
  - "统一日志出现 `Namespace ENDPOINTSECURITY, Code 2` 的客户端终止原因"
  - "`systemextensionsctl list` 显示客户端 activated 但导出事件整类缺失"
  - "`/var/audit` 为空、`audit -s` 显示审计未启用，`/dev/auditpipe` 无数据"
  - "同一 exec 在 `log show` 的 launchd 记录里存在而 ES 导出中没有"
  - "ES 导出在固定时刻出现等长空窗，空窗前有 deadline 相关日志"
  - "`es_mute_path` 覆盖的路径上文件操作全部不可见，其它路径正常"
  - "sysdiagnose 的 launchctl/ps 快照含可疑二进制但无其启动事件"
load_when: "题面给出 EndpointSecurity/eslogger 导出、统一日志或 sysdiagnose，且事件时间轴存在空窗、需要判断缺口是订阅缺项、客户端不在运行窗口还是被静音时加载本文"
---

# CTF Forensics - EndpointSecurity 客户端盲区

> **适用版本**：macOS 10.15（Catalina，ES 框架引入）至 2026 年的 13–26 各版本；AUTH deadline 与静音 API 随版本调整，题面机器以 `sw_vers` 为准
> **最后更新**：2026-12-14
> **覆盖**：ES 事件为什么缺、缺了以后拿什么补、如何把"空窗"证成裁剪而不是无活动
> **参考**：Apple EndpointSecurity 文档与 WWDC20 10159、开发者论坛的 deadline 终止报告、OpenBSM audit 手册
> **边界**：与 `misc-macos-endpointsecurity` 分工——那篇讲 ES 客户端开发与事件字段语义，本篇只讲缺口成因与反推；与 `forensics-macos-memory` 分工——那篇从内存镜像取进程与内核对象，本篇只看事件流与日志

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

ES 的缺口有个特征：**看起来像"没发生"，实际是"没人记"**。下面每条都是"看到 A 说明 B"，按顺序过一遍能把缺口从模糊的"少了几条"收敛到具体成因。

| 看到的现象 | 说明 | 下一步 |
| --- | --- | --- |
| 客户端进程在跑，但某一大类事件（如 `unlink`）整类为 0 | 订阅缺项：客户端只 subscribe 了部分 event set | 统计导出里的事件类型直方图，与 ES 官方事件列表求差集 |
| 事件在某刻后全部消失、数秒到数十秒后恢复 | 客户端被 deadline 终止并由 launchd 重启 | 搜 `Namespace ENDPOINTSECURITY`、`deadline`、`es_new_client` 失败日志 |
| 空窗与重启、系统更新、扩展重装对齐 | 生命周期窗口：ES 无回放，窗口内事件永久缺失 | 用 launchd/内核日志证明该时段系统在活动 |
| 只有 NOTIFY 类、没有配套的 AUTH 类 | 订阅语义差异，或客户端只做审计不做阻断 | 区分"可阻断"与"仅通知"，不要用 NOTIFY 的缺失去推断"操作被允许" |
| 某路径（`/dev`、`/System/Volumes/Preboot`、`/private/var/folders`）下事件全 0，别处正常 | `es_mute_path` 静音或路径过滤 | 读客户端配置 plist / 配置描述文件，静音清单本身就是证据 |
| 事件里 `responsible` 进程与真正执行者不符 | 借壳执行，ES 把操作归属到 responsible pid | 追 `es_process_t` 的 ppid/responsible 链，交叉 `log show` 的 posix_spawn |
| `log show` 有对应记录而 ES 没有 | 两条独立管道，采集面不同 | 不能互证；找第三方源（audit、FSEvents、文件元数据） |
| `/var/audit` 空、`audit -s` 未启用 | 内核审计补位不可用，这本身要写进结论 | 不要写成"审计被删"，只写"审计从未开启" |
| 导出文件末尾是半行 JSON、行数与文件大小不匹配 | 采集侧被截断（磁盘满、进程被杀） | 用 `wc -l` 与字节数对账，截断点作为时间上界 |
| sysdiagnose 的 `launchctl list` 有客户端，`log show` 无其启动记录 | 客户端在采集前被卸载或未加载 | 用 launchd 记录倒推卸载时刻，再回看该时刻后的事件 |

一个常被忽略的判据：**ES 事件的时间戳来自内核事件发生时刻，而 `log show` 的时间戳来自用户态写日志的时刻**，两者对同一操作可以差几毫秒到几十毫秒。差得更多时先怀疑时间源，不要直接判"伪造"。

## 核心知识点

### 事件模型：AUTH 与 NOTIFY 不是同一份数据的两种视图

ES 的每个事件类型要么是 AUTH 要么是 NOTIFY，少数成对存在：

- `AUTH_*`：内核在操作**执行前**把消息发给客户端，客户端必须回 `es_respond_auth_result`（或 `es_respond_flags_result`）。不回、回得晚、客户端挂了，都算 deadline miss，默认让操作失败（fail-closed）。
- `NOTIFY_*`：操作**之后**的单向通知，没有返回值，客户端慢不影响操作；代价是队列满时事件可能被丢弃，丢多少客户端不保证知道。
- 成对与不成对：`EXEC`、`OPEN`、`RENAME`、`UNLINK` 这类既有 AUTH 也有 NOTIFY；`EXIT`、`CS_INVALIDATED`、`KEXTLOAD` 这类只有 NOTIFY；`AUTH_MOUNT`、`AUTH_SIGNAL` 只有 AUTH。

取证含义很直接：一份"全量监控"导出如果只含 NOTIFY，它对"阻断"没有感知；只含 AUTH 的导出会漏掉 `exit`、`cs_invalidated` 这种"进程死了/签名失效了"的关键收尾事件。**看到缺 `exit` 先怀疑订阅，不要先怀疑删日志。**

### 事件缺失的三种成因

1. **订阅缺项**。客户端 `es_subscribe` 时只给了部分事件类型；或对特定路径/进程调了静音 API（`es_mute_path`、`es_mute_process`、`es_mute_path_events`，随 SDK 版本逐步补齐）；或导出侧用 `eslogger` 的事件名参数做了过滤。这是 CTF 里最常见的"缺口"，因为题面往往只给一段客户端配置和一段导出。
2. **生命周期窗口**。ES 没有回放缓冲区：客户端没起来之前、被终止到重启之间、系统更新后扩展未重新激活期间，事件不会补发。macOS 11 起系统扩展走激活流程，用户批准、重启、更新都可能留下窗口。
3. **采集与管道**。`log show` 没开 `--info --debug` 会漏掉大量子系统条目；`log collect` 的窗口设小了；`eslogger` 的 predicate 过滤把事件筛掉；NOTIFY 在高负载下被丢弃；导出写到一半磁盘满。

三者的区分方法不同：成因 1 看**事件类型的分布**（整类为 0 但别的类正常），成因 2 看**时间轴**（所有类型同时消失），成因 3 看**采集命令与文件完整性**（末尾截断、行数异常）。

### 客户端生命周期：deadline、终止与重启空窗

`es_message_t.deadline` 是内核给客户端的应答时限。超时后按客户端设置的 deadline miss 模式处理，常见结果是客户端被终止，系统扩展由 launchd 重新拉起，日志里留下：

```
Termination Reason: Namespace ENDPOINTSECURITY, Code 2
EndpointSecurity client terminated because it failed to respond to a message before its deadline
```

开发者论坛在 2024 年报告 Sonoma 上 AUTH 事件的实际 deadline 约 14 秒，随版本、事件类型、客户端设置变化，**具体值以实测为准，不要当常量引用**。重启间隔通常是几百毫秒到数秒，期间的 AUTH 事件要么被拒（fail-closed），要么根本没有客户端可选。

攻击侧用法：制造高频 AUTH 事件（例如 open/exec 风暴）拉长客户端处理队列，逼它 miss deadline，然后在重启空窗里做真正想做的事。代价是 fail-closed 会让自己的操作也被拒，需要重试；而且终止记录必然写进统一日志——这条记录是取证方最好的锚点。

### 统一日志与 ES 是两条独立管道

`logd` 有持久化（`/var/db/diagnostics`）与回放（`log show --archive`），ES 没有。所以：

- **log 有、ES 无**：只能证明采集面不同，不能证明事件被删。反之亦然。
- **ES 有、log 无**：很常见，不是每个 syscall 都会写日志。
- 补位优先级：launchd/`runningboard` 的进程生命周期 → `log show` 的 authd/TCC 授权记录 → `/var/audit`（若启用）→ FSEvents → 文件系统元数据。

FSEvents 的粒度是**目录级**，`/.fseventsd/` 里的记录能证明"某个目录被动过"，但给不出 pid。把它和 `exec` 事件按时间对齐，才能说"是那个进程动的"。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 变化 | 对缺口的影响 | 2026 年现状 |
| --- | --- | --- | --- |
| ES 框架（替代 kauth/OpenBSM） | 10.15 引入 | 用户态客户端成为唯一正规监控面 | 仍是唯一路径；Apple Silicon 上 kext 方案不可行 |
| 系统扩展激活流程 | 11 起强制 | 安装/更新/重启后需重新激活，窗口内无事件 | 激活窗口仍是最稳定的缺口 |
| AUTH deadline + miss mode | 10.15 起，`es_set_deadline_miss_mode` 后续加入 | 超时→终止/重启→空窗 | 仍可被事件风暴触发，但 fail-closed 提高了攻击成本 |
| 静音 API（`es_mute_path` 等） | 12 前后逐步加入（确切版本以 SDK 头文件为准，未验证） | 合法地把路径/进程变成盲区 | 静音配置本身成为审计对象 |
| OpenBSM audit | 10.x 起默认不启用 | 内核审计补位通常不可用 | `/var/audit` 常空；开启动作本身留痕 |
| `eslogger` | 12/13 起随系统提供（以本机 `which eslogger` 为准） | 无需自签客户端即可采集 | 仍是最省事的取证采集器 |
| SIP / SSV | 10.11 起，11 起签名系统卷 | 改 `/System` 下二进制失效 | 传统"替换系统工具"手法已死 |

失效分层要写清楚：2015 年式的"卸载第三方 kext 让 HIDS 失明"在 SIP + 系统扩展模型下已不成立；"替换 `/System` 下的 `log`/`eslogger`"在 SSV 下不成立；"关 SIP 装 kext"在 Apple Silicon 上不是可选路径。**能用的只剩三类：抢在客户端之前、让客户端重启、让客户端静音。** 表内未逐条实测的版本边界，一律按「以版本窗口为准」处理，不要当成跨版本常量。

### 补位：内核与文件系统层还能看到什么

- `/var/audit` + `praudit`：OpenBSM 的 audit trail，含 `exec`/`open`/`rename` 的 subject、path、返回码，字段紧凑（`header,116,11` 这类 event id）。默认关闭，要现场 `audit -n` 才能开；开启后新记录从开启时刻起算。
- FSEvents：`/.fseventsd/*.fseventsd`，路径级变更，能补"文件被动过"。
- 文件元数据：APFS 的 birthtime（`stat -f '%SB'`）、`com.apple.quarantine`、`com.apple.provenance` xattr。
- 内核面：`kmutil showloaded`、`csrutil status`、`systemextensionsctl list`。
- 进程快照：`ps -axo pid,ppid,user,lstart,command`、`launchctl print system`、sysdiagnose 的 `taskinfo`/`spindump`。

## 攻击链与解题流程

### Step 1 定版本与监控面

**目的**：先确认这台机器上"本该有谁在记录"。没有这个前提，任何"缺事件"的判断都站不住。

**命令**：

```bash
sw_vers; csrutil status; systemextensionsctl list
launchctl print system | grep -iE 'endpoint|edr|security|sentinel|crowdstrike'
ps -axo pid,ppid,user,lstart,command | grep -iE 'endpoint|edr|eslogger'
log show --last 24h --info --debug --predicate 'eventMessage CONTAINS "endpointsecurity" OR process == "sysextd"' | tail -80
```

**失败分支**：`systemextensionsctl list` 显示没有任何扩展 → 该机根本没装 ES 客户端，"事件缺失"是设计使然而非裁剪，改走 `forensics-macos-memory` 的内存取证；`log show` 报 archive 不存在或版本过高 → 用 `log collect --last 2h --output case.logarchive` 现场采集，或换同版本 macOS 打开；`launchctl print system` 需要 root，普通权限下用 `sudo` 或不带 system 域的 `launchctl list`。

### Step 2 建立事件覆盖矩阵

**目的**：把"缺了"细化为"缺哪一类"，用来区分订阅缺项与整段缺失。

**命令**：

```bash
# 用系统自带 ES 客户端导出（需 root；事件名参数随版本略有差异）
sudo eslogger exec open rename unlink exit > es.jsonl

# 统计事件类型直方图（不依赖固定 JSON 路径，避免版本差异）
python3 - <<'PY'
import json, collections
c = collections.Counter(); bad = 0
for line in open('es.jsonl', encoding='utf-8', errors='replace'):
    try:
        ev = (json.loads(line).get('event') or {})
    except json.JSONDecodeError:
        bad += 1; continue
    for k in ev: c[k] += 1
print('解析失败行数:', bad)
for k, v in c.most_common(): print(f'{v:8d}  {k}')
PY
```

**失败分支**：`eslogger` 不存在或提示缺少 entitlement → 用题面给的导出文件；导出为空 → 先回 Step 1 确认客户端活着，不要直接判"被删"；`解析失败行数` 大于 0 → 先把截断行单独存证（它是采集侧断点的证据，不是噪声）。

### Step 3 找空窗并对齐时间

**目的**：用高频日志源证明"这段时间系统在活动"，把空窗从"没活动"改写成"应记录而未记录"。

**命令**：

```bash
# 以分钟为桶统计 unified log 条数，低于阈值的桶即为可疑空窗
log show --archive case/system_logs.logarchive --info --debug --style syslog \
  --start "2026-12-13 20:00:00" --end "2026-12-13 23:00:00" \
  | awk '{print substr($0,1,16)}' | uniq -c | awk '$1 < 5'
```

**失败分支**：`log show` 太慢或内存爆 → 把窗口缩到 10 分钟；archive 打不开（archive 版本高于本机 `log`）→ 换同版本或更高版本 macOS，`log` 不向前兼容；输出为空 → 说明该窗口整段没有日志，先确认 `--start/--end` 的时区与 archive 一致（`log show` 默认按本机时区渲染）。

### Step 4 反推原因

**目的**：在三种成因里定一种，并给出可复现判据，而不是"大概是 EDR 挂了"。

**命令**：

```bash
# 1) deadline miss / 客户端重启
log show --last 7d --info --predicate 'eventMessage CONTAINS "ENDPOINTSECURITY" OR eventMessage CONTAINS[c] "deadline"' | tail -100
# 2) 系统扩展激活 / 停用
log show --last 7d --info --predicate 'process == "sysextd" OR process == "systemextensionsctl" OR subsystem == "com.apple.system-extension"' | tail -100
# 3) 静音配置面
sudo find /Library/Application\ Support /Library/Managed\ Preferences -iname '*mute*' -o -iname '*exclu*' 2>/dev/null | head -20
```

**失败分支**：日志里没有 `ENDPOINTSECURITY` 终止记录但事件仍缺 → 转向订阅缺项：把导出的事件类型集合与 ES 官方事件列表求差集；客户端是闭源 EDR 且不提供配置 → 只能写"未覆盖/未订阅"的推断并降置信度，不要写成"被攻击者关闭"。

### Step 5 落结论

**目的**：把结论分成"能证明"与"不能证明"两栏，避免过度断言，也方便评审复核。

**命令**：

```bash
# 只读对账脚本：事件直方图 + 空窗清单 + archive 有而 ES 无的 exec
python3 es_gap_report.py --es es.jsonl --archive-dump log_show.txt --gap 120 --out report.md
```

**失败分支**：脚本的 archive 文本解析失败（`log show` 输出格式随版本变）→ 退回人工抽样：随机取 20 个 exec，逐个在 `log show` 里搜 launchd 记录；命中率低于 50% 说明两份数据本就不重叠，结论只能是"无法互证"，此时应改用 FSEvents/文件元数据独立成链。

## 常见变体与绕过

1. **早 boot 抢跑**：用 LaunchDaemon 在 EDR 的扩展激活前执行动作。痕迹：该 daemon 自身的 `launchd` 记录、`/Library/LaunchDaemons` 的 birthtime 早于扩展激活时间。
2. **事件风暴打爆 deadline**：高频 `open`/`exec` 拉长队列。痕迹：`Namespace ENDPOINTSECURITY, Code 2`、客户端重启、期间被拒操作返回 `EPERM`。
3. **走静音路径**：把载荷与配置放进已被 `es_mute_path` 静音的目录（常见 `/private/var/folders`、`/dev`、`/System/Volumes/Preboot`）。痕迹：静音配置本身、以及"同进程在别处有事件、在此处无事件"的不对称。
4. **借壳执行**：让已获授权的进程（`launchd`、安装器、`osascript`）代为 spawn，ES 把 `responsible` 归到父进程。痕迹：`responsible` 与 `ppid` 链断裂、`posix_spawn` 日志的调用方。
5. **Recovery / 单用户模式改盘**：ES 客户端不加载，事件为零。痕迹：`nvram` 的 boot-args 变更、`/var/db/.AppleSetupDone` 类文件的时间跳变、`log show` 在 boot 记录处出现断层。
6. **嵌套虚拟化**：把动作放进 guest，宿主 ES 只看得到虚拟化进程的 I/O。痕迹：`Virtualization.framework` 进程的异常 I/O 量、guest 磁盘镜像 mtime。
7. **系统更新窗口**：更新后扩展未重新激活，事件停摆。痕迹：`/Library/Receipts`、`softwareupdate` 日志、`systemextensionsctl list` 的 `activated` 状态与时间。
8. **撤销授权**：FDA/TCC 被撤，客户端读不到受保护路径。痕迹：TCC 的 `TCC_MODIFY` 事件、`log show` 的 `tccd` 记录，以及"只有受保护路径缺事件"的分布。
9. **只在 NOTIFY 覆盖的行为上做文章**：`exit`、`cs_invalidated` 无法被阻断，客户端只能事后看；把关键动作放在这些事件的间隙里，事后无法重建因果。痕迹：`cs_invalidated` 的时间与后续 `exec` 的时间差。
10. **墙钟偏移**：改系统时间让 ES 与 log 的时间戳错位。痕迹：APFS 的 `mtime` 与 `mach_absolute_time` 派生的 uptime 不一致、`log show` 出现回退的时间戳。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/字段 |
| --- | --- | --- |
| `eslogger` | 用系统自带客户端导出 ES 事件 | `eslogger exec open`，需 root |
| `log show` | 查统一日志与 `.logarchive` | `--archive --info --debug --start --end --predicate` |
| `log collect` | 现场打包日志归档 | `--last 2h --output case.logarchive` |
| `systemextensionsctl` | 枚举系统扩展状态 | `list`，看 `activated`/`enabled` |
| `launchctl print system` | 看 launchd 托管的客户端 | `program`/`state`/`last exit code` |
| `codesign` | 客户端签名与团队 ID | `-dv --verbose=4` |
| `spctl` | 评估/公证状态 | `-a -vv` |
| `csrutil status` | SIP 状态，决定能否开 audit | 输出 `enabled`/`disabled` |
| `audit` / `praudit` | OpenBSM 开关与读取 | `audit -s`、`praudit -l /dev/auditpipe` |
| `fs_usage` / `opensnoop` | 实时 VFS 活动（dtrace 需关 SIP） | `fs_usage -w -f filesys` |
| `xattr` / `stat` | 文件元数据补位 | `stat -f '%SB %Sm %N'`、`xattr -l` |
| `plutil` | 读客户端配置与静音清单 | `plutil -p`、`plutil -convert json -o -` |

只读对账脚本（读文件、打印报告，不写设备、不改配置）：

```python
#!/usr/bin/env python3
# es_gap_report.py —— 只读：ES 导出 vs 统一日志导出，输出覆盖矩阵与空窗
# 用法: python3 es_gap_report.py --es es.jsonl --archive-dump log_show.txt --gap 120
import argparse, collections, json, re

TS = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")

def load_es(path):
    """读 eslogger JSONL，返回 [(秒级时间串|None, 事件名, 目标路径)] 与坏行数"""
    rows, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                bad += 1          # 截断的尾行是采集断点证据，单独计数
                continue
            ts = (msg.get("time") or msg.get("timestamp") or "")[:19] or None
            for kind, body in (msg.get("event") or {}).items():
                body = body or {}
                target = (body.get("target") or {}).get("path")
                if not target:
                    dest = body.get("destination") or {}
                    target = dest.get("path")
                rows.append((ts, kind, target or "-"))
    return rows, bad

def load_log(path):
    """读 `log show --style syslog` 的文本导出，抽出 (时间, 行内容)"""
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = TS.match(line)
            if m:
                out.append((m.group(1), line.rstrip()))
    return out

def gaps(times, need=None, seconds=120):
    """按时间串求相邻间隔大于阈值的空窗"""
    from datetime import datetime
    pts = sorted({t for t in times if t})
    res = []
    for a, b in zip(pts, pts[1:]):
        try:
            da = datetime.strptime(a, "%Y-%m-%d %H:%M:%S")
            db = datetime.strptime(b, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        d = (db - da).total_seconds()
        if d >= max(seconds, need or 0):
            res.append((a, b, int(d)))
    return res

ap = argparse.ArgumentParser()
ap.add_argument("--es", required=True)
ap.add_argument("--archive-dump", required=True)
ap.add_argument("--gap", type=int, default=120)
args = ap.parse_args()

es_rows, bad = load_es(args.es)
log_rows = load_log(args.archive_dump)
cnt = collections.Counter(k for _, k, _ in es_rows)

print(f"[ES] 事件 {len(es_rows)} 条，坏行 {bad} 条")
for k, v in cnt.most_common():
    print(f"      {v:6d}  {k}")
print(f"[LOG] 日志行 {len(log_rows)} 条，"
      f"覆盖 {log_rows[0][0] if log_rows else '-'} ~ {log_rows[-1][0] if log_rows else '-'}")
print("[空窗] ES 侧:")
for a, b, d in gaps([t for t, _, _ in es_rows], seconds=args.gap):
    print(f"      {a} -> {b}  ({d}s)")
print("[空窗] LOG 侧:")
for a, b, d in gaps([t for t, _ in log_rows], seconds=args.gap):
    print(f"      {a} -> {b}  ({d}s)")
es_paths = {p for _, k, p in es_rows if k in ("exec", "open", "rename", "unlink") and p != "-"}
blob = "\n".join(l for _, l in log_rows)
missing = [p for p in sorted(es_paths) if p not in blob]
print(f"[提示] ES 中出现的路径 {len(es_paths)} 个；在日志导出中找不到字面匹配的 {len(missing)} 个（需人工核）")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"没有事件"当"没有发生" | 导出整段空白就断言目标没执行 | 用 launchd/`ps`/sysdiagnose 的进程快照证明该时段有启动 |
| 把 NOTIFY 当 AUTH | 用 NOTIFY 的缺失去推断"操作被放行" | 查客户端是否调用了 `es_respond_auth_result` |
| 忘开 `--info --debug` | `log show` 少了大量子系统条目，看起来像空窗 | 加参数重跑同一窗口，对比条数 |
| 用高版本 archive 配低版本 `log` | 报错或字段静默丢失 | 版本对齐，必要时在题面镜像里跑 |
| 把 `eslogger` 的事件名过滤当全量 | 结果偏少且"缺得很有规律" | 查命令行历史、比对事件类型分布 |
| 有空窗就断言客户端被攻击 | 忽略了正常重启与更新 | 找 deadline/终止记录、`systemextensionsctl` 状态时间 |
| 时区混用 | 时间整体差 8 小时 | `date -u` 对时，`log show` 输出按本机时区渲染 |
| FSEvents 当进程级证据 | 只能证明目录被动过 | 与 `exec`/`open` 事件按秒对齐后才可归因 |

## 进阶方向

- ES 的 `es_copy_message` 与 `es_process_t` 审计 token 能否在 2026 年版本上稳定重建进程谱系（未验证字段稳定性）。
- macOS 26 的事件集变化：新增/合并的事件类型会改变"覆盖矩阵"的基线，需以 SDK 头文件为准（未验证）。
- 事件风暴到 deadline 的定量模型：客户端处理时长分布 × 事件到达率，可估算"打爆"所需的最小代价。
- 双源时间线一致性打分：把 ES、FSEvents、audit 三源做成加权图，自动定位最可能的裁剪点（未验证在真实镜像上的误报率）。
- SSV/Preboot 上的静音路径清单化，形成"默认盲区地图"。

## 参考来源

- [EndpointSecurity | Apple Developer Documentation](https://developer.apple.com/documentation/endpointsecurity) （访问于 2026-12-14）
- [Build an Endpoint Security app - WWDC20](https://developer.apple.com/videos/play/wwdc2020/10159) （访问于 2026-12-14）
- [es_message_t.deadline](https://developer.apple.com/documentation/endpointsecurity/es_message_t/deadline) （访问于 2026-12-14）
- [apple-oss-distributions/xnu — EndpointSecurity 内核实现](https://github.com/apple-oss-distributions/xnu) （访问于 2026-12-14）
- [EndPointSecurity system extension terminated (deadline) | Apple Developer Forums](https://developer.apple.com/forums/thread/759860) （访问于 2026-12-14）
- [EndpointSecurity client crash reports | Apple Developer Forums](https://developer.apple.com/forums/thread/816553) （访问于 2026-12-14）
- [log(1) man page](https://ss64.com/mac/log.html) （访问于 2026-12-14）
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-14）
