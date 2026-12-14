---
title: "CTF Forensics - Android logcat/dropbox 清理"
categories: ["forensics"]
topics:
  - "logd 缓冲区分层与 -b 语义"
  - "dropbox 条目命名、配额与两份副本"
  - "tombstone 与 ANR 的落盘位置"
  - "bugreport 缺失段的判读"
  - "清理后的补位源与时间轴重建"
signals:
  - "`logcat -b events -d` 有 `am_proc_start`，但 main 缓冲区无对应进程日志"
  - "`dumpsys dropbox --print` 条目时间戳出现成段跳过"
  - "`/data/system/dropbox` 里 `event_log@*` 与 `SYSTEM_TOMBSTONE@*` 成对缺失"
  - "bugreport 的 `SYSTEM LOG` 段起始时间晚于 `EVENT LOG` 段"
  - "`logcat -g` 显示缓冲区被缩到 64K 级，历史窗口骤减"
  - "`/data/tombstones` 为空但 dropbox 仍有旧的 `SYSTEM_TOMBSTONE`"
  - "`dmesg` 有 `avc: denied` 而 logcat `events` 无对应记录"
  - "`dumpsys batterystats --history` 的应用启动记录与 logcat 对不上"
load_when: "题面给出 Android logcat 导出、dropbox 目录、bugreport 或 tombstone，需要判断缓冲区/崩溃记录是否被清理、清理了哪一层、以及还能从哪些系统服务补回时间线时加载本文"
---

# CTF Forensics - Android logcat/dropbox 清理

> **适用版本**：Android 9–16 的 logd/dropbox/tombstone 行为；缓冲区集合、dropbox 配额与 tombstone 格式随版本变化，具体以题面 build 的 `getprop` 与 `logcat --help` 为准
> **最后更新**：2026-12-14
> **覆盖**：logd 缓冲分层、dropbox 与 tombstone 双副本、清理原语与代价、bugreport 缺段判读、补位源
> **参考**：Android 官方 logcat 与 bugreport 文档、AOSP 的 `logd` 与 `DropBoxManagerService` 源码、ANR 与 tombstone 说明
> **边界**：与 `forensics-android-bugreport` 分工——那篇讲 bugreport 里各段证据怎么读，本篇只讲"为什么缺、缺在哪一层、怎么证明"；与 `mobile-android-sqlite-forensics` 分工——那边做应用数据库取证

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

Android 的日志证据是**分层**的：清掉一层，另外几层还在。所以判读的第一步不是找"缺了什么"，而是找出"哪几层互相矛盾"。

| 看到的现象 | 说明 | 下一步 |
| --- | --- | --- |
| `events` 有 `am_proc_start`，`main` 里没有对应进程日志 | 只清了 main（或应用本身没打日志） | 用 `crash`/`events` 补齐进程启动，再看 `am_proc_died` |
| `logcat -g` 显示缓冲区被改成 64K 级 | 有人调过 `-G` 或 `persist.logd.size` | 缓冲区小会让历史窗口骤缩，等价于"软清理" |
| dropbox 条目时间戳成段跳过 | 目录里被定向删过文件 | 与 `dumpsys dropbox --print` 的计数对账 |
| `event_log@*` 与 `SYSTEM_TOMBSTONE@*` 同批缺失 | 有人按时间批量删 dropbox | 单点缺失可能是自然裁剪，同批缺失才可疑 |
| `/data/tombstones` 空但 dropbox 有旧 `SYSTEM_TOMBSTONE` | 只删了文件副本，没删 dropbox 副本 | 两份副本是关键判据 |
| bugreport 里 `SYSTEM LOG` 段比 `EVENT LOG` 段短很多 | 采集前 main 被清 | 看两段的起始时间差 |
| `dmesg` 有 `avc: denied`，`events` 无对应 | SELinux 拒绝记录没进 logd | 用 `dmesg`/`pstore` 补，不要判"没发生" |
| `dumpsys batterystats --history` 有启动记录，logcat 无 | batterystats 是独立环形缓冲 | 用它的时间戳反推启动时刻 |
| bugreport 缺整段（如无 `DUMPSYS`） | 采集侧中断或被裁剪 | 与 zip 内其他文件、`bugreportz` 进度核对 |
| `ro.build.type=user` 且无 root，却出现被清痕迹 | 清理需要 root/系统权限 | 先想"谁有这个权限"，再去查对应进程 |

一个总原则：**没有 root 就没有"全清"**。user build 上能清 logd 的只有系统进程（`logd` 自身、`system_server`），能删 dropbox 的只有 system/root。题面若给的是普通应用沙箱，所谓"清理"多半只发生在应用自己的日志里。

## 核心知识点

### logd 的缓冲分层与 `-b` 语义

`logd` 把日志按"缓冲区"分桶，每个桶是独立的环形缓冲：

| 缓冲区 | 内容 | 清理后谁还留着 |
| --- | --- | --- |
| `main` | 应用与大部分用户态日志 | `events`、`crash`、dmesg、dropbox |
| `system` | 系统服务日志 | 同上 |
| `crash` | 崩溃摘要（含 tombstone 引用） | `/data/tombstones`、dropbox |
| `events` | 二进制 event tag（`am_proc_start`、`am_crash`、`am_anr`、`boot_progress_*`） | dropbox 的 `event_log` 快照、batterystats |
| `radio` | 基带/电话 | 基带侧日志 |
| `kernel` | 部分内核消息（与 dmesg 不完全等价） | dmesg、pstore |
| `stats` | 统计类（Android 11 起，以版本为准） | statsd 侧 |

`logcat -c` 清的是**当前选中的缓冲区**，不是全部；要全清必须 `-b all -c`。这个语义差是本题材最重要的抓手：只清 `main` 会留下 `events` 里的进程启动/死亡记录，而 `events` 恰好是最难伪造的一层（tag 由系统服务写入，格式二进制）。

缓冲区大小可用 `logcat -g` 查看、`-G` 运行时调整，属性面是 `persist.logd.size`（上限受 `ro.logd.size` 约束）。把缓冲调小不会立刻删数据，但会在很短时间内把历史挤掉——**这是一种不留删除痕迹的"软清理"**，识别点是 `logcat -g` 的数值异常偏小、以及历史窗口与设备运行时长不匹配。

### dropbox：命名、配额与两份副本

`dropbox` 是系统级的"事故收纳箱"，路径 `/data/system/dropbox/`，文件名形如：

```
<tag>@<epoch_ms>.txt.gz
system_server_crash@1765670400123.txt.gz
data_app_anr@1765670400456.txt.gz
SYSTEM_TOMBSTONE@1765670400789.txt.gz
event_log@1765670401000.txt.gz
```

标签集合随版本增删，判读前先 `ls` 看实际有什么，再按标签聚类，不要照抄旧清单。几个关键标签：

- `event_log@*`：在重启/异常时把 `events` 缓冲区快照压缩存下来。**这是清 `logcat` 之后最容易忽略的补位源**——你清了当前缓冲，历史快照还在 dropbox 里。
- `SYSTEM_TOMBSTONE@*`：native 崩溃 tombstone 的 dropbox 副本，与 `/data/tombstones/tombstone_NN` 构成两份。
- `system_server_crash` / `system_server_watchdog` / `data_app_anr`：系统级异常与 ANR 的独立记录。
- `data_app_crash`：Java 崩溃摘要。

`DropBoxManagerService` 按条数与总大小做配额裁剪（常量在 AOSP 里，随版本变化），所以"老条目没了"是常态。判断裁剪是否人为，要看**时间序列是否连续**：配额裁剪是"从最老的开始连续消失"，人为删除通常留下中间的空洞。

### tombstone 与 ANR 的落盘位置

| 证据 | 主副本 | 副副本 | 备注 |
| --- | --- | --- | --- |
| native 崩溃 | `/data/tombstones/tombstone_NN`（Android 10 起另有 `.pb`） | dropbox `SYSTEM_TOMBSTONE@*` | 编号有限，新崩溃会覆盖旧编号 |
| Java 崩溃 | logcat `crash` 缓冲 | dropbox `data_app_crash@*` | 摘要短，正文可能只在 dropbox |
| ANR | `/data/anr/` 的 trace 文件 | dropbox `data_app_anr@*` | 两份内容可能不完全一致 |
| 内核 oops | `dmesg` 环形缓冲 | `/sys/fs/pstore`（若启用） | pstore 可跨重启 |

"编号有限、新覆盖旧"这一点很重要：tombstone 目录里只剩最新几条，不一定是被删，可能只是被新崩溃挤掉。判断依据是**编号连续性**与 dropbox 副本的时间分布——如果 dropbox 里有一条 12 月 10 日的 `SYSTEM_TOMBSTONE`，而 `/data/tombstones` 里最新的是 12 月 12 日且没有 10 日那条，就是删了主副本。

### 清理原语与它们的代价

| 原语 | 效果 | 留下的痕迹 |
| --- | --- | --- |
| `logcat -b main -c` | 只清 main | `events`/`crash` 仍在，进程启动可还原 |
| `logcat -b all -c` | 清所有 logd 缓冲 | dropbox 的 `event_log` 快照、dmesg、batterystats 仍在 |
| `logcat -G 64K` / 改 `persist.logd.size` | 历史窗口骤缩 | `logcat -g` 数值异常；无删除动作可查 |
| `stop logd` / kill logd | 缓冲清空并从零开始 | logd 重启、`logcat -g` 归零、init 的 service 日志 |
| `dmesg -c` | 清内核环 | pstore/ramoops 可能仍有一份 |
| 删 `/data/system/dropbox/*` | 清事故收纳箱 | 目录 mtime、时间序列空洞、`dumpsys dropbox` 计数对不上 |
| 删 `/data/tombstones/*` | 清主副本 | dropbox 副副本仍在 |
| 删 `/data/anr/*` | 清 trace | dropbox `data_app_anr` 仍在 |
| `setprop log.tag.X SILENT` | 抑制某个 tag | 系统侧安装/启动记录仍在 |

代价要写清楚：前三项需要 root 或系统权限；在 user build 上拿不到 root 时，"清理"往往只是应用自己不打日志，那种情况下证据缺口是**应用层**的，系统层完好，结论不能写成"系统日志被清"。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 变化 | 对缺口的影响 | 2026 年现状 |
| --- | --- | --- | --- |
| logd 统一缓冲（替代 `/dev/log`） | Android 5 起 | 缓冲可整块清，也可被缩容 | 仍是主战场 |
| `-b stats` 缓冲 | Android 11 起（以版本窗口为准） | 多一个常被忽略的清理对象 | 常被漏清，是补位点 |
| tombstone 转 protobuf | Android 10 起 `.pb` | 旧文本解析脚本失效 | 文本与 pb 并存 |
| `bugreportz` | Android 7 起 zip 化 | 缺段更隐蔽，需要按段核对 | 仍是标准形态 |
| `READ_LOGS` 收紧 | 4.1 起 signature/privileged，后续继续收紧 | 普通应用读不到系统日志 | 清理与读取都需 root/system |
| dropbox 配额裁剪 | 长期存在 | 旧条目自然消失 | 仍是"证据消失"的头号原因 |
| `persist.logd.logpersistd` | 长期存在 | 可把 logcat 落盘到 `/data/misc/logd/` | 需 root 改属性，仍是加证据而非减证据 |
| dm-verity / AVB | Android 6 起逐步强制 | 改 `/system` 下二进制失效 | 传统"换 logcat 二进制"路线已死 |

失效分层：Android 4.x 时代"`rm /dev/log/*`"早已无效（socket 化 + SELinux）；"替换 `/system/bin/logcat`"在 verity + AVB 下不成立；"`adb shell rm /data/system/dropbox`"在 user build 上会直接 `Permission denied`。今天能用的只剩：**有 root 时按层删、无 root 时让应用自己闭嘴、以及在采集前缩容/重启 logd**。

### bugreport 的缺失段判读

`adb bugreport` 产出的是 zip，正文是一个大文本，用固定分隔符切段：

```
------ SYSTEM LOG (logcat -v threadtime -d *:v) ------
------ EVENT LOG (logcat -b events -v threadtime -d *:v) ------
------ RADIO LOG (logcat -b radio -v threadtime -d *:v) ------
------ SYSTEM PROPERTIES ------
------ VM TRACES ------
------ DUMPSYS ------
```

判读方法：

1. 先数段：缺整段说明采集侧被裁剪或采集器版本不同，不一定是设备被清。
2. 再比段的起始时间：`SYSTEM LOG` 比 `EVENT LOG` 晚很多，说明 main 被清过而 events 没清。
3. 最后看段内空洞：分钟级空窗持续十分钟以上才值得怀疑，短空窗在低负载设备上正常。

因为 bugreport 是"采集时刻的一次快照"，它不保存历史；**缺失段只能证明采集时缓冲区为空，不能证明历史上没发生过**。要证明后者必须找 dropbox 的 `event_log` 快照或 batterystats。

## 攻击链与解题流程

### Step 1 定 build 与证据面

**目的**：确认这台机器上哪些层本来存在、哪些被版本裁掉了，避免把版本差异当清理。

**命令**：

```bash
adb shell getprop ro.build.version.release
adb shell getprop ro.build.type            # user / userdebug / eng 决定有没有 root
adb shell getprop ro.build.fingerprint
adb shell logcat -g                        # 每个缓冲的大小与占用
adb shell ls -la /data/system/dropbox 2>&1 | head -20
adb shell ls -la /data/tombstones /data/anr 2>&1 | head -20
```

**失败分支**：`/data/system/dropbox` 报 `Permission denied` → 说明不是 root，改用 `adb shell dumpsys dropbox --print` 从服务侧读；`logcat -g` 报 `unknown option` → 旧版本 logcat，改用 `logcat -s` 探活并从 bugreport 里取缓冲信息；`getprop` 被限制 → 从 bugreport 的 `SYSTEM PROPERTIES` 段取。

### Step 2 分层采集

**目的**：把每一层单独落盘，后面才能做"层间矛盾"分析。

**命令**：

```bash
adb shell logcat -b all -d -v threadtime > logcat_all.txt
adb shell logcat -b events -d -v threadtime > events.txt
adb shell dmesg > dmesg.txt 2>/dev/null || adb shell cat /proc/kmsg > dmesg.txt
adb shell dumpsys dropbox --print > dropbox.txt
adb shell dumpsys batterystats --history > batterystats.txt
adb bugreport ./case.zip
```

**失败分支**：`dmesg` 报 `Operation not permitted` → 从 bugreport 的 `KERNEL LOG` 段或 `/sys/fs/pstore` 取；`dumpsys dropbox --print` 输出被截断（大量条目）→ 按标签分次取 `--print <tag>`；`adb bugreport` 卡住 → 改 `adb shell bugreportz` 并轮询进度，或用 `adb exec-out bugreportz -p`。

### Step 3 找层间矛盾

**目的**：定位"哪一层被清"，而不是笼统说"日志不全"。

**命令**：

```bash
# events 里有进程启动，main 里有没有对应 pid 的第一条日志
grep -a 'am_proc_start' events.txt | head -20
# crash 缓冲里的崩溃编号
grep -a -E 'FATAL EXCEPTION|tombstone' logcat_all.txt | head -20
# dropbox 标签分布与时间戳序列
ls -la /data/system/dropbox 2>/dev/null | awk '{print $6,$7,$8,$9}' | head -30
# 缓冲区大小是否被缩过
adb shell logcat -g | grep -E 'main|system|crash|events'
```

**失败分支**：`events.txt` 为空但 logcat 有 main → `events` 被单独清过，或该 build 关闭了 events；两者都用 dropbox 的 `event_log` 快照补。`dropbox` 无法直接列目录 → 用 `dumpsys dropbox --print` 的条目头解析时间戳，与被删目录的 mtime 对比。

### Step 4 用独立缓冲补时间轴

**目的**：用不归 logd 管的环形缓冲（batterystats、usagestats、pstore）重建"某进程在某时刻跑过"。

**命令**：

```bash
# batterystats 的历史事件（应用启停、唤醒）
grep -a -E '^\s*\+|^\s*-' batterystats.txt | head -40
# 包安装/更新时间：与日志里的安装记录对账
adb shell dumpsys package com.example.app | grep -E 'firstInstallTime|lastUpdateTime'
# pstore 里是否有跨重启的内核记录
adb shell ls -la /sys/fs/pstore 2>/dev/null
# boot 标识与 uptime，用于校验时间轴是否跨重启
adb shell cat /proc/sys/kernel/random/boot_id
adb shell cat /proc/uptime
```

**失败分支**：`batterystats` 段被 `--history` 参数裁掉 → 试 `dumpsys batterystats --history --charged`；`pstore` 为空是常态，不要据此说"没有内核记录"；`boot_id` 与日志时间对不上 → 说明中间重启过，时间轴要按 boot 分段，不能直接相减。

### Step 5 出结论并标注可恢复性

**目的**：把"清了哪几层、在哪个窗口、还能不能恢复"写成可复核的三段式。

**命令**：

```bash
# 解 bugreport 并做段级完整性检查
unzip -o case.zip -d case
python3 bugreport_audit.py --txt case/bugreport-*.txt --gap 600 --out audit.md
```

**失败分支**：bugreport 是 `bugreportz` 流式格式（无 txt）→ 先 `bugreportz -s` 拉全量再解；脚本没识别到段分隔符（厂商改过格式）→ 回退 `grep -n '^------'` 人工列段；时间戳被厂商改成非标准格式 → 用 `awk` 取固定列或直接人工抽样。

## 常见变体与绕过

1. **只清 main**：最省事也最容易露馅。痕迹：`events` 的 `am_proc_start`/`am_proc_died` 完整，main 里找不到对应 pid 的首条日志。
2. **全清 logd 但不动 dropbox**：`event_log` 快照把事件缓冲又还回来了。痕迹：dropbox 里存在覆盖同一时段的 `event_log@*`。
3. **缩容代替删除**：`logcat -G 64K` 之后历史自然滚掉。痕迹：`logcat -g` 数值异常、历史窗口远短于 uptime。
4. **重启 logd**：`stop logd` 后缓冲从零开始。痕迹：init 的服务状态变化、`logcat -g` 的 `max` 与 `now` 都归零、dropbox 里出现新的 `SYSTEM_BOOT` 类条目。
5. **删 tombstone 文件但留 dropbox 副本**：最典型的"删一半"。痕迹：两处编号/时间不匹配。
6. **删 ANR trace 但留 dropbox**：`data_app_anr` 里仍有关键堆栈。痕迹：`/data/anr` 空而 dropbox 有条目。
7. **清 dmesg 但 pstore 未清**：oops 跨重启残留。痕迹：`/sys/fs/pstore` 有 `dmesg-ramoops-*`。
8. **应用层自我审查**：`setprop log.tag.X SILENT`、关闭自身日志。痕迹：系统侧安装/启动/权限记录仍在，只是应用不写。
9. **改时区/时间**：让时间轴错位，掩盖操作窗口。痕迹：`dmesg` 的单调时间与 logcat 墙钟对不上、跨 boot 的时间回退。
10. **只删最新一段 dropbox**：保留旧条目让目录看起来"有历史"。痕迹：时间序列中间空洞、`dumpsys dropbox` 计数与目录文件数不一致。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `adb` | 设备交互 | `exec-out` 避免换行污染二进制 |
| `logcat` | 分缓冲导出 | `-b all -d -v threadtime`、`-g` 看容量 |
| `dumpsys dropbox` | 从服务侧列条目 | `--print`、`--print <tag>` |
| `dumpsys batterystats` | 独立历史缓冲 | `--history` |
| `dumpsys package` | 安装/更新时间 | `firstInstallTime`、`lastUpdateTime` |
| `bugreport` / `bugreportz` | 全量快照 | zip 内文本分段 |
| `unzip` | 拆 bugreport | `-o -d case` |
| `zcat` / `gzip -dc` | 读 dropbox 的 `.gz` | 条目本身是压缩文本 |
| `strings -a` | 二进制缓冲取字符串 | events 缓冲是二进制 tag |
| `sqlite3 -readonly` | 读 `settings`/`packages` 库 | 需 root 拷出 |
| `pstore` 工具 | 跨重启内核记录 | `/sys/fs/pstore` 只读即可 |
| `xxd` | 二进制结构确认 | 判断 events 是否被截断 |

只读审计脚本（只读文本、只打印报告）：

```python
#!/usr/bin/env python3
# bugreport_audit.py —— 只读：bugreport 分段完整性 + logcat 时间空窗
# 用法: python3 bugreport_audit.py --txt bugreport-xxx.txt --gap 600
import argparse, re
from datetime import datetime

SECTION = re.compile(r"^------ (.+?) ------")
TS = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})")

def parse(path):
    """返回 [(段名, 起始行号, 首条时间, 末条时间, 行数)]"""
    sections, cur = [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    for i, line in enumerate(lines):
        m = SECTION.match(line)
        if m:
            if cur:
                cur["end"] = i
                sections.append(cur)
            cur = {"name": m.group(1), "start": i, "first": None, "last": None}
            continue
        if cur is not None:
            t = TS.match(line)
            if t:
                if cur["first"] is None:
                    cur["first"] = t.group(1)
                cur["last"] = t.group(1)
    if cur:
        cur["end"] = len(lines)
        sections.append(cur)
    for s in sections:
        s["lines"] = s["end"] - s["start"]
    return sections

def gaps(first, last, need=600):
    """按首末时间粗估跨度，仅用于提示；精确空窗需逐行扫"""
    try:
        a = datetime.strptime(first[:19], "%Y-%m-%d %H:%M:%S")
        b = datetime.strptime(last[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None
    return int((b - a).total_seconds())

ap = argparse.ArgumentParser()
ap.add_argument("--txt", required=True)
ap.add_argument("--gap", type=int, default=600)
ap.add_argument("--out", default=None)
args = ap.parse_args()

secs = parse(args.txt)
report = ["# bugreport 段级审计", "", "| 段 | 行数 | 首条时间 | 末条时间 | 跨度(s) |", "| --- | --- | --- | --- | --- |"]
seen = set()
for s in secs:
    span = gaps(s["first"], s["last"])
    report.append(f"| {s['name']} | {s['lines']} | {s['first'] or '-'} | {s['last'] or '-'} | {span if span is not None else '-'} |")
    seen.add(s["name"].split("(")[0].strip())

expect = ["SYSTEM LOG", "EVENT LOG", "SYSTEM PROPERTIES", "DUMPSYS"]
missing = [e for e in expect if not any(e in n for n in seen)]
report += ["", f"缺失的关键段: {missing or '无'}",
           "", "判读提示：段缺失只说明采集时该缓冲为空，不等于历史上没发生；"
           "需用 dropbox 的 event_log / batterystats 交叉。"]

text = "\n".join(report)
print(text)
if args.out:
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(text + "\n")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `logcat -c` 当全清 | 只传了 `-b main`，events 还在 | 用 `-b events -d` 复核进程启动记录 |
| 把 dropbox 配额裁剪当人为删除 | 最老的条目成批消失 | 看是否从最老连续消失；人为删通常留空洞 |
| 把 tombstone 覆盖当删除 | 目录里只剩最新几条 | 查 dropbox 副本与编号连续性 |
| 认为 bugreport 保存历史 | 缺段就断言"被清理" | bugreport 只是采集时刻快照 |
| 忽略 `-b stats` | 只清了 main/system/crash | 该缓冲里常有异常统计 |
| 用 `dmesg` 时间直接对齐 logcat | 差出开机时长 | 用 uptime 与 boot_id 分段换算 |
| user build 上假设有 root | 清理痕迹解释不通 | 先看 `ro.build.type` 与 `id` 输出 |
| 把应用不打日志当系统被清 | main 缺、系统段完好 | 看安装/启动/权限等系统侧记录是否还在 |

## 进阶方向

- `statsd`/`incidentd` 的独立留存与 logd 清理之间的对抗关系（未验证在 Android 15/16 上的具体行为）。
- dropbox 配额常量在各版本 AOSP 里的取值与裁剪顺序（需按 tag 版本读源码，未验证）。
- `events` 二进制 tag 的解析器版本适配：tag 数值随版本增删，映射表需按 build 更新。
- pstore/ramoops 在厂商内核上的可用率统计，决定"跨重启补位"能不能写成标准步骤。
- 用 batterystats 的启动序列做"最小活动证据集"，量化某窗口内设备是否真的空闲。

## 参考来源

- [logcat | Android Developers](https://developer.android.com/tools/logcat) （访问于 2026-12-14）
- [Capture and read bug reports | Android Developers](https://developer.android.com/studio/debug/bug-report) （访问于 2026-12-14）
- [Android Debug Bridge (adb) | Android Developers](https://developer.android.com/studio/command-line/adb) （访问于 2026-12-14）
- [ANR | Android Developers](https://developer.android.com/topic/performance/vitals/anr) （访问于 2026-12-14）
- [ndk-stack（tombstone 符号化）| Android Developers](https://developer.android.com/ndk/guides/ndk-stack) （访问于 2026-12-14）
- [DropBoxManagerService.java（AOSP）](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/services/core/java/com/android/server/DropBoxManagerService.java) （访问于 2026-12-14）
- [system/logging —— logd 源码（AOSP）](https://android.googlesource.com/platform/system/logging/+/refs/heads/main/logd/) （访问于 2026-12-14）
- [SQLite Command-Line Interface](https://sqlite.org/cli.html) （访问于 2026-12-14）
