---
title: "CTF Forensics - iOS sysdiagnose 裁剪"
categories: ["forensics"]
topics:
  - "sysdiagnose 归档结构与 system_logs.logarchive"
  - "logarchive 的 tracev3 时间模型与完整性判据"
  - "panic/analytics 与 powerlog 的交叉验证"
  - "裁剪窗口与设备活动的对齐方法"
  - "采集完整性校验的边界"
signals:
  - "sysdiagnose 顶层时间戳与 `system_logs.logarchive` 起始时间相差数小时"
  - "`log show` 的 `=== system boot` 数量少于 `Analytics` 里记录的崩溃次数"
  - "分钟桶出现连续 10 分钟以上空窗，空窗前后均有高频日志"
  - "`Analytics` 中 `.ips` 的 `timestamp` 落在 logarchive 空窗内"
  - "`powerlogs/*.PLSQL` 在空窗时段有表行，说明设备并未休眠"
  - "归档内 `*.tracev3` 数量与体积明显低于同型号同版本基线"
  - "`Info.plist` 的 `Build` 与题面设备版本不一致，疑似换机拼接"
  - "归档内个别文件 mtime 早于生成时刻数天，疑似替换"
load_when: "题面给出 iOS sysdiagnose 或 `system_logs.logarchive`，需要判断日志是否被裁剪、裁剪在哪一段、以及能否用 panic/powerlog 交叉补位时加载本文"
---

# CTF Forensics - iOS sysdiagnose 裁剪

> **适用版本**：iOS 15–26 的 sysdiagnose 归档与 `.logarchive` 格式；目录名与子项随大版本增删，判读前先列目录，不要照抄旧清单
> **最后更新**：2026-12-14
> **覆盖**：归档结构、logarchive 时间模型、三条独立时间源的交叉、裁剪形态与破绽、完整性声明的写法
> **参考**：Apple 的 sysdiagnose 使用说明、`log(1)` 手册与统一日志文档、pymobiledevice3 的诊断服务实现
> **边界**：与 `forensics-ios-sysdiagnose` 分工——那篇讲 sysdiagnose 里各类证据怎么读，本篇只讲"它为什么会缺、缺在哪、怎么证明缺"；与 `forensics-android-bugreport` 分工——那边是 logcat/dropbox 的对应问题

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

sysdiagnose 的价值全在"交叉"：单一文件缺了说明不了什么，三条时间源对不上才叫裁剪。下面每条都是"看到 A 说明 B"。

| 看到的现象 | 说明 | 下一步 |
| --- | --- | --- |
| tarball 顶层目录名的时间与 `system_logs.logarchive` 起始时间差几小时 | 归档里的日志不是从生成时刻往前连续取的 | 用 `log show --archive` 取首末条，与 `Info.plist` 对比 |
| `=== system boot` 标记只有 1 个，但 `Analytics` 里有多次 panic | logarchive 只保留了最后一次开机会话 | 数 boot 标记，与崩溃文件时间轴对齐 |
| 分钟桶整段为 0 且持续 ≥10 分钟，前后都热闹 | 截窗：只删掉了某一段 | 用高频源（powerd、wifid）证明该段设备在跑 |
| 空窗之后紧跟 `=== system boot` | 这是正常重启造成的断代 | 不要判裁剪；panic 前的内存缓冲本就丢失 |
| `Analytics` 的 `.ips` `timestamp` 落在空窗内 | 空窗期设备在活动，缺的是记录 | 该 `.ips` 成为"应当有日志"的反证 |
| `powerlogs/*.PLSQL` 在空窗时段有数据行 | 设备未休眠，排除"休眠不写日志" | 用 SQLite 只读查询锁定行时间范围 |
| `*.tracev3` 数量与体积远低于同版本基线 | 分块被删，而不是整包被删 | 用另一台同型号同版本设备的 sysdiagnose 做基线 |
| `ps`/`launchctl` 快照里的进程在 logarchive 无启动记录 | 进程在采集前不久启动，或那段日志被删 | 结合空窗位置判断；单看这一条不成立 |
| `Info.plist` 的 `Build` 与题面设备版本不一致 | 归档来自另一台设备或另一版本 | 与 `Analytics` 里 `.ips` 的 `os_version` 交叉 |
| 个别文件 mtime 比生成时刻早数天 | 文件被替换或从旧归档拼接 | 列全树 mtime 分布，找离群点 |

判读顺序建议：先定"归档是不是这台机器的"（版本、build、设备标识），再定"时间轴有没有断"，最后才谈"断在哪一段、谁干的"。顺序颠倒会把正常重启误判成裁剪。

## 核心知识点

### 组装流程：sysdiagnose 是快照，不是流水

设备端触发后，系统会在 `/var/tmp` 下生成一个 `sysdiagnose_*` 工作目录并打包成 tarball，采集动作本身要跑几十秒到几分钟。这一段过程决定了三件事：

- **采集点固定**：归档记录的是"生成时刻往前的一段窗口"，窗口有多长由 logd 的持久化策略与磁盘余量决定，不是"全部历史"。所以"老日志没有"本身不构成裁剪证据。
- **打包在工作目录完成后进行**：tarball 里的文件 mtime 基本落在生成窗口内；出现明显离群点就是替换或拼接的信号。
- **目录清单随版本变**：`system_logs.logarchive`、`powerlogs/`、`Analytics`/崩溃报告、`logs/`、`IOKit/`、`ps`/`launchctl` 快照等子项在各版本有增删。**正确做法是先 `tar -tzf | head -100` 列目录再判读**，照抄网上旧清单会把"版本差异"当成"被删"。

取回归档的常见路径：`pymobiledevice3 diagnostics sysdiagnose`（走诊断服务，需配对）、Apple Configurator/Apple 支持流程、或题面直接给 tarball。不要假设有 Finder 拖拽这种入口。

### logarchive 的时间模型：tracev3 分块与 timesync

`.logarchive` 是个目录，不是单个文件，核心是：

- **`*.tracev3` 分块**：每条日志落在某个 chunk 里，chunk 头带时间范围与类型标记；catalog 与 data 分开存。删掉若干 chunk 后，`log show` 仍能打开归档，只是中间静默——这正是"截窗"难以一眼看出的原因。
- **`timesync/`**：机器连续时间（mach continuous time）与墙钟的换算表。改过系统时间的位置会在这里留下跳变，`log show` 渲染出来的时间会回退或跳跃。
- **`Info.plist`**：归档级元数据，含生成时间、版本等，是判断"这台机器/这个版本"的第一手字段。

完整性的第一判据不是"文件在不在"，而是**`log show` 能不能连续覆盖到一个已知活动的时段**。方法是以分钟为桶统计条数：正常设备即使空闲，也有大量周期性日志（电源、网络、定位、后台任务），整桶为 0 且持续十分钟以上，基本可以排除"设备没活动"。

注意 `log show` 默认不显示 info/debug 级，必须加 `--info --debug`，否则会人为造出一个"空窗"。这是本题材最经典的误判来源。

### 三条独立时间源与交叉判据

| 时间源 | 位置 | 能证明 | 不能证明 |
| --- | --- | --- | --- |
| `.ips` 崩溃/panic 报告 | `Analytics`、崩溃目录 | 某时刻发生过崩溃，附 `timestamp`、`bug_type`、`panicString` | 崩溃前的具体操作序列 |
| powerlog | `powerlogs/*.PLSQL`（实为 SQLite，表名随版本） | 设备在该时段醒着、有电源/网络活动 | 谁在跑 |
| launchd/ps 快照 | 归档根目录的进程与任务列表 | 采集时刻有哪些进程/服务在 | 它们何时启动（只有时间字段能部分回答） |

交叉的一般形式：**设备活动证据（powerlog/`.ips`）落在 logarchive 空窗内 ⇒ 空窗是记录缺失，不是设备静默**。三条源里只要有一条落在空窗内，结论就能立住；三条全在空窗外，说明空窗时设备真在睡，不能判裁剪。

`.ips` 的文件结构要会用：第一行是元数据 JSON（`timestamp`、`bug_type`、`os_version`、`incident_id` 等），其后是正文 JSON。用 `head -1 file.ips | jq .` 就能取到时间与类型，不必整份解析。

### 裁剪的三种形态与各自的破绽

1. **整包删除**：最粗暴，也最容易证伪——题面若还给了 `Analytics`、`ps` 快照或另一份归档，缺整包会与"设备在活动"直接矛盾。破绽在于**别的证据还在**。
2. **截窗**：保留 tarball，删掉 logarchive 中覆盖某时段的 chunk。破绽是 chunk 级断裂：`*.tracev3` 数量/体积低于基线、分钟桶空窗、空窗内仍有 powerlog 活动。
3. **换内容**：用另一台设备或另一时段的归档替换。破绽是元数据不一致：`Info.plist` 的 build、`.ips` 里的 `os_version`、`timesync` 起点、文件 mtime 分布。

还有一种被忽视的形态：**只删设备侧持久化目录**（越狱环境下 `rm -rf /var/db/diagnostics/*` 后重启 logd）。效果是"从此刻开始重新记"，归档看起来完全正常，但起始时间紧贴采集时刻、且 boot 标记只有一个。识别点是**归档起点与生成时刻的距离**：正常归档起点会早于生成时刻相当一段，起点几乎等于生成时刻才是异常。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 变化 | 对缺口的影响 | 2026 年现状 |
| --- | --- | --- | --- |
| `sysdiagnose` 设备端触发 | 长期存在，按键组合随机型变化 | 生成窗口有限，老日志天然不在 | 仍是 iOS 上唯一的一键全量快照 |
| 统一日志持久化 | 10 起成为主日志面，替代 ASL | 归档即 `.logarchive`，可被 chunk 级裁剪 | 仍是主战场 |
| `.ips` 报告格式 | 近年改为"首行元数据 + 正文 JSON" | 便于脚本取时间戳做交叉 | 现网主流格式 |
| 崩溃日志位置 | 随版本在 `Analytics`/`CrashReporter` 间调整 | 旧路径脚本会误报"崩溃日志被删" | 以实际列目录为准 |
| 越狱可写面 | 无根越狱（rootless）把可写区移到 `/var/jb` | 传统按 `/var/mobile/Library` 路径删文件的手法部分失效 | 需按越狱类型重新定位 |
| 无根越狱的适用版本 | 具体支持区间随工具发布变化（未验证到 2026 年的最新覆盖） | 决定"设备侧删除"这条路线是否可行 | 以工具官方支持表为准 |
| MDM 诊断限制 | 可关闭诊断上报 | 影响自动上传，不影响本地生成 | 本地快照仍可触发 |

失效分层要写明白：把 2016 年"删 `/var/log/syslog`"的思路套到今天的 iOS 上是错的——iOS 早就不写传统 syslog；反过来，认为"sysdiagnose 是不可篡改的可信快照"也是错的，它只是一个 tarball，任何能写 `/var/tmp` 的权限都能动它。表内未逐条实测的版本边界按「以版本窗口为准」处理，判读时以现场 build 号与 `log show` 的实际输出为准。

### 完整性校验能证明什么、不能证明什么

- **能证明**：归档覆盖的时间段不连续；某个时段设备确实在活动；归档来源与声称的设备/版本不一致；文件被替换过（mtime 离群）。
- **不能证明**：空窗里发生了什么；是谁删的；删的是日志还是日志从未写入。
- 因此结论要写成三段式：`观察到的事实` → `排除的解释` → `剩余假设与置信度`。只写第一段就是过度断言。

## 攻击链与解题流程

### Step 1 解包并定位版本

**目的**：先确认"这是哪台机器、哪个版本、什么时候生成的"，后面所有时间对齐都依赖它。

**命令**：

```bash
# 列目录（不要直接全解，先看结构）
tar -tzf sysdiagnose_*.tar.gz | head -60
mkdir -p case && tar -xzf sysdiagnose_*.tar.gz -C case
# 归档级元数据
plutil -p case/sysdiagnose*/Info.plist | head -40
# 版本与 build：与题面设备描述比对
plutil -extract ProductVersion raw case/sysdiagnose*/Info.plist 2>/dev/null || \
  strings case/sysdiagnose*/Info.plist | grep -iE 'version|build' | head
```

**失败分支**：`Info.plist` 是二进制 plist 且 `plutil` 报格式错 → `plutil -convert xml1 -o -` 转一次；tarball 里没有 `Info.plist` → 该归档不完整，直接转"整包裁剪"假设，并记录缺哪些顶层项；解包报 CRC 错 → 归档在传输/写入时损坏，先 `gzip -t` 验证再谈裁剪。

### Step 2 量出 logarchive 的覆盖窗口

**目的**：把"日志有多长"变成两个时间点和一条分钟曲线，空窗才有坐标。

**命令**：

```bash
A=case/sysdiagnose*/system_logs.logarchive
# 首末条（慢，先限窗口）
log show --archive $A --info --debug --style syslog --start "2026-12-13 00:00:00" | head -3
# 开机会话标记
log show --archive $A --info --debug --style syslog | grep -c '=== system boot'
# 分钟桶：低于阈值的桶即空窗候选
log show --archive $A --info --debug --style syslog \
  | awk '{print substr($0,1,16)}' | uniq -c | awk '$1 < 5'
```

**失败分支**：`log show` 报 "The log archive version is not supported" → 归档来自更高版本系统，换同版本或更高版本 macOS 打开；内存被打爆 → 用 `--start/--end` 切成 30 分钟一段循环；`grep -c '=== system boot'` 为 0 且归档明显有内容 → 输出格式被 `--style` 改掉了，改用默认 style 再数。

### Step 3 用 .ips 与 powerlog 做活动反证

**目的**：证明空窗时段设备是活的，把"没有日志"升级为"应当有日志却没有"。

**命令**：

```bash
# 崩溃/panic 报告的时间线
for f in case/sysdiagnose*/Analytics/*.ips; do
  echo "$(head -1 "$f" | jq -r '.timestamp') $(basename "$f") $(head -1 "$f" | jq -r '.bug_type')"
done | sort | head -40

# powerlog（SQLite）只读查询：先看表，再取时间范围
sqlite3 -readonly case/sysdiagnose*/powerlogs/*.PLSQL '.tables' | head
sqlite3 -readonly case/sysdiagnose*/powerlogs/*.PLSQL \
  "select name from sqlite_master where type='table' limit 10;"
```

**失败分支**：`.ips` 首行不是合法 JSON（老格式是纯文本段）→ 用 `strings | head -40` 人工取时间；`powerlogs` 里不是 SQLite（部分版本是压缩包）→ `file` 确认后按实际格式处理，不要强行 `sqlite3`；两张表的时间字段名不同 → 先 `.schema` 再写查询，别猜列名。

### Step 4 判定裁剪形态

**目的**：在"整删/截窗/换内容/设备侧重置"四种形态里定一种，并给出可复核的证据组合。

**命令**：

```bash
# 1) chunk 级对账：数量与体积
find case/sysdiagnose*/system_logs.logarchive -name '*.tracev3' -printf '%s %p\n' | sort -n | head
find case/sysdiagnose*/system_logs.logarchive -name '*.tracev3' | wc -l
# 2) 全树 mtime 分布，找离群点
find case -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort | uniq -c | sort -rn | head -20
# 3) 来源一致性：build 与 .ips 的 os_version
grep -a -o '"os_version":"[^"]*"' case/sysdiagnose*/Analytics/*.ips | sort -u | head
```

**失败分支**：没有基线设备可对比（数量/体积无从判断）→ 改用"起点与生成时刻的距离"这一相对判据；`find -printf` 在 BSD find 上不支持 → 用 `stat -f '%Sm %N'` 循环；`.ips` 是二进制 plist 包裹 → `plutil -p` 先转换再取字段。

### Step 5 出结论并声明边界

**目的**：把结论落成可复核的三段式，明确哪些是事实、哪些是排除、哪些是假设。

**命令**：

```bash
# 只读汇总：时间源覆盖表 + 空窗清单 + mtime 离群
python3 sdiag_audit.py --root case/sysdiagnose_2026-12-14 --gap 600 --out audit.md
```

**失败分支**：脚本对目录名硬编码失败 → 用 `--root` 传实际路径；空窗阈值调不出来（设备本来就低频）→ 换成"空窗内是否存在 powerlog 行"这一定性判据，而不是继续调阈值凑结论。

## 常见变体与绕过

1. **只删 logarchive、留 Analytics**：看起来"系统日志没生成"，但 `.ips` 时间戳落在空窗内立刻反证。痕迹：崩溃报告与日志覆盖不匹配。
2. **只截最近十分钟**：攻击者在采集前动手，删掉自己那一段。痕迹：空窗终止于生成时刻附近，且之后日志密集恢复。
3. **用另一台设备的归档顶替**：build/UDID/`os_version` 与题面设备不符。痕迹：`Info.plist` 与 `.ips` 的版本字符串打架。
4. **反复重启让 logd 从头开始**：制造崩溃循环，使持久化目录被轮转清空。痕迹：多个 `=== system boot`、每次会话长度递减。
5. **填满 `/var` 逼 logd 提前滚动**：老日志被磁盘压力挤掉。痕迹：归档起点偏近、`df` 快照接近满、日志中大量磁盘压力告警。
6. **改系统时间**：让时间轴错位，掩盖操作时刻。痕迹：`timesync` 跳变、`log show` 时间回退、APFS 文件 mtime 与日志时间不一致。
7. **拼接归档**：把旧归档的 chunk 塞进新 tarball。痕迹：mtime 离群、tracev3 编号不连续、`timesync` 段之间不衔接。
8. **MDM 关闭诊断上报**：减少自动留存的副本。痕迹：描述文件里的诊断限制键、`cloudd`/诊断上报相关日志缺失。
9. **越狱后删设备侧持久化目录并重启 logd**：归档"干净得像新机"。痕迹：归档起点≈生成时刻、`Info.plist` 无历史 boot 记录。
10. **只在用户态删应用日志、不动系统日志**：应用痕迹没了但系统侧仍有 `installd`/`launchservices` 记录。痕迹：安装/启动记录与"应用从未存在"矛盾。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `pymobiledevice3` | 走诊断服务拉 sysdiagnose | `diagnostics sysdiagnose`，需配对 |
| `libimobiledevice` | 崩溃报告与 syslog 导出 | `idevicecrashreport -e`、`idevicesyslog` |
| `tar` | 列目录/解包 | `tar -tzf`、`-xzf -C` |
| `gzip -t` | 校验压缩完整性 | 判断是损坏还是裁剪 |
| `plutil` | 读写 plist 元数据 | `-p`、`-convert xml1`、`-extract ... raw` |
| `log show` | 打开 `.logarchive` | `--archive --info --debug --start --end --style` |
| `sqlite3 -readonly` | 读 powerlog | `.tables`、`.schema`，务必只读 |
| `jq` | 解析 `.ips` 首行元数据 | `head -1 f.ips | jq -r .timestamp` |
| `find -printf` / `stat` | mtime 分布与离群 | `%TY-%Tm-%Td`、`stat -f '%Sm %N'` |
| `strings` / `file` | 结构不明的子项兜底 | `strings -a`、`file` |
| `shasum` | 归档指纹 | `-a 256`，用于证明"同一份" |
| iLEAPP 等解析器 | 批量提取 sysdiagnose 子项 | 版本差异大，输出需回原文件核对（未验证全部模块） |

只读审计脚本（只读目录、只打印）：

```python
#!/usr/bin/env python3
# sdiag_audit.py —— 只读：统计 sysdiagnose 各时间源的覆盖范围与空窗
# 用法: python3 sdiag_audit.py --root case/sysdiagnose_2026-12-14 --gap 600
import argparse, json, os, sqlite3
from datetime import datetime

def ips_times(root):
    """取 .ips 首行元数据的 timestamp 与 bug_type"""
    out = []
    for dirpath, _, names in os.walk(root):
        for n in names:
            if not n.endswith(".ips"):
                continue
            p = os.path.join(dirpath, n)
            try:
                with open(p, "r", errors="replace") as f:
                    head = json.loads(f.readline())
                out.append((head.get("timestamp"), head.get("bug_type"), p))
            except Exception:
                out.append((None, None, p))   # 老格式/损坏，单独留痕
    return out

def mtime_spread(root):
    """统计文件 mtime 的日期分布，用于发现被替换的文件"""
    from collections import Counter
    c = Counter()
    for dirpath, _, names in os.walk(root):
        for n in names:
            p = os.path.join(dirpath, n)
            try:
                c[datetime.fromtimestamp(os.path.getmtime(p)).strftime("%Y-%m-%d")] += 1
            except OSError:
                pass
    return c

def plsql_rows(path):
    """只读打开 powerlog SQLite，返回 (表名, 行数) 列表"""
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        tabs = [r[0] for r in con.execute(
            "select name from sqlite_master where type='table'").fetchall()]
        rows = []
        for t in tabs[:20]:
            try:
                rows.append((t, con.execute(f'select count(*) from "{t}"').fetchone()[0]))
            except sqlite3.Error:
                continue
        con.close()
        return rows
    except sqlite3.Error as e:
        return [("<无法打开>", str(e))]

ap = argparse.ArgumentParser()
ap.add_argument("--root", required=True)
ap.add_argument("--gap", type=int, default=600)
ap.add_argument("--out", default=None)
args = ap.parse_args()

lines = [f"# sysdiagnose 审计（阈值 {args.gap}s）", ""]
ts = ips_times(args.root)
valid = sorted([t for t, _, _ in ts if t])
lines.append(f"- .ips 文件 {len(ts)} 个，可解析时间 {len(valid)} 个")
if valid:
    lines.append(f"- .ips 时间范围: {valid[0]} ~ {valid[-1]}")
lines.append("- mtime 日期分布（前 10）:")
for d, c in mtime_spread(args.root).most_common(10):
    lines.append(f"  - {d}: {c}")

plog_dir = os.path.join(args.root, "powerlogs")
if os.path.isdir(plog_dir):
    for n in sorted(os.listdir(plog_dir))[:5]:
        p = os.path.join(plog_dir, n)
        lines.append(f"- powerlog {n}: {plsql_rows(p)[:3]}")

lines.append("")
lines.append("结论模板：观察到____；已排除____；剩余假设____（置信度____）")
report = "\n".join(lines)
print(report)
if args.out:
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report + "\n")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把正常重启当裁剪 | 空窗后紧跟 `=== system boot` | 数 boot 标记，确认空窗与重启边界重合 |
| 把 panic 前的日志丢失当裁剪 | 崩溃时刻前几十秒空白 | panic 时内存缓冲本就丢，需 logd 已落盘才可能保留 |
| 不开 `--info --debug` | 自造空窗 | 加参数重跑同一窗口对比条数 |
| 用高版本归档配低版本 `log` | 报错或字段缺失 | 版本对齐，必要时用同版本系统 |
| 拿目录名清单当版本无关事实 | 误报"崩溃日志被删" | 以实际 `tar -tzf` 为准 |
| 改过系统时间还按墙钟对齐 | 时间回退、因果倒置 | 看 `timesync` 是否跳变，用相对顺序而非绝对时刻 |
| 只看 logarchive 不看 powerlog | 无法排除"设备在睡" | 空窗内取一条 powerlog 活动即可定性 |
| 结论写"日志被删除" | 无法区分删除/未写入/未覆盖 | 改成三段式结论并标注置信度 |

## 进阶方向

- 用 `timesync` 与 tracev3 chunk 头重建机器连续时间轴，绕开墙钟篡改（未验证在所有 iOS 版本上字段一致）。
- 建立"同型号同版本基线"的 chunk 数量/体积/空窗分布，把"像被删"变成统计判据。
- 崩溃报告与统一日志的因果对齐：panic 前 N 秒的 logd 落盘率如何随版本变化（未验证）。
- 越狱环境下的设备侧持久化路径清单化，覆盖无根/有根两种布局。
- 跨归档比对：两次 sysdiagnose 的同一 boot 会话是否逐字节一致，用于识别拼接。

## 参考来源

- [在 iPhone 或 iPad 上使用 Sysdiagnose（Apple 培训文档）](https://it-training.apple.com/support/cn/tutorials/course/sup270/) （访问于 2026-12-14）
- [Profiles and logs | Apple Developer](https://developer.apple.com/bug-reporting/profiles-and-logs/) （访问于 2026-12-14）
- [log(1) man page](https://ss64.com/mac/log.html) （访问于 2026-12-14）
- [Unified logging | Apple Developer Documentation](https://developer.apple.com/documentation/os/logging) （访问于 2026-12-14）
- [Acquiring crash reports and diagnostic logs](https://developer.apple.com/documentation/xcode/acquiring-crash-reports-and-diagnostic-logs) （访问于 2026-12-14）
- [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) （访问于 2026-12-14）
- [libimobiledevice](https://github.com/libimobiledevice/libimobiledevice) （访问于 2026-12-14）
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-14）
