---
title: "CTF Forensics - macOS unified log 删除与 log erase"
categories: ["forensics"]
topics:
  - "tracev3/uuidtext/timesync 三件套的互相依赖与断口指纹"
  - "log erase 与 log config 裁剪的作用面差异"
  - "logarchive 与第三方日志副本的取证价值"
  - "FSEvents 与 APFS 快照对日志缺口的补位"
  - "mach 绝对时间、boot UUID 与墙上时钟的换算链"
signals:
  - "log show 有输出但大量条目显示 <compose failure> 或只有裸 UUID 没有进程名"
  - "/var/db/diagnostics 下 tracev3 序号回退且目录 birthtime 晚于系统安装时间"
  - "/var/db/uuidtext 为空，或缺少与目标 boot UUID 对应的 dsc 目录"
  - "/var/db/diagnostics/timesync 目录为空，事件时间无法落到墙上时钟"
  - "com.apple.logd 启动记录存在，但中间数小时到数天完全无任何条目"
  - "/Library/Preferences/Logging/Subsystems 下出现非 Apple 下发的 Level=Off plist"
  - "logarchive 的 Info.plist 采集时间晚于目标事件时间，归档内首条记录却更晚"
load_when: "目标出现上述信号、需要判断日志缺口由 erase/裁剪/关级别造成，或需要从归档副本与文件系统侧反推被删时间段时加载本文"
---

# CTF Forensics - macOS unified log 删除与 log erase
> **适用版本**：macOS 13 Ventura – macOS 27 Golden Gate；`/var/db` 落在 Data 卷的布局自 Catalina 起稳定，但 tracev3 文件名与配置模式集合在 15/26 上有小改，以现场 `log config --status` 与目录清单为准
> **最后更新**：2026-12-14
> **覆盖**：`log erase --all` 的真实作用面、三件套缺失对应的症状矩阵、logarchive 与第三方副本、FSEvents/APFS 快照补位、mach 时间换算
> **参考**：文末「参考来源」；命令语义以 macOS 26/27 自带 `log(1)` 为准，标「未验证」处需在实验机复现
> **边界**：tracev3 字段级解析与 `log show` 谓词语法见 `knowledge/misc-plist-unifiedlog.md`；从内存镜像里捞 logd 缓存见 `knowledge/forensics-macos-memory.md`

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
| 1 | `log show` 有输出但条目显示 `<compose failure>`、进程名变成裸 UUID | `uuidtext` 的 dsc 被删而 tracev3 还在，属于「半清除」：事件本体仍可读，只是符号层没了 |
| 2 | `logdata.LiveData.tracev3` 的 birthtime 显著晚于 `/var/db/diagnostics` 目录 birthtime | 日志存储被重建过：目录老、文件新，是 `log erase` 后 logd 重新落盘的典型形态 |
| 3 | 同一 boot UUID 下 tracev3 分片出现「序号回退」或时间戳非单调 | 手工拼接或分两次采集后合并，序列被人为打断 |
| 4 | `log show --start` 指定时间区间完全为空，但相邻区间连续 | 定向删除某时间窗口，而不是整体清空 |
| 5 | `timesync/*.timesync` 缺失或数量少于 boot 数 | 时间换算链断了：所有事件只能给相对时刻，攻击者通常不想让你把事件钉到墙上时钟 |
| 6 | `/Library/Preferences/Logging/Subsystems/*.plist` 里有非 Apple 下发的 `Level=Off` | 关级别而非删除：更隐蔽，`log show` 不报错，只是该子系统再也不产生条目 |
| 7 | 归档内 `Info.plist` 的采集时间早于最后一条 tracev3 记录 | 归档被二次编辑：正常 `log collect` 不会出现「采集早于内容」 |
| 8 | `/var/log/install.log`、`/var/db/receipts` 时间线里有动作，unified log 对应时刻空白 | 补位证据与主证据矛盾，说明主证据被清 |
| 9 | FSEvents 在时间窗内出现指向 `/var/db/diagnostics` 的 unlink 记录 | 直接锁定了清除动作的时刻与执行者路径 |
| 10 | 主机 uptime 跨过缺口两端（缺口期间没有重启） | 排除「重启丢失易失日志」这一自然解释，剩下就是人为清除 |

判断顺序建议固定为：**先定采集形态（原始目录还是 .logarchive）→ 再定时间基线（用 timesync/boottime）→ 再算三件套完整度 → 最后才谈内容**。顺序颠倒会把「符号缺失」误判成「日志不存在」。

## 核心知识点

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| macOS 10.12–12 | `sudo log erase --all` 一步清空 `/var/db/diagnostics`，无签名、无审计 | 存量镜像里仍最常见；断口判据最干净 |
| macOS 13–14 Ventura/Sonoma | `log collect` 产出的 .logarchive 成为默认交付物，副本证据价值上升 | 13/14 机器仍在企业存量中，副本往往比主机干净 |
| macOS 15 Sequoia | `log config --mode` 的 ttl/level 更常被用来「缩窗口」；`log show` 对缺失 dsc 的容错变好 | 缺口从「全空」变成「连续但短」，判据要换成覆盖率而不是有无 |
| macOS 15.4+ | EndpointSecurity 增加 `tcc_modify` 一类「系统信任面被改」的事件 | 与日志无关却常同框出现：改完 TCC 再清日志是常见组合（需 ES 客户端订阅） |
| macOS 26 Tahoe / 27 Golden Gate | `/var/db` 在 Data 卷，关机后可直接挂盘改；SSV 只封系统卷 | 现状：不加 FileVault 的离线镜像，改日志没有任何阻力 |
| SIP | **不**保护 `/var/db/diagnostics`，root 即可写 | 现状未变：把 SIP 当「日志保护伞」是常见误判 |
| `log erase` 对已有 .logarchive | 不触碰归档副本（归档是普通目录） | 需实测确认版本差异，标注「以版本窗口为准」 |
| MDM 限制 | 受管设备上日志采集可能被 profile 约束 | 具体 payload key 未验证，现场以 `profiles show` 为准 |

结论：**2015 年写的「rm -rf /var/db/diagnostics 就没了」在 2026 年只能删掉主机侧，删不掉归档、删不掉 FSEvents、也删不掉快照**。本条是整篇文章的基调。

### 日志存储布局与三件套的互相依赖

unified log 不是「一个日志文件」，而是三组互相引用的东西：

| 组件 | 路径 | 缺了会怎样 |
|---|---|---|
| 数据容器 tracev3 | `/var/db/diagnostics/`，含 `logdata.LiveData.tracev3` 与 `Persist/`、`Special/`、`Signpost/`、`HighVolume/` 子目录 | 条目本身没了，任何工具都读不出事件 |
| 符号库 dsc | `/var/db/uuidtext/`，按 UUID 前两位分目录，文件名是十六进制 | 事件还在，但进程名、子系统、格式字符串全变成 UUID：`<compose failure>` |
| 时间同步 timesync | `/var/db/diagnostics/timesync/*.timesync` | 有 mach 时间戳但无法换成墙上时钟，时间线断在 boot 边界 |

三者是**正交**的：删 dsc 不影响事件数，删 timesync 不影响符号，删 tracev3 才真正清空。这条正交性直接决定了「半清除」的所有变体，也决定了取证方的修复顺序——先补 timesync，再补 dsc，最后才谈内容。

`logd` 与 `diagnosticd` 是两个守护进程：前者管写入与轮转，后者管诊断上报。二者都只走 XPC，不暴露文件句柄给你直接看；所以「目录 mtime 变了但文件没变」这类信号的意义往往比内容本身大。

### log erase 的真实作用面与断口指纹

清除动作的核心命令只有一条：

```bash
sudo log erase --all          # 清空 unified log 存储，需要 root
log config --status           # 清完立即查配置，确认没有残留的 off/ttl 覆盖
```

它在磁盘上留下的不是「空白」，而是**一组可判读的指纹**：

1. **序号回退**：tracev3 的分片序号与文件内 chunk 序号构成单调序列，重建后从低位重新开始。判据是「当前最大序号 < 历史已知序号」，需要你手上有第二份采集或快照作参照。
2. **目录与文件的 birthtime 分裂**：`/var/db/diagnostics` 目录本身在系统安装时就存在，而 `logdata.LiveData.tracev3` 是 erase 之后才新建的。两者 birthtime 相差数月甚至数年，且文件 birthtime 与某个可疑时间点吻合。
3. **uuidtext 大面积失效**：erase 通常连 dsc 一起清，于是**新写入的条目也没有符号**——这是与「只删 dsc」的关键区别：前者症状是「时间上全部缺失」，后者是「时间上全在但全无名字」。
4. **boot 记录断头**：每次开机 `logd` 会写启动条目。若同一 boot UUID 下缺少启动条目却有该 boot 的后续事件，说明启动段被单独抹掉。
5. **配置残留**：`log config --mode` 的设置在 erase 后不一定复位。`level:off` 会让后续完全静默，`ttl:1d` 会让「老段消失但序号连续」——后者是最容易被误判成「设备刚装机」的形态。
6. **`/Library/Preferences/Logging/` 下的偏好文件**：`Subsystems/`、`Processes/` 两个目录里的 plist 属于管理员下发面，非 Apple 自带的条目在干净系统上不应存在，其 birthtime 就是配置动作时间。

对照实验是解题的常用手法：在同类机器上跑一次 `log erase --all` 再采一份，把两份的目录/文件 birthtime 差、序号起点、dsc 数量做成基线，然后拿题目镜像去比。这比背判据可靠。

### logarchive 与第三方副本：删不掉的第二现场

`log collect` 产出的 `.logarchive` 是一个**目录包**，内部保留 tracev3、timesync、uuidtext 三件套（具体层级随版本略有差异），外加一个 `Info.plist`：

```bash
sudo log collect --last 7d --output /tmp/case.logarchive
log show /tmp/case.logarchive --info --debug --start "2026-12-01 00:00:00" --end "2026-12-02 00:00:00"
```

取证价值在于它是**普通文件树**：不依赖 logd，不依赖 SIP，可以直接 `cp -a`、可以进版本库、可以上传。于是「清主机日志」与「清所有归档副本」是两件事，后者往往被攻击者漏掉。常见第二现场：

- `sysdiagnose` 输出包内部自带一份 `system_logs.logarchive`，常被当作「技术支持材料」留在 `/var/tmp/` 或用户下载目录里；
- MDM/EDR 的常驻采集代理会在本地留最近 N 天的 logarchive 缓存，目录名通常带厂商前缀；
- Time Machine 备份与本地快照里的 `/var/db/diagnostics` 旧副本（是否被排除需按 `tmutil` 排除列表实测，标注「未验证」）；
- 崩溃/诊断上报残留：`/Library/Logs/DiagnosticReports/` 是独立目录，不走 unified log，清日志不影响它。

判据是**交叉一致性**：归档里的最后一条记录时间应等于采集时刻附近，且归档内 tracev3 的序号应与主机当前序号衔接。若归档末条记录远早于 `Info.plist` 时间，说明归档被编辑或来自被裁剪过的源。

### FSEvents 与 APFS 快照：从文件系统侧补时间线

unified log 的删除是一次**文件系统操作**，而文件系统自己也在记事：

```bash
ls -la /System/Volumes/Data/.fseventsd/          # 路径级事件历史，按事件号分文件
tmutil listlocalsnapshots /                      # 本地快照清单
diskutil apfs listSnapshots /System/Volumes/Data # 只读列出快照与其 UUID
```

FSEvents 记录的是「路径 + 事件类型 + 事件号」，粒度到文件级，覆盖创建/删除/修改/权限变更/重命名。它能回答三个关键问题：清除动作发生在**哪个时刻**（事件号可二分定位）、由**哪条路径**触发（`rm`、`log erase`、第三方工具路径不同）、**同批次还动了什么**（一次 `rm -rf /var/db/diagnostics` 会连带一串子路径 unlink）。局限是：只记路径不保证记 inode（格式版本相关），且 `fseventsd` 自身被停掉或目录被删时历史一起消失——所以要先确认 `.fseventsd` 存在且没有被 `no_log` 关掉。

APFS 快照是唯一能把「删之前的状态」整体拿回来的东西：

```bash
mkdir -p /tmp/snap
mount_apfs -s com.apple.TimeMachine.2026-12-01-120000.local -o ro /System/Volumes/Data /tmp/snap
ls /tmp/snap/private/var/db/diagnostics/        # 快照里的旧日志目录
```

要点：快照是**只读挂载**，不会污染证据；但快照会被系统按保留策略自动删，攻击者清日志时如果顺手 `tmutil deletelocalsnapshots`，就会在 FSEvents 与 unified log（如果还没删干净）里留下第二组动作记录。两条清除路径互相暴露，是最常见的破口。

### 时间戳换算：mach 绝对时间、boot UUID 与 timesync

tracev3 里存的是 mach 绝对时间（tick 计数），不是 Unix 秒。换算需要三样东西：

1. `mach_timebase_info` 的 numer/denom（arm64 与 Intel 不同，**不要硬编码**，用 `sysctl` 或现场取值）；
2. 本次 boot 的 UUID（logarchive 与 `log show` 输出里的 `Boot UUID` 字段）；
3. `timesync` 文件里记录的「墙上时钟 ↔ mach 时间」参照对。

换算形式是线性的：`wall = wall_ref + (mach - mach_ref) * numer / denom`。缺 timesync 时的替代路径，按可靠性从高到低：

- `/var/db/diagnostics` 之外的时间参照：文件 birthtime（HFS+/APFS 的创建时间不受时钟 tick 影响）；
- `sysctl kern.boottime`（只有当前 boot，历史 boot 拿不到）；
- FSEvents 的事件时间字段（需按其格式换算，具体刻度见格式文档，标注「未验证」细目）；
- 内存镜像里 logd 的运行时时间基准（仅当镜像是运行中抓的）。

实操里最省事的办法是**用 `log show` 自己算**：它内部会读 timesync，你只要验证「同一事件的相对顺序 vs 文件系统时间」是否自洽。若一条 unlink 事件在 `log show` 里显示的时间早于 FSEvents 记录的同名删除，而两者都晚于基线，那多半是 timesync 被换过。

## 攻击链与解题流程

### Step 1 定形态：判断手上是原始目录、归档包还是二次编辑产物

**目的**：先确定可用的判据集合。原始目录能查 birthtime 与 inode；.logarchive 只能查内部结构；二次编辑产物连结构都可能被动过。

**命令**：

```bash
# 原始目录
ls -la@ /var/db/diagnostics /var/db/uuidtext /var/db/diagnostics/timesync
stat -f "%N birth=%SB mtime=%Sm size=%z" /var/db/diagnostics/logdata.LiveData.tracev3

# 归档包
file case.logarchive
plutil -p case.logarchive/Info.plist
find case.logarchive -maxdepth 2 -type d | head -20
```

**失败分支**：`ls -la@` 报 `Operation not permitted` 说明终端没有 Full Disk Access，不是证据被删——先给终端授权再重跑。`plutil` 报格式错误说明 `Info.plist` 被截断或根本不是归档，转 Step 2 按「裸 tracev3 拼接」处理。

### Step 2 建基线：把 boot UUID、timesync 与墙上时钟对齐

**目的**：没有时间基线的日志等于没有日志。此步产出「本次 boot 的起点时刻」和「哪些时段可换算」。

**命令**：

```bash
log show --last 1h --info --debug | head -40
log show --style syslog --start "$(date -v-1d '+%Y-%m-%d %H:%M:%S')" | head -5
ls -la /var/db/diagnostics/timesync/
sysctl kern.boottime
```

**失败分支**：输出里时间列全是 `1970-01-01` 或 `+0.000000` 相对秒，说明 timesync 缺失或与 tracev3 的 boot UUID 不匹配——记录该 boot UUID，改用文件 birthtime 与 FSEvents 建基线，并在报告里明确标注「时间仅为相对序」，不要伪造绝对时间。

### Step 3 算完整度：三件套的缺失矩阵

**目的**：把「日志没了」拆成「数据没了 / 名字没了 / 时间没了」三种可区分状态，这决定下一步去哪找补位证据。

**命令**：

```bash
# 数据量：tracev3 文件数与总大小
find /var/db/diagnostics -name '*.tracev3' -exec du -h {} + | sort -k2

# 符号量：dsc 目录数与文件数
find /var/db/uuidtext -type f | wc -l
find /var/db/uuidtext -maxdepth 1 -type d | wc -l

# 时间量：timesync 条数
ls -1 /var/db/diagnostics/timesync/ | wc -l
```

**失败分支**：`uuidtext` 目录不存在（不是空目录）说明它被整个删除而不是被清空，这时 `log show` 仍能读 tracev3 但全部无符号；若连 `tracev3` 都没有，直接跳到 Step 4 找补位，不要在空目录上继续做统计。

### Step 4 找补位：FSEvents、快照与第二现场

**目的**：主证据缺口必须用独立介质补。补齐的目标不是「恢复全部日志」，而是「证明缺口是被删的、并给出删除时刻」。

**命令**：

```bash
ls -la /System/Volumes/Data/.fseventsd/ | tail -20
tmutil listlocalsnapshots /
diskutil apfs listSnapshots /System/Volumes/Data
ls -la /var/log/install.log /Library/Logs/DiagnosticReports/ 2>/dev/null
```

**失败分支**：`.fseventsd` 不存在或含 `no_log` 文件，说明路径级历史也被关掉：此时只剩快照与外部副本（MDM/EDR 缓存、备份）。若快照也被删，退到「元数据矛盾」路线——用 `/var/db/diagnostics` 目录 mtime、`install.log` 时间线、`pkgutil --pkgs` 回执的先后顺序构建时间线，明确写出精度损失。

### Step 5 交叉定窗：把缺口与动作对上

**目的**：输出一条可复述的时间线：谁在何时、用什么路径、删了哪一段，剩余证据支撑到哪一步。

**命令**：

```bash
# 缺口两端锚点
log show --style syslog --start "2026-12-01 00:00:00" --end "2026-12-01 00:30:00" | tail -5
log show --style syslog --start "2026-12-01 03:00:00" --end "2026-12-01 03:30:00" | head -5

# 删除动作的旁证（以 FSEvents 文本转储为例，工具不同参数不同）
python3 - <<'PY'
import subprocess
print(subprocess.run(["tmutil","listlocalsnapshots","/"],capture_output=True,text=True).stdout)
PY
```

**失败分支**：缺口两端相差过大（例如数月）时不要硬拼成「一次删除」，应拆成「多次动作」并在报告里给出每段的边界；若两端完全无重叠且无旁证，结论只写「无法确定删除时刻」，不要用推断替代证据。

## 常见变体与绕过

1. **只删 Special/Persist 子目录，保留 LiveData**：覆盖面窄但足以抹掉崩溃与电源事件，LiveData 仍有近期条目，`log show` 不报错，容易被当成「日志完好」。
2. **只删 uuidtext（保留 tracev3）**：症状是「有事件没名字」。攻击者赌的是分析者看到 `<compose failure>` 就放弃；反制是用 dsc 重建工具或从同版本系统的 `/var/db/uuidtext` 补齐公共库符号。
3. **只删 timesync**：时间线断在 boot 边界，事件仍可按相对顺序排。这类最阴，因为事件「看起来都在」。
4. **`log config --mode "ttl:1d"` 压缩窗口**：不删任何文件，只是让老段被轮转掉。判据变成「序号连续但起点很新」，且 `log config --status` 会显示非默认值。
5. **`log config --mode "level:off"` 全静默**：之后新事件完全不写，但已有历史保留。清完记得 `--reset`，否则后续动作也一片空白——攻击者常在最后一步才意识到这点。
6. **下发放大器式的 Subsystem 偏好 plist**：在 `/Library/Preferences/Logging/Subsystems/` 下放 `Level=Off`，只静音目标子系统（例如安全工具自己的日志域），其余照常，隐蔽性最高。
7. **只清主机日志、不动归档与 sysdiagnose**：`/var/tmp/*.logarchive`、桌面上的 `sysdiagnose_*.tar.gz` 是最常见的漏网副本。
8. **快照回滚**：把系统恢复到删除前的快照，日志「自动回来」，但回滚本身会在 APFS 元数据与启动记录里留下快照切换痕迹。
9. **时间跳变替代删除**：改 RTC 或让 NTP 大幅校正，造成时间戳倒序或空洞，看起来像「日志丢失」，实际是「时间线被拉歪」。
10. **关机后离线挂盘改**：FileVault 未开时直接改 Data 卷，所有运行期痕迹都不存在，只能靠文件 birthtime 与快照判。

## 工具与脚本模板

| 工具/命令 | 用途 | 注意 |
|---|---|---|
| `log show <archive> --info --debug` | 读归档，含 info/debug 级别 | 默认不含 debug，漏掉大量条目 |
| `log collect --last 7d --output x.logarchive` | 生成归档副本 | 需 root；`--last` 与 `--start/--end` 二选一 |
| `log config --status` | 查当前级别与 ttl 覆盖 | 清除后必查，能发现残留 `off` |
| `log erase --all` | 清空存储（仅实验机对照用） | 不要在证据机上执行 |
| `plutil -p` | 读 logarchive 的 Info.plist 与偏好 plist | 二进制 plist 也能读 |
| `mac_apt`（UNIFIEDLOGS 插件） | 批量解析 macOS 日志/归档 | 输入是镜像或目录，输出 CSV |
| `plaso` / `log2timeline` | 多源统一时间线 | macOS unified log 解析器在容器化版本里更全 |
| `python-lz4` | tracev3 chunk 解压 | 自研解析必用，chunk 为 LZ4 压缩 |
| `strings -a` | 粗查被删区间的残留字符串 | 只能定性，不能定时 |
| `fsstat` / `icat`（SleuthKit） | 镜像层定位 Data 卷与文件 | 需先处理 APFS 卷组 |
| `apfs-fuse` | 只读挂载 APFS 镜像 | 挂载后按普通路径查 birthtime |
| `tmutil listlocalsnapshots` / `mount_apfs -s` | 列出并只读挂载本地快照 | 快照名是挂载参数的关键 |
| `sysdiagnose` | 主机一键自采集（内含 logarchive） | 常被忽略的第二现场 |

只读巡检脚本：判断采集目录/归档是否被裁剪或重置（不写任何文件）：

```python
#!/usr/bin/env python3
# 只读巡检：给出 unified log 采集的三件套完整度与时间跨度，不做任何写入
# 用法: python3 check_log_gap.py /var/db/diagnostics   或   case.logarchive
import os, sys, datetime

def birth(ts):
    # macOS 有 birthtime，Linux 上退化为 ctime
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")

def main(root):
    if not os.path.isdir(root):
        print("不是目录:", root); return 2
    trace, dsc, tsync = [], 0, 0
    for base, _dirs, files in os.walk(root):
        norm = base.replace("\\", "/").lower()
        for name in files:
            path = os.path.join(base, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            low = name.lower()
            if low.endswith(".tracev3"):
                trace.append((path, st))
            elif "/uuidtext/" in norm:
                dsc += 1
            elif low.endswith(".timesync"):
                tsync += 1

    print("tracev3 文件数:", len(trace), " uuidtext 文件数:", dsc, " timesync 文件数:", tsync)
    if not trace:
        print("[!] 没有 tracev3：数据层整体缺失，转 FSEvents/快照补位")
    if trace and dsc == 0:
        print("[!] 有数据无符号：疑似只删了 uuidtext（半清除）")
    if trace and tsync == 0:
        print("[!] 有数据无 timesync：时间戳无法落到墙上时钟")

    # 按修改时间排序，找时间跨度与断口
    trace.sort(key=lambda x: x[1].st_mtime)
    for path, st in trace[:3] + trace[-3:]:
        print("%s  birth=%s  mtime=%s  %8d B" % (path, birth(getattr(st, "st_birthtime", st.st_ctime)), birth(st.st_mtime), st.st_size))
    if len(trace) >= 2:
        gap = trace[-1][1].st_mtime - trace[0][1].st_mtime
        print("首尾 mtime 跨度: %.1f 小时" % (gap / 3600.0))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/var/db/diagnostics"))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 `<compose failure>` 当成「日志为空」 | `log show` 输出稀疏、全是 UUID | 单独看条目数量与时间跨度；符号缺失但条目在，就是 dsc 问题 |
| 用目录 mtime 当「最后一条日志时间」 | 目录 mtime 会被子文件增删改写 | 用 `stat` 看具体 tracev3 的 mtime，并与 `log show` 末条时间对比 |
| 忽略 `Info.plist` 与内容时间的先后 | 归档看起来完整 | 比对 `Info.plist` 采集时间与归档内首末条记录时间 |
| 假设 timesync 一定存在 | 时间列出现 1970 或相对秒 | `ls /var/db/diagnostics/timesync/`，为空就改用文件 birthtime 建基线 |
| 把 `log config` 的 off 当成「设备本来就不写」 | 某子系统长期空白 | `log config --status` 看是否有非默认级别；再查 `/Library/Preferences/Logging/` |
| 只在 `/var/db/diagnostics` 里找证据 | 漏掉归档、sysdiagnose、EDR 缓存 | 全盘按 `*.logarchive`、`*sysdiagnose*` 搜索 |
| 把 FSEvents 当永久历史 | 缺口内无 FSEvents 记录 | 检查 `.fseventsd` 是否存在、是否被 `no_log` 关闭 |
| 时间戳不做时区换算 | 与其它证据差 8 小时 | 统一用 UTC 记录，最后一步才转本地时区 |

## 进阶方向

1. **自研 tracev3 chunk 解析**：绕过 `log show` 的容错逻辑，直接读 chunk 头拿原始 mach 时间与 UUID，能在符号库缺失时仍还原事件骨架（难度高，未验证是否覆盖 26/27 的新 chunk 类型）。
2. **跨设备时间线对齐**：把 MDM 上报、EDR 本地缓存、Time Machine 备份三源合并，用同一 boot UUID 对齐，能补出主机完全空白的时段。
3. **快照遍历自动化**：枚举全部 APFS 快照并逐个挂载提取 `/var/db/diagnostics`，形成「按天切片的日志历史」，是当前最可靠的补位手段。
4. **Subsystem 偏好 plist 的规模化检测**：把 `/Library/Preferences/Logging/` 下的条目与干净基线做差集，能发现「只静音目标域」的精巧手法。
5. **内存侧 logd 缓存**：从运行中抓的镜像里定位 logd 的缓冲与符号缓存，能在磁盘被清后仍拿到近期条目（实现细节未验证，依赖符号与版本）。

## 参考来源

- [log(1) man page（xcode-man-pages 镜像）](https://keith.github.io/xcode-man-pages/log.1.html) （访问于 2026-12-14）
- [Apple Developer — Logging](https://developer.apple.com/documentation/os/logging) （访问于 2026-12-14）
- [libyal dtformats — Apple Unified Logging and Log Archive format](https://github.com/libyal/dtformats/blob/main/documentation/Apple%20Unified%20Logging%20and%20Log%20Archive%20format.asciidoc) （访问于 2026-12-14）
- [mac_apt — macOS 制品解析工具集](https://github.com/ydkhatri/mac_apt) （访问于 2026-12-14）
- [plaso / log2timeline — 多源时间线](https://github.com/log2timeline/plaso) （访问于 2026-12-14）
- [MITRE ATT&CK T1070.002 — Clear Linux or Mac System Logs](https://attack.mitre.org/techniques/T1070/002/) （访问于 2026-12-14）
- [Apple Developer — EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity) （访问于 2026-12-14）
- [mac4n6 — macOS 取证研究博客](https://www.mac4n6.com/) （访问于 2026-12-14）
