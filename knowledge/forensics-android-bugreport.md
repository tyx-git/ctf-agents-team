---
title: "CTF Forensics - Android bugreport 与 dumpsys 取证（logcat/dropbox/tombstone）"
categories: ["forensics"]
topics:
  - "bugreport 采集参数与 txt/zip/proto 形态差异"
  - "dumpsys 各服务的取证字段"
  - "logcat 环形缓冲与 events 日志语义"
  - "dropbox/tombstone/ANR 崩溃证据链"
  - "package/activity/exit-info 应用使用痕迹"
  - "时间线与 full dump 的能力边界"
signals:
  - "文本中出现 == dumpstate: 2024-01-05 12:34:56 =="
  - "分段标题形如 ------ MEMORY INFO ------ 或 ------ SYSTEM LOG"
  - "出现 DUMP OF SERVICE activity: 与 ACTIVITY MANAGER RECENTS"
  - "文件为 bugreport-<BUILD>-<TIMESTAMP>.zip 且内含 BUG REPORT VERSION: 2.0"
  - "存在 dropbox 条目 system_app_crash@<epoch_ms>.txt 或 data_app_anr"
  - "解包 FS/data/tombstones 下有 tombstone_00 或 tombstone_00.pb"
  - "出现 mCurrentFocus=Window{...} 与 mFocusedApp=..."
  - "getprop 段出现 ro.build.fingerprint 与 ro.build.version.release"
load_when: "拿到 Android bugreport/dumpsys 输出、需要还原应用行为与崩溃时间线时加载本文"
---

# CTF Forensics - Android bugreport 与 dumpsys 取证（logcat/dropbox/tombstone）

> **适用版本**：Android 8–15（`bugreportz` 自 7.0、zip 化自 8/9、protobuf 输出自 10/11 起逐步可用；`exit-info` 需 Android 11+，protobuf tombstone 自 Android 13）
> **最后更新**：2026-12-13
> **覆盖**：采集参数、dumpstate 分段判读、dumpsys 服务字段、logcat 缓冲与 events、dropbox/tombstone/ANR、时间线对齐与取证边界
> **参考**：AOSP `frameworks/native/cmds/dumpstate`、AOSP `EventLogTags.logtags`、Android 开发者文档 `ApplicationExitInfo`、`adb` 官方文档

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

- 看到首屏 `== dumpstate: 2024-01-05 12:34:56 ==`，说明这是整份报告的唯一权威时间锚点；logcat 行只有 `MM-DD HH:MM:SS.mmm` 没有年份，年份只能从这一行取。
- 看到 `------ MEMORY INFO ------`、`------ CPU INFO ------`、`------ SYSTEM LOG (logcat -v threadtime -d *:v) ------` 这类固定分段，说明是 `dumpstate` 纯文本输出，段落顺序在版本间基本稳定，可按段定位。
- 看到 `------ DUMPSYS ------` 后跟 `DUMP OF SERVICE <name>:`，说明进入逐服务转储区，`<name>` 即服务名，可直接 `grep -n "DUMP OF SERVICE"` 建服务索引。
- 看到 `zip` 内含 `bugreport-*.txt` 与 `version.txt`（`BUG REPORT VERSION: 2.0`），说明是 `bugreportz` 产物（Android 8+ 默认），同包还有 `FS/` 目录携带 `/data/anr`、`/data/tombstones` 等"增量文件"，比裸 txt 更全。
- 看到 `main_entry.txt` 指向 `bugreport-*.txt`，说明 zip 的入口文件是间接引用，脚本要按 `main_entry.txt` 内容取主文件，不能硬编码文件名。
- 看到 `------ DROPBOX ------` 或 `data_app_crash@1712345678901.txt`，说明拿到了 DropBoxManager 的崩溃快照；文件名里的 epoch 毫秒就是事件时间，可直接与 logcat 对齐。
- 看到 `tombstone_00`（文本）或 `tombstone_00.pb`（protobuf），说明有 native crash；文本版含 `signal 11 (SIGSEGV)`、`Abort message`、带 build-id 的 backtrace，`.pb` 版需用 `tombstoned` 的 proto 定义解析。
- 看到 `mCurrentFocus=Window{...}` 与 `mFocusedApp=ActivityRecord{...}`，说明 `dumpsys window` 段给出了"采包瞬间"的前台窗口，是唯一能确定"此刻在哪个界面"的字段。
- 看到 `------ LAST KMSG ------` 或 `/sys/fs/pstore/console-ramoops-0`，说明有上次重启的内核日志，重启原因（`ro.boot.bootreason`）与异常掉电可从这里判。
- 看到 `ro.build.fingerprint` 与 `ro.build.version.release`，说明能确定具体构建与 Android 版本；很多字段（`exit-info`、protobuf tombstone、受限的 `dumpsys wifi`）是否存在完全取决于这两个值。

**看到 X → 下一步**

- 只需"某 App 何时启动/被杀"→ 先查 `EVENT LOG` 段里的 `am_proc_start`/`am_proc_died`/`am_kill`，再与 `dumpsys activity exit-info` 的 `reason` 对齐。
- 需要"崩溃原因"→ 先看 `DROPBOX` 段的 `data_app_crash`/`system_app_crash`，再看 `tombstones` 判是否 native，最后用 `LAST LOGCAT`（crash 缓冲）补最后几秒。
- 需要"ANR 时主线程卡在哪"→ 取 `------ VM TRACES AT LAST ANR ------` 或 `FS/data/anr/` 下 `anr_*`，读 `"main" prio=5 tid=1` 线程栈。
- 需要"是否安装过某 App"→ `dumpsys package` 段里按包名 grep，看 `versionCode`、`firstInstallTime`、`lastUpdateTime`；卸载残留看 `dumpsys package` 的 `hidden system packages` 与 `/data/system/packages.xml` 残留。
- 需要"流量/联网行为"→ `dumpsys netstats` 的 uid 维度统计 + `dumpsys connectivity` 的网络历史，两者时间基准不同要分别换算。
- 需要"电量与唤醒"→ `dumpsys batterystats` 的 `Battery History` 段，`+screen`/`-screen`/`+wake_lock=` 标签按相对 uptime 排列。

**按序补测清单（命中即止）**

1. `unzip -l` 看 zip 结构，确认有没有 `FS/`、`version.txt`，决定可用证据面。
2. `grep -n "^== dumpstate:"` 取唯一时间锚点，后面所有相对时间都以它为基准。
3. `grep -n "DUMP OF SERVICE"` 建服务索引，确认 `activity`、`package`、`window`、`usagestats` 是否齐全。
4. `grep -c "am_proc_start"` 粗估 events 段是否被截断（为 0 说明 events 缓冲被冲掉或未采集）。
5. 检查 `ro.build.version.sdk`，低于 30 就不要找 `exit-info`，高于 33 就要考虑 `.pb` tombstone。

## 核心知识点

### 1. 采集方式与文件形态

- `adb bugreport <dir>` 走 `bugreportz`，设备端 `dumpstate` 生成 `/bugreports/bugreport-*.zip`，再 `adb pull`；`adb shell bugreport` 是旧路径（Android 7 之前输出裸 txt 到 stdout）。
- 关键参数：`adb bugreport --progress` 显示进度；`adb bugreport -p`（部分版本 `--proto`）输出 protobuf 版本；`adb shell dumpsys <service>` 可单独取某服务，速度快但**没有** dumpstate 的全局快照语义（多服务之间不再时间一致）。
- 文本版首部固定若干行：`Build: ...`、`Build fingerprint: ...`、`Kernel: ...`、`Bootloader: ...`、`Radio: ...`、`Network: ...`、`Boot time: ...`、`Uptime: ...`、`Bugreport format version: ...`；`Boot time` 与 `Uptime` 可反推开机墙钟时间。
- 文本版分段标题统一为 `------ <TITLE> ------`，常见有 `MEMORY INFO`、`CPU INFO`、`PROCRANK`、`VIRTUAL MEMORY STATS`、`SYSTEM LOG`、`EVENT LOG`、`RADIO LOG`、`NETWORK INTERFACES`、`SYSTEM PROPERTIES`、`DUMPSYS`、`CHECKIN BATTERYSTATS`、`DROPBOX`、`BLOCKED PROCESSES`、`LAST KMSG`、`LAST LOGCAT`。
- zip 版的 `FS/` 目录是 `dumpstate` 以 shell 身份能读到的文件集合：`FS/data/anr/`、`FS/data/tombstones/`、`FS/data/system/dropbox/`、`FS/proc/`、`FS/sys/fs/pstore/`；权限不足时这些目录为空，**空不等于不存在**。
- protobuf 版的字段名与文本段一一对应但更结构化（`DumpstateProto` 含 `system_log`、`event_log`、`dumpsys` 子消息），解析需要 `bugreport.proto` 与 `dumpsys` 各自的 proto 定义；无 proto 时 `protoc --decode_raw` 只能看结构不能看语义。
- 采集耗时通常 1–5 分钟，期间设备状态在变；报告是"一段时间窗口的快照集合"，不要把不同段的同一时刻当成严格同一时刻。
- `dumpstate` 以 `shell` uid 运行，`dumpsys` 里受 `dumpsys` 权限控制的服务会被裁剪（如 `dumpsys wifi` 的扫描结果、`dumpsys telephony.registry` 的标识符），裁剪表现为段落存在但字段缺失。

```bash
# 标准采集与解包
adb bugreport ./br
unzip -l br/bugreport-*.zip | head -30
unzip -o br/bugreport-*.zip -d br/x
cat br/x/main_entry.txt          # 指向真正的 txt
grep -n '^== dumpstate:' br/x/bugreport-*.txt
```

### 2. dumpsys 服务的取证字段

| 服务 | 关键字段 | 取证价值 |
| --- | --- | --- |
| `activity` | `mResumedActivity`、`mFocusedApp`、`ACTIVITY MANAGER RECENTS`、`exit-info` | 前台栈、最近任务、退出原因 |
| `package` | `versionCode`、`firstInstallTime`、`lastUpdateTime`、`installerPackageName` | 安装/更新/来源 |
| `window` | `mCurrentFocus`、`mFocusedApp`、`Window #N` 层级 | 采包瞬间界面 |
| `usagestats` | `lastTimeUsed`、`totalTimeInForeground`、`appLaunchCount` | 使用时长与频次 |
| `batterystats` | `Battery History`、`+screen`/`-screen`、`+wake_lock=` | 亮灭屏与唤醒 |
| `netstats` | uid 维度 `rxBytes`/`txBytes`、`Xt` 时间桶 | 流量时间分布 |
| `connectivity` | `NetworkAgentInfo`、`CONNECTED/CONNECTING`、`Lingering` | 网络切换历史 |
| `dropbox` | `--print` 输出的 tag 与时间 | 崩溃/异常集中地 |
| `meminfo` | `TOTAL PSS`、`Java Heap`、进程列表 | 内存压力与进程存活 |
| `input` | `RecentQueue`、`KeyEvent`/`MotionEvent` | 输入事件（部分版本受限） |

- `dumpsys activity` 的 `ACTIVITY MANAGER RECENTS` 段按 MRU 顺序列出 `Recent #0`、`Recent #1`…，每条含 `baseIntent`、`realActivity`、`lastActiveTime`，是"最近打开过什么"的直接证据。
- `dumpsys activity exit-info <pkg>`（Android 11+，底层 `ApplicationExitInfo`）给出每个进程的退出记录：`reason=`、`subreason=`、`timestamp=`、`pss=`、`rss=`、`description=`；`reason` 是枚举值，必须按常量表翻译。
- `dumpsys package <pkg>` 的 `firstInstallTime=2024-01-05 12:34:56` 是墙钟时间（含时区），与 logcat 的 `MM-DD` 格式不同，转换时注意年份补全。
- `dumpsys usagestats` 的时间单位是毫秒且为"自 epoch"或"自 boot"取决于版本，判据是该值是否大于 `10^12`：大于则是 epoch 毫秒，小于则是 boot 相对时间。
- `dumpsys window` 的 `mCurrentFocus=Window{<hash> u0 <pkg>/<activity>}` 里 `u0` 是 userId，多用户设备上 `u10` 表示工作资料，取证时要区分。
- `dumpsys batterystats` 的 `Battery History` 行首是 boot 相对的 uptime（如 `+1h23m45s678ms`），换行前缀 `+`/`-` 表示状态开关，与 `RESET:TIME:` 行配合才能换算成墙钟。

```bash
# 从整份 bugreport 里切出单个服务的段
awk '/^DUMP OF SERVICE activity:/{f=1} f&&/^DUMP OF SERVICE /&&!/activity:/{exit} f' bugreport.txt > dumpsys_activity.txt
grep -n 'mCurrentFocus\|mFocusedApp' dumpsys_activity.txt
grep -n 'reason=' bugreport.txt | head   # exit-info 记录
```

### 3. logcat 缓冲与 events 日志

- 主缓冲四类：`main`（应用日志）、`system`（系统服务）、`crash`（崩溃）、`events`（二进制事件，`logcat -b events` 转文本）；另有 `radio`、`kernel`、`security`、`stats`。bugreport 的 `SYSTEM LOG` 段默认是 `-v threadtime -d *:v`，即全部缓冲合并后的快照。
- `threadtime` 格式：`MM-DD HH:MM:SS.mmm  PID  TID LEVEL TAG: message`，**无年份**；`-v year` 才带年份，bugreport 里通常不带。
- events 缓冲的 tag 是结构化事件名而非自由文本，参数用逗号分隔；解析时应按 tag 名匹配而不是按 id，因为 id 在版本间会增删。
- 常用 events tag 及参数语义：`am_proc_start`（user,pid,uid,processName,type,component）、`am_proc_died`（user,pid,processName,oom_adj）、`am_kill`（user,pid,processName,oom_adj,reason）、`am_anr`（user,pid,package,flags,reason）、`am_crash`（user,pid,package,flags,exception,message,file,line）、`am_pss`（pid,uid,process,pss,uss,rss）、`am_activity_launch_time`（user,token,component,time）。
- `am_crash` 的 `message` 与 `file`/`line` 是判定"Java 崩溃点"的最短路径，比读 dropbox 全文快；`am_anr` 的 `reason` 直接给出 ANR 类型（`Input dispatching timed out`、`Broadcast of Intent` 等）。
- 环形缓冲会覆盖最旧记录，判据是 `SYSTEM LOG` 段首条时间明显晚于 `== dumpstate:` 时间减去预期窗口；被冲掉的早期事件只能从 `dropbox`、`LAST LOGCAT` 或 `persist` 分区日志补。
- `kernel` 缓冲含 `binder`、`lowmemorykiller`、`healthd` 行；`lowmemorykiller: Kill '<pkg>' (pid), uid, oom_score_adj` 是"被系统杀掉"的硬证据，优先于 `am_kill` 的推断。
- `security` 缓冲含 SELinux `avc: denied` 记录，可解释"权限正确却失败"的行为；`stats` 缓冲是 statsd 的原子事件，字段需按 `statsd` atom 定义解析。

```bash
# 只看结构化事件，按 tag 过滤（threadtime 便于和 SYSTEM LOG 对齐）
adb shell logcat -b events -v threadtime -d | grep -E 'am_proc_start|am_crash|am_anr|am_kill'
# 从 bugreport 文本里提取 events 段
sed -n '/------ EVENT LOG/,/------ RADIO LOG/p' bugreport.txt > events.txt
awk -F, '/am_proc_start/{print $2,$3,$4,$5}' events.txt | sort -k2,2n
```

### 4. dropbox / tombstone / ANR

- DropBox 目录在设备上是 `/data/system/dropbox/`，条目文件名 `<tag>@<epoch_ms>.txt`（崩溃类常再 `.gz`）；bugreport 的 `DROPBOX` 段是 `dumpsys dropbox --print` 的文本快照，条目被裁剪时只留头部。
- 常见 tag：`data_app_crash`（Java 崩溃）、`data_app_anr`（Java ANR）、`data_app_native_crash`（native 崩溃）、`system_app_crash`、`system_server_crash`、`system_server_watchdog`、`SYSTEM_TOMBSTONE`、`SYSTEM_LAST_KMSG`、`system_app_strictmode`；`system_server_watchdog` 出现即意味着系统服务卡死，常伴随重启。
- tombstone 文本版结构：`pid:`/`tid:`/`name:`/`signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0`、`Abort message: '...'`、`backtrace:` 每帧形如 `#00 pc 0000000000049a3c /system/lib64/libc.so (abort+164)`，`pc` 是模块内偏移，不是绝对地址。
- tombstone 里 `Cause: null pointer dereference`、`Cause: stack guard page was hit` 之类 `Cause:` 行给出分类；`build id` 与 `memory map` 段可用于定位具体 so 版本。
- ANR traces 在设备上 `/data/anr/`：Android 10 及以前是单个 `traces.txt` 追加，Android 11+ 是 `anr_<timestamp>` 一文件一次；文件头 `----- pid <pid> at 2024-01-05 12:34:56 -----` 与 `Cmd line: <pkg>` 是解析入口。
- ANR trace 里 `"main" prio=5 tid=1 Blocked` 后跟 `| group="main"` 与 `held by thread <tid>` 是死锁判据；`Native` 状态且栈顶在 `android.os.MessageQueue.nativePollOnce` 则是主线程空闲，说明卡在 binder 对端。
- `LAST KMSG` 段来自 `/proc/last_kmsg`（老内核）或 `/sys/fs/pstore/console-ramoops-0`（新内核），含 `Kernel panic - not syncing:`、`Unable to handle kernel NULL pointer dereference` 等原文；`ro.boot.bootreason` 给出重启原因码（`watchdog`、`kernel_panic`、`hard_reset`）。

```bash
# 文本 tombstone 的崩溃摘要
grep -E 'pid:|signal |Abort message|Cause:' tombstone_00 | head
# ANR trace 里阻塞主线程的持有者
awk '/^"main"/{f=1} f&&/held by thread/{print; exit}' anr_*
```

### 5. 应用痕迹：安装、使用、退出

- `dumpsys package` 的 `Packages:` 段每条以 `Package [<name>] (<codePath>)` 起头，随后 `userId=`、`versionCode=`、`versionName=`、`firstInstallTime=`、`lastUpdateTime=`、`installerPackageName=`；`installerPackageName=null` 常见于侧载/系统预装，`com.android.vending` 表示 Play 安装。
- `dumpsys usagestats`（Android 5+）按包给 `totalTimeInForeground`、`lastTimeUsed`、`appLaunchCount`；Android 10+ 另有 `UsageStatsService` 的每日桶，跨天行为要按桶边界拆。
- `ApplicationExitInfo` 的 `reason` 常量：`0 UNKNOWN`、`1 EXIT_SELF`、`2 SIGNALED`、`3 LOW_MEMORY`、`4 CRASH`、`5 CRASH_NATIVE`、`6 ANR`、`7 INITIALIZATION_FAILURE`、`8 PERMISSION_CHANGE`、`9 EXCESSIVE_RESOURCE_USAGE`、`10 USER_REQUESTED`、`11 USER_STOPPED`、`12 DEPENDENCY_DIED`、`13 OTHER`、`14 FREEZER`、`15 PACKAGE_STATE_CHANGE`、`16 PACKAGE_UPDATED`；`reason=13 OTHER` 时必须结合 `description` 才下结论。
- `dumpsys activity` 的 `mResumedActivity` 是"当前 RESUMED"的唯一权威字段，`mFocusedApp` 可能是多窗口下的另一窗口，两者不一致时要按 `Window` 层级判真正焦点。
- 卸载残留：`/data/system/packages.xml` 的 `<package>` 节点被移除后，`/data/data/<pkg>` 可能因 `uninstall` 未清理而残留；判据是 `dumpsys package` 无该包但 `FS/` 或 `dumpsys diskstats` 里仍有其目录与占用。
- 时间统一：`firstInstallTime` 为墙钟；`lastTimeUsed` 可能是 epoch 毫秒；`LAST KMSG`/`Battery History` 为 boot 相对。三种时间必须先归一到 UTC 再排时间线，混排必然错序。

### 6. 与 full dump / 物理镜像的差距

- bugreport 只含 `dumpstate` 能读到的内容：无用户数据（聊天记录、数据库明文）、无 `/data/data` 私有目录、无内存镜像、无未挂载分区；它能回答"发生了什么"，不能回答"内容是什么"。
- `adb backup` 曾是补用户数据的通道，但 Android 12 起被废弃且默认关闭（`android:allowBackup`、`adb backup` 限制），不能作为稳定路线。
- 物理镜像（EDL/MTK/root + `dd`）才能拿到已删除文件与 SQLite `-wal`/`-shm` 残留；bugreport 里的 `FS/` 只是"当时能读的文件副本"，不含已删除 inode。
- root 设备上 `dumpsys` 的裁剪会减少，但仍是同一套服务输出；判据是 `dumpsys wifi` 段出现 BSSID/扫描列表，说明采集身份高于 shell 或被改过权限。
- 部分厂商 ROM（MIUI/EMUI/One UI）会在标准段前后插入私有段（如 `------ MIUI LOG ------`），解析器要按"未知段跳过"而不是"按序号取段"。

## 攻击链与解题流程

### Step 1 确定报告形态与时间锚点

**目的**：先确定拿到的是 txt、zip 还是 proto，并锁定唯一的绝对时间基准。
**命令**：`file bugreport*`；zip 则 `unzip -l` 并 `cat main_entry.txt`；随后 `grep -n '^== dumpstate:\|^Build fingerprint:\|^Boot time:\|^Uptime:' bugreport.txt`。
**失败分支**：若 `grep` 无 `== dumpstate:`（部分厂商改了标题），改搜 `------ MEMORY INFO ------` 前 30 行找日期；若报告是 proto，用 `protoc --decode_raw < bugreport.pb | head -100` 确认结构后再找时间字段。

### Step 2 建服务与段落索引

**目的**：把几十万行的报告切成可检索的块，避免全文 grep 得到噪声。
**命令**：`grep -n '^------ ' bugreport.txt > sections.idx` 与 `grep -n '^DUMP OF SERVICE ' bugreport.txt > services.idx`，再按需 `awk` 切段。
**失败分支**：若 `DUMP OF SERVICE` 一条都没有，说明 `DUMPSYS` 段被裁剪，改用 `adb shell dumpsys <svc>` 现取（注意此时时间基准变成现取时刻，需单独记录）；若段落标题被厂商改写，用 `grep -n 'ACTIVITY MANAGER'` 之类内容锚点定位。

### Step 3 还原崩溃与 ANR 链

**目的**：把"应用异常退出"落到具体类型、具体线程栈、具体时刻。
**命令**：`grep -n 'am_crash\|am_anr\|am_kill' events.txt`，再 `sed -n '/------ DROPBOX/,/------ BLOCKED/p' bugreport.txt | head -200` 找 dropbox 条目，最后对 native 崩溃读 `FS/data/tombstones/tombstone_00`。
**失败分支**：若 events 段为空，用 dropbox 的时间戳补；若无 dropbox（被清空），用 `LAST LOGCAT` 的 crash 缓冲补最后几秒；若连 crash 缓冲都没有，只能靠 `dumpsys activity exit-info` 的 `reason` 做类型级结论，并注明"无栈信息"。

### Step 4 还原使用与网络行为

**目的**：回答"某时刻谁在前台、用了多久、是否联网"。
**命令**：`grep -n 'mResumedActivity\|mCurrentFocus' dumpsys_activity.txt dumpsys_window.txt`；`dumpsys usagestats` 段取 `lastTimeUsed`；`dumpsys netstats` 段按 uid 聚合。
**失败分支**：若 `usagestats` 段缺失（部分版本默认不 dump），改用 `dumpsys activity` 的 `RECENTS` 的 `lastActiveTime`；若 `netstats` 为空，退到 `dumpsys connectivity` 的 `NetworkAgentInfo` 变更序列，只能给"何时连上/断开"而非流量量级。

### Step 5 交叉验证并给结论

**目的**：让每条结论至少有两个独立来源，并主动证伪。
**命令**：把 Step 3/4 的结果归一成 `时间(UTC)\t来源\t事件`，`sort -k1,1` 后逐条对照；对关键结论跑反例，例如 `grep -n '<pkg>' sections.idx` 看是否在别处还有相反记录。
**失败分支**：若两来源时间差接近整分钟且方向固定，怀疑 logcat 无年份导致跨年错位，回 Step 1 用 `== dumpstate:` 补年份；若差值是 boot 相对时间未换算，回 Step 4 用 `Boot time` 与 `Uptime` 重算；若只有单来源，结论降级并标注证据强度。

## 常见变体与绕过

- **纯 txt 老包**：Android 7 及以前直接输出 txt，没有 `FS/`；判据是 `unzip` 报非 zip 且首行即 `== dumpstate:`，此时 tombstone/ANR 只能靠文本段里的转储。
- **proto 包**：`bugreport-*.pb` 或 zip 内含 `.pb`；判据是 `file` 报 `protobuf`/`data` 且 `unzip -l` 无 `bugreport-*.txt`，需 proto 定义才能读语义。
- **无年份 logcat**：所有 `MM-DD` 行都缺年份；判据是 `SYSTEM LOG` 段首行不以 `20` 开头，必须用 dumpstate 时间补，跨年窗口要特别小心。
- **多用户/工作资料**：同一包名出现 `u0`/`u10` 两份状态；判据是 `mCurrentFocus` 的 `u10` 前缀与 `dumpsys user` 的用户列表。
- **厂商私有段**：`------ MIUI LOG ------`、`------ SAMSUNG ------` 等插入段；判据是段标题不在标准清单内，解析时按未知段跳过。
- **`dumpsys wifi` 被裁剪**：段存在但无 `SSID`/`BSSID`/扫描列表；判据是段落只有 `Wi-Fi is enabled` 与状态机名，说明受 `NETWORK_SETTINGS` 权限限制。
- **tombstone 被截断**：`backtrace:` 只有几帧或 `memory map` 缺失；判据是文件大小远小于同类，常见于 `debuggerd` 限流，此时用 `LOG` 段的 `DEBUG` tag 补。
- **dropbox 清空**：`DROPBOX` 段只有 `Drop box contents: 0 entries`；判据是该行存在但无条目，需改用 `LAST LOGCAT` 与 `exit-info`。
- **重启导致 uptime 归零**：`Battery History` 与 `LAST KMSG` 的时间基准与当前 boot 不同；判据是 `Boot time` 晚于报告中部分事件时间，必须分段处理。

## 工具与脚本模板

- `adb bugreport <dir>`：标准采集，产出 zip；`--progress` 看进度，大设备上必用。
- `adb shell dumpsys <service>`：单服务现取，快但失去全局时间一致性。
- `adb shell logcat -b events -v threadtime -d`：结构化事件快照，按 tag 名过滤最稳。
- `unzip -l` / `cat main_entry.txt`：确认 zip 结构与主文件，避免硬编码文件名。
- `grep -n '^------ '`：快速建段落索引，几十万行报告的第一刀。
- `awk '/^DUMP OF SERVICE activity:/{f=1} f&&/^DUMP OF SERVICE /&&!/activity:/{exit} f'`：按服务切段。
- `protoc --decode_raw`：无 proto 定义时看 protobuf 结构，至少能判字段边界。
- `aapt dump badging <apk>`：拿到 APK 时读包名/版本/权限，与 `dumpsys package` 交叉。
- `tombstone_parser` / `debuggerd` 的 proto 定义：解析 `.pb` tombstone。
- `androbugs`/`MobSF`：静态侧补充，但取证时间线仍以 bugreport 为准。
- `sqlite3` 配合 `-wal`：若同时拿到 `/data/data/<pkg>/databases/*.db` 的副本，先合并 WAL 再读。

```python
# 依赖：标准库。用途：从 bugreport txt 抽 (UTC 时间, 事件, 主体) 粗时间线
import re, sys
from datetime import datetime, timedelta

path = sys.argv[1]
text = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()

anchor = None
for line in text[:200]:
    m = re.match(r"^== dumpstate: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line)
    if m:
        anchor = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
        break
if anchor is None:
    sys.exit("no dumpstate anchor")

year = anchor.year
rows = []
# logcat threadtime: MM-DD HH:MM:SS.mmm  PID  TID L TAG: msg
pat = re.compile(r"^(\d{2})-(\d{2}) (\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+[VDIWEF]\s+([^:]+):\s*(.*)$")
for line in text:
    m = pat.match(line)
    if not m:
        continue
    mm, dd, hms, pid, tid, tag, msg = m.groups()
    ts = datetime.strptime(f"{year}-{mm}-{dd} {hms}", "%Y-%m-%d %H:%M:%S.%f")
    if ts > anchor + timedelta(days=1):   # 跨年回退
        ts = ts.replace(year=year - 1)
    if tag.strip() in ("am_proc_start", "am_crash", "am_anr", "am_kill", "am_proc_died"):
        rows.append((ts, tag.strip(), pid, msg[:120]))
for r in sorted(rows):
    print(r[0].isoformat(sep=" "), r[1], r[2], r[3])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| logcat 行只有 `MM-DD` 没有年份 | `threadtime` 格式默认不带年 | 用 `== dumpstate:` 行补年份，跨年窗口单独处理 |
| `grep am_proc_start` 一条都没有 | events 缓冲被冲掉或未采集 | 改用 dropbox / exit-info / RECENTS 的 lastActiveTime |
| `dumpsys wifi` 无 SSID | shell 权限不足，字段被裁剪 | 注明"受限"，不要推断"没连过网" |
| `Battery History` 时间对不上 | 行首是 boot 相对 uptime | 用 `Boot time` + uptime 换算成墙钟 |
| tombstone 只有几帧 | `debuggerd` 限流或文件被截断 | 用 `LOG` 段 `DEBUG` tag 与 `LAST LOGCAT` 补 |
| 同一崩溃出现两次 | dropbox 与 `am_crash` 各记一次 | 按 (pid, 时间窗口) 去重，保留有栈的那份 |
| `exit-info` 找不到 | Android < 11 或字段被裁 | 查 `ro.build.version.sdk`，< 30 直接放弃该路线 |
| proto 包读出来是乱码 | 缺少对应 proto 定义 | `protoc --decode_raw` 先看结构，再补定义 |

- 验证：`Boot time + Uptime` 与报告内任一 `firstInstallTime` 的量级一致（同为 2024 年），才算时间基准没搞错。
- 验证：`am_crash` 的 pid 与同一时刻 `am_proc_start` 的 pid 能对上，才算崩溃进程归属正确。
- 验证：`mCurrentFocus` 的包名同时出现在 `dumpsys activity` 的 RESUMED 栈顶，才算前台判定成立。
- 验证：dropbox 文件名中的 epoch 毫秒换算后与 `am_crash` 时间差 < 60 秒，才算两条证据指向同一次崩溃。
- 验证：任一结论若去掉单一来源后无法成立，必须在该结论上标注"单源"。

## 进阶方向

- 自己写 events 缓冲解析器：从 `-b events` 的二进制格式入手，验证解出的 tag/参数与 `-v threadtime` 文本逐条一致，可摆脱对文本快照的依赖。
- protobuf bugreport 的字段映射：把 `DumpstateProto` 与文本段一一对齐，检验"结构化后是否能恢复文本里被截断的长字段"。
- Battery History 的精确换算：用多个 `RESET:TIME:` 锚点检验 boot 相对时间的累积误差，量化长 uptime 设备上的时间线偏差。
- DropBox 保留策略研究：统计同一设备上各 tag 的保留条数与时间跨度，判断"某类事件缺失"是没发生还是被滚动删除。
- 厂商 ROM 差异面：对比 AOSP 与 MIUI/One UI 的段落集合，建立"哪些段不可依赖"的清单。
- 与物理镜像的互补：把 bugreport 的时间线与 ext4 删除恢复的文件时间对齐，检验"事件时间"与"文件时间"的偏差来源。

## 参考来源

- AOSP 源码 `frameworks/native/cmds/dumpstate`（分段标题与采集逻辑）（访问于 2026-12-13）
- AOSP 源码 `frameworks/base/core/java/android/app/ApplicationExitInfo.java`（REASON_* 常量）：https://developer.android.com/reference/android/app/ApplicationExitInfo （访问于 2026-12-13）
- AOSP `EventLogTags.logtags`（events 缓冲 tag 与参数定义）：https://cs.android.com/android/platform/superproject/main/+/main:frameworks/base/core/java/android/util/EventLog.java （访问于 2026-12-13）
- Android Developers：`adb bugreport` 与 `dumpsys` 官方文档（访问于 2026-12-13）
- Android Developers：`ApplicationExitInfo` API 参考（访问于 2026-12-13）
- Android Developers：logcat 命令行工具与缓冲区说明（访问于 2026-12-13）
- Android 开源项目 `system/core/logcat` 与 `liblog` 文档（访问于 2026-12-13）
- Android 平台文档：DropBoxManagerService 与 `dumpsys dropbox`（访问于 2026-12-13）
