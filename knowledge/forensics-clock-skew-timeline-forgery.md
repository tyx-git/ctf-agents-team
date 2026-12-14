---
title: "CTF Forensics - 时钟偏移与时间线拼接伪造"
categories: ["forensics"]
topics:
  - "realtime/monotonic/boot_id 三层时间锚"
  - "文件系统时间与日志时间的矛盾判据"
  - "时钟步进、 slew 与 NTP 痕迹"
  - "时间线拼接的顺序反推"
  - "时区、UTC 与夏令时陷阱"
signals:
  - "journal 中 __REALTIME_TIMESTAMP 与 __MONOTONIC_TIMESTAMP 的差值在同一 boot 内出现阶跃"
  - "audit 记录 msg=audit(秒.毫秒:序号) 的序号连续但相邻时间戳倒退或跳变"
  - "文件 mtime 早于其 inode 的 btime（crtime），或 ctime 晚于 mtime 数天"
  - "同一会话在 last 与 auth.log/journal 中的登录时间相差数分钟以上"
  - "Windows 出现 4616 或 Kernel-General EID 1，但相邻事件时间线没有对应跳变"
  - "chrony/timesyncd 日志出现 clock stepped，而应用日志没有感知到断档"
  - "两个来源的同一事件时间戳相差固定偏移（整小时/半小时）"
  - "日志真空区间的两端恰好是整秒或整分，且无服务停止记录"
load_when: "目标出现时间戳互相矛盾、日志区间整齐缺失或时钟跳变记录时，判断是时钟伪造、时间线拼接还是采集侧问题"
---

# CTF Forensics - 时钟偏移与时间线拼接伪造
> **适用版本**：Linux 4.11+（statx btime）/ systemd 187+（journal 双时间戳字段）；Windows 7–11 / Server 2008 R2–2025 的 4616 与 Kernel-General EID 1。
> **最后更新**：2026-12-14
> **覆盖**：三类时钟锚、时间字段矩阵、可篡改原语与门槛、步进/slew 判别、拼接顺序反推、容器与快照边界。
> **参考**：systemd journal 字段文档、clock_settime(2)/adjtimex(2)、Microsoft 4616 文档、NTPv4 RFC 5905。
> **边界**：本文只写“让时间线说谎”与如何反推；完整日志关联与超级时间线构建见 `misc-log2timeline`，Windows 侧工件基线见 `forensics-windows`。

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

时间伪造很少能把所有来源都改干净。先找“哪些时间来自同一个钟”，再看“哪些来源互相独立”。

| 观察到的现象 | 指向 | 需要排除的正常情况 |
| --- | --- | --- |
| 同一 boot 内 realtime 减 monotonic 的差值突然变化 | 系统墙钟被步进（step），而单调钟没变 | NTP 正常 slew 会让差值缓慢漂移，不会阶跃 |
| monotonic 倒退或重复 | journal 文件被替换/拼接，或 boot_id 被复用 | 单文件内 monotonic 不应倒退 |
| boot_id 变化但 uptime 与 last reboot 对不上 | 重启记录被伪造，或容器/快照回滚 | 虚拟机快照恢复会复用旧 boot_id |
| 文件 btime 晚于 mtime | 时间戳被回拨后写入，或 raw inode 编辑 | 某些网络文件系统不提供 btime |
| ctime 远晚于 mtime 且内容声称更早 | 用 touch/utimensat 改了 mtime，ctime 无法同步回拨 | 备份恢复、rsync 会保留 mtime 但 ctime 变新 |
| audit 序号连续但时间戳跳变 | 内核事件流没断，墙钟被改 | 序号本身可能因 backlog 丢弃而跳号 |
| 登录记录三方（last/auth.log/journal）时间冲突 | 至少一方被编辑或时钟不同 | 时区配置不同会造成整小时偏移 |
| 应用日志出现“整分钟”真空且两端整齐 | 人为剪切/拼接 | 服务重启会留启动日志 |
| 同一事件在两台主机上相差固定值 | 其中一台时钟未同步 | 跨时区部署的正常差异 |
| NTP 日志有 step，但应用日志没有断档 | 应用使用 monotonic 计时，或日志被裁剪 | 应用可能自己做了时间校正 |

Triage 的核心是分清“钟错了”和“记录被改了”：钟错了会影响该时间段内**所有**来源；记录被改只影响**单一**来源。

## 核心知识点

### 三类时钟与不可伪造的锚

Linux 至少有三条时间轴，伪造难度完全不同：

- `CLOCK_REALTIME`：墙钟，`clock_settime` 可改，需要 `CAP_SYS_TIME`。日志的 `__REALTIME_TIMESTAMP`、文件 mtime/ctime、syslog 文本时间都来自它。
- `CLOCK_MONOTONIC`：自 boot 起单调递增，不含挂起时间；用户态无法直接设置。journal 的 `__MONOTONIC_TIMESTAMP` 用它。
- `CLOCK_BOOTTIME`：单调且包含挂起时间；`/proc/uptime` 用它。

再叠一个 `boot_id`（`/proc/sys/kernel/random/boot_id`），就得到 journal 的完整锚：`(boot_id, monotonic)` 唯一确定一个时刻，`realtime` 只是附带的、可被修改的展示值。

判别式：在同一 `boot_id` 内，`__REALTIME_TIMESTAMP - __MONOTONIC_TIMESTAMP` 应当近似常数（NTP slew 以 ppm 级缓慢改变它）。**出现阶跃就说明墙钟被 step 过**；阶跃点就是伪造发生的位置。这是本主题最有用的一条硬判据。

注意 `/proc/uptime` 与 `__MONOTONIC_TIMESTAMP` 的差值约等于累计挂起时长（笔记本合盖、VM pause），不能直接当成伪造证据。

### 日志与文件系统的时间字段矩阵

| 来源 | 字段 | 粒度 | 可否被普通 root 改 |
| --- | --- | --- | --- |
| journal | `__REALTIME_TIMESTAMP` / `__MONOTONIC_TIMESTAMP` / `_BOOT_ID` | 微秒 | realtime 随墙钟，monotonic 不可直接写 |
| journal 文件头 | `head/tail_entry_realtime`、`tail_entry_monotonic`、`seqnum_id` | 微秒 | 需改二进制文件，结构校验会露馅 |
| audit | `msg=audit(<秒>.<毫秒>:<序号>)` | 毫秒 + 单调序号 | 序号由内核递增，改文本会破坏连续性 |
| rsyslog 文本 | 行首 `MMM dd HH:MM:SS` | 秒 | 可直接编辑，但没有序号 |
| ext4 inode | atime/mtime/ctime/crtime + 纳秒与 epoch 扩展位 | 纳秒 | atime/mtime 可设，ctime 不可，crtime 需 raw 编辑 |
| NTFS | `$STANDARD_INFORMATION` 与 `$FILE_NAME` 各 4 个时间 | 100ns | `SetFileTime` 只改 SI，不改 FN |
| USN | 记录时间 + USN | 100ns | 需驱动/raw 写，USN 递增 |

矩阵的用法是“找同一事实的两个独立来源”。例如“文件被创建”这件事，ext4 的 btime 与目录项、`$UsnJrnl` 的 create 记录、以及进程日志应当互相印证；只改其中一个是常见破绽。

### 时间篡改的原语与门槛

按门槛从低到高：

- `touch -d` / `utimensat`：只能改 atime/mtime，ctime 自动变为当前时间。这是最常见的“伪造后被 ctime 打脸”。
- `date -s` / `timedatectl set-time`：改墙钟，需 root 且（timedatectl 路径）经 polkit 授权 `org.freedesktop.timedate1.set-time`。会连带影响之后所有写入，但改不了历史。
- `clock_settime` / `settimeofday` / `adjtimex`：直接系统调用，需 `CAP_SYS_TIME`；`adjtimex` 还能以最大 500 ppm 缓慢 slew，制造“没有跳变的偏移”。
- `clock_adjtime`（含 `ADJ_SETOFFSET`）：对指定时钟做带纳秒精度的跳变，隐蔽性高于 settimeofday。
- `debugfs set_inode_field`：离线改 inode 的 ctime/crtime，绕过“ctime 不可设”的限制，但会破坏校验和与日志一致性。
- Windows `SetFileTime`：改 SI 的四个时间；FN 时间只在创建/重命名时更新，因此 SI 与 FN 不一致是经典 detector。

审计侧：内核只在规则命中时记录时间变更。RHEL 系默认规则集通常包含 `-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change` 以及对 `/etc/localtime` 的 watch；没有这条规则时，改钟不会留下 audit 记录，只剩 journal 里的服务日志与单调钟矛盾。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Linux 4.11+ 的 `statx` btime | 用户态终于能读到 crtime，成为难改的锚 | 主流发行版与文件系统均支持，仍是最有用的文件级判据 |
| Linux 5.6+ time namespace | 每个 namespace 可偏移 MONOTONIC/BOOTTIME | `CLOCK_REALTIME` **不在** namespace 内，容器内改墙钟仍影响全局（需初始用户命名空间的 CAP_SYS_TIME） |
| systemd 187+ journal 双时间戳 | realtime 与 monotonic 同时落盘 | 字段语义未变，262 文档仍是同一套 |
| systemd 257/258 新 CLI（如 `--list-invocations`、`--synchronize-on-exit`） | 增强定位能力，不改变时间字段 | 对取证是利好，拼接判据不变 |
| Windows 4616（安全状态变更审计） | 记录旧时间/新时间/进程 | 是否默认开启取决于审核策略基线，不能假定存在 |
| Windows Kernel-General EID 1 | 系统日志中记录时间变更 | Win10/11 仍可见，是最稳定的 Windows 侧锚 |
| ext4 时间戳扩展位 | 纳秒 + epoch 位，可表达至 2446 年 | 2026 年无变化；Y2038 问题主要在 32 位 time_t 接口 |
| NTP（chrony 4.x / timesyncd） | step 与 slew 都会在日志留痕 | 容器与云主机常禁用 NTP 客户端，缺口更常见 |

结论：**墙钟可以改，单调钟和 boot_id 改起来代价极高**。取证时应把 monotonic 当主轴，把 realtime 当“声称值”。

### 反推伪造顺序的判据

时间线拼接通常不是“改一个时间”，而是“把一段记录搬到另一个时间”。可用以下顺序约束反推：

1. **inode 内序**：同一文件内 ctime 只会因元数据变更而变新；若 mtime 比 ctime 新很多，说明 mtime 被回拨。
2. **目录序**：目录 mtime 反映最后一次增删条目；子文件 btime 不应晚于目录 mtime 太多。
3. **日志内序**：audit 序号、journal seqnum 单调；文本日志没有序号，但 PID 分配、会话 ID、端口号往往单调。
4. **跨源序**：同一登录在 auth.log、journal、wtmp、lastlog 的先后应一致；lastlog 的 `ll_time` 只会被登录更新。
5. **文件系统序**：`$UsnJrnl` 的 USN 与 `$LogFile` 的 LSN 顺序不可回退；ext4 journal 里可能残留旧 inode 版本。
6. **外部序**：远端 syslog、SIEM、云审计的接收时间不受主机时钟控制，是最强的“第三方见证”。

### 从缺口反推：什么时候时间线“被拼接”

三种典型形态：

- **只有 realtime 跳变，monotonic 连续**：系统被改钟（或 NTP step）。跳变点前后同一进程的日志连续，说明不是重启。
- **monotonic 断了但 boot_id 没变**：journal 文件被替换/删除后重建，或把不同机器的日志拼进来。`seqnum_id` 会变，是硬证据。
- **boot_id 变了但物理上没重启**：快照回滚、容器重建、或伪造了 `last reboot`。用 `/proc/uptime`、`systemd-analyze`、以及硬件/ hypervisor 事件交叉。

## 攻击链与解题流程

### Step 1 建立时间锚清单

**目的**：先收集不依赖墙钟的锚，再收集声称时间，避免先入为主。

**命令**：

```bash
cat /proc/sys/kernel/random/boot_id
cat /proc/uptime
journalctl --list-boots --no-pager
journalctl -o json -n 1 --output-fields=__REALTIME_TIMESTAMP,__MONOTONIC_TIMESTAMP,_BOOT_ID
stat -c '%n inode=%i btime=%w mtime=%y ctime=%z' /var/log/auth.log
```

**失败分支**：容器内看不到宿主 boot_id（PID namespace 隔离）→ 用 `/proc/1/` 与宿主侧证据；`stat` 不显示 btime（老内核/网络文件系统）→ 退回 `debugfs stat` 或放弃文件级判据。

### Step 2 计算 realtime−monotonic 偏移序列

**目的**：用一条曲线找出墙钟被 step 的时刻，而不是逐条比对时间戳。

**命令**：

```bash
journalctl -o json --output-fields=__REALTIME_TIMESTAMP,__MONOTONIC_TIMESTAMP,_BOOT_ID \
  | python3 -c '
import sys, json
prev = None
for line in sys.stdin:
    e = json.loads(line)
    rt = int(e["__REALTIME_TIMESTAMP"]); mo = int(e["__MONOTONIC_TIMESTAMP"])
    off = (rt - mo) / 1e6
    if prev is not None and abs(off - prev) > 2:
        print("JUMP", e.get("_BOOT_ID","")[:8], f"{prev:.3f} -> {off:.3f}")
    prev = off
'
```

**失败分支**：日志已被 vacuum 到只剩当前文件，跳变点落在被删区间 → 结合 audit 序号跳号与文件 btime 判断；容器内 monotonic 被 time namespace 偏移 → 先读 `/proc/<pid>/timens_offsets` 再比较。

### Step 3 交叉文件系统时间

**目的**：验证“内容声称的时间”与“inode 记录的时间”是否自洽。

**命令**：

```bash
find /var/log /root /tmp -xdev -newermt '2026-12-01' -printf '%T+ %C+ %B+ %p\n' 2>/dev/null | sort
debugfs -R 'stat <131074>' /dev/sda2 2>/dev/null | egrep 'ctime|mtime|atime|crtime'
statx --version >/dev/null 2>&1 || true
```

**失败分支**：文件系统是 XFS/Btrfs 且工具不认 btime → 用 `statx(2)` 或 `xfs_db`；镜像是 E01 → 先挂载只读或用 Sleuth Kit `istat`。

### Step 4 核对审计与登录序列

**目的**：利用带序号的来源判断“是改钟还是改文本”。

**命令**：

```bash
ausearch -m USER_LOGIN,USER_START,USER_END --start recent 2>/dev/null | egrep 'msg=audit|acct=|addr=' | head -40
last -Fai | head -20
lastlog -b 30 2>/dev/null | head -20
journalctl -u sshd -o short-iso-precise --since '-2 days' | egrep 'Accepted|session opened|session closed'
```

**失败分支**：auditd 未运行或 `audit=0` → 只有 journal 与 wtmp，判据强度下降，结论标“疑似”；wtmp 被清空 → 用 journal 的 logind 会话记录补位。

### Step 5 还原拼接顺序并给出结论

**目的**：输出一张带“来源/置信度”的时间线，明确哪一段是搬来的。

**命令**：

```bash
# 最小时间线：时间, 来源, 事件, 置信度
{ journalctl -o short-iso-precise -u sshd --since '-3 days' | awk '{print $1",""journal"","$0",high"}'
  last -Fai | awk 'NF>3{print $NF",""wtmp"","$0",medium"}'
} | sort | head -50
```

结论至少回答：偏移量是多少、是 step 还是 slew、影响哪些来源、哪一段记录是后加的、有没有第三方见证。

**失败分支**：多源时间互相矛盾但无法收敛 → 明确列出矛盾对，不要用“可能时区问题”糊过去；先验证 `/etc/localtime` 与 `TZ` 再下结论。

## 常见变体与绕过

1. **小步 slew 代替 step**：用 `adjtimex` 以 500 ppm 慢慢推，几小时才偏几分钟，realtime−monotonic 曲线是斜坡而非阶跃；检测要看斜率异常而非跳变。
2. **只改时区不改时钟**：修改 `/etc/localtime` 或 `TZ`，让文本日志的本地时间整体平移；UTC 字段（journal、audit）不会变，形成固定偏移。
3. **改 RTC 不改系统时间**：`hwclock --set` 只动硬件钟，重启后才生效；现场表现为“重启前后时间不连续”。
4. **容器 time namespace 伪造 monotonic**：`/proc/<pid>/timens_offsets` 可让容器内进程看到不同的 MONOTONIC；宿主侧时间线不受影响，交叉即可识破。
5. **VM 快照回滚**：guest 内时间倒退且 boot_id 复用，宿主侧有 snapshot 事件；这是“合法”的时间倒退，最容易被误判为伪造。
6. **`touch -d` 伪造 mtime**：ctime 变成当前时间，且目录 mtime 不变；用 `stat` 的 ctime 与目录 mtime 对照。
7. **`debugfs` 改 ctime/crtime**：需要离线或 raw 设备写；会与 ext4 journal 中的旧副本、校验和不一致，`e2fsck` 也可能报错。
8. **Windows `SetFileTime` 只改 SI**：`$FILE_NAME` 的四个时间仍是旧值，`fsutil usn readjournal` 与 `$MFT` 解析可直接对比。
9. **日志剪切注入**：把旧日志行搬到新时间段，文本看起来连续，但 audit 序号、journal seqnum、PID/端口分配会露馅。
10. **伪造 NTP 源**：让主机同步到恶意 NTP 服务器，时钟“合法地”偏移；检测看 NTP 源变更、chrony 日志与网络流。
11. **修改 `/etc/adjtime` 掩盖漂移**：drift 文件被改写后，`hwclock` 行为变化，但文件 mtime 与包校验会暴露。

## 工具与脚本模板

| 工具/命令 | 用途 | 备注 |
| --- | --- | --- |
| `journalctl -o json` | 取 realtime/monotonic/boot_id | 需要 `--output-fields` 精简 |
| `journalctl --header` | 看文件头与乱序条目 | 官方提示可用于“开机时间错误”场景 |
| `ausearch` / `aureport` | audit 序号与时间范围 | 序号跳号即丢事件 |
| `stat` / `statx` | inode 四个时间与 btime | btime 需内核 4.11+ |
| `debugfs` | 离线读/改 inode 字段 | 改值会破坏一致性 |
| `find -newerXY` | 按时间关系筛文件 | `-newermt` 最常用 |
| `last` / `lastlog` / `utmpdump` | 登录记录 | 二进制记录，见相邻卡片 |
| `chronyc tracking` | 当前偏移、slew 状态 | 需 chrony 运行 |
| `timedatectl` | `NTPSynchronized` 等属性 | 只读查询 |
| `w32tm /query /status` | Windows 时间源与上次同步 | 结合 4616/EID 1 |
| `Get-WinEvent` | 4616、Kernel-General 1 | 需相应日志存在 |
| plaso / log2timeline | 超级时间线 | 输出到 Timesketch |

只读脚本（Python，从 stdin 读 `journalctl -o json` 输出，找阶跃与倒退）：

```python
#!/usr/bin/env python3
"""只读：从 journalctl -o json 流中找墙钟阶跃与 monotonic 倒退。
用法: journalctl -o json --output-fields=... | python3 clock_audit.py
"""
import sys
import json

JUMP_SEC = 2.0          # realtime-monotonic 偏移变化阈值
prev = None             # (boot_id, monotonic, offset)
for lineno, line in enumerate(sys.stdin, 1):
    try:
        e = json.loads(line)
        rt = int(e["__REALTIME_TIMESTAMP"]) / 1e6
        mo = int(e["__MONOTONIC_TIMESTAMP"]) / 1e6
    except (ValueError, KeyError):
        continue        # 跳过非 JSON 行与缺字段条目
    boot = e.get("_BOOT_ID", "")[:8]
    off = rt - mo
    if prev and prev[0] == boot:
        if abs(off - prev[2]) > JUMP_SEC:
            print(f"[STEP] line={lineno} boot={boot} offset {prev[2]:.3f} -> {off:.3f}")
        if mo < prev[1]:
            print(f"[BACK] line={lineno} boot={boot} monotonic {prev[1]:.3f} -> {mo:.3f}")
    elif prev and prev[0] != boot:
        print(f"[BOOT] line={lineno} {prev[0]} -> {boot}")
    prev = (boot, mo, off)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 NTP slew 当伪造 | 偏移曲线缓慢漂移就判“改钟” | 看斜率是否在 500 ppm 内；正常 slew 是斜坡，不是阶跃 |
| 忽略挂起时间 | `/proc/uptime` 与 journal monotonic 差值越用越大 | 扣除 suspend：比较 `CLOCK_BOOTTIME` 与 `CLOCK_MONOTONIC` |
| 把时区差当矛盾 | 两源相差整小时 | 统一转 UTC 后再比；检查 `/etc/localtime`、`TZ`、sshd 配置 |
| 认为 ctime 完全不可改 | 遇到 debugfs 改值仍判“不可能” | 对比 ext4 journal 旧副本、校验和、`e2fsck` 结果 |
| 只用文件 mtime | 被 `touch -d` 直接骗过 | 必须结合 ctime、btime、目录 mtime、USN |
| 忽略第三方时间 | 只信主机自己的日志 | 找远端 syslog、SIEM、云审计的接收时间 |
| 把快照回滚当攻击 | 时间倒退即下结论 | 查 hypervisor 快照事件与 boot_id 复用 |
| 忽略单调序号 | 文本时间看起来连续就放过 | audit 序号、journal seqnum、USN、PID/端口分配 |

## 进阶方向

- **时间命名空间与容器取证**：`timens_offsets` 的读取与解释、宿主/容器双时间线的自动对齐，公开工具仍少（未验证）。
- **NTP 供应链**：恶意 NTP 源、NTS 与对称密钥场景下的时钟偏移取证，目前多为理论分析。
- **文件系统级时间取证**：ext4 journal 中旧 inode 版本的时间戳恢复、XFS/Btrfs 的 btime 语义差异。
- **Windows 内核时间证据**：`KeQuerySystemTime`/`KUSER_SHARED_DATA` 的运行时快照与 4616 的互补，需实测（未验证）。
- **自动化矛盾检测**：把“realtime−monotonic 阶跃”“ctime/btime 倒置”“序号跳号”做成规则，接入超级时间线流水线。

## 参考来源

- [systemd.journal-fields(7)：__REALTIME_TIMESTAMP / __MONOTONIC_TIMESTAMP / _BOOT_ID](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) （访问于 2026-12-14）
- [journalctl(1)：--header 与乱序条目说明](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) （访问于 2026-12-14）
- [clock_settime(2)](https://man7.org/linux/man-pages/man2/clock_settime.2.html) （访问于 2026-12-14）
- [adjtimex(2)：slew 与 offset 调整](https://man7.org/linux/man-pages/man2/adjtimex.2.html) （访问于 2026-12-14）
- [statx(2)：STATX_BTIME](https://man7.org/linux/man-pages/man2/statx.2.html) （访问于 2026-12-14）
- [Windows 事件 4616：系统时间被更改](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616) （访问于 2026-12-14）
- [SetFileTime function（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfiletime) （访问于 2026-12-14）
- [RFC 5905：Network Time Protocol Version 4](https://www.rfc-editor.org/rfc/rfc5905) （访问于 2026-12-14）
- [Plaso / log2timeline 项目](https://github.com/log2timeline/plaso) （访问于 2026-12-14）
