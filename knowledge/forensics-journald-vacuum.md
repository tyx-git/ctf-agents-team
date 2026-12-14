---
title: "CTF Forensics - journald vacuum 与轮转清理"
categories: ["forensics"]
topics:
  - "journal 文件命名与 seqnum 单调序列"
  - "vacuum-size/time/files 的实际删除范围"
  - "FSS 封印与删除整文件的盲区"
  - "seqnum_id 断口与文件头解析"
  - "转发副本与 /var/log 残留"
signals:
  - "/var/log/journal/<machine-id>/ 下文件数量明显少于 SystemMaxFiles 却仍有缺口"
  - "相邻两个 journal 文件的文件名首条 seqnum 不连续"
  - "journalctl --list-boots 缺 boot 而 /var/log/wtmp 有对应重启记录"
  - "同一 seqnum 区间内文件头 tail_entry_seqnum 与文件名不符"
  - "journalctl --verify 通过但存在无法解释的 seqnum 跳号"
  - "/var/log/syslog 或 messages 保留了 journal 中已消失的时间段"
  - "远端 syslog 或 journal-upload 接收端有主机未保留的条目"
  - "journal 目录内出现 seqnum_id 不同的两套文件"
load_when: "发现系统日志时间线中间缺一段、journal 文件数量与轮转策略不符或 seqnum 不连续时，判断是否被 vacuum 或整文件删除"
---

# CTF Forensics - journald vacuum 与轮转清理
> **适用版本**：systemd 218+（`--vacuum-*` 与 `--rotate` 可合并）；文件格式以 systemd 246 文档为基准，254/257/258 有向后兼容扩展。
> **最后更新**：2026-12-14
> **覆盖**：journal 目录布局、vacuum 三种口径、seqnum 接缝、FSS 边界、转发副本与损坏文件抢救。
> **参考**：journalctl(1)、journald.conf(5)、systemd.journal-fields(7)、systemd.io 的 Journal File Format 文档。
> **边界**：本文只管“journal 本体的删除与可恢复性”；syslog 文本文件的截断见 `forensics-syslog-inode-truncation`，跨源时间线拼接见 `misc-log2timeline`。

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

`journalctl --vacuum-*` 是合法运维命令，几乎所有发行版都默认开启按大小轮转。判断“清理”还是“销毁”，要看**删除是否越过了策略边界**。

| 观察到的现象 | 指向 | 需要排除的正常情况 |
| --- | --- | --- |
| 目录里只剩最近一两个文件，但磁盘不紧张 | 手动 vacuum | 镜像制作时被裁剪 |
| 缺失时间段两端都是整分/整点 | 按时间 vacuum 或时钟前跳 | 正常按大小删除也会切在文件边界 |
| 文件数量远小于 `SystemMaxFiles` | 主动删除而非轮转 | 装机时间短、日志量小 |
| 相邻文件 seqnum 有断口 | 中间文件被删 | 日志被 `RateLimit` 丢弃（seqnum 仍连续） |
| `seqnum_id` 出现两套 | journald 目录被重建/替换 | 系统重装、machine-id 变更 |
| 同一时间段 syslog 有、journal 无 | 只删了 journal | 该服务绕过 journald 直写文件 |
| `--verify` 无错但 boot 缺失 | 整文件删除不会破坏封印 | 正常轮转同样如此 |
| 远端接收端有本地没有的条目 | 转发副本幸存 | 转发本身延迟/重试 |

关键判据：**删除整个文件不会让任何 FSS tag 失败**，所以“封印完好”不能证明“没删过”。必须转向 seqnum 接缝与副本比对。

## 核心知识点

### 目录布局与文件命名

持久化日志在 `/var/log/journal/<machine-id>/`，易失日志在 `/run/log/journal/<machine-id>/`；`Storage=auto` 时只有目录存在才持久化，`Storage=none` 则完全不落盘但仍会转发。

文件名形如 `system@0000000000000001-6f4a2b8c9d1e4f70.journal`：`@` 后是**该文件第一条 entry 的 seqnum**（16 位十六进制补零），`-` 后是 boot_id。滚动后旧文件改名时会同步更新这个前缀，因此文件名本身就是一份“首 seqnum 声明”。

`~` 结尾表示文件处于未完成/在线状态，崩溃后残留的这种文件需要修复才能读。state 字段的取值是 OFFLINE(0)、ONLINE(1)、ARCHIVED(2)，与文件名一起构成状态判断。

### vacuum 的三种口径与真实落盘效果

- `--vacuum-size=`：删到目录总占用不超过给定值。按文件整删，从最旧的 ARCHIVED 开始。
- `--vacuum-time=`：删掉**最后一条 entry 时间早于**截止点的文件。注意判据是 entry 的 realtime，不是文件 mtime。
- `--vacuum-files=`：保留至多 N 个文件，同样只作用于 archived。

三条共同点：**active 文件永远不删**。所以刚执行完 vacuum 时，`--disk-usage` 里仍有可观占用，这是正常现象，不是“没生效”。

`--vacuum-*` 可以与 `--rotate` 合并（218 起）。先 rotate 把 active 归档，再 vacuum，删除范围最大——这也是“清理得异常干净”的典型手法。

另外两个相关开关：`SystemMaxUse`（默认 10%，上限 4G）、`SystemKeepFree`（默认 15%）、`SystemMaxFileSize`（默认 `SystemMaxUse` 的 1/8，上限 128M）、`SystemMaxFiles`（默认 100）、`MaxFileSec`（默认 1 个月）、`MaxRetentionSec`（默认 0，即关闭）。想“只删时间不删容量”时，最省事的伪造成正常运维的方式就是临时设小 `SystemMaxFiles` 再触发一次轮转。

### seqnum 断口：删文件删不掉的顺序

每个 entry 有 seqnum，在同一个 `seqnum_id` 内严格单调 +1。`seqnum_id` 由 journald 在创建首个文件时随机生成，之后同一实例的所有文件共享它。

由此得到三条硬判据：

1. 同一 `seqnum_id` 下，按文件名排序后，后一文件的首 seqnum 应等于前一文件的 `tail_entry_seqnum`（或与之相邻）。**出现缺口就说明中间文件被删。**
2. `seqnum_id` 变了，说明 journald 重新初始化过目录（删除整个目录、machine-id 变化、或手工塞入别的机器的文件）。
3. 文件头里的 `head_entry_seqnum`/`tail_entry_seqnum` 与文件名不一致，说明文件被改过名或改过头。

注意区分：`RateLimitBurst` 超额丢弃会产生 “Suppressed” 记录，但**seqnum 仍然连续**；所以“没有断口”不代表“没有丢日志”，只代表“没有删文件”。

### FSS 封印的真实边界

`Seal=yes` 是默认值，但封印只有在 `journalctl --setup-keys` 生成密钥后才真正建立。机制是：每 `Seal` 间隔（`--setup-keys --interval=` 默认 15 分钟）产生一个 TAG 对象，TAG 是对自上一个 TAG 以来对象的 HMAC-SHA256；verification key 应离线保存。

三个必须知道的边界：

- `journalctl --verify` 只检查文件内部一致性（哈希表、对象链），**不给 `--verify-key=` 就不验证 FSS 真实性**。
- 删除整个文件不会让任何 TAG 失败——TAG 覆盖的是“存在的对象”，不是“应该存在的对象”。
- 在线篡改单条 entry 会被后续 TAG 抓到，但前提是验证方持有 verification key；CTF 场景里通常没有。

所以 FSS 能证明“内容没被改”，不能证明“文件没被删”。缺口的证据只能来自 seqnum 接缝与外部副本。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| systemd 218 | `--vacuum-*` 可与 `--rotate` 合并 | 现代发行版全部满足 |
| systemd 246 | Journal File Format 文档的基准版本 | 字段布局仍是解析脚本的依据 |
| systemd 254 | 文件头新增 `tail_entry_offset`（总长 272） | 新文件用新头，老脚本沿用 208 偏移仍可读前段 |
| systemd 257 | `--list-invocations` | 有助定位服务实例，不改变删除语义 |
| systemd 258 | `--synchronize-on-exit` | 影响落盘时机，不影响 vacuum 判据 |
| systemd 262 | 当前 man 版本 | `--vacuum-*` 语义未变 |
| `Storage=none` | 丢弃本地存储但继续转发 | 现场看不到 journal，但远端可能有全套 |
| `Audit=` 默认 yes | 只控制内核是否产生 audit，不管收集 | 想停收集要禁用 `systemd-journald-audit.socket` |

结论：**vacuum 的判据没变，变的是“还能从哪拿到副本”**。现代部署里 `systemd-journal-upload` 与远端 `systemd-journal-remote` 越来越常见，是最有价值的旁证。

### 转储与副本：vacuum 管不到的地方

四类幸存者：

- `/var/log/syslog`、`/var/log/messages`、`/var/log/auth.log`：rsyslog/journald 的兼容输出，独立文件，vacuum 不碰。
- 远端 syslog（rsyslog `@@host`、syslog-ng）：接收端时间戳由接收方生成，比本地更可信。
- `systemd-journal-remote`：接收端保存 `.journal` 文件，可原样用 `journalctl -D` 打开；upload 端还留有 cursor state 文件。
- 容器与宿主：容器内 `Storage=volatile` 时日志在 `/run`，宿主 vacuum 不影响；反之宿主删除后容器副本可能还在。

排查顺序应是“先找副本，再谈缺口”。副本的完整性往往决定案件能否定性。

## 攻击链与解题流程

### Step 1 定位存储位置与当前占用

**目的**：确认是持久化还是易失存储，避免在错误目录里找证据。

**命令**：

```bash
grep -E '^(Storage|Seal|SystemMaxUse|SystemMaxFiles|MaxRetentionSec)=' /etc/systemd/journald.conf 2>/dev/null
journalctl --disk-usage
ls -la /var/log/journal/*/ 2>/dev/null | head -20
ls -la /run/log/journal/*/ 2>/dev/null | head -5
```

**失败分支**：目录不存在 → `Storage=volatile` 或 `none`，转 Step 4 找转发副本；权限不足 → `sudo` 或从镜像离线读取。

### Step 2 列出文件并按 seqnum 排序找接缝

**目的**：用文件名里的首 seqnum 快速定位缺口，不必先解析二进制。

**命令**：

```bash
ls /var/log/journal/*/system@*.journal | sort | while read f; do
  b=$(basename "$f"); echo "${b#system@} $f"
done | sort | awk '{print $1, $2}'
```

**失败分支**：文件名被人为改成连续值 → 以文件头 `head_entry_seqnum` 为准（Step 3）；文件被压缩（`.journal~`、`.zst`）→ 先解压再解析。

### Step 3 解析文件头取 seqnum 与时间范围

**目的**：拿到权威的 head/tail seqnum、seqnum_id、首末 realtime，计算真实缺口。

**命令**：

```bash
python3 - <<'PY'
import glob, struct
for path in sorted(glob.glob("/var/log/journal/*/system@*.journal")):
    with open(path, "rb") as f:
        data = f.read(272)
    if data[:8] != b"LPKSHHRH":
        print(path, "BAD SIGNATURE"); continue
    seqnum_id = data[72:88].hex()
    tail, head = struct.unpack_from("<QQ", data, 160)   # 160=尾(最新) 168=头(最旧)
    rt_head, rt_tail, mono = struct.unpack_from("<QQQ", data, 184)
    print(f"{path}\n  seqnum_id={seqnum_id[:8]} head={head} tail={tail} "
          f"rt={rt_head/1e6:.0f}..{rt_tail/1e6:.0f} mono_tail={mono/1e6:.0f}")
PY
```

**失败分支**：文件不足 272 字节或签名错 → 文件损坏/被截断，走 Step 5 抢救；偏移读出来明显不合理 → 版本头更老（208/232），按 `header_size` 字段动态定位而不是硬编码。

### Step 4 找转发副本与旁证

**目的**：在本地被清理后，用外部副本重建缺失区间。

**命令**：

```bash
journalctl -D /var/log/journal/remote/ --list-boots 2>/dev/null
ls -la /var/lib/systemd/journal-upload/ 2>/dev/null
grep -hE '2026-12-(0[1-9])' /var/log/syslog /var/log/messages 2>/dev/null | head
ss -tnp 2>/dev/null | grep -E ':514|:19532'
```

**失败分支**：无远端副本 → 只能靠 syslog 文本与 audit；文本本身也被截断 → 转相邻卡片 `forensics-syslog-inode-truncation` 的 inode 判据。

### Step 5 抢救损坏文件并给出缺口结论

**目的**：把“删了哪一段、删了多少条、有没有副本”写成可复核结论。

**命令**：

```bash
cp -a /var/log/journal /evidence/journal.bak
journalctl --verify --file /evidence/journal.bak/*/system@*.journal~ 2>&1 | head -20
journalctl -D /evidence/journal.bak --since '2026-12-01' --until '2026-12-10' --no-pager | head -30
for f in /evidence/*.journal~; do journalctl --file "$f" --no-pager 2>&1 | head -3; done
```

**失败分支**：`~` 文件修复失败 → 用 `journalctl --file` 逐字节扫描 ENTRY 对象，只取可解析条目；仍失败 → 结论降级为“存在缺口，数量未知”，不要估算成精确值。

## 常见变体与绕过

1. **先 rotate 再 vacuum**：把 active 归档后一起删掉，使“当前文件不参与 vacuum”的保护失效。
2. **临时改策略触发轮转**：把 `SystemMaxFiles` 调到 1，等一次轮转后再改回来，`journald.conf` 的 mtime 会暴露但仍像运维操作。
3. **按时间 vacuum + 时钟前跳**：先 `date -s` 把时间推到未来，`--vacuum-time=1d` 就会把历史全部删掉（跨 `forensics-clock-skew-timeline-forgery`）。
4. **直接 rm 整个 machine-id 目录**：重启后 journald 新建目录与新的 `seqnum_id`，本地看不到任何断口线索，只剩副本。
5. **替换成干净机器的 journal**：seqnum_id 与 machine-id 不匹配，`--header` 一比就露；但若连 machine-id 一起换，只能靠 boot 时间与硬件信息矛盾。
6. **只删 audit 记录**：禁用 `systemd-journald-audit.socket` 后 audit 不再进 journal，而 `auditctl -s` 显示内核审计仍开着——两个面不一致即证据。
7. **设 `Storage=none`**：本地完全没有 journal，取证必须转向 rsyslog 与远端，容易被误判为“系统没记日志”。
8. **容器内 volatile 清理**：重启容器即清空 `/run/log/journal`，宿主侧看不到任何删除动作。
9. **选择性删除单条**：编辑文件会让后续 TAG 失败（若启用 FSS），因此更常见的是重建整个文件并伪装 seqnum。
10. **把日志导到 tmpfs 再删**：`journalctl -o export > /dev/shm/x` 后删除，落盘痕迹只剩 shell 历史与进程记账。

## 工具与脚本模板

| 工具/命令 | 用途 | 备注 |
| --- | --- | --- |
| `journalctl --disk-usage` | 目录总占用（含 active） | 判断“vacuum 后仍占空间” |
| `journalctl --vacuum-size/time/files` | 三种删除口径 | 只作用于 archived |
| `journalctl --rotate` | 归档当前 active | 与 vacuum 合并时最彻底 |
| `journalctl --verify` | 内部一致性 | 不含 FSS 真实性 |
| `journalctl --setup-keys` | 生成 FSS 密钥 | 默认 15 分钟一个 TAG |
| `journalctl --header` | 看文件头 | 官方称可发现开机时间错误导致的乱序 |
| `journalctl -D <dir>` | 读离线 journal 目录 | 处理副本与镜像必备 |
| `systemd-journal-remote` | 合并/转换 journal 文件 | 可拼接受损文件 |
| `ls` + 文件名排序 | 快速找 seqnum 接缝 | 零成本，先做这步 |
| `struct` 手工解析 | 权威 head/tail | 文件名可伪造 |
| `systemd-journal-upload` | 远端副本来源 | 检查 cursor state |

只读脚本（Python，按 seqnum 找缺口并输出缺口大小）：

```python
#!/usr/bin/env python3
"""只读：扫描 journal 目录，按 seqnum 找文件间缺口。
用法: python3 journal_gap.py /var/log/journal/<machine-id>
"""
import glob
import os
import struct
import sys

SIG = b"LPKSHHRH"

def read_header(path):
    """读取头部 208..272 字节，返回 (seqnum_id, head, tail)。"""
    with open(path, "rb") as f:
        data = f.read(272)
    if len(data) < 208 or data[:8] != SIG:
        return None
    seqnum_id = data[72:88].hex()
    tail, head = struct.unpack_from("<QQ", data, 160)   # 160=尾 168=头
    return seqnum_id, head, tail

def main(root):
    files = []
    for path in glob.glob(os.path.join(root, "system@*.journal*")):
        hdr = read_header(path)
        if hdr is None:
            print(f"[SKIP] {os.path.basename(path)} 头部不可读")
            continue
        files.append((hdr[0], hdr[1], hdr[2], path))
    files.sort(key=lambda x: x[1])
    for prev, cur in zip(files, files[1:]):
        if prev[0] != cur[0]:
            print(f"[ID] {prev[3]} -> {cur[3]} seqnum_id 变化")
            continue
        gap = cur[1] - prev[2] - 1
        if gap > 0:
            print(f"[GAP] {gap} 条缺失: {prev[2]} .. {cur[1]}")
    print(f"共 {len(files)} 个文件")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/var/log/journal")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 认为 vacuum 会清空目录 | 执行后仍有占用就判“没执行” | active 不参与删除，看 `--disk-usage` 与文件列表 |
| 用 `--verify` 通过证明未删 | 整文件删除不破坏 TAG | 必须查 seqnum 接缝与副本 |
| 把 seqnum 跳号都当删除 | 有缺口即定性 | 区分 RateLimit 丢弃（seqnum 连续）与文件删除 |
| 只信文件名 | 文件名被改成连续 | 以文件头 head/tail 为准 |
| 忽略 `~` 文件 | 只统计 `.journal` | `~` 是未完成文件，可能含最后一段 |
| 把副本当原始 | 远端时间戳更“新” | 接收时间与事件时间要分开记录 |
| 用文件 mtime 判断时间段 | mtime 是写入时间 | vacuum-time 用的是 entry realtime |
| 忽略 machine-id 目录 | 只看单个文件 | 目录被重建时 seqnum_id 会变 |

## 进阶方向

- **FSS 可用性评估**：在有 verification key 的前提下，量化“删除 + 重建”能被发现的比例（未验证）。
- **文件头版本自适应解析**：按 `header_size` 动态定位字段，兼容 208/232/272 三代头。
- **seqnum 与 audit 序号联立**：两类序号都是单调的，联合建模可定位更细的删除窗口。
- **容器日志栈**：`journald` → `docker json-file` → `fluent-bit` 多级副本的取证顺序。
- **损坏文件恢复算法**：跳过坏对象、重建哈希表，把 `~` 文件的可读比例做到可度量。

## 参考来源

- [journalctl(1)：vacuum、verify、header 等选项](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) （访问于 2026-12-14）
- [journald.conf(5)：Storage、Seal、SystemMax* 等配置](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html) （访问于 2026-12-14）
- [systemd.journal-fields(7)：__REALTIME_TIMESTAMP 等字段](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) （访问于 2026-12-14）
- [Journal File Format（systemd.io）](https://systemd.io/JOURNAL_FILE_FORMAT/) （访问于 2026-12-14）
- [systemd-journald.service(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-journald.service.html) （访问于 2026-12-14）
- [systemd-journal-remote(8)：远端接收与合并](https://www.freedesktop.org/software/systemd/man/latest/systemd-journal-remote.html) （访问于 2026-12-14）
- [systemd-journal-upload(8)：上传与 cursor state](https://www.freedesktop.org/software/systemd/man/latest/systemd-journal-upload.html) （访问于 2026-12-14）
- [systemd.time(7)：时间跨度写法](https://www.freedesktop.org/software/systemd/man/latest/systemd.time.html) （访问于 2026-12-14）
