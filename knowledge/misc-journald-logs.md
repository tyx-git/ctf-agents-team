---
title: "CTF Misc - systemd journal 二进制日志分析"
categories: ["misc"]
topics:
  - "journal 文件格式与对象类型"
  - "journalctl 过滤、导出与验证"
  - "journal 字段语义与时间戳换算"
  - "持久化 / volatile / 用户 journal 的取景"
  - "损坏 journal 的抢救与时间线重建"
signals:
  - "存在 /var/log/journal/<machine-id>/system.journal 或 /run/log/journal/<machine-id>/system.journal"
  - "文件前 8 字节为 4C 50 4B 53 48 48 52 48（ASCII \"LPKSHHRH\"）"
  - "目录内出现 system@0005xxxxxxxx-xxxxxxxx.journal~ 形式的归档文件"
  - "journalctl --file 报 \"Failed to open files: Protocol not supported\" 或 \"File ... is truncated\""
  - "journalctl -o export 输出每块以 __CURSOR= 开头并含 _BOOT_ID= 与 MESSAGE="
  - "journalctl -o json 中 __REALTIME_TIMESTAMP 是 16 位微秒字符串"
  - "journalctl -p 3 出现 _COMM=sudo 且 MESSAGE 含 COMMAND= 的提权记录"
  - "strings 在 .journal 中只看到零散片段，正文疑似被压缩（incompatible flags 置位）"
load_when: "目标镜像/取证包出现 .journal 文件、journalctl 无法直接读取，或需要从二进制日志重建操作时间线时加载本文"
---

# CTF Misc - systemd journal 二进制日志分析

> **适用版本**：systemd v208 起的 journal 文件格式版本 1（新增字段以 incompatible flags 标注，格式本身向后兼容）；RHEL/CentOS 7–9、Debian 10–13、Ubuntu 18.04–24.04 默认由 systemd-journald 接管日志；不同版本默认压缩算法与 `journalctl` 子选项不同，一律以 `--help` 与头部标志位为准。
> **最后更新**：2026-12-13
> **覆盖**：journal 头部与对象布局、五种对象类型解析、`journalctl` 读取/导出/验证、字段语义与微秒时间戳、损坏与截断抢救、文件级证据时间线重建
> **参考**：systemd.io 的 Journal File Format、journalctl(1)、systemd.journal-fields(7)、journald.conf(5)、systemd 源码 journal-def.h/journal-file.c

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

- 看到 `/var/log/journal/<machine-id>/` 下并列 `system.journal`、`user-1000.journal`、`system@0005d1...-0005e2...journal`，说明这是**持久化 journal**（`Storage=persistent`，或 `auto` 且该目录已被创建）；只有 `/run/log/journal/` 说明是 tmpfs 上的易失日志，重启即失。
- `xxd -l 8 system.journal` 得到 `4c50 4b53 4848 5248`（ASCII `LPKSHHRH`），这是 journal 的固定签名；`file` 只会报 `data`，`cat` 会吐出大量 NUL 与二进制对象头，不要当文本日志处理。
- 文件名以 `~` 结尾（`system@0005d1...journal~`）表示已被轮转归档；`journalctl --directory=` 的默认扫描**不包含** `~` 文件，必须逐个 `--file=` 显式指定。
- `journalctl --header --file=x.journal` 能打印 `File ID`、`Machine ID`、`Header size`、`Arena size`、`Number of objects`、`Number of entries`、`State`；能打印出头部说明签名与头部区完好，问题多半在尾部或对象区。
- 打开报 `Failed to open files: Protocol not supported`，一般是本机 journalctl 版本低于文件写入版本，或 incompatible flags 中出现本机不认识的位（压缩算法、compact 布局等），不是文件损坏。
- 报 `File ... is truncated` 表示尾部对象只写了一半（掉电、`dd` 截断、镜像不完整）；报 `Invalid argument` 常见于手工改过头部计数后 `n_objects` 与真实对象链不一致。
- `journalctl -o export --file=x.journal | head` 若每块以 `__CURSOR=` 开头、块内是 `KEY=value`，说明导出通道可用；这是「先转文本再分析」最稳的路径。
- `journalctl -o json` 里 `__REALTIME_TIMESTAMP` 是微秒（16 位字符串），`_SOURCE_REALTIME_TIMESTAMP` 只在应用自带时间戳时出现；两者差得离谱说明消息在缓冲区排队、或时间被改过。
- `journalctl -p 3` 只输出 `PRIORITY<=3` 的条目；看到 `_COMM=sudo` 且 `MESSAGE` 含 `COMMAND=`，说明存在提权命令记录，这是恢复「谁执行了什么」的最佳入口。
- `strings -a x.journal | grep -i flag` 无果但 `journalctl` 能读出内容，说明 DATA 载荷被压缩（XZ/LZ4/ZSTD 由标志位标记），纯字符串搜索必然漏。
- `/etc/systemd/journald.conf` 的 `Storage=`、`MaxLevelStore=`、`SystemMaxUse=` 决定留存量；`Storage=none` 时镜像里可能只剩内存镜像中的日志，磁盘上找不到。

**看到 X → 下一步做什么**

- 能打印 `--header` 且 `State=ARCHIVED/ONLINE` → 先 `-o json` 全量导出再建索引，不要先做字符串搜索。
- 打不开 / 截断 → 先 `--verify` 取坏块位置，`-o export` 抢救可读段，再按对象边界截断（见 Step 3）。
- 只有 `*.journal~` → 按文件名中的 seqnum 排序逐个读，缺失的 seqnum 区间就是被 vacuum 掉的部分。
- 导出为空但文件几十 MB → 查 incompatible flags、`--file` 是否指到了非 journal 文件、是否被 `--since` 过滤。
- 需要证明日志未被篡改 → `--verify` 查哈希链，FSS 的 `--verify-key` 才能证明历史条目未被删改。
- 需要命令级证据 → 找 `_TRANSPORT=audit` 的 `type=EXECVE` 与 sudo 条目；交互式 bash 输入不会进 journal。
- 时间线出现未来时间 → 对比 `_SOURCE_REALTIME_TIMESTAMP` 与宿主时钟，排查容器时钟注入或 `touch` 伪造。
- 目标是容器 → 先确认容器内 `/var/log/journal` 是否为空；`systemd-nspawn`/`--machine=` 的日志在宿主的 machine-id 目录下。

**补测清单（按序执行，命中即止）**

1. `ls -la /var/log/journal/*/ /run/log/journal/*/ 2>/dev/null`，再 `xxd -l 8` 确认签名。
2. 对最大文件执行 `journalctl --header --file=`，记录 header 计数、State、Tail Entry Realtime。
3. `journalctl --verify --file=` 确认完整性（只读，不改文件）。
4. `journalctl -o export --file=` 导出，用 `grep -c '^__CURSOR='` 与 header 的 `Number of entries` 对比。
5. 用 `-o json --output-fields=` 建 TSV 时间线，按 `_BOOT_ID` 分组。
6. 与 shell history / auth.log / wtmp 的首末时间对齐，确认没有整段缺失。

## 核心知识点

### 文件布局：头部、arena 与对象链

- 文件 = 头部（header）+ arena（对象区）；所有多字节整数按**小端**存储（`le64`），与宿主 CPU 字节序无关，s390x/PPC 上抓到的文件也一样。
- 签名 8 字节 `LPKSHHRH`；紧跟 4 字节 compatible flags、4 字节 incompatible flags。
- 偏移 `0x10` 是 `file_id`（16 字节）、`0x20` 是 `machine_id`、`0x30` 是 `tail_entry_boot_id`、`0x40` 是 `seqnum_id`。
- `0x50` 是 `header_size`（le64）、`0x58` 是 `arena_size`；**不要硬编码头部长度**，格式演进会在头部追加计数字段（如 `n_data`/`n_fields`/`n_tags`/`n_entry_arrays`），一律用 `header_size` 定位 arena 起点。
- 头部还记录 `tail_object_offset`、`n_objects`、`n_entries`、`tail_entry_seqnum`、`head_entry_seqnum`、`entry_array_offset`、`tail_entry_realtime`、`tail_entry_monotonic`，它们是校验与恢复的锚点。
- 每个对象以 16 字节 `ObjectHeader` 开头：`type`(1) + `flags`(1) + `reserved`(6) + `size`(le64)；`size` 含头，是对象总长，沿 `tail_object_offset` 或从头顺序遍历即可枚举。
- OBJECT_TYPE 取值：1 `DATA`、2 `FIELD`、3 `ENTRY`、4 `DATA_HASH_TABLE`、5 `FIELD_HASH_TABLE`、6 `ENTRY_ARRAY`、7 `TAG`；0 表示 `UNUSED`（已删除/可复用）。
- HASH_TABLE 是开放寻址表，表项存对象偏移，槽位数 = `(size - 16) / 8`；查 FIELD 时先算 hash 再线性探测，冲突时继续往后找。
- `ENTRY` = 头 + `seqnum`(8) + `realtime`(8) + `monotonic`(8) + `boot_id`(16) + `xor_hash`(8) + N×(object_offset, hash)；每个 item 指向一条 DATA（一个字段值）。
- `DATA` = 头 + 8 字节 hash + 载荷；载荷以 NUL 结尾，所以可解析的最小 `size` 是 24，`strings` 看到的就是这段载荷（未压缩时）。
- `FIELD` 存字段名（`MESSAGE`、`_PID` 等）并带一份「引用该字段的 entry 偏移表」，是按字段取全量值的捷径。
- 文件按 `SystemMaxFileSize` 分片（默认约为 `SystemMaxUse` 的 1/8），跨片靠 seqnum 与 ENTRY_ARRAY 串联，所以「一个 .journal 就是一台机器的全部日志」是错误假设。

```bash
# 头部关键偏移自检：0x00 签名 / 0x10 file_id / 0x20 machine_id / 0x50 header_size / 0x58 arena_size
xxd -l 96 system.journal
journalctl --header --file=system.journal | sed -n '1,25p'
```

### 对象遍历与哈希表（解析器视角）

- 对象之间允许存在 8 字节对齐填充，合法对象的 `type` 不会是 0 且 `size >= 16`；遇到 `size == 0` 或越界即视为 arena 结束。
- `n_objects` 是写入时的计数，被 patch 过就不可信；**顺序遍历得到的对象数**才是硬证据。
- ENTRY 的 `xor_hash` 是各 item hash 的异或，用于快速比对；不匹配说明字段被替换。
- 多值字段（同一 key 多条 DATA）在 ENTRY 里有多个 item，解析时要用列表而不是字典，否则会丢值。
- 相同字段值会被去重：两条 ENTRY 可指向同一个 DATA 偏移，按「DATA 数量」估条目数会偏少。
- DATA 载荷大小 ≥ 阈值（随版本，通常 512 字节起）才压缩，所以短 flag 串有时恰好是明文、有时不是，不能凭一次 `strings` 下结论。
- `TAG` 对象承载 FSS 密封信息，用 `--verify`/`--verify-key` 校验，不参与普通字段查询。
- 顺序遍历的参考实现如下，遇到坏对象即停，可用来算「真实条目数 vs header 计数」。

```python
#!/usr/bin/env python3
# 依赖：仅标准库；用法：python3 jwalk.py system.journal
import struct, sys

def u64(b, o):
    return struct.unpack_from('<Q', b, o)[0]

def walk(path):
    blob = open(path, 'rb').read()
    if blob[:8] != b'LPKSHHRH':
        sys.exit('signature mismatch: %r' % blob[:8])
    hsize, asize = u64(blob, 0x50), u64(blob, 0x58)
    print('header=%d arena=%d file=%d' % (hsize, asize, len(blob)))
    off, n, kinds = hsize, 0, {}
    while off + 16 <= len(blob):
        otype, size = blob[off], u64(blob, off + 8)
        if size < 16 or off + size > len(blob):
            print('stop at %d type=%d size=%d' % (off, otype, size))
            break
        if otype == 1:                      # DATA: 头16 + hash8 + 载荷
            print('%06d DATA %r' % (n, blob[off + 24:off + size][:60]))
        kinds[otype] = kinds.get(otype, 0) + 1
        off += size
        n += 1
    print('objects=%d kinds=%s' % (n, kinds))

if __name__ == '__main__':
    walk(sys.argv[1])
```

### 压缩、FSS 密封与不兼容标志

- 载荷压缩由 incompatible flags 标记：`COMPRESSED_XZ`、`COMPRESSED_LZ4`、`COMPRESSED_ZSTD`；不同版本默认算法不同，不能假定是 XZ。
- 手工识别：XZ 以 `FD 37 7A 58 5A 00` 开头，LZ4 frame 以 `04 22 4D 18` 开头，ZSTD 以 `28 B5 2F FD` 开头；把这段字节喂给 `xz -d`/`lz4 -d`/`zstd -d` 即可验证。
- `journalctl` 自动解压，所以「journalctl 能看、strings 看不到」是压缩而不是加密的典型症状。
- FSS（Forward Secure Sealing）：`journalctl --setup-keys` 生成验证密钥，seal 后周期性写 TAG；`journalctl --verify --verify-key=` 能发现历史条目被改，只跑 `--verify` 只能查哈希链。
- compatible flags 的 `SEALED` 位表示文件参与密封；没有验证密钥时无法证明「尾部被删」。
- `--verify` 是只读操作，systemd 没有 repair 子命令；任何「修复」都必须先 `cp` 副本。
- 被 vacuum 的条目通常整文件消失，但文件内 `OBJECT_UNUSED` 的旧对象载荷可能仍在 arena，`strings`/carving 可捞。
- 篡改信号：`tail_entry_realtime` 与最后一条 ENTRY 的 realtime 不一致、`n_entries` 与可枚举条目数不一致、哈希表指向 `UNUSED` 对象。

### journalctl 的读取模型与过滤

- `--file=` 读单文件（可重复给多个）；`--directory=` 读目录下所有 `*.journal`（跳过 `~`）；`--root=` 以离线根解析 `/var/log/journal` 与 `/etc/machine-id`。
- 不带 `--file/--directory/--root` 时读本机 `/var/log/journal` + `/run/log/journal` 并按 machine-id 过滤，这是「文件明明在却读不到」的首要原因。
- `-b` 按 boot 选择（`-b -1` 上一次启动），依赖 `_BOOT_ID` 与 `tail_entry_boot_id` 链；`-b` 与 `--file=` 同用时对归档文件的 boot 归属要人工确认。
- `-u UNIT`、`-t SYSLOG_IDENTIFIER`、`-p PRIORITY`、`--since/--until`（接受 `"2026-12-13 10:00:00"`、`yesterday`、`-1h` 等），字段过滤可叠加。
- `-g PATTERN` 是 PCRE 全文匹配，老版本可能没有；不确定时先看 `journalctl --help | grep -- --grep`。
- `-n N` 只取尾部；脚本里必须加 `--no-pager`，否则输出进入分页器直接卡死。
- 输出格式：`short`、`short-iso`、`short-precise`、`short-monotonic`、`verbose`、`export`、`json`、`json-pretty`、`json-sse`、`cat`、`with-unit`。
- `--output-fields=` 只影响 `verbose`/`json` 类格式，用来瘦身；`-o cat` 只出 `MESSAGE`，会丢掉全部元数据。
- `--utc` 统一时区；不加时按本地时区渲染，跨机器比对前必须先统一时区或直接用 epoch。
- `--disk-usage`、`--vacuum-size/--vacuum-time/--vacuum-files` 会**真删文件**，取证时只对副本执行；`--rotate`、`--flush`、`--sync` 同样会改盘。

### 字段语义与时间戳换算

| 字段 | 含义 | 取证用法 |
| --- | --- | --- |
| `MESSAGE` | 正文，可能是二进制 | 唯一被当「内容」看的字段，flag 常在此 |
| `PRIORITY` | 0–7，syslog 级别 | `-p 3` 只看 err 及更严重，筛提权/崩溃 |
| `_PID` / `_COMM` / `_EXE` | 进程号 / 可执行名 / 绝对路径 | 定位「谁写的」，`_COMM` 是内核侧可信值 |
| `_SYSTEMD_UNIT` / `_SYSTEMD_CGROUP` | 服务归属 | 判定日志来源，比 `_COMM` 更稳 |
| `SYSLOG_IDENTIFIER` | 应用自报 ident | 与 `_COMM` 不一致是包装/伪造信号 |
| `_TRANSPORT` | `audit`/`driver`/`syslog`/`journal`/`stdout`/`kernel` | `stdout` 是服务输出被接管，`audit` 是内核审计 |
| `_BOOT_ID` | 每次启动唯一 | 跨重启分组，`-b` 的底层依据 |
| `__REALTIME_TIMESTAMP` | journald 接收时刻（微秒 epoch） | 排序与跨源对时 |
| `_SOURCE_REALTIME_TIMESTAMP` | 应用侧产生时刻（微秒，可选） | 与上一行差值大 = 排队或时间被改 |
| `__MONOTONIC_TIMESTAMP` | 相对 boot 的微秒 | 同一次 boot 内可精确排序，跨 boot 不可比 |

- `_` 前缀字段由 journald 可信填写，自定义字段必须全大写且不以 `_` 开头；出现「应用自定义 `_xxx`」本身就是异常。
- 时间换算：`datetime.fromtimestamp(int(ts) / 1e6, timezone.utc)`，注意是微秒不是毫秒。
- `PRIORITY` 在 JSON 里是字符串，比较前要 `tonumber`，否则 `"10" < "3"` 这类字典序陷阱会出现。
- `_SOURCE_REALTIME_TIMESTAMP` 缺失是正常的（多数 syslog 写入不带），不要据此判定日志缺失。
- `MESSAGE` 里的换行在 export 格式中保留为字段值的续行语义，解析时不能按行硬切。

### 持久化、volatile 与用户 journal

- `Storage=volatile` 只写 `/run/log/journal`（tmpfs，掉电即失）；`persistent` 强制 `/var/log/journal`；`auto` 在目录存在时持久化；`none` 丢弃但仍可转发。
- `/var/log/journal` 属 `root:systemd-journal`、权限 `2755`（setgid），子目录按 machine-id 命名；普通用户读文件需在组内，取证时用 `sudo` 或直接读镜像。
- 用户 journal：`/var/log/journal/<machine-id>/user-<UID>.journal`，用 `journalctl --user` 或 `--user-unit=` 读取；`SplitMode=` 决定它是否独立成文件。
- `MaxLevelStore=` 会丢弃高于该级别的消息，镜像里 debug 缺失往往是配置而不是删除。
- `ForwardToSyslog=`/`ForwardToKMsg=` 让同一条消息同时出现在 rsyslog 与 journal，可用于交叉验证「是否被删」。
- 容器通常不跑 journald，镜像里的 `/var/log/journal` 可能只是空目录，真实日志在宿主机的 machine-id 目录。
- `journalctl --flush` 把 `/run` 刷到 `/var/log`，`--sync` 只刷盘不迁移；两者都会改文件，取证只对副本做。
- `systemd-journal-remote` 能把远端 gatewayd 或 export 流写成标准 `.journal`，是可重复分析的离线包做法。

### 损坏、截断与恢复路径

- 判定：`--verify` 输出 `Corrupt`/`Invalid object`/`Bad message` 并给偏移；`-o export` 在某条后中断；header 的 `n_entries` 与导出块数不符。
- 尾部截断最常见：掉电时最后对象未写完，`tail_object_offset` 越界或 `size` 超出文件长度。
- 抢救顺序：整文件 `cp` → `-o export` 导到出错点 → 顺序遍历对象区找到最后一个完整对象末尾 → `truncate -s` 后重新 `--verify`。
- 头部计数被 patch：把 `n_objects` 改小可让 journalctl 提前停；顺序遍历能绕过，但 `--verify` 会报哈希链断，这本身就是篡改证据。
- 隐藏条目的另一种手法：改 ENTRY 的 item 偏移指向别的 DATA，或删 ENTRY_ARRAY 中的一环；前者用 `xor_hash` 校验可发现。
- `OBJECT_UNUSED` 的旧载荷可能完整保留，按 `size` 遍历或 `strings -a` 能恢复，不要只依赖 journalctl。
- 归档文件之间的缺口：`head_seqnum(后) - tail_seqnum(前) > 1` 即中间有文件被删。
- `-o export` 保留全部字段但字段顺序不保证，且二进制值原样输出；用会吃掉 NUL 的工具二次编辑会破坏可重放性。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（journal 文件格式版本与字段语义是否还成立）｜L2 实现/库层（systemd-journald 的压缩默认值、`journalctl` 参数、FSS 密封）｜L3 工具/环境层（发行版内核与 systemd 版本、容器里有没有 journald、`Storage=` 取值）｜L4 题型/出题层（给单文件读 flag 还是给截断多分片重建时间线）；本文的偏移常量与对象布局属于 L1，几乎不随版本变，压缩算法与 `journalctl` 子选项属于 L2，最易被一次发行版升级换掉。
- **L1｜journal 文件格式 version 1**：仍然成立。签名 `LPKSHHRH`、16 字节 `ObjectHeader`、七种对象类型与 `LPKSHHRH` 之后的 compatible/incompatible flags 自 systemd v208 起未改，2023 年后新增字段一律走 flags 标注，所以老解析器遇到不认识的位会拒绝打开而不是读错；判断依据是头部偏移 0x00 的签名与 0x50 的 `header_size`。
- **L2｜systemd 246 起的默认压缩算法**：窗口收窄。246（2020-07）把 journald 的默认压缩从 XZ 换成 ZSTD，2023 年后的发行版写出的 DATA 块多数以 `28 B5 2F FD` 开头，本文"先按 XZ 解"的经验只对老镜像成立；`journalctl` 自动解压，所以"journalctl 能读、`strings` 看不到"今天依旧是压缩而非加密的判据。
- **L2｜`journalctl --file` 与 `--directory`**：仍然成立。两个参数从 v216 起就有，Ubuntu 24.04 的 systemd 255 与更新版本上名字没变；但 `--directory` 至今不扫以 `~` 结尾的轮转文件，本文 Triage 里"逐个 `--file=` 指定"的做法今天仍要照做，否则会漏掉被 vacuum 前的最后一段。
- **L2｜`--verify` 与 FSS 密封**：条件可用。`--verify` 只读校验哈希链，仍然有效且不修改文件；但 `--verify-key` 需要当初 `--setup-keys` 生成的那对密钥，CTF 镜像几乎不会开 FSS，所以"证明尾部条目被删"这条路基本走不通，只能退回 header 的 `n_entries` 与实际可枚举条目数对比。
- **L3｜`Storage=` 的默认取值**：条件可用。`/etc/systemd/journald.conf` 里 `Storage=auto` 时，`/var/log/journal` 存在才落盘、否则进 `/run/log/journal`（tmpfs，重启即失）；容器镜像常配 `Storage=none` 或干脆没有 journald，拿到磁盘先 `ls /var/log/journal/*/` 再谈解析，别对着空目录写脚本。
- **L3｜`-o export` 与 `-o json` 的字段**：仍然成立。`__REALTIME_TIMESTAMP` 仍是 16 位微秒字符串、`_SOURCE_REALTIME_TIMESTAMP` 仍只在应用自带时间戳时出现，systemd 到 257 都没改这两个字段的语义；跨容器比较时注意 `_BOOT_ID` 不同，不能把两个 boot 的 monotonic 直接对齐。
- **L3｜容器与 machine-id 的取景**：条件可用。`systemd-nspawn` 与 `--machine=` 拉起的日志落在宿主 `/var/log/journal/<machine-id>/`，容器内该目录通常是空的；取证包里若同时有 `/etc/machine-id` 和多个 machine-id 目录，先按目录名与 seqnum 切片，再决定读哪一份。
- **L4｜题型迁移**：窗口收窄。2023 年后 journal 题从"给一个 `.journal` 让你读出 flag"转向"给截断文件加多分片，要求重建时间线"，单靠 `strings` 直接捞的解法基本失效；判据是目录里有没有 `system@...journal~` 形态的归档与缺失的 seqnum 区间。
- **验证**：`xxd -l 8 x.journal` 应得到 `4c50 4b53 4848 5248`，`journalctl --header --file=x.journal` 应能打出 File ID 与条目数，`journalctl --verify --file=x.journal` 返回 0 或给出坏块偏移，最后用 `journalctl -o export --file=x.journal | grep -c '^__CURSOR='` 与 header 的条目数对账，三个数字一致才说明文件完整且解析路径正确。

## 攻击链与解题流程

### Step 1 资产定位与签名确认

**目的**：把镜像/取证包里所有 journal 文件找全，确认哪些可读、哪些是归档、哪些被改名。

**命令**：

```bash
for f in $(find / -xdev \( -name '*.journal' -o -name '*.journal~' \) 2>/dev/null); do
  printf '== %s\n' "$f"; xxd -l 8 "$f"
  journalctl --header --file="$f" 2>&1 | grep -E 'File ID|Machine ID|Header size|Arena size|Number of|State' || true
done
```

**失败分支**：find 无结果 → 转内存镜像或 `/run` tmpfs，若镜像已关机会话则改走 carving（`grep -abo 'LPKSHHRH'`）；签名不匹配 → 该文件是 rsyslog 文本、SQLite 或损坏碎片，不要浪费解析时间。

### Step 2 全量导出与字段规范化

**目的**：把二进制转成可 grep/可 join 的文本，先保住数据再谈解析。

**命令**：

```bash
journalctl --file=system.journal -o json --no-pager \
  --output-fields=__REALTIME_TIMESTAMP,_BOOT_ID,_PID,_COMM,_SYSTEMD_UNIT,PRIORITY,MESSAGE \
  > /tmp/all.jsonl
jq -r 'select((.PRIORITY // "6") | tonumber <= 3) | [.__REALTIME_TIMESTAMP, ._COMM, .MESSAGE] | @tsv' \
  /tmp/all.jsonl | sort > /tmp/err.tsv
```

**失败分支**：`--output-fields` 不被支持 → 去掉该参数全量导出后用 `jq 'del(.__CURSOR)'` 瘦身；json 输出中途截断 → 改 `-o export` 并用自写解析器，export 对坏尾部更宽容。

### Step 3 损坏文件抢救与对象级遍历

**目的**：在 journalctl 放弃的文件上继续取数，并量化缺失范围。

**命令**：

```bash
cp system.journal /tmp/s.journal
journalctl --verify --file=/tmp/s.journal 2>&1 | head -20
python3 jwalk.py /tmp/s.journal | tail -5
# 找到最后一个完整对象的结束偏移后：
truncate -s <last_good_end> /tmp/s.journal && journalctl --verify --file=/tmp/s.journal
```

**失败分支**：对象头全乱 → 用 `grep -abo`/binwalk 按已知字符串定位 DATA 载荷并切片；header 本身损坏 → 用同机器其它归档文件重建 header 模板（machine-id/file-id 需一致）。

### Step 4 时间线重建与交叉对时

**目的**：把条目排成绝对时间线，并解释与 auth.log、shell history 的偏差。

**命令**：

```bash
journalctl --file=system.journal -o short-iso-precise --no-pager | sort > /tmp/j.txt
grep -aE 'session opened|sudo:.*COMMAND=' /var/log/auth.log | sort > /tmp/a.txt
# 以 _BOOT_ID 分组，检查每段首末时间是否与 wtmp 登录区间吻合
jq -r '[._BOOT_ID, .__REALTIME_TIMESTAMP] | @tsv' /tmp/all.jsonl | sort -u | head
```

**失败分支**：只有 monotonic 可用（无 realtime）→ 用同 boot 内其它条目插值，并按 boot 顺序代替绝对时间；时区错位 → 全部改用 epoch 微秒，渲染阶段再统一 `--utc`。

### Step 5 提取 flag 与完整性结论

**目的**：拿到 flag，并给出「日志是否被删改」的可证伪结论。

**命令**：

```bash
jq -r 'select(.MESSAGE | tostring | test("flag\\{|CTF\\{"; "i")) | .MESSAGE' /tmp/all.jsonl
grep -abo 'flag{' /tmp/s.journal     # 未压缩时有原始偏移
journalctl --verify --file=/tmp/s.journal; echo "verify_rc=$?"
```

**失败分支**：flag 被程序分多条打印 → 按 `_PID` + 时间窗口拼接；flag 在二进制/base64 字段 → 从 export 原值解码；命中但 `--verify` 失败 → 结论降级为「内容可用、完整性不可证」，并在报告中标注坏块偏移。

## 常见变体与绕过

- **压缩载荷**：大 MESSAGE 被 XZ/LZ4/ZSTD 压缩，`strings` 完全失明；判据是 header incompatible flags 置位而 `journalctl` 仍能正常显示原文。
- **归档后缀 `~`**：轮转后的文件带 `~`，默认目录扫描跳过；判据是 `ls` 有文件但 `--directory=` 条目数明显偏少。
- **seqnum 缺口**：两个归档文件 seqnum 不连续，说明中间文件被删；判据是 `head_seqnum(后) > tail_seqnum(前) + 1`。
- **machine-id 过滤**：文件拷到别的机器后 `--file=` 能读、放进目录用目录模式读不到；判据是 `--header` 的 Machine ID 与本地 `/etc/machine-id` 不同。
- **只给导出文本**：题目只提供 `export.txt`，没有 `.journal`；判据是每块以 `__CURSOR=` 开头且文件头没有 `LPKSHHRH`，此时直接解析文本而不是找 header。
- **传输改 mtime**：tar/zip 解包后文件 mtime 全变；判据是 header 的 Tail Entry Realtime 与文件 mtime 差出几个月，真实时间以 header/entry 为准。
- **尾部半条**：最后一条 ENTRY 的 MESSAGE 有头无尾；判据是 `-o export` 最后一块字段不完整且 `--verify` 指向尾部对象。
- **计数被改小**：`n_objects` 被 patch 后 journalctl 少读若干条；判据是顺序遍历对象数 > `--header` 的 Number of objects。
- **容器/宿主双份**：容器内 journal 为空但宿主有一份；判据是容器 `/etc/machine-id` 与宿主 `/var/log/journal/<id>` 目录名不同。
- **FSS 密封**：文件带 SEALED 标记但没有验证密钥，无法证明历史未被删；判据是 `--verify` 通过、`--verify-key=` 缺失。

## 工具与脚本模板

- `journalctl --file=X --header`：只看头部，安全且快，判断文件是否可解析。
- `journalctl --file=X -o export > X.txt`：最宽容的导出，坏尾部也能拿到前面全部条目。
- `journalctl --file=X -o json --output-fields=...`：结构化导出，适合 `jq` 与二次索引。
- `journalctl --directory=D [--root=R]`：按目录/离线根读取，处理 machine-id 过滤问题。
- `journalctl --verify --file=X [--verify-key=K]`：完整性校验，FSS 需要密钥。
- `journalctl --disk-usage` / `--vacuum-*`：只对副本使用，会删除文件。
- `systemd-journal-remote --output=merged.journal f1 f2 ...`：把 export 文本或多个来源合成一个标准 journal。
- `systemd-journal-gatewayd` + `curl http://host:19531/entries?follow`：远端拉取（需目标开启）。
- `xxd -l 128 X.journal` / `hexdump -C`：头部与对象头核对。
- `strings -a -n 6 X.journal`：未压缩载荷的快速筛查，命中不代表完整。
- `grep -abo 'pattern' X.journal`：拿到原始文件偏移，便于报告引用。
- `truncate -s N`（副本上）：按对象边界截断后再验证。
- `find ... -name '*.journal*' -exec journalctl --file={} ...`：逐文件导出，避免 glob 被 shell 吞掉。
- `log2timeline.py --parsers systemd_journal` + `psort.py`：与其它证据合并成总时间线。

```bash
# 依赖：journalctl、jq。把 json 流变成可排序的 TSV 时间线
journalctl --file=system.journal -o json --no-pager \
  --output-fields=__REALTIME_TIMESTAMP,_PID,_COMM,_SYSTEMD_UNIT,MESSAGE \
| jq -r '[ (.__REALTIME_TIMESTAMP | tonumber / 1000000 | todate),
           (._PID // "-"), (._COMM // "-"), (._SYSTEMD_UNIT // "-"),
           ((.MESSAGE | tostring) | gsub("\n"; "\\n")) ] | @tsv' \
| sort -k1,1 > /tmp/journal.tsv
wc -l /tmp/journal.tsv
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `--file` 报 Protocol not supported | 本机 journalctl 版本低于文件写入版本，或遇到未知 incompatible flag | 用镜像内同版本二进制、或改走 `-o export` 自写解析 |
| `strings` 搜不到 flag 但 journalctl 能显示 | DATA 载荷被压缩 | 用 journalctl 导出，或按标志位选 XZ/LZ4/ZSTD 解压 |
| 导出条目数少于 header 计数 | 尾部截断、计数被 patch、读取被 `--since` 截断 | 顺序遍历对象区，与 `--header` 计数对比后给结论 |
| 时间整体差 8 小时 | 把本地时区当成了 UTC，或渲染时没加 `--utc` | 一律用微秒 epoch 排序，展示阶段再格式化 |
| `-o json` 里字段消失 | 该字段本来为空（如 `_SOURCE_REALTIME_TIMESTAMP`），或 `--output-fields` 过滤 | 先全量导出，再确认字段是否真实存在 |
| 普通用户读不了文件 | `/var/log/journal` 是 `2755 root:systemd-journal` | `sudo` 读取，或直接分析镜像中的文件 |
| 归档文件被忽略 | `--directory=` 不扫 `~` 后缀 | 逐个 `--file=` 显式指定 |
| `--vacuum` 之后证据消失 | vacuum 会删除整个文件，不可逆 | 只对副本执行，原始镜像只读挂载 |

- 验证：`grep -c '^__CURSOR=' export.txt` 与 `--header` 的 Number of entries 相等，才算「读全」。
- 验证：`jwalk.py` 顺序遍历的对象数等于 header 的 Number of objects，且无 `stop at` 输出，才算「结构完整」。
- 验证：flag 能在原始文件中 `grep -abo` 定位，或能由 export 原值无损还原，才算「证据可引用」。
- 验证：时间线首末条目落在文件 mtime 与 wtmp 登录区间之内，才算「没有整段缺失」。
- 验证：`--verify` 返回 0，且（若有密钥）`--verify-key` 也返回 0，才能声称「未被删改」。
- 验证：同一 flag 在两条独立来源（journal + history/audit）出现，才算「交叉确认」。

## 进阶方向

- 手写一个最小 journal（header + FIELD + DATA + ENTRY + 两张哈希表），让 `journalctl --file` 接受它，以此确认对格式的理解不是「读得懂但写不对」。
- 做 FSS 实验：seal 后截掉尾部 4 KB，对比 `--verify` 与 `--verify-key` 的报错差异，量化「无密钥时能证明什么」。
- 研究 DATA 去重：同一字段值只存一份，按对象计数会低估条目数；构造重复消息验证 ENTRY 引用同一偏移。
- 在 `n_objects` 与真实对象链不一致时，用 `entry_array_offset` 反向枚举，测试哪些读取路径仍然鲁棒。
- 分析 vacuum 后的残留：文件被 unlink 但 journald 仍持有 fd，可从 `/proc/<pid>/fd` 抓取正在写的文件。
- 压缩阈值实验：写入不同长度 MESSAGE，找出开始压缩的边界，解释「有时 strings 能命中」。
- 多机合并：对比 `--directory`（按 machine-id 分组）与 `systemd-journal-remote`（合并成单文件）在 `_BOOT_ID`/`_MACHINE_ID` 上的语义差异。
- 与 plaso 的 systemd_journal 解析器对跑，定位两者对坏尾部与压缩对象的处理差异。

## 参考来源

1. systemd 官方 Journal File Format 规范 — https://systemd.io/JOURNAL_FILE_FORMAT/ （访问于 2026-12-13）
2. journalctl(1) 手册 — https://www.freedesktop.org/software/systemd/man/latest/journalctl.html （访问于 2026-12-13）
3. systemd.journal-fields(7) 字段定义 — https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html （访问于 2026-12-13）
4. journald.conf(5) 配置项 — https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html （访问于 2026-12-13）
5. systemd-journald.service(8) 服务说明 — https://www.freedesktop.org/software/systemd/man/latest/systemd-journald.service.html （访问于 2026-12-13）
6. systemd 源码 journal-def.h（对象类型与头部字段） — https://github.com/systemd/systemd/blob/main/src/libsystemd/sd-journal/journal-def.h （访问于 2026-12-13）
7. systemd 源码 journal-file.c（写入与校验实现） — https://github.com/systemd/systemd/blob/main/src/libsystemd/sd-journal/journal-file.c （访问于 2026-12-13）
8. systemd 手册索引（核对 systemd-journal-remote 等工具名与版本） — https://www.freedesktop.org/software/systemd/man/latest/ （访问于 2026-12-13）
9. Plaso / log2timeline（systemd journal 解析器） — https://github.com/log2timeline/plaso （访问于 2026-12-13）
