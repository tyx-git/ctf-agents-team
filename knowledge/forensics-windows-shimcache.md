---
title: "CTF Forensics - Windows AppCompatCache（Shimcache）解析"
categories: ["forensics"]
topics:
  - "SYSTEM hive 中 AppCompatCache 值的提取与 big data 重组"
  - "Win7/8/8.1/10/11 四种布局的 magic 与条目差异"
  - "路径与 LastModified 字段的来源与语义"
  - "ExecutionFlag 在 Win8+ 不可靠的机制"
  - "被清除后的 hive 空闲单元与事务日志恢复"
signals:
  - "SYSTEM hive 中存在 Control\\Session Manager\\AppCompatCache\\AppCompatCache 大块 REG_BINARY"
  - "值前 4 字节为 AD 0B 00 00（0xBAD）、FE 0F DC BA（0xBADC0FFE）或 30 00 00 00"
  - "题面只给注册表 hive，没有原始磁盘或 Prefetch 目录"
  - "需要判断某 exe 是否出现过而 Prefetch 已被清理"
  - "AppCompatCache 值被清空或键被删除，需从 hive 空闲单元恢复"
  - "需要一条「路径 + 最后修改时间」的弱证据时间线"
load_when: "拿到 SYSTEM hive 且需要枚举曾出现的可执行文件路径时加载本文"
---

# CTF Forensics - Windows AppCompatCache（Shimcache）解析

> **适用版本**：Win7/2008R2（magic 0xBAD）、Win8/8.1（magic 0xBADC0FFE）、Win10 1507–22H2 与 Win11（magic 0x30）；XP/2003 使用 AppCompatibility 键（magic 0xDEADBEEF）
> **最后更新**：2026-12-13
> **覆盖**：hive 提取与 big data 重组、四种布局差异、LastModified 语义、执行标志可靠性、证据强度排序、清除后的恢复
> **参考**：Mandiant ShimCacheParser、Eric Zimmerman AppCompatCacheParser、msuhanov regf/yarp、libyal libregf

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

**判读清单（看到 X 说明 Y）**

- 看到 `Control\Session Manager\AppCompatCache` 下有名为 `AppCompatCache` 的 `REG_BINARY` 值 → 这就是 Shimcache 本体，几十 KB 到数 MB。
- 看到值首 4 字节 `AD 0B 00 00` → Win7/2008R2 布局（magic `0x00000BAD`），条目从 0x80 开始，条目内是 `PathLength/MaxPathLength/Path/FILETIME/InsertFlag/ShimFlags`。
- 看到 `FE 0F DC BA` → Win8/8.1 布局（magic `0xBADC0FFE`），条目多出 4 字节 Data 区，Win8 与 8.1 的条目宽度不同，按 8 解析 8.1 会整体错位。
- 看到 `30 00 00 00` 开头且第 5–8 字节为 0 → Win10/11 布局，`0x30` 通常解释为"头部长度 48"，条目从 0x30 开始。
- 看到值开头是 `EE BE AD DE` → 更早的 XP/2003 布局（magic `0xDEADBEEF`），键路径在 `AppCompatibility\AppCompatibility`，条目上限很少。
- 看到值的实际数据长度远大于 16344 字节 → 该值必然被拆成 big data 段（`db` 单元链），未按段链重组时只能解析出前一部分条目。
- 看到 `Select\Current` 指向 `ControlSet001`，而 `CurrentControlSet` 解析到 `ControlSet002` → 控制集被切换过，读错控制集会得到"看起来很旧"的缓存。
- 看到条目里路径是 `\??\C:\Windows\...` 或 `\Device\HarddiskVolume2\...` → 分别是原生路径与卷设备路径，需要统一前缀才能比较。
- 看到 Win10 条目尾部 4 字节为 `0x02` 或 `0x01` → 这是 Data 区里的"疑似执行"标志，但版本间语义不一致，不能单独作为执行证据。
- 看到 Win8 条目的标志位为 1 但机器是服务器 → 服务器上目录被浏览即可能写入条目，标志为 1 的误报率最高，必须交叉验证。
- 看到值被清空成 0 长度或只剩 `30 00 00 00` 加全 0 → 典型的清理动作，去 hive 空闲单元与 `.LOG1` 里找旧值。
- 看到 `AppCompatCache` 键不存在但 hive 仍完整 → 可能被 `reg delete` 删键，`nk` 单元标记为 free，数据还在 hbin 里。

**决策（看到 X → 下一步）**

- 只有 SYSTEM hive 没有磁盘 → 用 `regipy`/`yarp` 直接解析值，按 magic 分支，先出 CSV 再谈结论。
- 有磁盘镜像 → 先用 `fls`/`icat` 取 `Windows\System32\config\SYSTEM`，同时取 `.LOG1`/`.LOG2` 与 VSS 快照中的旧副本。
- 需要判断"是否执行过" → 先看 Prefetch 与 Amcache，Shimcache 只作"出现过"的补强；没有前者时，结论必须写成"曾出现在兼容性缓存中"。
- 需要"最早出现时间" → 不能用 Shimcache：它只给文件自身的修改时间，不给条目插入时间；应改用 Amcache 的 `FirstRun` 或 SRUM Timeline。
- 需要"某目录下有哪些 exe 被访问过" → 按路径前缀分组，再与 `$MFT` 中同目录的文件列表取差集，差集即"已删除但仍被缓存记住"的可执行文件。
- 值解析到一半出现乱码 → 大概率是截断或 big data 未重组，先按段链拼完整值再解析。
- 时间戳明显是未来时间 → 说明文件 mtime 被 timestomp 过，此时 Shimcache 的这条记录反而成了伪造证据。
- 键被删 → 立刻对 hive 做全文件 magic 扫描，并尝试 `.LOG1` 回放，两条路都要试。

**补测顺序（命中即止）**

1. `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache" /v AppCompatCache` 确认值存在与大小。
2. `reg save HKLM\SYSTEM sys.hiv`（或从镜像 `icat`）取得完整 hive，保留哈希。
3. `yarp dump sys.hiv` 或 `regipy-dump -f sys.hiv` 导出该值的原始字节。
4. `xxd -l 32 appcache.bin` 看 magic，决定用哪套解析逻辑。
5. `AppCompatCacheParser.exe -f sys.hiv --csv out` 出标准 CSV，与手工解析结果对照。
6. 与 Prefetch/Amcache/SRUM/BAM 四路交叉，逐条标注证据强度。

## 核心知识点

### 存储位置、提取与 hive 结构

- 主路径：`SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`，值名 `AppCompatCache`，类型 `REG_BINARY`。
- 早期路径：`SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatibility`，值名 `AppCompatibility`（XP/2003）。
- `CurrentControlSet` 是指向 `ControlSet00X` 的符号链接，离线解析时必须先读 `Select\Current`（以及 `Select\LastKnownGood`）来定位真实控制集。
- 值大小随版本：Win7 通常几十 KB，Win10/11 常见数百 KB 到 2 MB 以上，超过 16344 字节即触发 big data 分段。
- big data 结构：`db` 单元头含段数与总长度，后续段各指向 16 KB 左右的数据块；解析器若不按段链重组，会在第一段末尾读到垃圾。
- LIVE 提取用 `reg save HKLM\SYSTEM sys.hiv`（比 `reg export` 可靠，后者对超大二进制值可能截断显示）。
- 离线解析库：`python-registry`、`regipy`、`yarp`、`hivex`/`reglookup`；`yarp rec` 与 `regipy` 的 hive 对象都能直接给出 value 的 bytes。
- hive 中单元类型：`nk` 键、`vk` 值、`sk` 安全、`db` 大值段；被删键的 `nk` 会被标记 free 但字节仍在，这是恢复的基础。
- `AppCompatCache` 值在内存中也有副本，内存镜像里可用注册表插件直接读，磁盘 hive 被清时它可能还完整。
- 该值没有显式"条目数"字段（Win8+），解析只能遍历到数据末尾，靠长度自洽性判断终止。

```bash
# 从镜像取 hive 并看 magic（magic 决定用哪套解析分支）
icat -f ntfs -o 2048 image.dd 1234-128-1 > SYSTEM
yarp dump SYSTEM | grep -A2 AppCompatCache
xxd -l 32 SYSTEM | head            # hive 头，确认 regf 与版本
```

### Win7/2008R2 布局

- 头部：magic `0x00000BAD` @0x00（小端字节序 `AD 0B 00 00`），条目数 @0x04，头部长度 0x80，第一条目从 0x80 开始。
- 条目结构：`PathLength`(2) @0、`MaxPathLength`(2) @2、`Path`(UTF-16LE，`PathLength` 字节) @4、`LastModified`(8, FILETIME)、`InsertFlag`(4)、`ShimFlags`(4)。
- `PathLength` 是字节数而非字符数，UTF-16 下约为字符数×2；按字符数读会只解析出半个路径。
- `MaxPathLength` 是该条目分配的最大长度（含结尾 0），一般略大于 `PathLength`，可用于交叉校验。
- `InsertFlag == 0x1` 在 Win7 上被普遍解读为"执行过"，但仍有"仅被兼容性引擎跟踪"的误报，只能算中等强度证据。
- `ShimFlags` 记录该条目命中的 shim 数量/类型，普通程序多为 0，非 0 说明被施加过兼容性修复。
- 条目上限约 96 条（XP 也是 96），达到上限后按插入顺序覆盖最旧条目，因此"条目数少"不代表"程序少"。
- Win7 的 `LastModified` 取自文件 `$STANDARD_INFORMATION` 的修改时间，可被 timestomp 任意伪造。
- 头部 0x80 里还有若干未知字段，不要在解析时假设它们是条目数或时间戳。

### Win8/8.1 布局

- magic 同为 `0xBADC0FFE`，但 Win8 与 8.1 的条目宽度不同：8 的条目为 `PathLength(2)+Path+FILETIME(8)+DataLength(4)+Data(4)`，8.1 在尾部另有 2 字节字段。
- 直接拿 Win8 解析器处理 8.1 的值，第一条之后全部错位，表现是"第二条开始路径乱码"。
- 区分方法：按两种宽度各解析一遍，看哪种能让所有 `PathLength` 都落在合理范围且路径为可打印 ASCII。
- Win8 起引入 `ExecutionFlag`：`Data` 的最低位置 1 表示"该文件被执行过"，这是官方语义。
- 但该标志在 Win8+ 不可靠：AppCompat 引擎对"被资源管理器浏览、被预取扫描、被杀软静态扫描"的 PE 也会写条目并可能置位，服务器上更宽泛。
- 追加机制还导致条目被"刷新"：同一路径被执行后可能只更新 `LastModified` 而不新增条目，所以无法用条目数估执行次数。
- Win8 头部不再是纯 0x80，`0xBADC0FFE` 之后有 CRC 与条目数字段，具体偏移随版本微调，务必用解析器而不是硬编码。
- 8.1 的条目数上限约 1024，比 Win7 高一个数量级，覆盖周期更长。

### Win10/11 布局

- magic `0x30`（48）@0x00，通常解释为"头部长度 0x30"，因此条目从 0x30 开始；`0x04` 为保留/未知字段。
- `0x08` 起为 CRC32（对后续条目数据做校验），计算不匹配说明值被改过或被截断，这是最实用的篡改判据。
- 条目结构：`RecordLength`(4)、`Path`(UTF-16LE，以 `0x0000` 结尾)、`LastModified`(8, FILETIME)、`DataLength`(4)、`Data`(`DataLength` 字节)。
- 文件名不存长度，只能靠双字节 0 终止符切分；若路径被截断，终止符缺失会导致跨条目读取，表现为超长路径。
- `DataLength` 常见为 4，`Data` 取值 0/1/2；有资料把 2 解读为"已执行"，但版本间不一致，Zimmerman 明确 Win10 不再提供可靠执行标志。
- 条目数上限约 1024，超出后覆盖最旧；因此 Win10 上同一个 exe 可能因为"最近没动"而被挤掉。
- Win11 沿用该布局，部分新版镜像在条目尾部追加 package/AppId 字符串，正确做法是按 `RecordLength` 跳过未知尾部而不是报错退出。
- 头部与条目都没有时间字段描述"何时写入"，`LastModified` 始终是文件自身的时间。

```python
# Win10/11 条目遍历（magic 0x30）；遇到无法自洽的长度即停止
import struct, datetime as dt

d = open("appcache.bin", "rb").read()
assert struct.unpack_from("<I", d, 0)[0] == 0x30, "不是 Win10 布局"
off = 0x30
while off + 8 <= len(d):
    rec_len = struct.unpack_from("<I", d, off)[0]
    if rec_len in (0, 0xFFFFFFFF) or off + rec_len > len(d):
        break
    end = off + 4
    while end + 1 < len(d) and d[end:end + 2] != b"\x00\x00":
        end += 2
    path = d[off + 4:end].decode("utf-16-le", "ignore")
    ts = struct.unpack_from("<Q", d, end + 2)[0]
    print(dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=ts / 10), path)
    off += rec_len
```

### 语义与证据强度

- `LastModified` = 插入时刻文件的 `$STANDARD_INFORMATION` 修改时间快照，既不是访问时间，也不是条目写入时间。
- 因此 Shimcache 不能回答"什么时候运行的"，只能回答"文件在某个时间点以这个 mtime 存在过并被看到"。
- 没有执行次数、没有用户名、没有命令行、没有父进程，任何"运行了几次/谁运行的"结论都必须来自别的痕迹。
- 缓存是追加式的：同一路径只有一条（按路径去重），更新时会刷新 mtime，所以"最早出现时间"不可得。
- 服务器（2012+）默认关闭 Prefetch，但 AppCompatCache 仍在工作，服务器场景下它常是唯一的"程序出现过"证据。
- 它对已删除文件特别有价值：文件被删后 `$MFT` 记录清空，但缓存里的路径与 mtime 还在。
- 强度排序（从强到弱）：内存中的进程对象/`Prefetch`（有执行次数）> `Amcache`（有 SHA1 与 FirstRun）> `SRUM` Timeline（运行窗口）> `BAM/DAM`（每个用户最后一次执行）> `UserAssist`（GUI 启动）> `Shimcache`（仅路径出现）。
- 组合判据：Shimcache 有路径 + Amcache 有 SHA1 + Prefetch 有执行次数，三者同现才能写"确定执行"。
- 路径前缀差异（`\??\`、`\Device\HarddiskVolumeN\`、`C:\`）必须在比较前归一化，否则同一文件会被当成三个。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 判断是否执行 | 仅 Shimcache 有条目 | 降级为"出现过"，补 Prefetch/Amcache |
| 定位已删程序 | 路径在缓存但 `$MFT` 无对应记录 | 按路径去磁盘雕刻原 exe |
| 识别横向工具 | 路径落在 `\Users\Public\`、`\Windows\Temp\` 且 mtime 异常 | 与 4688/Sysmon 交叉 |
| 判断清理动作 | 值为 0 长度或只剩 magic | 扫 hive 空闲单元与 `.LOG1` |
| 时间伪造 | `LastModified` 晚于系统安装时间或条目插入时段 | 与 `$MFT` 的 SI 时间对照 |
| 版本判定 | magic 为 0xBAD/0xBADC0FFE/0x30 | 选用对应解析分支 |

### 清除后的恢复路径

- 值被清空：`vk` 的数据单元可能被标记 free，但 hbin 内字节未擦；按 magic 扫描整个 hive 文件即可命中旧块。
- 键被删除：`nk` 单元被置 free，键名与值仍在；用 `hivex` 的 `--debug` 或自写扫描器按 `AppCompatCache` 字符串定位。
- big data 段被回收：可能只剩前几段，能恢复出部分条目（通常是最近写入的前若干条），要标注"不完整"。
- `SYSTEM.LOG1`/`SYSTEM.LOG2` 是 hive 事务日志，记录最近修改的脏页；用 `yarp rec` 或 `regipy` 的日志重放可回到"最后一次正常关机"的状态，这是恢复被删键最快的路径。
- VSS 快照里的 `config\SYSTEM` 是另一条路：`vssadmin list shadows` + `mklink /d`，直接取历史版本 hive。
- 内存镜像中该值可能完整（注册表缓存页），用 `volatility3` 的 `windows.registry.printkey` 直接读。
- 恢复出的旧值要重新做 CRC32 校验（Win10），校验通过才能确认是"原始值"而非拼接残片。
- 若 `AppCompatCache` 键被删后又重建，hive 里会出现两个同名 `nk`，一个 free 一个 allocated，优先取 free 的那个。
- 页文件/休眠文件中同样可能残留该值的副本，`strings -el` 搜 `AppCompatCache` 或路径前缀可命中。

## 攻击链与解题流程

### Step 1 定位 hive 与控制集

**目的**：确认要解析的是哪个控制集下的 `AppCompatCache`，避免读到过期副本。

**命令**：

```bash
fls -r -o 2048 image.dd | grep -i -E "config/SYSTEM|SYSTEM.LOG"
icat -f ntfs -o 2048 image.dd 5678-128-1 > SYSTEM
python3 -c "from regipy.registry import RegistryHive; h=RegistryHive('SYSTEM'); print(h.get_control_set(1))"
```

**失败分支**：`Select\Current` 缺失或被改时，退化为"把 `ControlSet001`–`ControlSet003` 全解析一遍"，取条目数最多、magic 最完整的那一份，并在报告里说明依据。

### Step 2 提取 AppCompatCache 原始值

**目的**：拿到未经任何转换的字节流，供 magic 判定与后续解析。

**命令**：

```bash
yarp dump SYSTEM | sed -n '/AppCompatCache/,+3p'
python3 - <<'PY'
from regipy.registry import RegistryHive
h = RegistryHive("SYSTEM")
k = h.get_key(r"\ControlSet001\Control\Session Manager\AppCompatCache")
print(k.values[0].value[:16].hex())
PY
```

**失败分支**：库在读取超大值时报错或截断时，改用 `hivexsh` 的 `val` 导出，或直接按 `big data` 段手工拼接（`db` 段头含段数与总长，逐段读取后拼接）。

### Step 3 按 magic 分支解析

**目的**：把字节流变成 `(路径, LastModified, 标志)` 三元组，且保证条目边界正确。

**命令**：

```bash
AppCompatCacheParser.exe -f SYSTEM --csv C:\out
xxd -l 16 C:\out\appcache.bin
python parse_appcache.py appcache.bin
```

**失败分支**：Win8.1 上出现"第二条起乱码"时，按 8.1 宽度重解析（条目尾部多 2 字节）；若仍失败，改为"在数据区滑动搜索 `C:\` 前缀 + 合法 FILETIME"的启发式扫描，牺牲字段完整性换条目覆盖。

### Step 4 出 CSV 与时间线

**目的**：把条目转成可排序的时间线，并与其它痕迹对齐。

**命令**：

```bash
python3 - <<'PY'
import csv, datetime as dt
rows = list(csv.DictReader(open("appcache.csv", encoding="utf-8-sig")))
rows.sort(key=lambda r: r.get("LastModified") or "")
for r in rows[:20]:
    print(r.get("LastModified"), r.get("Path"))
PY
```

**失败分支**：`LastModified` 全为空说明列名与工具版本不匹配，改用工具输出的 `Last Modified`/`LastModifiedTimestamp` 变体名，或直接从原始字节自行格式化 FILETIME。

### Step 5 交叉验证与结论定级

**目的**：把"出现过"升级为"执行过"或维持弱结论，避免过度断言。

**命令**：

```bash
PECmd.exe -d C:\Windows\Prefetch --csv C:\out
AmcacheParser.exe -f Amcache.hve --csv C:\out
python3 -c "print(open('appcache.csv').read().count('Temp'))"
```

**失败分支**：三路证据都缺时，只能输出"该路径在 AppCompatCache 中存在，`LastModified` 为 X"，并明确写出"不构成执行证据"；若题面要求执行时间，需转向 SRUM Timeline 或事件日志 4688。

## 常见变体与绕过

- **值被清空**：`vk` 数据长度改为 0，键仍在；判据是值存在但读出的字节为空，此时必须转 hive 空闲单元扫描。
- **键被删除**：`reg delete` 后 `nk` 标记 free；判据是 `AppCompatCache` 路径解析失败但 hive 里还能搜到该字符串。
- **控制集切换**：攻击者或系统回滚让 `Select\Current` 指向旧控制集；判据是 `ControlSet001` 与 `002` 的缓存条目数差异巨大。
- **Win8.1 错位**：用 Win8 解析器读 8.1 值；判据是第二条开始路径不可打印、`PathLength` 超出数据区。
- **big data 未重组**：只读到第一段；判据是条目数恰好停在某个 16 KB 边界附近，且总数远少于预期。
- **截断伪造**：把值截短到只剩 magic 与几条记录；判据是 Win10 的 CRC32 校验失败。
- **合法空头**：清理工具写入 `30 00 00 00` + 全 0；判据是头部合法但条目区全零、CRC 与空数据一致。
- **WOW64 重定向**：32 位程序路径落在 `SysWOW64` 而缓存里记为 `System32`；判据是路径与 `$MFT` 实际位置不符。
- **路径前缀伪装**：`\??\C:\` 与 `C:\` 混用导致去重失败；判据是同一文件出现两条仅前缀不同的记录。
- **时间伪造**：文件 mtime 被改成未来时间后触发缓存刷新；判据是 `LastModified` 晚于取证时刻或系统安装时间。
- **服务器差异**：2012+ 默认无 Prefetch，缓存条目覆盖更快；判据是条目数长期顶在上限附近。

## 工具与脚本模板

**命令行与一次性工具**

- `reg save HKLM\SYSTEM sys.hiv`：活取证导出 hive，避免 `reg export` 对大二进制值的截断。
- `reg query "...\Session Manager\AppCompatCache" /v AppCompatCache`：快速确认值存在与字节数。
- `yarp dump sys.hiv`：递归导出键值，能正确处理 big data。
- `yarp rec sys.hiv`：重放 `.LOG1/.LOG2` 事务日志，恢复被删/被改的键值。
- `AppCompatCacheParser.exe -f sys.hiv --csv out`：Zimmerman 工具，自动识别 0xBAD/0xBADC0FFE/0x30 并出标准 CSV。
- `AppCompatCacheParser.exe -d C:\hives --csv out`：批量处理目录下多个 hive。
- `regipy-dump -f sys.hiv -o out.json`：Python 生态的导出，便于脚本二次处理。
- `hivexsh sys.hiv` + `val`：底层导出单个值，适合值被库拒绝解析的情况。
- `reglookup -p /ControlSet001/Control/Session Manager sys.hiv`：老牌只读解析，输出路径与值。
- `volatility3 -f mem.dmp windows.registry.printkey --key "ControlSet001\Control\Session Manager\AppCompatCache"`：从内存镜像读缓存。
- `strings -el sys.hiv | grep -i "\\\\Temp\\\\"`：在 hive 里粗筛可疑路径，作为 carving 的起点。
- `vssadmin list shadows` + `mklink /d`：取历史版本 `config\SYSTEM`。
- `xxd -l 32 appcache.bin`：看 magic，决定解析分支，永远的第一步。

**最小脚本（hive 内 magic 扫描，用于恢复被清空的值）**

```python
#!/usr/bin/env python3
# 依赖: 无（纯标准库）。输入：SYSTEM hive 原始字节
# 思路：被删/被清空的 AppCompatCache 数据单元仍留在 hbin 内，按 magic 扫描即可命中
import struct, datetime as dt, sys

data = open(sys.argv[1], "rb").read()
MAGICS = {b"\xad\x0b\x00\x00": "Win7", b"\xfe\x0f\xdc\xba": "Win8/8.1", b"\x30\x00\x00\x00": "Win10+"}

for magic, label in MAGICS.items():
    start = 0
    while True:
        i = data.find(magic, start)
        if i < 0:
            break
        start = i + 1
        size = min(len(data) - i, 0x40000)
        blob = data[i:i + size]
        # 粗筛：magic 之后 4 KB 内应出现 UTF-16LE 的盘符路径
        if blob.find(":\\".encode("utf-16-le"), 8, 4096) > 0:
            print(f"offset=0x{i:x} layout={label} preview={blob[8:120]!r}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 值导出后只有几 KB | `reg export` 对大二进制截断，或 big data 未重组 | 用 `reg save` + `yarp`/`regipy` 读，按段链拼接 |
| 解析出超长路径 | 缺双字节终止符，跨条目读取 | 用 `RecordLength` 限界，找不到 `\x00\x00` 就判为损坏并停止 |
| 第二条起乱码 | Win8 解析器读 8.1 值 | 按 8.1 宽度重解析，用"全条目路径可打印"做自洽判据 |
| 条目数与预期差很多 | 缓存上限覆盖了旧条目 | 明确写出上限（96/1024），不要用条目数当程序总数 |
| 时间全是 1601 年 | FILETIME 单位/纪元搞错 | 用 `datetime(1601,1,1) + timedelta(microseconds=v/10)` |
| 读不到 `AppCompatCache` 键 | 控制集选错 | 先读 `Select\Current`，再逐个 `ControlSet00X` 试 |
| 标志位全为 0 仍被当未执行 | Win10 无可靠执行标志 | 只写"出现"，执行结论交给 Prefetch/Amcache |
| 恢复出的值解析失败 | 只恢复了 big data 的前几段 | 标注"不完整"，并用 CRC32 判断完整性 |

- 验证：解析出的每一条路径都能通过"可打印字符 + 含盘符或 `\Device\` 前缀"检查，且条目数 × 平均长度不超过值总长，才算边界正确。
- 验证：Win10 值重算 CRC32 与头部 `0x08` 处一致，才算该值未被篡改、解析输入完整。
- 验证：`AppCompatCacheParser` 与自写脚本对同一值输出的条目数一致（允许 ±1 因尾部填充差异），才算分支选对。
- 验证：至少 3 条路径能在 `$MFT` 中找到同名文件且 `LastModified` 与 `$STANDARD_INFORMATION` 修改时间一致，才算时间字段解析正确。
- 验证：恢复路径上得到的两份值（hive 空闲单元 vs `.LOG1` 回放）条目集合有交集且路径一致，才能采信恢复结果。

## 进阶方向

- 统计 Win10 值的 CRC32 与条目区实际字节的对应范围，确定校验覆盖是"条目区"还是"含头部"，用于更精确的篡改定位。
- 在纯净虚拟机里做插入实验：仅浏览目录、仅杀软扫描、真实执行三种操作各跑一遍，量化 Win8+ `ExecutionFlag` 的误报率。
- 对比同一台机器 Win10 与 Win11 的条目尾部差异，写出兼容"未知尾部"的通用解析器。
- 研究 `.LOG1` 回放能回溯多少历史修改（脏页数上限），评估"清除后恢复"的实际成功率。
- 把 Shimcache 与 `$MFT` 的 `$FILE_NAME`/`$STANDARD_INFORMATION` 双时间做全量比对，自动标记 timestomp 候选。
- 在服务器镜像上验证"无 Prefetch 时 Shimcache + Amcache + BAM"三件套能否覆盖执行结论。
- 分析路径前缀归一化对去重的影响：统计 `\??\`、`\Device\HarddiskVolumeN\`、`C:\` 三种表示的混用比例。

## 参考来源

- Mandiant，ShimCacheParser：早期 AppCompatCache 解析工具，含 Win7/8 布局实现（https://github.com/mandiant/ShimCacheParser）（访问于 2026-12-13）
- Eric Zimmerman，AppCompatCacheParser：自动识别四种布局并输出 CSV（https://github.com/EricZimmerman/AppCompatCacheParser）（访问于 2026-12-13）
- Mandiant 博客，Leveraging the Application Compatibility Cache in Forensic Investigations：Shimcache 作为取证痕迹的原始论述（访问于 2026-12-13）
- msuhanov/regf：Windows 注册表 hive 文件格式规范，含 `nk`/`vk`/`db` 单元定义（https://github.com/msuhanov/regf）（访问于 2026-12-13）
- msuhanov/yarp：支持事务日志重放的注册表解析工具（https://github.com/msuhanov/yarp）（访问于 2026-12-13）
- libyal/libregf：注册表 hive 解析库与格式文档（https://github.com/libyal/libregf）（访问于 2026-12-13）
- mkorman90/regipy：Python 注册表解析库，支持 hive 与日志（https://github.com/mkorman90/regipy）（访问于 2026-12-13）
- Velocidex，Velociraptor：`Windows.Registry.AppCompatCache` 等采集工件（https://github.com/Velocidex/velociraptor）（访问于 2026-12-13）
