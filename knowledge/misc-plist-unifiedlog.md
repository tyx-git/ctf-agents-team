---
title: "CTF Misc - macOS plist 与 unified log 解析"
categories: ["misc"]
topics:
  - "plist 的 XML / binary 结构与解析"
  - "NSKeyedArchiver 归档解包"
  - "unified log 的 .tracev3 与 logarchive"
  - "log show 谓词过滤与私有数据"
  - "TCC / LaunchAgents / quarantine 取证落点"
signals:
  - "文件头为 bplist00（62 70 6C 69 73 74 30 30）"
  - "XML 首行含 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\""
  - "plist 内出现 $archiver = NSKeyedArchiver 以及 $objects / $top 键"
  - "/var/db/diagnostics/ 下存在 *.tracev3，起始 4 字节为 00 10 00 00"
  - "log show --archive 报无法解析 uuid 或缺少 timesync"
  - "xattr -p com.apple.quarantine 输出 0081;5f8a3c00;Safari;<UUID> 形式"
  - "TCC.db 的 access 表含 auth_value 列（10.15+）或 allowed 列（10.14 及更早）"
  - "~/Library/LaunchAgents/*.plist 含 RunAtLoad 或 ProgramArguments 键"
load_when: "题目给出 macOS 家目录/系统目录、.plist、.tracev3、.logarchive 或 TCC.db，需要还原应用行为、持久化项或事件时间线"
---

# CTF Misc - macOS plist 与 unified log 解析

> **适用版本**：macOS 10.12–15（unified log 自 10.12 引入，`log` 命令与 `.tracev3` 同版本；`logarchive` 目录结构各版本略有差异）；binary plist 的 `bplist00` 自 OS X 10.0 起；TCC.db 在 10.15 由 `allowed` 改为 `auth_value`；Apple Silicon 的 mach timebase 为 125/3，Intel 为 1/1。
> **最后更新**：2026-12-13
> **覆盖**：bplist00 布局与 trailer、NSKeyedArchiver UID 解档、plutil/libplist/plistlib 工具链、.tracev3 分块与 logarchive、谓词过滤、mach 时间换算、TCC/quarantine/LaunchAgents 落点
> **参考**：Apple 的 Logging 与 Property List 文档、mandiant/macos-UnifiedLogs、libplist、mac_apt、APOLLO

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

- 文件前 8 字节是 `62 70 6C 69 73 74 30 30`（`bplist00`），说明是 binary plist；此时 `cat` 只会看到乱码与偏移表，必须用 `plutil` 或 `plistlib`。
- 首行是 `<?xml ...?>` 且第 2–3 行有 `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`，说明是 XML plist，可直接文本读取，但仍要按 plist 类型解释 `<data>`（base64）与 `<date>`。
- 文件同时出现 `bplist00` 头与末尾 32 字节的偏移表（trailer），说明二进制 plist 完整；只截到一半的文件通常 trailer 丢失，表现为「能搜到字符串但解析器报 `Invalid file`」。
- plist 中出现 `$archiver`=`NSKeyedArchiver`、`$version`、`$top`、`$objects` 四个键，说明是归档对象图而不是普通字典，必须先解 UID 引用才能看到真实数据。
- 值里出现 `{"CF$UID": 12}` 或二进制 plist 的 `0x8?` 类型，说明这是 NSKeyedArchiver 的对象引用；直接打印只会得到一堆 UID。
- `/var/db/diagnostics/` 下存在 `*.tracev3`，且 `xxd -l 4` 得到 `00 10 00 00`（小端 chunk tag `0x1000`），说明是 unified log 的原始分块文件，必须用 `log` 或第三方解析器。
- `/var/db/diagnostics/` 下有 `timesync/` 与 `/var/db/uuidtext/`，说明日志的时间戳与字符串映射可用；只有 `.tracev3` 而没有这两者时，条目时间会错、进程名/格式串会显示成 UUID。
- 目录里存在 `.logarchive`（`log collect` 产物），内含 `logdata.LiveData.tracev3`、`info.plist`、`timesync/`、`uuidtext/`，可直接 `log show --archive`。
- `xattr -p com.apple.quarantine file` 输出 `0081;5f8a3c00;Safari;A1B2-...`，说明文件由 Safari 下载；第二段是十六进制 Unix 时间戳，第三段是写入进程名。
- `TCC.db` 存在且 `access` 表有 `auth_value`（10.15+）或 `allowed`（≤10.14），说明这是权限授予记录，可直接判断哪个 app 拿到过摄像头/麦克风/全盘访问。
- `~/Library/LaunchAgents/` 或 `/Library/LaunchDaemons/` 下出现带 `ProgramArguments`、`RunAtLoad`、`StartInterval` 的 plist，说明存在持久化项，是恶意样本的常见落点。

**看到 X → 下一步做什么**

- `bplist00` → 先 `plutil -p` 快速看结构，再 `plutil -convert xml1 -o -` 转文本，最后用 `plistlib` 精读。
- 看到 `$archiver` → 不要 `cat`，直接跑 UID 解档脚本（见「工具与脚本模板」），否则读到的全是引用编号。
- plist 解析失败但能 `strings` → 按 trailer 缺失处理：手工读偏移表或从对象区 carving，别急着重写文件。
- 有 `.tracev3` 但 `log show` 报错 → 检查是否给了 `--archive`（目录）而不是 `--file`，以及 `timesync`/`uuidtext` 是否齐全。
- `log show` 输出为空 → 加 `--info --debug`（默认只出 default 级），并确认 `--last/--start` 的时间窗覆盖目标。
- 事件正文是 `<private>` → 说明隐私数据未启用；只有安装过启用私有数据的配置描述文件才能还原，不要浪费时间猜。
- 时间戳差 8 小时或落在 1970 附近 → 时区问题或 mach 时间未用 timesync 校正，先统一换算再下结论。
- 需要判断「哪个程序拿了权限」→ 直接查 TCC.db 的 `service` + `client` + `auth_value`，比翻日志快。

**补测清单（按序执行，命中即止）**

1. `file` + `xxd -l 8` 确认是 `bplist00`、XML 还是别的（`.DS_Store` 不是 plist）。
2. `plutil -lint` 验证完整性，失败再 `plutil -p`。
3. `plutil -convert xml1 -o -` 转文本，检查是否含 `$archiver`。
4. 若为归档，跑 UID 解档并打印对象图。
5. 若为 `.tracev3`/`.logarchive`，先确认 `timesync` 与 `uuidtext` 是否随包存在。
6. 查 TCC.db、quarantine xattr、LaunchAgents、`mdls` 的 `kMDItemWhereFroms` 做交叉。

## 核心知识点

### plist 的两种编码与 bplist00 布局

- XML plist 是 Apple 对 DTD 的实现：根 `<plist version="1.0">`，元素 `<dict>`（`<key>` 与值交替）、`<array>`、`<string>`、`<integer>`、`<real>`、`<true/>`、`<false/>`、`<data>`（base64）、`<date>`（ISO 8601，UTC）。
- binary plist 以 `bplist00` 开头，随后是对象区，末尾固定 32 字节 trailer。
- trailer 布局：6 字节未用 + 1 字节 `offsetIntSize` + 1 字节 `objectRefSize` + 8 字节 `numObjects` + 8 字节 `topObject` + 8 字节 `offsetTableOffset`，全部大端。
- 对象表本身是「偏移数组」：从 `offsetTableOffset` 开始，每个对象占 `offsetIntSize` 字节，按对象序号排列。
- 每个对象的首字节是 marker：高 4 位是类型，低 4 位是长度；低 4 位为 `0xF` 时，长度由一个紧跟的整数对象给出。
- 类型码：`0x0` 简单值（`0x00` null、`0x08` false、`0x09` true、`0x0F` fill）、`0x1` 整数（字节数 = 2^低 4 位）、`0x2` 浮点、`0x3` 日期（8 字节 big-endian double，自 2001-01-01 UTC）、`0x4` data、`0x5` ASCII 串、`0x6` UTF-16BE 串、`0x8` UID、`0xA` 数组、`0xC` 集合、`0xD` 字典。
- 日期是 CFAbsoluteTime，Unix 时间 = 该值 + `978307200`（2001-01-01 到 1970-01-01 的秒数），换算错就会得到 2001 年附近的假时间。
- 整数与长度都是大端；`0x1` 后跟 1/2/4/8 字节，`0x14` 这种「长度 4」表示 16 字节整数（少见）。
- 偏移表允许对象乱序与重复引用，所以「按文件顺序读」不等于「按逻辑顺序读」。
- 空 `<data>` 与 `<string>` 的边界容易混淆：`<data>` 是 base64，解码后可能是嵌套 plist 或 NSKeyedArchiver blob。

```python
# 读 bplist00 trailer，得到对象数、顶层对象号与偏移表位置
import struct, sys
b = open(sys.argv[1], 'rb').read()
assert b[:8] == b'bplist00', b[:8]
off_size, ref_size = b[-26], b[-25]
n_obj, top, table = struct.unpack('>QQQ', b[-24:])
print('objects=%d top=%d table=%d offSize=%d refSize=%d' % (n_obj, top, table, off_size, ref_size))
offs = [int.from_bytes(b[table + i * off_size: table + (i + 1) * off_size], 'big') for i in range(n_obj)]
print('first offsets:', offs[:8], 'file=', len(b))
```

### NSKeyedArchiver 解档与 UID 图

- `$archiver` 固定为 `NSKeyedArchiver`，`$version` 常见 `100000`，`$top` 是 `{root: <UID>}` 或带多个命名根，`$objects` 是扁平数组，元素之间用 UID 互相引用。
- `$objects[0]` 通常是字符串 `$null`，表示 nil；把 0 当真实对象解析会得到莫名其妙的空值。
- 二进制 plist 里 UID 是独立类型（marker `0x8`），XML plist 里写成 `{"CF$UID": n}` 字典；两种编码要分别处理。
- 自定义类会以 `{"$classname": "NSMutableDictionary", "$classes": ["NSMutableDictionary", "NSDictionary", "NSObject"]}` 的形式出现，类名在 `$objects` 中另存。
- 递归解档必须做环检测：`NSKeyedArchiver` 允许自引用（如父对象指针），无脑递归会栈溢出。
- 逐层展开后通常能看到真正的业务数据：下载 URL、书签、窗口位置、Safari 历史条目、甚至内嵌的 base64 flag。
- 解档不需要真的加载 Objective-C 类；纯数据方式（把 UID 替换成目标对象）就能还原 99% 的取证需求。
- 若必须实例化私有类（例如 `NSURL` bookmark），只能在 macOS 上用私有框架；离线/Linux 环境下按数据解析，不要试图「加载私有库」运行。
- bookmarks 是另一种二进制格式（`bookmarkData`），不是 plist；看到 `FXRecentFolders` 里的 base64 应改用 `NSURL` bookmark 解析器。
- `$objects` 里同一对象可被多条引用共享，按出现次数统计「有多少条记录」会重复计数。

### plutil / libplist / plistlib 工具链

- `plutil -p file` 打印人类可读结构（不保证可回写）；`plutil -lint file` 只校验；`plutil -convert xml1|binary1|json -o out file` 转格式。
- `plutil -convert json` 在较新系统才有，且会丢失 `<date>`/`<data>` 的类型语义（变成字符串），跨平台脚本里别依赖它。
- `plutil -extract <keypath> raw -o - file` 可只取一个键（较新系统），适合批量取 `CFBundleIdentifier`。
- libplist 的 `plistutil -i in.plist -o out.xml` 在 Linux 上可用，是跨平台首选；`plistutil -c` 转 binary、`-f` 强制格式。
- Python 标准库 `plistlib.load/dump` 同时支持 XML 与 binary，`fmt=plistlib.FMT_BINARY` 指定输出二进制；UID 用 `plistlib.UID` 表示。
- `plistlib` 读取 XML 时**不会**自动把 `CF$UID` 转成 UID，需要自己识别该字典；读取 binary 时则会给出 `UID` 对象。
- `python3 -c 'import plistlib,sys; print(plistlib.load(open(sys.argv[1],"rb")))' file` 是最短的一行式查看。
- `sqlite3` 与 plist 无关，但 TCC.db、QuarantineEventsV2、IPython 历史都是 SQLite，取证时同一套打开/导出流程。
- `xattr -l file` 看扩展属性，`xattr -p com.apple.quarantine file` 看下载标记；plist 也可能藏在 xattr 里（少见但存在）。
- `security cms -D -i embedded.provisionprofile` 解出 App 描述文件里的 plist（CMS 封装）；`codesign -d --entitlements :-` 取签名 entitlements。
- `file` 对 plist 常报 `Apple binary property list`，对 XML plist 报 `XML 1.0 document`；两者都不是「损坏」判据。

### unified log 的落盘布局与 .tracev3 分块

- 原始日志在 `/var/db/diagnostics/`，按类别分子目录（常见 `Persist/`、`Special/`、`Signpost/`，不同版本另有 `HighVolume/`）；文件名形如 `0000000000000030.tracev3`。
- 配套目录：`timesync/`（mach 时间与墙钟的对应表）、`/var/db/uuidtext/`（UUID → 库路径/格式串/子系统名），缺任何一个都会导致「时间不对」或「名字显示为 UUID」。
- `.tracev3` 由 chunk 组成：首 4 字节是小端 chunk tag，常见 `0x1000`（文件头）、`0x6001`（firehose 数据）、`0x6002`（oversize）、`0x6003`（statedump）、`0x6004`（simpledump）、`0x6005`（catalog）、`0x6006`（chunkset）。
- catalog 与 chunkset 负责把「消息 ID」映射到 uuidtext 中的格式串；真正的事件正文在 firehose chunk 里，通常是 LZ4 压缩的块。
- 事件条目的时间戳是 mach 连续时间（continuous time），不是墙钟；必须用 timesync 表换算，否则得到的是「开机后多少纳秒」。
- `.logarchive` 是 `log collect` 打出的目录包，可整体拷走离线分析；`log show --archive` 只接受这个目录，不接受裸 `.tracev3`。
- `log stream` 是实时流，`log show` 是回放，`log collect` 是打包，`log erase` 会清空日志——取证时最后一条命令绝对不能碰。
- 日志级别：default / info / debug；`log show` 默认只出 default，`--info --debug` 才会带出信息级与调试级条目。
- 消息体里的 `<private>` 是隐私脱敏，不是编码；`%{public}` 的字段才可见，`%{private}` 默认被替换。
- 每条事件带 `subsystem`、`category`、`processImagePath`、`senderImagePath`、`threadID`、`messageType` 等元数据，谓词就是按这些字段过滤。

### log show 与 NSPredicate 过滤

- 基本式：`log show --archive X.logarchive --info --debug --last 2h --predicate '<谓词>' --style json`。
- 时间窗：`--last 1h`、`--start "2026-12-13 10:00:00" --end ...`、`--last 7d`；跨时区用 `--timezone local|UTC`。
- 谓词字段：`process`、`processImagePath`、`subsystem`、`category`、`eventMessage`、`senderImagePath`、`threadID`、`messageType`、`timestamp`、`signpostName`。
- 运算符：`==`、`!=`、`CONTAINS[c]`、`BEGINSWITH`、`ENDSWITH`、`MATCHES[c]`（正则）、`AND`/`OR`/`NOT`、`IN`。
- `eventMessage CONTAINS "flag"` 是最直接的搜法；`eventMessage CONTAINS[c] "http"` 找外联；`subsystem == "com.apple.TCC"` 找权限授予。
- `log show --predicate 'processImagePath ENDSWITH "/sudo"'` 比按 `process` 名匹配更可靠，因为 `process` 只是可执行名。
- `--style json` 输出 JSON 数组，字段名是 `processImagePath`、`processID`、`timestamp`、`eventMessage`、`subsystem`、`category`；`--style ndjson`（较新版本）更适合流式 `jq`。
- `--info --debug` 与 `--signpost` 会显著放大输出量，先用 `--last` 限窗再逐步放宽。
- 谓词大小写敏感性与 locale 相关，正则里避免用 `\d` 之外的简写；`MATCHES` 是 ICU 正则。
- `log show` 的 `--debug` 在部分版本需要额外配置才收集到 debug 级，输出为空不一定是没记录。
- 裸 `.tracev3` 需要第三方解析器（如 mandiant/macos-UnifiedLogs 的 `unifiedlog_parser`、mac_apt、APOLLO），它们能绕过 `log` 的版本校验。

### mach absolute time、timesync 与 uuidtext

- Apple 的单调时钟频率不是固定 1 GHz：Intel 上 `mach_timebase_info` 返回 `numer=1, denom=1`（纳秒），Apple Silicon 上常见 `125/3`（约 41.67 ns/tick，24 MHz 计时器）。
- 换算：`ns = ticks * numer / denom`，再叠加 boot 时间与 timesync 修正；直接除以 1e9 在 Apple Silicon 上会得到错误时间。
- timesync 记录「mach 连续时间 ↔ 墙钟」的分段对应关系，处理睡眠、时钟调整、闰秒式跳变；没有它就只能相对排序。
- uuidtext 以 UUID 为键存库路径、格式串、子系统/分类名；日志条目只存 UUID + 偏移，解析时按需查表。
- 共享缓存（dyld shared cache）里的库会被拆成 `dsc` 符号链接，`uuidtext` 对应的是缓存 UUID 而不是单个 dylib UUID，找错 UUID 会显示 `<compose failure>`。
- 私有数据（`%{private}`）在开启 `Enable-Private-Data` 配置描述文件后才会以明文写入；之后可以用 `log show --private` 查看。
- `log show` 的 `--info`/`--debug` 与隐私数据是两套开关，别把「看不到」都归因于权限。
- 时间线对齐：先用 `sysctl kern.boottime` 拿到 boot 墙钟，再按 timesync 校正；跨重启取多段 boot 时必须分段处理。

### 常见取证落点：TCC、LaunchAgents、quarantine

| 路径 | 内容 | 解析要点 |
| --- | --- | --- |
| `~/Library/Preferences/*.plist` | 应用偏好 | binary plist，`plutil -p` 或 `plistlib` |
| `~/Library/LaunchAgents/*.plist` | 用户级持久化 | `ProgramArguments`/`RunAtLoad`/`KeepAlive` |
| `/Library/LaunchDaemons/*.plist` | 系统级 root 持久化 | `StartInterval`/`StartCalendarInterval` 定时拉起 |
| `~/Library/Application Support/com.apple.TCC/TCC.db` | 用户授权记录 | sqlite3 查 `access` 表 |
| `/Library/Application Support/com.apple.TCC/TCC.db` | 系统授权记录 | 受 SIP 保护，通常只能离线读 |
| `/var/db/diagnostics/` | unified log 原始块 | `.tracev3` + `timesync` + `uuidtext` |
| `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | 下载事件库 | `LSQuarantineTimeStamp` 是 CFAbsoluteTime |
| `~/Library/Safari/Downloads.plist` | Safari 下载列表 | 含 URL、路径、时间 |
| `~/Library/Preferences/com.apple.finder.plist` | Finder 状态 | `FXRecentFolders` 是 bookmark 二进制 |
| `X.app/Contents/embedded.provisionprofile` | 描述文件 | CMS 封装，`security cms -D` |
| `X.app/Contents/Info.plist` | 应用元数据 | `CFBundleIdentifier`/`CFBundleExecutable` |

- TCC 的 `access` 表关键列：`service`（如 `kTCCServiceCamera`、`kTCCServiceSystemPolicyAllFiles`）、`client`（bundle id 或路径）、`auth_value`（0 拒绝、2 允许）、`auth_reason`、`last_modified`（Unix 秒）。
- 10.14 及更早是 `allowed` 列（0/1），10.15 起改成 `auth_value`，直接套旧 SQL 会报列不存在。
- quarantine 的 xattr 格式是 `flags;hex_timestamp;agent;uuid`，`hex_timestamp` 是 Unix 秒的十六进制（如 `5f8a3c00`），不是毫秒。
- `QuarantineEventsV2` 里的 `LSQuarantineTimeStamp` 是 CFAbsoluteTime（自 2001 年），与 xattr 里的 Unix 秒相差 978307200 秒，交叉验证时别混。
- `mdls -name kMDItemWhereFroms -name kMDItemDownloadedDate file` 能补出下载来源 URL 与时间，且是 Spotlight 已索引的现成字段。
- LaunchAgents 的 `ProgramArguments` 常被拆成数组混淆；`EnvironmentVariables` 里也可能藏 base64 载荷。
- `launchctl print gui/$(id -u)/<label>` 能看运行状态与最近退出码，但只有活体系统可用。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/格式层（`bplist00` 的对象表与 trailer、NSKeyedArchiver 的 UID 图、`.tracev3` 的 chunk 划分、CFAbsoluteTime 与 mach 时间的换算）｜L2 实现/库层（`plutil`、libplist/`plistutil`、Python `plistlib`、mandiant 的 `unifiedlog_parser`、`mac_apt`/APOLLO）｜L3 工具/环境层（macOS 15/26 的 TCC 行为、隐私数据开关、SIP 保护、Apple Silicon 的 timebase）｜L4 题型/出题层（单文件解析、日志时间线，还是整机镜像的取证链）。L1 是磁盘格式，十年不动；L3 跟着系统大版本一年一跳。
- **L1｜`bplist00` 的对象表与 trailer**：仍然成立。8 字节魔数、32 字节大端 trailer（`offsetIntSize`/`objectRefSize`/`numObjects`/`topObject`/`offsetTableOffset`）、对象首字节 marker 高 4 位类型低 4 位长度的规则，自 OS X 10.0 起没变，2023–2026 的样本仍按同一套解；正文那段读 trailer 的脚本可以直接跑，唯一易错点仍是「按文件顺序读不等于按逻辑顺序读」。
- **L1｜CFAbsoluteTime 与 Unix 时间的 978307200 秒偏移**：仍然成立。plist 的 `<date>` 与 `0x3` 类型都是自 2001-01-01 UTC 起的 double，TCC 的 `last_modified` 却是 Unix 秒，quarantine 的 xattr 又是十六进制 Unix 秒——三种时间混在一道题里时，先把 978307200 这个常量钉死，再谈时间线，否则整条证据链会整体漂到 2001 年。
- **L1｜`.tracev3` 的 chunk 与 mach 时间**：仍然成立。首 4 字节小端 tag（`0x1000` 文件头、`0x6001` firehose、`0x6005` catalog、`0x6006` chunkset）从 10.12 引入 unified log 起就没改，事件时间仍是 mach 连续时间、必须靠 `timesync/` 与 `uuidtext/` 还原墙钟与格式串；这条是格式层事实，所以「2023 年后的样本解不出时间」多半是缺配套目录，不是版本不兼容。
- **L2｜`plutil` 与 Python `plistlib`**：仍然成立。`-p`、`-lint`、`-convert xml1|binary1|json`、`-extract <keypath> raw` 在 macOS 12 到 15 之间没有破坏性变更，但 `-convert json` 会把 `<date>`/`<data>` 降级成字符串、丢类型语义，回写只走 `xml1`/`binary1`；`plistlib.load` 同时吃 XML 与 binary、binary 的 UID 给 `plistlib.UID`、XML 的 `{"CF$UID": n}` 不自动转换，这些在 3.11 到 3.13（2024-10）之间没动，脚本里改用带时区的 `fromtimestamp(..., tz=timezone.utc)` 以避开 3.12 起的弃用告警。
- **L2｜第三方 tracev3 解析器**：条件可用。`mandiant/macos-UnifiedLogs` 的 `unifiedlog_parser`、`mac_apt`、APOLLO 仍是绕过 `log` 版本校验、处理裸 `.tracev3` 的主要路径，但它对 chunk tag 的覆盖跟着 Apple 的系统更新走；2025 年后的新系统若出现未收录的 tag，解析器会静默丢条目，此时以 `log show --archive` 的输出为基准做交叉核对。
- **L3｜TCC 在 macOS 15 之后的变化**：窗口收窄。macOS 15（2024-09）对屏幕录制、辅助功能等引入了周期性的重新授权提示，`access` 表里同一 `client` 会出现多条带不同 `last_modified` 的记录，正文「按 service+client 查最新一条」的 SQL 要加 `order by last_modified desc limit 1` 才准；10.14 的 `allowed` 与 10.15+ 的 `auth_value` 差异则已是纯历史包袱。
- **L3｜版本号跳变与覆盖边界**：窗口收窄。Apple 在 2025 年把 macOS 从 15 直接跳到 26（Tahoe），而本文的适用版本写的是 10.12–15；`log` 工具与目录布局在 26 上仍需实测，`/var/db/diagnostics/` 的分类子目录（`Persist`/`Special`/`Signpost`/`HighVolume`）随版本增删过，取镜像后先 `ls` 一遍再套正文的路径表，别按 10.15 的目录结构硬找。
- **L3｜隐私数据 `<private>` 的边界**：仍然成立。`%{private}` 字段默认被替换成 `<private>`，只有安装过启用私有数据的配置描述文件并用 `--private` 才能看到明文，这条与 SIP、TCC 是两套独立开关；2023 年后系统对隐私字段的脱敏只增不减，遇到整段正文都是 `<private>` 就应转向 TCC.db、quarantine 与文件系统元数据取证，而不是继续在日志里碰运气。
- **L3｜Apple Silicon 的 timebase**：仍然成立。M 系列（包括 2024 年后的 M4）的 `mach_timebase_info` 仍是 `numer=125, denom=3`，Intel 是 `1/1`，把 ticks 直接除以 1e9 会得到约 24 倍偏差；正文「先 `sysctl kern.boottime` 再按 timesync 校正」的流程没变，跨重启取样时必须按 boot 分段。
- **L4｜题型重心迁移**：窗口收窄。早期题是「给一个 plist 解出 flag」，2023 年后更多是整机镜像题：给一份含 `~/Library` 与 `/var/db/diagnostics` 的目录，要求还原「下载—落盘—首次执行—提权」的时间线；这类题的关键已不是解格式，而是把 CFAbsoluteTime、Unix 秒、mach tick 三种时间对齐，单文件解析的比重在下降。
- **验证**：`plutil -lint` 通过且 `plutil -p` 能完整打印只说明结构可解析，再对 `bplist00` 跑 `xxd -s -32` 确认 trailer 非零；日志侧用 `log show --archive X.logarchive --info --debug --last 1h --style json` 能出条目即说明 `timesync`/`uuidtext` 齐全，最后拿一条事件的时间与文件 mtime 对照，落在同一时间窗才说明换算链路（含 125/3 timebase）正确。

## 攻击链与解题流程

### Step 1 判定文件类型与完整性

**目的**：把 plist、tracev3、SQLite、bookmark 分开，避免用错解析器。

**命令**：

```bash
file "$1"; xxd -l 16 "$1"
plutil -lint "$1" 2>&1 | head -3
xxd -s -32 "$1"    # bplist 的 trailer 是否完整
```

**失败分支**：`plutil: Unable to open` 但文件存在 → 查权限与是否被截断；`bplist00` 但 trailer 全零 → 按损坏处理，走 Step 2 的手工偏移读取。

### Step 2 转文本并还原对象图

**目的**：把二进制结构变成可搜索的键值，特别是解出 NSKeyedArchiver 的真实内容。

**命令**：

```bash
plutil -convert xml1 -o /tmp/x.xml "$1"
plutil -p "$1" | head -40
python3 unarch.py "$1" | head -60
```

**失败分支**：`plutil -convert` 报错 → 用 `plistutil`（libplist）或 `python3 -c 'import plistlib...'`；出现 `$archiver` → 必须跑 UID 解档，不能只看 `plutil -p`。

### Step 3 处理 unified log

**目的**：在 `.logarchive` 或 `.tracev3` 中定位与题目相关的事件。

**命令**：

```bash
log show --archive ./x.logarchive --info --debug --last 6h \
  --predicate 'eventMessage CONTAINS[c] "flag" OR subsystem == "com.apple.TCC"' \
  --style json > /tmp/log.json
jq -r '.[] | [.timestamp, .processImagePath, .eventMessage] | @tsv' /tmp/log.json | head
```

**失败分支**：报 uuid/timesync 缺失 → 改用第三方解析器并接受「名字显示为 UUID」；只有裸 `.tracev3` → 先按 chunk tag 切分再解 LZ4，或找同机的 `timesync` 目录补齐。

### Step 4 交叉取证落点

**目的**：用 TCC、quarantine、LaunchAgents 把「谁在何时做了什么」补全。

**命令**：

```bash
sqlite3 TCC.db "select service, client, auth_value, datetime(last_modified,'unixepoch') from access order by last_modified desc limit 20;"
xattr -p com.apple.quarantine ./payload.app; echo
sqlite3 QuarantineEventsV2 "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), LSQuarantineAgentName, LSQuarantineDataURLString from LSQuarantineEvent order by 1 desc limit 10;"
plutil -p ~/Library/LaunchAgents/*.plist 2>/dev/null | head -60
```

**失败分支**：TCC.db 被 SIP 挡住 → 离线读镜像或从备份取；quarantine 事件库为空 → 只看 xattr 与 `mdls`；LaunchAgents 目录为空 → 查 `/Library/LaunchDaemons` 与 `launchctl list`。

### Step 5 时间线重建与结论

**目的**：把三类时间（CFAbsoluteTime、Unix、mach）统一，给出可证伪的事件顺序。

**命令**：

```bash
# CFAbsoluteTime -> Unix；mach ticks -> ns（Apple Silicon: 125/3）
python3 - <<'PY'
print(978307200 + 700000000.0)      # 示例：CF 绝对秒 -> Unix
print((1234567890123 * 125) // 3)   # 示例：mach ticks -> ns
PY
jq -r '.[] | [.timestamp, .eventMessage] | @tsv' /tmp/log.json | sort | head -30
```

**失败分支**：没有 timesync → 只能给相对顺序，不要硬套墙钟；多处时间互相矛盾 → 以文件系统元数据与签名时间为锚，日志时间作为辅助。

## 常见变体与绕过

- **bplist trailer 被截断**：文件只保留了对象区；判据是末尾 32 字节不是合法偏移表、`plutil` 报 `Invalid file`，但 `strings` 仍能看到键名。
- **对象表偏移被改**：`offsetTableOffset` 指向错误位置导致解析出乱码；判据是 `plutil -p` 输出键名正常但值全错位。
- **XML plist 内嵌 base64 plist**：`<data>` 里是第二个 plist 或 NSKeyedArchiver；判据是 base64 解码后前 8 字节又是 `bplist00`。
- **NSKeyedArchiver 自引用**：对象图有环；判据是递归解析栈溢出或同一 UID 反复出现。
- **CF$UID 与二进制 UID 混用**：同一文件里两种引用编码；判据是 XML 里出现 `CF$UID` 字典而二进制里是 `0x8` 类型。
- **只有裸 `.tracev3`**：没有 logarchive 包装；判据是目录里没有 `info.plist`/`timesync`，`log show --archive` 直接拒绝。
- **timesync 缺失**：时间全是 mach tick；判据是输出时间集中在 1970 或明显偏移，且相邻事件间隔合理但绝对值错。
- **uuidtext 缺失**：进程名/格式串变成 UUID 或 `<compose failure>`；判据是同一进程在不同条目里显示为不同 UUID。
- **隐私数据脱敏**：正文是 `<private>`；判据是消息模板可见但参数位置被替换，且 `--private` 无效。
- **日志被清理**：`log erase` 后目录为空或只剩 boot 头；判据是 `.tracev3` 只有 `0x1000` chunk、没有 firehose 数据。
- **TCC 旧结构**：10.14 及更早用 `allowed` 列；判据是 `select auth_value` 报 `no such column`。
- **quarantine 时间单位混淆**：xattr 是 Unix 十六进制、事件库是 CFAbsoluteTime；判据是两者相差固定 978307200 秒。

## 工具与脚本模板

- `plutil -p FILE`：快速打印结构，适合先看键名。
- `plutil -lint FILE`：完整性校验，失败再决定是否走 carving。
- `plutil -convert xml1|binary1|json -o OUT FILE`：格式互转，json 会丢失类型语义。
- `plutil -extract <keypath> raw -o - FILE`：只取一个键，脚本里好用。
- `plistutil -i FILE -o OUT.xml`：Linux 上的 libplist 转换器，跨平台首选。
- `python3 -m plistlib`（实际用 `python3 -c 'import plistlib...'`）：标准库读写，支持 UID。
- `xattr -l FILE` / `xattr -p com.apple.quarantine FILE`：扩展属性与下载标记。
- `mdls -name kMDItemWhereFroms -name kMDItemDownloadedDate FILE`：Spotlight 的下载来源。
- `sqlite3 DB ".tables"` + `select ...`：TCC.db、QuarantineEventsV2、IPython 历史。
- `log show --archive A --info --debug --predicate '...' --style json`：离线回放。
- `log collect --output X.logarchive --last 1h`：现场打包，取证第一步。
- `log stream --predicate '...'`：实时观察（现场才用）。
- `security cms -D -i embedded.provisionprofile`：解描述文件。
- `codesign -d --entitlements :- X.app`：看签名与 entitlements。
- `unifiedlog_parser`（mandiant/macos-UnifiedLogs）：把 tracev3 导成 CSV/JSON。
- `mac_apt` / `APOLLO`：整套 macOS 取证落点扫描。
- `otool -L` / `dyld_info` / `jtool2`：查 dylib 依赖与私有框架。

```python
#!/usr/bin/env python3
# 依赖：仅标准库。用法：python3 unarch.py Foo.plist
import plistlib, sys

def resolve(node, objs, seen=None):
    seen = seen or set()
    if isinstance(node, plistlib.UID):
        idx = node.data
        if idx in seen:
            return '<cycle:%d>' % idx
        return resolve(objs[idx], objs, seen | {idx})
    if isinstance(node, dict) and set(node) == {'CF$UID'}:
        idx = node['CF$UID']
        if idx in seen:
            return '<cycle:%d>' % idx
        return resolve(objs[idx], objs, seen | {idx})
    if isinstance(node, list):
        return [resolve(x, objs, seen) for x in node]
    if isinstance(node, dict):
        return {k: resolve(v, objs, seen) for k, v in node.items()}
    if isinstance(node, bytes):
        return '<data:%d bytes>' % len(node)
    return node

p = plistlib.load(open(sys.argv[1], 'rb'))
if '$objects' in p:
    print(resolve(p['$top'], p['$objects']))
else:
    print(p)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `plutil` 报 `Invalid file` 但 `strings` 有键名 | binary plist 的 trailer 被截断 | 手工读偏移表，或从对象区 carving |
| `plutil -p` 全是 `$objects`/`CF$UID` | NSKeyedArchiver 未解档 | 跑 UID 解档脚本，别直接看打印结果 |
| 解出的对象里有大量 `$null` | `$objects[0]` 被当成真实对象 | 把索引 0 当 nil 跳过 |
| 日期落在 2001 年附近 | 把 CFAbsoluteTime 当 Unix 时间 | 加 978307200 秒再格式化 |
| TCC 查询报 `no such column: auth_value` | 系统版本 ≤10.14，列名是 `allowed` | 先 `pragma table_info(access)` 再拼 SQL |
| xattr 时间戳看起来是乱数 | 十六进制 Unix 秒 | `int(s, 16)` 后按 Unix 秒解释 |
| `log show` 没输出 | 默认只出 default 级，或时间窗不覆盖 | 加 `--info --debug`，放宽 `--last` |
| 正文全是 `<private>` | 隐私数据未启用 | 找启用私有数据的描述文件证据，否则放弃 |
| 时间整体偏移 | mach tick 未按 timebase 与 timesync 换算 | 用 `numer/denom` 换算，并以 timesync 校正 |
| `log show --archive` 拒绝裸 tracev3 | 只接受 `.logarchive` 目录 | 用第三方解析器或重建 logarchive |

- 验证：`plutil -lint` 通过且 `plutil -p` 能完整打印，才算「结构可解析」。
- 验证：解档后的对象图里不再残留 `CF$UID`/`UID`，才算「解引用完整」。
- 验证：解出时间戳落在题目给定区间内，且与文件 mtime 不矛盾，才算「时间可信」。
- 验证：日志条目能在原始 `.tracev3` 中按 chunk 定位（偏移可复现），才算「证据可引用」。
- 验证：TCC 的 `client` 与 LaunchAgents 的 `Label`/`ProgramArguments` 指向同一可执行文件，才算「行为链闭合」。

## 进阶方向

- 手工解析 firehose chunk：按 tag 切分、对 LZ4 块解压，与 `unifiedlog_parser` 的输出逐条比对。
- timesync 插值误差：构造跨睡眠/改时钟的样本，测量不同插值策略的毫秒级偏差。
- uuidtext 与 dyld shared cache：用同一 UUID 在 `dsc` 符号链接里找真实 dylib，验证 `<compose failure>` 的成因。
- 复现实验：`log collect` 前后各打一条带私有数据的日志，确认 `Enable-Private-Data` 的生效边界。
- NSKeyedArchiver 图遍历：统计真实 macOS plist 中 UID 图的深度与环比例，评估解档器的鲁棒性。
- TCC 的 `csreq` 解析：把代码签名需求 blob 解成人类可读条件，判断授权是否绑定到具体签名。
- quarantine 与 Downloads.plist 对账：验证「下载时间—落盘时间—首次执行时间」三段能否闭环。
- Intel 与 Apple Silicon 的 timebase 对照：同一份 tracev3 在两平台解析，量化不换算时的偏差。

## 参考来源

1. Apple Developer — Logging（unified logging 与 `log` 工具） — https://developer.apple.com/documentation/os/logging （访问于 2026-12-13）
2. Apple Developer — Information Property List（Info.plist 键定义） — https://developer.apple.com/documentation/bundleresources/information-property-list （访问于 2026-12-13）
3. Apple Developer — Archives and Serialization（NSKeyedArchiver 语义） — https://developer.apple.com/documentation/foundation/archives_and_serialization （访问于 2026-12-13）
4. mandiant/macos-UnifiedLogs（`.tracev3` 解析器与格式说明） — https://github.com/mandiant/macos-UnifiedLogs （访问于 2026-12-13）
5. libplist / plistutil（跨平台 plist 解析） — https://github.com/libimobiledevice/libplist （访问于 2026-12-13）
6. mac_apt（macOS 取证落点扫描） — https://github.com/ydkhatri/mac_apt （访问于 2026-12-13）
7. mac4n6/APOLLO（macOS 取证产物解析） — https://github.com/mac4n6/APOLLO （访问于 2026-12-13）
8. Apple Open Source（plist/CF 实现与格式参考） — https://opensource.apple.com/ （访问于 2026-12-13）
