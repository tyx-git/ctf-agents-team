---
title: "CTF Misc - hdiutil 静默挂载 DMG"
categories: ["misc"]
topics: ["hdiutil", "DMG 挂载", "Gatekeeper", "quarantine 属性", "diskimages-helper", "公证与签名"]
signals: ["进程列表出现 hdiutil 或 diskimages-helper 且父进程为 osascript 或终端", "hdiutil info 列出未在 Finder 侧栏显示的 /Volumes 挂载点", "mount 输出显示 /Volumes 下只读卷且 noowners", "xattr 显示镜像内 app 带 com.apple.quarantine 且 AgentName 为浏览器", "统一日志出现 hdiutil attach 的 -nobrowse 参数", "spctl 评估 DMG 返回 rejected 且 source 为 no usable signature", "ls -l@ 显示镜像文件带 com.apple.quarantine 与 com.apple.provenance", "kernel 日志出现 apfs 或 hfs 的挂载记录但无对应用户打开动作"]
load_when: "题目给出 .dmg 样本、需要判定静默挂载与 Gatekeeper 绕过路径，或要还原挂载到执行的完整链条时加载本文。"
---

# CTF Misc - hdiutil 静默挂载 DMG

> **适用版本**：macOS 10.13 High Sierra – macOS 26 Tahoe（2025-09）；`com.apple.provenance` 自 14/15 一代引入，编码以实测为准
> **最后更新**：2026-12-14
> **覆盖**：`hdiutil attach` 的参数语义、`/Volumes` 挂载点与进程残留、quarantine 传播、Gatekeeper 对 DMG 的两段式评估
> **参考**：Apple 平台安全指南、`hdiutil(1)` 手册、Apple Developer 公证文档、Objective-See 与 The Art of Mac Malware
> **边界**：与 `knowledge/misc-macos-tcc-gatekeeper.md` 的分工：它讲 TCC 与 Gatekeeper 的首次启动闸门整体模型，本文只讲 DMG 这条投递载体上的挂载语义与挂载期证据；与 `knowledge/reverse-macos-codesign.md` 的分工：它讲 Mach-O 签名结构，本文讲签名在镜像容器上的落点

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

DMG 在 macOS 上既是安装包分发格式，也是最容易「无提示地被执行」的容器：挂载本身不弹 Gatekeeper 框，真正的闸门在镜像内 app 的首次运行。Triage 要同时看挂载动作、挂载点状态和 quarantine 传播三件事。

- 进程列表出现 `hdiutil` 或 `diskimages-helper`，父进程是 `Terminal`、`osascript`、`bash` 或某个无签名的 app。
- `hdiutil info` 的输出里有 `/Volumes/<name>`，但 Finder 侧栏与桌面都看不到该卷——`-nobrowse` 的典型后果。
- `mount | grep '/Volumes/'` 显示 `read-only` 且带 `noowners`，说明是 UDIF 只读镜像而非真实分区。
- `xattr -p com.apple.quarantine "/Volumes/<name>/X.app"` 有值，且 `AgentName` 为 Safari/Chrome、时间戳与下载时间吻合。
- `log show --predicate 'process == "hdiutil"'` 出现 `attach` 与 `-nobrowse`、`-quiet`、`-noverify` 的组合。
- `log show --predicate 'process == "diskimages-helper"'` 有与挂载时刻对应的活动，且无对应用户打开 Finder 的动作。
- `spctl --assess --type open --context context:primary-signature -v X.dmg` 返回 `rejected`，`source=` 指向无可信签名。
- `ls -l@ X.dmg` 同时显示 `com.apple.quarantine` 与 `com.apple.provenance`（后者在较新系统上出现）。
- `/Volumes/<name>` 下出现 `._*` AppleDouble 文件或 `.DS_Store`，说明镜像做过 HFS+ 打包或经过非原生工具处理。
- `hdiutil attach -plist` 的历史输出里 `system-entities` 含 `dev-entry`（如 `/dev/disk4s1`），可与 `diskutil list` 对账。
- 执行链出现 `/Volumes/<name>/X.app/Contents/MacOS/X` 直接被 exec，而不是经 `open -a`。
- `fs_usage -f filesys` 抓到大段从 `/Volumes/<name>` 读取后立刻 exec 的模式（拷贝即执行）。

## 核心知识点

### 1. attach 的参数矩阵与真实语义

`hdiutil attach` 的默认行为是「挂载 + 让 Finder 感知」，多个参数各自关掉一段可见性：

| 参数 | 作用 | 取证含义 |
| --- | --- | --- |
| `-nobrowse` | 卷不进入 Finder 的浏览面（侧栏/桌面） | 用户「看不见」卷，但 `mount` 与 `hdiutil info` 仍可见 |
| `-noautoopen` | 不自动打开卷窗口 | 抑制 Finder 的前台动作 |
| `-quiet` | 压缩进度输出 | 终端无输出，只剩日志 |
| `-noverify` | 跳过校验和验证 | 挂载更快，损坏镜像也不报错 |
| `-readonly` | 只读挂载 | 与 UDIF 只读格式叠加 |
| `-mountpoint <path>` | 指定挂载点而非 `/Volumes/<name>` | 可挂到 `/tmp` 等不显眼位置 |
| `-owners on` | 保留镜像内 uid/gid | 默认对 UDIF 常为 `noowners` |
| `-shadow <path>` | 用影子文件承接写入 | 原镜像不被修改，改动全在影子 |

`-nobrowse` 不等于「不挂载」：卷仍然出现在 `mount`、`hdiutil info`、`diskutil list` 里，只是不进入 Finder 的浏览接口。把它当成「隐藏」是常见误判。

### 2. 两段式 Gatekeeper：容器评估与首次运行评估

Gatekeeper 对 DMG 分两段：

1. **容器段**：用户双击镜像时，LaunchServices 先对 `.dmg` 本身做签名/公证评估，`spctl --type open --context context:primary-signature` 复现的就是这一段。
2. **运行段**：镜像内 app 首次启动时，`syspolicyd` 对 Mach-O 做评估，未签名或未公证会弹「无法验证开发者」。

`hdiutil attach` 绕开的是第 1 段——它直接调 DiskImages 框架挂载，不经 LaunchServices 的「打开」路径，所以没有容器评估弹窗。第 2 段照旧：镜像内的 app 只要带 quarantine，第一次 `open` 仍会被评估。命令行直接 exec 内部二进制则不经 LaunchServices，弹窗不会出现，但这是「绕过 UI」而不是「绕过策略」，样本仍可能被 XProtect 扫描并在 `syspolicyd` 留下评估记录。

### 3. DMG 的结构与可执行入口

UDIF（Universal Disk Image Format）在文件尾部有一个 512 字节的 `koly` 块，记录 XML plist 的位置、块映射表与校验和；`hdiutil imageinfo` 读的就是它。常见格式：

- `UDZO`：zlib 压缩，只读，最常见的分发形态；
- `UDRO`：无压缩只读，挂载快、体积大；
- `UDSP`/`SPARSE`：稀疏，可增长，多见于测试镜像；
- `APFS` 容器：新系统上的默认，内部可为 APFS 卷。

镜像内可以直接放 `.app`、`.pkg`、`.command`、`.terminal`，甚至只放一个 `Info.plist` 加符号链接。执行入口有三个：`open -a /Volumes/X/App.app`（走 LaunchServices）、直接 exec `Contents/MacOS/<bin>`（不走 LaunchServices）、以及 `.pkg` 走 `installer`（走 Installer 的授权）。

### 4. quarantine 的传播与剥离

quarantine 是**文件属性**，不是镜像属性。下载得到的 `.dmg` 带 `com.apple.quarantine`；挂载后内核把该属性传播到卷内被访问的文件上，于是镜像内的 app 也带标记。传播规则带来几个可验证的现象：

- 从带 quarantine 的卷用 `ditto` 或 `cp -p` 拷出的文件保留标记；直接 `cat > newfile` 重写内容不保留。
- 只读挂载点上不能 `xattr -d`，必须先拷到可写卷再剥离；剥离后 Gatekeeper 评估不再触发，但 `com.apple.provenance` 这类新属性可能仍在。
- `tar` 打包再解包是否保留取决于 `--xattrs`；`zip` 默认不带扩展属性，这也是「压缩包洗白」的原理。
- quarantine 的 value 形如 `flags;hextime;agent;uuid`，第二段是十六进制时间戳，可与下载时间对账。

### 5. 日志、进程与设备节点残留

一次挂载留下的证据有固定几个落点：

- `log show --predicate 'process == "hdiutil" OR process == "diskimages-helper"'`：命令行与挂载结果；
- `kernel` 侧的 `apfs`/`hfs` 挂载消息：卷名、设备号、只读标志；
- `diskutil list` 与 `hdiutil info`：设备节点与镜像路径的映射，即使已 detach 也可能留在日志里；
- `lsof`：若进程正在从 `/Volumes/...` 读文件，能看到 fd；
- `fs_usage -f filesys`：挂载后短时间内的读取洪峰，能区分「挂载即执行」与「挂载后等待」；
- `LaunchServices` 的 quarantine 事件库：记录「哪个 app 打开了哪个文件」，是判断是否经 Finder 的关键。

### 时效性：当前版本窗口与失效分层

| 分层 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | `hdiutil attach -nobrowse -quiet` 挂载不产生 Gatekeeper 容器评估弹窗 | 10.13（2017）–26（2025） |
| 仍然成立 | 镜像内 app 首次 `open` 仍受运行段评估；命令行 exec 不经 LaunchServices | 同上 |
| 条件可用 | `-mountpoint` 指定任意可写目录作为挂载点，需目录为空且权限足够 | 各版本一致 |
| 条件可用 | 剥离 quarantine 后不再触发首次运行评估，但 `com.apple.provenance` 可能仍记录来源 | 14/15 起，编码以实测为准 |
| 窗口收窄 | 15 Sequoia 起对 app 来源的记账更细，单纯删 quarantine 不足以「看起来像本地编译」 | 2024-09 |
| 窗口收窄 | 公证票据需要在线校验，离线首跑可能落到「无法验证」而非直接放行 | 10.15 起 |
| 已失效 | 「挂载即自动执行」：镜像不会自动运行内部程序，`-noautoopen` 只关窗口 | 长期如此 |
| 仅历史题 | 依赖 `/Volumes` 下固定卷名做路径拼接的载荷，卷名冲突时会变成 `X 1` | 长期如此 |

## 攻击链与解题流程

### Step 1：只读盘点已挂载镜像与来源

**目的**：先确认「现在挂着什么、从哪来」，避免在取证机上二次污染。

**命令**：

```bash
hdiutil info | sed -n '1,60p'
mount | grep -E '/Volumes|/private/tmp' || true
sqlite3 -readonly "$HOME/Library/Preferences/com.apple.LaunchServices/com.apple.LaunchServices.QuarantineEventsV2" \
  "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), LSQuarantineAgentName, LSQuarantineDataURLString
     from LSQuarantineEvent order by LSQuarantineTimeStamp desc limit 10;"
```

**失败分支**：`hdiutil info` 报 `hdiutil: info: no images` 说明无挂载，改用 `diskutil list` 看残留设备节点；quarantine 库报 `no such table: LSQuarantineEvent` 时用 `.schema` 看实际表名（少数版本字段名不同）；`Operation not permitted` 说明该库受 TCC 保护，需要完全磁盘访问权限。

### Step 2：离线评估镜像的签名与公证状态

**目的**：在不挂载的前提下判断容器是否会被 Gatekeeper 拦。

**命令**：

```bash
spctl --assess --type open --context context:primary-signature -vv sample.dmg
codesign -dv --verbose=4 sample.dmg 2>&1 | head -20
xcrun stapler validate sample.dmg 2>&1 | tail -5
hdiutil imageinfo sample.dmg | head -40
```

**失败分支**：`spctl: rejected` 且 `source=no usable signature` 表示未签名/未公证，挂载仍可成功，拦点在运行段；`codesign: code object is not signed at all` 说明是裸 UDIF；`stapler: command not found` 是没装 Command Line Tools，改用 `spctl` 的结果；`hdiutil: imageinfo failed - image not recognized` 说明文件头被改或截断，用 `xxd | tail` 找 `koly` 尾块。

### Step 3：隔离环境挂载并对比参数差异

**目的**：验证 `-nobrowse` 究竟隐藏了什么，建立可复现的观测基线。

**命令**：

```bash
mkdir -p /tmp/mnt-ctf
hdiutil attach -nobrowse -quiet -noverify -readonly -mountpoint /tmp/mnt-ctf sample.dmg
hdiutil info | grep -A3 'mnt-ctf'
log show --last 2m --predicate 'process == "diskimages-helper" OR process == "hdiutil"' --style compact
ls -la /tmp/mnt-ctf | head -20
hdiutil detach /tmp/mnt-ctf
```

**失败分支**：`hdiutil: attach failed - no mountable file systems` 是镜像内无文件系统（如纯数据 UDIF），改用 `hdiutil imageinfo` 与 `-section` 提取；`Resource temporarily unavailable` 多为同名卷已挂载，先 `hdiutil info` 找到再 detach；`-mountpoint` 报 `Invalid argument` 是目录非空或不存在。

### Step 4：追踪 quarantine 传播与剥离点

**目的**：定位「哪一步把标记洗掉」，这是投递链的关键分支。

**命令**：

```bash
xattr -p com.apple.quarantine sample.dmg
xattr -l "/tmp/mnt-ctf/App.app" 2>/dev/null
ditto "/tmp/mnt-ctf/App.app" /tmp/App-copy.app
xattr -l /tmp/App-copy.app | head
xattr -d com.apple.quarantine /tmp/App-copy.app 2>&1
```

**失败分支**：`xattr: No such file: [Errno 2]` 说明路径写错或卷已卸载；在只读卷上执行 `xattr -d` 会报 `Operation not permitted`，必须先 `ditto` 到可写卷；两次 `xattr -l` 都没有 quarantine 时，说明镜像本身下载后已被剥离，转查 `com.apple.provenance` 与 quarantine 事件库。

### Step 5：复原挂载到执行的完整时间线

**目的**：把挂载、拷贝、执行、出网四件事按时间排序。

**命令**：

```bash
log show --last 2h --style syslog --predicate '
  process == "hdiutil" OR process == "diskimages-helper" OR
  eventMessage CONTAINS "/Volumes/" OR process == "syspolicyd"' | tail -120
lsappinfo list | grep -i -E 'volume|app' | head
lsof +c 0 +D /tmp/mnt-ctf 2>/dev/null | head
```

**失败分支**：`lsof +D` 在卷已卸载时报 `No such file or directory`，改查 `log show` 的 exec 记录；`lsappinfo` 输出被截断时加 `| grep -i bundleID` 提字段；时间线断在 exec 之前，说明样本走的是内存执行而非镜像内二进制。

## 常见变体与绕过

### 变体 1：`-nobrowse -quiet` 组合

机制：只关可见性与输出，不改变挂载结果。检测：`hdiutil info` 与 `mount` 仍完整可见，日志里参数原样保留。

### 变体 2：固定挂载点

机制：`-mountpoint /tmp/x` 把卷藏进临时目录，避开 `/Volumes` 的高频监控词。检测：`mount` 输出里出现非 `/Volumes` 的挂载源。

### 变体 3：直接 exec 内部二进制

机制：不经 LaunchServices，运行段评估不弹窗。检测：进程路径以 `/Volumes/` 或挂载点为前缀，父进程是 shell。

### 变体 4：双容器

机制：DMG 内放 zip 或 pkg，先挂载再解包，quarantine 在解包环节被丢弃。检测：`fs_usage` 中挂载后的解压写入，以及 `installer`/`unzip` 进程。

### 变体 5：`.pkg` 静默安装

机制：`installer -pkg X.pkg -target /` 走 Installer 授权，root 安装脚本可绕过 app 层评估。检测：`/var/log/install.log`、`pkgutil --pkgs` 的新 receipt。

### 变体 6：AppleDouble 藏数据

机制：`._*` 资源分支或扩展属性承载额外内容，常规 `ls` 看不到。检测：`ls -l@`、`xattr -l` 与 `hdiutil imageinfo` 的卷格式。

### 变体 7：影子文件写入

机制：`-shadow` 让所有写操作落到影子文件，原镜像哈希不变。检测：同目录出现同名 `.shadow` 文件，挂载点可写。

### 变体 8：改扩展名伪装

机制：`.dmg` 改名 `.iso`/`.img`，靠魔数而非扩展名识别。检测：`file` 与 `hdiutil imageinfo` 均按内容判定，扩展名不影响挂载。

### 变体 9：稀疏/分段镜像

机制：`UDSP` 或 `hdiutil segment` 分片，单文件体积小、易过网关。检测：`hdiutil imageinfo` 的 segment 信息与多文件命名规律。

### 变体 10：经 Finder 打开

机制：回到 LaunchServices 路径，容器段评估正常触发，用于测试「有没有被拦」。检测：quarantine 事件库的 AgentName 为 Finder，`spctl` 日志有评估记录。

## 工具与脚本模板

- `hdiutil` — 挂载/卸载/查询/转换镜像，`attach`、`info`、`imageinfo`、`detach` 四个子命令最常用，参数以 `man hdiutil` 为准。
- `diskutil` — 设备层视角，`diskutil list`、`diskutil info /dev/diskN` 与 `hdiutil` 对账。
- `spctl` — Gatekeeper 评估，DMG 用 `--type open --context context:primary-signature`，app 用 `--type execute`。
- `codesign` — `-dv --verbose=4` 看签名链与 Team ID，`--verify --deep --strict` 做完整性校验。
- `stapler` — 校验/附加公证票据，`validate` 与 `staple`，需要 Command Line Tools。
- `xattr` — 读写扩展属性，`-p` 单键、`-l` 全量、`-d` 删除。
- `ls -l@` — 一眼看到文件带哪些扩展属性，比 `xattr -l` 更适合批量。
- `log` / `log show` — 统一日志，按进程名过滤最稳。
- `fs_usage` — root 下看文件系统调用，`-f filesys` 过滤。
- `opensnoop` — 按进程追踪 open 调用，定位「谁读了镜像内文件」。
- `ditto` — 保留扩展属性与资源分支的拷贝，是 quarantine 传播实验的关键工具。
- `hdiutil imageinfo` — 读 UDIF 元数据，不挂载即可看格式、分区与校验和。
- `pkgutil` — `--pkgs` 与 `--pkg-info` 对账安装残留。

只读审计脚本（只输出证据，不挂载、不写盘）：

```python
#!/usr/bin/env python3
"""dmg_triage.py - 只读检查 DMG 尾部 koly 块与 quarantine 属性。"""
import os, plistlib, struct, subprocess, sys

def koly_info(path):
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        fh.seek(max(0, size - 512))
        tail = fh.read(512)
    if tail[:4] != b"koly":
        return None
    version, = struct.unpack(">I", tail[4:8])
    data_off, data_len = struct.unpack(">QQ", tail[24:40])
    return {"version": version, "data_offset": data_off, "data_length": data_len, "size": size}

def xattrs(path):
    out = subprocess.run(["xattr", "-l", path], capture_output=True, text=True)
    return [ln for ln in out.stdout.splitlines() if ln.strip()]

for target in sys.argv[1:]:
    print(f"== {target}")
    info = koly_info(target)
    print("   koly:", info if info else "not a UDIF image (no koly trailer)")
    for line in xattrs(target)[:6]:
        print("   xattr:", line[:160])
    out = subprocess.run(["spctl", "--assess", "--type", "open",
                          "--context", "context:primary-signature", "-vv", target],
                         capture_output=True, text=True)
    verdict = (out.stderr or out.stdout).strip().splitlines()
    print("   spctl:", verdict[-1] if verdict else "no output")
```

脚本用 `koly` 尾块判断是否 UDIF、用 `xattr -l` 取属性、用 `spctl` 取离线判定，全程不挂载，适合在取证机上先跑一遍。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `hdiutil attach` 成功但 Finder 里看不到卷 | 用了 `-nobrowse`，卷不进入浏览面 | `hdiutil info` 与 `mount` 都能看到，二者才是判据 |
| 挂载后 `xattr -d` 报 `Operation not permitted` | 挂在只读卷上，属性不可改 | 先 `ditto` 到可写目录再剥离 |
| `spctl` 说 rejected，但 app 仍能启动 | 命令行 exec 不经 LaunchServices，运行段不评估 | 换 `open -a` 复测，观察是否弹「无法验证」 |
| 镜像里没有 app 却能被执行 | 载荷是 `.pkg` 或 `.command`，入口不同 | `pkgutil --pkgs`、`ls -l` 看可执行位与 shebang |
| `hdiutil detach` 报 `Resource busy` | 有进程的 cwd 或 fd 指向卷内 | `lsof +D /Volumes/X` 找到后先退出进程 |
| `hdiutil: attach failed - no mountable file systems` | 纯数据 UDIF，卷内无文件系统 | `hdiutil imageinfo` 看分区表；用 `-section` 提取 |
| 同一镜像挂载出两个卷名 `X` 与 `X 1` | 卷名冲突，系统自动加后缀 | `hdiutil info` 对照 `dev-entry` 区分 |
| `com.apple.provenance` 存在但 `quarantine` 不存在 | 标记被剥离过，或来源不是浏览器下载 | quarantine 事件库 + `mdls kMDItemWhereFroms` 交叉验证 |

## 进阶方向

- 用 `hdiutil create -srcfolder` 自建镜像，逐个开关 `-nobrowse`/`-noautoopen`/`-mountpoint`，把观测差异整理成对照表。
- 在 `fs_usage` 下对比「挂载即 exec」与「挂载后 10 分钟才 exec」的读取曲线，找出可区分的行为特征。
- 研究 `com.apple.provenance` 的写入时机与编码，验证「删 quarantine 后是否仍可追溯来源」。
- 用 `eslogger` 挂钩 `ES_EVENT_TYPE_NOTIFY_MOUNT`，观察挂载事件的字段与调用者归属。
- 对同一 payload 分别用 `UDZO`/`UDRO`/`APFS` 打包，比较首次运行的评估耗时与日志差异。
- 把本文与 `knowledge/misc-macos-tcc-gatekeeper.md` 的评估命令合并成一份「容器段 + 运行段」双段检查清单。

## 参考来源

- [Protecting against malware in macOS（Apple 平台安全指南）](https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web)（访问于 2026-12-14）
- [在 macOS 中防范恶意软件（中文版同一章节）](https://support.apple.com/zh-cn/guide/security/sec469d47bd8/web)（访问于 2026-12-14）
- [hdiutil(1) 手册页](https://ss64.com/mac/hdiutil.html)（访问于 2026-12-14）
- [Notarizing macOS software before distribution（Apple Developer）](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)（访问于 2026-12-14）
- [Gatekeeper and runtime protection in macOS（Apple 支持）](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web)（访问于 2026-12-14）
- [The Art of Mac Malware（taomm.org）](https://taomm.org/)（访问于 2026-12-14）
- [Objective-See 工具与博客](https://objective-see.org/tools.html)（访问于 2026-12-14）
- [Apple 安全更新索引](https://support.apple.com/en-us/100100)（访问于 2026-12-14）
