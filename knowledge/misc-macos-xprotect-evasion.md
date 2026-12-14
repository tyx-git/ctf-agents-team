---
title: "CTF Misc - XProtect Remediator 规避"
categories: ["misc"]
topics: ["XProtect", "XProtect Remediator", "YARA 规则", "syspolicyd", "周期扫描", "持久化对账"]
signals: ["/Library/Apple/System/Library/CoreServices/XProtect.app 存在且 Info.plist 版本号可读", "进程列表短时出现 XProtectRemediator 加家族名的扫描器", "统一日志出现 XProtectRemediator 的 scan started 与 scan completed 成对记录", "launchctl print system 中出现 xprotect 相关 job", "XProtect.yara 的 mtime 与 ConfigData 版本更新同步", "syspolicyd 日志出现对某二进制的 XProtect 扫描结果", "样本 exec 后 1 至 3 秒内被 kill 且无崩溃报告", "fs_usage 显示扫描器成批读取 /Users 与 /Library 下的 plist"]
load_when: "题目要求绕过 macOS 内置签名扫描与周期清除、或需要从一个被清除的样本反推 XProtect 行为与版本窗口时加载本文。"
---

# CTF Misc - XProtect Remediator 规避

> **适用版本**：macOS 12.3 Monterey（Remediator 取代 MRT，2022-03）– macOS 26 Tahoe（2025-09）；2026 年大版本以 Apple 发布说明与本机实测为准
> **最后更新**：2026-12-14
> **覆盖**：XProtect 签名扫描与 XProtect Remediator 的分工、扫描触发点与周期、日志与版本取证、规避原语的边界条件
> **参考**：Apple 平台安全指南、Eclectic Light 的 XProtect 系列实测、The Art of Mac Malware、MITRE ATT&CK
> **边界**：XProtect Remediator 这条主线在仓库中为首篇；与 `knowledge/misc-macos-tcc-gatekeeper.md` 的分工：它讲 Gatekeeper 与 TCC 的首次启动闸门，本文讲启动之后的签名扫描与周期清除；与 `knowledge/reverse-macos-codesign-evasion.md` 的分工：它讲签名伪造与 ad-hoc 签名，本文讲签名过了之后仍会遇到的运行时扫描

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

macOS 的恶意软件防护不是一个进程，而是三层：执行时的签名扫描、周期性的清除扫描、以及驱动前两者的配置数据。三层的日志落点不同，混在一起看会得出「样本没被杀」的错误结论。

- `/Library/Apple/System/Library/CoreServices/XProtect.app` 存在，`Contents/Info.plist` 的 `CFBundleShortVersionString` 可读（旧系统路径在 `/System/Library/CoreServices` 下）。
- 进程列表在整点或半点附近短时出现 `XProtectRemediator<Family>`（如 Adload、Pirrit 一类家族名），生命周期只有数秒。
- 统一日志中 `scan started` 与 `scan completed` 成对出现，且相隔时间与扫描目标数量相关。
- `launchctl print system | grep -i xprotect` 能看到相关 job；若为空，说明扫描由 `syspolicyd` 侧触发而非常驻 launchd 任务。
- `XProtect.yara`（在 `XProtect.app/Contents/Resources/`）的 mtime 与 `XProtectPlistConfigData` 的更新时刻一致。
- `syspolicyd` 日志中出现对某个 Mach-O 的扫描结果，且该二进制从未被用户主动打开。
- 样本 exec 后 1–3 秒内进程消失，没有崩溃报告（`~/Library/Logs/DiagnosticReports` 无对应条目），多半是被清除而非自身崩溃。
- `fs_usage -f filesys` 抓到大段对 `~/Library/LaunchAgents`、`/Library/LaunchDaemons`、`/Applications` 的成批 `open`/`getattrlist`。
- 被投放的文件在数分钟内被移动或删除，`/var/root` 或私有缓存目录出现同名副本。
- `pkgutil --pkgs | grep -i xprotect` 能看到 `XProtectPlistConfigData` 与 `XProtectPayloads` 两条更新包名。
- 终端历史或脚本中出现 `defaults read …/XProtect.app/Contents/Info.plist`、`pgrep -f XProtectRemediator` 一类探测命令。

## 核心知识点

### 1. 三个组件与各自的时间尺度

| 组件 | 触发方式 | 时间尺度 | 证据落点 |
| --- | --- | --- | --- |
| XProtect 签名扫描 | 文件首次 exec / 写入时由 `syspolicyd` 侧发起 | 毫秒到秒 | `syspolicyd` 日志、XProtect 服务日志 |
| XProtect Remediator | launchd 周期任务，起点随机 | 约每 30 分钟一轮 | `XProtectRemediator*` 进程与其日志 |
| Config Data | 系统后台更新 | 天到周 | `XProtect.yara`、配置 plist 的 mtime |

关键差别：签名扫描只看**文件字节**，且发生在**执行那一刻**；Remediator 看**磁盘状态 + 进程状态 + 持久化项**，与执行时机无关。所以「内存执行」能躲第一层，但躲不掉第二层对落地文件的复查——前提是落地文件曾存在过。

### 2. 触发点：为什么「先落盘再删」仍会留痕

签名扫描在文件被 `execve` 前由内核与 `syspolicyd` 协作完成，扫描对象是磁盘上的 Mach-O 页。由此推出三条稳定结论（各版本一致，细节以实测为准）：

- 二进制即使只执行一次也会被读到，随后删除文件不改变「它被扫过」这一事实；
- 脚本解释器自身是系统二进制，在信任清单内，扫描成本极低；**脚本内容**不在扫描对象里，`osascript -e` 的 argv 没有可扫的文件字节；
- 从内存 `mmap` 出的 `PROT_EXEC` 页不会被 YARA 命中，但负责映射的 loader 文件仍要经过一次 exec 扫描。

这条边界决定了规避的基本形态：要么让恶意字节从不出现在可执行文件里，要么让可执行文件在被扫时不呈现恶意特征。

### 3. Remediator 的进程形态与日志字段

Remediator 不是一个守护进程，而是一批按家族命名的单次扫描器，由 launchd 或 `syspolicyd` 拉起，扫完即退。观测要点：

- 进程名形如 `XProtectRemediatorAdload`，路径在 `XProtect.app/Contents/MacOS/` 下，可用 `ls` 直接枚举当前系统有多少个家族扫描器；
- 每个扫描器只关心自己那一类家族的目标路径与持久化项，所以「被杀」往往意味着命中了某条家族规则，而不一定是 YARA；
- 日志按进程名过滤最稳：`log show --predicate 'process CONTAINS "XProtectRemediator"'`；按 subsystem 过滤在不同版本上命名不一致，容易漏；
- 扫描完成后会输出摘要（扫描数量、命中数量），这些数字是建立基线的抓手；
- 起点随机意味着「卡时间窗」不可行：等一轮结束再执行只能缩短存活时间，不能避免下一轮。

### 4. 规避原语的边界：不落盘、内存执行、分叉与延迟

按可靠性从高到低排列，每一条都附上它失败的典型原因：

- **纯 argv 一行式**（`osascript -e`、`perl -e`）：没有文件字节，YARA 无从下手；失败点是 argv 会出现在 `ps` 与统一日志里，且长度受限。
- **内存映射执行**：loader 把载荷解密后 `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)` 再跳转；失败点是 arm64e 上的指针认证与 JIT 硬化，未签名页执行会直接 `SIGKILL`（`CODESIGNING` 类崩溃）。
- **解释器托管**：把逻辑塞进 `python3 -c`、`perl -e`；失败点是系统自带的 Python 2 已在 12.3 移除，`python3` 依赖 Xcode Command Line Tools，目标机可能没有。
- **加密/压缩 Mach-O**：壳只暴露解压 stub，字符串不在文件里；失败点是 stub 的行为特征（大量 `mprotect`、异常段权限）会被行为规则盯上。
- **分阶段下载**：stage1 只有网络代码，stage2 只在内存里拼接；失败点是 stage1 仍是一个可执行文件，仍会被扫。
- **延迟执行**：休眠或等待用户空闲后再动；失败点是对 Remediator 周期无效，只降低「同窗口」命中率。
- **白利用**：借 `curl`、`osascript`、`installer` 等已签名系统工具完成动作；失败点是父进程与参数组合本身就是检测特征。

### 5. 持久化面才是主要对账点

Remediator 的清除动作有一大半落在持久化项上：LaunchAgents/LaunchDaemons 的 plist、登录项、以及较新系统上的后台任务管理（BTM）条目。可对账的位置：

- `~/Library/LaunchAgents`、`/Library/LaunchAgents`、`/Library/LaunchDaemons` 的 plist 与其 `ProgramArguments`；
- `launchctl print gui/$(id -u)` 与 `launchctl print system` 的已加载 job；
- `sfltool dumpbtm`（较新系统）导出的 BTM 数据库，能看到「谁注册了登录项」；
- `~/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm`，SQLite 库可直接查；
- 旧式 `~/Library/LoginItems`、`cron` 与 shell rc 文件，仍然有效但更显眼。

清除发生后，plist 被删、job 被卸载、BTM 条目消失，但**文件系统日志与统一日志里的创建/加载记录仍在**，这是复原攻击链的主线。

### 时效性：当前版本窗口与失效分层

| 分层 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | 文件 exec 时做签名扫描，扫描对象是可执行文件字节 | 10.6 起，26（2025）仍成立 |
| 仍然成立 | Remediator 以家族扫描器的形式周期运行，扫完即退 | 12.3（2022-03）起 |
| 条件可用 | 内存执行可躲签名扫描，但受 arm64e 指针认证与 JIT 硬化约束 | Apple Silicon + 各版本差异大，以实测为准 |
| 条件可用 | 解释器托管依赖 Xcode CLT 或第三方运行时，目标机不一定有 | 12.3 起 Python 2 移除 |
| 窗口收窄 | 较新系统对 BTM 登录项的登记更严，旧 `LoginItems` 路径逐渐失效 | 13 Ventura（2022）起，15 Sequoia（2024）继续收紧 |
| 窗口收窄 | 公证与在线校验让「首次运行」阶段多了一次网络往返，离线环境行为不同 | 10.15（2019）起 |
| 已失效 | MRT（Malware Removal Tool）作为独立清除组件的时代 | ≤12.2（2022-03 前） |
| 已失效 | 仅靠修改 `XProtect.meta.plist` 关插件的旧手法 | 10.15 起配置受 SIP 保护 |
| 仅历史题 | 依赖 `/System/Library/CoreServices/XProtect.bundle` 路径的检测脚本 | ≤10.15 |

## 攻击链与解题流程

### Step 1：盘点组件与版本

**目的**：确定这台机器上三层防护的实际版本，后续所有结论都以它为基准。

**命令**：

```bash
APP=/Library/Apple/System/Library/CoreServices/XProtect.app
defaults read "$APP/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null \
  || plutil -p "$APP/Contents/Info.plist" | grep -i version
ls "$APP/Contents/MacOS" | head -40
ls -l "$APP/Contents/Resources" | grep -i yara
pkgutil --pkgs | grep -i xprotect
```

**失败分支**：`Domain ... does not exist` 说明路径随版本迁移，用 `find /Library/Apple /System/Library/CoreServices -maxdepth 4 -name 'XProtect*'` 定位；`ls: No such file or directory` 表示是 10.15 及更早的旧布局；`pkgutil` 无输出是这类更新不走 receipt，改看 plist 的 mtime。

### Step 2：建立扫描周期基线

**目的**：拿到「多久扫一次、每次扫多久」的实测数字，而不是相信文档。

**命令**：

```bash
log show --last 6h --style compact \
  --predicate 'process CONTAINS "XProtectRemediator"' | \
  awk '{print $1, $2, $3}' | uniq -c | head -40
log show --last 6h --style compact \
  --predicate 'eventMessage CONTAINS "scan completed"' | tail -20
```

**失败分支**：输出为空先加 `--info`（默认级别会丢扫描摘要）；仍为空说明该机器上 Remediator 未运行（可能被 MDM 配置或系统版本更早），改用 `pgrep -fl XProtect` 在十分钟窗口内采样；时间戳被截断时加 `--style syslog` 取完整时间。

### Step 3：观测一次扫描的读取面

**目的**：看清 Remediator 到底读哪些路径，这决定了持久化项放哪里最容易被复查。

**命令**：

```bash
sudo fs_usage -w -f filesys | grep -i -E 'XProtectRemediator|launchagents|launchdaemons' | head -60
sudo opensnoop -n XProtectRemediator 2>/dev/null | head -40
```

**失败分支**：`fs_usage: ... must be run as root` 是权限问题；`opensnoop` 在 SIP 全开时可能被拒（`dtrace: could not enable tracing`），改用 `eslogger` 或直接读扫描器摘要日志；两者都无输出时确认扫描器确实在跑（Step 2 的基线）。

### Step 4：验证不落盘路径与文件扫描的关系

**目的**：用对照实验说明「内存里的内容不被 YARA 扫」这一结论，而不是背结论。

**命令**：

```bash
# A 组：文件形态
printf '#!/bin/sh\necho probe-a\n' > /tmp/probe-a.sh && chmod +x /tmp/probe-a.sh
/tmp/probe-a.sh
# B 组：argv 形态
osascript -e 'do shell script "echo probe-b"'
# 对照两组的日志与进程残留
log show --last 2m --predicate 'process == "probe-a.sh" OR process == "osascript"' --style compact
```

**失败分支**：A 组被立刻拦下说明命中了规则，换一个明显无害的内容复测以区分「规则命中」与「权限问题」；B 组报 `-1743` 是 TCC 拦的，与 XProtect 无关；两组日志都缺失时确认统一日志未被裁剪（`log show --last 1m` 能否看到任意进程）。

### Step 5：对账持久化面与清除记录

**目的**：判断样本是否曾建立持久化、以及是否被 Remediator 清掉。

**命令**：

```bash
ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null | head -40
launchctl print gui/$(id -u) 2>/dev/null | grep -i -B2 -A6 'program =' | head -60
sfltool dumpbtm 2>/dev/null | grep -i -A4 'name:' | head -60
log show --last 24h --predicate 'eventMessage CONTAINS "removed" AND process CONTAINS "XProtect"' | tail -20
```

**失败分支**：`sfltool: command not found` 是旧系统没有 BTM 工具，改查 `backgrounditems.btm`；`launchctl print` 报 `Bad request` 说明域写错（`gui/<uid>` 与 `system` 不能混用）；日志无 `removed` 记录不代表没清除，Remediator 的措辞随版本变化，用 `process CONTAINS "XProtect"` 放宽再筛。

## 常见变体与绕过

### 变体 1：纯 argv 一行式

机制：逻辑只存在于命令行参数，磁盘上没有可扫的脚本文件。检测：`ps` 与统一日志的 argv，长度与编码异常是特征。

### 变体 2：内存映射执行

机制：loader 解密后映射可执行页再跳转，载荷从不落盘。检测：`mprotect`/`mmap` 的 RWX 组合、未签名页执行导致的 `CODESIGNING` 崩溃。

### 变体 3：解释器托管

机制：把逻辑交给 `python3`/`perl`，恶意字节在源码字符串里。检测：解释器进程的父进程异常、命令行含 `-c` 与长字符串。

### 变体 4：加壳 Mach-O

机制：只暴露解压 stub，真实代码与字符串在加密段里。检测：段权限异常（可写可执行段）、入口点与段布局不符常规编译器产物。

### 变体 5：分阶段下载

机制：stage1 只负责拉取，stage2 在内存拼接后执行。检测：短连接出网 + 紧随其后的可执行内存分配。

### 变体 6：dylib 注入

机制：借 `DYLD_INSERT_LIBRARIES` 或 task port 注入宿主，恶意代码在宿主进程内。检测：目标须无 Hardened Runtime 或带 `get-task-allow`，注入后 `dyld` 镜像列表多出非预期路径。

### 变体 7：白利用链

机制：用 `curl`、`osascript`、`installer` 等已签名工具完成动作。检测：父子链与参数组合，例如 `osascript` 直接拉 `curl`。

### 变体 8：持久化迁移到 BTM/SMAppService

机制：放弃 LaunchAgents，改用系统登记接口，减少 plist 痕迹。检测：`sfltool dumpbtm` 与 `backgrounditems.btm` 的时间线。

### 变体 9：借 XPC 转移归属

机制：让事件由另一个已授权进程代发，日志里的发起者不是样本本身。检测：XPC 连接的对端与审计令牌里的 responsible pid。

### 变体 10：延迟与休眠

机制：等一轮扫描结束后再执行，缩短存活窗口。检测：对周期扫描无效，只能降低同窗口命中率；`pmset` 日志里的唤醒模式是旁证。

## 工具与脚本模板

- `defaults` / `plutil` — 读 `XProtect.app` 的 Info.plist 与配置 plist，二进制 plist 用 `plutil -p`。
- `pgrep` / `ps` — 采样扫描器进程，`pgrep -fl XProtect` 比精确名更稳。
- `launchctl` — `print system`、`print gui/<uid>` 看已加载 job，`list` 看退出码。
- `log` / `log show` — 按进程名过滤扫描记录，摘要类事件需要 `--info`。
- `fs_usage` — root 下看文件系统调用，`-f filesys` 过滤，适合抓扫描读取面。
- `opensnoop` — 按进程追踪 open，SIP 全开时可能不可用。
- `eslogger` — EndpointSecurity 客户端，能拿到 exec/mount 等结构化事件。
- `codesign` — 查签名与 entitlements，判断注入目标是否允许调试。
- `spctl` — 判断二进制是否会被 Gatekeeper 放行，与 XProtect 是两道闸门。
- `mdfind` — 按 `kMDItemWhereFroms` 找下载来源，快速定位投放文件。
- `yara` — 需要 Homebrew 安装，用 `XProtect.yara` 对样本做离线复扫。
- `strings` / `otool` — 看 Mach-O 的段、加载命令与可见字符串。
- `pkgutil` — 枚举 XProtect 相关更新包名，建立版本基线。
- `XProCheck` — 第三方只读工具，汇总 XProtect/Remediator 版本与最近扫描结果。

只读巡检脚本（不修改任何状态，只汇总证据）：

```python
#!/usr/bin/env python3
"""xprotect_audit.py - 只读汇总 XProtect 组件版本与最近扫描记录。"""
import glob, os, plistlib, subprocess

APP = "/Library/Apple/System/Library/CoreServices/XProtect.app"
LEGACY = "/System/Library/CoreServices/XProtect.bundle"

def versions():
    for base in (APP, LEGACY):
        info = os.path.join(base, "Contents/Info.plist")
        if os.path.exists(info):
            with open(info, "rb") as fh:
                try:
                    data = plistlib.load(fh)
                except Exception as exc:
                    print(f"[!] {info}: {exc}")
                    continue
            print(f"[+] {base}")
            print(f"    version={data.get('CFBundleShortVersionString')} build={data.get('CFBundleVersion')}")

def scanners():
    macos = os.path.join(APP, "Contents/MacOS")
    names = sorted(os.path.basename(p) for p in glob.glob(macos + "/XProtectRemediator*"))
    print(f"[+] remediator scanners: {len(names)}")
    for n in names[:10]:
        print("    ", n)

def recent_scans():
    try:
        out = subprocess.run(["log", "show", "--last", "2h", "--style", "compact",
                              "--predicate", 'process CONTAINS "XProtectRemediator"'],
                             capture_output=True, text=True, timeout=120).stdout
    except Exception as exc:
        print(f"[!] log show failed: {exc}")
        return
    lines = [ln for ln in out.splitlines() if "scan" in ln.lower()]
    print(f"[+] scan-related log lines: {len(lines)}")
    for ln in lines[-5:]:
        print("    ", ln[:180])

versions()
scanners()
recent_scans()
```

脚本只读 plist、列目录、查日志，不挂载不写盘；`log show` 在日志量大时会较慢，超时已设上限。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `defaults read` 报 `Domain ... does not exist` | `XProtect.app` 路径随版本迁移，旧路径不存在 | `find /Library/Apple /System/Library/CoreServices -name 'XProtect*' -maxdepth 4` |
| `pgrep -f XProtectRemediator` 无输出，但日志有扫描 | 扫描器生命周期极短，采样窗口错过 | 放宽到 `pgrep -fl XProtect` 并连续采样 10 分钟 |
| 样本一执行就消失，YARA 无命中 | 命中的是 Remediator 的家族规则而非 `XProtect.yara` | 查 `process CONTAINS "XProtectRemediator"` 的命中摘要 |
| `fs_usage` 报权限错误 | 需要 root，且部分系统上受 SIP 限制 | `sudo fs_usage -w -f filesys` 或改用 `eslogger` |
| `log show` 看不到 scan completed | 摘要事件是 info 级别，被默认过滤 | 加 `--info`，或改 `--style syslog` 取全字段 |
| `pkgutil --pkg-info` 报 `No receipt` | XProtect 更新不走安装收据 | 改看 plist 与 yara 文件的 mtime |
| 拷贝到另一台机器后行为不同 | 版本窗口不同：旧系统是 MRT 而非 Remediator | 两台都跑一遍版本巡检脚本对照 |
| 内存执行仍被杀 | loader 文件本身被扫，或 RWX 页触发硬化策略 | 换纯 argv 路径做对照，区分「文件被扫」与「内存被查」 |

## 进阶方向

- 用 `XProtect.yara` 对一组已知家族样本做离线复扫，建立「YARA 命中 vs Remediator 命中」的对照表。
- 在 Apple Silicon 上测试 `mmap` 可执行页的边界，确认哪些组合会触发 `CODESIGNING` 崩溃而非被扫。
- 把 `fs_usage` 的读取面导出成路径集合，与 LaunchAgents/LaunchDaemons 的常见位置求交集，得到「最容易被复查的持久化位置」。
- 对比 `sfltool dumpbtm` 与 `backgrounditems.btm` 的字段，弄清 BTM 登记项在清除后还留什么。
- 研究 Config Data 更新的落地方式（plist 替换还是增量），验证「版本号跳跃」能否作为时间锚点。
- 把本文与 `knowledge/misc-macos-tcc-gatekeeper.md` 的检查项合并，做成一份 macOS 主机只读体检脚本。

## 参考来源

- [Protecting against malware in macOS（Apple 平台安全指南）](https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web)（访问于 2026-12-14）
- [在 macOS 中防范恶意软件（中文版同一章节）](https://support.apple.com/zh-cn/guide/security/sec469d47bd8/web)（访问于 2026-12-14）
- [Eclectic Light：XProtect 相关实测文章归档](https://eclecticlight.co/tag/xprotect/)（访问于 2026-12-14）
- [The Art of Mac Malware（taomm.org）](https://taomm.org/)（访问于 2026-12-14）
- [Objective-See 工具列表](https://objective-see.org/tools.html)（访问于 2026-12-14）
- [MITRE ATT&CK T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)（访问于 2026-12-14）
- [MITRE ATT&CK T1547.011 Plist Modification](https://attack.mitre.org/techniques/T1547/011/)（访问于 2026-12-14）
- [Apple 安全更新索引](https://support.apple.com/en-us/100100)（访问于 2026-12-14）
