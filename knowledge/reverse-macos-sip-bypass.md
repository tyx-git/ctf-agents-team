---
title: "CTF Reverse - macOS SIP 绕过"
categories: ["reverse"]
topics:
  - "SIP 保护面与 csrutil 状态位"
  - "封印系统卷与可写旁路"
  - "加固运行时与代码签名约束"
  - "已公开绕过的代际分类"
  - "SIP 与 TCC 的交互面"
signals:
  - "目标要求改 /System 或 /bin 下的文件但写入失败于只读卷"
  - "csrutil status 显示 enabled 且 authenticated-root 为 sealed"
  - "二进制存在 __RESTRICT 段或带 CS_RUNTIME 加固运行时标志"
  - "task_for_pid 返回 KERN_FAILURE 5 而目标确实存在"
  - "kext 加载被拒并提示需要在恢复模式降低安全性"
  - "TCC.db 写入被拒但同目录其他文件可读"
  - "安装器或更新器以 root 身份写入受保护路径"
load_when: "当目标需要写系统路径、注入系统进程或加载内核扩展却被拒绝时加载本文，用于分层判断是 SIP、封印系统卷、签名策略还是 TCC 在生效，并选择对应的验证命令与替代面"
---

# CTF Reverse - macOS SIP 绕过

> **适用版本**：macOS 11 Big Sur (20.x) 至 macOS 15 Sequoia (24.x)、macOS 26 Tahoe；Intel 与 Apple Silicon 的 kext/启动安全路径不同，构建号以 `sw_vers -buildVersion` 为准
> **最后更新**：2026-12-14
> **覆盖**：SIP 的保护范围与状态位判定、封印系统卷（SSV）与可写旁路清单、加固运行时/库校验/`task_for_pid` 约束、已公开绕过的代际分类、SIP 与 TCC 的交互；不覆盖越狱式内核补丁与硬件层利用
> **参考**：Apple Platform Security Guide、apple-oss-distributions 的 xnu 与 Security 源码、MITRE ATT&CK T1548/T1553
> **边界**：与 `knowledge/misc-macos-endpointsecurity.md` 分工——该文讲 EndpointSecurity 客户端与系统扩展的授权、ES 事件模型；本文只讲「为什么写不进系统、能写哪、检测看什么」，不重复 ES 的开发与授权步骤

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

SIP 相关的失败一定先分层：是「卷只读」（SSV）、是「路径被 restricted 标记」（SIP 策略）、是「二进制禁止注入」（签名/加固运行时）、还是「进程拿不到 task port」。四个层次对应完全不同的命令，混在一起会把「不能写」误判成「SIP 关不掉」。

| 观测 | 含义 | 下一步 |
| --- | --- | --- |
| `csrutil status` 输出 `System Integrity Protection status: enabled` | 总开关开启，仍要看子 flag（`allow-task-for-pid` 等） | 逐条读 `csrutil status` 的 flag 列表 |
| `csrutil authenticated-root status` 显示 `sealed` | 系统卷被封印，`/System` 是只读快照 | 任何「改 /System」的方案直接作废，转可写旁路 |
| `mount \| grep ' / '` 出现 `read-only` 与 `sealed` | 根卷只读，写入只落在数据卷同名路径 | `ls -ld /System/Volumes/Data/System/...` 核实真实落点 |
| `ls -lO /System/Library/CoreServices` 带 `restricted` | 该路径被 SIP 策略标记，即使 root 也不能改 | 记录标记，判断是否只能走 Apple 签名通道 |
| `otool -l <bin> \| grep -A1 __RESTRICT` 命中 | 二进制自带 `__RESTRICT` 段，dyld 会忽略 `DYLD_*` | 放弃注入，改看其加载的第三方插件目录 |
| `codesign -dvvv <bin>` 出现 `flags=0x10000(runtime)` | 加固运行时，注入库需同 teamID 且通过库校验 | 检查 `CS_REQUIRE_LV`，非自家签名基本没戏 |
| `spctl --assess --type execute -vv <app>` 报 `rejected` | Gatekeeper 评估不过（未签名/未公证） | 结合 `xattr -l` 看 quarantine 属性 |
| `sysctl -n hw.optional.arm64` 为 1 | Apple Silicon，kext 需在恢复模式降低启动安全性 | 走用户态路线，别在 kext 上耗时间 |
| `ls -ld /usr/local` 可写而 `/usr/bin` 是 `restricted` | 典型的可写旁路位置，常被安装器当作落脚点 | 检查该目录下的 LaunchDaemon/插件是否被加载 |
| `kmutil showloaded` 数量与基线差异大 | 有第三方 kext 已加载，说明签权链路曾被放行 | 记录 bundle id，作为持久化证据 |

Triage 顺序建议：先 `csrutil status` 与 `csrutil authenticated-root status`，再对目标路径跑 `ls -lO`，最后对目标二进制跑 `codesign -dvvv`。三步就能排除掉 80% 的错误方向。

## 核心知识点

### SIP 的保护面与状态位

SIP 自 OS X 10.11 引入，现在由 `csr_get_active_config()`（头文件 `<sys/csr.h>`）暴露一组位掩码，`csrutil status` 只是它的可读视图。工程上要记住的保护面：

- 文件系统：`/System`、`/bin`、`/sbin`、`/usr`（`/usr/local` 除外），以及 `/System/Library` 下的 kext 与私有框架。
- 进程：对平台二进制与受保护进程的 `task_for_pid`；`dtrace` 对受保护进程的 attach；`pid_for_task` 一类调试原语。
- 配置：部分 NVRAM 变量、kext 加载策略、启动盘选择。
- 注意 `/etc`、`/private/etc`、`/Library`、`/usr/local`、`~/Library` 不在 SIP 文件保护范围内（受其他机制约束，例如 TCC 与文件权限），这是最常见的误判点。

```bash
csrutil status                      # 总状态 + 各 flag
csrutil authenticated-root status   # 系统卷是否封印
sysctl -n security.mac.sandbox.sentinel 2>/dev/null   # 部分版本可读，读不到属正常
```

代码里判断要调用 `csr_check(CSR_ALLOW_TASK_FOR_PID)` 这类接口而不是解析命令输出：命令输出在本地化环境与未来版本里都可能变。

### 封印系统卷与可写旁路清单

macOS 11 起系统卷是 APFS 快照 + 哈希封印，`/System` 的写入在内核层被拒，用户态拿到的错误常是 `EROFS` 或 `EPERM`。这层与 SIP 是**两个独立开关**：`csrutil disable` 之后 `authenticated-root` 仍可能封印，需要单独 `csrutil authenticated-root disable` 才能在恢复模式里重封。

可写旁路（按可利用度排序）：

1. `/usr/local` 及其子目录：不受 SIP 保护，安装器与包管理器常用，常驻 `LaunchDaemon` 也常指向这里。
2. `/Library/LaunchDaemons`、`/Library/LaunchAgents`、`/Library/PrivilegedHelperTools`：root 可写，是持久化的首选落点。
3. `~/Library`：用户级 LaunchAgent、偏好设置、插件目录，无需 root。
4. `/private/var` 的部分子目录（`/var/tmp`、`/private/var/root`）：可写但审计痕迹重。
5. 应用自身的插件/脚本目录（`*.app/Contents/Resources`、`PlugIns`）：受签名完整性约束，改了会破坏签名。

关键是「路径可写 ≠ 会被加载」：第三方 kext 目录、`/Library/Extensions` 在 Apple Silicon 上还需要用户显式同意与重启，静态可写但动态不被接受。

### 签名、加固运行时与加载约束

写进可写路径之后，真正的门槛是加载策略：

- `__RESTRICT` 段与 `CS_RESTRICT` 标志：dyld 对该镜像忽略 `DYLD_INSERT_LIBRARIES`、`DYLD_FRAMEWORK_PATH` 等环境变量。
- 加固运行时（`CS_RUNTIME`，`codesign -dvvv` 里显示为 `runtime`）：启用库校验（`CS_REQUIRE_LV`）后，只能加载同 teamID 或 Apple 签名的库；`DYLD_*` 注入基本失效。
- 平台二进制（`flags=0x80000(platform)`）：由 Apple 直接签名，改动即失效，`task_for_pid` 与 dtrace 都受限。
- kext：需要 Developer ID + notarization + 用户同意；Apple Silicon 还需在恢复模式降低启动安全性（`bputil`/启动安全策略），且改动会触发「降低安全性」提示。
- `get-task-allow` entitlement：带它的进程可被调试器 attach，是「能不能 `task_for_pid`」的直接判据。

```bash
codesign -dvvv --entitlements :- /Applications/Foo.app/Contents/MacOS/Foo 2>&1 | head -30
otool -l /Applications/Foo.app/Contents/MacOS/Foo | grep -A3 -E 'LC_SEGMENT_64|LC_BUILD_VERSION'
xattr -l /Applications/Foo.app    # com.apple.quarantine 是否存在
```

### 已公开绕过的代际分类

公开绕过不是一个清单，而是按「苹果用什么修」分代。理解分代比记名字有用：

- 第一代：直接改系统文件（10.11 之前）。修复方式就是 SIP 本身。
- 第二代：SIP 只保护部分路径 → 攻击者转向 `DYLD_*` 注入平台进程。修复方式：平台二进制忽略 `DYLD_*`、加固运行时普及。
- 第三代：`task_for_pid` 与调试原语 → 转向「有合法写权限的系统进程」。修复方式：把系统服务逐个收紧为 XPC + 校验调用方。
- 第四代：把「合法写」包装成用户可见的授权流程，伪造授权弹窗的归属进程（TCC 面）。修复方式：弹窗归属校验、按版本修补责任进程判定。
- 第五代（当前）：不再试图关 SIP，而是找「不需要系统写权限就能达成目标」的面（用户级持久化、配置劫持、应用内加载）。

写 writeup 时要写清「本文所述属于第几代、在哪一版被修」，否则结论无法复现。任何具体漏洞编号都不要凭记忆写，宁可留空。

### 与 TCC 的交互

TCC 数据库有两份：用户级 `~/Library/Application Support/com.apple.TCC/TCC.db` 与系统级 `/Library/Application Support/com.apple.TCC/TCC.db`。系统级那份受 SIP 保护，用户级那份受「完全磁盘访问」保护——于是出现循环依赖：想改 TCC 就要先有完全磁盘访问。

- 判定：`tccutil reset All <bundle-id>` 可重置；读取需要 FDA；写入基本要靠「被授权的进程代写」。
- 绕过类型：伪造授权弹窗的归属（让用户以为在授权 A，实际授权 B）；利用已授权的系统进程代写库；利用签名相同的 helper 继承授权。
- 修复方向：弹窗归属校验、按 bundle id + 签名双因子判定、责任进程（responsible process）重算。苹果按版本修，不集中发公告，所以要按 `sw_vers` 标注。

结论表述建议：「在 15.x 上该 TCC 弹窗伪造路径已被修，残留面是旧版本与未更新的第三方 app」，而不是「TCC 可以绕过」。

### 时效性：当前版本窗口与失效分层

- 依赖：SIP（10.11+）、SSV（11+）、加固运行时（10.14.4+ 普及）、BTM（15+）。这些是版本门槛，不是可选开关。
- 当前状态：`csrutil disable` —— **可用但代价极高**（恢复模式、Apple Silicon 需降级启动安全、部分企业策略会记录并告警）；改 `/System` —— **已失效**；`DYLD_*` 注入平台二进制 —— **已失效**；`task_for_pid` 系统进程 —— **已失效**（除非 SIP 关或目标带 `get-task-allow`）；用户级持久化与配置劫持 —— **可用**，不依赖 SIP 状态。
- 失效原因：SSV 把 `/System` 变成只读封印卷；平台二进制签名使注入失效；加固运行时把库校验变成默认；BTM 让新增后台项在系统设置里可见。
- 近 24 个月（2024–2026）变化：Sequoia 15 把「降低安全性」流程显式化并在 UI 上提示，BTM 与登录项合并展示；Tahoe 延续收紧「系统进程代写」路径；`csrutil` 的降级位随版本增减（以 `csrutil status` 实际输出与 `<sys/csr.h>` 为准，不要照抄旧博客的 flag 列表）。

## 攻击链与解题流程

### Step 1：判定 SIP 与系统卷状态

**目的**：确定四层里的前两层（SIP 策略 / 卷只读），避免在只读卷上做无意义的写入尝试。

**命令**：

```bash
csrutil status
csrutil authenticated-root status
mount | grep -E ' / | /System/Volumes/Data '
```

**失败分支**：`csrutil` 不存在或输出被裁剪 → 该环境可能是恢复模式/受限容器，改读 `sysctl security.mac.sandbox` 与 `ls -lO` 推断；`authenticated-root` 显示 `sealed` 但目标是写 `/Library` → 说明与 SIP 无关，直接跳 Step 2 看路径标记。

### Step 2：枚举目标路径的标记与真实落点

**目的**：区分「路径被 restricted」与「卷只读」，并确认写入实际落在数据卷的哪个位置。

**命令**：

```bash
ls -lOd /System/Library/CoreServices /bin/ls /usr/local /Library/LaunchDaemons
ls -ld /System/Volumes/Data/System/Library/CoreServices 2>/dev/null
findmnt -T /System 2>/dev/null || mount | grep -i sealed
```

**失败分支**：`ls -lO` 里看不到 `restricted`（有些版本只在 `-O` 下显示且需要读权限）→ 用 `stat -f '%Sf %Sp %Su' <path>` 交叉验证；`/System/Volumes/Data/...` 不存在 → 该系统卷布局不是 APFS 组，退回按 `df -h` 判断挂载点。

### Step 3：判断目标进程的签名与加固属性

**目的**：确认能否注入、能否 `task_for_pid`、能否替换依赖库，这三件事由签名标志决定而不是由 SIP 决定。

**命令**：

```bash
codesign -dvvv --entitlements :- /path/to/target 2>&1 | grep -E 'flags|TeamIdentifier|Authority|get-task-allow'
otool -l /path/to/target | grep -c __RESTRICT
spctl --assess --type execute -vv /path/to/target
```

**失败分支**：`codesign` 报 `code object is not signed at all` → 未签名二进制没有库校验，但会被 Gatekeeper 拦（转看 quarantine）；`flags` 里同时出现 `runtime` 与 `restrict` → 注入路线彻底关闭，改走「目标加载的插件目录」而非「注入目标进程」。

### Step 4：找「合法写路径」候选

**目的**：把「绕过 SIP」降级为「借一个本来就允许写的系统组件」，这是当前仍然有效的主路线。

**命令**：

```bash
sudo launchctl print system | grep -E 'program = ' | grep -E '/usr/local|/Library|/private/var' | sort -u
sudo find /Library/LaunchDaemons /Library/PrivilegedHelperTools -maxdepth 1 -perm -o+w -ls 2>/dev/null
log show --last 30m --predicate 'eventMessage CONTAINS "postinstall"' --info | tail -20
```

**失败分支**：候选服务的 program 都在 `/System` 下 → 它们被签名保护，改不动；`find` 无 world-writable 结果 → 权限面干净，转 Step 5 只做验证与取证，不要强推。

### Step 5：验证与取证，不实改系统卷

**目的**：在实验机上验证「写入会失败在哪一层」，并留下可复核证据；这一步的产出是结论而不是破坏。

**命令**：

```bash
sudo fs_usage -w -f filesys -e /System | head -20    # 观察写入被谁拒绝
sudo log show --last 5m --predicate 'subsystem == "com.apple.security"' --info | tail -20
ls -la /System/Volumes/Data/usr/local 2>/dev/null    # 确认旁路目录状态
```

**失败分支**：`fs_usage` 没有拒绝记录 → 写入在更早的 `open()` 就被拒（权限位而非卷），回到 Step 2；`log show` 无相关子系统 → 用 `--predicate 'process == "kernel"'` 看内核拒绝原因，再决定是否值得继续。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价与检测面 |
| --- | --- | --- | --- |
| `csrutil disable`（恢复模式） | 有物理/恢复模式访问权 | 不是绕过，是关闭保护 | Apple Silicon 需降级启动安全；企业策略会记录 |
| `csrutil authenticated-root disable` + 重封 | 需先关 SIP，再 `bless` 创建新快照 | 改的是卷封印而不是策略 | 重封后哈希变化可被完整性监控发现 |
| 第三方 root 进程 `DYLD_INSERT_LIBRARIES` | 目标未启用加固运行时/库校验 | 对平台二进制完全无效 | 环境变量在进程环境里可见，易被采集 |
| `task_for_pid` + SIP off | 目标带 `get-task-allow` 或 SIP 关闭 | 直接拿 task port 做内存读写 | 需 root；`TracerPid` 与 ES 事件可见 |
| kext 加载 | Developer ID + 公证 + 用户同意 | 内核态，能力最强 | Apple Silicon 需降低启动安全并重启 |
| `/Library/LaunchDaemons` 持久化 | root 可写，不受 SIP 保护 | 完全不碰系统卷 | BTM 提示 + `launchctl` 记录 |
| TCC 弹窗归属伪造 | 目标版本存在归属校验缺陷 | 不写系统文件，改授权记录 | 按版本修补，跨版本不可移植 |
| 安装器/更新器的 root 写原语 | 存在以 root 运行且参数可控的安装器 | 借合法签名的写权限 | 安装日志与进程树留痕 |
| 数据卷同名路径覆盖 | 应用按搜索路径加载资源 | 不碰 `/System` 本体 | 需要目标使用可写搜索路径 |
| `spctl --master-disable` | 仅关闭 Gatekeeper | 与 SIP 无关，别混为一谈 | 系统设置里状态可见，属高噪声操作 |

选型建议：CTF 环境里 `csrutil disable` 常常是允许的（虚拟机快照），此时不要浪费时间做「绕过」；真实评估里唯一稳的路线是用户级持久化 + 配置劫持，因为它是设计上允许的写入。

## 工具与脚本模板

1. `csrutil`：`status`、`authenticated-root status`、`disable`（恢复模式）；只读判断优先用它而不是猜。
2. `ls -lO`：`-O` 显示 BSD 文件标志，`restricted` 是 SIP 标记的直接证据；配合 `-d` 看目录本身。
3. `stat -f '%Sf %Sp %Su %Sg'`：不依赖 `ls` 输出格式取 flags/权限/属主，脚本里更稳。
4. `mount` / `df -h`：确认根卷 `read-only, sealed`，以及数据卷挂载点。
5. `diskutil apfs list`：看 APFS 卷组与快照，判断 SSV 结构。
6. `codesign`：`-dvvv` 看 flags/Authority/TeamIdentifier、`--entitlements :-` 导出 entitlement、`-r-` 打印 designated requirement。
7. `otool -l`：定位 `__RESTRICT` 段与 `LC_BUILD_VERSION`，判断部署目标与限制。
8. `spctl`：`--assess --type execute -vv` 做 Gatekeeper 评估，`--status` 看总开关。
9. `syspolicy_check distribution <pkg>`：检查安装包的分发签名与公证状态，比 `spctl` 更适合 pkg。
10. `kmutil`：`showloaded` 列出已加载 kext、`load -p <path>` 尝试加载（需权限），用于验证 kext 面是否放开。
11. `bputil`：Apple Silicon 上查看/调整启动安全策略（需恢复模式），判断 kext 路线是否可能。
12. `fs_usage`：`-w -f filesys -e <path>` 观察特定路径的写入与拒绝，是判断「哪一层拒绝」的最快手段。
13. `log`：`show --last 5m --predicate 'subsystem == "com.apple.security"' --info`，与 `fs_usage` 互补。

下面脚本解析 Mach-O 头部，判断目标是否带 `__RESTRICT` 段以及是否有代码签名，用来替代「背 `otool` 输出」：

```python
#!/usr/bin/env python3
"""Mach-O 体检：判定 __RESTRICT 段与 LC_CODE_SIGNATURE，评估 DYLD 注入面。只读文件。"""
import struct
import sys
from pathlib import Path

MH_MAGIC, MH_MAGIC_64 = 0xFEEDFACE, 0xFEEDFACF
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
LC_SEGMENT, LC_SEGMENT_64, LC_CODE_SIGNATURE = 0x1, 0x19, 0x1D

def thin_slice(blob: bytes) -> bytes:
    """胖二进制取第一个架构切片；非胖二进制原样返回。"""
    if len(blob) < 8:
        return blob
    if struct.unpack(">I", blob[:4])[0] in (FAT_MAGIC, FAT_MAGIC_64):
        offset = struct.unpack(">I", blob[16:20])[0]
        size = struct.unpack(">I", blob[20:24])[0]
        return blob[offset:offset + size]
    return blob

def scan(path: Path) -> None:
    blob = thin_slice(path.read_bytes()[: 1 << 26])
    if len(blob) < 32:
        print(f"{path}: 文件过短，跳过")
        return
    magic = struct.unpack("<I", blob[:4])[0]
    if magic not in (MH_MAGIC, MH_MAGIC_64):
        print(f"{path}: 非 Mach-O (magic={magic:#x})")
        return
    is64 = magic == MH_MAGIC_64
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    cursor = 32 if is64 else 28
    restrict = False
    signed = False
    for _ in range(ncmds):
        if cursor + 8 > len(blob):
            break
        cmd, size = struct.unpack_from("<II", blob, cursor)
        if size < 8:                       # 损坏的 load command，防死循环
            break
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            name = blob[cursor + 8 : cursor + 24].split(b"\0")[0]
            restrict = restrict or name == b"__RESTRICT"
        elif cmd == LC_CODE_SIGNATURE:
            signed = True
        cursor += size
    print(f"{path}\n  arch={'64' if is64 else '32'} ncmds={ncmds} "
          f"__RESTRICT={restrict} LC_CODE_SIGNATURE={signed}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python3 macho_flags.py <binary> [binary ...]")
        raise SystemExit(0)
    for arg in sys.argv[1:]:
        scan(Path(arg))
```

判读：`__RESTRICT=True` 时 `DYLD_INSERT_LIBRARIES` 对该镜像无效；`LC_CODE_SIGNATURE=False` 说明未签名，Gatekeeper 会拦但库校验不存在——这两条结论必须分开写。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `csrutil status` 为 enabled 但文件确实写成功 | 写的是数据卷同名路径，不是系统卷本体 | `ls -ld /System/Volumes/Data<path>` 看落点与 inode |
| 设置了 `DYLD_INSERT_LIBRARIES` 但目标无变化 | 目标带 `__RESTRICT` 或平台签名 | 跑本文脚本看 `__RESTRICT`，再 `codesign -dvvv` 看 flags |
| `task_for_pid` 返回 5 而进程存在 | SIP 开启且目标无 `get-task-allow` | `codesign -d --entitlements :-` 查 entitlement |
| kext 加载报 `EPERM`/`not permitted` | 未降级启动安全，或未在系统设置里允许 | `bputil -d`（Apple Silicon）与 `kmutil showloaded` 核对 |
| `codesign --verify` 通过但系统拒绝加载 | 缺公证或 Gatekeeper 评估失败 | `spctl --assess --type execute -vv` 看 source 字段 |
| `bless` 重封失败 | SIP 或 authenticated-root 仍开着 | `csrutil status` 与 `csrutil authenticated-root status` 各查一次 |
| 写 TCC.db 报 `Operation not permitted` | 系统库被 SIP 保护，进程无完全磁盘访问 | `ls -lO` 看 restricted，`tccutil reset` 反向验证可写性 |
| `launchctl bootstrap` 报 `Input/output error` | plist 属主/权限不对（需 root:wheel 0644） | `ls -l` 核对属主，`plutil -lint` 校验 plist 语法 |
| 改了 `/System` 下文件后行为不变但文件看起来变了 | 改动落在快照的数据层，重启后回滚 | `diskutil apfs listSnapshots /` 看快照 |

## 进阶方向

- Sequoia 15 之后 BTM 与「登录项」合并展示，新增后台项是否在「首次运行前」就提示——**未验证**，需要在 15.x 上做对照实验。
- Tahoe 26 的启动安全策略对 `bputil` 档位的语义是否有调整——**未验证**，以 `bputil --help` 与恢复模式 UI 为准。
- 责任进程（responsible process）重算规则在 15/26 上对 TCC 授权继承的影响——**未验证**，需构造 helper 代调用场景实测。
- SSV 重封后 `bless` 生成的快照哈希是否被 `tmutil`/完整性监控采集——**未验证**。
- 企业环境里 MDM 下发的 SIP 状态基线与本地 `csrutil` 输出的一致性检查，适合做检测工程而非绕过。

## 参考来源

- [Disabling and Enabling System Integrity Protection - Apple Developer](https://developer.apple.com/documentation/security/disabling_and_enabling_system_integrity_protection) （访问于 2026-12-14）
- [Apple Platform Security Guide](https://support.apple.com/guide/security/welcome/web) （访问于 2026-12-14）
- [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) （访问于 2026-12-14）
- [apple-oss-distributions/Security](https://github.com/apple-oss-distributions/Security) （访问于 2026-12-14）
- [MITRE ATT&CK T1548 - Abuse Elevation Control Mechanism](https://attack.mitre.org/techniques/T1548/) （访问于 2026-12-14）
- [MITRE ATT&CK T1553 - Subvert Trust Controls](https://attack.mitre.org/techniques/T1553/) （访问于 2026-12-14）
- [The Eclectic Light Company - macOS 内部机制与 SSV 分析](https://eclecticlight.co/) （访问于 2026-12-14）
