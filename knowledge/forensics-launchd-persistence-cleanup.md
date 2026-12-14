---
title: "CTF Forensics - launchd 持久化痕迹删除"
categories: ["forensics"]
topics:
  - "五类 launchd 落点与 launchd 运行时命名空间的不一致"
  - "BTM 存储格式与删 plist 后的 ghost 条目"
  - "disabled 列表与 overrides 残留的 label 证据"
  - "安装回执、install.log 对删除动作的补位"
  - "EndpointSecurity BTM 事件与 Sequoia 后的审批语义"
signals:
  - "launchctl print system 里仍有服务，但其 plist 路径在磁盘上不存在"
  - "sfltool dumpbtm 中出现 item not found 或 executable 路径缺失的条目"
  - "/var/db/com.apple.xpc.launchd/disabled.*.plist 里残留目标 label"
  - "BackgroundItems-v*.btm 的 birthtime 远晚于系统安装时间"
  - "/var/log/install.log 有包安装记录，但对应 /Library/LaunchDaemons 下无 plist"
  - "pkgutil --files 列出的 plist 在磁盘上已消失"
  - "unified log 中 com.apple.xpc.launchd 有 load 记录但无对应 unload 记录"
load_when: "目标出现上述信号、需要判断持久化项是被 bootout、删 plist 还是整库重置清理，或需要用 BTM/disabled/安装回执补齐被删条目时加载本文"
---

# CTF Forensics - launchd 持久化痕迹删除
> **适用版本**：macOS 13 Ventura – macOS 27 Golden Gate；BTM 文件版本号（`BackgroundItems-v*.btm`）随系统递增，15.2 上观测到 v13，务必以现场文件名为准
> **最后更新**：2026-12-14
> **覆盖**：launchd 五类落点、运行时与磁盘状态三处不一致、BTM 与 `sfltool` 原语、disabled 列表残留、安装回执补位、ES BTM 事件
> **参考**：文末「参考来源」；`sfltool` 与 BTM 内部结构的版本差异标「以版本窗口为准」
> **边界**：ES 客户端的事件订阅与盲区见 `knowledge/misc-macos-endpointsecurity.md`；macOS 通用时间线构建见 `knowledge/forensics-macos.md`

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
| 1 | `launchctl print system` 里服务的 `path` 指向一个已不存在的 plist | 只 `bootout` 了没删文件，或删了文件但服务仍在内存命名空间里存活 |
| 2 | `sfltool dumpbtm` 出现 `item not found` / 可执行文件路径缺失的条目 | BTM 记录还在但落地文件被删：属于「删一半」的典型形态 |
| 3 | `disabled.*.plist` 里出现某个 label，但磁盘上找不到同名 plist | label 名字本身就是「曾经存在过」的直接证据 |
| 4 | BTM 文件 birthtime 晚于系统安装时间，体积明显偏小 | 被 `sfltool resetbtm` 或整体删除后重建 |
| 5 | `/var/log/install.log` 有该包的安装记录，`/Library/LaunchDaemons` 下却没有 plist | 安装回执与落地文件矛盾，指向事后删除 |
| 6 | `pkgutil --files <pkgid>` 列出的 plist 路径在磁盘上不存在 | 包管理器视角的「应有文件」清单被违反 |
| 7 | unified log 中 `com.apple.xpc.launchd` 有 load 记录、之后无 unload 记录 | 文件被原地删除，服务未正常卸载，重启后才消失 |
| 8 | plist 的 birthtime 与 mtime 相差极大，且 mtime 早于 birthtime | 文件是从别处复制或恢复的，不是原地创建 |
| 9 | `/Library/LaunchDaemons` 下有条目属主/权限不是 `root:wheel 644` | 人为投放后没修正元数据，launchd 会拒绝加载并记一条警告 |
| 10 | 登录项 UI 里有条目，但 BTM 对应 URL 指向的 app 已被删除 | 用户可见的「幽灵条目」，最容易被忽视的一类存证 |

判读顺序：**磁盘 → 运行时 → BTM → disabled 列表 → 安装回执**。五个面互为独立记录，任何两个面之间出现「一个有、一个无」，就是缺口的位置。千万不要只看磁盘目录就下结论。

## 核心知识点

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| macOS 10.9–12 | 状态在 `/var/db/com.apple.xpc.launchd/`，早期还有 `overrides.plist` | 老镜像里仍能看到 `overrides.plist` 形态，判据要兼容 |
| macOS 13 Ventura | BTM 引入，`BackgroundItems-v7/v8.btm` 统一记录登录项与后台项；ES 增加 `btm_launch_item_add/remove` | 13 起「删 plist」与「删 BTM 条目」变成两件事 |
| macOS 14 Sonoma | 设置里的「登录项与扩展」覆盖更全，BTM 记录与 UI 联动 | ghost 条目开始在 UI 里可见，隐蔽性下降 |
| macOS 15 Sequoia | 登录项与扩展的审批更严；BTM 文件版本升到两位数（15.2 观测 v13） | 新式 `SMAppService` 注册项需要用户批准，攻击链前置条件变多 |
| macOS 15.x | `sfltool resetbtm` 仍可用（需 root），可整体清空 BTM | 一条命令抹掉全部 BTM，代价是文件被重建、birthtime 变新 |
| macOS 26 Tahoe / 27 Golden Gate | BTM 版本号与内部字段继续演进 | 现状：字段断言必须现场解析，不能背格式 |
| SIP | `/System/Library/LaunchDaemons` 不可改；`/Library/LaunchDaemons` 不受 SIP 但需 root | 改系统级落点必须关 SIP，留痕明显 |

结论：**2026 年「删 plist」已经不足以隐藏持久化**。BTM 是独立存储、安装回执是独立存储、unified log 是第三条线，三条线至少要同时处理才谈得上干净，而 `sfltool resetbtm` 又会把 BTM 文件重建痕迹留在原地。

### 五类落点与三个「状态面」

| 落点 | 路径 | 加载域 | 备注 |
|---|---|---|---|
| 系统守护进程 | `/System/Library/LaunchDaemons/` | system | SIP 保护，正常不可写 |
| 全局守护进程 | `/Library/LaunchDaemons/` | system | root 投放主战场，需 `root:wheel 644` |
| 全局代理 | `/Library/LaunchAgents/` | gui/<uid> | 用户登录后加载，适合无 root 场景 |
| 用户代理 | `~/Library/LaunchAgents/` | gui/<uid> | 无需 root，最常用的用户级持久化 |
| 特权 helper | `/Library/PrivilegedHelperTools/` + 同名 plist | system | `SMJobBless` 形态，plist 与二进制分离 |

三个状态面必须分开看：

1. **磁盘面**：plist 文件是否存在、元数据是否合法；
2. **运行时面**：`launchctl print` / `launchctl list` 里是否注册、`pid` 与 `last exit status`；
3. **登记面**：BTM（`BackgroundItems-v*.btm`）、`disabled.*.plist`、安装回执。

删除动作只能一次性命中其中一个面。最常见的错误是「删了磁盘、忘了运行时」——服务在本次 boot 内继续运行，直到重启才消失，而重启本身又会写一条新的启动记录。

### BTM：删 plist 删不掉的登记表

BTM 的落盘位置与访问方式：

```bash
ls -la /private/var/db/com.apple.backgroundtaskmanagement/
sudo sfltool dumpbtm | head -40
```

| 组成 | 含义 | 取证价值 |
|---|---|---|
| `BackgroundItems-v<NN>.btm` | 主存储，版本号与系统绑定 | 条目含 uuid、名称、开发者、类型、URL、可执行路径、启用状态 |
| `backgroundtaskmanagementd` | 守护进程，负责对账 | 对账时机决定 ghost 条目能存活多久 |
| `sfltool dumpbtm` | 只读导出（需 root） | 最直接的判读入口 |
| `sfltool resetbtm` | 整体重置 | 一条命令清空，代价是文件重建 |

关键行为：**删除 plist 后 BTM 条目不会立刻消失**。`backgroundtaskmanagementd` 会在下一次对账时把条目标成「找不到」，但通常仍保留记录与 URL；UI 与 `dumpbtm` 里表现为「条目存在、目标缺失」。这正好是取证方要的：既证明「曾经注册过」，也证明「后来被删了」。

更狠的原语是 `sfltool resetbtm`：整库重建，ghost 条目全没。此时唯一判据是**文件本身的 birthtime 与体积**——干净机器上 BTM 文件随系统安装生成、条目数随使用增长；被 reset 过的文件 birthtime 会很新、体积很小，且与 `last modified` 字段整体对不上。

### disabled 列表与 overrides：label 名字就是证据

launchd 把「被禁用」的状态单独存起来，而不是写在 plist 里：

```bash
ls -la /var/db/com.apple.xpc.launchd/
plutil -p /var/db/com.apple.xpc.launchd/disabled.501.plist 2>/dev/null | head -20
launchctl print-disabled system
launchctl print-disabled gui/501
```

| 文件 | 作用域 | 取证含义 |
|---|---|---|
| `disabled.<uid>.plist` | 某个用户域 | 键是 label，值是布尔：true 表示被禁用 |
| `disabled.plist`（系统域，命名随版本） | system | 系统级禁用清单 |
| 早期 `overrides.plist` | 全局限定 | 老系统上等价物，迁移后可能残留 |

这一层的价值在于**它是 label 级的**：即使 plist 被删、二进制被删、BTM 被 reset，只要这条 label 曾经被 `launchctl disable` 过，它的名字就还留在字典键里。攻击者要清干净，必须同时清掉 disabled 列表——而清掉这个文件本身又是一次文件系统动作。

同理，`launchctl print-disabled` 会把当前内存里的禁用集合打出来，与磁盘文件对照能发现「文件被改但内存未同步」的时间差窗口。

### 安装回执与 install.log：包管理器视角的「应有文件」

包安装是持久化投放的常见载体，它留下了两套独立记录：

```bash
pkgutil --pkgs | head
pkgutil --files com.example.pkgid | grep -i launch
lsbom /var/db/receipts/com.example.pkgid.bom | head
head -40 /var/log/install.log
```

| 记录 | 位置 | 特性 |
|---|---|---|
| 包清单 | `pkgutil --pkgs` | 列出已安装包 id，`--files` 列出包内文件路径 |
| BOM | `/var/db/receipts/<pkgid>.bom` | 二进制清单，`lsbom` 可读，包含路径与校验 |
| 回执 plist | `/var/db/receipts/<pkgid>.plist` | 含 `install-time` 等字段 |
| 安装日志 | `/var/log/install.log` | **纯文本、不走 unified log**，清日志时最容易被漏掉 |

这就是判据的来源：`pkgutil --files` 说「这个包应该有一个 plist 在 `/Library/LaunchDaemons/`」，而磁盘上没有——矛盾成立。删掉 receipt 也没用，`install.log` 里的 `PackageKit` 记录是另一套；两套都删，还会在文件系统元数据上留下批量删除的痕迹。

### Sequoia 之后：BTM 的审批语义改变了前置条件

macOS 13 起 BTM 是「记录者」，15 起更像「把关者」：

1. 新式 `SMAppService` 注册的后台项需要用户在「登录项与扩展」里批准，未批准的项**不加载**；
2. 传统 `/Library/LaunchDaemons` 下的 root 拥有 plist 仍是既成加载路径，但会出现在 BTM 记录里；
3. 未签名或签名与 BTM 记录不一致的项会被标记，UI 上显示为「来自未识别的开发者」。

对攻击方意味着：想「既加载又不留登记」几乎不可能，只能选择「加载后清理登记」，而清理动作本身会被 ES 的 `btm_launch_item_remove` 捕获（前提是客户端订阅了该事件类型）。对取证方意味着：**BTM 的 remove 事件比 add 事件更值得关注**——正常用户很少主动移除后台项，成批 remove 是清理行为的强信号。

## 攻击链与解题流程

### Step 1 枚举磁盘落点与元数据合法性

**目的**：先拿到「现在有什么」，并识别元数据异常——不合法的 plist 是投放失败或匆忙清理的产物。

**命令**：

```bash
for d in /Library/LaunchDaemons /Library/LaunchAgents "$HOME/Library/LaunchAgents" /Library/PrivilegedHelperTools; do
  echo "== $d"; ls -la "$d" 2>/dev/null
done
find /Library/LaunchDaemons -name '*.plist' -exec stat -f "%Su:%Sg %Sp %SB %N" {} \; 2>/dev/null
```

**失败分支**：目录存在但 `ls` 报权限不足，说明当前用户不是 root 且没有 FDA，改用 `sudo` 或直接对镜像做离线分析。若目录为空但系统行为正常，说明持久化在别处（用户代理或 SMAppService），转 Step 2 查运行时。

### Step 2 读运行时命名空间，找「内存有、磁盘无」

**目的**：launchd 的内存状态与磁盘状态会短暂分叉，这个分叉就是删除动作的时间窗。

**命令**：

```bash
sudo launchctl print system 2>/dev/null | grep -E '^\s+(path|program|state|pid) ' | head -40
launchctl list | head -20
sudo launchctl dumpstate 2>/dev/null | grep -A2 'path = /Library/LaunchDaemons' | head -40
```

**失败分支**：`launchctl print system` 需要 root，普通用户会报 `Operation not permitted`；此时用 `launchctl list`（用户域）与 `launchctl print gui/$(id -u)` 替代。若 `dumpstate` 输出被截断，改用 `launchctl print system/<label>` 逐个查。

### Step 3 读 BTM，做「登记 vs 落地」对账

**目的**：把删除动作定位到「登记还在、文件没了」这一格，这是本条最硬的判据。

**命令**：

```bash
ls -la /private/var/db/com.apple.backgroundtaskmanagement/
sudo sfltool dumpbtm > /tmp/btm.txt 2>/dev/null
grep -n -iE 'item not found|does not exist|missing' /tmp/btm.txt | head
grep -n '/Library/LaunchDaemons' /tmp/btm.txt | head
```

**失败分支**：`sfltool` 在部分版本上对非 root 静默失败或输出为空，改用 objective-see 的 `DumpBTM` 直接解析 `.btm` 文件；若连文件都读不到（SIP 或权限），退到 Step 4 用安装回执与 disabled 列表补位，并明确标注「BTM 不可读」。

### Step 4 用 disabled 列表与安装回执补 label

**目的**：即使 BTM 被 reset、plist 被删，label 名字与包清单仍能证明「这个东西存在过」。

**命令**：

```bash
ls -la /var/db/com.apple.xpc.launchd/
plutil -p /var/db/com.apple.xpc.launchd/disabled.$(id -u).plist 2>/dev/null
sudo launchctl print-disabled system 2>/dev/null | head -20
pkgutil --pkgs | while read -r p; do pkgutil --files "$p" 2>/dev/null | grep -q 'LaunchDaemons' && echo "$p"; done
grep -i 'launchdaemon\|launchagent' /var/log/install.log | tail -20
```

**失败分支**：`disabled.*.plist` 不存在属正常（从未禁用过任何项），不要当成「被删」。`pkgutil` 遍历很慢时先按包名过滤；`install.log` 被轮转（`install.log.0.gz` 等）时用 `zgrep` 一并查历史。

### Step 5 交叉定时刻：文件元数据、unified log 与 ES

**目的**：输出「谁在何时删了哪个 plist」的最小闭环；拿不到执行者时，至少给出可信时间窗。

**命令**：

```bash
stat -f "%N birth=%SB mtime=%Sm ctime=%Sc" /Library/LaunchDaemons/* 2>/dev/null | head
log show --last 3d --predicate 'subsystem == "com.apple.xpc.launchd"' --info 2>/dev/null | tail -30
log show --last 3d --predicate 'eventMessage CONTAINS "BackgroundTaskManagement"' 2>/dev/null | tail -20
# ES 侧（需已部署客户端）
eslogger btm_launch_item_add btm_launch_item_remove 2>/dev/null | head
```

**失败分支**：unified log 被清空时只剩文件元数据，此时结论只能写「某时间窗内被删」，并注明依据是 birthtime/mtime 而非事件。`eslogger` 的 btm 事件名在不同版本上可能有差异，报「未知事件类型」时用 `eslogger --help` 枚举当前支持列表，不要硬编码。

## 常见变体与绕过

1. **只删 plist、不 bootout**：服务在本次 boot 内继续跑，`launchctl print` 仍能看到，重启后才真正消失。最粗糙也最常见的错误。
2. **bootout + 删 plist**：内存与磁盘都干净，但 BTM 登记还在，`dumpbtm` 里留 ghost 条目。
3. **删 plist + `sfltool resetbtm`**：把登记面也清掉，代价是 BTM 文件重建，birthtime 与体积异常。
4. **同时清 disabled 列表**：清掉 label 残留，但文件本身被改写，`launchctl print-disabled` 与磁盘对照会出现时间差。
5. **改用 SMAppService 注册**：不落 plist 到传统目录，只留 app 内的 helper 与 BTM 条目；删 app 后 BTM 仍有记录。
6. **从 `/tmp` 直接 bootstrap**：plist 不在标准落点，磁盘面完全无痕，只有运行时与 unified log 能证明加载过。
7. **覆盖系统级 LaunchDaemons**：必须关 SIP，`csrutil` 与启动记录都会留痕，隐蔽性最差。
8. **伪装 Apple label**：`com.apple.` 前缀可骗过粗看，但 BTM 里的开发者字段与代码签名对不上。
9. **降级到 cron**：`crontab -r` 清空用户表，但 `/var/at/tabs/` 与 unified log 里仍可能有痕迹。
10. **连 install.log 一起清**：包回执（`.bom`/`.plist`）仍在，且清日志本身是文件系统动作。

## 工具与脚本模板

| 工具/命令 | 用途 | 注意 |
|---|---|---|
| `launchctl print system` | 看系统域运行时状态 | 需 root；`path` 字段是关键判据 |
| `launchctl list` | 用户域简表 | 只给 label/pid/status，不含路径 |
| `launchctl dumpstate` | 全量状态快照 | 输出巨大，先 grep |
| `launchctl print-disabled` | 禁用集合 | 与 `disabled.*.plist` 对照 |
| `plutil -p` | 读 plist（含二进制） | 也可用来读 disabled 列表 |
| `sfltool dumpbtm` | 导出 BTM（root） | 输出含条目 URL 与状态 |
| `sfltool resetbtm` | 重置 BTM（仅实验机） | 会重建文件，切勿在证据机执行 |
| `DumpBTM`（objective-see） | 直接解析 `.btm` 文件 | 不依赖 `sfltool` 版本 |
| `pkgutil --pkgs` / `--files` | 包清单与文件列表 | 补「应有文件」证据 |
| `lsbom` | 读 `.bom` 二进制清单 | 路径 + 校验，能证明文件曾存在 |
| `log show --predicate 'subsystem == "com.apple.xpc.launchd"'` | 加载/卸载事件 | 找 load 无 unload 的缺口 |
| `eslogger btm_launch_item_add btm_launch_item_remove` | ES 侧 BTM 事件（13+） | 事件名随版本变化，先 `--help` |
| `codesign -dv --verbose=4 <bin>` | 校验签名与 TeamID | 与 BTM 里的开发者字段对照 |
| `fs_usage` | 现场观测 plist 的 unlink | 只在运行中的机器有效 |

只读巡检脚本：对账「磁盘 plist / BTM 导出 / disabled 列表」三方（不写任何文件）：

```python
#!/usr/bin/env python3
# 只读巡检：launchd 落点 vs BTM 导出 vs disabled 列表，输出三方矛盾
# 用法: python3 check_launchd.py /tmp/btm.txt      （btm.txt 为 sfltool dumpbtm 的文本导出）
import os, sys, plistlib, glob

DIRS = ["/Library/LaunchDaemons", "/Library/LaunchAgents",
        os.path.expanduser("~/Library/LaunchAgents")]

def read_label(path):
    # 只读方式解析 plist，坏文件返回 None
    try:
        with open(path, "rb") as fh:
            data = plistlib.load(fh)
        return data.get("Label") if isinstance(data, dict) else None
    except Exception:
        return None

def main(btm_txt=None):
    disk = {}
    for d in DIRS:
        if not os.path.isdir(d):
            continue
        for p in glob.glob(os.path.join(d, "*.plist")):
            disk[p] = read_label(p)
    print("磁盘 plist 数:", len(disk))

    # disabled 列表：键就是曾经存在过的 label
    disabled = {}
    for p in glob.glob("/var/db/com.apple.xpc.launchd/disabled*.plist"):
        try:
            with open(p, "rb") as fh:
                data = plistlib.load(fh)
            if isinstance(data, dict):
                disabled.update({k: v for k, v in data.items() if isinstance(k, str)})
        except Exception:
            print("[!] 无法解析:", p)
    print("disabled 条目数:", len(disabled))

    # 磁盘上有、disabled 里没有 → 正常；disabled 有、磁盘没有 → 残留证据
    for label in sorted(disabled):
        if label not in (v for v in disk.values() if v):
            print("[?] disabled 残留 label（磁盘已无对应 plist）:", label)

    if not btm_txt or not os.path.isfile(btm_txt):
        print("[i] 未提供 dumpbtm 导出，跳过 BTM 对账")
        return 0
    text = open(btm_txt, "r", errors="replace").read()
    for path, label in sorted(disk.items()):
        if path not in text and (label or "") not in text:
            print("[?] 磁盘有、BTM 无记录:", label or "(无 Label)", path)
    for line in text.splitlines():
        low = line.lower()
        if "not found" in low or "does not exist" in low or "missing" in low:
            print("[?] BTM 中目标缺失的条目:", line.strip()[:120])
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else None))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 只看磁盘目录就下结论 | 目录干净，断言「无持久化」 | 必须再查 `launchctl print`、BTM、disabled 三处 |
| 把「服务在跑」当「文件还在」 | 服务正常但 plist 不存在 | `launchctl print` 的 `path` 字段与磁盘逐个比对 |
| 把 disabled 列表缺失当异常 | 新装机器上该文件不存在 | 先看系统是否曾禁用过任何项；不存在属正常 |
| 认为 BTM 会立刻清理 ghost | 删除后条目仍在 | ghost 保留是设计行为，不是「没删干净」的错判点 |
| 在证据机上跑 `sfltool resetbtm` | 原始 BTM 被毁 | 只在副本或实验机执行，证据机一律只读 |
| 忽略 install.log | 只查 receipt | install.log 是纯文本独立记录，包回执被删也还在 |
| 把 Apple 前缀当合法 | `com.apple.*` 的陌生 label | 用 `codesign` 校验签名与 TeamID，再看 BTM 开发者字段 |
| 时间线只用 mtime | 与 unified log 差 8 小时 | 统一 UTC，最后才换算本地时区 |

## 进阶方向

1. **`.btm` 文件格式解析**：直接解析二进制以拿到完整字段（含 disposition 与 last modified），不依赖 `sfltool` 的文本输出（未验证 26/27 上的字段布局）。
2. **`disabled.*.plist` 的跨用户图谱**：多用户机器上按 uid 汇总，能发现「只对某用户禁用」的定向操作。
3. **BTM remove 事件的批量检测**：以 `btm_launch_item_remove` 的时间聚集度做基线，识别批量清理。
4. **launchd 命名空间的时序重建**：结合 unified log 的 load/unload 与 `print` 快照，还原「加载 → 运行 → 卸载」完整序列。
5. **SMAppService 注册项的落地痕迹**：研究新式注册在磁盘上留下什么（app bundle 内 helper、BTM 条目、系统扩展状态），目前资料零散，标「未验证」。

## 参考来源

- [DEF CON 31 — Demystifying (Bypassing) macOS's Background Task Management](https://media.defcon.org/DEF%20CON%2031/DEF%20CON%2031%20presentations/Patrick%20Wardle%20-%20Demystifying%20%28Bypassing%29%20macOS%27s%20Background%20Task%20Management.pdf) （访问于 2026-12-14）
- [objective-see/DumpBTM — BTM 文件解析工具](https://github.com/objective-see/DumpBTM) （访问于 2026-12-14）
- [swiftforensics — mac_apt 增加 BTM 处理](http://swiftforensics.com/2025/01/macapt-update-to-btm-processing.html) （访问于 2026-12-14）
- [Apple — Creating Launch Daemons and Agents（归档文档）](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) （访问于 2026-12-14）
- [Apple Developer — EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity) （访问于 2026-12-14）
- [MITRE ATT&CK T1543.001 — Launch Agent](https://attack.mitre.org/techniques/T1543/001/) （访问于 2026-12-14）
- [MITRE ATT&CK T1543.004 — Launch Daemon](https://attack.mitre.org/techniques/T1543/004/) （访问于 2026-12-14）
- [eclecticlight.co — macOS 内部机制研究博客](https://eclecticlight.co/) （访问于 2026-12-14）
