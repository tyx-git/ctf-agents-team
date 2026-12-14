---
title: "CTF Misc - TCC AppleEvents 授权滥用"
categories: ["misc"]
topics: ["TCC", "AppleEvents", "AEDeterminePermissionToAutomateTarget", "NSAppleScript", "tccd 日志", "responsible process"]
signals: ["TCC.db 的 access 表出现 service 为 kTCCServiceAppleEvents 的行", "indirect_object_identifier 指向 com.apple.systemevents 或 com.apple.finder", "client_type 为 1 表示客户端按绝对路径记账而非 bundle id", "auth_value 为 0 或 2 分别对应拒绝与允许且同一 client 有多条目标记录", "tccd 日志出现 AppleEvents 的 AUTHREQ 事件且带客户端与目标标识", "osascript 返回 -1743 或 -1744 而非普通 AppleScript 语法错误", "系统设置隐私与安全性自动化面板列出 app 到目标的授权对", "tccutil reset AppleEvents 后对应行消失且再次触发重新弹窗"]
load_when: "需要判定 macOS 自动化授权状态、还原 AppleEvent 授权弹窗与残留，或在 CTF 中构造与破解依赖 AppleEvents 的执行链时加载本文。"
---

# CTF Misc - TCC AppleEvents 授权滥用

> **适用版本**：macOS 10.14 Mojave（AppleEvents 授权提示引入，2018）– macOS 26 Tahoe（2025-09）；2026 年大版本以 Apple 发布说明为准
> **最后更新**：2026-12-14
> **覆盖**：AppleEvents 授权的记账键与状态机、`AEDeterminePermissionToAutomateTarget` 的返回值语义、TCC.db 行结构、tccd 日志与三源对账
> **参考**：Apple 开发者文档（Usage Description 与 entitlement）、Apple 平台安全指南、TCC 相关公开研究、The Art of Mac Malware
> **边界**：与 `knowledge/misc-macos-tcc-gatekeeper.md` 的分工：它讲 TCC 与 Gatekeeper 的整体模型与首次启动闸门，本文只把 AppleEvents 这一个服务拆到行级；与 `knowledge/misc-macos-osascript-clickfix.md` 的分工：它讲 ClickFix 投递链如何消费自动化授权，本文讲授权本身怎么记账、怎么查询、怎么失效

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

AppleEvents 授权是 macOS 上最容易被忽略的一类授权：它不落在文件系统，不在进程里，也不在签名上，只存在于一个 SQLite 库和一堆日志里。判断「有没有被授权」「谁授权给了谁」必须同时看数据库、日志与界面三处。

- 用户库 `~/Library/Application Support/com.apple.TCC/TCC.db` 的 `access` 表存在 `service='kTCCServiceAppleEvents'` 的行。
- 该行的 `indirect_object_identifier` 是目标 app 的 bundle id（如 `com.apple.systemevents`、`com.apple.finder`），不是事件类或脚本名。
- `client_type` 为 `0` 表示按 bundle id 记账，为 `1` 表示按绝对路径记账——后者通常意味着发起方是没有 bundle 的命令行工具或脚本。
- 同一个 client 往往有多行，分别对应不同的目标 app；只授权了 System Events 不代表能控制 Finder。
- `auth_value` 的取值集中在 `0`（拒绝）与 `2`（允许），少数服务出现 `3`（受限）。
- `csreq` 非空时是一段二进制代码要求，重签名会导致它与二进制不匹配，从而让旧授权失效。
- `log show --predicate 'process == "tccd"'` 中出现 `AppleEvents` 相关事件，字段里能读到客户端与目标标识。
- `osascript` 报 `-1743`（未授权/被拒）或 `-1744`（尚未决定且当前上下文无法弹窗），而不是脚本语法错误。
- 系统设置 → 隐私与安全性 → 自动化 面板里出现「app → 目标 app」的勾选项，与数据库行一一对应。
- `tccutil reset AppleEvents <bundle-id>` 后对应行消失，再次触发时会重新弹窗——这是最可靠的反证方法。
- 同一个终端里换一个目标 app 再发事件会重新弹窗，说明授权粒度是「客户端 × 目标」而不是「客户端」。
- 后台会话（SSH、launchd）里事件直接失败且无弹窗，说明当前没有可呈现授权的 GUI 会话。

## 核心知识点

### 1. 授权模型：client、indirect object 与 responsible process

TCC 对 AppleEvents 的记账是一个三元关系：**谁**（client）想控制**谁**（indirect object），在**什么身份**下（responsible process）。

- client 由进程的审计令牌推导，有 bundle id 就用 bundle id（`client_type=0`），没有就用可执行文件的绝对路径（`client_type=1`）。
- responsible process 是 TCC 的「归责进程」：从 Terminal 启动的 `osascript` 归责给 Terminal，从某个 app 启动的辅助进程归责给那个 app。归责链决定弹窗上写谁的名字，也决定数据库里记哪一行。
- 因此同一个二进制换个父进程就可能换一条授权记录；反过来，父进程已授权时子进程直接继承，不再弹窗。
- `osascript` 自身没有 bundle id，它永远借父进程的身份；这解释了为什么「在终端里能跑，双击脚本就不行」。

### 2. `AEDeterminePermissionToAutomateTarget` 的状态机

这是唯一能在不弹窗的前提下查询授权状态的 API，签名是 `AEDeterminePermissionToAutomateTarget(target, eventClass, eventID, askUserIfNeeded)`。查询「任意事件」时事件类与事件 ID 都传 `typeWildCard`。

| 返回值 | 常量 | 含义 |
| --- | --- | --- |
| `0` | `noErr` | 已授权，可直接发事件 |
| `-1743` | `errAEEventNotPermitted` | 被拒绝，或客户端被 entitlement 拦下 |
| `-1744` | `errAEEventWouldRequireUserConsent` | 尚未决定；`askUserIfNeeded=false` 时就是这个值 |
| `-600` | `procNotFound` | 目标进程未运行（不等于未授权） |

`askUserIfNeeded=true` 时该调用本身会触发授权弹窗，这在自动化脚本里是把双刃剑：能一次问清，也会在无人值守时挂住。`-600` 要和 `-1743` 分开看——目标没启动不代表授权被拒，先 `pgrep` 拉起来再测。

### 3. TCC.db 中 `kTCCServiceAppleEvents` 的行结构

`access` 表的关键列与 AppleEvents 的对应关系：

| 列 | 取值示例 | 含义 |
| --- | --- | --- |
| `service` | `kTCCServiceAppleEvents` | 服务标识 |
| `client` | `com.apple.Terminal` 或 `/usr/bin/osascript` | 发起方 |
| `client_type` | `0` / `1` | bundle id 或路径 |
| `indirect_object_identifier` | `com.apple.finder` | 被控制的目标 app |
| `auth_value` | `0` / `2` / `3` | 拒绝 / 允许 / 受限 |
| `auth_reason` | `0`–`4` 一类小整数 | 授权来源的粗分类，完整枚举未公开 |
| `csreq` | 二进制 blob | 代码要求，绑定发起方签名 |
| `flags` | 位图 | 含「用户已明确选择」一类标记，位定义以实测为准 |
| `last_modified` | Unix 秒 | 最近一次变更时间 |

系统库在 `/Library/Application Support/com.apple.TCC/TCC.db`，受 SIP 保护；用户库在 `~/Library/Application Support/com.apple.TCC/TCC.db`，普通用户读它也需要完全磁盘访问权限。AppleEvents 的条目绝大多数落在用户库。

### 4. 弹窗、隐式授权与「已决定」缓存

弹窗只在「尚未决定」时出现，且需要可呈现 UI 的会话。几个容易踩空的行为：

- 用户点过「不允许」之后，授权不会反复弹；后续事件直接 `-1743`，界面里显示为未勾选。
- 目标 app 就是发起方自己时不会弹窗；归责链上同一个 responsible process 内部的事件也不弹。
- 已经授权的组合不再弹，即使换了脚本内容——TCC 只认「谁控制谁」，不认「控制什么」。
- 后台/无 GUI 会话无法弹窗，`askUserIfNeeded=true` 也可能立即返回 `-1744` 或超时失败。
- MDM 的 PPPC 配置可以预先下发 AppleEvents 授权，此时 `policy_id` 非零、`auth_reason` 与用户手动授权不同，这类行不会因为用户点「不允许」而改变。

### 5. tccd 日志与三源对账

`tccd` 是每个用户会话里的授权守护进程，日志 subsystem 为 `com.apple.TCC`。一次请求通常能在日志里看到三段：请求进入、判定（含客户端与目标）、结果写库。对账方法：

- 数据库 → 日志：拿 `last_modified` 去日志里找同一秒附近的判定事件；
- 日志 → 数据库：日志里出现的 client/target 组合，检查库里是否真有对应行（没有说明请求被前置拦截）；
- 界面 → 数据库：系统设置面板的勾选状态与 `auth_value` 必须一致，不一致通常是界面缓存或库被外部改写。

三者对不上的情况本身就是强证据：例如库里有行但没有任何 tccd 判定日志，说明这一行不是通过正常流程写入的。

### 时效性：当前版本窗口与失效分层

| 分层 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | AppleEvents 授权按 `(client, indirect object)` 记账，逐对生效 | 10.14（2018）–26（2025） |
| 仍然成立 | `AEDeterminePermissionToAutomateTarget` 四态返回值语义稳定 | 同上 |
| 条件可用 | `tccutil reset AppleEvents` 可清用户库条目，清完重新弹窗 | 各版本一致 |
| 条件可用 | MDM PPPC 预授权可绕过用户弹窗，但需要监管或用户批准的描述文件 | 10.15（2019）起 |
| 窗口收窄 | 较新系统强化后台 app 的授权与会话归属，无 GUI 会话更难拿到授权 | 13 Ventura（2022）–15 Sequoia（2024） |
| 窗口收窄 | 启用 Hardened Runtime 的 app 必须带 entitlement 与 usage description，否则连弹窗都没有 | 10.14.5 起 |
| 已失效 | 靠写入系统库 `TCC.db` 直接造授权的做法（SIP 保护系统库） | 10.11 起逐步收紧 |
| 仅历史题 | 10.14 之前「发事件不需授权」的行为 | ≤10.13 |

## 攻击链与解题流程

### Step 1：只读读库，先看 schema 再看行

**目的**：确认这台机器上 AppleEvents 的记账格式，避免拿网上的列名硬套。

**命令**：

```bash
DB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
sqlite3 -readonly "$DB" ".schema access" | head -30
sqlite3 -readonly "$DB" \
  "select rowid, client, client_type, indirect_object_identifier, auth_value, auth_reason,
          flags, datetime(last_modified,'unixepoch'), length(csreq)
     from access where service='kTCCServiceAppleEvents'
     order by last_modified desc limit 20;"
```

**失败分支**：`Error: unable to open database file` 多为权限（终端无完全磁盘访问）或路径未加引号；`database is locked` 是 tccd 持有写锁，改用 `file:...?mode=ro&immutable=1` 的 URI 打开；`no such table: access` 说明连错了库（例如连到系统库而该版本无此表），用 `.tables` 确认。

### Step 2：不弹窗地探测授权状态

**目的**：用 API 而不是猜，拿到四态返回值。

**命令**：

```bash
cat > /tmp/aecheck.c <<'EOF'
#include <CoreServices/CoreServices.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: aecheck <bundle-id>\n"); return 2; }
    AEAddressDesc target;
    OSStatus st = AECreateDesc(typeApplicationBundleID, argv[1], strlen(argv[1]), &target);
    if (st != noErr) { printf("AECreateDesc=%d\n", (int)st); return 1; }
    OSStatus r = AEDeterminePermissionToAutomateTarget(&target, typeWildCard, typeWildCard, false);
    printf("bundle=%s status=%d (0=ok -1743=denied -1744=needs-consent -600=not-running)\n",
           argv[1], (int)r);
    AEDisposeDesc(&target);
    return 0;
}
EOF
clang -framework CoreServices -o /tmp/aecheck /tmp/aecheck.c
/tmp/aecheck com.apple.finder
```

**失败分支**：`ld: framework not found CoreServices` 说明缺 Command Line Tools，先 `xcode-select --install`；`AECreateDesc=...` 非 0 是 bundle id 字符串非法；返回 `-600` 时目标没运行，`open -a Finder` 后再测；返回 `-1744` 属正常（尚未决定），不要误判为拒绝。

### Step 3：触发一次真实授权并抓 tccd 日志

**目的**：把「弹窗 → 用户选择 → 写库」这条链完整录下来。

**命令**：

```bash
log stream --style compact --info --predicate 'process == "tccd"' > /tmp/tccd.log 2>&1 &
STREAM=$!
osascript -e 'tell application id "com.apple.systemevents" to get name of first process'
sleep 2; kill $STREAM
grep -i -E 'appleevents|AUTHREQ' /tmp/tccd.log | tail -30
```

**失败分支**：日志为空时确认 `--info` 已加，且 `tccd` 的进程名在目标版本上未变；弹窗没出现但事件成功，说明之前已授权（缓存命中）；报 `-1744` 且日志只有请求进入没有判定，说明当前会话无法弹窗，需切到图形会话。

### Step 4：验证授权粒度是「客户端 × 目标」

**目的**：证明一个目标上的授权不会顺延到另一个目标。

**命令**：

```bash
/tmp/aecheck com.apple.finder
/tmp/aecheck com.apple.systemevents
osascript -e 'tell application id "com.apple.finder" to get name of home'
osascript -e 'tell application id "com.apple.systemevents" to get name of first process'
sqlite3 -readonly "$DB" "select client, indirect_object_identifier, auth_value
  from access where service='kTCCServiceAppleEvents' and client like '%Terminal%';"
```

**失败分支**：两个目标都返回 `0` 但库里只有一行，说明登记了通配（`indirect_object_identifier` 为空或为 `*`），这类行要单独标注；第二个目标仍弹窗属预期；`like '%Terminal%'` 查不到时把 client 换成路径形式再查。

### Step 5：对账 csreq 与重签名后的失效

**目的**：判断「换了签名还能不能用旧授权」，这是构造稳定载荷的关键。

**命令**：

```bash
codesign -d -r- /tmp/aecheck 2>&1 | head -5
codesign -s - --force /tmp/aecheck 2>&1
/tmp/aecheck com.apple.finder
sqlite3 -readonly "$DB" "select client, length(csreq), datetime(last_modified,'unixepoch')
  from access where service='kTCCServiceAppleEvents' order by last_modified desc limit 5;"
```

**失败分支**：`codesign: code object is not signed at all` 说明原本就没签名，此时 `csreq` 为空，重签名不影响授权；重签名后事件仍成功，说明该行未绑定 csreq（或系统按路径记账）；签名失败报 `errSecInternalComponent` 时用 `--deep` 或先 `chmod` 修正权限再签。

## 常见变体与绕过

### 变体 1：`osascript` 直发

机制：借父进程身份发事件，归责给 Terminal 或宿主 app。检测：TCC 行记在父进程名下，`osascript` 自身无记录。

### 变体 2：JXA 经 ObjC bridge

机制：`osascript -l JavaScript` 里 `Application('Finder')` 走同一套 AppleEvents。检测：argv 出现 `-l JavaScript`，TCC 行为与 AppleScript 完全一致。

### 变体 3：沙盒 app 带 automation entitlement

机制：`com.apple.security.automation.apple-events` + usage description，首次仍要用户点允许。检测：`codesign -d --entitlements -` 能看到该键。

### 变体 4：Hardened Runtime 缺 entitlement

机制：事件在客户端被拦成 `-1743`，连弹窗都不出现。检测：签名里没有 entitlement，日志里也没有 tccd 判定记录——「两头都没有」是典型特征。

### 变体 5：借 System Events 做 UI scripting

机制：控制 System Events 再模拟按键，等于间接控制所有 app。检测：除 AppleEvents 外还需要辅助功能（Accessibility）授权，缺了报 `-25211`。

### 变体 6：改用 `open -a` 绕开授权

机制：不控制目标 app，只让 LaunchServices 把它启动起来，完全不需要 AppleEvents。检测：授权库里没有新行，但进程被拉起。

### 变体 7：Shortcuts / Automator 中间层

机制：把动作交给已获授权的系统组件执行，授权记在它名下。检测：`shortcuts list` 与 Shortcuts 的容器写入时间。

### 变体 8：MDM PPPC 预授权

机制：描述文件下发 `AppleEvents` 授权，用户看不到弹窗。检测：`policy_id` 非零、`auth_reason` 与手动授权不同、描述文件安装记录。

### 变体 9：复用已授权会话

机制：目标机上已有一个被授权的终端或 IDE，把命令塞进去执行即可继承授权。检测：父子链指向那个已授权进程，TCC 无新记录。

### 变体 10：伪装安装器走 Authorization Services

机制：用管理员密码框（SecurityAgent）替代 TCC 弹窗，拿到 root 后直接改目标 app 的行为。检测：`SecurityAgent` 日志与 `authd` 记录，和 TCC 是两套账。

## 工具与脚本模板

- `sqlite3` — 只读打开 TCC.db，`.schema` 与 `-readonly` 是标配。
- `tccutil` — `reset AppleEvents [bundle-id]`，实验对照与清理都用它。
- `osascript` — 触发真实 AppleEvent，验证授权状态。
- `clang` — 编译最小探测程序，链接 CoreServices 调 AE API。
- `codesign` — 读 entitlements 与代码要求（`-d -r-`、`-d --entitlements -`）。
- `log` / `log stream` — tccd 判定事件，`--info` 必加。
- `launchctl` — `asuser <uid>` 把命令送进图形会话，绕开后台上限。
- `ps` / `pgrep` — 判断目标 app 是否在跑（区分 `-600` 与 `-1743`）。
- `sfltool` — 后台任务与登录项排查，Authorization 之外的另一条持久化线。
- `security` — `find-identity` 看签名身份，辅助判断能否带 entitlement 重签。
- `plutil` — 读 info.plist 里的 usage description，缺键是常见失败原因。
- `eslogger` — 结构化拿 exec 事件，补统一日志缺失的 argv。

只读审计脚本（不改库、不触发授权）：

```python
#!/usr/bin/env python3
"""ae_audit.py - 只读导出 AppleEvents 授权行，并标注可疑形态。"""
import os, sqlite3, sys

DB = os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db")

def open_ro(path):
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)

def main():
    if not os.path.exists(DB):
        print("[!] user TCC.db not found"); return 1
    try:
        con = open_ro(DB)
        rows = con.execute(
            "select client, client_type, indirect_object_identifier, auth_value, "
            "auth_reason, length(csreq), last_modified from access "
            "where service='kTCCServiceAppleEvents' order by last_modified desc").fetchall()
    except sqlite3.Error as exc:
        print(f"[!] {exc}"); return 1
    print(f"{'client':<40}{'typ':<4}{'target':<32}{'auth':<5}{'csreq':<6}reason")
    for client, ctype, target, auth, reason, cslen, _ts in rows:
        flag = ""
        if ctype == 1:
            flag += " [path-client]"
        if auth == 0:
            flag += " [denied]"
        if not cslen:
            flag += " [no-csreq]"
        print(f"{client:<40}{ctype:<4}{str(target):<32}{auth:<5}{cslen:<6}{reason}{flag}")
    print(f"[+] {len(rows)} rows")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

标注三种值得追的形态：按路径记账、被拒绝、以及 `csreq` 为空（说明授权不绑定签名，重签名后仍有效）。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 读 TCC.db 报 `Operation not permitted` | 终端未获完全磁盘访问权限 | 系统设置里给终端加 FDA 后重试，或改走日志线 |
| 读库报 `database is locked` | tccd 持有写锁，WAL 未合并 | 用 `file:...?mode=ro&immutable=1` 打开 |
| 弹窗只出现一次，之后不再出现 | 已决定的结果被缓存，不重复询问 | `tccutil reset AppleEvents <bundle>` 后复现 |
| `-1743` 但界面里没有对应条目 | 客户端缺少 entitlement，事件在本地被拦 | `codesign -d --entitlements -` 检查，再看 tccd 有无日志 |
| `-1744` 反复出现 | 当前会话无法呈现授权框（SSH、launchd） | `launchctl asuser $(id -u) …` 切到图形会话 |
| 授权了 System Events 仍控制不了 Finder | 授权粒度是「客户端 × 目标」，不跨目标 | 分别对两个目标查询返回值并对照数据库 |
| 重签名后旧授权忽然失效 | `csreq` 绑定了原签名，二进制变了 | 看该行 `length(csreq)` 是否非零 |
| 系统设置面板勾选状态与库不一致 | 界面缓存或库被非正常流程改写 | 以库为准，并用日志判断是否有真实判定事件 |

## 进阶方向

- 写一个最小 CLI，遍历本机所有可脚本化的 app，输出「已授权/未决定/被拒」三态矩阵。
- 对比 `client_type=0` 与 `client_type=1` 两类的重复授权行为，确认路径记账在二进制被替换后的表现。
- 用 PPPC 描述文件在测试机上预置授权，观察 `policy_id`/`auth_reason` 与手动授权的差异。
- 研究归责链：同一二进制分别由 Terminal、Finder、launchd 启动，比较数据库里 client 的变化。
- 在 EndpointSecurity 客户端里关联 exec 事件与 tccd 日志，做「谁在什么时候要了哪个目标」的时间线。
- 把本文的探测程序与 `knowledge/misc-macos-osascript-clickfix.md` 的链路分析合并，形成从投递到授权的完整取证模板。

## 参考来源

- [NSAppleEventsUsageDescription（Apple Developer）](https://developer.apple.com/documentation/bundleresources/information-property-list/nsappleeventsusagedescription)（访问于 2026-12-14）
- [com.apple.security.automation.apple-events entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.automation.apple-events)（访问于 2026-12-14）
- [Hardened Runtime（Apple Developer）](https://developer.apple.com/documentation/security/hardened-runtime)（访问于 2026-12-14）
- [Protecting against malware in macOS（Apple 平台安全指南）](https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web)（访问于 2026-12-14）
- [在 macOS 中防范恶意软件（中文版同一章节）](https://support.apple.com/zh-cn/guide/security/sec469d47bd8/web)（访问于 2026-12-14）
- [The Art of Mac Malware（taomm.org）](https://taomm.org/)（访问于 2026-12-14）
- [Objective-See 博客](https://objective-see.org/blog.html)（访问于 2026-12-14）
- [MITRE ATT&CK T1059.002 Command and Scripting Interpreter: AppleScript](https://attack.mitre.org/techniques/T1059/002/)（访问于 2026-12-14）
