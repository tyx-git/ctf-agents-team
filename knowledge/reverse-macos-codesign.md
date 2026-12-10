---
title: "CTF Reverse - macOS 代码签名：Mach-O 签名与 Gatekeeper"
categories: ["reverse"]
topics:
  - "代码签名"
  - "entitlements"
  - "Gatekeeper"
  - "notarization"
signals:
  - "目标是 macOS .app 包或 Mach-O 可执行文件（0xfeedfacf / 0xcafebabe）"
  - "codesign -dvvv 输出 Authority、TeamIdentifier、CDHash 或 Signature=adhoc"
  - "otool -l 出现 LC_CODE_SIGNATURE 与 LC_BUILD_VERSION"
  - "二进制含 0xfade0c02 / 0xfade0cc0 的 SuperBlob magic"
  - "spctl -a -vv 报 rejected，strings 出现 com.apple.security.cs.disable-library-validation"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - macOS 代码签名：Mach-O 签名与 Gatekeeper

> **适用版本**：macOS 10.15–15（Intel 与 Apple Silicon），Xcode 15–16 工具链，ldid、LIEF、jtool2
> **最后更新**：2026-12-10
> **覆盖**：Mach-O 嵌入签名结构、内核与 amfid 校验链路、Gatekeeper 与公证票据、hardened runtime 限制、ad-hoc 重签与注入绕过、常见题型。
> **参考**：Apple Security 开源代码与 man pages、xnu 源码、Mothers Ruin Archaeology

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

**信号一：包与签名输出。** 拿到 `.app` 先看 `Contents/MacOS/` 主二进制与 `Contents/_CodeSignature/CodeResources`，再跑 `codesign -dvvv`：出现 `Authority=Developer ID Application: …`、`TeamIdentifier=`、`CDHash=` 说明是带 CMS 的真签名；只有 `Signature=adhoc`、`TeamIdentifier=not set`、`Info.plist=not bound` 则是 ad-hoc，CTF 附件里极常见。若直接报 `code object is not signed at all`，说明 `LC_CODE_SIGNATURE` 已被剥掉，后续必须自行重签才能在 arm64 上执行。

**信号二：load command 特征。** `otool -l` 出现 `LC_CODE_SIGNATURE`（0x1d，带 `dataoff`/`datasize`）即存在嵌入签名，数据落在 `__LINKEDIT` 尾部；同屏的 `LC_BUILD_VERSION`（0x32）能读出 `platform`（1=macOS、2=iOS、6=macCatalyst）、`minos`、`sdk`，用来判断来源与可用 API。有签名却跑不起来，先怀疑资源封印，而不是二进制本身。

**信号三：blob magic。** 十六进制视图里搜 `fa de 0c c0`（SuperBlob，大端）或 `fa de 0c 02`（CodeDirectory），命中即确认签名区完好，可按第 1 节手工解析。`0xfade7171` 是 XML entitlements、`0xfade0c01` 是 Requirements，搜到哪个就知道下一步该导出什么。

**信号四：策略与运行时标志。** `spctl -a -vv` 输出 `rejected` 并给 `source=Unnotarized Developer ID` 时，问题在公证或隔离属性，不在签名结构；`strings` 命中 `com.apple.security.cs.disable-library-validation`、`com.apple.security.get-task-allow` 则说明题目在 entitlements 上做了文章。两条结论必须分开记：`codesign` 管结构完整性，`spctl` 管 Gatekeeper 策略。

    file App.app/Contents/MacOS/App; lipo -info App.app/Contents/MacOS/App
    codesign -dvvv --entitlements :- App.app 2>&1 | head -30
    codesign -d -r- App.app
    otool -l App.app/Contents/MacOS/App | grep -A3 -E 'LC_CODE_SIGNATURE|LC_BUILD_VERSION'
    spctl -a -vv App.app; xattr -l App.app
    log show --last 5m --predicate 'eventMessage CONTAINS "CODE SIGNING"'

Triage 结论写成一句：`arm64、ad-hoc、带 get-task-allow、无公证、有 quarantine`，或 `Developer ID 签名但资源封印失效`。判错签名状态，后面所有“为什么跑不起来”的推断都会跑偏。

## 核心知识点

### 1. 签名结构：SuperBlob 与 CodeDirectory

`LC_CODE_SIGNATURE`（0x1d）是 `linkedit_data_command`：`cmd`/`cmdsize`/`dataoff`/`datasize`，`dataoff` 指向 `__LINKEDIT` 内的嵌入签名。偏移处是 `CS_SuperBlob`：大端 `magic=0xfade0cc0`、`length`、`count`，随后 `count` 组 `{type, offset}`（各 4 字节，offset 相对 SuperBlob 起点）。只有 `codeLimit` 之前的字节进页哈希，签名区自身不被覆盖，这是“随便重签”的物理基础。

| type | magic | blob | 内容 |
|---|---|---|---|
| 0 | 0xfade0c02 | CodeDirectory | 页哈希与特殊槽，cdhash 的来源 |
| 2 | 0xfade0c01 | Requirements | designated requirement（谁有资格运行） |
| 5 | 0xfade7171 | Entitlements | XML plist |
| 7 | 0xfade7172 | DER entitlements | 新版系统与公证使用 |
| 0x10000 | 0xfade0b01 | CMS | DER PKCS#7 SignedData 与证书链 |

`CodeDirectory` 头固定 44 字节，`version` 直接等于头长度：`0x20100` 追加 `scatterOffset`、`0x20200` 追加 `teamOffset`、`0x20300` 追加 `codeLimit64`、`0x20400` 为 0x58=88 字节并带 `execSegBase`/`execSegLimit`/`execSegFlags`。关键字段：`hashOffset`、`nSpecialSlots`、`nCodeSlots`、`codeLimit`、`hashSize`（20=SHA-1、32=SHA-256）、`hashType`（1/2）、`pageSize`（log2，12 即 4096 字节/页）。页槽数 `nCodeSlots = ceil(codeLimit / 4096)`；特殊槽用负索引前排：-1 Info.plist、-2 Requirements、-3 ResourceDirectory、-5 Entitlements，位置在 `hashOffset - nSpecialSlots*hashSize`。

`Requirements` 是 32 位 opcode 表达式：`opIdent(2)`、`opAppleAnchor(3)`、`opAnd(6)`、`opOr(7)`、`opCDHash(8)`、`opNot(9)`、`opCertField(11)`、`opEntitlementField(16)`、`opNotarized(21)`，比较子句用 `matchEqual(1)`/`matchContains(2)`/`matchBeginsWith(3)`/`matchAbsent(14)`；字符串是 4 字节对齐、长度前缀。典型 DR：`identifier "com.x.app" and anchor apple generic and certificate leaf[subject.OU] = "TEAMID"`，可用 `csreq -r- -t` 反汇编。

`cdhash` 是**整个 CodeDirectory blob 的哈希**：SHA-1 时 20 字节（`CDHash=` 后 40 个 hex），SHA-256 时 32 字节（64 个 hex），比对前先看长度。ad-hoc 没有 CMS 段，但仍有完整 CodeDirectory 与 cdhash，只是 `TeamIdentifier` 为空。

### 2. 校验链路：execve → amfi → amfid → 页校验

`execve` 进入内核 `exec_mach_imgact` 解析 Mach-O 并登记 `cs_blob`；`amfi` kext 在 `cs_validate_can_launch` 里判“能否执行、entitlements 是否生效”，需要证书链或策略评估时通过 Mach RPC 交给 `amfid`（`/usr/libexec/amfid`）。`launchd` 只是 LaunchServices 路径上的父进程，真正的准入在 kernel 与 AMFI，不在用户态。

页校验是惰性的：`vm_fault` → `ubc_cs_validate` → `cs_validate_page`（xnu `bsd/kern/ubc_subr.c`），按 `pageSize` 取一页算哈希，与 `hashOffset + i*hashSize` 的槽比对。只校验被缺页的页，所以 patch 后同进程可能仍执行旧代码，**重启进程**才是干净判据。

页哈希失配时内核按 `CS_HARD`/`CS_KILL` 直接杀掉进程，并在统一日志里留下 `CODE SIGNING: cs_invalid_page(...)`；`log show --last 5m --predicate 'eventMessage CONTAINS "CODE SIGNING"'` 比猜“为什么闪退”快得多。

`amfid` 负责 CodeDirectory 之外的语义：CMS 信任链、`CS_REQUIRE_LV` 的库校验、restricted 标志与 entitlements 解释。SIP 开启时它受保护，改它要先关 SIP。

`LC_MAIN` 的 `entryoff` 是相对 `__TEXT` 的文件偏移，`entry_va = __TEXT.vmaddr + entryoff`；签名 blob 在 `__LINKEDIT` 内且位于 `codeLimit` 之外，因此挪动 `__LINKEDIT` 必须同步改 `LC_CODE_SIGNATURE` 并重签。

dyld 侧：加载 `LC_LOAD_DYLIB`/`LC_LOAD_WEAK_DYLIB` 时，若主程序 flags 含 `CS_REQUIRE_LV`(0x2000)，被加载库必须同 TeamID 或 Apple 平台签名；`DYLD_INSERT_LIBRARIES` 对 hardened runtime、setuid 二进制默认被 dyld 忽略。

判据：`codesign --verify --deep --strict` 只证明结构，不等于能跑；`spctl` 只证明策略，不等于结构完好。两条结论分开记录，才不会把“未公证”误判成“签名损坏”。

### 3. Gatekeeper 与公证

隔离属性 `com.apple.quarantine` 的值是四段：`flags;hex时间;下载来源;UUID`，例如 `0081;5f3ea5a7;Safari;…`，用 `xattr -l` 或 `xattr -p` 读取。`xattr -dr com.apple.quarantine` 是最常见的一键绕过，但它会掩盖“是否真的被 Gatekeeper 拦过”这个判断。

触发点只在 LaunchServices 路径：Finder 双击、`open`、解压后首次运行才走 `syspolicyd` 策略；终端 `./App.app/Contents/MacOS/App` 不经过 Gatekeeper，但仍受内核页校验与 dyld 库校验。这解释了“终端能跑、双击被拦”的经典现象。

`spctl -a -vv` 输出 `rejected`/`accepted` 加 `source=`；`source=Unnotarized Developer ID` 表示签名有效但未公证，`origin=` 给证书主体。策略库在 `/var/db/SystemPolicy`，`spctl --master-disable` 可关全局策略，但新版系统已从图形界面移除该选项。

公证票据：notary 服务按 cdhash 出 ticket，magic `0x68633873`，内容头 `0x6B743867`，内含若干 cdhash（通常 SHA-256 截断到 20 字节）。`stapler` 把整张 ticket 写进包内 `Contents/CodeResources`——注意不是 `Contents/_CodeSignature/CodeResources`，前者因历史原因被排除在封印校验外，正好用来塞票据；dmg 则把 ticket 追加在签名数据之后并改 UDIF trailer 长度。

首次运行差异：带 quarantine 的 app 会被 **App Translocation** 搬到 `/private/var/folders/.../AppTranslocation/<UUID>/` 只读随机路径，`Bundle.main` 相对路径、写文件、相对 `dlopen` 全部失败；第二次运行或去隔离后路径恢复。票据最终落到 `/var/db/SystemPolicyConfiguration/Tickets` 的策略库中被查询。

pkg 走另一套：ticket 以 package trailer（magic `0x726C3874`）追加在 xar 数据尾部，文件末尾是 `type=2` 的票据 trailer、其前是 `type=1` 的终止 trailer，读的时候从文件尾往前找，所以“往包尾追加数据”不会破坏 xar 本身。

### 4. hardened runtime 与 entitlements 限制

`codesign -dvvv` 的 `flags=` 与 CodeDirectory 的 `flags` 是同一组位：

| flag | 值 | 含义 |
|---|---|---|
| `CS_RUNTIME` | 0x10000 | hardened runtime 总开关 |
| `CS_REQUIRE_LV` | 0x2000 | library validation |
| `CS_RESTRICT` | 0x800 | restricted，禁 `DYLD_*`、限调试 |
| `CS_GET_TASK_ALLOW` | 0x4 | 由 entitlement 派生，允许任务端口 |
| `CS_HARD`/`CS_KILL` | 0x100/0x200 | 坏页即杀 |

hardened runtime 四禁：unsigned executable memory、`DYLD_*` 环境变量、非同 TeamID 的库、调试器 attach。对应解药是 `com.apple.security.cs.allow-unsigned-executable-memory`、`com.apple.security.cs.allow-dyld-environment-variables`、`com.apple.security.cs.disable-library-validation`、`com.apple.security.get-task-allow`。

`com.apple.security.cs.allow-jit` 允许 `MAP_JIT` 与 `pthread_jit_write_protect_np` 切换；`allow-unsigned-executable-memory` 更宽（允许 RWX），但公证阶段容易被拒。`get-task-allow` 是 CTF 里最值钱的 entitlement：有它就能 `lldb -p`、`task_for_pid`、读内存、dump 解密页。

重签时容易被 `--options runtime` 反咬：`codesign --force --options runtime --sign -` 会主动打开 hardened runtime，之后调试与 `DYLD_*` 全部失效；只想改字节时不要带这个选项。

判据：`codesign -d --entitlements :-` 有输出且 `flags=0x10000(runtime)`，走“重签加 entitlement”路线，比硬 patch 校验分支稳得多。

### 5. 重签、注入与 patch

改字节后必须重签：单文件 `codesign --force --sign - ./bin`（`-` 即 ad-hoc），bundle 用 `codesign --force --deep --sign - App.app`。重签会重算 CodeDirectory 与 cdhash，原有 `Authority`/`TeamIdentifier` 全部丢失。

无 Xcode 环境用 `ldid -S`（空 entitlements）或 `ldid -Sents.plist` 注入，`ldid -e` 导出；ldid 只做 ad-hoc，不生成 CMS。加库用 `insert_dylib --inplace @rpath/libhook.dylib ./bin` 或 `optool install -c load -p @rpath/libhook.dylib -t ./bin`，两者都会写 `LC_LOAD_DYLIB` 并移动 `__LINKEDIT`，必须重签。

`DYLD_INSERT_LIBRARIES` 在 hardened runtime/setuid 下失效，替代路线按成本排序：patch 主程序加 `LC_LOAD_DYLIB` 后重签、直接 patch 校验分支、`lldb` attach（需 `get-task-allow`）、改 `__TEXT` 后整包重签。

`CS_VALID`(0x1) 是**内核 cs_blob 的运行时标志**，不是文件里的 CodeDirectory 位；改文件里的 flags 并不会让 amfi 认账。patch `amfid` 的 `MISValidateSignature` 属越狱手法，需关 SIP 并给 amfid 本身签名，CTF 本机题一般走不到。`codesign --remove-signature ./bin` 只摘掉 `LC_CODE_SIGNATURE`，之后按 unsigned 处理：x86_64 多数能跑，arm64 常直接 `Killed: 9`。

```bash
cp -R App.app /tmp/App.app
codesign --remove-signature /tmp/App.app/Contents/MacOS/App
codesign --force --deep --sign - /tmp/App.app
codesign --verify --deep --strict --verbose=4 /tmp/App.app
spctl -a -vv /tmp/App.app
```

### 6. 常见题型

**patch 后 ad-hoc 重签**：改完逻辑 `codesign --verify` 报 `invalid signature (code or signature have been modified)`，arm64 上直接 `Killed: 9`；对策是改完立刻 `codesign --force --sign -`。

**entitlements 提权**：把 `com.apple.security.get-task-allow` 或 `disable-library-validation` 写进 plist 再重签，就能 attach 或注入，比 patch 校验分支稳定。**`LC_ENCRYPTION_INFO_64` 加密段**：`cryptid=1` 表示 `__TEXT` 的 `cryptoff`/`cryptsize` 被 FairPlay 加密，静态读到的是密文；从运行进程 dump 解密页（lldb `memory read`、frida dump），或找已解密的另一架构切片。

**资源封印不一致**：删/加包内文件、改 `Info.plist` 后不重签，启动即崩；`codesign --verify --deep --strict` 报 `a sealed resource is missing or invalid`，对策是 `--force --deep` 整包重签。**Fat binary 架构差异**：`cafebabe` 每片有独立签名与 cdhash，Apple Silicon 实际执行 arm64 片，`lipo -thin` 或 `otool -arch` 确认后再改。

**嵌套组件漏签**：`Contents/Frameworks`、`XPCServices`、`Helpers` 各有自己的签名，`--deep` 也会漏；逐个 `codesign -f -s -` 后整体再验。**Gatekeeper 假阳性**：`spctl` 拒而 `codesign` 过，是公证或隔离问题，先 `xattr -d` 再看 `source=`，不要动二进制。

**library validation 报错**：注入的 dylib 被拒时 dyld 打印 `mapped file has no Team ID and is not a platform binary`，说明主程序带 `CS_REQUIRE_LV` 而库是 ad-hoc；要么给主程序补 `disable-library-validation` 后重签，要么把库写成 `LC_LOAD_DYLIB` 与主程序一起签。

## 攻击链与解题流程

### Step 1：定包结构与真实架构

**目的**：确认签名状态、被执行的切片、是否带 quarantine，避免改错架构。
**命令**：`file` → `lipo -info` → `codesign -dvvv` → `xattr -l`，把 `CDHash`、`flags`、`Authority` 记进笔记。
**失败分支**：`codesign` 报 not signed 时先 `otool -l | grep LC_CODE_SIGNATURE` 区分“被剥离”与“本来就无签名”；fat 二进制先 `lipo -thin arm64` 再动手。

### Step 2：导出签名与 entitlements

**目的**：拿到 DR、entitlements、TeamID，判断题目是“伪造证书”还是“重签加权”。
**命令**：`codesign -d --entitlements :- App.app > ents.plist`；`codesign -d -r- App.app` 取 DR；`jtool2 --sig ./bin` 看 blob 清单。
**失败分支**：只有 ad-hoc 时 DR 形如 `cdhash H"…"`，无法伪造 `Authority`，改走重签 + 伪造 entitlements，而不是去造证书链。

### Step 3：定位校验点

**目的**：把“跑不起来/校验失败”映射到具体函数或具体文件读取。
**命令**：静态看 `SecStaticCodeCheckValidity`、`SecCodeCheckValidity`、`SecTrustEvaluate` 的 xref；动态 `lldb -o 'b SecStaticCodeCheckValidity' -o run -- ./bin`。
**失败分支**：符号 stripped 时用 `strings` 找 `_CodeSignature`、`CodeResources`，或断 `open`/`stat` 看它读了包内哪些文件，再反向定位校验函数。

### Step 4：patch 并重签

**目的**：让改动后的二进制重新自洽，通过页哈希与资源封印。
**命令**：改字节 → `codesign --force --sign - ./bin`；改 `Info.plist` 或资源 → `codesign --force --deep --sign - App.app`。
**失败分支**：重签后仍 `Killed: 9`，检查是否漏签 `Contents/Frameworks`、`XPCServices`、helper；`--deep` 对嵌套 app 不可靠，逐个签完再整包验。

### Step 5：处理 Gatekeeper 与复现

**目的**：区分结构问题与策略问题，给出别人能复现的步骤。
**命令**：`xattr -dr com.apple.quarantine App.app`；`spctl -a -vv App.app`；`codesign --verify --deep --strict --verbose=4 App.app`。
**失败分支**：`spctl` 仍 rejected 且 `source=Unnotarized Developer ID`，说明门禁只能靠去隔离或本机策略绕过，伪造公证票据不可行（票据由 Apple 签名，且按 cdhash 索引）。

## 常见变体与绕过

- **patch 后未重签**：`codesign --verify` 报 `invalid signature`，arm64 直接 `Killed: 9`；改完立刻 `codesign --force --sign -`。
- **entitlements 提权**：`get-task-allow` 开调试、`disable-library-validation` 开注入、`allow-unsigned-executable-memory` 开 RWX，三者按需组合后 `ldid -S` 重签。
- **`LC_ENCRYPTION_INFO_64` 加密段**：`cryptid=1` 时 `__TEXT` 前段是密文，静态反编译全是垃圾指令；从进程 dump 或换用未加密切片。
- **资源封印不一致**：改包内任意文件都可能导致启动崩溃，报 `a sealed resource is missing or invalid`，必须整包重签。
- **Fat binary 打错切片**：x86_64 改得再对，Apple Silicon 跑的仍是 arm64 片；`lipo -info` 先确认。
- **嵌套组件漏签**：`Frameworks`/`XPCServices`/`PlugIns` 各自独立签名，`--deep` 有漏网，需先内后外逐层签。
- **Gatekeeper 假阳性**：`spctl` 拒 + `codesign` 过 = 公证/隔离问题；先 `xattr` 再谈二进制。

## 工具与脚本模板

信息收集与验证：

    codesign -dvvv --entitlements :- App.app 2>&1 | head -40
    codesign --verify --deep --strict --verbose=4 App.app
    otool -l ./bin | grep -A4 LC_CODE_SIGNATURE
    otool -l ./bin | grep -A6 LC_BUILD_VERSION
    otool -L ./bin
    spctl -a -vv App.app; xattr -l App.app
    xcrun stapler validate App.app
    jtool2 --sig ./bin

用 LIEF 手工走 SuperBlob（比 `codesign` 更适合脚本化比对）：

    # 存成 sigparse.py，跑 python3 sigparse.py ./bin
    import lief, sys
    b = lief.MachO.parse(sys.argv[1]).at(0)
    sig = b.code_signature
    print("dataoff", hex(sig.data_offset), "size", hex(sig.data_size))
    raw = bytes(sig.raw_signature)              # 以 fade0cc0 开头
    print(raw[:12].hex())                       # magic + length + count
    for i in range(int.from_bytes(raw[8:12], "big")):
        e = raw[12 + i * 8: 20 + i * 8]
        print("type", int.from_bytes(e[:4], "big"), "off", int.from_bytes(e[4:], "big"))

重签与注入闭环：

    codesign --force --sign - ./bin                  # 单文件 ad-hoc
    codesign --remove-signature App.app/Contents/MacOS/App
    codesign --force --deep --sign - App.app         # 整包
    ldid -Sents.plist ./bin && ldid -e ./bin          # 无 Xcode 注入
    insert_dylib --inplace @rpath/libhook.dylib ./bin
    optool install -c load -p @rpath/libhook.dylib -t ./bin

动态断点：

    lldb ./bin
    (lldb) b SecStaticCodeCheckValidity
    (lldb) b SecCodeCheckValidity
    (lldb) b cs_validate_page        # 内核符号，需 kernel debug kit 与关 SIP
    (lldb) run

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `codesign --verify` 通过但启动 `Killed: 9` | 页哈希/资源封印失配或嵌套组件未签 | `--deep --strict --verbose=4` 定位，先内后外重签 |
| 改了字节行为不变 | `cs_validate_page` 惰性校验且进程未重启 | 重启进程，必要时拷到新路径再跑 |
| `spctl -a -vv` 报 `rejected` 但 CDHash 正常 | 未公证，或带 `com.apple.quarantine` | 读 `source=`，`xattr -dr` 去隔离 |
| `DYLD_INSERT_LIBRARIES` 完全无效果 | hardened runtime 或 `CS_RESTRICT` 忽略环境变量 | 改 `LC_LOAD_DYLIB` 重签，或 `lldb -p` attach |
| `ldid -S` 后仍然闪退 | 只签了主二进制，bundle 其他组件还是旧签名 | `codesign --force --deep` 重签整包 |
| `cafebabe` 改一处无效 | 打错架构切片 | `lipo -info`/`otool -arch` 确认实际执行片 |

## 进阶方向

- arm64e 与 PAC：patch 指针常量会被 `autia`/`braa` 打崩，需改用数据流 patch 或整段替换。
- dyld shared cache：系统库不在磁盘 Mach-O 里，用缓存提取工具还原后再看 `LC_CODE_SIGNATURE`。
- 公证票据与 `syspolicyd` 策略库逆向：ticket 格式与 SQLite 策略库是取证与绕过研究的交叉点。
- 内核侧 `cs_validate_page`/`ubc_cs_validate` 与 SIP、AMFI 的交互，适合从 xnu 源码搭实验环境验证。
- `__LINKEDIT` 重排与 `codesign_allocate`：自写注入工具时手工扩签名区、修 `LC_CODE_SIGNATURE` 与 `datasize`。
- Intel 与 Apple Silicon 的准入差异：x86_64 仍可跑未签名可执行文件，arm64 必须至少 ad-hoc 签名，这决定补丁后是否可以“不签就跑”。

## 参考来源

- Apple `codesign(1)`、`stapler(1)`、`spctl(8)` man pages
- Apple 开源 Security 框架中的代码签名实现（CodeDirectory、SuperBlob、Requirements 定义）
- xnu 源码 `bsd/kern/ubc_subr.c` 的 `cs_validate_page` 与 `osfmk/kern/cs_blobs.h`
- Apple 开发者文档《Notarizing macOS software before distribution》
- Mothers Ruin《Archaeology》的 Code Signing 与 Notarization Tickets 章节
- `ldid`（Procursus 版）、`jtool2`、LIEF 的 Mach-O 解析文档
