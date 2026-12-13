---
title: "CTF Reverse - macOS 代码签名与公证规避"
categories: ["reverse"]
topics:
  - "Mach-O 内嵌签名结构"
  - "CodeDirectory 页哈希与 flags"
  - "ad-hoc 签名与 Gatekeeper"
  - "公证与 hardened runtime"
  - "quarantine 与 spctl 判定"
  - "entitlements 滥用边界"
  - "universal 与 arm64e 差异"
signals:
  - "otool -l 无 LC_CODE_SIGNATURE 段但文件仍是 Mach-O 可执行"
  - "codesign -dv --verbose=4 输出 Signature=adhoc 或 CodeDirectory flags=0x2"
  - "xattr -p com.apple.quarantine 返回 0081 开头的四段十六进制值"
  - "spctl --assess 退出码为 3 且输出 rejected"
  - "codesign --verify --strict 报 code object is not signed at all"
  - "进程在 Apple Silicon 上被立即杀死且统一日志出现 AMFI 校验失败"
  - "CodeDirectory 的 codeLimit 小于文件实际大小、页哈希只覆盖部分节"
  - "签名 blob 的 special slot -5 与磁盘 entitlements 不一致"
load_when: "目标为 macOS Mach-O 或 .app、需要在无证书环境做 ad-hoc 重签、判断 Gatekeeper/公证/隔离属性为何拦截、或用 entitlements 与 hardened runtime 解释注入失败原因时加载"
---

# CTF Reverse - macOS 代码签名与公证规避

> **适用版本**：macOS 10.15 Catalina ～ 15 Sequoia（Intel 与 Apple Silicon 双架构）；Xcode 15/16 自带 codesign 与 notarytool；rcodesign 0.27+；ldid 2.1.5+。签名结构本身自 10.9 起未变，变化集中在 Gatekeeper 判定策略与 arm64e。
> **最后更新**：2026-12-13
> **覆盖**：LC_CODE_SIGNATURE 定位、CodeDirectory 字段与页哈希、ad-hoc 重签、公证与 hardened runtime、quarantine/spctl 判定链、entitlements 滥用边界、universal/arm64e 差异、检测侧证据。不含通用 Mach-O 逆向教学。
> **参考**：Apple TN3126/TN3127、codesign(1)、spctl(8)、EndpointSecurity 文档、rcodesign/ldid 源码。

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

macOS 侧的 triage 顺序与 Windows 相反：先看**签名在不在、覆盖到哪**，再看**能不能跑**。因为 Apple Silicon 上"没签名"和"签名坏了"是两种完全不同的死法——前者 `zsh: killed`，后者 `Killed: 9` 且日志里有 AMFI 记录。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `otool -l` 无 `LC_CODE_SIGNATURE` | 完全未签名 | 看是否 ad-hoc 重签能救；arm64 原生二进制必死 |
| `LC_CODE_SIGNATURE` 的 `datasize` < 0x1000 | 签名被截断/伪造 | 解析 SuperBlob 校验 blob 边界 |
| `codesign -dv` 输出 `Signature=adhoc` | ad-hoc（`-s -`）签名 | 本地可跑，Gatekeeper 必拒 |
| CodeDirectory `flags` 含 `0x2` | CS_ADHOC 位 | 同上；无 team_id，ES 事件里为空 |
| CodeDirectory `flags` 含 `0x10000` | hardened runtime | 检查是否有 `disable-library-validation` |
| `spctl --assess` 退出码 3 | 被判定拒绝 | 读 `--verbose=4` 的 source 字段区分"未签名/未公证" |
| `xattr -p com.apple.quarantine` 非空 | 文件来自下载，触发首启评估 | 记录四段值，判断是否被人为清除 |
| `codesign --verify` 报 `detritus not allowed` | bundle 内有 xattr/资源被改 | 清 xattr 后重验，别急着重签 |
| `file` 显示 `Mach-O universal binary` | fat 文件，多架构各自签名 | `lipo -info` + 按 arch 分别验证 |
| 统一日志有 `AMFI: code signature validation failed` | 内核级签名校验失败 | 抓 `amfid` 日志与崩溃报告 |
| `LC_MAIN`（0x28）缺失或 `entryoff` 指向 `dyld` 桩 | 入口点被壳/加载器改写 | `otool -l ... \| grep -A2 LC_MAIN` 与 `__TEXT` 段对照 |
| `__TEXT` 段熵 > 7.0 且 CodeDirectory `codeLimit` 覆盖不到段尾 | 后追加代码或加壳，签名未覆盖 | 用工具段脚本比 `codeLimit` 与段边界 |
| `LC_LOAD_DYLIB` 指向 `/tmp` 或 `@rpath` 之外 | 依赖劫持/注入残留 | `otool -L` 全量列出并核对签名覆盖 |

一个常被误判的点：`codesign --verify` 通过 ≠ 能启动。Gatekeeper 与 notarization 是**分发策略**，amfid 与 library validation 是**加载策略**，两者独立。CTF 里常见"verify 全绿但双击打不开"，看的是 `spctl` 与 quarantine，不是 codesign。

## 核心知识点

### 从 LC_CODE_SIGNATURE 到 CodeDirectory

Mach-O 64 头固定 32 字节：`magic(4) cputype(4) cpusubtype(4) filetype(4) ncmds(4) sizeofcmds(4) flags(4) reserved(4)`，`ncmds` 个 load command 从 0x20 开始顺序排列，每条以 `cmd(4) cmdsize(4)` 开头。

`LC_CODE_SIGNATURE = 0x1d`，结构是 `linkedit_data_command`：`cmd(4) cmdsize(4) dataoff(4) datasize(4)`，`dataoff` 是**相对当前 slice 起始**的文件偏移。fat 文件必须按 slice 加上 `fat_arch.offset` 才是绝对位置。

签名本体是 SuperBlob（大端）：

| 字段 | 长度 | 取值 |
| --- | --- | --- |
| `magic` | 4 | `0xFADE0CC0`（embedded signature） |
| `length` | 4 | 整个 superblob 长度 |
| `count` | 4 | blob 个数 |
| index[i] | 8×count | `type(4, BE)` + `offset(4, BE)`，offset 相对 superblob 起点 |

常见 blob type：`0` CodeDirectory、`2` Requirements、`3` ResourceDir、`5` Entitlements（XML plist）、`7` DER entitlements。CodeDirectory 的 magic 是 `0xFADE0C02`，偏移布局：`magic(0) length(4) version(8) flags(0xC) hashOffset(0x10) identOffset(0x14) nSpecialSlots(0x18) nCodeSlots(0x1C) codeLimit(0x20) hashSize(0x24) hashType(0x25) platform(0x26) pageSize(0x27) spare2(0x28)`。

`hashType`：1=SHA1、2=SHA256、3=SHA256 截断 20 字节、4=SHA384。`pageSize` 是 log2，12 表示 4096 字节页。`codeLimit` 是签名覆盖的字节上界——若它远小于文件大小，说明签名是后来"贴"上去的，`__LINKEDIT` 尾部可能被追加过内容。

### 页哈希、特殊槽与"改哪里必须重签"

CodeDirectory 的 `nCodeSlots` 个槽覆盖 `[0, codeLimit)`，每页一个哈希；`nSpecialSlots` 是**负索引**的特殊槽，从 `hashOffset` 往前数：

| 特殊槽 | 对应 blob | 作用 |
| --- | --- | --- |
| -1 | Info.plist（bundle） | 绑定 Info.plist |
| -2 | Requirements | 指定 designated requirement |
| -3 | ResourceDir | 绑定 `_CodeSignature/CodeResources` |
| -5 | Entitlements | 绑定 entitlements plist |

所以改 entitlements 必须重签：它被 -5 槽哈希覆盖。反过来，只改 Info.plist 里无关字段也会让 -1 槽失配，`codesign --verify` 报 `invalid signature (code or signature have been modified)`。

页哈希只覆盖代码段到 `codeLimit`；资源文件由 `CodeResources` 单独封存（v2 格式，含文件哈希与规则）。因此"替换 `Contents/Resources` 里的文件但不重签"会先过页哈希、再被资源封存拦下，报错文本是 `resource envelope is obsolete` 或 `a sealed resource is missing or invalid`（随 macOS 版本不同，**未验证**逐版本差异）。

### ad-hoc 签名与 Gatekeeper 的判定顺序

`codesign -s -` 生成 ad-hoc 签名：没有证书链、没有时间戳、CodeDirectory `flags=0x2(adhoc)`、没有 `TeamIdentifier`。它解决的是"**内核允许加载**"（Apple Silicon 上必须有至少 ad-hoc 签名），不解决"**Gatekeeper 允许打开**"。

Gatekeeper 的实际判定链（10.15+）：

1. 文件是否带 `com.apple.quarantine` xattr。没有 → **不评估**，直接放行（这是本地测试绕过的根基）。
2. 有 → `syspolicyd` 检查签名是否由 Developer ID 签发、是否公证。
3. 未公证的 Developer ID 应用在 10.15+ 首启被拦；ad-hoc/未签名一律拦。
4. 用户手动放行：macOS 13–14 可 Control-click → Open；**macOS 15 Sequoia 取消了这条路径**，只能去"系统设置 → 隐私与安全性 → 仍要打开"。

所以"规避"在工程上分三种，别混：本地跑（删 quarantine + ad-hoc）、分发跑（Developer ID + 公证）、CTF 沙箱跑（通常两者都要，且注意沙箱可能预置了 quarantine 或反之）。

### 公证与 hardened runtime

公证（notarization）是上传产物给 Apple 扫描、拿 ticket 的过程：`xcrun notarytool submit X.zip --keychain-profile <profile> --wait`，成功后 `xcrun stapler staple X.app` 把 ticket 附到 bundle 上，`xcrun stapler validate X.app` 校验。没有 staple 的产物首次启动需要联网向 Apple 查询，离线机器会失败——这是 CTF 离线环境里最常见的一条死路。

公证的前置条件里，hardened runtime（`codesign --options runtime`，CodeDirectory `flags` 的 `0x10000`）在 10.15 SDK 之后基本是硬要求。hardened runtime 打开后：

- `DYLD_INSERT_LIBRARIES` 等 DYLD_* 环境变量被剥离，注入失效；
- library validation 默认启用（可能出现 `0x2000 require-lv`），只允许加载同 team 或 Apple 签名的库；
- 除非显式加 entitlement 放开，否则 JIT 需要 `MAP_JIT`。

这三条决定了"为什么我注入了 dylib 但没生效"——先看 flags 里有没有 0x10000，再看他有没有对应 entitlement。

### quarantine、provenance 与 spctl

`com.apple.quarantine` 的值是四段分号分隔：`flags(十六进制);timestamp(Unix 十六进制);agent;UUID`，例如 `0081;65f1a2b3;Safari;7A3B2C1D-...`。`flags` 是位掩码（0x1 表示下载来源，其余位含义随版本演进，**未验证**完整定义）。删除用 `xattr -dr com.apple.quarantine <path>`。

macOS 13 起还会写 `com.apple.provenance`，用于追踪产物来源；只删 quarantine 不删 provenance 仍会留下取证痕迹（**未验证**其是否参与 Gatekeeper 判定）。

`spctl --assess --type execute --verbose=4 <path>` 是策略判定的命令行入口，接受时打印 `accepted source=Notarized Developer ID`，拒绝时打印 `rejected` 并给原因，退出码 3。策略数据库在 `/var/db/SystemPolicy`，直接改它需要关 SIP 且不属于常规路径。`spctl --status` 输出 `assessments enabled` 表示 Gatekeeper 总开关开着。

### entitlements 滥用边界

entitlements 在签名 blob type 5（XML）与 7（DER）里，被 CD 的 -5 特殊槽覆盖，所以"改 entitlements"等于"重签"。常用项及其边界：

| entitlement | 效果 | 边界 |
| --- | --- | --- |
| `com.apple.security.cs.disable-library-validation` | 允许加载异 team/未签名 dylib | 对平台二进制（`is_platform_binary=true`）无效 |
| `com.apple.security.cs.allow-unsigned-executable-memory` | 允许 JIT 写可执行内存 | 不等于关闭页保护，需配合 `MAP_JIT` 语义 |
| `com.apple.security.cs.disable-executable-page-protection` | 允许改可执行页 | 调试器场景常用，对 SIP 路径无效 |
| `com.apple.security.get-task-allow` | 允许 `task_for_pid` 附加调试 | 发布版带此位等于开放调试口，是强检测特征 |
| `com.apple.private.*` | 系统私有能力 | AMFI 在 exec 时校验，普通签名拿不到 |

关键限制：这些 entitlement 只在 hardened runtime 语境下有"放开"意义；对未开 runtime 的二进制，library validation 本来就不生效，加 entitlement 反而留下异常特征。检测侧 `codesign -d --entitlements :-` 一行就能列出全部条目。

### universal binary 与 arm64e

fat 头大端：`magic(0xCAFEBABE) nfat_arch(4)`，每个 `fat_arch` 20 字节（64 位版 32 字节）：`cputype cpusubtype offset size align`。各 slice 独立签名，`dataoff` 都是 slice 相对偏移。

- 重签 universal 文件必须一次覆盖所有 slice，且用 `--preserve-metadata=entitlements,requirements,flags,runtime` 保留原属性；只签一个架构，另一个会 `invalid signature`。
- arm64e 的 `cpusubtype` 是 `0x80000002`，带指针认证（PAC）。第三方工具链不应产出 arm64e slice——Apple 把 arm64e 留给平台二进制，混入后行为**未验证**但通常表现为加载拒绝。
- Apple Silicon 上**所有**可执行代码至少要有 ad-hoc 签名，`codesign --remove-signature` 的结果不是"回到未签名"，而是"无法执行"。

## 攻击链与解题流程

### Step 1 结构定位：有没有签名、覆盖到哪

**目的**：确定样本是未签名、ad-hoc、Developer ID 还是公证产物，决定后面走"重签"还是"只清属性"。

**命令**：

```bash
file ./Sample.app/Contents/MacOS/Sample
otool -l ./Sample.app/Contents/MacOS/Sample | grep -A3 LC_CODE_SIGNATURE
codesign -dv --verbose=4 ./Sample.app 2>&1 | grep -E "Identifier|Format|CodeDirectory|Signature|TeamIdentifier"
xattr -l ./Sample.app
```

**失败分支**：`codesign -dv` 报 `code object is not signed at all`（退出码 1）说明完全未签名，直接转 Step 3 重签；`otool -l` 有 `LC_CODE_SIGNATURE` 但 `codesign -dv` 读不出来，说明 `dataoff/datasize` 越界（被截断），用 Step 2 的脚本量一下 blob 边界。

### Step 2 校验签名与资源封存

**目的**：区分"签名结构坏"和"文件内容被改"，两者的修复路径不同。

**命令**：

```bash
codesign --verify --strict --verbose=4 ./Sample.app; echo "verify_rc=$?"
codesign -d --entitlements :- ./Sample.app 2>/dev/null
spctl --assess --type execute --verbose=4 ./Sample.app; echo "spctl_rc=$?"
```

**失败分支**：`resource fork, Finder information, or similar detritus not allowed` 是 bundle 内文件带 xattr（常见于解压/复制），先 `xattr -cr ./Sample.app` 再验；`invalid signature (code or signature have been modified)` 是页哈希失配，只能重签；`spctl` 通过但 `codesign` 失败，说明策略看的是公证 ticket 而非本地完整性，别被误导。

### Step 3 修改并 ad-hoc 重签

**目的**：在无证书环境下让改动后的二进制重新可加载，并保留原 entitlements 与 runtime 位。

**命令**：

```bash
# 改依赖路径（会破坏签名）
install_name_tool -change /old/lib.dylib @rpath/lib.dylib \
  ./Sample.app/Contents/MacOS/Sample
# 保留原属性重新 ad-hoc 签名（-f 覆盖旧签名）
codesign --force --sign - --preserve-metadata=entitlements,requirements,flags,runtime \
  ./Sample.app
# 复核
codesign --verify --strict --verbose=2 ./Sample.app && echo resigned_ok
```

**失败分支**：`install_name_tool: changing install names or rpaths can't be redone for: ... (for architecture arm64) because larger updated load commands do not fit` 是头空间不足，需重新编译时加 `-headerpad_max_install_names`，或把替换串改短；`The specified item could not be found in the keychain` 说明 `-s` 给的不是 `-` 而是一个不存在的 identity；重签后仍 `Killed: 9`，检查是否误删了 `runtime` 位而二进制依赖 JIT。

### Step 4 隔离属性与首启评估

**目的**：复现或绕过 Gatekeeper 的首启判定，并留下可解释的取证轨迹。

**命令**：

```bash
xattr -p com.apple.quarantine ./Sample.app
# 人为打标以便复现（本地构建默认没有该属性）
xattr -w com.apple.quarantine "0081;$(printf '%x' $(date +%s));Safari;00000000-0000-0000-0000-000000000000" ./Sample.app
# 观察策略守护进程
log stream --predicate 'process == "syspolicyd"' --level debug
```

**失败分支**：`xattr: No such file: ...` 说明属性本来就不存在，Gatekeeper 根本不会评估，别在这里找原因；`Operation not permitted` 是 SIP 保护路径，换 `~/tmp` 下的副本再试；`log stream` 无输出是 predicate 太窄，改用 `log show --last 2m --predicate 'eventMessage CONTAINS "quarantine"'`。

### Step 5 公证状态与检测侧取证

**目的**：确认产物是否真正可分发（有 ticket），并从系统日志侧收集签名失败的证据链。

**命令**：

```bash
# 公证流程（需要 Apple Developer 账号，离线环境不可用）
ditto -c -k --keepParent Sample.app Sample.zip
xcrun notarytool submit Sample.zip --keychain-profile "AC" --wait
xcrun stapler staple Sample.app && xcrun stapler validate Sample.app
# 检测侧：AMFI 与 syspolicyd 记录
log show --last 5m --predicate 'eventMessage CONTAINS "AMFI" OR process == "amfid"' | tail -30
```

**失败分支**：`stapler: The staple and validate action failed! Error 65` 是 ticket 没拿到或签名在公证后被改，回退到 Step 3 重签再提交；`The software is not signed with a valid Developer ID certificate` 说明证书链不完整或没开 hardened runtime；`notarytool` 需要联网与 App Store Connect 凭据，离线只能做 ad-hoc 本地验证，结论里要写"未验证可分发"。

## 常见变体与绕过

1. **ad-hoc + 删 quarantine** → 适用：本地/沙箱验证；与主线差异：无证书链，`spctl` 必拒，但 amfid 放行。
2. **Developer ID + 公证 + staple** → 适用：真实分发；差异：需要付费账号、联网、hardened runtime。
3. **hardened runtime + `disable-library-validation`** → 适用：注入第三方 dylib；差异：只对非平台二进制有效，平台二进制上 entitlement 被忽略。
4. **只开 runtime 不加 entitlement** → 适用：想"看起来正常"；差异：`DYLD_INSERT_LIBRARIES` 被剥离，注入静默失败。
5. **universal 只重签一个架构** → 适用：单架构调试；差异：另一架构校验失败，分发时崩溃。
6. **替换资源不重签** → 适用：改图标/配置；差异：页哈希可能通过，但 `CodeResources` 封存拦下。
7. **`codesign --remove-signature`** → 适用：回退到"干净"状态；差异：Apple Silicon 上直接不可执行，Intel 上可能仍能跑（未验证逐版本）。
8. **`--deep` 递归重签嵌套 bundle** → 适用：快速重签 app + framework；差异：10.15 起 `--deep` 被标记为不推荐，顺序错会留下内层旧签名。
9. **只改 `CodeResources`** → 适用：伪造资源封存；差异：`CodeResources` 自身被 -3 槽覆盖，改完必失配。
10. **arm64e slice 混入** → 适用：对接 Apple 私有框架；差异：第三方签名通常不被接受，行为未验证。

## 工具与脚本模板

| 工具 | 版本 | 用途与关键参数 |
| --- | --- | --- |
| codesign | Xcode 15/16 自带 | 签名/校验，`-dv --verbose=4`、`--force -s -` |
| spctl | 系统自带 | 策略评估，`--assess --type execute --verbose=4` |
| xattr | 系统自带 | 读写隔离属性，`-p/-w/-dr com.apple.quarantine` |
| otool | Xcode 自带 | 列 load command，`-l` 找 `LC_CODE_SIGNATURE` |
| install_name_tool | Xcode 自带 | 改依赖路径，`-change`，改完必须重签 |
| lipo | Xcode 自带 | fat 拆分合并，`-info`、`-thin arm64` |
| security | 系统自带 | 查证书与 identity，`find-identity -v -p codesigning` |
| ldid | 2.1.5+ | 无 Xcode 环境 ad-hoc 签名，`-S`、`-e` 导出 entitlements |
| rcodesign | 0.27+ | 跨平台签名/公证，`sign`、`notary-submit` |
| notarytool | Xcode 13+ | 提交公证，`submit --wait --keychain-profile` |
| stapler | Xcode 13+ | 附加 ticket，`staple`、`validate` |
| LIEF | 0.15+ | Python 解析 Mach-O 与签名，`fatbin.parse` |

脚本解析 thin/fat Mach-O 的 `LC_CODE_SIGNATURE`，解出 SuperBlob 索引与 CodeDirectory 关键字段，用来快速判断"签名覆盖了多少"和"是 ad-hoc 还是硬化的"。输入是单个可执行文件路径，输出每个 slice 一行。

```python
# macho_sig_scan.py —— 解析 Mach-O 内嵌签名，输出 CodeDirectory 关键字段
# 用法: python macho_sig_scan.py /Applications/Foo.app/Contents/MacOS/Foo
# 输出: 每个 arch slice 的签名偏移、blob 数、CD flags 解码、哈希类型、页大小
import argparse
import struct

LC_CODE_SIGNATURE = 0x1D
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02

FLAGS = {0x1: "valid", 0x2: "adhoc", 0x4: "get-task-allow", 0x8: "installer",
         0x10: "forced-lv", 0x20: "invalid-allowed", 0x100: "hard", 0x200: "kill",
         0x400: "check-expiration", 0x800: "restrict", 0x1000: "enforcement",
         0x2000: "require-lv", 0x4000: "entitlements-validated",
         0x8000: "nvram-unrestricted", 0x10000: "runtime", 0x20000: "linker-signed"}
HASH_TYPES = {1: "sha1", 2: "sha256", 3: "sha256-trunc20", 4: "sha384"}


def slices(data):
    """fat 二进制逐个产出 (offset,size)；thin 直接返回整段。"""
    if len(data) < 8:
        return
    magic = struct.unpack(">I", data[:4])[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        yield 0, len(data)
        return
    n, pos = struct.unpack(">I", data[4:8])[0], 8
    for _ in range(n):
        if magic == FAT_MAGIC:
            _c, _s, off, size, _a = struct.unpack(">iiIII", data[pos:pos + 20])
            pos += 20
        else:
            _c, _s, off, size, _a, _r = struct.unpack(">iiQQII", data[pos:pos + 32])
            pos += 32
        yield off, size


def flag_str(v):
    return "|".join(n for b, n in FLAGS.items() if v & b) or "none"


def scan(data, off):
    """在一个 slice 内定位 LC_CODE_SIGNATURE 并解析 SuperBlob/CodeDirectory。"""
    magic, _cpu, _sub, _ft, ncmds, _sz, _fl, _rsv = struct.unpack_from("<IiiIIIII", data, off)
    if magic != 0xFEEDFACF:
        return None
    pos, sig = off + 32, None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_CODE_SIGNATURE:
            sig = struct.unpack_from("<II", data, pos + 8)  # dataoff,datasize
            break
        pos += cmdsize
    if not sig:
        return None
    base = off + sig[0]
    if struct.unpack_from(">I", data, base)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        return None
    count = struct.unpack_from(">I", data, base + 8)[0]
    out = {"sig_off": sig[0], "sig_size": sig[1], "blobs": count}
    for i in range(count):
        _t, boff = struct.unpack_from(">II", data, base + 12 + i * 8)
        cd = base + boff
        if struct.unpack_from(">I", data, cd)[0] != CSMAGIC_CODEDIRECTORY:
            continue
        (_m, _l, ver, flags, _ho, ident, nsp, ncode, limit,
         hsize, htype, _plat, page, _sp) = struct.unpack_from(">IIIIIIIIIBBBBI", data, cd)
        end = data.find(b"\x00", cd + ident)
        out.update({
            "cd_version": "0x%x" % ver,
            "flags": "0x%x(%s)" % (flags, flag_str(flags)),
            "identifier": data[cd + ident:end if end > 0 else cd + ident + 64].decode("utf-8", "replace"),
            "special_slots": nsp, "code_slots": ncode, "code_limit": limit,
            "hash": "%s/%d" % (HASH_TYPES.get(htype, htype), hsize),
            "page": (1 << page) if page else "infinite",
            "covered": round(limit / max(len(data) - off, 1), 3),
        })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    a = ap.parse_args()
    data = open(a.image, "rb").read()
    for off, size in slices(data):
        info = scan(data, off)
        print("slice @0x%x size=0x%x -> %s" % (off, size, info or "no embedded signature"))


if __name__ == "__main__":
    main()
```

判读：`flags` 里同时出现 `adhoc` 与 `runtime`，说明是"ad-hoc 但按 hardened 方式签名"，`DYLD_INSERT_LIBRARIES` 仍会被剥离；`covered` 明显偏离 1.0 说明签名只覆盖文件前段；`special_slots` 为 0 意味着连 Info.plist/entitlements 都没绑定，多半是伪造签名。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `codesign --verify` 通过当成"能打开" | 双击被 Gatekeeper 拦 | `spctl --assess --type execute -vv` 看 source |
| 在 Apple Silicon 上删签名"回到未签名态" | 执行即 `zsh: killed` | `codesign -dv` 报 not signed 且 `sysctl hw.optional.arm64` 为 1 |
| 只删 quarantine 不清 provenance | 仍留下载来源痕迹 | `xattr -l` 同时看两个属性 |
| 改完 entitlements 不重签 | `invalid signature` 或 entitlement 不生效 | `codesign --verify --strict` + 重签后比对 -5 槽 |
| 只重签 universal 的一个架构 | 另一架构启动崩 | `codesign --verify --arch arm64`/`--arch x86_64` 分别跑 |
| 认为 `--deep` 能修好嵌套签名 | 内层 framework 仍旧签名 | `codesign --verify --deep --strict` 输出定位到子组件 |
| 在 SIP 保护路径上改二进制 | `Operation not permitted` | 复制到 `~/tmp` 操作，`csrutil status` 确认 SIP |

## 进阶方向

- **读 TN3126/TN3127**：Apple 官方把 CodeDirectory 的槽、哈希、requirements 讲得比任何逆向文章都准，是判读伪造签名的基准。
- **EndpointSecurity 的 `es_process_t`**：`codesigning_flags`、`team_id`、`cdhash` 是主机侧检测签名异常的权威字段，写 ES 客户端比解析 `log stream` 稳。
- **rcodesign 的跨平台签名**：在没有 macOS 的机器上生成/校验签名，理解 "签名是纯数据操作" 这一点对 CTF 环境构造很有用。
- **amfid 与 library validation 的交互**：弄清平台二进制、SIP、entitlement 三者的优先级，能解释大部分"明明签了却加载失败"。

## 参考来源

- [TN3126: Inside Code Signing: Hashes](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes) （访问于 2026-12-13）
- [TN3127: Inside Code Signing: Requirements](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements) （访问于 2026-12-13）
- [Notarizing macOS software before distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) （访问于 2026-12-13）
- [Endpoint Security 框架文档](https://developer.apple.com/documentation/endpointsecurity) （访问于 2026-12-13）
- [rcodesign（apple-platform-rs）](https://github.com/indygreg/apple-platform-rs) （访问于 2026-12-13）
- [ldid 签名工具](https://github.com/ProcursusTeam/ldid) （访问于 2026-12-13）
- [LIEF 文档](https://lief.re/) （访问于 2026-12-13）
- [jtool2](https://www.newosxbook.com/tools/jtool.html) （访问于 2026-12-13）
- [About Gatekeeper（Apple 支持）](https://support.apple.com/en-us/102445) （访问于 2026-12-13）
