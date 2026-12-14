---
title: "CTF Mobile - iOS Keychain 与数据保护"
categories: ["mobile"]
topics:
  - "kSecAttrAccessible 各保护等级与锁屏可读性"
  - "access group 与 keychain-access-groups entitlement"
  - "keychain-2.db 表结构与加密边界"
  - "越狱导出、模拟器明文库与无越狱替代路径"
  - "卸载残留、iCloud 同步与备份迁移"
  - "与 NSUserDefaults、文件保护类的分工判据"
signals:
  - "二进制出现 SecItemAdd / SecItemCopyMatching / SecItemUpdate"
  - "常量字符串含 kSecAttrAccessibleWhenUnlocked 或 kSecAttrAccessGroup"
  - "entitlements 含 keychain-access-groups 且值带 TeamID 前缀"
  - "设备存在 /private/var/Keychains/keychain-2.db"
  - "模拟器数据目录出现 keychain-2-debug.db"
  - "应用设置页出现「记住密码」「自动登录」「指纹解锁」"
  - "备份产物包含 Library/Preferences 但无 Keychain 目录"
load_when: "目标出现上述信号、需要判断密钥/凭据存储位置与提取路线时加载本文"
---

# CTF Mobile - iOS Keychain 与数据保护

> **适用版本**：iOS 9–18（`kSecAttrAccessibleAlways` 自 iOS 12 起废弃；模拟器明文库行为随 Xcode 版本略有差异）
> **最后更新**：2026-12-13
> **覆盖**：保护等级语义、access group 隔离、keychain-2.db 结构、越狱/模拟器/备份三条提取路线、卸载残留与常见误用
> **参考**：Apple Keychain Services、Apple Platform Security、OWASP MASTG、objection/libimobiledevice 文档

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

Keychain 类题的关键不是「能不能 dump」，而是「dump 出来能不能解密、在哪台设备上能解」。先按判据分流：

- **看到 `SecItemAdd`/`SecItemCopyMatching`/`SecItemUpdate` 符号**：说明用了系统 Keychain 而非自研存储，转 `### keychain-2.db 表结构与加密边界`。
- **看到 `kSecAttrAccessibleWhenUnlocked` 等常量**：说明代码显式设置了保护等级，锁屏态能否读由该等级决定，先记下取值。
- **看到 `kSecAttrAccessGroup` 或 entitlement 里 `keychain-access-groups`**：说明存在跨 App 共享，组名带 TeamID 前缀，可用它判断「换个包名还能不能读」。
- **看到 `kSecAttrSynchronizable = true`**：说明条目进 iCloud Keychain，可能在同账号其他设备上出现，提取面从单机扩到账号。
- **看到模拟器数据目录有 `keychain-2-debug.db`**：说明可直接用 sqlite 读，无需越狱，这是 CTF 里最快的一条路。
- **看到设备上有 `/private/var/Keychains/keychain-2.db` 且可读**：说明设备已越狱，但 `data` 列仍是密文，需要走 `securityd` 或 `SecItemCopyMatching`。
- **看到应用只把凭据写进 `NSUserDefaults`（`Library/Preferences/<bundleid>.plist`）**：说明根本没加密，直接 plist 读，不必碰 Keychain。
- **看到代码把 AES key 硬编码进二进制**：说明即使 Keychain 加密也形同虚设，`strings` + 交叉引用即可还原。
- **看到 `kSecAttrAccessibleAlways`**：说明是老代码（该常量 iOS 12 起废弃），锁屏也能读，提取条件最宽松。
- **看到应用在卸载重装后仍保持登录**：说明凭据留在 Keychain（系统不随卸载清理），可用「同 bundle id 重装」验证残留。

命中后的决策路径：

- 有模拟器产物 → 直接 sqlite 读 `genp`/`inet`，转 Step 2，不需要越狱。
- 只有真机且未越狱 → 走加密备份（带密码）或重签名 + Frida hook `SecItemCopyMatching`，不要浪费时间找 db 文件。
- 真机已越狱 → 用 `keychain_dumper` 或 objection `ios keychain dump`，转 Step 3。
- 条目 `pdmn` 为 `ak`/`ck` 且设备已解锁 → 可直接读出；若为 `aku`/`cku`，换机/换设备即解不开，注意结论边界。
- 组名带第三方 TeamID → 说明是共享 SDK 组，优先看该组下是否有 token。
- 只拿到备份 → 先确认备份是否加密，未加密备份不含 Keychain，直接转文件取证。

按序执行的补测清单（命中即止）：

1. `xcrun simctl get_app_container booted <bundleid> data` 定位模拟器容器，检查 `Library/Keychains/`。
2. `sqlite3 keychain-2-debug.db '.tables'` 与 `select svce,acct,pdmn from genp;` 先看元数据。
3. 真机：`frida-ps -Uai` 找 bundle，`objection -g <bundle> explore` 后执行 `ios keychain dump`。
4. 无越狱：`idevicebackup2 backup --full --password <pw> .` 生成加密备份，再解析 `Keychains` 相关 plist。
5. 静态侧：`strings -a <binary> | grep -Ei 'accessibility|accessgroup|service'` 找 service 名。
6. 若仍无线索，hook `SecItemCopyMatching` 打印 query 字典，反向确认 App 实际查询的类与属性。

## 核心知识点

### kSecAttrAccessible 保护等级与生效条件

| 常量 | 语义 | 锁屏后首次解锁前 | 迁移到新设备 |
| --- | --- | --- | --- |
| `kSecAttrAccessibleWhenUnlocked` | 解锁后可读 | 不可读 | 可随备份迁移 |
| `kSecAttrAccessibleAfterFirstUnlock` | 开机首次解锁后可读 | 不可读 | 可迁移 |
| `kSecAttrAccessibleAlways`（已废弃） | 任何时候可读 | 可读 | 可迁移 |
| `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | 解锁可读，不迁移 | 不可读 | 不可迁移 |
| `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | 首次解锁后可读，不迁移 | 不可读 | 不可迁移 |
| `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | 需已设密码，不迁移 | 不可读 | 不可迁移 |

- 默认值不是「最安全」而是 `kSecAttrAccessibleWhenUnlocked`（不显式设置时）；很多 App 因此被误判为「做了加密」。
- `ThisDeviceOnly` 类条目在加密备份恢复、换机迁移时会丢失，取证时表现为「备份里找不到」，不要误判为删除。
- `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` 在用户移除锁屏密码时会被系统**删除**，这是可验证的行为差异。
- 越狱设备上保护等级的作用被削弱：`securityd` 可被注入，`SecItemCopyMatching` 在设备解锁状态下会照常返回数据。
- 锁屏 + `WhenUnlocked` 时查询返回 `errSecInteractionNotAllowed`（-25308），这个错误码是判断保护等级生效的直接证据。
- iCloud Keychain 条目（`kSecAttrSynchronizable`）走端到端加密同步，本地 db 里可能只有元数据，需从同步链路侧考虑。
- 保护等级只保护「静态数据」，一旦 App 自身被 hook，等级不阻止明文返回，所以动态分析优先于硬解 db。

### access group 与 entitlements 隔离

- 每个 App 默认有一个 access group，等于其 `application-identifier`（`TeamID.BundleID`），条目 `agrp` 列即该值。
- 共享需要 `keychain-access-groups` entitlement，值必须以 TeamID 开头，如 `ABCDE12345.com.example.shared`。
- 访问非本组条目返回 `errSecMissingEntitlement`（-34018），这是重签名后「读不到旧数据」的典型原因。
- Keychain 组与 App Group 是两套机制：`com.apple.security.application-groups` 管共享容器，`keychain-access-groups` 管 Keychain。
- 重签名时若只改 bundle id 不改 TeamID，旧的 access group 仍可能命中，因此「换包名重装仍能读」是常见 CTF 路径。
- 组名大小写敏感，`com.Example.Shared` 与 `com.example.shared` 是两组，写错即读不到。
- 系统会在首次访问时缓存 access group，改 entitlement 后需重启设备或重装才生效，调试时容易误判。
- 企业签/自签场景下 TeamID 与 App Store 不同，跨签名方式的数据不互通，这一点决定了「能不能复用题目给的备份」。

### keychain-2.db 表结构与加密边界

- 设备路径 `/private/var/Keychains/keychain-2.db`；模拟器路径在容器外的 `Library/Keychains/keychain-2-debug.db`，两边表结构基本一致。
- 核心表：`genp`（通用密码）、`inet`（网络密码，含 `srvr`/`ptcl`/`port`）、`cert`（证书）、`keys`（密钥）、`agrp`（组映射）。
- `genp` 关键列：`svce`（service）、`acct`（account）、`data`（密文 blob）、`pdmn`（保护域代码）、`agrp`（组）、`cdat`/`mdat`（创建/修改时间）。
- `pdmn` 常见取值：`ak`（WhenUnlocked）、`ck`（AfterFirstUnlock）、`aku`/`cku`（对应 ThisDeviceOnly）、`akpu`（PasscodeSetThisDeviceOnly）；版本差异以实测为准。
- `data` 列是加密后的属性列表，密钥由 Secure Enclave 中的 class key 包装；**只拿到 db 文件无法解密**。
- 模拟器没有 Secure Enclave，`keychain-2-debug.db` 的 `data` 常可直接读出（Xcode 版本不同有差异），先试再判。
- 元数据（`svce`/`acct`/`agrp`/`pdmn`）始终是明文，足以回答「有没有存、存在哪个组、什么保护等级」。
- `tomb` 列标记已删除条目，取证时可用于恢复「删掉的凭据曾存在」这一事实。

```bash
# 模拟器/越狱机上先看元数据，再决定是否值得解 data
sqlite3 keychain-2-debug.db ".tables"
sqlite3 keychain-2-debug.db "select svce,acct,agrp,pdmn,length(data) from genp order by mdat desc;"
sqlite3 keychain-2-debug.db "select srvr,ptcl,acct,pdmn from inet;"
sqlite3 keychain-2-debug.db "select hex(data) from genp where svce='com.example.token' limit 1;" | head -c 200
```

### 越狱导出与无越狱替代路径

- 越狱机首选 `keychain_dumper`：以 `platform-application` entitlement 运行，遍历 `genp`/`inet`/`keys`/`cert` 并调用 `SecItemCopyMatching` 取明文。
- objection 的 `ios keychain dump` 等价于脚本化 `SecItemCopyMatching`，好处是不用自己处理 `kSecReturnData` 与类型分支。
- Frida hook `SecItemCopyMatching` 可以只在 App 自己查询时截获，避免全量 dump 触发风控。
- 未越狱设备可用「重签名 + 注入」：把 App 重签后装上，再 attach 读 Keychain（同 Team 数据仍在，但注意 access group 不匹配会 -34018）。
- 加密备份（`idevicebackup2 --password`）包含 Keychain 相关数据；未加密备份**不含** Keychain，这是最常见的取证坑。
- 模拟器路线最省事：`xcrun simctl get_app_container` 拿容器，直接 sqlite 读，无需任何越狱工具。
- 越狱设备上还可直接读 `securityd` 内存（`frida -U securityd`）拿 class key，但侵入性高、易崩溃，只在必须时用。
- 升级/降级 iOS 版本可能改变 keychain db 路径与表结构，写脚本时先 `.tables` 探测而不是硬编码列名。

```javascript
// frida：截获 App 自己的 Keychain 查询，打印 query 与返回
const SecItemCopyMatching = Module.findExportByName("Security", "SecItemCopyMatching");
Interceptor.attach(SecItemCopyMatching, {
  onEnter(args) {
    this.q = new ObjC.Object(args[0]).description().toString();
    console.log("[query] " + this.q);
  },
  onLeave(ret) {
    console.log("[ret] " + ret.toInt32());
  }
});
```

### 卸载残留、iCloud 与备份迁移

- iOS 上卸载 App **不会**删除其 Keychain 条目（iOS 10.3 测试版一度删除，正式版回退），因此「卸载重装仍登录」是正常现象。
- 残留导致的实际风险：同 bundle id 的仿冒包（同一 Team 签名）可直接继承凭据；不同 Team 因 access group 不同而读不到。
- iCloud Keychain 条目跨设备同步，本地 db 的 `sync` 列标记同步状态；取证时需同时考虑「本机没有但账号有」。
- 加密备份恢复会把 Keychain 条目迁到新设备（`ThisDeviceOnly` 除外），备份口令是唯一门槛。
- 应用删除后 iCloud 同步副本可能仍在，`kSecAttrSynchronizable` 的条目在重装后会被拉回。
- 迁移失败最常见原因是 TeamID 变化，表现为全部条目「消失」，实际是组名不匹配而非数据丢失。
- 取证视角的产物：`keychain-2.db`（元数据+密文）、加密备份中的 `Keychain` 相关 plist、`securityd` 内存、App 日志里的 token 片段。

### 与 NSUserDefaults、文件保护类的分工

- `NSUserDefaults` 落在 `Library/Preferences/<bundleid>.plist`，明文 XML/二进制 plist，无任何加密，是排查时的第一站。
- 文件保护类：`NSFileProtectionComplete`、`CompleteUnlessOpen`、`CompleteUntilFirstUserAuthentication`（默认）、`None`，只作用于文件，不作用于 Keychain。
- 常见误用：把 token 写进 `NSUserDefaults` 却在 Keychain 里放无关的占位项，静态看像做了保护，实际一读 plist 就拿到。
- 另一类误用：Keychain 存 token 但 `kSecAttrAccessibleAlways`，锁屏也能读，保护等级形同虚设。
- 文件保护类可通过 `NSFileManager` 的 `attributesOfItemAtPath:` 读出 `NSFileProtectionKey`，用于判定是否加密。
- SQLite（含 SQLCipher）与 Keychain 是两条线：数据库加密密钥常放 Keychain，形成「先拿 key 再解库」的两段链。
- 判断存储位置的最快方式：在越狱机上 `find /var/mobile/Containers/Data/Application/<UUID> -name '*.plist' -o -name '*.db'`，再逐个看内容。

### Keychain 写入语义与 API 误用

- `SecItemAdd` 对同 `svce`+`acct` 重复写入返回 `errSecDuplicateItem`（-25299），正确做法是 `SecItemUpdate` 或先删后建。
- 更新时若只带 `kSecValueData` 而不带 `kSecAttrAccessible`，保护等级保持不变；反之带上会重置等级，是老代码常见副作用。
- `kSecReturnData` 与 `kSecReturnAttributes` 可同时为真，返回字典里 `v_Data` 是解出的值、`v_Ref` 是引用，取值时别混。
- `SecItemCopyMatching` 的 `kSecMatchLimit` 默认为 `kSecMatchLimitOne`，批量 dump 必须显式设 `kSecMatchLimitAll`，否则只拿第一条。
- 查询不带 `kSecClass` 会返回 `errSecParam`（-50），第三方 dump 脚本常因此只导出部分条目。
- 写入 `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` 在未设密码的设备上直接失败，是「写入看似成功但读不到」的高频原因。
- 跨平台代码常用 `kSecUseDataProtectionKeychain` 在 macOS 上对齐 iOS 语义，忽略它会导致本地测试与真机行为不一致。
- 越狱环境里 `SecItemCopyMatching` 可能被 hook 返回伪造值，dump 结果要与 sqlite 元数据交叉验证。
- `SecItemDelete` 只删当前 access group 的条目，跨组删除需要目标组的 entitlement，清理测试数据时容易残留。

```bash
# 先用元数据交叉验证 dump 结果是否完整
sqlite3 keychain-2.db "select svce,acct,pdmn from genp where svce like '%token%';"
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（保护等级语义、access group 隔离、class key 加密边界这些「协议事实」是否仍成立）｜L2 实现/库层（Security.framework 的 `SecItem*` 行为、`keychain-2.db` 表结构、libimobiledevice 与 objection 的版本行为）｜L3 工具/环境层（iOS 版本、模拟器与 SEP 差异、越狱可用性、备份口令）｜L4 题型/出题层（CTF 里还考不考纯 dump、是否已变成两段链）；层越靠上越稳，L3 里任何一项变化都会让「能 dump」变成「dump 了也解不开」。
- **L1｜`kSecAttrAccessible*` 六档语义（正文「kSecAttrAccessible 保护等级与生效条件」）**：仍然成立。iOS 12 起 `kSecAttrAccessibleAlways` 标废弃，到 iOS 18（2024-09）与 iOS 26（2025-09）仍是同一套取值；`ThisDeviceOnly` 不随备份迁移、`WhenPasscodeSetThisDeviceOnly` 在移除锁屏密码时被系统删除、锁屏查询 `WhenUnlocked` 条目返回 -25308，这三条判据十年未变，正文表格可直接用。
- **L1｜access group 与 `keychain-access-groups` 隔离**：仍然成立。组名仍是 `TeamID.BundleID`，跨组读取仍返回 -34018；iOS 18 上重签换 TeamID 也读不到旧条目，这正是正文「只改 bundle id 不改 TeamID 仍能读懂」的前提，也是取证时「迁移后条目全丢」的最常见解释。
- **L1｜`data` 列的加密边界**：仍然成立。`genp` 的 `data` 仍由 Secure Enclave 中的 class key 包装，只拿到 `keychain-2.db` 无法解密；元数据（`svce`/`acct`/`agrp`/`pdmn`）仍全明文，所以正文「先看元数据再决定是否值得解 data」的顺序在 iOS 17/18 上依然是最省时间的一步。
- **L2｜`keychain-2.db` 表结构（正文「keychain-2.db 表结构与加密边界」）**：仍然成立。设备侧路径仍是 `/private/var/Keychains/keychain-2.db`，`genp`/`inet`/`cert`/`keys`/`agrp` 表与 `svce`/`acct`/`agrp`/`pdmn`/`cdat`/`mdat` 列在 iOS 17/18 上未见变化；但正文自己也提醒过，升级大版本后应先 `.tables` 探测再写死列名，iOS 26 之后尤其如此。
- **L2｜模拟器 `keychain-2-debug.db` 的明文程度**：条件可用。模拟器没有 SEP，Xcode 15/16（2023–2024）上多数条目的 `data` 仍可直接 `plistlib.loads`；Xcode 26（2025-09）之后各版本行为以实测为准，所以正文 `kc_scan.py` 里「解不开就标 `<encrypted>`」的失败分支必须保留，不要假设模拟器一定明文。
- **L2｜`SecItemCopyMatching` 的查询语义**：仍然成立。`kSecMatchLimit` 默认仍是 `kSecMatchLimitOne`，批量 dump 必须显式 `kSecMatchLimitAll`；不带 `kSecClass` 仍返回 -50（`errSecParam`）。这两条是第三方 dump 脚本「只导出一条」和「导出为空」的根因，在 iOS 18 的 Security.framework 上未变。
- **L2｜加密备份与 Keychain 的关系（正文 Step 4）**：仍然成立。`idevicebackup2 backup --full --password` 生成的加密备份才带 Keychain 数据，未加密备份不含，iOS 17/18 亦然；libimobiledevice 对 iOS 17+ 的配对与备份需要较新版本（1.3.0 之后仍在持续修补），老版本表现为设备不被识别而不是明确报错，以 release 说明为准。
- **L3｜越狱导出路线（`keychain_dumper` / objection `ios keychain dump`）**：窗口收窄。工具本身仍可用，但 A12 及更新机型在 iOS 17/18 上无公开完整越狱，checkm8 机型（A8–A11）靠 palera1n 可到 iOS 15 以上；因此正文 Step 3 的前提要按机型重估，动态导出机实际集中在 iOS 12–16。
- **L3｜卸载残留与 iCloud 同步**：仍然成立。iOS 10.3 之后卸载不删 Keychain 的行为未回退，iOS 18 上「同 bundle id 重装仍登录」仍是正常现象；`kSecAttrSynchronizable` 条目重装后会被云端拉回，取证结论必须写明「本机没有 ≠ 账号没有」，否则会把同步副本误判为数据丢失。
- **L4｜题型判据迁移**：条件可用。2023 年后纯「dump keychain 拿 flag」的题变少，更常见的是「Keychain 存 SQLCipher 密钥 → 先取 key 再解库」的两段链，或与备份产物、模拟器容器混出；判据是容器里存在 `*.db` 且首 16 字节不是 `SQLite format 3`，命中就按正文「SQLCipher 两段链」走而不是继续找 plist。
- **验证**：`xcrun simctl get_app_container booted <bundle> data` 打印的路径形如 `.../Devices/<UDID>/data/Containers/Data/Application/<UUID>`，截到 `Devices/<UDID>/data` 后执行 `sqlite3 <前缀>/Library/Keychains/keychain-2-debug.db "select svce,acct,pdmn,length(data) from genp;"`，能列出表且有行、`pdmn` 与源码里的 `kSecAttrAccessible*` 常量对得上，才说明本文 Step 2 的「模拟器明文优先」路线在当前 Xcode 上仍成立；真机侧先用 `idevicebackup2 info ./bk` 确认 `IsEncrypted` 为 true 再解析。

## 攻击链与解题流程

### Step 1 定位存储实现与保护等级

**目的**：确认凭据到底进 Keychain 还是进 plist/SQLite，并记下保护等级与 access group。

**命令**：

```bash
strings -a Payload/Target.app/Target | grep -Ei 'kSecAttrAccessible|kSecAttrAccessGroup|kSecClass'
codesign -d --entitlements :- Payload/Target.app | plutil -convert xml1 -o - -
```

**失败分支**：二进制被混淆/加密 → 用 `class-dump` 找封装类方法名，或在越狱机上 hook `SecItemAdd` 打印首个 query；仍无线索则转 Step 2 直接翻文件系统。

### Step 2 优先走模拟器/容器明文路线

**目的**：在零越狱成本下拿到尽可能多的条目，先解决 80% 的题。

**命令**：

```bash
xcrun simctl get_app_container booted com.example.app data
sqlite3 "$HOME/Library/Developer/CoreSimulator/Devices/<UDID>/data/Library/Keychains/keychain-2-debug.db" \
  "select svce,acct,pdmn,length(data) from genp;"
```

**失败分支**：`data` 为密文或库为空 → 说明条目写在真机/其他组，转 Step 3；若容器里根本没有 Keychains 目录，确认 App 是否真用了 Keychain（可能只是 plist）。

### Step 3 真机越狱导出

**目的**：在设备解锁状态下通过 `securityd` 取明文，绕开 db 加密。

**命令**：

```bash
scp keychain_dumper root@<ip>:/usr/bin/ && ssh root@<ip> keychain_dumper -a
objection -g com.example.app explore -c 'ios keychain dump'
```

**失败分支**：`keychain_dumper` 返回 -34018 → 缺 entitlement，用 `ldid -S<ent.plist>` 重签工具；无越狱设备则转 Step 4 的备份或 hook 路线。

### Step 4 无越狱替代：备份或重签注入

**目的**：在只有普通设备的环境下获取条目，代价是可能需要口令或重签。

**命令**：

```bash
idevicebackup2 backup --full --password 'backup_pw' ./bk
# 或在重签后的 App 上注入，hook SecItemCopyMatching
frida -U -f com.example.app -l dump_keychain.js --no-pause
```

**失败分支**：备份未加密（无 Keychain）→ 只能走重签注入；重签后读不到 → 检查 access group 是否被改，必要时保留原 `application-identifier` 与组名重签。

### Step 5 解密/复用并验证

**目的**：把条目内容变成 flag 或可用凭据，并证明「这是应用真正使用的值」。

**命令**：

```bash
python3 -c "import plistlib,sys;print(plistlib.loads(bytes.fromhex(sys.argv[1])))" '<hex>'
curl -s -H 'Authorization: Bearer <token>' https://target/api/me
```

**失败分支**：解密失败（class key 不匹配/设备不同）→ 换同设备读取；token 失效 → 说明有绑定（设备指纹/证书），转「找绑定校验点」而非继续解数据。

## 常见变体与绕过

- **Always 等级**：`kSecAttrAccessibleAlways` 使锁屏可读；判据是锁屏状态下 `SecItemCopyMatching` 仍返回 0。
- **共享组越权**：条目 `agrp` 是第三方 SDK 组，主 App 无该组 entitlement 却通过 SDK 读取；判据是组名与 `application-identifier` 不一致。
- **模拟器明文库**：`keychain-2-debug.db` 的 `data` 直接可读；判据是 sqlite 查询能直接解出 plist。
- **卸载残留继承**：同 bundle id 重装仍登录；判据是删除 App 后重装，`genp` 行数与 `cdat` 未变。
- **ThisDeviceOnly 陷阱**：备份恢复后条目消失，误判为删除；判据是 `pdmn` 以 `u` 结尾（`aku`/`cku`）。
- **iCloud 同步拉回**：本机删除后重装被云端恢复；判据是 `sync` 列为真且重装后条目重现。
- **SQLCipher 两段链**：库加密密钥存 Keychain，拿到密钥后还需解库；判据是容器里存在 `*.db` 且首 16 字节非 `SQLite format 3`。
- **硬编码密钥**：Keychain 只是壳，真密钥在二进制；判据是 `strings` 能搜到 32 字节 base64/hex 常量并被 `CCCrypt` 引用。
- **钥匙串访问控制降级**：设置了 `.userPresence` 但越狱机 hook `LAContext` 直接返回成功；判据是未验证生物特征仍能取条目。
- **备份口令弱**：加密备份口令可离线爆破；判据是备份 `Manifest.plist` 的 `IsEncrypted` 为 true 且可用字典验证。

## 工具与脚本模板

- `xcrun simctl get_app_container booted <bundle> data`：直接定位模拟器数据容器。
- `sqlite3`：读 `genp`/`inet` 元数据，先看有没有再谈解密。
- `frida-ps -Uai`：列出设备上 App 与 bundle id，定位目标。
- `objection -g <bundle> explore` → `ios keychain dump`：一条命令全量导出。
- `keychain_dumper`（越狱）：带 entitlement 遍历四类条目，输出明文。
- `idevicebackup2 backup --full --password`：生成含 Keychain 的加密备份。
- `ideviceinstaller -l`：确认设备上是否已有目标 App 与版本。
- `codesign -d --entitlements :-`：读 `keychain-access-groups`，判断能否跨组。
- `ldid -e` / `ldid -S<ent.plist>`：越狱机上重签工具补 entitlement。
- `class-dump --arch arm64`：找 Keychain 封装类，定位 service 常量来源。
- `MobSF`：静态扫描 `SecItem` 调用与硬编码密钥，产出线索清单。
- `strings -a | grep kSecAttr`：五分钟内判断是否用了 Keychain。

```python
# kc_scan.py：从模拟器容器批量导出 Keychain 元数据并尝试解 data（依赖 sqlite3、plistlib）
import sqlite3, plistlib, glob, os, json

ROOT = os.path.expanduser("~/Library/Developer/CoreSimulator/Devices")
hits = []
for db in glob.glob(f"{ROOT}/*/data/Library/Keychains/keychain-2-*.db"):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        rows = con.execute("select svce,acct,agrp,pdmn,data from genp").fetchall()
    except sqlite3.Error:
        continue
    for svce, acct, agrp, pdmn, data in rows:
        val = None
        try:
            val = plistlib.loads(data)
        except Exception:
            val = "<encrypted>"
        hits.append({"db": db, "svce": svce, "acct": acct,
                     "agrp": agrp, "pdmn": pdmn, "value": val})
print(json.dumps(hits, ensure_ascii=False, indent=2, default=str))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| dump 全是 `-34018` | access group 与 entitlement 不匹配 | 保留原 `application-identifier` 与组名重签，或换原 Team 签名 |
| 拿到 db 却全是乱码 | `data` 由 Secure Enclave 的 class key 加密 | 改走 `securityd`/`SecItemCopyMatching`，不要硬解 |
| 备份里找不到 Keychain | 备份未加密，系统不导出 Keychain | 用 `--password` 生成加密备份后再解析 |
| 重装后条目消失 | `ThisDeviceOnly` 或 TeamID 变化 | 查 `pdmn` 与 `agrp`，确认是否迁移类条目 |
| 锁屏时读不到 | 保护等级为 `WhenUnlocked` | 解锁后重试，或记录 `-25308` 作为等级证据 |
| 模拟器与真机结果不一致 | 模拟器无 SEP，`data` 可能明文 | 分别在两环境验证，结论标注环境 |
| 读到 token 但 API 401 | 服务端绑设备指纹/证书 | 找绑定校验点，而非继续找存储 |

- **验证**：`pdmn` 取值与源码里的 `kSecAttrAccessible*` 常量一致，才算保护等级判断成立。
- **验证**：解出的值是合法 plist/JSON 且与 API 调用成功对应，才算「拿到真凭据」；仅字符串相似不算。
- **验证**：卸载重装后同一条目 `cdat` 未变，才算证明 Keychain 残留。
- **验证**：备份恢复后条目消失且 `pdmn` 以 `u` 结尾，才算证明 `ThisDeviceOnly` 生效。
- **验证**：重签包读取失败时，用原包对照排除设备与口令因素。

## 进阶方向

- 研究 `securityd` 与 `SecItemCopyMatching` 的 XPC 协议，在无越狱设备上用调试器观察查询路径。
- 对比不同 iOS 版本 `pdmn` 取值映射，做一张版本矩阵表用于快速判读。
- 测量加密备份中 Keychain 数据的实际存放结构（`Keychain-backup.plist` 与 class key 关系），验证离线解密可行性。
- 研究 iCloud Keychain 的端到端加密边界，确认「本地无条目但云端有」的取证路径。
- 分析 `.userPresence` 访问控制下 `LAContext` 被 hook 后的行为，量化生物识别保护的失效条件。
- 把模拟器 Keychain 导出做成 CI 步骤，在打包流水线里检测明文凭据入库。

## 参考来源

- Apple Developer — Keychain Services https://developer.apple.com/documentation/security/keychain-services （访问于 2026-12-13）
- Apple Developer — Restricting keychain item accessibility https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility （访问于 2026-12-13）
- Apple Platform Security Guide（Keychain 与数据保护章节） https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- OWASP Mobile Application Security Testing Guide https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- objection 项目仓库（`ios keychain dump` 等命令） https://github.com/sensepost/objection （访问于 2026-12-13）
- libimobiledevice（`idevicebackup2`、`ideviceinstaller`） https://github.com/libimobiledevice/libimobiledevice （访问于 2026-12-13）
- SQLite 官方文档（WAL 模式与恢复，适用于 keychain-2.db 分析） https://www.sqlite.org/wal.html （访问于 2026-12-13）
