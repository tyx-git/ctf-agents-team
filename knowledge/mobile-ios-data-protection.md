---
title: "CTF Mobile - iOS 数据保护类与文件加密"
categories: ["mobile"]
topics:
  - "NSFileProtection 四个等级与默认值"
  - "类密钥/文件密钥的层级与 Secure Enclave"
  - "锁屏可读性与越狱设备绕过"
  - "备份 Manifest.db 中的 ProtectionClass"
  - "Keychain 可访问性与取证差异"
signals:
  - "字符串出现 NSFileProtectionComplete 或 CompleteUntilFirstUserAuthentication"
  - "读取文件返回 EPERM(1)/EACCES(13)，且仅在锁屏状态复现"
  - "备份 Manifest.db 的 file blob 含 ProtectionClass 键"
  - "Info.plist 含 UIFileSharingEnabled 或 LSSupportsOpeningDocumentsInPlace"
  - "二进制含 NSFileProtectionKey 与 setAttributes:ofItemAtPath:"
  - "应用调用 isProtectedDataAvailable 或监听 protectedDataDidBecomeAvailable"
  - "越狱机存在 /private/var/Keychains/keychain-2.db"
load_when: "题目涉及 iOS 应用文件加密、锁屏可读性、备份取证或 Keychain 提取，需要判断保护类与绕过路径时加载本文"
---

# CTF Mobile - iOS 数据保护类与文件加密

> **适用版本**：iOS 12–18；APFS + Secure Enclave 机型；越狱设备与本地/加密备份两条取证路线
> **最后更新**：2026-12-13
> **覆盖**：四个保护类语义、密钥层级、锁屏判据、Manifest.db 解析、Keychain 可访问性、越狱绕过
> **参考**：Apple Platform Security、Foundation FileAttributeKey、Keychain Services、Keychain-Dumper、libimobiledevice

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

iOS 的数据保护（Data Protection）不是「应用自己加密」，而是内核对每个文件绑定一个保护类，类密钥由用户密码与硬件密钥派生。做题时最容易混淆的三件事：**保护类不是 POSIX 权限**、**Keychain 可访问性不是文件保护类**、**备份里的 ProtectionClass 才是取证真相**。

看到下列特征时的判读：

1. 代码里出现 `NSFileProtectionComplete` → 该文件锁屏即不可读，任何「锁屏后仍能读到」的结论都说明数据在别处（缓存、内存、备份）。
2. 出现 `NSFileProtectionCompleteUnlessOpen` → 文件一旦被打开，锁屏后句柄仍可读写；判据是锁屏前打开、锁屏后继续写成功。
3. 出现 `NSFileProtectionCompleteUntilFirstUserAuthentication` → 开机首次解锁后一直可读，这是 iOS 的默认值，绝大多数 App 容器文件属于这一类。
4. 出现 `NSFileProtectionNone` → 不加密（仍受沙盒约束），备份与越狱环境都能直接读。
5. 读取返回 `EPERM(1)` 或 `EACCES(13)` 且只在锁屏时出现 → 保护类为 Complete 且设备已锁，不是权限位问题（`ls -l` 看不出差别）。
6. 应用调 `isProtectedDataAvailable` 或监听 `protectedDataDidBecomeAvailable` → 它自己就在处理「锁屏读不到」的分支，说明关键数据受 Complete 保护。
7. `Info.plist` 含 `UIFileSharingEnabled` → 容器 `Documents/` 通过 Finder/iTunes 可见，取证优先看这里。
8. 备份里 `Manifest.db` 的 `file` blob 含 `ProtectionClass` 字段 → 可以离线还原每个文件的保护类，不需要设备。
9. 越狱机上文件能被 `cat` 但 `NSFileManager` 报错 → 越狱补丁绕过了内核检查，而 App 层仍自行判断，两边结论会打架。
10. 设备未设锁屏密码 → 保护类实际不生效（Data Protection 依赖 passcode），此时所有「加密」假设都要推翻。
11. 文件在 App 首次启动后立刻可读、重启后未解锁不可读 → 默认类 CompleteUntilFirstUserAuthentication，属于绝大多数容器文件的常态。
12. 同一 App 的两个目录属性不同 → 目录级继承差异，通常是 `Documents` 被显式设为 Complete 而 `Caches` 保持默认。

看到 X 之后的第一步动作：

- 有 Complete → 先确认设备当前锁屏状态，再决定「解锁后取」还是「走备份」。
- 有 `isProtectedDataAvailable` → 在该分支下断点，看 App 在不可读时退回到哪个缓存。
- 有备份 → 先看 `Manifest.plist` 的 `IsEncrypted`，未加密就直接解，加密就要密码或 escrow。
- 有 Keychain 访问 → 确认 `kSecAttrAccessible`，`ThisDeviceOnly` 的条目不会出现在备份里。
- 有越狱 → 直接 `keychain_dumper` 或读 `keychain-2.db`，但要先解决 entitlement。
- 只有 IPA → 静态看保护类设置与写入路径，运行时结论必须真机验证。

按序执行的补测清单（命中即止）：

1. `plutil -p Info.plist | grep -iE "FileSharing|Documents"` 看容器是否对外暴露。
2. 容器内 `find . -name "*.sqlite*" -o -name "*.plist"` 列出候选落点。
3. 用 Frida 调 `-[NSFileManager attributesOfItemAtPath:error:]` 批量打印 `NSFileProtectionKey`。
4. `idevicebackup2 backup --full ./bk` 拉一份本地备份，看 `Manifest.db` 是否存在。
5. `sqlite3 Manifest.db ".schema Files"` 确认表结构与 `file` blob。
6. `strings -a App | grep -i "protection"` 确认是否有自定义加密叠加。

## 核心知识点

### 1. 四个保护类与默认值

- `NSFileProtectionComplete`：设备锁屏后类密钥被丢弃，文件不可读；适合一次性读取的敏感文件。
- `NSFileProtectionCompleteUnlessOpen`：文件打开后即使锁屏也可继续读写，未打开的新文件在锁屏时打不开；适合长时间写入的日志/下载。
- `NSFileProtectionCompleteUntilFirstUserAuthentication`：开机后首次解锁起一直可读，**这是新文件的默认类**，也是绝大多数 App 数据的实际状态。
- `NSFileProtectionNone`：不参与数据保护加密，仍受沙盒与 POSIX 权限约束；系统缓存、部分共享目录用它。
- 保护类是**每文件**属性，不是目录属性；但新建文件会继承所在目录的保护类，所以「改目录」能影响后续写入。
- 设置方式：`[fm setAttributes:@{NSFileProtectionKey: NSFileProtectionComplete} ofItemAtPath:p error:&e]`，或写入时用 `NSDataWritingFileProtectionComplete` 选项。
- 设备未设密码时数据保护不生效，四个类退化为「都可读」；这是取证时最常见的误判来源。
- `NSFileProtectionComplete` 与「应用层 AES」是两层：前者由内核做，后者要自己在代码里找密钥。
- 备份会记录保护类：`Manifest.db` 的 MBFile 里 `ProtectionClass` 是整数（1/2/3/4），与四个类一一对应。
- 同一 App 的不同目录可以有不同类：`Documents` 常被设为 Complete，`Library/Caches` 多为默认类。

| 保护类 | 锁屏可读 | 首次解锁后可读 | 典型用途 |
| --- | --- | --- | --- |
| Complete | 否 | 是 | 一次性密钥、令牌文件 |
| CompleteUnlessOpen | 已打开可读写 | 是 | 大文件下载、日志 |
| CompleteUntilFirstUserAuthentication | 是 | 是 | 默认，绝大多数容器文件 |
| None | 是 | 是 | 缓存、共享资源 |

### 2. 密钥层级与 Secure Enclave

- 硬件层：`UID` 密钥熔断在 SoC 内，CPU 可用不可读，用于包裹设备密钥。
- 设备层：`Effaceable` 存储中的设备密钥，可被擦除；「远程擦除」本质是丢密钥。
- 类层：每个保护类一个 class key，由 passcode 派生密钥包裹；passcode 变更会重包裹而不是重加密文件。
- 文件层：每个文件一个 per-file key，加密文件内容，再由 class key 包裹该 per-file key。
- 元数据：文件名、大小、时间戳由 metadata key 保护，与内容密钥分开。
- Secure Enclave 持有 Complete/CompleteUnlessOpen 的类密钥，锁屏时丢弃；CompleteUntilFirstUserAuthentication 的类密钥在首次解锁后进入内存并常驻。
- 「加密擦除」= 删除密钥而非覆写数据，所以取证时密钥比数据更值钱。
- 越狱设备可以直接 dump keybag（`systembag.kb` 等），从而解开 class key；非越狱只能靠「已解锁」状态。
- Keychain 条目用的是同一套类密钥体系（`kSecAttrAccessible` 映射到保护类），但由 `securityd` 统一管理。
- 因此「文件能读」不代表「Keychain 能读」：后者还要过 access group 与 entitlements。
- 类密钥的丢弃是「逻辑删除」而非重写数据，所以拿到 keybag 就能在离线环境解开旧文件。
- passcode 变更会触发类密钥重包裹，文件内容不变，但旧备份的类密钥不再匹配。

### 3. 锁屏可读性与运行时判据

- `[UIApplication sharedApplication].isProtectedDataAvailable` 返回当前是否能读 Complete 类文件，锁屏时为 NO。
- 进入后台后系统可能锁屏，App 若在后台任务里读 Complete 文件会失败；正确做法是改用 `CompleteUntilFirstUserAuthentication` 或延迟到解锁。
- 读取失败在 Foundation 层通常表现为 `NSCocoaErrorDomain` 的 257/513（无权限读文件），底层 errno 多为 `EPERM`；以实测为准，不要只匹配错误码字符串。
- 保护类不在 POSIX 权限位里，`ls -l`、`stat` 的 mode 完全看不出差别，必须用 `attributesOfItemAtPath:` 取 `NSFileProtectionKey`。
- 越狱环境下可以用 `frida` 直接调 `NSFileManager` 打印属性，比在设备上找工具快。
- 若 App 在锁屏时仍能读到「敏感文件」，说明该文件其实是默认类或 None，或者内容来自内存缓存。
- 备份/恢复会保留保护类，但恢复到另一台设备时 `ThisDeviceOnly` 的 Keychain 条目会丢，文件类不受此限。
- App 若在 `applicationDidEnterBackground` 里读 Complete 文件，锁屏后会失败；很多题目的「随机崩溃」根因在这里。
- 系统在锁屏后会延迟数秒才丢弃类密钥，立刻读取可能仍成功，不要据此判定保护类为 None。
- 用 `NSFileProtectionKey` 判类时，属性可能为 nil（未显式设置），此时按目录继承或系统默认解释。

```javascript
// Frida：批量打印容器内文件的保护类；依赖 frida + 越狱或 Gadget
if (ObjC.available) {
  var fm = ObjC.classes.NSFileManager.defaultManager();
  var dir = "/var/mobile/Containers/Data/Application/<UUID>/Documents";
  var err = Memory.alloc(Process.pointerSize);
  var items = fm.contentsOfDirectoryAtPath_error_(dir, err);
  for (var i = 0; i < items.count(); i++) {
    var name = items.objectAtIndex_(i).toString();
    var p = dir + "/" + name;
    var attrs = fm.attributesOfItemAtPath_error_(p, err);
    if (attrs) {
      var k = ObjC.classes.NSString.stringWithString_("NSFileProtectionKey");
      var v = attrs.objectForKey_(k);
      send({file: name, protection: v ? v.toString() : "unset"});
    }
  }
}
```

### 4. Keychain 与文件保护的分工

- Keychain 条目用 `kSecAttrAccessible`：`WhenUnlocked`、`AfterFirstUnlock`、`WhenPasscodeSetThisDeviceOnly`、`WhenUnlockedThisDeviceOnly`、`AfterFirstUnlockThisDeviceOnly`。
- `...ThisDeviceOnly` 的条目**不会**进入备份，也不能迁移到新设备；备份里找不到它属于预期而非 bug。
- `WhenPasscodeSetThisDeviceOnly` 在设备无密码时直接不可用（写入失败）。
- access group 由 entitlements 的 `keychain-access-groups` 决定，跨 App 共享靠同一个 group；dump 时要注意 group 过滤。
- 越狱设备上 `keychain-2.db` 在 `/private/var/Keychains/`，表 `genp`（通用密码）、`inet`（网络密码）、`cert`、`keys`，`data` 列是加密后的归档。
- 直接读 db 只能拿到密文，仍需 `securityd` 或 class key；`keychain_dumper` 走的是 Security.framework，需要相应 entitlement 或平台权限。
- 卸载 App 不会清理 Keychain（历史行为），所以「删了重装还能登」是正常现象，也是取证线索。
- 备份中的 Keychain 只在**加密备份**里存在，未加密备份不含 `keychain-2.db`。
- `kSecAttrAccessible` 取值会写进备份的 keychain 记录，离线可判定该条目恢复后是否可用。
- 同一 access group 内的 App 可互读条目，但 `ThisDeviceOnly` 仍限制迁移，不限制同机共享。

### 5. 备份结构与 ProtectionClass 解析

- 本地备份目录：`Manifest.plist`（元信息、`IsEncrypted`、`BackupKeyBag`）、`Manifest.db`（文件清单）、`Status.plist`、以及以 SHA1 命名的数据文件。
- `Manifest.db` 的 `Files` 表列为 `fileID`、`domain`、`relativePath`、`flags`、`file`；`fileID` 是 `domain-relativePath` 的 SHA1 十六进制。
- `flags`：`1` 文件、`2` 目录、`4` 符号链接；判断类型不要看扩展名。
- `file` 列是二进制 plist（MBFile），含 `ProtectionClass`、`Size`、`Birth`、`LastModified`、`Mode`、`RelativePath`。
- `ProtectionClass` 整数与四个类对应（1=Complete，2=CompleteUnlessOpen，3=CompleteUntilFirstUserAuthentication，4=None）；具体取值以实测备份为准，不要背表。
- 未加密备份可以直接用 `sqlite3` + `plistlib` 全量解析；加密备份的 `Manifest.db` 本身也被加密，需要密码先解密。
- `idevicebackup2` 支持 `--full`、`--encrypt`、`--password`，是脚本化取备份的首选；`ifuse` 可挂载媒体分区但不是备份。
- 恢复时保护类会写回，但设备 passcode 不同会导致类密钥不同，`ThisDeviceOnly` 数据丢失属预期。
- 物理提取（checkm8 类漏洞）能拿 keybag，但属于设备级取证，不在应用层题目范围。
- `Manifest.db` 中 `relativePath` 为空的行代表 domain 根（`flags` 为 2，目录）；数据文件以 `fileID` 命名，前两位是子目录，十六进制小写匹配。
- 加密备份的 `IsEncrypted` 为 true 时，`Manifest.db` 与数据文件都用 `BackupKeyBag` 派生的密钥加密，`plutil` 打不开属正常。
- 恢复到新设备时 `ProtectionClass` 按原值写回，但类密钥由新设备 passcode 派生，`Complete` 文件在首次解锁前不可读。

```python
# 解析 Manifest.db：统计保护类分布，并把 fileID 还原成可读路径；依赖标准库
import sqlite3, plistlib, collections, sys

db = sqlite3.connect(sys.argv[1] if len(sys.argv) > 1 else "Manifest.db")
rows = db.execute("SELECT fileID, domain, relativePath, flags, file FROM Files")
stat = collections.Counter()
for fid, domain, rel, flags, blob in rows:
    if flags != 1 or not blob:
        continue
    try:
        meta = plistlib.loads(blob)
    except Exception:
        continue
    pc = meta.get("ProtectionClass", "?")
    stat[pc] += 1
    if pc in (1, 2):
        print(f"{pc}\t{domain}/{rel}\t{meta.get('Size')}")
print("distribution:", dict(stat), file=sys.stderr)
```

### 6. 越狱绕过与降级攻击

- 越狱设备上内核补丁会让保护类检查失效，`cat` 能读 Complete 文件；但 App 自己的 `isProtectedDataAvailable` 判断仍在，可能走错分支。
- keybag dump 后可离线解 class key，工具链多为越狱包；没有 keybag 时只能等解锁。
- 降级攻击：hook `setAttributes:ofItemAtPath:` 把写入时的 Complete 改成 None，后续该文件永久可读；前提是能在写入前注入。
- 也可以在 `NSData writeToFile:options:` 处改 options，效果同上，且更靠近数据源头。
- 锁屏状态下想读 Complete 文件，唯一「纯用户态」的办法是让 App 自己解密后交出来（hook 读取函数），内核层仍会拦。
- 备份路线不需要越狱，是 CTF 里最稳的：拿到备份 → 解 Manifest.db → 按 domain 过滤目标 App → 导出文件。
- 应用层加密叠加时，先解决数据保护层（拿到密文文件），再逆应用层算法；两层不要混在一起猜。
- 降级 hook 只影响 App 自身写入的文件；系统目录（如 `/var/mobile/Library/Preferences`）要 root 才能改属性。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（四个保护类的语义与类密钥/文件密钥层级）｜L2 实现/库层（NSFileManager 属性接口、Keychain 的 `kSecAttrAccessible`、Security.framework）｜L3 工具/环境层（Secure Enclave 机型、越狱方案、备份工具与 libimobiledevice 版本）｜L4 题型/出题层（运行时判类、备份取证、越狱 dump）；保护类不是 POSIX 权限，Keychain 可访问性也不是文件保护类，三件事必须分开判。
- **L1｜四个保护类的语义**：仍然成立。Complete 锁屏即丢类密钥、CompleteUnlessOpen 已打开句柄可续写、CompleteUntilFirstUserAuthentication 首次解锁后常驻、None 不参与加密，这套语义从 iOS 12 到 iOS 18（2024-09）没变，iOS 26（2025-09）与 iOS 27（2026-09）延续同一模型，题面给出的类名可以按字面判。
- **L1｜默认类是 CompleteUntilFirstUserAuthentication**：仍然成立。「重启后未解锁读不到、解锁一次后永久可读」是最常见的取证现象，把默认类误判成 Complete 会白等解锁，误判成 None 会在真机上直接翻车；正文「四个保护类与默认值」一节的对照表仍是判断起点。
- **L2｜`NSFileProtectionKey` 的读取方式**：仍然成立。保护类不在 POSIX 权限位里，`ls -l` 与 `stat` 完全看不出差别，必须用 `attributesOfItemAtPath:error:` 取属性；返回 nil 表示未显式设置，此时按目录继承或系统默认解释，不要直接判为 None。
- **L2｜Keychain 可访问性**：仍然成立。`ThisDeviceOnly` 系列（WhenUnlocked、AfterFirstUnlock、WhenPasscodeSet 三种）不进备份也不迁移设备，备份里找不到属预期而非 bug；access group 由 entitlements 的 `keychain-access-groups` 决定，dump 时按 group 过滤才不会漏条目。
- **L2｜`Manifest.db` 的 `ProtectionClass`**：条件可用。`Files` 表 `fileID` 是 `domain-relativePath` 的 SHA1、`file` 列是二进制 plist（MBFile），整数与四个类的对应关系是社区经验值、Apple 未文档化，跨 iOS 大版本要先用真机的 `NSFileProtectionKey` 对齐一次，别把映射表当常量背。
- **L3｜加密备份与 keybag**：仍然成立。`Manifest.plist` 的 `IsEncrypted` 与 `BackupKeyBag` 决定能否离线解，加密备份的 `Manifest.db` 本身也是密文，`sqlite3` 打开会报 `file is not a database`；`idevicebackup2`（libimobiledevice）的 `--full/--encrypt/--password` 仍是脚本化取备份的首选，iOS 17+ 需要新版配对记录。
- **L3｜越狱窗口**：窗口收窄。iOS 15–16.6.1 有 Dopamine，checkm8 机型（A11 及更早）可上到 iOS 17/18 的 palera1n；A12 及以后在 iOS 17+ 无公开越狱，所以「越狱 dump keychain」在 2024 年后的新题里基本只剩旧机型，具体机型与版本以工具发布说明为准。
- **L3｜模拟器上保护类退化**：仍然成立。模拟器没有 Secure Enclave，保护类行为退化为「都可读」，在模拟器上验证 Complete 一定失败；题目给模拟器镜像时先确认是不是只考静态，结论只能以真机为准。
- **L2｜`plutil` 与备份文件还原**：仍然成立。`plutil -extract IsEncrypted raw Manifest.plist`、`plutil -p` 读二进制 plist 在 macOS 12+ 都可用，Linux 侧用 `plistlib` 替代；备份数据文件以 `fileID` 命名、前两位是子目录，路径还原错是「解出来是空的」最常见原因。
- **L4｜题型取向**：条件可用。早年题给越狱机 + keychain_dumper，2023 年后更多给「加密备份 + 密码或 escrow」或「IPA + 运行时判类」，纯越狱 dump 题受机型窗口限制明显减少；拿到 iOS 题先问自己手里是设备、备份还是 IPA，这决定后面所有步骤。
- **验证**：`plutil -extract IsEncrypted raw Manifest.plist` 与 `sqlite3 Manifest.db "select domain,count(*) from Files group by domain"` 先确认备份可解，再用 Frida 对同一文件调 `attributesOfItemAtPath:error:` 打印 `NSFileProtectionKey`，与 `ProtectionClass` 对得上、且锁屏与解锁两态读取结果不同，才算两层证据闭环。

## 攻击链与解题流程

五步按依赖排列：先定取证面，再定落点，再判保护类，最后才谈绕过；顺序颠倒会在错误层面浪费大量时间。

### Step 1

**目的**：确定能拿到什么（设备、备份、IPA、运行中进程），以及设备是否设了锁屏密码。
**命令**：`ideviceinfo | grep -E "ProductVersion|PasswordProtected"`；有备份则 `plutil -p Manifest.plist | grep -iE "IsEncrypted|Passcode"`。
**失败分支**：`PasswordProtected` 为 false → 数据保护不生效，直接按普通文件取证；`ideviceinfo` 连不上 → 改用已导出的备份或 IPA，纯静态推进。

### Step 2

**目的**：定位目标数据的落点（App 容器、App Group、Keychain、备份 domain）。
**命令**：`find /var/mobile/Containers/Data/Application -name "*.sqlite*" -o -name "*.plist" | head -50`；备份侧 `sqlite3 Manifest.db "select domain, count(*) from Files group by domain"`。
**失败分支**：容器不可读 → 用 `idevicebackup2 backup --full` 拿备份再解；找不到 App 目录 → 用 `ls -d /var/mobile/Containers/Data/Application/*/` 配合 `.com.apple.mobile_container_manager.metadata.plist` 里的 `MCMMetadataIdentifier` 匹配 bundle id。

### Step 3

**目的**：判定每个候选文件的保护类与当前是否可读，避免把「锁屏」误判成「权限」。
**命令**：Frida 脚本（见工具节）打印 `NSFileProtectionKey`；离线侧 `python parse_manifest.py Manifest.db` 输出 ProtectionClass 分布。
**失败分支**：`attributesOfItemAtPath` 返回 nil → 路径错或文件被删除，先 `contentsOfDirectoryAtPath` 枚举确认；离线 blob 解析失败 → 确认 `file` 列不是 NULL，且 plist 为 binary 格式。

### Step 4

**目的**：选择并执行绕过路径：解锁设备、解密备份、越狱 keybag，或 hook 降级保护类。
**命令**：备份路线 `idevicebackup2 -i backup --full ./bk --password <pw>`；越狱路线 `keychain_dumper -a` 或直接 `sqlite3 keychain-2.db`；降级路线用 Frida hook `setAttributes`。
**失败分支**：备份加密且无密码 → 尝试 escrow keybag 或已知口令字典，不要盲猜；`keychain_dumper` 报 entitlement 缺失 → 用 `ldid` 补 `keychain-access-groups`，或改为 hook Security.framework。

### Step 5

**目的**：把密文还原成可读证据（SQLite、plist、Keychain 条目），并做可验证的落盘。
**命令**：`sqlite3 target.db ".dump"`、`plutil -p out.plist`、`python -c "import plistlib;..."`；Keychain 侧 `security dump-keychain` 不可用于 iOS，改用 dumper 输出。
**失败分支**：SQLite 打不开 → 先处理 `-wal`/`-shm`，`PRAGMA journal_mode` 确认；plist 是 NSKeyedArchiver 归档 → 用 `plistlib` 读出 `$objects` 再按 `$top` 还原。

## 常见变体与绕过

- **Complete 锁屏不可读**：锁屏时类密钥被丢弃；判据是同一文件解锁后可读、锁屏时 `EPERM`，且 `ls -l` 权限位无变化。
- **CompleteUnlessOpen 已打开可写**：句柄持有类密钥；判据是锁屏前 `open` 成功、锁屏后继续 `write` 仍成功，但新 `open` 失败。
- **默认类误判**：新文件默认是 CompleteUntilFirstUserAuthentication；判据是重启后未解锁时不可读，解锁一次后永久可读。
- **无密码设备**：Data Protection 不生效；判据是 `PasswordProtected=false`，四个类行为一致。
- **ThisDeviceOnly 丢失**：Keychain 条目不进备份；判据是备份恢复后同一 key 查不到，但文件数据还在。
- **App Group 共享容器**：保护类按目录继承，可能与主容器不同；判据是同一 App 两个路径下 `NSFileProtectionKey` 不同。
- **Extension 写入**：扩展以自己的进程写文件，继承扩展容器的类；判据是主 App 读该文件时属性与自身设置不符。
- **加密备份**：`Manifest.db` 本身加密；判据是 `sqlite3` 打开报 `file is not a database`，`Manifest.plist` 里 `IsEncrypted=true`。
- **应用层加密叠加**：文件头不是 SQLite/plist magic；判据是 `xxd` 看到高熵数据、但文件大小与明文接近。
- **越狱内核补丁**：`cat` 可读但 App 报错；判据是 shell 读取成功而 Frida 调 Foundation 读取失败。
- **备份恢复后类密钥不匹配**：文件存在但读取 EPERM，直到新设备首次解锁；判据是重启后未解锁读取失败、解锁一次后成功。
- **容器根目录继承**：`Documents` 目录本身被设为 Complete，新建文件继承；判据是同一内容写在 `tmp` 与 `Documents` 下类不同。

## 工具与脚本模板

- `ideviceinfo`：读设备版本与是否设密码，决定数据保护是否生效。
- `idevicebackup2 backup --full <dir>`：完整本地备份，`--encrypt --password` 生成加密备份。
- `ifuse <mnt>`：挂载媒体分区（DCIM 等），不覆盖 App 容器。
- `sqlite3 Manifest.db`：查 `Files` 表、导出 domain 清单。
- `plutil -p/-convert`：读/转 plist，处理二进制 plist。
- `python -c "import plistlib"`：解析 MBFile blob 与 NSKeyedArchiver。
- `keychain_dumper`：越狱设备导出 Keychain，需 entitlement。
- `objection -g <bid> explore` → `ios keychain dump`：免写脚本的 Keychain 导出。
- `frida -U -f <bid> -l attrs.js`：运行时打印文件保护类。
- `class-dump -H App`：找 `setAttributes`、`writeToFile:options:` 的调用类。
- `strings -a App | grep -i protection`：快速确认是否使用数据保护 API。
- `xxd -l 64 file`：判断是否为 SQLite（`SQLite format 3`）或 plist（`bplist00`）。
- `sqlite3 -header -column Manifest.db "select domain,count(*) from Files group by domain"`：按 domain 统计，快速定位目标 App。
- `plutil -extract IsEncrypted raw Manifest.plist`：一条命令判定备份是否加密。

```bash
# 端到端最小流程：备份 -> 找目标 domain -> 解出保护类 -> 导出文件
idevicebackup2 backup --full ./bk                 # 未加密备份
sqlite3 ./bk/Manifest.db "select domain,relativePath,flags from Files where domain like '%com.example%'"
python parse_manifest.py ./bk/Manifest.db          # 见正文脚本，输出 ProtectionClass
# fileID 前两位是子目录，例如 ab/cdef... 对应 ./bk/ab/cdef...
find ./bk -type f -name '*.db' -o -name '*.plist' | head
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 锁屏读文件失败就断言「文件被删除」 | Complete 类在锁屏时不可读，errno 与不存在不同 | 先解锁复测，或读 `NSFileProtectionKey` 确认类 |
| `ls -l` 权限相同但行为不同 | 保护类不在 POSIX 权限位 | 用 Foundation API 或备份元数据判定 |
| 备份里找不到 Keychain | 未加密备份不含 Keychain | 重新做加密备份，或越狱 dump |
| `sqlite3 Manifest.db` 报不是数据库 | 加密备份 | 先用密码解密，或改用 `idevicebackup2` 解密 |
| 恢复到新机后登录态丢失 | `ThisDeviceOnly` 条目不迁移 | 属预期，改从原机或加密备份取 |
| 应用层解密总失败 | 数据保护层还没解开，拿到的是密文 | 先确认设备已解锁且文件可读，再谈应用层 |
| 真机可读、模拟器不可读 | 模拟器无 Secure Enclave，保护类行为退化 | 结论只在真机成立 |
| 备份里 `Manifest.db` 打不开 | 加密备份或文件被截断 | 先用密码解密，坏页用 `sqlite3 .recover` 抢救 |
| 同一文件两次读结果不同 | 锁屏/解锁状态切换，或类密钥延迟丢弃 | 固定设备状态，等待十秒后复测 |

验证判据（达到才算通过）：

- 验证：同一文件在锁屏与解锁两种状态下读取结果不同，才算确认 Complete 类生效。
- 验证：`Manifest.db` 中目标 domain 的 `ProtectionClass` 与运行时 `NSFileProtectionKey` 对得上，才算两层证据一致。
- 验证：导出的 SQLite 能通过 `PRAGMA integrity_check`，才算数据完整而非半页。
- 验证：Keychain 条目能解出明文字段（如账号名），才算 dump 成功而非只拿到密文行。
- 验证：加密备份在提供正确密码后 `Manifest.db` 可打开，才算密码正确而非工具报错被忽略。
- 验证：`plutil -extract IsEncrypted raw Manifest.plist` 为 false 且 `sqlite3` 能查表，才算拿到可解析备份。
- 验证：目标文件的 `ProtectionClass` 与运行时 `NSFileProtectionKey` 一一对应，才算两层证据闭环。

## 进阶方向

- 量化「锁屏后多久类密钥被清除」，用真机 + Frida 定时读同一文件做时间线。
- 对比 APFS 与旧 HFS+ 设备上保护类元数据的落盘位置，验证离线提取的可行性。
- 研究 `NSFileProtectionCompleteUnlessOpen` 的句柄语义边界：`mmap` 的页在锁屏后是否仍可读。
- 构建 Manifest.db 全量解析器，把 `domain/relativePath` 映射回可读目录树并做完整性校验。
- 分析 App Group 容器与主容器的保护类继承规则，给出可复现的继承矩阵。
- 在越狱设备上实验「降级 hook」的时序窗口，确定必须在 `write` 前多少毫秒注入。
- 用真机实验 passcode 变更前后同一文件的类密钥包裹差异，验证「重包裹而非重加密」这一假设。

## 参考来源

- Apple Platform Security：https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- Foundation FileAttributeKey：https://developer.apple.com/documentation/foundation/fileattributekey （访问于 2026-12-13）
- Keychain Services：https://developer.apple.com/documentation/security/keychain_services （访问于 2026-12-13）
- UIApplication（isProtectedDataAvailable）：https://developer.apple.com/documentation/uikit/uiapplication （访问于 2026-12-13）
- Keychain-Dumper：https://github.com/ptoomey3/Keychain-Dumper （访问于 2026-12-13）
- libimobiledevice：https://github.com/libimobiledevice/libimobiledevice （访问于 2026-12-13）
- apple-oss-distributions/xnu：https://github.com/apple-oss-distributions/xnu （访问于 2026-12-13）
