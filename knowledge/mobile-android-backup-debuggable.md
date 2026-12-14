---
title: "CTF Mobile - Android 备份、debuggable 与 run-as"
categories: ["mobile"]
topics:
  - "allowBackup 与 adb backup 的版本限制"
  - "fullBackupContent/dataExtractionRules 备份规则"
  - "debuggable 与 run-as 读取私有目录"
  - "JDWP 调试端口与动态附加"
  - "Android 备份文件（.ab）格式与解包"
  - "取证视角的落盘产物与验证"
signals:
  - "AndroidManifest 中 android:allowBackup=\"true\" 或未声明（默认 true）"
  - "AndroidManifest 中 android:debuggable=\"true\""
  - "aapt2 dump badging 输出包含 application-debuggable"
  - "adb shell run-as <pkg> 不报 'Package ... is not debuggable'"
  - "adb jdwp 列出目标进程 PID"
  - "备份文件以 'ANDROID BACKUP' magic 开头"
  - "adb shell getprop ro.debuggable 返回 1"
load_when: "目标 APK 的 allowBackup/debuggable 可疑、需要读取 /data/data 私有数据、或拿到 .ab 备份文件需要解包时加载本文"
---

# CTF Mobile - Android 备份、debuggable 与 run-as

> **适用版本**：Android 5.0–15（API 21–35）；adb backup 在 Android 12（API 31）起标记弃用，Android 11 起 run-as 行为稳定，Android 10 起分区存储影响备份中的外部文件路径
> **最后更新**：2026-12-13
> **覆盖**：allowBackup 判定与版本差异、fullBackupContent/dataExtractionRules 规则、debuggable 的三个后果、run-as 实现与限制、JDWP 附加、.ab 格式与解包取证
> **参考**：Android Developers `<application>` 元素、Auto Backup 文档、adb 官方文档、OWASP MASTG、android-backup-extractor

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

先看清单字段，再谈利用。`allowBackup` 与 `debuggable` 是两个相互独立的口子：前者给离线数据，后者给在线进程。CTF 里常见组合是「debuggable=true 但 allowBackup=false」——只能走 run-as/JDWP，不能走备份；也有「allowBackup=true 但 targetSdk=33」——备份命令在真机上常常空手而归。别假设，逐条验。

判据（看到 X 说明 Y）：

- `aapt2 dump badging base.apk` 输出行里有 `application-debuggable`，说明该包 `android:debuggable="true"`，run-as 与 JDWP 同时可用，这是最短路径。
- `apkanalyzer manifest print base.apk` 里出现 `android:allowBackup="true"`，说明 Auto Backup 与 `adb backup` 都未被显式关闭；缺省不写该属性时默认值同样是 true，不要因为「没写」就判否。
- manifest 里 `android:allowBackup="false"` 但存在 `android:backupAgent`，说明开发者自建 BackupAgent，`adb backup` 是否仍能取到数据取决于 BackupAgent 的 `onFullBackup` 实现，必须实测。
- 存在 `android:fullBackupContent="@xml/backup_rules"`，说明走白/黑名单规则，备份出来的 tar 只含规则命中的域，`databases/` 缺席是规则问题而非命令问题。
- 存在 `android:dataExtractionRules="@xml/extraction_rules"`（API 31+），说明云备份与设备迁移（D2D）规则分开控制，`cloud-backup` 与 `device-transfer` 两个子节点可能一个关一个开。
- `adb shell run-as <pkg> id` 输出 `uid=<app_uid>`，说明 debuggable 生效且 SELinux 未拒绝，可直接 tar 私有目录。
- `adb shell run-as <pkg> ls` 返回 `Package '<pkg>' is not debuggable`，说明 debuggable=false，转 JDWP、备份或 root，不要再在 run-as 上花时间。
- `adb jdwp` 输出里有目标 PID，说明该进程的 VM 暴露了 JDWP transport，可用 `adb forward` 接管，属于「能读堆」级别的高价值入口。
- `adb shell getprop ro.debuggable` 为 `1`、`ro.secure` 为 `0`，说明当前是 userdebug/eng 构建，`adb root` 大概率可用，整个 `/data` 直接可读。
- 手上文件前 15 字节是 `ANDROID BACKUP\n`，说明是 Android 全量备份容器，后续按行读版本/压缩/加密三行再决定解包路径。
- `/data/data/<pkg>/` 下同时存在 `databases/`、`shared_prefs/`、`files/`，说明数据落盘结构标准，取证脚本按固定前缀写即可复用。

决策（看到 X → 下一步）：

| 观察 | 下一步 |
| --- | --- |
| debuggable=true 且设备可连 | 直接 `run-as` + `exec-out tar`，跳过备份路线 |
| debuggable=false 且 allowBackup=true、targetSdk ≤ 30 | 先 `adb backup -f x.ab -apk -all`，解包失败再转重打包 |
| targetSdk ≥ 31 且 `adb backup` 得到 0 字节 | 判定备份路线失效，转 JDWP / `content query` / root |
| 存在 `backup_rules.xml` 且排除了 databases | 重打包删除 `<exclude>`，或改用 run-as |
| `adb jdwp` 有 PID 但无 debuggable | 检查是否 userdebug 构建，`ro.debuggable=1` 时可直接附加 |
| 备份 tar 内有 `_manifest` 无数据目录 | 规则全排除或 BackupAgent 未实现，转重打包或内存 dump |
| 拿到的 db 打开是空表 | 缺 `-wal`/`-shm`，回设备按三件套复制后重开 |

按序补测清单（命中即止）：

1. `adb shell run-as <pkg> id` —— 最快，一条命令定生死。
2. `adb shell dumpsys package <pkg> | grep -E 'flags=|dataDir'` —— 看 `DEBUGGABLE` 标志与真实数据目录（多用户时是 `/data/user/N/`）。
3. `adb shell pm path <pkg>` 后 `adb pull` 拿 base.apk，离线跑 `aapt2 dump badging` 复核，排除「设备上装的是旧包」。
4. `adb backup -f t.ab -apk -all` 后 `ls -l t.ab`，大于 1KB 才继续；0 字节直接放弃该路线。
5. `adb shell am set-debug-app -w <pkg>` + `adb jdwp` 复核可调试性，再 `adb forward tcp:8700 jdwp:<pid>`。
6. `adb shell getprop ro.debuggable` / `adb root` —— 若返回 `restarting adbd as root`，后面的活都不用绕。

## 核心知识点

### allowBackup 的默认值与版本行为

- `android:allowBackup` 默认值为 `true`，从 API 8 至今未变；「不写就是关」是常见误判，必须按 true 处理。
- `allowBackup="false"` 同时关闭 Auto Backup（云）与 `adb backup`（本地 transport），前提是应用遵守该标志；系统应用与部分厂商 ROM 会无视。
- `adb backup` 在 Android 12（API 31）被标记弃用，官方文档已注明未来移除；targetSdk 31+ 的应用在多数 AOSP/厂商镜像上产出的备份不含应用数据。
- 云备份走 `BackupTransportService`（Google Drive 或厂商云），本地备份走 `adb` 的 `backup`/`restore` 服务，两者共用 full-backup 规则但入口不同。
- `bmgr` 是备份管理器的 shell 前端：`adb shell bmgr enabled` 查开关，`bmgr list transports` 列传输端，`bmgr backupnow <pkg>` 立刻触发一次。
- `android:fullBackupOnly="true"` 表示只做全量备份、不做键值备份；键值备份（`BackupAgent.onBackup`）只覆盖 `BackupAgentHelper` 注册的键。
- `android:backupInForeground="true"` 允许前台时备份；`android:killAfterRestore`（默认 true）在恢复后杀掉进程，影响恢复后立刻抓内存的时机。
- `android:restoreAnyVersion="true"` 让高版本备份能恢复到低版本，跨版本搬运数据时是可用面。
- `BACKUP` 与 `RESTORE` 是 signature|privileged 权限，普通应用无法直接调用，但 shell（uid 2000）在 adb 下可以驱动本地 backup transport。
- Android 12 起新增 `android:dataExtractionRules`；同一应用若两者并存，API 31+ 走新规则，旧版本走 `fullBackupContent`。
- 判定口诀：targetSdk ≤ 30 且 allowBackup=true → 备份值得一试；targetSdk ≥ 31 → 先假定备份不可用，用 `ls -l` 的字节数证伪。

### fullBackupContent / dataExtractionRules 规则

- 旧式规则文件根节点为 `<full-backup-content>`，子节点只有 `<include>` 与 `<exclude>`，属性为 `domain` 与 `path`。
- `domain` 取值：`root`、`file`、`database`、`sharedpref`、`external`；API 26+ 增加设备加密存储的 `device_root`、`device_file`、`device_database`、`device_sharedpref`。
- `path="."` 表示整个域；`path="databases/secret.db"` 是相对该域的路径，不带前导斜杠。
- 只要出现至少一个 `<include>`，语义就变成白名单：未被 include 的域一律不备份；只有 exclude 时是黑名单。
- 同一路径同时被 include 与 exclude 命中时，更具体的路径优先；等价路径下 exclude 胜出，这是最常见的「明明 include 了却没有」的原因。
- API 28+ 支持 `requireFlags="clientSideEncryption"` 与 `requireFlags="deviceToDeviceTransfer"`，让规则只在特定备份模式下生效。
- `disableIfNoEncryptionCapabilities="true"` 表示客户端不支持加密时整体放弃备份，取证时表现为「备份成功但内容为空」。
- 新式 `<data-extraction-rules>` 下分 `<cloud-backup>` 与 `<device-transfer>`，两棵树可各自 include/exclude，D2D 常常比云备份宽松。
- 解析顺序是先合并 include、再剔除 exclude，最后按 domain 映射到 tar 内的前缀目录。
- 规则文件本身在 APK 里是二进制 AXML，`aapt2 dump xmltree base.apk --file res/xml/backup_rules.xml` 可直接读。

```bash
# 读备份规则（无需解包）
aapt2 dump xmltree base.apk --file res/xml/backup_rules.xml
aapt2 dump xmltree base.apk --file res/xml/data_extraction_rules.xml
# 快速确认 allowBackup / debuggable / targetSdk
aapt2 dump badging base.apk | grep -Ei 'debuggable|backup|sdkVersion|package'
```

### debuggable 的三个后果

- 后果一：`run-as` 可用，shell 能以应用 uid 进入 `/data/data/<pkg>`，等价于拿到私有目录读写权。
- 后果二：VM 暴露 JDWP，`adb jdwp` 能列出该进程，`adb forward tcp:8700 jdwp:<pid>` 后可挂 jdb，读堆、改字段、调方法。
- 后果三：应用侧可被 `am set-debug-app -w <pkg>` 挂起等待调试器，也可 `am start -D` 以调试模式冷启动，方便在 `Application.onCreate` 之前下钩子。
- `android:debuggable` 由构建类型决定，`build.gradle` 里 `debug { debuggable true }` 只影响 debug 变体；发布包出现 debuggable 通常是手改 manifest 或加固壳遗留。
- 设备侧标志可在 `dumpsys package <pkg>` 的 `flags=[ ... DEBUGGABLE ... ]` 中确认，比读 APK 更贴近「当前装的是什么」。
- `Debug.isDebuggerConnected()`、`android.os.Debug.waitForDebugger()` 是应用侧的反调试观测点，debuggable=true 的包往往同时带这类检测。
- `ro.debuggable` 是系统属性，与单个应用的 `android:debuggable` 无关；前者决定 `adb root` 与 `adb shell su` 的可用性。
- debuggable 不改变 SELinux 域的类型转换：`run-as` 会切到应用的 `untrusted_app` 域，因此仍然无法读别的应用目录。
- debuggable 不影响 `adb backup` 的结果，也不改变 `allowBackup`；两个开关正交，可以任意组合。
- 重打包打开 debuggable 必须重新签名，v2/v3 签名覆盖整个 APK，改完 manifest 旧签名必然失效。

### run-as 的实现与限制

- `run-as` 是 `/system/bin/run-as`，setuid 后可切换到目标包 uid；它依赖 `/data/system/packages.list` 中该包的 uid 与 `debuggable` 标志。
- 典型用法：`adb shell run-as com.target.app ls -l`，成功时当前目录直接就是该应用的 data 目录。
- 二进制安全地取文件用 `adb exec-out`：`adb exec-out run-as com.target.app cat databases/app.db > app.db`，避免 pty 的 CRLF 转换破坏 SQLite 页。
- 批量取目录用管道 tar：`adb exec-out run-as com.target.app tar -c databases shared_prefs files | tar -x -C ./dump`。
- 重定向陷阱：`adb shell "run-as pkg cat a > /sdcard/a"` 的重定向发生在 uid 2000 的外层 shell，写入位置可写但读的是 run-as 进程的 stdout，结果正确；而 `run-as pkg sh -c '... > /data/local/tmp/x'` 才在应用域内写。
- 多用户设备上真实路径是 `/data/user/<userId>/<pkg>`，`/data/data` 只是指向 user 0 的符号链接；工作资料场景要加 `--user 10`。
- `run-as` 会把 cwd 设为 data 目录，但不会改变 `umask`，创建的文件权限可能过宽或过窄，取证时注意保留原始 mtime。
- Android 11+ 对非 debuggable 包报 `Package '<pkg>' is not debuggable`，退出码 1；Android 5–10 报错文案相同，判据一致。
- `run-as` 只对 debuggable 生效，且对 `android:sharedUserId` 的旧应用可能落到共享 uid 上，取到的是整个共享组的数据。
- 应用若在 `onCreate` 里检测 `run-as` 残留（如检查父进程名、`/proc/self/status` 的 `Uid`），会出现「命令成功但目录为空」的假象，换 `exec-out` 或先 `stop` 再取。

```bash
# 枚举设备上所有可 run-as 的第三方包（CTF 常见的"哪一个是目标"问题）
for p in $(adb shell pm list packages -3 | sed 's/package://' | tr -d '\r'); do
  if adb shell run-as "$p" id 2>/dev/null | grep -q 'uid='; then echo "[debuggable] $p"; fi
done
```

### JDWP 调试端口与动态附加

- JDWP 端口在设备上不是 TCP 监听，而是抽象 socket 名 `jdwp`；`adb forward` 负责把它桥接到本地 TCP，所以 nmap 扫不到。
- `adb jdwp` 列出可附加进程的 PID，输出每行一个数字；空输出说明当前没有 debuggable 进程或 adbd 不允许。
- 附加流程：`PID=$(adb shell pidof <pkg>)` → `adb forward tcp:8700 jdwp:$PID` → `jdb -attach localhost:8700`。
- `am set-debug-app -w <pkg>` 让应用下次启动时在 `onCreate` 前等待调试器；`--persistent` 让设置跨重启保留，`am clear-debug-app` 清除。
- `am start -D -n <pkg>/<activity>` 以调试模式启动指定组件，等价于在启动参数里加 debug 标志，不需要 set-debug-app。
- jdb 常用命令：`classes`（列已加载类）、`instances <cls>`（列实例）、`dump <obj>`（打印字段）、`set <field> = <val>`（改静态字段）、`stop in <cls>.<method>`（下断点）。
- `jdb` 只能做 Java 层操作；native 层符号、JNI 参数需要配合 Frida 或 gdbserver。
- 部分 ROM 需要 `persist.debug.dalvik.vm.jdwp.enabled=1` 才允许非 debuggable 进程暴露 JDWP，可用 `getprop` 先确认。
- JDWP 握手包有版本串 `JDWP-Handshake`，长度 14 字节；写自定义客户端时先发这串再读回显。
- 附加成功后 `dumpsys package` 的 `DEBUGGABLE` 仍在，但进程状态会多出调试器连接记录，属于可被应用检测的痕迹。

### 备份产物（.ab）格式与解包

- 头部结构：magic `ANDROID BACKUP\n`（15 字节），随后三行 ASCII —— 版本号（常见 `1`/`2`/`5`）、压缩标志（`1` 表示 zlib deflate）、加密算法（`none` 或 `AES-256`）。
- 未加密且压缩时，头部固定 24 字节，其后是完整 zlib 流；解压后得到 tar，`tar tf` 可直接列目录。
- 加密时 `AES-256` 行之后依次是：user salt（64B）、checksum salt（64B）、PBKDF2 rounds（十进制行，默认 10000）、user IV（16B）、master key blob（长度前缀 + AES 加密块）；口令用 PBKDF2-HMAC-SHA1 派生。
- tar 内路径前缀映射：`apps/<pkg>/f/` 对应 files、`db/` 对应 databases、`sp/` 对应 shared_prefs、`r/` 对应 root、`ef/` 对应 external files、`no_backup/` 来自 `getNoBackupFilesDir()`。
- `apps/<pkg>/_manifest` 是纯文本，含 APK 文件名、版本号与签名摘要，可用来确认备份来源包与版本。
- tar 条目时间戳统一为 0、属主为应用 uid，因此不能用 mtime 排序，只能按路径判断新旧。
- 备份只含主数据库文件，WAL 模式下 `-wal`/`-shm` 不在包内，恢复后可能缺最后若干事务，这是「备份里有 db 但读不到最新记录」的根因。
- 完整性校验：加密备份的 master key blob 尾部带 checksum，密码错时解出的 tar 会 zlib 报错而非静默出错，可用这一点快速验证口令。

```python
import sys, zlib
d = open(sys.argv[1], "rb").read()
assert d.startswith(b"ANDROID BACKUP\n"), "不是 .ab 备份"
pos, lines = len(b"ANDROID BACKUP\n"), []
for _ in range(3):                      # 版本 / 压缩标志 / 加密算法
    e = d.index(b"\n", pos); lines.append(d[pos:e].decode()); pos = e + 1
ver, comp, algo = lines
assert algo == "none", "AES-256 备份需先用 abe 解密"
tar = zlib.decompress(d[pos:]) if comp == "1" else d[pos:]
open(sys.argv[1] + ".tar", "wb").write(tar)
print("version=%s compressed=%s -> %s.tar (%d bytes)" % (ver, comp, sys.argv[1], len(tar)))
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/语义层（`allowBackup`、`debuggable` 这些清单开关的默认值与含义）｜L2 实现/库层（`adb backup`、`run-as`、JDWP、`abe` 的具体版本行为）｜L3 工具/环境层（targetSdk、分区存储、`bmgr`、主机 JDK）｜L4 题型/出题层（"备份即通关"的老题还剩多少）；L1 几乎不动，L2 的入口在 Android 12 之后被整体改写。
- **L1｜`allowBackup` 默认值为 true**：仍然成立。API 8 至今未变，Android 16（API 36）的 `<application>` 参考仍写默认 true；"不写就是关"仍是最高频误判，判据只能是 `aapt2 dump badging` 与 `dumpsys package` 双查，不能凭肉眼扫清单。
- **L1｜`adb backup` 的弃用**：已失效（作为本地备份主路径）。Android 12（API 31，2021-10）标注弃用后，targetSdk 31+ 的包在 Android 14/15/16 上常"退出码 0、文件 0 字节"；判据是 `ls -l` 的字节数而不是命令是否报错，0 字节就直接转 JDWP/run-as/root。
- **L2｜`dataExtractionRules`（API 31+）**：仍然成立。`<cloud-backup>` 与 `<device-transfer>` 双树在 Android 15/16 仍是区分云备份与设备迁移的唯一开关，且与 `adb backup` 各走各的路；判定前先 `aapt2 dump xmltree` 读二进制 AXML，别按旧式 `<full-backup-content>` 的 include/exclude 语义硬套。
- **L2｜`debuggable` 的三个后果**：仍然成立。`run-as` 可用、VM 暴露 JDWP、`am set-debug-app` 可挂起等待调试器，这三条在 Android 16 上未变；`run-as` 的报错文案 `Package '<pkg>' is not debuggable` 从 Android 5 到 15 一致，可以直接当判据用。
- **L2｜`run-as` 与 SELinux 域**：条件可用。run-as 切到 `untrusted_app` 域后仍读不到别的应用目录，Android 14/15 上这条边界没有松动；取二进制必须 `adb exec-out run-as <pkg> cat`，用 `adb shell` 会因 CRLF 破坏 SQLite 页，取回后先 `md5sum` 对齐。
- **L2｜JDWP 抽象 socket 与 `jdb`**：条件可用。`adb jdwp` 只列 debuggable 进程，Android 14/15 上 `adb forward tcp:8700 jdwp:<pid>` 仍可用；但 `am set-debug-app -w` 会让应用卡在 `onCreate` 前，自动化脚本必须留超时并配 `am clear-debug-app` 收尾。
- **L3｜`.ab` 头结构与 `abe` 解包**：仍然成立。magic `ANDROID BACKUP\n` 加版本/压缩/加密三行到 Android 16 未变；`abe` 仍是处理 AES-256 备份最稳的工具，但 PBKDF2 rounds 要从头部读，硬编码 10000 在自定义 rounds 的样本上会解不开。
- **L3｜`bmgr` 与云备份**：窗口收窄。Android 12+ 上 `bmgr backupnow` 常被厂商 transport 拒绝，云备份还需要账号；`bmgr enabled` 返回 false 时任何 `.ab` 路线都不成立，这是"为什么备份没数据"的第一排查点，比反复重装快得多。
- **L3｜主机 JDK 与 `jdb` 兼容性**：条件可用。`jdb` 在 JDK 17/21（2023 年后主流）上仍能 attach，但对 Kotlin 类与混淆名不友好；只读静态字段或调单个方法时，Frida 的 `Java.use` 比 `jdb instances` 更省事。
- **L4｜题型**：仍然成立。2023–2026 年 debuggable/allowBackup 仍是"送分入口"，但"`adb backup` 一把梭拿数据"的老题只剩 targetSdk≤30 的镜像；新题更常把数据放 SQLCipher 或 `getNoBackupFilesDir()`，逼你走 run-as 三件套或内存 dump。
- **验证**：`adb shell run-as <pkg> id | grep uid=`、`adb shell dumpsys package <pkg> | grep -c DEBUGGABLE` 与 `ls -l target.ab` 的字节数三处交叉，才能判断本文三条主路径（run-as / 备份 / JDWP）在当前镜像哪条可走；返回 `not debuggable` 与 0 字节同时出现时，只剩 root 一条路。

## 攻击链与解题流程

### Step 1 静态确认入口

**目的**：在碰设备之前确定走哪条路线（run-as / 备份 / JDWP / root），避免在错误路线上反复试。

**命令**：

```bash
aapt2 dump badging base.apk | grep -Ei 'debuggable|backup|sdkVersion'
apkanalyzer manifest print base.apk | grep -E 'allowBackup|debuggable|fullBackupContent|dataExtractionRules'
```

**失败分支**：`aapt2`/`apkanalyzer` 不在环境里时，用 `apktool d -s base.apk` 解出 AndroidManifest.xml 后读明文，或 `unzip -p base.apk AndroidManifest.xml | strings` 粗看；包被加固导致 manifest 加密时换 `jadx --no-res` 只解 manifest。

### Step 2 确认设备上的真实包

**目的**：排除「手里 APK 与设备安装包不一致」，拿到 uid、dataDir 与 split 列表。

**命令**：

```bash
adb shell pm path com.target.app
adb shell dumpsys package com.target.app | grep -E 'versionName|dataDir|flags=|userId='
adb pull /data/app/~~xxxx==/com.target.app-yyyy==/base.apk ./base.apk
```

**失败分支**：`pm path` 返回多行说明是 split APK，逐行 pull 或 `adb shell pm dump` 后按 `splits=[...]` 补齐；设备无权限读 `/data/app` 时用 `adb shell pm list packages -f` 确认路径再 `exec-out cat`。

### Step 3 主路线 run-as 直取

**目的**：以应用 uid 打包私有目录，绕过所有备份规则限制。

**命令**：

```bash
adb shell run-as com.target.app id
adb exec-out run-as com.target.app tar -c databases shared_prefs files 2>/dev/null | tar -x -C ./dump
```

**失败分支**：报 `not debuggable` → 直接跳 Step 4；SELinux `Permission denied` → 改成单文件 `adb exec-out run-as pkg cat databases/app.db > app.db`；`tar` 不存在（极简 ROM）→ 用 `find . -type f` 列清单后逐个 `cat`。

### Step 4 备路线：备份解包或调试附加

**目的**：在拿不到 run-as 时，用本地备份或 JDWP 换取数据/内存。

**命令**：

```bash
adb backup -f target.ab -apk -shared -all
python ab_unpack.py target.ab && tar tf target.ab.tar | head -50
adb shell am set-debug-app -w com.target.app
adb forward tcp:8700 jdwp:$(adb shell pidof com.target.app)
jdb -attach localhost:8700
```

**失败分支**：`target.ab` 为 0 字节 → targetSdk ≥ 31 或 allowBackup=false，转 JDWP；JDWP 无 PID → 检查 `ro.debuggable`，为 1 时 `adb root` 后重试；两者皆失败 → 进 Step 5 的重打包路线。

### Step 5 落地解析与验证

**目的**：把 tar/db/xml 转成可读证据并定位 flag，同时确认结论不是「空目录」造成的假阴性。

**命令**：

```bash
tar xf target.ab.tar -C ./ab && find ./ab -name '*.db' -o -name '*.xml' | head
sqlite3 ./ab/apps/com.target.app/db/app.db '.tables'
grep -rIl 'flag{' ./ab ./dump 2>/dev/null
```

**失败分支**：db 打开报 `file is not a database` → 应用用了 SQLCipher，需从 `libsqlcipher.so` 或 `strings` 里找口令；XML 全是乱码 → SharedPreferences 被二次加密，回到代码里定位解密函数；目录为空 → 复核 Step 3 的 uid 与 dataDir 是否一致（多用户场景）。

## 常见变体与绕过

- **allowBackup=false 重打包**：把 manifest 改回 `true` 并重签；判据是 `adb backup` 从 0 字节变成数 KB，且 `dumpsys package` 的 `flags` 里不再有对应限制标志。
- **规则全排除**：`<exclude domain="root" path="."/>` 让 tar 只剩 `_manifest`；判据是 `tar tf` 只输出一条 `apps/<pkg>/_manifest`，此时删 exclude 重打包即可。
- **BackupAgent 只备份白名单键**：`onBackup` 里手工写 `BackupDataOutput`，全量备份可能被 `onFullBackup` 覆盖成空；判据是 tar 里 `f/` 有内容但业务数据缺失。
- **签名自校验**：重打包后启动即闪退，logcat 出现 `signatures mismatch`；用 Frida hook `PackageManager.getPackageInfo` 返回原始 `Signature[]`，或直接改校验分支返回值。
- **run-as 被进程检测**：命令成功但 `ls` 为空，`/proc/self/status` 的父进程名暴露；先 `adb shell am force-stop <pkg>` 再 `exec-out`，避免应用在前台自检。
- **备份加密但无口令**：`.ab` 头部是 `AES-256`，可用小字典对 PBKDF2（rounds 常见 10000）爆破，也可在 APK 里 `strings` 找硬编码口令；判据是 `abe` 解密成功产出 tar。
- **targetSdk 31+ 备份失效**：`adb backup` 正常退出但文件 0 字节；改走 `run-as`、`content query` 或对 userdebug 镜像 `adb root` 后直接 `tar`。
- **多用户/工作资料**：数据在 `/data/user/10/<pkg>`，默认 `--user 0` 看不到；`pm list users` 确认后给每条命令加 `--user 10`。
- **数据库 WAL 未合并**：备份出的 db 缺最新记录；判据是 `PRAGMA journal_mode` 返回 `wal` 且 `-wal` 文件在设备上非空，改用 run-as 复制三件套。
- **no_backup 目录**：应用把敏感数据写进 `getNoBackupFilesDir()`，任何备份都不含；只能 run-as 或内存 dump，判据是 tar 里完全没有该路径。
- **设备侧 disable backup**：`adb shell bmgr enabled` 返回 `false` 时备份服务整体关闭，需 `bmgr enable true`（部分机型拒绝）。

## 工具与脚本模板

- `aapt2 dump badging <apk>`：读包名、版本、`application-debuggable`、`targetSdkVersion`，判断入口的第一条命令。
- `aapt2 dump xmltree <apk> --file res/xml/backup_rules.xml`：直接读二进制 AXML 规则文件，不用解包。
- `apkanalyzer manifest print <apk>`：输出可读 manifest 片段，比 `aapt2` 更适合 grep。
- `apktool d -s -o out <apk>`：只解资源与 manifest（`-s` 跳过 dex），用于改 allowBackup/debuggable 后重打包。
- `adb shell run-as <pkg> <cmd>`：以应用 uid 执行任意命令，`id` 验证、`tar` 打包、`cat` 取单文件。
- `adb exec-out run-as <pkg> cat <path> > local`：二进制安全的取文件方式，避开 pty 换行转换。
- `adb backup -f <file.ab> -apk -shared -all`：全量本地备份；`-nosystem` 排除系统应用，`-noapk` 不存 APK。
- `abe unpack <file.ab> <out.tar>`：android-backup-extractor 的解包入口，能处理 AES-256 加密备份。
- `abe pack <in.tar> <out.ab>`：反向打包，用于构造恢复测试样本。
- `sqlite3 <db> '.tables'`、`'PRAGMA journal_mode'`：确认表结构与是否 WAL 模式，决定要不要补 `-wal`。
- `jdb -attach localhost:8700`：JDWP 交互客户端，`instances`/`dump`/`set` 三条命令覆盖大部分读堆需求。
- `bmgr backupnow <pkg>` / `bmgr list transports`：在设备侧触发与诊断备份，定位「为什么没数据」。
- `strings -a lib/arm64-v8a/*.so | grep -iE 'pass|key|flag'`：找 BackupAgent 或 SQLCipher 的硬编码口令。
- `frida -U -f <pkg> -l hook_sig.js --no-pause`：重打包后绕过签名校验，或 hook `onFullBackup` 观察备份内容。

```bash
# 一条龙：pull 全部 split -> 判 debuggable -> 取私有目录 -> 找 flag
PKG=com.target.app; OUT=./dump; mkdir -p "$OUT"
for p in $(adb shell pm path "$PKG" | sed 's/package://' | tr -d '\r'); do
  adb pull "$p" "$OUT/$(basename "$p")" >/dev/null
done
if adb shell run-as "$PKG" id 2>/dev/null | grep -q uid=; then
  adb exec-out run-as "$PKG" tar -c databases shared_prefs files 2>/dev/null | tar -x -C "$OUT"
else
  adb backup -f "$OUT/b.ab" -apk -all 2>/dev/null
  [ -s "$OUT/b.ab" ] && python ab_unpack.py "$OUT/b.ab" && tar xf "$OUT/b.ab.tar" -C "$OUT"
fi
grep -rIn 'flag{' "$OUT" 2>/dev/null | head -20
```

依赖：`adb`、`tar`、`python3`；`abe` 与 `jdb` 为可选，`jdb` 需要主机侧 JDK。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `adb backup` 退出码 0 但文件 0 字节 | targetSdk ≥ 31 弃用、或 allowBackup=false | 改走 run-as；确需备份则重打包降 targetSdk |
| `run-as: Package 'x' is not debuggable` | 未开 debuggable | 重打包加 `android:debuggable="true"` 并重签 |
| `dd bs=24 skip=1` 后 zlib 报 `incorrect header check` | 备份是 AES-256，或版本行长度不同 | 按行解析头部，勿硬编码 24 字节 |
| tar 内只有 `_manifest` | 备份规则全排除或 BackupAgent 空实现 | 读 `backup_rules.xml`，删 exclude 重打包 |
| 解出的 db 打开是空表 | WAL 未合并，`-wal` 不在备份里 | run-as 复制 `db`、`db-wal`、`db-shm` 三件套 |
| `adb jdwp` 无输出 | 无 debuggable 进程或 adbd 未 root | 先 `am set-debug-app -w` 再查；userdebug 上 `adb root` |
| 重打包后闪退且 logcat 无堆栈 | 签名校验在 native 层或 Application 类加载阶段 | hook `PackageManager.getPackageInfo`，或 patch `signatures` 长度判断 |
| `content://` 读不到数据 | provider 未 exported 或无读取权限 | 用 `content query --uri` 加 `--user`，或走 grantUriPermissions |
| 备份解出的 xml 是二进制 | SharedPreferences 被应用二次加密 | 定位解密函数，Frida hook 其入参 |

验证：`adb shell run-as <pkg> cat /proc/self/status | grep Uid` 输出四段 uid 且首段等于 `dumpsys package` 的 `userId`，才算真正进了应用域。
验证：`tar tf target.ab.tar | grep -c '/db/'` 大于 0，才能断定备份包含数据库，而不是只拿到 APK。
验证：`sqlite3 app.db 'select count(*) from sqlite_master'` 大于 0 且 `.tables` 有业务表名，才说明解包链路正确。
验证：`jdb` 里 `instances <类名>` 返回非空数组，才算 JDWP 附加成功；仅 `forward` 成功不代表能挂上 VM。
验证：`adb shell dumpsys package <pkg> | grep -c DEBUGGABLE` 为 0 时，任何 run-as 失败都属预期，不必再试第三次。

## 进阶方向

- 自定义 `BackupAgent.onFullBackup` 的实现差异：构造一个只备份 `files/` 忽略 `databases/` 的 Agent，观察 `adb backup` 的 tar 结构，验证「规则 vs 代码」谁优先。
- Android 12+ `dataExtractionRules` 中 `cloud-backup` 与 `device-transfer` 的分叉：用 `bmgr` 分别触发两种传输，比对 tar 内容差异。
- 备份加密的 PBKDF2 参数（rounds/盐长度）对爆破成本的影响：用 `abe` 的日志读出 rounds，写脚本测 1 万与 10 万次的耗时差。
- `adb backup` 在 Android 12+ 的真实禁用点：在 AOSP 源码里定位 `BackupManagerService` 对 targetSdk 的判断分支，验证是客户端还是服务端拒绝。
- JDWP 从「读」到「写」：用 `jdb set` 改一个返回 flag 的静态字段，验证动态改值可行性，再对比 Frida 的成本。
- run-as 的 SELinux 域转换细节：`adb shell run-as <pkg> cat /proc/self/attr/current` 读出域类型，验证不同 Android 版本的域命名变化。
- 备份产物与 Keystore 的边界：验证 AndroidKeyStore 中的密钥不会进入 `.ab`，从而确认「拿到备份也解不开 TEE 密钥」这一前提。

## 参考来源

- Android Developers — `<application>` 元素（allowBackup、debuggable、fullBackupContent、dataExtractionRules）：https://developer.android.com/guide/topics/manifest/application-element （访问于 2026-12-13）
- Android Developers — Back up user data with Auto Backup：https://developer.android.com/identity/data/autobackup （访问于 2026-12-13）
- Android Developers — Android Debug Bridge (adb)，含 backup/restore 章节：https://developer.android.com/tools/adb （访问于 2026-12-13）
- Android Developers — Android 12 行为变更（adb backup 弃用）：https://developer.android.com/about/versions/12/behavior-changes-12 （访问于 2026-12-13）
- OWASP Mobile Application Security Testing Guide：https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- android-backup-extractor（abe，备份解包工具）：https://github.com/nelenkov/android-backup-extractor （访问于 2026-12-13）
- Oracle JDWP 规范（JDWP-Handshake 与命令集）：https://docs.oracle.com/javase/8/docs/technotes/guides/jpda/jdwp-spec.html （访问于 2026-12-13）
- Frida 官方文档（Android 附加与 hook）：https://frida.re/docs/android/ （访问于 2026-12-13）
