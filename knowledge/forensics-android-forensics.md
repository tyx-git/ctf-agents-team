---
title: "CTF Forensics - Android 取证：数据获取、SQLite 恢复与时间线"
categories: ["forensics"]
topics:
  - "adb backup 失效后的三条数据获取路径"
  - "/data/data 与 SELinux untrusted_app 权限模型"
  - "WhatsApp msgstore.db / wa.db 的表结构与 join"
  - "usagestats、batterystats 与 packages.xml 系统痕迹"
  - "tombstone 崩溃回溯与模块内偏移符号化"
  - "SQLite 删除恢复、WAL 合并与四种 epoch 换算"
signals:
  - "取证包内出现 /data/data/<pkg>/databases/msgstore.db 及同名 -wal/-shm"
  - "出现 /data/system/packages.xml、packages.list 或 appops.xml"
  - "出现 /data/tombstones/tombstone_00 与 signal 11 (SIGSEGV)"
  - "dumpsys usagestats 段出现 In-memory daily stats 与 package= 行"
  - "batterystats 段出现成对的 +screen / -screen 事件"
  - "时间列出现 13 位毫秒、16 位微秒或 2001/1601 起点的偏移值"
  - "备份产物头部为 ANDROID BACKUP 但 apps 段为空"
load_when: "拿到 Android 设备、物理镜像或 bugreport 备份，需要恢复应用数据库、解释 adb backup 为何失效、或把多源时间字段合并成一条 UTC 时间线时加载本文"
---
# CTF Forensics - Android 取证：数据获取、SQLite 恢复与时间线

> **适用版本**：Android 9–16（API 28–36）；`adb backup` 自 Android 12（2021-10，API 31）起对 targetSdk≥31 的非 debuggable 应用失效；SQLite 3.22–3.46；tombstone 文本格式与 Android 13 起的 protobuf 格式；WhatsApp 2.22.22 前后的两代 `msgstore.db` schema
> **最后更新**：2026-12-14
> **覆盖**：设备/镜像的数据获取路径、`/data/data` 权限模型、WhatsApp 双库 join、`usagestats`/`batterystats`/`packages.xml` 痕迹、tombstone 回溯、SQLite 删除与 WAL 恢复、四种 epoch 与时间线合并
> **参考**：AOSP `debuggerd`/`UsageStatsService`/`Settings` 源码、Android Auto Backup 与 Android 12 行为变更文档、SQLite 文件格式与 WAL 规范、MVT 与 wa-crypt-tools 的公开实现
> **边界**：`knowledge/mobile-android-sqlite-forensics.md` 深挖页级/WAL 字节结构与 `.recover` 实操；`knowledge/forensics-android-bugreport.md` 深挖 dumpstate 分段；`knowledge/mobile-android-backup-debuggable.md` 深挖 allowBackup/run-as 条件；`knowledge/forensics-android-logcat-cleanup.md` 处理反取证的日志清理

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

- 看到 `/data/data/<pkg>/databases/` 下有三件套（`x.db`、`x.db-wal`、`x.db-shm`）→ 最后一次 checkpoint 之后的写入还在 WAL 里，必须三件一起拷，只拷主库会丢最新消息。
- 看到只有 `x.db-journal` → 库工作在 DELETE/TRUNCATE 日志模式，journal 里是「修改前的旧页」，可反推上一条记录。
- 看到 `/data/tombstones/tombstone_00..09` 且最大编号对应最近一次崩溃 → `tombstoned` 只保留 10 份，编号是循环覆盖的，时间顺序不等于编号顺序。
- 看到 `/data/system/dropbox/data_app_crash@1714500000000.txt` → 文件名里的 13 位整数是 Unix 毫秒，可直接当时间锚点，无需解析正文。
- 看到 `dumpsys usagestats` 输出里 `In-memory daily stats` / `Daily stats:` / `Weekly stats:` 金字塔结构 → 这是 `UsageStatsService` 的四个保留窗口（日/周/月/年），越靠后的块越可能是唯一残存的旧记录。
- 看到 `package=com.tencent.mm` 紧跟 `totalTimeUsed=` 与 `lastTimeUsed=` → 这两个值是毫秒，且是该时间窗口内的累计值，不能当绝对时间用。
- 看到 `batterystats` 段里 `+screen` 与 `-screen` 成对出现 → 这是一条亮灭屏事件对，中间的时间差就是屏幕点亮时长，也是判断「用户在几点操作过」的硬证据。
- 看到 `packages.xml` 的 `<package ... ft="1714500000000" ut="1714600000000">` → `ft` 是首次安装时间、`ut` 是最后更新时间，单位都是毫秒；`userId="10123"` 与 `ps` 里的 `u0_a123` 是同一个身份。
- 看到 `adb backup` 生成的 `.ab` 只有几百字节、解包后只有 `apps/<pkg>/_manifest` → Android 12 之后的备份策略已经把目标应用排除，别在备份格式上继续花时间，转 `run-as` 或镜像。
- 看到 `run-as: package not debuggable: com.x` → 应用没有 `android:debuggable="true"`，设备也不是 userdebug，直接换 root/镜像路线。
- 看到时间列是 16 位整数（约 `1.3e16`）→ 这不是 Unix 毫秒，而是 1601 起点的微秒（WebKit/Chrome 口径），按毫秒算会得到公元 44 万年。
- 看到时间列是 9 位整数（约 `7.4e8`）→ 2001 起点的秒（Mac absolute / Core Data），加 978307200 才是 Unix 秒。
- 看到 WhatsApp 库里有 `chat_row_id`、`jid_row_id` 列 → 这是 2.22.22 之后的新 schema，人名要经 `jid.raw_string` 两跳才能拿到，老 SQL 会直接报 `no such column: key_remote_jid`。
- 看到 `message_ftsv2` 及其 `_content`/`_segments` 影子表 → 全文索引里可能残留已删除消息的正文，主表查不到时先查这里。
- 看到库文件前 16 字节不是 `SQLite format 3\0` 但文件长度是 4096 的整数倍 → 页级加密（SQLCipher 或应用自研），转找 key，不要在 SQL 上耗时间。

决策分支（每条对应一个可执行动作）：

- 设备 `ro.debuggable=1` 或应用 debuggable → `adb exec-out run-as <pkg> cat ...` 逐文件直取，保 mtime。
- 有 root（`su` 可用）→ `su -c 'tar -c /data/data/<pkg>'` 整目录打包，或直接 `dd` 分区做镜像。
- 两者都没有，只有 bugreport/备份 → 走 `dumpsys`/`dropbox`/`packages.xml` 的系统侧痕迹，放弃应用库正文。
- 只有 `.ab` 且目标应用 targetSdk≤30 → 先 `abe unpack`，再按 `apps/<pkg>/db/` 取库。
- 只有镜像 → 先 `fls` 列 inode，再 `icat` 提文件，别直接对整个分区跑 strings。

## 核心知识点

### 数据获取面：adb backup 的失效与三条替代路径

`adb backup` 产出的是 Android Backup 容器：明文头 5 行，依次是魔数 `ANDROID BACKUP`、版本号（1–5）、是否 zlib 压缩（`0`/`1`）、加密算法（`none` 或 `AES-256`），之后才是 deflate 压缩的 tar。所以任何 `.ab` 都可以先用 `head -c 24 | xxd` 判定：第 4 行为 `none` 时 `abe unpack` 直接出 tar；为 `AES-256` 时需要用户口令，走 PBKDF2 派生。

Android 12 改变了这个入口。从 2021-10 发布的 Android 12（API 31）起，`adb backup` 被标记为 deprecated，并且**对 targetSdkVersion≥31 且 `android:debuggable="false"` 的应用不再备份其数据**；同时 `android:allowBackup="false"` 的应用本来就不进 `apps/` 段。这两个条件独立生效，意味着「设备能备份」和「这个应用能备份」是两件事。判定顺序应当是：先 `dumpsys package <pkg>` 看 `targetSdk`、`pkgFlags` 里有没有 `DEBUGGABLE`，再看 manifest 的 `allowBackup`，最后才决定要不要执行 `adb backup`。备份产物异常小、解包后只有 `_manifest`，就是被策略挡掉的典型特征。

Android 13/14/15 没有恢复这个能力，`adb restore` 仍然可用但只能恢复已有 `.ab`。因此 CTF 里的可行路径只剩三条：

1. `adb exec-out run-as <pkg> cat <file> > <file>`：前提是应用 debuggable，或设备是 userdebug/eng 且 `ro.debuggable=1`。必须用 `exec-out` 而不是 `adb shell`：Windows 上 `adb shell` 会把 LF 翻译成 CRLF，二进制库会被写坏，表现为 `sqlite3` 报 `file is not a database`。
2. root 直取：`adb root` 只对 `ro.debuggable=1` 的构建生效；拿到 root 后 `su -c 'tar -cf - /data/data/<pkg>'` 或直接对 `userdata` 分区 `dd` 做镜像，后者保留未分配块，是恢复已删记录的唯一完整手段。
3. Auto Backup：应用数据被 `bmgr` 送上云端，设备侧只有 `BackupManagerService` 的调度状态（`dumpsys backup` 可见 `Pending backup`、`Transport` 等），payload 不在本地。CTF 题若给的是云端备份包，形态仍是 Android Backup 容器，按 `.ab` 处理。

失败特征要记牢：`adb: unable to connect for backup: closed` 多为 adb 版本或设备端 `adbd` 拒绝；产物 0 字节且 stderr 无输出，通常是策略静默跳过；`run-as: package not debuggable` 是 manifest 条件不满足；`run-as: Could not setuid to 10123` 是 SELinux 域切换被拒（`avc: denied` 会进 `dmesg`/`logcat`）。另外 `run-as` 的 cwd 是应用 dataDir，所以 `run-as <pkg> ls databases` 能成功而 `run-as <pkg> ls /sdcard` 会失败，别误判成权限全无。

### /data/data 权限模型与 SELinux untrusted_app

`/data/data/<pkg>` 从 Android 4.2 起就是 `/data/user/0/<pkg>` 的符号链接，多用户设备上还有 `/data/user/10/<pkg>`（工作资料）与 `/data/user_de/0/<pkg>`（Direct Boot，设备加密存储）。目录属主是应用 uid，`ps` 里显示成 `u0_a123` 这种名字：数字部分是 `user*100000 + 10000 + appId`，`u0_a123` 即 uid 10123，`/data/system/packages.list` 里同一行会写 `com.example 10123 0 /data/user/0/com.example default:targetSdkVersion=33`。

权限不是纯 POSIX。SELinux 给每个应用进程分配 `untrusted_app` 域，并按 targetSdkVersion 细分：`untrusted_app_27`、`_29`、`_30`、`_32`、`_33`、`_34`。数据文件标签形如 `u:object_r:app_data_file:s0:c123,c256,c512,c768`，四个 category 由 uid 推导，这是「同 uid 才能读」在 MAC 层的第二道锁。`ls -Z` 能直接看到标签；`getenforce` 返回 `Enforcing` 时，`shell` 域读 `app_data_file` 一定被拒，报错在 `logcat` 里是 `avc: denied { read } for ... scontext=u:r:shell:s0 tcontext=u:object_r:app_data_file:s0`。

`run-as` 做的就是一次受控的域切换：校验包可调试后 `setuid/setgid` 到应用 uid，再 `setcon` 到对应的 `untrusted_app_*` 域，最后 exec shell。所以它读得到自己应用的数据，读不到别人的；它也不需要 root。条件有三条：应用 `android:debuggable="true"`；或 userdebug/eng 构建上 `ro.debuggable=1`（部分 ROM 收紧成只认 debuggable 标志）；以及包本身处于已安装状态（`pm list packages` 里能查到）。`pm list packages -U <pkg>` 会直接给出 `uid:10123`，比反推快。

`dumpsys package <pkg>` 是与 `packages.xml` 同源的在线视图，取证时优先用它做交叉验证：`userId=10123`、`dataDir=/data/user/0/<pkg>`、`firstInstallTime=2024-01-01 12:00:00`、`lastUpdateTime=2024-03-02 08:11:00`、`installerPackageName=com.android.vending`、`versionCode=2412`、`targetSdk=33`，以及 `pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ... ]` 里是否带 `DEBUGGABLE`。注意 `lastUpdateTime` 是「最后一次安装/更新」而不是「最后一次使用」，把它当活跃时间是最常见的误判。

模拟器与 root 环境要单独记：AOSP 模拟器镜像多为 userdebug，`adb root && adb remount` 可用，`/data/data` 直接可读；Magisk 环境走 `su -c`，域是 `u:r:su:s0`；`adb shell` 里 `whoami` 返回 `shell` 时不要假设有写权限——`/data/local/tmp` 可写，`/data/data` 不可写。取证动作要尽量以只读方式做：`cat`、`tar -c`、`dd` 到 `/sdcard` 或 stdout，避免 `chmod`/`chown` 改动 mtime 与 ctime。

### WhatsApp：msgstore.db 与 wa.db 的表结构与 join

WhatsApp 的数据分两库：`/data/data/com.whatsapp/databases/msgstore.db`（消息、会话、通话）与同目录 `wa.db`（联系人、群资料）。媒体文件在 `/sdcard/Android/media/com.whatsapp/WhatsApp/Media/`（Android 11 起从 `/sdcard/WhatsApp/` 迁到这里），库里只存文件名、缩略图 blob 与 MIME。

schema 有两代，必须先判代再写 SQL：

- 老库（约 2.22.21 及以前，2022 年前）：`message` 表带 `key_remote_jid`（对端完整 JID）、`key_from_me`、`key_id`、`data`（正文）、`timestamp`、`received_timestamp`、`send_timestamp`、`media_wa_type`、`media_name`、`media_mime_type`、`quoted_row_id`、`remote_resource`、`status`。会话信息直接在 `message` 行上，`chat` 表用文本 `jid` 列。
- 新库（2.22.22 起，2022 年后）：`message` 改成外键式，关键列是 `chat_row_id`、`from_me`、`key_id`、`sender_jid_row_id`、`timestamp`、`text_data`、`message_type`、`status`；`chat` 表是 `_id`、`jid_row_id`、`subject`、`created_timestamp`、`sort_timestamp`、`hidden`、`last_message_row_id`、`display_message_row_id`；`jid` 表是 `_id`、`raw_string`、`user`、`server`、`device`、`type`，`raw_string` 形如 `8613800000000@s.whatsapp.net`（单聊）或 `1203630xxxx@g.us`（群）。

判代方法：`PRAGMA table_info(message)` 看有没有 `chat_row_id`，有就是新库；`SELECT count(*) FROM jid` 在新库里必然非零。老 SQL 直接搬到新库会报 `no such column: key_remote_jid`，这是最常见的翻车点。

两库 join 取「人名 + 消息 + 时间」时，新库需要三跳：`message.chat_row_id → chat._id`，`chat.jid_row_id → jid._id`（会话对象），`message.sender_jid_row_id → jid._id`（发言人），再用 `jid.raw_string = wa_contacts.jid` 取 `display_name`。只 join 会话 JID 会把群消息全部标成群名，这是第二个高频错误——群聊里「谁说的」来自 `sender_jid_row_id`，会话只是容器。

`message_add_on` 表承载 reaction、投票、回复标记等附加物：`_id`、`chat_row_id`、`parent_message_row_id`、`from_me`、`timestamp`、`message_add_on_type`、`text_data`、`sender_jid_row_id`。它对时间线的价值在于：即使主消息被删，reaction 行可能还留着 `parent_message_row_id` 与时间，可以反推被删消息的存在与大致时刻。`call_log` 表（`jid_row_id`、`from_me`、`timestamp`、`video_call`、`duration`、`call_result`）补的是通话事件。

还有一处容易漏：WhatsApp 建了 FTS 全文索引（多数版本表名 `message_ftsv2`，老版本为 `message_fts`），虚表背后是 `message_ftsv2_content`、`_segments`、`_docsize`、`_segdir` 四张影子表。消息在 `message` 里被删后，影子表里的分词正文往往要等下一次 rebuild 才消失，`SELECT * FROM message_ftsv2_content` 常能捞回关键词。这是「主表干净、flag 却在索引里」的标准套路。

`wa.db` 侧的表更简单：`wa_contacts`（`jid`、`number`、`display_name`、`given_name`、`family_name`、`status`、`is_whatsapp_user`）、`wa_groups`（群 JID 与主题）。`display_name` 可能为空，此时用 `number` 或 `given_name` 兜底；`is_whatsapp_user=0` 的记录是本地通讯录同步进来的，不代表对方注册过 WhatsApp。

媒体与正文的对应关系也要注意：`text_data`/`data` 为空但 `message_type`/`media_wa_type` 非 0，说明是媒体消息，说明文字在 `media_caption` 里；`thumb_image` 是 JPEG 缩略图 blob，直接 `writefile()` 落盘就能看，不需要密钥。已下载的原文件按 `media_name` 在 Media 目录里找，找不到就是「只下了缩略图」。

### 系统侧痕迹：usagestats、batterystats 与 packages.xml

`dumpsys usagestats` 是应用使用行为的权威来源。输出按保留窗口分块：`In-memory daily stats`（内存中的当日）、`Daily stats:`、`Weekly stats:`、`Monthly stats:`、`Yearly stats:`；AOSP `UsageStatsDatabase` 的默认保留量是日 7 天、周 4 周、月 6 个月、年 2 年，超出即滚动丢弃，所以「上周三用过什么」可能只剩周块里的一条聚合记录。每块头部给 `time="2024-05-01 00:00:00" (UTC+8)` 与 `begin=`/`end=` 的毫秒边界（不同版本文案略有差异，以设备输出为准）；每个包一行 `package=<pkg>`，后跟 `totalTimeUsed`、`lastTimeUsed`、`appLaunchCount`，单位都是毫秒或次数。

事件编码来自 `UsageEvents.Event` 常量，在 `IntervalStats` 的 `eventCount[]` 里按常量下标计数，判读时必须查表而不是猜：`0` NONE 占位；`1` MOVE_TO_FOREGROUND（API 29 起同义别名 ACTIVITY_RESUMED）；`2` MOVE_TO_BACKGROUND（别名 ACTIVITY_PAUSED）；`3` END_OF_DAY；`4` CONTINUE_PREVIOUS_DAY；`6` SYSTEM_INTERACTION；`7` USER_INTERACTION；`8` SHORTCUT_INVOCATION；`9` CHOOSER_ACTION；`15` SCREEN_INTERACTIVE；`16` SCREEN_NON_INTERACTIVE；`17` KEYGUARD_SHOWN；`18` KEYGUARD_HIDDEN。语义上，1/2 成对给出前台时段；3/4 是跨天切分用的记账事件，**不是**用户动作，把它们当启动会凭空多出使用次数；7 是真实点击/按键，是「有人操作过」的最强证据；9 是分享面板，能还原「从 A 应用分享到 B 应用」的链路。

`dumpsys batterystats` 补的是功耗侧事件：`Battery History`、`Per-PID Stats`、`Discharge step durations`、`Screen on:` 累计、`Wake lock <name>: ... realtime`、以及 `--history` 里的原始事件流。原始事件以 `+`/`-` 成对出现，`+screen`/`-screen` 是亮灭屏，`+wifi_running`/`-wifi_running` 是 Wi-Fi 活动，`+mobile_radio`、`+gps`、`+audio`、`+camera`、`+wifi_scan` 同理。它的窗口比 usagestats 更脆：`dumpsys batterystats --reset`、充满电、重启都会截断历史，所以拿到 bugreport 时应当先看 `Battery History` 的起始时间，再决定这条时间线能不能用。

`/data/system/packages.xml` 是安装态的总账：每个应用一个 `<package>` 节点，属性里 `name`、`codePath`（`/data/app/~~<随机>/<pkg>-<随机>/base.apk`）、`primaryCpuAbi`、`userId`、`version`、`installer`（安装来源包名，如 `com.android.vending`）、`ft`（first install，毫秒）、`ut`（last update，毫秒）；子节点 `<perms>` 下是 `<item name="android.permission.INTERNET" granted="true" flags="0" />` 这类安装时权限，`<signing-keyset identifier>`/`<proper-signing-keyset>` 记录签名证书集。运行时授权从 Android 10/11 起拆到 `/data/system/users/0/runtime-permissions.xml`，别在 `packages.xml` 里找不到就以为没授权。同目录还有 `package-restrictions.xml`（disabled/stopped/hidden 状态，能证明应用被停用过）与 `appops.xml`（`<op n="..." u="..." t="..." />` 记录 op 的最后使用时间）。

把这几处对齐的方法：`package` 的 `userId` 与 `ps` 的 `u0_aXXX` 对齐，`ut` 与 `/data/app` 下 `base.apk` 的 mtime 对齐，`dropbox` 文件名里的毫秒与 tombstone 头部时间对齐。三处一致才说明证据链没有被改写。

### tombstone：signal、pid/tid 与模块内偏移的回溯

tombstone 在 `/data/tombstones/`，文件名 `tombstone_00` 到 `tombstone_09`，由 `tombstoned` 循环写入，**只保留最近 10 份**，第 11 次崩溃覆盖最旧的一份。Android 12 起出现 protobuf 形态（`tombstone_NN.pb`），文本形态仍并存；两者字段一一对应。

文本 tombstone 的头部是关键证据区：`Build fingerprint: 'google/sailfish/...:user/release-keys'` 锁定构建；`ABI: 'arm64'` 锁定架构；`pid: 1234, tid: 1234, name: com.example` 给进程与崩溃线程；`>>> com.example <<<` 是进程名；然后是 `signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0000000000000000`；有 `Abort message: '...'` 时说明是 `abort()`/`LOG(FATAL)` 路径；最后是寄存器与 `backtrace:`。

`backtrace:` 的每一行长这样：`#00 pc 0000000000009a2c  /apex/com.android.runtime/lib64/bionic/libc.so (abort+164)`。这里的 `pc` 是**模块内偏移**而不是进程地址空间里的绝对地址——protobuf 定义里这个字段名就叫 `rel_pc`（相对 pc），文本输出直接打印 `rel_pc`。这一点决定了符号化方式：不需要减 load bias，直接把偏移交给符号器即可，`llvm-symbolizer --obj=<对应版本的 libc.so> 0x9a2c`，或 `ndk-stack -sym <符号目录> -dump tombstone_00` 批量还原函数名与行号。若误把 `pc` 当绝对地址去查 `/proc/<pid>/maps`，会得到完全错误的模块。

`#00` 是崩溃现场帧，`#01` 起是调用者；帧后的 `(abort+164)` 是符号器给出的「函数名+函数内偏移」，与 `pc` 不是同一层级，写报告时别混。libc 从 Android 10 起搬进 APEX，路径是 `/apex/com.android.runtime/lib64/bionic/libc.so`，找符号必须用同版本的 APEX 镜像，用旧版 `/system/lib64/libc.so` 符号化会得到偏移对不上的错误行号——验证方法是：符号化结果里的函数应当与 `Abort message` 或崩溃栈语义自洽。

信号语义决定了「这是什么类型的崩溃」，是快速分流的依据：`11 SIGSEGV` + `SEGV_MAPERR` 多为空指针/野指针，`SEGV_ACCERR` 多为越界写只读页；`6 SIGABRT` 是 `abort()`、`CHECK` 失败或堆损坏，`code -6 (SI_TKILL)` 表示是被 `tgkill` 杀掉的（常见于 `libc` 的 `fortify` 或 `scudo` 检测）；`4 SIGILL` 常见于 JIT 代码与 CPU 特性不匹配、CFI 拦截；`7 SIGBUS` 多为 mmap 的文件被截断；`8 SIGFPE` 是整数除零。`tid` 与 `pid` 不同时说明崩溃发生在子线程，`name` 是 `prctl(PR_SET_NAME)` 设置的 15 字符线程名，常直接暴露业务模块（如 `OkHttp`、`RenderThread`）。

Java 层崩溃不在 tombstone 里，在 `/data/system/dropbox/data_app_crash@<ms>.txt`，正文是 `java.lang.NullPointerException: ...` 加 `at com.example.Foo.bar(Foo.java:42)`；ANR 在 `data_app_anr@<ms>.txt`，含 `Reason:` 与主线程栈。两条线要分开找，别在 tombstone 目录里找 Java 异常。

### SQLite 删除恢复与 WAL 合并

先读文件头再动手。前 16 字节是 `SQLite format 3\0`；偏移 16 是页大小（512–65536，2 的幂，Android 上通常 4096）；偏移 28 是页总数；偏移 32 是 freelist 首个 trunk 页号；偏移 36 是 freelist 页总数；偏移 40 是 schema cookie；偏移 56 是文本编码（1=UTF-8）；偏移 60 是 `user_version`；偏移 68 是 `application_id`。用 `PRAGMA page_size; PRAGMA page_count; PRAGMA freelist_count; PRAGMA journal_mode;` 一条条打出来，比猜可靠。

freelist 是恢复的主战场。trunk 页结构是「4 字节下一页 trunk + 4 字节叶子数 + 若干 4 字节页号」，被释放的页在内容被复用前保持原样，所以 `freelist_count > 0` 就意味着有整页的旧数据可挖。`sqlite_master` 固定在第 1 页，是一棵普通 b-tree；删表后它的根页进 freelist，但 `sqlite_master` 里那一行记录可能仍作为「已删除单元」留在页内未分配区，`.recover` 正是靠扫这些残留重建 schema 与行。

行级删除只做两件事：把 cell pointer 从页尾数组里摘掉、把页头 cell count 减一，行内容字节原地不动。所以「删了一行」在文件里往往完整可读。两个例外必须验证：`PRAGMA secure_delete=ON` 会在删除时把内容清零（部分 ROM 与安全库默认开启，先用 `PRAGMA secure_delete` 查当前值）；页被后续插入复用时旧内容被覆盖。`VACUUM` 更彻底——它把整个库重建成新文件，freelist 清空、页重新编号，逻辑层恢复概率骤降；但文件系统层面旧页仍在未分配块里，只有镜像级 carve 才捞得回来。

工具选择上：`.dump` 只走 b-tree，看不到已删行；`.recover`（SQLite 3.29+）会扫 freelist 与残缺页，并能容忍坏页，输出 SQL 再灌入新库。命令是 `sqlite3 broken.db ".recover" | sqlite3 recovered.db`。若库能正常打开，先 `PRAGMA integrity_check` 确认不是「能读但结构坏」。

WAL 是另一半。`-wal` 文件头 32 字节：魔数 `0x377f0682`（大端校验）或 `0x377f0683`、格式版本 `3007000`、页大小、checkpoint 序号、salt1/salt2、两个校验和。之后是若干帧，每帧 24 字节头：页号、提交后数据库页数、salt1、salt2、两个校验和；**「提交后页数」非 0 的帧才是提交点**，其余是未提交的中间态。这解释了为什么只拷主库会丢数据：最后一个提交点之后的内容全在 WAL 里。

合并的正确姿势：三件套一起拷到可写目录，`sqlite3 x.db "PRAGMA wal_checkpoint(TRUNCATE);"` 让 WAL 回写并清空；或直接 `VACUUM INTO 'clean.db'`（SQLite 3.27+），它按当前连接读到的完整视图（含 WAL 已提交内容）写出一个单文件、无 WAL 的新库，目标文件必须不存在。只读打开时若 `-shm` 缺失，SQLite 无法建索引会报 `unable to open database file` 或 `attempt to write a readonly database`——这不是库坏了，是只读介质上建不了共享内存，换可写副本即可。`-shm` 是 32KB 起的 WAL 索引，含 136 字节头部与页号哈希表，删掉它不会丢数据，SQLite 会从 `-wal` 重建。

最后是页级 carve：`grep -abo "CREATE TABLE" x.db` 找 schema 文本，`strings -n 8` 找可读正文，`binwalk` 找嵌入式 SQLite 头；按 4096 对齐切页后看页类型字节（`0x0d` 叶子表页、`0x05` 内部表页、`0x0a` 叶子索引页、`0x02` 内部索引页），能拼回没有文件头的残页。

### 四种 epoch：判定、换算与统一 UTC

| 口径 | 起点 | 单位 | 常见载体 | 判据 |
| --- | --- | --- | --- | --- |
| Unix 秒 | 1970-01-01T00:00:00Z | 秒 | 业务表时间列、`stat` 的 mtime、多数自研库 | 10 位，2024 年约 `1.7e9` |
| Unix 毫秒 | 1970-01-01T00:00:00Z | 毫秒 | WhatsApp `timestamp`、`packages.xml` 的 `ft`/`ut`、usagestats 的 `begin`/`end`、dropbox 文件名 | 13 位，2024 年约 `1.7e12` |
| Mac absolute（CFAbsoluteTime） | 2001-01-01T00:00:00Z | 秒，可带小数 | iOS/macOS plist、备份 `Manifest.db` 的 mtime、Safari 书签 | 9–10 位，2024 年约 `7.4e8` |
| Core Data | 2001-01-01T00:00:00Z | 秒，整数或 REAL | `Z` 前缀表的 `ZDATE` 列、`Z_PK` 主键体系 | 与 Mac absolute 同值域，靠表名/列名区分 |
| WebKit / Chrome | 1601-01-01T00:00:00Z | 微秒 | Chrome/WebView 的 `History`、`visits.visit_time`、`Cookies.expires_utc`、Safari `History.db` | 16 位，2024 年约 `1.33e16` |
| Windows FILETIME | 1601-01-01T00:00:00Z | 100 纳秒 | 跨平台同步文件、部分 ROM 日志 | 17–18 位，数值恰为 WebKit 的 10 倍 |
| PRTime（Firefox） | 1970-01-01T00:00:00Z | 微秒 | `places.sqlite`、`moz_historyvisits` | 16 位，2024 年约 `1.7e15` |

两条换算常数必须背下来：`978307200` 是 1970→2001 的秒数，`11644473600` 是 1601→1970 的秒数（369 年、89 个闰日）。SQL 里直接用：

```sql
SELECT datetime(ts, 'unixepoch')                          FROM t;  -- 1970 秒
SELECT datetime(ts / 1000, 'unixepoch')                   FROM t;  -- 1970 毫秒
SELECT datetime(ts + 978307200, 'unixepoch')              FROM t;  -- 2001 秒（Mac / Core Data）
SELECT datetime(ts / 1000000 - 11644473600, 'unixepoch')  FROM t;  -- 1601 微秒（WebKit / Chrome）
```

`datetime(x,'unixepoch')` 返回 UTC 字符串；加 `'localtime'` 才按宿主机时区渲染。取证机时区与目标设备时区常常不同（`getprop persist.sys.timezone` 才是目标设备的时区），所以**入库一律存 UTC，只在最终报告里按设备时区还原**。`dumpsys` 文本里打印的 `(UTC+8)` 是设备本地时间，直接抄进报告会和 UTC 差 8 小时，这是时间线错位最常见的来源。

判定顺序应当是「先排除量级、再按来源确认、最后用旁证校验」，而不是死记位数：`1.7e12` 只可能是毫秒（当秒算是公元 55840 年）；`1.33e16` 只可能是 1601 微秒（当毫秒算是公元 42 万年）；但 `7.4e8` 与 `1.7e9` 都在 9–10 位区间，单看数值分不开 2001 秒与 Unix 秒，必须结合列名（`ZDATE`、`timestamp`）、载体（plist 还是 SQLite）、以及旁证（文件 mtime、`packages.xml` 的 `ut`、dropbox 文件名）三者之一。浮点口径还要注意精度：Core Data 的 `REAL` 在 SQLite 里只保留 15–16 位有效数字，微秒级会被截断，报告里写「秒级」即可。

### 时效性：当前版本窗口与失效分层

| 档位 | 结论 | 年份/版本锚点 | 依据与备注 |
| --- | --- | --- | --- |
| 仍然成立 | `run-as` 直取 debuggable 应用数据 | Android 5–16（2015–2026） | AOSP `run-as` 的 setuid+setcon 实现未变 |
| 仍然成立 | root 或镜像直取 + ext4/f2fs 解析 | Android 5–16 | 与版本无关，取决于构建类型 |
| 仍然成立 | SQLite 删除行与未 checkpoint WAL 的合并 | SQLite 3.8–3.46（2013–2026） | 页格式 format 3 自 2004 年起稳定 |
| 仍然成立 | tombstone 的 `rel_pc` 模块内偏移语义 | Android 8–16（2017–2026） | protobuf 字段名即 `rel_pc` |
| 条件可用 | `adb backup` 仅对 targetSdk≤30 或 debuggable 应用有效 | Android 12 起（2021-10）收窄 | 需同时满足 allowBackup=true |
| 条件可用 | `dumpsys usagestats` 的日/周/月/年窗口 | Android 8–16 | 默认 7 天 / 4 周 / 6 月 / 2 年 |
| 条件可用 | `packages.xml` 的权限信息 | Android 10/11 起拆分 | 运行时授权移到 `runtime-permissions.xml` |
| 窗口收窄 | tombstone 只保留最近 10 份 | Android 8–16 | `tombstoned` 循环覆盖，早的崩溃已丢 |
| 窗口收窄 | `batterystats` 历史被 reset/充电/重启截断 | Android 9–16 | `--reset` 与充电满会清零 |
| 已失效 | 整机 `adb backup -all` 取全部应用数据 | Android 12 起（2021-10） | 非 debuggable 应用被静默跳过 |
| 已失效 | `msgstore.db.crypt12` 等旧版加密备份格式 | WhatsApp 2016 年后淘汰 | 现为 `.crypt14`/`.crypt15` |
| 仅历史题 | 无 SELinux 强制的 `/data/data` 直读 | Android 4.3 及以前 | 2013 年前的老镜像才会出现 |

版本窗口的通用判据是「看 `ro.build.version.sdk` 而不是看营销版本号」：API 31 对应 Android 12，API 33/34/35 对应 13/14/15，厂商 ROM 可能改写 `ro.build.version.release` 但不改 sdk。遇到查不到确切发布时间的细节，统一写「以官方文档/版本窗口为准」，不要凭印象给日期。

## 攻击链与解题流程

### Step 1：固定构建信息与时间锚点

**目的**：在动任何数据之前确定三件事——这台设备能不能直读应用沙箱、目标应用的安装态（targetSdk 与 debuggable）、以及全篇时间线要用的时区与时间锚点。顺序错了会白跑一遍备份流程。

**命令**：

```bash
adb devices -l
adb shell getprop ro.build.version.release; adb shell getprop ro.build.version.sdk
adb shell getprop ro.build.type; adb shell getprop ro.debuggable; adb shell getprop ro.secure
adb shell getprop persist.sys.timezone; adb shell date; adb shell getenforce
adb shell pm list users; adb shell pm list packages -U | grep -i whatsapp
adb shell dumpsys package com.whatsapp | grep -E "userId=|dataDir=|targetSdk=|firstInstallTime|lastUpdateTime|installerPackageName|pkgFlags"
```

`ro.debuggable=1` + `ro.build.type=userdebug` 意味着 `adb root` 与 `run-as` 都可用；`ro.secure=1` 只影响 `adbd` 是否允许 root，不决定应用可读性。`persist.sys.timezone` 是后面把所有 UTC 还原成设备本地时间的唯一依据；`date` 给出的设备当前时间可用于校准时间漂移（设备时间被改过是常见的反取证手法）。

**失败分支**：`adb devices` 为空 → USB 授权未点、驱动缺失或 `adb` 版本过旧（`error: closed` 多为协议不匹配）；`getprop: not found` → 极简 recovery/被裁剪的系统，改从镜像里读 `build.prop`；`pm list users` 报 `Error: couldn't get users` → 用户服务未起，设备可能停在开机早期，时间锚点不可信；`dumpsys package` 里查不到目标包 → 先确认是工作资料用户（`--user 10`）还是根本没装，别急着判定「数据被删」。

### Step 2：取得沙箱数据（选路线、保 mtime）

**目的**：把 `/data/data/<pkg>/databases`、`shared_prefs`、`files` 完整搬到取证机，且不改变目标文件的 mtime/ctime。选路线依据 Step 1 的结论：debuggable → `run-as`；有 root → 整目录 tar 或镜像；两者皆无 → 放弃应用层，转系统痕迹。

**命令**：

```bash
  # 路线 A：debuggable 应用，逐文件直取（最稳，避开 tar 的 stdout 行为差异）
adb exec-out run-as com.whatsapp cat databases/msgstore.db     > msgstore.db
adb exec-out run-as com.whatsapp cat databases/msgstore.db-wal > msgstore.db-wal
adb exec-out run-as com.whatsapp cat databases/msgstore.db-shm > msgstore.db-shm
adb exec-out run-as com.whatsapp cat databases/wa.db           > wa.db
adb exec-out run-as com.whatsapp ls -l databases               > listing.txt

  # 路线 B：root，整目录打包并保留 mtime
adb root && adb shell "su -c 'tar -cf /data/local/tmp/pkg.tar -C /data/data com.whatsapp'"
adb pull /data/local/tmp/pkg.tar .

  # 路线 C：物理镜像（保留未分配块，唯一能挖已删页的方式）
adb shell "su -c 'dd if=/dev/block/by-name/userdata of=/data/local/tmp/userdata.img bs=1M'"
adb pull /data/local/tmp/userdata.img .
```

`exec-out` 是硬要求：`adb shell` 在 Windows 客户端上会做 LF→CRLF 转换，SQLite 文件被插入 `\r` 后打开直接报 `file is not a database`。`ls -l` 的清单要留着，它是后面校验「取到的文件大小与设备端一致」的唯一凭据。

**失败分支**：`run-as: package not debuggable` → 换 root/镜像；`run-as: Could not setuid to 10123` → SELinux 域切换失败，看 `logcat | grep avc`；产物 0 字节而 stderr 干净 → 大概率是 `adb shell` 的 CRLF 或包名写错（`com.whatsapp` vs `com.whatsapp.w4b`）；`tar: not found` → 系统裁剪了 toybox tar，退回逐文件 `cat`；`dd: /dev/block/by-name/userdata: Permission denied` → 无 root 或分区名不同（`by-name` 不存在时查 `/proc/partitions`）。

### Step 3：解库：WAL 合并、完整性检查与删除恢复

**目的**：把「主库 + WAL」还原成一个可查询的一致视图，确认结构没坏，再决定是否需要走 `.recover` 或页级 carve 捞已删记录。

**命令**：

```bash
mkdir -p work && cp msgstore.db msgstore.db-wal msgstore.db-shm work/ 2>/dev/null
cd work
sqlite3 msgstore.db "PRAGMA journal_mode; PRAGMA page_size; PRAGMA page_count; PRAGMA freelist_count;"
sqlite3 msgstore.db "PRAGMA wal_checkpoint(TRUNCATE);"      # 合并 WAL 并清空
sqlite3 msgstore.db "PRAGMA integrity_check;"               # 期望 ok
sqlite3 msgstore.db "SELECT count(*) FROM message;"
sqlite3 msgstore.db ".tables" | tr ' ' '\n' | sort > tables.txt
sqlite3 -readonly msgstore.db ".recover" | sqlite3 recovered.db   # 删除记录 / 坏页
sqlite3 recovered.db "SELECT count(*) FROM message;"
```

顺序不能反：先 checkpoint 再 `integrity_check`，否则检查的是「不含 WAL」的旧视图。`freelist_count > 0` 说明有整页旧数据可挖；`.recover` 要写在新目录里，别覆盖原始证据。若只想拿到干净单文件，用 `sqlite3 msgstore.db "VACUUM INTO 'clean.db'"`（3.27+），它按含 WAL 的完整视图输出，且目标文件必须不存在。

**失败分支**：`database is locked` → 目标库仍在被应用写，改从镜像或只读副本做；`unable to open database file` 且目录只读 → `-shm` 建不出来，拷到可写目录；`file is not a database` → 文件被 CRLF 破坏或本身是加密库（前 16 字节非 `SQLite format 3`）；`no such table: message` → schema 代际不同（新库没有该表名？不会，`message` 两代都有）或库是 SQLCipher 解密失败后的乱码，先 `PRAGMA cipher_version` 试探；`.recover` 输出 0 行 → 库被 `VACUUM` 过或 `secure_delete=ON`，转镜像 carve。

### Step 4：关联身份与系统痕迹（双库 join + packages.xml + usagestats）

**目的**：把「一串 JID + 毫秒」变成「谁、在什么设备账号下、什么时候、说了什么」，并找出哪条记录与 flag 相关。身份关联靠 `wa.db`，设备态关联靠 `packages.xml`/`dumpsys`，行为关联靠 `usagestats`。

**命令**：

```bash
sqlite3 msgstore.db <<'SQL'
ATTACH DATABASE 'wa.db' AS wa;
SELECT strftime('%Y-%m-%dT%H:%M:%SZ', m.timestamp/1000, 'unixepoch') AS utc,
       COALESCE(c.display_name, sj.raw_string, cj.raw_string) AS who,
       COALESCE(NULLIF(m.text_data,''), m.media_caption, '') AS body
FROM message m
JOIN chat ch      ON ch._id = m.chat_row_id
JOIN jid  cj      ON cj._id = ch.jid_row_id
LEFT JOIN jid sj  ON sj._id = m.sender_jid_row_id
LEFT JOIN wa.wa_contacts c ON c.jid = sj.raw_string
ORDER BY m.timestamp;
SQL
```

老库把 join 换成 `FROM message m LEFT JOIN wa.wa_contacts c ON c.jid = m.key_remote_jid`，正文列换成 `m.data`。群聊判定：`cj.raw_string LIKE '%@g.us'`；此时 `who` 必须取 `sender_jid_row_id`，取会话 JID 会得到群名。设备态用 `adb shell dumpsys package <pkg>` 的 `firstInstallTime`/`lastUpdateTime`/`installerPackageName` 与 `packages.xml` 的 `ft`/`ut`/`installer` 对账；行为用 `dumpsys usagestats | grep -A3 "package=<pkg>"` 取 `lastTimeUsed` 与事件计数，确认目标应用在关键时段是否在前台。

**失败分支**：`no such column: chat_row_id` → 老库，换老 SQL；`wa.db` 缺失或 `wa_contacts` 为空 → `who` 退化成 JID，改用 `contacts2.db` 的 `raw_contacts`/`data`（`mimetype='vnd.android.cursor.item/phone_v2'`）反查姓名；`display_name` 全为空 → 联系人是「仅号码」状态，报告里写号码不要写「未知」；`dumpsys usagestats` 无目标包 → 落在保留窗口之外，改用 `batterystats` 的 `+screen` 段或 `dropbox` 的崩溃时间。

### Step 5：统一 UTC 时间线并交叉验证定位 flag

**目的**：把消息、通话、安装、崩溃、亮灭屏五类事件归一到同一坐标系，按时间排序后找「异常时刻」——flag 通常落在最后一次会话、未读消息、被删消息的残片或某个时间点前后的行为簇里。

**命令**：

```bash
  # 1) 导出各源事件为 (utc, source, detail) 三元组，统一用 python 读库（见工具节脚本）
python timeline.py work/msgstore.db --wa wa.db > msgstore.tsv
  # 2) 系统侧事件：dropbox 文件名、packages.xml 的 ut、usagestats 的 lastTimeUsed
grep -o 'data_app_[a-z]*@[0-9]\{13\}' dropbox_listing.txt | sed 's/@/\t/'
  # 3) 合并排序
cat msgstore.tsv sys.tsv | sort -k1,1 > timeline.tsv
```

排序后先做三项交叉验证：同一时刻是否同时出现「应用前台」与「消息发送」；`ut`（最后更新）是否早于消息时间（若晚于，说明设备上应用被重装或数据被替换，时间线要打问号）；`dropbox` 崩溃时间是否紧邻关键消息（崩溃前的输入可能留在草稿或 WAL 未提交帧里）。三项都自洽再写结论。

**失败分支**：时间线出现 1970 或 55840 年 → epoch 判错，用 `--hint` 指定口径重跑；同一事件重复出现两次 → 3/4 号（END_OF_DAY/CONTINUE_PREVIOUS_DAY）记账事件被当成用户动作，剔除；排序后关键消息孤立在很远的过去 → 设备时区被改过或该行时间列是「服务器时间」而非本地时间；`sort` 结果前后颠倒 → 混入了本地时间字符串与 UTC 字符串，先全部转成 `YYYY-MM-DDTHH:MM:SSZ` 再排。

## 常见变体与绕过

### 变体 1：库被 SQLCipher 加密

文件长度是 4096 的整数倍但头 16 字节随机。先用 `PRAGMA cipher_version`（SQLCipher 构建才返回版本）确认，再判断是 SQLCipher 3.x（PBKDF2-HMAC-SHA1，4000 轮）还是 4.x（PBKDF2-HMAC-SHA512，256000 轮、默认页大小 4096、`cipher_hmac_algorithm=HMAC_SHA512`）。key 常在 `shared_prefs`、`assets` 或 `BuildConfig` 里以明文/base64 出现；无 key 时只剩 hook（Frida 拦 `sqlite3_key`）或内存 dump 两条路。

### 变体 2：`-wal` 已被 checkpoint 或截断

只剩主库且 `PRAGMA journal_mode=wal`。此时最后一段写入已回写主库，但**提交后未 checkpoint 的帧没了**，逻辑层无法恢复；若只是 `-wal` 被删而 `-shm` 还在，`-shm` 里的索引指向的页号仍可提示「哪些页最近被改」，可配合镜像里残留的 WAL 帧做拼接。判断依据是主库 mtime 是否晚于最后一条消息时间。

### 变体 3：schema 代际混用导致查询全空

新库上跑老 SQL 报 `no such column`，老库上跑新 SQL 报 `no such table: jid`。正确做法是先 `PRAGMA table_info(message)` 判 `chat_row_id` 是否存在，再分支；不要用 `try/except` 吞异常后返回空结果，那会把「schema 不匹配」误报成「没有消息」。

### 变体 4：`.crypt14`/`.crypt15` 备份库

`/sdcard/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt15` 是加密备份，密钥是 `/data/data/com.whatsapp/files/key`（32 字节，十六进制文本）。crypt15 用 AES-GCM、crypt14 用 AES-CBC，头部带版本与 IV；无 root 拿不到 key 时只能从 `msgstore.db` 本体或 `wa.db` 侧证。不要试图用固定 IV/固定 key 的脚本硬解，版本间不通用。

### 变体 5：`adb backup` 被策略挡掉

Android 12+ 且 targetSdk≥31、非 debuggable：备份产物只有 `_manifest`。绕过思路不是改备份，而是换通道：`run-as`（若能拿到 debuggable 包）、`content query` 读导出型 ContentProvider、`dumpsys` 读系统缓存、或直接从 `bugreport` 的 `FS/data/data/<pkg>` 段取（部分厂商 bugreport 会带应用目录清单）。这些都是「换证据源」，不是「绕过策略」。

### 变体 6：工作资料与多用户

`/data/user/10/<pkg>` 是工作资料副本，`pm list packages --user 10` 才看得到。用 `adb shell run-as --user 10 <pkg>` 或 `su -c` 指定路径；`/data/user_de/0/<pkg>` 是 Direct Boot 存储，锁屏前就可写，解锁前的行为证据只在这一份里。

### 变体 7：`packages.xml` 被 `packages-backup.xml` 顶替

系统写 `packages.xml` 前会先写 `packages-backup.xml` 再 rename；掉电或强杀会留下「主文件截断、备份完整」的状态。判据是 XML 结尾没有 `</packages>`；处理方式是拿 `packages-backup.xml` 顶上，或从 `dumpsys package` 的在线视图反推。两份都坏时，`packages.list` 仍能给出 uid 与 dataDir。

### 变体 8：tombstone 被轮转覆盖

只有 `tombstone_00..09` 且最新一次崩溃对应 `tombstone_00`（循环写），想看更早的崩溃只能去 `/data/system/dropbox/` 找 `SYSTEM_TOMBSTONE@<ms>.txt`（部分版本会把 tombstone 文本复制进 dropbox）或 bugreport 的 `FS/data/tombstones` 段。编号与时间不成正比，必须读文件头的时间或 `Build fingerprint` 对齐。

### 变体 9：usagestats 保留窗口不足

只保留了最近 7 天的日块，周/月块被压缩成聚合值。此时 `lastTimeUsed` 仍可给出「最后一次使用」的绝对时刻，`appLaunchCount` 给次数，但拿不到逐次事件。补法是 `batterystats --history` 的 `+screen` 段（窗口独立）与 `dropbox` 的崩溃时间。

### 变体 10：`batterystats` 被 reset 或充电清零

`dumpsys batterystats --reset`、充满电、重启都会截断 `Battery History`。判据是历史第一行的绝对时间晚于设备开机时间；此时只能用 `usagestats` 与 `dropbox` 补，别用剩余电量曲线反推时间。

### 变体 11：时间列是设备本地时区或夏令时

`dumpsys` 文本里的 `(UTC+8)`、`packages.xml` 的 `ft` 是 UTC 毫秒但显示时被本地化、部分自研库直接存「本地时间字符串」。处理原则：数值型一律按 UTC 解释，字符串型先确认有没有时区后缀，有夏令时的地区（如 `America/New_York`）要按事件日期查偏移，不能全篇用一个固定偏移。

### 变体 12：FTS 影子表残留已删除消息

`message` 表里查不到、`message_ftsv2_content` 里却有正文。用 `SELECT docid, c0 FROM message_ftsv2_content WHERE c0 LIKE '%flag%'` 扫一遍，再用 `docid` 回查 `message._id` 是否还存在；不存在即为已删消息的索引残留。注意虚表名随版本变化（老版本 `message_fts`），先 `.tables` 确认。

### 变体 13：`VACUUM` 之后的恢复

逻辑层几乎无解：freelist 清空、页重排、旧内容被新文件覆盖。此时唯一机会是文件系统未分配块——对镜像跑 `fls -r` 找 deleted inode、`icat` 提残页，或对整盘 `grep -abo "SQLite format 3"` 找被删库的文件头。成功率取决于写入量，报告里必须写「不可保证」。

### 变体 14：设备时间被手动改过

`date` 与 `packages.xml` 的 `ut`、`dropbox` 文件名、`base.apk` 的 mtime 相互矛盾。用「多源交集」定位真实时间：至少三个独立来源一致才采信；单源异常时以 `boot_id`/`uptime`（`/proc/uptime`、`dumpsys` 的 `mBootTime`）做相对校准。

## 工具与脚本模板

1. `adb`（platform-tools）：`exec-out`、`run-as`、`pull`、`bugreport`，全部取证动作的入口。
2. `sqlite3` CLI（3.29+）：`.recover`、`VACUUM INTO`、`PRAGMA integrity_check`，删除恢复与 WAL 合并的主力。
3. ALEAPP：Android 解析器集合，直接吃 `/data/data`、`/data/system`、bugreport，产出结构化报表与时间线。
4. MVT（`mvt-android`）：`check-backup`、`check-adb`，做备份/设备的 IOC 扫描，适合判断「有没有被植入」。
5. abe（android-backup-extractor）：解 `.ab` 容器，`abe unpack x.ab x.tar`，兼容明文与带口令备份。
6. wa-crypt-tools：解 `.crypt14`/`.crypt15`，需要 `key` 文件；只做单库解密，不做分析。
7. `binwalk` / `foremost` / `bulk_extractor`：镜像级 carve，找被删库的文件头与可读正文。
8. The Sleuth Kit（`fls`、`icat`、`mmls`）：镜像分区与 inode 级提取，保留删除标记。
9. Autopsy：图形化 TSK 前端，适合把镜像里提出来的一堆文件做时间线视图。
10. `plaso`（`log2timeline.py` + `psort.py`）：把多源事件（含自定义 SQLite 插件）归一成 super-timeline，输出 CSV/JSON。
11. Battery Historian：吃 `dumpsys batterystats --history` 输出，把 `+screen`/`+wifi_running` 事件画成时间轴。
12. `llvm-symbolizer` / `ndk-stack`：把 tombstone 的 `rel_pc` 还原成函数名与行号，必须配同版本 `.so`。
13. `frida` / `objection`：运行时 hook `sqlite3_key`、`SharedPreferences` 读取，用于加密库取 key。
14. `jadx` / `apktool`：静态确认 `android:debuggable`、`allowBackup`、`dataExtractionRules` 与包名。

只读时间线脚本（不联网、不写目标库，只读打开；`ambiguous` 计数会提示哪些行需要人工定 epoch）：

```python
#!/usr/bin/env python3
"""msgstore.db(+wa.db) -> UTC 时间线。只读打开，不联网、不写目标库。"""
import argparse, datetime as dt, sqlite3, sys

OFF_2001, OFF_1601 = 978307200, 11644473600
WIN = (dt.datetime(2009, 1, 1), dt.datetime(2031, 1, 1))

def candidates(v):
    v = float(v)
    specs = [("unix_s", v), ("unix_ms", v / 1e3), ("mac_2001_s", v + OFF_2001),
             ("webkit_us", v / 1e6 - OFF_1601), ("filetime_100ns", v / 1e7 - OFF_1601),
             ("prtime_us", v / 1e6)]
    out = []
    for name, sec in specs:
        try:
            out.append((name, dt.datetime(1970, 1, 1) + dt.timedelta(seconds=sec)))
        except (OverflowError, OSError):
            pass
    return out

def pick(v, hint):
    cands = [(n, d) for n, d in candidates(v) if WIN[0] <= d <= WIN[1]]
    if hint:
        cands = [(n, d) for n, d in cands if n == hint] or cands
    return cands

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("db")
    ap.add_argument("--wa")
    ap.add_argument("--hint", help="unix_s/unix_ms/mac_2001_s/webkit_us/filetime_100ns/prtime_us")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()

    con = sqlite3.connect("file:%s?mode=ro" % a.db, uri=True)
    cols = {r[1] for r in con.execute("PRAGMA table_info(message)")}
    modern = "chat_row_id" in cols
    txt = "text_data" if "text_data" in cols else "data"
    body = ("COALESCE(NULLIF(m.%s,''), m.media_caption, '')" % txt
            if "media_caption" in cols else "COALESCE(m.%s,'')" % txt)
    who = ("(SELECT j.raw_string FROM jid j WHERE j._id = COALESCE(m.sender_jid_row_id,"
           "(SELECT c.jid_row_id FROM chat c WHERE c._id = m.chat_row_id)))"
           if modern else "m.key_remote_jid")

    sql = "SELECT m.timestamp, %s, %s FROM message m WHERE m.timestamp IS NOT NULL" % (who, body)
    if a.limit:
        sql += " LIMIT %d" % a.limit

    names = {}
    if a.wa:
        w = sqlite3.connect("file:%s?mode=ro" % a.wa, uri=True)
        names = dict(w.execute("SELECT jid, display_name FROM wa_contacts").fetchall())
        w.close()

    rows, ambiguous = [], 0
    for ts, jid, text in con.execute(sql):
        cands = pick(ts, a.hint)
        if len(cands) != 1:
            ambiguous += 1
        if cands:
            rows.append((cands[0][1], names.get(jid) or jid or "?", text or ""))
    rows.sort(key=lambda r: r[0])
    for when, person, text in rows:
        print("%s\t%s\t%s" % (when.strftime("%Y-%m-%dT%H:%M:%SZ"), person,
                              text.replace("\n", " ")[:200]))
    print("# rows=%d ambiguous=%d" % (len(rows), ambiguous), file=sys.stderr)
    con.close()

if __name__ == "__main__":
    main()
```

配套的 schema 探测 SQL（先跑这段再决定用哪套列名）：

```sql
SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;
PRAGMA table_info(message);
PRAGMA table_info(chat);
SELECT count(*) FROM message_ftsv2_content WHERE c0 LIKE '%flag%';
SELECT _id, key_remote_jid, datetime(timestamp/1000,'unixepoch'), data
FROM message WHERE key_remote_jid LIKE '%@g.us' ORDER BY timestamp DESC LIMIT 50;
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| `sqlite3 msgstore.db` 报 `file is not a database` | `adb shell` 在 Windows 上把 LF 转成 CRLF，或文件本身是 SQLCipher | `xxd -l 16 msgstore.db` 看是否 `SQLite format 3`；换 `exec-out` 重取 |
| 消息时间全落在 1970 年 | 13 位毫秒被当秒用 | `datetime(ts/1000,'unixepoch')` 落回 2024 年即证 |
| 时间显示为公元 55840 年 | 1601 微秒被当 Unix 秒 | 除以 `1e6` 再减 `11644473600` 后落在合理年份 |
| 群里每条消息都显示群名 | 只 join 了 `chat.jid_row_id`，没用 `sender_jid_row_id` | 对比 `sender_jid_row_id` 是否非空；`who` 列应有多个不同值 |
| `run-as` 成功但 `cat` 报 `Permission denied` | 目标文件属主/模式特殊（如 `0640` 且属于别的 uid），或 SELinux 拒绝 | `ls -lZ` 看属主与标签；`logcat | grep avc` 找拒绝记录 |
| `adb backup` 产物只有 `_manifest` | Android 12+ 对 targetSdk≥31 的非 debuggable 应用不再备份 | `dumpsys package` 看 `targetSdk` 与 `pkgFlags` 是否含 `DEBUGGABLE` |
| tombstone 用绝对地址符号化失败 | `#00 pc` 是模块内偏移（`rel_pc`），不是进程地址 | `llvm-symbolizer --obj=<同版本 .so> 0x偏移` 能出函数名即为偏移 |
| `packages.xml` 的 `ut` 比消息时间还晚 | `ut` 是最后安装/更新时间，不是使用时间 | 与 `usagestats` 的 `lastTimeUsed` 对比，两者不同源 |
| `.recover` 输出 0 行 | 库被 `VACUUM` 过或 `secure_delete=ON`，freelist 已被清空 | 先查 `PRAGMA freelist_count` 与 `PRAGMA secure_delete` |
| 同一事件在时间线上出现两次 | 3/4 号（END_OF_DAY/CONTINUE_PREVIOUS_DAY）记账事件被当成用户动作 | 按事件号过滤，只保留 1/2/7/9 与 15–18 |
| 报告时间比设备屏幕早 8 小时 | 存了 UTC 但按本地时间解读（或反之） | 统一用 `Z` 后缀，输出时再按 `persist.sys.timezone` 还原 |
| 媒体消息正文为空 | 正文在 `media_caption`，主列只有缩略图 blob | `SELECT media_caption, length(thumb_image) FROM message WHERE media_wa_type != 0` |

## 进阶方向

- 物理镜像上的未分配块恢复：`fls -r` 列 deleted inode、按页对齐 carve 出 SQLite 页，再拼回可查询库；难点是页号重映射。
- protobuf tombstone 解析：按 `tombstone.proto` 解 `backtrace.frame` 的 `rel_pc`、`build_id`、`registers`，可直接批量符号化并做崩溃聚类。
- FTS 影子表与 `WAL` 未提交帧的组合恢复：已删消息的正文常在 `message_ftsv2_segments` 里以分词形式残留，配合 `-wal` 未提交帧可还原发送时间。
- 跨设备时间线：把 Auto Backup 的云端包、Google Takeout、以及本机 `usagestats` 三源合并，处理同账号多设备的时钟漂移。
- 反取证检测：`logcat` 缓冲被 `-b all -c` 清空、`dropbox` 配额丢弃（`.lost` 后缀）、`tombstone` 被覆盖，三类都要在结论里标注「证据可能不完整」。

## 参考来源

- Android 12 行为变更（`adb backup` 收窄、`dataExtractionRules`）：https://developer.android.com/about/versions/12/behavior-changes-12 （访问于 2026-12-14）
- Auto Backup 官方指南（备份范围、`allowBackup`、`fullBackupContent`）：https://developer.android.com/guide/topics/data/autobackup （访问于 2026-12-14）
- adb 官方文档（`exec-out`、`backup`、`bugreport` 参数）：https://developer.android.com/tools/adb （访问于 2026-12-14）
- `UsageEvents.Event` 常量表（事件号语义）：https://developer.android.com/reference/android/app/usage/UsageEvents.Event （访问于 2026-12-14）
- `UsageStatsManager` 与保留窗口说明：https://developer.android.com/reference/android/app/usage/UsageStatsManager （访问于 2026-12-14）
- SQLite 数据库文件格式（页头、freelist、b-tree）：https://www.sqlite.org/fileformat2.html （访问于 2026-12-14）
- SQLite WAL 格式（32 字节头、24 字节帧头、提交点）：https://www.sqlite.org/walformat.html （访问于 2026-12-14）
- SQLite `VACUUM` / `VACUUM INTO`：https://www.sqlite.org/lang_vacuum.html （访问于 2026-12-14）
- SQLite CLI 的 `.recover` 与 `PRAGMA`：https://www.sqlite.org/cli.html （访问于 2026-12-14）
- AOSP 原生崩溃与 tombstone 格式：https://source.android.com/docs/core/tests/debug/native-crash （访问于 2026-12-14）
- AOSP SELinux 与 `untrusted_app` 域：https://source.android.com/docs/security/features/selinux （访问于 2026-12-14）
