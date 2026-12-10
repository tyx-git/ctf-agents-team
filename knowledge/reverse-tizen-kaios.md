---
title: "CTF Reverse - Tizen 与 KaiOS：非 Android 移动端固件与 JS 应用"
categories: ["reverse"]
topics:
  - "Tizen RPM 包与 rootfs 结构"
  - "KaiOS 的 B2G/Gecko 应用模型"
  - "Web app 打包与签名"
  - "原生 .so 与 smack/dbus 权限"
  - "固件提取与模拟运行"
signals:
  - "样本含 .rpm/.tpk/.wgt 或 /usr/apps、/opt/usr 目录"
  - "字符串出现 tizen、smack、b2g、gaia、application.zip"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Tizen 与 KaiOS：非 Android 移动端固件与 JS 应用

> **适用版本**：Tizen 2.3–6.0 移动/穿戴固件，KaiOS 1.0–3.x（Gecko 48 一线最常见）
> **最后更新**：2026-12-10
> **覆盖**：.tpk/.wgt/.rpm 拆包、rootfs 挂载、smack 与 security-server 判读、application.zip 复现、QEMU 用户态跑原生 .so
> **参考**：Tizen 应用打包规范、RPM 包格式、B2G/Gaia 源码树、KaiOS 打包文档、W3C Widgets 规范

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

- **信号：目录里出现 `.tpk` 或 `.rpm`，且前 4 字节是 `ed ab ee db`。** 这是 Tizen 原生应用，本质是 RPM；直接走 rpm2cpio，不要去找 APK 的 `classes.dex`。

- **信号：出现 `.wgt`、`config.xml`，根节点是 `<widget>`，旁边还有 `index.html` 与 `js/`。** Tizen Web 应用，逻辑全在 JS，原生层几乎没有，逆 JS 比逆 ELF 快一个量级。

- **信号：出现 `application.zip`、`manifest.webapp`、`webapps.json`，路径含 `/data/local/webapps/`。** B2G/KaiOS 打包应用，先解 zip 读清单判断 `type`，再决定逆应用还是逆引擎。

- **信号：字符串里有 `smack`、`security_server`、`org.tizen.`、`accesses.d`。** 权限是双层结构（API 白名单 + 内核标签），先定位校验发生在哪一层，别默认在客户端代码里。

- **信号：`/system/b2g/` 下有 `omni.ja` 或 `libxul.so`。** 这是引擎本体；改动点常在 `omni.ja` 里的系统模块或 profile 的 `user.js`，不在应用包里。

- **判读：`160000` 这类十进制常量在清单或日志里反复出现。** 多半是分区/条目的长度或对齐值而不是版本号，拿它与 `binwalk` 的区间、zip 条目尺寸对一遍再下结论。

## 核心知识点

六个小节按"包 → 文件系统 → 原生权限 → JS 应用 → 引擎系统层 → 提取模拟"排列，遇到不确定家族时按这个顺序逐层排除。

### 1. Tizen 应用包：`.tpk` 是 RPM 容器，`.wgt` 是 W3C Widget

Tizen 只有两种应用载体，认错会白费半天：原生应用打成 `.tpk`，Web 应用打成 `.wgt`。

- `.tpk` 内部是标准 RPM：`lead` 固定 96 字节（magic `ed ab ee db`，随后 major/minor、archnum、66 字节 name），再是 `signature header`（补齐到 8 字节边界）、`main header`、`cpio` payload（gzip 或 xz）。
- 因此解包只需两个工具，不需要装完整 rpm 环境：

```
rpm2cpio app.tpk | cpio -idv
# 或在 Windows 侧
7z x app.tpk -oout
```

- `main header` 里值得看的 tag：`name`(1000)、`version`(1001)、`filenames`(1117)、`payloadformat`(1124)、`payloadcompressor`(1125)；`filenames` 就是 payload 的路径表，用来判断有没有隐藏条目。
- 签名在 `signature header`：RSA 是 tag 268，SHA1 是 tag 269；CTF 样本多数只做完整性校验，改完 payload 重打包即可，别在签名上耗时间。
- `tizen-manifest.xml` 是权限与入口的唯一真相：`<manifest package="org.x.y" api-version="4.0" version="1.0.0">` 下挂 `<ui-application appid="org.x.y" exec="app_main" type="capp">` 和 `<privileges><privilege>tizen.org/privilege/internet</privilege></privileges>`。
- `appid` 不是装饰：数据目录、smack 标签、dbus 名字都从它派生；改包时随便改 `appid`，装完就找不到原有数据，行为会变。
- `.wgt` 是 W3C Widget 的 zip：根有 `config.xml`、`index.html`、图标；Tizen 的扩展写在 `tizen:` 前缀命名空间里，权限既可在 `config.xml` 声明，也可在独立的 `tizen-manifest.xml` 里。
- 两个格式的清单文件名不能混用：看到 `config.xml` 就按 Widget 规范查 `feature`/`preference`，看到 `tizen-manifest.xml` 就按 Tizen 的 `privilege` 查。
- cpio 解出的条目里若只有 `usr/`、没有 `tizen-manifest.xml`，说明拿到的是系统 rpm 而不是应用 tpk，此时该去 rootfs 里找 app 目录。

### 2. Tizen rootfs：分区布局与 app 目录骨架

- 分区命名很固定：`rootfs`（只读系统）、`system-data`（系统可写数据，`/opt/usr` 在此）、`user`（用户媒体 `/opt/usr/media`、`/home`）、`cs`（出厂校准与客户配置，挂 `/cs`）。
- 版本看落点：Tizen 2.2 及更早把应用放 `/usr/apps/<appid>/`，2.3 以后改到 `/opt/usr/app/<appid>/`；两套同时存在说明固件里有升级残留，挑 `tizen-manifest.xml` 更完整的那份。
- 单个原生 app 的骨架固定，照着它就能判断缺了什么：

```
/opt/usr/app/org.x.y/
  bin/app_main        # 与 manifest 的 exec 同名
  lib/libcalc.so      # 靠 $ORIGIN/../lib 加载
  res/*.edj  *.png    # Edje 布局与图片
  tizen-manifest.xml
```

- `/usr/share/` 是找题眼的地方：`app-core` 框架配置、`dbus-1/system.d` 策略、语言包、模板都在这一层；出题人常把密钥丢在 `/usr/share/<appid>/` 而不是 `res/`。
- `res/` 里的 `.edj` 是 Edje 编译产物，布局与内嵌字符串都在里面，用 `edje_decc` 可解回 EDC 源，比在二进制里翻字符串快。
- smack 标签不是文件系统里的属性，而是安装期由 manifest 的 `<privilege>` 与 `security-manifest` 推导后写进 pkgmgr 数据库；静态分析时直接看 `/etc/smack/accesses.d/` 的合成结果更快。
- pkgmgr 的注册信息通常是 `/opt/dbspace/` 下的 sqlite 库，`sqlite3` 打开后能看到 app 的包路径、privilege 列表与安装时间；这份记录和目录树对不上就说明有人动过。
- 只读 `rootfs` 在真机受 `remount,ro` 与 dm-verity 保护，CTF 镜像里直接改字节重建即可，但要同步更新 `/etc` 下的校验清单，否则起不来。
- 时间戳会骗人：厂商打包常把整棵树的 mtime 归一，按时间排序找"最新改动"无效，改用 inode 顺序、`strings` 差异或 `binwalk` 分段比对。
- `/opt/usr/media` 是唯一大容量可写区，样本读写 flag 时多半落在这里；拿到镜像先看该目录有没有出题人留下的测试数据。

### 3. 原生层：`app_launcher`、smack、`security-server` 与 dbus

- 启动链是 `appcore` 守护进程按 appid 查 manifest，再交给 `app_launcher` 派生进程 `exec` `bin/` 下的 ELF，argv 带 appid 与启动模式；在 `execve` 断下能一步拿到真实入口，省掉框架初始化。
- smack 是内核 LSM，Tizen 拿它当第二道门。三个特殊标签必须记牢：`_` 是 floor（未显式标记者）、`*` 是 star（只读通配，任何域都能读）、`^` 是 hat（特权提权用）。
- 规则形如 `subject object access`，写在 `/etc/smack/accesses.d/`，开机载入 `/sys/fs/smackfs/load2`，标签按前缀匹配：

```
# /etc/smack/accesses.d/10-tizen
User    System   r
System  User     rwxa
System  _        rwxat
```

- 前缀匹配的后果是 `User` 规则会覆盖 `User.App` 这类子标签；看到 `User.App::xxx` 这种多级标签，先按顶级段找规则，再逐段细化。
- 典型配置：框架服务跑 `System`，普通 app 跑 `User`，app 私有数据目录被标成它自己的域；逻辑一旦去读别的 app 目录，`open` 直接返回 `EACCES`，不是代码里的 `if` 拦的。
- `^`（hat）只在特定程序启动时生效，进入后可切到高标签；Tizen 的 privileged 服务正是走 hat 规则起来的，这是少数能合法跳到 `System` 的入口。
- 运行时核对两个值：`cat /proc/<pid>/attr/current` 给进程标签，`getfattr -n security.Smack64 <file>` 给文件标签；样本行为对不上时先比这两个值，比读代码快。
- `security-server` 是 API 级白名单：客户端库问它"这个 appid 有没有某 privilege"，它查安装期生成的 privilege 表；绕过点几乎总在客户端只信返回值，或服务端信任调用方自报的 appid。
- dbus 那一层：总线服务名用 `org.tizen.` 前缀，权限在 `/etc/dbus-1/system.d/` 的策略文件里，`<allow send_destination=...>` 漏配就是任意 app 可调；伪造一条消息常比改二进制省事。
- `libscoped-storage` 是 Tizen 6 起的沙箱：`app_get_data_path()` 给私有目录，越界写被 smack 拦；样本里若出现 `app_get_shared_data_path()` 或硬拼 `/opt/usr/media`，说明题目故意留了口子。

### 4. KaiOS/B2G：打包 Web app 与 `application.zip`

- KaiOS 是 B2G（Firefox OS）的血亲：Gaia 管 UI、Gecko 管引擎、Gonk 管底层；应用不是 APK，而是"打包 Web 应用"。
- 应用包就是 `application.zip`，根目录四件套：`manifest.webapp`（JSON 清单）、`index.html`、`js/`、`style/`，图标另放 `icons/`。
- `manifest.webapp` 决定权限与类型：`name`、`launch_path`、`type`（`web`/`privileged`/`certified`）、`permissions`（如 `{"mobileconnection": {"access": "readwrite"}}`）、`origin`、`installs_allowed_from`。
- `type` 是提权第一现场：`web` 只能拿普通 WebAPI，`privileged` 要求 origin 经过审核，`certified` 只给系统 app；手改 `type` 不会生效，安装器会对照签名与白名单。
- 安装后落在 `/data/local/webapps/` 下（按 origin 或 uuid 分目录），含 `application.zip`、已解析的 `update.webapp`，以及全局安装表 `webapps.json`；这张表能直接给出设备上所有 app 的 origin 与 type。
- 解包后先比对 `update.webapp` 与 zip 里的 `manifest.webapp`，两者不一致说明装的是旧包或包被替换过，题目常在这个缝隙里藏逻辑。
- 运行时 Gecko 用 `app:` 协议的专用加载器从 zip 直读资源（虚拟域常见 `gaiamobile.org` 后缀），所以断点里看到的是 `app:` 开头的地址，磁盘上没有解压后的目录。
- `index.html` 里 `<script>` 的加载顺序别忽略：混淆器常把解码器拆成 `js/lib/*.js` 三段，按加载顺序断点最省力。
- `permissions` 的键是能力名而非权限串，常见 `mobileconnection`、`contacts`、`settings`、`geolocation`、`camera`、`alarms`、`storage`、`systemXHR`；值形如 `{"access": "readonly"}` 或 `{"access": "readwrite"}`，名字拼错等于没申请。
- `launch_path` 未必是 `index.html`，取错页面会跑空；先按清单里的路径找文件，再看该页引了哪些脚本。
- `locales/` 下 `messages.properties` 是明文，多语言常藏第二份字符串表，UI 里没显示的提示语往往在翻译文件里先出现。
- `activities` 会在安装时注册系统入口（`view`、`dial` 一类），多入口意味着逻辑不止一个页面，别只逆 `index.html`。
- 签名包会在 zip 里多出 `META-INF/`；声明 `privileged` 却没有它，安装器会拒绝，能装上说明设备侧被改过。
- `.wgt` 与 `application.zip` 都是 zip 但清单完全不同：前者用 `config.xml`/`tizen-manifest.xml`，后者用 `manifest.webapp`；把 Tizen 的权限键套到 KaiOS 上是常见误判。
- 字符串特征：`application.zip`、`manifest.webapp`、`mozApps`、`mozSettings`、`b2g`、`gaia` 同时出现，基本锁定 B2G 家族。

### 5. KaiOS 系统层：`/system/b2g`、`omni.ja`、`prefs.js` 与签名链

- `/system/b2g/` 是引擎与系统 app 的家：`b2g` 主程序、`libxul.so`（Gecko 核心）、`omni.ja`、`application.ini`、`platform.ini`、`chrome.manifest`、`defaults/preferences/`。
- `omni.ja` 是 zip，装的是引擎自己的 JS：`modules/*.jsm`（系统模块）、`components/*.js`、`defaults/preferences/*.js`（默认 prefs）、`res/`；改系统行为往往就是改它。
- 它可能被 optimize 过：条目重排、部分条目 stored 不压缩、头部字段被裁，`unzip` 会抱怨顺序；用 Python 的 `zipfile` 按中央目录读最稳。
- `application.ini` 与 `platform.ini` 给出 build id、版本与源码仓库标记，比对它们能确定 Gecko 大版本，从而选对 `omni.ja` 的解析姿势与兼容语法。
- profile 下的 prefs 才是运行时真值：`/data/b2g/mozilla/<profile>/prefs.js` 由引擎回写，同目录的 `user.js` 在启动时覆盖它，是定制与破解最常用的开关位。
- 三层配置要一起查：`defaults/preferences/` 是出厂默认，`prefs.js` 是用户态现值，`user.js` 是强制覆盖，冲突时后者赢；只改 `prefs.js` 会被下次回写抹掉。
- `omni.ja` 的目录结构来自构建期清单：`modules/` 放 `.jsm`、`components/` 放 `.js` 与 `components.manifest`、`defaults/preferences/` 放默认值、`chrome/` 放界面资源；先 `unzip -l` 看清单再决定改哪层。
- `chrome.manifest` 是注册表，`content`/`resource`/`override` 指令把 `chrome:` 地址映射进包内路径；改文件前先在这张表里确认真正的加载路径。
- 几个开关的确切名与作用：`devtools.debugger.remote-enabled` 开远程调试、`devtools.debugger.force-local` 放开非本地连接、`b2g.adb.enabled` 开 USB 调试、`dom.apps.reset-permissions` 清权限记录。
- 想知道某值从哪来：非默认项在配置界面里会被标出，设备上没有界面时改用 `prefs.js` 与 `defaults/preferences/` 求差集，差出来的就是被改过的键。
- `user.js` 并非 B2G 官方机制（桌面 Firefox 的习惯），但 KaiOS 固件普遍保留读取逻辑，写进去会在每次启动时重放。
- `system` app 的清单里 `type` 是 `certified`，`permissions` 会带 `embed-apps` 一类引擎级能力，从它反推设备允许哪些特权调用最快。
- Gaia 的源码目录与设备上的 `webapps/` 一一对应（`apps/<name>/` 编译成 `<origin>` 目录），拿得到源码树时按目录名对齐最快；拿不到就按清单里的 `name`/`origin` 反查。
- Gaia 是 UI 层：内置 app 在 `/system/b2g/webapps/`（或 gaia 打包产物里），`system` app 是 certified，负责窗口管理与权限弹窗；伪造授权界面改它比改引擎便宜。
- 签名链：certified/privileged app 安装时验签，签名是 JAR 式（`META-INF/` 放清单与签名块），信任根固定在设备内置的 app 签名根（Mozilla 那条链）。
- 因此"改包"只有两条路：重签（要私钥，通常没有）或改信任与开关（`prefs.js`、信任表、安装器校验点）；CTF 里后者更常见，也更容易被堵。

### 6. 提取、挂载与模拟跑

- 先认容器：`binwalk` 找分区交界，`file` 确认是 ext4 raw、Android sparse、squashfs 还是 UBI；Tizen 与 KaiOS 的 eMMC dump 都可能是 sparse，直接 `mount` 会报 `wrong fs type`。
- sparse 先转 raw 再挂：`simg2img system.img system.raw && mount -o loop,ro system.raw /mnt`；不想挂载就用 `debugfs -R "rdump / /out"`，对只读镜像更安全。
- 容器分派：`.tpk`/`.rpm` 走 rpm2cpio，`.wgt`/`application.zip` 走 unzip，`omni.ja` 用 Python `zipfile` 兜底以绕开 optimize 的顺序问题。
- 跑 ARM 原生 `.so` 用 QEMU 用户态加一个 C harness：`dlopen` 目标 so、喂构造输入、调导出函数，比自己补 `main` 省事得多。
- Tizen 原生二进制几乎都依赖 EFL，QEMU 里第一崩多在 `ecore_evas_*`、`elm_*`、`app_create`；写垫片（同名空实现返回 0 或句柄）把这些推过去，目标函数才会被调到。
- 要断点就 `qemu-arm -g 1234 ./bin/app` 配 `gdb-multiarch` 的 `target remote :1234`；先加 `-strace` 看它开了哪些文件，比盲断快。

```
qemu-arm -L /mnt/rootfs -E LD_LIBRARY_PATH=/mnt/rootfs/usr/lib \
  -E LD_PRELOAD=/shim/libtizen_stub.so ./bin/app_main
```

- 自建 `-L` 目录树时 `/proc`、`/dev` 可以空着，但 `ld-linux-armhf.so.3` 与各版本 `libc.so.6` 必须在位，否则 `-L` 形同虚设，报的错还会指向完全无关的 so。
- KaiOS 的 JS 侧不需要整机：解出 `application.zip`，把 `index.html` 里的脚本抠出来，在 Node 里补 `navigator.mozXxx` 假对象即可跑通逻辑。
- 混淆 JS 优先用 SpiderMonkey 的 `js` shell（KaiOS 就是 SpiderMonkey 语法）；`d8`/`jsc` 遇到非标准扩展会直接语法错，要用 V8 得先做语法降级。
- 别指望 `qemu-system-arm` 起整机：bootloader、TEE、基带都缺，性价比极低；把问题缩到"一个函数或一段 JS"才是正路。

## 攻击链与解题流程

### Step 1：定家族与载体
**目的**：确定是 Tizen 还是 KaiOS，避免按 Android 的思路解包。
**命令**：`file fw.bin; binwalk fw.bin; strings -n 8 fw.bin | grep -Ei 'tizen|b2g|gaia|application\.zip|smack'`
**失败分支**：全盘 `strings` 无命中说明固件被压缩或加密，先定位 magic（xz/lz4/LZMA）并解一层，再跑同一命令。

### Step 2：拆到可浏览的文件系统
**目的**：拿到能 `find`、能 `readelf` 的目录树。
**命令**：`simg2img` 转 raw → `mount -o loop,ro`；或 `debugfs -R "rdump / /out"`；`.tpk` 用 `rpm2cpio x.tpk | cpio -idv`；`.wgt`/`application.zip` 用 `unzip -o`。
**失败分支**：`wrong fs type` 时换 `ubireader_extract_images`/`unsquashfs`/`unyaffs`；无 root 挂载权限时用 `7z x` 或 `guestfish`。

### Step 3：定位入口
**目的**：找到出题人改动的那段逻辑，而不是框架代码。
**命令**：`find . -name tizen-manifest.xml -o -name manifest.webapp -o -name webapps.json`；原生看 `readelf -d` 的 NEEDED/RPATH 与 `bin/` 的实际文件；JS 看 `index.html` 的 `<script>` 与体积异常的文件。
**失败分支**：入口被动态拼接时，在 `omni.ja` 的加载器里下断；原生侧用 `qemu-arm -strace` 跟文件访问，看它最终读了哪个路径。

### Step 4：跑起来并断下来
**目的**：拿到算法的输入输出，或直接看校验分支怎么走。
**命令**：`qemu-arm -L rootfs -g 1234 ./bin/app_main` 加 `gdb-multiarch`；JS 侧用 Node 打桩，或对 `security_server` 的客户端库写 `LD_PRELOAD` 垫片让它永远返回成功。
**失败分支**：崩在 EFL/GL 初始化就补垫片；JS 报 `navigator.mozXxx is undefined` 就补假对象；仍是 `EACCES` 说明撞在 smack 上，改 `accesses.d` 而不是改代码。

### Step 5：验证并回收路径
**目的**：确认 flag 生成链，并把权限绕过点写清楚。
**命令**：同一输入跑两遍比对输出是否为纯函数；用 `diff`/`cmp` 对比不同输入的结果；把 appid → privilege → smack 标签 → 实际 `open` 的链路逐项记录。
**失败分支**：结果不稳定先查随机源（`/dev/urandom`、`Date.now()`、`Math.random()`），打桩固定后重跑，再判定逻辑。

## 常见变体与绕过

1. 变体：`.tpk` 里再套一层 rpm（厂商加固）→ 对解出的 payload 再做一次 `rpm2cpio`

2. 变体：`bin/` 为空，逻辑在 `<service-application>` 的后台进程里 → 按 manifest 的 service 入口找 `exec`

3. 变体：KaiOS 的 `manifest.webapp` 里 `package_path` 指向外部包，zip 里只有壳 → 按 `update.webapp` 与 `webapps.json` 找真实包

4. 变体：JS 被字符串数组加位移解码混淆 → 在解码函数返回处 dump，别硬读源码

5. 变体：校验在 `security-server` 侧，客户端只转发 → 改客户端无效，须在总线或套接字层伪造响应

6. 变体：拒绝来自 smack（`EACCES`）而非业务分支 → `strace` 看 errno，改镜像的 `accesses.d` 或 patch 调用点

7. 变体：rootfs 是 dm-verity 加只读 squashfs → `unsquashfs` 取内容，改完重打包并关掉 verify 标记

8. 变体：Tizen 4.0+ 的权限表在 pkgmgr 数据库（`/opt/dbspace/`）而不在 manifest → 两处都读，冲突时以数据库为准

## 工具与脚本模板

- `binwalk`：固件分段与 magic 定位，`-e` 自动提取
- `simg2img`：Android sparse 转 raw，再交给 mount
- `debugfs`：不挂载读 ext4，`rdump` 整目录导出
- `unsquashfs` / `ubireader`：squashfs 与 UBI 分区
- `rpm2cpio` 加 `cpio`：拆 `.tpk`/`.rpm` 的主力组合
- `unzip` / Python `zipfile`：拆 `.wgt`、`application.zip`、`omni.ja`
- `edje_decc`：把 `res/` 里的 `.edj` 还原成可读的 EDC
- `readelf` / `objdump`：看 NEEDED、RPATH、导出符号与 ARM/Thumb 位
- `qemu-arm`：`-L` 指 rootfs、`-g` 起 gdb stub、`-strace` 看 syscall
- `gdb-multiarch`：`target remote :1234` 调 ARM，配 `set sysroot` 才解得开 so
- `ghidra` / `ida`：ARM 与 Thumb 混编的反编译，JS 侧配反混淆脚本
- `node` 加 `jsdom`：跑 `application.zip` 里的页面逻辑，补 moz 假对象

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `rpm2cpio` 报不是 rpm 包 | `.tpk` 前部有私有签名头或偏移 | `xxd` 找 `ed ab ee db`，截断前面字节再解 |
| `mount` 报 `wrong fs type` | 镜像是 sparse/UBI/squashfs 而非 ext4 raw | 先 `simg2img` 或 `ubireader`，用 `file` 复核 |
| 原生程序在 QEMU 里一启动就 abort | EFL/`libtizen` 初始化失败 | 垫片把 `*_init`、`app_create` 直接返回 0 |
| Node 里报 `navigator.mozXxx is undefined` | Gecko 专有 API 缺失 | 手写假对象，或改用 Firefox 加载页面 |
| 改了 native 逻辑但行为没变 | 逻辑在 service 进程，或被 smack 拒在门外 | `strace` 看 `EACCES`，再查 `security-server` 与 dbus |
| 混淆 JS 在 `d8` 里语法错 | SpiderMonkey 专有语法或非标准扩展 | 换 SpiderMonkey `js` shell，或先做语法降级 |

验证要点：

- 解出的目录必须能和 `tizen-manifest.xml` 的 `appid`、`exec` 对上，否则大概率解到了残留或备份目录。
- `readelf -d` 确认 RPATH 指向 `app/lib`，能解释 QEMU 下私有 `.so` 为何能加载，再谈复现。
- 断点里读到的变量值要和静态读出的常量一致，不一致说明你断在了另一个分支或另一份拷贝。
- 权限结论必须有 `strace` 的 errno 或 smack 日志支撑，只看到代码里的 `if` 不能算证据。
- 同一输入跑两遍结果一致后再写报告，涉及时间与随机的样本要显式说明打桩点。

## 进阶方向

- Tizen 的 privilege 与 smack 是两层：前者是 API 白名单，后者是内核文件/进程隔离，绕过要分开设计。

- `appcore`/`resourced` 的 IPC 序列化格式（parcel）逆向，找未校验调用方 appid 的消息。

- KaiOS 的权限表与安装器逻辑，验证降低 `type` 后的提权是否真的可达。

- `omni.ja` 的 optimize 格式与构建产物对照，找被裁掉的调试模块或遗留接口。

- `libscoped-storage` 在跨版本间的路径映射差异，迁移样本时容易读错目录。

- Tizen `pkgmgr` 与 B2G `mozApps` 两条签名链的校验点位置不同，改造方案不能互抄。

- 用 Unicorn 摘出 ARM 片段批量跑输入，比整段 QEMU 启动快一到两个量级。

- 固件差分：同机型两个版本 diff `omni.ja` 或 `libxul.so`，能快速锁定改动的校验函数。

## 参考来源

- Tizen 应用开发文档（Application Manifest 与 Privileges 章节）

- Tizen 安全白皮书（Smack 标签与 Security Server）

- RPM 包格式规范（lead、signature header、main header、payload）

- W3C Widgets 打包与配置规范

- Boot to Gecko 架构文档与 Gaia 源码树

- KaiOS 打包与签名开发者指南
