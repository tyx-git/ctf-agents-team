---
title: CTF Mobile - Android 与 iOS 逆向
categories:
  - mobile
topics:
  - APK structure
  - dex and smali
  - AndroidManifest
  - JNI native library
  - Frida
  - certificate pinning
  - iOS IPA
  - Keychain
  - jailbreak detection
signals:
  - apk
  - ipa
  - classes.dex
  - smali
  - jadx
  - frida
  - adb
  - xposed
  - root detection
  - ssl pinning
  - keychain
  - Info.plist
  - libapp.so
load_when: 题目给出 APK、IPA、解包后的移动工程或 native so，需要静态反编译、动态 hook、抓包或本地存储取证。
---

# CTF Mobile - Android 与 iOS 逆向

> **适用版本**: jadx 1.5.x, apktool 2.9.x, Frida 16/17, objection 1.11+, Android 8–15, iOS 14–18, radare2 5.x
> **最后更新**: 2026-11-28
> **覆盖**: APK/DEX/smali、Manifest 攻击面、JNI、Frida hook、证书固定绕过、存储与 Keychain、IPA/Mach-O、反调试与越狱检测
> **参考**: Android Developers、Frida 官方文档、jadx/apktool/objection 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [APK 容器结构](#apk-容器结构)
  - [DEX 反编译与 smali 补丁](#dex-反编译与-smali-补丁)
  - [Manifest 与组件攻击面](#manifest-与组件攻击面)
  - [JNI 与 native so](#jni-与-native-so)
  - [Frida 动态插桩](#frida-动态插桩)
  - [抓包与证书固定](#抓包与证书固定)
  - [本地存储与凭据](#本地存储与凭据)
  - [iOS IPA 与 Mach-O](#ios-ipa-与-mach-o)
  - [Keychain 与备份](#keychain-与备份)
  - [反调试与 root 越狱检测对抗](#反调试与-root-越狱检测对抗)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：容器指纹](#step-1容器指纹)
  - [Step 2：静态定位校验点](#step-2静态定位校验点)
  - [Step 3：动态验证与 hook](#step-3动态验证与-hook)
  - [Step 4：网络与存储](#step-4网络与存储)
  - [Step 5：Native 算法还原](#step-5native-算法还原)
  - [Step 6：补丁、重打包与签名](#step-6补丁重打包与签名)
  - [Step 7：iOS 特化路径](#step-7ios-特化路径)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

移动题的第一分叉是"改客户端"还是"看通信"：本地校验（序列号、flag 比较、资源解密）走静态+动态；登录/兑换/排行榜走抓包与服务端逻辑。

```bash
file app.apk app.ipa
unzip -l app.apk | head -40
unzip -l app.ipa | head -20
aapt dump badging app.apk | head -20       # 包名、入口 Activity、SDK 版本
```

先看四件事：包名与入口 Activity、`AndroidManifest.xml` 里的 `debuggable`/`allowBackup`/`exported`、是否含 `lib/*/lib*.so`、是否加固（`assets/` 下有 `libjiagu.so`、`libshell*.so` 之类，或多个异常大的 dex）。

| 观察 | 优先路线 |
|------|----------|
| 纯 Java/Kotlin 校验逻辑 | `jadx` 反编译 → 定位字符串 → Frida hook 或 smali 补丁 |
| 有 `native` 方法 + `System.loadLibrary` | 进 so：`rabin2 -E` 找 `Java_*`，Ghidra/r2 分析 |
| 只有壳/加固 | 先脱壳：`frida-dexdump`、内存 dump，再走常规流程 |
| 登录/接口/证书固定 | 抓包：mitmproxy + unpinning，看请求签名 |
| 资源/Assets 异常 | `assets/`、`res/raw/`、加密数据库，先 `file` 再 ent 分析 |
| `.docx` 式本地 flag | `SharedPreferences`、SQLite、`/sdcard`、Keystore 密文 |
| IPA | 解包 `Payload/App.app`，看 `Info.plist`、Mach-O、Swift 符号 |
| Flutter/RN/Unity | `libapp.so`/`index.android.bundle`/`libil2cpp.so` 专用工具 |

## 核心知识点

### APK 容器结构

APK 就是 ZIP，关键成员：

- `AndroidManifest.xml`：二进制 AXML，`apktool` 解出可读 XML；`aapt dump xmltree` 也能看。
- `classes.dex`、`classes2.dex`…：Dalvik 字节码，多 dex 常见于大应用与加固。
- `resources.arsc`：资源索引表，字符串池常藏提示。
- `res/`、`assets/`：原样打包，`assets` 常放加密数据与第二个 dex。
- `lib/<abi>/`：`armeabi-v7a`、`arm64-v8a`、`x86_64`，模拟器题常用 x86_64。
- `META-INF/`：v1 签名；v2/v3 签名在 ZIP 结构里，不在目录项中。
- `kotlin/`、`META-INF/*.kotlin_module`：Kotlin 元数据，辅助还原类名。

```bash
apktool d app.apk -o unpacked/            # 反编译资源 + smali
unzip -o app.apk -d raw/                  # 只解压，保留原始文件
apkanalyzer manifest print app.apk        # cmdline-tools，直接读 manifest
```

`apktool` 输出 `smali/`（或 `smali_classes2/`）；`jadx` 输出 Java 源码但不保证可重打包。两者互补：读逻辑用 jadx，改逻辑用 smali。

### DEX 反编译与 smali 补丁

```bash
jadx -d out/ --deobf app.apk              # 反混淆 + 反编译
jadx-gui app.apk                          # 交互式，支持全文搜索
d2j-dex2jar classes.dex -o app.jar        # 再用 CFR/procyon 看
baksmali d classes.dex -o smali/          # 官方 smali 工具
```

定位校验点的套路：搜字符串（`flag`、`correct`、`wrong`、`success`）、搜 API（`equals`、`compareTo`、`MessageDigest`、`Cipher`、`Base64`）、顺着入口 Activity 的 `onCreate` 往下追。

smali 补丁的四个基本动作：

| 目标 | 改法 |
|------|------|
| 让校验恒真 | `const/4 v0, 0x0` → `const/4 v0, 0x1` |
| 反转分支 | `if-eqz v0, :cond_x` → `if-nez v0, :cond_x` |
| 函数直接返回 | 方法体首行插入 `const/4 v0, 0x1` + `return v0`（注意返回类型） |
| 去掉弹窗/退出 | 删 `invoke-static {..}, Landroid/widget/Toast;->makeText` 或 `System.exit` 调用 |

改动前先看 `.locals N`：新增寄存器要同步加 `.locals`，否则验证器报 `register count` 错误。`return-void` 方法只能插 `return-void`，插 `return v0` 会编译失败。

### Manifest 与组件攻击面

```bash
grep -E 'package=|android:debuggable|allowBackup|exported|permission|usesCleartextTraffic' unpacked/AndroidManifest.xml
```

- `android:debuggable="true"`：可直接 `run-as` 读私有目录，是 CTF 里最省事的口子。
- `android:allowBackup="true"`：`adb backup` 可导出应用数据（Android 12+ 受限制）。
- `exported="true"` 的 Activity/Service/Receiver/Provider：可被其它应用或 `am`/`content` 命令直接调用，常见于"给个 apk 让你触发隐藏组件"。
- `networkSecurityConfig`：决定是否信任用户 CA，直接关系到能否抓包。
- `android:permission` 自定义权限 + `protectionLevel`：看是否可被第三方声明。

```bash
adb shell am start -n com.pkg/.HiddenActivity --es key value
adb shell content query --uri content://com.pkg.provider/secret
adb shell dumpsys package com.pkg | grep -iE 'Activity|Service|Receiver|Provider'
```

### JNI 与 native so

```bash
unzip -l app.apk | grep '\.so'
rabin2 -E lib/arm64-v8a/libnative.so | grep Java_     # 静态注册的 JNI 导出
rabin2 -I lib/arm64-v8a/libnative.so                  # 架构、依赖、加固痕迹
r2 -A -q -c 'afl~Java_' lib/arm64-v8a/libnative.so
```

两种注册方式：

- 静态注册：导出符号形如 `Java_com_pkg_Class_method`，下划线转义为 `_1`，重载带签名后缀。
- 动态注册：`JNI_OnLoad` 里调 `RegisterNatives`，符号表里看不到方法名，只能 hook `RegisterNatives` 或从 `JNINativeMethod` 数组里还原映射。

定位 native 校验时，先在 jadx 里找 `native` 声明与 `loadLibrary`，再到 so 里交叉引用字符串（`flag`、`err`）。ARM64 下注意 `adrp/add` 取字符串地址；`r2` 的 `axt @ str.flag` 很好用。

### Frida 动态插桩

设备侧准备（需 root 或越狱，或用可调试包）：

```bash
adb push frida-server /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"
frida-ps -Uai                       # 列已安装应用与运行进程
frida -U -f com.pkg -l hook.js      # spawn 并注入
```

Java 层 hook 模板：

```javascript
Java.perform(function () {
    var C = Java.use('com.pkg.Checker');
    C.check.overload('java.lang.String').implementation = function (s) {
        console.log('[in] ' + s);
        var r = this.check(s);
        console.log('[out] ' + r);
        return r;                       // 想强制通过就 return true
    };
    Java.choose('com.pkg.Checker', {    // 遍历已有实例
        onMatch: function (i) { console.log('inst ' + i); },
        onComplete: function () {}
    });
});
```

Native 层 hook：

```javascript
var p = Module.getExportByName('libnative.so', 'verify');   // Frida 17；旧版 Module.findExportByName
Interceptor.attach(p, {
    onEnter: function (args) { console.log('arg0=' + Memory.readUtf8String(args[0])); },
    onLeave: function (ret) { console.log('ret=' + ret.toInt32()); ret.replace(1); }
});
```

常用 API：`Java.enumerateLoadedClasses`、`Java.use(...).$new()`、`Java.cast`、`Process.enumerateModules()`、`Module.enumerateExports()`、`Memory.scan`。Frida 17 移除了 `Module.findExportByName`，报 `TypeError` 时先换 API 再怀疑脚本。

### 抓包与证书固定

```bash
mitmproxy -p 8080                       # 或 mitmweb
adb shell settings put global http_proxy 10.0.2.2:8080
# 把 mitmproxy-ca-cert.pem 装成系统证书（需 root）
hash=$(openssl x509 -in ca.pem -subject_hash_old -noout)
adb push ca.pem /system/etc/security/cacerts/$hash.0
```

Android 7 起应用默认不信任用户证书，必须改 `network_security_config.xml`（加 `<certificates src="user"/>`）或装成系统证书。证书固定的三类实现与绕过：

- `network_security_config` 的 `<pin-set>`：改 XML 或 hook `TrustManager`。
- OkHttp `CertificatePinner`：hook `check` 方法使其直接返回。
- 自定义 `X509TrustManager`：hook `checkServerTrusted` 为空实现。

```javascript
Java.perform(function () {
    var P = Java.use('okhttp3.CertificatePinner');
    P.check.overload('java.lang.String', 'java.util.List').implementation = function () {};
});
```

Flutter 的 Dart 层固定不走 Java TrustManager，需 hook BoringSSL 的 `SSL_VERIFY_PEER` 回调或直接改 `libflutter.so`；objection 的 `android sslpinning disable` 只覆盖常见 Java 实现。

### 本地存储与凭据

```bash
adb shell run-as com.pkg ls -R /data/data/com.pkg     # 仅 debuggable
adb shell run-as com.pkg cat /data/data/com.pkg/shared_prefs/x.xml
adb pull /data/data/com.pkg/databases/app.db
sqlite3 app.db '.tables' && sqlite3 app.db 'select * from secrets;'
```

- `SharedPreferences`：明文 XML，最常放 token/flag；`EncryptedSharedPreferences` 则在 `Keystore` 里存密钥。
- `databases/*.db`：SQLite，可能有 WAL 文件（`-wal`）里还留着已删记录。
- `files/`、`cache/`、`no_backup/`：缓存与临时文件常被忽略。
- `Keystore`/`KeyChain`：密钥不出 TEE，能拿到的只有密文；思路转为 hook 解密函数而不是找密钥。
- 外部存储 `/sdcard/Android/data/com.pkg/`：无 root 也能读，优先查。

### iOS IPA 与 Mach-O

```bash
unzip -o app.ipa -d out/
plutil -convert xml1 -o - out/Payload/App.app/Info.plist
file out/Payload/App.app/App
otool -l out/Payload/App.app/App | grep -A4 LC_ENCRYPTION_INFO
class-dump -H out/Payload/App.app/App -o headers/
nm -m out/Payload/App.app/App | head -40
```

- `Info.plist` 是二进制 plist，`plutil` 转 XML；URL Scheme、ATS（`NSAppTransportSecurity`）、`UIFileSharingEnabled` 都在这里。
- `LC_ENCRYPTION_INFO` 的 `cryptid=1` 表示 App Store 加密，静态看不到真实代码，需在越狱设备上解密 dump。
- Swift 符号被 mangle，用 `swift-demangle` 或 `nm -gU` 配合 `xcode` 的 `swift-demangle` 还原。
- Objective-C 方法名在 `__objc_methname` 段里完整保留，`strings` + `class-dump` 基本能还原调用图。

解密 dump：越狱设备上跑 `frida-ios-dump`（依赖 frida 与 `dumpdecrypted` 思路），得到可分析的 Mach-O；无设备时只能做静态字符串与资源分析。

### Keychain 与备份

```bash
# 越狱设备
keychain_dumper > keychain.txt
sqlite3 /private/var/Keychains/keychain-2.db 'select svce,acct,data from genp;'

# 备份（无需越狱，但需要设备信任与备份密码）
idevicebackup2 backup ./backup
sqlite3 backup/Manifest.db "select fileID,domain,relativePath from Files where domain like 'AppDomain-com.pkg%';"
```

备份目录里文件按 `fileID` 前两位分目录存放，路径映射全在 `Manifest.db`；`Manifest.plist` 的 `IsEncrypted` 表明是否加密备份。Keychain 项默认不进普通备份，只有加密备份才包含。

### 反调试与 root 越狱检测对抗

Android 侧常见检测：`su` 路径（`/system/bin/su`、`/sbin/su`）、`Build.TAGS` 含 `test-keys`、`ro.debuggable=1`、Magisk 包名与 `zygisk`、`/proc/self/maps` 里出现 `frida`、27042 端口、`TracerPid` 非 0。

iOS 侧常见检测：`/Applications/Cydia.app`、`/bin/bash`、`fork()` 成功、`cydia://` URL Scheme、`DYLD_INSERT_LIBRARIES` 环境变量、`svc #0x80` 反调试、`ptrace(PT_DENY_ATTACH)`。

```javascript
// Android：让文件存在性检查恒假
Java.perform(function () {
    var F = Java.use('java.io.File');
    F.exists.implementation = function () { return false; };
});
```

```javascript
// iOS：hook NSFileManager
var cls = ObjC.classes.NSFileManager;
Interceptor.attach(cls['- fileExistsAtPath:'].implementation, {
    onLeave: function (ret) { ret.replace(0); }
});
```

对抗要点：检测点通常不止一处（Java 层 + native 层 + 服务端），单点 hook 容易漏；先 `frida-trace` 观察哪些检测被触发，再逐个处理。Play Integrity / SafetyNet 属服务端校验，客户端 hook 基本无效，只能换思路（找测试环境、改服务端信任的输入）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 容器/格式层（APK 的 ZIP+AXML+DEX、IPA 的 Mach-O 与 `Info.plist`、签名块布局）｜L2 工具层（jadx、apktool、Frida、objection、class-dump 的版本行为）｜L3 平台/运行时层（ART、Android 14/15 的权限与存储、iOS 17/18 的越狱与 FairPlay）｜L4 题型层（纯 Java 校验，还是加固壳/Flutter/Unity 载体）。
- **L1｜APK 容器结构**：仍然成立。APK 仍是 ZIP，`classes*.dex`、`resources.arsc`、`lib/<abi>/` 的布局未变；v2/v3 签名块位于 ZIP 中央目录之前，`unzip -l` 看不到，这也是「明明签名了却没在文件列表里」的原因，判据仍是 `apksigner verify -v`。
- **L1｜DEX 与 smali 补丁**：仍然成立。`const/4`、`if-eqz`/`if-nez`、`return` 的补丁套路与 `.locals` 同步规则在 API 35 上不变；真正的坑是 R8 full mode（AGP 8 默认，2023 起）把方法内联后补丁点消失，这时要先看有没有 `mapping.txt` 再决定改 smali 还是 hook。
- **L2｜jadx 1.5 系列**：仍然成立。`--deobf` 对重命名类有效，但对 R8 full mode 的字符串加密与内联无能为力；加固包用 jadx 只能看到壳，判断依据是 `apkanalyzer dex packages` 里只有壳包名，此时应转 `frida-dexdump` 而不是继续读假代码。
- **L2｜apktool 2.9+ 与资源反编译**：条件可用。资源混淆（AndResGuard）或压缩过的 `resources.arsc` 会让 `apktool d` 报错，退路是 `apktool -r` 只解 smali，或 `--use-aapt2` 换解析器；重打包前先确认 `aapt2` 版本与目标 build-tools 对齐，否则资源 ID 会错位。
- **L2｜Frida 17 的 API 变更**：窗口收窄。Frida 17（2025）移除了 `Module.findExportByName`，改用 `Module.getExportByName`，旧脚本直接抛 `TypeError`；`Interceptor.attach`/`replace`/`Stalker` 的语义没变，但 `Java.use` 对 hidden API 的访问在新 Android 上更依赖 Frida 自身的 JNI 通道。
- **L3｜证书固定与用户 CA**：仍然成立。Android 7（API 24）起默认不信任用户 CA，必须改 `network_security_config` 或装系统 CA；Android 14（API 34）起系统 CA 由 Conscrypt APEX 提供，改 `/system/etc/security/cacerts` 不再生效，`<pin-set>` 与 OkHttp `CertificatePinner` 仍要单独绕。
- **L3｜`run-as` 与 debuggable**：窗口收窄。`run-as` 仍要求 `android:debuggable="true"`；Android 12（API 31）起 `adb backup` 对非 debuggable 应用基本不可用，所以「改 manifest 加 debuggable 重打包」这条路在 2023 年后比找备份更实用，代价是签名变化会触发校验。
- **L3｜iOS 侧 FairPlay 与越狱**：仍然成立。`LC_ENCRYPTION_INFO` 的 `cryptid=1` 表示 App Store 加密，静态只能看字符串与资源，必须越狱设备 dump；iOS 17/18 上 `frida-ios-dump` 依赖 frida 版本与越狱环境匹配，无设备时只能做静态与备份分析，别在 `class-dump` 空输出上反复试。
- **L3｜Keychain 与备份**：条件可用。普通备份不含 Keychain，只有加密备份才包含；`Manifest.db` 的 `fileID` 分目录映射仍可用，但 iOS 17/18 的备份格式细节有调整，解析失败时先用 `idevicebackup2 info` 确认加密标志再改脚本。
- **L4｜题型迁移**：条件可用。纯 Java 字符串比较题在 2023 年后明显减少，主流载体变成 Flutter（`libapp.so`）、RN（`index.android.bundle`）、Unity（`libil2cpp.so` + `global-metadata.dat`）与加固壳；先按文件特征判载体，再决定用 blutter、Il2CppDumper 还是脱壳，比上来就 jadx 快得多。
- **验证**：`jadx --version`、`apktool --version`、`frida --version` 三条对齐本文适用版本，再用 `frida-ps -Uai` 确认设备侧 `frida-server` 同版本可连；静态侧用 `apksigner verify -v app.apk` 与 `aapt dump badging app.apk | head` 核对签名与入口，iOS 侧用 `plutil -convert xml1 -o - Info.plist` 验证能读到明文 plist。

## 攻击链与解题流程

### Step 1：容器指纹

```bash
file app.apk && unzip -l app.apk | head -30
aapt dump badging app.apk | head
jadx -d out/ app.apk 2>&1 | tail -5
```

确认：类型（APK/IPA/已解包）、包名、入口组件、是否多 dex/加固、是否有 native so。

### Step 2：静态定位校验点

```bash
grep -rn --include=*.java -iE 'flag|correct|invalid|verify|check' out/ | head -30
grep -rn -iE 'equals|compareTo|digest|Cipher|Base64' out/ | head -30
strings raw/classes.dex | grep -iE 'flag|secret' | head
```

优先看"用户输入 → 比较/解密"的直线逻辑；遇到混淆类名，用字符串常量反查调用点，比逐层读类继承快。

### Step 3：动态验证与 hook

先跑起来看行为：`adb shell am start -n com.pkg/.MainActivity`，`adb logcat | grep -i pkg`。然后在关键方法上 hook，打印入参/返回值，确认静态推断是否正确。输入 `flag{test}`，看是否出现可比较的中间值（哈希、密文、长度）。

### Step 4：网络与存储

抓包看请求路径与签名参数：时间戳、nonce、HMAC。服务端校验的题，客户端改不出 flag，必须重放/伪造请求。存储侧把 `shared_prefs`、`databases`、`files`、外部存储都过一遍，注意 `-wal`/`-shm`。

### Step 5：Native 算法还原

so 里的校验常见三种：直接 `strcmp`、逐字符变换后比较、白盒/AES。先用 Frida hook 导出函数拿输入输出对，再决定是"抄算法"还是"直接 hook 返回值"。ARM64 反编译优先 Ghidra（自带 decompiler），r2 用于快速交叉引用与字符串定位。

### Step 6：补丁、重打包与签名

```bash
apktool b unpacked/ -o patched.apk
zipalign -f 4 patched.apk aligned.apk
keytool -genkeypair -keystore debug.keystore -alias k -storepass android \
  -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=CTF"
apksigner sign --ks debug.keystore --ks-pass pass:android aligned.apk
apksigner verify --print-certs aligned.apk
adb install -r aligned.apk
```

顺序不能颠倒：先 `zipalign` 再 `apksigner`；重打包后原签名失效，必须重签，且卸载旧包（签名不同不能覆盖安装）。

### Step 7：iOS 特化路径

无越狱设备时：解包 IPA → 读 `Info.plist` 与资源 → `strings`/`class-dump` 找硬编码；有越狱设备时：`frida-ios-dump` 解密 → `class-dump`/Ghidra → Frida hook Objective-C 方法。备份与 Keychain 走 `idevicebackup2` 与 `keychain_dumper`。

## 常见变体与绕过

- **加固/壳**：`assets` 里有多个 `libjiagu`/`libshell`，直接 jadx 只见壳代码；用 `frida-dexdump` 在运行时 dump 出真实 dex。
- **多 dex 与动态加载**：`DexClassLoader` 从 assets 解密加载，需 hook `loadDex` 或 dump 内存。
- **ProGuard/R8**：类名变 `a.b.c`，靠字符串与 API 调用定位；`mapping.txt` 若随包给出可直接还原。
- **Split APK / App Bundle**：`base.apk` + `split_config.*.apk`，必须 `adb install-multiple`，单装 base 会缺资源。
- **Flutter**：逻辑在 `libapp.so`（Dart AOT），用 `blutter` 还原符号与字符串。
- **React Native**：`assets/index.android.bundle` 是 JS，`prettier` 格式化后直接读。
- **Unity**：`libil2cpp.so` + `global-metadata.dat`，用 Il2CppDumper 还原类与方法名。
- **Xamarin/.NET**：`assemblies/` 下 DLL，用 dnSpy/ILSpy 直接反编译。
- **Frida 检测**：改 `frida-server` 文件名、用 gadget 注入、hook `open`/`read` 过滤 `/proc/self/maps` 中的 `frida` 字样。
- **模拟器检测**：`Build.FINGERPRINT` 含 `generic`、`ro.kernel.qemu=1`；hook 这些 getter 返回真机值。
- **iOS Swift**：符号 mangle，先 `swift-demangle`；`@objc` 暴露的方法仍可用 `ObjC.classes` hook。

## 工具与脚本模板

```bash
# 静态
apktool d app.apk -o u/
jadx -d j/ --deobf app.apk
grep -rn -i 'flag' u/smali*/ j/sources/ | head -20
# 动态
adb shell pm path com.pkg && adb pull <path>
frida-ps -Uai
frida -U -f com.pkg -l hook.js
# 抓包
mitmproxy -p 8080
adb shell settings put global http_proxy 10.0.2.2:8080
# 重打包
apktool b u/ -o p.apk && zipalign -f 4 p.apk a.apk && apksigner sign --ks d.keystore a.apk
# iOS
unzip -o app.ipa -d ipa/ && plutil -convert xml1 -o - ipa/Payload/App.app/Info.plist
```

objection 一条命令覆盖常见障碍：

```bash
objection -g com.pkg explore -s "android sslpinning disable"
objection -g com.pkg explore -s "android root disable"
```

批量枚举类与导出（排查 native 注册）：

```javascript
Java.perform(function () {
    Java.enumerateLoadedClasses({
        onMatch: function (n) { if (n.indexOf('com.pkg') === 0) console.log(n); },
        onComplete: function () {}
    });
});
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| `apktool b` 报资源错 | 反编译时资源未完整解出 | 换 `apktool -r`（不反编译资源）或只改 smali 后 `--use-aapt2` |
| 装包报 `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | 签名不同 | `adb uninstall com.pkg` 后重装 |
| 装包报 `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 未签名或 v2 签名缺失 | `apksigner sign` 后再装，别用 `jarsigner` 单独签 |
| Frida `unable to find process` | spawn 名不是包名或设备未授权 | 用 `frida-ps -Uai` 确认，`adb devices` 确认授权 |
| Hook 不生效 | 方法被混淆/内联/在 so 里 | 查 `javap` 签名，或转 native hook |
| 抓包全是 `CONNECT` 失败 | 证书固定或未装 CA | 先装系统证书，再 hook pinning |
| 抓包 HTTPS 全 403 | 请求签名缺失 | 找 `sign`/`token` 生成逻辑，重放时带上 |
| `run-as` 拒绝 | 未 `debuggable` | 改 manifest 加 `debuggable` 重打包，或用 root |
| iOS `class-dump` 无输出 | 二进制被 FairPlay 加密 | 越狱设备 dump 解密后再分析 |
| 备份里没有 app 数据 | 未加密备份不含 Keychain，或 app 禁 backup | 换加密备份，或直接设备侧取 |

验证顺序：静态定位 → 动态确认输入输出 → 补丁后功能回归（原功能仍可用）→ flag 格式匹配。只验证"弹窗变了"不算通过。

## 进阶方向

- 加固对抗：VMP、OLLVM 控制流平坦化、反调试壳；脱壳后仍需处理字符串加密。
- 协议逆向：请求签名（HMAC/RSA）、防重放 nonce、证书双向认证。
- iOS 深入：Swift ABI、Mach-O 加载流程、`dyld` 注入、越狱环境检测。
- 移动取证：备份解析、`Manifest.db` 关联、时间线重建。
- 与 `reverse-agent` 的分工：so 内算法主导时交接；与 `web-agent` 的分工：后端鉴权成为关键路径时交接。

## 参考来源

- [Android adb 官方文档](https://developer.android.com/tools/adb) — 访问于 2026-11-28
- [Frida Android 文档](https://frida.re/docs/android/) — 访问于 2026-11-28
- [Frida iOS 文档](https://frida.re/docs/ios/) — 访问于 2026-11-28
- [jadx](https://github.com/skylot/jadx) — 访问于 2026-11-28
- [Apktool](https://ibotpeaches.github.io/Apktool/) — 访问于 2026-11-28
- [dex2jar](https://github.com/pxb1988/dex2jar) — 访问于 2026-11-28
- [androguard](https://github.com/androguard/androguard) — 访问于 2026-11-28
- [mitmproxy](https://github.com/mitmproxy/mitmproxy) — 访问于 2026-11-28
- [objection](https://github.com/sensepost/objection) — 访问于 2026-11-28
- [frida-dexdump](https://github.com/hluwa/frida-dexdump) — 访问于 2026-11-28
- [Keychain-Dumper](https://github.com/ptoomey3/Keychain-Dumper) — 访问于 2026-11-28
- [ipatool](https://github.com/majd/ipatool) — 访问于 2026-11-28
