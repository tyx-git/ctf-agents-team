---
title: "CTF Reverse - APK 签名：v1/v2/v3 校验与重打包绕过"
categories: ["reverse"]
topics: ["v1 JAR 签名与三层摘要", "v2/v3 签名块与三段摘要", "安装期与运行期校验落点", "重打包与签名链重建", "降级与 hook 绕过"]
signals: ["META-INF/ 下同时出现 MANIFEST.MF、CERT.SF、CERT.RSA 三件套（v1 签名特征）", "中央目录之前出现 16 字节 magic 41 50 4B 20 53 69 67 20 42 6C 6F 63 6B 20 34 32（APK Sig Block 42）", "代码调用 PackageManager.getPackageInfo(..., GET_SIGNATURES) 或 getInstallSourceInfo，并读取 signatures[0]", "strings 命中 signatures、CERT.RSA、SHA-256、INSTALL_PARSE_FAILED_NO_CERTIFICATES", "重打包后启动即闪退，logcat 出现“签名校验失败”或 PackageParser 相关报错"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - APK 签名：v1/v2/v3 校验与重打包绕过

> **适用版本**：Android 7.0–15（API 24–35）、build-tools 31.x–35.x 的 apksigner、apktool 2.9.x、uber-apk-signer 1.3.x、Frida 16.x；v4 需 Android 11+ 设备与 `--v4-signing-enabled`
> **最后更新**：2026-12-10
> **覆盖**：v1/v2/v3/v4 四种签名格式的字节级结构、安装期与运行期校验落点、重打包签名链重建，以及降级、hook 与 patch 三类绕过
> **参考**：Android 官方 APK 签名方案文档、AOSP apksig 与 PackageParser 源码、apktool 与 uber-apk-signer 文档、OWASP MASTG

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

**信号一：META-INF 三件套就是 v1 签名**
`unzip -l app.apk | grep META-INF` 看到 `MANIFEST.MF`、`CERT.SF`、`CERT.RSA`（或 `.DSA`/`.EC`）时，说明走了 JAR 签名（v1）。三者分工固定：`MANIFEST.MF` 存每个条目的摘要，`CERT.SF` 存清单摘要与签名者信息，`CERT.RSA` 是 PKCS#7 容器；只有三件套而没有签名块的包，校验语义一定落在 v1 上。

**信号二：中央目录前的 APK Signing Block**
v2/v3 的签名块夹在文件数据区与中央目录之间，块尾 16 字节是 ASCII `APK Sig Block 42`，块头块尾各有一个 8 字节长度字段。`grep -abo 'APK Sig Block 42' app.apk` 能直接拿到 magic 偏移，再往前读 16 字节长整型即可反推块起点；看到这个块，说明平台会按 v2/v3 验，v1 只是兼容层。

**信号三：代码里出现签名查询 API**
`getPackageInfo(pkg, GET_SIGNATURES)`（旧 API）、`GET_SIGNING_CERTIFICATES`（API 28+）、`getInstallSourceInfo`（API 30+）都在取签名或安装来源，常见写法是把 `signatures[0].hashCode()` 或证书 DER 的 SHA-256 与内置常量比。若走反射调 `ApplicationPackageManager` 或 binder 调 `IPackageManager`，jadx 的交叉引用会断，需要改搜字符串常量。

**信号四：安装与启动失败现象**
`adb install` 返回 `INSTALL_PARSE_FAILED_NO_CERTIFICATES`（-103）表示证书链在解析阶段就被拒；装上了但一点开就退、logcat 有 `AndroidRuntime` 抛“签名校验失败”，表示系统验签已通过而 app 自校验没过。前者是签名格式问题，后者是代码逻辑问题，处理顺序完全不同。

| 观察 | 判断 | 下一步 |
| --- | --- | --- |
| `META-INF` 三件套齐全且无签名块 | 纯 v1 签名 | 重算摘要或整包重签 |
| magic `APK Sig Block 42` 存在，`apksigner` 报 v2/v3 为 true | v2/v3 生效 | 改内容必须整包重签 |
| `apksigner` 只报 v1 为 true | 平台按 v1 验 | 可走 v1 自洽重算 |
| 装得上但启动闪退、logcat 有自校验异常 | 系统验签已过 | 转 hook 或 patch 自校验 |
| 安装报 `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 签名格式失败 | 查 v1 开关与 align/sign 顺序 |

## 核心知识点

### 1. v1（JAR）签名的三层摘要

`MANIFEST.MF` 按条目分段，每段 `Name:` 后跟 `SHA-256-Digest:`（base64）；`CERT.SF` 里 `SHA-256-Digest-Manifest:` 是整份 MF 的摘要，另有逐段的 `SHA-256-Digest:` 对应 MF 里该段落的摘要；`CERT.RSA` 是 PKCS#7 SignedData，签名对象就是 CERT.SF，容器内附签名者证书链。校验是反向逐层收敛：证书公钥验 `.RSA` 内签名 → 得到可信的 CERT.SF → 用 SF 里的 Manifest 摘要验整份 MF → 用 MF 每段摘要验具体文件。

覆盖范围只有被 MF 列出的条目，且完全不含 zip 元数据，`META-INF` 自身也不参与；因此未列入 MF 的 raw 文件（如 `assets` 下某些文件）可以新增或替换。判据是 `jarsigner -verify -verbose -certs` 输出 `jar verified` 以及每个条目前的 `sm` 标记。几个容易踩的细节：

- MF 的段与 zip 条目名一一对应，大小写敏感，路径分隔符必须是 `/`。
- `SHA-256-Digest-Manifest-Main-Attributes` 覆盖 MF 主属性段，漏算会直接 `SecurityException`。
- 摘要值 base64 按固定宽度折行，重写时换行位置、大小写与末尾空行都会影响比对。
- 常见签名算法是 `SHA-256withRSA`（2048 位），`CERT.EC` 则对应 EC 密钥与 `SHA-256withECDSA`。

    unzip -o app.apk 'META-INF/*' -d meta
    sed -n '1,20p' meta/META-INF/MANIFEST.MF
    sed -n '1,12p' meta/META-INF/CERT.SF
    keytool -printcert -file meta/META-INF/CERT.RSA

### 2. v2/v3 的签名块与三段摘要

签名块结构固定，首尾两个 size 相等，等于块总长减 8：

    +0    uint64  size              块长度（不含本字段）
    +8    pair[]  uint64 len | uint32 id | value
    ...   v2 id=0x7109871a，v3 id=0xf05368c0
    -24   uint64  size              与 +0 相等
    -16   "APK Sig Block 42"        16 字节 magic

v2 的 value 是签名者序列，每个签名者含 signed data（三段摘要、证书、附加属性）、签名列表与公钥。三段分别是条目数据区（偏移 0 到签名块起点）、中央目录、EOCD，其中 EOCD 的 cd offset 字段按签名块起点规范化后再算摘要，所以删块必须同步改 EOCD。v3 在 v2 之上加 proof-of-rotation：lineage 记录证书轮换链，每个签名者带 min/max SDK，校验时按设备 SDK 选签名者。v4 不在 APK 内，是独立的 `.apk.idsig` 旁路文件，给增量安装算 Merkle 树，重打包时直接丢弃。

- pair 的 `len` 含 4 字节 id，`value` 实际长度是 `len - 4`，按固定偏移硬解会错位。
- signed data 内的 digest 按算法分组（SHA-256、SHA-512），设备取支持的最强算法，跨算法不能直接比。
- 块内多余空间由 `len` 字段隐含，出现未知 id 的 pair 时应跳过而不是报错。

判据：`apksigner verify --verbose` 会逐行打印 `Verified using v1/v2/v3 scheme`，直接看出实际生效的方案。

### 3. 安装期与运行期的校验落点

安装期由 `PackageParser` 的 `collectCertificates` 调 `ApkSignatureVerifier`，按 v3.1 → v3 → v2 → v1 的顺序挑最高可用方案。关键语义：只要 APK 里有 v2/v3 块，平台就只验它，验失败直接 `INSTALL_PARSE_FAILED_NO_CERTIFICATES`，**不会退回 v1**——所谓“降级”是整块删除让包变成纯 v1，而不是让 v2 校验失败。

运行期 `PackageManager` 查签名只是读安装时缓存进 `PackageSetting` 的 `SigningDetails`，所以 hook 运行期 API 只能骗过 app 自己的比较，骗不过安装器。常用常量：`GET_SIGNATURES` 是 0x40，`GET_SIGNING_CERTIFICATES` 是 0x08000000，`ApplicationInfo.flags` 的 `FLAG_DEBUGGABLE` 是 0x2。

安装失败码要背下来：`INSTALL_FAILED_INVALID_APK`（-1）是 zip 结构或清单坏了，`INSTALL_PARSE_FAILED_NO_CERTIFICATES`（-103）是证书缺失或验签失败，`INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES`（-104）是覆盖安装时新老证书不一致。框架里的 `checkSignatures`/`compareSignatures` 比的是证书集合而非整包摘要，所以换证书重签能过系统验签，但过不了硬编码原证书哈希的自校验。

校验通过后 `SigningDetails` 会落盘，`adb shell dumpsys package pkg | grep -A4 signatures` 能直接看到签名摘要，可作为“改前基线”对照。

### 4. 绕过手段的四条主线

- **改内容加重算 v1**：重算 MF/SF 全部摘要，用任意证书重签；只对 v1-only 目标有效，存在 v2 时整包摘要必然对不上。
- **剥离签名块降级**：删掉 Signing Block 并修正 EOCD 的 cd offset，让包退回纯 v1，再用自签证书签 v1；这是降级的正解。
- **hook 运行期查询**：Frida/Xposed 改 `getPackageInfo` 返回的 `Signature[]` 或直接改 `signatures` 字段，要同时覆盖两个 overload 与反射入口。
- **patch 校验实现**：Java 层改常量或短路比较，native 层 patch `strcmp`/`memcmp` 或验签入口；so 带完整性检查时先脱壳再改。

补充：目标是纯 v1 且只校验未列入 MF 的 raw 文件时，连重签都不用，直接替换文件即可。

判据：能安装成功与否，把“签名格式问题”和“app 自校验问题”分开，再决定动签名还是动代码。

### 5. 重打包与签名链重建

顺序不能颠倒：反编译 → 改 → 回编译 → zipalign → apksigner 签名 → 验证；“先签名后 zipalign”会把 v2 摘要改坏。`apktool d -r` 的 `-r` 是保留 `resources.arsc` 不反编译，只改 smali 时更快；只改资源可用 `-s` 跳过 dex 反编译。`zipalign -p 4` 让未压缩的 `.so` 按 4 KiB 页对齐，是 Android 15 16 KiB 页要求的过渡形态。

    apktool d -f -r app.apk -o src
    apktool b -o unsigned.apk src
    zipalign -p -f 4 unsigned.apk aligned.apk
    keytool -genkeypair -v -keystore ctf.jks -alias ctf -keyalg RSA -keysize 2048 -validity 10000 -storepass ctfctf -dname "CN=ctf"
    apksigner sign --ks ctf.jks --ks-pass pass:ctfctf --out signed.apk aligned.apk
    apksigner verify --verbose --print-certs signed.apk

apksigner 默认 v1/v2/v3 全开，可用 `--v1-signing-enabled` 等开关单独控制；`--min-sdk-version` 会影响 v1 是否被强制启用。

### 6. 常见题型与切入点

- **证书哈希硬编码**：代码存 32 字节 SHA-256，运行时算 `signatures[0].toByteArray()` 摘要后 `strcmp`；改常量或 hook 摘要函数。
- **`hashCode()` 常量比对**：`signatures[0].hashCode()` 对同一证书稳定，反编译能看到一个 int 常量；换证书必失败，要么还原原证书，要么 patch 比较。
- **反射双入口**：`Class.forName("android.app.ApplicationPackageManager")` 取方法再 invoke，静态 xref 断链；搜 `getDeclaredMethod` 与字符串。
- **v2 降级**：题目包是 v1+v2，改完装不上；剥离签名块后按 v1 重签，注意 EOCD 修复。
- **debuggable 检测**：`flags & 0x2`、`ro.debuggable`、`Build.TAGS` 含 `test-keys`；改 manifest 或 hook `getApplicationInfo`。
- **远程校验**：SafetyNet/Play Integrity 或自建接口，CTF 里一般劫持返回或 patch 本地判定分支，真实环境本地绕不过。

判据：先在 jadx 里搜 `signature`、`getPackageInfo`、`hashCode`，搜不到再进 so。

## 攻击链与解题流程

### Step 1：判定签名方案与目标 SDK

**目的**：分清是 v1-only、v2/v3-only 还是混合签名，决定后续走“重算 v1”还是“整包重签”。
**命令**：

    unzip -l app.apk | grep -E 'META-INF/|classes.*dex'
    grep -abo 'APK Sig Block 42' app.apk
    apksigner verify --verbose --print-certs app.apk
    aapt dump badging app.apk | head -6

**失败分支**：`apksigner` 报 `Missing META-INF/MANIFEST.MF` 却仍能安装，说明是 v2-only 且包被改过；先对原始样本跑一遍，确认基线。

### Step 2：静态定位校验逻辑

**目的**：在 dex 与 native 库里找到签名查询点和比较点，确定要改哪一层。
**命令**：

    jadx -d out app.apk
    grep -rn "getPackageInfo\|GET_SIGNATURES\|getSigningInfo\|getInstallSourceInfo" out/sources | head
    grep -rn "signature\|hashCode()" out/sources | head -20

**失败分支**：搜不到说明校验在 native；`unzip -o app.apk 'lib/*' -d apk_out` 后 `strings` 找 `signatures`、`checkSignature`，再按 JNI 导出或 `RegisterNatives` 进 Ghidra。

### Step 3：确认比较对象与比较方式

**目的**：搞清它比的是证书 DER 哈希、`hashCode()` 常量，还是整包摘要，决定改常量还是改返回值。
**命令**：

    keytool -printcert -jarfile app.apk
    frida -U -f pkg -l hook_pm.js --no-pause
    objection -g pkg explore -c "android hooking watch class_method android.app.ApplicationPackageManager.getPackageInfo --dump-args --dump-return"

**失败分支**：hook 不触发，检查是否走 `GET_SIGNING_CERTIFICATES`/`SigningInfo`，或反射到 `IPackageManager`；改 hook `getInstallSourceInfo` 与两个 overload。

### Step 4：重打包并重建签名

**目的**：让改过的包通过系统验签，装上设备后再处理 app 自校验。
**命令**：

    apktool d -f -r app.apk -o src
    # 改 smali / assets / so
    apktool b -o unsigned.apk src
    zipalign -p -f 4 unsigned.apk aligned.apk
    apksigner sign --ks ctf.jks --ks-pass pass:ctfctf --out signed.apk aligned.apk
    apksigner verify --verbose signed.apk

**失败分支**：`DOES NOT VERIFY` 多半是签名后又动了文件；`INSTALL_PARSE_FAILED_NO_CERTIFICATES` 是没签 v1 或设备只认 v1，补 `--v1-signing-enabled true`。

### Step 5：绕过运行期自校验

**目的**：系统验签通过后让 app 自身的比对也返回成功，避免启动即闪退。
**命令**：

    adb logcat -c && adb install -r -t signed.apk
    adb logcat | grep -iE 'signature|PackageManager|AndroidRuntime'
    frida -U -f pkg -l bypass.js --no-pause

**失败分支**：异常栈指向 native 就比较函数，改 `strcmp`/`memcmp` 或内置哈希；指向 Java 就改常量或 hook 返回值，注意别把算法输入也改掉。

## 常见变体与绕过

- **v1 自洽重算**：只改 MF 与 SF 里的摘要并用原证书重签，适用于题目给了私钥或只做 v1 校验的场景。
- **整块剥离降级**：删 Signing Block、回填 EOCD 的 cd offset，包退回纯 v1 后自签；用 `zip -d` 重建比手改字节稳。
- **hook `PackageManager`**：Frida 改 `getPackageInfo` 返回的 `Signature[]`，Xposed 直接改 `signatures` 字段，绕开所有上层比较。
- **反射与 binder 双路径**：校验方走 `IPackageManager` 或隐藏 API 时，hook 要下沉到 binder 代理，不能只盯 `ApplicationPackageManager`。
- **native `strcmp` 比对**：把证书 SHA-256 与内置串在 so 里比较，改内置串或 hook `strcmp`/`__strncmp_chk` 最省事。
- **debuggable 探测**：`FLAG_DEBUGGABLE`、`ro.debuggable`、`Build.TAGS` 三处任一亮红就退出，需要同时抹掉。
- **v3 轮换 lineage**：v3 带 proof-of-rotation，校验按 SDK 区间选签名者；剥离 v3 只留 v2 或重签 lineage 才能过。
- **远程完整性校验**：SafetyNet/Play Integrity 或自建接口，本地只能劫持返回值或 patch 判定，真实服务端不可绕。

## 工具与脚本模板

| 工具 | 用途 |
| --- | --- |
| `apktool` | 反编译/回编译，`-r` 保留 `resources.arsc`，`-s` 跳过 dex |
| `apksigner` | 签 v1/v2/v3/v4，`verify` 列出生效方案与证书 |
| `zipalign` | 签名前对齐，`-p 4` 让未压缩 `.so` 按页对齐 |
| `keytool` | 生成自签 RSA/EC 密钥对与证书 |
| `uber-apk-signer` | 一条命令完成 align + 调试签名，适合批量 |
| `jadx` | dex 反编译，搜签名查询与比较逻辑 |
| `frida` | 运行时 hook `PackageManager`、`Signature`、native 比较函数 |
| `objection` | 免脚本 hook 常见 API，快速验证假设 |

一键重签与校验：

    java -jar uber-apk-signer.jar -a app.apk --allowResign -o out
    apksigner verify --verbose --print-certs out/app-aligned-signed.apk

定位签名块并反推块起点：

    python3 - <<'PY'
    import struct
    d = open('app.apk', 'rb').read()
    i = d.rfind(b'APK Sig Block 42')
    size = struct.unpack_from('<Q', d, i - 16)[0]
    print('magic@0x%x block@0x%x size=%d' % (i, i + 8 - size, size))
    PY

Frida 覆盖签名查询与 `hashCode`：

    Java.perform(function () {
        var Sig = Java.use('android.content.pm.Signature');
        Sig.hashCode.implementation = function () { return 0x12345678; };
        var PM = Java.use('android.app.ApplicationPackageManager');
        PM.getPackageInfo.overload('java.lang.String', 'int').implementation = function (p, f) {
            var info = this.getPackageInfo(p, f);
            console.log('flags=' + f + ' n=' + (info.signatures ? info.signatures.length : 0));
            return info;
        };
    });

native 侧找证书常量：

    unzip -o app.apk 'lib/*' -d apk_out
    strings -n 8 apk_out/lib/arm64-v8a/*.so | grep -iE 'sha-?256|signature|cert'
    # Ghidra 里看 strcmp/memcmp 的 xref，常量可能是 32 字节裸摘要或 base64

交付前最小验证清单（任一失败就停下定位，不要继续下一步）：

    apksigner verify --verbose --print-certs signed.apk
    adb install -r -t signed.apk
    adb shell dumpsys package pkg | grep -A4 signatures
    adb logcat -d | grep -iE 'signature|AndroidRuntime|PackageManager'

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 重签后安装报 `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 签名顺序错，或签名后又 zipalign 破坏了 v2 摘要 | 固定为改 → zipalign → sign，签完不再动文件 |
| `apksigner verify` 通过但设备上仍闪退 | 通过的是系统验签，app 比的是原始证书哈希 | hook `getPackageInfo` 或改内置常量，核对签名是否与原证书一致 |
| 删除 v2 块后安装失败 | EOCD 的 cd offset 没回填，或残留 v3 pair | 用 `zip -d` 重建整包再签 v1，别手改字节 |
| v1 改完 MF 仍报 digest 不符 | 漏改 CERT.SF 对应条目，或 base64 折行/换行格式变了 | `jarsigner -verify -verbose` 定位失败条目，照原格式 72 字符折行 |
| Frida hook 不命中 | API 28+ 走 `GET_SIGNING_CERTIFICATES`，或走了反射 | 同时 hook 两个 overload、`getInstallSourceInfo` 与 `IPackageManager` |
| `keytool -printcert` 与代码里比的值对不上 | 代码比的是 `hashCode()` 或 `toByteArray()` 的摘要，不是证书指纹 | 用 Frida 打印 `hashCode()` 与 `MessageDigest` 结果逐字节对照 |

## 进阶方向

- 读 apksig 源码，手写 v2 签名块生成器：signed data → 摘要 → 签名 → 组装 pair → 回填 EOCD。
- 用 `apksigcopier` 一类工具把原签名搬到新包上，理解 v2 为何必须剥离而不能复制。
- 研究 v3.1 的 SDK 定向轮换与 v4 增量安装（`.apk.idsig` + `--incremental`）的校验差异。
- 跟踪 Android 14–15 的 `SigningDetails` 与 16 KiB 页对齐变化对签名块布局的影响。
- 配合脱壳工具（FART、blackdex）处理加固包，再叠加签名绕过。
- 从 `PackageParser.collectCertificates` 一路读到 `ApkSignatureVerifier`，把方案选择顺序写成断点脚本。

## 参考来源

- Android Developers《APK Signature Scheme v2/v3/v4》官方文档，三段摘要与签名块结构定义。
- AOSP `frameworks/base/core/java/android/util/apk/` 下的 `ApkSignatureSchemeV2Verifier`、`ApkSignatureVerifier` 与 `ApkSigningBlockUtils`。
- AOSP `PackageParser`、`PackageManagerServiceUtils` 与 `SigningDetails`，安装期证书收集与比较实现。
- build-tools 中 apksigner/apksig 源码，签名块生成与 `verify` 的行为基准。
- apktool 官方文档与 uber-apk-signer 的 README，反编译选项与批量签名参数。
- OWASP MASTG 的 Android 逆向与重打包章节，签名校验与 tamper 检测的测试方法。
