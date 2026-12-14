---
title: "CTF Mobile - Android Keystore 与硬编码密钥"
categories: ["mobile"]
topics:
  - "KeyStore/JKS/BKS/PKCS12 格式识别与提取"
  - "AndroidKeyStore Provider 与 TEE/StrongBox 边界"
  - "setUserAuthenticationRequired 与锁屏状态"
  - "AES-GCM 的 IV 复用与密钥误用"
  - "硬编码密钥的 dex/so/资源提取路径"
  - "allowBackup 备份与证书固定、签名校验"
signals:
  - "assets/ 或 res/raw/ 下存在 .bks/.jks/.p12/.keystore 文件"
  - "文件头为 FEEDFEED（JKS）或 30 82 开头的 DER（PKCS12）"
  - "classes.dex 的 strings 命中 SecretKeySpec、AES/GCM/NoPadding、16/32 字节十六进制常量"
  - "代码出现 KeyStore.getInstance(\"AndroidKeyStore\") 与硬编码 alias"
  - "出现 GCMParameterSpec 且 IV 来自固定常量或 new byte[12] 全零"
  - "lib/arm64-v8a/*.so 的 .rodata 中存在 16 字节高熵块或 AES S-box 特征"
  - "AndroidManifest 中 android:allowBackup=\"true\" 且应用存有密钥材料"
  - "res/xml/network_security_config.xml 含 <pin-set> 与 SHA-256 digest"
load_when: "目标 APK 需要解密本地密文、提取证书私钥，或判断密钥是否可导出时加载本文"
---

# CTF Mobile - Android Keystore 与硬编码密钥

> **适用版本**：Android 4.4–15（API 19–35）；AndroidKeyStore 的认证绑定与 StrongBox 能力自 API 23/28 起逐步引入
> **最后更新**：2026-12-13
> **覆盖**：keystore 格式识别、TEE/StrongBox 边界、认证绑定、GCM 误用、硬编码密钥提取、备份与签名校验
> **参考**：Android Developers Keystore 文档、KeyGenParameterSpec/KeyInfo API、NIST SP 800-38D、Java keytool 文档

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

### 判读：看到 X 说明 Y

- 看到 `assets/` 或 `res/raw/` 里有 `.bks`、`.jks`、`.p12`、`.keystore`：这是**可导出**的软件密钥库，口令往往硬编码在同一 APK 的 `strings.xml` 或 dex 常量里，优先爆破而不是逆算法。
- 看到文件头 `FE ED FE ED`：标准 JKS，口令校验是 SHA-1 摘要比对，可离线高速爆破；`keytool -list` 直接读。
- 看到文件头 `30 82`（DER SEQUENCE，长两字节）：PKCS12，`openssl pkcs12 -info` 可读，且证书链通常无口令也能导出。
- 看到 `KeyStore.getInstance("AndroidKeyStore")` + 硬编码 `alias`：密钥在 TEE/StrongBox 里，`getEncoded()` 返回 null，**不能**靠提取密钥解题，必须转「截获明文/密文」或「绕认证」。
- 看到 `setUserAuthenticationRequired(true)`：密钥使用前必须解锁，`adb shell` 冷启动时大概率 `UserNotAuthenticatedException`，先判断设备是否已解锁、锁屏类型是否为空。
- 看到 `KeyPermanentlyInvalidatedException`：锁屏密码变更或生物特征重录导致密钥作废，说明题目若要求「重启后仍能解」必然不是这条路径。
- 看到 `Cipher.getInstance("AES/GCM/NoPadding")` 且 IV 是常量、`new byte[12]`、或从密文前 12 字节硬取：存在 IV 复用/可预测，GCM 的认证性可被击穿，能从多组密文恢复 GHASH 子密钥并伪造。
- 看到 `Cipher.getInstance("AES/CBC/PKCS5Padding")` 且 IV 固定：可做字节翻转与 padding oracle（若解密失败有可区分回显）。
- 看到 `SecretKeySpec(keyBytes, "AES")` 且 `keyBytes` 是 base64 常量：硬编码密钥，`jadx` 里直接能看到；若被拆分拼接，搜 `+` 拼接与 `StringBuilder`。
- 看到 `lib*.so` 里 `.rodata` 有 16/32 字节高熵块：native 层硬编码密钥，`strings` 抓不到就上 Ghidra 看 `AES_set_encrypt_key` 的调用参数。
- 看到 `android:allowBackup="true"`：`adb backup` 或厂商备份可带走 `shared_prefs`、`databases`，密钥材料常以 base64 明文存在 prefs 里。
- 看到 `network_security_config` 的 `<pin-set>`：这是 TLS 证书固定，和 APK 签名校验是两件事；固定失效只影响抓包，不影响解密本地数据。

### 决策：看到 X → 下一步做什么

- 看到可导出 keystore 文件 → 先 `keytool -list -v` 用空口令/`android`/包名试，失败再上 `john` 的 `keystore2john` 离线爆破。
- 看到 AndroidKeyStore + 认证绑定 → 放弃导出，改用 Frida hook `Cipher.doFinal`/`Cipher.update` 在**调用点**截获明文与 IV，或 hook 密钥派生函数直接拿明文 key。
- 看到固定 IV 的 GCM → 收集 ≥2 组 `(iv, ct, tag)`，先确认 IV 是否真复用，再决定用 forbidden attack 还是直接猜明文异或。
- 看到固定 IV 的 CBC → 先试字节翻转改明文，再看解密失败是否有可区分错误（padding oracle）。
- 看到硬编码 key 在 dex → `jadx` 搜 `SecretKeySpec`、`IvParameterSpec`、`GCMParameterSpec`，顺着构造参数回溯常量。
- 看到 key 疑似在 so → `strings -n 8 libx.so`，再 `objdump -s -j .rodata`，最后 Ghidra 交叉引用 `AES_set_encrypt_key`/`EVP_EncryptInit_ex`。
- 看到只有密文和算法没有 key → 回查 `allowBackup`、`shared_prefs`、`databases`、`assets` 里是否有 base64 密钥或 keystore 口令。

### 补测清单（按序执行，命中即止）

1. `apktool d -s app.apk` 后 `find . -iname "*.jks" -o -iname "*.bks" -o -iname "*.p12" -o -iname "*.keystore"`：先把密钥库文件捞全。
2. `xxd -l 16 <file>`：按魔数判定格式，避免用错 `-storetype`。
3. `jadx -d out app.apk` 后 `grep -rn "SecretKeySpec\|AndroidKeyStore\|GCMParameterSpec" out/sources`：定位加解密入口。
4. `strings -n 6 classes*.dex | grep -iE "^[A-Za-z0-9+/]{16,44}=?$"`：捞可疑 base64 常量。
5. `unzip -l app.apk` 看 `lib/` 与 `assets/`，对每个 `.so` 跑 `strings | grep -i aes`。
6. `adb shell run-as <pkg> ls -l shared_prefs files databases`：debuggable 应用直接看运行时落盘的密钥材料。

## 核心知识点

### 1. 四种密钥库格式的识别与打开方式

- **JKS**：Oracle 私有格式，文件头 `FE ED FE ED`，版本 2；口令用 SHA-1 校验，`keytool -list -v -keystore x.jks -storepass <pwd>` 直接读。
- **BKS**：BouncyCastle 格式，文件以 4 字节版本号（1 或 2）开头，无固定魔数；必须带 `-provider org.bouncycastle.jce.provider.BouncyCastleProvider -providerpath bcprov-*.jar` 才能打开。
- **PKCS12**：DER 编码，头 `30 82`，Java 9 起 `keytool` 的默认类型；`openssl pkcs12 -in x.p12 -nodes -info` 可导出私钥与证书链。
- **AndroidKeyStore**：没有对应文件，密钥材料在 TEE/StrongBox 或内核 keyring 中；它只是 `java.security.KeyStore` 的一个 Provider 实现，别名映射到硬件槽位。
- 判断口令是否正确的唯一可靠信号是 `keytool` 的退出码与 `Keystore was tampered with, or password was incorrect` 报错，不要凭文件大小猜。
- JKS 的 `storepass` 与 `keypass` 可以不同；PKCS12 通常合并为一个口令，`-destkeypass` 在转换时被忽略。
- `keytool -importkeystore -srckeystore a.jks -destkeystore a.p12 -deststoretype PKCS12` 是最常用的格式转换，转换后可被 `openssl` 直接消费。
- Android 默认 debug keystore 位于 `~/.android/debug.keystore`，别名 `androiddebugkey`，storepass/keypass 均为 `android`，有效期约 30 年。

| 格式 | 文件头特征 | 打开命令 | 典型口令来源 |
| --- | --- | --- | --- |
| JKS | `FE ED FE ED` | `keytool -list -v -keystore x.jks` | BuildConfig、strings.xml |
| BKS | 4 字节版本号 1/2 | `keytool -storetype BKS -provider ...` | 硬编码常量 |
| PKCS12 | `30 82` | `openssl pkcs12 -in x.p12 -nodes` | 空口令或包名 |
| AndroidKeyStore | 无文件 | 仅能通过 App 进程访问 | 不可导出 |

### 2. AndroidKeyStore Provider 与 TEE/StrongBox 边界

- `KeyStore.getInstance("AndroidKeyStore").load(null)` 后，`getKey(alias, null)` 能拿到 `PrivateKey`/`SecretKey` 句柄，但 `getEncoded()` 返回 **null**，这是「不可导出」的直接判据。
- 密钥生成必须走 `KeyGenerator.getInstance(alg, "AndroidKeyStore")` + `KeyGenParameterSpec`，普通 `SecretKeySpec` 无法导入到 AndroidKeyStore。
- `KeyInfo.isInsideSecureHardware()` 判断密钥是否在安全硬件内；API 31+ 用 `getSecurityLevel()` 返回 `SECURITY_LEVEL_STRONGBOX`/`SECURITY_LEVEL_TRUSTED_ENVIRONMENT`/`SECURITY_LEVEL_SOFTWARE`。
- StrongBox 是独立安全芯片，`setIsStrongBoxBacked(true)` 要求 API 28+ 且设备声明 `FEATURE_STRONGBOX_KEYSTORE`，不可用时抛 `StrongBoxUnavailableException`，很多实现会静默回退 TEE。
- 软件级 AndroidKeyStore（无 TEE 的模拟器）仍能工作，但 `isInsideSecureHardware()` 为 false，此时密钥可能落在 `/data/misc/keystore` 的 blob 里，root 后有机会提取。
- 密钥 blob 由 `keystore` 守护进程管理，格式随版本变化（早期是 PEM + 加密 blob，Android 7 后是 keymaster/keymint HAL 绑定），不要指望跨版本通用脚本。
- 「不可导出」不等于「不可用」：攻击者可在同进程内调用 `Cipher.init` 让密钥干活，因此 CTF 的正解通常是 hook 调用点而非提取密钥。
- 卸载应用会删除其 AndroidKeyStore 条目，重装后别名失效；题目若要求「保留密钥」，说明密钥不在 AndroidKeyStore 里。

### 3. setUserAuthenticationRequired 与锁屏状态

- `setUserAuthenticationRequired(true)` 让密钥绑定用户认证，未认证时 `Cipher.init` 抛 `UserNotAuthenticatedException`。
- `setUserAuthenticationValidityDurationSeconds(n)`：n>0 表示认证后 n 秒内可用（时间绑定）；n=-1 表示每次使用都要认证（需 `CryptoObject` 配合 `BiometricPrompt`）。
- API 30+ 用 `setUserAuthenticationParameters(timeout, allowedAuthenticators)` 替代旧方法，`timeout=0` 等价每次认证。
- `setInvalidatedByBiometricEnrollment(true)`（默认）让新增指纹使密钥永久失效；`setUserAuthenticationValidWhileOnBody` 与 `setUnlockedDeviceRequired` 是另外两个独立开关。
- 锁屏类型为「无」（`KeyguardManager.isDeviceSecure()` 返回 false）时，认证绑定密钥直接不可用，`KeyPermanentlyInvalidatedException` 或 `UserNotAuthenticatedException` 都可能出现。
- 认证绑定密钥在 `adb shell` 场景下几乎不可用：shell 不是应用进程，无法参与 `BiometricPrompt`，只能靠设备已解锁的时间窗口。
- 常见错误是「用 `setUserAuthenticationRequired(true)` 却忘了 `setInvalidatedByBiometricEnrollment(false)`」，导致导出的测试密钥在 CI 上批量失效。

```kotlin
val spec = KeyGenParameterSpec.Builder(ALIAS,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setKeySize(256)
    .setUserAuthenticationRequired(true)
    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    .build()
```

### 4. AES-GCM 的 IV 复用与密钥误用

- GCM 的 IV（nonce）对同一密钥**必须唯一**；96 位 IV 是推荐长度，其他长度会走 GHASH 派生，性能与安全性都更差。
- IV 复用会同时破坏机密性与完整性：两组密文异或可消去密钥流，且能恢复 GHASH 子密钥 H，进而伪造任意 `(iv, ct, tag)`（forbidden attack）。
- 密钥流复用是立即可用的攻击：`P1 xor P2 = C1 xor C2`，只要知道其中一个明文（如固定 JSON 前缀 `{"user":"`）就能还原另一个。
- AndroidKeyStore 生成 GCM 密钥时，`setRandomizedEncryptionRequired(true)` 是**默认值**，此时调用方不得传 IV，否则抛 `InvalidAlgorithmParameterException: Caller-provided IV not permitted`，密文格式为 `iv || ct || tag`。
- `setRandomizedEncryptionRequired(false)` 才允许调用方提供 IV，这也正是题目里出现固定 IV 的前提，看到它基本可以确定是「故意留的洞」。
- 软件实现常见错误：`new IvParameterSpec(key.getBytes())` 把密钥当 IV、`new SecureRandom()` 未播种导致同进程多次加密 IV 相同、`Random` 替代 `SecureRandom`。
- CBC 模式的固定 IV 只泄露「相同明文前缀」这一信息，需要配合 padding oracle 或字节翻转才有利用价值，不要和 GCM 的 IV 复用混为一谈。
- 认证标签长度默认 128 位，`GCMParameterSpec(128, iv)`；把 tag 截断到 32 位会显著降低伪造难度。

| 误用 | 可观测特征 | 攻击后果 |
| --- | --- | --- |
| 固定 IV + GCM | 多组密文前 12 字节相同 | 密钥流复用、可伪造 tag |
| 密钥当 IV | IV 与 key 字节一致 | 同上，且暴露密钥长度 |
| CBC 固定 IV | 首块密文相同 | 仅泄露前缀相等性 |
| tag 截断 | 密文尾部仅 4 字节 | 伪造成本降到 2^32 |

```python
# 依赖：pip install cryptography。已知 AES-GCM 固定 nonce 的两组密文，异或还原明文
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = bytes.fromhex("00112233445566778899aabbccddeeff" * 2)
nonce = bytes(12)  # 全零 IV：典型误用
a = AESGCM(key).decrypt(nonce, ct1, None)
b = AESGCM(key).decrypt(nonce, ct2, None)
print(bytes(x ^ y for x, y in zip(a, b)).hex())
```

### 5. 硬编码密钥的提取路径

- **dex 常量**：`jadx` 搜 `SecretKeySpec`、`IvParameterSpec`、`Base64.decode`，再回溯参数来源；混淆后仍能从 `const-string` 指令里恢复。
- **字符串拼接**：密钥常被拆成 `"a1b2" + "c3d4" + ...` 或 `StringBuilder` 逐段 append，`jadx` 的常量折叠不一定还原，需要看 smali 的 `const-string` 序列。
- **Base64/Hex 双重编码**：`strings` 抓 16–44 字符的高熵串，逐个 `base64 -d` 看长度是否 16/24/32。
- **资源文件**：`res/raw/`、`assets/` 里的 `.dat`、`.bin` 可能是加密后的密钥，需要先跑一遍 XOR 单字节爆破（`key = data ^ 0x??`）。
- **native 层**：`strings libx.so` 只对明文字符串有效，二进制密钥要用 `objdump -s -j .rodata` 或 `aeskeyfind` 扫描 16/32 字节高熵块（AES 密钥调度留下的 Rcon 序列是强特征）。
- **JNI 调用链**：Java 侧 `nativeDecrypt(byte[] data)` → native 侧 `AES_set_decrypt_key`，在 Ghidra 里交叉引用该符号即可定位密钥常量地址。
- **运行时提取**：Frida hook `SecretKeySpec.$init` 或 `javax.crypto.spec.SecretKeySpec` 构造，直接打印 `getEncoded()`，比静态找快得多。
- **密钥派生**：若代码里只有口令没有密钥，找 `PBKDF2WithHmacSHA1`/`SecretKeyFactory` 的 `salt` 与迭代次数，二者通常也硬编码在同一处。

### 6. allowBackup、证书固定与签名校验的关系

- `android:allowBackup="true"`（默认 true）允许 `adb backup` 与云备份带走应用数据；密钥常以 base64 存在 `shared_prefs/*.xml`，备份文件是 zlib 压缩的 tar，解包即得。
- `adb backup -f app.ab -apk <pkg>` 生成的 `.ab` 头是 `ANDROID BACKUP\n1\n1\nnone\n`，之后才是 zlib 流；Android 12+ 对非 debuggable 应用限制明显，需实测。
- `fullBackupContent` 规则可排除文件，看到 `android:fullBackupContent="@xml/backup_rules"` 就要读规则，确认目标文件是否被排除。
- 证书固定（`network_security_config` 的 `<pin-set>` 或 OkHttp `CertificatePinner`）只影响 TLS 校验，与「密钥能否导出」「APK 是否被重打包」完全无关。
- APK 签名校验保护的是**完整性**：重打包后 v1/v2/v3 签名改变，代码里比对 `PackageInfo.signatures` 就会失败；它不保护本地密文的密钥。
- 签名校验的现代写法是 `GET_SIGNING_CERTIFICATES` + `SigningInfo.getApkContentsSigners()`（API 28+），旧写法 `GET_SIGNATURES` 已废弃但仍常见。
- 绕过签名校验的常规手段是 hook `PackageManager.getPackageInfo` 返回原签名，或直接 patch 比较函数的返回值；这条路和证书固定是两条独立的绕过线。
- `android:debuggable="true"` 时 `run-as` 可直接读 `shared_prefs` 与 `databases`，密钥材料根本不用走备份；只有非 debuggable 且 `allowBackup` 为真时，备份才是唯一数据出口。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 密码学/格式层（GCM 的 nonce 唯一性、JKS/PKCS12 的编码与魔数）｜L2 实现/库层（AndroidKeyStore Provider、`KeyGenParameterSpec`、`Cipher`、`keytool` 的版本行为）｜L3 环境层（TEE/StrongBox、keystore2、`allowBackup`、APK 签名校验写法）｜L4 题型层（给密钥库爆破口令，还是给密文让你 hook 解密）。
- **L1｜GCM 的 IV 唯一性**：仍然成立。NIST SP 800-38D 要求同一密钥下 nonce 不得复用，复用会同时破坏机密性与完整性（可恢复 GHASH 子密钥并伪造 tag）；这条是密码学性质，不随 Android 版本变化，变的是「实现有没有给你固定 nonce」。
- **L1｜JKS/PKCS12 格式识别**：仍然成立。JKS 头是 `FE ED FE ED`、口令用 SHA-1 校验，PKCS12 是 `30 82` 开头的 DER；JDK 17/21（2021/2023）仍能读 JKS，但 Java 9 起 `keytool` 默认生成 PKCS12，所以 2023 年后新导出的 `.p12` 更多，`-storetype` 用错是最常见的开局错误。
- **L2｜AndroidKeyStore 的不可导出性**：仍然成立。`getKey(alias, null)` 拿到的是句柄，`getEncoded()` 返回 null；API 31（Android 12）起用 `getSecurityLevel()` 区分 StrongBox/TEE/软件，`isInsideSecureHardware()` 仍可用；判据不变，路线就必须从「提取密钥」转到「hook `Cipher.doFinal` 截明文」。
- **L2｜认证绑定的 API 演进**：窗口收窄。`setUserAuthenticationValidityDurationSeconds` 自 API 30（Android 11）起被 `setUserAuthenticationParameters(timeout, allowedAuthenticators)` 取代，`timeout=0` 等价每次认证；`setInvalidatedByBiometricEnrollment` 默认 true，新录入指纹会让密钥永久失效，这解释了「重启后解不开」的题为什么必然不走这条路。
- **L2｜`setRandomizedEncryptionRequired` 的默认值**：仍然成立。AndroidKeyStore 生成的 GCM 密钥默认要求随机 IV，调用方自行传 IV 会抛 `InvalidAlgorithmParameterException: Caller-provided IV not permitted`；题目里出现固定 IV，基本等价于代码显式关掉了这个开关，是「故意留洞」的强信号。
- **L2｜APK 签名校验的现代写法**：窗口收窄。`GET_SIGNATURES` 已废弃，API 28（Android 9）起推荐 `GET_SIGNING_CERTIFICATES` 配合 `SigningInfo.getApkContentsSigners()`；2023 年后新包若只用旧 API 比对，改包后可能拿到空数组而不是旧签名，绕过脚本要按目标写法分支处理。
- **L3｜备份与 `allowBackup`**：窗口收窄。`allowBackup` 默认仍为 true，但 Android 12（API 31）起 `adb backup` 对 targetSdk ≥ 31 的非 debuggable 应用限制明显，云备份与 D2D 迁移才是主通道；题目若只给 APK，先看 `targetSdk` 再决定要不要走备份，别默认 `adb backup` 一定出数据。
- **L3｜keystore2 与 keymint HAL**：条件可用。Android 12 起密钥服务换成 keystore2 + KeyMint，`/data/misc/keystore` 的 blob 形态随版本变化，跨版本通用脚本不可移植；无 TEE 的模拟器上 `isInsideSecureHardware()` 为 false，blob 仍有机会提取，这才是软件实现与硬件实现的真实分界。
- **L3｜证书固定与签名校验是两条线**：仍然成立。`<pin-set>` 只影响 TLS 校验，APK 签名校验保护的是完整性，两者互不替代；2023 年后常见误判是「以为绕过了 pin 就能改包」，实际重打包后仍被 `getPackageInfo` 拦下，反之亦然。
- **L4｜题型重心**：条件可用。给 `.jks` 让你爆破口令（`keystore2john` + `john`、`pyjks`）仍是高频；2023 年后「AndroidKeyStore + 固定 IV 的 GCM」组合题增多，考的是 hook 与 forbidden attack 而不是静态提取，先判「密钥在不在 TEE」能省掉一半弯路。
- **验证**：`xxd -l 16 app.jks` 确认魔数，`keytool -list -v -keystore app.jks -storepass <pwd>` 能列出别名与指纹，`apksigner verify --print-certs app.apk` 对比包内证书；解出的明文以 `{`/`flag{` 开头、且 Python 与 openssl 两条路径结果一致，才算 key/iv/模式同时正确。

## 攻击链与解题流程

### Step 1：定位密钥载体

**目的**：先确定密钥是「文件」「dex 常量」「so 常量」还是「不可导出句柄」，四种载体的后续路径完全不同，选错会白耗时间。  
**命令**：

```bash
apktool d -s app.apk -o apk_out
find apk_out -iname "*.jks" -o -iname "*.bks" -o -iname "*.p12" -o -iname "*.keystore"
jadx -d jadx_out app.apk && grep -rn "SecretKeySpec\|AndroidKeyStore\|GCMParameterSpec" jadx_out/sources | head -30
```

**失败分支**：`jadx` 因加固失败时，用 `strings classes*.dex | grep -iE "SecretKeySpec|AES/"` 兜底；APK 里没有任何密钥文件但有密文，转 Step 5 的运行时提取。

### Step 2：判断可导出性

**目的**：区分「能拿到密钥字节」和「只能让密钥干活」，避免在 AndroidKeyStore 上徒劳地找 blob。  
**命令**：

```bash
grep -rn "AndroidKeyStore" jadx_out/sources | head
xxd -l 32 apk_out/assets/*.bks 2>/dev/null
adb shell run-as com.t.app ls -l files shared_prefs databases
```

**失败分支**：`getEncoded()` 返回 null 或代码里出现 `KeyInfo.isInsideSecureHardware()`，说明密钥在 TEE，立刻转 hook 路线（Step 5）；反之有文件就进 Step 3。

### Step 3：抽取密钥材料

**目的**：把不可读的密钥库变成可用的 key 字节，或把 dex/so 里的常量还原成完整密钥。  
**命令**：

```bash
keytool -list -v -keystore app.bks -storetype BKS \
  -provider org.bouncycastle.jce.provider.BouncyCastleProvider \
  -providerpath bcprov-jdk18on.jar -storepass android
openssl pkcs12 -in cert.p12 -nodes -passin pass: -out all.pem
python3 -c "import base64,sys;print(base64.b64decode(sys.argv[1]).hex())" "QUJDREVGR0hJSktMTU5PUA=="
```

**失败分支**：`keytool` 报口令错误时，用 `keystore2john` 产出 hash 后 `john --wordlist=rockyou.txt`；BKS 缺 provider 时下载 `bcprov` 对应 JDK 版本，或用 `pyjks` 直接解析 JKS/PKCS12。

### Step 4：用密钥解开目标密文

**目的**：把 key 落到 flag 上，先确认算法/模式/padding/IV 来源四要素，再写解密脚本，而不是逐个组合盲试。  
**命令**：

```bash
openssl enc -d -aes-256-cbc -K <hex_key> -iv <hex_iv> -in cipher.bin -out plain.bin
python3 - <<'PY'
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key, nonce, ct = bytes.fromhex("..."), bytes.fromhex("..."), bytes.fromhex("...")
print(AESGCM(key).decrypt(nonce, ct, None))
PY
```

**失败分支**：`bad decrypt` 说明 padding 或 IV 不对，按 CBC→GCM→CTR 顺序换模式；GCM 报 `InvalidTag` 时先确认密文是否含 `iv||tag` 前缀，再确认 AAD 是否为空。

### Step 5：不可导出场景的运行时截获

**目的**：当密钥在 TEE 或 native 层无法静态提取时，改为在「密钥被使用的瞬间」截获明文、IV 或中间密钥。  
**命令**：

```bash
frida -U -f com.t.app -l hook_cipher.js --no-pause
# hook_cipher.js 内 hook javax.crypto.Cipher.doFinal 与 SecretKeySpec.$init
adb shell run-as com.t.app cat shared_prefs/keys.xml
adb backup -f app.ab -apk com.t.app && python3 ab2tar.py app.ab
```

**失败分支**：hook 不到（应用有反调试/检测 Frida）时改 `objection -g com.t.app explore` 的 `android hooking watch class`；进程被保护无法 attach 时，退到「内存 dump + aeskeyfind」在 `/proc/<pid>/mem` 或 hprof 里扫密钥。

## 常见变体与绕过

- **密钥分段拼接**：`"a1b2"+"c3d4"+...` 被拆成多个 `const-string`；判据是 `jadx` 里看到 `StringBuilder.append` 链且每段长度是 4/8 的倍数。
- **Base64 套 XOR**：常量先 base64 再逐字节 XOR 0x5A；判据是解码后长度对但熵异常，用单字节 XOR 爆破看是否出现 `AES` 或可打印 JSON。
- **so 内联密钥**：`strings` 抓不到因为密钥在 `.rodata` 二进制块；判据是 `objdump -s -j .rodata` 有连续 16/32 字节高熵且被 `AES_set_encrypt_key` 引用。
- **PBKDF2 固定 salt**：代码里只有口令，salt 与迭代次数硬编码；判据是 `grep -i "pbkdf2\|SecretKeyFactory"` 命中且 salt 是常量数组。
- **GCM nonce 复用**：同一密钥下多组密文前缀相同；判据是 `xxd` 比对两组密文前 12 字节完全一致。
- **CBC 固定 IV + padding oracle**：解密失败返回不同错误码/长度；判据是翻转最后一字节后响应从 `padding error` 变成 `invalid utf8`。
- **AndroidKeyStore 随机 IV**：默认 `setRandomizedEncryptionRequired(true)`，密文自带 IV；判据是同一明文两次加密结果长度相同但内容全变，此时不能打 IV 复用，只能 hook。
- **StrongBox 回退**：`setIsStrongBoxBacked(true)` 在模拟器上抛异常后代码 catch 并重建普通密钥；判据是日志里出现 `StrongBoxUnavailableException`。
- **备份提取**：`allowBackup=true` 且目标密钥存 prefs；判据是 `adb backup` 产物解包后 `shared_prefs` 出现 base64 串。
- **证书固定误判**：把 pin-set 当成密钥保护；判据是删除 pin 后仍无法解密本地文件，说明两者无关。
- **签名校验与重打包**：改 manifest 后签名变化触发校验；判据是启动即退出且 logcat 有 `signature mismatch`，用 hook `getPackageInfo` 绕过。
- **密钥在 assets 压缩包**：`assets/secret.zip` 里放 keystore；判据是 `unzip -l` 看到 `.jks` 条目而 `find` 没找到，需先解包再扫。

## 工具与脚本模板

- `keytool -list -v -keystore <f> -storepass <p>`：读 JKS/PKCS12 条目、别名、证书链与有效期。
- `keytool -importkeystore -srckeystore a.jks -destkeystore a.p12 -deststoretype PKCS12`：格式转换，转完可直接给 openssl 用。
- `openssl pkcs12 -in x.p12 -nodes -info`：导出私钥与证书，`-nodes` 表示不加密私钥。
- `openssl enc -d -aes-256-cbc -K <hex> -iv <hex> -in c -out p`：命令行快速试解密，`-K` 是大写十六进制密钥。
- `jadx -d out app.apk`：反编译到 Java，搜 `SecretKeySpec`/`Cipher.getInstance`/`Base64.decode`。
- `apktool d -s app.apk`：保留 dex，便于读 `res/xml`、`assets`、`AndroidManifest.xml`。
- `strings -n 6 libx.so` 与 `objdump -s -j .rodata libx.so`：native 常量两级排查。
- `xxd -l 32 <file>`：看文件头判格式，避免 `-storetype` 用错。
- `frida -U -f <pkg> -l hook_cipher.js`：hook `Cipher.doFinal`/`SecretKeySpec.$init`，运行时拿明文与 key。
- `objection -g <pkg> explore`：`android hooking watch class javax.crypto.spec.SecretKeySpec` 免写脚本。
- `apksigner verify --print-certs app.apk`：看 v1/v2/v3 签名与证书指纹，判断是否被重打包。
- `adb backup -f app.ab -apk <pkg>`：导出应用数据，配合 `.ab` 解包脚本拿 prefs/databases。

```python
# 依赖：pip install pyjks cryptography。JKS 口令爆破 + 条目导出（CTF 常用最小闭环）
import jks, itertools, string

def try_open(path, words):
    for w in words:
        try:
            ks = jks.KeyStore.load(path, w)
            return w, ks
        except Exception:
            continue
    return None, None

cands = ["android", "changeit", "password", "", "123456"]
pwd, ks = try_open("app.jks", cands)
if pwd is not None:
    print("password =", repr(pwd))
    for alias, e in ks.private_keys.items():
        print("alias:", alias, "alg:", e.algorithm, "cert:", len(e.cert_chain))
        print("key_hex:", e.pkey_pkcs8.hex()[:64], "...")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `keytool` 报 `Keystore was tampered with` | 口令错或 `-storetype` 与文件实际格式不符 | 先 `xxd -l 8` 看魔数，再决定 JKS/BKS/PKCS12 |
| BKS 打开报 `NoSuchProviderException` | 缺 BouncyCastle provider | 加 `-providerpath bcprov-*.jar`，或用 `pyjks` 解析 |
| `getEncoded()` 返回 null | 密钥在 AndroidKeyStore（TEE/StrongBox） | 放弃提取，改 hook `Cipher` 调用点 |
| `Cipher.init` 抛 `UserNotAuthenticatedException` | 密钥绑定用户认证且当前未认证 | 解锁设备后重试，或 hook 认证回调；改测「认证后时间窗口」 |
| GCM 解密 `InvalidTag` | IV/AAD/tag 长度任一不对，或密文含 `iv||ct` 前缀 | 打印密文长度，按 `len = 12 + n + 16` 反推切分点 |
| `bad decrypt`（CBC） | padding 错或 key/iv 长度不符 | 换 `-nopad` 看原始块，确认 key 是 16/24/32 字节 |
| 重打包后启动闪退 | 签名校验（`GET_SIGNATURES`）失败 | hook `getPackageInfo` 或 patch 比较函数，与证书固定无关 |

- 验证：`keytool -list` 能列出别名且 `-v` 打印的证书指纹与 APK 内置证书一致，才算打开了正确的 keystore。
- 验证：解密结果以 `{`、`FLAG{`、`flag{` 或可打印 JSON 开头，才算 key/iv/模式三者同时正确。
- 验证：同一密文用 Python 与 openssl 两条路径得到相同明文，才算排除工具参数差异。
- 验证：hook 到的 `key.getEncoded()` 长度与 `Cipher` 的 `getBlockSize()`/密钥长度声明匹配（16/24/32），才算抓到真密钥。
- 验证：`KeyInfo.isInsideSecureHardware()` 返回 true 时才可判定「必须 hook」，否则软件实现可能仍有 blob 可提取。
- 验证：`adb backup` 产物的 `.ab` 头为 `ANDROID BACKUP` 且解包后能看到 `shared_prefs`，才算备份链路可用。

## 进阶方向

- 对 AndroidKeyStore 的 keymaster/keymint blob 做跨版本对比（Android 9/11/14），确认 `/data/misc/keystore` 的存储形态与可提取性差异。
- 复现 GCM forbidden attack：用两组同 nonce 密文恢复 GHASH 子密钥 H，再伪造第三条消息的 tag，量化所需样本数与计算量。
- 研究 `setRandomizedEncryptionRequired(false)` 在真实应用中的出现率与 IV 生成方式，统计「固定 IV」与「IV 存于密文头」两种实现的比例。
- 在模拟器（无 TEE）与真机（有 TEE）上分别跑同一份 AndroidKeyStore 代码，对比 `getSecurityLevel()` 与 `getEncoded()` 行为，形成判定表。
- 分析 `aeskeyfind` 类工具在 `libcrypto` 静态链接 so 上的召回率，构造已知密钥的对照样本测误报。
- 测试 `setUnlockedDeviceRequired(true)` 在锁屏状态下的实际拒绝行为，确认它与 `setUserAuthenticationRequired` 的叠加语义。
- 把签名校验绕过与证书固定绕过做成两套独立 checklist，用同一 APK 分别验证「重打包可跑」与「抓包可通」是否互不影响。

## 参考来源

- Android Developers：Android Keystore 系统（密钥生成、硬件支持、认证绑定），https://developer.android.com/privacy-and-security/keystore （访问于 2026-12-13）
- Android Developers：`KeyGenParameterSpec` API 参考（setUserAuthenticationRequired/StrongBox），https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec （访问于 2026-12-13）
- Android Developers：`KeyInfo` API 参考（isInsideSecureHardware/getSecurityLevel），https://developer.android.com/reference/android/security/keystore/KeyInfo （访问于 2026-12-13）
- Android Developers：`Cipher` 与 `GCMParameterSpec` 参考（GCM 参数与 IV 规则），https://developer.android.com/reference/javax/crypto/Cipher （访问于 2026-12-13）
- Android Developers：`android:allowBackup` 与自动备份规则，https://developer.android.com/guide/topics/data/autobackup （访问于 2026-12-13）
- Android Developers：网络安全配置（`<pin-set>` 证书固定），https://developer.android.com/privacy-and-security/security-config （访问于 2026-12-13）
- NIST SP 800-38D：Galois/Counter Mode (GCM) 与 GMAC 规范（IV 唯一性要求），https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf （访问于 2026-12-13）
- Oracle：`keytool` 命令参考（JKS/PKCS12 与 provider 参数），https://docs.oracle.com/en/java/javase/17/docs/specs/man/keytool.html （访问于 2026-12-13）
- OWASP MASTG：Android 密码学测试章节（密钥存储与加密误用），https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
