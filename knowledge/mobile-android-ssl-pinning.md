---
title: "CTF Mobile - Android 证书绑定与流量拦截绕过"
categories: ["mobile"]
topics:
  - "network_security_config 的 pin-set 与 trust-anchors"
  - "OkHttp CertificatePinner 与自定义 TrustManager"
  - "Frida 绕过脚本的 hook 定位点"
  - "APK 重打包改配置与重签名链路"
  - "Android 7+ 用户证书信任模型"
  - "双向认证客户端证书提取与分层排查"
signals:
  - "targetSdk≥24 的应用在代理下只出现 CONNECT 隧道或连接被 RST"
  - "logcat 出现 javax.net.ssl.SSLPeerUnverifiedException: Certificate pinning failure!"
  - "APK 内 res/xml 下的 network security config 含 <pin-set> 或 <trust-anchors>"
  - "libcronet.so / libssl.so 中存在 X509_verify_cert、SSL_CTX_set_cert_verify_callback 符号"
  - "把 Burp/mitmproxy CA 装到用户证书后 HTTPS 仍握手失败"
  - "TLS 握手出现 CertificateRequest，服务端要求客户端证书"
  - "代理日志里 WebView 请求成功而 OkHttp 请求失败，两套网络栈行为不一致"
load_when: "目标为 Android 应用、HTTPS 抓包失败或出现证书固定报错、需要判断 pinning 实现层级与绕过路线时加载本文"
---

# CTF Mobile - Android 证书绑定与流量拦截绕过

> **适用版本**：Android 7.0–15（API 24–35）、OkHttp 3.x/4.x、Conscrypt 2.x、Frida 16–17、apktool 2.9+
> **最后更新**：2026-12-13
> **覆盖**：配置级与代码级证书绑定、信任锚改写、Frida hook 定位、重打包重签名、mTLS 客户端证书、抓包分层排查
> **参考**：Android Network Security Configuration、OkHttp CertificatePinner、Frida JavaScript API、OWASP MASTG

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

先判断「抓不到包」发生在哪一层：TCP 不通、TLS 握手被拒、还是应用层主动校验。三者的绕过成本差一个数量级，不要一上来就写 Frida 脚本。

- 代理已设置但 App 请求全部超时、系统浏览器同域名正常 → 应用忽略系统代理（Cronet/QUIC/自建 socket），先做透明代理。
- mitmproxy 只记录到 `CONNECT host:443` 后连接被 RST → 客户端在握手阶段拒绝代理证书，属于信任链或 pinning 问题。
- logcat 出现 `javax.net.ssl.SSLPeerUnverifiedException: Certificate pinning failure!` → OkHttp `CertificatePinner` 生效，hook 点位已确定。
- logcat 出现 `Trust anchor for certification path not found` → 用户 CA 未被信任（targetSdk≥24 的默认行为），不是 pinning。
- APK 内 `res/xml/network_security_config.xml` 含 `<pin-set>` → 配置级 pinning，重打包改 XML 即可，优先于动态 hook。
- Manifest 中 `android:networkSecurityConfig` 指向的 XML 只有 `<trust-anchors>` 且没有 `user` → 纯信任问题，加一行 `src="user"` 即可。
- `jadx` 搜到 `CertificatePinner.Builder` 或空实现的 `X509TrustManager#checkServerTrusted` → 代码级校验，需要 Frida。
- `libcronet.so`/`libssl.so` 里有 `X509_verify_cert`、`SSL_CTX_set_cert_verify_callback` 引用 → native 层校验，Java hook 无效。
- 握手 ServerHello 后服务端发 `CertificateRequest`、客户端不回证书即 alert → 双向认证，需提取客户端 PKCS12。
- 同一 App 内 WebView 请求成功、OkHttp 请求失败 → 两套网络栈，pinning 只覆盖其中一套，需分别处理。

**决策表**

| 判据 | 下一步 |
| --- | --- |
| 有 network security config 且含 pin-set | 首选 apktool 改 XML 重打包，或 hook 配置解析 |
| 有 CertificatePinner | hook `okhttp3.CertificatePinner#check` 置空 |
| 自定义 TrustManager | hook `SSLContext#init` 或直接替换 `checkServerTrusted` |
| 原生层校验 | hook `SSL_CTX_set_cert_verify_callback`/`X509_verify_cert` 返回 1 |
| 双向认证 | 从 assets/Keystore 提取 p12，导入 Burp/mitmproxy |
| QUIC/HTTP3 | iptables 丢弃 UDP 443，强制回落到 TCP |
| 加固/动态加载 | 先 dump dex，再在内存中定位 pinning 类 |
| 重打包被签名校验拦住 | Frida hook `getPackageInfo` 返回原签名，或 patch 校验分支 |

**补测清单（按序执行，命中即止）**

1. `adb shell settings put global http_proxy 10.0.0.2:8080` 后访问 http 测试页，确认代理链路通。
2. 系统浏览器访问 https://example.com，确认代理 CA 已生效，排除「证书没装上」。
3. 安装用户 CA 后重试 App，仍失败则排除信任锚问题。
4. `apktool d` + `grep -rnE "pin-set|CertificatePinner|checkServerTrusted"` 定位校验层级。
5. `frida -U -f <pkg> -l unpinning.js --no-pause` spawn 注入，观察是否恢复明文。
6. 仍失败则 `tcpdump -i any -w t.pcap port 443`，确认是否有 TLS alert 或 QUIC 流量。

## 核心知识点

### 1. network_security_config 的信任锚与 pin-set

- 文件位置 `res/xml/network_security_config.xml`，由 `AndroidManifest.xml` 的 `<application android:networkSecurityConfig="@xml/net_sec">` 引用；未引用则不加载。
- 默认行为：`targetSdkVersion ≥ 24` 的应用只信任系统 CA（`/system/etc/security/cacerts`，Android 14+ 另有 `/apex/com.android.conscrypt/cacerts`），用户安装的 CA 不进入信任链。
- `<base-config>` 是全局默认，`<domain-config>` 按 `<domain includeSubdomains="true">` 覆盖；多条命中时最长前缀优先。
- `<trust-anchors>` 内 `<certificates src="system|user"/>` 决定信任来源；加入 `user` 是重打包最常见的改法。
- `<pin-set expiration="yyyy-MM-dd">` 内每个 `<pin digest="SHA-256">` 是 base64 编码的 SPKI 哈希，不是证书文件哈希，也不是整证书的 SHA-256。
- pin 集合语义是「任一命中即通过」：证书链上任意一张证书的 SPKI 匹配任一 pin 即可，因此实际部署常留 backup pin。
- `expiration` 到期后 pin 校验被跳过（fail-open），CTF 中可把系统时间调到该日期之后作为旁路判据。
- `<debug-overrides>` 只在 `android:debuggable="true"` 时生效，可单独给调试包放行 user CA；比重打包删 pin 更隐蔽。
- `cleartextTrafficPermitted="false"` 与 pinning 无关，但会让 HTTP 明文请求直接失败，排查时不要误判。
- Android 14 起系统证书由 Conscrypt APEX 提供，直接往 `/system/etc/security/cacerts` 写文件在部分机型不再生效。

```xml
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system"/>
      <certificates src="user"/>
    </trust-anchors>
  </base-config>
  <domain-config>
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2027-01-01">
      <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
      <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
    </pin-set>
  </domain-config>
</network-security-config>
```

```bash
# 计算目标站点的 SPKI pin，与 pin-set 中的 base64 对照
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

### 2. OkHttp CertificatePinner 与自定义 TrustManager

- `CertificatePinner` 通过 `OkHttpClient.Builder#certificatePinner` 注入，`check(host, chain)` 在握手后调用，失败抛 `SSLPeerUnverifiedException: Certificate pinning failure!`。
- pin 串格式 `sha256/<base64(spki)>`，由 `CertificatePinner.Builder#add(pattern, pin)` 添加；pattern 支持 `*.example.com`，只匹配一级。
- hook 优先级：`CertificatePinner#check(String, List)` > `OkHttpClient.Builder#certificatePinner` > `RealCall#getResponseWithInterceptorChain`。
- OkHttp 4.x 用 Kotlin 编写，方法签名仍是 `check(String, List<Certificate>)`，Frida overload 必须按参数列表精确匹配。
- 自定义 `X509TrustManager` 常把 `checkServerTrusted(X509Certificate[], String)` 写成空实现，hook 这两个方法比 hook `SSLContext` 更稳。
- 只 hook `checkServerTrusted` 不够：OkHttp 还会做 hostname 校验（`OkHostnameVerifier`），必要时同时 hook `javax.net.ssl.HostnameVerifier#verify`。
- 平台实现走 `com.android.org.conscrypt.TrustManagerImpl#checkTrusted`，Android 8/10/12 的 overload 参数不同，脚本要逐个 try。
- Cronet（`org.chromium.net`）不复用 OkHttp，pin 校验在 native，Java hook 无效，需 hook `SSL_CTX_set_cert_verify_callback`。
- WebView 信任走系统 `X509TrustManager`；`onReceivedSslError` 不调用 `handler.proceed()` 时会直接中断，这是「浏览器能开、App 不能」的常见原因。

| 实现 | 典型特征 | hook 点 |
| --- | --- | --- |
| CertificatePinner | 异常含 `Certificate pinning failure!` | `okhttp3.CertificatePinner#check` |
| 自定义 TrustManager | dex 中空 `checkServerTrusted` | 该类方法体 |
| 平台 Conscrypt | 无自定义类，栈里有 `TrustManagerImpl` | `TrustManagerImpl#checkTrusted` |
| Cronet | 依赖 `libcronet.so` | `X509_verify_cert` |
| 系统代理检测 | `Proxy.NO_PROXY` 或读 `http_proxy` | `java.net.ProxySelector#select` |

### 3. Frida 绕过脚本的三个 hook 定位点

- 定位点一：`SSLContext#init(KeyManager[], TrustManager[], SecureRandom)`——替换全局信任，覆盖所有 JSSE 实现。
- 定位点二：`X509TrustManager` 实现类的方法体——用 `Java.enumerateLoadedClassesSync()` 过滤 `TrustManager` 找自定义类。
- 定位点三：OkHttp `CertificatePinner#check`——只针对 pinning，误伤最小，应放在第一个脚本。
- native 定位点：`SSL_CTX_set_cert_verify_callback`、`X509_verify_cert`、`SSL_get_verify_result`，用 `Interceptor.attach` 改返回值。
- spawn 模式（`-f`）必须在 `Application.attachBaseContext` 之前注入；用 attach 模式时类可能已加载，静态初始化已完成，hook 会漏。
- 加固应用在 `JNI_OnLoad`/`init_array` 阶段装载校验，需要 `Interceptor.attach(Module.findExportByName(null, "android_dlopen_ext"))` 等待目标 so。
- 多脚本叠加顺序：通用 `SSLContext` → OkHttp pinner → native；顺序反了会被前一个 hook 覆盖。
- `Java.perform` 内异常会静默中断后续 hook，每个 hook 必须包 `try/catch` 并打印日志，否则出现「脚本跑了但没效果」。

```javascript
Java.perform(function () {
  function safe(name, fn) { try { fn(); } catch (e) { console.log('[-] ' + name + ': ' + e); } }

  safe('CertificatePinner', function () {
    var P = Java.use('okhttp3.CertificatePinner');
    P.check.overload('java.lang.String', 'java.util.List').implementation = function (h) {
      console.log('[+] pinner bypass host=' + h);
    };
  });

  safe('TrustManagerImpl', function () {
    var T = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    T.checkTrusted.overload('java.lang.String', 'java.util.List', 'java.util.List')
      .implementation = function () { return null; };
  });

  safe('HostnameVerifier', function () {
    var H = Java.use('javax.net.ssl.HostnameVerifier');
    H.verify.implementation = function () { return true; };
  });
});
```

### 4. APK 重打包改配置与重签名链路

- 固定流程：`apktool d` → 改 `res/xml/*.xml` → `apktool b` → `zipalign -p 4` → `apksigner sign`。
- `apktool` 反编译后 `network_security_config.xml` 是明文；若被混淆成 `res/xml/a.xml`，按 Manifest 中的引用名定位。
- 直接删 `<pin-set>` 最省事，但可能触发「配置被篡改」校验；更稳的是加 `<certificates src="user"/>` 并保留原 pin。
- 重打包破坏 v1/v2/v3 签名，必须重签；`apksigner` 生成 v2/v3，`jarsigner` 只做 v1，Android 7+ 优先校验 v2。
- 签名不一致导致安装失败（`INSTALL_FAILED_UPDATE_INCOMPATIBLE`），先 `adb uninstall` 原包再装。
- 应用内签名校验（`PackageManager#getPackageInfo(pkg, GET_SIGNATURES)` 比对）需 Frida hook 返回原签名，或 `objection patchapk` 自动处理。
- `apk-mitm` 一条命令完成解包、删 pin、注入 user CA、重签名，适合快速验证；失败时回退手工 apktool。
- 可顺手把 `android:debuggable` 改为 true，便于 `run-as` 与 JDWP，但会触发部分反调试逻辑。
- 改 so 或 dex 后必须重新 `zipalign`，否则 4 字节对齐失败会导致 `INSTALL_FAILED_INVALID_APK`。

```bash
apktool d -f -o app_dec app.apk
# 编辑 app_dec/res/xml/network_security_config.xml：删 <pin-set>，加 <certificates src="user"/>
apktool b app_dec -o app_unsigned.apk
zipalign -p -f 4 app_unsigned.apk app_aligned.apk
apksigner sign --ks ~/.android/debug.keystore --ks-pass pass:android \
  --out app_signed.apk app_aligned.apk
apksigner verify --print-certs app_signed.apk
```

### 5. 双向认证的客户端证书提取与导入

- 判据：抓包看到服务端发 `CertificateRequest`，或明文日志出现 `400 No required SSL certificate was sent`。
- 客户端证书常放 `assets/`（`.p12`/`.bks`/`.jks`/`.pfx`），也可能 base64 硬编码在 dex 字符串里。
- `KeyStore.getInstance("PKCS12")` 加载后 `getKey(alias, password)` 取私钥，密码多硬编码在附近代码。
- BKS 是 BouncyCastle 格式，`keytool` 不认，需要 bks provider 或 portecle；CTF 中优先找 p12。
- 导出后导入 Burp：`Settings → TLS → Client TLS certificates → Add`，填目标 host 与 p12 路径/密码。
- mitmproxy 用 `--client-cert client.pem`（证书+私钥合并 PEM）；合并命令 `cat cert.pem key.pem > client.pem`。
- 私钥在 AndroidKeyStore（TEE）内不可导出时，只能 hook `KeyManager#chooseClientAlias` 或私钥使用点，无法离线复制。
- 证书密码尝试顺序：空串、包名、`changeit`、`123456`、APK 内可见字符串。

```bash
openssl pkcs12 -in assets/client.p12 -nodes -passin pass:changeit -out client_plain.pem
openssl x509 -in client_plain.pem -noout -subject -issuer -dates
# Burp: Settings -> TLS -> Client TLS certificates -> Add (host:443, PKCS#12)
```

### 6. 分层排查：从 TCP 到 TLS 到应用层

- 第 0 层：设备与代理机互通（`adb shell ping`、`nc -vz`），排除网络隔离与 DNS。
- 第 1 层：代理是否被使用——`adb shell settings get global http_proxy`，以及 App 是否走 `OkHttp` 默认 `ProxySelector`。
- 第 2 层：握手是否发生——`tcpdump` 看 `ClientHello`/`ServerHello`/`Alert`；ServerHello 前的 RST 多为 SNI 或证书问题。
- 第 3 层：证书链是否被接受——`openssl s_client` 对比服务端链与 App 预期 pin。
- 第 4 层：应用层校验——pinning、自定义 `X509TrustManager`、native `SSL_CTX` 回调。
- 第 5 层：协议本身——QUIC/HTTP3（UDP 443）、WebSocket、gRPC 走不同栈，代理需单独配置。
- 反向验证：关掉代理直连，若成功说明问题在代理链路而非服务端。
- 落盘取证：`tcpdump -i any -s0 -w /sdcard/t.pcap port 443`，导出后 Wireshark 看握手细节。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（TLS 证书链与 SPKI pin 的比对语义）｜L2 实现/库层（OkHttp CertificatePinner、Conscrypt TrustManagerImpl、Cronet）｜L3 工具/环境层（network security config 默认值、系统 CA 存放位置、apktool/Frida 版本）｜L4 题型/出题层（配置级、代码级、native 级、mTLS 四种题面）；抓不到包时先定位层级，再决定重打包还是 hook，顺序反了会白写脚本。
- **L1｜SPKI pin 的比对语义**：仍然成立。pin 是证书链上任意一张证书公钥的 SHA-256 SPKI 再 base64，不是证书文件哈希，也不是叶子证书的整体摘要，一条链上「任一命中即通过」；HPKP 头部虽在 2018 年被 Chrome 弃用，但 Android 的 `<pin-set>` 与 OkHttp 各自独立实现这套逻辑，不随浏览器策略退场。
- **L2｜`<trust-anchors>` 与用户 CA**：仍然成立。targetSdk ≥24（Android 7.0，2016）起用户安装的 CA 默认不进信任链，这条到 Android 15/16 都没松；Android 14（API 34，2023-10）把系统 CA 迁进 Conscrypt APEX 的 cacerts 目录，往 `/system/etc/security/cacerts` 直接写文件在部分机型失效，改 XML 加 `src="user"` 仍是最省事的路线。
- **L2｜`<pin-set expiration>` 的 fail-open**：条件可用。过期后 pin 校验被跳过是 AOSP 的既定行为，把设备时间拨到 expiration 之后即可旁路；但 Android 14/15 上部分 ROM 加了时间回拨检测，改时间可能触发应用自检，优先用 `<debug-overrides>` 配 debuggable 构建，比重打包删 pin 更隐蔽。
- **L2｜OkHttp 的 `CertificatePinner#check`**：仍然成立。异常文案 `Certificate pinning failure!` 与 `sha256/<base64(spki)>` 的 pin 格式从 3.x 延到 5.x（5.5.0，2026-08）未变，方法签名仍是 `check(String, List<Certificate>)`，Frida 的 overload 写法可原样沿用；5.x 仍是 Kotlin 实现，注意按参数列表精确匹配而不是只写方法名。
- **L2｜Conscrypt `TrustManagerImpl#checkTrusted`**：窗口收窄。平台实现仍是 Java 层兜底 hook 点，但 overload 在 Android 8/10/12/14 上参数列表不同，脚本必须逐个 try；Android 14 起 Conscrypt 随 APEX 独立升级，同一 API level 的两台设备可能跑不同版本，结论要以设备实际 APEX 版本为准。
- **L2｜Cronet 与 native 校验**：条件可用。`libcronet.so` 里的 `X509_verify_cert`、`SSL_CTX_set_cert_verify_callback` 对 Java hook 免疫，必须下沉到 `Interceptor.attach`；Chromium 系网络栈默认优先 QUIC，抓包前先 `iptables -A OUTPUT -p udp --dport 443 -j DROP` 强制回落 TCP，否则 pcap 里只剩 UDP。
- **L3｜重打包链路 apktool + zipalign + apksigner**：仍然成立。`apktool d/b` → `zipalign -p 4` → `apksigner sign` 的顺序没变，Android 7+ 优先校验 v2/v3；但 Android 14 起对 targetSdk 低于 23 的包直接拒装，老题 APK 重签后可能装不上，先 `aapt2 dump badging` 看 targetSdk 再动手。
- **L3｜`apk-mitm` 一键去 pin**：窗口收窄。它把解包、删 pin、注入 user CA、重签串成一条命令，对 targetSdk 34+、split APK 和自定义签名校验的支持有限，且跟 Node 版本绑定；一键失败不等于「没有 pin」，回退手工 apktool 更可控。
- **L3｜Frida 17 与注入时机**：窗口收窄。解 pin 脚本本身不受影响，但 Frida 17（2025-05）把 bridge 拆包、部分 Module API 改名，老写法要换成 `Module.getGlobalExportByName`；spawn 模式仍是绕开 `ptrace` 反调试的唯一可靠时机，attach 到已运行进程时早期检测早已跑完。
- **L4｜题型组合化**：条件可用。2020–2022 的题多是「配置里写死 pin，删掉就出明文」，2023 年后更常见「Cronet + 代理自检 + 证书透明」的组合，光 hook `CertificatePinner` 不够；先按正文的分层排查表把 TCP、TLS、应用层三段切开，再决定改配置、hook 还是 patch native。
- **验证**：设好全局代理后跑 mitmproxy，能记录到完整 `GET /api/...` 请求行与响应体才算通，只看到 CONNECT 就是没解开；再 `openssl s_client -connect host:443` 取证书链，用 `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64` 算出 SPKI，与 APK 里的 pin 串逐字比对一致，才确认打的是同一个对象。

## 攻击链与解题流程

本链假设目标是拿到 App 与后端通信中的 flag/凭据；按依赖顺序推进，前一步不成立不要跳到下一步。

### Step 1 建立可复现的代理与抓包基线

**目的**：确认流量确实经过代理，把「网络不通」与「证书被拒」分开。
**命令**：
```bash
adb shell settings put global http_proxy 10.0.0.2:8080
mitmproxy -p 8080 --set confdir=~/.mitmproxy
adb shell am start -n com.target/.MainActivity
```
**失败分支**：App 忽略系统代理时改用透明代理 `iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 8080`（需 root）；无 root 设备用 VPNService 类抓包工具（PCAPdroid）替代。

### Step 2 定位校验所在的层级

**目的**：判定 pinning 在配置、Java 代码还是 native，决定后续用重打包还是 hook。
**命令**：
```bash
apktool d -f -o dec target.apk
grep -rn "pin-set\|trust-anchors" dec/res/xml/
jadx -d jadx_out target.apk && grep -rn "CertificatePinner\|checkServerTrusted" jadx_out/
readelf -sW dec/lib/arm64-v8a/libssl.so | grep -i "verify_cert\|cert_verify"
```
**失败分支**：加固或动态加载导致 jadx 只见壳时，用 `objection -g com.target explore` 的 `memory dump dex` 或 Frida dump 脚本拿到真实 dex 后再搜。

### Step 3 Frida 首轮绕过

**目的**：在不改包的前提下验证 pinning 是否为唯一障碍。
**命令**：
```bash
frida -U -f com.target -l unpinning.js --no-pause
objection -g com.target explore -s "android sslpinning disable"
```
**失败分支**：spawn 注入即崩溃 → 有反调试，先 hook `ptrace` 返回 0、过滤 `/proc/self/status` 的 `TracerPid`；注入成功但请求仍失败 → 校验在 native/Cronet，转 Step 4。

### Step 4 重打包或打补丁

**目的**：绕过 Frida 覆盖不到的配置级与 native 级校验。
**命令**：
```bash
apktool d -f -o dec target.apk
# 修改 dec/res/xml/network_security_config.xml，追加 <certificates src="user"/>
apktool b dec -o patched.apk && zipalign -p -f 4 patched.apk aligned.apk
apksigner sign --ks debug.keystore --out signed.apk aligned.apk && adb install -r signed.apk
```
**失败分支**：被签名校验拦截 → hook `getPackageInfo` 返回原签名；native 代码段 CRC 校验 → patch 校验函数返回 0，或 hook `memcmp` 让比较恒等。

### Step 5 验证并导出证据

**目的**：确认绕过稳定，采集请求/响应与 flag。
**命令**：
```bash
mitmproxy -p 8080 -w flow.mitm
tshark -r flow.pcap -Y "tls.handshake.type==11" -V | head -50
adb shell iptables -A OUTPUT -p udp --dport 443 -j DROP   # 强制 QUIC 回落
```
**失败分支**：部分请求仍失败 → `tcpdump` 确认是否 UDP 443 的 QUIC；双向认证失败 → 回 Step 2 提取客户端证书再重放。

## 常见变体与绕过

- **配置级 pin-set**：安全配置 XML 里直接固定 SPKI；判据是 APK 内 `res/xml` 含 `<pin-set>`，重打包删掉后立刻出明文。
- **代码级 CertificatePinner**：OkHttp Builder 内 hardcode pin；判据是异常文案含 `Certificate pinning failure!`，hook `check` 后恢复。
- **空实现自定义 TrustManager**：`checkServerTrusted` 为空，看似完全不校验；判据是该类反编译后方法体只有 `return`，此时失败来自 pinning 而非信任链。
- **native 回调校验**：`SSL_CTX_set_cert_verify_callback` 内自己比对公钥；判据是 Java 层 hook 全部无效但 `libssl` 有该符号。
- **Cronet/QUIC 网络栈**：Chromium 网络栈自带 pin，且优先 UDP；判据是 pcap 中大量 UDP 443，抓包工具看不到 HTTP。
- **双向认证 mTLS**：服务端要求客户端证书；判据是握手 `CertificateRequest` 或 400 报文，需要从 assets 提取 p12。
- **过期旁路（fail-open）**：pin-set 的 `expiration` 到期后不校验；判据是把设备时间调到该日期之后请求即成功。
- **debug-overrides 放行**：仅 debuggable 构建忽略 pin；判据是重打包开 `debuggable` 后无需改 pin 即可解密。
- **代理自检**：代码读 `System.getProperty("http.proxyHost")` 或 `Proxy.NO_PROXY` 主动拒绝代理；判据是设代理后 App 直接提示「网络异常」，关代理即恢复。
- **证书锁定叠加证书透明**：先校验证书链再比对 SPKI；判据是只替换叶子证书仍失败，必须同时 hook 两处。

## 工具与脚本模板

- `apktool d -f -o dec app.apk`：反编译资源，改 `res/xml` 安全配置后 `apktool b dec -o out.apk` 回编。
- `jadx -d out app.apk`：Java 反编译，搜 `CertificatePinner`、`TrustManager`、`pin`。
- `apksigner sign --ks ks.jks --out signed.apk in.apk`：重签 v2/v3；`apksigner verify --print-certs` 核对。
- `zipalign -p -f 4 in.apk out.apk`：4 字节对齐，重打包后必做。
- `keytool -list -v -keystore app.jks -storepass changeit`：枚举别名、算法、有效期。
- `openssl s_client -connect host:443 -showcerts`：导出服务端证书链，配合 SPKI 计算 pin。
- `openssl pkcs12 -in c.p12 -nodes`：导出客户端证书与私钥，供 Burp/mitmproxy 使用。
- `frida -U -f pkg -l unpinning.js --no-pause`：spawn 注入解 pin 脚本。
- `objection -g pkg explore -s "android sslpinning disable"`：现成的 pinning 绕过。
- `frida-ps -Uai`：列出已安装应用与运行进程，确认包名与 PID。
- `mitmproxy -p 8080 --mode transparent`：透明代理模式，应对忽略系统代理的 App。
- `adb shell settings put global http_proxy host:port`：设置/清理（`:0`）全局代理。
- `tcpdump -i any -s0 -w t.pcap port 443`：设备侧抓包，定位握手失败点。
- `apk-mitm app.apk`：自动删 pin、注入 user CA、重签名，一条命令出可安装包。

```python
# 从 APK 中批量找 pin 串与证书文件，依赖：python3、apk 解包目录
import base64, hashlib, pathlib, re

root = pathlib.Path("dec")
for p in root.rglob("*.xml"):
    text = p.read_text(errors="ignore")
    for m in re.finditer(r'<pin digest="SHA-256">([^<]+)</pin>', text):
        print("PIN", p, m.group(1))

for cert in list(root.rglob("*.p12")) + list(root.rglob("*.bks")) + list(root.rglob("*.jks")):
    print("CERT", cert, cert.stat().st_size)
    print("SHA-1", hashlib.sha1(cert.read_bytes()).hexdigest())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 装了用户证书仍报 trust anchor | targetSdk≥24 默认不信任用户 CA | 改 network security config 或装系统证书 |
| hook 了 TrustManager 仍失败 | pinning 在 OkHttp 层，未走 TrustManager | 追加 hook `CertificatePinner#check` |
| Frida 注入后进程秒退 | 反调试命中 TracerPid/27042 端口 | 先 hook `ptrace`，改 frida-server 端口与进程名 |
| 重打包安装报 UPDATE_INCOMPATIBLE | 新旧签名不一致 | `adb uninstall` 后重装 |
| 改完 XML 无效果 | Manifest 引用的是另一个 xml，或 debug-overrides 未生效 | 核对 `@xml` 名称并打开 debuggable |
| 抓到 CONNECT 但没有明文 | TLS 未解密，客户端拒绝了代理 CA | 回到信任锚/pinning 排查 |
| pcap 中只有 UDP 443 | QUIC，TCP 代理看不到 | 丢弃 UDP 443 强制回落 TCP |
| 脚本日志显示 hook 成功但请求仍失败 | 多网络栈（Cronet/WebView）未覆盖 | 按栈分别 hook，或下沉到 native 层 |

- 验证：`mitmproxy` 中出现完整 `GET /api/...` 请求行与响应体，才算抓包成功，而不是只看到 CONNECT。
- 验证：`jadx` 里的 pin 值与 `openssl s_client` 计算的 SPKI base64 完全一致，才算确认 pin 目标。
- 验证：hook 后 `logcat` 不再出现 `Certificate pinning failure`，且响应码为 200。
- 验证：重打包后 `apksigner verify --print-certs` 通过且 `adb install` 成功，才算签名链路正确。
- 验证：双向认证下服务端日志出现客户端证书 subject，才算 mTLS 真正通过，而不是仅握手不报错。

## 进阶方向

- 用 `frida-trace -U -f pkg -i "SSL_*"` 记录 native 调用序列，确认校验发生在哪一次 `SSL_CTX` 调用。
- 在 Android 14 真机上对比 `/system/etc/security/cacerts` 与 `/apex/com.android.conscrypt/cacerts`，验证 CA 写入是否生效。
- 逐个机型测试 `TrustManagerImpl#checkTrusted` 的 overload 差异（Android 8/10/12/14），形成兼容脚本矩阵。
- 用 `strace`/`simpleperf` 观察 `openat` 系统调用，定位 App 究竟读取了哪些证书文件。
- 编写 pin 自动提取工具：解包 + 正则 + `openssl` 计算，对比服务端真实 pin，输出可重放结论。
- 研究 `NetworkSecurityPolicy#isCleartextTrafficPermitted` 的反射调用点，判断是否存在二次校验。
- 验证 `expiration` 的 fail-open 行为：改系统时间到过期之后，观察请求是否放行。

## 参考来源

- Android Developers — Network security configuration：https://developer.android.com/privacy-and-security/security-config （访问于 2026-12-13）
- Android Developers — Security with network protocols：https://developer.android.com/training/articles/security-ssl （访问于 2026-12-13）
- OkHttp — CertificatePinner API：https://square.github.io/okhttp/4.x/okhttp/okhttp3/-certificate-pinner/ （访问于 2026-12-13）
- OkHttp — HTTPS 与证书锁定：https://square.github.io/okhttp/features/https/ （访问于 2026-12-13）
- Frida — JavaScript API（Interceptor/Java）：https://frida.re/docs/javascript-api/ （访问于 2026-12-13）
- HTTP Toolkit — frida-interception-and-unpinning：https://github.com/httptoolkit/frida-interception-and-unpinning （访问于 2026-12-13）
- mitmproxy — android-unpinning 脚本：https://github.com/mitmproxy/android-unpinning （访问于 2026-12-13）
- OWASP MASTG — Mobile Application Security Testing Guide：https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- apk-mitm — 自动去 pin 与重签名：https://github.com/shroudedcode/apk-mitm （访问于 2026-12-13）
