---
title: "CTF Mobile - Android 抓包：代理、VPN 与证书安装"
categories: ["mobile"]
topics:
  - "显式代理与 iptables 透明代理"
  - "用户 CA 与系统 CA 的信任锚差异"
  - "network_security_config 与证书绑定判定"
  - "VPNService 与 tcpdump 旁路抓包"
  - "QUIC/HTTP3 与 TLS 1.3 解密"
  - "双向认证与客户端证书提取"
signals:
  - "设置 Wi-Fi 代理后应用直接抛 SSLHandshakeException: Trust anchor for certification path not found"
  - "APK 内存在 res/xml/network_security_config.xml 且缺少 <certificates src=\"user\"/>"
  - "smali 中出现 Lokhttp3/CertificatePinner; 或自定义 X509TrustManager 实现"
  - "tcpdump 可见 UDP 443 报文但代理侧完全没有请求记录"
  - "dumpsys package 输出中出现 networkSecurityConfig= 与 flags=[ DEBUGGABLE ]"
  - "adb shell settings get global http_proxy 返回 null 但应用仍在联网"
  - "握手日志出现 SSLPeerUnverifiedException: Hostname ... not verified"
load_when: "目标为 Android 应用且需要还原 HTTPS 业务流量、判断是否存在证书绑定、或遇到 TLS 1.3/QUIC 抓包缺口时加载本文"
---

# CTF Mobile - Android 抓包：代理、VPN 与证书安装

> **适用版本**：Android 5.0–16（API 21–36），重点覆盖 API 24 起的用户 CA 不受信、API 34 的 CA 存储改动；mitmproxy 10.x–11.x、Burp Suite 2023–2025、Conscrypt 与 BoringSSL 各版本行为
> **最后更新**：2026-12-13
> **覆盖**：代理链路选型、系统/用户 CA 落盘位置、network_security_config 与 pin 判定、VPNService 与 tcpdump 旁路、QUIC/HTTP3 与 TLS 1.3 解密、mTLS 客户端证书提取
> **参考**：Android Network Security Configuration、mitmproxy 文档、RFC 8446/9114、OWASP MASTG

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

- 看到配置代理后应用立即断流并抛 `Trust anchor for certification path not found` → 判定为「设备不信任用户 CA」而非应用层 pin，Android 7.0（API 24）起这是默认行为。
- 看到 `SSLPeerUnverifiedException: Hostname xxx not verified` → 判定为 `HostnameVerifier` 或安全库的域名校验分支，hook 点在校验函数而非 CA 存储。
- 看到代理侧只有 `CONNECT host:443` 而没有后续明文 HTTP → 判定为 TLS 隧道建立后证书校验失败，问题在信任链不在代理配置。
- 看到 APK 解包后存在 `res/xml/network_security_config.xml` → 判定为声明式信任策略，先读该文件再决定装系统 CA 还是重打包。
- 看到该 XML 内含 `<pin-set expiration="...">` → 判定为声明式证书绑定，需计算 digest 命中的是 leaf 还是 intermediate，再决定改 XML 或 hook。
- 看到 smali 出现 `Lokhttp3/CertificatePinner;` 且调用 `check` → 判定为 OkHttp 层绑定，hook 点为 `CertificatePinner.check(String, List)`。
- 看到自定义 `X509TrustManager` 且 `checkServerTrusted` 方法体为空 → 判定为「假加固」，用任意 CA 都能直接抓，无需绕过。
- 看到 `tcpdump` 抓到 UDP 443 而代理无任何记录 → 判定为 QUIC/HTTP3 旁路，必须关 QUIC 或转离线 keylog 解密。
- 看到 `dumpsys package <pkg>` 中 `flags=[ DEBUGGABLE ... ]` → 判定包可调试，优先走 `run-as` 取文件 + 重签路线，比脱壳省事。
- 看到 `adb shell settings get global http_proxy` 为空但应用仍有出网流量 → 判定应用直连 IP 或自建 VPNService，系统代理对其无效。
- 看到 `/proc/net/tcp6` 中存在 `0A000202`（10.0.2.2）连接 → 判定运行于 AVD 模拟器访问宿主机，抓包点应放到宿主机侧。
- 看到设备已 root 且 `/data/adb/modules` 下有证书模块目录 → 判定系统 CA 通道可用，可跳过重打包直接抓。
- 看到 `libflutter.so`、`libapp.so` 存在且设代理后完全无流量 → 判定为 Flutter/Dart 自带 BoringSSL 网络栈，不走系统代理，必须透明代理或 VPN。

决策分支（每条对应一个可执行动作）：

- 仅缺用户 CA → 装系统 CA：`adb root; adb remount` 后写入 `/system/etc/security/cacerts/`，Android 14 设备改写 `/apex/com.android.conscrypt/cacerts/`。
- 有 `network_security_config` 但无 pin → 重打包，在 `<base-config>` 的 `<trust-anchors>` 中补 `<certificates src="user"/>`，再 `apksigner sign`。
- 有 `<pin-set>` → 先用 `openssl s_client` 导出服务端链，算出 SPKI digest 与 XML 比对，命中则改 XML 删除 pin 段。
- 只有 `CertificatePinner` → Frida hook `check` 直接 return，比重打包快且不破坏签名。
- 出现原生层校验（`libssl.so` 有 `ssl_verify_cert_chain` 调用）→ 走 inline hook 替换返回值，或 hook `SSL_CTX_set_verify` 注册的空回调。
- 观察到 mTLS（服务端要求客户端证书）→ 从 `assets/`、`res/raw/` 提取 `.p12/.bks`，`keytool` 转 PKCS#12 后导入 Burp。
- 只有 UDP 443 → 先在服务端/客户端关 QUIC，或直接 `tcpdump` + keylog 离线解。
- 代理与透明代理都失败 → 上 `tcpdump`/`VpnService` 拿原始流量，按 pcap 结论再回头选绕过点。

按序补测清单（命中即止）：

1. `adb shell settings get global http_proxy` 确认系统代理是否真的生效。
2. `curl -x http://<host>:8080 https://example.com -v` 在设备 shell 内跑，排除网络层问题。
3. `dumpsys package <pkg> | grep -i -E "networkSecurityConfig|debuggable|targetSdk"` 读信任策略与目标 SDK。
4. 解包 `res/xml/network_security_config.xml` 读 `<trust-anchors>` 与 `<pin-set>`。
5. `tcpdump -i any -n udp port 443` 判断是否走 QUIC。
6. Frida `Java.perform` 枚举 `TrustManagerImpl`/`CertificatePinner` 是否存在，确定 hook 目标。
7. `adb shell ls -l /system/etc/security/cacerts | wc -l` 与 `/apex/com.android.conscrypt/cacerts` 对比，确认 CA 落盘位置。

## 核心知识点

### 三种抓包链路：显式代理、透明代理、VPN

- 显式代理依赖应用读取 `ProxySelector`/系统 `http_proxy`，OkHttp、HttpURLConnection、WebView 都遵守，Flutter、部分自研 socket 不遵守。
- 系统代理写入：`adb shell settings put global http_proxy 10.0.2.2:8080`，清除用 `settings put global http_proxy :0`。
- `adb reverse tcp:8080 tcp:8080` 把设备 8080 反连到主机 8080，规避 Wi-Fi 代理不生效和模拟器网络隔离。
- 透明代理在设备侧改包转发，不依赖应用配合：`iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-port 8080`。
- mitmproxy 对应模式为 `--mode transparent@8080`，并要求 `--set connection_strategy=lazy` 才能处理先连后发 SNI 的客户端。
- SOCKS5 模式 `--mode socks5@1080` 对 UDP 支持有限，QUIC 基本抓不到，只能作为 TCP 兜底。
- `VpnService` 抓包（如 PCAPdroid）在应用层接管全部流量，能覆盖不遵守代理的应用，但要求用户授权 VPN。
- `VpnService.Builder.setHttpProxy(ProxyInfo)` 从 API 29（Android 10）才有，低版本只能靠 iptables。
- 透明代理常见的漏点：目标使用 `10.0.2.2` 直连宿主机、走 IPv6、或 DNS 已由 DoH 解析导致域名不可见。

### 信任锚：用户 CA 与系统 CA 的落盘位置

- Android 7.0（API 24）起，应用默认只信任系统 CA，用户手动安装的 CA 落在 `/data/misc/user/0/cacerts-added/`，仅对声明信任 user 的应用可见。
- 系统 CA 目录 `/system/etc/security/cacerts/`，文件名是证书 subject 的旧式哈希：`openssl x509 -subject_hash_old -in ca.pem` 得到 `9a5ba575`，文件名为 `9a5ba575.0`。
- Android 14（API 34）起系统 CA 实际由 Conscrypt APEX 提供，路径为 `/apex/com.android.conscrypt/cacerts/`，只改 `/system/etc/security/cacerts` 不生效。
- Android 14 起，targetSdk 34 的应用默认不再信任用户添加的 CA，必须在 `network_security_config` 中显式写 `<certificates src="user"/>`。
- 证书文件权限必须是 `644` 且属主 `root:root`，否则 `TrustManagerImpl` 静默跳过该文件，表现为「装了但没用」。
- 修改 `/system` 需 `adb remount`，模拟器加 `-writable-system` 启动；真机通常只有 Magisk 的 overlay 或 `magisk --clone` 方案可行。
- Magisk 下可把证书放进模块的 `system/etc/security/cacerts/`，重启后由 overlayfs 挂载，不触发 dm-verity。
- 系统 CA 改动会被 OTA 或 `apex` 更新覆盖，取证/复现时应记录 `ro.build.fingerprint` 与改动时间点。

### network_security_config 与 pin 判定

- 该文件由 manifest 的 `android:networkSecurityConfig="@xml/network_security_config"` 引用，`aapt2 dump xmltree app.apk --file res/xml/network_security_config.xml` 可免解包查看。
- 关键节点：`<base-config cleartextTrafficPermitted="true|false">`、`<trust-anchors><certificates src="system|user"/>`、`<debug-overrides>`、`<domain-config>`、`<pin-set>`。
- `<pin-set expiration="2027-01-01">` 内每个 `<pin digest="SHA-256">` 是 base64 编码的 SubjectPublicKeyInfo 摘要，不是整证书摘要。
- 常用算 pin 命令（与服务端实际链对比）：`openssl s_client -connect h:443 -servername h </dev/null 2>/dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`。
- `<debug-overrides>` 只在 `android:debuggable="true"` 时生效，是厂商留给调试包的信任放宽口，重打包加 debug 标志可绕过部分配置。
- `cleartextTrafficPermitted` 与 `usesCleartextTraffic` 同时存在时以更严格者为准，常导致 HTTP 请求被系统直接拒绝（`CLEARTEXT communication not permitted`）。
- 配置型 pin 的绕过优先级：改 XML 重签 > hook `NetworkSecurityPolicy` > 系统 CA；因为 pin 校验发生在 CA 校验之后，装 CA 无法解决 pin 失败。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 只有 `<certificates src="system"/>` | 用户 CA 装了仍 trust anchor 报错 | 重打包补 `src="user"` 或装系统 CA |
| `<pin-set>` 存在且未过期 | 换任意 CA 仍 hash 不匹配 | 改 XML 删 pin 段后重签 |
| `<pin-set expiration>` 已过期 | 抓包突然成功、无需改动 | 记录时间，说明服务端未更新 pin |
| `<debug-overrides>` 存在 | `debuggable` 包可绕过部分校验 | 用 `apktool` 加 `android:debuggable="true"` |
| 无该 XML 且无 pin 代码 | 装系统 CA 后即通 | 直接进入业务流量分析 |

### QUIC/HTTP3 与 TLS 1.3 为什么抓不到

- QUIC 运行在 UDP 443（RFC 9000），HTTP/3 是其上的应用层映射（RFC 9114），传统 HTTP 代理不处理 UDP，因此完全看不到请求。
- 常见关闭方式：服务端禁用 Alt-Svc、客户端 Chrome 用 `--disable-quic`、OkHttp 用 `protocols` 限制到 HTTP/1.1。
- TLS 1.3（RFC 8446）握手除 ClientHello/ServerHello 外全部加密，证书不再明文，无法用「看证书」判断 pin。
- 解密需要 keylog：Wireshark 的 `tls.keylog_file` 指向 per-connection 的 `CLIENT_RANDOM <id> <secret>` 文本。
- Android 上的 Conscrypt 默认不读 `SSLKEYLOGFILE` 环境变量，需要 hook `SSL_CTX_set_keylog_callback` 或改 Conscrypt。
- 若只能拿 pcap，可先用 SNI 还原目标域名，再看 `EncryptedExtensions` 后的字节长度分布猜业务端点，属于兜底手段。
- 抓不到 QUIC 时先确认 `tcpdump -i any -n udp port 443` 是否有包，避免把「服务器其实没开 QUIC」误判成绕过失败。

### 双向认证与客户端证书提取

- mTLS 场景下服务端要求 `CertificateRequest`，客户端证书通常硬编码在 `assets/client.p12`、`res/raw/client.bks` 或 `KeyStore.getInstance("PKCS12")` 加载路径上。
- 提取：`unzip -o app.apk 'assets/*' 'res/raw/*'`，对 `.p12` 用 `openssl pkcs12 -in client.p12 -nodes -passin pass:123456`，密码一般在 `strings.xml` 或 smali 常量里。
- `.bks` 是 BouncyCastle 格式，`keytool -list -keystore client.bks -storetype BKS -provider org.bouncycastle.jce.provider.BouncyCastleProvider` 读取。
- 导入 Burp：Settings → TLS → Client TLS certificates → 添加主机与 PKCS#12 文件；mitmproxy 用 `--set client_certs=host=/path/client.pem`。
- 若客户端证书由 `KeyChain`/`AndroidKeyStore` 生成且私钥不可导出（TEE/StrongBox），只能通过 hook 拿到 `PrivateKey` 对象的签名结果，或在设备上代签。
- 部分题目把证书校验与登录绑定（证书 CN == 用户名），此时还需构造同 CN 的自签证书并让服务端接受，说明校验逻辑本身有洞。

### SSLKEYLOGFILE 在移动端的三种落法

- 桌面/模拟器可执行环境：`export SSLKEYLOGFILE=/tmp/keys.log` 后启动应用（仅对读该变量的运行时有效，如 CPython、部分 OpenSSL 封装）。
- Frida hook BoringSSL：拦截 `SSL_CTX_new` 拿到 ctx，再调 `SSL_CTX_set_keylog_callback(ctx, cb)`，回调里把 `line` 写文件。
- 补丁 Conscrypt：在 `NativeCrypto` 的 `SSL_CTX_new` 路径插入 keylog 初始化，需重编译或 so patch，成本最高但最稳。
- keylog 与 pcap 必须来自同一次连接，`CLIENT_RANDOM` 是关联键，混用不同会话会导致 Wireshark 解密失败。
- 老版本 Android（API < 24）的 BoringSSL 无 `SSL_CTX_set_keylog_callback` 导出，需改用 `SSL_CTX_set_info_callback` 旁路或直接 hook `SSL_write` 抓明文。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 协议层（TLS 1.3 全加密握手、QUIC/UDP 443、pin 的 SPKI 语义）｜L2 实现/库层（Conscrypt、BoringSSL、OkHttp、mitmproxy 的版本行为）｜L3 平台层（Android 7 的用户 CA 策略、Android 14 的 APEX CA 路径、VpnService 与代理设置）｜L4 题型层（纯抓包题，还是 pin + 请求签名 + mTLS 的组合题）。
- **L1｜TLS 1.3 与 QUIC**：仍然成立。RFC 8446（2018-08）把握手除 ClientHello/ServerHello 外的部分全部加密，证书不再明文；QUIC 跑在 UDP 443（RFC 9000）、HTTP/3 是其上映射（RFC 9114），传统 HTTP 代理不处理 UDP，所以「代理零请求」既可能是 pin 也可能是 QUIC，先看 `tcpdump` 有没有 UDP 443。
- **L1｜证书固定的语义**：仍然成立。`<pin-set>` 里的 digest 是 SubjectPublicKeyInfo 的 SHA-256 base64，不是整证书摘要，所以换证书但公钥不变时 pin 仍然通过；`expiration` 到期后 pin 自动失效，这条在 2023–2026 的题目里仍是「抓包突然通了」的常见原因。
- **L2｜用户 CA 默认不受信**：仍然成立。Android 7（API 24）起应用只信任系统 CA，用户 CA 落在 `/data/misc/user/0/cacerts-added/`；Android 14（API 34，2023-10）起 targetSdk 34 的应用默认连用户 CA 也不信，必须在 `network_security_config` 里显式写 `<certificates src="user"/>`，装用户 CA 就能抓包的时代早已结束。
- **L2｜系统 CA 的落盘位置**：窗口收窄。Android 14 起系统 CA 由 Conscrypt APEX 提供，实际路径是 `/apex/com.android.conscrypt/cacerts/`，只改 `/system/etc/security/cacerts` 不生效；Magisk 的 overlay 模块仍是真机上最稳的方案，OTA 与 APEX 更新会覆盖改动，复现时要记录 `ro.build.fingerprint`。
- **L2｜OkHttp `CertificatePinner`**：仍然成立。hook `check(String, List)` 直接 return 即可，objection 的 `android sslpinning disable` 覆盖的是同一批 Java 实现；它和 `network_security_config` 的 pin 是两套机制，前者在 Java 层、后者在 Conscrypt 层，只绕一个仍会失败。
- **L2｜Conscrypt 与 keylog**：条件可用。Android 的 Conscrypt 默认不读 `SSLKEYLOGFILE`，要靠 hook `SSL_CTX_set_keylog_callback` 或改 Conscrypt；TLS 1.3 下没有 keylog 就只能看 SNI 与包长分布，这也是「装了 CA 仍然只有 Application Data」的根本原因。
- **L3｜Flutter/原生网络栈**：窗口收窄。Flutter 用自带 BoringSSL，不读系统代理，设了 `http_proxy` 也看不到流量；判据是 `libflutter.so`/`libapp.so` 存在且 `tcpdump` 只见直连；可行路线只剩透明代理、VpnService 全量接管，或 hook Dart 侧的网络调用。
- **L3｜代理链路与 `adb reverse`**：仍然成立。`settings put global http_proxy` 在 API 35 上仍对 OkHttp/HttpURLConnection/WebView 生效，对自建 socket 无效；`adb reverse tcp:8080 tcp:8080` 能规避模拟器网络隔离，透明代理需要 `--mode transparent` 加 `connection_strategy=lazy` 才处理得了先连后发 SNI 的客户端。
- **L3｜VpnService 兜底**：条件可用。`VpnService.Builder.setHttpProxy` 自 API 29（Android 10）才有，PCAPdroid 一类工具在 Android 14/15 上仍能全量接管，但需要用户手动授权且部分 ROM 限制后台存活；它解决的是「应用不服从代理」，不解决 pin，两者要分开验证。
- **L4｜题型重心**：条件可用。2023 年后「装个 CA 就能抓」的题基本消失，主流是 pin + 请求签名 + mTLS 的组合，或者干脆考 QUIC/mTLS 的取证；先按「代理有没有 response」定位到 CA 层还是 pin 层，再决定改 XML、hook 还是上 tcpdump，比逐层试错快。
- **验证**：`adb shell settings get global http_proxy` 确认代理已写入，`aapt2 dump xmltree app.apk --file res/xml/network_security_config.xml` 读信任策略，`tcpdump -i any -n udp port 443` 判断有没有 QUIC；mitmproxy 的 flow 里出现目标域名且有状态码才算信任被破解，只有 `CONNECT` 没有 `response` 属于未破解。

## 攻击链与解题流程

### Step 1 建立设备与环境基线

**目的**：确认目标包名、版本、是否可调试、设备是否有 root，避免后续所有抓包动作建立在错误前提上。

**命令**：

```bash
adb devices -l
adb shell getprop ro.build.version.release
adb shell getprop ro.build.fingerprint
adb shell pm path com.example.app
adb shell dumpsys package com.example.app | grep -E "versionName|targetSdk|debuggable|networkSecurityConfig"
```

**失败分支**：`adb devices` 为空则重启 adb 服务并确认 USB 调试授权；设备被 MDM 纳管无法开启调试时，退回静态分析（`apktool` + `jadx`）先读 manifest 与配置；包名为空说明应用未安装或已被隐藏，用 `pm list packages -f | grep <关键字>` 反查。

### Step 2 判定信任面（配置 / 代码 / 原生三层）

**目的**：在动手装证书之前，先确定拦截会失败在哪一层，否则会反复在「装 CA」上打转。

**命令**：

```bash
apktool d -f app.apk -o app_src
cat app_src/res/xml/network_security_config.xml
grep -rn "CertificatePinner\|X509TrustManager\|checkServerTrusted\|ssl_verify" app_src/smali* | head -20
apkanalyzer manifest print app.apk | grep -i -E "networkSecurityConfig|usesCleartextTraffic"
```

**失败分支**：APK 加固导致 `smali` 为空壳，改用 Frida 内存 dump（`frida-dexdump -U -f <pkg>`）后再静态；`res/xml` 被加密则运行时 hook `Resources.getXml` 取解密后内容；`apkanalyzer` 未安装时用 `aapt2 dump xmltree app.apk --file AndroidManifest.xml` 替代。

### Step 3 布设抓包链路（显式 → 透明 → VPN 递进）

**目的**：用最小侵入的方式先拿到流量，再逐级升级到能覆盖目标网络栈的形态。

**命令**：

```bash
mitmproxy --mode regular@8080 --set confdir=~/.mitmproxy
adb reverse tcp:8080 tcp:8080
adb shell settings put global http_proxy 127.0.0.1:8080
# 不服从系统代理时改透明代理
adb shell su -c "iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-port 8080"
```

**失败分支**：`http_proxy` 设置后应用仍直连，用 `PCAPdroid` 之类 `VpnService` 全量接管；透明代理出现环回（代理自身流量被 REDIRECT）需加 `-m owner --uid-owner` 排除代理进程；设备无 root 无法写 iptables，则在主机侧用 `--mode transparent` 配合热点转发。

### Step 4 破解信任（CA → 配置 → hook 逐层）

**目的**：让 TLS 握手走到能看到明文的状态，这一步决定后续能否做业务分析。

**命令**：

```bash
adb root && adb remount
HASH=$(openssl x509 -subject_hash_old -in mitmproxy-ca-cert.pem -noout | head -1)
adb push mitmproxy-ca-cert.pem /system/etc/security/cacerts/${HASH}.0
adb shell chmod 644 /system/etc/security/cacerts/${HASH}.0
adb shell stop && adb shell start
```

**失败分支**：`remount` 报 `Read-only file system` 时改用 Magisk 模块或 `-writable-system` 模拟器；Android 14 需写入 `/apex/com.android.conscrypt/cacerts/`；装了 CA 仍失败说明是 pin，转 `frida -U -f <pkg> -l unpin.js` 或改 XML 重打包。

### Step 5 补齐缺口并归因业务

**目的**：把「抓不到」的残余流量（QUIC、mTLS、原生栈）补上，并把明文还原成接口与参数。

**命令**：

```bash
adb shell "tcpdump -i any -n -s0 -w /sdcard/cap.pcap udp port 443"
adb pull /sdcard/cap.pcap .
tshark -r cap.pcap -Y "quic" -T fields -e quic.sni
```

**失败分支**：无 keylog 时用 Frida hook `SSL_export_keying_material` 或 `SSL_write` 直接抄明文；QUIC 无法解密则在客户端关闭 QUIC 重放同一操作路径；mTLS 握手失败则检查客户端证书是否过期或 CN 不匹配。

## 常见变体与绕过

- **配置型 pin（network_security_config）**：系统在握手后按 SPKI 摘要比对；判据是换成任意合法 CA 仍抛 `Certificate pinning failure`，而删掉 `<pin-set>` 段后立刻能抓。
- **OkHttp CertificatePinner**：在 Java 层对 `check(host, peerCertificates)` 做比对；判据是异常栈里出现 `okhttp3.CertificatePinner`，hook 该方法返回 void 即可。
- **公钥固定（SPKI）而非证书固定**：服务端轮换证书不受影响，只有公钥变化才失败；判据是同一域名换证书能过、换密钥不能过。
- **假 TrustManager**：`checkServerTrusted` 空实现，实际接受一切证书；判据是装上自签 CA 后依然能通，说明本来就无校验。
- **mTLS 双向认证**：服务端要求客户端证书，缺少时握手在 `CertificateRequest` 后被 abort；判据是 `openssl s_client` 不带 `-cert` 时返回 `handshake failure`。
- **原生 BoringSSL 校验**：在 `libssl.so` 的 `ssl_verify_cert_chain` 或自定义 verify callback 中判定；判据是 Java 层 hook 全部失效、但 `tcpdump` 显示握手仍在进行。
- **安全 SDK/加固壳 pin（如 libexec.so、libDexHelper.so）**：校验逻辑藏在 so 的 JNI_OnLoad 后；判据是 `maps` 中存在非常规 so 且 `frida-server` 一启动应用即退出。
- **Flutter/Dart 网络栈**：使用自带 BoringSSL，不读系统代理；判据是设置代理后 `tcpdump` 仍见直连、且 `libflutter.so` 存在。
- **QUIC/HTTP3 旁路**：走 UDP 443，代理不可见；判据是浏览器行为正常但代理零请求、`tcpdump` 有 UDP 443。
- **代理自检检测**：应用读取 `System.getProperty("http.proxyHost")` 或 `ConnectivityManager.getDefaultProxy()` 后拒绝联网；判据是清空代理后恢复、设代理即报「网络异常」。
- **证书时间校验**：设备时间偏差导致 `CertificateExpiredException`；判据是报错栈含 `CertPathValidatorException: timestamp check failed`，改系统时间即通。

## 工具与脚本模板

- `adb shell settings put global http_proxy <ip>:<port>`：写入系统代理，`put global http_proxy :0` 清除。
- `adb reverse tcp:8080 tcp:8080`：设备端口反连主机，绕过 Wi-Fi 代理与模拟器隔离。
- `mitmproxy --mode transparent@8080 --set connection_strategy=lazy`：透明代理模式，适合不读系统代理的客户端。
- `mitmproxy --set client_certs=host=/path/client.pem`：为指定主机加载客户端证书，处理 mTLS。
- `apktool d -f app.apk -o out` / `apktool b out -o patched.apk`：解包与重打包，改 `network_security_config` 的必备组合。
- `apksigner sign --ks debug.keystore --ks-pass pass:android patched.apk`：重签，v2/v3 方案默认开启。
- `aapt2 dump xmltree app.apk --file res/xml/network_security_config.xml`：不解包直读 XML 内容。
- `openssl s_client -connect host:443 -servername host -showcerts`：导出服务端完整链，用于计算 pin 摘要。
- `openssl x509 -subject_hash_old -in ca.pem -noout`：得到系统 CA 目录要求的文件名前缀。
- `tcpdump -i any -n -s0 -w cap.pcap`：设备侧原始抓包，QUIC/非代理流量的唯一手段。
- `tshark -r cap.pcap -Y "tls.handshake.type==1" -T fields -e tls.handshake.extensions_server_name`：从 ClientHello 提取 SNI，确认目标域名。
- `frida -U -f <pkg> -l unpin.js --no-pause`：注入 pin 绕过脚本并保持前台。
- `objection -g <pkg> explore` 后 `android sslpinning disable`：一行式绕过常见 Java 层 pin。
- `keytool -list -v -keystore client.bks -storetype BKS -provider org.bouncycastle.jce.provider.BouncyCastleProvider`：读取 BKS 客户端证书别名。
- `frida-dexdump -U -f <pkg> -o dump/`：脱壳取 dex，配合静态分析定位 pin 代码。

最小可用脚本：从服务端链自动算 pin 并给出是否命中 XML 的结论。

```python
# 依赖: pip install cryptography
import base64, ssl, socket, sys, hashlib
from cryptography import x509
from cryptography.hazmat.primitives import serialization

def spki_pin(der_cert: bytes) -> str:
    cert = x509.load_der_x509_certificate(der_cert)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()

host, port = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 443
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection((host, port), timeout=8) as sock:
    with ctx.wrap_socket(sock, server_hostname=host) as tls:
        chain = tls.get_verified_chain() or []
for i, c in enumerate(chain):
    print(f"chain[{i}] pin-sha256=\"{spki_pin(c.public_bytes(serialization.Encoding.DER))}\"")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 已安装用户 CA，应用仍报 trust anchor | Android 7+ 默认不信任用户 CA，或 targetSdk 34 的 CA 策略更严 | 改 `network_security_config` 或改装系统 CA |
| 系统 CA 装完重启后消失 | 未 remount 就写入，或写入被 dm-verity 回滚 | 用 Magisk overlay 模块，或 `-writable-system` 模拟器 |
| 代理只看到 CONNECT 没有明文 | 客户端不信任代理 CA，握手在证书校验阶段中断 | 先装 CA，再判断是否 pin |
| 装了 CA 仍然抓不到且无报错栈 | pin 校验发生在自定义 TrustManager 内且吞掉异常 | Frida 枚举 `TrustManagerImpl` 与 `CertificatePinner` |
| pcap 里全是 TLS Application Data | TLS 1.3 且没有 keylog | 配 `SSLKEYLOGFILE` 或 hook `SSL_CTX_set_keylog_callback` |
| 浏览器能抓、应用不能 | 应用自带网络栈（Flutter/Dart、原生 curl）不读系统代理 | 透明代理或 VPNService 全量接管 |
| 抓包时间对不上业务操作 | 设备与主机时钟偏移，或走了缓存 | 同步 NTP，用 `tcpdump -tttt` 打绝对时间 |
| 应用启动即崩溃 | Frida 被反调试检测（maps 扫描、端口扫描） | 用 `frida-server` 改名、`--no-pause` + 延迟注入 |

验证清单（每条都可证伪）：

- 验证：`adb shell curl -x http://127.0.0.1:8080 https://example.com -sI` 返回 `HTTP/1.1 200` 才算代理链路真的通了，而不是只看到 mitmproxy 在监听。
- 验证：mitmproxy 的 flow 列表中出现目标域名且 `response` 有状态码，才算信任被破解；只有 `CONNECT` 没有 `response` 属于未破解。
- 验证：`tcpdump` 与 mitmproxy 同一时间窗内字节数差值小于 5%，才算没有旁路流量遗漏。
- 验证：删掉 `<pin-set>` 后重签安装、同一操作能抓通，才算确认失败原因是 pin 而不是 CA。
- 验证：Frida 脚本加载后 `Java.use('okhttp3.CertificatePinner').check` 被调用计数大于 0，才算 hook 命中真实代码路径。
- 验证：keylog 文件行数与非 QUIC 的 TLS 连接数一致，Wireshark 能解出 HTTP/2 头，才算解密成功。

## 进阶方向

- 在 Android 14+ 的 Conscrypt APEX 环境下，验证「只改 `/system/etc/security/cacerts` 完全无效」的边界，做出可复现的最小实验并记录 APEX 挂载点。
- 用 `SSL_CTX_set_keylog_callback` 的 Frida 实现对比 `SSL_write` hook 的明文覆盖率差异，量化两种方案在 HTTP/2 多路复用下的丢包率。
- 针对 Flutter 应用，实验通过 `--dart-define` 或 `libflutter.so` 内的代理配置注入，验证 Dart 网络栈是否可被透明代理接管。
- 研究 QUIC 的 Initial 包密钥派生（基于 DCID 的 HKDF），验证仅凭 pcap 能否解出 SNI 之外的握手元数据。
- 分析 `network_security_config` 的 `<trust-anchors>` 与 `debug-overrides` 组合是否存在「debuggable 包自动放宽」的可利用面，构造重打包最小改动集。
- 对比 Magisk overlay、`-writable-system`、`remount` 三种 CA 注入方式在 OTA 后、重启后、以及 `apex` 更新后的存活时间。
- 研究 Android 的 `NetworkSecurityPolicy.isCleartextTrafficPermitted` 在 WebView 与 OkHttp 中的不同实现，找出仅在某一栈生效的明文放行绕过。

## 参考来源

- Android Developers, Network security configuration: https://developer.android.com/privacy-and-security/security-config （访问于 2026-12-13）
- Android Developers, NetworkSecurityPolicy: https://developer.android.com/reference/android/security/NetworkSecurityPolicy （访问于 2026-12-13）
- Android Developers, VpnService.Builder: https://developer.android.com/reference/android/net/VpnService.Builder （访问于 2026-12-13）
- mitmproxy docs, Modes of operation: https://docs.mitmproxy.org/stable/concepts/modes/ （访问于 2026-12-13）
- mitmproxy docs, Certificates: https://docs.mitmproxy.org/stable/concepts/certificates/ （访问于 2026-12-13）
- RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3: https://www.rfc-editor.org/rfc/rfc8446 （访问于 2026-12-13）
- RFC 9114, HTTP/3: https://www.rfc-editor.org/rfc/rfc9114 （访问于 2026-12-13）
- OWASP MASTG: https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- MDN, NSS Key Log Format: https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format （访问于 2026-12-13）
