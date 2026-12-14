---
title: "CTF Misc - iOS MDM 注册与静默安装"
categories: ["misc"]
topics: ["iOS MDM", "com.apple.mdm", "InstallProfile", "InstallApplication", "监管设备", "APNs"]
signals: ["设置里出现远程管理描述文件", "/var/mobile/Library/ConfigurationProfiles 新增 plist", "mdmd 进程周期性外联", "CheckIn 请求携带 Authenticate 或 TokenUpdate", "描述文件带 PayloadRemovalDisallowed", "非监管设备出现静默安装", "AccessRights 为全权限值", "InstallApplication 触发 installd 安装"]
load_when: "题目给出 iOS MDM 注册描述文件、mdmd 日志或需要复现 CheckIn/InstallProfile 命令通道时加载本文，重点区分监管与非监管设备的命令权限。"
---

# CTF Misc - iOS MDM 注册与静默安装

> **适用版本**：iOS 13–18 与 2025 起的 iOS 26 命名线（2023–2026 的企业部署与 CTF 镜像）
> **最后更新**：2026-12-14
> **覆盖**：com.apple.mdm 注册描述文件字段、CheckIn/TokenUpdate 流程、InstallProfile 与 InstallApplication 命令语义、监管差异、DDM 迁移与取证残留。
> **参考**：Apple 的 MDM 协议与部署文档、开源 iOS 设备管理工具、公开的 Apple 平台安全说明。
> **边界**：与 `knowledge/mobile-ios-jailbreak-detection.md`、`knowledge/misc-plist-unifiedlog.md` 的分工：它们讲越狱检测与 plist/统一日志的通用解析，本文讲 MDM 注册协议、命令通道与监管/非监管下的安装差异。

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

MDM 注册的本质是「设备把管理权交给某个服务端」，注册完成后服务端通过 APNs 唤醒设备、通过 HTTPS 下发命令。CTF 里常见的三种题面：给一份注册描述文件让你还原服务端与权限；给一段 `mdmd` 日志让你重建命令序列；给一个受管设备镜像让你判断装了什么、是谁装的。先看这些信号：

1. 设置 → 通用 → VPN 与设备管理里出现「远程管理」或 MDM 描述文件，展开后含 `ServerURL`、`Topic`、`IdentityCertificateUUID`。
2. 文件系统镜像中 `/var/mobile/Library/ConfigurationProfiles/` 出现新的 plist，`PayloadType` 为 `com.apple.mdm` 或顶层含该 payload。
3. `mdmd` 进程存在周期性外联，目标端口以 443 为主，APNs 侧常见到 `courier.push.apple.com` 的连接。
4. 统一日志中 `process == "mdmd"` 出现 `Authenticate`、`TokenUpdate`、`InstallProfile`、`CommandUUID` 等字段。
5. `AccessRights` 是较大的整数（常见全权限为 8191），且 `CheckOutWhenRemoved` 为 `false`，说明注册被设计成「不易退出」。
6. 非监管设备上出现了没有用户确认痕迹的配置描述文件或企业 App，与管理模型矛盾。
7. `InstallApplication` 命令的 `ManifestURL` 指向非 App Store 域名，或 `iTunesStoreID` 与安装结果对不上。
8. 描述文件顶层 `PayloadRemovalDisallowed=true`，设置里的删除入口被置灰。
9. `Topic` 与 `ServerURL` 不属于同一组织，或 `SignMessage=false` 却要求设备上报敏感信息。
10. 设备信息类命令（`DeviceInformation`、`SecurityInfo`）返回了 UDID、序列号、IMEI、Wi-Fi MAC 等完整字段，说明注册权限没有做最小化。

先回答三个问题再动手：**设备是否监管**、**注册是 Device Enrollment 还是 User Enrollment**、**命令通道还在不在线**。这三个答案决定了后面能复现到哪一步；很多题卡住不是不会解析，而是把 BYOD 的 User Enrollment 当成监管设备来要求静默安装。

## 核心知识点

### 注册描述文件：com.apple.mdm 的核心字段

MDM 注册描述文件本身是一个普通 `.mobileconfig`，`PayloadContent` 里有一个 `com.apple.mdm` 类型的 payload。核心字段是 `ServerURL`（命令通道）、`CheckInURL`（注册与状态上报）、`Topic`（APNs 主题，通常形如 `com.apple.mgmt.External.<UUID>`）、`IdentityCertificateUUID`（客户端证书，指向同一描述文件里的证书 payload）、`SignMessage`（设备是否对上报消息签名）、`CheckOutWhenRemoved`（移除描述文件时是否通知服务端）、`AccessRights`（命令权限位图）。其中 `ServerURL`、`CheckInURL`、`Topic` 是判断「这是不是 MDM」的最短路径。

`Topic` 不是随便填的字符串，它由 MDM 供应商的 APNs 证书决定，服务端必须能用同一主题向 Apple 推送。CTF 里如果 `Topic` 与 `ServerURL` 明显不匹配，通常意味着描述文件是手工拼的，或者服务端只实现了 HTTP 通道、没有实现推送。`IdentityCertificateUUID` 指向的证书 payload 用来做双向 TLS；缺少它时，服务端要么降级到仅口令认证，要么在 check-in 阶段直接拒绝。

顶层还有 `PayloadOrganization`、`PayloadDisplayName`、`PayloadRemovalDisallowed`。前三者用于社会工程与取证聚类，后者决定用户能否自行移除。注意 `PayloadRemovalDisallowed` 是顶层键，不是 `com.apple.mdm` 里的键；把它写进 payload 内部不会生效。

| 键 | 语义 | 题目里的用法 |
| --- | --- | --- |
| `ServerURL` | 命令通道地址 | 判断服务端是否真实存在 |
| `CheckInURL` | 注册与状态上报地址 | 与 ServerURL 对比，常同域不同路径 |
| `Topic` | APNs 主题 | 与 ServerURL 组织不匹配即可疑 |
| `IdentityCertificateUUID` | 客户端证书引用 | 指向缺失或错配时双向 TLS 失败 |
| `SignMessage` | 设备是否签名上报 | 与请求体是否带 CMS 对照 |
| `CheckOutWhenRemoved` | 移除时是否通知服务端 | 为 false 时退出后服务端仍有记录 |
| `AccessRights` | 命令权限位图 | 与可用命令集对照，识别最小化伪装 |

### CheckIn 与命令通道

注册流程分两段。第一段是 check-in：设备向 `CheckInURL` 发送 `Authenticate` 消息，携带 `MessageType`、`Topic`、`UDID`、`SerialNumber`、`OSVersion`、`ProductName`、`BuildVersion` 等身份字段；服务端确认后，设备再发 `TokenUpdate`，携带 `Token`、`PushMagic`、`UnlockToken` 等推送与解锁相关字段。第二段是命令通道：设备在有命令时向 `ServerURL` 发起请求，服务端返回一个 plist，里面是 `CommandUUID` 和具体的 `Command` 字典；设备执行后把 `Status`、`UDID`、`CommandUUID` 和可能的 `ErrorChain` 回传。

`TokenUpdate` 里的 `Token` 是 APNs 设备令牌，`PushMagic` 是服务端后续唤醒设备时要带的值。服务端向 APNs 发送的 payload 通常就是一个包含 `mdm` 键的字典，值等于 `PushMagic`；设备收到后才会去 `ServerURL` 拉命令。这条链路解释了为什么「服务端明明有命令，设备却不动」：不是 HTTPS 不通，而是推送没到或 `PushMagic` 对不上。

命令通道是轮询模型，不是长连接。设备空闲时也会定期向 `ServerURL` 报到，服务端用 `CommandUUID` 去重。CTF 复现时，只要能把 `Authenticate`/`TokenUpdate` 的 plist 结构和 `Command` 的响应结构对上，就能在没有真实 APNs 的情况下用手工请求走完大半流程；剩下的差异是设备证书与推送。

一次完整注册在消息层面是五步，任何一步缺失都能从日志里看出来：

1. 设备向 `CheckInURL` 发送 `Authenticate`，携带 `Topic`、`UDID`、序列号与系统版本。
2. 服务端返回 200 与空体（或确认信息），表示接受该 `Topic` 与设备身份。
3. 设备发送 `TokenUpdate`，携带 `Token`、`PushMagic`、`UnlockToken`。
4. 服务端向 APNs 推送包含 `mdm` 键的 payload，值等于 `PushMagic`。
5. 设备被唤醒后向 `ServerURL` 拉取 `Command`，执行并回传 `Status`。

第 3 步之后服务端才具备唤醒能力；只有 `Authenticate` 没有 `TokenUpdate` 的日志，说明注册停在半路，后续命令永远不会到达设备。

### InstallProfile 与 InstallApplication 的语义

`InstallProfile` 命令携带一个 base64 编码的 `.mobileconfig`，设备安装后回 `Acknowledged`。它可以用来下发限制、Wi-Fi、证书、WebClip，也可以下发第二个 MDM 描述文件。监管设备上通常静默；非监管设备上，系统可能弹出安装确认，或者直接以 `Error` 回绝受限制的 payload。判断一条 `InstallProfile` 是否真的落地，不能只看命令返回，必须看设备侧描述文件清单与 `installd`/`mdmd` 日志。

`InstallApplication` 用于安装 App。App Store 应用用 `iTunesStoreID`；企业应用用 `ManifestURL`（指向一个包含 `items` 数组的 plist，里面再指向 IPA）；`ManagementFlags` 控制是否保留应用数据、是否阻止备份等；`Configuration` 用于下发受管 App 配置；`Attributes` 可以设置 `Removable`、`VpnUUID` 等。静默安装企业 App 基本以监管为前提；非监管设备会要求用户确认，或者返回权限类错误。

`InstallEnterpriseApplication` 是另一条命令，直接用内联的 manifest 安装企业应用，不经过 App Store。很多题把「MDM 能装 App」简化成「MDM 有 root」，这是错的：MDM 的权限来自描述文件与监管状态，不是任意代码执行；它能装什么、能否静默，都由 `AccessRights`、设备监管状态和 payload 白名单共同决定。

| 命令 | 关键字段 | 权限前提 |
| --- | --- | --- |
| `InstallProfile` | `Payload`（base64） | 监管静默，或非监管用户确认 |
| `InstallApplication` | `iTunesStoreID` / `ManifestURL` / `ManagementFlags` | 企业 App 静默需监管 |
| `InstallEnterpriseApplication` | 内联 `Manifest` | 监管 + 受信的企业签名 |
| `RemoveProfile` | `Identifier` | 与安装时同一管理通道 |
| `DeviceInformation` | `Queries` | 注册权限即可，常被最小化 |

### 描述文件的落盘与状态机

已安装的描述文件保存在 `/var/mobile/Library/ConfigurationProfiles/`，以 plist 形式记录 payload、安装来源与状态。文件系统镜像里能看到目录级变化，但具体文件名与内部键随 iOS 版本变化，不要把它当成稳定接口。更稳的证据是设置界面的描述文件清单、`sysdiagnose` 里的配置快照，以及统一日志里的安装/移除事件。

状态机可以简化为：下载 → 待安装 → 已安装 → 已移除。手动安装时，「待安装」状态会在设置里显示；MDM 下发时，这个状态可能被跳过。移除时，如果 `PayloadRemovalDisallowed=true`，用户路径被堵死，只能通过 MDM 的 `RemoveProfile` 或擦除设备；`CheckOutWhenRemoved` 决定移除时是否通知服务端。CTF 里判断「描述文件是否还在生效」，看状态机不够，还要看它引用的证书是否还在信任列表、Wi-Fi 配置是否仍指向原 SSID。

| 证据位置 | 能看到什么 | 稳定性 |
| --- | --- | --- |
| `/var/mobile/Library/ConfigurationProfiles/` | payload 原文与安装记录 | 中，文件名随版本变 |
| sysdiagnose 配置快照 | 描述文件清单与状态 | 高 |
| 统一日志 | 安装/移除事件与进程 | 中，依赖日志级别 |
| 设备设置界面 | 用户可见清单 | 高，但依赖设备 |
| 证书信任列表 | 引用的根证书是否仍受信 | 高 |

前两项回答「装了什么」，后三项回答「是否仍生效」；只查目录容易把已移除但证书仍受信的情况判成已清理。

### 时效性：当前版本窗口与失效分层

| 分层 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | `com.apple.mdm` 的 ServerURL/Topic/CheckIn 流程与 plist 结构 | iOS 13（2019）到 iOS 18（2024）稳定 |
| 仍然成立 | DDM 声明与旧命令通道可在同一设备并存 | iOS 15（2021）引入 DDM，iOS 17/18 扩大覆盖 |
| 条件可用 | 静默安装描述文件与企业 App 仍以监管设备为前提 | iOS 17（2023）/18（2024）的企业部署文档延续该约束 |
| 窗口收窄 | 软件更新类旧 MDM 命令逐步让位给 DDM 声明 | iOS 26（2025）起 Apple 推动 DDM，旧命令兼容性以部署文档为准 |
| 已失效 | 「注册后就能任意静默装 App」的简化模型 | 非监管设备一直不成立，iOS 13 之后 User Enrollment 进一步限制 |
| 仅历史题 | 早期 iOS 7/8 时代无用户确认的 MDM 注册流程 | 现在只作为题面背景 |

版本判断的第一原则是看设备类型与注册类型，而不是看 iOS 大版本号。同一版本上，监管的 Device Enrollment 与非监管的 User Enrollment 在 `InstallApplication`、`InstallProfile` 上的行为可以完全不同；题目如果只给「iOS 18」而不给监管状态，答案要把两种分支都写出来。

表里的版本锚点只是下限，不是「该版本一定支持」的保证；具体到某台设备，仍要看监管状态与描述文件字段。

### DDM 与旧命令通道的切换

Declarative Device Management（DDM）把「服务端下发命令、设备执行」改成「服务端声明期望状态、设备自己收敛并上报状态」。设备通过声明（declaration）获取配置，通过状态报告（status report）回报结果，减少了对轮询和即时命令的依赖。iOS 15 起引入 DDM，iOS 17/18 逐步扩大覆盖，iOS 26 起软件更新管理的重心明确转向 DDM。

对 CTF 的影响是：如果题面出现 `declaration-items`、`activation`、`configuration`、`assets` 这些词，或者日志里有 `declaration` 而不是 `CommandUUID`，就不要再套 `InstallProfile` 的命令模型。反过来，旧题里的 `InstallProfile` 仍然有效，只是它不再是「唯一的下发方式」。两种模型可以并存，判断依据是描述文件里有没有 DDM 相关的端点或 token。

判断 DDM 是否接管，可以按下面六条逐一排除：

- 描述文件或日志里是否出现 `declaration-items` 或 `declaration` 标识。
- 是否存在 `status-subscriptions` 或状态报告一类路径。
- 服务端是否还在返回带 `CommandUUID` 的 plist。
- 设备是否按固定周期上报状态，而不是等命令。
- 软件更新是否由声明驱动，而不是旧的软件更新命令。
- 旧命令返回 `NotNow` 或 `Error` 时，是否有 DDM 声明在并行生效。

六条里同时出现两条以上，基本可以判定 DDM 已经参与管理；此时再套旧命令模型会得到矛盾的结论。

## 攻击链与解题流程

### Step 1：判定是不是 MDM 注册描述文件

**目的**：把 MDM 注册描述文件与普通 WebClip/Wi-Fi 描述文件分开，避免在错误的 payload 上浪费时间。

**命令**：

```bash
file enroll.mobileconfig
openssl smime -verify -noverify -inform DER -in enroll.mobileconfig -out enroll.plist 2>/dev/null || cp enroll.mobileconfig enroll.plist
python3 - <<'PY'
import plistlib
p = plistlib.load(open("enroll.plist", "rb"))
for item in p.get("PayloadContent", []):
    print(item.get("PayloadType"), item.get("PayloadIdentifier"))
    if item.get("PayloadType") == "com.apple.mdm":
        for k in ("ServerURL", "CheckInURL", "Topic", "IdentityCertificateUUID",
                  "SignMessage", "CheckOutWhenRemoved", "AccessRights"):
            print("  ", k, "=", item.get(k))
PY
```

**失败分支**：`plistlib.InvalidFileException` 说明还有 CMS 层没剥干净，回到 `openssl cms -verify -noverify`；筛不到 `com.apple.mdm` 时，若只有 `com.apple.webClip.managed` 就转 WebClip 方向，若只有证书就转证书信任方向。

### Step 2：提取端点、Topic 与证书链

**目的**：拿到服务端地址、APNs 主题和客户端证书，为复现 check-in 做准备。

**命令**：

```bash
python3 - <<'PY'
import plistlib
p = plistlib.load(open("enroll.plist", "rb"))
for item in p.get("PayloadContent", []):
    t = item.get("PayloadType", "")
    if t == "com.apple.mdm":
        print("mdm:", item.get("ServerURL"), item.get("CheckInURL"), item.get("Topic"))
    if t in ("com.apple.security.pkcs12", "com.apple.security.root",
             "com.apple.security.pem"):
        print("cert:", t, item.get("PayloadIdentifier"), "uuid=", item.get("PayloadUUID"))
        if item.get("PayloadCertificateFileName"):
            print("  file:", item.get("PayloadCertificateFileName"))
PY
```

**失败分支**：`Topic` 为空说明描述文件不完整，不能直接注册；证书 payload 的 `PayloadUUID` 与 `IdentityCertificateUUID` 对不上时，双向 TLS 一定失败，先修引用关系再谈复现。

### Step 3：复现 CheckIn（Authenticate/TokenUpdate）

**目的**：在本地或实验环境观察设备侧真正发出的字段，确认协议版本与消息类型。

**命令**：

```bash
# 本地起一个只看请求的 HTTPS 端点（证书自签，仅实验环境）
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 1 -subj "/CN=mdm.test"
openssl s_server -accept 8443 -cert cert.pem -key key.pem -www
# 另一侧用 plist 构造请求，字段名按实际抓包替换
curl -k -v -X PUT --data-binary @authenticate.plist https://127.0.0.1:8443/checkin
```

**失败分支**：`curl: (60) SSL certificate problem` 说明自签证书未被信任，实验环境加 `-k`；`HTTP/1.1 401 Unauthorized` 说明缺少客户端证书或 `Topic` 不被接受；`curl: (56) OpenSSL SSL_read: ...` 多半是服务端在 TLS 握手后立刻断开，检查是否强制双向认证。

### Step 4：模拟命令下发与状态回收

**目的**：验证 `InstallProfile`/`InstallApplication` 的请求结构与设备返回的状态字段。

**命令**：

```bash
python3 - <<'PY'
import plistlib
cmd = {
    "CommandUUID": "00000000-0000-0000-0000-000000000001",
    "Command": {
        "RequestType": "InstallProfile",
        "Payload": open("payload.mobileconfig", "rb").read(),
    },
}
plistlib.dump(cmd, open("install-profile.plist", "wb"), fmt=plistlib.FMT_XML)
PY
curl -k -X PUT --data-binary @install-profile.plist https://127.0.0.1:8443/mdm
```

**失败分支**：返回 `Status=Error` 且 `ErrorChain` 里 `ErrorDomain=MCInstallationErrorDomain`，说明设备拒绝安装，常见原因是 payload 未签名、设备非监管或描述文件冲突；返回 `CommandFormatError` 说明 plist 结构或字段名不对；一直返回 `Idle` 说明命令队列为空或 `CommandUUID` 重复被去重。

### Step 5：设备侧取证与清理

**目的**：在镜像或测试设备上确认注册残留、安装结果与时间线，形成可复核结论。

**命令**：

```bash
find /mnt/ios/var/mobile/Library/ConfigurationProfiles -maxdepth 2 -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null | sort
grep -a -i -E 'mdm|profile|install' /mnt/ios/var/log/mdmd.log 2>/dev/null | tail -80
# 清理实验环境：只删自己注册的条目
# echo -1 > /proc/... 不适用于 iOS；设备侧走设置或 MDM RemoveProfile
```

**失败分支**：目录为空但设置里有描述文件，说明镜像只含系统分区，转 `sysdiagnose`；日志里只有 `Authenticate` 没有 `TokenUpdate`，说明注册在第一步就失败，检查 `Topic` 与证书；出现 `RemoveProfile` 但目录仍有残留，说明删除只移除了引用，证书或 Wi-Fi 配置还留在其他路径。

## 常见变体与绕过

### 变体 1：Device Enrollment 与 User Enrollment

Device Enrollment 面向组织所属设备，可配合监管实现静默安装；User Enrollment 面向 BYOD，用受管 Apple 账户隔离工作数据，权限显著更小。机制差异是设备所有权模型；检测差异是描述文件类型、账户类型与可用命令集。

### 变体 2：OTA 注册与 Apple Configurator/ABM 注册

OTA 靠用户下载描述文件并手动安装；Apple Configurator 或 Apple Business Manager 可以在监管设备上自动完成注册。机制差异是信任建立方式；检测差异是设备是否有监管记录、注册时间与激活时间是否接近。

### 变体 3：InstallProfile 嵌套 MDM

用一个 MDM 描述文件下发第二个 MDM 描述文件，实现服务端迁移或权限叠加。机制差异是注册链变成两层；检测差异是 `ConfigurationProfiles` 里出现多个 `com.apple.mdm`，`ServerURL` 不同。

### 变体 4：企业 App 的 ManifestURL 安装

`InstallApplication` 带 `ManifestURL`，manifest 里再指向 IPA。机制差异是绕过 App Store；检测差异是安装来源域名、`installd` 日志里的下载 URL 与签名团队 ID。

### 变体 5：DDM 声明替代命令

用 `declaration-items` 与状态报告替代 `InstallProfile`。机制差异是设备主动收敛；检测差异是日志里出现 `declaration`、`status-subscriptions`，而不是 `CommandUUID`。

### 变体 6：RemoveProfile 与 CheckOut 组合

先 `RemoveProfile` 再 `CheckOut`，或反过来，制造「已退出但仍受管」的假象。机制差异是状态机顺序；检测差异是服务端记录与设备侧描述文件是否同时消失。

### 变体 7：证书轮换

用新的 `IdentityCertificateUUID` 替换旧证书，保持 `Topic` 不变。机制差异是身份换新但不重新注册；检测差异是证书序列号变化、注册时间不变。

### 变体 8：AccessRights 最小化伪装

把 `AccessRights` 设得很小，但通过其他 payload 或 DDM 拿到等价能力。机制差异是权限位图与实际能力脱钩；检测差异是命令集与位图不一致。

### 变体 9：Return to Service

iOS 17 起 Apple Configurator 支持把设备重置到可再次注册的状态。机制差异是擦除与保留注册的平衡；检测差异是激活锁、监管记录与描述文件残留。

### 变体 10：WebClip 作为 MDM 的前置投递

先用 WebClip 把用户引到钓鱼页，再诱导安装 MDM 描述文件。机制差异是两段式投递；检测差异是 WebClip 的 URL 与随后安装的描述文件 `ServerURL` 指向同一域名。

## 工具与脚本模板

1. `file`：判断 `.mobileconfig` 是 XML、二进制 plist 还是 CMS 封装。
2. `openssl smime` / `openssl cms`：剥离与验证 PKCS#7 签名，`-noverify` 只看内容。
3. `plutil`（macOS）：`plutil -p` 查看描述文件结构，`-convert xml1` 统一格式。
4. `plistutil`（libplist）：Linux 侧批量转换与打印。
5. `python3` + `plistlib`：解析、构造 check-in/命令 plist 的首选。
6. `curl`：复现 HTTPS check-in 与命令通道，`-k` 仅用于实验环境。
7. `openssl s_server`：本地观察双向 TLS 与请求体，适合没有真实 MDM 服务端的题目。
8. `pymobiledevice3`：真机侧查看描述文件、拉取 sysdiagnose；子命令以 `--help` 为准。
9. `libimobiledevice`（`ideviceinfo`、`idevicesyslog`）：设备信息与实时日志。
10. `tcpdump` / `mitmproxy`：观察 `mdmd` 的外联与证书交换，注意不要解密真实用户流量。
11. `sysdiagnose`：设备侧一次性取证包，含日志与配置快照。
12. 只读解析脚本：批量列出描述文件中的 MDM 端点与权限，不发起注册。

```python
#!/usr/bin/env python3
"""只读盘点：列出目录下所有描述文件的 MDM 端点、Topic 与权限位。"""
import plistlib
import sys
from pathlib import Path

for path in sorted(Path(sys.argv[1]).rglob("*.mobileconfig")):
    raw = path.read_bytes()
    if not raw.startswith(b"bplist00") and not raw.lstrip().startswith(b"<?xml"):
        print(f"[cms ] {path.name}: 需要先剥 PKCS#7")
        continue
    try:
        data = plistlib.loads(raw)
    except Exception as exc:
        print(f"[skip] {path.name}: {exc}")
        continue
    for item in data.get("PayloadContent", []):
        if item.get("PayloadType") != "com.apple.mdm":
            continue
        print(f"[mdm ] {path.name}")
        print(f"       server={item.get('ServerURL')}")
        print(f"       checkin={item.get('CheckInURL')}")
        print(f"       topic={item.get('Topic')}")
        print(f"       rights={item.get('AccessRights')} sign={item.get('SignMessage')}")
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 描述文件能装但设备不轮询 | `Topic`/`PushMagic` 不匹配，或 APNs 推送没到 | 看 `TokenUpdate` 是否成功；抓 `courier.push.apple.com` 连接 |
| check-in 返回 401 | 缺少客户端证书或证书与 `IdentityCertificateUUID` 不一致 | `openssl s_client` 看双向 TLS；核对 payload UUID |
| `InstallProfile` 返回 `Error` | 非监管设备、payload 未签名或与现有配置冲突 | 读 `ErrorChain` 的 `ErrorDomain`/`ErrorCode`，再对照设备监管状态 |
| 命令一直 `Idle` | 命令队列为空，或 `CommandUUID` 重复被去重 | 换新 UUID；确认服务端确实返回了 `Command` 字典 |
| 设置里删不掉描述文件 | 顶层 `PayloadRemovalDisallowed=true` | 读 plist 顶层键；走 `RemoveProfile` 或擦除 |
| `/var/mobile/Library/ConfigurationProfiles` 为空 | 只挂了系统分区，或路径随版本变化 | `find` 整个镜像；用 `sysdiagnose` 交叉验证 |
| `SignMessage=true` 但服务端不收签名 | 设备签名用的是客户端证书，服务端未配置对应 CA | 看请求体是否带 CMS 封装；核对证书链 |
| 同一设备出现两个 MDM 描述文件 | 嵌套注册或迁移未清理旧注册 | 比较 `ServerURL`、`Topic` 与安装时间 |

## 进阶方向

1. 用本地 HTTPS 服务完整复现 `Authenticate → TokenUpdate → InstallProfile → Status` 四步，记录每一步的 plist 字段差异。
2. 对比监管与非监管设备在 `InstallApplication` 上的状态码与 `ErrorChain`，建立失败分类表。
3. 研究 DDM 的 `declaration-items` 与状态报告，找出它与旧命令通道在同一设备上并存时的优先级。
4. 分析 `mdmd` 的证书轮换行为：换证书但不重新注册时，服务端与设备各自需要更新什么。
5. 在取证镜像里建立「描述文件 → 证书 → Wi-Fi/WebClip → 网络连接」的关联图，验证投递链的完整性。

## 参考来源

- [Device Management](https://developer.apple.com/documentation/devicemanagement)（访问于 2026-12-14）
- [MDM protocol](https://developer.apple.com/documentation/devicemanagement/mdm-protocol)（访问于 2026-12-14）
- [InstallProfile command](https://developer.apple.com/documentation/devicemanagement/installprofile)（访问于 2026-12-14）
- [InstallApplication command](https://developer.apple.com/documentation/devicemanagement/installapplication)（访问于 2026-12-14）
- [Declarative device management](https://developer.apple.com/documentation/devicemanagement/declarative-device-management)（访问于 2026-12-14）
- [What's new for enterprise in iOS 26](https://support.apple.com/en-us/125073)（访问于 2026-12-14）
- [Apple Platform Deployment](https://support.apple.com/guide/deployment/welcome/web)（访问于 2026-12-14）
- [pymobiledevice3](https://github.com/doronz88/pymobiledevice3)（访问于 2026-12-14）
