---
title: CTF Web - SAP NetWeaver / ABAP 攻击面
categories: ["web"]
topics:
  - SAP NetWeaver 双栈架构与端口服务
  - ICM 与 /sap/bc/ 路径族信息泄露
  - ABAP RFC 调用与代码执行前提
  - AS Java 反序列化与 J2EE 目录遍历
signals:
  - 端口 8000/8001 返回 "SAP NetWeaver Application Server" 或空白页带 SAP 图标
  - URL 形如 /sap/bc/soap/rfc、/sap/public/info、/irj/portal
  - 响应含 "sap-system-login"、"SAP Web Application Server"
  - 页面 base 路径含 /sap/bc/gui/sap/its/webgui
  - "响应头 Server: SAP NetWeaver Application Server / ICM"
  - XML 里出现 release="7xx" kernel="7xx" 字段
  - 端口 3200/3300/3900 开放且 nmap sap NSE 命中
  - 错误页泄露 com.sap.engine 或 sap.com/~ 命名空间
load_when: 目标暴露 SAP 端口（8000/8001/3200/3300/3900）或 /sap/ 路径，需要判定 ABAP/Java 栈、读版本、尝试匿名 RFC 或反序列化时。
---

# CTF Web - SAP NetWeaver / ABAP 攻击面

> **适用版本**：SAP NetWeaver 7.0–7.5x（AS ABAP / AS Java）、S/4HANA 1511–2023、Kernel 7.21–7.93
> **最后更新**：2026-12-08
> **覆盖**：ICM 路径族、匿名 RFC 与 SOAP、ABAP 代码执行前提、AS Java 反序列化与目录遍历、SAProuter 与消息服务器
> **参考**：SAP Note 安全公告、Onapsis 研究报告、nmap NSE 文档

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

SAP NetWeaver 的识别几乎完全依赖端口与路径。它不像常规 Web 应用有一个统一的登录页：ICM 在 `8000`（HTTP）/`8001`（HTTPS）上监听，Dispatcher 在 `3200`，Message Server 在 `3900`（`39xx` 段），Gateway 在 `3300`，Web Dispatcher 常在前端 `443`/`8443` 做反向代理。拿到一个 IP 时，先做端口扫描再看 `/sap/` 路径族，比盲猜首页有效得多。

关键判断是**双栈**：AS ABAP 与 AS Java 可以跑在同一实例上，也可以分实例。ABAP 栈的入口在 `/sap/bc/`、`/sap/public/`；Java 栈的入口在 `/irj/`（NetWeaver Portal）、`/webdynpro/`、`/sap/bc/webdynpro/`。两者漏洞族完全不同：ABAP 侧重 RFC 与 ABAP 注入，Java 侧重反序列化与 J2EE 目录遍历。

| 响应特征 | 推断 |
|---|---|
| `8000` 端口返回空白页但 `Server: SAP NetWeaver Application Server` | ICM 存活，尝试 `/sap/public/info` |
| `/sap/public/info` 返回 `<info><release>...` XML | ABAP 栈，可读内核版本与补丁号 |
| `/sap/bc/soap/rfc` 返回 500 且 XML 含 `soap:Fault` | RFC Web Service 可达，可能匿名调 RFC |
| `/irj/portal` 返回登录页或 `/irj/portalapps/` 目录 | AS Java 栈，NetWeaver Portal 存活 |
| `/sap/bc/gui/sap/its/webgui` 返回 200 或 302 | ITS WebGUI 开放，可做 ABAP 会话操作 |
| `3200` 开放且 banner 含 `sapdp`/`sapgw` | Dispatcher/Gateway 直连，非 HTTP |
| `3900` 开放且 `msjugl` 有响应 | Message Server，可枚举 logon group 与实例 |
| 错误页出现 `com.sap.engine.services` | AS Java，可能存在反序列化 sink |
| `/sap/admin` 返回目录列表 | 管理接口未加固，常与默认口令组合 |
| `/sap/public/bc/ur/` 返回 200 且含 `logon` | UME/UR 服务可达，可枚举用户 |

Triage 顺序建议：端口扫描 → `/sap/public/info` 拿版本 → `/sap/bc/soap/rfc` 判断 RFC 可达性 → `/irj/portal` 判断 Java 栈 → 根据版本对齐 CVE。**版本号是本主题的关键**：SAP 的安全补丁以 Note 编号发布，同一个 CVE 在不同 Kernel 版本上可利用性差异极大。

## 核心知识点

### 架构：ICM、Dispatcher、Gateway、Message Server

SAP NetWeaver 的进程分工决定了攻击面：

- **ICM（Internet Communication Manager）**：唯一对外暴露 HTTP/HTTPS 的组件，监听 `8000`/`8001`（实例号 00），负责把请求分发给 ABAP 或 Java 栈。所有 `/sap/` 路径都经过 ICM。ICM 自身有缓冲区溢出与请求走私历史。
- **Dispatcher**：监听 `3200`（`32<instance>`），使用 SAP 自有协议（NI/SAPGUI），不是 HTTP。`sapdp00` 是服务名。直连 Dispatcher 需要 SAP GUI 客户端或 `pyrfc`。
- **Gateway**：监听 `3300`（`33<instance>`），承载 RFC 调用。`RFC_ABAP_INSTALL_AND_RUN`、`SAPXPG` 等危险函数模块通过它暴露。
- **Message Server**：监听 `3900`（`39<instance>`），服务名 `msjugl`，负责多实例间的负载均衡与 logon group 广播。`msjugl` 可被枚举出所有应用服务器地址与端口。
- **Web Dispatcher**：SAP 自研反向代理，常在前端 `443`/`8443`，做 URL 过滤与负载均衡。绕过它的路径规范化是常见手法。

实例号决定端口：实例 `00` → `8000/3200/3300/3900`；实例 `01` → `8001/3201/3301/3901`。**扫描时要按实例号推导，而不是只扫默认端口。**

| 端口（实例 00） | 服务名 | 协议 | 作用与攻击价值 |
|---|---|---|---|
| `8000` | `sapms`/ICM HTTP | HTTP | ICM 入口，`/sap/` 全部路径，匿名信息泄露主战场 |
| `8001` | ICM HTTPS | HTTPS | 同上，证书常自签，可先降级到 `8000` 打 |
| `3200` | `sapdp00` | SAP NI | Dispatcher，SAP GUI/`pyrfc` 直连，绕过 ICM ACL |
| `3300` | `sapgw00` | SAP NI | Gateway，承载 RFC，危险函数模块的实际出口 |
| `3900` | `msjugl` | SAP NI | Message Server，枚举 logon group 与全部实例地址 |
| `3299` | `saprouter` | SAProuter | 专用代理，`-P` 模式可探内网 |
| `443`/`8443` | Web Dispatcher | HTTP(S) | 前置反代，URL 过滤较粗，`..;/` 可绕 |
| `3<nn>15` | HANA indexserver | SQL | S/4HANA 场景的数据库端口，`SYSTEM` 默认口令另一条链 |

### 版本指纹：从 XML 到补丁号

`/sap/public/info` 的 `<release>` 是 3 位主版本（`750`、`753`、`755`），`<kernel>` 是 4 位（`7.53`、`7.85`、`7.93`），`<patch>` 是补丁号。三者组合才能确定受影响区间：**同一个 CVE 在不同 Kernel 上可能已修或未修**。较新的 S/4HANA 实例可能只暴露 `/sap/bc/ping`（返回 `pong`）而不给 info，此时从错误页的 `sap-ui-version`、`/sap/bc/gui/sap/its/webgui` 的页面注释里反推。

### 信息泄露：/sap/public/info 与匿名路径

`/sap/public/info` 是 ABAP 栈的版本接口，返回 XML：

```xml
<info>
  <release>753</release>
  <kernel>753</kernel>
  <patch>0</patch>
  <dbname>HDB</dbname>
  <host>sapapp01</host>
  <dbhost>sapdb01</dbhost>
</info>
```

`release` 与 `kernel` 直接决定 CVE 匹配，`host`/`dbhost` 泄露内网拓扑。该接口通常**匿名可访问**，是 SAP 渗透的第一步。

其他匿名路径：

- `/sap/public/bc/ur/` — UME 用户管理服务，`/sap/public/bc/ur/UserList` 历史版本可匿名枚举用户
- `/sap/public/bc/icf/logoff` — 注销，确认 ICM 存活
- `/sap/bc/soap/rfc` — SOAP-over-HTTP 的 RFC 入口，匿名是否可用取决于 ICF 服务配置
- `/sap/bc/ping` — 返回 `pong`，最轻量的存活探测
- `/sap/admin` — 管理 servlet，部分版本目录列表开放
- `/irj/portal`、`/irj/portalapps/` — Java 栈门户，`/irj/portalapps/` 后接应用名可做目录遍历

`/sap/bc/soap/rfc` 的请求是标准 SOAP 1.1 envelope，`soapaction` 头指定函数模块名。匿名调用若成功，可直接执行 `RFC_PING`、`RFC_SYSTEM_INFO`、`TH_USER_LIST` 等只读函数。

### ABAP：RFC 调用与代码执行前提

ABAP 代码执行的核心是 **`RFC_ABAP_INSTALL_AND_RUN`**（以及历史上的 `SAPXPG`、`RPY_...` 系列）。该函数模块接受一段 ABAP 源码并编译执行，但它**要求调用者具备 `S_DEVELOP` 权限对象**（字段 `DEVCLASS`、`OBJTYPE`、`OBJNAME`、`P_GROUP`）。因此利用链是：

1. 拿到一个低权限但可调 RFC 的账号（默认 `DDIC`/`EARLYWATCH`，或匿名 RFC）
2. 检查该账号的权限：`RFC_SYSTEM_INFO`、`TH_USER_LIST`、`SUSR_...` 系列
3. 找可提权的函数模块：`BAPI_USER_CHANGE`（改自己权限）、`SUSR_ZBV_...`、`RFC_ABAP_INSTALL_AND_RUN`
4. 用 `S_DEVELOP` 执行任意 ABAP，落 `CALL 'SYSTEM' ID 'COMMAND'` 或 `CALL FUNCTION 'GUI_EXEC'`

相关函数模块与前提：

| 函数模块 | 作用 | 前提权限 |
|---|---|---|
| `RFC_PING` | 连通性测试 | 无 |
| `RFC_SYSTEM_INFO` | 返回系统 ID、host、kernel | 无 |
| `TH_USER_LIST` | 列出当前会话用户 | 无或 `S_ADMI_FCD` |
| `RFC_ABAP_INSTALL_AND_RUN` | 编译执行 ABAP 源码 | `S_DEVELOP` |
| `SAPXPG` / `SXPG_COMMAND_EXECUTE` | 执行 OS 命令 | `S_LOG_COM` |
| `BAPI_USER_CHANGE` | 修改用户（含 profile） | `S_USER_GRP` |
| `SUSR_ZBV_...` | 用户主数据分发 | `S_USER_GRP` |
| `RSBDC_PROGRAM` / `SUBMIT` | 提交报表程序 | `S_DEVELOP` 或程序权限 |

`SUBMIT` 与 `CALL TRANSACTION` 是 ABAP 注入的常见 sink：自研 RFC 若把用户输入拼进 `SUBMIT (lv_prog) ...` 或 `CALL TRANSACTION (lv_tcode)`，则可控程序名/事务码导致执行任意报表。`SE80`/`SE38` 是开发工作台，能进这两个事务基本等于能写代码。

### AS Java：反序列化与 J2EE 目录遍历

AS Java 栈的漏洞族与常规 Java 应用一致，但有 SAP 特有组件：

- **NetWeaver Portal（`/irj/`）**：`/irj/portal` 登录、`/irj/portalapps/<app>` 应用、`/irj/servlet/prt/portal/prtroot/...` 门户组件。目录遍历常出现在 `prtroot` 路径的 `..;/` 变形。
- **`/webdynpro/`**：Web Dynpro Java 应用，`/sap/bc/webdynpro/sap/<app>` 是入口。
- **CVE-2019-1091** 一类：AS Java 的 `ObjectInputStream` 反序列化，sink 常在 `com.sap.engine.services.*` 的 RMI/IIOP 或 `wsil` 接口。利用需要 gadget chain（CommonsCollections 等）或 SAP 自有 gadget。
- **CVE-2018-4843** 等 ICM 层漏洞：请求解析缺陷导致拒绝服务或信息泄露，常作为利用链的前置。
- **`/sap/admin`**：管理 servlet，部分版本未鉴权即可执行 JMX 操作。

Java 栈版本判断看 `/irj/portal` 的错误页：`com.sap.engine.frame.core.configuration.ConfigurationException` 之类会带出 build 号。

### SAProuter、Message Server 与横向

`SAProuter` 是 SAP 的专用代理，监听 `3299`，用 `saprouter` 协议做内网穿透。配置宽松时可用 `saprouter -P` 探测内网主机与端口。它常与 `sapxi_internet`（XI/PI 的互联网通道）一起出现，是边界穿透的关键。

`Message Server`（`3900`）的 `msjugl` 可枚举：

- logon group 名称与成员实例
- 每个实例的 host、Dispatcher 端口、Gateway 端口
- 系统 ID（SID）

拿到这些信息后，可直连 Dispatcher `3200`/Gateway `3300`，绕过 ICM 的 URL 过滤。**这是从「只能打 HTTP」升级到「能讲 SAP 协议」的关键一步。**

## 攻击链与解题流程

### Step 1：端口与服务测绘

> **目的**：确定实例号、双栈构成、可达组件。
> **命令**：`nmap -sV -p 8000,8001,3200,3201,3300,3301,3900,3901,3299,443,8443 --script sap-nw,sap-info <target>`
> **失败分支**：若端口全 filtered，尝试 `-Pn` 并换 `-T2` 降低触发 IDS；若只开 `443`，走 Web Dispatcher，后续所有路径需加 `/sap/` 前缀且注意 URL 规范化。

### Step 2：版本指纹

> **目的**：拿 `release`/`kernel`/`patch`，对齐 CVE 与 Note。
> **命令**：`curl -s http://target:8000/sap/public/info`；失败则 `curl -s http://target:8000/sap/bc/ping`；Java 栈 `curl -sI http://target:8000/irj/portal`。
> **失败分支**：若 `/sap/public/info` 403，试 `/sap/public/info?sap-client=001`、`/sap/public/bc/ur/`；若仍无，从错误页 HTML 注释、`/sap/bc/gui/sap/its/webgui` 的 `sap-ui-version` 反推。

### Step 3：匿名访问面枚举

> **目的**：找不需要认证就能调的 ICF 服务。
> **命令**：`for p in /sap/public/info /sap/public/bc/ur/ /sap/bc/soap/rfc /sap/bc/ping /sap/admin /irj/portal; do curl -s -o /dev/null -w "%{http_code} $p\n" http://target:8000$p; done`
> **失败分支**：若全 401，找登录页的 `sap-system-login` 表单，尝试默认口令 `DDIC`/`19920706`、`EARLYWATCH`/`support`、`SAP*`/`06071992`（仅演示环境，注意锁号）。

### Step 4：RFC 可达性验证

> **目的**：确认 `/sap/bc/soap/rfc` 是否匿名可调，能调哪些函数模块。
> **命令**：发 SOAP envelope 调 `RFC_PING`，成功后再调 `RFC_SYSTEM_INFO`、`TH_USER_LIST`。
> **失败分支**：若 SOAP 返回 `lookup of function RFC_PING failed`，说明 RFC 层可达但函数未授权，转试 `RFC_GET_FUNCTION_INTERFACE` 枚举；若返回 `soap:Fault` 且含 `ICF` 字样，说明 ICF 服务未激活，改走 `pyrfc` 直连 Gateway `3300`。

### Step 5：权限与提权路径

> **目的**：从当前账号权限推导到 `S_DEVELOP` 或 `S_LOG_COM`。
> **命令**：`pyrfc` 调 `BAPI_USER_GET_DETAIL` 看当前用户 profile；调 `SUSR_...` 查权限；尝试 `RFC_ABAP_INSTALL_AND_RUN`。
> **失败分支**：若 `S_DEVELOP` 缺失，找 `BAPI_USER_CHANGE` 给自己加 profile（需 `S_USER_GRP`）；若也不行，转 Java 栈反序列化或 ICM 层漏洞。

### Step 6：代码执行与横向

> **目的**：落命令执行，拿 OS shell，再向 DB/内网扩散。
> **命令**：ABAP 侧 `CALL 'SYSTEM' ID 'COMMAND'`；Java 侧反序列化 gadget；或 `SXPG_COMMAND_EXECUTE` 直接跑 OS 命令。
> **失败分支**：若 ABAP 沙箱限制 `CALL SYSTEM`，用 `OPEN DATASET` 写文件到 `/usr/sap/trans` 再用 `SXPG` 执行；若 Java gadget 全失败，回退到信息泄露 + 凭据复用。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
|---|---|---|---|
| 非默认实例号 | 目标实例非 `00` | 端口按 `80<nn>`/`32<nn>`/`33<nn>`/`39<nn>` 推导 | 扫描时枚举 `00`–`99` |
| Web Dispatcher 前置 | 只开 `443`/`8443` | 路径加 `/sap/`，用 `..;/`、`%2e%2e%2f` 绕规范化 | Dispatcher 的 URL 过滤较粗 |
| ICM 路径大小写 | 过滤器只匹配小写 | `/SAP/BC/SOAP/RFC`、`/sap/Bc/Soap/Rfc` | HTTP 方法大小写也要试 |
| SOAP action 变形 | WAF 拦 `RFC_ABAP_INSTALL_AND_RUN` | 用 `SOAPAction: "urn:sap-com:document:sap:soap:functions:mc-style"` + body 内函数名 | 名字可在 body 里而非 header |
| 匿名 RFC 被关 | `/sap/bc/soap/rfc` 401 | 直连 Gateway `3300` 用 `pyrfc` | 需网络可达，绕过 ICM ACL |
| `SAP*` 被锁 | 默认口令失败 | 试 `DDIC`/`19920706`、`EARLYWATCH`/`support` | 生产环境常禁用，注意锁号策略 |
| Java 反序列化 gadget 缺失 | 无 CommonsCollections | 用 SAP 自有 gadget 或 JNDI 注入 | 版本相关，需逐个试 |
| `/irj/portalapps/` 遍历 | 目录列表开 | `..;/`、`%252e%252e%252f` 双重编码 | 目标为读 `WEB-INF/web.xml` |
| Message Server 枚举 | `3900` 可达 | `msjugl` 拿 logon group 与实例列表 | 常用于找未加固的内网实例 |
| SAProuter 宽松 | `3299` 可达 | `saprouter -P` 探测内网 | 可做 socks 代理横向 |
| ABAP 注入点 | 自研 RFC 拼接 `SUBMIT` | 传程序名 `Z_...` 或 `(lv_prog)` 注入 | 需先有 RFC 调用权 |
| 报表导出接口 | `RSBDC_...`、`/sap/bc/abap/...` | 用 `SUBMIT ... AND RETURN` 触发 | 常被忽视的 sink |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
|---|---|---|
| nmap | 7.94+ | `sap-nw`、`sap-info` NSE 做端口与版本指纹 |
| pyrfc (sapnwrfc) | 3.x | Python 调 RFC，需 SAP NW RFC SDK |
| SAP NetWeaver ADT | Eclipse 插件 | 连 ABAP 后端读写源码、调函数 |
| RECON | 1.x | SAP 专用扫描器（非 recon-ng），枚举 ICF 服务与 RFC |
| saprouter | 7.xx | SAP 专用代理，`-P` 模式探测内网 |
| curl | 8.x | 手工发 SOAP envelope 与 `/sap/` 路径探测 |
| Burp Suite | 2024.x+ | 拦 SOAP、改 SOAPAction、重放 RFC |
| ysoserial | 0.0.6 | Java 反序列化 gadget 生成（需 SAP 适配链） |

以下脚本仅作模板，未在真实目标验证。

```python
# /sap/public/info 版本解析 + CVE 关键版本判断
import re, requests

BASE = "http://target:8000"

def get_info():
    r = requests.get(f"{BASE}/sap/public/info", timeout=10)
    if r.status_code != 200 or "<info>" not in r.text:
        return None
    out = {}
    for tag in ("release", "kernel", "patch", "dbname", "host", "dbhost"):
        m = re.search(rf"<{tag}>(.*?)</{tag}>", r.text, re.S)
        if m:
            out[tag] = m.group(1).strip()
    return out

info = get_info()
print(info)
if info:
    rel = int(info.get("release", "0") or 0)
    ker = int(info.get("kernel", "0") or 0)
    # 仅示意：不同 CVE 的受影响区间需按 SAP Note 核对
    if ker and ker < 749:
        print("[!] kernel < 749，检查 2019-2020 批次 ICM/Java 补丁")
    if rel and rel < 750:
        print("[!] release < 750，检查 S_DEVELOP 默认配置与 RFC 匿名")
```

```python
# pyrfc 调用骨架：连接 Gateway 并枚举系统信息
# 依赖：pip install pyrfc，且需 SAP NW RFC SDK 在 LD_LIBRARY_PATH
from pyrfc import Connection

conn = Connection(
    ashost="10.0.0.10",   # Dispatcher/Gateway 主机
    sysnr="00",          # 实例号
    client="001",        # 集团
    user="DDIC",
    passwd="19920706",
    lang="EN",
)

def call(fm, **params):
    try:
        res = conn.call(fm, **params)
        print(f"[+] {fm} ok:", str(res)[:500])
        return res
    except Exception as e:
        print(f"[-] {fm} fail:", e)
        return None

call("RFC_PING")
call("RFC_SYSTEM_INFO")
call("TH_USER_LIST")
# 危险：需 S_DEVELOP，仅在授权环境尝试
# call("RFC_ABAP_INSTALL_AND_RUN", PROGRAM="ZTEST", CODE=["WRITE / 'pwn'.", ""])
```

```bash
# /sap/ 路径族匿名可达性批量探测
BASE=http://target:8000
for p in /sap/public/info /sap/public/bc/ur/ /sap/bc/soap/rfc \
         /sap/bc/ping /sap/admin /irj/portal /sap/bc/gui/sap/its/webgui; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$BASE$p")
  size=$(curl -s --max-time 8 "$BASE$p" | wc -c)
  echo "$code  $size  $p"
done
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 只扫 `8000` | 漏掉非 `00` 实例 | 按 `80<nn>` 扫 `8000`–`8099` |
| 把 Dispatcher 当 HTTP | `3200` 返回二进制乱码 | 用 `pyrfc`/SAP GUI，不要用 curl |
| `/sap/public/info` 403 就放弃 | 误判无 ABAP 栈 | 试 `/sap/bc/ping`、`/sap/public/bc/ur/`、带 `sap-client` 参数 |
| 默认口令连打锁号 | 账号锁定、IP 封禁 | 每个账号最多 2 次，先确认演示环境 |
| SOAP action 写错 | `lookup of function ... failed` | 函数名放 body 的 `<urn:FM>` 里，header 用通用 urn |
| 误判 Java 栈为 ABAP | `/irj/` 404 但 `/sap/` 通 | 看错误页是否 `com.sap.engine` |
| `S_DEVELOP` 缺失仍硬打 | `RFC_ABAP_INSTALL_AND_RUN` 抛 `NOT_AUTHORIZED` | 先 `BAPI_USER_GET_DETAIL` 查 profile |
| 反序列化 gadget 不匹配 | `ClassNotFoundException` | 按 Java 版本换 gadget，或改 JNDI |
| 把 `SAProuter` 当 HTTP 代理 | 请求无响应 | 用 `saprouter -P` 协议，不是 CONNECT |
| Message Server 误判 | `3900` 开放但无 banner | 发 `msjugl` 的 NI 包，或换 `3901` 等实例号 |
| 忽略 Web Dispatcher | payload 被 302 到登录 | 检查 `Set-Cookie: SAP_SESSIONID_*` 与 `sap-usercontext` |
| 版本号只看 `release` | 补丁级别误判 | 同时看 `kernel` 与 `patch`，对齐 SAP Note |

## 进阶方向

- **ICM 请求走私与缓冲区溢出**：ICM 的 HTTP 解析在多个 Kernel 版本有缺陷，配合 Web Dispatcher 的 URL 规范化差异可做请求走私，绕过前置 ACL。
- **ABAP 的 `SAPXPG` 与 OS 命令白名单绕过**：`SXPG_COMMAND_EXECUTE` 依赖 `SXPGCOMMAND` 配置，若能改配置表或用 `CALL 'SYSTEM'` 变体，可绕过命令白名单。
- **AS Java 的 IIOP/RMI 入口**：除 HTTP 外，AS Java 还监听 IIOP（`tcp` 动态端口），反序列化 gadget 从 HTTP 转到 IIOP 常能绕过 WAF。
- **SAProuter 的横向代理**：`3299` 的 `saprouter -P` 可做端口转发，是进入 SAP 内网（DB 实例、其他应用服务器）的捷径。
- **HANA 与 ABAP 的联动**：S/4HANA 场景下，ABAP 应用服务器与 HANA 数据库的 `3<instance>15` 端口、`SYSTEM` 用户默认口令是另一条独立链。

## 参考来源

1. [SAP Support Portal: SAP Security Notes](https://me.sap.com/notes) — 访问于 2026-12-08
2. [NVD: CVE-2019-1091](https://nvd.nist.gov/vuln/detail/CVE-2019-1091) — 访问于 2026-12-08
3. [NVD: CVE-2018-4843](https://nvd.nist.gov/vuln/detail/CVE-2018-4843) — 访问于 2026-12-08
4. [SAP Help: Internet Communication Manager (ICM)](https://help.sap.com/docs/SAP_NETWEAVER_750/683c55c92d094f6db2633f0a2c4c1f6a/4b3b0b0e6b0d4a1ee10000000a42189b.html) — 访问于 2026-12-08
5. [pyrfc on PyPI](https://pypi.org/project/pyrfc/) — 访问于 2026-12-08
6. [nmap NSE: sap-nw](https://nmap.org/nsedoc/scripts/sap-nw.html) — 访问于 2026-12-08
7. [Onapsis Research Labs](https://onapsis.com/research) — 访问于 2026-12-08
8. [PortSwigger: Web Security Academy](https://portswigger.net/web-security) — 访问于 2026-12-08
