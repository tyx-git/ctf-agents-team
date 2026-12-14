---
title: CTF Web - 沙箱/蜜罐识别
categories: ["web"]
topics:
  - 沙箱指纹
  - 蜜罐识别
  - 行为抑制
  - 虚拟化检测
  - 浏览器农场
signals:
  - CPU 核数 1–2、内存小于 4GB、磁盘小于 60GB 且为固定容量
  - 主机名含 sandbox、analysis、malware、cuckoo、joe 等字样
  - /etc/passwd 用户数极少、无最近登录记录、shell 历史为空
  - DMI/SMBIOS 厂商为 QEMU、VMware、VirtualBox、Xen、KVM
  - MAC 地址 OUI 属于 00:05:69、00:0C:29、08:00:27、52:54:00 等虚拟化前缀
  - 时区固定 UTC、系统 uptime 很短、无用户最近文件
  - 无鼠标移动/键盘事件，或 `navigator.webdriver` 为 true
  - DNS 解析被劫持到内网模拟服务、外连一律超时
load_when: 当需要判断当前运行环境是沙箱、蜜罐还是真实主机，设计探测-抑制逻辑，或分析「样本无后续行为」的原因与检测点时加载。
---

# CTF Web - 沙箱/蜜罐识别
> **适用版本**：面向 Windows 10/11、主流 Linux 发行版与 Chromium 系浏览器；沙箱产品覆盖 Cuckoo/CAPE、Joe Sandbox、Any.Run、Windows Sandbox、Sandboxie 等。
> **最后更新**：2026-12-14
> **覆盖**：硬件/系统/网络/交互四维指纹、沙箱与蜜罐差异、探测-抑制决策、浏览器农场识别、行为断点检测。
> **参考**：MITRE ATT&CK T1497 及其子技术、Pafish/al-khaser 公开实现、Microsoft Windows Sandbox 文档。
> **边界**：与 `knowledge/web-upload-sandbox-evasion.md` 的分工：该文讲上传链路中文档/图片沙箱的重编码与解析绕过，本文讲运行期对分析环境（沙箱、蜜罐、浏览器农场）的识别与行为抑制。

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

1. **CPU 与内存偏低**：`nproc` 返回 1–2、`MemTotal` 小于 4GB → 指向资源受限的分析沙箱；真实办公机通常 4 核以上、8GB 以上。
2. **主机名异常**：`hostname` 含 `sandbox`、`analysis`、`malware`、`cuckoo`、`joe`、`test` → 指向预置分析环境。
3. **用户与登录痕迹稀少**：`/etc/passwd` 只有 root 与一两个服务用户、`last` 无记录、`~/.bash_history` 为空 → 指向一次性快照。
4. **虚拟化厂商字符串**：`dmidecode -s system-manufacturer` 返回 QEMU、VMware, Inc.、innotek GmbH、Xen、Microsoft Corporation（Hyper-V）→ 指向虚拟机而非物理机。
5. **MAC OUI 命中虚拟化前缀**：`ip link` 显示 `00:05:69`、`00:0c:29`、`00:50:56`、`08:00:27`、`52:54:00`、`00:15:5d` → 指向 VMware/VirtualBox/KVM/Hyper-V。
6. **时间线过短**：`uptime` 小于 10 分钟、文件系统里没有最近打开文档、浏览器无历史 → 指向刚克隆的沙箱镜像。
7. **时区与语言固定**：`timedatectl` 显示 UTC、`LANG=C`，而目标业务位于 +08:00 → 指向默认配置的分析环境。
8. **网络被模拟**：DNS 查询返回内网地址、HTTP 外连超时但本地有响应、证书为自签 → 指向 INetSim/FakeNet 类网络模拟。
9. **浏览器自动化特征**：`navigator.webdriver === true`、`window.chrome` 缺失、插件列表为空、屏幕尺寸异常 → 指向无头浏览器或浏览器农场。
10. **无交互事件**：页面加载后长时间无 `mousemove`/`keydown`/`scroll`，`document.hasFocus()` 为 false → 指向自动分析而非真人访问。

残留证据/检测点：沙箱侧会记录探测性读取（`/proc/cpuinfo`、`/sys/class/dmi/id/*`、`GetSystemInfo`）、异常 `sleep` 与进程提前退出；这些行为在宿主机日志中形成明显断点。

## 核心知识点

### 环境指纹的四个维度

| 维度 | 典型探针 | 沙箱特征 | 真实主机特征 |
| --- | --- | --- | --- |
| 硬件 | CPU 核数、内存、磁盘、DMI | 固定小容量、QEMU/VMware 厂商串 | 容量不一、厂商为整机品牌 |
| 系统 | 主机名、用户、uptime、时区 | 名称含分析词、用户极少、UTC | 用户多、时区本地化 |
| 网络 | DNS、外连、证书 | 解析到内网、外连超时、自签证书 | 正常公网解析、真实证书 |
| 交互 | 鼠标、键盘、焦点、剪贴板 | 无事件、无焦点、剪贴板空 | 有轨迹、有焦点变化 |

单维命中不足以定性：很多云主机也 1–2 核、UTC 时区。至少两维同时命中才提高判定置信度。

### 沙箱与蜜罐的差异

- **沙箱**：自动执行、限时观察、以行为日志为核心，通常不期望「骗过」样本，而是尽量暴露行为。特征是资源受限、网络模拟、快照回滚。
- **蜜罐**：以诱捕为目标，伪装成真实业务，强调交互与长期驻留；可能给足资源、开放真实网络，但会记录所有连接与凭据尝试。
- **浏览器农场**：真实或半真实的浏览器环境，用于观察钓鱼页、恶意广告与点击链；交互由脚本模拟或人工操作。

对抗策略不同：沙箱适合「探测到就退出」，蜜罐适合「识别后给假数据」，浏览器农场则要判断「是否有真人交互」。把三者混为一谈会导致策略错误——对蜜罐直接退出反而暴露意图。

### 探测-决策模式：sleep、退出、降级

常见决策有三种：

1. **sleep 拖延**：`sleep 300` 或分阶段 sleep，拖过沙箱观察窗口（通常 2–5 分钟）。代价是真实用户也会感到卡顿，且长 sleep 本身是强特征。
2. **直接退出**：探测到虚拟化立即 `exit`。代价是「无后续行为」被记录为行为断点，反而说明样本有环境感知。
3. **降级执行**：在沙箱里只做无害动作（写临时文件、访问正常站点），在真实环境才执行后续。代价是实现复杂度高，需要可靠的环境判定。

更高阶的是「时间加速检测」：用 `rdtsc`/`performance.now()` 测量 `sleep` 实际耗时，若沙箱加速时钟则识破。这类检测本身也会被沙箱记录为可疑指令序列。

### 浏览器农场与无头浏览器识别

浏览器侧的指纹分三类：

- **自动化标志**：`navigator.webdriver`、CDP 注入痕迹（`window.cdc_*`）、缺失的 `chrome.runtime`。
- **环境一致性**：UA 与 `navigator.platform` 是否匹配、屏幕尺寸与窗口尺寸、时区与 IP 地理位置是否一致。
- **行为特征**：鼠标轨迹是否为直线/瞬移、点击间隔是否恒定、页面停留时间是否过短。

浏览器农场常用真实浏览器 + 代理池，前两类可被伪造，行为特征才是难点。反过来，防御方也用行为特征识别「假用户」，这是一场对称对抗。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| CPU/内存/磁盘探测 | 长期 | 沙箱资源固定 | 条件可用（云主机也会低配，需多维交叉） |
| DMI/SMBIOS 厂商串 | 长期 | 可读 DMI | 条件可用（易被沙箱伪造） |
| MAC OUI 判断 | 长期 | 能读到网卡地址 | 条件可用（可随机化 MAC） |
| 进程/服务列表探测 | 长期 | 可枚举进程 | 条件可用（沙箱可隐藏 VM 工具进程） |
| `navigator.webdriver` | Chrome 63+ | 无头/自动化模式 | 条件可用（可被 patch 掉） |
| 鼠标轨迹/焦点检测 | 长期 | 有前端执行权 | 可用（最难伪造，但依赖真实用户） |
| 时间加速检测（rdtsc） | 长期 | 能执行原生代码 | 条件可用（虚拟化时钟可配置） |
| 仅靠 `sleep` 拖时间 | 长期 | 沙箱观察窗口短于 sleep | 已失效（现代沙箱支持长时观察与快照恢复） |
| 检测 VM 工具进程即退出 | 长期 | 沙箱未隐藏进程 | 已失效（主流沙箱已做进程隐藏） |

### 检测视角：探测性读取与行为断点

沙箱/蜜罐的检测点不在「样本做了什么」，而在「样本在判断环境」：

- **探测性读取**：短时间内读取 `/proc/cpuinfo`、`/sys/class/dmi/id/product_name`、`HKLM\HARDWARE\DESCRIPTION`、`GetSystemInfo`，且读取后无业务动作。
- **异常 sleep**：进程在无网络、无文件操作的情况下长时间睡眠，或 sleep 时长恰好等于沙箱超时。
- **行为断点**：启动后 2 秒内退出、无子进程、无网络连接，与同类样本的正常行为曲线偏离。
- **蜜罐诱捕**：访问了页面中不可见的链接/表单字段、使用不存在的凭据登录，说明在扫描蜜罐。

残留证据/检测点：EDR 的 API 调用序列、沙箱报告的「反分析」标签、蜜罐的访问日志与凭据尝试记录。

## 攻击链与解题流程

### Step 1 采集硬件与系统指纹

**目的**：用最小代价判断资源规格与系统身份，建立第一层置信度。

**命令**：

```bash
nproc; free -h | awk '/Mem:/{print $2}'; df -h / | tail -1
hostname; uptime -p; timedatectl 2>/dev/null | grep -E 'Time zone|Local time'
cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null
```

**失败分支**：容器内 `/sys/class/dmi/id/*` 不存在或返回 `None`，说明是容器而非完整 VM；改用 `/proc/1/cgroup` 与 `/.dockerenv` 判断容器化，不要把「读不到 DMI」当成真实主机。

### Step 2 识别虚拟化与容器痕迹

**目的**：区分物理机、虚拟机、容器三种环境，决定后续策略。

**命令**：

```bash
systemd-detect-virt 2>/dev/null || echo "no systemd-detect-virt"
ip -o link show | awk '{print $2, $17}'
grep -Ei 'hypervisor|vmware|virtualbox|kvm|qemu' /proc/cpuinfo | head -5
ls -la /.dockerenv /run/.containerenv 2>/dev/null
```

**失败分支**：`systemd-detect-virt` 返回 `none` 但 MAC OUI 命中虚拟化前缀，说明是嵌套虚拟化或 MAC 被伪造；以 DMI + CPUID hypervisor 位 + 磁盘型号三者交叉，不要只信单一工具。

### Step 3 检查网络与时间一致性

**目的**：判断网络是否被模拟、时区是否与目标业务匹配。

**命令**：

```bash
getent hosts example.com; curl -sS -m 5 -o /dev/null -w '%{http_code} %{remote_ip}\n' https://example.com
date -u; date; cat /etc/timezone 2>/dev/null
dig +short TXT whoami.akamai.net 2>/dev/null || true
```

**失败分支**：DNS 返回内网地址或全部超时，可能是 INetSim/FakeNet 模拟；改用 ICMP/TCP 握手时间与 TLS 证书 issuer 判断，不要用「ping 不通」直接判定沙箱——真实隔离网络也会不通。

### Step 4 浏览器与交互指纹

**目的**：在 Web 场景下判断访问者是真人、无头浏览器还是浏览器农场。

**命令**：

```javascript
// 在页面控制台执行，只读采集，不修改页面
const fp = {
  webdriver: navigator.webdriver,
  ua: navigator.userAgent,
  platform: navigator.platform,
  languages: navigator.languages,
  plugins: navigator.plugins.length,
  screen: [screen.width, screen.height, screen.colorDepth],
  tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
  focus: document.hasFocus(),
  chrome: typeof window.chrome,
};
console.table(fp);
```

```python
# Playwright 侧对照：检查自动化标志与事件是否真实产生
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    pg = b.new_page()
    pg.goto("http://<target>/")
    print(pg.evaluate("navigator.webdriver"), pg.evaluate("document.hasFocus()"))
    b.close()
```

**失败分支**：`navigator.webdriver` 被 patch 为 false 时，改看 CDP 注入痕迹（`window.cdc_*`）、`chrome.runtime` 是否存在、事件 `isTrusted` 是否为 true；单看一个字段会被反检测绕过。

### Step 5 决策与行为验证

**目的**：把探测结果转成「继续/延迟/退出」的策略，并验证策略不会在真实环境误伤。

**命令**：

```bash
python env_score.py --json
```

```python
# env_score.py：只读评分，不执行任何破坏性动作
import json
import os
import shutil
import socket
import subprocess
import sys

score = 0
reasons = []

def add(cond, weight, reason):
    global score
    if cond:
        score += weight
        reasons.append(reason)

add(os.cpu_count() is not None and os.cpu_count() <= 2, 2, "cpu<=2")
add(shutil.disk_usage("/").total < 60 * 1024**3, 1, "disk<60G")
add(any(k in socket.gethostname().lower() for k in ("sandbox", "analysis", "malware", "cuckoo")), 3, "hostname")
add(os.path.exists("/.dockerenv"), 1, "docker")
add(not os.path.exists("/sys/class/dmi/id/product_name"), 1, "no-dmi")
print(json.dumps({"score": score, "reasons": reasons}, ensure_ascii=False))
sys.exit(0)
```

**失败分支**：评分在真实主机上也偏高（云主机、容器化办公环境），说明阈值过严；用目标环境的基线样本重新校准权重，并把「评分」当参考而非硬开关。

残留证据/检测点：`env_score.py` 读取的 `/sys/class/dmi/id/*`、`/proc/cpuinfo`、`/.dockerenv` 都会在沙箱的 API 监控中留下读取记录；短时间集中读取 + 无业务动作是典型反分析行为。

## 常见变体与绕过

1. **短 sleep**：只 sleep 数秒，拖过首轮启发式扫描；差异是对长时观察沙箱无效。
2. **长 sleep + 分段**：分多次 sleep，每次之后检查环境是否变化；差异是总时长可能超过沙箱窗口，真实用户感知明显。
3. **多阶段延迟执行**：首次访问只落一个无害标记，隔天再触发；差异是需要持久化，沙箱快照通常不跨天。
4. **时间加速检测**：用 `rdtsc`/`performance.now()` 比对 sleep 实际耗时；差异是虚拟化时钟可配置，且指令序列本身可疑。
5. **交互门槛**：只有检测到真实鼠标轨迹/键盘事件才继续；差异是无头环境直接跳过，蜜罐人工交互可能骗过。
6. **浏览器指纹组合**：UA、时区、语言、屏幕、WebGL 渲染器联合判断；差异是伪造成本高，容易误伤真实用户。
7. **蜜罐诱捕识别**：检查页面中不可见链接、隐藏表单字段、异常简单的登录框；差异是蜜罐可故意布置这些诱饵。
8. **网络模拟识别**：对已知域名做 DNS/TLS/HTTP 三层比对，发现证书 issuer 或 IP 段异常；差异是 INetSim 类工具可配置得更像真实网络。
9. **进程/服务隐藏检测**：枚举 VM 工具进程（`vmtoolsd`、`VBoxService`）与服务；差异是主流沙箱已隐藏，命中率下降。
10. **环境变量与路径**：检查 `%TEMP%` 路径、用户目录结构、最近文件；差异是快照环境通常干净得反常。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `Pafish` | 公开的反沙箱/反虚拟机检测工具 | 输出各项检测结果，适合做基线对照 |
| `al-khaser` | 反虚拟机/反调试检测集合 | 覆盖广，误报也需评估 |
| `systemd-detect-virt` | Linux 虚拟化检测 | 返回 `kvm`/`vmware`/`docker` 等 |
| `dmidecode` | DMI/SMBIOS 读取 | 需 root，容器内常不可用 |
| `lscpu` | CPU 型号与虚拟化标志 | 看 `Hypervisor vendor` 字段 |
| `free`/`df` | 内存与磁盘规格 | 低配是辅助信号 |
| `getmac`/`ip link` | MAC OUI | 对照虚拟化前缀表 |
| `Playwright` | 无头浏览器对照实验 | 检查 `webdriver`、焦点、事件 |
| `Wireshark` | 网络模拟识别 | 看 DNS 响应与 TLS 证书 |
| `FakeNet-NG` | 模拟网络服务 | 用于搭建测试环境，不用于生产 |
| `Volatility 3` | 内存取证 | 分析沙箱快照中的进程与网络痕迹 |

只读环境巡检脚本（输出评分与理由，不修改系统）：

```python
#!/usr/bin/env python3
# 用法: python env_probe.py
# 只读：采集环境指纹并打分，供人工复核
import json
import os
import platform
import shutil
import socket
import subprocess

CHECKS = []


def check(name, weight, fn):
    try:
        hit = bool(fn())
    except Exception:
        hit = False
    CHECKS.append({"name": name, "weight": weight, "hit": hit})


check("cpu<=2", 2, lambda: (os.cpu_count() or 8) <= 2)
check("disk<60G", 1, lambda: shutil.disk_usage("/").total < 60 * 1024**3)
check("hostname-keyword", 3, lambda: any(
    k in socket.gethostname().lower() for k in ("sandbox", "analysis", "malware", "cuckoo")))
check("docker", 1, lambda: os.path.exists("/.dockerenv"))
check("no-dmi", 1, lambda: not os.path.exists("/sys/class/dmi/id/product_name"))
check("uptime<10m", 1, lambda: float(open("/proc/uptime").read().split()[0]) < 600)

score = sum(c["weight"] for c in CHECKS if c["hit"])
print(json.dumps({
    "score": score,
    "max": sum(c["weight"] for c in CHECKS),
    "platform": platform.platform(),
    "checks": CHECKS,
}, ensure_ascii=False, indent=2))
```

脚本只回答「像不像沙箱」，不回答「是不是」；评分高时应结合目标业务的实际部署形态（云主机、容器平台）校准，避免把正常基础设施误判为分析环境。

残留证据/检测点：脚本读取的 `/proc/uptime`、`/.dockerenv`、`/sys/class/dmi/id/product_name` 会在沙箱监控中形成集中读取序列；若脚本随后立即退出，行为断点更明显。

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 只看 CPU 核数就判定沙箱 | 云主机也常见 1–2 核 | 结合内存、磁盘、DMI、uptime 多维判断 |
| 认为 `navigator.webdriver` 可靠 | 可被 patch 或代理层改写 | 同时检查 CDP 痕迹、`chrome.runtime`、事件 `isTrusted` |
| 把「ping 不通」当沙箱 | 真实隔离网络同样不通 | 用 DNS/TLS/HTTP 多层探测 |
| 长 sleep 能骗过所有沙箱 | 现代沙箱支持长时观察 | 记录 sleep 实际耗时与沙箱超时配置 |
| 探测到虚拟化就退出 | 无后续行为本身是强特征 | 记录退出前的 API 序列，评估是否更可疑 |
| 忽略容器环境 | 容器不是 VM，DMI 读不到 | 检查 `/.dockerenv`、cgroup、PID 1 |
| 用真实用户环境测试 | 可能误伤或泄露样本 | 在隔离沙箱与真实基线各跑一次对照 |
| 把浏览器农场当普通沙箱 | 农场有真实浏览器与交互 | 看行为轨迹与焦点变化，而非仅看 UA |

## 进阶方向

1. **多维评分模型**：把硬件/系统/网络/交互特征做成加权模型，用真实主机与沙箱样本校准阈值。
2. **时间加速检测**：研究 `rdtsc`、`clock_gettime`、`performance.now()` 在虚拟化下的偏差，建立可复现的检测。
3. **蜜罐诱捕反制**：分析蜜罐的隐藏链接、假表单、假凭据设计，识别「过度诱捕」特征。
4. **浏览器指纹一致性**：研究 UA/时区/语言/WebGL/Canvas 的一致性校验，评估伪造成本。
5. **行为断点建模**：用沙箱报告构建「正常样本 vs 反分析样本」的行为曲线，量化退出/睡眠的异常度。

## 参考来源

1. [MITRE ATT&CK T1497 Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/)（访问于 2026-12-14）
2. [MITRE ATT&CK T1497.001 System Checks](https://attack.mitre.org/techniques/T1497/001/)（访问于 2026-12-14）
3. [MITRE ATT&CK T1497.002 User Activity Based Checks](https://attack.mitre.org/techniques/T1497/002/)（访问于 2026-12-14）
4. [MITRE ATT&CK T1497.003 Time Based Evasion](https://attack.mitre.org/techniques/T1497/003/)（访问于 2026-12-14）
5. [Pafish 官方仓库](https://github.com/a0rtega/pafish)（访问于 2026-12-14）
6. [al-khaser 官方仓库](https://github.com/LordNoteworthy/al-khaser)（访问于 2026-12-14）
7. [Microsoft Learn Windows Sandbox 安装](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install)（访问于 2026-12-14）
8. [Sandboxie-Plus 下载与文档](https://sandboxie-plus.com/downloads/)（访问于 2026-12-14）
