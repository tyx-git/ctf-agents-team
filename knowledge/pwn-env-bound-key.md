---
title: CTF Pwn - 环境绑定密钥
categories: ["pwn"]
topics:
  - 环境指纹派生密钥（CPUID/卷序列号/MAC/主机名）
  - 换机即失效的判定与失效矩阵复现
  - 克隆、补丁与等价环境的构造
  - 绑定源可伪造性与成本分级
  - 绑定密钥的离线重算与验证
signals:
  - 换机、改 MAC 或改主机名后样本静默退出，无崩溃也无输出
  - 解码前密集调用 GetVolumeInformationW / GetAdaptersInfo / cpuid
  - 密钥长度恰好等于某个环境字段（4 字节卷序列号、6 字节 MAC、定长主机名）
  - 快照回滚后仍能运行，重装系统或重格式化后立即失效
  - 同一镜像在云主机可跑、在本地虚拟机不可跑
  - 重启后第一次能跑、再跑失败（uptime 或时间窗口绑定）
  - 校验失败路径输出固定假明文，或直接 ExitProcess(0)
load_when: 当样本换机即静默退出、解码前出现环境查询调用，需要判定绑定源、伪造环境或离线重算密钥时加载本文
---

# CTF Pwn - 环境绑定密钥

> **适用版本**：Windows 7–11 / Server 2016–2025 与 Linux 4.x–6.x 用户态绑定；派生算法本身与平台无关
> **最后更新**：2026-12-14
> **覆盖**：绑定源清单与伪造成本、派生方式、克隆与补丁、时间与 tick 绑定、离线重算
> **参考**：MITRE T1480.001、Win32 卷/网卡/主机名 API、PE-sieve
> **边界**：本文只讲绑定与派生，不展开解码调度与哈希流构造；后者见 `pwn-hash-driven-decoder.md`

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

| 看到的现象 | 意味着什么 | 下一步 |
|---|---|---|
| 换一台机器就跑不出明文，进程退出码 0 | 典型环境绑定，不是崩溃也不是反调试 | 做失效矩阵：主机名 / MAC / 卷 / 重启 / 用户逐项变 |
| 重装系统后失效、`dd` 恢复镜像后又能跑 | 绑定项随磁盘镜像走（卷序列号或文件里的 GUID） | 对比恢复前后卷序列号与 MachineGuid |
| 换网卡或禁用网卡即失效 | 绑定 MAC 或适配器枚举顺序 | `ipconfig /all` 记下全部适配器再试 |
| 改主机名后失效，改回原名恢复 | 绑定 NetBIOS/DNS 主机名或其哈希 | 用 `GetComputerNameW` 的值而非环境变量 |
| 重启后第一次能跑、第二次不能 | tick/uptime 或时间窗口绑定 | 记录进程启动时的 `GetTickCount64` 与系统时间 |
| 删除某个注册表键后失效 | 绑定 MachineGuid、域 SID 或安装信息 | 用 Process Monitor 只看 RegQueryValue |
| 云主机能跑、本地 VM 不能 | 绑定 SMBIOS/CPUID，虚拟化层字段不同 | 抓 CPUID 叶 0 与 0x40000000、SMBIOS UUID |
| 登录方式从控制台换成 RDP 后失效 | `GetComputerNameW` 在客户端会话返回服务器名 | 回到控制台会话执行，或 hook 该 API |
| 解码函数前只有一条 `cpuid`，没有 API 调用 | 直接用 CPUID 叶/特性位当密钥材料 | 静态读出叶号，动态比对两机返回值 |
| 失败时输出全 `0x41` 或固定串 | 校验失败走“假解码”，用来伪装成功 | 把校验点当 oracle，逐字节改环境值看输出变化 |

## 核心知识点

### 绑定源清单与可伪造性分级

绑定源的价值由两件事决定：稳定（同一台机器反复读一致）和难伪造（换机改写成本高）。这两点在 CTF 里常常不一致：越容易读到的源，往往也越容易改，真正棘手的只剩 CPUID 与 SMBIOS 这类要动虚拟化层的项。

| 绑定源 | 获取方式 | 稳定性 | 伪造成本 |
|---|---|---|---|
| 卷序列号 | `GetVolumeInformationW` 的 `lpVolumeSerialNumber` | 格式化时分配，重格式化才变 | 中：需重格式化或改卷元数据；镜像复制会带走 |
| 计算机名（NetBIOS） | `GetComputerNameW` | 开机时从注册表读取，改名需重启 | 低：改注册表 + 重启，或直接改 API 返回 |
| DNS 主机名/域 | `GetComputerNameExW` | 随网络配置变化 | 低：改 DNS 后缀即可 |
| MAC 地址 | `GetAdaptersInfo` / `GetAdaptersAddresses` | 换网卡即变，虚拟网卡可自定义 | 低：驱动属性里改，或 hook |
| MachineGuid | `HKLM\SOFTWARE\Microsoft\Cryptography` | 安装时生成 | 低：管理员可直接改，克隆镜像会复制 |
| CPUID 叶/特性位 | `cpuid` 指令 | 同型号 CPU 一致 | 高：只能虚拟化层掩码；用户态 hook 拦不住指令 |
| SMBIOS UUID | WMI `Win32_ComputerSystemProduct` | 主板/虚拟机配置固定 | 高：需虚拟化层或驱动 |
| tick/uptime | `GetTickCount64` | 每次开机归零 | 中：需重启或内核改，冻结时间成本高 |

一个反直觉的结论：卷序列号被 APT41 一类样本用作 RC5 密钥材料，不是因为它难伪造，而是因为它**随磁盘镜像走**——把目标磁盘克隆到分析机，密钥就自动复现了。这也解释了为什么“换机失效”的样本常常在快照回滚后依旧能跑。

### 派生方式：直接切片、KDF、还是当盐

三种用法在反汇编里长得完全不同，识别错会导致重算永远差几位：

- **直接切片**：把 4 字节卷序列号当 RC5/AES 密钥，或把主机名按 `MAX_COMPUTERNAME_LENGTH` 截断后补齐。特征是密钥缓冲区长度等于某个 API 的输出长度。
- **当盐**：`key = H(env ‖ seed)` 或 `H(seed ‖ env)`，环境值只参与哈希。特征是常量 seed 与 API 返回值同时出现在同一段栈帧。
- **当索引**：`env % N` 选表项，密钥仍在样本里。特征是除法和取模，环境只影响选哪一项——这种情况换机只会换表，不会彻底废。

区分“盐”和“索引”的快速办法：改一个字节的环境值，如果明文从第 0 字节起全乱，是盐；如果只有部分偏移变化或完全不变，是索引。

### 克隆与伪装：把目标环境搬到本地

优先级从高到低：**克隆目标环境 > 补丁返回值 > 离线重算**。克隆最省事且最不容易漏绑定项，只要拿到题目给的虚拟机镜像，整盘复制后连卷序列号都一致。

- 克隆虚拟机时要保留 UUID、MAC、磁盘序列号；VMware 的“复制”与“克隆”对 UUID 的处理不同，宁可手工复制虚拟磁盘文件再挂载。
- 补丁返回值适合单点绑定：在 `GetVolumeInformationW` 返回处把 `lpVolumeSerialNumber` 指向的内存改成目标值，注意 4 字节小端。
- 离线重算适合已经拿到派生式和全部输入的情况，完全不跑样本，风险最低但也最容易漏项。

### 时间与 tick 绑定

`GetTickCount64` 返回开机以来的毫秒数，重启即归零；这类绑定的样本通常只在开机后某个窗口内运行。PUBLOAD 把卷序列号、计算机名、用户名与 tick count 一起拼进密钥，四个源里改任何一个都会失效。

CTF 里的处理顺序：先看样本是否在启动时读取一次时间并存进全局变量（静态可见），是则直接在调试器里改这个全局值；其次才考虑改系统时间。Linux 下 `libfaketime` 能覆盖 `clock_gettime`，但对 `rdtsc` 无效。

### 判定“真绑定”还是“假绑定”

不是所有“换机失效”都是密钥绑定，也可能是反调试或授权校验。判据：

1. 用 PE-sieve 看失败时是否已有解码后的可执行页——有页说明密钥对了、失败在后面，是另一种校验。
2. 在失败分支前下断，看 `cmp` 的两侧是否来自环境 API 的返回值。
3. 改一个环境字段后重新跑，若错误码或输出发生变化（而不是完全无输出），说明该字段确实参与判定。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入/窗口 | 当前状态 | 被谁取代或压制 |
|---|---|---|---|
| 卷序列号派生（APT41 式） | 长期可用 | 可用 | 克隆 VM 后直接复现，实际门槛在拿镜像 |
| 多源组合（PUBLOAD 式） | 2023–2024 活跃 | 可用 | 单点 hook 不够，需全量仿真层 |
| `GetAdaptersInfo` 取 MAC | Win2000 起 | 条件可用 | Win10 起适配器顺序未定义，改 `GetAdaptersAddresses` + `IfIndex` |
| CPUID 直读 | 长期可用 | 可用 | hypervisor 可掩码叶 0x40000000；用户态 hook 无效 |
| `GetComputerNameW` | Win2000 起 | 可用 | 客户端会话返回服务器名，容易被误判 |
| MachineGuid 绑定 | Vista 起 | 可用 | 管理员可写、克隆即复制，安全性弱 |
| tick/uptime 绑定 | 长期可用 | 条件可用 | 重启即废；需内核态或时间冻结 |
| SMBIOS UUID 绑定 | 长期可用 | 可用 | 需虚拟化层改，CTF 中几乎只能克隆镜像 |

2025–2026 的变化不在绑定源本身，而在检测侧：MITRE 把这类行为归入 T1480.001 并给出检测策略 DET0474（环境枚举 → 解密 → 执行的行为链），而调用栈归因（Elastic，2025-06）把“刚解码就执行”的页按 `image_rwx`/`unbacked_rwx` 分类。也就是说，绑定让分析者头疼，但绑定失败后的执行行为反而更容易被检出。

## 攻击链与解题流程

### Step 1 建立失效矩阵

**目的**：用最少实验定位绑定的维度，而不是一上来就逆算法。

**命令**：

```bash
# 每次只改一个维度，记录是否出现明文
setx /M COMPUTERNAME TESTBOX    # 需重启；或直接改 API 返回值更快
ipconfig /all                    # 记录全部适配器与 MAC
wmic csproduct get uuid,identifyingnumber
reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid
```

**失败分支**：改主机名需要重启，重启又可能触发 tick 绑定，两类变量混在一起。改用 x64dbg 在 `GetComputerNameW` 返回处直接改缓冲区，避免真改环境。

### Step 2 枚举环境查询点

**目的**：拿到完整的绑定项集合，防止“补了一个还有三个”。

**命令**：

```bash
rabin2 -i ./sample | grep -Ei 'volume|adapter|computername|cpuid|tick'
objdump -d -M intel ./sample | grep -B3 -A6 'cpuid'
# Windows 动态：x64dbg 下 bp GetVolumeInformationW / GetAdaptersInfo / GetComputerNameW
```

**失败分支**：样本动态解析 API（`GetProcAddress` + 字符串混淆），导入表里看不到。改在 `LdrGetProcedureAddress`/`GetProcAddress` 返回处下断，记录每次解析的名字；或直接用 API Monitor 按 DLL 过滤。

### Step 3 抽取目标值

**目的**：得到目标机器上的真实环境值，而不是本机的。

**命令**：

```bash
# 在授权的目标环境（CTF 题目虚拟机）内采集
python env_key.py
wmic csproduct get uuid
cpuid -1 -r | head        # Linux；Windows 用 coreinfo 或自写 __cpuid
```

**失败分支**：拿不到目标机（只能拿到样本）。此时从样本自身找线索：配置文件、日志、注册表备份、安装包里的机器绑定文件；都没有就只能走离线重算，用已知明文验证派生式。

### Step 4 构造等价环境

**目的**：让样本自己算出正确密钥，避免逆完整派生式。

**命令**：

```bash
# 方案 A：整盘克隆目标 VM，保留 UUID/MAC/卷序列号
# 方案 B：断点处改返回值（x64dbg，返回缓冲区指针在栈上）
# 方案 C：Frida hook 环境 API
frida -f sample.exe -l env_hook.js
```

**失败分支**：hook 后仍失败，说明有 API 之外的源（CPUID 直读、SMBIOS、时间）。用 `cpuid` 指令扫描确认；若是 CPUID，只能改虚拟化层参数或换同型号 CPU 的机器。

### Step 5 离线重算并验证

**目的**：把绑定彻底剥离，产出可复现的明文与后续分析材料。

**命令**：

```python
key = fnv1a(b"TESTBOX|" + bytes.fromhex("EA2C575B"))   # 派生式按样本实际实现替换
plain = bytes(a ^ b for a, b in zip(ct, keystream(key, len(ct))))   # keystream 见第 15 篇的 ks_block
```

**失败分支**：解出的头部不是 `MZ`/`ELF` 而是乱码，多半是拼接顺序或编码不同（UTF-16LE 主机名、hex 文本 vs 原始字节）。把两种编码、两种字节序都试一遍，再比对长度字段。

## 常见变体与绕过

### 变体 1 卷序列号派生 RC5 密钥（APT41 式）

把卷序列号（或其哈希）补零到 8 字节作 RC5 key 材料。识别点：密钥长度 4 或 8、无长表；破解点：克隆磁盘或重格式化时指定序列号。

### 变体 2 四源组合（PUBLOAD 式）

卷序列号 + 计算机名 + 用户名 + tick count 拼接后哈希。识别点：四个源在同一函数里依次取用；破解点：逐项 hook，注意 tick 是启动时快照，改全局变量即可。

### 变体 3 仅计算机名

TONESHELL 一类只用计算机名。识别点：`GetComputerNameW` 后紧跟哈希；破解点：改名需重启，优先改 API 返回缓冲区。

### 变体 4 主机名派生（ROKRAT 式）

以主机名作密钥材料，常见形状是 `key = H(hostname)`，并把主机名转大写或补零到 `MAX_COMPUTERNAME_LENGTH`（15）。识别点：哈希输入长度固定 15/16；破解点：注意大小写与填充方式。

### 变体 5 MAC + 适配器序

取第一块非回环网卡的 6 字节 MAC。识别点：`GetAdaptersInfo` 遍历链表；破解点：Win10 起顺序未定义，必须遍历全部适配器逐个试，而不是只取第一块。

### 变体 6 CPUID 叶与特性位

用叶 0 的厂商串、叶 1 的特性位或叶 0x40000000 的 hypervisor 串作密钥材料。识别点：`cpuid` 后紧跟移位/异或；破解点：用户态 hook 无效，需在虚拟化层改（QEMU `-cpu`）或换同型号机器。

### 变体 7 MachineGuid / 域 SID

读注册表 GUID 或 `LookupAccountName` 得到的 SID。识别点：`RegQueryValueExW` 后跟哈希；破解点：注册表可直接写，注意 32/64 位视图与 GUID 的连字符格式。

### 变体 8 组合 + 时间窗口

除了环境值还校验当前时间落在某个区间，过期即退出。识别点：`GetSystemTimeAsFileTime` 与常量比较；破解点：改比较分支或冻结时间，注意 NTP 会把你改的时间拉回去。

## 工具与脚本模板

| 工具 | 用途 | 最小命令 / 接口 |
|---|---|---|
| `wmic` | 取 SMBIOS UUID 与整机序列号 | `wmic csproduct get uuid,identifyingnumber` |
| `reg` | 读 MachineGuid | `reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid` |
| `ipconfig` | 看全部适配器与 MAC 顺序 | `ipconfig /all` |
| `vol` | 看卷标（序列号需 API） | `vol C:` |
| `cpuid` | Linux 下导出 CPUID 叶 | `cpuid -1 -r` |
| x64dbg | 断环境 API、改返回值 | `bp GetVolumeInformationW` |
| gdb + pwndbg | Linux 断 `gethostname`/`uname` | `b gethostname` |
| Frida | 一次性 hook 全部绑定源 | `frida -f a.exe -l env_hook.js` |
| `rabin2` | 找导入与环境相关常量 | `rabin2 -i ./sample` |
| Ghidra | 反编译派生函数看拼接口径 | 反编译 `derive_key` |
| PE-sieve | dump 已解码页，判断是否已过校验 | `pe-sieve64.exe /pid N /dmode 3` |
| Process Monitor | 只看注册表/文件读取路径 | 过滤 `RegQueryValue` |

### 可跑脚本：候选绑定源采集与派生对比

```python
"""env_key.py —— 环境绑定密钥：候选源采集与派生演示（只读）。"""
import ctypes
import platform
import uuid


def volume_serial(root="C:\\"):
    """卷序列号：格式化时由系统分配，重装/重格式化即变。"""
    try:
        n = ctypes.c_ulong(0)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), None, 0, ctypes.byref(n), None, None, None, 0)
        return n.value if ok else 0
    except (AttributeError, OSError):
        return 0


def machine_guid():
    """MachineGuid：安装时生成，克隆镜像常被一起复制。"""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Cryptography") as k:
            return winreg.QueryValueEx(k, "MachineGuid")[0]
    except OSError:
        return ""


def fnv1a(data):
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def main():
    fields = {
        "hostname": platform.node(),
        "mac": f"{uuid.getnode():012X}",
        "vol_serial": f"{volume_serial():08X}",
        "machine_guid": machine_guid(),
    }
    print("[*] 本机候选绑定源：")
    for k, v in fields.items():
        print(f"    {k:13} = {v}")

    print("[*] 同一组派生式下，绑定项越多越难伪造，也越容易误伤：")
    for names in (("hostname",), ("hostname", "vol_serial"),
                  ("hostname", "mac", "machine_guid")):
        blob = "|".join(fields[n] for n in names).encode()
        print(f"    {'+'.join(names):38} key=0x{fnv1a(blob):08X}")


if __name__ == "__main__":
    main()
```

本机取值（节选，Python 3.12.6 / Windows 11，只读采集）：

```text
hostname=轩  mac=005056C00008  vol_serial=EA2C575B
hostname key=0x5BA7C255 | +vol_serial key=0x53BC3DB5 | +mac+guid key=0xAA410ECC
```

主机名是中文时，样本若按 ANSI 取字节、脚本按 UTF-8 编码，同一台机器会算出两个 key——这正是下面易错表的第 2 行。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 脚本采到的主机名和样本用的不一致 | 样本用 `ComputerNameDnsHostname` 或环境变量 `COMPUTERNAME` | 三个来源（API/环境变量/注册表）各取一次对比 |
| 本机复算出的 key 与样本内部不同 | 主机名含非 ASCII，ANSI/UTF-8/UTF-16 编码不同 | 打印三种编码的字节与哈希，逐一喂给派生式 |
| 卷序列号对不上 | 样本用 hex 文本或大端，脚本按小端原始字节 | 两种字节序 × 两种格式（原始/文本）四种组合都试 |
| 遍历网卡仍失败 | 取的是“第一个”还是“第一个非回环”不同 | 遍历全部条目逐个试，不要按位置取 |
| 补丁 `GetVolumeInformationW` 后仍失败 | 还有 tick、时间或其他源 | API Monitor 看全部调用，别只看导入表 |
| 克隆 VM 后仍失效 | 克隆改了 MAC/SMBIOS UUID，卷序列号却没改 | 克隆前后打印全部字段做 diff |
| RDP 里跑失败、控制台成功 | `GetComputerNameW` 在客户端会话返回服务器名 | 换控制台会话，或 hook 该 API 返回目标名 |
| 注册表读到的 GUID 是空的 | 32/64 位视图或权限问题 | `reg query ... /reg:64`，并确认进程位数 |

## 进阶方向

- 写一个统一的“环境仿真层”，用 Frida 同时 hook 卷序列号、网卡、主机名、时间，比逐点补丁更接近真机。
- 用 QEMU 的 `-cpu` 选项调整暴露给 guest 的 CPUID 叶与 hypervisor 标识，绕开用户态 hook 拦不住 `cpuid` 指令的问题。
- Linux 侧用 `libfaketime` 覆盖时间，用 mount namespace 伪造 `/etc/hostname` 与 `/sys/class/net/*/address`。
- 把“环境枚举 → 解密 → 执行”三个行为做时间线对齐，判断样本在哪个环节失败（对应 DET0474 的思路）。
- 研究绑定项之间的耦合：多源绑定的样本在部分源缺失时会走降级分支，降级分支往往校验更弱。
- 用 PE-sieve 的 `image_rwx`/`unbacked_rwx` 标签区分“解码后立即执行”与“解码后落盘”，后者更适合离线分析。
- 结合哈希驱动解码：环境值常作为 seed 进入密钥流，先破绑定再套用流式反推（见 `pwn-hash-driven-decoder.md`）。

## 参考来源

1. MITRE ATT&CK，T1480.001 Execution Guardrails: Environmental Keying（v2.0，2026-05-12）：APT41 用卷序列号派生 RC5 密钥，PUBLOAD 组合卷序列号/计算机名/用户名/tick count，检测策略 DET0474。https://attack.mitre.org/techniques/T1480/001/ （访问于 2026-12-14）
2. Elastic Security Labs，John Uhlmann，《Call Stacks: No More Free Passes For Malware》（2025-06-12）：调用栈归因区分 `image_rwx`、`unbacked_rwx` 等解码后执行形态。https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware （访问于 2026-12-14）
3. arXiv:2511.21764，《Adaptive Detection of Polymorphic Malware...》（2025-11-25）：8 类变异各 11 个惰性变体，AV 34%、YARA/Sigma 74%、EDR 76%。https://arxiv.org/abs/2511.21764 （访问于 2026-12-14）
4. Microsoft Learn，《GetVolumeInformationW function (fileapi.h)》（2023-04-24）：卷序列号在格式化时分配，厂商磁盘序列号需走 WMI `Win32_PhysicalMedia`。https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw （访问于 2026-12-14）
5. Microsoft Learn，《__cpuid, __cpuidex》（2021-08-03）：叶/子叶语义，叶 0x80000000 取扩展叶上限。https://learn.microsoft.com/en-us/cpp/intrinsics/cpuid-cpuidex （访问于 2026-12-14）
6. Microsoft Learn，《GetComputerNameW function (winbase.h)》（2024-11-20）：NetBIOS 名在启动时从注册表读取，改名需重启，客户端会话返回服务器名。https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getcomputernamew （访问于 2026-12-14）
7. Microsoft Learn，《GetAdaptersInfo function (iphlpapi.h)》（2021-10-13）：仅 IPv4；Win10 起适配器顺序未定义，XP 起建议改用 `GetAdaptersAddresses`。https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersinfo （访问于 2026-12-14）
8. hasherezade，PE-sieve v0.4.1.1：dump 已解码页与 shellcode 扫描的字段口径。https://github.com/hasherezade/pe-sieve/releases/tag/v0.4.1.1 （访问于 2026-12-14）
