---
title: "CTF Forensics - 反内存采集：阻断 LiME/AVML/WinPmem"
categories: ["forensics"]
topics:
  - "三条采集加载路径的差异"
  - "短读、补零与页账不平"
  - "SMBIOS 容量三重比对"
  - "隐藏模块与采集器盲区"
  - "时间线锚点与休眠错位"
signals:
  - "dump 文件大小除以 4096 得到的页数小于 E820 最高地址折算的页数"
  - "Linux 下 /proc/modules 里没有 LiME，但 kallsyms 或内存扫描能命中模块结构"
  - "dmesg 记录过 out-of-tree module taints kernel，却查不到对应 .ko"
  - "采集输出中间出现成段 0x00，与 page_offset 对应的物理页本应非空"
  - "MemTotal 与 dmidecode type 17 求和相差超过 20%"
  - "Windows 事件 7045 有内核驱动服务安装，但 Sysmon 事件 6 缺失对应 ImageLoaded"
  - "dump 文件 mtime 早于目标进程的 starttime 换算时刻"
  - "AVML 采集在读取 /dev/crash 时返回短读，退出码却为 0"
load_when: "拿到一份内存镜像但采集器报错、镜像体积与物理内存不符，或怀疑采集过程被干预需要判断证据缺口时加载"
---

# CTF Forensics - 反内存采集：阻断 LiME/AVML/WinPmem

> **适用版本**：Linux 5.10 – 7.x（lockdown / 模块签名强制）、Windows 10 21H1 – Windows 11 25H2（HVCI 与易受攻击驱动阻止列表）
> **最后更新**：2026-12-14
> **覆盖**：三种采集器的加载路径与失败面、短读/补零如何造出「看起来完整」的假镜像、容量与时间线的三方账、隐藏模块的两套真相，以及检测侧如何把缺口定位到具体物理区间
> **参考**：文末 7 条，含三个采集器仓库、HVCI 文档、内核模块签名文档与 Volatility 3 发行说明
> **边界**：`knowledge/forensics-linux-memory` 与 `knowledge/forensics-windows-memory` 写采集本身的流程与插件用法；本文只写「采集被干扰后留下什么、如何证明缺口存在」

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

反内存采集（anti-memory-acquisition）不追求「让采集器崩溃」——崩溃会立刻暴露。它追求的是让采集**成功退出**但**内容不完整**，把证据缺口伪装成正常结果。所以 Triage 的第一步不是看镜像里有什么，而是看这份镜像「凭什么算完整」。

| # | 判据 | 说明 | 首选手法 |
|---|---|---|---|
| 1 | 页数对不上 | 文件大小 / 4096 与 E820 最高地址折算的页数不符 | 算术比对 |
| 2 | 头部缺失或伪造 | LiME 格式应带魔数、版本与起止地址；缺失说明被后处理过 | 读前 512 字节 |
| 3 | 成段零页 | 物理上必然有内容的区间（内核映像、页表）出现大段 0x00 | 零页块扫描 |
| 4 | 模块列表缺项 | `/proc/modules` 无采集器，但 kallsyms / 字符串能命中 | 两份列表交叉 |
| 5 | taint 标记与模块数矛盾 | `dmesg` 有 out-of-tree taint，汇总 taint 位却在采集前被清零 | `Tainted:` 字段 |
| 6 | 容量矛盾 | MemTotal 与 dmidecode type 17 求和差异过大 | SMBIOS 三方比对 |
| 7 | 时间线错位 | 镜像 mtime 早于目标进程 starttime 换算出的绝对时刻 | btime + starttime |
| 8 | 驱动事件断链 | Windows 7045 有驱动服务安装，Sysmon 6 无对应加载 | 事件对账 |

Triage 顺序：先做 1+2（十分钟内能定「是否可信」），再做 3+4+5（定位缺口位置），最后 6+7+8 用于写报告的时间线与主机身份。任何一项硬冲突成立，镜像就只能作为「部分证据」使用，必须在结论里显式声明缺口，而不是把缺失当「没有」。

## 核心知识点

### 三条采集加载路径的差异

同一个「抓内存」动作，三种工具踩的是三套完全不同的内核入口，攻击面也因此不同：

- **LiME（LKM）**：`insmod lime.ko "path=/mnt/dump.lime format=lime"`。它把自己插进内核，通过模块代码遍历物理页并写文件。前置条件：内核头匹配、模块签名策略允许、`CONFIG_MODULE_SIG_FORCE` 未开启且命令行未带 `module.sig_enforce=1`。失败面：签名拒绝时 `insmod` 报 `-EKEYREJECTED`、内核 taint。`format=padded` 会把物理地址空洞用 0 补齐，使文件偏移等于物理地址——这既是它的优点，也是伪造者最喜欢的格式。
- **AVML（用户态）**：不需要模块，靠 `--source` 指定的设备读内存，典型是 `/dev/crash`（由 crash 驱动提供，非主线内核自带），回退到 `/proc/kcore`。前置条件：设备节点可读、`CONFIG_PROC_KCORE`、lockdown 未收紧。失败面：短读被当作 EOF、`/dev/crash` 不存在时静默退化到 kcore、开启压缩后体积不可直接与物理容量比对。
- **WinPmem（用户态 + 驱动）**：`winpmem_mini_x64.exe out.raw`，会落地并加载自己的驱动（服务名与 `.sys` 文件名是固定指纹）。前置条件：管理员 + `SeLoadDriverPrivilege`、驱动签名被接受、目标未开 HVCI 或该驱动不在易受攻击驱动阻止列表。失败面：服务启动错误导致驱动未加载、被 HVCI 拦截、`--format aff4` 时元数据为空导致来源不可证。

关键结论：**LiME 的痕迹在内核链表里，AVML 的痕迹在设备节点与短读上，WinPmem 的痕迹在服务与驱动加载事件里**。判「哪条路径被动过」，先看这三处的哪一处不对劲。

### 短读、补零与页数账目

这是本主题最硬的算术，也是唯一能在静态镜像上**证明**缺口存在的手段。三组数必须能对上：

- 物理地址空间上界：`/sys/firmware/memmap/*/end` 的最大值（或 E820 最高地址），折算页数 = `(top + 1) / 4096`。
- 镜像页数：`filesize / 4096`。LiME `lime` 格式要先扣掉头部，`padded` 格式则严格相等。
- 系统视角：`MemTotal` 永远小于物理容量，因为它不含内核镜像、页表、slab、firmware 保留区与 `crashkernel=` 预留，差额常见 5%–15%。因此**拿 MemTotal 当分母去判短读必然误判**。

真正能定位缺口的做法是「按区间对账」：把 E820 里 type=1（usable）与 type=2（reserved）分别累加，与镜像里对应偏移区间的非零页数比对。reserved 区里若有大量零页，说明采集器在那段被挡（例如 crashkernel 区被 memblock 保留、`/dev/mem` 受 `CONFIG_STRICT_DEVMEM` 限制只允许访问非 RAM 区域）。补零之所以危险，正是因为它把「读不到」变成了「读到了全零」，账面上完全平整。

另一个可量化的信号是零页分布：正常系统空闲页占多数，全零页比例常在 20%–40%（视负载），但**连续超过 64MB 的零页块**几乎不可能自然出现，它对应 `memblock_reserve` 圈走的一段，或采集器直接跳过的一段。区分二者的方法是拿 E820 的 reserved 区间逐段解释每一个长零块。

### SMBIOS 与容量的三重账

镜像要能自称「来自某台机器」，得让三份容量数据互相解释得通：

1. `dmidecode -t 17`：每条内存条的 Size 求和 = 物理安装容量。
2. `dmidecode -t 16`：Physical Memory Array 的 Maximum Capacity。该字段的位宽解释在很多实现上有已知偏差（常见显示 16 EB 之类的荒谬值），**不要拿它当总量**，只当「是否存在内存槽位被隐藏」的旁证。
3. `/proc/meminfo` 的 MemTotal：扣除保留区后的可用量。

反采集在这里的原语是「制造矛盾」而不是「抹掉数据」：改 `dmidecode` 输出成本高，更省事的是干扰 SMBIOS 表读取，让 type 17 的条目数少于实际（少报几条 = 镜像比机器应有尺寸小得合理）。检测侧的对策是把三份数据与镜像页数一起对齐：`type17 求和 ≈ 镜像页数 × 4096`，偏差 >5% 就要解释；`MemTotal > 镜像页数 × 4096` 则直接说明镜像比系统自报的还小，逻辑上不可能。

### 时间线的三个锚点

内存镜像本身通常**不带采集时刻**（LiME 头只有魔数、版本与起止物理地址，没有墙钟时间与主机名；WinPmem 只有 `aff4` 容器才携带案件元数据）。因此时间线只能靠三个外部锚点拼：

- `btime`：`/proc/stat` 里的 boot 时刻（墙钟秒）。
- `starttime`：`/proc/<pid>/stat` 第 22 字段，单位是**自 boot 起的 clock ticks**（`USER_HZ`，通常 100，即 10ms/tick），绝对时刻 = `btime + starttime / 100`。
- 镜像文件的 `mtime`。

三个锚点能形成的矛盾非常具体：若目标进程在采集之后才启动，`starttime` 换算结果应晚于 `mtime`，反之则说明镜像被替换或进程列表被注入。`S4` 休眠恢复等价于一次新 boot，`btime` 会重置，用 `btime + uptime` 反推「现在」会与墙钟相差恰好一个休眠时长——这是题里最常见的「时间线断裂」，多数不是反取证，而是读题人算错。

### 隐藏模块的两套真相

Linux 把已加载模块挂在全局链表上，`/proc/modules`、`lsmod`、sysfs 都是这条链表的视图。摘链（`list_del`）能让模块从所有视图里消失，但**内核并不回收 `struct module`**：它的代码段、`.gnu.linkonce.this_module` 段、kallsyms 里的符号都还在，模块名通常还能在内存里以字符串形式找到。

因此「隐藏模块」在取证上等价于「两套列表打架」：kallsyms 里有符号而 `/proc/modules` 里没有同名模块；镜像里能扫到 `struct module` 的特征（`name` 指向自身 + 代码段指针落在模块地址范围）；`dmesg` 里的加载记录未清（`loading out-of-tree module taints kernel` 或 `module verification failed: signature and/or required key missing - tainting kernel`），而 `Tainted:` 汇总位被改回 0。这三条任意两条同时成立，就可以断言存在隐藏模块，不必强求恢复出完整模块镜像。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| `CONFIG_MODULE_SIG_FORCE` / `module.sig_enforce=1` | LiME 未签名即被拒，`insmod` 报 `-EKEYREJECTED` | 主流发行版默认签名但不强制；强制场景下 LiME 不可用 |
| 模块签名弱验证（permissive） | 未签名模块仍可加载，只 taint `'E'` | 仍普遍，LiME 因此长期可用 |
| Kernel lockdown（5.4 起，`lockdown=confidentiality`） | 收紧 `/dev/mem`、`/proc/kcore`、`kexec` | 开启时 AVML 的 kcore 路径基本失效 |
| `CONFIG_STRICT_DEVMEM` | `/dev/mem` 仅允许非 RAM 区域 | 多数发行版默认开启，必须走 `/dev/crash` |
| HVCI / 内存完整性 | 拦截未通过 KMCI 的驱动 | 新装 Win11 设备默认开启，WinPmem 驱动常被拒 |
| 易受攻击驱动阻止列表 | 被列入的驱动拒绝加载 | HVCI 开启时强制生效 |
| AVML 0.22.0（2026-11） | 用户态采集，无需模块 | 仍在维护，是 lockdown 场景的主力 |
| LiME 1.12.0（2026-03） | 传统 LKM 路径 | 仍在维护，但受签名与 lockdown 挤压 |
| WinPmem 4.0.rc1（2020-10） | 驱动未随系统演进 | 近乎停更，新版 Windows 上加载失败率高 |

趋势很明确：**采集路径正在从「内核模块」迁移到「用户态读设备」**，反采集的着力点也随之从「阻止 insmod」转向「让设备读返回短读」。2026 年做题时，若镜像阶段没有 LKM 痕迹，不要急着判「没采集过」，先查 `/dev/crash` 与短读账。

## 攻击链与解题流程

### Step 1 建立容量与页账基线

**目的**：在动手之前先把「应该有多少页」算死。没有这个分母，后面所有「不完整」的判断都只是感觉。

**命令**：

```bash
for d in /sys/firmware/memmap/*/; do
  printf "%s %s %s\n" "$(cat $d/start)" "$(cat $d/end)" "$(cat $d/type)"
done
grep MemTotal /proc/meminfo
dmidecode -t 16 | grep -Ei "maximum capacity|number of devices"
dmidecode -t 17 | grep -E "Size|Locator" | head -40
```

**失败分支**：`dmidecode` 需要 root 且容器里常缺 `/dev/mem` → 退化为只用 `/proc/meminfo` 与 E820；`/sys/firmware/memmap` 不存在（部分 ARM 平台）→ 用 `dmesg | grep -i e820` 抓内核启动日志里的表。

### Step 2 试探采集面

**目的**：枚举「这台机器上有哪些采集路径是可用的」，反采集方要关的也正是这几扇门。

**命令**：

```bash
ls -l /dev/crash /dev/mem /proc/kcore 2>&1
cat /sys/module/module/parameters/sig_enforce 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
dmesg | grep -iE "lockdown|module verification|taint" | tail -20
# Windows 侧：Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045}
#            Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=6}
```

**失败分支**：`/sys/kernel/security/lockdown` 不存在 → 内核未编 lockdown LSM，回到 `dmesg` 找 `Kernel is locked down` 字样；Windows 上 Sysmon 未部署 → 只剩 7045，事件链天然缺一环，报告中需注明。

### Step 3 施加干扰原语

**目的**：让采集「成功但缺页」。这是攻方动作，取证侧要反向识别它的三种形状。

**命令**：

```bash
# 形态 A：设备读返回短读——采集器把短读当 EOF，退出码仍为 0，文件尺寸偏小
# 形态 B：模块摘链但保留内存——/proc/modules 空，kallsyms 与内存扫描仍有痕迹
# 形态 C：memblock_reserve 圈走一段——padded 格式用 0 补齐，账面完全平整
# 取证侧的反向检查（可直接运行）：
grep -c . /proc/modules
grep -E " (lime|avml|pmem)" /proc/kallsyms | head
dmesg | grep -iE "taint|out-of-tree" | tail
```

**失败分支**：`/proc/kallsyms` 在 `kptr_restrict=2` 下地址被抹成 0，但**符号名仍在**，按名字比对依然有效；容器内看不见宿主模块 → 必须在宿主 namespace 采集。

### Step 4 让账目自相矛盾

**目的**：把「缺口」转化成可量化的矛盾：页数账、容量账、时间线账三者至少一处崩。

**命令**：

```bash
sz=$(stat -c %s dump.lime); echo "pages=$(($sz / 4096))"
python3 - <<'PY'
block = 1 << 20
zero = total = run = longest = 0
with open("dump.lime", "rb") as f:
    while True:
        b = f.read(block)
        if not b:
            break
        total += 1
        if not any(b):
            zero += 1; run += 1; longest = max(longest, run)
        else:
            run = 0
print(f"blocks={total} zero={zero} longest_zero_run={longest}")
PY
btime=$(awk '/^btime/{print $2}' /proc/stat); echo "boot=$(date -d @$btime)"
stat -c '%y %n' dump.lime
```

**失败分支**：`dump.lime` 是压缩格式（AVML `--compress`）→ 页数与零页扫描全部失效，必须先解压到 LiME 兼容格式再算；`padded` 格式下「最长零块」要减去真实空洞，用 E820 的 reserved 区间做校正。

### Step 5 出结论并记录缺口

**目的**：把「镜像不可信」变成可复核的结论，而不是一句「可能被动了手脚」。

**命令**：

```bash
python3 vol.py -f dump.lime linux.pslist
python3 vol.py -f dump.lime linux.check_modules
python3 vol.py -f dump.lime linux.malfind
sha256sum dump.lime > dump.lime.sha256
printf "pages=%s zero_run=%s collected_at=%s\n" \
  "$(($(stat -c %s dump.lime) / 4096))" "<上一步结果>" "$(date -u +%FT%TZ)" \
  > dump.acquisition.log
```

**失败分支**：`linux.check_modules` 需要匹配内核版本与符号表 → 版本不明时先跑 `banners`；若插件报 `Unsatisfied requirement`，降级为手工核对 `/proc/modules` 与 kallsyms 的差集。

## 常见变体与绕过

1. **只摘链不卸载**：模块从所有视图消失但 `struct module` 仍在内存；靠 kallsyms 与内存扫描补洞。
2. **清 dmesg 不清 taint**：加载日志被删，`Tainted:` 仍带 `'E'`；反向也能被抓——清 taint 却留着日志。
3. **短读伪装成 EOF**：采集器无法区分「读完」与「读不到」，只有页数账能揭穿。
4. **返回正确长度但内容为零页**：比短读更隐蔽，页数账完全平整，只能靠零块连续性与 reserved 区分布发现。
5. **设备节点劫持**：`/dev/crash` 被替换成回环设备，读到的是旧快照或全零。
6. **命名空间遮蔽**：在容器/命名空间里采集，看不到宿主进程与模块；镜像「干净」得反常。
7. **Windows 侧拦住驱动**：HVCI + 阻止列表让 WinPmem 驱动加载失败，采集器退回用户态 API，镜像缺失内核页。
8. **压缩混淆容量**：开启压缩后文件大小与物理容量脱钩，页数账失效。
9. **休眠制造时间线断裂**：`S4` 恢复后 `btime` 重置，镜像 mtime 与进程 starttime 换算结果错开一个休眠时长。
10. **后处理补零或截断**：对已有镜像补齐到「看起来正确」的尺寸，头部起止地址与实际内容不符。

## 工具与脚本模板

| 工具/命令 | 用途 | 局限 |
|---|---|---|
| LiME | LKM 采集，`format=lime/padded/raw` | 需签名与内核头，受 lockdown 限制 |
| AVML | 用户态采集 `/dev/crash`、`/proc/kcore` | 短读会被当 EOF |
| WinPmem | Windows 采集，raw/aff4 | 驱动在新系统常被 HVCI 拒 |
| Volatility 3 | `linux.check_modules`、`linux.malfind`、`banners` | 需匹配符号 |
| `dmidecode` | SMBIOS type 16/17 | 需 root，虚拟机数据可能伪造 |
| `crash` / kdump | 离线分析 vmcore | 需 vmlinux 与版本匹配 |
| `lsmod` / `/proc/modules` | 模块视图 | 可被摘链 |
| `/proc/kallsyms` | 符号真相 | `kptr_restrict` 抹地址但保留名字 |
| `dmesg` | 驱动加载与 taint 记录 | 可被清 |
| Sysmon（事件 6） | Windows 驱动加载与签名状态 | 需预部署 |
| `ewfacquire` | 封装 E01 并写入采集元数据 | 采集后处理，不解决采集期问题 |

下面的脚本只读校验一份内存镜像的「完整性质疑」：核对大小、零块分布与 LiME 头部字段，给出可放进报告的判语。

```python
#!/usr/bin/env python3
"""verify_dump.py — 只读核对内存镜像的页数与零块分布。

用法：python3 verify_dump.py dump.lime --expected-top 0x140000000
--expected-top 为物理地址空间上界（E820 最高 end 或 memmap 最大值）。
脚本不修改输入，只输出统计与可疑点，供报告引用。
"""
import argparse
import os
import struct


def read_lime_header(fh):
    """lime 头部：魔数以 'LiME' 开头，随后是版本与起止物理地址。
    字段偏移以采集器源码为准，这里只做存在性与合理性检查。"""
    fh.seek(0)
    head = fh.read(64)
    if b"LiME" not in head[:8]:
        return None
    magic, version, start, end = struct.unpack("<IIQQ", head[:24])
    return {"magic": hex(magic), "version": version, "start": start, "end": end}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--block", type=int, default=1 << 20, help="零块扫描粒度，默认 1MB")
    ap.add_argument("--expected-top", type=lambda s: int(s, 0), default=0)
    args = ap.parse_args()

    size = os.path.getsize(args.path)
    pages = size // 4096
    print(f"[*] 文件：{args.path}")
    print(f"[*] 大小：{size} 字节 = {pages} 页（4KB/页）")

    with open(args.path, "rb") as fh:
        hdr = read_lime_header(fh)
        if hdr:
            print(f"[*] LiME 头：{hdr}")
            span = hdr["end"] - hdr["start"] + 1
            print(f"[*] 头声明跨度：{span} 字节 = {span // 4096} 页")
            if abs(span - size) // 4096 > 16:
                print("[!] 头声明跨度与文件大小不一致：疑似截断或补零")
        else:
            print("[*] 未检出 LiME 头：可能是 raw/padded/压缩格式")

        zero_blocks = total = longest = cur = 0
        while True:
            buf = fh.read(args.block)
            if not buf:
                break
            total += 1
            if not any(buf):
                zero_blocks += 1
                cur += 1
                longest = max(longest, cur)
            else:
                cur = 0

    if total:
        print(f"[*] 零块：{zero_blocks}/{total}（{zero_blocks / total:.1%}），"
              f"最长连续 {longest} 块 = {longest * args.block // 1024 // 1024} MB")

    if args.expected_top:
        expect = (args.expected_top + 4095) // 4096
        print(f"[*] 物理上界 0x{args.expected_top:x} 折算 {expect} 页，实际 {pages} 页")
        if pages < expect:
            print(f"[!] 缺 {expect - pages} 页：镜像小于物理地址空间，存在采集缺口")
        elif pages > expect:
            print("[!] 页数超出物理上界：头部或尺寸被后处理过")
        else:
            print("[*] 页数与物理上界一致")

    if longest >= 64:
        print("[!] 存在 >=64MB 的连续零块：不似自然空闲页，需对照 E820 reserved 区间")
    print("[!] 结论只能说明「账不平」，钉死缺口位置仍需结合 E820 与 reserved 区间")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 拿 MemTotal 当物理容量 | 差额 5%–15% 被误判为缺口 | 用 E820 上界或 dmidecode type 17 求和做分母 |
| 把 padded 的零当证据 | 真实空洞与伪造补零混在一起 | 对照 E820 reserved 区间逐段解释零块 |
| 忽略压缩格式 | AVML `--compress` 后页数账全错 | 先解压成 LiME 兼容格式再统计 |
| 认为 `/proc/modules` 是权威 | 摘链后视图为空 | 与 kallsyms、内存扫描三方交叉 |
| 用 `dmidecode -t 16` 当总量 | 显示 16 EB 之类的荒谬值 | 只用 type 17 求和，type 16 仅作旁证 |
| `starttime` 单位当秒 | 时间线整体错位 100 倍 | 用 `getconf CLK_TCK` 确认 `USER_HZ` 后换算 |
| S4 后仍用旧 btime | 采集时刻与进程时刻差一个休眠时长 | 对比 `/proc/uptime` 与墙钟 |
| 把 `kptr_restrict` 当「符号丢失」 | 地址为 0 但符号名在 | 按符号名比对，不看地址 |

## 进阶方向

1. 用 EPT/影子页表快照代替传统采集，从 hypervisor 层绕过内核侧干扰（未验证在主流云主机上的可用性）。
2. 建立「零块指纹」库：把 reserved 区、crashkernel 区、MMIO 空洞的正常零分布做成基线，异常检测从阈值法升级为区间法。
3. 对 `/proc/kcore` 路径做短读语义建模，量化「短读 vs EOF」在文件尺寸上的可分辨性。
4. 研究驱动阻止列表更新节奏对 WinPmem 可用窗口的影响（未验证具体条目的变动频率）。
5. 把采集器 stdout 的进度输出与最终文件尺寸做一致性校验，作为自动化完整性门禁。

## 参考来源

- [LiME — 504ensicsLabs（LKM 采集器）](https://github.com/504ensicsLabs/LiME) （访问于 2026-12-14）
- [AVML — Microsoft（用户态采集器，0.22.0）](https://github.com/microsoft/avml) （访问于 2026-12-14）
- [WinPmem — Velocidex（Windows 采集器，4.0.rc1）](https://github.com/Velocidex/WinPmem) （访问于 2026-12-14）
- [Enable memory integrity（HVCI 与易受攻击驱动阻止列表）](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity) （访问于 2026-12-14）
- [Kernel module signing facility — Linux 内核文档](https://docs.kernel.org/admin-guide/module-signing.html) （访问于 2026-12-14）
- [Volatility 3 v2.8.0 发行说明](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.8.0) （访问于 2026-12-14）
- [Sysmon — Sysinternals（事件 6 驱动加载）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
