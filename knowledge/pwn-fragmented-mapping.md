---
title: "CTF Pwn - 非连续分片与别名映射"
categories: ["pwn"]
topics:
  - "页/槽/段三种分片粒度与拼装顺序"
  - "同一 backing 的多重视图：section、memfd、physmap"
  - "连续缓冲区扫描的盲区与页表证据"
  - "W^X、CET 与 memfd 的版本窗口"
  - "ret2dir 与内核别名映射"
signals:
  - "进程 maps 中出现多段非连续、页粒度的私有可执行映射"
  - "两个不同 VA 映射同一 inode 与偏移，同一文件被看了两次"
  - "pagemap 或 QueryWorkingSetEx 显示两个 VA 指向同一物理页帧"
  - "载荷分散在 16/32 字节槽位中，每段尾部是 jmp/call 尾"
  - "执行时 jmp 目标跨 4K 边界，但两页在 VA 上并不相邻"
  - "二进制里 memfd_create 与 mmap 成对出现，单次 mmap 长度小于载荷总长"
  - "Windows 侧对同一 section handle 多次调用 NtMapViewOfSection"
  - "某段内存首字节是跳板（e9/ff 25），其后紧跟数据而非代码"
load_when: "目标出现非连续可执行映射、同一 backing 多地址可见或碎片化载荷时，需要判断分片拼装与别名映射路线时加载本文"
---
# CTF Pwn - 非连续分片与别名映射
> **适用版本**：Linux 5.15–6.12（memfd 语义以 6.3 为界）、Windows 10 22H2 与 11 23H2–24H2、Android 13–16（ashmem 迁往 memfd）
> **最后更新**：2026-12-14
> **覆盖**：分片存储与运行时拼装的形态、别名映射的构造与取证、连续扫描盲区的成因，以及 CTF 下分片题的还原与验证
> **参考**：ret2dir（USENIX Security'14）、memfd_create(2)、Moneta 的区域模型
> **边界**：分阶段加载的整体时序见 `pwn-shellcode-staged-loader.md`；权限翻转与 NX/ACG 策略见 `pwn-wx-two-step.md`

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

- **同一 inode 与 offset 出现在两段 maps** → 同一文件范围被映射两次（别名视图）→ 先确认两段各自的可写/可执行属性，再判断哪段是"写入口"。
- **可执行段大小恰为 4K 的整数倍且彼此不相邻** → 页粒度分片 → 找拼装器（`memcpy` 到单缓冲）或页尾跳板链。
- **载荷只出现在堆槽里，每槽小于 64 字节** → 槽粒度分片 → 找"按槽顺序写入"的分发逻辑，顺序可能来自数组或置换表。
- **exec 区 `inode=0` 且非 file-backed** → 匿名可执行映射，扫描器的首要目标 → 检查是否存在别名视图把它"变成" file-backed。
- **Windows 上同一 section handle 两次 `MapViewOfFile`** → 双视图 → 分别读 `VirtualQuery` 的保护属性，通常一 RX 一 RW。
- **pagemap 中两个 VA 的 PFN 相同**（需要 CAP_SYS_ADMIN）→ 物理页别名，可直接判定 → 再查是否一可写一可执行。
- **执行流在 4K 边界处跳回"前一段"的地址** → 分片链而非顺序执行 → 记录每条跳转的源/目标，画成图。
- **写入后另一段内容立刻变化** → 共享页（MAP_SHARED）→ 用"写 A 读 B"的探针在副本进程里验证，别在主进程里试。
- **`smaps` 里 Shared_Dirty 非 0 而 `maps` 显示匿名** → 共享匿名映射（`MAP_SHARED|MAP_ANONYMOUS`）或 memfd → 顺着 `/proc/<pid>/fd` 找 backing 文件。
- **内核题的 payload 地址落在 PAGE_OFFSET 附近的直接映射区** → physmap 别名（ret2dir）→ 检查 physmap 基址是否被 `CONFIG_RANDOMIZE_MEMORY` 随机化。

## 核心知识点

### 三种分片粒度：页、槽、段

- **页粒度**：`mmap` 出 N 个 4K 页，每页放一段，页尾放 5 字节 `jmp rel32` 跳到下一页。地址可控、权限可按页区分，代价是每段浪费近 4K，且必须处理指令跨页。
- **槽粒度**：堆或栈上的定长小对象（16/32/64 字节），由一段分发逻辑按序写入目标缓冲。CTF 里多见于"只能写若干定长块"的堆题，几乎没有空间浪费，但必然存在一次额外拷贝。
- **段粒度**：ELF 节、PE 资源、文件 overlay，运行时从磁盘或资源里读回。检测面落在文件侧（节区异常、overlay 熵、资源大小），运行时反而干净。
- **拼装顺序**是静态还原的关键变量：顺序、逆序、置换表、由运行时密钥/哈希决定。最后一种基本无法静态还原，只能断在拼装完成后 dump。
- **成本对比**：页粒度浪费最大但最灵活；槽粒度最省空间但依赖分发器；段粒度可离线还原，最容易被 CTF 选手逆出来。

### 别名映射：同一物理页的多重视图

- 三种 backing 都能产生别名：文件（page cache）、共享内存（memfd/`shm_open`/Windows section）、内核直接映射（physmap）。
- **Linux 标准构造**：`memfd_create` → `ftruncate` 到载荷长度 → 两次 `mmap(MAP_SHARED)`；一个视图 `PROT_READ|PROT_EXEC`，另一个 `PROT_READ|PROT_WRITE`。写走 RW 视图，执行走 RX 视图，而 **RX 视图从建立那一刻起就不可写**，因此进程里从不出现"可写且完整"的可执行区间。
- `shm_open` + `ftruncate` 或 tmpfs 上的文件 + 两次 `mmap` 是等价路线；差别只在清理与命名空间可见性。
- **Windows 等价物**：`CreateFileMapping(PAGE_EXECUTE_READWRITE)`（页文件后备的 section 也行）→ 两次 `MapViewOfFile`，一次 `FILE_MAP_EXECUTE`、一次 `FILE_MAP_WRITE`。也可以走 `NtCreateSection` + `NtMapViewOfSection`，后者能用 `SEC_IMAGE`/保护属性做更细的组合。
- **一致性**：x86 上同一物理页的 I-cache 与 D-cache 天然一致，写完即可取指；ARM64 需要显式维护（`DC CVAU` + `IC IVAU`，见 `pwn-arm64-pac-mte.md`）。
- **取证**：PFN 相同是最硬的证据；文件/共享内存走 inode+offset；Windows 走 section 对象与 VAD 的 `Subsection` 信息。

### 为什么连续缓冲区扫描会漏

- 扫描器的区域模型（Moneta/PE-sieve 一类）：按 VAD 或映射枚举，对每个区域做"熵 + 字符串 + shellcode 特征"，特征窗口通常 32–64 字节。
- 如果完整载荷从未在单一 VA 区间内连续出现，逐区域扫描只能看到碎片；跨区域关联需要建图，多数引擎不做，或只在深度分析时做。
- 但执行有硬要求：**某一刻必须有可取指的连续指令流**。所以规避的本质不是消除"完整载荷存在"，而是缩短"完整载荷存在于单一可读/可写区间"的**时间窗**。
- 三种缩短手段对应三类失败条件：别名写（从不出现可写+完整，但依赖共享页语义）、借 JIT 的 RWX 区（依赖引擎布局）、按页独立密钥（依赖密钥管理，且每页解密瞬间仍可见）。
- 推论：分片规避的收益与"拼装代码的复杂度"成正比，CTF 里往往只在输入被切成固定块时才值得做。

### 页边界与指令跨页的硬约束

- x86 单条指令最长 15 字节；取指跨页时若下一页未映射，直接 `#PF`。
- 跳板选择：`jmp rel32`（5 字节）、`jmp rel8`（2 字节，±127）、`jmp [rip+disp32]`（6 字节）、`push imm32; ret`（6 字节，受 CET 限制见下）。
- `rel32` 范围 ±2GB，`mmap(NULL)` 无法保证距离：要么用 `MAP_FIXED_NOREPLACE`（4.17+）在目标附近占位后校验 `EEXIST`，要么改成"跳板里读绝对地址"的间接跳转。
- 页尾对齐是硬要求：跳板必须恰好结束在页末，否则执行会踩进下一段的"数据"。反过来，这也给了检测方一个特征——页末 2/5/6 字节是跳转、且目标是另一个可执行页。
- ARM64 上还要算 granule（4K/16K/64K）与 `b` 的 ±128MB 范围；64K 页会显著改变分片布局。
- 结论：分片**执行**可行但工程成本高，CTF 里更多是"分片**存储** + 一次性拼装"，两者要分开判断。

### 拼装页的可见性窗口

- 时间线：分配 → 写入 → 翻权限 → 执行。可见性最强的瞬间是"写入完成、权限尚未收紧"——此时 RW 且含完整载荷，任何区域扫描都能命中。
- 别名写把这个瞬间删掉：写入发生在 RW 视图，执行视图始终 RX，内容通过同一物理页同步可见，因此不存在"可写且完整"的可执行区间。
- 另一类可见性来自统计异常：一个物理页被两个 VAD 引用会让 working set 与 private commit 的比例失真；页文件后备的 section 在 `Private` 列上表现与匿名映射不同。
- **验证方法**：在目标进程里按 1ms 采样 `/proc/<pid>/maps` 与页内容，统计"存在 RW 且完整载荷"的采样点数；别名方案应为 0，常规"分配→写→mprotect"方案至少为 1。
- CTF 里这条验证很有用：出题人若声称"扫描不到"，先数这个窗口，再谈其他。

### 时效性：当前版本窗口与失效分层

- **memfd_create**：3.17+ 引入；3.17–6.2 期间"可写可执行"无额外约束，是分片别名最省事的 backing；6.3 起加入 `MFD_EXEC`/`MFD_NOEXEC_SEAL` 与 `vm.memfd_noexec` sysctl（取值 0/1/2，级别越高越严，最高级下即使显式 `MFD_EXEC` 也无法执行）。当前状态：**条件可用**，取决于 sysctl 与创建标志；被 eBPF/fileless 路径部分取代。
- **vm.unprivileged_userfaultfd**：5.11 起默认 0；当前状态：**已收紧**，非特权按需拼装失去最顺手的同步原语；替代是 `memfd` + 轮询或 `io_uring`，但后者也被 6.6+ 的 `io_uring_disabled` sysctl 约束。
- **MAP_FIXED_NOREPLACE**：4.17+；当前**可用**，是"邻近占位"的正确做法。`MAP_FIXED` 会静默覆盖既有映射，属常见事故源而非"失效技术"。
- **Windows CFG（8.1+）/ XFG（11 22H2+）**：CFG 限制"跳到片段"的间接跳转目标必须在 CFG bitmap；XFG 追加原型哈希校验。当前状态：**条件可用**，分片链若用 `jmp [reg]` 需目标已注册（`SetProcessValidCallTargets`），或用直接 `jmp rel32` 规避间接调用检查。
- **CET shadow stack**：Win10 20H1 起提供支持，Win11 的启用策略取决于硬件与进程选择；当前状态：**条件可用**，`push imm; ret` 型跳板在影子栈下会触发控制保护异常，分片链必须改成真 `jmp`。
- **ACG（`ProcessDynamicCodePolicy`，1709+）**：阻止动态代码页翻成可执行；别名写于是只能借"本来就允许执行"的 backing（image section、已存在的 RX 页），这是 2024–2026 最现实的约束。
- **检测侧迁移**：2024–2026 从"单区域熵/特征"转向"多区域关联 + 调用栈归因"（Elastic 2025 的 call-stack 归因）。当前结论：纯分片规避降为**条件可用**，必须与"不翻权限、栈干净"组合才有意义。

## 攻击链与解题流程

### Step 1：枚举映射与 backing

**目的**：拿到 VA → 文件/共享对象/匿名 的完整对应，标出所有可执行区与它们的后备来源，这是后面一切判断的底座。

**命令**：

```bash
cat /proc/<pid>/maps
grep -E '^(Size|Rss|Pss|Shared_Clean|Shared_Dirty|Private_Dirty|VmFlags)' /proc/<pid>/smaps
ls -l /proc/<pid>/fd            # memfd 会显示 /memfd:name (deleted)
```

**失败分支**：若目标进程已退出或 maps 被清空 → 改用 core dump 的 `NT_FILE` 备注或 `volatility3 windows.vadinfo`；容器内注意 `/proc` 是否被隐藏。

### Step 2：判定别名关系

**目的**：区分"两个 VA 恰好相邻"与"两个 VA 指向同一物理页"，只有后者能支撑别名写。

**命令**：

```bash
# 需要 CAP_SYS_ADMIN 才能拿到 PFN；否则 PFN 会被内核清零
python3 - <<'PY'
import struct
pid = 0  # 0 表示自身
for va in (0x7f0000000000, 0x7f0000100000):
    with open(f"/proc/{pid}/pagemap", "rb") as f:
        f.seek((va // 4096) * 8)
        e = struct.unpack("<Q", f.read(8))[0]
    print(hex(va), "present" if e & (1 << 63) else "absent", "pfn", e & ((1 << 55) - 1))
PY
```

**失败分支**：PFN 全 0 → 说明没权限，改用 `smaps` 的 `Shared_Dirty` 与 inode+offset 判断；匿名共享则看 `/proc/<pid>/fd` 是否指向同一 memfd，并在副本进程里做"写 A 读 B"探针。

### Step 3：定位拼装点与顺序

**目的**：找到把碎片变成连续指令流的那段代码，并确定拼装顺序（顺序/置换/密钥驱动），这决定能否离线还原。

**命令**：

```bash
strace -f -e trace=mmap,mprotect,memfd_create,ftruncate,write,read -o trace.log ./target
gdb -q ./target -ex 'catch syscall memfd_create' -ex run -ex bt
```

**失败分支**：拼装发生在 JIT 或解释器内部（V8/ART/CPython）→ 需要引擎级 hook；若是内核侧拼装（`vmap`、`remap_pfn_range`），转 `pwn-kernel-vmalloc-user-map.md` 的路径。

### Step 4：离线还原完整载荷

**目的**：在受控环境里把碎片按正确顺序拼回，得到可反汇编的完整镜像，避免"逐片分析得出错误结论"。

**命令**：

```python
# 按置换表拼装，只做离线计算；order 来自 Step 3 的实证
frags = [open(f"frag{i}.bin", "rb").read() for i in range(8)]
order = [3, 0, 7, 2, 5, 1, 6, 4]
blob = b"".join(frags[i] for i in order)
open("assembled.bin", "wb").write(blob)
print("size", len(blob), "head", blob[:16].hex())
```

**失败分支**：拼出来头部不像 ELF/PE、尾部也不是 `jmp`/`ret` → 顺序表错、或有分片被运行时加密（每片独立密钥时要先解），也可能拼装前还有一段解压。

### Step 5：验证执行路径与可见性窗口

**目的**：确认在目标策略下这条路径真的可执行，并且（若题目要求"不被扫描"）统计"可写且完整"的采样窗口。

**命令**：

```bash
# 1ms 采样 maps + 该区间首 64 字节，统计 RW 且完整载荷的窗口数
while :; do awk '$2 ~ /rw/ && $2 ~ /x?/ {print $1, $2}' /proc/<pid>/maps >> snap.log; sleep 0.001; done
pe-sieve64.exe /pid <pid> /shellc /obfus 3 /dmode 3 /json /out scan.json   # Windows 对照
```

**失败分支**：ACG 进程里翻权限失败（`STATUS_DYNAMIC_CODE_BLOCKED`）→ 只能借 image section；CFG/XFG 拦截间接跳转 → 换直接 `jmp rel32` 或注册 call target；影子栈下 `ret` 型跳板崩 → 改真 `jmp`。

## 常见变体与绕过

- **页粒度跳板链**：每页尾部 5 字节 `jmp rel32`，段间不连续；失效条件：CET 影子栈不拦 `jmp`，但页末跳转本身是高特征，且 `rel32` 距离超 2GB 就散架。
- **槽粒度 + 置换表**：`16/32` 字节槽按表写入；失效条件：分发器被 hook 后顺序暴露，或置换表本身在只读数据里被静态读出。
- **memfd 双视图（RX/RW）**：从不出现可写可执行，最干净的别名构造；失效条件：`vm.memfd_noexec` 收紧、SELinux `execmod` 拒绝、或进程没有创建 memfd 的权限。
- **Windows section 双视图**：页文件后备 section，一 `FILE_MAP_EXECUTE` 一 `FILE_MAP_WRITE`；失效条件：ACG 下不可执行、或 EDR 对页文件后备的可执行 section 直接告警。
- **文件 overlay 读入**：载荷藏在附加数据里，运行时读回；失效条件：静态工具一眼看到 overlay 熵异常，且执行前仍要拼装。
- **共享内存跨进程拼装**：A 进程写、B 进程执行，`shm_open` 或命名 section 承载；失效条件：跨进程句柄继承被策略禁止，且两端都要有权限。
- **ret2dir / physmap 别名**：用户页在直接映射区有第二份视图，内核从 physmap 取指可绕 SMEP；失效条件：`CONFIG_RANDOMIZE_MEMORY` 随机化 physmap 基址，且 SMAP 会拦数据访问。
- **userfaultfd 按需填充**：缺页时再决定内容，天然"不完整"；失效条件：`vm.unprivileged_userfaultfd=0`（5.11+）后非特权不可用。
- **借 JIT 代码缓存**：写进 V8/ART/SpiderMonkey 的 RWX 区；失效条件：引擎的 W^X 切换（`MAP_JIT`、双映射）让写入视图与执行视图分离，且代码缓存有元数据校验。
- **module stomping**：写入已映射镜像的 slack 空间，页属性天然"像模块"；失效条件：镜像完整性校验与 `.text` 之外的执行会暴露（详见 `pwn-module-stomping-family.md`）。

## 工具与脚本模板

1. `cat /proc/<pid>/maps` + `/proc/<pid>/smaps`：VA、权限、inode、offset、共享/私有字节数。
2. `pmap -x <pid>`：比 maps 更快看 RSS/PSS 与脏页分布。
3. `pagemap` 读取脚本（需 CAP_SYS_ADMIN）：唯一能直接证明"同一物理页"的手段。
4. `strace -f -e trace=mmap,mprotect,memfd_create,ftruncate`：看拼装与翻权限的先后顺序。
5. `gdb`：`info proc mappings`、`catch syscall`、对目标页下硬件写断点。
6. `rr record/replay`：把"拼装→翻权限→执行"的时序固定下来，反复检查。
7. VMMap / System Informer（Windows）：看 section 类型、保护属性、共享计数。
8. `pe-sieve64.exe /pid <pid> /shellc /threads /dmode 3`：非镜像可执行区与线程起始地址。
9. `moneta64.exe -m <pid>`：区域/线程/私有 RX 三件套，比 PE-sieve 更偏"检测视角"。
10. `readelf -lW`、`objdump -p`：确认载荷的 section→segment 映射与权限位。
11. `mincore(2)`：判断某段是否已驻留（分片是否已被触碰）。
12. `volatility3 windows.vadinfo`：离线镜像里查 VAD 与 section 后备关系。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""map_alias.py —— 只读枚举 /proc/<pid>/maps，找可执行区与别名候选

用法:
    python3 map_alias.py <pid> [--all]
说明:
    只读 /proc，不 attach、不写内存；别名候选 = 同一 (dev, inode) 的多个映射。
"""
import collections
import re
import sys

LINE = re.compile(
    r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+([0-9a-f]+)\s+(\S+)\s+(\d+)\s+(\S+)\s*(.*)$"
)


def parse_maps(pid):
    """返回 [(start, end, perms, offset, dev, inode, path)]。"""
    out = []
    with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LINE.match(line.rstrip("\n"))
            if not m:
                continue
            start, end, perms, offset, dev, inode, _ = m.groups()[:7]
            out.append((int(start, 16), int(end, 16), perms, int(offset, 16),
                        dev, int(inode), m.group(8).strip()))
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    pid = sys.argv[1]
    show_all = "--all" in sys.argv
    entries = parse_maps(pid)

    execs = [e for e in entries if "x" in e[2]]
    print(f"[可执行映射] 共 {len(execs)} 段")
    for start, end, perms, offset, dev, inode, path in execs:
        kind = "file" if inode else "anon"
        print(f"  {start:#x}-{end:#x} {perms} off={offset:#x} {kind} {path}")

    groups = collections.defaultdict(list)
    for e in entries:
        if e[5]:                      # 只按 inode 归组，匿名映射无别名可查
            groups[(e[4], e[5])].append(e)
    alias = {k: v for k, v in groups.items() if len(v) > 1}
    print(f"\n[别名候选] 共 {len(alias)} 组（同 dev+inode 的多个映射）")
    for (dev, inode), items in alias.items():
        print(f"  dev={dev} inode={inode} 映射数={len(items)}")
        for start, end, perms, offset, _dev, _ino, path in items:
            print(f"    {start:#x}-{end:#x} {perms} off={offset:#x} {path}")
    if show_all:
        print("\n[全部映射]")
        for e in entries:
            print(f"  {e[0]:#x}-{e[1]:#x} {e[2]} off={e[3]:#x} {e[6]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 两段 VA 连续就当成连续物理页 | VA 连续性不等于 PFN 连续性（THP 例外） | 用 pagemap 或 `QueryWorkingSetEx` 对比 PFN，别靠地址算 |
| pagemap 读到 0 就断言"没有别名" | 无 CAP_SYS_ADMIN 时内核自 4.0 起清零 PFN | 换特权进程复测，或改用 smaps 的 inode/Shared_* 字段 |
| `mprotect` 成 RX 后写入立刻 SIGSEGV | 写的是同一个不可写视图，而非另一个 RW 视图 | 打印两个 VA，确认写的是 RW 那个；确认映射是 MAP_SHARED |
| `MAP_FIXED` 覆盖掉 libc 映射导致崩 | `MAP_FIXED` 会静默替换既有映射 | 改 `MAP_FIXED_NOREPLACE`（4.17+），并检查返回 `EEXIST` |
| 跳板 `jmp rel32` 运行时跑飞 | 两段距离超过 ±2GB | 运行时校验 `|dst-src|`，超限改间接跳转或重新占位 |
| memfd 执行返回 EPERM | `MFD_NOEXEC_SEAL` 或 `vm.memfd_noexec` 收紧 | 读 `/proc/sys/vm/memfd_noexec`；创建时带 `MFD_EXEC` 并确认 sysctl 级别 |
| 双视图写完执行仍是旧指令 | ARM64 未做 cache 维护，或写到了 COW 私有页 | ARM64 补 `__builtin___clear_cache`；x86 检查是否 MAP_PRIVATE 触发 COW |
| 页尾跳板位置总差几字节 | THP 把 2MB 合并成大页，页边界不是 4K | `madvise(MADV_NOHUGEPAGE)`，或按实际页大小重算偏移 |

## 进阶方向

- 分阶段加载的整体时序与"每阶段各自的可观测面"：`pwn-shellcode-staged-loader.md`。
- 权限翻转、NX、ACG 的组合策略：`pwn-wx-two-step.md`。
- 借镜像 slack 空间的近亲手法：`pwn-module-stomping-family.md`。
- 内核侧别名：页表项复用与 dirty pagetable 技巧见 `pwn-kernel-dirty-pagetable.md`；`vmap`/`remap_pfn_range` 的用户可见性见 `pwn-kernel-vmalloc-user-map.md`。
- 硬件缓解对分片链的影响：`pwn-cet-shadow-stack.md`、`pwn-windows-cfg-bypass.md`、`pwn-arm64-pac-mte.md`。
- 下一步值得做的实验：在 6.12 上测 `vm.memfd_noexec=1/2` 对双视图的影响，记录每个级别的失败返回值与 `dmesg` 记录。

## 参考来源

- https://man7.org/linux/man-pages/man2/memfd_create.2.html —— `MFD_EXEC`/`MFD_NOEXEC_SEAL` 与 `vm.memfd_noexec` 的取值语义（访问于 2026-12-14）。
- https://man7.org/linux/man-pages/man2/mmap.2.html —— `MAP_SHARED`/`MAP_FIXED_NOREPLACE` 的精确行为与错误码（访问于 2026-12-14）。
- https://man7.org/linux/man-pages/man2/userfaultfd.2.html —— 非特权限制与 `vm.unprivileged_userfaultfd` 的关系（访问于 2026-12-14）。
- https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/kemerlis —— ret2dir，physmap 别名绕过内核隔离的原始论文（访问于 2026-12-14）。
- https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile —— 多视图映射与 `FILE_MAP_EXECUTE` 的官方约束（访问于 2026-12-14）。
- https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc —— 区域/页粒度的提交与保护属性（访问于 2026-12-14）。
- https://www.forrest-orr.net/post/masking-malicious-memory-artifacts-part-ii-insights-from-moneta —— Moneta 的区域模型，解释扫描器如何逐区域判定（访问于 2026-12-14）。
- https://github.com/hasherezade/pe-sieve/wiki/4.1.-Detect-shellcodes-(shellc) —— PE-sieve 对非镜像可执行区的判定口径（访问于 2026-12-14）。
- https://kyleavery.com/posts/avoiding-memory-scanners/ —— 区域枚举与"像模块的页"这条思路的实践总结（访问于 2026-12-14）。
