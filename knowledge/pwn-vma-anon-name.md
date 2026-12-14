---
title: "CTF Pwn - PR_SET_VMA_ANON_NAME 伪装"
categories: ["pwn"]
topics:
  - 匿名映射命名与 /proc/pid/maps 渲染
  - VMA 名字对审计结论的干扰
  - 共享匿名映射的 anon_shmem 命名
  - maps 解析与伪装检测
signals:
  - maps 中出现 [anon:xxx] 或 [anon_shmem:xxx] 标签
  - 某段 rwx 匿名页挂着看似无害的分配器名字
  - 相邻匿名 VMA 明显不再合并，出现大量小块
  - 题目要求"让审计看到的样子"或明确提到 VMA 命名
  - prctl 调用参数里出现 0x53564d41
  - 需要区分真正的 [heap]/[stack] 与伪造标签
load_when: "目标出现匿名映射命名、maps 标签可疑或需要做 VMA 审计与伪装检测时加载本文"
---

# CTF Pwn - PR_SET_VMA_ANON_NAME 伪装

> **适用版本**：`PR_SET_VMA_ANON_NAME` 需 Linux 5.17+ 且内核编译 `CONFIG_ANON_VMA_NAME`；共享匿名映射命名自 6.2 起支持；2026-12 窗口对齐 stable 7.3.8 与 longterm 6.18/6.12/6.6。
> **最后更新**：2026-12-14
> **覆盖**：prctl 参数契约与错误码歧义、名字在 maps/smaps 的渲染规则、对审计的干扰面与反制、与 mprotect/mseal 的边界区分。
> **参考**：PR_SET_VMA(2const)、mm/madvise.c、kernelconfig、2026 年诊断实践。
> **边界**：本文只讨论"命名造成的可见性伪装"，不涉及载体选择，后者见 `knowledge/pwn-memfd-secret-shm.md`；无文件执行整体链路见 `knowledge/pwn-memfd-fexecve.md`。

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

1. **看到** maps 里出现 `[anon:jemalloc]`、`[anon:libc_malloc]` 这类标签。**意味着** 这段内存被人显式命名过，名字是攻击者或框架自选的，**不是**内核的证据。**下一步** 记下区间与权限，判断是否与二进制实际使用的分配器一致。
2. **看到** `[anon_shmem:xxx]`。**意味着** 命名对象是共享匿名映射，只在 6.2+ 内核上才可能出现。**下一步** 把它与同进程的 `memfd`/`shm` 映射区分开——它没有路径，只有名字。
3. **看到** 一段 `rwx` 匿名页却挂着 `[anon:thread-stack]` 之类无害名字。**意味着** 高概率是伪装：正常线程栈不会可执行。**下一步** 用 `smaps` 确认权限，再用 gdb 反查引用它的代码。
4. **看到** 大量相邻的小匿名 VMA，每个都带不同名字。**意味着** 命名会阻止 VMA 合并，碎片本身就是"有人动过"的指纹。**下一步** 对比同名程序未运行时的 VMA 数量基线。
5. **看到** maps 里有 `[anon:...]` 但 `grep '\[heap\]'` 找不到堆。**意味着** 名字可能被用来"顶替"堆的视觉效果，真正的 brk 堆可能根本没启用（全走 mmap）。**下一步** 用 `brk` 系统调用痕迹或 `/proc/pid/stat` 的 `start_brk` 交叉验证。
6. **看到** `prctl(0x53564d41, 0, ...)` 出现在 strace 里。**意味着** 有人主动命名了 VMA；第一个参数是 `PR_SET_VMA` 的魔数，第二个 `0` 是 `PR_SET_VMA_ANON_NAME`。**下一步** 抓第三、四个参数得到区间，第五个参数得到名字。
7. **看到** 某段映射的 `smaps` 里 `Anonymous:` 与 `Shared:` 字段与名字暗示的类型不符。**意味着** 名字只是标签，页的真实归属才看这两个字段。**下一步** 以 `Anonymous`/`Shared`/`VmFlags` 为准重做判断。
8. **看到** `prctl` 返回 `EINVAL`，参数看起来完全合法。**意味着** 可能是内核没编 `CONFIG_ANON_VMA_NAME`，或版本早于 5.17——错误码与"参数非法"共用。**下一步** 查 `/proc/config.gz` 与 `uname -r`，不要反复调参数。
9. **看到** 名字里有 `[`、`]`、`\`、`$` 或反引号。**意味着** 该名字不可能由内核写入（这些字符被拒绝），说明要么是别的机制（如 ELF 段或文件映射）产生的，要么是有人在伪造日志。**下一步** 拿真实 `/proc/pid/maps` 复核。
10. **看到** 题目要求"审计脚本会读 maps，请让 payload 不被发现"。**意味着** 考点就是名字与权限的组合欺骗，而不是真正的隐藏。**下一步** 按"名字像什么 + 权限像什么 + 谁在引用"三件套设计。

## 核心知识点

这段能力很小：只能给一段匿名内存起个名字。但名字是审计工具唯一读得懂的"语义"，所以它的杠杆比代码量大得多。

### 参数契约：三次数值加一个字符串

- 调用形式是 `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, start, len, name)`，`PR_SET_VMA` 的值是 `0x53564d41`。
- `start` 必须是页对齐的映射内地址，`len` 覆盖的区间必须整段已映射且全为匿名，否则被拒。
- `name == NULL` 用于清除名字；传空串或非法字符都会失败。
- 名字含结尾 NUL 最多 80 字节，只允许可打印 ASCII；`[`、`]`、`\`、`$`、反引号被显式禁止——这条禁令正是"不能伪造 maps 行"的技术根据。
- 传进去的名字**不要自带方括号**：`[anon:` 前缀是内核渲染时加的，你传 `[anon:x]` 会直接 `EINVAL`。
- 该 prctl 只改 VMA 的标签字段，不动权限、不动页表、不动 `vm_flags` 的其他位。

### 名字如何进入 /proc/pid/maps

- 私有匿名映射渲染成 `[anon:名字]`；共享匿名映射（6.2+）渲染成 `[anon_shmem:名字]`。
- 渲染发生在 `show_map_vma()` 里，属于内核输出的一部分，不是文件的第六列路径——所以 `ls -l /proc/pid/map_files/` 拿不到对应 inode。
- `smaps` 没有专门的"名字"行，只能通过 `Anonymous:`/`Shared:` 与 `VmFlags:` 侧面判断；名字只在 `maps`（和部分 `numa_maps` 输出）里可见。
- 名字会阻止该 VMA 与相邻匿名 VMA 合并：`vma_merge()` 会检查 `anon_vma_name` 是否兼容。这带来一个副作用——**设过名的映射在尺寸变化后更容易碎成多块**。
- 清除名字只影响"以后能不能合并"，已经被拆开的 VMA 不会自动合回去，除非重新 `mmap`。

### 共享匿名映射与 anon_shmem

- 5.17 刚引入时只允许私有匿名映射带名字；对 `MAP_SHARED|MAP_ANONYMOUS` 的区间调用会失败。
- 6.2 起放开共享匿名映射，渲染前缀改为 `[anon_shmem:`，用于和私有匿名做区分。
- 这个区分对审计有用：看到 `[anon_shmem:` 就知道背后有 shmem 文件对象（哪怕没有路径），而 `[anon:` 一定是纯私有页。
- 共享匿名映射常被用作跨进程通信缓冲，给它起一个像分配器的名字，会让"跨进程共享"这个事实从视野里消失。

### 它能做什么、不能做什么

- **能**：让 maps 的语义栏出现任意合法短名；让一段 rwx 页看起来像 JIT、像分配器 arena、像线程栈。
- **能**：通过阻止合并制造"更多合法碎片"，把可疑的单独大块藏进一堆老实的小块里。
- **不能**：伪造 `[heap]`、`[stack]`、`[vdso]`、`[vvar]`、`[anon:...]` 之外的内核标签——方括号被禁，且这些标签由内核在特定分支渲染。
- **不能**：改变权限位。`rwx` 就是 `rwx`，名字再无害也骗不过看第六列之前那五列的工具。
- **不能**：阻止 `mprotect`/`munmap`/`mremap`，它也不是 `mseal`（462 号，6.10+）那种"锁死映射"的机制。
- **不能**：让 `/proc/pid/map_files/` 出现条目，也不能让 `ptrace` 失效——它纯粹是元数据。

### 审计视角：三步把伪装剥掉

- 第一步看权限：`rwx` 的匿名页在任何名字下都值得怀疑；名字只影响"你以为它是什么"。
- 第二步看数量与分布：正常 glibc 程序的匿名 VMA 数量稳定，命名导致的碎片化会显著抬高这个数字。
- 第三步看引用：gdb 里对可疑区间做 `find`，看有没有指令指针或数据指针指向它；真 JIT 会有稳定的代码特征，伪装的没有。
- 交叉证据优先级：`smaps` 的 `Anonymous/Shared/VmFlags` > `maps` 的权限列 > `maps` 的名字。

### 时效性：当前版本窗口与失效分层

- **5.17（2022-03）**：`PR_SET_VMA_ANON_NAME` 随 `CONFIG_ANON_VMA_NAME` 引入，仅私有匿名映射；内核未编该 config 时 prctl 返回 `EINVAL`，与"参数非法"完全同码。
- **6.2（2023-02）**：放开共享匿名映射命名，新增 `[anon_shmem:` 渲染前缀；6.1 及以下对该类映射调用会失败。
- **6.15（2025-05）**：`/proc/pid/maps` 的读取权限收口为 `CAP_PERFMON` 或 `ptrace` 访问模式的读检查（man-pages 6.20 记载）。容器里换了 uid 之后 `cat` 可能直接读不到映射，动手前先确认视野存在。
- **6.6 / 6.12 / 6.18 LTS**：全部包含该能力，发行版默认编译 `CONFIG_ANON_VMA_NAME=y`（它依赖 `CONFIG_ADVISE_SYSCALLS`、MMU 与 `CONFIG_PROC_FS`）。
- **2026 现状**：stable 7.3.8 上接口无变化；2026-09 的内核邮件列表仍在讨论 `CONFIG_ANON_VMA_NAME=n` 时只能拿到 `EINVAL` 的诊断歧义，说明这个坑至今没有更好的错误码。
- **未失效但常被夸大**：把 VMA 命名说成"隐藏内存"是错的，它只是改标签；同理，把 `mseal` 当成同一类手段也是错的，两者一个管可见性、一个管可变性。

## 攻击链与解题流程

以下流程用于"让审计看到的样子符合预期"，或反过来验证一段映射是否被伪装过。

### Step 1：确认能力是否可用

**目的**：先排除"内核不支持"与"参数写错"两种 `EINVAL`，避免在错误方向上调试。

**命令**：

```
uname -r; zcat /proc/config.gz 2>/dev/null | grep ANON_VMA_NAME
python3 -c 'import ctypes;l=ctypes.CDLL(None,use_errno=True);print(l.prctl(0x53564d41,0,0,0,None),ctypes.get_errno())'
```

**失败分支**：

- 返回 -1 且 errno 为 `EINVAL` → 可能没编 config 或版本 < 5.17，换机器或放弃该手段。
- 返回 -1 且 errno 为 `ENOMEM` → 区间没整段映射，检查 `start/len` 是否落在同一个 VMA 内。
- `/proc/config.gz` 不存在 → 查 `/boot/config-$(uname -r)`，仍没有就按"不支持"处理。

### Step 2：挑出要伪装的 VMA

**目的**：确定目标区间的起止与当前权限，避免覆盖到不该动的映射。

**命令**：

```
grep -nE 'rwx|rw-p' /proc/<pid>/maps | tail -20
gdb -q -p <pid> -ex 'info proc mappings' -ex detach
```

**失败分支**：

- 区间跨了两个 VMA → 先 `mprotect` 统一权限让其合并，或拆成多次 prctl。
- 找不到 rwx 页 → 说明映射还没建，需要先 `mmap` 再命名。

### Step 3：施加命名

**目的**：给出一个"看起来属于正常组件"的名字，且不引入非法字符。

**命令**：

```
(gdb) call (int)prctl(0x53564d41, 0, $addr, 0x1000, "jemalloc")
(gdb) call (int)prctl(0x53564d41, 0, $addr, 0x1000, "thread-stack")
grep -n 'anon:' /proc/<pid>/maps
```

**失败分支**：

- 返回 -1/`EINVAL` → 名字里带了方括号或反斜杠，或区间含 file-backed VMA。
- maps 里没变化 → `start` 没页对齐，或 `len` 为 0。
- 名字被截断 → 超过 80 字节上限（含 NUL），缩短后重试。

### Step 4：验证渲染与副作用

**目的**：确认标签形态正确，并接受"阻止合并"带来的碎片化。

**命令**：

```
cat /proc/<pid>/maps | awk '$6 ~ /anon/ {print $1, $2, $6}'
grep -c 'anon:' /proc/<pid>/maps
cat /proc/<pid>/smaps | grep -A3 'anon:' | head -20
```

**失败分支**：

- 出现 `[anon_shmem:` 而非 `[anon:` → 该区间是共享匿名映射（6.2+ 才允许命名），符合预期时无需处理。
- VMA 数量明显增加 → 命名阻断了合并，属正常副作用；若不希望暴露，选一块本就孤立的映射。
- `smaps` 里找不到名字 → 该字段不输出名字，属预期，改用 maps 判断。

### Step 5：站在审计侧复核

**目的**：用与审计工具同样的视角检查伪装是否成立，找出仍会暴露的证据。

**命令**：

```
python3 audit_maps.py <pid>
readelf -lW ./chall | grep -E 'LOAD|GNU_STACK'
gdb -q -p <pid> -ex 'x/8i 0x<可疑地址>' -ex detach
```

**失败分支**：

- 脚本标出 `rwx + 名字无害` → 伪装在最关键的权限列上失败，考虑降权到 `rw-` 再改名。
- 引用检查发现该页是真正的代码段 → 名字与 ELF 段冲突，反而更可疑。
- 碎片数量异常 → 说明命名范围过大，缩小到单页。

## 常见变体与绕过

1. **冒充分配器**：起名 `jemalloc`、`tcmalloc`、`libc_malloc`，让 rwx 页看起来像分配器 arena。
2. **冒充线程栈**：起名 `thread-stack`，利用"栈不该可执行"的直觉盲区做反向伪装。
3. **冒充 JIT**：起名 `jit-code`、`v8-code-range`，这类名字天然与 rwx 权限自洽，最难被规则命中。
4. **先降权再命名**：把页 `mprotect` 成 `r--` 后再命名，减小权限列的突兀感，执行前再改回。
5. **命名后清名**：检测前用 `name=NULL` 清除，只留下"匿名页"这一中性事实。
6. **共享映射伪装**：6.2+ 上给 `MAP_SHARED|MAP_ANONYMOUS` 命名，让跨进程共享缓冲看起来像私有页。
7. **碎片化稀释**：给一批无害小映射都命名，让可疑大块淹没在同构条目里。
8. **近形字符混淆**：`l`/`I`/`1`、`O`/`0` 构造与真实组件名字肉眼难分的标签，专治基于字符串匹配的检测。
9. **配合 `MADV_DONTDUMP`**：名字只骗 maps，`MADV_DONTDUMP` 让 core dump 里也没有，两者叠加才接近"看不见"。
10. **低版本降级**：5.17 以下改用 file-backed 伪路径（`/dev/zero`、`memfd` 名字）达到类似视觉效果，但渲染形态不同。
11. **命名 + `mseal`**：命名管可见性、`mseal`（6.10+）管不可变性，组合起来可抵抗审计工具尝试改权限的探针。

## 工具与脚本模板

- `grep '\[anon' /proc/<pid>/maps`：一行筛出所有被命名过的匿名映射。
- `pwndbg` 的 `vmmap`：彩色渲染 VMA，命名映射会与堆栈区分显示，肉眼比对快。
- `gdb info proc mappings`：不依赖插件，任何环境都能用。
- `pmap -x <pid>`：以 KB 为单位列出映射与 RSS，适合发现"名字正常但实际常驻"的页。
- `smaps` 的 `VmFlags`/`Anonymous`：名字之外的真实归属证据。
- `strace -e trace=prctl`：抓命名调用的四元组（区间 + 名字）。
- `perf trace -e prctl`：静态二进制也能跟，开销可控。
- `bpftrace -e 'kprobe:__x64_sys_prctl /arg0==0x53564d41/ {printf("%d %lx\n", pid, arg2);}'`：确认谁在命名、命名了哪段。
- `auditd -a always,exit -F arch=b64 -S prctl`：赛后复盘用的长期证据链。
- `readelf -lW`：拿到程序自身的段布局，判断某段"名字"是否与真实段冲突。
- `man 2const PR_SET_VMA`：字符集与长度限制以 man 页为准，别信二手总结。

```python
#!/usr/bin/env python3
# audit_maps.py —— 只读 VMA 审计：找出被命名的匿名映射与高风险组合
# 用法: python3 audit_maps.py <pid>；只读 /proc，不 attach、不修改目标。
import os
import sys

# 这些名字出现在 rwx 页上时属于"自洽性可疑"，按经验从高到低排序
SUSPECT_HINT = ("jit", "code", "exec", "shell", "payload", "stage")

def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fp:
            return fp.read()
    except OSError as exc:
        return f"<unreadable: {exc}>"

def parse(line):
    # 形如: 7f00-7f10 rwxp 00000000 00:00 0  [anon:jit-code]
    parts = line.split(None, 5)
    if len(parts) < 5:
        return None
    return parts[0], parts[1], (parts[5].strip() if len(parts) == 6 else "")

def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print("usage: audit_maps.py <pid>")
        return 2
    pid = sys.argv[1]

    named, rwx_anon, unnamed_shared = [], [], []
    for line in read_text(f"/proc/{pid}/maps").splitlines():
        item = parse(line)
        if not item:
            continue
        rng, perms, path = item

        # 1) 被命名的匿名映射：名字是任意的，只能当"线索"不能当"结论"
        if path.startswith(("[anon:", "[anon_shmem:")):
            named.append((rng, perms, path))
        # 2) 匿名且可执行：无论名字多无害都值得看一眼
        if not path and "x" in perms:
            rwx_anon.append((rng, perms, path))
        # 3) 无路径的共享映射：多半是 shmem/secretmem 类载体
        if not path and "s" in perms:
            unnamed_shared.append((rng, perms, path))

    print(f"[*] 已命名匿名映射 {len(named)} 个")
    for rng, perms, path in named:
        flag = "  <-- rwx 且名字自洽性可疑" if ("x" in perms and
                any(h in path.lower() for h in SUSPECT_HINT)) else ""
        print(f"    {rng} {perms} {path}{flag}")

    print(f"[*] 未命名可执行匿名映射 {len(rwx_anon)} 个（伪装可能绕过了命名）")
    for rng, perms, _ in rwx_anon:
        print(f"    {rng} {perms}")

    print(f"[*] 未命名共享匿名映射 {len(unnamed_shared)} 个（载体嫌疑）")
    for rng, perms, _ in unnamed_shared:
        print(f"    {rng} {perms}")

    # 4) VMA 碎片数：命名会阻止合并，数量畸高是"有人动过"的间接证据
    total = len(read_text(f"/proc/{pid}/maps").splitlines())
    print(f"[*] VMA 总数 {total}（命名导致的碎片化会抬高该值）")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `prctl` 返回 `EINVAL`，参数看着都对 | 内核未编 `CONFIG_ANON_VMA_NAME` 或版本 < 5.17，错误码与参数非法共用 | 查 `/proc/config.gz` 与 `uname -r` 后再改参数 |
| 名字里带 `[anon:x]` 直接失败 | 方括号是内核渲染加的，传入字符串本身不允许含 `[`/`]` | 只传裸名字（如 `jemalloc`），看 maps 是否出现 `[anon:jemalloc]` |
| `prctl` 成功但 maps 没变化 | `start` 未页对齐，或 `len` 覆盖了未映射区间 | `awk '{print $1}' /proc/pid/maps` 比对起止，确保区间落在单个 VMA 内 |
| 对 `MAP_SHARED` 匿名映射命名失败 | 6.1 及以下不支持共享匿名命名，6.2 才放开 | `uname -r` 确认 ≥6.2；成功后应看到 `[anon_shmem:` 前缀 |
| 命名后 VMA 数量变多 | 命名阻止了与相邻匿名 VMA 的合并，属设计行为 | 对比命名前后 `wc -l /proc/pid/maps`，或改选孤立区间 |
| 清了名字但碎片仍在 | 已经拆开的 VMA 不会自动合并，除非重新 `mmap` | 清名后观察 maps，必要时 `munmap`+重映射 |
| 以为能伪装成 `[heap]`/`[stack]` | 这些标签由内核特定分支渲染，方括号字符也被禁止 | 尝试传入会被拒；确认只能得到 `[anon:...]` |
| 改名后仍被审计发现 | 名字只影响语义栏，权限列 `rwx` 依旧刺眼 | 用 `audit_maps.py` 自查，把权限也降到 `rw-` |
| 用 `mseal` 当"更强的隐藏" | `mseal` 管映射不可变，与可见性无关 | 调用后 maps 标签不变，仅阻止后续 `mprotect`/`munmap` |

## 进阶方向

- 命名只是"元数据伪装"的一层。真正的无文件载体仍要靠 fd 与匿名 inode，见 `knowledge/pwn-memfd-secret-shm.md`。
- 若目标连 `maps` 都不给看（`hidepid`），攻击面会转向 `/proc/pid/smaps_rollup` 与 `coredump_filter`，属于取证侧的延伸。
- 与 `mseal`（462 号，6.10+）、`PR_SET_MDWE` 的对比阅读能厘清"可见性"与"可变性"两组正交属性。
- eBPF 侧可以观测 `prctl` 调用与 VMA 变更事件，检测思路见 `knowledge/misc-linux-ebpf-evasion.md`。
- 从 misc 角度看，VMA 命名是"进程内存画像"的一部分，与 `knowledge/pwn-memfd-fexecve.md` 的取证流程互补。

## 参考来源

1. PR_SET_VMA(2const) 手册页，80 字节上限、可打印字符集与被禁字符清单：<https://man.archlinux.org/man/PR_SET_VMA.2const.en>（访问于 2026-12-14）
2. 内核源码 `mm/madvise.c`，`madvise_set_anon_name()` 的区间校验与 `vma_merge()` 的命名兼容检查：<https://github.com/torvalds/linux/blob/master/mm/madvise.c>（访问于 2026-12-14）
3. `CONFIG_ANON_VMA_NAME` 的依赖关系与默认值：<https://www.kernelconfig.io/config_anon_vma_name>（访问于 2026-12-14）
4. 2026 年 10 月的实践分析，覆盖 80 字节限制、字符集与 `[anon_shmem:name]` 渲染：<https://danielcosenza.com/posts/lx-linux-pr-set-vma-anon-name-diagnostics>（访问于 2026-12-14）
5. 内核邮件列表中关于 `CONFIG_ANON_VMA_NAME=n` 时错误码歧义的讨论：<https://lkml.iu.edu/2609.2/02587.html>（访问于 2026-12-14）
6. proc_pid_maps(5) 手册页（man-pages 6.20，2026-09-17），给出 `[anon:name]` 5.17 / `[anon_shmem:name]` 6.2 的年代标注与 6.15 起 `CAP_PERFMON` 或 ptrace 读检查：<https://man.archlinux.org/man/proc_pid_maps.5.en>（访问于 2026-12-14）
7. 内核版本窗口的现场依据（stable 7.3.8 / longterm 6.18.67 等）：<https://origin.kernel.org/finger_banner>（访问于 2026-12-14）
