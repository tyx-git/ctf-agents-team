---
title: "CTF Pwn - Android memfd/ashmem/JIT cache"
categories: ["pwn"]
topics:
  - "memfd_create 与 ashmem 的匿名内存差异"
  - "ART JIT code cache 的双映射结构"
  - "SELinux execmem/execmod 的执行边界"
  - "app 域与 shell/root 域的能力差异"
  - "16 KB 页与 MTE 对 payload 的影响"
signals:
  - "maps 里同一 memfd 出现可写与可执行两个别名"
  - "进程 maps 中出现 memfd:jit-cache 一类命名"
  - "mprotect(PROT_EXEC) 失败并伴随 avc denied"
  - "打开 /dev/ashmem 返回 ENOENT 或 EACCES"
  - "编译时报 memfd_create 隐式声明"
  - "dlopen 应用私有目录中的 .so 失败"
  - "同一 payload 在 Android 15+ 上偏移错乱"
  - "MTE 设备上指针解引用触发 SEGV_MTEAERR"
load_when: "目标为 Android 进程、需要判断匿名内存能否可执行、或在 memfd/ashmem/JIT cache 之间选择落点与执行路线时加载本文"
---

# CTF Pwn - Android memfd/ashmem/JIT cache

> **适用版本**：Android 8.0 – Android 16（API 26–36）、内核 4.4 – 6.12 的 GKI 设备；覆盖 arm64-v8a、armeabi-v7a、x86_64 三种 ABI 与 rooted/调试版设备
> **最后更新**：2026-12-14
> **覆盖**：Android 上「匿名内存能否承载并执行 payload」的完整判定链——memfd 与 ashmem 的差异、ART JIT cache 的双映射、SELinux 两道门、版本回归
> **参考**：man7 `memfd_create`、AOSP bionic、AOSP sepolicy、ART JIT
> **边界**：本文只讨论用户态匿名内存与执行权限；内核侧的页表与 SELinux 内核实现见 `pwn-android-kernel.md`，堆利用见 `pwn-android-scudo-heap.md`，跨进程通信见 `pwn-android-binder.md`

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

- `/proc/<pid>/maps` 里同一 `memfd:xxx` 出现两段、权限分别是 `rw-s` 与 `r-xs` → 存在可写别名与可执行别名，这是进程内最省事的落点，先别自己造 memfd。
- 进程映射里带 `jit-cache`、`jit-code-cache` 一类名字 → ART 的 JIT 代码缓存已在用，说明该进程有现成的可执行匿名区（名字随版本不同，按实际 maps 内容判断，不要靠名字硬匹配）。
- `mprotect(addr, len, PROT_READ|PROT_EXEC)` 返回 `EACCES`，`dmesg`/`logcat` 出现 `avc: denied { execmem }` → 是该域的 SELinux 权限不足；换进程域或换路线，不要再调 mprotect。
- 对已在文件映射上写入再 `mprotect` 加 `PROT_EXEC`，报 `execmod` → 「改后可执行」被拒；改用匿名映射（走 execmem）或复用 JIT cache 别名。
- `open("/dev/ashmem", O_RDWR)` 返回 `ENOENT`/`EACCES` → 设备已收紧或移除 ashmem；读 `getprop sys.use_memfd` 后改走 memfd。
- 编译 native 代码时 `memfd_create` 报隐式声明 → bionic 从 API 30 才导出该符号；用 raw syscall 或把平台级别调到 30+。
- targetSdk ≥ 29 的应用 `dlopen` 自己数据目录里的 `.so` 失败 → W^X 策略禁止「可写的 app 私有文件」被 `execute`；这条路线在现代系统上已不可依赖。
- 同一份 payload 在 Android 14 上正常、Android 15+ 偏移错乱 → 16 KB 页大小上线，硬编码 4096 的偏移与对齐全部要参数化。
- MTE 设备（开启开发者选项的 Pixel 8 及以后）上解引用 payload 内指针触发 `SEGV_MTEAERR` → 指针缺 tag 或 tag 不匹配，与执行权限无关。
- 崩溃地址落在 memfd 段内但页面权限是 `---p` → 页被回收或权限被收紧，需要实时重读 maps 而不是沿用启动时的快照。

## 核心知识点

### 1. memfd 与 ashmem：匿名内存的两代接口

`memfd_create` 自 Linux 3.17 起提供（glibc 2.27 包装），创建的是匿名 tmpfs 文件，返回可 `mmap`、可 `execveat` 的文件描述符。更新内核上还有 `MFD_HUGETLB`（4.14）与 `MFD_HUGE_2MB` 等巨页标志，以及 `F_ADD_SEALS`/`F_SEAL_WRITE`/`F_SEAL_FUTURE_WRITE` 这套封存机制。名字只用于调试，会以 `memfd:name` 的形式出现在 `/proc/self/fd` 与 `maps` 里。

ashmem（`/dev/ashmem`）是 Android 的上一代匿名内存接口，早期 Dalvik/ART 的 JIT 代码缓存就放在 ashmem 里。AOSP 的 sepolicy 注释明确写着：`/dev/ashmem` 正在通过逐步收紧、最终移除 open 权限来废弃，并用 `sys.use_memfd` 这个属性让进程判断能否改用 memfd。因此在新设备上「`/dev/ashmem` 打不开」不是 bug，是路线选择问题。

bionic 对 `memfd_create` 的包装是 API 30（Android 11）才加入的（`libc/include/sys/mman.h` 里的 availability guard 标注 30），bionic 的 `docs/status.md` 也在「R 版本新增 libc 函数」一节列出了 `memfd_create` 与 `mlock2`。低于该级别只能用 `syscall(__NR_memfd_create, ...)`，或退到 ashmem。

### 2. ART 的 JIT code cache 为什么天然存在可执行内存

ART 会把热点方法 JIT 编译成机器码并放进 JIT code cache，这段内存需要「运行时可写（JIT 写入/打补丁）+ 可执行（调用编译产物）」。为满足 W^X，实现上常见做法是把同一块匿名内存映射两次：一个可写别名供写入，一个可执行别名供取指。于是进程里凭空出现 `rw-`/`r-x` 成对的 memfd 段——这正是 `/proc/self/maps` 里最值得盯的形态。

对 CTF 的意义：如果目标进程是带 JIT 的 app 或 `system_server`，你不需要新的 `PROT_EXEC` 授权，只要定位可写别名、把代码写进去、再让执行流跳到可执行别名的对应偏移。代价是写窗口未必长期存在：ART 在提交/回收代码时会调整映射权限，不同版本策略不同，所以写入必须紧贴调用，不能假设「映射一次、永久可写」。

JIT 是否启用要看运行时配置与编译状态：`dalvik.vm.usejit`、`-Xjitthreshold` 一类参数，以及 `cmd package compile -m speed|verify` 造成的 AOT/验证状态变化。整包 AOT 之后热点不再进 JIT cache，maps 里就找不到那段双映射。

### 3. SELinux 的两道门：execmem 与 execmod

Android 的 SELinux 用两个不同权限区分「可执行内存」的来源：

- `execmem`：为**匿名/无文件**映射申请可执行。ART 的 JIT 需要它，所以 app 域通常被授予；但厂商策略、`untrusted_app` 的不同 API 变体之间会有差异。
- `execmod`：把**已有文件映射**改成可执行（写入后执行同一文件页）。app 域普遍没有这个权限，这就是「写文件映射再 mprotect+X」失败的根因。

除这两个之外还有第三类：对 app 私有数据文件 `execve` 或 `dlopen`。AOSP 的 `private/app_neverallows.te` 对 `all_untrusted_apps` 明确禁止 `app_data_file`/`privapp_data_file` 的 `execute_no_trans`（注释说明这是 W^X 违规，兼容 targetApi ≤ 28 的老应用，见 b/112357170），也禁止写 `app_exec_data_file`（注释：为维持 W^X，可从 app 家目录 dlopen 的共享库绝不能对 app 可写），以及禁止 `storage_area_content_file` 的 `execute`。

结论：判断「能不能执行」必须先确定进程域（`untrusted_app` 还是 `shell`/`system_server`/`root`），再确定内存来自匿名映射还是文件映射。把 app 域的结论套到 shell 上，或反过来，都会得出错误答案。

### 4. W^X 是随 targetSdk 收紧的，不是随 Android 版本一刀切

从 Android 10（API 29）起，应用私有目录中的可执行文件受到严格限制，官方给出的迁移方向是把 native 库放进 APK 或使用系统库。这也解释了为什么老插件框架的「下载 .so 到私有目录再 `dlopen`」在现代 targetSdk 下会直接失败——策略依据是上面那几条 neverallow，而不是运行时 API 变化。

所以在 CTF 里看到 `targetSdkVersion` 就要条件反射：它决定了「私有目录执行」这条路是否还开着。反过来，targetSdk 低于门槛但运行在新系统上的应用，仍可能保留一部分老行为（策略里有兼容例外），这也是题目常见的不对称条件。

### 5. 执行路线：四条，按代价排序

1. **复用 JIT cache 双映射**：进程自带可执行匿名区，写入可写别名即可，无需任何新授权。
2. **memfd + `mmap(PROT_EXEC)`**：需要 `execmem` 放行；native 进程与 shell/root 下最干净。
3. **memfd + `execveat`/`fexecve`**：需要 `execute`/`execute_no_trans`；app 域基本不可行，shell/root 可行。
4. **数据面/ROP**：完全不造新执行页，改对象字段、把间接调用指向既有函数，是未授权进程的唯一稳妥路线。

注意 memfd 的封存/巨页标志会影响可执行性与回收：`F_SEAL_WRITE` 之后不能再写，`MFD_HUGETLB` 的区域对齐要求不同；`memfd_secret`（5.14+）把页从内核直接映射中移除，属于数据保护手段，不该拿来当执行载体。

### 6. 版本回归点：页大小与内存标签

- **16 KB 页**：Android 15 起支持 16 KB 页大小的设备；Google Play 从 2025-11 起要求面向 Android 15+ 的新应用与更新支持 16 KB。对 exploit 的直接影响是 `getpagesize()`、mmap 对齐、`/proc/pid/maps` 段粒度全部变成 16 KB，payload 里任何硬编码 4096 的地方都要参数化。
- **MTE**：Android 14 起在支持设备（Pixel 8 及以后，开发者选项）上可启用内存标签；`PROT_MTE` 映射与 tagged pointer 会让「裸指针直接解引用」崩溃，落 payload 时要处理 tag 或关闭该选项。
- **ABI**：armeabi-v7a 上无 PAC，arm64 上要注意 `bti`/PAC 与 cache 刷新；跨 ABI 的偏移不能复用。

### 时效性：当前版本窗口与失效分层

- `memfd_create`：Linux 3.17（2014）引入；bionic 包装 Android 11（API 30）起可用；当前有效，是 ashmem 的官方替代 → 状态「可用」。
- ashmem：Android 早期 JIT 的载体；AOSP 明确「逐步收紧直至移除 open 权限」；Android 10 起设备上逐步退场 → 状态「老设备可用，新设备不可依赖」。
- app 私有目录 dlopen/exec：targetSdk 29（Android 10）起封堵，策略以 neverallow 形式固化 → 状态「已封堵」。
- JIT cache 双映射：Android 10+ 转向 memfd 承载；应视为实现细节而非稳定契约，各版本 prot 策略不同 → 状态「可用但需现场读 maps」。
- 16 KB 页：Android 15 支持，2025-11 起 Play 对 targetSdk 35+ 新应用强制 → 状态「现行要求」，旧 payload 需回归。
- MTE：Android 14 起开发者选项，逐步向默认开启演进 → 状态「按设备/配置分层」。
- `memfd_secret`（5.14+）：仅数据保护用途，不能当作执行载体 → 状态「可用但与执行无关」。

## 攻击链与解题流程

### Step 1：设备与目标进程指纹

**目的**：先固定 ABI、API 级别、进程域三个变量，后面所有判断都以它们为前提。

**命令**：

```bash
adb shell getprop ro.build.version.sdk; adb shell getprop sys.use_memfd
adb shell getprop ro.product.cpu.abilist
adb shell ps -A -o PID,USER,NAME | grep -i target
adb shell getconf PAGE_SIZE 2>/dev/null   # 15+ 设备可能返回 16384
```

**失败分支**：没有 adb/root → 只能静态分析 APK 与 `.so`，结论标注「未在设备验证」；`getprop` 被裁剪 → 读 `/system/build.prop`；进程看不到 → 用 `dumpsys activity top` 或 frida 在进程内取 `Process.id`。

### Step 2：在 maps 里定位可执行匿名区与写别名

**目的**：确认是否存在「现成的可执行匿名内存」，以及它是否还有可写别名。

**命令**：

```bash
adb shell cat /proc/$(adb shell pidof target)/maps | grep -E 'memfd|ashmem|jit'
adb shell ls -l /proc/$(adb shell pidof target)/fd | grep -i memfd
python3 check_android_anon_exec.py maps.txt
```

**失败分支**：整份 maps 里没有任何 memfd/ashmem → 目标进程可能全量 AOT 或无 JIT，改走自建 memfd；有 memfd 但只有 `r-x` 一段 → 该版本把写别名收紧或走独立写路径，不能原地写；段地址每次启动变化 → 用运行时泄漏或 frida 枚举替掉硬编码。

### Step 3：自建 memfd 并写入（native 侧最小原语）

**目的**：在可控的匿名内存里验证「创建 → 写入 → 执行」链路，先不接完整 payload。

**命令**：

```c
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <string.h>

int fd = syscall(__NR_memfd_create, "ctf", MFD_CLOEXEC);
if (fd < 0) { perror("memfd_create"); return; }
size_t n = 4096;
ftruncate(fd, n);
void *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
memcpy(p, sc, sc_len);
__builtin___clear_cache(p, (char *)p + n);        /* arm64 需刷指令缓存 */
if (mprotect(p, n, PROT_READ | PROT_EXEC) != 0) perror("mprotect");
((void (*)(void))p)();
```

**失败分支**：`memfd_create` 返回 `ENOSYS` → 内核或 seccomp 过滤了该系统调用，退 ashmem 或 `ASharedMemory_create`；`mprotect` 报 `EACCES` → 看 avc 是 `execmem` 还是 `execmod`，前者换域、后者换映射类型；执行 `SIGILL` → 漏刷 cache 或 ABI/落点不对。

### Step 4：按 avc 记录修正路线

**目的**：把「为什么被拒」从猜测变成日志证据，避免无意义地重试同一组参数。

**命令**：

```bash
adb shell dmesg | grep -i avc | tail -n 20
adb shell logcat -b events -d | grep -i avc | tail -n 20
# 有策略文件时直接查规则（需 root/调试环境）
adb shell sesearch -A -s untrusted_app -t app_data_file -c file 2>/dev/null | head
```

**失败分支**：`dmesg` 不可读（非 root 且内核限制）→ 用 `logcat -b events`；出现 `execute_no_trans` → 不能 exec，改 `mprotect`+调用；出现 `execmod` → 不要改文件映射的 X，换匿名映射；没有任何 avc 但调用仍失败 → 检查 seccomp 过滤器与返回码，seccomp 会直接 `EPERM`/`ENOSYS` 且无 avc。

### Step 5：跨版本回归（16 KB / MTE / targetSdk）

**目的**：把在旧设备上跑通的结论压到新设备上验证，暴露页大小与标签问题。

**命令**：

```bash
for sdk in 29 33 34 35 36; do echo "== sdk $sdk =="; \
  adb -s "$DEV_$sdk" shell getconf PAGE_SIZE; done
adb shell cmd package compile -m speed -f com.target 2>/dev/null  # 改变 JIT/AOT 状态
```

**失败分支**：Android 15+ 上偏移错 → 用 `getpagesize()`/`getconf` 参数化全部对齐；MTE 设备崩溃 → 去 tag 或关闭该选项后复测；AOT 后 JIT cache 消失 → 该路线依赖「有 JIT」的前提，需在题目条件下确认。

## 常见变体与绕过

1. **复用 ART JIT cache 双映射**：定位可写别名直接写，零新授权，但写窗口短。
2. **memfd + `mmap` + `mprotect(PROT_EXEC)`**：需要 `execmem`，native 进程与 shell 下最常用。
3. **ashmem 老接口**：Android 9 及更早，或厂商仍开放 `/dev/ashmem` 的设备。
4. **`execveat`/`fexecve` memfd**：需要 `execute`；shell/root 可行，app 域基本不可行。
5. **NDK `ASharedMemory_create`**：API 26+ 的稳定封装，底层随版本落到 ashmem 或 memfd。
6. **`/dev/ashmem` 直开 + ioctl 设名**：老设备的等价路径，语义与 memfd 不同（无 exec 语义）。
7. **私有目录写 `.so` 再 `dlopen`**：targetSdk < 29 或兼容例外下仍可能成立，现代系统上是死路。
8. **数据面 ROP/JOP**：不造新执行页，只把控制流导向既有代码，未授权进程的唯一稳妥解。
9. **MTE 适配**：对 payload 内指针做 tag 处理，或在题目允许时关闭 MTE 复测。
10. **16 KB 页适配**：把所有 4096 硬编码换成运行时页大小，段扫描按 16 KB 步进。

## 工具与脚本模板

- `adb shell getprop` / `dumpsys`：API 级别、ABI、`sys.use_memfd`、进程与包信息。
- `cat /proc/<pid>/maps`：匿名内存与执行权限的第一现场，必须实时读。
- `ls -l /proc/<pid>/fd`：确认 fd 指向 `memfd:name`，与 maps 条目对齐。
- `logcat -b events` / `dmesg | grep avc`：SELinux 拒绝的唯一可靠证据。
- `sesearch`：有策略文件时直接查 allow/neverallow，避免盲试。
- `strace -f -e trace=memfd_create,mmap,mprotect,fexecve`：看系统调用序列与 errno。
- `/proc/<pid>/status` 的 `Seccomp` 字段：判断是否被 seccomp 过滤器拦截。
- `cmd package compile -m speed|verify`：切换 JIT/AOT 状态，验证「JIT cache 是否存在」这一前提。
- `frida`（`Process.enumerateRanges("rwx")`）：无 root 时枚举目标进程内存区域。
- `readelf -lW` / `objdump -d`：检查 `.so` 段权限与指令，确认 payload 落点。
- `apktool` / `jadx`：读 `targetSdkVersion` 与 Java 层 JIT 开关。
- `python3 check_android_anon_exec.py maps.txt`：下面的只读脚本，汇总匿名可执行段与 memfd 双映射。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解析 /proc/<pid>/maps（可从 adb 导出），找出匿名可执行段与 memfd 双映射。

用法：
    adb shell cat /proc/<pid>/maps > maps.txt
    python3 check_android_anon_exec.py maps.txt
只读；不做任何设备操作。
"""
import collections
import re
import sys

# maps 行：start-end perms offset dev inode [pathname]
LINE = re.compile(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+\S+\s+\S+\s*(.*)$")


def parse(path):
    rows = []
    with open(path, "r", errors="replace") as fh:
        for raw in fh:
            m = LINE.match(raw.rstrip("\n"))
            if not m:
                continue
            start, end = int(m.group(1), 16), int(m.group(2), 16)
            rows.append((start, end, m.group(3), m.group(4).strip()))
    return rows


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 1
    rows = parse(sys.argv[1])
    print(f"[+] 共解析 {len(rows)} 个映射段")

    named = collections.defaultdict(list)   # 同名 memfd/ashmem -> [(start, end, perm)]
    anon_exec = []
    for start, end, perm, name in rows:
        if "x" not in perm:                 # 只关心可执行
            continue
        if not name:
            anon_exec.append((start, end, perm))
        elif "memfd:" in name or "ashmem" in name:
            named[name].append((start, end, perm))

    for name, segs in sorted(named.items()):
        has_w = any("w" in perm for _, _, perm in segs)
        has_x = any("x" in perm for _, _, perm in segs)
        tag = "双映射（可写别名 + 可执行别名）" if has_w and has_x else "单侧，需自行验证"
        print(f"[+] {name}: {len(segs)} 段 -> {tag}")
        for start, end, perm in segs:
            print(f"      0x{start:x}-0x{end:x} {perm}")

    if anon_exec:
        print(f"[!] 匿名可执行段 {len(anon_exec)} 个（execmem 放行的痕迹）")
        for start, end, perm in anon_exec[:8]:
            print(f"      0x{start:x}-0x{end:x} {perm}")

    if not named:
        print("[!] 没有 memfd/ashmem 可执行段：目标可能未启用 JIT 或已全量 AOT")
    print("[!] 结论只在当前进程域成立：app 与 shell/system_server 的策略不同")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

脚本只读文本，把「同名 memfd 是否存在可写+可执行两个别名」这件事直接判出来；这是决定走 JIT cache 复用还是自建 memfd 的关键一步。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `mprotect(PROT_EXEC)` 返回 `EACCES` | 进程域缺 `execmem`/`execmod` | `dmesg`/`logcat -b events` 抓 avc denied 行 |
| `memfd_create` 编译报隐式声明 | bionic 自 API 30 才导出 | 用 `syscall(__NR_memfd_create, ...)` 或提高平台级别 |
| `/dev/ashmem` 打不开 | 设备已收紧/移除 ashmem | 读 `getprop sys.use_memfd`，改 memfd |
| `execveat`/`fexecve` 返回 `EACCES` | app 私有文件 `execute_no_trans` 被禁 | 看 avc 里的 `execute_no_trans`；改 mprotect+call |
| `dlopen` 私有目录 `.so` 失败 | targetSdk ≥ 29 的 W^X 策略 | 查 `targetSdkVersion` 与 `app_data_file:file execute` |
| 代码已写入但跳过去 `SIGSEGV` | 页被回收或权限被收紧 | 执行前重读 maps，确认当前 prot 与地址 |
| Android 15+ 偏移错乱 | 16 KB 页，代码里硬编码 4096 | `getconf PAGE_SIZE`，用 `getpagesize()` 参数化 |
| MTE 设备上 `SEGV_MTEAERR` | 指针 tag 不匹配 | 去 tag 或在题目允许时关闭 MTE 复测 |

## 进阶方向

- `pwn-android-kernel.md`：真的需要改页表或 SELinux 策略时，用户态的反复尝试都是徒劳，得先拿内核原语。
- `pwn-android-scudo-heap.md`：数据面路线的核心是堆上对象布局，与执行权限正交但常同时出现。
- `pwn-android-binder.md`：跨进程借 JIT 宿主时，Binder 与进程隔离会先过滤掉大部分想法。
- `pwn-arm64-pac-mte.md`：MTE 与 PAC 的交互细节，决定 payload 指针能不能被安全引用。
- 研究点：ART JIT cache 在不同版本上的映射权限策略；16 KB 页迁移对 shellcode 位置无关性的额外要求；`memfd_secret` 类机制对取证与反调试的影响。

## 参考来源

- [memfd_create(2) — man7](https://man7.org/linux/man-pages/man2/memfd_create.2.html)（访问于 2026-12-14）
- [bionic libc/include/sys/mman.h（memfd_create API 30）](https://android.googlesource.com/platform/bionic/+/master/libc/include/sys/mman.h)（访问于 2026-12-14）
- [bionic docs/status.md（R 版本新增 libc 函数）](https://android.googlesource.com/platform/bionic/+/master/docs/status.md)（访问于 2026-12-14）
- [sepolicy private/app_neverallows.te](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/app_neverallows.te)（访问于 2026-12-14）
- [sepolicy private/domain.te（ashmem 弃用与 sys.use_memfd）](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/domain.te)（访问于 2026-12-14）
- [mprotect(2) — man7](https://man7.org/linux/man-pages/man2/mprotect.2.html)（访问于 2026-12-14）
