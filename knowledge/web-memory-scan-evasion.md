---
title: CTF Web - 内存扫描对抗（web 侧移植）
categories: ["web"]
topics:
  - 明文窗口
  - 按需解密
  - 内存马
  - 临时文件清理
  - 内存取证
signals:
  - 进程 RSS 明显高于同版本基线，且伴随周期性回落
  - /proc/<pid>/maps 出现匿名可执行段（rwx 或 r-xp 无文件路径）
  - lsof 显示已删除但仍被进程持有的临时文件（deleted）
  - core dump 或 heap dump 中出现完整命令字符串与配置片段
  - opcache/JIT 代码缓存体积异常增长
  - 临时目录出现「创建后立即消失」的短命文件
  - 同一请求前后内存中的敏感字符串数量骤增骤减
  - page cache 中残留已被删除文件的页
load_when: 当需要评估 web 载荷在运行期的明文暴露窗口、设计按需解密与执行后清理、分析内存/核心转储/page cache 残留，或排查「文件已删但内存仍有明文」时加载。
---

# CTF Web - 内存扫描对抗（web 侧移植）
> **适用版本**：PHP 7.4–8.4、Java 11–24、.NET 6–9、Node.js 18–22；Linux 内核 5.x–6.x，容器运行时 Docker/containerd。
> **最后更新**：2026-12-14
> **覆盖**：明文窗口度量、按需解密、unlink/memfd/匿名映射、进程内存与 core dump 取证、page cache 与 inode 检测点。
> **参考**：Linux man-pages（memfd_create/mprotect/proc）、内核 page cache 文档、MITRE ATT&CK T1027/T1070.004。
> **边界**：与 `knowledge/web-webshell-static-signature-evasion.md` 的分工：该文压低磁盘文件的静态特征（混淆、加壳、签名），本文讲运行期内存与临时文件的明文窗口管理，以及 core dump、page cache、inode 层面的取证对抗。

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

1. **RSS 周期波动**：`ps -o rss= -p <pid>` 在请求前后相差数 MB，且每次请求后回落 → 指向「请求期解密、间隙清空」的驻留方式。
2. **匿名可执行映射**：`grep -E 'rwx|r-xp' /proc/<pid>/maps` 出现无文件路径的段 → 指向 JIT、mmap 匿名内存或内存马。
3. **已删除临时文件**：`lsof +L1` 或 `/proc/<pid>/fd` 中链接目标带 `(deleted)` → 指向「打开后 unlink」的清理手法。
4. **短命文件**：`inotifywait -m /tmp` 看到文件创建后毫秒级删除 → 指向临时落盘再清理。
5. **core dump 含明文**：`strings core.<pid> | grep -E 'cmd|passwd|select|system'` 命中完整语义 → 指向未加密驻留或清理不彻底。
6. **page cache 残留**：文件已删除但 `mincore`/`vmtouch` 显示页仍驻留，`/proc/meminfo` 的 `Cached` 未回落 → 指向删除后未 `fsync`/未回收。
7. **代码缓存增长**：PHP opcache、JVM CodeCache、.NET R2R 缓存体积异常 → 指向编译型驻留（opcache preload、JIT）。
8. **同一字符串多次出现**：内存中同一命令片段出现多份（原始、解密后、日志缓冲）→ 指向清理只覆盖了其中一处。
9. **堆 dump 类名异常**：Java `jmap`/MAT 中出现无包名类或 `ClassLoader=null` 的类 → 指向隐藏类/动态定义类驻留。
10. **容器层证据**：`docker diff` 无文件变化但进程内存异常 → 指向纯内存驻留。

残留证据/检测点：`/proc/<pid>/maps` 的匿名可执行段、`/proc/<pid>/fd` 的 deleted 链接、core dump 的字符串、`/proc/meminfo` 的 `Cached`/`Dirty` 变化。

## 核心知识点

### 明文窗口的度量：时长 × 可读性 × 可达性

「内存扫描对抗」的核心不是「永远不出现明文」，而是缩短明文可被观测的窗口。度量三个维度：

- **时长**：明文从解密到清零之间存活多久。请求内解密、请求结束清零，窗口是毫秒级；常驻解密则是小时级。
- **可读性**：明文是否连续、是否可被 `strings` 直接提取。分片存储、异或掩码会降低可读性，但不改变「可被重建」的事实。
- **可达性**：谁能读到这块内存。同进程可读、同用户可读、root/调试器可读、core dump 可读，范围逐级扩大。

三者相乘才是暴露面。只做「加密驻留」但 core dump 未关闭，等于把明文写进了磁盘。

### 按需解密：请求间隙清空

典型模式：

1. 载荷以密文形式常驻（全局变量、静态字段、堆外内存）。
2. 请求到达时用密钥解密到临时缓冲区，执行后立即 `memset`/零填充并释放。
3. 密钥不落盘，由请求参数、环境变量或 KDF 派生。

PHP 侧可用 `sodium_crypto_secretbox`/`openssl_decrypt`；Java 侧用 `Cipher` + `Arrays.fill`；.NET 用 `AesGcm` + `CryptographicOperations.ZeroMemory`。关键不是算法，而是「清零」是否真的发生：很多运行时会把缓冲区复制到临时对象，原缓冲区清零后副本仍在。

残留证据/检测点：GC 后的堆中仍可能残留旧副本；`strings` 在请求结束后短时间内仍能命中明文，说明清零不彻底。

### 执行后清理：unlink、memfd 与匿名映射

- **unlink 已打开文件**：先 `open` 再 `unlink`，文件系统目录项消失但 inode 仍被进程持有，`/proc/<pid>/fd` 显示 `(deleted)`。优点是简单；缺点是该链接本身就是证据。
- **memfd_create**：创建无目录项的内存文件，`/proc/<pid>/fd` 显示 `/memfd:name (deleted)`，不占磁盘目录。适合「无文件落盘」场景，但 `memfd` 名称与 `fstat` 仍可查。
- **匿名 mmap**：`mmap(MAP_ANONYMOUS|MAP_PRIVATE)` 分配无文件背书的可执行内存，`maps` 中显示为匿名段。需要 `mprotect` 切换可写/可执行，`rwx` 段是强特征。
- **JIT/解释器缓存**：PHP opcache、JVM CodeCache、V8 代码空间都可能保留编译后的载荷，清理难度高于普通堆。

残留证据/检测点：`/proc/<pid>/fd` 的 `(deleted)`、`maps` 的匿名可执行段、`/proc/<pid>/smaps` 的 `Anonymous` 与 `Exec` 标志。

### 内存取证的三种路径

| 路径 | 方法 | 能拿到什么 | 对抗点 |
| --- | --- | --- | --- |
| 进程内存 | `gcore`/`gdb`/`process_vm_readv` | 完整堆、栈、映射 | 需 ptrace 权限；可被 Yama/容器限制 |
| 核心转储 | `core_pattern` + `ulimit -c` | 崩溃时刻的内存快照 | 可关闭 core、改 `core_pattern` 到管道 |
| 页缓存 | `/proc/kcore`、`mincore`、文件系统 forensic | 已删除文件的内容页 | 依赖内核权限；可 `posix_fadvise` 丢弃 |

内存取证的关键是「快照时刻」：请求进行中抓取能看到明文，请求间隙抓取只能看到密文。对抗方要做的就是让快照落在间隙里；取证方则要制造「请求进行中」的抓取时机（如并发压测）。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| 常驻明文载荷 | 长期 | 直接 `eval`/`include` 字符串 | 已失效（内存扫描与静态扫描都能命中） |
| 请求期解密 + 清零 | 长期 | 能控制执行入口 | 可用（窗口可压到毫秒级，但副本难清） |
| `unlink` 已打开文件 | POSIX 长期 | 有文件写权限 | 条件可用（`/proc/<pid>/fd` 留 deleted 证据） |
| `memfd_create` | Linux 3.17+ | 内核支持、无 seccomp 限制 | 条件可用（fd 名称与 `fstat` 可查） |
| 匿名可执行 mmap | 长期 | 可 `mmap`+`mprotect` | 条件可用（`rwx` 段是强特征，需拆分权限） |
| opcache preload 常驻 | PHP 7.4+ | `opcache.preload` 配置 | 条件可用（`opcache_get_status` 可见） |
| JVM 隐藏类 | JDK 15+ | `defineHiddenClass` 权限 | 条件可用（heap dump 可枚举） |
| 关闭 core dump | 长期 | `ulimit -c 0`/`core_pattern` | 可用（但系统级配置可能覆盖） |
| 仅靠「删文件」清痕 | 长期 | 文件系统未取证 | 已失效（inode/page cache/journal 均可恢复） |

### 检测视角：匿名可执行段、inode 与 core

三个最稳定的检测点：

1. **匿名可执行段**：正常 PHP-FPM/Java 进程也有 JIT 段，但大小与数量有基线；突然出现大块 `rwx` 或频繁 `mprotect` 切换是异常。
2. **deleted inode**：`/proc/<pid>/fd` 中 `(deleted)` 链接、`lsof +L1` 的 `NLINK=0`，配合文件大小可还原被删内容。
3. **core dump**：即使进程正常退出，`core_pattern` 若指向文件，崩溃现场会完整保留；容器环境常把 core 写到宿主机。

残留证据/检测点：`/proc/<pid>/smaps` 的 ` Anonymous:` 与 `VmFlags: ex`、`/proc/<pid>/fdinfo` 的 `pos`/`flags`、`coredumpctl list` 的条目。

## 攻击链与解题流程

### Step 1 建立内存基线

**目的**：先记录同版本正常进程的映射与 RSS，避免把 JIT/opcache 误判为恶意驻留。

**命令**：

```bash
pid=$(pgrep -f 'php-fpm|java|node' | head -1)
pmap -x $pid | tail -20
grep -E 'rwx|r-xp' /proc/$pid/maps | wc -l
ps -o pid,rss,vsz,comm -p $pid
```

**失败分支**：`pmap` 不存在时用 `cat /proc/$pid/maps` + `awk` 统计；无权限读取时说明 ptrace 受限，改用容器外宿主机视角或 `docker top`，不要假设「读不到=没有」。

### Step 2 定位明文窗口

**目的**：确认敏感字符串在请求前、中、后的存活时间，量化窗口长度。

**命令**：

```bash
for i in 1 2 3; do
  curl -sS "http://<target>/<path>" -o /dev/null &
  sleep 0.1
  gcore -o /tmp/core-$i $pid >/dev/null 2>&1
  wait
done
for f in /tmp/core-*; do echo "== $f"; strings -n 8 "$f" | grep -cE '<特征串>'; done
```

**失败分支**：`gcore` 报 `ptrace: Operation not permitted`，需检查 `kernel.yama.ptrace_scope` 与容器 `CAP_SYS_PTRACE`；不能提权时改用应用层日志/APM，或让进程自己输出内存统计（仅限授权测试）。

### Step 3 缩小明文窗口

**目的**：把解密缓冲区的生命周期压到单次调用内，并在返回前清零。

**命令**：

```python
# 只读演示：对比「清零」与「不清零」两种缓冲区的可见性
import ctypes

buf = ctypes.create_string_buffer(b"secret-token-123", 32)
print("before:", bytes(buf.raw[:16]))
ctypes.memset(buf, 0, ctypes.sizeof(buf))
print("after :", bytes(buf.raw[:16]))
```

```bash
python - <<'PY'
# 只读：检查当前进程堆中是否残留指定字符串（演示用，不针对目标）
import os
needle = b"secret-token-123"
with open(f"/proc/{os.getpid()}/mem", "rb", buffering=0) as f:
    pass
print("需要 ptrace 权限与地址范围，生产环境不可直接读取")
PY
```

**失败分支**：清零后 `strings` 仍能命中，说明存在副本（GC 复制、日志缓冲、异常栈）；用分配器隔离（每请求新进程/新 arena）或改用不可变密文 + 即时解密，而不是反复 `memset` 同一块。

### Step 4 清理文件与映射

**目的**：让临时文件不留下目录项，并避免 `rwx` 段长期存在。

**命令**：

```bash
# 演示：打开后立即 unlink，目录项消失但 fd 仍有效（不针对目标）
python - <<'PY'
import os, tempfile
fd, path = tempfile.mkstemp()
os.write(fd, b"demo")
os.unlink(path)
print("fd:", fd, "exists:", os.path.exists(path))
os.close(fd)
PY
```

```bash
# 检查进程持有的已删除文件与匿名可执行段
lsof +L1 -p $pid 2>/dev/null
awk '/rwx|r-xp/ && $6=="[anon]" {print}' /proc/$pid/maps 2>/dev/null
```

**失败分支**：`lsof` 未安装时读 `/proc/$pid/fd` 的符号链接；匿名段判断依赖 `maps` 第六列，不同内核格式略有差异，需先用基线进程校准。

### Step 5 验证残留与清理效果

**目的**：用取证视角复查「文件已删、内存已清」是否真的成立。

**命令**：

```bash
gcore -o /tmp/core-final $pid >/dev/null 2>&1
strings -n 8 /tmp/core-final | grep -E '<特征串>|cmd|passwd' | head -20
coredumpctl list 2>/dev/null | tail -5
grep -E 'Cached|Dirty' /proc/meminfo
```

**失败分支**：`core-final` 仍命中特征串，说明清理不彻底；此时不要继续加 `memset`，改为缩短进程生命周期（每请求 fork/worker 重启）或把敏感数据移出常驻进程。

残留证据/检测点：`/tmp/core-*` 与 `core-final` 的哈希、`/proc/$pid/fd` 的 deleted 链接、`coredumpctl` 的崩溃记录、`/proc/meminfo` 的 `Cached` 变化，四项共同证明「清理是否有效」。

## 常见变体与绕过

1. **全量加密驻留**：整个载荷以密文保存，请求时整体解密。差异是解密瞬间明文完整，窗口虽短但可被并发抓取。
2. **分片加密**：按函数/基本块分片加密，执行到哪片解哪片。差异是明文窗口更短，但分片边界与密钥管理复杂。
3. **请求期解密 + 立即清零**：最小窗口方案。差异是副本难清，GC/日志仍可能残留。
4. **密钥派生**：密钥不落盘，由请求参数 + 环境变量 KDF 派生。差异是请求参数本身可能被日志记录。
5. **`memfd_create` 无目录项**：内存文件不占目录。差异是 `/proc/<pid>/fd` 仍显示 `memfd:` 名称。
6. **`unlink` 已打开文件**：目录项消失、inode 保留。差异是 `lsof +L1` 与 `/proc/<pid>/fd` 的 `(deleted)` 直接暴露。
7. **匿名 `mmap` + `mprotect`**：先可写写入，再切可执行。差异是 `rwx` 段与 `mprotect` 调用序列。
8. **JIT/opcache 承载**：把逻辑编译进代码缓存。差异是代码缓存体积与 `opcache_get_status` 可见。
9. **多进程共享内存**：`shm_open`/共享内存段跨 worker 复用。差异是 `/dev/shm` 与 `ipcs` 可见。
10. **缩短进程生命周期**：每请求重启 worker，让残留随进程消失。差异是进程启动频率与 PID 递增异常。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `gcore` | 抓取进程 core | 需 ptrace 权限，注意业务抖动 |
| `gdb` | 附加调试、读内存 | `info proc mappings` 看映射 |
| `pmap` | 进程映射概览 | `-x` 显示 RSS/脏页 |
| `lsof` | 已删除文件与 fd | `+L1` 只看 link count 0 |
| `strings` | 从 core/内存提取明文 | `-n 8` 降噪 |
| `Volatility 3` | 内存镜像取证 | 分析 core/raw 镜像的进程与网络 |
| `mincore`/`vmtouch` | 页缓存驻留检查 | 判断文件页是否仍在内存 |
| `coredumpctl` | systemd 核心转储管理 | 查历史崩溃与 core 路径 |
| `procdump` | Windows 进程转储 | 对应 Linux 的 gcore |
| `jmap`/`jcmd` | Java 堆 dump | `GC.heap_dump` 低开销 |
| `dotnet-dump` | .NET 转储与分析 | 对应 Java 的 jmap |
| `strace` | 观察 mmap/mprotect/unlink | 确认清理动作是否真的发生 |

只读巡检脚本（列出匿名可执行段与已删除 fd，不读取内存内容）：

```python
#!/usr/bin/env python3
# 用法: sudo python mem_residue_scan.py <pid>
# 只读：解析 /proc/<pid>/maps 与 fd，不做 ptrace、不读 mem
import os
import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print("用法: sudo python mem_residue_scan.py <pid>")
        return 2
    pid = sys.argv[1]
    base = Path("/proc") / pid
    print("== executable anonymous mappings ==")
    try:
        for line in (base / "maps").read_text(errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 6 and "x" in parts[1] and parts[5] == "[anon]":
                print("  " + line)
    except OSError as exc:
        print(f"  maps 不可读: {exc}")
    print("== deleted file descriptors ==")
    try:
        for fd in (base / "fd").iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if "(deleted)" in target:
                print(f"  {fd.name} -> {target}")
    except OSError as exc:
        print(f"  fd 不可读: {exc}")
    print("== rwx count ==")
    try:
        text = (base / "maps").read_text(errors="replace")
        print("  ", len(re.findall(r"^[0-9a-f]+-[0-9a-f]+ rwx", text, re.M)))
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

脚本只做「映射与 fd 的事实枚举」，不读取内存内容；它的价值在于快速定位「匿名可执行段 + 已删除 fd」这两个高价值检测点，再决定是否值得做重量级 core dump。

残留证据/检测点：脚本输出的 `rwx` 段数量、`[anon]` 可执行映射、`(deleted)` 的 fd 目标，三项都与 `/proc/<pid>/smaps` 的 `VmFlags` 可交叉验证。

## 易错点与验证

| 易错点 | 为什么错 | 验证方法 |
| --- | --- | --- |
| 认为「加密驻留」就没有明文 | 解密瞬间与副本仍存在 | 请求进行中抓 core，统计特征串出现次数 |
| 只 `memset` 不解引用 | 编译器可能优化掉清零 | 用 `explicit_bzero`/`SecureZeroMemory` 或 volatile 写 |
| 删除文件就认为无痕 | inode、page cache、journal 仍在 | `lsof +L1`、`mincore`、文件系统取证 |
| 把 JIT 段当恶意 | 正常运行时也有可执行匿名段 | 与同版本基线比较大小与数量 |
| `gcore` 在生产随意执行 | 暂停进程、影响业务 | 低峰期 + 限时，或改用应用层采样 |
| 忽略容器 core_pattern | core 可能写到宿主机或管道 | 检查 `/proc/sys/kernel/core_pattern` |
| 只清主缓冲区 | 日志/异常栈/GC 副本仍含明文 | 多路径 `strings` 扫描，确认全部命中点 |
| 用固定密钥硬编码 | 密钥本身成为静态特征 | 密钥派生 + 不落盘，验证磁盘无密钥 |

## 进阶方向

1. **窗口量化模型**：用并发压测 + 高频 core 采样，统计明文出现概率与窗口长度，建立可复现的度量方法。
2. **分配器行为研究**：glibc/jemalloc/tcmalloc 对清零与复用的差异，决定残留概率。
3. **memfd 与 seccomp**：研究容器运行时对 `memfd_create` 的限制与绕过代价。
4. **page cache 取证**：分析删除文件在 page cache 中的存活时间与回收策略。
5. **跨语言驻留**：对比 PHP-FPM、JVM、.NET、Node 的代码缓存与堆管理，找出各自的残留盲区。

## 参考来源

1. [Linux man-pages memfd_create(2)](https://man7.org/linux/man-pages/man2/memfd_create.2.html)（访问于 2026-12-14）
2. [Linux man-pages mprotect(2)](https://man7.org/linux/man-pages/man2/mprotect.2.html)（访问于 2026-12-14）
3. [Linux man-pages proc(5)](https://man7.org/linux/man-pages/man5/proc.5.html)（访问于 2026-12-14）
4. [Linux Kernel Documentation Memory Management Concepts](https://www.kernel.org/doc/html/latest/admin-guide/mm/concepts.html)（访问于 2026-12-14）
5. [MITRE ATT&CK T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)（访问于 2026-12-14）
6. [MITRE ATT&CK T1070.004 File Deletion](https://attack.mitre.org/techniques/T1070/004/)（访问于 2026-12-14）
7. [Volatility 3 官方仓库](https://github.com/volatilityfoundation/volatility3)（访问于 2026-12-14）
8. [Microsoft Sysinternals ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump)（访问于 2026-12-14）
