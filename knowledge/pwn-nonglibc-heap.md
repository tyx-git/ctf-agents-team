---
title: CTF Pwn - 非 glibc 堆与语言运行时堆
categories: ["pwn"]
topics:
  - musl mallocng
  - uclibc-ng
  - jemalloc
  - tcmalloc
  - Go heap
  - allocator internals
  - heap exploitation
signals:
  - musl
  - mallocng
  - uclibc
  - jemalloc
  - tcmalloc
  - go binary
  - ld-musl
  - tcache
  - meta
  - group
load_when: 题目使用 Alpine/musl、静态 Go/Rust 程序或非 glibc 分配器，常见 tcache 技巧失效，需要按对应分配器的结构与元数据重新构造利用。
---

# CTF Pwn - 非 glibc 堆与语言运行时堆

> **适用版本**: musl 1.1.24–1.2.5 (mallocng), uclibc-ng 1.0.x, jemalloc 5.x, tcmalloc (gperftools 2.9+/Google), Go 1.18–1.23
> **最后更新**: 2026-11-28
> **覆盖**: musl mallocng 元数据与利用、uclibc-ng、jemalloc/tcmalloc 结构、Go heap 与 GC 交互、变体识别与工具链
> **参考**: musl 源码、jemalloc/tcmalloc 文档、Go runtime 源码、ctf-wiki 堆专题、glibc MallocInternals

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [如何识别分配器](#如何识别分配器)
  - [musl mallocng 布局](#musl-mallocng-布局)
  - [musl 利用原语](#musl-利用原语)
  - [uclibc-ng](#uclibc-ng)
  - [jemalloc 与 tcmalloc](#jemalloc-与-tcmalloc)
  - [Go heap 与 GC](#go-heap-与-gc)
  - [跨分配器通用技巧](#跨分配器通用技巧)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

非 glibc 堆题的第一步不是堆风水，而是确认“这是哪个分配器”。默认用 glibc 的 `tcache`/`unsorted bin` 套路去打 musl 或 Go 程序，通常会得到 SIGSEGV 或 `free(): invalid pointer`，误以为是“堆风水不稳”。

五分钟内做完：

1. `ldd ./chall` 看动态链接器：`ld-musl-x86_64.so.1` 即 musl；静态链接用 `file` 看是否 Go/Rust。
2. `strings -a ./chall | grep -Ei "musl|mallocng|jemalloc|tcmalloc|go1\."`。
3. 看典型符号：musl 无 `__libc_malloc` 但有 `malloc`/`free` 直接实现；Go 有 `runtime.mallocgc`、`runtime.mheap`。
4. 看崩溃信息：jemalloc 的 `junk`/`redzone`、tcmalloc 的 `Memory corruption`、Go 的 `fatal error: runtime: out of memory`。
5. 判断是否静态：静态 Go 程序没有 libc，`system("/bin/sh")` 不可用，需要 ROP 或 `execve`。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `ld-musl-x86_64.so.1` | musl，mallocng | 读 meta/group 结构 |
| 程序静态且含 `runtime.mallocgc` | Go | 找 Go 堆对象与 GC 布局 |
| `strings` 有 `tcache` 字样但行为异常 | 可能是 glibc 旧版或包装 | 核对 libc 版本 |
| 分配 16 字节却按 0x20 对齐 | musl 的 group 粒度 | 按 group 计算偏移 |
| free 后内存被清零/写模式 | jemalloc/tcmalloc 调试选项 | 关掉或适配 |
| 无 `malloc` 符号但能分配 | Rust/Go 自带分配器 | 走语言运行时路线 |
| 崩溃在 `__libc_free` 之外 | 非 glibc | 换分配器模型 |
| 有 `-tags`/`buildid` Go 特征 | Go 二进制 | 用 Go 逆向工具 |

## 核心知识点

### 如何识别分配器

三件事交叉验证：动态链接器、字符串、崩溃栈。

```bash
ldd ./chall
readelf -d ./chall | grep NEEDED
strings -a ./chall | grep -E "musl|GLIBC|jemalloc|tcmalloc|go1\.[0-9]+"
```

musl 的 `malloc` 实现直接编译进 libc，符号表里没有 glibc 那套 `__libc_malloc`/`__malloc_hook`；Go 程序的符号表通常保留（除非 `-ldflags "-s -w"`），`runtime.mallocgc`、`runtime.gcBgMarkWorker` 是明显特征；Rust 默认用系统分配器（glibc/musl），开启 `mimalloc`/`jemalloc` feature 时会打包对应库。

### musl mallocng 布局

mallocng（musl 1.2.0+）把堆切成 **group**，每个 group 管理多个 **slot**。关键结构（简化）：

```c
struct meta {
    struct meta *prev, *next;   // 链表
    struct group *mem;          // 所属 group
    int avail_mask, freed_mask;
    uint64_t last_idx;
    unsigned int sizeclass;
};

struct group {
    struct meta *meta;
    unsigned char active_idx;
    unsigned char storage[];    // 槽位起点
};
```

与 glibc 的差异：

- 没有 `chunk header` 紧邻用户数据；元数据在 group 的头部，用户指针指向 slot。
- 空闲 slot 通过 group 的位图（`avail_mask`/`freed_mask`）管理，不是链表指针。
- `free` 后相邻 slot 不合并（无 bin 概念），跨 group 复用靠 sizeclass。
- 没有 tcache，也没有 unsorted bin；`malloc_usable_size` 语义不同。

因此“覆写 fd 指针”在 mallocng 上无效。利用点转向：

1. **覆写 meta 的 group 指针**：让 free 把 slot 还到攻击者控制的 group；
2. **覆写 group 的 active_idx 或位图**：让下一个分配返回重叠 slot；
3. **越界写 slot 内容**：直接改相邻对象，跳过分配器；
4. **伪造 meta**：需要泄露 group 地址，且校验较少。

### musl 利用原语

实战里最稳的是“越界写 + 对象重叠”，而不是伪造分配器元数据。典型流程：

1. 用 UAF 或越界写改掉一个 slot 的内容（例如结构体的函数指针/长度）；
2. 用 `free` 把该 slot 标记为空闲，再 `malloc` 同 sizeclass 拿到同一地址；
3. 新对象的写入覆盖旧对象仍被引用的字段（UAF 写）。

如果必须打 meta：先泄露 group 地址（通过 `show` 或部分未初始化读），再把 meta 的 `mem` 指向可控内存；注意 musl 在 `free` 时会检查指针是否落在合法 group 范围内，越界指针会 abort。

### uclibc-ng

uclibc-ng 的堆接近老式 dlmalloc：chunk 头 + 双向链表 + `top` chunk。没有 tcache，fastbin 行为也不同。利用思路回到“unlink + 覆写 GOT”：

- 溢出 chunk header 的 size，制造重叠；
- 伪造 `fd`/`bk` 做 unlink（现代版本有 `corrupted double-linked list` 检查）；
- 覆写 `__malloc_hook` 不存在，改 GOT/`.fini_array`。

识别：`strings` 有 `uClibc`，或 `ldd` 显示 `ld-uClibc.so.0`。

### jemalloc 与 tcmalloc

**jemalloc**：按 size class 分 arena，每个 arena 有 bins（`tbins`/`sbins`）；chunk 元数据在 `extent` 中，用户区前有 redzone（调试构建）。特征：

- `MALLOC_CONF` 可开 `junk=true`（填充 0x5a）与 `redzone=true`；
- `free` 后指针写入 junk，UAF 读到固定模式；
- 大小类非线性，`malloc_usable_size` 返回 class 大小；
- 溢出常打到相邻 extent 的元数据或 redzone。

**tcmalloc**：线程缓存 + central free list + page heap；小对象按 8 字节对齐分级。特征：

- `MALLOCSTATS`、`TCMALLOC_*` 环境变量；
- 有 `sampling`，大分配走 page heap；
- 溢出利用多落在相邻对象，元数据攻击面小。

通用策略：这两种分配器下“分配器元数据攻击”收益低，优先做**对象内字段覆写**与**类型混淆**，把堆题打成逻辑题。

### Go heap 与 GC

Go 程序没有 libc 堆；对象由 `runtime.mallocgc` 分配，按 size class 落到 mspan。关键事实：

- 对象不连续，GC 会移动？——Go 的 GC 是**非移动**的（截止 1.23），但会扫描指针；
- 指针与标量由类型信息区分，伪造指针可能让 GC 崩溃；
- `string`/`slice` 是 `{ptr,len}`，溢出改 `len` 可读越界；
- 没有 `free` 菜单时，UAF 少见，更多是**越界读写 + 接口类型混淆**；
- 静态 Go 无 `system`，拿 shell 需 `execve` ROP 或调用 `os/exec`。

利用方向：改 slice/string 的 len 和 cap 做任意读写；改 interface 的 itab 指针做虚调用劫持；利用 `reflect`/`unsafe` 边界。Go 的 panic 信息会带 goroutine 栈，是很好的泄露源。

### 跨分配器通用技巧

- **先泄露再打**：任何分配器下，信息泄露都是第一步；没有 `show` 就用越界读、错误信息、未初始化内存。
- **对象重叠**：让两个逻辑对象指向同一块内存，一个写一个用。
- **size class 对齐**：算出请求大小对应的实际 class，确保两次分配落在同一 slot/page。
- **避免元数据校验**：优先改对象内容而不是 chunk header。
- **静态程序找 gadget**：无 libc 时 `ROPgadget --binary ./chall`，`execve` 系统调用号 59。

## 攻击链与解题流程

### Step 1：确认分配器与保护

```bash
checksec --file=./chall
ldd ./chall || true
strings -a ./chall | grep -E "musl|GLIBC|jemalloc|tcmalloc|go1\."
```

同时记录：静态/动态、PIE、NX、Canary、RELRO。静态 Go 程序通常 PIE + NX，无 Canary（Go 自己管理栈）。

### Step 2：定位分配点与对象大小

在 IDA/Ghidra 里找 `malloc`/`new`/`make` 调用，记录请求大小与返回指针存放位置。musl 下把请求大小映射到 sizeclass；Go 下找 `runtime.newobject`。

### Step 3：找越界或 UAF 点

菜单题常见：`edit` 不检查长度、`delete` 不置空、`show` 用旧指针。分配器只决定“怎么放大”，漏洞点仍在业务逻辑。

### Step 4：泄露地址

musl：泄露 group/meta 或 libc（`__libc_start_main` 返回地址）；Go：泄露堆指针或 `runtime.firstmoduledata`。静态程序泄露代码段基址即可算 gadget。

### Step 5：构造读写原语

- musl：重叠 slot + 对象字段覆写；
- jemalloc/tcmalloc：相邻对象覆写 + 类型混淆；
- Go：slice len 扩展 + interface 劫持。

### Step 6：控制流或命令执行

有 libc 走 `__free_hook`（≤2.33）/`exit_funcs`（2.34+）；musl 无 hook，改 GOT 或栈上返回地址；Go 用 ROP 调 `execve`，或改函数指针到 `system`（若动态链接）。

## 常见变体与绕过

- **musl 1.1.x**：老 malloc（类似 dlmalloc），有 bin 与 chunk header，反而更接近 glibc 老版本。
- **Alpine 容器**：musl + 静态 busybox，注意没有 `/bin/sh` 时的 `execve("/bin/sh")` 路径。
- **Rust 默认分配器**：仍是系统 malloc；开 `jemalloc` 时按 jemalloc 处理。
- **Go cgo**：混合 libc 堆与 Go 堆，两个世界都要看。
- **hardened_malloc**：GrapheneOS 的风格，隔离 size class，元数据攻击基本失效，转向逻辑漏洞。
- **scudo**：Android/LLVM 的分配器，有 checksum 与 quarantine，UAF 窗口被拉长。

## 工具与脚本模板

```bash
# 1. 分配器指纹
ldd ./chall; strings -a ./chall | grep -Ei "musl|jemalloc|tcmalloc|go1\."
readelf -s ./chall | grep -Ei "mallocgc|mallocng|tcache"

# 2. 动态观察分配
ltrace -e malloc+free ./chall
gdb -q ./chall -ex "b malloc" -ex "run"

# 3. Go 二进制信息
go version -m ./chall
strings -a ./chall | grep "go1\."
```

```python
# 4. musl sizeclass 速查（请求大小 -> 实际 slot 大小，近似）
def musl_class(n):
    # mallocng 的 sizeclass 表按 16 字节递增到 0x80，之后按 4 的幂分组
    if n <= 0x80:
        return (n + 15) // 16 * 16
    return 1 << (n - 1).bit_length()
for n in (0x10, 0x18, 0x20, 0x100):
    print(hex(n), '->', hex(musl_class(n)))
```

```c
/* 5. Go slice 越界读（题内原语示意） */
type fake struct {
    data *byte
    len  int
    cap  int
}
// 若能把 len 改大，即可读相邻内存
```

```bash
# 6. 静态 Go 程序的 ROP
ROPgadget --binary ./chall --only "pop|ret|syscall"
ropper --file ./chall --search "syscall"
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 用 tcache 技巧打 musl 崩溃 | mallocng 无 tcache | 改走 slot 重叠/对象覆写 |
| `free` 报 invalid pointer | 指针不在合法 group | 检查泄露的地址是否对齐 slot |
| Go 程序 `system` 不存在 | 静态链接无 libc | 用 `execve` ROP 或 `os/exec` |
| 覆写 Go 指针后 GC 崩溃 | GC 扫描到非法指针 | 改 slice len 而非裸指针 |
| jemalloc 下 UAF 读到 0x5a | junk 填充 | 关掉 junk 或按固定模式识别 |
| 分配大小对不上 | size class 粒度不同 | 用 `malloc_usable_size`/ltrace 校准 |
| 远程静态程序地址随机 | PIE + ASLR | 先泄露代码基址 |
| 本地 musl 版本与远程不同 | 1.1 vs 1.2 差异大 | 用题目镜像或匹配版本 |

验证：先确认分配器指纹，再用 `ltrace`/`gdb` 观察一次分配的实际大小，最后才写利用；每换一个分配器，原语要重新验证。

## 进阶方向

- musl mallocng 的 meta 伪造与 group 链表攻击（需要精确泄露）。
- Go runtime 的 `mspan`/`mcentral` 结构与 GC 触发时机。
- Rust `mimalloc` 的 free list 编码（类似 safe-linking）。
- hardened_malloc 的隔离模型与可绕过点。
- 跨语言 FFI 边界的堆对象生命周期错误。

## 参考来源

- [musl libc](https://musl.libc.org/) — 访问于 2026-11-28
- [musl mallocng 源码](https://git.musl-libc.org/cgit/musl/tree/src/malloc/mallocng) — 访问于 2026-11-28
- [jemalloc](https://github.com/jemalloc/jemalloc) — 访问于 2026-11-28
- [Google tcmalloc](https://github.com/google/tcmalloc) — 访问于 2026-11-28
- [Go runtime mheap.go](https://github.com/golang/go/blob/master/src/runtime/mheap.go) — 访问于 2026-11-28
- [ctf-wiki 堆专题](https://ctf-wiki.org/pwn/linux/user-mode/heap/mallocng/readme/) — 访问于 2026-11-28
- [glibc MallocInternals](https://sourceware.org/glibc/wiki/MallocInternals) — 访问于 2026-11-28
- [CTF-pwn-tips](https://github.com/Naetw/CTF-pwn-tips) — 访问于 2026-11-28
