---
title: "CTF Pwn - uClibc/musl 堆与 glibc 差异"
categories: ["pwn"]
topics:
  - "uClibc-ng dlmalloc 的 chunk 与 bin 组织"
  - "musl 1.1 chunk/64 bin 与 1.2 mallocng meta/group"
  - "无 tcache 下的 double free 与 bin 利用路径"
  - "hook 缺失后的替代目标（atexit/GOT/FILE）"
  - "交叉编译、qemu-user 与 gdb-multiarch 调试"
  - "无符号 libc 的结构偏移手工计算"
signals:
  - "readelf -l 无 INTERP，或解释器为 /lib/ld-uClibc.so.0、/lib/ld-musl-mipsel.so.1"
  - "strings libc.so.0 命中 uClibc-ng 1.0.x；或 ./libc.so 直接打印 musl libc 版本横幅"
  - "nm -D libc 无 __free_hook/__malloc_hook/tcache_perthread_struct，readelf -V 无 GLIBC_2.x 版本节点"
  - "符号中出现 __uClibc_main/__uClibc_start_main，而不是 __libc_start_main@GLIBC_2.x"
  - "free 后 chunk 头的 size 低 2 位为 PINUSE/CINUSE，而非 glibc 的 3 位标志"
  - "free 后用户数据原样保留、没有任何 fd/bk 指针写入（musl 1.2 mallocng）"
  - "checksec 输出 Canary: false / NX: true / PIE: false 的 32 位 MIPS 或 ARM 静态程序"
  - "固件根目录存在 /lib/libc.so.0、/etc/init.d/rcS，file 显示 ELF 32-bit LSB, MIPS/ARM"
load_when: "目标为 uClibc-ng 或 musl 的静态/半静态二进制，出现上述信号、需要判断堆结构与利用路线时加载本文"
---

# CTF Pwn - uClibc/musl 堆与 glibc 差异

> **适用版本**：uClibc-ng 1.0.x（dlmalloc 2.8.x 派生，典型 32 位 MIPS/ARM 固件）；musl 1.1.x（`struct chunk` + 64 bin）与 1.2.x（mallocng）；对照 glibc 2.23–2.41
> **最后更新**：2026-12-13
> **覆盖**：uClibc-ng 堆结构、musl 1.1/1.2 两代 allocator、无 tcache 的利用路径、hook 缺失后的替代目标、qemu/gdb 调试、无符号 libc 偏移手算
> **参考**：uClibc-ng 手册、musl 源码树、dlmalloc 文档、QEMU 用户态文档、how2heap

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

### 判读：看到 X 说明 Y

- **看到 `readelf -l` 没有 `INTERP` 段**：说明是静态链接；此时 libc 的堆代码被整体编进程序，`ldd` 无效，`main_arena` 这类 glibc 符号一律不存在。
- **看到解释器 `/lib/ld-uClibc.so.0`**：说明是 uClibc（多半是 uClibc-ng），堆实现是 dlmalloc 系，没有 tcache，也没有 unsorted bin。
- **看到解释器 `/lib/ld-musl-mipsel.so.1` 或 `-musl-` 路径**：说明是 musl，先按版本分叉：1.1.x 是 `struct chunk` + 64 bin，1.2.x 是 mallocng 的 meta/group。
- **看到 `strings` 命中 `uClibc-ng 1.0.` 或 `GLIBC_2.` 版本节点**：前者是 dlmalloc，后者的 `readelf -V` 会列出 `.gnu.version` 需求，musl 两者都没有。
- **看到 `__uClibc_main`**：说明入口是 uClibc 的启动例程，`__libc_start_main` 的 glibc 参数布局不适用，打 `__libc_start_main` 返回值做 FSOP 的思路作废。
- **看到 `free` 后 chunk 里 `fd/bk` 指向 libc 数据段地址**：说明有 bin 链表，且能泄 libc；uClibc 的 smallbin `fd/bk` 指向 `mstate` 的 bin 头，musl 1.1 指向 `mal.bins[i]`。
- **看到 `free` 后用户数据一字未改**：说明是 musl 1.2 mallocng，chunk 内不存链表指针，任何"unlink 攻击 / unsorted leak"的脚本都不适用。
- **看到 `size` 字段低 2 位而非低 3 位**：说明是 dlmalloc（uClibc），`chunksize = head & ~3`；glibc 是 `& ~7`。
- **看到 32 位 MIPS 的 `$a0/$v0` 传参、`jal` 调用**：说明栈上返回地址在 `$ra`，gadget 末尾要留延迟槽，堆利用同样受延迟槽影响（跳转指令的下一条会执行）。
- **看到 `checksec` 显示 `Canary: false, NX: true, PIE: false`**：典型路由/摄像头固件特征；无 PIE 时 GOT 与全局变量地址固定，堆溢出可以直接覆盖函数指针，不需要先 leak。

### 决策：看到 X → 下一步

- 看到静态链接且 `strings` 无版本串 → 下一步：`readelf -s` 查 `__uClibc_main` 与 `__libc_start_main` 是否导出，两个都没有就按 mallocng 的行为特征（`p-4` 4 字节 header）反推。
- 看到 uClibc → 下一步：`nm`/`objdump` 找 `mstate` 的 `MAGIC 0x55555555`，确认 smallbin 阈值（32 位 512 字节），据此决定用 smallbin 伪造还是 treebin 伪造。
- 看到 musl 1.1 → 下一步：把 64 个 bin 的边界打印出来（`bin_index` 分组），确认目标 size 落在哪个 bin，再决定 double-free 自环还是相邻合并。
- 看到 musl 1.2 → 下一步：在 `malloc` 返回处 `x/4bx $v0-4` 读 slot header，确认编码方式，再找 4 字节越界写或组回收。
- 看到 `__free_hook` 缺失 → 下一步：列出可写函数指针表：`atexit` 链（uClibc `__exit_funcs`、musl `struct func_node` 链）、`.got`、stdio 的 `FILE` 回调。
- 看到二进制无 PIE 且 GOT 可写（Partial RELRO）→ 下一步：直接以 GOT 覆盖为目标，把 leak 需求降级为"只要堆地址"。
- 看到题目给了 `/proc/self/maps` 或任意读 → 下一步：先取 libc 基址，再算 `mstate`/`meta`/`atexit` 的绝对地址，避免盲打。
- 看到 `file` 说是 64 位 → 下一步：重新核对 chunk 头长度（16 字节）与 `MALLOC_ALIGNMENT`（16），32 位的脚本不能直接改寄存器名复用。

### 补测清单（按序执行，命中即止）

1. `file ./chal; readelf -h ./chal | head -20`：确认位数、架构、是否 static。
2. `readelf -l ./chal | grep -i interp` 与 `strings -a ./chal | grep -iE 'uclibc|musl|glibc'`：确定运行时。
3. `./libc.so`（musl 的 `libc.so` 可直接执行）或 `strings -a libc.so.0 | grep -i 'uClibc-ng'`：确定版本。
4. `readelf -sW libc.so.0 | grep -iE '__uClibc_main|__libc_start_main|__free_hook|tcache'`：确定 hook 与 tcache 是否存在。
5. `nm -D ./chal | head`：有动态符号说明不是全静态；随后 `readelf -r ./chal` 看 GOT 是否可写。
6. `aarch64-linux-gnu-objdump` 或 `mips-linux-gnu-objdump -d libc.so.0 | grep -A30 '<malloc>'`：最后手段，直接从反汇编认 allocator。

## 核心知识点

### uClibc-ng：dlmalloc 的 chunk 与 bin

- uClibc-ng 的 `malloc.c` 是 dlmalloc 2.8.x 派生，结构体保留 `struct malloc_chunk`、`struct malloc_tree_chunk`、`struct malloc_state` 三段。
- 32 位下 chunk 头 8 字节（`prev_size` + `size`），64 位下头 16 字节；用户指针 = chunk 起始 + 头长度，`fd` 就落在用户区最前 4/8 字节。
- `size` 低 2 位是标志：`PINUSE_BIT = 1`（前一块在用）、`CINUSE_BIT = 2`（自身在用），`chunksize(p) = p->head & ~3`；glibc 是 3 位（多 `IS_MMAPPED`/`NON_MAIN_ARENA`），这是肉眼区分两者最快的方法。
- 整块尺寸 ≤512（32 位）/≤1024（64 位）进 `smallbins[]`（`NSMALLBINS = 64`，粒度等于 `MALLOC_ALIGNMENT`）；更大的进 `treebins[]`，是一棵按 size 排序的二叉树。
- **没有 unsorted bin、没有 tcache、没有 fastbin**：`free()` 当场做前向/后向合并，再插入 smallbin/treebin 或并入 top，所谓"unsorted leak"在 uClibc 上根本不存在。
- `smallmap`/`treemap` 是位图，标记某个 bin 非空；`malloc` 先查 smallmap、再查 treemap，最后从 `dv`（designated victim）或 top 切。
- `top` 是 wilderness chunk；`systrim`/`malloc_trim` 会把 top 还给内核，同一进程的堆地址可能不单调——这解释了固件题里连续分配偶尔"跳地址"。
- `mstate` 是全局单例（`malloc.c` 里的 static 变量），多线程共用一把 `__malloc_lock`，没有 per-thread arena，也没有 `NON_MAIN_ARENA` 位可打。
- `MAGIC` 是 `0x55555555`，写在 mstate 里供 `ok_magic()` 自检；strip 掉符号的 libc 可以靠扫描这个常量定位 mstate。
- 量产 libc 一般不启用 dlmalloc 的 `DEBUG`/`FOOTERS` 自检，坏链往往在下一次 `malloc` 才炸；buildroot 自编译版可能不同，必须以目标 libc 实测。
- 32 位下所有 chunk 尺寸 8 字节对齐（`MALLOC_ALIGNMENT = 2 * sizeof(void*)`），与 glibc 32 位的 16 字节对齐不同。

| 场景 | 判据 | 动作 |
|---|---|---|
| 判断 allocator 家族 | `size & 3` 而非 `size & 7`，且无 unsorted | 按 dlmalloc 的 smallbin/treebin 建模 |
| 判断静态/动态 | `readelf -l` 有无 INTERP | 静态则 libc 符号靠扫描，动态则 `-L rootfs` |
| 判断能否泄 libc | 被 free 的 chunk 前 8 字节指向 libc 区间 | 是则用该指针当 leak 源 |
| 判断是否被 trim | 连续两次 malloc 地址差 > 请求量 | 抬大请求或先占 guard 阻止合并 |

```gdb
# qemu + gdb-multiarch 中定位 uClibc 的 mstate
set architecture mips
set endian little
target remote :1234
set sysroot ./rootfs
info proc mappings          # 先拿 libc 的映射区间
find 0x3f000000, 0x3f300000, 0x55555555
# 命中处往前是 release_checks/trim_check，往后就是 smallbins 数组
x/24wx 0x3f0f1230
```

### musl 1.1.x：chunk 与 64 个 bin

- `struct chunk { size_t psize, csize; struct chunk *next, *prev; }`；最小 chunk 是 4 个 `size_t`（`SIZE_ALIGN`），32 位 16 字节、64 位 32 字节。
- 全局状态是 `mal`：一个 64 位 `binmap` 位图 + `struct bin bins[64]`，每个 bin 是 `head/tail` 双向链；没有 tree bin，也没有按 size 排序的 nextsize 链。
- `bin_index()` 用整数除法加浮点位运算做对数分组：请求越大，一个 bin 覆盖的尺寸区间越宽，"差几十字节就换 bin"的现象比 glibc 更粗。
- `free()` 用 `psize`/`csize` 与前后邻居合并，合并后写回 `next->prev` 与 `prev->next`；一致性断言失败走 `a_crash()`（直接 SIGILL/SIGSEGV），没有 glibc `unlink` 的 `fd->bk == p` 回指校验。
- 堆由 `brk` 扩展的单一 region 提供（`__expand_heap()`），没有 top chunk 结构体；大请求走 `mmap` 单独管理，不与主堆相邻。
- 从未有过 tcache / `__free_hook` / `__malloc_hook`；`__libc_malloc` 就是 `malloc` 本体，不存在"钩子上一层"的绕法。
- 没有 `_IO_2_1_stdout_`、`_IO_list_all` 这类符号：musl 的 stdio 用 `__stdout_used`/`__stdin_used` 等 `FILE *` 链，FSOP 要按 `struct _IO_FILE` 的 `read/write/seek/close` 函数指针重写。
- `malloc_usable_size()` 返回整块可用空间，数值不能拿 glibc 的 `request2size` 公式互推。
- 同一指针连续 `free` 不做 tcache 式检测，但 bin 链会自环：表现为下一次同尺寸 `malloc` 返回同一地址——这是最稳的 double-free 判据。

```c
/* musl 1.1 src/malloc/malloc.c 的 bin 分组（节选，偏移以目标版本源码为准） */
static int bin_index(size_t x)
{
    x = x / SIZE_ALIGN - 1;
    if (x <= 32) return x;
    if (x > 0x1c00) return 63;
    return ((union { float f; uint32_t i; }){x}.i >> 12) - 0x3f0;
}
```

### musl 1.2.x：mallocng 的 meta / group / slot

- allocator 换成 mallocng：`struct meta`（每组 64 个 slot 的元数据，含 `avail` 位图、`sizeclass`、`freeable`）+ `struct group`（`meta` 指针、`active_idx`、`storage[]`）。
- 每个 slot 前面有 4 字节 header，`free()` 靠它反查所属 `meta`；具体编码（偏移还是索引）随 1.2.x 小版本变化，必须在目标 libc 的 `get_meta`/`free` 反汇编里确认。
- 空闲位图是 `meta->avail`（64 位，1 表示可分配），配 `meta->seq`/`freeable` 决定整组何时回收；没有 chunk 内链表，也没有"摘链"这一步。
- 组按 size class 划分，同类请求在组内 slot 间轮转；跨 class 不共享组，所以堆喷要按 class 精确铺。
- **free 后用户数据保留原样**（除 4 字节 header），因此 unsorted/largebin 那套"free 后读 fd 泄 libc"在 1.2 上直接失效。
- 可利用面转向三类：4 字节 slot header 越界写把某 slot 指向别组 storage（跨组类型混淆）、整组回收后的悬垂指针、`meta->avail` 位图被改写后重复分配。
- `free()` 会先用 `p-4` 找 meta，再做 `active_idx` 与位图断言；header 被写坏通常触发 `free(): invalid pointer` 类 abort，而不是静默成功。
- 1.2.x 各小版本有多次加固提交，遇到 1.2.4 之后的固件先假定存在 meta 校验，不要照搬 1.2.0 的偏移。

| 运行时 | 头部特征 | bin 组织 | 可复用原语 | 常见目标 |
|---|---|---|---|---|
| uClibc-ng | `prev_size/size`，低 2 位标志 | smallbin + treebin | bin 链伪造、treebin 排序写 | `mstate`、GOT、atexit |
| musl 1.1 | `psize/csize` + `next/prev` | 64 个双向链 bin | 自环 double-free、相邻合并 | `mal.bins`、atexit、GOT |
| musl 1.2 | 4 字节 slot header | 组内 64 slot + 位图 | header 越界、组回收 UAF | `meta` 区、stdio `FILE` |

### 无 tcache 时的利用路径

- 没有 tcache 就没有"7 个上限 + 单链表 LIFO"的稳定 double-free；收益变成"bin 自环 → 连续两次 malloc 拿到同一地址"，判据是同地址第二次返回。
- free 立即合并，所以溢出改 `size` 时首选清 `CINUSE`，让下一次 free 认为前块空闲，在合并时把可控指针写进 bin 链。
- uClibc 的大 chunk 在 treebin 里按 size 排序，摘链前会做 `fd->bk == p && bk->fd == p` 之类的自洽检查（dlmalloc 的 `unlink` 默认实现），伪造时两个指针必须互相指回。
- musl 1.1 摘链只做 `next->prev = prev; prev->next = next`，没有回指校验，任意写更直接，但目标必须可写，否则写回瞬间崩。
- 目标函数指针优先级：uClibc 打 `atexit` 链（`__exit_funcs`）→ `.got`（静态无 RELRO）→ `FILE` 的 `__gcs/__pcs/__fcs` 回调；musl 打 `atexit` 的 `struct func_node` 链 → stdio 的 `FILE *` 链。
- 更硬的目标是把 `mstate` 本身当靶子：改 `smallbins[i]` 的头指针，让下一次同尺寸 `malloc` 返回任意地址（等价 glibc 的 tcache poisoning，但没有 safe-linking）。
- 静态无 PIE 时 GOT 与全局变量地址固定，堆溢出可以直接覆盖函数指针，leak 需求降到"只要堆地址"。
- 有任意读时先取 libc base，再决定打 `mstate` 还是 `atexit`；两个目标都要先确认写原语能落到 4 字节对齐地址。

```python
from pwn import *
context.update(arch='mips', os='linux', endian='little', log_level='info')
io = process(['qemu-mipsel', '-L', './rootfs', './chal'])

def heap_word(addr):          # 本地进程用 /proc/pid/mem 读堆
    return u32(io.readmem(addr, 4))

def chunk_size(chunk):        # chunk = prev_size 起始地址；低 2 位是 PINUSE/CINUSE
    return heap_word(chunk + 4) & ~3
```

### 交叉编译与 qemu/gdb 调试

- uClibc 目标用 buildroot 选 `mipsel`/`arm` + `uclibc-ng`，一次拿到 toolchain 与 rootfs，`-static` 编出的 libc 行为与题目同构。
- musl 目标用 `musl-cross-make`，`make install` 后得到 `mipsel-linux-musl-gcc`；1.1 与 1.2 行为不同，编译前先定版本。
- `qemu-mipsel -L ./rootfs ./chal` 的 `-L` 是 sysroot 前缀；缺了它动态程序会报 `Could not open '/lib/ld-uClibc.so.0'`。
- `-g 1234` 让 qemu 在 1234 端口等 gdb；`-strace` 打印 syscall，可确认 `brk`/`mmap` 行为；`-d in_asm,cpu -D qemu.log` 生成指令级日志。
- `gdb-multiarch` 连上后先 `set architecture mips`、`set endian little`，再 `target remote :1234`；`set sysroot ./rootfs` 让 libc 符号对上。
- qemu-user 的 ASLR 由宿主内核决定，`set disable-randomization on` 不生效；固定基址的做法是读 `info proc mappings` 后按运行时基址动态计算。
- 无符号 libc 的符号恢复：用 buildroot 重建同版本 uClibc-ng 并加 `-g`，再 `add-symbol-file libc.so.0 <运行时 .text 基址>`，基址从 `info proc mappings` 取。
- 也可以 `objdump -d libc.so.0` 找 `malloc` 入口：特征是从 `__malloc_lock` 起的 `jal` 序列，或搜内部错误串定位邻近函数。
- 32 位程序里 `p $sp` 是 32 位值，`x/8wx` 与 `x/8gx` 混用会读错宽度，一律用 `w`/`h`/`b`。

```gdb
set pagination off
set architecture mips
set endian little
file ./chal
target remote :1234
set sysroot ./rootfs
break *0x3f0a1234          # 文件偏移 + load base，先用 info proc mappings 取基址
commands
  silent
  printf "a0=%#x a1=%#x\n", $a0, $a1
  continue
end
```

### 无符号 libc 的结构偏移手算

- 32 位 uClibc 的 `struct malloc_chunk` 只有 4 个字段（`prev_size`、`size`、`fd`、`bk`），用户数据从 +8 开始，`fd` 就在用户区最前 4 字节。
- `struct malloc_tree_chunk` 多 `child[2]`、`parent`、`index`，32 位下总长 32 字节；写 fake treebin 必须填全，否则排序遍历会崩。
- `malloc_state` 字段顺序固定：`smallmap`、`treemap`、`dvsize`、`topsize`、`least_addr`、`dv`、`top`、`trim_check`、`release_checks`、`magic`……32 位下 `magic` 在 0x24（9 个 4 字节字段之后），写成别的值会直接进 `ok_magic` 失败分支。
- 64 位 uClibc（少见）所有字段 8 字节，`magic` 在 0x48；不要拿 32 位的 0x24 复用。
- 有 debug info 时用 `pahole -C malloc_state libc.so.0`；没有就把头文件里的结构体复制到一个 host 程序，用 `offsetof` 打印，比凭空数快且不出错。
- 无 PIE 静态程序里 `readelf -l` 对齐后文件偏移 = 虚拟地址，`strings -t x` 给出的偏移可以直接当地址用。
- 有 PIE 时先 `info proc mappings` 拿 load base，再加 `readelf -S` 的 `.text`/`.data` 偏移。
- glibc 的 `main_arena + 96` 在 uClibc/musl 上不存在，别把 glibc 题解里的偏移抄过来。

| 需求 | 命令 | 产物 |
|---|---|---|
| 结构体字段偏移 | `pahole -C malloc_state` 或 `offsetof` 小程序 | 各字段 32/64 位偏移 |
| mstate 运行时地址 | gdb `find ... 0x55555555` | mstate 基址 |
| 文件偏移→虚拟地址 | `readelf -l` 段表对齐计算 | 静态程序地址 |
| 无符号函数定位 | `objdump -d` + 特征串交叉引用 | `malloc`/`free` 地址 |

## 攻击链与解题流程

### Step 1：钉死运行时并搭出本地复现

**目的**：确定是 uClibc-ng、musl 1.1 还是 musl 1.2，避免用 glibc 的假设跑一天。
**命令**：`file ./chal; readelf -h ./chal | head -20; readelf -l ./chal | grep -i interp; strings -a ./chal | grep -iE 'uclibc|musl|glibc'; ./libc.so`
**失败分支**：静态且无任何版本串 → 查 `readelf -s libc | grep -iE '__uClibc_main|__libc_start_main'`；两者都无则按 mallocng 行为验证（`p-4` 4 字节 header、free 后数据不变），仍无法判定就把 libc 丢进 Ghidra 搜 `avail`/`sizeclass` 常量。

### Step 2：起 qemu 并在 allocator 上下断

**目的**：拿到 chunk 头、`mstate`/`meta` 的运行时地址，确认自己建的模型与实测一致。
**命令**：`qemu-mipsel -L ./rootfs -g 1234 ./chal`，另开 `gdb-multiarch -q -ex 'set architecture mips' -ex 'target remote :1234'`，然后 `b malloc`、`finish`、`p/x $v0`、`x/8wx $v0-8`。
**失败分支**：断点不命中（符号被 strip）→ 用 Step 1 的 `find` 搜 `MAGIC 0x55555555` 定位 mstate，或在 `brk` syscall 返回后跟踪新的堆基址，从堆基址反推 chunk。

### Step 3：定位原语并量测 chunk 布局

**目的**：确定越界/溢出能改到哪个字段、目标 chunk 的 `size` 偏移是多少，以及合并是否会打乱布局。
**命令**：`pwn cyclic 200` 喂入后看 `$ra`/`$pc`；在 gdb 里 `x/40wx <heap_base>` 手工对照 `prev_size/size/fd/bk`；用 `p/x *(unsigned int*)(<chunk>+4)` 验证 size 位。
**失败分支**：偏移不稳定 → 检查是否被 `systrim` 合并；把请求抬到不被 trim 的区间，或先分配 guard chunk 阻止 top 合并，再重测。

### Step 4：构造 leak

**目的**：拿到 libc base 或 heap base，为覆盖函数指针做准备。
**命令**：uClibc/musl 1.1 找被 free 的 chunk，`x/8wx <chunk>` 读 `fd`（指向 bin 头，落在 libc 数据段）；用 printf/puts 把它打出来，减去本地同版本 `mstate`/`mal` 的偏移。
**失败分支**：指针被 `\x00` 截断 → 改部分覆盖或先泄 heap 再算；musl 1.2 没有 fd → 转找未初始化栈/堆泄露，或利用越界读读相邻 slot。

### Step 5：写目标并触发

**目的**：把控制流或任意写落到可用钩子上，拿 shell。
**命令**：按优先级覆盖 `atexit` 链（`__exit_funcs`/`struct func_node`）、`.got`（`readelf -r ./chal` 列出可写项）、stdio `FILE` 回调；gdb 在目标函数下断，确认退出路径会调用它。
**失败分支**：目标不存在或被 strip（1.2 无钩子）→ 改打 `mstate->smallbins[i]` 造任意 chunk，用返回的 chunk 覆盖相邻函数指针；仍不行则回退到可写返回地址（栈可执行时）或伪造 stdio 链。

## 常见变体与绕过

- **smallbin 伪造（uClibc）**：把 `mstate->smallbins[i]` 的 `fd/bk` 指向 `target-8`，下一次同尺寸 `malloc` 直接返回目标；判据是返回指针恰好等于 `target`，且 `x/4wx target-8` 出现自指。
- **treebin 排序写（uClibc）**：伪造 `malloc_tree_chunk` 参与排序，靠 `child[2]`/`parent` 的写回落到目标；判据是崩溃点在 `insert_large_chunk` 一类函数而不是 `malloc` 入口。
- **bin 自环 double-free（musl 1.1）**：连续 free 同一 chunk 后两次 `malloc` 返回同一地址；判据是两次返回值相等且第一次写入的数据被第二次读到。
- **相邻合并溢出（musl 1.1）**：改下一块 `psize` 让 `free` 向前合并，把可控指针写进 bin；判据是 `free` 后 bin 头部的 `next` 指向攻击者可控地址。
- **4 字节 header 越界（musl 1.2）**：off-by-one/off-by-four 改邻居 slot header，让 `free` 反查到别的 `meta`；判据是 `free(): invalid pointer` abort 出现在非预期地址。
- **组整体回收 UAF（musl 1.2）**：把某 class 的组全部 free 触发回收，再分配同 class 拿到重叠组；判据是同地址被两次 `malloc` 返回且内容不同。
- **GOT 覆盖（无 PIE）**：堆溢出直接写 `strlen`/`free` 的 GOT 项；判据是 `readelf -r` 显示该项可写（Partial RELRO）。
- **atexit 链伪造**：把退出处理器的函数指针换成 `system`/gadget，正常 `exit()` 触发；判据是程序在退出时才崩/起 shell，而不是在 free 处。
- **stdio FILE 回调**：改 `struct __STDIO_FILE_STRUCT` 的 `__gcs/__pcs/__fcs`（uClibc）或 `FILE.read/write/close`（musl），用 `fflush`/`fclose` 触发；判据是崩溃点在 `fflush` 内部，偏移需按目标 libc 校准。
- **mmap 大块隔离**：超过阈值的大请求走 `mmap`，与主堆不相邻；判据是 `info proc mappings` 里出现独立匿名段、free 后整段消失。

## 工具与脚本模板

- `file`：判定架构/位数/静态；`file -k` 可对固件里的裸 ELF 给出提示。
- `readelf -h/-l/-S/-s/-V/-r`：分别看架构、段、节、符号、版本节点、重定位；`-V` 为空是 musl/uClibc 的强判据。
- `nm -D libc.so.0`：看导出符号，`__uClibc_main` 出现即 uClibc。
- `strings -a -t x libc.so.0 | grep -iE 'uclibc|musl|malloc'`：版本串与内部错误串，`-t x` 给出文件偏移。
- `objdump -d --start-address=... --stop-address=...`：无符号时按特征串交叉引用定位 `malloc`/`free`。
- `pahole -C malloc_state libc.so.0`：有 debug info 时直接打印字段偏移。
- `qemu-mipsel/qemu-arm -L rootfs -g PORT -strace`：用户态运行 + gdb 端口 + syscall 追踪。
- `gdb-multiarch`：跨架构调试，配合 `set architecture`/`set endian`/`set sysroot`。
- `pwninit`：自动 patch 解释器与 rpath（动态题）；静态题无需。
- `patchelf --set-interpreter`：换成本地同版本 ld.so，保证堆行为一致。
- `buildroot`：重建同版本 uClibc-ng + rootfs，用于符号恢复与行为对照。
- `musl-cross-make`：快速得到 musl 1.1/1.2 两套 toolchain 做差分实验。
- `pwntools`：`ELF`、`process`、`readmem`、`cyclic`，本地 qemu 交互脚本化。
- `ropper`/`ROPgadget`：MIPS/ARM 的 gadget 搜索，注意延迟槽。

```python
#!/usr/bin/env python3
# 依赖：pwntools、qemu-user、gdb-multiarch
from pwn import *
context.update(arch='mips', os='linux', endian='little', log_level='debug')

ROOTFS = './rootfs'
BIN = './chal'

def start():
    return process(['qemu-mipsel', '-L', ROOTFS, '-g', '1234', BIN])

io = start()
# 本地调试：另开终端执行
#   gdb-multiarch -q ./chal -ex 'set architecture mips' \
#     -ex 'set endian little' -ex 'target remote :1234' -ex 'set sysroot ./rootfs'
io.recvuntil(b'> ')
payload = b'A' * 0x28 + p32(0xdeadbeef)   # 偏移先用 cyclic 标定
io.send(payload)
io.interactive()
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 按 glibc 公式算出的 chunk size 总差 8/16 字节 | uClibc 的 `size` 只占低 2 位标志，且 32 位按 8 字节对齐 | 用 `chunksize = head & ~3`，并按 8 字节粒度重算 |
| `__free_hook` 偏移找不到符号 | uClibc/musl 从来没有这个钩子 | 改打 atexit 链、GOT 或 stdio FILE 回调 |
| qemu 报 `Could not open '/lib/ld-uClibc.so.0'` | 没带 `-L rootfs` 或 rootfs 内 ld 路径不对 | 补 `-L`，或把 libc 与 ld 平铺到同目录后 `-L .` |
| musl 1.1 上 free 直接 SIGILL | 触发了 `a_crash()` 的 `psize/csize` 一致性断言 | 回查被改的 `psize`，先恢复相邻块的尺寸字段 |
| musl 1.2 上脚本读 `fd` 全是 0 | mallocng 不在 chunk 内写链表指针 | 放弃 unsorted leak，改 4 字节 header 或未初始化泄露 |
| 把 `0x55555555` 当成堆指针 | 它是 `mstate` 的 `MAGIC` 自检值 | 只把命中处当 mstate 基址锚点，不当数据 |
| gdb 打印的地址和脚本不一致 | qemu-user 下 ASLR 由宿主决定，重开就变 | 每次运行都读 `info proc mappings` 动态算 |
| 32 位程序用 `x/8gx` 看成对 8 字节 | 32 位下 `g` 会按 8 字节合并，读错字段 | 统一用 `x/8wx` 或 `x/16bx` |

- **验证：** 只有在 gdb 里看到被 free 的 chunk 前 4/8 字节等于 bin 头地址，才算"确实存在可泄的 bin 链"。
- **验证：** 只有在两次同尺寸 `malloc` 返回同一地址、且第二次写入能被第一次读到，才算 double-free 原语成立。
- **验证：** 只有覆盖目标后崩溃点落在目标函数（而不是 `free`/`malloc` 内部），才算地址算对。
- **验证：** 只有 `info proc mappings` 中目标页权限为 `rw-`，才算该地址可写。
- **验证：** 只有在本地同版本 libc 上复现一次成功，才把偏移用到远程；远程 libc 不同则重来。
- **验证：** 只有 `readelf -s libc | grep 目标符号` 有输出，才算该 hook 存在，不能凭版本号猜。

## 进阶方向

- 用 buildroot 重建题目同版本 uClibc-ng 并加 `-g`，把 `add-symbol-file` 流程固化成脚本，解决 90% 的无符号调试。
- 写一个 mallocng meta/slot 扫描器：给定堆区间，枚举 `meta` 与 `avail` 位图，输出每个 slot 的归属，用于验证越界写落点。
- 对比 musl 1.1.24 与 1.2.3 的 `free` 路径差异，量化"哪些断言在哪个版本出现"，形成版本判据表。
- 研究 dlmalloc 的 treebin 排序在 32 位下的可利用性：构造能通过 `unlink` 回指检查的 fake tree chunk，测最小可控写。
- 在静态 uClibc 程序上定位 `__uClibc_main` 的返回路径，验证能否用"返回地址覆盖"替代钩子。
- 对真实固件（路由器/摄像头）做 ASLR 关闭与开启两组实验，量化"无 PIE + 无 ASLR"时利用成功率的差异。
- 把 qemu-user 的 `-strace` 日志解析成 `brk`/`mmap` 时间线，验证堆布局假设，形成可复现的布局图。

## 参考来源

- uClibc-ng 官方站点：https://uclibc-ng.org/ （访问于 2026-12-13）
- uClibc-ng 源码仓库：https://github.com/wbx-github/uclibc-ng （访问于 2026-12-13）
- musl libc 官方站点：https://musl.libc.org/ （访问于 2026-12-13）
- musl 源码树（malloc 目录）：https://git.musl-libc.org/cgit/musl/tree/src/malloc （访问于 2026-12-13）
- dlmalloc 设计文档：https://gee.cs.oswego.edu/dl/html/malloc.html （访问于 2026-12-13）
- QEMU 用户态模拟文档：https://www.qemu.org/docs/master/user/main.html （访问于 2026-12-13）
- musl-cross-make：https://github.com/richfelker/musl-cross-make （访问于 2026-12-13）
- how2heap（glibc 堆技巧对照库）：https://github.com/shellphish/how2heap （访问于 2026-12-13）
- glibc MallocInternals  Wiki：https://sourceware.org/glibc/wiki/MallocInternals （访问于 2026-12-13）
