---
title: "CTF Pwn - glibc 版本矩阵：从 2.23 到 2.41 的堆与 IO 利用差异"
categories: ["pwn"]
topics:
  - "按版本判定可用 hook 与 FSOP 路线"
  - "tcache 引入后的 2.26–2.31 分水岭"
  - "safe-linking 与 2.32+ 的指针保护"
  - "2.34+ 的 hook 移除与 exit_funcs 替代"
  - "2.35–2.41 的 malloc 与 IO 结构调整"
signals:
  - "题目附件带 libc.so.6，需要先跑 --version 或读 .comment"
  - "泄漏地址高位形态与目标版本不符（如 0x55/0x56/0x7f 前缀异常）"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - glibc 版本矩阵：从 2.23 到 2.41 的堆与 IO 利用差异

> **适用版本**：glibc 2.23 / 2.25 / 2.27 / 2.31 / 2.32 / 2.35 / 2.37 / 2.41 的 x86-64 用户态堆题
> **最后更新**：2026-12-10
> **覆盖**：版本指纹、hook 存废、tcache 与 safe-linking、FSOP 入口迁移、exit 与 tls 替代链
> **参考**：glibc 官方发布说明与 malloc/libio 源码，how2heap 与 libc-database 项目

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

**信号：附件带 libc.so.6 或 libc-2.xx.so**
先看文件名，再跑 `strings -a libc.so.6 | grep -m1 'GNU C Library'` 取 `stable release version`；两者冲突时以字符串为准，文件名只作交叉验证。

**判读：远程无附件，只有一台服务**
用一次 unsorted bin 残留泄漏反推 libc 基址，再用版本特有偏移（如 `__free_hook` 是否存在）筛版本；绝不能用本机 `ldd --version` 冒充远程。

**信号：泄漏值低 12 位可疑**
`__libc_start_main`、`system`、`puts` 的页内偏移在 2.23/2.27/2.31/2.35 各不相同，低 12 位配合 libc-database 可唯一化；libc 指针应以 `0x7f` 开头，出现 `0x55`/`0x56` 说明抓到的是堆地址而非 libc。

**信号：`readelf -sW` 找不到 `__free_hook`**
基本可判 ≥ 2.34；若符号还在但 `objdump -d` 在 `free`/`_int_free` 里搜不到对该地址的间接调用，那是发行版的兼容空壳，写了也不生效。

**信号：同一块 free 两次没有报错**
说明 tcache 的 `key` 校验缺失（≤ 2.28）或已被提前改掉；2.29+ 会打印 `free(): double free detected in tcache 2` 并 abort，这条输出本身就是版本证据。

**判读：沙箱规则决定终点**
`seccomp-tools dump ./pwn` 若只放行 `open/read/write`，就必须 ORW 加栈迁移，FSOP 链要落在可控堆上，不能幻想 `system("/bin/sh")`。

## 核心知识点

下面六段按版本区间组织，每段只回答一个问题：这个版本上"能写哪里、怎么写、写完谁来调"。

### 1. 版本识别：五条互相独立的证据链

- 字符串：`strings -a libc.so.6 | grep 'GNU C Library'` 直接给出版本号，最快且不受文件名误导。
- 段信息：`readelf -p .comment libc.so.6` 暴露构建工具链与发行版补丁号，补丁级差异只在这里体现。
- 符号：`readelf -sW libc.so.6 | grep -E '__malloc_hook|__free_hook'` 有定义说明 hook 机制仍在（≤ 2.33）。
- 运行时：`gnu_get_libc_version()` 返回 `(2, 31)`；带调试信息的版本还能在 `.symtab` 里看到 `__libc_version` 一类内部符号。
- 依赖：`ldd --version` 只反映本机环境，远程必须用泄漏地址反推，不能把本地版本当答案。
- 文件名：`libc-2.31.so` 这类命名来自发行版打包习惯，可信但不能单独作为判据。
- 二进制侧：`readelf -V ./pwn | grep -o 'GLIBC_2\.[0-9]*' | sort -u | tail -1` 给出程序要求的最低版本，只是下界。
- 白盒题可直接把 libc 拖进调试器，`p (char*)gnu_get_libc_version()` 读返回值，比解析字符串更可靠。
- 只给 Dockerfile 时看镜像 tag，`ubuntu:22.04` 一类标签往往直接决定 2.35 这一档。

```
for f in ./libc.so.6 ./libc-*.so; do
  echo "== $f"
  strings -a "$f" | grep -m1 'GNU C Library'
  readelf -sW "$f" | grep -cE ' (__malloc_hook|__free_hook)@@?'
done
```

判读顺序建议固定为：文件名 → 版本字符串 → hook 符号 → `.comment` 补丁号，四步一致才动手写 exp。

### 2. 2.23–2.25：hook 时代与 `_IO_FILE` 直改

- `__malloc_hook` 与 `__free_hook` 是首选落点；`__free_hook` 调用时 rdi 就是被释放的 chunk 指针，天然适合传 `/bin/sh`。
- `__malloc_hook - 0x23` 处的 `0x7f` 字节可伪装成 fastbin 的 size 字段，是构造 fake chunk 的经典地址。
- fastbin dup：连续两次 free 同一 fastbin 块，再把 `fd` 指向目标，2.23 对该链表没有任何校验。
- unsorted bin attack：把 `victim->bk` 写成目标地址，`malloc` 时执行 `bck->fd = unsorted_chunks(av)`，可写 `_IO_list_all` 或 `global_max_fast`。
- House of Orange：没有 free 时用 top chunk 收缩伪造 `_IO_FILE_plus`，让 `_IO_list_all` 指向它，在 `abort` 冲刷路径触发。
- `_IO_FILE_plus` 总长 0xe0，vtable 指针在 0xd8；2.23 及以前可指向任意伪造表，写 `system` 即可。
- 2.24 引入 `_IO_vtable_check`，vtable 必须落在 `__libc_IO_vtables` 段内，直改路线当场失效。
- 2.25 起 `_IO_str_finish` 仍会调用 `_s._allocate_buffer`，这条 IO 链还能用到 2.27。
- House of Force：把 top chunk 的 size 覆写成 `-1`，下一次 `malloc` 就能把 top 挪到任意地址。
- `_IO_2_1_stdout_` 的部分覆写可做泄漏：改 `_flags`、`_IO_write_base`、`_IO_write_ptr` 三段即可吐出 libc 地址。
- `_IO_FILE` 的 `_chain`、`_fileno` 等字段偏移在各版本基本一致，真正随版本变的是 vtable 校验点，不是结构本身。
- 该区间里 `__malloc_hook` 与 `__free_hook` 都还存在，2.24/2.25 与 2.23 的差别主要在 IO 侧而不在 hook 侧。
- `_IO_list_all` 此时指向 `_IO_2_1_stderr_`，伪造时靠 `_chain` 串链，触发点是 `exit` 里的 `_IO_flush_all_lockp`。
- fastbin 的 `fd` 直接用绝对地址，不需要任何解码，因此一次 fastbin dup 就能换出任意地址写。
- 这段没有 tcache，free 后直接进 fastbin 或 unsorted，泄漏点应放在 `free` 之后、下一次 `malloc` 之前。
- 2.23 的 `_IO_str_overflow` 仍走 `_s._allocate_buffer`，把这个槽改成 `system` 再构造参数，是这一代最省事的 IO 路线。

该区间的判据是：`__free_hook` 可写、tcache 不存在、fastbin 的 `fd` 未被混淆。

### 3. 2.26–2.31：tcache 分水岭

- 2.26 引入 tcache：`tcache_perthread_struct` 的 `counts` 在 0x00、`entries` 在 0x40，整块 chunk 为 0x250。
- 2.30 起 `counts` 扩为 2 字节，`entries` 移到 0x80，整块 chunk 变为 0x290；伪造头部必须按版本取值，否则整个 tcache 直接错位。
- 2.26/2.27 的 `tcache_get` 完全不校验，链头直接返回，tcache dup 与 tcache poison 都是一行的事。
- 2.29 给 `tcache_entry` 加 `key` 字段并做 double free 检测，连续 free 同一块会直接 abort。
- `__free_hook` 在 2.31 及以前仍是最好用的终点，偏移查符号即可，不需要猜。
- `_IO_str_overflow` 在 2.28 改成 `malloc`/`free` 实现，不再走 `_s._allocate_buffer`，只剩堆布局价值。
- 2.31 的 unsorted bin attack 仍可用，但写 `bk` 前要过 `unsorted_chunks` 的一致性检查，写歪就 abort。

```
# 2.31 tcache 结构（0x290 chunk）
pwndbg> p *(tcache_perthread_struct*)$heap_base
# counts[0x00..0x80]  uint16  -> 每个 size 类的计数
# entries[0x80..0x280] ptr    -> 单向链表头
```

这一段的黄金路线是：tcache poison 打 `__free_hook`，参数写 `/bin/sh`，一次 free 收工。

### 4. 2.32–2.33：safe-linking 落地

- 指针保护公式为 `PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr`，读写 `fd` 时都要先算一遍，现成的 `REVEAL_PTR` 只存在于调试器与部分版本。
- 受影响字段：tcache 与 fastbin 的 `fd`，unsorted/small/large bin 的 `bk`、`fd_nextsize`、`bk_nextsize`。
- `__free_hook` 依然存在，但任何链表写入前都要先拿到 heap 基址来还原 `next`，泄漏顺序变成 heap → libc。
- 只泄漏 libc 不泄漏 heap 的题，就必须用"同一块 chunk 的地址差"或 `tcache_perthread_struct` 自身地址反推 heap。
- 2.29 起 `setcontext` 入口偏移从 +53 变为 +61，`ucontext_t` 中 `rsp` 在 0xa0、`rip` 在 0xa8，2.32/2.33 沿用。
- `_IO_file_jumps` 仍受 `_IO_vtable_check` 约束，但 `_IO_wfile_jumps` 的 wide vtable 间接调用尚未逐项校验，这是后面的伏笔。
- 这一代的典型组合是：`__free_hook` 可写 + heap 泄漏可得 + `setcontext` 用 +61，三者齐了才算摸清地形。
- 若目标用 `mmap` 分配 chunk，safe-linking 的 `(pos>>12)` 依然按 chunk 地址算，不要因为不在 brk 区就换公式。
- 公式里的 `pos` 是"存放 next 指针那个字段的地址"，不是被指向 chunk 的地址，写脚本时最常见的错就是把两者搞混。
- `tcache_entry` 的 `key` 不受 safe-linking 影响，double free 检测照旧生效，2.32 上仍要先把 `key` 改掉再重复释放。

```
target = 0x...            # 想写的 __free_hook
pos    = heap + 0x2a0     # 存放 next 的位置
payload = p64(((pos >> 12) ^ target))
```

若泄漏里同时出现 `0x55..` 与 `0x7f..`，说明 heap 与 libc 都到手，可以直接解 safe-linking。

### 5. 2.34–2.35：hook 退场后的三套替代

- malloc hooks 在 2.34 被移除；部分发行版留着同名兼容符号，但没有任何调用点，写它等于写垃圾。
- `__exit_funcs` 不再是一个静态结构，而成了受 `__exit_funcs_lock` 保护的指针，节点内的函数指针经 `PTR_MANGLE` 混淆。
- 想走 exit 链，必须先泄漏 `pointer_guard`（可由 `environ` 或 `_IO_2_1_stdout_` 附近读出），再手算 `PTR_MANGLE` 回去。
- FSOP 主力迁移到 `_IO_wfile_jumps`：`_IO_wfile_overflow` → `_IO_wdoallocbuf` → `_IO_WDOALLOCATE` → `_wide_vtable->__doallocate`。
- `_IO_wstrn_jumps` 在部分版本里同样能落到 wide vtable，可作为 house of apple 2 的备选表。
- `__call_tls_dtors` 遍历 `tls_dtor_list`，节点为 `{next, func, obj}`，在 `exit` 早期触发，早于 `__exit_funcs`。
- tcache 结构稳定为 `counts` 0x00–0x80、`entries` 0x80–0x280，chunk 0x290，`key` 校验继续存在。
- 这一代题目的标志是：`__free_hook` 不可用、`_IO_list_all` 仍可写、`_wide_data` 必须可控。
- 判断 hook 是否真的失效，最快的办法是在 `free` 上打断点，看它是否还会 `call *__free_hook`。
- 若 `__free_hook` 仍在 `.dynsym` 里但地址内容恒为 0，说明是兼容占位，别浪费时间写它。
- FSOP 失败时先用 `_IO_vtable_check` 的报错信息分辨：是表不在段内，还是 `_wide_data` 压根没被读到。
- `_IO_wfile_jumps` 路线要求 `_wide_data->_wide_vtable` 指向受控内存，且 `_flags` 的 `_IO_NO_WRITES` 与 `_IO_CURRENTLY_PUTTING` 位要按预期置好。
- `exit` 链的触发点仍在 `__run_exit_handlers`，但它现在先取锁再遍历，伪造链必须能被 `PTR_MANGLE` 解出合法函数指针才不崩。
- 若目标没有额外加固，`tls_dtor_list` 通常比 exit 链更早触发，适合想在 `main` 返回前就收工的题。
- `PTR_MANGLE` 的具体运算是 `(ptr ^ pointer_guard)` 做 64 位循环移位，手算时务必用同一套位移量，不要自己发明轮转位数。
- `__exit_funcs` 节点里的 `ef_cxa` 调用形态是 `(arg, status)`，`arg` 可控才有意义，所以伪造节点时要同时摆好这两个字段。
- `_wide_data` 至少要能读到 `_wide_vtable` 所在的那几个字节，假表放得太靠后会在读取阶段就崩，而不是在调用阶段。
- 这一代想跳过 wide vtable，还可以打 `_IO_str_jumps` 的 `_IO_str_overflow`，它在 2.34+ 已改为 `malloc` 实现，需要另找可写函数指针槽。

### 6. 2.36–2.41：IO 细节与稳健化

- `_IO_wfile_seekoff` 也在 `_IO_wfile_jumps` 表内，可经 `_wide_vtable` 触发同一类虚调用，house of apple 3 靠它绕开对 `_flags` 的苛刻要求。
- house of apple 2 要求 `_wide_data` 可写且假 `_wide_vtable` 地址可控；若崩在 `_IO_wdoallocbuf` 段，就换 apple 3 或 exit 链。
- house of apple 2/3 的三段结构必须自洽：`_IO_FILE_plus` 头部、`_wide_data` 小结构、假 vtable 尾排，任一段越界都会在 `_IO_vtable_check` 之外静默崩。
- `tls_dtor_list` 结构未变，但若目标对 `func` 做了指针掩码，必须先泄漏 `pointer_guard` 再 `PTR_MANGLE` 回去。
- `memset`/`calloc` 路径与 `_int_malloc` 的 tcache 填充顺序有小幅调整，house of botcake 在 2.36+ 要重新算偏移。
- `mp_.mmap_threshold` 仍动态升降，默认 128 KiB，超过阈值的大块 free 后回落到该值，决定大块题走 brk 还是 mmap。
- `arena` 结构只有字段微调，`main_arena+96` 仍是 unsorted bin 的稳定泄漏点。
- 2.41 的容器镜像多半剥了调试符号，找函数先用 `readelf -sW` 确认 `.dynsym`，别把 `.symtab` 缺失当成版本证据。
- 2.37 前后对 `_IO_wfile_jumps` 的校验逐步收紧，同一份 apple 2 载荷换小版本就可能全崩，做版本适配时先跑最小复现。
- 新版在分配器里加入了更多 `assert` 与一致性 `malloc_printerr`，出问题时先看 stderr 的第一行，而不是只看 SIGSEGV 位置。
- 打到 2.40+ 时优先考虑"泄漏 + 单次任意写 + 终点在可控堆"的路线，避开依赖未定义行为的老 trick。
- 版本适配的底线是：拿目标 libc 的符号表核对每一个硬编码偏移，而不是照抄网上 exp。
- 同一段载荷在 2.36 与 2.41 上的差异往往只有几个字段的检查顺序，改版本时先 diff 反汇编而不是重写。
- 2.36 起的 `_IO_wfile_seekoff` 可以在不满足写标志位的前提下被调到，是 apple 3 比 apple 2 更稳的原因。

## 攻击链与解题流程

### Step 1：确认版本与保护

**目的**：在写第一行 exp 前锁定 libc 版本与可利用面，避免按错偏移构造整条链。
**命令**：`strings -a ./libc.so.6 | grep -m1 'GNU C Library'`，再 `readelf -sW ./libc.so.6 | grep -E '__free_hook|__malloc_hook'`
**失败分支**：无附件时改用泄漏的 `main_arena` 低 12 位查 libc-database；仍不唯一就用两个符号的偏移差做二次筛选。

### Step 2：选定落点

**目的**：按版本从 hook、FSOP、exit、tls 四条路线里挑一条，别把 2.35 的题按 2.31 写。
**命令**：`objdump -d ./libc.so.6 | grep -A6 '<_IO_wfile_overflow>'` 确认链上函数是否还在、偏移是否对得上。
**失败分支**：`_IO_wfile_jumps` 不可用时退回 `_IO_str_jumps` 或 `__exit_funcs`；都没有就转 large bin attack 打 `_IO_list_all`。

### Step 3：制造泄漏

**目的**：拿到 heap 与 libc 基址，2.32+ 还必须用 heap 基址解 safe-linking 才能写任何链表。
**命令**：`show(idx)` 读 unsorted bin 的 `fd`，或 `malloc` 后读 `stdout` 的 `_IO_2_1_stdout_` 内容。
**失败分支**：泄漏被截断时利用 `puts` 遇 `\x00` 停止的特性只回显到空字节；仍不行就改打 `environ` 拿栈地址。

### Step 4：写入并劫持控制流

**目的**：把伪造结构挂到会被调用的位置，触发一次参数可控的间接调用。
**命令**：free 前改写 `__free_hook`，或 exit 前伪造 `_IO_FILE_plus` 与 `_wide_data` 两段结构。
**失败分支**：崩在 `_IO_vtable_check` 说明 vtable 没落在 `__libc_IO_vtables`；崩在 `_int_free` 说明链表指针没解 safe-linking。

### Step 5：稳定化与远程复测

**目的**：让 exp 在远程 libc 上一次性打通，而不是靠本地运气。
**命令**：`one_gadget ./libc.so.6` 查约束，配 `environ` 校栈；远程连跑三遍确认没有概率性失败。
**失败分支**：本地通远程崩多半是补丁号不同，用泄漏低 12 位重新定版后重算全部偏移，不要逐个试。

## 常见变体与绕过

1. 只给 ld.so 不给 libc → 用 `ld.so --version` 与 ld.so 里的 `GLIBC_2.xx` 字符串反推，再按版本猜偏移。
2. 附件 libc 与远程补丁号不同 → 用一次泄漏的低 12 位在 libc-database 里精确定位，别信文件名。
3. 没有 free，只有 add/edit/show → 走 House of Orange 或直接 FSOP，不依赖释放链。
4. 目标启用 seccomp 只放行 ORW → 用 `setcontext` 迁移到堆上的 ROP 链，FSOP 终点改成 `mprotect` 或 `read`。
5. 2.31 全保护且只能改一字节 → 用 tcache poison 的低字节覆写打 `__free_hook` 附近，避免整链构造。
6. 2.35 无 hook → 直接上 house of apple 2，`_flags` 清 0、`_wide_data` 指堆、假 vtable 放堆尾。
7. tcache 被环境变量关掉 → 退回 fastbin dup 或 unsorted bin attack，先 `malloc` 确认实际行为再改脚本。
8. 大块分配走 mmap → 用 `mp_.mmap_threshold` 判断，把请求改到阈值以下即可回到 brk 堆，链表攻击重新可用。

## 工具与脚本模板

    - pwninit：自动 patch 题目二进制并匹配 libc/ld，先把运行环境对齐
    - checksec：看 RELRO/PIE/NX/Canary，决定能不能直接写 got
    - pwndbg：`heap`、`bins`、`vis_heap_chunks` 直观看 tcache 与 bin 链
    - libc-database：按符号偏移或泄漏低 12 位反查 libc 版本
    - glibc-all-in-one：按版本拉带符号的 libc 与 ld，避免自编译
    - one_gadget：列 one_gadget 与约束，2.34+ 需额外校栈
    - seccomp-tools：dump 沙箱规则，决定 ORW 还是 get shell
    - patchelf：把 RUNPATH 指到指定 libc/ld，避免本机版本污染
    - ROPgadget：找 `pop rdi; ret`、`leave; ret` 与 `setcontext` 入口
    - pwninit 附带 ld：用 `--libc` 显式指定，防止 patch 到错误版本
    - pwntools：`ELF`、`ROP`、`fmtstr_payload` 与远程交互一条龙
    - house-of-apple 模板：固定 `_IO_FILE_plus`、`_wide_data`、假 vtable 三段布局

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 覆写 `__free_hook` 后毫无反应 | 目标 ≥ 2.34，hook 只剩空符号 | `readelf` 确认后改走 exit 或 tls 链 |
| tcache poison 在 `malloc` 处崩 | 2.32+ 的 `fd` 被 safe-linking 混淆 | 先泄漏 heap 基址再算 `(pos>>12)^target` |
| `setcontext+53` 直接跳飞 | 2.29+ 入口变 +61，`rsp` 在 0xa0 | 按版本换入口偏移与寄存器布局 |
| unsorted bin attack 写崩 | 2.31+ 对 `bk` 有一致性检查 | 改 large bin attack 或 house of botcake |
| FSOP 在 `_IO_wdoallocbuf` 段错 | `_wide_data` 或假 vtable 不可写 | 套 house of apple 2 的三段结构模板 |
| 本地打通、远程必崩 | 远程 libc 补丁级不同 | 用泄漏低 12 位重新定版并重算偏移 |

验证要点：

- `checksec` 结果与 libc 版本必须写进 exp 头部注释，回看时才能复现。
- 每次改链路先本地单步到目标函数，确认寄存器与预期一致再上远程。
- 崩在 `_IO_vtable_check` 说明 vtable 越界；崩在 `malloc_printerr` 说明堆结构被写坏，两者修法完全不同。
- 远程至少跑三次，确认没有依赖堆残留的概率性通过。
- 保存一份能跑的 exp 与 libc 副本，换机器时先比对文件哈希。

## 进阶方向

- large bin attack 在 2.31+ 的 `bk_nextsize` 链式约束与真实利用窗口。

- house of kiwi：借 `_IO_file_jumps` 加 `setcontext` 的极简触发。

- `_IO_wfile_seekoff` 驱动的 house of apple 3 及其对 `_flags` 的放宽。

- `__call_tls_dtors` 与 `pointer_guard` 泄漏的组合拳。

- `_dl_fini` 与 house of banana 在无 hook 版本上的稳定性差异。

- `environ` 泄漏栈地址后接 SROP，绕开无 `pop rdi` 的困境。

- `malloc_consolidate` 主动制造 unsorted bin，把泄漏时机握在自己手里。

- 在 2.41 上重新实测 `_IO_wfile_jumps` 是否仍未被逐项校验，并记录补丁号。

## 参考来源

- glibc 官方发布说明与 NEWS 文件
- glibc 源码 `malloc/malloc.c`、`libio/fileops.c`、`libio/wfileops.c`
- how2heap（shellphish 维护的堆利用示例集）
- libc-database 项目
- CTF Wiki 的堆利用与 IO FILE 章节
- roderick 的 house of apple 系列分析文章
