---
title: "CTF Pwn - wide-oriented FSOP：_IO_wfile_jumps 家族与 Apple 链"
categories: ["pwn"]
topics:
  - "wide vtable 的取用路径与 _wide_data 结构"
  - "_IO_wfile_overflow 与 _IO_wdoallocbuf"
  - "house of apple 2/3 的链式构造"
  - "rcx/rbp 寄存器约束与 gadget 选择"
  - "2.35+ 上 stderr/stdout 的可用性"
signals:
  - "题目环境 glibc ≥ 2.34 且 hook 已被移除"
  - "可覆写 _IO_FILE 或其 vtable 指针，且能控制 _wide_data"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - wide-oriented FSOP：_IO_wfile_jumps 家族与 Apple 链

> **适用版本**：glibc 2.31–2.41，重点是 2.34 移除 `__free_hook`/`__malloc_hook` 之后的路线选择。
> **最后更新**：2026-12-10
> **覆盖**：`_wide_data`/`_wide_vtable` 取用路径、`_IO_wfile_overflow` 与 `_IO_wdoallocbuf`、house of apple 2/3、寄存器约束、2.35+ 的 vtable 校验。
> **参考**：glibc 源码 `libio/wfileops.c`、`libio/libioP.h`、`libio/wgenops.c`，以及公开的 Apple 链分析。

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

**信号：目标 glibc ≥ 2.34 且 hook 符号消失。** 先 `strings -a libc.so.6 | grep hooked` 与符号表双向确认，hook 路线作废后只剩 FSOP、`exit_funcs` 与 `__printf_buffer` 三条。

**信号：存在可控的 `_IO_FILE` 写入点。** 典型是堆上可写 0xd8 字节以上的 UAF/溢出，且泄漏里能拿到 `_IO_2_1_stdout_` 或 `_IO_2_1_stderr_` 的真实地址。

**信号：能间接控制 `_wide_data` 指针或其指向的内容。** 只要 `fp + 0xa0` 可写且指向可读可写的伪造区，宽字符路线就成立；否则退回 `_IO_str_jumps` 或 `setcontext`。

**判读：`fp->_flags & 0x8` 必须为 0。** `_IO_NO_WRITES` 一置位，`_IO_wfile_overflow` 开头就返回 WEOF；很多「打不通」其实是首字段被填成了以 `/`（0x2f）开头的字符串。

**判读：`fp->vtable` 必须落在 `__libc_IO_vtables` 段内。** 2.34+ 的 `IO_validate_vtable` 会做范围检查，整块伪造 vtable 会直接 `__libc_fatal`；能伪造的只有不被校验的 `_wide_vtable`。

**信号：触发时机在 `exit`、`main` 返回或显式 `fflush(NULL)`。** `_IO_flush_all_lockp` 只遍历 `_chain` 上仍带 `_IO_LINKED` 的 FILE；`stderr` 天然在链上，打 `stdout` 要先确认它没被 `setvbuf` 或 `fclose` 摘掉。

## 核心知识点

### 1. `_wide_data` 在 `_IO_FILE_plus` 中的位置与宽结构体布局

`_IO_FILE` 在 x86_64 上是 0xd8 字节：`_flags` 在 `0x00`，`_IO_write_base/_IO_write_ptr/_IO_write_end` 在 `0x20/0x28/0x30`，`_IO_buf_base/_IO_buf_end` 在 `0x38/0x40`，`_lock` 在 `0x88`，`_codecvt` 在 `0x98`，`_wide_data` 指针在 `0xa0`，`_mode` 在 `0xc0`。

vtable 指针紧贴结构体尾部落在 `0xd8`，所以 `_IO_FILE_plus` 是 0xe0；一次溢出能覆盖到 `0xd8+8` 才算拿全文件层，只有 8 字节时只能在 `_wide_data` 与 vtable 之间二选一。

`struct _IO_wide_data` 是另一套缓冲，长度 0xe8，关键槽是 `_IO_write_base 0x18`、`_IO_write_ptr 0x20`、`_IO_buf_base 0x30`、`_IO_state 0x58`、`_wide_vtable 0xe0`，与文件层同名字段完全错位。

```c
struct _IO_wide_data {                    /* 0xe8 bytes */
  wchar_t *_IO_read_ptr;    /* 0x00 */    wchar_t *_IO_read_end;   /* 0x08 */
  wchar_t *_IO_read_base;   /* 0x10 */    wchar_t *_IO_write_base; /* 0x18 */
  wchar_t *_IO_write_ptr;   /* 0x20 */    wchar_t *_IO_write_end;  /* 0x28 */
  wchar_t *_IO_buf_base;    /* 0x30 */    wchar_t *_IO_buf_end;    /* 0x38 */
  /* ... _IO_save_base .. _IO_state .. _codecvt .. */
  const struct _IO_jump_t *_wide_vtable;  /* 0xe0 */
};
```

宽路径独立于 `_IO_file_jumps` 的根因：`_IO_wfile_jumps.__overflow` 指向 `_IO_wfile_overflow`，它读写的全是 `fp->_wide_data->...`；文件层的 `_IO_write_ptr` 只用来过 `_IO_flush_all_lockp` 的准入判定，不参与真正的缓冲。

于是同一次利用里存在两层 vtable：文件层 `fp->vtable` 决定能否进 `_IO_wfile_overflow`，宽层 `_wide_data->_wide_vtable` 决定 `__doallocate` 这类回调落到哪；前者被范围校验，后者不被校验。

偏移别背：`p/x &((struct _IO_FILE*)0)->_wide_data` 与 `p/x &((struct _IO_wide_data*)0)->_wide_vtable` 在目标 libc 上现场取，两个值分别应为 0xa0 与 0xe0。

### 2. 调用链一：`exit` → `_IO_flush_all_lockp` → `_IO_OVERFLOW` → `_IO_wfile_overflow` → `_IO_WDOALLOCATE`

`exit` 走 `__run_exit_handlers` → `_IO_cleanup` → `_IO_flush_all_lockp`，后者沿 `_IO_list_all` 的 `_chain` 遍历所有带 `_IO_LINKED` 的 FILE，逐个尝试刷出。

准入判据是 `fp->_mode <= 0 && fp->_IO_write_ptr > fp->_IO_write_base`，或 `_vtable_offset == 0 && fp->_mode > 0 && 宽侧 write_ptr > write_base`；满足就调 `_IO_OVERFLOW(fp, EOF)`。

`_IO_OVERFLOW` 展开成 `_IO_JUMPS_FUNC(fp)->__overflow`，槽位 `0x18`；`_IO_JUMPS_FUNC` 内部先过 `IO_validate_vtable`，所以 `fp->vtable` 只能填段内合法值，常规做法是直接指向 `_IO_wfile_jumps`。

```text
exit / __run_exit_handlers
  -> _IO_cleanup -> _IO_flush_all_lockp
     for (fp = _IO_list_all; fp; fp = fp->_chain)
       if (fp->_mode <= 0 && fp->_IO_write_ptr > fp->_IO_write_base)
         _IO_OVERFLOW (fp, EOF)                 /* jump slot +0x18 */
           -> fp->vtable->__overflow            /* checked */
             -> _IO_wfile_overflow (fp, WEOF)
               -> _IO_wdoallocbuf (fp)          /* wide _IO_buf_base == NULL */
                 -> _IO_WDOALLOCATE (fp)        /* jump slot +0x68 */
                   -> fp->_wide_data->_wide_vtable->__doallocate (fp)
```

取 `__doallocate` 的实际表达式是 `fp->_wide_data->_wide_vtable->__doallocate`，槽位 `0x68`，唯一的参数是 `fp` 本身；`_IO_wdoallocbuf` 只在宽侧 `_IO_buf_base == NULL` 时才发这次调用。

所以链一只有三个开关：`_flags & 0x8` 为 0、宽侧 `_IO_buf_base` 为 0、`fp->vtable == _IO_wfile_jumps`；其余字段只决定走哪个中间分支，不影响最终是否进 `__doallocate`。

`_IO_wdoallocbuf` 在调用失败时还会执行 `_IO_wsetb(fp, _shortbuf, _shortbuf+1, 0)`，把 `_shortbuf` 当成缓冲写回去；如果 `__doallocate` 返回非 WEOF，这条回写不会发生，正好省掉一次踩踏。

### 3. 调用链二：`_IO_wfile_underflow`、`_IO_wdo_write` 与 `_IO_switch_to_wget_mode`

读方向入口 `_IO_wfile_underflow` 要求 `fp->_flags & _IO_NO_READS(0x4)` 为 0，且宽侧 `_IO_read_ptr >= _IO_read_end`；否则直接从缓冲里返回一个宽字符，连分配逻辑都不进。

写方向辅助函数 `_IO_wdo_write` 只有在宽侧 `_IO_write_ptr > _IO_write_base` 时才把宽缓冲刷出去，否则原样返回；用它可以把「是否已经需要 buffer」这件事探测出来。

`_IO_switch_to_wget_mode` 在宽侧 `_IO_write_ptr > _IO_write_base` 时会再调一次 `_IO_WOVERFLOW(fp, WEOF)`，随后把 `_IO_write_base` 抬到 `_IO_write_ptr`；这次额外的 overflow 是 house of apple 3 的第二入口。

走 alloc 分支的字段组合（以 2.35 源码为基准，务必在目标 libc 上复核）：宽侧 `_IO_buf_base == NULL`、`_IO_write_base == 0`、`_IO_write_ptr != 0`；三者同时成立时 `_IO_wdoallocbuf` 必发跳转。

如果 `_IO_write_base == _IO_write_ptr`，`_IO_wfile_overflow` 会认为缓冲已满或已就绪而跳过分配，最终仍然返回 WEOF 且不调 `__doallocate`——这是「断点命中了 overflow 却没进 alloc」最常见的原因。

判据不稳时不要猜：`b _IO_wfile_overflow` 命中后 `p/x *(struct _IO_wide_data*)((char*)$rdi+0xa0)`，把 `0x18/0x20/0x30` 三槽打出来，再决定补哪个字段。

`_flags` 里的 `_IO_CURRENTLY_PUTTING` 是 `0x800`：一旦被置位，`_IO_wfile_overflow` 会认为缓冲已就绪、直接转到刷出分支，`_IO_buf_base` 的检查根本不会执行。

反向的坑在 `_IO_wfile_underflow`：当宽侧 `_IO_buf_base == NULL` 但 `fp->_IO_buf_base != NULL` 时，它用 `_IO_wsetb` 复用窄缓冲，同样不进 `__doallocate`，所以两个 `_IO_buf_base` 必须一起清空。

宽字符转换依赖 `_wide_data->_codecvt`（从 `0x68` 起），伪造区必须可读，否则会先在 `__libio_codecvt_in` 里崩，表现成「链走到一半没了」。

读方向的触发不必等 `exit`：程序里一次 `fread`、`fgetwc` 就够，适合 `main` 之后仍在交互、没法优雅退出的题。

两条链共用同一套宽结构体，差别只在入口：写方向靠 flush 的准入判据，读方向靠 `_IO_NO_READS` 与读指针位置；调字段前先确定走哪条，能省掉一半试错。

### 4. house of apple 2：三段布局与 `system` 的参数面

最小布局只要三块：伪造的 `_IO_FILE`（首部即命令串）、伪造的 `_wide_data`、伪造的宽 vtable；`fake_vt + 0x68` 一个槽指向 `system`，其余槽填 0 即可，不会被读到。

`_flags` 取 `"  sh;"`：`0x20` 的 bit3 为 0，天然避开 `_IO_NO_WRITES`，而 `system(fp)` 恰好得到一条带前导空格、以分号结尾的合法命令，不依赖任何 gadget。

但入参不总是干净的字符串：在不少构型里 `_IO_wfile_overflow` 尾部会把 `fp` 复用进 `rcx`，`__doallocate` 入口的 `rcx` 是 `_IO_FILE*` 而非 `char*`，直接当 `system` 用会拿结构体当命令解析。

```text
fp   +0x00  b"  sh;"              /* _flags 清掉 0x8，同时是 system 的参数 */
fp   +0x20  p64(0) + p64(1)       /* write_base / write_ptr > write_base */
fp   +0x38  p64(0)                /* _IO_buf_base */
fp   +0xa0  p64(fake_wide)        /* _wide_data 指向可控区 */
fp   +0xc0  p32(0)                /* _mode <= 0，走窄侧判据 */
fp   +0xd8  p64(_IO_wfile_jumps)  /* 合法 vtable，过范围校验 */
wide +0x18  p64(0) + p64(1)       /* write_base / write_ptr */
wide +0x30  p64(0)                /* _IO_buf_base = NULL，进 wdoallocbuf */
wide +0xe0  p64(fake_vt)          /* _wide_vtable，宽路径不校验 */
fake_vt + 0x68 = system           /* __doallocate 槽 */
```

参数面有两条出路：一是把命令串放 `fp+0x00` 并确认 `rdi == fp`；二是用 `mov rdi, rcx; call rax`、`mov rdi, rcx; jmp rax`、`add rdi, 0xNN; leave; ret` 一类 gadget 先把 `rdi` 修正到字符串起点再跳。

`target` 不一定是 `system`：`setcontext+61` 可继续做栈迁移，`gets`/`read` 能在可控区写第二阶段，`_IO_wfile_overflow` 只负责把控制流交出去，后面按 seccomp 与可用 gadget 选。

house of apple 3 的差别在于不直接依赖 flush：它让 `_IO_switch_to_wget_mode` 再取一次宽 vtable，所以文件层可以是 `_IO_wfile_jumps` 之外的值，只要 `__overflow` 最终仍能走到宽路径即可。

### 5. 2.35+ 的差异：校验范围、vtable 家族与 stderr/stdout 的取舍

2.34 起 `_IO_vtable_check` 对 `fp->vtable` 做范围检查：指针必须落在 `__start___libc_IO_vtables` 与 `__stop___libc_IO_vtables` 之间，否则 `__libc_fatal("Fatal error: glibc detected an invalid stdio handle")`。

`_IO_wfile_jumps` 在 2.35–2.41 一直稳定存在，是最常用的落点；`_IO_wfile_jumps_mmap` 与 `_IO_wfile_jumps_maybe_mmap` 也在段内，但它们的 `__setbuf`/`__seekoff` 绑定文件映射，手写伪造常在 `_IO_file_setbuf` 里提前崩。

`_IO_wstrn_jumps`（`open_wmemstream` 走的那条）同样在段内，`__overflow` 是 `_IO_wstrn_overflow`，行为与 `_IO_wfile_overflow` 不同：它更多做缓冲重定向而非分配，拿它当 Apple 链入口需要另配字段。

`_wide_vtable` 走的是 `_IO_WIDE_JUMPS` 这一套宏，2.35 里**不做**范围检查——这正是 hook 被移除后 FSOP 仍能打通的根本；一旦校验被加到宽路径，本文全部结论都要重估。

`_IO_accept_foreign_vtables` 是 `_IO_vtable_check` 的前置开关：把它写回 `_IO_vtable_check`（注意 `PTR_DEMANGLE`）或让 libc 处于非初始命名空间，可让整个校验短路。

可用性差异：`stderr` 默认无缓冲，宽侧 `write_ptr > write_base` 常不成立，需要自己抬指针；`stdout` 在管道下是全缓冲，`_chain` 与 `_IO_LINKED` 反而更好用。2.39 起 wfile 系列被重写，`_IO_wfile_seekoff` 的控制流与旧版不同。

`_IO_vtable_check` 整体包在 `#ifdef SHARED` 里：题目若是静态链接，校验直接返回，整块伪造 vtable 也能过，反编译时会看到一个几乎空的函数体。

段属性是 `__attribute__((section("__libc_IO_vtables")))`：自己编译的 vtable 即使形状一致，落在程序自己的段里仍是非法指针，只有 libc 内置的那批能过范围检查。

同族的 `_IO_cookie_jumps` 值得记一笔：它通过 `_IO_cookie_file` 里的函数指针回调 `read/write/seek/close`，是一条「合法 vtable + 可控回调」的旁路。

`_IO_proc_jumps` 与 `_IO_mem_jumps` 也在段内，前者服务 `popen`，后者的 `__overflow` 直接操作 `_IO_buf_base`，部分题里比 wide 链更好摆。

`stderr` 与 `stdout` 都是 `_IO_2_1_*` 静态对象，`_IO_list_all` 链上的顺序由 `_IO_link_in` 决定；`fclose` 会摘链，触发前别让程序把目标流关掉。

### 6. 寄存器约束与收尾：`rdi`/`rcx`/`rbp` 与 `leave; ret`

`__doallocate` 入口的常态是 `rdi = fp`、`rcx = fp`（部分构型）、`rbp` 也常指向 `fp`，而 `rsi/rdx` 是上一段代码的残留值，不可依赖。

`rbp == fp` 的价值在 `leave; ret`：`leave` 执行 `rsp = rbp; pop rbp`，随后 `ret` 从 `fp + 8` 取地址；只要 `fp` 可控，这就是一次不需要栈地址的栈迁移锚点。

因此布局上常把 `fp + 0x08`（`_IO_read_ptr` 的位置）写成 `leave_ret` 之后要执行的第一个 gadget，把 `fp + 0x10` 起写成 ROP 链；前提是 epilogue 之前没有别的写操作踩掉这些槽。

真要在 `__doallocate` 里落 `system`，先 `info registers rdi rcx rbp` 对照三者的关系：`rdi == fp` 就直接用首部字符串；`rdi != 字符串` 而 `rcx == fp` 就换 `mov rdi, rcx` 类 gadget。

2.39+ 的 `_IO_wfile_seekoff` 把 `_IO_switch_to_wget_mode` 的调用位置挪动，并在 `_wide_data->_IO_state` 上新增 `__libio_codecvt` 相关分支；依赖旧 `__seekoff` 行为的链必须在目标 libc 上重跑一遍。

收尾判定用 `catch syscall execve` 或 `b *system` 看第一次命中：`x/s $rdi` 若是 `"  sh;"`，参数面就通了，剩下只是栈、环境变量与 seccomp 的问题。

返回值的用处：`_IO_wdoallocbuf` 拿 `(wint_t)` 与 `WEOF` 比较，`system("/bin/sh")` 返回非 -1 时它直接 return，连 `_IO_wsetb` 的回写都跳过——这是触发后能安静退出的原因。

`_vtable_offset` 在 `0x82`，只有一个字节：它非 0 时 `_IO_JUMPS_FUNC` 会把取值基址整体平移，原本算好的槽位会错位；加固过的题偶尔会拿它做文章。

用 `rbp` 做锚点要确认 `leave` 之前没有写 `fp+0x08`；`_IO_wfile_overflow` 里对 `fp` 本体的写只有 `_flags`，其余都落在 `_wide_data` 上。

栈迁移与参数面可以叠加：先用 `mov rdi, rcx` 把命令交给 `system`，返回后再靠 `fp+0x10` 起的 ROP 链继续，前提是那块区域可写且不被释放。

## 攻击链与解题流程

按「定位 → 布局 → 触发」推进，每步先看判据再动手；下面的命令是 gdb/pwntools 里的最小动作，不是完整 exp。

### Step 1：确认版本与 hook 可用性
**目的**：排除 `__free_hook` 等旧路线，确认 FSOP 是不是唯一解。
**命令**：`strings -a libc.so.6 | grep -E "__free_hook|_IO_wfile_jumps"`，再 `readelf -sW libc.so.6 | grep -E "_IO_wfile_jumps|_IO_2_1_stderr_"` 取符号偏移。
**失败分支**：libc < 2.34 时先走 hook；符号被 strip 时，用 `_IO_2_1_stdout_` 的 vtable 值反推 `_IO_wfile_jumps` 偏移。

### Step 2：定位可控写点与地址泄漏
**目的**：拿到 `_IO_2_1_stderr_` 的真实地址，以及一块 0x100 字节以上的可控内存。
**命令**：`p/x &_IO_2_1_stderr_` 与 `x/40gx &_IO_2_1_stderr_`，把 `_flags/_wide_data/vtable` 三处基线抄下来；堆块用 `vis_heap_chunks` 确认落点。
**失败分支**：只能覆盖前 0x20 字节就改打 `_IO_write_ptr` 半覆盖；堆地址不可控则转 `_IO_list_all` 上的 stderr 做锚点。

### Step 3：伪造 `_wide_data` 与宽 vtable
**目的**：让宽路径的 `__doallocate` 落到目标函数。
**命令**：按 `0x18/0x20/0x30/0xe0` 四个槽写 fake wide_data，`fake_vt = p64(0)*13 + p64(target)`，只填 `0x68` 一个有效槽。
**失败分支**：`_wide_data` 只能指向只读段时，改用 house of apple 3 或 `_IO_wstrn_jumps`；宽侧不可写则整条路线作废。

### Step 4：处理寄存器与参数
**目的**：让目标函数的第一参数成为可执行的命令串。
**命令**：断在 `_IO_wdoallocbuf` 内的间接调用点，`info registers rdi rcx rbp`，并 `x/s $rdi`、`x/s $rcx` 双向确认谁才是字符串。
**失败分支**：无合适 gadget 时把命令串放 `fp+0x00` 并用 `"  sh;"` 规避 `_IO_NO_WRITES`，退回「首部即命令」方案。

### Step 5：触发、观察与收尾
**目的**：走完 `_IO_flush_all_lockp` 并在 `exit` 时执行，同时确认没有提前返回。
**命令**：`b _IO_flush_all_lockp`、`b _IO_wfile_overflow`、`b _IO_wdoallocbuf` 三点连打，正常 `return` 或 `fflush(NULL)` 触发。
**失败分支**：`_chain` 被摘或 `_mode > 0` 判据不成立时，改覆盖 `_IO_list_all`，或同时伪造宽侧 `_IO_write_ptr > _IO_write_base`。

## 常见变体与绕过

1. **变体：`_IO_wstrn_jumps` 入口。** `open_wmemstream` 生成的 FILE 走这条 vtable。
   **应对**：`__overflow` 是 `_IO_wstrn_overflow`，它把宽缓冲重定向到 `_IO_buf_base`，要先把 `_IO_write_base/ptr` 调成可利用组合。
2. **变体：house of apple 3。** 依赖 `_IO_switch_to_wget_mode` 的二次 `_IO_WOVERFLOW`。
   **应对**：让宽侧 `_IO_write_ptr == _IO_write_base` 进入该分支，文件层可用非 `_IO_wfile_jumps` 的合法 vtable。
3. **变体：`_IO_wfile_underflow` 路线。** 不靠 `exit`，靠一次 `fread`/`getwc` 触发。
   **应对**：清 `_IO_NO_READS`，把宽侧 `_IO_read_ptr` 写到 `>= _IO_read_end`，并保持 `_IO_buf_base` 为空。
4. **变体：只能打 `stderr`。** 它默认无缓冲，`_IO_write_ptr > _IO_write_base` 往往不成立。
   **应对**：先自行把 `0x28` 槽抬到 `0x20` 之上，再走 flush；或改打 `stdout` 的 `_chain`。
5. **变体：vtable 必须完全伪造。** 目标把 `_IO_wfile_jumps` 也搬走或做了加固。
   **应对**：走 `_IO_accept_foreign_vtables` 短路校验，或利用 libc 非初始命名空间的判定分支。
6. **变体：`_IO_wfile_jumps_mmap`。** 段内合法但语义绑定 `st_blksize` 与映射长度。
   **应对**：只把它当「能过校验的 overflow 载体」，不要指望它的 `__seekoff/__setbuf` 能配合伪造字段。
7. **变体：`_IO_str_jumps` 回落。** 2.34+ 无 hook，但 `_IO_str_overflow` 仍会调 `malloc/free`。
   **应对**：当 wide 布局放不下时，用它做一次可控 `free` 或大块分配，配合 tcache 继续。
8. **变体：`_IO_list_all` 直接覆盖。** 不需要已知堆地址，但要写的全局指针在 libc 里。
   **应对**：先算 `_IO_list_all` 到 `_IO_2_1_stderr_` 的距离，用一次任意写改链头，再让新的头指向伪造 FILE。

## 工具与脚本模板

    - pwntools：`FileStructure` 只搭骨架，`_wide_data` 与宽 vtable 仍需手写 `p64`，别指望它自动补宽侧槽位。
    - pwndbg：`b _IO_flush_all_lockp`、`b _IO_wfile_overflow`、`b _IO_wdoallocbuf` 三点覆盖整条链。
    - gdb 表达式：`p/x &((struct _IO_FILE*)0)->_wide_data` 现场取 0xa0，`p/x &((struct _IO_wide_data*)0)->_wide_vtable` 取 0xe0。
    - 文件层直读：`p *(struct _IO_FILE_plus*)$rdi` 一次打全，再用 `x/20gx &_IO_2_1_stderr_` 抄基线对比。
    - 宽层直读：`set $w = *(struct _IO_wide_data**)((char*)$rdi+0xa0)`，再 `x/30gx $w` 看 `0x18/0x20/0x30/0xe0`。
    - libc-database：按 `_IO_wfile_jumps` 的低 12 位反查 libc 版本，比猜题目环境可靠。
    - one_gadget：`--raw` 列候选，Apple 链里通常直接用 `system` 或 `setcontext+61`，one_gadget 只做兜底。
    - patchelf：`--set-interpreter` 与 `--set-rpath` 把题目 libc/ld 对齐，本地命不中先怀疑版本。
    - ropper / ROPgadget：`--only "mov|call|jmp|add|leave|ret"` 找 `mov rdi, rcx` 与 `add rdi, 0x..` 两类修正 gadget。
    - seccomp-tools：`dump` 确认是否禁 `execve`，禁了就把 `system` 换成 ORW，别在触发成功后才发现。
    - glibc 源码：`libio/wfileops.c` 与 `libio/wgenops.c` 对照读，判据以源码顺序为准，不看二手结构图。
    - 自写构造函数：固定三段布局，改 `target` 只换一个参数，避免每次重写出错。

```python
def fake_file(cmd, wide, jumps):
    b  = cmd.ljust(0x20, b"\x00")        # 0x00 _flags：放 "  sh;"
    b += p64(0) + p64(1)                 # 0x20 write_base / 0x28 write_ptr
    b += p64(0) + p64(0)                 # 0x30 write_end / 0x38 buf_base
    b  = b.ljust(0xa0, b"\x00") + p64(wide)   # 0xa0 _wide_data
    b  = b.ljust(0xc0, b"\x00") + p32(0)      # 0xc0 _mode
    return b.ljust(0xd8, b"\x00") + p64(jumps)  # 0xd8 合法 vtable
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `system` 拿到非法地址，报 `sh: 0x...: not found` | `rdi` 是 `_IO_FILE*`，命令串在别的槽 | 用 `"  sh;"` 占 `fp+0x00`，或换 `mov rdi, rcx` gadget |
| 进 `_IO_wfile_overflow` 立刻返回 WEOF | `_flags & 0x8` 被置位（首字节落在 `/`，0x2f） | 检查 `fp+0x00` 低 4 字节，改空格开头 |
| `Fatal error: glibc detected an invalid stdio handle` | `fp->vtable` 不在 `__libc_IO_vtables` 段内 | 保留 `_IO_wfile_jumps`，只伪造 `_wide_vtable` |
| 命中 overflow 却没到 `__doallocate` | 宽侧 `_IO_buf_base` 非 0，或 `write_ptr <= write_base` | 清 `0x30` 槽，`0x18` 置 0、`0x20` 置非 0 |
| 本地通、远程不通 | 题目 libc 小版本不同，宽结构体与判据有差异 | 用题目 libc 重取 `_wide_vtable` 偏移并重跑判据 |
| `exit` 后毫无反应 | `_mode > 0` 时 flush 判据看宽侧指针，而宽侧全 0 | `_mode` 置 0，或同时伪造宽侧 `write_ptr > write_base` |

**验证要点**

1. `x/wx $rdi` 看 `_flags` 低字节，确认 `0x8` 位为 0；再 `x/s $rdi` 确认字符串起点。
2. `p/x *(void**)((char*)$rdi+0xa0)` 与 `p/x *(void**)((char*)$rdi+0xd8)` 双查，确认两层 vtable 各自落点。
3. `b _IO_wdoallocbuf` 命中后 `p/x *(void**)(*(char**)((char*)$rdi+0xa0)+0xe0)`，核对 fake 宽 vtable。
4. `catch syscall execve`：命中说明参数面通了；未命中且未崩，多半是 flush 判据没进。
5. 对着 `_IO_flush_all_lockp` 数 `_chain` 遍历次数，确认伪造的 FILE 真的在链上。

## 进阶方向

- 2.39+ 的 wfile 重写：`_IO_wfile_seekoff` 与 `_IO_wfile_underflow` 的控制流被拆细，旧判据逐条复核。
- `__printf_buffer` 路线：2.35 起 printf 内部缓冲不再完全走 `_IO_FILE`，wide 链打不通时是备选。
- 无 libc 泄漏时的 partial overwrite：只改 `_wide_data` 的低两字节，指向已泄漏的堆块。
- `_IO_list_all` 与 `_chain` 的取舍：前者需要写全局指针，后者只需已知一个堆地址。
- `exit_funcs` 与 `__call_tls_dtors`：2.35+ 有 `PTR_MANGLE`，但可与 FSOP 组合成两级触发。
- `_IO_wfile_jumps_mmap` 在文件映射场景的可行性，以及 `_IO_buf_base` 与 `st_blksize` 的耦合。
- seccomp 下把 `system` 换成 `open/read/write` 链，注意 `__doallocate` 只递一个参数。
- 与 tcache/fastbin 结合：先在 `_wide_data` 附近布置 fake vtable，再用一次 UAF 改指针。

## 参考来源

- glibc 源码 `libio/wfileops.c`：`_IO_wfile_overflow`、`_IO_wfile_underflow`、`_IO_wfile_seekoff` 的唯一权威。
- glibc 源码 `libio/libioP.h`：`_IO_WDOALLOCATE`、`_IO_JUMPS_FUNC`、`_IO_WIDE_JUMPS` 三个宏决定取用路径。
- glibc 源码 `libio/wgenops.c`：`_IO_wdoallocbuf` 与 `_IO_switch_to_wget_mode` 的判定顺序。
- glibc 源码 `libio/genops.c`：`_IO_flush_all_lockp` 的准入条件与 `_chain` 遍历细节。
- glibc 源码 `libio/vtables.c`：`__libc_IO_vtables` 段结构与 `_IO_vtable_check` 的实现。
- how2heap 的 `house_of_apple2` 示例：三段布局与 `"  sh;"` 取值的现成对照。
