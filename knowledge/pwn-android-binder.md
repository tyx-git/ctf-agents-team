---
title: CTF Pwn - Android Binder IPC 攻击面与内核 UAF 利用
categories: ["pwn"]
topics:
  - binderfs 与 /dev/binder 设备模型
  - BINDER_WRITE_READ 与 BC_/BR_ 命令码
  - binder_transaction_data 与 flat_binder_object 布局
  - binder_node 引用计数与 UAF（CVE-2019-2215 / 2023-20938）
  - ashmem 与 memfd 内存共享
  - SELinux 域与 GKI vendor hook
signals:
  - binder
  - binderfs
  - /dev/binder
  - bc_transaction
  - flat_binder_object
  - binder_transaction_data
  - cve-2019-2215
  - syzkaller
load_when: 题目给出 Android 内核 binder 驱动、binderfs 设备或 Binder 事务构造描述，需要构造 BINDER_WRITE_READ 事务、分析 binder_node 引用计数、复现 binder UAF 或把 syzkaller repro 改造成提权 PoC。
---

# CTF Pwn - Android Binder IPC 攻击面与内核 UAF 利用

> **适用版本**: Android 4.14 / 4.19 / 5.4 / 5.10 / 5.15 / 6.1 GKI；binder 驱动在 `drivers/android/binder.c`，binderfs 自 5.0 合入
> **最后更新**: 2026-12-04
> **覆盖**: binderfs 挂载、BINDER_WRITE_READ 事务编码、flat_binder_object 类型、binder_node 引用计数、CVE-2019-2215 / CVE-2020-0041 / CVE-2023-20938、ashmem/memfd、SELinux 域、GKI 与 syzkaller repro 改造
> **参考**: kernel.org binderfs 文档、AOSP Binder IPC 文档、Project Zero Bad Binder、Google Android Offensive Security Blog、BlueFrost Security 分析

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Binder 题都是"用户态能 open + ioctl 的设备"，难点不在协议而在**引用计数语义**与 **SLAB 隔离**。先确认设备可达，再决定走事务解析题还是 UAF 复现题。

第一信号：

- 出现 `/dev/binder`、`/dev/hwbinder`、`/dev/vndbinder` 或 `/dev/binderfs/binder` 路径。
- 二进制里出现 `BINDER_WRITE_READ`、`0x6300`/`0x6301` 之类小端常量，或 `write_read`、`bwr` 变量名。
- 载荷里出现 `bisb`/`b-ss` 这类 4 字节 ASCII 魔数（flat_binder_object 的 type）。
- 题干提到 service_manager、binder_node、refcount、epoll、ashmem。

五分钟检查清单（可直接复制）：

```bash
adb shell 'ls -l /dev/binder* /dev/binderfs 2>/dev/null'
adb shell 'cat /proc/devices | grep -i binder; cat /sys/fs/selinux/enforce; getenforce'
strings -a ./poc | grep -iE 'binder|BC_|BR_|ashmem|memfd'
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| `/dev/binder` 存在但 open 返回 EACCES | SELinux 域不允许（untrusted_app） | 换 media/system_server 域，或题目给了 su |
| open 成功、ioctl 返回 EINVAL | 命令码或结构体大小错 | 核对 `BINDER_WRITE_READ` 与 0x40 事务头 |
| ioctl 返回 EPROTO/EPERM | 对象类型非法或权限校验失败 | 逐字节解 flat_binder_object 的 type/flags |
| kmalloc-128 与 kmalloc-512 无法互占 | SLAB_ACCOUNT 造成 cache 隔离 | 需 cross-cache，参考 2023-20938 的 node 喷法 |
| dmesg 出现 binder 相关 BUG/WARNING | 已触发缺陷但未利用 | 抓 backtrace 定位计数错位点 |

## 核心知识点

### binderfs 与设备模型

binder 自 Android 5.0 是独立字符设备；为支持容器与多实例引入 binderfs（kernel 5.0+）：

```bash
mkdir -p /dev/binderfs && mount -t binder binder /dev/binderfs
ls /dev/binderfs      # binder, binder-control, hwbinder, vndbinder, features/
```

- `binder-control` 上 `BINDER_CTL_ADD` 传入 `struct binderfs_device{ char name[256]; __u32 major; __u32 minor; }`，可在无 root 的 mount namespace 里造私有实例——容器内复现 PoC 的关键。
- `/dev/binder` 主/次设备号随内核配置变化，硬编码 10:55 之类不可靠，先 `ls -l` 或用控制节点动态创建。
- 每个打开 fd 对应一个 `binder_proc`，`mmap` 得事务共享缓冲区；同进程各线程在 `binder_proc` 下各有一个 `binder_thread`。

### BINDER_WRITE_READ 与 BC_/BR_ 命令码

所有交互走一个 ioctl：

```c
struct binder_write_read {
    binder_size_t write_size;   binder_size_t write_consumed; binder_uintptr_t write_buffer;
    binder_size_t read_size;    binder_size_t read_consumed;  binder_uintptr_t read_buffer;
};
```

写缓冲区是"命令码 + 载荷"的流式拼接，内核逐条消费并把回执写进读缓冲区。命令码由 `_IOC` 编码推导，数值随指针宽度变化（**需实测**）：

| 方向 | 命令码 | 含义 |
|---|---|---|
| 用户→内核 | `BC_TRANSACTION` / `BC_REPLY` | 发起/回复事务，载荷为事务头 |
| 用户→内核 | `BC_ENTER_LOOPER` / `BC_EXIT_LOOPER` | 线程进出主循环 |
| 用户→内核 | `BC_FREE_BUFFER` | 释放事务缓冲区 |
| 内核→用户 | `BR_TRANSACTION` / `BR_REPLY` | 收到事务，载荷同为 0x40 结构 |
| 内核→用户 | `BR_OK` / `BR_DEAD_REPLY` / `BR_FAILED_REPLY` | 状态回执 |
| 内核→用户 | `BR_SPAWN_LOOPER` | 要求新起 looper 线程 |

- `BC_ENTER_LOOPER` 之后线程才可被服务端选中；只发事务不做 looper 会拿到 `BR_DEAD_REPLY`。
- `write_size=0` 表示只读、`read_size=0` 表示只写，两条路径触发不同代码分支，都要试。
- `offsets_size` 必须是 `binder_size_t` 对齐，非对齐在参数校验阶段就走错误路径——CVE-2023-20938 的前置。

### binder_transaction_data 与 flat_binder_object 布局

`binder_transaction_data` 64 位下 0x40 字节（32 位 0x28）：

```c
struct binder_transaction_data {
    union { __u32 handle; binder_uintptr_t ptr; } target;   // +0x00
    binder_uintptr_t cookie;                                // +0x08
    __u32 code;  __u32 flags;                               // +0x10 / +0x14
    pid_t sender_pid;  uid_t sender_euid;                   // +0x18 / +0x1C
    binder_size_t data_size;                                // +0x20
    binder_size_t offsets_size;                             // +0x28
    union { struct { binder_uintptr_t buffer, offsets; } ptr; __u8 buf[8]; } data; // +0x30/+0x38
};
```

- `flags` 里的 `TF_ONE_WAY`（0x01）让事务变单向，失败只回 `BR_FAILED_REPLY` 不阻塞——fuzz 常用它避免挂死。
- `offsets` 指向偏移数组，每个元素标出 `buffer` 内哪个位置是 `flat_binder_object`；内核**只按这张表解析**，不会扫描。
- `offsets_size`、`data_size` 与 `buffer` 三者的一致性检查是历史漏洞高发区。

`flat_binder_object`（64 位 0x18 字节）：`type`（+0x00，4 字符 ASCII 魔数）、`flags`（+0x04）、`binder/handle`（+0x08）、`cookie`（+0x10）。

- 常见 type：`BINDER_TYPE_BINDER`(0x73626962)、`BINDER_TYPE_HANDLE`(0x73682d62)、`BINDER_TYPE_FD`，弱引用族带高位标志（**具体数值需实测**）。
- 发 `BINDER_TYPE_BINDER` 时 `cookie` 是用户态地址，内核建 `binder_node`；发 `BINDER_TYPE_HANDLE` 时对应 `binder_ref`。
- `BINDER_TYPE_FD` 让内核把 fd 复制进接收者，`accept_fds` 未置位会失败。

### binder_node 引用计数与 UAF 条件

`binder_transaction_buffer_release()` 在事务失败时回滚：对每个 flat 对象按类型调 `binder_dec_node` / `binder_dec_ref`。只要"处理次数"与"创建次数"不等，计数就错位：

- 同一对象被解析两次而只创建一次 → `local_strong_refs` / `internal_strong_refs` 多减。
- 计数归零后 `binder_node` 被释放，`binder_ref->node` 仍指向它 → 后续任何 handle 操作都是 UAF。
- 公开分析（CVE-2023-20938）给出的布局：`binder_node.ptr` 与 `binder_ref->node` 均在 +0x88 附近（**需按 build 实测**），`binder_node` 落在 **kmalloc-128**。
- 利用原语：`FIGETBSZ` 路径可得任意读，`seq_file->buf` 可控可得任意写（**细节按内核版本实测**）。

### 三个关键 CVE 的根因

- **CVE-2019-2215**：`binder_poll` 注册在 `binder_thread` 内的 `wait_queue_head` 在线程退出时未反注册，`EPOLLONESHOT` 下 epoll 仍持有已释放对象 → UAF。Project Zero 的 Bad Binder 记录其针对 Pixel 2 的在野利用，做法是把 `wait_queue_head` 与可控长度的 `iovec` 重叠，借 `ep_remove_wait_queue` 的写操作落地；修复即补 `ep_remove_wait_queue()`。
- **CVE-2020-0041**：`offsets_size` / 对象解析与缓冲区边界不一致导致越界，BlueFrost Security 分两篇给出完整分析。属"事务解析阶段就出错"，无需竞态。
- **CVE-2023-20938**：`binder_transaction()` 中 `offsets_size` 非对齐走 `err_bad_offset`，随后 `binder_transaction_buffer_release(failed_at = 0, is_failure = true)` 把下标 0 的对象**再释放一次**；同一 `binder_node` 被 `binder_dec_node` 两次，`local_strong_refs` 多减，节点提前释放，之后经 handle 访问即 UAF。
- 关键坑：`binder_node` cache 带 `SLAB_ACCOUNT`，与 `eventpoll_epi`（非 accounted 的 kmalloc-128）**不同 cache**，不能直接重叠，必须 cross-cache（公开做法：批量分配把 slab 页推空，配合 `cpu_partial=30` 的 per-cpu 回收）。
- 修完 CVE-2023-20938 后同区域又出 CVE-2023-21255，说明该函数是长尾缺陷区，可作变体题方向。

### ashmem / memfd、SELinux 与 GKI 差异

- **ashmem** 自 Android 8 起逐步被 `memfd_create` 取代，Android 13 后仅保留兼容桩；老题常见 `ASHMEM_SET_NAME`/`ASHMEM_SET_SIZE` 的整数问题。
- **memfd** 更干净：`memfd_create("x", MFD_CLOEXEC)` + `ftruncate` + `mmap`，配合 `BINDER_TYPE_FD` 跨进程传 fd，是当前堆喷与共享缓冲首选。
- **SELinux**：`untrusted_app` 默认不能建 binder 服务，只能向 `service_contexts` 登记的服务发事务，`isolated_app` 更严。Enforcing 下失败先看 `dmesg | grep avc` 的 scontext/tcontext。
- **GKI**：GKI 2.0 的 binder 编进 vmlinux，vendor 只能走 `android_vh_*` hook；厂商 hook 若改写引用计数就会改变 UAF 时序，同一个 PoC 可能上游成功、厂商内核失败。
- 版本差异：4.14/4.19 参数校验较松，5.10+ 增加 `offsets_size % sizeof(binder_size_t)` 之类检查，6.1 起 `binder_node` 尺寸与成员顺序也变，**所有偏移必须对 target 内核重测**。

## 攻击链与解题流程

### Step 1 建立 binder 环境

前提：能 open 设备或用 binderfs 私有实例。失败分支：SELinux 拒绝则先 `setenforce 0`（需 root）或换域。

```bash
uname -r; mount -t binder binder /dev/binderfs 2>/dev/null || mkdir -p /dev/binderfs
ls -l /dev/binderfs; cat /dev/binderfs/features/* 2>/dev/null | head
```

### Step 2 跑通一次最小事务

前提：有可发事务的 handle（自建 context manager 或题目服务）。失败分支：`BR_FAILED_REPLY` 说明对象或权限不对，先只发空 `data_size`。

```c
struct binder_ioctl_write_read bwr = {0};
uint8_t wbuf[0x100]; size_t off = 0;
*(uint32_t*)(wbuf+off) = BC_TRANSACTION; off += 4;   /* 命令流，不是单个结构 */
struct binder_transaction_data tr = {0};
tr.target.handle = 0; tr.code = 1; tr.flags = TF_ONE_WAY;
memcpy(wbuf+off, &tr, sizeof tr); off += sizeof tr;
bwr.write_size = off; bwr.write_buffer = (uintptr_t)wbuf;
ioctl(fd, BINDER_WRITE_READ, &bwr);
```

### Step 3 用 flat_binder_object 造节点与引用

前提：事务能跑通。失败分支：`EINVAL` 多半是 offsets 数组没对齐或没指向对象起始。

```python
import struct
flat = lambda t, val, ck=0, fl=0: struct.pack('<IIQQ', t, fl, val, ck)
buf = flat(0x73626962, 0x1000, 0xdeadbeef)   # BINDER_TYPE_BINDER
offsets = struct.pack('<Q', 0)               # 对象在 buffer 内偏移 0
```

### Step 4 触发引用计数错位

前提：找到"同一对象被解析两次"的入口（非对齐 offsets / 失败回滚路径）。失败分支：只崩不 UAF，说明回滚与创建次数恰好抵消，换事务形状重试。

```bash
# offsets_size 取非 sizeof(binder_size_t) 倍数，让 binder_transaction 走 err_bad_offset 回滚
python3 -c "print('offsets_size = 4 或 data_size+1，触发 err_bad_offset')"
```

### Step 5 占位与任意读写

前提：目标已释放且 cache 可预测。失败分支：`SLAB_ACCOUNT` 隔离挡住就直接重叠失败——改 cross-cache，连续分配把 slab 页腾空后由目标 cache 接管。

```bash
cat /proc/slabinfo | grep -E 'kmalloc-128|eventpoll|binder'   # 看 active_objs/objects
```

### Step 6 提权与收尾

前提：拿到任意读（`FIGETBSZ`）与任意写（`seq_file->buf`）。失败分支：SMEP/SMAP/PAN 挡住用户态跳转，改 data-only 直接改 `task_struct` 的 cred。

```bash
# 顺序：读 task_struct -> 找 cred -> 写 uid/gid=0 -> 起 shell -> 恢复现场
python3 -c "print('改 cred 而非劫持控制流，规避 PAN/SMEP')"
```

## 常见变体与绕过

- **hwbinder / vndbinder 分裂**：Android 8+ 多域 binder，协议相同但服务与 SELinux 标签不同，只给 `/dev/hwbinder` 时不要按 `/dev/binder` 的 service 名找。
- **32 位兼容层**：`BINDER_IPC_32BIT` 下 `binder_uintptr_t` 变 4 字节，事务头缩到 0x28，直接用 64 位布局必错。
- **两条取节点路径**：`binder_get_node_from_ref` 与事务内取节点路径的加锁/计数方式不同，混用会出现"看似加锁其实没有"。
- **`TF_ONE_WAY` 滥用**：单向事务失败不回报错误给发送方，可反复打失败回滚路径而不被察觉。
- **cross-cache 变体**：`binder_node` → 整页回收 → `msg_msg` / `filp` / `kmalloc-cg-*` 接管，比直接重叠稳。
- **ashmem 整数变体**：`ASHMEM_SET_SIZE` 超大值触发范围不一致，属用户态可达的经典老题。
- **GKI vendor hook**：厂商 hook 改写计数时序，可让上游 PoC 失效，需先 dump `vendor_hooks` 符号表。

## 工具与脚本模板

解析事务缓冲区（把命令流拆成对象）：

```python
#!/usr/bin/env python3
import struct, sys
CMD = {0x40406300:'BC_TRANSACTION', 0x40406301:'BC_REPLY', 0x40086303:'BC_FREE_BUFFER'}
TYPE = {0x73626962:'BINDER', 0x73682d62:'HANDLE', 0x73666462:'FD'}
d = open(sys.argv[1], 'rb').read(); off = 0
while off + 4 <= len(d):
    cmd, = struct.unpack_from('<I', d, off); print(f"[{off:#06x}] {CMD.get(cmd, hex(cmd))}"); off += 4
    if cmd in (0x40406300, 0x40406301):
        tgt, ck, code, fl = struct.unpack_from('<QQII', d, off)
        ds, osz = struct.unpack_from('<QQ', d, off + 0x20)
        print(f"  target={tgt:#x} code={code} flags={fl:#x} data={ds} offsets={osz}")
        off += 0x40; buf = d[off:off+ds]
        for i in range(0, min(osz, 0x40), 8):
            idx, = struct.unpack_from('<Q', d, off + ds + i)
            t, f = struct.unpack_from('<II', buf, idx)
            print(f"  obj@{idx:#x} type={TYPE.get(t, hex(t))} flags={f:#x}")
    elif cmd == 0x40086303: off += 4
```

设备侧状态核对：

```bash
#!/bin/bash
set -u
echo "== kernel =="; uname -a
echo "== selinux =="; getenforce 2>/dev/null || echo none
echo "== devices =="; ls -l /dev/binder* 2>/dev/null; cat /proc/devices | grep -i binder
echo "== slab =="; grep -E 'binder|kmalloc-128|eventpoll' /proc/slabinfo 2>/dev/null | head
echo "== avc =="; dmesg 2>/dev/null | grep -i avc | tail -5
```

编译推送与改造 repro：`$CC -static -O2 -o poc poc.c && adb push poc /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/poc && adb shell /data/local/tmp/poc; adb shell dmesg | tail -40`。改造 syzkaller repro 时删掉无关 syscall，只保留 `openat("/dev/binder")` + `mmap` + `ioctl(BINDER_WRITE_READ, &bwr)`，把随机字节换成 Step 3 的 flat 对象。

## 易错点与验证

| 现象 | 原因 | 验证方法 |
|---|---|---|
| ioctl 返回 `EINVAL` | 命令码/结构大小不匹配（32 vs 64 位） | 打印 `sizeof(binder_transaction_data)` 与 wbuf 实际长度 |
| 返回 `BR_FAILED_REPLY` | offsets 未指向对象起始，或 type 魔数错 | 逐个 offsets 元素回查 buffer 内容 |
| 线程收不到事务 | 未发 `BC_ENTER_LOOPER` 或线程已退出 | 先 enter looper，再读 `BR_TRANSACTION` |
| 对象重叠总失败 | `SLAB_ACCOUNT` 隔离（node vs eventpoll_epi） | `cat /proc/slabinfo` 看两 cache 是否同一合并块 |
| UAF 触发后立刻 panic | 释放后 slab 页被回收成别的 cache | 缩小喷射量，或改 cross-cache 抢整页 |
| 任意写在 `seq_file` 路径失效 | 内核已改 `seq_file` 分配方式 | 换 `msg_msg` / `pipe_buffer` 占位 |
| SELinux 下 open 失败 | 域不允许访问 binder 设备 | `dmesg | grep avc` 看 scontext 与 tcontext |

## 进阶方向

- 研究 `binder_transaction_buffer_release()` 的 `failed_at` 语义：从 `failed_at` 而非 0 开始回滚正是 CVE-2023-20938 的修复点，构造"部分创建 + 部分回滚"的新错位是后续变体方向。
- 把 cache 隔离系统化：统计所有带 `SLAB_ACCOUNT` 的对象集合，凡落 `kmalloc-cg-*` 的都需 cross-cache，这决定整条链可行性。
- 跟踪 GKI `android_vh_*` hook 对 binder 语义的改写，兼容性题常在此做文章。
- 与 `memfd` 联动：用共享内存承载事务缓冲区可绕开 `mmap` 大小限制，也是稳定堆喷载体。
- 继续挖 `binder_poll` 与 `eventpoll` 的交互（CVE-2019-2215 之后仍有同族问题）。
- 用 syzkaller 的 binder 描述语言批量生成事务形状，比手写 C 快一个量级。

## 参考来源

- [kernel.org - Binderfs 文档](https://www.kernel.org/doc/html/latest/admin-guide/binderfs.html)（访问于 2026-12-04）
- [AOSP - Binder IPC 架构](https://source.android.com/docs/core/architecture/hidl/binder-ipc)（访问于 2026-12-04）
- [Google Project Zero - Bad Binder: Android In-The-Wild Exploit](https://googleprojectzero.blogspot.com/2019/11/bad-binder-android-in-wild-exploit.html)（访问于 2026-12-04）
- [Android Offensive Security - Attacking Android Binder: CVE-2023-20938](https://androidoffsec.withgoogle.com/posts/attacking-android-binder-analysis-and-exploitation-of-cve-2023-20938/)（访问于 2026-12-04）
- [BlueFrost Security - CVE-2020-0041 Part 2](https://blog.bluefrostsecurity.de/cve-2020-0041-part-2/)（访问于 2026-12-04）
- [Android 安全公告 2023-05（含 CVE-2023-20938）](https://source.android.com/docs/security/bulletin/2023-05-01)（访问于 2026-12-04）
- [kernel.org - drivers/android/binder.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/android/binder.c)（访问于 2026-12-04）
- [kernel.org - Documentation/admin-guide/binderfs.rst](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/admin-guide/binderfs.rst)（访问于 2026-12-04）