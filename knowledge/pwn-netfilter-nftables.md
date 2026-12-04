---
title: CTF Pwn - Linux netfilter/nftables 内核 UAF 与 Double-Free 利用
categories: ["pwn"]
topics:
  - nf_tables 表/链/规则/set 对象模型
  - NFT_MSG_* netlink 消息与批量事务 abort 路径
  - CVE-2023-32233 batch 请求 UAF
  - CVE-2024-1086 verdict double-free
  - unprivileged user namespace 前提
  - msg_msg / pipe_buffer 占位与 Dirty Pagetable
signals:
  - nftables
  - nf_tables
  - netfilter
  - nft_msg_newrule
  - cve-2024-1086
  - cve-2023-32233
  - unshare_user_ns
  - dirty-pagetable
load_when: 题目给出 nf_tables netlink 交互、nft 批量事务或 netfilter 内核 CVE，需要构造 NFT_MSG_* 消息、复现 batch abort UAF/double-free、用 msg_msg 或 Dirty Pagetable 完成提权。
---

# CTF Pwn - Linux netfilter/nftables 内核 UAF 与 Double-Free 利用

> **适用版本**: Linux 5.4 / 5.10 / 5.15 / 6.1 / 6.6 LTS；nf_tables 自 3.13 引入，CVE-2024-1086 影响 v5.14.21–v6.6.14，CVE-2023-32233 影响 6.3.1 之前
> **最后更新**: 2026-12-04
> **覆盖**: nf_tables 对象模型、NFT_MSG_* 消息与 batch 事务、abort 路径释放缺陷、CVE-2023-32233 / CVE-2023-0179 / CVE-2024-1086、unprivileged userns 前提、msg_msg/pipe_buffer 占位、Dirty Pagetable
> **参考**: pwning.tech nftables 系列、Openwall 与 seclists 原始披露、Notselwyn CVE-2024-1086 仓库、Google kernelCTF 文档、kernel.org 文档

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

nftables 题的核心永远是 **netlink 消息序列**：能不能自己发 batch、能不能让 abort 路径触发，决定题目是"协议构造题"还是"纯利用题"。先查 userns，再看内核版本。

第一信号：

- 目标能 `unshare(CLONE_NEWUSER|CLONE_NEWNET)` 且 `/proc/sys/kernel/unprivileged_userns_clone` 为 1。
- 二进制出现 `NFNL_SUBSYS_NFTABLES`(10)、`NFT_MSG_NEWTABLE`(0)、`NFT_MSG_NEWSET`(9)、`NFT_MSG_NEWRULE`(6)、`NFNL_MSG_BATCH_BEGIN`(0x10)。
- 载荷里有 `nftables` 字符串或 `libmnl`/`libnftnl` 符号。
- 内核版本落在 `v5.14.21–v6.6.14`（CVE-2024-1086）或 `< 6.3.1`（CVE-2023-32233）区间。
- 题干提到 nft、set element、verdict、double free、Dirty Pagetable、modprobe_path。

五分钟检查清单（可直接复制）：

```bash
uname -r; cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null
cat /proc/sys/user/max_user_namespaces 2>/dev/null
unshare -Urn true && echo "userns+netns OK" || echo "userns blocked"
nft --version 2>/dev/null; lsmod | grep -E 'nf_tables|nft_'
dmesg 2>/dev/null | grep -iE 'nf_tables|KASAN|general protection' | tail -5
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| `unshare -Urn` 返回 EPERM | userns 被禁或 AppArmor 限制 | 换 kernelCTF 式环境，或改用已有 CAP_NET_ADMIN |
| `NFT_MSG_NEWRULE` 返回 EINVAL | 消息属性顺序/嵌套 nest 标志错 | 用 libnftnl 生成对照，逐属性比对 |
| batch 提交后返回 EAGAIN/ENOENT | abort 路径被触发 | 这正是 UAF/double-free 的入口，抓 dmesg 看释放栈 |
| KASAN 报 slab-use-after-free in `nft_*` | 命中目标缺陷 | 记录 free/alloc 两个栈，确定对象尺寸 |
| 无 KASAN 但立刻 panic | 释放后被真实数据踩坏 | 先加 spray 占位，再调释放时序 |

## 核心知识点

### nf_tables 对象模型

nf_tables 是层级结构，所有对象都挂在 net namespace 的 `nftables` 表里：

| 层级 | 内核结构 | 说明 |
|---|---|---|
| table | `struct nft_table` | 按 family（ip/ip6/inet/arp/bridge/netdev）隔离 |
| chain | `struct nft_chain` | 有 base chain（挂 hook）与 regular chain 两类 |
| rule | `struct nft_rule` | 表达式数组，含 `nft_expr[]` 变长尾部 |
| set | `struct nft_set` | 带 `nft_set_ops`（rbtree/hash/bitmap/pipapo） |
| set element | `struct nft_set_elem` | 由 `nft_set_ext` 扩展，含 key/data/verdict |
| expr | `struct nft_expr` | `ops` 指针 + 私有数据，verdict/立即数/比较器 |
| object | `struct nft_object` | counter/quota/limit 等具名对象 |

- `nft_rule` 与 `nft_expr` 都是**变长分配**：`struct_size(rule, data, size)`，因此规则尺寸可控，是理想堆喷载体。
- `nft_set_ext` 是"带类型标签的柔性结构"，`NFT_SET_EXT_KEY`/`DATA`/`VERDICT`/`FLAGS` 各段偏移由 `nft_set_ext_types[]` 的 `offset`/`len` 表决定，属性顺序错就整块解析错位。
- `nft_chain` 的 `blob_gen_0`/`blob_gen_1` 是已编译的规则 blob，规则改动会重建 blob——这是许多"释放后仍被引用"缺陷的来源。
- 所有对象的名字用 `nft_set` 的 hash 表查找，`nft_obj_lookup` 前会做 family/name 校验，但没有引用计数保护的对象（如 abort 中途）就是 UAF 温床。

### NFT_MSG_* netlink 消息与批量事务

nfnetlink 消息头是 `struct nlmsghdr` + `struct nfgenmsg`，之后是 `struct nlattr` 链：

```c
struct nfgenmsg { __u8 nfgen_family; __u8 version; __be16 res_id; };  // 4 字节
struct nlattr  { __u16 nla_len; __u16 nla_type; };                  // 4 字节，NLA_F_NESTED=0x8000
```

常用消息类型（`NFNL_SUBSYS_NFTABLES` 左移 8 位再或上）：

| 消息 | 值 | 用途 |
|---|---|---|
| `NFT_MSG_NEWTABLE` | 0 | 建表，`NFTA_TABLE_NAME`/`NFTA_TABLE_FLAGS` |
| `NFT_MSG_NEWCHAIN` | 3 | 建链，`NFTA_CHAIN_TABLE`/`NAME`/`HOOK`/`POLICY` |
| `NFT_MSG_NEWRULE` | 6 | 建规则，`NFTA_RULE_TABLE`/`CHAIN`/`EXPRESSIONS` |
| `NFT_MSG_NEWSET` | 9 | 建 set，`NFTA_SET_TABLE`/`NAME`/`KEY_LEN`/`FLAGS`/`ID` |
| `NFT_MSG_NEWSETELEM` | 12 | 加元素，`NFTA_SET_ELEM_LIST_*` |
| `NFT_MSG_DELSET` / `DELRULE` | 11 / 8 | 删除，abort 路径的主角 |
| `NFNL_MSG_BATCH_BEGIN` / `END` | 0x10 / 0x11 | 事务边界，`res_id` 携带 `NFNL_SUBSYS_NFTABLES` |

- 事务语义：`BATCH_BEGIN` 与 `BATCH_END` 之间所有消息要么全部生效，要么全部回滚。**回滚不彻底**就是 UAF/double-free 的经典来源。
- 每条消息的成功/失败通过 `NLMSG_ERROR` 回执确认；想要 abort 就故意在 batch 中间放一条会失败的消息（如删除不存在的 set）。
- `NLM_F_ACK` 与 `NLM_F_CREATE|NLM_F_EXCL` 标志决定是否回执、是否允许覆盖，写 PoC 时不要漏。

### CVE-2023-32233：batch 请求 UAF

根因：`nft_set` 在 batch abort 时被 `nft_set_destroy()` 释放，但同一 batch 里后续消息仍持有指向它的 `nft_set` 指针（`NFTA_SET_ELEM_LIST_SET` 的解析缓存在 `nft_ctx` 上），于是"释放后再访问"。

- 触发形状：同一 batch 内先 `DELSET`（或 NEWSET 后触发回滚）再对同名单元素操作，让 abort 路径先销毁 set 后又被引用。
- 前提：需要 `CAP_NET_ADMIN`，因此**必须**先在 unprivileged user namespace 里获得该 capability。
- 利用原语：控制被释放的 `nft_set` 后借 `nft_set_ops->lookup/insert` 虚表调用，或把它重占成可控结构改为读写原语。
- 修复方式是在 abort 路径里补上"标记已释放 + 摘链"，因此打补丁前的内核才有此形状。

### CVE-2024-1086：verdict double-free

根因：`nft_verdict_init()` 允许 `NF_DROP` 带"正值 errno"，而 `nf_hook_slow()` 把正值 errno 当作"继续遍历"（`1`）处理；当 verdict 为 `NF_DROP` 且 `drop.errno > 0` 时，skb 会被释放两次。

- 触发链：在 base chain（`NF_INET_LOCAL_IN` 的 prerouting 或 input hook）上挂一条 `verdict drop` 且非法 errno 的正值规则 → 发包命中 → 第一次 `kfree_skb` 发生在 hook 里，第二次在调用者丢弃路径。
- 利用要点：skb 数据区来自 buddy allocator（大包走 `kmalloc` 之外），`nftables` PoC 用 **16 页大小的 IP 包**（order ≥ 4）让释放落到 buddy 而非 slab，随后做 **page-level UAF**。
- 延迟第二次 free：把源地址设为 `1.1.1.1`、目的 `255.255.255.255`，让包走分片重组队列，第二次释放被推迟到重组路径——这一步是把 double-free 变成"可稳定占位"的关键。
- PCP draining：通过大量分配/provoke 把 per-cpu page list 排空，使被释放的页真正回到 buddy，再由目标分配（如 PTE）接管。
- 影响范围：公开 PoC 覆盖 v5.14–v6.6（排除已修补分支 v5.15.149>、v6.1.76>、v6.6.15>），底层缺陷本身可追溯到 v3.15–v6.8-rc1；PoC 在 KernelCTF 镜像上成功率 99.4%。
- 前置条件（PoC README 明确列出）：`CONFIG_USER_NS=y` 且 `kernel.unprivileged_userns_clone=1`、`CONFIG_NF_TABLES=y`；`v6.4>` 且开启 `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`（含 Ubuntu v6.5）时失效，因为被释放的页在分配时被清零。

### unprivileged user namespace 前提

- 现代 nftables CVE 几乎都要求 `CAP_NET_ADMIN`，唯一低成本路径是 `unshare(CLONE_NEWUSER|CLONE_NEWNET)` 后在**新 netns** 内成为该 namespace 的 root。
- 打开方式：先写 `/proc/self/setgroups = deny`、`/proc/self/uid_map = 0 <uid> 1`、`/proc/self/gid_map`，再 `unshare(CLONE_NEWNET)`。
- 主机若设 `kernel.unprivileged_userns_clone=0`（Debian 系）或有 AppArmor `userns` 限制（Ubuntu 23.10+），此路直接封死，需环境侧放宽。
- 容器内通常还受 seccomp 限制 `unshare`，需 `--security-opt seccomp=unconfined` 才能复现。
- 有 `CAP_NET_ADMIN` 就无需 userns，此时"netns 逃逸"不是必须的：提权目标是 host 上的 `init_cred`/`modprobe_path`，操作在 netns 内也能完成。

### 占位原语：msg_msg、pipe_buffer 与 Dirty Pagetable

- **msg_msg**：`msgsnd` 一条大小可控的消息落在 `kmalloc-cg-*`，头部 `m_list`/`m_type`/`m_ts`/`next` 可被读回，适合做"读原语 + 泄露指针"。注意 `CONFIG_MEMCG` 下走 `kmalloc-cg`，与普通 `kmalloc` 不合并。
- **pipe_buffer**：`struct pipe_buffer` 数组由 `kcalloc` 分配，含 `page` 指针与 `ops` 指针，适合做"劫持控制流（`anon_pipe_buf_ops`）"或"任意页读写"。
- **Dirty Pagetable**：把 PTE 页当作 UAF 目标页——把 UAF 的物理页重新分配成某个进程的页表页，然后写 PTE 指向内核物理内存，得到整块任意读写。`PTE` 与 `PMD` 同页时可用一条写操作同时改两级。
- 换页刷新 TLB：`fork()` 让子进程复制页表 + `munmap()` 强制重建映射，绕过已缓存的 TLB 项。
- 页级利用要处理**物理 KASLR**：直接暴力扫物理地址范围（`0xffff8880xxxxxxxx` 基址），成功即命中，配合 `modprobe_path` 或 `/sbin/usermode-helper` 覆盖提权。

## 攻击链与解题流程

### Step 1 确认前提：userns 与内核版本

前提：能在目标上执行命令。失败分支：userns 被禁则必须有初始 `CAP_NET_ADMIN` 或换环境。

```bash
uname -r; cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null
unshare -Urn -- sh -c 'id; nft list tables' || echo "userns/netns unavailable"
```

### Step 2 建立最小 nftables 事务

前提：拿到 `CAP_NET_ADMIN`。失败分支：`EPERM` 说明还在原 netns；`EINVAL` 检查 `nfgenmsg` 的 family/version。

```bash
nft add table ip t
nft add chain ip t c '{ type filter hook input priority 0; policy accept; }'
nft add rule ip t c counter accept
nft list ruleset
```

### Step 3 用 raw netlink 复刻消息

前提：需要精确控制属性与 batch 边界。失败分支：内核直接回 `EINVAL`，用 `strace -e sendmsg,recvmsg -xx` 对照 nft 命令的字节流。

```python
# 用 python 拼一条 NFNL_MSG_BATCH_BEGIN + NFT_MSG_DELSET + BATCH_END 的骨架
import socket, struct
NFNL_SUBSYS_NFTABLES = 10
BATCH_BEGIN = (NFNL_SUBSYS_NFTABLES << 8) | 0x10
def hdr(t, flags, seq): 
    return struct.pack('<IHHII', 16 + 4, t, flags, seq, 0)
def nfgen(fam=2, ver=0, res=0):
    return struct.pack('<BBH', fam, ver, res)
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_NETFILTER)
s.bind((0, 0))
```

### Step 4 触发缺陷路径

前提：确定目标 CVE 与命中条件。失败分支：只报错不崩溃说明 batch 语义不对，把失败消息放在 batch 中间而不是末尾。

```bash
# CVE-2024-1086 方向：先让规则 verdict 为 NF_DROP + 正 errno，再发 16 页大包
python3 -c "print('nft add rule ip t c meta mark set 0xdead verdict drop; 然后用大包打 hook')"
dmesg | tail -30
```

### Step 5 占位与转化原语

前提：已观测到释放。失败分支：占位失败（对象被邻居复用）→ 调整 spray 尺寸或改 cross-cache。

```bash
cat /proc/slabinfo | grep -E 'kmalloc-cg-|kmalloc-1k|Anon' | head
# 页级路径则看 buddy：cat /proc/buddyinfo
```

### Step 6 提权与收尾

前提：拿到任意读写或任意页写。失败分支：SMEP/SMAP 阻止跳转 → 改 data-only（`modprobe_path`、`core_pattern`、cred）。

```bash
# 页级：改 modprobe_path -> 触发未知 binfmt -> root 脚本执行
python3 -c "print('echo -n /tmp/x > /proc/sys/kernel/modprobe; 然后执行一个未知格式文件')"
```

## 常见变体与绕过

- **CVE-2023-0179**：`nft_payload_copy_vlan()` 中 VLAN 头偏移计算越界，属"栈/堆越界读"，常在 nftables 题里作为泄露原语而非提权本体。
- **batch abort 变体**：不限于 set，`chain`/`rule`/`object` 在 abort 途中都可能被释放后引用，检查点是 `nf_tables_abort()` 的分支。
- **`NFTA_SET_ELEM_LIST_SET` vs `SET_NAME`**：两条寻址同名对象，混用会造成两套指针不一致。
- **旧内核无 `unprivileged_userns_clone` 开关**：4.4 之前根本没有 userns 限制，`unshare` 直接可用。
- **Dirty Pagetable 变体**：不止用在 double-free，凡是能 UAF 一整页（`pipe_buffer` 页、skb 数据页）都能接。
- **`msg_msg` 被 `CONFIG_CHECKPOINT_RESTORE` 影响**：`MSG_COPY` 可用性决定能否读出被占位内容。
- **绕过 KASLR**：物理暴力扫 + 页表自映射，不依赖任何泄露，代价是耗时与稳定性。

## 工具与脚本模板

批量构造 netlink 消息（Python 版脚手架）：

```python
#!/usr/bin/env python3
import socket, struct, os
NFT, BATCH_BEGIN, BATCH_END = 10, 0x10, 0x11
def nlmsg(t, flags, seq, payload):
    return struct.pack('<IHHII', 16 + len(payload), t, flags, seq, 0) + payload
def nfgen(fam=2):
    return struct.pack('<BBH', fam, 0, 0)
def attr(t, data):  return struct.pack('<HH', 4 + len(data), t) + data
def batch(msgs):
    out = nlmsg((NFT << 8) | BATCH_BEGIN, 0x1, 1, nfgen() + attr(1, struct.pack('>I', NFT)))
    for i, (t, attrs) in enumerate(msgs, start=2):
        out += nlmsg((NFT << 8) | t, 0x1 | 0x400, i, nfgen() + attrs)
    out += nlmsg((NFT << 8) | BATCH_END, 0x1, len(msgs) + 2, nfgen())
    return out
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_NETFILTER)
s.bind((0, 0))
table = attr(1, b't\x00')                       # NFTA_TABLE_NAME
chain = attr(1, b't\x00') + attr(2, b'c\x00')   # TABLE + CHAIN
pkt = batch([(0, table), (3, chain)])
s.send(pkt); print(s.recv(4096)[:32].hex())
```

环境体检（Linux 风格，勿用 PowerShell）：

```bash
#!/bin/bash
set -u
echo "kernel: $(uname -r)"; echo "userns: $(cat /proc/sys/user/max_user_namespaces 2>/dev/null)"
echo "clone:  $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo n/a)"
echo "caps:   $(grep Cap /proc/self/status | tr '\n' ' ')"
unshare -Urn -- nft list tables 2>&1 | head -3
grep -E 'nf_tables|nft_' /proc/modules | head
```

观测释放与占位：

```bash
dmesg -w | grep -iE 'nf_tables|use-after-free|double free|general protection' &
cat /proc/buddyinfo; cat /proc/slabinfo | grep -E 'kmalloc-cg-1k|kmalloc-cg-2k'
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
|---|---|---|
| `unshare(CLONE_NEWUSER)` 返回 EPERM | userns 被 sysctl 或 AppArmor 禁用 | 读 `/proc/sys/user/max_user_namespaces`，换环境 |
| nft 命令能跑但 raw netlink 报 EINVAL | `nfgenmsg` 的 family/version/res_id 填错 | `strace -xx` 抓 nft 的 sendmsg 字节对照 |
| batch 提交无任何效果 | 缺 `NFNL_MSG_BATCH_END` 或 `res_id` 错 | 抓 recvmsg 的 NLMSG_ERROR 逐条核对 |
| abort 不触发 | 失败消息放在 batch 末尾（前面已全部生效） | 把故意失败的消息移到中间 |
| double-free 后立刻 panic | 两次 free 之间没有占位窗口 | 用分片重组/延迟路径拉开间隙 |
| 页级占位总失败 | PCP 未 drain，页仍在 per-cpu 列表 | 大量分配后再释放，`/proc/buddyinfo` 观察 |
| 提到 root 后仍是 uid 1000 | 改的是 netns 内的 cred 副本或读错偏移 | 打印 `task_struct->cred->uid.val` 前后值 |

## 进阶方向

- 建模 `nf_tables_abort()` 的完整状态机，把所有"abort 中途仍被引用"的对象列成表，这是找新 nftables UAF 的系统方法。
- 研究 `nft_set_ops` 各实现的差异（rbtree 用 `rb_root`、hash 用 `nft_hash`、bitmap 用位图），不同 set 类型的释放时序与可占位尺寸完全不同。
- 把 Dirty Pagetable 做成通用模版：UAF 页 → PTE 页 → 物理扫描 → `modprobe_path`，可复用到任何页级 UAF。
- 关注 `nft_expr` 的 `ops->eval` 调用点，若能把 expr 私有数据换成可控地址就是直接控制流劫持。
- 与 eBPF 比较：同属"非特权可达的内核子系统"，两者堆喷手法可互相迁移。
- 跟踪 kernelCTF 的 mitigation instance，学习补丁后的可利用性如何变化。

## 参考来源

- [pwning.tech - nftables 与 CVE-2024-1086（Flipping Pages）详解](https://pwning.tech/nftables/)（访问于 2026-12-04）
- [Notselwyn/CVE-2024-1086 - README（影响版本与前置条件）](https://raw.githubusercontent.com/Notselwyn/CVE-2024-1086/main/README.md)（访问于 2026-12-04）
- [Google security-research - kernelCTF CVE-2023-32233 exploit](https://github.com/google/security-research/blob/master/pocs/linux/kernelctf/CVE-2023-32233_mitigation/docs/exploit.md)（访问于 2026-12-04）
- [kernel.org - Netfilter Sysfs variables](https://www.kernel.org/doc/html/latest/networking/netfilter-sysctl.html)（访问于 2026-12-04）
- [netfilter.org - nft(8) manpage](https://www.netfilter.org/projects/nftables/manpage.html)（访问于 2026-12-04）
- [nftables wiki - 官方 HOWTO](https://wiki.nftables.org/wiki-nftables/index.php/Main_Page)（访问于 2026-12-04）
- [man7 - netlink(7)](https://man7.org/linux/man-pages/man7/netlink.7.html)（访问于 2026-12-04）
- [man7 - user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)（访问于 2026-12-04）