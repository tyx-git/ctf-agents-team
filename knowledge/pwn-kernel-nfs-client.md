---
title: "CTF Pwn - Linux NFS 客户端：RPC 解析、缓存与挂载攻击面"
categories: ["pwn"]
topics:
  - "NFS 客户端 RPC 消息解析与 XDR 解码"
  - "nfs_inode 与页缓存对象生命周期"
  - "挂载点伪造与无特权 user namespace"
  - "nfsd 服务端的对比差异"
signals:
  - "内核配置 CONFIG_NFS_FS=y 且 /proc/fs/nfsfs/servers 存在"
  - "存在 mount -t nfs 或 mount.nfs 二进制"
  - "可 unshare -Urn 后 mount -t nfs 到自建服务端"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux NFS 客户端：RPC 解析、缓存与挂载攻击面

> **适用版本**：Linux 5.10–6.12（新挂载 API 普及到 `xdr_stream` 字段精简）、NFSv3 与 v4.0/v4.1/v4.2 客户端、nfs-utils 2.5 及以上
> **最后更新**：2026-12-10
> **覆盖**：RPC/XDR 解码边界、NFSv3 与 v4 报文结构、nfs_inode/nfs_page/nfs_client 生命周期、pageio 与 delegation、userns 挂载门禁与 fs_context、服务端响应 fuzz 与利用
> **参考**：RFC 5531（RPC v2）、RFC 4506（XDR）、RFC 1813（NFSv3）、RFC 8881（NFSv4.1）、Linux 内核文档 Documentation/filesystems/nfs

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

先给六条判读句，用来在 30 秒内判断"这题是不是真在考 NFS 客户端"：

- 服务端 bug 与客户端 bug 是两种题：nfsd 被 fuzz 了近二十年，边界相对扎实；客户端（`fs/nfs/` 与 `net/sunrpc/`）几乎没人喂过畸形回包，这是本方向全部的价值所在。
- 客户端解码器的共同假设是"服务端字段已经合法"，只查 `xdr->end`，不查语义上限（`rtmax` 能不能是 `1 << 30`、fh 长度能不能超协议值），所有 bug 都长在这条缝里。
- 触发成本极低：`mount` 一次之后就全靠回包驱动，不需要再要任何 syscall 权限，适合"只给一次 root"的题目形态。
- 无特权 userns 挂载通常走不通（`FS_USERNS_MOUNT` 未设），所以题面给你的要么是 VM 内 root，要么是一个已经挂好的 NFS 目录。
- 如果题目给的是内核源码 diff 而不是 VM 镜像（`fs/nfs/*xdr.c` 或 `fs/nfs/inode.c` 有改动），考点就在解码逻辑本身，直接对着被改的那个函数构造响应，不必猜触发方式。
- 如果配置里 `CONFIG_NFS_V4_1=y` 却没有任何 v4 实例，考点大概率在 COMPOUND 或会话路径，而不是 v3 的单过程解码器。

逐条信号的读法与下一步：

- 看到 `/proc/fs/nfsfs/servers` 有条目，说明内核里已有活的 `nfs_client`，下一步 `cat /proc/fs/nfsfs/volumes` 拿 `nfs_server` 与挂载参数，再用 `findmnt -t nfs,nfs4` 对参数。
- 看到 `CONFIG_NFS_FS=y`，说明客户端编进核里但可能没有实例，下一步 `modprobe nfs` 后 `ls /proc/fs/nfsfs/` 确认，再 `grep CONFIG_NFS_V4 /boot/config-$(uname -r)` 看 COMPOUND 通不通。
- 看到 `mount.nfs` 二进制，说明用户态 helper 在，下一步 `ldd $(command -v mount.nfs)` 看 `libtirpc` 与 `libnfsidmap` 版本，并确认本机有没有 `rpc.mountd`。
- 看到 `unshare -Urn` 成功但 `mount -t nfs` 报 `EPERM`，说明卡在 `FS_USERNS_MOUNT` 门禁，下一步改在 init ns 里做，或换带补丁的内核。
- 看到 `dmesg` 里 `NFS: ... not responding` 或 `call_back` 字样，说明 RPC 已进解码层而不是被 VFS 拦住，下一步抓包对齐 record 边界。
- 看到 `/proc/net/rpc/nfs` 的 `proc3`/`proc4` 计数在涨，说明请求真的发出去了，下一步用两次采样的差值定位最热过程（通常是 `GETATTR`/`LOOKUP`/`READ`）。

## 核心知识点

### 1. RPC/XDR 解码的边界语义

`rpc_message` 只是把 `rpc_proc`、`argp`、`resp` 三个指针绑在一起交给 `rpc_call_sync()`；传输层完全不管语义，**所有长度校验都发生在 XDR 解码器里**，这是整个攻击面的地基。

| 字段 | 作用 | 越界相关 |
| --- | --- | --- |
| `p` | 当前解码位置 | 每次 `xdr_inline_decode` 前进 `XDR_QUADLEN(n)` |
| `end` | 当前 segment 的硬边界 | 判据是 `q > end` 就返回 NULL |
| `buf` | `xdr_buf`，head + pages + tail 三段 | 页路径靠 `buf->page_len` 另行限幅 |
| `iov`/`nwords`/`scratch` | 页向量与临时缓冲 | 6.x 已精简，读源码时最容易误判 |

- `xdr_inline_decode(xdr, n)` 等价于 `__xdr_inline_decode(xdr, XDR_QUADLEN(n))`，判据是 `q > xdr->end || q < p`，返回 NULL 表示"这段不在 inline head 里"，调用者必须转 `-EBADMSG`，不许继续解。
- `XDR_QUADLEN(n)` 定义为 `((n) + 3) >> 2`：一个 `0xffffffff` 的长度会让 `n + 3` 回绕成 2，`QUADLEN` 变成 0，等于"零长度通过检查但指针已消费"。
- 三类高频失配：(a) 把 `ntohl(*p)` 直接当字节数传给 `xdr_inline_decode` 而没有先限幅；(b) `xdr_read_pages(xdr, len)` 的 `len` 当页数用而没和 `page_len` 比；(c) 自己算 `p + nwords` 却漏了 `q < p` 的溢出判据（老版本确实只有 `q > end`）。
- `xdr_decode_hyper`/`xdr_decode_uint64`/`xdr_decode_array2`/`xdr_decode_opaque_fixed` 的共同前提是"调用前已经 inline 解码过足够的字"，跳过前置检查就是越界读。
- `xdr_read_pages()` 把 `len` 字节从页向量映射进 `xdr->iov` 并重设 `end`；`len` 超过真实 `page_len` 时只有部分版本给 `-EBADMSG`，其余版本会把 `end` 指到页数组之外。
- 编码方向的 `xdr_reserve_space()` 也会被"服务端要我回多大"间接影响（例如回显超大 `fattr4`），但受 `buf->buflen` 约束，优先级低于解码方向。
- 判定口诀：解码器里找不到 `if (len > LIMIT) return -EBADMSG;` 的地方，就是候选点；`LIMIT` 应当是协议常量而不是 `INT_MAX`。
- 复现时最有用的最小判据：喂一份"长度字段比实际数据少 4 字节"的响应，若客户端继续往后解而不是 `-EBADMSG`，说明该处对 `end` 的推进本身就是错的。
- `xdr_buf` 的 head 与 tail 在内核线性区、pages 是页向量，三段边界分别由 `head[0].iov_len`、`page_len`、`tail[0].iov_len` 给出；混用任意两个就会越界。
- `xdr_enter_page()` 之后解码器拿到的 `p` 不再受 `end` 保护，这是"页路径"比"inline 路径"更危险的结构性原因，`READ`/`READDIR` 都走它。

### 2. NFSv3 与 v4 的报文结构差异

`NFS_PROGRAM` 恒为 `100003`，靠 `version` 字段区分 v3/v4；挂载引导走 `MOUNT_PROGRAM=100005`，锁走 `NLM=100021`，这些常量在抓包里比路径名可靠得多。

| 版本 | 过程模型 | 入口 | 攻击面形状 |
| --- | --- | --- | --- |
| v3 | 单过程 + 固定参数 | proc 号直接选函数 | 22 个解码器线性铺开 |
| v4.0 | 单过程 COMPOUND=1 | `nfs_argop4[]` 数组 | `numops` 与逐 op 解码 |
| v4.1/v4.2 | COMPOUND + 会话 | `SEQUENCE=53` 前置 | session slot 表上界 |

- v3 过程号：`LOOKUP=3`、`ACCESS=4`、`READ=6`、`WRITE=7`、`READDIR=16`、`READDIRPLUS=17`、`FSSTAT=18`、`FSINFO=19`、`PATHCONF=20`、`COMMIT=21`。
- v3 挂载链：`MOUNTPROC3_MNT` 回 `mountres3{fhandle3, auth_flavors<>}`，客户端 `nfs_get_root()` 接着发 `FSINFO`(19) 与 `PATHCONF`(20)，这两条不回就挂不上。
- `fhandle3` 是不透明字节，长度上限 64（`NFS3_FHSIZE`），而客户端内部缓冲是 128（`NFS_MAXFHSIZE`），两个常量不一致本身就是一类 bug 的温床。
- v4 操作号：`OP_GETFH=10`、`OP_GETATTR=9`、`OP_LOOKUP=15`、`OP_READ=25`、`OP_WRITE=38`，解码器按 `decode_op_hdr()` 逐条推进 `numops`。
- 回包 `numops` 小于请求、或中间某条 `status` 非 0 时，客户端靠 `res->status` 提前返回；"被截断的 COMPOUND"是最容易漏检的路径。
- v4.1 的 slot 上界来自服务端 `CREATE_SESSION` 的 `csa_fore_chan_attrs.ca_maxrequests`，客户端拿它去分配 `nfs4_slot_table`，这是"服务端决定客户端堆大小"的典型例子。
- v4 的 `fattr4` 是 bitmap + 变长属性和，每个 `decode_attr_*` 都要先读 bitmap 再按位解，bitmap 长度没有语义上限。
- 判据：抓包里 `program==100003 && version==4 && proc==1` 就是 COMPOUND 入口，`version==3` 时 proc 号直接等于语义。
- v4 的 `fattr4` 里 bitmap 是 `bitmap4<>`（长度 + 字数组），长度字段直接决定后面要解多少个属性，"服务端说多大就多大"在这里最短。
- v3 的 `post_op_attr` 与 `wcc_data` 是可选属性结构，`follows` 为 0 时后面一个字节都不该读；解码器若假定 `follows=1`，就会把下一个字段当属性错位解析。
- v4 请求用 `nfs_argop4[]`、回包用 `nfs_resop4[]`，元素类型不同却按同一顺序配对；服务端少回一个元素时，错位就发生在"按 numops 循环"的那一层。

### 3. nfs_inode / nfs_page / nfs_open_context / nfs_client

四个对象分属三层：`nfs_client` 按服务器共享、`nfs_inode` 按文件行走、`nfs_page` 按页行走、`nfs_open_context` 按 open 文件行走，跨层引用就是 UAF 的天然土壤。

| 对象 | 分配来源 | 关键字段 | 被谁持有 |
| --- | --- | --- | --- |
| `nfs_inode` | `nfs_inode_cachep` | `vfs_inode`、`fh`、`delegation` | inode 哈希与 dcache |
| `nfs_page` | `nfs_page_cachep` | `wb_page`、`wb_context`、`wb_list` | `nfs_pageio_descriptor` |
| `nfs_open_context` | `alloc_nfs_open_context()` | `state`、`cred`、`dentry` | `file->private_data` |
| `nfs_client` | `nfs_alloc_client()` | `cl_count`、`cl_addr`、`cl_delegations` | IDR + `nfs_server` |

- `nfs_inode` 内嵌 `struct inode vfs_inode`，`NFS_I()` 就是 `container_of(inode, struct nfs_inode, vfs_inode)`，所以一次越界写就能覆盖 `i_ino`/`i_op`/`i_sb`。
- `nfs_fhget()` 把服务端给的 `nfs_fh`（`size` + `data[128]`）当哈希键插进 `nfsi->fh`，fh 的每个字节都由攻击者决定，客户端只校验长度。
- `nfs_page` 带 `kref`、`wb_page`、`wb_context`（指向 `nfs_open_context`）、`wb_cred`、`wb_list`、`wb_index`，进 `SLAB_HWCACHE_ALIGN` 后实际 slot 比 `sizeof` 大。
- `nfs_page` 的"组"机制用 `wb_head`/`wb_this`/`PG_SUBREQUEST` 三件套，`nfs_page_group_init()` 与 `nfs_page_group_sync_on_bit()` 的位同步是双重释放高发区。
- `nfs_open_context` 持有 `nfs4_state` 与 `rpc_cred`，`put_nfs_open_context()` 是唯一释放路径，误配 `file->private_data` 就 double-free。
- `nfs_client` 按 (nfsversion, 地址, hostname, netns) 在 IDR 里复用，`cl_count` 是引用计数；同服务器多挂载点共享一个 client。
- 影响面推论：一个畸形回包污染的是共享的 `nfs_client`，**所有挂在该 client 上的挂载点一起中招**，不需要重复触发。
- 判据：`/proc/fs/nfsfs/servers` 一行 = 一个 `nfs_client`，`/proc/fs/nfsfs/volumes` 一行 = 一个 `nfs_server`，两者的 `nets` 列能直接看出 netns 归属。
- 三层引用的释放顺序是硬契约：`nfs_page` 必须先于 `nfs_open_context` 释放，反过来就是 `wb_context` 悬空；这条顺序在正常路径由 `nfs_release_page()` 保证，在异常路径没人保证。
- `nfs_inode` 的 `fh` 是结构体本体而不是指针，`data[128]` 一旦越界，踩到的就是 `nfs_inode` 里的相邻成员，同一次越界往往同时破坏哈希键与 inode 元数据。
- `nfs_client` 的 IDR 用 32 位 id 索引，`nfs_get_client()` 命中缓存时只加 `cl_count` 不重建连，所以"第二次挂载不再触发"是语义而不是 bug，别在这上面浪费调试时间。

### 4. 缓存、pageio 与 delegation 的信任假设

页缓存是 NFS 客户端的"事实数据库"：内容来自服务端回包，客户端只在提交时才回头问一句，中间窗口里的信任完全靠自己维护。

- 读路径：`nfs_read_folio()` → `nfs_pageio_init_read()` → `nfs_pageio_add_request()` → `rpc_call_async()`；写路径 `nfs_writepages()` 走 `nfs_pageio_init_write()`。
- `nfs_pageio_descriptor` 用 `pg_mirror_count`/`pg_list` 支持 pNFS 多镜像，`pg_ops->pg_do_io` 之前所有 `nfs_page` 都挂在 desc 上，"断开"与"完成"的时序差就是 UAF 窗口。
- `-o soft,timeo=1,retrans=0` 让 RPC 立即失败，writeback 未完成时 `nfs_zap_caches()`/`nfs_invalidate_mapping()` 会回收页对象，制造经典竞态。
- `nfs_page_group_init()`/`nfs_page_group_destroy()` 维护组结构，子请求销毁后 `wb_head` 仍可能被别处引用，是"半释放"状态的来源。
- 缓存一致性靠 `nfsi->cache_validity` 的位（`NFS_INO_INVALID_DATA`/`NFS_INO_REVAL_PAGECACHE`），服务端可以延迟回 `GETATTR` 让这些位长期不翻转。
- `CONFIG_NFS_FSCACHE` 打开后本地落盘，缓存键里含 fh 字节，又一条"服务端控制键"的路径。
- delegation（`struct nfs_delegation`）是服务端给的"可以本地缓存"许可，`cl_delegations` 用 rbtree 按 stateid 索引，`nfs_inode->delegation` 回指。
- 回调通道 `NFS4_CALLBACK_PROGRAM=0x40000000`（version 1），`cb_recall`/`cb_layoutrecall`/`cb_sequence` 用服务端在 `CREATE_SESSION` 里给的地址与 sessionid 反查 `nfs_client`。
- 信任假设的破口：客户端默认"能连上我 callback 端口的一定是我挂的那个服务端"，`cb_sequence` 只校验 `slotid <= max_slotid`，不校验对端身份。
- 后果：伪造 callback 能让客户端对**任意 inode** 发起 recall/return，等于把"服务端可控"扩大成"任何能连上回调端口的人可控"。
- 判据：`dmesg | grep -i callback` 与 `ss -tnp | grep 2049` 对照，看有没有非预期的入站连接。
- `nfs_pageio_complete()` 会一次性把 desc 里的请求全发出去；中途 `pg_error` 被置位时，剩余请求只被"标脏"而不释放，这部分对象在卸载时最容易变成孤儿。
- delegation 回收走 `nfs_inode_return_delegation()` → `nfs4_proc_delegreturn`，stateid 来自服务端；伪造 stateid 能把客户端推进 `seqid` 递增与重传路径，是一条不需要越界就能扰动状态的思路。
- 短读（`READ` 回包的 data 长度小于 `count`）会进 `nfs_readpage_retry()`，它用 `hdr->args.offset` 与 `good_bytes` 重算窗口，这里的偏移运算是历史上出过问题的地方。
- `nfs_invalidate_mapping()` 与 `nfs_zap_caches()` 会清 `cache_validity` 并截断映射；若此刻仍有 `nfs_page` 挂在 desc 上，`wb_page` 指向的页已被回收，就是标准 UAF。

### 5. 无特权挂载与 fs_context 解析

先把结论说死：`mount -t nfs` 在非 init 用户命名空间里**默认不可行**，卡点是 `nfs_fs_type.fs_flags` 不含 `FS_USERNS_MOUNT`，子 userns 里 `ns_capable(CAP_SYS_ADMIN)` 成立也不放行，`mount(2)` 直接 `-EPERM`。

- 例外一：下游内核或题目补丁显式加了 `FS_USERNS_MOUNT`（部分发行版为容器场景打过），此时 `unshare -Urn` 后真能挂。
- 例外二：你在 VM 内是 init ns 的 root（大多数内核 pwn 题就是这种形态），门禁根本不存在。
- 例外三：题目自建 fs_type 包装了 NFS 调用（自定义 mount 接口），门禁落在包装层而不是 NFS 层。
- 实测判据：`unshare -Urn sh -c 'mount -t nfs 127.0.0.1:/ /mnt'`，`EPERM` 是策略拒绝，`ECONNREFUSED`/`ETIMEDOUT` 是已过门禁进了 RPC 层——**用 errno 区分"没权限"和"协议没通"**。
- 新挂载 API 路径：`fsopen("nfs")` → `fsconfig(FSCONFIG_SET_STRING, "source"/"addr"/"vers"/"proto"/"port"/"mountport"/"mountproto"/"nolock")` → `fsconfig(FSCONFIG_CMD_CREATE)` → `fsmount()`。
- `struct nfs_fs_context` 是解析后的中间态（`server`/`nfs_client`/`version`/`minorversion`/`addresses`/`clone_data`），老式文本串由 `nfs_parse_mount_string()` 喂进去。
- 两套入口的参数名与类型并不完全等价，做 fuzz 时以 `fsconfig` 的枚举为准，别以 `mount.nfs` 的 man 页为准。
- `MS_NOSUID`/`MS_NODEV` 是 userns 挂载的强制缓解，但它只挡 setuid 执行，不挡内核对象层面的越界。
- 挂载点伪造之一（服务端侧）：`MOUNTPROC3_MNT` 回的 `fhandle3` 字节完全由攻击者写，客户端把它当"服务器根的 inode 身份"，不做任何可验证性检查。
- 挂载点伪造之二（客户端侧）：先 `mount` 到 `/mnt`，再 `mount --bind` 别的目录覆盖，旧 `struct path` 仍被 `nfs_file_private` 与已打开的 fd 持有，形成"路径与对象解耦"。
- 判据：`findmnt -no FSTYPE,SOURCE,TARGET` 与 `/proc/self/mountinfo` 的 major:minor 对照，能看出 bind 覆盖造成的双重身份。
- 老 helper 会先用 `rpcbind` 查 `mountd` 端口，除非显式给 `mountport`；假服务端不注册 rpcbind 时，这一步就是"第一处必须绕过的地方"，也是 `ETIMEDOUT` 最常见的来源。
- `fsconfig` 单键的值长度受 `PAGE_SIZE` 限制，但键与键之间的语义冲突（`vers=4` 配 `minorversion=2`）不会被解析层拒绝，只会到建连时炸。

### 6. 复现与利用路线

自写服务端是这个方向唯一现实的门：内核客户端只会"解"不会"报错"，你给它什么字节它就按字节理解，畸形 XDR 完全由你构造。

- 骨架：`socketserver.ThreadingTCPServer`，每条 RPC 前加 4 字节 record mark（`0x80000000 | len`，最高位置 1 表示最后一片）。
- v3 必须实现：`NULL(0)` 空回、`FSINFO(19)`、`PATHCONF(20)`、`GETATTR(1)`；缺任何一个 `mount` 就失败。
- v4 必须实现：`COMPOUND(1)` 里同时答 `PUTROOTFH`+`GETFH`+`GETATTR`，v4.1 还要先过 `EXCHANGE_ID` 与 `CREATE_SESSION`。
- 变异收益排序：`FSINFO` 的 `rtmax`/`wtmax`/`dtpref` > `READ(6)` 的 `count` 与 data 长度 > `READDIR(16)` 的 dirent 链 > v4 `fattr4` 的 bitmap 长度。
- 触发序：挂上后 `cat`/`dd` 打读路径，`cp`/`echo` 打写路径，`ls` 打 READDIR，`-o soft` 缩短超时便于快速重试。
- 观测栈：`CONFIG_KASAN=y` + `sysctl kernel.panic_on_warn=1` + 启动参数 `slab_nomerge`（不开合并，`nfs_page` 才保留独立 cache）。
- `object_size` 用 `/sys/kernel/slab/nfs_page/object_size` 读，别用 `sizeof(struct nfs_page)`；`SLAB_HWCACHE_ALIGN` 会让实际 slot 更大。
- 越界读目标：先泄 `nfs_client`/`nfs_server` 里的 `cl_addr`、`cl_ipaddr`、`i_sb`，拿到内核地址再谈写。
- UAF 占位：按 `object_size` 选 `msg_msg`/`setxattr`/`user_key_payload`，同 cache 同大小优先，跨 cache 需要先确认未合并。
- `nfs_page` 覆写优先级：`wb_page`（换成任意 `struct page *` → 任意物理页读写）> `wb_context->cred`（提权）> `wb_list`（链表注入）。
- 判据：`/sys/kernel/slab/nfs_page/aliases` 为空说明 cache 未合并，跨 cache 路线成立；非空就只能同 cache 打。
- 复现脚本要把"服务端"和"触发端"拆成两个进程：服务端崩了不影响触发端，才能反复二分定位到底是哪个字段。

## 攻击链与解题流程

整条链只有五步，顺序不能颠倒：前三步是"把合法通路打通"，后两步才是"打坏它"。任何一步跳过都会导致后面的崩溃无法归因。

- 能力确认 → 假服务端可用 → XDR 对齐 → 单字段变异 → 对象生命周期。
- 前三步的产物是"可复现的挂载 + 可读的抓包"，后两步的产物是"带函数名的 KASAN 栈 + 可控占位"。
- 五步全部在 init ns 或 VM 内完成；userns 挂载只在例外内核上成立，不要把它当前提。

### Step 1：确认内核能力与既有实例

**目的**：判断题目是否真把 NFS 客户端编进内核，以及有没有现成的 `nfs_client` 可以复用（复用能省掉 mount 权限这一关）。
**命令**：`grep -E 'CONFIG_(NFS|SUNRPC)' /boot/config-$(uname -r); ls -l /proc/fs/nfsfs/; cat /proc/fs/nfsfs/servers`
**失败分支**：`/proc/fs/nfsfs` 不存在说明客户端没编入或 `=m` 未加载，`modprobe nfs` 后再看；配置里连 `m` 都没有就直接换方向，别硬做。

### Step 2：起最小假服务端，先让挂载成功

**目的**：拿到"已挂载"状态；之后所有攻击都由回包驱动，不再需要任何 syscall 权限。
**命令**：`./fakenfs.py --port 2049 --mountport 2050 & mount -t nfs -o vers=3,nolock,proto=tcp,port=2049,mountport=2050,mountproto=tcp 127.0.0.1:/ /mnt`
**失败分支**：`-EPERM` 是权限门禁（见知识点 5）；`-ETIMEDOUT` 是 `FSINFO`/`PATHCONF` 没回或 record mark 少了高置位；`-EIO` 是 XDR 长度与 record 长度不一致。

### Step 3：校准 XDR 边界，先让合法响应跑通

**目的**：确认你的编码器与客户端解码器"逐字节对齐"，否则后面所有崩溃都无法归因。
**命令**：`tcpdump -i lo -nn -s0 -w nfs.pcap 'port 2049 or port 2050'`，随后 `tshark -r nfs.pcap -d tcp.port==2049,rpc -V`
**失败分支**：tshark 解不出字段，大概率是 record mark 或 opaque 的 4 字节 padding 错了；用 `strace -f -e trace=read,write` 看客户端实际读到的字节数来定位是"多发"还是"少发"。

### Step 4：定向变异，把崩溃收窄到单个解码函数

**目的**：让 KASAN 的栈指向具体解码器，而不是"某处 slab-out-of-bounds"这种无法利用的报告。
**命令**：`dmesg -w | grep -E 'KASAN|BUG|RIP:'`，配合"一次只改一个字段"的循环（`rtmax` → `count` → bitmap 长度）。
**失败分支**：只报 `-EBADMSG` 没有 KASAN，说明该校验点已被修，换字段；只出 `WARNING` 不 panic，用 `sysctl -w kernel.panic_on_warn=1` 让它停下，避免日志被后续输出冲掉。

### Step 5：对象生命周期与利用

**目的**：把"能崩"升级成"能控"，核心是对象尺寸、释放时机、占位对象三者对齐。
**命令**：`pahole -C nfs_page vmlinux`（或 `gdb vmlinux -ex 'ptype /o struct nfs_page'`）拿尺寸与偏移，再按 `object_size` 选占位对象。
**失败分支**：占位进不了同一 cache，先确认 `slab_nomerge` 开了没；`nfs_page_cachep` 的 `SLAB_HWCACHE_ALIGN` 会让实际 slot 比你算的大，用 `/sys/kernel/slab/nfs_page/object_size` 校准而不是猜。

## 常见变体与绕过

- **单过程轰炸**：v3 用 `LOOKUP`/`READDIR` 单过程直接打解码器，甚至可以绕过"挂载成功"这一步只发 RPC——判据是抓包里 proc 号固定且没有 `FSINFO`。
- **截断 COMPOUND**：请求 `PUTROOTFH|GETFH|GETATTR`，回包只给 `numops=1` 且 `status=0`，逼出客户端 `res` 未初始化路径——判据是 `dmesg` 里解码器返回 `-EBADMSG` 或 KMSAN 报 uninit。
- **fhandle 长度错配**：协议上限 64 而内部缓冲 128，服务端回 65–128 字节 fh 让长度在两个常量间来回穿越——判据是挂载成功但 `fh->size` 明显超过 64。
- **超长 opaque padding**：`xdr_decode_opaque_fixed` 只按 4 字节对齐跳，长度字段未限幅时 `p` 越过 `end` 仍被当有效指针——判据是崩溃地址落在 `sk_buff` 尾部而非 slab 对象内。
- **soft + retrans=0 自伤竞态**：让 RPC 立即超时，在 writeback 未完成时卸载或失效页缓存，制造 `nfs_page` UAF——判据是 `dmesg` 出现 `use-after-free` 且栈里有 `nfs_page`。
- **伪造 callback 端口**：v4.1 服务端在 `CREATE_SESSION` 里指定回调地址，客户端连回却不校验对端身份，可自造 `cb_sequence` 打 slot 表——判据是 `ss -tnp` 出现非预期到 2049 的入站连接。
- **legacy 参数穿越**：老 `mount -t nfs` 文本串经 `nfs_parse_mount_string()` 进 `nfs_fs_context`，与 `fsconfig` 版本参数名不对等处会"设了但没生效"——判据是 `findmnt -no OPTIONS` 与预期不符。
- **跨 netns client 复用**：同 (地址, hostname, version) 的 `nfs_client` 在 netns 维度若被错误共享，一个 netns 的挂载能摸到另一个的 client——判据是 `unshare -n` 后 `cat /proc/fs/nfsfs/servers` 仍看到旧条目。

## 工具与脚本模板

下面 12 条按"确认能力 → 起服务端 → 观测 → 定位对象"的顺序排，前四条决定这题能不能做，后八条决定做得快不快。

    - `grep -E 'CONFIG_(NFS|SUNRPC)' /boot/config-$(uname -r)`：确认 `CONFIG_NFS_FS`/`CONFIG_NFS_V4`/`CONFIG_NFS_V4_1`/`CONFIG_SUNRPC_GSS` 是 `y` 还是 `m`，`m` 要配合 `modprobe nfs`。
    - `ls -l /proc/fs/nfsfs/ && cat /proc/fs/nfsfs/servers /proc/fs/nfsfs/volumes`：看既有 `nfs_client`/`nfs_server`，`nets` 列暴露 netns 归属。
    - `cat /proc/net/rpc/nfs`：`proc3`/`proc4` 每过程的调用计数，用两次采样差值确认哪条过程最热。
    - `mount -t nfs -v -o vers=3,nolock,proto=tcp,port=2049,mountport=2050 127.0.0.1:/ /mnt`：`-v` 打印 helper 实际下发的参数，`nolock` 跳过 NLM 与 statd。
    - `tcpdump -i lo -nn -s0 -w nfs.pcap 'port 2049 or port 2050'`：双向全包，`-s0` 必须，否则大 RPC 回包被截断。
    - `tshark -r nfs.pcap -d tcp.port==2049,rpc -V`：用 RPC dissector 校验 record mark 与 XDR 对齐，比肉眼数 4 字节快得多。
    - `strace -f -e trace=mount,fsopen,fsconfig,fsmount`：确认走老 helper 还是新挂载 API，并拿到准确 errno。
    - `dmesg -w | grep -iE 'nfs|sunrpc|callback|KASAN'`：崩溃与 RPC 错误都从这里出，`-w` 跟随避免漏掉重启后的日志。
    - `pahole -C nfs_page vmlinux` 或 `gdb vmlinux -ex 'ptype /o struct nfs_page'`：拿 `wb_page`/`wb_context` 的字节偏移。
    - `cat /sys/kernel/slab/nfs_page/object_size /sys/kernel/slab/nfs_page/aliases`：判断 cache 是否被合并，`aliases` 非空说明跨 cache 不可行。
    - `modprobe nfsd && rpc.nfsd 8 && exportfs -o rw,no_root_squash '*:/srv/nfs'`：起合法 nfsd 做基线，用来区分"客户端 bug"和"我协议写错"。
    - `bpftrace -e 'kprobe:nfs_*{ @[func] = count(); }'`：在客户端函数上计数，确认哪条解码路径真的被走到。

```python
import struct
def rec(body, last=True):          # RPC 记录标记：最高位置 1 表示最后一片
    return struct.pack(">I", len(body) | (0x80000000 if last else 0)) + body
def u32(*v):                       # XDR uint32 序列
    return b"".join(struct.pack(">I", x) for x in v)
def opaque(b):                     # XDR opaque<>：长度 + 数据 + 补到 4 字节
    return u32(len(b)) + b + b"\x00" * ((-len(b)) % 4)
FSINFO = u32(0, 0) + u32(1 << 20, 1 << 20, 1 << 20, 1 << 20, 0, 1 << 20, 0)
# u32(0) 是 status，u32(0) 是 post_op_attr follows=0；之后依次 rtmax/rtpref/rtmult/wtmax/wtpref/wtmult/dtpref
```

## 易错点与验证

下表六行覆盖了实际排障中出现频率最高的失败形态，先按"现象"列对号入座，再按"对策"列动手。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `mount -t nfs` 返回 `EPERM`，dmesg 无任何 nfs 日志 | `nfs_fs_type` 未设 `FS_USERNS_MOUNT`，子 userns 的 `CAP_SYS_ADMIN` 不放行 | 在 init ns 用 root 或换 VM；先查 `fs_flags` 再改命令 |
| `mount` 返回 `ETIMEDOUT` | 假服务端没回 `FSINFO`/`PATHCONF`，或 record mark 最高位置 0 | 用 `tshark` 的 `rpc` dissector 对齐后再重发 |
| `mount` 返回 `EIO`，dmesg 报 `not responding` | XDR 长度与 record 长度不一致，客户端直接 `-EBADMSG` | 每条回包保证 `len(rec)` 等于 record mark，opaque 补 padding |
| 崩溃只在第一次 `mount` 出现，重试不崩 | `nfs_client` 被 IDR 复用，第二次走缓存路径不再分配 | 每次测试 `umount` 后 `echo 3 > /proc/sys/vm/drop_caches`，必要时重建 netns |
| KASAN 报的地址不在 `nfs_page` 附近 | `slab_nomerge` 没开，`nfs_page_cachep` 被并进通用 cache | 加 `slab_nomerge` 启动参数，用 `aliases` 复核 |
| 越界读只拿到 NULL 页，读不到可控数据 | `xdr_inline_decode` 返回 NULL 后上层直接 `-EBADMSG`，没走到页映射 | 转打 `xdr_read_pages`/`READ` 的页路径，或改打写路径的 `nfs_page` |

- 验证：`cat /proc/fs/nfsfs/servers` 出现你伪造的 `127.0.0.1` 且版本列正确，说明 `nfs_client` 建成功了。
- 验证：`strace -e trace=mount` 的 errno 与判读一致（`EPERM`=门禁、`ETIMEDOUT`=协议、`EIO`=XDR），三类问题在命令层面就分开了。
- 验证：`tshark -d tcp.port==2049,rpc -V` 能把你的回包解到字段级，否则客户端同样解不动，先修编码再谈变异。
- 验证：`dmesg` 无 KASAN 但 `/proc/net/rpc/nfs` 的 `proc3` 计数在涨，说明请求真的到了解码器而不是被上层拦掉。
- 验证：`umount -f /mnt` 后 `/proc/fs/nfsfs/servers` 条目消失、`/sys/kernel/slab/nfs_page/objects` 归零，说明对象生命周期闭合，没有泄漏掩盖 UAF。

## 进阶方向

- 把 `nfs4_xdr_dec_compound` 的 `fattr4` 展开成"bitmap 长度 × 属性类型"的二维表，逐个检查 `decode_attr_*` 有没有语义限幅。
- pNFS（`CONFIG_NFS_V4_1` 的 `LAYOUTGET`/`LAYOUTRETURN` 与 layout driver）是 v4 里最少被读的代码，layout 段解析值得单独做一遍。
- GSS 路径：启用 `CONFIG_SUNRPC_GSS` 后，`gss_krb5_import_ctx` 与 `svcauth_gss` 的 token 解析是独立攻击面（需要 keytab 与 KDC）。
- 回调服务器 `nfs_callback_up()` 的 slot 表复用与 `cb_sequence` 的 `slotid` 校验，能否伪造 recall 让客户端对任意 inode 失效。
- `xprt` 层：`xs_tcp_read_calldir` 的 record 分片重组与单记录长度上限，能否用多分片绕过整体包长检查。
- 跨 netns 的 `nfs_client` 复用语义：`nfs_get_client()` 的 `net` 键在不同版本里是否真的隔离。
- 用 KFENCE 替代 KASAN 做长时间 fuzz（低开销采样），抓偶发 UAF 更现实，代价是覆盖率下降。
- 把 `mount3` 与 `nfs3` 两个程序号的服务端做成可录制/重放的回放器，用真实服务器的合法回包做种子，只对单个字段做位翻转，比从零构造更容易命中边界。

## 参考来源

- RFC 5531：RPC 第二版协议规范（记录标记、认证、消息体语义）
- RFC 4506：XDR 外部数据表示标准（`XDR_QUADLEN` 与 opaque 对齐的来源）
- RFC 1813：NFS 第三版协议规范（过程号、fattr3、FSINFO/PATHCONF 结构）
- RFC 8881：NFS 第四版第一小版协议（COMPOUND、会话与回调通道）
- Linux 内核源码目录 `fs/nfs/`、`net/sunrpc/`、`include/linux/sunrpc/xdr.h`，以及对比用的 `fs/nfsd/`
- `pahole`/`dwarves` 工具与 `nfs-utils`（`mount.nfs`、`rpc.mountd`、`exportfs`）手册页
