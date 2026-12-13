---
title: "CTF Pwn - Linux CAN/BCM 套接字：报文单元与广播管理器堆攻击面"
categories: ["pwn"]
topics:
  - "CAN_RAW 与 CAN_BCM 套接字结构与分配来源"
  - "bcm_op/bcm_sock 定时器与引用计数"
  - "cangw 转发表与 netlink 配置面"
  - "vcan 软接口下的本地复现环境"
signals:
  - "内核配置 CONFIG_CAN=y 且 /proc/net/can/rcvlist_all 可读"
  - "可创建 vcan 接口（ip link add dev vcan0 type vcan）"
  - "存在 socket(PF_CAN, SOCK_DGRAM, CAN_BCM) 相关字符串或 socketcall"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux CAN/BCM 套接字：报文单元与广播管理器堆攻击面

> **适用版本**：Linux 5.10 – 6.12 的 net/can 子系统（含 CAN_RAW、CAN_BCM、CAN_GW、vcan）
> **最后更新**：2026-12-10
> **覆盖**：can_frame 与 canfd_frame 布局、raw_sock/bcm_sock/bcm_op 分配、hrtimer 与释放竞态、cangw 转发表 UAF、vcan 复现环境、堆占位与提权路线
> **参考**：Linux 内核 Documentation/networking/can 章节、UAPI 头 linux/can.h 与 linux/can/bcm.h、can-utils 手册页、ISO 11898-1 帧格式规范、内核 net/can 源码树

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

这类题通常给内核镜像 + initramfs，不给任何硬件，胜负点全在"能不能在软接口上造出 CAN 流量"。先按下面几句判读：

- `/proc/net/can/stats`、`/proc/net/can/rcvlist_all` 存在，说明 CAN 核心编进内核，没接硬件也能走 vcan。
- `/sys/class/net` 下出现 `vcan0`、`vxcan0`，或 init 脚本里自己 `ip link add ... type vcan`，说明出题人特意抬了软接口。
- `socket(PF_CAN, ...)` 返回非负且 `/proc/net/protocols` 里 `CAN` 行 `used` 不为 0，说明从用户态到协议栈的路径是通的。
- seccomp 白名单放过 `socket` 首参或干脆写成 `AF_CAN = 29`，几乎等于明示"从 CAN 栈打"。
- `kallsyms` 里能 grep 到 `bcm_rx_handler`、`cgw_rcv`、`raw_rcv`，说明对应模块没被裁掉。

看到 `/proc/net/can/rcvlist_all` 里有 `raw`、`bcm` 条目，说明存在活动的接收过滤器链，下一步数 `can_rx_register` 挂了多少个 receiver。
看到 `CAN_BCM` 或 `SOCK_DGRAM` 与 `PF_CAN` 同时出现，说明广播管理器暴露，下一步查 `bcm_tx_setup`/`bcm_rx_setup` 的属性解析与上限。
看到 `cangw`、`cgw_job` 字样，说明 rtnetlink 的 `RTM_NEWROUTE`（`family AF_CAN`）可用，下一步查转发表删除路径的同步方式。
看到 oops 里点名 `kmalloc-256` 或 `kmalloc-cg-256`，说明 `bcm_op` 落在通用 slab，下一步算 `sizeof(struct bcm_op)` 并挑同档占位对象。
看到 `hrtimer`、`bcm_tx_timeout_handler` 出现在调用栈，说明定时器是主战场，下一步确认 `hrtimer_cancel` 与 `kfree` 的先后。
看到 `unregister_candev` 与 `can_rx_unregister` 同栈出现，说明设备热拔路径可能残留 receiver，下一步查 `dev_put` 是否配对。

## 核心知识点

### 1. CAN 数据模型：can_frame 与 canfd_frame

- 经典帧在用户态是 `struct can_frame`，固定 16 字节：`can_id` 4 字节、`can_dlc` 1、`__pad` 1、`__res0` 1、`__res1` 1、`data[8]` 8，末尾按 8 字节对齐，`sizeof` 恰为 16，等于 `CAN_MTU`。
- 5.11 之后 `__res0`/`__res1` 被重命名为 `len8_dlc`（承载 CAN FD 的 DLC 扩展），字段宽度没变，老 exp 里按偏移 6 读的那一字节就是它。
- `can_dlc` 语义是数据长度码，经典帧 0–8；`can_dropped_invalid_skb` 会检查 `can_dlc > CAN_MAX_DLEN` 并直接丢包，所以伪造 skb 长度就是绕过检查的第一个入口。
- CAN FD 帧是 `struct canfd_frame`，固定 72 字节：`can_id` 4、`len` 1、`flags` 1、`__res0` 1、`__res1` 1、`data[64]` 64，等于 `CANFD_MTU`。
- 内核靠 `skb->len` 分派：16 走经典路径，72 走 FD 路径，中间长度被拒，因此长度字段本身就是类型标签。
- `can_id` 的高 3 位是标志位（bit31/30/29）：`CAN_EFF_FLAG` 0x80000000 表示扩展帧，`CAN_RTR_FLAG` 0x40000000 表示远程请求帧，`CAN_ERR_FLAG` 0x20000000 表示错误帧。
- 标志位之外靠掩码取值：`CAN_EFF_MASK` 0x1FFFFFFF（29 位扩展 ID）、`CAN_SFF_MASK` 0x000007FF（11 位标准 ID）、`CAN_ERR_MASK` 0x1FFFFFFF。
- 错误帧的 `data[8]` 被解释成位图：`CAN_ERR_TX_TIMEOUT` 0x01、`CAN_ERR_LOSTARB` 0x02、`CAN_ERR_CRTL` 0x04、`CAN_ERR_BUSERROR` 0x80、`CAN_ERR_RESTARTED` 0x100。
- `canfd_frame.flags` 只有两位有效：`CANFD_BRS` 0x01（比特率切换）、`CANFD_ESI` 0x02（错误状态指示），保留位内核不校验是否为 0。
- 过滤器是 `struct can_filter`，8 字节的 `can_id` + `can_mask`，匹配式 `(frame.can_id & mask) == (filter.can_id & mask)`；`CAN_INV_FILTER` 0x20000000 可把匹配取反，仅 raw 套接字支持。
- 两种帧的 `can_id` 都在偏移 0，所以可以先读 4 字节判标志位，再决定按哪种结构继续解析。
- 用户态 `<linux/can.h>` 必须与内核 UAPI 完全一致，版本错配会让 `setsockopt` 的 optlen 校验失败并返回 `EINVAL`。
- 16/72 这两个定长值是后面所有堆布局的标尺：`bcm_op->frames` 的元素尺寸 `cfsiz` 恰好取 16 或 72。
- 长度固定意味着"用报文内容当长度"的代码都值得怀疑，审计时优先抓 `cfsiz`、`can_dlc`、`len` 参与 memcpy 的位置。
- 内核在接收路径用 `can_skb_prv(skb)->ifindex` 记住来源接口，`raw_rcv` 靠它填 `cmsg`，伪造 skb 时这个字段必须与真实 `dev` 一致。
- 经典帧与 FD 帧的 `data` 都从偏移 8 开始，长度分别是 8 与 64，`memcpy` 尺寸参数一旦混用就是堆越界。
- 字节序上 `can_id` 在内存里按主机序存放，`candump` 打印时才转十六进制，跨架构移植 exp 时不要顺手加 `htonl`。
- CAN XL 要到 6.x 后期才进主干，帧头 88 字节，题目内核若在 6.10 以上要先确认 `CANXL_MTU` 是否启用，误判会让整个布局错位。
- 用户态可以用 `struct` 模块按 `"=IBBBB8s"` 打包，`=` 关闭对齐，避免 64 位下 `I` 之后被补 4 字节的坑。
- 审计时看到 `data[CAN_MAX_DLEN]` 与 `data[CANFD_MAX_DLEN]` 同时出现，先确认该函数按 `skb->len` 还是按 `can_dlc` 分支，两者不一致就是经典洞。

### 2. 套接字对象与 slab 归属

- `CAN_RAW` 对应 `struct raw_sock`，由 `raw_create` → `sk_alloc(net, PF_CAN, GFP_KERNEL, &raw_proto, kern)` 分配，实际走 `sk_prot_alloc`，尺寸向上取整后通常落 kmalloc-1k。
- `raw_sock` 关键字段：`filter`（`struct can_filter *`，用户可配数组）、`count`（过滤器个数）、`dfilter`（单过滤器内联副本）、`err_mask`、`loopback`、`notifier`。
- 接收注册走 `can_rx_register(net, dev, can_id, can_mask, func, data, ident, &rx_register)`，把 `struct can_rx_register` 挂进 `dev->can.rx_alldev_list` 或设备私有链，回调是 `raw_rcv`。
- `CAN_BCM` 对应 `struct bcm_sock`：`bound`、`ifindex`、`rx_ops`/`tx_ops` 两条 `list_head`、`notifier`、`dropped_usr_msgs`、`procname[33]`，同样由 `sk_alloc` 分配，落 kmalloc-1k 档。
- 真正的高频目标是 `struct bcm_op`：`bcm_tx_setup`/`bcm_rx_setup` 里 `kzalloc(sizeof(*op), GFP_ATOMIC)`，5.x/6.x 上 `sizeof` 约 0x100–0x140，稳定落 kmalloc-256。
- `bcm_op` 字段：`list`、`ifindex`、`can_id`、`flags`、`count`、`nframes`、`currframe`、`frames`（`struct canfd_frame *`）、`frames_abs`/`frames_filtered`、`ival1`/`ival2`、`kt_ival1`/`kt_ival2`、`rx_stamp`、`rx_ifindex`、`cfsiz`，以及两个内嵌 `struct hrtimer`：`timer` 与 `thrtimer`。
- 第二个堆对象是报文数组：`op->frames = kmalloc_array(nframes, cfsiz, GFP_ATOMIC)`，`cfsiz` 取 `CAN_MTU` 或 `CANFD_MTU`。
- `nframes` 直接决定 slab 档位：16×16=256 落 kmalloc-256，32×16=512 落 kmalloc-512，64×16=1024 落 kmalloc-1k；FD 下 3×72=216 落 256，8×72=576 落 1k。
- `op` 与 `op->frames` 分属不同 slab，UAF 时两者要分别占位，这是多数 exp 的核心分配难题。
- `struct can_rx_register` 本身很小，多数版本内联在 `raw_sock` 里，一般不作为主战场，但它挂在 netdev 上，设备销毁顺序就是次生 UAF 来源。
- `struct net_device` 由 `alloc_netdev_mqs` 分配并带私有区，vcan 的 `struct vcan_priv` 极小，设备对象本身落 kmalloc-4k/8k，通常不当占位目标。
- `sk_alloc` 是否带 `SLAB_ACCOUNT` 取决于 memcg 上下文，容器里常见 `kmalloc-cg-` 前缀，跨环境复现前必须先确认前缀。
- 查档位最快的方式是 `grep -E 'kmalloc-256|kmalloc-1k' /proc/slabinfo`，配合 `slub_debug=U` 还能看到每次 alloc/free 的调用栈。
- `bcm_op` 里 `frames` 是唯一指针，`kfree(op)` 之前必须 `kfree(op->frames)`，少一步是泄漏，顺序反了就是 UAF。
- 两个 `struct hrtimer` 占掉 op 的大半，所以 `sizeof(struct bcm_op)` 对高精度定时器配置很敏感，换内核必须重新 `pahole`。
- `bcm_sock->procname[33]` 是 `/proc/net/can/bcm` 的条目名，长度固定，写超界会踩到 slab 邻居，是历史审计点之一。
- `raw_sock->filter` 由 `kmalloc_array(count, sizeof(struct can_filter), GFP_KERNEL)` 分配，`count` 可达数百，能落到 kmalloc-2k/4k。
- `can_rx_register` 的 `ident` 是 `unsigned long`，`/proc/net/can/rcvlist_all` 按 `%lx` 打印，泄漏的地址信息正来自这里。
- 对象尺寸随配置漂移（`CONFIG_DEBUG_OBJECTS`、`CONFIG_NET_NS` 都会加字段），exp 最好运行时用 `slabinfo` 反推，不要硬编码。

### 3. 生命周期、定时器与释放竞态

- 建 op：`bcm_tx_setup` 先解析 `ifindex`、`can_id`、`nframes`、`ival1`/`ival2`、帧数组，校验 `nframes` 非零且不超上限，然后 `kzalloc` 出 op。
- 紧接着 `hrtimer_init(&op->timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL_SOFT)`，并设 `op->timer.function = bcm_tx_timeout_handler`；RX 方向设 `bcm_rx_timeout_handler`。
- 同一 op 还初始化 `thrtimer`（节流定时器），两个 hrtimer 都内嵌在对象里，所以释放时必须取消两次。
- 插入链表：TX 走 `list_add_tail(&op->list, &bcm->tx_ops)`，RX 走 `bcm->rx_ops`；插入后 op 对定时器回调和报文路径同时可见。
- 启动定时器：`bcm_tx_setup` 末尾按 `kt_ival1` 调 `hrtimer_start(&op->timer, ...)`；`bcm_rx_handler` 收到匹配帧后再启动或续期。
- 删除路径：`bcm_release`（socket close）遍历两条链并逐个 `bcm_remove_op`，后者先 `hrtimer_cancel` 两个 timer，再 `kfree(op->frames)`、`kfree(op)`。
- 部分版本改用延迟释放（workqueue 或 RCU 回调）把 `kfree` 推后，意图是躲开"定时器回调正在跑"的窗口。
- 竞态本质：`hrtimer_cancel` 只保证回调此刻没在 CPU 上跑，若回调已进入且阻塞在锁或被抢占，cancel 返回后另一核仍可能持有该指针。
- 第二条窗口在 `bcm_rx_handler`：它先 `bcm_find_op` 取指针，再读 `op->frames[op->currframe]`，两步之间 `bcm_release` 可能已完成释放。
- RCU 只保护链表遍历（`can_rx_unregister` 里 `synchronize_rcu` 等宽限期），不保护 `bcm_op` 内部的 `frames`、`timer` 字段，别指望它兜住所有 UAF。
- 引用计数面：`net_device` 有 `dev_hold`/`dev_put`，但 `bcm_op` 没有原子 refcount，全靠"链表 + hrtimer_cancel"这对弱同步，这是所有 BCM UAF 的共同根因。
- socket 层有 `sock_hold`/`sock_put`；若 `bcm_release` 里 `sock_put` 早于 op 清理，`bcm_sock` 会先被回收，回调再解引用 `bcm` 即第二类 UAF。
- 审计口诀：把 `hrtimer_start` 与 `kfree` 的相对顺序画成时间线，再看回调入口有没有重新校验 op 还在不在链表里。
- `cancel_work_sync`、`synchronize_rcu`、`hrtimer_cancel` 三者的组合决定窗口宽度，读代码时先定位这三者比逐行读快得多。
- `bcm_rx_handler` 是 RCU 读侧回调，跑在软中断里不能睡眠，这既说明它天然缺少与进程路径的同步，也说明任何加锁修复都会踩原子上下文告警。
- `bcm_send_to_user` 会把 `op->frames` 拷进 `skb`，此时若 op 已释放，读的就是 free 页，KASAN 报的 read 正好落在这条栈上。
- `bcm_release` 里 notifier 的注销顺序同样关键，先注销再清 op 才能避免设备事件回调二次触达已释放对象。
- 删除单个 op 的入口不止 `bcm_release`，`TX_DELETE`/`RX_DELETE` 的 netlink 路径也调 `bcm_remove_op`，两条路径锁覆盖范围不一致就是机会。
- `hrtimer_cancel` 的返回值能告诉你回调是否真在跑，调试时打印它比肉眼看代码判断窗口可靠得多。

### 4. 已知缺陷类与审计清单

- 类型一：op 已释放但定时器仍触发。常见成因是删除时只取消了 `timer` 漏掉 `thrtimer`，或回调里先 `hrtimer_start` 再校验有效性。
- 类型二：`bcm_rx_setup` 失败回滚不完整。op 已分配、已入链，但 `kmalloc_array` 返回失败直接 `-ENOMEM` 返回，op 残留且 `frames` 为 NULL。
- 类型三：`cangw` 转发表 UAF。`cgw_create_filter`/`cgw_delete_filter` 经 rtnetlink 增删 `struct cgw_job`，报文路径 `cgw_rcv` 遍历时若缺同步，删除与转发之间就是 UAF。
- `cgw` 的删除还牵扯 `list_del` 与 `kfree` 的顺序，以及对 `src_dev`/`dst_dev` 的 `dev_put`，设备热拔时引用计数容易漏减。
- 类型四：raw 套接字的过滤器数组长度。`raw_setsockopt(CAN_RAW_FILTER)` 用 `optlen / sizeof(struct can_filter)` 算 `count`，`optlen` 不整除时静默截断，`count` 为 0 时 `filter` 置 NULL。
- 同处还有整数风险：`count * sizeof(struct can_filter)` 在 32 位 guest 上可能回绕，`kmalloc_array` 的 `array_size` 溢出检查是最后一道闸，老版本未必有。
- 类型五：BCM 的 `nframes` 边界。上限比较若写成 `>` 而非 `>=`，或对 `nframes * cfsiz` 不做溢出检查，就能构造超大分配。
- `nframes == 0` 时 `kmalloc_array(0, ...)` 返回 `ZERO_SIZE_PTR`（0x10），后续若按 `op->frames[currfame]` 写，就是 0x10 附近的空指针写。
- 类型六：TX/RX 共用 `bcm_find_op`，同 `can_id` 重复注册若存在 TOCTOU，两个 op 指向同一 `frames`，释放时形成双重 free。
- 类型七：`can_rx_register` 与 netdev 注销竞态，`unregister_candev` 期间残留的 receiver 回调会访问已释放的设备私有区。
- 审计顺序：先看 `*_setup` 的失败回滚，再看 `*_remove`/`*_release` 的取消顺序，最后看报文路径有没有在锁外长期持指针。
- 判断"能不能利用"的关键不是 bug 本身，而是释放到使用之间能否塞进一次可控分配，这直接决定占位策略。
- 版本差异极大，同一函数在 5.10 与 6.6 上可能一个用 `kfree_rcu` 一个用 `kfree`，读代码必须对齐题目内核版本。
- 若题目给的是厂商 LTS 分支，先 `grep` 一遍 `bcm.c` 的 git 描述或补丁痕迹，很多题就是把上游修复回退后重编的。
- 类型八：`bcm_tx_setup` 把用户给的 `struct timeval` 转 `ktime_t` 时若没校验 `tv_usec` 上界，`ktime_set` 能算出超大值，定时器要么永不触发要么立刻触发。
- 类型九：`count`/`nframes`/`currframe` 的自增没有统一锁，`bcm_tx_timeout_handler` 里 `currframe` 回绕的瞬间被 `TX_DELETE` 打断，索引就可能越过 `nframes`。
- 缺陷判定优先级：能"先释放再持有"的优先，其次是"长度算错"，最后才是"一次性越界写"，因为前两类能翻身成任意读写。
- `can_dropped_invalid_skb` 在 `raw_sendmsg` 与 BCM 发送路径上的严格程度并不一致，一个入口放过的东西另一个可能拒绝，反过来就是绕过点。
- 把可疑点写成"输入 → 分配 → 释放 → 使用"四列小表，比通读 `bcm.c` 快，也方便和队友分工。

### 5. 复现环境：vcan 软接口

- 最小配置：`CONFIG_CAN=y`、`CONFIG_CAN_VCAN=m/y`、`CONFIG_CAN_RAW=y`、`CONFIG_CAN_BCM=y`、`CONFIG_CAN_GW=y`，再加 `CONFIG_KASAN=y` 便于看报告。
- 起接口（需 `CAP_NET_ADMIN`）：`ip link add dev vcan0 type vcan`，`ip link set vcan0 up`，`ip -details link show vcan0` 确认类型。
- vcan 默认 `mtu 16`，要压 FD 路径得 `ip link set vcan0 mtu 72 type can`，或在套接字上开 `CAN_RAW_FD_FRAMES`。
- 注入：`cansend vcan0 123#DEADBEEF` 发单帧，`cangen vcan0 -g 10 -I 123 -L 8` 压测，`candump -L vcan0` 落盘回放。
- 枚举 receiver：`cat /proc/net/can/rcvlist_all` 能看到每条的 `can_id`/`mask`/`ident`，用来验证 `can_rx_register` 是否真的生效。
- 计数：`cat /proc/net/can/stats` 给 `received`/`matches`/`dropped`，确认触发路径确实走到了而没有在半路被丢弃。
- Python 起 BCM 套接字的最小骨架：
    import socket, struct
    s = socket.socket(socket.AF_CAN, socket.SOCK_DGRAM, socket.CAN_BCM)
    s.bind(("vcan0",))
    s.setsockopt(socket.SOL_CAN_RAW, socket.CAN_RAW_FILTER, struct.pack("II", 0, 0))
- op 通过 `sendmsg` 下发，payload 是 `struct bcm_msg_head` 加 `nframes` 个帧；头的字段顺序为 `opcode`、`flags`、`count`、`ival1`、`ival2`、`can_id`、`nframes`。
- 在 64 位 guest 上 `bcm_msg_head` 是 56 字节：4+4+4+4 填充，加两个 `struct timeval`（各 16），再加 `can_id` 与 `nframes`。
- opcode 常量：`TX_SETUP=1`、`TX_DELETE=2`、`TX_READ=3`、`TX_SEND=4`、`RX_SETUP=5`、`RX_DELETE=6`、`RX_READ=7`、`TX_STATUS=8`、`TX_EXPIRED=9`、`RX_STATUS=10`、`RX_TIMEOUT=11`、`RX_CHANGED=12`。
- 最快验证是否走到 BCM：下发 `TX_SETUP` 后 `candump` 应看到周期帧，`ip -s link show vcan0` 的 TX 计数增长。
- 造 UAF 的短路径是并发：一线程反复 `TX_SETUP`/`TX_DELETE`，另一线程收包，同时 `close()` 竞争，用 `taskset -c 0` 把两边绑同核反而更容易命中。
- 无 `CAP_NET_ADMIN` 时退到 `unshare -Urn` 造 user+net namespace，在里面 `ip link add ... type vcan`，多数 CTF 内核允许非特权 userns。
- 没有 vcan 模块时只能换 `vxcan` 成对接口，或直接用题目 init 已建好的接口；CAN 不能绑 `lo`，纯回环走不通。
- 复现时把 `CONFIG_DEBUG_INFO_BTF` 打开，`pahole` 可直接读 `/sys/kernel/btf/vmlinux`，不必依赖外部符号文件。
- 若 `vcan` 与 `vxcan` 都没编进去，只剩 `slcan` 接伪串口这条路，成本明显更高，先确认题目是否值得。

### 6. 利用路线：占位、读写原语与提权

- 第一步是稳定性：把 UAF 从"偶发"调成"必现"，手段是绑核、提高线程优先级、在释放点前插 `sched_yield`，否则后面所有占位都白做。
- 定档后选占位对象：kmalloc-256 用 `msg_msg`（头 0x30 加可控正文）、`setxattr` 的 `kvmalloc` 缓冲、`add_key` 的 `user_key_payload`；512/1k 用 `pipe_buffer` 数组或 `sk_buff` 数据区。
- `msg_msg` 的优势是 `MSG_COPY` 能无副作用读回，既能确认占位成功也能当泄漏原语；代价是 `msg_msgseg` 分段会让布局更绕。
- `setxattr` 在小尺寸走 `kmalloc`，写完立刻释放，适合"瞬间占位再放手"，配合 `userfaultfd` 或 FUSE 能把拷贝卡在释放之后。
- 路线一：改 `hrtimer.function`。`struct hrtimer` 前段是 `timerqueue_node`，`_softexpires` 之后紧跟函数指针，覆写成栈迁移 gadget 后定时器到期即 RIP 控制。
- 路线二：改 `op->frames`。`bcm_rx_handler` 会 `memcpy(op->frames[op->currframe], cf, cfsiz)`，把指针指向目标地址就是任意地址写，改大 `cfsiz` 还能加宽。
- 读原语对称：`TX_READ` 与 `bcm_send_to_user` 会把 `op->frames` 内容回给用户，改指针即任意地址读。
- 跨 cache 组合：`msg_msg` 占 op（256），`pipe_buffer` 数组占 frames（512/1k），先用 pipe 泄内核基址，再用 op 做写。
- 常规泄漏点：`pipe_buffer->ops` 指向 `anon_pipe_buf_ops`，读回即得内核数据段地址；或改 `msg_msg->m_ts` 做越界读。
- 提权收尾三选一：覆写 `modprobe_path`、覆写 `core_pattern`、或直接走 `commit_creds(prepare_kernel_cred(NULL))` 的 ROP。
- 开 SMEP/SMAP 时不要跳用户态，`hrtimer.function` 指内核里的 `push rXX; ret` 序列做 JOP，或直接用数据面任意写改全局变量。
- 开 `CONFIG_SLAB_FREELIST_HARDENED` 或随机 kmalloc cache 时，同尺寸跨 cache 占位会失效，要退回同 cache 内的类型混淆。
- 收尾要恢复现场：把改过的 `frames`/`function` 写回原值，否则后续定时器触发二次崩溃，很多队伍就丢在这一步。
- 完整链：`TX_SETUP` 造 op → 并发 `TX_DELETE` 加 `close` 造 UAF → `msg_msg` 占位 → `TX_READ` 泄漏 → 改 `frames` 写 `modprobe_path` → 触发未知二进制。
- 占位成功的判据是"读回的字节里出现了你写的魔数"，而不是"没有崩"，把不崩当成成功是最常见的自欺。
- `msg_msg` 占 op 时 0x30 的头会覆盖 `list`/`ifindex`/`can_id`，喷之前先把链表摘干净，否则遍历时解引用垃圾指针直接崩。
- 目标开了 `CONFIG_CHECKPOINT_RESTORE` 时 `MSG_COPY` 需要 `CAP_SYS_ADMIN`，此路不通就退回 `setxattr` 的瞬时占位。
- 泄漏到写之间要留"重喷"步骤，因为读操作本身可能破坏占位对象，一次喷到底的 exp 在真实环境里成功率很低。

## 攻击链与解题流程

### Step 1：确认可达面与目标内核版本

**目的**：先确定内核是否编入 CAN/BCM/GW，并拿到目标版本的 `bcm_op` 精确布局，避免用错偏移。
**命令**：`zcat /proc/config.gz | grep -E 'CONFIG_CAN|CONFIG_KASAN'`，再 `pahole -C bcm_op vmlinux` 看字段偏移。
**失败分支**：`CONFIG_CAN` 未开就换赛道；没有 `vmlinux` 时用 `/proc/kallsyms` 定位 `bcm_tx_setup` 后反汇编推算偏移。

### Step 2：搭本地 vcan 复现环境

**目的**：在 QEMU 里把 vcan 与 KASAN 跑起来，让 bug 可观测、可重复。
**命令**：`ip link add dev vcan0 type vcan && ip link set vcan0 up`，另开一窗 `dmesg -w` 盯报告。
**失败分支**：`RTNETLINK answers: Operation not permitted` 就进 `unshare -Urn`；无 vcan 模块改 `vxcan` 或题目自带接口。

### Step 3：构造 BCM op 并定位释放窗口

**目的**：用 `TX_SETUP` 建立 op，再用 `TX_DELETE` 与 `close` 触发释放，确认 KASAN 报告点落在哪个函数。
**命令**：跑最小 Python 骨架反复 `sendmsg(TX_SETUP)` 后立刻 `TX_DELETE`，全程 `taskset -c 0` 绑核。
**失败分支**：完全不报说明窗口太窄，加 `cangen` 压收包路径，或改走 `RX_SETUP` 加定时器到期这条更宽的窗口。

### Step 4：同尺寸占位与内核基址泄漏

**目的**：在释放窗口里喷同档对象，拿回可控数据并泄漏内核地址。
**命令**：`msgsnd` 批量喷 256 字节消息后用 `TX_READ` 读回；`pipe()` 批量喷 `pipe_buffer` 读 `ops`。
**失败分支**：读回仍是旧 op 数据说明喷晚了，用 `userfaultfd` 或 FUSE 把 `copy_from_user` 卡在释放之后。

### Step 5：建立读写原语并完成提权

**目的**：改 `op->frames` 拿到任意写，覆写 `modprobe_path` 或走 `commit_creds` ROP。
**命令**：`TX_SETUP` 重建 op，`TX_READ` 泄漏，再按 `cfsiz` 宽度分次写到目标地址，最后触发未知二进制执行。
**失败分支**：崩在 `memcpy` 多半是 `cfsiz` 与目标宽度不匹配，先确认目标页可写再改宽度分多次写。

## 常见变体与绕过

- **vxcan 成对接口**：两个端点互发绕开 vcan 单接口回环，判据是 `ip link add vxcan0 type vxcan peer name vxcan1` 能建起来。
- **CAN FD 档位偏移**：`cfsiz` 由 16 变 72，`frames` 落到不同 slab 档，判据是 `ip -details link show` 显示 `mtu 72` 或套接字开了 `CAN_RAW_FD_FRAMES`。
- **RX_SETUP 加超时路径**：走 `bcm_rx_timeout_handler` 而非 TX 定时器，判据是下发 `RX_SETUP` 后 `candump` 无周期帧但定时器仍在跑。
- **cangw 转发表路线**：用 `cangw -A/-D` 增删 `cgw_job` 打 UAF，判据是 `RTM_NEWROUTE` 返回 0 且 `/proc/net/can/rcvlist_all` 出现网关条目。
- **netns 反复销毁**：靠 namespace 退出时的设备注销触发 `can_rx_unregister` 竞态，判据是 `unshare -n` 循环后 `dmesg` 出现 receiver 相关 oops。
- **seccomp 只放 socket**：白名单只允许 `socket`/`sendmsg`/`close`，此时不能依赖 `msgsnd` 喷，改用 `setxattr` 或 `add_key` 占位。
- **关闭 KASAN 的生产内核**：没有报告时靠 `slub_debug=FZPU` 的 poison 字节与 `dmesg` 计数判断，判据是 free 后读到 `0x6b` 填充。
- **多核关闭（`nosmp`）**：单核下竞态窗口退化为抢占窗口，判据是 `/proc/cpuinfo` 只有一颗核，此时要改用 `PREEMPT` 抢占点而非真并发。

## 工具与脚本模板

- `ip link add dev vcan0 type vcan`：起软接口，需 `CAP_NET_ADMIN`，建完立刻 `ip link set vcan0 up`。
- `ip -details link show vcan0`：确认 `can` 类型与 MTU（16 经典 / 72 FD），选错帧型后面全错。
- `candump -L vcan0`：把收到的帧按 `can_id#hex` 落盘，用于回放与统计触发次数。
- `cansend vcan0 123#DEADBEEF`：单帧注入，验证 filter 与 mask 是否按预期匹配。
- `cangen vcan0 -g 5 -I 0x123 -L 8`：高频随机帧，压 `bcm_rx_handler` 与 `cgw_rcv` 的并发窗口。
- `cangw -A -s vcan0 -d vcan1 -e`：增删转发表项，直接驱动 `cgw_create_filter`/`cgw_delete_filter`。
- `cat /proc/net/can/rcvlist_all`：枚举 receiver 链，确认 `can_rx_register` 的 ident 与注册顺序。
- `grep kmalloc /proc/slabinfo`：确认目标档位与每 slab 对象数，推算需要喷多少个对象。
- `pahole -C bcm_op vmlinux`：拿目标内核里 `frames`、`timer`、`nframes` 的真实偏移。
- `gdb vmlinux /proc/kcore` 或 `drgn`：断在 `bcm_remove_op`，看 `hrtimer_cancel` 与 `kfree` 的实际先后。
- `stress-ng --sock 4 --timeout 60s`：放大 socket 生命周期竞态，配合 `dmesg -w` 抓 oops。
- QEMU 启动参数：`console=ttyS0 kasan_multi_shot=0 slub_debug=FZPU`，保证每次 UAF 都打印而不是只报一次。

最小 BCM 下发骨架，可直接改成触发脚本：

```python
import socket, struct
TX_SETUP = 1
s = socket.socket(socket.AF_CAN, socket.SOCK_DGRAM, socket.CAN_BCM)
s.bind(("vcan0",))
hdr = struct.pack("<III4xQQQQII", TX_SETUP, 0, 1, 0, 0, 0, 0, 0x123, 1)
frame = struct.pack("<IBBBB8s", 0x123, 8, 0, 0, 0, b"DEADBEEF")
s.sendmsg([hdr + frame], [], 0, ("vcan0",))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| KASAN 报 use-after-free 但 exploit 稳定不崩 | 释放后窗口被无关分配先占了 | 先看 `slabinfo` 定档，再用同尺寸对象批量喷，喷完立刻读回验证 |
| `TX_SETUP` 返回 `EINVAL` | `nframes` 为 0 或超上限，或 `ival1/ival2` 非法 | 打印 `errno` 并对照 `bcm_tx_setup` 的校验分支逐条排除 |
| `candump` 收不到自己发的帧 | `loopback` 关闭或 filter 不匹配 | 打开 `CAN_RAW_LOOPBACK`，把 mask 设 0 全放行先跑通链路 |
| 定时器回调始终不触发 | `HRTIMER_MODE_REL_SOFT` 且 CPU 空闲不进 softirq | 用 `TX_SEND` 主动触发，或改走 `RX_SETUP` 的到期路径 |
| 占位对象一写就崩 | `msg_msg` 的 `m_list`/`m_type` 被破坏 | 只改 `m_ts` 与 payload 区，保留链表头，先 `MSG_COPY` 只读验证 |
| 提权后 `modprobe_path` 不生效 | 路径超 `KMOD_PATH_LEN`（256）或同名文件已存在 | 用长度小于 256 的绝对路径，先删除同名文件再触发 |

- 验证：`dmesg` 里 `Allocated by task` 的栈顶必须是 `bcm_tx_setup` 或 `bcm_rx_setup`，否则说明占位打错了对象。
- 验证：占位后立刻用 `TX_READ` 或 `MSG_COPY` 读回，确认 `can_id`/`nframes` 已是你写入的值再继续。
- 验证：把 `op->frames` 指向已知可读地址，读回内容含 `vcan0` 字符串即证明任意读真成立。
- 验证：在 `commit_creds` 前后各打一次 `getuid()`，确认 1000 变 0，而不是靠 `id` 输出的偶发假象。
- 验证：整套 exp 连跑 20 次统计成功率，低于五成先修稳定性，不要急着交。

## 进阶方向

- `can_rx_register` 的 `ident` 在多 receiver 场景下是否存在唯一性假设，能否借它识别链上对象。
- `cgw_job` 对 `src_dev`/`dst_dev` 的 `dev_hold`/`dev_put` 在 netns 销毁时是否漏减，构造反复创建销毁能否稳定命中。
- `RX_SETUP` 与 `TX_SETUP` 的锁粒度差异，哪条路径的释放窗口更宽、可控性更好。
- 打开 `CAN_RAW_FD_FRAMES` 后 `cfsiz` 变 72，`op` 与 `frames` 的档位错位能否用来做同 cache 类型混淆。
- `CONFIG_RANDOM_KMALLOC_CACHES` 下如何先泄漏再定向喷，把随机化降级为概率问题。
- 现代内核的 CFI/kCFI 是否覆盖 `hrtimer.function`，若被覆盖该退到哪条纯数据面（`frames` 任意写）。
- `vcan` 的 `ndo_start_xmit` 在软中断上下文执行，能否把 UAF 窗口从进程上下文搬到 softirq 以规避锁。
- 真实 `slcan` 硬件与 vcan 在调度与锁上的差异，题目禁用 vcan 时还有哪些可用替身接口。

## 参考来源

- Linux 内核文档 Documentation/networking/can 章节（SocketCAN 协议栈与驱动接口说明）
- UAPI 头文件 linux/can.h、linux/can/bcm.h、linux/can/gw.h 的结构与常量定义
- can-utils 工具集手册页（cansend、cangen、candump、cangw）
- ISO 11898-1 道路车辆 CAN 数据链路层与帧格式规范
- Linux 内核源码 net/can 目录（af_can.c、raw.c、bcm.c、gw.c）
- 内核文档 Documentation/dev-tools 中的 KASAN 说明与 mm/slub.c 的调试选项注释
