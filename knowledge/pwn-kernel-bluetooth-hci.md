---
title: "CTF Pwn - Linux Bluetooth HCI：套接字对象与协议栈堆攻击面"
categories: ["pwn"]
topics:
  - "HCI/L2CAP/SCO 套接字对象与分配来源"
  - "hci_dev/hci_conn 生命周期与引用计数"
  - "ble 广播解析与 L2CAP 分片长度校验"
  - "无硬件环境下的 vhci 复现"
signals:
  - "内核配置 CONFIG_BT=y 且 /sys/class/bluetooth/ 存在 hci0"
  - "可加载 hci_vhci 模块或已有 /dev/vhci"
  - "存在 socket(AF_BLUETOOTH, ...) 字符串或 BTPROTO_HCI/L2CAP 常量"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Linux Bluetooth HCI：套接字对象与协议栈堆攻击面

> **适用版本**：Linux 4.19 – 6.6 的 net/bluetooth 子系统，CTF 里以 5.4/5.10/5.15 LTS 为主
> **最后更新**：2026-12-10
> **覆盖**：hci_dev/hci_conn/l2cap_chan/sco_conn 对象布局、三类套接字构造与权限差、引用计数与 RCU 竞态、LE 广播与 L2CAP 分片缺陷类、vhci 无硬件复现、占位与提权路线
> **参考**：BlueZ 协议文档的 HCI/L2CAP/MGMT 章节、Bluetooth Core Specification Vol 2 与 Vol 6、内核 UAPI 头 linux/bluetooth.h 与 hci_sock.h、Linux 内核 net/bluetooth 源码、BlueZ emulator 的 btvirt 实现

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

Bluetooth 题目在 CTF 里被低估得厉害：不需要任何硬件，只要内核带 `CONFIG_BT` 且有 vhci，就能在 QEMU 里复现完整的收发路径。先按下面几句判读：

- `/sys/class/bluetooth/` 下有 `hci0`，说明控制器已在核心注册，`hci_dev`/`hci_conn` 这些对象已经在堆上活着。
- `/dev/vhci` 存在或 `modprobe hci_vhci` 成功，说明可以完全用软件造控制器，不用碰 USB 与物理网卡。
- init 脚本里出现 `hciconfig`、`btmgmt`、`bluetoothd`，说明用户态栈也编进去了，命令行可用来验证链路。
- seccomp 白名单放过 `socket` 首参或直接写 `AF_BLUETOOTH = 31`，几乎等于明示从蓝牙栈打。
- `kallsyms` 里能 grep 到 `hci_sock_bind`、`l2cap_chan_create`、`sco_conn_add`，说明对应模块没被裁掉。
- 内核命令行带 `kasan_multi_shot=0`，说明出题人预期看到复数次 UAF 报告，是"多次触发"而非"一击必杀"的题型。

看到 `hci0` 且 `/sys/kernel/debug/bluetooth/hci0/` 可读，说明 debugfs 面开着，下一步直接数 `conn_hash` 桶里的对象。
看到 `HCI_CHANNEL_RAW` 或 `HCI_CHANNEL_USER` 常量，说明题目打算从裸 HCI 套接字进核心，下一步查 `hci_sock_bind` 对 `CAP_NET_ADMIN` 的检查点。
看到 `BTPROTO_L2CAP` 与 `psm` 同时出现，说明要往 L2CAP 分片重组走，下一步查 `l2cap_reassemble_sdu` 的长度来源。
看到 `oops` 里点名 `kmalloc-512` 或 `kmalloc-1k`，说明命中的是 `hci_conn`/`l2cap_chan` 这类通用 kmalloc 对象，下一步用 `pahole` 定精确尺寸。
看到 `Allocated by task` 栈顶是 `hci_conn_add`，说明对象在连接建立路径分配，下一步确认 `hci_conn_put` 有几条调用者。
看到 `Freed by task` 栈顶是 `hci_conn_del` 而 `Freed by` 与 `Allocated by` 不是同一线程，说明这是跨线程竞态，必须用双线程重放。
看到 `/proc/slabinfo` 里有 `HCI`、`L2CAP`、`SCO` 三行，说明 `proto_register` 建了专用 cache，占位策略要改成 cross-cache。
看到 `kmalloc-1k` 的 `active_objs` 在触发序列前后抖动，说明确实在分配/释放 `l2cap_chan`，下一步用 `slub_debug=U` 抓分配栈。
看到 `btmgmt power on` 失败而 `hciconfig hci0 up` 成功，说明 mgmt 通道被裁掉，只能退回裸 HCI 套接字，别再照 mgmt 的 exp 改。

## 核心知识点

### 1. 协议栈分层与对象

- 分层是"用户态 socket → `af_bluetooth.c` 家族分派 → `hci_core.c` 核心 → `hci_uart`/`hci_vhci` 驱动 → 控制器"，攻击面集中在中间两层。
- `struct hci_dev` 由 `hci_alloc_dev()` 走 `kzalloc(sizeof(struct hci_dev) + priv_size)` 分配，5.x 上已超 4 KB，落 kmalloc-8k，6.x 字段更多可能进 16k。
- `hci_dev` 关键字段：`id`、`name[8]`、`dev_type`、`bus`、`state`（`HCI_UP` 等）、`flags[2]`、`conn_hash`、`cmd_q`、`cmd_cnt`、`req_workqueue`、`mgmt_pending`、`dev_addr`。
- `struct hci_conn` 由 `hci_conn_add(hdev, type, dst, role)` 里 `kzalloc(sizeof(struct hci_conn), GFP_ATOMIC)` 分配，5.10 约 0x280，落 kmalloc-512，6.x 部分版本进 1k。
- `hci_conn` 字段：`hdev`、`dst`/`src`（`bdaddr_t` 6 字节）、`handle`（12 位连接句柄）、`type`（ACL/SCO/LE）、`state`、`mode`、`out`、`link_mode`、`list`、`conn_list`。
- `struct l2cap_chan` 由 `l2cap_chan_create()` 里 `kzalloc(sizeof(struct l2cap_chan), GFP_ATOMIC)` 分配，约 0x2a0–0x340，多数落 kmalloc-1k。
- `l2cap_chan` 字段：`sk`、`conn`、`hcon`、`ops`（指向 `struct l2cap_ops`）、`state`、`mode`（ERTM/STREAM）、`cid`/`scid`/`dcid`/`psm`、`imtu`/`omtu`、`mps`、`sdu`、`sdu_len`、`sar`、若干 timer。
- `struct sco_conn` 由 `sco_conn_add()` 里 `kzalloc(sizeof(*conn), GFP_ATOMIC)` 分配，只有 `hcon`/`lock`/`sk`/`mtu` 几个字段，尺寸 0x30 上下，落 kmalloc-32/64。
- `struct l2cap_conn` 由 `l2cap_conn_add()` 在 ACL 建立时分配，持有 `chan_l` 链表与 `rx_skb`，比 `l2cap_chan` 小但活得更久，是 chan 的"父对象"。
- 三个套接字结构都以 `struct sock` 打头：`hci_pinfo`、`l2cap_pinfo`、`sco_pinfo`，后面各自挂 `hdev`/`chan`/过滤器，尺寸 0x300–0x400。
- 三个 `struct proto` 是 `hci_sk_proto`（`obj_size` 为 `hci_pinfo`）、`l2cap_proto`、`sco_proto`；`sk_prot_alloc` 走 `prot->slab` 还是 `kmalloc(obj_size)` 由 `proto_register` 的 `alloc_slab` 决定。
- 判据很明确：`/proc/slabinfo` 里有 `HCI`/`L2CAP`/`SCO` 三行就是专用 cache（占位要走 cross-cache），没有就说明 socket 对象落在 kmalloc-1k（可直接用 `msg_msg` 占）。
- `sk_destruct`：`l2cap_sock_alloc` 设 `sk->sk_destruct = l2cap_sock_destruct`，SCO 侧设 `sco_sock_destruct`，HCI 侧在 `hci_sock_release` 里清接收队列；close 尾部都会调到，是首选覆写目标。
- `struct bt_sock` 在 `af_bluetooth.c`，提供 accept 队列与 `bt_skb_sendmsg`/`bt_skb_recvmsg` 公共收发，L2CAP 与 SCO 都继承它。
- skb 侧：`bt_skb_alloc` 预留 `HCI_ACL_HDR_SIZE`；`bt_cb(skb)->hci.handle`/`flags`/`pkt_type` 落在 `skb->cb` 前 48 字节，伪造 skb 时这几个字段必须与真实 handle 一致。
- 尺寸随配置漂移：`CONFIG_BT_HS`、`CONFIG_BT_DEBUGFS`、`CONFIG_BT_LE`、lockdep 都会加字段，网上抄来的偏移在同一版本不同 config 下就会错。
- 定尺寸只能用 `pahole -C hci_conn vmlinux`（或读 `/sys/kernel/btf/vmlinux`），再用 `grep -E 'hci_conn|l2cap_chan' /proc/slabinfo` 反查每 slab 对象数。
- 合法泄漏面：`HCIGETDEVINFO` ioctl 回填 `hci_dev_info`，含 `bdaddr`、`type`、`features`，mgmt 的 `MGMT_OP_READ_INFO` 类似，是少数"用户态能合法读回内核字段"的口子。
- 审计口诀：先给每个对象贴"谁分配、谁释放、谁持有"三标签，再谈利用；Bluetooth 的坑几乎全是"三个对象互持指针却没有共同锁"。

### 2. 套接字构造与权限

- `AF_BLUETOOTH` 值为 31；`BTPROTO_L2CAP=0`、`BTPROTO_HCI=1`、`BTPROTO_SCO=2`、`BTPROTO_RFCOMM=3`、`BTPROTO_HIDP=7`、`BTPROTO_AVDTP=8`。
- HCI 套接字只支持 `SOCK_RAW`，其他 type 在 `hci_sock_create` 里直接返回 `-ESOCKTNOSUPPORT`。
- `struct sockaddr_hci` 是 6 字节：`sa_family_t hci_family`、`unsigned short hci_dev`、`unsigned short hci_channel`；内核只读这 6 字节，optlen 给大会被拒。
- channel 常量：`HCI_CHANNEL_RAW=0`、`HCI_CHANNEL_USER=1`、`HCI_CHANNEL_CONTROL=2`、`HCI_CHANNEL_MONITOR=3`、`HCI_CHANNEL_LOGGING=4`。
- `hci_sock_bind` 对 `HCI_CHANNEL_RAW` 与 `HCI_CHANNEL_USER` 都查 `capable(CAP_NET_ADMIN)`，缺权限直接 `-EPERM`，这是整类题的第一道门。
- `HCI_CHANNEL_USER` 还要求目标设备当时是 down 状态，否则 `-EBUSY`；这条正好给出"先独占控制器、再自己喂包"的标准姿势。
- bind USER 通道会在 `hdev->dev_flags` 上置 `HCI_USER_CHANNEL`，同一设备上第二次 bind 直接 `-EBUSY`，直到 `release` 才清掉这个位。
- `HCI_CHANNEL_CONTROL` 是 mgmt 通道，同样要 `CAP_NET_ADMIN`，能下发扫描/配对/配网命令，参数解析面比裸 HCI 更宽。
- `HCI_CHANNEL_MONITOR` 走单独的环形缓冲（`hci_sock_monitor`），多数版本只查 `CAP_NET_RAW`，能得到内核主动写出的记录头。
- `setsockopt` 的 level 用 family 偏移而非 274：`SOL_HCI=0`、`SOL_L2CAP=6`、`SOL_SCO=17`，`SOL_BLUETOOTH=274` 只用于少数通用项。
- `HCI_FILTER=2` 的结构是 14 字节：`type_mask` 4、`event_mask[2]` 8、`opcode` 2；全放行即 `{0xffffffff, 0, 0, 0}`。
- 把 `type_mask` 限死在 `HCI_EVENT_PKT`、`event_mask` 只留 `0x3e`（LE Meta）能让触发路径可预测，也少受无关事件干扰。
- `HCI_DATA_DIR=4` 与 `HCI_TIME_STAMP=3` 会改变 `recvmsg` 的 cmsg 结构，忘了它会读错边界，是"收不到数据"的常见假象。
- `recvmsg` 返回的是 `hci_event_packet` 布局：2 字节事件头（evt 1 字节 + plen 1 字节）加参数，用户态按 `params[0]` 当 subevent 解析是自写 poc 最常见的错位点。
- L2CAP 支持 `SOCK_SEQPACKET`/`SOCK_STREAM`/`SOCK_DGRAM`，`bind` 走 `sockaddr_l2`（`bdaddr` 6 字节 + `psm` + `cid`），`psm` 必须落在 `l2cap_psm` 允许范围。
- L2CAP 必须先有 ACL 连接才能建 `l2cap_chan`；纯本地无对端时只能靠 vhci 造一个假对端，否则 `connect` 永远停在 `BT_CONNECT`。
- SCO 走 `sockaddr_sco`，`connect` 后由 `sco_conn_add` 绑到 `hci_conn`，`mtu` 来自 `HCI_OP_READ_BUFFER_SIZE` 的回报值而非用户指定。
- 没有 `CAP_NET_ADMIN` 时用 `unshare -Urn` 拿新 userns 里的 `CAP_NET_ADMIN`，再 `modprobe hci_vhci`，`bind` 就能过；多数 CTF 内核放开了非特权 userns。
- 确认对象真落地：`btmon` 里能看到命令往返、`/sys/kernel/debug/bluetooth/hci0/` 下出现目录，就说明 `hci_dev` 与套接字都绑对了。

### 3. 生命周期、引用计数与竞态

- 建连：`hci_conn_add` 先 `kzalloc`，再 `hci_conn_hash_add` 挂进 `hdev->conn_hash` 的哈希桶，桶数由 `conn_hash->size` 决定，按 `handle` 取模。
- 引用是 `kref`：`hci_conn_get` 加、`hci_conn_put` 减，减到 0 才做收尾与 `kfree`，所以"指针还在链表里"不等于"对象还活着"。
- `hci_conn_del` 做三件事：从 hash 摘除、`hci_conn_cleanup`（断 L2CAP/SCO 子对象）、`hci_conn_put`，顺序反了就是子对象 UAF。
- `hci_conn_hash_flush` 在设备 close/注销时遍历全部桶强制 `hci_conn_del`，是"拆机时一次性回收"的唯一入口，也是最容易与事件回调打架的点。
- `l2cap_chan` 有独立 kref：`l2cap_chan_create` 建、`l2cap_chan_hold` 加、`l2cap_chan_put` 减，归零进 `l2cap_chan_destroy`。
- `l2cap_chan_hold_unless_zero` 是防 UAF 的写法，凡是没走它的取指针路径（例如直接从 `conn->chan_l` 取）都值得怀疑。
- `l2cap_chan` 挂在 `l2cap_conn->chan_l` 上，摘除要 `l2cap_chan_del`；遍历时不持锁而另一线程在 `del`，就是最典型的链表 UAF。
- RCU 面别想当然：`chan_l` 的遍历靠 `l2cap_conn` 私有锁而非宽限期，`l2cap_chan` 也不全走 `kfree_rcu`，宽限期只兜住它真正覆盖的那几条路径。
- `hci_dev_close` → `hci_dev_do_close` 会取消 pending 命令、flush conn、停定时器；顺序错一步就留下"设备已 free 但命令回调仍在跑"。
- 经典窗口一：`hci_sock_release` 先摘 `hci_pi(sk)->hdev` 再 `sock_put`，另一线程同时在 `ioctl`/`sendmsg` 里解引用它，就是同一 socket 的自竞态。
- 经典窗口二：`HCI_CHANNEL_USER` 让用户态直接驱动命令队列，`close` 时 `hci_dev_do_close` 要等 `cmd_q` 清空，这个等待与用户线程并行就形成稳定窗口。
- `hci_cmd_sync` 跑在 `hdev->req_workqueue`，`hci_cmd_sync_cancel` 只做标记而非同步等待，把它的返回当"释放完成"的判据必翻车。
- socket 侧同理：`sock_put` 到 0 才进 `__sk_free`，`sk_destruct` 在 `__sk_free` 里调，所以 `close()` 返回不代表对象已经归还 slab。
- SCO 最脆：`sco_conn` 只被 `sco_conn->sk` 与 `hcon` 两个指针引用，`sco_conn_del` 里任何一步提前清空都会让另一侧拿到悬垂指针。
- 定时器：L2CAP 有 `retrans_timer`/`monitor_timer`，SCO 有 `sco_sock_clear_timer`；`del_timer_sync` 与 `kfree` 的先后直接决定窗口宽窄。
- 设备级引用是 `hci_dev_hold`/`hci_dev_put`，`hci_unregister_dev` 之后仍可能被 notifier 或 work 拿到，这是设备对象级 UAF 的来源。
- `hci_dev_lock` 与 `hci_dev_hold` 是两套完全不同的语义：前者是 `mutex`，后者是引用计数；把锁当成"对象不会被释放"的保证是审计时最常见的误判。
- 观测手段：开 `CONFIG_BT_DEBUGFS` 后 `/sys/kernel/debug/bluetooth/hci0/` 下能看 `conn_hash` 等文件，直接验证是否真造出了两个持有者。
- 窗口宽度的经验值：一次 syscall 与 workqueue 之间通常 10–100 µs，绑核（`sched_setaffinity`）加 `sched_yield` 能把命中率从个位数拉到五成以上。

### 4. 已知缺陷类与审计清单

- 类型一：LE Meta 事件解析。`HCI_EV_LE_META`（0x3E）的 subevent 由 `hci_le_meta_evt` 查表分派，表项校验与 `skb->len` 不一致就是越界读。
- `hci_ev_le_meta` 只读 subevent 一字节，后续 `hci_ev_le_advertising_report`/`hci_ev_le_ext_adv_report` 按报告里的 `data_len` 继续 `skb_pull`，长度来自包内即是攻击面。
- 扩展广播报告（`HCI_EV_LE_EXT_ADV_REPORT`）里每个 report 带 `data_len`，`num_reports` 个累积长度若不校验，"包内长度决定拷贝长度"就成立了。
- 审计要点：把 `hci_le_meta_evt` 的 case 表与它上面的长度检查逐项对照，缺哪个 case 的校验就盯哪个，这是 syzbot 报告里最常见的一类补丁。
- 类型二：L2CAP 分片重组。`l2cap_reassemble_sdu` 按 `sar`（START/CONT/END）把 skb 拼进 `chan->sdu`，`sdu_len` 与 `imtu`/`mps` 的一致性就是全部。
- START 帧决定 `sdu_len`，若后续 CONT 帧的实际字节数超过 `sdu_len` 的剩余量，`skb_put` 与 memcpy 就会越过 `chan->sdu` 的分配边界。
- ERTM 与 STREAM 是两套重组实现，越界点通常在"按 `skb->len` 而不是按 `sdu_len` 剩余量裁剪"的那一行。
- 配置面同样有坑：`l2cap_parse_conf_req` 解析 `mtu`/`flush_timeout`/`rfc` 选项，`mtu` 只判单边界就能造出超大 `imtu`，让缓冲按错误尺寸分配。
- 类型三：SCO 释放后使用。`sco_conn_del` 把 `conn->hcon` 置空，若发送路径先取 `sco_pi(sk)->conn` 再解引用 `hcon`，中间就是空指针或 UAF。
- `sco_sock` 的 `mtu` 来自控制器回报，`HCI_OP_READ_BUFFER_SIZE` 给出 0 而代码不校验时，发送路径会退化到零长度 `skb` 分配。
- 类型四：HCI 套接字的通道过滤。`HCI_CHANNEL_MONITOR` 在 `hci_sock_recvmsg` 里从环形缓冲取记录，记录头 `len` 被采信就会越界读回。
- `HCI_CHANNEL_RAW` 的接收路径按 `hci_filter` 过滤事件，过滤器由 `setsockopt` 整体拷入，长度校验缺失就是一次受控边界的堆/栈写。
- 类型五：事件回调与设备注销的竞态。`hci_sock_dev_event` 在 `HCI_DEV_UNREG` 时清理 socket，与 `hci_dev_do_close` 并发时 `hdev` 与 `sk` 可能互指已释放对象。
- 类型六：`HCI_OP_LE_SET_EXT_ADV_*` 这类参数长度受控的命令，`skb` 分配尺寸与命令参数表登记的长度不一致时，内核会按表读越界。
- `HCI_EV_CMD_COMPLETE`（0x0E）按 `opcode` 分派回填 `cmd_complete` 参数，`opcode` 由包内给出却只按表查，表里缺项的分支会用错结构体长度去拷贝。
- 判据优先级：能由用户态指定长度 → 先用；只能被动收包触发 → 次之；必须有物理设备才能触发 → 直接放弃换赛道。
- 审计捷径：`net/bluetooth` 的修复绝大多数是"加一个 len 检查"或"改用 kref 取指针"，读历史修复反推缺陷模板，比通读 `hci_event.c` 快十倍。
- 版本差异要当真：主线修了、厂商 LTS 分支回退再发版的做法极常见，读题给的内核必须先确认它是 5.10 的哪个小版本。
- 记录格式建议"触发包 → 进入函数 → 长度来源 → 目标缓冲"四列，比通读源码更容易和队友分工，也便于事后回填 writeup。

### 5. 无硬件复现：vhci 与伪造对端

- 内核项：`CONFIG_BT=y`、`CONFIG_BT_HCIVHCI=y/m`、`CONFIG_BT_BREDR`、`CONFIG_BT_LE`，调试加 `CONFIG_KASAN=y` 与 `CONFIG_BT_DEBUGFS=y`。
- 有 `/dev/vhci` 说明驱动在；没有就 `modprobe hci_vhci`，模块不在 `/lib/modules/$(uname -r)/kernel/drivers/bluetooth/` 时只能自行编译或换题目内核。
- vhci 是 misc 设备：`open("/dev/vhci")` 立即创建一个新的 `hciN`（名字 vhci），fd 一关设备就消失，`/sys/class/bluetooth/` 里随之增减。
- 写入帧的首字节是包类型：`0x01` 命令、`0x02` ACL、`0x03` SCO、`0x04` 事件、`0x05` ISO，后面紧跟该类型的原生 HCI 头，不加任何自定义前缀。
- 最小握手是 `HCI_Reset`：写 `01 03 0c 00`，从同一 fd 读回应为 `04 0e 04 01 03 0c 00`（命令完成事件，状态 0），拿到这串就证明路径通了。
- 想造"对端"用 BlueZ 的 `btvirt -l2`（两个虚拟控制器互连）或 `-s`（单控制器）；`btvirt -h` 看全部参数，老版本叫 `btvirt - S - L`。
- 没有真串口时用 `hciattach` 走 H4：`hciattach ttyS0 any 115200 noflow`，配一对 `socat` pty 也能起一个可用的 `hciN`。
- 抓包一律用 `btmon`：它读 monitor 通道，比在驱动里加 printk 干净，也能确认用户态写下去的包真的进了核心而不是被过滤掉。
- 会话验证链：`btmgmt power on` → `hciconfig hci0 up` → `hciconfig hci0` 看 `BD Address` → `l2ping <bdaddr>` 验证 ACL 往返。
- 权限不足时 `unshare -Urn` 建 user+net namespace，里面 `CAP_NET_ADMIN` 齐全；`modprobe` 是否可用取决于模块是否已加载与 `modules_disabled`。
- KASAN 报告点落在 `hci_event.c` 说明触发在事件解析，落在 `l2cap_core.c` 说明在重组，两条路喂包方式完全不同，别混用同一套 poc。
- 复现要可重放：`btmon -w dump.btsnoop` 存包，`btmon -r dump.btsnoop` 回放，比每次手拼字节稳定，也便于队友复现同一序列。
- QEMU 侧最省事的就是 vhci：纯软件、无需 USB 透传、无需物理网卡，这是它相对 usb-gadget 类题目的最大优势。
- 一次 `open("/dev/vhci")` 只建一个控制器，想要多控制器（`btvirt -l2` 的效果）就 `open` 多次，`hciN` 按 `hdev->id` 递增。
- `btmon -r` 走的是 monitor 通道、只重现记录而不真的下发命令，想验证缺陷必须自己按 HCI 帧格式写包，别把回放当触发。
- 若题目只给 `CONFIG_BT_HCIUART` 而没有 vhci，可退回 `hciattach` + pty 的假串口方案，代价是要自己实现 H4 的帧边界。

### 6. 利用路线：占位、读写与提权

- 第零步永远是稳定性：把 UAF 调成必现（`sched_setaffinity` 绑核、双线程对拉、`userfaultfd` 卡住拷贝），否则后面所有占位都是运气。
- 定档：`hci_conn`/`l2cap_chan` 在通用 kmalloc，可用 `msg_msg`（0x30 头 + 正文）、`user_key_payload`、`sk_buff` 数据区、`setxattr` 缓冲占位。
- `msg_msg` 的优势是 `MSG_COPY` 能无副作用读回，既是占位确认也是泄漏原语；代价是超过 4 KB 会拆 `msg_msgseg`，布局变绕。
- `sk_buff` 数据区用 UDP `sendmsg` 喷，末尾固定有 0x140 的 `skb_shared_info`，可控长度要把它减掉，写偏移踩到它当场崩。
- 路线一：改 `sk_destruct`。它是 `struct sock` 里的函数指针，`close()` 尾部 `__sk_free` 调用时 `rdi` 正好是 `sk` 本身，天然拿到"指向可控对象"的第一参数。
- 把 `sk_destruct` 覆写成栈迁移 gadget（`push rXX; ret` 链或 `mov rsp, rdi`），栈落到 `struct sock` 里自己写得进的那几个字段，就能接 ROP。
- 路线二：改 `l2cap_chan->ops`。`struct l2cap_ops` 里 `sendmsg`、`alloc_skb`、`recv`、`close` 全是函数指针，挑一个确定会被调到的即可控 RIP。
- `l2cap_chan->ops` 的调用点很多在软中断与工作队列里，触发稳定但栈不可控，此时配 JOP 或干脆转纯数据面（改全局变量）更稳。
- 路线三：改 `sk_prot` 指向伪造的 `struct proto`，借 `close`/`unhash` 回调取控制流；现代内核有 `sk_prot_creator` 与 CFI，成本明显升高。
- 读原语三种：加大 `msg_msg->m_ts` 做越界读；改 `l2cap_chan->sdu` 让 `recv` 把内核内存回给用户；读 `pipe_buffer->ops` 泄漏数据段地址。
- 最稳的基址泄漏：`pipe_buffer->ops` 指向 `anon_pipe_buf_ops`，或 `sk_buff` 的 `destructor` 字段，或 `msg_msg` 邻接的 `seq_operations`。
- 到写：改 `modprobe_path`（靠 `__request_module` 触发，路径需 < 256 且用户态可写）、改 `core_pattern`、或 ROP 调 `commit_creds(prepare_kernel_cred(NULL))`。
- SMEP/SMAP 下别想着跳用户态；数据面改 `modprobe_path` 最省事，走内核 ROP 则要把 `swapgs` 与 `iretq` 帧自己搭干净。
- 开 `CONFIG_SLAB_FREELIST_HARDENED` 时跨 cache 占位会失效，退回同 cache 类型混淆；开 `CONFIG_RANDOM_KMALLOC_CACHES` 则同尺寸也会分到不同 cache，必须先泄漏序号。
- 若 socket 对象确实在专用 cache（`/proc/slabinfo` 有 `HCI`/`L2CAP`/`SCO` 行），占它必须走 cross-cache：先把整页还给 buddy，再用页级喷子重新接管。
- cross-cache 成功的判据是 `/proc/slabinfo` 里对应 cache 的 `active_objs` 归零、`slabs` 下降，此时同尺寸 kmalloc 才有机会吃到那页。
- 收尾必做：把改过的字段写回，`close` 前恢复 `ops`/`sk_destruct`，否则延迟回调或二次 close 会再崩一次，很多队就死在这一步。
- 验收标准：连跑 20 次统计成功率，低于五成先回去修窗口，不要拿"这次成了"当结论。

## 攻击链与解题流程

### Step 1：确认可达面与目标内核版本

**目的**：确定 `CONFIG_BT` 与 vhci/HCI 套接字是否真的可用，并拿到目标内核里 `hci_conn`/`l2cap_chan` 的精确尺寸与偏移。
**命令**：`zcat /proc/config.gz | grep -E 'CONFIG_BT|CONFIG_KASAN'`，再 `pahole -C hci_conn vmlinux`、`pahole -C l2cap_chan vmlinux`。
**失败分支**：`CONFIG_BT` 未开就换赛道；没有 vmlinux 时从 `/proc/kallsyms` 找 `hci_conn_add` 反汇编推算偏移，或用 BTF 的 `/sys/kernel/btf/vmlinux`。

### Step 2：用 vhci 搭出可收发的最小环境

**目的**：在没有硬件的情况下让 `hciN` 出现并完成一次命令往返，证明从用户态到核心的路径通畅。
**命令**：`modprobe hci_vhci`，写 `01 03 0c 00` 到 `/dev/vhci`，读回 `04 0e 04 01 03 0c 00`，再 `btmon` 确认包被核心接住。
**失败分支**：读不回事件说明包类型或长度算错，先核对首字节 `0x01` 与 `plen`；设备不出现就先看 `/sys/class/bluetooth/` 与 `dmesg` 里的 vhci 报错。

### Step 3：构造能触达缺陷的报文序列

**目的**：按缺陷类型选入口——LE 广播走事件注入，L2CAP 走分片重组，SCO 走连接复用，把 KASAN 报告稳定打到目标函数。
**命令**：Python 建 `AF_BLUETOOTH/SOCK_RAW/BTPROTO_HCI` 套接字，`bind` 到 `(hci_idx, HCI_CHANNEL_RAW)`，用 `HCI_FILTER` 只留 `0x3e`，再按需 `send`。
**失败分支**：完全没进入目标函数说明过滤条件把包丢了，先把 `type_mask`/`event_mask` 全开确认链路，再逐步收紧；`-EPERM` 就先 `unshare -Urn`。

### Step 4：同尺寸占位并确认读回

**目的**：在释放窗口里喷同档对象，拿回可控数据，确认占位真的打在目标对象上。
**命令**：`msg_msg` 批量喷对应尺寸的正文，用 `MSG_COPY` 读回；或 `pipe()`/UDP `sendmsg` 喷 `pipe_buffer`/`sk_buff` 数据区，读回 `ops` 字段。
**失败分支**：读回仍是旧对象内容说明喷晚了，用 `userfaultfd`/FUSE 把 `copy_from_user` 卡在 free 之后；命中率低就加线程数并绑核。

### Step 5：建立读写原语并完成提权

**目的**：把"能占位"升级成"能任意读写"，最后覆写 `modprobe_path` 或走 `commit_creds` 拿 root。
**命令**：改 `sk_destruct`/`l2cap_chan->ops` 取控制流，先泄漏内核基址，再按目标宽度分次写到 `modprobe_path`，最后触发未注册二进制的执行。
**失败分支**：崩在 `memcpy` 多半是宽度与 `skb_shared_info` 冲突，先换目标地址或分段写；SMEP 下直接跳用户态必崩，改走数据面。

## 常见变体与绕过

- **纯 vhci 无 BlueZ 用户态**：只靠 `open`+`write` 驱动控制器，无 `bluetoothd` 也能触发，判据是 `/sys/class/bluetooth/hci0` 出现但 `ps` 里没有 `bluetoothd`。
- **btvirt 假对端**：用两个虚拟控制器互连制造 ACL/L2CAP 连接，判据是 `btvirt -l2` 后 `btmgmt find` 能看到对方 bdaddr。
- **hciattach 假串口**：用 pty 对冒充 UART，判据是 `hciattach` 返回 0 且 `hciconfig` 出现 `hciN` 但 `l2ping` 不通。
- **mgmt 通道路线**：`HCI_CHANNEL_CONTROL` 下发扫描/配对命令，参数解析面比裸 HCI 宽，判据是 `MGMT_OP_*` 命令能收到 `MGMT_EV_CMD_COMPLETE`。
- **专用 cache 与 cross-cache**：`/proc/slabinfo` 有 `HCI`/`L2CAP`/`SCO` 行时必须走页级回收，判据是对应 `active_objs` 能被打到 0。
- **KASAN 关闭的生产内核**：靠 `slub_debug=FZPU` 的 `0x6b` poison 与 `dmesg` 计数判断，判据是 free 后读回出现 `0x6b` 填充。
- **seccomp 只放 socket**：白名单没有 `msgsnd`/`keyctl`，改用 `setxattr` 或 UDP `sendmsg` 占位，判据是 `socket` 可用而 `msgget` 返回 `EPERM`。
- **单核（`nosmp`）环境**：真并发退化成抢占窗口，判据是 `/proc/cpuinfo` 只有一颗核，此时要吃 `PREEMPT` 的抢占点而非跨核竞态。

## 工具与脚本模板

- `modprobe hci_vhci`：加载虚拟控制器驱动，落地标志是 `/dev/vhci` 与 `/sys/class/bluetooth/hci0` 同时出现。
- `btmon`：读 monitor 通道抓全量 HCI 包，`-w` 存 btsnoop、`-r` 回放，是验证"包真的进了核心"最可靠的工具。
- `hciconfig hci0 up` 与 `btmgmt power on`：前者走 ioctl 起设备并打印 `BD Address`/`State`，后者走 mgmt 通道，两者成对用可判断哪条通道没被裁。
- `btvirt -l2`：起两个互连的虚拟控制器造"对端"，`-s` 起单控制器，是 L2CAP/SCO 题目的标配。
- `hciattach ttyS0 any 115200 noflow`：把串口挂成 HCI 设备，配合 `socat` 的 pty 对可无硬件复现 H4。
- `pahole -C hci_conn vmlinux`：取目标内核的真实尺寸与字段偏移，换内核必重跑，禁止沿用旧偏移表。
- `l2ping <bdaddr>` / `gatttool -b <bdaddr> -I`：验证 ACL 与 LE 链路是否真的建立，没通就别急着调堆布局。
- `grep -E 'HCI|L2CAP|SCO|kmalloc-1k' /proc/slabinfo`：判定 socket 对象在专用 cache 还是通用 kmalloc，直接决定占位策略。
- `syz-repro` / `syz-execprog`：拿现成的 bluetooth 复现程序快速验证内核是否有该缺陷，省掉手写 poc 的时间。
- `unshare -Urn`：在没有 `CAP_NET_ADMIN` 的环境里自建 user+net namespace 拿权限，`bind` RAW/USER 通道前先跑一次。
- BlueZ 的 `mgmt-tester`/`l2cap-tester`：现成的协议一致性用例，改参数就能当触发骨架，比自己从零拼包省一半时间。
- `crash` 或 `drgn` 挂 `/proc/kcore`：断在 `hci_conn_del`、`l2cap_chan_put` 上看引用计数实际值，比读代码猜可靠。

最小可跑骨架，改 `bind((N, 0))` 的第一个值即可接不同控制器：

```python
import os, socket, struct
f = os.open("/dev/vhci", os.O_RDWR)          # 打开即创建 hci0，fd 要一直持有
os.write(f, b"\x01\x03\x0c\x00")             # 0x01 命令 + HCI_Reset(0x0c03) + plen 0
os.read(f, 260)                              # 期望 04 0e 04 01 03 0c 00
s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
s.bind((0, 0))                               # (hci_dev=hci0, HCI_CHANNEL_RAW=0)，需 CAP_NET_ADMIN
s.setsockopt(0, 2, struct.pack("<I2IH", 0xffffffff, 0, 0, 0))  # SOL_HCI=0, HCI_FILTER
s.send(b"\x02" + struct.pack("<HH", 0x0040, 4) + b"ABCD")      # 0x02 ACL, handle 0x40/len 4
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `bind` 返回 `EPERM` | `HCI_CHANNEL_RAW`/`USER` 需要 `CAP_NET_ADMIN` | 先进 `unshare -Urn` 拿新 userns 的权限，或改用 `HCI_CHANNEL_MONITOR` |
| 写 `/dev/vhci` 后设备消失 | fd 被关闭，vhci 的生命周期与 fd 绑定 | 整个 poc 生命周期内保持 fd 打开，别用 `with open` 短语句 |
| 收不到任何事件 | `HCI_FILTER` 的 `type_mask`/`event_mask` 把包滤掉 | 先设 `{0xffffffff,0,0,0}` 全放行跑通，再逐步收紧到只看 `0x3e` |
| KASAN 报 UAF 但占位读回是旧数据 | 喷晚了，free 与 alloc 之间被别的线程抢走 | 用 `userfaultfd` 卡住 `copy_from_user`，或提高喷子线程数与绑核 |
| 占位一写就崩 | `msg_msg` 的 `m_list`/`m_type` 被覆盖，链表遍历解引用垃圾指针 | 只改 `m_ts` 与正文，保留 `m_list`/`m_type`，先 `MSG_COPY` 只读验证 |
| 提权后 `modprobe_path` 不生效 | 路径超 256、或 `[core]`/`modprobe` 已被禁用 | 用短绝对路径，检查 `kernel.modprobe` 与 `CONFIG_STATIC_USERMODEHELPER` |

- 验证：`dmesg` 里 `Allocated by task` 栈顶必须是 `hci_conn_add`、`l2cap_chan_create` 或 `sco_conn_add` 之一，否则占位对象打错了。
- 验证：占位后立刻用 `MSG_COPY` 读回，确认读到的 `handle`/`cid`/`state` 已是自己写入的值，再往下走。
- 验证：把 `l2cap_chan->sdu` 指向已知可读地址，`recv` 读回内容含 `hci0` 或 `vhci` 字符串，才算任意读成立。
- 验证：`commit_creds` 前后各打一次 `getuid()`，确认由 1000 变 0，别拿 `id` 输出的偶发假象当成功。
- 验证：整套 exp 连跑 20 次统计成功率，低于五成先修窗口稳定性，再谈换占位对象。

## 进阶方向

- `proto_register` 的 `alloc_slab` 参数在 4.x 与 6.x 上是否一致，Bluetooth 三个 proto 到底建没建专用 cache，能否据此设计跨版本通用占位。
- `hci_conn_hash` 的桶数与 `handle` 取模关系能否被用来预测对象地址低 12 位，把概率占位变成确定性占位。
- `l2cap_chan_hold_unless_zero` 覆盖不到的取指针路径还有哪些，尤其是 `l2cap_conn->chan_l` 的遍历者在哪些锁外。
- LE 扩展广播报告的 `num_reports` 上限与 `data_len` 组合能否构造跨 skb 边界的读，`skb_pull` 失败后的回滚是否干净。
- `HCI_CHANNEL_USER` 的设备独占语义能否与 netns 生命周期组合，制造"设备已注销但命令队列仍有工作项"的长窗口。
- 现代内核的 CFI/kCFI 是否覆盖 `sk_destruct` 与 `l2cap_ops` 回调；若被覆盖，该退到哪条纯数据面（改 `modprobe_path`/`core_pattern`）。
- `CONFIG_RANDOM_KMALLOC_CACHES` 下如何先用一条泄漏把 cache 序号定下来，再定向喷，把随机化降级成概率问题。
- vhci 与真实 HCI 控制器在锁与调度上的差异（`vhci` 的 `hdev->workqueue` 是共享还是独占），是否会让题目在真机上不复现。

## 参考来源

- Bluetooth Core Specification Vol 2（BR/EDR 控制器）与 Vol 6（LE 控制器）：HCI 命令、事件与 ACL/SCO 帧格式
- BlueZ 官方协议文档的 HCI、L2CAP、MGMT 章节，以及 `btmon`/`btmgmt`/`btvirt` 的工具说明
- Linux UAPI 头 linux/bluetooth.h、hci_sock.h、l2cap.h、sco.h 的结构体与常量定义
- Linux 内核源码 net/bluetooth 目录（af_bluetooth.c、hci_sock.c、hci_core.c、hci_event.c、l2cap_core.c、sco.c）
- BlueZ emulator 的 btvirt 实现与 drivers/bluetooth/hci_vhci.c 的设备创建流程
- syzkaller 的 bluetooth 系统调用描述与内核 net/bluetooth 的历史修复记录（仅作缺陷模式参照）
