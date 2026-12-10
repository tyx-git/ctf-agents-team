---
title: "CTF Pwn - FUSE 守护进程与用户态文件系统攻击面"
categories: ["pwn"]
topics:
  - "FUSE 请求通道与 /dev/fuse 语义"
  - "ioctl 与 mount 权限门槛"
  - "FUSE 请求结构体与越界"
  - "守护进程崩溃与内核侧状态"
  - "unprivileged fuse 与命名空间"
signals:
  - "容器或 jail 内挂载了自定义文件系统，或出现 /dev/fuse"
  - "存在 mount/fusermount/uid/gid 相关的 setuid 助手"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - FUSE 守护进程与用户态文件系统攻击面

> **适用版本**：Linux 4.18 及以上内核（`fs/fuse` 拆分重构之后），libfuse 3.x 为主，2.9 的差异单独标注
> **最后更新**：2026-12-10
> **覆盖**：`/dev/fuse` 线协议、mount 与 fusermount 的权限模型、daemon 与内核双侧攻击面、容器内利用链
> **参考**：见文末参考来源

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

**信号：`/dev/fuse` 出现在容器里。** `ls -l /dev/fuse` 能看到字符设备、`grep -w fuse /proc/filesystems`
命中，说明内核 FUSE 模块已加载；若这也是容器里唯一的"非常规"设备节点，挂载能力就是本关的入口。

**信号：`mount` 输出里有非 overlay/tmpfs 的自定义类型。** `mount | grep -vE 'overlay|tmpfs|proc|sysfs'`
若列出 `fuse.xxx` 条目，说明已有一个 daemon 在跑，先把它的二进制和配置抠出来。

**信号：存在 setuid 的挂载助手。** `find / -perm -4000 -type f` 命中 `fusermount3`、`fusermount` 或
`mount`，表示即使 uid 不是 0 也能走到 `mount(2)` 之前的特权分支，`fusermount` 自身就是攻击面。

**判读：先分清打 daemon 还是打内核。** 有 daemon 源码或可执行文件时，主战场在用户态解析；
只给挂载点和内核日志时，主战场在 `fs/fuse` 的请求生命周期与权限语义。

**信号：`/etc/fuse.conf` 可写或含 `user_allow_other`。** 前者能改全局策略，后者让 `allow_other`
生效，是跨用户读取别人挂载内容的常见跳板。

**判读：`unshare -Ur` 能否成功。** `unshare -Ur --map-root-user true` 返回 0 即拥有命名空间内的
`CAP_SYS_ADMIN`，可以在无真实 root 的情况下自行 `mount(2)` 一个 FUSE 文件系统。

## 核心知识点

### 1. 通道：/dev/fuse 上的请求与应答

FUSE 把文件系统操作从内核搬到用户态：VFS 拦截一次 open/read/lookup，把它序列化成一条请求塞进
`/dev/fuse` 的队列，daemon 用 `read(2)` 取出、处理后用 `write(2)` 把结果放回去。协议是自描述的
二进制流，每条请求以 `struct fuse_in_header` 开头，后面紧跟与 opcode 对应的请求体。

`len` 是整条消息的总长度（含头部），不是负载长度；`unique` 由内核单调分配，daemon 回包必须原样
带回，内核靠它把应答匹配回等待中的请求；`nodeid` 标识目标节点，很多手写 daemon 直接拿它去索引
自己的表，这是最典型的越界入口。回包只有 16 字节头加负载。

```c
struct fuse_in_header {   /* 40 字节，read(2) 拿到的第一段 */
    uint32_t len;         /* 整条请求总长，含头部 */
    uint32_t opcode;      /* FUSE_LOOKUP / FUSE_READ / FUSE_NOTIFY_* */
    uint64_t unique;      /* 内核分配，回包必须原样带回 */
    uint64_t nodeid;      /* 目标节点号，daemon 常拿它直接索引 */
    uint32_t uid, gid, pid, padding;
};
struct fuse_out_header {  /* 16 字节 */
    uint32_t len; int32_t error; uint64_t unique;   /* error 为 0 或负 errno */
};
```

一次 `read` 可能返回**多条**请求首尾相接，必须按各自的 `len` 循环切分，而不是只解析第一条。
单次传输的上限由 `FUSE_MAX_MAX_PAGES`（256 页）与 `FUSE_INIT` 协商出的 `max_pages` 共同决定，
4 KiB 页下一条应答最大约 1 MiB，`max_write` 在协商时由 daemon 声明。

### 2. 挂载门槛：mount(2)、fusermount3 与 allow_other

`mount(2)` 对 FUSE 类型同样要求 `CAP_SYS_ADMIN`，普通用户走不通。替代路径是 `fusermount3`：
它是 setuid root 的助手，由 daemon 拉起，daemon 与助手之间用 Unix socket 传已打开的设备 fd，
文件描述符号通过环境变量 `_FUSE_COMMFD` 交接。助手完成挂载后把 `/dev/fuse` 的 fd 回传给 daemon，
daemon 从此只在用户态读写这个 fd。

三个挂载选项的语义必须分清：

- `allow_other`：允许非挂载者访问该文件系统，默认只有挂载者可见，`root` 也不自动例外。
- `user_allow_other`：`/etc/fuse.conf` 里的全局开关，未打开时非 root 传 `allow_other` 会被拒。
- `default_permissions`：让内核按 inode 的 mode/uid/gid 自行做权限检查；不带它时，权限判定完全
  由 daemon 返回值决定，`access` 一律放行，这正是 CTF 里最常被利用的语义差。

```bash
# 无真实 root 时：先拿 user namespace 内的 CAP_SYS_ADMIN
unshare -Ur --map-root-user sh -c '
  fusermount3 -o default_permissions,fsname=demo /mnt/d
'
# 有 CAP_SYS_ADMIN 时可以绕过助手直接 mount(2)
```

`fusermount3` 会校验挂载点：必须是目录、不能是符号链接、对其父目录要有写权限，还要防止
挂载点被替换。校验一旦有缺口，setuid root 的助手就会把攻击者的路径挂成任意位置。

### 3. 攻击面一：daemon 解析恶意镜像与请求

当目标给的是一个文件系统镜像（而非 daemon）时，daemon 读镜像里的超级块、inode 表、目录项，
任何"镜像里的长度字段直接当尺寸用"都是候选点。常见位置是 `lookup` 的名字长度、`readdir` 的
`fuse_dirent` 链、以及 `nodeid` 到内部数组的索引。

```c
struct fuse_dirent {
    uint64_t ino;
    uint64_t off;
    uint32_t namelen;   /* 不含结尾 NUL */
    uint32_t type;
    char     name[];    /* 条目整体按 FUSE_DIRENT_ALIGN 8 字节对齐 */
};
```

`readdir` 的负载是一个 `fuse_dirent` 数组，每个条目起点按 8 字节对齐、`namelen` 与 `off` 决定下一条
的位置。只校验总长度而不校验 `namelen`，就会让 daemon 越过缓冲区读名字；对齐计算写错则会
产生"差几个字节"的错位，静默读错数据更难发现。

另一类输入是内核发来的请求体本身：`FUSE_SETXATTR` 的 value 长度、`FUSE_WRITE` 的 size 与 offset、
`FUSE_IOCTL` 的可变长参数，都是 daemon 侧容易只信头部字段就动手的地方。

### 4. 攻击面二：内核 fs/fuse 侧的请求生命周期

daemon 回包时，`fuse_dev_do_write` 先读 16 字节的 `fuse_out_header`，再用其中的 `unique` 在连接上
查找对应的待决请求（新内核走 `fuse_req_find`，老内核遍历 `processing` 链表）。找到后从链表摘除、
唤醒等待者、把应答拷回。`unique` 完全由用户态写入，攻击者可以填任意 64 位值来探测查找逻辑。

由此衍生三类问题：其一，伪造或重复 `unique`（例如重放一个已完成的 `unique`）触发重复摘链，
`list_del` 作用在已释放节点上形成 UAF；其二，多线程并发 write 对同一请求的摘除存在窗口，
典型的 double-free 成因；其三，`FUSE_NOTIFY` 与 `FUSE_INTERRUPT` 会反向创建/终止请求，
前者由 daemon 主动推送、后者可打断别的进程的请求，二者的生命周期若与普通应答交叉，就会出现
"应答迟到、请求已亡"的状态错配。

回包侧的输入校验同样值得试：`len` 小于 16、`error` 为正数、`unique` 为 0 这些非法组合，不同内核
版本的处理并不一致，有的直接回 `EINVAL`，有的把错误值原样写回等待者的返回值而形成信息泄露；
另一维度是 `max_background` 一类配额，后台请求占满后新请求被阻塞，这种资源耗尽比内存破坏更容易
稳定复现。

对 CTF 而言，这条路线通常不要求完整 ROP：先用异常的 `unique`、超长 `error`、错配的 `len` 观测
内核日志与返回值（`EINVAL`、`ENOENT`、`EIO` 的差异），确认版本走的是旧链表还是新查找表，再决定
是打竞态还是打结构体字段。

### 5. 攻击面三：fusermount 的 setuid 语义与历史漏洞模式

`fusermount3` 以 root 身份运行，却接受普通用户完全可控的参数：挂载点路径、`-o` 选项串、环境变量。
真正被攻击的是"它替谁做了决定"。历史上反复出现的模式有三类：

- 挂载点校验绕过：检查时路径是目录，检查后换成符号链接或 `..` 跳转，导致挂到任意位置。
- 卸载路径问题：`umount` 子命令对路径做规范化，攻击者用相对路径把别人的挂载卸掉。
- 元数据写入：早期版本会更新 `/etc/mtab`，写入竞态或内容注入可改写系统文件。

选项串本身也是注入面：`-o` 里拼接的 `fsname=`、`subtype=` 若未经转义就进入命令行或 mtab，
可诱导助手按攻击者意愿改变行为。现代版本已收紧为只接受白名单选项并改用 `libmount` 写 mtab，
但自编译的旧版或发行版补丁缺失仍然是常见考点。

更隐蔽的是 fd 交接环节：助手把已打开的 fd 经 socket 交给 daemon，若 `_FUSE_COMMFD` 被指向攻击者
自己的 socket，攻击者无需提升权限就能接管别人的 FUSE 连接，读到另一个用户的全部文件操作内容。
检查时看 `PATH` 与 `FUSERMOUNT_DIR` 是否可控，以及助手是否在降权之后才校验参数。

在容器里，`unshare -Ur` 加 `fusermount` 的组合可以把"无 root"变成"有挂载能力"：命名空间内
uid 0 映射到外面某个 uid，助手看到的是命名空间内的权限判断，于是挂载成功、攻击面随之暴露。

### 6. CTF 用法：伪造文件系统与宿主交互

最常见的一关是"容器内挂载伪造文件系统，让宿主上的程序拿到攻击者想要的返回值"。宿主执行
`stat`/`open` 时，内核把请求转给容器里的 daemon，daemon 可以返回任意 `st_uid`、`st_mode`、
任意文件内容。于是可以做到：让宿主以为某个文件属于 root 且可执行、让宿主读到一段伪造的
配置或脚本、让宿主在 `readdir` 时看到一个本不存在的路径。

`default_permissions` 缺省时，权限判定完全信任 daemon 的 `access` 应答，绕过检查只需返回 0。
`mmap` 场景要区分两条路：普通 FUSE 页由内核页缓存管理，`direct_io` 则每次读写都落到 daemon，
前者容易观察到缓存与回写延迟，后者行为更接近"每次 syscall 都问 daemon"。

排查时先看 `mount | grep fuse` 里的选项串：是否带 `direct_io`、`default_permissions`、`allow_other`，
这几项决定哪些语义可以被伪造，也决定伪造出来的权限能否真正骗过宿主。

daemon 崩溃是另一条线索：fd 关闭后内核把连接标为失效，所有后续操作返回 `ENOTCONN`，挂载点
变成"僵尸"；如果崩溃发生在请求处理中途，内核可能打印 `fuse: ... bad ...` 之类的告警，这些告警
既是指路牌，也可能是可利用的断言。

## 攻击链与解题流程

### Step 1：确认 FUSE 触达能力与版本

**目的**：判断目标是否允许起/接 FUSE，以及内核 FUSE 协议版本，决定后续打 daemon 还是打内核。
**命令**：`ls -l /dev/fuse; grep -w fuse /proc/filesystems; uname -r; find / -perm -4000 -name '*mount*' 2>/dev/null`
**失败分支**：没有 `/dev/fuse`、也没有 `CAP_SYS_ADMIN` 与可用 userns，说明 FUSE 路线不成立，转向常规 pwn。

### Step 2：起最小 daemon 复现通道

**目的**：拿到一个能收发的自己写的 daemon，把"镜像→请求→应答"的链路跑通。
**命令**：`unshare -Ur --map-root-user sh -c 'fusermount3 -o fsname=demo /mnt/d && ./daemon /mnt/d'`
**失败分支**：助手拒绝挂载时检查挂载点是否为符号链接、父目录权限、`/etc/fuse.conf` 的 `user_allow_other`。

### Step 3：判定攻击面归属

**目的**：区分"打 daemon 的解析"与"打内核的请求生命周期"，避免在错误一侧浪费时间。
**命令**：`strings -a ./daemon | grep -E 'fuse_(in|out)_header|7\.[0-9]+'; dmesg | tail -30 | grep -i fuse`
**失败分支**：只有镜像、没有 daemon 可执行文件时，转镜像解析路径；只有内核日志时，从 `FUSE_INIT` 版本号倒推结构布局。

### Step 4：构造异常请求与越界

**目的**：用可控的 `nodeid`/`namelen`/`unique` 触发越界或状态错配，拿到可观测的崩溃或信息泄露。
**命令**：`./probe --nodeid 0xffffffff --namelen 0x4000 --unique 1`（自写 write 回包，绕过 libfuse 的封装）
**失败分支**：若内核已严格校验、只回 `EINVAL`，把方向切到 `FUSE_INTERRUPT` 与并发摘链的竞态窗口。

### Step 5：把能力落到目标行为上

**目的**：把"能返回任意值"变成"宿主按攻击者意愿行事"——读文件、过权限、执行脚本。
**命令**：在 daemon 里对目标路径返回伪造 `st_uid`/`st_mode`，再在宿主侧触发 `stat` 与 `open` 观察结果。
**失败分支**：宿主不访问该挂载点时，换挂载点或换诱饵文件名；仍无效果则回到 Step 3 重新确认调用路径。

## 常见变体与绕过

1. 变体特征：只读 rootfs，但 `/dev/fuse` 与 `fusermount3` 都在 → 应对：用 userns 内挂载，不依赖写系统目录。
2. 变体特征：没有 setuid 助手但进程有 `CAP_SYS_ADMIN` → 应对：跳过 `fusermount3`，直接 `mount(2)`。
3. 变体特征：`unshare` 被 seccomp 拦截 → 应对：找已存在的 daemon 或其 socket，转而攻击已挂载的实例。
4. 变体特征：daemon 本身是 setuid root → 应对：优先在 daemon 解析路径上做内存破坏，收益远高于内核路线。
5. 变体特征：内核较老、`unique` 只做链表遍历 → 应对：重放/伪造 `unique` 打 double-free，注意堆布局稳定化。
6. 变体特征：只给镜像文件、不给可执行文件 → 应对：按超级块与 inode 表布局定位长度字段，找解析越界。
7. 变体特征：`/dev/fuse` 权限异常宽松 → 应对：任意用户可写入伪造应答，直接污染别人的挂载视图。
8. 变体特征：daemon 崩溃后挂载点残留 → 应对：利用 `ENOTCONN` 前后的状态差做探测，或抢占同一挂载点重新挂载。

## 工具与脚本模板

- `fusermount3` / `fusermount`：非特权挂载与卸载，同时是 setuid 攻击面的载体。
- `unshare`：创建 user/mount 命名空间，在无 root 时获得挂载能力。
- `strace -f -e trace=read,write,ioctl`：观察 daemon 与 `/dev/fuse` 的实际报文边界。
- `ltrace` / `gdb` 断点 `fuse_session_loop`：定位 daemon 的请求分发入口与结构体解析点。
- `mount.fuse3` 与 `-o debug`：打印每条请求的 opcode、nodeid、unique，最快看清协议走向。
- `hexdump -C` / `xxd`：核对 `len`、`namelen`、对齐填充，验证手动构造的报文。
- `libfuse` 的 `passthrough` 示例：改造成"所有应答由脚本决定"的伪造文件系统。
- `dmesg -w`：实时观察 `fs/fuse` 的告警与断言，是内核侧路线的唯一低成本信号。
- `capsh --print` / `/proc/self/status`：确认 `CapEff` 是否有 `CAP_SYS_ADMIN`。
- `syz-executor` 或自写 fuzz 循环：对 `nodeid`、`namelen`、`unique` 做定向变异。
- `strace -f -e trace=openat,mount,mount_setattr`：看清 `fusermount3` 在挂载前后做了哪些特权调用。
- `bpftrace` / `perf trace`：在没有 strace 权限时，旁路统计 daemon 侧 `read`/`write` 的字节数。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解析负载时读飞 | 把 `len` 当成负载长度 | 先校验 `len >= 40`，再按 `len - 40` 取体 |
| 内核一直等不到应答 | `out_header.unique` 写错或 `len` 不符 | 原样回带 `unique`，`len = 16 + 负载长` |
| 挂载报 `EPERM` | 无非特权挂载路径或助手缺失 | 走 `unshare -Ur`，或确认 `fusermount3` 存在 |
| `allow_other` 不生效 | `/etc/fuse.conf` 未开 `user_allow_other` | 打开开关后再挂载，注意权限收紧 |
| 崩溃后全部操作返回 `ENOTCONN` | 连接失效，挂载点变僵尸 | 保持 daemon 存活，或重新挂载 |
| 只处理了第一条请求 | 一次 `read` 可能带回多条 | 按每条 `header.len` 循环切分 |

**验证要点**：

- 用 `strace` 确认 daemon 侧 `read` 的返回值与 `header.len` 一致，多请求场景下循环次数正确。
- 构造 `nodeid` 为超大值时观察是 `ENOENT` 还是崩溃，前者说明有边界检查、后者才是越界点。
- 伪造 `unique` 后检查内核是否输出去重/失配告警，据此判断走的是链表还是查找表。
- 在带 `default_permissions` 与不带两种配置下各跑一次 `access`，确认权限语义差是否真实存在。

## 进阶方向

- 精读 `fs/fuse/dev.c` 的 `fuse_dev_do_write` 与请求查找路径，画出"创建→入队→摘除→释放"的状态机。
- 研究 `FUSE_NOTIFY` 系列（`POLL`、`INVAL_*`、`STORE`、`RETRIEVE`）的反向通知路径与生命周期差异。
- 分析 `fuse_dirent` 对齐与 `readdirplus` 的填充逻辑，构造只错位几个字节的镜像。
- 跟进 `fusermount3` 的挂载点校验实现，理解 `mount` 与 `libmount` 的分工变化。
- 在 userns 与 seccomp 组合限制下寻找仍可触达的挂载路径（已存在的 socket、systemd 挂载单元）。
- 用 `direct_io` 与页缓存两条路径对比同一文件的读写时序，寻找 TOCTOU 型差异。
- 关注内核 FUSE 的后台请求（`max_background`）与中断处理，竞态窗口往往藏在这里。
- 对比 `FUSE_INIT` 的协商字段（`max_write`、`max_pages`、`flags`）与旧 daemon 的兼容分支，兼容代码通常校验最松。

## 参考来源

- Linux 内核源码 `fs/fuse/dev.c`、`fs/fuse/dir.c`、`fs/fuse/file.c`
- 内核 uapi 头 `include/uapi/linux/fuse.h`（协议结构体与 opcode 的唯一权威定义）
- 内核文档 `Documentation/filesystems/fuse.rst`
- libfuse 项目仓库及其 `fusermount3` 实现
- libfuse 头 `include/fuse_lowlevel.h` 与 `fuse_common.h` 里的协议常量
- `man 4 fuse`、`man 8 mount.fuse3`
