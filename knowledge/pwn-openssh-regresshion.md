---
title: "CTF Pwn - OpenSSH regreSSHion 类信号处理漏洞"
categories: ["pwn"]
topics:
  - "CVE-2024-6387 的竞态根因与 async-signal-safe"
  - "受影响版本区间与 LoginGraceTime 缓解"
  - "SIGALRM 处理器的堆破坏路径"
  - "概率评估、重试策略与网络抖动"
  - "本地复现、gdb 附加与同类缺陷模式"
signals:
  - "目标 sshd 版本落在 8.5p1–9.7p1，且监听 22 端口"
  - "日志反复出现 Timeout before authentication for ... port ..."
  - "sshd 配置 LoginGraceTime 非 0（默认 120 秒）"
  - "进程模型为 pre-auth 子进程，fork 后地址空间继承"
  - "崩溃日志含 do_child / grace_alarm_handler / syslog 栈帧"
  - "系统为 glibc 发行版且未打 9.8p1 补丁"
  - "连接后不认证，等待固定秒数即触发 SIGALRM 路径"
load_when: "目标是 OpenSSH 服务且版本可疑，或需要分析信号处理器竞态类漏洞的成因、概率与复现时加载本文"
---

# CTF Pwn - OpenSSH regreSSHion 类信号处理漏洞

> **适用版本**：OpenSSH 8.5p1–9.7p1（CVE-2024-6387，2024-07-01 修复于 9.8p1）；更老分支 < 4.4p1 若未打 CVE-2006-5051 补丁同样受影响；glibc 2.17–2.39
> **最后更新**：2026-12-13
> **覆盖**：竞态根因与 async-signal-safe 规则、版本与缓解、堆破坏路径、概率与重试、本地复现调试、同类 sig handler 缺陷模式
> **参考**：Qualys 安全公告、NVD CVE-2024-6387、OpenSSH 发布说明、signal-safety(7)、glibc MallocInternals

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

- **看到 `ssh -V` 输出 `OpenSSH_9.2p1` 之类且落在 8.5p1–9.7p1**：命中 CVE-2024-6387 的版本区间，但版本只是必要条件，还要看 `LoginGraceTime` 是否为 0。
- **看到 `sshd_config` 里 `LoginGraceTime 120`（默认值）**：说明登录宽限定时器开启，未认证连接超时后会触发 SIGALRM，攻击面成立。
- **看到 `LoginGraceTime 0`**：宽限定时器被禁用，竞态路径不可达；但 9.8 之前这会带来无限未认证连接占满 `MaxStartups` 的 DoS 风险。
- **看到日志中大量 `Timeout before authentication for <ip> port <n>`**：这是处理器被触发的直接证据，短时间内成百上千条说明有人在尝试该漏洞。
- **看到 `ps` 中 sshd 存在 `[priv]` 与 `[net]` 两类子进程**：确认 privsep 模型，pre-auth 网络子进程以 root 起、尚未降权，在此处 RCE 等价于 root。
- **看到崩溃栈包含 `grace_alarm_handler` → `syslog` / `malloc` / `free`**：这是 signal handler 内调用非 async-signal-safe 函数的典型现场，堆已损坏。
- **看到 dmesg 出现 `sshd` 的 `general protection fault` 或 glibc `double free or corruption`**：说明堆元数据被处理器打断后又重复操作，属于可利用的破坏形态。
- **看到目标系统是 Alpine/musl**：musl 的 `syslog` 实现与 malloc 行为不同，公开 PoC 主要针对 glibc，成功率与偏移都要重估。
- **看到 `PerSourcePenalties` 出现在 `sshd_config`**：说明是 9.8+ 新配置，通常已修复；该配置用于惩罚反复失败来源，间接增加爆破成本。
- **看到服务由 `xinetd`/`inetd` 拉起且每次 fork**：地址空间继承使「一次泄露多次复用」的假设成立，与 fork 型爆破题思路一致。
- **看到 sshd 以非 root 用户运行**：pre-auth 进程已降权，漏洞的实际收益降为普通用户权限，利用价值大幅下降但仍可做横向。
- **看到 `UsePAM yes` 且 PAM 栈复杂**：认证前后的代码路径被拉长，SIGALRM 命中 malloc 的概率分布会变化，重试次数需实测。

- **看到 `VersionAddendum` 或 banner 与包版本不一致**：banner 可被配置篡改，判定必须结合包管理器与行为特征，不能只信一行字符串。
- **看到目标同时跑着 `sshd` 与 `dropbear`**：dropbear 不受该 CVE 影响，先确认 22 端口到底由谁监听（`ss -ltnp`）。
- **看到容器内 `/etc/ssh/sshd_config` 被挂载覆盖**：镜像版本仅供参考，以运行中进程的实际配置为准。

### 决策：看到 X 就做 Y

- 版本命中但 `LoginGraceTime 0` → 直接放弃该路径，转去查 `AuthorizedKeysCommand`、`PermitRootLogin` 等配置面。
- 版本命中且默认 120 秒 → 先做无害验证：不发认证、只等超时，看日志是否出现 `Timeout before authentication`。
- 目标为 glibc 64 位 → 预期成功率极低，仅作研究复现；真实比赛/评估优先找配置错误而非打竞态。
- 目标是 CTF 简化服务（自写 `alarm()` + handler）→ 直接按「handler 调用 free/malloc」建模，不需要真 sshd。
- 有本地 root 可复现 → 用 `LoginGraceTime 2` 缩短周期做堆破坏观测，再推算真实场景。
- 打不动竞态 → 转配置审计：`PermitEmptyPasswords`、`AllowTcpForwarding`、`ForceCommand` 往往更容易出题。

- 目标不可达但版本可疑 → 先用 `nc` 看 banner 是否被中间设备改写，再决定是否更换探测端口（常见高位端口映射）。
- 比赛只给二进制与说明 → 直接读 handler 函数体的调用列表，按 signal-safety 白名单定位违规点，不必真打竞态。

### 补测清单（按序执行，命中即止）

1. `ssh -V` 与 `nc -w1 <host> 22` 抓 banner：拿到 `SSH-2.0-OpenSSH_x.y` 版本串。
2. `nmap -sV -p22 <host>`：确认实际运行的 sshd 版本与 banner 是否一致（banner 可被改）。
3. 连上不发认证，`sleep 130` 后看连接是否被服务端主动断开：验证 LoginGraceTime 生效。
4. `sshd -T | grep -i logingracetime`（需本地访问）：直接读生效配置。
5. 抓包看服务端断开前是否发送 `disconnect` 消息：确认走的是宽限超时而非认证失败。
6. 查系统补丁：`dpkg -l openssh-server` / `rpm -q openssh-server`，版本号是否 ≥ 9.8p1。

## 核心知识点

### 竞态根因：SIGALRM 与 async-signal-safe

- CVE-2024-6387 的本质是「信号处理器中调用了非 async-signal-safe 函数」，而不是某个解析器的内存错误。
- pre-auth 连接超过 `LoginGraceTime` 后，内核投递 SIGALRM，sshd 的处理器 `grace_alarm_handler()` 在「任意指令边界」抢占主流程执行。
- 该处理器会走断开连接与记日志的路径，最终进入 `syslog()`；glibc 的 `syslog` 内部会操作静态状态并可能 `malloc`/`free`，这些都不是 async-signal-safe 的。
- 若信号恰好落在主流程正持有 malloc 内部锁、或正在修改 bin 链表的时刻，处理器再次进入 malloc 就会看到中间状态，造成链表损坏、双重释放或块重叠。
- POSIX 只保证一小部分函数可在信号处理器中安全调用（`write`、`_exit`、`signal` 等），`malloc`/`free`/`printf`/`syslog`/`strerror` 全部不在列表内。
- 因此这是一个「时间窗口 + 堆状态」双重条件的竞态：信号必须落在 malloc 临界区内，且落在能造成可利用破坏的那几条指令附近。
- 处理器执行完毕后通过 `siglongjmp`/`_exit` 离开，堆损坏被留在进程里，下一次分配或释放才暴露，因此崩溃点常与触发点相距很远。
- glibc 的 tcache 让破坏更容易利用：tcache 的 `next` 指针无校验（2.32 前），一次可控写就能拿到任意分配。
- 9.8p1 的修复方式是把信号处理器改为只设置 `volatile sig_atomic_t` 标志，由主循环轮询处理，彻底避免在 handler 内做复杂操作。
- 这类缺陷与「多线程信号」不同：sshd 这里是单线程 + 信号抢占，属于「异步重入」问题，分析时不要套 pthread 的锁模型。
- 判断一个 handler 是否违规：把 handler 里调用的每个函数对着 `signal-safety(7)` 的白名单查一遍，任一不在名单就是缺陷。
- 记录证据的方式：在 handler 入口下断点、打印 `$sp` 与调用栈，确认它落在 `malloc`/`free` 的地址区间内。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 判定 handler 违规 | handler 调用 `syslog`/`malloc`/`printf` | 按 signal-safety 白名单逐条核对 |
| 判定窗口命中 | 崩溃栈里 handler 帧嵌在 malloc 帧之间 | 用 gdb 复现并保存栈 |
| 判定可利用 | `double free or corruption` 且块可控 | 转堆布局控制，构造重叠 |
| 判定已修复 | handler 只有赋值与 `write` | 版本 ≥ 9.8p1 |

```c
/* 违规写法：handler 内做复杂操作 */
static void on_alarm(int sig) {
    syslog(LOG_INFO, "timeout");   /* 非 async-signal-safe */
    cleanup_exit(255);             /* 内部还会 free/exit */
}
/* 合规写法：只置标志，主循环处理 */
static volatile sig_atomic_t g_timeout = 0;
static void on_alarm_ok(int sig) { g_timeout = 1; (void)sig; }
```

### 受影响版本与缓解措施

- 受影响：OpenSSH 8.5p1 至 9.7p1（含）；以及 4.4p1 之前、未打 CVE-2006-5051 补丁的版本。
- 不受影响：9.8p1 及以后；以及已经回移修复补丁的发行版版本（如各厂商的 backport）。
- CVE-2006-5051 是同一处代码的早期版本，2006 年修复后又在 8.5p1 的重构中被「重新引入」，这正是 regreSSHion 名字的由来。
- 官方缓解：升级到 9.8p1；临时缓解是把 `LoginGraceTime` 设为 `0`，使定时器不再启动。
- `LoginGraceTime 0` 的代价：未认证连接可以无限挂起，攻击者可占满 `MaxStartups`（默认 10:30:100）造成拒绝服务。
- 9.8p1 同时引入 `PerSourcePenalties`，对反复失败/超时的来源做惩罚性延迟与拒绝，属于纵深防御。
- 发行版 backport 的判定不能只看版本号：Debian/Ubuntu 会在旧版本号上打补丁，应以 changelog 与包版本为准。
- 容器镜像常停留在旧版本且 `LoginGraceTime` 默认，是实际暴露面最大的地方；`docker inspect` 看到的镜像标签不等于 sshd 版本。
- 关闭 `PermitRootLogin`、限制 `AllowUsers` 不能缓解该漏洞，因为漏洞在认证之前触发。
- 网络层缓解（仅允许可信 IP 访问 22 端口）有效但属于架构手段，不是补丁。
- 检测思路：在同一来源 IP 上统计单位时间内的 `Timeout before authentication` 日志条数，突增即为扫描/尝试特征。
- 若无法立即升级，可把 `LoginGraceTime` 调到很小（如 10 秒）以减少窗口暴露时间，但仍不等于修复。

### 堆破坏路径与利用原语

- 处理器命中点若在 `malloc` 内部，重入会破坏 `tcache`/`fastbin` 的单链表，产生「同一块被链入两次」的效果。
- 若命中点在 `free` 内部，重入可能让同一 chunk 同时进入两个 bin，后续两次分配返回同一地址，形成重叠写。
- 重叠写是整条链的起点：控制一个 chunk 的 `fd` 即可在下次分配时得到任意地址（2.32 前无 safe-linking）。
- 2.32+ 的 safe-linking 要求泄露堆地址才能构造合法 `fd`，进一步抬高难度，这也是 64 位目标更难的原因之一。
- pre-auth 进程内可控数据有限：banner 交换、KEX 算法列表、认证尝试的用户名都会进入堆分配，可作为喷的内容。
- 可利用的最终目标通常是 `__free_hook`（2.34 前）或 `__malloc_hook`（已移除），新版本改用 FSOP 或 `exit_funcs`。
- 由于 pre-auth 进程是 root，拿到代码执行即 root，无需再提权；但若 privsep 已降权，则收益降低。
- 破坏后的「下一次分配」来自何处决定了利用窗口：连接断开路径会分配日志缓冲，是较稳定的触发点。
- 该漏洞的公开利用普遍不稳定：同一目标可能需要数千到上万次连接，且失败时服务端会崩溃重启（若有守护）。
- 利用时要注意「崩溃即暴露」：sshd 崩溃会写日志并可能触发监控告警，隐蔽性差。
- 若目标是 systemd 托管的 sshd，崩溃后会自动重启，等于给攻击者无限重试机会，这也是该漏洞被评高分的原因之一。
- 从研究角度，最小复现应把「handler 内 malloc」抽象成一个玩具程序，先验证破坏形态，再迁移到真实 sshd。

### 概率、重试与网络条件

- Qualys 公告给出的实测量级：32 位 glibc 目标约 1 万次连接、平均 6–8 小时可获得成功；64 位目标难度显著更高。
- 成功率取决于三个独立概率：信号落在临界区的概率、临界区内堆状态可被利用的概率、利用后不崩溃的概率。
- 缩短 `LoginGraceTime` 会提高单位时间内的信号投递次数，但同时也缩短了每次连接的窗口，净效果需实测。
- 网络抖动会改变信号到达时机：高延迟链路上信号更容易落在「等待 I/O」而非「堆操作」中，反而降低命中率。
- 并发连接能提高尝试速率，但 `MaxStartups` 会限流，超过阈值后新连接被随机丢弃，实际并发应低于该阈值。
- 重试脚本必须处理「服务端崩溃重启」：连接失败后要退避并重新探测 banner，不能盲目狂刷。
- 成功判定不能只看「连接断开」：要检测是否出现异常 shell 输出、或服务端是否在预期外重启。
- 在 CTF 场景中这类漏洞很少要求真打竞态，更多是「给出补丁 diff，问根因」或「给出简化服务，要求复现崩溃」。
- 若题目给了固定随机种子或关闭 ASLR 的容器，竞态题会退化为「稳定复现某个崩溃」，此时按普通堆题做即可。
- 爆破脚本应记录每次尝试的耗时与结果，用于估算剩余时间；无日志的盲目重试无法判断是否在推进。
- 大规模扫描该类漏洞在真实网络中属于高风险行为，本文仅用于授权环境与本地复现。

### 本地复现与调试

- 编译带调试符号的 sshd：`./configure --with-debug --without-pam && make -j`，随后 `./sshd -D -ddd -p 2222 -f /tmp/sshd_config`。
- 最小配置：`Port 2222`、`HostKey /tmp/hostkey`、`LoginGraceTime 2`、`UsePAM no`、`PidFile /tmp/sshd.pid`。
- `ssh-keygen -t ed25519 -f /tmp/hostkey -N ''` 生成主机密钥，否则 sshd 拒绝启动。
- gdb 附加：`gdb -p $(cat /tmp/sshd.pid)`，或 `gdb --args ./sshd -D -ddd -p 2222`，再 `set follow-fork-mode child` 跟到网络子进程。
- 在 `grace_alarm_handler` 上下断点，`bt` 看它嵌入在哪个函数里；连续命中多次即可统计落在 malloc 的比例。
- 观察堆：`p main_arena`、`info proc mappings`，配合 `MALLOC_PERTURB_=165` 让 free 后的内容可见。
- `MALLOC_CHECK_=3` 会在检测到堆破坏时立即 abort，便于把「隐性破坏」变成「显性崩溃」。
- 若要观察 handler 内的分配，可 `break malloc` 后 `commands` 打印 `$ra`，过滤出 handler 调用栈的样本。
- 用 `strace -f -e trace=network,write` 观察断开时序，确认 SIGALRM 确实在预期时刻投递。
- 容器复现推荐：`docker run --rm -p 2222:22 <old-image>` 固定版本，避免宿主 OpenSSH 已修复导致复现失败。
- 崩溃取证：`coredumpctl`（systemd）或 `/var/crash`，用 `gdb ./sshd core` 看 `main_arena` 是否被写坏。
- 复现失败最常见原因：宿主机 glibc 版本与目标差异、`LoginGraceTime` 被发行版配置覆盖、以及 sshd 被 systemd socket 激活而非常驻。

```bash
# 最小复现环境（需 root；仅本地授权环境）
ssh-keygen -t ed25519 -f /tmp/hostkey -N '' -q
cat > /tmp/sshd_config <<'EOF'
Port 2222
HostKey /tmp/hostkey
LoginGraceTime 2
UsePAM no
PidFile /tmp/sshd.pid
LogLevel DEBUG3
EOF
./sshd -D -ddd -p 2222 -f /tmp/sshd_config &
MALLOC_CHECK_=3 MALLOC_PERTURB_=165 gdb -q -p "$(cat /tmp/sshd.pid)" \
  -ex 'break grace_alarm_handler' -ex 'continue' -ex 'bt'
```

### 同类信号处理缺陷模式

- 模式一：handler 内 `syslog`/`printf`/`fprintf`，几乎所有老守护进程都踩过，审计时优先 grep handler 函数体。
- 模式二：handler 内 `free`/`malloc`/`realloc`，直接构成堆重入，是 regreSSHion 的核心。
- 模式三：handler 内 `strerror`/`getpwnam`/`localtime`，这些函数使用静态缓冲或内部锁，会返回错乱数据或死锁。
- 模式四：handler 内 `longjmp` 跨越了持有锁的临界区，导致锁永不释放，表现为后续 hang 而非崩溃。
- 模式五：handler 内 `exit`/`cleanup_exit` 触发 atexit 链与 stdio 刷新，与主流程的 flush 竞争。
- 模式六：`SIGCHLD` handler 内 `waitpid` 循环中调用非安全函数，会造成子进程状态丢失与僵尸累积。
- 模式七：多线程程序里信号被投递到任意线程，handler 里访问共享结构但没有原子性，形成数据竞争。
- 模式八：`alarm()` + handler 组合在「handler 里重新 `alarm()`」时可能丢失或叠加计时，导致超时逻辑错乱。
- 审计方法：把 handler 抽出来单独编译，用 `-fsanitize=address` + 强制在 handler 内分配，观察是否报错。
- 修复范式统一是「handler 只置 `volatile sig_atomic_t` 标志，主循环用 `poll`/`select` 超时处理」，这也是 9.8p1 的做法。
- 该模式在 CTF 中的出题形态：给一个带 `signal(SIGALRM, handler)` 的服务，handler 内 `free(global_ptr)`，要求构造重入 UAF。

### 网络侧观测与流量特征

- 未认证连接在触发窗口前只会交换 banner 与 KEX 算法列表，流量很小，抓包体积在几 KB 量级。
- 服务端在 `LoginGraceTime` 到期时会发送 `SSH_MSG_DISCONNECT`（消息号 1），reason code 通常为 2（protocol error）或 10（connection timeout 类），不同版本略有差异。
- 若服务端直接 RST 而不发 DISCONNECT，说明进程可能在发送前就崩了，这本身是「破坏已发生」的一个信号。
- 大量短连接在同一源 IP 上出现，且每条连接都不提交认证，是该漏洞尝试的典型流量画像。
- 使用 `tcpdump -i any -nn port 22 -c 200` 采样即可看出「连接建立 → 无认证 → 约 N 秒后断开」的节奏。
- 负载均衡/反代会把源 IP 抹平，导致基于来源的日志统计失效，此时要看连接建立速率与断开模式。
- 若中间设备有 SSH 代理或审计网关，SIGALRM 语义在代理侧并不存在，直接打 sshd 的假设可能不成立。
- 网络延迟抖动会改变「信号相对堆操作」的到达时刻，这也是为什么同一 payload 在不同链路上成功率差异明显。
- 观测时应避免使用高频全连接扫描：既污染日志，也可能触发 fail2ban 类封禁，让后续尝试全部失败。

## 攻击链与解题流程

### Step 1：确认版本、配置与进程模型

**目的**：判断是否落在受影响区间，以及宽限定时器是否真的启用。

**命令**：`ssh -V`；`nmap -sV -p22 <host>`；`sshd -T | grep -iE 'logingracetime|maxstartups|permitrootlogin'`

**失败分支**：若 banner 被伪装（`VersionAddendum`），改用 `nmap` 的主动探测或抓 KEX 报文比对算法集；若拿不到配置，用「连上不发认证、计时断开」的方式间接推断 `LoginGraceTime` 是否大于 0。

### Step 2：验证 SIGALRM 路径可达

**目的**：确认未认证连接超时确实触发处理器，而不是被其他机制提前断开。

**命令**：`nc <host> 22` 后保持 130 秒，同时 `tail -f /var/log/auth.log | grep 'Timeout before authentication'`

**失败分支**：若日志无记录，可能是 rsyslog 未落盘或 `LogLevel` 过低，改抓包看服务端是否发送 `SSH_MSG_DISCONNECT`；若连接在 30 秒内被断，检查是否有前置防火墙/负载均衡的空闲超时。

### Step 3：构造竞态与堆布局

**目的**：让信号落在堆操作临界区，并让破坏形态可控（重叠 chunk 或双重释放）。

**命令**：本地用 `LoginGraceTime 2` + `MALLOC_CHECK_=3`，脚本并发发起 N 条不认证连接，gdb 里在 `grace_alarm_handler` 与 `malloc` 同时下断点统计命中分布。

**失败分支**：若始终命中在 `read`/`poll` 等待点，说明窗口太窄，改为在连接建立后立即发送大量 KEX 数据把进程压在堆操作上；若破坏后直接 abort 且不可控，改用 `tcache` 尺寸对齐的分配序列重塑堆。

### Step 4：把破坏转成原语

**目的**：由重叠 chunk 得到任意写，再覆盖 hook/FSOP 结构拿到代码执行。

**命令**：本地以 `set follow-fork-mode child` 跟踪，`x/8gx` 检查被破坏的 `tcache` 链表，构造 `fd` 指向目标地址后触发分配。

**失败分支**：若目标 glibc ≥ 2.32，先泄露堆地址再按 safe-linking 编码 `fd`；若无泄露通道，改走「破坏 `size` 字段制造 overlapping chunk」的路线，绕开指针编码。

### Step 5：评估可行性与收敛

**目的**：判断继续投入是否值得，给出概率、时间与风险结论。

**命令**：统计 1000 次尝试的成功/崩溃/无响应比例，按二项分布估算达到 50% 成功率所需次数，再乘单次耗时得到期望时间。

**失败分支**：若估算时间远超比赛/评估窗口，转为「证明可达性」的降级目标：稳定复现一次崩溃并给出根因分析，而不是追求 getshell。

## 常见变体与绕过

- **同代码早期版本**：CVE-2006-5051 是同一处缺陷的旧形态；判据是版本 < 4.4p1 且 changelog 无相关补丁。
- **发行版 backport**：版本号看似受影响但已打补丁；判据是包 changelog 出现 `CVE-2024-6387` 字样。
- **musl/Alpine 目标**：`syslog` 与 malloc 行为不同；判据是 `ldd --version` 显示 musl，公开 PoC 偏移失效。
- **`LoginGraceTime 0`**：定时器不启动，竞态不可达；判据是连接永不超时断开。
- **inetd/xinetd 拉起**：每次连接 fork 新进程，地址空间继承；判据是 `ps` 中无监听型父进程。
- **systemd socket 激活**：sshd 非常驻，崩溃后由 systemd 重启；判据是 `systemctl status ssh.socket`。
- **privsep 降权完成后再触发**：pre-auth 子进程已 setuid；判据是 `/proc/<pid>/status` 的 `Uid` 非 0。
- **配置层替代攻击**：`AuthorizedKeysCommand`、`ForceCommand`、`PermitEmptyPasswords`；判据是 `sshd -T` 输出异常配置项。
- **日志抑制**：`LogLevel QUIET` 使 `Timeout before authentication` 不落盘；判据是 auth.log 无记录但连接仍被断。
- **容器内旧版本 + 默认配置**：最常见真实暴露面；判据是镜像内 `sshd -V` 与宿主不同。
- **CTF 简化服务**：自写 handler 内 `free` 的玩具程序；判据是二进制很小且只有 `alarm`/`signal` 调用。

- **`ForceCommand` 配置绕过**：登录后命令被强制，但 pre-auth 阶段不受影响；判据是 `sshd -T` 输出 `forcecommand` 非空。
- **`AuthorizedKeysCommand` 注入**：命令参数含 `%u` 等占位符；判据是配置里出现未加引号的占位符。
- **日志抑制下的静默尝试**：`LogLevel QUIET` 隐藏证据；判据是抓包能看到 DISCONNECT 而 auth.log 无对应条目。

## 工具与脚本模板

- `ssh -V`：最快拿到客户端/服务端版本串，注意它打印的是客户端版本。
- `nmap -sV -p22 --script ssh2-enum-algos`：拿 banner 与算法集，辅助判断真实实现。
- `sshd -T`：dump 生效配置（需本地权限），直接确认 `logingracetime`。
- `nc <host> 22` + `sleep`：最简触发手段，配合日志确认超时路径。
- `tcpdump -i any -w ssh.pcap port 22`：抓包分析断开时序与是否发送 DISCONNECT。
- `gdb -p <pid>` + `set follow-fork-mode child`：附加到 pre-auth 子进程，断在 handler。
- `MALLOC_CHECK_=3` / `MALLOC_PERTURB_=165`：把隐性堆破坏变成显性崩溃或可见填充。
- `strace -f -e trace=network,write`：观察信号投递与断开写操作时序。
- `coredumpctl` / `gdb ./sshd core`：崩溃取证，检查 `main_arena` 与 tcache 链。
- `docker run -p 2222:22 <old-image>`：固定旧版本的复现环境，避免宿主已修复。
- `systemctl status ssh.socket`：判断是否 socket 激活，影响重试与崩溃恢复行为。
- `python3` + `pwntools`：并发连接与重试统计，见下方模板。

```python
#!/usr/bin/env python3
# 依赖: pwntools；仅用于授权环境的可达性验证（不发送认证数据）
import time, socket
from pwn import context, remote

context.log_level = 'error'

def probe(host, port, wait=3.0):
    try:
        s = socket.create_connection((host, port), timeout=5)
        banner = s.recv(256)
        time.sleep(wait)              # 停在 pre-auth，等待宽限定时器
        s.close()
        return banner.startswith(b'SSH-2.0-')
    except Exception:
        return False

if __name__ == '__main__':
    ok = sum(probe('127.0.0.1', 2222) for _ in range(5))
    print(f'{ok}/5 connections reached pre-auth banner')
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 版本命中但打不出效果 | `LoginGraceTime 0` 或已被 backport 修复 | 先做超时行为验证，再看包 changelog |
| 日志里没有超时记录 | `LogLevel` 过低或 rsyslog 未落盘 | 抓包看 DISCONNECT，或调高 LogLevel 复测 |
| 本地能崩、远程不能 | glibc 版本与堆实现差异 | 用同镜像容器复现，勿用宿主 sshd |
| 一崩就再也连不上 | sshd 被 systemd 重启但端口未就绪 | 重试前先探测 banner，加入退避 |
| 命中率极低 | 信号多落在 I/O 等待而非堆操作 | 连接后持续发送 KEX 数据压住堆路径 |
| 破坏后直接 abort | `MALLOC_CHECK_=3` 把可恢复破坏变致命 | 研究阶段可留，利用阶段去掉该变量 |
| 64 位目标完全打不动 | safe-linking + 高熵 ASLR | 降级为「复现崩溃 + 根因报告」目标 |

- **验证**：连续 5 次连接均在约 `LoginGraceTime` 秒后被服务端断开，才算定时器路径可达。
- **验证**：gdb 中 `grace_alarm_handler` 断点命中时，`bt` 显示其上方帧属于 `malloc`/`free`，才算窗口命中。
- **验证**：崩溃后 `p main_arena` 的 bin 链表出现自环或非法指针，才算堆确实被破坏。
- **验证**：去掉 `MALLOC_CHECK_` 后崩溃点发生变化，才说明破坏是「隐性」而非立即致命。
- **验证**：估算的期望尝试次数与实测 100 次成功率量级一致，才算概率模型可信。

- **验证**：`ss -ltnp | grep :22` 显示监听进程确实是 sshd 而非 dropbear/代理，才算攻击面判断正确。
- **验证**：抓包中能看到 `SSH_MSG_DISCONNECT` 或连接在 `LoginGraceTime` 附近被 RST，才算超时路径确认。

## 进阶方向

- **窗口占比测量**：对同一版本在不同 `LoginGraceTime` 下统计「handler 命中 malloc 帧」的比例，给出窗口占比随参数变化的曲线。
- **补丁 diff 教学化**：把 9.7p1 与 9.8p1 的 `serverloop.c` 逐行对比，验证「置标志 + 主循环处理」改法的每一处副作用。
- **musl 语义差异**：在 Alpine 上重复同一实验，比较 `syslog` 实现是否真的会分配，量化对成功率的影响。
- **2.32+ 利用路径**：设计不依赖 `fd` 编码的 overlapping chunk 方案，验证在 safe-linking 下是否仍可稳定拿到任意写。
- **同类 handler 自动审计**：写静态分析规则（handler 内调用的函数集合 ∖ signal-safety 白名单），在真实代码库上跑一遍并人工复核命中。
- **CTF 化建模**：把该竞态抽象成「单线程 + alarm + handler 内 free」的最小题目，验证从崩溃到 getshell 的完整链路需要哪些额外条件。

- **handler 违规调用的自动识别**：用 `ctags`/`clang-query` 抽出所有 `signal()`/`sigaction()` 注册的函数，再求其调用闭包与 signal-safety 白名单的差集，形成可复跑的审计脚本。

## 参考来源

- Qualys 安全公告：OpenSSH 远程未认证 RCE（CVE-2024-6387）https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt （访问于 2026-12-13）
- NVD CVE-2024-6387 详情 https://nvd.nist.gov/vuln/detail/CVE-2024-6387 （访问于 2026-12-13）
- OpenSSH 发布说明（9.8p1 修复与 8.5p1 引入说明）https://www.openssh.com/releasenotes.html （访问于 2026-12-13）
- OpenSSH 源码仓库（`serverloop.c` 的 `grace_alarm_handler`）https://github.com/openssh/openssh-portable （访问于 2026-12-13）
- signal-safety(7)：async-signal-safe 函数清单 https://man7.org/linux/man-pages/man7/signal-safety.7.html （访问于 2026-12-13）
- sshd_config(5)：`LoginGraceTime`、`MaxStartups`、`PerSourcePenalties` 语义 https://man7.org/linux/man-pages/man5/sshd_config.5.html （访问于 2026-12-13）
- glibc MallocInternals（tcache/fastbin 与安全加固演进）https://sourceware.org/glibc/wiki/MallocInternals （访问于 2026-12-13）
- sigaction(2)：信号投递与处理器执行语义 https://man7.org/linux/man-pages/man2/sigaction.2.html （访问于 2026-12-13）
