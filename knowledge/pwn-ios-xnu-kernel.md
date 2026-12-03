---
title: iOS/XNU 内核与 Mach、IOKit 攻击面
categories: ["pwn"]
topics:
  - XNU 架构与 kernel_task 地址空间
  - mach port 生命周期与 port UAF
  - IOKit user client 与 external method 分发
  - IOSurface 与 IOKit array 越界
  - kernelcache 提取、KASLR slide 与符号恢复
  - KTRR/CTRR/PAC/PPL/SPTM 与 entitlements
  - QEMU t8030 与真机验证限制
signals:
  - 附件是 kernelcache/.kc/.im4p，或 ipsw 整包
  - 代码里出现 IOServiceOpen/IOConnectCallMethod/mach_msg
  - 题目要求 sandbox 逃逸或 root 之后的 kernel 提权
  - Mach-O 标记 arm64e，或二进制含 ptrauth 指令
load_when: 拿到 iOS/macOS 内核层题目、kernelcache 或 IOKit user client 代码，需要在 PAC/SPTM 存在的前提下构造 Mach port 或 IOKit 提权链时加载。
---

# iOS/XNU 内核与 Mach、IOKit 攻击面

> **适用版本**: XNU 4570–11215（iOS 11–18 / macOS 10.13–15）；arm64 与 arm64e，A9–A17
> **最后更新**: 2026-12-03
> **覆盖**: XNU 三层结构、mach port 与 IPC 对象生命周期、port UAF 重分配、IOKit user client 分发、IOSurface/OSArray 原语、kernelcache 提取与 KASLR 定位、KTRR/CTRR/PAC/PPL/SPTM、entitlements 与 sandbox、QEMU t8030 与真机差异
> **参考**: 见文末「参考来源」

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 附件是 `kernelcache.release.*`、`.kc`、`.im4p` 或整包 `.ipsw`：内核题，先确认能否解出内核 Mach-O。
- 出现 `mach_msg(`/`mach_port_insert_right`：攻击面在 Mach IPC，看 right 类型与消息描述符。
- 出现 `IOServiceOpen` + `IOConnectCallMethod`：IOKit user client，先找 selector 分发表与参数校验。
- 二进制 arm64e 且大量 `pacibsp/pacia`：有 PAC，返回地址与控制流目标被签名，不能直接拼 ROP。
- 题目提到 “jailbroken”“KDK”“QEMU” 或给 `kernel.development`：先定平台工具链。

### 5 分钟检查清单

```bash
file kernelcache.release.n71 chall.kext/Chall
xxd -l 16 kernelcache.release.n71          # 非 0xfeedfacf 即被压缩/包裹
ipsw info ./iPhone14,3_16.5_20F66_Restore.ipsw
ipsw extract --kernel ./iPhone14,3_16.5_20F66_Restore.ipsw -o out/
ipsw kernel dec out/kernelcache.release.* -o out/kc.dec
jtool2 -l out/kc.dec | head -n 40
ipsw macho info --json out/kc.dec | head -n 60   # 看 arm64e/ptrauth，子命令以 --help 为准
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| 文件头非 `0xfeedfacf` | kernelcache 被 LZSS/IM4P 包裹 | `ipsw kernel dec` 解出再分析 |
| 段少、符号几乎全无 | 发行版 kernelcache 已 strip | kext 边界 + 字符串 + KDK 符号化 |
| panic 栈里有 `mach_msg_trap` | port 或消息描述符被改坏 | 查 OOL descriptor 与 `msgh_bits` |
| 崩溃栈出现 `IOSurface` | 走属性拷贝做堆喷 | 看 `IOSurfaceRootUserClient` 的 set 路径 |

## 核心知识点

### 1. XNU 三层与地址空间

- XNU = Mach（任务/端口/内存对象）+ BSD（进程/syscall/VFS）+ IOKit（驱动框架）；`syscall` 走 BSD 表，`mach_trap` 走 Mach 表，共用内核栈。
- 关键对象：`kernel_task`(pid 0)、`kernel_map`、`ipc_kernel_map`、`kalloc` zones（`ipc_port`/`ipc_kmsg`/`task`/`thread`/`proc`/`cred` 各独立 zone，16–8192 分档，zone 名暴露对象大小）。
- `thread_t` 的 `machine.pcb` 存 x0–x30/sp，收尾常改保存的 `uss` 再走异常返回路径（符号名需实测）。
- 布局：内核 `__TEXT` 典型 vmaddr `0xfffffff007004000`，运行时加 `vm_kernel_slide`；physmap 约 `0xffffffe000000000`，slide 与 physmap 独立。

### 2. mach port 与 IPC 对象生命周期

`ipc_port_t` 是内核对象，用户态只持名字（`ipc_space` 里的 entry index）。字段顺序随版本变化，**不要写死偏移**：

```c
struct ipc_port {
    struct ipc_object ip_object;    // io_bits: MACH_PORT_TYPE_*；io_references
    mach_port_t ip_receiver_name;   // 接收者 space 内的名字
    struct ipc_space *ip_receiver;  // 拥有收发权的 space
    struct ipc_kmsg *ip_messages;   // 消息队列头
    struct ipc_port *ip_destination;// 右转目标
    uint32_t ip_msgholder;
    ...
};
```

- right 类型由 `msgh_bits` 决定：`MAKE_SEND`(0)、`COPY_SEND`(19)、`MAKE_SEND_ONCE`(20)、`MOVE_RECEIVE`(18)、`COPY_RECEIVE`(17)，宏 `MACH_MSGH_BITS(remote, local)`。
- OOL 内存走 `mach_msg_ool_descriptor_t`，内核侧落成挂在 `ipc_kmsg` 上的 `ipc_ool`，数据拷进 `ipc_kernel_map` 的 vm 对象。
- **port UAF 本质**：本地仍持有效 name，内核已把 `ipc_port` 释放回 zone；同 zone 堆喷占回该地址后，旧 name 让内核按 `ipc_port` 语义去写。
- 稳定重分配靠 zone 匹配：`ipc_port` 大小固定（arm64 约 0x1a8，**需实测**），喷 `OSData`/IOSurface 属性缓冲比乱喷有效。
- 控制 `ip_destination` 即可改右转目标，伪造发送链路做任意 `ipc_port` 引用。

### 3. IOKit user client 与 external method 分发

```c
io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                          IOServiceMatching("ChallDriver"));
io_connect_t conn = 0;
IOServiceOpen(svc, mach_task_self(), 0, &conn);
uint64_t out[8] = {0}; size_t outCnt = 8;
IOConnectCallMethod(conn, /*selector*/ 3, in, inCnt, buf, bufSize,
                    out, &outCnt, NULL, NULL);
```

- 内核侧入口 `IOUserClient::externalMethod(selector, IOExternalMethodArguments *args, dispatch, target)`；用 `IOExternalMethodDispatch` 表时每项含函数指针与四个 `check*` 校验值。
- **最经典一类**：校验值写 0（不检查）或只校验一个方向，用户传 `scalarInputCount=0` 而内部按 `args->scalarInput[i]` 取值 → 越界读；`structureOutput` 未校验长度 → 内核越界写。
- `IOExternalMethodArguments` 的 `scalarInput/structureInput/structureOutput/scalarOutput` 都是内核侧指针，用户只控内容与计数。
- `IOConnectTrap*`、`IOConnectMapMemory` 是另一条面：类型/尺寸检查缺失会把内核物理页映射进用户态。
- `initWithTask` 的 `task`/`securityID` 校验缺失 → 任意进程可 open；CTF 常直接给 open 权限，重点在 selector 逻辑。

### 4. IOSurface 与 IOKit array 原语

- `IOSurfaceRootUserClient` 的 `setValue`/`setNotificationPort`/`lookupSurface` 会建 `IOSurface` 与属性字典，属性值可 OOL 传入，形成“内核可控内容 + 已知大小”的堆喷器。
- 典型用法：IOSurface 属性喷满目标 zone → 触发释放 → 再喷同尺寸属性占回槽位 → 类型混淆。
- `OSArray`/`OSDictionary` 内部是 `OSObject**`，`getObject(index)` 缺边界检查即 OOB 读指针；配 `OSData` 可在数组后布置可控指针。
- 原语强弱：能读 `OSObject*` → 泄漏 isa/kext 基址；能写 `OSObject*` → 改 vtable 或改 `ipc_port` 字段；能改长度字段 → 升级连续读写。

### 5. kernelcache 提取、KASLR slide 与符号恢复

- `ipsw extract --kernel x.ipsw` 得 `kernelcache.release.<board>`；`ipsw kernel dec` 解 LZSS；`ipsw kernel kexts` 列内嵌 kext 与地址区间。
- kext 被 prelink 进同一 Mach-O（`__PRELINK_INFO`/`__kmodkern`），kext 符号即内核地址。
- `vm_kernel_slide` 值 = 运行时 `__TEXT` 基址 − 静态 vmaddr；拿不到时读 panic log 的 `Kernel slide: 0x...`，或用泄漏指针反推（0x1000 对齐，典型 0–0x3fffffff，**需实测**）。
- 有 KDK 用 `ipsw kernel symbolicate --panic` 自动符号化；无 KDK 用 `jtool2 -l` 取 `__TEXT` 的 fileoff/vmaddr，再靠字符串交叉引用定位 `kernproc`/`allproc`/`sysent`。

### 6. 缓解措施与版本判定

| 机制 | 引入 | 保护对象 | 对利用的影响 |
|---|---|---|---|
| KASLR | iOS 6+ | 内核基址 | 需一次内核指针泄漏，slide 0x1000 粒度 |
| KTRR | A9/A10 | `__TEXT` | 不能改内核代码，只能 data-only |
| CTRR | A11+ | `__TEXT`/`__DATA_CONST` | 同上且限制更多段 |
| PAC | A12+（arm64e） | 返回地址、函数指针、vtable | 需签名 gadget 或复用已签名指针 |
| PPL | A12–A14 | 页表 | 不能直接改 PTE |
| SPTM | A15+ / 新系统 | 内核完整性 | 取代 PPL，边界更严 |
| AMFI | 全版本 | 二进制/kext 签名 | 需 trustcache 注入或改 `cs_flags` |
| sandbox | 全版本 | 文件/网络/IOKit | 先逃 sandbox 才有完整攻击面 |

判定顺序：**芯片 → 是否有 PAC → PPL 还是 SPTM**；A11 及以前无 PAC 可用 ROP，A12+ 先解决签名。

## 攻击链与解题流程

### Step 1：拿到内核镜像与基址

```bash
ipsw extract --kernel ./device.ipsw -o out/
ipsw kernel dec out/kernelcache.release.* -o out/kc.dec
ipsw kernel kexts out/kc.dec --json > out/kexts.json
jtool2 -l out/kc.dec | grep -A4 "__TEXT"
```

前提：有 ipsw 或 kernelcache。失败分支：只有 `.im4p` 先 `ipsw img4 dec`；无符号则走字符串定位。

### Step 2：定位攻击面

- 用户态入口：`IOServiceMatching("...")` 的服务名 → kexts.json 找 kext → 反汇编 `externalMethod` 与 dispatch 表。
- Mach 入口：`mach_port_allocate`+`mach_msg` 的 MIG 子系统，看 `msgh_id` 分发。
- 判据：非特权进程可触达才有价值；带 `com.apple.private.*` 检查的路径要先有该 entitlement。

### Step 3：稳定触发与堆布置

```c
mach_port_t p; mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
// ... 触发 bug 让内核 deallocate 该 port，而本地 name 未失效 ...
```

前提：bug 是 UAF/type confusion。失败分支：`mach_msg` 返回 `MACH_SEND_INVALID_DEST` 说明 name 已彻底失效，改走保留 send right 的 `COPY_SEND` 路径。

### Step 4：泄漏内核指针

- 首选 selector 返回未初始化内核栈/堆内容（`structureOutput` 未清零）。
- 次选读回 `ip_receiver`/`ip_destination` → 得 `ipc_space*`，按结构偏移推到 `kernel_task`。
- 兜底才用侧信道（`pid_for_task` 类，仅推测，成功率低）。

### Step 5：构造提权原语

```c
// data-only：改 cred 的 uid/gid，避免碰 __TEXT
// 典型字段（需实测，先 lldb dump 真实 cred）：
//   cr_uid 0x18  cr_ruid 0x1c  cr_svuid 0x20  cr_groups 0x28  cr_rgid 0x2c
```

前提：任意写且知道当前 `proc`/`cred`。失败分支：`getuid()` 不变说明写到了过期副本，沿 `proc->p_cred` 重读地址再写。

### Step 6：收尾与验证

- 提权判据：`getuid()==0`、能读 `/private/var/db/...`、能带 root `posix_spawn`。
- sandbox 逃逸判据：`sandbox_check` 通过、能 open 受限 IOKit 服务。
- 稳定化：恢复被改链表/引用计数；`zone_require` 会校验对象属于该 zone，是 type-confusion 时代的常见拦路虎。

## 常见变体与绕过

- **port UAF 变体**：改重分配 `ipc_kmsg`，控 `ikm_next` 做链表写；或改 `ip_srights` 制造可控 double free。
- **IOSurface 变体**：用 `lock`/`unlock` 时序在属性更新窗口释放，得到仍被属性引用的悬垂指针。
- **IOKit array 越界**：`OSArray::getObject` 缺检查即读到下一 `OSObject*`，配 `OSData` 可读 isa → kext 基址。
- **PAC 绕过**：复用已有合法签名指针（如 `ipc_port` 内指向内核函数的指针），或用签名 gadget（`paciza x0; ret`）重签；A12+ 直接 ROP 不可行。
- **PPL/SPTM 绕过**：不改 PTE，改走已映射窗口；或用 `DART`/`IOMMU` 驱动 bug 做 DMA 写（需实测）。
- **QEMU 差异**：`qemu-t8030` 是 iPhone X（A11，无 PAC、有 CTRR），跑通 ≠ 真机；A11 的 ROP 链到 A12+ 因 PAC 失败。

## 工具与脚本模板

### kernelcache 全流程

```bash
set -e
IPSW=./iPhone14,3_16.5_20F66_Restore.ipsw
ipsw extract --kernel "$IPSW" -o out/
KC=$(ls out/kernelcache.release.* | head -n1)
ipsw kernel dec "$KC" -o out/kc.dec
ipsw kernel kexts out/kc.dec --json > out/kexts.json
jtool2 -l out/kc.dec | sed -n '1,60p'
```

### Mach 消息构造（Python，需实测字节序）

```python
import struct
# mach_msg_header_t: bits,size,remote,local,voucher(4×u32) + id(i32)
bits = (19 << 8) | 0                    # remote=COPY_SEND, local=0
hdr = struct.pack('<IIIIII', bits, 24 + 8, remote_name, 0, 0, 0x1234)
body = struct.pack('<Q', 0x4141414141414141)
open('msg.bin', 'wb').write(hdr + body)
```

### lldb + KDK 附加内核

```bash
ls /Library/Developer/KDKs/
# (lldb) kdp-remote <device-ip>；KDP 需开发机/研究设备，零售机不可用（需实测）
# (lldb) image list -o -f
```

### QEMU 验证环境

```bash
git clone --depth 1 https://github.com/TrungNguyen1909/qemu-t8030
cd qemu-t8030 && ./configure --target-list=aarch64-softmmu && make -j"$(nproc)"
# 按 wiki 准备 iBoot/SEP 与设备树后启动；仅 A11 级别，无 PAC
```

## 易错点与验证

| 易错点 | 现象 | 如何确认假设 |
|---|---|---|
| 把 kernelcache 当 Mach-O | `file` 显示 data，`jtool2` 报错 | 先 `ipsw kernel dec`，确认头为 `0xfeedfacf` |
| 写死 `ipc_port` 偏移 | 本地通、换版本 panic | 每 build 反汇编构造/销毁函数重新取偏移 |
| 忘记 slide | 所有地址偏低 0–1GB | 用 panic log 或泄漏指针反推 slide |
| 用 A11 的利用打 A12+ | 真机 panic 在 `pacibsp` | 确认是否 arm64e；有 PAC 改 data-only |
| 堆喷 zone 不匹配 | 重分配失败，旧对象仍是 `ipc_port` | 打印 zone 名/大小，按对象大小选喷物 |
| 改 `cred` 后 `getuid` 不变 | 写到过期指针 | 沿 `proc->p_cred` 重读地址再写 |
| 忽略 `zone_require` | 释放时 panic `zone_require failed` | 保证伪造对象类型与 zone 一致，或改 data-only |

## 进阶方向

- 研究 `ipc_kmsg_copyin_body` 里 `msgh_descriptor_count` 与实际描述符数量不一致的高发点。
- 关注 `IOSurface` 的 `lockWithOptions`/`unlock` 引用计数竞态，配多线程 selector 做 race。
- SPTM 时代转向 `DART`/`IOMMU` 与固件（SEP/iBoot）攻击面，CPU 侧只读很难正面突破。
- 把 data-only 提权做成模板：定位 `proc` → `p_cred` → 改 uid + `cs_flags` + sandbox 扩展，避免代码执行。

## 参考来源

- [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) — 访问于 2026-12-03
- [ipsw 文档：解析 kernelcache](https://blacktop.github.io/ipsw/docs/guides/kernel/) — 访问于 2026-12-03
- [blacktop/ipsw 仓库](https://github.com/blacktop/ipsw/) — 访问于 2026-12-03
- [Siguza: v0rtex — Turning the IOSurface inside out](https://blog.siguza.net/v0rtex/) — 访问于 2026-12-03
- [TrungNguyen1909/qemu-t8030：iPhone 11 on QEMU](https://github.com/TrungNguyen1909/qemu-t8030) — 访问于 2026-12-03
- [Apple Platform Security 指南](https://support.apple.com/guide/security/welcome/web) — 访问于 2026-12-03
- [Apple Security Research Device Program](https://developer.apple.com/programs/security-research-device/) — 访问于 2026-12-03
- [jtool2 / DisARM 工具页](https://newosxbook.com/tools/disarm.html) — 访问于 2026-12-03
