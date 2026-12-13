---
title: "CTF Pwn - macOS 内核扩展 UAF"
categories: ["pwn"]
topics:
  - "IOKit 用户客户端与 externalMethod 接口"
  - "OSObject 引用计数与释放时序"
  - "UAF 后的对象替换（OSData/OSArray）"
  - "SMEP/SMAP 与 KASLR 绕过思路"
  - "kext 加载、签名与 SIP 限制"
  - "lldb + kdp 内核调试与 panic 分析"
signals:
  - "附件为 .kext bundle，Contents/MacOS 下有 Mach-O kext 与 Info.plist"
  - "用户态通过 IOServiceOpen + IOConnectCallStructMethod 与驱动通信"
  - "源码里 externalMethod 对 scalarInput 或 structureInput 不做长度校验"
  - "崩溃表现为 kernel panic，日志在 /Library/Logs/DiagnosticReports"
  - "题目 VM 要求 csrutil disable 或已关闭 SIP"
  - "panic 栈出现 OSObject::release、IOFree、OSData::free 一类符号"
  - "同一 selector 连续调用两次，第二次崩在虚函数调用处"
  - "KASLR slide 需通过泄漏的内核指针反推"
load_when: "目标为 macOS kext/IOKit 驱动、出现 kernel panic 或 OSObject 生命周期问题时加载本文"
---

# CTF Pwn - macOS 内核扩展 UAF

> **适用版本**：macOS 10.15–15（XNU 6153–11417），IOKit 用户客户端接口稳定；kext 加载受 SIP 与签名策略约束，VM 题目通常已预置放行
> **最后更新**：2026-12-13
> **覆盖**：IOExternalMethod 参数面、OSObject 引用计数、同尺寸对象替换、KASLR/SMEP 约束、kext 加载与 kdp 调试
> **参考**：apple-oss-distributions/xnu（iokit/IOKit）、Apple Kernel Framework 文档、LLDB 远程调试文档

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

- **看到 `.kext` bundle（`Contents/MacOS/<name>` + `Info.plist`）**：说明这是内核扩展题，先 `plutil -p Info.plist` 读 `IOKitPersonalities`，确认它匹配哪个 `IOProviderClass` 与用户客户端类名。
- **`Info.plist` 里 `IOUserClientClass` 指向自定义类**：说明攻击面就是这个类的 `externalMethod`，用户态用 `IOServiceOpen` 拿 `io_connect_t` 后按 selector 调用。
- **用户态代码出现 `IOConnectCallScalarMethod` / `IOConnectCallStructMethod`**：说明参数通过 `scalarInput`（最多 16 个 u64）与 `structureInput`（任意长度）进入内核，两者都可能是漏洞入口。
- **内核源码里 `externalMethod` 直接 `OSDynamicCast` 后使用成员**：说明类型校验依赖 `OSDynamicCast`，若能替换对象且伪造 `OSMetaClass`，cast 会被骗过。
- **出现 `obj->release();` 后紧跟 `obj->someMethod()`**：典型 UAF；第二次调用会解引用已回收的 kalloc 块。
- **panic 栈含 `OSObject::release`、`OSData::free`、`IOFree`、`kfree`**：说明生命周期出错，重点看释放后谁还持有指针。
- **panic 信息里出现 `zone_require` 或 `kalloc.64` 之类 zone 名**：说明能直接看出目标对象落在哪个尺寸类，替换对象必须同尺寸。
- **`csrutil status` 为 disabled 且 `kextutil -v 6` 能加载未签名 kext**：说明题目环境允许装驱动，可以本地复现而不是靠盲打。
- **题目给出 XNU 源码或 IOKit 头文件**：说明可以有针对性 diff，找作者改坏的那几行，而不是全量审计。
- **同一 selector 第一次返回 `kIOReturnSuccess`、第二次直接 panic**：说明第一次调用把对象释放了，第二次用的是悬垂指针，这就是可利用点。

决策顺序（命中即走）：

- 先枚举 selector：从 `externalMethod` 的 switch 分支或 `IOExternalMethodDispatch` 数组还原每个 selector 的参数数量与语义。
- 看到 `release()` 与后续使用分离 → 走 UAF，先确认对象尺寸类，再找同尺寸可控对象（`OSData`、`OSArray`、`OSDictionary`）。
- 看到长度字段由 `scalarInput` 提供且无上界 → 走越界读写，目标定在相邻的 `OSObject` 头部而不是用户缓冲区。
- 看到 `copyout` 到一个栈上结构体且结构体未初始化 → 走内核指针泄漏，先拿 slide 再谈劫持。
- 看到 `OSDynamicCast` 校验 → 先确认能否伪造 `OSMetaClass` 指针，否则改走数据面（改标志位而不是拿 PC）。
- 看到 SMEP/SMAP 开启（默认开启）→ 放弃用户态 shellcode，全部改用内核 text 上的 gadget 或数据面改写。
- 看到 panic 只在高负载/GC 后出现 → 说明是异步释放，改用 `IOCommandGate` 串行化后重测。

按序执行的补测清单（命中即止）：

1. `plutil -p MyKext.kext/Contents/Info.plist`：拿 `IOUserClientClass`、`IOClass`、匹配字典。
2. `nm -a MyKext.kext/Contents/MacOS/MyKext | grep -iE "externalMethod|UserClient"`：确认符号未剥离。
3. `kextutil -v 6 MyKext.kext`：看加载期依赖与签名告警，确认能在本地装。
4. `ioreg -l -w0 -c MyUserClient`：确认设备已匹配、客户端可打开。
5. `sudo log show --last 2m --predicate 'process == "kernel"'`：拿 panic 前的内核日志。
6. `lldb` + `kdp-remote <vm-ip>`：在 `externalMethod` 上下断，确认 selector 与参数。

## 核心知识点

### IOKit 用户客户端与 externalMethod

- 用户态路径：`IOServiceGetMatchingServices` → `IOServiceOpen(service, mach_task_self(), type, &conn)` → `IOConnectCallStructMethod(conn, selector, in, inSize, out, &outSize)`。
- 内核侧入口是 `IOUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *dispatch, OSObject *target, void *reference)`。
- `IOExternalMethodArguments` 的关键字段：`version`、`selector`、`scalarInput`（`const uint64_t *`）、`scalarInputCount`（上限 16）、`structureInput`（`const void *`）、`structureInputSize`、`scalarOutput`、`scalarOutputCount`、`structureOutput`、`structureOutputSize`。
- `IOExternalMethodDispatch` 用 `checkScalarInputCount`、`checkStructureInputSize`、`checkScalarOutputCount`、`checkStructureOutputSize` 在分发前做数量校验；作者常把某个字段填 0 表示"不检查"。
- `structureInputSize` 完全由用户态决定，`structureInput` 指向内核里的一份拷贝（`IOMemoryDescriptor` 路径除外），所以长度校验缺失就是内核堆越界。
- `scalarInput` 的每个元素是 u64，常被当作指针、长度、索引或标志位，误用其一就是任意地址读写或类型混淆。
- `IOCommandGate`/`IOCommandPool` 用于串行化并发调用；没有 gate 时多线程同时 release/use 会把 UAF 窗口放大。
- 返回值用 `kIOReturnSuccess`、`kIOReturnBadArgument`、`kIOReturnNoMemory`、`kIOReturnUnsupported`，通过返回值可以判断哪一层校验拦住了你。
- `clientClose()` 与 `terminate()` 在进程退出时被调用，是"第二次释放"的常见位置。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| selector 返回 unsupported | 没有对应 dispatch 项 | 反汇编 `externalMethod` 找隐藏分支 |
| 传大 structureInput 直接成功 | 长度校验字段为 0 | 立刻测越界写，别继续猜 |
| 输出结构体含内核指针 | structureOutput 未清零 | 拿 slide，进泄漏阶段 |

```c
// 典型分发骨架：checkStructureInputSize 传 0 就代表不校验
static const IOExternalMethodDispatch gDispatch[] = {
  { (IOExternalMethodAction)&MyUserClient::doCopy, 1, 0x100, 0, 0 },
  { (IOExternalMethodAction)&MyUserClient::doFree, 0, 0, 0, 0 },
};

IOReturn MyUserClient::externalMethod(uint32_t sel, IOExternalMethodArguments *args,
                                      IOExternalMethodDispatch *dispatch,
                                      OSObject *target, void *reference) {
  if (sel >= sizeof(gDispatch) / sizeof(gDispatch[0])) return kIOReturnUnsupported;
  return IOUserClient::externalMethod(sel, args, (IOExternalMethodDispatch *)&gDispatch[sel],
                                      this, reference);
}
```

### OSObject 引用计数与释放时序

- 所有 IOKit 对象继承 `OSObject`，`retain()`/`release()` 维护引用计数，计数归零时调用 `free()` 并把块还给 `kalloc` 尺寸类。
- `OSSafeRelease(obj)` 等价于 `if (obj) obj->release()`，只能避免空指针，不能避免二次释放。
- `OSObject` 头部通常包含 vtable 指针、引用计数、`OSMetaClass` 指针；具体偏移随 XNU 版本变化，必须在目标机上用 lldb 现场核对。
- `release()` 之后对象内存立即回到 zone freelist，但内容不会被清零，所以悬垂读常能读到原来的字段甚至原来的 vtable。
- 引用计数是 int，错误的 `retain`/`release` 配对会让计数下溢成负数，之后每次 release 都继续减，最终提前回收。
- `OSObject::operator new` 走 `OSMetaClass::alloc`，按对象大小落到 `kalloc.16`…`kalloc.8192` 某个尺寸类；替换对象必须同尺寸类。
- `IOFree(ptr, size)` 的 `size` 只用于统计，传错不会崩，但会让 zone 统计误导你判断回收位置。
- 并发下 `release()` 与 `retain()` 的非原子实现（老版本）存在经典的 race UAF。

```c
// UAF 原型：释放后仍用成员
IOReturn MyUserClient::doUse(uint64_t idx) {
  OSData *d = (OSData *)fTable->getObject(idx);
  d->release();              // 计数归零，块回 freelist
  const void *p = d->getBytesNoCopy();  // 悬垂读：p 仍指向已回收块
  return copyout(p, fOutBuf, 0x100);
}
```

### 对象替换：同尺寸、可控内容

- 替换目标：让"悬垂指针"指向一块由攻击者控制内容、但位于内核内存的块，这样既绕过 SMAP，又能伪造 vtable/字段。
- `OSData::withBytes(user_buf, len)` 会把用户数据拷进内核分配，`len` 决定尺寸类；这是最常用的替换原语。
- `OSArray::withCapacity(n)` 分配 capacity 数组，内容后续可被 `setObject` 填充；`OSDictionary` 的桶数组同理，但布局更复杂。
- 精确匹配尺寸类：目标对象 0x50 字节就选让 `OSData` 总分配落在 `kalloc.64`（对象头 + 数据 + 对齐），差一档就替换不到同一地址。
- 替换后原对象的 vtable 指针被你的数据覆盖，下一次虚函数调用就会跳到攻击者指定的地址；但该地址必须是内核可执行地址。
- 若只想做数据面攻击，可以不碰 vtable，直接把 `getBytesNoCopy` 返回的指针改成目标地址，等价于任意读。
- `IOBufferMemoryDescriptor::withBytes` 走另一套分配（连续物理内存），不适合做通用替换，但适合做大块可控缓冲。
- 替换时机要卡在 `release()` 之后、下一次使用之前；单线程下就是两次连续 ioctl，中间穿插一次分配。

| 原语 | 分配路径 | 可控内容 | 适用 |
| --- | --- | --- | --- |
| OSData | kalloc 尺寸类 | 完全可控 | 同尺寸替换首选 |
| OSArray | kalloc 尺寸类 | 对象指针数组 | 伪造 vtable 指针数组 |
| OSString | kalloc 尺寸类 | 字符内容 | 小尺寸替换 |
| IOBufferMemoryDescriptor | 连续内存 | 完全可控 | 大块缓冲，不做替换 |

```c
// 两次调用：先 free 目标，再用同尺寸 OSData 占位
uint8_t payload[0x40] = {0};
*(uint64_t *)payload = kFakeVtableAddr;   // 需要先有 slide
IOConnectCallStructMethod(conn, SEL_FREE, NULL, 0, NULL, NULL);
IOConnectCallStructMethod(conn, SEL_ALLOC, payload, sizeof(payload), NULL, NULL);
IOConnectCallScalarMethod(conn, SEL_USE, &idx, 1);  // 触发虚调用
```

### SMEP/SMAP、KASLR 与可达目标

- SMEP 阻止内核执行用户页，SMAP 阻止内核直接读写用户页；所以"把 shellcode 放用户态再跳过去"在 macOS 上不可行。
- 伪造对象必须整体位于内核内存（`OSData` 的内容正好满足），伪造的 vtable 也只能指向内核地址。
- KASLR 让内核 text 与 kext 的基址随机化；`slide` 通常通过泄漏一个内核指针（未初始化的 structureOutput、错误日志、`IOService` 指针）再减去已知符号偏移得到。
- 拿到 slide 后可以选：kext 自带的特权函数（很多 CTF kext 会故意留一个 `giveRoot`）、内核 text 上的 gadget、或已知的 `OSObject` vtable（合法 vtable 里全是内核函数指针）。
- 数据面目标通常比 PC 控制更稳：直接改 `ucred->cr_uid` 或 kext 里的全局标志位，避免 ROP 与栈布局问题。
- `kprintf` 输出的指针会进内核日志，题目若开了 verbose 日志，日志本身就是泄漏源。
- panic 时会打印寄存器与栈回溯，题目若允许读 panic 日志，等于免费泄漏一次 `rip`。

### kext 加载、签名与调试通道

- `csrutil status` 必须为 disabled 才能加载未签名 kext；部分 VM 还要求 `nvram boot-args` 里带 `kext-dev-mode=1` 一类旧开关。
- macOS 11+ 用 `kmutil load -p MyKext.kext` 或 `kextutil -v 6`；`kmutil showloaded --list-only` 确认已加载。
- 开发期用 `codesign -s - --entitlements ent.plist` 做 ad-hoc 签名，`kextutil` 会检查 `OSBundleLibraries` 依赖是否存在。
- 内核调试走 kdp：`nvram boot-args="debug=0x144 -v kdp_match_name=en0"`，重启后 `lldb` 执行 `kdp-remote <vm-ip>`。
- `debug=0x144` 是 `DB_NMI|DB_ARP|DB_KERN_TRAP` 的组合，作用是允许 NMI 进调试器并通过网络匹配。
- lldb 里用 `image list` 找 kext 的加载基址，`add-symbol-file` 手工加载符号；`p/x *(void **)$rdi` 看 vtable。
- 用户态侧没有源码时，用 `otool -tV` 反汇编 kext，`nm -a` 找 `__ZN...externalMethod` 一类符号。
- panic 日志在 `/Library/Logs/DiagnosticReports/*.panic`，`sudo log show --last 5m` 能看到 `kprintf` 输出。

```bash
# 一次性收集加载状态、符号与签名信息
plutil -p MyKext.kext/Contents/Info.plist | head -40
codesign -dvvv MyKext.kext 2>&1 | head -20
kmutil showloaded --list-only | grep -i mykext || true
nm -a MyKext.kext/Contents/MacOS/MyKext | grep -iE 'externalMethod|UserClient' | head
sudo log show --last 2m --predicate 'process == "kernel"' | tail -50
```

### 并发、gate 与释放时序

- `IOCommandGate` 把并发调用串行化到工作循环；没有 gate 的驱动，两个线程可以同时进入 `externalMethod`。
- 典型竞态：线程 A 在 `release()` 后使用指针，线程 B 同时用同尺寸 `OSData` 占位，占位成功与否决定崩溃点。
- `IOCommandPool` 用于异步命令，完成回调在中断上下文执行，回调里用已释放的 `memoryDescriptor` 是另一类 UAF。
- `IOSleep`/`IODelay` 能在驱动里人为制造窗口；题目常留一个可配置延迟的 selector，用来稳定复现。
- 释放路径可能来自 `clientClose()`（进程退出）与显式 selector 两条，双释放的第二次往往发生在 `terminate()`。
- 老版本 `OSObject` 的引用计数非原子，`retain`/`release` 交错会让计数停在错误值，症状是"对象提前消失"。
- `kprintf` 打点会显著改变时序，正式 PoC 要删掉所有日志再测成功率。
- `IOService::open` 的 `type` 参数决定共享还是独占打开；独占时第二个进程打不开，多线程测试必须在同一进程内做。
- panic 日志的 `Debugger` 行会打印 `rip`/`rsp`/`rdi`，竞态题里这是判断"哪条路径赢了"的唯一证据。
- arm64e 的指针认证会让伪造 vtable 的调用在 `braa` 处失败；题目若跑 arm64e，先确认 PAC 状态再设计链。
- 内存压力会触发 jetsam 杀进程而不是 panic，测试时关掉其他服务，避免把 kill 误判成崩溃。
- 若驱动把对象挂在 `OSDictionary` 里，`removeObject` 与 `release` 的先后决定会不会出现第二次释放。

## 攻击链与解题流程

### Step 1 枚举驱动接口与 selector

**目的**：把用户态可触达的每个 selector 与内核里的处理函数、参数校验对上号。

**命令**：`plutil -p MyKext.kext/Contents/Info.plist; nm -a MyKext.kext/Contents/MacOS/MyKext | c++filt | grep -i userclient`

**失败分支**：若无符号，改用 `otool -tV` 反汇编 `externalMethod`，按 switch 的立即数还原 selector 表；若连二进制都没有，只能从用户态 PoC 的 ioctl 号盲测。

### Step 2 建立本地可复现的调用通道

**目的**：在 VM 里稳定触发目标代码路径，并能反复崩溃重启，形成快速迭代。

**命令**：`kextutil -v 6 MyKext.kext && ./client 0x10`（`client` 用 `IOServiceOpen` + `IOConnectCallStructMethod` 封装）。

**失败分支**：若加载被 SIP/签名拦住，先在恢复模式 `csrutil disable`，或改用题目提供的预装镜像；若 `IOServiceOpen` 返回 `kIOReturnNotPrivileged`，检查是否以 root 运行、entitlement 是否匹配。

### Step 3 确认 UAF 窗口与尺寸类

**目的**：证明"释放后仍被使用"，并测出目标对象落在哪个 kalloc 尺寸类。

**命令**：`lldb` 附加 kdp，在 `OSObject::release` 与目标方法上下断，`p/x $rdi` 记录对象地址，`memory read` 看释放后的内容是否被改写。

**失败分支**：若断不下来（kdp 连不上），改用 `kprintf` 打点重编 kext；若释放是异步的，加 `IOCommandGate` 或连续快速调用放大窗口。

### Step 4 同尺寸替换并伪造对象

**目的**：让悬垂指针指向攻击者控制的内核块，进而控制 vtable 或关键字段。

**命令**：`./client free; ./client alloc --fill payload.bin; ./client use`，payload 首 8 字节填伪造 vtable 地址。

**失败分支**：若替换不上（地址不同），调整 `OSData` 长度跨越尺寸类边界重试；若 vtable 地址不可执行，改成数据面攻击：把字段改成目标地址做任意读写，或直接改权限标志。

### Step 5 拿到内核读写或权限提升

**目的**：把原语转成 flag：改 `ucred` 提权、读内核内存里的 flag，或调用 kext 预留的特权函数。

**命令**：用伪造对象把 `getBytesNoCopy` 的返回指针改成 `ucred` 地址后 `copyout`，或直接 `IOConnectCallScalarMethod(conn, SEL_GIVE_ROOT, ...)`。

**失败分支**：若找不到 `ucred`，改为读 kext 全局变量里的 flag 指针；若 KASLR 未泄漏，先用未初始化输出结构体泄一次 slide 再回到本步。

## 常见变体与绕过

- **双重释放**：`clientClose` 与显式 release 各释放一次；判据是第二次打开设备后第一次 ioctl 就 panic 在 `kfree`。
- **引用计数下溢**：多调一次 release 让计数变负；判据是对象在无人持有时仍被回收，后续 retain 拿到野指针。
- **长度字段来自 scalarInput**：`structureInputSize` 与实际拷贝长度不一致；判据是传 `size=0x1000` 但只给 0x10 字节时内核读到越界数据。
- **`OSDynamicCast` 伪造**：替换对象的 `OSMetaClass` 指针；判据是 cast 通过但调用成员时跳到错误偏移。
- **栈上结构体未初始化**：`copyout` 泄漏内核栈残留；判据是同一 selector 连续调用返回不同的高地址字节。
- **IODataQueue 越界**：队列的 `dataSize` 由用户态指定；判据是写入超过队列容量后相邻对象头被改写。
- **异步回调 UAF**：`IOCommandPool` 完成回调里用已释放的 `memoryDescriptor`；判据是压力测试下概率性 panic。
- **arm64 vs x86_64 差异**：寄存器传参与 gadget 完全不同；判据是同一 PoC 在 Apple Silicon VM 上崩在 `x0` 解引用而不是 `rdi`。
- **KASLR 关闭的简化题**：题目直接给固定基址；判据是两次重启后同一 gadget 地址不变。
- **SIP 部分关闭**：`csrutil enable --without kext` 仍允许加载；判据是 `kextutil` 成功但 `csrutil status` 显示自定义配置。

## 工具与脚本模板

- `plutil -p Info.plist`：读 `IOKitPersonalities` 与 `IOUserClientClass`，定位入口类。
- `kextutil -v 6 X.kext`：加载并输出依赖/签名诊断，比 `kextload` 信息多。
- `kmutil showloaded --list-only`：macOS 11+ 查看已加载 kext 与基址。
- `ioreg -l -w0 -c <Class>`：确认设备树匹配与属性，找可打开的 service。
- `nm -a` / `otool -tV`：无源码时还原符号与反汇编。
- `codesign -dvvv`：看签名与 entitlement，判断能否加载。
- `csrutil status`：确认 SIP 状态，决定是否需要恢复模式。
- `lldb` + `kdp-remote <ip>`：内核级断点与内存检查。
- `sudo log show --predicate 'process == "kernel"'`：拿 `kprintf` 与 panic 前日志。
- `kmutil showloaded` 配合 `image list`：算 kext 基址与 slide。
- `vm_stat` / `zprint kalloc.64`：观察 zone 使用量（zprint 可能受 entitlement 限制）。
- `socat`/`nc`：把 VM 的 kdp 端口或串口日志转发到宿主，避免窗口切换。

```python
#!/usr/bin/env python3
# 依赖：无第三方库（macOS 自带 python3）。用途：枚举 IOKit service 并尝试打开。
import ctypes, ctypes.util

iokit = ctypes.cdll.LoadLibrary(ctypes.util.find_library("IOKit"))
cf = ctypes.cdll.LoadLibrary(ctypes.util.find_library("CoreFoundation"))

iokit.IOServiceMatching.restype = ctypes.c_void_p
iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]
iokit.IOServiceGetMatchingServices.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                               ctypes.POINTER(ctypes.c_uint)]
iokit.IOServiceOpen.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
                                ctypes.POINTER(ctypes.c_uint)]

name = b"MyUserClient"
matching = iokit.IOServiceMatching(name)
iterator = ctypes.c_uint(0)
kr = iokit.IOServiceGetMatchingServices(ctypes.c_void_p(0), ctypes.c_void_p(matching),
                                        ctypes.byref(iterator))
print("match kr=%#x" % kr)
conn = ctypes.c_uint(0)
svc = iokit.IOIteratorNext(iterator) if hasattr(iokit, "IOIteratorNext") else 0
print("service=%#x open=%#x" % (svc, iokit.IOServiceOpen(svc, 0, 0, ctypes.byref(conn))))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| kext 加载报 "code signature invalid" | SIP 未关或签名不被接受 | 恢复模式 `csrutil disable`，或换预装镜像 |
| `IOServiceOpen` 返回 not permitted | 未以 root 运行或 entitlement 缺失 | sudo 运行，检查 Info.plist 的 `IOUserClientClass` 权限 |
| 替换对象后虚调用跳到 0 | vtable 指针被清零或指向用户态 | 确认 payload 前 8 字节是内核可执行地址，且 slide 正确 |
| panic 但拿不到日志 | 日志被刷掉或 VM 未落盘 | 串口重定向 + `sudo log show`，或开 `-v` 引导 |
| 断点打不上 | kdp 未启用或网络不匹配 | 检查 `debug=0x144` 与 `kdp_match_name`，换有线网卡 |
| arm64 VM 上 gadget 全错 | 按 x86_64 生成的 ROP | 重新在 arm64 内核上找 gadget，改寄存器约定 |
| 尺寸类总是差一档 | 忽略了对象头与对齐 | 用 `zprint` 或二分长度测实际落点 |

- 验证：`nm` 能定位到 `externalMethod` 的符号，且 lldb 在该地址断下时 selector 与用户态传入一致，才算接口对上。
- 验证：释放后 `memory read` 该地址能看到 freelist 指针被写入（首 8 字节变化），才算确认回收成功。
- 验证：替换后同一地址的内容等于 payload 前 0x40 字节，才算替换到位。
- 验证：panic 的 `rip` 等于 payload 里填的地址（或落在该地址附近的 gadget），才算控制流劫持成功。
- 验证：提权后用 `id` 看到 uid=0，且进程未崩溃，才算整链闭环。

## 进阶方向

- 在 arm64e 上复现同一 UAF，测量 PAC 对伪造 vtable 与函数指针的影响。
- 对比 `IODataQueue` 与 `OSData` 两条替换路径在 kalloc 尺寸类上的成功率，给出可复用的尺寸对照表。
- 研究 `IOCommandGate` 缺失时的竞态放大倍数，写一个可重复的 race PoC。
- 用 XNU 源码 diff 定位作者删掉的那一行校验，总结 kext 题目最常见的三种改法。
- 在开启 KASLR 的正式镜像上，只靠未初始化 output 泄漏 slide，验证不依赖 panic 日志的链路。
- 把 kdp 调试流程脚本化（lldb python），实现"崩溃即自动 dump 寄存器与 vtable"。

## 参考来源

- XNU 源码（iokit/IOKit，IOUserClient 实现）：https://github.com/apple-oss-distributions/xnu （访问于 2026-12-13）
- Apple 内核框架文档入口：https://developer.apple.com/documentation/kernel （访问于 2026-12-13）
- IOExternalMethodArguments 参考：https://developer.apple.com/documentation/kernel/ioexternalmethodarguments （访问于 2026-12-13）
- IOUserClient 参考：https://developer.apple.com/documentation/kernel/iouserclient （访问于 2026-12-13）
- IOKit 基础概念：https://developer.apple.com/documentation/kernel/iokit_fundamentals （访问于 2026-12-13）
- OSObject 参考：https://developer.apple.com/documentation/kernel/osobject （访问于 2026-12-13）
- LLDB 远程调试文档：https://lldb.llvm.org/use/remote.html （访问于 2026-12-13）
- Apple 开源发布索引：https://opensource.apple.com/ （访问于 2026-12-13）
