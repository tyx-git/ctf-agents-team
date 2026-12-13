---
title: "CTF Pwn - macOS IOKit 驱动与用户态桥接"
categories: ["pwn"]
topics:
  - "IOKit 家族与对象生命周期"
  - "外部方法派发与标量/结构入参"
  - "用户客户端与内存描述符"
  - "内核地址空间与提权原语"
signals:
  - "目标含 .kext 或能打开 /dev 下的 IOKit 服务节点"
  - "程序调用 IOServiceOpen 并向 selector 传参"
  - "崩溃落在 IOExternalMethodDispatch 或 OSMetaClass 相关帧"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - macOS IOKit 驱动与用户态桥接

> **适用版本**：macOS 10.15–15.x（Catalina 至 Sequoia），XNU 6153 / 7195 / 8792 / 10002 / 11215，kext 与 DriverKit 并存
> **最后更新**：2026-12-10
> **覆盖**：IOService 匹配与打开、IOUserClient 外部方法派发、结构入参与内存描述符、引用计数与生命周期缺陷、kASLR 泄漏与 ucred 提权、内核调试与 SIP 约束
> **参考**：Apple IOKit Fundamentals、XNU 的 iokit 子系统源码、IOExternalMethodDispatch 头文件、Project Zero 的 IOKit 系列分析、The Mac Hacker's Handbook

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

IOKit 题的入口永远是"用户态能对某个 IOService 发命令"，题面给 kext 源码就是白盒，只给二进制就要先还原 selector 表。
判读时先分清三条路线：入参校验缺失走越界写、对象生命周期错乱走 UAF、缺锁走竞态，三者的堆布局与稳定性要求完全不同。
IOKit 题几乎无法纯静态解完，必须能在有 root 的 macOS（最好是 VM）里加载 kext 并跑用户态 PoC。
若题面只给二进制，优先恢复 `__TEXT,__const` 里的 dispatch 表：五项一组、函数指针按序排列，恢复出来就等于拿到了 selector 地图。
判读：panic 里出现 `IOFree: bad free` 或具体 zone 名，说明释放路径已被破坏，先修释放逻辑再谈写原语。

- 看到 `.kext` 目录、`Info.plist` 里的 `IOKitPersonalities` 或 `IOProviderClass`，说明驱动可被 `IOServiceMatching` 匹配，下一步查 `IOClass` 与 `IOUserClientClass` 确定用户态入口。
- 看到 `IOServiceOpen`、`io_connect_t` 或 `IOConnectCallMethod` 的 selector 常量，说明已进入外部方法派发路径，下一步把 selector 与 dispatch 表下标逐项对齐。
- 看到崩溃落在 `IOExternalMethodDispatch`、`OSMetaClass` 或 `IOUserClient::externalMethod` 帧，说明校验被绕过或对象已释放，下一步取内核 backtrace 与寄存器判断是越界写还是访问已释放对象。
- 看到 `/dev` 下的自定义节点、`IOServiceGetMatchingServices` 返回多个实例，说明驱动可能错误假设单例，下一步并发打开多个连接测共享状态。
- 看到 `IOConnectMapMemory` / `IOMemoryMap` 的地址被长期缓存，说明双重映射的生命周期可能错位，下一步在 `IOServiceClose` 之后再次访问该地址。
- 看到 `IOConnectAddRef` 与 `IOConnectRelease` 不配对，说明 mach port 引用泄漏，下一步确认 `IOServiceClose` 是否真的释放了 connect 对象。
- 看到 `copyin` 出现在 `externalMethod` 之后，说明入参刚被拷进内核栈或堆，下一步确认拷贝长度到底来自 dispatch 表还是报文自身。

五分钟检查（可直接复制）：

```bash
kextstat | grep -i example        # 或 kmutil showloaded
ioreg -l -w 0 -c ExampleDriver | head -50
strings -a ExampleDriver.kext/Contents/MacOS/ExampleDriver | grep -E 'IOUserClient|externalMethod'
csrutil status                    # kext 位必须 disabled 才能本地加载
```

Triage 的结论必须落到"哪个 selector、哪个字段、哪条释放路径"这三个具体位置上，否则后面的构造会反复漂移。

## 核心知识点

### 1. 对象模型：OSObject 引用计数与注册匹配

`OSObject` 是 IOKit 的根类，`retain()`/`release()` 维护引用计数，归零时才走 `free()`；`OSMetaClass` 负责运行时类型信息与 `new` 工厂。

- `IOService::init` 只初始化字段，真正的探测、寄存器映射、中断注册都发生在 `start(IOService *provider)`。
- `stop(IOService *provider)` 必须对称撤销 `start` 的全部副作用，否则重载驱动会留下悬挂的 memory map 与 workloop。
- `IOUserClient::initWithTask(task_t, void *, uint32_t, OSDictionary *)` 在打开时调用，负责保存 task 与 security token。
- `start` 里通常 `task_reference(task)`，`clientClose` 或 `stop` 里 `task_deallocate`，错一处就是跨进程 UAF。
- 用户态匹配链：`IOServiceMatching("com.example.Driver")` → `IOServiceGetMatchingServices` → `IOIteratorNext`。
- 拿到 `io_service_t` 后用 `IOServiceOpen(service, mach_task_self(), type, &conn)` 得到 `io_connect_t`。
- `type` 参数决定打开哪个 user client 子类，多客户端驱动里它本身就是一层额外的 selector。
- `IOServiceClose` → `clientClose` → `terminate` → `stop` 是生命周期缺陷的高发区，逐帧下断点观察。
- `IOConnectTrap0..6` 绕过外部方法表直接调驱动内部函数指针，是构造任意调用或任意写原语的捷径。
- `io_connect_t` 本质是 mach port，`IOConnectAddRef`/`IOConnectRelease` 管 port 生命周期，别和对象引用计数混为一谈。
- 引用计数在多线程下未必原子（派生类常自己实现），并发 `IOServiceOpen`/`IOServiceClose` 要单独压测。
- `IOService::terminate` 会沿 provider 链递归发 `stop`，链上每一级都必须能承受重复 stop（幂等），否则重载即崩。
- 判读口诀：`retain` 多则泄漏可做资源耗尽，`release` 多则悬垂可做 UAF。
- `OSMetaClass` 的 `new` 走 `alloc` + `init`，若 `init` 失败分支只 `release` 未 `free`，实例链里会残留半初始化对象。
- 判读：`IOServiceOpen` 反复成功但 `kextstat` 的实例数不增，说明匹配到了旧实例，问题在多实例复用而非引用计数。

### 2. 外部方法派发：IOExternalMethodDispatch 与入参

用户态的 `IOConnectCallMethod` / `IOConnectCallStructMethod` 用 selector 直接索引驱动的 dispatch 表，表项结构如下：

```c
typedef struct {
    IOExternalMethodAction function;
    uint32_t checkScalarInputCount;
    uint32_t checkStructureInputSize;
    uint32_t checkScalarOutputCount;
    uint32_t checkStructureOutputSize;
} IOExternalMethodDispatch;
```

- 覆盖 `externalMethod()` 而不用 dispatch 表时，这五个 check 字段全部失效，必须手写校验，这是最常见的漏点。
- 典型遗漏：只校验 `structureInputSize >= sizeof(hdr)`，处理时却按 `hdr->count` 遍历数组，直接堆越界。
- `IOExternalMethodArguments` 里 `scalarInput` 是 `uint64_t *`，`scalarInputCount` 由用户态给，负数与超大值要单独测。
- `structureInput` 是内核 `IOMalloc` 出来的一份拷贝；`structureInputDescriptor` 则是 `IOMemoryDescriptor`，可被再次映射。
- `structureOutput` 的容量由 `structureOutputDescriptor` 或用户态 buffer 决定，写超 `checkStructureOutputSize` 即堆溢出。
- `checkScalarInputCount` 是"恰好等于"还是"至多"取决于 XNU 版本，改之前先看当前 `IOUserClient.cpp` 的实现。
- `IOConnectCallAsyncMethod` 多一个 `OSAsyncReference` 与完成回调，回调里再碰已释放对象就是第二条 UAF 路径。
- `scalarInput` 与 `structureInput` 可以同时使用，先按 scalar 定位再按结构体读，校验遗漏往往就藏在第二条路径上。

### 3. 内存描述符、DMA 与双重映射

- `IOMemoryDescriptor::withAddressRange(addr, len, options, task)` 把用户态虚拟地址包成描述符，options 必须带 `kIODirectionIn/Out`。
- `withPhysicalAddress(paddr, len, options)` 直接引用物理页，多用于 MMIO，意味着能碰设备寄存器而非普通堆。
- `prepare()` 锁定页并建立 DMA 映射，`complete()` 释放；漏掉 `complete` 会让页永久钉住，是资源耗尽型 DoS。
- `IODMACommand` 基于描述符生成设备可用地址，`gen64IOVMSegments` 返回的 segment 数直接受用户给的长度影响。
- `IOBufferMemoryDescriptor::withCapacity(size, options)` 分配内核缓冲，`getAddress()` 给内核虚拟地址，`createMappingInTask` 给用户态映射。
- `IOMemoryMap` 持有描述符引用，`IOConnectMapMemory` 把同一块内核内存映到用户态，形成内核与用户的双重映射。
- 释放顺序反了（先 `IOServiceClose` 再 `munmap`，或反之）会留下可写的悬垂内核页，这是提权链最省事的一环。
- 题目常把 `IOConnectMapMemory64` 的 type 与 offset 组合成越界映射，注意 offset 被页对齐取整时是否丢弃了余数。
- 判断真实 UAF 还是引用计数泄漏：在 `lldb` 里对描述符 `po` 看 `retainCount`，对象释放后仍大于 0 就是泄漏。
- `withAddressRange` 的 task 参数若被驱动传成 `kernel_task`，就不做用户态地址校验，这是"内核任意地址映射"型缺陷的常见来源。
- `getPhysicalSegment` 返回的是段边界，遍历 segment 链越界会读到相邻映射的物理页，也是物理内存泄漏的路子。
- `withCapacity` 分配的缓冲默认不清零，映射给用户态后残留的内核堆内容就是一类信息泄漏。
- 映射权限由 `kIOProtection` 决定，把只读描述符映射成可写，往往只是驱动里 options 多写了一个位。
- 检查 `IOMemoryMap` 的 `getVirtualAddress` 与 `getLength` 在 `IOServiceClose` 之后是否仍能访问。

### 4. 常见缺陷：尺寸、计数、释放后调用与竞态

- 结构体尺寸失配：dispatch 表声明 `checkStructureInputSize = sizeof(hdr)`，处理函数却按 `hdr->len` 读取可变长部分。
- `copyin` 后未校验 `count`：`count * sizeof(elem)` 在 32 位溢出后 `IOMalloc` 变小，循环写入形成堆溢出。
- `IOFree` 之后仍能通过 `IOConnectTrap*` 或残留函数指针触达，等价于内核态的可控调用。
- 缺 `IOCommandGate::runAction` 时 `externalMethod` 与 `stop`/`clientClose` 并发执行，先释后用的窗口可能只有几十条指令。
- `setProperties(OSObject *)` 里只对 `OSDictionary`/`OSArray`/`OSData` 做外层 `OSDynamicCast` 而漏元素类型检查，形成类型混淆。
- `IOMalloc` 的返回值被当成必然成功：NULL 后继续 `memcpy`，在低内存或高频分配下变成空指针写。
- user client 保存的 task 指针没有 `task_reference`，进程退出后仍被解引用，形成跨进程的悬垂 task。
- 输出结构体只校验指针不校验容量：`checkStructureOutputSize` 写死常量，实际按入参里的 count 回填。
- 多实例共享全局静态指针：驱动用 static 变量记"当前 client"，并发打开后旧连接会写到新对象上。
- 结构体里的 union 按最大成员计算 `sizeof`，驱动若按较小成员的长度校验，尾部就留下可写区间。
- `IOMalloc` 与 `IOMallocData` 的清零语义不同，混用会让未初始化字段变成可控数据。
- `externalMethod` 未处理 `scalarInputCount == 0`，直接解引用 `scalarInput[0]` 就是空指针读。
- `initWithTask` 里若 task 来自参数且未校验 `proc`，可以伪造 task 触发跨进程内存访问。
- dispatch 表里 `function` 为空表示不支持该 selector，但手写 switch 常缺 default 分支，直接落到未初始化的局部变量上。

### 5. 内核地址空间、kASLR 与提权原语

- 内核镜像基址受 `kASLR` 随机化，slide 在启动时确定；编译期常量 `KERNEL_BASE` 只是链接地址，不是运行时地址。
- 泄漏途径之一：`host_statistics64` 返回 `vm_statistics64`，字段多为计数，信息量有限但能确认版本与页大小。
- 泄漏途径之二：`sysctl` 的 `kern.boottime`/`kern.osversion` 可用于确定版本，再配合版本库匹配 slide 的常见分布。
- 泄漏途径之三：IOKit registry 里的 `IODeviceMemory`、`IOPlatformExpertDevice` 属性常残留 `IOBaseAddress` 之类的原始地址。
- 泄漏途径之四：`IORegistryEntryGetProperty` 读到的未初始化字段，偶尔就是内核指针，先按 `0xffffff8*` 段扫。
- 有任意读后先定位 `kernel_task`：从 `vm_map` 的 `pmap` 反推，或直接扫 `0xffffff80` 段找 Mach-O 魔数。
- 提权最稳的原语是改 cred：遍历 `allproc` 找 `p_pid == getpid()` 的 `proc`，把 `p_ucred` 里的 uid/gid 相关字段清零。
- `posix_cred` 里 `cr_uid`、`cr_ruid`、`cr_svuid`、`cr_gid` 要一起改，只改 `cr_uid` 会被 `setuid` 相关路径回弹。
- 改完还需刷新 `cred_label`（或等价调用 `proc_update_label`），否则 MACF 仍按旧标签判定权限。
- 遍历 `vm_map` 要先判 `p_vmspace` 非空，内核线程没有用户映射，直接解引用会让读原语先把自己打崩。

```c
struct proc {
    LIST_ENTRY(proc) p_list;   /* allproc 链表节点 */
    pid_t p_pid;
    /* ... */
    struct ucred *p_ucred;
};
struct ucred { uid_t cr_uid; uid_t cr_ruid; uid_t cr_svuid; gid_t cr_gid; /* ... */ };
```

### 6. 利用路线、调试与 SIP 约束

- 先枚举 selector：拿到 `io_connect_t` 后从 0 到 0xff 逐个调用，记录返回码与内核日志差异，标出可达项。
- 越界写路线：用 `IOBufferMemoryDescriptor` 做相邻分配（堆喷），把受害对象放到目标 slab 的下一个槽位。
- 调试：`lldb -n kernel` 或 kdp 远程，`showallkmods` / `image list` 确认 kext 加载基址，断在 `externalMethod`。
- 动态检查：KASAN 内核（`kasan=1` 启动参数）能把越界直接落到具体结构体偏移；用户态配 ASAN 抓入参构造错误。
- kext 加载受 SIP 与 AMFI 限制：`csrutil status` 的 kext 位必须关闭，无签名 kext 还要在 `nvram boot-args` 里加 `kext-dev-mode=1`。
- 测试环境用 VM（UTM、VMware Fusion、Apple Virtualization），在恢复分区执行 `csrutil disable` 与设置 boot-args。
- 验证提权不能只看 `id`：还要 `kextload` 一个探针 kext，或读 `kern.securelevel` 证明真在内核态。
- 把每个 selector 的入参长度边界记成表，回归时表驱动跑一遍，避免修一个洞引入另一个洞。
- 先用最简单的 selector 建立"crash / no crash"基线，再逐步加入参复杂度，避免一上来就全量模糊。
- 堆喷对象优先选 `IOBufferMemoryDescriptor` 而不是 `OSData`，前者不经过 zone 的额外簿记，布局更稳。
- 若题目不发 kext 只给 dext，桥接层变成 XPC，先看 entitlement 与 mach service 名再谈 selector。
- 记录 panic 时的 kernel slide 与 panic string 中的地址，判断 slide 是否稳定，决定要不要先做泄漏。

## 攻击链与解题流程

### Step 1：提取驱动元信息与 selector 表

**目的**：确认 bundle id、user client 类名与 dispatch 表布局，建立 selector 到处理函数的映射。
**命令**：`kextstat | grep -i example`、`ioreg -l -w 0 -c ExampleDriver`、`otool -tV` 配合 `nm -m` 还原符号。
**失败分支**：`kextstat` 无输出说明驱动未加载或被 SIP 拦下，改查 `kmutil showloaded` 与 `log show --predicate 'subsystem == "com.apple.kext"'`。

### Step 2：打开服务并枚举可达 selector

**目的**：拿到 `io_connect_t`，确定哪些 selector 可达、哪些返回 `kIOReturnUnsupported`，缩小缺陷面。
**命令**：`IOServiceOpen` 后用循环 `IOConnectCallMethod(conn, sel, ...)`，把返回码、耗时、是否 panic 写进 CSV。
**失败分支**：全部 `kIOReturnNotPermitted` 说明有 entitlement 或 security token 检查，改用 root 或换 `type`；全部 `kIOReturnBadArgument` 说明 dispatch 校验先于业务逻辑。

### Step 3：定位缺陷点

**目的**：把 Step 2 的返回码差异与反编译里的校验分支对上，找出漏检的字段或错序的释放。
**命令**：`lldb -n kernel` 下 `br set -n externalMethod`，配合 `register read` 与 `memory read` 观察入参结构。
**失败分支**：断点不命中说明被 inline 或走了 `IOConnectTrap`，改在 `IOUserClient::externalMethod` 与 `IOCommandGate::runAction` 上打断。

### Step 4：构造稳定原语

**目的**：把缺陷变成可控的越界写/读或 UAF，先做"能稳定触发崩溃"，再做"崩溃点可控"。
**命令**：固定堆布局——`IOBufferMemoryDescriptor` 喷 N 份再触发越界，每轮只改一个变量并记录 panic 的 backtrace。
**失败分支**：崩溃落点漂移说明堆布局不稳，改用 `IOCommandGate` 串行化、减少并发噪音，或换 `IOMallocContiguous` 重排。

### Step 5：提权与固化

**目的**：用写原语改 `p_ucred` 的 uid/gid 字段，拿到 root 并证明具备内核态能力。
**命令**：遍历 `allproc` 定位自身 `proc`，写零 `cr_uid`/`cr_ruid`/`cr_svuid`，随后 `id`、`kextload` 探针、`sysctl kern.securelevel`。
**失败分支**：`id` 显示 root 但 `kextload` 失败，说明漏改 `posix_cred` 的 `cr_svuid`，或没刷新 `cred_label` 导致 MACF 拒绝。

## 常见变体与绕过

- **长度由报文自带**：驱动信任 `hdr->len` 而非 `structureInputSize`，判据是反编译里 `memcpy` 第三参来自入参。
- **输出容量写死**：`checkStructureOutputSize` 是常量而实际按 count 回填，判据是往返调用后相邻对象被踩。
- **异步回调延迟释放**：`IOConnectCallAsyncMethod` 的完成回调在 `stop` 之后仍执行，判据是 panic 栈里有异步完成帧。
- **映射长度取整丢失**：`IOConnectMapMemory64` 的 offset/len 被页对齐截断，判据是映射成功且越界访问不崩溃。
- **属性字典类型混淆**：`setProperties` 只 cast 外层不 cast 元素，判据是传 `OSArray` 时崩在 `OSData::getBytes`。
- **单例假设被打破**：驱动用全局静态指针存"当前 client"，判据是并发 `IOServiceOpen` 后旧连接写新对象。
- **Trap 指针残留**：`stop` 后未清函数指针，判据是 `IOServiceClose` 之后再 `IOConnectTrap0` 仍有响应。
- **关连接与外部方法竞态**：无 `IOCommandGate` 时两者并发，判据是十万次压测偶发 panic 在 `IOFree`。

## 工具与脚本模板

    - `kextstat` / `kmutil showloaded`：列已加载 kext 与基址，定位 bundle id、版本与加载顺序。
    - `ioreg -l -w 0 -c <IOClass>`：导出服务节点全部属性，找 `IOBaseAddress`、`IOUserClientClass` 等泄漏点。
    - `otool -tV` / `nm -m` / `jtool2 --deps`：还原 `externalMethod` 与 dispatch 表符号，确认虚表项顺序。
    - `Hopper` / `IDA`：对 kext 做交叉引用，把 selector 常量对回处理函数与校验分支。
    - `lldb -n kernel` + kdp：内核断点、寄存器与内存读写，`showallkmods` 确认 slide。
    - `log stream --predicate 'senderImagePath CONTAINS "kext"'`：抓驱动日志，替代被移除的 `dmesg`。
    - KASAN 内核：`kasan=1 keepsyms=1 debug=0x144` 启动参数，越界直接给结构体偏移。
    - `csrutil status` / `nvram boot-args`：确认 SIP 与 kext 加载限制，决定测试环境怎么搭。
    - 用户态探针：把 selector 探测量写成表驱动脚本，返回码与入参长度一起落盘，便于回归。
    - `dtrace`：在可关闭 SIP 的环境里跟踪 `IOConnectCallMethod` 与驱动函数的返回，统计入参长度分布。

```python
# probe.py：表驱动枚举 selector，记录返回码与是否触发崩溃
import ctypes, ctypes.util
iokit = ctypes.cdll.LoadLibrary(ctypes.util.find_library("IOKit"))
conn = ctypes.c_uint32()
# IOServiceOpen(service, mach_task_self(), 0, byref(conn)) 之后：
for sel in range(0x100):
    out = ctypes.create_string_buffer(0x100)
    kr = iokit.IOConnectCallMethod(conn, sel, None, 0, None, 0, None, 0, out, 0x100)
    print(f"sel=0x{sel:02x} kr=0x{kr & 0xffffffff:08x}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `IOServiceOpen` 返回 `kIOReturnNotPermitted` | 缺少 entitlement 或 security token 校验失败 | 用 root 跑，或检查 `initWithTask` 里的权限分支 |
| selector 全部返回 `kIOReturnBadArgument` | dispatch 表校验先于业务逻辑，入参长度不对 | 按 `checkStructureInputSize` 精确构造长度，先跑通 0 号 selector |
| 越界写有效但 panic 落点每次都变 | 堆布局被并发与高频分配打散 | 用 `IOCommandGate` 串行化，固定喷数与分配顺序 |
| 崩溃在 `IOFree` 之后的对象上却复现率极低 | 缺锁竞态，窗口在 `externalMethod` 与 `clientClose` 之间 | 多线程压测并延迟关连接，或用工作队列放大窗口 |
| 改了 `cr_uid` 但 `setuid` 回弹成普通用户 | 只改了 `cr_uid`，没改 `cr_ruid`/`cr_svuid` | 四个字段一起清零，并刷新 `cred_label` |
| `kextload` 报签名或权限错误 | SIP 未关或 AMFI 拒绝未签名 kext | 恢复分区 `csrutil disable`，加 `kext-dev-mode=1` 启动参数 |

- 验证：`kextstat` 能看到目标 kext，且 `ioreg` 能列出对应服务节点与 `IOUserClientClass`。
- 验证：selector 探测量表里至少有一个可达项，且返回码与反编译分支能一一对应。
- 验证：用 KASAN 内核复现时能打印出越界的具体偏移与结构体名，而不是只有笼统的 panic。
- 验证：提权后 `id` 为 `uid=0`，且 `kextload` 探针或 `sysctl kern.securelevel` 证明具备内核态能力。
- 验证：修复后重跑同一套表驱动探针，可达 selector 集合与返回码分布不变。

## 进阶方向

- 读 XNU 的 `IOUserClient.cpp` 与 `IOExternalMethodDispatch` 实现，确认当前版本 check 字段的"恰好/至多"语义。
- 研究 `IOCommandGate` 与 `IOWorkLoop` 的锁模型，找出哪些回调天然运行在无锁上下文。
- 分析 `IOMemoryDescriptor` 的 `prepare`/`complete` 状态机，寻找重复 prepare 或提前 complete 的边界。
- 对比 kext 与 DriverKit（dext）在用户态桥接上的差异，dext 的 XPC 边界会改变攻击面。
- 用 syzkaller 风格的变异器对 selector 与结构入参做模糊测试，观察崩溃聚类。
- 研究 `IOConnectTrap` 系列在 `stop` 之后的残留调用路径，构造不依赖堆布局的稳定原语。
- 跟踪 Apple 安全公告里 IOKit 相关修复的 diff，抽象出"新增了哪个 check"的通用模式。
- 研究 `OSMetaClass` 类注册表的遍历方式，尝试只靠 registry 泄漏推导 kext slide 而不依赖专用泄漏原语。

## 参考来源

- Apple IOKit Fundamentals 与 DriverKit 官方文档
- XNU 源码的 iokit 子系统（IOUserClient、IOMemoryDescriptor、IOService）
- IOExternalMethodDispatch 与 IOExternalMethodArguments 头文件定义
- Project Zero 的 IOKit 攻击面系列分析
- The Mac Hacker's Handbook（macOS 内核与 kext 逆向基础）
- Black Hat 历年关于 macOS 内核扩展攻击面的演讲材料
