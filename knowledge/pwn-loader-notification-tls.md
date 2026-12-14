---
title: "CTF Pwn - 加载器通知与 TLS 回调"
categories: ["pwn"]
topics:
  - "LdrRegisterDllNotification 契约"
  - "PE TLS 回调目录与执行时机"
  - "模块加载期的执行面"
  - "回调触发与线程无关的执行链"
  - "加载事件的归因与调用栈"
  - "免杀侧的时序利用"
signals:
  - "PE 数据目录第 9 项（TLS）非空，且 AddressOfCallBacks 指向 .rdata 中的指针数组"
  - "在入口点下断点却从未命中回调代码，回调里设置的全局标志却已就绪"
  - "导入表出现 ntdll!LdrRegisterDllNotification 或 LdrUnregisterDllNotification"
  - "进程在某次 LoadLibrary 之后执行了一段与模块无关的代码，但没有任何线程创建事件"
  - "回调代码位于非镜像内存，且只在特定模块被加载时才运行"
  - "调试器里模块列表看不到某 DLL，但它的代码已经在执行"
  - "样本同时注册了 DLL 通知并主动触发一次 LoadLibrary，形成自激链"
  - "TLS 回调数组末尾缺失 NULL 终止项，加载时直接访问越界崩溃"
load_when: "题目或样本依赖「进程启动/模块加载」这一时刻取得执行流，或者需要解释为什么入口点断点抓不到恶意代码、为什么某模块在列表里不存在却已运行。"
---

# CTF Pwn - 加载器通知与 TLS 回调

> **适用版本**：`LdrRegisterDllNotification` 自 Windows Vista / Server 2008 起由 ntdll 导出（无公开头文件，需自行声明）；PE TLS 回调自 Windows NT 起全版本支持，32 位与 64 位结构体不同、目录索引一致。两者都不受 WoW64 限制，但在 32 位进程中回调地址必须是 32 位可用地址。
> **最后更新**：2026-12-14
> **覆盖**：加载器三个阶段（映射、通知、动态链接）的先后关系，`LDR_DLL_NOTIFICATION_DATA` 字段语义，`IMAGE_TLS_DIRECTORY` 与回调数组的解析方式，DLL 通知回调「提前于链接」这一特性带来的隐藏模块效果，以及从 `--dumpbin` 到断点验证的完整判定流程。
> **参考**：`LdrRegisterDllNotification` 与 `LdrDllNotification` 的 devnotes 文档、PE 格式规范中的数据目录第 9 项、reverseengineering.wiki 关于 TLS 回调先于入口点的事实条目、ThreadlessInject 的「不创建线程触发执行」思路。
> **边界**：本篇只讲加载期执行面与通知机制，不展开 APC 投递（见 `pwn-queue-user-apc2.md`）、不展开 CONTEXT 改写（见 `pwn-thread-hijack.md`）、也不覆盖 FLS/ETW 那类回调注册表（见 `pwn-callback-execution-surfaces.md`）。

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

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 数据目录第 9 项非空，`AddressOfCallBacks` 落在 `.rdata` | 存在 TLS 回调，执行点在入口点之前 | 用脚本把回调数组逐项解出来，再逐个下断 |
| 入口点断点没命中，回调代码却已运行 | TLS 回调在入口点之前执行，调试器默认断点覆盖不到 | 在 TLS 回调地址下断，或用 `sxe ld` 逐模块停 |
| 导入表有 `LdrRegisterDllNotification` | 目标是加载事件驱动的执行链，不依赖线程 | 找注册回调的地址，以及随后的 LoadLibrary 触发点 |
| 进程执行了陌生代码但无线程创建事件 | 回调在当前线程的加载路径里同步执行 | 顺着 `LdrLoadDll` 的调用栈找触发源 |
| 模块列表里没有某 DLL，但它的导出函数被调用 | DLL 通知在动态链接之前到达，此刻模块尚未入链 | 在回调里 `LdrGetDllHandle` 反查，或直接读 `DllBase` 字段 |
| 某段代码只在特定模块被加载后才运行 | 回调里做了模块名匹配，属于条件触发 | 改变加载顺序实验，确认匹配键是 `BaseDllName` 还是路径 |
| 出现 `LdrUnregisterDllNotification` 且 Cookie 被清零 | 目标运行后会清痕迹，注册窗口很短 | 在注册后第一时间抓回调地址，别等进程稳定 |
| 加载任何 DLL 都崩溃且栈落在回调里 | TLS 回调数组缺 NULL 终止或指针是 RVA 而非 VA | 检查数组第 N+1 项是否为 0；检查是否误把 RVA 当 VA |
| 32 位宿主上回调地址被截断 | 回调数组项宽度随架构变化，混用 32/64 位结构体 | 用 `IMAGE_TLS_DIRECTORY32/64` 分别解析 |

## 核心知识点

### 加载器阶段划分：谁在什么时刻被调用

一次 `LoadLibrary` 从调用者返回之前，内核与加载器要走过映射、重定位、导入解析、通知、初始化几段。顺序上最关键的三个点是：映像已映射到内存并可读、DLL 通知回调被触发、动态链接（导入表解析与 `DllMain`）才发生。官方文档对 `LdrRegisterDllNotification` 的描述明确写了通知发生在动态链接之前——这句话是整个「隐藏模块」手法的根：在回调里，模块的内存已经可读可执行，但它还没被挂进 `InLoadOrderModuleList`，靠枚举 PEB 链表找模块的工具此时看不到它，而它里面的代码已经可以被调用。

TLS 回调与这条链正交：TLS 回调属于模块自己的初始化序列，对 EXE 而言发生在入口点之前，对 DLL 而言发生在该模块的 `DllMain` 之前。因此「在入口点下断点抓不到」是正常现象，不是断点失效。

### LdrRegisterDllNotification 的契约

```
NTSTATUS LdrRegisterDllNotification(
  ULONG                          Flags,        // 必须为 0
  PLDR_DLL_NOTIFICATION_FUNCTION NotificationFunction,
  PVOID                          Context,
  PVOID                         *Cookie);
```

回调原型是 `VOID LdrDllNotification(ULONG NotificationReason, PCLDR_DLL_NOTIFICATION_DATA Data, PVOID Context)`，`Data` 里带 `Flags`、`FullDllName` 与 `BaseDllName`（`UNICODE_STRING`）、`DllBase`、`SizeOfImage`。三个工程细节必须记住：`Flags` 只接受 0，传其它值直接失败；`Cookie` 是注销时唯一的凭据，用 `LdrUnregisterDllNotification(Cookie)` 撤销，Cookie 丢失就等于永久注册；回调在加载线程的上下文里同步执行，所以回调里做重活会直接拖慢目标的所有模块加载，也意味着回调里的崩溃会连带目标进程一起死。

对免杀侧最重要的推论是：注册动作只需要一次 `ntdll` 调用，不产生线程、不产生进程、不写远程内存，触发完全依赖目标自己后续的加载行为——这正是「threadless」这一类手法的共同点，也是 Elastic 那套基于「跨进程写 ntdll/kernelbase」的规则抓不到它的原因。

### TLS 回调：PE 结构与执行时机

PE 可选头的数据目录第 9 项指向 `IMAGE_TLS_DIRECTORY`（64 位为 `IMAGE_TLS_DIRECTORY64`），字段为 `StartAddressOfRawData`、`EndAddressOfRawData`、`AddressOfIndex`、`AddressOfCallBacks`、`SizeOfZeroFill`、`Characteristics`。注意这里全是**虚拟地址**而不是 RVA，`AddressOfCallBacks` 指向一个以 NULL 结尾的指针数组，每项是回调函数的 VA。

回调签名固定为 `void NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)`，`Reason` 取 1（`DLL_PROCESS_ATTACH`）、2（`DLL_THREAD_ATTACH`）、3（`DLL_THREAD_DETACH`）、0（`DLL_PROCESS_DETACH`）。对 EXE，进程附着回调在入口点之前跑；对 DLL，附着回调在该模块 `DllMain` 之前跑，线程附着回调在线程启动时跑。一个常被忽略的细节是 `DLL_THREAD_ATTACH` 回调会在任意新线程上执行，等于给了一个「新线程启动即触发」的免费钩子，代价是它也拖慢每一次线程创建。

### 触发面：让目标自己加载模块的三条路

第一条是显式加载：目标代码里任何一次 `LoadLibrary*`（包括通过 COM、延迟导入、`SetThreadContext` 指向 `LoadLibrary` 的路径）都会触发通知。第二条是隐式加载：进程启动时解析导入表、加载依赖，通知在启动早期就会连续触发，适合「进程一起来就执行」。第三条是诱导加载：把目标本来就会用到的模块名占位或替换（DLL 侧加载），让目标在自己的业务流程里主动把攻击者的模块拉进来。

三条路的检测特征不一样：显式加载会在调用栈上留下攻击者模块；隐式加载发生在 `LdrpInitializeProcess` 早期，栈上没有用户代码；诱导加载最容易伪装，因为触发点就在目标自己的业务逻辑里。CTF 里如果只给一个「等待某事件」的二进制，多半是第三条。

### 归因：加载通知没有独立 ETW，只能看调用栈

DLL 通知不是内核事件，`Microsoft-Windows-Threat-Intelligence` 里没有对应条目，能用的只有：用户态对 `ntdll!LdrRegisterDllNotification` 的 hook、`Microsoft-Windows-Kernel-Process` 的 ImageLoad 事件（内核侧在映像映射时记录，粒度是「文件路径 + 映像基址 + 大小」，不含通知回调）、以及第三方 EDR 自己的模块加载插桩。TLS 回调更彻底，它在加载器初始化序列里，任何基于「入口点之后」的检测都覆盖不到。

这带来一个实际后果：只看 ImageLoad 事件无法区分「正常加载」和「加载后立刻被夺权」，必须配合调用栈或后续行为（比如加载刚结束就出现非镜像内存执行）。写免杀评估报告时应把这一点写清楚——不是"没有日志"，而是"日志停在映射层，没有执行归属"。

### 时效性：当前版本窗口与失效分层

| 能力/路径 | 引入版本 | 生效窗口 | 当前状态（2026-12） | 被谁取代或限制 |
| --- | --- | --- | --- | --- |
| `LdrRegisterDllNotification` | Vista / Server 2008 | 全版本，64 位与 32 位均导出 | 可用，主力 | 无替代；部分加固方案会 hook 该导出做注册审计 |
| TLS 回调（EXE） | NT 3.x 起 | 全版本 | 可用，但在现代样本里少见 | 被「加载通知 + 诱导加载」在隐蔽性上超越 |
| TLS 回调（DLL，线程附着） | 同上 | 全版本 | 条件可用 | 每次线程创建都触发，噪声大，容易被行为规则命中 |
| 依赖「模块不在链表里」隐藏 | Win7 时代 | 已削弱 | 条件可用 | 现代 EDR 同时用内存扫描（pe-sieve 类）而不是只枚举链表 |
| 靠 hook `LdrLoadDll` 检测加载 | XP–Win8 时代 | 已失效 | 失效 | 直接用 `LdrRegisterDllNotification` 不经过被 hook 的路径，且通知在链接前 |
| Threadless 注入（劫持导出函数等目标调用） | 2023 公开 | 2024 起被专门规则覆盖 | 条件可用 | Elastic 8.11 的「Windows System Module Remote Hooking」规则针对 ntdll/kernelbase 远程写入 |

版本窗口方面，2026-12 的在支持基线是 24H2（26100）、25H2（26200）、26H1（28000，仅新设备）、26H2（26300，2026-09-29 GA）；21H2（22000）与 22H2/23H2 均已 EOL。加载器通知与 TLS 回调的语义在这四个版本上完全一致，没有出现按版本收紧的迹象，因此这类手法的寿命主要取决于检测侧的内存扫描能力，而不是系统 API 的变化。

## 攻击链与解题流程

### Step 1：静态判定载体与回调数组

**目的**：在动手之前确定目标是否自带 TLS 回调，以及回调数组能否完整解析。

**命令**：

```
dumpbin /headers target.exe | findstr /i "TLS"
# 只关心两行：TLS Directory 的地址与大小、以及 .tls 段是否存在
python parse_tls.py target.exe
```

**失败分支**：`dumpbin` 显示 TLS 目录 RVA 为 0 说明没有静态 TLS 回调，改从导入表找 `LdrRegisterDllNotification`；脚本解析出数组项数异常（比如几百项）说明把 RVA 当成了 VA，检查 `OptionalHeader.ImageBase` 是否被误加。

### Step 2：在调试器里确认执行时序

**目的**：验证回调确实早于入口点，避免把「回调没跑」误判成「技术不可用」。

**命令**：

```
0:000> sxe ld:target.exe
0:000> g
0:000> lm            # 观察模块是否已入链
0:000> bp <tls_callback_va>
0:000> g
```

**失败分支**：`bp` 从不命中而进程正常运行，多半是回调地址算错（漏了重定位或读错了数组项宽度）；若 `lm` 在回调命中时已经能看到模块，说明断点打在了 `DllMain` 之后，把断点前移到 TLS 回调地址。

### Step 3：注册加载通知并观察回调上下文

**目的**：拿到「通知先于链接」的第一手证据，确认回调里能做的事。

**命令**：

```c
// 最小注册与自注销，用于本机验证时序
static PVOID g_cookie = NULL;
void NTAPI OnDll(ULONG reason, PCLDR_DLL_NOTIFICATION_DATA data, PVOID ctx) {
    // data->BaseDllName 是 UNICODE_STRING；此处只记录，不加载任何东西
    (void)reason; (void)data; (void)ctx;
}
LdrRegisterDllNotification(0, OnDll, NULL, &g_cookie);
LoadLibraryA("wininet.dll");          // 触发一次，观察回调时机
LdrUnregisterDllNotification(g_cookie);
```

**失败分支**：注册返回非 0 说明 `Flags` 不是 0 或函数指针类型不匹配（`__stdcall` 与 `__cdecl` 混用会在 x86 上直接崩）；回调命中但 `DllBase` 为空，说明读的是 `LDR_DLL_LOADED_NOTIFICATION_DATA` 的错误偏移。

### Step 4：构造条件触发链

**目的**：让执行只发生在目标真正关心的模块上，降低噪声与崩溃概率。

**命令**：

```c
// 只对白名单里的模块名动作，其余直接返回
if (data->BaseDllName.Length == 0) return;
// 注意 BaseDllName 不是以 NULL 结尾的宽串，长度单位是字节
```

**失败分支**：如果目标总是加载同一个模块导致回调被反复触发，加一次性标志位（`InterlockedExchange`）避免重入；若回调里做加载导致递归（自己触发自己的通知），用线程局部标记挡住。

### Step 5：验证与清理

**目的**：确认执行链完整，同时把痕迹收掉，避免被测出残留注册。

**命令**：

```
# 模块是否真的从未入链：在回调命中时刻 dump PEB 链表
0:000> dt ntdll!_PEB @$peb Ldr
0:000> !list -t ntdll!_LIST_ENTRY.Flink -x "dd" poi(ntdll!PsLoadedModuleList)
```

**失败分支**：如果卸载后再触发一次 `LoadLibrary` 仍然命中回调，说明 `LdrUnregisterDllNotification` 的返回值被忽略而 Cookie 已失效；此时重新注册会得到新 Cookie，旧的回调会一直挂着。

## 常见变体与绕过

1. **EXE 静态 TLS 回调**：把执行点放在 TLS 目录里，入口点之前就跑；检测侧必须先解析数据目录才能发现，隐蔽性来自「不在代码入口」。
2. **DLL TLS 回调（进程附着）**：模块被加载时执行，配合侧加载把触发点搬到目标自己的加载路径上。
3. **DLL 通知劫持**：注册 `LdrRegisterDllNotification` 后等目标自己加载模块，回调里拿到「尚未链接」的模块句柄，实现「加载即执行、且不创建线程」。
4. **通知回调里隐藏模块**：在通知回调中把新模块从链表里摘掉或改 `BaseDllName`，使后续枚举看不到它，而它的代码已经可用。
5. **延迟导入诱导**：目标代码里存在延迟加载的导入，首次调用时才 `LoadLibrary`，把触发时机推后到业务路径上。
6. **COM 激活诱导**：通过 `CoCreateInstance` 触发目标自己加载 COM 服务器 DLL，触发点完全在目标业务逻辑里。
7. **线程附着回调利用**：`DLL_THREAD_ATTACH` 回调在每次线程创建时跑，可当「线程启动钩子」用，代价是噪声大。
8. **Threadless 注入式触发**：劫持目标模块的导出函数，等目标自己调用时取得执行流，与 DLL 通知同属「不创建线程」家族。
9. **通知 + APC 组合**：先用通知把回调地址准备好，再用 `pwn-queue-user-apc2.md` 的投递面在目标线程上触发。
10. **通知 + 上下文改写组合**：在通知回调里拿到有效线程句柄，交给 `pwn-thread-hijack.md` 的 CONTEXT 路径做二次执行。
11. **指针型 LoadLibrary 参数**：只把模块名指针与加载函数地址准备好，不给字符串，规避静态字符串扫描。
12. **多级 TLS 回调**：把一个回调拆成多个数组项，每项只做一步（解密、分配、跳转），单点行为都不敏感。

## 工具与脚本模板

- **dumpbin /headers**：看数据目录第 9 项与 `.tls` 段，最快的静态判据。
- **CFF Explorer / PE-bear**：图形化查看 TLS 目录与回调数组地址。
- **pestudio**：直接标出 TLS 回调项与会话可疑点，省掉手工解析。
- **x64dbg**：在 TLS 回调地址下断，`sxe ld` 逐模块停。
- **WinDbg**：`lm`、`!list` 看模块链表，验证「通知先于链接」。
- **Process Monitor**：`LoadImage` 事件过滤，看真实加载顺序。
- **API Monitor**：抓 `LdrRegisterDllNotification` 的参数与 Cookie。
- **Frida**：`Interceptor.attach(Module.getExportByName('ntdll.dll','LdrRegisterDllNotification'))` 记录注册者。
- **pe-sieve / hollows_hunter**：内存扫描找非镜像模块，补上「链表看不到」的盲区。
- **IDA / Ghidra**：交叉引用回调 VA，确认是否存在真正的执行路径。

下面这个脚本只读 PE 文件、不做任何加载，用于把 TLS 回调数组完整解出来：

```python
# parse_tls.py —— 纯标准库解析 PE 的 TLS 回调数组（只读文件）
import struct, sys

def parse(path):
    with open(path, "rb") as f:
        b = f.read()
    if b[:2] != b"MZ":
        raise SystemExit("不是 PE 文件")
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    if b[pe:pe+4] != b"PE\0\0":
        raise SystemExit("e_lfanew 指向的不是 PE 签名")
    nsec, = struct.unpack_from("<H", b, pe + 6)
    optsz, = struct.unpack_from("<H", b, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from("<H", b, opt)
    is64 = magic == 0x20B                      # PE32+ / PE32
    if magic not in (0x20B, 0x10B):
        raise SystemExit(f"未知可选头 magic: {magic:#x}")
    image_base, = struct.unpack_from("<Q" if is64 else "<I", b, opt + (24 if is64 else 28))
    ddir = opt + (112 if is64 else 96)         # 数据目录起始偏移
    # 数据目录第 9 项是 IMAGE_DIRECTORY_ENTRY_TLS
    tls_rva, tls_size = struct.unpack_from("<II", b, ddir + 9 * 8)
    print(f"[*] {'PE32+' if is64 else 'PE32'}  image_base={image_base:#x}  TLS rva={tls_rva:#x} size={tls_size:#x}")
    if tls_rva == 0:
        print("[!] 没有静态 TLS 目录")
        return

    # 段表：把 RVA 换算成文件偏移
    sec = opt + optsz
    secs = []
    for i in range(nsec):
        o = sec + i * 40
        # 段头布局：VirtualSize(+8) VirtualAddress(+12) SizeOfRawData(+16) PointerToRawData(+20)
        vsz, va, rsz, raw = struct.unpack_from("<IIII", b, o + 8)
        secs.append((va, vsz, rsz, raw))
    def off(rva):
        for va, vsz, rsz, raw in secs:
            if va <= rva < va + max(vsz, rsz):
                return raw + (rva - va)
        raise SystemExit(f"RVA {rva:#x} 不在任何段内")

    # AddressOfCallBacks 在 TLS 目录的第 4 个字段
    cb_va, = struct.unpack_from("<Q" if is64 else "<I", b, off(tls_rva) + (24 if is64 else 12))
    print(f"[*] AddressOfCallBacks = {cb_va:#x}")
    if cb_va == 0:
        print("[!] TLS 目录存在但没有回调数组")
        return
    cb_rva = cb_va - image_base              # 目录字段是 VA，不是 RVA
    step = 8 if is64 else 4
    fmt = "<Q" if is64 else "<I"
    p, idx = off(cb_rva), 0
    while True:
        val, = struct.unpack_from(fmt, b, p)
        if val == 0:
            print(f"[+] 共 {idx} 个回调，数组以 NULL 终止")
            break
        print(f"  [{idx}] callback VA={val:#x}  rva={val - image_base:#x}")
        p += step
        idx += 1
        if idx > 64:
            print("[!] 超过 64 项仍未终止，多半把 RVA 当成了 VA")
            break

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: python parse_tls.py <pe-file>")
    parse(sys.argv[1])
```

用法：`python parse_tls.py target.exe`，输出回调数量与每个 VA；若在 32 位样本上把所有项都打成大数，检查 `image_base` 是否被错误地按 64 位读取。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 回调数组解析出垃圾地址 | 目录里的字段是 VA，直接当 RVA 用会算错偏移 | 减去 `ImageBase` 再换段；对照 `dumpbin` 输出的 TLS 起始地址 |
| 32 位样本用 64 位结构解析，段全乱 | `IMAGE_TLS_DIRECTORY32/64` 字段宽度与偏移不同 | 先读可选头 magic，再选结构体 |
| 在入口点下断点，从没命中回调 | TLS 回调在入口点之前执行 | 直接对回调 VA 下断；或用 `sxe ld` 在加载时停 |
| `LdrRegisterDllNotification` 返回失败 | `Flags` 传了非 0，或回调原型 `__stdcall` 写成 `__cdecl` | x86 上检查调用约定；打印 NTSTATUS |
| 回调里拿到的模块名长度对不上 | `UNICODE_STRING.Length` 是字节数，且不带 NULL 终止 | 用 `Length/2` 当字符数；与 `MaximumLength` 对照 |
| 回调里加载模块造成无限递归 | 自己的加载动作又触发了自己的通知 | 加线程局部重入标志，或先注销再加载 |
| 调试器里看不到 DLL 却已在执行 | 通知早于动态链接，模块尚未入链 | 回调里直接读 `data->DllBase`，别查模块列表 |
| TLS 回调一加载就崩在跳转处 | 数组项是 RVA 被误当 VA，或缺少 NULL 终止项 | 检查最后一项是否为 0；检查是否加过 `ImageBase` |

## 进阶方向

- 把「通知先于链接」与内存扫描对齐，研究在回调里短时间内改名/改头能否在 `pe-sieve` 类的扫描下存活，以及存活窗口有多长。
- 追踪 Windows 26H1/26H2 上加载器是否对 `LdrRegisterDllNotification` 增加了注册审计，判断这条路径是否需要额外的 hook 规避。
- 研究 TLS 回调与 CFG 的交互：回调地址是否需要是合法间接调用目标，`/guard:cf` 编译的宿主在什么条件下会拒绝跳转。
- 把 DLL 通知与「诱导加载」结合，构造只依赖目标自身业务路径的触发链，量化其被 ImageLoad 事件覆盖的程度。
- 对比 DLL 通知与 APC、FLS 三条「无线程执行面」的噪声谱，形成选型表：触发延迟、可见性、崩溃代价各占一列。

## 参考来源

- [LdrRegisterDllNotification function (ntdll)](https://learn.microsoft.com/en-us/windows/win32/devnotes/ldrregisterdllnotification)（访问于 2026-12-14）
- [LdrDllNotification callback function (ntdll)](https://learn.microsoft.com/en-us/windows/win32/devnotes/ldrdllnotification)（访问于 2026-12-14）
- [PE Format — Optional Header Data Directories](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)（访问于 2026-12-14）
- [Thread Local Storage](https://learn.microsoft.com/en-us/windows/win32/procthread/thread-local-storage)（访问于 2026-12-14）
- [TLS callbacks run before entry point — reverseengineering.wiki](https://reverseengineering.wiki/index.php/Fact:PE_(Portable_Executable)/behavior/TLS_callbacks_run_before_entry_point)（访问于 2026-12-14）
- [CCob/ThreadlessInject](https://github.com/CCob/ThreadlessInject)（访问于 2026-12-14）
- [DLL Notification Injection — shorsec](https://shorsec.io/blog/dll-notification-injection/)（访问于 2026-12-14）
- [Doubling Down: Detecting In-Memory Threats with Kernel ETW Call Stacks — Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/doubling-down-etw-callstacks)（访问于 2026-12-14）
- [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information)（访问于 2026-12-14）
