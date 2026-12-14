---
title: "CTF Pwn - Threadless Injection"
categories: ["pwn"]
topics:
  - 函数入口 5 字节补丁
  - Trampoline 与返回地址
  - 线程入口与触发时序
  - 未背书可执行页检测
  - CET/XFG/ACG 边界
signals:
  - "不调用 CreateRemoteThread 却执行了载荷"
  - "ntdll 导出函数入口出现 E8 rel32"
  - "线程调用栈落在私有 RX 页"
  - "目标进程出现未背书的可执行内存"
  - "EPI 或 DllMain 被改写后触发"
  - "CET shadow stack 导致 #CP 崩溃"
  - "题目要求无线程注入或规避线程创建启发式"
  - "ThreadlessInject / TinyTracer 相关符号"
load_when: "题目要求不创建新线程完成注入，或需要在已有线程的调用路径上劫持控制流时加载。"
---

# CTF Pwn - Threadless Injection
> **适用版本**：Windows 10 1507–11 24H2 用户态；x86-64 为主，ARM64 需另做指令替换
> **最后更新**：2026-12-14
> **覆盖**：入口补丁、trampoline 恢复、触发时序、检测面与 CET/XFG/ACG 的边界
> **参考**：ThreadlessInject、Threadless Ops、ETW call stacks
> **边界**：本文聚焦“无新线程”的入口劫持；线程池 worker 注入见 pwn-poolparty-injection.md，执行后自毁见 pwn-self-destruct.md。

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
| 目标进程没有新线程，但出现了载荷行为 | 可能是入口补丁或回调劫持 | 扫 ntdll 导出入口前 5 字节是否为 `E8` |
| 线程调用栈的返回地址落在私有页 | trampoline/载荷未被模块背书 | 用 ETW-TI 调用栈或 `VirtualQuery` 看页属性 |
| `NtWaitForSingleObject` 等高频导出被改 | 选它是因为调用频繁、触发快 | 与磁盘上的 ntdll 逐字节比对 `.text` |
| 进程在恢复原字节后崩溃 | 有线程正停在被打补丁的 5 字节内 | 检查是否在恢复前挂起所有线程 |
| 出现 `#CP` 或 shadow stack 相关异常 | CET 影子栈与补丁的 `call/ret` 不匹配 | 看是否需要在跳回前修正影子栈 |
| 载荷执行后目标卡死 | 载荷长期占用线程，未及时归还控制流 | 让载荷只做 `CreateThread` 后立即返回 |
| 目标有 ACG 且私有页不可执行 | `ProcessDynamicCodePolicy` 生效 | 改为在已背书模块内落地或换原语 |
| 题目提到 EPI、DllMain、TLS 回调 | 入口点不止导出函数，还包括加载器回调 | 检查 PE 的 TLS/延迟加载与 DllMain 路径 |

## 核心知识点

### 原语：把导出函数入口改成 5 字节 call

x86-64 的 `call rel32` 正好 5 字节：`E8` + 4 字节相对位移。把目标函数入口的前 5 字节覆盖成 `call stub`，任何调用该函数的线程都会先进入 stub，再回到原函数。选 `call` 而不是 `jmp` 的原因是：`call` 会把“下一条指令地址”压栈，stub 因此能反推出函数基址。

目标函数通常选 ntdll 的高频导出，例如 `NtWaitForSingleObject`、`NtTestAlert`、`Sleep`。它们被大量线程反复调用，触发概率高；同时函数序言要有至少 5 字节可安全覆盖的空间。覆盖前必须保存原始字节，并在 stub 里恢复，否则原函数无法继续执行。

补丁写入本身不是原子的：5 字节跨越指令边界，其他线程可能正好执行到中间。常见做法是先挂起目标进程的所有线程，写入后再恢复；或者选择可用 8 字节原子写的对齐位置。前者更通用，但要处理“挂起时线程正持有 loader lock”导致的死锁。

### Trampoline：返回地址减 5 找回函数基址

`call` 压入的返回地址是 `func + 5`，所以 stub 的第一条指令就是：

```asm
pop rax          ; rax = func + 5
sub rax, 5       ; rax = func
push rax         ; 保存，最后跳回
```

接下来要解决两个问题：

1. **恢复原字节**：stub 需要把入口前 5 字节写回。写代码页要临时改保护（`VirtualProtect`），这会破坏参数寄存器，所以必须先保存 `rcx`、`rdx`、`r8`、`r9`、`r10`、`r11`。
2. **对齐与 shadow space**：调用载荷前 `sub rsp, 0x40`，既满足 16 字节对齐，也给被调函数留出 shadow space；返回后再 `add rsp, 0x40`。

恢复寄存器后 `jmp rax` 回到原函数。此时栈上仍有调用者最初压入的返回地址，原函数正常 `ret` 就能回到调用者。**不能**恢复正在执行的那一页（stub 自己所在的页），否则会把自己脚下的指令改掉。

### 时序：目标线程何时会调用被 hook 的函数

补丁生效不等于立刻触发。触发依赖目标进程里有线程调用该导出：

- `NtWaitForSingleObject`：等待锁、事件、句柄的线程很频繁，通常秒级内触发。
- `NtTestAlert`：只在 APC 队列被处理时调用，适合有消息循环的进程。
- `Sleep`：只在显式睡眠时触发，交互式程序较可靠。
- `NtClose`/`NtDelayExecution`：调用面广，但序言长度要逐个确认。

如果目标进程是单线程且长时间计算，补丁可能一直不触发。此时要么换更高频的函数，要么用 EPI 一类“改加载器回调”的变体，让线程创建/退出时必然经过。

恢复时序同样关键：载荷执行完、原字节恢复后，若还有线程停在 `func+0..func+4`，它接下来执行的是被改回一半的指令，直接崩溃。稳妥做法是恢复时再次挂起线程，或者干脆不恢复、接受“未背书页”这个 IOC。

### 检测面：私有 RX 页与调用栈

Threadless 的线程启动地址仍然是合法的 `ntdll!TppWorkerThread` 或普通线程入口，因此“线程创建 + 起始地址不在模块内”的启发式抓不到它。真正的检测点是：

- **未背书可执行页**：stub/载荷所在的私有 `PAGE_EXECUTE_READ`/`RX` 区域不属于任何已加载模块。Elastic 2024 的内核 ETW call stack 方案就是沿调用栈找这类页。
- **入口字节比对**：把内存中的 ntdll `.text` 与磁盘文件比对，入口出现 `E8` 而磁盘是正常序言，即为补丁。
- **调用栈异常**：载荷执行时，栈回溯会出现“调用者不在任何模块内”或“返回地址指向私有页”。
- **ETW-TI**：内核态威胁情报事件带调用栈，能绕过用户态 hook 的盲区。

CET 用户态 shadow stack 是另一条线：补丁点的 `call` 会把 `func+5` 压入影子栈，stub 里的普通 `pop` 只弹普通栈，影子栈顶仍是 `func+5`；等原函数 `ret` 时，影子栈弹出 `func+5` 与普通栈的调用者返回地址不匹配，触发 `#CP`。需要在跳回前用 `incsspq` 或 `rstorssp` 修正影子栈，具体取决于硬件与 OS 配置。

### 时效性：当前版本窗口与失效分层

| 技术/机制 | 引入或公开窗口 | 当前状态（2026-12） | 被谁取代或限制 |
| --- | --- | --- | --- |
| CCob ThreadlessInject | 2023 公开，2025-04 工程化总结 | 条件可用 | 未背书 RX 页成为主要 IOC |
| EPI（改 DllMain） | 2023 | 条件可用 | 依赖目标 DLL 的加载/线程回调，覆盖面窄 |
| ThreadlessInject-BOF | Sliver BOF 生态 | 可用（红队场景） | 仍受 ACG/CET/调用栈检测限制 |
| ETW-TI 调用栈检测 | Elastic 2024-01（8.11） | 已生效，检测面成熟 | 需要内核 ETW 与符号，绕过成本上升 |
| BeaconGate 调用栈伪造 | 2025-06 | 条件可用 | 只能伪造“像正常调用”，不消除私有页 |
| Moonwalk++ | 2025-12 | 研究阶段/条件可用 | 依赖 ROP 去同步 unwind，稳定性差 |
| 用户态 CET shadow stack | Win11 22H2+；Linux 6.6+ 硬件 | 条件生效 | 补丁点 `call/ret` 需修正影子栈 |
| Intel XFG | Win11 22H2+ | 对“地址不变的入口补丁”不直接生效 | 取决于调用点是否对目标做类型哈希校验 |
| ACG（`ProcessDynamicCodePolicy`） | Win10 1709+ | 使私有页不可执行 | 直接封死“私有 RX 落地”路线 |
| 24H2 内核 shadow stack | Win11 24H2 | 仅内核态 | 不影响用户态 threadless，但影响内核回调类利用 |
| ARM64 PAC/BTI | ARM64 Win10+ / Linux 6.x | 改变指令替换前提 | `call rel32` 不通用，需重做原语 |

结论：2026 年 Threadless 仍然“能用”，但默认假设要改成“目标没有 ACG、没有开启 CET、且调用栈检测不完整”。把 2023 年“改 ntdll 就隐身”的写法直接搬到 24H2 + 现代 EDR 上，属于过期结论。

### 与其他原语的组合边界

Threadless 常与 Module Stomping 组合：先把载荷写进一个合法加载的 DLL 的 `.text`（有模块背书），再把 ntdll 入口补丁指向它。这样“私有 RX 页”这个 IOC 消失，但引入了“模块 `.text` 被修改”的另一个 IOC——模块完整性校验（`NtQueryVirtualMemory` + 磁盘比对）能发现。

Caro-Kann 与 ThreadlessStompingKann 是同一思路的变体：用模块 stomping 承载 stub，用 threadless 触发。它们不改变“必须有线程调用被 hook 函数”这一前提，也不解决 CET 的 `call/ret` 配对问题。

## 攻击链与解题流程

### Step 1：确认目标是否允许“无线程”路径

**目的**：先排除 ACG、CIG、CET 等会让原语直接失效的配置，避免做完才发现跑不起来。

**命令**：

```powershell
# 查目标进程的缓解策略（需管理员/相应权限）
Get-Process -Id <pid> | Select-Object -ExpandProperty Mitigations
# 或使用 Process Hacker / System Informer 的 Mitigations 页
```

**失败分支**：`Get-Process` 的 `Mitigations` 在旧版 PowerShell 上为空。改用 `Get-ProcessMitigation -Id <pid>`，或直接读 `NtQueryInformationProcess(ProcessMitigationPolicy)`。

### Step 2：选目标导出并核对序言

**目的**：确认前 5 字节可覆盖、调用频率足够、恢复后不影响原逻辑。

**命令**：

```powershell
# 反汇编 ntdll 导出入口，确认前 5 字节边界
dumpbin /exports C:\Windows\System32\ntdll.dll | findstr /i "NtWaitForSingleObject NtTestAlert"
# 再用调试器看运行时的实际字节
```

**失败分支**：`dumpbin` 只给 RVA，不给字节。用 `cdb -c "u ntdll!NtWaitForSingleObject L3; q"` 或 Python 解析导出表后 `ctypes.string_at` 读取，确认没有跨指令的相对跳转。

### Step 3：写入 stub 并原子化补丁

**目的**：把 trampoline 放到目标可执行内存，并把入口改成 `call stub`。

**命令**：

```c
/* 只演示补丁构造，不含载荷；stub 需另行放置并确保可执行 */
uint8_t patch[5];
patch[0] = 0xE8;                       /* call rel32 */
int32_t rel = (int32_t)((uintptr_t)stub - ((uintptr_t)target + 5));
memcpy(patch + 1, &rel, sizeof(rel));
/* 写入前先 VirtualProtectEx 为 RWX，写入后恢复 RX；并发场景先挂起线程 */
```

**失败分支**：`VirtualProtectEx` 返回 `ERROR_ACCESS_DENIED`，说明目标受 PPL 保护或句柄权限不足。不要反复重试，改用有权限的注入点或放弃该原语。

### Step 4：等待触发并归还控制流

**目的**：让目标线程自然调用被 hook 的函数，stub 恢复原字节后跳回，载荷只做最小动作。

**命令**：

```asm
; stub 骨架：先保存参数寄存器，再恢复原字节，调用载荷，最后跳回
pop rax
sub rax, 5
push rax
push rcx
push rdx
push r8
push r9
push r10
push r11
sub rsp, 0x40
call payload
add rsp, 0x40
pop r11
pop r10
pop r9
pop r8
pop rdx
pop rcx
pop rax
jmp rax
```

**失败分支**：目标长时间不触发。换 `NtWaitForSingleObject` 等更高频导出，或改用 EPI；若目标单线程且无等待，threadless 不适用。

### Step 5：恢复与清理

**目的**：把入口字节还原，释放 stub 页，避免留下可检测的私有 RX 区。

**命令**：

```c
/* 恢复前确认没有线程停在入口 5 字节内；否则先挂起再写回 */
VirtualProtectEx(hProc, target, 5, PAGE_EXECUTE_READWRITE, &old);
WriteProcessMemory(hProc, target, original, 5, NULL);
VirtualProtectEx(hProc, target, 5, old, &old2);
```

**失败分支**：恢复后目标崩溃，通常是有线程正在执行入口。检查是否需要“永不恢复 + 接受 IOC”，或在恢复前 `NtSuspendThread` 全部线程并确认指令指针不在范围内。

## 常见变体与绕过

1. **CCob 原版**：hook `NtWaitForSingleObject`，trampoline 恢复原字节后跳回。适用面广，但私有 RX 页明显。
2. **EPI 变体**：改目标 DLL 的 `DllMain`，在线程 attach/detach 时触发。不依赖高频导出，但要求目标加载该 DLL 且有线程活动。
3. **ThreadlessInject-BOF**：把原语封装成 Sliver BOF，便于在 C2 里复用；检测面与原版一致。
4. **Module Stomping 组合**：stub 写进合法模块的 `.text`，消除“私有页”IOC，但引入模块完整性校验面。
5. **Caro-Kann / ThreadlessStompingKann**：模块 stomping + threadless 触发，适合有模块背书要求的场景；仍受 CET 与调用栈检测限制。
6. **硬件断点 hook**：用 `Dr0`–`Dr3` 在目标地址下执行断点，由调试异常处理器接管；不改代码页，但每线程独立且易被 `NtGetContextThread` 发现。
7. **Instrumentation Callback**：`NtSetInformationProcess(ProcessInstrumentationCallback)` 让线程从内核返回用户态时经过指定回调；不改 ntdll，但回调地址本身是私有页。
8. **VEH + Guard Page**：把目标页设为 `PAGE_GUARD`，异常分发到 VEH；实现简单，但异常频率高、易被 EDR 关联。
9. **APC 注入**：`QueueUserAPC` 让目标线程在可警报等待时执行；它不创建线程，但需要目标进入 alertable 状态，常被拿来与 threadless 对比。
10. **TLS 回调 / 延迟加载**：改 PE 的 TLS 回调指针，在进程/线程初始化时触发；需要目标重新加载模块或新线程，触发面窄。
11. **ARM64 替代**：`call rel32` 不适用，改用 `BL`/`BR` + 寄存器搬运；PAC/BTI 会校验跳转目标，原语需重做。

## 工具与脚本模板

1. **`ThreadlessInject`**：原版实现，读源码确认 stub 布局与恢复顺序。
2. **`ThreadlessInject-BOF`**：Sliver BOF 封装，适合对照 BOF 侧的参数与清理逻辑。
3. **`EPI`**：DllMain 入口劫持变体，观察“非导出入口”的触发条件。
4. **`Process Hacker` / `System Informer`**：看线程、模块、内存页属性，定位私有 RX。
5. **`x64dbg`**：在 `NtWaitForSingleObject` 入口下断，确认补丁与恢复时机。
6. **`dumpbin /exports`**：列出导出 RVA，配合 PE 解析算入口地址。
7. **`cdb`/WinDbg**：`u` 反汇编运行时入口，`!address` 看页属性与模块归属。
8. **ETW-TI 消费者**：按 Elastic 的方法订阅内核威胁事件，观察调用栈。
9. **`Frida`**：在用户态 hook `NtProtectVirtualMemory`/`WriteProcessMemory`，观察补丁行为。
10. **`Volatility3`**：`windows.malfind` 找私有可执行页，`windows.vadinfo` 看 VAD 归属。
11. **`vmmap`**：对比进程地址空间中模块映射与私有 RX 的分布。
12. **`API Monitor`**：记录 `VirtualProtectEx`、`WriteProcessMemory`、`NtSuspendThread` 的调用序列。

下面脚本只读扫描当前进程 ntdll 的导出入口，发现 `E8` 补丁即打印；不修改任何内存。

```python
#!/usr/bin/env python3
# 检测 threadless 入口补丁：只读扫描 ntdll 导出入口的前 5 字节
import ctypes
import struct
import sys

def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]

def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]

def export_names(base):
    """解析 PE 导出表，返回 [(name, rva), ...]；只处理 PE32+。"""
    image = ctypes.string_at(base, 0x1000)
    e_lfanew = u32(image, 0x3C)
    nt = ctypes.string_at(base + e_lfanew, 0x108)
    if u16(nt, 0) != 0x4550:  # "PE"
        raise RuntimeError("不是有效 PE")
    opt = 24
    magic = u16(nt, opt)
    dd = opt + (0x70 if magic == 0x20B else 0x60)
    exp_rva, exp_size = u32(nt, dd), u32(nt, dd + 4)
    if not exp_rva:
        return []
    exp = ctypes.string_at(base + exp_rva, 0x28)
    n_names = u32(exp, 0x18)
    funcs, names, ords = u32(exp, 0x1C), u32(exp, 0x20), u32(exp, 0x24)
    out = []
    for i in range(n_names):
        name_rva = u32(ctypes.string_at(base + names + i * 4, 4), 0)
        name = ctypes.string_at(base + name_rva).decode("ascii", "replace")
        ordinal = u16(ctypes.string_at(base + ords + i * 2, 2), 0)
        func_rva = u32(ctypes.string_at(base + funcs + ordinal * 4, 4), 0)
        if func_rva:
            out.append((name, func_rva))
    return out

def main():
    if not sys.platform == "win32":
        print("此脚本仅在 Windows 上运行")
        return
    k32 = ctypes.windll.kernel32
    k32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
    k32.GetModuleHandleW.restype = ctypes.c_void_p
    base = k32.GetModuleHandleW("ntdll.dll")
    if not base:
        print("无法获取 ntdll 基址")
        return
    hits = 0
    for name, rva in export_names(base):
        addr = base + rva
        raw = ctypes.string_at(addr, 5)
        if raw[0] == 0xE8:  # call rel32：入口被改写
            rel = struct.unpack_from("<i", raw, 1)[0]
            dst = addr + 5 + rel
            print("疑似补丁: %-32s entry=%#x -> %#x" % (name, addr, dst))
            hits += 1
    print("扫描完成，命中 %d 个入口" % hits)
    if hits == 0:
        print("未发现 E8 入口；仍需检查非导出回调与私有 RX 页")

if __name__ == "__main__":
    main()
```

运行方式：`python check_ntdll.py`。脚本只读内存，不调用 `VirtualProtect`，不会触发目标的行为告警。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 补丁写入后目标立刻崩溃 | 5 字节跨越指令边界，线程执行到半条指令 | 反汇编入口确认指令长度，或挂起全部线程再写 |
| 载荷执行了但原函数不再工作 | stub 未恢复原始字节，或恢复到了错误地址 | 检查 `pop rax; sub rax,5` 是否得到真实函数基址 |
| 恢复原字节后崩溃 | 有线程正停在入口 5 字节内 | 恢复前 `NtSuspendThread` 并检查 `RIP` 范围 |
| 目标一直不触发 | 选的低频导出没有被调用 | 换 `NtWaitForSingleObject`，或改用 EPI |
| 出现 `#CP` | CET 影子栈与补丁 `call/ret` 不匹配 | 检查是否启用用户态 shadow stack，必要时修正影子栈 |
| `VirtualProtectEx` 失败 | 目标受 PPL/ACG 保护或权限不足 | 查进程缓解策略与句柄权限，不要盲目重试 |
| 私有页被 EDR 标记 | stub/载荷未背书，调用栈落在私有 RX | 用 ETW-TI 调用栈复现，或改模块 stomping |
| 载荷长期占用线程导致卡死 | 载荷没有快速返回 | 让载荷只创建新线程/排队工作，立即 `jmp rax` |

## 进阶方向

- 线程池归因：见 [pwn-poolparty-injection.md](pwn-poolparty-injection.md)，worker 线程启动地址合法但回调在私有页，检测思路与 threadless 相通。
- 执行后擦除：见 [pwn-self-destruct.md](pwn-self-destruct.md)，stub 页释放与入口恢复的时序会互相影响。
- 环境指纹：见 [pwn-sandbox-fingerprint.md](pwn-sandbox-fingerprint.md)，沙箱可能 hook `VirtualProtectEx` 或加速触发。
- 调用栈伪造：BeaconGate（2025-06）与 Moonwalk++（2025-12）代表两个方向，前者代理调用，后者去同步 unwind。
- 硬件辅助：CET 的 `incsspq`/`rstorssp`、XFG 的调用点哈希、ARM64 的 PAC/BTI，决定原语能否跨架构复用。

## 参考来源

1. [CCob/ThreadlessInject](https://github.com/CCob/ThreadlessInject)（访问于 2026-12-14）
2. [Threadless Ops - Avantguard](https://avantguard.io/en/blog/threadless-ops)（访问于 2026-12-14）
3. [Elastic - Doubling down on ETW call stacks](https://www.elastic.co/security-labs/threat-command/doubling-down-etw-callstacks)（访问于 2026-12-14）
4. [BeaconGate - call stack spoofing](https://www.cobaltstrike.com/blog/instrumenting-beacon-with-beacongate-for-call-stack-spoofing)（访问于 2026-12-14）
5. [Moonwalk++](https://klezvirus.github.io/posts/Moonwalk-plus-plus/)（访问于 2026-12-14）
6. [Kudaes/EPI](https://github.com/Kudaes/EPI)（访问于 2026-12-14）
7. [ThreadlessInject-BOF](https://github.com/iilegacyyii/ThreadlessInject-BOF)（访问于 2026-12-14）
8. [Control Flow Guard - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard)（访问于 2026-12-14）
