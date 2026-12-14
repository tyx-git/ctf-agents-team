---
title: "CTF Pwn - Sleepmask 与 BeaconGate"
categories: ["pwn"]
topics:
  - "Sleepmask 的工作区与四阶段生命周期"
  - "BeaconGate 的受支持 API 集合与代理转发"
  - "门表、原型族与 CFG/XFG 约束"
  - "conceal gadget 与调用栈伪装"
  - "mask 链与 Malleable C2 配置取证"
signals:
  - "可执行区两次快照内容不同，但权限从未从 RX 翻到 RW"
  - "调用栈全部落在合法模块内，但调用点不是真正的 API 入口"
  - "进程里存在成片的函数指针表，目标集中在同几段小代码"
  - "某 ntdll 函数被频繁经过，参数与用户态调用点对不上"
  - "睡眠期存在一块 RW 工作区，尺寸与主模块区段匹配"
  - "回调同时承担加密与 API 转发两件事"
  - "调用了不常见的 API（如 VirtualAllocExNuma）作为隐藏返回地址的落点"
  - "配置段里出现 sleep mask 与 beacon_gate 相关开关"
load_when: "样本或题目出现睡眠期加密但无权限翻转、调用栈异常干净、或存在函数指针门表时，需要判断 sleepmask/BeaconGate 路线与取证方法时加载本文"
---
# CTF Pwn - Sleepmask 与 BeaconGate
> **适用版本**：Cobalt Strike 4.10–4.12（BeaconGate 自 4.10 起）、Windows 10 22H2 与 11 23H2–24H2、x64 与 ARM64
> **最后更新**：2026-12-14
> **覆盖**：sleep mask 的工作区与阶段划分、BeaconGate 的代理机制与受支持集合、门表在 CFG/XFG/CET 下的实现约束，以及检测与还原路径
> **参考**：CS 4.10 BeaconGate 发布说明、Sleep Mask Kit 文档、Moonwalk++（2025-12）、Elastic 调用栈归因
> **边界**：基础休眠混淆（加密 + 权限翻转 + 栈清理）见 `pwn-sleep-obfuscation-current.md`；镜像 slack 空间里的执行见 `pwn-module-stomping-family.md`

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

- **可执行区两次快照内容不同，但权限从未从 RX 翻到 RW** → 写入发生在**另一块工作区**，不是原页 → 优先找 RW 私有区与加密块的配对关系。
- **调用栈全部落在合法模块内，但调用点不是真正的 API 入口** → 调用栈伪装或门转发 → 逐帧核对返回地址是否紧跟在对应对 API 的 `call` 之后。
- **进程里存在成片函数指针表，目标集中在同几段小代码** → 候选门表 → 统计表项数量、目标去重后的数量与目标地址区间。
- **某 ntdll 函数被频繁经过，参数与用户态调用点对不上** → 代理层转发 → 在该函数入口下只读断点，看调用者的栈帧归属。
- **睡眠期存在 RW 工作区，尺寸与主模块区段匹配** → mask 的 work buffer → 记录其分配时机（应在第一次 sleep 之前）。
- **同一个回调既做加密又做 API 转发** → CS 4.10 之后的新版 sleep mask → 单独看"加密"会漏掉"代理"这条主线。
- **调用了不常见的 API 作为隐藏返回地址的落点**（`VirtualAllocExNuma`、`NtMapViewOfSection`）→ conceal gadget → 校验栈上是否有与之匹配的参数帧。
- **配置段出现 `sleep_mask`/`beacon_gate` 一类开关字符串** → profile 层证据 → 结合运行时行为确认是否真的启用。
- **同一进程在不同时刻调用路径不同** → 门是运行时开关 → 静态判定会误判，必须做双时刻对比。
- **CET/XFG 环境下目标进程出现控制保护异常** → 门或伪装栈与硬件缓解冲突 → 记录异常码，判断是 `ret` 失配还是原型哈希不匹配。

## 核心知识点

### Sleepmask 的职责与工作区

- **两个职责**：睡眠期对主模块内存做混淆（加密 + 释放/降权），以及**代理**此后发生的 WinAPI 调用。4.10 之前只有前者，4.10 起后者成为默认能力的一半。
- **工作区**：mask 需要一块独立的可写缓冲来存放密文或转发参数，通常是堆分配。因此"原页从未变成 RW"与"存在一块 RW 工作区"是同时出现的两个特征。
- **四阶段**：init（注册门表与工作区）→ pre-sleep（加密、改权限）→ sleep（真正挂起）→ post-sleep（解密、恢复）。每次"经门"的调用发生在 sleep 之外的任意时刻。
- **与基础休眠混淆的差异**：基础方案是"在自己线程的栈上挂 ROP 链"；mask 方案是"由 mask 代码统一管理内存与调用转发"，栈上不会出现明显的伪造链。
- **代价**：每次经门多一次间接跳转；工作区本身是一块必须可写的新内存，等于用"一块可疑 RW"换掉了"一次可疑的权限翻转"。

### BeaconGate：把 API 调用引到代理层

- **动机**：Beacon 调用 WinAPI 时，调用栈上会出现来自未备份内存的返回地址，这是内存扫描与调用栈归因的主要抓手。BeaconGate 把这个返回地址挪到 mask 自己的合法栈上。
- **机制**：Beacon 在调用**受支持 API** 之前先检查 BeaconGate 是否启用；启用则把调用交给 sleep mask 的代理函数，由代理在自己的栈上完成真正的调用，再把结果回传。
- **受支持集合**：只覆盖 CS 认为会被安全产品关注的 API，集合外调用仍走原生路径。这意味着"没有门表项"不代表"没有 BeaconGate"。
- **开关**：4.10 起 profile 里有 `stage.beacon_gate` 控制是否把门编进去；运行时另有 `beacon_gate` 命令与对应 aggressor 脚本可以开关，所以同一样本的行为会随时间变化。
- **副作用**：代理层要在自己的栈帧里保存调用参数与原返回地址，这块"参数搬运"代码是静态可识别的——门表 + 搬运逻辑的组合比调用栈本身更显眼。

### 门表与原型族：为什么"一个通用 thunk"不够

- **CFG**（8.1+）：间接调用目标必须在 CFG bitmap 里。如果门表放在动态分配的内存里，thunk 必须先 `SetProcessValidCallTargets` 注册，否则一调用就崩。
- **XFG**（Win11 22H2+）：在 CFG 基础上再校验调用点的**原型哈希**，同一个 thunk 只能服务一个原型族。参数个数或类型不同的 API 必须分派到不同的 thunk。
- **实现后果**：真实门表是按"原型族"分组的**多张表**，表项目标地址不会全部相同，但会集中在少数几段代码里。
- **检测视角**：把"调用点原型"与"thunk 目标原型"比对，是一类很稳的判据；单纯统计"指针表"会误报大量正常的跳转表/虚表。
- **ARM64 差异**：BTI/PAC 下间接跳转要求目标以 `bti c` 开头或地址经 `aut*` 签名，门 thunk 必须自带 landing pad，形态与 x64 不同。

### conceal gadget 与调用栈伪装

- **思路**：让返回地址指向一个"看起来合理"的地址——例如某个已知 API 内部、`call` 之后的那条指令，使栈回溯看起来像是该 API 正在被调用。
- **Moonwalk++（2025-12）** 的做法：用 `VirtualAllocEx` 的一系列内部地址作为 conceal gadget，绕开 Eclipse 对"返回地址必须落在已知 API 调用点"的校验；较新的实现偏好 `VirtualAllocExNuma` 一类调用点，因为它的检查覆盖更弱。
- **不只伪造返回地址**：栈上还要有与该调用点匹配的参数与帧布局，否则启发式一比对就露。这也是为什么 gadget 需要"确实可被调用"而不只是一个地址。
- **CET 影子栈**：`ret` 时比对影子栈与真实栈，不一致直接触发控制保护异常。所以现代实现偏向 `jmp`/`call` 型 gadget、或干脆走"纯代理"（BeaconGate）而不伪造栈。
- **检测**：调用栈归因（Elastic 2025）看的是"这个返回地址是否真的在被执行"，而不是"它看起来像不像"。把"看起来合理"做到极致也会被这一层识破。

### mask 链与配置

- **链式 mask**：多个 mask 串联，一个负责加密、一个负责代理、一个负责栈处理，各自只做一件事；链的顺序决定可见窗口的叠加方式。
- **配置是富矿**：profile 里的 `sleep_mask`、`stage.transform-obfuscate`、`stage.beacon_gate` 等字段会以字符串或编译后的开关形式残留；配置段往往比运行时更容易拿到。
- **运行时开关**：`beacon_gate` 命令可即时启停，因此"同一进程前后行为不同"是正常现象，不能用单次快照下结论。
- **CTF 视角**：出题人若要求"绕过某检测"，通常把配置与门表一起给出；先读配置定策略，再谈 gadget 选择，比直接逆代码快得多。
- **版本对齐**：4.10 是分水岭——4.10 前的 mask 只管加密，逆出来的逻辑不能直接套到 4.10+ 的样本上。

### 时效性：当前版本窗口与失效分层

- **Sleep Mask Kit**：CS 4.x 长期提供，4.10（2024-07）重写以支持 BeaconGate；文档明确默认 mask 会在睡眠期混淆 Beacon 内存并处理"走 BeaconGate 的代理 WinAPI"。当前状态：**主路径**。
- **BeaconGate**：4.10 引入并在 4.11/4.12 继续完善；运行时命令与 profile 开关并存。当前**可用**，但受限于"受支持 API 集合"，集合外调用仍是原路径。
- **CFG**：8.1+ 默认对系统进程开启，用户进程可选；门表在动态内存时必须注册。当前**条件可用**，被 `SetProcessValidCallTargets` 解决。
- **XFG**：Win11 22H2+ 对部分二进制启用，校验原型哈希。当前**条件绕过**，必须按原型族分派——"一套通用 thunk 打天下"已不可行。
- **CET 影子栈**：Win10 20H1+ 提供，Win11 依硬件与进程策略启用。当前**使 ROP 型栈伪装失效**，推动实现转向纯代理。
- **Eclipse 类调用点校验**：Moonwalk++（2025-12-15 发布）针对其 gadget 白名单做了绕过，说明这类校验仍在军备竞赛中。当前状态：**军备竞赛**，静态 gadget 白名单一被公开就贬值。
- **检测侧 2025**：调用栈归因 + 门表/搬运逻辑识别 + 双时刻差分。当前结论：单纯"栈看起来合法"已不足，必须同时解决"调用点真实性"与"行为一致性"。

## 攻击链与解题流程

### Step 1：确认 mask 是否存在及其工作区

**目的**：区分"基础休眠混淆"与"mask 方案"，两者的取证入口完全不同。

**命令**：

```text
!address -summary                     # 私有 RW 与私有 RX 的分布
!address -f:MEM_PRIVATE -f:PAGE_READWRITE
```

```powershell
pe-sieve64.exe /pid <pid> /obfus 3 /dmode 3 /json /out scan.json
```

**失败分支**：PE-sieve 报"加密区"但找不到对应工作区 → 工作区可能已被释放（pre-sleep 分配、post-sleep 释放），改用 ETW 记录 `NtAllocateVirtualMemory` 的时间点。

### Step 2：定位门表与受支持 API 集合

**目的**：拿到候选表项，判断它是不是真的门，而不是普通跳转表。

**命令**：

```text
dq <table> L?0x40                    # 看表项目标是否集中在少数几段代码
!vprot <target>                      # 目标是否在可执行页、是否在模块内
```

```python
# 只读扫描：找"指针密集且目标去重后很少"的区域
import ctypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
# 见下方 gate_triage.py，此处只列判定口径：
#   表项 >= 8 且 distinct(target) <= 32 且 target 全在可执行页 → 候选门表
```

**失败分支**：表项目标分散在大量模块 → 是导入表/虚表/IAT 一类的正常结构；若目标全在堆上，说明 thunk 由运行时生成，需配合 `VirtualAlloc` 事件定位。

### Step 3：判定代理转发路径与原型族

**目的**：确认"谁在替谁调用"，并记录每个门对应的原型族，这是判断能否在 CET/XFG 下成立的关键。

**命令**：

```text
bp ntdll!NtAllocateVirtualMemory "kc 8; g"
!thread <addr> 1f                    # 看真实调用者是不是 mask 的栈帧
```

```text
# 用内存窗口对比：正常调用点 vs 代理调用点的栈形状
```

**失败分支**：断点从未命中 → 该 API 不在受支持集合内，换集合内的常见项（内存分配、线程创建、文件写入）复测；若所有 API 都直连，说明 BeaconGate 未启用。

### Step 4：睡眠期还原主模块内容

**目的**：拿到明文镜像，确认加密边界与工作区的对应关系，避免把"工作区里的密文"当成 payload。

**命令**：

```python
# 只读：按工作区长度读取，离线解密；不写目标进程
import ctypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
h = k32.OpenProcess(0x0410, False, PID)
buf = ctypes.create_string_buffer(LEN)
got = ctypes.c_size_t(0)
k32.ReadProcessMemory(h, ctypes.c_void_p(BASE), buf, LEN, ctypes.byref(got))
open("work.bin", "wb").write(buf.raw[: got.value])
```

**失败分支**：解密后头部无有效魔数 → 密钥不在样本里（可能被 mask 运行时派生），需要在 post-sleep 瞬间 dump 明文再反推密钥。

### Step 5：验证检测面

**目的**：给出"能否被检出"的客观结论：调用点真实性、门表可枚举性、行为一致性三条各自过不过。

**命令**：

```powershell
# 双时刻差分：同进程两次采样，比较可执行区与调用路径
1..2 | ForEach-Object {
  pe-sieve64.exe /pid <pid> /shellc /obfus 3 /json /out ("s$_.json")
  Start-Sleep -Seconds 3
}
```

**失败分支**：两次扫描结果一致 → 要么没进过睡眠期，要么门与加密都未启用；此时先确认样本的 sleep 配置，再谈检测结论。

## 常见变体与绕过

- **纯加密 mask（4.10 前）**：只做睡眠期混淆，不碰调用栈；失效条件：栈上返回地址仍暴露、翻权限动作留 ETW。
- **mask + BeaconGate 代理（4.10+）**：加密与代理打包，栈由 mask 自己管；失效条件：受支持集合外的调用仍走原路径，形成行为不一致。
- **链式 mask**：多段串联，各管一件事；失效条件：链上任意一段被 hook 就能看到中间明文。
- **调用栈伪装（ThreadStackSpoofer 式）**：把栈顶返回地址换成合法模块地址；失效条件：CET 影子栈、调用栈归因。
- **conceal gadget（Moonwalk++ 式）**：返回地址指向已知 API 内部地址以通过白名单校验；失效条件：gadget 被公开后进入检测规则，或调用点真实性校验升级。
- **自建代理层**：不依赖 CS，自己实现门表 + 原型分派；失效条件：搬运代码模式明显，且需自行处理 CFG 注册。
- **借合法回调承载代理**：把转发逻辑挂在 `EnumWindows`/计时器回调上；失效条件：回调注册本身是可观测事件。
- **`NtContinue` 型"无形门"**：直接恢复寄存器，不产生可回溯的返回地址；失效条件：`NtContinue` 的 ETW 事件，以及恢复后的 `RIP` 落在非常规区间。
- **静默期零调用**：把网络与文件操作全部推迟到唤醒后，减少经门次数；失效条件：睡眠期无行为本身与"活跃信标"的统计模型冲突。
- **门表放 RX 页并用哈希索引**：对抗线性枚举；失效条件：哈希索引代码本身是特征，且表项目标仍集中。

## 工具与脚本模板

1. **WinDbg**：`!address`、`!vprot`、`!thread <addr> 1f`、`dq`，配合条件断点看真实调用者。
2. **System Informer / Process Hacker**：内存页签看 RW 工作区，线程页签看起始地址。
3. **PE-sieve**：`/obfus 3` 找睡眠期加密区，`/shellc` 找非镜像可执行区。
4. **hollows_hunter**：`/obfus` 对全进程做同类扫描，适合批量对比。
5. **Moneta**：区域/线程/私有 RX 三视角，用于确认"工作区不是模块"。
6. **Frida**：hook ntdll 侧 API，打印 `Thread.backtrace()` 判断真实调用者。
7. **ETW-TI**：订阅 `NtProtectVirtualMemory`/`NtAllocateVirtualMemory`，记录工作区分配时机。
8. **API Monitor**：无需符号也能看代理调用的参数搬运是否异常。
9. **x64dbg**：条件断点脚本，按"返回地址是否在模块内"过滤。
10. **Volatility3**：`windows.malfind`、`windows.vadinfo`、`windows.callbacks`（离线镜像）。
11. **配置提取**：对 profile 做字符串与结构体差分，定位 `sleep_mask`/`beacon_gate` 开关。
12. **自写 `gate_triage.py`**：只读枚举指针密集区，输出候选门表。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate_triage.py —— 只读扫描目标进程，找"指针密集且目标集中"的候选门表

用法:
    python gate_triage.py <pid> [每区读取上限字节]
说明:
    只用 OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ) + VirtualQueryEx
    + ReadProcessMemory；不写内存、不挂调试器。门表只是候选，需人工复核。
"""
import ctypes
import struct
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", ctypes.c_ulong), ("RegionSize", ctypes.c_size_t),
                ("State", ctypes.c_ulong), ("Protect", ctypes.c_ulong),
                ("Type", ctypes.c_ulong)]


MEM_COMMIT = 0x1000
READABLE = {0x02, 0x04, 0x20, 0x40, 0x80}


def is_ptr(value: int) -> bool:
    """x64 用户态规范地址的粗筛。"""
    return 0x10000 < value < 0x7FFFFFFFFFFF and value % 8 == 0


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    pid = int(sys.argv[1])
    cap = int(sys.argv[2]) if len(sys.argv) > 2 else 0x40000
    h = k32.OpenProcess(0x0410, False, pid)
    if not h:
        print("OpenProcess 失败:", ctypes.get_last_error())
        return 1

    mbi = MBI()
    addr = 0
    found = 0
    while k32.VirtualQueryEx(h, ctypes.c_void_p(addr),
                             ctypes.byref(mbi), ctypes.sizeof(mbi)):
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        prot = mbi.Protect & 0xFF
        # 只看可读、非常驻镜像的私有区：门表通常在堆或私有提交区
        if (mbi.State == MEM_COMMIT and prot in READABLE
                and mbi.Type == 0x20000 and size >= 0x1000):
            take = min(size, cap)
            buf = ctypes.create_string_buffer(take)
            got = ctypes.c_size_t(0)
            k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, take,
                                  ctypes.byref(got))
            raw = buf.raw[: got.value]
            ptrs = [v for (v,) in struct.iter_unpack("<Q", raw[: len(raw) // 8 * 8])
                    if is_ptr(v)]
            if len(ptrs) >= 8:
                distinct = len(set(ptrs))
                density = len(ptrs) / max(len(raw) // 8, 1)
                if distinct <= 32 and density > 0.05:
                    found += 1
                    print(f"[候选] {base:#x} size={size:#x} prot=0x{mbi.Protect:x} "
                          f"表项={len(ptrs)} 去重={distinct} 密度={density:.2f}")
                    for t in sorted(set(ptrs))[:8]:
                        print(f"        -> {t:#x}")
        addr = base + size
        if addr <= 0:
            break
    print(f"共 {found} 个候选区；仅作线索，需核对目标是否为可执行页与原型是否一致")
    k32.CloseHandle(h)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 没看到 RWX 就断言"没有 mask" | mask 用独立工作区承载密文，原页可能从未变 RW | 找尺寸匹配的私有 RW 区，并核对分配时机 |
| 把工作区里的密文当 payload 逆了半天 | 密文是加密后的副本，明文只存在于短暂窗口 | 在 post-sleep 瞬间 dump，或先确定密钥再解 |
| 调用栈干净就判定"无异常" | 栈由代理层构造，伪造痕迹不在栈上 | 核对每个返回地址是否真的紧跟对应 API 的 `call` |
| 拿 4.10 前的 mask 逻辑套 4.10+ 样本 | 4.10 重写后 mask 同时承担门代理 | 先看 profile 与版本，再决定分析路线 |
| 只断受支持集合内的 API 却一直不命中 | 该 API 不在集合里，或 BeaconGate 未启用 | 换内存分配/线程创建类 API 复测，并确认门开关 |
| 门表目标全相同就认为"一个 thunk 通吃" | XFG 下必须按原型族分派，目标必然分组 | 比对调用点原型哈希与目标原型是否一致 |
| CET 进程里栈伪装一执行就崩 | `ret` 与影子栈不匹配 | 记录异常码；改 `jmp`/`call` 型 gadget 或纯代理 |
| 两次快照一致却说"检测不到" | 样本在采样间隔内没睡觉，门也没被用过 | 对齐 sleep 配置与采样周期，或 hook 关键 API 触发 |

## 进阶方向

- 基础休眠混淆的加密与权限翻转细节：`pwn-sleep-obfuscation-current.md`。
- 借镜像 slack 空间执行的近亲手法：`pwn-module-stomping-family.md`。
- 影子栈与 CFG 对门表/栈伪装的长期约束：`pwn-cet-shadow-stack.md`、`pwn-windows-cfg-bypass.md`。
- ARM64 上 PAC/BTI 对门 thunk 的落地要求：`pwn-arm64-pac-mte.md`。
- 值得动手的实验：在开/关 XFG 的两台 Win11 上跑同一份门表，对比失败返回值与事件日志差异，把"原型族分派"这件事量化。

## 参考来源

- https://www.cobaltstrike.com/blog/cobalt-strike-410-through-the-beacongate —— 4.10 引入 BeaconGate 的设计动机与门的工作方式（访问于 2026-12-14）。
- https://www.cobaltstrike.com/blog/instrumenting-beacon-with-beacongate-for-call-stack-spoofing —— Beacon 调用受支持 API 前如何检查门开关并交由 sleep mask 代理（访问于 2026-12-14）。
- https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/artifacts-antivirus_sleep-mask-kit.htm —— 默认 sleep mask 的职责：睡眠期混淆内存并处理经门的代理 WinAPI（访问于 2026-12-14）。
- https://download.cobaltstrike.com/releasenotes.txt —— "Overhauled Sleepmask to support BeaconGate"、`stage.beacon_gate` 与运行时 `beacon_gate` 命令（访问于 2026-12-14）。
- https://klezvirus.github.io/posts/Moonwalk-plus-plus/ —— 用 conceal gadget 绕过调用点白名单校验的公开分析与失败面（访问于 2026-12-14）。
- https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware —— 调用栈归因，解释"栈看起来合法"为何不再足够（访问于 2026-12-14）。
- https://whiteknightlabs.com/2025/05/19/harnessing-the-power-of-cobalt-strike-profiles-for-edr-evasion-part-2/ —— profile 层开关与配置取证的实践（访问于 2026-12-14）。
- https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-setprocessvalidcalltargets —— 动态内存里的门 thunk 如何注册为合法调用目标（访问于 2026-12-14）。
- https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy —— 影子栈与 CFG 的进程级策略入口（访问于 2026-12-14）。
