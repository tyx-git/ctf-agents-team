---
title: "CTF Pwn - 内存扫描规避（分片/自改/休眠）"
categories: ["pwn"]
topics:
  - "内存扫描器的工作模型与代价"
  - "分片存储与运行时拼装"
  - "自修改代码与双视图别名写入"
  - "休眠规避与唤醒扫描"
  - "调用栈伪造与线程起始地址"
signals:
  - "进程里存在多段大小相近、内容高熵的 RW 私有区域"
  - "同一 Section 出现两个视图，一个 RW 一个 RX，后备指向同一对象"
  - "线程在长时间 NtDelayExecution 后被唤醒并立即跳转到新页"
  - "RX 页内容在两次扫描之间发生变化（自修改）"
  - "PE-sieve 报告 patched/replaced 但 implanted_shc 为空"
  - "堆块在解密并被复制走后立刻被清零，区域熵值骤降"
  - "线程起始地址落在任何模块范围之外"
load_when: "载荷在目标进程内存里被扫描器标记、需要判断该用分片、自修改还是休眠来降低特征，以及评估各方案的真实成本时加载"
---

# CTF Pwn - 内存扫描规避（分片/自改/休眠）

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2（PE-sieve 0.3.x、Moneta 0.9.x 的检测逻辑）；Linux 3.x 至 6.x；x86/x64 为主，ARM64 的指令缓存语义不同
> **最后更新**：2026-12-13
> **覆盖**：扫描器的遍历与代价模型、分片拼装、自修改与双视图别名、休眠与唤醒扫描、调用栈与线程起始地址、PE-sieve/Moneta 的判定字段
> **参考**：hasherezade 的 pe-sieve/moneta 文档与源码、Microsoft Learn 的 `NtQueryInformationThread`/`MEMORY_BASIC_INFORMATION`、Sysmon 事件定义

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

先要分清自己被哪一类检测抓到：是静态字节签名（YARA/特征码）、是结构异常（私有 RX、无文件后备、PE 头出现在堆里）、还是行为关联（改权限 + 远跳转 + 线程起始地址异常）。三类检测的规避成本差一个数量级，选错方向的典型表现是"改了三天，扫描器还是报同一行"。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 命中项是字节还是区域 | 字节命中说明常量/明文没处理；区域命中说明结构可疑 | 看报告里的 `matched` 是规则名还是区域属性 |
| `implanted_shc` 命中 | 扫描器按 shellcode 特征匹配到了内容 | 处理常量与循环结构，见 `pwn-shellcode-peb-walk` |
| `implanted_pe` 命中 | 私有区域里有完整 PE 头 | 改为反射加载或去掉 `MZ`/`PE` 头 |
| `patched` / `replaced` 命中 | 模块页与磁盘不一致（踩踏/热补丁） | 恢复原字节或改用非模块页 |
| `private_rx` 命中 | 私有可执行区域 | 双视图别名或复用模块页 |
| 线程起始地址 | `ThreadQuerySetWin32StartAddress` 不在模块内 | 伪造起始地址或改用回调执行 |
| 页属性变化频率 | 反复 RW↔RX 会被关联规则盯上 | 减少切换次数，或走别名写入 |
| 扫描时间点 | 扫描发生在 `PROTECTVM` 之后还是随机采样 | 决定"拼装后立刻执行"是否可行 |
| 载荷驻留时长 | 明文在内存里存在几毫秒还是几秒 | 驻留越短，分片方案越有意义 |
| 是否被重复扫描 | 同一进程被扫多次说明已进队列 | 单次规避不够，需要结构性改造 |

这里有一条必须先接受的事实：如果扫描器在载荷**正在执行**的那一刻扫描，任何用户态方案都躲不掉——代码必须在内存里、必须是可执行的。所有规避手段争取的都是"不在那个时间窗内被扫到"或"被扫到时内容不构成特征"，前者靠时间，后者靠结构。把这条想清楚，就不会去追求"完全不可检测"这种不存在的目标。

## 核心知识点

### 扫描器的工作模型与代价

用户态扫描器的骨架只有四步：`VirtualQuery` 遍历地址空间 → 按 `State`/`Type`/`Protect` 过滤 → `ReadProcessMemory` 读区域内容 → 对内容做签名匹配与结构解析。PE-sieve 与 Moneta 都是这个模型，差别在过滤条件与匹配规则。

代价主要花在第三步。以 64KB 为块读取一个 200MB 的进程需要约 3200 次 `ReadProcessMemory`，每次涉及一次内核态切换与页表遍历，实测在几十到几百毫秒量级；如果按 4KB 读，次数乘 16。这个代价解释了为什么扫描器必须**先过滤再读**：把所有 `MEM_COMMIT` 区域都读一遍在工程上不可接受。

过滤条件直接决定了哪些区域会被读：

| 过滤维度 | 典型取值 | 后果 |
| --- | --- | --- |
| `State` | 只要 `MEM_COMMIT`(0x1000) | 跳过保留区，覆盖绝大多数载荷 |
| `Protect` | `PAGE_EXECUTE*` 或含 `WRITE` | 只读数据区被略过 |
| `Type` | `MEM_PRIVATE` 优先，`MEM_IMAGE` 走比对 | 私有 RX 最高优先级 |
| 后备文件 | `QueryVirtualMemory(MemoryMappedFilenameInformation)` 为空 | 无文件名映射提高优先级 |
| 区域大小 | 跳过超大与超小区域 | 规避者可以把载荷切成"刚好被跳过"的尺寸 |

最后一行是分片思路的来源之一：如果扫描器跳过小于 4KB 或大于 64MB 的区域，那么把载荷切成若干"不合规尺寸"的块确实能降低被读到的概率——但这依赖具体实现的阈值，换个扫描器就失效，属于"针对工具"而不是"针对模型"的规避。

### 分片存储与运行时拼装

分片的做法是把载荷切成 N 段，分别放在不同的分配里，每段单独看都不构成任何特征（高熵、无结构、无字符串），执行前再复制到一块连续内存里拼起来。

```text
[shard0: 16B] [shard1: 16B] [shard2: 16B] [shard3: 16B]   <- 分散在不同 VirtualAlloc
                 |
                 +-- 运行时 memcpy 到一块 RW 区，再整体改 RX，跳过去
```

它解决的问题是"静态驻留"：在拼装之前，内存里不存在完整载荷，基于完整特征的匹配（比如"PEB 遍历 + API 哈希 + 下载执行"三段式签名）不会命中。它不解决的问题是"拼装之后"：一旦复制到连续缓冲区，那段内存与直接注入没有区别，`private_rx` 与 `implanted_shc` 照样命中。

所以分片的收益完全取决于"拼装窗口"相对于"扫描时机"的比例。若扫描是随机采样、每 30 秒一次，而载荷拼装后 20 毫秒就完成使命并自毁，被扫到的概率约 0.07%，方案有效；若扫描由 `PROTECTVM` 事件触发（这是 EDR 的常见做法），那么拼装紧接着改权限正好落在触发点上，收益接近零。

成本方面，分片要额外付出三样东西：一是复制循环本身（从 N 个区域读到 1 个区域）是一个高度可识别的行为模式；二是每个分片都需要一次分配与一次写入，扩大了"分配 → 写入"行为链的计数；三是分片的边界若与页边界对齐，会在内存里留下 N 个大小相同的 RW 区域，这本身就是一个统计特征。

### 自修改代码与解密回写

自修改的思路是让代码在内存里只有一小段明文：执行完一段就解密下一段，用完再加密回去。这样任何时刻的静态快照都只有局部明文，整段特征永远拼不出来。

实现上有两个硬约束。第一是 W^X：RX 页不可写，写入前必须改权限，而改权限是内核可见事件。第二是指令缓存一致性：x86/x64 上硬件保证 I-cache 与 D-cache 一致，写完直接执行通常能跑；ARM64 上必须调 `FlushInstructionCache`（内部是 `IC IVAU`），否则可能执行到旧指令。

```c
// 单段解密 -> 执行 -> 回写加密 的最小骨架（伪代码）
for (int i = 0; i < seg_count; ++i) {
    protect(seg[i].addr, seg[i].len, RW);       // 每次都是一次 PROTECTVM
    xor_crypt(seg[i].addr, seg[i].len, seg[i].key);
    flush_instruction_cache(seg[i].addr, seg[i].len);
    protect(seg[i].addr, seg[i].len, RX);
    ((void (*)(void))seg[i].addr)();
    protect(seg[i].addr, seg[i].len, RW);       // 用完立刻抹掉
    memset(seg[i].addr, 0, seg[i].len);
    protect(seg[i].addr, seg[i].len, RX);
}
```

这段代码在功能上成立，在检测上是灾难：每次段切换产生两次 `PROTECTVM`，一个 8 段的载荷就是 16 次改权限，且改的都是同一批地址、间隔毫秒级。多数 EDR 对这种"同地址高频保护切换"有专门规则。

更好的变体是**双视图别名写入**：把同一份 section 映射两次，一个视图是 `PAGE_READWRITE`，另一个是 `PAGE_EXECUTE_READ`。写入走 RW 视图，执行走 RX 视图，物理页是同一份，因此完全不需要改权限。代价是：两个视图指向同一个后备对象，用 `QueryVirtualMemory(MemoryMappedFilenameInformation)` 能看到两个地址对应同一个名字，或者两个无名映射的 `AllocationBase` 不同但内容同步——这是一个结构性特征，比 `PROTECTVM` 更难解释，但也更难被通用规则命中。

### 休眠规避与其反制

休眠规避的前提是"扫描发生在固定时间点"：载荷先睡 60 秒，等自动沙箱与启动扫描都结束再干活。它在 2015 年前后有效，现在基本只对最朴素的沙箱有效。

反制手段已经很成熟：一是**跳过休眠**，沙箱与部分 EDR 会 hook `NtDelayExecution`/`Sleep`/`WaitForSingleObject`，把长休眠直接返回，同时校验 `GetTickCount` 的差值——如果程序以为过了 60 秒而实际只过了 0.1 秒，行为就会暴露。二是**唤醒扫描**，线程从长时间等待中恢复时触发一次内存扫描，专门抓"睡着时加密、醒来解密"的模式。三是**休眠本身作为特征**，一个刚启动就进入 300 秒等待的线程在行为上极不自然，很多沙箱直接把它标成可疑。

从可观测性看，休眠状态是能查的：`NtQuerySystemInformation(SystemProcessInformation)` 返回的 `SYSTEM_THREAD_INFORMATION` 里有 `ThreadState` 与 `WaitReason`，`WaitReason = DelayExecution(4)` 表示在定时等待，`Suspended(5)` 表示被挂起。扫描器在枚举线程时顺手就能看到这个字段。

所以休眠的正确用法不是"睡很久"，而是"把明文窗口压到最短"：在真正需要执行前的最后几毫秒解密，执行完立刻清零。这样即使扫描随机落在休眠期，看到的也只是密文。

### 调用栈伪造与栈上数据

扫描器不只读代码页，也读线程栈。原因很直接：栈上常常残留明文参数、路径、甚至整段 shellcode（如果载荷是"先压栈再跳过去"执行的）。PE-sieve 与 Moneta 都会扫栈，Moneta 的 `scan_threads` 选项就是干这个的。

调用栈伪造要解决两个不同层面的问题：

- **用户态栈回溯**：用 `RtlVirtualUnwind` 逐帧展开，需要每帧有合法的返回地址与（x64）`UNWIND_INFO`。私有页上的代码没有 `.pdata`，展开到那里就会失败并显示 `<unknown>`。伪造的做法是构造一串返回地址，全部指向合法模块（典型是 `kernel32!BaseThreadInitThunk` 与 `ntdll!RtlUserThreadStart`），让回溯在到达私有页之前就"正常"结束。
- **内核态栈采集**：ETW-TI 的调用栈由内核在事件点采集，不依赖用户态的 unwind 信息，通常按栈上的返回地址扫描。伪造帧对它同样有效，但前提是伪造的返回地址序列在栈上连续且看起来合理。

一个常被忽略的检测点是"返回地址是否真的由 `call` 产生"：部分 EDR 会对每个候选返回地址向前反汇编若干字节，检查是否存在一条 `call` 指令恰好落在该地址之后。纯手工构造的假帧很难满足这个条件，因此伪造栈在高级 EDR 面前的寿命很短。

栈上数据的处理反而简单：任何明文（域名、路径、命令）都不要放栈上超过必要时间；用完 `memset` 清零，并注意编译器可能把 `memset` 优化掉（要 `SecureZeroMemory` 或 volatile 写）。

### 反扫描探测的收益与代价

理论上的做法是：在载荷里检测"自己是不是正在被扫描"，如果是就自毁或切换形态。可用的信号有：

- 打开自己进程的句柄数量突增（需要 `NtQuerySystemInformation(SystemHandleInformation)`，通常要提权）。
- `NtQueryVirtualMemory`/`ReadProcessMemory` 对自己地址空间的访问（用户态看不到别人的读取，只能靠页保护技巧：把关键页设成 `PAGE_GUARD`，任何读取都会触发 `STATUS_GUARD_PAGE_VIOLATION`，自己装 VEH 接住）。
- 枚举进程名匹配已知扫描器（PE-sieve、Moneta、procdump 等）。

`PAGE_GUARD` 这一招是唯一"技术上成立"的：它不依赖权限，且对 `ReadProcessMemory` 同样有效（读触发 guard 异常）。代价是把页设成 guard 之后自己的执行也会触发，必须精确控制"执行前清 guard、执行后设 guard"，而这个反复改属性的模式本身就是极强的特征。至于按进程名判断，改个名字就绕过了，收益接近零。

结论是：反扫描探测在 CTF 里可以用来"演示原理"，在真实对抗里投入产出比极低。把它当成"知道有这回事"的知识点，不要当成主力方案。

### 检测侧：PE-sieve 与 Moneta 的具体检测点

把上面所有方案放到检测视角下对照，能清楚看到每个方案的代价：

| 检测点 | 对应方案 | 为什么会被抓 |
| --- | --- | --- |
| `private_rx`（私有可执行区） | 分片拼装、自修改 | 拼装/解密后的缓冲区一定是私有 RX，且没有文件后备 |
| `implanted_shc`（shellcode 特征） | 未处理常量的载荷 | PEB 访问、API 哈希、syscall 序列都是稳定字节特征 |
| `implanted_pe`（私有区里的 PE） | 反射加载 | 完整 PE 头（`MZ`+`e_lfanew`+`PE\0\0`）在非镜像区出现 |
| `patched` / `replaced` | 模块踩踏、热补丁 | 与磁盘文件逐字节比对必然不一致 |
| `hdr_modified` | 改 PE 头 | 头部字段与被映射文件不符 |
| `iat_hooked` | 用户态 hook 绕过 | IAT 指向模块范围之外的地址 |
| `not_aligned` | 手工构造的 PE | 节对齐/文件对齐不合法 |
| `scan_threads` | 线程起始地址伪造 | `ThreadQuerySetWin32StartAddress` 不在任何模块内 |
| `scan_image` | 双视图别名 | 两个视图的后备对象相同、保护不同 |

PE-sieve 的常用命令行组合是 `/pid <pid> /shellc /dmode 3 /json /out <dir>`：`/shellc` 打开 shellcode 扫描，`/dmode 3` 让它在发现可疑区域时尽量 dump 出来，`/json` 输出结构化报告。Moneta 用 `--pid <pid> --option scan_private_rx --option scan_threads` 做更细的选择。两者的报告字段名基本一致，都是上面表格里的那些。

理解这些字段的意义在于：规避的目标不是"让扫描器报 0 项"，而是"让报告里没有任何一项能把载荷与正常程序区分开"。私有 RX 在一个纯 Python 脚本进程里是不存在的，在一个 .NET 进程里却随处可见——同一个特征在不同宿主里的可疑度完全不同，这也是为什么选择宿主进程（比如注入到 `msedge.exe` 还是 `notepad.exe`）有时比改载荷更重要。

## 攻击链与解题流程

### Step 1 先复现"被扫出"这件事
**目的**：在没有基线的情况下改载荷是盲改，先拿到扫描器的原始报告，确认命中项与命中位置。
**命令**：

```powershell
# 全量扫描并保留 JSON，后续每次改动都与这份基线对比
.\pe-sieve64.exe /pid (Get-Process chall).Id /shellc /dmode 3 /json /out .\base
Get-Content .\base\*.json | Select-String -Pattern 'private_rx|implanted_shc|patched|replaced'
```

**失败分支**：报告为空但进程仍被杀，说明拦截不在内存扫描层，去看 ETW/行为规则（`Get-WinEvent` 查 Sysmon EID 8/10/25）；如果 `/pid` 报"process not found"，先确认位数（`pe-sieve64` 扫 64 位进程）与权限。

### Step 2 判断命中的是"字节"还是"结构"
**目的**：区分静态特征与结构异常，避免用分片去解一个本该改常量的问题。
**命令**：

```bash
# 把报告里的可疑区域 dump 出来，肉眼/工具确认是特征码还是 PE 结构
python - <<'PY'
data = open("region.dmp", "rb").read()
print("size", len(data), "mz", data[:2] == b"MZ")
for pat, name in [(b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00", "peb_x64"),
                  (b"\xc1\xc8\x0d", "ror13"),
                  (b"\x0f\x05", "syscall")]:
    print(name, data.find(pat))
PY
```

**失败分支**：`mz True` 说明是完整 PE 落在私有区，改分片没用，要处理头部（反射加载去掉头，或直接把镜像映射成 `MEM_IMAGE`）；如果只有 `syscall` 命中而 `peb_x64` 没有，说明载荷已经做过常量处理，剩下的特征在调用序列上，需要看上下文而不是字节。

### Step 3 选最小改动：先常量、再结构、最后时间
**目的**：规避的成本是递增的，按"改常量 → 改结构 → 改时序"的顺序做，能用前者解决就不要动后者。
**命令**：

```bash
# 生成一份改过常量的载荷，对比字节差异与体积
python - <<'PY'
import sys
src = open("stage2.bin","rb").read()
patched = src.replace(b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00", b"\x65\x48\x8b\x04\x25\x00\x00\x00\x00")
print("len", len(src), "->", len(patched), "changed", src != patched)
open("stage2_patched.bin","wb").write(patched)
PY
```

**失败分支**：替换后体积变化说明替换串长度不同（`mov rax, gs:[0]` 比 `gs:[0x60]` 短 4 字节，会错位），必须用等长替换或重新汇编；如果替换后功能失效，说明该指令不只用于取 PEB（可能同时被用作填充），回到汇编源码改而不是二进制打补丁。

### Step 4 验证改造后仍能执行且没有引入新特征
**目的**：规避改动最常见的副作用是"扫描器不报了，但载荷也跑不起来了"，或者"引入了更显眼的特征"。
**命令**：

```powershell
# 复扫并与基线对比，重点看是否新增了 private_rx 之外的项目
.\pe-sieve64.exe /pid (Get-Process chall).Id /shellc /dmode 3 /json /out .\after
Compare-Object (Get-Content .\base\*.json) (Get-Content .\after\*.json) | Select-Object -First 40
```

```bash
# 功能侧：确认载荷仍然完成同样的系统调用序列
strace -f -e trace=openat,execve,connect ./chall 2>&1 | tail -20
```

**失败分支**：出现 `patched` 而基线没有，说明改动写进了模块页（比如替换了 IAT 或 `.text` 里的指令），改回私有区；如果功能侧少了关键调用，说明分片拼装漏了一段，检查拼装长度是否等于原载荷长度。

### Step 5 评估残余风险与成本
**目的**：确认当前方案在"扫描由事件触发"的最坏情况下还有多少存活率，以及值不值得继续投入。
**命令**：

```powershell
# 统计页权限变化的频率（需要 ETW 采集或 EDR 日志）
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=10} -MaxEvents 50 |
  Group-Object { $_.Message -replace '.*GrantedAccess: (\S+).*','$1' } | Sort-Object Count -Descending
```

```bash
# Linux 侧：统计 mprotect 次数与目标区域大小分布
perf trace -e mprotect -p $(pgrep chall) 2>&1 | tail -30
```

**失败分支**：如果统计显示同一地址在 1 秒内被改权限超过 10 次，说明自修改方案已经退化成"高频 PROTECTVM"，必须转双视图别名；如果扫描器报告里仍然有 `private_rx`，说明拼装后的缓冲区没有及时释放，补上"执行完立即 `VirtualFree`"这一步。

## 常见变体与绕过

1. **等长分片 + 异或**：把载荷按 16 字节切成 N 段，每段用不同密钥异或 → 适用条件：需要躲完整特征 → 差异是每段独立看都是高熵噪声，但 N 个等长 RW 区域本身是统计特征。
2. **分片只存"差异"**：以一份合法 DLL 的 `.text` 为基底，只存与基底的差异 → 适用条件：载荷可被表达为"基底 + 补丁" → 差异是存储量小、特征弱，但需要目标机器上有那份 DLL。
3. **双视图别名写入**：同一 section 两次 `NtMapViewOfSection`，RW 写、RX 执行 → 适用条件：ACG 开启、不想触发 PROTECTVM → 差异是零权限切换，但两个视图指向同一后备对象，`QueryVirtualMemory` 可查。
4. **按函数粒度解密**：只在调用某个函数前解密那几十字节，返回后立刻加密 → 适用条件：载荷有清晰的函数边界 → 差异是明文窗口缩到微秒级，但每次调用都要改权限或走别名。
5. **休眠 + 唤醒自毁**：长休眠期间全密文，被唤醒后执行一次即清零 → 适用条件：扫描是随机采样 → 差异是明文窗口极短，但沙箱会跳过休眠并校验时钟。
6. **栈上搬运**：明文只存在于栈上，执行前 `push` 到栈再 `jmp rsp` → 适用条件：栈可执行 → 差异是绕开"私有 RX"特征，但栈扫描（Moneta `scan_threads`）照样命中。
7. **模块缝隙填充**：把载荷塞进两个模块之间的空闲页（`MEM_FREE` 转 `MEM_COMMIT`）→ 适用条件：地址空间有碎片 → 差异是地址看起来"像模块的一部分"，但 `AllocationBase` 与模块边界不符。
8. **反射加载去头**：手工映射 PE 但抹掉 `MZ`/`PE` 头 → 适用条件：需要躲 `implanted_pe` → 差异是头部特征消失，但节区布局与导入解析表仍在，结构分析仍可识别。
9. **代码页只保留跳板**：真正的逻辑在数据段，代码段只有几条 `jmp` → 适用条件：能接受间接跳转开销 → 差异是可执行页面积最小化，代价是每次跳转都跨区，栈回溯更乱。
10. **宿主选择**：注入到一个本来就大量使用 JIT/动态代码的进程（浏览器渲染进程、.NET 宿主）→ 适用条件：能选宿主 → 差异是不改载荷也能降低可疑度，这是性价比最高的一条。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `pe-sieve` | 一站式内存扫描（注入/替换/钩子/壳码） | `/pid N /shellc /dmode 3 /json /out` |
| `moneta` | 细粒度扫描，可按区域类型分开看 | `--pid N --option scan_private_rx` |
| `hollows_hunter` | 全进程批量扫描，找被替换的镜像 | 无参运行，输出可疑 PID 列表 |
| `Process Hacker` | 手工看区域属性、线程起始地址 | `Memory`/`Threads` 标签 |
| `x64dbg` | 断在 `NtProtectVirtualMemory` 看调用来源 | `bp ntdll.NtProtectVirtualMemory` |
| `API Monitor` | 记录 `VirtualAlloc/Protect/Map` 序列 | 过滤 memory 类别 |
| `Volatility 3` | 事后内存镜像分析 | `windows.malfind`、`windows.vadinfo` |
| `WinDbg` | `!vad`、`!address` 看区域属性 | `!address -f:Private` |
| `YARA` | 自建内存特征规则 | `yara -r rule.yar <dump>` |
| `perf trace` | Linux 侧看 `mprotect` 频率 | `-e mprotect -p <pid>` |
| `strace` | 看文件/网络行为是否被改动破坏 | `-f -e trace=openat,connect` |
| `ent` / 自写熵值 | 判断区域是密文还是明文 | `ent region.dmp` |

下面这个脚本演示"分片存储在拼装前后对特征扫描的可见性差异"，用一段合成数据代替真实载荷，重点看 `before` 与 `after` 两栏的命中数：

```python
#!/usr/bin/env python3
# shard_demo.py —— 分片存储 vs 拼装后的特征可见性
# 输入：--shards 4（分片数）--key 0x5A（异或密钥）
# 输出：每片的熵与长度、拼装前后对同一签名的命中次数
import argparse, math, os

SIG = b"STAGE2|"          # 合成签名，仅用于演示，不是真实载荷

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    return -sum((c / len(data)) * math.log2(c / len(data)) for c in freq.values())

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shards", type=int, default=4)
    ap.add_argument("--key", type=lambda s: int(s, 0), default=0x5A)
    args = ap.parse_args()

    # 合成一段"载荷"：签名 + 可预测的填充，便于观察命中
    payload = SIG + bytes((i * 7 + 3) & 0xFF for i in range(60))
    size = (len(payload) + args.shards - 1) // args.shards
    shards = []
    for i in range(args.shards):
        chunk = payload[i * size:(i + 1) * size]
        shards.append(bytes(b ^ args.key for b in chunk))

    print(f"payload={len(payload)}B shards={args.shards} key=0x{args.key:02x}")
    for i, s in enumerate(shards):
        print(f"  shard{i}: {len(s):3d}B entropy={entropy(s):.2f} hit={s.find(SIG) != -1}")

    before = sum(s.find(SIG) != -1 for s in shards)
    assembled = b"".join(bytes(b ^ args.key for b in s) for s in shards)
    after = assembled.find(SIG) != -1
    print(f"before assemble: {before} hits (expect 0)")
    print(f"after  assemble: {int(after)} hits (expect 1)")
    print(f"assembled == payload: {assembled == payload}")

    # 模拟扫描器：逐个区域读并在拼接视图中搜索签名
    region_hits = sum(s.find(SIG) != -1 for s in shards)
    print(f"scan result over {args.shards} regions: {region_hits} -> "
          f"{'clean' if region_hits == 0 else 'detected'}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

脚本做三件事：生成分片并打印每片的熵（密文熵值应接近 8.0），证明"单独看每片都是噪声"；拼装后确认签名重新出现，证明"拼装窗口是唯一暴露期"；最后模拟扫描器逐区域检查，输出 `clean`/`detected`。把 `--shards` 从 2 调到 8 可以看到：分片数增加只改变"多少块噪声"，不改变"拼装后一定可见"这个事实。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 以为分片能躲过执行期扫描 | 拼装后仍被同一规则命中 | 用 `pe-sieve /shellc` 在载荷执行期间扫一次 |
| 拼装缓冲区没有及时释放 | 报告里持续存在同一块 `private_rx` | 执行完 `VirtualFree`，再扫确认区域消失 |
| 自修改后没刷指令缓存（ARM64） | 执行到旧指令、随机崩溃 | 在解密与跳转之间插 `FlushInstructionCache` 并打日志 |
| 双视图别名只映射了一次 | 写入后执行仍是旧内容 | 两次 `MapViewOfFile`/`NtMapViewOfSection` 后比较两个地址的内容同步性 |
| 休眠时长设成整分钟 | 沙箱识别为"典型休眠规避"并跳过 | 用 `GetTickCount64` 校验实际经过时间，看是否被加速 |
| 栈上残留明文 | `scan_threads` 命中 | dump 线程栈并 `grep` 关键字符串 |
| 分片边界与页对齐 | N 个等长 RW 区域成为统计特征 | 把分片大小改成非 4KB 的奇数长度再扫 |
| 清理时用 `memset` 被优化掉 | 清零后的区域仍是明文 | 反汇编确认清零指令存在，或改用 `SecureZeroMemory` |

验证顺序建议固定：先用扫描器确认"改之前确实被报"，再改一个变量，再扫一次，对比报告差异。跳过"改之前先扫"这一步是最常见的浪费——你无法知道改动是否有效，也无法知道是否引入了新特征。

## 进阶方向

1. **PE-sieve 的匹配逻辑**：读它的 `scanners/` 目录，理解 `shellcode` 扫描用的是什么特征（PIC 引导、PEB 访问、API 哈希常量），以及为什么它对"分片但已拼装"的载荷仍然有效。
2. **双视图别名与 Section 语义**：研究 `NtCreateSection` + 两次 `NtMapViewOfSection` 的页表行为，理解为什么"写一个视图、执行另一个视图"不需要改保护，以及 VAD 层面能看到什么。
3. **ETW-TI 的栈采集**：对照 `PROTECTVM`/`ALLOCVM` 事件里的调用栈来源，理解为什么内核采集不依赖用户态的 `UNWIND_INFO`，伪造帧在什么条件下仍然有效。
4. **沙箱的时间加速**：读 Cuckoo/CAPE 一类沙箱对 `NtDelayExecution` 的处理，理解"跳过休眠 + 校验时钟"如何让休眠规避失效。
5. **宿主进程选择**：对比 `notepad.exe`、`msedge.exe` 渲染进程、`dotnet.exe` 三类宿主里"私有 RX"的基线差异，理解为什么同一个载荷在不同宿主里的可疑度不同（本文未给出量化基线）。

## 参考来源

- [pe-sieve - GitHub](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [moneta - GitHub](https://github.com/hasherezade/moneta) （访问于 2026-12-13）
- [hollows_hunter - GitHub](https://github.com/hasherezade/hollows_hunter) （访问于 2026-12-13）
- [MEMORY_BASIC_INFORMATION - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information) （访问于 2026-12-13）
- [NtQueryInformationThread - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationthread) （访问于 2026-12-13）
- [FlushInstructionCache - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-flushinstructioncache) （访问于 2026-12-13）
- [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [Volatility 3 - GitHub](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-13）
