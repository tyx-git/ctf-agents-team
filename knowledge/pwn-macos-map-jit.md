---
title: "CTF Pwn - macOS MAP_JIT 与 JIT 写保护"
categories: ["pwn"]
topics:
  - "MAP_JIT 与 hardened runtime 的授权链"
  - "pthread_jit_write_protect_np 的线程相位"
  - "jit-write-allowlist 回调写模型"
  - "code signing 对可执行页的约束"
  - "用 vmmap/lldb 观察 JIT 双视图"
signals:
  - "codesign 输出带 flags=0x10000(runtime)"
  - "entitlements 含 com.apple.security.cs.allow-jit 或 jit-write-allowlist"
  - "mmap(MAP_JIT) 返回 -1，errno 是 EPERM 或 ENOMEM"
  - "写 JIT 页 EXC_BAD_ACCESS，地址落在刚 mmap 的区域"
  - "执行 JIT 代码 SIGILL / EXC_BAD_INSTRUCTION"
  - "vmmap 里同一物理页出现 rw- 与 r-x 两个视图"
  - "第二次 mmap(MAP_JIT) 失败，疑似单区域限制"
  - "Rosetta 下 exploit 可用而 native 崩溃"
load_when: "目标为 macOS 进程、需要把 payload 落进 JIT 区域、或遇到 hardened runtime/授权相关的 EPERM 与保护性崩溃时加载本文"
---

# CTF Pwn - macOS MAP_JIT 与 JIT 写保护

> **适用版本**：macOS 11 Big Sur – macOS 26 Tahoe 的 Intel 与 Apple silicon 机型（macOS 26 于 2025-09 发布）；Xcode 15–26 自带 SDK；arm64e 进程另需考虑 PAC/BTI
> **最后更新**：2026-12-14
> **覆盖**：MAP_JIT 的授权链、线程级写保护的两种相位、allowlist 回调模型，以及它们对「把 payload 写进可执行页」的实际限制
> **参考**：Apple《Porting just-in-time compilers to Apple silicon》、Hardened Runtime、code signing entitlements
> **边界**：本文只谈用户态 JIT 与可执行页；内核扩展与 IOKit 攻击面见 `pwn-macos-kext-uaf.md`、`pwn-macos-iokit.md`，iOS 上的同类问题（无 `pthread_jit_write_protect_np`）见 `pwn-ios-sandbox.md`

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

- `codesign -dvvv ./bin` 出现 `flags=0x10000(runtime)` → 目标启用 Hardened Runtime，普通 `mmap(PROT_RWX)` 会被拒，必须走 MAP_JIT 且持有授权。
- `codesign -d --entitlements :- ./bin` 含 `com.apple.security.cs.allow-jit` → 老 JIT 模型：可创建一个 MAP_JIT 区域，靠线程相位切换读写与执行。
- 同一条命令含 `com.apple.security.cs.jit-write-allowlist` → 新模型：只能通过已标注的回调写 JIT，`pthread_jit_write_protect_np` 不再适用。
- `mmap(MAP_JIT)` 返回 `MAP_FAILED` 且 `errno=EPERM` → 进程没有 JIT 授权，或该进程的签名已失效；不要继续尝试第二次，先回读 entitlements。
- 写 JIT 页触发 `EXC_BAD_ACCESS` 且 `KERN_PROTECTION_FAILURE`、faulting address 就在刚 mmap 的区间 → 当前线程处于执行相位，没切写相位，或切相位与写操作不在同一线程。
- 执行 JIT 代码 `SIGILL`/`EXC_BAD_INSTRUCTION` → arm64 上多半是缺 `sys_icache_invalidate`（I-cache 与 D-cache 不coherent），或 arm64e 上函数指针未做 PAC 签名。
- `vmmap <pid>` 中同一段地址出现 `rw-` 与 `r-x` 成对视图 → 该进程已有 MAP_JIT 区域，存在现成可写别名，优先复用而不是新建。
- 第二次 `mmap(MAP_JIT)` 失败而第一次成功 → 命中「带 JIT 授权的进程只能有一个 MAP_JIT 区域」限制，改为在既有区域内分配。
- Rosetta 2 下同一份 payload 能跑、原生 arm64 崩 → 两者对 W^X 的强制不同；先 `sysctl -n hw.optional.arm64` 与 `file` 确认进程架构，再决定路线。

## 核心知识点

### 1. MAP_JIT 不是「申请 RWX」，而是一条授权链

`MAP_JIT` 是 `mmap` 的独立标志位，通常与 `MAP_PRIVATE | MAP_ANON` 组合。它表达的不是「我要可写可执行」，而是「我要一块由 JIT 机制托管、写与执行分开授予的区域」。内核在建立映射时会检查进程的 code signing 状态：启用 Hardened Runtime 的进程必须持有 `com.apple.security.cs.allow-jit`（或新模型的 `jit-write-allowlist`），否则调用失败。

Apple 文档给出的三条硬约束值得背下来：

1. 采用 Hardened Runtime 的应用，执行无有效签名的代码被禁止；JIT 必须申请 MAP_JIT，不能自己 `mmap` RWX。
2. 持有 JIT 授权的进程**只能创建一个 MAP_JIT 区域**，所以正常运行时是「一次大块申请 + 内部切片」，不是每次编译都 mmap。
3. 未采用 Hardened Runtime 的应用不强制该授权；但 Apple silicon 对**所有**应用启用内存保护（同一线程不能同时写与执行），Intel 只在 Hardened Runtime 下启用。

### 2. 线程级 W^X：pthread_jit_write_protect_np 的两种相位

拿到 MAP_JIT 区域后，区域并不「同时可写可执行」，而是由每个线程自己的相位决定这块内存此刻是写视图还是执行视图。`pthread_jit_write_protect_np(0)` 让当前线程进入可写相位，`pthread_jit_write_protect_np(1)` 回到可执行相位；写入完成后必须先 `sys_icache_invalidate(addr, len)` 再执行。

三个容易忽略的细节：

- 相位是**线程局部**的。线程 A 写完、线程 B 直接跳过去执行，B 若仍在写相位就会触发保护性崩溃。
- 在 Intel 上这个开关不产生实际效果（硬件允许 RWX），而 Apple silicon 上它是真正的权限切换；同一份代码在两种机器上表现不同。
- `sys_icache_invalidate` 在 Apple silicon 上是必需的（I/D cache 不coherent），在 Intel 上是 no-op；漏掉它在 arm64 上表现为「执行到一半跑飞」，而不是立刻崩。

### 3. 新模型：jit-write-allowlist 与回调写

Apple 现在推荐的模型把「写 JIT」收敛成一次受控回调：进程申请 `com.apple.security.cs.jit-write-allowlist`，用 `PTHREAD_JIT_WRITE_ALLOW_CALLBACKS_NP(cb)` 把回调标注进 allowlist，再调 `pthread_jit_write_with_callback_np()` 在回调里完成拷贝；需要长期锁定时调 `pthread_jit_write_freeze_callbacks_np()`，或用 `jit-write-allowlist-freeze-late` 延后冻结。

它和老模型的互斥点很明确：启用 allowlist 后**不能再调 `pthread_jit_write_protect_np()`**；用未列入 allowlist 的回调入内会崩溃甚至被系统终止。此外该 API **iOS 上不提供**，跨平台代码必须按条件编译隔离。

### 4. code signing 对可执行页的约束

Hardened Runtime 的语义是「只执行有效签名的代码」，因此能否执行不取决于页表位的组合，而取决于内核在 `vm_protect`/`vm_fault` 路径上对进程 CS 状态的检查。没有 JIT 授权的进程把匿名页改成 `PROT_EXEC`，通常得到 `KERN_PROTECTION_FAILURE`；带 `CS_HARD`/`CS_KILL` 的进程还可能直接被杀。

对 CTF 的直接含义：靶机上更现实的路线是**复用进程里已经存在的可执行区域**（JIT 区域、`__TEXT`、已映射的可执行 dylib），或者走数据面 ROP 调用既有函数，而不是硬造 RWX。审计命令：`codesign -dvvv` 看 flags、`codesign -d --entitlements :-` 看授权、`otool -l` 找 `LC_CODE_SIGNATURE`、`spctl -a -vv` 看 Gatekeeper 结论。

### 5. 双视图：同一块内存的两个门

在 Apple silicon 上，MAP_JIT 区域对进程表现为可写视图与可执行视图两个映射，物理页是同一份；线程相位决定哪扇门此刻生效。因此 `vmmap` 里能看到成对区域，`mach_vm_region` 枚举时也会分别出现 `prot` 与 `max_prot` 不同的两项。

这对 exploit 的意义：只要能调用一次 `pthread_jit_write_protect_np(0)`（或进程本来就停在写相位），就能往**已存在的** JIT 区域写 payload，完全不需要新建可执行映射；反过来，任何「新建 RWX」的尝试都会先撞上授权检查。

### 6. arm64e 上的第二道门：PAC/BTI

JIT 出来的代码要能被间接调用，函数指针需要 PAC 签名（`ptrauth_sign_unauthenticated` 或框架提供的签名入口），间接跳转的落点需要 `bti c`（在启用 BTI 的进程里）。CTF 里常见的失败形态是：payload 已写进 JIT 区域、flush 也做了，但 `bl`/`br` 过去直接 `EXC_BAD_INSTRUCTION`，此时应检查指针是否带签名与落点是否有 `bti c`，而不是继续怀疑 cache。细节见 `pwn-arm64-pac-mte.md`。

### 时效性：当前版本窗口与失效分层

- `MAP_JIT`（macOS 10.14 Mojave 引入）：当前「可用、受授权约束」；仍是执行 JIT 代码的唯一合法入口，没有被取代，只是新增了 allowlist 写法。
- `com.apple.security.cs.allow-jit`：可用；在 allowlist 模型下仍可申请，但单区域限制不变；推荐程度低于新模型。
- `pthread_jit_write_protect_np`（macOS 11 起，Apple silicon 引入）：可用；**启用 allowlist 后失效**，且 iOS 上不提供；被 `pthread_jit_write_with_callback_np` 取代。
- `com.apple.security.cs.jit-write-allowlist` + 回调（Apple 文档当前推荐）：可用；替代老的「任意线程随时切相位」写法，回调必须标注或冻结。
- `com.apple.security.cs.allow-unsigned-executable-memory`（历史授权）：语义上等价于「允许把任意页改成可执行」，已被 allow-jit 与新模型取代，属于**不推荐/遗留**路径，很多第三方加固文档仍在抄它。
- Hardened Runtime（macOS 10.14.5 起成为公证前提）：当前仍是默认要求；2025-09 的 macOS 26 与后续版本未放松该约束，变化集中在新 JIT API 的推荐姿势上。

## 攻击链与解题流程

### Step 1：读签名与授权，判定可用的执行路线

**目的**：在不触发崩溃的前提下，先确定「这个进程到底能不能创建可执行内存」。

**命令**：

```bash
codesign -dvvv ./bin 2>&1 | egrep 'flags|Identifier|TeamIdentifier'
codesign -d --entitlements :- ./bin 2>/dev/null | plutil -p -
file ./bin; sysctl -n hw.optional.arm64 2>/dev/null
```

**失败分支**：`code object is not signed at all` → 未签名，Intel 上可走 RWX（仅靶机调试意义），Apple silicon 上仍受 W^X；`--entitlements` 报 `no entitlements` → 无 JIT 授权，转到「复用已有 JIT 区域/数据面 ROP」；`plutil` 不存在或输出乱码 → 直接把原始 XML 存文件再用脚本解析。

### Step 2：枚举进程内已有的可执行区域

**目的**：找到现成的 JIT 区域或可复用执行页，避免撞授权检查。

**命令**：

```c
/* 只读枚举：把 prot 与 max_prot 都打印，JIT 双视图会成对出现 */
mach_vm_address_t addr = 0; mach_vm_size_t size = 0; natural_t depth = 0;
vm_region_submap_info_data_64_t info;
mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
while (mach_vm_region_recurse(mach_task_self(), &addr, &size, &depth,
                              (vm_region_recurse_info_t)&info, &cnt) == KERN_SUCCESS) {
    if (info.protection & VM_PROT_EXECUTE)
        printf("%#llx %#llx prot=%x max=%x\n", addr, size,
               info.protection, info.max_protection);
    addr += size;
}
```

**失败分支**：枚举不到 `rw-` 视图 → 进程没有 MAP_JIT 区域（JIT 未初始化），只能走数据面；`mach_vm_region_recurse` 返回 `KERN_INVALID_ARGUMENT` → 把 `cnt` 重新赋值为 `VM_REGION_SUBMAP_INFO_COUNT_64` 再循环（内核会改写它）；权限不足（沙箱/加固）→ 改用 `vmmap <pid>` 从外部观察。

### Step 3：按相位写入并刷新指令缓存

**目的**：用最小原语验证「能写、能执行」这条链路，而不是直接上完整 payload。

**命令**：

```c
void *p = mmap(NULL, n, PROT_READ | PROT_WRITE | PROT_EXEC,
               MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);   /* 需 allow-jit */
if (p == MAP_FAILED) { perror("mmap"); return; }
pthread_jit_write_protect_np(0);        /* 本线程进入写相位 */
memcpy(p, sc, n);
sys_icache_invalidate(p, n);            /* arm64 必需，Intel no-op */
pthread_jit_write_protect_np(1);        /* 回到执行相位 */
((void (*)(void))p)();
```

**失败分支**：`mmap` 失败 `EPERM` → 回 Step 1 确认授权，别重试；`memcpy` 触发保护崩溃 → 相位没切或切在别的线程；执行后 `SIGILL` → 缺 `sys_icache_invalidate`，先把 flush 补上再看；`EXC_BAD_INSTRUCTION` 且指针来自 PAC 场景 → 转 Step 4 的指针签名问题。

### Step 4：在 allowlist 模型下改写写入路径

**目的**：目标若是新模型进程，把「直接 memcpy」换成「回调内写」，否则会被系统终止。

**命令**：

```c
/* 语义示意：具体类型与参数顺序以目标 SDK 的 pthread.h 为准 */
PTHREAD_JIT_WRITE_ALLOW_CALLBACKS_NP(write_cb);     /* 未标注会被终止 */
pthread_jit_write_with_callback_np(write_cb, ctx);  /* 回调里完成拷贝 */
pthread_jit_write_freeze_callbacks_np();            /* 冻结后回调不再可用 */
```

**失败分支**：进程直接消失（无崩溃报告）→ 回调未进 allowlist 或被冻结后再次调用；`pthread_jit_write_protect_np` 返回错误/无效 → 目标已是 allowlist 模型，删掉旧调用；同一回调被多次冻结 → 检查是否重复调用 freeze，冻结是单向操作。

### Step 5：脱调试复核与降级判断

**目的**：排除「调试器放宽了签名检查」造成的假成功，并给出可信结论。

**命令**：

```bash
# 直接运行（不经 lldb）复现一次；崩溃日志在 ~/Library/Logs/DiagnosticReports
lldb -o 'process launch' -o 'continue' -o 'quit' ./bin 2>&1 | tail -20
log show --last 2m --predicate 'eventMessage CONTAINS "jit"' 2>/dev/null | tail -20
```

**失败分支**：lldb 下通过、直接运行崩溃 → `CS_DEBUGGED` 让签名检查临时放宽，结论不可信，按非调试路径重测；两边都失败且 `mmap` 就报错 → 目标根本没有 JIT 权限，改走数据面；只有 `log show` 里有拒绝记录 → 拿到的是 system 侧证据，可作为最终判据。

## 常见变体与绕过

1. **Intel + Hardened Runtime + allow-jit**：区域是 RWX，`pthread_jit_write_protect_np` 无效；失败条件是误以为需要相位切换而多写了一次 flush。
2. **Apple silicon + allow-jit**：单区域 + 线程相位 + `sys_icache_invalidate`；失败条件是跨线程写/执行，或漏 flush。
3. **未启用 Hardened Runtime 的 ad-hoc 签名 app**：Intel 上 `mmap(PROT_RWX)` 直接成功，Apple silicon 上仍受 W^X，属最容易误判的组合。
4. **allowlist 模型**：只走回调写；失败条件是继续调用 `pthread_jit_write_protect_np`。
5. **复用现成 JIT 区域**：目标进程（如 WebKit/JavaScriptCore 类）本来就有 JIT 区域，直接找 `rw-` 视图写入再借执行视图；失败条件是区域已被冻结或尺寸不足。
6. **注入 dylib 后在目标内建 JIT**：需要 `get-task-allow` 或 `com.apple.security.cs.disable-library-validation`；失败条件是库验证把注入的 dylib 挡掉。
7. **Rosetta 2 转译进程**：x86_64 进程在 arm64 宿主上按 x86 语义允许 RWX，同一 exploit 在 native 上失败；失败条件是把 Rosetta 结果当 native 结论。
8. **`mprotect` 已映射页为 RX**：无 JIT 授权时通常被拒；进程处于调试/未签名状态时可能短暂成功，失败条件是把调试态结论当成线上可用。
9. **`MAP_JIT | MAP_SHARED` 组合**：共享映射的 JIT 语义与匿名映射不同，实测多为失败；失败条件是无法在同区域建立文件后端。
10. **冷冻/后台态进程**：JIT 区域在进程被挂起、内存压缩后可能已被回收；失败条件是拿着旧地址直接执行。

## 工具与脚本模板

- `codesign -dvvv ./bin`：签名标识、Team ID、CS flags（看 `runtime`）。
- `codesign -d --entitlements :- ./bin`：导出授权 plist，判断 allow-jit / allowlist / 库验证。
- `spctl -a -vv ./bin`：Gatekeeper/公证结论，辅助判断可执行策略。
- `otool -l ./bin | grep -A4 LC_CODE_SIGNATURE`：签名 blob 位置与大小。
- `vmmap <pid>` / `vmmap -w <pid>`：外部观察区域权限与 JIT 双视图。
- `lldb`：断在 `mmap`/`pthread_jit_write_protect_np`，看返回值与 errno，验证相位。
- `sysctl -n hw.optional.arm64` + `file`：确认进程是 native arm64 还是 Rosetta。
- `nm -u ./bin | grep jit`：确认二进制是否引用了 JIT API（新模型会用到 callback 系列符号）。
- `dyld_info -imports ./bin`：看 dyld 侧依赖，判断能否注入。
- `log show --predicate 'eventMessage CONTAINS "jit"'`：系统侧拒绝/终止记录，作为最终证据。
- `python3 check_macos_jit.py ./bin`：下面的只读检查脚本，一次给出架构、runtime、授权与推荐路线。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""macOS JIT 路线自检：只读 Mach-O 头并调用 codesign，输出可用路线。

用法：python3 check_macos_jit.py /path/to/binary
仅依赖标准库；codesign 不存在时退化为只解析 Mach-O 头。
"""
import plistlib
import struct
import subprocess
import sys

CPU_ARM64 = 0x0100000C
CPU_X86_64 = 0x01000007
MAGICS = {b"\xcf\xfa\xed\xfe": "<", b"\xce\xfa\xed\xfe": "<",
          b"\xfe\xed\xfa\xcf": ">", b"\xfe\xed\xfa\xce": ">"}


def cputype(path):
    with open(path, "rb") as f:
        head = f.read(32)
    if head[:4] not in MAGICS:
        return None
    return struct.unpack_from(MAGICS[head[:4]] + "I", head, 4)[0]


def run(*args):
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return out.returncode, out.stdout + out.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return 127, ""


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    cpu = cputype(path)
    arch = {CPU_ARM64: "arm64", CPU_X86_64: "x86_64"}.get(cpu, "unknown")
    print(f"[+] Mach-O cputype={cpu and hex(cpu)} -> {arch}")

    _, sign = run("codesign", "-dvvv", path)
    runtime = "(runtime)" in sign
    print(f"[+] Hardened Runtime: {'是' if runtime else '否（或未签名/无 codesign）'}")

    rc, ent = run("codesign", "-d", "--entitlements", ":-", path)
    names = set()
    if rc == 0 and "<?xml" in ent:
        try:
            plist = plistlib.loads(ent[ent.index("<?xml"):].encode())
            names = set(plist) if isinstance(plist, dict) else set()
        except Exception:
            names = set()
    print(f"[+] entitlements: {sorted(names) if names else '无/不可解析'}")

    if "com.apple.security.cs.jit-write-allowlist" in names:
        print("[>] 新模型：回调内写 + 冻结；不要调用 pthread_jit_write_protect_np")
    elif "com.apple.security.cs.allow-jit" in names:
        print("[>] 老模型：单 MAP_JIT 区域 + 线程相位 + sys_icache_invalidate")
    elif runtime:
        print("[>] 有 runtime 但无 JIT 授权：新建可执行页会被拒，改复用已有执行区域/ROP")
    elif arch == "x86_64":
        print("[>] Intel 且无 runtime：可尝试 RWX（仅靶机调试意义）")
    else:
        print("[>] Apple silicon 仍强制 W^X：需要 MAP_JIT 授权或复用现成 JIT 区域")
    print("[!] 结论以非调试运行复核为准：lldb 附加会放宽代码签名检查")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

脚本做三件只读的事：解析 Mach-O `cputype` 判架构、读 `codesign -dvvv` 判 Hardened Runtime、导出授权并按优先级给出路线建议。它在 Linux 上也能跑前半段（只能看到架构），在 macOS 上才是完整判定。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `mmap(MAP_JIT)` 返回 `EPERM` | 无 JIT 授权，或签名已失效 | `codesign -dvvv` 看 flags 与 entitlements，别重复调用 |
| 第二个 MAP_JIT 区域创建失败 | 授权进程只能有一个区域 | 统计 `mmap` 次数；`vmmap` 里数 JIT 区域个数 |
| 写 JIT 页 `EXC_BAD_ACCESS` | 线程处于执行相位，或写操作跨线程 | 在写线程内先 `pthread_jit_write_protect_np(0)` 再写 |
| 执行 JIT 代码 `SIGILL` | arm64 缺 `sys_icache_invalidate` | 执行前补 flush 再重跑，对比 Intel 行为 |
| 间接跳转 `EXC_BAD_INSTRUCTION` | arm64e 指针未签名 / 缺 `bti c` | 用 `ptrauth` 签名指针，或改调已签名函数 |
| 回调写后进程直接消失 | 回调未进 allowlist，或被冻结后复用 | 加 `PTHREAD_JIT_WRITE_ALLOW_CALLBACKS_NP`，看 `log show` |
| lldb 下能写、脱离调试就崩 | `CS_DEBUGGED` 临时放宽签名检查 | 不经调试器直接运行复核一次 |
| Rosetta 下可用、native 崩溃 | 两种架构对 W^X 的强制不同 | `file`/`sysctl` 确认架构，按 native 重新评估 |

## 进阶方向

- `pwn-arm64-pac-mte.md`：JIT 代码在 arm64e 上的指针签名与 BTI 落点要求，和本文 §6 直接衔接。
- `pwn-macos-kext-uaf.md`、`pwn-macos-iokit.md`：如果目标给了内核态入口，JIT 授权这类用户态约束会被整体跳过，但需要另一套原语。
- `pwn-ios-sandbox.md`：iOS 没有 `pthread_jit_write_protect_np`，JIT 靠 `dynamic-codesigning` 授权，见 `pwn-ios-dynamic-codesign.md` 的对比。
- 研究点：allowlist 模型下回调粒度的可利用面；JIT 区域在内存压缩/冷冻后的回收语义；Rosetta 与 native 混跑的判定方法。

## 参考来源

- [Porting just-in-time compilers to Apple silicon](https://developer.apple.com/documentation/apple-silicon/porting-just-in-time-compilers-to-apple-silicon)（访问于 2026-12-14）
- [com.apple.security.cs.allow-jit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-jit)（访问于 2026-12-14）
- [Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime)（访问于 2026-12-14）
- [com.apple.security.cs.jit-write-allowlist](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.jit-write-allowlist)（访问于 2026-12-14）
- [Addressing architectural differences in your macOS code](https://developer.apple.com/documentation/apple-silicon/addressing-architectural-differences-in-your-macos-code)（访问于 2026-12-14）
- [Allow Unsigned Executable Memory Entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-unsigned-executable-memory)（访问于 2026-12-14）
- [xnu bsd/kern/kern_cs.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_cs.c)（访问于 2026-12-14）
