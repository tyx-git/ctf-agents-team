---
title: "CTF Pwn - WASM JIT code space 与 W^X"
categories: ["pwn"]
topics:
  - "WebAssembly 代码空间布局"
  - "W^X 与写保护窗口"
  - "PKU/APRR/MAP_JIT 三套机制"
  - "V8 wasm 实例与跳表定位"
  - "线性内存越界到宿主执行"
signals:
  - "目标进程创建 WebAssembly.Module/Instance，/proc/<pid>/maps 出现匿名可执行映射"
  - "CTF 附件含 .wasm 文件，wasm2wat 能读出 start 与 export 段"
  - "漏洞原语落在 code space 附近或 NativeModule/jump_table 指针上"
  - "调试时 wasm 代码页为 r-x，仅在编译或写回瞬间短暂可写"
  - "目标以 --jitless 启动，或渲染进程被 ProcessDynamicCodePolicy 约束"
  - "题目给出 wasm3、WAMR、wasmtime 等宿主源码并要求打通 RCE"
  - "渲染进程已拿到任意读写，但堆布局不稳定，需要一条绕开堆的执行路径"
load_when: "目标出现 wasm 模块加载、代码页写保护窗口，或需要把任意写转换成可执行时加载本文"
---

# CTF Pwn - WASM JIT code space 与 W^X

> **适用版本**：V8 10–14（Chrome 100–14x、Node 18–24）、Firefox 115 ESR–14x、wasm3/WAMR/wasmtime 2023–2026 主线、Apple Silicon macOS 11+
> **最后更新**：2026-12-14
> **覆盖**：wasm 代码空间的真实布局、写保护三种实现、命中写窗口的原语、以及从任意写到执行的判路
> **参考**：V8 code-memory-access、v8:11714 PKEYs 写保护、WebAssembly Core Spec
> **边界**：wasm 解释器自身堆内存破坏见 `pwn-wasm-runtime.md`，V8 堆沙箱与指针压缩见 `pwn-v8-heap-sandbox.md`，本文只讨论 code space 与 W^X 切换本身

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

判据的核心是回答一句：**代码页现在是不是可写**。如果是，任意写直接变执行；如果不是，就得找写窗口或换原语。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 进程里有 `WebAssembly.instantiate` 调用、或 http(s) 响应带 `.wasm` | 存在 wasm 执行面，至少有一个 NativeModule 与 code space | 用 `wasm2wat` 看 export/start，确定可触发的导出函数 |
| `/proc/<pid>/maps` 出现 `r-xp` 且无 pathname 的大块匿名映射（几十 MB 级） | 典型 V8 code space 预留区，当前 RX 状态 | 记录基址与大小，作为后续写入目标 |
| 同一块映射在 `mprotect`/`pkey_mprotect` 调用后短暂变成 `rw-p` | 写保护是"窗口式"的，不是永久 RWX | 统计窗口频率：只在编译期出现 → 需要 race；每次调用都切 → 可直接命中 |
| 目标启动参数含 `--jitless` 或 `--no-expose-wasm` | V8 在 jitless 下不暴露 wasm，根本没有 code space | 放弃代码注入，转打解释器/宿主数据结构 |
| 二进制是 wasm3 / WAMR / wasmtime / wasmer 宿主 | 分两类：解释器（无 JIT）与 JIT 运行时（Cranelift/LLVM） | 先 `strings` 找引擎名与版本，再决定打操作数栈还是 code space |
| 题目给 `NativeModule`、`WasmCode`、`jump_table` 等符号或注释 | 出题人明确引导你改代码空间或跳表 | 直接定位 `instruction_start` 与跳表项偏移 |
| 漏洞是线性内存越界（`memory.grow` 后旧长度未更新） | 越界发生在 wasm 线性内存，不是宿主堆 | 确认宿主是否把线性内存 mmap 在堆附近；否则只能做信息泄露 |
| 漏洞在 JS 侧（TypedArray/ArrayBuffer 长度被改） | 经典"任意读写"入口，常用于换 wasm 执行 | 走标准链：leak → 找 code space → 写 → 调导出 |
| 崩溃回溯落在 `WasmCode::instruction_start` 附近 | 你确实写进了代码页，只是偏移或字节对齐错了 | 用 `perf inject --jit` 对回 wasm 函数名，核对函数边界 |
| 平台是 Apple Silicon 且目标未签名/无 JIT entitlement | `MAP_JIT` 不可用，写保护路径直接拒绝 | 改打解释器路径，或找已带 `allow-jit` 的宿主进程 |
| `perf report` 里出现 `wasm::` 符号或 JIT dump 的 wasm 函数名 | 采样器已能看到 JIT 映射，说明该页在采样瞬间是可读的 | 用 `perf inject --jit` 关联函数名，作为定位 code space 的旁证 |

补充两条硬判据：其一，`readelf -n`/`checksec` 看到 CET IBT/SHSTK 属性时，wasm 代码的间接调用目标受硬件校验，改跳表要落在合法 `endbr64` 上；其二，V8 12 以后 code space 在堆沙箱之外，堆内指针需要经 Code Pointer Table 解引用，"改函数指针直接跳"的老办法会先触发沙箱检查。

## 核心知识点

### wasm 代码空间的真实布局

V8 为 wasm 单独预留一段虚拟地址（典型量级 128 MB 起，随 `--wasm-max-code-space` 之类参数与平台漂移），按 `CodeSpace` 分块提交。每个 `NativeModule` 拥有自己的 code space，Liftoff（基线）与 TurboFan（优化）产出的 `WasmCode` 顺序落在这段区间里，头部是元数据（指令偏移、常量池、safepoint 表），正文才是机器码。

关键点：**元数据与机器码同页或邻页**。这既是检测侧的抓手（页内出现非指令模式即可疑），也是利用侧的便利（改一处偏移就能让 `instruction_start()` 返回任意地址）。

### 写保护是怎么实现的

V8 在 `src/common/code-memory-access.{h,cc}` 里抽象出一个 `CodeSpaceWriteScope`：进入作用域时把目标区间置为可写，退出时恢复可执行。具体实现按平台分三档：

- **x64 Linux/Windows 无 PKU**：`mprotect(PROT_READ|PROT_WRITE)` → 写 → `mprotect(PROT_READ|PROT_EXEC)`，每次切换一次系统调用。
- **Intel PKU 可用**：`pkey_mprotect()` 分配 protection key，靠写 `PKRU` 寄存器开关写权限，避免系统调用（对应 v8:11714 的优化方向）。
- **Apple Silicon**：走 `MAP_JIT` + `pthread_jit_write_protect_np()`，底层是 APRR；同时要求进程持有 `com.apple.security.cs.allow-jit` entitlement，未签名进程会被直接拒绝。

这条分层决定了利用难度：**mprotect 档有明确窗口可 race，PKRU 档窗口极短但 PRKU 值可被 ROP 改写，APRR 档基本只能打数据而不是代码**。

### 实例、跳表与"改哪一处就执行"

三个可下手的落点，按稳定性排序：

1. `WasmCode::instruction_start()` 指向的机器码首字节——写进去就是执行，但需要命中 RX 页的写窗口。
2. 导出函数的跳表项（Liftoff 的 `jump_table`，用于 JS→wasm 的间接跳转）——目标地址通常是 RW 的元数据区，写起来更容易，但写入值必须指向可执行地址。
3. `WasmExportedFunctionData` 里的 `internal`/`sig` 指针——改它等于改"调用哪个 wasm 函数"，配合已存在的合法代码做参数错位。

CTF 里 1 最直观，2 最稳，3 最少见但最难拦。

### 线性内存边界检查与越界语义

wasm 的每条 load/store 都带显式边界检查（`cmp` + 条件跳转），`memory.grow` 会换一块更大的 `ArrayBuffer` 并把旧数据拷过去。因此"线性内存越界"通常只是越界到**同一块 reservation 内的guard page**，落到宿主堆的概率取决于宿主是否用 `mmap` 直接映射。判断方法：在 gdb 里看线性内存基址与 `NativeModule` 地址的距离，跨 reservation 就基本打不到。

### 时效性：当前版本窗口与失效分层

| 机制或结论 | 引入与生效窗口 | 当前状态 | 被谁取代或备注 |
| --- | --- | --- | --- |
| 按模块 mprotect 写保护 | V8 9.x 起（Chrome 90 前后）默认开启 | 可用，仍是 x64 Linux/Windows 主路径 | 未被取代，PKU 只是在其上做优化 |
| PKU 写保护（pkey_mprotect + PKRU） | V8 10.x 起在支持 PKU 的 Intel 上启用（v8:11714） | 条件可用，依赖 CPU pku 标志与 `pkey_alloc` 成功 | 尚未全面替代 mprotect，失败会回落 |
| Apple Silicon APRR + MAP_JIT | macOS 11+ / arm64e，需 `com.apple.security.cs.allow-jit` | 可用但门槛高：无 entitlement 直接失败 | 取代了 arm64 上的 mprotect 切换 |
| V8 jitless（`--jitless`） | V8 7.9+ 实验，Chrome 受限环境使用 | 已封堵 code space 这条路（jitless 同时关掉 wasm 暴露） | 无后续，只能打解释器数据 |
| V8 堆沙箱 + Code Pointer Table | 2024–2026 逐步默认，Chrome 13x | 条件可用：code space 在沙箱外，堆内指针需经表 | 使"改函数指针直接跳"失效 |
| ARM64 PAC/BTI | Linux 6.x 发行版与 Android 13+ 策略 | 条件可用：间接调用目标受 `bti`/PAC 校验 | 覆盖 wasm 代码的跨模块调用 |

判定口径：2025–2026 的新题基本都跑在"堆沙箱 + CPT + 写窗口"三者叠加的环境里，**默认假设代码页不可写**，把 race 与数据面利用作为主线；只有在 `--no-wasm-write-protect-code-memory` 这类调试开关打开时，才回到"写入即执行"的老剧本。

还要注意构建期差异：发行版打包的 Node 或嵌入式 V8 可能在编译期关闭写保护以换取性能，同一个版本号在不同发行版上行为可能完全不同。判断方法只有实测——在目标上跑一次 `node --v8-options`，或直接观察 `mprotect`/`pkey_mprotect` 是否出现，不要凭版本号推断。

### CTF 里三种典型题面

- **浏览器渲染进程题**：给 V8 任意读写，要求执行 shellcode。路线固定为 leak → 定位 wasm code space → 命中写窗口 → 调导出函数 → 再考虑沙箱逃逸（Mojo）。
- **独立运行时题**：给 wasm3/WAMR/wasmtime 的宿主二进制与一个恶意 `.wasm`，漏洞在解释器的操作数栈或表项上。这类通常没有 W^X 问题，直接 ROP。
- **嵌入式题**：WAMR 跑在无 MMU 的 MCU 上，代码段与数据段同权限，W^X 不存在，但也没有 `mprotect` 可用，得靠读写函数指针表。

## 攻击链与解题流程

### Step 1：确认 wasm 执行面与引擎身份

**目的**：判断是"有 JIT 的 code space 题"还是"纯解释器题"，这决定后面所有步骤。

**命令**：

```bash
file ./chall && strings -a ./chall | grep -Ei 'wasm3|wamr|wasmtime|v8|spidermonkey' | head
wasm2wat --enable-all ./module.wasm -o /dev/stdout | head -40
node --v8-options | grep -Ei 'wasm|jitless|write.protect'
```

**失败分支**：`strings` 只看到应用名、看不到引擎名 → 用 `ldd` 看链接库，或在 gdb 里 `info sharedlibrary` 找 `libv8`/`libwasmtime`；若确认是 V8 且带 `--jitless`，直接跳到变体第 1 条，不要浪费时间找 code space。

### Step 2：拿到定位原语，算出 code space 基址

**目的**：把题目给的 leak 换算成 code space 的页对齐基址。

**命令**：

```python
from pwn import *
context.arch = "amd64"
io = process("./chall")
leak = u64(io.recvn(6).ljust(8, b"\x00"))      # 常见 6 字节部分覆盖
base = leak & ~0xfff                            # 先页对齐
log.info(f"leak={leak:#x} page_base={base:#x}")
# 用已知偏移试探：读回 8 字节，命中 wasm 魔数或 WasmCode 头即视为正确
io.send(p64(base + OFF_READ))
```

**失败分支**：读回全 0 或 SIGSEGV → 说明基址算错或该页未被提交（code space 按需 commit，未提交页访问即崩）；改用"从 NativeModule 指针逐级解引用"的路线，或在 gdb 里 `info proc mappings` 直接量出匿名 RX 段。

### Step 3：判断写保护档位，决定要不要 race

**目的**：确认目标走 mprotect、PKU 还是 APRR，从而选择"直接写"还是"抢窗口"。

**命令**：

```bash
sudo strace -f -e trace=mprotect,pkey_mprotect -p $PID 2>&1 | grep -i wasm
sudo bpftrace -e 'tracepoint:syscalls:sys_enter_mprotect /pid=='''$PID'''/ { printf("%llx %llx %d\n", args->start, args->len, args->prot); }'
```

**失败分支**：`strace` 看不到任何 `mprotect`，但代码页确实是 RX → 大概率是 PKU 档（切换不产生系统调用），改抓 `wrpkru` 指令或用 gdb 读 `PKRU`；若在 Apple Silicon 上连 `MAP_JIT` 都没建立，说明宿主没有 JIT entitlement，本路线直接放弃。

### Step 4：写入并触发

**目的**：用最小原语验证"写进去的字节确实被执行"，再放大成 shellcode。

**命令**：

```python
payload = asm(shellcraft.amd64.linux.write(1, b"PWN\n", 4) + shellcraft.amd64.linux.exit(0))
assert len(payload) < 0x400
# 只做"写 + 调导出函数"两个动作，不构造任何加载器
io.send(p64(code_space + 0x100))
io.send(payload)
io.sendline(b"call_export_1")
print(io.recvrepeat(2))
```

**失败分支**：打印出 `PWN` 但随即崩溃 → 说明执行成功、返回路径坏了，换 `exit` 结尾或直接 `jmp` 回合法函数；完全没输出且无崩溃 → 写到了未提交页或偏移落在元数据里，用 `perf inject --jit` 对回函数边界后重试。

### Step 5：稳定化与检测面收敛

**目的**：把一次性利用变成可重复利用，并知道自己留下了什么痕迹。

**命令**：

```bash
# 记录每次成功/失败时的映射状态，便于对比
for i in $(seq 1 20); do python3 exp.py >/dev/null 2>&1 && echo ok || echo fail; done
cat /proc/$PID/maps | awk '$2 ~ /x/ && $6 == "" {print}'   # 匿名可执行映射
```

**失败分支**：成功率低于三成 → 十有八九是 race 没打准，改用"先占位、后触发"的两段式（先让目标自己进入编译，再在同一窗口里写）；若检测侧已经报"匿名 RX 映射"，说明痕迹主要在 maps 与 `perf` 的 JIT dump 里，收敛方向是让写入落在**已有合法代码页**而非新建映射。

## 常见变体与绕过

1. **jitless 目标**：V8 在 jitless 下不暴露 wasm，code space 不存在。转而打解释器：伪造 `WasmInstanceObject` 的 `memory_start` 与 `memory_size`，做线性内存的任意读写。
2. **写窗口 race**：目标每次编译新函数时才短暂 RW。做法是循环触发 `WebAssembly.compile`，在高频编译期持续写；失效条件是引擎改成一模块一次提交。
3. **PKU 档绕过**：`pkey_mprotect` 只改页的 key，真正生效的是 `PKRU`。拿到任意写后可先改 `PKRU`（`wrpkru` gadget），再正常写代码页；若 CPU 不支持 PKU 则此路不通。
4. **Apple Silicon MAP_JIT**：`pthread_jit_write_protect_np(0)` 之后写，再 `(1)` 恢复。需要进程本身有 JIT 权限，CTF 里常见于"给了一个带 entitlement 的宿主"。
5. **wasm3/WAMR 解释器**：无 JIT、无 code space。打操作数栈溢出覆盖函数表项，或改 `m3_Func`/`wasm_func_inst` 的 type 指针做类型混淆。
6. **wasmtime/Cranelift**：JIT 代码在自己的 `mmap(PROT_EXEC)` 段里，写保护策略比 V8 松。定位靠 `InstanceHandle`/`VMFunctionBody`，注意版本间结构差异极大。
7. **只读场景换 ROP**：代码页完全不可写时，不动代码，改栈上的返回地址或 `WasmCode` 的常量池指针，用已有 gadget 完成 `mprotect` + `read`。
8. **Node 内嵌 V8**：`node --no-wasm-write-protect-code-memory` 只在调试构建或允许该 flag 的版本上生效；生产 Node 上该 flag 可能被忽略，需实测。
9. **嵌入式无 MMU**：WAMR 跑在 MCU 上时 W^X 不存在，代码段直接可写，但地址空间小、没有 `mprotect`，只能改函数指针表。
10. **渲染进程沙箱内 RCE**：即使拿到 shellcode 执行，仍在 Chrome 沙箱内。下一步是 Mojo IPC 或 `--no-sandbox` 判读，不在本文范围内。
11. **`PT_GNU_STACK` 为 RWX 的嵌入式目标**：栈与代码段同权限，W^X 不存在，但也常常没有可用的 `mprotect`，只能改函数指针表或直接跳栈。

## 工具与脚本模板

1. `wasm2wat --enable-all module.wasm`：反汇编成可读文本，先看 export 与 start。
2. `wasm-objdump -x -d module.wasm`：段表 + 反汇编，定位函数体偏移。
3. `wasm-tools print module.wasm`：新版工具链，输出更接近规范语法。
4. `node --v8-options | grep -i wasm`：列出当前 V8 的 wasm 相关开关，确认写保护开关名。
5. `gdb -p $PID` + `info proc mappings`：直接量匿名 RX 段基址与大小。
6. `perf record -e cycles:u` 后 `perf inject --jit`：把 JIT 代码映射回 wasm 函数名。
7. `strace -f -e trace=mprotect,pkey_mprotect`：抓写保护切换，判断档位。
8. `bpftrace` 一行式：统计 mprotect 频率，估算 race 窗口宽度。
9. `rr record ./chall` + `rr replay`：写窗口是瞬态的，录下来才能反复对齐。
10. `checksec --file=./chall`：看 CET/IBT/SHSTK 属性，决定跳表写入值要不要带 `endbr64`。
11. `pwntools`：`asm(shellcraft...)` 生成最小验证载荷，`ROP` 做只读场景的迁移。
12. `seccomp-tools dump ./chall`：确认执行后能否直接 `execve`，否则改 orw。

```python
#!/usr/bin/env python3
# wasm_wx_probe.py — 只读探针：解析 .wasm 段表，并列出目标进程的匿名可执行映射
# 用法: python3 wasm_wx_probe.py module.wasm [pid]
import os
import re
import struct
import sys

SECTION = {0: "custom", 1: "type", 2: "import", 3: "func", 4: "table", 5: "memory",
           6: "global", 7: "export", 8: "start", 9: "element", 10: "code", 11: "data"}


def walk_sections(buf):
    """按 wasm 二进制格式顺序走段，返回 (段名, 偏移, 长度)。"""
    assert buf[:4] == b"\x00asm", "不是 wasm 二进制"
    assert struct.unpack("<I", buf[4:8])[0] == 1, "只支持 wasm 版本 1"
    off, out = 8, []
    while off < len(buf):
        sid = buf[off]
        off += 1
        shift = val = 0
        while True:                      # LEB128 变长长度
            b = buf[off]
            off += 1
            val |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        out.append((SECTION.get(sid, f"id{sid}"), off, val))
        off += val
    return out


def anon_exec(pid):
    """读 /proc/<pid>/maps，挑出无 pathname 的可执行映射（JIT/code space 候选）。"""
    rows = []
    with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.split(None, 5)
            lo, hi = parts[0].split("-")
            perm = parts[1]
            path = parts[5].strip() if len(parts) > 5 else ""
            if "x" in perm and path == "":
                rows.append((int(lo, 16), int(hi, 16), perm))
    return rows


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: wasm_wx_probe.py <module.wasm> [pid]")
    blob = open(sys.argv[1], "rb").read()
    print(f"[*] {sys.argv[1]} 共 {len(blob)} 字节")
    for name, off, size in walk_sections(blob):
        print(f"    段 {name:<8} off=0x{off:<8x} size=0x{size:x}")
    if len(sys.argv) > 2:
        pid = int(sys.argv[2])
        hits = anon_exec(pid)
        for lo, hi, perm in hits:
            print(f"[*] 候选 code space 0x{lo:x}-0x{hi:x} {perm} 大小={hi - lo:#x}")
        print(f"[*] 共 {len(hits)} 段匿名可执行映射")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 写入后调用导出函数毫无反应，也不崩溃 | 写到了未提交（未 commit）的 code space 页 | `info proc mappings` 看该页是否 `--p`；只写已提交段 |
| `mprotect(PROT_WRITE)` 返回 EACCES 或直接崩 | 代码页被 PKU 保护，页表权限是 RW 但 PKRU 禁止写 | gdb `p $pkru`，或看是否出现 `wrpkru` 指令 |
| 覆盖跳表后跳到合法函数仍崩 | 跳表项要求目标带 `endbr64`（CET IBT） | `objdump -d` 看目标首字节；`checksec` 看 SHSTK/IBT |
| 用 6 字节 leak 算出的基址差 0x1000 的整数倍 | code space 不是按 4 KB 对齐，可能按更大粒度预留 | 用两三个不同 leak 交叉算，取公因子 |
| 本地能打通，远程必崩 | 远程是 `--jitless` 或不同 V8 小版本，结构体偏移变了 | 远程先跑一次 `node --v8-options`（若有）或从崩溃地址反推 |
| `perf inject --jit` 没有函数名 | 缺 `--jitdump` 或 JIT 代码被写保护挡住采样 | 用 `--no-wasm-write-protect-code-memory` 的调试构建复现 |
| 改了 `instruction_start` 却执行旧代码 | 命中的是 TurboFan 优化版，Liftoff 那份已废弃但仍在 | 打印两份 `WasmCode` 地址，确认哪份被 jump_table 引用 |
| 线性内存越界读写只碰到 guard page | 越界在 reservation 内，没跨到宿主堆 | 对比线性内存基址与 NativeModule 地址高位是否一致 |

## 进阶方向

- **写窗口的时序建模**：把 `CodeSpaceWriteScope` 的进入/退出当成临界区，用 bpftrace 统计窗口宽度，得到 race 成功率的理论上界。
- **CPT/沙箱时代的替代原语**：堆内指针失效后，转向"改 wasm 常量池"与"改 signature 做类型混淆"，参考 `pwn-wasm-runtime.md` 里的类型混淆手法。
- **解释器与 JIT 的同构性**：wasm3/WAMR 的表项结构与 V8 跳表在语义上等价，把两者的偏移表做成对照，见 `pwn-wasm-runtime.md`。
- **跨引擎对比**：SpiderMonkey 的 wasm baseline/ion 与 V8 的 Liftoff/TurboFan 在写保护策略上的差异，是 2026 年仍未统一的面。
- **检测侧**：`RtlVirtualUnwind` 式的调用栈归因思路同样适用于 JIT 帧，JIT dump 与 maps 的异常组合是最稳的特征。
- **向下衔接**：拿到执行后的沙箱逃逸见 `pwn-chrome-sandbox-ipc.md`，堆侧原语见 `pwn-v8-heap-sandbox.md`。

## 参考来源

- V8 源码 `src/common/code-memory-access.h`：CodeSpaceWriteScope 的抽象与平台分档，<https://chromium.googlesource.com/v8/v8/+/f9c6c0a43190614e2e7ba9b4431d639693acfa2d/src/common/code-memory-access.h>（访问于 2026-12-14）
- V8 wasm 侧 `src/wasm/code-space-access.h`：MAP_JIT 与 `SwitchMemoryPermissionsToWritable` 的具体实现，<https://github.com/v8/v8/blob/dc712da548c7fb433caed56af9a021d964952728/src/wasm/code-space-access.h>（访问于 2026-12-14）
- v8:11714 `[wasm] Write-protection of generated code with PKEYs/PKU` 讨论串，<https://groups.google.com/g/v8-reviews/c/vQyf4P407zc>（访问于 2026-12-14）
- WebAssembly Core Specification（1.0/2.0），段与指令语义的权威定义，<https://webassembly.github.io/spec/core/>（访问于 2026-12-14）
- V8 官方博客 Jitless 模式说明，<https://v8.dev/blog/jitless>（访问于 2026-12-14）
- Apple 开发者文档 `com.apple.security.cs.allow-jit` entitlement，MAP_JIT 的前置条件，<https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-jit>（访问于 2026-12-14）
- Linux `pkey_mprotect(2)` 手册页，PKU 路径的系统调用语义，<https://man7.org/linux/man-pages/man2/pkey_mprotect.2.html>（访问于 2026-12-14）
- WebAssembly Binary Toolkit (wabt)，`wasm2wat`/`wasm-objdump` 上游，<https://github.com/WebAssembly/wabt>（访问于 2026-12-14）
