---
title: "CTF Pwn - XFG 合法目标复用"
categories: ["pwn"]
topics:
  - "XFG 原型哈希的构造"
  - "分发器与快速失败路径"
  - "同原型合法目标枚举"
  - "复用后的参数与调用约定"
  - "CFG 族缓解的分层边界"
signals:
  - "间接调用前出现 mov r10, imm64 形式的常量"
  - "二进制引用了 __guard_xfg_dispatch_icall_fptr"
  - "函数入口前 8 字节是看似随机的 dq 常量"
  - "崩溃码固定为 0xC0000409 且发生在间接调用点"
  - "PE 头显示 GUARD_CF，但调用点行为与普通 CFG 不同"
  - "同一模块内存在大量同哈希的函数入口常量"
  - "静态工具识别出 /guard:xfg 编译标记"
  - "目标在 Win10 上正常、在 Win11 上直接终止"
load_when: "题目或样本出现 XFG 快速失败、间接调用被拦截，或需要挑选可复用的合法调用目标时加载本文"
---

# CTF Pwn - XFG 合法目标复用

> **适用版本**：Windows 11 22H2 至 25H2（XFG 主战场）；MSVC 19.27.29112 起可编译；Win10 无 XFG
> **最后更新**：2026-12-14
> **覆盖**：XFG 与 CFG 的差别、原型哈希构造与可枚举空间、分发器失败路径、同原型复用、参数语义、检测边界
> **参考**：29b Enterprises（2024-02-03）、ea/xfg_analyzer、Connor McGarr 的 XFG 分析
> **边界**：传统 CFG 位图绕过见 `pwn-windows-cfg-bypass.md`；CET/shadow stack 见 `pwn-cet-shadow-stack.md`；异常链侧见 `pwn-windows-veh-exception.md`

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

XFG 的判据很硬：间接调用点带一个 64 位常量，被调用函数入口前还有一个 64 位常量。两个常量成对出现，基本没有第二种解释。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 间接调用前是 `mov r10, imm64` | 注释器把原型哈希塞进了 r10 | 提取该常量，它就是「允许的签名」 |
| 调用目标是 `__guard_xfg_dispatch_icall_fptr` | 走 XFG 分发器而非裸间接调用 | 读分发器实现确认比较逻辑 |
| 函数入口前 8 字节是 `dq <hash>` | 该函数带 XFG 类型元数据 | 用哈希反查函数原型 |
| 压栈顺序不符常规调用 | 可能是哈希经栈传递的变体 | 反汇编入口附近确认 |
| 崩溃码 `0xC0000409` 且 Rip 在分发器内 | 快速失败，不是内存破坏 | 别去调堆，转去对哈希 |
| PE 头 `GUARD_CF` 位为 1，但调用点有 r10 装载 | CFG 与 XFG 共存，XFG 生效 | 按 XFG 规则处理 |
| 同模块里大量重复的入口前常量 | 函数原型高度同构（如 `void(void*)`） | 复用面很大，优先找这类哈希 |
| Win10 上正常、Win11 上直接终止 | XFG 只在 Win11 上启用分发 | 换环境复现，别改载荷 |
| 工具报 `/guard:xfg` | 编译期就决定了校验方式 | 用 xfg_analyzer 建立哈希表 |
| 直接 `call` 与 `jmp` 都不受影响 | XFG 只覆盖间接调用点 | 想清「能不能改成直接调用」 |

## 核心知识点

### XFG 与传统 CFG 的差别

- CFG 校验的是「目标地址是否在合法目标位图里」，粒度是地址集合；XFG 校验的是「目标函数原型是否与被调用点声明的原型一致」，粒度是**类型签名**。
- CFG 的绕过面很宽：任何被登记为合法的函数入口、任何 JIT 注册页、任何未插桩模块的地址都可用；XFG 把「任意合法入口」收紧成「同原型入口」。
- 二者共用同一个失败码 `0xC0000409`（快速失败），所以只看崩溃码分不清；必须看调用点有没有 `r10` 装载、目标是不是分发器。
- XFG 只作用于**间接调用点**；直接调用、`ret`、`jmp`、ROP/JOP 都不经过它。这是它最大的边界。
- XFG 是**按函数**下元数据的：只有被插桩的函数才有入口前的哈希；未插桩模块（老 DLL、手写汇编、JIT 页）没有签名可比。
- 与 EHCONT（`/guard:ehcont`，Win10 20H1 起）互补：EHCONT 管异常展开的目标合法性，XFG 管间接调用的原型合法性，两者都不管数据流。

### 原型哈希的构造与可枚举空间

- 哈希是「函数原型编码」的 SHA-256 截断到 8 字节，不是随机数，因此**可复现、可枚举**。
- 编码包含：参数个数（32 位）、每个参数的类型（先 qualifier 字节，再 type group 字节，再递归的类型描述）、可变参数标记、调用约定、返回类型。
- 基础类型有固定取值，例如 `void=0xe`、`int=0x7`、`char=0x1`、`float=0x11`、`double=0x12`；指针是递归结构，指向基类型。
- 结构体、联合、枚举走同一「类」编码，且**类型名逐字进入哈希**——同名不同定义、同定义不同名，哈希都不同。
- 实测规模：`ntdll` 1564 个函数只有 995 个唯一哈希，说明大量函数共享常见原型（`void(void*)` 一类）。
- 暴力枚举的有效性：以不超过 3 个参数的常见原型去撞，可恢复约 131 个唯一哈希（约 13%）；参数越多、类型越怪，撞中的概率越低。
- 举例：`int test(void*)` → `0x719a5e10e1b2`；`void f()` → `0x85f13e9656da`；`0xc76c585af171` 对应 `char RtlSetUserValueHeap(void*, unsigned long, void*, void*)`。

### 分发器与失败路径

- 编译产物形态固定：`mov r10, <8 字节哈希>` → `call cs:__guard_xfg_dispatch_icall_fptr`（或经栈传递的等价序列）。
- 分发器取出目标地址，读取目标入口**前 8 字节**的 `dq`，与 `r10` 比较；相等才跳转，不等则走快速失败。
- 失败表现是进程终止（`0xC0000409`），没有异常可捕获、没有回退路径；这也是它比 CFG「更吵」的原因——调试器里一眼能看到终止点。
- 分发器对目标位置有要求：哈希在入口前 8 字节，意味着分发器认定的是「函数起始」这一位置，从函数中间进入不会被接受。
- 分发器本身是模块里的一个指针槽，可写原语下可被改写——这是 CFG 族最经典的绕过，XFG 没有消除它。
- 间接调用若目标是未插桩模块（无哈希元数据），分发器行为取决于系统对「无元数据」的处理，实际中这类目标更容易被接受，是重要的复用面。

### 合法目标复用：同原型集合

- 「合法目标复用」的本质是：**任何与该调用点原型哈希相同的函数入口**都是合法目标，哪怕它语义完全不同。
- 因此攻击者可把「调用 `void f(void* src)`」重定向到「调用 `void g(void* user_buf)`」，只要签名一致，XFG 完全放行。
- 复用面的大小由哈希分布决定：越常见的原型，候选越多。`void(void*)`、`int(void*, int)` 这类原型在 `ntdll`/`kernel32` 里成片存在。
- 枚举方法有两种：静态扫入口前的 `dq`（找所有带元数据的函数），或按哈希反查（先用 `xfg_analyzer` 建立符号表，再按哈希过滤）。
- 复用不是「任意跳转」：目标必须是函数起始、必须真的有匹配哈希；想复用中间指令或 gadget，只能走 `jmp`/`ret`，那已经不经过 XFG。
- 对 CTF 而言，常见的胜法是「找一个签名相同但语义宽松的函数做跳板」，把原来被拦的间接调用变成合法调用，再借它的参数处理拿到读写或信息泄露。

### 复用之后的参数语义与调用约定

- XFG 只校验签名，不校验参数**值**：调用点传什么，被复用函数就收到什么，类型对得上、语义完全不对。
- x64 前四个整数参数在 `Rcx/Rdx/R8/R9`，浮点在 `Xmm0–3`，第 5 个起在栈上（`Rsp+0x28` 起）；复用时要按**目标函数**的预期去摆参数，而不是按原调用点。
- 返回类型相同不代表返回语义相同：`char` 型复用目标的返回值可能是错误码，调用方却当成功标志用。
- 结构体参数按值/按引用差异会直接改变读写的内存范围，这是复用最容易踩的坑：签名里是 `void*`，目标可能当 `FILE*` 或 `size_t*` 用。
- 调用约定（`__cdecl`/`__stdcall`/`__fastcall`/成员函数的 `this`）都进了哈希，所以「看着像」的函数可能根本不在同一哈希桶里。
- 复用后若还要继续执行原逻辑，必须保证栈平衡与 `r10` 不被目标函数破坏性使用；分发器已在跳转前消费了 `r10`，一般无需还原。

### 检测面与稳定性边界

- 崩溃形态是稳定信号：`0xC0000409` + 终止在分发器，WER/事件日志里会留下痕迹。
- 静态侧：入口前 8 字节常量密度、`r10` 装载模式、`__guard_xfg_dispatch_icall_fptr` 引用，三者组合即可判定。
- 动态侧：任意「签名合法但语义离谱」的调用序列本身就是异常行为，与 API 调用图比对即可发现。
- 稳定性边界：XFG 依赖编译期插桩与运行期系统支持，Win10 目标上根本不存在该校验——同一份样本在两个系统上表现不同，是最容易被误判为「环境问题」的坑。
- 与 CET 的交互：XFG 不影响 `ret`，但 CET 会拦 `ret` gadget；两者叠加时，能用的收尾方式只剩「直接改 Rip」与 `jmp`。
- 与调用的层次：XFG 不覆盖从内核回调回用户态、也不覆盖 `NtContinue` 恢复的上下文——异常路径依旧是自由通道。

### 时效性：当前版本窗口与失效分层

| 能力/缓解 | 引入版本 | 当前状态 | 被谁取代/影响 |
| --- | --- | --- | --- |
| CFG（`/guard:cf`） | Win8.1+ / VS2015 | 可用，位图校验 | 被 XFG 在原型维度加强 |
| XFG（`/guard:xfg`） | Win11 22H2+ / MSVC 19.27.29112+ | 可用，仅覆盖插桩的间接调用 | 未覆盖直接调用、ROP、未插桩模块 |
| kCFG（内核 CFG） | Win10 1709+ | 可用 | 驱动侧对应物，与用户态 XFG 独立 |
| EHCONT（`/guard:ehcont`） | Win10 20H1+ | 可用，只在启用 CET 的进程生效 | 管异常展开，不管间接调用 |
| 用户态 CET shadow stack | Win10 20H1 支持，需 CETCOMPAT | 条件可用 | `ret` 收尾失效，见 `pwn-cet-shadow-stack.md` |
| 内核 shadow stack | Win11 24H2 公开研究 | 可用（内核面） | 压缩内核 ROP，不影响用户态 XFG 绕过 |
| ACG（动态代码策略） | Win10 1709+ | 可用 | 拦新可执行页，不拦「复用合法入口」 |

结论：XFG 在 2022–2026 的演进方向是「把合法目标从地址集合收紧到类型集合」，但它仍然只守间接调用这一个门口；复用同原型函数、绕过未插桩模块、改写分发器指针这三条在 2024–2026 都仍然成立。

## 攻击链与解题流程

### Step 1 判定 guard 模式

**目的**：先确定目标是 CFG-only 还是 CFG+XFG，避免用错绕过手册。
**命令**：`dumpbin /headers` 看 `GUARD_CF` 位；再在反汇编里搜 `__guard_xfg_dispatch_icall_fptr` 与 `mov r10,` 模式。
**失败分支**：只有位图无 r10 装载 → 按 CFG 处理，转 `pwn-windows-cfg-bypass.md`；r10 出现但目标无符号 → 可能是内联分发，仍需按 XFG 处理。

### Step 2 提取调用点的哈希与原型

**目的**：知道「这个调用点允许什么签名」，这是一切复用的前提。
**命令**：用本文脚本枚举 `49 BA`（`mov r10, imm64`）后跟 `FF 15`（`call [rip+disp]`）的序列，导出全部哈希及出现次数。
**失败分支**：脚本命中过多 → 缩小到出问题的调用点地址，只取该处常量；命中为零 → 序列被编译器重排，改看反汇编上下文。

```powershell
# 只看某一处调用点附近的字节（WinDbg）
# 0:000> u /c 8 <call_site>
# 0:000> ? poi(<call_site>)        # 目标地址
# 0:000> dq <target>-8 L1          # 目标入口前 8 字节 = 该函数哈希
```

### Step 3 枚举同哈希的合法目标

**目的**：找到一个「签名相同、语义可控」的函数，作为复用候选。
**命令**：用 `xfg_analyzer`（Binary Ninja）导出 `哈希 → 函数` 表；或在二进制里扫入口前的 `dq` 常量，按 Step 2 的哈希过滤。
**失败分支**：无候选 → 说明该原型较冷门，改走未插桩模块或分发器指针；候选太多 → 优先挑参数可被控制、返回值可控、无副作用的函数。

### Step 4 构造复用调用

**目的**：把参数按被复用函数的语义摆好，让 XFG 放行且目标函数按预期工作。
**命令**：按目标函数原型重排 `Rcx/Rdx/R8/R9` 与栈参数；必要时先泄漏一次以确认指针有效性。
**失败分支**：仍然 `0xC0000409` → 目标不是该哈希（或不是函数起始）；进入了但崩溃 → 参数语义不符（类型对、含义错），回到 Step 3 换目标。

### Step 5 验证与稳定性

**目的**：确认复用在目标系统上可重复、不依赖调试器状态。
**命令**：在干净进程里跑三次，记录每次的目标函数与参数；换 Win10 环境再跑一次做对照。
**失败分支**：Win10 正常、Win11 失败 → 说明是 XFG 而非逻辑问题，别去改载荷；偶发失败 → 候选函数依赖全局状态（如初始化顺序），换无状态目标。

## 常见变体与绕过

1. **同原型直接复用**：把目标换成签名相同的另一个函数；失效于目标函数有前置状态检查。
2. **参数混淆复用**：签名相同但含义不同，借目标函数的宽松处理做读写；失效于调用方对返回值再做校验。
3. **借未插桩模块**：跳到没有 XFG 元数据的 DLL/手写汇编页；失效于该模块本身也被 XFG 插桩。
4. **改写分发器指针**：把 `__guard_xfg_dispatch_icall_fptr` 指向自己的实现；失效于需要写原语与可执行页。
5. **JIT 合法注册**：用 `PAGE_TARGETS_INVALID` + 注册 API 把自己页登记为合法目标；失效于 ACG 禁止动态代码。
6. **改为直接调用**：把间接调用点改写为直接 `call`；失效于目标地址运行时才确定（ASLR/解析）。
7. **改走 `ret`/`jmp`**：完全绕开间接调用；失效于 CET shadow stack（`ret`）与栈保护。
8. **从受保护调到未保护**：利用保护边界的模块差异；失效于全模块统一插桩。
9. **函数入口前伪造哈希**：在可写内存里自建「哈希 + 代码」布局；失效于需要写原语 + 可执行权限。
10. **哈希碰撞**：找与原签名哈希相同的另一个原型（概率极低，实用价值有限，但能说明哈希不是密码学边界）。
11. **EHCONT/CFG 组合绕过**：只在异常路径上做文章；失效于 EHCONT 在 CET 进程里生效。
12. **ARM64 对应物**：BTI/PAC 承担类似角色，复用面按签名/指针认证区分；跨架构复现前先确认缓解栈。

## 工具与脚本模板

| 工具/命令 | 用途 | 备注 |
| --- | --- | --- |
| `dumpbin /headers` | 看 `GUARD_CF` 与加载配置 | 最快的第一步 |
| `dumpbin /imports` | 找分发器引用 | 需要符号或按名匹配 |
| Binary Ninja + `xfg_analyzer` | 建立 `哈希 → 函数` 表 | 官方插件，见参考 |
| IDA Pro | 手动核对 `r10` 装载 | 配合脚本批处理 |
| WinDbg `dq <fn>-8 L1` | 现场读函数哈希 | 与调用点常量比对 |
| WinDbg `!analyze -v` | 确认 `0xC0000409` 来源 | 看 Rip 是否在分发器 |
| x64dbg | 单步间接调用 | 观察 r10 与目标 |
| `objdump -d` / `llvm-objdump` | Linux 侧反汇编 | CTF 主机常规 |
| `rabin2 -zz` / `-i` | 字符串与导入 | 快速定性 |
| Flare FLOSS | 找哈希常量上下文 | 常量表辅助 |
| 本文脚本 `xfg_scan.py` | 枚举调用点哈希与同哈希入口 | 只读，无依赖 |
| WER / 事件查看器 | 崩溃归因 | 生产环境检测点 |

可直接跑的只读脚本（提取调用点哈希，并扫出带同哈希元数据的函数入口）：

```python
#!/usr/bin/env python3
# xfg_scan.py —— 只读：枚举 XFG 调用点哈希，并找出同哈希的函数入口候选
# 用法：python xfg_scan.py sample.exe [目标哈希(hex)]
import struct
import sys


def sections(buf):
    """解析 PE 节表，返回 [(VA, 大小, 文件偏移)]；非 PE 返回 []"""
    if buf[:2] != b"MZ":
        return []
    e = struct.unpack_from("<I", buf, 0x3C)[0]
    if buf[e:e + 4] != b"PE\0\0":
        return []
    nsec = struct.unpack_from("<H", buf, e + 6)[0]
    optsz = struct.unpack_from("<H", buf, e + 20)[0]
    base = e + 24 + optsz
    out = []
    for i in range(nsec):
        o = base + 40 * i
        vsz, va = struct.unpack_from("<II", buf, o + 8)
        rsz, raw = struct.unpack_from("<II", buf, o + 16)
        out.append((va, max(vsz, rsz), raw))
    return out


def call_hashes(buf, secs):
    """49 BA <imm64> FF 15 <disp32> = mov r10, hash; call [rip+disp]"""
    hits = {}
    for va, size, raw in secs:
        data = buf[raw:raw + size]
        for i in range(len(data) - 14):
            if data[i:i + 2] == b"\x49\xba" and data[i + 10:i + 12] == b"\xff\x15":
                h = struct.unpack_from("<Q", data, i + 2)[0]
                hits.setdefault(h, []).append(va + i)
    return hits


def entries_with(buf, secs, h):
    """扫 dq <h> 的位置，其 +8 即候选函数入口"""
    pat = struct.pack("<Q", h)
    out = []
    for va, size, raw in secs:
        data = buf[raw:raw + size]
        pos = data.find(pat)
        while pos != -1:
            if pos % 8 == 0:
                out.append(va + pos + 8)
            pos = data.find(pat, pos + 1)
    return out


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("用法: python xfg_scan.py <pe文件> [哈希hex]")
    buf = open(sys.argv[1], "rb").read()
    secs = sections(buf)
    if not secs:
        sys.exit("不是有效的 PE 文件")
    hits = call_hashes(buf, secs)
    print(f"调用点哈希数: {len(hits)}")
    for h, sites in sorted(hits.items(), key=lambda kv: -len(kv[1]))[:10]:
        print(f"  {h:#018x}  出现 {len(sites)} 次  首个站点 {sites[0]:#x}")
    if len(sys.argv) > 2:
        h = int(sys.argv[2], 16)
        cand = entries_with(buf, secs, h)
        print(f"哈希 {h:#018x} 的入口候选: " +
              (", ".join(hex(x) for x in cand[:10]) if cand else "无"))
```

配套检查：`dumpbin /headers x.dll | findstr /i "guard"` 与 `dumpbin /imports x.dll | findstr /i xfg`，两条一起看能快速区分「只有 CFG」与「CFG+XFG」。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 一调用就 `0xC0000409` | 哈希不匹配（目标不是该签名） | `dq <fn>-8` 与调用点常量比对 |
| 目标函数签名对、仍然失败 | 目标不是函数起始（哈希只在入口前） | 反汇编确认入口边界 |
| 换了系统行为完全不同 | Win10 无 XFG，校验根本不发生 | 在两套系统上各跑一次 |
| 复用后进程静默退出 | 目标函数内部快速失败（如参数为空） | 单步跟到目标首指令后 |
| 以为 `ret` gadget 可用 | XFG 不管 `ret`，但 CET 会拦 | 查进程 CETCOMPAT 与影子栈 |
| 静态扫到哈希却找不到函数 | 常量在数据段/未对齐 | 按 8 字节对齐过滤，或换 `xfg_analyzer` |
| 复用候选全部带副作用 | 只看签名不看语义 | 逐个核对目标函数的全局状态依赖 |
| 改了调用点后崩溃位置漂移 | 改的是指令而非目标地址，长度不一致 | 核对重定位与指令长度 |

## 进阶方向

- 哈希表的工程化：把 `ntdll`/`kernel32`/`user32` 的 `哈希 → 函数` 表固化成离线资产，比每次现场枚举快得多；`xfg_analyzer` 是现成起点。
- 与 CFG 的分层：先把「位图合法性」与「原型合法性」分开建模，再谈组合绕过；两者混在一起会得出「XFG 无法绕过」的错误结论。
- 与 CET 的叠加：XFG + shadow stack 时代，收尾方式收敛到「直接改 Rip」与 `jmp`；`ret` 只能用于非 CET 进程。
- 与 kCFG/内核 XFG 的对照：用户态经验不能平移，驱动侧的目标集合由 `ntoskrnl` 自己的表决定。
- 与调用栈检测的联动：复用合法入口后调用栈看起来是「正常模块 + 正常返回地址」，这对栈归因检测是天然优势，可参考 LACUNA 类研究。
- 与 ARM64 的对照：BTI/PAC 在「目标集合」这件事上承担相同职责，理解它们的差异有助于写出跨架构可用的判据。

## 参考来源

- [Inside XFG: Type-Based Indirect Call Verification（29b Enterprises，2024-02-03）](https://blog.29b.net/dispatches/xfg/)（访问于 2026-12-14）
- [ea/xfg_analyzer：XFG 原型哈希分析插件（Binary Ninja）](https://github.com/ea/xfg_analyzer)（访问于 2026-12-14）
- [Exploit Development: Between a Rock and a (Xtended Flow) Guard Place: Examining XFG（Connor McGarr）](https://connormcgarr.github.io/examining-xfg/)（访问于 2026-12-14）
- [Control Flow Guard for platform security（Microsoft Learn，2024-12-17 更新）](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard)（访问于 2026-12-14）
- [/guard (Enable Control Flow Guard)（Microsoft Learn，2025-10-03 更新）](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard)（访问于 2026-12-14）
- [Investigating Kernel Mode Shadow Stacks on Windows（Connor McGarr，2025-02-03）](https://connormcgarr.github.io/km-shadow-stacks/)（访问于 2026-12-14）
- [CrowdStrike Investigates the Threat of Patchless AMSI Bypass Attacks（2025-06-17）](https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/)（访问于 2026-12-14）
