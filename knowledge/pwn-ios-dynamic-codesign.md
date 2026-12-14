---
title: "CTF Pwn - iOS dynamic-codesigning 权限"
categories: ["pwn"]
topics:
  - "dynamic-codesigning 授权与 MAP_JIT 的关系"
  - "AMFI 校验与内核 CS flags 的分工"
  - "越狱/TrollStore 环境下的授权注入"
  - "未授权进程的 code reuse 与数据面路线"
  - "iOS 14+ 调试放宽路径的失效"
signals:
  - "entitlements 里出现 dynamic-codesigning"
  - "设备上 mmap(PROT_RWX) 返回 EPERM 或直接触发保护崩溃"
  - "崩溃日志带 CODESIGNING 子类型或 Invalid Page 描述"
  - "目标是 WebContent/JavaScriptCore 类系统进程"
  - "设备存在 /var/jb，或 app 由 TrollStore 安装"
  - "PT_TRACE_ME + PT_SIGEXC 后仍无法执行新写入的页"
  - "同一 payload 在模拟器可用、真机崩溃"
  - "arm64e 设备上跳 JIT 页 EXC_BAD_INSTRUCTION"
load_when: "目标为 iOS 进程、需要判断能否执行动态生成的代码、或在越狱/未越狱设备之间出现执行权限差异时加载本文"
---

# CTF Pwn - iOS dynamic-codesigning 权限

> **适用版本**：iOS 12 – iOS 26（iOS 26 于 2025-09 随新机发布）的 arm64/arm64e 设备；越狱环境覆盖 checkm8 设备（A5–A11）与依赖内核漏洞的 A12+ 方案；TrollStore 的可用版本窗口随 CoreTrust 修复情况变化
> **最后更新**：2026-12-14
> **覆盖**：iOS 进程内「执行自己写进去的代码」需要什么授权、由谁校验、在越狱与未越狱设备上分别怎么落地
> **参考**：Saagar Jha《Jailed Just-in-Time Compilation on iOS》、xnu `kern_cs.c`、TrollStore
> **边界**：本文只讨论用户态执行权限与授权注入；内核漏洞利用见 `pwn-ios-xnu-kernel.md`，沙箱与进程隔离见 `pwn-ios-sandbox.md`，macOS 侧的线程相位写法见 `pwn-macos-map-jit.md`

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

- 目标 Mach-O 的签名授权里含 `dynamic-codesigning` → 该进程具备创建 MAP_JIT 区域并执行动态代码的条件；这是 iOS 上最关键的一把钥匙。
- 进程内 `mmap(PROT_READ|PROT_WRITE|PROT_EXEC, MAP_JIT, ...)` 返回 `EPERM`，或第一次取指就触发保护异常 → 授权缺失；别继续尝试别的 mmap 组合，先回读 entitlements。
- 崩溃日志的 `Exception Subtype` 带 `CODESIGNING`、或 `Termination Reason` 指向无效页 → 执行了未签名/未授权页，不是普通 UAF 崩。
- 进程名是 `com.apple.WebKit.WebContent` 或链接了 JavaScriptCore → 系统 JIT 宿主，进程内本来就有可执行 JIT 区域，优先考虑复用。
- 设备上存在 `/var/jb`（rootless 布局），或目标 app 由 TrollStore 安装 → AMFI 校验已被绕过或可注入任意 entitlement，可走「越狱路线」而不是数据面。
- 在 `get-task-allow` 签名下 `ptrace(PT_TRACE_ME)` + `PT_SIGEXC` 仍无法执行新页 → 设备是 iOS 14 及以上，`CS_DEBUGGED` 放宽路径已失效。
- 同一份 payload 在 iOS 模拟器可用、真机崩溃 → 模拟器没有 AMFI 与真机级代码签名约束，模拟器结论不能代表真机。
- arm64e 设备（A12 及以后）上写到 JIT 区域成功、跳过去 `EXC_BAD_INSTRUCTION` → PAC 没签名或落点缺 `bti c`，与授权无关。

## 核心知识点

### 1. dynamic-codesigning 是 iOS 上唯一的「进程内 JIT」授权

iOS 不像 macOS 那样对外提供 `com.apple.security.cs.allow-jit`。要在进程里创建可执行内存并 JIT，需要 `dynamic-codesigning` 这个 entitlement，而它只签发给需要 JavaScriptCore 高性能层的系统进程（例如 WebKit 的 WebContent）。第三方 App Store 应用拿不到它，因此不能在自家进程里执行动态生成的代码，只能以解释器/无 JIT 模式运行 JavaScript。

拿到该授权后，进程可以 `mmap` 带 `MAP_JIT` 的区域并执行其中内容；Saagar Jha 的文章还指出这类进程拥有「jumbo VA space」，即比普通 app 更大的虚拟地址空间（JIT 需要预留大块地址），普通 app 的地址空间受限会直接影响 exploit 布局。

### 2. AMFI 与内核各管一半

`AMFI`（AppleMobileFileIntegrity）负责校验签名与 entitlement，是闭源 kext；内核侧在 `bsd/kern/kern_cs.c` 里维护每个进程的 CS flags（`CS_HARD`、`CS_KILL`、`CS_DEBUGGED`、`CS_REQUIRE_LV` 等），并在 exec、页保护变更、首次取指等路径上配合这些标志做决策。

理解这个分工对 CTF 有用：越狱工具改的是 AMFI 侧或内核侧的策略，而 app 侧的 entitlements 只是「申请」；三者任一不匹配，表现都是 `EPERM` 或保护性崩溃，但修复位置完全不同。

### 3. CS_DEBUGGED：iOS 13 及更早的旁路，iOS 14 起失效

历史技巧是这样的：进程对自己调用 `ptrace(PT_TRACE_ME, ...)` 后，`kern_cs.c` 会把进程标记为 `CS_DEBUGGED`，同时清掉 `CS_KILL`/`CS_HARD`，于是内核不再强杀「执行了未签名代码」的进程；再配合 `PT_SIGEXC` 把异常转成 Mach 消息，就能在调试态下跑自己写的代码。这条路径需要 `get-task-allow`（开发证书），不能上架。

Saagar Jha 在文章末尾（2020-06-24）更新：iOS 14 的初步测试表明该技巧已经失效。写作时按「已封堵」处理，只在 iOS 13 及更早的设备上作为历史背景，不要在现代设备上把它当可用路线。

### 4. 越狱环境：把授权「变成合法」

越狱设备上可用的手段分两类：

1. **绕过 AMFI 校验**：checkm8 系列（A5–A11）在 bootrom 层拿到执行权，可 patch AMFI 或传 `amfi_get_out_of_my_way` 之类参数，使签名/entitlement 校验被跳过。
2. **让安装包自带授权**：TrollStore 借助 CoreTrust 漏洞让系统把任意 IPA 当作合法安装，作者明确写着可以装「带任意 entitlement 的 app」；配合 `ldid -S ent.plist` 重签，就能把 `dynamic-codesigning` 塞进一个普通 app。

两条路线的差别在稳定性：前者跟设备/SoC 绑定，后者跟 iOS 版本绑定（CoreTrust 被修掉后该版本就不可用）。

### 5. iOS 的 JIT 区域没有 macOS 那套线程相位

macOS 用 `pthread_jit_write_protect_np` 做线程级 W^X 切换，而 Apple 的 JIT 文档明确该 API **不在 iOS 提供**。iOS 上带 `dynamic-codesigning` 的进程拿到的是可写可执行的 MAP_JIT 区域（JSC 就是这么用），因此不存在「切相位」这一步；反过来说，macOS 上那套「先切写相位再 memcpy」的经验不能照搬，照搬会编译失败或运行时报符号缺失。

仍然要做的只有一件事：写入后调用 `sys_icache_invalidate(addr, len)` 刷新指令缓存（arm64 的 I/D cache 不coherent）。

### 6. 没有授权时能做什么：code reuse 与数据面

未越狱的普通 app 进程里，页表执行权限不是 exploit 随手能改的：A10/A11 起有 KTRR，A12 起页表受 PPL/SPTM 保护，改页表基本要内核漏洞。所以用户态 exploit 的现实路线是：

- **复用已签名代码**：ROP/JOP 到既有函数与 gadget，或在已映射的可执行段里找「可用的指令序列」；
- **借宿主 JIT 进程**：攻击 WebContent 这类本来就有 JIT 授权的进程，在它的 JIT 区域里落 payload（跨进程，需要相应原语）；
- **数据面**：改对象字段、伪造 vtable/GOT 目标为已签名函数，绕过「必须执行新代码」这一步。

CTF 里若题目目标是普通 app 且设备未越狱，出题人通常会把 flag 放在「数据面可达」的位置，而不是要求你凭空造 RWX。

### 时效性：当前版本窗口与失效分层

- `dynamic-codesigning`（随 iOS JSC JIT 引入）：当前仍存在且有效，但只签发给系统进程；未越狱第三方 app 拿不到 → 状态「条件可用」。
- `CS_DEBUGGED` 放宽执行权限（iOS 13 及更早）：2020-06 的测试显示 iOS 14 起失效 → 状态「已封堵」，被越狱路线取代。
- TrollStore 的「任意 entitlement 安装」（CoreTrust 漏洞，iOS 14.0 起的一段窗口）：按 iOS 版本条件可用，Apple 修复 CoreTrust 后该版本失效 → 状态「按版本失效分层」。
- checkm8 越狱（A5–A11）：bootrom 漏洞不可修复，当前仍可用，但只覆盖老设备 → 状态「可用、设备受限」。
- A12+ 越狱（Dopamine/rootless 等）：依赖具体内核漏洞，按 iOS 小版本分层 → 状态「按版本条件可用」。
- iOS 17/18 与 2025-09 的 iOS 26：签名校验点继续增加，越狱研究集中在内核与 AMFI 绕过；写作窗口内没有公开的「免越狱第三方 JIT」通道，任何声称「普通 App Store 应用可直接 RWX」的结论都应视为过期。

## 攻击链与解题流程

### Step 1：设备与环境指纹

**目的**：先确定「这是不是一台允许实验的设备」，以及目标进程处在哪种签名环境。

**命令**：

```bash
uname -a; cat /System/Library/CoreServices/SystemVersion.plist | plutil -p -
ls -d /var/jb 2>/dev/null; ls /Applications 2>/dev/null | head
# 在 macOS 侧对拿到的 IPA/Mach-O 读授权：
unzip -o -d app_payload chall.ipa >/dev/null && find app_payload -type f -perm +111 | head
```

**失败分支**：没有 ssh/越狱环境 → 只能做静态分析，结论标注「未在真机验证」；`plutil` 不存在 → 直接 `grep -A1 ProductVersion` 读 XML；IPA 加密（App Store 包）→ 先确认是否有解密版本，否则静态分析只能到符号层。

### Step 2：判定目标进程是否持有 JIT 授权

**目的**：把「能不能执行新代码」这个前提钉死，避免后续所有尝试都是无效功。

**命令**：

```bash
# macOS 侧：解析 Mach-O 的 LC_CODE_SIGNATURE -> entitlements blob
python3 check_ios_entitlements.py ./chall_bin
# 设备侧（越狱环境）：以「当前签名」为准，不看原始 app
ldid -e ./chall_bin 2>/dev/null | grep -i dynamic-codesigning
```

**失败分支**：脚本报「无 LC_CODE_SIGNATURE」→ 二进制未签名，设备上不可能被加载；`ldid -e` 与脚本结果不一致 → 二进制被重签过，以 `ldid -e` 为准；出现 `dynamic-codesigning` 但进程仍不能 mmap → 授权被 AMFI 拒绝，检查设备是否真的 patch 了校验。

### Step 3：选定宿主（复用 JIT 进程或注入带授权进程）

**目的**：在没有授权时不要硬造执行页，而是找一个「本来就有 JIT」的宿主。

**命令**：

```bash
# 越狱设备上观察候选宿主与其可执行区域（工具缺失时用 frida 枚举）
ps aux 2>/dev/null | egrep 'WebContent|JavaScriptCore' | head
frida -U -n WebContent -e 'console.log(Process.enumerateRanges("rwx"))' 2>/dev/null
```

**失败分支**：`ps` 看不到系统进程 → 用 `frida-ps -U` 或 `launchctl list`；frida 无法附加 → 缺调试授权，回到 Step 1 确认越狱状态；宿主进程被沙箱隔离 → 改走「注入一个新安装的带授权 app」路线。

### Step 4：写入并执行（越狱环境的最小原语）

**目的**：在拿到授权的进程里验证「写 → flush → 执行」链路，而不是直接上完整 payload。

**命令**：

```c
/* 最小原语：仅越狱/带授权环境可用；iOS 没有 pthread_jit_write_protect_np */
void *p = mmap(NULL, n, PROT_READ | PROT_WRITE | PROT_EXEC,
               MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
if (p == MAP_FAILED) { perror("mmap"); return; }
memcpy(p, sc, n);
sys_icache_invalidate(p, n);   /* arm64 必需 */
((void (*)(void))p)();
```

**失败分支**：`mmap` 报 `EPERM` → 授权未生效（重签后未重装、AMFI 未 patch），回 Step 2；执行 `SIGILL` → 漏了 `sys_icache_invalidate`，先补 flush；`EXC_BAD_INSTRUCTION` → arm64e 的 PAC 问题，转 Step 5 的指针签名检查。

### Step 5：真机验证与证据留存

**目的**：区分「模拟器/调试态可用」与「真机可用」，并记录可复现路径。

**命令**：

```bash
# 拉取崩溃日志（示意，libimobiledevice 或 Xcode Devices 均可）
idevicecrashreport -K -u "$UDID" ./crashes 2>/dev/null
grep -l 'CODESIGNING' crashes/* 2>/dev/null | head
```

**失败分支**：日志里 `CODESIGNING` → 执行了未授权页，回 Step 2/4；`EXC_BAD_INSTRUCTION` → PAC/BTI，见 `pwn-arm64-pac-mte.md`；没有任何崩溃日志但进程消失 → 大概率被 AMFI/系统终止，改用 `log stream` 抓系统侧记录。

## 常见变体与绕过

1. **官方未越狱 + App Store 签名**：无 JIT，只能数据面或复用宿主 JIT 进程。
2. **开发签名 + debugserver（iOS 13 及更早）**：`CS_DEBUGGED` 放宽校验，可执行自写代码；iOS 14+ 失效。
3. **TrollStore 安装的 IPA**：借 CoreTrust 让 app 携带任意 entitlement，进程内 JIT 恢复可用。
4. **checkm8 设备（A5–A11）**：bootrom 级越狱，patch AMFI 后可自由执行；不受 iOS 版本修复影响。
5. **A12+ 的 rootless 越狱**：`/var/jb` 布局，依赖内核漏洞，按 iOS 小版本分层。
6. **复用 WebContent 进程**：借系统 JIT 宿主执行，跨进程原语是代价。
7. **JIT-less 解释器模式**：JSC 在无授权进程里以无 JIT 方式运行，攻击面从「写代码」变成「改解释器状态」。
8. **iOS 模拟器**：无 AMFI 约束，RWX 可用，只能验证逻辑，不能验证执行权限。
9. **重签注入授权**：`ldid -S ent.plist` 把 `dynamic-codesigning` 写进任意二进制，前提是安装侧校验已失效。
10. **内核漏洞路线**：拿到 kernel r/w 后处理 KTRR/PPL 约束再改页表，属进阶且与具体 SoC 强绑定。

## 工具与脚本模板

- `codesign -d --entitlements :-`（macOS 侧）：导出授权 XML，判断是否含 `dynamic-codesigning`。
- `ldid -e` / `ldid -S ent.plist`（设备侧）：读当前签名授权 / 重签注入授权。
- `jtool2 -E`：另一种授权读取方式，适合 `ldid` 版本不匹配时交叉验证。
- `otool -l`：定位 `LC_CODE_SIGNATURE`，确认签名 blob 是否存在。
- `ideviceinfo` / `idevicecrashreport`：设备信息与崩溃日志拉取（libimobiledevice）。
- `frida` / `frida-ps -U` / `Process.enumerateRanges`：设备上枚举进程与内存区域。
- `debugserver` + `lldb`（`process connect connect://...`）：越狱或开发签名下的调试。
- `launchctl list` / `ps aux`：找宿主进程与常驻服务。
- `nm` / `strings`：找 JavaScriptCore/JIT 相关符号，判断宿主能力。
- `plutil`：读写授权 plist，重签前做语法校验。
- `python3 check_ios_entitlements.py ./bin`：下面的只读脚本，直接从 Mach-O 签名超块里抽 entitlements。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从单架构 Mach-O 的代码签名超块中提取 entitlements，只读。

用法：python3 check_ios_entitlements.py /path/to/binary
原理：Mach-O 头 -> LC_CODE_SIGNATURE(0x1d) -> SuperBlob(0xfade0cc0)
      -> 索引表里 type=5(CSSLOT_ENTITLEMENTS) 的 blob -> XML plist。
"""
import plistlib
import struct
import sys

LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSSLOT_ENTITLEMENTS = 5
MAGICS = {
    b"\xcf\xfa\xed\xfe": ("<", 32), b"\xce\xfa\xed\xfe": ("<", 28),
    b"\xfe\xed\xfa\xcf": (">", 32), b"\xfe\xed\xfa\xce": (">", 28),
}


def extract(path):
    data = open(path, "rb").read()
    if data[:4] not in MAGICS:
        return None, "不是单架构 Mach-O（可能是 FAT 或非 Mach-O 文件）"
    endian, hdr = MAGICS[data[:4]]
    ncmds = struct.unpack_from(endian + "I", data, 16)[0]
    off, code_off, code_len = hdr, 0, 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmd == LC_CODE_SIGNATURE:
            code_off, code_len = struct.unpack_from(endian + "II", data, off + 8)
            break
        if cmdsize == 0:
            break
        off += cmdsize
    if not code_off:
        return None, "没有 LC_CODE_SIGNATURE（未签名）"
    blob = data[code_off:code_off + code_len]
    if len(blob) < 12 or struct.unpack_from(">I", blob, 0)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        return None, "签名超块魔数不符"
    count = struct.unpack_from(">I", blob, 8)[0]
    for i in range(count):
        btype, boff = struct.unpack_from(">II", blob, 12 + i * 8)
        if btype != CSSLOT_ENTITLEMENTS:
            continue
        length = struct.unpack_from(">I", blob, boff + 4)[0]
        return blob[boff + 8: boff + length], None
    return None, "没有 entitlements blob"


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 1
    ent, err = extract(sys.argv[1])
    if err:
        print(f"[!] {err}")
        return 2
    try:
        plist = plistlib.loads(ent)
    except Exception as exc:                      # 老设备可能是 DER 格式
        print(f"[!] plist 解析失败：{exc}；原始前 64 字节：{ent[:64]!r}")
        return 2
    keys = sorted(plist) if isinstance(plist, dict) else []
    print(f"[+] entitlements（{len(keys)} 项）：")
    for key in keys:
        print(f"    {key}")
    if "dynamic-codesigning" in keys:
        print("[>] 具备进程内 JIT 条件（设备侧仍需 AMFI 放行）")
    else:
        print("[>] 无 dynamic-codesigning：不要在未越狱真机上尝试 RWX 路线")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

脚本只解析文件、不加载二进制：从 `LC_CODE_SIGNATURE` 走到签名超块，取 `CSSLOT_ENTITLEMENTS` 交给 `plistlib`。遇到老设备的 DER 授权会回退打印原始字节，供人工确认。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `mmap(PROT_RWX)` 返回 `EPERM` | 缺 `dynamic-codesigning` 授权 | 用脚本读 entitlements，确认键是否存在 |
| 崩溃日志带 `CODESIGNING` 子类型 | 执行了未签名/未授权页 | 看 `Exception Subtype` 与 `Termination Reason` |
| 越狱注入后仍不能执行 | 重签覆盖了授权，或 AMFI 未 patch | `ldid -e` 读当前签名，不看原始 app |
| iOS 14+ 的 `PT_TRACE_ME` 技巧无效 | `CS_DEBUGGED` 不再放宽执行权限 | 用 iOS 13 设备复现，或直接改越狱路线 |
| 模拟器通过、真机崩溃 | 模拟器没有 AMFI/真机签名约束 | 真机复测，模拟器结论只作逻辑参考 |
| arm64e 上跳 JIT 页 `EXC_BAD_INSTRUCTION` | PAC 未签名或落点缺 `bti c` | 用 `ptrauth` 签名指针，或改调已签名函数 |
| TrollStore 安装失败 | CoreTrust 修复后该版本不再可用 | 查设备版本与 TrollStore 支持窗口 |
| `ldid -S` 后 app 直接不启动 | 授权与签名/平台不匹配 | `log stream` 看 AMFI 拒绝记录 |

## 进阶方向

- `pwn-ios-xnu-kernel.md`：KTRR/PPL 下改页表需要的内核原语，是「无授权也想执行」的唯一硬路线。
- `pwn-ios-sandbox.md`：跨进程复用宿主 JIT 时，沙箱与进程隔离会先拦住你。
- `pwn-macos-map-jit.md`：同一套 W^X 思想在 macOS 上多了线程相位与 allowlist，对照阅读能看清「授权模型」与「硬件约束」的分界。
- `pwn-arm64-pac-mte.md`：arm64e 上 JIT 代码的指针签名与 BTI 落点要求。
- 研究点：JIT-less 模式下 JSC 的攻击面；TrollStore 类方案在 CoreTrust 修复后的替代路径；不同 SoC 的 KTRR/PPL 差异对 exploit 原语的影响。

## 参考来源

- [Jailed Just-in-Time Compilation on iOS — Saagar Jha](https://saagarjha.com/blog/2020/02/23/jailed-just-in-time-compilation-on-ios)（访问于 2026-12-14）
- [xnu bsd/kern/kern_cs.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_cs.c)（访问于 2026-12-14）
- [TrollStore — opa334/TrollStore](https://github.com/opa334/TrollStore)（访问于 2026-12-14）
- [Porting just-in-time compilers to Apple silicon](https://developer.apple.com/documentation/apple-silicon/porting-just-in-time-compilers-to-apple-silicon)（访问于 2026-12-14）
- [com.apple.security.cs.allow-jit（macOS 对照）](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-jit)（访问于 2026-12-14）
- [Hardened Runtime（macOS 对照）](https://developer.apple.com/documentation/security/hardened-runtime)（访问于 2026-12-14）
