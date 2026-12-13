---
title: "CTF Reverse - Nim 与 Zig Loader"
categories: ["reverse"]
topics:
  - "Nim 编译产物指纹与运行时符号"
  - "Zig 静态链接与 panic 文案特征"
  - "入口与运行时初始化链"
  - "体积、签名与元数据取舍"
  - "编译器指纹的静态与动态检测面"
signals:
  - "PE 导入表极小，只有 KERNEL32/ntdll，没有 ucrtbase 或 msvcrt"
  - "字符串出现 NimMain、NimMainModule 或 nim-2.x/lib/system 路径"
  - "字符串出现 __zig_probe_stack、reached unreachable code 等 Zig panic 文案"
  - "PE 没有 MSVC Rich 头，链接器版本字段为 0 或异常小"
  - "节表含 .pdata/.xdata 且文件体积落在 10–300KB 的极端区间"
  - "TimeDateStamp 为 0 或与文件系统时间明显不符"
  - "资源段缺少 VS_VERSION_INFO，签名状态为 NotSigned"
  - "启动后立即出现网络或文件行为，但导入表里没有 CRT 初始化痕迹"
load_when: "样本 PE 出现 Nim/Zig 运行时符号、静态链接导入表或无 Rich 头等编译器指纹，需要判定 loader 来源、恢复配置并解释检测面时加载本文。"
---

# CTF Reverse - Nim 与 Zig Loader

> **适用版本**：Windows 11 24H2（26100）/ Ubuntu 24.04（kernel 6.8）；Nim 2.0–2.2 主线、Zig 0.13–0.15 主线（补丁号以官方 release notes 为准）
> **最后更新**：2026-12-14
> **覆盖**：Nim/Zig 编译产物的编译器指纹、运行时初始化链、体积与签名取舍、静态与动态检测面；不覆盖 Rust/Go 产物（见同组卡片）、不覆盖具体 C2 协议实现
> **参考**：Nim Compiler User Guide、Nim Memory Management、Zig Language Reference、Microsoft PE Format
> **边界**：与 `knowledge/reverse-nim-zig.md` 的分工：该文讲语言层符号恢复与反编译技巧，本文只讲 loader 视角的产物指纹、初始化链与检测面，不重复其反编译步骤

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

判编译器优先于判功能。先看导入表、Rich 头与运行时字符串，三者交叉后能把绝大多数样本归入 MSVC / MinGW / lld / 自研 CRT 四类，再决定是静态反编译还是动态断点。

1. **导入表只有 KERNEL32.dll 与 ntdll.dll** → 未链接 libc/CRT，代码自带 start、内存与字符串例程，典型 Zig 静态产物或手写 CRT → `rabin2 -i sample.exe`、`dumpbin /imports sample.exe`；若同时出现 ucrtbase/vcruntime 则排除纯静态 Zig。
2. **字符串出现 `NimMain` / `NimMainModule`** → Nim 运行时已编入，`NimMain` 是模块初始化的稳定入口 → `strings -a -n 6 sample.exe | findstr /i "NimMain"`；strip 后字符串往往只剩一处，别只查符号表。
3. **出现 `nim-2.0.0\lib\system`、`...\lib\pure\...` 之类绝对路径** → 编译时未关栈回溯（`-d:release` 会默认关掉），路径暴露构建机与 Nim 版本 → `strings -a sample.exe | findstr /i "nim-"`，顺带拿到版本号。
4. **出现 `reached unreachable code`、`index out of bounds:`、`integer overflow`** → Zig 的 panic handler 文案，ReleaseSafe/Debug 下保留，ReleaseFast 也可能保留部分 → `strings -a sample.exe | findstr /i "unreachable overflow"`。
5. **符号或字符串出现 `__zig_probe_stack`** → Zig 编译器自带 stack probing 例程，几乎只见于 Zig 产物 → `llvm-objdump -d sample.exe | findstr zig_probe`、`rabin2 -zz sample.exe`。
6. **PE 无 Rich 头且 `MajorLinkerVersion` 为 0** → lld/MinGW 链接（MSVC link.exe 必写 Rich 头与链接器版本）→ 用本文脚本读 `e_lfanew`、`opt+2`、`opt+0x40` 附近字段，或 `pestudio` 的 `Rich Header` 栏。
7. **体积极端**：控制台程序 <40KB 且功能完整 → Zig `-O ReleaseSmall`；>200KB 且带大量运行时代码 → Nim 运行时/GC；两者都可被 UPX 或自定义壳改写 → `Get-Item sample.exe | Select Length`，再 `upx -l sample.exe` 排除加壳。
8. **`.comment` 节含 `GCC: (` 版本串** → MinGW 工具链（Nim 常用），不是 Zig 自托管后端 → `objdump -s -j .comment sample.exe`；`.comment` 缺失不等于非 GCC，Zig 自托管后端不写该节。
9. **启动即创建线程/管道但无 CRT 初始化调用** → loader 自管运行时，入口不是 `mainCRTStartup` → 在 `AddressOfEntryPoint` 下断，回溯到首个非 ntdll 调用。
10. **签名 `NotSigned` 但资源里有公司名/产品名** → 元数据是手工塞的，不是正规构建链产物 → `Get-AuthenticodeSignature sample.exe` 与 `sigcheck -a sample.exe` 交叉看。

## 核心知识点

### Nim 产物的符号与路径残留

Nim 先把代码生成 C，再交给 GCC/MinGW 或 MSVC 编译，因此最终 PE 的“性格”由后端决定，但运行时符号是 Nim 特有的。`NimMain` 在 CRT 入口之后被调用，负责初始化 GC/异常/模块注册，随后调用 `NimMainModule` 执行模块顶层语句，最后才进入用户 `main`。这三个名字是静态判定 Nim 的最稳依据。

```text
mainCRTStartup -> main -> NimMain -> NimMainModule -> 用户 main
```

符号层面还有两类线索。其一是内存管理：Nim 1.6 及以前默认 `refc`，会留下 `GC_*`、`nimGC_*` 一类符号；Nim 2.0 起默认 `--mm:orc`，这些符号大幅减少，取而代之的是 `nimIncRef`、`nimDecRef`、`nimDestroyAndDispose` 一类的引用计数辅助。其二是异常与回溯：未开 `-d:release` 时，异常消息会带源文件绝对路径与行号，`strings` 直接可见；开了 release 后这些字符串消失，但 `NimMain` 通常还在。

```bash
# 只看字符串，不执行
strings -a -n 6 loader.exe | grep -E 'NimMain|nim-2\.|\.nim\(' | head -20
# 看导出/符号（未 strip 时）
llvm-objdump -t loader.exe | grep -i nim | head
```

结论要带版本限定：`GC_` 符号只能证明“Nim 1.6 或更早”，不能证明“Nim”；`NimMain` 才是跨版本的锚点。

### Zig 静态链接与通用函数特征

Zig 默认静态链接自己的 compiler_rt 与 start 代码，不链 libc（除非显式 `-lc`）。这带来两个可观察后果：导入表往往只剩 `KERNEL32.dll`（有时加 `ntdll.dll`），以及代码段里出现 compiler_rt 的通用例程。`__zig_probe_stack` 是最有名的栈探测符号；此外 panic 路径会把一整套格式化文案编进 `.rdata`，包括 `reached unreachable code`、`integer overflow`、`index out of bounds: index {d}, len {d}`、`attempt to unwrap error`、`division by zero` 等。

与 C 产物相比，Zig 的差异不在“更难反编译”，而在“运行时更薄”：没有 CRT 的 `__tmainCRTStartup`、没有 `_initterm` 调用链、没有 msvcrt 的 `_amsg_exit`。因此入口处看到的第一个“有内容”的函数往往就是 Zig 的 start 代码，它直接调用用户 `main`。

```text
# windows-gnu 目标下入口名随 ABI 变化，以 PE 头为准
dumpbin /headers loader.exe | findstr /i "entry point"
```

若样本显式 `-lc` 或选择 `-target x86_64-windows-msvc`，会分别引入 msvcrt 与 ucrtbase/vcruntime，此时“极简导入表”这条判据失效，只能靠 panic 文案与 `__zig_probe_stack` 兜底。

### 入口与运行时初始化链

Nim 的入口链是 CRT → `main`/`wmain` → `NimMain` → `NimMainModule`。动态分析时不要在 `main` 下断，因为配置解密、字符串拼接常放在模块顶层，`NimMainModule` 之前就已执行。断 `NimMain` 可以拿到“用户代码执行前”的完整内存状态；断 `NimMainModule` 则能观察模块级初始化。

Zig 的入口由编译器自带的 start 代码负责，不经过 MSVC CRT 的 `__tmainCRTStartup`，windows-gnu 目标下常见符号名是 `mainCRTStartup` 一类，freestanding 目标则是 `_start`。判断真实入口不要背名字，读 PE 的 `AddressOfEntryPoint`，再看它调用的第一个非运行时函数。

```text
# x64dbg 命令栏
bp <模块基址>+<AddressOfEntryPoint>
# 命中后单步到首个 call，通常就是 start/main
```

初始化链决定了“在哪里 dump”：Nim 的明文配置可能在 `NimMainModule` 之后才被解密，Zig 的 comptime 字符串则大多在 `.rdata` 里就是明文。断点位置选错，dump 出来就是密文。

### 体积、签名与元数据取舍

体积是 loader 设计里的硬约束。按公开构建的实测数量级：Zig `-O ReleaseSmall` 的控制台程序约 10–40KB；Nim `-d:release` 的同类程序约 100–300KB（随 GC、异常、链接器浮动）。这不是精确指纹，但“十几 KB 且导入表极简”几乎可以先把 MSVC 排除。

签名与元数据的取舍更现实：两者默认都不生成 `VS_VERSION_INFO`，也不带公司名；要伪装成正规软件，需要额外塞 `.rc` 资源与图标。Authenticode 只覆盖 PE 结构，不覆盖外部资源文件，因此“签名有效”不能证明整包未被改动。合法测试环境里用自签证书验证信任链即可，本文不讨论证书来源。

```powershell
Get-AuthenticodeSignature .\loader.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
```

体积与签名都会进入 EDR 的评分：无签名 + 无版本资源 + 极小体积 + 首次外联，是比单一字符串更强的组合信号。

### 静态检测面：导入表、Rich 头、节表与 YARA

三个层面按可靠性排序：导入表（结构性）> Rich 头/链接器版本（工具链性）> 字符串（可伪造）。导入表要看 DLL 名与函数名两层：只有 `KERNEL32.dll` 且函数集中在 `GetProcAddress`/`LoadLibraryA`/`VirtualAlloc`，说明 loader 在做动态解析；如果连 `GetProcAddress` 都没有，则更像 Zig 直连 ntdll 的 syscall 封装。

Rich 头是 MSVC 链接器写入的工具链清单，位于 DOS 头与 PE 头之间，以 `Rich` 标记结尾、`DanS` 开头（经 XOR 混淆）。lld/MinGW 产物通常没有这段，因此“无 Rich 头”能排除 MSVC，但不能单独指向 Zig。节表方面，Zig 的 `.pdata`/`.xdata` 是异常展开信息，ReleaseSmall 下仍然保留；Nim 则常见 `.data`/`.rdata` 偏大、`.text` 相对小。

```yara
rule nim_zig_loader_fingerprint
{
    strings:
        $nim  = "NimMain" ascii
        $zig1 = "reached unreachable code" ascii
        $zig2 = "__zig_probe_stack" ascii
    condition:
        uint16(0) == 0x5A4D and (2 of them)
}
```

规则要按版本回归：Zig 0.14/0.15 调整过 panic 与 stack trace 的文案，旧规则可能漏报；Nim 2.x 的 ORC 符号也替代了 1.6 的 GC 符号。

### 时效性：当前版本窗口与失效分层

- **依赖窗口**：Nim 2.0（2023-09）起默认 ORC，2.2（2024-10）继续沿用；Zig 0.13（2024-06）之后的 0.14/0.15 主线。Windows 11 26100 对用户态 PE 指纹没有影响。
- **当前状态**：`NimMain`、`__zig_probe_stack`、Zig panic 文案仍属“可用”；`GC_*` 判 Nim 1.6 属“条件可用”；“小体积=Zig”属“条件可用”，加壳或自定义 CRT 会破坏；单纯“无 Rich 头=Zig”不成立。
- **失效原因**：Nim 2.0 换默认内存管理，导致老规则里的 GC 符号消失；`-d:release` 默认关闭栈回溯，路径字符串不再出现；Zig 的 `-fstrip` 去掉调试信息但不改 panic 文案，靠 strip 判断“是否混淆”会误判。
- **近 24 个月变化（2024–2026）**：Zig 0.13 到 0.15 的 panic/回溯文案有版本差异，检测规则需要按版本回归（未逐版验证）；Nim 2.2 对 ORC 的 cycle collector 做了修正，但 `NimMain`/`nimIncRef` 一类符号保持稳定；Windows 侧 EDR 更看重“无 Rich 头 + 极低导入 + 首次外联”的组合评分，而非单一字符串。
- **检测面残留**：即便静态字符串被抹掉，Sysmon 事件 1（进程创建）、7（镜像加载）与 11（文件写入）仍能给出“无 CRT 依赖的 PE 启动后立刻写文件/外联”的行为链。

## 攻击链与解题流程

### Step 1：确认工具链与编译器

**目的**：在不下断点的情况下把样本归到 Nim/Zig/MinGW/MSVC，决定后续用哪套符号与断点。

**命令**：
```bash
python pe_fingerprint.py sample.exe
rabin2 -I -i sample.exe
objdump -s -j .comment sample.exe 2>/dev/null | head
```

**失败分支**：脚本报“PE 签名缺失”说明是加壳 stub 或非 PE（先 `file`/`binwalk`）；导入表为空说明样本在内存中被解密后才修复导入，转 Step 2 动态断点。

### Step 2：定位入口与初始化链

**目的**：找到 `NimMain` 或 Zig start 调用点，确定“用户代码执行前”的断点。

**命令**：
```text
x64dbg: bp <imagebase>+<AddressOfEntryPoint>
命中后 Ctrl+F8 单步，遇到 call 进入；Nim 样本在 call 序列里找 NimMain
```

**失败分支**：入口处在解密 stub 里循环，说明有壳；改用 `bp VirtualAlloc`、`bp VirtualProtect`，在返回后对 `PAGE_EXECUTE_READWRITE` 区域下内存断点。

### Step 3：提取配置与内嵌 stage2

**目的**：在初始化完成后 dump 明文配置、密钥与下一阶段二进制。

**命令**：
```text
strings -a -n 8 dump.bin | head -50
x64dbg: 在 NimMainModule 返回后搜索 MZ / PK / http
DIE -> File -> Save memory region
```

**失败分支**：只有密文，说明解密发生在用户 `main` 之后；改为在 `main` 内的首个 `memcmp`/`CryptDecrypt` 断点，或在 `NimMainModule` 之后对堆区做快照比对。

### Step 4：动态验证行为与网络

**目的**：确认 loader 的落地行为（写文件、起线程、外联），并与静态线索对齐。

**命令**：
```powershell
Procmon64.exe /AcceptEula /Quiet /Minimized
# 过滤 Process Name is sample.exe, Operation is WriteFile/TCP Connect
```

**失败分支**：无网络行为，可能域名/开关在配置里未启用；用 Frida hook `connect`/`WinHttpOpen` 看参数，或改配置后重跑（仅在实验环境）。

### Step 5：归因与检测面固化

**目的**：把指纹写成可回归的规则，并说明版本的适用边界。

**命令**：
```bash
yara -r nim_zig_loader_fingerprint.yar samples/
sigcheck -a -q sample.exe
```

**失败分支**：规则命中大量正常软件，说明只用了“无 Rich 头/体积”这类弱特征；回到字符串与导入表组合，并加 `pe.imports` 计数条件。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| Nim `--mm:arc` | 需要去掉 cycle collector | 无 `nimIncRef` 循环处理，符号更少 | 仍留 `NimMain`；内存错误更难查 |
| Nim `--app:gui` | 不想弹控制台 | 入口变 `WinMain`，无 `main` 调用链 | 无控制台窗口本身是弱信号 |
| Nim 编译为 DLL | 由 `rundll32`/白进程加载 | 导出函数替代 `NimMain` 入口 | 导出表与 `DllMain` 可疑 |
| Zig `-target *-windows-msvc` | 需要 MSVC ABI | 导入 ucrtbase/vcruntime | “极简导入”判据失效，panic 文案仍在 |
| Zig `-lc` | 需要 libc 功能 | 引入 msvcrt，体积上升 | 与 MinGW C 程序难区分 |
| Zig `-fno-entry` 自定义入口 | 需要接管启动 | 无 start 代码调用链 | 入口即 shellcode，反调试更明显 |
| UPX/自写壳压缩 Nim | 缩小体积、躲字符串 | 原始指纹被压缩 | 需先脱壳；UPX 头易被检出 |
| `zig cc` 编译 C loader | 借用 Zig 工具链伪装 | 产物像 Zig，源码是 C | `.comment` 与 panic 文案可能缺失 |
| 交叉编译 Linux ELF | 目标为容器/服务器 | ELF 的 `.comment` 带 GCC 版本 | 与 Windows 侧规则不通用 |
| 手工塞 version resource/图标 | 伪装正规软件 | 元数据齐全但仍无有效签名 | 签名状态与资源内容矛盾 |

## 工具与脚本模板

- **Detect It Easy (DIE)**：看 `Compiler`/`Linker`/`Packer` 三栏，MinGW 与 lld 的判定比 `file` 细；`diec sample.exe` 可命令行输出。
- **rabin2（radare2）**：`rabin2 -I` 看架构与链接器，`-i` 看导入，`-zz` 扫字符串，`-H` 看头部字段。
- **llvm-objdump**：`-p` 打印 PE 头，`-d` 反汇编，`-t` 列符号；对 lld 产物比 GNU objdump 更友好。
- **dumpbin（Visual Studio）**：`/headers` 看入口与链接器版本，`/imports` 看依赖，`/symbols` 在未 strip 时找 `NimMain`。
- **pestudio**：静态评分、Rich 头、节熵、字符串与签名一屏看完；适合快速 Triage。
- **sigcheck**：`-a -q` 输出签名、版本资源、时间戳；`-h` 算哈希。
- **FLOSS**：提取混淆/解码后的字符串，补 `strings` 的盲区；对 Nim 的拼接字符串有效。
- **capa**：按能力识别（注入、反调试、外联），对 loader 的 API 组合给分层结果。
- **Ghidra**：反编译 + 脚本批量改符号；对 Zig 的静态函数需要手工标 `start`。
- **x64dbg**：入口断点、内存断点、dump；插件 `Scylla` 修导入。
- **Frida**：hook `connect`/`WinHttpOpen`/`CreateProcessW`，不落盘看参数。
- **Process Monitor**：过滤进程名看文件/注册表/网络，确认落地行为。
- **YARA**：按本文规则回归；配合 `-r` 扫样本库，注意版本差异导致漏报。
- **pe-sieve**：扫描进程内存里的 PE 与 shellcode，验证“内存中是否还有第二阶段”。

```python
#!/usr/bin/env python3
# pe_fingerprint.py —— 只读体检 Nim/Zig loader 的 PE 指纹，不加载、不执行样本
# 用法: python pe_fingerprint.py sample.exe
import struct
import sys
import re


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def parse_sections(data, opt, nsec, optsz):
    """解析节表：返回 (名字, 虚拟地址, 虚拟大小, 文件偏移, 文件大小)"""
    secs = []
    base = opt + optsz
    for i in range(nsec):
        h = base + i * 40
        name = data[h:h + 8].rstrip(b"\x00").decode("latin-1", "replace")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, h + 8)
        secs.append((name, vaddr, vsize, roff, rsize))
    return secs


def rva2off(rva, secs):
    for _, vaddr, vsize, roff, rsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return roff + (rva - vaddr)
    return None


def imports(data, opt, secs, pe32plus):
    """只列导入 DLL 名，够判断是否链接了 CRT"""
    dd = opt + (112 if pe32plus else 96)
    rva, size = struct.unpack_from("<II", data, dd + 8)  # 目录项 1 = Import
    out = []
    off = rva2off(rva, secs) if rva else None
    if off is None or size == 0:
        return out
    while True:
        desc = struct.unpack_from("<IIIII", data, off)
        if not any(desc):
            break
        name_off = rva2off(desc[3], secs)
        if name_off is not None:
            end = data.find(b"\x00", name_off)
            out.append(data[name_off:end].decode("latin-1", "replace"))
        off += 20
    return out


def main(path):
    data = open(path, "rb").read()
    if len(data) < 0x40 or data[:2] != b"MZ":
        print("[-] 不是 MZ 文件")
        return 1
    pe = u32(data, 0x3C)  # e_lfanew
    if data[pe:pe + 4] != b"PE\x00\x00":
        print("[-] PE 签名缺失（可能是壳或非 PE）")
        return 1

    nsec = u16(data, pe + 6)
    optsz = u16(data, pe + 20)
    opt = pe + 24
    pe32plus = u16(data, opt) == 0x20B
    entry = u32(data, opt + 16)
    link_major, link_minor = data[opt + 2], data[opt + 3]
    subsystem = u16(data, opt + 68)
    secs = parse_sections(data, opt, nsec, optsz)
    dlls = imports(data, opt, secs, pe32plus)
    rich = b"Rich" in data[:0x400]

    hits = []
    for name, pat in (("NimMain", b"NimMain"),
                      ("zig_probe", b"__zig_probe_stack"),
                      ("zig_panic", b"reached unreachable code"),
                      ("nim_path", b"nim-2."),
                      ("gcc_comment", b"GCC: (")):
        if pat in data:
            hits.append(name)

    print(f"[+] 文件: {path} 大小: {len(data)} 字节")
    print(f"[+] 入口 RVA: 0x{entry:X}  子系统: {subsystem}  PE32+: {pe32plus}")
    print(f"[+] 链接器版本: {link_major}.{link_minor}  Rich 头: {'有' if rich else '无'}")
    print(f"[+] 节: {', '.join(s[0] for s in secs)}")
    print(f"[+] 导入 DLL: {', '.join(dlls) or '（无）'}")
    print(f"[+] 命中特征: {', '.join(hits) or '（无）'}")

    if "NimMain" in hits:
        print("[=] 判定: Nim 运行时（NimMain 为跨版本锚点）")
    elif {"zig_probe", "zig_panic"} & set(hits):
        print("[=] 判定: Zig 产物（panic/stack probe 特征）")
    elif not rich and not dlls:
        print("[=] 判定: 非 MSVC 且无导入，疑似自定义 CRT 或壳")
    else:
        print("[=] 判定: 证据不足，转动态断点")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]) if len(sys.argv) == 2 else print("用法: python pe_fingerprint.py <pe>"))
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `strings` 搜不到 `NimMain` | 被 strip、加壳或字符串分片 | 反汇编入口调用链，或内存 dump 后再搜 |
| 把“无 Rich 头”当成 Zig 铁证 | MinGW/Go/Rust（lld）同样没有 Rich 头 | 结合 `.comment`、panic 文案与导入表三项交叉 |
| 看到 msvcrt 就判“老系统程序” | MinGW 默认链 msvcrt，Nim 常用该工具链 | `dumpbin /imports` 加 `.comment` 的 GCC 版本串 |
| Zig 样本出现 ucrtbase 就否定 Zig | 使用了 `*-windows-msvc` 目标或 `-lc` | 看 `reached unreachable code`、`__zig_probe_stack` 是否仍在 |
| Nim 2.x 样本没有 `GC_` 符号便判“不是 Nim” | 2.0 起默认 ORC，老符号消失 | 查 `NimMain`、`nimIncRef`/`nimDecRef` |
| 用体积判断语言 | ReleaseSmall 与 UPX 都会把体积压到很小 | 先脱壳，再看节表与导入表 |
| 入口断点停在 CRT 而非真实 `main` | Nim/Zig 的初始化在 CRT 之后 | 改断 `NimMain` 或 Zig start 的首个 call |
| 时间戳 0 就判“伪造” | 可复现构建（`SOURCE_DATE_EPOCH`）会置 0 | 与签名时间、`.comment`、构建路径交叉验证 |

## 进阶方向

- Nim 2.2 的 ORC cycle collector 在 strip 后能否仅靠 unwind/异常表恢复（未验证）。
- Zig 0.14/0.15 的 panic 文案变更对现有 YARA 规则的漏报率，需要按版本回归（未验证）。
- `zig cc` 与 clang 直编的产物能否仅凭 `.comment` 与 panic 段区分（未验证）。
- 伪造 version resource/图标对 EDR 评分权重的实际影响，需要实验账号对比（未验证）。
- Nim 交叉编译 Linux ELF 的 `.comment`/符号规律，是否与 Windows PE 的结论一一对应（未验证）。

## 参考来源

- [Nim Compiler User Guide](https://nim-lang.org/docs/nimc.html) （访问于 2026-12-14）
- [Nim Memory Management](https://nim-lang.org/docs/mm.html) （访问于 2026-12-14）
- [Zig Language Reference](https://ziglang.org/documentation/master/) （访问于 2026-12-14）
- [ziglang/zig GitHub Repository](https://github.com/ziglang/zig) （访问于 2026-12-14）
- [nim-lang/Nim GitHub Repository](https://github.com/nim-lang/Nim) （访问于 2026-12-14）
- [Microsoft PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [MITRE ATT&CK T1027: Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) （访问于 2026-12-14）
- [MITRE ATT&CK T1620: Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) （访问于 2026-12-14）
