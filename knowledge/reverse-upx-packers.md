---
title: UPX 与常见壳：识别、脱壳与修复
categories: ["reverse"]
topics: ["UPX", "加壳识别", "ESP 定律", "IAT 修复", "Themida"]
signals: ["UPX0", "UPX1", "UPX!", "upx -d", "OEP", "pushad", "popad", "IAT", "ASPack", "Themida"]
load_when: 拿到一个体积异常、节区名可疑或入口点位于非常规节的 PE，怀疑被 UPX/ASPack/Themida 等壳保护时加载。
---

# UPX 与常见壳：识别、脱壳与修复

> **适用版本**：UPX 3.91–4.2.4、PEStudio 9.x、x64dbg 2024+、Scylla 0.9.8、PE-bear 0.6.x
> **最后更新**：2026-12-05
> **覆盖**：UPX 头/节名识别、`upx -d` 自动脱壳、ESP 定律与 OEP 定位、ASPack/PECompact/Themida 差异、内存 dump、IAT 重建、脱壳后校验
> **参考**：UPX 官方文档、x64dbg 手册、Scylla 文档、PE 规范（Microsoft PE/COFF）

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

加壳是 CTF reverse 与恶意样本分析的第一道门。判断"是不是壳、是什么壳、能不能自动脱"决定了后面 80% 的工作量。

**第一信号**：文件熵高（接近 7.9）、节区数少但虚拟大小远大于原始大小、入口点不在 `.text`、导入表只有 `LoadLibraryA`/`GetProcAddress` 两三个函数。这四个信号同时出现，几乎可以确定是压缩壳。

5 分钟命令清单：

```bash
# 1. 基础信息：架构、入口点、节区表
file sample.exe
python3 -c "import pefile;pe=pefile.PE('sample.exe');\
print(hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint));\
[print(s.Name, hex(s.VirtualAddress), hex(s.Misc_VirtualSize), hex(s.SizeOfRawData), hex(s.Characteristics)) for s in pe.sections]"

# 2. 字符串里找壳签名（UPX! / ASPack / PECompact / Themida 标记）
strings -a sample.exe | grep -iE 'UPX|ASPack|PECompact|Themida|VMProtect|Enigma|MPRESS'

# 3. 熵与节区异常
python3 -c "import pefile,math;pe=pefile.PE('sample.exe');\
[print(s.Name, round(-sum((c/s.SizeOfRawData)*math.log2(c/s.SizeOfRawData) for c in \
  __import__('collections').Counter(s.get_data()).values() if c),2)) for s in pe.sections if s.SizeOfRawData]"

# 4. 导入表规模
python3 -c "import pefile;pe=pefile.PE('sample.exe');\
print(sum(len(e.imports) for e in pe.DIRECTORY_ENTRY_IMPORT) if hasattr(pe,'DIRECTORY_ENTRY_IMPORT') else 0)"

# 5. 直接试官方脱壳
upx -t sample.exe && upx -d sample.exe -o unpacked.exe
```

| 现象 | 推断 |
| --- | --- |
| 节名 `UPX0`/`UPX1`/`UPX2`，`UPX!` 字符串 | 标准 UPX，`upx -d` 大概率成功 |
| 节名被改成 `.text`/`.data` 但内容仍是 UPX 头 | UPX 改节名变体，需手工修头或用 `upx --force` |
| 节区 `VirtualSize` 远大于 `SizeOfRawData`，`SizeOfRawData` 接近 0 | 运行时自解压，典型壳特征 |
| 导入表仅 2–5 个 API（`LoadLibraryA`、`GetProcAddress`、`VirtualProtect`） | 壳的 stub，真实导入表在内存中重建 |
| 入口点落在最后一个节且该节可写可执行 | 壳 stub 常见布局 |
| 节区名随机（`.abc`、`.xyz`、数字） | Themida/VMProtect/自定义壳 |
| 有 `vmp0`/`vmp1` 节、大量虚拟化指令 | VMProtect，静态脱壳基本不可行 |
| `upx -d` 报 `CantUnpackException: file is modified/hacked` | 头部被改，见变体章节 |

## 核心知识点

### UPX 文件头与节名结构

UPX 在每个被压缩节的原始数据尾部写入 `p_info` 结构，并在节名区留下 `UPX0`（解压目标，`SizeOfRawData` 常为 0）、`UPX1`（压缩数据）、可选 `UPX2`。

`p_info` 关键字段（小端，位于每节压缩数据末尾）：

| 偏移 | 大小 | 含义 |
| --- | --- | --- |
| 0x00 | 4 | `version`，通常 `0x0D`/`0x18` |
| 0x04 | 4 | `format`，`0x01` 表示 ELF32/PE32 等通用格式 |
| 0x08 | 4 | `method`，`0x02`=NRV2B，`0x05`=NRV2D，`0x0E`=LZMA |
| 0x0C | 4 | `level`，压缩级别 |
| 0x10 | 4 | `u_len`，解压后长度（**核心**，dump 时用来估算原始镜像大小） |
| 0x14 | 4 | `c_len`，压缩后长度 |
| 0x18 | 4 | `u_adler`，解压数据 Adler-32 校验 |
| 0x1C | 4 | `c_adler`，压缩数据 Adler-32 校验 |

末尾 4 字节为 `UPX!` 魔数。`u_len` 与 `u_adler` 是手工脱壳时的校验依据：dump 出来的区段长度应等于 `u_len`，否则说明 dump 过早或内存页未完全展开。

### upx -d 的工作原理与失败条件

`upx -d` 不运行程序，纯静态解压：定位节尾 `p_info` → 按 `method` 选择解压器 → 写回 `UPX0` 区域 → 恢复原始 `AddressOfEntryPoint`、节区表、导入表。

它失败的三个典型原因：

1. **头部字段被改**：`p_info` 里的 `version`/`format` 被篡改，UPX 拒绝识别。修法是把 `version` 改回 `0x0D`、恢复 `UPX!` 魔数。
2. **节名被抹**：UPX 靠节名 `UPX0`/`UPX1` 定位。改回节名即可（注意节名区只有 8 字节）。
3. **压缩体本身被改**：解压后 Adler-32 不匹配，说明作者在压缩数据上又套了一层（异或、RC4）。需要先还原外层加密。

`upx -d` 的 `--force` 会跳过部分一致性检查，但对真正被篡改的压缩流无效。

### ESP 定律与 OEP 定位

压缩壳的 stub 几乎都以 `pushad`（保存 8 个通用寄存器到栈）开场，以 `popad` 结束并跳回 OEP。ESP 定律：在 `pushad` 执行后立即在栈顶下一个**硬件访问断点**（`hw bp` on `[esp]`），壳在 `popad` 时会读取该地址，断点命中处的前一条指令的跳转目标即为 OEP。

x64dbg 操作序列：

```
1. 载入程序，停在系统断点（不要用"入口点断点"以外的选项）
2. 到 EP：执行到入口点
3. 单步过 pushad（F8 一次）
4. 在命令栏：dd esp      ; 读取当前 ESP
5. 在 dump 窗口跟随该地址，对该地址下硬件访问断点（字节/字/双字均可）
6. F9 运行，命中后看栈上是否出现 popad
7. popad 后通常紧跟 jmp/call，目标即 OEP
```

64 位壳不用 `pushad`（该指令在 x64 不存在），改用 `push rbx/rbp/rsi/rdi` 序列或直接 `sub rsp`，此时 ESP 定律要改成对 `[rsp]` 下断，且常常需要多次尝试。

### ASPack / PECompact / Themida 的差异

| 壳 | 特征节名 | 入口 stub 特征 | 自动化程度 | CTF 常见度 |
| --- | --- | --- | --- | --- |
| UPX | `UPX0`/`UPX1` | `pushad`→解压循环→`popad`→`jmp OEP` | 极高，`upx -d` | 高 |
| ASPack | `.aspack`/`.adata` | `pushad`→`call`→大段 `rep movs` | 中，需 dump+IAT 修复 | 中 |
| PECompact | `.pec1`/`.pec2` | 入口在 `.pec1`，含 `PEC2` 标记 | 中，有专用 unpacker | 中 |
| Themida/WinLicense | 随机名或无节名 | 大量 `int 3`、`rdtsc`、VM 派发 | 低，需 dump + 强反调试绕过 | 低（商业壳） |
| VMProtect | `vmp0`/`vmp1` | VM handler 派发，字节码解释 | 极低 | 中（CTF 偶见） |

ASPack 的入口 stub 会调用 `GetModuleHandleA`/`VirtualAlloc`，解压完成后用 `push OEP; ret` 而非 `jmp`，所以 ESP 定律命中后要看 `ret` 的目标。

Themida 的难点不在脱壳而在**反调试**：它在 stub 里检测调试器、检测内存断点、检测 `IsDebuggerPresent`、`NtQueryInformationProcess`、`rdtsc` 时间差。CTF 里遇到 Themida 更现实的做法是找它保护下的配置/资源数据，而不是完整脱壳。

### 内存 dump 与 IAT 修复

当壳无法静态脱时，采用"跑到 OEP → dump 内存镜像 → 修复导入表"的标准流程。

dump 的正确时机是**壳已解压完成、OEP 处尚未执行原始代码**。此时内存中：

- 各节已按 `VirtualSize` 展开，`SizeOfRawData` 不再是真实大小；
- IAT 已被壳填充为真实函数地址（但 PE 头里的导入表描述符可能仍是壳自己伪造的）；
- 重定位可能未应用（ASLR 关闭时通常无影响）。

Scylla 的修复流程：

```
1. x64dbg 插件 Scylla → IAT Autosearch
2. 检查 "Show Invalid" 是否有大量红色项
3. Get Imports（对每个模块点一次，确保 100% 有效）
4. 若出现 "module not found"，手动添加模块基址
5. Dump（选当前进程内存，非磁盘文件）
6. Fix Dump（对 dump 出来的文件再修一次）
7. 用 PE-bear 打开验证导入表描述符 RVA 与 thunk 数量
```

IAT 重建失败的典型表现是脱壳文件双击无反应、或 `LoadLibrary` 报 `0xc000007b`（架构不匹配）与 `0xc0000139`（入口点未找到，通常是 IAT 有空洞）。

### 脱壳后校验

脱壳成功与否不能只看"能不能运行"，要分层验证：

1. **结构层**：`pefile` 能完整解析、节区表 `VirtualSize` 与 `SizeOfRawData` 合理、导入表 thunk 数 > 0。
2. **语义层**：`strings` 能搜到原始程序的中文/URL/报错字符串；原壳的 `UPX!` 等签名消失。
3. **行为层**：在隔离虚拟机运行，行为与"已知未加壳版本"一致（CTF 中可直接看是否输出 flag）。
4. **校验层**：若有 `u_adler`/CRC 字段，重算比对（见脚本模板）。

## 攻击链与解题流程

### Step 1 识别壳类型

**目的**：确定是否加壳、哪种壳，决定后续路线（自动脱 / 手工脱 / 放弃静态）。

**命令**：

```bash
file sample.exe && strings -a sample.exe | grep -iE 'UPX|ASPack|Themida|VMProtect'
python3 -c "import pefile;pe=pefile.PE('sample.exe');[print(s.Name) for s in pe.sections]"
```

**前提**：拿到文件本体，未被加第二层（如自解压 SFX）。

**失败分支**：若 `file` 报 `MS-DOS executable` 而非 PE，先确认不是 16 位 DOS 程序或自解压头；若是 SFX，用 7-Zip 先解出内层 PE。

### Step 2 尝试自动脱壳

**目的**：用现成工具一次性解决，节省时间。

**命令**：

```bash
upx -t sample.exe             # 测试完整性
upx -d sample.exe -o out.exe  # 脱壳
upx -l sample.exe             # 列出压缩节信息
```

**前提**：壳确认为标准 UPX 且头部未被改。

**失败分支**：

- `CantUnpackException: file is modified/hacked` → 转 Step 3，先修头。
- 脱出的文件崩溃 → 可能有多层壳，对 `out.exe` 重复 Step 1。
- 报 `not packed by UPX` → 节名被改，转 Step 3。

### Step 3 修复头部后重试

**目的**：绕过 UPX 对节名与 `p_info` 的一致性检查。

**命令**：

```python
import pefile
pe = pefile.PE('sample.exe')
# 把第一个节名改回 UPX0，第二个改回 UPX1
names = [b'UPX0', b'UPX1']
for s, n in zip(pe.sections, names):
    s.Name = n.ljust(8, b'\x00')
    # 同步写回原始字节，pefile 修改后需 set_bytes
pe.write('fixed.exe')
```

然后用十六进制编辑器确认每节尾部有 `UPX!`，且 `p_info.version` 在 `0x0D`–`0x18` 之间。

**前提**：`p_info` 结构仍在（未被作者整段覆盖）。

**失败分支**：`UPX!` 魔数不存在 → 作者删了 `p_info`，只能走 Step 4 内存 dump。

### Step 4 动态定位 OEP 并 dump

**目的**：静态不可行时，在壳完成解压的瞬间拿到内存镜像。

**命令**（x64dbg 脚本）：

```
bpx <entry_point>
run
StepInto          ; 过 pushad
dd esp
; 手工在 dump 窗口对 [esp] 下 hw bp
run
; 命中后 StepInto 直到 popad
; 记录 jmp 目标为 OEP，然后 Scylla Dump
```

**前提**：能运行样本（隔离虚拟机）、壳未做反调试或已绕过。

**失败分支**：

- 断点不命中 → 壳用 `popa` 变体或 x64 无 `pushad`，改为对栈扫描（`Find `pushad` 后的 ESP 值在栈上出现位置）。
- 命中后程序直接退出 → 壳检测到硬件断点，需先 patch 掉 `GetThreadContext`/`NtSetInformationThread`。
- dump 出来全是 0 → dump 时机过早，壳尚未解压完成，向后单步一段再试。

### Step 5 修复 IAT 并校验

**目的**：让 dump 出的镜像成为可分析、可运行的合法 PE。

**命令**：

```
Scylla → IAT Autosearch → Get Imports → Dump → Fix Dump
```

**前提**：已获得 OEP 时的内存镜像。

**失败分支**：

- Scylla 搜不到 IAT → 手工在内存中找 thunk 表（连续 8 字节对齐的模块地址），或改用 `PE-sieve`/`ImpREC`。
- 修复后仍崩溃 → 检查重定位表是否被壳破坏；关闭 ASLR（改 `DllCharacteristics`）再试。
- 导入函数名是序号而非名字 → 正常现象，Scylla 会显示 `ordinal`，只要地址有效即可。

## 常见变体与绕过

**1. UPX 改节名变体**：把 `UPX0`/`UPX1` 改成 `.text`/`.data`，`upx -d` 直接拒绝。修法见 Step 3。CTF 里常配合"节名看似正常但熵极高"来误导。

**2. UPX 双层壳**：`upx -d` 一次后得到的文件仍是 UPX。反复执行直到 `upx -t` 报 `not packed`。判断依据是脱壳后仍能搜到 `UPX!`。

**3. UPX + 异或外层**：压缩流每个字节与固定 key 异或。表现为 `upx -d` 报 Adler 校验失败。用 `p_info.u_adler` 反推：解压后数据的 Adler-32 必须匹配，可暴力单字节 key（256 次）。

**4. 入口点伪造**：把 `AddressOfEntryPoint` 改成指向壳 stub 中间的某条指令，让调试器停错位置。此时"执行到入口点"看到的不是 `pushad`。解决：直接看节区最后一个可执行节的起始地址，或下 `VirtualProtect` 断点。

**5. 反 dump 技巧**：壳在解压完成后把原始代码段标记为 `PAGE_NOACCESS`，dump 时读到全 0。绕过：在 `VirtualProtect` 返回前下断，或在 OEP 处先 `SetPageProtect` 再 dump。

**6. Themida/WinLicense 的 VM 段**：入口代码在 VM 中解释执行，静态反汇编无意义。CTF 路线通常改为提取 VM 保护的配置数据（资源节、注册表写入点），或用 `x64dbg` 的 trace 记录 VM handler 的输入输出建立映射。

**7. 壳中壳 + 资源藏 flag**：外层 UPX 只是障眼法，真正的 flag 在 `RT_RCDATA` 资源里且被简单异或。优先 `pefile` 枚举资源再决定是否脱壳。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 平台 |
| --- | --- | --- | --- |
| upx | 4.2.4 | 自动脱 UPX | Win/Linux/macOS |
| pefile | 2024.8.26 | 解析/修改 PE 头 | 跨平台 Python |
| x64dbg | 2024.05 | 动态调试、OEP 定位 | Windows |
| Scylla | 0.9.8 | IAT 重建与 dump 修复 | Windows |
| PE-bear | 0.6.7 | 结构可视化校验 | Windows |
| PE-sieve | 0.3.9 | 自动检测/转储内存中的壳 | Windows |
| Detect It Easy | 3.09 | 壳类型识别 | 跨平台 |

### 模板 1：批量识别与尝试脱壳

```bash
#!/usr/bin/env bash
# 对目录下所有 PE 依次识别并尝试 UPX 脱壳
for f in "$1"/*.exe; do
  echo "== $f"
  strings -a "$f" | grep -qi 'UPX!' && echo "  [UPX detected]"
  upx -t "$f" 2>/dev/null && upx -d "$f" -o "${f%.exe}.unpacked.exe" && echo "  [unpacked]"
done
```

### 模板 2：p_info 校验与 Adler 比对

```python
import pefile, zlib, struct

def check_upx(path):
    pe = pefile.PE(path, fast_load=True)
    raw = open(path, 'rb').read()
    for s in pe.sections:
        if b'UPX' not in s.Name:
            continue
        end = s.PointerToRawData + s.SizeOfRawData
        # p_info 位于压缩数据尾部的 32 字节，再往前是 'UPX!' 魔数
        p_info_off = end - 32
        ver, fmt, method, level, u_len, c_len, u_adler, c_adler = \
            struct.unpack('<8I', raw[p_info_off:p_info_off + 32])
        print(f"{s.Name}: ver=0x{ver:X} method={method} u_len=0x{u_len:X} "
              f"c_len=0x{c_len:X} u_adler=0x{u_adler:08X}")
        # 若已手工解压到 buf，则：assert zlib.adler32(buf) == u_adler
    return True
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 在错误位置 dump | 脱壳文件运行即崩、`.text` 全为 0 | 确认 dump 时 `AddressOfEntryPoint` 处的字节与 OEP 反汇编一致 |
| 把 EP 当成 OEP | dump 后仍是壳代码，`strings` 无原始信息 | 壳 stub 里有 `pushad`，OEP 一定在 `popad` 之后的跳转目标 |
| IAT 修复只 Autosearch 不 Get Imports | 悬空地址，运行报 `0xc0000139` | PE-bear 看导入表 thunk 数是否与壳前估计一致 |
| 用 `upx -d` 处理改节名样本 | `not packed by UPX` | 先 `strings` 查 `UPX!`，有则走修头流程 |
| 忽略第二层壳 | 第一次脱壳后熵仍 > 7.5 | 对输出文件重新跑识别流程 |
| x64 上套用 ESP 定律 | 硬件断点永不命中 | x64 无 `pushad`，改用 `[rsp]` 或栈扫描 |
| dump 含未应用的重定位 | 换基址后崩溃 | 检查 `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`，必要时关闭 ASLR |
| 在宿主机运行未知样本 | 主机被感染 | 一律在快照虚拟机/沙箱内运行，断网 |

## 进阶方向

- **壳的静态模拟执行**：用 Unicorn 模拟壳 stub，跳过反调试分支直接到 OEP，避免动态调试被检测。适合带 `int 3` 密集检测的样本。
- **UPX 变体自动识别**：遍历 `p_info.version` 与 `method` 组合，对每种组合尝试解压，覆盖 UPX 作者自定义的压缩算法。
- **VMProtect/Themida 的 handler 语义恢复**：通过 trace 建立 `handler address → 语义` 映射表，逐步还原 VM 字节码，是当前商业壳逆向的研究前沿（仅推测可行，工程量大）。
- **PE-sieve 的自动化集成**：把"运行 30 秒 → 自动 dump 所有可疑模块"做成 pipeline，适合批量样本分析。
- **壳与 EDR 的对抗**：现代壳会用 `NtMapViewOfSection` 做进程镂空，理解其内存布局对恶意样本分析很关键，见 [Malware PE tricks](reverse-malware-pe-tricks.md)。

## 参考来源

1. UPX 官方文档 — https://upx.github.io/（访问于 2026-12-05）
2. UPX GitHub 源码（p_info 结构与解压器实现） — https://github.com/upx/upx（访问于 2026-12-05）
3. Microsoft PE Format 规范 — https://learn.microsoft.com/en-us/windows/win32/debug/pe-format（访问于 2026-12-05）
4. x64dbg 官方文档 — https://help.x64dbg.com/en/latest/（访问于 2026-12-05）
5. Scylla 项目主页（IAT 重建） — https://github.com/NtQuery/Scylla（访问于 2026-12-05）
6. PE-sieve / HollowsHunter — https://github.com/hasherezade/pe-sieve（访问于 2026-12-05）
7. Detect It Easy — https://github.com/horsicq/Detect-It-Easy（访问于 2026-12-05）
8. pefile 文档 — https://pefile.readthedocs.io/en/latest/（访问于 2026-12-05）
9. OSSEM 关于打包器与壳的说明 — https://github.com/OTRF/OSSEM（访问于 2026-12-05）
