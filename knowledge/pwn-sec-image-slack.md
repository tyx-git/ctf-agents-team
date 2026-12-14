---
title: "CTF Pwn - SEC_IMAGE 节空隙与新增节"
categories: ["pwn"]
topics:
  - "SEC_IMAGE 映像映射与 MEM_IMAGE 维持"
  - "节表空隙、页尾零填充与新增节"
  - "SizeOfImage/SizeOfHeaders 对齐约束"
  - "装载器与 CLR 的一致性校验"
  - "磁盘-内存差分与签名破坏的代价"
signals:
  - "出现 SEC_IMAGE(0x1000000) 或 NtCreateSection 映像映射"
  - "节表里 SizeOfRawData 明显大于 VirtualSize"
  - "文件体积远大于加载后的映像，疑似节内富余"
  - "SizeOfImage 与最大节 RVA+VirtualSize 不一致"
  - "进程内出现 MEM_IMAGE 区但不在 PEB 模块链中"
  - "节名异常：单字符、8 字符截断或非常规扩展节"
  - "题目要求绕过模块内存与磁盘哈希比对"
load_when: "目标出现上述信号、需要在合法映像里找可写可执行空隙或新增节时加载本文"
---

# CTF Pwn - SEC_IMAGE 节空隙与新增节

> **适用版本**：Windows 10 22H2（19045）/ Windows 11 21H2–25H2（22000/22621/22631/26100/26200）/ Server 2022（20348）与 Server 2025（26100）；PE32 与 PE32+ 通用，ARM64/ARM64X 映像节表字段一致但需处理双架构。
> **最后更新**：2026-12-14
> **覆盖**：以 SEC_IMAGE 把磁盘文件变成 MEM_IMAGE 的前提下，如何计算节 slack、页尾零填充、节表余量，以及新增一节的完整最小改动集和它破坏的东西。
> **参考**：Microsoft PE Format 规范、Memory Protection Constants、pe-sieve 检测模型
> **边界**：本文只处理「映像文件本身可改」的路线；同一 section 两个视图见 `pwn-dual-view-section.md`，已加载模块的 `.text` 覆盖见 `pwn-module-stomping-family.md`，单页 COW 补丁见 `pwn-mem-image-patch.md`，扫描器视角的规避见 `pwn-moneta-evasion.md`。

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

这条路线的本质是「改磁盘、让加载器替我造 MEM_IMAGE」。所以第一步不是找可执行页，而是判断「谁能改、改完还能不能映射」。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `SEC_IMAGE`(0x1000000) 出现在 `NtCreateSection` 的 `AllocationAttributes` | 走的是映像映射，页类型会是 MEM_IMAGE | 确认是 map 新文件还是 map 已加载模块，两者检测面不同 |
| 节表 `SizeOfRawData > VirtualSize` 且差值成百上千 | 磁盘节内有富余字节，加载器不映射 | 富余区可当载体，但绝不能被当成「内存里的空隙」 |
| `VirtualSize` 非 `SectionAlignment` 整数倍 | 映像末尾有零填充页，属同一节但无文件后备 | 这是唯一「内存里有、磁盘上没有」的区，适合藏代码但保护属性随节 |
| `SizeOfImage` 小于 `max(VirtualAddress+VirtualSize)` | 文件被人手工改过，加载器会拒绝 | 先修 `SizeOfImage` 再谈映射，错误码通常是 `0xC000007B` |
| 文件签名有效但节数比官方版本多 | 新增节路线，签名已被破坏 | 检查加载进程是否开 CIG/Smart App Control |
| 进程里 MEM_IMAGE 区不在 `InLoadOrderModuleList` | 自己映射但没有登记 PEB | 按「phantom 映像」处理，对照 `pwn-module-stomping-family.md` |
| 节名是 `.x`、`.d`、8 字符截断的怪名 | 手工/脚本追加节，常见于 CTF 与题库 | 读节头 `Characteristics`，看是否 `0x60000020` |
| 题目给了 `WriteProcessMemory` 权限但要求「不出现 private RX」 | 只能用映像页承载 | 优先考虑页尾零填充区，其次新增节 |

补充一条逆向侧判据：如果题目给的是一个可执行文件、并且要求在**同一个进程**里执行你写的代码，先看它的 `DllCharacteristics` 是否带 `GUARD_CF`(0x4000) 与扩展的 CET 兼容位（`EX_CET_COMPAT`=0x0001）。带 CFG 的映像在加载时会建立调用目标 bitmap，新增节不在 bitmap 内，间接调用依旧会被拒。

## 核心知识点

### 节表里的四种「空隙」，只有一种在内存里

| 空隙类型 | 计算方式 | 磁盘有 | 内存有 | 保护属性 |
| --- | --- | --- | --- | --- |
| 节内富余 | `SizeOfRawData - VirtualSize`（正值） | 有 | 无 | 不适用，加载器不映射 |
| 页尾零填充 | `align_up(VirtualSize, SectionAlignment) - VirtualSize` | 无 | 有 | 继承本节，`.text` 里就是 RX |
| 节表余量 | `SizeOfHeaders - (节表偏移 + 40*NumberOfSections)` | 有 | 有（头页） | 头页，通常 R |
| 文件 overlay | 最后一个节 `PointerToRawData+SizeOfRawData` 之后 | 有 | 无 | 不适用 |

CTF 里最常见的误判是把第一种当第三种：把代码写进磁盘富余区，`NtCreateSection` 之后跳过去，直接访问违例。判据是 `!dh` 里该 RVA 是否落在 `VirtualSize` 之内。

### 新增一节的最小改动集

真正要改的只有三处，其余都是校验：

1. `NumberOfSections` 加一（COFF 头偏移 +2，2 字节）；Windows 加载器对节数上限为 96，先确认没到顶。
2. 在节表末尾写一个 40 字节的 `IMAGE_SECTION_HEADER`：8 字节名（不足补零）、`VirtualSize`、`VirtualAddress`（= 上一节对齐后的末尾）、`SizeOfRawData`（按 `FileAlignment` 对齐）、`PointerToRawData`（按 `FileAlignment` 对齐，且不得与已有节重叠）、`Characteristics`。
3. `SizeOfImage` 上调为 `align_up(新节 RVA + VirtualSize, SectionAlignment)`；`SizeOfHeaders` 若因节表增长而不够，需整体后移所有 `PointerToRawData`，这一步最容易把文件改坏。

`Characteristics` 取 `0x60000020`（`CNT_CODE | MEM_EXECUTE | MEM_READ`）。如果取 `0xE0000020`（加 `MEM_WRITE`），节就是 RWX，加载后 `VirtualQuery` 直接暴露，等于放弃伪装。

### 保持 MEM_IMAGE：谁在验证一致性

`SEC_IMAGE` 建出来的 section，其视图页类型是 `MEM_IMAGE`（0x1000000），这是「合法映像」的强符号。但有三类验证会穿透它：

- **加载器侧**：`SizeOfImage`、`SectionAlignment ≥ FileAlignment`、节 RVA 不越界，任一不满足即 `STATUS_INVALID_IMAGE_FORMAT`；带 `GUARD_CF` 的映像还会跑 `LdrpCfgProcessLoadConfig` 建 bitmap。
- **代码完整性侧**：改动任何字节都会破坏 Authenticode。开启 CIG/`ProcessSignaturePolicy` 或 Smart App Control 的环境里，映像映射会被拒，典型错误是 `STATUS_INVALID_IMAGE_HASH`（0xC0000428）一类的哈希/签名失败。
- **CLR 侧**：托管程序集由 CLR 的 PE 解析器读元数据。新增一个不含元数据的可执行节通常不影响加载，但 `IMAGE_COR20_HEADER` 的 `MetaData` RVA/Size 必须仍指向有效范围；混合模式程序集还会校验 IL-only 标志，改坏就会在 `CorBindToRuntimeEx` 阶段失败。

还有一条常被忽略：自己 `NtCreateSection` + `NtMapViewOfSection` 映射的映像不会进 PEB 模块链，`DllMain`、TLS 回调、静态构造都不执行。要它们执行就得走 `LdrLoadDll`，而那时 PEB 里有记录，磁盘比对立刻成立。

### 页属性：`.text` 里的空隙默认不能写

页属性由节 `Characteristics` 决定：`MEM_EXECUTE|MEM_READ` → `PAGE_EXECUTE_READ`，`MEM_READ|MEM_WRITE` → `PAGE_READWRITE`。页尾零填充区继承同一保护，所以「`.text` 里多出来的零页」默认是 RX，写入仍需改权限。

若 section 是以 `PAGE_EXECUTE_WRITECOPY` 建的（`CreateFileMapping` 支持该保护），页初始为 0x80，第一次写触发 COW，私有页按文档被标为 `PAGE_EXECUTE_READWRITE` —— 这是「不改权限也能写 `.text`」的唯一正统解释，代价是页变 RWX 且 `QueryWorkingSetEx` 的 Shared 位归零。

### 检测面：磁盘与内存的双向差分

检测侧只要拿到「同一个模块的两份字节」就能闭合，方向有两个：

1. **内存 → 磁盘**：把 MEM_IMAGE 区按节表逐节读出，与磁盘同 RVA 处比对；差异即补丁/覆盖。pe-sieve 的模块比对与 HollowsHunter 的 dump 都走这条。
2. **磁盘 → 内存**：把文件按节表算出的「应该被映射的字节」与内存比对，能抓到「磁盘上被塞了东西但没映射」的情况（对本文的节内富余区有效）。

两条路都依赖节表自身可信。若攻击者同时改节表（把 `VirtualSize` 缩小以隐藏尾部代码），差分脚本必须先按 `SizeOfImage` 与 `SectionAlignment` 反推「应该有多大」，再和节表声明对照——不一致本身就是最强信号。

### 时效性：当前版本窗口与失效分层

| 层 | 引入/生效窗口 | 2026-12 状态 | 被谁取代或封堵 |
| --- | --- | --- | --- |
| `SEC_IMAGE` 映像映射 | NT4 起，NT6 后语义稳定 | 可用 | 无替代，但受签名与 CI 约束 |
| 节尾零填充承载代码 | 与映像映射同期 | 条件可用 | 需先改页权限（PROTECTVM 事件）或走 WRITECOPY |
| 新增节 + 改 `SizeOfImage` | 与映像映射同期 | 条件可用 | CIG/`ProcessSignaturePolicy`/Smart App Control 拦签名失效映像 |
| 节表 96 节上限 | 加载器长期约束 | 有效 | 超过即拒绝，无绕法 |
| `PAGE_EXECUTE_WRITECOPY` COW 写映像页 | NT6 起 | 条件可用 | ACG（Win10 1709+）在进程内封死 |
| CFG 加载期 bitmap | Win8.1+ | 有效 | 新增节不在 bitmap，间接调用被拒 |
| XFG（函数原型哈希） | Win11 22H2+ | 有效 | 跳到 `.text` 中间偏移的间接调用失败 |
| 扩展 DLL 特性 `EX_CET_COMPAT` | Win10 20H1 起随 CET 推广 | 有效 | 影子栈使 `ret` 型控制流迁移失效 |

## 攻击链与解题流程

### Step 1：判定载体与约束

**目的**：确认「可写文件 + 可映像映射 + 加载路径受控」三件事同时成立。

**命令**：

```powershell
dumpbin /headers .\target.dll | Select-String -Pattern 'section|alignment|image size|DLL characteristics'
Get-AuthenticodeSignature .\target.dll | Format-List Status, StatusMessage
```

**失败分支**：`Status` 不是 `Valid` 而目标进程开了 CIG，映像映射必然失败，改走「不落盘」路线（`pwn-dual-view-section.md` 或 `pwn-mem-image-patch.md`）。若目标是托管程序集且要求 CLR 能加载，先备份原始文件再比对 metadata 范围。

### Step 2：用脚本算空隙与节表余量

**目的**：在动手改文件前，把「哪里有空间、有多少、保护属性是什么」变成一张表。

**命令**：

```powershell
python .\pe_slack.py .\target.dll
```

**失败分支**：脚本报「节表余量不足 40 字节」时，新增节必须整体后移 `PointerToRawData`，改动面从 3 处变成全文件，风险陡增；此时优先考虑扩展最后一节的 `VirtualSize`（只改 2 个字段 + `SizeOfImage`）。

### Step 3：落改，保持最小 diff

**目的**：只动三个字段，让文件从「合法但不含载荷」变成「合法且含载荷」。

**命令**：

```powershell
# 用脚本写入：NumberOfSections+1、SizeOfImage 上调、追加 40 字节节头
python .\pe_slack.py .\target.dll --add-section .textx --vsize 0x200
```

**失败分支**：映射返回 `0xC000007B`（`STATUS_INVALID_IMAGE_FORMAT`）说明对齐或 `SizeOfImage` 仍有错，用 `dumpbin /headers` 复核三个字段；若返回 `0xC0000428` 一类哈希错误，是 CI 拦截，不是格式问题，不要再改节表。

### Step 4：触发映射并验证页类型

**目的**：确认映射出来的页 `Type` 确实是 `MEM_IMAGE`，且新节落在预期 RVA。

**命令**：

```c
NtCreateSection(&h, SECTION_MAP_READ | SECTION_MAP_EXECUTE, NULL, NULL,
                PAGE_EXECUTE_READ, SEC_IMAGE, hFile);
NtMapViewOfSection(h, GetCurrentProcess(), &base, 0, 0, NULL, &sz,
                   ViewUnmap, 0, PAGE_EXECUTE_READ);
VirtualQuery(base + newRva, &mbi, sizeof(mbi));   // 期望 Type == MEM_IMAGE
```

**失败分支**：`Type` 是 `MEM_MAPPED`（0x40000）说明 `SEC_IMAGE` 没生效（多半是 `AllocationAttributes` 被覆盖或文件不是合法 PE）。`base + newRva` 越界说明 `SizeOfImage` 与实际节范围仍不一致。

### Step 5：从检测侧复算一遍

**目的**：把「我改了什么」翻译成「检测器会看到什么」，决定是否需要额外规避。

**命令**：

```powershell
pe-sieve64.exe /pid <pid> /shellc /dmode 3
Get-AuthenticodeSignature .\target.dll | Select-Object Status
```

**失败分支**：pe-sieve 报模块与磁盘不一致时，说明差分成立，只能靠「改完再还原」缩短窗口；若报的是「未后备可执行区」而不是模块不一致，说明页类型没维持住，回到 Step 4 检查 `SEC_IMAGE`。

## 常见变体与绕过

- **只藏不跑**：把数据写进节内富余区，不进内存，纯做载体；对磁盘扫描有效，对内存扫描无效。
- **页尾零填充**：利用 `VirtualSize` 非对齐产生的零页，不新增节、不改 `SizeOfImage`，改动面最小；限制是空间不超过一个 `SectionAlignment`。
- **扩展最后一节**：只改 `VirtualSize` 与 `SizeOfImage`，节表不动；适合空间紧张且不想重排文件的场景。
- **复用可丢弃节**：`/FIXED` 链接下 `.reloc` 往往为空，把其 `PointerToRawData` 指向文件尾部即可承载，加载后该节仍是 R 属性，需要另一条改权限路径。
- **提高 `SizeOfHeaders`**：当节表余量不足 40 字节时唯一解，但要重排全部 `PointerToRawData`，一次算错就整体损坏。
- **节重叠加料**：让两个节的 `PointerToRawData` 指向同一段文件数据，磁盘上省空间，内存里表现为两个不同 RVA 的同内容节；检测侧靠「节数据指纹重复」抓到。
- **签名外壳 + 内嵌节**：外层保留有效签名，内层是另一个 PE 作为节数据存在，只有内层被额外映射时才执行；签名校验与执行面分离。
- **托管程序集追加节**：新增节不含 metadata，CLR 仍能加载；若改动 `MetaData` 目录则必然在 CLR 解析阶段失败。
- **ARM64X/ARM64EC 映像**：双架构映像有额外的 `CHPE`/`ARM64X` 节，追加节时要避开加载器的架构分派逻辑，且需对应 `FlushInstructionCache`。
- **改完还原（time-of-check）**：执行后立即把文件恢复原样，把「磁盘-内存差分」窗口压到毫秒级；代价是无法二次执行。

统一失效条件：目标进程开启 HVCI/CIG 且映像签名已破坏时，全部「改文件再映射」的变体一起失效，只剩内存侧路线。

## 工具与脚本模板

- `dumpbin /headers`：节表、对齐、`SizeOfImage` 一屏看完，最省事。
- `llvm-readobj --sections --file-headers`：跨平台、输出稳定，适合脚本解析。
- `pefile`（Python）：字段级读写 PE，适合做最小 diff；本文脚本不依赖它以便离线跑。
- PE-bear：图形化改节表，适合手工验证对齐是否算错。
- CFF Explorer：节头编辑器，改完立即能看 `SizeOfImage` 是否自洽。
- LordPE：老牌节表工具，适合对照历史题目的改法。
- x64dbg `!dh` 等价物（`dump` 视图 + 节窗口）：运行时确认节是否真被映射。
- WinDbg `!dh -f` / `!vad`：内存侧节视图与 VAD，一步到位。
- pe-sieve：模块与磁盘差分、未后备可执行区两类报告。
- `sigcheck -h`：快速看签名是否仍有效，判断 CI 路线是否可行。
- `Get-AuthenticodeSignature`：PowerShell 侧签名状态，适合写进自动化脚本。
- 下附 Python 脚本：纯标准库解析节表，输出四类空隙与新增节可行性。

```python
# pe_slack.py —— 纯标准库解析 PE 节表，输出四类空隙与新增节余量（只读，不写文件）
import struct
import sys


def parse(path):
    data = open(path, "rb").read()
    if data[:2] != b"MZ":
        raise SystemExit("不是 MZ 文件")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise SystemExit("缺少 PE 签名")
    coff = e_lfanew + 4
    nsec, = struct.unpack_from("<H", data, coff + 2)
    size_opt, = struct.unpack_from("<H", data, coff + 16)
    opt = coff + 20
    magic, = struct.unpack_from("<H", data, opt)
    if magic not in (0x10B, 0x20B):
        raise SystemExit(f"未知可选头 magic {magic:#x}")
    sec_align, file_align = struct.unpack_from("<II", data, opt + 32)
    size_image, size_headers = struct.unpack_from("<II", data, opt + 56)
    if nsec > 96:
        print(f"[!] 节数 {nsec} 超过加载器上限 96")
    table = opt + size_opt
    print(f"节数={nsec}  SectionAlignment={sec_align:#x}  FileAlignment={file_align:#x}")
    print(f"SizeOfImage={size_image:#x}  SizeOfHeaders={size_headers:#x}")
    tail = table + 40 * nsec
    room = size_headers - tail
    print(f"节表末尾={tail:#x}  新节头余量={room} 字节 "
          f"({'够' if room >= 40 else '不足，需后移 PointerToRawData'})")

    for i in range(nsec):
        off = table + 40 * i
        name = data[off:off + 8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        characteristics, = struct.unpack_from("<I", data, off + 36)
        exec_ = bool(characteristics & 0x20000000)
        write = bool(characteristics & 0x80000000)
        file_slack = max(0, rsize - vsize)                      # 磁盘有、内存没有
        page_slack = (-vsize) % sec_align if sec_align else 0    # 内存有、磁盘没有
        print(f"{name:8s} va={vaddr:#08x} vs={vsize:#08x} rs={rsize:#08x} "
              f"X={int(exec_)} W={int(write)} 磁盘富余={file_slack:#x} 页尾={page_slack:#x}")
        if vaddr + vsize > size_image:
            print(f"  [!] 越界：{name} 的 RVA+VirtualSize 超出 SizeOfImage")


if __name__ == "__main__":
    parse(sys.argv[1] if len(sys.argv) > 1 else "target.dll")
```

判读要点：`磁盘富余` 是为了告诉你「哪些字节根本不会被映射」，`页尾` 才是真正可用的内存空间；`新节头余量` 决定这次改动是小 diff 还是全文件重排。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 映射返回 `0xC000007B` | 改了节表但 `SizeOfImage` 没同步上调 | `dumpbin /headers` 对照 `SizeOfImage` 与最大 RVA+VirtualSize |
| 代码写进磁盘富余区，执行时访问违例 | 该区间不在 `VirtualSize` 内，根本未被映射 | `!dh` 看目标 RVA 是否落在节声明范围内 |
| 新增节后文件能打开、加载却失败 | 新节头写在了 `SizeOfHeaders` 之外或覆盖了已有节数据 | 检查新节头偏移是否 `< SizeOfHeaders`，且不与任何 `PointerToRawData` 重叠 |
| 加载成功但跳到新节就崩 | `PointerToRawData` 未按 `FileAlignment` 对齐 | 对齐后重算 `SizeOfRawData`，两者必须同对齐 |
| 间接调用触发 `0xC0000409` | 映像带 `GUARD_CF`，新节不在 bitmap | 查 `DllCharacteristics` 的 0x4000 位；改用直接 `jmp` |
| 同一文件在原机器能映射、在目标机被拒 | 目标机开了 CIG/Smart App Control，签名已失效 | `Get-AuthenticodeSignature` + 进程缓解策略对比 |
| 托管程序集加载时报 metadata 错误 | 改动了 `IMAGE_COR20_HEADER` 指向的范围 | 用 `ildasm`/`dnfile` 复核 metadata RVA 与 Size |
| 差分脚本报「不一致」但二进制明明没改 | 节表被缩小的 `VirtualSize` 骗过了按节遍历 | 按 `SectionAlignment` 与 `SizeOfImage` 反推应有大小，再与节表对照 |

## 进阶方向

- 想补「同一物理页两个视图」：读 `pwn-dual-view-section.md`，那里解释了为什么不能靠两个 section 共享物理页。
- 想覆盖已加载模块而不是新造映像：读 `pwn-module-stomping-family.md`，节表路线与模块路线在检测侧是同一套差分。
- 只做单页补丁：读 `pwn-mem-image-patch.md`，能把 COW 与 Shared 位讲清楚。
- 想从扫描器角度反推：读 `pwn-moneta-evasion.md`，节表异常与熵特征都在那篇的判据里。
- 缓解策略：`pwn-windows-cfg-bypass.md`（CFG/XFG 目标登记）与 `pwn-cet-shadow-stack.md`（影子栈对 `ret` 迁移的影响）。
- 想继续做工具：把本文脚本扩成「自动重排 `PointerToRawData`」的版本，是理解 PE 装载顺序最快的练习。
- 想验证真实加载器行为：在 Win11 24H2 与 Server 2025 上分别映射同一个改过的映像，对比错误码差异，是区分「格式错」与「策略拦」的最省事办法。

## 参考来源

- [PE Format（Microsoft Win32 文档）](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)：节头、`SizeOfImage`、`SizeOfHeaders`、`DllCharacteristics` 与 96 节上限的权威定义（访问于 2026-12-14）
- [Memory Protection Constants（WinNT.h）](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants)：`PAGE_EXECUTE_WRITECOPY` 与文件映射对象的相容关系（访问于 2026-12-14）
- [MEMORY_BASIC_INFORMATION structure（winnt.h）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)：用 `Type == MEM_IMAGE` 验证映像映射是否生效（访问于 2026-12-14）
- [CreateFileMappingW function（memoryapi.h）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-createfilemappingw)：`SEC_IMAGE` 与保护属性的组合约束（访问于 2026-12-14）
- [PROCESS_MITIGATION_DYNAMIC_CODE_POLICY（winnt.h）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy)：判断目标进程是否禁用动态代码（访问于 2026-12-14）
- [4.1. Detect shellcodes (shellc) · hasherezade/pe-sieve Wiki](https://github.com/hasherezade/pe-sieve/wiki/4.1.-Detect-shellcodes-(shellc))：扫描器如何区分模块内与未后备代码（访问于 2026-12-14）
- [DLL hollowing: VMRay feature highlights](https://www.vmray.com/feature-highlight-dll-hollowing)：差分检测在商业沙箱里的落地方式（访问于 2026-12-14）
- [EDR 对抗之内存合法性检查规避（先知社区）](https://xz.aliyun.com/news/18653)：MEM_IMAGE 与 MEM_PRIVATE 的检测优先级讨论（访问于 2026-12-14）
