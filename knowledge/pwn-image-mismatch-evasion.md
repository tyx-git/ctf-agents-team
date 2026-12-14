---
title: "CTF Pwn - 映像页不一致规避"
categories: ["pwn"]
topics:
  - "影像页一致性的三个平面：类型、备份、内容"
  - "mapping_scan / headers_scan / code_scan 的字段语义"
  - "COW 写代码页留下的永久痕迹"
  - "整模块替换、hollowing 与 ghosting 的差异面"
  - "合法钩子与恶意补丁的可分性"
signals:
  - "pe-sieve 报告里 scanned.modified 的 patched / replaced / hdr_modified 任一非零"
  - "题目要求「内存镜像与磁盘文件一致」，但不允许重启进程"
  - "main_image_path 为空，或 mapping_scan 里 mapped_file 为空"
  - "headers_scan 中 ep_modified 或 sec_hdr_modified 为 1"
  - "code_scan.patches 非零，且 dump 出 .tag 补丁清单"
  - "iat_scan.hooks 非零，或出现 .iat_hooks.txt"
  - "磁盘上的原始文件被删除后进程仍在运行"
  - "同一段代码在 hook 遍布的 ntdll 里不报警、在自己模块里报警"
load_when: "当扫描器报告 patched、replaced 或 hdr_modified，需要判断差异落在影像页的类型、备份还是内容平面，并选择规避路线时加载本文"
---

# CTF Pwn - 映像页不一致规避
> **适用版本**：Windows 10 1809（17763）– Windows 11 24H2（26100），x64 与 WOW64；PE-sieve 0.3.9–0.4.1.1（2025-09-13）
> **最后更新**：2026-12-14
> **覆盖**：映像页与磁盘文件不一致的三类检测面（类型/备份/内容），以及 patched、replaced、hdr_modified、unreachable_file 的成因与规避原语
> **参考**：PE-sieve 0.4.1.1、HollowsHunter、Moneta v1.0
> **边界**：本文只处理「已加载模块的影像一致性」；把代码塞进模块地址范围的手法见 `pwn-module-stomping-family.md`，被判定为 shellcode 的那条线见 `pwn-pe-sieve-evasion.md`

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

「映像页不一致」不是一个检测项，而是一族检测项的统称。看到 `modified` 里任意一项非零，第一件事是判断差异落在哪个平面，因为三个平面的解法互不通用。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `scanned.modified.patched` 非零 | 可执行节的字节与磁盘文件不同，典型是 inline hook 或热补丁 | 看 `code_scan` 的补丁偏移落在函数入口还是中段 |
| `scanned.modified.replaced` 非零 | 内存里的镜像与磁盘文件不是同一份 PE，整模块级差异 | 查 `mapping_scan` 的两个路径字段 |
| `main_image_path` 为空 | 主模块没有可对应的磁盘备份（或备份不可达） | 结合 `unreachable_file` 判断是删除还是从未落盘 |
| `mapping_scan.module_file` 与 `mapped_file` 不同 | PEB 里声明的路径与实际 backing file 不是同一个文件 | 双视图/路径伪造，看哪个字段更可信 |
| `mapped_file` 为空 | 模块由 pagefile 支撑的 section 创建，无文件来源 | 这是 Doppelgänging 类手法的强特征，别再去比内容 |
| `headers_scan.ep_modified` 为 1 | 入口点被改写，hollowing 与整模块替换的常见后果 | 与 `is_pe_replaced` 一起看，后者更严重 |
| `headers_scan.sec_hdr_modified` 为 1 | 节表被改：加节、改大小、改属性 | 加节类手法必中，改属性类看 `sections_count` |
| `code_scan.patches` 为 0 但 `headers_scan` 有项为 1 | 差异只在头部，内容没动 | 头部是「最便宜就能查」的面，几乎无法规避 |
| `iat_scan.hooks` 非零 | IAT 被改写，属于导入面而不是影像面 | 走 `pwn-iat-hook-evasion` 那条线，别混谈 |
| `used_reflection` 为 1 | 扫的是进程快照，短时补丁有可能被漏掉 | 只能说明「快照时刻一致」，不能推出「一直一致」 |

两个补充判据：`.text` 里 ntdll 的已知函数前几个字节被改，在很多部署里属于「预期 hook」，会被基线排除；而同一份补丁落在 `.text` 中段，就几乎必然被当成异常。所以「patched 非零」本身并不等于失败，**位置与可解释性**才是判据。

## 核心知识点

### 三个平面：类型、备份、内容

影像一致性要同时成立三个条件，任何一个不成立都是「不一致」，但字段完全分散在不同的 scan 段里：

- **类型平面**：`VirtualQueryEx` 的 `Type` 是否为 `MEM_IMAGE`、`Protect` 是否与映像页该有的权限一致。这一平面最便宜，只需枚举。
- **备份平面**：这块内存有没有对应的磁盘文件、路径是什么、文件是否还可读。`mapping_scan` 的 `module_file`（PEB 声明路径）与 `mapped_file`（真实 backing file）是这里的两个锚点。
- **内容平面**：字节与文件是否一致。`headers_scan` 比头部，`code_scan` 比可执行节，两者都是「拿文件当基准」的比较。
- 三个平面由便宜到昂贵排列：类型（枚举）→ 备份（取路径）→ 内容（读文件 + 逐字节比较）。对手的扫描预算决定了它会做到哪一层，你的规避必须针对实际被实现的那几层，而不是理论上的全部。

### headers_scan 的六个布尔字段

`headers_scan` 是「拿文件当基准比头部」，六个字段分别对应头部被改的不同层次：

- `is_pe_replaced`：头部里的信息与磁盘文件对不上，本质是「这不是同一份 PE」，和 `replaced` 计数互为印证。
- `dos_hdr_modified`、`file_hdr_modified`、`nt_hdr_modified`：DOS 头、COFF 头、可选头三层各自被改，越靠后的层级改动越少见，也越可疑。
- `ep_modified`：`AddressOfEntryPoint` 被改。hollowing 的典型后果是入口点指向别人的代码，这一项最容易亮。
- `sec_hdr_modified`：节表被改。加节、改节大小、改节属性都会命中，且 `sections_count` 会跟着变。
- 头部比对的成本极低（只需要读文件头那一小段），所以它是所有部署里最先被实现的一项；「绕过头部比对」在实践中通常等于「不要改头部」。

### code_scan 的 patch 语义

`code_scan` 只比较可执行节，`patches` 是一个计数，`scanned_sections` 说明有多少节参与了比较：

- `patches` 为 0 且 `scanned_sections` 为 0，表示没有可比对象（备份不可读或被跳过），不等于「干净」。
- 命中时会把补丁清单 dump 成 `.tag` 文件，逐条给出偏移与长度，这比计数更有价值：它告诉对手你改的是「函数入口」还是「函数中段」。
- 与 `workingset_scan` 的分工要分清：`code_scan` 是「文件比较」派，`workingset_scan` 是「枚举 + 形状」派。前者需要备份可读，后者不需要。
- 因此「删掉磁盘文件」能让 `code_scan` 失去基准（变成 `unreachable_file`），但那是另一个信号，不是干净。

### COW：写代码页之后到底发生了什么

写入一个 `PAGE_EXECUTE_READ` 的映像页会触发 copy-on-write：内核为进程生成私有副本，原文件不受影响。

- 副本仍属于 image section，所以 `Type` 依旧是 `MEM_IMAGE`；只看类型的扫描器看不出异常。
- 内容差异是**永久的**：只要进程不退出，每次 `code_scan` 都会看到同一处差异。补丁不是「一次性动作」，而是长期状态。
- 私有页会计入 Private Working Set，`VMMap`、内存统计、`GetProcessMemoryInfo` 都能看到私有提交增长，这是一条独立于扫描器的旁路信号。
- 若写入后还把权限改成可写或可执行可写，`Protect` 也会变，于是类型平面与内容平面同时报警——这是最容易被抓的组合。
- 结论：对抗内容比较的正确方向是「不要写代码页」，而不是「把补丁写得更像原文件」。

### 合法钩子与恶意补丁的可分性

很多部署在扫之前会先跑一遍基线，把已知的 EDR inline hook 排除掉，于是「patched 非零」在实战里未必是失败。可分性靠三个弱特征：

- **位置**：改在导出函数入口（前 5–14 字节）像 hook，改在函数中段像后门。
- **形态**：`jmp rel32` 到模块外、或 `mov rax, imm64; jmp rax` 是典型 hook stub；改成 `push/ret`、改条件跳转则更像手工补丁。
- **目标**：跳转目标落在另一个已加载模块内，可解释性高；跳进无模块归属的私有可执行区，直接触发前一篇的所有信号。

对规避的含义：把「必须改代码」的需求压到「改数据」或「改配置」上；如果非改不可，让改动落在已经被别人 hook 覆盖的函数上——但这条依赖对方配置，换环境就失效。

### 时效性：当前版本窗口与失效分层

- **0.4.1.1（2025-09-13）**：修掉反射加载 PE 的 dump 基址查找问题。结论：「dump 失败 → 安全」这条老经验已经封堵，反射加载的镜像现在会被正确 dump 出来比对。
- **Process Ghosting（2021 起，Win10/11 上仍可复现）**：靠「image section 建立后删除文件」制造无备份模块，表现就是 `main_image_path` 空或 `unreachable_file` 非零。结论：不是不可用，而是**特征极其明确**，检测侧看这一项就够。
- **Process Herpaderping**：部分构建已缓解（内核对 image section 的校验加强）。结论：跨版本可复现性差，比赛环境里先验证内核构建号。
- **TxF Doppelgänging**：随 TxF 弃用写「已封堵」，别再把这条路当可用手法。
- **模块替换面**：`replaced` 的判定依赖「内存镜像 vs 文件」的整体比对，0.4.x 各版本都稳定，属于最难规避的一项。
- **Win11 24H2 内核 shadow stack 研究（2025 年公开）**：用户态 WRSS/INCSSP 成为新边界；但它约束的是「能不能执行」，不改变映像一致性判定，两条线独立。
- **当前分层**：内容平面「永久痕迹，稳定检出」；备份平面「可操作但特征明确」；类型平面「只能靠改属性，而属性又是别人的输入」；头部平面「最便宜，基本无法规避」。
- **被谁取代**：单点字节补丁的时代已过去，主流转向「不改代码、改数据面」（ETW/AMSI patchless 一类）与「映射形态」（模块 stomping），本文的两条相邻篇各自覆盖一边。

## 攻击链与解题流程

拿到的扫描器若会输出 `modified` 段，流程重点就不是「怎么打补丁」，而是「怎么让三个平面同时成立」。

### Step 1：定平面

**目的**：先确认差异落在类型、备份还是内容，避免对错靶子。
**命令**：`jq -r '.scan_report.scanned.modified' out/scan_report.json` 与 `jq -r '.scan_report.scans[].mapping_scan' out/scan_report.json`
**失败分支**：若三段都没有相关字段，说明该部署没实现这一层（或者没开 `/iat`、`/dmode` 之类选项），此时按「检测面不存在」处理，不要假设它一定在比。
**判据**：`patched` 与 `replaced` 都为零、`headers_scan` 全 0、`mapping_scan` 两路径相等，四项齐了才算类型与内容都过。

### Step 2：复现最小不一致

**目的**：在可解释的最小改动下确定比较基准，之后才谈得上规避。
**命令**：在干净宿主里对 `.text` 打一个字节，再 `pe-sieve64.exe /pid <pid> /json /out ./probe`，读 `code_scan.patches` 与 `.tag` 偏移。
**失败分支**：若 `patches` 仍为 0，说明该节没参与比较（备份不可读或节属性不符），先解决基准问题，别急着改 payload。
**判据**：补丁偏移必须与你写入的位置一一对应；偏移错位说明比对用的是 RVA 还是文件偏移没对齐。

### Step 3：把差异挪到可解释位置

**目的**：让「必须存在的改动」落在对手会过滤或不在意的地方。
**命令**：把改动从 `.text` 中段挪到已被 hook 覆盖的函数入口，或从代码页挪到 `.rdata` 的配置字节；每挪一次重跑 Step 1 的三段读数。
**失败分支**：若挪到数据段后 `patched` 归零但 `replaced` 仍非零，说明比较面覆盖了全镜像（不只可执行节），此时内容路线走不通。
**判据**：`code_scan.patches` 归零、`headers_scan` 全 0，同时 `workingset_scan` 没有新增可疑项。

### Step 4：消除备份平面差异

**目的**：让「模块用哪个文件」这件事自洽：PEB 路径、真实 backing file、可达性三者一致。
**命令**：用 `System Informer` 或 `VMMap` 查看该模块的 Mapped File 列，与自己 exp 里读到的 `GetMappedFileName` 结果逐字比对。
**失败分支**：若 `mapped_file` 为空，说明你用的是 pagefile 支撑的 section，这不是「规避成功」而是「换了另一条检测线」，直接跳到变体节的 ghosting/替换段。
**判据**：`module_file` 与 `mapped_file` 必须相等且非空，`unreachable_file` 为 0。

### Step 5：回归与交叉验证

**目的**：确认不是靠「扫描器看不见」通过，而是它看见了也认为没问题。
**命令**：`pe-sieve64.exe /pid <pid> /json /iat /out ./final && jq -e '.scan_report.scanned.errors == []' final/scan_report.json`
**失败分支**：若 `errors` 非空或 `dump_report` 里出现失败条目，说明你可能只是让某一步不可达，换一个扫描器（Moneta 的方位不同）立刻现形。
**判据**：`errors` 为空、三个平面全零、`dump_report` 里模块 dump 成功——三条同时满足才算通过。

## 常见变体与绕过

1. **字节补丁（inline hook 形态）**：改函数入口前几字节；命中 `patched` 且 `.tag` 给出精确偏移，位置决定它是否被当成预期 hook。
2. **热补丁（五字节前导）**：把改动写成「先跳到预留区再跳回」，形态上像系统自己的热补丁；只在比较器只看入口时有效。
3. **整模块替换**：内存里放的是另一份 PE；`replaced` 必中，除非对手只比可执行节。
4. **hollowing（挂起→换镜像→恢复）**：入口点与节表都会变，`ep_modified` 与 `sec_hdr_modified` 是主要抓手。
5. **Doppelgänging 类**：靠事务性文件操作制造「路径指向 A、内容来自 B」，TxF 弃用后这条已封堵，不要再当主线。
6. **Herpaderping 类**：image section 建立后再改文件内容，制造「文件与镜像不一致」的合法解释；部分内核构建已缓解。
7. **ghosting 类**：image section 建立后删除文件，`main_image_path` 空、`unreachable_file` 非零；可用但特征最明确。
8. **module stomping**：借用已加载模块的地址范围放代码，类型与备份平面都干净，问题只剩内容平面——那是 `pwn-module-stomping-family.md` 的领域。
9. **节表扩展**：往节表里加一节，`sec_hdr_modified` 与 `sections_count` 必中；看似最灵活，实则最容易被抓。
10. **双视图（同一文件两个映射）**：`module_file` 与 `mapped_file` 不同只是因为路径规范化差异时，需要先判「真不一致」还是「写法不一致」。

## 工具与脚本模板

| 工具 | 用法要点 |
| --- | --- |
| `pe-sieve64.exe` | `/json /iat /dmode` 控制报告粒度；`replaced`/`patched` 在 `scanned.modified` 下 |
| `hollows_hunter64.exe` | 批量扫全进程，适合验证「换进程后是否还干净」 |
| `Moneta64.exe` | 从 region 视角交叉验证，不看文件比对只看形状 |
| `System Informer` | Mapped File 列直接给出 backing file，比问 PEB 快 |
| `VMMap` | 看 Private Working Set 变化，COW 写页的旁路证据 |
| `WinDbg` | `!dh <base>` 看头部、`!address` 看区域类型、`db` 直接读字节 |
| `dumpbin /headers` | 与在线镜像逐字段对照，确认是哪一层头被改 |
| `PE-bear` / `CFF Explorer` | 图形化比对节表与数据目录 |
| `pefile` | 脚本里解析节表，做批量比对 |
| `LIEF` | 重建/重排 PE 时保持节表自洽，便于复现类题目 |
| `PowerShell Get-FileHash` / `fc.exe` | 快速确认「文件是否被换过」，比逐字节便宜 |
| `jq` | 读 `scanned.modified`、`mapping_scan`、`headers_scan` 三段 |

下面脚本只读两个文件，把「内存 dump 的模块」与「磁盘原始文件」按节比较，直接预判 `code_scan.patches` 与 `sec_hdr_modified` 会不会亮。它只用标准库，不依赖 pefile，不写任何文件。

```python
#!/usr/bin/env python3
# img_page_diff.py — 节级比较「内存 dump 的模块镜像」与「磁盘原始文件」
# 用法: python img_page_diff.py <dump.bin> <original.exe|dll>
# 依赖: 仅标准库；只读，不写文件
# 注意: 只有 UNMAPPED 形式的 dump（按文件对齐）结果才有意义；
#       mapped 形式的 dump 需要先按节 RVA 重排再比。
import struct
import sys

EXEC = 0x20000000    # IMAGE_SCN_MEM_EXECUTE
HEADER_PROBE = 0x400  # 头部比较的探测长度


def _u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def parse_pe(data):
    """返回 (节列表, SizeOfHeaders)。节元素: (名字, RawPtr, RawSize, Characteristics)"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise SystemExit("不是 MZ 开头的 PE 镜像")
    e_lfanew = _u32(data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise SystemExit("找不到 PE 签名")
    coff = e_lfanew + 4
    nsec = _u16(data, coff + 2)
    optsz = _u16(data, coff + 16)
    opt = coff + 20
    size_of_headers = _u32(data, opt + 60) if optsz >= 64 else 0
    sec = opt + optsz
    rows = []
    for i in range(nsec):
        o = sec + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
        rawsz = _u32(data, o + 16)
        rawptr = _u32(data, o + 20)
        chars = _u32(data, o + 36)
        rows.append((name, rawptr, rawsz, chars))
    return rows, size_of_headers


def diff_bytes(a, b):
    """统计两段字节在共同长度内的差异个数"""
    n = min(len(a), len(b))
    return sum(1 for i in range(n) if a[i] != b[i])


def main():
    if len(sys.argv) != 3:
        print(__doc__ or "usage: img_page_diff.py <dump> <original>")
        return 2

    dump = open(sys.argv[1], "rb").read()
    disk = open(sys.argv[2], "rb").read()
    dsec, dhdr = parse_pe(dump)
    ksec, khdr = parse_pe(disk)
    kmap = {name: (ptr, size, ch) for name, ptr, size, ch in ksec}

    tag = "sec_hdr_modified 预计为 1" if len(dsec) != len(ksec) else "节表数量一致"
    print(f"节数量: dump={len(dsec)} disk={len(ksec)}  -> {tag}")

    probe = min(dhdr, khdr, HEADER_PROBE, len(dump), len(disk))
    hdiff = diff_bytes(dump[:probe], disk[:probe])
    print(f"头部差异: {hdiff} 字节（前 0x{probe:x} 内）"
          f"{' -> headers_scan 会亮' if hdiff else ' -> 头部一致'}")

    exec_hits = 0
    for name, ptr, size, chars in dsec:
        if name not in kmap:
            print(f"{name:8} 只在 dump 中出现（等价于新增节）")
            continue
        kptr, ksize, _ = kmap[name]
        n = diff_bytes(dump[ptr:ptr + size], disk[kptr:kptr + ksize])
        is_exec = bool(chars & EXEC)
        if n and is_exec:
            exec_hits += 1
        print(f"{name:8} raw=0x{ptr:06x} size=0x{size:06x} diff={n:<8} "
              f"exec={'Y' if is_exec else 'N'}")

    verdict = "code_scan.patches 预计非零" if exec_hits else "code_scan 预计为 0"
    print(f"\n可执行节中不一致的节数={exec_hits} -> {verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

用它做回归时，把 PE-sieve 用 `/dmode` 控制 dump 形式，保证 dump 是 UNMAPPED；否则节内偏移会整体错位，脚本会报出一堆假差异。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `patched` 归零但 `replaced` 仍非零 | 比较面覆盖整个镜像，不只是可执行节 | 逐个节跑上面的脚本，看非执行节是否有差异 |
| dump 出来的镜像与磁盘文件「普遍不同」 | dump 是 mapped 形式，按 RVA 对齐，与文件偏移错位 | 改用 `/dmode` 的 UNMAPPED，或脚本里先按 RVA 重排 |
| 只删磁盘文件后以为「干净」 | `code_scan` 失去基准，但会变成 `unreachable_file` | 直接读 `scanned.modified.unreachable_file` |
| 内存里改了但扫描器不报 | 该进程是 WOW64，扫描器按 32 位视角比对 | 用 `pe-sieve32.exe` 对同一进程复扫 |
| 头改了一个字节，`patched` 仍为 0 | 头部不在 `code_scan` 的比较范围，属 `headers_scan` | 看 `headers_scan` 的六项，别只看 modified |
| 模块名单里有名字但映射不到文件 | PEB 链表条目与实际映射脱钩 | `mapping_scan.mapped_file` 为空即为该情况 |
| 私有内存增长但内容没变 | 写 COW 页只影响私有副本，页面被复制过 | `VMMap` 看 Private Working Set，配合内容比对 |
| `/iat` 未开时 hooks 恒为 0 | 该面必须显式开选项才会扫 | 命令里加 `/iat`，或直接看有没有 `.iat_hooks.txt` |

## 进阶方向

- 内容平面走到尽头后，唯一还成立的是「不改代码」：把逻辑挪到数据面（配置、回调、注册表、ETW 提供者），这是 2025 年 patchless 系列的主线。
- 备份平面可以继续研究 section 对象的来源（`NtCreateSection` 的 file handle 与 pagefile 分支），但注意它一定会在 `mapped_file` 留痕。
- 类型平面与 CFG/XFG 的交叉：`PAGE_TARGETS_INVALID` 之类的保护位会改变区域的合法性判定，见 `pwn-windows-cfg-bypass.md`。
- 想在 CTF 里复现「同一进程两种视角」，可以用 WOW64 与跨位宽 dump 的组合，观察 `is_64_bit` 与节表解析的分歧。
- 把本文与 `pwn-pe-sieve-evasion.md` 叠起来用：先让区域不属于模块（避开 shellc 面），再保证进模块后内容一致（避开本文面），两条都过才算真的进了模块。

## 参考来源

1. [PE-sieve Wiki: 3.3. JSON reports](https://github.com/hasherezade/pe-sieve/wiki/3.3.-JSON-reports)（访问于 2026-12-14）
2. [PE-sieve repository](https://github.com/hasherezade/pe-sieve)（访问于 2026-12-14）
3. [PE-sieve v0.4.1.1 release](https://github.com/hasherezade/pe-sieve/releases/tag/v0.4.1.1)（访问于 2026-12-14）
4. [HollowsHunter](https://github.com/hasherezade/hollows_hunter)（访问于 2026-12-14）
5. [Memory Protection Constants (WinNT.h)](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants)（访问于 2026-12-14）
6. [CreateFileMappingA function (SEC_IMAGE)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createfilemappinga)（访问于 2026-12-14）
7. [Masking Malicious Memory Artifacts – Part II: Blending in with False Positives](https://www.forrest-orr.net/post/masking-malicious-memory-artifacts-part-ii-insights-from-moneta)（访问于 2026-12-14）
8. [Moneta — live usermode memory analysis](https://github.com/forrest-orr/moneta)（访问于 2026-12-14）
