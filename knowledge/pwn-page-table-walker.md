---
title: "x86-64 页表手工遍历与 PTE 利用"
categories: ["pwn"]
topics: ["x86-64", "page-table", "tlb", "pte", "kernel-pwn"]
signals: ["pagemap", "cr3", "page-table-walk", "pte", "tlb-shootdown", "cow"]
load_when: "当题目提供内核或用户态任意读写、需要把虚拟地址手工翻译为物理地址，或需要篡改 PTE 完成提权时加载。"
---

# x86-64 页表手工遍历与 PTE 利用

> **适用版本**：Linux 5.4–6.12 x86-64 四级页表；QEMU 8.x 内核靶机；pwntools 4.13 / glibc 2.31+
> **最后更新**：2026-12-04
> **覆盖**：PML4/PDPT/PD/PT 位域、CR3 与 PCID、TLB 与 shootdown、PTE 的 NX/WP/US 位、手工地址翻译、`/proc/self/pagemap`、页表 UAF 与 PTE 覆写、mmap 与 COW
> **参考**：见文末「参考来源」；正文用 [已验证] / [需实测] / [仅推测] 标注证据强度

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

第一信号：题目给你一个“任意读/任意写”原语（内核模块的 `read64`/`write64`、`/dev/xxx` 的 ioctl、DMA 描述符，或某个 UAF 堆块），却要求你操作“物理地址”；或者目标是一块 PTE，需要先算出它所在的页表页。只要出现 `pagemap`、`cr3`、`physmap`、`page_offset_base`、`PTE` 这类词，就按本页流程走。

5 分钟命令清单：
```bash
uname -r
grep -m1 -oE 'smep|smap|pcid|la57|pse|pge' /proc/cpuinfo | sort -u
grep -E 'CONFIG_(RANDOMIZE_BASE|PAGE_TABLE_ISOLATION|X86_5LEVEL)=' /boot/config-$(uname -r) 2>/dev/null \
  || zcat /proc/config.gz 2>/dev/null | grep -E 'CONFIG_(RANDOMIZE_BASE|PAGE_TABLE_ISOLATION|X86_5LEVEL)='
cat /proc/self/maps | head -n 5
cat /proc/sys/kernel/randomize_va_space
sudo dd if=/proc/self/pagemap bs=8 count=1 2>/dev/null | xxd
# QEMU monitor: (qemu) info registers ; (qemu) x/4gx $cr3
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| `pagemap` 条目全 0 或 PFN 恒为 0 | 无 `CAP_SYS_ADMIN`，或目标页未驻留 | 换 root；先访问目标页触发缺页 |
| 读出的 PTE bit0 = 0 | 页不存在、被换出或索引算错 | 核对 VA 规范性与各级索引；先读一次目标页 |
| 改完 PTE 行为不变 | TLB 仍缓存旧项，或改错层级 | `invlpg`、重载 CR3，或换未使用过的 VA |
| 改 PTE 后 oops 在 `page_fault_oops` | 把 PTE 里的物理地址当虚拟地址解引用 | 用 direct map 的 `__va()` 换算 |
| 有任意读却 walk 到 0 | KPTI 下拿到用户态精简 CR3，或 PCID 未屏蔽 | 用 `cr3 & ~0xfff`；改读 `mm->pgd` |
| 2 MB 大页区域偏移算错 | 漏看 PDPTE/PDE 的 PS 位 | 检查 bit7，按 30/21 位偏移合成 |

## 核心知识点

### 48 位虚拟地址与四级索引

| 层级 | 索引位 | 右移 | 表项大小 | 单个表项覆盖 |
|---|---|---|---|---|
| PML4 | 47:39 | 39 | 8 B | 512 GB |
| PDPT | 38:30 | 30 | 8 B | 1 GB |
| PD | 29:21 | 21 | 8 B | 2 MB |
| PT | 20:12 | 12 | 8 B | 4 KB |
| offset | 11:0 | 0 | 无 | 4 KB 内偏移 |

公式：`idx = (va >> shift) & 0x1ff`，`pa_frame = pte & 0x000f_ffff_ffff_f000`（位 51:12），`phys = pa_frame | (va & 0xfff)`。

规范性检查：`va >> 48` 必须是位 47 的符号扩展。用户地址位于低半区（如 `0x00007ffc12345678`），内核 direct map 位于高半区（如 `0xffff888000000000`）；walk 非规范地址会读到无意义表项。

[已验证] `0x00007ffc12345678` 的四级索引为 PML4 `0x0ff`、PDPT `0x1f0`、PD `0x091`、PT `0x145`，offset `0x678`，重组后与原地址一致（见文末脚本真实输出）。

### 表项格式与大页

每一级表项格式基本一致：bit0 P、bit1 RW、bit2 US、bit3 PWT、bit4 PCD、bit5 A、bit6 D、bit7 PS/PAT、bit8 G、bit11:9 软件可用、bit51:12 物理页号、bit62:59 pkey、bit63 NX。

- PDPTE.PS=1 是 1 GB 页：物理基址取位 51:30，offset 用 29:0，PAT 搬到 bit12。
- PDE.PS=1 是 2 MB 页：物理基址取位 51:21，offset 用 20:0，PAT 也在 bit12。
- NX 是“任一被使用的层级置位即不可执行”；能否真正执行还取决于 `EFER.NXE`。
- PFN 有效位宽由 `MAXPHYADDR` 决定，常见 36–46 位，不要假定 52 位都有效 [需实测]。

### CR3、PCID 与地址空间切换

CR3 位 51:12 是 PML4 物理基址；`CR4.PCIDE=1` 时位 11:0 是 PCID；位 63 是 `MOV CR3` 的 no-flush 提示。用户态不能读 CR3，需要漏洞或调试器。

- `mm_struct->pgd` 是 PML4 的内核虚拟地址，`__pa(mm->pgd)` 才得到物理地址；`__pa()` 依赖 `page_offset_base`，KASLR 下会漂移 [需实测]。
- KPTI：用户态 CR3 只含极少量映射，内核态 CR3 才完整；用用户态 CR3 walk 内核地址必然失败。
- PCID 让 TLB 同时保留多个地址空间，切换 CR3 不一定刷新 TLB；需要 `INVPCID` 或新 PCID。
- Linux 6.x 普遍启用 PCID，CR3 低 12 位经常非零，walk 前必须 `cr3 & ~0xfff`。

### TLB、INVLPG 与 shootdown

TLB 缓存虚拟地址到物理地址及权限位；改 PTE 后不失效对应项，CPU 仍用旧翻译。

- 单地址 `invlpg`；整表重载 CR3；PCID 用 `invpcid`。
- `INVLPG` 不失效 global 页（PGE=1 且 PTE.G=1）；`INVPCID` 有单地址、单 PCID、所有含 global、所有上下文四种类型。
- Linux 封装：`flush_tlb_mm_range()`、`__flush_tlb_all()`、`native_flush_tlb_global()`，批量路径 `tlb_finish_mmu()`。
- shootdown：多核上发 IPI 让其他 CPU 执行 `flush_tlb_func()` 并等待完成；调用前常需 `preempt_disable()` 或 `local_irq_save()`。
- 改 PTE 后行为不变先怀疑 TLB；换未使用 VA 做对照最快 [已验证 QEMU 单核]。

### PTE 权限位：NX/WP/US 与 SMEP/SMAP

| 位 | 名称 | 作用 |
|---|---|---|
| 0 | P | 页存在 |
| 1 | RW | 可写 |
| 2 | US | CPL3 可访问 |
| 5/6 | A/D | 访问/脏位，CPU 会置位 |
| 7 | PS | 大页标志（仅 PDPTE/PDE 有意义） |
| 51:12 | PFN | 物理页号 |
| 62:59 | pkey | protection key |
| 63 | NX | 不可执行 |

- US=1 只表示用户态可访问；内核访问用户页还受 SMAP（`CR4` bit21）限制，除非 `RFLAGS.AC=1`。
- SMEP（`CR4` bit20）禁止 CPL0 执行 US=1 的页；用户页放 shellcode 再改 PTE.US 不能绕过 SMEP。
- WP（`CR0` bit16）为 1 时内核不能写只读页；改 PTE.RW 或清 WP。
- NX 需要 `EFER.NXE`（bit11）=1 才生效；只改 PTE.bit63 而 NXE=0 没有意义。
- 手工改 PTE 时维护 A/D 位，避免内核统计或回收逻辑异常 [需实测]。

### 手工翻译：从任意读到物理地址

内核里拿到的是 `pgd` 虚拟地址，而表项存下一级表的物理地址，因此读表时要么用能读物理地址的原语，要么每级做 `__va()` 换算。读表顺序：读 PML4E → 查 P → 取 PDPT 基址 → 读 PDPTE → 查 PS → 读 PDE → 查 PS → 读 PTE → 合成物理地址；任何一级 present=0 先让目标页真正被访问再重试。PDPTE.PS 按 1 GB 页、PDE.PS 按 2 MB 页截断；完整 Python walk 见 Step 3。

### mmap、缺页与 COW

- 匿名私有映射第一次写触发 `do_anonymous_page()`，PTE 从无到有，pagemap 的 PFN 随之出现。
- `fork()` 后父子共享只读 PTE；任一方写入触发 `wp_page_copy()`，分配新页并改 PTE，PFN 变化。
- `madvise(MADV_DONTNEED)` 丢掉 PTE，再次访问重新缺页；`MAP_SHARED` 写回 page cache，`MAP_PRIVATE` 写时复制。
- CTF 关联：用 pagemap 观察 PFN 是否变化可判断 COW [需实测]；Dirty COW（CVE-2016-5195）是只读映射竞态写；Dirty Pagetable 是页表页 UAF 后重占为可控页并覆写 PTE [需按内核版本验证]。

## 攻击链与解题流程

### Step 1 确认原语与地址空间

目的：确认读写宽度、是否内核态、SMEP/SMAP/KASLR 状态，避免选错路线。
```bash
uname -r; cat /proc/cmdline
grep -m1 -oE 'smep|smap|pcid|la57' /proc/cpuinfo
grep -E 'CONFIG_(RANDOMIZE_BASE|PAGE_TABLE_ISOLATION|X86_5LEVEL)=' /boot/config-$(uname -r) 2>/dev/null
```
前提：能登录靶机或读 `vmlinux`/`System.map`；失败分支：无 `/boot/config-*` 时读 `/proc/config.gz`，SMAP 开启时不要直接解引用用户页指针。

### Step 2 取得 CR3 或 mm->pgd

目的：找到当前进程页表根，作为每次 walk 的起点。
```bash
sudo gdb -q -p $(pgrep -n pwn) -ex 'p/x $cr3' -ex detach -ex quit
# QEMU monitor: (qemu) info registers
```
前提：ptrace 权限或内核读原语；失败分支：KPTI 下用户 CR3 不完整，改用内核 CR3 或 `mm->pgd`；CR3 含 PCID 时先 `& ~0xfff`。

### Step 3 逐级 walk 并处理大页

目的：把目标虚拟地址翻译成物理地址，并拿到 PTE 所在页与权限位。
```python
def walk(read64, pgd, va):
    for sh in (39, 30, 21):
        e = read64(pgd + 8 * ((va >> sh) & 0x1FF))
        if not e & 1: return None
        if sh == 30 and e & 0x80: return (e & 0x000FFFFFC0000000) | (va & 0x3FFFFFFF)
        if sh == 21 and e & 0x80: return (e & 0x000FFFFFFFE00000) | (va & 0x1FFFFF)
        pgd = e & 0x000FFFFFFFFFF000
    pte = read64(pgd + 8 * ((va >> 12) & 0x1FF))
    return (pte & 0x000FFFFFFFFFF000) | (va & 0xFFF) if pte & 1 else None
```
前提：`read64` 能读内核虚拟地址；失败分支：present=0 先缺页，读表 oops 说明地址换算错。

### Step 4 用 pagemap 交叉验证

目的：用内核暴露的页表信息验证手工 walk 结果，尤其是 PFN 与 present 位。
```bash
sudo python3 - <<'PY'
import ctypes, struct
b = ctypes.create_string_buffer(16); v = ctypes.addressof(b)
f = open("/proc/self/pagemap", "rb"); f.seek((v >> 12) * 8)
e = struct.unpack("<Q", f.read(8))[0]
print(f"va={v:#x} present={e>>63} pfn={e & ((1<<55)-1):#x}")
PY
```
前提：root 或 `CAP_SYS_ADMIN`，地址属于当前进程且已驻留；失败分支：PFN 为 0 多半是权限不足，先写一次 `buf` 再读。

### Step 5 用翻译结果完成利用

目的：把 walk 结果用于改 PTE、映射物理内存或提权。
```python
pte_addr = pte_kva                # Step 3 得到的 PTE 内核虚拟地址
pte = read64(pte_addr)
write64(pte_addr, pte | 0x4)       # 置 US；可写用 | 0x2，去 NX 用 & ~(1 << 63)
```
前提：有写原语、目标 PTE 所在页可写、SMEP/SMAP/WP 约束已满足；失败分支：TLB 未刷新导致行为不变，SMEP 仍阻止执行用户页。

## 常见变体与绕过

- 2 MB / 1 GB 大页：少一级页表，offset 变成 21 位或 30 位；改 PTE 前先判断 PS 位。
- 5-level paging（LA57）：57 位 VA，新增 PML5，索引位 56:48；先看 `la57` flag 与内核是否启用。
- KPTI：用户态 CR3 是精简页表；翻译内核地址必须用内核 CR3 或 `mm->pgd`。
- KASLR：`page_offset_base` 随机化后 `__va()` 固定偏移不成立；先泄漏该基址或从符号表读。
- PCID：CR3 低 12 位不是页表基址；忘记屏蔽会 walk 到错误物理页。
- TLB 残留：改 PTE 后同 CPU 可能仍用旧项；`invlpg`、重载 CR3 或换 VA 均可验证。
- 页表 UAF：释放页表页后需用同尺寸对象重占再覆写 PTE；成功与否取决于内核分配器与回收路径 [需实测]。
- 内存加密（AMD SME/SEV）：物理地址与密文对应关系改变，直接改 PTE 可能读到密文 [仅推测]。

## 工具与脚本模板

### 依赖与版本

| 工具 | 用途 | 安装/版本 |
|---|---|---|
| python3 | 地址拆分、walk 脚本 | 3.8+（已验证 3.12） |
| pwntools | 远程交互、QEMU 启动 | `pip install pwntools==4.13.1` |
| gdb + pwndbg | 断点查看 CR3/页表 | gdb 13+，pwndbg 2024.02 |
| QEMU | 内核靶机 | qemu-system-x86_64 8.2 |
| crash / drgn | vmcore 与内核结构分析 | crash 8.0.4 / drgn 0.0.30 |

### 最小可复现示例

下面脚本只依赖标准库，直接 `python3` 运行，输出固定：

```python
#!/usr/bin/env python3
"""x86-64 4-level page table: VA splitter + PTE decoder (stdlib only)."""
SHIFT = {"PML4": 39, "PDPT": 30, "PD": 21, "PT": 12}
ADDR = 0x000F_FFFF_FFFF_F000
def split_va(va):
    return {k: (va >> s) & 0x1FF for k, s in SHIFT.items()}, va & 0xFFF
def decode_pte(pte):
    f = lambda b: (pte >> b) & 1
    return {"P": f(0), "RW": f(1), "US": f(2), "PS": f(7), "A": f(5), "D": f(6),
            "NX": (pte >> 63) & 1, "PA": pte & ADDR, "PFN": (pte & ADDR) >> 12}
def main():
    va = 0x00007FFC12345678
    idx, off = split_va(va)
    canon = (va >> 48) == (0xFFFF if (va >> 47) & 1 else 0)
    print(f"VA        = 0x{va:016x}  canonical={canon}")
    for name in ("PML4", "PDPT", "PD", "PT"):
        print(f"{name:<4} index = 0x{idx[name]:03x} ({idx[name]:3d})")
    print(f"offset    = 0x{off:03x} ({off})")
    pte = 0x80000000012AB067
    d = decode_pte(pte)
    print(f"PTE       = 0x{pte:016x}")
    print(f"flags     = P={d['P']} RW={d['RW']} US={d['US']} PS={d['PS']} NX={d['NX']} A={d['A']} D={d['D']}")
    print(f"phys      = 0x{d['PA']:x}  pfn=0x{d['PFN']:x}")
    rebuilt = (idx["PML4"] << 39) | (idx["PDPT"] << 30) | (idx["PD"] << 21) | (idx["PT"] << 12) | off
    print(f"rebuilt   = 0x{rebuilt:016x}  match={rebuilt == va}")
if __name__ == "__main__":
    main()
```

```text
# 期望输出:
# VA        = 0x00007ffc12345678  canonical=True
# PML4 index = 0x0ff (255)
# PDPT index = 0x1f0 (496)
# PD   index = 0x091 (145)
# PT   index = 0x145 (325)
# offset    = 0x678 (1656)
# PTE       = 0x80000000012ab067
# flags     = P=1 RW=1 US=1 PS=0 NX=1 A=1 D=1
# phys      = 0x12ab000  pfn=0x12ab
# rebuilt   = 0x00007ffc12345678  match=True
```

### /proc/self/pagemap 读取示例

[需实测] 需要 root 或 `CAP_SYS_ADMIN`；普通用户拿到 PFN=0 正常。地址与输出随进程变化，不能写死期望值。

```python
#!/usr/bin/env python3
import ctypes, struct
buf = ctypes.create_string_buffer(b"page-table-demo", 64)
va = ctypes.addressof(buf)
with open("/proc/self/pagemap", "rb") as f:
    f.seek((va >> 12) * 8); e = struct.unpack("<Q", f.read(8))[0]
pfn = e & ((1 << 55) - 1)
print(f"va={va:#x} present={(e >> 63) & 1} swapped={(e >> 62) & 1} pfn={pfn:#x}")
print(f"phys={(pfn << 12) | (va & 0xfff):#x}" if pfn else "pfn=0: run as root or page not resident")
```

### 第三方工具块

```bash
# needs: pwntools==4.13.1
python3 -c "from pwn import *; context.log_level='error'; p=process(['./run.sh']); p.sendlineafter(b'\$ ', b'cat /proc/self/pagemap'); print(p.recvline(timeout=2)); p.close()"
```

标准库替代：

```python
#!/usr/bin/env python3
import subprocess
p = subprocess.Popen(["./run.sh"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
out, _ = p.communicate(b"id\n", timeout=5)
print(out.decode(errors="replace"))
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
|---|---|---|
| 把 PTE 中的物理地址直接当虚拟地址解引用 | 内核 oops / 读到乱码 | 打印中间值，用 `__va()` 或 `page_offset_base` 换算后再读 |
| 忘记屏蔽 CR3 低 12 位 PCID | walk 到错误页表，present 随机 | `cr3 & ~0xfff` 后重试，并与 `mm->pgd` 对照 |
| 不检查 present 位就继续下一级 | 读到垃圾表项后崩溃 | 每一级先判断 bit0，再取下一级基址 |
| 忽略 2 MB / 1 GB 大页 | 物理地址偏移巨大 | 检查 PDPTE/PDE 的 bit7，按 30/21 位偏移重算 |
| 改了 PTE 不刷 TLB | 行为完全不变 | `invlpg`、重载 CR3，或换未使用 VA 对照 |
| 分不清 NX 与 SMEP | 清 NX 后仍不能执行 | 同时检查 `EFER.NXE`、PTE.NX、CR4.SMEP |
| pagemap PFN 恒为 0 | 误以为页不存在 | 用 root 重跑；确认 `randomize_va_space` 与容器权限 |

## 进阶方向

- 5-level paging 与 PML5 的索引/掩码差异，以及 `CONFIG_X86_5LEVEL` 的运行时开关。
- KPTI 两套 CR3 的切换点与用户页表镜像，如何在漏洞里稳定拿到内核 CR3。
- Dirty Pagetable / 页表页 UAF 的堆喷与回收时序，针对不同内核版本的可行性差异。
- `userfaultfd`、`mremap`、`MADV_DONTNEED` 组合出的 COW 竞态与页表状态观察。

## 参考来源

1. [OSDev Wiki: Paging](https://wiki.osdev.org/Paging) 访问于 2026-12-04
2. [Linux x86_64 内存布局](https://docs.kernel.org/arch/x86/x86_64/mm.html) 访问于 2026-12-04
3. [Linux pagemap 文档](https://docs.kernel.org/admin-guide/mm/pagemap.html) 访问于 2026-12-04
4. [pgtable_types.h（PTE 位定义）](https://elixir.bootlin.com/linux/latest/source/arch/x86/include/asm/pgtable_types.h) 访问于 2026-12-04
5. [Intel SDM（分页与 CR3/PCID）](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html) 访问于 2026-12-04
6. [Linux Cache/TLB 文档](https://docs.kernel.org/core-api/cachetlb.html) 访问于 2026-12-04
7. [mmap(2) man page](https://man7.org/linux/man-pages/man2/mmap.2.html) 访问于 2026-12-04
