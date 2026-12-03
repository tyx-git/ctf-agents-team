---
title: VMProtect / Themida：虚拟机保护的分析与虚拟化还原
categories:
  - reverse
topics:
  - VMProtect 与 Themida 架构差异
  - VM entry 与 handler 分发
  - VM context 布局与 VIP/VSP
  - VTIL / NoVmp 反虚拟化路线
  - 脱壳与 OEP / IAT 重建
  - 反调试与反虚拟机对抗
signals:
  - ".vmp0 / .vmp1 节名"
  - ".themida / .winlice / .vlizer 节名"
  - "入口点不在 .text 且首条是 pushad/push 大块"
  - "jmp [rax] 型分发 + 巨型 handler 表"
  - "单指令间出现 call $+5 取 EIP 的花指令"
  - "节熵接近 8 且无可读导入"
  - "vm_entry / vmexit 样式的寄存器保存-恢复序"
load_when: 样本被 VMProtect/Themida 虚拟化保护，需要判断壳类型、定位 VM entry 与 handler，或评估脱壳与反虚拟化可行性时加载
---

# VMProtect / Themida：虚拟机保护的分析与虚拟化还原

> **适用版本**：VMProtect 3.x（含 3.6+，NoVmp 覆盖 3.0–3.5）、Themida / Code Virtualizer 3.x（含 FALCON VM）、VTIL-Core（BSD-3）、x64dbg + ScyllaHide
> **最后更新**: 2026-12-03
> **覆盖**：两类壳的节布局与 VM entry 序列、handler 分发机制、VM context 结构、VTIL/NoVmp 反虚拟化流程与限制、脱壳与 IAT 重建、反调试对抗、CTF 下的取舍
> **参考**：NoVmp、VTIL-Core、VMProtect 官方手册、ScyllaHide、x64dbg 文档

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

**第一信号**

- 节表出现 `.vmp0`/`.vmp1`（VMProtect）或 `.themida`/`.winlice`/`.vlizer`（Themida），且这些节可写可执行。
- 入口点落在壳节而非常规 `.text`，前几十字节是 `pushad` / 连续 `push r64` / `pushfq` 的寄存器保存序。
- 代码里反复出现 `call $+5` + `pop reg` 取当前 EIP，或用 `push imm; ret` 做跳转——位置无关与混淆轮番上阵。
- 出现 `jmp [rax]` / `jmp [reg+offset]` 且目标落在一张几百项的指针表里——典型 handler 分发。
- 节熵接近 7.9+，`dumpbin`/`rabin2` 看不到业务导入，`strings` 只剩壳自己的错误文案。

**5 分钟检查清单**

```bash
rabin2 -S sample.exe            # 1) 节名/权限/熵
rabin2 -I sample.exe | grep -iE 'bintype|arch|stripped|entry'
python3 - <<'PY'                # 2) 入口处前 32 字节
import pefile
pe = pefile.PE("sample.exe", fast_load=True)
ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
print(hex(ep), pe.get_data(pe.OPTIONAL_HEADER.ImageBase+ep, 32).hex())
PY
strings -a sample.exe | grep -iE 'themida|winlicense|vmprotect|\.vlizer' | head
objdump -h sample.exe | awk '{print $2, $3, $7}'
```

**现象 → 推断**

| 现象 | 推断 |
| --- | --- |
| `.vmp0` 只读、`.vmp1` 可写可执行 | VM 字节码与 handler 代码分节，`vmp1` 是执行区 |
| 每个 handler 末尾直接 `jmp` 到下一个 handler | Themida 风格：**无中央 dispatcher**，next 索引内联在指令流里 |
| 分发依赖一张全局指针表 + 循环锁变量 | VMProtect 风格：集中式 dispatcher + 多线程同步 |
| 指令流里混有原生 `imul`/`sar`/`cmov` | 未虚拟化指令被缝回壳节，执行后跳回 VM |
| 运行几秒后进程自杀 | 壳自带反调试/反 VM，VM entry 之前就完成检测 |
| OEP 附近调用全指向一片 stub | IAT 被加密，需 Scylla 重建 |

## 核心知识点

### 2.1 VMProtect 的架构与节（已验证 + 社区共识）

VMProtect 把选中函数编译成自定义字节码，原始入口被替换为跳进 `.vmp1` 的 stub。`.vmp0`/`.vmp1` 承担两类内容：**VM 字节码 + handler 代码**、以及 Ultra 模式下的 mutation（把原始指令替换成等价垃圾指令链）。VM 执行需要一套状态：宿主通用寄存器快照、RFLAGS、**VSP（VM 栈指针）**、**VIP（VM 指令指针）**，以及一张 handler 分发表。分发方式是集中式的：

```text
vm_entry: 保存宿主上下文 → 初始化 VSP/VIP → dispatch loop:
              取 VIP 处 1 字节 = handler 索引
              jmp [handler_table + idx*8]
           handler: 改 ctx → 更新 VIP → 回到 dispatch loop
vm_exit:  恢复宿主上下文 → jmp 回原始代码
```

关键点：handler 之间的数据编码（操作数宽度、下一条索引）由壳版本决定，**跨版本不通用**。

### 2.2 Themida / Code Virtualizer 的 FALCON VM（已验证，来自 2026 年逆向长文）

Themida 的 VM context 必备要素是：宿主寄存器组、RFLAGS、VSP、VIP。实测布局（x64）：`host_rax` 在 `0x00`，寄存器按 `rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp,rflags,r8..r15` 排列到 `0x80`；`0xB2` = VIP，`0xBB` = image_base，`0xC3` = stack_base_pointer，`0xD7` = **handler 表基址**，`0xF3` = VM 节起始，`0x117`/`0x123`/`0x125` = 字长 VM 寄存器，`0x134` = `vptr_stub`（存下一 handler 地址，用来混淆 ret 型分发），`0xBA` = should_jump。

`vm_entry` 的实测序列：`pushfq` → 保存通用寄存器（夹杂"push 立即数再改写"的花指令）→ `call $+5` 取 RIP → 自旋锁（`[ctx+0xD3]` 与常量比较，用于同步整个 VM）→ 读 TEB/TIB → **指针修正循环**（把 `.vlizer` 里 658 个 qword 逐个加 image base，得到 handler 表）→ `jmp [rax]` 进分发。

### 2.3 handler 语义与指令编码（已验证）

Themida 的 handler **没有中央 dispatcher**：每个 handler 自己从 VIP 取数据，指令流里紧跟 **16 位 next_handler_idx** 与**下一 VIP 偏移**，末尾直接 `jmp` 到那个 handler；等价于 `*(uint8_t **)ctx->vip += next_vip_offset`。因此静态把 handler 按执行顺序串起来，就能还原出线性指令序列。同一份样本的 658 个 handler 里，能定位分发块的有 597 个，11 个是 VMExit，其余是 vpush/vpop/vjmp 变体、`vptr_stub` 变体（25 个）与 2 个条件分支 handler。

VMExit 的共同特征：先把 `is_in_vm` 清零，把返回地址（虚拟指令里的 dword + image base）压栈，再按 `r8–r15, rdi, rsi, rbp, rbx, rdx, rcx, rax, RFLAGS` 的顺序 pop 恢复宿主上下文后跳走。Themida 不虚拟化的指令（`imul`/`cmovns`/`sar` 等）以原生指令留在 `.vlizer` 里，执行完直接 `jmp` 回 `vm_entry`。

### 2.4 反虚拟化路线：VTIL 与 NoVmp（已验证）

**VTIL** 是一个面向反虚拟化的 IR：`arch → lift（把原始机器码提到 VTIL）→ routine → optimizer passes（常量传播、死存消除、公共子表达式、分支折叠、谓词化简）→ recompile`。它把"VM handler 序列"当成普通指令流优化，从而把混淆摊平。

**NoVmp**（can1357/NoVmp，GPL-3.0，VMProtect x64 3.x）是这条路的现成实现：解析所有跳入 VM 的点，把每个 handler 汇编成 VTIL，跨 handler 做数据流传播，最后（实验性）回编译成 x64。用法要点：

```bash
# 只接受已脱壳的二进制；Scylla dump 时要带 -base
NoVmp.exe unpacked.exe -base 0x14000000
NoVmp.exe unpacked.exe -vms 0x729B81 0x72521      # 手工指定 VMEnter RVA
NoVmp.exe unpacked.exe -sections .xxx0 .yyy0      # 手工给节名
NoVmp.exe unpacked.exe -opt:constant              # 去 Ultra 常量混淆
```

已知限制（README 明示）：无 jump table 支持；传播 pass 慢；去重定位二进制不完全支持；`-experimental:recompile` 的编译器近乎 demo。**结论：NoVmp 适合"把 VM 摊平成可读 IL"，不适合一键出可运行 exe。**

### 2.5 脱壳、OEP 与 IAT 重建（已验证工具链）

脱壳目标只有两个：拿到**解密后的原始代码**与**可用的导入表**。流程是：壳的入口 → 用 ESP 定律或"代码段写后执行"断点找 OEP → Scylla/x64dbg 的 Scylla 插件 dump + 抓 IAT → 修 `OEP`/`ImageBase` → 重建导入。VMProtect 有"内存保护/反 dump"（改写节权限、校验自身映像），dump 前要处理这些校验；Themida 常把 IAT 调用换成自己的 stub，Scylla 的 "IAT autosearch" 之后要人工核对每个 thunk。

## 攻击链与解题流程

**Step 1 判壳与版本**（前提：拿到样本）
`rabin2 -S`/`objdump -h` 看节名；`strings` 找壳文案；`diec`（Detect It Easy）给版本猜测。
失败分支：节名被改（壳支持重命名）→ 退化为看入口特征与 handler 分发形态，别只信节名。

**Step 2 找 OEP 并 dump**（前提：壳在运行期解密）
x64dbg 载入 → 在 `VirtualProtect`/`VirtualAlloc` 下断 → 观察最后一个"代码段变可执行"的调用 → 在目标区下硬件执行断点 → 命中后 `dump`。
失败分支：命中后立刻崩 → 壳在自校验内存，改用 Scylla 的 dump 模式或先 patch 校验函数。

**Step 3 修 IAT**（前提：dump 到手）
Scylla 里 `IAT Autosearch` → `Get Imports` → 逐项核对（未解析项显示 `?`）→ `Fix Dump`。
失败分支：导入全是壳自己的 stub → 说明 dump 时机太早（代码还没解密完），回到 Step 2 让程序多跑一段。

**Step 4 定位 VM entry**（前提：脱壳后仍有 VM 保护）
搜 `pushfq` + 连续 `push` 的 30 字节窗口，或用 `jmp [table+idx*8]` 反查表基址；配合运行时 trace 确认。
失败分支：entry 被内联进业务函数（Ultra）→ 靠"函数开头 20 条内出现 `jmp qword ptr [rip+...]`"识别。

**Step 5 抓 handler 表与 context**（前提：能单步）
在分发点下断，记录 `ctx` 指针、`VIP`、`handler_table`；逐条单步记录 `(handler 索引, VIP 增量)`。
失败分支：VM 内部有自旋锁/多线程校验 → 先 patch 锁，或改用 Unicorn 在用户态重放 entry。

**Step 6 反虚拟化或直接求解**（前提：确认目标是校验函数）
路线 A：NoVmp 把 handler 摊平成 VTIL 再读（要已脱壳 + 正确 `-base`）；路线 B：Unicorn 跑 VM 并把每次比较的输入字节记下来，反推约束。
失败分支：NoVmp 报无 jump table / 崩溃 → 只做"符号摊平"（打印每条虚拟指令的语义），靠人工/脚本拼回逻辑。

## 常见变体与绕过

- **多 VM 实例**：官方手册明示可为不同代码片段使用不同的虚拟机，实测样本也见 handler 内再进 VM；先数 `jmp [table]` 有几种不同的表。
- **Ultra mutation**：根本没进 VM，只是指令被替换成等价乱序；此时该用去混淆（MBA 化简）而非反虚拟化。
- **`vptr_stub` 型分发**（Themida）：下一跳地址存在 context 而不是寄存器，简单 `jmp reg` 跟随会失败。
- **jump table 型分支**（NoVmp 不支持）：`jmp [rax*8+table]` 需先枚举目标再决定 CFG，工具会直接放弃。
- **反调试在壳里而非 VM 里**：检测常在 VM entry 之前完成；ScyllaHide 有专用 profile，但对最新 Themida 支持不完整。
- **VM 内自校验**：handler 会校验自身字节或 `VIP` 范围；patch 一个字节就崩，必须改校验输入而非校验代码。

## 工具与脚本模板

**节熵与入口侦察（已验证命令 + 需实测脚本）**

```bash
#!/usr/bin/env bash
set -euo pipefail
f=${1:?usage: triage.sh sample.exe}
rabin2 -S "$f" | awk 'NR>3 {print $2, $3, $8, $9}'     # 名字 权限 熵 大小
python3 - "$f" <<'PY'
import sys, pefile, math, collections
pe = pefile.PE(sys.argv[1])
for s in pe.sections:
    d = s.get_data()[:4096]
    ent = -sum((c/len(d))*math.log2(c/len(d)) for c in collections.Counter(d).values())
    print(s.Name.rstrip(b"\0").decode(errors="replace"), hex(s.VirtualAddress), round(ent, 2),
          "W" if s.Characteristics & 0x80000000 else "-",
          "X" if s.Characteristics & 0x20000000 else "-")
PY
```

**Unicorn 重放 vm_entry 抓 context 字段（需实测）**

```python
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RSP
BASE, STK = 0x140000000, 0x140E00000
pe = pefile.PE("unpacked.exe")
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(BASE, 0x2000000); uc.mem_map(STK, 0x20000)
for s in pe.sections:                      # 按节 RVA 映射（需实测：VM 节要先解密）
    uc.mem_write(BASE + s.VirtualAddress, s.get_data())
uc.reg_write(UC_X86_REG_RSP, STK + 0x10000)
hits = []
def on_code(uc, addr, size, _):
    hits.append(addr)
    if len(hits) > 200: uc.emu_stop()
uc.hook_add(UC_HOOK_CODE, on_code, None, BASE + VM_ENTRY_RVA, BASE + VM_ENTRY_RVA + 0x200)
uc.emu_start(BASE + VM_ENTRY_RVA, 0, 0, 5000)
print(len(hits), "insns; first:", [hex(a) for a in hits[:8]])
```

**NoVmp 反虚拟化（已验证命令行）**

```bash
# 前提：已脱壳（Scylla dump，带正确 -base），且 VM 节存在
NoVmp.exe dump_unpacked.exe -base 0x14000000 -opt:constant > vm_flat.log 2>&1 || true
grep -c '^\[VM\]' vm_flat.log        # 统计被摊平的 handler 块数
```

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 对未脱壳样本直接跑 NoVmp | 表基址全错，输出垃圾 IL | README 明示只接受已脱壳二进制；先过 Step 2 |
| `-base` 与实际 `ImageBase` 不一致 | 所有绝对指针偏移错位 | 用 `pe.OPTIONAL_HEADER.ImageBase` 核对 |
| 把壳节名改动当"不是 VMProtect" | 误判为普通混淆，白做去混淆 | 看分发形态（中央 loop vs 内联 next）而非只看节名 |
| 在 VM 自旋锁处下断后继续单步 | 线程间竞争，上下文被别处改写 | 只留一个线程，或先 patch 锁立即数 |
| dump 时机太早 | IAT 全是 stub，代码未解密 | 观察最后一次 `VirtualProtect` 后再 dump |
| 认为还原了 VM 就等于拿到 flag | VM 还原只恢复逻辑，业务仍有二次校验 | 还原后回灌输入到真实程序验证输出 |

**确认假设**：把"这段是 VM entry"当可检验假设——在该地址下断，观察 `pushfq`+寄存器保存序是否与你推断的 context 布局一致；把"表基址在 `ctx+0xD7`"当假设——在分发点读该槽，看它是否指向一片"每条都以 `jmp` 结尾"的代码。任何"VM 已还原"的结论都必须用**回灌验证**。

## 进阶方向

- 写 handler 语义库：按版本记录每个索引的"取操作数宽度 / 更新 VIP 规则 / 对应原生指令"，做成可复用的摊平器。
- 用 VTIL 的 optimizer 链做自动化 MBA 化简，把 Ultra mutation 摊平后再看业务逻辑。
- 结合符号执行（Triton）在 VM 层面收约束，跳过 handler 语义还原直接求输入。

## 参考来源

- [can1357/NoVmp（VMProtect x64 3.x 静态反虚拟化）](https://github.com/can1357/NoVmp) — 访问于 2026-12-03
- [vtil-project/VTIL-Core](https://github.com/vtil-project/VTIL-Core) — 访问于 2026-12-03
- [VMProtect 官网](https://vmpsoft.com/) — 访问于 2026-12-03
- [VMProtect 用户手册（官方文档）](https://vmpsoft.com/vmprotect/user-manual) — 访问于 2026-12-03
- [x64dbg/ScyllaHide（含 Themida/VMProtect profile）](https://github.com/x64dbg/ScyllaHide) — 访问于 2026-12-03
- [x64dbg](https://github.com/x64dbg/x64dbg) — 访问于 2026-12-03
- [x64dbg 文档（命令与跟踪格式）](https://help.x64dbg.com/en/latest/) — 访问于 2026-12-03
