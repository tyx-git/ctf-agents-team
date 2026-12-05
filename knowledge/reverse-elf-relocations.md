---
title: ELF 重定位与 PLT/GOT 机制
categories: ["reverse"]
topics: ["elf 重定位", "plt/got", "延迟绑定", "relro 与 bind_now", "ifunc 解析"]
signals: ["r_x86_64_jump_slot", "r_x86_64_glob_dat", "r_x86_64_relative", ".rela.plt", ".got.plt", "bind_now", "pt_gnu_relro", "irelative"]
load_when: 静态分析或调试 ELF 二进制时看到 .rela.*/.got.*/PLT 存根，需要判断导入函数如何被解析、GOT 何时可写、以及 PIE 与静态链接下重定位的差异。
---

# ELF 重定位与 PLT/GOT 机制

> **适用版本**：ELF gABI + System V AMD64 psABI（x86-64），readelf/objdump binutils 2.35+，glibc 2.31–2.39，pyelftools 0.30+；aarch64 差异在变体一节单独标注。
> **最后更新**：2026-12-05
> **覆盖**：重定位节与条目结构、R_X86_64_* 类型码语义、PLT 存根与 GOT 布局、延迟绑定全过程、RELRO/BIND_NOW、ifunc 与 IRELATIVE、静态链接与 PIE 的重定位差异、CTF 中常见的 GOT 改写与 ret2dlresolve。
> **参考**：System V ABI AMD64 Supplement、glibc `elf/dl-reloc.c` 与 `elf/dl-runtime.c`、binutils `bfd/elf64-x86-64.c`。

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

第一信号：`readelf -S` 出现 `.rela.dyn` / `.rela.plt`，或反汇编里看到 `jmp qword ptr [rip + 0x2xxx]` 这类经由 GOT 的间接跳转。第二信号：`readelf -h` 报 `Type: DYN` 且 `Entry point` 非零 → 大概率 PIE；若同时没有 `INTERP` 段则是静态 PIE。

5 分钟命令清单：

```bash
# 1) 文件与架构、是否 PIE、是否静态
file ./target
readelf -hW ./target | grep -E 'Type|Entry|Machine'

# 2) 段与节：重定位节、GOT 节、RELRO 段
readelf -SW ./target | grep -E 'rela|got|plt|dynamic'
readelf -lW ./target | grep -E 'GNU_RELRO|GNU_STACK|LOAD|INTERP'

# 3) 绑定时机：BIND_NOW / FLAGS_1 NOW
readelf -dW ./target | grep -E 'BIND_NOW|FLAGS|PLTGOT|JMPREL|RELA'

# 4) 具体重定位条目与类型码
readelf -rW ./target | head -60

# 5) 导入符号与 PLT 存根
readelf --dyn-syms -W ./target | grep ' UND '
objdump -d -j .plt -j .plt.sec ./target

# 6) 运行时观察延迟绑定是否真的延迟
LD_DEBUG=bindings ./target 2>&1 | head -20
```

`readelf -rW` 的关键列是 `Offset` / `Info` / `Type` / `Sym. Value` / `Sym. Name`。x86-64 的 `Info` 低 32 位是类型码、高 32 位是符号表索引，与 aarch64 相同，但和 i386 的 `R_386_*` 编码习惯不同。

| 现象 | 推断 |
| --- | --- |
| `.rela.plt` 非空，`.got.plt` 有 3 个以上保留槽 | 经典延迟绑定布局，可考虑 GOT 改写拿执行流 |
| `.rela.plt` 存在但 `BIND_NOW` / `FLAGS_1 NOW` 置位 | 全量预绑定，GOT 在启动后立即被 mprotect 只读 |
| `readelf -lW` 有 `GNU_RELRO` 覆盖 `.got` 但不覆盖 `.got.plt` | Partial RELRO：`.got` 只读、`.got.plt` 仍可写 |
| `Type: DYN` + `R_X86_64_RELATIVE` 占绝大多数 | PIE，基址随机化，静态地址不可信 |
| 无 `INTERP` 段且无 `.rela.plt` | 静态链接，调用已是直接地址或 ifunc 已解析 |
| `Type` 列出现 `IRELATIVE` | ifunc 解析器，会在重定位阶段执行代码 |

## 核心知识点

### 重定位节的数据结构与组织

64 位 ELF 使用 RELA（带显式加数），条目是 24 字节：

```c
typedef struct {
  Elf64_Addr  r_offset;  /* 0x00: 需要修补的位置；PIE 下为相对基址的偏移 */
  Elf64_Xword r_info;    /* 0x08: 低 32 位 type，高 32 位 sym index */
  Elf64_Sxword r_addend; /* 0x10: 显式加数，写入值形如 S + A 或 B + A */
} Elf64_Rela;
```

对照 `.rel`（无加数，加数从目标内存读，i386 风格）。`.rela.dyn` 承载数据类重定位（GLOB_DAT、RELATIVE、TPOFF 等），`.rela.plt` 承载 `JUMP_SLOT`（有时还有 `IRELATIVE`）。`.dynamic` 中的 `DT_RELA`/`DT_RELASZ`/`DT_JMPREL`/`DT_PLTRELSZ` 分别指向这两块，`DT_PLTREL` 通常等于 `DT_RELA`（值 7）。

`r_offset` 的语义在可执行文件与共享对象里一致：都是「需要被写入的地址」。对 ET_EXEC 是绝对虚拟地址，对 ET_DYN 是相对加载基址的偏移（loader 自己加 `l_addr`）。这一点决定了 PIE 下所有 GOT 槽地址必须先求基址再换算。

### R_X86_64 重定位类型码

| 类型码 | 名称 | 计算式 | 典型位置 |
| --- | --- | --- | --- |
| 1 | R_X86_64_64 | S + A | 8 字节指针字段 |
| 6 | R_X86_64_GLOB_DAT | S | `.got` 中的全局数据指针 |
| 7 | R_X86_64_JUMP_SLOT | S | `.got.plt` 的函数指针槽 |
| 8 | R_X86_64_RELATIVE | B + A | PIE/so 内部的绝对地址常量 |
| 9 | R_X86_64_GOTPCREL | G + GOT + A - P | 指令里取 GOT 地址 |
| 10/11 | R_X86_64_32 / 32S | 截断到 32 位 | 非 PIE 的绝对引用 |
| 16 | R_X86_64_DTPMOD64 | 模块 ID | TLS 动态模型 |
| 17 | R_X86_64_DTPOFF64 | 模块内 TLS 偏移 | TLS |
| 18 | R_X86_64_TPOFF64 | 线程指针相对偏移 | TLS 初始执行模型 |
| 37 | R_X86_64_IRELATIVE | resolver(B + A) 的返回值 | ifunc |
| 41/42 | R_X86_64_GOTPCRELX / REX_GOTPCRELX | 可被 relaxation 改写 | 现代链接器产物 |

符号约定：S = 符号地址，A = 加数，B = 加载基址，P = 重定位位置地址，G = GOT 中该符号槽的地址。凡涉及 `JUMP_SLOT`，最终写入的就是被解析函数的绝对地址。

### PLT 存根与 GOT 布局

`.got.plt` 前 3 个槽是保留项（x86-64、glibc + binutils 默认布局）：

```
GOT[0] = 指向 .dynamic 的地址（DT_PLTGOT）
GOT[1] = link_map 指针（本模块的 dl 描述）
GOT[2] = _dl_runtime_resolve 地址（或 _dl_runtime_profile）
GOT[3..] = 各外部函数的 JUMP_SLOT
```

`.plt` 首块固定为 PLT0，它压入 `link_map` 并跳到 GOT[2] 的解析器。每个函数的存根（传统 `.plt`）形如：

```
foo@plt:
  jmp  QWORD PTR [rip + foo@GOT]   ; 未解析时该槽指向下一条指令
  push <reloc_index>               ; 压入 .rela.plt 中的条目序号
  jmp  PLT0
```

关键技巧：存根 `jmp` 目标槽的初始值等于「存根内 `push` 那条指令的地址」，所以第一次调用会「跳回自己 +6 字节」继续走压索引路径。这是识别 PLT 与计算 `got_slot = plt_addr + 6 + disp32` 的依据。

启用 `-fcf-protection` 的新工具链会生成 `.plt.sec`（IBT 友好的 `endbr64` 入口），逻辑不变但地址与 `.plt` 分离，逆向时不能按旧公式硬套。

**延迟绑定全过程**

1. 程序经 `foo@plt` 跳到 `foo@GOT`，槽内值仍指向 `push` 指令。
2. 压入该函数在 `.rela.plt` 中的索引，跳 PLT0。
3. PLT0 压 `link_map`（GOT[1]），跳 `_dl_runtime_resolve`（GOT[2]）。
4. `_dl_fixup(link_map, reloc_arg)` 取出 `Elf64_Rela`，按 `r_info` 的符号索引定位动态符号，查找并写入 `GOT[slot] = 符号真实地址`。
5. `_dl_runtime_resolve` 恢复保存的寄存器后跳到真实函数；此后同一调用点直达，不再回到存根。

`_dl_runtime_resolve` 会保存/恢复 xmm 与通用寄存器（是否用 AVX 版本取决于 CPU 特性），因此在 `_dl_fixup` 处改返回值、或劫持 resolver 都是经典利用面。RELRO 全开时 GOT 不可写，但 `reloc_arg` 来自 PLT 存根的立即数，只要能控制 `reloc_arg` 或伪造 `.rela.plt`/符号表，就能让 loader 解析任意符号并写任意槽——这就是 ret2dlresolve。

### RELRO 与 BIND_NOW

三种状态：

- **No RELRO**：`.got` 与 `.got.plt` 全部可写（`-z norelro`）。
- **Partial RELRO**（多数发行版默认）：`.got` 被 `PT_GNU_RELRO` 覆盖，启动后 mprotect 为只读；`.got.plt` 在 RELRO 段之外，保持可写以支持延迟绑定。
- **Full RELRO**（`-z now -z relro`）：`.dynamic` 中置 `DT_BIND_NOW` 或 `DT_FLAGS` 的 `DF_BIND_NOW`/`DT_FLAGS_1` 的 `DF_1_NOW`，所有 `JUMP_SLOT` 在启动时预解析，随后 `.got.plt` 也被 mprotect 只读。

判定必须两路都查：`readelf -lW` 看 `GNU_RELRO` 段范围是否包含 `.got.plt` 的 `sh_addr`～`sh_addr+sh_size`；`readelf -dW` 看是否含 `BIND_NOW` 或 `FLAGS_1: NOW`。二者独立：只有 `-z now` 而没有 RELRO 时 GOT 仍可写；只有 RELRO 没有 `-z now` 则是 Partial。`LD_BIND_NOW=1` 可在不重链的前提下强制预绑定，用来验证「是否真的延迟绑定」。

### ifunc 与 IRELATIVE

`__attribute__((ifunc("resolver")))` 产生的符号类型是 `STT_GNU_IFUNC`。链接器生成 `R_X86_64_IRELATIVE`，其 `r_addend` 是 resolver 地址（相对基址），`r_offset` 是要被写入的被调用槽。loader 在重定位阶段**执行**该 resolver，把返回值写回槽位。要点：

- 类型码 37，`readelf -r` 里 `Sym. Name` 常为空（无符号索引），容易被误当作填充项。
- 执行发生在 `main` 之前的重定位阶段，resolver 里不能依赖尚未初始化的 libc 状态。
- 静态链接下 ifunc 由 `__libc_ifunc` 一类机制或自建 resolver 处理，`IRELATIVE` 依然存在。

CTF 中若看到 `IRELATIVE`，应把 `r_addend` 当代码指针去反汇编，那才是真正会被调用的函数。

### 静态链接与 PIE 的差异

| 维度 | 动态链接 PIE | 动态链接 no-PIE | 全静态 |
| --- | --- | --- | --- |
| 外部调用形式 | PLT + GOT | PLT + GOT | 直接 `call` 绝对/相对地址 |
| 主要重定位 | RELATIVE 为主 | 极少 | 启动期少量 RELATIVE（TLS、ctor） |
| `.rela.plt` | 有 | 有 | 无 |
| 地址稳定性 | 基址随机 | 固定 | 固定 |
| 逆向要点 | 先求基址再换算绝对地址 | 可直接用文件虚址 | `syscall` 直调，无 libc 动态符号 |

第四种组合是静态 PIE（`-static-pie`）：无 `INTERP`、无 `.rela.plt`，但 `e_type == DYN` 且存在 `R_X86_64_RELATIVE`，自举重定位由 `_dl_relocate_static_pie` 在 `__libc_start_main` 之前完成。判据是「无 `INTERP` + 有 RELATIVE + DYN」三者同时成立。

## 攻击链与解题流程

### Step 1 判定文件形态与重定位总量

**目的**：确定后续所有地址计算模型（是否需要基址、GOT 是否可能可写）。
**命令**：
```bash
readelf -hW ./t | grep -E 'Type|Entry'
readelf -lW ./t | grep -E 'INTERP|GNU_RELRO'
readelf -dW ./t | grep -E 'BIND_NOW|FLAGS|NEEDED'
readelf -rW ./t | awk 'NR>3{print $3}' | sort | uniq -c | sort -rn | head
```
**前提**：能执行 readelf。
**失败分支**：节头被剥（`e_shoff == 0`）时 `-S` 全空，改用 `readelf -lW` + `readelf -dW` 从段与 `.dynamic` 反推，或 `objdump -R`。

### Step 2 枚举导入符号与 PLT 的对应关系

**目的**：建立「函数名 ↔ PLT 地址 ↔ GOT 槽地址」三向映射，这是后续所有利用与还原的基础。
**命令**：
```bash
readelf --dyn-syms -W ./t | grep ' UND '
objdump -d -j .plt ./t | grep -E '^[0-9a-f]+ <'
objdump -R ./t | head -40        # 直接列出动态重定位与目标地址
```
**前提**：动态符号表未被裁剪。
**失败分支**：`strip --strip-all` 后 `JUMP_SLOT` 的 `Sym. Name` 为空，退化为「按 `.rela.plt` 顺序 + 调用点上下文」猜函数，或看被调用处的字符串与参数形态推断。

### Step 3 计算 GOT 槽并验证延迟绑定

**目的**：确认 `foo@GOT` 的初始值确实指回存根，即延迟绑定生效。
**命令**：
```bash
gdb -q ./t -ex 'b main' -ex run -ex 'x/6gx 0x404018' -ex 'x/i *(void**)0x404018' -quit
# 地址按 readelf -r 输出的 Offset 替换；pwndbg 下可直接用 got / telescope
```
**前提**：能跑 gdb；目标可本地执行。
**失败分支**：`x/i` 显示的是真实 libc 地址 → 已预绑定（复核 `readelf -d | grep NOW`）。若该槽从未被引用，编译器可能已做 `-fno-plt` 优化，调用点变成 `call *foo@GOTPCREL(%rip)`，此时没有 PLT 存根可看。

### Step 4 判定可写性边界

**目的**：确认能否改写 GOT，决定走 GOT 覆盖还是 ret2dlresolve 等替代路线。
**命令**：
```bash
readelf -lW ./t | grep GNU_RELRO
python3 dump_relocs.py ./t        # 见「工具与脚本模板」，输出带 relro=0/1 标记
```
**前提**：pyelftools 可用。
**失败分支**：无 RELRO 段 → 全部可写，直接 GOT 覆盖；`.got.plt` 落在 RELRO 段内 → 转 Step 5。

### Step 5 选择重定位利用面

**目的**：在 GOT 不可写的前提下找到仍可控的重定位写入点。
**命令**：
```bash
readelf -rW ./t                 # 找 IRELATIVE 与 JUMP_SLOT 的 reloc 索引
ROPgadget --binary ./t | grep -E 'pop rdi|pop rsi|pop rdx|ret$'
```
**前提**：存在栈溢出或任意写原语。
**失败分支**：无原语 → 回到逻辑漏洞分析。若走 ret2dlresolve，需确认 `reloc_arg` 能指向攻击者构造的假 `.rela.plt`，且符号查找能骗过校验；glibc 2.34+ 对 `st_name` 越界与 `l_info[DT_STRTAB]` 的检查更严，是否可利用需按目标 libc 实测。

## 常见变体与绕过

- **`-fno-plt` 编译**：调用点直接 `call *foo@GOTPCREL(%rip)`（`R_X86_64_GOTPCREL`），没有 PLT 存根；GOT 槽位于 `.got` 而非 `.got.plt`，Partial RELRO 下同样不可写。
- **`.plt.sec` + IBT**：`endbr64` 前置，存根地址与 `.plt` 分离；`got_slot = plt_sec_addr + 6 + disp32` 仍成立，但基址要取 `.plt.sec` 段内地址。
- **ret2dlresolve**：伪造 `Elf64_Rela` + 符号 + 字符串，让 resolver 解析成 `system`。glibc 2.34+ 增加符号表范围检查，常见绕过是伪造整段假符号表并把 `st_name` 指到可控字符串。
- **GOT 部分覆盖**：只写低 2 字节，把 `foo@GOT` 从某 libc 函数挪到同页另一个导出函数（如 `printf` 与 `system` 距离极近的 libc 版本），规避 ASLR。
- **静态 PIE 自举劫持**：`_dl_relocate_static_pie` 早于 `__libc_start_main` 执行，在该点断点会错过常规 `main` 起点。
- **aarch64 差异**：类型码是 `R_AARCH64_JUMP_SLOT`(1026)/`GLOB_DAT`(1025)/`RELATIVE`(1027)/`IRELATIVE`(1032)；PLT 存根用 `adrp x16` + `ldr x17,[x16,#off]` + `br x17`，GOT 槽是 16 字节的双指令跳板。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| binutils (readelf/objdump) | 2.35+ | 节/段/重定位/反汇编 | 低于 2.28 对 `IRELATIVE` 显示不全 |
| pyelftools | 0.30+ | 结构化读取 | API `ELFFile.iter_segments()`、`Section.iter_relocations()` |
| gdb + pwndbg/gef | gdb 12+ | 运行时观察 GOT | pwndbg 的 `got` 命令直接列出槽位 |
| ROPgadget | 6.6+ | gadget 搜索 | `--only "pop|ret"` |

### 模板一：列出重定位并标出 RELRO 内的不可写槽

```python
#!/usr/bin/env python3
# dump_relocs.py — 列出 .rela.dyn/.rela.plt 条目，标注是否落在 PT_GNU_RELRO 内
import sys
from elftools.elf.elffile import ELFFile

def main(path):
    with open(path, 'rb') as f:
        e = ELFFile(f)
        relro = None
        for seg in e.iter_segments():
            if seg['p_type'] == 'PT_GNU_RELRO':
                relro = (seg['p_vaddr'], seg['p_vaddr'] + seg['p_memsz'])
        now = False
        dyn = e.get_section_by_name('.dynamic')
        if dyn:
            for t in dyn.iter_tags():
                if t.entry.d_tag == 'DT_BIND_NOW':
                    now = True
                if t.entry.d_tag in ('DT_FLAGS', 'DT_FLAGS_1'):
                    now = now or bool(t.entry.d_val & 0x8) or bool(t.entry.d_val & 0x1)
        print("[*] RELRO=%s  BIND_NOW=%s" % (
            '0x%x-0x%x' % relro if relro else 'NONE', now))
        dynsym = e.get_section_by_name('.dynsym')
        for secname in ('.rela.dyn', '.rela.plt'):
            sec = e.get_section_by_name(secname)
            if not sec:
                continue
            print("[*] %s: %d entries" % (secname, sec.num_relocations()))
            for r in sec.iter_relocations():
                off, typ = r['r_offset'], r['r_info_type']
                inrelro = bool(relro and relro[0] <= off < relro[1])
                name = ''
                if r['r_info_sym'] and dynsym:
                    name = dynsym.get_symbol(r['r_info_sym']).name
                print("  off=0x%-8x type=%-3d add=0x%-6x relro=%d %s"
                      % (off, typ, r['r_addend'] or 0, inrelro, name))

if __name__ == '__main__':
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 ET_DYN 一律当成会做延迟绑定的 PIE | 静态 PIE 也是 DYN，但无 `.rela.plt` | `readelf -lW \| grep INTERP`：无 INTERP + 有 RELATIVE 即 static-pie |
| GOT 槽地址算错 6 字节 | 反推出的槽指向 `push` 指令而非存根入口 | 重算 `plt_addr + 6 + disp32`，与 `readelf -r` 的 `Offset` 交叉验证 |
| 认为 Partial RELRO 下 `.got` 可写 | 写 `.got` 段直接 SIGSEGV | `readelf -lW` 比对 `GNU_RELRO` 范围是否含 `.got` 的 `sh_addr` |
| 把 `BIND_NOW` 当成「一定有 RELRO」 | 显示预绑定但 GOT 仍可写 | 两个条件分别查：`-dW` 的 flags 与 `-lW` 的段各一次 |
| 忽略 `IRELATIVE` 的 `r_addend` 才是代码地址 | 符号名为空，误判为填充项 | `readelf -rW` 中 type=37 条目，按 `addend` 反汇编 |
| 把 `readelf -r` 的 `Sym. Value` 当运行时地址 | PIE 下差一个基址导致断点/写入全错 | 运行时用 `/proc/<pid>/maps` 或 gdb `vmmap` 取 `l_addr` 后相加 |
| 误判 `-fcf-protection` 下的 PLT 布局 | 在 `.plt` 里找不到某函数存根 | `objdump -d -j .plt.sec` 单独查 |

## 进阶方向

- **重定位与 CFI/CET**：`JUMP_SLOT` 目标是否必须 `endbr64`，影响 GOT 覆盖后的落点选择（仅推测，需按发行版实测）。
- **`DT_AUDIT`/`DT_DEPAUDIT` 注入**：动态段中的审计库路径可被利用为持久化加载面。

## 参考来源

1. System V ABI — AMD64 Supplement (ELF) — https://gitlab.com/x86-psABIs/x86-64-ABI（访问于 2026-12-05）
3. glibc source: elf/dl-reloc.c — https://sourceware.org/git/?p=glibc.git;a=blob;f=elf/dl-reloc.c（访问于 2026-12-05）
4. glibc source: elf/dl-runtime.c (_dl_fixup) — https://sourceware.org/git/?p=glibc.git;a=blob;f=elf/dl-runtime.c（访问于 2026-12-05）
5. binutils bfd/elf64-x86-64.c（重定位实现） — https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=bfd/elf64-x86-64.c（访问于 2026-12-05）
6. MaskRay: Relocation optimization — https://maskray.me/blog/2021-06-13-relocation-optimization（访问于 2026-12-05）
7. MaskRay: Relative relocations and RELR — https://maskray.me/blog/2021-10-31-relative-relocations-and-relr（访问于 2026-12-05）
8. pyelftools 文档 Wiki — https://github.com/eliben/pyelftools/wiki（访问于 2026-12-05）
9. how2heap（含 ret2dlresolve 各版本样例） — https://github.com/shellphish/how2heap（访问于 2026-12-05）
