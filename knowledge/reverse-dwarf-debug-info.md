---
title: DWARF 调试信息解析与利用
categories: ["reverse"]
topics: ["dwarf", "调试信息恢复", "die 树", "行号表", "类型重建"]
signals: [".debug_info", ".debug_abbrev", ".debug_line", ".debug_str", "dw_tag_subprogram", "dw_at_location", "readelf --debug-dump", "pyelftools"]
load_when: 二进制保留调试节或仅有部分调试信息，需要从 DWARF 恢复函数原型、结构体布局、局部变量与源码行号映射。
---

# DWARF 调试信息解析与利用

> **适用版本**：DWARF 2–5（x86-64/aarch64），GCC 9–14、Clang 12–18，binutils readelf 2.35+，pyelftools 0.30+，dwarfdump/llvm-dwarfdump 15+。
> **最后更新**：2026-12-05
> **覆盖**：`.debug_*` 节族结构、abbrev 表与 DIE 编码、属性形式（form）与位置表达式、行号程序状态机、类型与变量恢复、DWARF 与 ELF 段的对应关系、按需提取脚本。
> **参考**：DWARF Debugging Information Format Version 5、GCC `-gdwarf` 文档、LLVM 调试信息实现。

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

第一信号：`readelf -S ./t | grep debug` 出现 `.debug_info`，或者 `readelf --debug-dump=info ./t` 有输出。第二信号：`.symtab` 被剥但 `.debug_info` 残留 —— 这几乎等于源码级泄露。

5 分钟命令清单：

```bash
# 1) 是否含调试节、以及 DWARF 版本
readelf -S ./t | grep -E '\.debug|\.zdebug'
readelf --debug-dump=info ./t 2>/dev/null | head -5     # Version 行给出 DWARF 版本

# 2) 是否有行号表（源码路径+行号映射）
readelf --debug-dump=decodedline ./t | head -20

# 3) 生产者与编译选项
readelf --debug-dump=info ./t | grep -m1 -A3 DW_AT_producer
strings -a ./t | grep -m5 -E '\-O[0-3gs]|DWARF'

# 4) 交叉编译单元与类型清单
readelf --debug-dump=info ./t | grep -E 'DW_TAG_compile_unit|DW_TAG_structure_type|DW_TAG_subprogram' | head -30

# 5) 位置表达式（局部变量在栈/寄存器上的位置）
readelf --debug-dump=loc ./t | head -40
readelf --debug-dump=frame ./t | head -20
```

| 现象 | 推断 |
| --- | --- |
| 只有 `.debug_info` 无 `.debug_line` | 可能 `-g1` 或部分裁剪，仍能恢复类型与函数名，无行号映射 |
| 存在 `.zdebug_info` 或 `.debug_info` 的 `SHF_COMPRESSED` | 节被 zlib 压缩（`-gz`），readelf 2.35+ 自动解压，老版本需手动 |
| `DW_AT_producer` 含 `GNU C17` / `clang version` | 可据此选类型布局规则（GCC vs Clang 的匿名结构体命名不同） |
| 存在 `.debug_types`（DWARF4）或 v5 的 `DW_FORM_ref_sig8` | 类型去重，同一结构体在多 CU 共享，需按 offset 索引 |
| 无 `.debug_info` 但有 `.symtab` | 仅有函数名，无类型信息，退回 `.eh_frame` + 调用约定推断 |
| `-gsplit-dwarf` 产物有 `.debug_info.dwo`/`.dwo` | 需 `dwp` 或按 `DW_AT_dwo_name` 找对应 `.dwo` 文件 |

## 核心知识点

### `.debug_*` 节族与职责

| 节名 | 作用 | 结构要点 |
| --- | --- | --- |
| `.debug_info` | DIE 树主体 | 由若干 CU 头 + DIE 序列组成 |
| `.debug_abbrev` | 缩写声明表 | 定义每个 DIE 的属性集合与 form |
| `.debug_str` | 字符串池 | 属性用 offset 引用 |
| `.debug_line` | 行号程序 | 状态机字节码 + 行表 |
| `.debug_str_offsets` | DWARF5 字符串表索引 | 用 index 而非 offset |
| `.debug_addr` | DWARF5 地址池 | `DW_FORM_addrx` 的索引目标 |
| `.debug_ranges` / `.debug_rnglists` | 地址范围列表 | v4 用 `ranges`，v5 用 `rnglists` |
| `.debug_loc` / `.debug_loclists` | 位置列表 | 变量位置随 PC 变化 |
| `.debug_frame` / `.eh_frame` | 调用帧信息 | 后者用于 unwind，前者调试用 |
| `.debug_macro` / `.debug_macinfo` | 宏定义 | `-g3` 才有 |

这些节不参与加载，`sh_addr` 通常为 0，只能按文件偏移读取。这也是为什么它们能被 `strip --strip-debug` 单独移除而程序照常运行。

### DIE、abbrev 与 form 编码

`.debug_info` 中每个编译单元（CU）以 `DW_TAG_compile_unit` 开头，前面的头是：

```c
// DWARF32 CU header（v4）
uint32 unit_length;   // 0x00 不含自身；0xFFFFFFFF 表示 64 位 DWARF64
uint16 version;       // 0x04  v4 或 v5
uint32 abbrev_offset; // 0x06 指向 .debug_abbrev 的偏移
uint8  address_size;  // 0x0a 4 或 8
// DWARF5 在上面的 version 后插入 uint8 unit_type，并新增 dwo_id/die_offset 字段布局
```

DIE 编码只有两种：在 `.debug_abbrev` 里找到编号 `code` 的缩写声明，按声明顺序读属性（每个属性 `ULEB128 attr` + `ULEB128 form` + 值）；`code == 0` 表示兄弟链结束（null DIE）。树是靠「有子节点标记的 DIE 后面紧跟子节点 + null 结束」建立的，没有显式长度字段。

常用 `DW_TAG_*`：`compile_unit`(0x11)、`subprogram`(0x2e)、`variable`(0x34)、`formal_parameter`(0x05)、`structure_type`(0x13)、`union_type`(0x17)、`class_type`(0x02)、`typedef`(0x16)、`pointer_type`(0x0f)、`base_type`(0x24)、`member`(0x0d)、`lexical_block`(0x0b)、`inlined_subroutine`(0x1d)。

常用 `DW_AT_*`：`name`(0x03)、`location`(0x02)、`type`(0x49)、`byte_size`(0x0b)、`data_member_location`(0x38)、`low_pc`(0x11)、`high_pc`(0x12)、`decl_line`(0x3b)、`decl_file`(0x3a)、`comp_dir`(0x1b)、`producer`(0x25)。

常用 `DW_FORM_*`：`addr`(0x01)、`data1/2/4/8`(0x0b/0x05/0x06/0x07)、`string`(0x08)、`strp`(0x0e)、`flag`(0x0c)、`sdata`(0x0d)、`udata`(0x0f)、`ref4`(0x13)、`ref8`(0x14)、`sec_offset`(0x17)、`exprloc`(0x18)、`flag_present`(0x19)、`ref_sig8`(0x20)、v5 新增 `line_strp`(0x1f)、`strx`(0x1a)、`addrx`(0x1b)、`implicit_const`(0x21)。

关键坑：`DW_FORM_implicit_const` 的值存在 abbrev 声明里而不是 DIE 流里，跳过时必须不消耗字节。

### 行号程序与源代码映射

`.debug_line` 每个 CU 一段，头里有 `min_inst_length`、`default_is_stmt`、`line_base`、`line_range`、`opcode_base`、`standard_opcode_lengths` 数组；v5 还引入 `directory_entry_format`/`file_name_entry_format`。行表是状态机（行号、地址、列、file、is_stmt 等寄存器）执行 opcode 后的快照序列。

- 特殊 opcode：`opcode >= opcode_base`，按 `adjusted = opcode - opcode_base; addr_advance = adjusted / line_range; line_advance = line_base + adjusted % line_range`。
- 标准 opcode：`DW_LNS_advance_pc`(0x02)、`DW_LNS_advance_line`(0x03)、`DW_LNS_set_file`(0x04)、`DW_LNS_copy`(0x01)、`DW_LNS_const_add_pc`(0x08)、`DW_LNS_fixed_advance_pc`(0x09)。
- 扩展 opcode 以 0 开头，`DW_LNE_end_sequence`(0x01)、`DW_LNE_set_address`(0x02) 最常见。

行表能直接给出「某虚拟地址对应 `src/foo.c:123`」，在 `strip` 后仍可用来定位崩溃点。若目标被 PIE 加随机化，行表的 `address` 是相对链接时地址，需加加载基址。

### 类型与结构体布局恢复

结构体恢复依赖三个属性：父 `DW_TAG_structure_type` 的 `DW_AT_byte_size`、每个 `DW_TAG_member` 的 `DW_AT_data_member_location`（通常是 `DW_FORM_udata` 或 `exprloc` 的 `DW_OP_plus_uconst`）、以及成员的 `DW_AT_type` 指向的 DIE。

要点：

- 成员位置可能是常量（GCC 多数情况）也可能是位置表达式（虚继承、动态偏移），脚本必须同时处理 `int` 与 `exprloc`。
- 位域旁边有 `DW_AT_bit_size`/`DW_AT_bit_offset`（GCC）或 `DW_AT_data_bit_offset`（DWARF4+ 通用），偏移语义随版本变化。
- `DW_TAG_typedef` 不改变布局，只是名字别名；递归 `DW_AT_type` 直到 `base_type` 才能拿到真实宽度。
- 不完整类型（前置声明）只有 `DW_AT_name` 与 `DW_AT_declaration=1`，没 `byte_size`。
- v5 的 `DW_AT_data_member_location` 常配 `DW_FORM_implicit_const`，解析器若误读会让后续所有成员错位 —— 这是脚本最常见的崩溃点。

### 位置表达式与变量恢复

`DW_AT_location`（变量）与 `DW_AT_frame_base`（函数）用 `DW_FORM_exprloc`：一个 `ULEB128 长度` + 若干 `DW_OP_*` 字节。

常用操作：`DW_OP_addr`(0x03)、`DW_OP_fbreg`(0x91, 有符号 LEB128，相对 frame base)、`DW_OP_regN`(0x50+N)、`DW_OP_bregN`(0x70+N, 寄存器 + 有符号偏移)、`DW_OP_call_frame_cfa`(0x9c)、`DW_OP_piece`(0x93, 分段存储)、`DW_OP_stack_value`(0x9f)。

- `DW_OP_fbreg -24` 加上 `DW_AT_frame_base = DW_OP_call_frame_cfa`，典型含义是「CFA-24 处的栈槽」。
- 参数若是 `-O2` 后被放进寄存器且有 `DW_OP_piece`，说明它被拆到多个寄存器/栈槽。
- 函数入口处的 `high_pc` 在 DWARF4+ 可能是长度而不是结束地址，判断依据是 form：`DW_FORM_addr` 表示绝对地址，`data*` 表示长度。

`DW_TAG_inlined_subroutine` 加上 `DW_AT_abstract_origin` 能把内联实例映射回原始函数 DIE，这是从 `-O2` 二进制恢复业务函数结构的主要抓手。

## 攻击链与解题流程

### Step 1 判定调试信息完整度

**目的**：确定能恢复到什么粒度（仅函数名 / 加行号 / 加类型 / 加局部变量）。
**命令**：
```bash
readelf -SW ./t | grep -E 'debug' 
readelf --debug-dump=info ./t 2>/dev/null | grep -cE 'DW_TAG_(subprogram|variable|structure_type)'
readelf --debug-dump=decodedline ./t 2>/dev/null | wc -l
```
**前提**：存在节头。若 `e_shoff==0`，只能靠 `objcopy --dump-section` 或直接扫魔数。
**失败分支**：输出为空 —— 检查是否 `SHF_COMPRESSED`（`readelf -S` 的 Flg 列有 `C`），老 readelf 不解压，改用 `objcopy --decompress-debug-sections ./t ./t.dbg`。

### Step 2 列出编译单元与源码路径

**目的**：拿到 `DW_AT_name`（源文件名）与 `DW_AT_comp_dir`（编译目录），判断能否重建源码树结构。
**命令**：
```bash
readelf --debug-dump=info ./t | grep -E 'DW_AT_(name|comp_dir|producer)' | head -20
llvm-dwarfdump --debug-info ./t 2>/dev/null | grep -E 'DW_TAG_compile_unit' -A6 | head -40
```
**前提**：任一 DWARF dumper 可用。
**失败分支**：使用了 `-fdebug-prefix-map` 后路径被改写为 `/build/...`，此时只保留文件名有意义。

### Step 3 恢复函数原型与调用图

**目的**：把 `DW_TAG_subprogram` 的 `name`/`low_pc`/`type` 拼成 `ret name(args)`，并与反汇编地址对齐。
**命令**：
```bash
readelf --debug-dump=info ./t | awk '/DW_TAG_subprogram/,/DW_TAG_/' | head -80
# 或用模板脚本一次性导出
python3 dwarf_funcs.py ./t | sort -k2
```
**前提**：未被 `--strip-debug`。
**失败分支**：只有 `DW_AT_declaration=1` 的声明无 `low_pc`（外部函数），需按 `DW_AT_linkage_name` 或符号表补。

### Step 4 重建结构体布局

**目的**：得到 `struct` 的字段名、类型、偏移、大小，直接喂给 IDA/Ghidra 的导入类型功能。
**命令**：
```bash
python3 dwarf_types.py ./t > types.h        # 模板脚本，输出 C 头
readelf --debug-dump=info ./t | grep -B2 -A12 'DW_TAG_structure_type' | head -60
```
**前提**：`DW_TAG_structure_type` 带 `byte_size`（完整定义而非前置声明）。
**失败分支**：只有 `DW_TAG_typedef` + 指针 → 类型本身不在本二进制（来自头文件但未被实例化），退回按访问模式推断。

### Step 5 局部变量与栈帧对齐

**目的**：把 `DW_AT_location` 的位置表达式翻译成「运行到某 PC 时变量在 CFA-x 或 regN」，从而在调试器里直接命名栈变量。
**命令**：
```bash
readelf --debug-dump=loc ./t | head -60
# gdb 侧验证
gdb -q ./t -ex 'b *0x4011a0' -ex run -ex 'info locals' -ex 'ptype struct foo' -quit
```
**前提**：调试节与可执行文件匹配（同一次构建）。
**失败分支**：`info locals` 显示 `<optimized out>` → 变量被优化掉，但 `DW_AT_location` 仍可能有 `DW_OP_piece` 片段，可比对寄存器。

## 常见变体与绕过

- **`-g1` / `-gline-tables-only`**：只有行号与函数名，无类型。适合恢复崩溃行，不能恢复结构体。
- **`--strip-debug` 但保留 `.eh_frame`**：`.eh_frame` 的 `FDE` 能给函数起止地址与 CFA 规则，配合 `readelf --debug-dump=frames` 仍可切分函数边界。
- **`-gsplit-dwarf`**：ELF 内只剩 `.debug_*` 的 skeleton（`DW_AT_dwo_name` + `DW_AT_dwo_id`），真实 DIE 树在 `.dwo`。用 `llvm-dwp` 合并。
- **DWARF5 与 v4 混用**：`DW_FORM_strx`/`addrx` 需要 `.debug_str_offsets`/`.debug_addr` 的 base 来自 CU 头的 `DW_AT_str_offsets_base`，硬编码 0 会读错。判断方法：`readelf --debug-dump=info` 的首个 CU DIE 是否含 `DW_AT_str_offsets_base`。
- **LTO/`-flto`**：`DW_AT_producer` 含 `-flto`，DIE 树被 `DW_TAG_partial_unit` 与 `DW_TAG_imported_unit` 拆分，需跟随 `DW_AT_import` 的 offset。
- **Rust/C++ 名字修饰**：`DW_AT_linkage_name` 是 `_ZN...`，`DW_AT_name` 是 demangle 后的。两者都要取，做符号对齐时用前者。
- **删除 DIE 但保留行表**：可用行表反推「该函数属于哪个 `.c`」，再按字符串常量猜业务模块。
- **伪造 DWARF 作为逆向陷阱**：CTF 中偶见故意留假 `DW_AT_name` 与实际逻辑不符 —— 应以 `low_pc` 反汇编结果为准，DWARF 只作命名参考（仅推测，需实测对拍）。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| readelf (binutils) | 2.35+ | `--debug-dump=info/decodedline/loc/frames` | 2.35 起支持 DWARF5 |
| llvm-dwarfdump | 15+ | 更严格的 form 解析 | `--debug-info --debug-line` |
| pyelftools | 0.30+ | Python 结构化遍历 DIE | `get_dwarf_info()` |
| dwarfdump (libdwarf) | 0.8+ | 备用实现 | 对畸形输入更宽容 |
| gdb | 12+ | 运行时验证类型/变量 | `ptype`/`info locals` |
| pahole | 1.25+ | 从 DWARF/BTF 导出结构体 | `pahole -C foo ./t` |
| objcopy | 2.35+ | 解压/抽取调试节 | `--decompress-debug-sections` |

### 模板一：导出函数原型清单

```python
#!/usr/bin/env python3
# dwarf_funcs.py — 打印低地址 + 返回类型 + 函数名（含参数类型）
import sys
from elftools.elf.elffile import ELFFile
from elftools.dwarf.descriptions import describe_form_class

def type_name(die, depth=0):
    if die is None or depth > 6:
        return '?'
    tag = die.tag
    if tag == 'DW_TAG_base_type':
        return die.attributes.get('DW_AT_name').value.decode() if 'DW_AT_name' in die.attributes else 'base'
    if tag == 'DW_TAG_pointer_type':
        return type_name(attr_type(die), depth + 1) + ' *'
    if tag == 'DW_TAG_typedef':
        return die.attributes['DW_AT_name'].value.decode()
    if tag in ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type'):
        n = die.attributes.get('DW_AT_name')
        return ('struct ' + n.value.decode()) if n else '<anon>'
    if tag in ('DW_TAG_const_type', 'DW_TAG_volatile_type'):
        return type_name(attr_type(die), depth + 1)
    return tag.replace('DW_TAG_', '')

def attr_type(die):
    return die.get_DIE_from_attribute('DW_AT_type') if 'DW_AT_type' in die.attributes else None

def main(path):
    with open(path, 'rb') as f:
        e = ELFFile(f)
        if not e.has_dwarf_info():
            print('no DWARF', file=sys.stderr); return
        dw = e.get_dwarf_info()
        for cu in dw.iter_CUs():
            top = cu.get_top_DIE()
            for die in cu.iter_DIEs():
                if die.tag != 'DW_TAG_subprogram':
                    continue
                if die.attributes.get('DW_AT_declaration'):
                    continue
                name = die.attributes.get('DW_AT_name')
                low = die.attributes.get('DW_AT_low_pc')
                if not name or not low:
                    continue
                ret = type_name(attr_type(die))
                params = []
                for ch in die.iter_children():
                    if ch.tag == 'DW_TAG_formal_parameter':
                        params.append(type_name(attr_type(ch)))
                print(f"0x{low.value:08x} {ret} {name.value.decode()}({', '.join(params) or 'void'})")

if __name__ == '__main__':
    main(sys.argv[1])
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 忽略 `DW_FORM_implicit_const` 占位 | 解析到结构体第 2 个成员后全部错位或抛异常 | 用 llvm-dwarfdump 输出对拍；检查成员偏移是否单调递增 |
| 把 `high_pc` 当绝对结束地址 | 函数长度变成天文数字 | 看 form：`DW_FORM_addr` 为地址，`data*` 为长度 |
| DWARF5 硬编码 `str_offsets_base=0` | 所有名字变成乱码 | 读 CU 顶 DIE 的 `DW_AT_str_offsets_base` |
| 直接读 `.debug_info` 文件偏移当虚拟地址 | gdb 断点无效 | 行表的 `address` 需加 PIE 基址；用 `vmmap`/`/proc/pid/maps` 取 |
| 只按 `.debug_info` 判断「有调试信息」 | 漏掉 `.zdebug_info` / `SHF_COMPRESSED` | `readelf -SW` 的 Flg 列检查 `C`，或 `objcopy --decompress-debug-sections` |
| 认为 `DW_AT_data_member_location` 一定是常量 | 虚继承/动态偏移结构体成员全错 | 判断属性 form 是否 `exprloc`，解 `DW_OP_plus_uconst` |
| 混淆 `DW_AT_name` 与 `DW_AT_linkage_name` | C++ 符号对不上 `.symtab` | 取 `linkage_name` 做符号匹配，`name` 只做展示 |
| 用 `-O2` 二进制的 `DW_AT_location` 当稳定栈偏移 | 变量地址随 PC 变化导致读错值 | 按 `DW_AT_location` 的起始 PC 与 `DW_OP_piece` 分段解读 |

## 进阶方向

- **DWARF 与 `.eh_frame` 联合重建**：无调试节时用 CFI 记录恢复函数边界与调用约定，再交叉比对行号表残留。
- **`BTF` 对比**：内核/eBPF 二进制常带 `.BTF`，其类型模型与 DWARF 等价但编码更紧凑，可写双向转换。
- **`DW_AT_ranges` 冷热拆分**：`-freorder-blocks-and-partition` 后单函数多个不连续区间，`low_pc`/`high_pc` 不够用，必须解 `rnglists`。
- **类型推断自动化**：从 `DW_TAG_member` 的偏移与访问宽度反推缺失的结构体，属于「部分 DWARF + 反汇编」的混合恢复（仅推测，需样本实测）。
- **DWARF 作为漏洞面**：调试器解析畸形 DWARF 的历史 CVE（如负数长度导致的堆溢出），对自研解析器需做长度与边界校验。

## 参考来源

1. DWARF Debugging Information Format Version 5 — https://dwarfstd.org/doc/DWARF5.pdf（访问于 2026-12-05）
2. DWARF Version 4 标准 — https://dwarfstd.org/doc/Dwarf-2.0.0.pdf（访问于 2026-12-05）
3. GCC Debugging Options（`-g`, `-gdwarf-*`, `-gsplit-dwarf`） — https://gcc.gnu.org/onlinedocs/gcc/Debugging-Options.html（访问于 2026-12-05）
4. LLVM Debug Info 文档 — https://llvm.org/docs/SourceLevelDebugging.html（访问于 2026-12-05）
5. pyelftools DWARF 使用说明 — https://github.com/eliben/pyelftools/wiki/Users-guide-to-the-ELF-and-DWARF-parser（访问于 2026-12-05）
6. binutils readelf 手册 — https://sourceware.org/binutils/docs/binutils/readelf.html（访问于 2026-12-05）
7. LLVM dwarfdump 文档 — https://llvm.org/docs/CommandGuide/llvm-dwarfdump.html（访问于 2026-12-05）
8. pahole / dwarves 项目 — https://github.com/acmel/dwarves（访问于 2026-12-05）
9. MaskRay: Debug info 与 DWARF5 变更 — https://maskray.me/blog/2022-06-26-debug-info（访问于 2026-12-05）
