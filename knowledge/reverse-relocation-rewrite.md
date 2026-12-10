---
title: "CTF Reverse - 重定位修复：代码注入与段搬移"
categories: ["reverse"]
topics:
  - "重定位"
  - "代码注入"
  - "段搬移"
  - "ELF/PE 修补"
signals:
  - "改完 ELF 启动即崩，gdb 回栈停在 _dl_relocate_object；readelf -r 可见 R_X86_64_PC32 / R_X86_64_PLT32 项，新指令里存在 0x400000 一类硬编码绝对地址"
  - "重链接时报 relocation truncated to fit: R_X86_64_PC32 against symbol，或 PIE 下报 can not be used when making a PIE object"
  - "e_phnum 加一后 PT_LOAD 的 p_filesz/p_memsz 未同步，readelf -l 中段尾与下一段 VirtualAddress 重叠"
  - "PE 加节后 IMAGE_DIRECTORY_ENTRY_BASERELOC 的 Size 为 0，或 reloc 块里找不到 TypeOffset 高 4 位为 10（IMAGE_REL_BASED_DIR64）的项"
  - "strings 命中 Cannot find section .dynamic、not a dynamic executable，或 x64dbg 加载时报 0xC000007B / 0xC0000142"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 重定位修复：代码注入与段搬移

> **适用版本**：ELF32/ELF64（System V gABI 与 x86-64 psABI）、PE32/PE32+；binutils 2.x、patchelf 0.17–0.18、LIEF 0.14–0.16、pefile 2023–2024、radare2 5.x、x64dbg 2024 后快照
> **最后更新**：2026-12-10
> **覆盖**：把注入代码或新增段修到可执行状态，含 ELF 重定位表修补、PE 基址重定位补齐、注入点选择与自动化工具链
> **参考**：System V gABI、x86-64 psABI、PE/COFF 规范、LIEF、patchelf、pefile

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

**信号一：改完就崩，崩在动态链接器里**

ELF 加完段或写完注入代码后 `./chall` 直接 `Segmentation fault`，`gdb` 回栈停在 `_dl_relocate_object`、`_dl_fixup` 或 `elf_dynamic_do_Rela`，说明重定位表与新布局对不上。这类崩溃的特点是进程能走到 `main` 之前才死，连 `--help` 也崩，与"指令写错"的现场完全不同。第一件事是 `readelf -l` 看 `LOAD` 段是否重叠，再看 `readelf -r` 里每个 `r_offset` 是否都落在某个 `LOAD` 的 `[p_vaddr, p_vaddr+p_memsz)` 内。

**信号二：链接器直接拒绝**

把注入代码编成 `.o` 再 `ld -r` 或重链接整个程序，报 `relocation truncated to fit: R_X86_64_PC32 against symbol ...` 或 `relocation R_X86_64_PC32 ... can not be used when making a PIE object`。前者是 32 位 PC 相对偏移超出 ±2GB，后者是 PIE 下不允许把绝对地址直接嵌进指令。两条错误文本指向同一件事：这条引用的重定位类型与实际位置关系不匹配。

**信号三：PE 侧加载即失败**

Windows 上给加节后的 PE 开 ASLR，结果 `0xC0000005` 或 `0xC0000142`；`dumpbin /headers` 查 `IMAGE_DIRECTORY_ENTRY_BASERELOC` 的大小，若为 0 或用 CFF Explorer 看 reloc 块里没有新增代码那几处绝对地址的项，即可确认。系统在随机基址下把整个映像平移，凡是没登记的重定位点都保持旧值，`mov rax, imm64` 里的立即数就指向了错误位置。

**信号四：段/节形态不对**

ELF 里 `readelf -S` 看到 `.text` 扩容但 `PT_LOAD` 的 `p_filesz` 没变，或 `p_memsz < p_filesz`；PE 里新节 `Characteristics` 是 `0x40000040`（`MEM_READ|MEM_INITIALIZED_DATA`）而不是 `0x60000020`，或 `SizeOfImage` 没按 `SectionAlignment` 向上取整。段表自洽加载器才接受，执行权限缺了则 `call` 进去就是 `DEP` 违规。

## 核心知识点

### 1. 重定位的本质：把地址回填进指令与数据

重定位是链接期与装载期各做一次、本质相同的"地址回填"：目标文件里所有引用外部或位置相关的地方先留占位，由链接器算出最终值再写进去。ELF 用 `Elf64_Rela` 记 `r_offset`（回填位置）、`r_info`（符号索引 + 类型）、`r_addend`，运行时值由 `S + A - P` 一类公式给出，`S` 是符号地址、`A` 是 addend、`P` 是被回填位置自身的地址。

| 类型 | 值 | 回填公式 | 典型来源 |
|---|---|---|---|
| `R_X86_64_64` | 1 | `S + A` | 64 位绝对地址，`-no-pie` 的全局指针 |
| `R_X86_64_PC32` | 2 | `S + A - P` | 同模块 `lea`/`mov` 的 RIP 相对引用 |
| `R_X86_64_PLT32` | 4 | `L + A - P`，`L` 为 PLT 桩 | 跨模块函数调用 `call` |
| `R_X86_64_GOTPCREL` | 9 | `G + GOT + A - P` | 外部数据经 GOT 取址 |
| `R_X86_64_RELATIVE` | 8 | `B + A`，`B` 为加载基址 | PIE 里的绝对地址，无符号 |

可加性体现在 addend：`PC32`/`PLT32` 的 32 位字段必须落在 ±2GB 内，段被搬远了这个偏移直接溢出；`RELATIVE` 没有符号只有 addend，是"加基址就行"的最廉价形式，自建重定位项时优先选它。

`.rela.plt` 里是 `R_X86_64_JUMP_SLOT`，首次调用走 PLT 桩进 `_dl_runtime_resolve` 并改写 GOT；`DT_FLAGS` 的 `DF_BIND_NOW`（或 `DT_FLAGS_1` 的 `DF_1_NOW`）令其在装载期全部解析，此时 GOT 落在只读页，靠改 GOT 的注入手法会直接崩。

`-fPIC` 生成可放任意位置的代码，外部符号一律走 GOT/PLT；`-fPIE` 是给可执行文件用的 PIC 变体，仍保留重定位信息；`-no-pie` 把地址写成链接时值，代码里全是 `R_X86_64_64` 或直接常量。判据：`readelf -h` 的 `Type` 为 `DYN` 且带 `INTERP` 即 PIE，`readelf -d` 有 `BIND_NOW` 说明 GOT 不可写。

### 2. ELF 侧：读表、扩段、自建跳板

读表看三处：`readelf -r` 列 `.rela.dyn` 与 `.rela.plt` 全项（类型/偏移/符号/addend），`objdump -R` 只给动态重定位的目标地址清单，`nm -D` 给动态符号地址。三者对齐后，任何落在新代码范围内的 `r_offset` 都是"加载器会去写的地方"，要么给它合理 addend，要么从表里删掉。

扩容 `PT_LOAD` 是四处联动：`e_phnum` 加一（新增 phdr 时）、目标 `PT_LOAD` 的 `p_filesz`/`p_memsz` 同步增长、`p_align` 保持 0x1000、文件补足到 `p_offset + p_filesz`。只改 `p_memsz` 会让新页没有文件内容、按需零页，跑起来全是 `00 00`；只改 `p_filesz` 不扩文件则末段读不全。

新增代码引用外部符号别写 `call 0x...` 绝对地址，两条路：走 GOT（`call qword ptr [rip + got槽]`，槽地址由 `R_X86_64_GOTPCREL` 语义保证）或自建跳板（`FF 25` 指向一个 8 字节绝对指针槽）。`-no-pie` 下槽里可直接写死 libc 实际地址；PIE 下必须留 `R_X86_64_RELATIVE` 让加载器补基址。

W^X 与 `DT_TEXTREL`：把重定位项指进 `.text` 会要求装载期写可执行段，链接器据此置 `DT_TEXTREL`，现代内核与加固补丁会拒绝这种映像。判据是 `readelf -d` 出现 `TEXTREL` 且对应 `LOAD` 段 `FLAGS` 同时含 `W` 与 `E`。

`patchelf` 的边界要认清：`--set-interpreter` 只改 `PT_INTERP` 字符串与 `p_filesz`，改动最小；`--add-needed` 往 `DT_NEEDED` 加库但要求 `.dynamic` 段有空槽，段满时报 `Cannot find space for new DT_NEEDED entry`，它对 `DT_NEEDED` 索引的搬动还会让原有索引错位；`--add-section` 只加节、不扩任何 `PT_LOAD`，运行期看不见。

把 `PT_NOTE` 改成 `PT_LOAD` 是经典手法：`PT_NOTE` 通常只覆盖 `.note.ABI-tag`/`.note.gnu.build-id` 几十字节且独占页对齐，把 `p_type` 改成 1、`p_flags` 改成 5（`R|X`）、`p_vaddr`/`p_paddr` 设到文件尾对齐处、`p_offset`/`p_filesz`/`p_memsz` 指向注入内容，即得一段免扩容的可执行段；代价是 `build-id` 消失会被完整性校验发现。

**判据**：`readelf -l` 无重叠 `LOAD`、`readelf -r` 无指向空洞的项、`readelf -d` 无 `TEXTREL`、注入点落在某个 `LOAD` 的可执行范围内。

### 3. PE 侧：补 BASERELOC、对齐 SizeOfImage

`IMAGE_DIRECTORY_ENTRY_BASERELOC`（索引 5）指向一串 `IMAGE_BASE_RELOCATION` 块，块头 8 字节：`VirtualAddress` 是本块基址 RVA、`SizeOfBlock` 含头长度，随后是 `(SizeOfBlock - 8) / 2` 个 `WORD`。每个 `WORD` 叫 `TypeOffset`，**高 4 位是类型、低 12 位是相对块基址的偏移**：`3` 为 `IMAGE_REL_BASED_HIGHLOW`（32 位字段加 delta），`10` 为 `IMAGE_REL_BASED_DIR64`（64 位字段加 delta），`0` 为 `ABSOLUTE` 填充项、必须跳过。

加载器在 `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` 生效且实际基址不等于 `ImageBase` 时遍历该表，对每个非 0 类型项执行 `*(T*)(基址 + 块RVA + offset) += delta`。所以注入代码里凡是写死的 64 位绝对地址，都必须有一条 `DIR64` 项，否则 ASLR 下它仍是旧基址。

块排布不要求 RVA 严格升序，但 `SizeOfBlock` 须 ≥ 8 且为 2 的整数倍，末项不足 4 字节时补 `ABSOLUTE`。追加新块或往末块插项都要同步改 `SizeOfBlock`，并把数据目录的 `Size` 加上相应字节数。

加节的三处对齐：`VirtualAddress` 按 `SectionAlignment`（常见 0x1000）对齐，`SizeOfRawData` 按 `FileAlignment`（常见 0x200）对齐，`SizeOfImage` 等于末节 `VirtualAddress + max(VirtualSize, SizeOfRawData)` 再按 `SectionAlignment` 向上取整。少算一处，`LdrpMapViewOfSection` 报 `STATUS_INVALID_IMAGE_FORMAT`（即 `0xC000007B`）。

节属性要 `MEM_EXECUTE | MEM_READ`，即 `Characteristics = 0x60000020`；`0xE0000020`（含 `MEM_WRITE`）会被 DEP/CFG 策略拦，`0x40000040` 是只读数据、跳过去就违规。

CFG 与 TLS：`IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` 的 `GuardFlags` 置 `IMAGE_GUARD_CF_INSTRUMENTED`（0x100）、`GuardCFCheckFunctionPointer` 有效时，所有间接 `call` 目标必须在 CFG 位图内，新建段地址不在表中会被 `_guard_check_icall` 拦下；`IMAGE_DIRECTORY_ENTRY_TLS` 的 `AddressOfCallBacks` 在入口点之前执行，挂在 TLS 回调里的注入代码必须在重定位完成后才读写全局变量。

**判据**：`dumpbin /headers` 中 `BASERELOC` 的 `Size` 非 0、新节 `Characteristics` 为 `0x60000020`、`SizeOfImage` 是 `SectionAlignment` 倍数、`GuardFlags` 未置 CF 位。

### 4. 注入点：先量距离，再选跳转形态

候选按改动量从小到大排：代码洞（连续的 `00` 或 `CC` 填充至少注入长度）、`.text` 尾部到 `p_align`/`FileAlignment` 的对齐空隙、`PT_NOTE`/`.note.*` 段、资源段（PE 的 `.rsrc` 常有大块未用字节）、导入表之后的空地（`IMAGE_IMPORT_DESCRIPTOR` 数组末尾到下一节之间）。

距离决定形态。`E8`/`E9` 的 `rel32` 是 ±2GB，跨过就必须换绝对跳转：`FF 25` + 4 字节 `disp32`（指向 ±2GB 内的 8 字节槽）、`48 B8 imm64; FF E0`（12 字节，无距离限制）、`push imm32; ret`（6 字节，x64 下 imm32 符号扩展到 64 位）。

跳板长度按被覆盖指令的整数边界取：5 字节跳板要求覆盖区恰好是若干完整指令，不够就把最后一条也搬走；经典 14 字节写法是 `FF 25 00 00 00 00` 后紧跟 8 字节目标地址，一次覆盖 14 字节且无距离限制，反汇编器会把中间 8 字节当数据，静态看像乱码，别误判成加密。

注入点位置还决定要不要动 `p_vaddr`：贴到已有 `PT_LOAD` 尾部（只扩 `p_memsz`）最省事，前提是 `p_align` 允许且不与下一段重叠；独立新段必须满足 `p_offset ≡ p_vaddr (mod p_align)`，否则加载器算出错位页，段内代码从第一条指令就错。

PE 侧同理但更宽松：新节可给任意 `VirtualAddress`（对齐到 `SectionAlignment` 即可），代价是 `SizeOfImage` 变大、节表可能挤不下（`NumberOfSections` 接近上限时要挪节表）；PE 的 `E8/E9` 同样受 ±2GB 约束，但整个映像通常只有几 MB，一般跨不过去。

**判据**：注入点落在可执行范围、与引用点距离在跳转可达范围内、覆盖区起点在指令边界上。

### 5. 自动化：LIEF / pefile / objcopy / ld -r

LIEF 是主力：`Binary.add_section` 建节、`add_dynamic_relocation` 补 `R_X86_64_RELATIVE`（PIE 下补基址最省事）、`binary.entrypoint = addr` 改入口、`Binary.add_library` 往 `DT_NEEDED` 加库。注意 LIEF 写回 ELF 时默认重建段表，`add_section` 之后要确认新节真的落进某个 `PT_LOAD` 覆盖范围，否则文件有内容、内存没映射。

PE 侧对应 `lief.PE.Binary.add_section`、`add_relocation`（按 RVA 与类型给项）、`optional_header.imagebase`，`sizeof_image` 会自动重算。字段名随版本有差异（0.14 与 0.16 的 `Relocation` 构造不同），跑之前先用 `dir()` 核对一次，别照抄旧文档。

`pefile` 适合手改 `IMAGE_SECTION_HEADER`：取 `pe.sections[-1]` 定位末节，构造 40 字节新节头（`Name` 8 字节、`VirtualSize`、`VirtualAddress`、`SizeOfRawData`、`PointerToRawData`、`Characteristics`）。它不会自动更新 `SizeOfImage` 与 `NumberOfSections`，这两项必须自己算再写回。

`objcopy --add-section .inject=payload.bin --set-section-flags .inject=alloc,code,load,readonly` 能把内容塞进 ELF，但它只动节表不动段表；除非该节名被已有 `PT_LOAD` 覆盖（例如 `.text` 扩容），否则运行时看不见。正确姿势是先 `objcopy` 加节、再用 `patchelf`/LIEF 改段表，或直接改 `PT_NOTE`。

`ld -r` 用于合并目标文件：`ld -r inject.o -o merged.o` 保留重定位信息，`--emit-relocs` 可让最终链接也留下 `.rela.*`，便于把一段带符号引用的代码并入主二进制后统一处理。直接 `ld` 重链接整个程序时只有 `-no-pie` 才让绝对地址成立，`-pie` 会拒绝 `R_X86_64_32`。

**判据**：改完用 `readelf -lS` 或 `dumpbin /headers` 复核"节表 ↔ 段表 ↔ 数据目录"三者一致，再用 `checksec` 确认 `NX`/`PIE` 没被意外翻转。

### 6. 常见题型：把缺的东西补回去

- **补回被删的校验函数**：`check` 被整段 `nop` 或从符号表消失，把等价逻辑注入后在原调用处恢复 `call`；新代码里的字符串常量必须落在可读段，不能写在 `PT_LOAD` 之外。
- **加一个正确分支**：crackme 只接受不存在的序列号，要么把成功分支的 `jz` 目标改到新段里的比较代码，要么注入 `mov eax,1; ret` 并修好入口跳转。
- **注入 `execve("/bin/sh")`**：shellcode 需要 `"/bin/sh"` 的地址，PIE 下不能写死，改成 `lea rdi, [rip+str]` 并用同段内的 `R_X86_64_PC32`（±2GB 一定够）或预先算好相对偏移；`-no-pie` 下才能直接写绝对地址。
- **PE 加段必须过 reloc 校验**：题目的校验脚本遍历 `BASERELOC` 并要求每处 `mov rax, imm64` 都有 `DIR64` 项，漏一处即判错。
- **把 OEP 从壳里搬到新段**：dump 出的映像 `ImageBase` 与磁盘 PE 不同，搬进新段前要先按 delta 修正所有 `DIR64`/`HIGHLOW` 项，再改 `AddressOfEntryPoint`。
- **用 `LD_PRELOAD` 替代改二进制**：题目允许带环境变量时，写个 `.so` 覆盖 `strcmp`/`memcmp` 或目标符号，比重定位修补省一半工作量；`-fPIC` 编译、导出同名符号，注意 `-Bsymbolic` 与原符号可见性。
- **只改 `.dynamic` 不碰代码**：把 `DT_NEEDED` 换成一个自建 `.so`，或清掉 `BIND_NOW` 让 GOT 回到可写状态，再在运行期改 GOT 项。
- **段搬移撞上 `PT_GNU_RELRO`**：`RELRO` 覆盖的页在重定位后置为只读，注入的 GOT 若落在范围内，运行期改它必崩；要么挪出范围，要么清 `DF_BIND_NOW`。

**判据**：注入后的程序能走完原逻辑并在新逻辑处给出预期输出，`checksec` 显示 `Canary`/`NX` 与原始一致。

## 攻击链与解题流程

### Step 1：确认要"加什么"和"加到哪"

- **目的**：把需求拆成"注入内容字节 + 目标地址 + 需要的符号引用"，并列出所有可用的注入点。
- **命令**：`readelf -lS ./chall`、`checksec --file=./chall`、`objdump -d -M intel ./chall | grep -n "call.*@plt"`；PE 用 `dumpbin /headers /sections`。
- **失败分支**：没有任何可执行空隙 → 走 `PT_NOTE` 改写或独立加段；`e_phnum` 到上限 → 只能塞进已有 `PT_LOAD`。

### Step 2：选注入点并算跳转形态

- **目的**：保证注入点与引用点能用一条跳转连上，且覆盖区起点在指令边界。
- **命令**：`r2 -w ./chall` 后 `aaa`、`/ad 00 00 00 00` 找代码洞、`pdf @ sym.check` 看边界；用 python 算 `abs(target - (site + 5)) < 2**31`。
- **失败分支**：超出 ±2GB → 换 `FF 25` + 指针槽或 `48 B8` 绝对跳转；边界切不断 → 多覆盖一条指令并搬进跳板。

### Step 3：写注入内容并保留可重定位性

- **目的**：让新代码里每条外部/绝对引用都能被加载器修正，而不是写死。
- **命令**：`gcc -c inject.c -o inject.o -fPIC -O2`；`objdump -dr inject.o` 看 `.rela.text` 项；`ld -r inject.o -o merged.o`。
- **失败分支**：`-fPIC` 仍报 `R_X86_64_32` → 把绝对引用改成 `lea`/`mov ...[rip+...]`；跨 2GB → 改走 GOT 或 `movabs` + 间接跳。

### Step 4：改段表/节表并补重定位

- **目的**：让加载器认可新布局，并在 ASLR/平移时把新代码里的绝对地址修正过来。
- **命令**：ELF 用 `patchelf --add-section` 或 LIEF `add_section` + `add_dynamic_relocation`；PE 用 `pefile` 补节头并手写 `IMAGE_BASE_RELOCATION` 块，`TypeOffset = (10 << 12) | offset`。
- **失败分支**：`readelf -l` 出现重叠 `LOAD` → 调 `p_vaddr`/`p_memsz`；PE 报 `0xC000007B` → 查 `SizeOfImage` 与节对齐。

### Step 5：静态复核 + 动态验证

- **目的**：确认结构自洽、能启动、新逻辑被真正执行。
- **命令**：`readelf -lSrd ./chall` 四项对照；`gdb -q ./chall` 断在 `_dl_relocate_object` 看 `r_offset` 落在哪；PE 用 x64dbg 跑到新节，或断 `LdrpCallInitRoutine`。
- **失败分支**：能启动但新逻辑没跑 → 查入口跳转是否被覆盖回去、是否落在 `RELRO`；只有开 ASLR 才崩 → `RELATIVE`/`DIR64` 项漏了。

## 常见变体与绕过

- **`PT_NOTE` 改 `PT_LOAD`**：不动 `e_phnum`，只改一个现成 phdr 的 `p_type`/`p_flags`/`p_offset`，是空间最省的做法，代价是 `build-id` 段消失。
- **末节 `VirtualSize` 预留**：编译器常把末节 `VirtualSize` 留出几十字节余量，`p_memsz` 大于 `p_filesz` 的那段就是天然的零填充可执行区，直接写入即可，不必扩容。
- **`R_X86_64_RELATIVE` 替代符号重定位**：不想让加载器去查符号表时，把绝对地址写成"基址 + 常量"并对该位置加 `RELATIVE` 项，无符号依赖、不易出错。
- **`DT_DEBUG` 辅助定位**：运行期 `DT_DEBUG` 被填入 `r_debug` 结构地址，注入代码可沿它遍历 `r_map` 找到各模块基址与 GOT，避免硬编码。
- **PE 走 TLS 回调抢跑**：`AddressOfCallBacks` 在 `AddressOfEntryPoint` 之前执行，适合把补丁挂到入口前；但此时全局变量的重定位刚做完，读写要谨慎。
- **清 `GuardFlags` 绕过 CFG**：`LoadConfig` 的 `GuardFlags` 清掉 `0x100`，或把 `GuardCFCheckFunctionPointer` 指向一条 `ret`，间接调用就不再被拦。
- **`LD_PRELOAD` / `LD_AUDIT`**：完全不改二进制，用同名符号覆盖或 `la_symbind` 劫持，适合"不许改编译产物"的题面。
- **关 ASLR 而非修补**：`setarch -R` 或 `patchelf --clear-execstack` 一类做法只对本地题有效，远程题必须真修重定位。

## 工具与脚本模板

**读重定位表（任何修补前先做）**

    readelf -r ./chall            # .rela.dyn/.rela.plt 全项：类型/偏移/符号/addend
    objdump -R ./chall            # 只列动态重定位的目标地址
    nm -D ./chall                 # 动态符号地址，配合上一条定位符号
    readelf -l ./chall            # LOAD：Offset/VirtAddr/FileSiz/MemSiz/Flg/Align
    readelf -d ./chall            # TEXTREL、BIND_NOW、RELRO 都在这

**patchelf：小改动优先，别指望它扩段**

    patchelf --set-interpreter /lib64/ld-linux-x86-64.so.2 ./chall
    patchelf --add-needed libinject.so ./chall     # .dynamic 需有空槽，否则报错
    patchelf --add-section .inject=payload.bin ./chall
    patchelf --print-rpath ./chall                 # 改前先看，别覆盖原 rpath
    patchelf --clear-execstack ./chall             # 只影响栈标记，不修重定位

**LIEF：ELF 加段 + 补 RELATIVE 重定位**

```python
import lief
b = lief.ELF.parse("./chall")
s = lief.ELF.Section(".inj")
s.content = list(open("payload.bin", "rb").read())      # 注意是 list[bytes]
s.flags = lief.ELF.Section.FLAGS.ALLOC | lief.ELF.Section.FLAGS.EXECINSTR
b.add_section(s)                                       # 0.14+；新版有 add_new_section
b.entrypoint = s.virtual_address
r = lief.ELF.Relocation(); r.address = s.virtual_address
r.type = lief.ELF.Relocation.TYPE.X86_64_RELATIVE; r.addend = 0
b.add_dynamic_relocation(r)
b.write("./chall.patched")
```

**LIEF：PE 加节 + 让 SizeOfImage 自动重算**

```python
import lief
b = lief.PE.parse("chall.exe")
sec = lief.PE.Section(".inj")
sec.content = list(open("payload.bin", "rb").read())
sec.characteristics = (lief.PE.Section.CHARACTERISTICS.MEM_READ
                       | lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE)
b.add_section(sec)
b.optional_header.addressof_entrypoint = sec.virtual_address
b.write("chall.patched.exe")        # sizeof_image 与节表由 LIEF 重算
```

**pefile：手改节头与数据目录**

```python
import pefile
from struct import pack
pe = pefile.PE("chall.exe")
last = pe.sections[-1]
va = (last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData) + 0xFFF) & ~0xFFF
# 新节头 40 字节：Name/VirtualSize/VA/RawSize/RawPtr/Relocs/Lines/Chars
hdr = pack("<8sIIIIIIHHI", b".inj", 0x1000, va, 0x1000, raw_off, 0, 0, 0, 0x60000020)
```

**手写 BASERELOC 块（PE 补 DIR64 的核心）**

```python
from struct import pack
# VirtualAddress=块基 RVA，SizeOfBlock=8+2*N
blk = pack("<II", page_rva, 8 + 2 * len(entries))
blk += b"".join(pack("<H", ((10 << 12) | (rva - page_rva)) & 0xFFFF) for rva in entries)
# 高 4 位 10=IMAGE_REL_BASED_DIR64，低 12 位是相对块基址的偏移
```

**objcopy / ld -r：把内容并进目标文件**

    objcopy --add-section .inject=payload.bin \
            --set-section-flags .inject=alloc,code,load,readonly ./chall ./chall2
    ld -r inject.o -o merged.o            # 保留 .rela，便于后续统一搬移
    ld --emit-relocs -o chall.new inject.o   # 最终链接也留下重定位表
    objdump -dr merged.o | head -40       # 确认符号引用还在

**radare2：找洞、写补丁、看反汇编**

    r2 -w ./chall
    aaa                              # 分析全部（含函数边界）
    /ad 00 00 00 00                  # 搜连续零字节，定位代码洞
    /x e800000000                    # 搜现成 call rel32 形态
    s 0x401234; wa jmp 0x402000      # 汇编写入一条 jmp
    s 0x402000; wx 909090c3          # 直接写原始字节
    pdf @ sym.check                  # 看目标函数的完整反汇编

**x64dbg + Scylla：PE 侧验收**

    Alt+E 看模块；Ctrl+G 跳新节地址；F2 断点跑一遍
    Scylla：IAT Autosearch → Get Imports → Trace → Fix Dump（仅修 IAT）
    加节场景不改 IAT，Scylla 只用于确认导入表未被动坏

**checksec：改完必须复核**

    checksec --file=./chall          # NX/PIE/RELRO/Canary 应与原始逐项对齐
    checksec --file=chall.exe        # PE 侧看 ASLR/DEP/CFG 三项

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 改完崩在 `_dl_relocate_object` | `RELATIVE` 项的 addend 指向未映射页 | `readelf -r` 逐项核 `r_offset` 落在 `LOAD` 内 |
| `relocation truncated to fit: R_X86_64_PC32` | 注入点与引用点相距超 ±2GB | 改 `GOTPCREL`，或 `movabs` + 间接跳 |
| PE 开 ASLR 后访问冲突 | 新增 imm64 绝对地址没有 `DIR64` 项 | 补 `DIR64` 项（高 4 位 10 加低 12 位偏移）并改 `SizeOfBlock` |
| 加载报 `0xC000007B` | `SizeOfImage` 未按 `SectionAlignment` 取整 | 重算 `末节VA + VirtualSize` 再对齐 |
| 运行期改 GOT 即崩 | 该页被 `RELRO` 置只读 | 挪出 `PT_GNU_RELRO` 或清 `BIND_NOW` |
| `patchelf --add-needed` 报找不到空间 | `.dynamic` 段无富余槽位 | 先扩 `.dynamic` 所在 `PT_LOAD`，或复用旧 `DT_NEEDED` 索引 |

验证顺序：段表自洽 → 重定位项完整 → 启动成功 → 新逻辑被执行，四步任一失败都回上一层重做，不要越级调参。

## 进阶方向

- 用 LIEF + Unicorn 做闭环：注入后先模拟执行新段，确认每条引用在平移 $\pm$0x100000 时都自洽，再落盘。
- 把 "找代码洞 + 算跳转距离 + 生成 reloc 项" 做成一条命令，输入原文件与 payload，输出去重定位表都补齐的产物。
- 研究 `PT_GNU_RELRO` 与 `DT_TEXTREL` 在不同内核/加固组合下的实际行为，建立"哪类修补会被拒"的对照表。
- 收集真实样本里 `IMAGE_BASE_RELOCATION` 的块切分风格（编译器/链接器指纹），用于判断加节后的表是工具生成还是人工拼的。
- 把 `LD_PRELOAD`、`DT_NEEDED` 替换、`.text` 内联补丁三条路做成决策树，按题面约束（能否改文件、是否远程、有无完整性校验）自动选路。
- 对 ARM64 侧补一套：`ADR`/`ADRP` 的页内相对寻址与 `R_AARCH64_RELATIVE`，段搬移后 4KB 页粒度会引入额外约束。

## 参考来源

- [System V Application Binary Interface (gABI)](https://refspecs.linuxfoundation.org/elf/gabi4+/contents.html) — ELF 结构与重定位章节
- [x86-64 psABI](https://gitlab.com/x86-psABIs/x86-64-ABI) — `R_X86_64_*` 类型定义与回填公式
- [PE Format (Microsoft Learn)](https://learn.microsoft.com/windows/win32/debug/pe-format) — 节表、基址重定位、LoadConfig 字段
- [LIEF 文档](https://lief.re/doc/latest/index.html) — ELF/PE 的 add_section、add_relocation、重写流程
- [patchelf](https://github.com/NixOS/patchelf) — `--add-needed`/`--set-interpreter` 的实现与限制
- [Practical Binary Analysis](https://practicalbinaryanalysis.com/) — Andriesse，ELF/PE 装载与修补章节
