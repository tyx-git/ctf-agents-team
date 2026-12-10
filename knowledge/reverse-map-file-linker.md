---
title: "CTF Reverse - MAP/PDB 与链接器产物：从符号表还原结构"
categories: ["reverse"]
topics:
  - "MSVC MAP 文件格式（Publics/Line numbers/Segment 段）与 /MAPINFO"
  - "GNU ld 的 -Map 输出与 linker script 的段落布局"
  - "PDB 的 MSF 容器、流结构与 Guid/Age 匹配规则"
  - "符号修饰（name mangling）解码与函数原型重建"
  - "段地址、RVA 与镜像基址的换算陷阱"
signals:
  - "输入目录含 .map 文件或 .pdb 与二进制同名"
  - "二进制保留 COFF symbol table 或 .debug_* 段"
  - "崩溃地址需要换算成 模块+RVA+函数名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - MAP/PDB 与链接器产物：从符号表还原结构

> **适用版本**：MSVC 19.2x（VS 2019/2022）、GNU ld 2.38+、LLVM/LLD 15+、llvm-pdbutil 15+、Python 3.10+
> **最后更新**：2026-12-10
> **覆盖**：MSVC map 各段结构、GNU ld 的 -Map 报告、PDB 的 MSF 流与 RSDS 匹配、MSVC/Itanium 名字解码、段:RVA:文件偏移换算
> **参考**：PE/COFF 规范、MSVC 链接器 /MAP 文档、LLVM PDB 格式文档、GNU ld 手册、Itanium C++ ABI

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

链接器产物不是"辅助材料"，而是编译期的事实来源：二进制里的名字被剥掉了，map 和 pdb 里往往还完整留着。先花两分钟判断手里到底有什么。

**信号：同名三件套** 目录里出现与二进制同名的 map、pdb，或题目附了 obj/lib 目录。先确认是不是同一次链接的产物——pdb 有 Guid/Age，map 有时间戳，二进制有 RSDS，三者能对上才可信。

**判读：pdb 比 map 更有价值** map 只有 `段:偏移` 加修饰名；pdb 还有 TPI 类型流与行号，能直接恢复结构体内存布局、参数宽度和源码级断点。

**信号：调试目录里有 RSDS** `dumpbin /headers` 的 Debug Directories 段出现 `Format: RSDS, {GUID}, age, path`。即使映像被剥离，`path` 也暴露了原始 pdb 文件名与构建路径，是找符号的起点。

**信号：COFF 符号表残留** MinGW 产物或旧链接器会在映像尾部保留符号表，判据是 PE 头 `PointerToSymbolTable` 非 0、`objdump -t` 能列出 `_main` 之类名字，但只有节相对值、没有类型。

**判读：只拿到一个崩溃地址** 给的是完整 VA 就先找模块基址再减；只给 RVA 则跳过基址、直奔节表。两者都必须落到"哪个节、节内偏移多少"，再看有没有符号能匹配。

**信号：附带链接脚本或模块定义文件** `.ld`、`.def`、`.order` 说明布局是被手工改过的，此时 map 与节表可能对不上段索引，先按脚本算出真实段序再查符号。

---

## 核心知识点

### 1. MSVC MAP 的三段结构与 /MAPINFO

`/MAP[:file]`（也可写 `link /MAP:out.map`）在链接结束时写出一份纯文本表，默认落在 exe 同目录、同名 `.map` 文件。全文按固定顺序拼成四块：时间戳与 `Preferred load address`、段表、`Publics by Value`、以及仅在 `/MAPINFO:LINES` 下出现的 `Line numbers`。

段表每行四列：`0001:00000000`、`00001a2bH`、`.text`、`CODE`。第一列是"段索引:段内偏移"，**不是 RVA**；第二列长度用十六进制并以 `H` 结尾；后两列是段名与段类。段索引对应 PE 节表里的第几个节，真实地址要加该节的 `VirtualAddress`。

`Publics by Value` 是全表最有用的部分：`地址 → 修饰名 → Rva+Base → 标志 → 所属 obj/lib`，并且已经按 `Rva+Base` 升序排好，可以直接二分查找"小于等于目标地址的最近符号"。标志列 `f` 表示函数，绝对符号会写成 `abs`，数据符号该列留空。

```text
 Start         Length     Name                   Class
 0001:00000000 00001a2bH .text                   CODE
 0002:00000000 00000354H .rdata                  DATA

  Address         Publics by Value              Rva+Base     Lib:Object
 0001:00000000  ?sum@@YAHHH@Z                  00401000 f   sum.obj
 0001:00000020  _mainCRTStartup                00401020 f   crtexe.obj
 0002:00000010  ?g@@3HA                        00402010     chall.obj
```

`/MAPINFO:EXPORTS` 会把导出函数并进 Publics；`/MAPINFO:LINES` 才追加 `Line numbers for <obj> segment <name>` 段落，把 `段:偏移` 与源文件行号成对列出，且依赖编译期调试信息，缺省不生成。容易忽略的是 `Static symbols` 段：`static` 函数和文件级变量不进 Publics，只在这里出现，而校验函数恰恰常被写成 `static`。

`Preferred load address` 由 `/BASE` 或架构默认值决定：`/FIXED` 关闭重定位时它就是运行期基址，`/DYNAMICBASE` 下它只是链接期约定。`/ORDER:@order.txt` 还能把指定函数强行排到段首，所以 map 的条目顺序既不等于源码顺序，也不代表调用关系。

### 2. GNU ld 的 -Map 输出与 linker script 布局

GNU ld 的 `-Map=out.map`（经 gcc 调用时写 `-Wl,-Map=out.map`）输出人类可读的布局报告，段落顺序稳定：`Archive member included to satisfy reference by file (symbol)`、`Memory Configuration`、`Linker script and memory map`、`Discarded input sections`。LLD 也接受 `-Map`，格式接近但细节略有差异。

`Linker script and memory map` 是核心：每个输出段给出 VMA 与大小，随后缩进列出贡献到它的输入段与符号，符号行的第三列就是链接地址。段内符号没有额外前缀；`PROVIDE`/`PROVIDE_HIDDEN` 提供的符号会带 `[!provide]` 标记，说明它是脚本伪造的、源码里并不存在。

```text
.text           0x0000000000401000      0x1a2
 *(.text.unlikely .text.*_unlikely .text.unlikely.*)
 .text          0x0000000000401000       0x1a2 /tmp/main.o
                0x0000000000401000                main
                0x0000000000401010                check
 *(.rodata .rodata.*)
```

布局由脚本决定：`*(.text)` 按命令行收集顺序拼接输入段，`. = ALIGN(0x1000)` 插入填充，`> ram AT> rom` 产生 VMA/LMA 分离（map 会多一列），`SUBALIGN` 与 `SORT_BY_ALIGNMENT` 会改变段内次序——所以"源码里 check 在 main 后面"不代表镜像里也在后面。

`--gc-sections` 与 `/DISCARD/` 丢掉的东西只在 `Discarded input sections` 段可见。想判断某个函数是否真的进了镜像，看这里比看符号表更可靠。

报告里的地址统一带 `0x` 前缀、按十六进制解释，长度列反而不带前缀——按十进制读会把 `0x1a2` 当成 1a2 字节。`ld --print-map` 把同一份内容打到 stdout，适合在不能落盘的容器里直接 `grep` 出 `check` 一类名字。

### 3. PDB 的 MSF 容器与流结构

pdb 不是数据库文件，而是一个叫 MSF 的页式容器。首页是超级块：32 字节魔数 `Microsoft C/C++ MSF 7.00`（后跟 `\r\n\x1aDS` 与三个零字节），随后是页大小（几乎恒为 `0x1000`）、空闲页图块号、总页数、目录字节数、一个保留字段、目录页图块号。

```text
offset  size   字段
0x00    32     magic "Microsoft C/C++ MSF 7.00\r\n\x1aDS"
0x20     4     PageSize            0x1000
0x24     4     FreeBlockMapBlock
0x28     4     NumBlocks
0x2c     4     NumDirectoryBytes
0x30     4     Unknown / reserved
0x34     4     BlockMapAddr        -> uint32[NumBlocks]
```

目录页图块是一张 `uint32` 数组，按块粒度指向"流目录"所在的页；流目录本身是一段字节流：先给 `NumStreams`，随后每个流一个 `uint32` 长度，再逐流列出页号数组。因此任何流的物理位置都是散布的，**不能按"文件偏移 = 流起始"去推算**，必须走页表。

流编号固定了几个：1 是 PDB info（版本、签名、`Age`、`Guid`、名字表），2 是 TPI（类型记录，结构体布局全在这里），3 是 DBI（模块列表、段贡献、符号记录流索引），4 是 IPI。调试器真正依赖 1 和 3：1 决定"这份 pdb 配不配这个 exe"，3 决定"地址落在哪个模块、对应哪条符号记录"。

DBI 里的 `Section Contributions` 与 `Section Map` 负责把节内偏移翻译成 RVA；Publics 以 `S_PUB32` 记录出现，字段是标志、段内偏移、段索引、名字，也就是 map 里 Publics 的二进制版本。段索引同样是 1 基，和 PE 节表对齐。

### 4. Guid/Age 匹配与符号服务器路径

PE 调试目录里 Type=2 的条目（CodeView）以 `RSDS` 开头：4 字节签名、16 字节 GUID、4 字节 Age，之后是以 NUL 结尾的 pdb 路径。这个 GUID/Age 必须与 pdb 流 1 里的完全相等，调试器才肯加载符号；不相等时报的是"符号不匹配"，而不是"文件找不到"。

GUID 的字节序是第一个坑：CodeView 里前三个字段（`Data1` 是 `uint32`、`Data2`/`Data3` 是 `uint16`）按小端存放，后 8 字节原样。直接拿十六进制编辑器里的字节串去和符号服务器路径比对，会看到"前三段字节反了"的假不匹配，按字段解包再格式化才准。

手工比对只需两条命令：`dumpbin /headers` 给出 RSDS 的 GUID 与 Age，`llvm-pdbutil dump --streams` 打出流 1 的 PDB Info，两边字段逐一对齐。Age 差 1 说明 exe 重新链接过而 pdb 是上一轮，此时符号名可能全对、地址整体偏移，比彻底对不上更难发现。

Age 既不是时间戳也不单调：链接器每修改一次 pdb 就把它加一。增量链接复用旧 pdb 时最容易出现"exe 是新的、pdb 是上一轮"，符号看起来都在，地址却整体偏移——这是最隐蔽的一类错误。

符号服务器的路径拼法就是这套字段的编码：GUID 取十六进制大写、去掉花括号与连字符，紧跟 Age 的十六进制，再接 pdb 文件名。名字差一位就是 404，所以手工拼路径时先核对 Age 是十进制还是十六进制。

`/DEBUG:FASTLINK` 生成的是只含引用的 pdb，类型与符号仍留在各 obj 里。只拿到这种 pdb 而没有原始 obj 目录时，反编译器会大面积显示"未知类型"，此时 map 的函数级视图反而更完整。

符号服务器下载下来的文件常以 `.pd_` 结尾，那是压缩过的 pdb，展开后才是 MSF。配 `_NT_SYMBOL_PATH` 时先放本地目录再放服务器，否则调试器会先命中错误的同名文件——这类"符号都在但地址全错"的现场，多半是缓存里躺着上一版。

只有 pdb 没有映像时，首选基址仍能猜个八九不离十：DBI 的段贡献里给出的 RVA 通常从 `0x1000` 起步，再结合指针宽度判断是 32 位（`0x400000`）还是 64 位（`0x140000000`）布局。猜错基址的后果是所有函数名都对、所有地址都错，必须用段贡献的单调递增性反证一次。

同一份源码两次构建必然得到不同 GUID，所以"文件名相同""时间戳接近"都不能证明配对成功，唯一判据是 GUID+Age 逐字节相等。反过来，只要这两个字段对上，哪怕 pdb 是被重命名、搬过目录的，也照样能用。

自己写工具加载符号时也踩同一个坑：`SymInitialize` 之后用 `SymLoadModuleEx` 时传的 `BaseOfDll` 必须是节表推出来的期望基址，不能图省事传运行时 ASLR 后的实际地址。传错的症状是 `SymFromAddr` 全都"成功"但函数名整体错位，比查不到更危险。

### 5. 符号修饰解码与函数原型重建

MSVC 修饰名以 `?` 开头，`@@` 分隔"名字/作用域"与"类型编码"，末尾 `@Z` 收尾。`?sum@@YAHHH@Z` 读作：名字 `sum`、全局函数（`Y`）、`__cdecl`（`A`）、返回 `int`（`H`）、两个 `int` 参数（`HH`）。

调用约定换一个字母：`A` 是 `__cdecl`，`G` 是 `__stdcall`，`I` 是 `__fastcall`；返回类型 `X` 即 void，所以 `?f@@YGXXZ` 是 `void __stdcall f(void)`。数据符号形如 `?g@@3HA`，`3` 表示数据、`H` 是类型。

指针与限定符编码成前缀：`P` 是指针、`A` 是引用、`B`/`C`/`D` 依次是 const/volatile/两者，于是 `PAH` 是 `int *`、`PBH` 是 `const int *`、`AAH` 是 `int &`。成员函数在 `@@` 后先编访问级与调用约定（`Q` 为 public，`E` 相关组合对应 `__thiscall`），`?f@C@@QAEXXZ` 解出 `public: void __thiscall C::f(void)`。

模板实例以 `?$` 起头，`$` 之后是模板名，再往后是实参列表并以 `@` 收尾；像 `?size@?$vec@H@@QEBAHXZ` 这种成员函数名在 map 里会挤满整行，解码后才知道 `vec<int>` 才是实例化本体，泛型特化的函数常被校验逻辑拿来藏常量。

匿名命名空间的符号形如 `?A0x1a2b3c4d@@...`，中间那段十六进制是编译器为每个翻译单元生成的哈希。它说明符号是内部链接、map 的 Publics 却不收它——`static` 之外的另一类"看不见的校验函数"。

批量解码用管道最省事：`llvm-pdbutil dump --publics chall.pdb` 的输出直接喂给 `llvm-undname`，再按地址排序写回表里；`undname` 一次只吃一个名字，写循环即可。解码失败的名字通常是 `?A0x` 混模板，需要先剥哈希再解。

类型字母本身就是宽度表：`H` 是 4 字节、`_J` 是 8 字节有符号、`_K` 是 8 字节无符号、`M` 是 float、`N` 是 double、`D` 是 char、`F` 是 short。累计一下参数宽度，再和调用点处 `add esp, N` 的 N 对照，就能判断解码工具是不是把 `__thiscall` 的 `this` 算漏了。

Itanium 侧完全不同：`_Z` 打头，名字带长度前缀，参数按类型后缀排列，嵌套用 `N...E` 包裹。`_Z3fooi` 是 `foo(int)`，`_ZN3Foo3barEi` 是 `Foo::bar(int)`，`K` 为 const、`P` 为指针、`R` 为引用；普通函数的返回类型不进名字。

解码只是第一步。名字给的是编译期声明，真正重建原型要拿调用点交叉验证：实参在栈上的宽度、寄存器传参个数、`this` 指针是否存在。`stdcall` 在 32 位下还会在名字尾部带 `@8` 之类的字节数，那是校验调用约定的硬证据。

纯 C 的符号在 32 位下也会被修饰：`__cdecl` 加前导下划线（`_check`），`__stdcall` 变成 `_check@8`，`__fastcall` 是 `@check@8`。看到 `@` 后缀就该意识到参数总字节数是 8，而不是名字里带了奇怪字符。Rust 的 v0/legacy 修饰会在 `_ZN...` 末尾追加 `17h<十六进制哈希>`，同样长度的泛型实例靠哈希区分，去掉哈希会撞名。

### 6. 段地址、RVA 与文件偏移的换算

三个地址必须分清：VA 是运行时地址，RVA 是相对镜像基址的偏移，文件偏移是字节在磁盘文件里的位置。`VA = 模块基址 + RVA`；map 里的 `Rva+Base` 用的是链接时的首选加载地址（32 位常为 `0x400000`，64 位常为 `0x140000000`），开了 `/DYNAMICBASE` 后实际基址每次不同。

所以正确算法是 `RVA = map 数值 − 首选基址`，而不是把 map 数值直接当 RVA、也不是再加一次基址。段索引 `0001:` 同样只是节序号，RVA 要加节表的 `VirtualAddress`：`.text` 通常从 `0x1000` 起，把 `0001:00000020` 当成 `0x20` 是最常见的错。

文件偏移只在节内有效：先判 RVA 落在 `[VirtualAddress, VirtualAddress + min(VirtualSize, SizeOfRawData))`，再算 `RVA - VirtualAddress + PointerToRawData`。`SizeOfRawData` 为 0 的节（如 `.bss`）在文件里根本没有字节，任何偏移都无意义。

```python
def map_to_rva(seg, off, sec_rvas):
    return sec_rvas[seg] + off        # 键是 0001 这类段索引，值是节 VirtualAddress

def rva_to_off(rva, secs):
    for va, vsz, rsz, praw in secs:
        if va <= rva < va + min(vsz, rsz):
            return rva - va + praw
    return None
```

ELF 侧同理但少一层：符号值就是链接 VMA，PIE 运行时地址 = 加载偏置 + 符号值，加载偏置 = 实际映射基址 − 各 PT_LOAD 最小 vaddr 的对齐值。`readelf -SW` 的 `Addr`/`Off` 两列构成同一种映射，节区 `Size` 为 0 时也不占文件空间。

---

## 攻击链与解题流程

拿到题目后按固定顺序推进，每一步都有明确产出物；顺序颠倒会导致后面所有地址都算错。

### Step 1：产物配对与可信度评估

**目的**：确认 map/pdb/obj 与目标二进制是否同一次链接，决定后面信符号表还是退回纯反汇编。
**命令**：`dumpbin /headers chall.exe` 看 Debug Directories 的 RSDS、`llvm-pdbutil dump --summary chall.pdb` 看流 1 的 Guid/Age，两者逐字节比对。
**失败分支**：GUID 或 Age 不符则 pdb 判废，改用 map；map 也缺失就查 `objdump -t` 的 COFF 残留；三者皆无即转纯静态分析。

### Step 2：建立段表与地址换算基线

**目的**：把"节名 → 段索引 → RVA 区间 → 文件偏移"写成一张表，之后每个地址都过这张表，杜绝口径混用。
**命令**：`dumpbin /headers` 抓节表的 `VirtualAddress`/`VirtualSize`/`SizeOfRawData`/`PointerToRawData`；ELF 用 `readelf -SW` 拿 `Addr`/`Off`/`Size`。
**失败分支**：map 的段数与 PE 节数不一致（`/MERGE`、`/SECTION` 改过布局）时以节表为准，map 的段索引仅用于段内偏移定位。

### Step 3：抽取符号并按地址排序

**目的**：得到一张 `(RVA, 修饰名, 类型)` 表，支撑"最近符号"查询与函数边界判定。
**命令**：`llvm-pdbutil dump --publics --section-headers --modules chall.pdb`；只有 map 时用脚本抽 `Rva+Base` 与 `f` 列，按数值排序。
**失败分支**：publics 为空或稀疏（LTCG 全内联、符号被 strip）时改用 DBI 的 section contributions 与行号信息，再不行从字符串引用和导入表反推。

### Step 4：地址回填与校验点定位

**目的**：把崩溃地址或日志地址换算成 模块 + RVA + 函数 + 偏移，落到具体校验分支。
**命令**：对排序表做 nearest-lower lookup，或 WinDbg `ln <addr>`、IDA 跳到地址后核对函数起止；`undname` 批量把名字还原成可读原型。
**失败分支**：地址落在函数中部且前后无符号（ICF 折叠、尾调用内联）时，用反汇编边界与调用点回溯，不要贸然采信最近符号。

### Step 5：回写命名并交叉复现

**目的**：把恢复出的名字与原型回写进反编译器，验证交叉引用、调用约定与结构体偏移自洽。
**命令**：IDA 脚本 `set_name(ea, name)` 批量改名并套用原型，Ghidra 用 `createFunction`/`setSignature` 对齐参数列表。
**失败分支**：类型与调用点冲突（把 `__thiscall` 当 `__cdecl`）时以调用点的寄存器/栈实参布局为准，pdb 原型只作参考。

五步走完的标准是"任意给一个地址都能闭眼换算回去"：从 VA 到 RVA 到文件偏移到反汇编字节，正向反向都对得上。只要还有一环靠猜（尤其是段索引与首选基址），后面读出来的结构体偏移就会连锁错位，越早纠正越省时间。

---

## 常见变体与绕过

1. **只有 map、没有 pdb** → Publics 仍是完整修饰名且 `Static symbols` 段覆盖 `static` 函数，函数级视图基本够用；但类型与行号全无，参数宽度只能从反汇编推。
2. **只有 pdb、没有二进制** → 用 `llvm-pdbutil dump --section-headers` 拿节名与 RVA 边界，配 `/FIXED` 链接时的首选基址仍可换算；代价是缺字节级交叉验证。
3. **MinGW 或 COFF 残留符号表** → `objdump -t` 给的是节相对值，必须加节 VMA；名字未经修饰，参数信息全丢，只能当函数锚点用。
4. **`/DEBUG:FASTLINK` 的 pdb** → 类型仍留在 obj 里，反编译器会大面积缺结构体；优先找 obj 目录，找不到就用 map 补函数级视图。
5. **`/GL` + `/LTCG` 全程序优化** → 函数被内联后 Publics 出现空洞，map 里能看到地址跳变；此时按 DBI 行号与调用点定位比按符号更可靠。
6. **节被合并或脚本重排** → `/MERGE` 或 linker script 让段索引与节名不再一一对应，必须先重建节表再查符号，否则所有地址整体偏移。
7. **`--gc-sections` / `/OPT:REF` 丢段** → ld map 的 `Discarded input sections` 明确列出被丢的输入段，别把"没链接进去"误判成"被剥离"。
8. **同名函数的 COMDAT 折叠** → 多个地址映射到同一实现（`/OPT:ICF`），最近符号查询会给出多个候选，按调用点区分。

---

## 工具与脚本模板

    - dumpbin /headers：PE 头、节表、Debug Directories 里的 RSDS GUID/Age/path
    - dumpbin /symbols：obj 与保留符号表映像的 COFF 符号（含修饰名）
    - link /MAP 与 /MAPINFO：生成 MSVC map，`/MAPINFO:LINES` 追加行号段
    - llvm-pdbutil dump：`--summary`/`--streams`/`--modules`/`--publics`/`--section-headers`/`--section-contribs` 全量拆 pdb
    - pdbparse（Python）：程序化读 MSF 页表、流目录与 DBI 记录
    - undname 与 llvm-undname：MSVC 修饰名批量解码，脚本里可批处理整张 Publics
    - c++filt 与 llvm-cxxfilt：Itanium 名字解码，配 `nm -C` 直接可读
    - nm / objdump -t：ELF 符号表与 MinGW 映像的 COFF 符号表
    - readelf -SW / objdump -h：节表的 Addr、Off、Size 三列，换算基线
    - GNU ld -Map / `-Wl,-Map=`：链接布局报告，含 Discarded input sections
    - Dia2Dump 与 dbghelp SymFromAddr：用 DIA SDK 做地址到符号的正式查询
    - llvm-symbolizer 与 addr2line：DWARF/PDB 行号回溯，定位到源码行

---

## 易错点与验证

| 现象 | 原因 | 对策 |
|------|------|------|
| 用 map 地址当 RVA，全表偏移 | `Rva+Base` 已含首选加载地址 | 先减 `Preferred load address`，再加实际模块基址 |
| 调试器提示符号不匹配 | GUID 或 Age 与映像不符（增量链接） | 用 `dumpbin /headers` 的 RSDS 与 pdb 流 1 逐字节比对 |
| 地址落在函数中间，符号错位 | COMDAT 折叠、尾调用内联、ICF | 取最近符号后核对反汇编边界与调用点 |
| `0001:00000020` 直接当 `0x20` | 段索引不是 RVA，`.text` 常从 `0x1000` 开始 | 查节表加 `VirtualAddress` 再换算 |
| 文件偏移越界或读到 0 字节 | 只按 `VirtualSize` 判界，忽略 `.bss` 的 `SizeOfRawData = 0` | 用 `min(VirtualSize, SizeOfRawData)` 判界再算偏移 |
| 找不到校验函数 | 它是 `static`，只在 `Static symbols` 段 | 单独抓 `Static symbols` 段，或直接查 pdb 私有符号 |

**验证要点**：

- 换算链自证：任取一个已知函数，`map 值 − 首选基址 + 模块基址` 必须等于反汇编里该函数的入口 VA。
- 符号覆盖度检查：Publics 条目数应与 `dumpbin /symbols` 或 pdb `--publics` 计数一致，差一个数量级说明拿错了产物。
- 边界抽查：取排序表里相邻两个符号，用 `dumpbin /disasm` 确认前者函数的结束地址不越过后者。
- 交叉工具复核：同一地址分别用 map、pdb、反汇编各定位一次，三者一致才算结论成立。
- 类型自洽：按 pdb 原型读出的结构体，其字段偏移要能被反汇编里的 `[reg+0x??]` 访问全部解释。

---

## 进阶方向

- 解析 TPI 类型流，把 `LF_STRUCTURE`/`LF_MEMBER` 记录还原成完整结构体与联合体布局。
- 用 DBI 的 Section Contributions 做精确到 `obj` 的函数归属，处理 LTCG 后的符号空洞。
- 手写 MSF 页表遍历，绕过工具对损坏或不完整 pdb 的拒读。
- 研究 `/DEBUG:FASTLINK` 与 `/Z7` 的调试信息存放差异，判断哪些符号可以跨机器恢复。
- 对比 GNU ld 与 LLD 的 `-Map` 差异，写兼容两种格式的解析器。
- 把符号服务器命名规则用于批量校验样本与 pdb 的配对关系。
- 用 COFF 的 `.debug$S`/`.debug$T` 段在无 pdb 时恢复部分类型与函数信息，处理 MinGW 的调试段残留。

---

## 参考来源

- Microsoft PE and COFF Specification（节表、调试目录与 CodeView 记录字段定义）
- Microsoft Learn 链接器选项文档：`/MAP`、`/MAPINFO`、`/DEBUG`、`/DEBUG:FASTLINK`
- LLVM 项目的 PDB 格式文档与 llvm-pdbutil 手册（MSF、TPI、DBI 结构说明）
- GNU ld 官方手册：Linker Scripts、`-Map`、`--gc-sections`、`PROVIDE` 语义
- Itanium C++ ABI 的 Name Mangling 章节（`_Z` 前缀与嵌套名编码）
- 《程序员的自我修养：链接、装载与库》（符号、重定位与段布局的工程视角）
