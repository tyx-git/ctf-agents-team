---
title: "CTF Reverse - 内存 Dump 修复：PE 重建与 IAT 还原"
categories: ["reverse"]
topics: ["内存 dump", "PE 重建", "IAT 还原", "重打包"]
signals: ["文件以 4d 5a 开头但 0x3c 处 e_lfanew 指向的偏移没有 50 45 00 00", "pefile 报 Unable to read the import directory", "IAT 项是 0x7FF 或 0x77 开头的模块绝对地址", "SizeOfImage 与文件实际长度差一个 SizeOfHeaders", "OEP 首字节为 60（pushad）"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 内存 Dump 修复：PE 重建与 IAT 还原

> **适用版本**：PE32/PE32+（Windows XP–11 进程镜像）、Scylla 0.9.8、PE-bear 0.6.x、CFF Explorer VIII、LordPE Deluxe、pefile 2023.x、patchelf 0.18、gdb 13+
> **最后更新**：2026-12-10
> **覆盖**：从进程或整页内存镜像出发，补齐 PE 文件头与段对齐、定位 OEP、重建 IAT 并重打包验证，同时给出 ELF core 的同类修复路径
> **参考**：Microsoft PE Format 规范、Scylla 与 PE-bear 文档、pefile 文档、Linux 内核 coredump 文档、Practical Malware Analysis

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

**信号一：文件不是完整可执行文件**：题目附件是 `.dmp`、`.bin` 或 `memdump`，`file` 只报 `data` 或 `DOS executable (COM)`。镜下前两字节是 `4d 5a`（`MZ`），但 `0x3c` 处的 dword 指向的偏移读不到 `50 45 00 00`（`PE\0\0`），说明文件头缺失或 `e_lfanew` 被改写，镜像多半从 `ImageBase` 或 `ImageBase+0x1000` 开始。

**信号二：段布局按内存对齐展开**：内存镜像里节与节之间按 `SectionAlignment`（常见 `0x1000`）铺开，节表里的 `PointerToRawData` 却仍按 `FileAlignment`（常见 `0x200`）记录，PE-bear 打开会看到节数据"错位"、`SizeOfImage` 比文件长度大出一个 `SizeOfHeaders`。这正是整页 dump 与磁盘文件的根本差别。

**信号三：入口点形迹可疑**：`AddressOfEntryPoint` 落在最后一个节、落在未映射区域，或 OEP 首字节是 `60`（`pushad`）后紧跟解码循环、末尾 `popad` 加 `jmp`，都是壳的典型骨架。此时静态反编译看到的是壳代码，不是题目逻辑。

**信号四：导入表是一堆绝对地址**：IAT 里全是 `0x7FF...` 或 `0x77...` 开头的模块内绝对地址，而不是指向 `IMAGE_IMPORT_DESCRIPTOR` 的 RVA 链；`pefile` 直接抛 `Unable to read the import directory`。这说明 dump 保留了运行时已填好的指针，但导入目录本身没被同步修复。

```bash
file dump.bin
xxd -l 0x40 dump.bin
python3 -c "import struct;d=open('dump.bin','rb').read();e=struct.unpack_from('<I',d,0x3c)[0];print(hex(len(d)),hex(e),d[e:e+4])"
python3 -c "import pefile;pe=pefile.PE('dump.bin');print(hex(pe.OPTIONAL_HEADER.ImageBase),hex(pe.OPTIONAL_HEADER.SizeOfImage))"
rabin2 -I -S -zz dump.bin | head -40
readelf -l core.1234 | head -30
```

## 核心知识点

### 1. 内存镜像与磁盘文件的差异

- 磁盘文件按 `FileAlignment` 存放节，内存里按 `SectionAlignment` 展开，两者只在节内满足 `FOA = PointerToRawData + (RVA - VirtualAddress)`。
- `SizeOfImage` = 最后一个节 `VirtualAddress + Misc_VirtualSize` 向上按 `SectionAlignment` 对齐，它等于内存镜像的最小应有长度；`SizeOfHeaders` 通常是 `0x400`，是头部在内存中占掉的那一页。
- 从 `ImageBase` 起 dump 的镜像，文件偏移 0 就是 `ImageBase`；从 `ImageBase+0x1000` 起 dump 的，前面要垫 `0x1000` 字节再补头。
- 判据：`len(dump)` 与 `SizeOfImage` 同量级、`e_lfanew` 处能读到 `PE\0\0`、每节 `VirtualAddress` 递增且间隔为 `0x1000` 的整数倍；任一不满足就先补头，`CheckSum` 可置 0，但 `Machine`、`Magic`、`NumberOfSections`、`SizeOfHeaders` 必须自洽。

```python
import struct
d = bytearray(open('dump.bin','rb').read())
d[0x3c:0x40] = struct.pack('<I', 0x80)      # e_lfanew -> 0x80
d[0x80:0x84] = b'PE\x00\x00'
d[0x84:0x86] = struct.pack('<H', 0x8664)    # Machine: AMD64
d[0x86:0x88] = struct.pack('<H', 6)         # NumberOfSections
d[0x94:0x96] = struct.pack('<H', 0xF0)      # SizeOfOptionalHeader
d[0x98:0x9A] = struct.pack('<H', 0x20B)     # Magic: PE32+
d[0xA8:0xAC] = struct.pack('<I', oep)       # AddressOfEntryPoint
open('stage.bin','wb').write(bytes(d))
```

### 2. 修复流程与工具分工

- 先分流：整页镜像（长度约等于 `SizeOfImage`，含头部）走"补头 + 改对齐"；只有一段代码的镜像走"贴回原 PE 的 RVA"。
- `PE-bear` 与 `CFF Explorer` 负责手工改头：节表、`SectionAlignment`、`SizeOfImage`、`AddressOfEntryPoint`、数据目录数组都在图形界面里直接可写，改完立刻回显节布局。
- `LordPE` 的节表编辑器与目录编辑器适合批量改对齐值，`ImpREC` 是老而稳的 IAT 重建器，流程固定为 `AutoSearch` → `Get Imports` → `Fix Dump`。
- `Scylla` 用于运行时重建：`IAT Autosearch` 找候选区间，`Get Imports` 反查模块导出，`Show Invalid` 逐条修，最后 `Dump` 落盘。
- 顺序不可颠倒：先补头改对齐，再定 OEP，再重建 IAT，最后才 `Fix Dump` 把新导入表写回文件；导入表没建好就写回，等于把错误 RVA 固化进镜像。
- 脚本化用 `pefile` 批量读写 `OPTIONAL_HEADER` 与 `sections[i]` 字段，`pe.write()` 会按当前头部重算并回填，比手改十六进制可靠。
- `pe.write()` 按 `FileAlignment` 重新打包节数据，若输入本来就是内存展开形态，写回前必须先把每节压缩到 `SizeOfRawData`，否则文件体积会翻几倍、节偏移全崩。
- 32 位与 64 位工具不可混用：`Scylla` 分 x86 与 x64 两版，dump 64 位进程必须用 x64 版，否则模块列表读出来是空的，`Get Imports` 自然一条也解不出。

### 3. IAT 还原

- 壳的标准套路是 `push offset "VirtualAlloc"` 加 `call GetProcAddress`，把返回值写进自建表，之后所有 API 调用走 `call dword ptr [表项]`。
- thunk 形态认两条指令：`FF 15` 是 `call dword ptr [addr]`，`FF 25` 是 `jmp dword ptr [addr]`；操作数 `addr` 就是 IAT 项地址，项内容是该 API 在目标模块中的绝对地址。
- `IMAGE_IMPORT_DESCRIPTOR` 共 20 字节，关键字段是 `OriginalFirstThunk`（INT，名字表）、`FirstThunk`（IAT）、`Name`（DLL 名 RVA）；INT 被抹时可用 IAT 里的地址反查所属模块导出表。
- `Bound Import` 目录记录绑定时间戳与模块名，壳常整段清零；重建时把该目录 RVA 与大小置 0，让加载器重新解析即可，不影响运行。
- `api-ms-win-*` 是 API Set 转发桩，Scylla 可能把导入识别成 `api-ms-win-core-*`，需要回落到 `KernelBase.dll` 或 `kernel32.dll` 里查真实实现名。
- `IAT autosearch` 的原理是扫描代码段中 `FF 15`/`FF 25` 的操作数，把落在同一地址区间、且项值指向已加载模块的地址聚类成 IAT；`trace` 则是在这些 thunk 上逐条单步，记录实际跳转目标再反查导出。

```python
import pefile
pe = pefile.PE('fixed.exe')
for e in pe.DIRECTORY_ENTRY_IMPORT:
    print(e.dll.decode())
    for i in e.imports:
        print('  ', hex(i.address), i.name)
```

### 4. 反 dump 对抗

- `SizeOfImage` 篡改：把值改小，dump 工具按它截断，拿到的是残镜像；对策是遍历 `VirtualQuery` 的 `MEM_COMMIT` 区域自己拼，或直接从 `ImageBase` 到最高 `BaseAddress+RegionSize` 整块取。
- 段头擦除：`NumberOfSections` 置 0、节表全 0，PE 解析器直接罢工；对策是从 `SizeOfImage` 与内存页边界反推节边界，必要时用原样本的节表做模板。
- OEP 重定位：开启 ASLR 后真实基址不等于 `ImageBase`，IAT 里存的绝对地址要整体减去 `真实基址 - ImageBase` 才能对上静态视图；Scylla 的 `ImageBase` 字段必须填 dump 时刻的真实基址。
- `TLS` 回调与 `VEH` 反调试：`IMAGE_DIRECTORY_ENTRY_TLS` 的回调在入口之前执行，可在其中改写 IAT 或清节表；先在回调下断，看清它碰过哪些页再决定修法。
- 页属性 `PAGE_NOACCESS` 或 `PAGE_GUARD`：dump 时读到的是零页；用 `VirtualProtect` 临时改成 `PAGE_READWRITE` 再读，x64dbg 的 `Memory Map` 里也能逐页改权限。
- 可写可执行节：壳常把解压后的代码写进 `PAGE_EXECUTE_READWRITE` 页，dump 后要按页属性重建节的 `Characteristics`（`CODE|EXECUTE|READ`），否则补丁与反编译都认不出这是代码。
- 头部自校验：部分样本在 TLS 回调里比对 `SizeOfImage` 与节表哈希，改了头就跑飞；先定位校验函数并确认它比较的是哪几个字段，再决定改哪里。

### 5. ELF 侧：core 文件修复

- `core` 本身就是 ELF，`PT_LOAD` 段描述每个映射区，`p_vaddr` 是当时的虚拟地址（含 ASLR 基址），`p_offset` 是它在 core 内的偏移，两者不存在简单的线性关系。
- `NT_PRSTATUS` 存崩溃瞬间的寄存器（`rip`、`rsp`），`NT_FILE` 记录映射的文件名与文件内偏移，用它可以把 core 段对回原 ELF 的节，是重建的第一手依据。
- `/proc/pid/maps` 里每段按页 `0x1000` 对齐，`[heap]`、`[stack]` 与匿名映射没有文件后端，dump 出来后要单独拼接，不能按文件偏移硬贴。
- `gcore` 产物常缺 `.interp` 内容（`PT_INTERP` 指向的解释器路径不在 core 里），静态视图看到解释器段却读不出字符串；用 `patchelf --set-interpreter` 补上真实路径再跑。
- `RELRO` 段重建：`PT_GNU_RELRO` 覆盖的页在运行时已被 `mprotect` 成只读，GOT 是重定位后的值；重打包时要么保留 `BIND_NOW` 语义，要么按 `.rela.plt` 把 GOT 还原成初始值。

```bash
gdb -q ./bin -c core.1234 -ex 'info registers rip rsp' -ex 'bt' -ex quit
readelf -l core.1234 | sed -n '1,40p'
patchelf --set-interpreter /lib64/ld-linux-x86-64.so.2 ./bin_fixed
gdb -q ./bin_fixed core.1234 -ex 'x/s $rsp' -ex quit
```

### 6. 常见题型

- 能跑型：给定整页 dump，补头、修对齐、重建 IAT 后直接执行，程序自己打印 flag，验证标准是退出码为 0 且输出可读。
- 静态型：只给代码段 dump，要求把 `.text` 按 RVA 贴回原 PE 对应位置，再逆算法；关键是确认 `VirtualAddress` 与取出区间的起址对齐。
- OEP 定位型：`pushad` 之后单步到 `popad`，紧随的 `jmp`/`call` 目标即 OEP；ESP 定律也适用——`pushad` 压栈的 `ESP` 处保存着 OEP 附近的返回地址。
- 区段重命名型：脱壳后节名残留 `.UPX0`、`.aspack` 之类，评分点在于按内容重建节表并把 `Characteristics` 改回 `CODE|EXECUTE|READ`。
- 元数据型：`.NET` dump 里 `MethodDef` 表项被清、`#~` 流头异常，需要从 `#US`、`#Blob` 流或 `dnSpy` 的 `Edit Method` 反推 IL。
- ELF 型：core 补好 `.interp` 与依赖后 `gdb ./bin core` 能恢复完整调用栈，flag 往往就躺在栈上的明文字符串里。

## 攻击链与解题流程

### Step 1：判定镜像类型与加载基址

**目的**：确定这份镜像从哪里开始、真实 `ImageBase` 是多少、缺了多少头部字节。

**命令**：`python3 -c "import pefile;pe=pefile.PE('dump.bin');print(hex(pe.OPTIONAL_HEADER.ImageBase),hex(pe.OPTIONAL_HEADER.SizeOfImage))"`，再比对 `len(dump)`。

**失败分支**：若 `e_lfanew` 处无 `PE\0\0`，改用 `strings -a -t x dump.bin | grep -m3 'This program cannot'`，按该字符串的 RVA 反推头部起点。

### Step 2：补文件头并修正段对齐

**目的**：让解析器能打开镜像，节表指向的位置与内存布局一致。

**命令**：`PE-bear` 里改 `SectionAlignment=0x1000`、`FileAlignment=0x200`，逐节把 `PointerToRawData` 重算为 `VirtualAddress - 首节VirtualAddress`。

**失败分支**：改完仍报节越界，说明 `SizeOfImage` 大于实际长度，先按 `SizeOfImage` 用零填充补齐尾部，再重算节表。

### Step 3：定位 OEP 并修正入口

**目的**：把 `AddressOfEntryPoint` 从壳代码指向真实用户入口，静态视图才会落到题目逻辑上。

**命令**：x64dbg 载入后在 `pushad` 处下断，单步到 `popad`，记录下一条 `jmp`/`call` 目标地址，减去真实基址得到 RVA 写回头部。

**失败分支**：单步跨进未映射页，说明壳用了 `VirtualProtect` 动态换页，改在 `VirtualAlloc` 上断，记录新页范围后再跟。

### Step 4：重建 IAT

**目的**：把运行时绝对地址还原成"模块名 + 函数名"的规范导入表，让静态工具显示 API 语义。

**命令**：`Scylla` 中 `IAT Autosearch` → `Get Imports` → `Show Invalid` 逐条修正 → `Fix Dump`；命令行侧用 `pefile` 遍历 `DIRECTORY_ENTRY_IMPORT` 核对条数。

**失败分支**：`Get Imports` 只解出个位数条目，通常是 `ImageBase` 填错或 IAT 被加密，先按差值修正基址，再对疑似项做 `xor` 试探。

### Step 5：重打包并验证

**目的**：确认修出来的镜像既能被工具解析，也能真实执行到 flag 分支。

**命令**：`python3 -c "import pefile;pe=pefile.PE('fixed.exe');print(len(pe.sections),hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))"`，再 `wine fixed.exe` 或原机运行。

**失败分支**：能解析但一运行就崩，先查 `DllCharacteristics` 与重定位目录，再确认 OEP 处是否还有未还原的 `call [iat]`。

## 常见变体与绕过

- **只 dump 代码段**：附件只有 `.text` 内容，需按 `VirtualAddress` 贴回原 PE 模板，缺失的节用零填充，否则 RVA 全错。
- **节表被整体擦除**：`NumberOfSections=0` 且节表全零，解析器直接放弃；从 `SizeOfImage` 与页边界反推，或用同编译器样本的节表做骨架。
- **`SizeOfImage` 被改小**：dump 工具按错误长度截断，尾部节丢失；改为按 `VirtualQuery` 遍历 `MEM_COMMIT` 自行拼接。
- **IAT 指针被异或**：`call [addr]` 的项值形如 `0x12345678`，与真实模块地址差一个固定常量；取两个已知 API 求差值即可还原密钥。
- **`Bound Import` 全清零**：导入目录可见但绑定信息缺失，加载器仍能解析；把该目录 RVA 与大小置 0 后重打包即可。
- **OEP 藏在 TLS 回调**：入口之前已完成解密并在回调里跳转，需在 `IMAGE_DIRECTORY_ENTRY_TLS` 的 `AddressOfCallBacks` 数组上下断。
- **`.NET` 元数据被清**：`MethodDef` 表项归零、`#~` 流头异常，用 `dnSpy` 的 `Edit Method` 或 `ILSpy` 的 raw metadata 视图反推。
- **ELF core 缺解释器**：`PT_INTERP` 存在但内容为空，`patchelf --set-interpreter` 补路径，再按 `NT_FILE` 修依赖。

## 工具与脚本模板

**Scylla（运行时 IAT 重建）**

    Attach 目标进程 -> IAT Autosearch -> Get Imports
    Show Invalid 逐条修（橙色项优先）-> Trace 补漏 -> Dump
    OEP 填真实入口 RVA，ImageBase 填 dump 时刻基址
    Fix Dump 时选原始 dump 文件，输出为 *_dump_SCY.exe

**ImpREC（老流程，稳定）**

    Select Process -> AutoSearch -> Get Imports
    Show Invalid / Delete Thunk 逐条清理
    Fix Dump 指向 dump 文件，重建后立刻用 PE-bear 复核

**PE-bear / CFF Explorer（手工改头）**

    PE-bear: Section Hdr 页改 VirtualAddress / SizeOfRawData / PointerToRawData
    PE-bear: Optional Hdr 页改 SizeOfImage / SizeOfHeaders / AddressOfEntryPoint
    CFF Explorer: NT Headers -> Optional Header -> Data Directories 改导入表 RVA
    改完 File -> Save，重开确认节布局无重叠

**LordPE（批量改对齐）**

    Sections 窗口改 SectionAlignment 字段与节的 VirtualSize
    Directories 窗口改 Import Table 的 RVA / Size
    保存后必须重开校验，LordPE 不自动重算 SizeOfImage

**pefile 脚本骨架**

    import pefile
    pe = pefile.PE('dump.bin', fast_load=True)
    oh = pe.OPTIONAL_HEADER
    print(hex(oh.ImageBase), hex(oh.SizeOfImage), hex(oh.SectionAlignment))
    oh.SectionAlignment, oh.FileAlignment = 0x1000, 0x200
    for s in pe.sections:
        print(s.Name.rstrip(b'\x00'), hex(s.VirtualAddress), hex(s.PointerToRawData))
    pe.write(filename='fixed.exe')

**x64dbg + Scylla 插件**

    Plugins -> Scylla -> IAT Autosearch / Get Imports
    在 call [iat] 处设硬件断点，命中后记目标地址
    插件内 Dump 后直接 Fix Dump，避免两次文件不一致

**patchelf / gcore（ELF 侧）**

    gcore -o core.1234 <pid>
    gdb -q ./bin -c core.1234 -ex 'info proc mappings' -ex quit
    patchelf --set-interpreter /lib64/ld-linux-x86-64.so.2 ./bin_fixed
    patchelf --set-rpath '$ORIGIN/libs' ./bin_fixed
    gdb -q ./bin_fixed core.1234 -ex 'bt' -ex 'x/8gx $rsp'

**gdb dump memory（按区间取内存）**

    gdb -q -p <pid> -ex 'dump memory seg.bin 0x400000 0x500000' -ex detach
    readelf -l core | grep LOAD    # 对照 core 的 p_vaddr 与 p_offset

**重打包后自检**

    file fixed.exe && rabin2 -I fixed.exe | head -20
    python3 -c "import pefile;pe=pefile.PE('fixed.exe');print(len(pe.sections),hex(pe.OPTIONAL_HEADER.ImageBase))"
    wine fixed.exe > out.txt 2>&1; echo $?    # 退出码正常说明 OEP 与 IAT 都对上了

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `pefile` 读到 `SizeOfImage=0` | 头部被壳清零，未补 `IMAGE_OPTIONAL_HEADER` | 按最后节 `VirtualAddress+VirtualSize` 对齐 `0x1000` 回填 |
| 补头后节数据整体偏移 `0x200` | `PointerToRawData` 沿用了内存对齐值 | 按 `VirtualAddress - 首节基址` 重算，不用原值 |
| IAT 修完程序仍崩在 `call [iat]` | 只修了 IAT 未修 INT，或基址填的是 `ImageBase` | 同时校验 `OriginalFirstThunk`，基址用真实加载地址 |
| `Get Imports` 解出大量 `api-ms-win-*` | API Set 转发桩被当成真实模块 | 回到 `KernelBase.dll` 查真实实现名，必要时手填 |
| dump 里有整页零数据 | 该页 `PAGE_NOACCESS` 或未提交 | `VirtualProtect` 改读写后重 dump，跳过纯零页 |
| core 能打开但 `bt` 全是问号 | 缺 `.interp` 或 `NT_FILE` 映射对不上 | `patchelf` 补解释器，按 `p_vaddr` 校正映射 |

## 进阶方向

- 用 `unicorn` 或 `qiling` 直接在 dump 上模拟执行壳的引导段，让 IAT 在模拟环境里自然填充，省去手工 trace。
- 把 `Scylla` 的 trace 结果导出后用脚本批量反查 `GetProcAddress` 参数，自动生成导入表草案。
- 重建 `.reloc` 重定位目录，使修好的镜像在开启 ASLR 的机器上也能正常加载。
- 用 `LIEF` 做二进制级重建：改头、加节、重写导入表都在同一套 API 里完成，便于批量处理多份 dump。
- 研究 `NT_FILE` 与 `p_vaddr` 的映射关系，写一个把 core 段自动贴回原 ELF 的工具，覆盖 `gcore` 缺段的情况。

## 参考来源

- Microsoft PE Format 规范（PE/COFF 官方文档，节对齐与数据目录定义）
- Scylla 项目文档与源码（IAT Autosearch、trace、Fix Dump 的实现说明）
- PE-bear 与 CFF Explorer 官方功能说明（节表与可选头编辑）
- pefile 库文档（`OPTIONAL_HEADER`、`sections`、`DIRECTORY_ENTRY_IMPORT` 的用法）
- Linux 内核文档中 coredump 与 `elf_prstatus`、`NT_FILE` 的描述，以及 gdb 手册的 `gcore` 章节
- 《Practical Malware Analysis》脱壳与 IAT 重建章节
