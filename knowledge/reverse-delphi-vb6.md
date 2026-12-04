---
title: Delphi / VB6 老式 Windows 程序逆向
categories: ["reverse"]
topics:
  - Delphi VMT 与 RTTI 元数据结构
  - DFM 窗体资源（TPF0）解析
  - Delphi 短字符串与注册校验爆破
  - VB6 MSVBVM60 运行库与 P-code
signals:
  - "tpf0"
  - "msvbvm60"
  - "__vbastrcmp"
  - "vmtclassname"
  - "p-code"
  - "delphi"
load_when: 目标为 Delphi / C++Builder / VB6 编译的老式 Windows PE，或想从 VMT/RTTI/DFM 恢复符号与校验逻辑时加载
---

# Delphi / VB6 老式 Windows 程序逆向

> **适用版本**: Delphi 2–12 Athens / C++Builder / FPC 3.2.x / VB6 (MSVBVM60.DLL 6.0.x)
> **最后更新**: 2026-12-04
> **覆盖**: Delphi VMT 头布局与 tkClass RTTI、DFM(TPF0) 二进制窗体流、短字符串与注册校验爆破、VB6 native/P-code 运行库调用约定、IDR/VB Decompiler/DIE/Ghidra 工具链
> **参考**: undelphi vmt/rtti 文档、TPF0 二进制格式规范、VB Decompiler 官方 VB6 逆向指南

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

### 第一信号

- 字符串 `Borland Delphi` / `Embarcadero Delphi for Win32` / `FPC 3.2.2` / `DVCLAL` / `PACKAGEINFO`：Delphi / FPC 编译。
- 导入表出现 `MSVBVM60.DLL`，或区段名 `.text` 中大量 `__vba*` / `rtc*` 符号：VB6 原生编译。
- 二进制里搜 `TPF0`（`FF 54 50 46 30`）：DFM 窗体资源，里面直接写着控件名、属性、事件绑定，甚至内嵌图片/脚本。
- VB6 P-code 程序几乎不引用 Win32 API，`MSVBVM60` 导入极多但代码段调用稀疏；native 程序则有正常 API 分布。
- 区段特征：Delphi 常见 `.text/.data/.bss/.idata/.rsrc`，且 `.data` 里有大片可读 ASCII（VMT 类名表）。

### 5 分钟命令清单

```bash
# 1) 编译器指纹
strings -a -n 6 target.exe | grep -iE 'delphi|borland|embarcadero|fpc|msvbvm60|dvclal' | sort -u | head
# 2) 区段表
python3 -c "import pefile;pe=pefile.PE('target.exe');[print(s.Name,s.VirtualAddress,s.Misc_VirtualSize) for s in pe.sections]"
# 3) VMT 类名（Delphi）
python3 scripts/delphi_vmt.py target.exe | head -40
# 4) DFM 窗体
grep -aob 'TPF0' target.exe | head
# 5) 校验相关字符串
strings -a -n 5 target.exe | grep -iE 'regist|serial|licen|key|passw|invalid|congrat' | head -20
```

### 现象 → 推断

| 现象 | 推断 |
| --- | --- |
| `strings` 输出大量可读、成组的英文单词但无空格 | Delphi VMT 类名 + published 属性名表，可用作符号恢复 |
| 有 `TPF0` 但 `strings` 看不到窗体文本 | 二进制 DFM（非文本 DFM），需按 TPF0 流解析 |
| 导入表只有 `MSVBVM60.DLL` 与 `KERNEL32`，`GetProcAddress` 也不多 | VB6 P-code，需按 MSVBVM60 调用表反查语义 |
| 代码段里有大量 `__vbaStrCmp` / `__vbaVarTstEq` 调用 | VB6 native，字符串比较即校验点，直接断点 |
| 字符串前缀出现「长度字节 + 内容」而非 NUL 结尾 | Delphi 短字符串（`ShortString`），IDA 常识别失败 |
| 反编译出现 `TForm1.FormCreate` 之类符号但无 PDB | Delphi RTTI 被工具自动恢复，说明 IDR 已建库 |

## 核心知识点

### Delphi VMT 头布局

每个 Delphi 类在初始化数据段有一个 VMT，Delphi / C++Builder 的顺序（指针宽度为单位）：

```
+0*ptr  vmtSelfPtr       → 指向 VMT 基址 + N*ptr（N 为头槽数，通常 11..30 之间）
+1*ptr  vmtIntfTable
+2*ptr  vmtAutoTable
+3*ptr  vmtInitTable
+4*ptr  vmtTypeInfo      → PTypeInfo
+5*ptr  vmtFieldTable
+6*ptr  vmtMethodTable
+7*ptr  vmtDynamicTable
+8*ptr  vmtClassName     → 短字符串（长度前缀 + ASCII）
+9*ptr  vmtInstanceSize
+10*ptr vmtParent        → 父类 VMT 基址，TObject 为 0
+N*ptr  ← 虚方法指针数组起点
```

FPC 顺序不同：`vmtInstanceSize, vmtInstanceSize2(取负), vmtParent, vmtClassName, vmtDynamicTable, vmtMethodTable, vmtFieldTable, vmtTypeInfo, vmtInitTable, vmtAutoTable, vmtIntfTable, vmtMsgStrPtr`。**误用 Delphi 顺序去读 FPC 二进制会得到一堆垃圾指针**——判型时先试 Delphi 的 self-ptr 形状检查（`vmtSelfPtr` 指向 `base + N*ptr`），失败再按 FPC 规则验。

### tkClass RTTI 与 published 字段表

`vmtTypeInfo` 指向 `PTypeInfo`：

```
PTypeInfo:
  +0  Kind: u8            // tkClass = 7（Delphi）；FPC 重排后 tkClass = 15
  +1  NameLen: u8
  +2  Name[NameLen]       // 类型名，通常与类名一致
TypeData 起点 = +2+NameLen:
  +0*ptr        ClassType: pointer    // 指回 VMT 基址
  +1*ptr        ParentInfo: PPTypeInfo
  +2*ptr        PropCount: i16
  +2*ptr+2      UnitName: ShortString
  随后          TPropData（自身 u16 PropCount + TPropInfo 数组）
```

Delphi 的 `TTypeKind` 枚举顺序：`tkUnknown, tkInteger, tkChar, tkEnumeration, tkFloat, tkString, tkSet, tkClass(7), tkMethod, ...`；FPC 插入了 `tkSString/tkLString/tkAString/tkWString/tkVariant/tkArray/tkRecord/tkInterface` 之后 `tkClass` 变成 **15**。这个数字差异是判断「Delphi 还是 FPC 编译」最省事的办法。

> 需实测：不同 Delphi 版本的 `+2*ptr` 之后仍可能有扩展 RTTI 段（Delphi 2010 起的 `{$RTTI EXPLICIT}`），字段偏移以 undelphi 源码与 IDR 解析结果交叉验证为准。

### DFM（TPF0）二进制窗体流

```
[$FF] "TPF0"                 // 标准变体是 FF + TPF0；也有裸 TPF0
RootObject                  // 只有一棵根对象，之后流结束
```

对象结构：

```
[ClassNameLenByte]  // 高 4 位是对象种类标记（$10=inherited, $20=inline），低 4 位是类名长度
[ClassName]         // ANSI
[NameLen][Name]     // 短字符串
[Property]*  [00]   // 属性列表以长度 0 结尾
[ChildObject]* [00] // 子对象递归，同样以 0 结尾
```

属性值以 1 字节类型标签开头，共 22 种：`$02 vaInt8, $03 vaInt16, $04 vaInt32, $05 vaExtended(10 字节 80 位), $06 vaString, $07 vaIdent, $08 vaFalse, $09 vaTrue, $0A vaBinary(4 字节长度+数据), $0B vaSet, $0C vaLString, $0E vaCollection, $13 vaWString, $14 vaInt64, $15 vaUTF8String, $16 vaUString`。`vaExtended` **恒为 10 字节**，即使在 Win64 上 `Extended = Double`，格式仍写 10 字节——按 8 字节读会让后续全部错位。

### Delphi 短字符串与校验点

`ShortString` = `[len:u8][data]`（上限 255），而 `AnsiString` 是 `[refcount:i32][len:i32][data][00]`、`WideString` 是 `[len:i32][UTF-16LE][0000]`。IDA 常把短字符串当垃圾，所以 `strings` 抓不到注册码常量时要手动按长度前缀切。典型校验是 `if Edit1.Text = 'XXXX-XXXX' then ShowMessage('OK')`，编译后为 `CompareStr`/`LStrCmp` 或内联逐字节比较——比较前那次 `lea eax, [ebp-xx]` 就是注册码明文，`jz/jnz` 即爆破点。

### VB6 运行库与 P-code

VB6 的两条编译路径：

- **native**：直接生成 x86，导入表里出现大量 `__vba*` 与 `rtc*`（`__vbaStrCmp`、`__vbaStrComp`、`__vbaVarTstEq`、`__vbaVarCopy`、`__vbaFreeVar`、`rtcMsgBox`、`rtcTrimBstr`）。字符串比较函数即校验点。
- **P-code**：生成伪代码字节流，由 `MSVBVM60.DLL` 的 `ProcCallEngine` 解释执行。反汇编看到的调用几乎全是运行库，需要 P-code 反编译器（VB Decompiler）才能读逻辑。

VB6 布尔约定：`False = 00h`、`True = 0FFh`（不是 1）。常见浮点比较形态：

```asm
FCOMP REAL8 PTR [004010D8]
FSTSW AX
TEST AH, 40        ; C3 位 = 相等
```

爆破手法：`JE (74h)` → `JMP (EBh)` 强跳；`JNZ (7520)` → `9090` NOP。定位方法是在 `__vbaStrCopy`/`__vbaStrCmp` 下断，观察 `EDX` 指向的 BSTR——BSTR 长度前缀在 `[EDX-4]`。

## 攻击链与解题流程

### Step 1 判型：Delphi 还是 VB6

```bash
for s in 'Borland Delphi' Embarcadero 'FPC ' MSVBVM60 TPF0 DVCLAL; do
  printf '%-16s %s\n' "$s" "$(grep -aob "$s" target.exe | head -1)"
done
```

命中任意一个即可分流：`MSVBVM60` 走 VB6 分支，其余走 Delphi/FPC 分支。

### Step 2 恢复符号，定位校验点

```bash
python3 scripts/delphi_vmt.py target.exe --min-len 4 > vmt.txt   # 类名与虚方法表
python3 scripts/tpf0dump.py target.exe > forms.txt              # 窗体对象树
grep -nE 'object |OnClick|OnCreate|Caption|Text =' forms.txt | head -40
objdump -d target.exe | grep -nE 'call.*(CompareStr|LStrCmp)' | head        # Delphi 比较点
objdump -d target.exe | grep -nE 'call.*(__vbaStrCmp|__vbaVarTstEq)' | head # VB6 比较点
```

拿到类名后，在 IDA/Ghidra 里给 `.data` 的指针处批量加注释，虚方法调用 `call [eax+offset]` 就能对上具体方法。事件绑定（`OnClick = Button1Click`）直接给出「点哪个按钮触发校验」，比盲扫字符串快一个数量级。

### Step 3 爆破或求逆，再验证

若校验是可逆的算术（异或、累加、查表），优先求逆而不是爆破——flag 往往就是逆出来的明文。爆破则在比较返回后强制标志位（x64dbg：`bp 0x00401A2F` → `set zf = 1`），最后二选一验证：

```bash
cp target.exe target.patched.exe && ./target.patched.exe     # 补丁版是否走成功分支
python3 -c "print(len(c), set(c))"                           # 逆出明文的长度与字符集是否合理
```

## 常见变体与绕过

- **VMT 被手改**：少数加壳/混淆器重排 VMT 头，此时按 `vmtClassName` 的短字符串形状（长度 ≤ 63、全可打印）反查，而不是死认偏移。
- **文本 DFM**：`object Form1: TForm1` 形式，直接当源码读，无需解析 TPF0。
- **控制台程序无 DFM**：Delphi 控制台程序只保留 RTTI，`--min-len` 调大再扫 VMT，或用 IDR 的 knowledge base 恢复。
- **VB6 加壳后 P-code 被压缩**：先脱壳（`UPX -d` 或内存 dump），否则 `ProcCallEngine` 的 handler 表全乱。
- **Delphi 2009+ 的 UnicodeString**：`string = UnicodeString`，长度前缀 4 字节 + UTF-16；按 ANSI 读会看到字符间夹 `00`。
- **反爆破陷阱**：`ShowMessage('OK')` 分支里再二次校验，或把正确性写进全局变量后续使用；只改跳转不改返回值会「显示成功但仍失败」。

## 工具与脚本模板

### Delphi VMT 扫描（Python）

```python
#!/usr/bin/env python3
# 扫 PE 已初始化数据段，按 vmtSelfPtr 形状检查找 VMT 并打印类名
import sys, struct, pefile

pe = pefile.PE(sys.argv[1], fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
d = open(sys.argv[1], 'rb').read()
ptr = 8 if pe.FILE_HEADER.Machine == 0x8664 else 4
fmt = '<Q' if ptr == 8 else '<I'
rp = lambda off: struct.unpack_from(fmt, d, off)[0]

for sec in pe.sections:
    if not sec.Characteristics & 0x40000000:        # 只看可读已初始化数据
        continue
    for off in range(sec.PointerToRawData, sec.PointerToRawData + sec.SizeOfRawData - 11 * ptr, ptr):
        va = ib + sec.VirtualAddress + (off - sec.PointerToRawData)
        sp = rp(off)
        for n in range(5, 31):                      # vmtSelfPtr == base + N*ptr
            if sp != va + n * ptr:
                continue
            try:
                no = pe.get_offset_from_rva(rp(off + 8 * ptr) - ib)
            except Exception:
                break
            ln = d[no]
            s = d[no + 1:no + 1 + ln]
            if 2 <= ln <= 63 and all(32 <= c < 127 for c in s):
                print(f'{va:#010x} N={n} {s.decode()}')
            break
```

### TPF0 递归解析（Python）

```python
import sys, struct
NUM = {0x02: 1, 0x03: 2, 0x04: 4, 0x05: 10, 0x0F: 4, 0x10: 8, 0x11: 8, 0x12: 8, 0x14: 8}

def skip(b, p):
    t = b[p]; p += 1
    if t == 0x01:                                # vaList
        while b[p]: p = skip(b, p)
        return p + 1
    if t in (0x06, 0x07): return p + 1 + b[p]    # 短字符串类值
    if t == 0x0B:                                # vaSet：短字符串 + 00
        while b[p]: p += 1 + b[p]
        return p + 1
    if t in (0x08, 0x09, 0x0D): return p         # 无载荷
    if t in (0x0A, 0x0C, 0x15):                  # i32 字节数 + 数据
        return p + 4 + struct.unpack_from('<i', b, p)[0]
    if t in (0x13, 0x16):                        # i32 字符数 ×2
        return p + 4 + 2 * struct.unpack_from('<i', b, p)[0]
    if t == 0x0E:                                # vaCollection
        while b[p]:
            p = skip(b, p)                       # item index
            while b[p]: p += 1 + b[p]; p = skip(b, p)
            p += 1
        return p + 1
    return p + NUM[t]

def obj(b, p):
    tag = b[p]; p += 1
    if not tag: return p, None
    ln = tag & 0x0F
    cls = b[p:p + ln].decode('latin1'); p += ln
    nl = b[p]; name = b[p + 1:p + 1 + nl].decode('latin1'); p += 1 + nl
    props = []
    while b[p]:                                  # 属性区
        pl = b[p]; props.append(b[p + 1:p + 1 + pl].decode('latin1'))
        p = skip(b, p + 1 + pl)
    p += 1
    kids = []
    while b[p]:                                  # 子对象区
        p, k = obj(b, p)
        if k: kids.append(k)
    return p + 1, (cls, name, props, kids)

b = open(sys.argv[1], 'rb').read()
_, root = obj(b, b.find(b'TPF0') + 4)
def show(n, d=0):
    cls, name, props, kids = n
    print('  ' * d + f'{cls} {name}', props)
    for k in kids: show(k, d + 1)
show(root)
```

## 易错点与验证

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| VMT 扫描出成百上千假阳性 | `vmtSelfPtr` 形状检查太松（N 范围开太大） | 收紧到 N ∈ [5,30] 并强制 `vmtClassName` 是合法短字符串 |
| 类名读出来是乱码 | 读的是 FPC 布局却用 Delphi 偏移 | 先按 self-ptr 判定 Delphi，失败再按 FPC 顺序重解 |
| DFM 解析在第一个属性后错位 | `vaExtended` 按 8 字节读成 double | 固定跳 10 字节 |
| `vaUString` 长度当字节数读 | 它记的是字符数 | 长度 ×2 才是字节数；`vaUTF8String` 才是字节数 |
| VB6 断点打在 `__vbaStrCmp` 里看不到明文 | 参数在栈上且是 BSTR | 在调用前断，看 `EDX`/`[ESP+4]`，BSTR 长度在 `[ptr-4]` |
| 改了 `JE` 仍失败 | 后续还有第二次校验或全局标志 | 反查该函数返回值的使用点，而非只看分支 |
| Delphi 字符串 `strings` 抓不到 | 短字符串无 NUL 结尾 | 用长度前缀遍历或直接读 RTTI/DFM 里的常量 |

## 进阶方向

- IDR（Interactive Delphi Reconstructor）配合 knowledge base（`kb*.bin` / `syskb*.bin`）能自动识别大量 VCL 方法；把 kb 喂给 undelphi 之类的解析器可批量还原符号。
- DFM 内嵌二进制（`vaBinary`）可以藏图片、脚本、甚至第二个 PE，`blobs` 类提取是 CTF 常见藏 flag 点。
- VB6 P-code 的 handler 表（`ProcCallEngine` 的 opcode → 处理函数映射）逆向，是纯 P-code 程序唯一可行的恢复路径。
- 交叉验证 VMT 与异常表可以恢复「已知类名 → 未导出方法」的映射，对付无导出表的大型 Delphi 程序很有效。
- Delphi 程序常把配置写成 `%APPDATA%` 下的 INI/二进制流，逆向时别忽略落地文件。

## 参考来源

- [undelphi：Delphi / C++Builder / FPC 二进制解析库总览](https://docs.rs/undelphi/latest/undelphi/) — 访问于 2026-12-04
- [undelphi vmt 模块：Delphi 与 FPC 的 VMT 头布局](https://docs.rs/undelphi/latest/undelphi/vmt/index.html) — 访问于 2026-12-04
- [undelphi rtti 模块：PTypeInfo / tkClass 布局](https://docs.rs/undelphi/latest/undelphi/rtti/index.html) — 访问于 2026-12-04
- [TPF0 二进制格式规范（delphi-forms-parser）](https://raw.githubusercontent.com/continuous-delphi/delphi-forms-parser/main/docs/tpf0-binary-format.md) — 访问于 2026-12-04
- [VB Decompiler：VB6 逆向指南（MSVBVM60 与爆破点）](https://www.vb-decompiler.org/vb60_reversing.htm) — 访问于 2026-12-04
- [Detect It Easy（编译器/打包器指纹识别）](https://github.com/horsicq/Detect-It-Easy) — 访问于 2026-12-04