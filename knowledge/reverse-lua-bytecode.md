---
title: CTF Reverse - Lua / LuaJIT / Luau 字节码
categories: ["reverse"]
topics:
  - Lua bytecode
  - LuaJIT
  - Luau
  - luac
  - string.dump
  - opcode decoding
  - Roblox
  - embedded bytecode
  - decompiler
  - debug info
signals:
  - ".luac"
  - "1B 4C 75 61"
  - "\x1bLua"
  - "1B 4C 4A"
  - "LuaJIT"
  - "luac -l"
  - "Luau"
  - "Roblox"
  - "string.dump"
  - "unluac"
  - "lua_State"
  - "loadstring"
load_when: 附件或游戏资源里出现 .luac、\x1bLua/\x1bLJ 魔数或 Roblox 的 Luau 脚本，需要解析版本头、还原常量与指令、或在没有源码时反编译校验逻辑。
---

# CTF Reverse - Lua / LuaJIT / Luau 字节码

> **适用版本**: Lua 5.1–5.5、LuaJIT 2.0/2.1、Luau（LBC_VERSION 3–14，Roblox 客户端）
> **最后更新**: 2026-11-29
> **覆盖**: chunk 头与版本差异、指令编码、常量/upvalue/调试信息、LuaJIT BC dump 与 GC proto、Luau 私有格式、嵌入定位、反编译与 opcode 级手工还原
> **参考**: Lua 官方 lundump.c、unluac、ljd、luajit-decompiler、Luau 源码、LuaJIT BC 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [容器格式与版本头](#容器格式与版本头)
  - [指令编码与常量表](#指令编码与常量表)
  - [Proto 与调试信息](#proto-与调试信息)
  - [LuaJIT 2.0/2.1](#luajit-2021)
  - [Luau 与 Roblox](#luau-与-roblox)
  - [字节码嵌入与定位](#字节码嵌入与定位)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Lua 字节码是二进制自描述格式，没有文件头以外的容器。CTF 里通常以三种形式出现：独立 `.luac`/`.lua` 附件、被 `string.dump` 加密后塞进宿主程序、嵌入 ELF/APK/游戏 pak 的资源块。

```bash
file ./chall.luac && xxd -l 32 ./chall.luac
grep -abo $'\x1bLua' ./chall 2>/dev/null | head
grep -abo $'\x1bLJ'  ./chall 2>/dev/null | head
luac -l -l ./chall.luac 2>/dev/null | head -50
strings -n 6 ./chall | grep -iE "lua|luajit|luau|loadstring"
```

| 观察点 | 命令 | 结论 |
|---|---|---|
| `1B 4C 75 61` | `xxd -l 4` | 标准 Lua `\x1bLua` chunk |
| 第 5 字节 `0x51`–`0x55` | `xxd -l 8` | Lua 5.1–5.5，决定后续解析器 |
| `1B 4C 4A` | `xxd -l 4` | LuaJIT BC dump（`\x1bLJ`） |
| 无魔数、首字节 3–14 | `xxd -l 4` | 很可能是 Luau（无 `\x1bLua` 头） |
| 宿主里有 `luaL_loadbuffer` | `nm`/`strings` | 内嵌 Lua，字节码在数据段 |
| `string.dump` 字符串 | `strings` | 运行时生成/加密字节码 |
| 头后紧跟随机字节 | `xxd` | 被异或/RC4 加密，先找解密函数 |

判型必须落到“版本 + 变体”，因为 5.1 与 5.3 的 opcode 表、常量编码都不同；把 5.3 字节码按 5.1 反编译会产出看似合理但语义错误的伪代码。

## 核心知识点

### 容器格式与版本头

所有官方 chunk 都以 `ESC L u a`（`1B 4C 75 61`）开始，第 5 字节是版本 `0x51`–`0x55`，第 6 字节 `0x00` 是格式号（官方恒为 0，魔改 loader 常在此改值区分自定义格式）。头部长度随版本变化，MSVC x64 下实测：

| 版本 | 头长度 | 头内容 |
|---|---|---|
| 5.1 | 12 | 魔数、版本、格式、`endianness`、`sizeof(int)`、`sizeof(size_t)`、`sizeof(Instruction)`、`sizeof(lua_Number)`、`integral` |
| 5.2 | 18 | 同 5.1，但增加 `LUAC_DATA`、`LUAC_INT`、`LUAC_NUM` 校验 |
| 5.3 | 33 | 魔数、版本、格式、`LUAC_DATA`(6B)、`Instruction` 大小、`lua_Integer` 大小、`lua_Number` 大小、`LUAC_INT`=0x5678、`LUAC_NUM`=370.5 |
| 5.4 | 31 | 去掉 int/size_t 字段，保留 `LUAC_DATA`、指令大小、整数/浮点大小、`LUAC_INT`、`LUAC_NUM` |
| 5.5 | 40 | 四组“大小+测试值”对，计数与长度用 varint（未逐一验证） |

`LUAC_DATA` 是 `19 93 0D 0A 1A 0A`，用于交叉校验字节序与大小；`LUAC_INT` 写成小端 8 字节，`LUAC_NUM` 写成 IEEE754 double，读出来的值不对说明字节序或字段对齐判断错了。5.1 的头最关键：`sizeof(size_t)` 为 4 还是 8 决定后续所有长度字段的宽度，`endianness` 为 0/1 决定整文件字节序，`integral` 表示 number 是否为整数类型。

5.2 起调试信息与代码分离，5.3 的 `source` 前移到 Proto 开头，5.4 把长度与计数改成 **varint**：每字节低 7 位有效，最高位为 1 表示还有后续；字符串长度带结尾 NUL，且同名 NUL 字符串可复用索引（5.4 起，未逐一验证）。5.3 的字符串长度是 1 字节 `len+1`，`0xFF` 时再跟 `size_t`。

### 指令编码与常量表

5.1–5.3 的指令是 32 位定长：

```text
5.1–5.3:  [ B:9 ][ C:9 ][ A:8 ][ Op:6 ]     Bx = B<<9 | C (18 位), sBx = Bx - 131071
5.4:      [ A:8 ][ k:1 ][ B:8 ][ C:8 ][ Op:7 ]   Bx = B<<8 | C, sBx = Bx - 65535, sJ 另算
```

`Op` 是 opcode 索引，`A` 通常是目标寄存器，`B`/`C` 是源寄存器或立即数；当 `B`/`C` ≥ 256（5.1–5.3 的 `BITRK`）时表示常量表下标 `B-256`。5.4 的 `k` 位是常量标志，`B`/`C` 只有 8 位，因此常量下标上限与旧版不同。

常量表紧跟在 `code` 之后，结构是“数量 + 逐项 tag+value”：

| 版本 | tag 编码 | number 存储 |
|---|---|---|
| 5.1 | 0=nil、1=bool、3=number、4=string | 按 `integral` 定长 |
| 5.3 | 0=nil、1=bool、3=integer、0x13=float、4=string | 8 字节整数 / double |
| 5.4 | 0=nil、1=bool、3=integer、0x13=float、4=string | varint/定长混合 |
| LuaJIT | 分 KGC 与 KNUM 两张表，见下节 | double 或 int64 |

5.1/5.2 的数量字段是 `size_t`（由头里的宽度决定）；5.3 常量数量用 1 字节（`0xFF` 时转 `size_t`，未逐一验证）；5.4 用 varint。tag 判断反了会把浮点常量读成整数，表现为常量值荒谬或 `NaN`。

### Proto 与调试信息

每个 chunk 是“主 Proto + 嵌套 Proto 列表”，Proto 字段顺序逐版本变化：

| 版本 | 字段顺序（简化） |
|---|---|
| 5.1 | `source, linedefined, lastlinedefined, nups, numparams, is_vararg, maxstacksize, code, constants, nested, lineinfo, locvars, upvalue names` |
| 5.2 | `source, linedefined, lastlinedefined, nups, numparams, is_vararg, maxstacksize, code, constants, upvalues(instack,idx), nested, debug` |
| 5.3 | `source, linedefined, lastlinedefined, numparams, is_vararg, maxstacksize, code, constants, upvalues, nested, debug` |
| 5.4 | `source, linedefined, lastlinedefined, numparams, is_vararg, maxstacksize, code, constants, upvalues(instack,idx,kind), nested, debug` |
| 5.5 | 在 5.4 基础上加 padding 与 flag 字段（未逐一验证） |

- `nups`（5.3+）是 upvalue 数量，之后每个 upvalue 3 字节：`instack`（是否在父栈帧）、`idx`（栈槽或父 upvalue 下标）、`kind`（5.4 起，标识局部变量/upvalue/方法名）。
- 5.3 起，嵌套函数与父函数 `source` 相同时写 `NULL` 复用；手工解析时遇到 0 长度字符串要回退到父 source。
- `lineinfo` 5.3 及以前是每指令一个 4 字节行号；5.4 改为 `signed byte` 增量 + 稀疏 `abslineinfo` 表，读错会让行号全乱但不影响 opcode。
- `locvars` 是局部变量名（`name, startpc, endpc`），strip 后为空，这是判断 `luac -s` 的直接证据。

`string.dump(function)` 导出的就是这种 chunk，5.1–5.2 默认带调试信息，5.3 起默认不带（`string.dump(f, true)` 才保留）。CTF 常见 `local f = loadstring(decrypt(blob))`：先 hook `loadstring`/`load` 打印入参，或断在 `luaL_loadbuffer` 上 dump。

### LuaJIT 2.0/2.1

LuaJIT 的 BC dump 以 `1B 4C 4A`（`ESC L J`）开头，第 4 字节是版本（2.0/2.1 都是 2，但**指令集不同**），第 5 字节 flags：bit0 大端、bit1 已 strip 调试信息、bit2 为 FR2（2.1 的 `-b` 产出）。随后是可选的 chunk 名（ULEB128 长度 + 字节）。

```c
// 每个 proto: lengthU(含头部+指令) + pdata
// phead:
flagsB; numparamsB; framesizeB; sizeuvB;
sizekgcU; sizeknU; sizebcU;
[debuglenU [firstlineU numlineU]]   // 未 strip 时才存在
```

- Proto 按“最内层在前”排列，入口函数在**最后一个**，不要从文件头开始顺序反编译。
- `sizebc` 是指令条数（不是字节数），指令 32 位；`numparams` 是参数槽数，`framesize` 是总栈槽数，槽位模型让寄存器重命名比 x86 简单。
- KGC（GC 常量）逐项带类型字节：字符串（长度 + 字节）、`ktab`（表模板，`narray/nhash` + 数组/哈希项）、`(lo,hi)` 整数区间、`(rlo,rhi,ilo,ihi)` 数字区间。KNUM 逐项：`intU0` 表示整数，否则 `(loU1, hiU)` 拼 double。
- 指令有两种编码：AD 模式 `A(8)+D(16)`，BC 模式 `A/B/C` 各 8 位；比较类指令后**必跟一条 JMP**，JMP 的偏移是 `D - 0x8000`，漏读会让控制流整体偏移。
- 2.1 在 2.0 基础上增补指令（`ISTC`/`ISFC`/`ISTYPE` 等，具体以 `lj_bc.h` 为准，未逐一验证），用 2.0 的 opcode 表解析 2.1 会得到错误但“看起来能跑”的伪代码。

`luajit -bl file.lua` 直接打印 BC 列表，`luajit -b file.lua out.bc` 生成 dump；对 CTF 附件先用 `luajit -bl` 喂原文件（未加密时）快速确认版本。反编译失败时按 opcode 手工还原：`MOV`/`KSTR` 取常量、`CALL` 的 A/B/C 定参数与返回值槽、`LOOP`/`FORL` 定循环边界。

### Luau 与 Roblox

Luau 是 Roblox 的 Lua 方言，**没有 `\x1bLua` 魔数**：首字节即版本号 3–14（0 表示错误消息），版本 ≥4 时第二字节是类型编码版本 1–3。之后是 varint 字符串表（数量 + 每项 len+bytes，索引从 1 开始，0 表示 NULL），再是 proto 数量、各 proto、入口 proto 索引。

Proto 结构（版本相关）：`≥12` 先有 varint 的 proto 字节大小；然后 `maxstacksize/numparams/nups/is_vararg` 各 1 字节；`≥4` 有 flags 字节与类型信息 blob；varint 指令数 + 小端 `u32` 指令；varint 常量数 + tagged constants；子 proto 列表、`linedefined`、调试名、lineinfo、debuginfo；`≥11` feedback vector，`≥12` cost。常量 tag：0 nil、1 bool、2 number(double)、3 string(索引)、4 import、5 table、6 closure、7 vector；`≥7` 的 table-with-constants、`≥8` 的 integer、`≥10` 的 class shape、`≥13` 的 double vector。

指令 32 位：opcode 在低字节，`A` 在 bits8–15，`B` 在 16–23，`C` 在 24–31；`AD` 形式把 `D` 解释为 signed16，`E` 为 signed24，部分 opcode 后跟一个 `AUX` u32（跳转目标、常量索引、upvalue 描述）。`LBC_VERSION_TARGET` 默认 9；Roblox 客户端会上移版本并混淆 opcode（“乘数 + hash”映射，未验证），遇到时先找 `luau_compile` 或客户端里的 opcode 表。

工具链：`luau-compile --binary in.luau` 产出字节码，`luau-compile --text` 打印近似反汇编；Luau 官方不带反编译器，Roblox 生态有社区反编译器（质量参差）。CTF 里先确认版本字节，再按上表逐字段解析，常量 tag 3 的字符串索引最容易读错（漏掉 1 基索引）。

### 字节码嵌入与定位

宿主程序通常把 chunk 当字节数组存进 `.rodata`、资源文件或加密 blob：

1. `grep -abo $'\x1bLua'` 在整文件里找所有出现位置（`\x1bLJ` 同理），得到偏移。
2. 从偏移处读取版本头，按版本算出头部长度；再解析 Proto 计数与各段长度，得到 chunk 真实结束位置。Lua 5.1 的 chunk 没有总长度字段，只能顺序解析到主 Proto 结束。
3. 长度算不出来时用 `binwalk`/`foremost` 粗切，再按“能通过 `luac -l` 校验”筛选：`luac -l chunk` 不报错就是完整 chunk。
4. APK 里看 `assets/`、`lib/` 与 Unity 的 `global-metadata`；游戏资源看 pak/ab 包解包后的 `.bytes`/`.lua`。

加密形态：整块异或单字节密钥（`xxd` 看熵）、RC4（密钥常与 chunk 同文件）、AES-CBC（IV 前置）、或头部只加密前 N 字节。解密后必须重新对齐到 `\x1bLua`，否则后续解析全错。

## 攻击链与解题流程

### Step 1：定位与判版本

先 `grep -abo` 找魔数，再读第 5 字节定版本；无魔数但首字节在 3–14 之间按 Luau 处理。记录字节序、`sizeof(size_t)`、指令宽度，写进解析脚本的常量。

### Step 2：反编译优先

`luac -l -l` 看常量与 upvalue 名；`unluac`（支持 5.1–5.4）或 `ljd`（LuaJIT）直接出源码；Luau 用社区反编译器。反编译成功就跳到 Step 4。

### Step 3：opcode 级手工还原

反编译失败（混淆、魔改 opcode、strip 严重）时按 Proto 解析：先 dump 全部常量（字符串常量常直接是 flag 片段/提示），再线性扫指令，按 `MOV/KSTR/GETTABLE/CALL` 重建表达式。循环边界看 `FORPREP/FORLOOP` 的 `Bx`，条件看 `TEST/TESTSET` 后跟的 `JMP`。

### Step 4：还原校验逻辑

常见模式：逐字节与常量表比较、分组异或、`string.byte` 取字符做下标查表、`bit.bxor`（5.3+ 为原生位运算）。把常量表按出现顺序排好，通常就是期望密文。

### Step 5：写求解脚本

用 Python 重放校验：先还原“输入→中间值”的可逆变换（异或/置换/加减），逆序求解；不可逆部分（哈希、比较）改用 z3 或爆破单字节。

### Step 6：验证

把求出的输入喂给原 Lua 环境（同版本 `lua`/`luajit`）跑原 chunk，确认输出成功；或直接对比脚本算出的中间值与常量表。

## 常见变体与绕过

- **魔改头部**：改格式字节或版本号骗过 `luac`，手工解析时忽略版本检查直接按字段读。
- **opcode 重排**：交换 opcode 表顺序（常见于商业混淆器），需从混淆器或运行时 dump 真实表。
- **整块加密 + 自定义 loader**：hook `load`/`loadstring`/`luaL_loadbuffer`，或断在解密函数返回处 dump 明文。
- **LuaJIT strip**：`flags bit1` 置位后无调试信息，只能靠常量与指令流还原。
- **Luau 版本漂移**：Roblox 客户端版本高于公开 Luau，字段会错位，需按客户端实际版本调整。
- **伪字节码**：数据看起来像 `\x1bLua` 但版本字节非法（如 0x99），通常是诱饵或加密块。
- **多次 dump**：外层 chunk 再 `string.dump` 内层，逐层解到没有新魔数为止。

## 工具与脚本模板

```bash
luac -l -l -p chall.luac | head -80      # 反汇编 + 常量/局部变量
luac -s -o out.luac chall.lua            # strip 调试信息，制造对照
unluac chall.luac > out.lua              # Lua 5.1–5.4
luajit -bl chall.lua | head -80          # LuaJIT BC 列表
luajit -b chall.lua out.bc               # 生成 BC dump
luau-compile --binary chall.luau -o out  # Luau 编译
python3 -c "d=open('chall.luac','rb').read(); print(d[:16].hex())"
```

```python
# 5.1/5.3/5.4 头 + 常量表粗解析（小端，定位常量用）
import struct
d = open('chall.luac', 'rb').read()
assert d[:4] == b'\x1bLua'
ver, fmt = d[4], d[5]
p = 6
if ver == 0x51:
    endian, si, ss, sinst, snum, integral = d[p:p+6]; p += 6
elif ver == 0x52:
    endian, si, ss, sinst, snum, integral = d[p:p+6]; p += 6 + 6 + 8 + 8
elif ver == 0x53:
    p += 6; sinst, si, snum = d[p:p+3]; p += 3 + 8 + 8
elif ver == 0x54:
    p += 6; sinst, si, snum = d[p:p+3]; p += 3 + 8 + 8
def u8(): 
    global p; v = d[p]; p += 1; return v
def varint():
    global p; v = s = 0
    while True:
        b = d[p]; p += 1; v |= (b & 0x7f) << s; s += 7
        if b < 0x80: return v
def sz():  # 5.4 varint 字符串；5.1/5.3 简化为 size_t
    global p
    if ver >= 0x54:
        n = varint()
        return None if n == 0 else d[p:p+n-1]
    n = struct.unpack_from('<I', d, p)[0] if ss == 4 else struct.unpack_from('<Q', d, p)[0]
    p += ss
    if n == 0: return None
    s = d[p:p+n-1]; p += n; return s
src = sz()                       # 5.3+ source 在 Proto 开头
print('version=%#x source=%r' % (ver, src))
if ver >= 0x53:
    linedef, lastline = u8(), u8()
    numparams, isva, maxstack = u8(), u8(), u8()
    ncode = varint() if ver >= 0x54 else struct.unpack_from('<I', d, p)[0]
    if ver < 0x54: p += 4
    p += ncode * 4
    nk = varint() if ver >= 0x54 else u8()
    print('code=%d consts=%d' % (ncode, nk))
    for _ in range(nk):
        tag = u8()
        if tag == 0: print('  nil')
        elif tag == 1: print('  bool', u8())
        elif tag in (3, 0x13):
            print('  num', struct.unpack_from('<d', d, p)[0] if tag == 0x13 else struct.unpack_from('<q', d, p)[0])
            p += 8
        elif tag == 4: print('  str', sz())
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 版本字节非法 | 加密块/魔改格式 | 先找解密函数或忽略版本强解 |
| 常量全是 NaN | 浮点当整数读 | 按 tag 区分 integer/float |
| 行号错乱但逻辑对 | 5.4 lineinfo 增量 | 单独解析 abslineinfo |
| `unluac` 报 Unsupported | 版本/魔改 opcode | 先试 `luac -l`，再看 opcode 表 |
| 反编译结果语义不对 | 5.1/5.3 opcode 混用 | 用版本对应的 `lopcodes.h` |
| 字符串常量缺失 | 5.3 source 复用/空串 | 回退父 source，处理 0 长度 |
| 找不到入口函数 | LuaJIT Proto 逆序 | 入口是最后一个 Proto |
| 解密后仍不能解析 | 头长度算错 | 用 `luac -l` 校验完整 chunk |

验证标准：解析出的常量数、指令数与 `luac -l` 输出一致；反编译代码能通过同版本解释器执行；求出的输入在原始环境中触发成功分支。

## 进阶方向

- 魔改 opcode 表的自动恢复（符号执行/动态 trace 对齐）。
- LuaJIT trace 与 JIT 后机器码的对应，绕过 BC 层混淆。
- Luau Roblox 客户端 opcode 混淆的还原。
- 5.5 varint 头与复用字符串索引的完整实现。
- 把 chunk 解析接进 Unicorn/angr，直接符号执行校验函数。

## 参考来源

- [Lua 5.4 lundump.c](https://www.lua.org/source/5.4/lundump.c.html) — 访问于 2026-11-29
- [Lua 5.4 手册 string.dump](https://www.lua.org/manual/5.4/manual.html#pdf-string.dump) — 访问于 2026-11-29
- [unluac](https://github.com/HansWessels/unluac) — 访问于 2026-11-29
- [ljd（LuaJIT 反编译器）](https://github.com/Aussiemon/ljd) — 访问于 2026-11-29
- [luajit-decompiler](https://github.com/Dr-MTN/luajit-decompiler) — 访问于 2026-11-29
- [Luau 源码与 LBC 定义](https://github.com/luau-lang/luau) — 访问于 2026-11-29
- [Luau 官网](https://luau.org/) — 访问于 2026-11-29
