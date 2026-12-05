---
title: ELF 初始化机制：构造函数与预初始化
categories: ["reverse"]
topics: ["init_array", "DT_INIT", "预初始化数组", "__libc_start_main", "ifunc"]
signals: [".init_array", ".fini_array", "DT_INIT", "preinit_array", "__libc_start_main", "ifunc", "constructor", ".init"]
load_when: 分析 Linux ELF 中在 main 之前执行的解密/反调试逻辑，或遇到 .init_array/预初始化数组/ifunc 解析异常时加载。
---

# ELF 初始化机制：构造函数与预初始化

> **适用版本**：glibc 2.31–2.40、GCC 9–14、binutils 2.34–2.43、LIEF 0.14.x、GDB 14+
> **最后更新**：2026-12-05
> **覆盖**：`.init_array`/`.fini_array`、`DT_INIT`/`DT_INIT_ARRAY`、预初始化数组、`__libc_start_main` 完整流程、构造函数中的反调试与解密、静态链接与 ifunc 解析
> **参考**：System V ABI（ELF gABI）、glibc 源码 `csu/libc-start.c`、Oracle Linker and Libraries Guide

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

CTF 里"main 里什么都没有，但程序行为诡异"的题目，90% 的答案是代码跑在构造函数里。`main` 只是最后被调用的一个普通函数，`__libc_start_main` 在此之前已经执行了一串初始化逻辑。

**第一信号**：`main` 极短（十几行且无实质逻辑）、`.init_array` 节非空、`readelf -d` 出现 `INIT_ARRAY` 条目、`strings` 里有解密后的明文字符串但静态看是乱码——都指向构造/预初始化逻辑。

5 分钟命令清单：

```bash
# 1. 动态段：DT_INIT / DT_INIT_ARRAY / DT_FINI 及其大小
readelf -d ./bin | grep -E 'INIT|FINI'

# 2. 节区：.init_array/.fini_array/.preinit_array/.init 是否存在与大小
readelf -SW ./bin | grep -E 'init|fini'

# 3. 构造函数指针与符号
readelf -x .init_array ./bin          # 原始十六进制（含重定位前/后的指针）
nm -C ./bin | grep -iE 'constructor|_GLOBAL__sub_I|init'

# 4. 程序头与静态性
file ./bin && readelf -lW ./bin | grep -E 'INTERP|LOAD'

# 5. 反汇编所有初始化入口
objdump -d -j .init -j .init_array ./bin | head -100
gdb -batch -ex 'break __libc_start_main' -ex run -ex 'bt' -ex 'p $rdi' ./bin
```

| 现象 | 推断 |
| --- | --- |
| `.init_array` 大小 > 0 且 `main` 很短 | 逻辑在构造函数中 |
| `readelf -d` 有 `INIT_ARRAY` 但 `INIT_ARRAYSZ` 为 0 | 节被剥离，需在内存中看 |
| 有 `.preinit_array` 节 | 极早执行（早于 libc 自身初始化），常用于隐藏逻辑 |
| `DT_INIT` 指向非标准地址 | 可能是恶意/混淆改写的 init 函数 |
| 无 `INTERP` 段（`statically linked`） | 初始化流程由 glibc 静态版本接管，偏移全不同 |
| `nm` 出现大量 `_GLOBAL__sub_I_*` | C++ 全局对象构造，`main` 前执行 |
| `objdump -d` 在 `.init` 见到 `__gmon_start__` 弱引用判断 | 标准 CRT 序言，可跳过 |
| GDB 在 `main` 断点命中时内存中字符串已解密 | 解密在构造/预初始化阶段完成 |

## 核心知识点

### .init_array / .fini_array 与 DT_INIT/DT_INIT_ARRAY

ELF 的初始化存在**两套并行机制**：老的 `.init`/`.fini`（单函数，由链接器生成汇编序言）与新的 `.init_array`/`.fini_array`（函数指针数组）。动态段中的对应条目：

| 动态标签 | 值 | 含义 |
| --- | --- | --- |
| `DT_INIT` | 0x0C | 指向单个 init 函数的虚拟地址 |
| `DT_FINI` | 0x0D | 指向单个 fini 函数 |
| `DT_INIT_ARRAY` | 0x19 | init 函数指针数组的虚拟地址 |
| `DT_INIT_ARRAYSZ` | 0x1B | 数组字节大小 |
| `DT_FINI_ARRAY` | 0x1A | fini 函数指针数组地址 |
| `DT_FINI_ARRAYSZ` | 0x1C | 数组字节大小 |
| `DT_PREINIT_ARRAY` | 0x20 | 预初始化数组地址（仅可执行文件） |
| `DT_PREINIT_ARRAYSZ` | 0x21 | 预初始化数组字节大小 |

`.init_array` 的每个条目是 8 字节（x86-64）函数指针。**注意**：文件中的值可能是**重定位前**的相对地址（PIE 下为 `R_X86_64_RELATIVE`），运行时由动态链接器加上基址。静态阅读时要在 GDB 里读实际内存值，否则会看到 `0x1139` 这类小值而非真实地址。

`.init` 节（老机制）由 `crti.o`/`crtn.o` 提供序言与尾声，中间插入各目标文件的 `.init` 片段，典型结构是：

```
_init:
    sub rsp, 8
    mov rax, [__gmon_start__@GOT]   ; 弱符号，通常为 0
    test rax, rax
    je  .skip
    call rax
.skip:
    <用户/编译器插入的 .init 片段>
    add rsp, 8
    ret
```

### 预初始化数组（.preinit_array）

`.preinit_array` 是整个流程中**最早**执行的用户可控代码，早于 libc 自身的初始化，也早于共享库的构造函数。它只对**可执行文件**有效（共享库中的 `.preinit_array` 被忽略），且必须由链接器显式保留。

glibc 在 `__libc_start_main` 一开始就调用它：

```c
/* csu/libc-start.c 简化 */
if (preinit_array != NULL)
    for (i = 0; i < preinit_array_size / sizeof(void*); ++i)
        preinit_array[i](argc, argv, envp);
```

关键细节：**预初始化函数带三个参数**（`argc`、`argv`、`envp`），而 `.init_array` 中的函数在多数 ABI 下不带参数（x86-64 SysV 实际会传入同样三参数，但不保证）。这个参数差异是识别预初始化代码的强特征：反汇编中看到函数读 `rdi`/`rsi`/`rdx` 且被极早调用。

CTF 中 `.preinit_array` 的常见玩法是：把解密函数放这里，等 `main` 断点命中时关键数据已是明文，静态分析者看不到明文来源。

### __libc_start_main 的完整流程

`_start`（`crt1.o` 提供）→ `__libc_start_main`。完整顺序（glibc 2.31+）：

```
_start:
    xor ebp, ebp
    mov r9, rdx          ; rtld_fini
    pop rsi              ; argc
    mov rdx, rsp         ; argv
    and rsp, -16
    push rax
    push rsp
    mov r8, __libc_csu_fini
    mov rcx, __libc_csu_init
    lea rdi, [main]
    call __libc_start_main

__libc_start_main(main, argc, argv, init, fini, rtld_fini, stack_end):
    1. 保存 rtld_fini
    2. __libc_init_secure / 设置 TLS
    3. 调用 .preinit_array 中的每个函数（argc, argv, envp）
    4. 调用 init（即 __libc_csu_init）
       ├─ 调用 DT_INIT / .init
       └─ 遍历 .init_array，逐项调用
    5. 设置 __libc_multiple_libcs、初始化 pthread 相关
    6. 调用 main(argc, argv, envp)
    7. exit(result) → 调用 .fini_array（逆序）→ DT_FINI / .fini → rtld_fini
```

`__libc_csu_init` 在新版 GCC 中已被内联进 `__libc_start_main` 的调用点或改为 `__libc_csu_init` 生成代码，但语义不变：`.init` 先、`.init_array` 后。

**逆向要点**：在 `main` 下断点只能看到"结果"，要看到"原因"必须在 `__libc_start_main` 上下断，或在 `.init_array` 各条目上下断。GDB 的 `starti` 会停在 `_start`，`break *0x...` 用 `info files` 得到的入口地址。

### 构造函数中的反调试与解密逻辑

构造函数是藏逻辑的黄金位置，原因有三：静态分析者习惯从 `main` 开始；动态分析者常在 `main` 下断；构造函数在 `main` 之前跑完，改过的内存状态难以追溯。

**常见模式**：

1. **段解密**：构造函数读 `.data`/自定义节，用 XOR/RC4 解密出字符串或代码，再 `mprotect` 改权限执行。特征：`mprotect(PROT_READ|PROT_WRITE|PROT_EXEC)` 调用。
2. **反调试检查**：`ptrace(PTRACE_TRACEME, 0, 0, 0)` 失败则退出（因为已被调试）；读 `/proc/self/status` 的 `TracerPid`；检查 `LD_PRELOAD` 环境变量。
3. **完整性校验**：对自身 `.text` 段做哈希，与硬编码值比较。
4. **环境探测**：检测 `/proc/self/maps` 中是否含 `gdb`、`lldb`、`frida`；检测 `LD_BIND_NOW`、`LD_AUDIT`。
5. **反调试后门**：检测到调试器时不退出，而是走"假逻辑"输出错误 flag，诱导误判。

**识别技巧**：在构造函数里搜索 `ptrace`、`mprotect`、`getenv`、`open("/proc/self/` 的字符串引用，以及 `syscall` 指令直接发起的系统调用（绕过 libc 包装，更难下断）。

### 静态链接与 ifunc 解析

**静态链接**（`readelf -l` 无 `INTERP` 段）的初始化差异：

- `_start` 与 `__libc_start_main` 都被静态链入，地址固定（非 PIE 时），可直接在 IDA 中定位；
- 没有动态链接器，`DT_INIT_ARRAY` 中的指针已是最终地址（无重定位）；
- 静态链接会带入大量 libc 构造函数（`__libc_csu_init`、`__libc_setup_tls`），`.init_array` 条目可能有十几个，需逐个甄别"哪个是题目的"。

**ifunc（间接函数）**：`STT_GNU_IFUNC` 类型的符号，其"值"是一个**解析函数**的地址，调用该解析函数返回真正的实现地址。glibc 用它在运行时按 CPU 特性选择 `memcpy` 的最优实现。

在 CTF 中 ifunc 有两种用途：

1. **伪装**：把恶意逻辑注册为 ifunc 解析器，在动态链接阶段执行（早于 `.init_array`）。`readelf -s` 中 `IFUNC` 类型符号是唯一线索。
2. **干扰**：重定位表中有大量 `R_X86_64_IRELATIVE` 条目，静态分析时看不到真实函数。

`R_X86_64_IRELATIVE` 重定位的语义是"调用 `*(base + addend)`，把返回值写入目标地址"，解析发生在动态链接器 `_dl_relocate_object` 阶段，**早于任何用户 init 代码**。所以如果题目在 ifunc 里藏了解密，GDB 在 `__libc_start_main` 断点命中时它已经跑完了。

## 攻击链与解题流程

### Step 1 判定初始化机制并列出所有入口

**目的**：把"main 之前会发生什么"变成一份可执行的清单。

**命令**：

```bash
readelf -dW ./bin | grep -E 'INIT|FINI'
readelf -SW ./bin | grep -E '\.init|\.fini'
readelf -sW ./bin | grep -E 'IFUNC|i\b' | head
```

**前提**：文件可读、未被加壳（加壳时 `readelf` 的动态段可能被篡改）。

**失败分支**：

- `readelf -d` 报 `There is no dynamic section` → 静态链接，转 Step 4。
- 动态段显示 `INIT_ARRAY` 但 `INIT_ARRAYSZ=0` → 条目在运行时才生成（自修改代码），必须动态分析。
- 文件是 UPX 压缩的 ELF → 先脱壳（`upx -d`），否则所有静态视图都是壳的。

### Step 2 静态读取 init_array 并关联函数

**目的**：把每个函数指针映射到具体函数，按"可疑度"排序。

**命令**：

```bash
# PIE 下文件中存的是相对偏移，读出来需加基址
readelf -x .init_array ./bin
# 用 LIEF 一次性拿到动态段与条目
python3 -c "
import lief
b = lief.parse('./bin')
for e in b.dynamic_entries:
    if e.tag in (lief.ELF.DynamicEntry.TAG.INIT, lief.ELF.DynamicEntry.TAG.INIT_ARRAY,
                 lief.ELF.DynamicEntry.TAG.PREINIT_ARRAY):
        print(e.tag, hex(getattr(e,'value',0)), getattr(e,'size',None))
"
```

**前提**：`.init_array` 未被剥离。

**失败分支**：

- 节被 strip 但动态段仍在 → 用 `readelf -d` 拿 `DT_INIT_ARRAY` 的**虚拟地址**，再用 `readelf -lW` 把它映射到文件偏移（`vaddr → offset` 公式：`offset = vaddr - p_vaddr + p_offset`）。
- 条目看起来是 0 或极小值 → PIE 相对重定位，需在 GDB 中读运行时值。

### Step 3 动态下断在初始化早期

**目的**：在关键解密/检查发生前拿到控制权，逐步观察内存变化。

**命令**：

```
gdb -q ./bin
(gdb) starti                       # 停在 _start（动态链接器之后、_start 之前）
(gdb) break __libc_start_main
(gdb) continue
(gdb) bt                           # 确认 init/fini 参数
(gdb) p/x $rdi                     # main 地址（第一个参数）
(gdb) p/x $rcx                     # init 地址（__libc_csu_init）
(gdb) x/8gx $rcx                   # 若为数组则读条目
```

或对每个 `.init_array` 条目单独下断（需先算出运行时地址）：

```
(gdb) break *($base + 0x1139)
```

**前提**：能运行程序，未加反调试或已绕过。

**失败分支**：

- `break __libc_start_main` 不命中 → 静态链接或函数被内联，改为 `break _start` 后单步。
- 程序在断点前就退出 → 有极早的反调试（如 `.preinit_array` 里的 `ptrace`），用 `catch syscall ptrace` 定位。
- `$rcx` 不是函数地址 → 新版 glibc 的调用约定略有变化，改用 `p/x *(void**)($rsp)` 从栈上找。

### Step 4 处理静态链接与 ifunc 特例

**目的**：静态链接没有动态段可依，ifunc 早于一切 init，必须单独处理。

**命令**：

```bash
# 静态：找 _start 与 __libc_start_main 的符号与偏移
nm ./bin | grep -E ' _start$|__libc_start_main|__libc_csu_init'
objdump -d --start-address=0x401000 --stop-address=0x401200 ./bin

# ifunc：列 IRELATIVE 重定位
readelf -rW ./bin | grep -i IRELATIVE
readelf -sW ./bin | awk '$4=="IFUNC"'
```

**前提**：符号未被完全剥离（否则需靠特征码定位）。

**失败分支**：

- 符号全被 strip → 用 `_start` 的特征字节定位：`31 ed 49 89 d1 5e 48 89 e2 48 83 e4 f0`（x86-64 标准 `_start`）。
- IRELATIVE 重定位指向的函数看不出逻辑 → 它在 `_dl_relocate_object` 中执行，需在 `ld.so` 的 `_dl_relocate_object` 上下断。

### Step 5 提取解密结果并校验

**目的**：拿到最终明文（flag/密钥/真实逻辑），并证明提取正确。

**命令**：

```
(gdb) break main
(gdb) run
(gdb) find &__data_start, &__data_start+0x1000, "flag"
(gdb) dump binary memory /tmp/data.bin &__data_start &__data_start+0x1000
```

或 dump 整个写段：

```bash
python3 -c "
import lief
b = lief.parse('./bin')
for s in b.sections:
    if s.flags & int(lief.ELF.Section.FLAGS.WRITE):
        print(s.name, hex(s.virtual_address), s.size)
"
```

**前提**：已在初始化完成后、`main` 入口处暂停。

**失败分支**：

- 搜不到明文 → 可能解密到堆上（`malloc` 分配），改用 `info proc mappings` 找堆范围再 `find`。
- 明文被立即使用后擦除 → 在解密函数返回处下断（`finish` 后立刻 dump）。
- 结果是密文但结构像 flag（长度对、字符集对）→ 还差一层（可能是 base64 或异或）。

## 常见变体与绕过

**1. 把逻辑放进 `.fini_array`**：程序退出时才执行（`.fini_array` 逆序调用）。CTF 中表现为"运行完没输出，退出时才打印"。定位方法：`readelf -d | grep FINI_ARRAY`，在 `exit` 上下断。

**2. 用 `__attribute__((constructor(101)))` 调整优先级**：GCC 的 `constructor(N)` 中 N 越小越早执行（101–65535 为合法范围，0–100 保留给实现）。优先级影响数组内排序，静态看数组顺序不代表执行顺序的直觉——按 N 升序。

**3. 自行解析 `.init_array`**：题目的 `main` 里手工遍历 `.init_array` 并调用，绕过 glibc。此时 `readelf -d` 可能没有 `INIT_ARRAY` 条目，但节区存在。特征：`main` 中有对某数组的循环 `call`。

**4. 篡改 `DT_INIT` 指向伪造函数**：直接在动态段里改 `DT_INIT` 的值，让它跳到题目代码。`readelf -d` 会显示一个可疑地址（不在 `crti.o` 生成的 `.init` 范围内）。

**5. 在 `.init` 节里插入代码**：利用老机制，把逻辑塞在 `_init` 的 `call __gmon_start__` 之后。汇编级特征是与标准 CRT 序言不匹配的多余指令。

**6. ifunc 藏解密**：注册 `STT_GNU_IFUNC` 符号，解密在动态链接阶段完成，早于所有断点。识别靠 `readelf -s` 的 IFUNC 类型与 `R_X86_64_IRELATIVE` 重定位。

**7. TLS 初始化藏逻辑**：`__libc_setup_tls` 早于 `.init_array`，通过 `.tdata`/`.tbss` 的构造函数执行。`readelf -SW` 有 `.tdata` 且大小异常时留意。

**8. 静态链接 + 自定义 `_start`**：题目自己提供 `_start`，不调用 `__libc_start_main`，完全自定义初始化。此时所有"标准流程"假设失效，从 ELF 入口点直接开始读。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 平台 |
| --- | --- | --- | --- |
| binutils（readelf/objdump/nm） | 2.42 | 静态结构分析 | Linux |
| GDB | 14.2 | 动态断点与内存 dump | Linux |
| pwndbg / GEF | 2024.x | 增强调试视图 | Linux |
| LIEF | 0.14.1 | 脚本化 ELF 解析/修补 | 跨平台 Python |
| radare2 / rizin | 5.9 / 0.7 | 交互式反汇编 | 跨平台 |
| Ghidra | 11.x | 反编译（含静态链接符号恢复） | 跨平台 |
| glibc 源码 | 2.39 | 核对初始化流程 | 参考 |

### 模板 1：列出所有初始化入口（含 vaddr→offset 换算）

```python
import lief

bin_path = './bin'
b = lief.parse(bin_path)
print('type:', b.header.file_type, 'entry:', hex(b.entrypoint))

# 动态段中的 init 相关条目
for e in b.dynamic_entries:
    tag = str(e.tag)
    if 'INIT' in tag or 'FINI' in tag:
        print(f'{tag:28s} value={hex(getattr(e,"value",0))} size={getattr(e,"size",None)}')

# 直接读 .init_array 条目（PIE 下需加 load base）
for sec in b.sections:
    if sec.name in ('.init_array', '.preinit_array', '.fini_array'):
        import struct
        data = bytes(sec.content)
        ptrs = struct.unpack(f'<{len(data)//8}Q', data)
        print(sec.name, [hex(p) for p in ptrs])
```

### 模板 2：GDB 批处理脚本：抓初始化全流程

```gdb
set pagination off
set confirm off
starti
break __libc_start_main
commands
  silent
  printf "libc_start_main hit; main=%p init=%p\n", $rdi, $rcx
  x/8gx $rcx
  continue
end
break main
commands
  silent
  printf "main reached; searching decrypted data...\n"
  find &__bss_start, &_end, "flag"
  dump binary memory /tmp/after_init.bin &__data_start &_end
  continue
end
run
```

运行：`gdb -q -x init_trace.gdb ./bin`

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 在 main 下断就以为看到了全部 | 关键数据"凭空"是明文 | 在 `__libc_start_main` 断点先 dump 一次对比 |
| 把 PIE 相对偏移当绝对地址 | `break *0x1139` 报错或断在错误位置 | `info proc mappings` 取基址后相加 |
| 忽略 `.preinit_array` | 构造函数里没有可疑代码，但数据已解密 | `readelf -d` 查 `PREINIT_ARRAY` 是否存在 |
| 认为 `.init_array` 按地址升序执行 | 观察到的执行顺序与阅读顺序不符 | 按 `constructor(N)` 的 N 值排序，N 小先执行 |
| 静态链接时套用动态分析流程 | `break __libc_start_main` 不命中 | `readelf -l` 查 `INTERP` 段是否缺失 |
| 漏看 `.fini_array` | 程序退出时才出结果，误判为无逻辑 | 在 `exit`/`__run_exit_handlers` 下断 |
| 忽略 ifunc | 解密早于所有断点，找不到触发源 | `readelf -r | grep IRELATIVE` + `readelf -s | grep IFUNC` |
| 直接 `objdump` 未脱壳的 ELF | 反汇编全是壳代码，找不到 init 逻辑 | 先 `file` 确认未加壳，熵高则转脱壳流程 |

## 进阶方向

- **glibc 版本差异对齐**：2.34 之后 `__libc_csu_init` 被合并、`__libc_start_main` 参数传递方式微调。写自动化脚本时按 `ldd --version` 分支处理（需实测各版本）。
- **TLS 与初始化顺序**：研究 `.tdata` 的 `TLS_INIT_TP` 与 `__libc_setup_tls` 的调用时机，理解为什么 TLS 构造函数能早于 `.init_array`。
- **ifunc 的静态恢复**：对 `R_X86_64_IRELATIVE` 条目，用符号执行求解析函数返回值，静态得到真实实现地址（适用于无 heavy 混淆的样本）。
- **静态链接符号恢复**：用 `FLIRT`/`sig` 库或 Ghidra 的 `FunctionID` 为 stripped 静态 ELF 恢复 libc 符号，从而快速定位 `__libc_start_main` 及其调用链。
- **与 Frida 的对抗**：现代题目会检测 Frida 的 `frida-agent` 模块与 `gum-js-loop` 线程。理解检测点后可用改名或自定义注入绕过（仅推测，需实测）。
- **跨平台对照**：macOS 的 `__mod_init_func` 与 Windows 的 `TLS Callback`/`.CRT$XCU` 是同类机制，分析多平台样本时概念可迁移，参见 [恶意 PE 技巧](reverse-malware-pe-tricks.md)。

## 参考来源

1. System V ABI — ELF 规范（init/fini arrays 定义） — https://refspecs.linuxfoundation.org/elf/gabi4+/contents.html（访问于 2026-12-05）
2. glibc 源码 csu/libc-start.c — https://sourceware.org/git/?p=glibc.git;a=tree;f=csu（访问于 2026-12-05）
3. Oracle Linker and Libraries Guide：Initialization and Termination — https://docs.oracle.com/cd/E53394_01/html/E54813/chapter6-4.html（访问于 2026-12-05）
4. LIEF 文档（ELF 动态段与重定位） — https://lief.re/doc/latest/（访问于 2026-12-05）
5. MaskRay：ELF init/fini arrays 与 preinit_array 详解 — https://maskray.me/blog/2021-11-07-init-ctors-init-array（访问于 2026-12-05）
6. GNU Binutils 文档（readelf/objdump） — https://sourceware.org/binutils/docs/binutils/（访问于 2026-12-05）
7. GDB 官方文档 — https://sourceware.org/gdb/documentation/（访问于 2026-12-05）
8. pwndbg 文档 — https://pwndbg.re/（访问于 2026-12-05）
9. Ghidra 官方仓库 — https://github.com/NationalSecurityAgency/ghidra（访问于 2026-12-05）
