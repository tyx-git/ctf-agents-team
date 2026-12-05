---
title: 手工构造 ELF64 可执行文件（纯 Python、无 GCC）
categories: ["pwn"]
topics:
  - Elf64_Ehdr / Elf64_Phdr 逐字段偏移与取值
  - PT_LOAD 装载契约与 p_offset/p_vaddr 对齐公式
  - 用 struct.pack 生成 exit(42) 的最小可执行体
  - 改 e_entry 劫持入口与追加 PT_LOAD 注入 shellcode
  - 无节表 ELF 的 readelf/objdump 反向验证
  - PT_INTERP、PIE 与 ELF32 变体
signals:
  - "no section header"
  - elf64
  - pt_load
  - e_entry
  - struct.pack
  - handcrafted elf
  - "132 bytes"
  - "0x400000"
load_when: 附件是极小 ELF 或题目要求只用 Python 现场生成/改写 ELF 时，需要从零拼装 ELF 头与程序头并让内核真正跑起来
---

# 手工构造 ELF64 可执行文件（纯 Python、无 GCC）

> **适用版本** Linux 5.15–6.8（`fs/binfmt_elf.c`）、glibc 2.31–2.42、binutils 2.38–2.44、Python 3.8–3.13
> **最后更新** 2026-12-04
> **覆盖** ELF64 头/程序头字段语义、PT_LOAD 对齐契约、最小 syscall 程序体、入口劫持与段注入、无节表二进制的验证
> **参考** System V gABI、`man 5 elf`、Linux `binfmt_elf.c`、binutils objdump 手册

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

## 识别与 Triage

**第一信号**：附件几十到几百字节，`file` 报 `no section header`，`objdump -d` 一行指令都打不出，`readelf -h` 却正常——它只靠程序头（PT_LOAD）加载，"按节定位"的工具全部失真，必须切到段视角。

```bash
file ./chall
xxd -l 64 ./chall                                     # 头 64 字节 == sizeof(Elf64_Ehdr)
readelf -hW ./chall | sed -n '1,25p'                  # e_entry/e_phoff/e_phnum/e_shoff
readelf -lW ./chall | sed -n '/Program Headers/,+12p'
objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=0x400000 ./chall | head -40
strace -f -e trace=execve ./chall 2>&1 | head -5
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| `file` 报 `no section headers` | `e_shoff=0` 且 `e_shnum=0`，加载只依赖 PT_LOAD | `readelf -lW` 取 `p_vaddr/p_offset/p_filesz`，VA 换算成文件偏移再反汇编 |
| `objdump -d` 只输出 `file format elf64-x86-64` | objdump 按节表工作，无节即无输出 | 改 `objdump -D -b binary -m i386:x86-64 --adjust-vma=<p_vaddr>` |
| 132–180 字节且只有一个 LOAD | 头部与代码同段，入口在 `0x400000+0x40+0x38*n` | 入口偏移 = `e_entry - p_vaddr + p_offset` |
| `Exec format error` | `e_machine` 错，或 `p_offset%p_align != p_vaddr%p_align` | 逐字段打印头部；`strace -e execve ./chall` 看内核返回值 |
| 段对但一执行就 `SIGSEGV` | `e_entry` 落在未映射区或 0x00 空洞 | 断言 `e_entry ∈ [p_vaddr, p_vaddr+p_memsz)` |

---

## 核心知识点

### Elf64_Ehdr：64 字节、14 个字段的精确偏移

| 偏移 | 长 | 字段 | 本示例 | 说明 |
|---|---|---|---|---|
| 0x00 | 16 | `e_ident[16]` | `7f 45 4c 46 02 01 01 00`+8×`00` | `EI_CLASS=2`(64 位)、`EI_DATA=1`(小端) |
| 0x10 | 2 | `e_type` | `2` (`ET_EXEC`) | `ET_DYN=3` 即 PIE |
| 0x12 | 2 | `e_machine` | `0x3e` | `EM_X86_64`；i386=`3`，aarch64=`0xb7` |
| 0x18 | 8 | `e_entry` | `0x400078` | 必须落在某 PT_LOAD 内 |
| 0x20 | 8 | `e_phoff` | `0x40` | 紧随头部 |
| 0x28 | 8 | `e_shoff` | `0` | 无节表写 0 |
| 0x30 | 4 | `e_flags` | `0` | x86-64 忽略 |
| 0x34 | 2 | `e_ehsize` | `64` | 内核校验须等于 `sizeof(Elf64_Ehdr)` |
| 0x36 | 2 | `e_phentsize` | `56` | 须等于 `sizeof(Elf64_Phdr)`，否则 `ENOEXEC` |
| 0x38 | 2 | `e_phnum` | `1` | 段数，上限 `PN_XNUM`=0xffff |
| 0x3a | 6 | `e_shentsize/e_shnum/e_shstrndx` | `64/0/0` | 三个节表字段，无节表时无意义 |

`struct.calcsize("<16sHHIQQQIHHHHHH")` 必须是 64；漏 `<` 会按原生 8 字节对齐插 4 字节填充，总长变 72。

### Elf64_Phdr：56 字节、8 个字段与 PT_LOAD 语义

| 偏移 | 长 | 字段 | 取值 | 说明 |
|---|---|---|---|---|
| 0x00 | 4 | `p_type` | `1` (`PT_LOAD`) | `PT_INTERP=3`、`PT_DYNAMIC=2` |
| 0x04 | 4 | `p_flags` | `5` (`R|X`) | `PF_X=1`、`PF_W=2`、`PF_R=4`；数据段填 `6` |
| 0x08 | 8 | `p_offset` | `0` | 文件内字节偏移 |
| 0x10 | 16 | `p_vaddr` + `p_paddr` | `0x400000` | 用户态两者相同，内核只用 vaddr |
| 0x20 | 8 | `p_filesz` | `132` | 从文件读入的字节数 |
| 0x28 | 8 | `p_memsz` | `132` | 映射字节数；`memsz-filesz` 由内核清零（.bss） |
| 0x30 | 8 | `p_align` | `0x1000` | 0/1 表示不对齐，否则须为 2 的幂 |

### 装载契约：`p_offset % p_align == p_vaddr % p_align`

`elf_map()` 把 `p_vaddr` 与 `p_offset` 各自按 `ELF_PAGESTART` 向下取整后 `mmap`，页内偏移必须相等，即 `p_offset ≡ p_vaddr (mod p_align)`，`p_align` 取 0/1 或 2 的幂。本示例 `0 % 0x1000 == 0x400000 % 0x1000 == 0`；若代码在偏移 `0x1c4` 却要映射到 `0x402000`，则 `0x1c4 != 0`，内核返回 `-ENOEXEC`，必须补 `0x2000-0x1c4` 字节空洞。

### 最小 syscall 程序体：exit 只要 12 字节

x86-64 ABI：`rax` 放号，参数在 `rdi, rsi, rdx, r10, r8, r9`；`exit`=60、`write`=1、`execve`=59。

`b8 3c 00 00 00`(mov eax,60) + `bf 2a 00 00 00`(mov edi,42) + `0f 05`(syscall) 共 12 字节，放在偏移 `0x78`（`0x40` 头 + `0x38` 程序头），故 `e_entry = 0x400078`。要写 stdout 用 `write(1,"PWNED\n",6)`：`b8 01 00 00 00` / `bf 01 00 00 00` / `be 20 20 40 00` / `ba 06 00 00 00` / `0f 05` / `31 ff` / `b8 3c 00 00 00` / `0f 05`，共 31 字节。

**关键**：别写 `lea rsi, [rip+msg]`——那 4 字节位移由链接器重定位填写，`gcc -c` + `objcopy -O binary` 抽 `.text` 时留 0；`ET_EXEC` 固定基址下直接写 `mov esi, 0x402020`。

### 没有节表也能运行：加载路径只读程序头

`load_elf_binary()` 的必需输入只有魔数、`e_type`、`e_machine`、`e_phentsize`、`e_phoff`、`e_phnum` 与一组 `PT_LOAD`；节头表运行期**从不被读**，只服务链接器、`readelf -S`、`objdump -d` 与调试器。删掉节表可把文件压到 132 字节，代价是 `objdump -d` 失效：

退化为裸二进制模式：`objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=0x400000 --start-address=0x400078 --stop-address=0x400084 mini.elf`。
`--adjust-vma` 让显示地址等于真实 VA，`--start/--stop-address` 把窗口限在入口，避免把 0x1000 空洞解成 `add %al,(%rax)`。

---

## 攻击链与解题流程

### Step 1：判定是否真需要手拼

**前提**：刚拿到附件，未做任何分析。

```bash
file ./chall && xxd -l 64 ./chall && readelf -hW ./chall | tail -8
```

**失败分支**：`readelf: Error: Not an ELF file` → 附件是压缩包或 base64，先 `file`/`base64 -d` 还原再回本步；若 `file` 报 `dynamically linked` 且段正常，回常规 ROP/堆路线。手拼只在"要交付 ELF"、"只有 Python"、"需非常规段布局绕校验"三种场景划算。

### Step 2：写 64 字节头 + 56 字节程序头

**前提**：已确认目标 x86-64 小端、`ET_EXEC` 固定基址。

```bash
python3 -c "import struct;e=b'\x7fELF'+bytes([2,1,1,0])+b'\x00'*8;print(len(struct.pack('<16sHHIQQQIHHHHHH',e,2,0x3e,1,0x400078,64,0,0,64,56,1,64,0,0)),len(struct.pack('<IIQQQQQQ',1,5,0,0x400000,0x400000,132,132,0x1000)))"
```

**失败分支**：`len(h)` 为 72 → 格式串漏了 `<`，`struct` 做了原生对齐填充。

### Step 3：由 e_phnum 推导入口与总长

**前提**：段数已定，头部+程序头占据区间已知。

```bash
python3 -c "print('entry=0x%x total=132 (0x84)' % (0x400000+64+56))"
```

数字全由 `sizeof(Ehdr)+sizeof(Phdr)` 推导，改 `e_phnum` 时不必手改 `0x78`。

**失败分支**：加了第二个程序头却仍写 `e_entry=0x400078` → 入口落在程序头中间，执行 `7f 45` 必 `SIGSEGV`。

### Step 4：三重验证（结构 / 指令 / 行为）

**前提**：`mini.elf` 已落盘。

```bash
readelf -hW ./mini.elf | grep -E "Entry|Number of program"
readelf -lW ./mini.elf | sed -n '/Program Headers/,+4p'
objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=0x400000 \
        --start-address=0x400078 --stop-address=0x400084 ./mini.elf
./mini.elf; echo "exit=$?"
```

**失败分支**：`strace -f ./mini.elf` 打 `execve(...) = -1 ENOEXEC` 是头/段问题（回 Step 2）；直接 `SIGSEGV` 是指令/入口问题（回 Step 3）；`readelf -l` 显示 `FileSiz 0x0` 说明 `p_filesz`(0x20) 与 `p_memsz`(0x28) 写反。

### Step 5：注入与劫持

**前提**：已有可运行的基座 ELF，要让内核执行后加的代码。

```bash
python3 demo2.py                       # 追加 PT_LOAD + 改 e_entry，见"最小可复现示例"
readelf -hW inject.elf | grep Entry    # Entry point address: 0x402000
readelf -lW inject.elf | grep LOAD
objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=0x401000 \
        --start-address=0x402000 --stop-address=0x402026 inject.elf
```

只改 `e_entry`（8 字节，位于 `0x18`）也能劫持，前提是文件里已有可执行字节（原 `_start`、`0x90` 填充洞、字符串区）：

```bash
python3 -c "import struct;d=bytearray(open('inject.elf','rb').read());struct.pack_into('<Q',d,0x18,0x402000);open('inject.elf','wb').write(d)"
```

**失败分支**：新段正常但行为仍是旧代码 → 只加了程序头没改 `e_entry`，程序头是"描述"不是"跳转表"；若校验器锁死 `e_entry`，把原 `_start` 12 字节原地改成 `jmp 0x402000`（`e9 fb 1f 00 00`）。

---

## 常见变体与绕过

- **ELF32 / i386**：`sizeof(Elf32_Ehdr)=52`，`e_entry` 在 `0x18` 但只 4 字节；`sizeof(Elf32_Phdr)=32`，字段序 `p_type 0x00, p_offset 0x04, p_vaddr 0x08, p_paddr 0x0c, p_filesz 0x10, p_memsz 0x14, p_flags 0x18, p_align 0x1c`（flags 在末尾），格式串 `<16sHHIIIIIHHHHHH` / `<IIIIIIII`。
- **动态 ELF 与 PIE**：必须加 `PT_INTERP`(type=3) 指向 `/lib64/ld-linux-x86-64.so.2` 与 `PT_DYNAMIC`(type=2)；`e_type=3` 时 `p_vaddr` 常从 `0` 起、内核在 `ELF_ET_DYN_BASE` 附近随机化，不能用绝对立即数寻址。CTF 里更划算的是静态链接后 `objcopy` 裁剪。
- **校验器只查节表**：多数校验脚本用 `pyelftools` 的 section 接口判断"合法 ELF"，`e_shnum=0` 的段视角文件能让这类检查抛异常或跳过。

---

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 安装命令 | 本机实测 |
|---|---|---|---|
| Python | 3.12.6 | `apt-get install -y python3` | 是（本机解释器名 `python`，3.12.6；文中统一写 `python3`） |
| binutils / objdump / readelf | 2.44 | `apt-get install -y binutils` | 是（BFD 直接读 ELF64，跨平台输出一致） |
| xxd | 9.0 | `apt-get install -y xxd` | 否（本机以 `Format-Hex` 等价替代） |
| gcc | 14.2.0 (MinGW-w64) | `apt-get install -y gcc` | 是（仅用于 `.S`→`.o` 再 `objcopy` 抽字节） |
| Linux 加载器 / qemu-x86_64 | 5.15+ / qemu 8.2 | `apt-get install -y qemu-user` | **否：`./mini.elf` 实跑未验证**，仅完成结构与语义验证 |

### 最小可复现示例

`demo1.py` —— 生成 132 字节 `mini.elf`（`_start` 只做 `exit(42)`），回读头部、验段对齐、反汇编，再用 20 行解释器执行机器码（本机无 Linux 加载器，以此替代实跑）：

```python
#!/usr/bin/env python3
# 手工构造最小 ELF64 可执行体：_start 只调用 exit(42)，纯标准库
import os, shutil, struct, subprocess
BASE, EH, PH = 0x400000, 64, 56                      # 基址 / sizeof(Ehdr) / sizeof(Phdr)
CODE = bytes.fromhex("b83c000000bf2a0000000f05")      # mov eax,60; mov edi,42; syscall
ENTRY, TOTAL = BASE + EH + PH, EH + PH + 12          # 0x400078 / 132
EI = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8  # ELFCLASS64 / LSB / EV_CURRENT
ehdr = struct.pack("<16sHHIQQQIHHHHHH", EI, 2, 0x3E, 1, ENTRY, EH, 0, 0, EH, PH, 1, 64, 0, 0)
phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, BASE, BASE, TOTAL, TOTAL, 0x1000)
open("mini.elf", "wb").write(ehdr + phdr + CODE)
os.chmod("mini.elf", 0o755)
raw = open("mini.elf", "rb").read()
(i, ty, em, _, ep, pho, sho, _, ehs, pes, phn, _, _, _) = struct.unpack("<16sHHIQQQIHHHHHH", raw[:64])
print("ident=%r class=%d data=%d type=0x%x machine=0x%x entry=0x%x" % (i[:4], i[4], i[5], ty, em, ep))
print("phoff=0x%x shoff=%d phnum=%d phentsize=%d ehsize=%d filesize=%d" % (pho, sho, phn, pes, ehs, len(raw)))
for n in range(phn):
    o = pho + n * pes
    t, f, po, pv, pp, fs, ms, al = struct.unpack("<IIQQQQQQ", raw[o:o + PH])
    print("PH[%d] type=0x%x flags=%d off=0x%x vaddr=0x%x filesz=%d memsz=%d align=0x%x ok=%s"
          % (n, t, f, po, pv, fs, ms, al, po % al == pv % al))
if shutil.which("objdump"):
    d = subprocess.run(["objdump", "-d", "-M", "intel", "mini.elf"], capture_output=True, text=True).stdout
    if "syscall" not in d:                           # 无节表时 -d 什么都不输出
        print("[objdump -d] empty (no section headers) -> -D -b binary")
        d = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                            "--adjust-vma=0x400000", "--start-address=0x400078",
                            "--stop-address=0x400084", "mini.elf"], capture_output=True, text=True).stdout
        d = "\n".join(l for l in d.splitlines() if l.strip() and "file format" not in l)
    print(d.rstrip())

def run(code, r):                                     # 极简解释器：只认 mov r32,imm32 与 syscall
    pc, N = 0, ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
    while pc < len(code):
        op = code[pc]
        if 0xB8 <= op <= 0xBF:
            r[N[op - 0xB8]] = struct.unpack("<I", code[pc + 1:pc + 5])[0]; pc += 5
        elif code[pc:pc + 2] == b"\x0f\x05":
            if r.get("rax") == 60:
                return r["rdi"]
            pc += 2
        else:
            raise SystemExit("bad op 0x%02x @%d" % (op, pc))
print("exit(%d) => shell sees $? = %d" % (run(CODE, {}), run(CODE, {})))
```

```bash
# 期望输出:（python3 demo1.py，Python 3.12.6 + binutils 2.44 实跑）
ident=b'\x7fELF' class=2 data=1 type=0x2 machine=0x3e entry=0x400078
phoff=0x40 shoff=0 phnum=1 phentsize=56 ehsize=64 filesize=132
PH[0] type=0x1 flags=5 off=0x0 vaddr=0x400000 filesz=132 memsz=132 align=0x1000 ok=True
[objdump -d] empty (no section headers) -> -D -b binary
Disassembly of section .data:
0000000000400078 <.data+0x78>:
  400078:	b8 3c 00 00 00       	mov    eax,0x3c
  40007d:	bf 2a 00 00 00       	mov    edi,0x2a
  400082:	0f 05                	syscall
exit(42) => shell sees $? = 42
```

`demo2.py` —— 追加第二个 `PT_LOAD`（`off=0x1000`、`vaddr=0x402000`）注入 31 字节 stage2 与 `"PWNED\n"`，并把 `e_entry` 从 `0x4000b0` 改指 `0x402000`：

```python
#!/usr/bin/env python3
import struct
EH, PH, B0, B1 = 64, 56, 0x400000, 0x402000
ORIG = bytes.fromhex("b83c000000bf2a0000000f05")                        # 原 _start: exit(42)
ST2 = bytes.fromhex("b801000000bf01000000be20204000ba060000000f"
                    "0531ffb83c0000000f05")                             # write(1,0x402020,6); exit(0)
ST2 += b"\x90" * (0x20 - len(ST2))                                     # 补齐 0x20
SEG = ST2 + b"PWNED\n"                                                 # 38 = 0x26
HDR = EH + 2 * PH                                                      # 2 个程序头 = 176 = 0xB0
ei = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
eh = struct.pack("<16sHHIQQQIHHHHHH", ei, 2, 0x3E, 1, B1, EH, 0, 0, EH, PH, 2, 64, 0, 0)
p0 = struct.pack("<IIQQQQQQ", 1, 5, 0, B0, B0, HDR + len(ORIG), HDR + len(ORIG), 0x1000)
p1 = struct.pack("<IIQQQQQQ", 1, 5, 0x1000, B1, B1, len(SEG), len(SEG), 0x1000)
img = eh + p0 + p1 + ORIG
img += b"\x00" * (0x1000 - len(img)) + SEG                             # 空洞 + 第二个段
open("inject.elf", "wb").write(img)
print("bytes=%d size=0x%x entry=0x%x" % (len(img), len(img), B1))
for i, (o, va, fs) in enumerate([(0, B0, HDR + len(ORIG)), (0x1000, B1, len(SEG))]):
    print("LOAD[%d] off=0x%x vaddr=0x%x filesz=%d align_ok=%s"
          % (i, o, va, fs, o % 0x1000 == va % 0x1000))
print("code@0x%x = %s" % (B1, img[0x1000:0x1000 + len(ST2)].hex()))
print("msg @0x%x = %r" % (B1 + 0x20, bytes(img[0x1020:0x1026])))
```

```bash
# 期望输出:（python3 demo2.py 实跑；末行由 readelf 单独执行）
bytes=4134 size=0x1026 entry=0x402000
LOAD[0] off=0x0 vaddr=0x400000 filesz=188 align_ok=True  LOAD[1] off=0x1000 vaddr=0x402000 filesz=38 align_ok=True
code@0x402000 = b801000000bf01000000be20204000ba060000000f0531ffb83c0000000f0590
msg @0x402020 = b'PWNED\n'
# readelf -hW inject.elf | grep Entry  ->  Entry point address: 0x402000
```

真机执行（本文未实测，需 Linux 或 `qemu-x86_64`）：`./mini.elf; echo $?` 期望 `42`；`./inject.elf` 期望先打 `PWNED` 再 `exit 0`。

---

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 头总长 72 而非 64 | 格式串缺 `<`，被原生对齐填充 | `assert len(ehdr) == 64` |
| `Exec format error`，`strace` 见 `ENOEXEC` | 段对齐不成立，或 `e_phentsize != 56` | `readelf -lW` 看 `Offset/VirtAddr` 页内偏移是否相等 |
| 段映射成功但入口即 `SIGSEGV` | `e_entry` 落在头部字节或 0x00 空洞 | `objdump -D --adjust-vma --start-address=<entry>` 看首字节 |
| 注入段存在但行为不变 | 只加程序头没改 `e_entry` | `readelf -hW \| grep Entry`；GDB 里 `x/2i $e_entry` |
| `objcopy` 抽出的 stub 跑到 `mov esi,0` | 用了 `lea rsi,[rip+msg]`，RIP 位移是重定位项 | `objdump -dr stage2.o` 查 `R_X86_64_PC32`/`PLT32`，改绝对立即数 |

## 进阶方向

1. **压缩到极限**：`e_phoff` 指 `0x04` 与头部重叠、只留一个 32 位兼容段，可做出 < 90 字节的 ELF，绕过"文件长度 < 100 字节"类校验。
2. **自写 ELF 校验器**：用 40 行 Python 复刻 `load_elf_binary()` 的前置检查（魔数、`e_phentsize`、PT_LOAD 对齐、`e_entry` 落在段内），比反复 `strace` 快。
3. **`PT_NOTE` 注入**：把 `PT_NOTE` 改名成 `PT_LOAD` 是常见 ELF 感染手法，本文的 `struct.pack_into` 可直接套用（只改 `p_type` 与 `p_vaddr/p_flags`）。
4. **`e_entry` 与 `AT_ENTRY`**：内核通过辅助向量把 `e_entry` 交给 `ld.so`，动态链接时实际跳转由它决定——"改了 entry 却不生效"的根因。

## 参考来源

- [System V ABI — ELF Header](https://refspecs.linuxfoundation.org/elf/gabi4+/ch4.eheader.html) —— 访问于 2026-12-04
- [System V ABI — Program Header Table](https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.pheader.html) —— 访问于 2026-12-04
- [man 5 elf — ELF 文件格式](https://man7.org/linux/man-pages/man5/elf.5.html) —— 访问于 2026-12-04
- [Linux 内核 fs/binfmt_elf.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/fs/binfmt_elf.c) —— 访问于 2026-12-04
- [x86-64 系统调用号表 syscall_64.tbl](https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl) —— 访问于 2026-12-04
- [GNU binutils — objdump 手册](https://sourceware.org/binutils/docs/binutils/objdump.html) —— 访问于 2026-12-04
- [Teensy ELF: 极简可执行文件构造](http://www.muppetlabs.com/~breadbox/software/tiny/teensy.html) —— 访问于 2026-12-04
- [x86-64 psABI（System V ABI AMD64 草案）](https://gitlab.com/x86-psABIs/x86-64-ABI) —— 访问于 2026-12-04
