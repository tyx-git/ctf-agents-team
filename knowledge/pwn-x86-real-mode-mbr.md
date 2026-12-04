---
title: x86 实模式与 MBR 引导扇区 pwn
categories: ["pwn"]
topics:
  - 实模式段:偏移寻址与 1MB 回绕
  - A20 门、GDT 与 CR0.PE 进入保护模式
  - MBR 512 字节布局、0x55AA 签名与 0x1BE 分区表
  - BIOS 中断 INT 10h / INT 13h / INT 16h 寄存器约定
  - QEMU raw 镜像调试与 nasm/objdump 16 位反汇编
  - 16 位代码中定位 flag、绕过硬编码校验与逐字节回显
signals:
  - 512 bytes
  - "0x55aa"
  - mbr
  - real mode
  - "0x7c00"
  - int 0x13
  - nasm -f bin
  - segment:offset
load_when: 题目给的是 512 字节裸镜像或纯 16 位汇编，需要在实模式下定位/回显数据时
---

# x86 实模式与 MBR 引导扇区 pwn

> **适用版本**: x86 (i386/i686 兼容)、NASM 2.15+、QEMU 6.0+、binutils 2.35+
> **最后更新**: 2026-12-04
> **覆盖**: 实模式分段寻址、A20/GDT 切换、MBR 与分区表、BIOS 中断约定、16 位静态逆与动态调试、从引导扇区取 flag 的链路
> **参考**: OSDev Wiki、Intel SDM Vol.1/Vol.3、NASM 手册、QEMU 系统模拟手册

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

### 第一信号

- 文件大小正好 512 字节，或 512 的整数倍且末尾两字节是 `55 AA`
- `file` 报 `DOS/MBR boot sector`；`xxd -s 0x1be` 附近能看到 4 组 16 字节分区项
- 反汇编出现大量 `add [eax], al` 类无效指令 —— 16 位代码被按 32 位解码
- 字符串只有几十字节，且含 `Wrong`、`Correct`、`flag`、`password`
- 附件名 `boot.bin` / `mbr.bin` / `disk.img`，题面提到 `qemu-system-i386`

### 5 分钟检查清单

```bash
file ./boot.bin                    # DOS/MBR boot sector?
stat -c %s ./boot.bin              # 512 的整数倍?
xxd -s 0x1fe -l 2 ./boot.bin       # 应为 55aa
xxd -s 0x1b8 -l 72 ./boot.bin      # 磁盘签名 + 保留 + 4 个分区项
xxd -l 48 ./boot.bin               # 入口前几条指令
strings -a -t x ./boot.bin         # 明文提示与疑似密文
objdump -D -b binary -m i386 -M intel,addr16,data16 \
        --adjust-vma=0x7c00 ./boot.bin | head -80
```

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 反汇编全是无效指令 | 被按 32 位解码 | 加 `-M addr16,data16` 或 `ndisasm -b 16` |
| 出现 `int 0x16` | 有键盘输入逻辑 | 顺缓冲区地址找 `cmp` 循环 |
| `int 0x13` 且 `AL=2` | 二级 stage 加载 | 用整盘镜像按 LBA 定位 stage2 |
| 出现 `mov cr0` / `lgdt` | 会进保护模式 | 跑通 A20+GDT 后在 32 位下逆 |
| 只有 `out 0x3f8, al` | 输出到串口 | QEMU 加 `-serial stdio` |

## 核心知识点

### 段:偏移 = seg << 4 + off

- 物理地址 = 段值 × 16 + 偏移；段与偏移各 16 位，单窗口 64KB
- 上电 `CS:IP = FFFF:0000` → `0xFFFF0`（BIOS ROM）；BIOS 把首扇区读到 `0000:7C00` 再远跳
- 因此链接地址是 `0x7C00`，反汇编要 `--adjust-vma=0x7c00` 才对得上绝对跳转
- A20 关闭时地址在 1MB 处回绕：`FFFF:0010` 与 `0000:0000` 同址
- 常见搬运：`mov ax,0x07c0` / `mov ds,ax` 后用 `0x0000` 起偏移；或 `xor ax,ax` 直接 `0x7c00` 级偏移
- 段超越前缀 `es:` `cs:` `ss:`；字符串指令默认 `ds:si → es:di`
- 栈是 `ss:sp`，`push word` 压 2 字节；16 位无 ABI，参数靠寄存器或固定内存

### A20 门与进入保护模式

- 开 A20 三条路：端口 `0x92` bit1（Fast A20）、键盘控制器 `0x64/0x60`、`INT 15h AX=0x2401`
- `lgdt [gdtr]` 装载，`gdtr` 是 6 字节：2 字节 limit + 4 字节 base
- 描述符 8 字节：`limit15:0 | base15:0 | base23:16 | access | limit19:16+flags | base31:24`
- 代码段 access=0x9A、数据段 0x92；选择子 `0x08`/`0x10`（RPL=0、TI=0）
- 顺序：`cli` → `lgdt` → `mov eax,cr0` / `or eax,1` / `mov cr0,eax` → `jmp 0x08:pm_entry` 刷 CS
- 回实模式：清 `cr0.PE` 后远跳回实模式段，并恢复 `idtr` 与 `ss:sp`

### MBR 512 字节布局

| 偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0x000 | 440 | 引导代码 |
| 0x1B8 | 4 | 磁盘签名 |
| 0x1BC | 2 | 保留，通常 `00 00` |
| 0x1BE | 64 | 4 个分区项，每项 16 字节 |
| 0x1FE | 2 | 签名 `55 AA` |

分区项内部（16 字节）：

| 项内偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0x00 | 1 | 状态：`0x80` 活动 |
| 0x01 | 3 | 起始 CHS |
| 0x04 | 1 | 类型（0x83 Linux、0x07 NTFS） |
| 0x05 | 3 | 结束 CHS |
| 0x08 | 4 | 起始 LBA（小端） |
| 0x0C | 4 | 扇区数（小端） |

- 可用代码仅 446 字节，稍复杂就得二级加载：`INT 13h AH=02` 读后续扇区到 `0x7E00`/`0x8000`
- 分区表的非活动项、CHS 字段、磁盘签名也可能被塞密文或 flag 片段

### BIOS 中断寄存器约定

- `INT 10h AH=0x0E`：`AL`=字符、`BH`=页号、`BL`=属性；`AH=0x13` 写串用 `ES:BP`、`CX`=长、`DH/DL`=行列
- `INT 13h AH=0x02`：`AL`=扇区数、`CH`=柱面低 8、`CL`=扇区号|柱面高 2、`DH`=磁头、`DL`=盘号、`ES:BX`=缓冲
- `INT 13h` 返回：成功 `CF=0`，失败 `CF=1` + `AH`=错误码；`AH=0x00` 复位，`AH=0x42` 用 `DS:SI` 指 DAP
- `INT 16h AH=0x00`：阻塞取键 → `AH`=扫描码、`AL`=ASCII；`AH=0x01`：`ZF=1` 表示无键
- 这些中断会破坏 `AX`/`CF`，循环内每轮重设参数（尤其 `AL/CX`）
- 从 MBR 进入时 `DL` 已是启动盘号，别覆盖，否则二级加载读错盘

### 构建、反汇编与 QEMU 调试

- 汇编：`nasm -f bin boot.asm -o boot.bin`；源码 `org 0x7C00`、`times 510-($-$$) db 0`、末尾 `dw 0xAA55`
- 反汇编：`objdump -D -b binary -m i386 -M intel,addr16,data16 --adjust-vma=0x7c00 boot.bin`
- `-M addr16,data16` 强制 16 位解码，缺了就是垃圾指令
- 备选 `ndisasm -b 16 -o 0x7c00 boot.bin`（nasm 自带，对 16 位更友好）
- 运行：`qemu-system-i386 -drive format=raw,file=./boot.bin,if=floppy -display curses`
- `INT 10h` 输出在 VGA 上，纯终端要 curses 才看得见
- 调试：`-s -S` 开 gdb stub，`gdb -ex 'set architecture i8086' -ex 'target remote :1234' -ex 'b *0x7c00'`
- 跟踪：`-d in_asm,cpu -D qemu.log` 记录翻译块，适合看自修改代码
- 镜像不足 512 的整数倍时用 `dd` 补齐；`if=floppy` 与 `-hda` 的 `DL` 是 0x00 与 0x80

### 16 位代码里找 flag / 绕校验

- 静态主线：`INT 16h` 取键 → 存入 `ds:0x7Cxx` → 循环 `cmp byte [bx], imm8` → 不等则打印 `Wrong` 后 `hlt`
- 硬编码口令多以立即数散落在 `cmp` 里，或集中在一个数据区被 `lodsb` 逐字节取出
- 常见混淆：`xor al,k` / `rol al,n` / `sub al,c`，抄下操作数用 python 链式逆算
- 逐字节回显型（每输一字节就报对错）可侧信道爆破，先 patch 成一次读入再观察
- 校验失败分支紧邻成功串地址，patch `jne` 最快，但题目通常要求给出正确口令
- 成功串若由多段 `INT 10h AH=0x13` 拼出，需按调用顺序拼接

## 攻击链与解题流程

### Step 1 判定容器格式与加载地址

```bash
file ./boot.bin
stat -c %s ./boot.bin
xxd -s 0x1fe -l 2 ./boot.bin
xxd -s 0x1b8 -l 72 ./boot.bin
```

**前提**：附件是裸二进制或整盘镜像。
**失败分支**：若报 ELF/PE，说明是宿主 loader 而非镜像，需 `binwalk -e` 抽出内嵌扇区。

### Step 2 转成可读反汇编

```bash
objdump -D -b binary -m i386 -M intel,addr16,data16 \
        --adjust-vma=0x7c00 boot.bin > dis.txt
ndisasm -b 16 -o 0x7c00 boot.bin | head -40
```

**前提**：镜像以 0x7C00 加载（标准 MBR）。
**失败分支**：出现 `pop ss`、`les` 连篇说明起始偏移不是 0，先按分区表算 LBA 再单独反汇编该偏移。

### Step 3 定位输入与比较点

```bash
grep -n -iE 'int +0x16|int +16h' dis.txt
grep -n -E 'cmp' dis.txt | head -40
grep -n -E 'int +0x10' dis.txt
```

**前提**：程序用 BIOS 键盘中断读输入。
**失败分支**：找不到 `int 0x16` → 可能直接读端口 `0x60`，或在保护模式用自定义 IDT；改动态调试下硬件断点。

### Step 4 还原校验算法

```bash
python3 - <<'PY'
data = open('boot.bin','rb').read()
key = bytes([0x5a,0x13,0x2f,0x41])          # 从 dis.txt 抄的立即数
print(bytes(b ^ k for b, k in zip(data[0x40:0x44], key)))
PY
```

**前提**：比较发生在字节粒度且无自修改。
**失败分支**：遇到运行时解密（读入后再改自身），在 QEMU 里对解密后的地址 `x/64bx` dump，或用 `-d in_asm` 抓真实指令流。

### Step 5 回显/交付

```bash
qemu-system-i386 -drive format=raw,file=./boot.bin,if=floppy -display curses
```

**前提**：需要交互验证口令。
**失败分支**：`INT 10h` 输出不进 stdio → 加 `-display curses`；只写串口则加 `-serial stdio`；无图形时把成功串打印 patch 到端口 `0x3F8`。

## 常见变体与绕过

- **二级 stage 加载**：MBR 只做引导，逻辑在 LBA 1+；必须拿整盘镜像按分区表切出 stage2
- **保护模式外壳**：先过 A20 + GDT + 远跳，再在 32 位段里逆，objdump 改用 32 位解码
- **串口 / VGA 直写**：写 `0x3F8` 需 `-serial stdio`；写 `0xB8000` 需 curses 或按显存布局手动解码
- **反调试**：读 `0x40:0x6C` BIOS tick 计时或检测调试寄存器，静态逆时直接 nop 判断
- **数据藏在分区表**：未用分区项、CHS 字段、`0x1B8` 磁盘签名常被塞密钥
- **镜像对齐**：`-drive format=raw` 时非 512 整数倍会被 QEMU 拒绝或截断

## 工具与脚本模板

构建 + 反汇编 + 运行：

```bash
#!/bin/bash
set -e
SRC=${1:-boot.asm}
nasm -f bin "$SRC" -o /tmp/boot.bin
stat -c 'size=%s' /tmp/boot.bin
xxd -s -2 -l 2 /tmp/boot.bin
objdump -D -b binary -m i386 -M intel,addr16,data16 \
        --adjust-vma=0x7c00 /tmp/boot.bin | sed -n '1,120p'
qemu-system-i386 -drive format=raw,file=/tmp/boot.bin,if=floppy \
                 -display curses -no-reboot
```

从反汇编抽 `cmp` 立即数候选口令：

```python
#!/usr/bin/env python3
import re, sys
txt = open(sys.argv[1] if len(sys.argv) > 1 else 'dis.txt').read()
pat = r'cmp\s+(?:byte\s+)?(?:\[[^\]]+\]|al|ax),\s*(0x[0-9a-f]+|\d+)'
vals = [int(m.group(1), 0) & 0xff for m in re.finditer(pat, txt)]
print('bytes:', ' '.join(f'{b:02x}' for b in vals))
print('ascii:', bytes(c for c in vals if 32 <= c < 127))
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 反汇编全错位 | 未指定 16 位尺寸 | 加 `-M addr16,data16`，与 `ndisasm` 对照 |
| 跳转目标算不对 | 未设链接地址 | `--adjust-vma=0x7c00` 后看目标是否在镜像内 |
| QEMU 启动即重启 | 缺 `55 AA` 或尾部被覆盖 | `xxd -s -2 -l 2` 检查，`times` 补齐是否写对 |
| `INT 13h` 一直出错 | `DL` 被覆盖 / 未复位 | 保留原始 `DL`，失败先 `AH=0x00` 再重试 |
| 二级加载读到全 0 | LBA/CHS 换算错或镜像不足 | `dd if=disk.img bs=512 skip=N count=1 \| xxd` 核对 |
| 运行但无输出 | 输出走 VGA/串口 | 分别试 `-display curses` 与 `-serial stdio` |
| 口令差一位 | `rol`/`xor` 位数抄错 | python 逐指令重放，与二进制逐字节比对 |

## 进阶方向

- 用 Unicorn 模拟 16 位执行，脱离 QEMU 做批量/符号化爆破
- 手写 stage2 加载器，练 CHS 与 LBA 双路径读取与错误重试
- 对比 MBR 与 GPT 布局（`EFI PART` 头 + 保护性 MBR）
- 在保护模式题目里练分页、`IDT` 与 ring0→ring3 切换
- 用 Ghidra 的 `x86:LE:16:Real Mode` 反编译，与 objdump 交叉验证

## 参考来源

- [Master boot record - Wikipedia](https://en.wikipedia.org/wiki/Master_boot_record)（访问于 2026-12-04）
- [Boot Sequence - OSDev Wiki](https://wiki.osdev.org/Boot_Sequence)（访问于 2026-12-04）
- [Real Mode - OSDev Wiki](https://wiki.osdev.org/Real_Mode)（访问于 2026-12-04）
- [Partition Table - OSDev Wiki](https://wiki.osdev.org/Partition_Table)（访问于 2026-12-04）
- [Global Descriptor Table - OSDev Wiki](https://wiki.osdev.org/Global_Descriptor_Table)（访问于 2026-12-04）
- [NASM Documentation](https://www.nasm.us/doc/)（访问于 2026-12-04）
- [QEMU System Mode Invocation](https://www.qemu.org/docs/master/system/invocation.html)（访问于 2026-12-04）
