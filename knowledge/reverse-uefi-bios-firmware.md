---
title: CTF Reverse - UEFI/BIOS 固件逆向
categories:
  - reverse
topics:
  - FV/FFS/Section 层级
  - SPI flash 与 capsule
  - UEFITool 与 uefi-firmware-parser
  - Secure Boot PK/KEK/db
  - SMM 与 SMRAM
  - NVRAM 与 ACPI 表
  - QEMU OVMF 仿真
signals:
  - _FVH
  - .fd / .rom / .cap
  - 8C8CE578-8A3D-4F1C-9935-896185C32DD3
  - PE32+ / TE 镜像
  - OVMF
  - SmmCommunicate
load_when: 题目给 4/8/16MB 的 .fd/.bin/.rom/.cap 固件镜像，或涉及 Secure Boot、SMM、NVRAM 时使用。
---

# CTF Reverse - UEFI/BIOS 固件逆向

> **适用版本**: UEFI PI 1.6–1.8、EDK II、UEFITool 0.28+/A 系列、Ghidra 11.x、QEMU 8.x + OVMF
> **最后更新**: 2026-11-29
> **覆盖**: FV/FFS/Section 字段级结构、SPI flash 与 capsule、Secure Boot 变量、SMM/SMRAM、NVRAM/ACPI、OVMF 仿真、CTF flag 藏点
> **参考**: PI 规范的结构定义（EDK2 头文件）、UEFITool/uefi-firmware-parser、UIUCTF 2022 SMM Cowsay 题解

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

- 文件大小是 4/8/16/32 MB 的 2 的幂，`file` 报 `data` 而非可执行格式。
- 十六进制里能搜到 `_FVH`（`5F 46 56 48`），一个镜像常有多份 FV。
- 出现 FFS2 文件系统 GUID `8C8CE578-8A3D-4F1C-9935-896185C32DD3`。
- `strings` 里有 `UEFI`、`EDK II`、`Setup`、`SecureBoot`、`SmmCommunicate` 等。
- 题目附件含 `OVMF.fd`、`*.cap`、QEMU patch 或 `run.sh`，说明是仿真/利用题。

### 5 分钟检查清单

```bash
binwalk firmware.bin | head -20
grep -abo $'\x5f\x46\x56\x48' firmware.bin | head      # 每个 _FVH 偏移
xxd -s $((offset-0x28)) -l 0x60 firmware.bin           # 看 FV 头
UEFIExtract firmware.bin -o out -m                     # 一次性导出
strings -a firmware.bin | grep -iE "secureboot|setup|smm|password|flag" | head
```

`_FVH` 的偏移减去 0x28 才是 FV 起点（FV 头前 0x28 字节是 ZeroVector + FileSystemGuid）。

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 多个 `_FVH` 且大小不一 | 嵌套 FV（外层含压缩/子卷） | 先解压外层再递归 |
| 某 FV 头部 `FvLength` 与实际不符 | 镜像被裁剪或损坏 | 按 FFS 逐项解析，别信整体长度 |
| 出现 LZMA/Brotli GUID | 压缩卷/压缩段 | 先解压，UEFITool 会自动处理 |
| 全是 PE32+ 模块 | DXE 驱动 | 导出后用 IDA/Ghidra 逐个看 |
| 有 `SmmCommunicate`/`SMI` 字样 | SMM 模块，flag 可能只在 SMM 内可读 | 看 QEMU 设备与 MMIO |
| 有 `PK`/`KEK`/`db` 字样 | Secure Boot 变量/策略 | 结合变量存储分析 |

## 核心知识点

### 1. 镜像层次：SPI → capsule → FV → FFS → Section

- Intel SPI flash：0x00 起是 Flash Descriptor（区域划分：Descriptor/BIOS/ME/GbE/EC），BIOS 区域才是固件主体。
- 升级包：`EFI_CAPSULE_HEADER`{CapsuleGuid(16), HeaderSize(4), Flags(4), CapsuleImageSize(4)}，FMP capsule 常见 GUID `6DCBD5ED-E82D-4C44-BDA1-7194199AD92A`，`Flags` 里 `0x10000`=persist across reset。
- 固件卷 FV：一组 FFS 文件 + 卷头，通常 4KB 对齐。
- FFS 文件：GUID + 类型 + 属性 + 大小 + 状态，内含若干 Section。
- Section：实际载荷（PE32/TE/压缩数据/UI 名/版本）。
- CTF 里最常见的入口就是"从 capsule 或整片 flash 里剥出 DXE 驱动"。

### 2. FV 头字段（偏移相对 FV 起点）

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 16 | ZeroVector | 全 0 |
| 0x10 | 16 | FileSystemGuid | FFS2=`8C8CE578-...C32DD3`；FFS3=`5473C07A-...E7349A` |
| 0x20 | 8 | FvLength | 卷总长 |
| 0x28 | 4 | `_FVH` | 签名 `5F 46 56 48` |
| 0x2C | 4 | Attributes | 擦除极性等 |
| 0x30 | 2 | HeaderLength | 常见 0x48/0x60 |
| 0x32 | 2 | Checksum | 16 位字累加应为 0 |
| 0x34 | 2 | ExtHeaderOffset | |
| 0x37 | 1 | Revision | `2` |
| 0x38 | 变长 | BlockMap | `NumBlocks(4)+Length(4)`，以 `{0,0}` 结束 |

- 校验：把头部按 16 位无符号字求和（含进位）结果应为 0，快速判断头是否被改。
- `FileSystemGuid` 决定 FFS2 还是 FFS3；FFS3 才支持大文件扩展头。

### 3. FFS 文件与 Section

FFS 头（FFS2，24 字节）：`GUID(16) + IntegrityCheck(2) + Type(1) + Attributes(1) + Size(3, 小端 24 位，含头) + State(1)`。

| 位/值 | 含义 |
| --- | --- |
| Attributes `0x01` LARGE_FILE | `Size` 写 0，后跟 8 字节 ExtendedSize（头变 32 字节，仅 FFS3） |
| Attributes `0x40` | 头校验字节位置；清零时校验值为 `0xAA`（老卷也认 `0x5A`） |
| State `0x07` | 有效/未删除的判定掩码（擦除极性相关） |

File Type：`0x01 RAW`、`0x02 FREEFORM`、`0x03 SECURITY_CORE`、`0x04 PEI_CORE`、`0x05 DXE_CORE`、`0x06 PEIM`、`0x07 DRIVER`、`0x09 APPLICATION`、`0x0A MM(SMM)`、`0x0B FV_IMAGE`、`0x0D MM_CORE`、`0x0F MM_CORE_STANDALONE`、`0xF0 PAD`。

Section 头 4 字节：`Size(3) + Type(1)`；`Size==0xFFFFFF` 表示后接 4 字节 ExtendedSize；Section 之间 4 字节对齐。

| Type | 名称 | 载荷 |
| --- | --- | --- |
| 0x01 | COMPRESSION | `UncompressedLength(4)+CompressionType(1)`，0=none 1=Tiano |
| 0x02 | GUID_DEFINED | `GUID(16)+DataOffset(2)+Attributes(2)`，LZMA/Brotli 都走这里 |
| 0x10/0x11/0x12 | PE32 / PIC / TE | 可执行映像 |
| 0x13/0x1B/0x1C | DXE/PEI/MM DEPEX | 依赖表达式 |
| 0x15 | USER_INTERFACE | UCS-2 模块名字符串 |
| 0x17 | FV_IMAGE | 嵌套卷 |
| 0x19 | RAW | 原始数据（ACPI、NVRAM 常用） |

- LZMA GUID `EE4E5898-3914-4259-9D6E-DC7BD79403CF`；Brotli GUID `3D532050-5CDA-4FD0-879E-0F7F630D5AFB`。
- 顶层 FV 末尾常有 GUID `1BA0062E-C779-4582-8566-336AE8F78F09` 的卷顶文件，必须结束在卷最后一字节。

### 4. Secure Boot：PK / KEK / db

- 变量：`PK`（Platform Key）、`KEK`（Key Exchange Key）、`db`（允许的签名者）、`dbx`（吊销）。
- 处于 Setup Mode 时 `PK` 为空，可写入自己的 PK 从而接管；用户模式只能由 PK 私钥签名的更新生效。
- 变量更新是 `EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS` 的认证变量，载荷带时间戳 + PKCS7 签名。
- `db` 内容是 `EFI_SIGNATURE_LIST` 数组：`SignatureType(16)+SignatureListSize(4)+SignatureHeaderSize(4)+SignatureSize(4)`；常见类型 `EFI_CERT_X509_GUID`（`A5C059A1-94E4-4AA7-87B5-AB155C2BF072`）、`EFI_CERT_SHA256_GUID`（`C1C41626-504C-4092-ACA9-41F936934328`）。
- CTF 里 Secure Boot 更多是"挡住你改固件/加载自签驱动"，而不是 flag 本体。

### 5. SMM / SMRAM

- SMM 是 Ring -2：SMI 触发后 CPU 保存状态到 SMRAM，跳到 SMI handler，`rsm` 返回。
- 早期 SMRAM 在 `0xA0000`（legacy），现代用 TSEG（由 `TSEGMB` 等寄存器划定），操作系统不可见。
- 每个 SMI handler 以 GUID 注册；非 SMM 代码用 `EFI_SMM_COMMUNICATE_HEADER{HeaderGuid(16), MessageLength(8), Data[]}` 经 `mSmmCommunication->Communicate` 进入。
- 典型漏洞：`SmmCopyMemToSmram` 等"拷入 SMRAM"的函数不校验长度，越界覆盖函数指针/栈，进而在 SMM 内 ROP。
- SMM 内不能直接读普通内存：需要页表映射或 `SmmClearMemoryAttributes` 去掉 `EFI_MEMORY_RP`（`0x2000`）。

### 6. NVRAM 与 ACPI

- NVRAM 变量存储在固件的 FV 里（通常是一个专门的 FFS 文件），UEFITool 可整块导出。
- Setup 变量（如 `Setup`/`SecureBoot`）常常是二进制结构，需结合 HII/IFR 或驱动代码解析。
- ACPI 表以 RAW Section 形式存在，导出后 `iasl -d` 反汇编可读 DSDT/SSDT。
- 固件里还可能有 ME 区域、EC 固件，CTF 一般不深挖，除非题目明示。

## 攻击链与解题流程

### Step 1：判镜像类型

```bash
file fw.bin; ls -l fw.bin
python3 - <<'PY'
b=open("fw.bin","rb").read()
print(len(b), hex(len(b)))
print(b.find(b"_FVH"))
PY
```

长度不是 2 的幂且无 `_FVH` → 可能是 capsule、被截断的 BIOS 区、或加密固件。

### Step 2：结构解析

```bash
UEFIExtract fw.bin -o out -m      # 导出全部 file/section，保留树
UEFIFind fw.bin body list | head  # 按名字/内容查找
uefi-firmware-parser -b -e -o out2 fw.bin
```

失败分支：UEFITool 报 `parseFile: invalid FV` → 试试 `-b` 暴力扫描（uefi-firmware-parser），或在 `_FVH` 前后手工切。

### Step 3：解压与递归

- 找到 `Type=0x01` 的 COMPRESSION 段：UEFITool 右键 `Extract body` 已自动解压。
- GUID_DEFINED 里的 LZMA 段：UEFITool 也能自动解；手工可用 `7z`/`lzma` 处理裸流。
- 解压后常得到新的 FV，回到 Step 2 递归，直到全是 PE32/TE。

### Step 4：反汇编

```text
IDA:     直接拖 PE32/PE32+，按 ImageBase 加载；TE 需手动设基址
Ghidra:  PE 加载器自动识别；TE 识别失败就用 Raw Binary，基址取 TE 头 0x18 的 ImageBase
```

- PE32+ magic `0x20B`，PE32 `0x10B`；TE 头签名 `"VZ"`（`56 5A`），`ImageBase` 在 TE 头偏移 0x18。
- 模块名看 UI Section（UCS-2），比文件名可靠。

### Step 5：找 flag

1. `strings -el`（UTF-16LE）与普通 `strings` 双扫，flag 常被拆成多段。
2. 找 `CompareMem`、`AsciiStrCmp`、`StrCmp` 的调用点，往上找输入来源。
3. SMM 题：定位 `SmmCommunicate` 调用与 handler GUID，看 handler 读哪个物理地址。
4. Setup/密码题：找 `Setup` 变量读取与 IFR 表单，密码常被异或或哈希后比较。
5. 看 QEMU patch：自定义 MMIO 设备里往往直接写着真/假 flag 的分支条件。

### Step 6：仿真与动态验证

```bash
qemu-system-x86_64 -m 256 -bios OVMF.fd -net none -serial stdio
# 分离 CODE/VARS 的 OVMF：
qemu-system-x86_64 -drive if=pflash,format=raw,readonly=on,file=OVMF_CODE.fd \
                   -drive if=pflash,format=raw,file=OVMF_VARS.fd -serial stdio
# 调试：加 -s -S，另开 gdb -> target remote :1234
```

- 题目自带 `run.sh` 时优先用它；里面常带 `-kernel`、自定义设备、串口参数。
- 断在 SMM 内：QEMU monitor `info registers` 看 `SMM=1`；没有硬件断点可用 `icebp`（`0xF1`，需 QEMU 支持）。
- 失败分支：OVMF 起不来 → 检查是否用了分离 pflash 却漏了 VARS；或镜像不是 OVMF 兼容格式。

## 常见变体与绕过

- **只有 capsule**：先按 capsule 头切出 payload，再当 FV 解析。
- **Boot Guard / 签名固件**：改一字节就校验失败。CTF 里通常给未签名镜像或 QEMU 仿真，别在真机刷。
- **压缩套娃**：FV→压缩段→FV→压缩段。写脚本递归，别手工点。
- **TE 镜像**：没有标准 PE 头，IDA 直接拖会失败，需按 TE 头手工建段。
- **32 位 PEI 阶段**：`0x10B` PE32，别按 x64 反汇编。
- **SMM-only 逻辑**：普通 DXE 里找不到 flag 读取，必须进 SMM 或看 QEMU 设备。
- **NVRAM 存 flag**：变量被认证保护时，改值无效，只能读或伪造签名（一般不要求）。
- **ACPI 藏数据**：flag 可能在 SSDT 的字符串或 `_DSM` 返回值里。

## 工具与脚本模板

### 扫描并枚举 FV（不依赖 UEFITool）

```python
import struct
b = open("fw.bin", "rb").read()
pos = 0
while True:
    i = b.find(b"_FVH", pos)
    if i < 0: break
    fv = i - 0x28
    length = struct.unpack_from("<Q", b, fv + 0x20)[0]
    guid = b[fv+0x10:fv+0x20].hex()
    print(f"FV @0x{fv:x} len=0x{length:x} guid={guid}")
    pos = i + 4
```

### 导出后用 strings 双扫

```bash
for f in out/**/*.efi out/**/*.pe32; do
  strings -a "$f" | grep -iE "flag|pass|key" && echo "== $f"
  strings -el "$f" | grep -iE "flag|pass|key" && echo "== $f (utf16)"
done
```

### 重打包（改完要修校验）

```bash
# edk2 BaseTools 环境
GenFfs -t EFI_FV_FILETYPE_DRIVER -g <FILE_GUID> -o new.ffs -i driver.efi
GenFv -i new.fv -o out.fv     # 内部会重算 FV checksum
```

改 FFS 内容后必须重算 FFS 头校验与 FV 头 checksum，否则 UEFITool 报错、真机不启动。

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 把 `_FVH` 当 FV 起点 | 头部字段全错位 | FV 起点 = `_FVH` 偏移 - 0x28 |
| 忽略 FFS3 大文件头 | 后续文件全错位 | 看 Attributes 的 `0x01` 位与 Size 是否为 0 |
| 手动解 Tiano 压缩 | 解出错数据 | 交给 UEFITool，或先确认算法 |
| TE 当 PE 加载 | 反汇编全是垃圾 | 检查签名 `VZ`，按 TE 头设基址 |
| 用镜像文件偏移当地址 | 交叉引用对不上 | 地址 = ImageBase + RVA，与文件偏移分离 |
| 改固件不重算校验 | 仿真/真机拒绝加载 | 重算 FV/FFS 校验后再试 |

确认假设：先只解析结构（不执行），用 UEFITool 的树与自己的脚本输出互相对照；一致后再进反汇编。

## 进阶方向

- SMI handler fuzzing：枚举 handler GUID，构造畸形 `CommBuffer`。
- SMM 沙箱逃逸与 SMRAM 保护（`SMM_CODE_CHK`、SPI 保护）。
- Boot Guard/测量启动（TPM PCR）与固件供应链。
- UEFI 变量攻击（SecureBoot 变量篡改、`dbx` 绕过）。
- 用 Qiling/QEMU 插件对 DXE 驱动做指令级仿真与符号执行。

## 参考来源

- [PI Firmware Volume 结构定义（EDK2 PiFirmwareVolume.h）](https://raw.githubusercontent.com/tianocore/edk2/master/MdePkg/Include/Pi/PiFirmwareVolume.h) — 访问于 2026-11-29
- [UEFITool](https://github.com/LongSoft/UEFITool) — 访问于 2026-11-29
- [uefi-firmware-parser](https://github.com/theopolis/uefi-firmware-parser) — 访问于 2026-11-29
- [UIUCTF 2022 SMM Cowsay 1/2 题解](https://pagabuc.me/blog/smm-cowsay-1-and-2-uiuctf-2022) — 访问于 2026-11-29
- [TianoCore EDK II 官网](https://www.tianocore.org/) — 访问于 2026-11-29
- [OpenSecurityTraining2 Arch4001（SMM 章节）](https://p.ost2.fyi/courses/course-v1:OpenSecurityTraining2+Arch4001_x86-64_RVF+2021_v1/) — 访问于 2026-11-29
- [OVMF 构建描述 OvmfPkgX64.dsc（SECURE_BOOT_ENABLE / SMM_REQUIRE 开关）](https://raw.githubusercontent.com/tianocore/edk2/master/OvmfPkg/OvmfPkgX64.dsc) — 访问于 2026-11-29
