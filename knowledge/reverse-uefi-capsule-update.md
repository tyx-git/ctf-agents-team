---
title: CTF Reverse - UEFI Capsule 固件更新逆向
categories: ["reverse"]
topics:
  - EFI_CAPSULE_HEADER 与 capsule 类型
  - FMP 与 ESRT
  - UpdateCapsule 与 CapsuleApp.efi
  - 固件卷还原与签名校验链
  - UEFITool 与 uefi-firmware-parser
  - CTF flag 提取路径
signals:
  - .cap
  - efi_capsule_header
  - 6dcbd5ed
  - esrt
  - updatecapsule
  - capsuleapp
  - _fvh
  - fmp
load_when: 题目给 .cap/.cab/固件更新包，或出现 ESRT、UpdateCapsule、CapsuleApp、capsule GUID 等字样时使用。
---

# CTF Reverse - UEFI Capsule 固件更新逆向

> **适用版本**: UEFI 2.7–2.10、PI 1.6–1.8、EDK II 2022+、UEFITool A/0.28+、uefi-firmware-parser 1.8、Ghidra 11.x
> **最后更新**: 2026-12-04
> **覆盖**: capsule 头字段与类型、FMP/ESRT 关系、UpdateCapsule 调用链、固件卷还原、签名校验链、flag 藏点
> **参考**: UEFI/PI 规范的 Capsule 章节（EDK2 头文件）、Microsoft Learn 固件更新平台文档、UEFITool、uefi-firmware-parser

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

- 扩展名 `.cap`/`.cab`/`.bin`/`.rom`，`file` 报 `data`，大小常是 0x1000 的倍数。
- 文件开头 16 字节是 GUID，紧随 `HeaderSize`、`Flags`、`CapsuleImageSize` 三个 32 位小端整数。
- 常见 GUID：`3B6686BD-0D76-4030-B70E-B5519E2FC5A0`（EFI_CAPSULE_GUID）、`6DCBD5ED-E82D-4C44-BDA1-7194199AD92A`（FMP）。
- `strings` 出现 `CapsuleApp`、`ESRT`、`FMP`、`UpdateCapsule`、`_FVH`；或题目给 Windows 驱动包（`.inf` + `.cat` + `firmware.bin`）。

### 5 分钟检查清单

```bash
file cap.bin; xxd -l 64 cap.bin
python3 -c "
import struct,uuid;d=open('cap.bin','rb').read()
print(uuid.UUID(bytes_le=d[:16]), struct.unpack_from('<III',d,16))"
grep -abo '_FVH' cap.bin | head
strings -a cap.bin | grep -iE 'esrt|fmp|capsule|fwmgmt' | head
```

确认 `CapsuleImageSize <= 文件长度`；不等则是多 capsule 串接或尾部填充。

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `HeaderSize`=0x1C，`Flags` 含 0x20000 | 标准 capsule，载荷紧随其后 | 从 `HeaderSize` 处切出载荷 |
| 多个 capsule 头串接 | capsule 数组（`UpdateCapsule` 收指针数组） | 循环按 `CapsuleImageSize` 前进 |
| 载荷内出现 `_FVH` | 载荷是固件卷 | 按 FV→FFS→Section 递归 |
| 载荷是 TLV / 带 `FMP` 字样 | FMP capsule，内部有 image header | 解 FMP 头定位 image |
| 出现 `ESRT` 表或 `FwClass` | 与 ESRT 条目对得上 | 用 `FirmwareType`/版本查目标 |
| 载荷被压缩（Tiano/LZMA） | 压缩 capsule | UEFITool 自动解，或按 GUID 判算法 |
| 末尾有 PKCS#7 / 证书 | 签名版 capsule | 签名不挡提取，直接切载荷 |

## 核心知识点

### 1. EFI_CAPSULE_HEADER 字段

EDK2 `MdePkg/Include/Uefi/UefiSpec.h` 中的结构：

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 16 | CapsuleGuid | 标识 capsule 类型 |
| 0x10 | 4 | HeaderSize | 头长（含 GUID），标准 capsule 常见 0x1C |
| 0x14 | 4 | Flags | 位掩码，见下 |
| 0x18 | 4 | CapsuleImageSize | 整个 capsule 字节数（含头） |
| 0x1C | 变长 | 载荷 | 从 `HeaderSize` 开始 |

`Flags` 常用位（`CAPSULE_FLAGS_*` 宏）：`0x00010000` PERSIST_ACROSS_RESET、`0x00020000` POPULATE_SYSTEM_TABLE、`0x00040000` INITIATE_RESET。`POPULATE_SYSTEM_TABLE` 只有配合 PERSIST 才合法，且需 `CapsuleGuid` 出现在 `CapsuleTable`。

关键推论：**载荷偏移由 `HeaderSize` 决定，不要硬编码 0x1C**。自定义 capsule 会扩展头（加私有字段），但两个 size 字段语义不变。

### 2. Capsule 类型谱系

- **标准 capsule**：`CapsuleGuid` 任意，载荷无强制结构，由消费方自行解释。
- **FMP capsule**：GUID `6DCBD5ED-E82D-4C44-BDA1-7194199AD92A`，载荷是 `EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER`（`Version`、`EmbeddedDriverCount`、`PayloadItemCount`），后跟若干 `EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER`（`UpdateImageTypeId`、`UpdateImageIndex`、`UpdateImageSize`、`UpdateVendorCodeSize`），**每个 image 头后面才是真固件**；多 image 时按 `UpdateImageSize + UpdateVendorCodeSize` 前进。
- **Windows UX capsule**：显示进度条位图，常见于 OEM 包，CTF 里通常是干扰项。
- **ESRT 关系**：`ESRT`（EFI System Resource Table）是**平台侧**表，每条记录 `FwClass`、`FwType`、`FwVersion`、`LowestSupportedFwVersion`、`CapsuleFlags`、`LastAttemptVersion/Status`。Windows 靠 ESRT 把驱动包与 FMP capsule 对上；逆向时 ESRT 常在固件 FV 的 RAW 段或 ACPI 表里。

### 3. UpdateCapsule 与 CapsuleApp.efi

运行时服务原型（EDK2 `gRT->UpdateCapsule`）：

```c
EFI_STATUS UpdateCapsule(
  EFI_CAPSULE_HEADER **CapsuleHeaderArray,
  UINTN               CapsuleCount,
  EFI_PHYSICAL_ADDRESS ScatterGatherList OPTIONAL);
```

- 调用时机：Windows 在 `ExitBootServices` 之前，由 OS loader 把每个 payload 读进物理内存、构造指针数组后一次调用（Microsoft Learn 明确称其为 mailbox）。
- 固件侧一般把 payload 落到持久存储（staging），下次复位后由 FMP driver 消费。`ScatterGatherList` 非空时是描述符而非真实数据块。
- **CapsuleApp.efi** 是 EDK2 Shell 应用，用法形如 `CapsuleApp.efi -F Update.cap`（`-F` 强制更新、`-S` 指定 scatter-gather、`-P` 处理完复位）。题目给它意味着 payload 格式与真机一致，可端到端验证。
- `QueryCapsuleCapabilities` 返回 `MaximumCapsuleSize` 与 `ResetType`；给了它说明 capsule 大小受平台限制。

### 4. 从 capsule 还原固件卷

载荷常见两种形态：**直接是 FV**（偏移 0 不是 `_FVH`，而是在 0x28 之后——FV 头前 0x28 字节是 ZeroVector + FileSystemGuid，故 FV 起点 = `_FVH` 偏移 − 0x28）；**是 FMP/私有容器**（先剥 FMP 头，再在 image 内找 `_FVH`，有的厂商再套 `FMP_PAYLOAD_HEADER`，按 `PayloadSize` 定界）。

还原后按 FV→FFS→Section 递归：FV 头 `_FVH`（`5F 46 56 48`）且 16 位字校验和为 0；FFS 文件 `GUID(16)+IntegrityCheck(2)+Type(1)+Attributes(1)+Size(3)+State(1)`；Section `Size(3)+Type(1)`。压缩段（`Type=0x01` COMPRESSION，或 GUID_DEFINED 内的 LZMA/Brotli）解压后常又是 FV，要递归。

### 5. 签名校验链

- **Windows 侧**：驱动包必须有 `.cat`，Windows 用它验证 `firmware.bin` 的签名；payload 还要被平台固件验证。
- **固件侧**：capsule 内常带 PKCS#7/CMS 签名段（`WIN_CERTIFICATE_UEFI_GUID`，`wRevision`=0x0200、`CertificateType`=0x0EF1）。流程是"验签通过才解析载荷"。
- **Secure Boot**：FV 里 `SECURITY_CORE` 与 `db`/`dbx` 参与验证，`PK`/`KEK` 在 NVRAM。
- **CTF 现实**：签名只影响"刷入真机"，不影响读取。直接抽载荷即可；仿真题一般给未签名镜像。

### 6. CTF 里从 capsule 提取隐藏文件的路径

- **直接切载荷**：`dd skip=$HeaderSize` 后 `binwalk`，往往直接出 FV 或压缩包。
- **FMP 多镜像**：按 `PayloadItemCount` 遍历，不同 image 可能是不同设备固件，其中一个藏 flag。
- **RAW/NVRAM 段**：`Type=0x01 RAW` 的 FFS 文件常是变量存储或 OEM 私有数据，`strings` 直接出 flag。
- **UI Section / ACPI**：UCS-2 模块名需 `strings -el`；SSDT 的字符串或 `_DSM` 返回常量也可能藏。
- **尾部填充**：`CapsuleImageSize` 之后的 0/0xFF 空隙不被解析器读取——恰恰是藏 flag 的好位置。

## 攻击链与解题流程

### Step 1：解析 capsule 头

**前提**：拿到 `.cap`，怀疑是 capsule。**命令**：

```bash
python3 -c "
import struct,uuid
d=open('cap.bin','rb').read();off=0
while off+0x1C<=len(d):
    hs,fl,sz=struct.unpack_from('<III',d,off+16)
    print(f'@{off:#x} {uuid.UUID(bytes_le=d[off:off+16])} hdr={hs} flags={fl:#x} size={sz:#x}')
    if sz==0 or off+sz>len(d): print('  !! bad size, tail',len(d)-off);break
    off+=sz"
```

**失败分支**：GUID 全 0 或 `size` 荒谬 → 不是 capsule 头，可能是裸 FV 或私有头；改用 `grep -abo '_FVH'` 直接找卷。

### Step 2：切出载荷并判定形态

**前提**：头部字段合理。**命令**：

```bash
python3 -c "
import struct;d=open('cap.bin','rb').read()
hs,fl,sz=struct.unpack_from('<III',d,16)
open('payload.bin','wb').write(d[hs:sz]);print('payload',sz-hs)"
binwalk payload.bin | head -20
grep -abo '_FVH\|LZMA\|Tiano' payload.bin | head
```

**失败分支**：既无 `_FVH` 也无压缩特征 → 是 FMP 或厂商私有容器，转 Step 3。

### Step 3：解 FMP 容器

**前提**：GUID 是 FMP，或载荷开头有 `Version`/计数字段。**命令**：

```bash
python3 -c "
import struct
d=open('payload.bin','rb').read()
ver,drv,img=struct.unpack_from('<III',d,0);print('fmp',ver,'drv',drv,'img',img)
off=16+drv*4
for i in range(img):
    idx,isz,vsz=struct.unpack_from('<IQQ',d,off+16)
    open(f'fw_{i}.bin','wb').write(d[off+32:off+32+isz])
    print(f'image{i} idx={idx} size={isz} vendor={vsz}');off+=32+isz+vsz"
```

**失败分支**：计数上千或 size 超文件长 → 头里有对齐/填充或版本布局不同；**需实测**：先按 8 字节对齐试，或用 `strings` 找 `FMP` 版本串反推。

### Step 4：还原固件卷

**前提**：已有 `fw_*.bin`。**命令**：

```bash
UEFIExtract fw_0.bin -o out -m
python3 -c "
import struct;b=open('fw_0.bin','rb').read();pos=0
while (i:=b.find(b'_FVH',pos))>=0:
    fv=i-0x28
    print(f'FV @{fv:#x} len={struct.unpack_from(\"<Q\",b,fv+0x20)[0]:#x} guid={b[fv+0x10:fv+0x20].hex()}')
    pos=i+4"
```

**失败分支**：找不到 `_FVH` → 载荷被压缩或加密；按 GUID 查算法（Tiano/LZMA/Brotli），或用 `UEFITool` 直接开原 capsule。

### Step 5：抽 flag

**前提**：已导出模块/RAW 段。**命令**：

```bash
for f in out/*/*; do
  [ -f "$f" ] || continue
  strings -a "$f" | grep -qiE 'flag\{|ctf|key' && echo "HIT(a) $f"
  strings -el "$f" | grep -qiE 'flag\{|ctf' && echo "HIT(utf16) $f"
done
```

**失败分支**：扫不到 → 进 Ghidra 看 DXE 驱动的比较逻辑，或检查 `CapsuleImageSize` 之后的填充区。

### Step 6：验证与复现

**前提**：疑似 flag。**命令**：`printf '%s' "flag{...}" | wc -c`，与题目格式（长度/前缀/字符集）比对。

**失败分支**：长度不符 → 可能只取到分片（flag 拆在多个 image/模块里），回 Step 3 遍历全部 image。

## 常见变体与绕过

- **capsule 数组**：`UpdateCapsule` 收指针数组，一个文件里多个 capsule 首尾相接；按 `CapsuleImageSize` 循环而非只解第一个。
- **`HeaderSize` 被改大**：扩展头藏私有字段（版本、目标设备、校验），刻意跳过前 N 字节才见载荷。
- **载荷加密**：厂商 AES 加密 image，密钥硬编码在 DXE driver 里；先找 driver 再解密。
- **压缩套娃**：capsule→压缩 image→FV→压缩段→FV；写循环脚本递归。
- **签名段干扰**：`WIN_CERTIFICATE` 里的证书与 ASN.1 结构会吐出大量 `strings` 噪声，先跳过。
- **ESRT 缺失 / 尾部残余**：仿真环境没 ESRT 时靠题面补语义；`CapsuleImageSize` 之后的数据不被解析。
- **`.cab` 包**：Windows 更新包是 CAB 归档，先 `cabextract` 再按上面流程走。

## 工具与脚本模板

### capsule 头解析 + 自动切载荷

```python
import struct, uuid, sys
d = open(sys.argv[1], 'rb').read()
FMP = uuid.UUID('6dcbd5ed-e82d-4c44-bda1-7194199ad92a')
off, n = 0, 0
while off + 0x1C <= len(d):
    g = uuid.UUID(bytes_le=d[off:off+16])
    hs, fl, sz = struct.unpack_from('<III', d, off + 16)
    if sz < hs or off + sz > len(d):
        print(f'@{off:#x} 非法 size={sz:#x}，剩余 {len(d)-off:#x} 视为尾部'); break
    print(f'capsule[{n}] @{off:#x} {"FMP " if g == FMP else ""}hdr={hs} flags={fl:#x} size={sz:#x}')
    open(f'payload_{n}.bin', 'wb').write(d[off+hs:off+sz])
    off += sz; n += 1
print('capsules:', n, 'trailing:', len(d) - off)
```

### 递归找 FV 与压缩段 GUID

```python
import struct, sys
b = open(sys.argv[1], 'rb').read()
i = 0
while (i := b.find(b'_FVH', i)) >= 0:
    fv = i - 0x28
    if fv >= 0:
        print(f'FV @{fv:#x} len={struct.unpack_from("<Q", b, fv+0x20)[0]:#x} rev={b[fv+0x37]} fsguid={b[fv+0x10:fv+0x20].hex()}')
    i += 4
for name, g in [('LZMA', 'ee4e5898-3914-4259-9d6e-dc7bd79403cf'),
                ('Tiano', 'a31280ad-481e-41b6-95e8-127f4c984779'),
                ('Brotli', '3d532050-5cda-4fd0-879e-0f7f630d5afb')]:
    raw = bytes.fromhex(g.replace('-', ''))
    print(name, [hex(p) for p in range(len(b)) if b.startswith(raw, p)][:4])
```

### UEFITool 命令行批量导出

```bash
UEFIExtract firmware.bin -o out -m          # -m 只导出有效文件
UEFIFind firmware.bin body list '$FVH' > fv.txt
for f in out/*/*.efi out/*/*.pe32; do
  [ -f "$f" ] || continue
  strings -a "$f" | grep -qiE 'flag\{' && echo "HIT $f"
done
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 载荷偏移固定写 0x1C | 扩展头 `HeaderSize` 更大 | 打印 `HeaderSize` 并与 `xxd` 对照 |
| 只解第一个 capsule 就报"无 flag" | 文件是 capsule 数组 | 循环累加 `CapsuleImageSize` 打印条数 |
| FMP image 全错位 | 漏了 `UpdateVendorCodeSize` 或 driver 偏移表 | 每个 image 导出后应以 `_FVH` 等 magic 开头 |
| `_FVH` 当 FV 起点 | FV 头前还有 0x28 字节 | FV 起点 = `_FVH` 偏移 − 0x28 |
| `strings` 找不到就放弃 | 藏在 RAW 段、尾部填充或 UCS-2 | 加 `strings -el`，检查 `CapsuleImageSize` 之后 |
| 直接把 capsule 拖进 IDA | IDA 不认固件容器 | 先切载荷/导出 PE32 或 TE 再反汇编 |
| 想"刷回"验证 | 签名与 Boot Guard 会拒绝 | 改用 QEMU + OVMF 仿真，别动真机 |

验证顺序：头字段（GUID/HeaderSize/size 自洽）→ 载荷形态（FV/FMP/压缩）→ 结构递归（FV→FFS→Section）→ 内容（字符串/反汇编）。每层都应有外部工具或第二份数据交叉确认。

## 进阶方向

- FMP 驱动逆向：看 `GetImageInfo`/`SetImage` 如何选择 image，常含版本比较与回滚保护漏洞。
- ESRT `LastAttemptStatus` 语义（UEFI 规范定义了详细错误码）。
- capsule 的 anti-rollback 与 `LowestSupportedFirmwareVersion` 绕过。
- 把 capsule 灌进 QEMU OVMF 的 `pflash` 做端到端更新实验。
- 供应链视角：`.cat` 签名、Windows 更新分发、OEM 私有头字段。

## 参考来源

- [Windows UEFI 固件更新平台（Microsoft Learn）](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/windows-uefi-firmware-update-platform)（访问于 2026-12-04）
- [Authoring a firmware update package（capsule 与 UpdateCapsule 调用链）](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/authoring-a-firmware-update-package)（访问于 2026-12-04）
- [Processing Updates（UpdateCapsule 时机与 staging）](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/processing-updates)（访问于 2026-12-04）
- [UEFITool（UEFI 固件镜像浏览器与导出器）](https://github.com/LongSoft/UEFITool)（访问于 2026-12-04）
- [uefi-firmware-parser（FV/FFS/capsule 解析库）](https://github.com/theopolis/uefi-firmware-parser)（访问于 2026-12-04）
- [EDK2 UefiSpec.h（EFI_CAPSULE_HEADER 与 CAPSULE_FLAGS_* 定义）](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Uefi/UefiSpec.h)（访问于 2026-12-04）
- [EDK2 PiFirmwareVolume.h（FV/FFS 结构定义）](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Pi/PiFirmwareVolume.h)（访问于 2026-12-04）
- [Firmware update（Windows 固件更新总览与 ESRT 要求）](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/firmware-update)（访问于 2026-12-04）