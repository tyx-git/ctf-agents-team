---
title: 固件提取与重打包
categories: ["reverse"]
topics: ["固件熵分析", "squashfs/cramfs/JFFS2", "uImage/uboot 头解析", "固件重打包与 CRC 校验"]
signals: ["binwalk", "unsquashfs", "uImage", "cramfs", "JFFS2", "squashfs", "firmware", "rootfs"]
load_when: 拿到一个路由器/IoT 固件镜像或嵌入式 flash dump，需要解包 rootfs、找到加密的厂商分区、修改文件后重新打包并通过设备校验。
---

# 固件提取与重打包

> **适用版本**：binwalk 2.3.4（含 binwalk-v3 rust 版差异说明）、squashfs-tools 4.6.x、jefferson 0.4、firmware-mod-kit 不定期滚动、uboot-tools (mkimage) 2018.03+、mtd-utils 2.1+。
> **最后更新**：2026-12-05
> **覆盖**：常见固件容器格式识别、熵分析定位加密块、squashfs/cramfs/JFFS2 手写解析、uImage/FIT 头拆解、脱壳提取、重打包与 CRC/签名绕过策略。
> **参考**：binwalk 官方 wiki、OpenWrt 镜像格式文档、squashfs-tools 源码、Firmware Analysis Toolkit（FACT）文档。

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

**第一信号**：文件是几 MB 到 64MB 的 bin，`binwalk` 直接刷出一串 squashfs/JFFS2/gzip 签名，但不一定是第一个偏移；或者完全刷不出东西且熵接近 8.0 —— 后者基本是整片加密，需要先找密钥。

**5 分钟命令清单**

```bash
# 0. 基本体检：大小、魔数、是否有尾部填充
file firmware.bin; ls -l firmware.bin; xxd -l 512 firmware.bin

# 1. 签名扫描（加 -e 自动提取，但先只看不提取更稳）
binwalk firmware.bin | tee binwalk.txt

# 2. 递归看带偏移的细节，确认 uImage / squashfs 头
binwalk -A firmware.bin        # 架构特征
binwalk -E firmware.bin        # 熵曲线，找压缩/加密分界
binwalk -B firmware.bin        # 签名/disassembly 熵

# 3. 逐个候选提取（-C 排除误报，-M 递归 matryoshka）
binwalk -eM --dd='.*' firmware.bin

# 4. 若看到 UBI/UBIFS
ubireader_extract_images -o out firmware.bin
ubireader_extract_files -o out firmware.bin

# 5. 若看到 0x27051956（uImage）先拆头
mkimage -l firmware.bin

# 6. 若熵满且无签名：先看是不是厂商头
xxd -l 0x200 firmware.bin; strings -n 8 firmware.bin | head -50
```

| 现象 | 推断 |
| --- | --- |
| `0x27051956` 出现在偏移 0 或 64 | uImage（legacy uboot），头 64 字节，含 CRC32、load/entry、data size、os/arch/type/comp |
| `hsqs` / `sqsh` / `qshs` | squashfs 小端/大端，4 字节 magic 有 4 变体（含 `sqlz`、`tqsh`、`shsq` 厂商变体） |
| `0x28cd3d45` 且偏移处有 "Compressed ROMFS" | cramfs，通常不再压缩，可有 gzip 块内压缩 |
| `0x1985` 反复出现在每 4 字节对齐处 | JFFS2 erase block magic，需要 `--offset` 对齐 erase size |
| `UBI#` | UBI 容器，里面才装 UBIFS/squashfs 卷 |
| `0x851e`（或 `\x1e\x85`）| 部分设备的 LZMA 单独块，`binwalk -X` 或 `--dd='.*lzma'` |
| 熵曲线开头 0 区后陡升到 ~8 | 头部明文 + 主体 AES 加密，密钥常在 bootloader 或某个明文分区 |
| binwalk 只报 gzip 但解开是垃圾 | 可能是伪造 gzip 头（0x1f 0x8b 0x08）做混淆，也可能是 XOR 0xFF 后的 squashfs |
| 结尾大量 `0xFF` 或 `0x00` 填充 | flash dump 未裁剪，真实数据到最后一个非填充字节 |

## 核心知识点

### squashfs 超级块关键字段

超级块 96 字节，小端（大端有 `qshs` 等变体）。核心字段（off = 相对超级块起点）：

| 偏移 | 大小 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 4 | s_magic | `hsqs` = 0x73717368 |
| 0x04 | 4 | inodes | inode 总数 |
| 0x08 | 4 | mkfs_time | 打包时间（可用于判断固件版本） |
| 0x0C | 4 | block_size | 通常 0x20000（128K）或 0x10000 |
| 0x10 | 4 | fragments | fragment 条目数 |
| 0x14 | 2 | compression | 1=gzip 2=lzma 3=lzo 4=xz 5=lz4 6=zstd |
| 0x16 | 2 | block_log | log2(block_size) |
| 0x18 | 2 | flags | bit0=UNCOMPRESSED_INODES bit1=UNCOMPRESSED_DATA bit4=NO_FRAGMENTS bit5=ALWAYS_FRAGMENTS bit7=NO_XATTRS |
| 0x1A | 2 | id_count | uid/gid 表项数 |
| 0x1E | 8 | bytes_used | 实际占用（<镜像全长说明有尾部填充/其他分区） |
| 0x28 | 8 | root_inode | 根 inode 引用（块号 + 偏移） |

`unsquashfs -s` 会打印上面这些；`unsquashfs -ll` 列目录。若 `unsquashfs` 报 "unsupported compression"，说明厂商用了非标准压缩（常见 lzma 变体或自定义 LZO），需要换 squashfs-tools-ng 或打补丁重编。

### uImage 头（64 字节）与 FIT

| 偏移 | 字段 | 备注 |
| --- | --- | --- |
| 0x00 | ih_magic = 0x27051956 | 高位在前的 32 位 |
| 0x04 | ih_hcrc | 头部 CRC32（覆盖 0x00–0x03 置 0 与 0x08–0x3F） |
| 0x08 | ih_time | 打包时间戳 |
| 0x0C | ih_size | **数据长度，不含头** |
| 0x10 | ih_load | 加载地址 |
| 0x14 | ih_ep | 入口地址 |
| 0x18 | ih_dcrc | 数据 CRC32 |
| 0x1C | ih_os / ih_arch / ih_type / ih_comp | 1=Linux, 2=ARM, 2=Kernel, 0=none 1=gzip 2=bzip2 3=lzma |
| 0x20 | ih_name[32] | 明文名字，常泄露型号 |

**重打包只需重算两个 CRC**：`mkimage -A arm -O linux -T kernel -C none -a 0x8000 -e 0x8000 -d data.bin new.img` 会自动算；若设备只校验 `ih_dcrc`，手改数据后必须更新 0x18。FIT（`0xd00dfeed`）是设备树容器，用 `dumpimage -l`、`dtc -I dtb -O dts` 查看，签名在 `/signature` 节点。

### cramfs 与 JFFS2 结构

- **cramfs**：superblock 里有 `magic/version/CRC/size`，inode 表紧跟其后，根 inode 在 0x2C。压缩是按块内 zlib，`cramfsck -x dir img` 解，`mkcramfs dir out.img` 打。注意 cramfs 只读。
- **JFFS2**：flash 上按 erase block（常见 0x10000/0x20000）组织，每个节点有 `magic(0x1985) nodetype totlen hdr_crc`；`jefferson -d out img` 解，需要知道 erase size。若 dump 是裸 flash 且带 OOB，得先用 `nandump`/`nandsim` 参数剥离。
- **UBI**：`UBI#` 头在每 LEB 起始，`ubireader_extract_files` 能直接列出卷；`ubinize` + `mkfs.ubifs` 回打时注意 `--min-io`、`--leb-size`、`--peb-size`、`--sub-page-size` 四个参数必须与设备 NAND 几何一致（`dmesg` 里 `nand: device found, ... page size` 有）。

### 加密分区的常见位置

厂商加密几乎不会只加一层：

1. **整片 XOR**：最常见，密钥是 4/8 字节重复或递增序列。做法：取已知明文（如 UBI/`hsqs` 头）反推 XOR key，再全局异或。
2. **AES-CBC 整块**：头部明文（含 IV、size、magic）后接密文；IV 可能是固定值或由头部字段派生。
3. **压缩后加密**：先 squashfs 再 AES，此时熵从压缩后就已经 ~8，不能用熵区分，只能看头。
4. **只加密关键文件**：主页面上是正常 squashfs，个别 `/etc/shadow`、`/usr/sbin/xxx` 被厂商自家程序在启动时解密 —— 这类要跑 QEMU 用户态/系统态抓明文。

### 熵分析读法

`binwalk -E` 输出熵随偏移的折线。判读要点：

- 熵 ≈ 7.9–8.0 且**长时间平坦**：压缩或加密，二者不可区分。
- 熵在 0.5–7 波动：明文/代码段/字符串。
- 突然出现一段熵 ~1 的平坦区：大量 0xFF/0x00 填充，是分区边界的好标记。
- 熵图上出现**规律的方波**：可能是循环填充或按块加密（每块独立 IV）。

实用替代：`ent -t file` 逐块，或 python 滑窗（见脚本模板）。

### 重打包与校验链

| 校验层 | 位置 | 修改后需要 |
| --- | --- | --- |
| uImage hcrc/dcrc | 0x04 / 0x18 | `mkimage` 重算，或 python 手算 zlib.crc32 |
| squashfs 无整片 CRC | — | 直接重打即可（`mksquashfs` 参数要与原版一致） |
| cramfs 有整片 CRC | superblock 0x20 | `mkcramfs` 自动重算 |
| UBI/UBIFS 有 CRC32 per node | 每 VID 头 | `ubinize` 重打，别手改 |
| 厂商自定义签名 | 固件尾部或独立分区 | 见下节绕过策略 |
| 设备侧 RSA 验签 | bootloader 验证 kernel | 通常需改 uboot 或找调试口 |

`squashfs` 重打要点：`mksquashfs rootfs out.sqfs -comp xz -b 131072 -noappend -root-owned`，`-b` 与 `-comp` 必须与原镜像一致，否则内核可能挂载失败（尤其 lzma 变体）。

## 攻击链与解题流程

### Step 1 — 确定固件边界与分区表

**目的**：把整片 flash dump 切成逻辑分区，避免在填充区浪费时间和误判偏移。
**命令**

```bash
binwalk -E firmware.bin > entropy.txt
binwalk firmware.bin | awk '$1 ~ /^[0-9]+$/ {print $1, $3}' | sort -n | head -40
# 若有分区表字符串
strings -n 6 firmware.bin | grep -iE 'ubi|rootfs|kernel|art|nvram|factory|config'
```
**前提**：拿到了完整 dump；若只有厂商 .bin 升级包，通常只有一个 rootfs + 校验尾。
**失败分支**：binwalk 一条都刷不出 → 走 Step 2 的整片加密判定；只有 `UBI#` → 用 ubireader 一步到位后跳到 Step 4。

### Step 2 — 判定是否整片加密并恢复明文

**目的**：在解包前把 XOR/AES 层剥掉，否则所有工具都会报"未知格式"。
**命令**

```bash
# 已知明文的 XOR 反推：假设已知偏移处应为 'hsqs'
python3 - <<'PY'
data=open('firmware.bin','rb').read()
known=b'hsqs'
for off in range(0, 0x100000, 1):
    key=bytes(data[off+i]^known[i] for i in range(4))
    if key==key[:1]*4 or key==key[:2]*2:
        print('candidate xor key', key.hex(), 'at', hex(off)); break
PY

# 判定是否 AES：看 16 字节对齐的重复块
xxd -s 0x100 -l 256 firmware.bin
```
**前提**：对目标格式有假设（`hsqs`/`UBI#`/`0x27051956`）；熵 8.0 但长度不是 16 的倍数 → 更可能是 XOR 或流密码。
**失败分支**：XOR 反推无解 → 抓 bootloader 或从明文分区找密钥；若头部明显是结构体（含 size/version）而后面不可读，按 AES-CBC 试 `openssl enc -d -aes-256-cbc -K <hex> -iv <hex>`，密钥常出现在 `strings` 里 32/64 位 HEX 或 base64 串。

### Step 3 — 解包 rootfs

**目的**：拿到可读文件树，为后续改配置/加后门/找 flag 服务。
**命令**

```bash
unsquashfs -d rootfs -f rootfs.sqfs
cramfsck -x rootfs rootfs.cramfs
jefferson -d rootfs rootfs.jffs2
ubireader_extract_files -o ubi_out firmware.bin
```
**前提**：squashfs 压缩算法受支持；JFFS2 已知 erase size；UBI 几何参数正确。
**失败分支**：
- `unsquashfs: unsupported filesystem` → 试 `squashfs-tools-ng` 的 `sqfs2tar`；
- 解出来是空目录/`Input/output error` → 超级块 `bytes_used` 与实际不符，用 `dd` 精确截取 `bytes_used` 长度再解；
- 大量文件名 `\x00` → 可能是 squashfs 变体（big-endian `sqsh`），`unsquashfs -be`。

### Step 4 — 定位厂商加密/混淆资源

**目的**：找出真正有价值的二进制（webserver、升级校验程序、密钥）。
**命令**

```bash
grep -rIl --binary-files=text -E 'AES|openssl|EVP_|/dev/mtd|upgrade' rootfs/ 2>/dev/null | head
file rootfs/bin/* rootfs/usr/sbin/* 2>/dev/null | grep -v 'ELF 32-bit LSB.*ARM'
# 找可疑大文件与高熵文件
find rootfs -type f -size +200k -exec sh -c 'e=$(ent -t "$1" 2>/dev/null | tail -1); echo "$e $1"' _ {} \; | sort -r | head
```
**前提**：rootfs 已解出；有交叉架构 ELF。
**失败分支**：关键程序是 MIPS/ARM 且被 UPX 或自研加壳 → `upx -d`，失败则上 QEMU 动态脱；文件系统是只读 squashfs 且无可执行权限 → `chmod -R` 后本地跑或 QEMU。

### Step 5 — 修改、重打包、回刷验证

**目的**：产出可被设备接受的镜像，形成闭环。
**命令**

```bash
# squashfs 重打（参数与原版对齐）
mksquashfs rootfs rootfs_new.sqfs -comp xz -b 131072 -noappend -root-owned -no-xattrs

# 包回 uImage（自动重算 hcrc/dcrc）
mkimage -A arm -O linux -T kernel -C none -a 0x80008000 -e 0x80008000 \
        -n 'Linux-4.19' -d rootfs_new.sqfs new_uimage.bin

# 校验回读
binwalk new_uimage.bin; unsquashfs -s rootfs_new.sqfs
```
**前提**：知道原 uImage 的 load/entry/name 与 compression；设备无签名校验，或签名只覆盖 kernel 不影响 rootfs。
**失败分支**：设备拒绝启动 → 依次排查：① 大小超过分区（`cat /proc/mtd` 的 size）；② squashfs block size 不一致；③ 尾部校验和/签名未更新；④ uboot 校验 `ih_dcrc`，用 `mkimage` 而没带 `-C none` 造成双重压缩。

## 常见变体与绕过

- **厂商头包裹**：镜像前有 0x100–0x1000 的自定义头（含 magic、版本、长度、CRC32、MD5）。用 `xxd` 找 magic 后手工 `dd` 跳过；重打包时把新长度/CRC 填回否则设备报 "image check fail"。
- **双重 squashfs**：外层 squashfs 里只有 `image.bin`，内层才是真 rootfs。`binwalk -eM` 能递归，但注意内层偏移是相对外层的。
- **LZMA 变体**：`0x5D 0x00 0x00` 开头，`xz --format=lzma -d`；squashfs 内 lzma 需要 `-comp lzma` 的旧版 mksquashfs（4.0 之前），新版用 xz 会挂载失败。
- **XOR 0xFF 伪装的 squashfs**：`hsqs` 变成 `\xa7\x8c\x86\x97`，遇到底部无签名且熵高的镜像先试 `python -c "..."` 全片异或 0xFF。
- **签名绕过**：常见三种思路 —— ① 找 uboot 里 `rsa_verify` 的调用点打补丁关掉；② 利用设备"恢复模式"直接 `tftp` 推未签名镜像；③ 改 `bootargs` 走 `init=/bin/sh` 绕过所有用户态校验。仅在有物理/串口访问时可行，属需实测。
- **secure boot + 硬件熔丝**：一旦 eFuse 烧写，软件层绕过基本不可行，转向攻击升级服务器或利用已签名的旧版本降级（CVE 类）。
- **OTA 包**：多为 zip/tar 再套签名（`.pkg`、`.chk`），先 `binwalk` 找 zip 结构，签名常在包尾 256 字节（RSA-2048）。仅推测性：部分厂商用固定 key 硬编码在升级程序里。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 安装 |
| --- | --- | --- | --- |
| binwalk | 2.3.4 / v3 (rust) | 签名扫描、熵分析 | `pip install binwalk` 或源码 |
| squashfs-tools | 4.6.1 | 解/打 squashfs | `apt install squashfs-tools` |
| squashfs-tools-ng | 1.2+ | 支持更多压缩变体 | 源码编译 |
| jefferson | 0.4.0 | JFFS2 解包 | `pip install jefferson` |
| ubireader | 0.1.6 | UBI/UBIFS | `pip install ubi_reader` |
| mtd-utils | 2.1.5 | ubinize/mkfs.ubifs | `apt install mtd-utils` |
| firmware-mod-kit | git head | 一体化重打包 | git clone |
| mkimage | 2018.03+ | uImage 重打 | `apt install u-boot-tools` |
| ent | 0.9 | 熵统计 | 源码小工具 |

### 模板 1：滑窗熵 + 自动找最长的熵 8 区段

```python
#!/usr/bin/env python3
import sys, math, collections
def entropy(b):
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
data = open(sys.argv[1],'rb').read()
W, S = 0x1000, 0x400
runs, cur = [], None
for off in range(0, len(data)-W, S):
    e = entropy(data[off:off+W])
    if e > 7.85:
        cur = [off, off+W] if cur is None else [cur[0], off+W]
    elif cur:
        runs.append(tuple(cur)); cur = None
if cur: runs.append(tuple(cur))
for a,b in sorted(runs, key=lambda r: r[1]-r[0], reverse=True)[:10]:
    print(f"entropy-high 0x{a:x}-0x{b:x} len={b-a}")
```

### 模板 2：uImage 头 CRC 重算与校验

```python
import struct, zlib, sys
p = sys.argv[1]; d = bytearray(open(p,'rb').read())
assert struct.unpack('>I', d[:4])[0] == 0x27051956
size = struct.unpack('>I', d[0x0C:0x10])[0]
body = d[64:64+size]
hdr = bytearray(d[:64]); hdr[4:8] = b'\x00'*4
hdr[0x18:0x1C] = b'\x00'*4
hcrc = zlib.crc32(bytes(hdr)) & 0xffffffff
dcrc = zlib.crc32(bytes(body)) & 0xffffffff
d[4:8] = struct.pack('>I', hcrc); d[0x18:0x1C] = struct.pack('>I', dcrc)
open(p+'.fixed','wb').write(bytes(d))
print(f'ih_size={size} hcrc={hcrc:08x} dcrc={dcrc:08x}')
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 直接把 binwalk `-e` 后的 `_firmware.bin.extracted/` 当 rootfs | 目录里嵌套多层、路径错乱 | `find . -maxdepth 3 -type d -name 'squashfs-root'`，确认最深那层才是 |
| 用默认 `mksquashfs` 参数重打 | 设备挂载报 `squashfs: bad uncompressed block` | 对比原镜像 `unsquashfs -s` 的 `block_size`/`compression`，逐项对齐 |
| uImage 只改数据不改 dcrc | uboot 打印 `Bad Data CRC` | `mkimage -l new.img` 看 dcrc 是否与手算一致 |
| XOR key 长度假设错（以为 4 字节） | 解密后前几百字节对、后面变乱码 | 用两段已知明文（头 + 已知字符串）联合反推 key 长度 |
| 忽略填充区导致偏移差 | 提取出的 squashfs `unsquashfs` 报 header 错误 | `binwalk` 的偏移 +4 再 `dd`，offset 常对应 magic 前一字段 |
| JFFS2 erase size 猜错 | `jefferson` 只解出少量文件 | 试 0x10000/0x20000/0x40000，文件数最多的那个对 |
| 把 `bytes_used` 忽略 | 解包中途 `I/O error` | `unsquashfs -s` 的 `bytes_used` ≈ 实际长度；不等则 `dd` 截断 |
| 重打包后镜像体积暴涨 | 刷写时报 partition too small | `mksquashfs -noappend` 且别混入 `.git`/临时文件；对比原大小 |

## 进阶方向

- **QEMU 用户态脱壳**：`qemu-arm -L rootfs rootfs/usr/sbin/targetd` 找动态解密点，配 `strace`/`LD_PRELOAD` 抓解密后文件。
- **bootloader 逆向**：uboot 里 `getenv`/`nand read` 的地址与长度直接给出分区布局；`md`/`mw` 调试命令可手改内核校验。
- **FACT / FirmAE 自动化**：批量跑固件，自动找 web 服务并做漏洞扫描，适合大样本题目。
- **签名算法逆向**：从升级程序里找 `EVP_VerifyInit` 调用，定位公钥（常为 PEM 字符串）并判断是否可绕过固定 key。
- **NAND 物理层**：坏块跳过、OOB 中的 ECC/元数据，影响 raw dump 的正确解析，需 `nanddump --noecc` 对比。

## 参考来源

1. binwalk 官方仓库与 wiki — https://github.com/ReFirmLabs/binwalk（访问于 2026-12-05）
2. squashfs 文件系统格式文档（kernel.org） — https://docs.kernel.org/filesystems/squashfs.html（访问于 2026-12-05）
3. squashfs-tools 源码（plougher） — https://github.com/plougher/squashfs-tools（访问于 2026-12-05）
4. U-Boot 镜像格式（uImage/FIT） — https://u-boot.readthedocs.io/en/latest/develop/uimage.html（访问于 2026-12-05）
5. jefferson（JFFS2 提取） — https://github.com/onekey-sec/jefferson（访问于 2026-12-05）
6. ubi_reader 项目 — https://github.com/jrspruitt/ubi_reader（访问于 2026-12-05）
7. OpenWrt 镜像与分区说明 — https://openwrt.org/docs/techref/flash.layout（访问于 2026-12-05）
8. Firmware Analysis Toolkit (FACT) — https://github.com/e-m-b-a/firmware-analysis-toolkit（访问于 2026-12-05）
9. cramfs 格式说明（kernel docs） — https://docs.kernel.org/filesystems/cramfs.html（访问于 2026-12-05）
