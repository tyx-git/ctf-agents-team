---
title: "CTF Reverse - 固件 OTA 包：镜像头、差分与签名校验"
categories: ["reverse"]
topics:
  - "镜像头与分区布局"
  - "压缩/加密容器"
  - "差分升级格式"
  - "签名与回滚保护"
signals:
  - "附件是 .bin/.img/.ota/.zip 且含多个分区"
  - "题面提到 OTA、差分、A/B 分区或回滚"
  - "头部有 magic 与 CRC/哈希字段"
  - "设备侧只有校验函数、解密逻辑在 bootloader"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 固件 OTA 包：镜像头、差分与签名校验

> **适用版本**：Android 8–15 的 A/B OTA（update_engine payload v2）、AVB 1.0–2.0、bsdiff 4.3 的 `BSDIFF40` 格式、AOSP 12+ 的 avbtool；各厂商 bootloader 的密钥存放位置需实测
> **最后更新**：2026-12-10
> **覆盖**：OTA 包分层拆解、镜像头与 Android sparse 格式、payload.bin 的 protobuf 分区清单、多算法解压试探、bsdiff/imgdiff 差分还原、AVB 签名与 rollback index、CTF 两类套路
> **参考**：source.android.com 的 A/B 与 Verified Boot 章节、AOSP update_engine、bsdiff 项目页、lz4 官网、U-Boot 文档

**与既有文章的分工**：`reverse-firmware-extraction.md` 讲从整片 flash dump 里用 binwalk/UBI 找文件系统，本文只处理"一个 OTA 更新包从外壳走到分区镜像"这条链路；`reverse-uboot.md` 讲 U-Boot 自身的引导流程与环境变量，本文只把 bootloader 当成"密钥与校验逻辑的宿主"来用。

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

**信号一：一个压缩包套着多个二进制**。附件是 `.zip`/`.ota`/`.bin`，解开后不是单个镜像，而是 `boot.img`、`system.img`、`vbmeta.img` 一层层堆着，或反过来只有一个 `payload.bin` 加一坨文本属性文件。这说明题目在考"容器分层"，第一件事是画出一张从最外层到分区镜像的层级图，而不是直接 `strings` 最外层。

**信号二：头部有 magic 与长度/校验字段**。`xxd -l 64` 能看到 4–8 字节的 ASCII 常量（`ANDROID!`、`CrAU`、`AVB0`、`BSDIFF40`、`PK`、`IMGDIFF1`），紧随其后是若干整数，其中往往有两个"看起来像文件长度"的字段。这类头部就是分层的边界，长度字段决定了后面每一段的切片位置。

**信号三：分区名自带槽位后缀**。文件或路径里出现 `boot_a`/`boot_b`、`system_a`/`system_b`、`vbmeta_a`/`vbmeta_b`，就是 A/B 双槽设备。双槽题里两份同名分区通常一份是被篡改的目标、一份是参照物，做题时要先决定以哪一份为基准。

**信号四：校验逻辑只存在于设备侧**。题面给的是"设备固件 + 一个更新包"，逆向出来的校验函数里出现 `memcmp`/`strncmp` 与一张常量表，但没有任何解密函数；或者反过来，解密函数只在 bootloader 里，应用层拿到的是密文。这决定你走"静态复现校验"还是"从 bootloader 抠密钥"两条完全不同的路。

**信号五：题面直接点名 OTA / 差分 / 回滚**。出现 "delta"、"patch"、"incremental"、"rollback"、"anti-rollback"、"A/B"、"slot" 这类词，基本可以锁定差分还原或签名/回滚保护路线，此时不要再去啃文件系统镜像的内容。

Triage 决策（按序命中即停）：

1. 首字节 `PK` → 当 zip 解，看 `payload.bin`、`payload_properties.txt`、`META-INF/com/android/metadata`，命中则走知识点 2。
2. 首字节是 `CrAU` → 已经是 payload，跳过 zip 层，直接抠 manifest 里的分区清单。
3. 头 4 字节小端等于 `0xED26FF3A` → Android sparse，先按 chunk 展开成 raw 再谈其它。
4. 头 8 字节是 `BSDIFF40`/`BSDIFF43`/`IMGDIFF1` → 差分题，先找配对的旧镜像，走知识点 4。
5. 出现 `AVB0` 或镜像尾部 64 字节内出现 `AVBf` → 签名题，先跑 `avbtool verify_image` 拿到"哪一层校验失败"，走知识点 5。

## 核心知识点

### 1. 镜像头：magic、长度、载荷偏移与 sparse chunk

第一手信息永远在头 64 字节：`magic`（4–8 字节 ASCII 或十六进制常量）、版本、`header_size`、镜像或载荷总长、载荷相对偏移、尾部 CRC32/SHA256。这几个字段互相约束，先算清楚再切片，否则后面每个字段都错位。Android boot image 以 `ANDROID!` 开头，v3/v4 把头长、kernel 与 ramdisk 大小都写成字段；Android sparse 镜像 magic 是 `0xED26FF3A`，文件头 28 字节、每个 chunk 头 12 字节，chunk 类型 `0xCAC1`(RAW)、`0xCAC2`(FILL)、`0xCAC3`(DONT_CARE)、`0xCAC4`(CRC32) 决定后面数据怎么读。

A/B 设备的分区名带槽位后缀，`boot_a`/`boot_b`、`system_a`/`system_b`、`vbmeta_a`/`vbmeta_b` 成对出现，而 `userdata` 这类单例不带后缀。只要附件里同时出现 `_a` 与 `_b`，先假设其中一份被改过。

```python
import struct
d = open("boot.img", "rb").read()
print(d[:16].hex(" "), d[:8])                     # magic 先定性
if struct.unpack_from("<I", d, 0)[0] == 0xED26FF3A:
    mj, mn, hsz, csz, blk, tot, nch, csum = struct.unpack_from("<HHHHIIII", d, 4)
    print("sparse blk=%d total=%d chunks=%d hdr=%d chdr=%d" % (blk, tot, nch, hsz, csz))
    p = hsz                                       # 头长从字段取, 别写死 28
```

失败分支：头长字段与实际内容不符（被补丁过的镜像常见）时，用 `file_hdr_sz` 而不是硬编码 28；chunk 头里的 `chunk_sz` 单位是块数不是字节，按字节累加会让偏移一路飞掉。

### 2. 容器：OTA zip、payload.bin 与 protobuf 分区清单

标准 A/B OTA 是个 zip，顶层就那几样：`payload.bin`（真正的镜像数据）、`payload_properties.txt`（`FILE_HASH`/`FILE_SIZE`/`METADATA_HASH`/`METADATA_SIZE` 四行）、`META-INF/com/android/metadata`（设备指纹与时间戳）、可选的 `care_map.pb`、`bootloader.img`、`radio.img`。`payload.bin` 自身又是一层：`CrAU` magic + 大端 u64 版本 + 大端 u64 `manifest_size` + u32 `metadata_signature_size`，紧跟 `DeltaArchiveManifest`，之后才是所有 operation 的数据区。

manifest 是 protobuf，不必先有 `.proto` 文件：`DeltaArchiveManifest.partitions[]` 每项有 `partition_name` 与 `operations[]`，operation 里 `dst_extents[].start_block`/`num_blocks` 描述写到哪、`data_offset`/`data_length` 描述从数据区哪读。先用 `--decode_raw` 把字段号与嵌套结构看明白，再决定要不要写正式 schema。

```bash
# payload.bin: "CrAU" + u64 version + u64 manifest_size + u32 sig_size + manifest
python3 - <<'PY'
import struct; d = open("payload.bin", "rb").read()
assert d[:4] == b"CrAU"
ver, msize = struct.unpack_from(">QQ", d, 4)
sig = struct.unpack_from(">I", d, 20)[0]
open("manifest.pb", "wb").write(d[24:24 + msize])
print("ver=%d manifest=%d sig=%d" % (ver, msize, sig))
PY
protoc --decode_raw < manifest.pb | grep -n 'partition_name'
```

失败分支：`metadata_signature_size` 非 0 时 manifest 后面还有一整块签名，数据区起点是 `24 + manifest_size + sig_size`；漏掉它就表现为所有 `data_offset` 越界、切出来的分区全是随机字节。

### 3. 压缩与加密：魔数试探顺序与 AES-CBC 的 IV

压缩层靠魔数认：gzip `1F 8B`、lz4 frame `04 22 4D 18`（legacy 是 `02 21 4C 18`）、xz `FD 37 7A 58 5A 00`、bzip2 `42 5A 68`、LZMA alone `5D 00 00`；zlib 没有固定 magic，只能按 `CMF/FLG` 判（首字节 `0x78`，次字节 `01`/`9C`/`DA`）。试探顺序是：先试偏移 0，再试 16/32/64/128 这些"自定义头或 IV 之后"的位置，命中后解压，若结果里还有魔数就继续套娃——OTA 常见压缩套压缩两层。

加密层几乎都是 AES-CBC：IV 明文放在头部前 16 字节，密文紧随其后；密钥不进镜像，而在 bootloader 的 rodata、eFuse/OTP 或 TEE 里。CTF 里密钥要么直接写在 bootloader 二进制里，要么由题面给，要么由一段可逆的常量派生——先 `strings` 再反编译，不要一上来就爆破。

```python
MAGIC = {b"\x1f\x8b": "gzip", b"\x04\x22\x4d\x18": "lz4",
         b"\xfd7zXZ\x00": "xz", b"\x42\x5a\x68": "bzip2"}
def try_all(buf):
    for off in (0, 16, 32, 64, 128):              # IV/自定义头之后的常见落点
        for m, name in MAGIC.items():
            if buf[off:off + len(m)] == m:
                print("hit", name, "@", off)
        if buf[off] == 0x78 and buf[off + 1] in (0x01, 0x9C, 0xDA):
            print("hit zlib @", off)              # 无固定 magic, 靠 CMF/FLG
```

失败分支：zlib 报 `incorrect header check` 说明起点不在流头（多跳过了自定义头），改 `zlib.decompressobj(-15)` 试裸 deflate；lz4 报 `unknown frame descriptor` 是 legacy 格式，换 `lz4.block.decompress` 并显式给 `uncompressed_size`。

### 4. 差分升级：BSDIFF40 的三块长度与 IMGDIFF1

bsdiff 产物开头是 8 字节 `BSDIFF40`，紧跟三个**符号-数值型** 64 位整数：`ctrl_len`、`diff_len`、`new_size`。之后是三段各自 bz2 压缩的数据：control 块（三元组序列）、diff 块（要与旧镜像逐字节相加的差值）、extra 块（直接抄进新镜像的字面量）。bspatch 的循环就靠 control 三元组 $(x, y, z)$ 驱动：从 diff 块读 $x$ 字节加到旧镜像窗口上写出，再从 extra 块抄 $y$ 字节，最后旧镜像指针前进 $z$。

imgdiff 是 AOSP 给"已压缩数据块"做的变体，魔数 `IMGDIFF1`，逐块决定这一段存 bz2 压缩的 bsdiff 补丁还是原文，因此**不能整包 bspatch**，必须按块表走。差分题的核心结论只有一句：只要拿到旧镜像和 patch，就能在本地还原出新镜像，不需要设备。

```python
import struct
def offtin(b):                                    # bsdiff 的符号-数值型 64 位
    y = b[7] & 0x7F
    for i in range(6, -1, -1):
        y = y * 256 + b[i]
    return -y if b[7] & 0x80 else y
d = open("boot.patch", "rb").read()
assert d[:8] == b"BSDIFF40"
clen, dlen, nsize = (offtin(d[8 + 8 * i:16 + 8 * i]) for i in range(3))
print("ctrl=%d diff=%d new=%d" % (clen, dlen, nsize))
```

失败分支：`new_size` 与 bspatch 实际输出长度不符，说明补丁针对的是另一个版本的旧镜像（版本号差一位就全错），先用 `sha256sum` 与题面给的旧镜像哈希对齐；`offtin` 当无符号读会让指针立刻跳到天文数字。

### 5. 签名与回滚：AVB0、descriptor 链表与 rollback index

vbmeta 头固定 256 字节，全大端：`AVB0` magic、两个 u32 版本号、u64 认证块长、u64 辅助块长、u32 `algorithm_type`，随后是 hash / signature / public_key / public_key_metadata / descriptors 五组 offset+size，最后是 u64 `rollback_index`、u32 `flags`、u32 `rollback_index_location` 与 `release_string[48]`。descriptor 是一条链表：每项 `tag` u64 + `num_bytes_following` u64，tag 0 是 property、1 是 hashtree（内含 dm-verity 的 root digest 与 salt）、2 是 hash、3 是 kernel cmdline。分区镜像本身不带头，签名信息在**文件末尾** 64 字节的 `AVBf` footer 里，由它指回 vbmeta。

`avbtool verify_image` 会同时核 hash 与签名；`make_vbmeta_image --set_hashtree_disabled_flag` 只是把 `flags` 的 bit0 置位让 bootloader 跳过 dm-verity，**并不跳过签名校验**。anti-rollback 的实体不在镜像里：`rollback_index` 与 `rollback_index_location` 只是索引与期望值，真正的单调计数器存在 eFuse、RPMB 或 TEE 中，滚回旧版本会在 bootloader 里被直接拒绝。

```python
import struct; d = open("vbmeta.img", "rb").read(); assert d[:4] == b"AVB0"
u = lambda o: struct.unpack_from(">Q", d, o)[0]
print("algo=0x%x hash@%d sig@%d key@%d desc@%d" % (
    struct.unpack_from(">I", d, 28)[0], u(32), u(48), u(64), u(96)))
print("desc_sz=%d rollback=%d flags=0x%x" % (u(104), u(112),
    struct.unpack_from(">I", d, 120)[0]))
p, end = u(96), u(96) + u(104)                    # descriptor 链表逐项走
while p < end:
    tag, nb = struct.unpack_from(">QQ", d, p)
    print("  tag=%d bytes=%d" % (tag, nb)); p += 16 + ((nb + 7) // 8) * 8
```

失败分支：`Hash of data does not match digest in descriptor` 说明镜像改过而哈希没同步，需要重新 make 并把 `AVBf` footer 追回去；报 `Public key metadata is not supported` 只说明本版 avbtool 不认该字段，与签名有效性无关。

### 6. CTF 实战：拼新固件与改校验常数

赛题就两条主线。第一条是"给旧固件 + 差分补丁，让你拼出新固件再取 flag"：镜像里可能只有新版本才带正确的资源、密钥或分区，flag 就在新镜像的某个分区里；这类题不要求你真的启动设备，`bspatch` 出来直接搜即可。第二条是"校验函数比错了字节"：bootloader 或应用层的比较常量被改掉一位，程序永远走失败分支，找到常数改回来或直接复现比较逻辑就能拿到 flag。

固定两步：**先剥容器、再定位校验常数**。剥容器是可枚举的（zip → payload → 分区 → 解压/解密），一小时内必然有结果；定位校验常数才是真正的逆向工作，通常在 bootloader 的 `memcmp` 交叉引用、或 AVB descriptor 的 hash 值附近。最短验证永远做两件事：`cmp` 两次独立解包的结果，以及跑一次 `avbtool verify_image` 看校验链是否真的参与判分。

```bash
bspatch boot_a.img boot_a.new boot_a.patch           # 旧镜像 + 补丁 = 新镜像
cmp boot_a.new boot_b.img && echo "还原与 B 槽一致"   # 逐字节比对, 最快证伪
unzip -o ota.zip payload.bin payload_properties.txt  # 先剥外层容器
avbtool verify_image --image vbmeta.img              # 校验链是否被判分
```

失败分支：`cmp` 不一致时先比 `sha256sum` 与 `payload_properties.txt` 里的 `FILE_HASH`，据此判断是补丁路径错、旧镜像版本错，还是分区名写错（`boot_a` 与 `boot` 是两个不同分区）。

## 攻击链与解题流程

### Step 1：确认容器层级与分区表

**目的**：在一张纸上画出"最外层 → 中间层 → 分区镜像"的层级，确定该写几个解析器。

**命令**：`file` 与 `xxd -l 64` 看首字节，`unzip -l ota.zip` 看顶层条目，`binwalk ota.bin` 找内嵌偏移。

**失败分支**：首字节是 `PK` 但 `unzip -l` 报错 → 是自解压外壳或带前导的头，用 `binwalk -e` 按偏移抠；首字节无意义 → 试试从文件尾 64 字节找 `AVBf` footer 反推镜像边界。

### Step 2：剥出各分区镜像

**目的**：拿到每个分区的 raw 数据，且确认哪份是被篡改的槽位。

**命令**：按知识点 2 抠 `manifest.pb` 与数据区，或直接 `python payload_dump.py payload.bin out/` 按 `partition_name` 落盘。

**失败分支**：落盘的分区头几个字节全是 `0x00` 与乱码 → 数据区起点算错（漏了签名块）；分区长度对不上 `payload_properties.txt` 的 `FILE_SIZE` → 用的是另一个 OTA 的 patch 与 properties 混搭。

### Step 3：展开 sparse 与试探解压

**目的**：把分区的存储格式统一成 raw，再把压缩/加密层剥干净。

**命令**：`simg2img boot.img boot.raw`；再按知识点 3 的脚本从偏移 0/16/32/64/128 逐个试 gzip/lz4/xz/bzip2/zlib。

**失败分支**：`simg2img` 报 `Invalid sparse file format` → 该镜像根本不是 sparse，去掉这一步直接读；所有偏移都试不出压缩流 → 数据是加密的，转去找 bootloader 里的密钥。

### Step 4：还原差分或修正校验常数

**目的**：得到题目真正想要的那一版镜像，或让校验分支永远通过。

**命令**：`bspatch old.img new.img chal.patch`；若是 `IMGDIFF1` 则按块表逐块处理；校验常数用 Ghidra 在 `memcmp` 的交叉引用上定位后改字节。

**失败分支**：bspatch 中途 `corrupt patch` → patch 与旧镜像不配对，先确认旧镜像哈希；改完常数仍走失败分支 → 校验被内联展开成逐字节比较，改一处不够，需改跳转或直接复现整个比较。

### Step 5：验证与取 flag

**目的**：证明拿到的镜像确实是"正确的那个"，再从里面取 flag。

**命令**：`cmp` 两次解包结果、`sha256sum` 对 `payload_properties.txt`、`avbtool verify_image --image vbmeta.img`。

**失败分支**：`cmp` 一致但搜不到 flag → flag 在分区内的文件系统里，转 `reverse-firmware-extraction.md` 的挂载路线；`verify_image` 失败但题目仍判对 → 该题不校验签名，改动的部分不在被 hash 覆盖的区间内。

## 常见变体与绕过

- 只给单个 `boot.img` 而没有 OTA 外壳：跳过 zip 与 payload 两层，直接从 boot image 头或尾部 `AVBf` footer 开始解析。
- `payload.bin` 被单独发出来：缺 `payload_properties.txt` 时哈希没法对，但仍可从 `CrAU` 解析出完整分区清单，只是失去交叉验证。
- 分区被 sparse 化：必须 `simg2img` 展开后再比较，直接 `cmp` 两个文件一定不等（一个带 chunk 头，一个是 raw）。
- 补丁是 `IMGDIFF1` 形态：不能整包 bspatch，要按块表逐块决定"取 bz2 补丁"还是"抄原文"。
- 签名被换成自研 HMAC 而非 AVB：密钥一般在 bootloader 的 rodata 或 eFuse 影子寄存器里，`strings` 找到常量表后再反编译找调用点。
- anti-rollback 在赛题里常退化成"只比 `rollback_index` 数值"：改小会触发拒绝启动分支，改大反而放过，先看那个分支里的错误字符串。

## 工具与脚本模板

第一段按 `partition_name` 把 payload 切开，`--data` 参数指向 `payload.bin` 所在目录；`metadata_signature_size` 直接从头部读，所以覆盖签名与非签名两种包。

    # payload_dump.py: 从 payload.bin 按分区切出镜像
    import struct, sys, os, re
    d = open(sys.argv[1], "rb").read()
    msize = struct.unpack_from(">Q", d, 12)[0]
    sig   = struct.unpack_from(">I", d, 20)[0]
    base  = 24 + msize + sig                    # 数据区起点
    names = re.findall(rb"[\w.\-]{3,30}", d[24:24 + msize])
    for n in names:
        if n.endswith((b".img", b"_a", b"_b")):
            print(n.decode())                    # 先看分区名, 再按 operations 切

第二段是压缩层试探，返回第一个成功解压的 `(名字, 偏移, 数据)`；解出来的结果再喂一次就能处理两层压缩。

    # peel.py: 逐个偏移试 gzip/lz4/xz/bzip2/zlib
    import gzip, lzma, bz2, zlib
    def peel(buf):
        for off in (0, 16, 32, 64, 128, 256):
            for name, fn in (("gzip", gzip.decompress), ("xz", lzma.decompress),
                             ("bz2", bz2.decompress), ("zlib", zlib.decompress)):
                try:
                    return name, off, fn(buf[off:])
                except Exception:
                    pass
        return None

第三段是最短验证，三行命令按顺序跑，任何一步失败就回上一步，不要继续往下堆工具。

    sha256sum boot_a.new boot_b.img            # 先比哈希, 再决定要不要 cmp
    avbtool verify_image --image vbmeta.img    # 签名链是否真的参与判分
    avbtool info_image --image vbmeta.img      # 看 rollback_index 与 flags

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把头长写死成常量 | 换一版固件后所有字段错位 | 头长永远从字段读，读不到再用 magic 后的常量兜底 |
| 把 chunk 的 `chunk_sz` 当字节 | 偏移一路飞到文件尾 | 它是块数，乘 `blk_sz`（默认 4096）才是字节数 |
| payload 数据区起点算错 | 第一个 operation 的 `data_offset` 就越界 | 起点 = 24 + manifest_size + metadata_signature_size |
| 对 sparse 镜像直接 `cmp` | 内容其实相同却报不同 | 先 `simg2img` 展开成 raw 再比较 |
| 把 bsdiff 的 `offtin` 当无符号读 | 指针跳到天文数字或负数 | 第 8 字节最高位是符号位，其余七字节是数值 |
| 改了镜像却不重算哈希 | `verify_image` 报 hash 不匹配 | 用 avbtool 重新 make 并把 `AVBf` footer 追回去 |

## 进阶方向

- 自己实现 update_engine 的 operation 应用器，把 `REPLACE`/`REPLACE_BZ`/`REPLACE_XZ`/`ZERO`/`DISCARD` 全走一遍，摆脱官方工具链。
- 研究 `IMGDIFF1` 的块划分启发式，理解它为什么比整包 bsdiff 小，以及什么数据分布会让它退化。
- 用符号执行（angr/Triton）穿过 bootloader 里的签名校验分支，而不是手工改 `memcmp`。
- 分析 dm-verity 的 hash tree 布局，做"改一个块只重算对应路径"的最小改动工具。
- 对比不同厂商的 anti-rollback 实现（eFuse vs RPMB vs TEE 计数器），归纳哪些实现可以被离线伪造。

## 参考来源

1. [Android A/B Updates](https://source.android.com/docs/core/ota/ab) — 访问于 2026-12-10
2. [Android Verified Boot](https://source.android.com/docs/security/features/verifiedboot) — 访问于 2026-12-10
3. [AOSP update_engine](https://android.googlesource.com/platform/system/update_engine/) — 访问于 2026-12-10
4. [bsdiff / bspatch](https://github.com/mendsley/bsdiff) — 访问于 2026-12-10
5. [LZ4 官方站](https://lz4.org/) — 访问于 2026-12-10
6. [U-Boot 文档](https://docs.u-boot.org/) — 访问于 2026-12-10
