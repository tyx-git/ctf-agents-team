---
title: "CTF Reverse - 智能电视固件：OTA 包与系统镜像"
categories: ["reverse"]
topics: ["智能电视", "OTA 升级包", "系统镜像", "签名校验"]
signals: ["目标为 update.zip、*.pkg 或 boot.img/system.img/recovery.img 等分区镜像", "zip 清单含 META-INF/com/google/android/updater-script、payload.bin、care_map", "strings 输出出现 amlogic、rockchip、mtk、ab_partition、bootloader", "头部魔术字节为 AVB0、CrAU、ANDROID! 或稀疏镜像 0xED26FF3A"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 智能电视固件：OTA 包与系统镜像

> **适用版本**：Android 7–14 的 non-A/B 与 A/B 设备，AVB 2.0 的 v1/v2 vbmeta 描述符，ext4 / erofs / squashfs 混用的电视与机顶盒固件
> **最后更新**：2026-12-10
> **覆盖**：从 update.zip、payload.bin 到分区镜像的解包链、签名与 dm-verity 校验判断、预装应用与 HAL 守护进程的逆向落点
> **参考**：AOSP OTA 与 AVB 官方文档、liblp 与 update_engine 源码、公开固件题与工具项目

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

**信号一：包类型先定性**。目标一般是 `update.zip`、厂商私有后缀 `*.pkg`，或直接给出 `boot.img`、`system.img`、`recovery.img`。先跑 `file` 与 `unzip -l`：清单里出现 `META-INF/com/google/android/updater-script` 是 recovery 整包，出现 `payload.bin` 与 `payload_properties.txt` 是 `update_engine` 的 A/B 包，出现 `care_map` 说明带 A/B 校验元数据，三者决定完全不同的解包入口。

**信号二：魔术字节决定工具**。镜像头 8 字节 `ANDROID!` 是 boot 镜像，`AVB0` 是 vbmeta，`CrAU` 是 payload，小端 `0xED26FF3A` 是稀疏镜像；`hsqs`、`0xE0F5E1E2`、`0x53EF` 分别落在 squashfs、erofs、ext4 的固定偏移上。用 `xxd -l 64` 逐个确认，比按扩展名猜可靠得多；注意稀疏镜像的魔术字节在偏移 0，而 ext4 的在 `0x438`，同一文件这两个位置都要看。

**信号三：芯片厂字符串暴露解包链**。`strings system.img | grep -iE 'amlogic|rockchip|mtk|allwinner'` 命中后，多数固件还带厂商私有封装与专用签名工具；同时出现 `ab_partition`、`bootctrl`、`slot_suffix` 即 A/B 设备，必须按 slot 分别解，不能只看 A 槽。若 `strings` 里出现 `liboemcrypto`、`widevine` 的路径，说明 DRM 通道完整，题目多半只考到文件系统层。

**信号四：DRM 与预装目录是落点**。`playready`、`widevine`、`.lic`、`provisioning` 文件说明存在 DRM 可信执行链，真正的密钥不在固件里；而 `/system/app`、`/system/priv-app`、`/vendor/bin` 是 flag 与后门最常藏的三处位置。判读顺序建议先看预装应用清单，再看 `init.rc` 的 `on boot`，最后才进 HAL 二进制。

## 核心知识点

### 1. Android TV 镜像结构

电视固件不是单个镜像，而是「启动链 + 文件系统 + 元数据」三层。`boot.img` 传统头以 8 字节 `ANDROID!` 开头，`0x08` 是 kernel_size、`0x10` 是 ramdisk_size、`0x24` 是 page_size、`0x28` 是 header_version；header_version ≥ 3 时页大小固定 4096，v4 在头部追加 `boot_signature_size`，签名体挂在文件尾。

```
offset 0x00  "ANDROID!"        8 字节魔术
offset 0x08  kernel_size       u32（v3+ 仍在此处）
offset 0x0C  kernel_addr       u32
offset 0x10  ramdisk_size      u32
offset 0x14  ramdisk_addr      u32
offset 0x24  page_size         u32（v3+ 恒 4096）
offset 0x28  header_version    u32（0/1/2 传统，3/4 新式）
offset 0x2C  os_version        u32（高位 major、低位 minor）
```

`vendor_boot.img` 单独装 vendor ramdisk 与 dtb，header_version 3 起页大小恒 4096、头部含 2048 字节 cmdline，v4 再追加 vendor ramdisk table 与 bootconfig 段；GKI 之后的电视盒子基本都用这套拆分，拿不到 `vendor_boot` 就等于 lost dtb 与厂商内核模块。

`super.img` 是动态分区容器：偏移 0 处的 LP geometry（magic `0x616c4467`）描述元数据槽位，随后 A/B 两份 LP metadata header（magic `0x414C5030`），分区表里才是 `system`、`vendor`、`product` 的 extent 列表。`system.img` 只看三处魔术字节即可定性：`0x438` 处 `0x53EF` 为 ext4，偏移 1024 处 `0xE0F5E1E2` 为 erofs，偏移 0 处 `hsqs` 为 squashfs；若偏移 0 是 `0xED26FF3A`，说明外面还套了一层稀疏格式。

### 2. OTA 包格式

recovery 整包是 JAR 签名的 zip，核心是 `META-INF/com/google/android/updater-script`（edify 语法，`package_extract_file`、`apply_patch`、`run_program`、`set_perm` 等函数逐行执行）与同目录的 `update-binary` 解释器。A/B 包把动作搬进 `payload.bin`，zip 里只剩 `payload_properties.txt`、`care_map` 与 `META-INF/com/android/metadata`。

```
offset 0x00  "CrAU"                   4 字节魔术
offset 0x04  version                  u64（2）
offset 0x0C  manifest_size            u64
offset 0x14  metadata_signature_size  u32（version≥2）
offset 0x18  manifest                 protobuf（partitions/operations）
offset ...   payload body             各分区数据块，按 operation 偏移取
```

`payload.bin` 的 manifest 是 protobuf，每个 partition 带 `old_partition_info`、`new_partition_info` 与有序的 `install_operations`；操作类型有 `REPLACE`、`REPLACE_BZ`、`REPLACE_XZ`、`ZERO`、`DISCARD`、`MOVE`、`SOURCE_COPY`、`SOURCE_BSDIFF`、`BROTLI_BSDIFF`、`PUFFDIFF`。全量包里基本都是 `REPLACE`，差分包才会出现 `*_BSDIFF` 与 `SOURCE_COPY`，这时必须有旧镜像才能还原。

`payload_properties.txt` 里的 `FILE_HASH`、`FILE_SIZE`、`METADATA_HASH`、`METADATA_SIZE` 是 `update_engine` 的验签与完整性输入，改包必须同步改这四个值，否则刷机第一步就被拒。`care_map` 则按 block 记录每个 slot 的可信范围，是判断「A/B 两槽是否一致」的直接证据。

### 3. 校验与签名

AVB 的信任链从只读的 root of trust 开始：`vbmeta.img` 头部 4 字节 `AVB0`，紧跟大端的 authentication 与 auxiliary 数据长度，256 字节头里含 `algorithm_type`、`rollback_index`、`flags`、`release_string`，之后是描述符区。`flags` 的 bit0 置位表示关闭 hashtree 校验，bit1 置位表示整体跳过验证——这是题目里最常见的一处「人为放行」。

```
tag 0  PROPERTY          键值对，常写 com.android.build.boot.*
tag 1  HASHTREE          dm-verity 参数：root digest、salt、block size
tag 2  HASH              整分区哈希（用于非文件系统分区）
tag 3  KERNEL_CMDLINE    追加内核命令行
tag 4  CHAIN_PARTITION   指向下一级 vbmeta，形成链式校验
```

`dm-verity` 用 hashtree 描述符里的 root digest 与 salt 自底向上校验每个 4 KiB 块，任一字节变动都会在读取时抛 I/O 错误而不是启动失败——所以「改完能挂载但不能开机」通常就是 verity 在起作用。

`bootloader` 侧的锁状态体现在 `ro.boot.verifiedbootstate`（green/yellow/orange/red）与 `ro.boot.flash.locked`；OTA 包的信任锚是 `/system/etc/security/otacerts.zip` 里的 X.509 证书，recovery 用它验证 zip 的 JAR 签名（`META-INF/CERT.RSA` 与 `CERT.SF`），`update_engine` 用它验证 payload 的 metadata 签名，换证书等于换信任根。`avbtool verify_image --key` 通过只说明签名对该公钥有效，不代表设备接受，真正的判据是设备里烧的那把公钥。

### 4. 解包链

标准链路是「容器 → 分区镜像 → 文件系统 → 内容」，四步各有专用工具，顺序不能乱。`payload.bin` 用 `payload_dumper`（或 `update_payload_extractor`）按 manifest 直接落出各分区；`super.img` 用 `lpunpack` 按分区名拆出逻辑分区；稀疏镜像必须先 `simg2img` 转 raw 才能 `mount -o loop`。

    payload_dumper payload.bin --out out/          # 落出 boot/system/vbmeta
    lpunpack super.img out_super/                  # 动态分区拆分
    simg2img system.img system.raw.img             # 稀疏转 raw
    dump.erofs -x -i system.img                    # erofs 用户态解包
    unsquashfs -d rootfs system.img                # squashfs 解包

erofs 与 squashfs 请优先用用户态工具，不要依赖宿主内核模块；ext4 可以 `mount -o loop,ro`，也可以 `debugfs -R "ls -l /app"` 不挂载直接读。

厂商私有 `*.pkg` 常常是「头部自定义结构 + 若干 LZ4/gzip 段」，`binwalk -e` 只能给出候选偏移，最终仍要按段长字段手工 carve；carve 完逐个跑 `file`，把输出与 `xxd` 的头 64 字节并列对照，能最快定位真正的分区起点。

### 5. 逆向落点

解出文件系统后，按「可执行 + 高权限 + 开机自启」三条件筛目标，避免在几万个文件里盲搜。预装应用在 `/system/app` 与 `/system/priv-app`，`jadx` 反编译后重点看 `AndroidManifest.xml` 的权限与 `BOOT_COMPLETED` 接收器。

HAL 守护进程在 `/vendor/bin` 与 `/vendor/lib64/hw`，ELF 用 Ghidra 分析，关注 `android::hardware` 的服务注册与 binder 接口；DRM 相关在 `/vendor/lib64/libwvhidl.so`、`liboemcrypto.so`，这些位置的 `.so` 通常是判分点而非 flag 本体。

`init.rc` 与 `/vendor/etc/init/*.rc` 里的 `on boot`、`on property:` 段落会暴露后门服务的启动命令——典型特征是 `start` 一个非标准二进制，或 `exec` 一条带 `nc -l`、`tcpdump`、`sh -c` 的脚本。快速筛选用下面几条：

    grep -rnE 'on boot|on property|start |exec ' rootfs/vendor/etc/init/
    find rootfs/system/bin rootfs/vendor/bin -type f -perm -111 | head -50
    strings -a rootfs/system/bin/* | grep -iE 'flag|backdoor|nc -l|/dev/tcp'
    readelf -d rootfs/vendor/bin/* 2>/dev/null | grep NEEDED | sort -u

### 6. 常见题型

固件题的 flag 一般落在三类位置：预装 APK 的硬编码字符串或资源文件、`/system/etc` 下被改名伪装成配置的文本、以及某个开机脚本里 base64 过的第二段。

除此之外还有五类可考动作：

- 改 `updater-script` 让 recovery 多执行一步（复制、删除、设权限），判断点在 edify 函数语义。
- 改 `payload.bin` 的 `install_operations`，把 `REPLACE` 的 `dst_offset` 指向别处。
- patch `vbmeta` 的 `flags`，关掉 verity 让文件系统改动生效。
- 在 `update-binary` 里塞自校验逻辑，反过来考你解释器的行为。
- A/B 双槽里 B 槽残留未打补丁的旧版本，旧版本里才有明文。

判断依据是「改动点与校验点是否同一层」：动文件系统内容就要过 dm-verity，动分区内容就要过 vbmeta 的 HASH，动整个 payload 就要过 payload metadata 签名，三者越往上越难，出题人一般只让你破一层。

## 攻击链与解题流程

### Step 1：定性包类型并建立工作目录

**目的**：确认是 recovery 整包、A/B payload 包还是裸分区镜像，决定后续工具链，避免一上来就 `binwalk` 把结构搅乱。
**命令**：
    unzip -l update.zip | head -40
    file boot.img system.img payload.bin
    xxd -l 64 payload.bin
**失败分支**：`unzip -l` 报 `not a zip archive` 说明是厂商私有容器，先 `binwalk -e` 看是否有 LZ4/gzip 段头，再回到偏移 0 手工比对魔术字节。

### Step 2：拆容器得到分区镜像

**目的**：把 payload.bin 或 super.img 还原成可直接读的 boot/system/vendor/vbmeta 分区镜像。
**命令**：
    python3 payload_dumper.py payload.bin --out out/
    lpunpack --slot=0 super.img out_super/
    simg2img out/system.img out/system.raw.img
**失败分支**：`payload_dumper` 报 magic mismatch 说明外层还有一层封装；`lpunpack` 报 metadata not found 时改用 `--slot=1`，或按 geometry 的 4096 偏移手工 carve。

### Step 3：解文件系统并建立目录快照

**目的**：拿到可 grep、可反编译的完整根目录树，同时保留原始镜像用于校验对比。
**命令**：
    dump.erofs -x -i out/system.raw.img -o rootfs/system
    unsquashfs -d rootfs/vendor out/vendor.img
    mount -o loop,ro out/system.raw.img /mnt/tv
**失败分支**：`mount` 报 `wrong fs type` 是宿主缺 erofs 模块，改用用户态工具；若解出的目录明显不全，检查是否漏了 `product` 或 `odm` 逻辑分区。

### Step 4：判断校验层级与可改范围

**目的**：确定改哪一层不会被签名拦住，避免改完镜像刷不进去或起不来。
**命令**：
    avbtool info_image --image out/vbmeta.img
    avbtool verify_image --image out/vbmeta.img --key oem_pub.key
    avbtool calculate_vbmeta_digest --image out/vbmeta.img
**失败分支**：`verify_image` 通过但设备不启动，去看 descriptors 里 HASHTREE 的 flags 与 chain 分区，问题多半在下一级 vbmeta 而不是当前这级。

### Step 5：抓取落点内容并交叉验证

**目的**：在预装应用、HAL 守护进程、开机脚本三处并行搜索，得到候选 flag 后再回原镜像字节级确认。
**命令**：
    jadx -d jadx_out --show-bad-code rootfs/system/priv-app/*/*.apk
    strings -a rootfs/system/bin/* | grep -iE 'flag|backdoor|nc -l|/dev/tcp'
    grep -rnE 'on boot|start |exec ' rootfs/vendor/etc/init/
**失败分支**：字符串全是噪音时先 `apktool d` 看资源与 `assets/`，或在 Ghidra 里按交叉引用找真正使用该字符串的函数，不要停在 `strings` 结果上。

## 常见变体与绕过

- **预装 APK 藏 flag**：flag 拆成多段放在 `strings.xml`、`assets/` 与 native 库的 `.rodata`，需要 jadx 与 Ghidra 合看。
- **updater-script 额外动作**：在标准 `package_extract_file` 之后插入一行 `run_program`，把某个分区内容复制到可写目录留待下次启动读取。
- **install_operations 被改**：把 `REPLACE` 的 `dst_offset` 指向别的分区，或插入 `ZERO` 擦掉校验尾部，解包时要按 offset 校验而不是按顺序。
- **vbmeta 被 patch 关 verity**：`flags` 置 bit0/bit1 后整包可改，题目常要求你反推「原本该是什么 digest」。
- **update-binary 自校验**：recovery 包里塞一个校验脚本，先算整包哈希再决定是否执行，逆向点在 `update-binary` 的 edify 解释器而非脚本本身。
- **A/B 槽位残留旧版本**：`care_map` 或 `slot_suffix` 指向未更新的 B 槽，旧版本里有被修复前的漏洞或明文 flag。
- **稀疏镜像套娃**：`system.img` 外层是 sparse、内层才是 erofs，必须先 `simg2img` 再判文件系统魔术字节。
- **厂商私有 pkg 封装**：头部是自定义结构加 CRC，段体可能是 LZ4 帧，`binwalk` 只能给候选，需按段长字段逐个切。

## 工具与脚本模板

payload 与动态分区（先拆容器，再谈文件系统）

    pip install protobuf
    python3 payload_dumper.py payload.bin --out out/
    lpunpack --slot=0 super.img out_super/
    lpdump super.img                  # 只看元数据与分区表，不落盘
    update_payload_extractor payload.bin out/   # 备选实现，manifest 解析更宽松

recovery 整包（edify 与签名都在 META-INF 下）

    unzip -o update.zip 'META-INF/*' -d meta/
    sed -n '1,120p' meta/META-INF/com/google/android/updater-script
    file meta/META-INF/com/google/android/update-binary
    openssl pkcs7 -inform DER -in meta/META-INF/CERT.RSA -print_certs -text

镜像格式转换与用户态解包（避免依赖宿主内核模块）

    simg2img system.img system.raw.img
    img2simg system.raw.img system.sparse.img      # 改完回灌
    dump.erofs -x -i system.raw.img -o rootfs/system
    unsquashfs -d rootfs/vendor vendor.img
    debugfs -R "ls -l /app" system.raw.img         # ext4 不挂载直读

AVB 校验链（先 info 再 verify，最后看 digest）

    avbtool info_image --image vbmeta.img
    avbtool verify_image --image vbmeta.img --key oem_pub.key
    avbtool calculate_vbmeta_digest --image vbmeta.img
    avbtool extract_public_key --key oem_pub.key --output pub.bin

APK 与 ELF 逆向

    apktool d -f -o apk_out TvSettings.apk
    jadx -d jadx_out --show-bad-code TvSettings.apk
    ghidraRun                         # 导入 /vendor/bin 的 ELF，先跑 auto-analysis

杂项取字节与快速筛选

    binwalk -eM update.zip
    xxd -s 0x438 -l 16 system.raw.img              # ext4 魔术字节位置
    grep -aob 'AVB0' vbmeta.img                    # 定位 vbmeta 起点
    unzip -o update.zip 'META-INF/*' -d meta/

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `unzip` 报 CRC 错但仍能列目录 | 厂商改过 zip 结构或尾部追加了数据 | 用 `7z x -y` 或 `binwalk -e`，再手工定位 local file header |
| `payload_dumper` 报 magic mismatch | 文件不是 payload.bin，外层还包了一层 | 先看前 4 字节是否 `CrAU`，否则按容器递归解 |
| `mount -o loop` 报 wrong fs type | 镜像是稀疏格式，或宿主内核无 erofs | 先 `simg2img`，再用 `dump.erofs` / `unsquashfs` 用户态解 |
| `avbtool verify_image` 通过但设备不启动 | `HASHTREE_DISABLED` 置位，或链式校验只看了一级 | 打印全部 descriptors，按 `CHAIN_PARTITION` 逐级核对 |
| `lpunpack` 报 metadata not found | super.img 被裁头，或元数据只存在于 B 槽 | 用 `--slot=1` 重试，或按 4096 偏移手工 carve |
| 解出的 flag 是乱码 | 读到的是 `.br` 压缩段或 DRM blob | 按 `payload_properties` 与数据集信息找压缩算法，DRM 内容本就不在固件里 |

**验证要点**

- 每个解出的分区都回头跑一次 `file`，确认文件系统类型与 `xxd` 魔术字节一致，避免把稀疏镜像当 raw 解。
- 改动任何文件系统内容后，用 `avbtool calculate_vbmeta_digest` 重算并与原 `vbmeta` 的 HASH 描述符比对，不一致就说明 verity 会拦。
- 判断 A/B 是否同版本，比较两个 slot 的 `care_map` 与 `build.prop` 里的版本字段，而不是只比文件名。
- flag 落地前做字节级复核：在原始镜像里 `grep -aob` 定位偏移，再用 `dd` 截取上下文，确认不是拼接出来的假串。
- 涉及 DRM 的题目先确认密钥是否在固件内，若只在 TEE 里，及时止损换落点。

## 进阶方向

- 用 `avbtool calculate_vbmeta_digest` 与 `info_image` 复原完整签名链，判断能否用自签密钥重打包并被 bootloader 接受。
- 分析 `update_engine` 的 delta 生成流程，从差分包反推旧分区的字节内容，用于还原被删掉的旧版本。
- 研究 `dm-verity` 的 FEC 布局与 hashtree 结构，尝试在只校验文件系统的前提下做已签名内容的替换。
- 对 `/vendor/bin` 下的 HAL 守护进程做协议逆推，找未鉴权的 binder/hwbinder 接口暴露面。
- 追踪 PlayReady 与 Widevine 的 provisioning 流程，理解设备证书与 keybox 的绑定关系，仅在授权环境内验证。
- 复现 A/B 槽位的回滚状态机，分析 `bootcontrol` HAL 在降级与切换槽位时的状态不一致问题。

## 参考来源

- AOSP 官方文档：OTA 包格式、`update_engine` 与 payload 规范
- AOSP 官方文档：Android Verified Boot 2.0 与 `avbtool` 命令行说明
- `liblp` 动态分区元数据格式说明与 `lpunpack` 开源实现
- `payload_dumper`、`update_payload_extractor` 等开源解析项目
- erofs-utils 与 squashfs-tools 官方文档（`dump.erofs`、`unsquashfs`）
- 公开的智能电视与机顶盒固件题解及厂商升级包格式分析
