---
title: "CTF Reverse - Android boot/vendor_boot 镜像：Magisk 与 ramdisk 还原"
categories: ["reverse"]
topics:
  - "boot image header v0–v4 的字段演进"
  - "vendor_boot 与 recovery 分区"
  - "ramdisk cpio 与 fstab 解析"
  - "Magisk 的 patch 流程与 stub"
  - "AVB/dm-verity 与启动链校验"
signals:
  - "题目给出 boot.img/vendor_boot.img 或 .img 中带 ANDROID! 魔术"
  - "需要判断镜像被 Magisk 或自定义 init 改造过"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Android boot/vendor_boot 镜像：Magisk 与 ramdisk 还原

> **适用版本**：Android 8.0–14 的 boot header v0–v4、Magisk v20–v27、AOSP init
> **最后更新**：2026-12-10
> **覆盖**：boot/vendor_boot 头解析、ramdisk cpio 还原、Magisk patch 痕迹、AVB 与 dm-verity 校验链
> **参考**：AOSP mkbootimg、AOSP system/core/init、Magisk native/src/boot、avbtool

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

**信号：文件前 8 字节为 `ANDROID!`**——这是 boot 分区镜像，先读 `header_version` 决定按 v0–v2 还是 v3/v4 解析，不要拿一套偏移套所有版本。

**信号：文件前 8 字节为 `VNDRBOOT`**——这是 Android 11 起的 vendor_boot，通用 ramdisk 与 dtb 在 vendor 分区，boot 里可能只剩 kernel。

**信号：`file` 报 gzip/lz4，但 `binwalk` 里还有 `070701`**——ramdisk 是压缩的 newc cpio，先解压再 `cpio -itv`，直接对压缩流解 cpio 会报格式错。

**信号：ramdisk 中出现 `magiskinit`、`overlay.d/`、`magisk32.xz`、`.backup/.magisk`**——镜像被 Magisk patch 过，重点转为还原原始 init 与找注入的 rc 段。

**信号：`avbtool info_image` 显示 flags=2 或 `VERIFICATION_DISABLED`**——校验已被关闭，镜像可任意改，应优先找 init/rc 里的后门而不是纠结签名。

**信号：ramdisk 里的 `init` 是脚本或体积远小于 AOSP init**——被替换成 stub 或包装器，读它的 `exec` 目标与参数即可定位下一层。

## 核心知识点

### 1. boot header：从 `ANDROID!` 到 v4 的字段演进

- 前 8 字节固定 `ANDROID!`，其后的整数全部小端存放，各段按 `page_size` 向上对齐。
- v0 头部 1632 字节，字段依次为 kernel/ramdisk/second 的 size 与 addr、tags_addr、page_size、header_version、os_version、name[16]、cmdline[512]、id[8]、extra_cmdline[1024]。
- v1 在 v0 末尾追加 `recovery_dtbo_size`（4 字节）、`recovery_dtbo_offset`（8 字节）、`header_size`（4 字节），头长 1648。
- v2 再追加 `dtb_size`（4 字节）与 `dtb_addr`（8 字节），头长 1660，dtb 段排在 recovery_dtbo 之后。
- v3 重排为 1580 字节：删掉四个 addr 与 second 区，`kernel_size`/`ramdisk_size` 固定 4 字节，新增 `header_size`，`cmdline` 改为固定 1536 字节、从偏移 0x2C 开始。
- v4 在 v3 末尾追加 `signature_size`（4 字节），头长 1584，boot signature 固定 4096 字节（版本 1.0）。
- boot signature 只覆盖 kernel/ramdisk 等段的完整性，和 AVB 是两套机制，不要把 `signature_size` 当成 vbmeta 长度。
- `page_size` 常见 2048、4096、16384，kernel、ramdisk、second、dtb 各自向上取整，镜像尾部还可能挂 AVB footer。
- 解析顺序必须是「读魔术 → 读 header_version → 取 header_size → 用 page_size 切段」，任何硬编码偏移在 v3 之后都会错位。
- 老镜像的 `kernel_addr`/`ramdisk_addr` 是加载物理地址，出现 0 或重复值先别判损坏，看 `header_version` 与 `page_size` 是否自洽。
- 头部演进速查：

```text
v0  1632  kernel/ramdisk/second 的 size+addr，cmdline[512]
v1  1648  + recovery_dtbo_size(4) + recovery_dtbo_offset(8) + header_size(4)
v2  1660  + dtb_size(4) + dtb_addr(8)
v3  1580  addr 全删，size 固定 4B，cmdline[1536] 从 0x2C 起
v4  1584  + signature_size(4)，boot signature 4096B
```

- 最后核对各段 size 之和加头长是否等于文件大小减 footer，不等就说明有隐藏段或尾部签名。

### 2. vendor_boot：`VNDRBOOT`、ramdisk 表与 bootconfig

- Android 11 引入 vendor_boot，magic 为 `VNDRBOOT`，把通用 ramdisk、dtb、vendor cmdline 从 boot 拆到 vendor 分区。
- v3 头长 2112 字节，字段含 header_version、page_size、kernel_addr、ramdisk_addr、`vendor_ramdisk_size`、cmdline[2048]、tags_addr、name[16]、header_size、dtb_size、dtb_addr。
- v4 头长 2128 字节，在 v3 后追加 `vendor_ramdisk_table_size`、`vendor_ramdisk_table_entry_num`、`vendor_ramdisk_table_entry_size`、`bootconfig_size`。
- `vendor_ramdisk` 是打包了 first stage init 与内核模块的通用 ramdisk，设备相关文件放这里而不是 boot。
- 物理布局顺序为 header、vendor_ramdisk、dtb、ramdisk table、bootconfig，前两段各按 page_size 对齐。
- `vendor_ramdisk_table_entry` 每条 108 字节：ramdisk_size(4)、ramdisk_offset(4)、ramdisk_type(4)、ramdisk_name[32]、board_id[16]（16 个 u32）。
- `ramdisk_type`：0 为 platform，1 为 recovery，2 为 dlkm；recovery-as-boot 机型的恢复 ramdisk 常以 type 1 藏在这张表里。
- v4 的 bootconfig 是文本键值（`androidboot.*`），位于 table 之后，可用 `bootconfig` 工具或直接 `strings` 提取。
- `vendor_cmdline` 与 boot 的 cmdline 会拼接，重复键以 bootconfig 为准，分析启动参数时三处都要看。
- GKI 之后 boot 里可能没有 ramdisk，first stage init 在 vendor_ramdisk，只解 boot 会得到空 ramdisk。
- 运行时引导程序会把 boot ramdisk 与 vendor_ramdisk 按 table 拼成最终 ramdisk，所以两处都要还原。
- 老设备没有 vendor_boot，recovery 是独立分区，ramdisk 在 boot 或 recovery 里，不要生搬 v4 布局。
- 判 version 仍看 `header_version`，v3 与 v4 的头部只差 16 字节，但 table 与 bootconfig 的有无决定能否正确切段。
- v3 与 v4 都按 `page_size` 切分 vendor_ramdisk，读表前先确认第一段大小。
- table 里的 `ramdisk_offset` 相对 vendor_ramdisk 起点，越界或条目重叠说明镜像被手工改过。
- 恢复分区以 type 1 出现时内容仍是 cpio，按普通 ramdisk 流程解包即可。

### 3. ramdisk：压缩镜像、newc cpio 与 init 两阶段

- boot/vendor_boot 的 ramdisk 段可能是 gzip、lz4（legacy magic `0x184C2102` 或 frame magic `0x184D2204`）、zstd，少数直接是未压缩 cpio。
- 解压后是 newc cpio，magic 为 ASCII `070701`（带 CRC 的变体为 `070702`），字段是十六进制 ASCII，4 字节对齐。
- 先 `cpio -itv` 列表再解包，确认 `init` 的权限、大小、是否符号链接，避免直接覆盖宿主文件。
- Android 10 起 init 分两阶段：ramdisk 里的 first stage init 负责挂载 system/vendor 与切根，再 exec `system/bin/init` 进入 second stage。
- `fstab.<hw>` 在 ramdisk 或 vendor_ramdisk 中，条目带 `first_stage_mount` 标志；`init.rc` 的 `on fs` 段在新版本已基本空置。
- 典型文件树：`init`、`init.rc`、`init.environ.rc`、`default.prop`、`fstab.*`、`sepolicy`、`sbin/`、`overlay.d/`。
- 解包流水线：

```text
file boot.img                      # 看压缩格式与 ANDROID! 偏移
magiskboot unpack boot.img         # 产出 kernel / ramdisk.cpio / dtb
magiskboot decompress ramdisk.cpio ramdisk.gz
gunzip -c ramdisk.gz > ramdisk.raw
cpio -itv < ramdisk.raw            # 先列表，确认 init 与 rc
mkdir rootfs && cd rootfs
cpio -idmv --no-absolute-filenames < ../ramdisk.raw
```

- 未压缩 cpio 以 `070701` 开头，不要再 gunzip，否则会把文件头当压缩流。
- legacy lz4 没有 frame 头，`lz4 -d` 需要 `-l`；解压报错时优先怀疑这点。
- 解包前记录 cpio 内文件数，解包后核对数量，数量不符说明有文件被隐藏或覆盖。
- CTF 常把 flag 或后门脚本塞进 `init.rc` 的 `on early-init`、`on post-fs-data`，或换成假 `init`，逐段读比全局 grep 可靠。

### 4. Magisk patch：magiskinit 替换 init 与 stub 注入

- Magisk 的目标是让 `/init` 先执行自己的 `magiskinit`，完成挂载与 SELinux 注入后，再把控制权交回原始 init。
- 第一步 `magiskboot unpack boot.img`，得到 `kernel`、`ramdisk.cpio`、`dtb`、`second` 等段。
- 关键动作是 `magiskboot cpio ramdisk.cpio "add 0750 init magiskinit"`：把 magiskinit 以 `init` 名字写进 cpio，覆盖原入口。
- 老设备上原 init 会被改名备份（`init.orig` 或 `.backup/init`，随版本不同），2SI 设备则直接 exec `system/bin/init`。
- 注入物还包括 `overlay.d/sbin/magisk32.xz`、`magisk64.xz`、`stub.xz`，以及 `.backup/.magisk` 配置，运行时由 magiskd 解压释放。
- `magiskboot cpio ramdisk.cpio "patch"` 会修补 rc/fstab 中与 verity、rootfs 挂载相关的行，使原 init 不因校验失败而中断。
- `magiskboot dtb dtb.img patch` 修改 fdt 中的启动参数与 fstab 节点，常见目的是去掉 verity 标志或修正 `skip_initramfs` 相关属性。
- `magiskboot patch kernel` 面向老内核：绕过「有 ramdisk 就跳过」的 `skip_initramfs` 分支，并处理依赖 `CONFIG_KALLSYMS_ALL` 的符号解析；新 GKI 一般不需要。
- `magiskinit` 作为 PID 1 启动后先挂 `/proc`、`/sys`，解析 `androidboot.*` 与 fstab，再按 2SI 或 legacy 路径挂载分区。
- SELinux 阶段读取 `sepolicy`，用内置的 magiskpolicy 注入允许规则，或加载 `sepolicy.rules`，然后恢复 enforcing。
- 挂载完成后 `exec` 原始 init，AOSP init 继续跑 second stage，magiskd 在 `post-fs-data` 阶段启动。
- `stub` 是管理器未安装时的占位 APK，patch 时以压缩形式放进 overlay，开机后由 magiskd 释放并提示安装完整管理器。
- 版本差异要留意：v20 左右用 `sbin` 与 `magiskinit` 双模式，v24 之后 2SI 为主，v26 起 init 备份路径与 overlay 布局又有调整。
- 可靠痕迹是 `overlay.d/`、`magisk32.xz`、`magisk64.xz`、`stub.xz`、`.backup/.magisk`，以及 `init` 里出现 magisk 字符串。
- 判断「原版还是被 patch」时，同时看 ramdisk 与 vendor_ramdisk，Magisk 在不同 Android 版本会改其中一处或两处。
- 若镜像里同时存在 `init` 与 `init.orig`，直接 `cmp` 两者即可确认替换关系。
- 检测时优先看 `overlay.d` 与 `.backup` 目录，它们比 `init` 里的字符串更难被题目伪造。

### 5. AVB 与 dm-verity：为什么改 boot 会起不来

- AVB 的 vbmeta 以 `AVB0` 魔术开头，`AvbVBMetaHeader` 固定 256 字节，后面跟认证块与辅助块。
- 头部关键字段：`authentication_data_block_size`、`auxiliary_data_block_size`、算法类型、hash/signature 偏移与长度、公钥偏移、descriptors 偏移、rollback_index、flags。
- 认证块放 hash 与签名；辅助块放公钥、公钥元数据和 descriptor 链。
- descriptor 常见类型：property(0)、hashtree(1)、hash(2)、kernel cmdline(3)、chain partition(4)。
- boot 分区通常由 `AvbHashDescriptor` 覆盖，记录整段数据的 digest 与 salt；改一个字节就必须重签或关校验。
- system/vendor 由 `AvbHashtreeDescriptor` 覆盖，记录 dm-verity 的 root digest、salt、block size、data/hash blocks 与 FEC 参数。
- `avbtool info_image` 能看到 descriptor 列表、算法与 flags；`verify_image` 用公钥复算，失败会直接指出哪个分区。
- `avbmeta_has_vbmeta_images` 表示当前 vbmeta 里还链了其它分区的 vbmeta，必须逐级解链，只改顶层不等于改完。
- flags 第 0 位是 HASHTREE_DISABLED，第 1 位是 VERIFICATION_DISABLED；`--flags 2` 即关闭校验，是刷机脚本的常用手法。
- dm-verity 用 htree 把数据块组织成哈希树，root hash 写进 vbmeta 的 hashtree descriptor，启动时由 init 建映射并校验。
- FEC 提供纠错块，能容忍少量损坏，但改数据仍会导致 root hash 不匹配，不要指望 FEC 兜底。
- 改 boot 破坏的是 hash descriptor，破坏 system 则是 hashtree；两者都表现为启动中断或 dm-verity 报错。
- 解锁 bootloader 只解除「是否允许刷入」的限制，AVB 仍可能以 orange state 警告，dm-verity 仍会校验 system。
- 常见绕过是 `avbtool make_vbmeta_image --flags 2` 重生成 vbmeta，或 `fastboot --disable-verity --disable-verification flash vbmeta`。
- rollback index 用于防降级，重签时若 `--rollback_index` 小于设备存储值会被拒，改镜像前先读原值。
- hashtree descriptor 的 `partition_name` 必须与 fstab 挂载项一致，改名会让 verity 映射建不起来。
- 自签 vbmeta 需要设备处于解锁状态，否则内嵌公钥不匹配会被 bootloader 拒绝。

### 6. 分析路线：从镜像到注入点

- 先 `file` 与 `binwalk` 看压缩格式和内嵌偏移，确认 `ANDROID!` 是否在 0 偏移。
- 若魔术不在 0，用 `grep -abo 'ANDROID!'` 找真实偏移，再 `dd` 切出有效镜像。
- 优先 `unpack_bootimg --boot_img boot.img --out out`，它按 header_version 正确切段并打印头部；`magiskboot unpack -h` 适合对照。
- 读头部时核对 `header_size`、各段 size、`page_size` 三者是否自洽，异常值往往就是题目埋点。
- 解 ramdisk 后先 `cpio -itv`，关注 `init`、`init.rc`、`fstab.*`、`overlay.d/`、`.backup/` 的有无与大小。
- `readelf -h init` 判断架构与类型，`strings init | grep -i -E 'magisk|skip_initramfs'` 找 patch 痕迹。
- 通读 `init.rc` 的 `on early-init`、`on init`、`on fs`、`on post-fs-data`，与 AOSP 同版本对比新增的 `exec`、`write`、`chmod`、`import`。
- dtb 用 `dtc -I dtb -O dts` 转文本，查 `bootargs`、`qcom,board-id` 与 fstab 节点。
- `avbtool info_image --image vbmeta.img` 确认哪些分区被覆盖、flags 是否为 2、有无 chain partition。
- 综合命令链：

```text
unpack_bootimg --boot_img boot.img --out boot_out
magiskboot unpack -h boot.img
magiskboot cpio ramdisk.cpio "extract"
cpio -itv < ramdisk.cpio
strings init | grep -i -E 'magisk|skip_initramfs'
avbtool info_image --image vbmeta.img
```

- 最后把「谁替换了 init、rc 里加了什么、校验是否关闭」三件事串起来，才能判断 flag 是在 ramdisk 文件里还是由启动脚本解密。

## 攻击链与解题流程

### Step 1：识别镜像类型与头部版本

**目的**：确定是 boot 还是 vendor_boot、按哪版头解析，避免后续切段全错。
**命令**：`file boot.img` 加 `unpack_bootimg --boot_img boot.img --out boot_out`，必要时 `grep -abo 'ANDROID!' boot.img`。
**失败分支**：报 bad magic 说明偏移不为 0 或镜像被拼接，改用 `binwalk` 找偏移后 `dd` 切出再解。

### Step 2：拆出并解压 ramdisk

**目的**：拿到可读的 cpio 文件树，定位 init 与 rc。
**命令**：`magiskboot unpack boot.img` 后用 `magiskboot decompress ramdisk.cpio ramdisk.gz`，再 `gunzip -c ramdisk.gz > ramdisk.raw`。
**失败分支**：解压报错先看是否 legacy lz4 或缺 `-l`，仍失败就用 `binwalk` 找 cpio 的 `070701` 直接切。

### Step 3：判断是否被 Magisk 或自定义 init 改造

**目的**：区分原版镜像与 patch 镜像，确定还原方向。
**命令**：`cpio -itv < ramdisk.raw` 看 `overlay.d/`、`magisk32.xz`、`.backup/`，再 `strings init | grep -i magisk`。
**失败分支**：无 Magisk 痕迹但 init 异常，转去比对 `init.rc` 的 `on early-init` 段与 AOSP 差异。

### Step 4：还原原始启动逻辑并定位注入点

**目的**：找到 flag 读取、解密或后门执行的准确位置。
**命令**：解包后 `grep -n -E 'exec|write|chmod|insmod|import' init.rc`，并 `readelf -h init`、`strings init` 交叉验证。
**失败分支**：rc 被混淆或加密时，先跑 `magiskinit` 的字符串与调用链，确认它 exec 的真实 init 路径。

### Step 5：核对校验链并重打包验证

**目的**：确认修改后能否启动，以及题目是否要求绕过 AVB。
**命令**：`avbtool info_image --image vbmeta.img` 看 flags 与 descriptors，重打包用 `mkbootimg` 按原 header_version 与 page_size 对齐。
**失败分支**：校验失败就重签 vbmeta 或 `--flags 2`；仍失败检查 AVB footer、boot signature 与页对齐。

## 常见变体与绕过

- **v0–v2 老设备**：头部带 addr 与 second 段，按 1632/1648/1660 固定头长解析，不要套 v3 的 1580。
- **v3/v4 GKI 机型**：boot 里没有 ramdisk，first stage init 在 vendor_boot，先解 vendor_boot 再找注入点。
- **vendor_boot v4 多 ramdisk**：table 里 type 0/1/2 分别是 platform/recovery/dlkm，恢复镜像可能藏在 type 1。
- **legacy lz4**：无 frame 头，`file` 可能只报 data，需读前 4 字节 `0x184C2102` 并用 `lz4 -d -l`。
- **未压缩 cpio**：以 `070701` 开头，跳过解压直接 `cpio -itv`，别再 gunzip。
- **双 ramdisk 叠加**：boot 与 vendor_ramdisk 都有 init 时，以运行时拼接结果为准，两处都要看。
- **vbmeta 链式分区**：顶层 vbmeta 还链了 system/vendor 的 vbmeta，只改 boot 的 hash 不够，需逐级重签。
- **非 Magisk 的自定义 init**：init 是脚本或 busybox，`init.rc` 里 `exec` 起解密程序，flag 常在脚本的异或或 base64 里。

## 工具与脚本模板

    - `unpack_bootimg` / `mkbootimg`：AOSP 官方解包与重打包，完整支持 v0–v4 头。
    - `magiskboot`：unpack/repack/cpio/dtb/hexpatch，自动识别压缩与 Magisk 布局。
    - `avbtool`：info_image、verify_image、make_vbmeta_image，查看 descriptor 与 flags。
    - `binwalk`：定位内嵌 gzip/lz4/cpio 的偏移，处理拼接镜像。
    - `file`：快速判断压缩格式、ELF 架构与 cpio。
    - `cpio`：`-itv` 列表、`-idmv` 解包，注意 newc 与绝对路径。
    - `lz4` / `gzip` / `zstd`：手工解压，legacy lz4 要加 `-l`。
    - `dtc` / `fdtdump`：dtb 转 dts，查 bootargs 与 fstab 节点。
    - `readelf` / `objdump`：判断 init 的架构、入口与是否被 strip。
    - `strings` / `grep`：搜 magisk、skip_initramfs、androidboot 等关键字。
    - `veritysetup`：复算 dm-verity 的 root hash 与 hashtree 参数。
    - `fastboot`：仅在复现环境验证 `--disable-verity --disable-verification`。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `unpack_bootimg` 报 bad magic | 镜像前有 GPT、签名或多镜像拼接，魔术不在 0 偏移 | 用 `grep -abo 'ANDROID!'` 找偏移后 `dd` 切出 |
| ramdisk 解压失败 | legacy lz4、zstd 或实际未压缩 | 读前 4 字节判断格式，或直接交给 `magiskboot decompress` |
| cpio 解出乱码或缺文件 | 不是 newc，或硬链接/inode 处理不当 | 先 `cpio -itv` 列表，解包加 `--no-absolute-filenames` |
| 找不到 init 或 init 是链接 | Android 10+ first stage init 在 vendor_ramdisk 或 system | 同时解 boot 与 vendor_boot，追 `system/bin/init` |
| 改完镜像无法启动 | AVB hash 不匹配、dm-verity 失败或头校验和错 | `avbtool info_image` 看 flags，重算头部并重签 vbmeta |
| 重打包后偏移全错 | 未按 page_size 对齐或丢了 AVB footer | 各段向上取整，尾部保留 footer 或整体重签 |

验证要点：

- 用 `unpack_bootimg` 对重打包结果二次解析，确认 `header_size` 与各段 size 自洽。
- `cpio -itv` 确认 init 的权限、大小与备份文件，避免把目录当成 init。
- `strings init` 双向确认：原版无 magisk 关键字，patch 版有；同时查 `skip_initramfs`。
- 与 AOSP 同版本 init 的 `on early-init` 段逐行 diff，新增的 `exec`/`write` 就是注入点。
- 在 qemu 或真机上只做 `fastboot boot` 临时启动，先看内核日志再决定是否刷分区。

## 进阶方向

- GKI 与 vendor_boot v4 的 bootconfig 注入，改 `androidboot.selinux=permissive` 观察 SELinux 行为。
- magiskinit 的 preinit 设备探测与 2SI 切根路径，理解它如何在不改 system 的情况下接管启动。
- AVB 的 rollback index 与降级攻击，研究 `--rollback_index` 与设备存储值的交互。
- dm-verity 的 FEC 与 root hash 伪造边界，明确没有私钥时能改到什么程度。
- Android 14 的 init_boot 分区：ramdisk 从 boot 拆出，分析时不要找错分区。
- 高通 XBL/ABL 阶段的 boot 校验链，确认 AVB 之外是否还有平台级签名。
- OTA 的 payload.bin 提取 boot 并与本地镜像比对，定位厂商或题目做的差分改动。

## 参考来源

- AOSP `system/tools/mkbootimg`：boot image header v0–v4 规范与 unpack_bootimg 实现。
- AOSP `system/core/init`：first stage 挂载、fstab 解析与 second stage 启动流程。
- Magisk 源码 `native/src/boot`：magiskboot、magiskinit 与 boot_patch 流程。
- Android Verified Boot 2.0 规范与 `avbtool`：vbmeta 结构、descriptor 与 flags 定义。
- Linux 内核 dm-verity 文档：htree、root hash 与 FEC 的工作方式。
- GNU cpio 手册：newc 格式字段与 inode/硬链接语义。