---
title: "CTF Forensics - LUKS1/LUKS2 头与密钥槽恢复（AF 拆分/Argon2/头重建）"
categories: ["forensics"]
topics:
  - "LUKS1 592 字节头布局与 8 个 keyslot 结构"
  - "LUKS2 二进制头 + JSON 元数据与 keyslot area"
  - "PBKDF2/Argon2id 参数语义与离线爆破边界"
  - "头备份、擦除后扫描与 --master-key-file 重建"
  - "cryptsetup 离线操作与 dmsetup 手工映射"
signals:
  - "镜像或分区前 6 字节为 4C 55 4B 53 BA BE（luks\\xba\\xbe）"
  - "LUKS1 头 offset 0x68 处 payload-offset 为 0x00001000（4096 扇区 = 2 MiB）"
  - "分区末尾 size-0x4000 处再次出现 LUKS magic 与 \"keyslots\" JSON 片段"
  - "整段数据熵接近 8 bit/byte，file -s 只报 data，无任何文件系统 magic"
  - "cryptsetup luksDump 报 Device is not a valid LUKS device 或 Overflow detected"
  - "出现 argon2id / aes-xts-plain64 / AF_merge / mk-digest 等字符串"
  - "题目附带 2 MiB 或约 16 MiB 的 .img 头文件，提示先 luksHeaderRestore"
load_when: "目标出现上述信号、需要判断 LUKS1 还是 LUKS2、并规划口令恢复或头重建路线时加载本文"
---

# CTF Forensics - LUKS1/LUKS2 头与密钥槽恢复（AF 拆分/Argon2/头重建）

> **适用版本**：cryptsetup 1.6–2.7（LUKS1 全版本通用，LUKS2 自 cryptsetup 2.0 起；Argon2 自 2.0，reencrypt 自 2.3）
> **最后更新**：2026-12-13
> **覆盖**：LUKS1 头/keyslot 字节级布局、LUKS2 双头与 JSON 元数据、PBKDF/Argon2 参数含义、头擦除后的可恢复边界、离线爆破与手工 dm-crypt 映射
> **参考**：cryptsetup 源码与 man page、LUKS1/LUKS2 on-disk format 规范、RFC 9106、dm-crypt 内核文档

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

**判读：看到 X 说明 Y**

- 看到分区起始 6 字节 `4C 55 4B 53 BA BE`、offset 6 为 `00 01`：LUKS1。该 magic 与版本号都是大端，`00 02` 才是 LUKS2，两者头部长度差 16 倍（592 B vs 16 KiB）。
- 看到 LUKS1 的 `cipher-name` 不是 `aes`（例如 `twofish`、`serpent`、`cast5`）：说明格式化时显式指定了 `--cipher`。默认内核只带 aes，`cryptsetup open` 会报 `Requested cipher ... is not supported`，这是"看起来口令错"的常见误判。
- 看到 `cipher-mode` 为 `xts-plain64` 且 `key-bytes` 为 64：这是 AES-256-XTS（两把 256 位密钥），不是"512 位 AES"。写脚本按 64 字节处理主密钥才对。
- 看到 LUKS1 里 8 个 keyslot 的 active 字段只有 1 个是 `0x00AC71F3`、其余是 `0x0000DEAD`：只有一个有效口令槽，爆破目标唯一，不必猜槽。
- 看到 LUKS2 头 offset 0 之后 4096 字节里出现 `"keyslots"`、`"segments"`、`"digests"`、`"argon2id"`：JSON 区明文可读（不加密），`area.offset`/`area.size`/`kdf` 全部直接给出，先 dump JSON 再决定路线。
- 看到 LUKS2 的 `hdr_offset` 为 0 且设备尾部 16 KiB 也有 magic：这是主/备双头结构，两份 `seqid` 不同说明其中一份是旧的，`cryptsetup` 取 `seqid` 大的那份。
- 看到 `mk-digest-iter` 只有 10 或 1000，而 keyslot 的 `iterations` 是 20 万级：正常。前者只是主密钥校验的 PBKDF2 迭代（便宜），后者才是抗爆破成本所在。
- 看到整个分区熵接近 8.0 且 `file -s` 无输出：数据确已加密；此时唯一入口是头里的 keyslot，任何"文件系统修复"思路都无效。
- 看到 `luksDump` 能读但 `open` 报 `No key available with this passphrase`：头完好、只是口令不对，不要去找"头损坏"的偏方。
- 看到 `luksDump` 报 `Device ... is not a valid LUKS device` 但镜像里确实有 magic：九成是偏移问题（分区表、qcow2 头、VMDK 描述符、RAID 条带），不是头坏了。

**决策：看到 X → 下一步做什么**

- 看到 magic 在 offset 0 → 直接用 `cryptsetup luksDump <file>`；报错再用 `isLuks` 与 `file` 交叉确认是不是整盘镜像。
- 看到 magic 不在 0 而在某个 512 字节整数倍 → `dd` 抽出该段做 header 文件，或 `losetup -o <offset>` 后按分区处理；同时 `grep -abo` 扫第二处 magic，判断是否 LUKS2 尾头。
- 看到 LUKS2 JSON → 先 `--dump-json-metadata` 落盘；若 `segments` 有两条或存在 `reencrypt` 对象，说明做过在线重加密，优先找老段（老段可能用更弱/已知口令）。
- 只有头、没有数据段 → 走口令爆破路线（john/hashcat/bruteforce-luks），不要试图解密。
- 有完整镜像但头被擦 → 先按 magic 全盘扫描 + 找备份（initramfs、/boot、快照、题目附件），再考虑"已知主密钥重建头"。
- 拿到疑似主密钥（内存镜像、hiberfil、进程 core、题目泄漏）→ 走 `luksFormat --master-key-file` 重建头，比爆破快几个数量级。
- 口令正确但挂载报错 → 先核对 `payload-offset`/`segment.offset` 与 `--sector-size`，再从 `dmsetup table` 看实际映射是否偏移。

**按序补测清单（命中即止）**

1. `file disk.img && xxd -l 64 disk.img`：确认整盘还是分区、有无 qcow2/VMDK 头。
2. `grep -abo $'\x4c\x55\x4b\x53\xba\xbe' disk.img`：定位所有 magic，含 LUKS2 尾头。
3. `cryptsetup isLuks --readonly disk.img; cryptsetup luksDump --readonly disk.img`：拿到版本、cipher、payload-offset、槽状态。
4. LUKS2 再跑 `cryptsetup luksDump --dump-json-metadata disk.img | jq .`：把 keyslot/segment/digest 结构化。
5. 头缺失时 `dd if=disk.img bs=1M count=16 of=head.bin` 后逐段试 `luksDump --header`。
6. 最后才做字典爆破：先 `--test-passphrase` 单次验证链路，再上 john/hashcat 批量。

## 核心知识点

### 1. LUKS1 头：592 字节定长结构（大端）

LUKS1 头的字段区只有 592 字节，全部整数大端，字符串字段是定长 NUL 填充。头在设备/分区偏移 0，之后到 `payload-offset` 之间是 8 个 keyslot 的材料区。

| 偏移 | 长度 | 字段 | 读法与判据 |
| --- | --- | --- | --- |
| 0x00 | 6 | magic | `4C 55 4B 53 BA BE` |
| 0x06 | 2 | version | `0x0001`，非 1 即不是 LUKS1 |
| 0x08 | 32 | cipher-name | 如 `aes`，决定 `--cipher` |
| 0x28 | 32 | cipher-mode | 如 `xts-plain64`，决定 `--cipher` 的后半段 |
| 0x48 | 32 | hash-spec | 如 `sha256`，PBKDF2 的 PRF |
| 0x68 | 4 | payload-offset | 单位 512 B 扇区，默认 4096（2 MiB） |
| 0x6C | 4 | key-bytes | 主密钥字节数，32 或 64 |
| 0x70 | 20 | mk-digest | PBKDF2(MK, mk-digest-salt, iter) 的前 20 B |
| 0x84 | 32 | mk-digest-salt | 校验主密钥用的盐 |
| 0xA4 | 4 | mk-digest-iter | 通常 10 或 1000，不是抗爆破参数 |
| 0xA8 | 40 | uuid | 可打印 ASCII，适合做镜像比对锚点 |
| 0xD0 | 384 | keyslot[8] | 每槽 48 B，见下节 |

- 592 字节之后到 4096 字节是保留/填充；`luksHeaderBackup` 备份的是 `payload-offset` 之前的全部内容（LUKS1 默认 2 MiB），因此 8 个 keyslot 材料区都在备份里。
- 每个 keyslot 48 字节的结构：`+0x00` active（`0x00AC71F3` 启用 / `0x0000DEAD` 停用）、`+0x04` iterations（PBKDF2 迭代数）、`+0x08` salt[32]、`+0x28` key-material-offset（512 B 扇区为单位）、`+0x2C` stripes（AF 条数，默认 4000）。
- `key-material-offset` 指向的是"加密后的 AF 材料"起点，不是明文密钥；槽内既没有 magic 也没有长度，长度由 `stripes` 与 `key-bytes` 推出的实现长度决定，所以不要假设每槽固定 256 KiB。
- 解析最小片段（不要手抄偏移，用结构体更稳）：

```python
import struct
h = open("disk.img", "rb").read(0x250)
magic, ver = h[0:6], struct.unpack(">H", h[6:8])[0]
cipher, mode, hsh = h[8:40].split(b"\0")[0], h[0x28:0x48].split(b"\0")[0], h[0x48:0x68].split(b"\0")[0]
payload, keybytes = struct.unpack(">II", h[0x68:0x70])
mk_digest, mk_salt = h[0x70:0x84], h[0x84:0xA4]
mk_iter, = struct.unpack(">I", h[0xA4:0xA8])
for i in range(8):
    o = 0xD0 + i * 48
    active, it = struct.unpack(">II", h[o:o+8])
    salt, moff, stripes = h[o+8:o+40], struct.unpack(">I", h[o+40:o+44])[0], struct.unpack(">I", h[o+44:o+48])[0]
    if active == 0x00AC71F3:
        print(i, it, moff, stripes, salt.hex())
print(magic, ver, cipher, mode, hsh, payload, keybytes, mk_iter)
```

- 判据：`payload` 是扇区数，乘以 512 得到明文章节能映射的起点；`mk_iter` 很小是正常的，别拿它当"弱口令"证据。
- 判据：`uuid` 在 `luksHeaderBackup` 与设备上应一致，用来判断备份文件是不是同一卷（CTF 常给多个头让人猜）。

### 2. LUKS1 keyslot 的 AF 拆分与"全有或全无"

- 口令 → KEK 的链路是：`PBKDF2(passphrase, keyslot.salt, keyslot.iterations, key-bytes, hash-spec)` → KEK；再用 KEK 对 keyslot 材料区做 `AF_merge` 得到候选主密钥；最后 `PBKDF2(candidate_MK, mk_digest_salt, mk_digest_iter, 20)` 与 `mk_digest` 比较。
- AF（anti-forensic）拆分的意义：把主密钥扩散成 `stripes` 条互不相关的块，任意一条缺失或损坏，合并结果就是垃圾。它不增加密码学强度，专门对抗"只擦除/只截取部分 keyslot 扇区"的取证与擦除。
- 取证含义 1：擦除 keyslot 必须整区覆写才有效；镜像被人手工 `dd` 覆盖了前 4 KiB 的 keyslot 区，剩余部分仍然是随机噪声，无法单独读取。
- 取证含义 2：镜像被截断时，只要截断点在 keyslot 材料区之后、payload 之前，口令仍然可能有效——`open` 需要的是头和 keyslot，不要求整个数据段可读（但读文件会 EIO）。
- 取证含义 3：`mk-digest` 是"离线验证器"。爆破时不需要真正解密数据段，只要 `PBKDF2` + `AF_merge` + `PBKDF2` 两次哈希，速度瓶颈完全在 KEK 的 PBKDF2 上。
- `stripes` 不是安全参数，改大改小只影响材料区长度；CTF 里被改过的 stripes 会导致 `cryptsetup` 读出越界，报 `Overflow detected`——这是"头被手工改过"的直接指纹。
- keyslot 材料区没有 magic、没有校验和，只有 `active` 标志；`active == 0x0000DEAD` 的槽是 `luksKillSlot` 留下的墓碑，材料可能仍在，未被覆写时仍可尝试（cryptsetup 不会读，需自己 merge）。
- 单槽校验命令：`cryptsetup open --test-passphrase --key-slot 0 --readonly disk.img`，`--key-slot` 用来锁定槽位，避免多槽时误判。

### 3. LUKS2：4096 字节二进制头 + 12 KiB JSON + 设备尾部备份

LUKS2 头区总长 16 KiB（`hdr_size = 16384`）：前 4096 字节是定长二进制头，后 12288 字节是 JSON 元数据区；设备**尾部**还有一份完全相同的 16 KiB 备份头（`hdr_offset = device_size - 16384`）。

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 6 | magic | 与 LUKS1 相同 |
| 0x06 | 2 | version | `0x0002` |
| 0x08 | 8 | hdr_size | 固定 16384 |
| 0x10 | 8 | seqid | 每次写头自增，主/备不一致时取大者 |
| 0x18 | 48 | label | 可读标签，常被 CTF 用来埋提示 |
| 0x48 | 32 | csum_alg | 默认 `sha256` |
| 0x68 | 64 | salt | 头校验用盐（实现里参与 csum 计算） |
| 0xA8 | 40 | uuid | 与 LUKS1 同格式 |
| 0xD0 | 48 | subsystem | 常见 `systemd`/空 |
| 0x100 | 8 | hdr_offset | 该头自身在设备中的偏移 |
| 0x1C0 | 64 | csum | 对二进制头 + JSON 区算出的摘要 |

- 关键取证点：JSON 是**明文**。`jq .` 直接读出 `keyslots`、`segments`、`digests`、`tokens`、`config`，不需要口令。
- 校验逻辑：`csum` 覆盖"csum 字段置零的 4096 字节二进制头 + 12288 字节 JSON 区"。篡改 JSON 后必须重算，否则 `cryptsetup` 报 `Header checksum ... is invalid`；而 csum 是无密钥摘要，能重算——它只防损坏，不防恶意篡改。
- `seqid` 是冲突裁决器：主头被改坏但备头 `seqid` 更大时，`cryptsetup` 会选备头；这也是"改主头不生效"的常见原因。
- `tokens` 记录 systemd-fido2/tpm2/clevis 之类的解锁器，CTF 里常被删掉，删不干净会留下空 `{}` 键。

```json
{"keyslots": {"0": {"type": "luks2", "key_size": 64, "af": {"type": "luks1", "stripes": 4000},
   "area": {"type": "raw", "offset": "32768", "size": "258048",
            "encryption": "aes-xts-plain64", "key_size": 64},
   "kdf": {"type": "argon2id", "time": 6, "memory": 1048576, "cpus": 4, "salt": "..."}}},
 "segments": {"0": {"type": "crypt", "offset": "16777216", "size": "dynamic",
                    "iv_tweak": "0", "encryption": "aes-xts-plain64", "sector_size": 512}},
 "digests": {"0": {"type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256"}}}
```

### 4. LUKS2 keyslot 布局与 Argon2id 参数

- `area.offset` 是字节偏移（不是扇区），默认槽 0 在 `32768`（32 KiB，即两个 16 KiB 头之后）；`area.size` 默认 `258048`（252 KiB），槽位按 256 KiB 步进，剩下的 4 KiB 是对齐填充。
- 每个槽的 `area.encryption` 可以不同于数据段：LUKS2 允许 keyslot 用 `aes-xts-plain64` 而数据段用 `aes-cbc-essiv:sha256`，判读时必须分别读，不要互相代入。
- `kdf.type = argon2id` 时字段是 `time`（迭代次数）、`memory`（KiB，默认常见 `1048576` 即 1 GiB）、`cpus`（并行度，默认 4，最大受 `--pbkdf-parallel` 限制）、`salt`（base64）；`argon2i` 只出现在早期或手工指定场合。
- `kdf.type = pbkdf2` 时字段是 `iterations` + `hash`，这是给了 `--pbkdf pbkdf2` 或老工具链生成的头，爆破成本远低于 Argon2，优先打。
- Argon2 的成本是**内存**而不是迭代：1 GiB × 4 线程意味着并行爆破时每个候选都要吃掉 GB 级内存，CPU 核多也上不去；CTF 环境常因 `--pbkdf-memory` 被调小或 `--pbkdf-force-iterations` 被固定而变得可破。
- 判据：`memory` 小于 65536（64 MiB）或 `time` ≤ 2 → 基本可以上 GPU/多进程字典；`memory = 1048576, time ≥ 6` → 只值得用题目给的线索（口令片段、键盘布局、字典）而不是穷举。
- 判据：`digests[].keyslots` 把多个槽绑定到同一段，说明"任一口令都能解同一段"；`digests[].segments` 指向 `segments` 键，重加密时会看到两套段 + 两套 digest。
- `priority`（`prefer`/`normal`/`ignore`）影响 `cryptsetup open` 试槽顺序，不影响可行性；`ignore` 常见于被弃用的槽。
- 槽位换算：`cryptsetup luksDump` 打印的是"Keyslots area"总量，具体每槽偏移只信 JSON 的 `area.offset`，不要用 `32 KiB + n*256 KiB` 硬编码。

### 5. 头擦除后的可恢复边界

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 头完整、口令未知 | `luksDump` 正常，`--test-passphrase` 全槽失败 | 字典/规则爆破，或从内存/明文找口令 |
| 主头被擦、备头还在（LUKS2） | offset 0 无 magic，`size-16384` 有 magic 且 `hdr_offset` 自洽 | 用 `--header` 指向尾部 16 KiB 的拼接文件 |
| 两份头都被擦、keyslot 区被覆写 | 全盘无 magic，前 2 MiB 是纯随机 | 只能靠外部泄漏的主密钥重建 |
| 两份头都被擦、keyslot 区完好 | 头区有随机数据但无 magic，payload-offset 处仍有高熵数据 | 基本无解：salt/iterations/stripes 都在被擦的 592 字节里 |
| 拿到主密钥 | 有 32/64 字节候选 + 已知 cipher/key-bytes | `luksFormat --master-key-file` 建新头，再 `open` |
| 拿到口令但头参数被改 | 口令正确却 `mk-digest` 不匹配 | 用 `--master-key-file` 或按原参数手工重算 |

- LUKS1 头没有备份副本（规范只定义偏移 0 的一份），所以"LUKS1 头被擦"几乎等于数据不可恢复；LUKS2 的双头是唯一的救命设计，务必先查设备尾部。
- 头被擦后 keyslot 材料区仍是随机噪声，无法从材料反推 salt：这是 AF + PBKDF2 的设计目的，任何"从 keyslot 反推"的工具都不可信。
- 唯一现实的恢复路径是"主密钥已知"。主密钥可以从挂载状态的内存镜像（`dm-crypt` 的 `struct crypt_config` 里保存 `key`）、hiberfil、进程 core、KVM/VMware 快照里找；找到后 64 字节足以重建。
- 重建头的正确姿势是让 cryptsetup 自己算 keyslot，而不是手写字节：

```bash
head -c 64 mk.bin > mk64.bin                      # 32 字节主密钥就取 32
cryptsetup luksFormat --type luks1 --cipher aes-xts-plain64 --key-size 512 \
  --master-key-file mk64.bin --batch-mode disk.img
cryptsetup open --readonly disk.img p1              # 用原 payload-offset 打开
```

- 注意 `--key-size` 要等于原头的 `key-bytes * 8`（64 B → 512），cipher/mode 必须与原头一致，否则解出来是乱码但不会报错——这类"解开了但全是垃圾"的情况要先怀疑参数而不是数据。
- 若只缺头、数据段完好：重建头的 `payload-offset` 也要与原值一致，否则文件系统起点错位；不知道原值时用 `file` 在候选偏移上试。

### 6. 已知明文、爆破与"头降级"边界

- 已知明文对 XTS/CBC-ESSIV 没有密钥恢复能力：XTS 的每个 512 B 扇区独立 tweak，已知 `P`/`C` 只能得到该扇区的一次性 keystream，换个扇区就失效；CBC-ESSIV 每扇区 IV 由扇区号经 ESSIV 加密得到，已知明文对只能构成 AES 的已知明文对，不降低 128 位安全。
- 已知明文真正的用途：确认 payload 偏移、扇区大小、cipher 是否真的按头里写的执行，以及验证"解密后前 512 字节是否等于某个已知文件头"。
- 唯一能击穿的是头篡改：LUKS1 头无认证，攻击者可把 `cipher-mode` 改成弱模式、或把 `key-bytes` 改小，诱导受害者在被改过的卷上重新输入口令；这类 Evil-Maid 变体需要"受害者再次解锁"这一前置条件，纯离线镜像用不上。
- LUKS2 加了 csum 只是检测损坏；攻击者能改 JSON 也能重算 csum，因此不要把"csum 校验通过"当作"头可信"。
- 爆破路线的成本排序：`kdf=pbkdf2, iterations 小` < `argon2id, memory 小` < `argon2id, memory 1 GiB`；先看参数再决定投入，不要一上来就上 GPU 集群。
- 单次验证的正确方法：`cryptsetup open --test-passphrase --readonly --key-slot N disk.img` 的退出码即可，无需 `open` 成功（`open` 会尝试建立 dm 设备，容器里常失败但口令判定已完成）。
- 口令候选的排序经验：CTF 里 70% 是题目给的提示词变体、20% 是常见弱口令表、10% 才是需要规则的。先 `--test-passphrase` 试几十个，再上 john。

## 攻击链与解题流程

### Step 1：确定镜像形态与 LUKS 边界

**目的**：把"整盘/qcow2/VMDK/分区/裸加密段"分清，得到可直接喂给 cryptsetup 的文件或块设备。
**命令**：`file disk.img; xxd -l 512 disk.img | head -5; qemu-img info disk.img; fdisk -l disk.img 2>/dev/null | head -20`
**失败分支**：`file` 报 `QEMU QCOW Image` → `qemu-img convert -O raw disk.img disk.raw` 后再看；报 `VMware4 disk image` → `qemu-img convert` 或直接按 VMDK sparse 解析；只有 MBR/GPT 且分区 1 是 Linux 类型 → `losetup -Pf --show disk.img` 后对 `/dev/loopXp1` 操作，**不要**对整盘 luksDump。

### Step 2：读头并把参数固定下来

**目的**：拿到版本、cipher/mode/key-bytes/payload-offset（LUKS1）或 JSON 全量（LUKS2），把后续所有命令的参数固定，避免反复试错。
**命令**：`cryptsetup luksDump --readonly disk.img | tee dump.txt`；LUKS2 追加 `cryptsetup luksDump --dump-json-metadata --readonly disk.img > meta.json && jq . meta.json`
**失败分支**：`luksDump` 报 `not a valid LUKS device` → 用 `grep -abo` 找 magic 的实际偏移，`dd` 出该段或 `losetup -o`；报 `Overflow detected` → 头字段被手工改过（常见 `stripes` 或 `payload-offset` 越界），改用 `--header` 指向手工抽出的 592 字节+padding 文件。

### Step 3：判定"是爆破还是重建"

**目的**：在有头/无头、有主密钥/无主密钥之间选路线，避免在不可恢复的镜像上浪费时间。
**命令**：有头先 `cryptsetup open --test-passphrase --readonly --key-slot 0 disk.img`；无头先 `grep -abo $'\x4c\x55\x4b\x53\xba\xbe' disk.img | head`；怀疑有主密钥则 `grep -abo` 找内存镜像里的 `aes-xts-plain64` 或用 vol3 的 `windows.truecrypt`/`linux` 插件思路提取 dm 表。
**失败分支**：全盘无 magic 且 payload 起点仍是高熵 → 停止爆破，转向"找主密钥"：查内存镜像、hiberfil、VM 快照的 `.vmem/.vmss`、题目附带的 core dump；若都没有，确认该题是否本来就只要求"证明不可恢复"（有些题答案是 `unrecoverable`）。

### Step 4：执行口令恢复或头重建

**目的**：用最小算力拿到可挂载的明文卷。
**命令**：`python3 /usr/share/john/luks2john.py disk.img > h.txt && john --wordlist=rockyou.txt h.txt`；或 `hashcat -m 14600 h.txt rockyou.txt`（先 `hashcat --example-hashes | grep -i luks` 确认本机支持的 mode）；已知主密钥则按"核心知识点 5"的 `luksFormat --master-key-file` 重建。
**失败分支**：john 报 `No hash loaded` → LUKS2 头没被识别，改用 `luks2john.py` 的最新版本或手工截取 16 KiB 头再跑；Argon2 内存不够 → 先在本地把 `meta.json` 里的 `memory` 与 `time` 抄下来，用 `--pbkdf-memory` 限制的 `cryptsetup` 单次验证，确认口令再换机器；重建后解出乱码 → cipher/mode/key-size/payload-offset 有一项与原头不符，回到 Step 2 重读。

### Step 5：挂载并回填时间线与证据

**目的**：证明解出来的卷就是目标卷，并从中取 flag/关键文件。
**命令**：`cryptsetup open --readonly --type luks1 --cipher aes-xts-plain64 --key-size 512 disk.img p1 && file -s /dev/mapper/p1 && mount -o ro /dev/mapper/p1 /mnt`；失败时改走 `dmsetup`：`echo "0 $(blockdev --getsz disk.img) crypt aes-xts-plain64 $(xxd -p -c 64 mk.bin) 0 disk.img 4096" | dmsetup create p1`
**失败分支**：`mount` 报 `wrong fs type` 但 `file -s` 认出了 ext4 → 卷内有分区表（LVM/LUKS 套娃），先 `kpartx -a /dev/mapper/p1` 或 `vgchange -ay`；`file -s` 也是 data → 参数错（多半是 `--sector-size` 或 `--offset`）；`dmsetup` 报 `Invalid argument` → key 的十六进制长度不等于 `key-bytes`，或 offset 单位用了字节而不是 512 B 扇区。

## 常见变体与绕过

- **LUKS2 只有尾头可用**：主头被擦，设备尾部 16 KiB 备份仍在；判据是 `size-16384` 处出现 magic 且 `hdr_offset` 等于该偏移，动作是把尾部 16 KiB `dd` 到与数据设备等长的稀疏文件对应位置再 `--header`。
- **LUKS2 在线重加密残留**：`reencrypt` 对象 + 双段双 digest，说明 `cryptsetup reencrypt` 被中断；判据是 `segments` 有两个键或 JSON 含 `"reencrypt"`，老段的口令往往就是题目给的那个。
- **LUKS1 keyslot 被手工置 DEAD**：`active == 0x0000DEAD` 但材料未覆写；判据是 active 值不是 `0x00AC71F3` 而该槽 `iterations/salt` 仍非零，可用自己写的 AF_merge 脚本尝试。
- **cipher 被换成 non-default**：`cipher-name = twofish`/`serpent`；判据是 `luksDump` 的 Cipher name 一行不是 aes，且 `open` 报 unsupported cipher——需要 `modprobe` 对应算法或换内核。
- **payload-offset 被改大**：数据段前插入垃圾让 `mount` 偏移错；判据是 `payload-offset` 不是 4096 且解密后 `file -s` 为 data，按新偏移重新映射后能认出 ext4。
- **key-bytes 与实际不符（头降级）**：`key-bytes` 改成 32 而实际主密钥 64 字节；判据是解密后每隔 16 字节出现重复/错位模式，用原 64 字节 + XTS 重新映射才正常。
- **sector-size 4096**：LUKS2 段声明 `sector_size: 4096`（4Kn 盘或 `--sector-size 4096`）；判据是解密后偏移正确但内容整体错位，`--sector-size 4096` 重开即可。
- **LUKS 套 LVM 或 LVM 套 LUKS**：判据是解密后 `file -s` 报 `LVM2 PV` 或分区表，顺序必须由外向内解，反向操作会得到"看起来像加密数据"的乱码。
- **整盘镜像里分区不是从 0 开始**：判据是 magic 出现在 `512*n` 且 `fdisk -l` 有对应分区，用 `losetup -o $((512*n))` 或 `dd skip` 处理。
- **头备份文件自带 padding**：题目给的 `.img` 大小恰好等于原 `payload-offset`；判据是 `luksHeaderRestore` 成功但 `open` 仍失败，需检查是否把备份写到了错误的设备/偏移。

## 工具与脚本模板

- `cryptsetup luksDump --readonly <dev|file>`：只读解析头；`--dump-json-metadata` 仅 LUKS2，直接给完整 JSON。
- `cryptsetup isLuks <file>`：退出码 0/1 判定 magic，脚本里比 grep 更稳。
- `cryptsetup luksHeaderBackup <dev> --header-backup-file hdr.img`：备份 `payload-offset` 之前的全部内容（含 keyslot）。
- `cryptsetup luksHeaderRestore <dev> --header-backup-file hdr.img --batch-mode`：恢复头，`--batch-mode` 免交互确认。
- `cryptsetup open --test-passphrase --key-slot N --readonly <dev>`：只验口令，不建 dm 设备，适合爆破脚本循环。
- `cryptsetup open --readonly --header hdr.img <data_dev> name`：分离头模式，`--header` 指向抽出的头文件。
- `cryptsetup erase <dev>` / `luksErase`：擦 keyslot（危险操作，仅用于理解擦除行为与验证"擦不干净"的残留）。
- `bruteforce-luks -f dict.txt -t 4 <dev>`：直接对设备做多线程口令尝试，无需先导 hash。
- `john --format=luks hash.txt`（配合 `luks2john.py`）：LUKS1/LUKS2 都能处理，输出 `$luks$` 格式。
- `hashcat -m 14600`：LUKS1 的 GPU 模式；LUKS2 用本机 `--example-hashes` 查实际支持的 mode 再跑。
- `dmsetup create p1 --table "0 <sectors> crypt aes-xts-plain64 <keyhex> 0 <dev> <offset_sectors>"`：绕过 cryptsetup 手工映射，用于参数被改坏的头。
- `qemu-img convert -O raw`、`losetup -Pf --show`、`kpartx -a`：把嵌套容器/分区摊平，是 LUKS 题的第一步标配。

最小可用脚本（只依赖 python3 标准库 + cryptsetup 命令），做"扫 magic + 逐个尝试作为头"：

```python
import subprocess, sys, os
MAGIC = b"LUKS\xba\xbe"
img = sys.argv[1]
size = os.path.getsize(img)
with open(img, "rb") as f:
    data = f.read()
offs = []
i = data.find(MAGIC)
while i != -1:
    if i % 512 == 0:
        offs.append(i)
    i = data.find(MAGIC, i + 1)
print("candidate offsets:", offs, "size:", size)
for off in offs:
    hdr = f"/tmp/hdr_{off}.bin"
    with open(hdr, "wb") as g, open(img, "rb") as f:
        f.seek(off); g.write(f.read(16384 if off else 16384))
    r = subprocess.run(["cryptsetup", "luksDump", "--readonly", "--header", hdr],
                       capture_output=True, text=True)
    print(off, r.returncode, (r.stdout or r.stderr).splitlines()[:2])
```

依赖：`cryptsetup`、`python3`。要点是先按 512 字节对齐过滤候选，否则 PNG/压缩数据里的随机 magic 会把候选数炸到几万个。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `luksDump` 正常，`open` 报 `is not a LUKS device` | 把分区当整盘（或反之），或 `--header` 与数据设备混用 | 明确 `--header` 是头设备、位置参数是数据设备，两者可分离 |
| 口令正确但 `open` 卡住/超时 | Argon2 `memory=1 GiB`、`cpus=4`，容器内存不足 | 先 `--test-passphrase` 单次验证；爆破前把 `meta.json` 的 KDF 参数抄下来评估 |
| 解密后 `file -s` 为 data | `payload-offset`/`segment.offset` 或 `--sector-size` 错 | 用头里的原值重映射；4Kn 盘加 `--sector-size 4096` |
| 解出乱码但无报错 | cipher/mode/key-size 与原头不一致 | 严格照 `luksDump` 的 Cipher/Cipher mode/Key bits 三项传参 |
| john 报 `No hash loaded` | 用 `luks2john.py` 处理了 LUKS1，或头不完整 | LUKS1 用 `luks2john` 的 LUKS1 分支或手工截 2 MiB；LUKS2 必须 16 KiB 完整头 |
| `Header checksum is invalid` | JSON 被改且未重算 csum，或主备头混拼 | 换另一份头（看 `seqid`），或按规范重算 csum |
| `Overflow detected` | `stripes`/`payload-offset` 被改到越界 | 用 `--header` + 手工修补后的头，先 `luksDump` 验证字段合理 |
| 恢复头后仍无法挂载 | 恢复到了错误偏移，或备份是另一个卷的 | 比对 `uuid`，并确认 `payload-offset` 与数据段起点一致 |

- 验证：`cryptsetup luksDump` 输出的 `UUID` 与题目/其他副本一致，才算"操作的是同一个卷"。
- 验证：`--test-passphrase` 返回 0 后再 `open`，且 `file -s /dev/mapper/X` 认出 ext4/LVM，才算"口令与参数同时正确"。
- 验证：解密后 `sha256sum` 前 1 MiB 与已知明文（题目给的校验值/同版本镜像）一致，才算"偏移与 sector-size 都对"，而不是只看到有输出。
- 验证：`cryptsetup luksDump` 无告警、`dmsetup table` 的 offset 与头里的 `payload-offset` 吻合，才算"映射正确"。
- 验证：重建头后用原口令（或原主密钥）能解出与原始明文一致的卷，才算"头重建成功"；只 `open` 成功不算。

## 进阶方向

- 复现 AF 拆分：给定 `key-bytes` 与 `stripes`，写 `AF_split`/`AF_merge` 并与 cryptsetup 生成的真实槽位对齐，验证"丢一条 stripe 即全废"的具体阈值。
- 构造 LUKS1 头降级实验：把 `cipher-mode` 从 `xts-plain64` 改成 `cbc-essiv:sha256`、`key-bytes` 改成 32，观察内核是拒绝还是静默解出错位数据，量化"头无认证"的实际影响面。
- LUKS2 csum 重算器：按规范实现"置零 csum → 拼 JSON → sha256 → 写回"，用来修复被改坏的 JSON 而不触发 `cryptsetup` 拒绝。
- 从内存镜像恢复 dm-crypt 主密钥：定位 `struct crypt_config`（`key`、`key_size`、`cipher` 字符串），在 Volatility3 的 linux 插件基础上加一条"按 `aes-xts-plain64` 字符串回溯"的启发式。
- 量化 Argon2 参数的爆破经济学：在同一台机器上测 `memory × time` 与候选/秒的关系，画出"1 GiB 内存下 GPU 是否仍然有效"的曲线。
- 检验 LUKS2 双头冲突：手工把两份头改成不同 `seqid`/不同 keyslot，观察 cryptsetup 的选择规则，形成"哪份头会被信任"的判定表。
- 研究 `cryptsetup reencrypt` 中断现场：构造中断的 reencrypt，分析老段与新段的 keyslot 关系，验证"只有老口令能否读出全部数据"。

## 参考来源

- cryptsetup 项目仓库（源码、man page、issue 中的格式细节）：https://gitlab.com/cryptsetup/cryptsetup（访问于 2026-12-13）
- LUKS2 on-disk format 规范（cryptsetup 维护的 LUKS2-docs 仓库）：https://gitlab.com/cryptsetup/LUKS2-docs（访问于 2026-12-13）
- LUKS1 on-disk format specification（cryptsetup 项目文档中的 LUKS1 规范，未附链接）
- cryptsetup(8) 手册页：https://man7.org/linux/man-pages/man8/cryptsetup.8.html（访问于 2026-12-13）
- Linux 内核 dm-crypt 文档：https://www.kernel.org/doc/html/latest/admin-guide/device-mapper/dm-crypt.html（访问于 2026-12-13）
- RFC 9106（Argon2 密码哈希）：https://www.rfc-editor.org/rfc/rfc9106.html（访问于 2026-12-13）
- hashcat 示例哈希与模式表（含 LUKS 模式）：https://hashcat.net/wiki/doku.php?id=example_hashes（访问于 2026-12-13）
- John the Ripper jumbo（`luks2john.py` 与 `--format=luks`）：https://github.com/openwall/john（访问于 2026-12-13）
- ArchWiki dm-crypt/Device encryption（参数与挂载实践）：https://wiki.archlinux.org/title/Dm-crypt/Device_encryption（访问于 2026-12-13）
- Clemens Fruhwirth, "New Methods in Hard Disk Encryption"（2005，AF 拆分与 LUKS 设计原始论文，未附链接）
