---
title: CTF Misc - 压缩包与归档格式
categories: ["misc"]
topics:
  - ZIP
  - ZIP64
  - RAR
  - 7z
  - tar
  - bkcrack
  - known plaintext
  - CRC32
signals:
  - zip
  - rar
  - 7z
  - tar
  - password
  - bkcrack
  - crc
  - encrypted archive
load_when: 题目给加密/损坏/嵌套压缩包，需要口令恢复、明文攻击、CRC 爆破或结构修复。
---

# CTF Misc - 压缩包与归档格式

> **适用版本**: 7-Zip 23，unzip 6.0，bkcrack 1.7，hashcat 6.2，Python 3.12（zipfile/pyzipper）
> **最后更新**: 2026-11-28
> **覆盖**: ZIP 结构、伪加密、明文攻击、CRC 爆破、ZIP64、RAR/7z/tar、嵌套/炸弹/路径穿越
> **参考**: ctf-wiki 归档, bkcrack, ZIP 格式, 7-Zip, RAR 技术说明

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [ZIP 结构](#zip-结构)
  - [伪加密与标志位](#伪加密与标志位)
  - [口令与明文攻击](#口令与明文攻击)
  - [CRC32 与已知明文](#crc32-与已知明文)
  - [ZIP64 与异常](#zip64-与异常)
  - [RAR 与 7z](#rar-与-7z)
  - [tar 与嵌套](#tar-与嵌套)
  - [炸弹与路径穿越](#炸弹与路径穿越)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

压缩包题的入口是“**格式细节**”：加密标志、CRC、注释、目录区。先看 `zipinfo -v`，再决定爆破/修复/明文攻击。

五分钟内做完：

1. `file`、`binwalk`、`zipinfo -v`。
2. 看是否有加密标志（通用位 0）。
3. 看是否伪加密（本地头/中央目录标志不一致）。
4. 看注释/extra 字段。
5. 看是否有已知明文（图片头、flag 头）。
6. 试常见口令字典。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 中央目录标志位 1，本地 0 | 伪加密 | 改回 0 |
| 有加密但无口令 | 明文攻击 | bkcrack |
| 小文件 + CRC | CRC 爆破 | 枚举内容 |
| `PK\x03\x04` 后异常 | 结构损坏 | 修复/手工解析 |
| 嵌套多层 | 递归解 | 脚本化 |
| 解压报错 | 数据描述符/大小 | 手工解析 |

## 核心知识点

### ZIP 结构

- 本地文件头 `PK\x03\x04`；
- 文件数据；
- 数据描述符（可选）；
- 中央目录 `PK\x01\x02`；
- 中央目录结束 `PK\x05\x06`（ZIP64 为 `PK\x06\x06`）。

关键字段：压缩方法、CRC32、压缩/未压缩大小、文件名长度、extra 长度、通用标志位。

### 伪加密与标志位

通用标志位 bit0 = 加密。伪加密：中央目录置 1、本地头置 0（或反之），工具报加密但实际无密钥。

修复：把两处标志位都改 0；或直接 `7z x`（部分工具忽略）。

### 口令与明文攻击

- **字典**：`rockyou.txt`、题目提示词；
- **掩码**：`hashcat -m 17200`（ZIP）；
- **已知明文**：ZIP 传统加密（ZipCrypto）可用 `bkcrack`。

bkcrack 需要至少 12 字节已知明文（其中 8 字节连续）：

```bash
bkcrack -C enc.zip -c secret.txt -p plain.txt
bkcrack -C enc.zip -k <key> -U out.zip pass
```

### CRC32 与已知明文

小文件（1–4 字节）可枚举内容匹配 CRC：

```python
import zlib, itertools
target = 0x12345678
for b in itertools.product(range(256), repeat=2):
    if zlib.crc32(bytes(b)) == target:
        print(bytes(b))
```

也可用 `crc32` 反推 4 字节（线性）。

### ZIP64 与异常

文件 > 4GB 或条目 > 65535 时用 ZIP64。CTF 常见：

- 伪造 ZIP64 使工具解析错位；
- 大小字段为 0xFFFFFFFF；
- 数据描述符缺失。

手工解析中央目录最可靠。

### RAR 与 7z

- RAR5 头结构、加密头（`-hp`）；
- 7z 头压缩/加密；
- 口令爆破用 hashcat（`-m 13000` RAR5、`-m 11600` 7z）。

CTF 里 RAR 常考“注释/文件名编码/恢复卷”。

### tar 与嵌套

tar 无压缩，常与 gzip/bzip2/xz 嵌套：

```bash
tar tvf a.tar
# 递归解
while file "$f" | grep -qE 'compress|archive'; do ...; done
```

注意 tar 的路径穿越（`../`）与符号链接。

### 炸弹与路径穿越

- **zip bomb**：高压缩比，解压耗尽磁盘；
- **路径穿越**：条目名 `../../etc/cron.d/x`；
- **符号链接**：指向外部文件。

CTF 里可能要求“不解压读出内容”或“构造穿越包”。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/格式层（ZIP 的本地头与中央目录、CRC32、ZipCrypto 的数学性质是否仍成立）｜L2 实现/库层（bkcrack、hashcat、Info-ZIP、7-Zip、Python zipfile 的版本行为）｜L3 工具/环境层（发行版默认工具、ZIP64 定位策略、中文名编码）｜L4 题型/出题层（结构伪造与嵌套还是纯口令爆破）。
- **L1｜ZIP 的本地头与中央目录结构**：仍然成立。`PK\x03\x04`、`PK\x01\x02`、`PK\x05\x06` 三段签名（ZIP64 另以 `PK\x06\x06` 收尾）、通用标志位 bit0 表示加密、CRC32 与两套大小字段，都是 APPNOTE 固化的内容；正文"手工解析中央目录最可靠"在结构损坏与伪造场景下仍是最优解，把大小字段写成 0xFFFFFFFF 也只能靠它定位真实边界。
- **L1｜伪加密的标志位不一致**：仍然成立。中央目录置 1、本地头置 0（或反之）导致工具误报加密，仍靠把两处 bit0 都改回 0 解决；根本原因是不同工具分别信任本地头或中央目录，这个分歧不会随版本消失，用 `7z x` 直接忽略也能过。
- **L1｜ZipCrypto 已知明文攻击的数学基础**：仍然成立但边界很窄。传统 PKWARE 加密用 CRC32 参与密钥流，已知 12 字节明文（其中 8 字节连续）即可反解，这个性质没变；但它对 WinZip AES（加密方法 99）与 7z 的 AES-256 完全无效，看到方法 99 就别再试 bkcrack。
- **L2｜bkcrack 1.7**：仍然成立。要求至少 12 字节已知明文、其中 8 字节连续的门槛未变，`-C` 指定包、`-c` 指定成员、`-p` 给明文、`-U` 重写出可解包的用法仍是主线；1.7 之后对多成员包的处理更宽松，但缺 8 字节连续明文仍然直接无解。
- **L2｜hashcat 6.2 的模式号**：条件可用。`-m 17200`（ZIP）、`-m 13000`（RAR5）、`-m 11600`（7z）编号未变，但 RAR5 需先用 rar2john 生成 `$rar5$` 行、7z 只支持 AES-256 且部分链式参数解不出；直接把压缩包丢给 hashcat 是常见错误。
- **L2｜Info-ZIP unzip 6.0**：窗口收窄。6.0 发布于 2009 年，此后长期未更新，对 ZIP64 与 UTF-8 标志（通用位 bit11）的处理与 7-Zip 不同，中文名乱码、超过 4GB 解压失败都源于此；正文的 `zipinfo -v` 诊断仍有效，但解包改用 7-Zip 24 或 Python 3.12 的 zipfile 更稳。
- **L3｜Python zipfile 与 AES**：仍然成立。3.12 与 3.13 的 `zipfile` 仍只支持传统 ZipCrypto，遇到加密方法 99 直接抛错、不提供回退；这类题要么装 pyzipper，要么用 7z，别在标准库上反复试参数。
- **L3｜7-Zip 24 与 25 的行为**：仍然成立。`7z x` 忽略伪加密、`-p` 传口令、`-mhe=on` 头部加密的表现与旧版一致，`7z l -slt` 输出 Method 与 Encrypted 字段可用于快速判型；跨大版本互解时注意 RAR5 与固实块的兼容差异。
- **L3｜tar 嵌套与路径穿越**：仍然成立。tar 自身不压缩、靠 gzip 与 xz 套娃，`tar tvf` 逐层看仍是标准动作；GNU tar 1.35 对含 `../` 的成员只警告不拦截，解压前必须先列表核对，符号链接成员同理。
- **L4｜题型重心**：窗口收窄。2023 年后压缩包题更多是"结构伪造加多层嵌套加头部加密"的复合题，纯 CRC 爆破（1 到 4 字节）退为入门题；RAR 恢复卷、文件名编码这类老考法已明显变少。
- **验证**：先看 `zipinfo -v x.zip` 输出的前 40 行，确认通用标志位与压缩方法，再 `7z l -slt x.zip` 对照 Encrypted 与 Method 字段，最后用 `python -c "import zipfile;print([(i.filename,i.compress_type,i.flag_bits) for i in zipfile.ZipFile('x.zip').infolist()])"` 确认是否 method 99，三条一致再决定走爆破还是修结构。

## 攻击链与解题流程

### Step 1：识别格式

`file`、魔数、`zipinfo -v`、`7z l -slt`。

### Step 2：看加密

标志位、加密头、口令提示。

### Step 3：选攻击

伪加密→改位；已知明文→bkcrack；小文件→CRC；弱口令→字典。

### Step 4：修复/解压

手工改字节；`zip -FF` 修复；`7z x`。

### Step 5：取 flag

解压后文件；注意隐藏文件/注释。

### Step 6：验证

CRC 校验；文件可读；flag 格式。

## 常见变体与绕过

- **双压缩包**：外层伪加密、内层真加密。
- **分卷**：合并后解压。
- **注释藏 flag**：`unzip -z`。
- **文件名编码**：GBK/UTF-8。
- **数据描述符**：流式 ZIP。
- **密码在图片**：OCR/隐写。

## 工具与脚本模板

```bash
# 1. 查看结构
zipinfo -v target.zip
7z l -slt target.zip
```

```bash
# 2. bkcrack 明文攻击
bkcrack -C target.zip -c flag.txt -p known.txt
bkcrack -C target.zip -k 12345678-... -U out.zip password
```

```python
# 3. CRC 爆破（2 字节）
import zlib, itertools
t = 0xDEADBEEF
for b in itertools.product(range(256), repeat=2):
    if zlib.crc32(bytes(b)) == t:
        print(bytes(b)); break
```

```python
# 4. 伪加密修复（清 bit0）
data = bytearray(open('a.zip','rb').read())
for sig in (b'PK\x03\x04', b'PK\x01\x02'):
    i = data.find(sig)
    # 偏移因头而异，需按格式定位 flag 字段
open('fixed.zip','wb').write(data)
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 报加密但无密码 | 伪加密 | 清标志位 |
| bkcrack 失败 | 明文不足 12B | 找更长已知明文 |
| 解压乱码 | 文件名编码 | 指定 `-O CP936` |
| CRC 不匹配 | 数据损坏 | 修复/重下 |
| 嵌套解不完 | 深度 | 脚本递归 |
| 大小超限 | ZIP64 | 手工解析 |

验证：`unzip -t`；CRC 正确；内容可读。

## 进阶方向

- ZIP 传统加密算法实现。
- RAR5 头解析。
- 压缩侧信道。
- 归档格式 fuzz。
- 密码恢复 GPU 优化。

## 参考来源

- [ctf-wiki 归档](https://ctf-wiki.org/misc/archive/zip/) — 访问于 2026-11-28
- [bkcrack](https://github.com/kimci86/bkcrack) — 访问于 2026-11-28
- [ZIP 格式](https://en.wikipedia.org/wiki/ZIP_%28file_format%29) — 访问于 2026-11-28
- [7-Zip](https://www.7-zip.org/) — 访问于 2026-11-28
- [RAR 技术说明](https://www.rarlab.com/technote.htm) — 访问于 2026-11-28
- [hashcat](https://hashcat.net/hashcat/) — 访问于 2026-11-28
- [John the Ripper](https://www.openwall.com/john/) — 访问于 2026-11-28
- [pyzipper](https://github.com/danifus/pyzipper) — 访问于 2026-11-28
