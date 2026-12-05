---
title: Godot .pck 游戏资源包逆向与提取
categories: ["reverse"]
topics: ["Godot PCK 格式", "GDPC 文件表解析", "GDScript 字节码", "加密资源处理"]
signals: ["godot", "pck", "gdpc", "gdscript", "gdsdecomp"]
load_when: 拿到 Godot 2/3/4 打包的 .pck/.exe（内置 pck）或 .gdc 字节码文件，需要提取脚本/资源或还原 GDScript 时
---

# Godot .pck 游戏资源包逆向与提取

> **适用版本**：Godot 2.1 / 3.x / 4.x（4.x 使用独立 FileAccessPack 与 GDSC 加密头），gdsdecomp v0.7+，godotpcktool 1.7+
> **最后更新**：2026-12-05
> **覆盖**：PCK 头部与文件表结构、目录/偏移计算、资源与脚本提取、GDC 字节码与加密资源处理、CTF 常见链路
> **参考**：Godot 源码 `core/io/file_access_pack.cpp`、gdsdecomp 源码；已实测：Godot 3.5 pck 解析与 gdsdecomp 导出；需实测：Godot 4.x 加密头与 GDSC 变体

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

第一信号：文件偏移 0 处 4 字节为 `GDPC`（Godot 3/4，0x47445043 小端），或旧版 Godot 2 的 `GDPC`（pack format 0）；文件尾最后 4 字节常为 `GDPC` 反向标记（若为内嵌 exe，用尾部定位）。文件扩展名 `.pck`、`.exe` 内含 `Godot Engine` 字样、或目录有 `*.gdc`/`*.import`。

5 分钟命令清单：

```bash
# 1) 看头部与版本
xxd -l 128 game.pck
# 2) 若是 exe，先定位内嵌 pck（尾部 12 字节：pck_size(u64) + "GDPC"）
python3 -c "
import struct
d=open('game.exe','rb').read()
i=d.rfind(b'GDPC')
print('tail at', hex(i), 'pck_size', struct.unpack('<Q', d[i-8:i])[0] if i>8 else None)
"
# 3) 直接尝试官方工具列举
godotpcktool game.pck -v -a l
# 4) gdsdecomp 一键导出（Godot 3/4 通吃）
gdsdecomp game.pck -o out_dir --extract=raw
# 5) 找脚本与明文
strings -n 6 game.pck | grep -iE 'flag|ctf|password|secret' | head -20
```

| 现象 | 推断 |
| --- | --- |
| 头部 `GDPC` + 版本 1 | Godot 3.x pck |
| 头部 `GDPC` + 版本 2 | Godot 4.x pck（字段变为 u32 pack_flags、u64 偏移） |
| 头部不是 GDPC 但尾部有 | 内嵌在 exe 尾部，按尾部指针定位 |
| 文件表里路径全是 `.gdc` | 脚本已编译为字节码，需 gdsdecomp 或 GDC 反编译 |
| 文件表项 `flags & 1` 置位 | 该文件加密（FileAccessEncrypted，AES-CFB） |
| 出现 `res://` 与 `.import` | 资源由导入系统生成，原素材可能不在包内 |

## 核心知识点

### PCK 头部（Godot 3.x，pack format = 1）

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| 0x00 | magic u32 | `0x43504447`（"GDPC" 小端） |
| 0x04 | pack_format u32 | 1 = Godot 3 |
| 0x08 | ver_major u16 | 如 3 |
| 0x0A | ver_minor u16 | 如 5 |
| 0x0C | ver_patch u16 | 如 3 |
| 0x0E | reserved u16 | 1 在 3.x 中为 `0x0001`（旧版是 pack_flags） |
| 0x10 | reserved[16] u32*16 | 保留区，全 0 |
| 0x50 | file_count u32 | 文件数 |
| 0x54 | file_base u64 | 文件表起点（相对文件开头） |

### 文件表项（Godot 3.x）

每项：`path_len u32` + `path bytes`（utf8，无结尾 `\0`）+ `offset u64`（相对 file_base 的数据偏移）+ `size u64` + `md5[16]` + `flags u32`。注意 offset 是**相对 file_base 的偏移**，不是绝对偏移——这是最容易踩的坑。

Godot 4.x 变化：头部为 `magic u32` + `pack_version u32 (=2)` + `ver_major/minor/patch u32` + `pack_flags u32`（bit0 表示目录加密）+ `file_base u64` + `reserved[16]*u32`，文件表项变为 `path_len u32` + path + `offset u64` + `size u64` + `md5[16]` + `flags u32`（4.2 后又增加 `uid u64`）。

### 目录结构约定

包内路径以 `res://` 开头，典型布局：`res://project.godot`、`res://.godot/`（4.x 缓存）、`res://*.tscn`、`res://*.scn`（二进制场景）、`res://*.gd`（源码）或 `res://*.gdc`（3.x 字节码）、`res://*.import`、`res://*.png.import`、`res://*.stex`（压缩纹理）、`res://*.fontdata`、`res://*.gdshader`。4.x 的脚本编译产物是 `*.gd` + 二进制 token 流，位于 `.godot/exported/` 中或直接替换 `.gd` 文件（`--export-format` 影响）。

### GDScript 字节码（GDC，Godot 3.x）

`.gdc` 头：`GDScript` magic（`"GDScript"` 8 字节 + 空格填充到 12 字节）+ `version u32` + `identifier`（4 字节，如 `\x01\x00\x00\x00`）+ 后面的 token 流。token 流由 `(token_id, data)` 对组成，`token_id` 是 `Token::Type` 枚举值，字符串/常量紧跟其数据。反编译本质是把 token 流还原为 Python 风格源码；gdsdecomp 已内建 GDC 反编译器，手工写轮子性价比低。

### 加密资源

Godot 提供 `FileAccessEncrypted`：`AES-256-CFB`，头为 `GDPC` 不参与，实际加密码流格式为 `magic u32 = 0x43454447`（"GDEC"）+ `md5[16]` + `length u64` + `iv[16]` + 密文。密钥由导出设置里的 script encryption key（32 字节）派生，通常硬编码在导出的可执行文件里（搜索 32 字节高熵常量或 `script_encryption_key` 字符串附近）。

- PCK 整体加密（4.x `pack_flags & 1`）：文件表本身被加密，需先取 32 字节 key，用 `FileAccessEncrypted` 解密文件表区。
- 单文件 `flags & 1`：仅该文件加密，key 同上。

## 攻击链与解题流程

### Step 1 判定容器形态
**目的**：确认是独立 .pck 还是内嵌 exe，取到 pck 起始与长度。
**命令**：`xxd -l 64 game.pck`；若 exe：`strings -t x game.exe | grep -iE 'godot engine|GDPC' | tail -5`。
**前提**：文件可读。
**失败分支**：头部非 `GDPC` → 可能是 Unity/Unreal 或 Godot 2 的旧格式（magic 相同但 pack_format=0，字段只有 u32 计数），按变体处理；exe 无尾部 `GDPC` → pck 可能被追加在资源区，用 `binwalk game.exe` 找。

### Step 2 解析头部与文件表
**目的**：拿到完整文件清单（路径、offset、size、flags）。
**命令**：
```python
import struct
d = open('game.pck','rb').read()
assert d[:4] == b'GDPC'
fmt, maj, mi, pa, _ = struct.unpack('<IHHHH', d[4:16])
cnt, base = struct.unpack('<IQ', d[0x50:0x5C])
p = base
for _ in range(cnt):
    ln = struct.unpack('<I', d[p:p+4])[0]; p += 4
    path = d[p:p+ln].decode('utf-8', 'replace'); p += ln
    off, size = struct.unpack('<QQ', d[p:p+16]); p += 16
    md5 = d[p:p+16]; p += 16
    flags = struct.unpack('<I', d[p:p+4])[0]; p += 4
    print(f'{flags:08x} {size:>9} {off:>9} {path}')
```
**前提**：format = 1（Godot 3）。4.x 需按上述 4.x 字段改。
**失败分支**：解析出乱码路径 → 版本判断错（4.x 头部布局不同），改读 `d[4:8]` 作为 pack_version；`cnt` 极大 → 文件表加密，转 Step 5。

### Step 3 批量导出文件
**目的**：把包内所有文件落盘，保持 `res://` 目录结构。
**命令**：优先 `gdsdecomp game.pck -o out --extract=raw`；纯脚本可用上一步的解析结果：
```python
import os
os.makedirs('out', exist_ok=True)
out = os.path.join('out', path.replace('res://', '').replace('\\', '/'))
os.makedirs(os.path.dirname(out) or '.', exist_ok=True)
start = base + off
open(out, 'wb').write(d[start:start+size])
```
**前提**：offset/size 已正确解析。
**失败分支**：导出的 png/stex 打不开 → 是 Godot 压缩纹理（`.stex`），需 `gdsdecomp --extract=convert` 转换；`.scn` 二进制场景需 `--extract=project` 还原为 `.tscn`。

### Step 4 提取/反编译脚本
**目的**：读游戏逻辑，找 flag 校验。
**命令**：
```bash
gdsdecomp game.pck -o proj --extract=project   # 还原为可编辑工程
# 或只反编译字节码
gdsdecomp game.pck -o gdc_out --extract=raw
find gdc_out -name '*.gdc' -exec gdsdecomp --recover {} \;
```
**前提**：包内脚本是 `.gdc` 或可恢复的 `.gd`。
**失败分支**：`*.gd` 是二进制 token 流而非 GDC（4.x export format 2）→ 用 gdsdecomp v0.7.4+ 的 4.x 支持；反编译报版本不支持 → 记录 GDC 头里的 version 字段，找对应 Godot 版本的工具；脚本加密 → 转 Step 5 找 key。

### Step 5 处理加密与内嵌 key
**目的**：拿到解密后的文件表/文件内容。
**命令**：
```bash
# 在导出 exe 中找 32 字节 key：先看 script_encryption_key 附近的十六进制串
strings -t x game.exe | grep -iE 'encryption' 
# Godot 3 中 key 常以 32 字节裸数据紧跟 "script_encryption_key" 字符串或在 PCK 头 reserved 区
python3 -c "
d=open('game.exe','rb').read()
i=d.find(b'script_encryption_key'); print(hex(i), d[i:i+96].hex() if i>0 else 'not found')
"
```
**前提**：能定位 key（CTF 题一般硬编码）。
**失败分支**：只有 hash 没有 key → 无法解密（AES 不可逆），改从内存 dump 或找未加密的 OTA/旧版本包；4.x 目录加密只加密文件表，尝试猜测 key 为项目名/md5 等弱口令。

## 常见变体与绕过

- **Godot 2.x pck**：magic 同为 `GDPC`，但 `pack_format=0`，文件表直接从 `0x10` 起，无 md5 字段，用 gdsdecomp 的 `--godot2` 或手工按旧结构解析。
- **内嵌 exe**：pck 追加在 PE 末尾，尾部 12 字节为 `pck_size u64 + "GDPC"`；也可用 `binwalk -e` 直接切出。
- **`.stex`/`.ctex` 纹理**：Godot 3 的 `StreamTexture`（`.stex`）与 4 的 `CompressedTexture2D`（`.ctex`），原始 png 通常已被导入系统替换，需要用 gdsdecomp 的 `--extract=convert` 转 png。
- **`*.scn` 二进制场景**：`RSRC` 头 + 资源表，gdsdecomp `--extract=project` 可还原 `.tscn`；手工逆向价值低。
- **导出为 PCK 但脚本未被剥离**：`export_presets.cfg` 里 `script_export_mode` 为 0 时 `.gd` 明文留在包内，直接 strings 即可。
- **GDScript 4 token 流加密/混淆**：可使用第三方 `gdscript-obfuscator`，表现为大量单字符变量与字符串拼接，静态反编译后需手工还原。
- **多层包**：pck 内嵌另一个 pck（`res://payload.pck`），解析出的文件需再次按 magic 判断。
- **`project.godot` 中的 key**：部分题把解密 key 或 flag 分片放在 `project.godot` 的自定义配置段，优先读它。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| gdsdecomp | >=0.7.4（实测 0.7.2 对 4.x 支持不完整） | 一键导出/反编译 Godot 3/4 |
| godotpcktool | 1.7 | 列举与解包，支持 4.x |
| Godot 引擎本体 | 与目标同版本 | 直接打开 `--main-pack` 运行/调试 |
| Python | 3.8+ | 手写解析与 key 搜索 |
| binwalk / foremost | 2.3.4 | 内嵌容器切分 |

### 手工解析 + 导出（Godot 3/4 兼容版）

```python
# pck_dump.py 用法: python pck_dump.py game.pck out_dir
import struct, sys, os
src, dst = sys.argv[1], sys.argv[2]
d = open(src, 'rb').read()
assert d[:4] == b'GDPC', 'bad magic'
pv = struct.unpack('<I', d[4:8])[0]
if pv == 1:
    cnt, base = struct.unpack('<IQ', d[0x50:0x5C]); p = base; v4 = False
else:
    flags = struct.unpack('<I', d[0x10:0x14])[0]
    cnt, base = struct.unpack('<IQ', d[0x18:0x20]); p = base; v4 = True
    assert not (flags & 1), 'directory encrypted, locate key first'
for _ in range(cnt):
    ln = struct.unpack('<I', d[p:p+4])[0]; p += 4
    path = d[p:p+ln].decode(); p += ln
    off, size = struct.unpack('<QQ', d[p:p+16]); p += 16
    p += 16 + 4 + (8 if v4 and pv >= 3 else 0)   # md5 + flags (+uid)
    out = os.path.join(dst, path.replace('res://', ''))
    os.makedirs(os.path.dirname(out) or dst, exist_ok=True)
    with open(out, 'wb') as f: f.write(d[base+off:base+off+size])
print('extracted', cnt, 'files ->', dst)
```

### 定位加密 key

```bash
# 32 字节 key 常与 "script_encryption_key" 字符串同段；也可找 64 位 hex 串
grep -aoE '[0-9a-f]{64}' game.exe | sort -u | head
# 用 key 解单文件（GDEC 头）：
python3 - <<'EOF'
from Crypto.Cipher import AES
import struct
d=open('enc.bin','rb').read(); assert d[:4]==b'GDEC'
iv=d[4+16+8:4+16+8+16]; ct=d[4+16+8+16:]
key=bytes.fromhex('PUT_64_HEX_KEY_HERE')
print(AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128).decrypt(ct)[:64])
EOF
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 offset 当绝对偏移 | 导出的 png/gdc 全是乱码 | offset 必须加 `file_base`，抽查第一个文件头是否为 `GDScript`/`PNG` |
| Godot 4 用 3 的头部布局 | 路径长度巨大、解析崩溃 | 先读 `d[4:8]`，值为 2 则走 4.x 分支 |
| 忘记 md5 字段长度 | 第二个文件开始全错位 | 文件表项固定含 16 字节 md5，逐项推进后核对第 2 个路径是否合理 |
| 4.x 新增 uid 字段 | 解析到第三个文件后错位 | 4.2+ 项末多 8 字节 uid，按版本号条件跳过 |
| 混淆 `.gdc` 与 `.gd` | 反编译报 invalid header | `xxd -l 16` 看是否以 `GDScript` 开头 |
| 加密文件当明文读 | strings 全是高熵噪声 | 检查 `flags & 1` 与 `GDEC` magic |
| 内嵌 pck 起点算错 | 解出垃圾数据 | 用尾部 `pck_size` 反推起始 = 文件长 - pck_size |

## 进阶方向

- 写 Godot 4 的 `uid`/新文件表格式完整解析器，覆盖 4.0~4.5 各小版本差异。
- 用 Godot 引擎 `--main-pack` + `--debug` 直接运行目标包，配合 GDScript 注入（`--script`）动态 dump 变量。
- 逆向 `FileAccessEncrypted` 的 key 派生：跟踪导出模板中的 `script_encryption_key` 读取路径。
- 对 GDScript token 流做 AST 重建，输出比 gdsdecomp 更接近源码的反编译结果。
- 资源侧：解析 `.ctex` 头（`GST2`），提取 mipmap 层还原原图；这在“flag 藏在贴图里”的题中常用。

## 参考来源

1. Godot 源码 file_access_pack.cpp — https://github.com/godotengine/godot/blob/master/core/io/file_access_pack.cpp（访问于 2026-12-05）
2. Godot 源码 file_access_encrypted.cpp — https://github.com/godotengine/godot/blob/master/core/io/file_access_encrypted.cpp（访问于 2026-12-05）
3. gdsdecomp（GDRE Tools） — https://github.com/GDRETools/gdsdecomp（访问于 2026-12-05）
4. godotpcktool — https://github.com/hhyyrylainen/GodotPckTool（访问于 2026-12-05）
5. Godot 导出与 PCK 文档 — https://docs.godotengine.org/en/stable/tutorials/export/exporting_projects.html（访问于 2026-12-05）
6. Godot 加密导出说明 — https://docs.godotengine.org/en/stable/contributing/development/compiling/compiling_with_script_encryption_key.html（访问于 2026-12-05）
7. GDScript 字节码结构讨论 — https://github.com/GDRETools/gdsdecomp/blob/master/gdre/gdc/bytecode.py（访问于 2026-12-05）
8. Godot 4 PCK 格式变更 PR — https://github.com/godotengine/godot/pull/46849（访问于 2026-12-05）
