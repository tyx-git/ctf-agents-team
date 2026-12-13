---
title: "CTF Forensics - EWF/E01 证据容器解析"
categories: ["forensics"]
topics:
  - "EWF 段头与 76 字节 section 描述符的字节级布局"
  - "volume/table/sectors 段与 chunk 映射构建"
  - "zlib 压缩块判定、解压与未压缩块识别"
  - "MD5/SHA1 校验段与 ewfverify 的验证语义"
  - "分段命名、缺段补零与 Ex01/L01/S01 差异"
signals:
  - "文件前 8 字节为 45 56 46 09 0D 0A FF 00"
  - "文件名后缀 .E01/.E02/.E99/.EAA 或 .Ex01"
  - "偏移 13 处出现 ASCII 字符串 header / volume / table / sectors"
  - "文件大小接近 1.4–1.5 GiB 且存在同名不同序号文件"
  - "ewfinfo 可读但 ewfverify 报 MD5 mismatch"
  - "偏移 0 出现 45 56 46 32 0D 0A 81 00（EVF2）"
  - "单段中间被截断，后续段 table 偏移整体错位"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - EWF/E01 证据容器解析

> **适用版本**：EWF（E01）EnCase 4–7 与 FTK Imager 3.x/4.x 产物、Ex01（EVF2）EnCase 6.19+、libewf 20130416–20240506、ewf-tools 20140813 及之后
> **最后更新**：2026-12-13
> **覆盖**：段头与 section 链、volume/table 几何、压缩块解压、校验段验证、缺段与损坏段恢复
> **参考**：libewf 项目与其 EWF 格式文档、ewf-tools 手册页、EnCase Evidence File 格式说明、Sleuth Kit `img_stat`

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

- 文件前 8 字节是 `45 56 46 09 0D 0A FF 00`（ASCII 可读部分为 `EVF`）→ 这是 EWF 的段签名；第 9 字节 `0x01` 表示标准 E01，`0x03` 表示 SMART（S01），`0x4C`（字符 `L`）表示逻辑证据文件（L01）。
- 第 10–11 字节是小端段号（`01 00` 表示 E01，`02 00` 表示 E02）→ 段号不连续说明中间段缺失，后续所有偏移都会错位，必须先用占位文件补齐。
- 偏移 13 处出现 16 字节的类型名（`header`、`volume`、`disk`、`sectors`、`table`、`data`、`hash`、`done`）→ section 链正常，可以按链逐段解析。
- 偏移 13 处是乱码或非 ASCII → 段头损坏，或文件其实是 Ex01（签名 `45 56 46 32 0D 0A 81 00`）被当 E01 解析；先看前 8 字节再下结论。
- 文件大小接近 1.4 GiB（EnCase 默认分卷 1.4 GiB，实际产物常在 1.5 GiB 以内）且同目录下有 `E01…E0n` → 分段证据，**必须集齐全部分段**才能还原完整磁盘。
- 段名到 `E99` 之后变成 `EAA`、`EAB`…`EZZ` → EnCase 的进位规则，不是文件损坏；按字典序排序会得到 `EAA < E01` 的错误顺序，必须按段号字段排序。
- `ewfinfo` 能打印媒体信息但 `ewfverify` 报 `MD5 hash does not match` → 数据被改过或某段解压失败；此时不要直接 `ewfexport`，先用 `-v` 看是哪一段的哪个 chunk 出错。
- `ewfmount` 报 `unable to open segment file: No such file or directory` → 缺段；报 `unable to read section` → section 链断裂（通常是 `table` 段的 `size` 被改）。
- 偏移 13 的 section 类型是 `header` 但解压后不是 UTF-16LE 文本 → `header` 段被替换；正常解压内容以 `1\r\nmain\r\n` 开头，含 `c n a m e`、`c e x a m i n e r` 等带空格的标签。
- 直接用 `binwalk` 扫到大量 `0x78 0x9C`/`0x78 0xDA` → 这些是 chunk 内的 zlib 流，不是独立文件；把它们当嵌套压缩包提取会得到一堆 32 KiB 碎片。
- `mmls` 在 `ewf1` 上读不出分区表但 `xxd` 能看到 `55 AA` → 分区表可能在后半段的分段里，检查导出是否只做了第一段。
- 镜像只有 32 KiB 的整数倍大小且 `sectors` 段紧接 `volume` 段 → 很可能是 libewf/`ewfacquire` 生成的合成样本，几何参数（chunk 数）会比真实 EnCase 产物小一个数量级。

看到下列信号 → 下一步动作：

- 看到完整段头 + 完整 section 链 → 直接 `ewfmount` 只读挂载，走 Step 2，不要先 `ewfexport`（多一次全量解压）。
- 看到缺段 → 先用 `truncate` 造同尺寸零填充占位文件补上，再挂载；否则后续段永远读不到。
- 看到 `ewfverify` 失败 → 先定位失败 chunk 序号，再只解压该 chunk 验证，不要重跑整盘校验。
- 看到 `table` 段 `size` 不是 `76 + 24*n` 的整数关系 → 表项数被改过，改用 `next_offset` 与下一段起点反推真实条目数。
- 看到 Ex01（`EVF2`）→ 换 `libewf` 新版本或 `ewfexport`（Ex01 支持从 2013 年后才完整），不要硬改字节当 E01 读。
- 看到 L01 → 里面是**文件级**内容而非扇区，用 `ewfexport -f files` 导出文件树，不要 `mmls`。
- 看到 S01 → 单段、无分段、只有 SMART 属性，先 `ewfinfo` 确认 `Media size` 是否为 0。

按序执行的补测清单（命中即止）：

1. `xxd -l 16 img.E01` 确认签名与第 9 字节的类型码。
2. `xxd -s 13 -l 76 img.E01` 读第一个 section 描述符，用 `size` 与 `next_offset` 互校。
3. `ewfinfo img.E01` 取 `Media size`、`Bytes per sector`、`Sectors per chunk`、`Error granularity`。
4. `ewfverify -v img.E01` 取校验结论与失败段号（在大镜像上可先 `-p` 只看进度与段切换点）。
5. `ls -l img.E*` 核对各段大小是否一致（除最后一段），不一致处即为可疑段。

## 核心知识点

### 段头与 section 描述符的字节级布局

1. 段头共 **13 字节**：`signature[8]` + `fields_start[1]` + `segment_number[2]` + `fields_end[2]`。`fields_start` 恒为 `0x01`，`fields_end` 恒为 `0x0000`，这两个常数是最强的同步锚点。
2. 段头之后紧跟第一个 section 描述符，**恒为 76 字节**；section 之间以 `next_offset`（绝对文件偏移）链接，同时也满足 `next = 当前 section 起点 + size`，两者互为校验。
3. 描述符偏移 0–15：`type[16]`，ASCII 类型名，以 `0x00` 填充到 16 字节；不是所有实现都会清零尾部，比较时应截断。
4. 偏移 16–23：`next_offset`（u64 小端），下一段的绝对偏移；最后一段（`done`/`next`）此值为 0 或指向自身之后。
5. 偏移 24–31：`size`（u64），**包含描述符本身**的总长度；因此 payload 起点是 `section_start + 76`，payload 长度为 `size - 76`。
6. 偏移 32–71：40 字节填充，绝大多数产物为全零；EnCase 6 之后偶有非零的保留字段，不能据此判定损坏。
7. 偏移 72–75：`checksum`（u32），对描述符**前 72 字节**做 Adler-32；校验失败说明描述符被改过，而 payload 仍可能完好。
8. 由 `size` 推 payload 长度时必须警惕：`table` 段的 payload 是 24 字节表项数组，`volume` 段是 1052 字节结构，`header` 段是 zlib 流，三者的长度语义完全不同。
9. 一个段内通常只有 **一个 `sectors` 段**，但允许有多个 `table` 段；多 table 时 chunk 序号必须按 table 出现顺序连续累加，否则后面整体偏移。
10. 段与段之间没有对齐要求，`size` 也不必是 512 的倍数；任何「按扇区对齐」的假设都会导致多读或少读字节。

```bash
xxd -l 13 img.E01                    # 段头 13 字节：签名 + 类型码 + 段号
xxd -s 13 -l 76 img.E01              # 第一个 section 描述符
python3 - <<'PY'
import struct
f = open('img.E01','rb'); pos = 13
while True:
    f.seek(pos); d = f.read(76)
    if len(d) < 76: break
    typ = d[:16].rstrip(b'\x00').decode('latin1')
    nxt, size = struct.unpack_from('<QQ', d, 16)
    csum, = struct.unpack_from('<I', d, 72)
    print(f'{pos:>12} {typ:<10} size={size:<10} next={nxt}')
    if size < 76: break
    pos += size
PY
```

### section 链：从 header 到 done

1. 典型链序：`header` → `header2`（可选）→ `volume` → `disk` → `sectors` → `table` → `table2`（可选）→ `error2`（可选）→ `digest` → `hash` → `done`；`next` 段出现在非末段，表示「后面还有分段」。
2. `header` 段：payload 是 zlib 压缩的 UTF-16LE 文本，解压后以 `1\r\nmain\r\n` 开头，包含 `c n a m e`（案件名）、`c e x a m i n e r`（检验者）、`c m d d a t e`、`c t i m e z o n e` 等标签；每条为「标签\t值」。
3. `header2` 段：由多个 64 KiB 块组成，第一块 76 字节为 `header2` 自有头部，其余块拼接后 zlib 解压；用于存放长注释，解析时要把所有块按顺序拼接再解压，而不是逐块解压。
4. `volume` 段：**1052 字节**固定结构，是整个镜像的几何来源（chunk 数、每 chunk 扇区数、每扇区字节数、总扇区数、媒体类型、压缩级别）。
5. `disk` 段：存放 CHS 几何与媒体类型，字段多且历史遗留；现代产物里几何常全零，真正的尺寸以 `volume` 为准。
6. `sectors` 段：其 payload 就是 chunk 数据的连续存放区，`table` 段里的偏移是相对**本段 `sectors` payload 起点**（少数实现相对段起点，见「易错点」）。
7. `table` 段：payload 为 24 字节表项数组，最后一项通常是全零终止项；表项数 = `(size - 76) / 24 - 1`。
8. `error2` 段：记录读取错误区，每项 `{u64 sector, u32 count}`（部分版本为 8 字节对齐），用于生成「坏扇区映射」，恢复时要跳过这些区域而不是补零。
9. `digest` 段：16 字节 MD5（对整盘数据），`hash` 段：16 字节 MD5 + 20 字节 SHA1（可同时存在），两者不一致时应以 `hash` 为准（`digest` 是早期版本）。
10. `done` 段：标志本段结束，payload 为 MD5（对 `done` 之前所有 section 的校验），其存在说明写入过程正常结束；缺失 `done` 说明镜像被截断。

### volume 段与几何推导

1. `volume` 段 payload 长 1052 字节，字段偏移见下表；所有整数均为小端。
2. `chunk_count` 是整盘的 chunk 总数，乘以 `sectors_per_chunk × bytes_per_sector` 就是逻辑容量；与 `sector_count × bytes_per_sector` 应基本相等（差额是尾部不足一个 chunk 的部分）。
3. `sectors_per_chunk` 默认 **64**（64×512 = 32 KiB），这是 EWF 的 chunk 上限；Ex01 才放宽。
4. `bytes_per_sector` 几乎总是 512；个别 4Kn 镜像为 4096，此时所有「扇区」换算都要乘 8 倍，是最常见的手算错误来源。
5. `sector_count`（u64）是逻辑总扇区数，用于校验重组结果是否截断；若导出文件短于它，后面一定丢失。
6. `media_type` 常见 `0x01`=removable、`0x03`=fixed；`0x0E` 表示 CD/DVD 等光学媒体，此时 `sectors_per_chunk` 可能不是 64。
7. `compression_level` 记录写入时的 zlib 级别（常见 `0x01` 或 `0x02`），**不是**「是否压缩」的开关；是否压缩要看每个 chunk 的实际大小。
8. `table` 段的表项数与 `volume.chunk_count` 必须一致（允许最后一段少几项）；不一致说明某段缺失或 `volume` 被改。

| 偏移 | 字段 | 宽度 | 说明 |
| --- | --- | --- | --- |
| 0 | reserved | 4 | 常为 0 |
| 4 | chunk_count | 4 | 整盘 chunk 总数 |
| 8 | sectors_per_chunk | 4 | 默认 64 |
| 12 | bytes_per_sector | 4 | 通常 512 |
| 16 | sector_count | 8 | 逻辑总扇区数 |
| 44 | media_type | 4 | 1=removable 3=fixed 0x0E=optical |
| 51 | compression_level | 1 | zlib 级别，非开关 |
| 56 | checksum | 4 | Adler-32（对本段前 56 字节） |

### table 段与 chunk 定位

1. 每个表项 **24 字节**：`offset[4]`（u32）+ `compressed_size[4]`（u32）+ `checksum[4]`（u32）+ `padding[12]`（常为 0）。
2. `offset` 是 chunk 数据相对 `sectors` 段 payload 起点的字节偏移；`compressed_size` 是该 chunk 在文件中占用的字节数（压缩后长度，未压缩时等于 chunk 大小）。
3. chunk 的逻辑编号 = 之前所有 `table` 段的表项数之和 + 本表内序号；跨段累加是唯一正确的编号方式。
4. 表项 `offset` 通常是**严格递增**的，且 `offset[i] + compressed_size[i]` 常等于 `offset[i+1]`；若出现跳跃，说明中间有对齐填充或数据被删。
5. `compressed_size == chunk_size`（如 32768）→ 该 chunk 未压缩，直接切片；`< chunk_size` → 压缩，需 zlib 解压；`> chunk_size` → 表项被改或 chunk 损坏。
6. `compressed_size == 0` 且 `offset == 0` → 全零终止项；若出现在中间，说明表被截断，后面的 chunk 全部不可达。
7. 表项里的 `checksum` 是对**未压缩数据**的 Adler-32（部分实现是对压缩流计算），解压后必须用它验证，否则会静默产出错误扇区。
8. 最后一个 chunk 常不满：解压后长度可以小于 `chunk_size`，按实际长度拼接，不要补齐（补齐会导致总长度超出 `sector_count`）。

```bash
dd if=img.E01 bs=1 skip=$((SECTORS_PAYLOAD + OFFSET)) count=$CSIZE 2>/dev/null \
  | python3 -c "import sys,zlib;d=sys.stdin.buffer.read();sys.stdout.buffer.write(zlib.decompress(d) if d[:1]==b'x' else d)" \
  > chunk_000.bin
```

### 压缩块的判定与解压

1. 判据一：`compressed_size < chunk_size` 时几乎必然是压缩块；`== chunk_size` 时必然未压缩（EWF 不允许压缩后变大还存压缩流）。
2. 判据二：看前两字节是否是合法 zlib 头——`0x78 0x01`、`0x78 0x5E`、`0x78 0x9C`、`0x78 0xDA` 是最常见的组合（`0x78` 是 CMF，第二字节是 FLG）。
3. 判据三：部分 EnCase 变体在 zlib 流前附 **4 字节**块级校验/标记；若 `data[0] != 0x78` 而 `data[4] == 0x78`，就从偏移 4 开始解压，这是「解压报 incorrect header check」的头号原因。
4. zlib 解压用 `zlib.decompressobj()` 并喂入 `compressed_size` 字节，不要 `zlib.decompress` 整个文件（会吃到下一个 chunk）。
5. 解压失败时先做三件事：检查 `compressed_size` 是否越界、检查 `data[0:4]`、用 `-15`（raw deflate）再试一次；仍失败则该 chunk 视为损坏。
6. 单个 chunk 损坏不影响其它 chunk 的定位，因为 `table` 给了绝对偏移；这就是 EWF 比「整盘 zlib 流」更易恢复的根本原因。
7. 判断压缩流是否被截断：`decompressobj().eof` 为 False 或 `unused_data` 非空，说明块边界与表项不一致。
8. 未压缩块的一个隐蔽陷阱：未压缩块也可能是**全零块**且 `compressed_size == chunk_size`，此时直接切片得到全零，不要误判为损坏。

### 校验段、error2 与完整性判据

1. `hash` 段 payload 前 16 字节是 MD5、接着 20 字节是 SHA1，其余为填充；`ewfverify` 默认只比 MD5，`-d sha1` 才比 SHA1。
2. `digest` 段的 16 字节 MD5 是早期格式；当 `hash` 与 `digest` 同时存在且不一致时，说明镜像被二次写入过。
3. 段级校验：每个 section 描述符自带 Adler-32（偏移 72），每个 chunk 自带 Adler-32（表项偏移 8），两者都通过才算「结构完好」。
4. 整盘校验：把所有 chunk 解压后按序号拼接，对前 `sector_count × bytes_per_sector` 字节算 MD5，与 `hash` 段比对。
5. `error2` 段记录的是「读取源盘时失败、已被填零」的扇区；这些区域**不应**参与「数据完整性」判断，但要参与「容量完整性」判断。
6. `ewfverify` 的 `-q` 只输出结论，`-v` 输出逐段进度；大镜像上先用 `-p` 看进度，再用 `-2` 只验证到某段以节省时间。
7. `hash` 段缺失而 `digest` 存在 → 只能验 MD5，`ewfverify -d sha1` 会报该镜像不含 SHA1；此时不要把它当成校验失败。
8. 镜像尾部被追加数据不会破坏 `hash` 段，因为校验只覆盖 `sector_count` 范围内的扇区；判据是文件长度大于「各段 size 之和」，多出的部分需单独按字符串/嵌套容器排查。

## 攻击链与解题流程

### Step 1 确认容器类型与完整性

**目的**：在解析任何一个字节之前，先确定这是 E01 还是 Ex01/L01，以及分段是否齐全。
**命令**：
```bash
xxd -l 16 case.E01
ls -l case.E* | awk '{print $5, $9}'
ewfinfo case.E01 | sed -n '1,40p'
```
**失败分支**：若 `ewfinfo` 报 `unable to open`，但 `xxd` 显示签名正常，说明段头之后的 section 链坏了 → 跳过工具，直接用 Step 2 的自写解析器走链；若签名是 `EVF2`，改用 `ewfexport` 而不是 `ewfmount`（老版本 `ewfmount` 不支持 Ex01）。

### Step 2 走 section 链并提取几何

**目的**：拿到 `sectors_per_chunk`、`bytes_per_sector`、`chunk_count`、`sector_count` 四个数，后续全部换算依赖它们。
**命令**：
```bash
python3 ewf_chain.py case.E01      # 打印每段 type/pos/size/next
ewfinfo -v case.E01 | grep -Ei 'media size|bytes per sector|sectors per chunk|chunk count'
```
**失败分支**：`volume` 段缺失或 `chunk_count=0` → 用 `table` 段总数反推 chunk 数；两者都不可用时，按「文件大小 / 32 KiB」估算上界并逐 chunk 试探 zlib 头。

### Step 3 建立 chunk → 偏移表

**目的**：把 `table` 段解析成 `[(chunk_no, file_offset, size)]`，这是全部后续操作的索引。
**命令**：
```bash
python3 - <<'PY'
import struct
f=open('case.E01','rb'); f.seek(13); pos=13; out=[]; base=None
while True:
    f.seek(pos); d=f.read(76)
    if len(d)<76: break
    t=d[:16].rstrip(b'\x00').decode('latin1'); nxt,size=struct.unpack_from('<QQ',d,16)
    if t=='sectors': base=pos+76
    if t.startswith('table'):
        f.seek(pos+76); n=(size-76)//24
        for i in range(n):
            e=f.read(24); off,csz=struct.unpack_from('<II',e,0)
            if csz: out.append((len(out), base+off, csz))
    pos+=size
print(len(out), out[:3])
PY
```
**失败分支**：若 `len(out)` 远小于 `chunk_count`，说明 `base` 取错——把 `base` 改成段起点（`pos` 而非 `pos+76`）再试，两者相差正好 76 字节，是跨实现兼容的唯一分歧点。

### Step 4 解压拼接为 raw

**目的**：产出一个可直接交给 `mmls`/`fls` 的 raw 镜像。
**命令**：
```bash
ewfexport -t case.raw -f raw case.E01      # 标准路径：解压与拼接一次完成
python3 ewf_dump.py case.E01 case.raw      # 工具节脚本，可跳过损坏 chunk
qemu-img info case.raw
```
**失败分支**：`ewfexport` 中途报 `unable to read chunk` → 记录失败 chunk 序号，用 Step 3 的索引单独解压该 chunk，其余照常拼接；缺失部分填零并记入「坏区列表」，不要因此放弃整盘。

### Step 5 校验并做文件系统级分析

**目的**：确认 raw 与原始证据一致，再进入分区/文件层。
**命令**：
```bash
ewfverify case.E01
md5sum case.raw
mmls case.raw
fls -r -o $((PART_OFFSET)) case.raw | head -50
```
**失败分支**：MD5 不匹配但 `ewfverify` 通过 → 说明你自己拼接时多写/少写了尾部不足一个 chunk 的部分，按 `sector_count × bytes_per_sector` 截断后再算；两者都不匹配则怀疑 `error2` 区域被填了非零值。

## 常见变体与绕过

- **单段大镜像**：整盘一个 `.E01` 且无 `next` 段；判据是 `done` 段直接跟在 `hash` 之后，`next_offset=0`。
- **跨段 chunk 边界**：一个 chunk 的数据恰好被分段切开（极少见但存在）；判据是段尾最后一个表项的 `offset+size` 超过本段文件长度，需要把下一段开头拼上。
- **`EAA` 式命名**：超过 99 段后进入三字母命名；判据是目录里同时存在 `E99` 与 `EAA`，按名字排序会错序，必须读段号字段。
- **压缩块前带 4 字节前缀**：EnCase 某些版本在 zlib 前加块校验；判据是 `data[0]!=0x78` 但 `data[4]==0x78` 且 `zlib.decompress(data[4:])` 成功。
- **未压缩块混排**：同一镜像里部分 chunk 压缩、部分不压缩；判据是表项 `compressed_size` 时而等于 `chunk_size`、时而更小。
- **`table2` 段**：与 `table` 并存，用于存放「第二份偏移表」（可选）；判据是出现两个表项数相同但偏移不同的表，优先用第一个。
- **`error2` 夹杂**：坏扇区被显式记录；判据是出现 `error2` 且其扇区范围与解压出的全零区完全重合。
- **Ex01（EVF2）**：64 位偏移、单段上限更大、section 类型名更长（如 `device information`、`sector data`、`sector table`）；判据是前 8 字节 `45 56 46 32`，用 E01 解析器会在第一个长类型名处错位。
- **L01（逻辑证据文件）**：存的是文件而非扇区，没有 `volume` 的 CHS 语义；判据是第 9 字节 `0x4C`，且 `ewfinfo` 的 `Media size` 与文件总数同时出现。
- **S01（SMART）**：单段、无分段、payload 为 SMART 属性表；判据是第 9 字节 `0x03` 且文件通常只有几十 KB 到几 MB。

## 工具与脚本模板

- `ewfinfo case.E01`：媒体信息、采集者、哈希算法、段列表；`-v` 增加 section 级细节。
- `ewfverify case.E01`：按 `hash` 段校验整盘，`-q` 静默、`-v` 逐段、`-d sha1` 改比 SHA1。
- `ewfexport -t out.raw -f raw case.E01`：导出 raw；`-f files` 导出文件树（适合 L01），`-o` 指定偏移与长度做局部导出。
- `ewfmount case.E01 /mnt/ewf`：FUSE 只读挂载，产物为 `/mnt/ewf/ewf1`，可直接 `mmls`/`fls`，不解压整盘。
- `ewfacquire`：反向生成 E01，可用于构造测试样本验证解析器；`-c fast|best` 控制压缩。
- `img_stat -i ewf case.E01`：Sleuth Kit 读 EWF 的几何信息，与 `ewfinfo` 交叉验证。
- `xmount --in ewf case.E01 --out /tmp/mnt --outtype raw`：转成 raw 后用任意工具链，适合工具只认 raw 的场景。
- `pyewf.open('case.E01')`：libewf 的 Python 绑定，`read_buffer(size)` 顺序读、`read_random(offset,size)` 随机读，避免全量解压。
- `qemu-img info case.raw`：快速确认导出容量与格式，`--output=json` 便于脚本解析。
- `mmls -t dos case.raw`、`fls -r -o OFFSET`：导出后的分区与文件遍历，`-o` 用扇区偏移。
- `binwalk case.E01`：只能用于定位 zlib 头做交叉验证，**不要**用它提取 chunk（会把 32 KiB 碎片全提出来）。
- `truncate -s <段大小> missing.E02`：造零填充占位段，让后续段偏移不再错位。

最小可用 chunk 提取脚本（依赖 Python 3 标准库，约 30 行）：

```python
import struct, sys, zlib
def chain(path):
    f = open(path, 'rb'); pos = 13; secs = []
    while True:
        f.seek(pos); d = f.read(76)
        if len(d) < 76: break
        typ = d[:16].rstrip(b'\x00').decode('latin1')
        nxt, size = struct.unpack_from('<QQ', d, 16)
        secs.append((typ, pos, size, nxt))
        if typ in ('done', 'next') or size < 76: break
        pos += size
    return secs
def extract(path, out):
    secs = chain(path); f = open(path, 'rb')
    base = next(p for t, p, s, n in secs if t == 'sectors') + 76
    vol = next(p for t, p, s, n in secs if t == 'volume')
    f.seek(vol + 76 + 8)
    spc, bps = struct.unpack('<II', f.read(8))
    chunk = spc * bps; w = open(out, 'wb'); n = 0
    for typ, p, size, nxt in secs:
        if not typ.startswith('table'): continue
        f.seek(p + 76)
        for _ in range((size - 76) // 24):
            e = f.read(24); off, csz = struct.unpack_from('<II', e, 0)
            if not csz: continue
            f.seek(base + off); raw = f.read(csz)
            if csz < chunk:
                raw = zlib.decompress(raw) if raw[:1] == b'x' else zlib.decompress(raw[4:])
            w.write(raw); n += 1
    w.close(); return n
if __name__ == '__main__':
    print(extract(sys.argv[1], sys.argv[2]), 'chunks written')
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `zlib.error: incorrect header check` | chunk 前有 4 字节前缀，或偏移差 76 字节 | 试 `data[4:]`，并核对 `base` 是段起点还是 payload 起点 |
| 导出的 raw 比 `media size` 短 | 尾部不足一个 chunk 的部分未被写入 | 按 `sector_count × bytes_per_sector` 截断/补齐，再算哈希 |
| 导出的 raw 比 `media size` 长 | 最后一个 chunk 被补到 `chunk_size` | 只写解压后的真实长度 |
| `ewfmount` 挂上后读到全零 | 缺中间段，偏移从缺口处整体错位 | 造零填充占位段后重挂 |
| `ewfverify` 通过但 `md5sum` 不符 | 校验用 MD5，`md5sum` 算到了填充字节 | 按 `sector_count` 截断后再算 |
| 解析出的分区表 `55 AA` 位置偏移 | 容器是 4Kn（`bytes_per_sector=4096`） | 全部扇区换算乘 8，先读 `volume` 的 `bytes_per_sector` |
| `table` 表项数为 0 | 段类型名被改为 `table2` 或大小写不同 | 用 `startswith('table')` 判断，而不是精确等值 |
| `EAA` 段序错乱 | 按字符串排序 | 按段头第 10–11 字节的段号排序 |

- 验证：`ewfverify -q` 返回 `MD5 hash verified` 才算容器层面无损，此时才有资格讨论文件系统层结论。
- 验证：`ewfexport` 产物长度严格等于 `sector_count × bytes_per_sector`，多一字节或少一字节都说明拼接规则有误。
- 验证：任取 3 个 chunk，解压后重新算 Adler-32 与表项 `checksum` 一致，才算解压路径正确。
- 验证：`mmls` 能列出分区表且各分区 `Start` 之和不超过 `media size / 512`，才算几何换算正确。
- 验证：`ewfinfo` 的 `Sectors per chunk` 与自写解析器读到的 `volume` 字段一致，才算字段偏移没读错。
- 验证：`table` 段表项总数为 `chunk_count` 或 `chunk_count ± 1`（最后一段可少 1），否则说明有表段未被识别。

## 进阶方向

1. 构造「一个 chunk 被切成两段、跨分段存放」的样本，验证 libewf 与自写解析器在该边界的处理差异，这是所有实现分歧的集中点。
2. 研究 `header2` 段的多块拼接规则（每块 76 字节块头 + 压缩数据），验证与 `header` 段解压结果的一致性，可用来恢复被替换的案件元数据。
3. 对 `error2` 段做形式化解析：把「坏扇区 → 全零 chunk」的映射与 `table` 交叉，判断哪些全零是真实数据、哪些是读取失败填零。
4. 尝试从被截断的 E01 中恢复尾部：利用 `table` 表项偏移的递增性做「缺失 chunk 长度推断」，比对的判据是解压后 Adler-32 是否成立。
5. 对比 E01 与 Ex01 的 section 描述符差异，写一个双格式分发器（按前 8 字节路由），验证「同一套 chunk 解压逻辑是否可复用」。
6. 研究 `ewfacquire` 的 `-S` 分卷大小参数与段号进位规则，构造 `E99 → EAA` 的边界样本，验证排序逻辑。
7. 把 EWF 的 chunk 索引与 NTFS 的簇边界对齐关系画出来，评估「按 chunk 粒度做雕复」相对于「按扇区雕复」的误报率差异。

## 参考来源

- libewf 项目仓库（含 `documentation/Expert Witness Compression Format (EWF).asciidoc`），https://github.com/libyal/libewf （访问于 2026-12-13）
- libewf 文档目录中的 EWF 格式说明与 `ewf-tools` 手册页（`ewfinfo`、`ewfexport`、`ewfmount`、`ewfverify`），https://github.com/libyal/libewf/wiki （访问于 2026-12-13）
- Joachim Metz 关于 EWF 文件格式的分析文档（section 描述符与 chunk 表结构）（仅列名称）
- EnCase Evidence File（E01/Ex01）格式说明，OpenText EnCase 取证产品文档（仅列名称）
- The Sleuth Kit `img_stat(1)` 与 `mmls(1)` 手册，https://www.sleuthkit.org/sleuthkit/man/ （访问于 2026-12-13）
- NIST SP 800-86《Guide to Integrating Forensic Techniques into Incident Response》，镜像完整性与哈希校验章节（仅列名称）
- SWGDE《Best Practices for Computer Forensic Acquisitions》，分段镜像与校验规范（仅列名称）
- Python 标准库 `zlib` 文档（`decompressobj` 与 `unused_data` 语义），https://docs.python.org/3/library/zlib.html （访问于 2026-12-13）
