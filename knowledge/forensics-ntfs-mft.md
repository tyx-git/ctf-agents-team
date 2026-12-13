---
title: "CTF Forensics - NTFS $MFT 记录、fixup 与双时间戳"
categories: ["forensics"]
topics:
  - "$MFT 记录头 48 字节布局与 Update Sequence Array 修复"
  - "属性链解析：常驻/非驻留、扩展记录与 runlist 解码"
  - "STANDARD_INFORMATION 与 FILE_NAME 双时间戳伪造判据"
  - "命名流 ADS 与 $DATA 属性定位"
  - "$LogFile/$UsnJrnl 交叉校验、$I30 归属与 $Bitmap 簇分配"
signals:
  - "证据为 .dd/.001/.E01/.vhd，需要先定位 NTFS 分区起始扇区"
  - "分区引导扇区含 \"NTFS    \" OEM ID，BPB 0x0D 处为簇大小、0x40 处为记录大小"
  - "根目录存在 $MFT/$MFTMirr/$LogFile/$UsnJrnl/$Secure/$Bitmap 等元文件"
  - "$MFT 记录 0x00 处为 \"FILE\"，典型长度 1024 字节"
  - "记录内 0x1FE/0x3FE 等扇区末两字节等于 USA[0]，即存在 fixup"
  - "文件名带冒号流名，如 note.txt:flag"
  - "同一文件 $STANDARD_INFORMATION 四时间早于 $FILE_NAME 四时间且为整秒"
  - "UsnJrnl:$J 出现 RENAME_NEW_NAME(0x2000)，但当前目录树无该名字"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - NTFS $MFT 记录、fixup 与双时间戳

> **适用版本**：NTFS 3.0（Windows 2000/XP）至 NTFS 3.1（Windows 10/11/Server 2022）；NTFS 1.2（NT4）与 ReFS 差异单独标注
> **最后更新**：2026-12-13
> **覆盖**：48 字节记录头与 USA fixup、属性链常驻/非驻留判定、SI/FN 双时间戳伪造识别、ADS 命名流、$LogFile/$UsnJrnl 交叉校验、$I30 归属与 $Bitmap 簇分配
> **参考**：Microsoft [MS-FSCC] 与 Win32 API 文档、libyal libfsntfs 格式说明、Sleuth Kit、NTFS Documentation(flatcap)、MFTECmd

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

看到下面这些特征，基本可以直接断定"证据里有 NTFS，且必须解析 $MFT 才能拿分"：

- **看到分区尾部 0x1FE 为 0x55AA、0x03 偏移处为 "NTFS    "**：说明这是 NTFS 引导扇区，后面的 $MFT 起始簇在 BPB 0x30（8 字节 LCN），通常为 0x0C0000 附近（簇 786432 起，即 4K 簇下 3GB 位置），不是"分区开头就是 MFT"。
- **看到根目录 `$MFT` 文件大小为几十到几百 MB**：说明可以直接 `icat` 整份 $MFT 落盘再离线解析，比逐条读扇区快一个数量级。
- **看到 1024 字节记录里 0x1FE 与 0x3FE 处都是同一个 2 字节值**：说明该记录带 fixup（USA），必须先替换回原值，否则属性长度字段看起来"合理但错位"，解析会在属性链中途跑飞。
- **看到记录 0x16 处 flags = 0x0000**：说明记录已释放（文件被删），但属性通常还在，`$DATA` 是否还能恢复取决于簇是否被重新分配。
- **看到 0x20 处 base file record 不为 0**：说明这是扩展记录（extension record），真实内容在基记录，单独解析这条只会得到半截属性。
- **看到 `$STANDARD_INFORMATION` 与 `$FILE_NAME` 的创建时间不一致**：说明存在时间戳篡改或文件被移动/重命名（FN 在改名时由内核重写），要按"差多少、是否整秒"分级判断。
- **看到目录里有 `xxx.txt:flag` 这种名字**：说明存在命名数据流（ADS），`ls`/`dir` 默认不显示大小，必须用 `fls -r` 或 `dir /r`。
- **看到 `$UsnJrnl` 的 `$J` 大小显示为稀疏（sparse）且逻辑大小远大于物理占用**：说明这条日志是可回绕的环形文件，中间大段是空洞，不要按偏移顺序线性读完就下结论。
- **看到 `FILE0`/`BAAD` 记录头**：`BAAD` 是 chkdsk 标记的坏记录，内容已被判定不可信，需转 $MFTMirr 或 $LogFile 找旧值。
- **看到 `$I30` 索引项里存在某个文件名，但对应 MFT 记录 flags=0**：说明文件已被删除但目录索引项未及时清理（或索引被手工改过），这是"删了又不想留痕"的常见破绽。

判读到这一步后，按下表决定下一步动作（命中即停，不要把所有工具都跑一遍）：

| 观察 | 下一步动作 |
| --- | --- |
| 只给了裸镜像，不知道分区偏移 | `mmls -t dos img.dd` 拿起始扇区，再 `fsstat -f ntfs -o <off> img.dd` 确认 |
| 拿到的是 E01 | `ewfmount evidence.E01 /mnt/ewf` 后对 `/mnt/ewf/ewf1` 做 `mmls`，不要先 `ewfexport` 全解（慢且占盘） |
| 题目问"文件何时被删除" | `$UsnJrnl:$J` 找 `FILE_DELETE(0x200)`，时间戳取 USN 记录自带 FILETIME |
| 题目问"时间戳是否被伪造" | 比 SI/FN 四时间 + 看亚秒位 + 查 $LogFile 的 `BASIC_INFO_CHANGE(0x8000)` |
| 题目问"隐藏内容在哪" | 先 `fls -r` 看 ADS，再 `icat` 指定 `记录号-属性id` 取流 |
| 题目问"文件是否被覆盖" | `istat` 拿簇列表，对照 `$Bitmap` 与当前 $DATA 大小 |
| $MFT 记录全 0 或头部不是 FILE | 先确认是否 BitLocker/EFS 加密，再找 `$MFTMirr`（记录 1）与 `$LogFile` 重放 |

按序补测清单（命中即止）：

1. `fsstat -f ntfs -o <off> img.dd` 确认簇大小、记录大小、MFT 起始簇、卷序列号。
2. `icat -f ntfs -o <off> img.dd 0 > MFT.bin` 抽出整份 $MFT，`xxd -l 64 MFT.bin` 确认首记录为 `FILE`。
3. `analyzeMFT.py -f MFT.bin -o mft.csv --bodyfull` 或 `MFTECmd.exe -f MFT.bin --csv out --csvf mft.csv` 批量出表。
4. `fls -f ntfs -o <off> -r -p img.dd > bodyfile.txt`，再用 `mactime -b bodyfile.txt -d` 出时间线。
5. `icat` 取 `$UsnJrnl` 的 `$J` 流（记录号 11、属性名 `$J`），解析 USN 记录补删除/改名事件。
6. 对可疑记录用 `istat` 逐条核对 SI/FN 时间与簇分配，最后写结论。

## 核心知识点

### 记录头与 USA fixup（0x00–0x2F）

- 0x00 四字节 magic：`FILE`（0x46494C45，小端字节序 `46 49 4C 45`）；备用记录 `BAAD` 表示 chkdsk 判坏；`FILE0` 只在极旧样本出现。
- 0x04 USA offset（2 字节，典型 0x30）、0x06 USA count（2 字节，典型 0x03 = 1 个 USN + 2 个扇区原值）。
- 0x08 `$LogFile` LSN（8 字节），单调递增，可与 `$LogFile` 的 client record 对齐做"最后修改者"验证。
- 0x10 sequence number（2 字节）：记录被复用时 +1，判断"同号记录是不是同一个文件"只看这个字段。
- 0x12 hard link count（2 字节）：>1 说明存在硬链接，必须在 `$I30` 里把所有父目录找全，否则会漏路径。
- 0x14 first attribute offset（2 字节）：NTFS 3.x 通常 0x38，NTFS 1.2 为 0x30；强行写死 0x38 会在老镜像上读到填充零。
- 0x16 flags（2 字节）：`0x0001` in use、`0x0002` directory；0x0003 即"在用的目录"。
- 0x18 used size（4 字节）、0x1C allocated size（4 字节）：allocated 一般是 1024，used 给出属性链真实结束位置。
- 0x20 base file record（8 字节）：48 位记录号 + 16 位序列号；非 0 即扩展记录。
- 0x28 next attribute id（2 字节）、0x2C MFT record number（4 字节，Vista+ 才写入，XP 恒 0）。
- 0x30–0x37 填充 8 字节，0x38 起是第一个属性；属性链以 type=0xFFFFFFFF 结束。
- USA 修复规则：把每个 512 字节扇区的最后 2 字节与 USA[0] 比对，相等则替换为 USA[1..n]；不等说明记录写入中途断电或被手工改过。

```python
# fixup 修复 + 头部快速判读；deps: 无
import struct
def fixup(buf):
    usa_off, usa_cnt = struct.unpack_from('<HH', buf, 4)
    usn = buf[usa_off:usa_off+2]
    out = bytearray(buf)
    for i in range(1, usa_cnt):
        pos = i*512 - 2
        assert out[pos:pos+2] == usn, f'sector {i} bad'
        out[pos:pos+2] = buf[usa_off+i*2: usa_off+i*2+2]
    return bytes(out), struct.unpack_from('<H', buf, 0x16)[0]
rec, flags = fixup(open('MFT.bin','rb').read()[:1024])
print(hex(flags), 'in-use' if flags & 1 else 'deleted')
```

### 属性头与常驻/非驻留判定

公共头 16 字节，所有属性共用：0x00 type、0x04 length、0x08 non-resident flag、0x09 name length、0x0A name offset、0x0C flags、0x0E attribute id。

- 常驻（0x08=0）：0x10 value length（4B）、0x14 value offset（2B）、0x16 indexed flag（1B）、0x17 填充，值紧跟其后。
- 非驻留（0x08=1）：0x10 starting VCN（8B）、0x18 last VCN（8B）、0x20 mapping pairs offset（2B）、0x22 compression unit（2B）、0x28 allocated size、0x30 real size、0x38 initialized size（均 8B），runlist 从 0x40 起。
- 0x0C flags 位：`0x0001` 压缩（LZNT1，需重新组织 compression unit）、`0x4000` 加密（EFS，$LOGGED_UTILITY_STREAM `$EFS`）、`0x8000` 稀疏。
- 命名属性由 0x09/0x0A 给出名字长度与偏移，UTF-16LE 存储；这就是 ADS 的物理位置。
- 属性 type 枚举与取证价值：

| type | 属性 | 取证价值 |
| --- | --- | --- |
| 0x10 | $STANDARD_INFORMATION | 4 个时间戳、DOS 权限、owner id、USN |
| 0x20 | $ATTRIBUTE_LIST | 属性被拆到扩展记录的清单，漏读会丢 $DATA |
| 0x30 | $FILE_NAME | 父目录引用、4 个时间戳、真实文件大小、命名空间 |
| 0x80 | $DATA | 主数据流与命名流（ADS）本体 |
| 0x90 / 0xA0 | $INDEX_ROOT / $INDEX_ALLOCATION | 目录子项与 `$I30` 索引副本 |
| 0xB0 | $BITMAP | 索引位图或卷簇位图（`$Bitmap` 文件内） |
| 0xC0 | $REPARSE_POINT | 符号链接/挂载点/OneDrive 占位，可伪造路径 |
| 0x100 | $LOGGED_UTILITY_STREAM | `$EFS` 加密元数据、TxF 事务流 |

- runlist（data runs）编码：首字节高 4 位 = 长度字段字节数，低 4 位 = 偏移字段字节数；首字节 0x00 结束；偏移为有符号数，相对上一个 LCN 累加。
- 常驻容量上限：1024 字节记录减去 48 字节头与属性头，一般能放 700 余字节；超过即转非驻留并在 `$MFT` 外分配簇。
- `$ATTRIBUTE_LIST` 出现即意味着必须按列表把扩展记录（base ref 指向本记录）的属性拼接起来，否则 `$DATA` 可能整段缺失。

```python
# runlist 解码：返回 [(lcn, clu_len), ...]
def runs(buf, off):
    out, lcn = [], 0
    while True:
        h = buf[off]; off += 1
        if h == 0: break
        nlen, olen = h & 0x0F, h >> 4
        ln = int.from_bytes(buf[off:off+nlen], 'little'); off += nlen
        d = int.from_bytes(buf[off:off+olen], 'little', signed=True); off += olen
        lcn += d; out.append((lcn, ln))
    return out
```

### SI/FN 双时间戳与伪造判据

- `$STANDARD_INFORMATION`（type 0x10）在 NTFS 3.x 为 72 字节：0x00 创建、0x08 修改、0x10 MFT 变更、0x18 访问，均为 FILETIME（100ns 自 1601-01-01 UTC）；0x20 DOS 权限、0x24 max versions、0x28 version、0x2C class id、0x30 owner id、0x34 security id、0x38 quota charged、0x40 USN。
- `$FILE_NAME`（type 0x30）布局：0x00 父目录引用（8B）、0x08/0x10/0x18/0x20 四个时间、0x28 分配大小、0x30 实际大小、0x38 flags、0x3C reparse、0x40 名字字符数、0x41 命名空间、0x42 UTF-16LE 名字。
- 命名空间取值：0 POSIX、1 Win32、2 DOS 8.3、3 Win32&DOS；同一条目同时存在 1 与 2 两份 FN 说明系统为兼容生成了短名，取证时取 namespace=1/3 的长名。
- 用户态 `SetFileTime`、`.NET File.SetCreationTime`、`touch -t`（经 ntfs-3g）只改 SI 的 4 个时间，FN 时间由内核在创建/改名时写死，因此 **SI 早于 FN 是篡改的第一判据**。
- 亚秒位判据：正常文件 FILETIME 低 4 位（0.1ms 单位）几乎随机；`timestomp`/`SetMace` 手工构造常出现 `.0000000` 或整 10 分钟，概率上极不合理。
- 时间早于卷创建时间（`$Volume` 的 0x08 创建时间）或早于 OS 安装目录 `$MFT` 记录 5（`.`）的创建时间，可直接判伪造。
- `$I30` 索引项里还存有一份 FN 副本，若属性内 FN 与索引内 FN 不一致，说明有人直接改过记录体（SetMace 类工具），此时查 `$LogFile` 的 `0x8000 BASIC_INFO_CHANGE`。
- 复制/替换内容后，FN 的 allocated size 与 `$DATA` 实际大小会不一致（FN 记录的是建项时的大小），这是"换壳"的旁证。
- 访问时间默认不更新（`fsutil behavior query disablelastaccess` 在 Win10 1809+ 回显 2 表示"系统托管、不逐次更新"），不能因为 atime 等于 ctime 就判伪造。

| 时间来源 | 可被用户态 API 改 | 典型用途 | 判读 |
| --- | --- | --- | --- |
| SI 四时间 | 是 | 题面"伪造时间"必看 | 改过的往往整秒 |
| FN 四时间 | 否（需直接改记录） | 创建/改名时刻 | 与 SI 比对 |
| `$I30` 索引副本 | 否 | 目录级旁证 | 与 FN 比对 |
| `$UsnJrnl` 时间 | 否 | 事件真实发生时刻 | 与两者比对 |
| `$LogFile` redo | 否 | 最后元数据写入 | 深挖保留区 |

### 命名流 ADS 与 $DATA 定位

- 命名流就是带名字的 0x80 属性：`name.txt:hidden` 中 `hidden` 是属性名，主数据流无名；一条记录可以有多个 `$DATA`。
- `dir` 与 `ls` 只显示主数据流大小；`dir /r`、`Get-Item -Stream *`、`fls -r` 才列出流，体积差异本身就是"藏了东西"的信号。
- 常识坑：`copy file.txt:hidden out.bin` 在 cmd 下能取流，但 PowerShell 的 `Copy-Item` 不认冒号语法，必须用 `Get-Content -Stream`。
- Zone.Identifier 流是下载来源证据：`[ZoneTransfer]` 段里 `ZoneId=3` 表示 Internet 区，`HostUrl=` 给出原始 URL；这对溯源比时间戳更有用。
- 流的删除会写 `$UsnJrnl` 的 `NAMED_DATA_TRUNCATION(0x40)`；流的创建是 `NAMED_DATA_EXTEND(0x20)`，两者只差一个 reason 位。
- NTFS 压缩/加密标志作用于整个属性，命名流同样被压缩；取流前若 flags 含 0x0001，需先按 compression unit（默认 16 簇）解 LZNT1。
- 恢复顺序：先 `fls -r` 拿 `记录号-属性id-流名`，再 `icat -f ntfs -o <off> img.dd <inode>-<attrid>-<name>` 导出；`icat` 不带属性 id 取的是主数据流。
- 极小的流（<700 字节）会常驻在记录里，此时它所在的 1024 字节记录就是全部证据，簇层面完全看不到。

```bash
# 列出所有流（含 ADS），再按 inode-attrid-name 导出
fls -f ntfs -o 2048 -r -p image.dd | grep -i ':[^\\]*$'
icat -f ntfs -o 2048 image.dd 35-128-flag > flag.bin
# Windows 侧等价操作
# dir /r  |  Get-Item .\note.txt -Stream *  |  Get-Content .\note.txt -Stream flag
```

### $LogFile 与 $UsnJrnl:$J 交叉校验

- `$LogFile`（记录号 2）是 NTFS 事务日志，按 4096 字节页组织，页头 magic 为 `RSTR`（restart page）与 `RCRD`（record page），重启区含 client array，每个 client 有 redo/undo 队列。
- 日志项里的 LSN 与 MFT 记录头 0x08 的 LSN 对应，可用"记录 LSN → 日志页"反查该记录最后一次事务的原始内容（redo 里常能捞回被覆盖的旧属性）。
- `$LogFile` 是环形缓冲（默认 64MB），超出即覆盖；越靠近末尾的日志越新，恢复时从后往前读命中率最高。
- `$UsnJrnl`（记录号 11）有两个流：`$Max`（记录 journal 的最大 USN 与 delta 配置）和 `$J`（稀疏的事件流）。
- `USN_RECORD_V2` 布局：0x00 记录长度（4B）、0x04 主版本=2、0x06 次版本=0、0x08 文件引用（8B）、0x10 父引用（8B）、0x18 USN（8B）、0x20 时间戳（8B FILETIME）、0x28 reason（4B）、0x2C source info（4B）、0x30 security id（4B）、0x34 属性（4B）、0x38 文件名长度（2B）、0x3A 文件名偏移（2B）、0x3C 起 UTF-16 文件名。
- V3 在文件引用后插入 4 字节 FileId（ReFS 用），V4 再追加 `USN_RECORD_EXTENT` 数组；先读 0x04 的版本号再选布局，别按 V2 硬解。
- reason 关键位：`0x100` FILE_CREATE、`0x200` FILE_DELETE、`0x1000` RENAME_OLD_NAME、`0x2000` RENAME_NEW_NAME、`0x8000` BASIC_INFO_CHANGE、`0x80000000` CLOSE。
- `$J` 的稀疏洞来自 `FSCTL_SET_SPARSE` 与 journal 回绕，偏移 0 附近可能全是 0；有效记录靠"记录长度非 0 且版本号 2/3/4"过滤。
- 默认上限 32MB（`fsutil usn queryjournal C:` 看 `Maximum Size`），高写入场景下只保留数小时到数天，删除窗口很短。

```python
# $J 流按 V2 解析：偏移 0 处若为 0 说明是稀疏洞，跳到下一条有效记录
import struct, datetime
def ft(v): return datetime.datetime(1601,1,1)+datetime.timedelta(microseconds=v/10)
data = open('UsnJrnl_J.bin','rb').read()
off = 0
while off + 0x3C < len(data):
    ln, = struct.unpack_from('<I', data, off)
    if ln == 0 or ln > 0x1000:
        off += 8; continue
    major, = struct.unpack_from('<H', data, off+4)
    if major not in (2,3,4):
        off += 8; continue
    ts, reason = struct.unpack_from('<QI', data, off+0x20)
    nlen, noff = struct.unpack_from('<HH', data, off+0x38)
    name = data[off+noff: off+noff+nlen].decode('utf-16-le', 'replace')
    print(ft(ts), hex(reason), name)
    off += ln
```

### $I30 索引、目录归属与 $Bitmap

- 目录的 `$I30` 由两部分组成：0x90 `$INDEX_ROOT`（常驻，小目录直接用）与 0xA0 `$INDEX_ALLOCATION`（非驻留，每条 INDX 记录 4096 字节）。
- INDX 头：0x00 magic `INDX`、0x04 USA offset、0x06 USA count、0x08 LSN(8B)、0x10 VCN(8B)、0x18 索引项起始偏移、0x1C 索引项总大小、0x20 已分配大小、0x24 flags，0x28 起为条目；条目以 `flags & 0x02` 标记末项。
- 每条索引项 = 8 字节文件引用 + 2 字节条目长度 + 2 字节名字长度 + 2 字节 flags + 2 字节保留 + 一份完整 `$FILE_NAME`；所以**即使 MFT 记录被清零，索引里仍可能留下文件名与四时间**。
- 目录归属判定：FN 0x00 的父引用应与"包含它的 $I30 所属目录记录号"一致，不一致即目录项错位（手工造索引或跨目录复制记录）。
- 孤儿文件：`$I30` 有项但目标记录 flags=0 → 已删除未清索引；目标记录 flags=1 但没有任何目录包含它 → 文件被"移动"到不存在目录，需在 `$UsnJrnl` 找 RENAME。
- `$Bitmap`（记录号 6）每簇 1 bit，大小 = 总簇数 / 8；`$Bitmap:$DATA` 非驻留，可 `icat` 出来按偏移取位判断某簇是否在用。
- 恢复被删文件时先看 `$Bitmap`：若原簇已被新文件占用，`icat` 出来的内容是别人的数据，必须换簇或直接判不可恢复。
- `$BadClus`（记录号 8）标记坏簇，`$Secure:$SDS`（记录号 9）存安全描述符，这两者常被忽略，但 `$Secure` 里能翻到文件 ACL 变化的旁证。

```bash
# 目录树 + inode 级元数据（mactime 可出时间线）
fls -f ntfs -o 2048 -r -p image.dd > body.txt
istat -f ntfs -o 2048 image.dd 35        # 单条记录：属性、簇、四时间
icat  -f ntfs -o 2048 image.dd 6 > \$Bitmap.bin   # 簇位图
```

## 攻击链与解题流程

### Step 1：定位 NTFS 分区与关键元文件

**目的**：拿到正确的扇区偏移与 MFT 起始簇，避免"在整盘上 grep FILE 猜偏移"。
**命令**：
```bash
mmls -t dos image.dd                  # 分区表：起始扇区
fsstat -f ntfs -o 2048 image.dd | head -30
icat -f ntfs -o 2048 image.dd 0 > MFT.bin && ls -l MFT.bin
```
**失败分支**：`fsstat` 报 "Invalid argument" 说明该偏移不是 NTFS，改用 `grep -abo $'\x4e\x54\x46\x53\x20\x20\x20\x20' image.dd` 直接扫 OEM ID；若 OEM ID 存在但 BPB 损坏，从分区尾部备份引导扇区（最后一个扇区）取回，或用 `testdisk` 重建。

### Step 2：修复 fixup 并解析属性链

**目的**：把每条 1024 字节记录转成结构化字段，尤其是 `$DATA` 的 runlist 与 SI/FN 时间。
**命令**：
```bash
analyzeMFT.py -f MFT.bin -o mft.csv --bodyfull
# 或 Windows: MFTECmd.exe -f MFT.bin --csv out --csvf mft.csv
```
**失败分支**：若某记录 fixup 校验失败（扇区末不等于 USN），该记录不可信，改从 `$MFTMirr`（记录 1 起的 4 条镜像）取旧值；仍失败则从 `$LogFile` 的 redo 页按 LSN 重放；记录整体被 0x00 填充时，用 `$I30` 索引副本还原文件名与时间（大小只能从 `$UsnJrnl` 的写入事件推断）。

### Step 3：重建目录树与时间线

**目的**：把"文件-目录-时间"三要素铺开，定位异常时间簇（例如全部文件同一秒创建）。
**命令**：
```bash
fls -f ntfs -o 2048 -r -p image.dd > body.txt
mactime -b body.txt -d -z UTC > timeline.csv
sort -t, -k1 timeline.csv | head -50
```
**失败分支**：`fls` 输出里找不到目标目录，说明目录记录损坏或索引被删，改按 `$MFT` 全量遍历 + FN 父引用手工拼树（父引用可能指向已删除目录，用记录号硬拼并以"parent 不存在"标记孤儿）。

### Step 4：用 $UsnJrnl/$LogFile 补全删除与改名

**目的**：给出"什么时候被删/被改名"的硬证据，这一步是多数 CTF 题的得分点。
**命令**：
```bash
icat -f ntfs -o 2048 image.dd 11-128 > Usn.bin      # $UsnJrnl:$J
python3 parse_usn.py Usn.bin | sort -k1 | tail -40
# Windows: fsutil usn readjournal C: csv > usn.csv
```
**失败分支**：`11-128` 取不到内容说明属性 id 不是 128，先用 `istat` 列出 `$UsnJrnl` 的所有属性与名字（`$J` 通常是非驻留、稀疏）；`$J` 全为零说明 journal 被 `fsutil usn deletejournal` 清空，只能靠 `$LogFile` 的 MFT 页重放或 `$I30` 残留推断。

### Step 5：交叉校验并形成结论

**目的**：把 SI/FN/索引/USN 四路时间对齐，输出可证伪的结论（伪造、删除、隐藏流、覆盖）。
**命令**：
```bash
istat -f ntfs -o 2048 image.dd 35 | sed -n '1,40p'
# 对照 mft.csv 的 SI/FN 两行，差值 > 0 且为整秒即判 timestomp
```
**失败分支**：四路完全一致但题面仍要求"找出异常"，转查 `$Bitmap` 簇覆盖、ADS 命名流、`$Secure` ACL 变更、`$ObjId` 的 MAC 时间；仍无线索则怀疑证据被二次处理（如 `sdelete` 覆写），此时结论应写"不可恢复"并给出覆写依据（簇已被新文件占用）。

## 常见变体与绕过

- **记录被手工清零但索引未清**：攻击者只覆写 MFT 记录体；判据是 `$I30` 条目仍指向该记录号且文件名可读，而 `istat` 显示 flags=0、属性链全零。
- **硬链接藏路径**：同一记录被挂到两个目录；判据是记录头 0x12 hard link count=2，`fls` 会在两个目录各出现一次且 inode 相同。
- **扩展记录截断解析**：属性被 `$ATTRIBUTE_LIST` 拆到 1–3 条扩展记录；判据是基记录里 `$DATA` 的 real size 很大但 runlist 只覆盖前几簇，必须拼扩展记录。
- **NTFS 压缩属性**：flags 含 0x0001，数据按 compression unit 分段压缩；判据是 `$DATA` 的 allocated size 远小于 real size 且 runlist 出现稀疏段。
- **EFS 加密**：flags 为 0x4000 且伴随 `$EFS` 流；判据是 `$DATA` 内容为高熵随机字节，`icat` 出来无法识别文件头。
- **稀疏文件伪造大小**：flags 含 0x8000，real size 巨大但实际只有少量簇；判据是 runlist 中出现 VCN 空洞，`$Bitmap` 对应簇未被占用。
- **SetMace 双写时间戳**：SI 与 FN 同时被改，但 AST（亚秒）位全零；判据是四时间 100ns 位全为 0 且与 `$UsnJrnl` 里创建事件时间不符。
- **记录大小非 1024**：簇大小 512 或 4096 的卷上记录大小仍取 BPB 0x40 的有符号字节值（负数表示 2 的幂）；判据是 `fsstat` 的 "MFT Entry Size" 不是 1024，按 1024 步进会全部错位。
- **chkdsk 修复痕迹**：记录头变 `BAAD` 或 `$MFTMirr` 与主记录不一致；判据是同一记录号在两处内容不同，且 `$LogFile` 末尾有 restart 页。
- **BitLocker 全卷加密**：`fsstat` 看不到 NTFS；判据是扇区 0 为 `-FVE-FS-` 魔数，需先 `dislocker` 解密再分析。

## 工具与脚本模板

- `mmls -t dos img.dd`：读 DOS/MBR 分区表，输出每段起始扇区与长度。
- `fsstat -f ntfs -o <sector> img.dd`：打印 BPB 关键值（簇大小、MFT 起始簇、记录大小、卷序列号）。
- `icat -f ntfs -o <sector> img.dd <inode>[-<attrid>[-<name>]]`：按记录号导出数据流，是 ADS 提取的唯一正路。
- `fls -f ntfs -o <sector> -r -p img.dd`：递归目录列表，`-p` 输出全路径，`-r` 递归，`-m` 可只输出 bodyfile 格式。
- `istat -f ntfs -o <sector> img.dd <inode>`：单条记录的属性、簇列表、四时间，排查伪造时间首选。
- `mactime -b body.txt -d -z UTC`：把 bodyfile 转时间线，`-d` 输出 CSV 便于排序。
- `analyzeMFT.py -f MFT.bin -o mft.csv --bodyfull`：纯 Python 的 $MFT 全量解析，无需挂载。
- `MFTECmd.exe -f MFT.bin --csv out --csvf mft.csv`：Windows 侧批量导出，列名与 Amcache/Shimcache 对齐，方便拼时间线。
- `ntfs-3g -o ro,show_sys_files,streams_interface=windows img.dd /mnt/ntfs`：只读挂载并暴露 ADS，`cat /mnt/ntfs/note.txt:flag` 直接读流。
- `fsutil usn readjournal C: csv > usn.csv`：活体取证时导出 USN 日志，比离线 `icat` 省事。
- `fsutil behavior query disablelastaccess`：确认访问时间是否被系统抑制，决定 atime 能否作为证据。
- `xxd -s <off> -l 512 img.dd`：在任何工具报错时做裸字节确认，尤其是判断 `FILE`/`BAAD`/`INDX` 魔数。

最小可复用脚本（依赖 python3 标准库，零第三方包）：

```python
#!/usr/bin/env python3
"""遍历 $MFT 抽 SI/FN 双时间戳，打印差值可疑的记录。deps: 无"""
import struct, sys, datetime
def ft(v):
    if v == 0: return '-'
    return (datetime.datetime(1601,1,1)+datetime.timedelta(microseconds=v//10)).isoformat()
def attrs(rec, start=0x38):
    off = start
    while True:
        t, ln = struct.unpack_from('<II', rec, off)
        if t == 0xFFFFFFFF or ln == 0: return
        yield t, off
        off += ln
mft = open(sys.argv[1], 'rb').read()
for i in range(len(mft)//1024):
    r = mft[i*1024:(i+1)*1024]
    if r[:4] != b'FILE': continue
    flags, = struct.unpack_from('<H', r, 0x16)
    if not flags & 1: continue
    si = fn = None
    for t, off in attrs(r):
        if t == 0x10: si = struct.unpack_from('<QQQQ', r, off+0x18)
        if t == 0x30:
            voff, = struct.unpack_from('<H', r, off+0x14)
            fn = struct.unpack_from('<QQQQ', r, off+voff+0x08)
    if si and fn and si[0] != fn[0] and si[0] % 10_000_000 == 0:
        print(f'rec {i:6d} SI={ft(si[0])} FN={ft(fn[0])}')
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 属性长度读出天文数字 | 未做 fixup，USA 替换缺失导致 0x1FE 之后的字段整体错位 | 先跑 fixup 再解属性链，校验扇区末两字节 |
| `icat` 报 "not a directory" | 把 inode 当目录用，或记录是扩展记录（base ref 非 0） | 用 `istat` 确认 flags，扩展记录要走基记录属性 |
| fn 时间看起来"比创建还早" | 文件被复制/移动时 FN 由内核重写，SI 继承源文件 | 结合 `$UsnJrnl` 的 RENAME 事件判断 |
| USN 解析出大量乱码 | 按 V2 硬解，实际是 V3/V4；或稀疏洞被当记录 | 先读 0x04 版本号，过滤全零记录 |
| `$Bitmap` 与簇列表不符 | 卷做过 `chkdsk`/resize，位图未同步或被手工改 | 以 `$DATA` runlist 为准，$Bitmap 作旁证 |
| 时间线整体偏移 8 小时 | 把 FILETIME 当本地时间或漏了 `+08:00` | FILETIME 恒为 UTC，输出时显式标时区 |
| ADS 导出为空 | `icat` 未带 `-<attrid>-<name>` | `istat` 列出属性 id 与流名后再取 |
| 同 inode 出现两个文件名 | 硬链接（记录头 hard link count>1），不是篡改 | 两个路径都要在结论里列出 |

验证：`fixup` 后 `used size` 必须落在 1024 内且属性链以 0xFFFFFFFF 结束，才算记录修复成功。
验证：`istat` 输出的簇总字节数必须等于 `$DATA` 的 `allocated size`，才算 runlist 解码正确。
验证：SI 与 FN 的四时间完全相等时才能排除 timestomp，只要有一项不等就要给差值理由。
验证：`$UsnJrnl` 里每条 `FILE_DELETE(0x200)` 都必须能在 `$MFT` 找到对应 flags=0 的记录，否则是 journal 回绕导致的"半条证据"。
验证：ADS 导出内容的哈希必须与题面给出的哈希一致，才能证明取的是目标流而非同名主数据流。
验证：时间线里所有"未来时间"（晚于证据采集时间）都必须能被解释，否则是写入时区错误或伪造。

## 进阶方向

- **$LogFile 页级重放**：按 LSN 排序 redo 页，重建某条记录在被覆写前一刻的完整属性体，可回答"文件原名是什么"。实验：对一个文件执行 `ren`，立刻抓 `$LogFile`，看能否还原旧名。
- **INDX 空洞利用**：`$I30` 的 4096 字节记录里删除项只是打标记，未清空；实验：建 400 个文件后逐个删除，再 `grep` 索引块看能恢复多少名字。
- **TXF 与 `$TxfLog`**：事务性 NTFS 的 `$TxfLog`/`$Txf` 记录回滚信息，可用于恢复"提交失败"的改名操作，公开解析器很少。
- **`$ObjId` 与 `$Quota`**：文件对象 ID 里含 MAC 地址与创建卷 GUID，可作为跨机器关联的强证据，需解析 `$ObjId` 的 0x10 属性。
- **SDelete / 覆写判据**：研究 `$Bitmap`、runlist 与内容熵的关系，量化"覆写了几轮"，避免把"不可恢复"当结论糊过去。
- **ReFS 的 $LogFile 替代**：ReFS 用 `$Logfile` + 表结构，USN 记录为 V3（带 FileId），迁移解析脚本时要改偏移。
- **跨卷硬链接与去重**：Win10 的 `$Extend\$Dedup` 与 `$Reparse` 会把内容指向别的卷，恢复时要跟 reparse point 走。

## 参考来源

- Microsoft Learn：[MS-FSCC] File System Control Codes（属性类型、FILE_NAME、STANDARD_INFORMATION 结构）https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/ （访问于 2026-12-13）
- Microsoft Learn：USN_RECORD_V2 结构（winioctl.h）https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2 （访问于 2026-12-13）
- libyal/libfsntfs：NTFS 文件系统格式文档（记录头、属性、runlist 的权威逆向说明）https://github.com/libyal/libfsntfs （访问于 2026-12-13）
- Sleuth Kit：`istat`/`fls`/`icat` 手册页与 NTFS 支持说明 https://github.com/sleuthkit/sleuthkit （访问于 2026-12-13）
- NTFS Documentation（flatcap / linux-ntfs 项目）：$MFT、$I30、$Bitmap 布局 https://flatcap.github.io/linux-ntfs/ntfs/ （访问于 2026-12-13）
- Eric Zimmerman：MFTECmd 使用说明与 CSV 列定义 https://ericzimmerman.github.io/ （访问于 2026-12-13）
- Russinovich 等《Windows Internals, 7th Edition》Part 1 第 12 章：NTFS 结构与日志机制（访问于 2026-12-13）
- analyzeMFT 项目：纯 Python $MFT 解析实现，可对照字段偏移 https://github.com/dkovar/analyzeMFT （访问于 2026-12-13）
