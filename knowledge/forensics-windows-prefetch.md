---
title: "CTF Forensics - Windows Prefetch 执行痕迹（MAM/SCCA）"
categories: ["forensics"]
topics:
  - "Win7 SCCA 与 Win8+ MAM（Xpress Huffman）压缩容器差异"
  - "解压后 PF 头、文件信息段与执行次数偏移"
  - "最近运行时间、引用文件与 DLL 列表的读取"
  - "ReadyBoot 与 Prefetch 关闭后的替代证据链"
  - "清理痕迹、$UsnJrnl 删除记录与卷影副本残留"
signals:
  - "取证目录出现 C:\\Windows\\Prefetch\\*.pf，文件名为 APP.EXE-1A2B3C4D.pf"
  - "文件头前 4 字节小端为 0x11/0x17/0x1A/0x1E，0x04 处为 \"SCCA\""
  - "文件头为 \"MAM\\x04\" 且 0x08 处为 \"SCCA\"（Win8 及以上）"
  - "存在 C:\\Windows\\Prefetch\\ReadyBoot\\ 下的 .fx 文件"
  - "Prefetch 目录为空，但 $MFT 有已删除的 .pf 记录"
  - "注册表 EnablePrefetcher=0 或 SysMain 服务被停止"
  - "同一 exe 出现多个不同 hash 后缀的 .pf 文件"
  - "PECmd 输出中 Volume 段指向 \\DEVICE\\HARDDISKVOLUME3"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Forensics - Windows Prefetch 执行痕迹（MAM/SCCA）

> **适用版本**：Windows XP（v17）、7/2008R2（v23,SCCA）、8/8.1（v26,MAM）、10（v30）、11 早期构建（v30/v31）
> **最后更新**：2026-12-13
> **覆盖**：SCCA 与 MAM 两种压缩容器、解压后头部与文件信息段、执行次数与最近 8 次时间、引用文件/DLL 列表、Prefetch 缺失时的替代证据、清理与 VSS 残留
> **参考**：libyal libscca 格式文档、PECmd、WinPrefetchView、Windows Internals、Microsoft 文档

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

- **看到文件名形如 `NOTEPAD.EXE-4F2A9C1B.pf`**：说明这是 Prefetch，前半是映像名大写，后半 8 位十六进制是该 exe 的完整设备路径哈希；同名不同后缀意味着"同名的不同路径"或"卷序列号变化"。
- **看到文件头 0x00 是 `11 00 00 00`**：v17，XP/2003 的未压缩格式，可以直接按偏移读，不需要解压。
- **看到 0x00 是 `17 00 00 00` 且 0x04 是 `SCCA`**：v23，Win7，SCCA 容器内是 Xpress(LZ77) 压缩数据，从 0x10 开始。
- **看到 0x00 是 `4D 41 4D 04`（"MAM\x04"）**：Win8 及以上的 MAM 容器，0x04 是解压后大小，0x08 才是 `SCCA`，0x0C 是 PF 版本（0x1A=26 / 0x1E=30）。
- **看到 .pf 解压后 0x10 处是可读的 `CMD.EXE` 之类 ASCII/UTF-16**：说明已解压成功，0x4C 的 4 字节就是 prefetch hash，应与文件名后缀一致。
- **看到同一目录下有 `ReadyBoot\\*.fx`**：说明启用了 ReadyBoot 启动跟踪，Win7 下的 `.fx` 等价于一次开机预读，可作为"开机时加载了哪些文件"的证据。
- **看到 Prefetch 目录只有 `Layout.ini`**：说明 Prefetch 被关闭或被清理，需要立刻转 SRUM/Amcache/Shimcache/BAM 路线。
- **看到 .pf 的 `$MFT` 记录 flags=0**：说明文件被删除，内容可能仍可 `icat` 出来，同时 `$UsnJrnl` 会有 `FILE_DELETE(0x200)`。
- **看到注册表 `PrefetchParameters\\EnablePrefetcher=0`**：说明系统层面禁用，但历史上生成的 .pf 可能仍在 VSS 里。
- **看到 .pf 的 Volume 段里有 `\\DEVICE\\HARDDISKVOLUME2`**：说明执行时系统盘不是 C:，需要先用卷序列号把 device path 映射回盘符，否则路径结论会错。

判读到这一步后按表选择动作：

| 观察 | 下一步动作 |
| --- | --- |
| 0x00 是 MAM | 先 `PECmd -f x.pf` 或 `sccaexport` 解压，再解析内部 PF |
| 0x00 是 SCCA(v23) | 用 Xpress 解压 0x10 之后的数据，长度取 0x0C |
| 0x00 是 v17 | 直接按偏移读，无需解压 |
| 只有 .pf 文件名，没有内容 | 用文件名里的 exe 名 + hash 反查引用路径，配合 $MFT 的 $FILE_NAME |
| 需要"执行过几次" | 解压后读文件信息段的执行次数（v23/v30 偏移不同） |
| 需要"最近 8 次时间" | v26+ 才有数组；v23 只有单次，需 PECmd 输出交叉验证 |
| Prefetch 缺失 | 转 SRUM（应用资源使用）、BAM/DAM、UserAssist、Amcache |

按序补测清单（命中即止）：

1. `file *.pf` 与 `xxd -l 16 x.pf` 确认版本与容器（SCCA / MAM）。
2. `PECmd.exe -f "x.pf" --csv out --csvf pf.csv`（Windows）或 `pip install libscca` 后 `sccaexport`（Linux）一次性出全部字段。
3. 交叉 `.pf` 里的卷序列号与 `$Boot` 0x48 的卷序列号，把 `\\DEVICE\\HARDDISKVOLUMEn` 映射成盘符。
4. 用 `$MFT`/`$UsnJrnl` 确认 .pf 是否被删、何时被删。
5. 若无 .pf，取 `SRUM\\SRUDB.dat`、`Amcache.hve`、`SYSTEM` 的 BAM 键做替代时间线。
6. 最后核对时区：PF 内时间均为 UTC FILETIME，题面若给本地时间需 ±8h。

## 核心知识点

### 两代压缩容器：SCCA 与 MAM

- v17（XP/2003）：完全未压缩，0x00 版本、0x04 `SCCA`、0x08 未知、0x0C 文件大小，0x10 起直接是 exe 名。
- v23（Win7/2008R2）：0x00 版本 0x17、0x04 `SCCA`、0x08 未知、**0x0C 是解压后大小**，压缩数据从 0x10 开始，算法为 Xpress（LZ77 变体）。
- v26/v30（Win8/10）：外层再套 MAM 容器——0x00 `MAM\x04`、0x04 解压后大小、0x08 `SCCA`、0x0C 内层版本（0x1A/0x1E），0x10 起是 Xpress Huffman（LZXpress Huffman）压缩流。
- MAM 与 SCCA 是两层：去掉 MAM 头只得到内层"SCCA 头 + 压缩体"，仍必须再解压一次才是 PF。
- Xpress Huffman 需要 256/512 项的 Huffman 码表 + 位读取器，手写实现容易在长匹配（>64 字节）上错位，直接调用 `libscca` 更稳。
- ReadyBoot 的 `.fx` 也用同一套 MAM/SCCA，Win7 的 `rdboot*.etl` 在 `C:\\Windows\\Prefetch\\ReadyBoot`，是启动阶段的 IO 跟踪。
- 判定代码只要两行：前 4 字节等于 `b'MAM\x04'` 走 MAM 分支，否则读到 0x04 的 `SCCA` 走 SCCA 分支。
- .pf 的最大长度受 Prefetch 目录容量限制（Win7 约 128 个、Win10 约 1024 个），超出按最后访问淘汰，所以"很久没执行的程序"可能没有 .pf。

```python
# 容器类型判定 + 需要解压的长度
import struct
def probe(path):
    h = open(path,'rb').read(16)
    if h[:4] == b'MAM\x04':
        return 'MAM', struct.unpack_from('<I', h, 4)[0], struct.unpack_from('<I', h, 0x0C)[0]
    if h[4:8] == b'SCCA':
        ver, = struct.unpack_from('<I', h, 0)
        return ('SCCA' if ver >= 0x17 else 'RAW'), struct.unpack_from('<I', h, 0x0C)[0], ver
    return 'UNKNOWN', 0, 0
print(probe('CMD.EXE-4F2A9C1B.pf'))
```

### 解压后的 PF 头与文件信息段

- 0x00 版本号（4B）、0x04 `SCCA`（4B）、0x08 未知、0x0C 文件大小（4B），这四个字段在 v17/v23/v30 中位置一致。
- 0x10 起是**固定 60 字节（30 个 UTF-16 字符）的映像名**，超长截断，不足补 `\x00`；不要用 `split(b'\x00')[0]` 之后直接当 UTF-8 解。
- 0x4C prefetch hash（4B）、0x50 未知（4B）；hash 与文件名后缀应一致，不一致说明文件名被改过。
- 0x54/0x58/0x5C 是文件信息段的"大小/偏移"元数据：v30 里 0x58 给段长、0x5C 给段偏移（常见 0x60）；v23 布局不同，**必须先读这两个字段再定位，不要在所有版本上写死 0x60**。
- 文件信息段内 0x80 是最近一次执行时间（8B FILETIME，UTC），这是各版本中最稳定的锚点。
- 执行次数：v23 在段内 0x90、v30 在段内 0x98（4B 小端）；v26 曾经在中间版本变化过，解析前用 PECmd 对同一文件校对一次。
- 段内还包含"执行次数上限"的 8 次时间数组（v26 起），数量随系统写入情况少于 8；v23 只有单个时间。
- 段长有限，后面紧跟"卷信息段"；用段长而不是固定偏移来切段，能兼容 v26 与 v30 的差异。

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 4 | 版本 | 0x11/0x17/0x1A/0x1E/0x1F |
| 0x04 | 4 | 签名 | `SCCA`（MAM 内层也一样） |
| 0x08 | 4 | 未知 | 常为 0 |
| 0x0C | 4 | 解压后大小 | v23 起有效 |
| 0x10 | 60 | 映像名 | UTF-16LE，30 字符 |
| 0x4C | 4 | prefetch hash | Xpress 哈希，与文件名后缀一致 |
| 0x50 | 4 | 未知 | — |
| 0x54–0x5C | 12 | 段元数据 | 段大小/偏移随版本变化 |
| 0x80 | 8 | 最近执行时间 | FILETIME，UTC |
| 0x90/0x98 | 4 | 执行次数 | v23 / v30 |

```python
# 解析头 + 文件信息段（输入为已解压的 PF）
import struct, datetime
def ft(v): return datetime.datetime(1601,1,1)+datetime.timedelta(microseconds=v/10)
p = open('CMD.EXE-4F2A9C1B.pf.decompressed','rb').read()
ver, = struct.unpack_from('<I', p, 0)
name = p[0x10:0x4C].decode('utf-16-le', 'ignore').rstrip('\x00')
run_at = ft(struct.unpack_from('<Q', p, 0x80)[0])
cnt_off = 0x90 if ver == 0x17 else 0x98
print(hex(ver), name, run_at.isoformat(), struct.unpack_from('<I', p, cnt_off)[0])
```

### 执行次数、最近 8 次时间与可信度

- 执行次数（Run Count）是**写入次数**而非严格执行次数：系统对 Prefetch 更新有节流（同一映像短时间内多次启动可能只 +1）。
- 最近 8 次时间数组只在 v26+ 存在，且是"最近 8 次被记录到的启动"，不是全部历史；缺失的那几项就是 0。
- 由于节流，Run Count 比真实启动次数**只少不多**，所以"Run Count=5"能证"至少 5 次"，不能证"正好 5 次"。
- 时间字段是 UTC FILETIME；报告给题面时若题面用本地时间，必须显式 ±8h 并保留原始值。
- 删除 .pf 会清零计数（新建文件从 1 开始），所以"1 次"配合 `$MFT` 创建时间可直接给出首次执行窗口。
- Win10 1809 之后 ReadyBoot 在 SSD 上默认关闭，但 .pf 仍生成；"没有 ReadyBoot"不等于"没有启动预读"。
- Windows Server 默认关闭 Prefetch（`EnablePrefetcher` 缺省 0），服务器镜像里没有 .pf 是正常的，不要判"被清理"。
- SysMain（原 Superfetch）服务停止后不再生成新 .pf，但旧文件保留；判断是否"被停"要查 `SYSTEM` 里 `Services\\SysMain\\Start`。

### 引用文件与 DLL 列表、卷信息段

- 文件信息段之后是"卷信息段"与"文件引用列表"：每个引用是 UTF-16LE 绝对路径（以 `\x00\x00` 结尾），路径前缀是 `\\VOLUME{...}` 或 `\\DEVICE\\HARDDISKVOLUMEn\\`。
- v30 的引用项前面还有 8 字节（MFT 记录号 + 序列号），可据此把引用路径与 `$MFT` 的具体记录对应起来，这比路径字符串更可靠（同路径不同版本会重名）。
- 列表以空字符串（长度 0 的 UTF-16）结束；后面紧跟 DLL 列表，格式相同，只是"第一个引用是 exe 自身"。
- 每个引用后跟 4 字节 flags/metrics，含义是实现细节（是否被打开、是否目录），不要把 4 字节当路径长度。
- 卷信息段给出卷创建时间、卷序列号与设备路径，是把 `\\DEVICE\\HARDDISKVOLUME3` 映射成盘符的唯一依据（与 `$Boot` 0x48 的序列号比对）。
- Win10 的引用路径可能含 `\\??\\C:\\` 前缀；Win7 常见 `\\DEVICE\\HARDDISKVOLUME1\\`，脚本要做前缀归一化，否则路径去重会失败。
- 引用文件的数量本身是行为特征：正常 GUI 程序几十到几百项，样本若引用了 `ntdll.dll` 之外的可疑 DLL，往往是注入痕迹。
- 路径里出现 `\\Users\\<name>\\AppData\\Local\\Temp\\` 且不在白名单，可直接判"临时目录执行"。
- 卷信息段里的"目录字符串"是 Prefetch 生成时的完整设备串，篡改 .pf 的人常忘记同步这一处，导致与引用路径前缀不一致。

```bash
# Windows 侧一次拿全：版本、执行时间、次数、引用文件、卷
PECmd.exe -f "C:\Windows\Prefetch\CMD.EXE-4F2A9C1B.pf" --csv C:\out --csvf cmd.csv
# Linux 侧：先解压再列举引用文件（libscca 自带导出）
pip install libscca
sccaexport -f CMD.EXE-4F2A9C1B.pf > cmd.json
strings -el "CMD.EXE-4F2A9C1B.pf" | grep -i 'DEVICE\|VOLUME' | head
```

### Prefetch 关闭/删除后的替代证据

| 证据源 | 路径 | 证明力 |
| --- | --- | --- |
| Prefetch | `C:\\Windows\\Prefetch\\*.pf` | 强：有执行时间与次数 |
| SRUM | `C:\\Windows\\System32\\sru\\SRUDB.dat` | 强：应用运行时长、网络用量 |
| Amcache | `C:\\Windows\\AppCompat\\Programs\\Amcache.hve` | 中：存在/安装，非执行 |
| Shimcache | `SYSTEM\\...\\AppCompatCache` | 弱：Win8+ 无执行标志 |
| BAM/DAM | `SYSTEM\\...\\Services\\bam\\State\\UserSettings\\<SID>` | 中：后台活动 |
| UserAssist | `NTUSER.DAT\\...\\Explorer\\UserAssist` | 中：GUI 启动计数（ROT13 编码） |
| LNK/JumpList | `Recent\\*.lnk`、`AutomaticDestinations` | 中：用户打开过的文档 |
| 事件日志 | 4688 / Sysmon 1 / 5156 | 强（若开启审核） |
| ReadyBoot | `Prefetch\\ReadyBoot\\*.fx` | 中：启动阶段加载 |
| VSS | 任意快照内的 Prefetch 目录 | 强：历史快照 |

- 这些源的时间语义不同：Prefetch 是"启动时刻"，SRUM 是"运行区间"，Amcache 是"登记时刻"，不能混进同一条结论。
- 交叉验证的最短路径：Prefetch 给"何时执行" → Amcache 给"SHA1 与大小" → $MFT 给"文件是否还在" → SRUM 给"运行了多久"。
- 若所有执行类证据都缺失，只能用 `$UsnJrnl` 的 `FILE_CREATE/DATA_EXTEND` 与 `$MFT` 的 SI 时间给"候选执行窗口"，并在结论里标注强度。

### 清理痕迹与卷影副本残留

- 删除 .pf 会留下三层痕迹：`$MFT` 里 flags=0 的记录（含原文件名与四时间）、`$UsnJrnl:$J` 的 `FILE_DELETE(0x200)`、目录 `$I30` 里可能残留的索引项。
- 只清空 `C:\\Windows\\Prefetch` 目录内容而不删目录时，目录 MFT 记录的修改时间会跳变，这个时间本身可作为"清理动作"时间点。
- `wevtutil cl`、CCleaner、`del /q` 三类清理工具的足迹不同：`del` 留 USN，安全擦除会覆写簇导致不可恢复，CCleaner 常连 `ReadyBoot` 一起删。
- 卷影副本（VSS）是翻盘关键：`vssadmin list shadows` 找到快照后 `mklink /d C:\\snap \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\`，再直接读快照里的 Prefetch。
- 快照里的 .pf 与当前 .pf 可能同名不同内容（同一 exe 被多次执行、计数不同），比对 Run Count 差值就是"快照之后又执行了几次"。
- `PrefetchParameters` 键本身有 LastWriteTime，被改成 0 的时刻就是"关闭 Prefetch"的时刻，可与 .pf 最后时间对比定位。
- Win10 的 `C:\\Windows\\Prefetch` 需要 SYSTEM 权限读取，取证镜像里若该目录为空且 ACL 异常，考虑是"提取时权限不足"而非"被清理"。
- `.pf` 被改成 `.pf.bak` 或改名藏匿时，$MFT 的 `$FILE_NAME` 会显示原名与改名时间；Prefetch 目录内出现非 `XXX-XXXXXXXX.pf` 命名的文件本身就异常。

## 攻击链与解题流程

### Step 1：盘点 Prefetch 目录并确认容器格式

**目的**：确定有哪些 .pf、是 SCCA 还是 MAM，避免用错解压器。
**命令**：
```bash
fls -f ntfs -o 2048 -r image.dd | grep -i 'Prefetch.*\.pf'
xxd -l 16 CMD.EXE-4F2A9C1B.pf
file CMD.EXE-4F2A9C1B.pf
```
**失败分支**：目录里没有 .pf，直接跳 Step 5；`file` 识别不出（自定义格式）时按前 4 字节人工判定：`4D 41 4D 04` 走 MAM，`17 00 00 00` 走 SCCA，`11 00 00 00` 直接读。

### Step 2：解压并解析头部与文件信息段

**目的**：拿到映像名、prefetch hash、最近执行时间与执行次数。
**命令**：
```bash
PECmd.exe -f "X.pf" --csv out --csvf pf.csv     # Windows
sccaexport -f X.pf > x.json                      # Linux + libscca
```
**失败分支**：解压报长度越界，说明 0x04 的大小字段被改或文件被截断——改用 `PECmd` 的容错模式读前 N 字节，或先 `sccaexport` 只取头部字段；若 MAM 头存在但内层不是 `SCCA`，判定为伪造容器，按原始字节人工解析。

### Step 3：提取引用文件与卷映射

**目的**：还原"这次执行加载了哪些文件/ DLL"，并把设备路径映射到盘符。
**命令**：
```bash
PECmd.exe -f X.pf --csv out --csvf pf.csv   # 列：Volume、Files Loaded、Directories
strings -el X.pf | grep -i 'DEVICE\\HARDDISK' | sort -u
```
**失败分支**：引用列表读成乱码，通常是段偏移算错（用了 0x60 而实际段在别处）——回到 0x58/0x5C 读段长段偏移重切；若字符串被截断在磁盘末尾，用 `$MFT` 的 `$DATA` 实际大小确认是否被截断。

### Step 4：与 Amcache/$MFT/UsnJrnl 交叉

**目的**：把"执行"落到"哪个二进制、是否还在磁盘、何时被删"。
**命令**：
```bash
fls -f ntfs -o 2048 -r -p image.dd | grep -i 'cmd.exe'
istat -f ntfs -o 2048 image.dd <inode>
icat -f ntfs -o 2048 image.dd 11-128 > Usn.bin && python3 parse_usn.py Usn.bin | grep -i 'cmd.exe'
```
**失败分支**：文件已被删除且簇被覆盖，转向 Amcache 的 SHA1 与 FileSize 做"存在性"证明，并用 `$UsnJrnl` 的删除时间给出窗口；若 Amcache 也被清，只能给"曾执行"的弱结论。

### Step 5：无 Prefetch 时切换到替代证据链

**目的**：在 .pf 缺失或被清理时仍能给出执行证据，且不把弱证据说成强证据。
**命令**：
```bash
# SRUM：应用资源使用表
python3 -m srum_dump SRUDB.dat --csv out
# BAM：SYSTEM hive 里按 SID 列出的后台活动
regipy-dump -f SYSTEM -p 'ControlSet001\Services\bam\State\UserSettings'
```
**失败分支**：SRUDB 被清空时，用 ESE 页残留（`esedbexport -t` 后按页偏移扫未分配页）恢复旧记录；BAM 被删则查 `UserAssist` 的 ROT13 键名与 `LNK` 的访问时间来兜底，并在结论里明确降级。

## 常见变体与绕过

- **双层容器**：MAM 头 + 内层 SCCA；判据是去掉 MAM 头后 0x08 仍是 `SCCA`，只解一层会得到"半解压"的乱码。
- **伪造 MAM 头**：把未压缩 PF 前面塞 4 字节 `MAM\x04`；判据是 0x04 的解压后大小与实际文件长度矛盾，且解压器报错。
- **截断的 .pf**：只保留前 4KB；判据是文件长度小于 0x0C 声明的大小，头部字段仍可读但引用列表不全。
- **仅改扩展名藏匿**：把 .pf 改成 .dat；判据是文件头魔数与 `$MFT` 的 `$FILE_NAME` 原名不符。
- **hash 冲突/同名多份**：同一 exe 在不同路径或不同卷上生成多个 `.pf`；判据是文件名前半相同、后缀不同，且 Volume 段设备路径不同。
- **Win11 版本号 0x1F**：头部版本判断只有 0x1E 分支；判据是 0x00 读出不认识的值，但 0x04 仍为 `SCCA`。
- **Prefetch 目录被清空但 $I30 残留**：判据是 `fls` 在目录索引里仍能列出已删文件名，而 `$MFT` 记录 flags=0。
- **ReadyBoot .fx 冒充 .pf**：扩展名被改成 .pf；判据是文件头为 MAM 但内部结构不是 PF 头，0x10 处不是 30 字符映像名。
- **32/64 位同名**：`cmd.exe` 的 SysWOW64 版本与 System32 版本是两个 hash；判据是引用列表里 `SysWOW64` 路径出现。
- **时区陷阱**：样本时间被转成本地时间写入报告；判据是全部时间都恰好是整小时偏移。

## 工具与脚本模板

- `PECmd.exe -f X.pf --csv out --csvf pf.csv`：官方推荐的 Prefetch 解析器，自动处理 SCCA/MAM，输出执行时间、次数、引用文件、卷。
- `PECmd.exe -d C:\\Windows\\Prefetch --csv out`：批量目录模式，一条命令出全部 .pf 的 CSV。
- `sccaexport -f X.pf`（libscca）：Linux 下无依赖解压导出，适合 CTF 环境。
- `sccainfo -f X.pf`：只读头部，快速判定版本与压缩算法。
- `WinPrefetchView.exe /folder C:\\Windows\\Prefetch`：GUI 浏览，适合现场快速确认。
- `xxd -l 64 X.pf`：裸字节确认版本、魔数、大小字段。
- `strings -el X.pf | grep 'DEVICE'`：解压不了时粗提设备路径，仍能拿到部分引用文件。
- `fls -f ntfs -o <off> -r -p image.dd | grep -i prefetch`：从镜像里列出 .pf 及其删除状态。
- `icat -f ntfs -o <off> image.dd <inode>`：导出单个 .pf 到本地再解析。
- `volatility3 -f mem.raw windows.prefetch`：内存镜像中直接枚举 Prefetch 缓存对象（需符号表）。
- `plaso/log2timeline.py --parsers prefetch`：把 .pf 转成 plasm 时间线，与其他证据合并。
- `fsutil behavior query disablelastaccess` 与 `reg query "...\\PrefetchParameters"`：确认系统是否禁用 Prefetch 及禁用时刻。

最小可复用脚本（依赖 `libscca` 或预解压后的文件；无 libscca 时用 PECmd 先解压）：

```python
#!/usr/bin/env python3
"""批量汇总 Prefetch：版本、映像名、执行时间、次数、前 10 个引用文件。
   依赖：pip install libscca（或先用 PECmd 解压出 *.decompressed）"""
import glob, struct, datetime, sys
try:
    import pyscca
except ImportError:
    sys.exit('need: pip install libscca')

def ft(v):
    return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v // 10)).isoformat()

for path in sorted(glob.glob(sys.argv[1] + '/*.pf')):
    f = pyscca.open(path)
    name = f.get_executable_filename()
    last = ft(f.get_last_run_time())
    cnt = f.get_run_count()
    refs = [f.get_filename(i) for i in range(f.get_number_of_filenames())][:10]
    print(f'{name}\t{last}\t{cnt}\t{refs}')
    f.close()
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解压后仍是乱码 | 只去掉了 MAM 头，没解内层 SCCA | 判定 0x08 是否 `SCCA`，再解一次 |
| 执行次数读出天文数字 | 把 0x80 的时间当次数，或 v23/v30 偏移混用 | 用 PECmd 对同一文件校对一次偏移 |
| 引用文件全是乱码 | 段偏移用了固定 0x60，实际由 0x5C 给出 | 先读 0x58/0x5C 再定位 |
| 文件名与 hash 不匹配 | 文件被改名，或同名不同路径 | 用 Volume 段设备路径 + `$MFT` 原名核对 |
| 时间差 8 小时 | FILETIME 是 UTC，报告写了本地时间 | 输出保留 UTC 并显式标注 |
| 目录里没 .pf 就判"未执行" | Server 默认禁用、SysMain 停止、被清理 | 转 SRUM/Amcache/BAM，勿下绝对结论 |
| 8 次时间数组读出 0 | v23 没有数组，或数组项未被写入 | 版本 < 0x1A 时只看单次时间 |
| 引用路径前缀不一致 | 卷被重挂/盘符变化，device path 变了 | 用卷序列号而非盘符做映射 |

验证：解压后的 0x04 必须是 `SCCA` 且 0x0C 等于实际解压长度，才算解压成功。
验证：0x4C 的 hash 必须等于文件名后缀（转大写比较），才算"文件名未改"。
验证：Run Count 必须 ≥ 最近 8 次时间里非零项的个数，否则解析偏移错了。
验证：引用列表里必须出现 exe 自身路径作为第一项，否则段起点偏了。
验证：Volume 段的卷序列号必须与 `$Boot` 0x48 一致，才算盘符映射正确。
验证：给结论前，执行时间必须晚于该 exe 在 `$MFT` 的创建时间，否则是伪造或时区错。

## 进阶方向

- **Xpress Huffman 位流边界**：构造只有长匹配（>64B）的样本，验证解码器在 512 项码表下的边界处理，可解释某些"解压到一半失败"的样本。
- **Prefetch 淘汰策略建模**：在 128 个文件上限下，用最后执行时间模拟淘汰顺序，回答"某程序执行过但 .pf 已不在"是否合理。
- **ReadyBoot 与开机时序**：解析 `.fx` 的 IO 顺序，还原恶意驱动的加载时机（早于/晚于某个系统服务）。
- **Prefetch 伪造检测**：系统研究 hash、卷序列号、段长三者的自洽性，给出可自动化的伪造评分。
- **Win11 24H2 的 Prefetch 变化**：新构建是否继续写 v31、ReadyBoot 是否彻底移除，需要实机采样验证。
- **与 ETW/Sysmon 的时序对齐**：把 .pf 的启动时间与 Sysmon EventID 1 的进程创建时间做毫秒级比对，评估节流造成的偏差。
- **内存中的 Prefetch 缓存**：`CmpPrefetch`/`PfSn` 相关结构在内存镜像里的残留，可绕过磁盘清理拿到最近执行记录。

## 参考来源

- libyal/libscca：Windows Prefetch File (PF) 格式文档（SCCA/MAM、段布局、版本差异）https://github.com/libyal/libscca （访问于 2026-12-13）
- Eric Zimmerman：PECmd 使用说明与输出字段定义 https://ericzimmerman.github.io/ （访问于 2026-12-13）
- Microsoft Learn：Prefetch 与 ReadyBoot 相关注册表项 `PrefetchParameters`（EnablePrefetcher 取值语义）（访问于 2026-12-13）
- Microsoft Learn：`FSCTL_*` 与 Superfetch/SysMain 服务说明（访问于 2026-12-13）
- Russinovich 等《Windows Internals, 7th Edition》Part 1：内存管理与预读（Prefetch）机制（访问于 2026-12-13）
- NirSoft WinPrefetchView 产品页：字段含义与批量导出 https://www.nirsoft.net/utils/windows_prefetch_view.html （访问于 2026-12-13）
- plaso 项目：prefetch 解析器与时间线字段 https://github.com/log2timeline/plaso （访问于 2026-12-13）
- Volatility3 文档：windows.prefetch 插件说明 https://github.com/volatilityfoundation/volatility3 （访问于 2026-12-13）
