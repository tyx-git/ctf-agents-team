---
title: "CTF Reverse - Source 引擎资源：VPK、BSP 与 VScript"
categories: ["reverse"]
topics:
  - "VPK 目录树与哈希"
  - "BSP 关卡与实体 lump"
  - "VScript 与逻辑实体"
  - "地图里藏数据的提取"
signals:
  - "附件是 .vpk/.bsp/.vdf/.nut"
  - "BSP 头是 'VBSP' 或 VPK 头 0x55AA1234"
  - "能搜到 entity lump 与 logic_relay"
  - "题面提到 CS/GMod/L4D/起源引擎"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Source 引擎资源：VPK、BSP 与 VScript

> **适用版本**：Source 1（HL2/CS:S/TF2/L4D2/Portal）与 Source 2（CS2/HL:A）通用；`bspzip`/`vpk.exe` 取 Source SDK 2013 自带版本，GMod 的 `.gma` 需另解；熵阈值与 `point_servercommand` 是否生效需实测
> **最后更新**：2026-12-10
> **覆盖**：VPK 目录树与哈希、BSP 关卡结构与 lump 表、实体 lump 与触发链、VScript/Squirrel 脚本、材质贴图与 overlay 藏数、地图取数据的实战路径
> **参考**：Valve Developer Community（VPK/BSP/Entity lump/VScript 页）、Source SDK 2013 源码入口、Squirrel 官方站、GCFScape 工具页

**与既有文章的分工**：通用引擎指纹识别与资源容器横向综述（BSP/PAK/PKG 对比、怎么判断引擎）见 `reverse-game-engines.md`；虚幻引擎的 `.pak`/`.utoc`/IoStore 挂载见 `reverse-unreal-pak.md`。本文只负责起源引擎（Source/Source 2）这条线：VPK 索引结构、BSP 内嵌文件系统、实体触发链与 VScript 脚本逻辑，以及地图/贴图里藏数据的提取路线。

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

**信号一：后缀组合**：`.bsp` 单文件通常是地图本体，`.vpk` 是资源包，`.vdf`/`.vmt` 是明文 KeyValues，`.nut` 是 Squirrel 脚本，`.vtf` 是编译贴图。GMod 的附加包是 `.gma`，剥掉外层之后内层还是同一套结构。题目给一堆散文件时，先按后缀把"容器"和"内容"分开。

**信号二：魔数**：前 4 字节 `VBSP` 是起源 BSP（Source 1 与 Source 2 都用这个 ident，靠第 5–8 字节的版本号区分）；小端 `0x55AA1234` 是 VPK；`VTF\0` 是贴图，紧接着是主次版本号；`.vmt` 没有魔数，开头就是引号包起来的键值。用 `Format-Hex -Count 16` 一眼就能分完。

**信号三：可检索字符串**：在实体 lump 或 pak 内文件里能搜到 `logic_auto`、`logic_relay`、`point_servercommand`、`game_text`、`env_fade`、`info_overlay`、`mapspawn.nut`。这些名字出现说明题目把线索放进了触发链或脚本，而不是二进制算法里。

**信号四：题面语境**：提到 CS:GO/CS2/CS:S、GMod、L4D2、Portal、TF2、HL2 的地图、创意工坊、社区服、addon、`.bsp` 下载。出现这类词时先按本文走，别急着上 IDA。

**信号五：体积与熵**：BSP 的体积主要在几何与光照，熵偏低；若某个 lump 或 pak 内文件熵接近 8，多半是压缩或加密块，先按第 2 节切出来再判。反过来，整包熵都很高但能正常打开，说明只是被 DXT/LZMA 压过。

Triage 决策（按序命中即停）：

1. 有 `VBSP` 头 → 走第 2 节读 64 条 lump 表，先抽 `LUMP_ENTITIES(0)` 与 `LUMP_PAK(40)`。
2. 有 `0x55AA1234` 头 → 走第 1 节解析目录树，再按 archive index 决定要不要碰分卷。
3. 出现 `.nut` 或 `mapspawn.nut` → 走第 4 节，明文直接读，别反编译。
4. 只有 `.vmt`/`.vtf` 或 `info_overlay` 坐标表 → 走第 5 节做像素/坐标还原。
5. 以上都不明显但已捞出 `flag` 片段 → 回 Step 3 做全量字符串与文件级排查。

## 核心知识点

### 1. VPK 头、目录树与哈希

`_dir.vpk` 是索引文件：头部是 `magic(0x55AA1234) + version + tree_size` 共 12 字节；v2 头再追加 4 个 u32（内嵌数据长度、档案 MD5 段长度、其它 MD5 段长度、签名段长度），共 28 字节。目录树紧跟在头之后，文件尾部只是 v2 的 MD5/签名段——把"树在文件尾"当成字面意思去倒读会全盘错位，正确做法是先用 `tree_size` 定出树的边界，再用尾部三段长度反推数据区终点。

树是三层嵌套的、以 `\0` 结尾的字符串：扩展名 → 路径 → 文件名；每个文件名后紧跟 16 字节条目（CRC32 u32、preload u16、archive index u16、偏移 u32、长度 u32），再跟 2 字节 `0xFFFF` 终结符。`archive index == 0x7FFF` 表示数据内嵌在本文件，否则要去 `pak01_%03d.vpk` 对应分卷取；`preload` 字节直接存在树里，不占数据区。

```python
import struct
d = open('pak01_dir.vpk', 'rb').read()
magic, ver, tree_size = struct.unpack_from('<III', d, 0)
assert magic == 0x55AA1234
hdr = 12 if ver == 1 else 28
data_off = hdr + tree_size
if ver >= 2:
    data_sz, a_md5, o_md5, sig = struct.unpack_from('<IIII', d, 12)
    data_end = len(d) - (a_md5 + o_md5 + sig)   # 从尾部反推数据区终点
else:
    data_end = len(d)
print(f'v{ver} tree@{hdr}..{data_off} data@{data_off}..{data_end}')
```

失败分支：`magic` 对但 `tree_size` 大得离谱，说明文件被截断或头是伪造的；先 `stat` 看真实长度，再试 v1/v2 两种头长各跑一遍。

### 2. BSP 布局与 LUMP_PAK

BSP 头是 `ident('VBSP') + version(int)` 共 8 字节，随后是 64 个 `lump_t { int fileofs; int filelen; int version; int fourCC; }`，合计 1024 字节，所以第 i 个 lump 的条目在文件偏移 `8 + 16*i`，数据区从 1032 起。

`LUMP_ENTITIES = 0` 是实体文本；`LUMP_PAK = 40` 是一段**完整 ZIP**（以 `PK\x03\x04` 开头），装 `maps/`、`materials/`、`models/`、`scripts/` 等内嵌资产，可以直接被 GCFScape/VPKEdit/`unzip` 当 zip 打开；部分资料把这段写作 `LUMP_PAKFILE`，指的是同一份数据。`LUMP_LIGHTING(8)`、`LUMP_VISIBILITY(4)`、`LUMP_TEXDATA(2)` 只在找二进制水印时才用得上。

手工抽 pak 就三步：读第 40 条 lump 的 ofs/len，`d[ofs:ofs+len]` 切出来，改后缀为 `.zip`。若 `version & 0x80000000` 非零，说明该 lump 被 LZMA 压过，lump 数据前 4 字节是解压后的真实大小。

```python
import struct
d = open('map.bsp', 'rb').read()
assert d[:4] == b'VBSP'
lump = lambda i: struct.unpack_from('<iiii', d, 8 + 16 * i)
for i in (0, 2, 8, 40):
    ofs, ln, ver, _ = lump(i)
    print(f'lump {i:<2} ofs={ofs:<8} len={ln:<8} ver=0x{ver:08x}')
for name, i in (('entities.txt', 0), ('pak.zip', 40)):
    ofs, ln, _, _ = lump(i)
    open(name, 'wb').write(d[ofs:ofs + ln])
```

失败分支：`lump 40` 长度为 0 说明这张图没内嵌 pak，资源在外部 VPK；切出的 `pak.zip` 打不开时先看头 4 字节是不是 `PK\x03\x04`，不是就是被压过或结构被改过。

### 3. 实体 lump 与触发链复原

实体 lump 是纯文本 KeyValues：每个实体一对花括号，`"classname"` 决定类型，其余键值随意。输出（output）不是固定字段名，而是**任意键名**对应 `目标名,输入名,参数,延迟,触发次数` 五段逗号串——这是读触发链的关键，只看 classname 会漏掉整条边。

`logic_auto` 在地图出生时触发 `OnMapSpawn`；`point_servercommand` 用 `Command` 键执行服务器控制台命令；`game_text` 把文字打到屏幕；`env_fade` 控制画面；`logic_relay` 只做中转，用来堆延迟和条件。CTF 的经典藏法就是 `logic_auto → point_servercommand → echo/script` 把 flag 打到控制台，或者反过来用 `game_text` 闪一下。

读法：正则抓 `{...}` 块，把所有值里逗号 ≥3 的键当 output 打出来，`targetname` 与 output 第一段对得上就是一条边。

```python
import re
t = open('entities.txt', encoding='utf-8', errors='replace').read()
for blk in re.findall(r'\{(.*?)\}', t, re.S):
    kv = dict(re.findall(r'"([^"]+)"\s+"([^"]*)"', blk))
    cls = kv.get('classname')
    if not cls:
        continue
    for k, v in kv.items():
        if v.count(',') >= 3:
            print(f'{kv.get("targetname", "-"):<20} {cls:<18} {k} -> {v}')
```

失败分支：实体文本里有 `\` 续行或混合编码时正则块会被截断，先把 `\r\n` 归一、按花括号深度切顶层块，再解析键值。

### 4. VScript 与 Squirrel 脚本

VScript 用 Squirrel（`.nut`），动态类型、编译成简单字节码的语言；源文件通常是**明文**，直接读就行，反编译只对预编译产物才需要。引擎侧用 `CScriptScope` 承载一个脚本作用域，`::` 全局表就在里面；`IncludeScript("vscripts/util")` 以 `scripts/vscripts/` 为根解析，所以脚本常被拆成多文件。

地图自带脚本放在 `scripts/vscripts/mapspawn.nut`，进图时由引擎自动执行，是最常见的入口；其次是 `logic_script` 实体在 `Group00` 键里指定脚本文件，再由 `RunScriptCode` 输入调用其中的函数。flag 一般被赋到全局变量、或被拆到 `IncludeScript` 的子文件里。

```squirrel
// scripts/vscripts/mapspawn.nut —— 进图时引擎自动执行
IncludeScript("vscripts/util");   // 路径相对 scripts/vscripts/, 常被拆文件
::g_sFlag <- "flag{...}";         // 全局表, 控制台 script 命令可直接读
::g_bCheck <- false;
function Check() {                // 由 logic_script 的 RunScriptCode 调用
    if (!g_bCheck) { g_sFlag = "flag{" + "a" + "b" + "}"; g_bCheck = true; }
}
```

失败分支：包里只有字节码而没有 `.nut` 文本时，按 Squirrel 序列化格式的固定 magic 头（`SQ_BYTECODE_STREAM_TAG`）与指令流逐条还原；也可直接 dump 运行时全局表，通常比逆字节码更快。

### 5. 材质、贴图与 overlay 藏数

`.vmt` 是明文 KeyValues，`"$basetexture"` 指向贴图路径；`.vtf` 是二进制，头里有 `VTF\0`、主次版本、`headerSize`、宽高、帧数、mip 数与低分辨率图格式，真正的图像数据从 `headerSize` 开始，常见 DXT1/DXT5 压缩。

两种高频藏法：一是把数据塞进 DXT 的 565 端点最低位，视觉几乎无变化，取出时按块解 565 再取 bit0；二是把字符画进贴图，再用一堆 `info_overlay` 实体贴到墙上，题目只给坐标表——此时按 `StartU/V` 排序即可还原原本的像素顺序，再拼成二维码或字符矩阵。

`info_overlay` 的关键字段：`origin`（世界坐标）、`angles`、`StartU/V`、`EndU/V`、`material`。坐标题的坑是 `angles` 带旋转，拼之前要先按角度校正朝向。

```python
import struct
d = open('tex.vtf', 'rb').read()
assert d[:3] == b'VTF'
maj, mini, hsz = struct.unpack_from('<III', d, 4)
w, h = struct.unpack_from('<HH', d, 16)
frames = struct.unpack_from('<H', d, 24)[0]
mips, lrfmt, lrw, lrh = struct.unpack_from('<BIBB', d, 48)
print(f'VTF v{maj}.{mini} {w}x{h} frames={frames} mips={mips} hdr={hsz}')
print('image data at', hsz, 'lowres', lrfmt, lrw, lrh)
```

失败分支：`hsz` 与手算不符或版本是 7.5 时，头部后面多一段 resource 字典（`numResources` 条、每条 8 字节 tag+偏移），图像数据要从字典里的 tag 定位，别硬套旧偏移。

### 6. 实战最短路径

顺序固定：解包 → 字符串 → 触发链 → 脚本 → 像素。工具链首选 `bspzip -extract`（Source SDK 自带）或 GCFScape/VPKEdit 图形化直接开 `.bsp`/`.vpk`；没有 SDK 就用第 2 节那 9 行脚本自己切，效果一样。

`strings` 一定要放宽阈值并补扫 UTF-16；flag 常被拆成多段分别藏在 `mapspawn.nut`、`game_text` 的 `message` 键、和贴图里，只看一处会以为是假 flag。

拿到实体链后顺着三步定位逻辑文件：`logic_auto` 的 `OnMapSpawn` 指向哪个 `targetname` → 那个实体是不是 `logic_script` → `Group00` 里写的是哪个 `.nut`。

```bat
bspzip -extract de_dust2.bsp .\out\        :: Source SDK 工具, 抽 LUMP_PAK
vpk.exe x pak01_dir.vpk .\out\             :: Valve vpk.exe; 或 GCFScape/VPKEdit
python bsp_lumps.py de_dust2.bsp           :: 无 SDK 时按 64 条 lump 表自切
strings -n 4 .\out\maps\*.bsp | findstr /i "flag{"
```

失败分支：`bspzip` 报找不到 `gameinfo.txt` 时用 `-game <path>` 指定游戏目录，或直接跳过 SDK 用 Python 切 lump；VPK 解出 0 个文件多半是分卷没解（见第 1 节的 archive index）。

## 攻击链与解题流程

### Step 1：指纹与容器判定

**目的**：确认是 BSP 单图、VPK 资源包还是纯脚本/贴图题，决定后面走哪条支线。
**命令**：`Format-Hex -Path map.bsp -Count 16`（PowerShell）或 `xxd -l 16 map.bsp`，看前 4 字节与版本号。
**失败分支**：头是 `0x55AA1234` 却按 BSP 处理会全盘错位；既不是 `VBSP` 也不是 VPK 时先怀疑 `.gma` 或普通 zip。

### Step 2：切出内嵌文件系统

**目的**：把 `LUMP_PAK`/VPK 里的 `maps`、`materials`、`scripts` 全部落地成普通目录，后续才能 grep。
**命令**：`bspzip -extract map.bsp out\`；纯 VPK 题用 `vpk.exe x pak01_dir.vpk out\` 或 VPKEdit。
**失败分支**：只解 `_dir.vpk` 得到空目录 → 按 archive index 找 `_000.vpk` 等分卷；lump 压缩标志没处理 → 拿到 LZMA 流。

### Step 3：全量字符串与熵扫

**目的**：先捞显式 flag 与可疑常量，再按熵定位压缩/加密块，缩小深挖范围。
**命令**：`strings -n 4 -a out\**\* | Select-String 'flag\{'`，再补一遍 `strings -e l` 扫 UTF-16。
**失败分支**：全是噪声说明被压过（lump 压缩或 zip 内再压），先解压再扫；flag 被拆散时按 `flag{` 与 `}` 两端分别搜。

### Step 4：复原触发链

**目的**：把 `logic_auto → point_servercommand/game_text/logic_script` 的边连起来，确认 flag 被"谁、在什么时机"输出。
**命令**：跑第 3 节的脚本打印所有 output 行，或 `Select-String -Path entities.txt -Pattern 'OnMapSpawn|RunScriptCode' -Context 0,8`。
**失败分支**：`LUMP_ENTITIES` 为空说明题目只给了资源，回 pak 里找 `*.vmf` 备份或脚本初始化逻辑。

### Step 5：脚本与像素层收尾

**目的**：读 `mapspawn.nut`/`IncludeScript` 链，或在贴图与 `info_overlay` 坐标里还原被编码的 flag。
**命令**：`Get-Content out\scripts\vscripts\mapspawn.nut`；贴图走第 5 节 VTF 头解析，坐标题按 `StartU/V` 排序。
**失败分支**：只有字节码 → 按 Squirrel 序列化头还原；只有坐标没有图 → 先按 `angles` 校正再拼。

## 常见变体与绕过

- 分卷 VPK：`_dir.vpk` 只是索引，`archive index != 0x7FFF` 时数据在 `pak01_000.vpk` 起的分卷里，必须一起解。
- 整包压缩/加密：Source 2 的 `.vpk` 与部分自制包会先套一层 LZMA，先按熵判断再决定解压顺序。
- `.gma`（GMod 附加包）：外层是自定义容器，内层可能再套 VPK 或直接是 `materials/`+`lua/` 目录，先解外层再递归。
- Squirrel 字节码：题目把 `.nut` 换成预编译产物时，dump 运行时全局表通常比逆指令流快。
- 只给坐标或只给材质名：flag 不在文件内容里而在"排列方式"里，需要按 `StartU/V`、`origin` 重建图像。
- 反篡改保护：改 pak 或 BSP 会破坏条目 CRC 与 lump 长度，做题只读不写，验证一律用原文件副本。

## 工具与脚本模板

（1）完整 VPK 目录树遍历 + 条目打印（补第 1 节没展开的三层嵌套循环，按条目里的 archive index 决定去哪取数据）：

    import struct
    d = open('pak01_dir.vpk', 'rb').read()
    _, ver, tree_size = struct.unpack_from('<III', d, 0)
    hdr = 12 if ver == 1 else 28
    p, end = hdr, hdr + tree_size

    def tok():
        global p
        q = d.index(b'\0', p)
        s = d[p:q].decode()
        p = q + 1
        return s

    while p < end:
        ext = tok()
        if not ext:            # 空扩展名 + 0xFFFF 是整棵树的终结符
            break
        while True:
            path = tok()
            if not path:
                break
            while True:
                name = tok()
                if not name:
                    break
                crc, pre, idx, off, ln = struct.unpack_from('<IHHII', d, p)
                p += 18        # 16 字节条目 + 0xFFFF 终结符
                print(f'{path}{name}.{ext}', hex(crc), 'pre', pre, 'arc', idx, off, ln)

（2）图形化替代（不想写脚本时最快）：GCFScape 直接双击打开 `.bsp` 与 `.vpk`，展开 `pak` 里的目录树并批量导出；VPKEdit 支持浏览与增量导出。GCFScape 的官方说明页在 https://developer.valvesoftware.com/wiki/GCFScape 。

（3）实体链与 lump 的一行流（先抽再筛，避免全量读入内存）：

    python bsp_lumps.py map.bsp
    Select-String -Path entities.txt -Pattern '"classname" "(logic_auto|logic_relay|logic_script|point_servercommand|game_text)"' -Context 0,10
    strings -e l -n 4 out\scripts\vscripts\* | Select-String 'flag'

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 以为目录树在文件最末尾 | 按尾部倒推偏移，读出乱码 | v1 头 12 字节、v2 头 28 字节，树紧跟头；尾部只是 v2 的 MD5/签名段，只用来反推数据区终点 |
| 把 `_dir.vpk` 当全部内容 | 能列出条目但取不到数据 | `archive index != 0x7FFF` 时按序号打开 `pak01_%03d.vpk`，再用条目里的偏移长度切 |
| 忽略 lump 的压缩标志 | 抽出的 entities/pak 是乱码 | `version & 0x80000000` 非零即 LZMA，lump 前 4 字节是解压后大小 |
| `strings` 用默认阈值与编码 | 明明有 flag 却搜不到 | 降到 `-n 4`，UTF-16 用 `strings -e l` 或 `Select-String -Encoding Unicode` |
| 把实体 output 当固定字段 | 只打印 classname，链路断掉 | 输出键名任意，值是 `target,input,param,delay,times`，按逗号数 ≥3 识别 |
| 上来就反编译 `.nut` | 花时间且读不懂字节码 | 先确认是否明文源码（绝大多数是），只有字节码才需要按 Squirrel 序列化头还原 |

## 进阶方向

- Source 2（CS2、HL:A）资产：容器仍是 VPK，但内容变成 KV3 二进制与编译贴图 `.vtex_c`，需要新的解析器。
- 在 `LUMP_VISIBILITY`/`LUMP_LIGHTING` 里做二进制水印：按位平面提取而非字符串搜索。
- Squirrel 字节码到源码的反编译：还原常量表、符号表与闭包链，比读汇编简单一档。
- 完整性校验生态：`sv_pure` 与文件白名单如何阻止改包，以及为什么 CTF 题只读不写。
- `bspzip`/`vpk.exe` 之外的库生态：`sourcepp`、VPKEdit、libvtf 这类项目可直接嵌进解题脚本。

## 参考来源

1. Valve Developer Community：VPK (file format)，https://developer.valvesoftware.com/wiki/VPK_(file_format)，访问于 2026-12-10
2. Valve Developer Community：BSP (file format)，https://developer.valvesoftware.com/wiki/BSP_(file_format)，访问于 2026-12-10
3. Valve Developer Community：Entity lump，https://developer.valvesoftware.com/wiki/Entity_lump，访问于 2026-12-10
4. Valve Developer Community：VScript，https://developer.valvesoftware.com/wiki/VScript，访问于 2026-12-10
5. ValveSoftware/source-sdk-2013（Source SDK 官方仓库与文档入口），https://github.com/ValveSoftware/source-sdk-2013，访问于 2026-12-10
6. Squirrel 语言官网（语法与字节码参考），https://www.squirrel-lang.org/，访问于 2026-12-10