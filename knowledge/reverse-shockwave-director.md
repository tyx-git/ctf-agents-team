---
title: "CTF Reverse - Shockwave/Director 与 Lingo 字节码"
categories: ["reverse"]
topics:
  - "RIFX 容器与 chunk 结构"
  - "Lingo 脚本与 Lscr/Lnam 段"
  - "Director 放映机与投影器封装"
  - "资源提取与逻辑还原"
signals:
  - "文件以 RIFX 或 XFIR 开头且含 imap/mmry 块"
  - "存在 .dir/.dcr/.dxr/.cst/.cct 扩展名"
  - "二进制里出现 Lingo 关键字或 cast 成员名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Shockwave/Director 与 Lingo 字节码

> **适用版本**：Director 4 至 Director MX 2004（MV93/FGDM 容器）、Shockwave Player 8–11 放映机、Lingo 2.x–4.x 字节码
> **最后更新**：2026-12-10
> **覆盖**：RIFX/XFIR 容器与 chunk 遍历、imap/mmap 资源映射、CAS* 与 CASt 代际差异、Lscr/Lnam/Lctx 脚本结构、放映机内嵌资源提取、校验逻辑定位与还原工具链
> **参考**：RIFF 容器格式规范、Macromedia Director 电影文件格式说明、ProjectorRays 实现、ScummVM Director 引擎文档、Adobe Director MX 参考手册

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

先看前 12 字节定性：`52 49 46 58`（`RIFX`）或 `58 46 49 52`（`XFIR`）说明这是 Director 的 RIFF 派生容器，第 8–11 字节的 form type 里 `MV93` 是 movie、`FGDM`/`FGDC` 是放映机内嵌的 movie。

长度字段一律按容器字节序读：`RIFX` 全大端、`XFIR` 全小端；把 `00 00 01 0C` 当小端读成 `0x0C010000` 是最高频的解析事故。

顶层四个块就能定性：`imap`（内含 `mmap`）给出资源清单、`KEY*` 给出成员索引、`CASt`/`CAS*` 给出 cast 元数据、`Lscr` 才是逻辑所在。

扩展名只作参考不做结论：`.dir` 常保留源码文本，`.dcr`/`.dxr` 是编译后的发布体，`.exe` 放映机是 PE 头后接容器。

判定"要不要反编译"的临界点：`strings` 直接看到 `Correct`/`Wrong`/flag 片段就优先做字符串回溯，看不到才进 Lingo 字节码。

看到 `imap`/`mmry` 但块长度自相矛盾，说明文件被截断或二次封装（从 exe 里裸截时的对齐错误最常见）。

- 看到 `RIFX`/`XFIR` 开头且第 8–11 字节为 `imap`，说明是未压缩的 Director 电影数据，下一步先解析 `imap` 的 `mmap` 拿资源表。
- 看到 `.cct`/`.cst` 这类 cast 扩展名，说明逻辑可能在独立 cast 库里而非主 movie，下一步去主 movie 的 `CAS*` 里找对应库文件名。
- 看到 `Lingo`、`on mouseUp`、`member("..."` 之类的字符串，说明符号未被剥离或存在源码文本，下一步 `strings` 排序去重后直接定位校验函数。

## 核心知识点

### 1. 容器：RIFX/XFIR 与 chunk 骨架

Director 的 `.dir`/`.dcr` 是 RIFF 的派生格式：`RIFX`（整文件大端，Mac 与老版本常见）或 `XFIR`（整文件小端，Windows 放映机与后续版本常见），紧随 4 字节长度，再跟 4 字节 form type。

form type 决定语义：`MV93` 表示 Director movie，`FGDM`/`FGDC` 表示投影器里内嵌的 movie，二者内部结构一致，只是外层壳不同。

其下每个 chunk 都是 `4 字节 FourCC + 4 字节长度 + 载荷`，长度按容器字节序读。

容器级数值（长度、偏移、版本号）一律跟随容器字节序，FourCC 是四个字符而非数值，字节序翻转不改变标识本身——"整体翻转"只作用于多字节数值，这是两头都要照顾的关键点。

长度为奇数时载荷尾部有 1 字节对齐填充，下一个 chunk 偏移要按 `8 + 长度 + (长度 & 1)` 前进，否则后一个块错位。

```text
00000000: 52 49 46 58 00 01 20 0c 4d 56 39 33 69 6d 61 70  RIFX.. .MV93imap
00000010: 00 00 00 20 6d 6d 61 70 ...
```

- `imap`：初始资源映射，内部只有一个 `mmap` 偏移表，几乎总在文件头。
- `KEY*`：成员/身份索引，可快速定位 cast 成员，不必全表扫描。
- `CAS*`/`CASt`：cast 成员表，前者是 Director 4 时代、后者是 5+ 的统一格式。
- `Lscr`/`Lctx`/`Lnam`：脚本块、上下文/属性表、全局名字表。
- `VWSC`/`VWCF`：score 时间轴与 movie 配置；`STXT`/`BITD`/`snd `：文本、位图、音频资源。
- `Fver`/`FCDR`：文件版本与逐 chunk 压缩标志，`FCDR` 非 0 表示载荷被 zlib 或 StuffIt 压缩，需先解压再解析。

### 2. 资源映射：imap/mmap 与 CAS* 代际差异

`imap` 内部只有一个子块 `mmap`，它是整个文件的目录：头部有版本号与条目数，随后是定长条目表。

每条目给出资源 id、绝对偏移、长度与标志位；老版本条目为 20 字节，字段顺序随 Director 版本漂移。

解析前必须做范围校验：`0 <= 偏移` 且 `偏移 + 长度 <= 文件大小`，再用 `KEY*` 的条目数交叉验证。

- `KEY*`：身份表，把 cast 成员的库名+成员名+类型映射到 `mmap` 条目，可直取成员。
- `CAS*`：Director 4 时代的 cast 表，成员按类型分散在 `snd `/`BITD`/`STXT` 等独立块里。
- `CASt`：Director 5+ 统一的 cast 块，块头含版本、成员数、库名；成员名是长度前缀的 Pascal 串。
- `Lscr`：脚本块，每个 handler 一段字节码；`Lnam`：全局名字表，handler 名与变量名都查它。

大端长度按小端读会得到 `0x0C010000` 这类天文数字，解析器典型报错是"长度超出文件尾"。

反向错误（小端按大端读）更隐蔽：长度变成 0 或 1，遍历立刻停在第一个块，看起来像"文件只有 4KB"。

两种错误都靠同一招定位——十六进制看前 64 字节，把 `imap` 的声明长度与文件实际大小手工对齐比较。

从放映机里按 `RIFX` 魔数裸截时，长度字段仍是放映机整体长度，截断后全部偏移失效。

正确做法是按 `mmap` 中最大的"偏移 + 长度"推算真实尾部再一次性截取，多截或少截一个 chunk 都会错位。

版本差异不是加密：把类型码当成员名打印出乱码，属于老版本枚举偏移不同，换解析器版本或改字段偏移即可。

### 3. Lingo 脚本：Lscr 头、Lnam 名字表、Lctx 上下文

`.dcr`/`.dxr` 里的脚本已编译：`Lscr` 只保留 handler 表与字节码，源码文本消失；`.dir` 有时仍以 `Filed` 文本格式保留可读源码。

`Lscr` 头依次是格式字（多为 0 或 1）、保留字段、`scriptNumber`（cast 成员号）、`parentNumber`（父脚本号，`0xFFFFFFFF` 表示无父）、handler 数与 handler 表偏移。

`scriptType` 区分 movie script、behavior、parent script 与 cast script：只有 movie script 与 cast script 会在启动或事件时直接执行，behavior 必须挂在 sprite 上才触发。

每个 handler 条目含四项：名字在 `Lnam` 里的偏移、参数个数、字节码起始偏移与长度，四者缺一就只能靠猜。

- `Lnam`：全局名字表，头部是数量与字符串区偏移，随后是偏移数组；handler 名、全局变量名、属性名都查这张表。
- `Lctx`：上下文/属性表，保存 `#member`、`#sprite`、`#frame` 这类属性与 handler 的绑定，用来还原"这段脚本属于谁"。
- handler 名本身是入口提示：`mouseUp`、`enterFrame`、`prepareFrame` 对应事件，`new`/`init` 常是对象构造。
- 字节码是变长操作码加立即数，字符串常以长度前缀内联，`strings` 容易漏掉短于 4 字节的片段。

`.dcr` 与 `.dir` 的差别不在加密而在"是否保留源"：前者是发布格式，符号被压成索引，反编译只能还原到近似语法。

`.cct`/`.cst` 是受保护 cast，头部 `Protected` 标志置位时工具直接拒绝导出。

该标志位不在加密区，改字节即可绕过；真正加密的 cast 只出现在少数第三方封装里，先确认标志再谈解密。

handler 表条目宽度随 Director 版本从 8 字节变到 12 字节，跨版本读出的参数个数会变成巨大值，这是结构错位而非数据损坏。

`Lscr` 头里还有一处上下文关联偏移指向 `Lctx`，偏移为 0 表示该脚本不使用属性表，别把它当成解析失败。

### 4. 放映机封装：PE + 内嵌 RIFX/FGDM

Windows 放映机（`.exe`）是自解压播放器：标准 PE 头 + Director Player 代码 + 尾部或资源段内嵌的 movie 数据。

内嵌位置只有两类：一是追加在最后一个 section 之后的裸数据，二是放进 `RT_RCDATA` 资源；前者按文件尾倒推，后者遍历资源目录。

投影器的 form type 是 `FGDM`（Director 5+）或 `FGDC`（Director 4），内部结构与 `MV93` 相同，只是外层多了一层壳。

`Director Player` 的版本字符串（常见形如 `Director Player 8.5`，落在只读数据段）决定可用的解析器版本，版本不符时头偏移会整体错位。

- 定位尾部数据：从文件尾向前找最近的 `RIFX`/`XFIR` 魔数，用其后 4 字节长度校验能否正好走到文件尾。
- 定位资源数据：解析 PE 资源目录第 10 类 `RT_RCDATA`，逐项 dump 后按魔数筛选。
- `FGDM` 内 `imap` 的偏移相对 movie 起点而非 exe 起点，取到数据后必须按 movie 偏移重新起算。
- 部分放映机把 movie 拆进多个资源项，需按 `mmap` 里的偏移拼接，不能按资源项序号顺排。

判断"是否真的内嵌"：`binwalk` 只报一处 `RIFX` 可加分，报多处通常有备份副本或调试残留，先取体积最大的那块。

exe 加壳（`UPX` 等）时先脱壳：壳会破坏 `RIFX` 魔数附近的对齐，但不会改 movie 内部结构。

资源段里的 movie 有时把 `imap` 写成相对资源起始的偏移，提取后必须按 `RIFX` 起点再重算一次。

放映机自带的封装层（少见）会让 `FGDM` 之后紧跟未知 FourCC 而不是 `imap`，此时先 dump 前 64 字节再决定是否手写解封。

对比同版本官方放映机的文件尾部结构，能快速判断数据是纯拼接还是资源封装。

### 5. 提取与还原：cast 落地与脚本反编译

先落地资源再谈逻辑：把 `CASt`/`CAS*` 里的位图、文本、音频导出来，flag 可能直接藏在 `STXT` 或位图元数据里。

脚本还原的抓手是 handler 表：定位 `scriptNumber` → 在 `CASt` 里找同名成员 → 读 `Lscr` 的字节码区间。

- `ProjectorRays`：直接读 `.dir`/`.dcr`/`.cct`，输出 cast 清单、Lingo 反编译结果与资源文件，本主题主力工具。
- `dir2dcr`：在两个格式间转换并能剥掉部分封装，适合处理从放映机里截出的裸 movie。
- `ScummVM` 的 Director 引擎：只覆盖游戏常用 Lingo 子集，胜在运行时行为可对照。
- 官方 Director/Shockwave Player：动态观察用，挂调试器看 handler 调用顺序通常比静态读字节码快。
- 自写解析器：只需 chunk 遍历 + `mmap` + `Lnam` 三张表就能拿到八成信息，剩余两成是操作码语义。

`on mouseUp`/`on enterFrame` 是界面与判定逻辑的入口；`alert`、`put`、`beep` 是可见反馈点，优先看它们前后的比较指令。

`Lctx` 里的 `#member`/`#sprite` 属性还原出"哪个控件触发哪段脚本"，很多题靠这张表把散落的 handler 串成调用链。

字节码不可读时退回字符串侧信道：handler 名、成员名、`put "..."` 的常量串按原样留在二进制里，`strings -n 3` 加去重往往直接命中校验分支。

`BITD` 位图若是未压缩的调色板位图，按宽高重排像素即可看到文字，不必进 Lingo。

`STXT` 文本块前面是样式与字体表，跳掉结构字段后的正文才是题目真正留下的字符串。

### 6. 校验逻辑定位：从字符串回溯到 handler

最快的路径永远是字符串：`Correct`、`Wrong`、`flag{`、`password`、`Invalid` 在 `.dcr` 里不会加密。

定位手法是引用回溯：先在二进制里搜字符串偏移，再搜该偏移（或其前 4 字节长度）在 `Lscr`/`Lctx` 中的出现位置，命中处就是引用它的 handler。

Lingo 的字符串操作是判定逻辑高发区：`charAt`、`offset`、`length`、`item`、`delete` 组合基本等价于逐字符比较。

- 逐字符比较：`charAt(input, i)` 与常量比对等价于 `input[i] == c`，把常量按索引排好就是 flag。
- 偏移比较：`offset(c, input)` 判 1/0 等价于子串存在性，需看调用方如何组合多个结果。
- 长度前置：先判 `length(input) = N` 再进比较，说明 flag 长度可直接读出，能省掉大段爆破空间。
- `put` 与 `alert`：`put` 输出到消息窗口、`alert` 弹窗，二者附近通常就是成功/失败分支的分叉点。
- `Lctx` 属性：`#member`/`#sprite` 指向具体控件，可确定哪段脚本处理"提交"按钮。

`.cct` 受保护 cast 要先解 `Protected` 标志（头部一个字节）再按普通 `CASt` 解析，否则工具只会报 "cast is protected"。

handler 里全是 `call`/`jump` 结构时，说明逻辑被拆到多个脚本，按 `parentNumber` 向上找父脚本能补齐调用链。

最后做运行时交叉验证：把常量串按索引重组出候选 flag 直接喂给放映机，看是否弹出成功提示；静态猜错时这步比继续读字节码更快。

常量多时先按出现顺序 dump 一张"字符串 → 偏移"表，再回字节码里查引用，比逐条读 handler 快得多。

## 攻击链与解题流程

### Step 1：识别容器与字节序

**目的**：确认是 Director movie、Shockwave 编译体还是放映机，并定死字节序与版本。
**命令**：`xxd -l 64 a.dcr` 看 `RIFX`/`XFIR` + 长度 + form type，再 `file a.exe` 确认 PE。
**失败分支**：前 4 字节不是魔数时用 `binwalk` 全文扫，按命中偏移重新起算；仍无命中则怀疑加壳，先脱壳。

- 判据：form type 是 `MV93` 直接解析，是 `FGDM`/`FGDC` 先提取内嵌 movie。
- 判据：长度字段换算后与文件大小接近，才说明字节序猜对。

### Step 2：解析 imap/mmap 建资源表

**目的**：拿到每个资源的偏移与长度，形成可遍历的资源清单。
**命令**：`python dump_chunks.py a.dcr` 用 `struct.unpack(">I")` 走完 chunk 链并导出 `mmap` 条目。
**失败分支**：条目数对不上或偏移越界，说明字节序/对齐错，改 `>` 为 `<` 或补 `长度 & 1` 对齐重试。

- 判据：遍历结束后剩余字节应为 0，否则说明 chunk 长度读错。
- 判据：`KEY*` 条目数与 `mmap` 条目数应同量级，差距过大说明表读偏了。

### Step 3：提取 cast 与脚本

**目的**：把 `CASt`/`CAS*` 的位图、文本、脚本字节码落成独立文件，便于批量搜索。
**命令**：`ProjectorRays --export-all out/ a.dcr`，或按资源表逐项 `dd if=a.dcr bs=1 skip=偏移 count=长度`。
**失败分支**：工具报 `cast is protected` 时改 `Protected` 标志字节再导；结构不认时回退到手写解析。

- 判据：导出的成员名与 `Lnam` 里的字符串能对上，说明表定位正确。
- 判据：脚本文件里出现 `mouseUp`/`enterFrame` 说明 handler 表解析成功。

### Step 4：反编译 Lingo 定位校验

**目的**：找到处理提交事件的 handler，还原其比较逻辑。
**命令**：`strings -n 3 a.dcr | sort -u` 先搜 `Correct`/`Wrong`，再在反编译结果里搜同名 handler。
**失败分支**：反编译失败或结果缺 handler 时，按 `parentNumber` 找父脚本，或直接读字节码里的常量表。

- 判据：成功/失败提示字符串与输入比较落在同一个 handler 内。

### Step 5：重组 flag 并运行时验证

**目的**：把常量按比较顺序还原成 flag，并确认与运行时行为一致。
**命令**：`python solve.py` 按索引排序常量输出候选，再启动放映机输入验证。
**失败分支**：输入后无反应时检查是否有长度前置判断或二次变换（大小写、异或、反转）。

- 判据：放映机弹出成功提示或输出 `Correct`，与静态推断一致。
- 判据：候选串符合题目 flag 格式，长度与前置判断的 `N` 相同。

## 常见变体与绕过

- **纯 `.dcr` 无 exe**：Shockwave 网页发布体，直接按 `RIFX` 解析即可；判据是文件头就是 `RIFX` 且无 PE 头。
- **`XFIR` 小端体**：Director 后续版本在 Windows 上写小端，长度字段全反；判据是第 0–3 字节为 `58 46 49 52`。
- **投影器尾部拼接**：movie 追加在最后一个 section 之后；判据是文件尾向前能找到可自洽的 `RIFX`。
- **`RT_RCDATA` 资源封装**：movie 藏在 PE 资源段；判据是文件里 `RIFX` 出现位置落在资源目录声明范围内。
- **受保护 cast（`.cct`）**：`Protected` 标志置位，工具拒绝导出；判据是头部标志字节非 0 且报 protected。
- **外部 cast 库（`.cst`）**：主 movie 只存库引用，逻辑在库文件里；判据是 `CASt` 里出现库名前缀的成员。
- **压缩块（`FCDR` 非 0）**：部分 chunk 载荷被 zlib/StuffIt 压过；判据是 `FCDR` 表项非 0 且 chunk 尺寸远小于声明长度。
- **多 movie 嵌套**：一个 movie 里再嵌 movie（子场景）；判据是解出的资源里又出现 `RIFX`/`MV93` 魔数。

## 工具与脚本模板

    - `xxd -l 64` / `Format-Hex -Count 64`：看容器头与前几个 chunk，确认字节序与 form type。
    - `file` 与 `strings -n 3`：先做粗筛，flag 校验常量常直接可见。
    - `binwalk -e`：扫全文件内嵌魔数，定位放映机尾部或资源段里的 movie。
    - `ProjectorRays`：主力反编译工具，支持 cast 导出与 Lingo 反汇编，注意选对 Director 版本。
    - `dir2dcr`：格式互转与部分解封装，处理裸截 movie 时先转一遍再喂给反编译器。
    - `ScummVM`：只用于运行时行为对照，别指望它支持全部 Lingo 语法。
    - Python `struct` 手写 chunk 遍历：最可靠，按 `8 + 长度 + (长度 & 1)` 前进。
    - `mmap` 表导出脚本：把资源 id/偏移/长度写成 CSV，后续用 `dd` 或切片批量落地。
    - `pefile` / `lief`：解析 PE 资源目录取 `RT_RCDATA`，比手工算资源偏移稳定。

```python
import struct

def chunks(data, start):
    off = start
    while off + 8 <= len(data):
        cc, size = data[off:off+4], int.from_bytes(data[off+4:off+8], "big")
        yield cc, off + 8, size
        off += 8 + size + (size & 1)

for cc, body, size in chunks(buf, 12):
    if cc == b"imap":
        print(cc, body, size)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 长度字段读出天文数字 | 大端长度按小端解析 | 按容器字节序读，先打印前 4 个 chunk 校验 |
| 遍历停在第一个块 | 小端长度按大端读成 0 或 1 | 用 `imap` 声明长度与文件大小交叉核对 |
| 成员名全是乱码 | 把类型码当名字，或版本字段偏移不同 | 按 `CASt` 版本切字段，别硬套新版布局 |
| 工具报 cast is protected | `.cct` 的 `Protected` 标志置位 | 改标志字节后再按普通 `CASt` 解析 |
| 截出的 movie 偏移全失效 | 裸截时长度字段仍是放映机整体长度 | 按 `mmap` 最大"偏移+长度"推算真实尾部 |
| 反编译结果缺 handler | 逻辑在外部 cast 库或被拆到多个 `Lscr` | 按 `KEY*`/库名把关联 cast 一并提取 |

- 验证：手工遍历的 chunk 链应正好走到文件尾且剩余 0 字节，否则对齐或长度算错。
- 验证：`mmap` 条目数与 `KEY*` 条目数同量级，且每条 `偏移 + 长度` 都落在文件内。
- 验证：导出资源里至少能对上三个 `Lnam` 中的成员名，证明名字表偏移正确。
- 验证：反编译出的 handler 名与 `strings` 关键词能互相印证，避免版本错位导致的结构误读。
- 验证：候选 flag 输入放映机应得到与静态推断一致的提示，不一致说明存在二次变换。

## 进阶方向

- Lingo 字节码操作码表的精确语义：按 Director 版本整理 `charAt`/`offset`/`put` 对应的操作码与立即数布局。
- 受保护 cast 的 `Protected` 标志与密码校验位置：确认密码是否真参与解密，还是仅作门禁。
- `FCDR` 压缩表的解压实现：区分 zlib 与 StuffIt，补上压缩 chunk 的完整解析路径。
- 多 movie 嵌套与外部 cast 库的调用图：把 `parentNumber` 与库引用拼成完整调用链。
- 跨版本头布局差异：Director 6 与 MX 2004 的 `Lscr` 头字段偏移对照表。
- 动态调试方法：在 Director Player 里 hook handler 调用，记录输入与比较序列。

## 参考来源

- RIFF 容器格式规范（多媒体文件容器与 chunk 约定）
- Macromedia Director 电影文件格式说明（MV93 与 FGDM/FGDC）
- ProjectorRays 反编译工具及其实现说明
- ScummVM Director 引擎技术文档
- Adobe Director MX 2004 脚本与发布参考
- Shockwave 放映机封装与 PE 资源段研究
