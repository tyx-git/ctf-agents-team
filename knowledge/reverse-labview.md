---
title: "CTF Reverse - LabVIEW 图形化程序与 VI 逆向"
categories: ["reverse"]
topics:
  - "VI 文件结构与资源段"
  - "框图（block diagram）恢复"
  - "LabVIEW 运行时版本差异"
  - "打包 exe 的提取流程"
signals:
  - "目录含 .vi/.ctl/.lvproj 或单一 .exe 带 lvrt.dll"
  - "字符串里出现 LabVIEW、National Instruments、niLV"
  - "PE 资源段有 LVSR/LVIN 标记"
  - "程序界面是仪器面板风格，参数以控件名暴露"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - LabVIEW 图形化程序与 VI 逆向

> **适用版本**：LabVIEW 8.x–2024 Q3（VI 块布局与 pylabview 支持度随版本变化，标注"需实测"处以目标文件为准）；pylabview 0.5 及之后版本；x64dbg、IDA、Ghidra 的 2024 之后版本
> **最后更新**：2026-12-10
> **覆盖**：VI 二进制结构、RSRC/LVSR 资源解析、框图反编译工具、运行时检测、校验逻辑定位
> **参考**：pylabview 项目页、NI 官方文档、National Instruments 支持页、Ghidra/IDA 官方文档、维基百科 LabVIEW 条目

**与既有文章的分工**：`reverse-static-analysis.md` 覆盖普通 PE 的通用静态分析路线，`reverse-ida-ghidra-automation.md` 讲反汇编器的脚本化；本文只处理 LabVIEW 这类图形化程序：VI 块怎么切、框图里没有线性指令时怎么找校验。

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

**信号一：目录直接给出 VI 工程**：文件树里出现 `.vi`、`.ctl`（控件）、`.vit`（模板）、`.lvproj` 或 `.lvlib`，说明出题人把 LabVIEW 工程原样发了。`.vi` 是主程序，`.ctl` 是自定义控件，枚举与常量常常藏在类型定义里。先确认它是不是文本 XML：LabVIEW 也能另存为 XML，此时前 4 字节是 `<?xm` 而不是 `RSRC`。

**信号二：单一 exe 旁边挂着 lvrt.dll**：`lvrt.dll` 是 LabVIEW Run-Time Engine，独立运行的 LabVIEW 程序必须带它。exe 本身只有引导代码，真正的框图在 exe 内嵌的 VI 块序列里。同目录还常见 `LabVIEW Runtime\` 或 NI 的 `Shared\LabVIEW Run-Time\<ver>\` 目录。

**信号三：字符串命中 NI 指纹**：`strings -a` 里出现 `LabVIEW`、`National Instruments`、`niLV`、`LVSR`，或 `C:\Program Files\National Instruments\...` 路径。默认 `strings` 只扫 8 位 ASCII，而控件名和错误信息多为 UTF-16LE，必须补 `-el` 才看得到。

**信号四：PE 文件里能搜到 VI 块头**：`grep -aob 'RSRC'` 或 `'LVSR'` 有命中，说明内嵌 VI 以原始块序列存放（未压缩）。若连一个 `RSRC` 都没有，先怀疑压缩或自定义封装，而不是断定它不是 LabVIEW 程序。

**信号五：界面是仪器面板风格**：窗口是一堆旋钮、滑块、数字显示，标题栏写 `Front Panel`，参数以控件名直接暴露语义（`Serial`、`Key`、`License`）。这是 LabVIEW 前面板的典型外观，也能反过来从控件名猜输入变量名。

Triage 决策（按序命中即停）：

1. 直接拿到 `.vi`/`.ctl`：跳过提取，用 `pylabview_cli.py --xml` 转 XML，进第 4 步定位校验。
2. 只有 exe + `lvrt.dll`：先在 exe 里 carve `RSRC` 块序列，失败则附进程后从内存 dump。
3. exe 是 NI 安装包（`setup.exe` + `data/`）：先用 7-Zip 或反安装清单解包，拿到 Runtime 与 VI 文件再回上一条。
4. 只有界面截图或运行中的程序：先按 UI 猜控件名，再在 `strings -el` 里反查同名符号确认。
5. 框图被密码保护（打开时提示 diagram 已锁定）：先处理保护块，否则 `BDHc`/`BDHb` 会被整体跳过。

## 核心知识点

### 1. VI 文件头与块表

- 裸 VI 是块序列而非归档：以 `RSRC`（`52 53 52 43`）开头并紧跟版本字，之后每块是 4 字节 ASCII 类型加 32 位长度加载荷，块间 4 字节对齐。
- `LVSR` 是段引用块，登记本 VI 依赖哪些外部 VI 与库，通常靠文件前部，判断"这是不是裸 VI"看它最快。
- `vers` 沿用 Windows `VS_VERSIONINFO` 结构，其中 `FileVersion`/`ProductVersion` 的 LabVIEW 主次版本决定后续用哪套块布局解析。

```python
import struct, re, sys
d = open(sys.argv[1], 'rb').read()
assert d[:4] == b'RSRC', '不是裸 VI，先 carve'
for m in re.finditer(rb'(LVSR|LVIN|LIvi|BDHc|BDHb|vers|ICON|LVCC)', d):
    i, n = m.start(), struct.unpack_from('<I', d, m.start() + 4)[0]
    if 8 < n < len(d):
        print(f'{i:#08x} {m.group(1).decode():5} {n:#x} {d[i+8:i+12].hex()}')
```

失败分支：头不是 `RSRC` 说明 VI 被压缩或包在 exe 资源里，先按第 4 节 carve 出块序列再解析，别硬按裸 VI 读。

### 2. 资源类型与 chunk 结构

- `LVIN` 是容器块，内部再套 `FPHP`（前面板堆）、`BDHP`（框图堆）、`DFDS`（数据空间），按 `LVIN` 起点往里扫 4 字节标签就能看到子块名。
- `BDHc` 与 `BDHb` 是框图的两种序列化（版本与编码差异），先试 `BDHc` 再退回 `BDHb`；`LIvi` 存 VI 元信息，`LVCC` 只在 2010 之前内嵌机器码。
- 压缩判定：载荷前两字节是 `78 01`、`78 9c`、`78 da` 且 `(b0<<8|b1) % 31 == 0` 即标准 zlib 头，解不开再试 raw deflate。

```python
import zlib
def unpack(p):
    if len(p) > 2 and p[0] == 0x78 and ((p[0] << 8) | p[1]) % 31 == 0:
        return zlib.decompress(p)               # 标准 zlib 头
    for w in (-15, 15, 31):                     # raw deflate / zlib / gzip
        try: return zlib.decompressobj(w).decompress(p)
        except zlib.error: pass
    return p                                    # 未压缩
```

失败分支：三种 wbits 全失败但载荷明显被压缩过，考虑 LZMA 或带字典的自定义流，先查 `vers` 对应版本再换工具。

### 3. 框图恢复的能力边界

- 框图是数据流图：节点（primitive、子 VI、结构）加连线加常量，没有指令地址，所以不存在线性反汇编，只能做图遍历。
- pylabview 能解析块、遍历节点与连线、导出接近 LabVIEW XML 的文本，够拿常量、控件名、节点类型；自定义 primitive、加密块、新版结构会退化成 UNKNOWN。
- 它不做控制流重建：Case 与 Sequence 在 XML 里是嵌套子树，"哪个分支算成功"要人读，因此路线是用常量与比较节点反推，而不是翻译成 C。

```bash
pylabview_cli.py --xml target.vi > target.xml
pylabview_cli.py --help      # 参数随版本变，以 help 为准
grep -c '<Node' target.xml
grep -oE 'Primitive[^>]{0,48}' target.xml | sort | uniq -c | sort -rn | head
```

失败分支：XML 里大半节点是 UNKNOWN 或内容为空，先换 pylabview 版本；仍不行就走常量扫描加动态断点，不要硬啃框图。

### 4. 运行时版本与打包 exe

- 打包 exe 只是引导壳：启动后加载 `lvrt.dll` 执行内嵌 VI，`lvrt` 主版本必须不低于 VI 的保存版本，否则启动即报版本过新。
- 所以"题目 exe 跑不起来"多半是环境问题：装与 VI 同年的 Runtime（2020 对应 `lvrt` 20.0）而不是最新版，NI 默认放在 `Program Files\National Instruments\Shared\LabVIEW Run-Time\<ver>`。
- VI 在 exe 内多以原始块序列内嵌，`grep -aob 'RSRC'` 可定位起点；控件名与错误串是 UTF-16LE，`strings -el` 才抓得到。

```python
import struct
d = open('target.exe', 'rb').read()
i = d.find(b'RSRC'); p = i + 8; end = None
while p + 8 < len(d) and d[p:p + 4].isalnum():
    n = struct.unpack_from('<I', d, p + 4)[0]
    if not 0 < n < len(d): break
    p += 8 + n + (-n % 4); end = p
open('carve.vi', 'wb').write(d[i:end])
```

失败分支：exe 里没有 `RSRC`，说明 VI 被压缩或放到外部数据目录，改为附加进程后按 `RSRC` 扫内存并 dump 区间。

### 5. 定位校验节点

- 字符串比较在 LabVIEW 里是 `Equal?` primitive，返回布尔并通常驱动 Case 结构，真分支就是成功提示，所以找到它基本等于找到校验点。
- 输入来自前面板控件，控件名在 XML 里直接可读，用它反推哪个输入是 key；若比较两端都是常量，说明是硬编码分片，直接抄。
- 标签拼写随版本不同（`StringConstant` 与 `String Constant` 都出现过），脚本要同时搜两种形式。

```python
import re, collections
x = open('target.xml', encoding='utf-8', errors='replace').read()
print('Equal? 次数', x.count('Equal?'))
print('字符串常量节点', len(re.findall(r'String ?Constant', x)))
for k, v in collections.Counter(re.findall(r'>([ -~]{3,48})<', x)).most_common(20):
    print(v, repr(k))
```

失败分支：一条 `Equal?` 都搜不到，校验多半在 `Match Pattern`、`Scan From String` 或子 VI 里，扩关键词并把 `LVSR` 引用的 VI 一起转 XML。

### 6. 动态辅助与常量篡改

- 最省事的绕过是改常量：按"长度前缀加字符串"在 VI 里定位，等长替换不多改一个字节，堆结构不会被破坏。
- 长度不等则要同步改前缀与容器大小，LabVIEW 有堆一致性检查，容易直接报文件损坏；优先等长，做不到再改内存。
- 动态侧把调试器附到进程，在 `lvrt.dll` 导出里找执行入口（导出名随版本变，含 `Execute` 或 `LVRT` 前缀，先 `dumpbin /exports` 看清单），或用 API Monitor 只过滤 `lvrt.dll` 看调用序列。

```python
import sys
old, new = sys.argv[2].encode(), sys.argv[3].encode()
d = bytearray(open(sys.argv[1], 'rb').read())
i = d.find(bytes([len(old)]) + old)      # 长度前缀，字节序需实测
print(len(old) == len(new), hex(i) if i >= 0 else 'not found')
if len(old) == len(new) and i >= 0:
    d[i + 1:i + 1 + len(old)] = new
    open(sys.argv[1] + '.patched', 'wb').write(d)
```

失败分支：等长替换后程序能跑但结果没变，说明校验用的是运行时拼接的另一份副本，改文件无效，转到内存改或直接改比较结果。

## 攻击链与解题流程

### Step 1：确认产物形态与 LabVIEW 版本

**目的**：区分裸 VI、打包 exe、NI 安装包三类，并读出决定解析规则的 LabVIEW 版本。

**命令**：`grep -aob 'RSRC' target | head -3`；`strings -a target | grep -iE 'labview|national instruments|nilv'`；`strings -el target | grep -aiE 'runtime|labview'`

**失败分支**：三类指纹全无，可能只是"仿 LabVIEW 风格"的普通程序，回到普通 PE 路线。

### Step 2：抽出可直接解析的 VI

**目的**：把 exe 内嵌的块序列落成 `*.vi` 文件，或从安装目录直接收集。

**命令**：

    grep -aob 'RSRC' target.exe | cut -d: -f1 | while read o; do
      python3 -c "d=open('target.exe','rb').read();open(f'v$o.vi','wb').write(d[$o:])"
    done

**失败分支**：切出来的文件在 pylabview 里报块越界，说明尾部带了 PE 垃圾或 VI 被压缩，改用第 4 节按块长收敛的写法。

### Step 3：转 XML 并建索引

**目的**：把二进制块变成能 grep 的文本，同时保留节点类型与控件名。

**命令**：`pylabview_cli.py --xml --keep-temps target.vi > target.xml`，随后 `grep -c '<Node' target.xml` 看节点数是否合理（几百到几千）。

**失败分支**：命令直接抛异常退出，先在副本上手工截到第一个 `vers` 块再试，多半是尾部垃圾让解析器越界。

### Step 4：定位输入到比较的链路

**目的**：拿到"哪个控件是 key"以及 key 被怎么变换。

**命令**：

    grep -oE '(Label|Caption|Title)[^>]{0,60}' target.xml | sort -u | head -20
    grep -n 'Equal?' target.xml | head
    python3 xml_hunt.py target.xml | head -30

**失败分支**：主 VI 的 XML 里只有调用节点、没有 `Equal?`，按 `LVSR` 的引用把依赖 VI 全部找齐再各转一份 XML。

### Step 5：验证结论

**目的**：确认找到的常量或输入确实是 flag 的构成，而不是中间量。

**命令**：等长改常量后跑补丁版看成功分支，或改内存里的字符串副本，或在 `lvrt` 比较返回处强制置位。

**失败分支**：界面显示成功但没 flag，说明 flag 在成功分支后续的写文件或网络节点里，回头看 `Write to Text File`、`HTTP Client` 一类节点。

## 常见变体与绕过

- **框图密码保护**：LabVIEW 允许只锁框图，保护数据在独立块里；把它清零或替换成未保护 VI 的对应块，很多版本会重建保护信息（只在副本上试，需实测）。
- **`.llb` 打包库**：多个 VI 塞进一个库文件，先按块序列切成单个 VI 再解析，直接喂 pylabview 往往只认第一个。
- **块载荷被压缩**：VI 保存时可选压缩，块里是 zlib 流，不先解压就落盘会让块表全是垃圾。
- **32 位与 64 位双份 Runtime**：`Program Files (x86)` 与 `Program Files` 各有一份 `lvrt.dll`，位宽对不上会加载失败，先看 PE 的 `Machine` 字段。
- **校验藏在子 VI 或 Express VI**：主 VI 只有调用节点，必须顺着 `LVSR` 把依赖 VI 全找出来，否则永远搜不到比较。
- **成功即写文件**：flag 可能是运行时生成后落盘的，别只盯界面提示，盯文件与网络节点。

## 工具与脚本模板

### 块表扫描

下面脚本打印文件头与所有块的位置、长度、载荷前 4 字节；`sys.argv[1]` 是 `.vi` 路径，`8 < n < len(d)` 用于过滤载荷里的误命中。

    import struct, re, sys
    d = open(sys.argv[1], 'rb').read()
    print('magic', d[:4], 'ver', d[4:8].hex())
    for m in re.finditer(rb'(LVSR|LVIN|LIvi|BDHc|BDHb|vers|ICON|LVCC|BDPW)', d):
        i, n = m.start(), struct.unpack_from('<I', d, m.start() + 4)[0]
        if 8 < n < len(d):
            print(f'{i:#08x} {m.group(1).decode():5} {n:#x} {d[i+8:i+16].hex()}')

### XML 常量与控件名提取

`sys.argv[1]` 是 pylabview 输出的 XML；脚本统计短文本节点并打印频次最高的字面量，顺带给出 `Equal?` 与字符串常量节点的总数。

    import re, collections, sys
    x = open(sys.argv[1], encoding='utf-8', errors='replace').read()
    print('Equal? =', x.count('Equal?'), 'String constant =', len(re.findall(r'String ?Constant', x)))
    for k, v in collections.Counter(re.findall(r'>([ -~]{3,48})<', x)).most_common(30):
        print(v, repr(k))

### 批量转 XML

`*.vi` 指当前目录所有 VI，`${f%.vi}` 去掉扩展名，失败时打印文件名便于揪出坏样本。

    for f in *.vi; do pylabview_cli.py --xml "$f" > "${f%.vi}.xml" || echo "FAIL $f"; done
    grep -l 'Equal?' *.xml

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 exe 当普通 PE 逆向 | 反汇编只有一段引导代码，找不到任何比较指令 | VI 以块序列内嵌，先 carve `RSRC` |
| 用文本方式读 VI | 编辑器里全是乱码，`strings` 也不成词 | 二进制读入，按块标签切 |
| zlib 解压失败就放弃 | 长度看着合理却解不开 | 试 raw deflate（`wbits=-15`）与 gzip（`wbits=31`） |
| 等长替换后 VI 报损坏 | LabVIEW 提示文件非法 | 版本有块校验，改用内存补丁 |
| 用新版 LabVIEW 另存后解析 | 旧块消失、结构被升级 | 永远在原始副本上解析 |
| `strings` 抓不到控件名 | 只看到路径和英文常量 | 控件名是 UTF-16LE，用 `strings -el` |

## 进阶方向

- LabVIEW 2010 之前的 VI 内嵌 `LVCC` 编译代码块，可以直接当 x86 反汇编，先看 `vers` 决定要不要走这条捷径。
- 用 LabVIEW 官方的 XML 导入功能把篡改后的 XML 重新生成 VI，是避免手改二进制崩溃的最稳做法（需要授权环境）。
- `.lvlib` 与 `.llb` 的批量解析要盯依赖图而不是单个 VI，`LVSR` 就是天然的调用边。
- Express VI 与 XControl 自带隐藏框图，行为由配置文件决定，逆向时优先查它们的配置而不是符号。
- 对框图密码保护块做结构分析，是"只给受保护 VI"这类题的唯一入口，值得单独做工具。

## 参考来源

1. [pylabview：VI 文件解析与框图导出（项目主页）](https://github.com/mefistotelis/pylabview) — 访问于 2026-12-10
2. [NI 文档门户（LabVIEW 帮助与 VI 文件格式说明入口）](https://www.ni.com/docs/) — 访问于 2026-12-10
3. [National Instruments 支持页（LabVIEW Run-Time Engine 与版本兼容说明）](https://www.ni.com/en/support.html) — 访问于 2026-12-10
4. [Ghidra 官方站点（自定义加载器与脚本扩展）](https://ghidra-sre.org/) — 访问于 2026-12-10
5. [IDA 官方文档](https://docs.hex-rays.com/) — 访问于 2026-12-10
6. [LabVIEW — 维基百科条目](https://en.wikipedia.org/wiki/LabVIEW) — 访问于 2026-12-10
