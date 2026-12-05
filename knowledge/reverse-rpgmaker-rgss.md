---
title: RPG Maker RGSSAD/RGSS2A/RGSS3A 加密档案与数据解析
categories: ["reverse"]
topics: ["RGSSAD 解密", "rgss3a 解包", "rxdata Marshal", "RGSS 脚本提取"]
signals: ["RGSSAD", "RGSS2A", "rgss3a", "rxdata", "rvdata2"]
load_when: 拿到 RPG Maker XP/VX/VX Ace 游戏目录或 Game.rgssad/Game.rgss2a/Game.rgss3a，需要解包资源、还原脚本或读写 .rxdata/.rvdata2 数据时使用。
---

# RPG Maker RGSSAD/RGSS2A/RGSS3A 加密档案与数据解析

> **适用版本**：RPG Maker XP (RGSS1) / VX (RGSS2) / VX Ace (RGSS3)，Ruby Marshal 4.8；工具侧 Python 3.10+、Ruby 3.x
> **最后更新**：2026-12-05
> **覆盖**：三种档案的魔数与条目布局、滚动 Key 两族解密、Scripts 脚本还原、.rxdata/.rvdata2 的 Marshal 解析与改档重打包
> **参考**：见文末「参考来源」；全文用 ✅已验证 / ⚠️需实测 / ❓仅推测 标注可信度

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

第一信号：游戏根目录只有 `Game.exe`、`Game.ini` 加一个几百 MB 的 `Game.rgssad` / `Game.rgss2a` / `Game.rgss3a`，而 `Data/`、`Graphics/`、`Audio/` 要么不存在要么是空的。RGSS Player 把整个工程打成一个档案，条目名就是内部相对路径（`Data/System.rxdata`、`Graphics/Titles/001-Title01.png`、`Audio/BGM/001-Battle01.ogg`）。所以「解包」等于「还原一棵目录树」。

5 分钟命令清单（bash，Windows 用 Git Bash / WSL）：

```bash
# 1) 只看前 16 字节就能定性，别急着跑工具
xxd -l 16 Game.rgssad
xxd -l 16 Game.rgss3a

# 2) 是"纯档案"还是"档案 + 松散资源"？松散文件往往直接可读
ls -la; du -h Game.rgss* 2>/dev/null

# 3) 找残留未打包数据（同人游戏经常忘删，能省掉解包）
find . -iname '*.rxdata' -o -iname '*.rvdata2' -o -iname 'Scripts.*'

# 4) 从 exe 里确认运行时版本，决定按哪一族解密
strings -n 6 Game.exe | grep -iE 'RGSS[0-9]{3}|RGSS[123]|RPG100'

# 5) 熵检测：加密档接近均匀；未加密内容会出现 PNG/OGG 魔数与低熵段
binwalk Game.rgssad 2>/dev/null | head
python3 -c "import collections,math,sys;d=open(sys.argv[1],'rb').read(1<<20);c=collections.Counter(d);n=len(d);print('entropy',-sum(v/n*math.log2(v/n) for v in c.values()))" Game.rgssad
```

| 现象 | 推断 |
| --- | --- |
| 前 7 字节 `52 47 53 53 41 44 00` 后跟 `01` | RGSSAD v1，RPG Maker XP，key 常量 `0xDEADCAFE` ✅ |
| 前 8 字节是 `RGSS2A` 加填充 | VX 档案，条目布局与 VX Ace 同族，key 来自头部种子 ⚠️需实测 |
| 前 8 字节是 `RGSS3A` 加填充 | VX Ace 档案，实际遇到最多，优先按本族处理 ✅ |
| `Data/` 存在但里面有 `Scripts.rxdata` 且在档案内 | 必须「先解包，再解脚本」，两步不能跳 ✅ |
| `Game.ini` 里写 `Library=RGSS300.dll` / `RGSS301.dll` | 确认 VX Ace 运行时，RGSS3 语义（Table/Color/Tone 同）✅ |
| 目录里只有 `www/` + `js/` 或 `.rpgmvp` | 不是 RGSS，是 MV/MZ 的 HTML5 工程，换工具链 ✅ |
| 魔数对但解出的名字全是乱码 | key 族选错（逐字节 vs 4 字节字），或打包器改过乘数 ✅ |
| 解出的名字正常、数据却是乱码 | 该条目被二次加密（脚本/插件层 xor），需回到脚本层看 ✅ |

## 核心知识点

### 容器布局：魔数、条目与终止条件

三种档案共享同一套记录结构：8 字节头 + 一串「名字长度 / 名字 / 数据长度 / 数据」，每个 32 位字段与当前滚动 key 异或，key 每消费一段就前进一次。差别只在 key 的初值、key 前进的粒度（逐字节还是逐 4 字节）以及内存数据的排布。

| 字段 | 宽度 | 说明 |
| --- | --- | --- |
| magic | 7 字节 | `RGSSAD\0`（XP）；VX/VX Ace 为 `RGSS2A` / `RGSS3A` 加填充 ✅ |
| version | 1 字节 | RGSSAD v1 为 `0x01`；v2a/v3a 的头可能直接吞掉这 8 字节 ⚠️需实测 |
| seed / key init | 4 字节 | XP 无此字段（常量 `0xDEADCAFE`）；VX/VX Ace 用头部种子上翻 ⚠️需实测 |
| name_len | u32 LE | 与 key 异或后才是真实长度，**不含**结尾 NUL ✅ |
| name | name_len 字节 | 每字节与 key 异或，形如 `Data/System.rxdata` ✅ |
| data_len | u32 LE | 与 key 异或 ✅ |
| data | data_len 字节 | 与 key 异或，长度与磁盘文件严格相等 ✅ |

RGSSAD v1 用 `name_len == 0` 作为结束标记（读到就 break，后面没有 footer）✅。VX/VX Ace 的终止语义相同但字段宽度/填充位置在不同打包器上有出入，所以「按偏移硬啃」不如「自适应探测 + 校验名字」稳 ⚠️需实测。

### 滚动 Key 与两种加密族

key 的前进函数在社区实现里高度一致：`next_key(k) = (k * 7 + 3) & 0xFFFFFFFF` ✅。真正分歧在「什么时候调用它」：

```python
# 族 A：RGSSAD v1（XP），逐字节滚动
key = 0xDEADCAFE
name_len = u32(buf, off) ^ key;        off += 4; key = next_key(key)
name = bytes(b ^ (key & 0xFF) for b in buf[off:off+name_len])   # 每字节后 key = next_key(key)
data_len = u32(buf, off) ^ key;        off += 4; key = next_key(key)
data = bytes(b ^ (key & 0xFF) for b in buf[off:off+data_len])   # 同样每字节前进

# 族 B：RGSS2A / RGSS3A，按 4 字节字滚动
key = (header_seed * 9 + 3) & 0xFFFFFFFF                        # 乘数/加数需实测
name_len = u32(buf, off) ^ key;        off += 4; key = next_key(key)
# name 与 data 都按 4 字节一组：u32^key，不足 4 字节的尾巴用 key 的低位字节补齐
```

族 A 的等价写法：处理到第 n 个字节时 `key_n = key_0 * 7^n + 3 * (7^n - 1) / 6 (mod 2^32)`，所以按字节预计算一遍和原地递推结果一致 ✅。族 B 因为按字分组，用逐字节 XOR 会从第二个字开始错位——这是「名字对、数据花」的最常见原因 ✅。

工程上不要赌：把族 A/族 B 与「乘数 7/9」「是否在 data_len 之后前进」做成三个开关，用「解出的第一个名字必须是可见 ASCII 且含 `/` 或扩展名」当判据自动选族。这是唯一在多个打包器上都稳的做法 ✅。

### Ruby Marshal 4.8：类型字节与引用表

`.rxdata` / `.rvdata2` 就是 `Marshal.dump` 的裸字节流，开头两字节 `04 08`（主/次版本），随后是深度优先的值图 ✅。

| 类型字节 | ASCII | 含义 | 后续负载 |
| --- | --- | --- | --- |
| `0x30` | `0` | nil | 无 |
| `0x54` / `0x46` | `T` / `F` | true / false | 无 |
| `0x69` | `i` | Fixnum | 变长整数（见下） |
| `0x3A` | `:` | Symbol | 变长长度 + 字节 |
| `0x22` | `"` | String | 变长长度 + 字节 |
| `0x5B` | `[` | Array | 变长元素数 + 元素 |
| `0x7B` | `{` | Hash | 变长对数 + k/v |
| `0x6F` | `o` | 普通对象 | 类名 Symbol + 变长 ivar 数 + (Symbol, 值) 对 |
| `0x55` | `U` | User-marshal | 类名 Symbol + 变长字节数 + 原始字节（RGSS 的 Table/Color/Tone 走这里）✅ |
| `0x53` | `S` | Struct | 类名 + 变长元素数 + 元素 |
| `0x63` / `0x6D` | `c` / `m` | Class / Module | 变长长度 + 名字 |
| `0x66` | `f` | Float | 变长长度字符串（如 `"1.5"`） |
| `0x3B` | `;` | Symbol 链接 | 变长索引，指回符号表 |
| `0x40` | `@` | Object 链接 | 变长索引，指回对象表（Map 里大量自引用）✅ |
| `0x49` | `I` | ivar 包装 | 值 + 变长 ivar 数 + (Symbol, 值) 对，用于给内建类型挂实例变量 |

变长整数（Marshal long）的编码必须写对，否则整个流从第一个 `i` 就偏：首字节 `c`，若 `c == 0` 值是 0；`c > 0` 时 `c` 是字节数，读那么多字节按小端拼成正数；`c < 0` 时 `c` 是负的字节数，读 `-c` 字节拼好后取 `-(值) - 1`（即 ~x 映射）✅。

### RGSS 专有类型：Table / Color / Tone

这三个类在 `Marshal` 里是 `U` 类型，body 是定长二进制而不是嵌套值：

- `Table`：body = `[dim, xsize, ysize, zsize]` 四个 int32 小端（共 16 字节）+ `x*y*z*2` 字节的 int16 小端数组 ✅。地图的图块层就是 `$data` 这个 Table，`dim` 为 3 表示三层 ✅。
- `Color`：body = 4 个 little-endian double（red/green/blue/alpha），32 字节 ✅。
- `Tone`：body = 4 个 double（red/green/blue/gray），32 字节 ⚠️需实测（部分版本字段序不同，按长度判断更可靠）。

因此解析器不需要实现 RGSS 类，只要把 `U` 当「类名 + 长度 + 裸字节」原样取出来，再用 `struct.unpack` 解释即可。这一步用 Ruby 的 `_load` 桩更省事（见模板 B）。

### Scripts.rxdata：zlib 脚本数组

`Scripts.rxdata`（XP/VX）与 `Scripts.rvdata2`（VX Ace）都是 `Array<[Integer, String, String]>`：`[脚本 id, 显示名, Zlib::Deflate 压缩过的源码]` ✅。所以还原脚本= `zlib.decompress` 每个第三元素，落盘成 `.rb`；`id` 只用于排序，真正的执行顺序按数组下标 ✅。

存档文件名与内容不匹配时（社区常见的「加壳脚本包」），检查第三元素的首字节：zlib 流以 `0x78` 开头（`78 01` / `78 9C` / `78 DA`）✅。不是 `0x78` 就说明还有一层异或或自定义头，此时用「同文件内多个条目的首字节统计」推断异或密钥。

### 重打包与改档

改数据的两条路：一是改解包后的松散 `Data/*.rxdata`（多数运行时优先查档案、没有再回落磁盘，⚠️需实测；不确定时两处都放），二是按原族重新加密写回档案。重加密时 key 序列必须从头重算，条目顺序与长度字段要与实际写入字节数一致，否则运行时在第 N 个条目之后整体崩掉 ✅。CTF 场景通常不需要重打包——flag 一般就藏在 `Scripts` 源码、`CommonEvents` 事件指令或 `MapXXX` 的事件文本里。

## 攻击链与解题流程

### Step 1 定性：确认是 RGSS 家族的哪一支

**目的**：在写任何解密代码前锁定族别，避免用族 A 去解族 B 得到一屏乱码却误判为「自定义加密」。
**命令**：`xxd -l 16 Game.rgss*`；`strings -n 6 Game.exe | grep -i RGSS`；读 `Game.ini` 的 `Library=`。
**前提**：能读到档案头部 16 字节。
**失败分支**：头部既不是 `RGSSAD` 也不是 `RGSS2A/3A` → 可能被外层壳或自解压包包裹，先按通用逆向处理（查节表、查附加数据），不要在这里硬凑 key。

### Step 2 解包：自适应提取出目录树

**目的**：拿到 `Data/`、`Graphics/`、`Audio/` 全量文件，尤其是 `Scripts.rxdata`。
**命令**：跑模板 A（自适应族 A/族 B），输出到 `out/`；随后 `find out -type f | head`、`du -sh out`。
**前提**：有足够磁盘空间（原档案大小的 1~2 倍）。
**失败分支**：条目数为 0 → 头部偏移假设错（试试把 key 初值就放在偏移 8）；条目数几十但名字乱码 → 换族或改乘数；中途解出乱码 → 该条目二次加密，记下偏移单独处理。

### Step 3 校验解包完整性

**目的**：确认 key 序列没在中途漂移，否则后面的脚本提取全是垃圾。
**命令**：`python3 -c "from PIL import Image;Image.open('out/Graphics/Titles/001-Title01.png').verify()"`；`file out/Audio/BGM/*.ogg`；`python3 -c "import zlib;zlib.decompress(open('out/Data/Scripts.rxdata','rb').read())"`。
**前提**：解包目录里有可自校验格式（PNG/OGG/zlib）。
**失败分支**：PNG 头对但 CRC 错 → 数据段长度或 key 前进粒度差一；全部条目都「差几个字节」→ 检查 data 段是否应当按 4 字节补齐（族 B 特有）。

### Step 4 还原脚本与数据

**目的**：把 `Scripts` 变回可读 `.rb`，把 `System.rxdata` 等变回可读结构，直接搜 flag。
**命令**：模板 B（Ruby 桩类 + `Zlib::Inflate`）；或 Python 侧 `zlib.decompress` 后 `grep -rn "flag" out/scripts/`。
**前提**：Ruby 可用（`ruby -v`），或改用 Python 的 Marshal 解析器。
**失败分支**：`ArgumentError: undefined class/module RPG::Actor` → 桩类没声明全，按报错补 `const_set`；`TypeError` 在 `Marshal.load` → 文件其实不是 Marshal（可能是自定义加密或 `Table` 被整体替换）。

### Step 5 读地图/事件与收尾

**目的**：flag 常被写进 `CommonEvents.rxdata` 的事件指令参数、`MapXXX.rxdata` 的 `@data` Table 图层、或 `System.rxdata` 的变量名里。
**命令**：`ruby -e 'p Marshal.load(File.binread("out/Data/Map001.rxdata"))'`；对 Table 用 `unpack("s<*")` 摊平后统计高频值。
**前提**：Step 4 成功。
**失败分支**：Map 里全是 0/1 → 那是空图，按 `MapInfos.rxdata` 找真正的地图 id；事件文本被插件替换成图片渲染 → 回到脚本层看该插件的解码函数。

## 常见变体与绕过

- **改常量**：把 `0xDEADCAFE` 换成别的魔数、把 `*7+3` 换成 `*25+3`。差异定位法最省事：用原版提取器解第一个条目，比较「期望名字」与「实际字节」，反推乘数（模 2^32 下枚举 7~255 个乘数逐个验 ASCII 判定）。
- **族切换混淆**：同一游戏里 `Data/` 与 `Graphics/` 用不同族。按条目单独判族，不要全局假设。
- **条目名混淆**：名字被替换成 `00000001` 之类的哈希，扩展名丢失。按数据首字节猜类型（`89 50 4E 47`=PNG、`OggS`、`04 08`=Marshal）✅。
- **Scripts 二次加密**：第三元素不是 zlib 流。常见是「整段 xor 单字节密钥」或「前 N 字节塞假头」。用多条目首字节共现统计求 xor 密钥。
- **包装机/汉化补丁**：会改写 `Game.exe` 并在启动时二次解密数据。这种情况先解 exe（查导入表、找 `VirtualProtect`），再从内存 dump 解包后的档案。
- **MV/MZ 冒充**：目录里 `.rpgmvp` 是 MV 的图片封装（假 PNG 头 + XOR），和 RGSS 无关，别混用脚本 ✅。

## 工具与脚本模板

### 依赖与版本

| 依赖 | 版本 | 用途 | 状态 |
| --- | --- | --- | --- |
| Python | 3.10+ | 解包、Marshal 解析、Table 摊平 | ✅ |
| Ruby | 3.0+ | `Marshal.load` + 桩类、`Zlib::Inflate` | ✅ |
| zlib | 标准库 | 脚本还原 | ✅ |
| GARbro | 最新发行版 | 图形化解包、格式自动识别（对照用） | ✅ |
| binwalk | 2.3+ | 熵/嵌入数据判断 | ✅ |

### 模板 A：自适应解包器（Python）

```python
#!/usr/bin/env python3
"""rgss_extract.py —— 自适应 RGSSAD v1 / RGSS2A / RGSS3A 解包器
用法: python3 rgss_extract.py Game.rgss3a out/
判据: 解出的第一个条目名必须是可见 ASCII 且含 '/' 或扩展名，否则换族重试。
"""
import os, struct, sys

MASK = 0xFFFFFFFF
def nk(k): return (k * 7 + 3) & MASK

def u32(b, o): return struct.unpack_from('<I', b, o)[0]

def plausible(name: bytes) -> bool:
    if not name or len(name) > 260:
        return False
    try:
        s = name.decode('ascii')
    except UnicodeDecodeError:
        return False
    return len(s) > 3 and ('.' in s or '/' in s) and all(32 <= ord(c) < 127 for c in s)

def extract_bytewise(buf, outdir):
    """族 A：RGSSAD v1 —— 逐字节滚动 key"""
    key, off, n = 0xDEADCAFE, 8, 0
    while off + 4 <= len(buf):
        ln = u32(buf, off) ^ key; off += 4; key = nk(key)
        if ln == 0 or ln > 0x1000:
            break
        if off + ln > len(buf):
            break
        name = bytearray(buf[off:off + ln]); off += ln
        for i in range(ln):
            name[i] ^= key & 0xFF; key = nk(key)
        if n == 0 and not plausible(bytes(name)):
            return -1                      # 首个条目就不可信 -> 族/乘数不对
        sz = u32(buf, off) ^ key; off += 4; key = nk(key)
        if off + sz > len(buf):
            break
        data = bytearray(buf[off:off + sz]); off += sz
        for i in range(sz):
            data[i] ^= key & 0xFF; key = nk(key)
        save(outdir, bytes(name), bytes(data)); n += 1
    return n

def extract_words(buf, outdir, seed_mul=9, seed_add=3, seed_off=8, advance_len=True):
    """族 B：RGSS2A / RGSS3A —— 按 4 字节字滚动；三个旋钮用于撞自定义变体"""
    seed = u32(buf, seed_off)
    key, off, n = (seed * seed_mul + seed_add) & MASK, seed_off + 4, 0
    while off + 4 <= len(buf):
        ln = u32(buf, off) ^ key; off += 4; key = nk(key)
        if ln == 0 or ln > 0x1000 or off + ln > len(buf):
            break
        name = bytearray(buf[off:off + ln]); off += ln
        for i in range(0, ln, 4):                     # 4 字节一组异或
            k = key.to_bytes(4, 'little')
            for j in range(min(4, ln - i)):
                name[i + j] ^= k[j]
            key = nk(key)
        if n == 0 and not plausible(bytes(name)):
            return -1
        sz = u32(buf, off) ^ key; off += 4
        if advance_len:
            key = nk(key)
        if off + sz > len(buf):
            break
        data = bytearray(buf[off:off + sz]); off += sz
        for i in range(0, sz, 4):
            k = key.to_bytes(4, 'little')
            for j in range(min(4, sz - i)):
                data[i + j] ^= k[j]
            key = nk(key)
        save(outdir, bytes(name), bytes(data)); n += 1
    return n

def save(outdir, name, data):
    p = os.path.join(outdir, name.decode('utf-8', 'replace').replace('\\', '/'))
    os.makedirs(os.path.dirname(p) or outdir, exist_ok=True)
    open(p, 'wb').write(data)

if __name__ == '__main__':
    buf = open(sys.argv[1], 'rb').read()
    out = sys.argv[2]; os.makedirs(out, exist_ok=True)
    print('magic', buf[:8])
    for label, fn in (('bytewise', extract_bytewise),
                      ('words-9-3', lambda b, o: extract_words(b, o))):
        try:
            n = fn(buf, out)
        except Exception as e:                 # noqa: BLE001 —— CTF 里解包器允许哑火
            n = f'error {e}'
        print(f'{label}: {n} entries')
        if isinstance(n, int) and n > 0:
            break
```

### 模板 B：Ruby 桩类 + 脚本还原

```ruby
# rgss_scripts.rb —— 用法: ruby rgss_scripts.rb out/Data/Scripts.rxdata out/scripts
require 'zlib'
require 'fileutils'

module RPG
  %w[MAPINFO MAP ACTOR CLASS SKILL ITEM WEAPON ARMOR ENEMY TROOP STATE
     ANIMATION TILESET COMMONEVENT SYSTEM EVENT EVENTCOMMAND MOVEROUTE].each do |c|
    const_set(c, Class.new) unless const_defined?(c, false)
  end
end
class Table; def self._load(b) = b; end          # 只要原始字节就够
class Color; def self._load(b) = b; end
class Tone;  def self._load(b) = b; end

blob = File.binread(ARGV[0])
scripts = Marshal.load(blob)                      # => [[id, name, deflated], ...]
FileUtils.mkdir_p(ARGV[1])
scripts.each do |id, name, code|
  src  = Zlib::Inflate.inflate(code)
  file = format('%04d_%s.rb', id, name.to_s.gsub(/[^\w.-]/, '_'))
  File.binwrite(File.join(ARGV[1], file), src)
end
puts "extracted #{scripts.size} scripts"
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 用族 A 解 RGSS3A | 首个名字就是乱码/长度天文数字 | 打印第一个 `name_len`，合理值是 5~120 且解出后可打印 |
| key 在 data 段多前进或少前进一次 | 第一个条目正常，第二个开始乱码 | 只解前 2 个条目并逐个打印名字，第二个必须是 `Data/*` 或 `Audio/*` |
| 族 B 按逐字节而非 4 字节字异或 | 名字对、数据花（PNG 头缺失） | 解出的 PNG 前 4 字节必须是 `89 50 4E 47` |
| 忽略名字不补 `\0` | 长度多算 1，后续全部错位 | 断言 `name_len == len(name)`，不得含尾部 `00` |
| Marshal 变长整数写成定长 | `Marshal.load` 报 `marshal data too short` | 用 0x04 0x08 开头、后接 `0x30`(nil) 的最小文件自测解析器 |
| 把 Table 的 body 当嵌套值解析 | 深层偏移全错 | Table body 长度应等于 `16 + x*y*z*2` |
| 直接改档案不重算 key | 游戏启动黑屏/报错 | 抽取自己写回的档案再解一遍，字节级 diff 应与原文件一致 |
| 以为 MV 也走 RGSS | 找不到魔数，工具全失效 | 查是否存在 `js/plugins` 与 `.rpgmvp` |

## 进阶方向

- 写一个「档案级差分」工具：对同一游戏的两个版本解包后做树 diff，快速定位补丁/汉化新增的脚本与资源。
- 把 Marshal 解析器做成带引用表回填的通用解析（处理 `@`/`;` 链接），才能正确还原 `RPG::Map` 的自引用结构，进而做「地图可视化」。
- 对包装机场景，把「启动 → 内存中档案解密完成」的时刻用内存断点捕获，直接 dump 解密后的全量档案，比静态啃打包器省时间。
- 研究 RGSS 的 `load_data` 搜索顺序（档案优先还是磁盘优先），这是「改松散文件为何无效」的根因。

## 参考来源

1. Ruby 官方文档 Marshal — https://docs.ruby-lang.org/en/3.2/Marshal.html（访问于 2026-12-05）
2. ruby/marshal.c 源码（类型字节与变长整数权威实现）— https://github.com/ruby/ruby/blob/master/marshal.c（访问于 2026-12-05）
3. GARbro（多引擎游戏资源浏览器，支持 RGSS 档案）— https://github.com/morkt/GARbro（访问于 2026-12-05）
4. zlib 格式规范 RFC 1950 — https://www.rfc-editor.org/rfc/rfc1950（访问于 2026-12-05）
5. Python zlib 模块文档 — https://docs.python.org/3/library/zlib.html（访问于 2026-12-05）
6. Python struct 模块文档（`<I` / `s<*` 打包语义）— https://docs.python.org/3/library/struct.html（访问于 2026-12-05）
7. RPG Maker 官方站点（版本与 RGSS 运行时说明）— https://www.rpgmakerweb.com/（访问于 2026-12-05）
8. Wikipedia: RPG Maker — https://en.wikipedia.org/wiki/RPG_Maker（访问于 2026-12-05）
