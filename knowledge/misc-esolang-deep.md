---
title: CTF Misc - Esolang 深水区识别与手写解码器
categories: ["misc"]
topics:
  - Brainfuck 变体族
  - Ook 与 JSFuck
  - Befunge 二维执行
  - Malbolge 自修改
  - Piet 色块指令
  - Whitespace
  - 元语言 Rockstar Chef Shakespeare
  - 多层编码嵌套
signals:
  - .bf
  - Ook.
  - Ook?
  - "[]()!+"
  - .piet
  - .mal
  - Whitespace 0x20 0x09 0x0a
  - HAI
load_when: 源码只由极少数符号构成、或是一张色块图/一堆空白字符，需要判定是哪种 esolang 并跑出 flag。
---

# CTF Misc - Esolang 深水区识别与手写解码器

> **适用版本**: Python 3.12（自带解释器脚本）、npiet 1.3h、cfunge 0.9、node 20（JSFuck）
> **最后更新**: 2026-11-29
> **覆盖**: BF 族 / Ook! / JSFuck / Befunge-93/98 / Malbolge / Piet / Whitespace / 元语言 / `><>` / 多层嵌套
> **参考**: esolangs、Befunge-93 文档、Piet 规范与 npiet、JSFuck

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [Brainfuck 语义与变体族](#brainfuck-语义与变体族)
  - [Ook 与 JSFuck 及同构替换](#ook-与-jsfuck-及同构替换)
  - [Befunge 二维执行模型](#befunge-二维执行模型)
  - [Malbolge 自修改机](#malbolge-自修改机)
  - [Piet 色块与命令表](#piet-色块与命令表)
  - [Whitespace 与元语言](#whitespace-与元语言)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

先按字符集分类，不先读内容：字符集几乎唯一确定语言，误判等于白跑几十分钟。

第一信号：

- 正文只有 `> < + - . , [ ]`（可夹注释）→ Brainfuck 或同构替换。
- `Ook.`/`Ook?`/`Ook!` 交替 → Ook!；只剩 `[ ] ( ) ! +`（偶尔 `,`）→ JSFuck。
- 二维网格、行宽整齐、含 `> < ^ v ? _ | " @ g p` → Befunge。
- 文件**只有** `0x20 0x09 0x0a` 三种字节 → Whitespace。
- 图片且是纯色块拼图 → Piet；扩展名 `.mal` 且极短 → Malbolge。
- 文本像菜谱/歌词/剧本，含 `Ingredients`/`Whisper`/`Enter` → Chef/Rockstar/Shakespeare。

五分钟检查清单（可直接复制）：

```bash
file *; head -c 300 * | cat -A | head -20          # 看空白字符
python3 -c "import sys,collections;d=open(sys.argv[1],'rb').read();print(len(d),len(set(d)));print(collections.Counter(d).most_common(12))" ./chall
python3 -c "import sys;d=open(sys.argv[1],'rb').read();print('max',max(map(len,d.split(b'\n'))))" ./chall
```

| 现象 | 推断 | 首试动作 |
|---|---|---|
| uniq 字符数 ≈ 8 | BF 或替换符号 BF | 按频率猜 `[`/`]` 配对 |
| 只有 3 种字节 | Whitespace | `cat -A` 确认 20/09/0a |
| 图片 + 20 色 | Piet | `npiet` 直接跑 |
| 文本像剧本 | Shakespeare | 在线解释器 |
| 输出乱码但字符集又变窄 | 多层嵌套 | 对输出重跑本流程 |

## 核心知识点

### Brainfuck 语义与变体族

标准语义：指针在字节带（通常 30000 格、8 bit 回绕）上移动；`[`/`]` 是"当前格为 0 则前跳 / 非 0 则后跳"。四类实现差异会让同一程序输出不同结果，**必须逐项确认**：

- 单元位宽：8 bit 回绕，还是 32 bit 不封顶；
- EOF 行为：读空输入返回 0，还是保持原值；
- 指针左越界：视为 0 或崩溃；
- `,` 是否阻塞等待输入。

同构替换族把 8 个符号整体换掉，识别靠**频率与配对结构**：`>`/`<` 成对高频、`[`/`]` 等量且嵌套、`.`/`,` 稀疏。常见变体：数字游程（`+255` 表示重复次数）、三符号变体、整段用 `#` 注释包裹。

### Ook 与 JSFuck 及同构替换

Ook! 是"整词替换的 BF"，每个 BF 指令由两个 token 拼成（esolangs 原表，已验证）：

| BF | Ook! | BF | Ook! |
|---|---|---|---|
| `>` | `Ook. Ook?` | `<` | `Ook? Ook.` |
| `+` | `Ook. Ook.` | `-` | `Ook! Ook!` |
| `.` | `Ook! Ook.` | `,` | `Ook. Ook!` |
| `[` | `Ook! Ook?` | `]` | `Ook? Ook!` |
| — | `Ook? Ook?`（NOP） | | |

**通用解法**：按 `Ook[.?!]` 切 token，两两查表还原成 BF，再跑 BF；不要人读 Ook!。

JSFuck 只用 `[]()!+` 构造字符串再经 `Function` 执行，核心中间值（已验证）：

```
false=![]  true=!![]  undefined=[][[]]  0=+[]  NaN=+[![]]  ""=[]+[]
"undefined"=[][[]]+[]      Infinity=+("1e309")   -> 拿到 e/+/-
Function=[]["filter"]["constructor"]  执行=Function("CODE")()
```

解码按成本排序：① 直接 `node` 跑（把末尾 `alert(...)` 改成 `console.log`）；② 正则替换末尾调用为打印；③ 抽字符串常量——很多题 flag 是**明文**拼在表达式里；④ 最后才上沙箱 `eval`。JSFuck 等价于任意 JS 执行，**必须离线、断网、不进浏览器**。

### Befunge 二维执行模型

程序是 80×25 ASCII 环面（出界从对边回来），PC 有方向，栈是 RPN，初始 `(0,0)` 向右，空格 NOP。指令表（官方文档，已验证）：

| 指令 | 含义 | 指令 | 含义 |
|---|---|---|---|
| `0`–`9` | 压数字 | `+ - * / %` | 四则/取模 |
| `!` | 逻辑非 | `` ` `` | 大于（a>b 压 1） |
| `> < ^ v` | 定方向 | `?` | 随机方向 |
| `_` | 水平条件（1 左 0 右） | `\|` | 垂直条件（1 上 0 下） |
| `"` | 切 stringmode | `:` | 复制栈顶 |
| `\` | 交换栈顶两格 | `$` | 弹出丢弃 |
| `.` | 输出整数+空格 | `,` | 输出字符 |
| `#` | 跳过下一格 | `@` | 结束 |
| `g` | 读 playfield`(x,y)` | `p` | 写 playfield`(x,y)` |

`g`/`p` 是**自修改**关键：`p` 可把任意 ASCII 写回程序区，题目能用它"事后生成指令"，静态反汇编一定看不全，必须动态跑。Befunge-98 另加 `j`/`k`/`w`/`'`/`s`/`;`（注释块）/`[`/`]`/fingerprint，遇到不认识的字符先怀疑是 98。

### Malbolge 自修改机

59049 格、每格 10 位三进制（0–59048），三寄存器：`a`（累加）、`c`（代码指针）、`d`（数据指针）。执行循环：

- 取 `op = (c + mem[c]) % 94` 查表；有效操作码只占 8 个值（`4 5 23 39 40 62 68 81` 一类），其余是 NOP；
- 执行后**该单元就地再加密**，再 `c`、`d` 自增——同一字节第二次取指含义已变，这是它不可静态反汇编的根源；
- 程序之后的空格由前面的值经 crazy 运算填充，**改程序长度会让后续填充全变**；
- 启动需 normal form：`(0 + mem[0]) % 94 == 4` 才能正常引导。

CTF 实践（已验证路线）：不手写不手译，直接找解释器跑；若只给"输出"要求反推程序，基本不可行（仅推测，实际不会这么出）。

### Piet 色块与命令表

程序是一幅图：20 色（6 色相 × 3 明度 + 白 + 黑），连续同色像素是一个色块，**块内 codel 数即它的数值**。色相环：红→黄→绿→青→蓝→品红→红；明度环：light→normal→dark→light（light 比 dark "更暗一步"）。

```
light  #FFC0C0 #FFFFC0 #C0FFC0 #C0FFFF #C0C0FF #FFC0FF
normal #FF0000 #FFFF00 #00FF00 #00FFFF #0000FF #FF00FF
dark   #C00000 #C0C000 #00C000 #00C0C0 #0000C0 #C000C0
白 #FFFFFF   黑 #000000
```

执行由 DP（方向：右/左/下/上）与 CC（选择器：左/右）驱动：从当前块沿 DP 最远处取边，按 CC 选边上一个 codel，走出去进入新块；**进入新块时按"色相步数 × 明度步数"决定指令**（官方规范，已验证）：

| 色相\明度 | 0 | 1 更暗 | 2 更暗 |
|---|---|---|---|
| 0 | NOP | push | pop |
| 1 | add | subtract | multiply |
| 2 | divide | mod | not |
| 3 | greater | pointer | switch |
| 4 | duplicate | roll | in(num) |
| 5 | in(char) | out(num) | out(char) |

黑块与边界是墙：撞墙翻 CC 再试，再失败顺时针转 DP，8 次都出不去则结束。白块是滑道，**滑过不执行指令**（常用于跨色相调参）。`push` 压的是"刚离开块的 codel 数"，图被放大会改变数值语义，先确认 1 codel = 1 像素。

### Whitespace 与元语言

只有 `Space`、`Tab`、`LF` 有意义，其他字符全是注释。指令由 IMP 前缀加参数构成（按 esolangs 原表整理，已验证）：

| 类别 | 指令 |
|---|---|
| 栈 `␠` | `␠<n>` push；`␊␠` dup；`␊␉` swap；`␊␊` pop；`␉␠<n>` copy；`␉␊<n>` slide |
| 算术 `␉␠` | `␠␠` 加；`␠␉` 减；`␠␊` 乘；`␉␠` 整除；`␉␉` 取模 |
| 堆 `␉␉` | `␠` store；`␉` retrieve |
| 流 `␊` | `␠␠<l>` mark；`␠␉<l>` call；`␠␊<l>` jmp；`␉␠<l>` jz；`␉␉<l>` jn；`␉␊` ret；`␊␊` end |
| IO `␉␊` | `␠␠` 输出字符；`␠␉` 输出数；`␉␠` 读字符；`␉␉` 读数 |

数字编码：符号位（`␠` 正 / `␉` 负）+ 二进制（`␠`=0、`␉`=1）+ `␊` 终止；标签同理但无符号。**IO 语义与 BF 不同：输入不压栈，而是写入 `pop()` 得到的堆地址**，这是自写解释器最易错处。

文本类元语言靠关键字识别：Rockstar 用 `Whisper`/`Say`/`Put`/`Into`（数字取词长）；Shakespeare 有角色名 + `Speak your mind`（栈是"角色"）；Chef 是 `Ingredients`/`Method`/`Serves`；LOLCODE 是 `HAI`/`VISIBLE`/`KTHXBYE`。这类题先抽字符串常量常直接出 flag。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 语言语义层（BF/Malbolge/Piet 的语义有没有正式标准，实现分歧算不算「规范」）｜L2 解释器实现层（npiet、cfunge、JSFuck 在 Node 上的具体版本行为）｜L3 工具/环境层（GCC、Python、Node 的默认值变化让老解释器装不上）｜L4 题型层（纯 esolang 题是否还在出、是否被多层编码取代）；esolang 没有标准化组织，L1 这一层天生比别的主题弱。
- **L1｜Brainfuck 语义**：条件可用。Brainfuck 没有正式标准，8 bit 回绕、EOF 返回 0、指针左越界这三大分歧从未统一，同一份 `.bf` 在不同解释器上输出不同；本文「位宽、EOF、越界、阻塞」四项确认清单仍是唯一可靠办法，别信任何自称「标准实现」的解释器。
- **L1｜Malbolge 自修改语义**：仍然成立。59049 格三进制、指令执行后就地再加密、启动要求 `(0 + mem[0]) % 94 == 4`，这些是 1998 年定死的机器语义，不随实现变化；但「只给输出反推程序」在计算上不可行，这类题只在 2010 年代出现过，今天按仅历史题处理。
- **L1｜Piet 色块命令表**：仍然成立。色相环乘明度环推导指令、黑块为墙、白块为滑道的规则在官方规范里稳定；真正会翻车的是「一个 codel 等于几个像素」，题面把图放大过就会让 `push` 的数值整体偏移，先确认 1 codel 等于 1 像素再跑。
- **L2｜JSFuck 与 `Function` 构造器**：仍然成立。ES2023、ES2024 都没有移除 `Function`，Node 22（2024-04）下 `node file.js` 仍可直接执行，本文 `[]["filter"]["constructor"]` 取构造器的写法有效；会失效的是浏览器侧 CSP 禁 `unsafe-eval`，那时只能断网离线跑。
- **L2｜`cfunge` 与 `npiet` 一类 C 解释器**：窗口收窄。两者都是 2000 年代的单文件 C 程序，GCC 14（2024-05）把隐式函数声明从警告升级为默认错误，直接 `make` 会中断；要么补 `-std=gnu89 -Wno-implicit-function-declaration`，要么改用发行版二进制或按命令表自己重写。
- **L2｜Whitespace 解释器**：仅历史题。官方 `wspace`（Haskell）多年未更新，新版 GHC 编译要先改 `Data.Map` 与 `System.IO` 的导入；实际做题更常直接按 20/09/0a 三字节手写 tokenizer，本文的指令表比解释器本身更值钱。
- **L3｜Python 3.12 移除 `distutils`**：已失效。2023-10 起依赖 `setup.py` 加 `distutils` 的老 esolang 包在 `pip install` 阶段直接失败，`ModuleNotFoundError: No module named 'distutils'` 是最常见的报错；改从源码目录 `python3 xxx.py` 跑，别在装包上耗时间。
- **L3｜Node 与 Python 的版本基线**：仍然成立。本文写的 Node 20 与 Python 3.12 在 2026 年仍是可用基线，JSFuck 与自写 BF 解释器都不依赖新特性；升到 Node 22、24 或 Python 3.13、3.14 也不会破坏这些脚本，可以放心跟版本。
- **L4｜题型重心**：仍然成立。2023 年后纯 esolang 题从「给一段 BF 让你跑」转成「符号替换加多层编码嵌套」，第一步永远是本文的字符集定位（uniq 字节 3 种指向 Whitespace，8 种指向 BF 族）；纯 Malbolge 反推题基本绝迹。
- **验证**：先跑 `python3 -c "import collections;d=open('chall','rb').read();print(len(set(d)),collections.Counter(d).most_common(3))"` 定字符集，再用 `gcc --version` 与 `node --version` 确认两条执行链可用；最后拿一份已知输出的 Hello World BF 程序跑通当前解释器，能复现 8 bit 回绕才说明语义对齐。

## 攻击链与解题流程

### Step 1 字符集定位

```bash
python3 - <<'PY'
import sys, collections
d = open(sys.argv[1], "rb").read()
print("bytes", len(d), "uniq", len(set(d)), collections.Counter(d).most_common(12))
PY
```

前提：文件可读、大小合理。失败分支：是图片时先 `file` 判类型，转 PNG 后按色块分析。

### Step 2 选解释器并保守运行

```bash
npiet prog.png            # Piet
node a.js                 # JSFuck（先改输出语句）
cfunge prog.bf            # Befunge-93/98
```

失败分支：报"未知字符"多为方言差异，换 `-93`/`-98` 或 fingerprint 选项。

### Step 3 无输出时看状态

Befunge 用 cfunge trace；Piet 用 `npiet -t prog.png`；BF 自加 `--trace` 打印指针与单元。先确认程序是否在读 stdin（很多题要喂特定输入）。

### Step 4 手写最小解释器

按"寄存器 + 内存 + 指令分发"三段写，先让 Hello World 样例跑通再换真题；模板见工具节。

### Step 5 拿输出、判层并交叉验证

输出可能是 flag，也可能是下一层载荷；判定方法是对输出重跑 Step 1 的字符集统计。最后用第二个独立解释器复跑一次——不一致时差异必在"位宽 / EOF / 白块滑道 / 栈上溢"四点之一。

## 常见变体与绕过

- **符号替换**：假设 `[`/`]` 是出现次数最接近且能配平的两个符号，其余按语义频率猜。
- **JSFuck 被截断**：缺 `)` 时按括号计数补齐，或只取字符串常量。
- **Piet 缩放**：图放大 N 倍时 codel 数是 N²，先用 `PIL` 统计相邻像素差找出 codel 边长再降采样。
- **Piet 白块歧义**：各解释器对"滑入黑块"处理不同（规范作者也承认），换 npiet 版本比对。
- **Whitespace 被 trim**：末尾空格被编辑器删除会截断程序，先查文件尾字节。
- **多层嵌套**：外层 base64 → 中层 Ook! → 内层 BF 是最常见三连。
- **`><>`（fish）**：也是二维语言，`><` 表方向、`"` 字符串、`o` 输出，别与 Befunge 混。
- **反调试**：程序比较自身长度/输入长度再决定输出，需 patch 掉比较而非喂对输入。

## 工具与脚本模板

```python
# 1. 最小 Brainfuck 解释器（8bit 回绕，EOF 返回 0）
import sys
def bf(src, inp=b""):
    code = [c for c in src if c in "><+-.,[]"]
    mem, ptr, ip, out, pos = [0] * 30000, 0, 0, [], 0
    jump, st = {}, []
    for i, c in enumerate(code):
        if c == "[": st.append(i)
        elif c == "]":
            j = st.pop(); jump[i], jump[j] = j, i
    while ip < len(code):
        c = code[ip]
        if c == ">": ptr += 1
        elif c == "<": ptr -= 1
        elif c == "+": mem[ptr] = (mem[ptr] + 1) & 0xFF
        elif c == "-": mem[ptr] = (mem[ptr] - 1) & 0xFF
        elif c == ".": out.append(chr(mem[ptr]))
        elif c == ",":
            mem[ptr] = inp[pos] if pos < len(inp) else 0; pos += 1
        elif c == "[": ip = jump[ip] if mem[ptr] == 0 else ip
        elif c == "]": ip = jump[ip] if mem[ptr] != 0 else ip
        ip += 1
    return "".join(out)
print(bf(open(sys.argv[1], encoding="utf-8", errors="ignore").read()))
```

```python
# 2. Ook! -> Brainfuck（按 esolangs 映射表）
import re, sys
M = {("Ook.","Ook?"):">", ("Ook?","Ook."):"<", ("Ook.","Ook."):"+",
     ("Ook!","Ook!"):"-", ("Ook!","Ook."):".", ("Ook.","Ook!"):",",
     ("Ook!","Ook?"):"[", ("Ook?","Ook!"):"]"}
t = re.findall(r"Ook[.?!]", open(sys.argv[1]).read())
print("".join(M.get((t[i], t[i+1]), "") for i in range(0, len(t)-1, 2)))
```

```bash
# 3. 其它语言的运行方式
npiet -t prog.png                      # Piet，带 trace
cfunge -93 prog.bf                     # Befunge-93
node -e 'const s=require("fs").readFileSync("a.js","utf8");console.log(eval(s))'
```

## 易错点与验证

| 易错点 | 后果 | 如何确认假设 |
|---|---|---|
| BF 单元按 32 bit | 输出多出字符 | 打印寄存器最大值，看是否 >255 |
| EOF 返回 -1 而非 0 | `,` 循环多跑一轮 | 用空输入对照官方样例 |
| Piet 图被放大 | push 值全错 | 数相邻色块边长，确认 codel 网格 |
| Piet 白块滑道方向 | 少执行/多执行指令 | 换 npiet 版本复跑比对 |
| Befunge 环面按 80×25 | 长行被截断 | 用最大行长重新定 W/H |
| Befunge `p` 越界 | 静默失败 | 加边界断言，看 `(x,y)` 范围 |
| Whitespace 输入压栈 | 行为全错 | 对照 esolangs 表，确认写堆 |

验证准则：先在自己解释器上跑通 Hello World 样例，再跑题目程序。

## 进阶方向

- Piet → 中间表示的反编译器（用连通块标注 DP/CC 轨迹）。
- Befunge-98 fingerprint 语义还原。
- Malbolge Unshackled 与 normal form 生成器。
- 元语言（Rockstar/Shakespeare）AST 自动还原。

## 参考来源

- [Brainfuck - Esolang](https://esolangs.org/wiki/Brainfuck) — 访问于 2026-11-29
- [Ook! - Esolang](https://esolangs.org/wiki/Ook!) — 访问于 2026-11-29
- [Whitespace - Esolang](https://esolangs.org/wiki/Whitespace) — 访问于 2026-11-29
- [Malbolge - Esolang](https://esolangs.org/wiki/Malbolge) — 访问于 2026-11-29
- [Befunge-93 Documentation](https://raw.githubusercontent.com/catseye/Befunge-93/master/doc/Befunge-93.markdown) — 访问于 2026-11-29
- [JSFuck](https://github.com/aemkei/jsfuck) — 访问于 2026-11-29
- [DM's Esoteric Programming Languages - Piet](https://www.dangermouse.net/esoteric/piet.html) — 访问于 2026-11-29
- [npiet - interpreter for Piet](https://www.bertnase.de/npiet/) — 访问于 2026-11-29
