---
title: "CTF Reverse - LÖVE2D 游戏：.love 包、LuaJIT 字节码与 fused 可执行"
categories: ["reverse"]
topics:
  - ".love 包（zip）结构与 fused 模式的载荷定位"
  - "LuaJIT BC 反编译与 .luac 版本差异"
  - "conf.lua/main.lua 的加载链与 require 顺序"
  - "资源、存档与网络回调里的校验点"
signals:
  - "发行目录出现 .love 文件，或 exe 尾部含 PK 头（fused 模式把 zip 追加在可执行末尾）"
  - "strings 里出现 love.filesystem、love.window、conf.lua 或 LÖVE 的 11.x 版本字符串"
  - "资源里出现以 0x1B 4C 4A 开头的字节码（LuaJIT），或 .luac 头 0x1B 4C 75 61"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - LÖVE2D 游戏：.love 包、LuaJIT 字节码与 fused 可执行

> **适用版本**：LÖVE 11.0–11.5（LuaJIT 2.1，x64 默认 FR2）、0.10.x 及更早（LuaJIT 2.0 或 Lua 5.1）、fused 发行版与 Android/Web 构建
> **最后更新**：2026-12-13
> **覆盖**：.love 的 zip 结构与入口约定、fused 可执行的尾部载荷定位、love.boot 加载链与 require 路径、LuaJIT 与标准 Lua 字节码头、校验点的静动态定位、改包重打包与存档分析
> **参考**：LÖVE wiki 的 conf 与 love.filesystem 条目、Lua 5.1 Reference Manual、LuaJIT 字节码格式与 BC 指令文档、luajit-decompiler、unluac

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

判读先给三句：包里有没有 Lua 源码，决定反编译还是直接读；发行物是不是 fused，决定先切载荷还是直接解 zip；校验发生在文件系统层还是图形/事件层，决定静态读还是动态 hook。

LÖVE 题九成逃不出「zip 套脚本 + 一个比较」的模型，先把它当资源包看，再把它当程序看，两条线交叉验证最快。

- 看到发行目录只有 `game.exe` + `love.dll` + `SDL2.dll`，说明是官方 fused 发行包，zip 在 exe 尾部，下一步用 `7z l` 或 `binwalk` 定位 PK 头。
- 看到孤零零的 `.love` 文件，说明是纯 zip 包，下一步 `7z l` 看是否只剩 `main.lua` 的字节码版。
- 看到 `main.lua` 是明文但只有几行 `require`，说明核心逻辑在子模块或字节码里，下一步顺着 require 图找。
- 看到 `\x1bLJ` / `\x1bLua` 却找不到任何 `.lua`，说明作者用 `love.filesystem.load` 从字节串加载，下一步在常量表里找加载点。
- 看到 `love.filesystem.read` 紧接常量比较，说明 flag 校验在文件读取之后，下一步断在该调用返回处。
- 看到 `enet` / `socket` 回调，说明校验可能在服务端，下一步先抓包，别急着啃脚本。

| 观察 | 结论 | 下一步 |
| --- | --- | --- |
| `PK\x03\x04` 在偏移 0 | 纯 .love 包 | `7z l` / `unzip -l` |
| `PK\x03\x04` 在靠尾部 | fused exe | 按 PK 偏移切出 zip |
| 存在 `conf.lua` | 作者改过窗口或模块开关 | 读 `t.modules`，可能关了 audio/physics |
| 只有 `main.lua` 且开头 `1B 4C 4A` | 入口已编译成 LuaJIT BC | 转反汇编路线 |
| 字符串含 `love 11.4` | 版本锁定 | 装同版本 luajit 做反汇编 |
| 包内文件高熵、非 deflate | 资源被二次加密 | 静态找 key，别硬解 |

五分钟例行检查：

```
file game.love game.exe
7z l game.love 2>/dev/null | head -20
strings -n 6 game.exe | grep -E "love[ .]1[01]\.|love\.(filesystem|data|event)" | head
xxd -l 16 game.love
```

## 核心知识点

### 1. .love 容器：zip、入口与 fused 载荷

1. `.love` 就是标准 zip，起始 4 字节 `50 4B 03 04`（`PK\x03\x04`），中央目录在文件尾，所以 `file` 有时只报 "Zip archive data"。
2. 入口约定：根目录必须有 `main.lua`；作者编译后文件仍叫 `main.lua`，内容却是字节码，别被扩展名骗了，先 `xxd` 看头。
3. `conf.lua` 可选，却是唯一能在模块初始化前改行为的点（窗口、console、modules、identity），flag 与反调试常藏这里。
4. zip 允许 store（不压缩），作者图省事直接 store 时 `strings` 就能读到源码与常量，先试这一步再谈反编译。
5. fused 模式：官方 `love.exe` 与游戏 zip 拼接成一个 exe，运行时 `love.filesystem.isFused()` 为真，`getSource()` 返回 exe 自身路径。
6. 实现上 zip 被**追加**在 PE 末尾，`love.dll` 把整个 exe 当 zip 打开；zip 的偏移都相对包起点，前缀的 PE 头只是被当垃圾跳过。
7. 因此 `7z l game.exe`、`unzip -l game.exe` 往往直接可用；不行再用 `binwalk game.exe`，或在尾部搜 `PK\x03\x04` 手工切。
8. 一个 exe 里可能有多个 PK：调试信息、内嵌资源包、真正的游戏包，从后往前找最稳（中央目录指向那个才是真包）。
9. 快速判断 fused：目录里有 `love.dll`，且 `strings game.exe | grep -c 'love.filesystem'` 不为 0。
10. 纯 `.love` 常配 `run.bat` 写着「用 love 运行」，别信这层包装，先解包看结构。
11. 包内可能还有第二层 zip（如 `assets/pack.zip`），脚本里用 `love.filesystem.mount` 挂载；解包后按 magic 再扫一遍。
12. 有的题把 `.love` 塞进 PNG/MP3 尾部，`binwalk`、`foremost` 能切，思路与 fused 同属「尾部追加」。
13. 入口若是 `init.lua` 而非 `main.lua`，多半不是标准 LÖVE 工程，先确认框架再往下走。
14. 入口被改名（如打成 `game.lua`）时无法被自动加载，这类题一般额外带了启动脚本或自定义 loader，别按标准发行包推断。
15. zip 的注释字段（EOCD 之后的 comment）常被作者塞提示或密钥，`unzip -z game.love` 能直接看。
16. 判断整体加密：`PK` 头正常但 `unzip -l` 报 "invalid compressed data"，说明内容被 XOR 过一遍，先找脚本里的解密入口。

### 2. 加载链：love.boot → conf.lua → main.lua

1. 启动顺序固定：`love.boot`（boot.lua 内）先解析命令行与 source 路径，再初始化 `love.filesystem` 等基础模块。
2. 第二站 `conf.lua`：存在则 `love.filesystem.load("conf.lua")` 后调用 `love.conf(t)`，`t` 是默认表（`t.window`、`t.modules`、`t.identity`、`t.console`）。
3. `t.modules` 关掉的模块不会初始化，逆向时调不通 `love.audio`/`love.physics`，先回头看这里是不是 false。
4. `t.identity` 决定存档目录名，很多题把「解密 key 写进存档」当第二段 flag，靠它定位。
5. 第三站 `main.lua`：`love.filesystem.load("main.lua")` 得到 chunk 并 `pcall` 执行，此时**顶层语句**就跑完了，包括作者写的反调试。
6. 第四站是回调循环：`love.run` 依次调 `love.load`、每帧 `love.update(dt)` 与 `love.draw()`、以及 `love.keypressed` 等事件。
7. 关键差异：顶层代码先于 `love.load` 执行，校验写在顶层还是回调里，决定 hook 的最佳时机。
8. `require` 的搜索路径由 `love.filesystem.setRequirePath` 决定，默认 `?.lua;?/init.lua`，相对 source 根而非当前工作目录。
9. `require` 走 LÖVE 自己的 loader：先查挂载的 zip/目录，再查 save 目录，所以「flag 在存档里」的题可以直接 require 出来。
10. 作者常写 `package.path = "src/?.lua;" .. package.path`，这只影响标准 Lua loader，LÖVE loader 仍按 requirePath 走，两套路径都要看。
11. `love.filesystem.mount("extra.zip", "")` 把第二个包挂到虚拟根，包里的 `main.lua` 不会自动跑，但 require 能拿到，解包别漏。
12. 加载失败可以不报错：`pcall(require, "x")` 的返回值被丢弃是常见藏逻辑手法，搜 `pcall` 往往能找到隐藏模块。
13. 模块初始化顺序影响全局状态（`love.graphics` 未就绪就调用会崩），动态调试先跑到 `love.load` 再下断。
14. `love.filesystem.getInfo("main.lua")` 是判断入口是否存在的标准调用，也是补丁常用锚点。
15. 11.x 里没有 `loadfile`（沙箱禁用），看到脚本调 `loadfile` 报错，说明它并非原生跑在 LÖVE 里。
16. 热重载框架（如 lurker）会改写 require 触发链，遇到「改脚本立即生效」的工程，先确认它挂在哪个回调上。
17. `love.handlers` 里的回调名就是分发表，`love.handlers.quit = function() ... end` 这种改写常在作者自定义退出逻辑里出现。

### 3. LuaJIT 字节码：头、flags 与反编译

1. 头 3 字节 `1B 4C 4A`（`\x1bLJ`），第 4 字节是版本：`0x01` 对应 LuaJIT 2.0，`0x02` 对应 2.1（不少资料把两者都写成 0x02，实测要用 flags 复核）。
2. 第 5 字节 flags：`0x01` 大端、`0x02` `BCDUMP_F_STRIP`（去掉调试信息）、`0x04` 带 FFI、`0x08` `BCDUMP_F_FR2`（2.1 的 x64 双槽帧）。
3. flags 是判断「能不能反编译」的第一依据：带 STRIP 就没有行号与局部变量名，带 FR2 则老版 ljd 直接放弃。
4. 头之后是 uleb128 长度的 chunk，再是 proto 树；每个 proto 含指令数组、常量表（`KNUM` 数字 / `KGC` GC 对象 / `KCDATA`）、upvalue 描述与可选的调试段。
5. 常量表里字符串与数字分开存，flag 常被拆成多段散在不同 proto 的 `KGC` 里，`strings` 只能看到碎片。
6. 指令是 32 位小端，低 8 位 opcode，其余按 ABC 或 AD 布局；2.0 与 2.1 的 opcode 编号有增删（`ISTC`/`ISFC` 拆分、`TSETR`、`FUNCF`/`IFUNC` 变体），跨版本硬套会读错操作数。
7. upvalue 描述里的 local/immutable 位决定闭包捕获方式，反编译后变量值对不上，先核对这里。
8. `luajit -bl file` 直接出带行号的 listing（未 strip 时），`luajit -b -s` 生成 stripped、`-b -g` 保留调试，构造对照样本很好用。
9. `luajit -bl` 的版本必须与被反汇编文件同代，用 2.1 读 2.0 的 BC 会报 "bad bytecode"。
10. 反编译器：ljd 只覆盖 2.0；2.1（尤其 FR2）用 luajit-decompiler-v2 一类分支，失败时退回读 listing 手写伪代码。
11. 定位字节码：`grep -abo $'\x1bLJ' game.exe`，一个文件多个命中说明有 `string.dump` 后内嵌的块。
12. 最短路径：先读头部 8 字节确认版本与 flags，再用对应 luajit 反汇编一段，确认它不是加密后的伪 BC。

```
xxd -l 8 main.lua
python3 -c "
d=open('main.lua','rb').read(); assert d[:3]==b'\x1bLJ'
print('ver', d[3], 'flags', hex(d[4]))
print('strip', bool(d[4]&2), 'fr2', bool(d[4]&8))
"
```

### 4. 标准 Lua 字节码：版本与反编译

1. 头 4 字节 `1B 4C 75 61`（`\x1bLua`），第 5 字节是版本：`0x51`(5.1)、`0x52`(5.2)、`0x53`(5.3)、`0x54`(5.4)。
2. 第 6 字节是 format（官方为 0），随后是 `LUAC_TAIL` 校验字节 `19 93 0D 0A 1A 0A`，再是 int/size_t/Instruction/number 宽度与整型标志。
3. 宽度字段决定后续全部解析：32 位与 64 位 luac 混用会读出乱码，先 `xxd -l 32` 对齐。
4. `luac -l -l` 输出常量表、局部变量、upvalue 与行号；单 `-l` 只有指令与常量，反编译前先看常量里有没有 flag 片段。
5. `string.dump(f)` 出的块没有源码，但常量字符串原样保留，`strings` 常能直接捞到半截 flag。
6. LÖVE 11.x 默认 LuaJIT，标准字节码多半来自：0.8 及更早的工程、题目自己塞的脚本、或作者显式换过运行时。
7. 工具按版本选：5.1 用 unluac 与 luadec，5.2/5.3 用 luadec 对应分支，5.4 用较新的 unluac 分支。
8. 反编译失败最常见的原因是常量表里有 NaN、负零等特殊值，工具处理 `lua_Number` 宽度出错。
9. 指令 32 位，5.1 是 6 位 opcode + A/B/C（8/9/9）；5.3 改成 7 位 opcode + A/B/C，同一份 listing 不能跨版本套。
10. listing 里 `GETGLOBAL`/`GETTABUP` 后面跟的常量索引就是 API 名，顺着能看到 `love.filesystem.read` 的调用点。
11. 目标声称 5.1 但反编译出 `goto`，说明其实是 5.2+ 的字节码被改了版本字节，按 5.2 重来。
12. 静态读不完就动态：用同版本 lua `loadstring(bytes)` 加载，再 `debug.sethook` 单步，比纯反编译快。
13. 版本字节被抹掉时，看尾部 `LUAC_TAIL` 是否还在、以及常量表首项是否为字符串，能反推版本。
14. 常量表里出现成片的 `love.` 前缀字符串，基本可确认是 LÖVE 脚本，按第 3 节走 LuaJIT 路线。
15. `luac -l -l` 的输出格式随版本变化（5.4 多出 K 列与 Upvalues 段），格式差异本身就能反推编译版本。

### 5. 校验点定位：读 → 算 → 分支

1. 先找「读」：`love.filesystem.read(path)`、`love.filesystem.load(path)`，返回值后面紧跟比较就是校验点。
2. 再找「算」：`love.data.hash("md5"|"sha1"|"sha256", s)`、`love.data.encode/decode`，以及手写 `string.byte` 逐位异或循环。
3. 胜负分支的锚点：`love.event.quit()`、`love.event.push("quit")`、`os.exit()`，以及改成「成功」文案的 `love.window.setTitle`。
4. 输出锚点：`love.graphics.print`/`printf` 前必有条件分支，`print` 在 console 里就是最直白的 flag 出口。
5. 输入侧：`love.textinput`/`love.keypressed` 收集字符后 `table.concat` 再比较，断在 `keypressed` 能直接看输入缓冲。
6. 动态 hook 优于静态猜：在 `conf.lua` 里覆盖 `print`、`love.filesystem.read`、`love.data.hash`，把入参与返回值写进文件。
7. hook 必须放在模块加载前（conf.lua 阶段），否则 `main.lua` 顶层已经执行完了。
8. 也可以用 `debug.sethook(f, "", 1)` 单步，配合 `debug.getlocal` 按行号 dump 局部变量，stripped 的 BC 也能拿到运行值。
9. 校验在 `love.update` 每帧里时，用计数器限流打印，避免刷屏掩盖关键那一帧。
10. 网络回调（`enet`、`socket`）里的校验通常在服务端，客户端只做展示，先抓包再决定要不要逆。
11. 多段校验常见「第一段查长度、第二段查前缀、第三段逐位异或」，hook 一次能看到全部入参，别一段段猜。
12. 若字符串是 `string.char` 拼出来的，静态看不见明文，hook `table.concat` 或直接在输出点断。

```
local real_read = love.filesystem.read
love.filesystem.read = function(p, ...)
  local d, e = real_read(p, ...)
  print("[read]", p, #(d or ""), e or "")
  return d, e
end
```

### 6. 动态运行、改包与存档

1. 先打印 `love.filesystem.isFused()`、`getSource()`、`getSourceBaseDirectory()`，确定自己改的是哪个文件。
2. 纯 `.love` 改包最简单：解包、改 `main.lua`、在包根执行 `zip -r ../new.love .`，注意别把外层目录带进去。
3. zip 内文件顺序无关紧要，但**必须**让 `main.lua` 在根（路径是 `main.lua`，不是 `src/main.lua`）。
4. fused 改包要处理 offset：local header 偏移相对包起点，替换内容改变长度后必须让工具重算中央目录。
5. 最稳的是让 7z 原地替换（`7z u game.exe main.lua`），或改完用 `zip -A game.exe` 修正偏移再跑。
6. 直接 `cat` 新 zip 拼到旧 exe 后面会得到两个中央目录，LÖVE 读最后一个，很容易读到旧包。
7. 运行方式：Windows 用 `love.exe <dir>` 或 `lovec.exe`（带 console）；Linux/macOS 直接 `love <dir>`，stdout 就在终端。
8. 没有 console 且 `conf.lua` 里 `t.console` 为 false 时，改成 true 重新打包，比猜快得多。
9. 存档目录：Windows `%APPDATA%\LOVE\<identity>`，Linux `~/.local/share/love/<identity>`，macOS `~/Library/Application Support/LOVE/<identity>`。
10. `identity` 默认取 `conf.lua` 的 `t.identity`，未设则用工程目录名（fused 时用 exe 名），换 exe 名会让旧存档「消失」。
11. 存档里常见进度、已解锁关卡、XOR 密钥甚至 flag 密文；`love.filesystem.setIdentity` 可改到别处，作者也用它做隔离。
12. 改 `t.identity` 是复现「全新存档」的最快手段，比重装干净。
13. PE 层通常不校验签名，追加或替换数据能直接跑；若作者读自身 hash 做自校验，就要 patch 比较点或让 hash 一致。
14. 自校验常见位置：`main.lua` 顶层读 `getSource()` 再算 hash（沙箱里没有 `io`，改用 `love.filesystem.read`）。
15. 包被二次加密时（`PK` 头后高熵），key 一般在同目录配置或存档里，静态找字符串比爆破快。
16. 改包前先备份原文件并记录 `sha256`，否则改坏后无法判断是「偏移算错」还是「脚本本身有错」。
17. 动态跑不动时最后手段是「桩替换」：把 `main.lua` 换成只 `print` 存档与资源列表的桩，先摸清运行环境再补逻辑。

## 攻击链与解题流程

### Step 1：判断发行形态并取出载荷
**目的**：确认是纯 .love 还是 fused exe，拿到可解压的 zip。
**命令**：`binwalk -eM game.exe 2>/dev/null; 7z l game.exe 2>/dev/null | head -5 || unzip -l game.exe | head -5`
**失败分支**：7z 报 "Cannot open as archive" → 尾部被截断或被作者加密，改从 PE 资源段与同级数据文件找；切出的 zip 解压 CRC 错 → 起点落在内部文件而非 local header，往后找下一个 PK。

### Step 2：解包并确认入口形态
**目的**：看清根目录的 main.lua/conf.lua 与 require 图。
**命令**：`unzip -o game.zip -d src && ls -la src && file src/main.lua && xxd -l 16 src/main.lua`
**失败分支**：main.lua 开头是 `1B 4C 4A` → 直接进 Step 3；根本没有 main.lua → 查 conf.lua 的 `t.modules` 与 `setRequirePath`，或包被二次加密，用 `strings` 找 `love.filesystem.load`。

### Step 3：反汇编或反编译入口脚本
**目的**：从字节码还原常量与校验逻辑。
**命令**：`luajit -bl src/main.lua > main.lst && head -60 main.lst`
**失败分支**：报 "bad bytecode" → luajit 与生成端的 2.0/2.1 不匹配，看头部第 4 字节换版本；listing 无行号 → 已 strip，只能读常量与调用序；ljd 放弃 → 换 2.1 分支或手写伪代码。

### Step 4：定位校验点并动态验证
**目的**：把「读入 → 计算 → 分支」这条链断下来。
**命令**：`love src/ 2>&1 | tee run.log`（Windows 用 `lovec.exe src`）
**失败分支**：无任何输出 → 改 `conf.lua` 的 `t.console=true` 重打包；要求键盘输入才继续 → 在 `love.keypressed` 里注入；缺资源崩溃 → 换成与目标同版本的 love 再跑。

### Step 5：改包拿到 flag
**目的**：让目标自己打印 flag，或绕过校验直接进成功分支。
**命令**：`cd src && zip -qr ../game2.love . && love ../game2.love`
**失败分支**：fused 改完不启动 → offset 未随前缀调整，用 `zip -A game.exe` 或 7z 原地替换；有自校验 → patch 比较点；游戏仍走失败分支 → hook 确认输入确实到了比较处，别改错文件。

## 常见变体与绕过

- **入口只剩 stripped 字节码**：作者用 `luajit -b -s` 编译，调试信息全无；判据是头部 flags 的 `0x02` 位，绕过方式是读常量表加动态 hook。
- **双层包**：`.love` 内再放一个 `.love` 或 zip 由 `love.filesystem.mount` 挂载；判据是解包后仍有 `PK` 头文件，直接再解一层。
- **资源二次加密**：作者用 `love.data.encrypt/decrypt` 或自写 XOR 处理 `assets/`；判据是文件高熵且脚本里有 `love.data.decrypt` 调用，key 通常硬编码在附近。
- **require 重定向到存档**：`setRequirePath` 把 save 目录放进搜索路径，flag 模块放在存档里；判据是源码里出现 `love.filesystem.getSaveDirectory`。
- **字符串混淆**：`string.char` 逐字节拼接、`loadstring` 动态执行；判据是常量表里只有单字符，绕过方式是 hook `load`/`loadstring`。
- **fused + 自校验**：`main.lua` 顶层读 `getSource()` 算 hash 与常量比；判据是出现 `love.filesystem.read` 读自身路径，绕过是 patch 比较或同步改常量。
- **服务端校验**：`enet`/`socket` 把输入发给远端；判据是脚本里没有本地比较，先抓包看响应。
- **Web/Android 构建**：Web 版是 love.js 的 data 包，Android 版 `.love` 在 assets 里；判据是出现 `game.data` 或 `assets/`，直接解包再走同样流程。

## 工具与脚本模板

    - `7z l game.love`：列 zip 内容，容忍 exe 前缀垃圾；`7z x` 解包比 unzip 宽容。
    - `binwalk -eM game.exe`：按签名切分，PK 头在尾部时自动导出 zip，`-M` 顺带递归。
    - `xxd -l 16 main.lua`：判断 `1B 4C 4A` / `1B 4C 75 61` / 明文三种形态。
    - `luajit -bl main.lua`：反汇编；`-b -s` 生成 stripped、`-b -g` 保留调试，用来造对照样本。
    - `ljd main.lua`：LuaJIT 2.0 反编译；2.1 与 FR2 用 luajit-decompiler-v2 分支。
    - `unluac main.luac`：标准 Lua 5.1 反编译；5.2/5.3 换 luadec。
    - `love src/` 与 `lovec.exe src`：带控制台启动，Windows 上 `lovec` 才有 stdout。
    - `zip -qr game2.love .`：在 src 根打包，别把外层目录带进去。
    - `zip -A game.exe`：修正 fused 包替换文件后的中央目录偏移。
    - `strings -n 6 game.exe | grep -E "love\.(filesystem|data|event|window)"`：快速定位 API 与版本。
    - `love.filesystem.getSaveDirectory()`：在 console 里打印存档目录，比重猜路径快。
    - `python3 -c` 加 `struct` 手写解析：包结构被魔改（自定义头、加密文件表）时，工具全线失效，只能自己读。

```
# fused 改包：切出 zip → 改 → 用 7z 原地替换（不要手工 cat 拼接）
dd if=game.exe bs=1 skip=$(python3 -c "d=open('game.exe','rb').read();print(d.rfind(b'PK\x03\x04'))") of=pkg.zip
mkdir -p src && unzip -o pkg.zip -d src
# 改完 src/main.lua 后：
cd src && zip -qr ../pkg2.zip . && cd ..
7z u game.exe pkg2.zip >/dev/null   # 或 zip -A game.exe
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `7z l game.exe` 报不是压缩包 | 尾部被截断，或用了非标准 central directory | 用 `binwalk` 找最后一个 PK，或按 `PK\x03\x04` 手工切 |
| 解出的 main.lua 显示乱码 | 是 LuaJIT BC 却被当文本打开 | `xxd -l 8` 看头，`1B 4C 4A` 走反汇编 |
| `luajit -bl` 报 bad bytecode | luajit 与生成端 2.0/2.1 不匹配 | 看头部第 4 字节换版本，或装同版本 luajit |
| 反编译出的变量名全无 | 编译时 `BCDUMP_F_STRIP` 去掉了调试信息 | 只能按常量与调用序推断，用 hook 补运行值 |
| 重打包后游戏起不来 | zip 多了一层目录，或 fused offset 未修正 | 在 src 根打包；`zip -A` 修偏移 |
| 找不到存档目录 | identity 取自 conf.lua 或 exe 名 | console 里打印 `getSaveDirectory()` 确认 |

- 验证：`unzip -l` 与 `7z l` 结果一致，且 `main.lua` 在根（列表里没有前缀目录）。
- 验证：`luajit -bl main.lua | head` 有指令输出而非报错，说明版本匹配。
- 验证：改包后能跑过第一帧（日志里有 `love.load`），再确认补丁确实生效。
- 验证：hook 到的 `love.filesystem.read` 返回值与静态常量一致，说明走对了分支。
- 验证：存档目录里出现新文件且 mtime 与本次运行吻合，确认 identity 判断正确。

## 进阶方向

- 写一个「识别 → 切载荷 → 解包 → 探测 BC 版本 → 反编译」的一键脚本，覆盖 fused 与纯 .love 两种形态。
- 补全 LuaJIT 2.1 FR2 下的 upvalue 与调用帧布局，给不支持的 opcode 写手工还原规则。
- 对 stripped BC 做常量图重建：从 `KGC`/`KNUM` 恢复被拆分的字符串，自动拼回 flag。
- 追 love 源码里 fused 的读取路径（filesystem/physfs 层），弄清「exe 自身当 zip」的边界条件与失败表现。
- 做 Lua 层全 API hook（`love.*` 与 `string.*`），生成调用轨迹，用于自动定位校验点。
- 处理 love.js 的 data 包与 Android assets 里的 .love，补全跨平台定位流程。
- 针对 `string.char` 拼接与 `loadstring` 多级字节码做自动反混淆。
- 研究 `love.filesystem.setIdentity`/`mount` 组合出的沙箱逃逸类题目，验证存档读写边界。

## 参考来源

1. LÖVE wiki：conf.lua 与 love.filesystem 条目（isFused、getSaveDirectory、setRequirePath 的语义）
2. Lua 5.1 Reference Manual（string.dump、load、package.path 与 upvalue 语义）
3. LuaJIT 文档：字节码格式（lj_bcdump.h 的头部与 flags）与 BC 指令集说明
4. luajit-decompiler（ljd）及其 LuaJIT 2.1 分支源码
5. unluac 与 luadec：标准 Lua 5.1–5.4 反编译器
6. LÖVE 源码 boot.lua 与 src/modules/filesystem（fused 加载与 zip 只读层实现）
