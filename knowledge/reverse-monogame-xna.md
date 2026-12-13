---
title: "CTF Reverse - MonoGame/XNA 游戏：Content 管线、xnb 资源与托管游戏逻辑"
categories: ["reverse"]
topics:
  - "XNB 容器格式与 Content Pipeline 压缩/加密"
  - "MonoGame 与 XNA 的程序集差异与 IL 还原"
  - "ContentManager 加载链与资源名映射"
  - "托管层校验与 .NET 混淆的常见处理"
signals:
  - "目录里有 Content/ 与 .xnb 文件，头 4 字节为 XNBw/XNBx/XNBm，第 5 字节是平台标识 w/x/m"
  - "程序集引用 Microsoft.Xna.Framework 或 MonoGame.Framework，入口类继承 Game 且含 LoadContent/Draw"
  - "PE 的 CLR 头存在、类型里出现 Microsoft.Xna.Framework.Content.ContentManager"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - MonoGame/XNA 游戏：Content 管线、xnb 资源与托管游戏逻辑

> **适用版本**：XNA Game Studio 3.1 与 4.0、MonoGame 3.7–3.8、.NET Framework 4.x 与 .NET 6+、MGCB 3.8.x
> **最后更新**：2026-12-10
> **覆盖**：XNB 头与平台/版本字段、LZX 与 LZ4 压缩、ContentManager 加载链、Texture2D/SpriteFont/Song/Effect 载荷、托管层校验还原、改包与重打包验证
> **参考**：XNB 格式社区逆向说明、MonoGame 内容管线文档、XNA Game Studio 4.0 Content Pipeline 文档、ECMA-335 元数据与 IL 规范、BCn/DXT 压缩格式说明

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

XNB 只是容器，真正决定解法的只有三件事：平台字节、压缩 flag、读取器表。先把这三样读出来，再谈资源与逻辑。

- 看到 `XNBw`/`XNBx`/`XNBm` 说明这是 XNA 或 MonoGame 编译出的资源包，下一步 `xxd -l 16` 记下第 5 字节版本与第 6 字节 flag，据此决定用 LZX 还是 LZ4 解压。
- 看到程序集引用 `Microsoft.Xna.Framework` 或 `MonoGame.Framework`、入口类继承 `Game` 且含 `LoadContent`/`Draw`，说明胜负判定在托管层，下一步反编译入口程序集，搜 `Load`、`Exit`、`String.Equals`。
- 看到 PE 有 CLR 头且类型里出现 `Microsoft.Xna.Framework.Content.ContentManager`，说明资源名由运行时拼路径，下一步把 `Content.RootDirectory` 与全部 `Load<T>("...")` 字面量列出来，和磁盘文件名对齐。

判读顺序决定省多少时间（越靠前越先做）：

1. 纯图片题：xnb 解开就是 flag 位图，`Draw` 里没有条件分支。
2. 逻辑题：`Update` 里有键盘/手柄输入与常量比较，xref 一路跟到 `Exit()`。
3. 混合题：先按 `LoadContent` 的资源名确认贴图，再回 IL 找校验，两条线并行。
4. 加固题：程序集有强名称或 native stub，先脱壳再反编译，改包放到最后一步。

一眼分类靠这几行对照：

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `XNBw` + flag `0x40` | MonoGame 编译的资源 | xnbcli 直接解 LZ4 |
| `XNBw` + flag `0x80` | XNA 4.0 资源 | 先 LZX 解压再解包 |
| `Game.exe` + `MonoGame.Framework.dll` | MonoGame 分发 | dnSpy 反编译 exe 本体 |
| `Game.dll` + `apphost` + `Content/` | .NET Core 版 MonoGame | `dotnet Game.dll` 起，再导工程 |
| 只有 xnb，没有托管程序集 | 逻辑在原生宿主或壳里 | 找 loader，核 CLR 头 |
| 读取器名带项目命名空间 | 自定义 processor | 从 IL 重实现读取顺序 |

## 核心知识点

### 1. XNB 容器头：魔数、平台、版本与读取器表

固定头只有 10 字节，之后才是变长结构：

| 偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0x00 | 3 | 魔数 `XNB`（`58 4E 42`） |
| 0x03 | 1 | 平台：`w`(0x77) Windows、`x`(0x78) Xbox 360、`m`(0x6D) Windows Phone |
| 0x04 | 1 | 版本：XNA 3.x 为 4，XNA 4.0 与 MonoGame 为 5 |
| 0x05 | 1 | flag：`0x80` 表示 LZX 压缩，`0x40` 表示 LZ4 压缩（MonoGame 新增） |
| 0x06 | 4 | 小端 `uint32`，文件总长度（含头） |

头之后依次是：7-bit encoded int 写的读取器数量、每项「7-bit 长度 + UTF-8 名称」、共享资源数、对象图。XNA 3.1 的读取器名是裸类型名，XNA 4.0 起改成程序集限定名：

```
Microsoft.Xna.Framework.Content.Texture2DReader, Microsoft.Xna.Framework.Graphics, Version=4.0.0.0, Culture=neutral, PublicKeyToken=842cf8be1de50553
```

对象图里每个对象先写 1 基的读取器索引（同样是 7-bit int），再写载荷。所以「解不开」多数不是加密，而是把 7-bit 长度当成了定长整数。

- 共享资源数紧跟在读取器表之后，只有多个对象互相引用时才是非零，别把它误当对象数量。
- 这种 7-bit int 与 .NET 的 `BinaryWriter.Write7BitEncodedInt` 一致：每字节只有低 7 位有效，最高位表示「还有下一字节」。

### 2. 压缩与「加密」：flag 位、LZ4/LZX 与自定义 processor

XNB 内建只有压缩，没有加密；看到「加密」二字先怀疑自定义 `ContentProcessor` 或外层壳。

- flag `0x80`：LZX（XNA 原生），块头是 2 字节的 hi/lo，需要 `libmspack` 系实现或 xnbcli。
- flag `0x40`：LZ4（MonoGame 3.5 起引入），xnbcli 与 `lz4` 工具都能直接处理。
- flag `0x00`：未压缩，载荷从读取器表后第一个字节开始，长度应等于文件总长减头。
- 两种压缩都不带完整性校验，改完 payload 只需重算 `uint32` 长度字段。
- 压缩标志只看第 6 字节，代码里对应 `flags & 0x80` 与 `flags & 0x40`，不要去看版本字节。
- 真正的「加密」在自定义 `ContentWriter.Write`：异或、AES、zlib 再套一层，读取器名通常已换成项目自己的 `XXXReader`，例如 `Game.CryptoReader`。
- 判据：解压后第一个 7-bit int 不在 `1..readerCount` 内，或字符串区出现成片非 UTF-8 噪声。
- 遇到自定义 reader 就回 IL：`ContentReader` 里 `ReadInt32`/`ReadBytes`/`ReadString` 的调用顺序就是重实现说明书。
- xnbcli 的 `decompress` 只认 LZ4/LZX，遇到自定义 writer 会直接报错，这不等于文件损坏。
- 部分商业游戏在 xnb 外再套一层（整目录打包、自研压缩），这类目标头都不是 `XNB`，先解外层。
- 判断是否被人重打包过：`uint32` 长度字段与实际字节数不等，或 flag 位与真实压缩算法不匹配。
- 解压失败时先确认是不是把 `0x40` 当成未压缩处理：置了位却按裸数据读，偏移从第一个字节就错。
- 用 `mgcb` 重建资源时它会自己算 flag 与长度，手工改包就必须做同样的事，不能只改字节。

### 3. 托管层：Game 生命周期与 ContentManager 加载链

MonoGame 与 XNA 的逻辑入口都是 `Microsoft.Xna.Framework.Game`，CTF 里的校验基本落在重写的生命周期方法上。

- `Initialize()`：窗口、输入设备、初始状态；常量与密钥常在这里初始化。
- `LoadContent()`：`ContentManager.Load<T>("path")` 的唯一集中调用点，字符串字面量就是线索。
- `Update(GameTime)`：每帧读 `Keyboard.GetState()` / `GamePad.GetState()`，胜负判定与 `Exit()` 通常在这里。
- `Draw(GameTime)`：把状态映射成画面；flag 可能只是一张提前画好的贴图，不经过任何比较。
- 路径拼接：`ContentManager.RootDirectory`（默认 `"Content"`）+ 传入名字 + `.xnb`；传入时自己带 `.xnb` 会变成 `a.xnb.xnb`。
- 资源名大小写跟随拼出的实际文件名，Windows 无所谓，Linux/Proton 下区分大小写。
- 分发布局：XNA 是 `Game.exe` + `Microsoft.Xna.Framework*.dll`；MonoGame 是 `Game.exe` + `MonoGame.Framework.dll`，Windows 版还带 `SDL2.dll`、`openal32.dll`。
- .NET Core 版 MonoGame 是 `apphost` + `Game.dll` + `Content/`，用 `dotnet Game.dll` 就能起。
- MonoGame 用 MGCB 替代 XNA 的 Content Pipeline，工程文件是 `.mgcb`；目录里出现它说明源码级重编译可行。
- `ContentManager.Unload()` 之后再 `Load` 会重新走磁盘；断点打在这里能看出资源是否被二次加载。
- `Load<T>` 的 `T` 必须能被已注册读取器产出，`Texture2D` 与 `SpriteFont` 走的是不同 reader，不要混着猜。
- 调试版带 `.pdb` 时 `LoadContent` 的行号能直接对上源码，发布版没符号就只能靠字符串与 xref。
- 校验也可能写在 `Game` 子类之外的工具类里，搜 `LoadContent` 的 xref 时别只盯着 `Game`。

### 4. 逻辑还原：从 IL 找回比较与胜负分支

dnSpy 打开入口程序集后，按「输入 → 变换 → 比较」三段走，不要从上往下通读。

- 用 `ilspycmd -p -o src Game.exe` 导出可编译工程，再 `grep` 比在反编译树里逐层点开快得多。
- 搜 `Load`、`GetState`、`Exit`、`Environment.Exit`、`String.Equals`、`SequenceEqual`、`SHA256`。
- 常量比较：`ldstr "flag{"` 后紧跟 `call String.op_Equality` 是最朴素的形式；换成哈希时比较的是 32 字节数组。
- 逐字符比较：IL 里是循环 + `ldelem`/`bne.un`，把循环展开就是逐位约束，可直接喂给 z3。
- 反调试：`Debugger.IsAttached`、`Stopwatch` 计时、`Assembly.GetEntryAssembly().Location` 路径判断，命中就 `Exit()`。
- 混淆：ConfuserEx 的常量加密让字符串在 IL 里全是 `byte[]` 解密调用；.NET Reactor 用 native stub + 方法体加密，先 `de4dot` 再读。
- IL 补丁：dnSpy 里改 `brtrue`/`brfalse`，或把方法体换成 `ldc.i4.1; ret`；保存时注意强名称（去签名或 `sn -Vr` 跳过校验）。
- 输入注入：读 `Keyboard.GetState()` 的目标，可以用外部连发按键或直接改状态机字段，绕开「必须按对序列」的设计。
- 先看 `Main`：`using (var g = new Game1()) g.Run();` 是标准结尾，确认入口没被换成别的类型。
- 字段初始化在 `.ctor`/`.cctor` 里，密钥数组常以 `RuntimeHelpers.InitializeArray` 出现，dnSpy 能展开成 `byte[]` 字面量。
- `switch` 按字符串分支会被编译成「哈希 + `String.op_Equality`」，哈希常量本身就是线索。
- 用 `gameTime.TotalGameTime` 做的反调试会让逐帧校验只在特定帧生效，动态跑容易漏判。
- 补丁后必须回读：`ldc.i4.0` 改成 `ldc.i4.1` 有时被后续 `brfalse` 吃掉，要连分支一起改。

### 5. 资源提取：Texture2D/SpriteFont/Song/Effect 的载荷布局

资源对象的载荷是「定长字段 + 变长块」，按读取器类型分开处理：

| 类型 | 载荷 | 关键字段 |
| --- | --- | --- |
| `Texture2D` | surfaceFormat + 各 mip 的字节数 | surfaceFormat、width、height、mipCount |
| `SpriteFont` | 纹理 + 字形表 | 字符区间、(x,y,w,h,kerning)、行距 |
| `Song` | 编码后的音频 | XNA 为 WMA/XMA，MonoGame 为 OGG/MP3 |
| `Effect` | 着色器字节码 | XNA 是 DX9 字节码，MonoGame 是 `MGFX` 魔数 |

- `surfaceFormat` 是小端 int32：`0` 为 BGRA8888，`4` 为 DXT1，`5` 为 DXT3，`6` 为 DXT5。
- BCn 按 4×4 块解：DXT1 每块 8 字节（2 个 RGB565 端点 + 32 位索引），DXT3/DXT5 每块 16 字节。
- 每个 mip 都是 `int32 长度` + 数据，`mipCount > 1` 时只解第一层就能看图。
- `.spritefont` 的 XML 不会进 xnb，真正进包的是纹理 + 字形表；想知道「图上的字形对应哪个字符」必须先拿表。
- `Effect` 的 `MGFX` 之后是版本与平台字段，版本对不上会直接抛异常；XNA 老包里的 Effect 没有 `MGFX`，可丢给反汇编器看 `vs_2_0`/`ps_3_0` 标记。
- flag 常被切成多张 tile，按文件名或 `LoadContent` 的加载顺序拼回去，别只解一张。
- 解出来是竖切片的图多半是图集（atlas），按 `width`/`height` 均分后再拼接。
- `Song` 的 xnb 有时只是外壳，音频本体同级单独放，解包时留意有没有 `.wma`/`.ogg` 落盘。

### 6. 改包与运行：分发布局、大小写与重打包

「改完能跑」比「解开」难，差一个字段就白屏。

- 替换 xnb 不需要重签：XNB 没有签名，XNA/MonoGame 也不校验；只有程序集强名称与 DRM 外层才需要处理。
- 重打包必须回写两处长度：头的 `uint32` 总长、每个对象的载荷长度或 7-bit 字符串长度。
- 压缩要保持一致：原包是 `0x80`/`0x40`，重打包后仍压缩并置回同一个 flag 位，否则读取器按错误偏移读。
- 平台字节不要乱改：`x`/`m` 的包在 Windows 上通常能加载，但 `Song` 一类资源会因平台走不同编码分支。
- `Content/` 目录名大小写敏感：Linux/Proton 下 `content/` 与代码里的 `Content` 不匹配会抛 `ContentLoadException`。
- 托管侧改 IL 或改字符串往往比改 xnb 省事；两者都改时顺序是「先解包、再改逻辑、最后重打包」。
- 想自动化跑：`dotnet Game.dll` 起 .NET 版；XNA 版要装对应 Redistributable，或换成 MonoGame 重编译的等价 dll。
- 改字节前先备份：长度字段写错后读取器往往要到几十字节后才抛异常，回滚比定位快。
- 重打包后体积通常与原包不同，总长字段必须重算，不能「看着差不多」就交。
- `Effect` 要用同版本 MGCB 重打包，跨版本编出的字节码在旧运行时直接拒载。
- 游戏读相对路径时，用 `mklink`/`ln -s` 把改好的目录挂进去，比反复覆盖原件安全。
- 判断分支是否生效优先看 `Exit()` 的调用点，它比画面反馈可靠，也便于无头环境断言。

## 攻击链与解题流程

五步固定顺序：先定格式，再取资源，再看逻辑，最后才改包。跳步的代价通常是把「读错偏移」误判成「加密」。

### Step 1：读头，确定平台、版本与压缩位

**目的**：动手解包前先定下解压算法与读取器表，避免把 7-bit 长度当定长整数读崩。
**命令**：`xxd -l 16 Content/Textures/logo.xnb`
**失败分支**：头不是 `XNB` 而是 `PK`/`MGCB`/自研魔数，说明资源被外层打过包，回 Triage 找 loader 或 `.contentproj`。

### Step 2：解包，列出读取器名与全部资源

**目的**：拿到完整 reader 列表与资源清单，判断是纯 XNA、MonoGame 还是自定义 processor。
**命令**：`xnbcli unpack Content/Textures/logo.xnb out/`
**失败分支**：`decompress` 报错说明压缩位与实现不匹配（LZX 常见），换 `libmspack` 或手写；`unpack` 报未知读取器说明有自定义 reader，转 IL 找实现。

### Step 3：反编译托管程序集，定位加载链与校验

**目的**：把 `Load<T>("...")` 的字面量与磁盘文件对齐，找出判定分支与常量比较。
**命令**：`ilspycmd -p -o src Game.exe`
**失败分支**：类型名乱码或方法体是空壳，先跑 `de4dot`；仍为空壳说明是 native 加密，转内存 dump 方法体。

### Step 4：按类型取证据，解出位图或还原约束

**目的**：图片类直接解码看像素，逻辑类把 IL 转成约束求解，避免无谓的动态调试。
**命令**：`python bcn_decode.py --fmt dxt5 --in sprite.bin --out sprite.png`
**失败分支**：解出的图是噪声说明 mip 偏移或 surfaceFormat 读错；逻辑解不出说明比较被拆段，回 Step 3 搜 `Exit` 的调用点。

### Step 5：改包或打补丁，验证加载

**目的**：确认修改后能进目标分支，且资源长度与压缩位自洽。
**命令**：`xnbcli pack out/ Content/Textures/logo.xnb && dotnet Game.dll`
**失败分支**：白屏或 `ContentLoadException` 说明长度/路径大小写不一致，回 Step 2 对比头字段；崩在 `Effect` 说明 `MGFX` 版本不符。

## 常见变体与绕过

- **平台字节伪造**：把 `x`/`m` 的包改成 `w` 绕过只认 Windows 分支的 loader；判据是同尺寸重打包后能加载但个别资源异常。
- **自定义 processor 外层编码**：`ContentWriter.Write` 里先异或/AES 再落盘；判据是读取器名不在 XNA/MonoGame 命名空间内。
- **内容与逻辑分离**：目录里只有 xnb，逻辑在原生宿主或加密 dll；判据是 PE 无 CLR 头，但字符串里仍有 `ContentManager`。
- **flag 只在纹理里**：判定分支是走过场，图里已经画好答案；判据是 `Draw` 无条件分支、`LoadContent` 只加载一张贴图。
- **SpriteFont 藏字**：字符被描成图片当字体用；判据是字体纹理上能看出字形而代码里没有任何可疑常量。
- **IL 补丁被强名称挡住**：改完程序集加载失败；判据是 PE 带 PublicKeyToken 且加载前做了哈希比对。
- **MGCB 源码级重编译**：没有反编译价值时直接 `mgcb` 重建同名资源；判据是目录里有 `.mgcb` 与源资源。
- **LZ4/LZX 混用**：同一游戏不同资源的 flag 位不同；判据是逐文件看第 6 字节而不是抽样。

## 工具与脚本模板

- 头部与解包
    - `xxd -l 16 Content/Textures/bg.xnb`：看 `58 4E 42` + 平台 + 版本 + flag，第 6 字节决定压缩算法
    - `xnbcli unpack Content/Textures/bg.xnb out/`：一次解出 png/txt，内部已处理 LZ4 与 LZX
    - `lz4 -d raw.bin raw.out`：处理 MonoGame 的 `0x40` 包，手工切读取器表时配合 `xxd` 定位
- 托管层
    - `dnSpy` 打开 `Game.exe`：反编译视图里直接搜 `Load`、`Exit`、常量比较
    - `ilspycmd -p -o src Game.exe`：导出可编译工程，再 `grep -rn "Load<" src` 定位加载点
    - `monodis --method Game.exe`：无 GUI 时看方法签名与 IL 偏移
    - `strings -a Game.exe | grep -i "Content/"`：快速捞出资源路径字面量
- 资源与验证
    - `mgcb Content/Content.mgcb /rebuild`：有 MGCB 工程时直接重建资源，省去手写打包
    - `python bcn_decode.py --fmt dxt5 --in sprite.bin --out sprite.png`：按 surfaceFormat 解 DXT3/DXT5
    - `xxd -s 5 -l 1 -p Content/*.xnb`：批量抽样第 6 字节，避免只改了其中一个文件
    - `grep -rla "MGFX" Content/`：定位 Effect 包，先看魔数再决定给反汇编器还是给 MGCB
    - `md5sum` 对比重打包前后：确认只有预期字段变化

```
import struct, sys
d = open(sys.argv[1], "rb").read()            # 已剥掉 10 字节头与读取器表的 Texture2D 载荷
fmt, w, h, mips = struct.unpack_from("<iiii", d, 0)
size = struct.unpack_from("<i", d, 16)[0]
name = {0: "BGRA8888", 4: "DXT1", 5: "DXT3", 6: "DXT5"}.get(fmt, "?")
print(name, w, h, "mips=", mips, "mip0=", size, "expect=", w * h * 4)
```

读取器表的最小解析骨架（7-bit int 解对，后面才有意义）：

```
def r7(d, o):                        # 返回 (值, 新偏移)
    v = s = 0
    while True:
        b = d[o]; o += 1
        v |= (b & 0x7F) << s; s += 7
        if not b & 0x80:
            return v, o

d = open(sys.argv[1], "rb").read(); o = 6
total = int.from_bytes(d[o:o + 4], "little"); o += 4
n, o = r7(d, o)
print(d[:3], chr(d[3]), "ver=", d[4], "flag=", hex(d[5]), "len=", total, "readers=", n)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `xnbcli` 读头即失败 | 第 4 字节是 `x`/`m`，工具或版本只覆盖 `w` | 先改平台字节再解，或按 reader 自写解析 |
| 解压后长度对不上 | 把 `0x40`(LZ4) 当 `0x80`(LZX) 处理 | 按第 6 字节的对应位选算法，两套都试 |
| `ContentLoadException` | 路径大小写不符，或名字已带 `.xnb` 被二次拼接 | 搜 `Load<` 字面量与 `RootDirectory`，逐字符核对 |
| 替换后白屏 | 只换了像素数据，`width/height/mipCount` 没同步 | 头字段与载荷长度一起改，重算总长 |
| dnSpy 里全是 `byte[]` 解密 | ConfuserEx 常量加密未脱 | `de4dot` 后重开，或断在解密函数 dump |
| 字体图里看不到字 | 字形是图集，字符映射在 xnb 的表格里 | 先解纹理，再按字形表坐标裁切 |

- 验证：重打包后 `uint32` 总长字段与实际字节数一致，且 flag 位与真实压缩算法匹配。
- 验证：`xxd` 对比替换前后的头，除长度与 payload 外其余字段逐字节相同。
- 验证：解压流首个 7-bit int 落在 `1..readerCount` 内，否则说明还有一层自定义编码。
- 验证：IL 补丁后用 `ilspycmd` 反编译回看，确认改的是分支而不是显示文本。
- 验证：Linux 下用 `Content` 原大小写启动一次，排除大小写敏感导致的假失败。

## 进阶方向

- `Effect` 的 `MGFX` 版本差异：能否靠改版本字段让旧包在新运行时加载，失败点落在哪个校验。
- LZX 的最小可移植实现：除 `libmspack` 外，纯 Python 解 LZX 块头的可行路径与坑。
- `SpriteFont` 字形表与纹理对不上时，如何从 kerning/字符区间反推缺失的映射。
- ConfuserEx 常量加密能否纯静态还原（不依赖运行时 dump）的条件与边界。
- 不改 exe 的前提下重定向 `ContentManager.RootDirectory`：配置、环境变量还是运行时参数。
- 原生宿主（C++/Unity 内嵌）里识别 XNA 资源加载器的特征串与方法。
- DRM/Steam 外层对 xnb 的完整性校验点通常落在哪一层，改包失效的判据是什么。
- 多个 xnb 之间的共享资源表在真实项目里怎么用，能否借它定位跨文件引用。

## 参考来源

- XNB 格式社区逆向说明（容器头、读取器表与对象图）
- MonoGame 内容管线与 MGCB 工具文档
- Microsoft XNA Game Studio 4.0 Content Pipeline 文档
- ECMA-335 CLI 分区 I–III（元数据、IL 与程序集）
- BCn/DXT 纹理压缩格式说明（DXT1/DXT3/DXT5 块布局）
- xnbcli 工具说明（解包与重打包流程）
