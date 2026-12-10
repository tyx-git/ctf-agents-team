---
title: "CTF Reverse - Flash SWF、AIR 与 Haxe 产物逆向"
categories: ["reverse"]
topics:
  - "SWF 标签结构与 ABC 字节码"
  - "DoABC/DoAction 的提取"
  - "Haxe/OpenFL 的编译特征"
  - "AIR 包的容器解包"
signals:
  - "附件是 .swf/.swc/.air/.ane"
  - "文件头是 FWS/CWS/ZWS 三种之一"
  - "字符串出现 fl.*、flash.display.Sprite、haxe"
  - "题目提到 ActionScript 或 Flash Player"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Flash SWF、AIR 与 Haxe 产物逆向

> **适用版本**：SWF 规范 v19 / AVM2（Flash Player 9–32 的产物）、JPEXS FFDec 20.x+、RABCDAsm 1.18、Haxe 4.3（ABC 布局与工具行为的版本差异需实测）
> **最后更新**：2026-12-10
> **覆盖**：SWF 容器解析、标签流遍历、ABC 反汇编、Haxe/OpenFL 特征识别、AIR 解包、CTF 常见 check 定位
> **参考**：Adobe SWF 文件格式规范、JPEXS Free Flash Decompiler、RABCDAsm、Haxe 官方文档、Adobe AIR 文档

**与既有文章的分工**：`reverse-obfuscation-vm.md` 讲自研 VM 混淆的通用套路（字节码提取、解释器识别、符号执行），本文只处理 SWF/ABC 这条具体产线；ANE 里内嵌的原生 `.so` 回到 `reverse-android-native.md` 的路线。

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

**信号一：扩展名与首三字节** 附件是 `.swf`、`.swc`、`.air`、`.ane`，打开后前 3 字节是 `FWS`、`CWS`、`ZWS` 之一，或前 2 字节是 `PK`。`FWS` 是未压缩裸 SWF，`CWS` 是 zlib 压缩，`ZWS` 是 LZMA 压缩，三者的后续解析路径只在「先解压」这一步上不同。

**信号二：字符串密度异常低** 对一个正常大小（几十 KB 以上）的附件，`strings` 几乎抓不到可读英文，但 `file` 又能识别出 Flash 相关描述。这基本就是 `CWS`/`ZWS`：压缩流把所有可见常量都藏起来了，必须先按第 8 字节起的压缩算法解压再搜，而不是继续加 `-n 2` 硬抓。

**信号三：AVM1 与 AVM2 的类库串** 解压后能看到 `flash.display.Sprite`、`flash.utils.ByteArray`、`flash.events.Event`，说明是 SWF 9+ 的 AVM2；如果只看到 `fl.motion`、`fl.transitions`、`_root`、`gotoAndPlay`，那是 Flash CS 时间轴时代的 AVM1 产物。两者反编译出来的语言形态完全不同（前者是 AS3 类，后者是帧脚本），定位 check 的手法也要换。

**信号四：Haxe/OpenFL 框架串** 出现 `haxe.Log`、`haxe.io.Bytes`、`openfl.display.Sprite`、`lime.system.System`、`ApplicationMain` 中任意若干个，说明不是手写 AS3，而是 Haxe 的 SWF 后端（多半挂 OpenFL）。这时反编译出来的类名会被 Haxe 的命名规则重排，直接按「用户写的类名」搜往往搜不到。

**信号五：容器套容器** 首字节是 `PK`，但 `unzip -l` 里出现 `application.xml`、`META-INF/AIR/`、`META-INF/ANE/` 或 `library.swf`，说明拿到的是 AIR 应用包或 ANE 原生扩展，不是裸 SWF。先解出内部 SWF 再回到正文流程，别把 zip 当一个新格式从头啃。

Triage 决策（按序命中即停）：

1. 首字节 `PK` → 当 zip 解，找 `application.xml` / `extension.xml` / `library.swf`，解出的 `.swf` 回到第 2 步。
2. 首字节 `CWS`/`ZWS` → 先解压成 `FWS` 布局，再继续；`FWS` 直接继续。
3. 版本 < 9 或标签流里只有 `DoAction` → AVM1 路线，ffdec 直接看帧脚本。
4. 有 `DoABC`(0x52) → AVM2 路线，导出 AS3 或 `rabcdasm` 反汇编。
5. 见到 `haxe.`/`openfl.`/`lime.` → 在 AVM2 路线基础上追加 Haxe 命名还原，按 Haxe 包的调用关系而不是类名找入口。

## 核心知识点

### 1. SWF 头：FWS / CWS / ZWS 与头部字段

前 8 字节是全文件唯一的固定结构：3 字节签名 + 1 字节版本 + 4 字节 `FileLength`（UI32 小端，**解压后**的总长度，含这 8 字节）。`FWS` 原样存放；`CWS` 从第 8 字节起是 zlib 流；`ZWS` 在第 8 字节多一个 UI32「压缩长度」，其后是 LZMA，Adobe 省略了 `LZMA_ALONE` 头里的 8 字节解压长度，需要用 `FileLength` 补上，少数工具产出的文件直接 `lzma.decompress(raw[12:])` 也能过。

解压后紧跟 `RECT`：5 位 `Nbits` + 4 个 `Nbits` 有符号数（Xmin/Xmax/Ymin/Ymax），末尾按字节对齐；随后是 `FrameRate`（UI16，8.8 定点，低字节为小数，`/256` 即得 fps）与 `FrameCount`（UI16），再往后才是标签流。版本号决定可用特性：`DoABC` 需 SWF 9+，`ZWS` 需 SWF 13+，把版本号改小会让工具或播放器直接拒读。

```python
import struct, zlib
raw = open("chall.swf", "rb").read()
flen = struct.unpack_from("<I", raw, 4)[0]
body = zlib.decompress(raw[8:]) if raw[:3] == b"CWS" else raw[8:]
data = raw[:8] + body                    # 之后一律按 FWS 布局解析
nbits = data[8] >> 3
p = 8 + (5 + 4 * nbits + 7) // 8         # 跳过 RECT 到字节边界
fps, frames = struct.unpack_from("<HH", data, p)
print("ver=%d fileLen=%d fps=%.2f frames=%d" % (raw[3], flen, fps / 256, frames))
```

失败分支：`zlib.decompress` 抛 `incorrect header check` 时先确认跳过了 8 字节头，再试 `zlib.decompressobj(-15)` 解裸 deflate；`FileLength` 与实际长度不符说明文件被截断或尾部追加过数据，遍历时以实际长度为准。

### 2. 标签结构：短记录、长记录与三种关键标签

每个标签以 UI16 `TagCodeAndLength` 开头：`code = v >> 6` 取高 10 位，`len = v & 0x3F` 取低 6 位；当 `len == 0x3F` 时后面再跟一个 UI32 表示真实长度（长记录），这是唯一需要特判的分支。`End`(0x00) 结束当前标签流，`ShowFrame`(0x01) 只推进一帧，两者都不能当成「文件结束」。

`DoABC`(0x52) 的 body 是 `UI32 flags` + 以 `\0` 结尾的 ABC 块名 + 原始 `abcFile`；`DoAction`(0x0C) 的 body 直接就是 AVM1 动作流，没有额外头；`DefineSprite`(0x27) 是 `UI16 spriteID` + `UI16 frameCount` + 嵌套标签流，必须递归，否则 sprite 里的代码全丢。`SymbolClass`(0x4C) 把类名绑到 sprite/位图，是从类名反查定义的索引表；`DefineBinaryData`(0x57) 前 2 字节是 characterId，其余是任意字节，常用来藏密文。

```python
def walk(data, pos, end, out):
    while pos < end:
        v = struct.unpack_from("<H", data, pos)[0]
        code, ln, pos = v >> 6, v & 0x3F, pos + 2
        if ln == 0x3F: ln = struct.unpack_from("<I", data, pos)[0]; pos += 4
        out.append((pos, code, ln))
        if code == 0x27: walk(data, pos + 4, pos + ln, out)   # DefineSprite
        pos += ln
        if code == 0: break
```

失败分支：出现 `pos + len` 越界说明 RECT 或帧率字段算错，回退到逐字节打印头部确认；`DefineSprite` 内部的 `End` 只结束该 sprite，若在顶层循环里也 `break` 会漏掉后面所有标签。

### 3. ABC：常量池、方法体与 AVM2 指令

`abcFile` 开头是 UI16 `minor_version` + UI16 `major_version`（Flash 9/10 多为 46.x，Flash 11+ 常见 47.x），随后依次是常量池：int、uint、double、string、namespace、ns_set、multiname。每个池都是 `u30 count` 后跟 `count - 1` 个值——索引 0 是隐式空值，少减一会让后面全部错位。字符串是 `u30 长度 + UTF-8`（modified UTF-8，`\0` 编码成 `C0 80`）。

常量池之后是 `method_count`、metadata、instance/class/script info，以及每个方法的 `method_body_info`：`max_stack`、`local_count`、`init_scope_depth`、`max_scope_depth`、`code_length`、`code`、异常表、traits。AVM2 指令按操作数分固定长度与 `u30` 索引两类：`pushstring`(0x2C)、`pushbyte`(0x24)、`getproperty`(0x66)、`findpropstrict`(0x5D)、`callpropvoid`(0x4F)、`ifne`(0x11)、`returnvoid`(0x47) 是最常撞见的七个。`findpropstrict QName("","trace")` + `getproperty` + `callpropvoid` 就是一次 `trace`，连续 `pushbyte` 配 `ifne` 基本就是逐字节比较。

```python
# u30: 变长小端 7 位组, 最高位为续位; 以下是 abcFile 头部的顺序读取
abc = tag_body[4:]                      # 去掉 DoABC 的 UI32 flags
abc = abc[abc.index(b"\0") + 1:]        # 去掉 ABC 块名
minor, major = struct.unpack_from("<HH", abc, 0)
p = 4
for w in (4, 4, 8):                     # int/uint/double 池: 各 count-1 个
    n, p = u30(abc, p); p += (n - 1) * w
nstr, p = u30(abc, p)
print("ABC %d.%d strings=%d" % (major, minor, nstr))
```

失败分支：反汇编出现 `Invalid multiname kind` 或整段乱码，先怀疑漏了 `count - 1`，再确认 double 池按 8 字节整读；一个 SWF 里有多个 `DoABC` 时各自是独立 `abcFile`，常量池索引不能跨块复用。

### 4. Haxe / OpenFL 的编译特征

Haxe 的 SWF 后端输出是标准 AVM2，识别全靠包名与运行时符号：`haxe.Log`、`haxe.Timer`、`haxe.io.Bytes`、`haxe.ds.Vector` 是运行时自带；OpenFL/lime 再加 `openfl.display.Sprite`、`openfl.events.Event`、`lime.system.System`、`ApplicationMain`；语法层能看到 `Std.isOfType`、`Std.string`、`Type.getClass`。Haxe 生成的内部名常带 `hx` 前缀（`$hxClasses`、`$hx` 系列字段，形态随 4.x 版本变化，需实测），见到这些比见到 `flash.` 更能定性。

编译目标要分开判：SWF 看 `DoABC`；HashLink 看文件头 `HLB`；Neko 看魔数 `NEKO`；C++/hxcpp 看 `__hxcpp_` 与 `hxcpp` 运行库串；JS 看 `$hxClasses` 与 `__extends`。同一份源码可以产出上述任意一种，拿到无扩展名的 `chall` 时先看魔数再谈反编译。

```python
import re
pats = [rb"haxe\.", rb"openfl\.", rb"lime\.", rb"Std\.isOfType",
        rb"\$hxClasses", rb"\$hx", rb"__hxcpp_", rb"HLB|NEKO"]
for p in pats:
    hits = re.findall(p, data)
    print(p.decode(), len(hits), hits[:3])
```

失败分支：只命中 `openfl` 而没有任何 `haxe` 串，多半是 Haxe 4 裁剪了未使用的运行时类，改搜 `ApplicationMain`、`lime.` 与 `SymbolClass` 里的类名；若 ABC 段高熵不可读，说明另有壳，转动态 dump。

### 5. AIR 与 ANE：都是 zip，解出内层 SWF

`.air`、`.ane`、`.swc` 都是 zip（极老的 `.airi` 可能带自解压外壳，先 `7z l` 看）。AIR 的描述符是 `application.xml`（也可能在 `META-INF/AIR/application.xml`），其中 `<initialWindow><content>` 指向主 SWF；ANE 的描述符是 `META-INF/ANE/extension.xml`，声明扩展 ID 与平台，包内还带 `library.swf`（接口定义）与 `META-INF/ANE/<平台>/` 下的原生库。

解包只解决「拿到真正的 SWF」，之后与裸 SWF 完全一致：找 `DoABC`、反编译、读校验。要注意 AIR 的入口通常是 `flash.desktop.NativeApplication` 或 `WindowedApplication` 子类，`main()` 里的初始逻辑往往比时间轴代码更靠近校验。

```python
import zipfile
z = zipfile.ZipFile("chall.air")
for i in z.infolist():
    print("%-44s %8d" % (i.filename, i.file_size))
for n in z.namelist():
    if n.endswith((".swf", ".xml")):
        open(n.replace("/", "_"), "wb").write(z.read(n))
```

失败分支：`zipfile.BadZipFile` 说明不是标准 zip（带签名容器或自解压头），改用 `7z x`、`binwalk -e` 剥壳；解出来只有 `library.swf` 没有业务 SWF，说明逻辑在原生 `.so` 里，转原生逆向。

### 6. 实战：从 strings 到改常量重打包

标准顺序是：`strings` 找明文与可疑常量 → ffdec 导出 ActionScript → 读校验 → 改常量或写 Python 复现。`CWS`/`ZWS` 直接 `strings` 命中率极低，必须先解压再搜；解压后 `swfdump -D` 或 `ffdec -dumpSWF` 能一次列出所有 `DoABC`/`DoAction`，比在 ffdec 标签树里逐层翻快得多。

AVM1 与 AVM2 的判别不看版本号而看标签：只有 `DoAction`(0x0C)/`DoInitAction`(0x3B)、反编译出 `_root.score`、`stop()`、`gotoAndPlay()`、分支偏移 2 字节的，是 AVM1；出现 `DoABC`(0x52)、反编译出 `package {} class {}`、`import flash.*` 的，是 AVM2。SWF 9+ 允许两者共存（`AVM1Movie` 把老动画塞进 AS3 显示列表），ffdec 会分栏显示，别只看一栏就下结论。

```bash
strings -a -n 4 chall.swf | grep -Ei 'flag|ctf\{|check|verify|haxe|openfl' | head
python swf_tags.py chall.swf | grep -E 'tag= *(82|12) '   # 定位 DoABC / DoAction
java -jar ffdec.jar -dumpSWF chall.swf | head -40          # 标签树速览
java -jar ffdec.jar -export script ./as3 chall.swf         # 批量导出 .as
# 只有 .abc 时: rabcdasm app.abc app -> 改 asm -> rabcasm app
```

失败分支：改完 AS 保存后 SWF 打不开，多半是 `DoABC` 标签长度没同步；若仍以 `CWS` 发布，还要重新 zlib 压缩并把新的解压总长写回第 4–7 字节的 `FileLength`。

## 攻击链与解题流程

### Step 1：判定容器与压缩态

**目的**：确定拿到的是裸 SWF、AIR/ANE 包，还是 Haxe 的其它编译目标，避免走错解析器。

**命令**：`xxd -l 16 chall.bin` 看首字节，`file chall.bin`，`7z l chall.air`。

**失败分支**：头部像 `PK` 却打不开 → `binwalk -e` 找真实 zip 偏移；头部是 `HLB`/`NEKO` → 不是 SWF，改用 Haxe 目标判定。

### Step 2：解压并遍历标签流

**目的**：拿到明文的标签清单，定位 `DoABC`/`DoAction`/`DefineSprite` 的位置与长度。

**命令**：用核心知识点 1 的片段解 `CWS`/`ZWS`，再用知识点 2 的 `walk()` 打印 `(offset, code, len)`。

**失败分支**：`pos + len` 越界 → 头部 RECT 或帧率解析错误，先硬编码跳过 8 字节头逐字节确认；文件尾缺少 `End` → 按最后一个完整标签边界切。

### Step 3：反编译 ABC 或 AVM1 动作

**目的**：把字节码变成可读的 ActionScript 或汇编，便于定位常量与比较。

**命令**：`java -jar ffdec.jar -export script ./as3 chall.swf`；或按知识点 2 抠出 `DoABC` 的 abcFile 后 `rabcdasm` 得到 `.asm`。

**失败分支**：类名为 `#PACKAGE#`/随机串 → 关掉 ffdec 的「自动重命名」，直接读反汇编；导出为空 → 该 `DoABC` 是 `flags=1` 的 lazy 块，需按脚本顺序合并。

### Step 4：定位 check 与常量

**目的**：找到比较用户输入的那段代码与期望常量。

**命令**：在导出代码里搜 `charCodeAt`、`readUTFBytes`、`ByteArray`、`getTimer`，再回到 ABC 看 `pushbyte` 与 `ifne` 的配对。

**失败分支**：校验在 AVM1 帧脚本里 → 换 ffdec 的 ActionScript 1/2 视图；校验在解密后的 `DefineBinaryData` 里 → 先找 `Loader.loadBytes` 的解密入口。

### Step 5：求逆或打补丁

**目的**：拿到 flag，或让校验分支永远通过。

**命令**：用 Python 复现 ABC 里的字节运算；或用 ffdec 改 `pushstring` 常量后直接保存 SWF。

**失败分支**：保存后文件损坏 → 同步 `DoABC` 标签的 `TagCodeAndLength` 与 `FileLength`；`CWS` 需重新压缩，`ZWS` 需重写 LZMA 流。

## 常见变体与绕过

- `DefineBinaryData`(0x57) 藏加密 payload：标签体前 2 字节是 characterId，其余是任意字节，flag 常在这里由运行时 `ByteArray` 解密，静态搜明文必然落空。
- 多 `DoABC` 分段：一个 SWF 可以有多个 ABC 块，各带独立常量池，ffdec 会合并显示，但标签在文件中的顺序就是脚本执行顺序。
- `SymbolClass`(0x4C) 把类绑到非主时间轴：只跟主时间轴会漏掉 sprite 里的 check，需要按 SymbolClass 的 class 名反查 sprite id。
- AVM2 里嵌 AVM1：SWF 9+ 用 `AVM1Movie` 把老动画塞进 AS3 显示列表，只 dump 顶层标签会漏掉其中的 `DoAction`，需进 sprite 递归。
- 第三方 SWF 保护器（secureSWF 一类）：类名被改成随机串、字符串被逐字符加密，特征是解密函数被大量调用，先找它再批量解字符串。
- AIR 带签名：`META-INF/AIR/` 下有 `signature.xml`，改内容会让签名失效，但多数赛题不校验签名，ffdec 仍能直接打开改后的包。

## 工具与脚本模板

第一段是完整解包与标签索引，参数只有一个输入文件；ZWS 分支若报 `Input format not supported`，按注释补 8 字节长度字段。

    # swf_tags.py: 解压 CWS/ZWS 并列出全部标签
    import struct, sys, zlib, lzma

    raw = open(sys.argv[1], "rb").read()
    flen = struct.unpack_from("<I", raw, 4)[0]
    body = raw[8:]
    if raw[:3] == b"CWS":
        body = zlib.decompress(raw[8:])
    elif raw[:3] == b"ZWS":
        n = struct.unpack_from("<I", raw, 8)[0]
        # 报格式错误时改用: raw[12:17] + struct.pack("<Q", flen) + raw[17:12 + n]
        body = lzma.decompress(raw[12:12 + n], format=lzma.FORMAT_ALONE)
    data = raw[:8] + body
    nbits = data[8] >> 3
    pos = 8 + (5 + 4 * nbits + 7) // 8 + 4
    while pos < len(data):
        v = struct.unpack_from("<H", data, pos)[0]
        code, ln, pos = v >> 6, v & 0x3F, pos + 2
        if ln == 0x3F:
            ln = struct.unpack_from("<I", data, pos)[0]
            pos += 4
        print("%08x  tag=%3d  len=%d" % (pos, code, ln))
        pos += ln
        if code == 0:
            break

第二段是 ffdec 的无 GUI 用法，`-export script` 的第二个参数是输出目录，`-replace` 用于把改过的 `.as` 回填，省掉手工改标签长度的麻烦。

    # 导出与回填, 全程不需要开 GUI
    java -jar ffdec.jar -export script ./as3 chall.swf
    java -jar ffdec.jar -replace ./as3 chall.swf out.swf
    # 只在标签层看结构
    java -jar ffdec.jar -dumpSWF chall.swf
    # 检查导出结果里的可疑常量
    grep -rn -Ei 'flag|ctf\{|charCodeAt|readUTF|ByteArray' ./as3 | head -40

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `CWS` 当 `FWS` 解析 | 第 8 字节处读出荒谬的 `TagCode` | 先跳过 8 字节解 zlib，再按 `FWS` 布局遍历 |
| 把 `FileLength` 当压缩后长度 | 遍历越界或提前结束 | 它是解压后的总长，含 8 字节头，与压缩流无关 |
| 常量池漏减一 | 字符串池之后全部错位 | 每个池存 `count - 1` 个值，索引 0 是隐式空值 |
| `RECT` 字节数算错 | `FrameRate`/`FrameCount` 读出离谱数字 | 位宽 `(5 + 4 * nbits + 7) // 8`，读完再字节对齐 |
| 在 sprite 的 `End` 上终止 | 后续标签全部丢失 | 递归遍历子流，只有顶层 `End` 结束整个文件 |
| 改完 ABC 不同步长度 | SWF 打不开或播放器报错 | 同步 `DoABC` 标签长度与 `FileLength`，`CWS` 需重压缩 |

## 进阶方向

- 自己写 ABC 常量池与指令解码器，产出可 diff 的伪代码，摆脱对 GUI 反编译器的依赖。
- 研究 AVM2 的 verify 阶段，用符号执行（angr/Miasm）直接从 ABC 指令流穿过校验分支。
- 把 `DefineBinaryData` + 自定义解密 loader 做成自动化：静态抠 payload，再用 ffdec 的脚本 API 复现解密。
- 为 Haxe 的多目标产物（swf/hl/cpp/neko/js）建立一套统一的 triage 规则，应付同题多附件。
- 研究 `AVM1Movie` 跨 VM 调用边界上的类型混淆，历史上 AVM1/AVM2 桥接处出过多个内存破坏问题（具体编号需核对）。

## 参考来源

1. [SWF File Format Specification (Adobe)](https://www.adobe.com/content/dam/acom/en/devnet/pdf/swf-file-format-spec.pdf) — 访问于 2026-12-10
2. [JPEXS Free Flash Decompiler](https://github.com/jindrapetrik/jpexs-decompiler) — 访问于 2026-12-10
3. [RABCDAsm](https://github.com/CyberShadow/RABCDAsm) — 访问于 2026-12-10
4. [Haxe Documentation](https://haxe.org/documentation/) — 访问于 2026-12-10
5. [Harman AIR SDK](https://airsdk.harman.com/) — 访问于 2026-12-10
6. [SWFTools](https://www.swftools.org/) — 访问于 2026-12-10
