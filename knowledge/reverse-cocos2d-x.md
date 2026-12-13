---
title: CTF Reverse - Cocos2d-x 游戏资源与脚本
categories: ["reverse"]
topics:
  - "Cocos2d-x 与 Cocos Creator 目录结构、引擎版本指纹"
  - "Lua 5.1/5.3/LuaJIT 字节码识别与反编译边界"
  - "XXTEA 加密脚本的格式与 key 定位"
  - "Creator config.json、uuid 映射与序列化资源"
  - "plist/ccbi/csb 与纹理资源解包、隐写排查"
signals:
  - "assets/ 下同时出现 src/ 与 libcocos2dlua.so 或 libcocos2djs.so"
  - "文件头为 1B 4C 75 61（Lua 魔数）后跟 0x51 或 0x53 版本字节"
  - "libcocos2d*.so 中存在字符串 setXXTEAKeyAndSign、xxtea_decrypt"
  - "构建目录含 assets/import/、assets/native/ 与带 uuids/paths 的 config.json"
  - "存在 .jsc 或 .luac 且前 16 字节为非 ASCII 的伪随机数据"
  - "存在 .ccbi、.csb 场景二进制或 TexturePacker 的 .plist 图集"
  - "so 字符串中出现 cocos2d-x v3.17 之类版本标记"
load_when: "目标是手游/桌面游戏包，命中上述引擎或脚本特征、需要判断解包与解密路线时加载本文"
---

# CTF Reverse - Cocos2d-x 游戏资源与脚本

> **适用版本**：Cocos2d-x 3.10–3.17、Cocos Creator 2.0–2.4 与 3.0–3.8，Lua 5.1/5.3 与 LuaJIT 2.0/2.1，JSB 双绑定
> **最后更新**：2026-12-13
> **覆盖**：引擎指纹判定、Lua/JSC 脚本提取与反编译、XXTEA key 定位、Creator 资源索引还原、纹理与场景资源解包、动态 dump 兜底
> **参考**：Cocos2d-x 源码仓库、Cocos Creator 手册、Lua 5.1 参考手册、Frida 文档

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

### 判读：看到这些特征说明什么

- 看到 `assets/` 与 `libcocos2dlua.so`（或 `libcocos2djs.so`）同时存在，说明脚本层是 Lua 或 JS，业务逻辑大概率不在 so 里而在脚本里，先提脚本再谈反汇编。
- 看到 `lib/arm64-v8a/libcocos2d.so` 且没有 `lua/js` 后缀，说明这是纯 C++ 工程或脚本被打进 `assets/` 由 `FileUtils` 加载，逻辑可能在 C++ 也可能在明文脚本。
- 看到文件头 `1B 4C 75 61` 紧跟 `0x51`，说明是 Lua 5.1 字节码（Cocos2d-x 3.x 默认），`0x53` 是 5.3，`1B 4C 4A` 则是 LuaJIT，三者工具链互不相通。
- 看到 `assets/import/` 与 `assets/native/` 并列、还有 `config.json`，说明是 Cocos Creator 2.x/3.x 的构建产物，资源按 uuid 索引而不是按原文件名。
- 看到 `.jsc` 扩展名但 `xxd` 出的前 16 字节不是 ASCII，说明这是 XXTEA 包裹后的 JS 源码，不是 JavaScriptCore 真字节码，二者处理方式相反。
- 看到 `main.js`、`project.js`、`cocos2d-js.js` 三件套，说明是 Creator 2.x Web 构建；出现 `application.js` 与 `src/chunks/*.js` 则多半是 3.x 模块化构建。
- 看到 `setXXTEAKeyAndSign`、`xxtea_decrypt` 字符串，说明脚本加密开关被打开，key 必然可以静态取出或运行期 hook 到，不存在“无 key 不可解”的情况。
- 看到 `.ccbi` 头四字节为 `ccbi`，说明是 CocosBuilder 场景二进制；`.csb` 是 Cocos Studio 2.x 产物；二者都可能藏字符串属性而不只是布局。
- 看到 so 内 `cocos2d-x v3.17` 一类版本串，说明可以直接去官方仓库对照该版本的 `CCLuaStack.cpp`/`ScriptingCore.cpp`，解密签名与默认参数按版本对齐。
- 看到包内还有 `assets/src/*.zip` 或 `res/*.zip`，说明资源被二次打包（常见于热更新），要先把 zip 解开再判脚本类型。
- 看到 `assets/` 下有 `.jsc` 且 `main.js` 里出现 `xxteaKey` 字样，说明是 Web 构建的脚本加密，key 直接可读，不必去 so 里找。
- 看到 `libcocos2djs.so` 但 `assets/` 里只有 `.jsc`，说明原生 JSB 也开了脚本加密，解密逻辑在 so 内，key 与 Web 端可能不同。
- 看到资源目录里 `import/*.bin` 与同名 `.json` 并存，说明是 Creator 的大资源（字体/图集）分片存储，两份要一起读。
- 看到 `project.manifest` 里有 `md5` 与 `remoteManifestUrl`，说明存在热更新，当前包可能是旧版，flag 可能在远端新资源里。
- 看到反编译结果只剩 `require` 与跳转表，说明业务被拆到多个模块，按 `require` 链继续找，别停在一个文件。
- 看到 `.ccbi` 的 `strings` 里出现中文提示语，说明题面文本直接存在场景文件里，解析优先级应高于脚本。

### 决策：看到 X 先做 Y

- 看到 `assets/src/` 下是明文 `.lua`：跳过解密，直接 `grep -rn "flag\|check\|verify"`，再读入口 `main.lua`，不要浪费时间跑反编译器。
- 看到 `.luac`：先 `xxd -l 16` 读版本字节，再选 `unluac`（5.1）或 5.3 对应反编译器；版本不对会直接抛 “not a precompiled chunk”。
- 看到 `.jsc` 且疑似加密：先做 16 字节签名假设，拿 so 里的 key 候选做 XXTEA 试解，解出可读 JS 再谈美化。
- 看到 Creator 2.x/3.x 目录：先解析 `config.json` 建 uuid→路径映射，再按 `import/` 里的 `__type__` 找脚本组件，而不是逐个文件 `strings`。
- 看到 `assets/` 只有图片音频：逻辑在 C++ 侧或服务端，转 Ghidra 跟 `FileUtils::getStringFromFile`、`LuaStack::loadChunk` 的调用点。
- 看到反调试（`ptrace` 自锁、`/proc/self/status` 检查）：先 patch 掉检查或换 `LD_PRELOAD` 劫持，再上 Frida，否则 attach 即崩。
- 看到 flag 疑似在图片：先 `binwalk`，无命中再 `zsteg -a` 与 alpha 通道检查，最后才考虑 PVR/ASTC 解码后的像素隐写。
- 看到 `.luac` 反编译失败但 `luac -l` 可读：放弃反编译，直接按指令流人工读，或改用 `luajit -bl` 对照。
- 看到 JSB 加密且 so 被 strip：优先找同版本的 Web 构建（`web-mobile/`）拿未加密脚本，逻辑通常一致。

### 场景-判据-动作速查

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 原生 Lua 工程 | `assets/src/main.lua` 可读 | 直接审脚本，跳过 so |
| Lua 加密工程 | 脚本前 16 字节非 `1B4C7561` | 在 `libcocos2dlua.so` 找 key，离线解 XXTEA |
| Creator 2.x | `config.json` 有 `uuids`/`paths`/`types` | 建 uuid 映射，解 `import/*.json` |
| JSB 加密 | `.jsc` 长度 4 字节对齐且熵高 | 按 16 字节签名剥壳，试解成 JS 文本 |
| 场景逻辑藏资源 | `.ccbi`/`.csb` 中 `strings` 出键名 | 用解析器导出属性表，再定位脚本回调 |

### 补测清单（按序执行，命中即止）

1. `unzip -l app.apk | head -50` 看 `assets/`、`lib/`、`res/` 三段结构，确认引擎族。
2. `find . -name "libcocos2d*" -exec strings -n 6 {} +` 抓版本串、`xxtea` 符号与 key 候选。
3. `file` + `xxd -l 16` 逐个脚本文件判类型（明文 lua / luac / luajit / jsc / 密文）。
4. Creator 工程读 `config.json`，把 `uuids` 与 `paths` 对齐成 `uuid → 文件名` 表。
5. 反编译或解密后，`grep -rn "flag\|check\|input\|verify" assets` 找入口。
6. 静态无逻辑时，`frida -U -f <pkg> -l hook.js` 断 `luaL_loadbuffer` / `jsb` 加载函数抓 buffer。

## 核心知识点

### 引擎分层与目录布局

- Cocos2d-x 是 C++ 引擎，脚本通过 Lua（`libcocos2dlua.so`）或 JS（`libcocos2djs.so`）绑定接入，两者启动链不同但资源加载都走 `FileUtils`。
- 3.x 桌面/iOS 工程的资源目录通常叫 `Resources/`，Android 打包后落到 `assets/`，其中 `src/` 放脚本、`res/` 放图集与音频。
- 2.x 老工程的资源直接平铺在 `Resources/`，脚本目录名可能是 `lua/` 或 `script/`，入口由 `AppDelegate` 里写死的文件名决定。
- Creator 2.x 构建产物的核心是 `main.js`、`project.js`、`cocos2d-js.js`、`assets/`（内含 `import/` 与 `native/`）与 `config.json`。
- Creator 3.x 改为 bundle 制：`assets/main/config.json`、`assets/main/import/`、`assets/main/native/`，外加 `application.js`、`src/chunks/*.js`、`cc.js`。
- 引擎版本可从 `libcocos2d*.so` 的 `cocos2d-x v3.17` 字符串、`cc.ENGINE_VERSION`（Creator JS）、或 `project.json` 的 `engineVersion` 字段读出。
- Lua 入口通常是 `src/main.lua`（quick-cocos2d-x 是 `src/app/MyApp.lua`），JS 入口是 `src/main.js` 或 `assets/main/index.js`。
- Android 侧 so 都在 `lib/<abi>/`，`split APK`/`App Bundle` 会把不同 abi 拆到多个 apk，只解 base.apk 会缺 so。
- 存档与热更新清单（`project.manifest`、`version.manifest`）常泄露远端地址与文件哈希，可作为资源版本对齐依据。
- 引擎源码与二进制版本对不上时，优先信二进制里的版本串，其次信 `config.json` 的 `engine` 字段。
- Lua 绑定工程的 `AppDelegate` 会调用 `LuaStack::setXXTEAKeyAndSign`，部分版本还会调用 `LuaStack::setLoadChunksFromZIP`，这两个符号是定位解密逻辑的路标。
- Creator 2.x 的 `main.js` 同时承担启动与配置注入，`window.__cc` 之类全局对象里常挂资源根路径与引擎版本。
- `FileUtils::getStringFromFile` 与 `FileUtils::getDataFromFile` 是所有资源读取的收敛点，动态 hook 这两个函数能拿到全部明文路径与内容。

### Lua 字节码的版本与结构

- Lua 5.1 字节码头：`1B 4C 75 61`（`\x1bLua`）+ `0x51` + format `0x00` + 6 字节 LUAC 尾 + 各字段宽度，之后是顶层函数原型。
- Lua 5.3 头不同：版本字节 `0x53`，多了 `LUAC_DATA`（`19 93 0D 0A 1A 0A`）与整数/浮点尺寸校验，5.1 的工具直接读会错位。
- LuaJIT 头是 `1B 4C 4A` + version `0x02`，后面是 flags 与原型表；它和 PUC Lua 完全是两套字节码，`unluac` 不认。
- 函数原型依次存：源文件名、行号信息、参数个数与变参标记、常量表、upvalue 表、指令数组，逆向时按这个顺序切字段。
- 常量表里的字符串是明文，`strings -n 4` 常能直接捞出 flag 片段或提示语，先干这一步再反编译。
- `luac -s` 只去掉调试信息（源文件名、行号、局部变量名），指令序列不变，反编译仍可做。
- 反编译 5.1 用 `unluac`（Java）或 `luadec`；5.3 需 5.3 版 `unluac` 分支或 `lua-decompiler`，混用会报版本错。
- LuaJIT 用 `luajit -bl file.luac` 反汇编可读，反编译用 `luajit-decompiler`，对 2.1 的 BC 支持视版本而定。
- 若字节码是运行时 `string.dump` 生成的，源文件名可能是 `@xxx` 或空，不能靠文件名猜模块。
- 校验逻辑常见形态：`string.byte` 逐字符比较、`bit.bxor` 轮转、查表 `string.char`，反编译后直接照抄成 Python 复现最快。
- 5.1 的 `OP_CLOSURE` 后紧跟 upvalue 描述，5.3 改成 `OP_CLOSURE` 加 `OP_EXTRAARG` 组合，读指令时别按 5.1 的长度硬解。
- 反编译输出里的局部变量名可能全是 `L1`/`L2`，靠 `luac -l -l` 的局部变量表恢复语义，或按调用关系重命名。
- 若脚本用 `loadstring(decrypt(...))` 动态执行，静态字节码里只剩密文常量，必须运行时 dump 或复现 decrypt。
- `luac -l` 与 `luac -l -l` 区别在后者带常量与局部变量表，判逻辑时优先用 `-l -l`，能省掉一轮反编译。

### XXTEA 加密脚本与 key 定位

- Cocos2d-x 的脚本加密是 XXTEA，文件布局为 `[16 字节签名/校验][密文]`，解密时通常先跳过或先校验这 16 字节再解主体。
- 签名不一定等于 key；有的工程把签名设成固定串（如 `XXTEA`）用于快速判错，key 另存，二者都在 `setXXTEAKeyAndSign(key, keylen, sign, signlen)` 的实参里。
- 加密后长度按 4 字节对齐，末段填充可能保留也可能被截断，解密后要按 Lua 头或 JS 文本特征回推真实长度。
- key 长度不固定，常见 16 字节 ASCII，也可能是 16 以内任意长度，XXTEA 实现会补零到 16 字节。
- 静态定位顺序：先 `strings -a libcocos2dlua.so | grep -E "^[ -~]{6,32}$"` 取候选，再 xref 到 `setXXTEAKeyAndSign` 的调用点确认。
- Creator 2.x Web 构建把解密放在 JS 侧，key 往往就在 `main.js`/启动脚本的字符串里，直接搜 `xxtea`、`key` 即可。
- 原生构建的 key 在 so 里，可能被拆成多段拼接或运行时异或还原，此时用 Frida hook `xxtea_decrypt` 直接取第一个参数缓冲区。
- 判断 key 对不对的硬标准：解密结果前 4 字节是 `1B 4C 75 61`（Lua）或可打印 JS（`var`/`function`/`(function`）。
- 有些工程改了 delta 或轮数做“二次加密”，标准 XXTEA 解出乱码时，先把 delta 当变量在 `0x9E3779B9` 附近试。
- 不要去猜 base64 后再解 XXTEA：Cocos 的加密作用在二进制上，不是文本编码，先确认原始字节流。
- 部分工程是 `XXTEA + zlib` 双层，解密后以 `78 9C` 开头，需再 `zlib.decompress`，别急着判定 key 错。
- 若 key 以宽字符（UTF-16）存在，`strings` 默认抓不到，用 `strings -e l` 再扫一遍。
- key 也可能由 Java 层通过 JNI 传给 native，静态 so 里没有明文，此时只能 hook JNI 调用或读 `.data` 段。
- 工具要区分“带签名解密”与“裸 XXTEA”：前者先校验 16 字节 sign，后者直接解，混用会整体错位 4 字节。

```python
# 判 Lua 字节码版本与是否被整体加密（纯标准库）
import sys
MAGIC = {b"\x1bLua\x51": "Lua 5.1", b"\x1bLua\x53": "Lua 5.3", b"\x1bLJ\x02": "LuaJIT 2.x"}
def sniff(path):
    head = open(path, "rb").read(32)
    for k, v in MAGIC.items():
        if head.startswith(k):
            return f"{path}: {v}"
    return f"{path}: 非标准头 {head[:8].hex()}（疑似 XXTEA 密文）"
for p in sys.argv[1:]:
    print(sniff(p))
```

### Creator 序列化资源与 uuid 索引

- `config.json` 是资源索引：`uuids` 是 uuid 数组，`paths` 是与之一一对应的路径（压缩形式），`types` 标类型，`versions` 是内容哈希。
- `import/` 下是解析后的序列化数据，小资源存成 `.json`，大资源（如字体、图集）存成 `.bin` 并配 `.json` 描述。
- 序列化对象用 `__type__` 标类名、`{"__id__": n}` 做对象间引用，整个文件是一个扁平对象数组，不是 YAML/JSON 树。
- 资源引用写成 `{"__uuid__": "xxxx"}`，要拿 `config.json` 的映射翻译成真实文件，不能把 uuid 当文件名直接找。
- 3.x 的 uuid 在 `paths` 里被压缩（去掉横线、Base64 变体），长度与原 uuid 不同，别拿 36 位标准 uuid 硬匹配。
- 脚本组件挂在节点上时，`__type__` 指向脚本的 uuid，顺着它能看到脚本资源本身，再进 `import/` 取源码或字节码。
- `native/` 目录按 uuid 命名图片/音频，`.png` 可能被重命名为哈希，靠 `config.json` 的 `types` 反推扩展名。
- 找 flag 的优先级：脚本字符串 > 序列化 JSON 的字符串字段 > 图片隐写，前两者占九成。
- 3.x bundle 的 `config.json` 在 `assets/<bundle>/config.json`，主包叫 `main`，其余是远程/子包，别只看一个。
- 若 `import/` 下出现 `.cconb`，那是 Creator 3.x 的压缩序列化格式（binary），需专用解析而非按 JSON 读。
- `config.json` 的 `versions` 是 `import` 文件的内容哈希，可用来确认解出的文件是否被 patch 过。
- 脚本资源在 `import/` 里表现为 `{"__type__":"cc.Script"}` 之类条目，真正的 JS 在 `native` 或 `src` 里，别把描述当源码。
- 场景节点名、组件属性里的中文提示常常就是题面线索，先导出全部字符串再谈逆向。

### JSB 的 .jsc 与真正的 JS 字节码

- 扩展名 `.jsc` 在 Cocos 生态里绝大多数是“XXTEA 加密的 JS 源码”，少数才是 JavaScriptCore 的字节码，先解密再判。
- 判据：解密后能被 `node --check` 通过、肉眼可读，就是源码；若是二进制且 `jsc --dumpBytecode` 可读，才是 JSC 字节码。
- JSC 字节码与引擎/平台版本强绑定（WebKit 分支差异大），跨版本 dump 基本不可用，CTF 里更常见的是源码加密。
- SpiderMonkey 路线（老 JSB）产出 `.jsm`/`.sm`，magic `0x53 0x6D` 之类，需 `js -D` 反汇编，遇得少但别误判成乱码。
- 解密后的 JS 常用 `esbuild`/`vite` 打包成 `index-<hash>.js`，`prettier`/`js-beautify` 格式化后按字符串搜逻辑。
- 若 JS 被 `javascript-obfuscator` 之类处理过，先找 `_0x` 数组与字符串解密函数，写小脚本还原字符串表，再读控制流。
- 动态兜底：hook JSB 的 `jsb.fileUtils.getStringFromFile` 或引擎脚本加载函数，打印真实内容，绕开静态解密。
- `node -e` 直接跑解密后的逻辑时注意 `cc` 全局不存在，需要打桩或只抽取校验函数单独跑。
- JSB 的 `jsb.fileUtils.getStringFromFile` 返回 JS 字符串，hook 时用 `Memory.readUtf8String(ptr, len)`，别把 UTF-8 字节长度当字符长度。
- 有的工程在 `.jsc` 外再包一层自定义异或，解密后仍是二进制，此时对照引擎源码里 `isXXTEAEncrypted` 的分支顺序复现。
- 被 `javascript-obfuscator` 处理过的脚本，`--string-array` 的索引表就是钥匙，先还原数组再读控制流。

### 资源格式：plist、ccbi、csb 与纹理

- `.plist` 分 XML 与 binary（`bplist00`）两种，`plistutil -i a.plist -o a.xml` 或 Python `plistlib` 直接互转。
- TexturePacker 的 plist 里有 `frames` 字典（每帧 `frame`/`offset`/`rotated`）和 `metadata.textureFileName`，据此可从大图切回小图。
- `.ccbi` 是 CocosBuilder 的二进制场景，头部含 `ccbi` 与版本号，属性以字符串+类型标签存，`strings` 常能直接看到键名与文本。
- `.csb` 是 Cocos Studio 2.x 的扁平二进制，节点树与属性同样可读，社区有 `csb2json` 类工具，或按 strings 里的键名手工定位。
- `.pvr`/`.pkm`/`.astc` 是压缩纹理，需 `PVRTexTool`/`astcenc` 解码后才是可视像素，隐写题必须先解码再分析。
- `.fnt` 是 BMFont 文本描述，配同名 `.png` 图集；文字内容可能编码在字符映射里而非直接可见。
- `.plist` 的 `data` 字段是 base64，解码后可能是字体、音频或纹理，用 `file` 判真实类型。
- 场景资源里的脚本回调（如 `clickEvents`）会记录脚本名/函数名，是定位业务逻辑的捷径。
- `.plist` 图集若 `metadata.format` 等于 2/3，说明不是 RGBA8888，切图前先确认像素格式再谈提取。
- `.csb` 节点树里 `Visible`/`Opacity` 为 0 的隐藏节点常藏题面文本，解析时不要按可见性过滤。
- 音频 `.mp3`/`.ogg` 也可能藏 flag（尾部附加数据或频谱），`binwalk` 扫一遍成本很低。

| 资源类型 | 关键字段 | 提取动作 |
| --- | --- | --- |
| `.plist` 图集 | `frames`、`metadata.textureFileName` | 按 frame/offset/rotated 三元组切图 |
| `.csb` 场景 | 节点树属性、`Text` 字段 | 导出全部字符串，含隐藏节点 |
| `.ccbi` 场景 | 头 `ccbi` + 属性表 | 先 strings 取键名，再按类型解析 |
| `.pvr`/`.astc` | 像素格式、mip 层数 | 解码成 RGBA 后再做隐写分析 |

```python
# 建 Creator 资源 uuid → 文件映射（依赖：无）
import json, os
root = "assets/main"
cfg = json.load(open(os.path.join(root, "config.json"), encoding="utf-8"))
for u, p, t in zip(cfg["uuids"], cfg["paths"], cfg["types"]):
    cand = [os.path.join(root, "import", u[:2], u + ".json"),
            os.path.join(root, "import", u[:2], u + ".bin"),
            os.path.join(root, "native", u[:2], u)]
    hit = next((c for c in cand if os.path.exists(c)), None)
    print(u, "->", p, "|", t, "|", hit or "MISS")
```

## 攻击链与解题流程

### Step 1 判引擎与脚本语言

**目的**：确定业务逻辑在脚本层还是 C++ 层，避免一上来就反汇编几十 MB 的 so。

**命令**：

```bash
unzip -l app.apk | grep -E "assets/|lib/" | head -40
find apk -name "libcocos2d*" -exec strings -n 6 {} + | grep -Ei "cocos2d-x v|lua|xxtea|jsb"
```

**失败分支**：若 apk 用了 split/obb，先合并 base 与 abi 分包再判；若 so 全被 strip 且无字符串，改从 `assets/` 的资源类型（`*.plist`/`*.csb`）反推引擎族，再按 Creator 或 3.x 原生两条路线走。

### Step 2 提取脚本与资源，判类型

**目的**：把 `assets/src`、`assets/import` 落盘并分类，得到可直接处理的明文/密文清单。

**命令**：

```bash
unzip -o app.apk -d apk && find apk/assets -type f | sed 's/.*\.//' | sort | uniq -c
for f in $(find apk -name "*.lua" -o -name "*.luac" -o -name "*.jsc"); do xxd -l 16 "$f"; done
```

**失败分支**：若脚本在 `assets/src/*.zip` 里，先 `7z x`；若是整体加密的 zip，用 `binwalk -e` 找内嵌偏移，或在内存里搜 zip 头 `PK\x03\x04` 后 dump。

### Step 3 解密或反编译到可读代码

**目的**：把密文/字节码变成能审的 Lua 或 JS 源码，拿到字符串与函数名。

**命令**：

```bash
xxd -l 16 assets/src/main.luac
luac5.1 -l -l assets/src/main.luac | head -40
java -jar unluac.jar assets/src/main.luac > main.lua
```

**失败分支**：若版本不匹配报错，换同版本 luac/反编译器；若是 XXTEA 密文，先按 Step 3b 用候选 key 试解；解出仍乱码则考虑改过 delta 的 XXTEA，改 delta 再试。

### Step 4 静态找不到就动态 dump

**目的**：绕过自研加密/反调试，直接拿引擎解密后的明文缓冲。

**命令**：

```bash
frida -U -f com.example.game -l hook_lua.js --no-pause
# hook_lua.js 内 hook luaL_loadbuffer(L, buf, size, name) 打印 buf/size
```

**失败分支**：无 root 时改用 `LD_PRELOAD` 劫持 `xxtea_decrypt` 或 `luaL_loadbuffer` 落盘；遇 `ptrace` 自锁先 patch 或 `frida --no-pause` 抢在检查前注入；跑在模拟器上崩则换真机/换 x86_64 镜像。

### Step 5 定位校验逻辑并求解

**目的**：从脚本里找到 flag 校验/生成路径，复现算法或直接提取 flag。

**命令**：

```bash
grep -rn "flag\|check\|verify\|input" assets/src/ | head -30
lua5.1 main.lua          # 在隔离目录复现，注意屏蔽网络与文件写
```

**失败分支**：若逻辑在 C++ 侧，回到 `libcocos2d*.so` 跟 `LuaStack::loadChunk` 的调用者；若校验依赖服务端，改从资源/存档里找预置 flag；若是图片隐写，转 `zsteg`/`binwalk` 路线。

### 步骤依赖与回退点

| 当前步骤 | 依赖上一步的产出 | 失败时的回退 |
| --- | --- | --- |
| Step 2 | Step 1 判出的引擎族与库名 | 回 Step 1，用资源后缀重判 |
| Step 3 | Step 2 的脚本清单与文件头 | 回 Step 2，检查二次打包 zip |
| Step 4 | Step 3 解出的模块入口名 | 无入口名则 hook 加载器全量 dump |
| Step 5 | Step 4 的明文脚本或 dump 路径 | 转 C++ 侧或服务端分析 |

## 常见变体与绕过

- **quick-cocos2d-x 明文工程**：Lua 完全不加密，入口是 `src/app/MyApp.lua`；判据是 `assets/src` 下文件头为 `1B 4C 75 61` 且 `luac -l` 可直接读。
- **XXTEA 整体加密 Lua**：整个文件（含头）被加密，长度 4 字节对齐；判据是首 16 字节熵高且 `luac -l` 报 “not a precompiled chunk”。
- **改 delta 的 XXTEA**：标准解密后仍是乱码；判据是换 key 无效但密文长度与标准布局一致，用 delta 扫描（`0x9E3779B9` 附近 ±0x1000）能试出可读头。
- **LuaJIT 字节码**：头为 `1B 4C 4A 02`；判据是 `unluac` 直接异常，而 `luajit -bl` 能列出指令。
- **Creator 2.x 加密 JS**：`.jsc` 实为 XXTEA(JS)，key 在 `main.js`；判据是解密后出现 `var`/`function` 且 `node --check` 通过。
- **Creator 3.x 模块化构建**：脚本散在 `src/chunks/*.js`，`cc.js` 只是运行时；判据是 `application.js` 里出现 `import` 与 chunk 名列表。
- **真 JSC 字节码**：平台相关、阅读成本高；判据是文件头非文本且 `jsc --dumpBytecode` 能出指令流，此时优先动态 dump 而非硬逆。
- **场景属性藏逻辑**：`.csb`/`.ccbi` 的属性里带脚本名与参数；判据是 `strings` 出 `onClick`、`callback` 等键名而脚本里搜不到对应实现。
- **资源二次打包（热更新 zip）**：`assets/src/*.zip` 里才是真脚本；判据是 `assets/src` 只有 zip 与 manifest，解开后出现完整 `src/` 树。
- **so 反调试 + 完整性校验**：attach 即崩或脚本解密失败；判据是 `strace` 见 `ptrace(PTRACE_TRACEME)`，绕过方式为 patch 返回值或 `LD_PRELOAD` 空实现。
- **split APK / AAB**：`base.apk` 缺 so 与部分资源；判据是 `unzip -l` 里没有 `lib/`，需合并 `split_config.*.apk`。
- **纹理/图集隐写**：逻辑正常但 flag 不在脚本里；判据是脚本无校验且 `binwalk` 无内嵌文件，转 `zsteg -a` 与 PVR 解码后分析。
- **Lua 源码混淆**：标识符被替换成 `l_1`/`a_b`；判据是代码结构完整但全无语义名，靠字符串常量与调用关系还原。
- **热更覆盖**：包内是旧脚本，运行期下载新版；判据是 `project.manifest` 的 md5 与 `assets/src` 实际文件不符。
- **双引擎共存**：apk 同时带 `libcocos2djs.so` 与 `libcocos2dlua.so`；判据是 `assets/` 下 js 与 lua 目录并存，按入口文件定主用哪套。
- **加密脚本 + 完整性校验**：改一个字节就崩；判据是 patch 后启动即退出，需同时 patch 校验函数。
- **资源整包加密**：`assets/src` 只有一个陌生文件；判据是 `binwalk` 见 `PK` 头但 unzip 失败，先解 XXTEA 再解压。

## 工具与脚本模板

- `unzip -o app.apk -d apk`：标准解包，保留目录结构，后续所有路径以 `apk/` 为根。
- `apktool d -r -s app.apk`：只解资源与清单，`-r` 跳过 dex 反编译，省时间。
- `7z l assets.zip` / `7z x`：处理二次打包的 zip，能列加密条目名。
- `binwalk -eM firmware.bin`：找内嵌 zip/图片偏移，`-M` 递归但注意别在超大文件上跑。
- `xxd -l 32 file`：判文件头，配合 `file` 使用，比 `hexdump` 更直观。
- `luac5.1 -l -l main.luac`：反汇编并带常量表/行号，用于确认版本与逻辑。
- `java -jar unluac.jar main.luac`：Lua 5.1 反编译首选，输出可直接读的源码。
- `luajit -bl main.luac`：LuaJIT 字节码反汇编，`-b` 是 dump，`-l` 带行号。
- `plistutil -i a.plist -o a.xml`：binary plist 转 XML，或反向转换。
- `strings -a -n 5 libcocos2dlua.so | grep -i xxtea`：抓加密相关符号与 key 候选。
- `rabin2 -zz libcocos2djs.so`：提取字符串并带偏移，便于在 Ghidra 里跳转。
- `frida -U -f pkg -l hook.js`：动态 hook 脚本加载/解密函数，绕开静态加密。
- `gdb -p <pid>` + `dump memory`：无 Frida 时的兜底，断在 `memcpy` 后 dump 明文区。
- `zsteg -a img.png`：PNG 隐写排查，覆盖 LSB 与通道组合。
- `nm -D --defined-only libcocos2dlua.so`：看导出符号里 `luaL_*`、`xxtea_*`，确认绑定层与解密入口。
- `readelf -p .comment libcocos2d.so`：读编译器版本串，辅助判断构建工具链与优化级别。
- `rg -a "xxtea|XXTEA" .`：在二进制与资源里全文搜，比逐文件 strings 更省事。
- `plistutil -i a.plist -o a.xml` 配合 `python -c "import plistlib..."`：批量转换图集元数据。

最小可复制脚本：给定候选 key 列表，批量试解 XXTEA 脚本并只打印“解出合法头”的结果。

```python
# 依赖：无（纯标准库）。用法：python xxtea_try.py enc.jsc key1 key2 ...
import struct, sys
DELTA = 0x9E3779B9
def xxtea_dec(data, key):
    k = list(struct.unpack("<4I", key.ljust(16, b"\0")[:16]))
    n = len(data) // 4
    v = list(struct.unpack("<%dI" % n, data))
    rounds, total = 6 + 52 // n, (6 + 52 // n) * DELTA
    y = v[0]
    while total:
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - ((((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (k[(p & 3) ^ e] ^ z))) & 0xFFFFFFFF)) & 0xFFFFFFFF
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - ((((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (k[e] ^ z))) & 0xFFFFFFFF)) & 0xFFFFFFFF
        y = v[0]
        total = (total - DELTA) & 0xFFFFFFFF
    return struct.pack("<%dI" % n, *v)

def ok(b):
    return b.startswith(b"\x1bLua") or b.lstrip()[:4] in (b"var ", b"func", b"(fun", b"// ")

blob = open(sys.argv[1], "rb").read()
for key in [a.encode() for a in sys.argv[2:]]:
    for off in (0, 16):
        out = xxtea_dec(blob[off:], key)
        if ok(out):
            print("HIT", key, "offset", off, out[:60])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `unluac` 报 “not a precompiled chunk” | 字节码是 5.3/LuaJIT，工具只认 5.1 | 先读头字节选对应版本工具，不要盲试 |
| 解密后仍是乱码 | 没跳过 16 字节签名，或 key 不对 | 分别试 offset 0/16，并用头部 magic 校验 key |
| `config.json` 的 uuid 找不到文件 | uuid 被压缩重编码，或资源在子 bundle | 按 `paths` 数组顺序对齐，检查所有 `assets/*/config.json` |
| `.jsc` 按 JSC 字节码分析半天无果 | 实际是 XXTEA 包裹的 JS 源码 | 解密后 `node --check` 验证是否文本 |
| 解出的 Lua 尾部有脏字节 | XXTEA 填充未按长度截断 | 以 `luac -p` 通过为准，尾部多余字节丢弃 |
| key 候选一堆但都不对 | 取到的是 sign 或无关字符串 | xref 到 `setXXTEAKeyAndSign` 实参，或 hook 取运行期值 |
| 动态 dump 只抓到第一块 | 只 hook 了入口，漏 `require` 的子模块 | hook 所有加载路径，按文件名落盘去重 |
| 只看 base.apk 缺 so | split APK / AAB 分包 | 合并 `split_config.*.apk` 后重新提取 |
| 把 `.jsc` 当 JS 直接跑 | 未解密或解出半成品 | 先 `node --check`，失败回到解密步骤 |
| 图集切图全部错位 | 忽略 `rotated` 与 `offset` 字段 | 按 frame/offset/rotated 三元组切 |
| 反编译代码缺函数 | 模块被拆包或动态 `require` | 沿 require 链补齐或运行时 dump 全量 chunk |
| 存档路径找不到 | Creator 用 `sys.localStorage` 落盘 | 去应用私有目录找 localStorage 文件 |

- 验证：解出的 Lua 能被同版本 `luac -p` 通过语法检查，才算反编译成功；报错说明版本或截断有问题。
- 验证：XXTEA 解密结果前 4 字节为 `1B 4C 75 61`（Lua）或可读 JS 开头，才算 key 正确；仅“看起来不像乱码”不算。
- 验证：`config.json` 中每个 `uuids[i]` 都能在 `import/` 或 `native/` 找到对应文件，才算映射建对。
- 验证：动态 dump 出的 buffer 长度与脚本文件大小一致（或为其明文长度），才算抓全。
- 验证：本地复现脚本能对已知输入输出预期结果，才算真正还原算法，而不是只抄到常量。
- 验证：动态 hook 打印的每个脚本路径都能在本地找到同名文件，才算 dump 覆盖全量模块。

## 进阶方向

- 自研 XXTEA 变体（改 delta、改轮数、改分组序）的自动识别：写扫描器对密文做头部约束求解，代替手工试 key。
- Creator 3.x 的 `.cconb` 压缩序列化格式解析：对照引擎源码的 `CCON` 读写实现，做通用导出器。
- Lua 5.3/5.4 字节码与 LuaJIT 2.1 的反编译覆盖率对比：以同一 CTF 题双版本编译，量化工具差异。
- 纹理隐写的系统化排查：PVR/ASTC 解码后做通道统计与 LSB 熵分析，替代逐张 `zsteg`。
- JSB 引擎侧 hook 框架：统一 hook `getStringFromFile`、脚本加载、`xxtea_decrypt`，一键 dump 全部明文。
- 反调试 so 的自动化 patch：识别 `ptrace`/`/proc/self/maps` 检查点并生成 patch 脚本，减少手工。
- 资源热更新链的中间人分析：抓 `project.manifest` 的下载请求，比对哈希定位被替换的脚本。
- Lua 虚拟机定制的识别：改 opcode 顺序或删调试信息后，用标准 luac 与目标二进制的指令分布做统计对比。

## 参考来源

- Cocos2d-x 官方仓库：https://github.com/cocos2d/cocos2d-x （访问于 2026-12-13）
- Cocos2d-x 官方文档：https://docs.cocos2d-x.org/ （访问于 2026-12-13）
- Cocos Creator 引擎仓库：https://github.com/cocos/cocos-engine （访问于 2026-12-13）
- Cocos Creator 手册：https://docs.cocos.com/creator/ （访问于 2026-12-13）
- Lua 5.1 参考手册：https://www.lua.org/manual/5.1/ （访问于 2026-12-13）
- LuaJIT 项目主页：https://luajit.org/ （访问于 2026-12-13）
- unluac 项目页：https://sourceforge.net/projects/unluac/ （访问于 2026-12-13）
- Frida 文档：https://frida.re/docs/home/ （访问于 2026-12-13）
- XXTEA 算法说明：https://en.wikipedia.org/wiki/XXTEA （访问于 2026-12-13）
