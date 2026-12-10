---
title: "CTF Reverse - React Native 应用：Hermes 字节码与原生桥"
categories: ["reverse"]
topics:
  - "Hermes 字节码格式"
  - "JS bundle 提取"
  - "原生桥与 NativeModule"
  - "移动端资源容器"
signals:
  - "APK/IPA 里出现 `index.android.bundle` 或 Hermes 魔数"
  - "字符串里有 `NativeModules`/`__turboModuleProxy`"
  - "题面是手机 App 但逻辑不在 Java/Kotlin 层"
  - "有 `libhermes.so` 或 `libjsc.so`"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - React Native 应用：Hermes 字节码与原生桥

> **适用版本**：React Native 0.60 以上（Hermes 自 0.64 起在 Android 默认开启）、Hermes bytecode 版本字段 v74–v96 需实测、hbctool 0.1.x、hermes-dec 1.x、Frida 16.x
> **最后更新**：2026-12-10
> **覆盖**：RN 应用的资源结构、字节码怎么读、桥接面怎么找
> **参考**：reactnative.dev 官方文档、facebook/hermes 仓库及其 doc 目录、hbctool 与 hermes-dec 项目页、Frida 官网

**与既有文章的分工**：本文只停在 JS bundle 与桥接面这一层，dex 多包与 ClassLoader 的细节交给 `reverse-android-dex-multidex.md`，运行时 hook 与注入脚本交给 `reverse-frida-hooking.md`。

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

**信号一：包体里出现 bundle 资源**
APK 解开后 `assets/` 下同时存在 `index.android.bundle`，常伴随 `assets/` 里的字体与图片；iOS 包内是一个 `main.jsbundle`，位置在 `Payload/*.app/` 根目录或子目录。只要看到这两个文件名，基本可以先判定逻辑主体在 JS 层，Java/Kotlin 只剩壳与桥。

**信号二：文件头是 Hermes 魔数**
用 `file` 看往往只报 `data`，用 `xxd -l 16` 能看到固定 4 字节魔数紧跟一个 u32 版本号。相反，纯文本 bundle 开头是 `var`、`!function` 或 `(function`，`file` 会识别为 `JavaScript source`。魔数命中的那一刻，`strings` 直接搜 flag 就不再有效，必须按字节码结构处理。

**信号三：字符串表里露出桥接名字**
对 so 或 dex 做 `strings`，能看到 `NativeModules`、`__turboModuleProxy`、`getConstants`、`ReactMethod` 这类符号。这些符号说明 JS 与原生之间有显式调用面，校验逻辑很可能各算一半。

**信号四：App 逻辑不在 dex 里**
jadx 打开后 `MainActivity` 极短，只有 `ReactActivity` 与 `getMainComponentName()`，其余类都是 RN 的框架类。此时继续翻 dex 的收益很低，应立刻转向 bundle。

**信号五：so 里有 JS 引擎**
`lib/arm64-v8a/` 下出现 `libhermes.so`、`libhermes-executor.so` 或 `libjsc.so`。有引擎 so 说明字节码是被解释执行的，逻辑的原始形态是 JS 而非机器码，优先走"还原 JS"而不是"逆汇编"。

Triage 决策（按序命中即停）：

1. 先 `unzip -l` 确认 bundle 存在，并 `xxd` 判型，得到"文本 / Hermes 字节码"二选一。
2. 文本 JS 直接格式化后搜 `check`、`flag`、`verify` 等入口词。
3. Hermes 字节码先跑 `hbctool disasm` 拿可读清单，再决定是否 `hbc-decompiler` 整体还原。
4. 找到 `NativeModules.<Name>` 调用后，用模块名回搜 dex 与 so。
5. 两侧都拿不到完整算式时，改用 Frida 在桥接函数上打日志，把运行期的入参出参抓下来。

## 核心知识点

### 1. bundle 定位与格式判定

Android 侧的 bundle 被打进 APK 的 `assets/`，标准名是 `index.android.bundle`，部分构建会改成 `index.android.bundle.js` 或放进 `assets/www/`。iOS 侧叫 `main.jsbundle`，在 `Payload/App.app/` 下。判型不要依赖扩展名，务必读前 16 字节：Hermes 文件头是固定魔数加版本号，纯文本则直接是 ASCII 的 JS 源码。

```
# 1) 先看归档里有没有 bundle 资源
unzip -l app.apk | grep -Ei 'assets/|bundle|jsbundle'
unzip -p app.apk assets/index.android.bundle > index.android.bundle
# 2) 判型：纯文本还是 Hermes 字节码
file index.android.bundle
xxd -l 32 index.android.bundle
# 文本 JS 以 var / !function / (function 开头，肉眼可读
# Hermes 首 4 字节是固定魔数，紧跟 u32 版本号，其余字段全为小端
```

失败分支：`unzip -l` 里没有 bundle 但 App 明显是 RN 时，检查是否用了 RAM bundle（`index.android.bundle` 被拆成多个 `*.js` 分片）或资源被放在 `assets/` 以外的加密容器中，此时要先找加载器代码。

### 2. Hermes 字节码的三块结构

`BytecodeFileHeader` 之后是 `function_headers` 数组，每条记录给出该函数指令流在文件中的起点与长度；再往后是字符串表（`string_table` 与 `string_storage`，短字符串另有 SmallStringTable）与指令流本体。定位 flag 线索的第一步永远是 dump 字符串表，因为常量、模块名、错误提示都在这块。

```
# BytecodeFileHeader 里最该先看的字段（小端，偏移随版本变动需实测）
# 0x00 u32 magic            0x08 u32 version
# 0x0C u8[20] sourceHash    0x20 u32 fileLength
# 0x28 u32 functionCount    0x34 u32 stringCount
# 0x38 u32 identifierCount  0x3C u32 stringStorageSize
# 之后是 function_headers 数组，每条给出指令流起点与长度
hbc-disassembler index.android.bundle --string-table
hbctool disasm index.android.bundle ./out
```

失败分支：`hbc-disassembler` 报版本不支持时，说明字节码版本高于工具支持范围，改用 `hbctool` 的 metadata 输出人工读表，或先 `strings -el`（UTF-16）粗扫一遍常量。

### 3. 转回可读代码

有两条路：其一是 `hbctool disasm` 展开成可编辑的指令清单，改完再 `asm` 回装，适合精准改一个比较或跳转；其二是 `hermes-dec` 的 `hbc-decompiler` 直接把字节码还原成 JS，适合整体阅读。改完字节码必须重打包并重新签名，否则安装器直接拒装或运行时校验失败。

```
hbctool disasm index.android.bundle ./out       # 展开成 instructions.hasm + metadata
vim ./out/instructions.hasm                     # 改跳转、改常量、插打印
hbctool asm ./out ./index.patched.bundle        # 重新汇编回字节码
hbc-decompiler index.android.bundle > index.js  # hermes-dec：字节码还原成 JS
zipalign -f 4 app.apk app-aligned.apk           # 回填 assets 后重新对齐
apksigner sign --ks debug.keystore app-aligned.apk
```

失败分支：`hbctool asm` 回装后 App 启动即崩溃，多半是 metadata 里的校验和或偏移未同步更新，先看 `hbctool` 的 metadata 输出是否被手工改坏，再考虑只做"改常量不改长度"的最小改动。

### 4. JS 层混淆

RN 的商业混淆器通常在 bundle 里放一个字符串数组，再用带偏移的取值函数与运行时 `Function` 构造把关键指令拼出来。静态读只能看到 `_0x` 开头的标识符与一堆编码后的字符串，直接照抄会算错一步。

```
// 典型结构：字符串表 + 索引偏移 + 运行时拼指令
const _0x5f2a = ['\x63\x68\x65\x63\x6b', '\x66\x6c\x61\x67'];
const _0xd1 = (i) => _0x5f2a[i - 0x10];          // 偏移取值
Function('a', 'return ' + _0xd1(0x11))(input);   // 运行时才成型
// 应对：node --inspect-brk 单步，到 Function 构造前把参数打印出来
node --inspect-brk=9229 ./index.patched.js
```

失败分支：bundle 依赖 RN 运行时（`require('react-native')`）无法直接跑在 node 里时，用 Frida 在 `HermesRuntime::evaluateJavaScript` 或引擎的 `execute` 处下钩，直接拿运行时字符串。

### 5. 原生桥与 NativeModule

旧架构走 `NativeModules.<Name>.<method>`，模块名是 `ReactPackage` 注册时的键，方法在 Java 侧必须带 `@ReactMethod`；新架构走 `global.__turboModuleProxy('<Name>')`，常量由 `getConstants` 或 TurboModule 的 spec 提供。桥接面就是"名字 → 实现"的映射表，顺着模块名搜 dex 能定位到类，搜 so 能定位到 JNI 符号。

```
// JS 侧出现的三种取模块方式
import { NativeModules } from 'react-native';
NativeModules.Checker.check(input);         // 旧架构：模块名即 Registry 里的键
global.__turboModuleProxy('Checker');       // 新架构：TurboModule 入口
// Java 侧的对应实现
@ReactMethod public void check(String s, Promise p) { ... }
```

失败分支：全局搜模块名只命中 JS 侧字符串时，说明名字被混淆成了短名，去 `ReactPackage` 的 `createNativeModules` 返回值或 `getModules()` 里读注册时的真实键名。

### 6. CTF 实战：两半算式合并

常见出题法是 flag 校验被劈成两半：JS 里解出前半段或算出中间态，原生里用中间态算后半段并比对。三步走最稳——先在 bundle 里找到校验调用点，再顺着模块名进 dex/so 找实现，最后把两侧算式按数据流拼起来。下面是把字符串表整块拉出来找线索的骨架。

```
import struct
b = open('index.android.bundle', 'rb').read()
magic, ver = struct.unpack_from('<II', b, 0)
n_str, n_ident, storage = struct.unpack_from('<III', b, 0x34)
print(hex(magic), ver, n_str, n_ident, storage)   # 先确认版本与表规模
# StringTable 存 (offset,len) 指向 stringStorage，SmallStringTable 直接内联
# 切片起点随版本变化：先用 hbctool 的 metadata 校正，再逐条 decode
```

失败分支：按固定偏移切片读出乱码时，说明该版本的头部字段顺序或对齐已变，放弃手算偏移，改用 `hbctool disasm` 的 metadata 输出当作唯一真相。

## 攻击链与解题流程

### Step 1：定位资源并判型

**目的**：确认 bundle 的形态，决定后续是走格式化还是走字节码工具链。

**命令**：

    unzip -l app.apk | grep -Ei 'assets/|bundle'
    unzip -p app.apk assets/index.android.bundle > a.hbc
    file a.hbc && xxd -l 32 a.hbc

**失败分支**：资源名被改过就按体积筛（bundle 通常几百 KB 到数 MB），`unzip -l` 排序后取最大的几个无扩展名文件逐个试头。

### Step 2：把字节码变成可读文本

**目的**：拿到能搜索、能定位函数的 JS 或指令清单。

**命令**：

    hbctool disasm a.hbc ./out
    hbc-decompiler a.hbc > a.js
    grep -nE 'check|verify|flag' ./out/instructions.hasm | head

**失败分支**：反编译器对高版本字节码失效时，退一步只用 `--string-table` 输出，靠字符串表与指令流中的常量交叉定位关键函数。

### Step 3：跑起来做动态观测

**目的**：让混淆代码自己把明文吐出来，避免硬啃字符串数组。

**命令**：

    frida -U -f com.example.ctf -l hook_bridge.js --no-pause

**失败分支**：App 有 Frida 检测时，先改包名或换注入方式（spawn 改 attach），必要时在 native 层 hook `pthread_create` 观察检测线程。

### Step 4：顺桥接名进 dex 与 so

**目的**：拿到 JS 调用对面的实现体，补全另一半算式。

**命令**：

    grep -rn "Checker" jadx_out/ | head
    strings -a lib/arm64-v8a/libapp.so | grep -i -E 'check|flag'

**失败分支**：模块名是混淆短名时，从 `ReactPackage` 注册处反查键名，或直接在 so 里搜 `ReactMethod` 相关符号名。

### Step 5：合并算式并验证

**目的**：把两半逻辑接成一条可复现的输入输出链，产出 flag。

**命令**：

    python3 solve.py --js-half "..." --native-half "..."

**失败分支**：两侧都"看起来对"但结果不符时，检查数据在中转时的编码（Base64、UTF-16、字节序）以及原生侧是否还做了一次加盐哈希。

## 常见变体与绕过

- 新架构（TurboModule + JSI）应用：`NativeModules` 直接取不到，改从 `__turboModuleProxy` 与 `getConstants` 入手，模块名常在生成的 spec 文件里。
- RAM bundle / 多 bundle：入口只有 `index.android.bundle` 的一小段，真实逻辑在编号分片里，按 `__d` 定义顺序还原模块树。
- 自定义文件头：魔数被改过的 Hermes 变体，先用已知版本的正常样本做字节对比，定位被改的字段再改回来。
- 逻辑全下沉到 so：JS 只剩一次 `NativeModules.X.run()`，此时按 native 逆向处理，Hermes 只作为调用入口。
- 反调试与完整性校验：so 里对 `/proc/self/maps`、`frida-server` 进程名做检查，先 patch 检测函数再注入。
- iOS FairPlay 加密的 `main.jsbundle`：若包体来自 App Store，bundle 本身是加密的，需要先在设备上 dump 解密后的镜像。

## 工具与脚本模板

**模板一：一键解包并判型**（参数 `$1` 是 APK 路径，输出到 `./work`）

    mkdir -p work && unzip -o -q "$1" -d work
    f=$(find work/assets -type f -size +100k | head -1)
    file "$f"; xxd -l 32 "$f"

`-size +100k` 用来过滤掉图片与字体等小资源，`find` 取第一个大文件通常就是 bundle。

**模板二：字节码往返改指令**（`$1` 是 `.hbc` 文件）

    hbctool disasm "$1" ./asm_out
    grep -n "CALL" ./asm_out/instructions.hasm | head
    hbctool asm ./asm_out ./patched.hbc

`disasm` 产出 `instructions.hasm` 与 `metadata.json`，改完只动 `instructions.hasm`，`asm` 会用同一份 metadata 回装。

**模板三：字符串表批扫 flag 候选**（Python，需先按版本校正偏移）

    import re, struct
    b = open('index.android.bundle', 'rb').read()
    raw = b[: min(len(b), 8192 * 1024)]
    for s in re.findall(rb'[\x20-\x7e]{6,}', raw):
        t = s.decode('ascii', 'replace')
        if any(k in t.lower() for k in ('flag', 'check', 'verify')):
            print(t)

粗扫只能抓到 ASCII 常量，UTF-16 常量补一遍 `strings -el`，两者合起来才是完整的字符串表视图。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 Hermes 字节码当文本 JS 搜 | `grep flag` 零命中但文件里明显有逻辑 | 先 `xxd -l 32` 判魔数，命中就换 `hbctool` 工具链 |
| 直接改 bundle 后不重签 | `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 回填后必须 `zipalign` 再 `apksigner sign` |
| 只改指令不改 metadata | 改完启动即崩或行为不变 | 同步更新偏移与校验和，或只做等长改动 |
| 以为 `NativeModules` 一定存在 | 运行时报 `undefined is not an object` | 新架构下改用 `__turboModuleProxy` 或 spec 生成的模块对象 |
| 混淆字符串表按写入顺序读 | 解出的字符串语义错乱、算式对不上 | 数组常被 slice/rotate，先定位数组重排的那几行 |
| 两侧算式直接拼接 | 各自单测都对，合起来结果错 | 检查中转编码（Base64/UTF-16/字节序）与是否二次哈希 |

## 进阶方向

- 自写 Hermes 字节码解析器：按版本维护头部字段表，做到不依赖工具也能读任意版本的函数表。
- 指令流级别 patch：在 Hermes 的 `CALL`/`JMP` 语义上做无源码插桩，实现不重打包的逻辑改写。
- JSI HostObject 逆向：识别绕过桥接、直接从 C++ 暴露给 JS 的对象，这类调用不经过 `NativeModules`。
- 引擎级 hook：在 `HermesRuntime` 的执行入口下钩，一次性拿到所有被求值的 JS 源码。
- 构建产物比对：同一 App 的多个版本之间做 bundle 差分，快速定位新增的校验逻辑。

## 参考来源

1. React Native 官方文档 https://reactnative.dev/docs/getting-started 访问于 2026-12-10
2. facebook/hermes 仓库 https://github.com/facebook/hermes 访问于 2026-12-10
3. Hermes 字节码文档目录 https://github.com/facebook/hermes/tree/main/doc 访问于 2026-12-10
4. hbctool 项目页 https://github.com/bongtrop/hbctool 访问于 2026-12-10
5. hermes-dec 项目页 https://github.com/P1sec/hermes-dec 访问于 2026-12-10
6. Frida 官网 https://frida.re/ 访问于 2026-12-10
