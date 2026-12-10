---
title: "CTF Reverse - Android OAT/VDEX 与 ART 运行时产物逆向"
categories: ["reverse"]
topics:
  - "OAT 文件结构与 Quick 代码"
  - "VDEX 的 dex 提取"
  - "ART 内联导致的方法丢失"
  - "多 dex 与 CompactDex"
signals:
  - "附件是 .oat/.vdex/.odex 或整个 app 目录"
  - "APK 里 dex 明显被抽空（stub）或数量对不上"
  - "字符串出现 art::、oatdata、dex2oat"
  - "题目要求还原被内联/去符号的真实逻辑"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Android OAT/VDEX 与 ART 运行时产物逆向

> **适用版本**：Android 8.0–14 的 ART 产物（OAT 版本号从 124 起，具体数字需实测/按版本表核对）；vdexExtractor 与 jadx 1.4+，dex2oat 参数随 AOSP 版本变化
> **最后更新**：2026-12-10
> **覆盖**：ART 产物格式、反编译路径、内联与去符号的对抗、CTF 常见形态
> **参考**：AOSP art 源码树、dex2oat 官方文档、vdexExtractor 与 jadx 仓库、Android 开发者文档

**与既有文章的分工**：常规 APK/dex 逆向、dex 拆分与多 dex 合并见 `reverse-android-dex-multidex.md`；本文只处理 oat/vdex/cdex 这类 ART 运行时产物，以及内联、去符号对还原逻辑的影响。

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

**信号一：附件不是 APK 而是裸 ART 产物**
目录里出现 `.oat`、`.vdex`、`.odex`，或直接给出 `/data/app/.../oat/arm64/base.oat` 这种完整 app 目录。先 `file` 与 `xxd -l 16` 看魔数：`oat\n`、`vdex`、`dey\n`（老式 odex）三者处理路径不同。若同时附带 `base.vdex`，dex 大概率能原样抽出来。

**信号二：APK 里的 dex 被抽空**
`unzip -l base.apk` 里 `classes.dex` 只有几 KB，jadx 打开后每个方法体都是 `throw new RuntimeException("Stub!")` 或直接 `return`。这通常是加固壳或 ROM 预编译留下的空壳，真实实现要么在 oat/vdex，要么在 `lib*.so`。

**信号三：字符串里出现 ART 痕迹**
`strings -a base.oat | grep -i 'art::\|oatdata\|dex2oat\|OatHeader'` 命中，说明这是 dex2oat 的产物而非普通 ELF。带 `art::` 前缀的符号名往往直接暴露运行时版本，也提示这里存在内联后的 Quick 代码。

**信号四：题目要求还原"被内联/去符号"的逻辑**
题干出现"小方法被合并""符号被剥离""找不到 Java 方法"等描述。内联是 dex2oat 的默认优化，它不改动 dex 本身，但会让仅拿到 oat 的人看不到独立的方法体——所以第一步永远是判断 dex 是否还在产物里。

**信号五：多 dex 或系统类缺失**
APK 里 `classes.dex` 到 `classesN.dex` 数量对不上，或某个类在 jadx 里只显示签名、没有方法体。此时要检查是否走了 compact dex（`cdex` 魔数），以及被调用的方法是否来自 `boot.art`/`boot.vdex` 中的系统类。

Triage 决策（按序命中即停）：
1. 有 `.vdex`：先 `vdexExtractor --deps` 抽 dex，再 jadx，能反编译就停在静态层。
2. 只有 `.oat`：看 OatHeader 的 `dex_file_count` 与 `instruction_set`，再从内嵌段或同目录 vdex 找 dex。
3. 魔数是 `cdex`：先转成标准 dex（或连 vdex 一起喂工具），否则 jadx 直接报错。
4. dex 被抽空且无 vdex：转 native，在 `lib*.so` 里查 `JNI_OnLoad` 与 `RegisterNatives`。
5. 以上全空：用 frida spawn 抓 `dlopen`、`RegisterNatives` 与二次加载的 dex，动态定位。

## 核心知识点

### 1. OAT 头：oat 魔数、oatdata 段与 OatHeader

OAT 文件是 ELF 外壳包着 ART 自己的一段数据：文件开头是 4 字节 `oat\n` 魔数，紧跟 4 字节版本串（如 `124`），之后才是 `OatHeader`。`OatHeader` 的 `adler32_checksum` 覆盖 header 之后的数据，`instruction_set` 决定 Quick 代码的 ABI（arm/arm64/x86/x86_64），`dex_file_count` 与 `oat_dex_files_offset` 指向 `OatDexFile` 表。
每个 `OatDexFile` 记录对应 dex 的位置、checksum 与类定义偏移，这是把 oat 与 dex 对上的唯一桥梁。数据段以 `oatdata` 命名（放 OatHeader 与 dex 元数据），代码段以 `oatexec` 命名（放 Quick 代码），用 `readelf -S -s` 能看到这两个符号落在 `.rodata`/`.text` 里。
版本串与 Android 版本强相关：常见对应为 124≈Android 8.0、138≈Android 9、170≈Android 10，但厂商 ROM 会改，务必"按版本表核对"并实测字段布局。

```python
import struct
d = open("base.oat", "rb").read()
assert d[:4] == b"oat\n"                    # 魔数
ver = d[4:8].split(b"\x00")[0].decode()     # 版本串，如 "124"
adler, isa, feat, n_dex, dex_off = struct.unpack_from("<IIIII", d, 8)
print("ver", ver, "isa", isa, "dex_count", n_dex, "oat_dex_off", hex(dex_off))
# adler32_checksum 覆盖 header 之后的数据，改过文件必然失效
```

失败分支：`oat\n` 之后不是可打印版本串而是 `dey\n` → 这是老式 odex，按 odex 流程处理；魔数完全不符则多半被压缩或加密过，先 `binwalk` 或 `7z` 拆一层。

### 2. VDEX：vdex 魔数、dex 段与 verifier_deps

VDEX 是 dex2oat 的伴生产物：magic 为 `vdex`，后接版本串（`010`/`019`/`021` 一类，随 Android 版本变化），`VdexHeader` 记录 dex 段的数量与每段偏移/大小，另含 `verifier_deps` 段（记录哪些类被校验、依赖哪些方法）和 quickening info 段。
Android 8 起，dex 的真实字节通常就躺在 vdex 里且未压缩，所以 `vdexExtractor` 能原样 dump 出来。这是 CTF 里最省事的一条路：抽到 dex 就回到 jadx 的主场，完全不必读 Quick 代码。
注意 `verifier_deps` 只是元数据，抽不出 dex 时它不能替代；同时它也是判断"方法是否被优化/内联"的旁证。

```bash
xxd -l 64 base.vdex            # 76 64 65 78 = "vdex"，后接版本串如 "019"
# VdexHeader: dex 段数 + 每段 off/size + verifier_deps 段，字段顺序按版本核对
vdexExtractor -i base.vdex -o work/ --deps
vdexExtractor -i base.oat  -o work/ --deps   # dex 内嵌在 oat 时同样适用
jadx -d out/ work/classes.dex
```

失败分支：`dex_file_count` 为 0 或只抽出 verifier_deps → dex 不在 vdex，回 oat 的 `.rodata` 里找内嵌段，或确认 APK 本身是否根本没被抽空。

### 3. Quick 代码、invoke 的 vtable 索引与 ArtMethod

ART 把 Java 方法编译成 Quick 代码，用的是一套自定义调用约定：第一个参数是 `ArtMethod*`，`this` 与其余参数排在后面，和 Java 语义已经脱钩。虚调用在 Quick 代码里表现为 `bl` 到 `art_quick_invoke_virtual` 一类桩，桩内部再按对象头的 class 指针取 vtable/IMT 表项，表项索引来自 `ArtMethod::method_index_`，而**不是**调用点上的立即数。
这正是 IDA 里只能看到一堆桩调用、看不到"调用了哪个 Java 方法"的原因：方法名只存在于 dex 的 `method_ids` 与 `OatDexFile` 的 method bss 表里，Quick 代码本身不留符号；要恢复语义必须拿 `dex_method_index_` 回查 dex，而 `entry_point_from_quick_compiled_code_` 是方法真正的执行入口，也是静态分析与动态 hook 的共同锚点。

```c
struct ArtMethod {                 // 字段名以 art 源码为准，布局随版本变化
  GcRoot<mirror::Class> declaring_class_;
  uint32_t access_flags_;          // 含 native 位，可判断是否 JNI
  uint32_t dex_code_item_offset_;
  uint32_t dex_method_index_;      // 回指 dex 的 method_ids 下标
  uint16_t method_index_;          // vtable / IMT 索引
  struct PtrSizedFields {
    void* entry_point_from_quick_compiled_code_;  // Quick 代码入口
  } ptr_sized_fields_;
};
```

失败分支：`entry_point_from_quick_compiled_code_` 指向 `art_quick_to_interpreter_bridge` 一类桩 → 该方法未被 AOT 编译，逻辑在解释器里，静态反编译拿不到，只能改用 FART/trace 类工具跑起来。

### 4. 内联与去符号：dex2oat 选项与字符串找回

`dex2oat` 的 `--compiler-filter` 决定优化力度：`verify` 只做校验几乎不生成代码，`quicken` 保留结构，`speed` 与 `speed-profile` 才是默认的激进内联。被内联的小方法不会留下独立的 Quick 代码块，但 **dex 里的方法体仍在**——所以只要抽得出 dex，jadx 依然能看到全部方法；只有"手上仅剩 oat、dex 已被裁掉"时，内联才真正造成方法丢失。
`--debuggable` 会让产物退化成可调试、解释执行的形态，结构最完整，是复现题的标准参数。反过来，判断题目是否被内联过，就看 oat 里方法的独立 Quick 代码是否存在，以及 `--compiler-filter` 的取值。
字符串找回：常量若在 dex 字符串池里被索引重排（`kNoIndex` 一类），静态 `strings` 往往仍能命中；Quick 代码里的字符串通过寄存器相对的 literal 引用加载（arm64 常见 `ldr xN, [x28, #off]`，具体寄存器需实测），把该地址按 `mirror::String` 解析（长度 + UTF-16 数据）即可还原。

```bash
dex2oat --help 2>&1 | grep -i 'compiler-filter'   # 选项名随版本变化，需实测
# 结构最完整：只校验、不内联，方法留在 dex 里可直接 jadx
dex2oat --dex-file=classes.dex --oat-file=out.oat \
         --compiler-filter=verify --debuggable
# 关闭内联（参数名按版本核对）
dex2oat --dex-file=classes.dex --oat-file=out.oat \
         --compiler-filter=speed --no-inline-from=classes.dex
```

失败分支：dex 已被 strip 且 literal 指向的 image 空间在文件里没有映射 → 需要把 `boot.art` 一起加载进 IDA，否则只能读到偏移、读不到内容。

### 5. CompactDex 与 boot.art/boot.vdex

CompactDex（魔数 `cdex`）是 dex2oat 为省内存做的变体：它把 string/type/proto/method/field 的 id 区挪进一块"共享数据段"，多个 cdex 指向同一份 shared data，因此**单个 cdex 文件并不自洽**，jadx 不能直接读，必须先转成标准 dex 或连同 vdex 一起处理。
apex 化之后（Android 10+），系统类被预编译进 `/apex/com.android.art/javalib/boot.art` 与 `boot.vdex`（更早的版本在 `/system/framework/`），app 的 base.oat 只引用不复制。题目若要求还原某个 `java.*`/`android.*` 方法的真实逻辑，要去 boot 产物里找，而不是死磕 app 的 oat。
判断方法：cdex 的 header 里有 `shared_data_size` 与 `data_off`，若共享段大小为 0 或越界，说明文件被裁过。

```python
d = open("classes.cdex", "rb").read()
assert d[:4] == b"cdex"                      # 63 64 65 78
ver = d[4:8].split(b"\x00")[0].decode()      # "001"/"002"
# CompactDexHeader 含 shared_data_size 与 data_off，id 区在共享段里
# 单文件不自洽：确认同目录有 .vdex 或 boot.vdex 再做转换
print("cdex", ver, "size", len(d))
```

失败分支：cdex 的共享数据段被裁掉 → 单文件无法还原 id 表，必须连同同目录 vdex 或 `boot.vdex` 一起交给转换工具，否则抽出来的 dex 会缺字符串表。

### 6. 实战链路：APK → dex → jadx → flag 比较点 → 回退 native

标准链路：解包 APK 取 `classes*.dex` → jadx 反编译 → 找 `equals`/`Arrays.equals`/`MessageDigest` 一类的比较点 → 顺着输入回溯。dex 被抽空时，链路前移为从 oat/vdex 抽 dex；两条路都断则回退 native：`lib/*/lib*.so` 里看 `JNI_OnLoad` 与 `RegisterNatives`，flag 比较常落在 so 的 `strcmp` 或自定义 base64 里。
判断"这段逻辑在 Java 还是在 so"的 quick 方法：① dex 里该类的方法体是否为空、或只有一个 `native` 声明；② so 是否有 `Java_<包名>_<类名>_<方法名>` 导出符号；③ 没有该符号却有 `RegisterNatives` 调用，说明是动态注册，需按 `JNINativeMethod` 表还原三元组；④ oat 里该 `ArtMethod` 的 `access_flags_` 是否带 native 位；⑤ 运行期用 frida hook `RegisterNatives` 直接打印名字、签名与函数指针。
经验上，加固题的 flag 校验十有八九在 so 里，oat/vdex 负责"看起来有逻辑"；而 ROM 预编译题恰恰相反，逻辑在 oat，so 只是壳。

```bash
unzip -o base.apk 'classes*.dex' 'lib/*/*.so' -d work/
vdexExtractor -i base.vdex -o work/ --deps
jadx -d out/ work/classes*.dex
readelf -d work/lib/arm64-v8a/libnative.so | grep -i jni
nm -D --defined-only work/lib/arm64-v8a/libnative.so | grep -E 'Java_|JNI_OnLoad'
strings -a base.oat | grep -i 'MessageDigest\|equals\|getBytes'
```

失败分支：dex 空、vdex 空、so 无 JNI 符号 → 逻辑在 `boot.art` 的系统类或多个 so 的二次 `dlopen` 里，回到信号三，用 frida spawn 抓 `System.loadLibrary` 与 `dlopen` 的实参。

## 攻击链与解题流程

### Step 1：判定产物类型与版本

**目的**：在动手前确定手上是 oat、vdex、odex 还是 cdex，并读出 ART 版本，避免用错字段偏移。
**命令**：`file * ; xxd -l 16 base.oat ; xxd -l 16 base.vdex ; readelf -S base.oat | head -30`
**失败分支**：魔数不可读 → 文件被压缩/加密，先 `binwalk -e` 或按 zip 头拆包。

### Step 2：抽取 dex 并反编译

**目的**：把 ART 产物还原成 jadx 能吃的标准 dex，回到 Java 语义层。
**命令**：`vdexExtractor -i base.vdex -o work/ --deps && jadx -d out/ work/*.dex`
**失败分支**：抽不出或 jadx 报 "not a dex" → 可能是 cdex，先转换或连 vdex 一起处理。

### Step 3：建立 oat ↔ dex 的方法映射

**目的**：当只能读 Quick 代码时，用 `OatDexFile` 的 method bss 表与 `dex_method_index_` 把机器码对回 Java 方法名。
**命令**：`python3 oat_methods.py base.oat classes.dex`（自写脚本，见工具节）
**失败分支**：`dex_method_index_` 越界 → 版本字段偏移算错，回到 Step 1 核对版本串。

### Step 4：定位 flag 比较点

**目的**：在反编译结果里锁定输入校验位置，判断是逐字符比较、整体 `equals` 还是走 hash。
**命令**：`grep -rn "equals\|MessageDigest\|Base64\|getBytes" out/sources/ | head -20`
**失败分支**：只有拼接没有比较 → 比较在 native 或由服务端完成，转 Step 5。

### Step 5：内联/抽空时回退 native 与动态追踪

**目的**：静态路线断了以后，用 so 与运行时 hook 把真实逻辑抓出来。
**命令**：`frida-trace -U -f com.example.app -i "RegisterNatives" -i "dlopen"`
**失败分支**：抓不到 → 应用有反调试/frida 检测，先过检测或改用 ptrace + 自编译 loader。

## 常见变体与绕过

- **dex 抽空 + so 完整**：最常见，直接放弃 oat 路线，按 native 逆向走，重点看 `JNI_OnLoad` 与字符串表。
- **oat 内嵌 dex（无独立 vdex）**：Android 8 之前的常见形态，dex 在 `.rodata` 的 oatdata 之后，按 `OatDexFile` 的偏移切出来即可。
- **cdex + 共享段在同目录 vdex**：只给 `classes.cdex` 会让 jadx 报错，把同目录 vdex 一起喂给转换工具才能还原 id 表。
- **方法被内联且 dex 被裁**：只剩 oat 可读，此时靠 `dex_method_index_` 与调用点桩类型反推调用图，不要指望恢复方法边界。
- **boot 类方法被替换**：题目改的是 `boot.art` 里的系统类实现，app 的 base.oat 里干干净净，必须去 `/apex` 或 `/system/framework` 取 boot 产物。
- **多级加载**：`Application.attachBaseContext` 里二次 `dlopen` 或解密 dex，静态看不到，需 hook `open`/`dlopen` 抓落盘文件。

## 工具与脚本模板

第一段：vdex/oat 批量抽取并直接喂 jadx，`--deps` 表示同时导出 verifier_deps，`-o` 指定输出目录。

    for f in *.vdex *.oat; do
      vdexExtractor -i "$f" -o work/ --deps || echo "skip $f"
    done
    jadx -d out/ work/ --show-bad-code

第二段：打印 OatHeader 与 OatDexFile 表，`dex_off` 之后的每项按版本解析，用来建立方法映射；`isa` 决定后续用哪套 Quick 指令。

    import struct, sys
    d = open(sys.argv[1], "rb").read()
    ver = d[4:8].split(b"\x00")[0].decode()
    adler, isa, feat, n_dex, dex_off = struct.unpack_from("<IIIII", d, 8)
    print("version", ver, "isa", isa, "dex_count", n_dex)
    off = dex_off
    for i in range(n_dex):
        # OatDexFile: dex_file_location_size + location + checksum + class_offsets
        loc_size = struct.unpack_from("<I", d, off)[0]
        loc = d[off + 4: off + 4 + loc_size].decode(errors="replace")
        print(i, loc, hex(off))
        break   # 其余字段按版本核对后再展开

第三段：抓 JNI 动态注册与二次加载，`-U` 走 USB 设备，`-f` 表示 spawn 启动，避免错过 `JNI_OnLoad`。

    frida-trace -U -f com.example.app -i "RegisterNatives"
    frida-trace -U -f com.example.app -i "dlopen" -i "open"
    adb shell ls -l /data/app/*/oat/arm64/ 2>/dev/null

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 oat 当纯 ELF 反编译 | IDA 里只有桩调用，没有 Java 方法名 | `.text` 是 Quick 代码，方法名只在 dex 与 OatDexFile 里，先抽 dex |
| 认为内联会删掉 dex 方法 | 抽出的 dex 里方法齐全，于是断言没被内联 | 内联只影响 Quick 代码，dex 方法体仍在；判断依据是编译过滤器与独立代码块 |
| 认为 vdex 一定含 dex | vdexExtractor 抽不出任何文件 | 部分版本 dex 内嵌在 oat，或 vdex 只剩 verifier_deps |
| 直接 jadx 打开 cdex | 报 not a dex 或解析出乱码 | cdex 的 id 区在共享段，先转标准 dex 或连 vdex 一起处理 |
| 版本串当固定值 | 换机型后 OatHeader 字段全部错位 | 版本串与布局强相关，按版本表核对并实测 |
| 在 app 的 oat 里找系统类 | base.oat 里找不到目标方法的 Quick 代码 | 系统类在 boot.art/boot.vdex，去 `/apex` 或 `/system/framework` 取 |

## 进阶方向

- FART 式主动调用：构造 `ArtMethod` 数组强制走 `Invoke`，把未编译方法逼出来执行并 dump。
- 用 dex 的 invoke 指令与 `dex_method_index_` 重建调用图，弥补内联后 Quick 代码缺失的边。
- 写一个 oat method bss 表与 dex `method_ids` 的交叉映射工具，输出"方法名 ↔ 代码地址"清单。
- 研究 `compact_dex_converter` 的转换条件，处理共享段被拆分或裁剪的 cdex。
- 对比不同 Android 版本的 Quick 指令与 vtable/IMT 变化，理解同一段逻辑为何换机型就不可读。

## 参考来源

1. Android Open Source Project — ART 源码入口 https://android.googlesource.com/platform/art/ 访问于 2026-12-10
2. AOSP 源码镜像 — art 目录（含 `runtime/oat_file.h`、`dex2oat`） https://github.com/aosp-mirror/platform_art 访问于 2026-12-10
3. Android 官方文档 — 配置 ART（dex2oat 与编译过滤器） https://source.android.com/docs/core/runtime/configure 访问于 2026-12-10
4. vdexExtractor — VDEX/OAT dex 抽取工具 https://github.com/anestisb/vdexExtractor 访问于 2026-12-10
5. jadx — dex 反编译器 https://github.com/skylot/jadx 访问于 2026-12-10
6. Android 官方文档 — ART and Dalvik 运行时总览 https://source.android.com/docs/core/runtime 访问于 2026-12-10
