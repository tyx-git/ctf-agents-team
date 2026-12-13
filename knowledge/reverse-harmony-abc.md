---
title: "CTF Reverse - HarmonyOS HAP 与 ABC 字节码"
categories: ["reverse"]
topics:
  - "HAP 包结构与 module.json 清单"
  - "ABC 文件头、索引区与实体表"
  - "ark_disasm/ark_asm 与 Panda 汇编语法"
  - "ArkTS 字节码中的类与闭包还原"
  - "资源索引、签名块与重打包重签"
signals:
  - "zip 内含 module.json 与 ets/modules.abc"
  - "文件前 5 字节为 ASCII PANDA"
  - "解包见 resources.index 与 pack.info"
  - "反汇编出现 .record/.function/.code 伪指令"
  - "字符串含 #~@0# 或 Lmodule/Class; 形式描述符"
  - "文件尾部 EOCD 之后还有一段签名块"
  - "libs/arm64-v8a/ 下存在 libace_napi.z.so 等运行时库"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - HarmonyOS HAP 与 ABC 字节码

> **适用版本**：OpenHarmony 3.2–5.x / HarmonyOS NEXT API 9–14 的 Stage 模型 HAP；ABC 格式随 SDK 版本变化，工具需与产物版本匹配
> **最后更新**：2026-12-13
> **覆盖**：HAP 解包、ABC 头部与索引解析、ark_disasm 反汇编、ArkTS 逻辑还原、重打包与重签
> **参考**：OpenHarmony arkcompiler 系列仓库、hapsigner 工具、HarmonyOS 开发者文档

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

HarmonyOS 题的形态比 Android 简单：一个 zip（HAP）里装着一份 ArkTS 编译产物（`.abc`）。难点不在解包，而在「ABC 是寄存器式字节码 + 工具版本敏感」——用错版本的 `ark_disasm` 会直接拒绝解析，用对了则逻辑几乎是半可读的。

**判据（看到 X 说明 Y）**

- `file` 显示 `Zip archive data` 且 `unzip -l` 列出 `module.json`、`ets/modules.abc`、`resources.index`，说明是 Stage 模型的 HAP，不是 APK。
- 解包后看到 `config.json` 而不是 `module.json`，说明是老的 FA 模型（API 8 及以前），入口在 `js/` 或 `ets/` 目录下。
- `ets/` 下只有 `modules.abc` 没有 `.ets` 源码，说明 ArkTS 已被 `es2abc` 编译为字节码，只能反汇编不能直接读源码。
- `xxd -l 16 modules.abc` 前 5 字节为 `50 41 4e 44 41`（ASCII `PANDA`），说明是 Panda 字节码文件，随后 4 字节是格式版本号。
- 反汇编输出中出现 `.record`、`.function`、`.code`、`.language ECMAScript` 伪指令，说明 `ark_disasm` 解析成功，可以按 Panda 汇编阅读。
- 符号里出现 `#~@0#` 前缀，说明是编译器生成的匿名/内部实体（如模块顶层、闭包），不是开发者手写的名字。
- 看到 `Lcom/example/Entry;` 这类描述符，说明是类实体名，格式与 JVM 描述符相近，`;` 结尾。
- 看到 `resources.index` 且体积几十 KB 以上，说明资源已被 `restool` 编译成二进制索引，字符串不在明文 JSON 里。
- 文件末尾 zip EOCD 之后还有一段数据（`xxd` 尾部可见 `Hap Signature Block` 字样），说明签名采用 v2 方案追加签名块，改包必须重签。
- 看到 `libs/arm64-v8a/libace_napi.z.so`、`libhermes.so` 之类运行时库，说明业务逻辑可能部分下沉到 native，需要同时分析 `.so`。
- 看到 `module.json` 里 `"type": "entry"` 与 `"mainElement"`，说明这是入口模块，启动后第一个加载的 abc 就是它。

**决策（看到 X → 下一步）**

- 拿到 HAP → 先 `unzip -o` 到目录，再判断 Stage/FA，因为这决定入口文件是 `module.json` 还是 `config.json`。
- 是 Stage 模型 → 直接取 `ets/modules.abc`，用与 SDK 版本匹配的 `ark_disasm` 反汇编，不要先 `strings` 碰运气。
- `ark_disasm` 报版本不匹配或直接段错误 → 换 SDK 里配套的 `ark_disasm`（版本号与 abc 头里的版本字段一致），或改用 abckit 的 `ark_disasm`。
- 反汇编成功但找不到 `main` → 在 `.record` 列表里找入口记录的 `.<init>`/`func_main_0`，ArkTS 的顶层逻辑通常在 `func_main_0`。
- 看到大量 `ldobjbyname`/`stobjbyname` → 说明是对象属性访问（对应 `obj.prop`），按键名字符串在字符串池里反查即可还原字段名。
- 字符串池里出现 `flag`、`correct`、`wrong` → 直接从操作这些字符串的函数反推比较逻辑，先找 `jeqz`/`jnez` 分支。
- 需要打补丁 → 改 `.pa` 后 `ark_asm` 回汇编，替换 `modules.abc`，再重打包并用 `hap-sign-tool` 重签，否则安装被拒。
- HAP 无法安装且报签名错误 → 不要反复改字节，先确认设备/模拟器是否开启调试签名校验，必要时用自己生成的调试证书整包重签。

**补测清单（按序执行，命中即止）**

1. `unzip -l target.hap`，记录顶层文件与 `ets/` 内容，确认模型。
2. `cat module.json | head -60`（或 `config.json`），取 bundleName、入口 ability、权限。
3. `xxd -l 32 ets/modules.abc`，确认 `PANDA` magic 与版本号。
4. `ark_disasm ets/modules.abc out.pa`，确认工具可用且输出非空。
5. `grep -nE '\.record|\.function' out.pa | head -50`，列实体清单。
6. `strings -a ets/modules.abc | grep -iE 'flag|check|verify'`，辅助定位（注意 MUTF-8 编码）。
7. `tail -c 4096 target.hap | xxd | tail -20`，确认尾部签名块存在。

## 核心知识点

### HAP 包结构与清单

- HAP 是 zip 容器，Stage 模型固定包含：`module.json`、`ets/modules.abc`、`ets/sourceMaps.map`（部分构建）、`resources.index`、`resources/`、`pack.info`、`libs/<abi>/*.so`。
- `module.json` 关键字段：`module.name`、`module.type`（`entry`/`feature`/`har`）、`module.mainElement`、`module.abilities[].name`、`module.deviceTypes`、`module.requestPermissions`。
- FA 模型用根目录 `config.json`，业务代码在 `js/` 或 `ets/` 下，编译产物同样是 `.abc`，只是路径不同。
- `pack.info` 记录构建信息（`summary.app.bundleName`、`versionCode`），可用于判断 SDK 版本与构建工具链。
- 多 HAP 应用（entry + feature）会分别打包，入口逻辑不一定在第一个 HAP 里，需按 `module.type` 判断。
- `libs/<abi>/` 下是 native 库，`libace_napi.z.so` 是 NAPI 桥，`libark_jsruntime.so` 是 ArkTS 运行时；flag 校验若在 native 侧，需要转去分析 `.so`。
- `resources.index` 由 `restool` 编译，把 `resources/base/element/string.json` 等压成二进制，明文 JSON 不随包发布。
- HAP 允许 `module.json` 里声明 `"compressNativeLibs": false`，此时 `.so` 在 zip 中是 store 方式（不压缩），可直接按偏移取。

```bash
unzip -o target.hap -d hap_out
find hap_out -maxdepth 2 -type f | sort | head -30
python3 -c "import json;d=json.load(open('hap_out/module.json'));print(d['module']['name'], d['module']['type'], d['module'].get('mainElement'))"
```

### ABC 文件头与索引区

- 文件以 5 字节 ASCII `PANDA` 开头，随后 4 字节小端版本号，版本与 SDK/ArkCompiler 强绑定，是工具选择的第一依据。
- 头部之后是 `checksum`（adler32）、`file_size`、`foreign_off/foreign_size`（外部实体区）、`num_classes/class_idx_off`、`num_lnps/lnp_idx_off`（字面量数组）、`num_literalarrays`、`num_index_regions/index_section_off`。
- `class_idx_off` 指向 `uint32[]`，每项是 Class 的偏移；`Class` 结构里有 `name`（指向字符串）、`super_class`、`access_flags`、`num_fields/fields`、`num_methods/methods`。
- `Method` 结构含 `class_idx`、`proto_idx`（原型：返回类型 + 参数类型）、`name`、`access_flags`、`code`（指向 `CodeData`，可能为空表示 abstract/native）。
- `CodeData` 里有 `num_vregs`（寄存器数）、`num_args`、`code_size`、`tries_size`（try 块）、`instructions`（16 位对齐的字节码流）。
- 字符串区存 MUTF-8（modified UTF-8），`\0` 编成两字节、增补平面用代理对，所以 `strings` 抓到的是「近似明文」，含中文时会出现断裂。
- `num_lnps` 是「字面量数组」数量，存放常量数组（字符串数组、数字数组），CTF 里常见把目标串拆散塞进 literal array 再拼接。
- 索引区（`index_section`）是跨文件引用表，用于多个 abc 之间的符号解析，单文件 HAP 里通常为空。
- 头部字段都是 4 字节对齐，但 `CodeData.instructions` 按 2 字节对齐，反汇编器必须按对齐规则解码，否则后续全部错位。

```bash
xxd -l 64 ets/modules.abc
# 手工读版本号（小端）
python3 - <<'PY'
d=open("ets/modules.abc","rb").read(16)
print("magic:", d[:5], "version:", int.from_bytes(d[5:9],"little"))
PY
```

### Panda 字节码与 ArkTS 语义

- Panda 是**寄存器 + 累加器**模型：每个函数有固定数量虚拟寄存器（`v0…vN`），另有一个隐式累加器 `acc`，多数指令读写 `acc`。
- 指令宽度为 16 位倍数，操作码 8 位，其余为寄存器索引或立即数；`ark_disasm` 会输出 `ldai 0x1`、`sta v0`、`lda v0` 这类可读形式。
- 常见指令族：`ldai/lda/sta/mov`（传送）、`add2/sub2/mul2/xor2`（二元运算，左操作数在 `acc`）、`jeqz/jnez/jmp/jstricteq`（分支）、`callarg1/callargs/callthis/callrange`（调用）、`ldobjbyname/stobjbyname`（按名字取属性）。
- `definefunc` 创建函数对象并把方法引用装入寄存器，闭包则配合 `ldlexvar/stlexvar` 访问词法环境。
- `newobjrange` 构造对象，`initobjshort`/`initobj` 调构造函数；`createarray`/`createarraywithbuffer` 构造数组，后者直接引用 literal array。
- 字符串常量通过 `lda.str` 或从 literal array 取；`ldai` 只处理整数，浮点用 `fldai`。
- 异常用 `try` 块表（`tries_size`）描述，指令流里没有 `try` 指令，只能按表还原 try/catch 范围。
- 调试信息（`.line` 伪指令）把指令偏移映射回源文件行号，若 `sourceMaps.map` 也在，可几乎还原源码结构。
- ArkTS 的 `class` 会编译成 `Class` 实体 + 方法表，箭头函数编译成独立 `function` 实体并带 `#~@0#` 名字。

| 汇编片段 | 语义 | 还原提示 |
| --- | --- | --- |
| `ldai 0x20` | `acc = 32` | 长度或字符常量 |
| `sta v1` | `v1 = acc` | 变量落地 |
| `ldobjbyname 0x1b, "length"` | `acc = obj.length` | 字段名在字符串池 |
| `jeqz 0x12` | `if (acc == 0) goto +0x12` | 失败分支常在此 |
| `callarg1 0x3, v0` | 调 1 参数方法 | 方法索引查 Method 表 |

### ark_disasm / ark_asm 与工具链

- `ark_disasm input.abc output.pa` 是官方反汇编器，输出 Panda 汇编；`ark_asm input.pa output.abc` 反向汇编，两者必须同版本。
- 工具来自 SDK 的 `toolchains/` 或 OpenHarmony 的 `arkcompiler_runtime_core` 构建产物；社区版 abckit 也提供同名工具。
- 版本不匹配的典型报错是解析失败/断言崩溃，不是友好提示；遇到时先核对 abc 头版本号与工具版本。
- `es2abc` 是编译器（ArkTS/TS → abc），可用于自造对照样本：写一个最小 ArkTS 程序编译后反汇编，理解编译器习惯用哪些指令。
- 反汇编输出的 `.pa` 可以直接改（改立即数、改跳转目标），再 `ark_asm` 回 `.abc`，这是打补丁的正规路径。
- 注意 `.pa` 里的偏移/索引是编译器生成的，手工增删指令会导致索引错位，因此补丁优先做「等长替换」。
- `ark_disasm` 支持多文件（`--merge`）与 `--dump-debug-info` 等参数，批量处理 feature 模块时有用。
- `abckit` 提供 C API 级别的修改能力，适合写脚本批量改写方法体，但学习成本高于直接改 `.pa`。

```bash
ark_disasm ets/modules.abc modules.pa
grep -c '^\.function' modules.pa
sed -n '/\.function.*func_main_0/,/^\.function/p' modules.pa | head -60
ark_asm modules.pa modules_new.abc && ls -l modules_new.abc
```

### 资源索引与签名块

- `resources.index` 的格式由 `restool` 定义，头部含文件数、字符串池偏移、每类资源（string/color/media）的索引表；同一字符串按资源 id 引用。
- 若题目逻辑依赖资源字符串（比如 flag 分片存在 `string.json`），需要先解析索引或者直接 `strings resources.index` 粗取。
- HAP 签名采用「zip 之后追加签名块」的方案，结构与 APK v2 类似：EOCD 里有注释长度，签名块占用注释区。
- 签名块内含证书链、算法标识、摘要列表；校验时按 zip 条目逐段做摘要，任何改动都会导致安装失败。
- `hap-sign-tool` 是官方签名工具（Java），支持 `sign-app`、`verify-app`、`generate-keypair` 等子命令，profile 必须是 `.p7b`。
- 重打包流程：改完文件 → `zip -r` 重新生成 → `hap-sign-tool sign-app` 用调试证书签 → `hdc install` 验证。
- 设备上安装还需 `bm install -p xxx.hap -r`（`bm` 是包管理器命令行），失败时看 `hilog` 里的 `Security` 域日志。
- 若只是动态分析，可用 `hdc shell bm dump -n <bundleName>` 看安装状态，用 `hdc file recv` 取沙箱内文件。

```bash
# 用调试证书重签（路径按本机 SDK 调整）
java -jar hap-sign-tool.jar sign-app \
  -keyAlias "debugKey" -signAlg "SHA256withECDSA" \
  -mode "localSign" -appCertFile "debug.cer" -profileFile "debug.p7b" \
  -inFile "target.hap" -keystoreFile "debug.p12" -keystorePwd "123456" \
  -outFile "target_signed.hap"
hdc install -r target_signed.hap
```

### 与 Android APK 的差异

- APK 的核心是 `classes.dex`（Dalvik 字节码，寄存器式、16 位指令）；HAP 是 `modules.abc`（Panda 字节码，寄存器 + 累加器、16 位对齐）。
- APK 用 `apktool` 可反编译到 smali 并回编译；HAP 的官方路径只有 `ark_disasm`/`ark_asm`，没有成熟的「反编译到 ArkTS」工具。
- APK 签名在 `META-INF/`（v1）或 zip 尾部块（v2/v3）；HAP 统一走尾部签名块，重签工具是 Java 写的 `hap-sign-tool`。
- APK 资源用 `resources.arsc`；HAP 用 `resources.index`，二者都是二进制索引，但格式完全不同，工具不通用。
- APK 的 native 库在 `lib/<abi>/`；HAP 在 `libs/<abi>/`，且多了 ArkTS 运行时依赖（`libark_jsruntime.so`）。
- APK 的入口在 `AndroidManifest.xml`（二进制 XML）；HAP 的入口在明文 `module.json`，可读性更好。

## 攻击链与解题流程

### Step 1 解包并判定模型

**目的**：确定入口清单与字节码路径，避免在错误的目录里找逻辑。

**命令**：

```bash
mkdir -p hap_out && unzip -o target.hap -d hap_out
ls hap_out
test -f hap_out/module.json && echo "Stage model" || echo "FA model"
python3 -c "import json;d=json.load(open('hap_out/module.json'));print(json.dumps(d['module'],ensure_ascii=False)[:400])"
```

**失败分支**：`unzip` 报错但 `file` 说是 zip，说明 zip 结构被裁剪（常见于只给了片段），改用 `7z x` 或 `binwalk -e` 强解；若无 `module.json` 也无 `config.json`，可能是 HAR（静态库包）或 APP 包（多 HAP 合集），需先按 `pack.info` 判断层级。

### Step 2 反汇编 ABC

**目的**：把字节码变成可读的 Panda 汇编，建立实体索引（类、方法、字符串）。

**命令**：

```bash
xxd -l 16 hap_out/ets/modules.abc
ark_disasm hap_out/ets/modules.abc modules.pa
head -40 modules.pa
grep -n '^\.function' modules.pa | head -20
```

**失败分支**：`ark_disasm` 崩溃或输出空，按 abc 头版本换 SDK 工具；若版本号异常（如 `0`），可能 abc 被加密，改为在 native 库里找解密例程；仍不行则退化为手工按头部结构解析 class/method 表，至少能拿到方法名与字符串池。

### Step 3 定位校验函数

**目的**：从几百个 `.function` 中锁定读取输入并比较的那一个，而不是从头读整个文件。

**命令**：

```bash
grep -nE 'flag|correct|wrong|invalid|verify' modules.pa | head -20
# 反查字符串索引所在函数
grep -n 'lda.str' modules.pa | head -20
grep -n 'func_main_0' modules.pa
sed -n '/\.function.*func_main_0/,+80p' modules.pa
```

**失败分支**：字符串被拆进 literal array 时，`grep` 无命中；此时按 `.array` 定义找常量数组，再 `grep` 引用它的 `createarraywithbuffer`；若字符串全部加密，则在 `libace_napi.z.so` 的输入读取点下断（`hdc shell` + 调试器），从运行时内存里取明文。

### Step 4 还原算法或构造补丁

**目的**：把分支条件与输入变换写成可复现逻辑，或把判定改为恒真。

**命令**：

```bash
# 还原：记录关键指令序列
sed -n '/\.function.*check/,/^\.function/p' modules.pa > check.pa
grep -nE 'jeqz|jnez|jstricteq|xor2|add2' check.pa | head -30

# 补丁：把条件跳转改成无条件/恒真（等长替换优先）
grep -n 'jeqz' check.pa
# 手工改 .pa 后回汇编
ark_asm modules.pa modules_patched.abc
```

**失败分支**：`ark_asm` 报索引/偏移错误，说明改动破坏了表结构，改为「只改立即数不改指令数」；若改了仍不生效，检查是否存在多处校验（`func_main_0` 里可能先校验一次再进业务）。

### Step 5 重打包、重签并验证

**目的**：让修改后的 HAP 能真正安装运行，形成闭环验证。

**命令**：

```bash
cp modules_patched.abc hap_out/ets/modules.abc
cd hap_out && zip -qr ../target_patched.hap . && cd ..
java -jar hap-sign-tool.jar sign-app -mode localSign \
  -keyAlias debugKey -appCertFile debug.cer -profileFile debug.p7b \
  -inFile target_patched.hap -outFile target_signed.hap \
  -keystoreFile debug.p12 -keystorePwd 123456 -signAlg SHA256withECDSA
hdc install -r target_signed.hap
hdc shell bm dump -n com.example.app | head -20
```

**失败分支**：安装报 `signature verify failed` 时确认 zip 内没有多余目录前缀、`module.json` 未被压缩破坏；报 `device not authorized` 时先 `hdc shell` 确认调试授权；若设备校验 profile 绑定 bundleName，需用同 bundleName 的调试 profile 重签。

## 常见变体与绕过

- **FA 模型旧包**：根目录是 `config.json`，代码在 `js/` 下；判据是 `unzip -l` 无 `module.json` 而有 `config.json`，反汇编路径改为 `js/*.abc`。
- **多 abc 分包**：`ets/` 下有多个 `.abc`（主包 + 动态特性）；判据是 `find -name '*.abc'` 多于一个，需按 `module.json` 的 `dependencies` 找入口。
- **ABC 加密**：`modules.abc` 头部不是 `PANDA`；判据是 `xxd` 首字节非 `50 41 4e 44 41`，需在 `libs/` 里找解密函数并 dump 内存。
- **逻辑下沉 native**：`module.json` 引用的 ability 只是壳，校验在 `.so`；判据是 abc 中无比较逻辑但存在 `native` 方法（`access_flags` 带 native 位），转 Ghidra 分析 `libs/arm64-v8a/*.so`。
- **字符串塞进 literal array**：`grep` 字符串无命中；判据是 `.array` 段有大量常量而 `.function` 里用 `createarraywithbuffer` 引用，需先展开数组。
- **MUTF-8 编码导致漏检**：中文/emoji 被拆成代理对；判据是 `strings` 出现 `\xed\xa0\xbd` 类序列，需按 MUTF-8 解码后再匹配。
- **签名块被裁剪**：安装时报 `no signature`；判据是 `tail` 看不到签名块，说明提供的是 unsigned 产物，需要整包重签。
- **压缩方式差异**：`compressNativeLibs=false` 时 `.so` 是 store；判据是 `unzip -v` 显示 `Stored`，可直接按偏移定位而无需解压。
- **资源字符串分片**：flag 分片存在 `resources.index`；判据是 abc 里只做拼接、没有完整字符串，需解析资源索引或 `strings resources.index`。
- **ArkTS 强类型擦除**：`class` 字段名在 abc 里保留但类型信息消失；判据是 `ldobjbyname` 只带名字不带类型，需按使用方式推断类型。

## 工具与脚本模板

| 工具/命令 | 用途与关键参数 |
| --- | --- |
| `unzip -o/-l/-v` | 解包 HAP、列条目、看压缩方式 |
| `7z x` | zip 结构异常时的兜底解包 |
| `ark_disasm` | `.abc` → `.pa`，必须与 abc 版本匹配 |
| `ark_asm` | `.pa` → `.abc`，用于回编译补丁 |
| `es2abc` | ArkTS/TS → abc，用于自造对照样本 |
| `abckit` | OpenHarmony 的字节码分析/改写工具集 |
| `hap-sign-tool` | 签名/验签，`sign-app`、`verify-app` |
| `hdc` | 设备连接、`install`、`file recv`、`shell` |
| `bm` | 设备端包管理，`bm dump -n <bundle>` 看安装信息 |
| `restool` | 资源编译/解析，处理 `resources.index` |
| `Ghidra`/`IDA` | 分析 `libs/<abi>/*.so` 中的 native 逻辑 |
| `strings -a -e S` | 粗取 MUTF-8 近似明文，需二次解码 |

最小可复制脚本（依赖 Python 3 标准库，解析 ABC 头部与类表）：

```python
#!/usr/bin/env python3
"""读取 Panda ABC 头部并列出类名，用于在 ark_disasm 不可用时快速摸清结构。"""
import struct, sys

data = open(sys.argv[1], "rb").read()
assert data[:5] == b"PANDA", "not a Panda abc file"
ver = struct.unpack_from("<I", data, 5)[0]
# magic(5) + version(4) 之后：checksum, file_size, foreign_off, foreign_size,
# num_classes, class_idx_off，各 4 字节（不同版本可能有额外字段，按需微调）
checksum, file_size, foreign_off, foreign_size, num_classes, class_idx_off = \
    struct.unpack_from("<6I", data, 9)
print(f"version=0x{ver:x} size={file_size} classes={num_classes}")

def cstr(off):
    end = data.index(b"\x00", off)
    return data[off:end].decode("utf-8", "replace")

class_offs = struct.unpack_from(f"<{num_classes}I", data, class_idx_off)
for i, off in enumerate(class_offs[:40]):
    # Class 结构首字段为 name 偏移（各版本可能不同，仅作示意）
    name_off = struct.unpack_from("<I", data, off)[0]
    print(f"[{i}] {cstr(name_off)}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `ark_disasm` 直接崩溃无输出 | 工具版本与 abc 版本不匹配 | 按头部版本号换 SDK 内配套工具 |
| 反汇编出来指令错位、后续全乱 | 未按 2 字节对齐解码指令流 | 用官方 `ark_disasm`，不要自写解码器 |
| `grep flag` 无命中 | 字符串在 literal array 或 MUTF-8 编码 | 找 `.array` 定义，或按 MUTF-8 解码后再搜 |
| 改完 `.pa` 回汇编报索引错误 | 增删指令破坏方法表/调试表 | 只做等长替换，改立即数或跳转目标 |
| 安装报签名失败 | 文件被改动而签名未更新 | 用 `hap-sign-tool` 整包重签 |
| 装上了但启动即崩 | 改动破坏了 abc 校验或类结构 | 回退到最小改动，先只改一个分支验证 |
| `module.json` 解析为空 | 解包层级多了一层目录 | 确认 zip 根就是 HAP 根，必要时 `zip -r` 时进目录 |
| native 方法找不到实现 | 实现在 `libs/` 的 `.so` 里 | 用 Ghidra 打开对应 `.so`，按 NAPI 注册名定位 |

验证：

- 验证解包正确：`hap_out/module.json` 能被 `json.load` 解析且含 `module.name`，才算拿到有效 HAP。
- 验证 abc 有效：前 5 字节必须是 `PANDA`，且 `ark_disasm` 退出码为 0 并输出 ≥1 个 `.function`。
- 验证定位准确：目标函数里必须出现对输入参数的读取与至少一个条件跳转，否则不是校验函数。
- 验证补丁生效：`ark_asm` 回编译后 `ark_disasm` 再反汇编，目标指令确实变化且文件可解析。
- 验证签名有效：`hap-sign-tool verify-app` 通过，且 `hdc install` 未报 `signature` 相关错误。
- 验证行为改变：安装后运行，输出从失败变为成功（而非崩溃），三者同时满足才算完成。

## 进阶方向

- 写一个 ABC 解析器，按版本分支处理头部字段，输出 class/method/字符串池全表，并与 `ark_disasm` 结果逐条对齐。
- 研究 literal array 的编码：构造 ArkTS 样例，观察编译器如何把字符串数组拆进 `.array`，总结自动化展开规则。
- 对比不同 API 版本（9/10/11/12）编译出的同一段 ArkTS，量化字节码差异，找出「版本无关」的定位特征。
- 分析 `hap-sign-tool` 的签名块结构，验证重签时哪些字段必须同步修改（摘要列表、证书链、profile）。
- 在 native 侧定位 NAPI 注册表（`napi_module_register`），把 ArkTS 侧 `native` 方法与 `.so` 里的实现一一对应。
- 尝试对 abc 做「控制流平坦化」之类保护的手工识别：统计 `jmp` 密度与基本块长度，验证编译器优化与人工混淆的区分度。
- 用 `es2abc` 构造最小复现，验证 ArkTS 的 `===`、`==`、字符串比较分别落到哪些指令，形成判据表。

## 参考来源

- OpenHarmony ArkCompiler 运行时核心（ABC 文件格式与 `ark_disasm`/`ark_asm`）：https://gitee.com/openharmony/arkcompiler_runtime_core （访问于 2026-12-13）
- OpenHarmony ArkTS 运行时（字节码执行与内建对象）：https://gitee.com/openharmony/arkcompiler_ets_runtime （访问于 2026-12-13）
- OpenHarmony ArkTS 前端（`es2abc` 编译器）：https://gitee.com/openharmony/arkcompiler_ets_frontend （访问于 2026-12-13）
- OpenHarmony 应用签名工具（`hap-sign-tool`）：https://gitee.com/openharmony/developtools_hapsigner （访问于 2026-12-13）
- OpenHarmony ArkCompiler 工具链（调试器与工具）：https://gitee.com/openharmony/arkcompiler_toolchain （访问于 2026-12-13）
- HarmonyOS 开发者文档（HAP 结构、module.json 字段、签名流程）：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/ （访问于 2026-12-13）
- OpenHarmony 官方文档站（子系统与工具说明）：https://docs.openharmony.cn/ （访问于 2026-12-13）
- OpenHarmony 源码组织页（仓库索引，用于定位资源编译等工具）：https://gitee.com/openharmony （访问于 2026-12-13）
