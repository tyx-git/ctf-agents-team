---
title: "CTF Reverse - HarmonyOS 应用：.abc 字节码与 ArkTS 还原"
categories: ["reverse"]
topics:
  - "HAP/HSP 包结构与 module.json"
  - ".abc 文件头与常量池布局"
  - "Panda/ArkCompiler 指令集"
  - "字符串与类名混淆"
  - "与 Android dex 的对照"
signals:
  - "包内出现 .hap/.hsp 后缀或 ets/ 目录、module.json5"
  - "文件头为 .abc 魔术或 modules.abc / classes.abc"
  - "160000"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - HarmonyOS 应用：.abc 字节码与 ArkTS 还原

> **适用版本**：OpenHarmony SDK 10 至 16 编译的 HAP/HSP，ArkCompiler 字节码 v10 以上
> **最后更新**：2026-12-10
> **覆盖**：HAP 包结构、.abc 头部与常量池、Panda 指令集、反汇编与混淆还原、与 Android dex 的对照
> **参考**：ArkCompiler 源码、Panda 字节码规范、DevEco Studio 官方文档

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

**信号：压缩包里有 `ets/` 目录或 `.hap`/`.hsp` 后缀条目。** 先当普通 zip 处理，列条目看层级；包外工程目录里的 `module.json5` 是源码，编译后会合成包内 `module.json`，两者别混。

**信号：文件头出现 `.abc` 魔术。** 常见两派：ASCII `Panda`（`50 41 4E 44 41`）与 `00 61 62 63`，都按小端读；看前 64 字节即可定性，别只信扩展名。

**信号：`module.json` 的 `type` 为 `shared`。** 这是 HSP 动态共享包，真正的业务逻辑可能不在主包里，必须按 `dependencies` 把依赖包一起解出来再分析。

**信号：`libs/arm64-v8a/` 下有非系统 `.so`。** ArkTS 层往往只是入口壳，校验下沉到 native；先 `strings` 扫敏感串、再看导出表里有没有 `napi` 注册。

**判读：`pack.info` 里出现 `160000` 一类 SDK 编码。** 立刻锁定对应 SDK 版本，反汇编器与字节码版本必须一致，否则解出来的是一串错位指令。

**判读：`.abc` 体积远小于页面数量应有的量。** 说明页面按需加载或逻辑在远端，静态翻包不如抓首启与跳转时的文件读取和网络流量。

## 核心知识点

### 1. HAP/HSP 包结构

- HAP 本质是 zip：本地文件头 `50 4B 03 04`，直接解压即可；文件名多为 UTF-8，少数老工具产物是 GBK。
- 标准条目：`module.json`、`ets/modules.abc`、`resources.index`、`resources/`、`libs/<abi>/*.so`、`pack.info`、`META-INF` 或 `signature` 签名区。
- `module.json5` 只在源码期存在，编译时展开成包内 `module.json`；包里若还躺着 `.json5`，说明拿到的是工程目录而不是成品包。
- `module.json` 关键字段：`name`、`type`（`entry`/`feature`/`shared`）、`abilities[].srcEntry`、`pages`、`deviceTypes`、`requestPermissions`、`dependencies`。
- `abilities[].exported` 为 true 的才可被外部拉起，找入口先看 `exported` 与 `skills`，再看 `srcEntry`。
- `pages` 决定首屏路由，`srcEntry` 指向入口 ArkTS 文件；先读这两个字段，才知道从哪个类开始看。
- `module.json` 的 `compileSdkVersion`/`targetAPIVersion`/`minAPIVersion` 与 `pack.info` 的 SDK 编码互相印证，冲突时以 `.abc` 的 `version` 为准。
- `ets/` 下文件名不固定：单入口常见 `modules.abc`，多入口或按需编译会出现 `classes.abc` 一类命名，按目录扫、别硬编码路径。
- `resources.index` 自带头部（magic、版本、偏移表），其后才是字符串池与资源表；字符串按资源 id 反查比盲搜快。
- HSP 的 `module.json` 往往没有 `abilities` 段，只有 `name`/`type`/`dependencies`；看不出 abilities 的清单基本可判为共享包。
- HSP（Harmony Shared Package）是动态共享包，`type: shared`，不单独安装，由宿主按依赖加载；后缀 `.hsp`，与 `.har` 的区别是后者编译期并入宿主，拆包时看不到独立条目。
- 一个 HAP 可含多个 `.abc`：主模块是 `ets/modules.abc`，分包或动态 `import` 会生成 `ets/<name>/modules.abc`。
- `resources.index` 是二进制资源索引，提示语、错误串、甚至硬编码的密钥片段常藏这里，别只盯字节码。
- `pack.info` 记录打包器版本与 SDK 编码，`summary.app.bundleName` 与 `modules[].distro.moduleName` 是定位设备侧安装目录的钥匙。
- 设备侧安装目录在 `el1/bundle/public/<bundleName>/<moduleName>/` 下，`hdc file recv` 可整目录拉回。
- 解包顺序建议：先 `module.json` 定模块边界，再按 `dependencies` 追 HSP，最后才逐个反汇编 `.abc`。
- 只有成品包时，`ets/` 下每个 `.abc` 都要过一遍，别默认主模块就是全部逻辑。
- 改包必须重签名才能安装；CTF 里通常只做静态分析或装调试设备，先别在签名上耗时间。

### 2. .abc 文件头

- 头部字段顺序固定、小端：魔术、`version`、`check_sum`、`file_size`、`foreign_off`/`foreign_size`、各索引区的 `num_*`/`*_idx_off`、`num_index_regions`/`index_section_off`。
- 魔术两派：`Panda` 与 `\x00abc`；混淆器改魔术就是为了躲 `file`/`binwalk` 的指纹，但后续字段顺序不变，可硬解析。
- `check_sum` 是整文件 adler32（跳过本字段自身），patch 任意字节后必须重算，否则加载器直接拒绝。
- `version` 与 SDK 强绑：不同 SDK 的 opcode 表不同，反汇编器版本不符会静默输出错位指令，比报错更坑。
- `IndexSection` 是 `start_off`/`end_off` 二元组数组，把文件切成若干索引区，真正的表数据紧跟其后。
- `num_classes` 只数类，方法数不在这里：方法挂在 `ClassData` 的 `methods` 表里，顺着类索引走。
- `file_size` 与实际长度不符 = 被截断，或尾部附加了数据（加固、水印、第二段 payload）。
- `foreign_off`/`foreign_size` 指向跨文件引用区，HSP 之间互调时出现，单文件分析可直接跳过。
- 除 8 字节魔术外，头部字段全是 4 字节小端 u32，读的顺序就是布局顺序，漏读一个后面全偏 4 字节。
- 解析先做一致性校验：首个 `class_idx_off` 必须落在文件内且 4 字节对齐。

```
panda_file header（u32 小端，按序读）
magic 8B | version | check_sum | file_size
foreign_off | foreign_size | num_classes | class_idx_off
num_lnps | lnp_idx_off | num_literalarrays | literalarray_idx_off
num_index_regions | index_section_off
```

### 3. 常量池

- `LiteralArray` 就是 ArkTS 的常量池：类引用、方法引用、字符串 id、数字字面量统一放这里。
- 结构：4 字节元素个数 + N 个元素，每个元素是 1 字节 tag + 定长载荷。
- tag 区分 `INT`（4 字节立即数）、`STRING`（4 字节字符串 id）、`METHOD`/`CLASS`（4 字节 EntityId）、`BOOL`/`DOUBLE` 等。
- `METHOD`/`CLASS` 存的是 EntityId（指向方法/类数据的偏移），不是名字，必须二次查表才拿到标识。
- `literalarray_idx_off` 指向偏移数组，id 到偏移一一对应；`LiteralDataAccessor` 的 `GetLiteralArray(id)`/`GetLiteralVals()` 沿这条链解。
- 字符串段是「偏移数组 + 连续 MUTF-8 体」，id 与偏移双射，同一个字符串在文件内只存一份。
- 字符串 id 与 `LiteralArray` id 是两套编号，混用会指到完全无关的串，解析时先分清拿的是哪一类。
- 去重带来副作用：某串不再被引用也不会消失，混淆改名后旧名仍在，可反推原始语义。
- MUTF-8 不是 UTF-8：`\u0000` 编成两字节 `C0 80`，代理对单独编码，按 UTF-8 直读会截断。
- 大数组（路由表、页面配置）常整体塞进一个 `LiteralArray`，按索引顺序能反推字段含义。
- 解析顺序：先按 `num_literalarrays`/`literalarray_idx_off` 建 id 到偏移的表，再逐条解 tag。
- 遇到未知 tag 当版本差异处理，跳过该元素继续，不要中断解析（否则后面全部错位）。
- 数值字面量按 IEEE754 存，`FLOAT` 4 字节、`DOUBLE` 8 字节，`INT` 是 4 字节补码。
- 若 `literalarray_idx_off` 越界，先怀疑头部偏移算错，版本差异常带来 4 字节的累积偏移。
- 定位校验逻辑：在 `.pa` 里搜字面量拿到 id，再反查哪些函数引用了它。
- `LiteralArray` 头部的 4 字节计数不含自身，先读计数再循环，少读或多读都会让后续元素整体错位。
- 元素顺序与源码里的数组、对象字面量顺序一致，路由表与状态名可据此还原。
- 同一 tag 数值在不同 SDK 下可能有增补，宁可打印未知 tag 的原始字节，也不要硬套枚举。

### 4. 指令集

- Panda 字节码是「一字节 opcode + 定长操作数」的累加器机：隐式 `acc` 当主寄存器，`lda v1`/`sta v1` 在 acc 与编号寄存器间搬运。
- 常见指令：`ldai`（立即数进 acc）、`lda.str`（字符串进 acc）、`callarg0..3`/`callrange`、`callthis`（acc 为函数，v 为 this，另带 argc）、`newobj`/`initobj`、`jmp`/`jeq`/`jne`/`jstricteq`。
- `wide` 前缀类指令用于 16/32 位立即数，漏读前缀会把一条指令拆成两条。
- 寄存器编码分 `v8`（8 位寄存器号，v0–v255）与 `v16`（16 位）；格式选错会把下一条指令吞进操作数。
- 立即数宽度有 `imm8`/`imm16`/`imm32`/`imm64`，跳转类指令的偏移多为相对当前 pc。
- `callthis` 的 argc 是 8 位，参数超过 255 时只能走 `callrange` 的数组式传参。
- opcode 表随 SDK 版本重排，同一字节在不同版本是不同指令；一切以对应 SDK 的 `ark_disasm` 输出为准。
- 函数元信息：`code_off` 指向字节码起点，头部记录寄存器数、参数个数、有无 try 块。
- 异常结构 `try_begin`/`try_end`/`catch` 成对出现，控制流还原前必须重建 try 区间，否则分支会错。
- `callthis` 与 `callarg*` 的差别是 this 显式占一个寄存器；还原 JS 语义时 this 就是 `p0`。
- 字段访问走 `ldobj`/`stobj`，其字段 id 指向 `ClassData` 的字段表，跨类同名不冲突。
- 数组访问走 `ldarr`/`starr`，严格比较用 `jstricteq`，宽相等用 `jeq`。
- 条件跳转后常接 `jmp` 汇合，还原 `if/else` 时按 pc 相对偏移手动算目标。
- 每条指令前的字节偏移是 patch 锚点，改指令必须保持字节长度不变，否则后续全部错位。
- 编码拼接：opcode 之后先按格式取寄存器（`v8` 取 1 字节、`v16` 取 2 字节），再取立即数，顺序或宽度错一位整条流就废。
- `lda.str` 的操作数是 4 字节字符串 id；`callthis` 后跟 8 位 `argc`，再跟 this 寄存器。
- `jmp` 用 16 位相对偏移，以当前指令起始为基准；跨函数跳转不存在，越界即函数边界。
- `newobj` 只分配，`initobj` 才调构造；构造实参走寄存器，返回值最终落回 acc。

### 5. 还原路线

- 首选官方 `ark_disasm`：位于 SDK 的 `toolchains/ark_disasm`（Windows 上是 `ark_disasm.exe`），不用另装环境。
- 版本不匹配会报错或吐乱码，先对齐 SDK 版本再谈还原；这一步决定后面所有工作是否有效。
- `.pa` 是文本 IR：`.function` 给寄存器数与参数数，`.record` 给类布局，`.stringpool` 给字符串常量。
- 读法：从 `srcEntry`/`pages` 对应的类名找入口函数，顺 `callthis` 往下走，遇到 `lda.str` 就看字符串含义。
- 混淆改名（`a`、`b`、`c`）不改语义：用调用图 + 字符串上下文 + 参数个数恢复命名，`check`/`verify`/`wrong` 这类串是锚点。
- DevEco Studio 能直接看编译产物与 ArkTS 结构，用来确认页面跳转与状态变量，比硬啃 `.pa` 快。
- ArkTS/JS 与 wasm 完全不同：没有线性内存和栈机语义，别把 wasm 反编译经验硬套过来。
- 遇到函数体被拆得极碎，先怀疑 `async`/生成器与编译期优化，闭合 try 区间再重读。
- 反编译到伪码时保留 `acc` 的隐式状态，别当普通变量，否则表达式树会反。
- 能“读”出条件就不要“改”：CTF 多数只需复现算法，patch 是最后手段。
- `.function` 头的参数计数含 `this`，实例方法读参数时要减一，否则整组寄存器编号都会偏。
- `.record` 的字段默认值与构造常量常同时出现在 `LiteralArray`，两处对照能把结构体补全。
- 方法名被混淆后，用 `srcEntry` 与页面路由串反查，命中率高于盲目遍历所有函数。

```powershell
ark_disasm.exe ets\modules.abc modules.pa
Select-String -Path modules.pa -Pattern "flag|correct|wrong|key"
```

### 6. 与 Android dex 的对照

- 容器：APK 与 HAP 都是 zip；APK 用 `classes.dex`，HAP 用 `ets/modules.abc`。
- 常量池：dex 的 `string_ids`/`type_ids`/`proto_ids` 对 abc 的 `LiteralArray` + 字符串表，思路都是「索引表 + 偏移」。
- 文本形态：smali 对 `.pa`，都可读、可回汇编；改完都要重算校验（dex 的 checksum 与签名，abc 的 adler32）。
- 运行时：`libark_jsruntime.so`（方舟 JS 运行时）对 `libart.so`（ART），同在 `libs/<abi>/`，都可下断点。
- native 桥：Android 是 `JNI_OnLoad` + `RegisterNatives`；HarmonyOS 是 `napi_module` 结构体 + `NAPI_MODULE` 宏，入口符号 `napi_register_module_v1`。
- `napi_define_properties` 把 ArkTS 侧函数名与 so 里的 C 函数绑定，断在这里能一次看清谁调了哪个 native。
- 逆向链因此是「ArkTS 字节码 → napi 注册表 → so」，CTF 常把真校验放 so，abc 层只留壳。
- 可见性：dex 的 `access_flags` 与 abc 的 `access_flags`（public/static/private）语义接近，可互推。
- 混淆：ProGuard/R8 改 dex 的类名与方法名；ArkTS 侧混淆在编译期完成，名字与字符串表一起变。
- 调试生态：Android 有 frida-server 与 jdwp；HarmonyOS 走 `hdc shell` 加 `napi` hook，可选项少。
- 指令风格：Dalvik 也是寄存器机，Panda 是累加器加寄存器混合，按 smali 直译会漏掉隐式 acc。
- 反编译成熟度：jadx 对 dex 接近源码级，abc 目前以 `.pa` 与 IR 为主，人工参与更多。
- 校验位置：dex 常把校验写在 Java 层；HarmonyOS 更常见「ArkTS 转发 + so 校验」。
- 完整性：APK 靠 v2/v3 签名块，HAP 靠签名文件与 `pack.info`，两者都在打包外层而非字节码内部。
- 因此从 Android 转过来的经验可以迁移七成：包结构、常量池、调用链思路通用，指令层必须重学。
- dex 的 `code_item` 头有 `registers_size`/`ins_size`，abc 的 `code_off` 头也有寄存器数与参数数，先对齐这两个数再看指令。
- dex 的 `debug_info` 保留行号映射，abc 的调试段常被 strip，源码级对应更难恢复。
- smali 的 `const-string v0, "x"` 对应 `.pa` 的 `lda.str "x"`，两边都是 id 引用而不是内联字节。

## 攻击链与解题流程

五个步骤按「先定性、再定位、最后求解」的顺序走，任何一步卡住都先回上一步确认文件与版本。

### Step 1：拆包并建立文件清单

**目的**：分清字节码、native 库与资源，避免一上来就反汇编错的 `.abc`。
**命令**：`7z x target.hap -oout`，再 `Get-ChildItem out -Recurse -Include *.abc,*.so`；同时读 `module.json` 的 `type`、`srcEntry`、`dependencies`。
**失败分支**：报非法压缩包时换 `7z x -tzip` 或 `unzip -O cp936`；条目名乱码不影响内容，按大小与 CRC 定位即可。

### Step 2：确认字节码版本与工具链

**目的**：锁定 `ark_disasm` 版本，避免版本错位导致整套指令解错。
**命令**：`Format-Hex out\ets\modules.abc -Count 64`，取 `version` 与 `pack.info` 的 SDK 编码比对后再选工具。
**失败分支**：魔术被改写时按字段顺序硬解析；版本号对不上就换 SDK，别试图“猜” opcode 表。

### Step 3：反汇编并锁定可疑字符串

**目的**：把字节码变成可读文本，先用字符串把范围压到几个函数。
**命令**：`ark_disasm modules.abc modules.pa`，再 `Select-String -Path modules.pa -Pattern "flag|correct|wrong|key"`。
**失败分支**：字符串被拼接或运行时生成时，改从 `napi` 导出表与 so 侧字符串反推。

### Step 4：用调用图回溯校验函数

**目的**：从字符串 id 回溯到引用它的函数，再顺调用链找到入口。
**命令**：在 `.pa` 中搜该串的 `lda.str`，记下所在 `.function`，再用 `callthis` 反查谁调用了它。
**失败分支**：调用图被动态属性或虚调用打断时，改看 `newobj` 的类 id 与 `ldobj` 的字段名，按数据流走。

### Step 5：写出解或定点 patch

**目的**：要么算出满足条件的输入，要么改字节让校验恒真。
**命令**：优先复现算法求逆；必须 patch 时改 `.pa`，用 `ark_asm` 回汇编，再重算头部 `check_sum`。
**失败分支**：重打包装不上就转纯静态本地跑算法；校验在 so 里则改 hook 或直接 patch 分支指令。

## 常见变体与绕过

1. **魔术被改写**：头部不再是 `Panda` → 按字段顺序硬解析，先用 `file_size` 与索引区自洽性验证。

2. **多 abc 分包**：主包只有入口，逻辑在 `ets/<feature>/modules.abc` 或 HSP → 按 `dependencies` 把依赖包解全。

3. **字符串加密**：`.pa` 里字符串表干净得可疑 → 断 `napi` 或运行时字符串构造点，看解密后的实参。

4. **逻辑全在 so**：abc 只有 UI 与转发 → 直接转 native，找 `napi_register_module_v1` 与导出函数。

5. **校验和与签名双保险**：改完 abc 加载失败 → 重算 adler32、复用原签名区，或改走调试安装。

6. **版本漂移**：同名字段在不同 SDK 下偏移变化 → 以 `version` 为准选反汇编器，禁止跨版本套模板。

7. **页面按需加载**：静态包里找不到目标页 → 抓首启与跳转时的读取，取动态下发的 `.abc`。

8. **完整性自检**：so 里读自身哈希或 abc 校验和 → 先定位自检函数再 patch，别先改字符串触发它。

## 工具与脚本模板

按使用频率排列，前四项覆盖八成场景；后几项用于攻坚 native 层。

    - **7z / unzip**：解 HAP/HSP，`7z l` 先看条目再决定解哪层
    - **Format-Hex / xxd**：看 `.abc` 前 64 字节，确认魔术、版本、`file_size`
    - **ark_disasm**：SDK `toolchains/` 自带，`.abc` 转 `.pa` 的首选入口
    - **ark_asm**：`.pa` 回汇编成 `.abc`，patch 后必经
    - **es2abc / es2panda**：官方前端，用来对照源码与字节码的生成关系
    - **abc2program**：把 `.abc` 转成程序 IR，适合写脚本批量扫类与方法
    - **DevEco Studio**：查看编译产物与 ArkTS 结构，确认页面与状态变量
    - **hdc**：设备侧安装与拉包，`hdc file recv` 可直接取已安装的 HAP
    - **Ghidra / IDA**：分析 `libs/arm64-v8a/*.so`，重点看 `napi` 注册与导出表
    - **frida**：hook `napi_register_module_v1` 与函数调用，观察 ArkTS 到 native 的实参
    - **Python struct**：按头部字段手写解析器，批量提取类名、字符串与方法表
    - **zlib.adler32**：改完 `.abc` 几行代码重算校验和并回写

## 易错点与验证

下表按「现象 → 原因 → 对策」组织，症状尽量照抄真实报错，便于对号入座。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解压报错或条目名乱码 | 压缩实现差异或文件名编码非 UTF-8 | 换 7z、显式指定编码，按大小与 CRC 定位内容 |
| 反汇编全是怪指令 | SDK 与字节码版本不匹配 | 用与 `version` 字段一致的 SDK 重跑 |
| 字符串表读出来是乱码 | MUTF-8 编码或字符串被加密 | 处理 `C0 80` 与代理对，或断运行时解密点 |
| 改完 abc 加载崩溃 | `check_sum` 未重算或长度变了 | 重算 adler32 并同步改 `file_size` |
| 找不到校验函数 | 校验在 native 或动态下发的分包里 | 转 so 侧找 `napi` 注册，或抓动态加载 |
| 重打包后装不上 | 签名校验或 `pack.info` 不匹配 | 复用原签名区，或只在调试环境安装 |

**验证要点**

- 头部 `file_size` 等于文件实际长度，否则先怀疑截断或附加数据。
- 重算的 `check_sum` 与原字段逐字节一致，才算 patch 干净。
- `.pa` 中函数数量与 `ClassData` 里方法数对得上，说明没解错段。
- 改后的 `.pa` 行数与原地指令数差值为零，避免插入破坏跳转偏移。
- so 侧能看到 `napi_register_module_v1` 符号，才能确认 native 链路存在。

## 进阶方向

从「能读」到「能写工具」是分水岭，以下按投入产出排序。

- 手写完整的 `.abc` 解析器，把头部、索引区、`ClassData`、`LiteralArray` 全部结构化输出。
- 从 `ark_disasm` 的 opcode 表反推指令编码，做自定义反编译器还原 ArkTS 伪码。
- 用静态分析框架（类 ArkAnalyzer 思路）在 abc 上做数据流与污点传播。
- 把 `es2panda` 生成的 AST 与 `.abc` 逐节点对齐，建立“源码到字节码”的映射。
- 研究 `libark_jsruntime.so` 里 `panda_file` 的加载与校验点，找可 hook 的时机。
- 对比不同 SDK 版本的头部与 opcode 差异，做跨版本通用反汇编器。
- 对 `.abc` 加载器做差分与模糊测试，找解析器边界问题。
- 研究 napi 层参数编组，从 so 侧反推 ArkTS 侧的数据结构。

## 参考来源

优先看源码与官方规范，二手文章只用来找线索。

- OpenHarmony ArkCompiler 源码仓库（`arkcompiler_ets_runtime`、`arkcompiler_toolchain`）
- OpenHarmony 应用包结构规范（HAP、HSP、HAR 三类包的目录与清单定义）
- Panda 字节码指令集说明（ArkCompiler ISA 文档）
- DevEco Studio 官方文档（编译产物、签名与安装流程）
- HarmonyOS 应用架构与 `module.json` 字段说明（应用模型文档）
- Panda 文件格式与 `LiteralDataAccessor` 实现（`panda_file` 源码）
