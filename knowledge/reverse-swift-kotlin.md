---
title: CTF Reverse - Swift Mangle/元数据 与 Kotlin 字节码/协程
categories:
  - reverse
topics:
  - Swift mangling 语法与 swift-demangle
  - Swift type metadata 与 vtable/witness table
  - __swift5_* 节与协议一致性记录
  - Kotlin @Metadata 注解字段
  - 协程状态机与 COROUTINE_SUSPENDED
  - Compose 编译器生成物
  - jadx/Ghidra/IDA 加载与还原
signals:
  - $s / _$s 符号
  - __swift5_types
  - swift-demangle
  - value witness table
  - Lkotlin/Metadata;
  - invokeSuspend
  - SpillingKt
  - ComposableSingleton
load_when: 遇到 iOS/macOS 的 Swift 二进制或 Android 的 Kotlin/Compose 字节码，需要还原符号、字段布局、挂起点或 Compose 分组时使用。
---

# CTF Reverse - Swift Mangle/元数据 与 Kotlin 字节码/协程

> **适用版本**: Swift 5.x–6.x（含 ABI stable 前后差异）、Kotlin 1.9–2.2、jadx 1.5.x、Ghidra 11.x、IDA 9.x
> **最后更新**: 2026-12-03
> **覆盖**: mangling 码表与拆解、type metadata 负偏移与 vtable、protocol conformance record、Kotlin Metadata 七个元素、协程 label 状态机、Compose lambda 与 group key
> **参考**: swiftlang/docs/ABI（TypeMetadata.rst、Mangling.rst）、kotlinlang Metadata API、JetBrains coroutines-codegen.md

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

**第一信号**

- 符号以 `_$s`（Mach-O 里 C 下划线 + `$s`）或 `$s` 开头，或老编译器用 `_T0`/`_T`；`nm`/`strings` 里出现 `__swift5_proto`、`__swift5_types`、`__swift5_meth` 之类节名。
- 进程依赖 `/usr/lib/swift/libswiftCore.dylib`，符号表里有 `swift_allocObject`、`swift_release`、`swift_getTypeByMangledNameInContext`。
- APK 里 DEX 字符串出现 `Lkotlin/Metadata;`、`kotlin/coroutines/Continuation`、`kotlinx/coroutines/`、`androidx/compose/runtime/Composer`。
- 方法体内有 `label` 字段自增和 `tableswitch`（`when (label)`），返回常量 `COROUTINE_SUSPENDED`。
- 类名形如 `MainKt$foo$1`、`ComposableSingletons$MainKt`、`$1$1$1` 这类编译器合成名。

**5 分钟检查清单**

```bash
# iOS/macOS 侧
file App && nm -an App | head -50
otool -l App | grep -E '__swift5|__objc'
nm -an App | grep -o '_\$s[A-Za-z0-9_$.]*' | xargs -n1 xcrun swift-demangle
# Android 侧
unzip -o app.apk 'classes*.dex' -d apk_x && jadx -d jadx_out apk_x
grep -rl 'Lkotlin/Metadata;' jadx_out | head
grep -rn 'COROUTINE_SUSPENDED\|invokeSuspend' jadx_out | head
```

**现象 → 推断**

| 现象 | 推断 |
| --- | --- |
| 符号 `_$s4main5checkyyF` | 模块 `main`，函数 `check() -> ()`，可直接叫回名字 |
| 有 `__swift5_proto` 但 `__swift5_types` 少 | 大量协议一致性来自泛型/库，实体类型较少 |
| `Ma` 结尾的符号 | 类型元数据访问器，调用点即"取 metadata 指针"处 |
| DEX 里 `label:I` + `tableswitch` | 该方法是 suspend 函数，每个 case 一个挂起点 |
| 出现 `SpillingKt.nullOutSpilledVariable` | 协程溢写清理（debug/新后端），说明有跨挂起变量 |
| `Composer.startReplaceableGroup(int)` | Compose 函数，int 即分组 key，可用于定位重组边界 |

## 核心知识点

### 1. Swift mangling 结构与常用码

`_$s` 后是"长度前缀标识符 + 类型/声明编码"：`4main`（模块名 4 字节）`5check`（函数名）`y`（空元组）`F`（函数）。长度前缀十进制，故 `$s4main5check_SiSSSbyF` 读作 `main.check(_: String, _: String) -> Bool`。

| 码 | 含义 | 码 | 含义 |
| --- | --- | --- | --- |
| `C` | class | `E` | extension |
| `V` | struct | `O` | enum |
| `P` | protocol | `F` | 函数（自由函数/方法） |
| `y` | 空元组 | `Si` | `Swift.Int` |
| `SS` | `Swift.String` | `Sb` | `Swift.Bool` |
| `Sd` / `Sf` | `Double` / `Float` | `Sa` | `Array` |
| `Sg` | `Optional`（后续跟实参） | `Ma` | 元数据访问器 |
| `Wl` | 惰性协议 witness table 访问器 | `So` | 导入的 ObjC/C 类型替换码 |

不要手撸解码：`xcrun swift-demangle`（Linux 用 `swift-demangle`）直接给出 `main.check(_: Swift.String, _: Swift.String) -> Swift.Bool`，批量见第 5 节。

### 2. type metadata 布局：负偏移才是关键

Swift metadata 指针指向"kind"附近，**value witness table 在 `-1`**（指针宽度的前一个字），class 的析构器在 `-2`。拿地址 `p` 后按下表读（64 位，单位 = 8 字节）：

| 偏移（指针索引） | struct/enum | class（ObjC 互操作平台） |
| --- | --- | --- |
| -2 | — | destructor |
| -1 | value witness table | value witness table |
| 0 | kind（1=struct, 2=enum） | kind / isa（>2047 视作 isa） |
| 1 | nominal type descriptor | superclass |
| 2 | 泛型实参向量 | 保留 |
| 3 | field offsets 向量 | 保留 |
| 4 | — | rodata（低位置 1 = Swift 类） |
| 5 | — | class flags（32 位） |
| 8 | — | nominal type descriptor |

kind 全表：class 0、struct 1、enum 2、optional 3、opaque 8、tuple 9、function 10、protocol 12、metatype 13、ObjC class wrapper 14、existential metatype 15。

field offsets 向量：每字段一个指针宽度的字节偏移，顺序 = `var` 声明顺序。按向量下标直接读即可复原布局，"按偏移大小排序"是错的。

### 3. vtable、witness table 与协议一致性记录

- **class vtable**：继承链自上而下内联 `parent 指针 → 泛型实参向量 → vtable → field offsets`。vtable 每项按声明顺序存方法实现指针，override 只替换对应槽，故"两条同长度 vtable 做 diff"能快速找出被改写的方法。
- **witness table 指针缓存**：Swift 在 class 元数据 **`-4` 起** 的负偏移处缓存"可用于快速 existential cast"的 witness table，未遵循该布局的类型这里为 null（只有编译期可用的那套）。
- **protocol conformance record**（独立节，通常 `__swift5_proto`，运行期线性扫描）包含四个 32 位相对偏移字段：

| 字段 | 低 2 位语义 |
| --- | --- |
| protocol descriptor | bit0=1 表示间接（存的是指针地址而非描述符本身） |
| conforming type | 0=nominal descriptor、1=间接、2=保留、3=ObjC class 对象指针 |
| witness table | 0=直接引用 witness table、1=无条件一致性 accessor 函数、2=条件一致性 accessor |
| 保留 | 末尾 32 位 |

witness table 首指针指向该 conformance 的描述符，其后按协议 requirement 顺序排实现指针（ABI 文档未逐字段给出，**需实测**：deref 表首指针与 conformance record 地址对比）。

### 4. Kotlin `@kotlin.Metadata` 七元素

`@kotlin.Metadata` 只作用于 CLASS，反编译器的"知识底座"全靠它：

| 元素（JVM 短名） | 含义 |
| --- | --- |
| `kind` (k，默认 1) | 1=class/facade、2=file facade、3=多文件 part、4=多文件 facade |
| `metadataVersion` (mv) | 元数据格式版本，决定 d1 的解析方式 |
| `bytecodeVersion` (bv，默认 [1,0,3]) | 目标字节码版本 |
| `data1` (d1) | 自定义二进制格式（protobuf 风格）的字符串数组，**格式随 kind 变化**，可为空 |
| `data2` (d2) | 明文常量池（复用的字符串） |
| `extraString` (xs) | 多文件 part 类的 facade 内部名 |
| `packageName` (pn) | 包名；`extraInt` (xi) 携带若干位标志 |

删掉或伪造 `@Metadata` 后 jadx 退化为"按字节码猜"，只能靠 `javap -p -c` 与状态机形状；反过来给库类补 Metadata 可恢复可读签名（需与 mv 版本对齐，需实测）。

### 5. 协程状态机与 Compose 生成物

JVM 后端的 suspend 函数被改写成 **CPS**：多一个 `$completion: Continuation` 参数，函数体变成 `when (label)` 分派，每个挂起点前写 `label = n`，挂起调用返回 `COROUTINE_SUSPENDED` 时整个栈逐层返回该常量。

- 生成的 `invokeSuspend($result: Any?)` 才是真实逻辑入口，`resumeWith` → `invokeSuspend`。
- 旧后端 Kotlin Metadata 里父 continuation 字段叫 `continuation`，LVT/新后端叫 `$completion`；`label` 两代都叫 `label`。
- continuation 类带 `@DebugMetadata`（c=类名、f=源文件、l=行号、m=方法名、i=局部变量、s=签名），其 `label` 数组把"挂起序号 → 源码行号"对上，是还原控制流最快的入口。
- 插桩点：`InlineMarker.mark(0/1)` 界定挂起调用、`SpillingKt.nullOutSpilledVariable` 清溢写槽、`-Xenhanced-coroutines-debugging` 额外插 `$ecd$checkContinuation`/`$ecd$tableswitch`。

Compose 方面：`@Composable` 函数额外附加 `Composer` 与 `int $changed` 参数，lambda 编译成 `ComposableLambdaImpl`，无捕获的共享 lambda 落在 `ComposableSingletons$XxxKt`；函数体首部 `Composer.startReplaceableGroup(<key>)` 的 int 即分组 key。逆向时看 `startReplaceableGroup` 嵌套与 `$changed` 分支，即可还原"哪段 UI 在什么条件下重组"。

## 攻击链与解题流程

**Step 1 判定平台与语言**：`file`/`otool -l`/`jadx` 三分法。失败分支：无 `__swift5_*` 但有 ObjC 段 → 走 ObjC；APK 里只有 `.so` → 直接分析 native，Kotlin 只是壳。

**Step 2 恢复符号名（Swift）**：`nm -an App | grep -o '_\$s[A-Za-z0-9_$.]*' | while read s; do echo "$s => $(echo "${s#_}" | xcrun swift-demangle)"; done`。目标：找出 `check`/`verify`/`decrypt`。失败分支：符号被 strip 时改用 `__swift5_meth` 方法名表 + `Ma` 访问器交叉定位，或对 `swift_getTypeByMangledNameInContext` 调用点下断。

**Step 3 用 metadata 复原字段布局**：对目标 struct 的 `Ma` 访问器返回值偏移 +1 取 nominal descriptor、+3 取 field offsets 向量，逐项读字节偏移，得到"输入/密钥/长度"排布。失败分支：class 走 +4 的 rodata；向量为空说明是泛型实例化后的运行期值，只能动态读。

**Step 4 处理 Kotlin 逻辑**：`jadx --show-bad-code` 看协程；`javap -p -c -constants` 对照 `label` 赋值与 `tableswitch` 标出每个挂起点。失败分支：三层以上 lambda 读不懂 → 用 `DebugMetadata.l` 行号表按源码顺序重建。

**Step 5 复算与验证**：用 Python 重算第 3、4 步得到的常量/算法，比对二进制期望输出。失败分支：差一位 → 检查是否把 field offsets 排序了，或漏了 `$changed` 位掩码分支。

**Step 6 提取答案并交叉验证**：静态复算与动态 hook 两条独立路径一致再落笔。

## 常见变体与绕过

- **Swift 4 及更早**：前缀 `_T0`/`_T`，metadata 用绝对指针而非 `__swift5_*` 相对偏移；`swift-demangle` 仍可解，节解析逻辑要换分支。
- **泛型 + 条件一致性**：conformance record 第三字段低 2 位为 2 时 witness table 要经 accessor 调用，静态读表会崩。
- **`@inlinable`/`@frozen`**：函数被内联，符号表里可能没有，改在调用点找常量。
- **协议见证指向库**：`__swift5_proto` 数量多通常来自依赖库，不是混淆。
- **Kotlin 混淆器**（ProGuard/R8/Allatori）：类名被改，但 `@Metadata` 的 d1/d2 仍留原始签名，jadx 常能反解；Metadata 被剥离则退化为纯字节码分析。
- **Compose 插件版本差异**：group key 与 `$changed` 位布局随 Compose Compiler 版本变化，跨版本套用会错位（需实测）。
- **协程内联**：`inline suspend` 不生成状态机，按 `COROUTINE_SUSPENDED` 字面量反查更稳。

## 工具与脚本模板

**批量 demangle + 过滤关键字**

```bash
#!/usr/bin/env bash
# 用法: ./dm.sh App | grep -i check
set -euo pipefail
nm -an "$1" | awk 'NF>=3{print $3}' | grep -E '^_(\$s|T0|T)' | while read -r s; do
  printf '%s\t%s\n' "$s" "$(printf '%s' "${s#_}" | xcrun swift-demangle --simplified)"
done
```

**从 javap 输出定位协程挂起点**

```bash
javap -p -c -constants -cp out com/example/MainKt 2>/dev/null \
 | awk '/label/ && /putfield|iput/ {print "SET", $0} /tableswitch|lookupswitch/ {print "SW", $0} \
        /COROUTINE_SUSPENDED/ {print "SUSP", $0}'
```

**jadx 里手工核对 Metadata**：`grep -o '@kotlin.Metadata([^)]*)' -r jadx_out | head -3`，先确认 kind/版本再决定是否相信 jadx 的签名。

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 把 metadata 指针当 offset 0 起点读字段 | kind 读成垃圾、崩溃 | 先 `p & ~7` 对齐后读 `p[0]` 应是 0–15 |
| 忘记 value witness table 在 `-1` | 误把 vwt 当 kind | 检查 `p[-1]` 是否落在 `__const`/库地址区间 |
| 按栈偏移排序复原 struct | 字段顺序全错 | 用 field offsets 向量下标而非排序 |
| 直接静态读条件一致性 witness table | 读到 0 或崩溃 | 看 conformance record bit 低 2 位是否为 2 |
| 把 `$completion` 当业务参数 | 参数个数错位 | 与 `@DebugMetadata.v` 签名比对 |
| 只看 `invokeSuspend` 不看 `resumeWith` | 漏掉"谁恢复了我" | `grep -rn 'resumeWith' jadx_out` |
| 认为 `label` 初值一定是 0 | 分派进错误分支 | 构造器里 `label = 0` 的 putfield 确认 |

**确认假设**：任何"读懂了布局"的判断都要有反例测试——改掉某字段偏移后复算结果必须变化；Swift 侧用 `Ma` 返回值 + 动态 `memory read` 对照，Kotlin 侧断点打印 `label`。

## 进阶方向

- 用 `__swift5_reflstr`（反射字符串表）配 metadata，自动生成"字段名+类型+偏移"结构体定义灌回 IDA/Binja。
- 设备侧 `swift-reflection-dump` 对比静态解析结果，验证布局推断。
- 直接实现 d1 的 protobuf 解码（`KotlinClassMetadata`），绕过 jadx 拿完整签名与空安全信息。
- 解析 `startReplaceableGroup` key 树 + `$changed` 位掩码，重建"状态 → 重组"图，找出被状态隐藏的分支。

## 参考来源

- [Swift ABI: Type Metadata](https://raw.githubusercontent.com/swiftlang/swift/main/docs/ABI/TypeMetadata.rst) — 访问于 2026-12-03
- [Swift ABI: Mangling](https://raw.githubusercontent.com/swiftlang/swift/main/docs/ABI/Mangling.rst) — 访问于 2026-12-03
- [kotlin.Metadata API 文档](https://kotlinlang.org/api/core/kotlin-stdlib/kotlin/-metadata/) — 访问于 2026-12-03
- [JetBrains: Coroutines codegen 设计文档](https://github.com/JetBrains/kotlin/blob/master/compiler/backend/src/org/jetbrains/kotlin/codegen/coroutines/coroutines-codegen.md) — 访问于 2026-12-03
- [jadx - Dex 反编译器](https://github.com/skylot/jadx) — 访问于 2026-12-03
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) — 访问于 2026-12-03
- [Compose 编程思想（官方）](https://developer.android.com/develop/ui/compose/mental-model) — 访问于 2026-12-03
- [Swift 源码仓库（stdlib/ABI 文档）](https://github.com/swiftlang/swift) — 访问于 2026-12-03
