---
title: CTF Reverse - Dart / Flutter 逆向
categories:
  - reverse
topics:
  - Dart AOT
  - Flutter engine
  - libapp.so
  - blutter
  - reFlutter
  - kernel_blob
signals:
  - libapp.so
  - libflutter.so
  - flutter_assets
  - kernel_blob.bin
  - Dart snapshot
load_when: 题目是 Flutter/Dart 应用，或需要在 libapp.so 中定位 Dart 函数与字符串。
---

# CTF Reverse - Dart / Flutter 逆向

> **适用版本**: Flutter 3.x – 3.3x、Dart 3.x；blutter 需匹配 Dart SDK 版本
> **最后更新**: 2026-11-29
> **覆盖**: Flutter 产物结构、Dart AOT snapshot、blutter/reFlutter、kernel_blob、Frida hook、字符串与对象池
> **参考**: blutter、reFlutter、OWASP MASTG Flutter、Dart SDK

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- APK 中有 `lib/*/libflutter.so`、`lib/*/libapp.so`、`assets/flutter_assets/`。
- iOS IPA 有 `Frameworks/App.framework/App`、`Frameworks/Flutter.framework`。
- 桌面端有 `data/flutter_assets/`、`libapp.so`/`app.so`。
- 调试包有 `kernel_blob.bin`。

### 5 分钟检查清单

```bash
unzip -l app.apk | grep -E "libflutter|libapp|flutter_assets|kernel_blob"
strings -a lib/arm64-v8a/libapp.so | grep -iE "flag|check|verify" | head
xxd -l 64 lib/arm64-v8a/libapp.so
file lib/arm64-v8a/libapp.so
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| 只有 `libapp.so`，无 Java 逻辑 | Dart AOT，需 blutter |
| 有 `kernel_blob.bin` | debug/profile 构建，Dart kernel 可直接分析 |
| `libflutter.so` 版本明确 | 用于匹配 blutter 的 Dart 版本 |
| 字符串被混淆 | `--obfuscate`，但结构仍在 |

## 核心知识点

### 1. Flutter 产物结构

```text
lib/arm64-v8a/libflutter.so     # Flutter engine（C++）
lib/arm64-v8a/libapp.so         # Dart AOT snapshot + 代码
assets/flutter_assets/
  kernel_blob.bin               # debug/profile：Dart kernel（dill）
  AssetManifest.json
  FontManifest.json
```

- Release 包没有 `kernel_blob.bin`，Dart 代码在 `libapp.so` 里。
- `libapp.so` 是 ELF，但符号被剥离，Dart 函数没有常规符号。
- Dart 对象池（object pool）保存字符串、类型、常量，是恢复逻辑的关键。

### 2. Dart AOT snapshot

`libapp.so` 内含：

- **Instructions**：AOT 编译的机器码，函数入口连续存放。
- **Object pool**：字符串、类型参数、常量、ic data。
- **Isolate snapshot**：堆初始状态（类、全局变量）。
- **Symbols**：`--obfuscate` 后名字变短，但结构保留。

Dart 调用约定（ARM64）：参数在 `x0`–`x7`，返回值 `x0`；Dart 堆对象指针带 tag（如 `0x...` 低位标记），在 Frida 里打印时要去 tag。

### 3. blutter

针对 Android arm64 的 Dart AOT 反汇编器，输出：

```text
asm/            # 每个 Dart 函数的反汇编，带对象池注释
pp.txt          # 对象池、类、函数、字符串
objs.txt        # 对象详情
```

用法：

```bash
git clone https://github.com/worawit/blutter
cd blutter && python3 scripts/install_deps.py
python3 blutter.py path/to/app/lib/arm64-v8a out_dir
```

限制：

- 只支持 Android arm64（部分分支支持 arm32）。
- 需要匹配 Dart 版本（脚本会从 `libflutter.so` 自动识别）。
- 输出是汇编级，需配合对象池注释阅读。

### 4. reFlutter

通过替换 `libflutter.so` 为带 VM service 的 patched engine，重打包 APK，从而：

- 开启 Dart VM service（默认端口 8888）。
- 用 `flutter attach`/DevTools 连接。
- 配合 Frida 动态 hook。

```bash
pip install reflutter
reflutter app.apk
# 按提示选择 release/rebuild，输出 repacked apk
```

注意：只对未加固、未校验签名的包有效；重打包会改签名，需自行处理校验。

### 5. kernel_blob.bin（debug 包）

`kernel_blob.bin` 是 Dart kernel 二进制（dill），包含完整 AST/字节码。可用 Dart SDK 的 kernel 工具解析：

```bash
# Dart SDK 自带 pkg/vm/bin/dump_kernel.dart 等工具
dart pkg/vm/bin/dump_kernel.dart kernel_blob.bin out.dill
```

若题目给的是 debug 包，优先走这条路，比 AOT 反汇编容易得多。

### 6. 定位关键逻辑

- `strings libapp.so | grep -i flag` 找明文。
- 在 `pp.txt` 中搜字符串，找到对象池索引，再找引用它的函数。
- 在 `asm/` 中搜对象池偏移（`PP+0x...`）。
- 校验逻辑常是逐字符比较或变换，找循环 + 常量表。

## 攻击链与解题流程

### Step 1：判断构建类型

有 `kernel_blob.bin` → debug，走 kernel 路线；否则 AOT，走 blutter。

### Step 2：提取产物

```bash
apktool d app.apk -o app_src
ls app_src/lib/arm64-v8a/
```

### Step 3：静态分析

```bash
python3 blutter.py app_src/lib/arm64-v8a blutter_out
grep -n "flag" blutter_out/pp.txt | head
```

### Step 4：动态验证

reFlutter 重打包 + `flutter attach`，或 Frida hook 关键函数：

```js
// 地址来自 blutter asm 输出
const base = Module.findBaseAddress("libapp.so");
Interceptor.attach(base.add(0x123456), {
  onEnter(args) { console.log("arg0", args[0]); },
  onLeave(ret) { console.log("ret", ret); },
});
```

### Step 5：还原算法

- 从 asm 读出变换/比较逻辑。
- 用 Python 重写，跑出 flag。
- 若是 native plugin（C/C++），另开 IDA 分析 `lib*.so`。

## 常见变体与绕过

- **Dart 混淆**：`--obfuscate` 只改名字，字符串与结构仍在。
- **字符串加密**：Dart 层解密函数，hook 其返回值。
- **Flutter 加固**：libapp.so 加密/壳，需 dump 内存。
- **自定义 engine**：`libflutter.so` 被改，blutter 版本识别失败，手动指定 Dart 版本。
- **iOS**：`App.framework/App` 为 arm64 AOT，blutter 不支持，需 IDA + 对象池手工分析。

## 工具与脚本模板

### 快速提取字符串

```bash
strings -a -n 6 libapp.so | sort -u | grep -iE "flag|ctf|correct|wrong" | head -50
```

### Frida 打印 Dart 字符串（简化）

```js
function dartString(p) {
  // Dart String 布局随版本变化，先用 blutter 确认真实偏移
  return p.readUtf8String();
}
```

### 批量反汇编（blutter 输出检索）

```bash
grep -RIn "PP+0x" blutter_out/asm | grep -i "flag" | head
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 版本不匹配 | blutter 崩溃/输出错乱 | 按 libflutter.so 版本选 Dart SDK |
| 只看 Java 层 | 找不到逻辑 | Dart 逻辑在 libapp.so |
| 把 release 当 debug | 没有 kernel_blob | 用 blutter 分析 AOT |
| 重打包后闪退 | 签名/完整性校验 | 关校验或 patch |
| Frida 地址错 | 崩溃 | 用模块基址 + blutter 偏移 |
| 忽略 arm32/x86 | 只解了 arm64 | 按设备 ABI 选 so |

## 进阶方向

- Dart VM service 协议利用。
- AOT snapshot 反编译为伪 Dart（研究项目）。
- Flutter 插件 native 层逆向。
- 自研 engine 的符号恢复。

## 参考来源

- [blutter](https://github.com/worawit/blutter) — 访问于 2026-11-29
- [reFlutter](https://github.com/Impact-I/reFlutter) — 访问于 2026-11-29
- [OWASP MASTG - Flutter 逆向](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0156/) — 访问于 2026-11-29
- [Dart SDK](https://github.com/dart-lang/sdk) — 访问于 2026-11-29
- [Flutter 官方文档](https://docs.flutter.dev/) — 访问于 2026-11-29
- [Blutter 指南（CSDN）](https://blog.csdn.net/gitblog_00620/article/details/155216951) — 访问于 2026-11-29
