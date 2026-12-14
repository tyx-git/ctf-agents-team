---
title: "CTF Misc - Android hiddenapi 绕过"
categories: ["misc"]
topics: ["hiddenapi", "VMRuntime", "非 SDK 接口限制", "反射与 Unsafe", "ART 运行时", "logcat 检测"]
signals: ["logcat 出现 Accessing hidden ... (blocked, reflection, denied)", "崩溃栈顶层是 NoSuchMethodException 且方法名是 @hide 成员", "APK 里出现 dalvik/system/VMRuntime 或 setHiddenApiExemptions 字符串", "targetSdk 与设备 API level 的组合正好落在 max-target-<s> 的过期区间", "native 库 dlsym 引用 libart.so 或 _ZN3art 前缀符号", "settings get global hidden_api_policy 返回 0 或 1", "进程 maps 出现 liblsplant、libfrida 等注入段", "Android 16（API 36）设备上使用旧豁免前缀后仍被拒"]
load_when: "题目要求在 Android 应用或 CTF 样本里调用 @hide 接口、给出的崩溃是 NoSuchMethodException/NoSuchFieldException，或需要判断某个 hiddenapi 绕过手法在 API 28–36 的哪一档仍然有效时加载。"
---

# CTF Misc - Android hiddenapi 绕过

> **适用版本**：Android 9–16（API 28–36）；ART 分支 android10–android16；需要 root、调试版或宿主框架（LSPosed/EdXposed）的手法单独标注。
> **最后更新**：2026-12-14
> **覆盖**：非 SDK 接口的名单模型与判定路径、策略档位、四类绕过原语（反射链、Unsafe/ArtMethod、JNI、运行时 hook）、以及 logcat/栈帧/策略文件三角验证。
> **参考**：AOSP `art/runtime/hidden_api.cc` 与官方非 SDK 接口文档、`hiddenapi-flags.csv` 按 API 级别的发布页、LSPosed 的 HiddenApiBypass 实现。
> **边界**：`knowledge/mobile-android-dynamic-load.md` 讲 SO 动态加载、JNI 装载与 namespace 限制；本文只讲 Java 层“非 SDK 接口限制”的策略模型与绕过验证，不展开 native 加载器细节。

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

hiddenapi 的特征是“**方法看起来不存在**”，而不是“调用被拒绝”。下面每条都能一步验证：

- `adb logcat | grep -i 'Accessing hidden'` 出现 `Accessing hidden method L…;->…(…) (blocked, reflection, denied)` 或旧格式 `(light greylist, reflection)`——warning 只在**允许但警告**时出现，被彻底拒绝时往往只剩异常。
- 崩溃栈是 `java.lang.NoSuchMethodException: android.app.ActivityThread.currentActivityThread []`、`NoSuchFieldException`、`NoSuchMethodError` 一类，且目标成员在 `android.jar` 里查不到（`javap -p -classpath android.jar`）。
- 反编译产物里出现 `dalvik/system/VMRuntime`、`setHiddenApiExemptions`、`getDeclaredMethod("forName"`、`sun.misc.Unsafe`、`artMethod` 这些字符串（`jadx` 搜索或 `strings classes*.dex`）。
- `adb shell dumpsys package <pkg> | grep -E 'targetSdk|minSdk'` 的 `targetSdk` 与设备 `ro.build.version.sdk` 组合，落在某个 `max-target-<s>` 名单的“过期”区间：同一成员在 `targetSdk` 提高后从允许变拒绝。
- `adb shell getprop ro.debuggable` 为 `1`，或 `settings get global hidden_api_policy` 非 `2`——调试版/被改过策略的设备，豁免行为与量产机不同。
- native 侧 `strings libxxx.so | grep -E 'libart\.so|_ZN3art'` 命中：说明走的是 JNI/符号级调用，不是 Java 反射。
- `/proc/<pid>/maps` 出现 `liblsplant.so`、`libfrida-gadget.so`、`libriru` 一类注入段——绕过发生在运行时 hook 层而不是调用层。
- 同一 APK 在 API 28 设备正常、在 API 34+ 设备抛 `NoSuchMethodException`：典型的“名单随 API 递增收窄”，不是代码 bug。
- `atrace`/`simpleperf` 采样里出现 `art::hiddenapi::GetMemberAction` 或 `ShouldDenyAccessToMember` 的热点，说明判定确实被执行（而不是被 hook 掉）。

## 核心知识点

### 限制模型：五种名单、两个域与一次判定

ART 在解析成员（反射、`MethodHandle`、链接期）时调用 `hiddenapi::GetMemberAction`，输入是**成员签名 + 调用方域**，输出 `allow` / `allow-but-warn` / `deny` 三档（旧版本还有 toast 档）。名单来自 `hiddenapi-flags.csv`：

| flag | 含义 | 现代行为 |
|---|---|---|
| `sdk` | 公开 SDK | 永远允许 |
| `unsupported` | 旧称 greylist，无公开替代 | 允许但警告；高 targetSdk 下拒绝 |
| `max-target-<s>` | 仅对 `targetSdk <= s` 可用 | 超出即拒绝，`s` 覆盖 O/P/Q/R/S 等档 |
| `blocked` | 旧称 blacklist | 一律拒绝，且**表现为成员不存在** |
| `core-platform-api` | 平台内部使用 | 仅 `kCorePlatform` 域可用 |

“两个域”指 `kCorePlatform`（boot classpath 里的平台代码）与 `kPlatform`（普通应用）。同一个 `@hide` 成员对平台代码是允许的、对应用是拒绝的——所以 `app_process` 以 shell uid 跑起来的脚本，判定结果和普通 APK 不同。

关键行为差异：`blocked` 成员在反射里**伪装成不存在**（`getDeclaredMethod` 抛 `NoSuchMethodException`），而 `unsupported`/`max-target-*` 命中时是“能用 + logcat 警告”。排错时先分清是哪一种，否则会误以为是混淆或签名问题。

### 策略下发：档位、API level 与设备形态

- 判定策略由 `hiddenapi::EnforcementPolicy` 表示：`kDisabled`、`kJustWarn`、`kEnabled`。量产机默认 `kEnabled`；`ro.debuggable=1` 的调试版可被 `settings` 或 VM 参数改成 `kJustWarn`/`kDisabled`。
- 名单**按 API level 分别发布**：官方文档按版本给出 `hiddenapi-flags.csv`（例如 Android 16 / API 36 对应 Baklava 分支的清单），因此“某成员在 A 版本可用、B 版本被拒”是设计行为而非回归。
- 应用侧只受 `targetSdk` 影响，不受 `compileSdk` 影响：`compileSdk` 决定编译期能不能引用，`targetSdk` 决定运行期名单档位。CTF 里“把 targetSdk 改小”之所以有效，是因为旧档位仍在名单里，但这条在真实分发里会被应用商店政策挡住。
- max-target 名单是**滚动过期**的：`max-target-o` 只对 `targetSdk <= 26` 生效，设备升级不会改变判定，改 `targetSdk` 才会。

### 绕过原语一：反射链与 `setHiddenApiExemptions`

`dalvik.system.VMRuntime` 有一个 `@hide` 方法 `setHiddenApiExemptions(String[] signaturePrefixes)`，语义是“把**签名前缀**命中的成员全部放行”。前缀按 `L` 开头的描述符匹配，因此传 `{"L"}` 等于全放行，传 `{"Landroid/os"}` 只放行该包。

历史可行的调用链（“双重反射”）：

1. 用 `Class.class.getDeclaredMethod("forName", String.class)` 拿到 `forName` 的 `Method` 对象（`Class` 是公开类，这一步不受限）。
2. `invoke(null, "dalvik.system.VMRuntime")` 得到隐藏类的 `Class`。
3. 在该 `Class` 上 `getDeclaredMethod("getRuntime")` 与 `getDeclaredMethod("setHiddenApiExemptions", String[].class)`。
4. `invoke` 拿到单例并设置前缀。

为什么这条链在早期有效、后来不一定：`getDeclaredMethod` 本身对隐藏类的**类查找**是放行的，真正被判定的是 `Method.invoke` 的**调用方**。当策略为 `kJustWarn` 时它只打 warning；策略为 `kEnabled` 且成员是 `blocked` 时，`getDeclaredMethod` 会先抛 `NoSuchMethodException`，链在第 3 步就断。**是否可用必须以设备实测为准**，不要照抄“某版本一定行”的结论。

### 绕过原语二：Unsafe/ArtMethod、JNI 与运行时 hook

- **Unsafe + ArtMethod**：`sun.misc.Unsafe` 的 `theUnsafe` 字段可拿到实例，再用它读 `Method` 对象的内部 `artMethod` 指针，绕过 Java 层的成员查找。LSPosed 的 `HiddenApiBypass` 走的就是这类思路（并针对不同 ART 版本做偏移适配）。风险是偏移随版本变，`artMethod` 字段名/布局在 `android10`–`android16` 之间有调整，需要版本分支。
- **JNI 直调**：native 侧 `GetStaticMethodID`/`GetMethodID` 拿到 `jmethodID` 后直接 `Call*Method`。多数 ART 版本把 hiddenapi 判定放在 Java 反射与 `MethodHandle` 解析路径上，JNI 查找不做同一判定——这是“native 兜底”的机制来源；但 `GetMethodID` 对不存在成员仍返回 `NULL` 并抛 `NoSuchMethodError`，且受 namespace 限制（`libart.so` 默认不可 `dlopen`）。
- **运行时 hook**：inline hook `art::hiddenapi::GetMemberAction` 或 `ShouldDenyAccessToMember`，让判定恒返回 allow。需要 root/框架（LSPosed、EdXposed）或 ptrace 注入；特征是 `maps` 里的注入段与 `libart.so` 的代码页被改（可被 `checksum` 类检测发现）。
- **VM 参数**：`-Xhidden-api-policy:disabled|just-warn|enabled` 可经 `dalvik.vm.extra-opts` 下发，但改 prop 需要 root 且要重启 zygote；属于“设备级”而非“应用级”绕过。

### 时效性：当前版本窗口与失效分层

| 能力 | 状态 | 版本/年份锚点 |
|---|---|---|
| 名单与判定仍在 ART 内，按 API 级别发布 | 仍然成立 | Android 9（API 28）引入；Android 16（2025 年，API 36）仍有独立 `hiddenapi-flags.csv` |
| `blocked` 成员表现为“不存在” | 仍然成立 | API 28 起一致；`NoSuchMethodException` 是最稳定的判据 |
| `setHiddenApiExemptions` 反射链 | 条件可用 | 早期（API 28–29）常用；API 30+ 视策略档位与成员 flag，以实测为准 |
| `settings put global hidden_api_policy 1` | 条件可用 | 需 `ro.debuggable=1` 或 root；量产机上无效 |
| `max-target-*` 名单随 `targetSdk` 放行 | 窗口收窄 | 名单滚动过期；降 `targetSdk` 可绕但被分发政策禁止 |
| Android 14–16（API 34–36）对 `unsupported` 的宽容 | 窗口收窄 | 高 targetSdk 下 `unsupported` 也拒绝，仅 `max-target-*` 旧档位残留 |
| 直接改 `/system/etc/hiddenapi-flags.csv` | 已失效 | user 构建下名单烘进 boot classpath 的 dex 头，系统分区只读 |
| Android 8.1 及以前的 light greylist 只警告 | 仅历史题 | API 27 及以前；复现需旧镜像 |

### 检测面：logcat、栈帧与策略文件的三角

- **logcat**：tag 为 `hiddenapi` 的消息形如 `Accessing hidden method L…;->… (unsupported, reflection, allowed)`；`denied` 结尾说明被拒但调用方捕获了异常，`blocked` 则常无 warning。
- **栈帧**：`NoSuchMethodException` 的 message 是 `类名.方法名 [参数类型列表]`，可据此反推目标成员（这是 CTF 里“从报错还原隐藏 API”的最短路径）。
- **策略文件/属性**：`getprop | grep -i hiddenapi`、`settings list global | grep -i hidden`；`dumpsys package` 里的 `hiddenapi` 相关字段在不同版本命名不一，以实测为准。
- **映射**：`/proc/<pid>/maps` 是否有注入段、`libart.so` 的代码段是否可写（`r-xp` 被改成 `rwxp` 是 inline hook 的强信号）。
- **调用序列**：`Class.forName` → `getDeclaredMethod` → `Method.invoke` 的三连是反射链的固定形状，`simpleperf`/`atrace` 的调用栈可以直接看出来。

## 攻击链与解题流程

### Step 1：确认 API level、targetSdk 与策略档位（只读）

**目的**：把“该用哪一档原语”变成可判定的三行输入，避免在不支持豁免的设备上白试。

**命令**：

```bash
adb shell getprop ro.build.version.sdk
adb shell getprop ro.build.version.release
adb shell getprop ro.debuggable
adb shell dumpsys package com.example.app | grep -E 'targetSdk|minSdk|versionName'
adb shell settings get global hidden_api_policy
```

**失败分支**：`dumpsys: Can't find service: package` 说明 adb 连到了未起完的设备或 shell 权限不足，`adb root` 后重试；`settings: Not allowed` 是 shell 无 `WRITE_SECURE_SETTINGS`，改用 `getprop dalvik.vm.extra-opts` 观察；`grep: targetSdk` 无输出说明 APK 用 `targetSdkVersion` 写在 manifest 但 `dumpsys` 版本不同，改用 `aapt2 dump badging base.apk | grep sdkVersion`。

### Step 2：复现被拦调用并抓到真实错误形态

**目的**：区分 `blocked`（伪装不存在）、`unsupported`（警告放行）与 `max-target`（按 targetSdk 拒）三种，后面的绕过选择完全依赖这一步。

**命令**：

```bash
adb logcat -c
adb shell am start -n com.example.app/.MainActivity
adb logcat -d | grep -iE 'Accessing hidden|hiddenapi'
adb shell dumpsys dropbox --print data_app_crash | grep -A15 'NoSuchMethod'
```

**失败分支**：`logcat: /dev/log/main: Permission denied` 是 Android 12+ 的日志权限收紧，用 `adb shell logcat`（shell 身份）而不是应用内读；抓不到 warning 但有 `NoSuchMethodException`，基本可判为 `blocked`；`dumpsys dropbox` 为空说明是 `Java` 层被 `try/catch` 吞了，改在 `InvocationTargetException` 处打栈。

### Step 3：按版本选原语并最小化依赖

**目的**：在“能用”的前提下选**噪声最小**的那条，避免一上来就注入 native 库。

**命令**：

```bash
# 设备侧：先用 d8 生成的测试 APK 复现反射链，不引入第三方库
adb push base.apk /data/local/tmp/t.apk
adb shell pm install -r /data/local/tmp/t.apk
adb shell am instrument -w -e class com.example.HiddenTest com.example.test/androidx.test.runner.AndroidJUnitRunner
# 反编译侧：确认目标成员名与签名
jadx -d /tmp/out base.apk --show-bad-code
grep -rn 'VMRuntime\|setHiddenApiExemptions\|artMethod' /tmp/out/sources | head
```

**失败分支**：`java.lang.NoSuchMethodException: dalvik.system.VMRuntime.getRuntime []` 说明连 `getRuntime` 都被拒（策略为 `kEnabled` 且该类整体 `blocked`），改走 JNI/Unsafe；`java.lang.UnsatisfiedLinkError: dlopen failed: library "libart.so" is not accessible for namespace: classloader-namespace` 是 namespace 限制，需 `android_dlopen_ext` + 公共 namespace 或从 `/apex/com.android.art/lib64/` 读取；`INSTALL_FAILED_TEST_ONLY` 是 `android:testOnly="true"`，加 `-t` 重装。

### Step 4：验证豁免真的生效（而不是“没抛异常”）

**目的**：证明目标 `@hide` 成员被调到了，且不是被 catch 掉或被代理类顶替。

**命令**：

```bash
adb logcat -c; adb shell am start -n com.example.app/.MainActivity
adb logcat -d | grep -iE 'Accessing hidden' | tail -n 20
adb shell run-as com.example.app ls /proc/self/maps 2>/dev/null
adb shell dumpsys meminfo com.example.app | head -n 20
```

**失败分支**：`run-as: package not debuggable` 是 release 包，改用 `adb shell cat /proc/$(pidof com.example.app)/maps`（需 root）；调用成功但 logcat 仍有 `denied`，说明命中的是“另一条同名调用路径”，检查是否有多处反射入口；返回值为 `null` 且无异常，往往是 `Method.invoke` 被代理拦截，用 `getDeclaredMethod(...).getDeclaringClass()` 确认拿到的是 boot classpath 的类而不是桩类。

### Step 5：清点残留并收敛证据

**目的**：把“怎么绕的”落成可复核的痕迹清单，避免只留一个“能跑”的结论。

**命令**：

```bash
adb shell getprop | grep -iE 'hiddenapi|debuggable'
adb shell settings list global | grep -i hidden
adb shell dumpsys package com.example.app | grep -iE 'flags|debug'
unzip -l base.apk | grep -E 'classes.*dex|lib/'
strings base.apk | grep -iE 'hiddenapi|VMRuntime|artMethod'
```

**失败分支**：`strings` 对压缩后的 dex 看不到内容，先 `unzip -o base.apk 'classes*.dex'` 再 `strings`；`settings list global` 输出巨大，用 `grep -i hidden` 过滤；如果只有 `liblsplant.so` 而无 Java 侧字符串，说明绕过完全在 native 层，Java 侧清单会“显得干净”——这是最容易误判为“没绕过”的场景。

## 常见变体与绕过

### 变体 1：前缀豁免（`{"L"}` 与细粒度前缀）

机制：把豁免范围从“全部”缩到单个包/类，降低被行为检测发现的概率。检测差异：logcat 的 warning 数量与覆盖面变化，`setHiddenApiExemptions` 的参数数组内容可在 hook 点抓到。

### 变体 2：Unsafe + ArtMethod 直调

机制：绕过 Java 层成员查找，直接按指针调用。检测差异：`maps` 无法直接体现，但 `artMethod` 字段访问会留下 `Unsafe` 类的高频调用；崩溃形态变成 `SIGSEGV` 而非 `NoSuchMethodException`。

### 变体 3：JNI `GetMethodID` 直调

机制：判定在 Java 反射路径上，JNI 查找通常不做同一判定。检测差异：native 库必须能拿到 `libart.so` 或经 JNI 环境调用，`dlopen` 的 namespace 报错是最常见的失败点。

### 变体 4：`MethodHandle`/`VarHandle` 解析后调用

机制：`MethodHandles.lookup().findVirtual` 走的是另一条解析路径。检测差异：异常类型变成 `IllegalAccessException` 而非 `NoSuchMethodException`，可据此区分是哪条链。

### 变体 5：hook `GetMemberAction`（inline hook）

机制：让判定恒 allow，对**所有**成员生效，最彻底。检测差异：`libart.so` 代码页权限变化（`r-xp` → `rwxp`）、注入段存在、`simpleperf` 采样出现异常热点。

### 变体 6：宿主框架的全局豁免（LSPosed/EdXposed）

机制：框架在 zygote 阶段就把策略改成 `kJustWarn` 或注入豁免，应用代码零改动。检测差异：`maps` 里的框架库、`/data/adb/modules` 目录、`getprop` 的框架属性；对应用侧完全透明。

### 变体 7：`app_process` 以 shell uid 运行

机制：脚本用 `app_process` 起 Java 代码，调用方域是 `kCorePlatform`/shell 而非普通应用，部分名单直接放行。检测差异：进程名 `app_process`、uid 2000、无 APK 包名；`dumpsys activity` 里看不到对应 task。

### 变体 8：降 `targetSdk` 命中旧档位

机制：`max-target-<s>` 名单只对旧 `targetSdk` 放行。检测差异：`dumpsys package` 的 `targetSdk` 与设备 API 不匹配；应用商店会拒收，CTF 里是最省事的一条。

### 变体 9：把调用搬到 `dex2oat` 产物里

机制：在编译期把对 `@hide` 成员的引用编进 oat，运行期不再走反射判定。检测差异：`oat/`/`vdex` 与 `classes.dex` 不一致、`dalvik-cache` 的 mtime；设备上难复现，属于“实验室手法”。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
|---|---|---|
| `jadx` | 反编译找 `@hide` 引用 | `-d <dir>`，`--show-bad-code` 保留错误块 |
| `apktool` | 解包/回编译 | `d`/`b`，注意 `--use-aapt2` |
| `aapt2` | 读 manifest 的 sdk 字段 | `dump badging <apk>` |
| `dexdump` / `baksmali` | 看 dex 指令与常量池 | `-d` 反汇编；确认调用的是 `invoke-virtual` 还是 `invoke-static` |
| `adb logcat` | 抓 `Accessing hidden` | `-s hiddenapi`，或 `grep -i 'Accessing hidden'` |
| `adb shell settings` | 读写 hidden_api_policy | 需 `ro.debuggable=1`/root |
| `adb shell dumpsys package` | 读 `targetSdk`/flags | 与 `aapt2` 交叉验证 |
| `frida` | 运行期 hook `GetMemberAction` | `-U -f <pkg>`；脚本参数以 `--help` 为准 |
| `objection` | 快速探针 | `android hooking list classes` |
| `HiddenApiBypass`（LSPosed） | 现成的豁免实现 | 作为对照实现，读它的版本分支 |
| `FreeReflection` | 早期反射链实现 | 用于对比“哪一版还能跑” |
| `LSPlant` | native inline hook 框架 | 观察它对 `artMethod` 的处理 |
| `readelf`/`nm -D` | 看 `libart.so` 导出符号 | `_ZN3art8hiddenapi` 前缀 |

只读核验脚本（解析 `hiddenapi-flags.csv`，统计并查询某个签名）：

```python
#!/usr/bin/env python3
"""只读：统计 hiddenapi-flags.csv 的 flag 分布，并查询指定签名。"""
import collections
import sys

def load(path):
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.rsplit(",", 1)
            if len(parts) != 2:
                continue
            rows.append((parts[0], parts[1]))
    return rows

def main(path, needle=None):
    rows = load(path)
    stat = collections.Counter(flag for _, flag in rows)
    print(f"entries={len(rows)}")
    for flag, n in stat.most_common():
        print(f"  {flag:<20} {n}")
    if needle:
        hits = [(sig, flag) for sig, flag in rows if needle in sig]
        print(f"match '{needle}': {len(hits)}")
        for sig, flag in hits[:40]:
            print(f"  {flag:<20} {sig}")

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
```

脚本只读 CSV；CSV 的分隔符与列数以文件头为准，`rsplit(",", 1)` 是为了兼容签名里出现的逗号。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| `NoSuchMethodException` 而方法明明存在 | `blocked` 成员被伪装成不存在 | 查对应 API 的 `hiddenapi-flags.csv`，确认 flag |
| 反射链在 API 30 上抛 `IllegalAccessException` | 策略为 `kEnabled`，`getDeclaredMethod` 已放行但 `invoke` 被拒 | 先看 `getDeclaredMethod` 是否抛异常，区分断点位置 |
| 调用成功但 logcat 一直有 `denied` | 命中另一条同名反射路径，或 warning 来自依赖库 | `grep -c` 统计条数，结合 `--pid` 过滤本进程 |
| `dlopen failed: library "libart.so" is not accessible` | namespace 限制，应用命名空间看不到私有库 | `adb shell cat /proc/<pid>/maps \| grep libart`，确认实际路径与权限 |
| `setHiddenApiExemptions` 返回 void 但无效果 | 传的前缀不匹配签名格式（少了 `L` 或多了分号） | 用 `{"L"}` 对照测试，再逐步收窄 |
| 设备重启后豁免消失 | 豁免是进程内状态，不落盘 | 确认是否每个进程都重新执行；框架方案才能持久 |
| 低版本 `targetSdk` 能跑、高版本崩 | `max-target-*` 名单过期 | `dumpsys package` 读 `targetSdk`，与设备 API 对照 |
| `logcat` 完全看不到 hiddenapi 行 | Android 12+ 日志权限，或该 ROM 默认 `kDisabled` | `adb shell logcat`（shell 身份）、`getprop ro.debuggable` |

## 进阶方向

- 读 `art/runtime/hidden_api.cc` 的 `GetMemberAction`、`ShouldDenyAccessToMember` 与 `GetHiddenApiExemptions`，把“反射/链接/JNI 三条入口各自在哪判定”落到函数级。
- 用官方 `art/tools/hiddenapi` 工具从 boot classpath 生成 flags 文件，与发布页给的 CSV 对比，理解 `core-platform-api` 的标记来源。
- 下载相邻两个 API level 的 `hiddenapi-flags.csv` 做 diff，统计“新增 blocked”与“从 unsupported 升级到 blocked”的比例，得到名单收窄的量化曲线。
- 对照 `HiddenApiBypass` 的版本分支，看它对 `artMethod` 偏移与 `Executable` 布局做了哪些适配，理解“为什么这个库要频繁更新”。
- 在 Frida 侧 hook `GetMemberAction` 的返回值，比较“应用级豁免”和“全局 hook”在 `maps`/`perf` 上的可检测性差异。
- 研究 `app_process` 场景的调用方域：为什么同样的反射代码在 `am`/`app_process` 下不触发拒绝，对 `kCorePlatform` 域的边界建模。

## 参考来源

- [Restrictions on non-SDK interfaces](https://developer.android.com/guide/app-compatibility/restrictions-non-sdk-interfaces)（访问于 2026-12-14）
- [Updates to non-SDK interface restrictions in Android 16](https://developer.android.com/about/versions/16/changes/non-sdk-16)（访问于 2026-12-14）
- [AOSP: Hidden API restrictions](https://source.android.com/docs/core/runtime/hidden-api)（访问于 2026-12-14）
- [AOSP: art/runtime/hidden_api.cc](https://android.googlesource.com/platform/art/+/refs/heads/main/runtime/hidden_api.cc)（访问于 2026-12-14）
- [LSPosed: AndroidHiddenApiBypass](https://github.com/LSPosed/AndroidHiddenApiBypass)（访问于 2026-12-14）
- [tiann: FreeReflection](https://github.com/tiann/FreeReflection)（访问于 2026-12-14）
- [LSPosed: LSPlant](https://github.com/LSPosed/LSPlant)（访问于 2026-12-14）
- [Android 11 behavior changes（非 SDK 接口执行档位调整）](https://developer.android.com/about/versions/11/behavior-changes-11)（访问于 2026-12-14）
