---
title: CTF Reverse - Android 加固识别与脱壳
categories:
  - reverse
topics:
  - 加固厂商指纹
  - ART dex 加载点
  - FART 主动调用
  - frida-dexdump 与 BlackDex
  - VMP 与 dex2c
  - 反调试与反 Frida
  - CTF 脱壳取 flag 流程
signals:
  - libjiagu.so
  - libDexHelper.so
  - libexecmain.so
  - libnesec.so
  - Application 是空壳
  - classes.dex 只有几 KB
  - jadx 里方法体全是 native
  - 启动即弹"检测到 frida"
load_when: 题目 apk 的 classes.dex 异常小、lib/ 下出现加固 so、jadx 只看到空壳 Application 或 native 桩方法时使用。
---

# CTF Reverse - Android 加固识别与脱壳

> **适用版本**: Android 5.0–14（ART 为主，Dalvik 差异单独标注）；FART 基于 AOSP 6.0；frida 16.x；jadx 1.5.x
> **最后更新**: 2026-11-29
> **覆盖**: 加固厂商指纹、ART 通用脱壳点、FART/youpk 主动调用、frida-dexdump/BlackDex、VMP 与 dex2c、反调试与反 Frida、CTF 取 flag 流程
> **参考**: FART/BlackDex/frida-dexdump 仓库、Android `DexFile`/`InMemoryDexClassLoader` 文档、Happer (IEEE S&P 2021)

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

### 第一信号

- `unzip -l app.apk` 里 `classes.dex` 只有 4–100 KB，`assets/` 却有 `*.dat`、`*.ajm`、`*.bin` 等大文件。
- `lib/arm64-v8a/` 出现非标准库：`libjiagu.so`、`libDexHelper.so`、`libexecmain.so`、`libnesec.so`。
- `AndroidManifest.xml` 的 `android:name` 指向壳入口（`com.stub.StubApp`、`com.secneo.apkwrapper.*`、`com.shell.SuperApplication`）。
- jadx 打开后目标方法体只有 `native` 声明，或整段 `throw new RuntimeException("Stub!")`。
- 反编译出的 `attachBaseContext` 只做两件事：`System.loadLibrary("...")` + 反射调用真实 Application。

### 5 分钟检查清单

```bash
unzip -l app.apk | grep -E "classes|lib/|assets" | head -40
# 有 aapt2/apkanalyzer 时优先：apkanalyzer manifest print app.apk | grep -E "application|android:name"
for so in $(unzip -l app.apk | awk '/lib\//{print $4}'); do
  unzip -p app.apk "$so" > /tmp/x.so 2>/dev/null && strings -a /tmp/x.so \
    | grep -iE "jiagu|secneo|DexHelper|nesec|baiduprotect|ijiami|tup|egis|chaosvmp" | head -3
done
jadx -d out --show-bad-code app.apk && grep -rl "Stub!" out | head
```

`strings` 用 `-a` 扫全文件，壳常把特征串放在 `.rodata` 之外的段。

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| dex 很小但能正常运行 | 整体加密/抽取壳，运行时解密 | 动态脱壳，别死磕静态 |
| dex 完整但目标方法体为 `nop` | 抽取壳，方法体运行时回填 | FART 主动调用或 hook 解释器 |
| 方法变 `native` 且 so 里能找到映射 | dex2c / java2c | 直接逆 so，或 hook `RegisterNatives` |
| dex 里方法体为空、逻辑在 so 里跑 | VMP | 逆壳 so 的 dispatch，或指令级 trace |
| 一附加 frida 就退出 | 反调试/反 Frida | 换注入方式或 patch 检测点 |
| 重打包后闪退 | 签名校验 | 定位 `getPackageInfo`/`signatures` 并 patch |

## 核心知识点

### 1. 厂商指纹表

| 厂商 | 关键 so / 文件 | 入口或其他特征 |
| --- | --- | --- |
| 360 加固 | `libjiagu.so` `libjiagu_art.so` `libprotectClass.so` `libjiagu_x86.so` | `assets/libjiagu*.dat`；入口 `com.stub.StubApp` |
| 梆梆（免费） | `libsecexe.so` `libsecmain.so` `libSecShell.so` | `com.secneo.apkwrapper.ApplicationWrapper` |
| 梆梆（企业） | `libDexHelper.so` `libDexHelper-x86.so` | `com.secneo.apkwrapper.*`，dex 常被改名 |
| 爱加密 | `libexec.so` `libexecmain.so` `ijiami.dat` `ijiami.ajm` | 入口 `com.shell.SuperApplication` |
| 腾讯乐固 | `libtup.so` `libshell.so` `mix.dex` | 早期 `libshella-*.so` 已少见 |
| 网易易盾 | `libnesec.so` | 常配反调试 so |
| 百度 | `libbaiduprotect.so` | `assets/` 下有同名前缀数据 |
| 阿里聚安全 | `libsgmain.so` `libsgsecuritybody.so` `libmobisec.so` `aliprotect.dat` | so 名可被业务 SDK 复用 |
| 娜迦 | `libchaosvmp.so` `libddog.so` `libfdog.so` `libedog.so` | VMP 特征明显 |
| 通付盾 | `libegis.so` `libNSaferOnly.so` | |

厂商会改名、加壳中壳、伪造同类 so，**so 名只能当候选**：用入口类 + dex 数量 + 运行时行为交叉确认。

### 2. ART 的 dex 加载路径与通用脱壳点

- 静态安装路径：apk 内 `classes*.dex` → `DexFile::Open` → 校验 → 映射（5.0–7.x 还会 `dex2oat` 生成 oat）。
- 内存加载路径：Android 8.0+ 的 `InMemoryDexClassLoader` 直接把字节流交给 ART；壳基本都走这条。
- 社区公认的通用脱壳点（DEFCON 25 提出，仍是主流）：`art::DexFile::DexFile` 构造函数、`art::OpenAndReadMagic`；其后还会经过 `DexFile::OpenMemory`。
- 判定逻辑：只要壳最终把解密后的 dex 交给 ART，就能在这几个函数入口拿到 `base` + `size`，按 header 的 `file_size` 截断即可。
- dex header 关键字段：`magic[8]`（`dex\n035`/`dex\n039`）、`checksum@0x08`（adler32，覆盖 0x0C 之后全部）、`signature@0x0C`（SHA-1）、`file_size@0x20`、`header_size@0x24`（0x70）、`map_off@0x34`。
- dump 时机：早于 ART 优化则指令完整；晚于壳解密则可能已被 `nop` 填充。

| 加载方式 | 典型版本 | 可挂的点 |
| --- | --- | --- |
| `DexClassLoader` | 5.0–14 | `DexFile::Open`、`exec_utils` 的 `Exec`/`ExecAndReturnC`（oat 编译前） |
| `InMemoryDexClassLoader` | 8.0+ | `DexFile::OpenMemory`、`DexFile::DexFile` |
| 壳自定义 `defineClass` | 全版本 | `ClassLinker::DefineClass`、`JNI RegisterNatives` |

### 3. FART 与主动调用

- FART 基于 AOSP 6.0 编译，刷入真机/模拟器；装目标 apk 后给 sdcard 权限，点一次图标启动。
- 原理：在类加载回调里反射调用每个类的构造器与全部方法（默认参数），让抽取的方法体在解释器中真正执行，再 dump 完整 dex 与方法体。
- 产物：`/sdcard/fart/<包名>/` 下若干 `*.dex` 与函数体 `*.bin`；抽取壳可用 bin 回填被 nop 的方法。
- 完成判定：`adb logcat -s ActivityThread` 出现 `fart run over`。
- 仓库另带 frida 版 FART，可按类/方法 dump `CodeItem`（作者测试环境 Pixel、Android 8.0 + frida-server 12.8.0）。
- youpk 是另一套 AOSP 移植的 ART 脱壳机，思路接近主动调用，机型/版本适配成本高，是否可用**需实测**。

### 4. frida-dexdump 与 BlackDex

- frida-dexdump：`frida -U -f pkg -l ...` 后扫描进程内存中的 `dex\n03x` magic，校验 header 的 `file_size` 与 checksum，按大小去重，逐个 dump 到本地。
- 优点：通用、免刷机；缺点：只 dump "内存中已完整" 的 dex，抓不到 VMP 方法体，遇到多 dex 需要人工筛。
- BlackDex：手机端 app，免 root，Android 5.0–12，把目标 app 拉进自身沙盒后自动 dump，输出到 `/sdcard/BlackDex/`。
- BlackDex 免 root 依赖虚拟化/双开容器，新版加固可能检测该容器，成功率**需实测**。

### 5. VMP 与 dex2c

- dex2c（java2c）：构建期把 dex 方法体编译成 native 函数，Java 方法改为 `native` 声明，运行时 `RegisterNatives` 绑定。
- VMP：方法体被抽出，运行时由壳 so 里的自定义解释器执行；dex 里 `code_item` 为空、`insns_size` 为 0 或整段 `nop`。
- 判定：dump 出的 dex 能反编译，但目标方法体缺失而 app 逻辑正常 → 抽取/VMP，而不是"脱壳失败"。
- 对策：hook `RegisterNatives`/`JNI_OnLoad` 拿函数指针；或直接逆 so 里的 dispatch 循环，按指令表还原语义。
- 只靠内存 dump 无法还原 VMP 语义，必须走 native 侧，别在 dex 上耗时间。

### 6. 反调试与反 Frida

| 检测点 | 原理 | 绕过 |
| --- | --- | --- |
| `/proc/self/maps` 含 `frida`、`gum-js-loop`、`linjector` | 扫描自身映射找注入痕迹 | frida-server 改名、gadget 注入、Zygisk/Riru 隐藏 |
| 端口 27042/27043 | 探测默认 frida 端口 | `frida-server -l 0.0.0.0:6666` |
| `TracerPid != 0` / `ptrace(PTRACE_TRACEME)` | 检测是否被调试 | 静态 patch 或 lldb 附加时改返回值 |
| 线程名 `gum-js-loop`、`pool-frida` | 枚举线程找 frida | frida 侧改名线程（版本相关） |
| 函数入口字节比对 | 检测 inline hook | 用 `frida-gadget` 或 kernel 级 hook |
| `ro.kernel.qemu`、传感器数量、Build 指纹 | 反模拟器 | 真机或改 prop |

反调试通常成对出现：检测 + 主动退出。先定位检测函数（`exit`/`abort`/`kill` 的 xref），再决定 patch 还是隐藏。

## 攻击链与解题流程

### Step 1：静态定性（5 分钟）

```bash
unzip -l app.apk | head -30
jadx -d out app.apk && grep -rn "loadLibrary\|attachBaseContext" out --include=*.java | head
```

前提：能解压 apk。失败分支：apk 被二次打包成一个加密壳文件（非 zip）→ 先用 `binwalk` 看文件头。

### Step 2：选路线

| 判定 | 路线 |
| --- | --- |
| 有 FART 环境 | FART 主动调用，产物最全 |
| 只有 root 手机 | BlackDex / frida-dexdump |
| 目标方法体缺失 | FART 的 bin 回填，转 native |
| 壳 so 有 VMP 特征 | 直接逆 so，别指望 dex |

### Step 3：环境

```bash
adb push frida-server-16.x-android-arm64 /data/local/tmp/fs
adb shell "su -c 'chmod 755 /data/local/tmp/fs && /data/local/tmp/fs -l 0.0.0.0:6666 &'"
frida-ps -H 127.0.0.1:6666
```

frida 版本必须与 frida-server 一致，否则报 `unable to connect` 或协议错误。

### Step 4：脱壳

```bash
# 方式 A：frida-dexdump
frida-dexdump -H 127.0.0.1:6666 -f com.target.app
# 方式 B：BlackDex 直接在手机上点"脱壳"
# 方式 C：FART（需刷机），logcat 看进度
adb logcat -s ActivityThread | grep "fart run over"
```

失败分支：dump 出的 dex 只有壳自己的类 → 脱壳点挂早了（类还没加载）或目标尚未解密，改成延时/在 `openDexFile` 后 dump。

### Step 5：修复与验证 dex

```python
import sys, zlib, hashlib, struct
def fix(p):
    b = bytearray(open(p, "rb").read())
    assert b[:4] == b"dex\n", "not dex"
    size = struct.unpack_from("<I", b, 0x20)[0]
    b = b[:size]
    body = b[12:]
    struct.pack_into("<I", b, 8, zlib.adler32(body) & 0xFFFFFFFF)
    b[12:32] = hashlib.sha1(body).digest()
    open(p, "wb").write(b)
fix(sys.argv[1])
```

验证：`jadx out.dex` 能打开且类数与预期接近；`dexdump -f` 的 `checksum` 与计算值一致。

### Step 6：定位 flag

- 静态：grep `flag`、`getString`、Hex 常量、`assets/` 里的密文，配合 XOR/AES 常量。
- 动态：hook `String.equals`、`MessageDigest.digest`、`Log.d`，输入候选值看比较点。
- native：`frida-trace -U -f pkg -I libxxx.so -m "*"` 抓 JNI 调用；或把 so 拖进 IDA/Ghidra 找 `JNI_OnLoad`。

## 常见变体与绕过

- **整体加固**：dex 整体加密，启动时解密到内存。dump 点选 `DexFile::DexFile`/`OpenMemory`。
- **抽取壳**：dex 结构保留，方法体运行时回填。优先 FART 主动调用；静态反编译只能看到骨架。
- **VMP**：方法体变成自定义字节码。逆向壳 so 的 dispatch，或做指令级 trace 后重建语义。
- **dex2c**：方法体变 native。逆 so，或 hook `RegisterNatives` dump 函数地址再反汇编。
- **双进程守护**：主进程被 kill 后守护进程拉起。调试时先停守护进程，或 patch 掉 fork。
- **反 Frida + 反 root**：检测到即退出。先隐藏（改名/换端口/gadget），再考虑 patch 检测函数。
- **签名校验**：`PackageManager.getPackageInfo(..., GET_SIGNATURES)` 后比对。patch smali 或 hook 返回原签名。
- **资源加密**：flag 藏在 `assets/` 密文里，密钥在 so 或 dex 常量池。脱壳后按 so 的算法解。

## 工具与脚本模板

### hook 内存加载点（需实测，符号随版本变）

```javascript
// frida -U -f com.target.app -l dump.js --no-pause
const m = Module.findExportByName("libart.so", "_ZN3art7DexFile10OpenMemoryEPKhjRKNSt3__112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEEjPNS_6detail...");
if (m) {
  Interceptor.attach(m, {
    onEnter(args) { this.base = args[0]; this.size = args[1]; },
    onLeave(ret) {
      if (!ret.isNull()) send({ base: this.base.toString(), size: this.size });
    }
  });
}
```

找不到符号时用 `enumerateSymbols` 模糊匹配 `OpenMemory`，arm64 上注意 mangling 差异。

### 静态扫描加固特征

```bash
unzip -o app.apk 'lib/*' 'assets/*' -d ext
find ext -type f \( -name "*.so" -o -name "*.dat" \) -exec sh -c \
  'strings -a "$1" | grep -qiE "jiagu|secneo|ijiami|nesec" && echo "$1"' _ {} \;
```

### FART 结果整理

```bash
adb pull /sdcard/fart/com.target.app ./fart_out
for f in fart_out/*.dex; do python fix_dex.py "$f"; done
jadx -d src fart_out/*.dex
```

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 把 so 名当唯一判据 | 追错厂商、用错脱壳点 | 交叉核对入口类 + `assets` 文件 + 运行时行为 |
| 脱壳点挂太早 | dump 出未解密的 dex | 换 `openDexFile` 之后或延时 dump |
| 不修复 dex 头 | jadx 报 `Invalid checksum` | 重算 adler32 + SHA-1 后再打开 |
| 只 dump 一个 dex | 漏掉动态加载的 plugin dex | 遍历 `/proc/<pid>/maps` 找全部 dex 段 |
| 以为脱壳失败 | 实际是 VMP | 检查 `insns_size` 是否为 0、方法是否 native |
| frida 版本不匹配 | 连不上/崩溃 | `frida --version` 与 server 版本对齐 |

确认假设的最小闭环：改一处 → 只观察一个指标（能否打开/类数是否增加）→ 记录前后差异。

## 进阶方向

- so 层脱壳：hook `mmap`/`mprotect` 抓解密后的代码段，重建 ELF。
- 指令级 trace：QBDI/ptrace 单步 VMP dispatch，记录 handler 序列。
- unidbg：在 PC 上模拟执行壳 so，免真机调试 JNI。
- 自定义 ROM 插桩：把 dump 代码写进 `DexFile::DexFile`，比 frida 更早更稳。

## 参考来源

- [FART - AOSP 主动调用脱壳](https://github.com/hanbinglengyue/FART) — 访问于 2026-11-29
- [frida-dexdump](https://github.com/hluwa/frida-dexdump) — 访问于 2026-11-29
- [BlackDex](https://github.com/CodingGay/BlackDex) — 访问于 2026-11-29
- [Frida Android 官方教程（frida-server 部署与检测绕过）](https://frida.re/docs/android/) — 访问于 2026-11-29
- [Android 加固 so 特征整理](https://www.cnblogs.com/xuchunlin/p/16253807.html) — 访问于 2026-11-29
- [Happer: Unpacking Android Apps via a Hardware-Assisted Approach](https://compass.sustech.edu.cn/paper/happer-sp21.pdf) — 访问于 2026-11-29
- [jadx README（反编译器）](https://raw.githubusercontent.com/skylot/jadx/master/README.md) — 访问于 2026-11-29
- [youpk README（ART 脱壳机）](https://raw.githubusercontent.com/Youlor/youpk/master/README.md) — 访问于 2026-11-29
