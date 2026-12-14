---
title: "CTF Mobile - Android Native Hook 与 inline patch"
categories: ["mobile"]
topics:
  - "PLT/GOT hook 与 inline hook 的差异与选用"
  - "ARM64 指令重定位与 trampoline 构造"
  - "Frida Interceptor 与 Stalker 的边界"
  - "Xposed/LSPosed 作用域与方法替换"
  - "so 加载顺序与 init_array/JNI_OnLoad 时机"
  - "反 hook 检测与 patch 后重签名"
signals:
  - "/proc/self/maps 中出现 frida-agent-64.so、linjector 或 gum-js-loop 线程"
  - "目标 so 被 strip，只剩 strcmp/memcmp/open 等导入符号可 hook"
  - "logcat 打印 TracerPid 非 0，或 ptrace(PTRACE_TRACEME) 返回 -1"
  - "崩溃栈 PC 落在 libtarget.so 的 .text 偏移处，报 SIGSEGV at 0x0"
  - "so 的 .init_array 中存在反调试函数，先于 JNI_OnLoad 执行"
  - "APK 使用 LSPosed 模块作用域或加载 xposed_init 清单"
  - "修改 so 后安装失败，提示签名或 v2 摘要不匹配"
load_when: "需要在 Android 原生层拦截函数、改写返回值、patch 分支或排查 hook 失效与反 hook 时加载本文"
---

# CTF Mobile - Android Native Hook 与 inline patch

> **适用版本**：Android 7.0–15（API 24–35）、ARM64/AArch64、Frida 16–17、LSPosed 1.9+、apktool 2.9+
> **最后更新**：2026-12-13
> **覆盖**：PLT/GOT 与 inline hook、ARM64 重定位与跳板、Frida Interceptor/Stalker、LSPosed 作用域、so 加载时序、反 hook 与重签名
> **参考**：Frida JavaScript API、LSPosed、Xposed API、Arm A64 ISA、Android NDK ABI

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

Native hook 的难点不在「怎么 hook」，而在「什么时候 hook、hook 哪一层、hook 完会不会被检测」。先做层级判断。

- 目标函数是导入符号（`strcmp`、`memcmp`、`open`、`SSL_verify_cert`）→ 优先 PLT/GOT hook，代价最低。
- 目标是 so 内部静态函数、无导出符号 → 只能 inline hook 或按偏移 patch。
- `readelf -d libtarget.so` 能看到 `.rela.plt` 与 `.got.plt` → 该 so 走 PLT 惰性绑定，GOT 可写。
- `readelf -lW` 显示 GNU_RELRO 段覆盖 `.got` → 需要先 `mprotect` 去掉只读，或改用 inline hook。
- 函数前 4 条指令里有 `STP/LDP` 保存栈帧 → inline hook 需要精确重定位这些指令，否则崩溃。
- `frida -U -f pkg` 注入后进程在 `JNI_OnLoad` 前退出 → 反调试在 `init_array` 阶段，需更早 hook `android_dlopen_ext`。
- `Frida` spawn 成功但目标 so 的 hook 不生效 → so 还没加载，`Interceptor.attach` 拿到的是 null。
- `logcat` 出现 `dlopen failed: library "libx.so" not found` → 依赖 so 缺失或 namespace 隔离，先补依赖。
- 应用启动即 `SIGSEGV`，PC 落在 0 附近 → 目标函数被 anti-hook 改坏，或被裁掉的首指令未重定位。
- 目标进程同时有 32/64 位 so → 确认 `frida-ps -U` 的架构，hook 脚本按指针宽度处理。

| 判据 | 下一步 |
| --- | --- |
| 目标符号在 `.dynsym` 中且被调用 | GOT patch 或 `Interceptor.attach(Module.getExportByName(...))` |
| 函数无导出、只能静态定位偏移 | 计算 `base + offset`，按模块基址 inline hook |
| 存在 GNU_RELRO | 先 `mprotect(PROT_READ\|WRITE\|EXEC)`，或改 inline |
| 有 init_array 反调试 | hook `android_dlopen_ext`，在 so 加载完成后立刻 hook |
| 代码段有 CRC 校验 | patch 后修复校验值，或 hook 校验函数使其恒等 |
| 使用 LSPosed/Xposed | 确认作用域包名与 `xposed_init`，Java 层替换而非 native |
| 修改 so 后无法安装 | 重新 `zipalign` + `apksigner`，并处理签名校验 |

**补测清单（按序执行，命中即止）**

1. `adb shell pidof <pkg>` 确认进程存活，`cat /proc/<pid>/maps | grep libtarget` 拿到基址。
2. `readelf -sW libtarget.so | grep 目标函数`，确认是导出符号还是内部符号。
3. `frida-trace -U -f <pkg> -i "目标函数"` 看是否触发，验证 hook 生效点。
4. 触发一次失败，抓 `logcat -b crash` 看 PC/LR 是否落在 patch 区域。
5. `grep -c frida /proc/<pid>/maps`，确认是否存在反 hook 扫描。

## 核心知识点

### 1. PLT/GOT hook 与 inline hook 的分工

- PLT 是代码桩，`.got.plt` 是数据表；hook GOT 表项只改指针，不改指令，粒度是「导入符号」。
- GOT hook 只对通过 PLT 调用的导入函数有效；若 so 内部直接 `bl` 到本地实现，GOT 改了也没用。
- inline hook 改的是目标函数入口指令，对任何可达地址生效，但必须处理被覆盖指令的重定位。
- Android so 默认 `-fPIC` + 延迟绑定；`readelf -r` 能看到 `R_AARCH64_JUMP_SLOT` 重定位项。
- GNU_RELRO 会把 `.got` 在重定位后改为只读，GOT patch 前需 `mprotect` 页为可写。
- Frida 的 `Interceptor.attach` 底层就是 inline hook + trampoline，因此对导出与内部地址一视同仁。
- 导入函数 hook 的首选是 `Module.getExportByName(null, "strcmp")`；多个 so 同名导入时 `attach` 会挂到全局解析结果。
- GOT 表项定位公式：`got_entry_addr = module.base + reloc_offset`，从 `.rela.plt` 读取 `r_offset`。
- inline hook 的最小可覆盖长度是 16 字节（`LDR X16,#8; BR X16; .quad`），不足时需并列两条跳板。
- 两种 hook 都要考虑线程安全：patch 期间其他线程可能正好执行到被修改的指令。

| 维度 | PLT/GOT hook | inline hook |
| --- | --- | --- |
| 作用对象 | 导入符号 | 任意函数入口 |
| 是否改代码 | 否，只改数据指针 | 是，改 `.text` |
| 需要重定位 | 不需要 | 需要 |
| 典型工具 | LIEF、手工写 GOT | Frida、r2、自定义 trampoline |
| 反检测难度 | 低（GOT 可校验） | 中（代码段 CRC 可查） |

### 2. ARM64 指令重定位与跳板构造

- AArch64 定长 4 字节指令；`B imm26` 与 `BL imm26` 的跳转范围是 ±128MB（`imm26 << 2`）。
- 目标距离超过 ±128MB 时只能用寄存器跳转：`LDR X16, #8; BR X16; .quad target`，共 16 字节。
- `ADRP Xd, label` 以 4KB 页为粒度提供 ±4GB 范围，`ADD Xd, Xd, #:lo12:label` 补低 12 位；两者常成对出现。
- `X16`/`X17` 是 IP0/IP1，调用约定中的临时寄存器，做跳板不会破坏参数，是 trampoline 的首选。
- 被覆盖的指令若含 PC 相对寻址（`ADR`/`ADRP`/`B.cond`/`LDR literal`），必须重算偏移后写入跳板。
- 被覆盖指令若修改 `X30`（LR）或 `SP`，跳板里要保持原语义，否则 `ret` 会飞。
- patch 后必须清指令缓存：`__builtin___clear_cache(start, end)`，或 `syscall(SYS_cacheflush)`。
- 修改代码页前 `mprotect(addr & ~0xfff, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC)`，否则触发 SIGSEGV。
- 常见错误：只覆盖 4 字节 `B`，但目标距离超过 ±128MB，编码溢出导致跳到错误地址。
- 反汇编验证：`aarch64-linux-gnu-objdump -d` 或 `rizin -A`，确认 patch 后仍是合法指令序列。

```asm
// 16 字节绝对跳转，可放到任意 8 字节对齐地址
ldr x16, #8        // 0x58000050
br  x16            // 0xd61f0200
.quad 0x0000007f12345678
```

```bash
# 静态定位函数并确认首指令，决定需要重定位多少字节
readelf -sW libtarget.so | grep -i "check_flag"
aarch64-linux-gnu-objdump -d --start-address=0x1200 --stop-address=0x1240 libtarget.so
rizin -q -c "aaa; s sym.check_flag; pd 6" libtarget.so
```

### 3. Frida Interceptor 与 Stalker 的边界

- `Interceptor.attach(target, {onEnter, onLeave})` 不改变原逻辑，适合打印参数、改单个参数、读返回值。
- `onEnter(args)` 中 `args[0..7]` 对应 X0–X7；`onLeave(retval)` 用 `retval.replace()` 改返回值。
- `Interceptor.replace(target, NativeCallback)` 完全替换实现，需精确声明返回类型与参数类型，否则栈错乱。
- `NativeFunction` 用于主动调用目标函数，配合 `SystemFunction` 处理 `open/read/write` 等 libc 调用。
- `Memory.patchCode(addr, 4, code => code.writeU32(0xd503201f))` 可写 NOP（`0xD503201F`），需在 `Memory.protect` 之后。
- `Process.enumerateModules()` / `Module.getExportByName(name, sym)` 拿基址；`Module.findBaseAddress("libx.so")` 拿加载基址。
- `Stalker.follow(threadId, {events: {call: true, ret: true}})` 做指令级 trace，开销极大，只适合短窗口。
- `Stalker` 在 ART 解释器/JIT 代码上可能不完整，native so 内追踪才可靠。
- `Interceptor.attach` 对 `dlopen` 之后的 so 才有效；加载前的 hook 要挂 `android_dlopen_ext` 并在回调里补挂。
- Frida 默认注入线程名 `gum-js-loop`、`gmain`、`pool-frida`，这些都是反 hook 的检测特征。

```javascript
// 拦截 so 内部函数：先等 so 加载，再按偏移 attach
var lib = "libtarget.so";
var offset = 0x12a0;          // 从 Ghidra/rizin 得到的函数偏移

function hookLib() {
  var base = Module.findBaseAddress(lib);
  if (!base) return false;
  var target = base.add(offset);
  Interceptor.attach(target, {
    onEnter: function (args) {
      console.log("[+] arg0=" + args[0] + " arg1=" + args[1].readUtf8String());
    },
    onLeave: function (retval) {
      console.log("[+] ret=" + retval);
      retval.replace(1);        // 让校验恒真
    }
  });
  return true;
}

var dlopen = Module.findExportByName(null, "android_dlopen_ext");
Interceptor.attach(dlopen, { onLeave: function () { hookLib() || setTimeout(hookLib, 50); } });
```

### 4. Xposed/LSPosed 的作用域与方法替换

- LSPosed 基于 Zygisk/Riru，安装后在管理器里为每个模块勾选「作用域」包名，未勾选则不注入。
- 模块入口在 `assets/xposed_init` 中声明类名，类实现 `IXposedHookLoadPackage`，在 `handleLoadPackage` 里判断包名。
- `XposedHelpers.findAndHookMethod(className, classLoader, methodName, paramTypes, XC_MethodHook)` 是最常用入口。
- 加固应用的类由自定义 ClassLoader 加载，必须传对 `classLoader`，否则 `ClassNotFoundError`。
- `XC_MethodHook` 的 `beforeHookedMethod`/`afterHookedMethod` 可改 `param.args` 与 `param.setResult`。
- 替换而非 hook：`XposedBridge.hookAllMethods` 配合 `setResult` 可让方法完全不执行原体。
- LSPosed 的作用域变更需重启目标应用；`pm clear` 会清除模块缓存，排查时先重启再验证。
- Xposed 会在 `/proc/self/maps` 留下 `libxposed` 或模块 so，native 检测可直接命中。
- Xposed 只覆盖 Java 层；so 内校验仍需 Frida 或 patch，二者常组合使用。
- 模块日志在 LSPosed 管理器的「日志」页，不写 logcat，排查时别找错地方。

### 5. so 加载顺序与 init_array/JNI_OnLoad 时机

- `System.loadLibrary("x")` → `Runtime.loadLibrary0` → `dlopen("libx.so")` → linker 解析依赖并重定位。
- 加载后先执行 `.init_array`（以及 `.init`），再调用 `JNI_OnLoad`；反调试常放在 `init_array`，早于任何 Java 层 hook。
- `JNI_OnLoad` 返回 `JNI_VERSION_1_6`，并在其中 `RegisterNatives` 注册 native 方法；hook 注册表可改方法实现。
- `android_dlopen_ext` 是 linker 的实际入口，Frida hook 它可以在 so 映射后、init 前插入逻辑。
- `dlopen` 的 `RTLD_NOW` 会立即解析全部符号；`RTLD_LAZY` 则首次调用才解析，影响 GOT hook 时机。
- linker namespace 隔离导致私有 so 无法被全局 `dlopen` 找到，需用绝对路径或从 `/proc/self/maps` 拿已加载句柄。
- `JNI_OnLoad` 之前 Java 层 `System.loadLibrary` 尚未返回，脚本里 `setTimeout` 轮询模块基址是常用兜底。
- `init_array` 中若调用了 `pthread_create` 起检测线程，hook 需要在 `pthread_create` 处过滤线程入口。
- `dlclose` 极少发生，但插件化框架会卸载 so，hook 需处理 `android_dlopen_ext` 的重复加载。
- 32 位进程 `System.loadLibrary` 只加载 `lib/armeabi-v7a`，64 位只加载 `arm64-v8a`，hook 脚本要对齐架构。

### 6. 反 hook 检测与 patch 后重签名

- `/proc/self/maps` 扫描关键字：`frida`、`gum-js-loop`、`linjector`、`xposed`、`magisk`、`riru`。
- `/proc/self/task/<tid>/comm` 可读线程名，`gum-js-loop`、`gmain`、`pool-frida` 是 Frida 特征。
- `ptrace(PTRACE_TRACEME, 0, 0, 0)` 返回 -1 说明已被调试；`/proc/self/status` 的 `TracerPid` 非 0 同理。
- 代码段 CRC：对 `.text` 计算哈希与内置值比较；patch 后必须同步修复校验值，或 hook 校验函数。
- `frida-server` 默认监听 27042，检测方可 `connect(127.0.0.1:27042)` 判断；改端口/改名可降低命中率。
- `GOT` 完整性校验：读 `.got.plt` 与预期值比对，GOT hook 会被发现；inline hook 则要看代码段。
- 反调试常用 `SIGTRAP` 自陷 + `sigaction` 接管，Frida attach 会被识别为调试器。
- 修改 so 后 APK 的 v2/v3 签名摘要失效，必须 `zipalign` 再 `apksigner sign`，否则安装失败。
- 应用内签名校验比对 `Signature.hashCode()` 或 `MessageDigest`，需 hook `getPackageInfo` 返回原签名。
- patch 后保留原文件大小与段布局，避免 `readelf` 显示的段偏移变化被完整性检查发现。

| 检测点 | 实现方式 | 绕过 |
| --- | --- | --- |
| maps 扫描 | 读 `/proc/self/maps` 找 frida | 改 frida-server 名/端口，或用 gadget 注入 |
| 线程名 | `/proc/self/task/*/comm` | 注入后线程改名，或不用 frida-server |
| 代码段 CRC | 对 `.text` 求哈希 | patch 校验值或 hook 校验函数 |
| ptrace 自陷 | `PTRACE_TRACEME` | hook `ptrace` 返回 0 |
| GOT 校验 | 比对 `.got.plt` | 改用 inline hook |
| 签名校验 | `getPackageInfo` 比对 | hook 返回原签名 |

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 指令/ABI 层（AArch64 定长指令、跳转范围、PC 相对寻址、RELRO）｜L2 工具/框架层（Frida Interceptor/Stalker、LSPosed、LIEF、rizin 的版本行为）｜L3 系统层（linker namespace、`init_array` 时序、Android 14 的 `dlopen` 限制、签名校验）｜L4 题型层（patch 分支就能过，还是要动态还原算法）。
- **L1｜AArch64 跳转范围与跳板**：仍然成立。`B`/`BL` 的 `imm26` 只有 ±128MB，超出必须用 `LDR X16,#8; BR X16; .quad` 的 16 字节跳板；`X16`/`X17` 是 IP0/IP1，做 trampoline 不破坏参数；这套编码规则不会随 Android 版本变化，patch 时踩的坑基本都是没重定位 `ADR`/`ADRP`。
- **L1｜GNU_RELRO 与 GOT 可写性**：仍然成立。Android 的 so 默认带 GNU_RELRO，`.got` 在重定位后被改为只读，GOT patch 前必须 `mprotect` 整页为可写；`readelf -lW` 能直接看到 RELRO 段覆盖范围，判断「GOT 能不能改」比盲试快。
- **L2｜Frida `Interceptor` 的边界**：仍然成立。`attach` 底层是 inline hook 加 trampoline，对导出符号与内部偏移一视同仁；`replace` 必须精确声明返回类型与参数类型，签名不匹配会直接栈错乱；Frida 17（2025）移除 `Module.findExportByName`，旧脚本报 `TypeError` 时先换 `Module.getExportByName` 再怀疑逻辑。
- **L2｜`Stalker` 的适用面**：条件可用。指令级 trace 开销极大，只适合短窗口；在 ART 解释器/JIT 代码上可能不完整，native so 内才可靠；2023 年后加固壳普遍检测长时 trace 带来的时序异常，跑之前先确认目标没有计时校验。
- **L2｜LSPosed 的作用域**：窗口收窄。LSPosed 1.9.x（2023 起）基于 Zygisk/Riru，模块必须在管理器里勾选目标包名才注入，未勾选表现为「代码没跑」而不是报错；模块日志写在管理器里不写 logcat，排查时别找错地方，`pm clear` 后还要重启目标应用。
- **L3｜so 加载时序**：仍然成立。`System.loadLibrary` → `dlopen` → `.init_array` → `JNI_OnLoad`，反调试常放在 `init_array`，早于任何 Java 层 hook；要赶在它之前动手只能 hook `android_dlopen_ext`，在 so 映射后、init 前补挂，这是 2023 年后仍有效的时序判据。
- **L3｜Android 14 的 `dlopen` 限制**：窗口收窄。targetSdk 34（2023-10）起应用禁止从可写目录加载 so，「释放 so 再 dlopen」的注入方式直接失败；可行替代是 APK 内 so、debuggable 包，或改用 Frida gadget 挂在已加载模块上，别把失败当脚本问题。
- **L3｜反 hook 检测面**：条件可用。`/proc/self/maps` 的 `frida`/`linjector`、`/proc/self/task/*/comm` 的 `gum-js-loop`、27042 端口仍是硬特征；Magisk DenyList 只隐藏 root 与模块，不隐藏 `frida-server`，所以「root 藏好了但还被抓」是常态，要单独处理注入痕迹。
- **L3｜patch 后重签名**：仍然成立。改 so 会让 v2/v3 摘要失效，必须 `zipalign -p` 再 `apksigner sign`；只 `jarsigner` 会得到 `INSTALL_PARSE_FAILED_NO_CERTIFICATES`，重装前还要 `adb uninstall` 旧包，否则签名冲突装不上。
- **L4｜题型重心**：条件可用。2023 年后 native 题从「`strcmp` 恒真」转向 OLLVM 控制流平坦化、字符串加密与反调试，纯 patch 分支的成功率下降；可行顺序是先 Frida 动态拿输入输出对还原算法，再决定要不要 patch，而不是一上来就改指令。
- **验证**：`readelf -sW libtarget.so | grep -i check` 确认符号形态，patch 后 `aarch64-linux-gnu-objdump -d` 看目标指令是否为预期编码（NOP 是 `1f2003d5`），再 `apksigner verify --print-certs` 与 `adb install -r` 确认签名链路；`frida-trace` 能打出非零参数才算 hook 命中。

## 攻击链与解题流程

按「先定位、再观察、后改写、最后验证」的顺序推进；每步都要有可观测输出，否则不要进入下一步。

### Step 1 静态定位目标函数

**目的**：确认要 hook 的是导入符号、导出符号还是内部偏移，决定 hook 方式。
**命令**：
```bash
unzip -o target.apk 'lib/*' -d libs
readelf -sW libs/lib/arm64-v8a/libtarget.so | grep -i "flag\|check\|verify"
rizin -q -c "aaa; afl~check; s sym.check_flag; pdf" libs/lib/arm64-v8a/libtarget.so
```
**失败分支**：符号被 strip 且无法从字符串定位时，用 Ghidra 的交叉引用从提示字符串回溯，或 `frida-trace -U -f pkg -i "*"` 动态观察调用。

### Step 2 建立 hook 基线并观察参数

**目的**：确认函数被调用、参数形态与返回类型，避免瞎改导致崩溃。
**命令**：
```bash
frida-trace -U -f com.target -i "strcmp" -i "memcmp" -i "check_flag"
frida -U -f com.target -l observe.js --no-pause
```
**失败分支**：函数不触发 → 可能走了另一条分支或 so 未加载；改用 `Interceptor.attach(android_dlopen_ext)` 延迟挂载，或在 `JNI_OnLoad` 处下断点。

### Step 3 改写返回值或参数

**目的**：让校验恒真或读出正确输入，验证漏洞点是否就是该函数。
**命令**：
```javascript
// replace 需精确匹配签名，否则直接崩溃
var f = new NativeFunction(base.add(0x12a0), 'int', ['pointer', 'int']);
Interceptor.replace(base.add(0x12a0), new NativeCallback(function (a, b) {
  console.log('args', a, b);
  return 1;
}, 'int', ['pointer', 'int']));
```
**失败分支**：replace 后崩溃 → 签名不匹配或函数有副作用；退回 `attach + onLeave retval.replace(1)`，只改返回不改执行。

### Step 4 patch 分支并重打包

**目的**：脱离 Frida 环境，产出可独立运行的修改版 APK。
**命令**：
```bash
# 在 rizin 中把条件跳转改成 NOP 或无条件跳转，再写回
rizin -w -q -c "s 0x12b8; wx 1f2003d5; q" libtarget.so
apktool d -f -o dec target.apk && cp libtarget.so dec/lib/arm64-v8a/
apktool b dec -o patched.apk && zipalign -p -f 4 patched.apk aligned.apk
apksigner sign --ks debug.keystore --out signed.apk aligned.apk
```
**失败分支**：patch 后崩溃 → 首指令未重定位或缓存未刷新；用 `aarch64-linux-gnu-objdump` 验证，必要时改回 16 字节跳板方案。

### Step 5 验证并清理检测痕迹

**目的**：确认绕过稳定、可复现，且没有遗留反 hook 触发点。
**命令**：
```bash
adb install -r signed.apk && adb shell am start -n com.target/.MainActivity
adb logcat -c && adb logcat | grep -i "frida\|ptrace\|tamper\|signature"
adb shell "cat /proc/$(pidof com.target)/maps | grep -i frida"
```
**失败分支**：仍被检测 → 用 `frida-server` 改名 + 非默认端口，或用 Magisk DenyList 隐藏 root；代码段校验未修复则 hook 校验函数返回原哈希。

## 常见变体与绕过

- **PLT/GOT 替换导入函数**：把 `.got.plt` 中 `strcmp` 表项指向自定义实现；判据是 `readelf -r` 有对应 `JUMP_SLOT`，且 hook 后所有调用点同时生效。
- **GOT 表项就地改写**：直接 `write` 目标地址；判据是 `.got.plt` 位于可写段，GNU_RELRO 未开启。
- **函数头 inline hook**：覆盖前 16 字节跳板；判据是函数首指令为 `stp x29, x30, [sp, #-...]`，可安全重定位。
- **±128MB 内短跳**：用 `B` 直接跳；判据是目标与跳板距离小于 128MB，编码后反汇编仍是 `b`。
- **ADRP+ADD 绝对寻址**：构造远地址跳转；判据是反汇编出现 `adrp`/`add` 成对指令。
- **Frida Stalker 追踪**：指令级记录执行流；判据是 trace 中出现目标函数所有基本块，但进程明显变慢。
- **LSPosed 模块替换 Java 方法**：`setResult` 让校验直接通过；判据是 native 层无改动但 Java 校验失效。
- **代码段 CRC 修复**：patch 后重算哈希写回；判据是校验函数读取的常量与 `.text` 实际哈希一致。
- **init_array 提前反制**：在 `JNI_OnLoad` 前装检测；判据是 Frida 在 Java 层 hook 全部失效。
- **多进程 hook 遗漏**：检测逻辑跑在 `:remote` 子进程；判据是主进程 hook 成功但功能仍异常，`ps -A` 能看到双进程。

## 工具与脚本模板

- `frida -U -f pkg -l hook.js --no-pause`：spawn 注入，保证在 so 加载前挂上 `android_dlopen_ext`。
- `frida-trace -U -f pkg -i "strcmp" -i "open"`：自动生成 handler，快速确认符号是否被调用。
- `objection -g pkg explore`：`memory list modules`、`memory dump` 快速拿模块与内存。
- `rizin -A -q -c "afl" lib.so`：无 GUI 反汇编与符号枚举，支持 `wx` 写回。
- `radare2 -w`：与 rizin 同源，`wx` patch、`wa nop` 批量替换。
- `Ghidra`：反编译 + 交叉引用，定位字符串引用的校验函数。
- `readelf -sW / -r / -lW`：看符号、重定位、段权限（GNU_RELRO）。
- `aarch64-linux-gnu-objdump -d`：验证 patch 后的指令编码与跳转目标。
- `LIEF`（Python）：解析 ELF、改段权限、写 GOT 表项，适合批处理。
- `apktool` + `zipalign` + `apksigner`：重打包三件套，改 so 后必须全走一遍。
- `adb shell cat /proc/<pid>/maps`：拿模块基址，确认注入库是否可见。
- `strace -f -p <pid>`：观察 `ptrace`、`mprotect`、`openat` 调用序列。
- `Magisk DenyList`：隐藏 root 与注入痕迹，配合反检测排查。

```python
# LIEF 批量改写 GOT 表项 / 段权限，依赖：pip install lief
import lief

lib = lief.parse("libtarget.so")
for reloc in lib.pltgot_relocations:
    if reloc.symbol and reloc.symbol.name == "strcmp":
        print("GOT strcmp @", hex(reloc.address))
        lib.patch_address(reloc.address, list((0x1122334455667788).to_bytes(8, "little")))

for seg in lib.segments:
    if seg.type == lief.ELF.SEGMENT_TYPES.GNU_RELRO:
        seg.add(lief.ELF.SEGMENT_FLAGS.WRITE)   # 取消只读，便于 GOT hook
lib.write("libtarget_patched.so")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| hook 后进程立即 SIGSEGV | 覆盖了未重定位的 PC 相对指令 | 用 16 字节跳板并重算 `adrp/adr` 偏移 |
| GOT hook 不生效 | 函数走内部直接调用，不经 PLT | 改用 inline hook 或 patch 调用点 |
| `mprotect` 返回 -1 | 页未对齐或段本身不可写 | 按 4KB 对齐，且对整个页设权限 |
| patch 后指令缓存未刷新 | 只改了内存未 flush icache | 调 `__builtin___clear_cache` 或 `cacheflush` |
| Frida hook 报 `access violation` | 目标地址尚未映射或偏移错了 | 先 `Module.findBaseAddress` 判空，再按 maps 校验 |
| LSPosed 模块不注入 | 作用域未勾选或 classLoader 不对 | 勾选目标包名，传应用自己的 ClassLoader |
| 重打包后安装失败 | 未重签或未对齐 | `zipalign` + `apksigner`，并卸载旧包 |
| replace 后参数错乱 | NativeCallback 签名与真实 ABI 不符 | 用 `NativeFunction` 确认参数类型后重写 |

- 验证：`Interceptor.attach` 的 `onEnter` 打印出与非零参数，才算 hook 真正命中，而不是只在日志里看到「loaded」。
- 验证：patch 后 `objdump` 反汇编显示目标指令为预期编码（如 `nop` = `1f2003d5`），才算补丁写入。
- 验证：脱离 Frida 后功能正常，`adb shell am start` 冷启动不崩溃，才算修改自洽。
- 验证：`apksigner verify --print-certs` 通过且 `adb install` 成功，才算重签链路完整。
- 验证：`grep -i frida /proc/<pid>/maps` 无输出，且未触发 tamper 日志，才算清理干净。

## 进阶方向

- 用 `Stalker` 只跟踪目标函数的基本块，统计调用次数，验证校验分支是否被执行。
- 在 ARM64 上实现 4 字节短跳板（`B`）与 16 字节绝对跳板的自动选择器，比较两者对代码段哈希的影响。
- 研究 ART JIT 代码的 hook 可行性：JIT 缓存页权限与 `mprotect` 行为。
- 用 QEMU 用户态模拟（`qemu-aarch64`）跑 so 的单测，避免每次改机；注意 syscall 差异。
- 复现 `init_array` 反调试：写一个 so，在 `JNI_OnLoad` 前 `ptrace(PTRACE_TRACEME)`，观察 Frida 注入表现。
- 对比 Android 14 对可写目录动态加载 so 的限制，验证 `dlopen` 失败的具体 errno。
- 研究 GOT 完整性校验的实现（读 `.got.plt` 与内置表比对），设计只改 inline 的绕过方案。

## 参考来源

- Frida — JavaScript API（Interceptor/Stalker/Memory）：https://frida.re/docs/javascript-api/ （访问于 2026-12-13）
- Frida — 官方文档首页：https://frida.re/docs/home/ （访问于 2026-12-13）
- LSPosed — 项目仓库与作用域说明：https://github.com/LSPosed/LSPosed （访问于 2026-12-13）
- Xposed — 官方 API 文档：https://api.xposed.info/ （访问于 2026-12-13）
- Android Developers — NDK ABI 指南：https://developer.android.com/ndk/guides/abis （访问于 2026-12-13）
- Arm — A64 指令集参考（DDI0602）：https://developer.arm.com/documentation/ddi0602/latest/ （访问于 2026-12-13）
- LIEF — ELF 解析与 patch 文档：https://lief.re/ （访问于 2026-12-13）
- rizin — 逆向框架文档：https://rizin.re/ （访问于 2026-12-13）
- Android Developers — apksigner：https://developer.android.com/tools/apksigner （访问于 2026-12-13）
