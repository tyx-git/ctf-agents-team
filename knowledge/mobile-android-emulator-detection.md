---
title: "CTF Mobile - Android 模拟器与虚拟环境检测对抗"
categories: ["mobile"]
topics:
  - "Build 字段与系统属性判据"
  - "ro.kernel.qemu 与属性读取链路"
  - "传感器列表与硬件特征差异"
  - "CPU 指令、ABI 与翻译层"
  - "模拟器文件路径与内核痕迹"
  - "Frida/root 组合检测与云手机"
  - "检测代码定位、patching 与稳定性"
signals:
  - "Build.FINGERPRINT 含 generic、test-keys 或 sdk_gphone"
  - "getprop ro.kernel.qemu 返回 1，ro.hardware 为 ranchu/goldfish"
  - "应用启动即退出并在 logcat 打印 emulator detected / not supported"
  - "传感器列表只有 Goldfish 命名的虚拟传感器或数量异常少"
  - "存在 /dev/qemu_pipe、/dev/goldfish_pipe 或 /system/bin/qemu-props"
  - "GLES renderer 为 Android Emulator OpenGL ES Translator 或 swiftshader"
  - "设备支持 x86_64 且存在 libhoudini.so / libndk_translation.so 翻译层"
load_when: "目标 App 在模拟器或云手机上启动即退出、功能被禁用，需要定位并绕过模拟器/虚拟环境检测时加载本文"
---

# CTF Mobile - Android 模拟器与虚拟环境检测对抗

> **适用版本**：Android 7.0–15（API 24–35）、Android Emulator 30–35、redroid 11–14、Frida 16–17
> **最后更新**：2026-12-13
> **覆盖**：Build 与系统属性判据、传感器与 CPU 特征、模拟器文件痕迹、Frida/root 组合检测、检测定位与 patch、云手机差异
> **参考**：Android Build 参考、Android Emulator 文档、AOSP 属性系统、OWASP MASTG、redroid 文档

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

模拟器检测通常是「多点交叉」的：单改一个字段往往不够，必须先确定应用到底读了哪些信号，再决定改哪一层。

- 应用在模拟器启动即闪退、真机正常 → 大概率命中启动期检测（`Application.onCreate` 或 `JNI_OnLoad`）。
- logcat 出现 `emulator`、`not supported`、`virtual device` 等字样 → 检测点直接暴露，按字符串回溯代码最快。
- `Build.FINGERPRINT` 含 `generic`/`test-keys`/`sdk_gphone` → 最常见的 Build 检测，命中率高且易改。
- `getprop ro.kernel.qemu` 为 `1` → 模拟器内核属性，抗改性强，需 `resetprop` 或 hook 属性读取。
- `Build.HARDWARE` 为 `goldfish`/`ranchu` → 老/新两代模拟器硬件名，检测方常与 `Build.PRODUCT` 联合判断。
- 传感器列表里出现 `Goldfish 3-axis Accelerometer` → 虚拟传感器命名，直接暴露模拟器。
- `dumpsys battery` 显示 AC 供电、温度 0、电量恒定 100 → 虚拟电池，常被用作辅助判据。
- `GLES` renderer 为 `Android Emulator OpenGL ES Translator` 或 `SwiftShader` → 软件渲染特征。
- `/dev/qemu_pipe`、`/dev/goldfish_pipe` 可打开 → 文件路径检测命中，native 层常见。
- `Build.SUPPORTED_ABIS` 含 `x86_64` 且进程跑 arm64 so → 存在指令翻译层，`ro.dalvik.vm.native.bridge` 非空。

| 判据 | 下一步 |
| --- | --- |
| 启动即退出，无 Java 异常栈 | 先看 native 检测与 `init_array`，用 `frida -f` 观察退出点 |
| Build 字段异常 | hook `Build` 静态字段或改 prop |
| `ro.kernel.qemu=1` | `resetprop` 改值，或 hook `__system_property_get` |
| 文件路径命中 | 用 Magisk 模块隐藏路径，或 hook `open/openat/access` |
| 传感器判据 | hook `SensorManager#getSensorList` 返回伪造列表 |
| Frida/root 组合检测 | 先隐藏 root（DenyList），再改 frida-server 名与端口 |
| 云手机被识别 | 改 `ro.product.*` 与 GPU 信息，或换 arm 真机云 |

**补测清单（按序执行，命中即止）**

1. `adb shell getprop | grep -Ei "qemu|goldfish|ranchu|emulator|sdk"`，先确认属性面。
2. `adb shell dumpsys sensorservice | head -40`，看传感器名称与数量。
3. `adb shell dumpsys battery`，看供电状态与温度是否恒定。
4. `adb shell ls -l /dev/qemu_pipe /dev/goldfish_pipe /system/bin/qemu-props 2>&1`。
5. `jadx` 搜 `Build.MODEL`、`FINGERPRINT`、`qemu`、`isEmulator`，定位 Java 检测点。
6. `strings libtarget.so | grep -Ei "qemu|goldfish|emulator"`，定位 native 检测字符串。

## 核心知识点

### 1. Build 字段与系统属性判据

- `Build.FINGERPRINT` 形如 `brand/product/device:version/id/buildid:type/tags`，模拟器常见 `generic`、`test-keys`、`sdk_gphone64_arm64`。
- `Build.MODEL` 模拟器常见 `sdk_gphone64_arm64`、`Android SDK built for x86_64`、`Emulator`；`Build.PRODUCT` 常见 `sdk`、`google_sdk`、`sdk_gphone64_arm64`。
- `Build.HARDWARE` 为 `goldfish`（旧版）或 `ranchu`（新版）；`Build.BOARD` 常为 `goldfish_arm64`/`ranchu`。
- `Build.MANUFACTURER` 在现代官方模拟器上是 `Google`，不再可靠；老 Genymotion 才是 `Genymotion`，不要只靠这一个字段。
- `Build.TAGS` 为 `test-keys` 是 AOSP/模拟器特征；真机多为 `release-keys`。
- 检测代码通常组合 2–3 个字段（如 `MODEL.contains("sdk") || HARDWARE.contains("goldfish")`），单改一个字段仍会命中。
- Java 层读取是 `android.os.Build` 静态字段；native 层用 `__system_property_get("ro.product.model")`，两条链路都要处理。
- `Build` 字段在类初始化时由 `SystemProperties` 填充，`resetprop` 改属性后需重启进程或重新触发类加载才生效。
- 若检测代码把值赋给局部变量后再比较，hook 字段读取点无效，需要 hook 比较函数或直接改返回值。
- `Build.VERSION.SDK_INT` 与 `Build.VERSION.RELEASE` 也可能参与判断（如要求 ≥ 某版本才启用检测），改版本号前先确认依赖。

| 字段 | 模拟器典型值 | 真机典型值 |
| --- | --- | --- |
| FINGERPRINT | `generic/sdk_gphone64_arm64/...:userdebug/test-keys` | `Xiaomi/...:user/release-keys` |
| MODEL | `sdk_gphone64_arm64` | `2211133C` 等具体型号 |
| HARDWARE | `ranchu` / `goldfish` | `qcom` / `mt6893` |
| PRODUCT | `sdk_gphone64_arm64` | 厂商产品名 |
| TAGS | `test-keys` | `release-keys` |

```bash
adb shell getprop ro.product.model
adb shell getprop ro.product.manufacturer
adb shell getprop ro.build.fingerprint
adb shell getprop ro.hardware
adb shell getprop ro.kernel.qemu
adb shell getprop ro.dalvik.vm.native.bridge
```

### 2. ro.kernel.qemu 与属性读取链路

- `ro.kernel.qemu=1` 是模拟器内核启动参数写入的只读属性，检测方最常读它。
- `ro.hardware=ranchu`、`ro.boot.qemu=1`、`ro.product.board=goldfish` 常与 `ro.kernel.qemu` 一起判断。
- Java 层读取链路：`SystemProperties.get("ro.kernel.qemu")` → native `SystemProperties_get` → `__system_property_get`。
- native 层直接 `__system_property_get` 或 `property_get`，hook 该导出函数可一次性覆盖大部分属性检测。
- `getprop` 命令走 `libcutils` 的属性服务，改属性需 `resetprop`（Magisk）或 `setprop`（仅可写属性）。
- `ro.*` 属性在 `property_service` 中是只读的，`setprop` 会失败；`resetprop -n` 可绕过只读限制但不持久。
- 有些 ROM 把 `ro.kernel.qemu` 编译进 `prop.default`，`resetprop` 改内存值不影响 `/system/build.prop` 的静态读取。
- 直接读 `/system/build.prop`、`/default.prop`、`/vendor/build.prop` 的检测会绕过属性 API，需要同时 hook `open/read` 或挂载覆盖。
- `ro.dalvik.vm.native.bridge` 非空说明存在 ARM 翻译层（`libhoudini.so`/`libndk_translation.so`），是 x86 模拟器跑 arm 应用的证据。
- 属性 hook 的返回值必须是 `prop_info` 结构指针，伪造时用 `Memory.allocUtf8String` 并返回其地址。

```javascript
// 同时覆盖 Java SystemProperties 与 native __system_property_get
Java.perform(function () {
  var SP = Java.use('android.os.SystemProperties');
  SP.get.overload('java.lang.String').implementation = function (k) {
    if (k === 'ro.kernel.qemu') return '';
    if (k === 'ro.hardware') return 'qcom';
    return this.get(k);
  };
});

var getprop = Module.findExportByName(null, '__system_property_get');
if (getprop) {
  Interceptor.attach(getprop, {
    onEnter: function (args) { this.key = args[0].readCString(); },
    onLeave: function (retval) {
      if (this.key === 'ro.kernel.qemu') retval.replace(ptr(0));
    }
  });
}
```

### 3. 传感器列表与硬件特征

- 官方模拟器提供虚拟传感器，但名称带 `Goldfish` 前缀，如 `Goldfish 3-axis Accelerometer`、`Goldfish 3-axis Gyroscope`。
- 读取入口：`SensorManager#getSensorList(Sensor.TYPE_ALL)`、`getDefaultSensor(int)`、`getSensorList` 的 vendor/version 字段。
- 检测方常判传感器数量（真机通常 ≥ 8）与类型覆盖（加速度、陀螺仪、磁力计、光感、气压、 proximity）。
- 只 hook `getSensorList` 而不 hook `getDefaultSensor` 会漏：很多代码先取默认传感器再判空。
- `Sensor#getName()`、`getVendor()`（`The Android Open Source Project`）、`getVersion()` 是可比对的具体字段。
- 云手机与 redroid 容器常完全无传感器，`getSensorList` 返回空列表，这是比 Build 更强的判据。
- 传感器事件也可伪造：`SensorEventQueue` 由 native 投递，hook Java 层只能骗过 API 调用，骗不过直接读 `/dev` 的代码。
- `dumpsys sensorservice` 能看到真实注册的传感器与激活状态，是判断「hook 是否生效」的旁证。
- 部分 CTF 题只用传感器判据，改 Build 无效；先跑一遍 `dumpsys sensorservice` 再决定改哪层。
- 伪造列表时要保持 `Sensor` 对象非空且字段自洽，否则 `NullPointerException` 比检测更早暴露。

### 4. CPU 指令、ABI 与翻译层

- 官方模拟器主流为 `x86_64`，`Build.SUPPORTED_ABIS` 首位是 `x86_64`，真机多为 `arm64-v8a`。
- x86 模拟器跑 arm 应用依赖翻译层，`ro.dalvik.vm.native.bridge` 为 `libhoudini.so`（Intel）或 `libndk_translation.so`（Google）。
- native 检测可读 `/proc/cpuinfo`：模拟器常出现 `Hardware: ranchu` 或 `goldfish`，真机是具体 SoC 名。
- `/proc/cpuinfo` 的 `Features` 字段在模拟器与真机差异明显（如缺少 `asimd`、`sha1` 等 arm64 扩展）。
- 直接用 `Runtime.getRuntime().exec("cat /proc/cpuinfo")` 的检测，hook `Runtime.exec` 或 `ProcessBuilder` 即可。
- 更隐蔽的检测用 `sysconf(_SC_NPROCESSORS_ONLN)`、`/sys/devices/system/cpu/` 下的拓扑文件，需 hook libc。
- 检测「arm 应用跑在 x86 上」的经典组合：`SUPPORTED_ABIS` 含 x86 + `native.bridge` 非空 + 进程内存在 houdini。
- 云手机多为 arm64 真机虚拟化，CPU 判据失效，检测方会转向 GPU、传感器与电池。
- `Build.CPU_ABI` 已废弃，现代代码用 `SUPPORTED_ABIS`/`SUPPORTED_64_BIT_ABIS`，hook 时注意数组返回类型。
- 修改 ABI 字段风险高：一旦与实际 so 架构不符，加载 native 库时直接 `UnsatisfiedLinkError`。

### 5. 模拟器文件路径与内核痕迹

- `/dev/qemu_pipe`、`/dev/goldfish_pipe`、`/dev/socket/qemud` 是 QEMU 管道，模拟器专属。
- `/system/bin/qemu-props`、`/system/lib/libc_malloc_debug_qemu.so`（旧版）、`/sys/qemu_trace` 也是常见判据。
- `/proc/tty/drivers` 中出现 `goldfish`，`/proc/version` 含 `qemu`/`goldfish` 内核串。
- `/sys/class/power_supply/` 下电池节点异常（如 `battery` 只有 `capacity` 无 `temp`）也是线索。
- 检测实现多为 `access()`/`stat()`/`open()`，hook libc 的这三个函数即可统一拦截。
- 只 hook `open` 不够：`access` 不改返回值会导致「文件不存在但可访问」的矛盾，需分别处理。
- Magisk 模块可用 `mount --bind` 或 overlay 隐藏文件，但对 `/dev` 下的设备节点无效，优先 hook。
- 文件检测常与 `Build` 检测交叉校验，只隐藏文件不改属性仍会被另一路命中。
- `/proc/self/maps` 中出现 `libhoudini`、`goldfish` 相关 so 也是线索，Frida 脚本可读。
- 容器化云手机（redroid）没有 qemu 设备节点，但可能残留 `ro.hardware.redroid`、`ro.product.manufacturer=Redroid`。

### 6. Frida/root 组合检测

- Frida 默认端口 27042，检测方 `connect` 该端口或扫 `/proc/net/tcp` 判断。
- `/proc/self/maps` 出现 `frida-agent`、`frida-gadget`、`linjector` 是直接证据；线程名 `gum-js-loop`、`pool-frida` 同样暴露。
- `frida-server` 常驻 `/data/local/tmp/frida-server`，检测方 `access` 该路径即命中。
- root 检测：`su` 在 `PATH` 中、`/system/xbin/su` 存在、`ro.build.tags=test-keys`、`ro.debuggable=1`。
- Magisk 痕迹：`/sbin/magisk`、`/data/adb/magisk`、`/proc/self/mountinfo` 中的 overlay/`magisk` 挂载。
- `Magisk DenyList`（Zygisk）对目标进程隐藏 root 与模块，但不隐藏 frida-server，需配合改名。
- Frida 检测与模拟器检测常串联：模拟器 + Frida 同时命中时，先解模拟器，否则改了属性仍被 Frida 判据拦下。
- 检测方也可能读 `TracerPid`、`ptrace(PTRACE_TRACEME)` 结果，Frida attach 会被识别为调试。
- Frida 16+ 的 `frida-server` 可用 `--listen` 改端口，`frida-gadget` 方式不监听端口，隐蔽性更好。
- 若检测只在 native 层做 maps 扫描，hook `fopen`/`open` 过滤 `/proc/self/maps` 的读取内容比隐藏注入更可靠。

### 7. 检测定位、patching 与云手机差异

- 定位顺序：字符串（`strings`）→ 引用点（Ghidra 交叉引用）→ Java 搜索（jadx）→ 动态验证（Frida hook 打印）。
- Java 层检测多在 `Application.onCreate`、启动页 `SplashActivity`、`MainActivity` 的启动校验；native 层多在 `JNI_OnLoad` 与 `.init_array`。
- patch 优先改「检测函数返回值」而非「每个判据」：找到 `isEmulator()` 一类函数，直接返回 false 最省事。
- 若检测函数被内联（R8/ProGuard），改返回值无效，需要改调用点或 hook 更底层的 API。
- 改 `Build` 静态字段在 Frida 中用 `Java.use('android.os.Build')` 不可直接赋值；可 hook `SystemProperties.get` 的读取链，或反射改写字段值（需 `setAccessible`，ART 上可能受 final 限制）。
- 云手机（redroid、arm 云机）与真机差异：GPU 常为 `llvmpipe`/`SwiftShader`，无真实传感器，电池恒 100%，无 NFC/蓝牙。
- redroid 的特征属性：`ro.product.manufacturer` 可能为空或 `Redroid`，`ro.hardware.redroid` 存在，`ro.kernel.qemu` 不一定为 1。
- 云手机绕过更依赖「伪造整组属性 + 传感器 + GPU」的组合，单点修改比本地模拟器更容易被交叉检测命中。
- 稳定性问题：改 prop 后部分系统服务缓存旧值，需 `stop && start` 或重启；hook 只影响目标进程，系统 UI 仍显示旧值。
- 绕过后的回归测试：冷启动、热启动、后台唤醒、权限申请四个路径都要走一遍，检测可能只在冷启动执行。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 判据语义层（哪种信号在当前系统里真有区分度）｜L2 实现/库层（`Build`、`SystemProperties`、`SensorManager`、`resetprop`、Frida、Magisk DenyList 的具体版本行为）｜L3 环境层（官方 AVD 镜像、redroid 容器、云手机、Android 14–16 的 SELinux 与属性分区）｜L4 题型层（CTF 里「启动即退出」是否仍是主要载体）；层越靠下越容易被一次镜像换代整体带走，所以先判 L1 再决定要不要动 L3。
- **L1｜`Build` 字段判据**：条件可用。`FINGERPRINT` 含 `generic`/`test-keys`、`HARDWARE` 为 `goldfish`/`ranchu` 仍是 Android 14/15（API 34/35）官方 AVD 的稳定特征，但 2023 年后 `Build.MANUFACTURER` 在官方镜像上已统一为 `Google`，单字段判定早已不再是唯一判据，实战要按「两到三个字段联合」复现，改的时候也必须整组自洽。
- **L1｜`ro.kernel.qemu=1` 与属性读取链**：仍然成立。该值由模拟器内核命令行写入，Android 14（API 34）的 `property_service` 依旧拒绝 `setprop` 写 `ro.*`，所以检测方读它仍然可靠；绕过的正解是 hook `__system_property_get` 或 `SystemProperties.get`，`setprop` 在只读属性上只会失败，别在这条路上耗时间。
- **L2｜`resetprop -n` 的边界**：条件可用。它只改内存中的属性快照，不动 `/system/build.prop`、`/vendor/build.prop` 的静态内容；Android 10 起 `ro.*` 被拆到 `/system/etc/build.prop` 等多处，凡是 `open`+`read` 这些文件的检测都必须配合 bind mount 覆盖，否则属性面改了也照样命中。
- **L2｜改 `Build` 字段的作用域**：条件可用。`Build` 的静态字段在类初始化时由 `SystemProperties` 填充，hook 只影响目标进程，`getprop`、`dumpsys` 与系统 UI 仍显示旧值；2023 年后的题目若在 `dumpsys` 里仍看到 `sdk_gphone`，不代表绕过失败，判据只能是「应用是否还退出」。
- **L2｜Frida 16/17 的可检测面**：窗口收窄。`frida-server` 默认 27042 端口、`gum-js-loop`/`gmain` 线程名、`/proc/self/maps` 里的 `frida-agent` 仍是硬特征；Frida 17（2025）起 gadget 注入与 `--listen` 改端口能消掉前两项，剩下 maps 与线程名，正好是 native 扫描最爱查的两处。
- **L3｜传感器与虚拟电池判据**：条件可用。AVD 的传感器名仍带 `Goldfish` 前缀，`dumpsys battery` 仍表现为 AC 供电、温度 0、电量恒 100；但 2024 年后更常见的判据是「传感器数量 < 8」，因为 redroid 容器与云手机直接返回空列表，这比 Build 字段更难伪造，单改属性已经过不了。
- **L3｜ABI 与指令翻译层判据**：窗口收窄。`SUPPORTED_ABIS` 首位 `x86_64` 加 `ro.dalvik.vm.native.bridge` 非空这套组合只在 x86 镜像上成立；arm64 系统镜像普及后这两项天然正常，检测方已把重心移到 GPU renderer（`SwiftShader`/`Android Emulator OpenGL ES Translator`）与传感器，继续按老判据改 ABI 反而容易触发 `UnsatisfiedLinkError`。
- **L3｜文件与内核痕迹判据**：条件可用。`/dev/qemu_pipe`、`/dev/goldfish_pipe`、`/system/bin/qemu-props` 在 AVD 上仍在，但 Android 12 起应用域访问 `/dev` 下多数节点会被 SELinux 拒绝，`stat` 返回 `EACCES` 而不是不存在，`access()` 判据的表现与旧版不同，复现时要先看 errno 再下结论。
- **L4｜题型迁移**：仍然成立但载体在换。2023–2026 的移动题仍以「模拟器/root 环境下启动即退出」为主，但 2024 年后越来越多直接给云手机或 arm 真机，考的是「定位检测函数并 patch 返回值」而不是逐条伪造属性；判据也从「能进主界面」变成「冷启动与后台恢复都不退出」。
- **验证**：`adb shell getprop | grep -Ei "qemu|goldfish|ranchu|sdk"` 与 `adb shell dumpsys sensorservice | head -30` 应能复现题面的异常信号，再用 `adb shell ls -l /dev/qemu_pipe` 确认设备节点是否存在；改完后 `am force-stop` 冷启动不退出、`logcat` 无 `emulator detected` 才算通过。

## 攻击链与解题流程

按「先复现、再定位、后绕过、最后回归」推进；每一步都要能在真机/模拟器之间对比，否则无法确认改动是否有效。

### Step 1 复现检测并记录基线

**目的**：确认检测发生在启动期还是功能触发期，拿到可对比的日志与行为。
**命令**：
```bash
adb logcat -c && adb shell am start -n com.target/.MainActivity
adb logcat -d | grep -Ei "emulator|qemu|goldfish|virtual|not support"
adb shell dumpsys sensorservice | head -30
adb shell dumpsys battery
```
**失败分支**：应用无任何日志就退出 → 检测在 native `init_array`，改用 `frida -U -f com.target --no-pause` 观察进程退出点，或 `strace -f` 看最后一次系统调用。

### Step 2 静态定位检测点

**目的**：找出检测实现位于 Java 还是 native，缩小 patch 面。
**命令**：
```bash
jadx -d out target.apk
grep -rn "Build.MODEL\|Build.FINGERPRINT\|ro.kernel.qemu\|isEmulator" out/
unzip -o target.apk 'lib/*' -d libs
strings libs/lib/arm64-v8a/*.so | grep -Ei "qemu|goldfish|ranchu|emulator"
```
**失败分支**：加固导致 jadx 无有效代码 → 先脱壳/dump dex；native 字符串被加密 → 用 Frida hook `strstr`/`strcmp` 打印比较参数，反推字符串。

### Step 3 Java 层绕过

**目的**：在不改包的前提下验证 Build/属性/传感器判据能否被 hook 掉。
**命令**：
```bash
frida -U -f com.target -l bypass_emulator.js --no-pause
# 脚本内 hook Build 字段读取、SystemProperties.get、SensorManager#getSensorList
```
**失败分支**：hook 后仍被判定 → 检测在 native 或读取 `/system/build.prop`；转 Step 4，并同时 hook `open/read`。若 hook 导致崩溃，说明返回值类型不对（如数组/对象），改用 `Java.cast` 构造合法对象。

### Step 4 Native 与文件层绕过

**目的**：覆盖属性 API、文件路径、maps 扫描等 native 检测点。
**命令**：
```bash
magisk resetprop -n ro.kernel.qemu ""
magisk resetprop -n ro.hardware qcom
magisk resetprop -n ro.product.model 2211133C
# 或用脚本 hook __system_property_get / open / access
frida -U -f com.target -l bypass_native.js --no-pause
```
**失败分支**：`resetprop` 后仍失败 → 检测直接读 `/system/build.prop` 或做了缓存；改用 `mount --bind` 覆盖该文件，或 hook `fopen` 返回伪造内容。文件被 `access` 判定存在则需同时 hook `access`。

### Step 5 回归验证与遗漏点扫描

**目的**：确认绕过在冷启动、后台恢复、功能页都成立，且没有触发二次检测。
**命令**：
```bash
adb shell am force-stop com.target && adb shell am start -n com.target/.MainActivity
adb shell monkey -p com.target --throttle 300 200
adb logcat -d | grep -Ei "detect|tamper|emulator|frida"
```
**失败分支**：功能页再退出 → 存在延迟检测（定时器/网络回包触发）；用 `frida-trace` 挂 `Timer`/`Handler` 相关类，或对检测函数统一 hook 返回 false。

## 常见变体与绕过

- **Build.FINGERPRINT 判据**：检查 `generic`/`test-keys`；判据是改完 `ro.build.fingerprint` 后启动不再退出，但功能页仍可能命中。
- **Build.MODEL/PRODUCT 判据**：匹配 `sdk`、`Emulator`；判据是 `getprop ro.product.model` 与 Build.MODEL 一致时才通过。
- **ro.kernel.qemu 判据**：读属性服务；判据是 `getprop` 返回 1 且应用退出，改属性后恢复。
- **传感器判据**：`getSensorList` 数量或名称；判据是 `dumpsys sensorservice` 中只有 Goldfish 命名的传感器。
- **CPU/ABI 判据**：`SUPPORTED_ABIS` 含 x86；判据是 `ro.dalvik.vm.native.bridge` 非空且进程加载 houdini。
- **文件路径判据**：`/dev/qemu_pipe` 可访问；判据是 `ls` 能看到节点，hook `access` 后消失。
- **电池/温度判据**：`dumpsys battery` 温度 0、AC 供电；判据是数值长期不变，真机随充电波动。
- **GPU 判据**：renderer 为 SwiftShader；判据是 `dumpsys SurfaceFlinger` 中 GLES vendor 为 Google/SwiftShader。
- **Frida 端口判据**：连接 27042；判据是 frida-server 运行时 `nc -z 127.0.0.1 27042` 成功，改名换端口后失败。
- **云手机组合判据**：无传感器 + 无蓝牙 + 电池恒定；判据是 `dumpsys` 三项同时异常，需整体伪造而非单点。

## 工具与脚本模板

- `adb shell getprop | grep -Ei "qemu|goldfish|ranchu"`：一次列出全部模拟器相关属性。
- `adb shell dumpsys sensorservice`：传感器名称、数量、激活状态。
- `adb shell dumpsys battery`：供电来源、温度、电量，判断虚拟电池。
- `adb shell dumpsys SurfaceFlinger | grep -i gles`：GPU renderer 与 vendor。
- `jadx -d out app.apk`：Java 反编译，搜 `isEmulator`、`Build.`、`qemu`。
- `strings lib.so | grep -Ei "qemu|goldfish|emulator"`：native 检测字符串。
- `frida -U -f pkg -l bypass.js`：运行时 hook，验证检测点。
- `objection -g pkg explore`：`env` 查看设备信息、`memory list modules`。
- `magisk resetprop -n key value`：改只读属性，重启进程后生效。
- `rizin -q -c "izz~qemu" lib.so`：在 so 中搜字符串并定位引用。
- `strace -f -p <pid>`：观察 `openat`/`access`/`ptrace` 调用。
- `adb shell pm clear <pkg>`：清缓存，排除首次启动标记干扰。
- `Magisk DenyList`：对目标进程隐藏 root 与 Zygisk 模块。

```javascript
// 一次性伪造 Build 字段 + 传感器列表，依赖 frida ≥16
Java.perform(function () {
  var Build = Java.use('android.os.Build');
  var fake = {
    MODEL: '2211133C', MANUFACTURER: 'Xiaomi', BRAND: 'Xiaomi',
    HARDWARE: 'qcom', PRODUCT: 'venus', DEVICE: 'venus',
    FINGERPRINT: 'Xiaomi/venus/venus:14/UKQ1.231003.002/V816:user/release-keys',
    TAGS: 'release-keys'
  };
  Object.keys(fake).forEach(function (k) {
    try {
      var f = Build.class.getDeclaredField(k);
      f.setAccessible(true);
      var cur = f.get(null);
      f.set(null, fake[k]);          // final 字段在部分 ART 上需先去掉修饰符
      console.log('[+] Build.' + k + ' ' + cur + ' -> ' + fake[k]);
    } catch (e) { console.log('[-] ' + k + ' ' + e); }
  });

  var SM = Java.use('android.hardware.SensorManager');
  SM.getSensorList.implementation = function (type) {
    var list = this.getSensorList(type);
    console.log('[+] sensors=' + list.size());
    return list;
  };
});
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 改了 Build.MODEL 仍被识别 | 检测同时看 FINGERPRINT/HARDWARE | 按整组字段一起改，保持互相自洽 |
| resetprop 后无变化 | 进程已缓存属性或读的是 build.prop | 重启进程，或 bind mount 覆盖文件 |
| hook `getSensorList` 后仍崩溃 | 只 hook 了一个入口，`getDefaultSensor` 返回 null | 两个入口都伪造，返回合法 Sensor 对象 |
| Frida 注入即退出 | 检测 TracerPid/maps/27042 | 改 frida-server 名与端口，或用 gadget |
| 模拟器过了但云手机不过 | 云手机属性组不同、GPU 为 llvmpipe | 按云手机特征整组伪造，或换 arm 真机 |
| 冷启动正常、切后台再回退出 | 检测在 `onResume`/定时器重复执行 | hook 检测函数本身，而非一次性改字段 |
| patch 后签名校验失败 | 改了 APK 未重签 | `zipalign` + `apksigner` 重签 |
| Java hook 无效果 | 检测在 native 或字符串被内联 | 下沉到 `__system_property_get`/`open` 层 |

- 验证：`adb shell getprop ro.kernel.qemu` 返回空或 0，且应用冷启动不退出，才算属性面通过。
- 验证：`dumpsys sensorservice` 中伪造后的传感器数量与名称符合预期，且 `getDefaultSensor` 非 null。
- 验证：`dumpsys SurfaceFlinger` 的 GLES renderer 不再是 SwiftShader/Translator，才算 GPU 判据通过。
- 验证：`grep -i frida /proc/<pid>/maps` 无输出且无 tamper 日志，才算注入痕迹清理完成。
- 验证：`am force-stop` 后冷启动 + `monkey` 200 次事件无退出，才算稳定性达标。

## 进阶方向

- 用 `dumpsys` 全量导出设备信息，与真机样本做 diff，建立「属性组」而非单字段的伪造清单。
- 研究 redroid 容器的属性默认值，验证 `ro.kernel.qemu` 与 `ro.hardware.redroid` 的组合判据。
- 在 AOSP 模拟器上编译一个自写检测 so，对照 `init_array` 与 `JNI_OnLoad` 的执行时序。
- 用 `binder` 调用直接读 `ISensorServer`，验证 Java 层 hook 是否骗得过 native 传感器客户端。
- 实验 `resetprop` 对 `/system/build.prop` 静态读取的影响，确定何时必须 bind mount。
- 对比 `frida-gadget` 与 `frida-server` 在 maps/端口/线程名上的可检测面。
- 研究厂商 ROM 对 `ro.kernel.qemu` 的处理差异（部分云手机会主动置空），建立机型矩阵。

## 参考来源

- Android Developers — Build 类参考：https://developer.android.com/reference/android/os/Build （访问于 2026-12-13）
- Android Developers — 在模拟器上运行应用：https://developer.android.com/studio/run/emulator （访问于 2026-12-13）
- AOSP — 属性系统（Properties）：https://source.android.com/docs/core/architecture/init/properties （访问于 2026-12-13）
- Android Developers — 传感器概览：https://developer.android.com/develop/sensors-and-location/sensors/sensors_overview （访问于 2026-12-13）
- Frida — 官方文档：https://frida.re/docs/home/ （访问于 2026-12-13）
- Magisk — 项目仓库（resetprop/DenyList）：https://github.com/topjohnwu/Magisk （访问于 2026-12-13）
- redroid — 容器化 Android 文档：https://github.com/remote-android/redroid-doc （访问于 2026-12-13）
- OWASP MASTG — 移动应用安全测试指南：https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
