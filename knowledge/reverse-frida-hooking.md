---
title: Frida 动态插桩与 Hook
categories: ["reverse"]
topics: ["frida hook", "attach 与 spawn", "java native 互操作", "反调试绕过", "android 逆向"]
signals: ["frida", "interceptor", "stalker", "attach", "spawn", "gadget", "anti-debug", "jnitrace"]
load_when: 需要在 Android 或原生目标上做运行时 Hook、定位加密算法入口或绕过反调试时加载
---

# Frida 动态插桩与 Hook

> **适用版本**：Frida 16.7 / 17.x，Android 8–15（arm64-v8a 为主），Windows 10/11 x64 与 Linux x86_64 目标
> **最后更新**：2026-12-05
> **覆盖**：attach/spawn 注入、Java 与 native 双栈 Hook、Interceptor 与 Stalker、反调试与反 Hook 绕过、可复用脚本模板
> **参考**：frida.re 官方文档、frida-gum 源码、Objection 与 jadx 文档

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

> 可信度标记：**已验证**＝本机复跑过；**需实测**＝依赖目标版本/架构；**仅推测**＝按原理推断，未在样本上确认。

## 识别与 Triage

### 第一信号

出现下列任一现象即可判定"这是 Frida 可解的目标"：

- 目标 App 的 `lib/arm64-v8a/` 里出现 `libmsaoaidsec.so`、`libjiagu*.so`、`libDexHelper.so`、`libexec.so`（各厂商加固特征）。
- 抓包看到未加密的业务字段只有明文长度、无对称密文结构，但在 native 层能看到 `EVP_Encrypt*`、`AES_set_encrypt_key` 之类符号。
- 反编译后关键类只有 `native` 声明方法，`System.loadLibrary` 加载的 so 体积 > 1MB。
- 目标程序需要交互式输入且校验点集中在单个函数（CTF crackme 的典型形态）。

### 5 分钟命令清单

```bash
# 1) 客户端与设备架构必须一致，否则 spawn 会静默失败
frida --version
adb shell getprop ro.product.cpu.abi      # 期望 arm64-v8a

# 2) 注入通道是否可用（server / gadget / usb）
adb forward tcp:27042 tcp:27042
frida-ps -U | head -20

# 3) 反调试线索：线程名与进程名里是否已有 frida 痕迹
adb shell "ps -A -o PID,NAME | grep -i -E 'frida|gum|gadget'"
adb shell "ls /proc/\$(pidof com.example.app)/task | wc -l"

# 4) 端口探测（frida-server 默认 27042 = 0x69A2）
adb shell "grep -i 69A2 /proc/net/tcp"

# 5) 只读式摸清模块表，不注入不 Hook
frida -U -N com.example.app -e "Process.enumerateModules().slice(0,15).forEach(m=>console.log(m.name, m.base, m.size))"
```

### 现象 → 推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| `frida -U -f` 启动后进程立刻消失 | 存在 `ptrace(PTRACE_TRACEME)` 自检或 fork 反调试 | 先 `Interceptor.attach` `ptrace`/`fork` 再放行，或改用 gadget |
| 能 attach 但 `Java.perform` 抛 `Java bridge not found` | 目标非 ART，或 `libart.so` 未映射（纯 native 程序） | 退回 `Interceptor` 层，不依赖 Java bridge |
| `Interceptor.attach` 报 `unable to find module` | 模块延迟 `dlopen`，或被壳加密、名字被抹 | Hook `android_dlopen_ext`，在回调里再对目标模块下钩 |
| Hook 生效但函数从不被调用 | 下钩地址被 OLLVM 平坦化或被内联 | 改钩更内层（如 libc `memcmp`）或按调用栈回溯找真实入口 |
| `/proc/self/status` 中 `TracerPid` 非 0 导致退出 | 用户态反调试读取 status | Hook `fopen`/`open` 后按路径返回伪造内容 |
| 一注入就崩溃在 `libc` 的 `abort` | 存在完整性校验（CRC/页对比） | 关掉 `Interceptor` 的 inline patch，改用硬件断点或 Stalker |

## 核心知识点

### attach 与 spawn：注入时机决定成败

`attach` 只能挂到已运行进程，错过 `JNI_OnLoad` 与 `Application.onCreate`；`spawn` 在 `zygote` fork 后、加载任何 App 代码前挂起进程，是最早的注入点。

```javascript
// spawn 模式：进程在首个用户态指令前暂停，脚本跑完再 resume
// frida -U -f com.example.app -l hook.js --runtime=v8
const mod = Process.getModuleByName("libtarget.so");
console.log("base =", mod.base, "size =", mod.size);

// 早期钩子：在 so 被 dlopen 之前就埋点
const dlopen = Module.getExportByName(null, "android_dlopen_ext");
Interceptor.attach(dlopen, {
  onEnter(args) { this.path = args[0].readCString(); },
  onLeave(retval) {
    if (this.path && this.path.includes("libtarget.so")) {
      hookTarget();          // 此刻目标模块已映射，可以安全取导出
    }
  }
});
```

- `Process.getModuleByName` 找不到会抛异常，用 `Process.findModuleByName` 得到 `null`（已验证）。
- `-f` 默认在注入后自动 resume；需要停在入口时加 `--pause`，用 `%resume` 继续。

### Java 层 Hook：Java.use 与重载解析

`Java.use("a.b.C")` 返回包装类，方法调用是**按签名**分派的，同名重载必须用 `overload(...)` 指定参数类型，否则抛 `Error: expected a pointer`／`has more than one overload`。

```javascript
Java.perform(() => {
  const Cipher = Java.use("javax.crypto.Cipher");
  // 只钩 doFinal(byte[])，避开 doFinal(byte[],int,int) 等重载
  Cipher.doFinal.overload("[B").implementation = function (data) {
    const out = this.doFinal(data);           // 先取原结果，避免破坏业务
    console.log("in  :", bytesToHex(data));
    console.log("out :", bytesToHex(out));
    return out;
  };

  // 静态字段/方法
  const Build = Java.use("android.os.Build");
  console.log("MODEL =", Build.MODEL.value);
});
```

- 参数 `[B` 是 `byte[]`，`java.lang.String` 写作 `"java.lang.String"`，基本类型写 `int`、`long`（已验证）。
- Hook 构造函数用 `$init.overload(...)`；读写实例字段用 `.value`。

### native Hook：Interceptor.attach 与 replace

```javascript
const addr = Module.getExportByName("libtarget.so", "check_flag");
// attach：不改变执行流，只旁路观测，最安全
Interceptor.attach(addr, {
  onEnter(args) {
    this.buf = args[0];                       // NativePointer，非拷贝
    this.len = args[1].toInt32();
    console.log("arg0 =", this.buf.readUtf8String(this.len), "len =", this.len);
  },
  onLeave(retval) { console.log("ret =", retval.toInt32()); }
});

// replace：真正替换实现，注意必须手工还原 original 才能调用原逻辑
const orig = new NativeFunction(addr, "int", ["pointer", "int"]);
Interceptor.replace(addr, new NativeCallback(function (p, n) {
  const s = p.readUtf8String(n);
  console.log("intercepted:", s);
  return orig(p, n);
}, "int", ["pointer", "int"]));
```

- `onEnter` 里 `this.xxx` 是 Frida 提供的 per-invocation 存储，`onLeave` 可读（已验证）。
- arm64 上 `args[0..7]` 对应 `x0..x7`，浮点参数需 `args[0]` 之外另用 `this.context` 读 `d0`。

### Stalker：指令级追踪与算法采样

`Stalker.follow(threadId, {...})` 逐条编译并执行目标线程指令，可拿到每次 `call`/`ret`/`block` 事件，用于"不知道算法在哪、只知道输入是什么"的场景。

```javascript
const tid = Process.getCurrentThreadId();
Stalker.follow(tid, {
  events: { call: true, ret: true, exec: false, block: false },
  onReceive(events) {
    const ev = Stalker.parse(events, { annotate: true, stringify: true });
    ev.slice(0, 20).forEach(e => console.log(e));
  }
});
```

- `Stalker` 会让目标慢 10–50 倍，只对单线程短窗口开启（需实测）。
- 更省的做法是 `Stalker.exclude(module)` 排除 libc/art，只留目标模块。

### 内存扫描与 NativeFunction 调用

```javascript
// 在可读区间里搜特征串，找被抹掉名字的 so 或硬编码密钥
Process.enumerateRanges("r--").forEach(r => {
  try {
    const hit = Memory.scanSync(r.base, r.size, "41 45 53 2d 32 35 36"); // "AES-256"
    if (hit.length) console.log("hit @", hit[0].address, "in", r.base);
  } catch (e) { /* 部分区间不可扫，忽略 */ }
});

// 直接调用目标内部函数（绕过 UI 直接验算）
const fn = new NativeFunction(Module.getExportByName("libtarget.so", "encrypt"),
                              "pointer", ["pointer", "int"]);
const out = fn(Memory.allocUtf8String("hello"), 5);
```

- `Memory.scanSync` 对 `---p` 区间会抛错，必须 try/catch（已验证）。

## 攻击链与解题流程

### Step 1：确认注入通道与目标层级

**目的**：决定走 Java 层还是 native 层，避免在错误层级浪费时间。

**命令**：

```bash
frida-ps -Uai | grep -i target
frida -U -f com.example.app --pause -e "console.log(Process.arch, Process.pointerSize)"
```

**前提**：设备已 root 且 `frida-server` 与客户端版本主号一致；或已重打包注入 gadget。

**失败分支**：`Failed to spawn: unable to find process` → 包名写错或 App 有 `android:process` 分身，改用 `frida-ps -Uai` 的完整名；`permission denied` → SELinux 限制，`setenforce 0` 或换 gadget 方案。

### Step 2：处理反调试与反注入

**目的**：让进程活到关键函数被调用。

**命令**：

```javascript
// 关掉 ptrace 自检
const ptrace = Module.getExportByName(null, "ptrace");
Interceptor.replace(ptrace, new NativeCallback(() => 0, "long", ["int", "int", "pointer", "pointer"]));

// 伪造 /proc/self/status 里的 TracerPid
const fopen = Module.getExportByName(null, "fopen");
Interceptor.attach(fopen, {
  onEnter(args) { this.p = args[0].readCString(); },
  onLeave(ret) {
    if (this.p && this.p.includes("status")) console.log("status 被读取，ret=", ret);
  }
});
```

**前提**：已能在 `Application.onCreate` 之前执行脚本（spawn 或 gadget）。

**失败分支**：替换 `ptrace` 后仍退出 → 反调试在 `fork` 出的子进程里做，需 hook `fork`/`clone` 并递归处理；或校验在 `init_array` 中执行，需提前到 gadget 的 `load` 阶段。

### Step 3：Java 层定位到加解密调用点

**目的**：找到"明文 → 密文"的边界函数。

**命令**：

```javascript
Java.perform(() => {
  ["javax.crypto.Cipher", "java.security.MessageDigest", "android.util.Base64"]
    .forEach(n => { try { Java.use(n); } catch (e) { console.log("skip", n); } });
  const Cipher = Java.use("javax.crypto.Cipher");
  Cipher.doFinal.overload("[B").implementation = function (d) {
    console.log("doFinal in:", bytesToHex(d));
    return this.doFinal(d);
  };
});
```

**前提**：Java bridge 可用；App 未做类加载器隔离。

**失败分支**：Hook 不触发 → 逻辑在 native 层（JNI 直接调 OpenSSL），转 Step 4；`ClassNotFoundException` → 类被壳动态加载，改用 `Java.enumerateLoadedClasses` 在触发后枚举。

### Step 4：native 层下钩并提取算法参数

**目的**：拿到密钥、IV、轮数、S 盒等硬编码常量。

**命令**：

```javascript
const base = Module.getBaseAddress("libtarget.so");
// 已知导出名时优先用导出；被 strip 时用偏移（需先用 IDA 静态定位）
Interceptor.attach(base.add(0x1a2b0), {
  onEnter(args) {
    console.log("key:", args[1].readByteArray(16));
    console.log("iv :", args[2].readByteArray(16));
  }
});
```

**前提**：已通过静态分析拿到函数偏移，或已用 `enumerateExports` 缩小范围。

**失败分支**：偏移随版本变化 → 用特征字节 `Memory.scanSync` 动态定位函数首部；Hook 引发崩溃 → 该函数被高频调用，改用 `Interceptor.attach` 加计数上限或 `Stalker` 采样。

### Step 5：落地复现并交叉验证

**目的**：证明提取到的算法能离线复现同一结果，而不是"看起来像 AES"。

**命令**：

```bash
python3 - <<'PY'
from Crypto.Cipher import AES
key = bytes.fromhex("00112233445566778899aabbccddeeff")
ct  = bytes.fromhex("…从 Frida 日志复制…")
print(AES.new(key, AES.MODE_ECB).decrypt(ct))
PY
```

**前提**：已记录至少两组"输入-输出"对。

**失败分支**：结果对不上 → 常见原因是 padding 方式、字节序、或 Hook 到的是外层封装函数；回 Step 4 打印 `args` 全部参数再比对。

## 常见变体与绕过

### 反调试

- `ptrace(PTRACE_TRACEME)` 自锁：替换返回值即可，但要注意后续 `waitpid` 逻辑。
- `/proc/self/status` 的 `TracerPid`：hook `open`/`fopen`/`read`，或直接 `Interceptor.replace` 目标解析函数。
- 定时器轮询：`ScheduledExecutorService` 每 3–5 秒检查一次，Hook `Thread.sleep` 无效，需 hook 检测函数本体。
- 信号陷阱：`SIGTRAP`/`SIGILL` 处理器做完整性判断，先 `Interceptor.replace` `signal`/`sigaction`。

### 反模拟 / 反注入

- 扫描 `/proc/self/maps` 中 `frida`、`gum-js-loop`、`gadget`、`linjector` 字符串：改名 server 二进制、用 gadget 重打包、或 hook 读取函数返回过滤后的 buffer。
- 线程名检测（`/proc/self/task/*/comm`）：Frida 会创建 `gum-js-loop`、`gmain`、`pool-frida` 线程，可用 `pthread_setname_np` 在 `onEnter` 改回。
- 端口探测 27042/27043：改 `frida-server -l 0.0.0.0:1234` 或走 `frida-gadget` 免端口。
- 内存特征扫描（搜 `Frida`、`frida:rpc`、`_Z11gum_...`）：需 hook `strstr`/`memmem`，或用 `Stalker` 规避 inline patch。

### 反 Hook

- **CRC/页校验**：代码段做校验和，inline hook 改字节会被发现。绕过：用 `Interceptor.attach`（默认也会 patch，但可 `Interceptor.replace` 之外的手段），或改用硬件断点/`Stalker`（不改目标内存）。
- **PLT/GOT 对比**：比对 `.got` 项与符号解析结果。绕过：Hook 调用方而非被调用方。
- **函数首字节反汇编自检**（检测 `0xE9`/`0xCC`）：改用 `Stalker` 或 `HardwareBreakpoint`。
- **双进程守护**：子进程校验父进程内存，需同时 hook 两侧或直接杀守护。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 | 备注 |
| --- | --- | --- | --- |
| frida / frida-tools | 16.7.x、17.x | 注入与脚本运行时 | 客户端与 server 主版本需一致 |
| frida-gadget | 同 frida | 免 root 注入（重打包） | 需与目标 ABI 匹配 |
| objection | 1.11.x | 通用绕过与 SSL unpinning | 依赖 frida，命令式 |
| jadx | 1.5.x | Java 反编译与交叉引用 | 支持 smali 视图 |
| apktool | 2.9.x | 重打包、改 `AndroidManifest` | 与 zipalign/apksigner 配套 |
| IDA Pro / Ghidra | 9.x / 11.x | native 静态定位 | 用于算 Hook 偏移 |
| radare2 | 5.9.x | 命令行快速交叉引用 | `aaa; axt @ sym.check` |

### 模板一：通用 native 函数观测器

```javascript
// usage: frida -U -f <pkg> -l trace.js --runtime=v8
const TARGET_MODULE = "libtarget.so";
const TARGET_OFFSET = 0x1a2b0;   // 静态分析所得，可用导出名代替
const MAX_HITS = 5;

let hits = 0;
const base = Module.findBaseAddress(TARGET_MODULE);
if (!base) { console.error("module not loaded:", TARGET_MODULE); }
else {
  Interceptor.attach(base.add(TARGET_OFFSET), {
    onEnter(args) {
      if (hits++ >= MAX_HITS) return;
      console.log(`[${hits}] x0=${args[0]} x1=${args[1]} x2=${args[2]}`);
      try { console.log("  str@x0 =", args[0].readCString()); } catch (e) {}
    },
    onLeave(ret) { if (hits <= MAX_HITS) console.log("  ret =", ret); }
  });
  console.log("hooked at", base.add(TARGET_OFFSET));
}
```

### 模板二：批量 Hook 导出并落盘

```javascript
// 对所有名字含 encrypt/decrypt 的导出下钩，输出到 /data/local/tmp/frida.log
const f = new File("/data/local/tmp/frida.log", "a");
function log(s) { f.write(s + "\n"); f.flush(); }

const m = Process.getModuleByName("libtarget.so");
m.enumerateExports().filter(e => /crypt|sign|hash/i.test(e.name)).forEach(e => {
  try {
    Interceptor.attach(e.address, {
      onEnter() { log(`${e.name} called`); },
      onLeave(r) { log(`${e.name} -> ${r}`); }
    });
  } catch (err) { log(`attach fail ${e.name}: ${err}`); }
});
```

### 模板三：Java 层加解密旁路

```javascript
function hx(a) { return Array.from(new Uint8Array(a)).map(b => b.toString(16).padStart(2, "0")).join(""); }

Java.perform(() => {
  const Cipher = Java.use("javax.crypto.Cipher");
  ["[B", "[Bint", "[Bintint"].forEach(sig => { /* 仅作签名参考，实际按需 overload */ });
  Cipher.doFinal.overload("[B").implementation = function (d) {
    const r = this.doFinal(d);
    console.log("Cipher.doFinal in =", hx(d), "out =", hx(r));
    return r;
  };
});
```

## 易错点与验证

| 易错点 | 表现 | 验证方法 |
| --- | --- | --- |
| 客户端与 server 版本不一致 | `Failed to connect` 或脚本语法报错 | `frida --version` 与设备上 `frida-server --version` 对比主号 |
| 只 Hook Java 层就下结论 | 日志空，误判"无加密" | 同时开 `jnitrace` 或 hook `libc` 的 `memcmp`，看 native 是否有调用 |
| `args[0]` 当字符串直接用 | 读到乱码或崩溃 | 先 `toInt32()` 校验长度，再 `readCString`/`readUtf8String(len)` |
| 忘记录入参只记录出参 | 无法离线复现 | 每个 Hook 点同时打印 `in`/`out` 与长度 |
| 对被高频调用的函数无限打印 | 进程卡死、日志爆盘 | 加 `MAX_HITS` 计数或 `console.log` 前判断样本差异 |
| 在 spawn 后立刻 `Java.perform` | `Java bridge not found` | 用 `Java.perform` 的延迟重试，或等 `android_dlopen_ext` 的回调 |
| 认为 Hook 成功＝算法已还原 | 换一组输入就复现失败 | 至少两组输入-输出交叉验证，且离线脚本与设备输出逐字节一致 |

## 进阶方向

- **CModule**：把 C 代码在目标进程内 JIT 编译，适合高频 Hook 的性能瓶颈场景（比 JS 回调快一个量级）。
- **Stalker + 覆盖率**：以 `block` 事件生成执行路径热图，配合 IDA 的 `basic block` 地址做算法定位。
- **frida-gadget 持久化**：`libgadget.so` + `libgadget.config.so` 重打包，天然绕过端口与进程名检测。
- **iOS 侧**：`frida-ps -Ua` + Objective-C `ObjC.classes` / `ObjC.implement`，与 Android 的 Java bridge 思路同构。
- **脱壳联动**：Frida 只做"找到 `Application` 真实 `ClassLoader` 并把 `DexFile` dump 出来"，静态还原交给 jadx/Ghidra。
- **反反调试工程化**：把常用绕过（ptrace、TracerPid、maps 扫描、线程名）封装成 `bypass.js`，按目标开关。

## 参考来源

- https://frida.re/docs/home/
- https://frida.re/docs/javascript-api/
- https://frida.re/docs/android/
- https://github.com/frida/frida
- https://github.com/frida/frida-gum
- https://github.com/sensepost/objection
- https://github.com/skylot/jadx
- https://github.com/iBotPeaches/Apktool
- https://developer.android.com/ndk/reference

以上链接均访问于 2026-12-05。
