---
title: "CTF Mobile - iOS Frida 动态分析"
categories: ["mobile"]
topics:
  - "frida-server 与 Frida Gadget 两条植入路线"
  - "ObjC/Swift runtime 枚举与符号定位"
  - "Interceptor/Stalker hook 与内存 dump"
  - "反调试、反注入检测与绕过"
  - "脚本工程化与稳定性"
signals:
  - "otool -L 输出含 FridaGadget.dylib 或 /usr/lib/frida/frida-agent.dylib"
  - "二进制字符串含 frida、gum-js-loop、gmain、linjector"
  - "越狱设备 ps -A 可见 frida-server，或 27042 端口开放"
  - "App 启动即退出，syslog 现出 ptrace、deny attach、sysctl 字样"
  - "Info.plist 或 entitlements 含 get-task-allow、platform-application"
  - "LC_LOAD_DYLIB 指向 /Library/MobileSubstrate 或 @executable_path/Frameworks"
  - "hook 生效后仍报 integrity check failed 或签名校验失败"
load_when: "目标为 iOS 应用且需要运行时枚举、hook、内存 dump，或注入后无效果需要排查失败原因时加载本文"
---

# CTF Mobile - iOS Frida 动态分析

> **适用版本**：iOS 12–18；Frida 16.x–17.x（17 起 bridge 拆包、部分 Module API 改名）；越狱（palera1n/checkra1n/Dopamine）与非越狱 Gadget 两条路线
> **最后更新**：2026-12-13
> **覆盖**：植入路线选择、ObjC/Swift 枚举、Interceptor 与 Stalker、内存扫描 dump、反调试对抗、脚本工程化
> **参考**：Frida 官方文档、Frida JavaScript API、frida-objc-bridge、objection、Apple Platform Security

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

先回答一个问题：**能不能拿到 root/调试权**。iOS 上没有「随便 attach」这回事，attaching 需要 `task_for_pid` 权限，这由内核的 `task_for_pid-allow` entitlement 或越狱环境下的补丁决定。所以 triage 的第一分支永远是「设备是否越狱、进程是否可调试」，其次才是 hook 点在哪。

看到下列特征时的判读：

1. `otool -L Payload/App.app/App` 出现 `@executable_path/Frameworks/FridaGadget.dylib` → 静态注入已完成，用 `frida -U Gadget` 或 `frida -U -n Gadget` 连接，而不是 `-f bundleid`。
2. 二进制字符串里有 `gum-js-loop`、`gmain`、`pool-spawner`、`frida-agent` → 运行期加载 agent，这组线程名是最常见的反注入检测点。
3. `ps -A | grep -i frida` 在越狱机上有输出 → frida-server 已就绪；默认监听 27042，被占用时用 `-l` 改端口并同步改 `--port`。
4. 设备 22 端口可连且 `ssh root@<ip>` 能进 → 有 OpenSSH，可以直接 scp 脚本、起 server、看 `/var/log/syslog`。
5. 启动即闪退且 `idevicesyslog` 里出现 `ptrace` → `PT_DENY_ATTACH` 反调试，必须 spawn 模式在 `main` 之前 hook，attach 已经晚了。
6. `otool -l App | grep -A4 LC_ENCRYPTION_INFO` 中 `cryptid 1` → 未砸壳，Frida 依然能 hook，但静态反编译拿到的是加密页，需要先解密。
7. 二进制含 `__RESTRICT` 段且 `__restrict` 非空 → 反注入，`DYLD_INSERT_LIBRARIES` 被忽略，Gadget 路线需要 patch 该段为全 0 或改用 frida-server。
8. `class-dump` 输出类数极少但业务明显复杂 → Swift-only 或经过符号剥离，`ObjC.classes` 只能看到桥接类，改走 `Module.enumerateSymbols` + demangle。
9. `frida-ps -U` 看不到目标 → 目标逻辑在 App Extension（如 `com.x.y.ShareExtension`）里，bundle id 带后缀，需要单独 attach。
10. hook 返回成功但业务仍失败 → 存在第二份实现（Swift 与 ObjC 各一份）、服务端校验，或目标跑在 `fork` 出的子进程里。

看到 X 之后的第一步动作：

- 没有 frida-server → ssh 进去 `nohup /usr/sbin/frida-server -l 0.0.0.0 &`；rootless 越狱路径是 `/var/jb/usr/sbin/frida-server`。
- 有反调试 → 改 `frida -U -f <bid> --no-pause`，脚本里第一行就 `Interceptor.attach(Module.findExportByName(null,'ptrace'), ...)`。
- hook 无效 → 先确认目标是 ObjC 方法、Swift 方法还是 C 函数，三者定位方式完全不同。
- 有 `__RESTRICT` → 用 `insert_dylib --inplace` 后手工把 `__restrict` 段清零，或直接放弃 Gadget 走越狱。
- 有越狱检测 → 先用字符串交叉引用定位检测函数，再决定 hook 返回值还是 patch 指令。
- 数据被加密 → 找 `CCCrypt`、`SecKeyCreateDecryptedData` 的调用点，在 `onLeave` 读输出缓冲区。

按序执行的补测清单（命中即止）：

1. `frida-ps -Uai` 列出全部 App 与 bundle id，确认进程名。
2. `ideviceinfo | grep -E "ProductVersion|ProductType"` 确认 iOS 版本与机型，判断越狱方案。
3. `otool -l` 查 `LC_ENCRYPTION_INFO_64`，确认 `cryptid`。
4. `strings -a App | grep -iE "frida|cydia|substrate|jailbreak"`，先摸清检测关键词。
5. `frida -U -f <bid> -e "ObjC.classes"` 直接试连一次，失败信息本身就是结论。
6. `idevicesyslog -p App` 观察启动 10 秒，反调试与崩溃原因通常就在这几行里。

## 核心知识点

### 1. 两条植入路线与进程模型

- **frida-server 路线**：要求 root + 越狱，二进制放在 `/usr/sbin/frida-server`（rootless 为 `/var/jb/usr/sbin/`），默认监听 `127.0.0.1:27042`，通过 usbmuxd 转发，无需改 App。
- **Gadget 路线**：把 `FridaGadget.dylib` 放进 `Frameworks/`，用 `insert_dylib` 加一条 `LC_LOAD_DYLIB`，重签整个 bundle；iOS 14 起对嵌套二进制签名校验更严，`Frameworks` 内每个文件都要签。
- **spawn 与 attach 的差别**：spawn 由 frida 用 `posix_spawn` 拉起进程并在 `main` 前暂停，能接管最早期的反调试；attach 只能注入已运行进程，此时 `ptrace(PT_DENY_ATTACH)` 已经执行完。
- **注入原理**：frida-agent 以 dylib 形式 `dlopen` 进目标，`frida-server` 负责 `task_for_pid`、分配远程内存、写 thread 并 `thread_resume`。
- **端口**：frida-server 与 Gadget 默认都用 27042；Gadget 未配置 `interaction` 时会尝试连本机 27042，连不上才降级为等待。
- **Gadget 配置**：同目录 `FridaGadget.config` 可指定 `interaction.type = "script"` 与 `path`，实现「启动即执行、不需要 host」。
- **签名**：`codesign -f -s - --entitlements ent.plist App.app`，entitlements 至少要保留原有的 `application-identifier` 与 `get-task-allow`（调试场景）。
- **`__RESTRICT` 段**：dyld 看到非空 `__restrict` 就跳过 `DYLD_INSERT_LIBRARIES`，但不会阻止已链接的 `LC_LOAD_DYLIB`。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 已越狱 + sshd | `ssh root@ip` 通 | 起 frida-server，最省事 |
| 无越狱 | 设备未越狱、iOS ≥ 15 | Gadget 重签或找可调试设备 |
| 有 `__RESTRICT` | `otool -l` 见非空 `__restrict` | 清段或改走 server |
| 未砸壳 | `cryptid 1` | 先 dump 解密再静态分析 |
| 只有 ipa | 无设备 | 静态分析 + 模拟器/Corellium |

```bash
# 越狱设备：部署并启动 frida-server（版本必须与 host 的 frida 一致）
scp frida-server-17.x.x-iphoneos-arm64 root@192.168.1.20:/usr/sbin/frida-server
ssh root@192.168.1.20 'chmod 755 /usr/sbin/frida-server; nohup /usr/sbin/frida-server -l 0.0.0.0 &'
# host 侧确认
frida-ps -H 192.168.1.20:27042 -ai
```

```python
# spawn 模式：在 main 之前挂 ptrace，直接废掉 PT_DENY_ATTACH
import frida, sys

JS = """
if (ObjC.available) {
  var ptrace = Module.findExportByName(null, "ptrace");
  if (ptrace) {
    Interceptor.replace(ptrace, new NativeCallback(function (req, pid, addr, data) {
      if (req === 31) { send("[*] PT_DENY_ATTACH blocked"); return 0; }
      return 0;
    }, "int", ["int", "int", "pointer", "int"]));
  }
  send("[*] attached, classes=" + Object.keys(ObjC.classes).length);
}
"""
dev = frida.get_usb_device(timeout=5)
pid = dev.spawn(["com.example.ctf"])
session = dev.attach(pid)
script = session.create_script(JS)
script.on("message", lambda m, d: print(m))
script.load()
dev.resume(pid)
sys.stdin.read()
```

### 2. ObjC/Swift runtime 枚举

- `ObjC.classes` 是「已注册类」的字典，key 为类名；`ObjC.classes.NSString.$ownMethods` 只列本类实现，`$methods` 含继承。
- 方法名字符串形如 `- [ViewController loginWithUser:pass:]`，`$ownMethods` 返回 `["- viewDidLoad", "- loginWithUser:pass:"]`，冒号数量即参数个数。
- `ObjC.classes.X.$ownMethods` 只有方法名，没有类型编码；要拿签名用 `X['- foo:'].type`，典型编码 `v24@0:8@16`（返回 void，24 字节参数，self 在 0，_cmd 在 8，第一个参数在 16）。
- `ObjC.protocols` 列协议，`ObjC.classes.X.$protocols` 查某类实现的协议，常用于找 delegate 回调点。
- `ObjC.choose(ObjC.classes.UIViewController, {onMatch: ..., onComplete: ...})` 按堆扫描实例，会阻塞目标线程，必须配 `ObjC.schedule(ObjC.mainQueue, ...)`。
- Swift 类不注册到 ObjC runtime（除非 `@objc`/继承 NSObject），`ObjC.classes` 里查不到属正常现象。
- Swift 符号是 mangled name，形如 `$s6Target11LoginScreenV05loginB0yyF`，先 `swift-demangle` 还原，再 `Module.enumerateSymbols` 按地址 hook。
- Swift 方法调用多走 vtable（`class metadata` + offset），直接 `Interceptor.attach` 到符号地址仍可行，但要在模块已加载后执行。
- `ObjC.implementations` 可枚举某 selector 的所有实现，用于找「同一 selector 多份实现」导致的 hook 失效。
- 实例方法 hook 时 `args[0]` 是 `self`（`ObjC.Object`），`args[1]` 是 `_cmd`，业务参数从 `args[2]` 开始。
- `ObjC.Object` 的 `$className`、`$super`、`$ivar`、`$ivars` 可以直接读成员变量，比走 KVC 稳。
- 崩溃栈里出现 `objc_msgSend` 且参数被改坏，多半是 hook 时 `retval.replace` 类型不匹配（对象指针应传 `ptr` 而非 JS 字符串）。

### 3. Interceptor 与 Stalker

- `Interceptor.attach(target, callbacks)` 只观察，不改控制流；`onEnter(args)` 与 `onLeave(retval)` 之间共享 `this` 上下文。
- `Interceptor.replace(target, NativeCallback)` 直接换实现，必须自己把原逻辑接回去，否则后续调用全空。
- `Module.findExportByName(null, "CCCrypt")` 在 Frida 17 被 `Module.getGlobalExportByName("CCCrypt")` 取代，老脚本会直接抛 `TypeError`。
- `ObjC.classes.X["- foo:"].implementation` 得到函数指针，可直接 attach；这是最稳的 ObjC hook 入口。
- 对 `objc_msgSend` 做全局 hook 能抓所有消息，但 ARM64 下 `objc_msgSend` 有多个变体（`objc_msgSendSuper`、`objc_msgSend_stret`），且性能极差，只适合短时抓取。
- `Stalker.follow(threadId, {events: {call: true, ret: false}, onCallSummary: ...})` 做指令级追踪，开销约 10–50 倍，不要在主线程长开。
- `Interceptor.revert(target)` 撤销 hook；脚本重载前必须 revert，否则同一地址叠加多层导致栈溢出。
- `Process.setExceptionHandler` 可捕获目标内的 `EXC_BAD_ACCESS`，用于 hook 到错误偏移时兜底。
- hook `-initWithFrame:` 之类的构造器是拿实例的最快方式，比 `ObjC.choose` 稳定得多。
- ARM64e 上函数指针带 PAC 签名，`Interceptor.attach` 传裸指针可能触发 `PAC authentication failure`，需要 ` ptr.strip()` 或改用 `ObjC.implementations` 拿到的地址。

### 4. 内存扫描与 dump

- `Process.enumerateRanges('r--')` 与 `'rw-'` 分权限枚举，iOS 上 `r-x` 段常被 `__TEXT` 与 `__TEXT_EXEC` 拆开。
- `Memory.scan(base, size, "48 89 e5 ?? ??")` 支持 `??` 通配；单次范围建议 ≤ 4 MB，大范围分段循环，否则目标卡死被 watchdog 杀掉。
- 扫字符串用 `Memory.scan(..., "75 73 65 72 3d")`（`user=` 的 hex）比 JS 侧过滤快一个数量级。
- `Memory.readByteArray(ptr, len)` 返回 ArrayBuffer，配 `hexdump(buf, {offset: 0, length: 128, ansi: false})` 打印。
- 解密数据的最佳 dump 点是 `CCCrypt`/`CCCryptorUpdate` 的 `onLeave`：`args[4]`（输出缓冲区）此时已填好明文。
- `Process.enumerateModules()` 拿基址，`Module.enumerateExports()` 拿导出符号；`Module.enumerateSymbols()` 在 iOS 上能列局部符号，依赖未剥离。
- Frida 17 起 `Module.load()` 与 `Process.getModuleByName()` 仍是常用入口，但 `Module.findBaseAddress` 对未加载模块返回 `null`，要先 `dlopen`。
- `Memory.patchCode(ptr, 4, code => code.writeU32(0xd503201f))` 写 NOP（ARM64 `nop` = `1f 20 03 d5`），用于临时关掉校验函数。
- dump 整个解密后的 Mach-O 用 `frida-ios-dump`（基于 `Frida` 遍历 `LC_ENCRYPTION_INFO` 并读 `__TEXT`），比手写脚本稳。
- 内存里的明文常常是 `NSString`（`__NSCFString`），`ObjC.Object` 的 `toString()` 直接可读，优先于裸扫。

### 5. 反调试、反注入与绕过

- `ptrace(PT_DENY_ATTACH=31, 0, 0, 0)` 是最常见的反调试，返回值不重要，副作用是禁止后续 attach。
- `sysctl` 检测：mib 为 `{CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1, pid}`，读 `kinfo_proc.kp_proc.p_flag`，`P_TRACED=0x800` 置位即认为被调试。
- 更狠的写法是内联 `svc #0x80` 直接发 `ptrace` 系统调用号 26，绕过对 `ptrace` 符号的 hook；对策是扫 `__TEXT` 找 `svc` 前的 `mov x0, #26`。
- 反注入检测清单：`/usr/sbin/frida-server`、`/Library/MobileSubstrate/`、`/var/jb/`、`/Applications/Cydia.app`、`fork()` 成功、沙盒外可写。
- 线程名检测：`gmain`、`gum-js-loop`、`pool-frida` 出现在 `thread_info` 里即判定；Frida 17 已改线程命名，但仍可用 `pthread_getname_np` 抓到残留。
- `_dyld_image_count()` + `_dyld_get_image_name()` 遍历已加载镜像，发现非白名单 dylib 即退出。
- 代码段校验：读 `__TEXT` 前若干字节算 hash 与内置值比对，hook 掉 `CC_MD5`/`SecDigestTransform` 无效，因为比对在 JS 之外，得 patch 比较指令（`cmp` 后 `b.eq` 改 `b`）。
- 绕过顺序建议：先 hook `ptrace`/`sysctl`，再 patch 检测函数返回 0，最后才动线程名与文件名；顺序反了会先被杀。
- Gadget 改名（把 `FridaGadget.dylib` 改成 `libcache.dylib` 并同步改 `LC_LOAD_DYLIB`）只能过文件名字符串检测，过不了内存镜像枚举。

### 6. 脚本工程化与稳定性

- iOS 没有 `Java.perform`，用 `if (ObjC.available) { ... }` 包住全部逻辑，否则在纯 Swift 进程里直接抛错。
- 目标模块可能尚未加载，hook 前 `setImmediate`/`setTimeout(fn, 0)` 轮询 `Process.findModuleByName("Target")`，最多等 3–5 秒。
- `rpc.exports = { dump: function () { ... } }` 把能力暴露给 Python，避免在 JS 里拼大段输出。
- 输出用 `send({tag: "token", value: s})`，Python 侧 `script.on("message", cb)` 分流，别用 `console.log`（Gadget 下可能没有 stdout）。
- `script.on("destroyed", ...)` 与 `session.on("detached", ...)` 必须注册，否则目标崩溃时 host 侧会静默挂住。
- Gadget 的 `interaction.type = "listen"` 适合远程连；`"script"` 适合无人值守；`"timer"` 只在调试期用。
- 长任务要 `Interceptor.flush()`，否则部分 hook 的 `onLeave` 不触发。
- 脚本超过 ~2000 行或含大数组时改用 `--runtime=qjs`，V8 在 iOS 内存受限进程里更容易 OOM。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（ObjC/Swift runtime 的方法枚举与符号语义、Mach-O 符号表）｜L2 实现/库层（Frida 16/17 的 API 行为、bridge 拆包、Interceptor/Stalker 语义）｜L3 工具/环境层（越狱方案与路径、Gadget 重签、Developer Mode、ARM64e PAC）｜L4 题型/出题层（越狱 hook、Gadget 包、反调试对抗）；iOS 没有「随便 attach」，第一分支永远是设备是否越狱、进程是否可调试。
- **L1｜ObjC 方法枚举与 type encoding**：仍然成立。`ObjC.classes.X.$ownMethods` 只列本类实现、`$methods` 含继承，方法名冒号数量即参数个数，`v24@0:8@16` 这类编码的含义未变；`args[0]` 是 self、`args[1]` 是 `_cmd`、业务参数从 `args[2]` 起，参数位写错是 hook 不触发或崩溃的第一大原因。
- **L1｜纯 Swift 方法不走 ObjC runtime**：仍然成立。未标 `@objc` 或不继承 NSObject 的 Swift 类不会出现在 `ObjC.classes` 里，符号是 `$s6Target...` 的 mangled name，要先 `swift-demangle` 再按模块基址加偏移 hook；`__swift5_types` 等段保存类型元数据，符号被 strip 后仍可从这里恢复。
- **L2｜Frida 17 的 API 改名**：窗口收窄。`Module.findExportByName` 被 `Module.getGlobalExportByName` 取代，老脚本直接抛 `TypeError`；17（2025-05）还把 bridge 拆成独立包，只装核心包时 `ObjC.classes` 的可用性要按安装清单核对，别把「装少了」当成「目标不支持」。
- **L2｜`Interceptor` 与 `Stalker` 语义**：仍然成立。attach 只观察、replace 换实现且要自己接回原逻辑、`Interceptor.revert` 撤销后再叠加会栈溢出，这套语义到 Frida 17 未变；`Stalker.follow` 仍有 10–50 倍开销，主线程长开会被 watchdog 杀掉，只适合短时抓调用链。
- **L2｜`Memory.scan` 的分段策略**：仍然成立。单次范围建议 ≤4 MB，大范围要分段循环，否则同步扫描阻塞主线程、目标被系统杀掉；扫字符串用 hex pattern 比在 JS 侧过滤快一个数量级，这条在 iOS 17/18 的内存布局下依旧成立。
- **L3｜越狱窗口与 rootless 路径**：窗口收窄。iOS 15–16.6.1 走 Dopamine，checkm8 机型可到 iOS 17/18 的 palera1n，rootless 越狱的文件在 `/var/jb` 下、frida-server 路径也要跟着改；A12 及以后在 iOS 17+ 无公开越狱，只能走 Gadget，支持矩阵以工具发布说明为准。
- **L3｜Gadget 重签与 iOS 14+ 校验**：条件可用。`Frameworks/` 内每个文件都要单独签、且与主程序同 Team，漏一个就报 `code signature invalid`；iOS 16+ 还要开 Developer Mode 才能 attach，无人值守场景下 `interaction: script` 比 `listen` 稳，端口冲突时改 `FridaGadget.config`。
- **L3｜反调试的三层写法**：仍然成立。`ptrace(PT_DENY_ATTACH=31)`、`sysctl` 读 `P_TRACED=0x800`、以及内联 `svc #0x80` 直接发 26 号系统调用，后两者能绕开对 `ptrace` 符号的 hook；对策顺序是先 hook `ptrace`/`sysctl`，再 patch 检测函数返回 0，最后才动线程名与文件名。
- **L3｜ARM64e 与 PAC**：仍然成立。函数指针带 PAC 签名，`Interceptor.attach` 传裸指针可能触发 `PAC authentication failure`，要先 strip 再 attach；新机型上这条比反调试更常导致「脚本加载成功但 hook 完全不触发」。
- **L4｜载体从越狱机转向 Gadget**：条件可用。真机 Frida 题的载体从「越狱机 + frida-server」转向「Gadget 重签包 + 静态定位 + 定向 hook」，因为越狱窗口收窄；纯反调试对抗题仍常见，但更多是「给脚本问为什么秒退」的排错形态，而不是从零写绕过。
- **验证**：`frida --version` 与设备上 `frida-server --version` 必须一致，`frida-ps -Uai` 能看到目标 bundle id，`frida -U -f <bid> --no-pause -l hook.js` 后脚本 `send` 里至少出现一次业务参数，且改返回值后目标行为随之改变（登录由失败变成功），才算 hook 真正生效而非只命中副本。

## 攻击链与解题流程

以下五步有严格依赖：没确认设备能力就注入，注入方式选错就白忙；没定位到符号就 hook，等于盲猜。

### Step 1

**目的**：确认设备能力与目标载体（越狱与否、是否砸壳、二进制是否带检测字符串），决定后面走 server 还是 Gadget。
**命令**：`frida-ps -Uai; ideviceinfo | grep -E "ProductVersion|ModelNumber"; otool -l Payload/App.app/App | grep -A4 LC_ENCRYPTION_INFO`
**失败分支**：`frida-ps` 报 `unable to connect` → 改用 `ssh` 确认 22 端口与 `frida-server` 进程；`otool` 不可用 → 用 `jtool2 -l` 或 `MachOView` 看 load commands。

### Step 2

**目的**：建立可控的注入通道，并保证注入发生在反调试之前。
**命令**：`frida -U -f com.example.ctf --no-pause -l bypass.js`（越狱）；无越狱则 `insert_dylib --inplace --weak @executable_path/Frameworks/FridaGadget.dylib App` 后 `codesign -f -s - App.app` 重装。
**失败分支**：spawn 后立即退出 → 说明反调试在 `+load`/`__attribute__((constructor))` 里，改用 `frida-gadget` 的 `interaction: script` 在模块加载瞬间执行；`__RESTRICT` 拦截 → 清空该段再签。

### Step 3

**目的**：静态定位关键类与方法，把 hook 点从「猜」变成「有地址」。
**命令**：`class-dump -H App -o headers/`；`nm -nm App | grep -i login`；`strings -a App | grep -iE "token|encrypt|verify"`；Swift 目标用 `swift-demangle < symbols.txt`。
**失败分支**：`class-dump` 输出为空 → 确认是 Swift/ stripped，改用 `ObjC.classes` 运行时枚举 + `Module.enumerateSymbols`；符号全被剥离 → 用 Ghidra/IDA 找字符串交叉引用，记偏移后 `base + offset` hook。

### Step 4

**目的**：在运行时拿到参数、返回值与解密后的明文，完成题目要求的数据提取。
**命令**：`frida-trace -U -f com.example.ctf -m "-[LoginVC loginWithUser:*]" -m "CCCrypt"`，确认命中后写正式脚本 `Interceptor.attach(mod.base.add(0x1a2b4), {...})`。
**失败分支**：trace 无输出 → 方法名猜错，用 `ObjC.classes.X.$ownMethods` 全量打印再筛；hook 到但参数是 `nil` → 可能命中的是 Swift thunk，往上追一层调用者。

### Step 5

**目的**：绕过完整性校验与服务端之外的本地校验，复现出稳定可重复的提取流程。
**命令**：`frida -U -f com.example.ctf -l final.js --eternalize`，脚本内 patch 校验函数返回 1，并把结果 `send` 到 host 落盘 `token.txt`。
**失败分支**：patch 后崩溃 → 大概率改错了指令宽度（ARM64 固定 4 字节），用 `Memory.patchCode` 而非 `writeByteArray`；校验仍在 → 检查是否有 `fork` 子进程或 XPC 服务单独校验。

## 常见变体与绕过

- **纯 Gadget 无越狱**：把 agent 静态链进 `Frameworks`，靠 `LC_LOAD_DYLIB` 加载；判据是 `otool -L` 多出一条 `@executable_path/Frameworks/*.dylib` 且 App 启动后 27042 可连。
- **App Extension 内逻辑**：主 App 只做壳，业务在 `PlugIns/*.appex`；判据是 `frida-ps -Uai` 里出现带后缀的 bundle id，主进程 hook 全无输出。
- **Swift-only 目标**：`ObjC.classes` 数量极少；判据是 `class-dump` 只出 `_TtC*` 少量类，必须走 mangled symbol。
- **`__RESTRICT` 反注入**：dyld 跳过环境变量注入；判据是 `DYLD_INSERT_LIBRARIES` 设了但 `_dyld_image_count` 不变。
- **内联 `svc` 反调试**：不调用 `ptrace` 符号；判据是 hook `ptrace` 后仍然无法 attach，`__TEXT` 中能搜到 `mov x0,#0x1a; svc #0x80`。
- **代码段 hash 自校验**：启动时比对 `__TEXT` 前 N 字节；判据是 patch 任意指令后必崩，且崩溃点在校验函数返回处。
- **多进程守护**：主进程 `fork` 出子进程做校验；判据是 `ps` 里出现同名进程、hook 主进程无效。
- **越狱隐藏（rootless）**：文件在 `/var/jb` 下，检测代码只查 `/Applications`；判据是 `ls /var/jb/usr/sbin/frida-server` 存在但常规路径为空。
- **ARM64e PAC**：hook 函数指针触发认证失败；判据是崩溃栈含 `PAC` 或 `br` 到非法地址，需去签名后再 attach。

## 工具与脚本模板

- `frida-ps -Uai`：列 USB 设备上的 App 与 bundle id，`-a` 含系统进程。
- `frida -U -f <bid> --no-pause -l x.js`：spawn 注入，`--no-pause` 让目标继续跑。
- `frida-trace -U -f <bid> -m "-[Cls sel:]"`：按 ObjC 方法名自动生成 handler，适合快速确认符号。
- `objection -g <bid> explore`：交互式，`ios hooking list classes`、`ios nsurlcredentialstorage dump` 等命令开箱即用。
- `class-dump -H App -o out/`：导 ObjC 头文件；Swift 目标无效。
- `jtool2 -l App`：不依赖 Xcode 的 Mach-O load command 查看器，能直接看 `LC_ENCRYPTION_INFO`。
- `insert_dylib --inplace --weak @executable_path/Frameworks/x.dylib App`：给二进制加 load command。
- `codesign -d --entitlements :- App.app`：导出 entitlements，确认 `get-task-allow`。
- `ldid -S ent.plist App`：无 Apple 证书时的伪签名，仅越狱环境可用。
- `idevicesyslog -p App`：实时 syslog，反调试与崩溃原因第一现场。
- `frida-ios-dump -u <bid> -o out.ipa`：砸壳并打包，依赖目标可 attach。
- `swift-demangle < symbols.txt`：把 `$s...` 还原成可读签名。

```python
#最小可用：hook 一个 ObjC 方法，打印参数与返回值；依赖 frida-python
import frida, sys

JS = r"""
if (ObjC.available) {
  var Cls = ObjC.classes.ViewController;
  if (Cls && Cls["- loginWithUser:pass:"]) {
    Interceptor.attach(Cls["- loginWithUser:pass:"].implementation, {
      onEnter: function (args) {
        this.u = new ObjC.Object(args[2]).toString();
        this.p = new ObjC.Object(args[3]).toString();
        send({tag: "in", user: this.u, pass: this.p});
      },
      onLeave: function (retval) {
        send({tag: "out", ret: retval.toInt32()});
      }
    });
    send({tag: "ok", msg: "hooked"});
  } else { send({tag: "err", msg: "method not found"}); }
}
"""
def on_msg(m, d):
    if m["type"] == "send":
        print("[frida]", m["payload"])
    else:
        print("[error]", m)

s = frida.get_usb_device(timeout=5).attach("com.example.ctf")
sc = s.create_script(JS)
sc.on("message", on_msg)
sc.load()
sys.stdin.read()
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `frida-ps` 能列进程但 attach 报 `permission denied` | 目标带 `ptrace(PT_DENY_ATTACH)` 或未越狱 | 改 spawn 模式，或确认设备越狱并 root |
| 脚本加载成功但 hook 从不触发 | 目标是 Swift 方法或符号地址取错 | 用 `ObjC.classes.X.$ownMethods` 核对，Swift 走 mangled symbol |
| `Module.findExportByName` 返回 null | Frida 17 API 改名或模块未加载 | 换 `Module.getGlobalExportByName`，先 `Process.findModuleByName` 轮询 |
| 注入后 App 秒退 | 完整性校验或反注入命中 | 先清 `__RESTRICT`，再 patch 校验函数 |
| `retval.replace` 后崩溃 | 返回值类型不匹配（对象 vs 整数） | 对象用 `ptr(...)`，整数用 `int32/uint64` |
| 大范围 `Memory.scan` 卡死 | 同步扫描阻塞主线程，watchdog 杀进程 | 分段 ≤4 MB，或挪到 `ObjC.schedule` 的队列 |
| Gadget 版连不上 | 27042 被 server 占用或配置缺失 | 查 `FridaGadget.config`，改端口并 `frida -U -n Gadget` |
| 重签后安装失败 | 嵌套 dylib 未逐个签名 | 对 `Frameworks/*` 全部 `codesign -f -s -` |

验证判据（达到才算通过）：

- 验证：`frida-ps -Uai` 中出现目标 bundle id，且 `frida -U -f` 后进程未退出，才算注入通道打通。
- 验证：脚本 `send` 里出现至少一次业务参数（用户名/密文），才算 hook 点选对。
- 验证：修改返回值后目标行为随之改变（如登录由失败变成功），才算 hook 真正生效而非只命中副本。
- 验证：patch 后连续启动 3 次不崩溃，才算绕过稳定。
- 验证：落盘的 dump 能被 `file` 识别为 Mach-O 且 `codesign -dv` 不报截断，才算 dump 完整。

## 进阶方向

- 用 `Stalker` 记录 `CCCrypt` 前后的调用链，回答「明文从哪来」，而不是只 dump 结果。
- 对 ARM64e 目标研究 PAC 下的 hook：`ptrauth_strip`、`Interceptor` 的签名处理差异，做可复现的最小样例。
- 自建 rootless 越狱环境（iOS 15–16 + palera1n rootless），对比 `/var/jb` 下的检测绕过差异。
- 研究 Frida 17 的 bridge 拆包机制，验证只装 `frida-objc-bridge` 时 `ObjC.classes` 的可用性边界。
- 用 `frida-compile` + TypeScript 写可维护脚本，量化 `Interceptor` 数量与目标帧率的关系。
- 把 hook 结果接入 `idevicesyslog` 时间线，验证「检测发生在哪个启动阶段」这一假设。

## 参考来源

- Frida 官方文档：https://frida.re/docs/home/ （访问于 2026-12-13）
- Frida JavaScript API：https://frida.re/docs/javascript-api/ （访问于 2026-12-13）
- Frida iOS 专页：https://frida.re/docs/ios/ （访问于 2026-12-13）
- frida-objc-bridge 仓库：https://github.com/frida/frida-objc-bridge （访问于 2026-12-13）
- objection 仓库：https://github.com/sensepost/objection （访问于 2026-12-13）
- frida-ios-dump：https://github.com/AloneMonkey/frida-ios-dump （访问于 2026-12-13）
- Apple Platform Security：https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- apple-oss-distributions/xnu：https://github.com/apple-oss-distributions/xnu （访问于 2026-12-13）
