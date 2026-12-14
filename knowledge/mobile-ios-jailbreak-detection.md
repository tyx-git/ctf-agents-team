---
title: "CTF Mobile - iOS 越狱检测与绕过"
categories: ["mobile"]
topics:
  - "文件路径、URL scheme、sandbox、fork、dyld 五类检测点"
  - "stat/access/fopen 与 NSFileManager 的调用定位"
  - "Frida 分层 hook 与二进制 patch 的取舍"
  - "字符串加密、内联 syscall 等反分析对抗"
  - "无越狱设备上的替代验证与误报控制"
signals:
  - "启动即退出或弹「设备已越狱」提示后自杀"
  - "二进制含 /Applications/Cydia.app 或 MobileSubstrate.dylib 字符串"
  - "出现 cydia:// 等 scheme 的 canOpenURL 探测代码"
  - "代码写 /private/jailbreak.txt 后立即 unlink"
  - "出现 fork 或 posix_spawn 调用且返回值参与判断"
  - "出现 _dyld_image_count 与 Substrate/cycript 字符串比对"
  - "检测逻辑在混淆后集中在单个 isJailbroken 函数"
load_when: "目标出现上述信号、需要判断检测类型并选择 hook 或 patch 时加载本文"
---

# CTF Mobile - iOS 越狱检测与绕过

> **适用版本**：iOS 9–18（`__RESTRICT` 段与 dyld 注入限制随版本收紧；越狱工具覆盖 iOS 12–16，checkra1n 至 A11）
> **最后更新**：2026-12-13
> **覆盖**：五类检测点、静态定位、Frida 分层 hook、ARM64 条件分支 patch、反检测对抗、无越狱验证
> **参考**：OWASP MASTG、Frida 文档、Apple Platform Security、objc4/dyld 开源实现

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

越狱检测题的难点是「检测点分散且可叠加」，先判断是哪一类，再决定 hook 还是 patch：

- **看到启动后 1 秒内自杀或弹窗退出**：说明检测在 `main` 早期或 `+load`/`constructor` 阶段跑，优先 hook `exit` 定位调用栈。
- **看到 `/Applications/Cydia.app`、`/Library/MobileSubstrate/MobileSubstrate.dylib`、`/var/lib/dpkg/status`**：文件型检测，hook `stat`/`access`/`NSFileManager` 覆盖。
- **看到 `cydia://`、`sileo://`、`zebra://` 的 `canOpenURL`**：scheme 型检测，hook `canOpenURL:` 返回 false 即可，但要同时处理 `openURL`。
- **看到向 `/private/jailbreak.txt` 写入再删除**：sandbox 型检测，hook `write`/`open` 或直接 patch 该分支。
- **看到 `fork()` 或 `posix_spawn` 返回值参与判断**：进程型检测，hook 返回 -1 并置 `errno`。
- **看到 `_dyld_image_count` 循环 + `Substrate`/`cycript`/`FridaGadget` 字符串**：镜像型检测，hook `_dyld_get_image_name` 过滤关键字。
- **看到 `sysctl` + `CTL_KERN/KERN_PROC` 查 `P_TRACED`**：反调试而非越狱检测，需要同时防 `ptrace`。
- **看到检测字符串被拆成多段拼接或异或解码**：说明有反静态分析，`strings` 会漏，改用内存搜索或在 `objc_msgSend` 层观察。
- **看到 `isJailbroken` 之类函数被多次调用且结果缓存**：说明是统一判定，patch 一个函数即可全局绕过，别逐个 hook。
- **看到检测逻辑只在真机生效、模拟器正常**：说明检测项包含只有真机才有的路径/传感器，模拟器路线不可用于验证。

命中后的决策路径：

- 检测在启动早期且 App 崩溃 → 先 hook `exit`/`abort` 抓调用栈，再决定改哪层。
- 单一 `isJailbroken` 函数 → 直接内存 patch 返回 false，成本最低。
- 多点分散检测 → 用一套 Frida 脚本同时 hook 文件、scheme、fork、dyld 四类。
- 字符串加密严重 → 放弃静态找字符串，改在 `stat`/`open` 参数上打印路径。
- 有反 Frida 检测（线程名/端口/库名）→ 先隐藏 Frida（改名 gadget、改端口），再谈绕过。
- 无越狱设备 → 用重签 + 注入 dylib 模拟「检测点全部返回 false」，验证逻辑等价性。

按序执行的补测清单（命中即止）：

1. `strings -a <binary> | grep -Ei 'cydia|substrate|jailbreak|/bin/bash|dpkg'` 找明文检测项。
2. `class-dump` 找 `isJailbroken`/`checkJailbreak` 之类方法，`otool -tV` 看其实现。
3. 启动 App 并 `frida-trace -U -f <bundle> -m '-*[NSFileManager*]'` 观察文件探测。
4. `frida -U -f <bundle> -l hook_exit.js` 抓首次 `exit` 的调用栈。
5. 对照实验：同一包在越狱机与未越狱机上的表现差异，确认触发条件。
6. 若已能进主界面，检查是否有二次检测（切后台、支付、登录时再触发）。

## 核心知识点

### 文件与路径型检测

| 路径 | 归属 | 说明 |
| --- | --- | --- |
| `/Applications/Cydia.app` | Cydia | 最经典判据，几乎必检 |
| `/Library/MobileSubstrate/MobileSubstrate.dylib` | Substrate | 注入框架核心库 |
| `/usr/sbin/sshd` | OpenSSH | 越狱机常驻服务 |
| `/bin/bash` | 越狱 | 原厂系统无 bash |
| `/etc/apt`、`/var/lib/dpkg/status` | 包管理 | 越狱环境特征 |
| `/usr/libexec/cydia/` | Cydia | 辅助进程目录 |
| `/usr/bin/cycript` | Cycript | 运行时注入工具 |
| `/var/lib/cydia` | Cydia | 数据库目录 |

- 检测实现通常分三层：`FileManager.default.fileExists(atPath:)`、`NSURL.checkResourceIsReachable`、POSIX `stat`/`access`/`fopen`。
- `fileExists` 最终会落到 `stat`（或 `fstatat`），因此 hook C 层 `stat` 能覆盖大部分 Swift/ObjC 封装。
- `access(path, F_OK)` 是轻量探测，很多加固壳用它替代 `stat` 以减小体积；漏 hook `access` 会出现「明明改了还报越狱」。
- `opendir`/`readdir` 用于遍历 `/Applications` 判断是否有多余 App，属于目录型检测，需 hook `opendir` 返回 NULL 或过滤条目。
- 检测常带 `#if TARGET_IPHONE_SIMULATOR` 分支，模拟器下直接返回 false，导致「模拟器正常、真机崩溃」的错觉。
- 部分样本会检查文件**属性**（创建时间早于系统安装时间、属主不是 mobile），只改路径存在性不够。
- 越狱环境里 `/private/var` 与 `/var` 是同一 inode，检测可能同时试两个路径，hook 要覆盖两种写法。

### URL scheme 型检测

- 典型实现：`UIApplication.shared.canOpenURL(URL(string: "cydia://")!)`，返回 true 即判定越狱。
- iOS 9+ 必须在 Info.plist 的 `LSApplicationQueriesSchemes` 中声明，否则恒 false；因此没声明的样本这条检测是死代码。
- 需同时 hook `canOpenURL:` 与 `openURL:options:completionHandler:`，否则「探测被绕过但打开仍发生」会留下痕迹。
- Swift 侧 `UIApplication.shared.canOpenURL` 在 ObjC 运行时表现为 `-canOpenURL:`，Frida 直接 hook 选择器即可。
- 检测项常成组出现：`cydia://`、`sileo://`、`zbra://`（部分样本拼写为 `zebra://`）、`installer://`、`undecimus://`、`checkra1n://`。
- 有些样本用 `openURL` 的回调 `success` 判断，此时 hook 需要让 completionHandler 收到 false。
- 系统对未安装 scheme 的 `canOpenURL` 会打 XPC 日志，可在 `idevicesyslog` 里反推检测点在何时执行。

### sandbox、fork 与进程型检测

- sandbox 检测：向 `/private/jailbreak.txt` 写字符串，成功则说明突破了沙箱；随后 `unlink` 清理，静态看不到残留。
- 绕过方式：hook `open`/`write` 返回 -1，或 hook `FileManager.createFile` 返回 false，或直接让检测函数返回 false。
- `fork()` 在 App Store 沙箱内必定失败并置 `errno=EPERM`；越狱机可成功，因此「fork 成功 = 越狱」。
- 有些实现用 `posix_spawn` 启动 `/bin/ls` 判断，需 hook `posix_spawn` 返回非 0。
- `getppid()` 在正常 App 里是 `launchd`(1)；被调试或被注入时父进程不同，属反调试而非越狱检测。
- `ptrace(PT_DENY_ATTACH, 0, 0, 0)` 会让调试器无法 attach；绕过需 hook `ptrace` 返回 0 并放行。
- 检测结果常被写入全局变量缓存，后续只读缓存；因此「第一次 hook 生效、第二次失效」多半是缓存问题。

### dyld 镜像与运行时检测

- `_dyld_image_count()` + `_dyld_get_image_name(i)` 遍历已加载镜像，匹配 `Substrate`、`cycript`、`libhooker`、`FridaGadget`、`TweakInject`。
- hook 点在 `_dyld_get_image_name`：对命中关键字的索引返回无关路径，或直接返回空串。
- 也可检查 `_dyld_get_image_header` 的 Mach-O 路径是否位于 `/usr/lib` 之外，属于「异常加载」检测。
- 反 Frida 常检查线程名含 `gum-js-loop`、`gmain`、`frida`，或检查 27042 端口、`/usr/lib/frida` 目录。
- 这类检测往往在 `+load` 或首个 `viewDidAppear` 执行，晚于普通文件检测，容易出现「过了首页仍被杀」。
- 越狱隐藏插件（Shadow、Liberty Lite、A-Bypass、Hestia、KernBypass）就是从 dyld/文件层统一伪造，思路与本节的 hook 等价。

```javascript
// 统一拦截四类检测：文件、scheme、fork、dyld 镜像名
if (ObjC.available) {
  const FM = ObjC.classes.NSFileManager;
  Interceptor.attach(FM['- fileExistsAtPath:'].implementation, {
    onEnter(args) { this.p = args[2].readUtf8String(); },
    onLeave(r) {
      if (/Cydia|Substrate|cydia|jailbreak|sshd|dpkg/.test(this.p)) { r.replace(ptr(0)); }
    }
  });
  const APP = ObjC.classes.UIApplication;
  Interceptor.attach(APP['- canOpenURL:'].implementation, {
    onEnter(args) { this.u = new ObjC.Object(args[2]).absoluteString().toString(); },
    onLeave(r) { if (/cydia|sileo|zebra|installer/.test(this.u)) r.replace(ptr(0)); }
  });
}
const fork = Module.findExportByName(null, "fork");
if (fork) Interceptor.replace(fork, new NativeCallback(() => -1, 'int', []));
const cnt = Module.findExportByName(null, "_dyld_image_count");
if (cnt) Interceptor.attach(cnt, { onLeave(r) { this.n = r.toInt32(); } });
```

### 检测代码的定位与反混淆

- 先找字符串，再找交叉引用：`strings -t x` 拿偏移，IDA/Ghidra 里按地址跳转，能直接落到 `isJailbroken`。
- Swift 的字符串常量在 `__TEXT.__cstring` 与 `__TEXT.__const` 都可能出现，`otool -s __TEXT __cstring` 比 `strings` 更准。
- 加固样本会把路径拆成字符数组异或还原，静态看不到明文；此时在 `stat`/`open` 的入参上打印最有效。
- `isJailbroken` 常被内联到多个调用点，patch 单个函数可能不够，需按调用图找全部入口。
- 判断函数是否被优化内联：看 `otool -tV` 里是否存在独立符号与 `bl` 调用；Swift 的 `@inline(__always)` 会导致无独立符号。
- 检测逻辑常用 `dispatch_once` 缓存，patch 要在首次调用前生效（`-f` 启动即注入，而不是 attach 到已运行进程）。
- 反静态手段还包括 `syscall(SYS_stat, ...)` 直接调用，绕过 libc 符号 hook；需改成 hook `syscall` 或直接 patch 分支。

### 绕过策略：hook、patch 与插件

- 优先级：先尝试「让检测函数返回 false」（成本最低、最稳），再考虑逐 API hook，最后才是二进制 patch。
- Frida hook 优点是可迭代、可视化；缺点是检测到 Frida 就失效，需要先做 Frida 隐藏。
- 二进制 patch 优点是脱离 Frida、对反调试免疫；缺点是破坏签名，需重签且可能触发完整性校验。
- ARM64 patch 常用手法：`CBZ W0, +0x?` 改为 `B`；或函数开头写 `mov w0, #0; ret`（字节 `00 00 80 52 C0 03 5F D6`）。
- 改完必须重签（`codesign -f -s -` 或 `ldid -S`），否则安装即失败；越狱机可用 `ldid` 做伪签名。
- 越狱隐藏插件适合「只想跑起来、不想改包」的场景，但对新检测（如 inode 检查）覆盖不全。
- 若检测在 `__attribute__((constructor))` 中执行，Frida 的 `-f` 注入可能晚于它，需要在 `dlopen` 前用 `frida-gadget` 静态注入。

### 检测的时机、频率与绕过稳定性

- 检测时机决定绕过方式：`+load`/`constructor` 阶段要用静态注入，`viewDidAppear` 之后 attach 也来得及。
- 高频检测（每次网络请求前跑一遍）会让「一次性 hook」失效，需要在 API 层兜底而不是只改判定函数。
- 检测结果被缓存进 `NSUserDefaults` 或单例时，清理缓存比反复 hook 更稳，否则冷启动仍是旧结论。
- 有服务端参与的检测（上报设备指纹后下发封禁）无法靠本地 patch 解决，必须同时改上报内容。
- hook 越宽越容易误伤：把 `fileExistsAtPath:` 全局返回 false 会让 App 找不到自己的资源文件，表现为白屏而非崩溃。
- 绕过后要做功能回归：登录、支付、相册权限常复用同一套文件探测逻辑，只测启动不算完成。
- 频繁被杀时先看崩溃类型：`EXC_BAD_ACCESS` 多为 hook 签名不匹配，`SIGKILL` 多为签名校验或看门狗。
- 真机与模拟器的检测差异必须在结论里标注，否则复现者会误以为是脚本本身的问题。
- 记录每次绕过的时间点与触发路径，能快速区分「检测重跑」与「进程被系统回收」。

```bash
# 观察检测频率：统计一段时间内命中越狱路径的文件探测次数
frida-trace -U -f com.example.app -i 'stat' -i 'access' 2>&1 | grep -c 'Cydia'
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（越狱判据本身的系统语义是否仍成立，比如沙盒是否禁 fork、私有目录是否可写）｜L2 实现/库层（Frida 的 ObjC bridge 与 Module API、dyld 的镜像枚举、Security.framework 的签名校验）｜L3 工具/环境层（iOS 大版本、越狱工具与机型覆盖、`__RESTRICT` 与签名策略）｜L4 题型/出题层（CTF 里还考不考纯五类检测点）；层越靠上失效越慢，越靠下越容易被一次 iOS 大版本或一次 Frida 大版本整体带走。
- **L1｜文件路径型检测（正文「文件与路径型检测」表格）**：仍然成立。iOS 18（2024-09）到 iOS 26（2025-09）的未越狱机上 `/Applications/Cydia.app`、`/bin/bash`、`/var/lib/dpkg/status` 仍不存在，`stat`/`access` 的判据不随版本变；变的是越狱侧痕迹——rootless 越狱把包管理器放到 `/var/jb`，Sileo/Zebra 取代 Cydia，表格里的 `/Applications/Cydia.app` 只是「经典项」而非全集。
- **L1｜sandbox 写盘与 `fork()` 检测（正文「sandbox、fork 与进程型检测」）**：仍然成立。App 沙箱仍禁止写 `/private/jailbreak.txt`、`fork()` 仍返回 -1 并置 `EPERM`，这是内核策略而非库行为；`posix_spawn` 启动 `/bin/ls` 同样失败，所以正文那套「hook 返回 -1 并置 errno」的做法在 iOS 18 上不需要改。
- **L1｜`canOpenURL` + `LSApplicationQueriesSchemes`（正文「URL scheme 型检测」）**：仍然成立。iOS 9 起的白名单限制到 iOS 18（2024-09）仍是硬约束，未声明的 scheme 恒返回 false，列表上限仍是 50 条；因此「样本没声明 `cydia://`，这条检测就是死代码」的判断可以直接照用，判据是 `plutil -p` 里没有对应条目。
- **L2｜Frida 17 的 bridge 拆分与 Module API 移除（正文 `hook_exit.js` 片段）**：已失效（旧脚本）。Frida 17.0.0（2025-05-17）起 ObjC/Swift/Java bridge 不再随 GumJS runtime 打包，需显式引入 `frida-objc-bridge` 并用 frida-compile 打包；同一版本移除了静态 `Module.findExportByName`/`getExportByName`，正文里的 `Module.findExportByName(null, "fork")`、`Module.findExportByName(null, "_dyld_image_count")` 直接跑会报 `TypeError: not a function`，改用 `Module.getGlobalExportByName` 或 `Process.getModuleByName`。
- **L2｜`frida-trace -m '-[NSFileManager *]'` 动态定位**：条件可用。frida-tools 17.x 仍支持按 ObjC selector 自动生成 handler，是正文 Step 3 里最快的定位手段；但要求 frida-core、frida-tools 与设备端 server 三者版本匹配，否则 handler 生成成功却不加载，表现为「trace 无输出」而非报错。
- **L2｜patch 后重签（`codesign -f -s -` / `ldid -S`）**：仍然成立。iOS 17/18 上 ad-hoc 签名仍无法直接装进未越狱机，必须开发者签或企业签；`ldid -S` 仅在越狱机有效，正文「改完必须重签否则安装即失败」的结论没有变化，只是可用的签名路径更窄。
- **L3｜越狱工具与机型覆盖（决定本文能否动态验证）**：窗口收窄。checkra1n 停在 A11 与 iOS 14；palera1n 官网（2026-12 仍在维护）覆盖 A8–A11 与 T2、iOS 15 及以上；A12 及更新机型在 iOS 17/18 上无公开完整越狱。所以「适用版本 iOS 9–18」里的 17/18 只能做静态分析与无越狱重签验证，动态 hook 机仍集中在 iOS 12–16，具体以各工具 release 说明为准。
- **L3｜`__RESTRICT` 段与 `get-task-allow`**：仍然成立。带 `__RESTRICT,__restrict` 的包会让 `DYLD_INSERT_LIBRARIES` 失效，重签后若缺 `get-task-allow` 仍 attach 不上；iOS 17/18 对未签名 dylib 的加载更严，正文「哪些包根本无法 hook，只能 patch 后重签」的判断需要在每个样本上单独确认，不能按机型一概而论。
- **L3｜检测时机与结果缓存（`dispatch_once`、`NSUserDefaults`）**：仍然成立。检测在 `+load`/`constructor` 阶段跑仍是主流，Frida `-f` 启动即注入可能晚于它，需要用 gadget 静态注入；结果缓存导致「首次生效、二次失效」的现象在 iOS 18 上依旧，判据是冷启动三次只有第一次通过。
- **L4｜题型判据迁移**：条件可用。2023 年后 CTF 里纯「五类检测点逐个绕过」的题明显变少，更常见的是检测叠加反调试（`ptrace(PT_DENY_ATTACH)`、`sysctl` 查 `P_TRACED`）与完整性校验；判据从「找一个 `isJailbroken`」变成「先定位检测时机，再判断能否一次性 patch 掉统一判定函数」。
- **验证**：`frida --version` 与设备端 server 版本对齐到 17.x 后，把正文 `hook_exit.js` 用 frida-compile 打包成 `_agent.js`，执行 `frida -U -f <bundle> -l _agent.js --no-pause`，日志里能同时看到 `stat`/`access` 的路径入参与首次 `exit` 的调用栈，且命中 `Cydia`/`Substrate` 关键字时该路径返回 -1 —— 三条同时满足，才说明本文的 hook 层在当前 Frida 与 iOS 版本上仍成立。

## 攻击链与解题流程

### Step 1 复现检测行为并抓首现场

**目的**：确认检测发生在哪个阶段（启动、登录、支付），以及失败表现是退出、弹窗还是功能禁用。

**命令**：

```bash
frida -U -f com.example.app -l hook_exit.js --no-pause
idevicesyslog -u <UDID> | grep -Ei 'jailbreak|cydia|exit|abort'
```

**失败分支**：App 直接闪退拿不到栈 → 用 `lldb` attach 到 `exit` 断点；若连启动都来不及，改用 `frida-gadget` 静态注入后再抓。

### Step 2 静态定位检测点

**目的**：列出所有检测项与判定函数，避免只绕过一处。

**命令**：

```bash
strings -a -t x Payload/Target.app/Target | grep -Ei 'cydia|substrate|jailbreak|/bin/bash|dpkg|cycript'
otool -tV Payload/Target.app/Target | grep -n -A40 'isJailbroken'
```

**失败分支**：字符串全被加密 → 放弃静态，转 Step 3 在 `stat`/`open` 入参上打印；若无独立符号，用 `frida-trace -m '-[NSFileManager *]'` 动态枚举。

### Step 3 动态确认检测调用链

**目的**：证明某个 API 调用就是判定依据，而不是无关探测。

**命令**：

```bash
frida-trace -U -f com.example.app -m '-[NSFileManager fileExistsAtPath:]' -m '-[UIApplication canOpenURL:]'
frida -U -f com.example.app -l hook_stat.js --no-pause
```

**失败分支**：hook 不到（Swift 内联/C 直调）→ 改 hook `syscall` 或 `__stat64`；仍无调用说明检测走的是 `NSURL` 资源可达性，补 hook `checkResourceIsReachableAndReturnError:`。

### Step 4 实施绕过并验证全局生效

**目的**：让所有检测点同时返回「未越狱」，且不影响正常功能。

**命令**：

```bash
frida -U -f com.example.app -l bypass_jb.js --no-pause
# 或 patch 后重签
r2 -w -q -c 's sym._isJailbroken; wx 000080d2c0035fd6' Target
codesign -f -s - Payload/Target.app
```

**失败分支**：绕过后仍被杀 → 说明存在二次检测或完整性校验，回到 Step 3 抓第二次触发点；若 patch 导致崩溃，确认改的是函数入口而非中间指令。

### Step 5 稳定性回归与结论固化

**目的**：证明绕过在冷启动、切后台、重启后都成立，而不是一次性。

**命令**：

```bash
for i in 1 2 3; do frida -U -f com.example.app -l bypass_jb.js --no-pause -q; sleep 3; done
frida -U -f com.example.app -l bypass_jb.js --no-pause -o run.log
```

**失败分支**：偶发失败 → 检查检测是否依赖缓存/时序，改用静态注入 gadget；若重启后失效，说明有持久化标记，需同时处理写盘逻辑。

## 常见变体与绕过

- **路径拆分混淆**：把 `/Applications/Cydia.app` 拆成多段拼接；判据是 `strings` 无明文但 `stat` 入参出现完整路径。
- **syscall 直调**：用 `syscall(SYS_stat)` 绕过 libc hook；判据是 hook `stat` 有日志但检测仍触发。
- **inode/时间戳检测**：比较 `/Applications` 的 inode 或创建时间；判据是路径存在性已伪造仍报越狱。
- **fork 双重判定**：先 `fork` 再 `waitpid`，只看子进程退出码；判据是 hook `fork` 返回 -1 后仍被判定。
- **dyld 白名单反转**：不匹配黑名单，而是要求所有镜像都在 `/usr/lib` 与 App 包内；判据是注入任意 dylib 即触发。
- **Frida 反检测**：扫线程名、端口 27042、`/usr/lib/frida`；判据是脚本刚 attach 就被杀，且日志出现 `gum-js-loop`。
- **检测结果缓存**：`dispatch_once` 缓存首次结果；判据是首次 hook 生效、二次启动失效。
- **后台二次检测**：进入后台/回前台时重跑；判据是绕过成功但切后台后被踢。
- **完整性校验联动**：patch 后 `codesign` 校验失败触发退出；判据是原包正常、patch 包启动即崩。
- **越狱隐藏插件反制**：检测 Shadow/Liberty 的存在；判据是装了隐藏插件反而更容易被杀。
- **模拟器豁免**：`#if TARGET_IPHONE_SIMULATOR` 直接返回 false；判据是模拟器通过、真机失败。

## 工具与脚本模板

- `strings -a -t x <binary>`：带偏移找检测字符串，便于在反汇编里跳转。
- `otool -tV <binary>`：反汇编 `__text`，定位 `isJailbroken` 与条件分支。
- `class-dump --arch arm64 <binary>`：列出检测方法名，快速判断是否单点判定。
- `frida-trace -U -f <bundle> -m '-[NSFileManager *]'`：自动跟踪文件 API 调用。
- `frida -U -f <bundle> -l bypass.js`：启动即注入，抢在 `constructor` 之前。
- `objection -g <bundle> explore`：`ios jailbreak simulate`/`ios jailbreak disable` 一键模拟。
- `r2 -w -q -c 'wx ...'`：原地改指令，配合 `pd` 校验改后反汇编。
- `Hopper`/`IDA`/`Ghidra`：交叉引用与伪代码，定位全部调用点。
- `codesign -f -s -` / `ldid -S`：patch 后重签，越狱机用伪签名。
- `insert_dylib --inplace --weak`：注入绕过库并保留原签名结构。
- `ipsw`：拿 dyld 共享缓存与系统库符号，确认 hook 目标符号是否存在。
- `idevicesyslog`：观察系统侧 XPC 与检测日志。

```python
# jb_strings.py：从 Mach-O 里找疑似越狱检测项并输出偏移（依赖：pip install macholib 可选，此处纯 bytes 扫描）
import re, sys

PATTERNS = [rb"Cydia", rb"MobileSubstrate", rb"jailbreak", rb"/bin/bash",
            rb"dpkg", rb"cycript", rb"frida", rb"Substrate"]

def scan(path):
    data = open(path, "rb").read()
    for pat in PATTERNS:
        for m in re.finditer(re.escape(pat), data):
            s = max(0, m.start() - 40)
            ctx = data[s:m.end() + 40]
            txt = "".join(chr(c) if 32 <= c < 127 else "." for c in ctx)
            print(f"0x{m.start():08x} {pat.decode():<16} {txt}")

if __name__ == "__main__":
    scan(sys.argv[1])
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| hook 了 `fileExistsAtPath:` 仍被杀 | 检测走 `stat`/`access` 直调 | 补 hook C 层，或直接 patch 判定函数 |
| 首次生效、二次失效 | 结果被 `dispatch_once` 缓存 | 用 `-f` 启动注入，保证首次调用前生效 |
| patch 后无法安装 | 代码签名失效 | `codesign -f -s -` 或 `ldid -S` 重签 |
| 绕过成功但功能异常 | hook 过宽，误伤正常文件访问 | 只对命中关键字路径返回 false，其余放行 |
| 模拟器一切正常、真机失败 | 检测含 `TARGET_IPHONE_SIMULATOR` 分支 | 只用真机验证，模拟器结论标注不可迁移 |
| 一 attach 就被杀 | 反 Frida（线程名/端口/库名） | 改 gadget 名、换端口、隐藏 `/usr/lib/frida` |
| 检测到越狱隐藏插件 | 插件自身特征被列黑名单 | 改用自写 hook，不用现成插件 |

- **验证**：`stat` 入参日志里出现完整越狱路径，且该路径就是判定依据，才算定位成功。
- **验证**：patch 后同一设备冷启动三次均不退出，且原功能（登录/支付）可用，才算绕过成立。
- **验证**：未越狱设备上装原包行为一致，排除「patch 改坏了正常逻辑」。
- **验证**：hook 日志里检测函数返回值为 false，而非仅「没报错」，避免误判。
- **验证**：若使用隐藏插件，需在卸载插件后复测，确认不是插件副作用。

## 进阶方向

- 研究 ARM64 上 `stat` 的内联与符号导出版本差异，做一张「哪些 API hook 有效」的对照表。
- 分析 `syscall()` 直调检测的指令特征（`mov x16, #N; svc #0x80`），写自动化识别脚本。
- 测量不同越狱工具（checkra1n、unc0ver、palera1n）留下的文件与进程特征差异，建立指纹库。
- 研究 `__RESTRICT` 段与 `CS_HARD` 标志对注入的影响，验证哪些包根本无法 hook。
- 对 Swift 泛型/内联检测做符号恢复，比较 `@inline(__always)` 对 patch 点选择的影响。
- 把检测点识别与绕过做成流水线（静态扫 + 动态 trace + 自动 patch），在 CTF 题集上评测成功率。

## 参考来源

- OWASP Mobile Application Security Testing Guide（反篡改与越狱检测章节） https://mas.owasp.org/MASTG/ （访问于 2026-12-13）
- OWASP MASTG 仓库（测试用例与 Frida 脚本） https://github.com/OWASP/owasp-mastg （访问于 2026-12-13）
- Frida 官方文档（Interceptor、ObjC bridge、Gadget） https://frida.re/docs/home/ （访问于 2026-12-13）
- Apple Platform Security Guide https://support.apple.com/guide/security/welcome/web （访问于 2026-12-13）
- apple-oss-distributions/dyld（`_dyld_image_count` 等 API 实现） https://github.com/apple-oss-distributions/dyld （访问于 2026-12-13）
- apple-oss-distributions/objc4（ObjC 运行时与 `+load` 时序） https://github.com/apple-oss-distributions/objc4 （访问于 2026-12-13）
- radare2 项目仓库（`r2 -w` 原地 patch 与反汇编） https://github.com/radareorg/radare2 （访问于 2026-12-13）
