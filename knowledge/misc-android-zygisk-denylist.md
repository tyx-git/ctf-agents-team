---
title: "CTF Misc - Zygisk 与 DenyList 隐藏"
categories: ["misc"]
topics: ["Magisk Zygisk 注入", "DenyList 生效范围", "mount namespace 卸载", "KernelSU 与 APatch", "maps 与 mountinfo 检测", "Shamiko 白名单"]
signals: ["/proc/self/mountinfo 出现 debug_ramdisk、magisk 或 overlay 挂载", "/data/adb/magisk 与 /data/adb/modules 目录存在", "/proc/self/maps 出现 [anon:libzygisk.so] 或 memfd 命名段", "magisk 可执行文件出现在 PATH 或 /debug_ramdisk 下", "su --version 返回 MagiskSU、KernelSU 或 APatch 版本", "ro.boot.verifiedbootstate 为 orange 或 yellow", "dmesg 或 kallsyms 出现 kernelsu、apatch 符号", "目标 App 的包列表里出现随机包名的 Magisk stub"]
load_when: "题目要求判断 root/Magisk 隐藏是否生效、DenyList 是否够用，或需要在 Android 上对抗 maps/mountinfo 类检测时加载。"
---

# CTF Misc - Zygisk 与 DenyList 隐藏

> **适用版本**：Android 9（API 28）– Android 16（API 36）；Magisk v24.0 起 Zygisk 与 DenyList 并存，KernelSU/APatch 生态自 2023–2024 起提供同等注入能力。
> **最后更新**：2026-12-14
> **覆盖**：Magisk 的启动链与 zygote 注入位置、DenyList 的真实生效范围、KernelSU/APatch/Zygisk Next 的差异、maps/mountinfo/props 三类检测面与对抗手段。
> **参考**：Magisk 官方文档与 releases、KernelSU/APatch/Zygisk Next 开源仓库、OWASP MASTG 与社区检测 App 的实现讨论。
> **边界**：`knowledge/mobile-android-native-hook.md` 讲 native hook 框架与 inline hook 本身；本文只讲 root 方案的注入层级、DenyList 的挂载隐藏边界，以及由此产生的检测与反检测。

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

先判断"是哪一层 root"，再判断"隐藏做到哪一层"。两者混在一起会让排查完全失焦。

| 信号 | 典型观测 | 判读 |
|---|---|---|
| 挂载痕迹 | `mountinfo` 里 `/debug_ramdisk`、`/sbin`、`overlay /system` | Magisk 系（Android 11+ 用 `/debug_ramdisk` 取代 `/sbin`） |
| 数据目录 | `/data/adb/magisk`、`/data/adb/modules`、`/data/adb/magisk.db` | Magisk 或 KernelSU 的模块根目录 |
| 注入段 | `maps` 里 `[anon:libzygisk.so]`、`memfd:zygisk*` | Zygisk 已注入 zygote，全部 App 进程继承 |
| 可执行体 | `/debug_ramdisk/magisk`、`/system/bin/magisk` 软链 | Magisk 的 CLI 入口还在 |
| su 版本 | `su --version` 输出 `MAGISKSU`、`KernelSU`、`APatch` | 直接区分三套方案 |
| 内核符号 | `kallsyms`/`dmesg` 里 `kernelsu`、`apatch` | 内核级方案，用户态卸载挂载无效 |
| 解锁状态 | `ro.boot.verifiedbootstate=orange`、`ro.boot.flash.locked=0` | bootloader 解锁，很多金融 App 直接拒 |
| stub 包 | 包名随机、图标为空、`com.topjohnwu.magisk` 的组件特征 | Magisk App 被"隐藏应用"重打包 |
| DenyList 状态 | `magisk --denylist ls` 有目标包 | 目标进程会被卸载 Magisk 挂载 |
| 模块列表 | `/data/adb/modules/<id>/zygisk/<abi>.so` | 有 native 模块，注入面更大也更容易被扫 |

- 三套方案的关键差异先记住：Magisk 在**用户态**改挂载与属性，KernelSU/APatch 在**内核态**给 su，隐藏能力与检测面完全不同。
- `mountinfo` 干净不代表 `maps` 干净：DenyList 只处理挂载，Zygisk 的匿名可执行段仍在。
- 反过来，`maps` 干净也不代表安全：KernelSU 的 `su` 不产生用户态挂载，但会在 `kallsyms` 与 syscall 行为上留痕。

## 核心知识点

### Magisk 的启动链与注入位置

- Magisk 改的是 ramdisk：`magiskinit` 在 `init` 之前接管，挂载 `magisk` 相关目录并把控制权交回真正的 `init`，随后 `magiskd` 常驻。
- Android 11 起 `/sbin` 不可写，Magisk 把可执行体与临时挂载点迁到 `/debug_ramdisk`，这是 2021 年之后多数教程里路径对不上的原因。
- Zygisk 的注入点是 **zygote/zygote64 进程**：`libzygisk.so` 在 zygote 启动阶段被加载，之后所有 `fork` 出来的 App 进程天然继承这段代码，所以"每个 App 都被注入"是设计而不是 bug。
- 模块的 native 逻辑不跑在 App 进程里，而是跑在 companion process（`zygiskd`），两者通过 socket 通信；这带来一个后果——App 进程里只有注入段，看不到模块的业务代码。
- 模块目录结构固定为 `/data/adb/modules/<模块 id>/zygisk/<abi>.so`，枚举这个目录等于拿到"这台机器装了哪些注入模块"。

- 模块目录结构固定为 `/data/adb/modules/<模块 id>/zygisk/<abi>.so`，而模块的开关状态记在 Magisk 的 sqlite 配置（`/data/adb/magisk.db`）里，App 上的开关只是它的前端。
- `magiskd` 以 root 常驻并监听 abstract socket，Zygisk 的 companion 进程（`zygiskd`）由它拉起来；两者都在"root 侧"，App 进程里只有注入段。
- 模块脚本分两阶段：`post-fs-data.sh` 在挂载完成后同步执行，`service.sh` 在 `late_start` 异步执行；把耗时逻辑塞进前者会拖慢开机并触发系统 watchdog。
- 32 位与 64 位 zygote 各自加载对应 ABI 的 so，只打包 `arm64-v8a` 时 32 位 App 完全不会被注入，这是"模块只对一半应用生效"的常见原因。
- 临时禁用模块只需在模块目录下建 `disable` 文件，彻底卸载则建 `remove` 或直接删目录；改配置远没有这两个标记好使。
- 注入发生在 zygote 启动阶段，杀 App 进程不会改变注入状态，只有重启或 soft reboot 才会重新走一遍加载。

- 时间线上，`magiskinit` 是在内核交棒给 `init` 的瞬间接管的，能在 SELinux 策略生效前完成挂载；这也意味着"进系统后再补救"的隐藏都晚了一步。

### Zygisk 的注入痕迹

- 最直接的痕迹是 `maps` 里的命名匿名段：`[anon:libzygisk.so]`、以及 `memfd:` 开头的可执行映射。它们没有对应的磁盘路径，`stat` 不到。
- 其次是与 zygote 相关的异常：zygote 进程的 `maps` 中出现非系统库、`/proc/<zygote pid>/task` 线程数异常、socket 对端是 `zygiskd`。
- 第三是时间线：注入发生在 zygote 启动时，早于任何 App 进程创建；因此"某个 App 启动后才出现的段"基本可以排除 Zygisk，转而怀疑 Frida 或自研注入。
- 官方文档明确 DenyList 不会隐藏 Zygisk 本身，所以"开了 DenyList 还是被 maps 扫到"是预期行为，不是配置错了。
- 想验证注入是否生效，读自己的 `maps` 就够，不需要 root；想读别人的 `maps`，Android 10（API 29）之后普通 App 已经拿不到。

- `maps` 只是入口：成熟的检测会把该匿名段的 inode、`/proc/<pid>/map_files` 链接与段内 ELF 头互相印证，三者缺一就可能是伪造。
- `memfd:` 映射在 Android 上有正当用途（ART 的 JIT 缓存、部分厂商库），检测方必须结合权限位与内容判断，不能一见 memfd 就报警。
- 注入段通常不在动态链接器的 `link_map` 链里（它不是 `dlopen` 出来的），于是"`dl_iterate_phdr` 遍历不到、`maps` 里却有"构成一对矛盾信号。
- 线程视角：Zygisk 自己不起线程，但 companion 的 socket fd 会随注入进入 App；`/proc/self/fd` 里出现连向 root 进程的 socket 很可疑。
- 时间视角：`map_files` 的创建时间早于 App 进程启动时间（可读 `/proc/self/stat` 的 starttime 比对），这类顺序矛盾比名字更难伪装。
- 反检测的对称面：检测方也看 `maps` 的段排列与间距，人为删掉一行会让布局出现空洞，反而制造新异常。

- 另一个实用判据是 `maps` 的空洞：注入段被抹掉后，相邻段的起始地址之间会留下未映射间隙，扫描器会把它当成"这里曾经有东西"的证据。

### DenyList 到底隐藏了什么

- DenyList 的实现是 **per-process mount namespace 卸载 + 属性回滚**：目标 App `fork` 之后、执行 App 代码之前，Zygisk 把 Magisk 建立的挂载从这个进程的命名空间里摘掉，并恢复被 `resetprop` 改过的 `ro.*`。
- 它隐藏的是"Magisk 自己的痕迹"：`/debug_ramdisk`、`/sbin` 相关挂载、模块目录的 bind mount、被改过的属性。
- 它**不隐藏**：Zygisk 注入段、Frida 的库、内核级 root（KernelSU/APatch）、bootloader 解锁状态、以及 App 自己写入的外部存储残留。
- 因此 DenyList 的正确用法是"先让目标 App 看不到 Magisk，再单独处理注入段与 props"，而不是把它当万能开关。
- 强制 DenyList（enforce）与"仅配置名单"是两种状态，前者才真正执行卸载；很多"配了没用"的案例都是没开 enforce。

- 名单本身也有痕迹：`/data/adb/magisk.db` 的 `denylist` 表记录着被隐藏的包名，读得到这条库就等于知道"这台机器在藏什么"。
- 命令行入口是 `magisk --denylist ls|add|rm`，要求 root shell 且 `magiskd` 在跑；脚本化时不要依赖 App 的点击状态。
- 卸载发生在 `fork` 之后、App 代码执行之前，所以 App 在 `Application.onCreate` 之前的 native 代码里就已经看不到 Magisk 挂载。
- 它不会改动已打开的文件描述符：zygote 阶段打开过的路径，App 进程里照样可用——这既是绕过点也是检测点。
- 属性回滚是快照式的：启动早期保存原始 `ro.*`，隐藏时写回；但 `ro.boot.*` 一类由 bootloader 传入的值另有来源，仍可能露出差异。
- 对 native 检测，DenyList 的价值接近于零：`maps`、`/proc/self/status`、`getauxval` 都在 App 自己的地址空间里，卸载挂载动不了它们。
- 所以在 CTF 里"开 DenyList"是前置步骤，不是最终答案；真正要过的是注入段与应用侧自查。

### KernelSU、APatch 与 Zygisk Next 的差异

- KernelSU 把 su 做进内核模块，用户态只有 `ksud` 与管理器；它默认不建立 Magisk 那套挂载，所以 `mountinfo` 检测对它是无效的。
- KernelSU 的模块同样放 `/data/adb/modules`，用 overlayfs 挂载到系统；`umount` 类模块与 `susfs` 能在内核层把路径与挂载藏掉。
- APatch 走内核二进制补丁路线，痕迹更少，但兼容性与内核版本强相关；调试信息要去 `dmesg` 与内核符号里找。
- Zygisk Next 是给非 Magisk 环境（KernelSU/APatch）提供 zygote 注入的独立实现，让这些方案也能跑 Zygisk 模块；代价是注入段同样出现在 `maps`。
- 对 CTF 而言，这四种组合的检测差异比"能不能 root"更重要：Magisk 系看挂载，KernelSU/APatch 看内核符号与 syscall 行为。

- KernelSU 的授权在内核态完成，用户态没有常驻的 `su` daemon，`which su` 这类检查会直接失效。
- 它的管理器通过 ioctl 与内核模块通信，`/proc/kallsyms` 里能看到相关符号（若未被裁剪或限制读取）。
- LKM 形态的 KernelSU 会出现在 `/proc/modules`；编进 GKI 内核的形态不会，这时只能靠 `/data/adb/ksu` 与 `ksud` 进程判断。
- APatch 把补丁打在内核镜像上，`boot.img` 哈希必然变化；它另有 `/data/adb/ap` 目录与 `apd` 守护进程。
- Zygisk Next 通常装在 `/data/adb/modules/zygisksu`，给 App 呈现的注入痕迹与 Magisk Zygisk 几乎一致，差别只在"谁提供了注入"。
- 这些方案共同的弱点是内核侧：路径与挂载全藏好之后，`uname -r`、`/proc/version` 的构建信息仍可能与官方包对不上。
- 反过来 Magisk 系弱在用户态路径与进程名，KernelSU/APatch 弱在内核构建指纹——这就是检测脚本要先问"哪种 root"的原因。

### 检测面：从 mountinfo 到 native 自查

- 用户态检测的三条主线：`/proc/self/mountinfo`（挂载）、`/proc/self/maps`（注入段）、`getprop`（属性）。
- native 检测更狠：直接 `open`/`stat` 可疑路径（`/system/bin/su`、`/debug_ramdisk`、`/data/adb/magisk`），失败或成功都能作为判据；再用 `faccessat`、`readlink` 交叉验证，绕过用户态的字符串过滤。
- TOCTOU 检测：先 `stat` 再 `open`，两次结果不一致说明中间有 hook；Zygisk 模块若只 hook `open` 不 hook `stat` 就会露。
- 线程与 fd 检测：App 进程里出现非系统库线程、匿名可执行 fd、socket 指向非 App 自己的 uid，都是注入信号。
- 结论：隐藏要"面面俱到"，检测只要"一处不一致"。这也是为什么单靠 DenyList 过不了现代检测。

- 检测层次要排序：先问"有没有 root"，再问"哪种"，最后问"藏得怎么样"；顺序反了会在错误的层加固。
- 直接 syscall 比走 libc 更难被 hook：用 `svc 0` 调 `openat`、`faccessat2`、`statx`，绕开 PLT/GOT 与 libc 内联 hook。
- `faccessat2`（API 30 起可用）与 `statx` 能拿到 mount id 等细粒度元数据，正好克制 DenyList 这种"卸载挂载"的隐藏。
- 对同一路径连续用不同 syscall 取结果再比对，可以抓出只 hook 了单一入口的模块；这是 TOCTOU 检测的加强版。
- 看 `maps` 时不要只做字符串匹配：解析 ELF 头、比对 inode 与 `map_files`，能识破"改名冒充系统库"的做法。
- SELinux 也是一面：`getenforce` 返回 `Permissive`、或 `ro.boot.selinux` 异常，都是系统被改过的强信号。
- 属性检测要挑 App 改不了、root 改起来也麻烦的项，例如 `ro.boot.verifiedbootstate`、`ro.boot.flash.locked`。
- 硬件密钥类检测（TEE/StrongBox）无法用隐藏手段绕过，只能换设备——这条边界必须写进结论，别把时间耗在 hook 上。

### 时效性：当前版本窗口与失效分层

| 状态 | 机制 | 版本/年份锚点 |
|---|---|---|
| 仍然成立 | Zygisk + DenyList 是 Magisk 主线模型 | Magisk v24.0（2022）引入，2024–2026 的 v27–v30 系列未改这套模型（以 releases 页为准） |
| 仍然成立 | DenyList 只隐藏 Magisk 自身挂载与属性 | 官方文档明确不隐藏 Zygisk 注入 |
| 仍然成立 | 内核级方案（KernelSU/APatch）不受 mountinfo 检测影响 | 2023–2024 起成为主流替代 |
| 条件可用 | KernelSU + susfs 做内核级路径隐藏 | 需要匹配的内核与 susfs 版本，版本不匹配会开不了机 |
| 条件可用 | DenyList 能过部分 App 的 root 检测 | 过不了 Play Integrity 的 DEVICE 档，那需要 keybox 与 props 对齐 |
| 窗口收窄 | 靠改名/移走 `su` 二进制隐藏 | inode、mount、`stat` 多面交叉校验，改名无效 |
| 窗口收窄 | Android 10（API 29）起跨进程 `/proc/<pid>` 读取受限 | 检测退化为"App 自查"，但 native 检测反而更容易做 |
| 已失效 | MagiskHide | v24.0（2022）移除，DenyList 不是它的等价替代 |
| 已失效 | 只靠 `test-keys`、`su` 存在性判 root | 现代检测走 maps/mountinfo/内核符号 |
| 仅历史题 | 检查 `/system/app/Superuser.apk`、`/system/xbin/su` | Android 6 时代的 root 特征 |
| 窗口收窄 | 只靠 DenyList 过现代检测 | 2024 起 native 侧交叉校验 inode 与 mount id，单项隐藏不够用 |
| 仍然成立 | 检测方并行跑 `maps`/`mountinfo`/`getprop` 三线 | 2023–2026 的公开检测实现反复出现同一组合 |

## 攻击链与解题流程

### Step 1：判定 root 方案与层级

**目的**：确认是用户态 Magisk 系还是内核态方案，决定后面查挂载还是查内核。

**命令**：

```bash
adb shell 'which su; su --version 2>/dev/null || su -v'
adb shell 'magisk -v 2>/dev/null; magisk -V 2>/dev/null'
adb shell 'ls -la /data/adb 2>/dev/null'
adb shell 'cat /proc/mounts | grep -iE "magisk|debug_ramdisk|overlay|KSU|APatch"'
adb shell 'dmesg 2>/dev/null | grep -iE "kernelsu|apatch" | head'
```

**失败分支**：`/system/bin/sh: su: not found` 说明没有 root 或 su 被移出 PATH，改查 `/debug_ramdisk`、`/data/adb`；`Permission denied` 说明 shell 没被授权 root，去 Magisk/KernelSU 管理器里给 Shell 放行；`dmesg: Permission denied` 是正常的（需要 root），先解决提权再看内核符号。

### Step 2：枚举注入与挂载证据

**目的**：拿到"这台机器到底暴露了什么"的基线，作为后续隐藏的对照。

**命令**：

```bash
adb shell 'cat /proc/self/maps | grep -iE "zygisk|magisk|frida|memfd" '
adb shell 'cat /proc/self/mountinfo | grep -iE "magisk|debug_ramdisk|/data/adb"'
adb shell 'getprop | grep -iE "ro.boot.verifiedbootstate|ro.debuggable|ro.build.tags|ro.secure"'
adb shell 'ls /data/adb/modules 2>/dev/null; ls /data/adb/modules/*/zygisk 2>/dev/null'
```

**失败分支**：对别的进程读 `maps` 返回 `Permission denied` 或空，是 Android 10 之后的预期行为，只能在目标 App 进程内自查（见 Step 4）；`grep` 全空但 `mountinfo` 有异常挂载，说明注入方式不是 Zygisk，改查 `linker` 命名空间与 `LD_PRELOAD` 残留。

### Step 3：配置 DenyList 并确认真实生效

**目的**：让目标 App 的 mount namespace 里看不到 Magisk 挂载。

**命令**：

```bash
adb shell su -c 'magisk --denylist add com.target.app'
adb shell su -c 'magisk --denylist ls'
adb shell su -c 'magisk --denylist enforce'
```

**失败分支**：`DenyList is not enabled` 或提示 Zygisk 未开启，去 Magisk App 打开 Zygisk 与"强制执行 DenyList"；`magisk: inaccessible or not found` 说明当前不是 Magisk 方案，改用 KernelSU 的模块或 susfs；加了包但目标仍能读到挂载，检查是否只加了主进程名而漏了 `:remote` 进程。

### Step 4：用目标 App 的视角自查

**目的**：验证"App 进程里"到底能看到什么，而不是 shell 里能看到什么。

**命令**（Frida 读取 App 自身命名空间，只读不写）：

```javascript
Java.perform(function () {
  var FIS = Java.use('java.io.FileInputStream');
  ['/proc/self/maps', '/proc/self/mountinfo'].forEach(function (p) {
    try {
      var s = FIS.$new(p), buf = Java.array('byte', new Array(4096).fill(0));
      var n = s.read(buf); s.close();
      console.log(p, n, Java.array('byte', buf).slice(0, 200).toString());
    } catch (e) { console.log(p, 'ERR', e); }
  });
});
```

**失败分支**：`Failed to spawn: unable to find process` 或 attach 后立即掉线，说明有反调试，改用 `frida-gadget` 重打包；读到的 `maps` 仍有 `libzygisk`，说明 DenyList 按设计不管注入段，要额外模块或内核方案；`mountinfo` 为空或读不到，是 SELinux 拦截，换 `su -c cat` 对比。

### Step 5：对抗更深一层的检测

**目的**：处理"挂载已隐藏但检测仍命中"的场景。

**命令**：

```bash
adb shell su -c 'ls /data/adb/modules | grep -iE "shamiko|susfs|zygisk"'
adb shell su -c 'cat /data/adb/modules/shamiko/module.prop 2>/dev/null'
adb shell 'getprop ro.build.version.security_patch; getprop ro.product.model'
```

**失败分支**：装了 Shamiko 仍被检出，检查它是白名单模式（只对名单外隐藏）还是黑名单模式，名单配反了等于没装；`susfs` 生效但开机卡 logo，说明内核与 susfs 版本不匹配，回滚内核；隐藏全做了 Play Integrity 仍不给 DEVICE，说明问题不在 root 隐藏，转去对齐 keybox 与设备指纹。

## 常见变体与绕过

### 变体 1：DenyList + Shamiko 白名单

机制：DenyList 负责卸载挂载，Shamiko 负责把"未列名单"的 App 也当目标处理并额外隐藏 Zygisk 痕迹。检测差异：`maps` 里的注入段被处理，但 native `stat` 仍可能命中残留路径。

### 变体 2：Zygisk Next 跑在 KernelSU 上

机制：KernelSU 提供内核 su，Zygisk Next 提供 zygote 注入。检测差异：没有 Magisk 挂载，`mountinfo` 干净；但 `kallsyms`/`dmesg` 有内核模块与注入段。

### 变体 3：susfs 内核级隐藏

机制：在内核里改写路径解析与挂载枚举，用户态怎么读都看不到。检测差异：mountinfo/maps 双干净，但内核版本与符号表异常，且部分检测会读 `/proc/kallsyms`。

### 变体 4：APatch 内核补丁

机制：直接给内核打补丁提供 su，不建挂载、不装模块管理器。检测差异：用户态几乎无痕，兼容性差，`dmesg` 与内核版本字符串可能露。

### 变体 5：隐藏 Magisk App（stub 重打包）

机制：管理器用随机包名与空图标重打包。检测差异：`PackageManager` 里仍能看到可疑权限组合与 `zygisk` 相关组件，包名随机本身就是信号。

### 变体 6：只关 Zygisk、保留 root

机制：关掉 Zygisk 后注入段消失，但 root 仍在。检测差异：`maps` 干净、`mountinfo` 仍脏；适合只检测注入不检测挂载的题。

### 变体 7：只开 Zygisk、不加 DenyList

机制：要模块功能但懒得配名单。检测差异：`mountinfo` 直接暴露，属于最容易被抓的配置。

### 变体 8：内核级 unshare 伪造命名空间

机制：给目标进程换一个干净的 mount namespace，让它读到假 `/proc`。检测差异：`stat` 与 `open` 结果一致，但 namespace inode 与父进程不同，细心检测能发现。

### 变体 9：属性回滚只做一半

机制：只改 `ro.debuggable`，忘了 `ro.build.tags`、`ro.secure`、`ro.boot.verifiedbootstate`。检测差异：属性之间互相矛盾，比不改更容易被判定为篡改。

### 变体 10：模块内 hook 检测函数

机制：在 Zygisk 模块里 hook App 的检测函数直接返回"未 root"。检测差异：只对特定 App 有效，换检测方式或 native 校验即失效，且 hook 本身留下 inline patch 痕迹。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `adb` | 设备侧取证与推送 | `getprop`、`dumpsys package` |
| `magisk` CLI | DenyList 与模块管理 | `--denylist ls/add/enforce` |
| `ksud` | KernelSU 用户态管理 | 参数以 `ksud --help` 为准 |
| `apd` / APatch 管理器 | APatch 的模块与 su 授权 | 版本差异大，以实测为准 |
| `Shamiko` | 白名单式隐藏 | 需 Zygisk，名单配反等于没装 |
| `Zygisk Next` | 非 Magisk 环境的 zygote 注入 | 注入段照样进 maps |
| `susfs4ksu` | 内核级路径与挂载隐藏 | 内核版本必须匹配 |
| `Momo` | 社区常用的 root 检测 App | 结果只作参考，不是判据 |
| `Ruru` | 另一款检测 App | 与 Momo 互补 |
| `Applist Detector` | 枚举可疑包与权限 | 对 stub 重打包敏感 |
| `frida` / `frida-tools` | 在 App 进程内自查 | 先解决反调试 |
| `jadx` | 看 App 的检测逻辑 | 加固包需脱壳 |
| `readelf` / `strings` | 看模块 so 的导入与字符串 | 找 `zygisk`、`magisk` 字样 |
| `toybox` / `busybox` | 设备侧补充命令 | Android 自带 toybox |

只读的证据采集脚本（只读文件，不做任何修改）：

```bash
#!/system/bin/sh
 # dump_root_evidence.sh —— 只读采集，输出给人看
echo "== su =="; command -v su; su --version 2>/dev/null || echo "no su"
echo "== magisk =="; magisk -v 2>/dev/null || echo "not magisk"
echo "== adb dirs =="; ls -ld /data/adb /data/adb/modules /data/adb/magisk 2>/dev/null
echo "== mounts =="; grep -iE 'magisk|debug_ramdisk|/data/adb' /proc/self/mountinfo 2>/dev/null
echo "== maps =="; grep -iE 'zygisk|magisk|memfd|frida' /proc/self/maps 2>/dev/null
echo "== props =="
for p in ro.boot.verifiedbootstate ro.boot.flash.locked ro.debuggable ro.build.tags ro.secure ro.build.version.security_patch; do
  printf '%s=%s\n' "$p" "$(getprop $p)"
done
echo "== modules =="; ls /data/adb/modules 2>/dev/null
```

配套的判定脚本（PC 侧，读上面输出，纯文本分析）：

```python
#!/usr/bin/env python3
import sys, re

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
hits = {
    "mount_leak": bool(re.search(r"debug_ramdisk|/data/adb|magisk", text)),
    "zygisk_leak": bool(re.search(r"\[anon:libzygisk\.so\]|memfd:zygisk", text)),
    "unlocked": bool(re.search(r"verifiedbootstate=(orange|yellow)", text)),
    "kernelsu": bool(re.search(r"kernelsu", text, re.I)),
}
for k, v in hits.items():
    print(f"{k}: {'LEAK' if v else 'clean'}")
print("判定：mount_leak 与 zygisk_leak 同时为真时，DenyList 不足以过 maps 检测")
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 配了 DenyList 完全没变化 | 没开"强制执行"或 Zygisk 没开 | `magisk --denylist ls` 与 App 内开关对照 |
| `mountinfo` 干净但 App 仍报 root | 检测的是 maps 注入段或内核符号 | 在 App 进程里读 `/proc/self/maps` |
| KernelSU 设备上 `magisk` 命令不存在 | 方案不同 | `ksud --help`、`ls /data/adb/modules` |
| 隐藏后开机卡 logo | 内核与 susfs/模块版本不匹配 | 进 recovery 关模块，逐项回滚 |
| `su --version` 有输出但 App 拿不到 root | 授权在管理器里没放行 | 管理器里的授权列表与 `su -c id` 对照 |
| stub 重打包后仍被识别 | 包名随机本身就是特征 | `dumpsys package` 看权限与组件组合 |
| Frida 附加即掉线 | 反调试或注入段被扫 | 换 gadget、看 tombstone 与 `logcat` signal 行 |
| Android 10+ 读别人 maps 为空 | 系统限制跨进程读取 | 只能在目标进程内自查，属预期 |

## 进阶方向

- 把 Magisk、KernelSU、APatch 三种方案在同一个检测 App 下的输出做成矩阵，找出各自的漏点。
- 阅读 `susfs4ksu` 的路径改写实现，理解"内核态隐藏"与"用户态卸载挂载"的本质差异。
- 在 Android 16（API 36）上重跑 Step 2，记录 `/proc` 与 mount 命名空间可见性的变化。
- 研究 Zygisk 的 companion process 通信方式，判断"注入段不可隐藏但行为可对齐"是否成立。
- 对比 DenyList 与 Shamiko 白名单在 `stat`/`open` TOCTOU 上的表现。
- 用 OWASP MASTG 的 root 检测章节补齐自研检测点，别只依赖 Momo 的结论。

## 参考来源

- [Magisk 仓库与 releases](https://github.com/topjohnwu/Magisk)（访问于 2026-12-14）
- [Magisk 官方文档：Details（Zygisk 与 DenyList）](https://topjohnwu.github.io/Magisk/details.html)（访问于 2026-12-14）
- [Zygisk Next](https://github.com/Dr-TSNG/ZygiskNext)（访问于 2026-12-14）
- [KernelSU](https://github.com/tiann/KernelSU)（访问于 2026-12-14）
- [APatch](https://github.com/bmax121/APatch)（访问于 2026-12-14）
- [OWASP MASTG](https://mas.owasp.org/MASTG/)（访问于 2026-12-14）
- [Frida Android 文档](https://frida.re/docs/android/)（访问于 2026-12-14）
- [LSPosed（Shamiko 发布渠道）](https://github.com/LSPosed/LSPosed)（访问于 2026-12-14）
