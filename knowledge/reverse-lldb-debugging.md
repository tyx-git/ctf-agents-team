---
title: "CTF Reverse - LLDB 调试实战：Mach-O、脚本与反调试"
categories: ["reverse"]
topics: ["LLDB 命令集", "LLDB Python 脚本", "Mach-O 调试", "反调试对抗", "debugserver 远程调试"]
signals: ["file 输出 Mach-O 64-bit executable arm64，头部字节 cf fa ed fe", "gdb 报 not in executable format 或 unable to find Mach task port", "strings 命中 PT_DENY_ATTACH、P_TRACED、sysctl.proc_trace", "题目只给 macOS 会话或 lldb-server/debugserver 端点", "需要读写 __DATA 段或在 objc_msgSend 上打条件断点"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - LLDB 调试实战：Mach-O、脚本与反调试
> **适用版本**：LLDB 12 及以上（随 Xcode 命令行工具分发）、macOS 12+、iOS 15+ 的 debugserver；Python 3；交叉平台用 lldb-server
> **最后更新**：2026-12-10
> **覆盖**：在 gdb 不可用的 Mach-O 目标上用 LLDB 完成定位、脚本化取数、反调试对抗与远程调试
> **参考**：LLVM LLDB 命令与 Python API 文档、Apple Mach-O 运行时架构文档、debugserver 源码、Frida 文档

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

**信号一：二进制只有 Mach-O 形态，Linux 上的 gdb 根本打不开。**
`file` 输出 `Mach-O 64-bit executable arm64` 或 `Mach-O 64-bit executable x86_64`，`xxd -l 4` 看到 `cf fa ed fe`（小端 `MH_MAGIC_64`），fat 包则以 `ca fe ba be` 开头接架构表。
在 Linux 上 `gdb ./chall` 直接报 `not in executable format: file format not recognized`；硬用 `gdb-multiarch` 加载也没有 dyld 与 `__LINKEDIT` 绑定信息，调用栈和断点全是错的。
这条错误文本就是切 LLDB 的硬信号：不是调试技巧问题，是文件格式根本没有后端。

**信号二：题目把调试环境指定成 macOS 会话或远端端点。**
题面给出 `lldb-server gdbserver :1234`、`debugserver *:1234`，或只给一个能 ssh 进去的 macOS 容器。
不要试图在本地 Linux 复现，先把批处理链路打通：`lldb -b -o 'version'` 能跑、`process connect` 能连、`image list` 有输出，再谈下断。
连不上时先确认端口通不通（`nc -z 127.0.0.1 1234`），远端调试九成的「断点不生效」其实是命令发给了错误的目标。

**信号三：反调试痕迹直接写在字符串或导入表里。**
`strings` 命中 `PT_DENY_ATTACH`、`P_TRACED`、`sysctl.proc_trace`，`nm -u` 里出现 `_ptrace`、`_sysctl`、`_sysctlbyname`、`_task_set_exception_ports`。
这说明程序用「能否被跟踪」决定走不走正常逻辑；不先处理这些点，后面所有断点都会表现为不触发或进程秒退。
`P_TRACED` 的判定值在 `sys/proc.h` 里是 `0x800`，记住它，改内存时要用。

**信号四：验证逻辑藏在 ObjC/Swift 运行时或 XPC 服务里。**
导入表有 `_objc_msgSend`、`_dispatch_once`、`_xpc_connection_create_mach_service`，字符串里是类名与方法名而不是 C 函数名。
这时断点要下在 selector 或 block 上，`__TEXT` 里几乎找不到可读的校验函数，先 `image lookup -rn` 把候选捞出来再决定断谁。
若校验代码在 helper 进程，主进程里怎么断都只有消息发送，`ps aux | grep -i helper` 先确认有几个进程。

## 核心知识点

### 1. LLDB 基础：与 gdb 的命令对照
LLDB 的命令是「动词 + 子命令 + 选项」三层结构，gdb 的 `b`/`x`/`p` 仍可用但按 LLDB 语法解析，含义不完全一致。
批处理是主力工作方式：`lldb -b -o '命令' -o '命令' -- ./chall`，`-b` 表示执行完退出，`-o` 可重复，`--` 之后才是被调试程序；交互时用 `help <命令>` 与 `apropos <关键词>` 自省。
交互里另外四个高频命令：`frame variable`（当前帧全部局部变量）、`br list` 与 `br disable`/`br delete`（断点管理）、`thread backtrace all`（所有线程栈）、`po`（只对 ObjC/Swift 对象有意义，C 结构体用 `p *ptr`）。

```text
(lldb) b main                      # 等价 breakpoint set -n main
(lldb) br s -a 0x100003f50         # 按地址下断，ASLR 下必须先换算
(lldb) image list -o -f            # 模块 + 加载偏移 + 全路径
(lldb) register read x0 x1         # gdb 的 info registers
(lldb) memory read -f x -c 8 $sp   # gdb 的 x/8gx $sp
(lldb) expr (int)strlen($x0)       # gdb 的 p，可带类型转换
(lldb) thread return 0             # gdb 的 return，跳过当前函数
(lldb) frame variable -T           # 带类型的局部变量列表
(lldb) br list                     # 断点编号，配合 br delete 清理
(lldb) disassemble -s $pc -c 8     # 从当前 pc 起反汇编 8 条
```

判据：`image list -o -f` 给出的 offset 就是本次运行的 slide，静态地址一律先加它再用；`br s -a` 要绝对运行地址，不接受「文件偏移」。

### 2. Mach-O 调试要点：ASLR、只读段与符号重绑定
Mach-O 把指令映射在 `__TEXT`（`initprot` 为 `r-x`），可写数据在 `__DATA`/`__DATA_CONST`（`rw-`），符号表与绑定信息在 `__LINKEDIT`；`otool -l` 能逐段看到 `fileoff`/`vmsize`/`initprot`，运行时用 `image dump sections` 看同一份信息。
三个字段决定一切：`fileoff` 是文件内偏移，`vmaddr` 是未加 slide 的虚拟地址，`initprot` 决定这一页能不能写；`__TEXT` 的 `fileoff` 通常是 0，所以「文件偏移 = 虚拟地址 - 基址」只在首段成立，其余段必须逐段查。

    otool -l ./chall | grep -E 'segname|fileoff|initprot'   # 段布局与权限
    dyld_info -bind ./chall | head -20                      # 重绑定表
    nm -m ./chall | grep -i external                        # 符号引用方式

ASLR 下 `image lookup -a <运行地址>` 把地址翻译成 `模块.__TEXT.__text + 偏移`，`image lookup -rn check` 用正则搜函数名与符号，对 strip 过的二进制比 `nm` 有效得多。

运行时输出形如（`Address:` 行括号里的 `+ 0` 就是段内偏移）：

    (lldb) image lookup -rn check
          Address: chall[0x100003f50] (chall.__TEXT.__text + 0)

`--` 是选项终止符：ObjC 方法名几乎都以 `-` 开头，写成 `disassemble --name '-[AppDelegate applicationDidFinishLaunching:]'` 才不会被当成开关；同理 `expr -- $x0` 用于参数以 `-` 开头的表达式。
符号重绑定：`__got`/`__la_symbol_ptr` 的指针要等首次调用后由 dyld 填好，对 GOT 项下内存断点可能一次都不触发，下在 `__stubs` 桩上更稳；新版 dyld 用 chained fixups 把绑定信息压在 `__LINKEDIT`，`dyld_info -bind` 可静态列出。

判据：`image lookup -a` 输出里的 `+ 偏移` 才对得上文件；对不上说明拿的是被 PAC 签名过的指针，见第 6 节。

### 3. Python 脚本：SB API 与 script 命令
`script` 直接执行 Python 且 `lldb` 模块已在命名空间；正式脚本走 `command script import`，再用 `br s -n foo -C 'python 回调'` 或 `SBBreakpoint.SetScriptCallbackFunction` 绑定。
对象链是 `lldb.debugger` → `SBTarget` → `SBProcess` → `SBThread` → `SBFrame`：`SBFrame.FindVariable` 取局部变量，`SBValue.GetValueAsUnsigned`/`SetValueFromCString` 读写，`SBTarget.FindFunctions` 拿 `SBSymbolContextList`，`ReadMemory`/`WriteMemory` 直接按地址操作，`SBCommandInterpreter.HandleCommand` 还能回注 LLDB 命令并把输出当字符串取回。
注册自定义命令只要两行：`command script import ./hook.py` 把模块拉进来，`command script add -f hook.dump dumpbuf` 之后 `dumpbuf` 就是新命令，参数从 `debugger.GetSelectedTarget()` 里取。

```python
import lldb
def hook(frame, bp_loc, internal_dict):
    buf = frame.FindVariable("buf")                    # SBValue
    sb = lldb.SBError()
    data = buf.GetPointeeData(0, 32).ReadRawData(sb, 0, 32)
    addr = frame.EvaluateExpression("(char*)$x0").GetValueAsUnsigned()
    frame.GetThread().GetProcess().WriteMemory(addr, b"\x00\x00\x80\xd2", sb)
    print(hex(addr), data.hex(), sb.Success())
```

判据：`FindFunctions("check")` 返回空列表说明符号被 strip，改用 `FindSymbols(name, lldb.eSymbolTypeCode)` 或回到 `image lookup -rn`；`SBError.Success()` 为假时先读 `GetCString()`，多数是地址无效或页只读。

### 4. 反调试对抗：四类检测与四类改法
Darwin 上的自保护基本就四种，改法也固定：断在检测函数入口，直接篡改参数或返回值，比事后 patch 二进制可靠，因为不用处理代码签名。
先把检测点找出来，再决定改哪一行：

    strings -a ./chall | grep -E 'PT_DENY|P_TRACED|proc_trace'   # 先找检测字符串
    nm -u ./chall | grep -E 'ptrace|sysctl|task_set_exception'   # 再找调用点
    otool -tV ./chall | grep -B2 -A2 '_ptrace'                    # 定位构造函数里的调用

    ptrace:     br s -n ptrace                   → thread return 0 / register write x0 0
    sysctl:     br s -n sysctl                   → 命中后把输出结构 p_flag 的 0x800 位清掉
    getppid:    br s -n getppid                  → thread return 1；用 attach 启动天然绕过
    exception:  br s -n task_set_exception_ports → thread return 0，端口仍留在调试器手里

`PT_DENY_ATTACH` 在 Darwin 上是 request 31，程序常在 `__mod_init_func` 里调用它，普通 `b main` 来不及；先 `process launch -s` 停在入口。
判据：四类都处理过再 `continue`，否则进程会在你设的第二个断点前退出；`thread return` 在个别 arm64 帧上会报错，退回 `register write pc <返回地址>` 加 `register write x0 0`。

### 5. 与 Frida/DTrace 配合：定位与批量 hook
LLDB 适合精确定位与单点改写，Frida 适合批量与常驻；顺序应当是「LLDB 找到偏移，Frida 按偏移批量拦」，反过来容易在茫茫调用里迷路。
远程链路：`debugserver` 跑在设备上，LLDB 用 `process connect connect://host:port` 接入；iOS 上 `debugserver` 往往要先重签（`ldid -S` 或 `codesign --entitlements`），端口用 `iproxy 1234 1234` 转发；Linux/Android 交叉则用 `lldb-server gdbserver :1234 -- ./chall` 配 `gdb-remote`。

`debugserver` 的三个常用参数：

    debugserver *:1234 -a <pid>                  # attach 到已运行进程，最常用
    debugserver 127.0.0.1:1234 ./chall           # 直接拉起并等调试器接入
    debugserver --lockdown -v *:1234 -a <pid>    # USB 走 lockdown，参数随版本变，先 --help 核对

判据：Frida 能看到调用而 LLDB 断点不命中，多半是断点下在了 ASLR 前的静态地址，或目标自己重绑定了符号；反过来 LLDB 命中而 Frida 没日志，检查 hook 的模块基址是不是取错了架构切片。
想在不动断点的前提下看时序，用 DTrace 只观测不介入：`sudo dtrace -n 'pid$target::ptrace:entry { ustack(); }' -p <pid>`，确认调用次数与栈深之后再回 LLDB 下有限的断点。

### 6. 常见坑：SIP、代码签名与 PAC
macOS 的 SIP 会剥掉受保护进程的 `DYLD_*` 环境变量，`task_for_pid` 需要目标带 `get-task-allow` entitlement 或调试器本身有特权；先 `codesign -dv --entitlements :- ./chall` 看签名，必要时 `codesign -s - --entitlements ent.plist -f ./chall` 重签。
arm64e 的函数指针带 PAC 签名，`image lookup` 显示的高位不是真实地址：带签名的值 `br s -a` 会失败，需先剥签名——`addr & 0x0000FFFFFFFFFFFF` 保留低 48 位，或直接调 `ptrauth_strip(ptr, ptrauth_key_function_pointer)`，LLDB 的断点解析只认剥过签名的地址。
`__TEXT` 写入报只读时不要硬刚：改 `__DATA` 里的副本、或在命中点用 `expr` 改寄存器与返回值，这两条路都不碰代码页保护。
判据：`task_for_pid` 失败但端口是通的，先查是否 SIP 限制与签名缺失；`br s -a` 报无效地址但 `image lookup -a` 能解析，就是 PAC 高位没剥。
本地开发机常被 `DevToolsSecurity` 关掉调试权限，`sudo DevToolsSecurity -enable` 一次即可；授权文件里必须有 `get-task-allow` 为 true，否则重签也白签。

## 攻击链与解题流程

整体顺序是「先确认能不能调，再缩搜索面，再越过自保护，最后才取数」，任何一步跳过都会在下断阶段浪费大量时间。

### Step 1：确认目标形态与可用调试器
**目的**：判断该在本机 LLDB、远端 debugserver 还是 lldb-server 上调试，避免把时间耗在格式不兼容的工具链上。
**命令**：`file ./chall`、`otool -hv ./chall`、`lipo -info ./chall`、`codesign -dv --entitlements :- ./chall`、`lldb -b -o version`
**失败分支**：`file` 只报 `data` 说明被加密或是 fat 包里的切片，先 `lipo -thin arm64` 拆包；`lldb` 不在 PATH 时用 `xcrun lldb`，远端则先确认 `debugserver` 有执行权限。

### Step 2：静态定位候选校验点
**目的**：在加载前把搜索面从整个二进制缩到几个函数，避免在 LLDB 里盲目单步。
**命令**：`nm -m ./chall | grep -i check`、`strings -a ./chall | grep -Ei 'flag|wrong|correct'`、`otool -tV ./chall | less`
**失败分支**：符号全被 strip 时只剩 `_main` 与导入表，改用 `strings` 交叉引用与 `objdump -d` 的调用图；Swift 二进制符号被 mangle，用 `swift demangle` 还原后再搜。

### Step 3：带断点启动并越过反调试
**目的**：让进程活到校验逻辑，而不是在 constructor 阶段就被 `PT_DENY_ATTACH` 杀掉。
**命令**：`lldb -b -o 'process launch -s' -o 'br s -n ptrace' -o 'br s -n sysctl' -o c -- ./chall`，命中后 `thread return 0`
**失败分支**：`process launch -s` 仍秒退说明检测在更早的 dyld 回调里，改用重签副本加 `DYLD_INSERT_LIBRARIES`，或直接 attach 已在运行的实例。

### Step 4：在命中点取运行时值并脚本化
**目的**：把「每次手点看寄存器」变成可复跑的一次性取数，尤其是加密缓冲区与长循环比较。
**命令**：`br s -a <addr> -C 'script print(lldb.frame.FindVariable("buf").GetPointeeData(0,32).ReadRawData(lldb.SBError(),0,32).hex())'`
**失败分支**：断点命中但 `FindVariable` 返回无效值，说明变量被优化进寄存器，改用 `register read` 或 `expr (char*)$x0` 直接读地址。

### Step 5：验证与回放
**目的**：证明确实拿到了正确输入，而不是「跑通了一次」。
**命令**：`lldb -b -o 'br s -n strcmp' -o run -o 'memory read -f s $x1' -- ./chall`，再用独立脚本重算一遍输入
**失败分支**：输入对但程序仍拒绝，多半还有第二处校验或校验和，回到 Step 2 用 `image lookup -rn` 搜第二组字符串；`strcmp` 未被调用则说明是内联比较，改断在比较指令地址上。

## 常见变体与绕过

- **变体一：只给 iOS 应用包**：没有可执行的 macOS 版本，二进制还在 dyld shared cache 里。先在设备上砸壳拿到可分析的 Mach-O，再用 `debugserver` attach，或直接 `frida -U` 起 hook。
- **变体二：`sysctl` 与 `ptrace` 双检**：两处都要断、都要改，只改一处仍会在第二处退出；断点顺序按 constructor 里的调用顺序排。
- **变体三：检测写在 constructor 里**：`__mod_init_func` 在 `main` 之前跑，`b main` 来不及；用 `process launch -s` 停在入口，提前把断点集合准备好再 `continue`。
- **变体四：arm64e + PAC**：断点地址带签名高位，`br s -a` 报无效；先剥签名再下断，读函数指针时同样要 `ptrauth_strip`，否则算出来的偏移永远是负数。
- **变体五：Swift 符号混淆**：符号形如 `$s6chall4FlagV...`，`nm` 看不懂；用 `image lookup -rn` 的正则按子串搜，或 `swift demangle` 批量还原后再 grep。
- **变体六：`dispatch_once` 只解密一次**：第一次读到的缓冲区是密文，解密后原地覆盖；断在 block 执行之后的使用点，而不是 block 入口，否则永远看到密文。
- **变体七：XPC/NSXPC 分离校验**：主进程只发消息，校验在 helper 里；`ps aux | grep helper` 找到子进程后单独 attach，别在主进程里死磕。
- **变体八：检测 `DYLD_INSERT_LIBRARIES`**：注入即退出；改用 `debugserver` 启动加内存 patch，保持环境变量干净。

## 工具与脚本模板

静态侧先摸清段布局与绑定关系，再决定断在哪里：

    otool -l ./chall | grep -E 'segname|fileoff|initprot'
    dyld_info -bind ./chall | head -30
    nm -m ./chall | grep -iE 'objc|swift'

批量命令，一次跑完「下断 → 运行 → 回溯 → 读内存」：

    lldb -b -o 'br s -n main' -o run -o 'thread backtrace' -o 'register read' -o 'memory read -f x -c 8 $sp' -- ./chall
    lldb -b -o 'process launch -s' -o 'br s -n ptrace' -o 'br s -n sysctl' -o 'br s -n getppid' -o continue -- ./chall
    lldb -b -o 'image lookup -rn check' -o 'image lookup -rn verify' -o 'image list -o -f' -- ./chall

写成命令脚本反复用（`lldb -s chall.lldb -- ./chall`）：

    settings set target.x86-disassembly-flavor intel
    process launch -s
    br s -n ptrace
    br command add -o 'thread return 0' 1
    br s -n sysctl
    continue

按模块与地址定位（ASLR 之后）：

    image list -o -f                       # 取 slide 基准
    image lookup -rn 'check|verify|flag'   # 正则搜符号与函数名
    image lookup -a 0x100003f50            # 运行地址 → 模块 + 偏移
    disassemble --name '-[ViewController verify:]'   # -- 防止方法名被当开关
    br s -a 0x100003f50                    # 换算后的地址下断

按 selector 下断，注意选项不要连写：

    br set -S '-[AppDelegate applicationDidFinishLaunching:]'
    br set -n '-[AppDelegate applicationDidFinishLaunching:]'
    # br set -S -n 这样连写时，-S 会把 "-n" 当成自己的 selector 值，务必分开传参

`script` 里直接做内存读写与 patch：

    script print(lldb.frame.GetFunctionName())
    script v = lldb.frame.FindVariable("buf"); print(v.GetPointeeData(0, 16).ReadRawData(lldb.SBError(), 0, 16).hex())
    script lldb.target.FindFunctions("check")[0].GetSymbol().GetStartAddress().GetLoadAddress(lldb.target)
    script lldb.process.WriteMemory(0x100008000, b"\x1f\x20\x03\xd5", lldb.SBError())

远端与交叉平台：

    lldb-server gdbserver :1234 -- ./chall          # Linux/Android 侧
    lldb -o 'gdb-remote 127.0.0.1:1234'              # 本地接入
    ./debugserver *:1234 -a $(pgrep chall)           # iOS 设备 attach
    lldb -o 'process connect connect://127.0.0.1:1234'

配套的 Frida 批量跟踪（先 LLDB 定位，再批量 hook）：

    frida-trace -U -f com.example.chall -i 'ptrace' -i 'sysctl' -i 'getppid' -i 'objc_msgSend'
    frida -U -f com.example.chall -l hook.js --no-pause
    frida-trace -p $(pgrep chall) -i 'CC_*' -i 'SecKey*'

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `gdb` 报 `not in executable format` | 二进制是 Mach-O，gdb 无 Mach-O 后端 | 换 `lldb` 或 `lldb-server`，不要用 `gdb-multiarch` 硬撑 |
| 进程启动即退出，断点从未命中 | `PT_DENY_ATTACH` 在 constructor 或 dyld 回调里 | `process launch -s` 停在入口，先断 `ptrace` 再继续 |
| `br s -a` 报无效地址 | 用了带 PAC 高位或未加 slide 的地址 | 先 `ptrauth_strip`，或按 `image list -o` 换算 |
| `memory write` 报只读 | `__TEXT` 页受代码签名保护 | 改 `__DATA` 副本，或直接改寄存器与返回值 |
| `task_for_pid` 失败 | 缺 `get-task-allow` 权限，或 SIP 拦截 | 用 `debugserver` 以 root 启动，或重签授权后再调 |
| `objc_msgSend` 断点拖死进程 | 全量命中的调用频率过高 | 改 `-S` selector 断点或加条件，不要断通用入口 |

**验证要点**：同一份输入至少重跑三次，确认 `__DATA` 里取到的缓冲区内容与断点命中次数一致。
再把反调试 patch 逐条去掉复跑：某条去掉后行为不变说明它本来不触发，别把猜想写进题解；去掉后进程秒退，才证明它是必过的门槛。

## 进阶方向

- 用 `SBBreakpoint.SetScriptCallbackFunction` 做无交互 trace，把命中序列写成 JSON 供离线比对。
- 把 LLDB 批处理与 `pytest` 结合，给 crackme 建「输入 → 期望内存」的回归用例。
- 研究 dyld shared cache 的符号恢复，应对系统库函数在本地没有可读二进制的情况。
- 在 arm64e 上练习 PAC 剥离与指针认证，理解断点地址为何要「先还原再下断」。
- 用 `SBCommandInterpreter.HandleCommand` 把 LLDB 命令封装成自定义命令，形成个人题解工作台。

## 参考来源

- LLVM 项目 LLDB 官方文档：命令参考（`breakpoint`、`image`、`memory`、`script`）与 SB API 头文件。
- Apple Developer：Mach-O Runtime Architecture、Code Signing Guide、Kernel Programming Guide 中 `ptrace`/`sysctl` 相关章节。
- LLVM 源码 `tools/debugserver` 与 `lldb/source/Plugins/Process`：gdb-remote 协议与远端调试实现。
- Patrick Wardle《The Art of Mac Malware》：macOS 反调试与检测手法章节。
- Amit Singh《Mac OS X Internals》：Mach-O 格式、dyld 与符号绑定部分。
- Frida 官方文档：`frida-trace`、`Interceptor`、`Module.findBaseAddress` 用法。
