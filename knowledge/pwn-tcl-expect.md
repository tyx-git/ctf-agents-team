---
title: "CTF Pwn - Tcl/Expect 解释器与嵌入式脚本攻击面"
categories: ["pwn"]
topics:
  - "Tcl_Obj 与引用计数"
  - "Tcl 命令替换与求值层级"
  - "Expect 伪终端与 spawn 参数"
  - "解释器沙箱与 C 扩展边界"
signals:
  - "目标暴露 Tcl 脚本、Expect 脚本或 tk 应用"
  - "存在用户可控的 eval/expr/subst 拼接"
  - "崩溃点落在 Tcl_* / TclExecuteByteCode 符号"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Tcl/Expect 解释器与嵌入式脚本攻击面

> **适用版本**：Tcl 8.4 / 8.5 / 8.6 / 9.0，Expect 5.43–5.45.4，Tk 8.6，TclX 与 expectk 扩展
> **最后更新**：2026-12-10
> **覆盖**：Tcl_Obj 引用计数模型、四类求值器与替换顺序、Expect 的 spawn 与 pty 语义、C 扩展回调边界、子解释器沙箱、崩溃复现与审计脚本
> **参考**：Tcl 官方命令手册、Tcl 扩展作者指南、Expect man 页、Safe Tcl 设计说明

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

- 判读一：目标不是单个 ELF，而是 `tclsh`/`wish`/`expect` 驱动的脚本目录，或主程序静态链接了 `libtcl8.6.so`，说明攻击面在解释器层而不是纯 C 逻辑层。
- 判读二：进程名是 `expect`，业务语义却是"上传后处理""设备自动登录"，说明运维把外部输入（文件名、IP、用户名）拼进了求值器。
- 判读三：崩溃栈出现 `TclExecuteByteCode`、`TclNRRunCallbacks`、`Tcl_FreeObj`，说明已经越过脚本层进入对象内存层，可以走 refCount 失配路线。
- 判读四：`strings` 命中 `interp create`、`package require`、`load `，说明存在子解释器或动态加载，逃逸面比单层 `eval` 宽得多。
- 判读五：程序在 `setuid` 下运行却只做了 `unset env`，说明作者把"清环境"当成了沙箱，真实命令集通常原封不动。
- 判读六：`ldd` 里出现 `libexpect`、或进程树里 `expect` 拉起 `ssh`/`telnet`/串口工具，说明控制通道就是攻击入口，而非附属功能。

- 看到 `eval $x` 与 `eval [list ...]` 混用，说明字符串被当脚本二次求值，下一步用 `info body` 找到拼接点，确认注入字符能穿过几层。
- 看到 `subst`、`expr` 里出现裸 `$var` 或未配对的 `[`，说明模板可注入，下一步用 `puts [subst {…}]` 做无副作用探针。
- 看到 `spawn` 的首参来自用户，说明命令串直接进伪终端，下一步分别试 `sh -c`、分号、反引号三种分隔，确认是否经过 shell。

- **最短判定**：能在本地 `tclsh` 里用一行 `puts [info commands]` 复现目标的命令集，就已经把黑盒变成白盒，剩下只需找拼接点。
- **代价判定**：能让 `expr` 里的 `[` 被执行，比在 `eval` 里更值钱，因为多数加固只记得拦 `eval` 和 `exec`。

## 核心知识点

六节按"对象 → 求值 → pty → C 边界 → 沙箱 → 验证"排列，前两节解释为什么脚本层的字符串能变成代码，后四节解释拿到代码执行后如何稳定落地。

### 1. 运行时对象：Tcl_Obj 与引用计数

`Tcl_Obj` 是解释器里唯一的"值"载体，结构只有五个字段：`refCount`、`bytes`、`length`、`typePtr`、`internalRep`。
`bytes`/`length` 是惰性字符串缓存，`length` 为负表示尚未计算；`typePtr` 指向 `Tcl_ObjType`，其中的 `freeIntRepProc`、`dupIntRepProc`、`updateStringProc`、`setFromAnyProc` 决定类型转换与释放行为。
`refCount` 为 0 表示栈上临时对象，`Tcl_IncrRefCount` 之后才允许跨调用持有，`Tcl_DecrRefCount` 归零触发 `TclFreeObj`，此后的任何解引用都是 UAF。
- `Tcl_IsShared(obj)` 即 `refCount > 1`，所有写路径必须先 `Tcl_DuplicateObj` 再改；漏掉这一步会就地改写共享对象，造成跨命令的数据污染。
- 失配一：循环里 `Tcl_IncrRefCount` 之后 `continue` 跳过 `DecrRefCount`，只泄漏不崩，最容易被漏判。
- 失配二：对本来没持有的对象调用 `DecrRefCount`，提前释放；通常在随后的 `Tcl_GetStringFromObj` 上才炸，崩溃点与根因隔了好几层。
- `Tcl_GetStringFromObj` 有副作用：`bytes` 为空时调用 `typePtr->updateStringProc` 重新生成，并把 `typePtr` 重置为 string 类型、释放 `internalRep`；在遍历中调用它，等于把正在使用的类型私有数据释放掉。
- 类型切换就是攻击面：被 UAF 的 `Tcl_Obj` 一旦被重用，攻击者可伪造 `typePtr`，让下一次 `Tcl_FreeObj` 直接调用伪造的 `freeIntRepProc`，把堆破坏升级成函数指针调用。
- `Tcl_NewStringObj(s, -1)` 与 `Tcl_NewStringObj(s, n)` 必须分清：负长度走 `strlen`，若 `s` 不是 NUL 结尾的缓冲区，会越界读并把长度算错。
- 任何 `Tcl_GetXxxFromObj` 转换都会重置 `typePtr`，因此在遍历列表的过程中做类型转换，等同提前释放了列表自己的 `internalRep`。
- `Tcl_ListObjGetElements` 返回的 `objv` 指向列表内部数组，列表被修改或释放后该指针立即悬空，缓存它是最常见的写法错误。
- `Tcl_ConcatObj`/`Tcl_AppendObjToObj` 的共享判断在拼接路径上最易出错：对共享对象直接追加会同时改到调用方持有的副本。
- `Tcl_Preserve`/`Tcl_Release` 与 `IncrRefCount` 不是一回事：跨越可能回调的区间必须 Preserve，否则回调里重入 `Tcl_Eval` 照样让对象悬空。
- 字符串化后 `length` 变为真实字节数，后续 `Tcl_GetString` 不再重算；若外部改了 `bytes` 指向的内容却不更新 `length`，`memcpy` 会按旧长度读。
- `Tcl_Alloc`/`Tcl_Free` 与 CRT 的 `malloc`/`free` 混用会造成堆不匹配，扩展里用 `malloc` 分配再由 Tcl 释放，是跨平台崩溃的经典来源。
- `refCount` 是 `int`：极端长生命周期对象的计数溢出为负后会被当成"共享"，随后被提前释放。
- 检测手段：以 `--enable-symbols=mem` 编译，refCount 越界会直接 panic 并打印对象地址，比盲猜崩溃点快得多。

### 2. 求值层级：字符串、命令与四个求值器

Tcl 没有类型声明，只有两层结构：脚本（用 `;` 或换行分隔的命令序列）与词（命令的每个单词），每个词本质上都只是字符串。
把字符串送进求值器就等于把数据当代码，而 Tcl 提供了四个这样的入口：`eval`、`uplevel`、`subst`、`expr`。
- `eval`：拼接所有参数（按 `concat` 语义）后作为脚本执行；`eval $x` 是最直接的注入，`eval [list $cmd $arg]` 才是安全写法。
- `uplevel`：在指定栈层执行脚本（`#0` 为全局），用来打破命名空间隔离；它同样接受脚本字符串，`uplevel #0 $x` 等价于提权执行。
- `subst`：只做反斜杠、`$` 变量、`[` 命令三类替换，不做词解析与命令分隔，所以"看起来没那么危险"，但对用户模板 `subst $tpl` 依然是完整的命令执行。
- `expr`：未加花括号时先由调用方做一次替换，再由 `expr` 自身的解析器做 `$` 变量、`[` 命令、`"字符串"` 解析，最后按运算符求值；两层替换叠加是历史漏洞高发区。
- 表达式层的注入需要看运算符：替换进来的文本如果含 `+`、`?`、`&&`，会被当成运算符参与求值，从而绕过"只允许数字"的白名单。
- `{*}` 展开：把列表词摊平成多个词，`cmd {*}$userlist` 会改变参数个数，是参数走私与选项注入的放大器。
- 双引号内做变量与命令替换，花括号内一律不替换；`expr {$x}` 与 `expr $x` 的差异正是"单层"与"两层"的区别。
- `open "|cmd"` 通过管道通道调用 shell，`exec` 默认不经 shell 但 `exec sh -c $s` 就绕过了；`socket` 侧没有 shell，可作数据外带通道。
- `if`/`while`/`foreach` 的 body 是普通参数，由解释器在需要时当脚本执行；`proc` 定义本身不求值 body，这一点常被误判成"安全"。
- `string map`、`format`、`regsub` 的替换串不做命令替换，但 `regsub -command` 会把替换结果当命令跑，思路等同于隐式 `eval`。
- `source`、`namespace eval`、`interp eval` 同样接受脚本字符串，审计时要和 `eval` 一起 grep。
- `after`/`vwait` 引入事件循环重入：回调里再次进入求值器，会让本来"一次执行完"的假设失效。
- 判断注入层数看括号：能用 `[` 执行说明还在脚本层，只能影响运算符说明在表达式层，两层都能进说明拼接发生在最外层。
- 最快的判别实验：对同一输入分别喂 `eval`、`subst`、`expr`，只有其中一个报 `invalid command name` 时，就能确定是哪一层在求值。
- `subst -nocommands`/`-novariables` 只做部分替换，常被当成"安全模板"；但 `-nocommands` 只挡 `[`，反斜杠仍能构造出新的 `[`，绕过并非不可能。

### 3. Expect：spawn 的命令语义与伪终端细节

`spawn` 的参数按 `exec` 规则解释：默认不经过 shell，第一个词是要执行的程序，其余是 argv；`spawn sh -c $user` 才引入 shell 语义与命令注入。
`expect` 的模式默认是 glob，`-re` 才是正则，`-ex` 是精确匹配；模式命中后的分支体是脚本，由解释器求值，因此 `expect {pat {eval $x}}` 是一条合法的二次求值链。
- 特殊分支：`timeout`（默认 10 秒，`-timeout -1` 关闭）、`eof`、`full_buffer`（`match_max` 溢出）；漏写 `eof` 分支会让脚本在子进程退出后卡死或抛错。
- `interact` 把控制权交给真实用户，`-o` 只单向、`-i` 指定输入通道；交互期间 `expect` 不再解析输出，是状态错乱的常见来源。
- `send` 写入 pty 主端，`-s` 慢速发送避免被内核缓冲吞掉；`send_user`/`send_error` 走标准输出与标准错误，`send_tty` 直连终端。
- `log_file`/`log_user 0` 控制回显与落盘；`log_file` 的路径若可控，就是一个追加模式的任意文件写入原语。
- pty 侧：`spawn` 走 `openpty`/`posix_openpt` 拿主从对，子进程在 `fork` 之后 `setsid`、`ioctl(TIOCSCTTY)` 之间存在窗口，父进程过早 `send` 会被行规程或缓冲区丢弃。
- `expect_before`/`expect_after` 在每次 `expect` 时隐式生效，用来做全局兜底，也常被用来偷偷执行隐藏逻辑。
- `match_max` 设得过大配合无限输出可耗尽内存；pty 数量耗尽是典型的资源型拒绝服务。
- 参数数组与字符串要分清：`spawn $prog [list $a $b]` 才是两个词，`spawn $prog $a b` 的拼接顺序与预期往往不一致。
- `expect -c` 可以不落盘直接执行脚本，审计时优先找它，因为它绕过了对脚本文件的可读性检查。
- `exp_internal 1` 打开匹配过程的内部日志，能看到每个模式尝试了哪些字符，是复现"匹配不到"的第一手材料。
- `stty` 与 `fconfigure -translation` 会改变行规程（raw/cooked、CR/LF 转换），发送内容的字节数因此与预期不同。
- 子进程退出后仍 `send` 会收到 `SIGPIPE` 或 `EIO`，很多脚本只处理 `eof` 不处理写失败，把错误状态留在不可预期处。
- `expect_user`/`expect_tty` 从终端读，`expect_out(buffer)` 与 `expect_out(0,string)` 记录最近匹配；脚本若把这些变量直接 `eval`，输出侧就变成注入源。
- `spawn -pty`/`-open` 复用已有通道，`-ignore` 丢弃输出；复用通道时旧的 `expect` 匹配状态仍然残留，容易匹配到上一次的输出。
- `close -i`、`wait`、`expect eof` 三者的先后会改变退出码与残留数据，竞态复现时必须把顺序固定下来再统计成功率。

### 4. C 扩展边界：回调签名与生命周期

`Tcl_CreateObjCommand(interp, name, proc, clientData, deleteProc)` 注册对象命令，回调签名是 `int proc(ClientData cd, Tcl_Interp *interp, int objc, Tcl_Obj *const objv[])`，返回值必须是 `TCL_OK` 或 `TCL_ERROR`；`TCL_RETURN`/`TCL_BREAK`/`TCL_CONTINUE` 只在过程体内有意义。
扩展是 Tcl 里唯一能直接踩内存的部分，绝大多数 CTF 目标的崩溃点最终都落在这里，而不是解释器核心。
- 参数校验：`objc` 与 `objv` 的下标完全由脚本控制，缺 `if (objc != 3) { Tcl_WrongNumArgs(...); return TCL_ERROR; }` 就解引用 `objv[2]` 是扩展最常见的越界读。
- `Tcl_GetIndexFromObj` 做表查找，表必须以 `NULL`/`TCL_INDEX_NONE` 结尾且生命周期长于调用；把栈上临时数组传进去，下一次调用就是 UAF。
- 标志位：`TCL_EXACT` 禁止唯一前缀匹配，漏掉它会让 `-re` 与 `-regexp` 混用，形成选项歧义。
- `Tcl_SetResult(interp, str, freeProc)` 的第三参是所有权契约：`TCL_VOLATILE` 会复制，`TCL_STATIC` 表示指针长期有效，`TCL_DYNAMIC` 表示交给 `Tcl_Free` 释放；把栈缓冲区标成 `TCL_STATIC` 是典型悬空。
- `Tcl_SetObjResult(interp, obj)` 会递增 `obj` 的引用计数并接管结果，之后再 `DecrRefCount` 同一个 `obj` 就是双重释放。
- `Tcl_AppendResult` 是 `NULL` 结尾的变参拼接，本身不做格式化；真正把 `%` 当格式符的是 `Tcl_ObjPrintf`、`Tcl_AppendFormatToObj` 一类接口。
- 误用形态仍要记住：老代码把用户串交给内部走 `vsnprintf` 的 `Tcl_AppendResult(interp, user, NULL)` 封装，用户输入里的 `%n`/`%s` 会从栈上取参数，既是信息泄露也是写原语。
- `Tcl_Eval(interp, script)` 把字符串当脚本跑；从 `objv` 取出的用户串不做 `Tcl_ListObjAppendElement` 拼装就直接 `Tcl_Eval`，等于把注入面搬进 C 层。
- 回调重入：命令实现里调用 `Tcl_Eval` 可能再次进入同一命令，任何放在栈上的状态必须 `Tcl_Preserve` 保护，否则重入即 UAF。
- `Tcl_GetStringFromObj` 返回的指针在下一次求值后可能失效，跨调用缓存该指针是扩展崩溃的第一大原因。
- 忘记 `Tcl_ResetResult` 会串味：上一次命令的残留结果被下一次当成正常返回值读走，形成逻辑错误而未必崩溃。
- `deleteProc` 在解释器销毁时执行，若它释放 `clientData` 而别处还持有一份，解释器退出阶段就会出现二次释放。
- `Tcl_RegisterObjType` 注册的 `Tcl_ObjType` 是全局的，多个 `dlopen` 进来的扩展注册同名类型会互相覆盖函数指针。
- `Tcl_CreateExitHandler`/`dlclose` 的顺序决定退出时回调是否指向已卸载的代码，卸载型攻击常从这里起步。
- `Tcl_ObjType` 的 `setFromAnyProc` 返回 `TCL_ERROR` 时必须自己 `Tcl_ResetResult`，否则错误信息与结果对象状态错配，后续命令会读到脏结果。

### 5. 沙箱与限制：子解释器、safe base 与加载面

`interp create -safe` 建子解释器，`interp hide`/`expose`/`alias` 控制命令可见性；隐藏只是从名字表移除，别名仍能把危险命令重新引进来。
`::safe::interpCreate` 在 safe base 之上再包一层，默认剔除 `exec`、`open`、`load`、`source`、`socket`、`file`、`glob`、`exit` 等命令，只留纯计算子集。
- `TCL_SAFE` 是旧实现的编译与运行开关，只能改变默认命令集，不能阻止别名重引入；把安全性寄托在它上面是常见误判。
- `auto_path` 污染：`package require foo` 会在 `auto_path` 的每个目录寻找 `pkgIndex.tcl` 并求值；只要能写其中一个目录，就拿到了脚本执行。
- `load ./evil.so` 走 `dlopen` 并调用包的初始化函数，是绕过所有 Tcl 层过滤的最短路径；safe interp 若没隐藏 `load`，沙箱形同虚设。
- `env` 数组与 `tcl_platform` 提供路径、用户名、编译选项；`info nameofexecutable`、`info library` 直接暴露安装布局。
- 逃逸判据：能执行 `interp slaves` 并看到父解释器，或能 `interp eval` 到 `::safe::` 之外的命名空间，就说明隔离边界已被跨过。
- 加固对照：Tcl 8.7 起 `interp create` 提供更严格的 safe 选项，Tcl 9.0 默认 UTF-8 并收紧隐式转换；老版本上"能跑"不代表"安全"。
- `namespace eval` 与 `upvar` 可以跨命名空间读写变量，`upvar #0` 配合 `set` 能直接改全局状态，绕过子解释器的变量隔离。
- 隐藏命令仍可通过 `info commands *` 反向枚举发现，审计时用 `info commands *` 与 `namespace which` 双向对照。
- `interp limit` 可对子解释器设 `-time`/`-memory` 上限，但默认不启用；未启用的 safe interp 允许无限循环拖垮宿主。
- `encoding` 与 `fconfigure -translation` 的转换在 C 层缓冲，超长行可能触发 `Tcl_UtfToExternal` 的边界问题。
- `interp share`/`interp transfer` 可以共享通道，被共享的 `file2`/`sock` 通道让子解释器间接获得父解释器的 I/O 能力。
- safe base 里仍残留部分 `file` 子命令（如 `file join`、`file dirname`），信息泄露常从这些"无害"命令开始。
- `string is`/`regexp` 的白名单校验可被 NUL 或高位字节绕过；先做 `encoding convertto` 再校验，就会出现"校验的串"与"使用的串"不一致。
- 子解释器里仍可用 `tailcall`、`apply`、`namespace inscope` 触发父层隐藏命令的同义路径，黑名单要按语义而不是按名字写。
- safe interp 通常保留 `puts`/`set`/`list`，可配合 `log_file` 或继承来的通道做低频外带，不必先拿到 `socket`。

### 6. 测试方法：枚举、追踪与崩溃复现

先用 `info commands`、`info procs`、`info args`、`info body` 把可用面摊平，再用 `namespace which` 确认命令的真实来源。
确认求值层之后再做内存实验，否则会把"注入成功"误当成"内存破坏成功"。
- `trace add execution <cmd> {enter leave}` 能打印实际执行的命令文本与参数，是把 `eval` 链可视化最省力的手段。
- `trace add variable x write` 监视关键变量被谁改写，适合定位"值在某处被二次求值"的问题。
- 逐层手拆：对每个候选拼接点写 `puts "L1=[list $x]"`、`puts "L2=[subst $x]"`，比较两者差异即可判断替换发生在第几层。
- 崩溃复现：`gdb -ex run --args tclsh poc.tcl`，在 `TclExecuteByteCode` 下断点，检查 `inst` 指向的指令描述与 `codePtr->refCount`。
- 对象层：在 `Tcl_FreeObj` 下断点并打印 `objPtr->refCount`、`objPtr->typePtr`，出现 `typePtr` 指向已释放内存即确认 UAF。
- 内存调试：`--enable-symbols=mem` 构建会在 refCount 变负、重复释放时 panic，比 ASAN 更早暴露根因。
- 加固复测：用 `MALLOC_PERTURB_` 或 `GLIBC_TUNABLES` 打散堆布局，能稳定复现的才算真漏洞。
- `-DDEBUG` 或 `TCL_MEM_DEBUG` 版本保留对象分配栈，配合 `Tcl_Obj` 地址做交叉比对，能直接给出"谁分配、谁释放"。
- `strace -f -e trace=execve,openat` 观察是否真的起了 `sh`，是区分"命令注入"与"参数注入"的硬证据。
- 脚本侧回归：把 PoC 固化成 `.tcl` 文件用 `tclsh` 跑，避免每次手打命令引入转义差异。
- 差分测试：同一 PoC 在 8.6 与 9.0 上各跑一次，行为差异往往直接指出是哪一层替换规则变了。
- `expect -d` 的输出包含每一步的 pty 读写，复现竞态类问题时先开它再改超时。

## 攻击链与解题流程

五步按"面 → 层 → 串 → 逃 → 稳"推进，每步都可能因为判错层数而回退，回退成本最高的是 Step 3。

### Step 1：确认解释器与命令面

**目的**：判定目标是否由 Tcl/Expect 驱动，以及脚本是否可读、可枚举。
**命令**：`file ./svc; strings -a ./svc | grep -i -E 'tcl|expect'`，能起 `tclsh` 时执行 `puts [info commands]`。
**失败分支**：静态链接且剥离脚本时改走 `strace -e trace=openat,execve`，从 `openat` 的路径还原脚本目录。

### Step 2：定位求值层与可控字符

**目的**：找到外部输入进入 `eval`/`uplevel`/`subst`/`expr` 的拼接点，并确定穿过了几层替换。
**命令**：`grep -n -E 'eval|uplevel|subst|expr' *.tcl`，再用 `trace add execution eval enter` 观察真实入参。
**失败分支**：脚本被包进 `tclIndex` 或加密时，用 `rename eval __oe; proc eval args {puts $args; uplevel 1 __oe {*}$args}` 打桩。

### Step 3：把注入变成可用原语

**目的**：从"能执行 `[expr 1+1]`"推进到读文件、起进程或泄露地址。
**命令**：`set f [open /flag r]; puts [read $f]`，受限时退化为 `[glob /f*]` 或 `[exec id]`。
**失败分支**：`open`/`exec` 被隐藏时改走 `load`、`package require`、`source`，或直接打 `Tcl_Eval` 的 C 层入口。

### Step 4：沙箱逃逸或内存破坏

**目的**：在 safe interp 或受限命令集下取得宿主能力，或把 refCount 失配转成代码执行。
**命令**：枚举 `interp slaves`、`info commands *`、`array names env`；内存路线用 `poc.tcl` 反复触发 UAF 并观察崩溃地址。
**失败分支**：无逃逸面时回到 Step 2 找 C 扩展的 `objc` 越界，扩展通常不在沙箱内。

### Step 5：稳定化与取证

**目的**：让 PoC 在远端稳定复现，并产出 flag 与可复盘的证据链。
**命令**：`for i in $(seq 1 50); do ./run.sh > out.$i 2>&1; done`，统计成功率后再收敛堆布局。
**失败分支**：成功率低于三成时先固定 `MALLOC_PERTURB_` 与 pty 缓冲，再谈写 exploit。

## 常见变体与绕过

- **花括号绕过**：`expr {$x}` 只做一层替换，`subst {$x}` 会再解一次，形成双层求值；判据是同一输入在 `expr` 下报语法错、在 `subst` 下却执行。
- **`{*}` 参数走私**：`cmd {*}$userlist` 把列表摊平成多个词，可追加 `-f` 或改写目标路径；判据是参数个数随输入变化。
- **`open |cmd` 管道**：`open "|$user" r` 经 shell 起进程，`exec` 却未必；判据是 `strace` 里出现 `execve("/bin/sh")`。
- **`package require` 劫持**：写一个 `pkgIndex.tcl` 到 `auto_path` 首位，`require` 时被求值；判据是 `set auto_path` 里出现可写目录。
- **`load` 直载**：`load ./x.so` 触发 `dlopen` 与初始化函数，完全跳过 Tcl 层过滤；判据是 safe interp 里 `info commands load` 仍非空。
- **`interp alias` 复活**：隐藏命令被别名到新名字，`hide` 变成摆设；判据是 `interp aliases` 里出现与隐藏命令同语义的新名。
- **pty 竞态**：`spawn` 返回后立即 `send`，数据在 `setsid`/`TIOCSCTTY` 窗口内丢失或被行规程改写；判据是加 `after 100` 后行为变化。
- **refCount 双降**：两条路径都对同一 `Tcl_Obj` 调 `DecrRefCount`，先释放后使用；判据是 `--enable-symbols=mem` 下报 refCount 变负。

## 工具与脚本模板

- 常用工具与关键参数：
    - `tclsh`：交互式验证拼接点，`-encoding utf-8` 固定编码，避免中文路径误判。
    - `expect -d`：打开内部调试输出，能看到模式匹配与 pty 读写的全过程。
    - `info` 族：`info commands`/`info body`/`info args`/`info level`，用一行命令摊平可用面。
    - `trace` 族：`trace add execution` 跟踪命令、`trace add variable` 跟踪写，定位二次求值。
    - `gdb --args tclsh poc.tcl`：在 `TclExecuteByteCode`、`Tcl_FreeObj` 下断点看 `inst` 与 `refCount`。
    - `valgrind --tool=memcheck`：无调试符号时定位非法读写与重复释放。
    - `MALLOC_PERTURB_=165`：打散堆布局，验证 PoC 是否依赖固定地址。
    - `strace -f -e trace=execve,openat`：确认是否真的起了 shell、打开了哪些路径。
    - `strings -a` 配 `grep -E 'eval|subst|spawn|package require'`：静态扫描脚本与二进制里的求值点。
    - `rename` + `proc` 包装：在脚本层给原命令打桩，打印入参后 `uplevel` 回原实现。
    - `socat - EXEC:./svc,pty`：给 expect 脚本喂构造输入，同时保留伪终端语义。
    - `ltrace -e Tcl_*`：动态跟踪扩展调用的 Tcl API，直接看到哪个命令调了 `Tcl_Eval`。

```
# 打桩：记录 eval/spawn 的真实入参
rename eval __orig_eval
proc eval args {
    puts stderr "EVAL: $args"
    uplevel 1 __orig_eval {*}$args
}
rename spawn __orig_spawn
proc spawn args {
    puts stderr "SPAWN: $args"
    uplevel 1 __orig_spawn {*}$args
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `eval` 里加了引号仍执行 | 引号只做词分组，不做二次转义 | 改用 `eval [list ...]` 或 `{*}` 显式展开 |
| `expr` 报 `invalid bareword` | 裸变量被替换成含运算符的字符串 | 加花括号 `expr {$x}`，结果再 `list` 一次 |
| 崩溃点落在 `Tcl_GetStringFromObj` | 上游 `DecrRefCount` 已释放对象 | 持有路径成对 Incr/Decr，用内存调试构建复现 |
| `spawn` 后第一次 `send` 丢失 | pty 尚未在子进程侧建立会话 | 先 `expect` 到提示符再 `send`，或加 `after` 等待 |
| safe interp 里仍能读文件 | `open` 被别名或 C 扩展重新注册 | 用 `info commands *` 反查后逐个 `interp hide` |
| `package require` 找不到包 | `auto_path` 顺序不对或 `pkgIndex.tcl` 缺失 | 打印 `set auto_path`，确认目录存在且可读 |

- 验证：注入点定位后先构造"只回显不执行"的探针（`[format %s A]`），确认替换层数再上真命令。
- 验证：每个 PoC 至少在 `--enable-symbols=mem` 与普通构建下各跑一次，行为一致才算稳定。
- 验证：沙箱逃逸结论必须给出 `interp slaves` 或 `info commands` 的前后差异，不接受"感觉能逃"。
- 验证：远端成功率要有样本数，低于 30/50 时先查 pty 竞态而不是怀疑 exploit 逻辑。
- 验证：任何"沙箱绕过"结论都要在干净环境重跑一次，排除上一次运行留下的 `pkgIndex.tcl` 或 `.tcl` 残留。

## 进阶方向

- Tcl 9.0 全面 UTF-8 化改变了 `string length`/`string index` 的字节语义，长度校验类扩展是否因此出现新的越界？
- `Tcl_ObjType` 的 `setFromAnyProc` 仍会调用命令，能否用它构造可重入的对象释放窗口？
- `match_max` 与 `full_buffer` 分支在超大输出下如何与内存破坏互相放大？
- `Tcl_Preserve`/`Tcl_Release` 的成对性在扩展里普遍缺失，能否写静态检查器批量定位？
- `interp hide` 只删名字表，能否通过 `namespace children` 与别名图恢复出完整能力？
- `package require` 的版本比较走 `package vcompare`，能否用版本串注入运算符？
- 字节码编译器 `TclCompileScript` 的超长脚本回退路径是否会泄漏对象或残留共享引用？
- pty 层能否用 `TIOCSTI`（在允许的平台上）把输入推回终端，从而绕过 expect 的模式匹配？

## 参考来源

- Tcl 官方命令手册（`eval`、`subst`、`expr`、`interp`、`trace` 各页）
- Tcl 扩展作者指南与 `Tcl_Obj` 引用计数章节
- Expect 官方 man 页（`spawn`、`expect`、`interact`、`log_file`）
- Safe Tcl 包设计说明与 `interp create -safe` 行为描述
- Tcl 内存调试构建说明（`--enable-symbols=mem`、`TCL_MEM_DEBUG`）
- Tcl 字节码编译器与 `TclExecuteByteCode` 指令表相关文档
