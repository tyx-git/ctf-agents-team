---
title: "CTF Pwn - iOS 沙箱逃逸与内核攻击面"
categories: ["pwn"]
topics:
  - "sandbox profile 与 entitlement 权限模型"
  - "Mach IPC 端口与 launchd 命名空间"
  - "IOKit external method 校验缺陷"
  - "PAC/PPL 约束与数据面利用"
  - "越狱链阶段与 CTF 静态分析路径"
signals:
  - "附件是 .ipa/.app 或裸 Mach-O，含 Info.plist 与 _CodeSignature"
  - "codesign -d --entitlements 输出含 com.apple.private.* 或 platform-application"
  - "二进制链接 IOKit.framework 并调用 IOConnectCallStructMethod"
  - "启动脚本出现 bootstrap_look_up 或 xpc_connection_create_mach_service"
  - "沙箱 profile 中出现 (deny file-read-data) 或 sandbox_extension_consume"
  - "题面关键词为 sandbox escape、tfp0、PAC bypass、kernel r/w"
  - "崩溃日志停在 pacia/autia 指令并报 EXC_BAD_INSTRUCTION"
  - "提供了 launchd plist 或 com.apple.<name> 形式的 Mach service 名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - iOS 沙箱逃逸与内核攻击面

> **适用版本**：iOS 12–18 / XNU 6153–11215（arm64 与 arm64e）；PAC 自 A12 起默认启用，PPL 自 A9/A10 起介入页表保护，沙箱 profile 与 entitlement 命名随大版本微调
> **最后更新**：2026-12-13
> **覆盖**：Seatbelt profile 与 entitlement、Mach 端口与 launchd、IOKit external method、PAC/PPL/KTRR 约束、越狱链阶段、Mach-O/ipa 静态分析与真机验证
> **参考**：Apple 开源 xnu、Apple Developer Entitlements 文档、Project Zero 博客、palera1n、kfd、ipsw、NVD CVE-2023-32434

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

### 判读判据

- 看到 `.app` 里有 `Info.plist` 且 `codesign -d --entitlements :-` 不含 `com.apple.private.security.container-required` → 说明应用仍被关在容器里，逃逸第一步是找容器外的可写/可读路径。
- 看到 entitlement 含 `platform-application` → 说明二进制按平台程序处理，加载的是更宽松的 profile，优先直接测目标文件路径。
- 看到 `com.apple.private.security.no-container` 或 `container-required=false` → 说明容器约束被关闭，可以枚举 `/private/var/mobile` 与 `/private`。
- 看到 `dynamic-codesigning` → 说明 JIT 页可写可执行，用户态 shellcode 路线可行，但仅限于非 PAC 保护的页。
- 看到导入 `task_for_pid` 且带 `task_for_pid-allow` → 说明能拿任意进程的 task port，直接读目标进程内存即可，不必碰内核。
- 看到 `IOConnectCallStructMethod` 的 `structureInputSize` 来自 `NSData.length` → 说明内核侧 external method 的参数长度完全由用户控制，重点查边界校验。
- 看到崩溃停在 `pacia`/`autia` 且目标地址高位异常 → 说明 PAC 校验失败，伪造函数指针不可行，必须转数据面。
- 看到 panic 字符串含 `pmap`/`PPL` → 说明尝试改页表或代码签名结构，被 PPL 拦下，路线需要重选。
- 看到设备存在 `/var/jb` 或 `bootstrap` 目录 → 说明已装 Procursus 系越狱，可直接用现成注入框架，不必自己打内核。
- 看到题目只给 Mach-O 而没有内核组件 → 说明是用户态沙箱题，重点在 entitlement 与 profile，别去找内核漏洞。

### 决策路线

- 看到 `platform-application` → 先直接读目标文件，成功即结束，不要做内核。
- 看到 `task_for_pid-allow` → 用 task port 读目标进程内存，flag 常在别的进程或 SpringBoard 里。
- 看到 profile 里 `(deny file-read*)` 但允许 `mach-lookup` → 通过被允许的 Mach 服务做代理读取，而不是硬碰文件规则。
- 看到 external method selector 很多 → 先枚举 `0..N` 与 scalar/struct 组合，找没做上界检查的入口。
- 看到目标为 arm64e → 先假设所有函数指针受 PAC 保护，优先找引用计数、凭证、长度字段这类数据面缺陷。
- 看到二进制导出 `sandbox_extension_issue_file` → 尝试构造 extension token 字符串绕过路径检查，这是常见误配。
- 看到题目跑在模拟器 → 沙箱基本不生效，结论不能外推到真机，必须先确认运行环境。

### 补测清单（按序执行，命中即止）

1. `plutil -p Info.plist` 看 `CFBundleExecutable`、URL scheme、`LSEnvironment`，确认入口与启动参数。
2. `codesign -d --entitlements :- Payload/App.app` 导出 entitlement 全集，标出 `private` 与 `platform` 两类。
3. `otool -L Payload/App.app/App` 确认是否链接 IOKit、libSystem、Security，判断攻击面类型。
4. `strings -a App | grep -E "com\.apple\.|/private/var"` 搜服务名与路径，列出候选。
5. 越狱设备上 `frida-trace -U -i "IOConnect*"` 观察真实 selector 与参数长度。
6. 进程内调用 `sandbox_check(getpid(), "file-read-data", SANDBOX_FILTER_PATH, path)` 复现拒绝点，确认是沙箱而非权限位。

## 核心知识点

### 沙箱模型：Seatbelt profile 与 entitlement

- iOS 沙箱由 `Sandbox.kext` 通过 MACF 钩子实现，`open/stat/mach_lookup/network` 等操作最终都走 `sb_evaluate`，策略来自编译进 `/System/Library/Sandbox/Profiles/*.sb` 的 profile。
- 应用默认从 `(deny default)` 起步，再按 entitlement 与 profile 逐条 `(allow ...)`；不存在"默认允许"的路径。
- 关键 entitlement：`com.apple.private.security.container-required`（false 才脱离容器）、`com.apple.private.security.no-container`、`platform-application`、`get-task-allow`、`dynamic-codesigning`、`com.apple.private.amfi.can-execute-cdhash`。
- `platform-application` 让进程走 `platform.sb`，文件读取面显著放宽，但对系统卷的写仍是 `(deny file-write*)`。
- 容器路径在 `/private/var/mobile/Containers/Data/Application/<UUID>/`，UUID 与 bundle id 的映射写在 `.com.apple.mobile_container_manager.metadata.plist`。
- `sandbox_extension_issue_file` 由有权限的进程签发 token，接收方 `sandbox_extension_consume` 后临时获得对特定路径的访问权，token 是 base64 字符串。
- token 内含路径与操作类型，若消费端不重新校验路径（历史缺陷模式），拼接 `com.apple.app-sandbox.read:/private/var/...` 就能越权。
- 沙箱拒绝的 errno 不同：文件操作多为 `EPERM`，Mach lookup 失败是 `KERN_FAILURE`，网络是 `EPERM`，看返回值能反推被哪条规则拦。
- `ls -lO` 里的 `restricted` 与 `com.apple.rootless` 属于 SIP 层，不是沙箱层，混用会把问题定位错。
- 模拟器几乎不启用内容沙箱，真机才能复现拒绝行为，题目环境必须明确是设备还是 simulator。

### Mach IPC：端口权限与 launchd 命名空间

- Mach IPC 以端口为单位，`mach_msg` 的 `msgh_bits`、`msgh_remote_port`、`msgh_local_port` 决定方向；port right 分 SEND、SEND_ONCE、RECEIVE、SET。
- launchd 是 bootstrap 服务的命名空间，客户端 `bootstrap_look_up("com.apple.foo")` 拿 send right，服务端 `bootstrap_check_in` 注册名字。
- 拿到特权服务的 send right 就等于获得该服务全部接口，沙箱只检查 `mach-lookup` 的名字，不检查后续消息内容。
- MIG 生成的 stub 按 `msgh_id` 分发，服务端 `_Xfoo` 函数里常见缺参数校验，是 IPC 类漏洞的高发区。
- `task_for_pid` 需要 `task_for_pid-allow`，或 root 且 `taskgated` 放行；`processor_set_tasks` 需要 `com.apple.system-task-ports`。
- 拿到 task port 后 `mach_vm_read_overwrite`/`mach_vm_write` 可直接读写目标地址空间，这是最短的跨进程读取链。
- XPC 是 Mach 之上的封装，`xpc_connection_create_mach_service` 配 `XPC_CONNECTION_MACH_SERVICE_LISTENER` 建服务端。
- 服务端惯用 `xpc_connection_get_pid` + `SecCodeCopyGuestWithAttributes` 校验客户端签名，校验缺失就等于任意进程可调用。
- XPC 消息体是 plist 字典，`xpc_dictionary_get_string`/`get_data` 不校验长度，历史多次出现越界与类型混淆。
- profile 里的 `(allow mach-lookup (global-name "com.apple.foo"))` 就是逃逸地图：允许列表即攻击面清单。

### IOKit 用户客户端与 external method

- 用户态通过 `IOServiceOpen(service, task, type, &conn)` 打开用户客户端，再用 `IOConnectCallScalarMethod`/`IOConnectCallStructMethod` 按 selector 调内核。
- 新式驱动用 `IOExternalMethodDispatch` 表，每个 selector 声明 `checkScalarInputCount`/`checkStructureInputSize`；老式 `externalMethod` 手写 `switch` 更容易漏校验。
- `IOConnectCallStructMethod` 的 `structureInput` 走 OOL（out-of-line）内存描述符，长度由用户传入，内核侧按结构体解释。
- 常见缺陷一：selector 未做上界检查，越界读函数指针表，可劫持调用目标。
- 常见缺陷二：`structureInputSize` 与内核 `sizeof(struct)` 不一致，内核按结构体读就越界读，按 `InputStructCnt` 写就越界写。
- `IOConnectCallScalarMethod` 的 scalar 个数有固定上限，超长会被截断而非报错，容易误判"没写进去"。
- `IOConnectTrap*` 系列可传函数指针（需 entitlement），是历史逃逸原语之一，现代设备上被 PAC 与权限双重限制。
- `IOUserClient::clientClose`/`terminate` 的释放顺序错误会产生 UAF，配合反复 `IOServiceOpen` 可以喷溅占位。
- 崩溃栈含 `IOUserClient::externalMethod` 说明参数校验缺失在用户客户端层，优先反编译对应 `externalMethod`。
- `ioreg -l -c <IOClass>` 列出服务属性，`ioclasscount` 统计实例数，两者结合可判断哪类对象可被大量创建。

### 内核攻击面与 PAC/PPL/KTRR 约束

- XNU 的攻击面分四类：BSD syscall（`sysent` 表）、Mach trap（`mach_trap_table`）、IOKit external method、驱动自定义 `ioctl`/`sysctl`。
- `sysent` 表项含 `sy_call` 函数指针，KASLR 下必须先泄露内核基址；常见泄露源是 `proc`/`task` 结构里的内核指针。
- A12 及以后 arm64e 启用 PAC：函数指针与返回地址用 `PACIA/PACIB/PACIZA` 签名，密钥 A/B 分离，`retab` 校验失败直接 `EXC_BAD_INSTRUCTION`。
- PPL（Page Protection Layer）保护页表与代码签名相关页，内核态也不能随意改 `pmap`；KTRR 在 A10+ 上把内核代码段设为只读。
- 因此现代利用链以数据面为主：改 `proc->p_ucred`、`proc_ro` 或 `task->map`，而不是改代码或函数指针。
- 提权到 root 只需改 `ucred.cr_uid/cr_ruid/cr_svuid`；逃出沙箱则要清 `cr_label` 中的 sandbox 槽位或改 `proc->p_csflags`。
- `cs_enforcement_disable`、`proc_csflags`、`cs_platform_binary` 三个字段决定代码签名是否被强制，是越狱 patch 的常见目标。
- KASLR 与 PAC 都依赖信息泄露；CTF 常直接给 `tfp0`（pid 0 的 task port）或一条读原语，让你跳过泄露阶段。
- AMFI 与 sandbox 是两层：AMFI 管代码签名，sandbox 管资源访问，改了 AMFI 不代表能读任意文件。
- 真机 panic 会落盘到 `/private/var/.../panic.log`，题目附崩溃日志时先看 `panic` 字符串与 `Debugger` 行。

### 越狱链的阶段划分

- 阶段 0：bootrom 漏洞（checkm8 覆盖 A5–A11）提供 DFU 级代码执行，决定能否做无签名引导。
- 阶段 1：用户态代码执行，靠开发者证书、企业证书或 CoreTrust 类绕过投放 exploit。
- 阶段 2：内核代码执行，目标是拿到 `tfp0`；常见漏洞类型是 UAF 与 OOB，`kfd` 把 `physpuppet`/`landa` 等原语封装成库。
- 阶段 3：内核补丁，patch `amfi`、`sandbox`、`cs_enforcement_disable`，并把根卷 remount 成可写。
- 阶段 4：用户态工具链，部署 Procursus/bootstrap 与 `ellekit`，此后用 tweak 注入扩展功能。
- 越狱检测会查 `/var/jb`、`/Applications/Sileo.app`、`fork` 行为与 `dyld` 镜像列表；CTF 里通常不设检测，不必专门绕过。
- A12+ 设备没有 bootrom 漏洞，链条变成"内核漏洞 + 签名绕过"，更长，题目一般只截取其中一段。
- CTF 常见简化一：已给 root shell，只要求"逃出当前 App 沙箱读 flag"，此时只需 profile/entitlement 层。
- CTF 常见简化二：给一个含漏洞的内核扩展或模拟驱动，要求写 PoC 触发 panic 或读内核内存，重点在参数校验。

### CTF 中的静态分析与最小复现

- 拿到 `.ipa` 先 `unzip`，真正的二进制与资源在 `Payload/<App>.app/` 下，别对着压缩包直接 `strings`。
- `otool -l` 看 `LC_LOAD_DYLIB`、`LC_CODE_SIGNATURE` 与 `LC_ENCRYPTION_INFO`；`cryptid=1` 表示加密，需要先脱壳才能静态分析。
- `codesign -d --entitlements :-` 导出 entitlements，`codesign -dv --verbose=4` 看 TeamID 与 `flags=0x...`。
- `ldid -e` 可读签名，`ldid -S` 可重签，越狱环境里常用它给注入的 dylib 补签名。
- `class-dump`/`jtool2 --dump` 恢复 Objective-C 类与方法名，快速定位 `NSFileManager`、`IOKit` 调用点。
- `frida -U -f <bundleid> -l hook.js` 动态挂钩，`frida-trace -U -i "open*"` 直接看被拒绝的路径。
- `sandbox_check(pid, "file-read-data", SANDBOX_FILTER_PATH, path)` 在进程内查询某操作是否允许，是验证 profile 的最快手段。
- 设备端口映射用 `iproxy 2222 22`，再 `ssh root@localhost -p 2222` 登录；`ipsw` 可解包固件拿系统 dylib 对照。
- 若题目给的是 macOS 上的 simulator，路径、entitlement、profile 全不同，必须先确认运行环境再下结论。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 已给 root shell | `id` 为 0，但仍读不到目标文件 | 判定为沙箱层问题，查 profile 与 `cr_label` |
| entitlement 宽松 | 有 `platform-application` | 直接尝试路径读取，多数题到此结束 |
| 只有 Mach 服务可用 | profile 允许 `mach-lookup` | 枚举服务 selector，找缺鉴权的接口 |
| 有 IOKit 链接 | `otool -L` 含 IOKit | 枚举 `IOServiceOpen` 与 selector，查参数校验 |
| 给了内核读原语 | 题面写明 `tfp0` | 直接走数据面改 `ucred`/`cr_label` |
| 只有崩溃日志 | panic 含 `pmap`/`PPL` | 说明路线被 PPL 拦，转数据面 |

## 攻击链与解题流程

### Step 1 判定题目层级与运行环境

**目的**：先确定是用户态沙箱题、IPC 题还是内核题，避免在错误层级上浪费时间。

**命令**：

```text
plutil -p Payload/App.app/Info.plist | head -40
otool -L Payload/App.app/App
codesign -dv --verbose=4 Payload/App.app
uname -a
```

**失败分支**：若 `otool` 报 `is not an object file`，说明拿到的是加密的 App Store 包，先用 `ipsw`/脱壳工具处理；若 `codesign` 报 `code object is not signed at all`，说明是重打包样本，entitlement 需从 `embedded.mobileprovision` 与 `_CodeSignature` 反推。

### Step 2 导出 entitlement 与沙箱 profile

**目的**：把"能做什么"列成清单，直接决定后续攻击面选择与是否根本不需要内核。

**命令**：

```text
codesign -d --entitlements :- Payload/App.app
codesign -d --entitlements :- --xml Payload/App.app | plutil -p -
ldid -e Payload/App.app/App
strings -a Payload/App.app/App | grep -E "com\.apple\.|/private/var"
```

**失败分支**：entitlement 为空时，转去看 `Info.plist` 的 `LSEnvironment` 与 `DVTSimulatorLaunchEnvironment`；若设备上已越狱，直接 `ldid -e /var/containers/Bundle/Application/<UUID>/App.app/App` 读安装后的真实签名。

### Step 3 选择攻击面并验证可达性

**目的**：在文件路径、Mach 服务、IOKit 客户端三者中选一条能被当前 entitlement 触达的路。

**命令**：

```text
frida-trace -U -f com.example.app -i "open*" -i "mach_msg" -i "IOConnect*"
# 设备侧验证
ioreg -l -c AppleVulnUserClient | head
```

**失败分支**：若 `frida-trace` 看不到任何 `mach_msg`，说明进程被 `ptrace` 拒绝或未越狱，改用 `sandbox_check` 在进程内自测；若 `ioreg` 报 `not found`，说明目标服务未加载，需要先 `launchctl kickstart` 对应 daemon。

### Step 4 构造原语并逐级验证

**目的**：把"可触达"变成"可控读/写"，并在每一级留下可复现的观测点。

**命令**：

```text
# 用户态先验：确认目标文件在沙箱内不可读
python3 -c "open('/private/var/mobile/flag.txt').read()"
# 记录 EPERM 后，再用 extension token / Mach 代理重试
```

**失败分支**：若异常从 `EPERM` 变成 `ENOENT`，说明路径被 chroot 或容器重定向，先 `getcwd`/`realpath` 确认实际路径；若直接 SIGKILL，说明被 `amfi` 或 `cs` 策略终止，检查是否用了未签名的可执行页。

### Step 5 取 flag、恢复现场并留存证据

**目的**：拿到 flag 的同时让设备保持可用，避免重启或 panic 导致评分失败。

**命令**：

```text
cat /private/var/mobile/flag.txt
# 恢复：卸载注入的 dylib、删除 /var/jb 下的测试文件
launchctl list | grep -i test
```

**失败分支**：若提权后仍读不到，确认是 DAC（`ls -le` 看 ACL）还是沙箱（`sandbox_check` 返回 deny）；若进程一退出就 panic，说明改过的 `ucred` 引用计数未恢复，按原始值写回再退出。

## 常见变体与绕过

- **entitlement 误配**：`platform-application` 被打进普通 App；判据是 `sandbox_check` 对 `/private/var` 路径返回 allow。
- **容器关闭**：`container-required=false`；判据是 `NSHomeDirectory()` 返回 `/var/mobile` 而非容器 UUID 路径。
- **extension token 伪造**：拼接 `com.apple.app-sandbox.read:/path`；判据是 `consume` 返回非 0 句柄且随后 `open` 成功。
- **Mach 服务缺鉴权**：服务端只查 `mach-lookup` 不查客户端签名；判据是用任意进程连接仍返回 `KERN_SUCCESS`。
- **XPC 字段长度**：`xpc_dictionary_get_string` 直接 `strcpy`；判据是超长字符串触发 panic 或越界读。
- **IOKit selector 越界**：`switch(index)` 无 default 校验；判据是传入 `0xffff` 后 panic 栈落在 `externalMethod`。
- **结构体大小不匹配**：内核按 `sizeof` 读，用户传更短；判据是短包触发内核读到相邻对象字段。
- **clientClose UAF**：关闭连接后对象仍被引用；判据是反复 open/close 后 `IOServiceOpen` 返回已释放对象。
- **task_for_pid 直读**：拿到 `task_for_pid-allow`；判据是 `task_for_pid` 对 SpringBoard 返回 0。
- **PAC 数据面**：不改函数指针，改 `ucred`；判据是 `id` 变 0 而没有任何 `EXC_BAD_INSTRUCTION`。
- **模拟器假象**：`simctl` 环境沙箱关闭；判据是同一路径在真机上返回 `EPERM`。

## 工具与脚本模板

- `codesign -d --entitlements :-`：导出 entitlement，`--xml` 便于 `plutil` 解析。
- `ldid -e` / `ldid -S`：读写签名与 entitlement，越狱环境重签注入库的必备工具。
- `otool -l` / `otool -L`：看加载命令与依赖库，判断是否链接 IOKit、Security。
- `jtool2 --dump` / `class-dump`：恢复 ObjC 类与方法名，定位敏感调用。
- `plutil -p`：把 plist 转成可读结构，看 `Info.plist` 与容器元数据。
- `frida -U` / `frida-trace`：动态挂钩，`-i "IOConnect*"`/`-i "open*"` 观察参数。
- `objection -g <bundleid> explore`：无脚本快速看文件系统与 keychain 访问。
- `iproxy 2222 22` + `ssh`：把设备 22 端口映射到本机，便于传工具。
- `ipsw`：解包与解析 IPSW，取系统 dylib、dyld shared cache 做对照。
- `ioreg -l -c <IOClass>`：枚举 IOKit 服务与属性，确认 selector 入口存在。
- `ideviceinstaller` / `xcrun simctl`：真机与模拟器安装、启动、日志采集。
- `lldb` + `debugserver`：真机调试，`process connect connect://...` 附加进程。
- `nm -m` / `strings -a`：找导出符号与硬编码路径、服务名。
- `sandbox_check`（libsandbox）：进程内查询某操作是否被允许，验证 profile 的最快手段。

```bash
# 依赖：macOS 自带 unzip/plutil/codesign/otool；ldid 需另行安装
set -e
APP="$1"
unzip -q -o "$APP" -d /tmp/ios_app
BIN=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' \
      /tmp/ios_app/Payload/*.app/Info.plist)
echo "== binary: $BIN =="
otool -L "/tmp/ios_app/Payload/"*.app/"$BIN"
codesign -d --entitlements :- "/tmp/ios_app/Payload/"*.app 2>/dev/null | plutil -p -
otool -l "/tmp/ios_app/Payload/"*.app/"$BIN" | grep -A4 LC_ENCRYPTION_INFO
```

```python
# 依赖：仅标准库；从 Mach-O 中提取 entitlement 与路径候选
import re, sys
data = open(sys.argv[1], "rb").read()
pat = re.compile(rb"(com\.apple\.[A-Za-z0-9._\-]{3,80}|/private/var/[A-Za-z0-9._/\-]{3,120})")
seen = []
for m in pat.finditer(data):
    s = m.group().decode("utf-8", "ignore")
    if s not in seen:
        seen.append(s)
print("\n".join(seen[:200]))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `open` 返回 `EPERM` 但目录可列 | 沙箱只 deny 了 file-read-data | 用 `sandbox_check` 确认操作类型，换 allowed 的读取路径 |
| `codesign` 导出 entitlements 为空 | 样本被重打包或签名被剥离 | 从 `embedded.mobileprovision` 与安装后二进制重新导出 |
| 静态分析全是加密段 | App Store 包 `cryptid=1` | 先在越狱设备脱壳，再做 `otool`/IDA |
| 模拟器上一切正常，真机失败 | simulator 不启用内容沙箱 | 全部结论以 arm64 真机为准 |
| 伪造函数指针直接崩 | arm64e 的 PAC 校验返回地址 | 转数据面，改 `ucred`/`cr_label` 而非代码指针 |
| 改了 `ucred` 后进程退出 panic | 引用计数或 `cr_label` 未恢复 | 保存原值，退出前逐字段写回 |
| `IOConnectCallStructMethod` 总返回 `kIOReturnBadArgument` | 结构体大小或 selector 不匹配 | 用 `IOConnectCallScalarMethod` 逐 selector 试探，再对齐 `sizeof` |

- 验证：`sandbox_check` 对目标操作返回 allow 且实际 `open` 成功，才算沙箱层被绕过。
- 验证：`codesign -d --entitlements :-` 导出的清单与运行时进程的 entitlement 一致，才算静态结论可靠。
- 验证：`task_for_pid` 返回 0 且能 `mach_vm_read` 到目标进程已知字符串，才算拿到 task port。
- 验证：`id` 输出 `uid=0` 后仍能读到目标文件，才算同时突破 DAC 与沙箱。
- 验证：进程退出、设备重启后不产生 panic，才算收尾干净。

## 进阶方向

- 对比 iOS 15/16/17 的 `application.sb` 差异，量化每条 `(allow ...)` 的收敛趋势，找出仍然过宽的规则。
- 研究 `sandbox_extension_consume` 的 token 结构，验证路径字段是否可被构造为 `..` 或符号链接绕过。
- 在 arm64e 上枚举可用签名 gadget（`pacibsp`/`autibsp` 之后的 `ret`），评估不依赖数据面的 JOP 可行性。
- 用 `kfd` 的 `physpuppet`/`landa` 原语做最小 PoC，测量不同 iOS 小版本上的成功率与 panic 率。
- 复现 `IOExternalMethodDispatch` 漏掉 `checkStructureInputSize` 的驱动，测出"短包越界读"能泄露多少相邻字段。
- 分析 XPC 服务的客户端校验实现，对比 `SecCodeCopyGuestWithAttributes` 与仅查 pid 的差别。
- 把 panic log 与 `msgsend` 日志关联，建立从崩溃栈反推攻击面的判读表。

## 参考来源

- Apple 开源 XNU 内核源码镜像——https://github.com/apple-oss-distributions/xnu （访问于 2026-12-13）
- Apple Open Source 发布页（含 Security、libsandbox 等组件）——https://opensource.apple.com/ （访问于 2026-12-13）
- Apple Developer：Entitlements 文档——https://developer.apple.com/documentation/bundleresources/entitlements （访问于 2026-12-13）
- Google Project Zero 博客（iOS 与沙箱逃逸研究）——https://googleprojectzero.blogspot.com/ （访问于 2026-12-13）
- palera1n 越狱项目（checkm8 系）——https://github.com/palera1n/palera1n （访问于 2026-12-13）
- kfd：iOS 内核读写原语库——https://github.com/felix-pb/kfd （访问于 2026-12-13）
- ipsw：IPSW 解析与固件分析工具——https://github.com/blacktop/ipsw （访问于 2026-12-13）
- NVD：CVE-2023-32434（XNU 内核整数溢出，三角定位行动中使用）——https://nvd.nist.gov/vuln/detail/CVE-2023-32434 （访问于 2026-12-13）
