---
title: "CTF Pwn - .NET CLR 运行时漏洞与托管堆利用"
categories: ["pwn"]
topics:
  - "CLR 对象布局与 GC 堆"
  - "类型混淆与 MethodTable 伪造"
  - "JIT 代码页与 precode"
  - "从托管代码到原生执行"
signals:
  - "题目给 .NET 程序并要求内存破坏或出 shell"
  - "存在 unsafe/P/Invoke/反射与用户可控字节"
  - "崩溃落在 coreclr/clrjit 符号附近"
  - "题目允许提交 C# 或 PowerShell 脚本作为输入"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - .NET CLR 运行时漏洞与托管堆利用

> **适用版本**：.NET 6–9（CoreCLR 6.0/7.0/8.0/9.0），Windows x64 与 Linux x64；Mono/Unity、NativeAOT 与 32 位 .NET Framework 的偏移需实测
> **最后更新**：2026-12-10
> **覆盖**：CLR 内部结构、托管侧可达破坏点、JIT 页利用、CTF 常见简化工况
> **参考**：dotnet/runtime 仓库与 BOTR、dotnet-sos 文档、Microsoft Learn 的 P/Invoke 与 unsafe 页

**与既有文章的分工**：`.NET/Unity` 程序的反编译、IL 阅读与资源还原见 `reverse-dotnet-unity.md`；本文只谈运行时内存破坏——对象布局、GC 堆、MethodTable 伪造与 JIT 页，不重复反编译流程。

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

.NET 题的入口不是 `checksec`，而是"这段代码到底跑在 CoreCLR 上，还是已经被 AOT 掉了"：托管程序的内存破坏点几乎都来自 `unsafe`、封送与反序列化，崩溃则常落在 GC 或 JIT 内部。先用下面五条信号判断值不值得按本文路线走。

**信号一：进程里有 CoreCLR 运行时**：`file` 报 PE32/.NET assembly，或 ELF 进程的 `/proc/<pid>/maps` 里有 `libcoreclr.so`；`strings -el`（UTF-16）能读出 `System.Private.CoreLib`、类型名与方法名。崩溃栈出现 `coreclr!`、`clrjit!`、`libcoreclr.so` 帧时，第一现场已经在运行时里。

**信号二：托管侧存在可控写**：反编译见到 `unsafe`、`fixed`、`stackalloc`、`Marshal.Copy`、`MemoryMarshal.Cast`、`Buffer.BlockCopy`，并且长度或下标由输入决定。只要"输入决定长度、之后按长度拷贝"同时成立，就先假设存在越界读写。

**信号三：崩溃落在 GC/JIT 符号附近**：`gc_heap::mark_object`、`JIT_WriteBarrier`、`PrecodeFixupThunk`、`MethodTable::` 这些帧说明对象头或代码页被踩坏。用 `verifyheap` 区分"堆真坏了"和"只是空引用"。

**信号四：输入形态是脚本或程序集**：题目接受 C# 源码、PowerShell（`Add-Type`）、IL 或 `.dll`，由服务端 `dotnet run` 执行，此时先判断是沙箱逃逸题还是内存破坏题；只有能落到原生调用才算 pwn。

**信号五：目标明确要 shell 或读文件**：程序本身没有文件 API，题目却要求 `/flag`、`C:\flag.txt` 或反弹 shell，说明预期链末端是任意原生调用，而不是纯逻辑漏洞。

Triage 决策（按序命中即停）：

1. 定运行时与位数：`dotnet --info`、`corflags`、`file`；x86 与 x64 的长度偏移不同。
2. 找写原语：数组长度、字符串长度、对象引用，三者中哪个能被输入影响。
3. 判断能否伪造 MethodTable：需要可控内存加地址知识（泄漏或固定布局）。
4. 伪造不了 MT 就退到 Delegate 字段或 precode 间接槽。
5. 末端优先 `Process.Start`（纯托管、稳定），其次 `WinExec`/`system`。

## 核心知识点

### 1. 对象布局：MethodTable、GCDesc 与内联数据

每个托管对象第一个机器字是 `MethodTable*`，对象头（syncblock/瘦锁）在它前面的负偏移；`MethodTable` 之前的负偏移还挂着 `GCDesc`。`GCDesc` 是一串 `(起始偏移, 槽数)` 描述，告诉 GC 哪些字段是引用——伪造 MT 时若它不合法，GC 扫描就会把整数当成对象指针。

```cpp
// CoreCLR x64：OBJECTREF 指向数据区，对象头在负偏移
struct Object   { uintptr_t syncblock;      // -0x08，对象头
                  MethodTable *m_pMethTab; }; // +0x00，GCDesc 在负偏移
struct IntArray { MethodTable *mt;          // +0x00
                  uint32_t m_NumComponents; // +0x08（元素区 -8；x86 为 -4）
                  int32_t data[];           // +0x10
                };
struct String   { MethodTable *mt;          // +0x00
                  uint32_t m_StringLength;  // +0x08
                  char16_t m_FirstChar[];   // +0x0c，内联 UTF-16
                };
```

失败分支：`dumpobj` 显示 MT 非法或 `verifyheap` 报 `Bad object`，先确认读的是对象首地址而不是元素区地址（数组元素区在 +0x10）。

### 2. GC 与堆：SOH/LOH、segment 与 brick

SOH 分 gen0/1/2，对象 ≥85000 字节进 LOH（默认不压缩），.NET 5+ 另有 POH（`GC.AllocateArray(pinned:true)`）。`gc_heap` 用 segment 管理内存，段内按 2KB brick 建表，记录每砖第一个对象的偏移，用于从 interior pointer 反查对象起点。`fixed` 与 `GCHandle` 只保证"当前不被搬走"，出了作用域指针立即失效。

改数组长度之所以是最常见原语：长度是 GC 的扫描边界，改大后既能越界读写相邻对象，又会让 GC 在 mark/relocate 时按新边界走；LOH 不压缩使邻居稳定，适合当 target。32 位进程里 `m_NumComponents` 就在元素区 -4，`p[-1]` 可直读；x64 因对齐填充变成 -8。

```csharp
// 用 fixed 拿到元素指针后，长度就在指针前面
fixed (int* p = arr) {
    p[-2] = 0x7fffffff;   // x64：改 m_NumComponents（x86 用 p[-1]）
}
// 越界后相邻对象即 target：先读 MT 确认类型，再改字段
// LOH（>=85000 字节）默认不压缩，邻接关系稳定
GCHandle h = GCHandle.Alloc(buf, GCHandleType.Pinned); // 长期钉住
```

失败分支：改完长度还没用就触发 GC，崩溃在 `gc_heap::mark_object`；先把目标搬到 LOH，或用 `GC.TryStartNoGCRegion` 争取窗口。

### 3. 类型混淆：伪造 MethodTable 与 Delegate

虚调用在 CoreCLR 里是"取 MT、取槽、间接 call"，槽位起点与字段顺序随版本变化，用 `dumpmt -md` 抄一份真实表再改最稳。伪造表要满足三件事：`m_BaseSize` 合理、`m_wNumVirtuals` 覆盖要用的槽、槽本身指向目标代码；表放在 pinned 托管数组里，地址才可控。

更省事的是 `Delegate`：`_target` 会成为调用时的 `this`（x64 的 RCX），`_methodPtr` 是入口；把两者改成"可控对象加目标函数"即可，不必碰 MT。`_methodPtr` 是 readonly，需 `Unsafe` 或反射改写。

```csharp
// 1) 把伪造 MethodTable 抄进 pinned byte[]，槽位指向目标函数
// 2) 改 victim 的 MT 指针 -> fake_mt
// 3) 对 victim 做虚调用，取 slot[N] 直接 call
// 4) 或改 Delegate 字段：_target 作 this，_methodPtr 作入口
fixed (byte* p = fake) { *(ulong*)victim = (ulong)p; }
d._methodPtr = (IntPtr)0xdeadbeef;  // readonly，需 unsafe/反射
d();                                 // 调用约定：RCX=_target
```

失败分支：虚调用落到 `PrecodeFixupThunk` 后崩，说明槽还没解析，先正常调用一次让 precode 完成 fixup，再改槽。

### 4. JIT 页与 precode

`clrjit` 把 IL 编译进 `CodeHeap`；老版本代码页是 RWX，.NET 8 起在多数平台默认启用 W^X（先 RW 写、再 RX 执行，`DOTNET_EnableWriteXorExecute` 控制）。分层编译让同一方法先有 tier0 紧凑代码、后有 tier1 优化代码，地址与布局都会变，定位时要先关掉。

方法入口通常先指向 precode，precode 里的间接槽在 fixup 时可写；改这个槽等于改道调用，而且不必获得代码页写权限，是 W^X 下更稳的路线。

```sh
# 关掉 R2R 与分层编译，让方法一定走 JIT，代码页与布局稳定
export DOTNET_ReadyToRun=0
export DOTNET_TieredCompilation=0
# 老版本 JIT 页 RWX；.NET 8+ 默认 W^X，可用开关复现旧行为
export DOTNET_EnableWriteXorExecute=0
# 方法入口先落在 precode：改间接槽即可改道，无需写代码页
```

失败分支：在 R2R 映像里找不到 JIT 页，因为方法体直接来自 PE；`DOTNET_ReadyToRun=0` 只影响"是否使用 R2R 代码"，被裁剪的框架方法仍需现场 JIT，需实测确认。

### 5. 从任意调用到命令执行

Windows 首选 `kernel32!WinExec(cmd, SW_HIDE)`；Linux 下以 `libcoreclr` 基址为锚读它的 GOT，拿到 libc 函数地址后推出 libc 基址，再取 `system`。两者都要求参数是原生 `char*`，所以命令要先落到 pinned `byte[]` 并记住地址。

`Marshal.GetFunctionPointerForDelegate` 是把托管委托封送成原生函数指针的官方机制，本身不是漏洞；CTF 里常被用来"合法"地把 `int(string,int)` 变成可调用指针，省掉手写封送。注意委托必须 `GC.KeepAlive`，否则回收后指针立刻悬空。

```csharp
// 合法桥：把托管委托封送成原生函数指针（不是漏洞）
var d = new WinExecFn(WinExecShim);        // int shim(string cmd, int show)
IntPtr fp = Marshal.GetFunctionPointerForDelegate(d);
// 已有任意调用时：直接以函数指针调 WinExec / system
// Windows: kernel32!WinExec(cmd, SW_HIDE)
// Linux: libcoreclr 基址 -> GOT 取 libc 函数 -> libc 基址 -> system
GC.KeepAlive(d);  // 委托被回收，原生指针立刻悬空
```

失败分支：`WinExec("calc")` 没反应不等于失败，Session 0 或无桌面环境下窗口不会出现；改用 `cmd /c whoami > C:\out.txt` 验证。

### 6. 调试环境：dotnet-dump 与两个开关

`dotnet-dump collect` 抓托管转储，`analyze` 里 `clrstack` 看托管栈、`dumpheap -stat` 找异常类型、`dumpobj`/`dumpmt` 验证布局、`verifyheap` 判断堆是否被踩。SOS 命令的 `!` 前缀在 dotnet-dump 里可省略。

定位阶段固定 `DOTNET_ReadyToRun=0`（强制 JIT，方法有真实代码页）与 `DOTNET_TieredCompilation=0`（只编译一次，地址稳定）；这两个开关只改"代码怎么来"，不改对象布局，别指望它们修复偏移。

```sh
dotnet-dump collect -p $(pidof dotnet) -o /tmp/c.dmp
dotnet-dump analyze /tmp/c.dmp
> clrstack -all          # 托管栈，定位崩溃方法
> dumpheap -stat         # 按类型看对象数量与总大小
> dumpobj <addr>         # 看 MT 与字段
> dumpmt -md <mt>        # 槽位、虚方法表、是否 R2R
> verifyheap             # 对象头/长度是否已被破坏
```

失败分支：`dotnet-dump collect` 抓不到已崩溃进程时，用 `DOTNET_DbgEnableMiniDump=1` 加 `DOTNET_DbgMiniDumpType=4` 让运行时自己落转储。

## 攻击链与解题流程

### Step 1：定运行时与位数

**目的**：确定 CoreCLR 版本、x86/x64、是否 R2R 或 AOT，后续所有偏移都由它决定。
**命令**：`file app.dll`、`dotnet --list-runtimes`、`corflags app.exe`（x86 元素区长度偏移是 -4，x64 是 -8）。
**失败分支**：`file` 只报 "PE32 .NET assembly" 时用 dnSpy 或 ILSpy 看 TargetFramework；若完全没有 IL，说明是 NativeAOT，本文路线不适用。

### Step 2：找托管写原语

**目的**：从反编译结果定位"输入、长度、写入"这条路径，确认越界方向与元素大小。
**命令**：在 ILSpy 里搜 `fixed`、`Marshal.Copy`、`Buffer.BlockCopy`、`Unsafe.Add`、`Span` 切片，并在 `unsafe` 方法上下断点。
**失败分支**：全是带边界检查的安全 API 时，改找反序列化或反射（`Activator.CreateInstance`、`FormatterServices`）造成的类型混淆。

### Step 3：建立越界读写并测邻接

**目的**：确认改长度后能稳定读写到哪个对象，并算出目标字段的相对偏移。
**命令**：`fixed (int* p = arr) p[-2] = 0x1000;`，随后用 `dumpheap -stat` 看是否多出异常对象，再用 `dumpobj` 对比前后。
**失败分支**：越界后立刻崩在写屏障，说明写进未映射段或卡页；改用同尺寸数组做"邻居占位"，先在 LOH 上布局。

### Step 4：伪造 MT 或改 Delegate

**目的**：把"能读写"升级成"能调用"。
**命令**：pinned `byte[]` 里铺 `MethodTable`（`dumpmt -md` 抄一份改槽），或用反射改 `_methodPtr`/`_target`。
**失败分支**：虚调用跳 0 或跳飞，检查 `m_BaseSize`、`m_wNumVirtuals` 与槽对齐；x64 槽是 8 字节，别按 4 字节索引。

### Step 5：落命令并验证稳定性

**目的**：拿到 shell 或 flag，并确认 GC 前后都能复现。
**命令**：`WinExec("cmd /c type C:\flag.txt > C:\out.txt", 0)`；Linux 用 `system("cat /flag")`。
**失败分支**：一次成功一次崩，通常是 pinned 对象被移动或委托被回收；补 `GCHandle` 与 `GC.KeepAlive` 后重测。

## 常见变体与绕过

- 只给 PowerShell：用 `Add-Type -TypeDefinition` 现场编译 C#，同样进 JIT 页，但程序集是动态加载，R2R 开关对它无效。
- Unity/Mono：对象首字是 `MonoVTable*` 而非 CoreCLR 的 `MethodTable*`，字段名与偏移都不同，按 Mono 源码重算，别套本文数值。
- NativeAOT/IL2CPP：没有 JIT 与 precode，托管对象布局仍在，但调用全部静态化，利用面退化成原生堆栈。
- W^X 开启：不能写 JIT 页，改打 precode 间接槽、`Delegate._methodPtr` 或对象里已有的函数指针字段。
- Server GC：`DOTNET_gcServer=1` 时每核一个堆，对象分布不确定；改 `DOTNET_gcServer=0` 让布局可复现。
- 字符串目标：字符内联在 +0x0c，改 `m_StringLength` 可越界读相邻对象，但写回会破坏长度与终止符，读比写安全。

## 工具与脚本模板

固定 JIT 行为并让崩溃自动落转储，参数逐个生效：

    export DOTNET_ReadyToRun=0          # 不用 R2R 代码，方法走 JIT
    export DOTNET_TieredCompilation=0   # 只编译一次，地址稳定
    export DOTNET_DbgEnableMiniDump=1   # 崩溃时自动落转储
    export DOTNET_DbgMiniDumpType=4     # 4 = 完整转储
    export DOTNET_DbgMiniDumpName=/tmp/coredump.%p
    dotnet app.dll

`unsafe` 读写模板，先验证越界再谈利用：

    unsafe ulong ReadQword(object o, long off) {
        var h = GCHandle.Alloc(o, GCHandleType.Pinned);
        try { return *(ulong*)((byte*)h.AddrOfPinnedObject() + off); }
        finally { h.Free(); }
    }
    // 改数组长度：p[-2]（x64）或 p[-1]（x86）
    fixed (int* p = arr) { p[-2] = 0x400; }

`AddrOfPinnedObject` 对数组返回元素区地址，所以 `off` 从元素区起算；改长度用负下标，不要从对象首地址算。

批量跑 SOS，适合在 CI 里自动出报告：

    dotnet-dump analyze dump.dmp \
      -c "clrstack -all" -c "dumpheap -stat" -c "verifyheap" -c "exit"

`-c` 逐条执行后退出，`dumpheap -stat` 按总大小排序，异常大的类型通常就是被越界写坏的目标。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 syncblock 当 MethodTable | `dumpobj` 报 MT 非法、`verifyheap` 失败 | MT 在对象 +0x00，头在 -0x08，元素区还要再 +0x10 |
| 改长度后立刻触发 GC | 崩在 `gc_heap::mark_object` | 目标放 LOH，或用 `GC.TryStartNoGCRegion` 争取窗口 |
| 伪造 MT 少填 `m_BaseSize` 与虚槽数 | 虚调用跳 0 或跳飞 | 用 `dumpmt -md` 抄真实表再改槽，不要手搓 |
| 在 R2R 程序里找 JIT 页 | 找不到 RW 到 RX 的过渡 | 设 `DOTNET_ReadyToRun=0`，或改打 precode 槽 |
| `fixed` 指针带出作用域 | 随机崩溃、地址漂移 | 用 `GCHandle.Alloc(..., Pinned)` 长期钉住 |
| 用 `calc.exe` 验证 WinExec | 无窗口，误判失败 | 改 `cmd /c whoami > C:\out.txt`，无桌面也能验证 |

## 进阶方向

- NativeAOT：没有 JIT 与 precode，研究静态编译后的对象布局与调用点改写。
- `ComWrappers` 与 CCW：托管对象暴露给 COM 时的引用计数与 vtable 边界。
- GC 压缩窗口内的 TOCTOU：pin 失效、对象搬迁与越界写之间的竞争。
- `FixupPrecode` 状态机：在 fixup 前后改槽的不同效果与稳定性差异。
- 纯托管链：`Assembly.Load(byte[])` 加 `Unsafe.As` 做类型混淆，完全不依赖 `unsafe`。

## 参考来源

1. dotnet/runtime 仓库 — https://github.com/dotnet/runtime — 访问于 2026-12-10
2. CoreCLR 设计与文档入口 — https://github.com/dotnet/runtime/tree/main/docs/design/coreclr — 访问于 2026-12-10
3. Book of the Runtime（BOTR） — https://github.com/dotnet/runtime/tree/main/docs/design/coreclr/botr — 访问于 2026-12-10
4. dotnet-sos 文档 — https://learn.microsoft.com/dotnet/core/diagnostics/dotnet-sos — 访问于 2026-12-10
5. P/Invoke 互操作 — https://learn.microsoft.com/dotnet/standard/native-interop/pinvoke — 访问于 2026-12-10
6. unsafe 代码与指针 — https://learn.microsoft.com/dotnet/csharp/language-reference/unsafe-code — 访问于 2026-12-10