---
title: "CTF Reverse - 游戏内存与修改器视角：指针扫描、结构体还原与反调试"
categories: ["reverse"]
topics:
  - "内存扫描与指针链"
  - "结构体还原与特征码"
  - "反调试与完整性校验"
  - "把游戏当 CTF 靶场"
signals:
  - "题面带游戏客户端，要求定位某个值的内存地址"
  - "给了 .exe/.dll 且关键逻辑运行时才出现"
  - "题面提到指针扫描、特征码、内存修改"
  - "有反调试导致静态分析看不出逻辑"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 游戏内存与修改器视角：指针扫描、结构体还原与反调试

> **适用版本**：Windows 10/11 x64 用户态；Cheat Engine 7.5、x64dbg 快照版、pymem 1.12，具体 API 行为需实测
> **最后更新**：2026-12-10
> **覆盖**：动态内存视角的逆向方法论，从值到结构体再到函数：数值扫描、指针链、模块基址与 RVA、结构体字段还原、特征码重定位、用户态反调试与 CRC 自校验
> **参考**：Cheat Engine 官方文档、Microsoft Learn 的 Debug API 与 PE 格式页、pymem 项目页、x64dbg 与 Ghidra 官网

**与既有文章的分工**：`reverse-static-analysis.md` 负责静态反汇编/反编译的通用流程与函数识别，`reverse-anticheat-kernel.md` 负责内核态反作弊与驱动对抗；本文只处理用户态游戏进程里的运行时内存视角——怎么从一个会变的数值走到稳定偏移、结构体布局和真正的判断函数。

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

**信号一：题面给了客户端，却要求"改一个值"**
附件是一个能跑起来的 `game.exe`（或带 `UnityPlayer.dll` 的目录），题面说"让血量变成 9999""解锁隐藏关卡""让分数超过阈值"。这类目标的判定逻辑往往不在启动路径上，静态跟到 main 也看不到业务代码。

**信号二：关键逻辑只在运行时出现**
静态反编译里大量函数是引擎/框架代码，真正的判定函数在加载场景、进入关卡后才被调用或解密出来。表现为"断点能下但没人调用""字符串在内存里有、文件里没有"。

**信号三：题面直接点名指针扫描、特征码、内存修改**
出现 `pointer scan`、`sig`、`pattern`、`Cheat Engine`、`ArtMoney`、`.CT` 表等词，说明出题人期望的是动态内存路线，而不是把二进制拖进 IDA 硬看。

**信号四：静态分析被反调试打断**
进程被附加就退出、断点触发后走错误分支、`IsDebuggerPresent`/`rdtsc` 相关导入显眼、改一个字节就崩溃（CRC 自校验）。这时第一优先级是过检测，而不是继续读伪代码。

**信号五：附件里带修改器痕迹**
目录里有 `.CT`、`trainer.exe`、`inject.dll`、`lua` 脚本或"一键修改"说明，等价于出题人给了地址线索；先把这些文件里的偏移和特征码提取出来，往往能直接对上新版本。

Triage 决策（按序命中即停）：

1. 进程能稳定跑、有可见数值 → CE 附加，先按类型扫值，候选 ≤10 个再谈指针。
2. 值每次重启都变但同版本稳定 → 转指针扫描，把结果固化成"模块基址 + 多层偏移"。
3. 附加即退出或断点即崩 → 先处理反调试与完整性校验，再回头做逻辑分析。
4. 值被加密/异或存储 → 用"未知初值 + 变化量"过滤，或先定位解密函数。
5. 拿到写入点仍找不到判断函数 → 从提示字符串与 API 断点反向 xref，回到静态流程补图。

## 核心知识点

### 1. 内存扫描：从显示值到候选地址

CE 的扫描本质是对目标进程可写内存做全量枚举，再按"等于/变大/变小/未变/变化了"逐轮过滤。类型选错是最常见的浪费：血量是 `int32`、坐标是 `float`、指针是 8 字节、计时常用 `double`；同一地址用错类型读出来是看似随机的整数，扫描永远不收敛。

- 已知值：首次扫描填类型与值，回游戏改一次数值，再次扫描填新值；未知初值时先 `Unknown initial value` 做快照，再在"变大/变小/未变"之间交替过滤，3–5 轮通常只剩个位数候选。
- 指针扫描：对候选地址反向搜索"哪个静态地址里的指针加偏移能指向它"，按层级与偏移上限枚举，输出 `[[模块+RVA]+偏移1]+偏移2` 的链，逐级 deref 才是字段。

```lua
-- Cheat Engine Lua：把地址写成“模块+偏移”，重启后仍然有效
openProcess("game.exe")
local al = getAddressList()
local mr = al:createMemoryRecord()
mr.Address = "game.exe+1A2B3C"   -- 静态基址 + RVA，而不是 0x7FF6...
mr.Type    = vtDword
print(mr.Value)
```

静态基址比扫描结果稳，原因有三：模块基址每次启动由加载器决定（ASLR），但"模块 + RVA"不变；堆对象地址随分配顺序浮动，而对象内字段偏移由编译器固定；扫描出的绝对地址只对当前进程实例成立，换机器、换次启动甚至换一局就失效。扫描只负责"找到"，固化必须落到"基址 + 偏移"。

失败分支：候选地址重启后指向完全无关的数据，说明命中的是栈/堆上的临时副本，改用"谁写入这个地址"追到持有它的对象，再做指针扫描。

### 2. 模块与偏移：把地址钉在模块上

`GetModuleHandleW` 返回的就是模块加载基址；`IMAGE_DOS_HEADER.e_lfanew` 指向 `IMAGE_NT_HEADERS`，节表给出每节的 `VirtualAddress`（RVA）与 `PointerToRawData`（文件偏移）。运行时访问用"基址 + RVA"，静态 patch 才需要把 RVA 换算成文件偏移，两者混用是经典事故。

```cpp
HMODULE h = GetModuleHandleW(L"game.exe");          // 加载基址，ASLR 下每次不同
auto* dos = (IMAGE_DOS_HEADER*)h;
auto* nt  = (IMAGE_NT_HEADERS*)((BYTE*)h + dos->e_lfanew);
DWORD rva = 0x1A2B3C;                                // IDA 地址减默认基址
for (auto* s = IMAGE_FIRST_SECTION(nt); s < IMAGE_FIRST_SECTION(nt) + nt->FileHeader.NumberOfSections; ++s)
    if (rva >= s->VirtualAddress && rva < s->VirtualAddress + s->Misc.VirtualSize) {
        printf("file=0x%X\n", rva - s->VirtualAddress + s->PointerToRawData);
        break;
    }
printf("runtime=%p\n", (BYTE*)h + rva);              // 运行时永远用基址+RVA
```

注意 `VirtualSize` 与 `SizeOfRawData` 可能不同：以 `VirtualSize` 判段，以 `PointerToRawData` 算偏移；落在节头/重定位表里的 RVA 没有文件对应，换算结果无意义。

失败分支：`GetModuleHandleW` 返回 `NULL`（模块名大小写/后缀不符，或 32/64 位不匹配），退回 `EnumProcessModules` 枚举，或直接用 CE 的模块列表读出基址。

### 3. 结构体还原：用变化点反推字段布局

从"值变化点"倒推布局：对血量下"找出是什么改写了这个地址"，断在写入指令上看 `[reg+8]` 这类寻址，把同一对象基址附近的字段逐个命名。相邻性最好用：掉血时魔法值同步下降、坐标 x/y/z 在 `0x10/0x14/0x18` 连续被写，就说明它们属于同一结构体。

vtable 指针是对象起点的判据：x64 下对象头 8 字节通常指向 `.rdata` 的函数表，用 `!address` 或 CE 的内存查看确认该值落在模块只读段，才能断定"这里是对象头"而非对象中间某个字段。

```python
class Player(ctypes.Structure):
    _fields_ = [
        ("vtable", ctypes.c_void_p),    # 0x00 指向 .rdata，对象起点判据
        ("hp",     ctypes.c_int),       # 0x08 受伤时下降
        ("mp",     ctypes.c_int),       # 0x0C 与 hp 同步变化
        ("pos",    ctypes.c_float * 3), # 0x10 每帧被写，x/y/z 相邻
        ("yaw",    ctypes.c_float),     # 0x1C 鼠标移动时改
        ("name",   ctypes.c_char * 16), # 0x20 进图时一次性写入
    ]
```

失败分支：按 8 字节对齐读出来字段全错位，说明对象有 4 字节填充或编译器重排；改用 CE 的 Structure dissect 从对象起点逐 4 字节展开，比对哪几个偏移在对应事件里变化。

### 4. 特征码：给函数留一个抗改的指纹

取 sig 的方法：从函数入口或关键分支附近取 12–16 字节机器码，把会随版本变化的字节（`call/jmp` 相对偏移、全局变量地址、字符串地址）替换成 `??`。版本升级后先用 sig 在新二进制里定位同一函数，再谈逻辑，这比记 RVA 抗改得多。

"用 sig 找 flag 校验函数"的流程：从错误提示字符串（`Invalid flag`）xref 到比较点，在比较点前后取 sig，用 sig 在加壳后的镜像或新版本里搜索，命中处下断看比较两侧。

```python
import re
sig  = "488b05????????4885c074??e8"          # ?? = 重定位/偏移字节
pat  = re.compile(sig.replace("?", ".").encode(), re.I)
data = open("game.exe", "rb").read()
for m in pat.finditer(data):
    print(hex(m.start()))                    # 文件偏移，按节表换 RVA
```

失败分支：sig 命中 0 处或几十处，说明取串太短或通配过多；加长到 16 字节、把 `??` 限制在 2–4 个，并优先选 `test/cmp` 这类不随重定位变化的指令。

### 5. 反调试与完整性校验：先定位再决定改哪

用户态反调试基本就几类：`IsDebuggerPresent` 读 `PEB.BeingDebugged`；`NtQueryInformationProcess` 用 `ProcessDebugPort`/`ProcessDebugFlags` 从内核视角查；`OutputDebugString` 在无调试器时返回值不同；`rdtsc` 两次采样算时间差，单步会让差值暴涨；再叠一层 CRC 自校验，改一个字节就崩。

处理顺序是先定位、再决定 patch 还是改返回值：x64dbg 对 API 下断，看调用栈回溯到哪个函数；能安全跳过就 patch 条件跳转，动不了代码段就用 ScyllaHide 之类插件隐藏调试器，让 `BeingDebugged` 与调试端口都"看起来正常"。

```nasm
; 三段典型检测：PEB -> 调试端口 -> 时钟
64 A1 30 00 00 00     mov eax, fs:[30h]
0F B6 40 02           movzx eax, byte ptr [eax+2]   ; PEB.BeingDebugged
85 C0                 test eax, eax
75 0F                 jnz  short debugged
0F 31                 rdtsc                         ; 两次采样差过大 = 被单步
```

失败分支：patch 后启动阶段就崩，通常是 CRC 覆盖了被改字节；回到校验函数把比较结果改成相等，或让校验区间跳过被 patch 的那一页。

### 6. CTF 实战：字符串 → 写入点 → 判断函数

最短路径通常反着走：先在字符串里找到"flag 正确/错误"提示，xref 到判断函数；再从判断函数里被比较的缓冲区地址，用 CE 对它下"谁写入了它"；写入点往往就是解密或组装输入的地方，顺指针链回到玩家/输入结构，就能看清"输入 → 变换 → 比较"的全貌，下面用 pymem 复现这条链。

```python
import pymem, pymem.process
pm   = pymem.Pymem("game.exe")
base = pymem.process.module_from_name(pm.process_handle, "game.exe").lpBaseOfDll

def deref(addr, depth):
    for _ in range(depth):
        addr = pm.read_ulonglong(addr)
    return addr

obj = deref(base + 0x00F2A1C0, 2) + 0x8      # 基址 -> 指针 -> 指针 -> hp
print(hex(obj), pm.read_int(obj))            # 与 CE 的“基址+偏移链”对账
```

失败分支：读到的值与 CE 显示不一致，多半是宽度或类型不匹配（32 位进程用 `read_uint`、64 位指针必须读 8 字节），也可能是同名进程有多个，附加到了错误的 PID。

## 攻击链与解题流程

### Step 1：确认是"运行时才有"的题

**目的**：判断该走动态内存路线还是纯静态，避免在引擎代码里空转。

**命令**：`strings -n 6 game.exe | findstr /i "flag invalid correct level"`，同时 `tasklist /m game.exe` 确认进程名、位数与加载模块。

**失败分支**：字符串几乎不可读，说明有壳或字符串加密，先脱壳/解密再回来，否则 CE 里也看不到明文提示。

### Step 2：扫描并锁定值

**目的**：把"显示值"收敛到 ≤10 个候选地址，确认写入者。

**命令**：CE 附加 → 选类型 → 首次扫描 → 回游戏改值 → 再次扫描 → 右键"找出是什么访问了它"。

**失败分支**：候选为 0，类型选错（`float` 当 `int`）或值被编码存储（显示 100 实际存 1000 或异或值），按显示值/存储值两种假设各扫一次。

### Step 3：固化指针链

**目的**：把一次性地址变成重启后仍成立的"基址 + 多层偏移"。

**命令**：CE Pointer scan → `max level 5`、`max offset 0x1000` → 保留基址落在模块 `.data/.rdata` 的链 → 重启游戏复验。

**失败分支**：链重启后失效，说明扫到了堆上的临时指针；提高层级或改为扫"指向对象的指针"，再向上找全局容器。

### Step 4：还原结构体与判断函数

**目的**：从单个字段扩展到整个对象，并找到真正做判定的函数。

**命令**：写入指令处 `dd [reg+8]` 展开对象，用 vtable 指针确认对象头；对提示字符串 `xref`，或对 `MessageBoxW`/`WriteFile` 下断回溯调用栈。

**失败分支**：字符串运行时拼接或加密，xref 为空；改从 API 断点反推，或用 CE 的"谁访问了这块内存"扩大观察面。

### Step 5：过反调试并验证

**目的**：在检测存在的前提下稳定调试，并证明改动确实影响判定。

**命令**：x64dbg + ScyllaHide 附加，`bp IsDebuggerPresent`、`bp NtQueryInformationProcess`，命中后改 `RAX=0` 或 patch 跳转。

**失败分支**：断点一触发就自毁，改用硬件断点、在 API 返回后改寄存器，或先定位并 patch 检测点再下断。

## 常见变体与绕过

- 值被加密/异或存储：按"显示值"与"存储值"两种假设各扫一轮，或用"未知初值 + 变化量"绕过编码。
- 指针链每局都变（对象池、随机分配）：改扫"指向该对象的指针"，向上找全局对象数组/管理器单例。
- 有内核态反作弊：用户态调试会被直接拦，本文方法失效，转内核/驱动视角。
- 关键逻辑在脚本层（Lua、IL2CPP、JS）：内存里看到的是 VM 数据，先 dump 字节码再谈字段。
- 完整性校验周期性触发：不要一上来就 patch，先做到"改数据不改代码"，或把校验函数返回值固定。
- 64 位下指针与 int 混用：链中每一级都按指针宽度读，否则第二级就断在半个地址上。

## 工具与脚本模板

段一：读写进程内存并复原，用于验证"地址 + 类型"是否正确，改完立刻改回，避免影响后续复现。

    import pymem, pymem.process
    pm   = pymem.Pymem("game.exe")
    base = pymem.process.module_from_name(pm.process_handle, "game.exe").lpBaseOfDll
    addr = base + 0x00F2A1C0          # 静态基址 + RVA
    old  = pm.read_int(addr)
    pm.write_int(addr, 9999)          # 改血量/判定标志
    print(hex(addr), old, pm.read_int(addr))
    pm.write_int(addr, old)           # 复原，便于对比与二次复现

段二：把对象起始的 0x40 字节按 4 字节打印，配合游戏内事件（掉血、移动）观察哪几个偏移同步变化，快速圈出字段。

    import pymem, struct
    pm   = pymem.Pymem("game.exe")
    blob = pm.read_bytes(0x1A2B3C00, 0x40)          # 换成对象起始地址
    for off in range(0, 0x40, 4):
        v = struct.unpack_from("<I", blob, off)[0]
        print(f"+0x{off:02X}  {v:#010x}  {struct.unpack_from('<f', blob, off)[0]:.3f}")

参数说明：`read_bytes` 长度按对象大小取，宁可多读不要少读；`<I` 是无符号 32 位，浮点列用 `<f` 解释同一 4 字节，哪一个"看起来像游戏数值"就以哪个为准。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 直接写扫描到的绝对地址 | 重启后失效或写进别的进程 | 换成"模块基址 + 偏移"，用 CE 的 `game.exe+偏移` 写法复验 |
| 指针扫描层级贪多 | 得到成百上千条链，无法挑选 | 限 `max level 3–5`、`max offset 0x1000`，只留基址在模块内的链 |
| 把 vtable 指针当数据字段 | 读出的"血量"是巨大地址 | 先确认该值是否落在 `.rdata`，是则往后退 8 字节找对象头 |
| 特征码取了 call 相对偏移 | 版本更新后 sig 全失效 | 相对偏移、全局地址一律 `??`，优先用 `test/cmp/mov` 立即数附近 |
| 只 patch 一处反调试 | 仍有 CRC 自校验导致崩溃 | 同时定位校验函数，改比较结果或跳过校验页 |
| 用 32 位读法读 64 位指针 | 链在第二级断掉，地址离谱 | 指针一律 8 字节读，`int` 字段才用 4 字节 |

## 进阶方向

- 从 vtable 做 RTTI 恢复：MSVC 的 `RTTICompleteObjectLocator` 能把对象还原到类名与继承链，比猜字段更可靠。
- 条件断点做数据流回溯：在写入点设 `[rsp+8]==目标值` 之类的条件，直接抓到调用者而不用单步。
- 把 CE 表做成可复现实验：`.CT` 加 Lua 脚本记录偏移与扫描步骤，避免手抄地址导致结论不可复现。
- 特征码与内存 dump 结合：对加壳目标先 dump OEP 处镜像再取 sig，避开运行期解压与重定位干扰。
- 反调试对抗升级：硬件断点、VEH、TLS 回调里的检测各有特征，建一份"检测点 → patch 点"的清单逐项验证。

## 参考来源

1. Cheat Engine 官方网站（下载、文档与 Lua API） https://www.cheatengine.org/ 访问于 2026-12-10
2. Microsoft Learn：IsDebuggerPresent 函数（Debug API） https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-isdebuggerpresent 访问于 2026-12-10
3. pymem 项目主页（读写进程内存的 Python 库） https://github.com/srounet/Pymem 访问于 2026-12-10
4. x64dbg 官方网站（用户态调试器与脚本命令） https://x64dbg.com/ 访问于 2026-12-10
5. Ghidra 官方网站（反汇编/反编译与脚本扩展） https://ghidra-sre.org/ 访问于 2026-12-10
6. Microsoft Learn：PE 格式（节表、RVA 与文件偏移） https://learn.microsoft.com/en-us/windows/win32/debug/pe-format 访问于 2026-12-10