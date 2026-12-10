---
title: "CTF Reverse - 模拟执行脱壳：Unicorn 与 OEP 定位"
categories: ["reverse"]
topics: ["模拟执行", "Unicorn/Qiling", "脱壳", "OEP"]
signals: ["VirtualAlloc/VirtualProtect 之后向新页写入并跳转（push reg + ret 或 call [reg]），导入表只剩 VirtualAlloc、VirtualProtect、LoadLibrary", "可执行段熵接近 8.0，入口点反汇编出现大量 add byte ptr [eax],al（机器码 00 00）类垃圾指令", "EntryPoint 代码量极少且以解密循环开头：mov ecx, imm 后紧跟 xor byte ptr [reg], imm", "节表 SizeOfRawData 为 0 或远小于 VirtualSize，重定位目录 RVA/Size 被清零"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 模拟执行脱壳：Unicorn 与 OEP 定位

> **适用版本**：Unicorn 2.x（Python 绑定）、Qiling 1.4+、capstone 5.x、pefile 2023.x、x64dbg + Scylla；样本形态为 PE32/PE32+（x86/x64）自定义壳
> **最后更新**：2026-12-10
> **覆盖**：壳的启动模型、Unicorn/Qiling 模拟执行、OEP 与解密区间定位、内存页折回文件与 IAT 重建的完整脱壳路径
> **参考**：Unicorn Engine 官方文档、Qiling Framework 文档、capstone 项目、Microsoft PE/COFF 规范、Scylla 与 x64dbg 文档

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

**信号一：分配即跳转。** 程序调用 `VirtualAlloc`（或 `VirtualProtect` 把旧页改成可执行）之后，把一段字节写进新页，接着用 `push 目标地址` + `ret`、或 `call [reg]` 跳过去。用 `pefile` 看导入表，往往只剩 `VirtualAlloc`、`VirtualProtect`、`LoadLibraryA`、`GetProcAddress` 这几个——正常程序不会只用这四个 API。这是"运行时自解包"最硬的可观测特征，单独命中就值得开模拟器。

**信号二：熵与垃圾字节。** 遍历节表，某个可执行段的熵值接近 8.0（实测常在 7.85–7.99），同时入口点反汇编满屏 `add byte ptr [eax], al`（机器码 `00 00`）。熵高说明该节是密文或填充，垃圾指令说明反汇编器把数据当成了代码。两条同时出现，基本可以判定入口只是壳的 stub，真代码还没落盘。

**信号三：入口点极短。** `AddressOfEntryPoint` 指向的代码少得反常，第一条有意义的指令常是 `mov ecx, imm32` / `mov esi, imm32` 这类循环计数器准备，紧跟 `xor`/`rol`/`add` 变换循环，循环尾部是 `popad` 与 `jmp`。正常编译器生成的入口会先建栈帧、调安全 cookie 初始化，不会一上来就准备计数器再写内存。

**信号四：节表不自洽。** `SizeOfRawData` 为 0 或远小于 `VirtualSize`，`PointerToRawData` 落在文件尾之外，重定位目录（DataDirectory 索引 5）的 RVA/Size 被清零。抹重定位是壳的常见手法：dump 出来的镜像只保证在原 `ImageBase` 上能跑，换基址就崩。

## 核心知识点

六节按"壳怎么启动 → 模拟器怎么搭 → OEP 怎么找 → 要解多少字节 → 怎么落回文件 → 出题人怎么变"排列，每节都给可观测判据，不堆 API 罗列。

### 1. 壳的启动模型

- 典型节奏：`pushad`（x86）保存八个通用寄存器 → 解密循环 → `popad` 恢复 → `jmp OEP`。x64 没有 `pushad`，改成逐个 `push` 易失寄存器、尾部逐个 `pop`，效果等价。判据：入口出现成组 `push`/`pop`，中间夹着写内存的循环。
- `VirtualAlloc(NULL, size, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)` 拿到 RWX 页；也常见先 `VirtualAlloc(PAGE_READWRITE)` 再 `VirtualProtect(PAGE_EXECUTE_READ)`，后者用来躲"RWX 页"启发式扫描。
- 两套对齐必须分清：`SectionAlignment`（内存，通常 0x1000）决定节在虚拟地址空间的步长，`FileAlignment`（文件，通常 0x200）决定节在磁盘上的步长。落地时按前者折回、按后者重排。
- 重定位表被抹后，dump 镜像不能开 ASLR；若必须换基址，得手工补 `.reloc`，或干脆固定 `ImageBase` 运行。判据：`DataDirectory[5].VirtualAddress == 0`。
- 分类只作定位参考：`UPX` 是"压缩 + 入口跳转 + 尾部还原"，`ASPack` 是"压缩 + 运行时重建 IAT"，`Themida` 是"虚拟化 + 反调试 + 多层"。本文题型只关心"运行时把代码解密到新页再跳"，三者差异不影响模拟思路。
- 有些壳把 OEP 藏成相对偏移：`lea rax, [rip+delta]` 后 `jmp rax`，静态看到的立即数和真实 OEP 差一个 `ImageBase`，换算时别把 RVA 当 VA。
- 判断是不是标准 stub 的最快方式：入口前 0x200 字节里能同时看到"成组 push + 写内存循环 + jmp reg"，三者齐备就按本文流程走；缺 jmp 多半是异常驱动跳转。
- x64 壳常省掉 `popad`，改为 `pop rbx; pop rsi; ...` 手工恢复；`push` 与 `pop` 数量对不上，说明中间有寄存器被复用或复用栈空间，别急着下"现场已恢复"的结论。

### 2. Unicorn 基础

Unicorn 是纯 CPU 模拟器，不管 PE 加载、不管 API 实现；要先自己 map 页、铺镜像、摆栈，再 `emu_start`。最小骨架：

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_RSP
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0x400000, 0x2000)               # 页对齐(0x1000 整数倍)
uc.mem_map(0x10000000, 0x10000, 7)         # RWX：模拟壳新分配的页
uc.mem_write(0x400000, image)              # 按 ImageBase 铺镜像
uc.reg_write(UC_X86_REG_RSP, 0x1000F000)
uc.hook_add(UC_HOOK_CODE, on_code); uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
uc.emu_start(0x400000 + entry, 0, count=200000)
```

- `mem_map(address, size, perms)`：`address` 与 `size` 都要对齐到 0x1000，否则 `UC_ERR_ARG`；`perms` 用 `UC_PROT_READ|UC_PROT_WRITE|UC_PROT_EXEC` 组合，省默认全开，调试期方便但会掩盖缺页。
- `UC_HOOK_CODE` 回调 `(uc, address, size, user_data)`，每条指令一次，适合单步与跳转观测；`UC_HOOK_MEM_WRITE` 回调 `(uc, access, address, size, value, user_data)`，是抓解密写入的主力。
- `emu_start(begin, until=None, timeout=0, count=0)`：`until` 是开区间终点，撞上正常返回；`count` 限指令数，防死循环的第一道保险。`mem_read` 返回 `bytearray`，寄存器走 `reg_read/reg_write(UC_X86_REG_*)`；`UcError.errno` 见 `UC_ERR_READ_UNMAPPED` / `UC_ERR_WRITE_UNMAPPED` / `UC_ERR_FETCH_UNMAPPED` / `UC_ERR_INSN_INVALID`，前三个按报错地址补 `mem_map`，最后一个查位数或跑飞。

### 3. 找 OEP 的策略

OEP 不是能直接读出来的字段，只能从"控制流第一次进入新解密页"这个事件反推。四条线索按可靠性排序，最好交叉命中：

```python
written = []                    # 被写过的可执行区间
def on_write(uc, a, addr, size, value, ud):
    if 0x10000000 <= addr < 0x10010000:
        written.append((addr, addr + size))
def on_code(uc, addr, size, ud):
    if any(lo <= addr < hi for lo, hi in written):
        print("OEP?", hex(addr)); uc.emu_stop()
```

- 主路径（写 → 跳）：`UC_HOOK_MEM_WRITE` 记录所有写可执行页的 `(address, size)`，聚成区间 `[min, max+size)`；再比较 `jmp reg`、`call reg`、`ret` 之后的 `rip` 是否落进区间。判据是"写入区间"与"跳转目标"有交集，而不是单看某条指令。
- 启发式（读 PE 头）：真代码启动时几乎必读 `ImageBase` 起 0x1000 字节内的 PE 头（取 `SizeOfImage`、定位 IAT、取节表）。给 `UC_HOOK_MEM_READ` 加计数，第一个"读 PE 头且不在壳页"的地址高度可疑。
- 栈线索：`popad` 之后紧跟的 `jmp` 目标，常在 `popad` 前就被压栈；记录 `popad` 时刻的 `rsp` 与栈顶 16 字节，可对候选做交叉验证。
- 多段分配过滤：壳可能连开几页，用 `ImageBase <= addr < ImageBase + SizeOfImage` 过滤掉堆页；范围外的写入多半是临时缓冲或第二层解密。
- 交叉验证：把候选 OEP 反汇编 64 字节，若出现函数序言（`push rbp; mov rbp, rsp` / `sub rsp, imm`）或直接 `call qword ptr [rip+disp]` 打 IAT，基本可确认。

### 4. 解密范围确定

- 计数器即长度：`mov ecx, imm` 的 `imm` 通常等于被解密的字节数或 DWORD 数；注意 `shr ecx, 2`、`lea ecx, [ecx*4]` 之类的换算，别把 DWORD 数当字节数，否则少读四分之三。
- 变换可逆性：`xor` 单字节密钥可暴力 256 次；`rol/ror`、`add/sub`、`not` 都是双射，可逐步逆；多轮混合必须按原顺序整体逆，不能挑着逆。
- 与 `VirtualSize` 对齐：被解密块一般对应某节的 `VirtualSize`（不是 `SizeOfRawData`），差值来自壳填充或对齐空洞；`VirtualSize` 明显大于 `SizeOfRawData` 的节优先怀疑。
- 初值来源：密钥常在 `xor eax, eax` 后由 `mov al, imm` 给出，或从 PE 头/资源段读；先确认初值是常量还是运行期算出，别默认它是常量。
- 分段解密：壳可能先解 `.text` 再解 `.data`，或每解 0x1000 就 `jmp` 回壳继续；hook 时按写入地址所属节分组，别把两段并成一个区间。
- 变长编码：有的壳用长度前缀（首 DWORD 是解压后大小），先读长度再 `mem_read`，避免按节大小瞎猜。
- 双遍变换：先 `xor` 再 `sub` 的壳很常见，两遍都得跑完再判断明文，第一遍后就下结论必错。
- 边界自检：解完后比对最后一字节与已知填充（常见 `\x00` 或 `\xCC`），确认没有多解或少解。
- 结果校验：解完 `mem_read` 该区间，检查是否出现合法 PE 特征、函数序言、可打印字符串，或 `capstone` 反汇编后 `invalid` 比例骤降。

### 5. 落地与重建

- 折回文件：对每节算新的文件偏移，`SizeOfRawData_new` 取 `VirtualSize` 向上对齐到 `FileAlignment`；各节按顺序紧凑排布，节间空隙就是对齐填充。
- 修 `PointerToRawData`：从内存 dump 的镜像各节按 `SectionAlignment` 连续排，写文件时必须改成按 `FileAlignment` 紧凑排，否则加载器按旧偏移读不到数据，表现为"节全在、代码全空"。
- 头部不动：`SizeOfHeaders` 及首个节之前的内容原样保留，只重排节区；但 `SizeOfImage`、`SizeOfCode` 要同步更新，否则映射大小对不上。
- 重建 IAT：运行时 IAT 已被壳填成真实地址；在 OEP 处用 Scylla 的 IAT Autosearch + Get Imports，或脚本扫 `call qword ptr [rip+disp]` 的目标，反查模块导出表还原成符号。
- 资源与异常目录：`.rsrc`、`.pdata` 一般原样搬过去，别把壳的临时解密页也写进镜像，否则体积虚增且校验失败。
- 校验和与时间戳：`CheckSum` 改动后重算或清零，部分加载器会拒绝；`TimeDateStamp` 保留原值便于和样本比对。
- 验证反汇编：`capstone` 从 OEP 起反汇编 200–500 字节，要求 `invalid` 为零、控制流闭合、以 `ret`/`jmp` 收尾；再跑一次 `pefile` 检查节表自洽。
- 验证加载：用 `objdump -h` 看每节 `File off` 是否紧凑、`Algn` 是否等于 `SectionAlignment`；再用调试器加载到 OEP，确认前 16 字节与 dump 时一致。
- Qiling 场景：样本需要走完整 PE 加载（`LoadLibrary`、TLS 回调、异常分发）时，`ql.run()` 比自己搓 Unicorn 省事；纯解密循环用 Unicorn 更轻、更快。

### 6. 常见题型

- 解密后 flag 就在内存：hook `UC_HOOK_MEM_WRITE` 收集写入，或跑完 `mem_read` 全镜像 grep `flag{`、`CTF{`。
- 解密即校验：壳解完直接把明文与输入比较，此时 hook 写入就能拿到期望值，不必找 OEP。
- OEP 处是校验逻辑：拿到 OEP 后静态分析该校验函数，或把候选输入喂进模拟器让它跑完看走哪个分支。
- 反模拟：`rdtsc`（测时间差）、`cpuid`（查 hypervisor 位）、`IsProcessorFeaturePresent`、`GetTickCount` 差值；对策是 hook 返回固定值或改寄存器跳过。
- 反 dump：OEP 前用 `VirtualQuery` 查页属性，发现 RWX 就退出；模拟时先 map 成 RW 再 `mem_protect` 改可执行，或在 hook 里伪造属性。
- 多阶段壳：第一层解出第二层，第二层再 `VirtualAlloc`；hook 要写成"发现新 RWX 页就重装监控"的循环，而不是只跑一次。
- 异常驱动：`int 3` / 非法指令触发 SEH，异常处理器改 `Rip` 到 OEP；Unicorn 里要 hook 该指令、手工改 `rip` 继续。
- 环境探测：读 `fs:[0x30]` 的 PEB（`BeingDebugged` 字段）；模拟时手工把 TEB/PEB 页写 0，或 hook 掉读取。
- 自校验 PE：壳对比磁盘文件与内存镜像的节校验和，改文件即失败；先在模拟器里跑通，再谈 patch。
- 壳内嵌 VM：stub 里跑一个字节码解释器来完成解密，属虚拟化壳；此时按 handler 分析而不是普通 dump。

## 攻击链与解题流程

整条链只做一件事：让壳在模拟器里跑，盯住"写入"与"跳转"两个事件，二者对上就拿到 OEP；其余步骤都是围绕它的取证与收尾。

### Step 1：静态体检，确认是壳

**目的**：拿到 `ImageBase`、`AddressOfEntryPoint`、节表与熵，判断"值不值得开模拟器"。
**命令**：`pefile` 打印可选头关键字段与每节 `VirtualAddress/VirtualSize/PointerToRawData/SizeOfRawData/Characteristics`，逐节算熵；反汇编入口前 64 字节看有没有计数器 + 写内存循环。
**失败分支**：节表正常、入口就是常规序言 → 不是脱壳题，转常规逆向；`pefile` 解析报错 → 先修 PE 头（常见是节表被故意写坏）。

### Step 2：搭最小 Unicorn 环境让壳跑起来

**目的**：观察壳分配了哪些页、往哪里写了什么，先把"解密确实发生"这件事坐实。
**命令**：map 镜像页 + 一个 RWX 页，装 `UC_HOOK_CODE`/`UC_HOOK_MEM_WRITE`，从 `ImageBase+AddressOfEntryPoint` 起 `emu_start`，`count` 给 20 万。
**失败分支**：`UC_ERR_FETCH_UNMAPPED` → 壳跳到了未 map 地址，按报错地址补页后重跑；`UC_ERR_INSN_INVALID` → 跑飞，检查 `rsp` 是否指向可写页、栈上返回地址是否有效；死循环 → 调小 `count` 并打印 `rip` 序列找停滞点。

### Step 3：定位 OEP 与解密区间

**目的**：确定"从哪条指令开始是真代码"以及"哪些页被解密"。
**命令**：聚合 `mem_write` 地址区间，与 `jmp`/`call`/`ret` 后的 `rip` 求交集；候选地址反汇编 64 字节做序言/`call [IAT]` 校验。
**失败分支**：交集为空 → 壳用异常或 `ret` 跳转，改在 `UC_HOOK_CODE` 里比较 `rip` 与已写区间；候选过多 → 加"读 PE 头"启发式收敛。

### Step 4：抓内存，折回可加载的 PE

**目的**：把模拟器内存写成能被加载器接受的镜像。
**命令**：逐节 `uc.mem_read(ImageBase+VirtualAddress, VirtualSize)`，按 `FileAlignment` 重排 `PointerToRawData`、修 `SizeOfRawData` 与 `SizeOfImage`，写出新文件。
**失败分支**：加载即崩 → 多半是节偏移或 `SizeOfImage` 没改；用 `objdump -h` 对照 VMA/LMA/File off/Algn 逐节复核。

### Step 5：重建 IAT 并回归验证

**目的**：让 dump 出的程序脱离壳独立运行，证明确实脱干净而不是"看着像跑通了"。
**命令**：x64dbg 在 OEP 处 dump，Scylla 做 IAT Autosearch + Get Imports + Fix Dump；或脚本扫 `call [mem]` 目标反查导出表；`capstone` 从 OEP 反汇编验证指令流。
**失败分支**：IAT 项为 0 或指向壳页 → OEP 抓早/抓晚，回 Step 3 校准；只有部分 API 失效 → 检查延迟绑定（`LoadLibrary` + `GetProcAddress`）是否要单独补。

## 常见变体与绕过

- **`push` + `ret` 跳转**：不用 `jmp`，目标从栈弹出；hook 要在 `ret` 之后检查 `rip`，只匹配 `jmp` 会漏。
- **`call [reg]` 间接跳转**：目标在寄存器或内存里，静态看不到；在 hook 里解析操作数，或直接观察 `rip` 突变。
- **异常驱动跳转**：`int 3` / 非法指令触发 SEH，处理器改 `context.Rip` 到 OEP；Unicorn 需 hook 异常并手工改 `rip`。
- **多层壳**：解完一层又 `VirtualAlloc` 一层；把"发现新 RWX 页就重装 hook"做成循环，别只跑一轮。
- **分段解密**：每解一段就 `jmp` 回壳继续解下一段；按写入地址分组建区间，别只看第一次。
- **IAT 加密**：壳先解代码再解 IAT；IAT 未解就 dump，导入全废，须等第二次写 IAT 区域后再落地。
- **反模拟探测**：`rdtsc`/`cpuid`/`IsProcessorFeaturePresent`；hook 返回固定值，或在 `UC_HOOK_CODE` 里跳过该指令。
- **自校验**：壳校验自身代码校验和，dump 改动后拒绝运行；定位校验点 nop 掉，或按原值保留不必要改动。

## 工具与脚本模板

命令默认在样本同目录执行；Python 片段假设已装 `unicorn`、`capstone`、`pefile`、`qiling`。每段都能单独跑，先求"能读出东西"，再求"跑得漂亮"。

**pefile 看段布局与熵**

    import pefile
    pe = pefile.PE("sample.exe", fast_load=True)
    print(hex(pe.OPTIONAL_HEADER.ImageBase), hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    for s in pe.sections:
        print(s.Name.rstrip(b"\x00").decode(), hex(s.VirtualAddress), hex(s.Misc_VirtualSize),
              hex(s.PointerToRawData), hex(s.SizeOfRawData), hex(s.Characteristics))

**Unicorn 抓写入并落盘（按节折回）**

    for s in sections:
        data = uc.mem_read(image_base + s.VirtualAddress, s.VirtualSize)
        raw_off = file_align_up(cursor, 0x200)
        write_at(out, raw_off, data)          # 各节紧凑排列
        s.PointerToRawData = raw_off
        s.SizeOfRawData = file_align_up(s.VirtualSize, 0x200)
        cursor = raw_off + s.SizeOfRawData
    patch_pe(out, sections, size_of_image)

**Qiling 跑完整 PE（带加载器时更省事）**

```python
from qiling import Qiling
from qiling.const import QL_VERBOSE

ql = Qiling(["sample.exe"], r"rootfs/x86_windows")
ql.verbose = QL_VERBOSE.DISABLED
ql.hook_address(lambda q: print("hit", hex(q.arch.regs.rip)), 0x401000)
ql.run(timeout=10_000_000)
print(ql.mem.read(0x400000, 0x200)[:64])
```

**capstone 验证 OEP 处的反汇编**

```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
md = Cs(CS_ARCH_X86, CS_MODE_64)
for insn in md.disasm(code, oep_va):
    print(f"{insn.address:#x}: {insn.mnemonic} {insn.op_str}")
    if insn.mnemonic in ("ret", "jmp", "call"): break
```

**x64dbg + Scylla 手工对照**

    1. x64dbg 挂样本，调试选项勾"EntryPoint"断点，F9 到壳入口
    2. bp VirtualAlloc，返回后看 RAX 得到新页地址，对该页下写入断点 ba w
    3. F9 到写入命中，F8 跟到跳转指令，目标即 OEP
    4. Scylla: IAT Autosearch -> Get Imports -> Dump
    5. 用 dump 文件执行 Fix Dump，产出可运行样本

**nm 与 objdump 检查重建结果**

    objdump -h dump.exe        # 逐节看 VMA/LMA/File off/Algn 是否自洽
    objdump -d --start-address=0x401000 --stop-address=0x401100 -M intel dump.exe
    nm -C dump.exe 2>/dev/null | head -20   # 有符号表时对照函数名

**dump 落地后的 5 分钟自检**

    pefile 复核节表：File off 递增且无重叠，SizeOfRawData 为 FileAlignment 倍数
    objdump -d 从 OEP 反汇编：首条指令应能识别，无 invalid
    strings -n 6 dump.exe | head：能看到正常提示串而不是乱码
    调试器加载 dump.exe：入口前 16 字节与 dump 时一致
    跑一次最小输入：不崩、有输出，再试错误输入看分支是否合理

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `UC_ERR_FETCH_UNMAPPED` 报在某新地址 | 壳跳到未 map 的堆/新页 | 按报错地址补 map 一页后重跑，并把该页加入写监控 |
| `UC_ERR_INSN_INVALID` | 跑到数据区，或 32/64 位模式选错 | 确认 `UC_MODE_64` 与样本位数一致，打印最后 10 条 `rip` 定位 |
| 解密后仍是乱码 | 计数器起点错（`esi` 也参与），或漏了第二层循环 | 单步跟第一轮写入的 16 字节，手工验证变换公式与初值 |
| dump 后运行即崩 | 节表 `PointerToRawData`/`SizeOfRawData` 未按 `FileAlignment` 重排 | 用 `objdump -h` 对照 VMA/File off，重算每节偏移 |
| 导入表全 0 或指向壳页 | 在 IAT 被填充之前就 dump | 等壳写完 IAT 区域再落地，或用 Scylla 跟踪 `GetProcAddress` |
| 反模拟样本直接退出 | `rdtsc`/`cpuid` 探测失败，或 PEB 被读 | hook 对应指令返回固定值，或把 TEB/PEB 页预写好 |

## 进阶方向

- 给脚本加"快照 + 回滚"：每次 `VirtualAlloc` 前存内存快照，跳转失败可回退换策略重试。
- 用符号执行框架对 OEP 之后的校验函数求解，直接出 flag，而不是硬跑模拟器。
- 研究虚拟化壳的 handler 分派，把字节码解释器整体搬进模拟器里跑。
- 把 OEP 检测从"区间交集"升级成"基本块入口 + 前驱唯一"的判定，减少误报。
- 把 IAT 重建脚本化：扫 `call qword ptr [rip+disp]` 收集目标，反查 `PEB->Ldr` 模块链表还原符号。
- 对比 `Qiling` 的高层 API 与 Unicorn 原生 hook 的性能，按样本复杂度选粒度。

## 参考来源

- Unicorn Engine 官方文档（`Uc`、`mem_map`、各 hook 类型与错误码）
- Qiling Framework 文档与示例（PE 加载、`hook_address`、`mem.read`）
- capstone 项目文档（反汇编 API 与指令对象字段）
- Microsoft PE/COFF 规范（节表、`SectionAlignment`、`FileAlignment`、重定位目录）
- Scylla 与 x64dbg 官方文档（dump 与 IAT 修复流程）
- 《Practical Malware Analysis》打包与脱壳相关章节
