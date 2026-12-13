---
title: "CTF Reverse - Nintendo Switch NSO/NRO：AArch64 容器与 Horizon OS 调用"
categories: ["reverse"]
topics:
  - "NRO 与 NSO 头部字段和分段布局"
  - "text 段压缩标志与解压"
  - "AArch64 代码中的 libnx 初始化与 svc 调用"
  - "hactool/nx2elf 与符号还原流程"
signals:
  - "文件头出现 NSO0（0x304F534E）或 NRO0（0x304F524E）魔数"
  - "NRO 的 0x10 处指向 MOD0，MOD0 后跟动态段与符号表虚址"
  - "二进制为 AArch64 且入口附近调用 svc #0 做 IPC"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Nintendo Switch NSO/NRO：AArch64 容器与 Horizon OS 调用

> **适用版本**：NRO/NSO v0 容器（Switch 固件 1.0.0–18.x 同构，字段未变）；libnx 2.x–4.x（老版本符号名与新版不同）；hactool 1.4+ 与 switch-tools 的 nx2elf/elf2nso；Ghidra 10.x + SwitchLoader
> **最后更新**：2026-12-13
> **覆盖**：NRO 头与 MOD0 自描述结构、NSO 四段段表与压缩 flags、LZ4 block 解压与 vaddr 还原、svc 立即数编号与 CMIF 请求头、libnx __appInit 启动链与堆、hactool/nx2elf 还原与最小重打包
> **参考**：switchbrew 的 NRO/NSO/IPC 条目、libnx 的 svc.h 与 ipc.h、Atmosphère loader 的 NsoHeader 定义、hactool 与 switch-tools 源码、Ghidra SwitchLoader 扩展

**与既有文章的分工**：本文只处理 Switch 用户态容器（NRO/NSO）与 Horizon 的 svc/IPC 调用约定；裸 AArch64 裸机固件、Cortex-M 固件逆向走 pwn-cortexm 与 pwn-option-rom 两篇，模拟器层面的内存破坏利用不在本文范围内。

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

**判读一：先读 0x00 四个字节，而不是先看扩展名。** `4E 52 4F 30` 是 "NRO0"，用户态自制程序与 homebrew 主程序用这个容器；`4E 53 4F 30` 是 "NSO0"，系统模块、游戏主程序与大多数商业代码用它。扩展名被题面改掉是常态，魔数不会骗人。

**判读二：NRO 与 NSO 的自描述方式完全相反。** NRO 是"0x10 头 + 平铺代码 + MOD0"，段边界与导入表全靠 MOD0 指向的 `.dynamic` 描述；NSO 是"0x100 头 + 三段显式段表 + BSS"，压缩与否写在 flags 里。判错类型会导致后续所有偏移错位。

**判读三：确认指令集再选反汇编器。** 两者都是 AArch64（少数自制 homebrew 是 AArch32）。`nx2elf` 产物用 `readelf -h` 看 `Machine: AArch64` 即可确认；若入口处字节是 `FD 7B BF A9`（`stp x29, x30, [sp, #-0x10]!`）说明是标准 AArch64 函数序言。

**判读四：`svc` 指令是 Horizon 语义的分水岭。** AArch64 编码 `D4000001` 起的 `svc #imm16`，在 Horizon 上立即数就是系统调用号，不像 Linux 那样把号放 x8、立即数恒为 0。看到 `svc #0x21` 就是 IPC 发送，看到 `svc #0x1F` 就是连命名端口。

**判读五：字符串表比符号表更可靠。** 剥符号的 NSO 里仍会残留 `sm:`、`fsp-srv`、`hid`、`nifm`、`romfs:/`、`sdmc:/` 这些服务名与挂载点，它们是还原 IPC 语义、判断程序能力集的锚点。

看到 `NRO0` 且 `0x10` 处偏移处的四个字节又是 `MOD0`，说明这是标准用户态 NRO，下一步查 MOD0 的 dynamic 偏移并从中捞出 `DT_SYMTAB`/`DT_STRTAB` 的虚址。

看到 `NSO0` 且 `0x0C` 的 flags 低三位非 0，说明对应段被 LZ4 压过，下一步按 `0x10`/`0x20`/`0x30` 的段表取 file offset 与解压后 size，再把该段切出来解压。

看到 `NSO0` 但段表里 file offset + size 越界或各段不单调，说明样本被截断或段表被人为改过，下一步先用相邻段的 file offset 反推真实长度，再用 BSS 大小校验 data 段末址。

看到入口附近连续 `svc #0x21` 且 x0 来自某个全局句柄变量，说明这是服务调用点，下一步回溯 x0 的赋值，往上找 `svc #0x1F` 或 `smGetService` 的端口名字符串。

看到常量 `0x49434653`（"SFCI"）或 `0x4F434653`（"SFCO"），说明二进制里内联了 CMIF 头构造，下一步按 command id 的出现顺序排方法表，把同一服务的调用聚成一簇。

Triage 决策（按序命中即停）：

1. 先读 `0x00` 魔数判 NRO/NSO；两者都不是就先解外层容器，再回到这里。
2. 按 NSO 的 `0x0C` flags 或 NRO 的 `0x10` MOD0 偏移确定段布局与压缩位。
3. 转 ELF 后用 `readelf -lS` 核对 `p_vaddr` 与 BSS；对不上就回段表重算，不要继续反汇编。
4. 按 `svc #0x1F`/`#0x21` 与服务名字符串还原启动链与 IPC，再进业务函数。
5. 最后才 patch 与重打包，并按 size/offset/哈希三项自检。

## 核心知识点

### 1. NRO 头与 MOD0 自描述结构

NRO 头只有 0x10 字节的有效字段，之后直接跟代码，因此它既能被 loader 当"位置相关映像"直接映射，也能被反汇编器当作带 MOD0 的 ELF-lite 处理。

- `0x00` u32 魔数 `NRO0`（小端 0x304F524E），必须是文件最前面的四个字节，否则按 NSO 或 NCA/KIP 重新判型。
- `0x04` u32 整个映像大小，含头自身；它等于文件长度说明样本完整，小于文件长度说明尾部被追加了数据（常见于题面塞的密钥或额外 blob）。
- `0x08` u32 保留字段，官方样本恒 0；部分自制工具链会在这里塞 build id 的低 32 位，不要当成大小读。
- `0x0C` u32 别名/权限位：低 4 位描述 text/rodata/data 的内存属性（可执行、只读、可写），非 0 时 loader 按位设置页属性；静态分析可忽略，但重打包时清零会让 loader 拒绝加载。
- `0x10` u32 是 MOD0 相对文件起点的偏移，正常落在头后不远处并按 0x10 对齐；若为 0 或该处魔数不是 `MOD0`，说明这是"无 MOD0 的裸 NRO"，没有导入表可用。

MOD0 自身是 0x18 或 0x1C 字节的小结构（魔数 `MOD0`，小端 0x304F444D），字段全部是相对 MOD0 起点的偏移：

- `+0x04` dynamic 偏移，指向 `.dynamic` 数组，是整个 NRO 唯一的符号与重定位来源。
- `+0x08` / `+0x0C` BSS 起、止偏移（相对映像基址），BSS 不占文件，是 Ghidra 里"未初始化全局"的真实归属。
- `+0x10` / `+0x14` `eh_frame_hdr` 起、止偏移，异常展开用；有它说明是 C++ 或带异常的项目。
- `+0x18` module_object 偏移，老样本没有这一项，读到越界值就退回按 0x18 字节解析。

`.dynamic` 中 `DT_STRTAB`、`DT_SYMTAB`、`DT_JMPREL`、`DT_RELA` 全是相对基址的虚址，而基址由 loader 运行时决定，所以静态分析统一把基址当 0，所有虚址原样当地址用即可。

导入符号以 `st_name` 为空、类型 `DT_NULL` 的条目收尾；libnx 的导入项是"服务函数名 + 跳板指令"，把名字回填到跳板处，`svc` 包装函数就有了语义。

头之后到 MOD0 之间一般是 `.text` 的前缀与对齐填充，真正的代码起点由 ELF 段表或入口符号决定，别默认从 0x14 开始反汇编。

带 MOD0 的样本里 `.dynamic` 之后常跟 `.dynstr`、`.dynsym`、`.rela.dyn`；`DT_RELA` 的 `r_offset` 全是虚址，重定位类型以 `R_AARCH64_RELATIVE` 为主，含义是"此处写入基址 + 加数"，与重打包时的映像大小修正直接相关。

NRO 没有程序头表、入口通常是 0x0；若 `0x04` 映像大小明显大于实际代码长度，多出来的是对齐填充或题面附加的尾部数据，patch 时不要覆盖到它。

### 2. NSO 头与段表

NSO 头固定 0x100 字节：前 0x10 是通用字段，其后是三段段表与 BSS，再往后是模块标识与三段哈希。

- `0x00` u32 魔数 `NSO0`（0x304F534E）；`0x04` u32 version，官方为 0，非 0 说明是变体或魔改样本。
- `0x08` u32 保留恒 0；`0x0C` u32 flags：bit0 = text 压缩，bit1 = rodata 压缩，bit2 = data 压缩。
- flags 的 bit3–bit5 与段哈希是否有效相关，官方样本常见全 0 或全 1；判压缩只认低三位，不要把高位当压缩位。
- 段表每项 0x10 字节，字段依次是 file offset、memory offset、解压后 size、保留（该保留字段在部分样本里是压缩长度，冲突时以相邻段 file offset 为准）。
- `0x10` text 段、`0x20` rodata 段、`0x30` data 段；三段按内存地址递增排列，文件内也基本递增，但允许存在对齐空洞。
- `0x40` u32 BSS 大小，从 data 段末尾按 0x1000 页对齐后开始计算，不占文件；`0x44` 保留。
- `0x48` 起 0x20 字节是 module id / build id，可用来区分同游戏的不同补丁版本，做版本比对时先看它。
- `0x88`、`0xA8`、`0xC8` 各 0x20 字节，是 text/rodata/data 三段的 SHA-256；哈希位开启时 loader 会校验，patch 后必须重算。
- 压缩段的"文件占用"不等于 size：解压后 size 写在段表，压缩流从本段 file offset 一直接续到下一段 file offset，最后一段才到文件尾。
- memory offset 决定 ELF 的 `p_vaddr`：text 的 mem off 为 0 时 text vaddr 从 0 起，rodata/data 依次页对齐递增；商业 NSO 常把 mem off 直接写好，照抄最省事。
- 段权限由容器与 loader 约定推定（text 可执行、rodata 只读、data 可写），ELF 里按 `R-X`/`R--`/`RW-` 建段，别把 data 建成可执行。
- memory offset 可能整段为 0（自制样本常见），这时按 text → rodata → data 的顺序、每段按 0x1000 页对齐自行推算 vaddr，不要相信"全 0 就是没布局"。
- 模块标识区之后的哈希在 flags 高位为 0 时可能整片是 0，意味着任何 patch 都不会被校验，也说明样本可能已被重新打包。
- "段表 size 大于实际文件内容"通常意味着最后一段被截断，解压前先用文件长度卡一次边界，能省掉大半"corrupt input"。
- BSS 不是独立段：它是 data 段 `p_filesz` 之后按页对齐再扩展 `p_memsz` 的部分，把 BSS 当独立段会让后续所有地址整体偏移页的整数倍。

### 3. LZ4 block 解压与 vaddr 还原

NSO 的压缩是 LZ4 **block** 格式，没有帧头、没有魔数，无法用 `lz4 -d` 直接认，必须显式提供解压后长度——这个长度正是段表里的 size。

- 切片规则：`seg[i]` 的数据是 `raw[file_off[i] : file_off[i+1]]`，最后一段切到文件尾；先切片再解压，不要把整个文件丢给解压器。
- `lz4.block.decompress(data, uncompressed_size=size)` 会校验输出长度，长度给错就直接抛错，这反而是最可靠的 flags 判读手段：解压成功即证明该位是压缩位。
- 还原顺序不能颠倒：先解三段 → 再按 memory offset 排 vaddr → 再构造 program header → 最后才让反汇编器加载，顺序错了跳转目标全是错的。
- `text` 段 vaddr 从 `0x0` 起是 libnx 程序的典型形态（NRO 同源同基址），商业游戏常从 `0x1000` 起，所以"text 永远在 0"是错觉，必须读段表。
- BSS 的 `p_memsz` 必须比 `p_filesz` 大出 BSS size，否则 Ghidra 的指针分析会把 BSS 全局判成"未初始化数据"而放弃追踪。
- 若 flags 声称压缩但解压失败，先怀疑切片终点错（把文件尾当成了段尾），再怀疑段表被改过，最后才怀疑是自研压缩。

```python
import lz4.block, struct
raw = open("main.nso", "rb").read()
hdr = raw[:0x100]
flags = struct.unpack_from("<I", hdr, 0x0C)[0]
segs = [struct.unpack_from("<III", hdr, 0x10 + i * 0x10) for i in range(3)]
for i, (foff, moff, size) in enumerate(segs):
    end = segs[i + 1][0] if i < 2 else len(raw)
    body = raw[foff:end]
    out = lz4.block.decompress(body, uncompressed_size=size) if (flags >> i) & 1 else body[:size]
    open(f"seg{i}_{moff:08x}.bin", "wb").write(out)
```

段表自洽性检查可以只用三行断言：三段 file offset 单调递增、每段 `foff + 压缩长 <= 下一段 foff`、最后一段不超过文件长度；跨不过去的样本一定有手改痕迹。

### 4. Horizon OS 的 svc 编号与 CMIF 请求

Horizon 的 AArch64 系统调用约定是"立即数即调用号"，x0–x7 传参、x0 返回 Result，全流程没有 x8 参与，这点与 Linux 完全相反。

- `#0x01` svcSetHeapSize、`#0x02` svcSetMemoryPermission、`#0x06` svcQueryMemory、`#0x0B` svcSleepThread。
- `#0x16` svcCloseHandle、`#0x18` svcWaitSynchronization、`#0x1F` svcConnectToNamedPort、`#0x21` svcSendSyncRequest。
- `#0x22` svcSendSyncRequestWithUserBuffer、`#0x26` svcBreak、`#0x27` svcOutputDebugString、`#0x29` svcGetInfo。
- `svc #0x21` 的 x0 是会话句柄，它把用户态缓冲区里的 IPC 请求交给内核转发给目标服务，返回时 x0 是 32 位 Result。
- 大量资料（含部分题解）把这一句写成 `svc #0`，那是把 Linux 的 `svc #0` + x8 约定套过来的误读；在 HOS 上要认的是立即数，`svc #0` 并不是 IPC 入口。判型时以 imm 为准，别以"有没有 svc"为准。
- 句柄来源链：`svc #0x1F` 用 x1 指向的端口名（`"sm:"`）换到 sm 句柄，之后发 CMIF 请求 `smGetService("fsp-srv")` 拿到具体服务句柄。
- libnx 封装：`smInitialize()` 取 sm 句柄，`smGetService(&h, "fsp-srv")` 内部就是"拼 CMIF 头 → svcSendSyncRequest → 解析 SFCO 返回"，所以看到 `SFCI`/`SFCO` 常量等价于看到一整串服务调用。
- CMIF 请求头（libnx `ipcPrepareHeader` 填的 `CmifRequest`）：`0x00` 魔数 `SFCI`（0x49434653）、`0x04` version、`0x08` command id（服务方法号）、`0x0C` 起是 in/out 句柄与缓冲描述；字段宽度随 SDK 版本略有差异，判读以魔数 + command id 为主。
- 返回头是 `SFCO`，其 Result 非 0 时表示服务端拒绝了该 command id；把错误码当断言用，可以反推某个分支是否可达。
- 定位技巧：先搜服务名字符串（`fsp-srv`、`hid`、`apm`），再对字符串做交叉引用，引用点上方 3–8 条指令内必有一次 `svc #0x21` 或一次 `smGetService` 调用。
- 请求缓冲区通常是栈上或堆上的 0x100–0x1000 字节结构，Ghidra 里对 `svc` 前 x1 的赋值做 def-use 追踪，能一次拿到 magic/version/command id 三个常量。
- `svc #0x21` 返回后 libnx 通常检查 x0，失败即 `svc #0x26` 断点，所以反汇编里大量出现"调用—比较—断点"三连，这三连正好标出关键路径。
- in/out 句柄数量写在请求缓冲区之前的 raw 描述符里，Ghidra 没识别出结构体时要手工按 u32 拆，别把描述符当成请求体的一部分。
- 服务名比较常以 `strcmp`/`memcmp` 或长度 + 逐字节比较的形式内联，字符串字面量在 `.rodata`，交叉引用能一次定位所有服务封装函数。

### 5. libnx 入口链与堆布局

libnx 程序的 `_start` 在 crt0 中，先登记堆、初始化 TLS 与线程变量，再进 `__libnx_init` 建主线程，最后由用户代码接管。

- 典型链条：`_start` → `__libnx_init` → 主线程 `nx_main_thread` → `__appInit` → `main`；`main` 返回后 `__appExit` 按逆序关闭服务。
- 老版本 libnx 用 `userAppInit`/`userAppExit` 作为用户钩子，新版本统一成 `__appInit`/`__appExit`；符号名不能硬绑，按"svc 序列 + 字符串"定位更稳。
- `__appInit` 里几乎必然先 `smInitialize`（本质是 `ConnectToNamedPort("sm:")`），所以"第一个 svc #0x1F"就是启动链的起点。
- heap 大小由链接脚本的 heap 段决定（常见 0x100000 量级），`svc #0x01`（svcSetHeapSize）启动时只登记一次；之后 `malloc` 的地址是"映像末尾向上"的线性区。
- 因此堆地址在静态视图里是可算的：NRO 基址 + 映像大小页对齐 + 固定偏移，看到 `adrp` 落到映像之外的写操作，优先怀疑堆或全局结构。
- `main` 的识别特征：签名是 `(int argc, char **argv)`，内部密集 `printf`/`fprintf`，首几件事通常是 `consoleInit` 或 `romfsInit`。
- 结构划分：`main` 往上（crt0、init）是运行时胶水，`main` 往下是业务逻辑；CTF 题眼在业务函数里，不在 libnx 初始化里，不要浪费时间读 `smInitialize`。
- 若二进制里完全没有 libnx 字符串、只有裸 `svc`，说明是自研 SDK 或剥离过的样本，此时只能按 svc 编号逐个还原服务能力，入口链按 `svc #0x01` 的出现位置反推。
- `_start` 的稳定特征是先把帧指针与返回地址清零（`mov x29, #0` / `mov x30, #0`）再 `bl __libnx_init`，入口定位从这三个指令开始最省事。
- 线程局部存储（TLS）由链接脚本预留、启动早期定址；AArch64 上以 `mrs x0, tpidr_el0` 取基址，libnx 的 errno 与线程局部变量都在其中。
- `__appInit` 里除 `smInitialize` 外，常见 `fsInitialize`/`hidInitialize`/`nifmInitialize`，按服务初始化顺序能反推程序声明了哪些能力。
- `romfsInit` 把 `romfs:/` 挂进地址空间，题目给的资源 blob 往往就藏在这里，先 `strings` 找路径再顺着读文件逻辑。
- `main` 之前一般还有一次把 stdout 重定向到 console 的调用，看到这段说明程序是控制台输出型，flag 很可能直接打印而不是藏在文件里。
- 退出路径上 `__appExit` 按初始化的逆序关服务；缺某个 `*Exit` 会走到 `svcBreak`，这条旁证可以判断 patch 有没有破坏启动链。

### 6. 工具链与最小 patch 流程

- 第一步永远是 `hactool -t nso <file>`：它会打印 flags、三段段表、BSS 与哈希，先确认压缩位是第几位再动手。
- 解压可用 `hactool -t nso --uncompressed=out.nso <file>`；只想要代码段时用 Python + `lz4.block` 更快，也避免 flag 猜错。
- `nx2elf`（switch-tools）把 NSO/NRO 直接转 ELF，段权限、BSS、memory offset 一并搬过去；转完立刻 `readelf -lS` 核对 `p_vaddr` 是否按 mem off 落位。
- Ghidra 侧两条路：装 SwitchLoader 扩展后直接开 NSO/NRO（内部按 MOD0/段表建段），或吃 nx2elf 产物走 AArch64 默认加载；image base 一律设 0 与 MOD0 虚址约定一致。
- 符号还原靠两处：NSO 自带 `.dynsym` 的导入名（服务名与函数名）、libnx 导出表；用"字符串 + svc 序列"匹配，给每个 `svc #0x21` 包装函数起名。
- 区分库函数与题眼：libnx/newlib 的代码通常连续、函数体短、被大量交叉引用；题眼函数只被 `main` 调一次，内部有常量、循环与分支。
- 最小 patch 六步：解压 → 转 ELF → 改 `.text` 里的立即数或条件分支 → `elf2nso` 重打包 → 同步 flags 与段表 size → 校验入口仍指向原地址。
- 重打包失败优先查三件事：段 size 与 file offset 不匹配、MOD0 相对偏移被移动、BSS 大小没随 data 段更新。
- 动态验证不必上真机：模拟器能跑到 `svcBreak` 之前，配合 `consoleInit` 的输出足以确认 patch 是否生效。
- 版本比对：同一游戏的旧版/新版 NSO 做 BinDiff，函数级差异往往直接指出补丁点，比从零读快一个数量级。
- `hactool` 解压只改内容不改结构，产物仍是"压缩前的 size 语义"，转 ELF 时以 memory offset 为准而不是以文件布局为准。
- `elf2nso` 默认输出未压缩段；若目标 loader 要求压缩态，需在重打包后单独压 text 段并回填 flags 与该段 size。
- 改单条指令优先改立即数，不要插入新代码：插入会改变段长度，进而牵动 MOD0 偏移、相对跳转与映像大小三处。
- 改条件分支比改常量更稳：`b.eq` 换 `b.ne` 只动 4 字节、不影响任何布局，适合"绕过校验"类目标。
- 样本带哈希校验时，要么把 flags 的哈希位清零，要么重算该段 SHA-256；前者快，但会留下"被重新打包"的痕迹。

## 攻击链与解题流程

### Step 1：容器判型与段表判读

**目的**：确定 NRO 还是 NSO、哪几段被压缩、vaddr 如何排布，避免后续所有偏移建立在错误假设上。
**命令**：`hactool -t nso game.nso`，或 `xxd -l 0x100 game.nso` 先看魔数、flags（0x0C）与段表前四项。
**失败分支**：魔数既不是 NRO0 也不是 NSO0 → 外层可能是 NCA/KIP 或加密容器，先按外层解包再回来，不要继续按本文偏移硬读。

### Step 2：解压并转成可分析的 ELF

**目的**：把压缩段还原成连续映像，让反汇编器拿到正确的段权限与 BSS。
**命令**：`hactool -t nso --uncompressed=u.nso game.nso && nx2elf u.nso game.elf`。
**失败分支**：解压报长度不符 → 用下一段 file offset 重算切片终点；仍失败则逐位试 flags，或怀疑段表被手改过。

### Step 3：入口与启动链定位

**目的**：从 `_start` 找到 `__appInit` 与 `main`，把业务逻辑与 libnx 胶水分开。
**命令**：`aarch64-linux-gnu-objdump -d game.elf | grep -n -E "svc|bl" | head -60`，配合 `strings -t x` 找服务名。
**失败分支**：符号全无、函数边界稀碎 → 先确认 image base 与段表一致，再用 Ghidra 的 AArch64 分析重跑，或从 `svc #0x1F` 反推启动链。

### Step 4：IPC 语义还原

**目的**：把 `svc #0x21` 前后的缓冲区解析成服务名与方法号，理解程序在向谁请求什么。
**命令**：Ghidra 中对常量 `0x49434653`（SFCI）与 `"fsp-srv"` 做引用查找，按 command id 给包装函数命名。
**失败分支**：CMIF 头被内联展开、找不到魔数常量 → 直接读 `svc` 前 x1 指向的缓冲区，按 u32 手工解出 magic/version/command id。

### Step 5：改点验证与重打包

**目的**：改一处常量（校验值、分支条件、密钥派生参数）并让程序按预期方向走。
**命令**：`elf2nso game_patched.elf patched.nso`，若原段是压缩态再按 flags 重新压回 text 段。
**失败分支**：loader 报无效 NSO → 检查 size/offset/哈希三者自洽，关掉哈希位或重算该段 SHA-256 后再试。

## 常见变体与绕过

- **无 MOD0 的裸 NRO**：部分自制工具链生成位置相关、无导入表的 NRO，判据是 `0x10` 处偏移为 0 或该处魔数不是 `MOD0`，此时没有动态段可捞，只能按字符串定位库函数。
- **仅 text 压缩的 NSO**：flags=1 最常见于官方游戏，判据是 bit0=1 而 bit1/bit2=0，rodata/data 直接按 size 从段表截取，不要也无脑丢进解压器。
- **三段哈希全开**：flags 高位为 1 时 loader 校验三段 SHA-256，判据是 `0x88`/`0xA8`/`0xC8` 非全零，patch 任何一段后都必须重算对应哈希。
- **外层是 NCA 或 KIP**：题面给的是打包容器而不是独立 NSO，判据是外层魔数 `NCA0`/`KIP1`，需要先解包出内层 NSO 再走本文流程。
- **自研 SDK 裸 svc**：没有 libnx 字符串、只有手写 CMIF 构造，判据是字符串表里没有 `sm:`/`fsp-srv`，只能按 svc 编号与方法号推服务语义。
- **newlib 大函数内联**：`memcpy`/`printf` 被展开成巨型函数，判据是函数里出现 `0xCCCCCCCC` 类魔数与高度展开的循环，先批量标库函数再读业务。
- **加壳或加密段**：段熵接近 8、flags 声称压缩却解压失败，判据是 `_start` 最前面有一段自解密循环，需要先静态还原解密 stub 再谈反汇编。
- **AArch32 变体**：极少数自制 homebrew 用 32 位 ARM，判据是入口处不是 `stp x29,x30` 而是 `push {r4, lr}`，需换 ARM 反汇编器与对应的 svc 约定。

## 工具与脚本模板

- hactool：`-t nso` / `-t nro` 判容器类型并打印段表，`--uncompressed=<out>` 输出解压后的 NSO。
- nx2elf：switch-tools 的转换器，NSO/NRO → ELF，段权限、BSS 与 memory offset 一并还原。
- elf2nso / elf2nro：反向重打包，patch 完用它生成可加载镜像。
- lz4.block（Python）：`decompress(data, uncompressed_size=n)` 解无帧头段，长度必传。
- xxd / hexdump：`xxd -l 0x100` 看头与 flags，`xxd -s <off> -l 0x30` 抽查段表与 MOD0。
- Ghidra + SwitchLoader：直接加载 NSO/NRO，按 MOD0/段表建段，image base 设 0。
- aarch64-linux-gnu-objdump：`-d -M no-aliases` 反汇编，`grep svc` 一次列出全部系统调用点。
- readelf：`-lS` 校验 `p_vaddr`/`p_offset`/`p_memsz` 是否与段表、BSS 一致。
- switchbrew 的 svc 表：按立即数查函数名、参数与返回约定，是判读 `svc` 的第一手资料。
- libnx 源码：`svc.h`、`ipc.h`、`sm.h` 是 CMIF 头与服务 API 的权威定义。
- BinDiff / Diaphora：同游戏不同版本 NSO 的函数级比对，快速定位补丁点。
- rizin / radare2：`aaa` 后 `axt 0x49434653` 一次列出所有引用 SFCI 常量的函数，适合没有 Ghidra 环境时快速过一遍。

```bash
hactool -t nso --uncompressed=u.nso main.nso
nx2elf u.nso main.elf
aarch64-linux-gnu-objdump -d main.elf > main.s
readelf -lS main.elf | head -40
elf2nso main_patched.elf patched.nso
readelf -h patched.nso 2>/dev/null || hactool -t nso patched.nso
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 把 `svc #0` 当成 IPC 入口 | 套用 Linux AArch64 的 `svc #0` + x8 约定 | HOS 的立即数就是调用号，IPC 是 `svc #0x21`；先看 imm 再定语义 |
| 解压报 corrupt input | 切片终点取成了文件尾而不是下一段 file offset | 按段表相邻项算 end，只有最后一段才用文件长度 |
| nx2elf 后段错位、跳转全飞 | 忽略 memory offset，默认 text 从 0 起 | 用段表 mem off 填 `p_vaddr`，image base 设 0 后重新分析 |
| Ghidra 函数边界稀碎 | 未装 SwitchLoader 或未按 MOD0 建段 | 直接开 NSO，或吃 nx2elf 产物并关掉激进分析先看入口 |
| 重打包后 loader 拒绝加载 | 改了代码长度却没同步映像大小与 MOD0 偏移 | 先改 `0x04` 映像大小，再修 MOD0/dynamic 相对偏移与段 size |
| 把 libnx 胶水当题眼 | `__appInit`/`consoleInit` 噪声大、函数还长 | 从 `main` 的调用图往下追，只被调用一次的函数优先看 |

- 验证：`readelf -lS` 中 text 的 `p_vaddr` 必须等于段表 memory offset，且 `p_memsz - p_filesz` 等于 BSS 大小或其页对齐值。
- 验证：解压后 text 长度必须精确等于段表 size，且首条指令是合法 AArch64 函数序言（`stp x29, x30, [sp, #-imm]!`）。
- 验证：每个 `svc #0x21` 都能沿 x0 回溯到会话句柄，且其缓冲区或 `smGetService` 参数能对上服务名字符串。
- 验证：patch 后的容器再用 hactool 读一遍，三段 file offset 单调递增、末段不越界、BSS 与 data 的页对齐关系不变。
- 验证：模拟器或真机上跑到原 `svcBreak` 之前的输出与 patch 前不同，才说明改点真的生效而不是被优化掉。

## 进阶方向

- 如何从 `smGetService` 的 CMIF 请求反推完整服务方法表（command id → 参数布局），并自动生成 Ghidra/IDA 的函数类型与原型？
- flags 高位开启时三段哈希如何重算，才能让官方 loader 接受 patch 后的镜像，而不必关掉校验位？
- HOS 的 ASLR 与 `svcQueryMemory` 使用模式如何影响"基址为 0"的静态假设，什么情况下必须做重定位感知的分析？
- 怎样写一个 Ghidra 脚本，用 libnx 导出表 + svc 序列给所有 `svc #0x21` 包装函数批量命名并恢复参数类型？
- NCA/KIP 容器内的 NSO 与独立 NRO 在加载语义上的差异（权限位、别名映射、romfs 挂载）如何影响静态视图？
- 如何用模拟器的 svc 日志把静态还原的 IPC 调用序列与运行时顺序对齐，找出从未被调用的死代码分支？
- 同一游戏多版本 NSO 的函数级 diff 如何映射回 C 语义，从而把"补丁改了什么"变成"业务逻辑改了什么"？
- 自研 SDK 的裸 svc 样本，怎样用方法号单调性与缓冲区大小聚类，反推出服务边界而不依赖任何符号？

## 参考来源

- switchbrew wiki 的 NRO、NSO、IPC 条目：头部字段与 CMIF 布局的社区权威整理。
- libnx 源码：`svc.h`（系统调用编号与参数）、`ipc.h`（CMIF 头与请求封装）、`sm.h`（服务管理）。
- Atmosphère loader 中对 `NsoHeader` 的结构定义与加载校验逻辑。
- hactool 源码中的 NSO 解析与 `--uncompressed` 实现，可作为段表字段语义的对照。
- switch-tools 的 `nx2elf`、`elf2nso`、`elf2nro`，是容器与 ELF 互转的事实标准实现。
- Ghidra SwitchLoader 扩展的加载说明与 MOD0 建段实现，可作为自写 loader 的参考。
