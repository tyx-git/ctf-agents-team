---
title: "CTF Pwn - Go 运行时内存布局与逃逸分析"
categories: ["pwn"]
topics:
  - "Go 对象与 span 分配器"
  - "goroutine 栈与更多栈"
  - "slice/string/map 的内存表示"
  - "GC 与 write barrier"
signals:
  - "二进制带着巨大的 Go 符号与 .gopclntab"
  - "崩溃栈出现 runtime.morestack / runtime.newobject"
  - "题目是 Go 写的服务且允许越界读写"
  - "类型断言 panic 消息泄露类型名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Go 运行时内存布局与逃逸分析

> **适用版本**：Go 1.18–1.24 的 gc 工具链，amd64/arm64 后端；size class 表、结构体字段偏移与 `mallocgc` 内联行为随版本微调，动手前需实测。
> **最后更新**：2026-12-10
> **覆盖**：Go 内存模型、可被破坏的元数据、利用原语、CTF 简化工况
> **参考**：Go 源码树 `src/runtime`、官方 `unsafe` 包文档、Go 内存模型、go.dev 的 GC 文档与博客、A Quick Guide to Go's Assembler

**与既有文章的分工**：musl/jemalloc/tcmalloc 等非 glibc 分配器的差异由 `pwn-nonglibc-heap.md` 负责，逆向侧 `.gopclntab` 与函数边界、类型名还原由 `reverse-golang-pclntab.md` 负责；本文只谈运行时对象布局、可破坏元数据与被破坏后的原语。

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

**信号一：符号表大得离谱**
`go tool nm` 输出上万条 `runtime.*`、`internal/*`、`main.*` 符号，节表里能看到 `.gopclntab`、`.gosymtab`、`.go.buildinfo`。这基本可直接判定为 Go gc 工具链产物，且大概率没有 strip，能按函数名精确定位。

**信号二：崩溃栈里出现运行时函数**
backtrace 出现 `runtime.morestack`、`runtime.newobject`、`runtime.mallocgc`、`runtime.gopanic`。`morestack` 说明栈刚增长过，`newobject` 说明崩溃点附近刚分配过对象，可据此反推触发分配的结构体类型。

**信号三：Go 服务 + 越界读写**
题目给一个 Go 写的 HTTP/TCP/JSON 服务，漏洞点在长度或索引校验上，能读出或写入缓冲区之外。这是 Go pwn 最典型的形态：不需要 libc 泄漏，一个可改的 slice 长度就够。

**信号四：panic 消息泄露类型名**
输出里出现 `interface conversion: interface {} is string, not main.Secret`，或 `runtime error: index out of range [N] with length M`。类型名、字段名与数组长度直接告诉攻击者堆上有哪些结构、itab 长什么样。

**信号五：静态链接、无 libc**
`file` 显示 statically linked，`ldd` 无效，但仍有 `runtime·rt0_go` 与 syscall 桩。此时 gadget 只能从 Go 自己的代码段取，而 `syscall.Syscall` 本身就是现成的 syscall 跳板。

Triage 决策（按序命中即停）：
1. 有 `.gopclntab` 且未 strip → 先用 `go tool nm`/`objdump` 建符号地图，走源码级定位。
2. 崩溃栈出现 `runtime.newobject` → 从分配点反推结构体类型，优先找相邻对象做 groom。
3. 存在可控的 slice/string 长度或数据指针 → 认定 OOB 原语，直接进 Step 3。
4. 有可控接口值或 map 头 → 评估伪造 itab、改 `hmap.B` 的虚调用与越界路线。
5. 只有栈写入、没有堆原语 → 转向 `gobuf` 或返回地址，按架构找 gadget 配 `syscall.Syscall`。

## 核心知识点

### 1. 分配器：mspan、mcache、mcentral 与 size class

Go 的堆分配分三层：每个 P 一个 `mcache`，按 size class 缓存 `mspan`；`mcentral` 是每种 size class 的全局池；`mheap` 管页。`runtime.mallocgc(size, typ, needzero)` 是统一入口：小于 16 字节且不含指针的对象先走 tiny allocator，其余把 size 向上取整到 size class，从 `mcache` 拿槽位并递增 `freeindex`；mcache 空了向 mcentral 要，再空向 mheap 要新 span。

size class 从 8 字节起步，8/16/24/32/48/64/80/96/112/128 一直到 32768，共数十档；超过 32KB 的对象按页直接从 mheap 分配，不与小对象共享 span。这个分级意味着请求尺寸一旦跨档，落脚点完全换一片内存。

关键结论：同一 size class 的对象在同一个 span 里按 `freeindex` 顺序紧邻返回。连续申请两个同尺寸结构体，第二个地址通常就是第一个加 `elemsize`。这让"越界写命中的是下一个分配的对象"变成确定性行为——天然的 heap groom，不需要 glibc 那套 tcache 布局技巧。

```go
// runtime/mheap.go 中 mspan 的关键字段（略去清扫状态与锁）
type mspan struct {
    next, prev *mspan
    startAddr  uintptr
    npages     uintptr
    freeindex  uintptr      // 下一个待分配槽位
    nelems     uintptr      // 槽位总数
    allocBits  *gcBits      // 谁被分配
    gcmarkBits *gcBits      // 谁被标记
    elemsize   uintptr
    spanclass  spanClass
}
```

失败分支：若目标用 `sync.Pool` 复用对象，或分配走 `make([]byte, n)` 且 n > 32KB 的大对象路径，紧邻假设失效；先打印两次分配的实际地址确认间隔，再决定 groom 序列。

### 2. slice/string：三字与二字表示，改 len 就是 OOB

`string` 是两个字 `(data, len)`，`[]T` 是三个字 `(data, len, cap)`，运行时靠这三个字完成所有边界检查。检查只信 `len`：`s[i]` 判 `i < len`，`append` 判 `cap`。因此只要能让 `len` 变大而不动真实缓冲区，读写立刻越过对象边界——这是 Go 题最常用、也最便宜的原语。

`unsafe.Slice(ptr, len)` 自 Go 1.17 起取代了手搓 `reflect.SliceHeader` 的写法；`reflect.SliceHeader` 已被标为 deprecated，因为它的 `Data` 是 `uintptr`，GC 看不到这个指针，对象可能在用之前被回收或搬走。Go 1.20 又补了 `unsafe.String`/`unsafe.StringData`/`unsafe.SliceData`，零拷贝互转有了官方出口，也意味着这类转换在真实代码里只会更多。

```go
type sliceHeader struct {   // 三字：data/len/cap
    data unsafe.Pointer
    len  int
    cap  int
}
// string 只有前两个字：data/len
h := (*sliceHeader)(unsafe.Pointer(&buf))
h.len = h.cap + 0x100       // 只改 len，越界即成立
```

失败分支：字符串常量落在 `.rodata`，改 string 的 len 只能读、写会直接段错误；要写就找堆上的 `[]byte`，或找 `string` 背后由 `[]byte` 转来的那份缓冲。

### 3. map 与接口：hmap 的桶数组、itab 的虚调用

`hmap` 里 `B` 决定桶数 `1<<B`，`buckets` 指向桶数组，每个桶放 8 个 tophash、8 个键、8 个值和一个 overflow 指针；扩容期间 `oldbuckets` 非空，查找要同时看新旧两片。改 `B` 会让索引计算落到桶数组之外，改 `buckets` 则直接换掉整片基址，两者都能把 map 操作变成任意地址读写。

接口分两种：空接口 `eface` 是 `(type, data)`，非空接口 `iface` 是 `(itab, data)`。`itab` 头部是 `Inter`/`Type` 两个指针，随后是方法地址数组 `fun[]`。Go 调接口方法时按固定偏移取 `fun[k]` 并直接调用，不校验表内容，所以把 `tab` 指向伪造表、把 `fun[0]` 写成目标地址，就是一次虚调用劫持。

```go
type hmap struct {          // 略去 noverflow/hash0/extra
    count      int
    flags      uint8
    B          uint8        // 桶数 = 1<<B
    buckets    unsafe.Pointer
    oldbuckets unsafe.Pointer
}
type iface struct {         // 非空接口：两个字
    tab  *itab              // Inter + Type + Fun[]
    data unsafe.Pointer
}
```

失败分支：若调用点先做类型断言，`runtime.assertE2T` 会比对 `itab.Type` 与目标 `_type`；伪造表必须同时给出可解引用的 `_type` 与合法 `Inter`，否则在取 `fun` 之前就 panic。

### 4. goroutine 栈：2KB 起步、morestack 搬栈与 gobuf

新 goroutine 的栈从 2KB 起，按需翻倍。函数序言的栈检查失败时进 `runtime.morestack`，它把旧栈内容整体复制到新栈、按 stack map 修正所有栈上指针——这就是"可分割栈"。因此任何一次深调用都可能让之前泄漏的栈地址失效。

栈上对象没有堆侧的 `span`/`allocBits`/类型指针，是否含指针由函数级 stack map 描述，GC 只认这张表。好处是对攻击者而言：一次栈上越界写可以直接改掉相邻局部变量与保存的返回地址，中间没有任何分配器元数据拦路。

`gobuf` 保存被切走时的 `sp`/`pc`，`runtime.gogo` 恢复现场，末尾就是 `MOVQ gobuf_sp, SP`、`MOVQ gobuf_pc, BX`、`JMP BX`。改掉一个可被调度的 g 的 `sched`，等于同时拿到栈切换与任意跳转。

```go
type gobuf struct {        // runtime/runtime2.go
    sp   uintptr
    pc   uintptr
    g    guintptr
    ctxt unsafe.Pointer
    ret  uintptr
    bp   uintptr
}
// runtime.gogo 在 asm_amd64.s 末尾恢复 SP/PC
MOVQ gobuf_sp(BX), SP
MOVQ gobuf_pc(BX), BX
JMP  BX
```

失败分支：正在运行的 goroutine，其 `gobuf.sp/pc` 是陈旧值，只有被 park 的 g 才有效；且栈刚被 morestack 搬过时旧 sp 已失效，改之前先确认目标 g 处于等待态。

### 5. GC：三色标记、写屏障与 allocBits 悬垂

GC 用三色标记：白未访问、灰待扫描、黑已扫描。不变量是黑对象不得直接指向白对象，混合写屏障在 `*slot = ptr` 时把新指针或旧值置灰来维持它；标记终止阶段有短暂 STW，清扫阶段并发回收。

分配器在两次 GC 之间只认 `allocBits`：位为 1 表示槽位被占用，为 0 就当作空闲。若攻击者能写 span 元数据，把仍被引用的对象对应的位清零（或改 `spanclass`/`nelems` 让位图解释错位），sweep 后该槽位就进了 freelist，下一次同 size class 的分配返回同一地址——两条引用指向同一内存，悬垂指针与类型混淆同时到手。

```go
// 三色不变量：黑对象不得直接指向白对象
// 写屏障在 *slot = ptr 时把 ptr 或 slot 置灰
// sweep 之后分配器只认 allocBits：位为 0 即视为空闲槽
span.allocBits.clear(i)     // 抹掉仍被引用的对象
// 下一次同 size class 的 mallocgc 返回同一地址
// 两条引用指向同一内存 → 悬垂指针 + 类型混淆
```

失败分支：若目标把 `GOGC` 关掉且长期不分配，位图改动不会立刻生效；需要一次完整 GC 加 sweep，靠制造分配阈值或调用 `runtime.GC()` 推动。

### 6. 实战：符号定位、gctrace 与 `%2e` 还原

先建符号地图：`go tool nm -size -sort address` 按地址排出全部符号，`main.main` 与 `runtime.mallocgc` 都在；`go tool objdump -s '^main\.'` 只反汇编 main 包。未 strip 的二进制还带 DWARF，能给回源码行号，定位速度接近读源码。

`GODEBUG=gctrace=1` 每轮 GC 打一行，含耗时、堆大小与目标，能看出哪条请求路径在疯狂造对象，从而反推结构体分配点。符号名里包路径中的 `.` 被转义成 `%2e`（`github.com/a/b.Check` 变成 `github%2ecom/a/b.Check`），因为字面量 `.` 在链接器符号里专门用来分隔包路径与符号名；检索前先还原，否则 grep 不到。

定位 flag 比较的思路：先在 `.rodata` 找 flag 前缀或提示字符串的地址，再找引用它的函数；校验通常是 `runtime.memequal` 或 `crypto/subtle.ConstantTimeCompare` 的调用者，也可能是手写的逐字节循环，后者在 objdump 里表现为紧凑的 `CMPB` 加条件跳转。

```bash
go tool nm -size -sort address ./chal | grep -E ' main\.|runtime\.mallocgc'
go tool objdump -s '^main\.' ./chal > main.asm
go version -m ./chal
GODEBUG=gctrace=1 ./chal
strings -a ./chal | grep -F '%2e' | head
```

失败分支：`go tool objdump` 报找不到符号说明符号被 strip，改用 `reverse-golang-pclntab.md` 的办法从 `.gopclntab` 恢复函数表，再按地址反汇编。

## 攻击链与解题流程

### Step 1：确认运行时与构建信息
**目的**：确定 Go 版本、是否 strip、有哪些符号与节，决定走源码级定位还是纯逆向。
**命令**：`go version -m ./chal`；`readelf -S ./chal | grep -E 'gopclntab|gosymtab|buildinfo'`；`go tool nm ./chal | wc -l`
**失败分支**：`go version -m` 报 not a Go executable，说明是 gccgo 或 buildinfo 被裁，改用 `strings -a ./chal | grep -m1 'go1\.'` 从版本串反推，并按 gccgo 的 libgo 布局另做评估。

### Step 2：定位入口与输入路径
**目的**：从 `main.main` 顺着参数解析找到承载用户输入的那个 slice 或 string。
**命令**：`go tool objdump -s '^main\.main' ./chal`，在输出里找 `runtime.newobject`、`makeslice`、`mallocgc` 的调用点
**失败分支**：`main.main` 只是薄 wrapper，真正逻辑在 `main.(*Server).handle` 之类的闭包里；先 `go tool nm ./chal | grep ' main\.'` 列全 main 包符号再逐个 objdump。

### Step 3：找到可改的长度字段
**目的**：确认 len/cap 在栈上还是堆上结构体里，决定 OOB 的写入路径与所需信息泄漏。
**命令**：objdump 里找 `CMPQ` 附近的边界检查，或在 gdb 里对候选结构体下 `watch -l *(long*)ADDR` 硬件写断点
**失败分支**：长度字段有符号与多重校验（`l < 0 || l > cap`）时，改它不如改 `data` 指针：指针可写就整体平移基址，效果等价且更隐蔽。

### Step 4：Groom 并验证 OOB 距离
**目的**：让受害者对象稳定落在可控对象之后，量出可复现的偏移。
**命令**：连续发两次同尺寸请求，记录两次返回的堆地址，差值应等于该 size class 的 `elemsize`
**失败分支**：地址不连续说明中间插入了 map 桶、goroutine 栈或位图页；减少一次分配、换更大 size class，或触发一次 GC 让 span 重新紧凑。

### Step 5：劫持控制流
**目的**：把 OOB 写升级成任意调用或任意跳转，绕开 PIE 与 NX。
**命令**：伪造 itab 的 `fun[0]` 经接口调用触发；或改 `g.sched` 的 `pc/sp` 后让出 CPU；或覆盖栈上返回地址配 `syscall.Syscall` 跳板
**失败分支**：itab 路线被类型断言拦下就退回 gobuf；gobuf 因搬栈失效就退回栈溢出覆盖返回地址，注意默认 PIE 需要先泄漏代码基址。

## 常见变体与绕过

- 类型断言前有 itab 校验：伪造表时把 `Type` 指向目标 `_type`、`Inter` 指向合法 `interfacetype`，`fun` 数组才不会被提前拒掉。
- map 扩容期（`oldbuckets != nil`）：此时 `B` 与实际桶数不一致，改 `B` 会读到搬迁中间态，反而能顺 `overflow` 链泄漏更多堆地址。
- cgo 程序：C 侧 `malloc` 与 Go 堆分离，OOB 只打到 C 堆，得回退到 `pwn-nonglibc-heap.md` 的思路重新做布局。
- 开了 `checkptr`（`GODEBUG=checkptr=1`）或 `-race` 的构建：`unsafe` 转换会主动 panic，先找带 `//go:nocheckptr` 的函数当跳板。
- 关闭 GC 且长期不分配的服务：位图类原语失效，转栈与 itab 路线，或先经 `runtime/debug.SetGCPercent` 恢复回收、等一轮完整 GC 再动手。
- goroutine 数量多时 `allgs`/`allm` 链表可写，改 `m.curg` 或 `g.m` 能做跨协程劫持，代价是要先知道运行时全局变量的地址。

## 工具与脚本模板

符号与规模速查，`-size` 给出每个符号的字节数（便于找大函数），`-sort address` 按地址排（便于对照崩溃地址）：

    go tool nm -size -sort address ./chal > nm.txt
    go tool nm -type ./chal | grep -c ' runtime\.'
    go tool objdump -s '^main\.' ./chal > main.asm
    go version -m ./chal

还原 `%2e` 编码的符号名，`parts[-1]` 取每行最后一段（nm 输出是地址/类型/名字，加 `-size` 后多一列大小），把包路径里的转义点换回真点：

    import subprocess
    out = subprocess.run(['go','tool','nm','./chal'], capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[-1]
        if '%2e' in name:
            print(name.replace('%2e', '.'))

trace.gdb：断在 `mallocgc` 打印每次分配的尺寸与返回地址，`finish` 后 `$rax` 即新对象地址。Go 1.17+ 用寄存器 ABI，size 在 RAX、typ 在 RBX、needzero 在 RCX；更老的版本走栈传参，需实测确认：

    set pagination off
    b runtime.mallocgc
    commands
      silent
      printf "mallocgc size=%ld\n", $rax
      finish
      printf "ret=%p\n", $rax
      continue
    end
    run

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 string 的 data 当可写缓冲 | 写入立刻 SIGSEGV 或污染 `.rodata` | 字符串常量在只读段，改 len 只能读；要写就换堆上的 `[]byte` |
| 只测一次地址差就认定相邻 | 换输入后 groom 失效、偏移漂移 | size class 随请求尺寸切换，先固定对象尺寸再测两次分配间隔 |
| 忘记 `morestack` 会搬栈 | 之前保存的栈地址全失效，指针错乱 | 任何可能触发栈增长的调用前重新泄漏，或把目标对象钉在堆上 |
| 伪造 itab 忘了 `_type` | 调用前就 panic 或打印类型时崩 | itab 头部是 `Inter`/`Type`，伪造表必须给出可解引用的 `_type` |
| 改完 allocBits 没推动 GC | 位图改了但内存没被复用 | 需要一次完整 GC 加 sweep，`GOGC=off` 时制造分配或调 `runtime.GC()` 推动 |
| 以为 Go 二进制没法 ROP | 找不到经典 `pop rdi; ret` 就放弃 | Go 代码段仍有大量 gadget，`syscall.Syscall` 就是现成 syscall 跳板 |

## 进阶方向

- 用 DWARF 与 `runtime.newobject` 的调用点自动标注堆上每个对象的类型，把 Go 堆变成带类型的内存地图。
- 研究 `sync.Pool` 与 `runtime.Pinner`（Go 1.21+）造成的生命周期错位，构造不需要改位图的悬垂引用。
- 分析 `hchan` 的环形缓冲与 `sudog` 链表，做跨 goroutine 的 UAF 与阻塞态劫持。
- 研究 cgo 边界：Go 指针传给 C 后 GC 不再跟踪，`runtime.cgoCheckPointer` 只在调试模式生效。
- 逆向 `funcdata` 与 stack map 的编码格式，构造能骗过 GC 的伪指针，让回收器自己制造重叠对象。

## 参考来源

1. Go runtime 源码目录 — https://github.com/golang/go/tree/master/src/runtime — 访问于 2026-12-10
2. Go 官方 unsafe 包文档 — https://pkg.go.dev/unsafe — 访问于 2026-12-10
3. The Go Memory Model — https://go.dev/ref/mem — 访问于 2026-12-10
4. A Guide to the Go Garbage Collector（go.dev 官方 GC 指南，同源博客系列） — https://go.dev/doc/gc-guide — 访问于 2026-12-10
5. A Quick Guide to Go's Assembler — https://go.dev/doc/asm — 访问于 2026-12-10
6. Go Slices: usage and internals（go.dev 博客） — https://go.dev/blog/slices-intro — 访问于 2026-12-10
