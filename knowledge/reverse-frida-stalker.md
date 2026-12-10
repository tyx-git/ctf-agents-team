---
title: "CTF Reverse - Frida Stalker：指令级追踪与执行流还原"
categories: ["reverse"]
topics:
  - "Stalker"
  - "指令追踪"
  - "动态插桩"
  - "执行流"
signals:
  - "静态反编译只剩 sub_xxx，关键校验函数没有任何导出名可挂"
  - "换成全 A 输入就走进另一条分支，正确路径只在特定字节下出现"
  - "需要逐条记录指令执行时的寄存器与内存读，静态看不出算法入口"
  - "目标是 Android arm64-v8a 的 so、iOS Mach-O 或 Linux x86_64 用户态 ELF"
  - "设备上 frida-server 为 16.7/17.x，/proc/net/tcp 里能看到 69A2 端口（27042）在听"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Frida Stalker：指令级追踪与执行流还原

> **适用版本**：Frida 16.7 / 17.x（客户端与 frida-server 主版本需一致），frida-gum 的 Stalker；Android 8–15 arm64-v8a、iOS 14–18、Linux 5.x–6.x x86_64 用户态目标
> **最后更新**：2026-12-10
> **覆盖**：Stalker 的重编码模型与五类事件、transform 与 putCallout 取寄存器与内存、执行流还原与块序列比对、性能与稳定性调优、反 Stalker 检测的识别与绕过
> **参考**：frida-gum 的 Stalker 源码与 JS API 文档、Frida 官方文档的 Stalker 章节、Frida CodeShare 上的公开追踪脚本、gum 自带的 stalker 测试用例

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

**判读：先看有没有「钩得住的函数」，没有就直接上 Stalker**：`enumerateExports` 全是 `sub_`，`Interceptor.attach` 只能挂 `memcmp` 这类库函数，说明校验被内联进一个匿名函数。
这时不要再猜入口，改从数据流反推：hook 读入函数拿 buffer 地址，再对消费它的线程开 `Stalker.follow`。

**信号：同一程序两种输入走两条几乎一样的路径**：反编译里两条分支代码量相当，只在某个 `cmp` 后分叉，且分叉点前后都有循环。
用 `events.block` 各跑一遍，按块地址序列找第一个不同的块，那就是校验点；比人眼扫伪代码快一个数量级。

**信号：必须拿到「每条指令的寄存器值」才能推进**：校验被拆进多个函数、用 `cmov`/`setcc`/查表消掉明显分支，或者逻辑在解释器里按 opcode 派发。
只有 `transform` 加 `putCallout` 能在不 patch 代码的前提下读到每条指令执行前的 `x0..x7`/`rax..r15` 与 `[base+index]`。

**判读：目标是否适合 Stalker**：用户态 ELF 与 so（Android arm64-v8a、iOS Mach-O、Linux PIE）都能追；内核模块、`seccomp` 拦住 `mprotect`、或全程 `ptrace` 自锁的目标不适合，因为 Stalker 要在进程内分配可执行内存并重编码。
先确认 `frida -U -f pkg --pause` 能停住、`Process.enumerateModules()` 能列出来，通道才算合格。

**判读：版本与端口先对齐**：`frida --version` 与设备侧 `frida-server --version` 主版本不一致时，`events` 字段与 `Stalker.parse` 的输出形态都可能变，先在空程序上验证一遍再上目标。
`/proc/net/tcp` 里出现 `69A2` 说明 server 在听，端口被改过就先 `adb forward` 或换 server 启动参数。

**判读：先排除「根本不需要 Stalker」**：目标调 `memcmp`/`strcmp` 时，`Interceptor.attach` 的 `args[0]` 与 `args[1]` 直接就能读到期望串，成本只有 Stalker 的百分之一。
只有比较被内联、或被拆成逐字节算术时，才值得开追踪；先便宜后昂贵是这条链的纪律。

## 核心知识点

### 1. Stalker 的执行模型：重编码、事件队列与信任阈值

Stalker 不改目标字节，而是把即将执行的基本块重编码到 gum 自己分配的可执行内存，块尾再跳回原地址；CPU 跑的是副本，而 `CpuContext.pc` 仍是原始地址。因此 CRC 与首字节自校验的目标在 Stalker 下通常照样通过，这点比 `Interceptor` 的 inline patch 安全得多。

- 四个入口：`Stalker.follow(threadId, options)` 接管线程（不带参数即当前线程）；`transform(iterator)` 在块首次翻译时逐条遍历指令；`events` 加 `onReceive(events)` 收事件流；`Stalker.unfollow` 与 `flush` 收尾。
- 翻译只发生一次：同一块第二次执行不会再进 `transform`，但 `putCallout` 插进去的回调每次都触发，所以回调里要自带过滤与计数。
- 事件五类：`call`、`ret`、`exec`、`block`、`compile`；不设 `onReceive` 时事件只是堆在队列里，必须 `Stalker.flush()` 才会送上来。
- 队列：`Stalker.queueCapacity` 默认 16384 条，`Stalker.queueDrainInterval` 默认 250 毫秒；窗口长且事件全开时会溢出，表现为块序列中间断了一截。
- `Stalker.trustThreshold` 默认 1：代码被执行过一次后才认为它不会被改写；`-1` 永不相信（每块重译，最慢但能跟上自解密），`0` 一开始就信任（最快，自修改代码会跑错）。
- 与调试器的差别：Stalker 是每条路径都过一遍而不是断点停一次，所以循环次数与分支走向天然可得，代价是 10–100 倍膨胀。

```javascript
const TID = Process.getCurrentThreadId();
Stalker.follow(TID, {
  events: { block: true, call: true, exec: true },
  onReceive(events) {
    const ev = Stalker.parse(events, { annotate: true, stringify: true });
    send({ tid: TID, ev: ev });
  }
});
Stalker.unfollow(TID);
Stalker.flush();
```

### 2. 追踪粒度：五类事件各自回答什么

- `block`：给 `[start, end)` 的块区间，块边界由翻译器决定（遇到跳转即截断）。它回答「执行了哪些块、各几次」，序列就是控制流骨架，可直接与 IDA 的 CFG 对齐。
- `call` / `ret`：给 `[location, target, depth]`，`depth` 是 Stalker 维护的影子栈深度。用它能拼出调用树，回答「谁在什么位置调了校验函数」，不受尾调用与递归干扰。
- `exec`：给 `[location, target]`，只在控制流指令上产生。它只给边不给点，比 `block` 省很多，重建 CFG 时首选。
- `compile`：给 `[start, end]`，每有新块被翻译就产生一条。用途是发现运行时才出现的代码：解密后的段、JIT 桩、VM 的 handler 表；`start` 落在匿名可执行段而不是模块映射里，就是新代码的判据。
- `onCallSummary(summary)`：不解析事件也能拿到 `{target: count}`，做热点定位最省事，缺点是只有目标没有调用点与深度。
- 组合经验：先用 `block` 加 `onCallSummary` 把范围砍到三五个函数，再对这段开 `exec`，最后才上逐指令 callout；顺序反了会在库函数里烧掉全部时间。
- 量级对比：同一段校验循环，`block` 只有几行，`exec` 几十行，逐指令 callout 上千行；先按量级选粒度，再按需加细，不要一上手就全开。
- 落盘形状：`block` 与 `compile` 是二元组，`call` 与 `ret` 是带 `depth` 的三元组，`exec` 是二元组；开 `annotate` 后变成带字段名的对象，`stringify` 保证 `NativePointer` 能进 `JSON`。
- 判据：块序列里同一个 `start` 连续出现 N 次且 N 与输入长度一致，基本就是逐字节循环；此时 `end - start` 通常只有几十字节。

### 3. 取寄存器与内存：transform 与 putCallout

- `transform(iterator)`：`iterator.next()` 返回 `Instruction`，字段有 `address`（NativePointer）、`size`、`mnemonic`、`opStr`、`groups`；迭代器必须消费到底，中途 `return` 会让块被截断，后续执行直接跑偏。
- 插桩：`iterator.putCallout(cb)` 在该指令执行前调用 `cb`，回调参数是 `CpuContext`（老脚本里的 `this.context` 是同一对象）；它可读也可写，写寄存器等于不改代码地改分支。
- x64 上下文：`pc`（同义字段 `rip`）、`sp`、`rax` 到 `r15`、`xmm0` 到 `xmm15`；arm64：`pc`、`sp`、`fp`、`lr`、`x0..x28`，浮点走 `d0..d31` 与 `q0..q31`。
- 读内存：`Memory.readByteArray(ptr, n)` 返回 `ArrayBuffer`，`send` 可直接序列化；`ptr.readUtf8String()` 与 `readCString()` 读串；一律包 try/catch，回调里抛异常会让目标线程当场崩。
- 取栈：`Thread.backtrace(this.context, Backtracer.ACCURATE)` 依赖 `.eh_frame` 展开信息，没有时退回 `Backtracer.FUZZY` 扫栈，拿到的地址要用模块基址换算。
- 过滤优先：先比 `opStr` 里的基址寄存器与已知 buffer 是否落在同一区间，命中才记录，避免每条指令都跨语言回调。
- 寄存器集合：`instruction.regsAccessed` 直接给出读与写两个数组，做污点式筛选比解析 `opStr` 更稳，也不受寄存器别名与位宽写法影响。
- 判据：回调里 `context.pc` 应等于 `instruction.address`；不等说明读到的是重编码后的地址，静态对齐必须用 `instruction.address`。

```javascript
Stalker.follow(Process.getCurrentThreadId(), {
  transform(iterator) {
    let insn;
    while ((insn = iterator.next()) !== null) {
      if (insn.mnemonic === "cmp" || insn.groups.includes("call")) {
        const at = insn.address, op = insn.opStr;  // 先固定，别让闭包读循环尾
        iterator.putCallout(ctx => console.log(at, op, ctx.pc, ctx.sp));
      }
    }
  }
});
```

### 4. 实战范式：从事件到答案

- 定位读输入的指令：先用 `Interceptor` 在读入函数上拿 buffer 与长度，把地址区间传进 transform，`opStr` 里基址落在该区间、且带偏移的那条就是消费输入的点。
- 对齐 `cmp` 立即数：逐字节循环里 `cmp w8, #0x66` 或 `cmp byte ptr [rbp-0x30+rcx], 0x66` 的立即数就是期望字节。记录「指令地址、立即数、轮次」三列，按循环体首地址分组再按轮次排序，直接拼出 flag。
- `memcmp` 优先：`Interceptor.attach(Module.getExportByName(null, "memcmp"))` 后把 `args[0]` 与 `args[1]` 按 `args[2]` 长度打出来，期望串立刻到手；`strcmp`、`strncmp`、`bcmp` 同理，很多题根本走不到 Stalker。
- 重建 CFG：`exec` 事件按 `location → target` 建边，再用 `call`/`ret` 的 `depth` 分层，得到块级 CFG 加函数级调用图；间接跳转与尾调用的真实目标都在里面，比静态 CFG 更准。
- 导出块序列做相似度：把 `block` 的 `start` 减去模块基址得模块内偏移，两次输入各导一份 JSON，用 `difflib.SequenceMatcher` 找首个差异块，它上一条 `cmp` 就是校验点。
- 直接改寄存器跳过校验：只判是否相等的目标，在比较后的 callout 里改写 `zf`/`rax`，或直接把 `pc` 指向成功分支；这能快速拿到「通过」，但拿不到 flag 的原始值。
- 硬编码密文表：对照值不在立即数里时，先用 `Memory.scan` 在 `.rodata` 找可疑表，再在 callout 里记「读表指令 + 表项下标」，两处一对就能还原映射。
- 判据：收集到的立即数若随输入变化，说明它是变换用的常量（`xor`/`add`），要按逆运算还原；只有与轮次一一对应、且在一次成功运行里固定不变的才可能是期望字节。

### 5. 稳定性与性能：把 100 倍膨胀压回可接受

- 膨胀来源：每块重编码，加上 callout 跨语言回调。经验值：只开 `block` 约 5–10 倍，事件全开加 callout 可到 50–100 倍，长循环里直接超时。
- 窗口要短：只覆盖目标函数，`onEnter` 里 follow、`onLeave` 里 unfollow；对整段 `main` 开窗通常比题目超时还长。
- 线程要单一：用 `Process.enumerateThreads()` 选真正跑逻辑的线程；对跑 JS 的线程 follow 会把 Frida 自己的运行时也卷进来，日志里全是 gum 与 art 的块。
- 排除库：`Stalker.exclude(Process.getModuleByName("libc.so"))`，`libart.so`、`libc++_shared.so` 一并排除；判据是日志里 `location` 落在这些模块的比例超过九成。
- 运行时：`--runtime=v8` 是默认值，JS 执行快但内存占用大；`--runtime=qjs` 用 QuickJS，启动快、内存小，循环里回调更慢。合法值只有这两个，写成 `quick` 会在启动时报 `invalid runtime`。
- 队列调优：`Stalker.queueCapacity` 从 65536 起步，`Stalker.queueDrainInterval` 调到 50 毫秒让 `onReceive` 更勤；容量是拿内存换不丢事件，一条事件约 20–40 字节。
- 传输成本：`send` 每批事件都要跨进程搬一次，高频窗口先在设备侧落二进制，再 `adb pull` 离线解析，比在 JS 里拼 `JSON` 便宜。
- 收尾：`Stalker.unfollow()` 后立刻 `Stalker.flush()`，再 `Stalker.garbageCollect()` 回收 code cache；同一线程重复 follow 会叠加，事件与耗时都成倍。
- 自解密目标：等 `dlopen` 或解密完成后再 follow，代码被改写后用 `Stalker.invalidate(addr)` 让旧块失效，否则跑的是解密前的副本。

### 6. 常见题型与判据

- 逐字节校验自动求解：Stalker 收 `cmp` 立即数，脚本拼 flag；先试 `memcmp` 钩子，命中就不必开追踪。
- 盲盒「只知哪个函数被调用」：`onCallSummary` 或 `call` 事件按 `target` 聚合，换输入看哪个 `target` 的计数发生变化，变化处就是校验函数。
- VM 与解释器 dispatch：follow 跑 VM 的线程，`exec` 里筛落在 dispatch 函数范围内的跳转，统计 `target` 直方图，每个 handler 地址对应一个 opcode；再在 dispatch 处读 opcode 寄存器，建出 opcode 到 handler 的表。
- 壳的自解密：解密后 `compile` 事件开始出现新块且 `start` 落在匿名段，用 `Memory.readByteArray(start, end - start)` 把重编码后的块 dump 出来做二次反编译。
- 反 Stalker 检测：读 `/proc/self/maps` 找匿名可执行段、用 `rdtsc` 测耗时、或比较返回地址是否在本模块内；应对见「常见变体与绕过」。
- 位宽陷阱：`movsx` 与 `movzx` 之后 `cmp` 的位宽若与输入字节宽度不一致，拼出来的值会差 `0x80`，一律按目标寄存器宽度加符号扩展还原。
- 同一校验有多份内联副本：换输入后热点块变了、立即数集合却一致；按立即数集合去重，别把三份副本当成三层校验。
- 长度与校验和：先解长度字段再解字节，末尾常带 CRC 或异或和，把这部分单独收集、离线解方程。

## 攻击链与解题流程

顺序是先确认能注入、再缩小到函数、最后才逐指令取数；反过来做会在库函数里烧掉所有时间。

### Step 1：确认注入通道与目标线程

**目的**：证明能 spawn 或 attach，并找到真正跑校验的线程。
**命令**：`frida-ps -Uai | grep -i target`、`adb shell "grep -i 69A2 /proc/net/tcp"`、`frida -U -f com.example.app --pause -e "console.log(Process.arch, Process.getCurrentThreadId())"`。
**失败分支**：`Failed to spawn: unable to find process` 是包名错或多进程（`android:process`）；`permission denied` 是 SELinux 或未 root；`Failed to connect` 是 server 版本与端口不匹配。

### Step 2：在目标函数上开窗

**目的**：把追踪窗口压到几百条指令以内，避免全程膨胀。
**命令**：`frida -U -f com.example.app -l trace.js`，脚本里在 `Interceptor.attach` 的 `onEnter` 调 `Stalker.follow()`，在 `onLeave` 调 `Stalker.unfollow()` 与 `Stalker.flush()`；入口未知时先 hook `memcmp` 或读入函数再开窗。
**失败分支**：日志为空说明没设 `onReceive` 或窗口没覆盖到；日志里全是 `libc` 说明 `Stalker.exclude` 没生效，或把窗口开在了错误的调用点。

### Step 3：先看骨架，用 block 与 call 缩小范围

**目的**：在不开逐指令回调的前提下，把注意力砍到三五个函数。
**命令**：`onReceive` 里 `send(Stalker.parse(events, { annotate: true, stringify: true }))` 落盘，再 `python3 -c "import json,collections;d=json.load(open('bx.json'));print(collections.Counter(e['start'] for e in d).most_common(10))"` 看热点块。
**失败分支**：`onReceive` 只触发一次就没了，是 `flush` 时机不对；块地址大量落在匿名段，说明追到了 JIT 或壳的代码，要靠 `compile` 事件区分。

### Step 4：逐指令取寄存器与内存

**目的**：把「第 i 个输入字节被哪条指令读、与什么比较」钉死。
**命令**：`transform` 里用 `putCallout` 只对 `opStr` 命中输入区间、或 `mnemonic` 为 `cmp` 的指令插桩，输出统一成 `addr,opStr,regs` 一行，事后用脚本切分。
**失败分支**：一加回调就崩，多半是 `readByteArray` 读了未映射页，先用 `Process.findRangeByAddress` 判定再读；值恒为零，是把回调参数与 `this.context` 混用读错了上下文。

### Step 5：还原数据并离线验证

**目的**：证明候选字节真能让目标走成功分支，而不是只过第一层。
**命令**：`printf '%s' "$FLAG" | adb shell /data/local/tmp/chall`、`python3 solve.py blocks.json cmps.json`，必要时用 `frida -U -f pkg -l verify.js` 复跑同一窗口对照日志。
**失败分支**：仍失败说明还有第二层（长度、校验和、反调试），回 Step 3 找未覆盖的路径；只在 Frida 下成功则是环境差异，需要补检测点。

## 常见变体与绕过

- **反 Stalker：扫匿名可执行段**：程序读 `/proc/self/maps` 找 `rwx` 匿名段，或用 `dl_iterate_phdr` 比对地址归属。
  应对：`Stalker.exclude` 掉检测函数所在模块，或把检测段单独 `unfollow`，再不行改走离线 Unicorn 复现。
- **反 Stalker：返回地址归属检测**：在信号处理器或 `__builtin_return_address` 里看返回地址是否落在自己 `.text` 内，Stalker 下它指向 gum 的 code cache。
  应对：`trustThreshold` 解决不了这类检测，只能用 `Interceptor.replace` 把检测函数返回值改成正常，或让该段原生执行。
- **时序检测**：`rdtsc` 或 `clock_gettime` 两次取值的差值被放大十倍以上。
  应对：hook 时间函数返回单调常数，或在 callout 里把读到的值改小；判据是同一输入在开追后固定走失败分支。
- **自修改代码**：解密后原地改写 `.text`，Stalker 缓存的是旧块。
  应对：在解密函数返回后调 `Stalker.invalidate(addr)`，或直接对解密后的区段重新 follow。
- **重编码导致静态地址对不上**：日志里的块地址不在模块映射范围内。
  应对：一律用 `instruction.address` 记录，导出前先减模块基址，换一次加载基址也不会错位。
- **多线程与异步校验**：校验在 `pthread_create` 的子线程或 `dispatch_async` 里做，主线程 follow 到的全是空转。
  应对：hook `pthread_create` 或 `clone`，在子线程入口开窗，或用 `Process.enumerateThreads()` 逐个短窗口试。
- **`cmov` 与 `setcc` 抹平分支**：`exec` 事件里看不到对应的 `jcc`。
  应对：改看 `mnemonic` 为 `cmovcc`、`setcc` 的指令，在 callout 里读标志位与源操作数。
- **Stalker 与 Interceptor 互相干扰**：同一函数既 inline hook 又 follow，桩被重编码后 hook 失效或递归。
  应对：先 `unfollow` 再 attach，或只保留一种；两者都要时把钩子挪到未被追踪的调用者。

## 工具与脚本模板

清单按「通道、定位、取数、落盘」排列；骨架直接存成脚本，替换模块名与过滤条件即可复用。

    - `frida -U -f com.example.app -l trace.js`：spawn 注入，脚本在第一个用户态指令前加载，适合要抓 `JNI_OnLoad` 的目标。
    - `frida -U -l trace.js com.example.app`：attach 已运行进程，适合已经手动点到校验界面的目标。
    - `frida-trace -U -f com.example.app -i "memcmp" -i "strcmp"`：三十秒确认比较是否走库函数，命中就不必开追踪。
    - `Process.enumerateModules()`：拿模块基址与大小，把块地址换算成模块内偏移。
    - `Memory.scan(base, size, "66 6c 61 67 7b")`：在只读段搜 `flag{` 之类特征串，常能直接命中硬编码期望值。
    - `Interceptor.attach(addr, { onEnter, onLeave })`：取入参与返回值，也是开窗最常用的触发点。
    - `Stalker.follow(tid, opts)`：`opts.events` 只开需要的位，不带 `tid` 即当前线程。
    - `Stalker.unfollow()` 与 `Stalker.flush()`：收尾固定顺序，flush 晚一步就丢最后一批事件。
    - `Stalker.parse(events, { annotate: true, stringify: true })`：解析成可 JSON 化的对象再落盘。
    - `File` 落盘：`onReceive` 里同步写会拖慢目标，只适合低频窗口；高频窗口改用 `send` 交宿主侧写盘。
    - Python 侧：`Counter` 找热点块、`difflib.SequenceMatcher` 比对两条块序列、`struct.unpack` 还原立即数。

设备侧落盘骨架（四条空格缩进，存成脚本注入）：

    const f = new File("/data/local/tmp/stalk.log", "w");
    Stalker.follow(Process.getCurrentThreadId(), {
        events: { block: true, call: true },
        onReceive(events) {
            f.write(JSON.stringify(Stalker.parse(events, { stringify: true })) + "\n");
            f.flush();
        }
    });
    // 收尾：Stalker.unfollow(); Stalker.flush(); 再 adb pull /data/local/tmp/stalk.log

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `onReceive` 只触发一次就再没数据 | 窗口结束时没 flush，或事件队列溢出 | 收尾固定 unfollow 后 flush，并把 `queueCapacity` 调大 |
| 块地址全落在匿名段 | 追到了 gum 的 code cache 或壳的 JIT 段 | 记录用 `instruction.address`，并 `Stalker.exclude` 掉库模块 |
| 一加回调进程就崩 | `readByteArray` 读了未映射页，或回调里抛异常 | 先用 `findRangeByAddress` 判定可读，再读并包 try/catch |
| 开追踪后固定输入开始失败 | 目标用 `rdtsc` 测耗时，或扫 `maps` 找匿名段 | hook 时间函数返回常数，或把检测函数所在的段排除 |
| 拼出的 flag 每字节都差高位 | 比较的是符号扩展后的三十二位值，却按八位拼装 | 按目标寄存器位宽与符号扩展还原，不要直接截低八位 |
| 重复 follow 后耗时翻倍 | 同一线程窗口叠加，code cache 越滚越大 | 收干净窗口，必要时 `garbageCollect` 后再开 |

验证要点：

- 同一组输入跑两次，`block` 序列必须完全一致；不一致说明存在未固定的地址或随机数依赖，先解决再谈结论。
- 候选 flag 必须在真机上跑通成功分支，且日志里能对上「第 i 字节对应第 i 条 `cmp`」。
- 反检测绕过要验证「不开追踪与开追踪结果一致」，只关掉检测点而结果不同，说明还有第二处检测。
- 所有地址都要记成模块内偏移而不是绝对值，换一次加载基址才不会全部错位。
- 把耗时、事件条数、是否丢事件一并记进结论，否则复现时分不清是环境差异还是逻辑错误。

## 进阶方向

- 用 CModule 写原生 callout，把高频过滤逻辑编译进目标进程，绕开 JS 回调的跨语言成本。
- 用 `Stalker.follow` 的 `data` 选项挂自定义上下文，把「当前在第几轮校验」随块一起带下去。
- 把 `block` 序列与 IDA 的 CFG 做图同构匹配，自动给匿名函数映射静态名字。
- 覆盖率引导的输入搜索：以新块数量为反馈做变异，专治多层分支的 crackme。
- 与 Unicorn 或 Triton 结合：Stalker 只在关键区间采寄存器快照，离线做符号执行，避开在线检测。
- iOS 侧追 Swift 与 ObjC 桥接后的 native 校验，`ObjC.classes` 只用来找入口。
- 用 frida-gadget 免 root 注入后再开 Stalker，绕过「检测 frida-server 端口」的一类反调试。
- 把一整套追踪脚本接进 frida-python 做回归：固定输入集批量跑，块序列存基线，程序一更新就比对差异。

## 参考来源

- frida-gum 源码中的 `gumstalker.c` 与 `gumstalker.js`，事件格式与 `parse` 的语义以此为准
- Frida 官方文档 JavaScript API 的 Stalker 一节：`follow`、`transform`、`parse`、`queueCapacity`、`trustThreshold`
- Frida 官方文档的 Stalker 教程与 `frida-trace` 用法说明
- Frida CodeShare 上带 `stalker` 与 `trace` 标签的公开脚本
- 《Practical Binary Analysis》中关于动态二进制插桩与指令追踪的章节
- 《Learning Linux Binary Analysis》中运行时插桩与进程内存的相关章节
