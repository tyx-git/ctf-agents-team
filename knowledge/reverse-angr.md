---
title: "CTF Reverse - angr 符号执行实战"
categories: ["reverse"]
topics:
  - "Project 加载与 SimState 构造"
  - "explore 的 find/avoid 与状态管理"
  - "符号内存、约束求解与解提取"
  - "hook 与 SimProcedure 替换库函数"
  - "路径爆炸控制与单字节分片"
  - "unicorn 引擎与求解性能优化"
signals:
  - "readelf -h 显示 Type: EXEC（非 PIE），文件头为 7f 45 4c 46，镜像基址落在 0x400000"
  - "字符串里存在 Correct / Wrong / Invalid password，且只作为 printf 的参数出现"
  - ".text 节内 call __isoc99_scanf 之后紧跟逐字节 cmp/jz 循环，所有失败分支跳到同一块"
  - "节名为 .note.go.buildid（Go）或存在 rust_eh_personality（Rust），纯 C 符号执行假设不成立"
  - "反汇编出现 syscall 且 rax=101（ptrace）或 rdtsc，说明带反调试"
  - "读取固定长度输入后做 xor/rol 再与 .rodata 常量数组比较"
  - "ldd 报 not a dynamic executable（静态链接），libc 内部函数无法被自动替换"
load_when: "目标是无网络交互、分支密集、以输入做纯算法校验的 ELF/PE，需要判断该用符号执行还是手工逆推时加载本文"
---

# CTF Reverse - angr 符号执行实战

> **适用版本**：angr 9.2.x（含 claripy 9.2.x、pyvex 9.2.x、cle 9.2.x）、Python 3.9–3.12；8.x 及更早的旧接口不在本文范围
> **最后更新**：2026-12-13
> **覆盖**：SimState 构造、find/avoid 寻址、符号内存与约束、SimProcedure hook、路径爆炸控制、unicorn 加速、与手工逆推的分工
> **参考**：angr 官方文档、angr/claripy/pyvex/cle 仓库、angr-doc 示例集、SOK 论文（Shoshitaishvili et al., IEEE S&P 2016）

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

**判据（看到 X 说明 Y）**

- 看到 `readelf -h` 的 `Type: EXEC` 且无 `DYN`，说明地址固定，`entry_state()` 不用处理 PIE 重定位，`find=0x4011a6` 这类常量地址可直接用。
- 看到 `call __isoc99_scanf` 且参数是 `"%32s"`，说明输入长度已确定，符号输入长度就取 32 字节，多给会引入无约束的自由度。
- 看到 `Correct`/`Wrong` 只出现在 `printf` 参数里，说明可以放弃找成功块地址，用 `b'Correct' in state.posix.dumps(1)` 做 find 谓词，抗地址变动。
- 看到失败分支全部跳到同一个基本块，说明分支之间无数据依赖，`explore` 的 `avoid` 只需填一个地址，状态树很窄。
- 看到 `.rodata` 里有 256 字节高熵表，且 `.text` 有一段 `movzx`+`xor` 索引，说明是表驱动（S 盒/RC4），手工反解比 angr 快一个数量级。
- 看到 `0x9e3779b9` 或 `0x61c88647` 常量，说明是 TEA/XTEA 族，先把算法认出来写解密器，符号执行只在最后验证。
- 看到 `syscall` 且 `rax=101`（ptrace）或 `rdtsc` 做时间差，说明反调试在场；angr 里这些 syscall 会返回无约束值，必须 hook 成固定返回。
- 看到 `.note.go.buildid`、`runtime.morestack`、`rust_eh_personality`，说明运行时初始化路径极长，符号执行代价不可接受，应转 `GoReSym`/`rustfilt` + 手工逆推。
- 看到 `ldd` 报 not a dynamic executable，说明静态链接，`auto_load_libs=True` 会载入整个 libc 镜像并立刻路径爆炸。
- 看到输入长度由第一个字节决定（`read(0,&n,1)` 后 `malloc(n)`），说明约束维度不定，必须先把长度爆破成具体值。

**决策（看到 X → 下一步）**

- 纯约束型（比较常量）→ 直接写 `entry_state(stdin=SimFile(...))` + `explore`，20 分钟内应出解。
- 表驱动/已知算法 → 先逆出算法写 python 解密，仅用 angr 验证最后一层，避免把 256 轮循环交给符号执行。
- 反调试在场 → 不要试图让 angr 绕过；先用 gdb `catch syscall ptrace` 或 `patch` 掉调用，再决定是否符号执行。
- 静态链接/Go/Rust → 立刻放弃全程序符号执行，改用 Ghidra 定位校验函数，只对那段函数做局部符号执行或直接逆推。
- 路径数超过 10^4 → 先加 `avoid`、限循环次数、hook printf，再考虑按字节分片；否则换思路。
- 输入通过 `argv` 传入 → `entry_state(args=['./chall', 'A'*32])`，符号值用 `state.memory.store` 写到 `argv[1]` 指向的缓冲区。
- 输入通过网络/`read` 进入 → hook `recv`/`read` 返回符号内存，不要指望 `SimFile` 自动覆盖非 stdin 通道。

**补测清单（按序执行，命中即止）**

1. `file ./chall; checksec --file=./chall` —— 确认架构、PIE、NX、静态/动态。
2. `objdump -d -M intel ./chall | grep -nE 'scanf|strcmp|memcmp|strlen|ptrace'` —— 定位输入点与比较点。
3. `rabin2 -zz ./chall | grep -iE 'correct|wrong|flag|invalid'` —— 拿到成功/失败字符串。
4. `strings -a ./chall | grep -cE 'GCC:|clang'` —— 判断编译器与是否 strip。
5. `timeout 60 python3 -c "import angr; angr.Project('./chall', auto_load_libs=False)"` —— 先确认加载不报错。
6. 用 `gdb` 单步看成功路径 prints 什么，反推 find 谓词该写字符串还是地址。

## 核心知识点

### Project 加载与状态构造

- `angr.Project(path, auto_load_libs=False, load_debug_info=False)` 是唯一正确起点，两个 `False` 直接决定后续能不能在分钟级收敛。
- PIE/非 PIE 的差别体现在 `project.loader.main_object.mapped_base`：非 PIE 通常是 `0x400000`，`find` 用文件里的虚拟地址即可。
- 裸二进制（固件、shellcode）用 `Project(path, main_opts={'arch': 'arm', 'base_addr': 0x8000, 'entry_point': 0x8000})`。
- 四种 state：`entry_state()` 从入口走 libc 初始化；`blank_state(addr=)` 只给寄存器和栈，最快；`call_state(addr, args=[...])` 模拟一次函数调用；`full_init_state()` 会跑共享库构造器，最慢但最完整。
- `entry_state()` 在动态链接程序上会先执行 `__libc_start_main`，若 `auto_load_libs=False`，angr 用 SimProcedure 兜住，路径通常可控。
- 寄存器读写：`state.regs.rax`、`state.regs.rip`；内存：`state.memory.load(addr, n, endness=project.arch.memory_endness)`。
- 便捷接口 `state.mem[addr].uint32_t` 只对具体地址可靠，把符号当地址会抛异常，别在循环里用。
- `state.globals` 是可写 dict，用来挂计数器（循环限次）和临时标记，跨 `step` 保留。
- `project.factory.block(addr)` 拿到 Capstone/VEX 视图，可用于在脚本里做“这条指令是不是 `cmp`”的粗筛。

```bash
file ./chall && readelf -h ./chall | sed -n '1,12p'
objdump -d -M intel --no-show-raw-insn ./chall | grep -nE 'call.*(scanf|strcmp|memcmp)' | head
rabin2 -zz ./chall | grep -iE 'correct|wrong|flag' | head
python3 - <<'PY'
import angr
p = angr.Project('./chall', auto_load_libs=False)
print(p.arch, hex(p.entry), hex(p.loader.main_object.mapped_base))
PY
```

### 符号变量、内存建模与约束

- 符号位向量：`claripy.BVS('flag', 8*N)` 得到 N 字节；`claripy.BVV(0x41, 8)` 是具体值；`claripy.Concat` 拼接。
- 输入注入有两条路：`entry_state(stdin=angr.SimFile('stdin', content=sym, size=N))`，或在已知缓冲区地址 `state.memory.store(buf, sym)`；前者更稳，后者更可控。
- `angr.SimFile` 在 9.2.x 顶层可导入；若报 `AttributeError`，改用 `from cle.backends import SimFile`，两者语义一致。
- `state.solver.add(constraint)` 是把“外部已知条件”灌进去的唯一入口（例如首字节是 `flag{`）。
- `state.solver.eval(expr, cast_to=bytes)` 只取一个解；`eval_upto(expr, 5)` 取多个；`eval_one` 在解不唯一时直接抛异常，正好用来探雷。
- `state.solver.satisfiable()`、`min/max` 用来判断约束是否自相矛盾，早发现比等 10 分钟强。
- 约束爆量时先 `state.solver.simplify()`，再 consider `LAZY_SOLVES` 选项，让求解推迟到真正需要值时。
- 无约束内存会返回符号值并污染后续分支，务必开 `angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY` 与 `ZERO_FILL_UNCONSTRAINED_REGISTERS`。
- 大小端错、宽度错是最常见的“解出来是乱码”：`endness` 一定取 `project.arch.memory_endness`，宽度按指令实际访问宽度。
- 一次 `load` 读 4 字节再 `cmp`，等价于 4 个 8 位约束；读 32 字节做 `strcmp` 则是 32 字节全约束，速度差别巨大。
- 想要 SMT-LIB 交给外部求解器时，把 `state.solver.constraints` 逐条 `print`（claripy 表达式可直接 str），再交给 z3/cvc5 批处理。

| 场景 | 判据 | 动作 |
|---|---|---|
| 逐字节比较 | `cmp` 循环，失败跳同一块 | `explore(find=ok, avoid=fail, num_find=1)` 直接跑 |
| 表驱动 S 盒 | `.rodata` 有 256 字节高熵表 | 手工反解或 `state.memory.load` 读表后建约束 |
| 浮点校验 | `sqrtss`/`divsd` 后比较 | angr 浮点弱，用 `claripy.FPV` 或直接逆公式 |
| 已知分组密码 | 常量 `0x9e3779b9` | 先识别算法写解密器，angr 只做验证 |
| 长度依赖 | 先读长度再分配 | 先爆破长度，再做符号执行 |
| 反调试 | `ptrace`/`rdtsc` | hook 成固定返回值或 patch 掉 |

```python
import angr, claripy

N = 32
proj = angr.Project('./chall', auto_load_libs=False)
sym = claripy.BVS('flag', N * 8)
st = proj.factory.entry_state(stdin=angr.SimFile('stdin', content=sym, size=N))
st.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY)
st.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS)
st.options.add(angr.options.LAZY_SOLVES)
st.solver.add(sym.get_byte(0) == ord('f'))     # 已知前缀，剪掉大量分支

simgr = proj.factory.simgr(st)
simgr.explore(find=lambda s: b'Correct' in s.posix.dumps(1),
              avoid=lambda s: b'Wrong' in s.posix.dumps(1),
              num_find=1, veritesting=True)

print(len(simgr.found), len(simgr.errored), len(simgr.deadended))
if simgr.found:
    print(simgr.found[0].solver.eval_upto(sym, 3, cast_to=bytes))
```

### explore 与状态管理

- `simgr.explore(find=, avoid=, num_find=1)` 内部是“步进 + 剪枝”的循环，`find` 命中即进 `simgr.found`，`avoid` 命中进 `simgr.avoid`。
- `find` 可以是地址、地址列表、或 `lambda s: ...` 谓词；谓词里访问 `s.posix.dumps(1)` 会产生约束求解，能不用就不用。
- 手工控制：`simgr.step()` 单步，`simgr.run(n=100)` 跑 100 步，之后检查 `simgr.active`、`simgr.deadended`。
- `simgr.move(from_stash='active', to_stash='trash', filter_func=...)` 用于自定义剪枝，比改 `explore` 源码可控。
- `simgr.errored` 里的条目会带 `error`（`UnsupportedInstruction`、`UnsupportedSyscall`、`SimMemoryError`）与 `state.history.bbl_addrs`，是最快的定位线索。
- `simgr.unconstrained` 非空通常意味着“某个分支的跳转目标来自未初始化内存”，往往是反调试或加密指针表。
- `simgr.prune()` 按历史去重，能砍掉因循环回边产生的同构状态；`simgr.merge()` 把同地址状态合并，代价是表达式变复杂。
- `state.history.bbl_addrs` 打印最近 30 条基本块地址，配合 `objdump` 可以直接看出卡在哪个函数。
- `simgr.deadended` 是程序正常退出的状态，若它先出现而 `found` 为空，说明 find 条件写错（而不是程序不可解）。

### hook 与 SimProcedure

- 最简 hook：`proj.hook(addr, lambda st: None, length=5)`，`length` 必须覆盖被替换指令的长度，否则指令流错位。
- 按符号 hook：`proj.hook(proj.loader.find_symbol('strcmp').rebased_addr, MyStrcmp())`，比硬编码 PLT 地址稳。
- 自定义 SimProcedure：继承 `angr.SimProcedure`，实现 `run(self, arg0, arg1)`，返回值即被调用函数的返回值。
- 内置实现可直接复用：`angr.SIM_PROCEDURES['libc']['strcmp']`、`['libc']['strlen']`、`['glibc']['__libc_start_main']`。
- 想让比较“必过”，在 `run` 里读两块内存再加 `state.solver.add(va == vb)` 并 `return 0`，这比让 angr 真跑 `strcmp` 快几十倍。
- 读取符号内存要判类型：`state.memory.load(p, n)` 里 `p` 是符号地址时会返回符号值，长度 `n` 必须是具体整数。
- 处理 `scanf("%d", &x)` 时，自己实现整数解析（读取字节、按 10 进制累加），否则 glibc 的 `scanf` 内部状态机会拖慢一切。
- `printf` 的返回值是输出字节数，用它做 find 谓词前记得 hook 掉真实实现，否则格式化解析会吃光时间。
- `malloc` 一律 hook 成固定返回（例如 `state.solver.BVV(0x900000, 64)`），并把该地址标成可写，避免堆管理器的符号分支。
- hook 后要验证：`simgr.errored` 应减少、`found` 出现在预期步数内，否则说明 hook 长度或返回语义错了。

### 路径爆炸控制与单字节分片

- 第一步永远是 `avoid`：把错误输出块、`exit(1)` 块、`__stack_chk_fail` 全部加进 `avoid`。
- 第二步是限循环：`state.inspect.b('instruction')` 挂回调，对某地址计数，超过阈值就 `state.globals['loops'] = True` 并在下一步移入剪枝 stash。
- 第三步是缩短程序：用 `blank_state(addr=check_func)` 只跑校验函数，栈上缓冲区自己 `store` 符号值，跳过全部启动代码。
- 第四步是分片：若校验逐字节独立，把 32 字节拆成 32 次 1 字节求解，每次加前面字节的具体约束，总耗时从指数级降到线性。
- 分片的前提是“第 i 字节失败不影响第 i+1 字节的可达性”，用 `explore(find=第 i+1 个比较点)` 能验证这个前提。
- `veritesting=True` 会做符号化循环展开+合并，对规则循环有效，对含系统调用/间接跳转的代码可能更慢，务必 A/B 测。
- 状态数监控：每 100 步打印 `len(simgr.active)`，若单调增长且 >2000，应立即停手改策略而不是等。
- 用 `timeout 600` 包住整个脚本，超时就是“策略错”的信号，不要靠加内存硬扛。

### 性能优化：unicorn、约束化简与并行

- `auto_load_libs=False`、`load_debug_info=False`、`ZERO_FILL_UNCONSTRAINED_*`、`LAZY_SOLVES` 是四个零成本的开关，先全开。
- unicorn 引擎（`angr.engines.UcEngine`）擅长纯具体执行；一旦寄存器/内存出现符号值会退回 VEX，所以“先具体跑到校验点、再切符号”才是正确用法。
- 只对关键段符号化：`state.regs.rip` 之前的启动代码用具体输入跑通，再在校验入口替换成符号 state。
- 约束数量比指令数更致命：把 32 次 `load`+`add` 合并成一次 `Concat` 比较，能显著缩短求解。
- 多进程分片：`multiprocessing.Pool` 每个字节一个 worker，注意 angr 的 `Project` 不宜跨进程共享，每个 worker 自己加载。
- 缩短符号位宽：校验只用到低 8 位时，别用 `BVS(..., 64)`，位宽越小求解越快。
- 关掉不需要的 analysis：`project.analyses` 的 CFG 恢复在 `explore` 中并非必需，避免在脚本里先跑 `CFGFast`。
- 对比基准：同一二进制分别用 `(veritesting on/off)`、`(unicorn on/off)`、`(分片 on/off)` 各跑一次并记录墙钟，选最快组合。

### 与 z3、手工逆推、动态调试的分工

- 校验是“常量数组逐字节比较”时，`z3` 单独建模 10 行就够，不必引入 angr 的指令级状态。
- 校验含已知密码算法时，手工写解密器永远比符号执行快；angr 只做“解密结果是否被接受”的最终验证。
- 浮点、`memcmp` 大块比较、`std::string` 相关路径是 angr 的弱项，优先转 gdb 动态。
- 需要“运行时才知道的常量”（例如从 `/proc` 读的值、时间戳）时，先动态抓出具体值，再把它作为 `BVV` 灌进符号 state。
- 三个工具可以串联：gdb 拿到缓冲区地址 → angr 只对该地址符号化 → 解出的值回灌 gdb 验证。
- 判断标准很实际：手工逆推 30 分钟能出公式就用手工；需要枚举 2^32 空间时才上 angr。
- `found` 状态的 `state.solver.constraints` 可以整批打印成表达式串，交给 z3 单独求解，避免 angr 在同一路径上重复求解。
- 反过来，输入超过 64 字节、z3 建模维度过高时，先用 angr 把路径缩到单个校验函数、抽完约束，再交给 z3 批处理。

## 攻击链与解题流程

### Step 1 判型与静态定位

**目的**：确定这是“纯约束型”还是“运行时/算法型”，并拿到输入点、成功块、失败块三个地址。
**命令**：`file ./chall; checksec --file=./chall; objdump -d -M intel --no-show-raw-insn ./chall | grep -nE 'scanf|strcmp|memcmp' ; rabin2 -zz ./chall | grep -iE 'correct|wrong'`
**失败分支**：若二进制被 strip 且无 `scanf`，改搜 `read@plt`/`fgets@plt`；若静态链接，改用 Ghidra 的 signature 库批量识别 libc 函数，再回填地址。

### Step 2 构造符号输入

**目的**：让“用户输入”成为 `claripy.BVS`，并保证长度、位置、分隔符与真实程序一致。
**命令**：`python3 solve.py`，脚本内 `entry_state(stdin=angr.SimFile('stdin', content=sym, size=N))`；`argv` 型改 `entry_state(args=['./chall','A'*N])` 后 `store` 到 `argv` 缓冲区。
**失败分支**：若 `SimFile` 报 `TypeError`（老版本 API 差异），退化为 `state.posix.stdin` 直接 `store` 符号内容；若输入长度不定，先跑一次具体执行抓 `read` 的返回值。

### Step 3 explore 命中成功路径

**目的**：在可接受时间内得到至少一个到达“校验通过”的状态。
**命令**：`simgr.explore(find=lambda s: b'Correct' in s.posix.dumps(1), avoid=0x4011c0, num_find=1)`
**失败分支**：`simgr.errored` 非空 → 按 `error` 类型 hook 对应函数；`found` 为空而 `deadended` 非空 → 成功块不可达，检查 `avoid` 是否误伤；状态数爆炸 → 回 Step 2 加已知前缀约束并启用分片。

### Step 4 提取解并交叉验证

**目的**：把 `found[0]` 的符号输入转成字节串，并确认解唯一或不唯一。
**命令**：`solver.eval_upto(sym, 5, cast_to=bytes)`；再 `satisfiable()` 与逐字节 `eval_one` 对比。
**失败分支**：若得到多个解，取第一个后用真实二进制验证，不通过再取下一个；若约束不可解，说明有未建模的输入通道（长度、换行、第二个 `read`），回 Step 2 补约束。

### Step 5 落地与性能收尾

**目的**：用真实程序确认 flag，并把脚本压到可接受耗时以便复用到远程。
**命令**：`printf '%s' '<解出的字节串>' | ./chall; echo $?`；`/usr/bin/time -v timeout 600 python3 solve.py`
**失败分支**：本地通过但远程拒绝 → 检查换行（`\n` vs 无）、填充字节、以及远程是否用不同编译选项（PIE 影响的是地址不是逻辑）；耗时超标 → 按性能章节做 A/B，先把 `printf`/`malloc` hook 掉。

## 常见变体与绕过

- **逐字节提前返回**：`memcmp` 在第一个不等字节就返回，成功路径逐字节可达；判据是每次失败只让一个字节的约束成立，分片求解可直接命中。
- **XOR 变形比较**：明文先 `xor al, imm` 再 `cmp`；判据是 `.text` 中 `xor` 与 `cmp` 相邻且立即数固定，逆推一步即可，不必符号执行。
- **表驱动 S 盒**：索引来自输入、值来自 256 字节表；判据是 `.rodata` 高熵表 + `movzx` 索引，手工建反查表最快。
- **分组密码轮函数**：`0x9e3779b9`/`rol 4` 反复出现；判据是固定轮数的移位-加法-异或组合，先识别算法。
- **长度依赖校验**：先读长度再按长度循环；判据是 `cmp` 的分支条件依赖 `read` 返回值，需先爆破长度。
- **反调试**：`ptrace(PTRACE_TRACEME)`、`rdtsc` 时间差、`/proc/self/status` 检查；判据是 `syscall` 后立即比较负值，hook 成 `0` 即可。
- **多线程/信号校验**：主线程等 `pthread_join`，校验在子线程；判据是 `clone`/`pthread_create`，angr 对线程调度支持弱，转动态。
- **浮点校验**：`sqrtss`/`divsd` 后与常量比较；判据是 SSE 标量指令，建议直接逆公式或用 `claripy.FPV`。
- **自修改代码/加壳**：`mprotect(PROT_WRITE|PROT_EXEC)`；判据是 `mprotect` 参数含 `7`，先脱壳再符号执行。
- **Go/Rust 产物**：`.note.go.buildid`、`rust_eh_personality`；判据是运行时符号大量出现，先恢复符号再局部符号执行。

## 工具与脚本模板

- `pip install angr` —— 一次性装齐 angr/claripy/pyvex/cle，版本必须同源，混装会 `ImportError`。
- `angr-management` —— GUI，可加载二进制、看 CFG、手工设 hook、单步 state，适合调试“为什么走错分支”。
- `rabin2 -zz ./chall` —— 列全部字符串并给地址，找 `Correct` 比 `strings` 更好用。
- `objdump -d -M intel --no-show-raw-insn` —— 看比较点与分支结构，`--no-show-raw-insn` 让输出可直接粘进笔记。
- `readelf -h/-S/-l` —— 确认 `ET_EXEC`/`DYN`、节名、`NEEDED` 依赖，决定 `auto_load_libs`。
- `checksec --file=./chall` —— 一屏看 PIE/NX/Canary/RELRO，PIE 决定 find 用绝对地址还是 `mapped_base+ofs`。
- `gdb` + `pwndbg` —— 抓缓冲区地址、抓运行时解密结果，是 angr 的输入来源。
- `angrop` —— 基于 angr 的 ROP 链生成，pwn 场景复用同一套加载器。
- `pyi` 无关；`cle` 单独 import 可快速看 loader 视角：`import cle; cle.Loader('./chall')`。
- `timeout 600 ...` —— 强制给符号执行设上限，超时即策略错误。
- `taskset -c 0` —— 绑核减少缓存抖动，长时间求解时墙钟更稳定。
- `python3 -X importtime` —— 排查 angr 导入慢（首次加载 z3 常见 10s+），避免误判为求解慢。
- `dis`/`capstone` —— 在脚本内做指令级过滤，写 find 谓词前的粗筛。

```python
#!/usr/bin/env python3
# 最小可复制模板：stdin 符号化 -> explore -> 提取解
# 依赖：pip install angr（9.2.x）
import angr, claripy, sys

BIN, N = './chall', 32

def main():
    proj = angr.Project(BIN, auto_load_libs=False, load_debug_info=False)
    sym = claripy.BVS('flag', N * 8)
    st = proj.factory.entry_state(stdin=angr.SimFile('stdin', content=sym, size=N))
    for opt in ('ZERO_FILL_UNCONSTRAINED_MEMORY',
                'ZERO_FILL_UNCONSTRAINED_REGISTERS', 'LAZY_SOLVES'):
        st.options.add(getattr(angr.options, opt))
    simgr = proj.factory.simgr(st)
    simgr.explore(find=lambda s: b'Correct' in s.posix.dumps(1),
                  avoid=lambda s: b'Wrong' in s.posix.dumps(1), num_find=1)
    print('found=%d errored=%d deadended=%d' %
          (len(simgr.found), len(simgr.errored), len(simgr.deadended)))
    for e in simgr.errored[:3]:
        print('ERR', e.error, e.state.history.bbl_addrs[-1:])
    if not simgr.found:
        return 1
    for i, cand in enumerate(simgr.found[0].solver.eval_upto(sym, 5, cast_to=bytes)):
        print(i, cand)
    return 0

if __name__ == '__main__':
    sys.exit(main())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `simgr.found` 恒空，但人工能解 | `find` 填的是文件偏移，不是虚拟地址 | 用 `proj.loader.main_object.mapped_base + ofs`，或 `proj.loader.find_symbol` |
| `errored` 全是 `UnsupportedSyscall` | 静态链接 libc，系统调用未被建模 | `auto_load_libs=False` + hook `printf`/`malloc`/`scanf` |
| 求解半小时无结果 | 每步都在符号化走 libc，约束爆炸 | hook 库函数、开 `LAZY_SOLVES`、按字节分片 |
| 解出的字符串本地跑不通 | `eval` 只取第一个解，未必唯一 | 用 `eval_upto(..., 5)` 逐个真机验证 |
| `active` 状态数上千且持续增长 | 循环未限次，`avoid` 未填 | `state.globals` 计数 + `avoid` 错误块 + `prune` |
| 符号 stdin 后 `scanf` 返回 0 | 缓冲区长度不足或缺少分隔符 | `size>=N+1`，必要时自己实现整数解析 |
| `entry_state` 报 cannot find entry | 裸二进制/固件无 ELF 入口 | `blank_state(addr=)` 或 `main_opts={'arch':...}` |
| 解出乱码 | `endness`/位宽与指令访问宽度不一致 | 统一用 `project.arch.memory_endness` 与非符号化长度 |

- 验证：`len(simgr.found)==1`、`found[0].solver.satisfiable()` 为真、且该解喂给真实程序退出码为 0，三者同时成立才算解题成功。
- 验证：`simgr.errored` 为空，或其中每个条目都指向已被 hook 的函数；否则结论不可信。
- 验证：同一输入重复跑 3 次，`eval_upto` 返回集合一致（排除随机性）。
- 验证：`timeout 600` 内完成；否则说明路径爆炸未被控制，不是“angr 太慢”。
- 验证：把解写进文件后 `xxd` 看尾部，确认无多余 `\x00`/换行，再对比远程行为。

## 进阶方向

- 用 `angr.analyses.BackwardSlice` 只保留与 `find` 相关的指令，量化状态数与耗时的下降幅度。
- 用 `Reassembler` 做指令级 patch 并与手工 patch 结果对比，验证“绕过反调试”的最小改动。
- 为 `scanf("%d")`、`strtol` 写精确 SimProcedure，并与内置实现比较求解步数。
- 在 `veritesting` 开/关、unicorn 开/关、分片开/关的 8 种组合上做基准，画出一张可复用的选型表。
- 把 `state.solver.constraints` 导出为 SMT-LIB，用 `z3` 与 `cvc5` 分别求解，比较求解时间与内存。
- 用 `GoReSym`/`rustfilt` 恢复符号后再尝试局部符号执行，量化“符号恢复”带来的成功率提升。
- 对浮点校验用 `claripy.FPV` 建模，验证能否绕开 SSE 语义缺失导致的 `UnsupportedInstruction`。

## 参考来源

- angr 官方文档：https://docs.angr.io/ （访问于 2026-12-13）
- angr 主仓库：https://github.com/angr/angr （访问于 2026-12-13）
- angr-doc 示例集：https://github.com/angr/angr-doc （访问于 2026-12-13）
- claripy 约束前端：https://github.com/angr/claripy （访问于 2026-12-13）
- pyvex 指令翻译：https://github.com/angr/pyvex （访问于 2026-12-13）
- cle 加载器：https://github.com/angr/cle （访问于 2026-12-13）
- angr-management GUI：https://github.com/angr/angr-management （访问于 2026-12-13）
- angrop ROP 生成：https://github.com/angr/angrop （访问于 2026-12-13）
- Z3 求解器：https://github.com/Z3Prover/z3 （访问于 2026-12-13）
