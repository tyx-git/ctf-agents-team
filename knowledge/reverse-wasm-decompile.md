---
title: "CTF Reverse - WebAssembly 模块：结构与逻辑还原"
categories: ["reverse"]
topics:
  - "wasm 二进制结构"
  - "wat 与反编译"
  - "内存与线性内存布局"
  - "混淆与自定义段"
signals:
  - "附件是 .wasm 或页面里 fetch 一个 .wasm"
  - "文件头是 00 61 73 6d，或 wasm-objdump 能识别"
  - "题面的校验发生在浏览器/Node 里"
  - "字符串表里有被拆碎的常量"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - WebAssembly 模块：结构与逻辑还原

> **适用版本**：WebAssembly Core 1.0 与 2.0（bulk-memory、reference-types、SIMD 已并入 2.0）；WABT 1.0.36、Binaryen 119、Node.js 20+ 自带的 V8；各引擎对 overlong LEB 的容忍度需实测
> **最后更新**：2026-12-10
> **覆盖**：模块拆分与段表、LEB128、栈机指令与结构化控制流、wat/伪 C/wasm2c 三条还原路线、线性内存与 data 段、平坦化与常量拆分对抗
> **参考**：WebAssembly Core 规范、MDN、wabt、Binaryen、V8 文档，共 6 条，见文末

**与既有文章的分工**：`reverse-static-analysis.md` 讲通用二进制（ELF/PE）的静态分析流程与工具选型，本文只处理 wasm 这一种载体；`pwn-wasm-runtime.md` 讲运行时漏洞与利用原语，本文只讲结构与逻辑还原，不涉及内存破坏攻击。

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

**信号一：魔数与版本**：`xxd -l 8` 得到 `00 61 73 6d 01 00 00 00`，前 4 字节是 `\0asm`（0x00 0x61 0x73 0x6d），后 4 字节是小端 uint32 版本号，规范只发布过 1。`file` 会直接报「WebAssembly (wasm) binary module version 0x1」。若文件以 `AGFzbQ` 开头，说明外面还套了一层 base64。

**信号二：载体不是文件**：只给网页时，wasm 常由 `fetch('chall.wasm')` 加 `WebAssembly.instantiateStreaming` 加载，也可能内联成 `Uint8Array([0,97,115,109,...])` 数组或一串 base64。先在 DevTools 的 Network 面板按 `wasm` 过滤，比通读 JS 快得多。

**信号三：导入表定性运行时**：`wasm-objdump -x` 的 Import 段一句话就能定性——导入 `wasi_snapshot_preview1` 是 WASI 可执行模块，可本地 `wasmtime run`；导入 `env.emscripten_*` 与 `__stack_pointer` 是 Emscripten 产物；只导入一两个自定义 `env.check`，说明逻辑全在模块内，宿主只是壳。

**信号四：字符串被拆碎**：`strings` 只捞到零散短片段、data 段体积却不小，多半是编译器把长常量按 4/8 字节或按结构体字段拆开存放。此时别信 `strings`，按 data 段偏移 dump 再手工拼接。

**信号五：段比例异常**：code 段占文件 80% 以上且 import 极少，说明是纯算法模块，值得完整反编译；反过来 code 段很小而 data/custom 段很大，重心应转向查表与自定义段（名表、映射表、调试残留）。

Triage 决策（按序命中即停）：

1. 有 `.wasm` 文件 → `wasm-objdump -h` 看段清单，跳到 Step 2。
2. 只有页面或 Node 包 → 先剥壳（Step 1），拿到字节后回到第 1 条。
3. 存在 `name` 或 `sourceMappingURL` 自定义段 → 先解 map，可能直接拿到原始 C。
4. 出现单一巨型 `br_table` 或密集 `call_indirect` → 先 `wasm-opt -O2` 化简再读。
5. 比较发生在 JS 侧、wasm 只导出原语 → 转去读 JS，wasm 只当算法库。

## 核心知识点

### 1. 模块与段框架：8 字节头加段的串接

前 8 字节是 magic 与版本，之后是段的线性串接：每段为 `id(1 字节) + 载荷长度(uleb128) + 载荷`。已知 id 为 0 custom、1 type、2 import、3 function、4 table、5 memory、6 global、7 export、8 start、9 element、10 code、11 data、12 datacount；除 custom 外每段最多一次且必须按 id 升序，custom 可重复并插在任何位置。LEB128 是全程的编码基座：uleb 每字节低 7 位有效、最高位是续位，段长度与所有索引都用它；sleb 额外做符号扩展，`i32.const` 的立即数用它，最长 5 字节。

| id | 段 | 逆向价值 |
| --- | --- | --- |
| 0 | custom | name、sourceMappingURL、dylink，唯一的元数据来源 |
| 1–3 | type / import / function | 签名与 funcidx 前缀，决定 `call` 怎么读 |
| 7 | export | 真正的入口，先看它导出了哪些名字 |
| 10 / 11 | code / data | 函数体与字符串表，主战场 |

```bash
xxd -l 8 chall.wasm                     # 期望 0061736d 01000000
wasm-objdump -h chall.wasm              # 一行一段: id / name / size
wasm-objdump -x chall.wasm | head -60   # type/import/export/start 明细
wasm-objdump -d chall.wasm | head -40   # 反汇编前 40 行, 先感受规模
```

失败分支：`wasm-objdump` 报 `unexpected section id` 或段序错误，说明段被人工重排或塞了未知 id，改用 `wasm-tools objdump`；仍失败就按 id 加 uleb 长度裸切，跳过规范校验。

### 2. 指令与栈机：结构化控制流先于语义

wasm 没有寄存器，指令隐式消费和生产操作数栈，`call` 按 type 段签名弹参数压返回值。控制流是结构化的：`block`/`loop`/`if` 与 `end` 组成树，`br L` 的 L 是相对深度，0 表示最内层封闭块；block 的分支落到块尾（相当于 break），loop 的分支回到块头（相当于 continue）。局部变量用 `local.get/set/tee`，索引先参数后局部声明顺序，`tee` 写入并保留栈顶。访存指令 `i32.load offset=N align=A` 的真实地址是栈顶指针加 N，align 只是 log2 对齐提示，不影响语义。裸读栈机字节码时栈高度基本算不清，必须先按 `end` 重建块树再折叠表达式。

```wat
(func $f (param $p i32)              ;; 栈机: 无显式寄存器
  (local $t i32)                     ;; locals: 0=$p, 1=$t
  block $out                         ;; 深度 1: br 1 跳出整块
    loop $top                        ;; 深度 0: br 0 回跳块头
      local.get $p                   ;; 取指针参数
      i32.load offset=0x10 align=4   ;; 地址 = $p + 0x10
      local.tee $t                   ;; 写入 $t 且保留栈顶
      i32.eqz
      br_if $out                     ;; 读到 0 则退出
      br $top                        ;; 否则再读一轮
    end
  end)
```

失败分支：手写 wat 时 `br 1` 数错一层，跳转目标就整体偏移，验证时表现为死循环或提前返回；一律先用 `wasm2wat` 的原样输出定位，不要自己重排嵌套。

### 3. 三条反编译路线：wat / 伪 C / wasm2c

`wasm2wat` 是无损往返，改完能 `wat2wasm` 回编译，适合打补丁和改常量，代价是文本膨胀但依旧可以 grep。`wasm-decompile` 输出伪 C（if/while、数组下标、`a_b` 形式的变量名），可读性最好，但产物不可回写。`wasm2c` 把模块翻成 C 再交给 gcc，得到原生 ELF，能上 IDA/Ghidra、能 gdb 断点，也能接 Unicorn 做指令级 trace，代价是需要 `wasm-rt.h`、体积膨胀、间接调用被展开成大 switch。三条路线的取舍可以压缩成三句：

- wat：只读、可改、可回编译，负责定位与打补丁。
- 伪 C：负责理解结构，`if/while` 与数组下标最直观。
- wasm2c：负责动态调试，要 gdb、要 IDA、要接 Unicorn trace 时才上。

```bash
wasm2wat --enable-all chall.wasm -o chall.wat      # 可回写
wasm-decompile chall.wasm -o chall.dcmp            # 只读, 最像 C
wasm2c chall.wasm -o chall.c                       # 生成 chall.c / chall.h
gcc -O2 chall.c wasm-rt-impl.c -I. -o chall_native  # 需 wabt 的 wasm-rt.h
```

失败分支：`wasm2c` 报缺 `wasm-rt.h`，用 wabt 源码树里的 `wasm2c/` 与 `wasm-rt-impl.c` 一起编译；`wasm-decompile` 解析失败时先用 `wasm2wat --enable-all` 确认文件本身合法，不合法就是段被改坏。

### 4. 线性内存与 data 段：字符串到底放在哪

内存以页为单位，1 页 64 KiB，memory 段给出 min/max 页数；内存也可以是导入项，由宿主决定初始大小。data 段有三种形态：flag 0 是隐式 memidx 0 加偏移表达式再加字节向量，flag 1 是 passive（配合 `memory.init` 使用），flag 2 带显式 memidx。偏移表达式几乎总是 `i32.const N; end`，把载荷按 N 贴到内存镜像上就得到静态字符串表。`memory.grow` 返回旧页数，wasm 内部的地址语义不变，但宿主的 `ArrayBuffer` 会被 detach，JS 侧缓存过的 `Uint8Array` 视图全部失效。长字符串常被拆成 4/8 字节交错或按结构体字段分开存，这是 `strings` 只能捞到碎片的原因。

偏移表达式并不总是 `i32.const`：`global.get` 与 `i32.add` 都合法，静态阶段算不出的地址要在实例化后用 `wasmtime` 打印实际值。一旦出现 `memory.init`/`data.drop`，必定伴随 datacount 段（id 12），说明数据被拆成 passive 片段，「按 offset 贴到镜像」这一招不再成立。

```bash
wasm-objdump -h chall.wasm                        # 先看 data 段多大
wasm-objdump -s -j Data chall.wasm | head -40     # 段名可能是 Data
wasm-objdump -x chall.wasm | sed -n '/Data\[/,$p' # 每段的 offset 与长度
strings -a -t x chall.wasm | head -40             # 文件内可读串及偏移
```

失败分支：dump 出来是乱码，说明载荷被异或/压缩，或字符串根本不在 data 段而是在 code 段用 `i32.store8` 逐字节写；转去 wat 里找 `i32.store8` 前后的常量序列复算。

### 5. 混淆：平坦化、常量拆分与重命名

控制流平坦化的骨架很好认：一个外层 `loop` 加一个大 `br_table`（或等价的 if 链）当分发器，再配一个状态变量 local，真实基本块被打散，每块末尾 `local.set` 下一个状态值。常量拆分把 `i32.const 0x1234` 换成 `i32.const 0x1000` 加 `i32.const 0x234` 再 `i32.add`，或用 `x ^ k ^ k` 对消。import 重命名把 `check` 改成 `env.a` 之类，但签名和调用点骗不了人。破法首选让优化器替你折叠：`wasm-opt -O2` 做常量折叠、内联与死代码删除，再 `wasm2wat` 读；面对平坦化则按 `br_table` 的深度向量把块间边恢复成 CFG。

强度有个廉价指标：数 `br_table` 的深度向量长度与状态 local 的个数。分发器越大、状态变量越多，平坦化越彻底，此时手工读不如把 `wasm-opt -O2` 的产物 diff 回原始 wat，只盯被化简掉的差异。

另一类是函数表重排：`elem` 段把真实函数打散进 `table`，`call_indirect` 只暴露表索引。先把 elem 段解成 index→funcidx 映射，静态替换成直接 `call`，再回 wat 读。

```bash
wasm-opt -O2 chall.wasm -o flat.wasm
wasm2wat flat.wasm -o flat.wat
grep -c 'br_table' flat.wat                 # 平坦化强度粗筛
wasm-objdump -x flat.wasm | grep -c 'Import'  # 重命名后导入仍可数
```

失败分支：`-O3` 之后行为变了，通常是优化器利用了未定义行为（超大移位、读到未初始化 local），退回 `-O2`，或只跑 `--precompute` 单个 pass 观察每一步。

### 6. CTF 实战：JS 壳 + wasm 校验的三步拆解

最常见的结构是 JS 只做 I/O（读输入、调 `exports.check`、打印对错），判定逻辑全在 wasm 里。三步流程：先剥 JS，找 `fetch`/`instantiate`/`atob` 落盘 `.wasm`，记下导出名与参数形态；再拆 wasm，用 `wasm-objdump -x` 找 `check` 的 funcidx，`wasm2wat` 定位函数体；最后找比较链，搜 `i32.eq`/`i32.ne`，把两侧数据流分别折叠成「输入的变换」和「期望常量」，必要时回 data 段取表。最短验证是改一处立即数：把候选常量在 wat 里改掉，`wat2wasm` 回编译，用原 JS 壳跑，行为翻转就证明它是判定点。

输入形态要先钉死：是 `(i32, i32)` 的指针加长度，还是 `(i64)` 打包的 8 字节，抑或整块写进线性内存再由 `memory.size` 推断长度。形态猜错，后面所有数据流折叠都是白算。

另一条捷径是找输出点：`check` 返回 0/1，还是返回布尔再由 JS 的 `if` 决定对错，这决定了你该盯哪一个 `i32.eq`。喂几个明显错误的输入，看错误分支打印什么，通常比读完整函数体快。

```bash
wasm2wat --enable-all chall.wasm -o chall.wat
grep -n 'i32.eq\|i32.ne' chall.wat | head -20   # 候选比较点
wat2wasm chall.wat -o patch.wasm                # 改完立即数回编译
wasmtime run --invoke check patch.wasm "test"   # 无壳时直接调
```

失败分支：改常量后输出没变，说明该常量不在判定路径上（或只影响错误提示文案），改用差分法批量改候选常量，看哪一次让结果翻转。

## 攻击链与解题流程

### Step 1：把 wasm 从壳里剥出来

**目的**：拿到原始 `.wasm` 字节，确认没有被 base64 或异或二次包装。
**命令**：DevTools 的 Network 面板按 `.wasm` 过滤最稳；内联数组用 `grep -oE 'Uint8Array\(\[[0-9, ]+\]\)' index.html` 抽；base64 用 `grep -oE '[A-Za-z0-9+/=]{100,}' index.html | base64 -d > chall.wasm`。
**失败分支**：落盘字节不以 `\0asm` 开头，说明外层还有异或/RC4/自定义编码，先在 JS 里找 `atob` 之后的循环，逆掉再落盘。

### Step 2：段清单与导入导出

**目的**：确定入口（export 名）、运行环境（import 模块名）与代码规模，决定后面走哪条路线。
**命令**：`wasm-objdump -h chall.wasm` 看段；`wasm-objdump -x chall.wasm | head -80` 看 type/import/export/start。
**失败分支**：完全没有 export，从 `start` 段或 JS 里 `instance.exports.xxx` 的真实调用名反推；两者都没有，就按 call 图从 start 往下追。

### Step 3：选一条反编译路线

**目的**：把栈机折叠成可读形式，别在裸字节码里硬读。
**命令**：`wasm2wat --enable-all`（可回写）、`wasm-decompile`（伪 C）、`wasm2c` 加 gcc（原生调试）。
**失败分支**：三条都报错，补 `--enable-all` 重试；仍失败说明段被改坏，用 python 按 id 加 uleb 长度裸切后自解。

### Step 4：定位比较链

**目的**：找到「输入字节 → 变换 → 与期望值比较」这条路径，并确定输入长度与字符集约束。
**命令**：`grep -n 'i32.eq\|i32.ne\|i32.sub\|memcmp' chall.wat`，配合 export 名与导入的 `putchar`/`printf` 交叉验证输出点。
**失败分支**：wasm 里只有 `i32.store` 没有比较，判定被搬到 JS，回 `index.html` 看 `exports.check` 的返回值怎么用。

### Step 5：复现或打补丁验证

**目的**：证明还原的算法与原始一致，或直接绕过校验拿 flag。
**命令**：`wasmtime run --invoke check chall.wasm "fakeflag"`；或改 wat 常量后 `wat2wasm`，用原 JS 壳跑。
**失败分支**：报 `unknown import`，用 wat 写同名 stub（如返回 0 的 `env.abort`）后 `wat2wasm` 合进去再执行。

## 常见变体与绕过

- **wat 文本直接给**：附件是 `.wat` 而不是二进制，跳过全部解析，`wat2wasm` 转回来再用 `wasm-objdump` 对照，省掉手工切段。
- **Emscripten 加 sourcemap**：先看 `sourceMappingURL` 自定义段，map 里的 `sourcesContent` 常常就是原始 C 源码，一步到位。
- **WASI 可执行**：导入 `wasi_snapshot_preview1`，`wasmtime run chall.wasm` 直接跑，再用 `--invoke` 调导出函数喂参数。
- **平坦化加间接调用表**：`br_table` 分发配 `call_indirect`，先由 elem 段把表索引静态化成直接 `call`，再 `wasm-opt -O2`。
- **多模块与动态链接**：出现 `dylink.0` 自定义段加 `env.memory`，要把所有 `*.so.wasm` 一起加载，符号表在 linking 段里。
- **校验搬到 JS**：wasm 只导出 `memcmp`/`hash` 原语，真正的 `if` 在 JS 层，别在 wasm 里空转。

## 工具与脚本模板

第一段是 30 秒 triage，`-h` 只读段头不解码函数体，几 MB 的模块也是毫秒级；`-x` 输出里的 funcidx 已经含导入偏移，可以直接拿去对 `call N`。

| 参数 | 作用 | 备注 |
| --- | --- | --- |
| `-h` | 只列段头 | 不解码函数体，MB 级模块也是毫秒级 |
| `-x` | 全量元数据 | type/import/export/elem/start 一次给全 |
| `-d` | 反汇编函数体 | 段损坏时会中途报错，先跑 `-h` 验一遍 |
| `-s -j Data` | 导出指定段的原始字节 | 段名大小写不必纠结，`Data` 与 `data` 都试 |

    # 1) 段清单 + 导入导出 + 残留字符串
    wasm-objdump -h chall.wasm                  # 段 id / name / size
    wasm-objdump -x chall.wasm > chall.x.txt    # type/import/export/start
    grep -nE 'Export|Import|Start' chall.x.txt  # 入口与依赖
    strings -a -n 4 chall.wasm | head -30       # 未加密时的残留串
    wasm2wat --enable-all chall.wasm -o chall.wat && wc -l chall.wat

第二段按 data 段 dump 并打印可打印串，只接一个参数（wasm 路径）；flag 为 1 的 passive 段没有偏移表达式，base 保持 0；代码假设偏移表达式是 `0x41 (i32.const) + uleb + 0x0b`，遇到其他表达式会读偏，需按需扩。

    import sys
    b = open(sys.argv[1], "rb").read()
    def uleb(p):
        v = s = 0
        while True:
            c = b[p]; p += 1; v |= (c & 0x7f) << s
            if c < 0x80: return v, p
            s += 7
    p = 8
    while p < len(b):
        sid = b[p]; p += 1
        size, p = uleb(p); end = p + size
        if sid == 11:
            cnt, q = uleb(p)
            for _ in range(cnt):
                flag, q = uleb(q); base = 0
                if flag != 1:
                    if flag == 2: _, q = uleb(q)
                    base, q = uleb(q + 1); q += 1   # 跳过 0x41 与 0x0b
                ln, q = uleb(q)
                seg = b[q:q + ln]; q += ln
                print(hex(base), ln, "".join(chr(c) if 32 <= c < 127 else "." for c in seg)[:64])
        p = end

第三段是补丁回路：改一处立即数，回编译，再用原壳或 wasmtime 验证，最后用 `grep -c` 对比常量计数确认只动了一处。

    wasm2wat --enable-all chall.wasm -o chall.wat
    # 手工编辑 chall.wat 里的一处 i32.const 后:
    wat2wasm chall.wat -o patch.wasm
    wasmtime run --invoke check patch.wasm "test"
    wasm-objdump -d patch.wasm | grep -c 'i32.const'   # 与原始计数对比

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把段长度当固定 4 字节读 | 第二个段就错位，后续全是乱码 | 段长度是 uleb128，用 `xxd` 对偏移逐个核 |
| `call N` 当成第 N 个本地函数 | 反汇编出的签名完全对不上 | 导入函数占 funcidx 前缀，先减去 import 条数 |
| 把 `i32.load offset` 当绝对地址 | 取字符串错位或越界 | 真实地址 = 栈顶指针 + offset，offset 只是常量位移 |
| 直接按行读栈机指令 | 栈高度算不清，`call` 后语义断裂 | 先按 block/end 重建块树，再折叠成表达式 |
| 缓存 `new Uint8Array(memory.buffer)` | `memory.grow` 后视图失效，读到空或抛 detached | grow 之后重新从 `memory.buffer` 取视图 |
| `wasm-opt -O3` 后逻辑变了 | 补丁或复现结果与原始不一致 | 优化可能利用未定义行为，退回 `-O2` 或单 pass |

## 进阶方向

- **自写结构化提升 pass**：用 `wasmparser` 遍历块树，把平坦化的 `br_table` 分发还原成 if/while 骨架，输出可读的 wat 或 C。
- **符号执行**：把栈机语义写成解释器，交给 z3 直接解 `i32.eq` 分支，对纯算术校验比手读快一个量级。
- **wasm2c 加 Unicorn**：在生成的 C 上插桩做指令级 trace，把内存读写序列导出，用来定位查表与自修改逻辑。
- **DWARF 恢复**：带 `--debug` 编译的模块会保留 `.debug_*` 自定义段，能还原局部变量名与源码行号，先查 `wasm-objdump -h` 有无这些段。
- **新特性面**：GC 提案的 struct/array 类型、component model 与 exception handling 都会引入新段与新指令，遇到解析失败先确认 wabt/Binaryen 版本是否跟得上。

## 参考来源

1. [WebAssembly Core Specification（规范总入口）](https://webassembly.github.io/spec/core/) — 访问于 2026-12-10
2. [WebAssembly Specification：Binary Format 章节](https://webassembly.github.io/spec/core/binary/index.html) — 访问于 2026-12-10
3. [MDN：WebAssembly 文档](https://developer.mozilla.org/en-US/docs/WebAssembly) — 访问于 2026-12-10
4. [WebAssembly/wabt（wasm2wat、wasm-objdump、wasm2c、wasm-interp）](https://github.com/WebAssembly/wabt) — 访问于 2026-12-10
5. [WebAssembly/binaryen（wasm-opt、wasm-dis）](https://github.com/WebAssembly/binaryen) — 访问于 2026-12-10
6. [V8 官方文档入口（WebAssembly 引擎侧行为）](https://v8.dev/docs) — 访问于 2026-12-10
