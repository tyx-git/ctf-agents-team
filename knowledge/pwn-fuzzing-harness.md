---
title: CTF Pwn - 模糊测试与漏洞挖掘
categories: ["pwn"]
topics:
  - fuzzing
  - afl++
  - libfuzzer
  - honggfuzz
  - sanitizer
  - harness
  - coverage
  - crash triage
signals:
  - fuzz
  - AFL
  - libFuzzer
  - sanitizer
  - crash
  - corpus
  - harness
  - oss-fuzz
  - ASAN
  - afl-tmin
  - persistent mode
load_when: 题目给了源码或一个大型解析器/协议实现、要求提交能触发崩溃的输入，或需要快速定位预期漏洞点时加载本文。
---

# CTF Pwn - 模糊测试与漏洞挖掘

> **适用版本**: AFL++ 4.x（2024–2025）、LLVM/libFuzzer 15–18、honggfuzz 2.5+、Ubuntu 22.04/24.04
> **最后更新**: 2026-11-29
> **覆盖**: 何时 fuzz、AFL++/libFuzzer/honggfuzz 选型、harness 与 persistent mode、插桩与 sanitizer、语料字典、crash 分诊与最小化、从 crash 到 exploit
> **参考**: AFL++ 文档、libFuzzer 文档、NSEC 2022 fuzzforfun 题解、oss-fuzz

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [什么时候在 CTF 用 fuzzing](#什么时候在-ctf-用-fuzzing)
  - [工具选型](#工具选型)
  - [harness 编写](#harness-编写)
  - [编译与插桩](#编译与插桩)
  - [语料与字典](#语料与字典)
  - [crash 分诊与最小化](#crash-分诊与最小化)
  - [从 crash 到利用](#从-crash-到利用)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

fuzzing 在 CTF 里通常不是「主漏洞」，而是**找漏洞的加速器**。触发信号：

| 信号 | 说明 | 是否适合 fuzz |
|---|---|---|
| 给了源码 + 解析器/协议实现 | 输入空间明确 | 非常适合 |
| 要求提交「能让程序崩溃的输入」 | 纯 crash 题 | 非常适合 |
| 有 `LLVMFuzzerTestOneInput` 入口 | 出题人已铺好路 | 直接跑 |
| 二进制很大（浏览器、图像库、文档） | 手工逆太慢 | 适合，配合已知 CVE |
| 题面提到 patch/diff | 有明确漏洞点 | 不需要 fuzz，直接 diff |
| 纯栈溢出 + 明显 `gets` | 一眼看穿 | 不需要 fuzz |
| 无输入接口的无符号二进制 | 写不出 harness | 不适合 |

判断顺序：

1. 看输入怎么进程序：stdin、文件、网络包、`argv`。有明确入口才写得出 harness。
2. 看有没有源码与构建脚本：有源码就 `AFL_USE_ASAN=1` 重编译，覆盖率与崩溃信息好得多。
3. 看竞赛形式：有些题（NSEC 2022 `fuzzforfun`）明确要求 fuzz 一个 ESIF 解析器并提交可复现 bug，不 fuzz 几乎做不出来。
4. 估算时间预算：AFL++ 在 4 核上 30 分钟通常能覆盖玩具解析器大部分分支；10 分钟没有新路径说明 harness 或语料有问题。

## 核心知识点

### 什么时候在 CTF 用 fuzzing

适合：解析器类（PDF、图片、压缩包、TLV/长度前缀协议），特点是「读长度 → 分配 → 拷贝」，手写边界测试很繁琐；只要求触发 ASAN/段错误的 crash 提交题；大二进制已知漏洞函数，用 fuzz 快速命中再手工构造利用；验证预期漏洞（有 patch 但不确定触发条件，用 fuzz 反推输入）。

不适合：需要精确控制内存布局的利用（fuzz 给崩溃，不给 exploit）；状态极多的交互式状态机（登录协议、VM 指令流），除非写状态化 harness；单字节比较就能触发的逻辑 bug（直接读代码更快）。

### 工具选型

| 工具 | 优点 | 缺点 | 适用 |
|---|---|---|---|
| AFL++ | 插桩强、持久模式快、生态全 | 需重编译或 QEMU 模式 | 默认首选 |
| libFuzzer | 与 LLVM 深度集成、in-process、易写 | 需要源码与 clang | 有源码、函数级入口 |
| honggfuzz | 硬件反馈、支持闭源 | 配置略繁琐 | 二进制、多线程目标 |
| AFL++ QEMU 模式 | 无需源码 | 慢 2–5 倍 | 只有二进制 |
| angr 等符号执行 | 可解约束 | 慢、状态爆炸 | 小函数、校验逻辑 |

口诀：**有源码选 libFuzzer 或 AFL++，没源码选 AFL++ QEMU 模式，要吞吐选 persistent mode**。

### harness 编写

stdin 型（最简单）：程序自己 `read(0, buf, n)`，AFL 直接把变异输入喂给 stdin。文件型：目标只接受路径时用 `@@`，程序 `open(argv[1])`。网络型：把 payload 从 stdin 读入，用 `socketpair` 或直接调协议处理函数，避免真实网络：

```c
int sv[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
read(0, buf, n); write(sv[0], buf, n);
handle_connection(sv[1]);      /* 目标函数 */
```

AFL++ 默认会插一个 **fork server**（目标启动后停住，每次 fuzz 只 fork 子进程，省掉 exec 开销）；`__AFL_INIT()` 是 deferred 版，适合先完成昂贵初始化（加载配置、建连接）再开始 fuzz。persistent mode 更进一步，在**同一进程内**跑多轮：

```c
__AFL_FUZZ_INIT();
int main(void) {
#ifdef __AFL_HAVE_MANUAL_CONTROL
    __AFL_INIT();
#endif
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(10000)) {
        int len = __AFL_FUZZ_TESTCASE_LEN;
        if (len < 4) continue;
        parse(buf, len);        /* 每轮必须重置全局状态 */
    }
    return 0;
}
```

要点：`__AFL_LOOP(n)` 省掉 fork；但**必须重置全局状态**，否则上一轮残留污染下一轮；用 `afl-clang-fast` 编译才会展开这些宏，普通 gcc 下是空实现。

libFuzzer 入口：

```c
#include <stdint.h>
#include <stddef.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    parse(data, size);
    return 0;
}
/* clang -g -O1 -fsanitize=fuzzer,address fuzz.c parser.c -o fuzz */
```

### 编译与插桩

```bash
export CC=afl-clang-fast CXX=afl-clang-fast++
export AFL_USE_ASAN=1          # 崩溃定位更准，内存占用大
export AFL_HARDEN=1            # 加栈保护，便于发现溢出
./configure --disable-shared && make -j$(nproc)
```

libFuzzer：

```bash
clang -g -O1 -fsanitize=fuzzer,address,undefined \
      -fno-omit-frame-pointer fuzz.c parser.c -o fuzz
```

覆盖率检查：`afl-showmap -o /tmp/map -- ./target < seed` 看路径数；AFL++ 还支持 `AFL_LLVM_LAF_ALL=1` 做 laf-intel 拆分比较，让魔数校验更容易被变异命中。

sanitizer 报告是分诊核心：

```text
==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
WRITE of size 8 at 0x... thread T0
    #0 0x... in parse_chunk parser.c:88
0x... is located 0 bytes to the right of 32-byte region
```

看到 `WRITE of size 8`、`right of N-byte region` 就能判断溢出宽度与堆块大小，直接对应 exploit 的 chunk size。

### 语料与字典

- 种子：题目自带样例输入、协议文档示例包、程序里的常量字符串。种子质量决定前 10 分钟的路径数。
- `afl-cmin -i seeds -o seeds_min -- ./target @@` 去重，保留覆盖不同路径的最小集合。
- 字典：协议关键字、魔数、边界值写进文件，`-x dict.dict`：

```text
"RIFF"
"WEBP"
"\x00\x00\x00\x00"
"\xff\xff\xff\xff"
```

- 结构化输入（JSON/XML/图片）优先用 `libprotobuf-mutator` 或自定义 mutator，否则 AFL 很难越过语法校验。

### crash 分诊与最小化

```bash
ls out/default/crashes/                                   # 汇总
afl-collect out/default ./target @@                       # 去重（按崩溃地址/类型）
afl-tmin -i out/default/crashes/id:000000 -o min.bin -- ./target @@
./target min.bin                                          # 人工确认
```

| 现象 | 类型 | 可利用性初判 |
|---|---|---|
| ASAN heap-buffer-overflow WRITE | 堆溢出 | 高，看内容与大小是否可控 |
| ASAN stack-buffer-overflow | 栈溢出 | 高，看 canary |
| ASAN use-after-free | UAF | 高，看能否重分配 |
| ASAN global-buffer-overflow | 全局越界 | 中，通常只读 |
| SIGSEGV at 0x41414141 | 可控 EIP | 极高 |
| `assert`/`abort` | 逻辑断言 | 低，除非能绕过 |
| 超时/内存耗尽 | 非内存安全 | 低 |

最小化后要看**输入到崩溃点的映射**：gdb 在崩溃函数下断点，`x/32bx $rsi` 看输入缓冲区，确认第几个字节控制长度、第几个字节控制内容。

### 从 crash 到利用

1. **复现**：`./target min.bin` 稳定崩溃；记录 ASAN 的读写宽度、目标地址、相对偏移。
2. **定位可控字段**：二分修改 `min.bin` 字节，看崩溃地址是否随之变化（出现 `0x41414141` 是好兆头）。
3. **确定布局**：堆溢出量出「溢出点 → 目标对象」距离；栈溢出量出到返回地址的偏移。
4. **构造利用**：把 crash 输入当模板，替换控制字段为 ROP 链/指针，参考 [pwn-stack-rop.md](pwn-stack-rop.md) 或 [pwn-heap-glibc.md](pwn-heap-glibc.md)。
5. **稳定性**：fuzz 出的 crash 常依赖未初始化值，多跑 20 次确认；不稳就改用确定性触发路径。

CTF 里多数「fuzz 题」只要求提交 crash；此时第 1 步完成即可，把最小化输入按题目要求编码（base64/hex）提交。

## 攻击链与解题流程

1. **读题定位入口**：输入从哪来、有没有源码、有没有现成 fuzz 目标。
2. **搭 harness**：先写「喂输入 → 调目标函数」的最小程序，用 seed 跑通。
3. **插桩重编译**：ASAN + 覆盖率，确认 `afl-showmap` 能看到路径。
4. **起 fuzz**：小语料先跑 5 分钟看 `execs/s` 与 `paths`；无增长就换种子或加字典。
5. **盯 crash**：出现即 `afl-tmin` 最小化，转 gdb 分析。
6. **判断是否预期漏洞**：对照题面/源码补丁，确认崩溃点是题目想考的函数。
7. **写利用或提交**：按题目要求 getshell 读 flag，或提交 crash 文件。

## 常见变体与绕过

- **只有二进制**：`afl-fuzz -Q`（QEMU 模式），或先 `ltrace`/`strace` 找解析函数再写 harness。
- **目标是库函数**：把库函数抽出来单独编译成 harness，比跑整个程序快得多。
- **输入带校验和**：harness 里先算校验和再写回，或本地 patch 掉校验。
- **多线程目标**：AFL++ 对多线程支持有限，尽量在 harness 里串行化；或用 honggfuzz。
- **非确定性崩溃**：`ASAN_OPTIONS=abort_on_error=1`，`-runs=1` 单独复现；仍不稳就换触发路径。
- **fuzz 太慢**：persistent mode + 先关 ASAN 找路径，再开 ASAN 复现，并降低 `-t`。
- **要求特定 bug**：把 patch 前后二进制都 fuzz，找只在新版本崩溃的输入。

## 工具与脚本模板

```bash
export AFL_USE_ASAN=1
afl-clang-fast -g -O1 -o target_afl parser.c main.c
mkdir -p in out && printf 'RIFF....' > in/seed
afl-fuzz -i in -o out -m none -t 2000+ -- ./target_afl @@
```

并行多核：

```bash
afl-fuzz -i in -o out -M main -m none -- ./target_afl @@
for i in $(seq 1 3); do
  afl-fuzz -i in -o out -S s$i -m none -- ./target_afl @@
done
afl-whatsup out
```

libFuzzer：

```bash
./fuzz -max_len=4096 -timeout=5 -rss_limit_mb=2048 \
       -dict=dict.txt -jobs=4 -workers=4 corpus/
```

Python 自动化（起 fuzz、等 crash、最小化）：

```python
import subprocess, glob, time, os
env = dict(os.environ, AFL_USE_ASAN="1", AFL_SKIP_CPUFREQ="1")
p = subprocess.Popen(["afl-fuzz","-i","in","-o","out","-m","none",
                      "--","./target_afl","@@"], env=env,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(180):
    if glob.glob("out/default/crashes/id:*"): break
    time.sleep(1)
p.terminate()
print(glob.glob("out/default/crashes/id:*")[:1])
```

## 易错点与验证

| 坑 | 现象 | 处理 |
|---|---|---|
| 没插桩就 fuzz | `execs/s` 极低、无路径反馈 | `afl-clang-fast` 重编译，`afl-showmap` 确认有输出 |
| ASAN 内存超限 | fuzz 启动即退出 | `-m none`，`ASAN_OPTIONS=detect_leaks=0` |
| persistent 状态残留 | 崩溃不可复现 | 每轮 `memset` 全局结构，或回退 fork 模式 |
| 超时太短 | 大量 timeout 假 crash | `-t 2000+`，harness 里限制解析深度 |
| 语料太单一 | 覆盖率卡住 | 加协议样例、魔数、边界值字典 |
| 崩溃依赖未初始化内存 | 单独跑不崩 | 关 ASLR/固定堆布局，ASAN 下复现 |
| 最小化后不再崩 | 删掉必要前缀 | `afl-tmin -e` 保留边界，手工回填 |
| 远程不触发 | 版本/编译选项不同 | 用题目给的二进制与 libc 重跑，记录 sha256 |

验证顺序：seed 跑通 → 覆盖率有反馈 → 出现 crash → 最小化后仍崩 → 目标环境同样崩。

## 进阶方向

- 读 AFL++ 的 `docs/fuzzing_in_depth.md`，理解 fork server、persistent mode、deferred init 的取舍。
- 学写结构化 mutator（protobuf、语法树），处理带校验和的协议。
- 把 fuzz 与符号执行结合：AFL 找路径，angr 解最后一段约束。
- 相关文档：crash 后的栈利用见 [pwn-stack-rop.md](pwn-stack-rop.md)，堆布局见 [pwn-heap-glibc.md](pwn-heap-glibc.md)，解析器漏洞模式见 [pwn-parser-pwn.md](pwn-parser-pwn.md)。

## 参考来源

- [AFL++ documentation](https://github.com/AFLplusplus/AFLplusplus/tree/stable/docs) — 访问于 2026-11-29
- [AFL++ persistent mode README](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.persistent_mode.md) — 访问于 2026-11-29
- [libFuzzer documentation](https://llvm.org/docs/LibFuzzer.html) — 访问于 2026-11-29
- [honggfuzz](https://github.com/google/honggfuzz) — 访问于 2026-11-29
- [NSEC 2022 - fuzzforfun writeup](https://n1trate.github.io/writeups/nsec-2022-warmup/fuzzforfun/) — 访问于 2026-11-29
- [OSS-Fuzz](https://github.com/google/oss-fuzz) — 访问于 2026-11-29
- [AddressSanitizer documentation](https://clang.llvm.org/docs/AddressSanitizer.html) — 访问于 2026-11-29
