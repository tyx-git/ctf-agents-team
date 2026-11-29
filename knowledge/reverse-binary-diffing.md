---
title: CTF Reverse - 二进制差分与补丁分析
categories: ["reverse"]
topics:
  - binary diff
  - BinDiff
  - Diaphora
  - radiff2
  - patch analysis
  - CVE diff
  - version tracking
  - keygen
signals:
  - "binary diff"
  - "BinDiff"
  - "Diaphora"
  - "radiff2"
  - "patch analysis"
  - "CVE diff"
  - "version tracking"
  - "vbindiff"
  - "one-day"
  - "fixed/vulnerable"
load_when: 题目给出两个版本（v1/v2、fixed/vulnerable、one-day 复现）或一个官方补丁，需要从差异定位校验逻辑、漏洞点或密钥生成路径。
---

# CTF Reverse - 二进制差分与补丁分析

> **适用版本**: BinDiff 8–9（IDA 7.x–9.x）、Diaphora 3.x、Ghidra 11.x Version Tracking、radare2 5.x、x64dbg
> **最后更新**: 2026-11-29
> **覆盖**: 差分工具链、函数匹配与相似度、从 patch 定位校验/漏洞、符号与结构体迁移、行为对比、编译器噪声、把 diff 转成 keygen/绕过脚本
> **参考**: BinDiff 手册、Diaphora 文档、radare2 book 的 radiff2 章节、Ghidra Version Tracking 文档

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [差分工具矩阵](#差分工具矩阵)
  - [函数匹配与相似度](#函数匹配与相似度)
  - [从 Patch 定位漏洞与校验](#从-patch-定位漏洞与校验)
  - [符号与结构体迁移](#符号与结构体迁移)
  - [行为级对比](#行为级对比)
  - [编译器噪声与误报](#编译器噪声与误报)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

差分题的第一步不是打开工具，而是确认“两份文件到底是什么关系”。常见形态：

```bash
file ./v1 ./v2
sha256sum ./v1 ./v2
cmp -l ./v1 ./v2 | head            # 字节级差异位置
radiff2 -c ./v1 ./v2               # 差异数量
radiff2 -C ./v1 ./v2 | head -40    # 函数级匹配
strings -n 6 ./v2 | grep -iE "flag|correct|wrong"
```

| 观察点 | 结论 |
|---|---|
| 大小几乎相同、差异集中 | 单函数补丁，直接函数级 diff |
| 大小差很多 | 重编译/换编译器，先对齐函数再比 |
| 符号表都完整 | 可用名字匹配，先看新增/删除符号 |
| 只差一个字节 | 常量/跳转条件修改，最容易的形态 |
| 版本号/编译时间不同 | 正常差异，先过滤再分析 |
| 一个带符号一个 stripped | 用带符号的给另一个“传名” |

明确目标：是找“被修掉的漏洞”，还是找“新增的校验”，还是“v1 的 flag 在 v2 被换掉”。目标不同，匹配粒度不同——漏洞看数据流，校验看常量与分支。

## 核心知识点

### 差分工具矩阵

| 工具 | 粒度 | 输入 | 适用 |
|---|---|---|---|
| `cmp` | 字节 | 任意 | 快速确认是否只差几个字节 |
| `radiff2` | 字节/函数/图 | 任意（含 raw） | 命令行快速筛查，无 GUI |
| BinDiff | 函数/基本块 | IDA 数据库或 `.BinExport` | 工业级匹配，相似度评分成熟 |
| Diaphora | 函数/基本块/伪代码 | IDA 导出 SQLite | 开源，支持伪代码 diff 与批量导出 |
| Ghidra Version Tracking | 函数/基本块 | Ghidra 项目 | 免费，correlators 可组合 |
| `vbindiff` | 字节 | 任意 | 交互式十六进制对比，看小补丁 |
| `bsdiff`/`xdelta` | 字节 | 任意 | 生成补丁包，逆向补丁内容 |

选型：CTF 单函数补丁用 `radiff2 -C` + `vbindiff` 就够了；规模大、函数多时用 BinDiff/Diaphora；没有 IDA 授权就用 Ghidra Version Tracking 或 `radiff2`。

### 函数匹配与相似度

匹配分三层，逐层过滤：

1. **精确匹配**：函数字节完全一致（编译器未变、只改了别处）。先做这层，把未变函数全部排除。
2. **结构匹配**：基本块数量、边数、调用图入度/出度、指令数相近。BinDiff 的 `function similarity` 与 Diaphora 的 `ratio` 都基于此。
3. **语义匹配**：伪代码/反汇编文本相似度，或常量集合（字符串引用、立即数）重合度。适合内联/重排后的同一函数。

`radiff2 -C` 输出三列：首文件函数偏移、匹配百分比、次文件函数偏移，末尾标 `MATCH`/`UNMATCH`。百分比明显低于同文件其他函数（如 0.3 而周围 0.95）的项就是候选变更点。`radiff2 -s` 给整体相似度，`-A` 先分析再比，`-a` 指定架构（raw 二进制必需）。

匹配结果要人工复核：编译器内联会把一个小函数“融进”调用者，表现为一个函数消失、另一个函数变大；尾调用优化会把 `call; ret` 变成 `jmp`；LTO 会跨文件重排。这些都不是逻辑变更。

### 从 Patch 定位漏洞与校验

补丁分析的经典套路：

1. 先在**新版本**里找新增的边界检查（`cmp` + 条件跳转）、新增的 `strlen`/`memcpy` 长度参数、新增的返回值检查。
2. 回到**旧版本**同位置，确认缺失的检查就是漏洞点或校验绕过点。
3. 若补丁修的是“比较逻辑”，旧版本的比较就是 keygen 的入口：把旧版比较函数完整还原，反推输入。

常见补丁模式：

| 补丁形态 | 含义 | 利用/还原 |
|---|---|---|
| 新增 `if (len > N) return` | 旧版栈溢出/越界读 | 构造超长输入，控制返回地址 |
| `memcmp` 改成常量时间比较 | 旧版可逐字节爆破 | 按时间侧信道逐字节恢复 |
| `==` 改成 `strcmp` 全串比较 | 旧版逐字符提前返回 | 用崩溃/输出差异爆破 |
| 新增 `check_signature` | 旧版可伪造输入 | 分析签名算法，自签 |
| 常量被改（密钥/表） | 旧版 flag 或密钥在常量里 | 直接读旧版常量 |

CTF 里“v1 能过、v2 不能过”往往意味着 v1 的校验有缺陷（可绕过），题目要求给出能同时骗过两者的输入，或利用 v1 缺陷拿 v2 的 flag。

### 符号与结构体迁移

一个版本有符号、另一个 stripped 时，差分结果可以反向“传名”：

1. 在带符号版本导出函数名与地址（`nm`/IDA 导出）。
2. 用 BinDiff/Diaphora 匹配到 stripped 版本，按匹配对批量重命名（BinDiff 的 `Import names/comments`，Diaphora 的 `Export to IDA`）。
3. 结构体迁移：同一函数在新旧版本里字段偏移若变化，说明结构体布局改了；把旧版 `struct` 定义按新版访问偏移逐字段修正，再用到 keygen 里。
4. 虚表/回调表：按函数指针数组逐项匹配，确认新增/删除的虚函数。

迁移后的命名要保留“来源”标记（如 `sub_401000_v1_check`），否则后续会把两个版本的函数搞混。

### 行为级对比

静态 diff 给出“哪里变了”，行为对比给出“变了会怎样”：

- **输入输出矩阵**：同一组输入分别跑 v1/v2，记录 stdout/exit code/生成文件；差异输入就是校验分支的判定边界。
- **崩溃点**：对旧版喂畸形输入找崩溃，新版应修复；崩溃地址就是漏洞函数。
- **系统调用**：`strace -f`/`ltrace` 对比，新增的文件/网络访问可能是新校验（联网激活、license 文件）。
- **覆盖率**：用 `afl-showmap`/DynamoRIO 对比两版对同一输入的路径，差异路径即补丁影响面。

差分结果最终要落到“构造一个输入”：要么让旧版崩溃（证明漏洞），要么让新版通过（keygen），要么让两版行为分叉（题目要求）。

### 编译器噪声与误报

以下差异**不是**逻辑变更，分析前先排除：

| 噪声 | 表现 | 处理 |
|---|---|---|
| 重编译 | 大量函数字节不同但结构一致 | 用函数级相似度，忽略字节级 |
| 内联 | 小函数消失，调用者变大 | 看调用图与常量集合是否一致 |
| 指令重排 | 基本块顺序变、语义不变 | 比较 CFG 而非线性地址 |
| 寄存器分配 | 同一逻辑用不同寄存器 | 归一化寄存器名后再比 |
| 尾调用优化 | `call; ret` → `jmp` | 视为等价 |
| LTO/去重 | 相同代码被合并（ICF） | 多个地址映射到同一函数 |
| 对齐填充 | `nop`/`int3` 填充差异 | 忽略填充区 |
| 字符串池顺序 | 字符串地址变、内容不变 | 按内容而非地址匹配 |

`symdiff` 类工具的相似度阈值不要设太高（会漏掉真实变更），也不要设太低（全是噪声）；CTF 里通常取 0.3–0.6 区间再人工看。

## 攻击链与解题流程

### Step 1：确认关系与目标

`file`/`sha256sum`/`cmp` 确认两版差异规模；读题面确定要“找漏洞”“找校验”还是“找 key”。记录编译器与架构（`readelf -p .comment`、PE 的 Rich header）。

### Step 2：快速字节 diff

`radiff2 -c` 看差异数量，`vbindiff` 逐段看改了什么。若只差常量或跳转条件，直接进 Step 5。

### Step 3：函数级匹配

`radiff2 -C`（无 GUI）或 BinDiff/Diaphora（有 IDA）。导出匹配表，按相似度升序排列，取最低的几个函数作为候选。

### Step 4：聚焦变更函数

在 IDA/Ghidra 里对候选函数做伪代码 diff：比较常量、分支条件、调用序列。确认“旧版少了什么检查”或“新版改了什么比较”。

### Step 5：还原旧版逻辑

以旧版为 keygen 目标：还原比较函数、常量表、变换链；以新版为漏洞目标：还原新增检查前的危险操作。必要时用 [reverse-static-analysis.md](reverse-static-analysis.md) 的流程补符号。

### Step 6：行为验证

同一输入跑两版，确认差异符合预期（旧版崩溃/新版拒绝、或旧版通过/新版拒绝）。用 `strace`/`ltrace` 辅助定位差异发生的系统调用。

### Step 7：产出

- 漏洞题：给出 PoC 输入与崩溃地址。
- keygen 题：给出求解脚本，输入 v1/v2 均通过。
- one-day 题：把补丁 diff 映射到 CVE 描述，指出受影响函数与触发条件。

## 常见变体与绕过

- **只给补丁文件**：`bsdiff`/`xdelta` 生成的补丁可反解出新版；从补丁的插入/删除段定位改动。
- **符号被剥但字符串保留**：用字符串引用做锚点匹配，比纯结构匹配更稳。
- **静态链接/大二进制**：先按库函数签名（FLIRT/Lumina）过滤，再 diff 用户代码。
- **加壳版本**：先脱壳再 diff，否则比的是壳代码。
- **控制流混淆**：OLLVM 两版混淆种子不同，结构 diff 会全红；改比常量与调用序列。
- **同源不同架构**：x86_64 与 arm64 两版逻辑相同，指令不同；用 Ghidra 反编译后比伪代码。
- **v1 是诱饵**：真正的 key 在新版，旧版只是让你以为有漏洞；以题面行为为准。

## 工具与脚本模板

```bash
# 字节级
cmp -l v1 v2 | head -50
vbindiff v1 v2
# radare2 函数级
radiff2 -c v1 v2
radiff2 -C v1 v2 | sort -k2 -n | head -20
radiff2 -AC v1 v2 | grep -E "UNMATCH|0\.[0-6]" | head
# 架构未知的 raw 固件
radiff2 -a arm -b 32 -C fw1.bin fw2.bin
# IDA 侧（BinExport）
binexport2dump v1.BinExport > v1.txt 2>/dev/null || true
```

```python
# 解析 radiff2 -C 输出，按相似度排序取候选变更函数
import re, subprocess, sys
out = subprocess.run(['radiff2', '-C', sys.argv[1], sys.argv[2]],
                     capture_output=True, text=True).stdout
rows = []
for line in out.splitlines():
    m = re.match(r'0x([0-9a-f]+)\s+([0-9.]+)\s+0x([0-9a-f]+)\s+(\w+)', line.strip())
    if not m:
        continue
    a, sim, b, tag = m.group(1), float(m.group(2)), m.group(3), m.group(4)
    rows.append((sim, a, b, tag))
rows.sort()
print('%-8s %-10s %-10s %s' % ('sim', 'v1', 'v2', 'tag'))
for sim, a, b, tag in rows[:20]:
    print('%-8.3f 0x%-8s 0x%-8s %s' % (sim, a, b, tag))
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 相似度全低 | 编译器/优化级别不同 | 先按字符串与调用图对齐 |
| 函数匹配错位 | 内联/ICF 合并 | 人工复核调用者与被调用者 |
| diff 出大量“变更” | 地址/寄存器噪声 | 归一化后再比 |
| 旧版跑不出差异 | 补丁点未被触发 | 用行为矩阵找触发输入 |
| keygen 对 v2 不过 | 新版加了二次校验 | 继续 diff 新版新增调用 |
| 崩溃地址对不上 | 两版基址/ASLR 不同 | 用文件偏移或 `p_vaddr` 归一 |
| 补丁文件解析失败 | 压缩/加密补丁 | 先解包，或直接拿新版二进制 |

验证标准：diff 结论能用行为对比复现；keygen 输出在目标版本通过；漏洞 PoC 在旧版崩溃、新版不崩溃。

## 进阶方向

- 用 Ghidra 的 Version Tracking correlators 组合自定义匹配器。
- 基于 BinDiff 结果的自动 keygen（把比较函数提升为约束）。
- 补丁级 one-day 复现：从 diff 到 CVE 描述的自动映射。
- 跨架构 diff（x86_64 vs arm64）的伪代码级对齐。
- 对 VMProtect 两版做 handler 级 diff。

## 参考来源

- [radare2 book: radiff2](https://book.rada.re/tools/radiff2/intro.html) — 访问于 2026-11-29
- [BinDiff](https://github.com/google/bindiff) — 访问于 2026-11-29
- [Diaphora](https://github.com/joxeankoret/diaphora) — 访问于 2026-11-29
- [Ghidra](https://ghidra-sre.org/) — 访问于 2026-11-29
- [radare2](https://github.com/radareorg/radare2) — 访问于 2026-11-29
- [vbindiff](https://www.cjmweb.net/vbindiff/) — 访问于 2026-11-29
