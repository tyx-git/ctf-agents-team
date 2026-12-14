---
title: "CTF Pwn - PE-sieve shellc 特征规避"
categories: ["pwn"]
topics:
  - "PE-sieve shellc 的双通道：pattern 与 stats"
  - "workingset_scan、.shc 与 .pattern.tag 的字段语义"
  - "PIC bootstrap 与 PEB 访问为何被指纹化"
  - "区域归属与权限时序决定的执行面"
  - "自定义 pattern、/data 与 /obfusc 的对抗边界"
signals:
  - "扫描器是 pe-sieve / hollows_hunter，scan_report.json 里 implanted_shc 非零"
  - "题目要求提交的 shellcode 在 /shellc 1（pattern）或 /shellc 2（stats）下都不被判为 shellcode"
  - "payload 区域是 MEM_PRIVATE 加 PAGE_EXECUTE_READ，且不属于任何模块"
  - "shellcode 自带 getpc 惯用法（call $+5 后 pop、fnstenv）或 PEB walk 取 API"
  - "扫描输出目录里出现 .shc 或 .pattern.tag 文件"
  - "同一 payload 在干净宿主进程里被 dump，在目标进程里不被 dump"
  - "题目给的扫描器有 4KB 上限，且用 JSON 断言而不是看告警"
load_when: "当扫描器是 PE-sieve/HollowsHunter、报告出现 implanted_shc 或 .shc dump，需要先按 pattern 通道还是 stats 通道归因，再选择规避路线时加载本文"
---

# CTF Pwn - PE-sieve shellc 特征规避
> **适用版本**：Windows 10 1809（17763）– Windows 11 24H2（26100），x64 与 WOW64；PE-sieve 0.3.9–0.4.1.1（2025-09-13）
> **最后更新**：2026-12-14
> **覆盖**：PE-sieve 的 `/shellc` 检测模型（pattern 与 stats 两条通道）及其字段、dump 产物、归因方法与规避原语
> **参考**：PE-sieve 0.4.1.1、HollowsHunter、Moneta v1.0
> **边界**：本文只讨论「被 PE-sieve 判为 shellcode」这件事本身；编码器与解码 stub 的构造见 `pwn-shellcode-rolling-xor.md`，代码放进模块地址范围的载体见 `pwn-module-stomping-family.md`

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

PE-sieve 默认只认「植入的 PE」，shellcode 必须显式开 `/shellc` 才扫。所以第一件事永远不是改 payload，而是确认对面到底开了哪条通道、以及它把什么当成可疑。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `scan_report.json` 里 `implanted_shc` 为 0，但 `.shc` 文件存在 | 扫描器开了 `/shellc` 且命中了 workingset 面，只是统计口径与你以为的不同 | 直接看 `scans[].workingset_scan` 的 `has_shellcode` |
| 报告里只有 `workingset_scan`、没有 `code_scan`/`headers_scan` | 命中的是「任何模块之外的代码区」，与模块一致性无关 | 走区域归属路线，而不是改字节 |
| `protection` 为 `20`（`PAGE_EXECUTE_READ`）+ `mapping_type` 为 `MEM_PRIVATE` | 最经典的 `implanted_shc` 组合，几乎必被 pattern 与 stats 同时命中 | 先决定把代码搬进 `MEM_IMAGE`，再谈编码 |
| 同一 payload 在 `/shellc 1` 下命中、`/shellc 2` 下不命中 | 只有 pattern 库认得你，说明命中的是 getpc/PEB 一类固定惯用法 | 替换惯用法，不要动编码方式 |
| `/shellc 1` 不命中、`/shellc 2` 命中 | stats 通道判定「这段字节像代码」：可反汇编比例、opcode 分布异常 | 转向低熵/数据混合，参考 `pwn-low-entropy-shellcode` 的思路 |
| 出现 `*.pattern.tag` | 命中来自 pattern 库（含用户自定义 pattern），tag 里给出偏移与 pattern 名 | 读 tag 的 `[offset];[name];[len]` 三段，逐条消 |
| `workingset_scan.pe_artefacts` 非空 | 区域里有 MZ/PE 头痕迹，被当成「反射加载的 PE」而不是纯 shellcode | 清头或用 `/dmode` 之外的手段，见变体一节 |
| 干净进程里被 dump、目标进程里不 dump | 差异来自权限或可读性，而不是内容 | 检查扫描时刻的页权限与 `PAGE_GUARD` |
| 报告 `used_reflection` 为 1 | 扫的是进程快照（process reflection），不是实时内存 | 时效性判断要按快照时刻算，别拿实时状态自我安慰 |

补充两条判据：目标进程是 .NET/CLR 宿主时，JIT 页天然是 `MEM_PRIVATE` 可执行区，`/shellc 2` 的误报率会显著上升，此时「不被告警」不等于「payload 干净」；反过来，题目若把 `/mignore` 指向某个模块，那个模块的地址范围就是天然盲区。

判断顺序建议固定成三问，顺序颠倒是最常见的时间浪费源：

- **哪一版扫描器**：0.3.9 之前没有 `/pattern`，0.4.1.1 才修掉反射加载 PE 的 dump 基址问题，版本直接决定哪些规避已经封堵。
- **开了哪条通道**：P、S、A、B 四种配置对应四种工作量，先分别跑 `/shellc 1` 与 `/shellc 2`，不要一上来就用 `3` 把自己搞混。
- **命中落在哪个区域**：`module`（区域基址）、`mapping_type`、`protection` 三个字段就够解释命中原因，它们比任何内容特征都更有解释力。

## 核心知识点

### 双通道：pattern 与 stats 是两套判定，不是一套

`/shellc` 的取值把两套判定解耦了：`0 (N)` 关闭，`1 (P)` 只按 pattern，`2 (S)` 只按统计，`3 (A)` 任一命中，`4 (B)` 两者都命中才算。

- pattern 通道是字节模板匹配，PE-sieve 自带一套硬编码模式，也可以用 `/pattern <file>` 追加自定义模式（0.3.9 起）。模式文件是 SIG 格式：模式名一行、元素个数一行、若干十六进制字节定义，未知半字节可以用 `?` 掩码。
- stats 通道不看具体字节串，看区域的统计特征。官方 wiki 没有公开阈值，但它的存在本身就说明：只把某个固定字节串改掉并不够。
- 因此「规避」不是一件事而是两件事：消掉固定惯用法，同时让统计量落在正常代码区间。
- 两条通道的命中条件不同：pattern 命中只说明「有这段字节」，stats 命中只说明「这块区域像代码」。前者能逐个替换惯用法消掉，后者只能调整整体分布。
- 两条通道的成本不同：pattern 是线性扫描，代价低；stats 要反汇编与统计，代价高。所以很多部署只开 `1` 或只开 `2` 来降开销，这个配置差本身就是可利用面。
- 两条通道的结论粒度不同：pattern 会给出 `.pattern.tag` 的精确偏移，stats 只给区域级结论。有 tag 说明对手认得出你用的是哪一套 bootstrap，没 tag 说明对手只是在按形状猜。

### 区域选择：只扫「不属于任何模块」的代码

扫描的单位是 region。默认只看可执行区；要覆盖非可执行区得显式加 `/data`。这条规则直接决定了三条不同的规避方向：

- 让代码落在某个已加载模块的地址范围内（`MEM_IMAGE`），`workingset_scan` 就不会把它记成 `implanted_shc`；
- 让区域在扫描时刻不可执行（RW→RX 分阶段，或睡眠期改权限），扫描器看到的只是数据页；
- 让区域在扫描时刻根本不存在（解除映射、自毁、换进程），见 `pwn-self-destruct` 一类思路。

这三条都不是「编码」问题，而是「映射与时机」问题。CTF 里最容易被忽略的一点：题目给的扫描器如果只实现了 `VirtualQueryEx` 的枚举循环，它天然看不到 `MEM_IMAGE` 里的代码。

三条路线的代价与风险并不对等，选题时先算清这一点：

- **改归属**（进模块）：一次性成本高（要找一个够大的宿主模块或合法节），风险转移到 `patched`/`replaced` 一面，见 `pwn-image-mismatch-evasion.md`。
- **改时机**（RW↔RX 切换）：成本低，但要在扫描窗口与执行窗口之间做精确取舍，且切换动作本身可能被 ETW/内核回调看到。
- **改存在性**（unmap/自毁）：成本最低、效果最彻底，代价是 payload 无法复用，并且会留下「区域消失」的时间线异常，属于另一类检测面。

### workingset_scan 的字段是给下游消费的

`workingset_scan` 报告里有 `has_pe`、`has_shellcode`、`is_listed_module`、`protection`（十六进制保护常量）、`mapping_type`（`MEM_IMAGE`/`MEM_MAPPED`/`MEM_PRIVATE`），以及命中 PE 痕迹时的 `pe_artefacts`（`pe_base_offset`、`nt_file_hdr`、`sections_hdrs`、`sections_count`、`is_dll`、`is_64_bit`）。

- `is_listed_module` 为 0 是「不在 PEB 模块链表里」的硬信号；要绕就得让区域归属某个真实模块。
- `protection` 与 `mapping_type` 组合是绝大多数规则的主要输入，`MEM_PRIVATE` 加可执行几乎是最强的先验。
- `pe_artefacts` 的偏移量说明扫描器在区域里按已知结构找头；把头部结构拆散或前移到别处即可让这一项为空，但注意 stats 通道仍然独立生效。
- `pe_artefacts.is_dll` 与 `sections_count` 说明扫描器在猜「这是不是一个被手动映射的 DLL」；节头数量为 0 有时比「有节头但内容不对」更可疑，因为正常映射产物不会缺节表。
- `patterns.total_matched` 与 `patterns.custom_matched` 是分开统计的：前者命中说明撞了官方库，后者命中说明撞了对手为你写的模板，两者的应对完全不同。

### PIC bootstrap 与 PEB 访问为什么天然带指纹

位置无关代码要拿自己的基址，位置无关的 API 解析要拿模块基址，这两件事在 x86/x64 上有固定套路，而这些套路正是 pattern 库最容易收录的东西：

- 取当前指令指针：`call $+5` 紧跟 `pop reg`、`fnstenv` 读 FPU 环境、`fldz` 一类浮点技巧。它们是「有意的 getpc」而不是编译器产物。
- 取模块基址：`gs:[0x60]` / `fs:[0x30]` 的 PEB 遍历、`PEB->Ldr->InMemoryOrderModuleList` 三跳。
- 取 API：字符串比较、CRC/自定义哈希常量与导出表遍历。

对应的替代思路是「把解析工作前移到宿主」：跳转前把所需函数指针通过寄存器或栈上结构体传进来，payload 只做 `call [rsp+0x18]` 这种事，既没有 getpc 也没有 PEB 访问。代价是 payload 不再是自包含的，这在 CTF 里通常可接受，因为调用方本来就是你自己的 exp。

- 如果必须保留自包含，退一步的做法是「只保留一次 getpc」并把后续所有解析改成相对偏移——但 `call $+5` 紧邻 `pop` 这个组合本身仍会被认出，所以真正要改的是组合形态，不是那条指令。
- 编译器也会生成 `pop rsp`、`call` 一类指令，所以 pattern 库收录的从来是「不具备编译器来源的指令序列」，而不是单条指令。理解这一点，就不会把时间花在逐字节替换单条指令上。

### `/obfusc` 与 `/data` 把「看不清」也算成可疑

`/obfusc` 的取值是 `0 (N)`、`1 (S)` 强加密、`2 (W)` 弱加密（较低熵、可能有 XOR 模式）、`3 (A)` 任意。它不是解密，只是找「熵异常的区域」。`/data` 则让扫描器去读本来不可访问的页，PE-sieve 明确写了自己能强制读取不可访问区域。

这意味着「睡眠期加密」这条经典路线在 PE-sieve 面前是双向的：加密让 pattern 失效，但会让 `/obfusc S` 命中。真正的取舍点在于「扫描时刻是加密还是明文」，以及「区域是 RX 还是 RW」。PE-sieve 的 wiki 直接把休眠中的 beacon 作为 `/obfusc` 的演示对象，说明这条对抗线是设计进去的。

- 强加密（`S`）与弱加密（`W`）的区分落在熵高低与字节分布上，`W` 的描述里明确提到「可能有 XOR 模式」——这正是单字节 XOR 的典型形状。
- 扫描器只统计熵、不做解密，所以「加密后无法判定恶意」这个说法只在没有 `/obfusc` 的部署里成立；有 `/obfusc` 时，加密本身就是一个独立信号。

### 时效性：当前版本窗口与失效分层

- **0.3.9 起**：`/pattern` 自定义模式可用，`.pattern.tag` 与 `patterns.total_matched`/`custom_matched` 进入 JSON。结论：任何依赖「我的 stub 不在硬编码库里」的假设，在对手维护自定义 pattern 时都失效。
- **0.4.1.1（2025-09-13）**：修掉了「反射加载 PE 找不到合适 dump 基址」的问题。结论：「反射加载 + 头部错位让 dump 失败」这类只在旧版成立的规避，2025-09 之后要按已封堵处理。
- **0.4.1.1 同版本**：加入对抗 DLL 劫持的加固。结论：不要指望用同名 DLL 劫持扫描器来让它读错库。
- **`/obfusc` 与 `/data` 同时开启**（0.3.x 起长期可用）：结论：睡眠加密不再是 pattern 层的免费午餐，`/obfusc` 会独立给结论。
- **pattern 库随版本增长**：官方硬编码模式集不是静态资产，2025 年之后的版本对常见 stub 家族的覆盖明显更密。结论：「旧版不命中」不能当成「设计上不命中」，回归必须用题目给的同一版本重跑。
- **当前状态分层**：pattern 层「可用但需逐个惯用法消」；stats 层「条件可用，取决于区域尺寸与内容分布」；区域归属层「可用，是当前性价比最高的一条」；反射加载 dump 规避「已封堵（0.4.1.1）」。
- **2025–2026 的手法演进**：BeaconGate（2025-06）与 Moonwalk++（2025-12）把竞争点从「内容像不像代码」转到「扫描时刻是否可执行」。结论：本文的 pattern/stats 对抗仍然必要，但已不是主战场。
- **被谁取代**：单靠编码器（XOR/字母数字）对抗 shellc 检出已明显不够，主流做法转向「映射形态 + 时机」，也就是 `pwn-module-stomping-family.md` 与睡眠混淆系列覆盖的面；PE-sieve 自身则被 HollowsHunter 这种「全进程批量 + 同一引擎」的用法取代了手工单进程扫描。

## 攻击链与解题流程

CTF 里这类题通常给你一个扫描器二进制（或开源 PE-sieve），要求提交的 payload 让 `scan_report.json` 的所有可疑计数保持为 0。流程要反过来走：先建基线，再归因，再改，再回归。

### Step 1：建立干净基线

**目的**：拿到「什么都没干」时扫描器的完整输出，之后所有差异才有意义。
**命令**：`pe-sieve64.exe /pid <pid> /shellc 3 /json /out ./base && python -c "import json;print(json.load(open('base/scan_report.json'))['scan_report']['scanned'])"`
**失败分支**：若基线本身 `implanted_shc` 非零（常见于 .NET 宿主），先换一个原生宿主进程做基线，否则后续无法区分「你引入的」与「本来就有的」。
**判据**：基线里必须是 0 才算有效基线；非 0 时不要做减法，直接换宿主。

### Step 2：确认通道开关

**目的**：确定对面开的是 P、S 还是 A/B，避免对错靶子。
**命令**：`pe-sieve64.exe /shellc ?`（打印所有合法取值）后分别跑 `/shellc 1`、`/shellc 2`、`/shellc 3`，比较 `workingset_scan` 是否出现。
**失败分支**：若三种取值全不命中而 payload 确实在跑，说明扫描器没有覆盖该区域——检查区域是否落在模块内、是否可执行、是否被 `/mignore` 排除。
**判据**：以「同一份 payload、同一时刻」为前提比较三次输出，否则差异可能来自执行阶段而不是通道。

### Step 3：按 channel 归因

**目的**：把「命中」拆成 pattern 命中还是 stats 命中，决定改字节还是改分布。
**命令**：跑两次并把两份 JSON 交给 `pe_sieve_attrib.py`（见工具节）：`python pe_sieve_attrib.py run_p/scan_report.json run_s/scan_report.json`。
**失败分支**：若两边都命中且 `mapping_type` 仍是 `MEM_PRIVATE`，说明问题在区域形态不在内容，直接跳到 Step 4，别在编码上继续耗。
**判据**：`prot` 仍是 `0x20`、`type` 仍是 `MEM_PRIVATE`、`both=1`，三条同时成立就立刻停止调内容。

### Step 4：改映射形态与时机

**目的**：把 `MEM_PRIVATE + RX` 变成 `MEM_IMAGE`，或把可执行窗口压到扫描器采样不到的长度。
**命令**：用 exp 打印 `VirtualQueryEx` 结果的 `Type`/`Protect` 两列，确认改动生效；把这段输出与 Step 1 的基线对齐。
**失败分支**：若 `Type` 仍是 `MEM_PRIVATE`，说明你只是换了权限没换归属；若 `Protect` 在扫描时刻仍是 `0x20`，说明时序没压住，需要把 RX 窗口前移到「扫描器不可能在跑」的时刻。
**判据**：合格状态是扫描时刻 `Protect` 不含执行位，且执行时刻 `Type` 为 `MEM_IMAGE`——两者同时满足才叫改对了。

### Step 5：回归与误报对照

**目的**：确认规避不是靠「让扫描器崩掉」达成的，并确认没有引入新的可疑项。
**命令**：`pe-sieve64.exe /pid <pid> /shellc 3 /obfusc A /json /out ./after`，再用工具节的脚本对比两次 JSON 的 `modified` 计数。
**失败分支**：若 `modified.total` 变大了，说明你把代码搬进了模块却留下了补丁痕迹，问题转移到映像一致性，见 `pwn-image-mismatch-evasion.md`。
**判据**：`scanned.errors` 必须为空；有 `unreachable_file` 或 dump 失败，都说明你只是让扫描器看不见，而不是通过了它的判定。

## 常见变体与绕过

1. **只开 pattern 的部署**：消掉 getpc、PEB 遍历、固定 API 哈希即可；失效条件是对方加载了自定义 pattern 文件。
2. **只开 stats 的部署**：改分布——控制熵、混入数据、避免长串单字节填充；失效条件是区域很小且内容确实像代码。
3. **A 模式（任一命中）**：必须两条同时过，工作量翻倍；实践上先解决区域归属，再谈内容。
4. **B 模式（两者都命中）**：反而最容易过——只要让 stats 不命中即可；这是 CTF 里最常见的「看起来更严其实更松」的配置。
5. **加载了自定义 pattern**：对手按你的 stub 家族写了模板；只能换家族或换到模块内，别再微调字节。
6. **开了 `/data`**：非可执行区也被扫，靠「代码放数据段」已不成立；要改成扫描时刻不存在。
7. **开了 `/obfusc`**：睡眠加密变成独立信号；要么接受加密但改权限为非可执行，要么放弃加密改低熵。
8. **HollowsHunter 批量扫全进程**：单进程躲不掉，必须保证任意时刻全机范围内没有可执行私有区。
9. **比赛自制扫描器**：常见简化是只查 `MEM_PRIVATE + RX` 加一个 `MZ` 判断，此时最省事的过法是去掉 PE 头并把代码放进模块。
10. **扫描器被同步触发（定时器/事件）**：静态规避失效，只能压缩暴露窗口，参考睡眠混淆系列。
11. **开了 `/threads`（扫线程调用栈）**：命中不来自区域而来自栈回溯，此时改映射无效，要么让栈上不出现指向可疑区的返回地址，要么用不触发栈回溯的执行方式。
12. **扫描器只看 `is_listed_module`**：最简单的自制实现常常只比 PEB 模块链表；把代码塞进任一已加载模块的 slack 空间即可，代价是引入模块一致性问题。

## 工具与脚本模板

| 工具 | 用法要点 |
| --- | --- |
| `pe-sieve64.exe` | `/pid <pid> /shellc <0-4> /obfusc <0-3> /data /json /out <dir>`；`/shellc ?` 列取值 |
| `hollows_hunter64.exe` | 同引擎批量扫全进程，选项与 PE-sieve 同源；适合验证「全机无残留」 |
| `Moneta64.exe` | 另一套判定模型（private RX、thread start），交叉验证很有价值 |
| `System Informer` | 看 region 的 Type/Protect/Backing file，比 `VirtualQueryEx` 直观 |
| `Process Explorer` | 看模块列表与线程栈，判断 `is_listed_module` 的现实含义 |
| `dumpbin /headers` 或 `PE-bear` | 核对 dump 出来的 `.shc` 是否是有效代码开头 |
| `capstone` | 反汇编 `.shc`，判断 stats 通道为什么会命中 |
| `rizin` / `rabin2 -zz` | 在 `.shc` 里找字符串与立即数，定位 pattern 命中点 |
| `yara` | 用自写规则复现 pattern 层命中，做快速迭代 |
| `python + pefile` | 解析 dump 的节表，判断是否带 `pe_artefacts` |
| `jq` | `jq '.scan_report.scanned.modified' out/scan_report.json` 快速读计数 |

下面脚本只读 JSON，把两份报告（pattern-only 与 stats-only 两次运行）做归因，输出每个命中区域到底是被哪条通道抓到的。它不修改任何文件，只做集合运算。

```python
#!/usr/bin/env python3
# pe_sieve_attrib.py — 归因 PE-sieve shellc 命中来源：pattern / stats / 两者
# 用法: python pe_sieve_attrib.py run_p/scan_report.json run_s/scan_report.json
# 依赖: 仅标准库；只读，不写任何文件
import json
import sys


def load(path):
    """读取 scan_report.json，兼容顶层带不带 scan_report 包裹两种情况"""
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    return doc.get("scan_report", doc)


def hit_regions(report):
    """抽出所有 has_shellcode / has_pe 的 workingset 区域，键为基址"""
    out = {}
    for scan in report.get("scans", []):
        ws = scan.get("workingset_scan")
        if not ws:
            continue
        if ws.get("has_shellcode") or ws.get("has_pe"):
            out[ws.get("module")] = ws
    return out


def main():
    if len(sys.argv) != 3:
        print(__doc__ if __doc__ else "usage: pe_sieve_attrib.py run_p.json run_s.json")
        return 2

    rp = hit_regions(load(sys.argv[1]))   # /shellc 1（pattern）
    rs = hit_regions(load(sys.argv[2]))   # /shellc 2（stats）

    only_p = set(rp) - set(rs)
    only_s = set(rs) - set(rp)
    both = set(rp) & set(rs)

    print(f"pattern-only={len(only_p)}  stats-only={len(only_s)}  both={len(both)}")
    for base in sorted(both | only_p | only_s):
        ws = rp.get(base) or rs.get(base) or {}
        tag = "PATTERN+STATS" if base in both else ("PATTERN" if base in only_p else "STATS")
        try:
            prot = int(str(ws.get("protection", "0")), 16)
        except ValueError:
            prot = 0
        print(
            f"{str(base):>16}  {tag:<13} prot=0x{prot:02x} "
            f"type={ws.get('mapping_type')} pe={ws.get('has_pe')} "
            f"shc={ws.get('has_shellcode')}"
        )

    # 只被 pattern 抓到的：去消惯用法；只被 stats 抓到的：去改分布
    if only_p:
        print("\n[建议] 以下区域只需替换 getpc / PEB walk 一类惯用法")
    if only_s:
        print("[建议] 以下区域的问题在统计分布，换编码方式通常无效")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

配套的最小检查：把 dump 出来的 `.shc` 交给 `capstone` 反汇编，统计「无法解码比例」与「平均指令长度」，两项同时偏离正常 x64 代码时，stats 通道命中几乎是必然的。

读 `scan_report.json` 时的固定四查，按顺序做，不要跳：

- 一查 `scanned.total` 与 `scanned.skipped`：跳过的数量异常大，说明扫描器根本没看你要它看的地方。
- 二查 `scanned.modified.implanted_shc` 与 `patched`：前者是本文的主战场，后者是下一个战场。
- 三查 `scans[].workingset_scan.mapping_type`：这一项决定你是改内容还是改归属。
- 四查 `dump_report.dumps[].status`：dump 失败往往被误读成「没被告警」，两者完全不是一回事。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 改了编码器，`implanted_shc` 依旧非零 | 命中的是区域归属（`MEM_PRIVATE` + RX），与内容无关 | 看 `workingset_scan.mapping_type`，若为 `MEM_PRIVATE` 就与编码无关 |
| 只在旧版不告警，升级后告警 | 0.4.1.1 修掉了反射加载 PE 的 dump 基址问题 | 对比 0.4.0 与 0.4.1.1 的 `dump_report` 是否给出 `is_shellcode` |
| `/shellc 3` 不命中但自家扫描器命中 | 自家扫描器用了更宽的判据（比如只要 `MEM_PRIVATE` 可执行就报） | 把两条判据分别打印，确认是条件差异不是实现 bug |
| `.shc` dump 出来是乱码，却仍然告警 | stats 通道不要求内容可读，只要求「像代码」 | 反汇编 dump，看是否大量合法 opcode |
| 干净进程里也告警 | .NET/CLR JIT 页天然满足 `MEM_PRIVATE + RX` | 换原生宿主复测；或用 `/mignore` 排除托管模块 |
| `pattern.tag` 指向一段看似无害的字节 | pattern 只匹配固定结构，不保证语义恶意 | 按 tag 的偏移回查注入点，通常是 getpc 第一条 |
| 改成 `MEM_IMAGE` 后 `patched` 变非零 | 你搬进模块时留下了字节补丁 | 走映像一致性验证，见 `pwn-image-mismatch-evasion.md` |
| 加了 `/obfusc A` 后睡眠期也告警 | 加密区被当成强加密内容 | 用 `/obfusc 2` 与 `/obfusc 1` 分别跑，区分强/弱加密判定 |
| 换了通道取值后结论反复横跳 | 三次运行不在同一执行阶段（有的在睡眠、有的在活跃） | 固定用「同一时刻 + 同一阶段」重跑，或先把阶段打点写进日志 |
| 报告里 `errors` 非空但计数全 0 | 扫描器部分失败，「没报」是假象 | 先清空 `errors` 再谈通过，必要时用 `/refl` 换采集方式重扫 |

## 进阶方向

- 先读 `pwn-shellcode-rolling-xor.md`，把「编码器能解决什么、不能解决什么」划清；本文的上半部分正好是它解决不了的那一半。
- 区域归属这条线继续走，就是 `pwn-module-stomping-family.md`：把代码放进合法模块的地址范围，同时不引入补丁痕迹。
- 时机这条线继续走，是睡眠混淆系列（Ekko/Foliage 一路到 2025 年的 BeaconGate 与 Moonwalk++），核心指标从「内容是否可疑」变成「扫描时刻是否可执行」。
- 想把检测侧也复现一遍，可以自己实现一个最小扫描器：枚举 `VirtualQueryEx`、按 `Type`/`Protect` 过滤、对模块外可执行区做 pattern 与统计双判。做到能稳定复现 PE-sieve 的 `implanted_shc` 计数，就算真正理解了这个面。
- 交叉验证建议用 Moneta：它的 private RX 判定与 PE-sieve 的方位不同，两者都过才算稳，见 `pwn-moneta-evasion.md`。
- 想把「区域归属」做成通用能力，可以研究模块 slack space 与节表扩展的区别：前者不产生新节、后者会产生可被节表检查发现的新节，两条路的检测面完全不同。
- 想做检测侧的对照实验，可以用 `pwn-windows-veh-exception.md` 里的异常处理手法配合私有可执行区，观察 PE-sieve 在异常分发时对栈与区域的判定差异。
- 最后别忘了 `pwn-yara-entropy-evasion.md` 覆盖的静态面：内存扫描过得了，静态规则未必过得了。

## 参考来源

1. [PE-sieve Wiki: 4.1. Detect shellcodes (shellc)](https://github.com/hasherezade/pe-sieve/wiki/4.1.-Detect-shellcodes-(shellc))（访问于 2026-12-14）
2. [PE-sieve Wiki: 3.3. JSON reports](https://github.com/hasherezade/pe-sieve/wiki/3.3.-JSON-reports)（访问于 2026-12-14）
3. [PE-sieve Wiki: 4.11. Detect shellcode by custom patterns](https://github.com/hasherezade/pe-sieve/wiki/4.11.-Detect-shellcode-by-custom-patterns-(pattern))（访问于 2026-12-14）
4. [PE-sieve Wiki: 4.10. Detect obfuscated areas](https://github.com/hasherezade/pe-sieve/wiki/4.10.-Detect-obfuscated-areas-(obfusc))（访问于 2026-12-14）
5. [PE-sieve v0.4.1.1 release](https://github.com/hasherezade/pe-sieve/releases/tag/v0.4.1.1)（访问于 2026-12-14）
6. [HollowsHunter](https://github.com/hasherezade/hollows_hunter)（访问于 2026-12-14）
7. [Moneta — live usermode memory analysis](https://github.com/forrest-orr/moneta)（访问于 2026-12-14）
8. [Memory Protection Constants (WinNT.h)](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants)（访问于 2026-12-14）
