---
title: "CTF Reverse - 模式匹配：YARA 规则与 capa 能力识别"
categories: ["reverse"]
topics: ["YARA", "capa", "签名匹配", "自动化 triage"]
signals: ["一次交付大量样本，需要先按文件类型、加壳状态、家族归属快速分桶", "样本含已知家族特征串：DOS 桩 `This program cannot be run in DOS mode` 之后紧跟异常节，或出现 `.upx0`、`.themida`、`.vmp0` 等节名", "题目要求按「是否具备联网、加密、反调试能力」从样本集中筛选", "目录中存在 `*.yar` 或 `*.yara` 规则文件需要补写或修误报", "`floss` 或 `strings` 输出里出现大量编码串、UTF-16 串与疑似 base64 长块"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 模式匹配：YARA 规则与 capa 能力识别

> **适用版本**：YARA 4.x 语法族、capa 7.x 规则集、FLOSS 3.x、pefile 2023.x、LIEF 0.14.x
> **最后更新**：2026-12-10
> **覆盖**：从静态特征廉价分桶，到 YARA 规则编写、capa 能力识别、批量 triage 流水线的完整链路
> **参考**：YARA 官方文档、capa 官方文档与 capa-rules 仓库、FLOSS 项目文档、Detect It Easy 文档、MITRE ATT&CK 与 MBC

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

**信号一：样本洪峰，先分桶再深挖**
一次丢进来几十到几百个样本时，逐个开反汇编器不现实。先用文件类型、节区表、导入表三个维度做一次廉价分桶，把明显同族的样本合并成一组，只挑每组代表进深度分析。分桶阶段只读文件头与字符串，成本必须压到秒级。

**信号二：已知家族特征串直接命中**
样本里出现 `This program cannot be run in DOS mode` 后紧接非标准节表，或节名是 `.upx0`、`.themida`、`.vmp0`、`.aspack`，基本可以立刻判壳并决定是否先脱壳。这类特征串就是 YARA 规则最原始的形态，任务是把它固化成可复用、低误报的规则。

**信号三：能力筛选而非逐指令阅读**
题目问"哪几个样本具备解密能力""哪个样本有网络行为""谁在反调试"，答案在能力层而不在指令层。capa 把指令组合映射成行为标签，一次输出就能横向对比整批样本，比人工翻 IDA 快两个数量级。

**信号四：规则文件待补写或误报待修**
目录里已有 `*.yar`/`*.yara` 却匹配不到目标样本，或规则命中了一大片无关文件，都是规则工程的典型任务。判断标准很直接：新样本必须命中，干净语料必须不命中，命中位置必须落在预期节区。

## 核心知识点

### 1. YARA 规则骨架：rule、meta、strings、condition

一条规则固定由 `rule 名字 { meta: ... strings: ... condition: ... }` 四段构成。`meta` 写 `author`、`description`、`reference` 便于回溯；`strings` 定义模式；`condition` 是唯一的布尔判据，决定是否命中。文本串默认大小写敏感、ASCII 编码，加 `nocase` 忽略大小写，加 `wide` 匹配 UTF-16LE（每字符后插 `\x00`），`ascii wide` 两者都试，`xor` 匹配单字节 XOR 变体，`base64` 匹配三种相位的 base64 编码。

```yara
rule Demo_Family {
    meta:
        author = "ctf"
    strings:
        $mz = { 4D 5A }
        $s1 = "ConnectNamedPipe" ascii wide nocase
        $re = /https?:\/\/[a-z0-9.]+/i
    condition:
        $mz at 0 and filesize < 2MB and 2 of them
}
```

判据：规则换样本就不中，说明串取得太"家族专属"；规则命中一大片，说明串是编译期运行时通用串。六个知识点里，这一节决定后面所有工作是否有意义。

### 2. 十六进制串：通配、跳转与位置约束

十六进制串写在 `{ }` 里：`??` 匹配任意单字节，`[4-6]` 表示跳过 4 到 6 个未知字节（变长跳转），`[2]` 是固定 2 字节，`( 4D 5A | 5A 4D )` 是择一。单次跳转有字节上限，跨度太大就得拆成多条规则或换正则。

```yara
strings:
    $pe  = { 4D 5A [0-128] 50 45 00 00 }
    $key = { 48 8B 05 ?? ?? ?? ?? 48 85 C0 }
condition:
    $pe at 0 and $key and #key > 2 and $pe in (0..0x400)
```

`at 0` 把命中钉在文件头，`in (a..b)` 把命中限定到区间，`#key` 是计数，`$key at 0x1A0` 是精确偏移。判据：同一段代码在多个样本里偏移漂移时，用跳转而非硬编码偏移；偏移稳定时才用 `at`。

### 3. capa 能力识别：把"会不会"翻译成"做了什么"

capa 用规则集把指令序列与 API 调用映射成行为标签（`create process`、`encrypt data using AES`、`query environment variable`），并同时给出 ATT&CK 战术/技术与 MBC 行为分类。默认只分析静态可执行部分，加 `-vv` 能看到每条能力命中的具体指令地址与操作数，用于人工复核。

```text
+------------------------+----------------------------------+
| ATT&CK Tactic          | ATT&CK Technique                 |
+------------------------+----------------------------------+
| Defense Evasion        | Obfuscated Files or Information  |
| Execution              | Command and Scripting Interpreter|
+------------------------+----------------------------------+
| Capability             | Namespace                        |
| encrypt data using AES | data-manipulation/encryption/aes |
+------------------------+----------------------------------+
```

`-f json` 或 `-f proto` 输出的结构化结果适合喂给流水线做批量排序；`capa explorer` 是 IDA/Binary Ninja 插件，能在反汇编视图里逐条查看命中位置。判据：静态 capa 对加壳样本几乎无输出，必须先脱壳，否则"无能力"是假阴性而非结论。

### 4. 静态特征：节区、导入表、Rich 头、PDB 与 .NET

本节字段全部能零成本从 PE 头部读出，是批量分桶的主力。节区看两件事：熵与权限，熵接近 7 以上且同时可写可执行，通常是加密载荷或加壳；节表里出现 `.upx0`/`.upx1` 且 `.upx0` 的 raw size 为 0，是 UPX 的典型自解压布局。

- 导入表组合：`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` 是远程线程注入；`CryptEncrypt`/`BCryptEncrypt` 是加密能力；`InternetOpen`/`WSAStartup`/`WinHttpOpen` 是联网能力；`IsDebuggerPresent`/`NtQueryInformationProcess` 是反调试。
- Rich 头：其哈希对应编译器与链接器版本，同族样本常共享同一值，改编译参数会让它变化，可当弱指纹用。
- PDB 路径：常泄露构建机用户名与项目名，是打标签的高价值线索，但也最容易被手工改写或抹掉。
- 时间戳：`TimeDateStamp` 是 UTC 秒数，按本地时区解读会整体偏移（东八区差 8 小时），比对时间线时必须先统一转 UTC。
- .NET 判定：`BSJB` 签名、`#~` 元数据流、`mscoree.dll` 导入三者同时出现，才可确认是托管程序集。

判据：单一特征不足以定性，至少两条独立特征同向才写进结论；时间戳可被伪造，不能单独作为家族依据。

### 5. 编码与混淆对抗：让字符串可读

`floss` 会做静态解码、栈上字符串还原与轻量模拟执行，直接输出程序运行时才会拼出来的串，是处理加密字符串的第一选择。`strings -el` 专门提取 UTF-16LE（Windows 宽字符常量），`strings -a -n 6` 覆盖短串，两者互补，缺一个就会漏。

- 单字节/双字节 XOR：`xorsearch`、`XORStrings` 按已知明文（`http`、`MZ`、`This program`）暴力搜密钥，命中后整段解密再重新过一遍规则。
- base64 段识别：长度为 4 的倍数、字符集只含 `A-Za-z0-9+/=`、末尾有 `=` 填充，三者都满足才值得解码，否则多半是随机数据。
- 批量解码：CyberChef 的 recipe 链可脚本化调用，或写脚本对 floss 输出统一跑一遍 base64/XOR/ROT，避免逐条复制粘贴。
- 编码层级：遇到二次编码（base64 套 hex 再套 XOR）时按"解码→看可打印率→再解码"循环，直到可打印率不再上升。

判据：解码出的串要能和导入表、capa 能力对上，才算真正还原了逻辑；解出一堆无意义串通常说明密钥或算法猜错了。

### 6. 规则工程：粒度、增强条件与版本管理

规则粒度直接决定误报率。只用 `"This program cannot be run in DOS mode"` 会命中所有 PE；把家族专属串、节区约束与 `pe.imphash()` 组合起来才稳定。

- `pe.imphash()`：对导入表做哈希，同一打包器或同一家族常得到相同值，适合粗聚类，但对少量 API 改名很敏感。
- `pe.rich_signature`：提供编译器指纹与 toolid 列表，可与 Rich 哈希互相印证。
- `math.entropy(offset, size)`：对指定区间算熵，用来区分加密节与正常代码节。
- 规则作用域：`private` 规则不进入匹配结果，只作内部辅助条件；`global` 规则对所有规则生效，典型写法 `global rule is_pe { condition: uint16(0) == 0x5A4D }`，用它把整份规则集限定在 PE 上。
- 批量工具：`yara -r` 递归扫目录，`-s` 打印命中偏移与命中的串，`yarac` 预编译成规则库，把批量扫描的解析开销降到接近零。

判据：任何新规则先在干净语料上跑一遍，误报为零再入集；入集时带注释说明"为什么这条串不会误报"，并记录规则对应的样本哈希。

## 攻击链与解题流程

### Step 1：清点与廉价分桶

**目的**：不打开反汇编器，先把样本分成可执行/文档/脚本、加壳/未加壳、同族/异族三类。
**命令**：`diec -d ./samples/*` 看壳与编译器，`pefile` 脚本一次打印节表、导入表、时间戳、是否 .NET。
**失败分支**：`diec` 认不出壳不等于没壳，回退到"节区熵 + 入口点是否落在最后一个节 + 导入表是否异常少"三条件联合判断。

### Step 2：字符串与静态特征初判

**目的**：从字符串、导入组合、Rich 头、PDB 路径里拿到家族线索与能力线索。
**命令**：`strings -a -n 6 sample | sort -u`、`strings -el sample`，再用 `floss` 补解码串，最后按导入表组合打能力标签。
**失败分支**：字符串全被加密时不要硬啃，直接进 Step 3 用 capa 从行为侧反推，或先做脱壳。

### Step 3：capa 能力画像与横向对比

**目的**：把整批样本的能力清单拉平成一张表，按"是否有网络/加密/反调试/注入"筛选。
**命令**：对每个样本 `capa -f json -o out/<name>.json <file>`，再用脚本合并成表格按能力列排序。
**失败分支**：某样本 capa 输出为空时先确认是否加壳、是否被截断（overlay 或分段加载），脱壳后重跑；仍为空则改用动态行为观察。

### Step 4：把结论固化成 YARA 规则

**目的**：将人工确认的家族特征写成可复用规则，并用 `yarac` 预编译供批量扫描。
**命令**：写 `*.yar` 后先 `yara -s rules.yar <正样本>` 验证命中位置，再 `yara -r rules.yar <干净语料目录>` 验证零误报，最后 `yarac -o rules.yarc rules.yar`。
**失败分支**：命中位置落在 `.rdata` 字符串常量区时，说明规则抓的是通用常量，回退去改串或加节区约束，不要靠调阈值掩盖。

### Step 5：全量扫描、标注与回报

**目的**：用规则库扫完整批样本，输出每个样本的家族标签与能力标签，形成可交差的结论表。
**命令**：`yara -r -s -C rules.yarc ./samples > hits.txt`，再按命中规则名分组统计，与 capa 能力矩阵做交叉验证。
**失败分支**：出现"规则命中但 capa 无对应能力"的矛盾项时，逐条复核 `-s` 的偏移，通常是规则串命中了数据段或误命中同名字符串。

## 常见变体与绕过

- **UPX 加壳**：节名 `.upx0`/`.upx1`，`.upx0` 的 raw size 为 0，`upx -d` 即可脱；脱壳后重算熵与导入表，规则与 capa 都要在脱壳版本上重跑。
- **字符串运行时解密**：静态串几乎为空，导入表却有 `VirtualAlloc`、`LoadLibrary`、`GetProcAddress`，用 FLOSS 的模拟执行或动态调试在解密函数返回处 dump 明文。
- **单字节 XOR 全量加密**：`strings` 输出全是乱码但长度分布正常，用 `xorsearch` 按已知明文（如 `http`、`MZ`）暴力搜密钥，命中后整段解密。
- **Go/Rust 静态链接大样本**：体积数 MB、字符串极多、误报率高，改用 `__gopclntab`、`runtime.morestack`、Rust panic 串做定位，规则里加体积与节区条件。
- **.NET 托管程序集**：`BSJB` 签名与 `#~` 流可见，字符串在 `#Strings` 堆里是 UTF-16，先 `strings -el` 再上反编译；YARA 侧需确认构建是否带 dotnet 模块，不确定就只用 `pe` 模块。
- **时间戳伪造**：多个样本共享同一 `TimeDateStamp` 且与编译器版本不匹配，属于批量伪造，不能用于定族；改用 Rich 头与 PDB 路径交叉验证。
- **规则在不同 YARA 版本上行为不一致**：`import "pe"`、`base64` 修饰、`math.entropy` 在新旧版本支持度不同，规则入集前在目标环境的 `yara --version` 上跑一遍。
- **自解压或固件 blob**：外层不是 PE，先 `binwalk -e` 拆出内嵌镜像，再对每段分别建规则，避免用 PE 规则硬扫整块。

## 工具与脚本模板

### yara / yarac

    # 单文件扫描，打印命中的串与偏移
    yara -s rules.yar sample.exe
    # 递归扫目录，跳过超大文件
    yara -r --skip-larger-than=10M rules.yar ./samples
    # 预编译规则库，批量扫描时省掉重复解析
    yarac -o rules.yarc rules.yar
    yara -C rules.yarc -r ./samples

### capa

    capa sample.exe                     # 人类可读的能力清单
    capa -f json -o out.json sample.exe # 结构化输出给流水线
    capa -vv sample.exe                 # 每条能力命中的指令地址
    for f in ./samples/*; do capa -f json -o "out/$(basename $f).json" "$f"; done
    capa explorer sample.exe            # IDA / Binary Ninja 内可视化

### floss 与 strings

    floss sample.exe                    # 静态解码 + 栈串 + 模拟执行
    floss -q sample.exe | grep -iE 'http|cmd|key'
    strings -a -n 6 sample.exe | sort -u
    strings -el sample.exe              # UTF-16LE 宽字符
    xorsearch sample.exe http           # 按已知明文搜 XOR 密钥

### pefile / LIEF 骨架

    import sys, math, collections, pefile
    pe = pefile.PE(sys.argv[1], fast_load=True)
    pe.parse_data_directories()
    for s in pe.sections:
        data = s.get_data()
        cnt = collections.Counter(data)
        ent = -sum((c / len(data)) * math.log2(c / len(data)) for c in cnt.values())
        print(s.Name.rstrip(b"\x00"), hex(s.VirtualAddress), round(ent, 3))
    for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        print(e.dll.decode(errors="replace"), [i.name.decode(errors="replace") for i in e.imports if i.name])

### Detect It Easy

    diec -d sample.exe        # 壳、编译器、链接器、熵
    diec --json sample.exe    # 批量分桶时取结构化字段

### 批量 triage 清单

逐项打勾，任何一项没做都会在后面返工：

    [ ] 递归清点文件数，与题目给出的数量对齐
    [ ] 按 PE / ELF / 文档 / 脚本 分目录
    [ ] 逐样本导出节表、导入表、时间戳、Rich 值
    [ ] diec 批量跑一遍，记录壳与编译器
    [ ] 加壳样本先脱壳，脱壳后重跑前两步
    [ ] capa 批量出 json，合并成能力矩阵
    [ ] 能力矩阵按 网络/加密/反调试/注入 四列排序
    [ ] 对候选样本写规则，正负样本各跑一遍

### capa 结果合并

    import json, glob
    rows = []
    for p in glob.glob("out/*.json"):
        d = json.load(open(p, encoding="utf-8"))
        caps = sorted({r["meta"]["name"] for r in d.get("rules", {}).values()})
        rows.append((p.split("/")[-1], caps))
    for name, caps in sorted(rows, key=lambda r: -len(r[1])):
        print(name, len(caps), [c for c in caps if "encrypt" in c or "http" in c])

合并后先按能力条数排序，再按关键词过滤，基本能在几十个样本里一眼筛出"具备解密能力"或"有网络行为"的那一个。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 规则命中，但命中偏移落在 `.rdata` | 规则抓的是编译器常量或通用字符串 | 加节区/区间约束，或换用家族专属串，不要放宽条件 |
| 换一个样本规则就不中 | 串取得太具体，只覆盖单一样本 | 抽出多个样本的公共子串，用跳转 `[n-m]` 容忍变长差异 |
| 时间戳与线索差 8 小时 | `TimeDateStamp` 是 UTC，被按本地时区解读 | 统一转 UTC 再比对，且不单凭时间戳定族 |
| capa 对某样本输出为空 | 样本加壳或代码段被加密，静态无法解码 | 先脱壳/解密，再重跑；仍空则转动态观察 |
| `wide` 写了但匹配不到 | 目标串实际是 UTF-16LE，规则只写了 ASCII | 同时写 `ascii wide`，并用 `-s` 确认命中偏移形态 |
| 扫描目录后漏样本 | 未加 `-r`，或文件超过默认大小上限 | 加 `-r` 与 `--skip-larger-than`，并核对文件计数 |

## 进阶方向

- 自建规则集与回归语料：正样本、负样本分目录，规则改动后跑全量回归，把误报率和召回率当指标管理。
- 自写 capa 规则：capa-rules 的规则 DSL 支持按 API 组合、特征序列与命名空间定义能力，可把 CTF 里反复出现的自研加密例程固化成规则。
- 相似性聚类：`imphash`、Rich 头哈希、`ssdeep` 模糊哈希三路并用，先把样本聚成簇再人工看代表。
- 动态侧补强：capa 之外接沙箱行为日志，用 API 调用序列做能力标注，弥补加壳样本静态分析的盲区。
- YARA-X 等新一代引擎的语法差异与性能特性，迁移规则集前做兼容性回归。
- 把 triage 全流程脚本化：分桶、capa、规则扫描、结果合并成一张表，是样本量上千后唯一可行的路径。

## 参考来源

- YARA 官方文档：规则语法、修饰符、`pe`/`math` 模块与命令行工具说明
- capa 官方文档与 capa-rules 仓库：能力命名空间、ATT&CK/MBC 映射、规则编写约定
- FLOSS 项目文档：静态解码、栈字符串与模拟执行三类提取路径
- Detect It Easy 文档：壳与编译器识别、熵计算与 JSON 输出字段
- MITRE ATT&CK 与 MBC：行为分类框架与能力标签的语义来源
- 《Practical Malware Analysis》：静态特征、加壳与字符串解密的基础方法论
