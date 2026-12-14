---
title: "CTF Misc - YARA 规则与 capa 能力识别"
categories: ["misc"]
topics:
  - "YARA 规则骨架、编译与扫描参数"
  - "字符串修饰符与 atom 抽取的性能代价"
  - "pe/elf/math/hash 模块与条件表达式"
  - "capa 规则命名空间与 ATT&CK 映射"
  - "加壳/混淆下静态能力识别的失效与补救"
  - "CTF 中的样本分类与 flag 串定位"
signals:
  - "yara -s 输出形如 rule_name target.bin 后跟 0x1a2b:$a: 4D 5A 的命中偏移行"
  - "编译期报 warning: string \"$a\" may slow down scanning（字符串短于 4 字节或无可抽原子）"
  - "编译期报 error: syntax error, unexpected ... 常因 condition 缺失或修饰符互斥"
  - "file 输出 PE32+ executable (GUI) x86-64，节区名出现 UPX0/UPX1 或 .aspack"
  - "capa 输出顶部出现 ATT&CK / MBC 表格与 Capabilities 分组树"
  - "capa 对已知恶意样本只给出 2-3 条能力，且样本节区熵普遍高于 7.2"
  - "capa 报 not a valid PE / unsupported format 而输入是裸 shellcode"
  - "pe.imphash() 完全相同的两个样本文件名不同，疑似同家族变种"
load_when: "需要对未知样本做家族分类、批量搜 flag 串、写/调试 YARA 规则，或要用 capa 回答行为与 ATT&CK 映射题时加载本文"
---

# CTF Misc - YARA 规则与 capa 能力识别

> **适用版本**：YARA 4.2–4.5（`yara`/`yarac` CLI，YARA-X 1.x 的 `yr` 并行存在）；capa 7.x–9.x（7 起规则库与引擎分离，8+ 输出合并 ATT&CK/MBC）；capa-rules 主分支
> **最后更新**：2026-12-13
> **覆盖**：规则骨架与编译、修饰符与 atom、模块化条件、误报治理、capa 输出判读、加壳失效与组合分析
> **参考**：YARA 官方文档、VirusTotal/yara、YARA-X、mandiant/capa 与 capa-rules、MITRE ATT&CK、MBC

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

看到以下输出即可判定规则状态与样本形态：

- 看到 `yara -s rules.yar sample.bin` 输出 `rule_name sample.bin` 后跟 `0x1a2b:$a: 4D 5A 90 00`，说明命中且给出了精确文件偏移与命中的是哪个字符串，`-s` 是唯一能看到偏移的开关。
- 看到编译期 `warning: string "$a" may slow down scanning`，说明该字符串短于 4 字节或正则抽不出 4 字节原子，扫描会退化到逐字节比对。
- 看到 `error: syntax error, unexpected '}'`，说明 `strings:` 段里写了非法修饰符组合或 `condition:` 段漏写；YARA 的报错行号常指向下一个块的开头，不要只盯报错行。
- 看到 `file` 返回 `PE32+ executable (GUI) x86-64` 且节区名是 `UPX0`/`UPX1`，说明是 UPX 壳，静态字符串与 capa 能力都会大面积缺失。
- 看到节区熵普遍高于 7.2 且导入表只有 `LoadLibrary`/`GetProcAddress`，说明是压缩或加密载荷，需先脱壳再做特征分析。
- 看到 `capa` 输出顶部出现 `ATT&CK`/`MBC` 表格，随后是按命名空间缩进的 `Capabilities` 树，说明样本静态特征足够，可以进行行为归类。
- 看到 `capa` 对明显恶意样本只输出 2–3 条能力，说明样本被加壳或控制流混淆，特征传播被切断，结论不可采信。
- 看到 `capa` 报 `not a valid PE`、`unsupported format` 而输入以 `\x90`/`\x31\xc0` 开头，说明这是裸 shellcode，必须显式 `-f sc32`/`-f sc64` 并给 `-b` 基址。
- 看到 `pe.imphash()` 在两个样本上相同，说明导入表结构一致，很可能同家族或同一构建器产出，可作为聚类起点。
- 看到 `yara` 命中偏移落在 `0x0` 附近且字符串是 `MZ` 或 `This program cannot be run in DOS mode`，说明规则只是在匹配文件头，几乎没有判别力，属于典型误报源。

看到信号后的处置决策：

- 规则编译报错 → 先 `yara -w` 看全部警告，再逐条注释 `strings` 二分定位，别在报错行原地猜。
- 扫描大目录慢 → 加 `-p`（线程数）、`-f`（快速模式跳过慢规则），并把 `fullword`/`nocase` 只留给必要字符串。
- 样本疑似加壳 → 先 `upx -d`，失败则动态跑一遍 dump 内存，再对 dump 产物跑 capa。
- capa 输出为空 → 换 `-f elf` 或 `-f sc64` 重试；仍空则改用 FLOSS 抽混淆字符串 + `strings` 人工判读。
- 只需在样本里找 flag → 跳过规则编写，直接 `strings -a -el sample | grep -E 'flag\{|ctf\{'`，再对命中偏移上下文 `xxd`。
- 同一个样本多次 `yara` 结果不一致 → 检查是否用了 `-p` 以外的随机化参数，或规则里含 `time.now()`、`math.entropy` 这类受环境影响的条件。
- 想批量按家族分类 → 用 `imphash` 与 `pe.rich_signature` 做第一层聚类，再用 YARA 规则做第二层精判。

按序补测清单（命中即止）：

1. `file sample` + `xxd -l 64 sample` 确认 PE/ELF/shellcode 与架构。
2. `yara -s -w rules.yar sample` 看是否命中与命中偏移。
3. `capa -v sample` 看能力列表，`-j` 落 JSON 便于脚本过滤。
4. `strings -a -el sample | grep -E 'flag\{|ctf\{'` 直接捞 flag。
5. `pefile`/`objdump -x` 看节区熵与导入表，判定是否加壳。
6. `capa -f sc32 -b 0x400000 dumped.bin` 对脱壳后的内存块复跑。

## 核心知识点

### 规则骨架与编译模型

- 骨架固定四块：`rule 名称 [: 标签]` → `meta:`（元数据）→ `strings:`（字符串定义）→ `condition:`（布尔表达式），`meta`/`strings` 可省略，`condition` 不可省略。
- 标识符规则：名称只能由字母、数字、下划线组成且不能以数字开头；标签用于 `-t` 过滤；`private` 规则不输出但可被 `include` 复用。
- 编译分两步：`yara` 直接编译即扫；`yarac rules.yar rules.yarc` 预编译后 `yara -C rules.yarc target` 省掉重复解析（大规则集必备）。
- 原子（atom）是性能核心：编译器从每个字符串里抽 4 字节子串建哈希表，扫描时只在命中原子处做完整比对；抽不出原子就只能线性比对。
- 字符串短于 4 字节必然退化；正则里的 `.*`、`[a-z]+` 会把可用原子挤到没有，编译器的警告就是提示这件事。
- 规则匹配是"容器式"的：`condition` 里引用 `$a` 只要求该字符串存在，`#a` 是出现次数，`@a[i]` 是第 i 次出现的偏移，`!a[i]` 是长度。
- `include "other.yar"` 做规则复用；`import "pe"` 引入模块；`import` 必须写在所有 `rule` 之前。
- YARA-X 是 Rust 重写版，CLI 为 `yr scan`/`yr compile`/`yr fmt`，语法基本兼容但更严格（未使用字符串、可疑条件会被 lint 拦下），迁移时先跑 `yr fmt` 与 `yr scan` 对拍。

```bash
yara -s -w rules.yar sample.bin
yarac rules.yar rules.yarc && yara -C rules.yarc samples/
yara -r -p 8 -f -s rules.yar unpacked/
```

### 字符串修饰符与 atom 代价

- 文本字符串默认 `ascii`；`wide` 追加 UTF-16LE 变体（Windows 里的 `UNICODE_STRING` 与多数 GUI 文本都是这个编码），`wide` 不会自动补 UTF-16BE。
- `nocase` 只对 ASCII 字母生效，`wide` + `nocase` 组合下也只能匹配 ASCII 范围内的字母，非 ASCII 字符仍区分大小写。
- `fullword` 要求前后不是字母数字下划线，可显著压误报，但对 `\x00` 分隔的 wide 字符串语义会变，需实测。
- `xor` 生成单字节异或的全部 256 个变体（`xor(0x01-0xff)` 可限定范围），代价是规则体积与扫描时间成倍增长；`xor` 与 `nocase` 不能共存，编译期直接报错。
- `base64`/`base64wide` 用于匹配被 base64 编码后的字符串，要求原串长度至少 3 字节；长度不是 3 的倍数时需枚举对齐方式，编译器会自动展开多个变体。
- `private` 修饰的字符串不出现在输出里，但参与 `condition` 计算，适合隐藏判据细节、减小输出噪声。
- 十六进制串 `{ 4D 5A ?? ?? 90 }` 支持 `??`（任意字节）、`?A`（高半字节固定）、`[4-6]`（跳跃区间）、`( 01 | 02 )`（择一），是匹配结构体最有效的手段。
- 正则是最后手段：`/https?:\/\/[a-z0-9.\/]+/` 这类无锚点正则会拖慢全量扫描，能用十六进制串表达的绝不用正则。

```yara
rule ctf_demo : demo
{
    meta:
        author = "ctf"
        description = "MZ + 反调试 API + 长字符串"
    strings:
        $mz    = { 4D 5A }
        $api1  = "IsDebuggerPresent" ascii wide
        $api2  = "CheckRemoteDebuggerPresent" ascii nocase
        $flag  = /flag\{[0-9a-zA-Z_]{8,64}\}/ ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and 2 of ($api*) and $flag
}
```

### 条件表达式与模块

- 文件级原始读取：`uint8/uint16/uint32/uint64(offset)` 与 `int*` 版本，配合 `filesize` 做边界判断；`uint16(0) == 0x5A4D` 判 MZ，`uint32(0) == 0x464C457F` 判 ELF。
- 位置约束：`$a at 0`（精确偏移）、`$a in (0..1024)`（区间内），比裸字符串命中严格得多。
- 数量与集合：`#a > 3`、`any of them`、`all of them`、`2 of ($a*)`、`for any i in (1..#a) : ( @a[i] < 1024 )`。
- `pe` 模块常用：`pe.entry_point`、`pe.machine`、`pe.number_of_sections`、`pe.timestamp`、`pe.imphash()`、`pe.imports("kernel32.dll","CreateProcessW")`、`pe.exports("DllMain")`、`pe.sections[i].name`、`pe.overlay.offset`。
- `elf` 模块常用：`elf.type == elf.ET_EXEC`、`elf.machine == elf.EM_X86_64`、`elf.entry_point`、`elf.number_of_sections`，用于区分可执行与共享库。
- `math` 模块：`math.entropy(0, filesize) > 7.2` 判加壳/加密，`math.mean` 辅助判断填充；熵阈值需按样本分布校准，不要硬套。
- `hash` 模块：`hash.md5(0, filesize) == "..."`、`hash.sha256(0, 1024)`，用于给样本打指纹做白名单。
- `dotnet` 模块：`dotnet.version`、`dotnet.number_of_streams`，.NET 样本的判别与版本归类靠它；没有该模块的旧版本会直接编译失败。

```yara
import "pe"
import "math"

rule packed_like
{
    condition:
        pe.is_pe and math.entropy(0, filesize) > 7.2 and
        pe.number_of_sections <= 3 and
        pe.imports("kernel32.dll", "LoadLibraryA")
}
```

### 规则工程：误报、命名与可维护性

- 误报三大来源：只用文件头（`MZ`）、只用通用 API 名（`CreateFileW`）、只用短字节串（`{ 90 90 }`）。
- 有效判据组合：结构（节区数/入口点）+ 行为（API 组合）+ 数据（配置字符串/URL/互斥体名），三层至少两层同时成立。
- 命名规范：capa-rules 与多数仓库用 `verb + object` 式小写名（如 `create process on Windows`），YARA 侧相当于"行为动词 + 对象"，便于检索与复用。
- 每条规则配 `meta`：`author`、`date`、`description`、`reference`、`hash`，CTF 报告里可直接引用为证据。
- 规则要能自测：准备正样本与负样本各若干，`yara -s` 命中正样本且不命中负样本才算通过；CI 里可用 `--fail-on-warnings` 卡住退化规则。
- 大规模扫描前先用 `yr fmt` 或手工统一缩进，避免同一规则集在不同分支漂移。
- 性能预算：单规则字符串数控制在十几个以内，`any of them` 优于 `all of them`（后者要求全命中，容易因版本差异失效）。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 规则命中所有 PE | `uint16(0) == 0x5A4D` 单条件 | 叠加节区/导入/字符串组合 |
| 规则忽快忽慢 | 字符串短于 4 字节或含无原子正则 | 改写为十六进制串或加长锚点 |
| 同家族变种漏检 | 规则绑死了单一字符串 | 改为 `2 of ($family_*)` 的族特征集合 |
| .NET 样本规则编译失败 | 未 `import "dotnet"` 或版本过低 | 加 import 并升级 YARA |
| 扫描内存镜像超时 | 单文件过大 + 规则含 `.*` 正则 | 切块扫描（`dd bs=256M`）并去掉正则 |

### capa：从特征到能力，能力到 ATT&CK

- capa 是静态能力识别器：反汇编 → 提取特征（API 调用、字符串、常量、指令助记符、基本块结构、交叉引用）→ 与规则库匹配 → 输出"能力"列表。
- 规则库独立仓库 `capa-rules`，按命名空间组织：`anti-analysis/`、`collection/`、`communication/`、`data-manipulation/`、`executable/`、`host-interaction/`、`load-code/`、`malware-family/`、`lib/`、`nursery/`。
- 规则名即能力描述，例如 `host-interaction/process/create` 下的一条规则对应"创建进程"，输出时按命名空间缩进成树，越靠叶子越具体。
- 元数据映射：规则里带 `att&ck:` 与 `mbc:` 字段，输出顶部的 `ATT&CK`/`MBC` 表就是这些字段的去重汇总（如 `T1106 Native API`、`C0017`）。
- 常用参数：`-v` 显示每条能力匹配到的具体特征（写报告必用）、`-vv` 显示规则逻辑、`-j` 输出 JSON、`-f` 指定格式、`-r` 指定规则目录、`-t` 按 ATT&CK/MBC 标签过滤、`-n` 按命名空间过滤；短参数在大版本间改过名，写脚本前先 `capa -h` 核对。
- 格式选择：`auto` 依赖文件头识别，PE/ELF 都能认；`sc32`/`sc64` 用于裸 shellcode，必须配 `-b <加载基址>` 否则偏移全错。
- 结果判读顺序：先看能力条数（<5 条基本不可信）→ 看是否出现 `anti-analysis/*`（说明样本有反分析意图）→ 看 `communication/*` 与 `host-interaction/*` 推断 C2 与落地行为。
- capa 的盲区：只做静态、依赖可解析的导入表与线性反汇编；加壳、控制流平坦化、VM 保护、Go/静态链接大二进制都会显著削弱结果。
- 与 `pe.imphash`、`YARA` 的分工：imphash 做粗聚类，YARA 做精确定位（字符串/结构），capa 回答"它有哪些行为"，三者互补而非替代。

```bash
capa -v sample.exe
capa -j -r ./capa-rules sample.exe > capa.json
capa -f sc64 -b 0x400000 shellcode.bin
```

### 加壳、混淆与静态失效的补救

- UPX 是最常见的壳：节区名 `UPX0`/`UPX1`，入口点落在 `UPX1`，`upx -d` 多数能直接脱；改过头的 UPX 需手工 `pushad/popad` 还原。
- 熵判据：`math.entropy(0, filesize) > 7.2` 且节区熵一致偏高 → 压缩或加密；单节区高、其余正常 → 只有载荷加密。
- 导入表只有 `LoadLibraryA`/`GetProcAddress` → 动态解析 API，capa 会丢失大半行为特征，需要先 dump 出解析后的内存镜像。
- 反分析能力 `anti-analysis/*` 命中时，先看具体是反调试（`IsDebuggerPresent`）、反虚拟机（CPUID 检查）还是时序检测，再决定是 patch 还是换沙箱。
- 字符串混淆（栈上拼串、异或解密）会让 YARA 与 capa 同时失效，用 FLOSS 抽解密后的字符串，再把新字符串回灌成规则。
- 动态兜底：跑样本抓内存 dump，对 dump 产物重新 `capa`（此时导入表已解析、代码已解密），是 CTF 里最稳的组合拳。
- Go/Rust 静态链接二进制：函数多、库代码多，capa 结果被库规则淹没，需用 `--library-functions` 类选项或 `lib/` 规则过滤后再看。
- 对 shellcode：先确定架构与基址（`-b`），再 `capa -f sc32/sc64`；基址错会导致所有 `number` 特征偏移错位、能力全空。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规则/格式层（YARA 四段骨架与 atom 抽取模型、capa 的"特征→能力→ATT&CK"判定模型）｜L2 实现/库层（YARA 4.5.x、YARA-X 1.x、flare-capa 10 的 CLI 参数与 JSON 字段、`yara-python` 绑定）｜L3 工具/环境层（Python 版本下限、capa-rules 与引擎分离、UPX 与 FLOSS 的可用性）｜L4 题型/出题层（题面是"写一条规则"还是"给样本出家族/ATT&CK 结论"）。
- **L1｜YARA 规则骨架与 atom 抽取**：仍然成立。`meta`/`strings`/`condition` 的四段结构与"抽 4 字节原子、字符串短于 4 字节退化到线性比对"的编译模型，在 4.5.x 与 YARA-X 1.x 上一致；正文"短字符串必然变慢"的判据仍靠编译期 `may slow down scanning` 警告验证，不靠猜。
- **L2｜`xor` 与 `nocase` 互斥、`base64` 需 ≥3 字节**：仍然成立。这两条是编译器硬约束，4.5.x 未放宽，YARA-X 1.x 反而更严格（未使用字符串、可疑条件会被 lint 拦下）；正文"拆成两条规则分别覆盖大小写与异或"的处置，迁到 `yr` 上同样适用。
- **L2｜YARA-X（`yr`）与经典 `yara` 的命令不通用**：窗口收窄。`yr scan`/`yr compile`/`yr fmt` 与 `yara -s -C -r` 的短参数不对应，脚本里硬编码 `yara` 的回归会静默失败；迁移前先 `yr fmt` 并让 `yr scan` 与原规则集对拍同一批样本，命中集合一致再换，否则以 YARA-X 发布说明逐项改。
- **L2｜capa 主版本跨越（7→10）**：窗口收窄。PyPI 的 `flare-capa` 当前是 10.0.0 且要求 Python ≥3.10，8 以后 短参数（`-r`/`-t`/`-n`）的语义与 JSON 顶层键（`ATT&CK`/`mbc`）都调整过；正文"先 `capa -h`、再 `jq keys`"的两步在 10 上仍是唯一稳的做法，别照抄老 writeup 的参数。
- **L2｜capa-rules 与引擎分离**：仍然成立。规则库独立仓库、按 `anti-analysis/`、`host-interaction/` 等命名空间组织的方式自 7 起固定，8+ 把 `att&ck:`/`mbc:` 元数据汇总到输出顶部；正文"先看能力条数（<5 不可信）→ 看 `anti-analysis/*` → 看 `communication/*`"的判读顺序仍适用。
- **L3｜Python 版本驱动的可用性分叉**：条件可用。`yara-python` 当前 4.5.4，capa 10 要求 ≥3.10，URH 2.10 要求 ≥3.9；一个 3.8 的旧镜像上 `pip install flare-capa` 会落到老版本，`-f sc64` 行为与 JSON 结构都不一致，先 `python -V` 再定工具链版本。
- **L3｜UPX 4.x/5.x 与脱壳**：仍然成立。`upx -d` 对标准 UPX 4/5 压缩仍有效，判据还是 `UPX0`/`UPX1` 节区名与入口点位置；改头样本要手工找 OEP，正文 Step 4 的"脱壳前后各跑一次 capa 比能力条数"仍是最省事的验收方式。
- **L4｜题型重心**：条件可用。2023 年后"给定 pcap/日志 + 样本，问家族、ATT&CK 或 flag 藏在哪"的组合题多于"从零写规则"，正文的 capa 判读与 `strings -el` 捞 flag 比规则工程更常用；纯 YARA 语法题仍会出现，但通常附带"规则不得命中正常 PE"的负样本约束。
- **验证**：`yara --version` 与 `capa --version` 记版本，跑 `yara -w rules.yar sample.bin` 应无 `may slow down scanning` 警告，`capa -v sample` 的每条能力都要能在 `-v` 视图里找到对应特征；再拿一批正常 PE 做负样本，命中率接近 0 才算规则可用。

## 攻击链与解题流程

### Step 1

**目的**：确定样本类型（PE/ELF/shellcode/脚本）与是否加壳，决定后面走静态还是先脱壳。
**命令**：`file sample && xxd -l 32 sample && python3 -c "import pefile;pe=pefile.PE('sample');print([ (s.Name.rstrip(b'\0'), round(s.get_entropy(),2)) for s in pe.sections])"`
**失败分支**：`file` 报 `data` 且开头是 `\x90`/`\x31\xc0` 时按 shellcode 处理，先用 `ndisasm -b 32/64` 粗反汇编确认架构；`pefile` 打不开说明不是标准 PE（可能被截断或加壳后改头），改用 `objdump -D -b binary -m i386:x86-64`。

### Step 2

**目的**：跑 capa 拿到能力基线，判断样本属于哪类行为族（下载器/勒索/后门/信息窃取）。
**命令**：`capa -v sample > capa.txt`，再 `grep -E 'ATT&CK|anti-analysis|communication|host-interaction' capa.txt`。
**失败分支**：能力条数少于 5 时判定为特征不足，转 Step 1 的脱壳分支；若报格式错误，按 `-f pe|elf|sc32|sc64` 逐个试；仍失败则说明是脚本类样本（PowerShell/VBS），改用文本层规则。

### Step 3

**目的**：用 YARA 做精确检索——找 flag 串、找配置（C2/互斥体/密钥）、或验证家族归属。
**命令**：先现写最小规则（`$a = "flag{" ascii wide`）编译后 `yara -s -w flag.yar samples/`；命中后按偏移 `xxd -s <off-64> -l 256 sample` 看上下文。
**失败分支**：无命中时补 UTF-16 与 base64 变体（`wide`、`base64`）；仍无命中说明串被加密，转 Step 4 动态 dump；规则误报太多时给字符串加 `fullword` 与位置约束 `in (0..filesize)`。

### Step 4

**目的**：对加壳/混淆样本拿到解密后的代码与字符串，恢复 capa 与 YARA 的可用性。
**命令**：`upx -d -o unpacked.exe sample`；失败则运行样本后取内存 dump，用 `capa -f sc64 -b <基址> dump.bin` 与 `FLOSS unpacked.exe` 对照。
**失败分支**：反调试导致跑不起来时 patch `IsDebuggerPresent` 返回值或用 `ScyllaHide`；dump 出来的镜像导入表损坏则用 `Scylla`/`pe_unmapper` 修复后再送 capa。

### Step 5

**目的**：把能力与字符串整理成可交付的结论（家族、行为、ATT&CK 技术、flag）。
**命令**：`capa -j sample > capa.json` 后用 `jq` 提取 `ATT&CK` 与能力名；与 `imphash`、YARA 命中记录合并成一张证据表。
**失败分支**：capa JSON 结构随版本变动导致 `jq` 路径失效时，先 `jq 'keys'` 探测顶层字段再改查询；证据不足时补 `pe.timestamp`、编译工具链（`rich_signature`）与 pdb 路径做归因。

## 常见变体与绕过

- **UPX 改头**：改掉 `UPX0`/`UPX1` 节区名并重算校验和，`upx -d` 直接拒绝；判据是节区熵仍 >7.5 且入口点落在最后一个节区，需手工按 `pushad` 特征定位 OEP。
- **单字节异或字符串**：运行时逐字节解密后拼成 API 名，静态字符串全空；判据是 YARA 对明文零命中、而 `xor` 修饰符规则能命中，说明加密方式就是单字节异或。
- **栈上拼串**：把 `"cmd.exe"` 拆成多个 `mov byte ptr [esp+n]` 写入，无连续字符串；判据是反汇编出现密集单字节立即数写栈，需靠 FLOSS 或动态抓取。
- **API 哈希解析**：用 `ror13`/CRC32 哈希遍历导出表，导入表只有 `GetProcAddress`；判据是出现 32 位常量循环与 `fs:[0x30]` 访问，capa 的 API 特征会大量缺失。
- **控制流平坦化**：用状态机 dispatch 打散基本块，capa 的函数级特征传播断裂；判据是函数开头出现大块 `switch` 与不透明常量比较，能力条数骤降。
- **.NET 混淆**：字符串加密 + 控制流混淆，capa 的 .NET 支持有限；判据是 `dotnet.version` 可读但方法体反编译出大量 `switch`，改用 `dnSpy` 动态调试。
- **Go 静态链接**：函数数量巨大、库代码占多数，capa 输出被 `lib/` 规则淹没；判据是 `elf`/`pe` 中大量 `runtime.` 符号，需先滤掉库函数。
- **shellcode 无基址**：裸 shellcode 缺 PE 头，capa 按默认基址解析导致 `number` 特征全错位；判据是 `-f sc32` 输出为空但 `ndisasm` 能正常反汇编，给 `-b` 后恢复。
- **规则过拟合单一样本**：规则里写死了一个版本特有的字符串，变种立刻漏检；判据是同家族另一样本零命中，应改为族特征集合 + `2 of ($x*)`。
- **规则泛化过度**：只用 `MZ` 或 `This program cannot be run` 当判据，命中全盘 PE；判据是扫描系统目录命中率接近 100%，必须叠加结构或行为条件。
- **内存镜像跨块截断**：flag 串跨越两个扫描块边界导致漏检；判据是分块扫描无命中而整文件扫描命中，块间需重叠 4KB 以上。

## 工具与脚本模板

- `yara -s -w -r rules.yar dir/`：`-s` 输出命中偏移、`-w` 关警告、`-r` 递归目录；不加 `-s` 只能看到规则名。
- `yara -p 8 -f rules.yar target`：`-p` 多线程、`-f` 快速模式（跳过可能非常慢的规则，牺牲召回）。
- `yarac rules.yar rules.yarc` + `yara -C rules.yarc target`：预编译，规则集大时省下每轮解析开销。
- `yara -d key=value rules.yar target`：把外部变量注入 `condition`，用 `key` 引用，适合把哈希/路径参数化。
- `yara -t family_name rules.yar target`：按标签过滤，只跑某一类规则。
- `yara -g -m rules.yar target`：`-g` 打印标签、`-m` 打印 `meta`，出报告时直接取 `author`/`reference`。
- `capa -v sample`：默认视图 + 每条能力的匹配特征，是最常用的判读形态。
- `capa -j sample > out.json`：JSON 输出，脚本消费用；字段名跨大版本有变动，先 `jq keys` 探测。
- `capa -f sc32|sc64 -b <base> payload.bin`：裸 shellcode 分析，`-b` 必填。
- `capa -r ./capa-rules -t attack.execution sample`：指定规则目录并按 ATT&CK 战术过滤。
- `upx -d -o out.exe sample`：脱 UPX；`upx -l` 先确认壳版本。
- `FLOSS sample`：抽取静态/动态解密后的字符串，喂回 YARA 或人工判读。
- `pefile`/`objdump -x`：看节区、导入表、`imphash`、`rich_signature`，是 YARA 条件的素材来源。
- `jq '.["ATT&CK"] // .attack' capa.json`：从 capa JSON 里取 ATT&CK 映射，路径不确定时先探测。

```python
#!/usr/bin/env python3
# 依赖：pip install yara-python
import sys, pathlib, yara

needle = sys.argv[1] if len(sys.argv) > 1 else "flag{"
root = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else ".")
src = r'''
rule ctf_needle
{
    strings:
        $a = "%s" ascii
        $b = "%s" wide
        $c = "%s" ascii base64
    condition:
        any of them
}
''' % (needle, needle, needle)

rules = yara.compile(source=src)
for p in sorted(root.rglob("*")):
    if not p.is_file() or p.stat().st_size > 512 * 1024 * 1024:
        continue
    try:
        hits = rules.match(str(p), timeout=60)
    except yara.Error as exc:
        print("[!] %s: %s" % (p, exc)); continue
    for hit in hits:
        offs = [m.offset for s in hit.strings for m in s.instances]
        print("[+] %s %s offsets=%s" % (p, hit.rule, offs[:8]))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 规则编译通过但扫描零命中 | `condition` 引用了从未定义的 `$x`，或 `all of them` 被空集合满足反逻辑 | 用 `yara -s` 单样本调试，逐条注释字符串二分 |
| 扫描同一目录两次结果不同 | 规则含 `time.now()` 或随机化条件，或目标文件在扫描中被改写 | 去掉时间条件；扫描前对目录做快照或只读挂载 |
| 明明有字符串却不命中 | 字符串是 UTF-16LE，规则只写了 `ascii` | 加 `wide`，必要时同时保留 `ascii` 与 `wide` 两个变体 |
| 规则写 `nocase xor` 编译失败 | 修饰符互斥，YARA 直接报错 | 拆成两条规则分别覆盖大小写与异或 |
| YARA 扫描 GB 级镜像极慢 | 正则无原子 + 单文件过大 | 去掉正则改十六进制串，按 256MB 切块并让块间重叠 4KB |
| capa 对样本输出为空 | 样本加壳、或格式判断错误（shellcode 被当 PE） | 先脱壳/`-f sc32`，并确认 `-b` 基址正确 |
| capa JSON 解析脚本报 KeyError | 大版本间字段改名（如 `ATT&CK` 键位置） | 先用 `jq keys` 或 `print(obj.keys())` 探测再取值 |
| YARA 在 32 位构建下扫描大文件报错 | `filesize`/偏移受 4GB 寻址限制 | 换 64 位构建，或切块扫描 |

验证：规则在正样本上 `yara -s` 命中且偏移落在预期结构内，在至少 20 个正常 PE 上零命中，才算规则可用。
验证：`yara -w` 无 `may slow down scanning` 警告，且扫描 1GB 目录耗时在分钟级，才算性能达标。
验证：capa 输出的每条能力都能在 `-v` 视图里找到对应特征（API/字符串/常量），才算结论可引用。
验证：对加壳样本脱壳前后各跑一次 capa，能力条数显著上升且新增项与行为一致，才算脱壳成功。
验证：YARA 命中 flag 后按偏移 `xxd` 能看到完整字符串边界（前后为 `\x00` 或分隔符），才算不是跨结构巧合命中。

## 进阶方向

- atom 质量调优：对同一规则集用 `--atom-quality-table` 或 profile 输出对比，量化"加长锚点"前后的扫描耗时比。
- 规则自测框架：为每条规则建正/负样本对，跑批量回归，验证方式是故意改坏一个字符串后测试必须变红。
- YARA-X 迁移：把现有规则过 `yr fmt` 与 `yr scan`，统计 lint 拦截项，形成"可迁移/需重写"清单。
- capa 规则逆向：挑一条 `host-interaction/process/create` 规则，读它的特征组合，再手工在 IDA 中验证同一条逻辑，理解"能力"的粒度边界。
- 动态 + 静态融合：把 capa 结果与 API Monitor/Procmon 的实际调用序列对齐，量化静态漏报率。
- 家族聚类：用 `imphash`、`rich_signature`、`capa` 能力向量三者做聚类，验证方式是已知同家族样本必须落在同一簇。
- 内存驻留检测：把 YARA 规则改成可跨页边界匹配（块间重叠），验证方式是构造一个跨 4KB 边界的 flag 串并稳定命中。

## 参考来源

- YARA 官方文档：https://yara.readthedocs.io/en/stable/ （访问于 2026-12-13）
- YARA 规则编写指南：https://yara.readthedocs.io/en/stable/writingrules.html （访问于 2026-12-13）
- YARA pe 模块文档：https://yara.readthedocs.io/en/stable/modules/pe.html （访问于 2026-12-13）
- VirusTotal/yara 源码仓库：https://github.com/VirusTotal/yara （访问于 2026-12-13）
- YARA-X（Rust 重写版）：https://github.com/VirusTotal/yara-x （访问于 2026-12-13）
- mandiant/capa 源码与文档：https://github.com/mandiant/capa （访问于 2026-12-13）
- mandiant/capa-rules 规则库：https://github.com/mandiant/capa-rules （访问于 2026-12-13）
- capa 使用说明：https://github.com/mandiant/capa/blob/master/doc/usage.md （访问于 2026-12-13）
- MITRE ATT&CK 技术索引：https://attack.mitre.org/techniques/enterprise/ （访问于 2026-12-13）
