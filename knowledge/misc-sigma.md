---
title: "CTF Misc - Sigma 检测规则与日志狩猎"
categories: ["misc"]
topics:
  - "Sigma 规则骨架：logsource / detection / condition 三件套"
  - "字段修饰符与值修饰符（contains / all / windash / base64offset）"
  - "pySigma 与 sigma-cli 转换到 Splunk、Elastic、KQL"
  - "误报调优、level/status 语义与 ATT&CK 标签对齐"
  - "CTF 日志匹配题：给规则找事件、给事件写规则"
signals:
  - "附件 .yml 顶层同时含 logsource、detection、condition 三个键"
  - "规则值出现 Image|endswith、CommandLine|contains|all 等竖线修饰符"
  - "日志为 JSON Lines，字段有 EventID、Channel、Image、CommandLine、Hashes"
  - "目录形如 rules/windows/process_creation/ 或 rules-emerging-threats/"
  - "命令行或题目描述出现 sigma convert -t splunk 或 sigmac --target"
  - "题目给出一段 SPL/KQL 查询要求还原成等价 Sigma 规则"
  - "要求输出唯一命中的事件编号、进程哈希或命令行片段作为 flag"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - Sigma 检测规则与日志狩猎

> **适用版本**：Sigma 规范 v2（SigmaHQ/sigma 主分支现行格式）、pySigma 0.11+、sigma-cli 0.7+；旧 sigmac（Python 2 时代）仅作兼容阅读，修饰符支持不全
> **最后更新**：2026-12-13
> **覆盖**：规则骨架、logsource 三元组、condition 语法、字段修饰符、Splunk/Elastic/KQL 转换、误报调优、CTF 匹配题打法
> **参考**：SigmaHQ/sigma、Sigma 规范仓库、pySigma、sigma-cli、Splunk Search Reference、Elastic Query DSL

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

### 形态判据：看到 X 说明 Y

- **看到 `.yml` 顶层同时有 `logsource`、`detection`、`condition`**：这是 Sigma，不是 YARA；YARA 只有 `strings` + `condition`，永远没有 `logsource`，两者别混。
- **看到 `detection:` 下面是若干命名块（`selection`、`filter_main`、`filter_optional_*`），末尾一个 `condition:` 字符串**：这是 Sigma 的"选择块 + 布尔表达式"模型，`filter_*` 是 SigmaHQ 约定的排除块命名。
- **看到字段值里带竖线修饰符 `|endswith`、`|contains`、`|all`、`|windash`、`|base64offset`、`|re`**：Sigma 独有语法，只有 sigmac / pySigma 生态这么写，Splunk 原生 SPL 与 KQL 都没有。
- **看到 `tags: [attack.t1059.001]`**：小写 `attack.` 前缀 + 技术编号，是 Sigma 与 ATT&CK 对齐的固定写法，可直接反查战术与技术名。
- **看到日志是 JSON Lines，键为 `EventID` + `Image` + `ParentImage` + `CommandLine`**：Sysmon EID 1（进程创建），字段名与 Sigma 的 `process_creation` 分类天然一致，规则几乎可原样套。
- **看到 `Channel: "Microsoft-Windows-Sysmon/Operational"`**：Sysmon 通道，EID 1/3/11/13/22 分别对应进程创建/网络连接/文件创建/注册表值设置/DNS 查询。
- **看到 Security 日志字段是 `NewProcessName` + `ProcessCommandLine` 而不是 `Image` + `CommandLine`**：这是 4688 原生字段名，跨源套 Sigma 必须先做字段映射，否则必然零命中。
- **看到目录 `rules/windows/process_creation/`、`rules-emerging-threats/`、`rules-threat-hunting/`**：SigmaHQ 官方仓库布局；`rules/` 是生产规则，`rules-threat-hunting/` 是高误报狩猎规则，判分时两者权重不同。
- **看到附件扩展名 `.evtx` 或文件头 `ElfFile`**：Windows 事件日志二进制，先转 JSON 再谈规则匹配，别直接 grep 二进制。

### 决策表：看到 X → 下一步

- 有规则没日志 → 先 `sigma list targets` 看可用后端，再决定"转换后执行"还是"手写匹配器"，不要盲目 `pip install`。
- 有日志没规则 → 先 `jq -r '.EventID' | sort | uniq -c` 定事件类型（1→process_creation、3→network_connection、11→file_event），再按分类去官方仓库取规则。
- 时间字段混用 `UtcTime` / `@timestamp` / `_time` → 全部转 epoch 秒再排序，否则带时间窗的题会整体错位。
- 规则命中 0 条 → 优先怀疑字段别名与大小写，而不是逻辑写错；用一条 `EventID: 1` 的恒真规则做基线验证。
- 规则命中全量 → 缺 `filter_*` 块或修饰符过宽（`contains` 该换 `endswith`，列表该加 `|all`）。
- 题目要求"写一条能唯一命中该事件的规则" → 反向工程：挑该事件独有字符串做 `contains|all`，再用 `filter` 排掉同族正常事件。
- 出现"在 N 分钟内出现 M 次"话术 → 用 Sigma Correlation 的 `event_count` + `timespan`，不要在 condition 里硬凑。

### 补测清单（按序执行，命中即止）

1. `head -c 400 rule.yml`：确认是 YAML 且含 `detection`，排除"其实是日志样例"的误判。
2. `yq '.logsource' rule.yml`：确认 `category`/`product`/`service` 三元组是否齐全。
3. `jq -r '[.EventID,.Channel]|@tsv' logs.jsonl | sort -u`：确认事件类型与通道分布。
4. `jq -r 'keys|join(",")' logs.jsonl | head -3`：确认字段名体系是 Sysmon 还是 Security 原生。
5. `sigma check rule.yml`：静态校验语法、logsource 合法性与修饰符拼写。
6. `python -c "import json,sys;[json.loads(l) for l in sys.stdin]" < logs.jsonl`：验证逐行可解析（防"伪 JSONL"整包数组）。

## 核心知识点

### 规则骨架与元数据键

- 必填三键：`title`、`logsource`、`detection`；缺 `detection` 的 YAML 只是"规则草稿"，无法转换。
- `id` 是 UUID，用于跨仓库去重与相关性规则引用；CTF 里常被用作"规则指纹"线索。
- `status` 取值 `stable` / `test` / `experimental` / `deprecated` / `unsupported`；`deprecated` 规则仍可能被题目引用，别看到就跳过。
- `level` 取值 `informational` / `low` / `medium` / `high` / `critical`，只影响展示与优先级，**不参与匹配**。
- `date` / `modified` 用 `YYYY/MM/DD` 斜杠格式（Sigma 规范），不是 ISO 的短横线；写错会导致部分校验器报错。
- `falsepositives` 是字符串列表，写的是"真实环境噪声来源"，反过来可当 CTF 判分的干扰项提示。
- `references` 是 URL 列表，`author`、`description`、`tags`、`related` 均为可选。
- `tags` 里除 `attack.t####`，还常用 `attack.g####`（组织）、`cve.2021-44228`、`detection.threat-hunting`。
- 文件放置遵循 `rules/<platform>/<category>/<name>.yml`，文件名全小写 kebab-case；CTF 题面常据此暗示分类。

```yaml
title: Suspicious PowerShell EncodedCommand
id: 6b1a2f64-4f0b-4c2e-9a41-1f3c0e5a7d21
status: test
level: high
tags: [attack.execution, attack.t1059.001]
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: ['\powershell.exe', '\pwsh.exe']
  selection_cli:
    CommandLine|contains|all: ['-enc', ' ']
  filter_legit:
    ParentImage|endswith: '\svchost.exe'
  condition: all of selection_* and not filter_legit
falsepositives:
  - 管理员批量脚本
```

### logsource 三元组与字段名差异

- `category` 表示抽象事件类型，`product` 表示平台，`service` 表示具体日志通道；三者不必同时出现，但 `category` 缺失时转换器只能按 `service` 猜模板。
- 常用 `category`：`process_creation`、`process_access`、`file_event`、`file_change`、`file_delete`、`file_rename`、`network_connection`、`dns_query`、`image_load`、`registry_event`、`pipe_created`、`ps_script`、`wmi_event`、`driver_load`、`create_remote_thread`。
- 常用 `product`：`windows`、`linux`、`macos`、`aws`、`azure`、`gcp`、`okta`、`m365`。
- 常用 `service`：`security`、`system`、`application`、`sysmon`、`powershell`、`powershell-classic`、`taskscheduler`、`dns-server`、`windefend`、`applocker`、`bits-client`。
- **坑点一**：`service: security` 的 4688 字段是 `NewProcessName`/`ProcessCommandLine`/`ParentProcessName`；`service: sysmon` 的 EID 1 字段是 `Image`/`CommandLine`/`ParentImage`。同一条规则换源必须过 `windows-logsources` pipeline。
- **坑点二**：`EventID` 在 Sysmon 与 Security 里都叫 `EventID`，但语义完全不同域，不能只看该字段判分类。
- **坑点三**：`CommandLine` 在 4688 里有长度上限（默认约 8 KB 且可被策略关闭审计），长命令行会被截断，`|endswith` 匹配尾部会失败。
- `logsource.definition` 是自由文本，真实环境里写明"需要开启 XX 审计策略"，CTF 里常直接给出采集前提。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| Security 4688 套 process_creation 规则 | 字段名是 `NewProcessName`，规则写 `Image` | 加 `windows-logsources` pipeline 或手动映射字段 |
| Sysmon EID 1 日志 | 存在 `Image` + `ParentImage` + `Hashes` | 直接按 `service: sysmon` 套用，无需 pipeline |
| 命令行里出现 base64 大块 | 参数 `-enc` 后跟长 base64 | 用 `\|base64offset\|contains` 或先解码再看 UTF-16LE |
| 持久化检测 | `EventID: 13`、`TargetObject` 含 `\CurrentVersion\Run` | 走 `registry_event` 分类，别用 `process_creation` |
| DNS 外带 | `EventID: 22`、`QueryName` 指向异常长域名 | 走 `dns_query` 分类 + `\|endswith` 域名后缀 |

### condition 语法与选择块

- 运算符只有 `and` / `or` / `not`，支持括号嵌套；优先级 `not` > `and` > `or`，复杂式一律显式加括号。
- 通配块名：`1 of selection_*`（任一匹配）、`all of selection_*`（全部匹配）、`1 of them`（等价 `1 of *` 全部块）。
- 数量限定也可用：`2 of selection_*` 表示至少两块命中。
- `condition` 必须是**单个字符串**，写成 YAML 列表会直接报类型错误。
- 通配符 `*` 只能出现在块名位置，不能出现在字段值里；字段值要走修饰符。
- 引用不存在的块名（如写了 `filter` 但块叫 `filter_main`）会报 unknown identifier，属于最高频的低级错误。
- 一个 `selection_*` 块内部多个字段是 `AND` 语义；同字段给列表是 `OR` 语义（除非加 `|all`）。
- `condition` 里可以出现 `not 1 of filter_*` 这类组合，用来一次性排除多个噪声块。

### 字段修饰符与值修饰符

- 字段修饰符：`contains`、`startswith`、`endswith`、`re`、`cidr`、`exists`、`fieldref`、`base64`、`base64offset`、`utf16`、`utf16le`、`utf16be`、`wide`、`windash`。
- 值修饰符：`all`（列表全部命中）、`any`（默认，任一命中）。
- 组合顺序固定：`CommandLine|contains|all`，字段名 → 字段修饰符 → 值修饰符，顺序写反会被解析成未知修饰符。
- `|windash` 把 `-` 扩展为 `-`、`/`、`–`、`—`、`―` 五种，专治 Windows 参数前缀混淆（`-enc` 与 `/enc`）。
- `|base64offset` 生成 3 种字节偏移对应的 base64 编码，因为 base64 对齐会随前缀长度漂移；只写 `|contains` 会漏。
- `|utf16le` / `|wide` 用于 PowerShell `-enc` 参数，其载荷是 UTF-16LE 再 base64，必须先声明编码。
- `|cidr` 用于 IP 字段（`DestinationIp|cidr: 10.0.0.0/8`），不能用 `startswith` 硬凑。
- `|exists: true` 判断字段存在，`|fieldref` 表示与另一字段比较（如 `User|fieldref: TargetUser`）。
- `|re` 是正则，功能最强但性能最差且后端方言不同，能用 `contains` 就别用。
- 大小写由后端决定：Splunk 默认不区分，Elastic 的 `keyword` 区分；同一规则跨后端结果可能不同，CTF 里要按题目给的后端语义判。

### 转换管线：pySigma 与 sigma-cli

- 现代链路：`sigma-cli`（命令）+ `pySigma`（库）+ backend 插件 + pipeline 插件。
- `sigma convert -t splunk -p splunk_windows rule.yml`：`-t` 选后端，`-p` 选 pipeline，多个 pipeline 用逗号。
- 常用后端：`splunk`、`elasticsearch`、`lucene`、`eql`、`opensearch`、`microsoft365defender`（KQL）、`sentinel`、`crowdstrike`、`qradar`、`netwitness`。
- 常用 pipeline：`splunk_windows`、`windows-logsources`、`sysmon`、`ecs_windows`、`azure_monitor`。
- `sigma list targets` / `sigma list pipelines` / `sigma plugin list` 用来确认当前环境装了哪些插件，避免"命令对但插件没装"。
- `sigma check rule.yml` 只做静态校验，不做转换；校验通过不等于转换正确。
- 旧 `sigmac --target splunk --config tools/config/splunk-windows.yml rule.yml` 是 Python 2 时代工具，`|base64offset`、`|windash` 支持不全，读老 writeup 时要留意。
- 库内嵌用法：`SigmaCollection.from_yaml(text)` → `ProcessingPipeline.from_yaml(...)` → `backend.convert(collection, pipeline)`。
- 转换后必须人工核对字段映射（尤其 `Image` → `NewProcessName`），自动转换不做语义纠错。

```bash
pip install sigma-cli pySigma-backend-splunk
sigma plugin list
sigma check rules/windows/process_creation/susp_powershell_enc.yml
sigma convert -t splunk -p splunk_windows \
  rules/windows/process_creation/susp_powershell_enc.yml
```

### 相关性规则与误报调优

- Sigma Correlation 用独立文件描述聚合：`correlation: {type: event_count, rules: [rule_id], group-by: [Hostname], timespan: 5m, condition: {gte: 10}}`。
- 类型：`event_count`（计数）、`value_count`（去重值数）、`temporal`（同窗口内出现）、`temporal_ordered`（按顺序出现）、`field_count`（字段种类数）。
- CTF 里"在 5 分钟内登录失败 10 次后成功"这类话术，标准解法是 `temporal_ordered` 串两条规则。
- 误报调优三板斧：收窄修饰符（`contains`→`endswith`/`startswith`）、加 `filter_*` 反向块、用 `level` 标定而不改匹配逻辑。
- `status: experimental` 的规则误报率天然高，判分时不能当硬证据；`test` 表示已人工验证过样本。
- 用 `falsepositives` 字段反推该规则在真实环境的噪声来源，CTF 干扰项往往就抄这里的描述。
- "唯一命中"类判分点必须用 `and not 1 of filter_*` 把同族正常事件排干净，否则会输出多条。

### 规则测试与回归

- 单块单测：把每个 `selection_*` 块单独抽出，喂一条应命中的样本与一条不应命中的样本，两条都通过才说明该块本身写对。
- 回归集构造：用"日志里的真命中行 + 同族干扰行"组成 5–10 条样本，改规则后必须全量重跑，不能抽查。
- 边界值：`|endswith` 要测"字段恰好等于后缀"与"后缀后还有尾随空格"两种，实现差异常出在边界上。
- 键名大小写：YAML 键 `Image` 与 `image` 在部分后端被视作不同字段，测试集必须覆盖。
- 空值处理：字段缺失时只有 `|exists: false` 才命中；`|contains: ''` 的行为各后端不一，不要依赖。
- 短路口径：`condition` 用 `or` 时首个命中即短路，调试时单独关掉反向块观察命中集合变化。
- 版本回归：规则从 `experimental` 提为 `test` 前，必须跑一遍全量日志确认命中集合未扩大。
- 判定标准：改动前后命中集合的差集应当只剩预期的那几行，多出一行即视为回归失败。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范层（Sigma 的 logsource 三元组、detection 块加 condition 的模型、字段与值修饰符语义）｜L2 转换实现层（pySigma 与 backend/pipeline 插件）｜L3 工具/环境层（sigma-cli 版本、后端装没装、EVTX 转换器与 jq）｜L4 题型层（给规则找事件 vs 给事件写规则、给 SPL 反推规则）；规范层稳，L3 的"插件没装、字段名不对"才是零命中的头号原因。
- **L1｜logsource 三元组与字段名语义**：仍然成立。`category`/`product`/`service` 的分工与"`service: security` 的 4688 用 `NewProcessName`、`service: sysmon` 的 EID 1 用 `Image`"这组映射没变，跨源套规则必须先过字段映射，否则逻辑再对也是零命中。
- **L1｜condition 语法与通配块名**：仍然成立。`1 of selection_*`、`all of them`、`not 1 of filter_*` 的语义与 `not` 高于 `and` 高于 `or` 的优先级固定，`condition` 必须是单个字符串；引用不存在的块名报 unknown identifier 这个高频错误到 2026 年依旧是第一排查项。
- **L2｜pySigma 与 sigma-cli 的转换链路**：仍然成立。现代链路是 sigma-cli 加 pySigma 加 backend 插件加 pipeline 插件，`sigma convert -t splunk -p splunk_windows rule.yml` 三段式参数没变，sigma-cli 0.7+ 仍是主入口；`sigma check` 只做静态校验、不做转换，校验通过不等于转换正确。
- **L2｜旧 sigmac 工具链**：已失效。sigmac 是 Python 2 时代的转换器，`|base64offset` 与 `|windash` 支持不全，SigmaHQ 的维护已完全转向 pySigma；读老 writeup 可以照抄规则文本，但命令行必须换成 `sigma convert`，别在比赛机器上找 `sigmac` 或 `tools/config/`。
- **L2｜`|windash` 与 `|base64offset` 的展开**：条件可用。两个修饰符语义稳定（`-` 与 `/` 等五种前缀互转、base64 三种偏移），但各家 backend 支持程度不一致，转换后要人工核对生成的查询里是否真的展开了五种 dash 与三种偏移；只写 `|contains` 时匹配率大约只有三分之一。
- **L3｜EVTX 到 JSONL 的入口**：条件可用。python-evtx 的 `evtx_dump.py` 与 `chainsaw dump` 是最稳的两个入口，`hayabusa csv-timeline` 适合大批量；只给 `.evtx` 时先转 JSONL 再谈规则匹配，直接 grep 二进制一无所获，转完先 `jq -r 'keys|join(",")'` 看一眼字段拍平方式。
- **L3｜4688 的 `CommandLine` 截断**：条件可用。Security 4688 的命令行有长度上限且可被审计策略关闭，长命令行被截断时 `|endswith` 会静默失败；判据是其他字段都命中但尾部对不上，此时改用 `EventID` 加 `ParentImage` 加时间窗的组合判据，别再调修饰符。
- **L4｜判分点从"命中几条"迁到"唯一命中是谁"**：仍然成立。2023 年后多问"唯一命中的那条事件的哈希或命令行是什么"，需要 `and not 1 of filter_*` 把同族正常事件排干净；给 SPL 或 KQL 反推 Sigma 的题型也在增加，考的是字段映射与修饰符选择而不是布尔逻辑。
- **验证**：先 `sigma check rule.yml` 过静态校验、`sigma list targets` 确认后端插件已装；再用一条恒真规则（只写 `EventID: 1`）跑全量，命中数必须等于 `jq -c 'select(.EventID==1)' logs.jsonl | wc -l` 的行数才算匹配器本身正确；最后把某个 selection 块里的一个值改成不存在的字符串，命中数必须降为 0。

## 攻击链与解题流程

### Step 1 · 判定附件形态（规则 / 日志 / 转换任务）

**目的**：30 秒内决定走"读规则"还是"读日志"路线，避免把 `.evtx` 当 YAML 解析、或把 JSON 数组当 JSONL 逐行读。
**命令**：`file -k *; ls -R | head -50; head -n 30 *.yml 2>/dev/null`
**失败分支**：若 `file` 报 `SQLite 3.x database` 或 `Microsoft Cabinet archive`，说明是 `.evtx`/复合文档 → 先 `evtx_dump.py Security.evtx > security.jsonl`（python-evtx）或 `chainsaw dump`，转完再回 Step 2。

### Step 2 · 归一化日志到统一事件流

**目的**：把 EVTX/JSON/CSV 全变成"一行一事件"的 JSONL，并统一时间字段，为匹配做准备。
**命令**：`jq -c '{ts:(.UtcTime // ."@timestamp" // ._time), ev:.EventID, img:.Image, cli:.CommandLine}' raw.jsonl > norm.jsonl`
**失败分支**：若 `jq` 报 `Cannot iterate over null`，说明整文件是一个 JSON 数组 → 改 `jq -c '.[]'`；若是 XML 导出，用 `xmllint --xpath` 先抽 `EventData` 节点。

### Step 3 · 静态校验并把规则转成可执行查询

**目的**：排除规则本身写错（块名、修饰符、logsource 非法），再拿到本机后端能跑的查询。
**命令**：`sigma check rule.yml && sigma convert -t splunk -p splunk_windows rule.yml`
**失败分支**：报 `No converter for ...` 说明后端插件没装 → 退回纯本地匹配：用 Step 4 的 Python 匹配器按 `detection` 块直接求值，放弃转换。

### Step 4 · 全量匹配取候选事件集合

**目的**：得到命中事件的最小集合，再人工收敛到 flag 所在字段。
**命令**：`python match.py rule.yml norm.jsonl | tee hits.txt`
**失败分支**：0 命中先做"字段体检"——`jq -r 'keys|join(",")' norm.jsonl | head -1` 看真实字段名；仍不中则把 `endswith` 降级为 `contains` 验证是否路径分隔符差异（`/` vs `\`）。

### Step 5 · 收敛唯一命中并提取 flag

**目的**：从候选里挑出题目要的那一条（唯一进程、唯一哈希、唯一命令行），取出 flag。
**命令**：`grep -iE 'flag\{|ctf\{' hits.txt; jq -r '.CommandLine' hits.txt | sort -u | head`
**失败分支**：若命中多条，加 `and not 1 of filter_*` 反向块，或用 `Hashes|contains` 把"同族但不同样本"的事件排掉；若 flag 不落任何字段，多半在事件的时间戳差值或 `ProcessId` 关联上，转去算序列而不是继续筛字段。

## 常见变体与绕过

- **字段名互换**：题目日志用原生 4688 字段（`NewProcessName`），规则却写 Sysmon 名；判据是同一条规则套两份日志，一份 0 命中一份 1 命中。
- **修饰符降级**：把 `Image|endswith` 改成 `Image|contains` 后命中数暴涨；判据是命中集合从个位数跳到全量。
- **通配块名泛化**：`1 of selection_*` 在新增一个 `selection_extra` 后语义变化；判据是改动前 `sigma check` 通过、改动后命中集扩大。
- **windash 绕过**：攻击者用 `/enc` 代替 `-enc`；判据是原始规则只匹配 `-enc` 而样本用 `/`，加 `|windash` 后命中。
- **UTF-16LE 内嵌**：`-enc` 后是 base64(UTF-16LE)，直接 base64 解码得到乱码；判据是解码结果出现 `\x00` 交错字节。
- **base64 偏移漂移**：同一段命令因前缀长度不同产生三种 base64 形态；判据是只加 `|contains` 时匹配率约 1/3，加 `|base64offset` 后 3/3。
- **时间窗聚合伪装单事件**：题目把"5 分钟内 10 次失败"拆成 10 条独立日志；判据是单条规则全不命中但 `event_count` 相关性命中。
- **日志截断**：`CommandLine` 超过 4688 的审计上限被截断，`|endswith` 恒失败；判据是命中其他字段但尾部匹配不上，长度恰好卡在阈值。
- **零宽 / 全角字符插入**：在参数里插 `\u200b` 或全角 `－`；判据是肉眼一致但字节长度多出 1–3，`|contains` 失配。
- **规则版本漂移**：题目引用 `status: deprecated` 的旧规则，字段名仍是旧写法；判据是官方仓库同名文件已改键名。

## 工具与脚本模板

- `sigma check rule.yml`：静态校验规则语法与 logsource 合法性，写规则后第一件事。
- `sigma convert -t splunk -p splunk_windows rule.yml`：转 SPL；`-f plain` 输出单行查询便于粘贴。
- `sigma list targets` / `sigma list pipelines`：确认后端与 pipeline 插件是否安装。
- `sigma plugin list`：查看已装 backend/pipeline，排 `No converter` 类错误时必用。
- `sigmac --target splunk --config tools/config/splunk-windows.yml`：旧工具链，仅用于读老题目/老 writeup 的复现。
- `yq '.detection.condition' rule.yml`：快速抽 `condition` 表达式做人工审阅。
- `jq -c 'select(.EventID==1)' sysmon.jsonl`：先按事件类型切片，再交给匹配器。
- `chainsaw hunt ./evtx -s sigma/ --mapping mappings/sigma-event-logs-all.yml`：直接拿 Sigma 规则扫 EVTX 目录，输出命中表。
- `evtx_dump.py -o jsonl Security.evtx > security.jsonl`：python-evtx 提供的 EVTX→JSONL，最稳的入口。
- `hayabusa csv-timeline -d ./evtx -r`：Rust 实现的 EVTX 扫描器，内置大量 Sigma 衍生规则，适合大批量日志。
- `grep -c 'EventID":1' logs.jsonl`：一眼判断日志规模，决定是逐条人工看还是脚本扫。
- `python -c "import yaml;print(yaml.safe_load(open('r.yml')))"`：无 yq 时的最小 YAML 打印替代。

```python
import json, re, sys, yaml          # pip install pyyaml

def hit(ev, block):
    for spec, want in block.items():
        name, *mods = spec.split("|")
        vals = [str(x) for x in (want if isinstance(want, list) else [want])]
        v = str(ev.get(name, ""))
        if "endswith" in mods:     ok = any(v.endswith(x) for x in vals)
        elif "startswith" in mods: ok = any(v.startswith(x) for x in vals)
        elif "contains" in mods:   ok = all(x in v for x in vals) if "all" in mods else any(x in v for x in vals)
        elif "re" in mods:         ok = any(re.search(x, v) for x in vals)
        else:                      ok = v in vals
        if not ok:
            return False
    return True

rule = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
for line in open(sys.argv[2], encoding="utf-8"):
    ev = json.loads(line)
    if hit(ev, rule["detection"]["selection_img"]):
        print(ev.get("UtcTime"), ev.get("Image"))
```

该脚本只实现单块 `AND` 与四个常用修饰符，`condition` 的 `or`/`not`/`of` 语义需自行补；够用来验证"为什么 0 命中"。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `sigma check` 报 unknown identifier | `condition` 引用的块名不存在（`filter` vs `filter_main`） | 先把 `detection` 下所有键名列出，逐字对照 |
| 转换成功但查询 0 命中 | 字段名体系不匹配（Sysmon vs Security） | 接 `windows-logsources` pipeline 或手写字段映射 |
| 命中数是全量 | 修饰符过宽或漏了 `filter_*` | 收窄到 `endswith`/`startswith`，补反向块 |
| base64 载荷匹配不到 | 只写 `\|contains`，未声明编码与偏移 | 用 `\|base64offset` + `\|utf16le`，或本地先解码再匹配 |
| 规则 YAML 解析失败 | `date` 用了 `2026-12-13` 而非 `2026/12/13`，或 `condition` 写成列表 | 统一斜杠日期，`condition` 保持单字符串 |
| 同一规则换后端结果不同 | 大小写敏感性与正则方言差异 | 用 `\|re` 时加 `(?i)` 显式声明，或统一用小写转换 |
| 命中事件的时间戳乱序 | `UtcTime` 与 `@timestamp` 混用未归一 | 全部转 epoch 秒后排序，再做序列分析 |
| 长命令行匹配失败 | 4688 审计长度上限截断 | 改用 `EventID` + `ParentImage` + 时间窗的组合判据 |

- 验证：用一条恒真规则（仅 `EventID: 1`）跑全量，命中数必须等于文件里 `EventID==1` 的行数，才算匹配器本身正确。
- 验证：对同一规则分别跑 `sigma convert` 产物和本地 Python 匹配器，两者命中集合完全一致，才算转换没引入字段错位。
- 验证：故意把某块的一个值改成不存在的字符串，命中数必须降为 0，才证明该块真的被 `condition` 引用。
- 验证：flag 所在字段在全量日志里必须唯一（`sort -u | wc -l == 1`），否则说明筛选条件不够，而不是题目有歧义。
- 验证：把 `filter_*` 块整段删掉，命中数应严格增加，否则说明该块从未生效。

## 进阶方向

- 用 pySigma 写自定义 backend，把 Sigma 直接编译成 Suricata/Zeek 判据，验证同一规则在流量侧与主机侧的语义漂移。
- 研究 `|base64offset` 的 3 偏移推导：对任意 3 字节前缀穷举，证明为何恰好是 3 种而非 4 种。
- 对比 `sigmac` 与 pySigma 对 `|all`、`|windash` 的实现差异，构造用例找出行为不同的边界值。
- 把 Sigma Correlation 的 `temporal_ordered` 手工展开成状态机，检验 `timespan` 边界（恰好等于窗口长度时是否命中）。
- 针对 4688 的审计截断长度做实验，测出本机策略下的真实上限，并评估 `|endswith` 判据的失效率。
- 用 ECS 字段规范反推 `ecs_windows` pipeline 的映射表，看哪些 Sigma 字段在 Elastic 侧是"有损"的。
- 构造"字段名相同但语义相反"的假日志（如 `Image` 存哈希），检验纯匹配器与转换器的鲁棒性差异。

## 参考来源

- SigmaHQ/sigma 官方规则仓库：https://github.com/SigmaHQ/sigma （访问于 2026-12-13）
- Sigma 规则规范仓库（字段与修饰符定义）：https://github.com/SigmaHQ/sigma-specification （访问于 2026-12-13）
- Sigma 文档 · 规则基础：https://sigmahq.io/docs/basics/rules.html （访问于 2026-12-13）
- pySigma 转换库：https://github.com/SigmaHQ/pySigma （访问于 2026-12-13）
- pySigma 文档：https://sigmahq-pysigma.readthedocs.io/en/latest/ （访问于 2026-12-13）
- sigma-cli 命令行工具：https://github.com/SigmaHQ/sigma-cli （访问于 2026-12-13）
- Splunk SPL 搜索命令参考：https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual （访问于 2026-12-13）
- Chainsaw（Sigma over EVTX 扫描器）：https://github.com/WithSecureLabs/chainsaw （访问于 2026-12-13）
- ATT&CK 技术编号查询：https://attack.mitre.org/ （访问于 2026-12-13）
