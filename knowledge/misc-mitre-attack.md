---
title: "CTF Misc - ATT&CK 战术映射与攻击链还原"
categories: ["misc"]
topics:
  - "14 个企业战术的次序与 TA 编号"
  - "技术与子技术编号规则 T####.### 的层级语义"
  - "与杀伤链（Kill Chain）七阶段的结构性差异"
  - "从日志事件反推技术、再归并成战术阶段"
  - "检测覆盖评估与 ATT&CK Navigator 图层"
signals:
  - "题目给出 T1059.001 一类编号，要求判定所属战术或阶段"
  - "日志含 4688 / 4624 / 7045 / Sysmon 1 等可映射事件的编号"
  - "要求输出 TA0002 形式战术编号或 attack.execution 形式标签"
  - "附件是 ATT&CK Navigator layer JSON，键为 techniques / techniqueID"
  - "事件序列呈 侦察→投递→执行→持久化→横向→外传 的先后关系"
  - "给出 STIX 2.1 bundle，object.type 为 attack-pattern"
  - "报告模板要求 阶段 / 战术 / 技术 三列对照表"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - ATT&CK 战术映射与攻击链还原

> **适用版本**：ATT&CK Enterprise v15–v18（v10 起用 Data Source/Data Component 取代旧 Data Sources 列表，v17 起 Detection Strategy 进一步细化）；Navigator 图层格式 4.5+
> **最后更新**：2026-12-13
> **覆盖**：14 战术次序、技术编号规则、日志到技术的映射、与杀伤链差异、检测覆盖评估、CTF 报告写法
> **参考**：MITRE ATT&CK、attack-stix-data、attack-navigator、mitreattack-python、Lockheed Martin Cyber Kill Chain、Atomic Red Team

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

- **看到形如 `T1059`、`T1059.001`、`TA0002`、`G0016` 的编号**：这是 ATT&CK 的对象 ID 体系——`T` 技术、`TA` 战术、`G` 组织、`S` 软件、`M` 缓解措施、`DS` 数据源，前缀不同含义完全不同。
- **看到 `T1059.001` 这类带点号的三段式**：`T1059` 是父技术（Command and Scripting Interpreter），`.001` 是 PowerShell 子技术；子技术**继承父技术的战术归属**，但可有自己的额外战术。
- **看到题目只给编号不给名字**：去 `attack.mitre.org/techniques/T1059/001/` 直接查；URL 路径就是 `技术ID/子技术ID`，这是最快的离线外查法。
- **看到日志里 `EventID: 4688` 且 `NewProcessName` 指向 `powershell.exe`**：可直接映射到 T1059.001（PowerShell）或更泛的 T1059（命令行解释器），区别在于是否有脚本语义证据。
- **看到 `EventID: 7045`（服务安装）或 `EventID: 4697`**：映射 T1543.003（Windows Service）；若服务名随机、`ImagePath` 指向 `%TEMP%`，则同时命中 T1543 与 T1036（伪装）。
- **看到 `EventID: 4624` 且 `LogonType: 3` 且源 IP 是内网另一台主机**：T1021.002（SMB/Windows Admin Shares）或 T1078（Valid Accounts），需结合是否有明文/哈希凭据证据区分。
- **看到 `ATT&CK Navigator layer` JSON 里 `techniques: [{techniqueID: "T1059.001"}]`**：这是覆盖评估或攻击路径标注文件，`score` 字段表达覆盖等级或攻击置信度。
- **看到 STIX 2.1 bundle 且 `objects[].type == "attack-pattern"`**：`external_references` 中 `source_name: mitre-attack` 对应的 `external_id` 才是技术编号，`name` 是技术名。
- **看到题目要求"还原攻击阶段"而非"给出利用链"**：考察的是战术归类与先后次序，不是漏洞利用细节，答案应落在 TA 编号层面。

### 决策表：看到 X → 下一步

- 只给编号 → 先定前缀（T/TA/G/S），再查是否子技术（有无点号），最后读 `kill_chain_phases` 归战术。
- 只给日志 → 先按事件来源分组（进程/网络/注册表/认证/服务），每组对应一个数据源，再映射技术。
- 给完整事件序列 → 先做"技术清单"，再按战术次序重排，最后检查是否有阶段跳跃需要补解释。
- 技术横跨多个战术（如 T1078 同时在 Initial Access / Persistence / Privilege Escalation / Defense Evasion）→ 以**事件上下文**定归属，不能只看技术名。
- 题目问"检测覆盖" → 用 Navigator 的 score 分层（0 无、1 概念、2 部分、3 完整），并说明依据的数据源。
- 题目要求"与杀伤链对照" → 先切成 7 阶段，再把 ATT&CK 战术贴到对应阶段，注意 Recon/Resource Development 在杀伤链里只对应第一阶段。
- 需要写报告 → 固定三列：`阶段 | 战术(TA) | 技术(T) + 证据事件`，每行必须能指回一条日志。

### 补测清单（按序执行，命中即止）

1. `grep -oE 'T[0-9]{4}(\.[0-9]{3})?' * | sort -u`：抽出题目里出现的全部技术编号。
2. `curl -s mitre 数据或本地 attack-stix-data`：确认编号在对应 ATT&CK 版本中仍存在（旧编号会被废弃或拆并）。
3. `jq -r '.[]|.EventID' events.json`：按事件类型聚类，确定数据源集合。
4. `jq -r '.[]|.Channel' events.json | sort -u`：确认是 Sysmon 流还是 Security 流，决定字段名。
5. `jq '.objects[]|select(.type=="attack-pattern")|.kill_chain_phases' bundle.json | head`：确认技术归属战术字段格式。

## 核心知识点

### 14 个企业战术与次序

- 战术（Tactic）回答"**为什么**"，是攻击者的战术目标；技术（Technique）回答"**怎么做**"。
- 企业矩阵共 14 个战术，编号从 TA0043 到 TA0040，但**编号不按攻击顺序排列**，必须记住语义次序而不是数值次序。
- 前两个是"攻击前"阶段：Reconnaissance（TA0043）、Resource Development（TA0042），v9 之前矩阵里没有它们。
- 中间是入侵链：Initial Access（TA0001）→ Execution（TA0002）→ Persistence（TA0003）→ Privilege Escalation（TA0004）→ Defense Evasion（TA0005）→ Credential Access（TA0006）→ Discovery（TA0007）→ Lateral Movement（TA0008）→ Collection（TA0009）。
- 最后三个是回传与破坏：Command and Control（TA0011）→ Exfiltration（TA0010）→ Impact（TA0040）；注意 TA0011 的数值大于 TA0010，是历史遗留而非笔误。
- 战术本身**不规定顺序**，真实攻击会回跳（打完横向再回 Persistence）；CTF 判"阶段"时以事件时间线为准。
- 一个技术可归属多个战术（T1078 Valid Accounts 横跨四个战术），答题时必须给出上下文理由。
- 移动端（Mobile）与工控（ICS）是独立矩阵，编号空间不同，别把 ICS 的 T0855 当企业技术。

| # | 战术 | ID | 主数据源 | CTF 常见判据 |
| --- | --- | --- | --- | --- |
| 1 | Reconnaissance | TA0043 | 网络流量、公开信息 | 扫描/枚举行为，无落地事件 |
| 2 | Resource Development | TA0042 | 基础设施、域名 | 恶意域名/证书注册，尚无可疑主机行为 |
| 3 | Initial Access | TA0001 | 认证日志、Web 日志 | 首次出现的外部入口事件 |
| 4 | Execution | TA0002 | 进程创建 | 命令行/脚本落地执行 |
| 5 | Persistence | TA0003 | 注册表、服务、计划任务 | 重启后仍生效的配置变更 |
| 6 | Privilege Escalation | TA0004 | 进程/令牌 | 低权进程衍生高权子进程 |
| 7 | Defense Evasion | TA0005 | 日志、文件、进程 | 日志清除、签名伪装、加壳 |
| 8 | Credential Access | TA0006 | LSASS 访问、SAM | 凭据读取/转储 |
| 9 | Discovery | TA0007 | 命令执行、网络 | 主机/账号/共享枚举 |
| 10 | Lateral Movement | TA0008 | 登录事件、远程服务 | 内网横向登录 |
| 11 | Collection | TA0009 | 文件访问、剪贴板 | 目标数据聚集 |
| 12 | Command and Control | TA0011 | 网络连接、DNS | 周期心跳、非常规端口 |
| 13 | Exfiltration | TA0010 | 流量、云 API | 大流量外发 |
| 14 | Impact | TA0040 | 文件、服务 | 加密/删除/停服 |

### 技术与子技术编号规则

- 编号格式 `T####`，子技术 `T####.###`；子技术编号**按注册顺序**分配，不代表时序（`.001` 不一定比 `.002` 更早被使用）。
- 父技术本身也可直接使用（表示"未细分"），答题时若证据只支持父级就写父级，硬套子技术反而扣分。
- 已被废弃的技术编号不会复用，`attack-stix-data` 里用 `revoked: true` / `x_mitre_deprecated: true` 标记。
- 常用高频技术必背：T1059（解释器）、T1053.005（计划任务）、T1547.001（Run 键）、T1543.003（Windows 服务）、T1003.001（LSASS）、T1021.001/002/004（RDP/SMB/SSH）、T1071.001（Web 协议 C2）、T1041（C2 外传）、T1486（加密影响）。
- 技术描述字段 `x_mitre_platforms` 限定平台（Windows/Linux/macOS/Containers/IaaS/SaaS/Network），跨平台映射前先核对。
- `x_mitre_detection` 字段是官方给的检测思路文本，写报告时可直接引用做"检测建议"。
- `x_mitre_data_sources`（v10 前）与 `x_mitre_detection_strategies`（新版本）并存，读旧数据集时字段名会不同。
- 子技术的 `kill_chain_phases` 可能与父技术不同（T1059.001 除 execution 外无额外战术，而 T1078 有四个）。

```python
import json            # 只依赖标准库：直接读 attack-stix-data 的 bundle
bundle = json.load(open("enterprise-attack.json", encoding="utf-8"))
techs = {}
for obj in bundle["objects"]:
    if obj.get("type") != "attack-pattern" or obj.get("revoked"):
        continue
    ext = {r["source_name"]: r["external_id"] for r in obj.get("external_references", [])}
    tid = ext.get("mitre-attack")
    if tid:
        phases = [p["phase_name"] for p in obj.get("kill_chain_phases", [])]
        techs[tid] = (obj["name"], phases)
print(techs["T1059.001"])          # ('PowerShell', ['execution'])
print(techs["T1078"])              # 多战术示例
```

### 数据源与检测映射

- v10 之后模型是"Data Source → Data Component → 检测"，例如 `Process` 数据源下的 `Process Creation` 组件对应 4688 / Sysmon EID 1。
- Windows 关键映射：4688→进程创建 DS0009、4624→登录 DS0028、7045→服务安装 DS0019、4104→PowerShell 脚本块 DS0012、4663→对象访问 DS0022。
- Sysmon 关键映射：EID 1 进程创建、EID 3 网络连接、EID 7 镜像加载、EID 8 远程线程、EID 11 文件创建、EID 13 注册表值设置、EID 22 DNS 查询。
- 同一技术常有多个可选数据源，覆盖面宽的（如进程创建）优先，噪声也最大。
- 检测映射的正确顺序：技术 → 数据组件 → 具体事件 ID → 字段判据，跳步会写出"技术上对但日志里不存在"的检测。
- `DS0009` 是 Process（含 Process Creation 组件），`DS0022` 是 File，`DS0017` 是 Command；写报告引用 DS 编号要连带组件名，单写 DS 编号信息量不足。
- 网络侧数据源（Network Traffic DS0029）能覆盖 C2/Exfiltration，但难以区分同一技术下的不同实现。

| 事件 | 数据源/组件 | 首选技术 | 备注 |
| --- | --- | --- | --- |
| Sysmon EID 1 | Process / Process Creation | T1059.* | 看 `CommandLine` 与 `ParentImage` |
| Security 4624 | Logon Session / Logon | T1078、T1021.* | 必看 `LogonType` |
| Security 7045 | Service / Service Creation | T1543.003 | 看 `ImagePath` 与 `ServiceName` |
| PowerShell 4104 | Script / Script Block | T1059.001、T1027 | 看脚本块内容 |
| Sysmon EID 22 | DNS / DNS Query | T1071.004、T1568 | 看 `QueryName` 熵值 |

### 与杀伤链的结构性差异

- 杀伤链（Cyber Kill Chain）是 7 阶段线性模型：Reconnaissance → Weaponization → Delivery → Exploitation → Installation → Command and Control → Actions on Objectives。
- ATT&CK 是**行为矩阵**，不是流程：战术是分类维度，技术可复用于任意阶段，没有"必须按序经过"的约束。
- 杀伤链描述"一次入侵的推进"，ATT&CK 描述"一个行为属于哪类能力"，粒度也不同（Exploitation 一个阶段在 ATT&CK 里对应 Initial Access + Execution + Privilege Escalation 三个战术）。
- 杀伤链的 Weaponization 在 ATT&CK 里没有直接对应战术，被拆到 Resource Development（TA0042）与部分 Defense Evasion。
- 杀伤链没有"内部横向"的独立阶段，横向移动被压在 Actions on Objectives 里；ATT&CK 把它单列为 TA0008，这是两者最大的结构差异。
- CTF 里若题目明确说"按杀伤链"，答案必须用 7 阶段名；说"按 ATT&CK"，答案必须用 TA 编号，混用直接判错。
- 报告里可以并列：`杀伤链阶段 / ATT&CK 战术 / 技术编号`，但不要用杀伤链阶段去反推技术编号。

### 从日志事件映射技术的流程

- 第一步永远是**归一化**：把不同 Channel 的事件抽成 `{time, host, event_id, key_fields}` 的统一结构。
- 第二步做**单事件映射**：一条事件可能给出多个候选技术，先列候选再收敛，不要一步定死。
- 第三步做**上下文校验**：`powershell.exe` 本身不是 T1059.001 的证据，`-enc` + 长 base64 + 父进程是 Office 才是。
- 第四步做**战术归并**：把技术按 `kill_chain_phases` 落到战术，同一战术下的多个技术合并成一段叙述。
- 第五步做**缺口检查**：若时间线从 Execution 直接跳到 Exfiltration，中间缺 C2，要么解释为"用了合法云服务（T1102）"，要么承认证据不足。
- 常见误判：把 `cmd.exe /c` 一律算 T1059.003，实际上若是父进程调度产生的短命令，也可能只是 T1059 的泛化表达。
- 映射优先级：精确子技术 > 父技术 > 泛化描述；宁可用父技术，也不要为凑子技术编造细节。

```json
{
  "name": "CTF 还原链路",
  "versions": {"attack": "16", "navigator": "4.9.1", "layer": "4.5"},
  "domain": "enterprise-attack",
  "techniques": [
    {"techniqueID": "T1595", "tactic": "reconnaissance", "score": 1},
    {"techniqueID": "T1190", "tactic": "initial-access", "score": 1},
    {"techniqueID": "T1059.001", "tactic": "execution", "score": 1},
    {"techniqueID": "T1547.001", "tactic": "persistence", "score": 1},
    {"techniqueID": "T1003.001", "tactic": "credential-access", "score": 1},
    {"techniqueID": "T1021.002", "tactic": "lateral-movement", "score": 1},
    {"techniqueID": "T1041", "tactic": "exfiltration", "score": 1}
  ],
  "gradient": {"colors": ["#ffffff", "#66b1ff"], "minValue": 0, "maxValue": 1},
  "selectSubtechniquesWithParent": false
}
```

### 检测覆盖评估与图层

- Navigator 图层的 `score` 是自定义标度：检测覆盖场景常用 0=无、1=有思路、2=部分可检、3=完整可检。
- 覆盖评估的分子分母要写清楚：分母是"该战术下所有技术"，分子是"有有效检测的技术"，否则数字无意义。
- `layer` 文件可被 Navigator 直接导入；`versions.attack` 必须与实际矩阵版本一致，否则技术会被静默忽略。
- 同一技术多平台时（T1059 在 Windows/Linux/macOS 都有子技术），评估要按平台拆分，合并计算会虚高。
- 覆盖 ≠ 有规则：规则存在但从不触发（字段错位、日志未采集）等于 0 覆盖，评估时必须做有效性验证。
- DeTT&CT 是社区常用的覆盖评估工具，把可见性（visibility）与检测能力分开打分。
- CTF 里的"覆盖评估"多半是给一张事件表与一张规则表，要求算交集并在图层里标注。

### 报告结构与判分点

- 表头固定四列：`时刻 | 战术(TAxxxx) | 技术(Txxxx) | 证据事件（字段=值）`；缺证据列的报告无法自证。
- 叙述按战术分小节，每节先写"攻击者在此阶段的目标"，再列技术与证据，末句给结论，不要倒过来。
- 每条技术必须带平台限定（Windows/Linux），T1059 这类多平台技术不写平台会被判为不精确。
- 阶段缺口要显式成段："未观察到 C2 阶段的直接证据，推测经 T1102 用合法云服务回连"，留空白等于丢分。
- 编号格式：`TA0002` 全大写、子技术小数点后补足三位（`T1059.001`，不是 `T1059.1`）。
- 时间统一 UTC 并标注时区，事件密集处给到毫秒；跨主机时间线先对齐时钟偏移再排序。
- 判分常落三处：战术序列是否单调合理、技术是否被证据支撑、阶段跳跃是否被解释；写完按这三点自查。
- 若要求交付图层，报告与 layer JSON 的技术集合必须逐项一致，只出现在一边的编号都是扣分点。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/数据模型层（14 个战术、T####.### 编号、STIX 与 layer 的字段语义是否还成立）｜L2 实现/库层（attack-stix-data 数据集、mitreattack-python、Navigator 的具体版本行为）｜L3 工具/环境层（Windows 事件 ID、Sysmon 部署、日志默认保留）｜L4 题型/出题层（CTF 还考不考"背编号"）；编号体系几乎不动，真正每年在变的是数据集字段与检测映射那一层。
- **L1｜企业 14 战术与 TA 编号**：仍然成立。TA0043 侦察到 TA0040 影响这 14 个战术在 v18（2025）里没有增减，且编号依旧不按攻击顺序排（TA0011 在数值上大于 TA0010）；答题写"阶段"时必须按语义次序，不能按编号大小排。
- **L1｜T####.### 子技术编号**：条件可用。编号格式稳定，但父技术拆并会让旧编号被 revoked 或 deprecated，2023 年后每次数据集大版本都有调整；给答案前用 attack-stix-data 查一次 revoked 与 x_mitre_deprecated，别把已废弃编号当标准答案。
- **L2｜x_mitre_data_sources 字段**：已失效（旧字段）。v10 起模型换成 Data Source 加 Data Component，v17/v18（2025）又引入了 Detection Strategy 与 Analytics 一类新对象，检测建议的写法从"引用一段文本"变成"引用策略对象"；读旧数据集和写旧报告都得按版本分支，字段名不能混用。
- **L2｜Navigator 图层 4.5 与 4.9 客户端**：条件可用。图层格式向后兼容，但 versions.attack 字段要与导入的数据集对齐，否则 techniqueID 会被标成未知技术；给 CTF 交付 layer JSON 时把 attack 版本号写死在文件里，比事后解释为什么一片灰更省事。
- **L2｜mitreattack-python**：条件可用。用它读 STIX bundle 比手写 json 过滤稳，但 3.x 起 API 有改名，老脚本里的类名在新版会直接抛 AttributeError；只依赖标准库的十行解析反而更耐版本，正文里那段只用 json 的示例仍是首选。
- **L3｜Windows 事件 ID 映射**：仍然成立。4688 进程创建、4624 登录、7045 服务安装、4104 脚本块这些 ID 从 Win7 到 Win11 24H2 没变，Sysmon EID 1/3/7/8/11/13/22 也稳定；变的是默认日志策略——4688 的命令行审计要显式开，Sysmon 要自己装，题目给"完整日志"时先确认这两项是否被打开。
- **L3｜杀伤链与 ATT&CK 并列**：仍然成立。7 阶段线性模型没变，题目说按杀伤链就写 7 个阶段名、说按 ATT&CK 就写 TA 编号，混用直接判错；这条是出题人最爱的陷阱，与版本无关。
- **L4｜题型重心**：仍然成立但迁移。早期题给一段编号让你判战术，2023 年后更多给 STIX bundle 或一份日志让做"技术清单 → 战术归并 → 缺口检查"，答案的分数落在归并理由而不是编号记忆上。
- **验证**：用 jq 在 enterprise-attack.json 里筛出 T1059.001 与 T1078，确认前者 kill_chain_phases 只有 execution、后者横跨四个战术，再把本地 layer JSON 的 versions.attack 与之对齐导入 Navigator，两边都不报 unknown technique 才说明本文映射口径与当前数据集一致。

## 攻击链与解题流程

### Step 1 · 归一化事件序列并按时间排序

**目的**：得到一条可信的时间线，所有后续映射都挂在这条线上。
**命令**：`jq -r '[.UtcTime // ."@timestamp", .EventID, .Channel] | @tsv' ev.json | sort -k1,1`
**失败分支**：若时间字段是本地时区字符串（`2026-12-13 19:00:00`）与 UTC 混排，先统一 `date -u -d` 转换；若根本没有时间字段，改用 `EventRecordID` 单调递增作为替代序。

### Step 2 · 建立单事件到技术的候选映射

**目的**：把每条事件至少映射到一个候选技术，形成"事件→候选技术"多对多表。
**命令**：`grep -iE 'powershell|rundll32|certutil|bitsadmin|schtasks|sc\.exe' ev.txt | cut -c1-160`
**失败分支**：若事件里只有进程名没有命令行（4688 未开命令行审计），退回父进程链判断——`ParentImage` 指向 Office/浏览器才可判 T1566/T1204 相关，否则只能给泛化 T1059。

### Step 3 · 用上下文收敛到唯一技术

**目的**：把候选收敛成一个可辩护的技术编号，避免"一事件多技术"的含混。
**命令**：`jq 'select(.EventID==1 and (.CommandLine|test("-enc|-nop|-w hidden")))' ev.json`
**失败分支**：若证据只支持父技术（无法区分 T1059.001 与 T1059.003），就保留父级 T1059；若上下文指向合法云服务回连，改判 T1102（Web Service）而不是 T1071。

### Step 4 · 按战术归并并检查阶段跳跃

**目的**：把技术清单重排成战术序列，找出缺环。
**命令**：`jq -r '.techniques[] | [.tactic, .techniqueID] | @tsv' layer.json | sort -u`
**失败分支**：若发现 Execution 之后直接 Impact（缺 Persistence/C2），两种解释：一是攻击确实极短（勒索软件一气呵成），二是中间事件未被采集——报告里必须二选一并给出依据，不能含糊带过。

### Step 5 · 产出交付物（报告表 / 图层 / flag）

**目的**：把还原结果变成可判分的结构化产物。
**命令**：`python -c "import json;json.load(open('layer.json'))" && column -t report.tsv`
**失败分支**：若题目要 flag 而非报告，flag 常藏在"最短路径上的技术编号拼接"或"某阶段事件的时间戳差值"，此时回到 Step 1 的时间线做差值计算，而不是继续堆技术列表。

## 常见变体与绕过

- **多战术技术**：T1078 同时属于四个战术，题目只给事件不给上下文；判据是同一技术在不同事件的 `kill_chain_phases` 里被归到不同战术。
- **父/子技术混答**：证据只支持 `T1059` 却答 `T1059.001`；判据是命令行里没有 `-enc`/脚本块等 PowerShell 特有痕迹。
- **旧版本编号**：v10 之前的数据集字段是 `x_mitre_data_sources`，v10 之后拆成组件；判据是 JSON 里该键是否存在。
- **废弃技术**：`revoked: true` 的编号仍在旧题里出现；判据是 bundle 中该对象带废弃标记，答案应给出被并入的新编号。
- **杀伤链混用**：题目要求 Kill Chain 却用 TA 编号作答；判据是题面出现 "Weaponization"/"Actions on Objectives" 这类杀伤链专有词。
- **阶段跳跃**：事件从 Execution 直跳 Exfiltration；判据是中间无 C2 但存在合法云域名（T1102 覆盖）。
- **ICS/移动矩阵混入**：出现 T0855（工控）却被当企业技术；判据是编号不在 enterprise-attack bundle 里。
- **时间戳伪造**：攻击者用 `timestomp`/改系统时间制造不合理的先后；判据是事件 `EventRecordID` 顺序与时间戳顺序矛盾。
- **Data Component 粒度错配**：用 `Process`（DS0009）整体去对 `Process Creation` 组件；判据是技术文档里组件的精确名称与你的引用不一致。
- **图层版本不匹配**：`versions.attack` 写成 `"14"` 而实际是 `"16"`；判据是 Navigator 导入后部分技术消失。

## 工具与脚本模板

- `attack-navigator`（https://mitre-attack.github.io/attack-navigator/）：离线/在线可视化矩阵，导入 layer JSON 标注攻击路径。
- `mitreattack-python`：官方 Python 包，`MitreAttackData` 可查技术、战术、组织与软件关系。
- `stix2`：解析/构造 STIX 2.1 对象，处理 `attack-pattern` 与 `relationship` 时必备。
- `attack-stix-data` 仓库：`enterprise-attack/enterprise-attack.json` 是完整矩阵，离线映射的基础数据。
- `atomic-red-team`：每条技术附可执行测试用例（atomic tests），验证检测是否真的会触发。
- `Security-Datasets`（OTRF）：真实攻击场景的日志数据集，用来练"日志→技术"映射。
- `CAR`（Cyber Analytics Repository）：MITRE 的检测分析库，可按技术反查可用分析。
- `DeTT&CT`：检测覆盖评估框架，输出可见性与检测能力两张表。
- `chainsaw` + Sigma 规则：把日志先跑一遍 Sigma，得到的 `attack.t####` 标签可直接当技术映射证据。
- `jq -r '.objects[]|select(.type=="attack-pattern")|.external_references[0].external_id'`：一行抽出全部技术编号清单。
- `column -t report.tsv`：把 `阶段/战术/技术/证据` 四列报告对齐，便于人工核对。

下面这条命令只依赖 `jq`，作用是从完整矩阵里生成"技术编号 → 战术"速查表，供离线映射与人工核对使用。

```bash
jq -r '.objects[]
       | select(.type=="attack-pattern")
       | [ (.external_references[]|select(.source_name=="mitre-attack")|.external_id),
           (.kill_chain_phases[]?.phase_name) ] | @tsv' \
  enterprise-attack.json | sort -u > tech2tactic.tsv
column -t tech2tactic.tsv | grep -E '^T1059|^T1003|^T1021'
```

依赖仅 `jq`；若矩阵是旧版本，`kill_chain_phases` 字段名一致但缺失项更多，需接受空战术行。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 技术编号查不到 | 用了 ICS/Mobile 矩阵编号，或该编号已 `revoked` | 换对应矩阵 bundle，或查废弃映射到新编号 |
| 战术归类前后矛盾 | 技术横跨多战术，未结合事件上下文 | 每条技术归属必须附一条证据事件 |
| 图层导入后缺技术 | `versions.attack` 与矩阵版本不一致 | 版本号改成与 bundle 相同的主版本 |
| 子技术答错层级 | 证据只支持父技术，硬套子技术 | 无独有字段证据时退回父技术 |
| 时间线错乱 | 本地时区与 UTC 混排、或攻击者改时间 | 用 `EventRecordID` 交叉校验单调性 |
| 杀伤链与 ATT&CK 混答 | 两套模型阶段名混用 | 按题面用词选模型，报告里分列不混 |
| 覆盖评估虚高 | 只数规则条数，不验证是否触发 | 用 Atomic Red Team 实测，未触发的算 0 |

- 验证：把技术编号贴回 `attack.mitre.org` 对应 URL，页面必须存在且名字与你写的一致，才算编号有效。
- 验证：报告中每个技术都必须能指回至少一条具体事件（含时间与字段值），否则该技术应删除。
- 验证：战术序列必须覆盖从 Initial Access 到 Impact 的连续路径，或显式标注"证据缺口在 X 阶段"。
- 验证：图层 JSON 用 `jq .` 解析通过且 `techniques[].techniqueID` 全部能在 bundle 中找到，才算交付物合法。
- 验证：若判定 T1059.001，日志里必须出现 PowerShell 特有痕迹（`-enc`、4104 脚本块、`powershell.exe` 且非系统计划任务），否则降级为 T1059。

## 进阶方向

- 用 Atomic Red Team 逐条跑技术，记录每条技术实际产生的 EventID 集合，反推官方 `x_mitre_data_sources` 是否与实测一致。
- 对比 v10 前后的矩阵结构，写脚本把旧的 Data Source 字符串映射到新的 Data Component，验证映射是否 1:1。
- 构造"同一事件两种技术解释"的对抗样本（如 `rundll32` 既可能是 T1218.011 也可能是 T1059.005），研究判定阈值。
- 研究 `kill_chain_phases` 在子技术上的继承规则，统计有多少子技术的战术集合与父技术不同。
- 用 DeTT&CT 对一套开源 Sigma 规则做覆盖评估，与手动评估结果对比，找出自动化误判的来源。
- 追踪 ATT&CK 版本迭代中被合并/拆分的技术（如 T1064 并入 T1059），建立旧题新解的对照表。
- 尝试把 CTF 事件序列自动翻译成 Navigator 图层，评估"自动映射"在多战术技术上的错误率。

## 参考来源

- MITRE ATT&CK 官方站点：https://attack.mitre.org/ （访问于 2026-12-13）
- Enterprise 战术列表：https://attack.mitre.org/tactics/enterprise/ （访问于 2026-12-13）
- ATT&CK 数据与工具总览：https://attack.mitre.org/resources/attack-data-and-tools/ （访问于 2026-12-13）
- attack-stix-data（STIX 2.1 矩阵数据）：https://github.com/mitre-attack/attack-stix-data （访问于 2026-12-13）
- ATT&CK Navigator：https://github.com/mitre-attack/attack-navigator （访问于 2026-12-13）
- mitreattack-python：https://github.com/mitre-attack/mitreattack-python （访问于 2026-12-13）
- Lockheed Martin Cyber Kill Chain：https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html （访问于 2026-12-13）
- Atomic Red Team：https://github.com/redcanaryco/atomic-red-team （访问于 2026-12-13）
- MITRE Cyber Analytics Repository：https://car.mitre.org/ （访问于 2026-12-13）
