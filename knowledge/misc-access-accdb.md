---
title: "CTF Misc - Access .accdb 宏投递"
categories: ["misc"]
topics: ["AutoExec 宏", "MSysAccessStorage", "MSACCESS.EXE", "Trust Center 宏设置", "ACE 页结构"]
signals: ["头部为 00 01 00 00 且偏移 4 起是 Standard ACE DB", "MSysObjects 里出现 Type=-32766 的 AutoExec 对象", "MSysAccessStorage 表存在且含大二进制记录", "MSACCESS.EXE 派生出 cmd.exe 或 wscript.exe", "Access\\Security\\VBAWarnings 被置为 1", "信任位置指向 UNC 或用户可写目录", "同目录残留 .laccdb 锁文件", "olevba 报无宏但页数据里能搜到 AutoExec"]
load_when: "题目给出一份 .accdb/.mdb、Access 相关的进程时间线或宏告警日志，需要判断宏藏在哪里、AutoExec 为什么没触发、以及 2022 年后的 Internet 宏阻断如何影响这条投递链时加载本文。"
---

# CTF Misc - Access .accdb 宏投递

> **适用版本**：Access 2007–2021 与 Microsoft 365 Access（.accdb = ACE/Jet4 格式；ACE 提供程序 `Microsoft.ACE.OLEDB.12.0`/`16.0`）；Windows 10 1903–11 25H2
> **最后更新**：2026-12-14
> **覆盖**：.accdb 与 .mdb 的头/页差异、VBA 工程的存放位置与页级提取、AutoExec 三条触发链、宏安全闸门与 Internet 宏阻断、以及进程/锁文件/链接表三线取证。
> **参考**：Microsoft 官方 Office 宏阻断与 Access VBA 文档、jackcess 与 mdbtools 的开源实现、jetdb 与 pyOpenVBA 对 ACE 页与 MS-OVBA 的逆向记录。
> **边界**：与 `knowledge/reverse-vba-macro.md` 的分工是——它讲 VBA 宏的通用结构与 OOXML/OLE 容器里的提取，本文讲 accdb 把 VBA「打散进数据库页」后为什么常规宏提取工具会全空；与 `knowledge/misc-database-forensics.md` 的分工是——它讲数据库页结构与记录恢复，本文讲 AutoExec 的触发条件与宏安全闸门。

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

.accdb 的题面陷阱在于「所有 Office 宏工具都告诉你没有宏」。先按下面九条把「格式对不对」「宏在哪一层」「为什么没跑」分开。

- 头部：前 4 字节 `00 01 00 00`，偏移 `0x04` 起是 16 字节引擎签名——`Standard ACE DB` 为 .accdb（Jet4/ACE），`Standard Jet DB` 为 .mdb（Jet3）。这一条就能把两类文件分开，`file` 命令的输出反而不够细。
- 页结构：ACE 的页大小通常 4096 字节，Jet3 通常 2048；文件长度不是页大小整数倍时说明尾部被截断或追加了数据。
- 系统表：用 ACE 驱动或 jackcess 读 `MSysObjects`，看 `Type` 字段。`-32766` 是宏对象、`-32768` 是窗体、`-32764` 是报表、`-32761` 是模块；出现名为 `AutoExec` 的 `-32766` 行即命中自动执行宏。
- 二进制存储：`MSysAccessStorage` 表存在且含大块二进制记录，说明 VBA 工程与其它二进制对象都在这里，而不是独立的 `vbaProject.bin`。
- 字符串兜底：`strings -el` 能在文件里搜到 `AutoExec`、`RunApp`、`Shell`、`WScript.Shell`，但 `olevba` 报「没有宏」——这是 accdb 最典型的形态，原因是 VBA 被压缩后散落在页里。
- 进程：`MSACCESS.EXE` 出现在进程树中，且派生出 `cmd.exe`/`wscript.exe`/`powershell.exe`；Access 宏的 `RunApp` 动作与 VBA 的 `Shell` 都会留下这条边。
- 注册表：`HKCU\Software\Microsoft\Office\16.0\Access\Security\VBAWarnings` 值为 `1`（启用所有宏）；`16.0` 段随 Office 版本变化，`14.0`/`15.0` 对应 2010/2013。
- 信任位置：`HKCU\Software\Microsoft\Office\16.0\Access\Security\Trusted Locations\LocationN\Path` 指向 UNC 或用户可写目录，等于把闸门从「宏设置」挪到了「路径」。
- 锁文件：同目录存在与库同名的 `.laccdb`（.mdb 为 `.ldb`），说明这份库被打开过；锁文件残留往往是「宏确实跑过」的最直接物证。
- 事件：应用程序日志里 source 为 `Microsoft Office 16 Alerts` 的条目，配合 Access 的消息栏，能区分「没触发」与「触发了但被拦」。

## 核心知识点

### accdb 与 mdb 的页级差异

两种格式共用「文件头 + 页」的骨架，但引擎不同：mdb 是 Jet3（Access 97–2003），accdb 是 ACE/Jet4（2007 起）。头部的差异只有两处，但足以分流整条分析路径。

| 项 | .mdb（Jet3） | .accdb（ACE/Jet4） |
| --- | --- | --- |
| 头部前 4 字节 | `00 01 00 00` | `00 01 00 00` |
| 偏移 `0x04` 签名 | `Standard Jet DB` | `Standard ACE DB` |
| 典型页大小 | 2048 | 4096 |
| VBA 存储表 | `MSysAccessObjects` | `MSysAccessStorage` |
| 锁文件 | `.ldb` | `.laccdb` |
| 密码/加密 | Jet 加密 | ACE 加密（更强，工具支持更差） |

页级结构上，ACE 把记录放在数据页里，长值（LVAL）单独存放在 LVAL 页，通过页号链起来。这一设计直接导致 VBA 工程的存放方式：**没有一整块连续的工程流**，而是被切成若干 LVAL 页，跨页时靠链指针串起来。

由此产生的实操后果：

- 按「找 OLE 存储、读 `VBA/Project`」写的脚本在 accdb 上必然失败——accdb 根本不是 CFB 容器（虽然它的祖先 mdb 当年是 Jet 自有格式，也不是 CFB）。
- 按「找 zip 部件」写的脚本同样失败。
- 唯一稳定的路径是「解析页 → 找 `MSysAccessStorage` 的记录 → 拼 LVAL 链 → 按 MS-OVBA 解压」。

顺带一提：把 .accdb 当 OLE 文件用 `olefile` 打开会抛 `NotOleFileError`，这不是文件损坏，而是方向错了。

### VBA 工程的存放位置：没有 vbaProject.bin

这是本主题最核心的一条：**Access 不把 VBA 工程放在独立流里，而是拆散到数据库页**。多个开源实现的记录一致——先尝试 `MSysAccessStorage`（Jet4/ACE），失败再回退 `MSysAccessObjects`（Jet3/Access 97）；找到承载记录后，逐页跟随行链，把候选 blob 按 MS-OVBA 的压缩格式解压，最后挑出「像模块源码」的结果。

具体层次：

1. `MSysObjects` 登记对象（模块、宏、窗体等），给出名字与类型。
2. `MSysAccessStorage` 保存二进制负载，VBA 工程的压缩数据在这里被切成多个 LVAL 片段。
3. 每个片段是 MS-OVBA 压缩容器（首字节 `0x01` 起头的压缩头），解压后才是模块源码文本。
4. `dir` 流（压缩的工程目录）记录模块名与流名的映射；缺失 `dir` 时只能靠解压结果里的 `Attribute VB_Name` 反推。

所以「提取 VBA」这件事在 accdb 上是「数据恢复」而不是「格式解析」。这也解释了为什么 `olevba` 在这类文件上返回空：它的入口假设是 CFB/OOXML，而 accdb 两者都不是。

工程被剥离的情况也要认清：`.accde`（编译后的库）只保留 p-code，源码被删；此时页里仍有压缩数据，但解压出来不是可读源码。看到「有 blob 但解不出源码」，先确认是不是 `.accde`。

### 触发链：AutoExec 宏 / AutoExec() 函数 / 启动窗体

Access 的「打开即执行」有三条独立路径，优先级与触发条件各不相同：

| 路径 | 载体 | 触发时机 | 备注 |
| --- | --- | --- | --- |
| `AutoExec` 宏 | `MSysObjects` 里 `Type=-32766` 的宏对象 | 数据库打开时、启动窗体之前 | 按住 Shift 打开可跳过 |
| `AutoExec()` 函数 | 标准模块里的 `Public Function AutoExec()` | 无同名宏时由 Access 调用 | 与宏同名时宏优先，具体以实测为准 |
| 启动窗体 | 数据库选项里指定的启动窗体 + `Form_Open` | 启动选项生效后 | 需先过「启动选项」这一层 |

三条路径的共同前提是「宏/VBA 被允许执行」，也就是下一节的闸门。差异在于痕迹：`AutoExec` 宏的痕迹是 `MSysObjects` 里的一行 + `MSysAccessStorage` 里的宏定义；`AutoExec()` 函数的痕迹是模块流里的函数名；启动窗体的痕迹是 `MSysObjects` 里的窗体对象与数据库属性里的启动设置。

`RunApp` 与 `Shell` 的区别值得单独记：`RunApp` 是宏动作，直接给命令行；`Shell` 是 VBA 函数，可以带窗口样式参数。前者不需要 VBA 工程存在，后者必须有。题面里如果只有宏没有模块，那执行体一定是 `RunApp` 或其它宏动作（如 `OpenQuery` 触发链接表刷新）。

Shift 绕过是 Access 独有的特性：打开时按住 Shift，`AutoExec` 宏与启动选项都会被跳过。这既是防守方的应急手段，也是分析时的对照实验——同一个库按 Shift 打开与不按，行为差异能直接证明「触发点就是 AutoExec」。

### 宏安全闸门：VBAWarnings、信任位置与消息栏

Access 的闸门比 Word/Excel 少一层：它没有受保护视图那套只读沙箱，取而代之的是「消息栏 + 宏阻止」（以目标版本实测为准）。闸门由三部分组成：

- **宏设置**：`HKCU\Software\Microsoft\Office\<ver>\Access\Security\VBAWarnings`。`1` 启用所有宏、`2` 禁用并通知、`3` 仅允许数字签名宏、`4` 禁用且不通知。默认值随版本与策略变化，必须读注册表确认。
- **信任位置**：`...\Access\Security\Trusted Locations\LocationN`，含 `Path`、`AllowSubfolders`、`AllowNetworkLocations`。信任位置里的库不弹消息栏——这条常被用来把「宏设置」的闸门绕成「路径」的闸门。
- **Internet 宏阻断**：2022 年起 Office 对「来自 Internet 的文件」默认阻止宏，判定依赖 MOTW。这条策略是否覆盖 Access、以及租户是否配置了豁免，**以官方文档的覆盖范围与目标机策略为准**。

三个组合决定最终行为：

| VBAWarnings | 文件带 MOTW | 结果 |
| --- | --- | --- |
| `1` | 任意 | 宏执行（Internet 宏阻断仍可能优先拦截） |
| `2` | 否 | 弹消息栏，用户点「启用内容」后执行 |
| `2` | 是 | 消息栏 + 可能被 Internet 宏策略直接拦掉 |
| `3` | 任意 | 仅当 VBA 工程带有效数字签名时执行 |
| `4` | 任意 | 一律不执行，无提示 |

数字签名这一档要注意：签名是打在 VBA 工程上的（VBA 编辑器里的「数字签名」），不是打在 .accdb 文件上的。文件级签名（Authenticode）与工程签名是两回事，题面里经常混着考。

### 检测与取证：进程树、锁文件、链接表

三条对账线，分别对应「执行了」「打开过」「连出去了」：

- **进程树**：`MSACCESS.EXE` 的父进程通常是 `explorer.exe` 或 `OUTLOOK.EXE`；子进程是 `cmd.exe`/`wscript.exe`/`powershell.exe`。Sysmon EventID 1 与 4688（开启命令行审计时）都能抓到这条边。注意 Access 自己的退出码通常是 0，宏被拦时也是 0，**不能用退出码判断成败**。
- **文件痕迹**：`.laccdb` 锁文件的创建与删除时间，等于「库被打开」的区间；`%TEMP%` 下的临时文件、`MSysAccessStorage` 里的对象修改时间，等于「库被改过」。只读介质上无法创建锁文件时，Access 会以只读方式打开，此时没有 `.laccdb` 是正常的。
- **网络痕迹**：链接表（Linked Table）指向远程 ACE/SQL Server/ODBC 时，打开库或刷新链接会发起连接；数据源是 UNC 路径时表现为 SMB 出站（445）。这条路径不需要宏，是本主题里最隐蔽的一条。

补一条容易漏的：Access 的「数据库文档」里可能保存启动选项（显示窗体、应用程序标题、图标），这些设置存在系统表而不是注册表，恢复它们才能解释「为什么打开就跳到某个窗体」。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 判据与说明 | 年份 / 版本锚点 |
| --- | --- | --- | --- |
| 仍然成立 | accdb 把 VBA 打散进 LVAL 页 | 无 `vbaProject.bin`，需页级恢复 | 2007 起至 2021/365 未变 |
| 仍然成立 | `MSysAccessStorage`（ACE）/`MSysAccessObjects`（Jet3） | 两条回退路径 | Access 97–365 |
| 条件可用 | `AutoExec` 宏在打开时执行 | 取决于 `VBAWarnings`、信任位置、MOTW | 2007 起，2022 后被 Internet 宏策略压制 |
| 条件可用 | `RunApp` 拉起命令行 | 需宏被执行 | 2007 起 |
| 条件可用 | 链接表触发 SMB/ODBC 连接 | 需用户确认刷新或链接自动刷新 | 2010 后稳定 |
| 窗口收窄 | 「邮件附件双击即执行」 | 2022 年起 Internet 宏默认阻断 | 2022-04 起分批推送，2023–2026 持续 |
| 窗口收窄 | 无签名宏在受管设备上执行 | 组策略普遍收紧到 `3`/`4` | 2023 年后企业基线 |
| 已失效 | 「.accdb 里没有 vbaProject.bin 所以没宏」 | 页级存储是常态 | 该结论从一开始就错 |
| 仅历史题 | Jet3（.mdb）+ `MSysAccessObjects` | Access 2003 时代的库 | 2003 及更早 |

判断口径：2023 年之后的题，如果 .accdb 来自网络下载（带 MOTW），默认假设宏不会自动跑；解题要么找「信任位置/`VBAWarnings=1` 的配置证据」，要么走链接表与静态提取。以目标机的 Office 版本与策略为准，别把 2019 年的经验直接套到 365。

## 攻击链与解题流程

### Step 1：识别格式与引擎版本

**目的**：先分清 ACE 还是 Jet3，决定后面读哪张系统表。

**命令**：

```bash
xxd -l 32 sample.accdb
strings -a -n 12 sample.accdb | head -n 20
python -c "
d=open('sample.accdb','rb').read(24)
print(d[:4].hex(), d[4:20])
"
```

**失败分支**：偏移 `0x04` 是 `Standard Jet DB` → 按 .mdb 处理，后面读 `MSysAccessObjects`；既不是 ACE 也不是 Jet → 文件可能被加密或根本不是 Access 库，先做头部 carving；`strings` 里出现 `PK\x03\x04` → 是 OOXML 改扩展名，转 `knowledge/reverse-vba-macro.md` 的路径。

### Step 2：列对象，找 `AutoExec` 与二进制存储

**目的**：确认「有没有宏对象」「VBA 负载在哪张表」，把静态提取的目标锁定。

**命令**：

```bash
# 方案 A：jackcess（Java，支持 accdb）
java -cp jackcess.jar com.healthmarketscience.jackcess.util.ExportUtil sample.accdb
# 方案 B：Windows 上用 ACE 驱动
python -c "
import pyodbc
cn = pyodbc.connect(r'DRIVER={Microsoft Access Driver (*.mdb, *.accdb)};DBQ=sample.accdb;')
cur = cn.cursor()
for row in cur.execute('select Name, Type from MSysObjects order by Type'):
    print(row)
"
```

**失败分支**：`pyodbc` 报 `[IM002] 未发现数据源名称并且未指定默认驱动程序` → 机器没装 Access 驱动或位数不匹配（32 位 Python 配 64 位驱动是常见错配）；报 `0x80004005` 且提示 `Microsoft.ACE.OLEDB.12.0 provider is not registered` → 换 `16.0` 或装对应位数的 Access Database Engine；jackcess 抛 `UnsupportedOperationException` → 多半是加密库，jackcess 对加密支持有限。

### Step 3：页级提取 VBA 负载

**目的**：在「没有 vbaProject.bin」的前提下，把散落的 LVAL 片段拼回工程。

**命令**：

```bash
python - <<'PY'
data = open('sample.accdb','rb').read()
page = 4096                      # ACE 常见值，Jet3 试 2048
assert len(data) % page == 0 or True
for i in range(0, len(data), page):
    blk = data[i:i+page]
    for marker in (b'MSysAccessStorage', b'MSysObjects', b'AutoExec'):
        if marker in blk:
            print(f'page={i//page} off={i:#x} marker={marker!r}')
PY
```

**失败分支**：一个页都扫不到 `AutoExec` → 宏名可能被拆到 LVAL 页、或是 `AutoExec()` 函数而非宏对象，改扫 `VB_Name`/`Attribute`；扫到大量 `0x01` 起头的候选块但都解压失败 → 片段的链指针没跟上，需要按页号串链而不是按文件顺序切；解压出乱码 → 用了错误的页大小（Jet3/ACE 混用），换 2048 重试。

### Step 4：判定触发链与闸门

**目的**：说清「为什么没跑」或「什么条件下会跑」，这是本题最常见的失分点。

**命令**：

```powershell
reg query "HKCU\Software\Microsoft\Office\16.0\Access\Security" /v VBAWarnings
reg query "HKCU\Software\Microsoft\Office\16.0\Access\Security\Trusted Locations" /s
Get-Item sample.accdb -Stream Zone.Identifier -ErrorAction SilentlyContinue |
  Select-Object -ExpandProperty Stream
```

**失败分支**：`VBAWarnings` 不存在 → 走默认值（随版本），不能当成「未配置即不安全」；`Trusted Locations` 递归查询返回 `拒绝访问` → 用当前用户上下文重试；`Zone.Identifier` 流不存在 → 文件没有 MOTW，Internet 宏阻断不适用，此时闸门只剩宏设置与信任位置。

### Step 5：动态验证与结论

**目的**：把静态判断落到行为证据，确认 AutoExec 到底有没有执行。

**命令**：

```powershell
Start-Process -FilePath "C:\Program Files\Microsoft Office\root\Office16\MSACCESS.EXE" -ArgumentList '"sample.accdb"' -Wait
Get-WinEvent -LogName Application -MaxEvents 100 |
  Where-Object { $_.ProviderName -match 'Office' } |
  Select-Object TimeCreated, ProviderName, Id, Message
Get-ChildItem . -Filter *.laccdb -Force | Select-Object Name, CreationTime, LastWriteTime
```

**失败分支**：`Start-Process` 报「系统找不到指定的文件」→ 路径不对或没装 Access（Runtime 版路径不同）；有 `MSACCESS.EXE` 但无子进程、Application 日志出现 Office 告警 → 宏被拦，回 Step 4 补闸门证据；进程退出但 `.laccdb` 未生成 → 只读介质或库以只读打开，属正常，不要据此判定「没打开」。

## 常见变体与绕过

### 变体 1：`AutoExec` 宏 + `RunApp`

宏对象直接调用 `RunApp` 执行命令行，不需要 VBA 工程。机制差异是执行体在宏动作里；检测差异是 `MSysAccessStorage` 里有宏定义但没有 `VBA/dir` 式的工程结构。

### 变体 2：`AutoExec()` 函数

标准模块里的 `Public Function AutoExec()`。机制差异是走 VBA 路径；检测差异是 `MSysObjects` 里没有 `-32766` 的宏对象，只有模块，容易被误判为「无自动执行」。

### 变体 3：启动窗体 + `Form_Open`

启动选项指定窗体，`Form_Open` 里写逻辑。机制差异是触发晚于 AutoExec；检测差异是 `Form_Open` 的痕迹在窗体对象里，且需要先过启动选项。

### 变体 4：链接表指向远程数据源

打开库时刷新链接，发起 ODBC/SMB 连接。机制差异是零宏执行；检测差异是 445/1433 出站 + 数据源字符串，进程树里只有 `MSACCESS.EXE`。

### 变体 5：`.accde` 编译库

源码被剥离，只剩 p-code。机制差异是「有 blob 但解不出源码」；检测差异是模块流缺失、页里仍有压缩数据，需 p-code 视角分析。

### 变体 6：信任位置滥用

把库放进 `Trusted Locations` 覆盖的路径（含 `AllowSubfolders`）。机制差异是闸门从宏设置挪到路径；检测差异是注册表里出现非默认路径，且该路径可被普通用户写。

### 变体 7：VBA 工程数字签名

给工程打签名，`VBAWarnings=3` 时仍可执行。机制差异是信任来自签名而非设置；检测差异是工程里有签名 blob，签名主体与文件来源不一致是强信号。

### 变体 8：32/64 位驱动错配

用 32 位进程连 64 位 ACE 驱动（或反之）。机制差异是环境问题而非样本问题；检测差异是 `0x80004005` 与「provider is not registered」，换位数即恢复。

### 变体 9：伪造扩展名

`.accdb` 改成 `.xlsm`/`.docm` 骗按扩展名分流的扫描器。机制差异是外壳不变、关联变了；检测差异是头部仍是 ACE，双击后由 Access 打开而不是 Excel。

### 变体 10：加密 accdb

ACE 加密后连系统表都读不到。机制差异是页内容被加密；检测差异是头部仍可识别但 `MSysObjects` 读取失败，需要口令或走内存取证。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `xxd` / `file` | 看头与引擎签名 | `file` 对 accdb/mdb 区分不细 |
| `strings -el` | 抓 UTF-16LE 的宏名与关键字 | 页级存储下的第一道兜底 |
| `jackcess`（Java） | 读 accdb 表与系统表 | 支持 2007+，加密库受限 |
| `mdbtools` | 读 mdb/Jet3 | **不支持 accdb**，别用错 |
| `pyodbc` + ACE | 用 SQL 读 `MSysObjects` | 位数必须与驱动一致 |
| `AccessReader`（pyOpenVBA） | 页扫描 + `MSysObjects` 行解码 | 面向 VBA 提取 |
| `vbaXray` | 纯 VBA 实现的源码导出 | 适合在无 Python 环境用 |
| `access-dissect` | 抽 schema + VBA + 窗体 | 输出结构化目录，便于比对 |
| `jetdb` | 读 `MSysAccessStorage` 再解 VBA | 有 `read_vba_project` 之类入口 |
| `oletools` | 对照用：确认它不是 CFB/OOXML | 在 accdb 上会报「没有宏」 |
| Process Monitor | 抓 `MSACCESS.EXE` 的文件/注册表/网络 | 过滤 `Process Name is MSACCESS.EXE` |
| Sysmon / 4688 | 进程树与命令行 | 4688 需开命令行审计 |
| YARA | 按 ACE 头 + `AutoExec` 特征打标 | 注意 UTF-16 匹配要加 `wide` |

只读分诊脚本（Python，只输出证据，不执行任何宏）：

```python
# accdb-triage.py - 只读盘点 .accdb 结构线索
import hashlib
import sys

ACE = b"Standard ACE DB"
JET = b"Standard Jet DB"
MARKERS = [b"MSysAccessStorage", b"MSysAccessObjects", b"MSysObjects", b"AutoExec", b"VB_Name"]


def main(path: str) -> int:
    data = open(path, "rb").read()
    sig = data[4:20]
    print(f"size={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
    print(f"head={data[:4].hex()} sig={sig!r}")
    if sig.startswith(ACE):
        page, engine = 4096, "ACE/Jet4"
    elif sig.startswith(JET):
        page, engine = 2048, "Jet3"
    else:
        print("engine=unknown (encrypted or not an Access database)")
        return 1
    print(f"engine={engine} page={page} remainder={len(data) % page}")

    for name in MARKERS:
        wide = name.decode().encode("utf-16-le")
        hits = [i for i in range(len(data)) if data.startswith(name, i)]
        wide_hits = [i for i in range(len(data)) if data.startswith(wide, i)]
        pages = sorted({h // page for h in hits + wide_hits})
        print(f"marker={name.decode():18s} ascii={len(hits):4d} wide={len(wide_hits):4d} pages={pages[:12]}")

    # 统计 0x01 起头的候选压缩块（MS-OVBA 压缩容器），仅报数量与首页
    cand = [i for i in range(0, len(data) - 8) if data[i] == 0x01 and data[i + 1] in (0x00, 0x01)]
    print(f"ovba_candidates={len(cand)} first_pages={sorted({c // page for c in cand})[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "sample.accdb"))
```

脚本只做四件事：验签名定引擎、算哈希、按 ASCII/UTF-16 两种编码扫标记、统计候选压缩块。它不连接数据库、不调用 Access、不解析任何宏逻辑。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `olevba` 报「没有 VBA 宏」，就判定无宏 | accdb 把 VBA 拆进 LVAL 页，不是 CFB/OOXML 部件 | `xxd -l 32` 看是否 ACE 头；用页扫描找 `AutoExec`/`VB_Name` |
| `mdbtools` 打不开 accdb | mdbtools 只支持 Jet3（.mdb） | 换 jackcess 或 ACE 驱动；`strings` 确认是 `Standard ACE DB` |
| `pyodbc` 连不上，报 `0x80004005` | ACE 提供程序未注册或位数不匹配 | 换 `Microsoft.ACE.OLEDB.16.0`；核对 Python 位数与驱动位数 |
| 宏没执行，就断言「样本无效」 | Internet 宏阻断或 `VBAWarnings=3/4` | 查 `Zone.Identifier` 流；查 `VBAWarnings`；看 Office 告警日志 |
| 按住 Shift 打开后一切正常，误以为宏不存在 | Shift 跳过 AutoExec 与启动选项 | 不按 Shift 复现；对比两次的 `MSysObjects` 访问与子进程 |
| 只看退出码 0 就认为「没执行成功」 | Access 在宏被拦时退出码同样是 0 | 看子进程、`.laccdb`、Application 日志三线 |
| `.laccdb` 不存在就认为库没被打开 | 只读介质上无法创建锁文件 | 检查文件属性与打开方式；看 `MSysAccessStorage` 的修改时间 |
| 用文件级签名代替工程签名 | 两者是不同机制，`VBAWarnings=3` 只认工程签名 | 在 VBA 编辑器里看「数字签名」；对比签名 blob 位置 |

## 进阶方向

1. 写一个最小 LVAL 链拼接器：按页号把 `MSysAccessStorage` 的片段串起来，再对每个片段跑 MS-OVBA 解压，统计成功率。
2. 对同一份库的 `.accdb` 与 `.accde` 做差分，确认 p-code 与源码在页里的分布差异，形成「有没有源码」的判定方法。
3. 复现链接表的三种数据源（UNC 文件、ODBC、SQL Server），对比 445/1433 出站与 `MSACCESS.EXE` 的时序差异。
4. 研究「启动选项」这类数据库级设置存在哪里，写一个只读导出器，解释「打开就跳到窗体」的现象。
5. 在受管设备上对比 `VBAWarnings=2/3/4` 三档下同一份样本的行为，记录消息栏、事件、子进程三种痕迹的差别。
6. 把 accdb 的页扫描思路移植到 `.mdb`，验证 `MSysAccessObjects` 回退路径在 Jet3 上的实际表现。

## 参考来源

- [Macros from the internet are blocked by default in Office](https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked)（访问于 2026-12-14）
- [Access VBA 参考（对象模型与语言）](https://learn.microsoft.com/en-us/office/vba/api/overview/access)（访问于 2026-12-14）
- [jackcess（Java 的 Access 读写库）](https://github.com/jahlborn/jackcess)（访问于 2026-12-14）
- [mdbtools（Jet3/.mdb 工具集）](https://github.com/mdbtools/mdbtools)（访问于 2026-12-14）
- [jetdb 的 VBA 读取实现（MSysAccessStorage 回退）](https://docs.rs/jetdb/latest/src/jetdb/vba.rs.html)（访问于 2026-12-14）
- [vbaXray（页扫描导出 VBA 源码）](https://github.com/KallunWillock/vbaXray)（访问于 2026-12-14）
- [FORMAT-JET：Jet/ACE 布局的公开记录](https://github.com/RealRauch/datacraft/blob/main/docs/FORMAT-JET.md)（访问于 2026-12-14）
- [msft-access-dissect（schema/VBA/窗体导出）](https://github.com/erikleon/msft-access-dissect)（访问于 2026-12-14）
