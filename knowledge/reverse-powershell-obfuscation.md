---
title: CTF Reverse - PowerShell 混淆与反混淆
categories: ["reverse"]
topics:
  - -EncodedCommand 与多层编码链
  - 字符串拼接 / -f 格式化 / 反引号 / [char] 数组
  - SecureString 与 ConvertFrom-SecureString -Key
  - Invoke-Obfuscation 五层混淆（Token/AST/String/Encoding/Compress）
  - 4104 ScriptBlock 日志与 AMSI 事件取证
  - PSDecode / Revoke-Obfuscation 静态打分
signals:
  - 命令行出现 -enc / -EncodedCommand / -e 加长串 Base64
  - 脚本全是反引号、大小写混排、`+` 拼接字符串
  - 出现 IEX、Invoke-Expression、|.、&("iex")
  - 出现 [char]105+[char]101+[char]120 形式的字符数组
  - 出现 FromBase64String + Unicode/UTF8 GetString 组合
  - 事件日志 4104 里有大段 ScriptBlock 明文
load_when: 拿到 .ps1/.bat/命令行片段或 4104 日志，内容被编码、拼接、压缩或 AST 改写，需要还原出真实 payload 时。
---

# CTF Reverse - PowerShell 混淆与反混淆

> **适用版本**：Windows PowerShell 5.1、PowerShell 7.x（Core）、Revoke-Obfuscation 1.0、PSDecode 2020+、Invoke-Obfuscation 1.9.1
> **最后更新**：2026-12-08
> **覆盖**：命令行编码、字符串构造、AST 改写、压缩、SecureString、日志取证、AMSI 观测
> **参考**：Microsoft Learn `about_PowerShell.exe`、Revoke-Obfuscation、PSDecode、Invoke-Obfuscation 仓库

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

PowerShell 混淆的第一判断是「**编码层**还是「**构造层**」」。编码层指 `-EncodedCommand`、Base64、GZip/Deflate——可以直接机器解码，解完往往还有下一层；构造层指字符串拼接、`-f` 格式化、反引号、`[char]` 数组、`IEX` 包装——需要理解语义或用 AST 还原。CTF 里常见的是「编码层套构造层」：外层 `-enc`，解出来是一堆 `('iex'+'(')` 的拼接。

第二判断是「**是否可执行**」。如果题目只给文本，就纯静态解；如果给了受限 shell（如 `ConstrainedLanguage`、`-NoLanguageMode`），则需要考虑 `IEX` 可用性、`Add-Type` 是否被禁、能否落地文件。第三判断是「**有没有日志**」：真实取证题会给你 `.evtx`，直接查 4104 比解混淆快得多。

| 题目特征 | 推断 |
|---|---|
| 命令行 `-enc <base64>` / `-e` / `-EncodedCommand` | UTF-16LE + Base64，第一层直接解 |
| Base64 解出后是 `H4sI` 开头 | GZip 压缩流，需 `GzipStream` 解压 |
| 大量 `'a'+'b'`、`"ie"+"x"` | 字符串拼接混淆，替换 `+` 后重排即可 |
| `"{1}{0}" -f 'x','ie'` | 格式化占位符混淆，按索引重排参数 |
| 满屏反引号 `` `i`e`x ``、随机大小写 | Token 层混淆，去掉反引号 + 规范化大小写 |
| `[char]105+[char]101+[char]120` | 字符数组构造，按 ASCII 求和转字符串 |
| `FromBase64String` + `[Text.Encoding]::Unicode.GetString` | 自解码 payload，替换为 `Write-Output` 打印 |
| `ConvertTo-SecureString ... -Key` / `ConvertFrom-SecureString` | AES 保护的 SecureString，需 key |
| 事件日志 `Microsoft-Windows-PowerShell/Operational` 4104 | ScriptBlock 明文已在日志里，直接提取 |
| 只给 `.evtx` 且 4104 显示 `ScriptBlockText` 为空 | 脚本块日志被关闭/被规避，改查 4688 命令行 |

## 核心知识点

### `-EncodedCommand`：UTF-16LE + Base64

`powershell.exe -EncodedCommand <base64>` 的载荷是 **UTF-16LE（Unicode）编码后的 Base64**，不是 UTF-8。这是最高频的坑：用 UTF-8 解会得到夹杂 NUL 的乱码。正确解码：

```powershell
$b64 = 'SQBFAFgAKABJAFcAUgApAA=='
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))
# 输出：IEX(IWR)
```

`-enc` 是官方缩写（`-e`、`-ec` 也可），PowerShell 会忽略大小写与部分前缀。注意 Base64 里 `/` 和 `+` 在命令行可能被 shell 解释，实战中常看到被替换为 `-`/`_`（URL-safe）或干脆整段去掉了填充 `=`，解码前要补 `=`。

### 字符串构造族：拼接、`-f`、反引号、`[char]`

- **拼接**：`('iex'+'(')`，或 `"$('iex')("`。还原方法是把 `+` 两侧的字面量合并；若含变量则需代入。
- **`-f` 格式化**：`"{1}{0}" -f 'x','ie'` → `"iex"`（`{0}` 取第一个参数）。还原时按索引取参数拼接，注意 `{0,5}` 对齐和 `{0:N2}` 格式说明符。
- **反引号**：`` `i`e`x `` 是 PowerShell 的转义符，反引号后跟普通字符时等价于该字符本身（`` `n `` 是换行等例外）。去掉所有反引号再规范化大小写即可。
- **大小写**：`iEx`、`IEX`、`ieX` 等价，但字符串比较默认不区分大小写，命令解析也是。
- **`[char]` 数组**：`[char]105+[char]101+[char]120` → `iex`。也可能是 `[char[]]` 强转数组字面量 `(105,101,120)`，或 `[char]0x69` 十六进制写法。还原时把所有 `[char]<num>` 转成字符后拼接。
- **`-join`/`-split`**：`('i','e','x' -join '')`、`'a-b-c' -split '-' -join ''`。

### Invoke-Obfuscation 的五层与 AST 改写

Invoke-Obfuscation（Daniel Bohannon）把混淆分成五类，理解分类就能反推还原路径：

1. **Token 层**：插入反引号、随机大小写、`${}` 变量花括号、`;` 与换行互换、注释插入。语义不变，去掉装饰即可。
2. **AST 层**：把命令改写成 AST 等价形式，如 `&('iex')`、`|&`、`$PSHome[0]`、`[Ref].Assembly` 反射取 `AmsiUtils`。这层最难，需要理解 PowerShell 语法树。
3. **String 层**：`-replace`、`-f`、`[char]`、`-join`、`[Convert]::FromBase64String`。
4. **Encoding 层**：`-EncodedCommand`、`[Text.Encoding]::Unicode.GetBytes`。
5. **Compress 层**：Deflate/GZip 压缩后再 Base64，常见 `IO.Compression.DeflateStream` + `MemoryStream`。

AST 层的典型产物是 `([ScriptBlock]::Create(...)).Invoke()`、`& ([scriptblock]::Create($s))`、`$ExecutionContext.InvokeCommand.InvokeScript($s)`——本质都是「运行时编译字符串」，所以还原点就是 `Create`/`InvokeScript` 的入参。

### SecureString：`ConvertFrom-SecureString` 与 `-Key`

`ConvertTo-SecureString -String $s -AsPlainText -Force` 把明文转成加密的 SecureString；`ConvertFrom-SecureString` 输出的是加密后的十六进制串，**默认用 DPAPI（当前用户）**，换用户/换机器解不开。带 `-Key (1..32)` 时用 AES-256，key 长度必须是 16/24/32 字节。

解密：

```powershell
$key = (1..32)  # 与加密时一致
$sec = ConvertTo-SecureString $cipherHex -Key $key
[Runtime.InteropServices.Marshal]::PtrToStringAuto(
  [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
```

CTF 里若给了 key 就能直接解；没给 key 且是 DPAPI，只能在同一用户上下文里解，或从 `%APPDATA%\Microsoft\Protect` 找 master key。

### 4104 日志与 AMSI 观测

PowerShell 的 **Script Block Logging** 会把每个编译过的 ScriptBlock 明文写进 `Microsoft-Windows-PowerShell/Operational` 事件 **4104**，字段 `ScriptBlockText` 就是解密后的代码——这通常比任何解混淆工具都快。查询：

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -FilterXPath `
  "*[System[EventID=4104]]" -MaxEvents 100 |
  Where-Object { $_.Message -match 'IEX|FromBase64|DownloadString' } |
  Select-Object TimeCreated, @{n='Text';e={$_.Properties[2].Value}}
```

事件 4104 分「ScriptBlock 创建」和「ScriptBlock 执行」两条，`MessageNumber`/`MessageTotal` 表示同一脚本被分片记录，需要按 `ScriptBlockId` 拼回去。4103 是 Module Logging（命令级），4104 是块级，4102 是脚本执行错误。

**AMSI**（Antimalware Scan Interface）在 `Microsoft-Windows-Windows Defender/Operational` 里会有 1116/1117 检测事件；若题目问「为什么 payload 被拦」，看 AMSI 命中比看 4104 更直接。

### AMSI bypass 的定位（仅授权 CTF 环境）

AMSI 把待执行内容交给 `AmsiScanBuffer`（`amsi.dll`）扫描。常见绕过：把 `AmsiScanBuffer` 的返回值改成 `0x80070057`（E_INVALIDARG，扫描器视为「不扫描」）、把 `amsiInitFailed` 置位、patch `AmsiUtils` 的 `amsiContext`。CTF 里如果给了受限 shell 且 `IEX` 被 AMSI 拦，可能需要先 bypass 才能落地第二段。

识别方式：脚本里出现 `[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')`、`GetField('amsiInitFailed','NonPublic,Static')`、`VirtualProtect` + `Marshal.Copy` 到 `AmsiScanBuffer` 地址。**这类技术只在明确授权的比赛/靶场里使用**，真实环境属于规避防守，禁止未授权使用。

## 攻击链与解题流程

### Step 1：判断输入形态与编码层

> **目的**：确定从哪一层开始剥，避免把 `-enc` 当成脚本正文硬读。
> **命令**：`$s = Get-Content .\payload.txt -Raw`；若以 `powershell` 开头且含 `-e`，提取其后 token。
> **失败分支**：token 被截断/含空格 → 命令行可能被拆成多段，先拼接再解；Base64 长度不是 4 的倍数 → 补 `=`。

### Step 2：解第一层 Base64（UTF-16LE）

> **目的**：拿到明文脚本或下一层编码。
> **命令**：`[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))`
> **失败分支**：解出乱码但含 `H4sI`/`4py` → 是 GZip/Deflate，转 Step 3；解出 `SQBFAFgA` 形态 → 说明是双层 UTF-16LE Base64，再解一次。

### Step 3：解压缩层

> **目的**：还原 Deflate/GZip 压缩的 payload。
> **命令**：`$ms=[IO.MemoryStream]::new([Convert]::FromBase64String($b64)); $gz=[IO.Compression.GzipStream]::new($ms,[IO.Compression.CompressionMode]::Decompress); (New-Object IO.StreamReader($gz)).ReadToEnd()`
> **失败分支**：`InvalidDataException` → 不是 GZip，换 `DeflateStream`；数据前有额外头部 → 跳过前 N 字节再解。

### Step 4：定位 `IEX`/`InvokeScript` 并替换为打印

> **目的**：不执行 payload，只观察它要执行什么。
> **命令**：`$code -replace '(?i)\bIEX\b','Write-Output'`；或 `$code -replace '(?i)Invoke-Expression','Write-Host'`。
> **失败分支**：替换后语法错误（`iex(` 变成 `Write-Output(`）→ 用 `& { }` 包裹或 `Set-PSBreakpoint -Command Invoke-Expression` 动态断。

### Step 5：还原字符串构造（拼接 / `-f` / `[char]` / `-replace`）

> **目的**：把构造层解成可读的命令文本。
> **命令**：对 `[char]` 用正则 `\[char\][0-9]+` 转字符；对 `-f` 手工按索引重排；对 `-replace` 手算替换结果。
> **失败分支**：构造中混入变量（`$env:TEMP`、`$PSHome[0]`）→ 需在真实环境求值，改用 `Write-Output` 替换执行点后跑。

### Step 6：交叉验证（静态打分 + 日志）

> **目的**：确认解出的文本就是真实 payload，且没有遗漏分支。
> **命令**：`Get-ScriptObfuscation -ScriptBlock $code` 看分数是否降到低值；有 `.evtx` 就查 4104 对比。
> **失败分支**：分数仍高 → 还有一层 AST 混淆；日志里 ScriptBlockText 与静态解出不一致 → 存在运行时拼接，按动态结果为准。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
|---|---|---|---|
| 多层 `-enc` 嵌套 | 解一层仍是 Base64 | 循环解直到不以 Base64 字符集为主 | 用递归解码器，设深度上限 |
| GZip/Deflate 压缩 | Base64 解出 `H4sI`/二进制 | `GzipStream`/`DeflateStream` | 注意流位置与 dispose |
| `-replace` 字符替换 | `'DSPTX' -replace 'D','I'` | 手工代入或 `Write-Output` 求值 | 常与 `-f` 混用 |
| `[char]` 数组 | `[char]105+[char]101` | 正则提取数字转字符 | 也见 `[char[]]` 强转 `(105,101)` |
| 反引号 + 大小写 | `` `i`E`x `` | 去反引号 + `ToLower()` | 反引号后的 `n`/`t` 是转义例外 |
| `&('iex')` / `|&` | AST 层调用运算符 | 识别调用运算符后的表达式 | 需理解 AST |
| `[ScriptBlock]::Create` | 运行时编译字符串 | hook `Create` 入参 | 逻辑在字符串里 |
| SecureString + Key | `ConvertFrom-SecureString` | 有 key 用 AES 解，无 key 走 DPAPI | key 长度 16/24/32 |
| `-WindowStyle Hidden -NoProfile` | 无窗口执行 | 不改变载荷，只是隐藏 | 关注命令行参数而非载荷 |
| 反射取 `AmsiUtils` | `[Ref].Assembly.GetType(...)` | 识别 `amsiInitFailed` 字段名 | 仅 CTF 授权环境 |
| 分片 ScriptBlock | 4104 多条同 `ScriptBlockId` | 按 `MessageNumber` 排序拼接 | `MessageTotal` 给总片数 |
| CLM 受限语言模式 | `$ExecutionContext.SessionState.LanguageMode` 为 `ConstrainedLanguage` | 只能用白名单 cmdlet，`Add-Type` 被禁 | 先确认可用面 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
|---|---|---|
| PowerShell | 5.1 / 7.4 | 解码、解压、日志查询 |
| PSDecode | 2020+ | 静态还原常见混淆层 |
| Revoke-Obfuscation | 1.0 | 给脚本打混淆分数、按 token/AST 分类 |
| Invoke-Obfuscation | 1.9.1 | 生成混淆样本，用于理解五层结构 |
| CyberChef | 10.x | `From Base64` + `Decode text UTF-16LE` 可视化链 |
| EvtxECmd / Eric Zimmerman | 2023+ | 批量解析 `.evtx` 并导出 4104 |
| `Trace-Command` | 内置 | 观察参数绑定与命令解析过程 |

**递归 `-enc` 解码器（PowerShell，可直接跑）**

```powershell
function Invoke-RecursiveDecode {
    param(
        [Parameter(Mandatory)][string]$Input,
        [int]$MaxDepth = 6
    )
    $cur = $Input.Trim()
    for ($i = 0; $i -lt $MaxDepth; $i++) {
        # 去掉可能存在的 powershell -enc 前缀
        $cur = $cur -replace '(?i)^\s*powershell(\.exe)?\s+(-e|(-enc)|(-encodedcommand))\s+', ''
        $cur = $cur.Trim('"', "'", ' ')
        if ($cur.Length % 4) { $cur = $cur + ('=' * (4 - $cur.Length % 4)) }
        try {
            $bytes = [Convert]::FromBase64String($cur)
        } catch {
            Write-Host "[*] 深度 $i：不是合法 Base64，停止" -ForegroundColor Yellow
            break
        }
        # 优先按 UTF-16LE 解（-EncodedCommand 的标准编码）
        $text = [Text.Encoding]::Unicode.GetString($bytes)
        if ($text -notmatch '[\x20-\x7E\u4e00-\u9fff]{4,}') {
            $text = [Text.Encoding]::UTF8.GetString($bytes)
        }
        Write-Host "===== 深度 $i =====" -ForegroundColor Cyan
        Write-Output $text
        # 若解出的是压缩流，尝试 GZip/Deflate
        if ($text -match 'H4sI') {
            try {
                $ms = [IO.MemoryStream]::new([Convert]::FromBase64String($cur))
                $gz = [IO.Compression.GzipStream]::new($ms, [IO.Compression.CompressionMode]::Decompress)
                $text = (New-Object IO.StreamReader($gz)).ReadToEnd()
                Write-Output $text
            } catch { Write-Host "[!] GZip 解压失败" -ForegroundColor Red }
        }
        if ($text -notmatch '^[A-Za-z0-9+/=\s]+$') { break }
        $cur = $text.Trim()
    }
}

# 用法
# Invoke-RecursiveDecode -Input 'SQBFAFgAKABJAFcAUgApAA=='
```

**批量导出 4104 ScriptBlock（PowerShell）**

```powershell
param(
    [string]$LogName = 'Microsoft-Windows-PowerShell/Operational',
    [int]$MaxEvents = 5000,
    [string]$OutCsv = '.\scriptblocks.csv'
)
$events = Get-WinEvent -LogName $LogName -MaxEvents $MaxEvents -ErrorAction Stop |
    Where-Object { $_.Id -eq 4104 }

$rows = foreach ($e in $events) {
    [pscustomobject]@{
        TimeCreated   = $e.TimeCreated
        ScriptBlockId = $e.Properties[0].Value
        MessageNumber = $e.Properties[1].Value
        MessageTotal  = $e.Properties[2].Value
        ScriptBlock   = $e.Properties[3].Value   # 部分系统上索引为 2，需先验证
    }
}
# 按 ScriptBlockId 拼回完整脚本
$grouped = $rows | Group-Object ScriptBlockId | ForEach-Object {
    [pscustomobject]@{
        ScriptBlockId = $_.Name
        FullText      = ($_.Group | Sort-Object MessageNumber | ForEach-Object ScriptBlock) -join "`n"
    }
}
$grouped | Export-Csv $OutCsv -NoTypeInformation -Encoding UTF8
$grouped | Where-Object { $_.FullText -match '(?i)IEX|FromBase64|DownloadString|AmsiUtils' } |
    Format-List
```

**Revoke-Obfuscation 打分与去混淆（PowerShell）**

```powershell
# 安装（仅 CTF/研究环境）
git clone https://github.com/danielbohannon/Revoke-Obfuscation.git
Import-Module .\Revoke-Obfuscation\Revoke-Obfuscation.psd1

# 对文件打分：分数越高越可疑（0–1）
Get-ChildItem .\samples\*.ps1 | ForEach-Object {
    $score = Get-ScriptObfuscation -Path $_.FullName
    [pscustomobject]@{
        File  = $_.Name
        Score = $score
    }
} | Sort-Object Score -Descending | Format-Table

# 查看具体命中的混淆特征（Token/AST/String/Encoding）
Get-ScriptObfuscation -Path .\sample.ps1 -Verbose 4>&1 |
    Select-String 'Token|Ast|String|Encoding|Command'

# PSDecode 静态还原
Import-Module .\PSDecode\PSDecode.psm1
Invoke-PSDecode -Path .\sample.ps1 -OutputPath .\decoded.ps1
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 用 UTF-8 解 `-enc` | 输出夹杂 NUL 与乱码 | 必须是 `[Text.Encoding]::Unicode`（UTF-16LE） |
| Base64 缺填充 | `FromBase64String` 抛 `FormatException` | 补 `=` 到 4 的倍数 |
| Base64 被 URL-safe 替换 | 含 `-`/`_` 解不开 | 先 `-replace '-','+' -replace '_','/'` |
| GZip 与 Deflate 混用 | `InvalidDataException` | 看头部：GZip `1F 8B`，Deflate 无固定头 |
| 直接执行了 payload | 本地被执行/弹计算器 | 一律先替换 `IEX` 为 `Write-Output`，别在生产机跑 |
| `-replace` 是正则不是字面量 | 替换结果与预期不符 | `-replace` 用正则；字面量替换用 `.Replace()` |
| 反引号被 shell 吃掉 | 复制到命令行后语法错 | 用单引号 here-string `@'...'@` 保存原文 |
| 4104 字段索引错 | `ScriptBlock` 为 null | 先 `$e.Properties | ForEach-Object Value` 打印确认索引 |
| 4104 分片未拼接 | 只看到半段脚本 | 按 `ScriptBlockId` 分组 + `MessageNumber` 排序 |
| SecureString key 长度错 | `CryptographicException` | key 必须 16/24/32 字节 |
| 混淆器分数误判 | 低分脚本仍可疑 | 分数只是启发式，最终以人工读代码为准 |
| 忽略 CLM 限制 | 解码脚本本身跑不动 | 在 FullLanguage 的 5.1 里解，别在受限 shell 里解 |

## 进阶方向

- **AST 级还原**：用 `[System.Management.Automation.Language.Parser]::ParseInput` 拿 AST，遍历 `CommandAst`/`StringConstantExpressionAst` 自动折叠拼接与 `-f`。
- **动态解混淆沙箱**：在隔离 VM 中 hook `ScriptBlock.Create`、`InvokeCommand.InvokeScript`，把每次编译的字符串落盘，形成「执行轨迹」。
- **AMSI 与 ETW 观测**：结合 `Microsoft-Windows-Threat-Intelligence` 提供者观察 `AmsiScanBuffer` 调用参数，理解检测面。
- **跨语言混淆链**：PowerShell 调 `mshta`/`rundll32`/`certutil` 下载下一段，需把整条链的命令行都纳入分析。
- **日志侧反规避**：研究 ScriptBlock Logging 被关闭（注册表 `EnableScriptBlockLogging=0`）后的替代证据源（4688 命令行、Sysmon 1/3/11）。

## 参考来源

1. [about_PowerShell.exe — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe) — 访问于 2026-12-08
2. [Revoke-Obfuscation — GitHub](https://github.com/danielbohannon/Revoke-Obfuscation) — 访问于 2026-12-08
3. [Invoke-Obfuscation — GitHub](https://github.com/danielbohannon/Invoke-Obfuscation) — 访问于 2026-12-08
4. [PSDecode — GitHub](https://github.com/R3MRUM/PSDecode) — 访问于 2026-12-08
5. [about_Script_Blocks — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_script_blocks) — 访问于 2026-12-08
6. [ConvertFrom-SecureString — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) — 访问于 2026-12-08
7. [CyberChef — GitHub](https://github.com/gchq/CyberChef) — 访问于 2026-12-08
8. [PowerShell Script Block Logging (4104) — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows) — 访问于 2026-12-08
