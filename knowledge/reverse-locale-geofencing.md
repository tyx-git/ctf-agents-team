---
title: "CTF Reverse - Locale 与地域键控"
categories: ["reverse"]
topics:
  - "安装语言、UI 语言与区域格式的分层"
  - "LCID、BCP-47 与 GEOID 三套编码"
  - "时区与键盘布局作为地域信号"
  - "GeoIP 门控的网络可见性"
  - "英文企业镜像与多语言主机的误伤面"
signals:
  - "导入表出现 GetUserDefaultUILanguage / GetUserDefaultLocaleName / GetLocaleInfoEx"
  - "二进制内含 0x0419、0x0422、0x0423 一类 LCID 立即数，或 ru-RU/uk-UA/be-BY 字符串"
  - "启动早期调用 GetTimeZoneInformation / GetDynamicTimeZoneInformation 并比较 TimeZoneKeyName"
  - "调用 GetKeyboardLayoutList 后只取 LOWORD 语言 ID 做集合判断"
  - "读 HKCU\\Control Panel\\International\\Geo 的 Nation 值或调用 GetUserGeoID"
  - "非目标语言环境下固定退出码结束，切到目标语言后继续"
  - "启动后向外发起 GeoIP 查询再决定行为（伴随 DNS/HTTP 出站）"
load_when: "样本按语言、区域、时区或键盘布局决定是否执行，或在英文系统上静默退出；需要判断这类地域键控的编码语义、误伤面与可复现的绕过路径时加载本文。"
---

# CTF Reverse - Locale 与地域键控

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) 与 24H2 (26100) / Windows Server 2019·2022；`GetUserGeoID` 自 XP 起存在，`GetUserDefaultGeoName` 需 Win10 1903 以上
> **最后更新**：2026-12-14
> **覆盖**：语言/区域/时区/键盘布局四类地域判据的 API 与注册表来源、编码换算、误伤面与最小复现；不覆盖 GeoIP 数据库本身的准确率评估，也不覆盖输入法框架漏洞
> **参考**：Microsoft Learn GetUserDefaultUILanguage、GetLocaleInfoEx、GetKeyboardLayoutList、MITRE ATT&CK T1614
> **边界**：与 `knowledge/misc-windows-sandbox-fingerprint.md` 分工——该文给的是沙箱指纹的通用框架，本文只展开"地域键控"这一条：每个 API 到底返回哪一层状态、为什么只改一处常常无效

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

1. **看到**：导入 `GetUserDefaultUILanguage`、`GetUserDefaultLocaleName`、`GetLocaleInfoEx`、`GetSystemDefaultLCID` 中的任意组合。
   **意味着**：在判语言/区域，最常见的是"非俄语系即退出"或"非阿拉伯语即退出"。
   **下一步**：`dumpbin /imports sample.exe | findstr /i "winnls kernel32"`，再用 x64dbg 断这几个导出，记录返回值（LCID 或 lang tag 指针）。

2. **看到**：二进制里有 `0x419`、`0x422`、`0x423`、`0x401`、`0x429` 这类立即数，或 `ru-RU`、`uk-UA`、`be-BY`、`ar-SA`、`fa-IR` 字符串。
   **意味着**：硬编码目标语言。`0x419` 是 ru-RU、`0x422` 是 uk-UA、`0x423` 是 be-BY、`0x401` 是 ar-SA、`0x429` 是 fa-IR。
   **下一步**：`rabin2 -zz sample.exe | findstr /i "ru-RU uk-UA 0419"`；立即数要看比较指令的上下文（`cmp eax, 419h` 一类）。

3. **看到**：调用 `GetTimeZoneInformation` 后比较 `StandardName`/`DaylightName`，或调用 `GetDynamicTimeZoneInformation` 比较 `TimeZoneKeyName`。
   **意味着**：时区键控。俄语区样本常用 `Russian Standard Time`，中东样本用 `Arabian Standard Time`、`Iran Standard Time`。
   **下一步**：`tzutil /g` 看当前 key name；x64dbg 断点后读 `TIME_ZONE_INFORMATION` 的宽字符串。

4. **看到**：`GetKeyboardLayoutList` 或 `GetKeyboardLayout(0)` 之后只取 `LOWORD(hkl)` 与语言 ID 集合比较。
   **意味着**：用键盘布局判地域，比语言更难伪造（需要装键盘布局），但误伤"只装了英文键盘的俄语用户"。
   **下一步**：`Get-WinUserLanguageList`、注册表 `Keyboard Layout\Preload` 对照；注意 `HIWORD` 是设备句柄，样本若整体比较 HKL 值会得到不稳定结果。

5. **看到**：读 `HKCU\Control Panel\International\Geo` 的 `Nation`，或调用 `GetUserGeoID(GEOCLASS_NATION)`。
   **意味着**：用 GEOID 判"国家"，与 LCID 是两套编码；样本常把两者混用，导致判据恒假。
   **下一步**：`Get-WinHomeLocation` 返回 `GeoId` 与 `HomeLocation`，与 `GetUserDefaultLCID` 的返回值并列记录。

6. **看到**：启动后先做一次外部 HTTP/DNS 查询（GeoIP 服务），再决定是否继续。
   **意味着**：网络侧地域判据，能绕过本地语言伪装，但引入出站流量与延迟。
   **下一步**：Wireshark/Sysmon EID 22 抓目标域名；断网复跑，观察是否降级为"放行"或"退出"。

7. **看到**：非目标语言环境下固定退出码（常见 `0`），把系统语言切成目标语言后正常执行。
   **意味着**：门控只看本地状态，且很可能只看了一层（UI 语言或区域格式）。
   **下一步**：按 Step 4 逐层切换（UI 语言 / 区域格式 / 时区 / 键盘布局），找出真正生效的那一层。

8. **看到**：样本在英文企业镜像上退出，但同一镜像的中文/俄文用户账户下正常。
   **意味着**：判据是**用户级**状态（`GetUserDefaultUILanguage`/`GetUserDefaultLocaleName`），不是系统级。
   **下一步**：`Get-WinSystemLocale` 与 `Get-WinUserLanguageList` 对比，确认 per-user 与 per-system 的差异。

9. **看到**：调用 `GetACP`/`GetOEMCP` 并比较 `1251`、`1252`、`1256`。
   **意味着**：代码页判据，老样本常用；`1251` 西里尔、`1252` 西欧、`1256` 阿拉伯。
   **下一步**：注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Nls\CodePage` 的 `ACP`/`OEMCP` 对照，注意 UTF-8 beta 选项会改变 `GetACP` 返回值。

## 核心知识点

### 四层语言/区域状态：安装语言、UI 语言、区域格式、键盘布局

这是地域键控最容易搞错的地方——四层互相独立：

| 层 | 主要 API | 典型来源 | 改哪里 |
| --- | --- | --- | --- |
| 安装语言（系统 UI） | `GetSystemDefaultUILanguage` | 安装介质/MUI 语言包 | 设置 → 语言 → Windows 显示语言（需注销） |
| 用户 UI 语言 | `GetUserDefaultUILanguage` | 每用户设置 | 同上，按用户生效 |
| 区域格式 | `GetUserDefaultLocaleName`、`GetLocaleInfoEx` | 控制面板"区域" | 设置 → 时间和语言 → 语言和区域 → 区域格式 |
| 键盘布局 | `GetKeyboardLayoutList` | 输入法/键盘列表 | 设置 → 语言 → 键盘 |

Win11 把这些拆成了独立开关：改"区域格式"不再联动显示语言，改显示语言也不改短日期格式。于是"改一处就过"的经验在 Win11 上常常失效——样本若同时查 `GetUserDefaultUILanguage` 与 `GetLocaleInfoEx(LOCALE_SISO3166CTRYNAME)`，两处都要改。

`GetThreadUILanguage`/`GetThreadLocale` 是**线程级**覆盖，进程启动时继承用户默认值；样本若在创建线程后立刻读，个别宿主（如注入到别的进程）会拿到宿主线程的语言，这是"注入后判据失效"的一个来源。

### LCID、BCP-47 与 GEOID：三套编码不要混用

- **LCID**（`0x0409` en-US、`0x0419` ru-RU、`0x0804` zh-CN）：`GetUserDefaultLCID`、`GetSystemDefaultLCID` 返回；`MAKELCID`/`PRIMARYLANGID` 可拆主语言。注意 `0x0804` 与 `0x0409` 的主语言 ID 相同规则：低 10 位是主语言，高 6 位是子语言。
- **BCP-47 / locale name**（`en-US`、`ru-RU`）：`GetUserDefaultLocaleName`、`GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, ...)` 使用；`GetLocaleInfoEx` 取 `LOCALE_SISO639LANGNAME`（`ru`）与 `LOCALE_SISO3166CTRYNAME`（`RU`）最稳。
- **GEOID**：`GetUserGeoID(GEOCLASS_NATION)` 返回一个整数国家标识，Windows 10 1903+ 另有 `GetUserDefaultGeoName` 直接返回 ISO 3166-1 alpha-2 字符串（如 `RU`）。GEOID 与 LCID 数值不在同一空间，硬编码比较必然错。

三者关系：一台机器可以 `LCID=0x0409`（英文格式）、GEOID 指向俄罗斯、键盘布局是 `00000419`。样本只查一层时，另一层随便就能制造假阴性。

### 时区与 GeoIP：弱一致的两个来源

`GetTimeZoneInformation` 返回 `Bias`（UTC = 本地时间 + Bias，单位分钟）、`StandardName`/`DaylightName`（本地化显示名，**随系统语言变化**）、`StandardDate`/`DaylightDate`。要稳定比较必须用 `GetDynamicTimeZoneInformation` 的 `TimeZoneKeyName`（如 `Russian Standard Time`），因为 `StandardName` 在俄语系统上是俄文，直接和英文常量比会恒假。

时区与国家不是一一对应：俄罗斯横跨 11 个时区，中国全境 `China Standard Time`，印度 `India Standard Time`（UTC+5:30）。所以"时区 = 国家"的判据天生粗糙，只能当加分项。

GeoIP 侧：需要出站请求，通常查 `ip-api`/`ipinfo` 一类服务。优点是能识别"本地语言伪装 + 境外出口"的矛盾，缺点是：

- 出站本身是强检测信号（DNS 查询 + TLS SNI + 非常见域名）。
- 企业代理/VPN 会让出口 IP 与主机地域不一致，产生大量误判。
- 断网环境下要么超时（启动延迟），要么降级放行——两条路都不隐蔽。

### 键盘布局与输入法：比语言更强的地域信号

`GetKeyboardLayoutList(0, NULL)` 取数量，再分配数组取 `HKL` 列表。每个 `HKL` 的 `LOWORD` 是语言 ID（`0x0419` 俄语），`HIWORD` 是设备句柄（同一语言可有多个布局）。只比较整个 `HKL` 值会因句柄不同而不稳定，正确做法是 `LOWORD(hkl)`。

注册表侧写：`HKLM\SYSTEM\CurrentControlSet\Control\Keyboard Layout\Preload`，值名 `1`..`n`，值为 `00000409` 这样的 8 位十六进制（前四位布局，后四位语言）。真实俄语工作站通常同时有 `00000409` 与 `00000419`；纯英文沙箱只有 `00000409`。

输入法（IME）存在性可再加强：`HKLM\SOFTWARE\Microsoft\CTF\TIP\{clsid}` 下的语言配置、`%SystemRoot%\System32\IME` 目录。中文/日文/韩文目标主机几乎必然有 IME 痕迹，而"只把区域改成 zh-CN"的沙箱往往没有。

代价：键盘布局与 IME 是**安装级**痕迹，改起来要注销甚至重启，且会留下 `Preload` 变更——伪造成本高于改区域格式，因此判别力也更强。

### 误伤面：企业英文镜像、多语言主机与 kiosk

- **英文企业镜像**：统一 `en-US` 安装 + 本地员工使用 → `GetUserDefaultUILanguage` 返回 `0x0409`，但机器在目标国家。只判语言会整批漏掉。
- **多语言主机**：外企员工装了 3 种显示语言，`GetUserDefaultUILanguage` 可能是 `en-US` 而键盘布局有 `00000419`。任意单层判据都可能给出相反结论。
- **Kiosk/自助终端**：锁定单语言、无 IME、时区正确，形态与"伪装过的沙箱"高度相似。
- **远程桌面/云桌面**：会话继承宿主的系统语言，用户区域设置可能仍是个人配置，`GetSystemDefaultUILanguage` 与 `GetUserDefaultLocaleName` 会打架。
- **Win11 语言包按需下载**：新装系统只带一种语言，目标语言包未安装时 `GetUserDefaultUILanguage` 无法切到该语言，`Set-WinUILanguageOverride` 也需要语言包存在。

所以地域键控的合理定位是**降噪**：命中"语言/区域/键盘全不对"可以加分退出，命中"全对"也不能证明是目标——成熟沙箱会按样本地区配置镜像。

### 时效性：当前版本窗口与失效分层

- **依赖版本**：`GetUserDefaultUILanguage`、`GetLocaleInfoEx`、`GetKeyboardLayoutList`、`GetTimeZoneInformation` 在 Win10 22H2 / Win11 23H2·24H2 上行为未变（原语可用）；`GetUserDefaultGeoName` 需 Win10 1903+。
- **当前状态分层**：
  - 「读语言/区域/时区」——**原语仍成立**，没有补丁会改这些查询。
  - 「据此判定地域」——**条件可用**：企业英文镜像、多语言主机、kiosk 三类误伤稳定存在。
  - 「`wmic os get locale` 探针」——**已失效**：Win11 24H2 起 `wmic` 为按需功能、默认不装；命令失败与"非目标区域"无法区分。
- **失效原因**：
  1. 设置模型变化：Win11 把"语言"和"区域"拆成独立设置，改一处不再联动，老的一步绕过失效。
  2. 语言包按需：系统只保留安装语言时，`Set-WinUILanguageOverride` 无法切到未安装的语言，伪造路径被系统本身挡住。
  3. 沙箱模板：主流沙箱按样本来源配置语言/时区/键盘（2023 年后常见），使"地域不符"不再是可靠判据。
- **近 24 个月（2024–2026）变化**：24H2 移除 `wmic`；Win11 区域设置进一步拆分（语言、区域格式、键盘、语音分别配置）；企业侧 MDM 统一推送区域策略的比例上升，使"同一组织内语言不一致"更常见；UTF-8 作为系统区域设置（beta）被更多环境启用，`GetACP` 返回 `65001`，让按 `1251/1252` 判据的样本直接失效。

## 攻击链与解题流程

### Step 1：静态定位地域判据

**目的**：分清样本查的是语言、区域格式、时区、键盘还是网络 GeoIP，以及查的是用户级还是系统级。

**命令**：

```powershell
dumpbin /imports .\sample.exe | findstr /i "winnls kernel32 winuser tzutil"
rabin2 -zz .\sample.exe | findstr /i "ru-RU uk-UA be-BY ar-SA fa-IR he-IL"
strings -el .\sample.exe | findstr /i "Russian Standard Time Arabian Iran"
```

**失败分支**：导入表只有 `kernel32` 且没有 `GetLocaleInfo*` → 可能在读注册表 `Control Panel\International`，改查 `advapi32`；字符串被加密 → 直接进 Step 2 用 API Monitor 抓 `winnls` 全族调用；只看到 `GetACP` → 判据是代码页，注意 UTF-8 beta 会把它变成 `65001`。

### Step 2：动态取每一层的返回值

**目的**：把四层状态分别记录下来，确定哪一层是否决点。

**命令**：

```text
x64dbg:
  bp kernel32!GetUserDefaultUILanguage      ; 返回 LCID（如 419h）
  bp kernel32!GetUserDefaultLocaleName      ; 输出缓冲里的 BCP-47
  bp kernel32!GetLocaleInfoEx               ; 记录 LCType：SISO639LANGNAME / SISO3166CTRYNAME
  bp kernel32!GetKeyboardLayoutList         ; 返回数量 + 数组里的 HKL（取 LOWORD）
  bp kernel32!GetDynamicTimeZoneInformation ; 读 TimeZoneKeyName
API Monitor: 过滤 International / National Language Support
```

**失败分支**：断点命中但返回值恒为 `0x0409` → 样本可能跑在服务会话或注入到宿主进程（线程级覆盖）；`GetLocaleInfoEx` 反复失败（返回 0）→ 缓冲区长度/LCType 用错，样本自己在处理错误，需要看它失败后走哪条分支；断点不命中 → 直接读注册表，转 Procmon。

### Step 3：建立目标/非目标两组基线

**目的**：确认你的测试机上每一层分别是什么值，避免"改了语言但区域没改"导致复现失败。

**命令**：

```powershell
Get-WinSystemLocale | Select-Object Name,LCID,DisplayName
Get-WinUserLanguageList | Select-Object LanguageTag,Autonym
Get-WinHomeLocation
tzutil /g
([System.Globalization.CultureInfo]::CurrentCulture).Name
([System.Globalization.CultureInfo]::CurrentUICulture).Name
Get-ItemProperty 'HKCU:\Control Panel\International\Geo' | Select-Object Nation
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layout\Preload'
```

**失败分支**：`Get-WinUserLanguageList` 在 Server Core 上不可用 → 读 `HKLM\SYSTEM\CurrentControlSet\Control\MUI\UILanguages` 子键；`Get-WinHomeLocation` 缺失 → 读 `HKCU\Control Panel\International\Geo\Nation`；注册表 `Preload` 不存在 → 该账户没有配置键盘布局，键盘判据必然失败，这本身是一个可区分的环境特征。

### Step 4：逐层伪造，单变量二分

**目的**：找出真正生效的那一层，而不是把所有设置都改一遍（改多了无法归因）。

**命令**：

```powershell
# 1) UI 语言（需语言包已安装，注销后生效）
Set-WinUILanguageOverride -Language ru-RU
# 2) 区域格式（立即生效，影响 GetUserDefaultLocaleName / GetLocaleInfoEx）
Set-Culture ru-RU
# 3) 时区（立即生效，影响 GetDynamicTimeZoneInformation）
tzutil /s "Russian Standard Time"
# 4) 键盘布局（需添加输入法，通常要注销）
$list = Get-WinUserLanguageList
$list.Add('ru-RU'); Set-WinUserLanguageList $list -Force
# 回滚：Set-Culture en-US; tzutil /s "China Standard Time"
```

**失败分支**：`Set-WinUILanguageOverride` 报语言包缺失 → 先 `Install-Language ru-RU`（Win11）或安装 MUI 包；改完仍退出 → 判据是 `GetSystemDefaultUILanguage`（系统安装语言），只能换系统或改注册表 `MUI\UILanguages` 后重启；时区改了但样本仍退出 → 它读的是 `StandardName` 而非 key name，需要连显示语言一起改。

### Step 5：验证与收敛

**目的**：证明单一层次即可绕过，并确认没有网络 GeoIP 或键盘布局作为第二判据。

**命令**：

```powershell
# 断网复跑，排除 GeoIP 依赖
1..3 | ForEach-Object { (Start-Process .\sample.exe -PassThru -Wait).ExitCode }
# 逐层还原，确认哪一层撤销后立刻复现退出
```

**失败分支**：断网后行为改变 → 存在 GeoIP 或时间同步判据，需要抓出站域名；逐层还原时退出条件不跟随 → 判据是组合式（语言且键盘），需要同时满足；三次结果不一致 → 有时间窗或随机化，拉长观察。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| 只查 `GetUserDefaultUILanguage` | 最常见 | 用户级，切换需注销；服务会话里返回值不同 | 一次 API 调用，静态特征是 `winnls` 导入 |
| 查 `GetSystemDefaultUILanguage` | 想覆盖所有用户 | 系统级，改起来更重，但注入场景下不受线程覆盖影响 | 需要改安装语言，代价高 |
| 查 LCID 是否属于某语言族（`PRIMARYLANGID`） | 覆盖多国 | 比精确匹配宽容，误伤也多（英语族遍布全球） | 立即数/位运算特征明显 |
| 查 `GetLocaleInfoEx` 的 `SISO3166CTRYNAME` | 想按国家而非语言 | 与 UI 语言可独立设置，单改一处常无效 | 需要字符串比较，导出名可被静态识别 |
| 查 `GetUserGeoID` / `GetUserDefaultGeoName` | 想拿"国家" | GEOID 与 LCID 不同空间，混用即恒假 | 读 `International\Geo\Nation` 也可达，注册表可见 |
| 查 `TimeZoneKeyName` | 低成本、无需语言包 | 与国家非一一对应；`StandardName` 随语言变化 | `tzutil /g` 一行即可伪造，判别力弱 |
| 查键盘布局 `LOWORD(HKL)` 集合 | 想用"安装级"痕迹 | 无目标键盘的真实主机也会命中，需配合语言 | 改布局要注销，检测面只剩注册表读取 |
| 查 `GetACP` 是否 `1251`/`1256` | 老样本 | UTF-8 beta 下返回 `65001`，判据直接失效 | 一次调用，几乎无痕迹 |
| 查 IME/CTF 目录存在性 | 中日韩目标 | 安装级痕迹，伪造成本高 | 文件系统枚举，Procmon 可见 |
| 出站 GeoIP 查询 | 能识别伪装本地语言的机器 | 依赖网络与代理，断网即失效或放行 | DNS + TLS SNI + 非常见域名，检测面最大 |

## 工具与脚本模板

1. **dumpbin**——`dumpbin /imports sample.exe` 找 `winnls`/`winuser` 导出，是静态定位的第一步。
2. **rabin2**——`rabin2 -zz sample.exe` 扫 UTF-16 常量，找 `ru-RU`、`Russian Standard Time`。
3. **capa**——识别 `query environment` 类能力，快速判断样本是否在做地域探测。
4. **API Monitor**——过滤 `International`/`National Language Support` 组，一次看全所有 `GetLocaleInfo*` 调用与参数。
5. **x64dbg**——断 `GetUserDefaultUILanguage`/`GetDynamicTimeZoneInformation`，直接读返回值与宽字符串。
6. **Frida**——hook 上述导出打印返回值，规避调试器检测；适合反复二分。
7. **Process Monitor**——过滤 `RegQueryValue` + `Path contains Control Panel\International`，定位注册表侧写。
8. **PowerShell International 模块**——`Get-WinSystemLocale`、`Get-WinUserLanguageList`、`Get-WinHomeLocation`、`Set-Culture`，建基线与做伪造。
9. **tzutil**——`tzutil /g` 读当前时区 key name，`tzutil /s` 切换；比改注册表更安全。
10. **intl.cpl**——`control intl.cpl` 打开区域设置，人工核对"区域格式/位置/管理"三处是否一致。
11. **Wireshark**——过滤 `dns || tls.handshake.extensions_server_name`，抓 GeoIP 查询的目标与出口。
12. **Sysmon**——EID 22 抓 DNS 查询、EID 1 抓子进程；地域类行为本身不留系统事件，只能靠这些旁证。

最小体检脚本（只读当前生效值，不修改设置）：

```powershell
# 地域状态体检：把"四层"分别打印出来，避免只看一层就下结论
function Get-PreloadLayouts {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layout\Preload'
    if (-not (Test-Path $p)) { return @() }
    (Get-ItemProperty $p).PSObject.Properties |
        Where-Object { $_.Name -match '^\d+$' } |
        ForEach-Object { '{0}:{1}' -f $_.Name, $_.Value }
}

function Get-CodePage {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage'
    $v = Get-ItemProperty $p -ErrorAction SilentlyContinue
    [pscustomobject]@{ ACP = $v.ACP; OEMCP = $v.OEMCP }
}

$culture = [System.Globalization.CultureInfo]::CurrentCulture
$ui = [System.Globalization.CultureInfo]::CurrentUICulture

$report = [ordered]@{
    'UI 语言（用户）'      = ('0x{0:X4}' -f (Get-UICulture).LCID)
    '区域格式（用户）'      = $culture.Name                 # 如 zh-CN / en-US
    '系统区域（安装）'      = (Get-WinSystemLocale).Name
    '系统 UI 语言'          = ('0x{0:X4}' -f (Get-WinSystemLocale).LCID)
    '家庭位置 GeoId'        = (Get-WinHomeLocation).GeoId  # 与 LCID 不同编码空间
    '家庭位置国家'          = (Get-WinHomeLocation).HomeLocation
    '时区 key name'         = (tzutil /g)
    '键盘布局 Preload'      = (Get-PreloadLayouts) -join ', '
    '代码页'                = (Get-CodePage | ConvertTo-Json -Compress)
}

$report.GetEnumerator() | ForEach-Object { '{0,-16} {1}' -f $_.Key, $_.Value }

# 粗判：UI 语言、区域格式、键盘布局三者是否一致指向同一地区
$langTag = $culture.Name
$hints = @()
if ($langTag -notmatch '^(zh|ru|uk|be|ar|fa|he|en)') { $hints += 'region-weird' }
if (-not (Get-PreloadLayouts)) { $hints += 'no-keyboard-config' }
if ($hints.Count -gt 0) { 'hints: ' + ($hints -join ', ') } else { 'hints: consistent' }
```

判读：`UI 语言` 与 `系统区域` 不一致是常见企业形态（英文安装 + 本地用户），不能据此判沙箱；`键盘布局 Preload` 为空说明该账户从未配置输入法，属于安装级缺失；`GeoId` 与 `区域格式` 指向不同国家时，任何单层判据都不可信。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 改了显示语言样本仍退出 | 判据是区域格式（`GetUserDefaultLocaleName`），与 UI 语言不同层 | 同时打印 `CurrentCulture` 与 `CurrentUICulture`，对照断点 |
| `Set-WinUILanguageOverride` 报错 | 目标语言包未安装，Win11 按需下载 | `Get-WinUserLanguageList` 看可用语言；先 `Install-Language` |
| 时区比较恒为假 | 样本比较 `StandardName`（随语言本地化），而非 `TimeZoneKeyName` | 断点读 `TIME_ZONE_INFORMATION` 的宽字符串内容 |
| `GetKeyboardLayoutList` 结果不稳定 | 比较了完整 HKL，句柄部分每次会话可能不同 | 只取 `LOWORD(hkl)` 再比；连跑三次看是否变化 |
| `GetACP` 返回 `65001` 导致判据失效 | 启用了"Beta: 使用 Unicode UTF-8 提供全球语言支持" | 检查 `Nls\CodePage\ACP` 与"区域设置→管理"里的勾选项 |
| 断网后样本行为改变 | 存在 GeoIP 出站查询，断网走了超时/降级分支 | Wireshark 抓 DNS 与 SNI，记录超时时间 |
| 服务会话里读到 `0x0409` | 服务进程无用户配置，落到系统默认 | 用交互式会话复跑，或检查是否注入到服务进程 |
| 改成目标语言后仍偶发退出 | 判据是"语言 + 键盘 + 时区"组合 | 逐层还原，找出撤销哪一项立刻复现 |

## 进阶方向

- **Win11 24H2 语言/区域拆分后的实际联动矩阵**：哪几项改一处会联动、哪几项必须重启，公开资料不完整，需要在干净虚拟机上逐项实测（未验证）。
- **`Set-WinUILanguageOverride` 在无语言包时的行为**：是否会静默失败、返回值是否可判，需在 23H2/24H2 上对照（未验证）。
- **企业 MDM 下发区域策略对 `GetUserDefaultLocaleName` 的影响**：策略覆盖与用户自选的优先级缺乏公开说明（未验证）。
- **GeoIP 服务在代理环境下的出口偏差**：企业代理/分流 VPN 下出口国家与主机不符的比例，需要实测采样（未验证）。

## 参考来源

- [GetUserDefaultUILanguage](https://learn.microsoft.com/en-us/windows/win32/api/winnls/nf-winnls-getuserdefaultuilanguage) （访问于 2026-12-14）
- [GetUserDefaultLocaleName](https://learn.microsoft.com/en-us/windows/win32/api/winnls/nf-winnls-getuserdefaultlocalename) （访问于 2026-12-14）
- [GetLocaleInfoEx](https://learn.microsoft.com/en-us/windows/win32/api/winnls/nf-winnls-getlocaleinfoex) （访问于 2026-12-14）
- [GetKeyboardLayoutList](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getkeyboardlayoutlist) （访问于 2026-12-14）
- [GetDynamicTimeZoneInformation](https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/nf-timezoneapi-getdynamictimezoneinformation) （访问于 2026-12-14）
- [GetUserGeoID](https://learn.microsoft.com/en-us/windows/win32/api/winnls/nf-winnls-getusergeoid) （访问于 2026-12-14）
- [MITRE ATT&CK T1614 System Location Discovery](https://attack.mitre.org/techniques/T1614/) （访问于 2026-12-14）
- [MITRE ATT&CK T1614.001 System Language Discovery](https://attack.mitre.org/techniques/T1614/001/) （访问于 2026-12-14）
