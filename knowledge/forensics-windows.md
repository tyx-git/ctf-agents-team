---
title: CTF Forensics - Windows 主机与内存取证
categories:
  - forensics
topics:
  - Windows forensics
  - EVTX
  - registry hive
  - Prefetch
  - Amcache
  - ShimCache
  - NTFS MFT
  - USN journal
  - memory image
  - timeline
signals:
  - .evtx
  - .pf
  - NTUSER.DAT
  - SAM
  - SYSTEM
  - Amcache.hve
  - $MFT
  - $UsnJrnl
  - memory.dmp
  - Prefetch
load_when: 题目给出 Windows 事件日志、注册表 hive、Prefetch/Amcache、NTFS 镜像、内存转储，或需要重建主机时间线时加载。
---

# CTF Forensics - Windows 主机与内存取证

> **适用版本**: Windows 7–11 / Server 2016–2025, Volatility 3 2.x, Eric Zimmerman 工具集, python-evtx, Sleuth Kit 4.12+
> **最后更新**: 2026-11-28
> **覆盖**: EVTX、注册表、Prefetch/Amcache/ShimCache、NTFS MFT/$UsnJrnl、内存镜像、恶意样本 Triage、PowerShell 日志、浏览器、时间线
> **参考**: Volatility 3 官方文档、Eric Zimmerman's Tools、python-evtx、Sleuth Kit man pages

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [证据类型与优先级](#证据类型与优先级)
  - [EVTX 与关键事件 ID](#evtx-与关键事件-id)
  - [注册表 hive 与持久化键](#注册表-hive-与持久化键)
  - [执行痕迹三件套](#执行痕迹三件套)
  - [NTFS 元数据与时间戳](#ntfs-元数据与时间戳)
  - [内存镜像分析](#内存镜像分析)
  - [PowerShell 与浏览器痕迹](#powershell-与浏览器痕迹)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：清点与哈希](#step-1清点与哈希)
  - [Step 2：定位问题类型](#step-2定位问题类型)
  - [Step 3：日志与注册表搜索](#step-3日志与注册表搜索)
  - [Step 4：内存镜像分析](#step-4内存镜像分析)
  - [Step 5：磁盘与 NTFS 恢复](#step-5磁盘与-ntfs-恢复)
  - [Step 6：时间线交叉验证](#step-6时间线交叉验证)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Windows 取证题通常只给三类输入：日志包（`.evtx`）、注册表或文件系统镜像、内存转储，偶尔混在一起。先判断"答案在哪一层"，再选工具链，不要一上来就跑全量时间线。

五分钟内做完：

1. `file evidence.*` + `sha256sum evidence.*`，把哈希写进 notes，后续所有结论都基于同一份证据。
2. 解包与展开：`7z x evidence.zip -o work/`；E01 用 `ewfmount evidence.E01 mnt/` 或 `ewfexport`；VHDX 用 `qemu-nbd` 只读挂载。
3. `find work -maxdepth 3 -type f | sed 's/.*\.//' | sort | uniq -c | sort -nr` 看文件类型分布。
4. 先做一次低成本关键字扫描：`grep -rai --include='*' 'flag{' work/`，二进制文件用 `strings -a -el`（UTF-16LE，Windows 常见）。
5. 记录时区：`tzutil /g`（证据机）或从镜像 `SYSTEM` 的 `TimeZoneInformation` 读，所有 EVTX 时间默认是 UTC。

| 输入 | 首选工具 | 第一条命令 |
|------|----------|------------|
| `*.evtx` | EvtxECmd / python-evtx | `EvtxECmd.exe -f Security.evtx --csv out` |
| `NTUSER.DAT` `SAM` `SYSTEM` | regipy / Registry Explorer | `python3 -c "from regipy.registry import RegistryHive; ..."` |
| `*.pf` | PECmd | `PECmd.exe -d Prefetch --csv out` |
| `Amcache.hve` | AmcacheParser | `AmcacheParser.exe -f Amcache.hve --csv out` |
| `$MFT` / `$J` | MFTECmd | `MFTECmd.exe -f '$MFT' --csv out` |
| `*.raw` `*.dmp` | Volatility 3 | `vol -f mem.raw windows.info` |
| `*.dd` `*.E01` | Sleuth Kit | `mmls disk.dd` 然后 `fls -r -o OFFSET` |

判断依据：出现 `Windows/System32/config/` 说明是磁盘/文件系统镜像；只有 hive 文件说明是"注册表导出题"；`.raw` 与 `MEMORY.DMP` 同时出现优先看内存；只有 `Security.evtx` 一类单日志，基本是事件 ID + 字段检索题。

## 核心知识点

### 证据类型与优先级

| 证据 | 位置 | 能回答 | 可信度 |
|------|------|--------|--------|
| EVTX | `C:\Windows\System32\winevt\Logs\*.evtx` | 登录、进程创建、服务安装、日志清除 | 高，但可被 1102/104 清除 |
| 注册表 hive | `config\SAM` `SYSTEM` `SOFTWARE` `SECURITY`，用户 `NTUSER.DAT` `UsrClass.dat` | 持久化、USB、账户、最近文件 | 高，需结合时间戳 |
| Prefetch | `C:\Windows\Prefetch\*.pf` | 程序执行次数、最后执行时间、加载文件 | 中高，SSD/Server 可能关闭 |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | 首次出现时间、SHA1、安装路径 | 中高，Win8+ 才有 |
| ShimCache | `SYSTEM\...\AppCompatCache` | 文件是否曾存在于系统 | 中，不能单独证明执行 |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | 应用/网络用量、账户 | 中，需 ESE 解析 |
| 内存 | `*.raw` `*.dmp` | 运行中进程、网络连接、注入代码、明文凭据 | 高，但易失 |
| `$MFT` / `$UsnJrnl` | NTFS 根目录 / `$Extend` | 文件创建删除改名、时间戳篡改 | 高，USN 可被删除 |

时间语义先统一：`$STANDARD_INFORMATION` 时间可被用户态 API 改写，`$FILE_NAME` 时间较难改；EVTX 的 `TimeCreated` 是 UTC；浏览器时间各有 epoch。混用本地时间与 UTC 是这类题最常见的翻车点。

### EVTX 与关键事件 ID

EVTX 是二进制 XML：文件头 + 64KB chunk + record，record 内是 Binary XML 模板 + 替换数组。`record.xml()` 能还原成 XML，但字段名依赖模板。解析前先确认日志通道，同名 EventID 在不同通道含义不同。

| EventID | 通道 | 含义 | 关注字段 |
|---------|------|------|----------|
| 4624 | Security | 登录成功 | `LogonType`（2 交互、3 网络、10 RDP）、`TargetUserName`、`IpAddress` |
| 4625 | Security | 登录失败 | `Status`、`SubStatus`、来源 IP，爆破看频率 |
| 4672 | Security | 授予特殊权限 | 常用于判断是否拿到管理员 |
| 4688 | Security | 进程创建 | `NewProcessName`、`CommandLine`（需开启审核） |
| 4720 / 4726 | Security | 创建 / 删除用户 | `TargetUserName` |
| 4732 | Security | 加入本地组 | 关注加入 Administrators |
| 7045 | System | 安装服务 | `ServiceName`、`ImagePath`、`ServiceType` |
| 1102 | Security | 安全日志被清除 | 反取证强信号 |
| 104 | System | 系统日志被清除 | 与 1102 对照 |
| 4104 | PowerShell/Operational | ScriptBlock 内容 | `ScriptBlockText`，直接看攻击代码 |
| 4103 | PowerShell/Operational | 模块日志 | 管道与参数 |
| 400 / 800 | Windows PowerShell | 引擎启动 / 管道执行 | 老系统的主线索 |

```bash
# 只导出关键字段，避免 XML 噪声
evtx_dump.py Security.evtx | grep -E 'EventID|TargetUserName|IpAddress' | head -50
# PowerShell 里的 base64 命令
python3 - <<'PY'
import base64
s = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="
print(base64.b64decode(s).decode("utf-16le"))
PY
```

### 注册表 hive 与持久化键

hive 是"文件即数据库"，离线分析不需要 Windows：`reg load HKLM\TEMP .\NTUSER.DAT` 挂载后用 `reg query`，或直接用 regipy 遍历。`SYSTEM` 提供 `Select\Current` 决定用 `ControlSet00x`，`SAM` 的哈希要用 `SYSTEM` 里的 bootkey 解。

| 键 | 用途 |
|----|------|
| `...\CurrentVersion\Run` / `RunOnce` | 登录自启 |
| `SYSTEM\...\Services\<name>` | 服务持久化，看 `ImagePath` |
| `...\Image File Execution Options\<exe>` | 调试器劫持（`Debugger` 值） |
| `...\Winlogon` 的 `Shell` / `Userinit` | 登录劫持 |
| `...\CurrentVersion\Explorer\UserAssist` | GUI 程序执行次数（路径 ROT13） |
| `...\Explorer\RecentDocs`、`TypedPaths`、`RunMRU` | 最近打开 / 输入 |
| `SYSTEM\...\Enum\USBSTOR` | USB 设备接入记录 |
| `...\Shell\BagMRU`、`UsrClass.dat` | 资源管理器访问过的目录 |
| `SAM\Domains\Account\Users` | 本地账户与 RID |
| `SECURITY\Policy\Secrets` | LSA secret，需 SYSTEM 配合 |

```powershell
reg load HKLM\TEMP .\NTUSER.DAT
reg query "HKLM\TEMP\Software\Microsoft\Windows\CurrentVersion\Run" /s
reg unload HKLM\TEMP
```

`UserAssist` 的路径是 ROT13，解一次即可读；`RecentDocs` 的 `MRUListEx` 是二进制顺序表，别按值名排序。

### 执行痕迹三件套

- **Prefetch**：`C:\Windows\Prefetch\<EXE>-<HASH>.pf`，含可执行名、运行次数、最后 8 次运行时间、加载的 DLL/文件、卷序列号。Win10/11 默认压缩（MAM/Xpress Huffman），PECmd 能直接解。SSD 与 Server 版可能被策略关闭，缺失不等于没运行。
- **Amcache**：`Amcache.hve` 的 `Root\InventoryApplicationFile`，含完整路径、SHA1、首次出现时间、发布者；适合回答"这个样本什么时候出现在机器上"，不适合精确执行次数。
- **ShimCache**：`SYSTEM` 下 `ControlSet00x\Control\Session Manager\AppCompatCache` 的 `AppCompatCache` 值。记录曾出现过的可执行文件路径与最后修改时间；它只证明"存在过"，现代 Windows 上是否记录执行仍有争议，必须与 Prefetch/USN 交叉。

```bash
PECmd.exe -d ./Prefetch --csv ./out --csvf prefetch.csv
AmcacheParser.exe -f ./Amcache.hve --csv ./out --csvf amcache.csv
AppCompatCacheParser.exe -f ./SYSTEM --csv ./out --csvf shimcache.csv
```

恶意样本 Triage 顺序：Amcache/ShimCache 找落地路径 → Prefetch 看是否执行、执行几次 → `$UsnJrnl` 看创建/改名 → EVTX 4688/4104 看命令行 → 内存 `malfind` 看是否有注入副本。五步能对上，结论才站得住。

### NTFS 元数据与时间戳

`$MFT` 每条记录 1024 字节，核心属性是 `$STANDARD_INFORMATION`（0x10，四个时间戳 + 标志位）与 `$FILE_NAME`（0x30，父目录 + 另一组四个时间戳）。用户态 `SetFileTime` 改的是 SI，FN 通常保留原始值，两者不一致就是 timestomping 的直接证据。

`$UsnJrnl:$J` 是稀疏文件，记录 USN（更新序列号）与原因位：`DATA_OVERWRITE`、`DATA_EXTEND`、`FILE_CREATE`、`FILE_DELETE`、`RENAME_NEW_NAME` 等。它是"文件系统操作流水"，能补出 MFT 已被覆盖的删除记录。`$LogFile` 是事务日志，用于崩溃恢复与更细的操作回放。

`fls -m` 生成 bodyfile 再 `mactime` 是跨平台做法；Windows 侧 MFTECmd 输出 CSV 可直接进 Timeline Explorer。注意 bodyfile 时间默认按 UTC 输出，`mactime -d` 才会转本地。

```bash
fls -r -m / -o 2048 disk.dd > bodyfile.txt
mactime -b bodyfile.txt -d 2026-11-01 > timeline.csv
icat -o 2048 disk.dd 12345 > recovered.bin
```

删除恢复：`fls -d -r` 找 `<inode>-<name>` 形式的已删项，`icat` 按 inode 取内容；记录被复用时内容可能已被覆盖，优先找小文件与常驻属性。ADS 用 `dir /r` 或 `Get-Content -Stream`；取证侧 `fls` 会把 ADS 列成 `file:stream`。

### 内存镜像分析

Volatility 3 自动识别 Windows 版本并下载 PDB 符号；离线环境用 `--offline --symbol-dir`。分析顺序固定：先确认镜像可用，再看进程，再看网络与注入，最后取文件与凭据。

```bash
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist
vol -f mem.raw windows.pstree
vol -f mem.raw windows.psscan          # 与 pslist 差集 = 隐藏/已退出进程
vol -f mem.raw windows.cmdline
vol -f mem.raw windows.netscan
vol -f mem.raw windows.malfind
vol -f mem.raw windows.dlllist --pid 1234
vol -f mem.raw windows.handles --pid 1234
```

`malfind` 的判据是 `PAGE_EXECUTE_READWRITE` 且内容像 PE（`MZ`/`This program cannot be run`）；命中后用 `windows.dumpfiles --virtaddr 0x...` 或 `windows.memmap --pid --dump` 落盘。`psscan` 有而 `pslist` 没有的进程是断链进程，常见于 rootkit 或已退出但对象未回收。

注册表在内存里也能取：`windows.registry.hivelist` 列出 hive 虚拟地址，`windows.registry.printkey --key "..."` 直接读键值；`windows.hashdump` 取 SAM NTLM，`windows.lsadump` 取 LSA secret，`windows.cachedump` 取域缓存凭据。

### PowerShell 与浏览器痕迹

PowerShell 三条线：`4104`（ScriptBlock，最直接）、`4103`（模块日志）、传统 `Windows PowerShell` 日志的 `400/800`。转录文件在 `C:\Users\<user>\Documents\PowerShell_transcript.<host>.<timestamp>.txt`，攻击者常删日志但忘记转录。`-EncodedCommand` 是 UTF-16LE Base64，`-w hidden -nop -ep bypass` 是典型规避参数。

浏览器：Chromium 系（Chrome/Edge）用 `History`、`Downloads`、`Login Data`、`Network/Cookies`；Firefox 用 `places.sqlite`、`formhistory.sqlite`、`logins.json` + `key4.db`。Chromium 时间是从 1601-01-01 起的微秒数，Firefox 是从 1970 起的微秒数。

```bash
sqlite3 History "SELECT url, title, datetime(last_visit_time/1000000-11644473600,'unixepoch') FROM urls ORDER BY last_visit_time DESC LIMIT 30;"
sqlite3 places.sqlite "SELECT url, title, datetime(last_visit_date/1000000,'unixepoch') FROM moz_places ORDER BY last_visit_date DESC LIMIT 30;"
sqlite3 Downloads "SELECT target_path, tab_url, datetime(start_time/1000000-11644473600,'unixepoch') FROM downloads;"
```

保存的密码在 Chromium 里是 AES-GCM 加密，密钥由 DPAPI 保护，需要用户主密钥；只做 CTF 时通常不需要解密，`Login Data` 的 `origin_url` 与 `username_value` 已足够定位。

## 攻击链与解题流程

### Step 1：清点与哈希

```bash
sha256sum evidence.zip | tee hash.txt
7z l evidence.zip
7z x evidence.zip -o work/
find work -type f -printf '%s\t%p\n' | sort -nr | head -20
```

先看最大的文件和最"不像系统文件"的路径（`Users\Public`、`ProgramData`、`Temp`、`Downloads`）。CTF 的 flag 常在内存、浏览器历史、回收站、ADS、日志字段里，而不是在 `C:\Windows`。

### Step 2：定位问题类型

| 题面关键词 | 路线 |
|------------|------|
| "谁登录了 / 什么时候" | Security 4624/4625 + RDP 日志 |
| "执行了什么命令" | 4688 CommandLine + 4104 |
| "样本何时落地 / 是否运行" | Amcache → Prefetch → USN |
| "找出被删的文件" | `fls -d` / `icat` / `$UsnJrnl` |
| "内存里有什么" | `windows.pslist` → `netscan` → `malfind` |
| "还原时间线" | MFT + EVTX + USN 三源合并 |
| "flag 在哪" | 全盘 `grep -a`，再按命中类型深入 |

### Step 3：日志与注册表搜索

先粗后细：先 `grep -a` 命中，再回到结构化字段确认上下文。

```bash
# XML 里直接搜关键字（UTF-8）
grep -a -i -C2 'flag{' Security.evtx
# UTF-16LE 字符串
strings -a -el Security.evtx | grep -i 'flag{'
# 用 python-evtx 精确定位记录
python3 - <<'PY'
import Evtx.Evtx as evtx
with evtx.Evtx("Security.evtx") as log:
    for rec in log.records():
        xml = rec.xml()
        if "4624" in xml and "LogonType>10<" in xml:
            print(rec.record_num(), xml[:400])
PY
```

注册表侧优先看 `Run`、`Services`、`UserAssist`、`USBSTOR`、`RecentDocs`；`regipy` 递归遍历时注意 hive 里存在大量 `\x00` 填充和已删除 cell，别把 slack 里的字符串当有效值。

### Step 4：内存镜像分析

固定四步，任何一步发现可疑就落盘样本：

1. `windows.info` 确认 OS 与符号；失败先解决符号，不要硬跑插件。
2. `pslist`/`pstree`/`psscan` 三表对照，找异常父子关系（`winword.exe` 起 `powershell.exe`）与断链进程。
3. `cmdline` + `netscan` 找外联与命令行；`malfind` 找注入；`dlllist` 找异常路径 DLL。
4. `filescan | grep -i flag`、`dumpfiles` 取文件；`hashdump`/`lsadump` 取凭据。

```bash
vol -f mem.raw windows.filescan | grep -iE 'flag|secret|password'
vol -f mem.raw windows.dumpfiles --virtaddr 0x1f0a2b3c4d50
vol -f mem.raw windows.memmap --pid 4321 --dump
```

`dumpfiles` 的 `--virtaddr` 来自 `filescan` 输出的 `Offset(V)`，不是物理地址；给错会得到空文件或错误内容。

### Step 5：磁盘与 NTFS 恢复

```bash
mmls disk.dd
fsstat -o 2048 disk.dd
fls -r -o 2048 disk.dd | grep -iE 'flag|secret|\.txt$'
istat -o 2048 disk.dd 12345
icat -o 2048 disk.dd 12345-128-1 > out.bin   # 带 ADS 的写法因 TSK 版本而异
```

分区偏移以 `mmls` 的 `Start` 扇区 × 512 计算，别直接用 `2048` 套所有镜像。恢复优先 `tsk_recover`，它按目录结构还原；`foremost`/`photorec` 只按签名切，文件名与目录会丢。

### Step 6：时间线交叉验证

三源合并：MFT（文件系统）、EVTX（系统行为）、USN（操作流水）。同一事件应在至少两源出现，单源结论标注"未验证"。

```bash
log2timeline.py --storage-file timeline.plaso work/
psort.py -o l2tcsv timeline.plaso -w timeline.csv
```

CSV 里重点看"落地 → 执行 → 外联 → 删除"四段的相对顺序；攻击者改过 SI 时间时，USN 的时序仍然可信，可用它反推真实时间。

## 常见变体与绕过

- **日志清除**：Security 出现 1102、System 出现 104，说明有人 `wevtutil cl`；此时转向内存、USN、Prefetch，别在空日志里打转。
- **时间戳篡改**：SI 与 FN 不一致、USN 记录的时间与 MFT 矛盾；`$UsnJrnl` 的 `FILE_CREATE` 时间通常改不掉。
- **编码 PowerShell**：`-EncodedCommand` 解 UTF-16LE；`-e` 后面可能是压缩后的 base64，先解 base64 再看是否 `IO.Compression`。
- **隐藏账户**：用户名以 `$` 结尾不会出现在登录界面；查 `SAM\...\Users` 的 RID 与 `ProfileList`。
- **服务持久化**：`svchost -k` 正常，但 `ImagePath` 指向 `Users\Public` 或带 `cmd /c` 就是异常；再看 7045 的安装时间。
- **IFEO / Winlogon / WMI**：IFEO 的 `Debugger`、`Winlogon\Userinit`、WMI `__EventFilter` + `CommandLineEventConsumer` 三处是常见无文件持久化。
- **计划任务**：`C:\Windows\System32\Tasks\*` 是 XML，直接读 `<Command>`、`<Arguments>`、`<UserId>`；EVTX 106/200 可对照。
- **ADS 藏 flag**：`dir /r` 显示 `file:stream`，`Get-Content -Stream stream file` 读取；TSK 侧 `fls` 会列出。
- **卷影副本**：`vssadmin list shadows`、`libvshadow` 挂载，恢复被改文件的历史版本。
- **内存马 / 反射 DLL**：无文件、无落地，只能靠 `malfind` + `handles` + 线程栈；`windows.vadinfo` 看异常 VAD 保护属性。
- **反取证**：关闭 Prefetch、删除 SRUM、`fsutil usn deletejournal`、清空 `RecentDocs`；缺失本身就是信号，记录"应有而无"。

## 工具与脚本模板

```powershell
# 注册表批量导出为文本
New-Item -ItemType Directory -Force out | Out-Null
foreach ($h in "NTUSER.DAT", "UsrClass.dat") {
  reg load "HKLM\T" "$PWD\$h"
  reg export "HKLM\T" "out\$h.reg" /y
  reg unload "HKLM\T"
}
# MFT 与 USN
MFTECmd.exe -f '$MFT' --csv out --csvf mft.csv
MFTECmd.exe -f '$J' --csv out --csvf usn.csv

# 内存四连
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist > ps.txt
vol -f mem.raw windows.netscan > net.txt
vol -f mem.raw windows.malfind > malfind.txt
```

```python
# 从 EVTX 中抽取指定 EventID 的关键字段
import Evtx.Evtx as evtx
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
want = {"4624", "4625", "4688", "7045", "1102"}
with evtx.Evtx("Security.evtx") as log:
    for rec in log.records():
        root = ET.fromstring(rec.xml())
        eid = root.findtext(f".//{NS}EventID")
        if eid not in want:
            continue
        data = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data")}
        print(eid, root.findtext(f".//{NS}TimeCreated").get("SystemTime"),
              data.get("TargetUserName"), data.get("NewProcessName"),
              (data.get("CommandLine") or "")[:120])
```

```python
# Chrome 历史 + 下载，按时间排序
import sqlite3, shutil, datetime
shutil.copy("History", "/tmp/History.copy")
con = sqlite3.connect("/tmp/History.copy")
for url, title, t in con.execute(
        "SELECT url, title, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 20"):
    ts = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=t)
    print(ts, url, title)
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| EVTX 解析报错 / 记录缺失 | 日志被截断或 chunk 校验失败 | 换 EvtxECmd，或对原始字节 `strings -el` 兜底 |
| Prefetch 目录为空 | SSD/Server 策略关闭，或已被清理 | 改用 Amcache + USN + 4688 交叉 |
| ShimCache 有路径但无执行 | 该结构只证明文件存在 | 不要单独下"执行过"的结论 |
| MFT 时间与日志差 8 小时 | 本地时间 vs UTC | 统一转 UTC 再比较 |
| `fls` 偏移错 | 用错分区起始扇区 | 重新 `mmls`，按 `Start × 512` |
| Volatility 报符号错误 | PDB 未下载 / 版本不匹配 | 指定 `--symbol-dir`，或换匹配的符号包 |
| `dumpfiles` 输出为空 | `--virtaddr` 用了物理地址 | 取 `filescan` 的 `Offset(V)` |
| Chrome 时间显示 1601 年 | 未做 epoch 转换 | 减 `11644473600` 秒 |
| 内存镜像跑一半失败 | 镜像被截断或采集时不一致 | 用 `vol -f ... windows.info` 先验证，必要时只做 `strings` |
| 注册表值看起来乱码 | UTF-16 或 ROT13 | 按类型解码，UserAssist 先 ROT13 |

验证顺序：证据哈希 → 工具版本 → 单点命中 → 多源交叉。任何"flag 只在 slack/未分配空间出现"的结论，都要给出偏移与提取命令，方便复现。

## 进阶方向

- Velociraptor / KAPE 做规模化采集与离线 triage，Sigma 规则把 EVTX 检索固化成检测逻辑。
- SRUM、WMI 仓库、Defender MPLog、TerminalServices 日志属于常被忽略的"第二层证据"。
- NTFS 深入：`$LogFile` 回放、`$I30` 索引残留、`$Bitmap` 与未分配簇恢复。
- 内存深入：VAD 树、线程栈、`windows.strings` 提取明文配置；跨版本符号与内核结构差异。
- 报告侧：用 `knowledge/forensics-network.md` 关联外联流量，用 `references/wp-format.md` 组织 writeup。

## 参考来源

- [Volatility 3 Documentation](https://volatility3.readthedocs.io/en/latest/) — 访问于 2026-11-28
- [Volatility 3 Windows Tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html) — 访问于 2026-11-28
- [Volatility 3 Symbol Tables](https://volatility3.readthedocs.io/en/latest/symbol-tables.html) — 访问于 2026-11-28
- [python-evtx](https://github.com/williballenthin/python-evtx) — 访问于 2026-11-28
- [Eric Zimmerman's Tools](https://ericzimmerman.github.io/) — 访问于 2026-11-28
- [PECmd (Prefetch parser)](https://github.com/EricZimmerman/PECmd/) — 访问于 2026-11-28
- [Sleuth Kit man pages](https://www.sleuthkit.org/sleuthkit/man/) — 访问于 2026-11-28
