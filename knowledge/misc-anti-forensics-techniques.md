---
title: CTF Misc - 反取证与痕迹对抗
categories: ["misc"]
topics:
  - NTFS 双时间戳 SI/FN 与 timestomp 的破绽
  - 删除覆盖、TRIM 与 USN 日志清除
  - Windows 与 Linux 日志清理的残留
  - 执行痕迹 Prefetch/SRUM/Amcache/Shellbag
  - 容器层与虚拟机快照的伪删除
  - 缺失即证据的取证侧检测思路
signals:
  - 文件 mtime 早于其父目录 ctime，或 ctime 晚于 mtime 很多
  - MFT 中 0x10 与 0x30 属性时间不一致且差值恰为整数秒
  - Security 日志出现 EventID 1102 或 System 日志出现 104
  - NTFS 卷存在 $UsnJrnl 但 USN 记录在某个时间点整体断裂
load_when: 题目给出磁盘镜像/内存镜像并暗示"有人清理过痕迹"，或需要判断某份证据是否被篡改、被删除的文件能否恢复时加载本文
---

# CTF Misc - 反取证与痕迹对抗

> **适用版本**：Windows 10/11 + NTFS（`$MFT` 版本 3.x）、Linux ext4/xfs、MFTECmd 1.2.x、analyzeMFT 3.x、The Sleuth Kit 4.12、docker 24–27
> **最后更新**：2026-12-08
> **覆盖**：时间戳篡改、删除与覆盖、日志清理、执行痕迹销毁、容器层伪删除，以及取证侧的"应有而无"检测法
> **参考**：MITRE ATT&CK T1070 Indicator Removal、Eric Zimmerman 工具集文档、Sleuth Kit 文档、Microsoft `fsutil`/`wevtutil` 官方手册

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

反取证题的形态和常规取证题相反：**你要找的不是"有什么"，而是"少了什么"**。一份镜像里该有的东西没有（没有 Prefetch、没有 Amcache 项、Security 日志从某天开始、`$UsnJrnl` 中间断档），比多出一个可疑文件更有信息量。

与 `forensics-windows.md` 的分工：那一篇是 Windows 取证全景，讲清注册表 hive、事件日志、MFT 各是什么、怎么解析（该文第 176 行讲 SI/FN 不一致、第 323 行有一段 bullet）；本文不重复这些定义，只讲**对抗面**——每种痕迹被怎么抹、抹完留下什么、怎么用交叉校验把它抓出来。先按那篇把证据铺开，再用本文判断哪些证据被动过。

```powershell
# 1. 时间戳是否自相矛盾（ctime 晚于 mtime）
Get-ChildItem -Recurse -Force | Where-Object { $_.CreationTime -gt $_.LastWriteTime.AddSeconds(1) } |
    Select-Object FullName, CreationTime, LastWriteTime

# 2. 日志是否被清过（1102 Security / 104 System）
wevtutil qe Security /q:"*[System[(EventID=1102)]]" /c:5 /rd:true /f:text
wevtutil qe System   /q:"*[System[(EventID=104)]]"  /c:5 /rd:true /f:text

# 3. 关键痕迹是否存在
(Get-ChildItem C:\Windows\Prefetch | Measure-Object).Count
```

| 现象 | 推断 | 首试动作 |
| --- | --- | --- |
| 文件 `mtime` 晚于 `ctime`，且差值非零 | `SetFileTime` 类工具只改 mtime/atime | 查 SI 与 FN 双时间戳，0x30 属性里仍是原始时间 |
| 同一目录下大量文件 mtime 相同到秒 | 批量 timestomp（脚本按固定值写入） | 统计 mtime 众数，众数即伪造值 |
| Security 日志只有 1102 之后的记录 | 日志被 `wevtutil cl` 清空 | 1102 的 SubjectUserName 就是操作者账号 |
| `C:\Windows\Prefetch` 为空但系统运行数月 | Prefetch 被关或目录被清 | 查 `EnablePrefetcher` 注册表值是否为 0 |
| `$UsnJrnl:$J` 在某时刻后无记录 | 日志被 `fsutil usn deletejournal` 重建 | 缺口两侧的记录号不连续即证据 |
| Amcache 有记录但对应文件不存在 | 文件被删且未覆盖 | 用 Amcache 的 SHA1 反查其它机器的同款样本 |
| $MFT 中文件名与父目录索引对不上 | `$I30` 残留旧条目 | `fls` 看目录索引里的孤儿项 |
| wtmp 有登录但 auth.log 无对应 | 单一日志被定向清理 | 交叉 last/lastb/journalctl 三处 |

---

## 核心知识点

### 时间戳：双时间戳结构与 crtime 的不可改

NTFS 每个文件在 MFT 里至少有两条时间属性：

- **`$STANDARD_INFORMATION`（0x10）**：给用户态 API（`GetFileTime`）读的那一份，四个时间（Creation/Modified/Access/Entry）都可被 `SetFileTime` 改写。
- **`$FILE_NAME`（0x30）**：目录索引项里的一份副本，Windows 只在创建/重命名/移动等索引操作时更新。

正常文件两者差值在毫秒级；**被 timestomp 过的文件，0x10 是伪造值、0x30 仍是真值**，两列一对比就露馅。时间精度也值得注意：NTFS 存 100ns 单位（FILETIME，1601-01-01 起算），但写入工具常按秒取整，所以"0x30 的纳秒位全为 0"本身就是一个统计异常。

`crtime`（创建时间）并非真正不可改——`SetMace` 这类工具可以直写 `$MFT` 甚至 `$LogFile`，但它必须绕过文件系统缓存并同时改多处，留下的一致性缺口更大。所以正确表述是：**`crtime` 用常规 API 改不了，用底层工具改则必然留下别的矛盾**。

判定命令：

```powershell
# 用户态看到的四个时间
(Get-Item .\evil.exe).CreationTime, (Get-Item .\evil.exe).LastWriteTime

# 直接看 MFT（需管理员），比较 0x10 与 0x30
fsutil file layout C:\path\to\evil.exe
```

```bash
# 镜像上用 TSK 看两条时间属性
istat -o 2048 image.dd 12345-128-1    # inode 号从 fls 拿
# 输出里 $STANDARD_INFORMATION 与 $FILE_NAME 段各有一组时间
```

### 删除与覆盖：为什么"删了"通常等于"还在"

删除的本质是**把 MFT 记录标记为空闲（0x00 而非 0x01）、把索引项移除、把簇标记为未分配**，簇内容一个字节都没动。所以只要没被新数据覆盖，`fls -d` + `icat` 就能原样取回。覆盖才真正消灭内容，而覆盖的粒度决定了可恢复性：

| 手段 | 覆盖粒度 | 实际效果 | 破绽 |
| --- | --- | --- | --- |
| `del` / 右键删除 | 无覆盖 | 仅 MFT 标记，内容全在 | MFT 残留文件名与时间 |
| 移入回收站 | 无覆盖，改名 `$R*`/`$I*` | `$I` 文件保留原路径与原时间 | 回收站目录直接列出 |
| `shred -n 1` | 整文件一遍随机 | 内容不可恢复 | 仍留 MFT 记录与文件名 |
| `shred -n 3 -z` | 三遍随机 + 一遍零 | 更难恢复 | 文件大小与 MFT 时间仍在 |
| `srm` | 默认一遍，可选 `-l` 多遍 | 同上 | 日志与 shell history 里留命令 |
| SSD TRIM | 控制器级擦除整块 | 内容确实消失 | TRIM 会让 `icat` 返回全 0，反而证明"被 TRIM 过" |
| `fsutil usn deletejournal` | 删除整个 USN 日志 | 历史操作记录没了 | 重建后 `$J` 的 USN 从 0 重新计数 |

SSD 上的关键差异：ext4 的 `discard` 挂载选项或定期 `fstrim` 会在删除后真正擦除块，此时恢复工具拿到的是全 0 扇区——**全 0 不等于原始内容就是 0**，而是"已被 TRIM"。判断方法是看该簇在 `$Bitmap` 中的状态与 TRIM 日志。

### 日志清理：Windows 事件日志与 Linux 三件套

Windows 侧最直接的两条事件：

- **EventID 1102**（Security 日志）：`The audit log was cleared`，正文里带 `SubjectUserName`/`SubjectDomainName`，等于留下"是谁清的"。
- **EventID 104**（System 日志）：`The <log> log file was cleared`。

`wevtutil cl Security` 会写 1102；但用底层 API `ClearEventLog` 或直接删 `.evtx` 文件则不一定写事件——**`.evtx` 文件被删除后，日志目录里少一个文件本身就是信号**。另外，`.evtx` 是分块结构（chunk，64KB/块），末尾被截断会留下不完整的 chunk 头，用 `EvtxECmd` 能看出"文件长度不是 chunk 的整数倍"。

Linux 侧的四个位置职责不同，必须交叉看：

| 文件 | 记录内容 | 谁写 | 被清后的信号 |
| --- | --- | --- | --- |
| `/var/log/wtmp` | 登录/登出/关机（`last` 读） | `login`/`sshd`/`init` | 文件长度为 0 或最后记录早于系统启动 |
| `/var/log/btmp` | 失败登录（`lastb` 读） | `login`/`sshd` | 与 `auth.log` 的失败次数对不上 |
| `/var/log/lastlog` | 每个用户最后登录（`lastlog` 读） | `login` | uid 记录存在但 wtmp 里没有 |
| `/var/log/auth.log` 或 `journalctl` | 认证细节 | `sshd`/`sudo` | 出现 `session opened` 却没有对应 `closed` |

shell history 的处理更常见：`unset HISTFILE`（当前会话不写）、`HISTFILE=/dev/null`、`HISTSIZE=0`、退出前 `history -c`。**`history -c` 只清内存，退出时仍可能把空列表写回**；反过来 `HISTFILE` 未设置时 bash 根本不写文件——两种都表现为"历史文件不存在或只有几行"，而 `~/.bash_history` 的 mtime 会暴露最后一次写入时间。

### 执行痕迹：Prefetch、SRUM、Amcache 三件套

这三者记录的是同一件事的不同侧面，删掉一个还能从另两个补：

| 痕迹 | 位置 | 记录什么 | 删掉的连带损失 |
| --- | --- | --- | --- |
| Prefetch | `C:\Windows\Prefetch\*.pf` | 首次/最近执行时间、执行次数、加载的 DLL 列表 | 执行次数无法从别处补 |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | 每进程每小时网络收发字节、CPU 时间 | 流量侧证据丢失 |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | 可执行文件路径、SHA1、首次出现时间 | 无法按哈希反查样本 |
| UserAssist | `NTUSER.DAT\...\Explorer\UserAssist` | GUI 程序启动次数（ROT13 编码路径） | GUI 侧执行证据丢失 |
| Shellbag | `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` | 用户浏览过的目录 | 无法还原"看过哪些文件夹" |
| Jump List | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms` | 每程序最近打开的文件 | 文件与程序的关联断裂 |

删除这些文件通常需要管理员权限且要先停服务（SRUM 被 `DcomLaunch` 持有），所以正常系统里它们"突然消失"极不自然。检测顺序：先看 `Prefetch` 目录项数量与系统运行时长是否匹配，再看 `Amcache.hve` 的 `Root\File` 键下条目数，最后看 SRUM 的 `SruDbIdMapTable` 是否还能解出进程名。

### 容器与虚拟化：层里的"删除"不是删除

`docker commit` 把容器的可写层打包成镜像，**被删掉的文件仍留在下层**：`docker diff` 里标记为 `-` 的路径，在镜像里只是一个 whiteout 文件（`.wh.` 前缀或 overlay 的字符设备 0:0）。解包镜像层并按层叠加，就能看到下层原始内容。

```bash
docker save img:tag -o img.tar && mkdir x && tar -xf img.tar -C x
python -m json.tool x/manifest.json | head      # 层顺序：底层在前
for l in x/*/layer.tar; do echo "== $l"; tar -tf "$l" | head; done   # whiteout 为 .wh.<name> 或 0/0 字符设备
```

同类思路适用于：VM 快照（快照磁盘里保留删除前状态，直接挂载 `-snapshot.vmdk`/`.vdi` 即可）、`git` 的 `git rm` 后对象仍在 `.git/objects` 直到 `gc`、浏览器 `Cache` 的旧版本文件。

---

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/结构层（NTFS 的 0x10 与 0x30 双时间戳、事件 ID 语义、whiteout 语义是否仍成立）｜L2 实现/库层（MFTECmd、analyzeMFT、The Sleuth Kit、EvtxECmd 的版本行为）｜L3 工具/环境层（Windows 版本默认值、.NET 运行时、SSD 的 TRIM、容器运行时）｜L4 题型/出题层（单点抓特征还是多层交叉校验）。
- **L1｜NTFS 的 0x10 与 0x30 双时间戳**：仍然成立。`$STANDARD_INFORMATION` 可被 `SetFileTime` 改写、`$FILE_NAME` 只在创建重命名移动等索引操作时更新，这个结构从 NTFS 3.x 到 Windows 11 24H2 没变；两条时间对不上仍是 timestomp 最硬的证据，含毫秒级偏差与纳秒位全零的统计异常。
- **L1｜删除即标记为空闲**：仍然成立。MFT 记录置为 0x00、索引项移除、簇标记未分配，簇内容一个字节都没动；`fls -d` 加 `icat` 仍能原样取回，除非被新数据覆盖或被 TRIM 擦除，这是整套"删了等于还在"推理的地基。
- **L1｜事件 ID 1102 与 104**：仍然成立。`wevtutil cl` 仍写 Security 的 1102 与 System 的 104，事件签名没变，正文靠 SubjectUserName 反查操作者的思路照旧；但底层 API 清空或直接删 `.evtx` 不写事件，所以"日志目录少文件"必须与事件 ID 并行作为判据。
- **L2｜MFTECmd 与 EvtxECmd**：条件可用。这两件套仍是解析首选，但老构建基于 .NET Framework，在新环境要重装 .NET 8 运行时或换新版本；`.evtx` 末尾被截断仍表现为文件长度不是 64KB chunk 的整数倍，这一点用新版本更容易看出来。
- **L2｜The Sleuth Kit 4.12**：仍然成立。`istat -o 2048`、`fls`、`icat` 的参数与输出段名（`$STANDARD_INFORMATION`、`$FILE_NAME`）未变，镜像偏移与 inode 三元组的用法照旧；ext4 镜像注意 metadata_csum 特性，老版本 TSK 对校验和异常会整段读不出。
- **L3｜Prefetch、Amcache、SRUM 三件套**：条件可用。Windows 11 24H2 默认仍开 Prefetch，Amcache 仍在 `C:\Windows\AppCompat\Programs\`，SRUM 仍是 `SRUDB.dat`；但精简镜像与部分云镜像会整段缺失，别把"没有"直接当成清理证据，先确认该版本是否默认启用。
- **L3｜fsutil usn deletejournal 后重建**：仍然成立。删掉 USN 日志再重建后，`$J` 的 USN 从 0 重新计数，缺口两侧记录号不连续即是证据；`fsutil usn` 的子命令名在 Windows 11 上未变，`queryjournal` 仍能看当前 journal ID 与下一 USN。
- **L3｜容器层的 whiteout**：仍然成立。`docker commit` 后被删文件在下层仍在，`docker save` 解出的层里表现为 `.wh.` 前缀文件或 0:0 字符设备；Docker 27 与 28 加 overlay2 仍是这个语义，按层叠加还原才是正解，`docker diff` 的减号只是线索。
- **L3｜SSD 的 TRIM 与全零扇区**：仍然成立。ext4 的 `discard` 或定期 `fstrim` 会让删除块真正擦除，`icat` 返回全 0 表示"已被 TRIM"而不是"原始内容为 0"；结合 `$Bitmap` 状态与 TRIM 日志才能定性，这条常被误判成数据本来为空。
- **L4｜题型重心**：窗口收窄。2019 年前多为"抓一个 timestomp 特征"，2023 年后更多是"多层清理加交叉校验"——日志断档、执行痕迹缺失、容器层残留三者互证，单点特征已不足以定案，题面也常要求给出推理链而非一个结论。
- **验证**：先 `wevtutil qe Security /q:"*[System[(EventID=1102)]]" /c:5 /f:text` 看有无清日志记录，再 `fsutil usn queryjournal C:` 看 journal 是否被重建，最后用 `fls -o <偏移> image.dd` 加 `istat` 对比同一 inode 的 0x10 与 0x30 两组时间，三者一致才说明未被清理。

## 攻击链与解题流程

### Step 1：确认镜像类型与时间基准

> **目的**：先知道手上的东西是 E01、raw dd、VMDK 还是内存镜像，以及系统时区，否则后面所有时间比较都是错的。
> **命令**：`file image.*`；`ewfinfo image.E01`；`mmls image.dd`；`fsstat -o 2048 image.dd | head -30`。
> **失败分支**：`mmls` 找不到分区表说明是整盘加密或用了非 512 字节扇区，先 `xxd -l 512` 看有没有 `-FVE-FS-`（BitLocker）；E01 需先 `ewfmount` 或 `ewfexport` 转 raw，TSK 不能直接读。

### Step 2：建立"应有"基线

> **目的**：没有基线就无法判断"缺失"。基线来自系统版本、安装时间与运行时长。
> **命令**：`fsstat` 看 `$MFT` 起始与卷创建时间；注册表 `SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate`；`C:\Windows\Prefetch` 文件数。
> **失败分支**：安装时间也被改过时，退而用 `$LogFile` 与 `$Secure` 的内部时间戳做锚点——这两个几乎没人改得干净。

### Step 3：扫时间戳不一致

> **目的**：找出被 `SetFileTime` 动过的文件，优先看这些。
> **命令**：MFTECmd 导出 CSV 后按 `Created0x10 != Created0x30` 过滤；或用本文脚本对 `analyzeMFT` 输出做同样的比对。
> **失败分支**：整卷都是 0x10 与 0x30 相同，说明要么没被动过，要么用了 `SetMace` 这类工具连 FN 一起改——转去看 `$LogFile` 与 `$UsnJrnl` 的记录顺序。

### Step 4：查日志缺口

> **目的**：确认事件日志、USN、wtmp 是否在某时刻断档，断档点就是操作时间。
> **命令**：`EvtxECmd` 导全量 evtx 后按时间排序找空洞；`fsutil usn readjournal C:` 或在镜像上用 `usnjls`/`MFTECmd --fUsn`；Linux 侧 `last -F`、`journalctl --list-boots`。
> **失败分支**：日志整体被删（目录为空）时，用 `$MFT` 里 `.evtx` 的记录判断"曾经存在过"，再用 `$LogFile` 里的元数据操作记录还原删除时间。

### Step 5：从容器层/快照取回被"删除"的数据

> **目的**：应对"文件被删但镜像层/快照还在"这一类。
> **命令**：`docker save` 后逐层 `tar -tf`；VMDK 用 `qemu-nbd -r -c /dev/nbd0 disk.vmdk` 后挂载只读。
> **失败分支**：只有单层镜像且无快照时，回到文件系统层用 `fls -d -r` 列已删项，`icat` 逐个取；内容为全 0 则判定为 TRIM/全盘擦除，改从日志与注册表侧找旁证。

### Step 6：把结论写成时间线并交叉验证

> **目的**：单个痕迹都可能被伪造，三条独立证据指向同一时刻才算结论。
> **命令**：`log2timeline.py` + `psort.py -o l2tcsv`（见 `misc-log2timeline.md`），把 MFT、evtx、注册表、Prefetch 汇成一条时间线。
> **失败分支**：时间线自相矛盾（比如进程执行早于文件创建）时，优先怀疑时间戳被改而不是工具算错——回到 Step 3 用 0x30 属性重算。

---

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| 只改 mtime | 文件"很久没动"但内容新 | `SetFileTime` 只写 LastWriteTime | 0x30 与 ctime 不变，一比对即露 |
| 全字段伪造 | 四个时间全被写成同一值 | 脚本批量写 0x10 | `$FILE_NAME` 仍是真值 |
| 直写 MFT | 连 0x30 都被改 | `SetMace` 类工具，需先卸载卷 | `$LogFile` 里记录操作序列 |
| 时间戳整体平移 | 所有文件时间统一偏移 N 秒 | 批量脚本 | 偏移量在所有文件上一致，众数分析法 |
| 日志定向删除 | 只有 Security 日志空 | 删 `.evtx` 而非 `wevtutil cl` | 无 1102 事件，目录少文件才是信号 |
| USN 日志重建 | `$J` 从 0 开始 | `fsutil usn deletejournal` + `createjournal` | 缺口两侧 USN 不连续 |
| Prefetch 关闭 | 目录为空但系统正常 | 改 `EnablePrefetcher=0` 并重启 | 注册表值本身成为证据 |
| shell history 抑制 | `.bash_history` 不存在 | `unset HISTFILE` | 文件 mtime/权限仍可能留痕 |
| 容器层 whiteout | 镜像里文件消失但体积没变小 | `docker commit` 后未 squash | 逐层解包即见下层原件 |
| 快照回滚 | 当前盘干净、历史里有 | 挂载 `-snapshot` 盘 | 快照文件体积异常大也是信号 |
| TRIM 擦除 | `icat` 返回全 0 | SSD + `fstrim` | 全 0 与真空白无法区分，需旁证 |
| 内存痕迹清理 | 内存镜像里找不到进程 | 结束进程后 `Clear-RecycleBin` 之类 | 页文件与崩溃转储仍可能留残页 |
| 卷影副本删除 | `vssadmin list shadows` 为空 | `vssadmin delete shadows /all` | 删除操作本身写入 System 日志 |

---

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| MFTECmd | 1.2.x | 解析 `$MFT`/`$J`/`$Boot`，直接输出 0x10 与 0x30 两列时间 |
| analyzeMFT | 3.x | 纯 Python 解析 MFT 成 CSV，可离线改字段 |
| The Sleuth Kit | 4.12 | `fls`/`icat`/`istat`/`mmls`，跨平台文件系统取证主力 |
| EvtxECmd | 1.x | 批量解析 evtx，能识别被截断的 chunk |
| AmcacheParser | 1.x | 解析 `Amcache.hve`，输出 SHA1 与首次出现时间 |
| SrumECmd | 1.x | 解析 `SRUDB.dat`，还原每进程网络与 CPU 统计 |
| JLECmd | 1.x | 解析 Jump List 与 `AutomaticDestinations` |
| plaso / log2timeline | 2024.x | 多源汇成统一时间线 |

### SI/FN 不一致扫描（analyzeMFT 输出后处理）

```python
import csv, sys
from datetime import datetime

def parse_dt(s):
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s.strip(), fmt)
        except (ValueError, AttributeError):
            continue
    return None

def scan(path, min_delta=1.0):
    hits = []
    with open(path, newline="", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            # 列名随版本不同，按前缀匹配（需用 -h 核对实际列名）
            si = next((v for k, v in row.items() if k and k.lower().startswith("si_ctime")), None)
            fn = next((v for k, v in row.items() if k and k.lower().startswith("fn_ctime")), None)
            a, b = parse_dt(si or ""), parse_dt(fn or "")
            if not (a and b):
                continue
            d = abs((a - b).total_seconds())
            if d >= min_delta:
                hits.append((row.get("filename") or row.get("name"), a, b, d))
    hits.sort(key=lambda x: -x[3])
    print(f"{len(hits)} suspicious records")
    for name, a, b, d in hits[:40]:
        print(f"{d:9.3f}s  si={a}  fn={b}  {name}")
    return hits

if __name__ == "__main__":
    scan(sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 1.0)
```

判读：差值集中在**整秒**（如 3600.000、86400.000）几乎一定是人为平移；差值在毫秒级且分布随机是正常抖动。

### Linux 时间戳与 journal 交叉校验

```python
import subprocess, sys, json
from datetime import datetime, timedelta

def stat_of(p):
    out = subprocess.run(["stat", "-c", "%n|%W|%X|%Y|%Z|%i", p],
                         capture_output=True, text=True).stdout.strip()
    name, b, a, m, c, ino = out.split("|")
    f = lambda t: datetime.fromtimestamp(int(t)) if int(t) > 0 else None
    return dict(path=name, birth=f(b), atime=f(a), mtime=f(m), ctime=f(c), ino=ino)

def journal_hits(path, hours=48):
    out = subprocess.run(["journalctl", "--since", f"-{hours}h", "-o", "json", "--no-pager"],
                         capture_output=True, text=True).stdout
    hits = []
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg = e.get("MESSAGE") or ""
        if isinstance(msg, bytes):
            msg = msg.decode("utf-8", "replace")
        if path in msg:
            hits.append((e.get("__REALTIME_TIMESTAMP"), msg[:120]))
    return hits

def check(path):
    s, flags = stat_of(path), []
    if s["mtime"] and s["ctime"] and (s["ctime"] - s["mtime"]).total_seconds() > 1:
        flags.append("ctime > mtime：元数据后改，疑似 timestomp")
    if s["mtime"] and s["mtime"] > datetime.now() + timedelta(days=1):
        flags.append("mtime 在未来")
    if s["birth"] and s["mtime"] and s["mtime"] < s["birth"]:
        flags.append("mtime 早于 btime")
    j = journal_hits(path)
    print(f"== {path}\n   btime={s['birth']} mtime={s['mtime']} ctime={s['ctime']}")
    print(f"   journal 提及 {len(j)} 次")
    for ts, m in j[:5]:
        print(f"   {ts} {m}")
    for f in flags:
        print(f"   [!] {f}")
    return flags

if __name__ == "__main__":
    for p in sys.argv[1:]:
        check(p)
```

`stat -c %W` 在 ext4 上要内核与文件系统都支持 `btime` 才非 0，返回 0 表示"不知道"而不是"1970 年"。

### 日志缺口定位（evtx 时间空洞）

```python
import sys
from datetime import datetime
from Evtx.Evtx import Evtx                 # pip install python-evtx

def times(path):
    out = []
    with Evtx(path) as log:                # 遍历完整 chunk 里的 EventRecord
        for rec in log.records():
            out.append(rec.timestamp().strftime("%Y-%m-%dT%H:%M:%S"))
    return sorted(out)

if __name__ == "__main__":
    ts = times(sys.argv[1])
    print("records:", len(ts), "first:", ts[0] if ts else None, "last:", ts[-1] if ts else None)
    p = lambda s: datetime.strptime(s, "%Y-%m-%dT%H:%M:%S")
    gaps = [(a, b, (p(b) - p(a)).total_seconds()) for a, b in zip(ts, ts[1:])]
    for a, b, d in sorted((g for g in gaps if g[2] > 3600), key=lambda x: -x[2])[:10]:
        print(f"gap {d/3600:.1f}h  {a} -> {b}")
```

`python-evtx` 只能读完整 chunk；若解析到一半抛异常，说明末尾 chunk 被截断，这本身就是"文件被改过"的证据。

---

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 ctime 当创建时间 | 结论全反 | Linux `%Z` 是 inode 变更时间，创建时间是 `%W`(btime) |
| 时区未统一 | 时间线整体偏 8 小时 | 先确认镜像时区（`SYSTEM\...\TimeZoneInformation`），再统一转 UTC |
| 认为 crtime 不可改 | 漏掉直写 MFT 的样本 | 比对 0x30 与 `$LogFile` 记录 |
| 只看一个日志 | 漏掉定向清理 | wtmp/lastlog/auth.log 三处交叉 |
| 用 `last` 判断登录 | 被 `last -f` 改指向 | 直接 `utmpdump /var/log/wtmp` 看原始记录 |
| 把全 0 扇区当空白 | 误判为未使用 | 结合 `$Bitmap` 与 TRIM 状态 |
| 忽略 `$Bitmap` | 找不到被删簇 | `istat` 看文件的簇列表是否仍被标记占用 |
| 只看文件不看目录 | 漏掉 `$I30` 残留 | `fls -r` 含已删项，看孤儿索引 |
| docker 只看最终镜像 | 以为文件真没了 | `docker save` 逐层解包找 whiteout |
| 忘记 hive 的事务日志 | 注册表项"消失" | 检查 `.LOG1`/`.LOG2`，重放后可恢复旧值 |
| 假设 Prefetch 一定存在 | 把正常服务器当被清理 | Server 版默认关闭 Prefetch |
| 覆盖次数当绝对 | 认为 `shred -n 1` 必定不可恢复 | 机械盘上单遍覆盖有理论恢复可能（需实测） |

验证顺序：先固定时区 → 再建基线 → 再扫矛盾 → 最后写时间线。任何"缺失"结论都要能用第二条独立证据支撑，否则只是工具没读到。

---

## 进阶方向

- **`$LogFile` 与 `$UsnJrnl` 的差异取证**：前者记录元数据事务（含重做/撤销页），后者记录文件名级变更；两者对同一操作的记录时间差可用来判断是否为"批量脚本改时间"。
- **注册表 hive 事务日志重放**：`SYSTEM`/`SOFTWARE`/`NTUSER.DAT` 都有 `.LOG1`/`.LOG2`，未提交的旧值可从中恢复，是"删注册表项"最常见的破绽。
- **文件系统日志的对抗检测**：ext4 的 `jbd2` 日志、xfs 的 `log` 区都保留未提交事务；对手清 `auth.log` 但 `jbd2` 里仍有该 inode 的写记录。
- **时间线一致性约束求解**：把"进程执行必须晚于文件创建""登录必须早于进程启动"写成约束，用 SAT/线性规划找最小篡改集合，比人眼比对可靠。
- **反-反取证**：面对会主动清理的样本，改用外部证据（网络流量、EDR 遥测、上级 DNS 日志）绕开本机痕迹。

---

## 参考来源

1. [MITRE ATT&CK T1070: Indicator Removal](https://attack.mitre.org/techniques/T1070/) — 访问于 2026-12-08
2. [MITRE ATT&CK T1070.006: Timestomp](https://attack.mitre.org/techniques/T1070/006/) — 访问于 2026-12-08
3. [EricZimmerman/MFTECmd](https://github.com/EricZimmerman/MFTECmd) — 访问于 2026-12-08
4. [dkovar/analyzeMFT](https://github.com/dkovar/analyzeMFT) — 访问于 2026-12-08
5. [The Sleuth Kit documentation](https://www.sleuthkit.org/sleuthkit/docs.php) — 访问于 2026-12-08
6. [wevtutil — Windows Commands reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) — 访问于 2026-12-08
7. [fsutil usn — Windows Commands reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn) — 访问于 2026-12-08
8. [GNU Coreutils manual: shred invocation](https://www.gnu.org/software/coreutils/manual/html_node/shred-invocation.html) — 访问于 2026-12-08
9. [docker container commit](https://docs.docker.com/reference/cli/docker/container/commit/) — 访问于 2026-12-08
