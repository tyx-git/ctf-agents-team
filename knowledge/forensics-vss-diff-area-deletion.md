---
title: "CTF Forensics - VSS 删除与差异区清理"
categories: ["forensics"]
topics:
  - "VSS 差异区（store）与 catalog 的落盘布局"
  - "vssadmin、diskshadow、CIM 三条删除路径的痕迹差异"
  - "copy-on-write 旧块在空闲簇中的残留判据"
  - "系统保护注册表开关与 FilesNotToSnapshot 预清空"
  - "勒索前置行为链的时间线重建"
signals:
  - "`vssadmin list shadows` 为空但 System Volume Information 下有 GB 级 `{GUID}{3808876b-...}` 文件"
  - "Application 日志出现 Volsnap 源事件 25，且同时段快照消失"
  - "Security 4688 或 Sysmon EID 1 出现 `vssadmin.exe delete shadows /all /quiet`"
  - "catalog 文件 `{3808876b-c176-4e48-b7ae-04046e6cc752}` 仍在但 `vssadmin list shadows` 无条目"
  - "`$UsnJrnl:$J` 中 System Volume Information 出现 FILE_DELETE 或 DATA_TRUNCATION 记录"
  - "注册表 `SystemRestore` 下出现 `DisableSR=1`，且 `_restore{GUID}` 目录残留 RP 文件"
  - "卷偏移 0x1E00 的 VSS 卷头标识 GUID 仍在，与空 catalog 形成矛盾"
  - "`Control\\BackupRestore\\FilesNotToSnapshot` 被写入目标路径，快照始终不含该文件"
load_when: "镜像里快照列表为空但 System Volume Information 仍有大文件、或需要判断删除卷影副本的落盘后果与反推路径时加载"
---

# CTF Forensics - VSS 删除与差异区清理

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2/25H2、Windows Server 2008 R2 至 2025 的 NTFS 卷；ReFS 上的差异区语义不同，见进阶方向
> **最后更新**：2026-12-14
> **覆盖**：快照删除的四类入口、差异区与 catalog 的落盘语义、删除后 16 KiB 旧块的残留判据、勒索前置链与检测侧补洞
> **参考**：libvshadow 的 VSS 格式文档、Microsoft Learn 的 vssadmin/diskshadow/已移除功能页、CISA 勒索指南
> **边界**：只写"删除动作造成的证据缺口与反推"，快照创建/挂载/时间线重建见 `forensics-windows-vss`，空闲簇的通用雕复见 `forensics-file-carving`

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

先把"差异区文件在不在"与"快照能不能枚举"当成两个独立问题，再谈谁删了它。

| 看到 | 说明 |
| --- | --- |
| `vssadmin list shadows` 返回 No items found，但 `System Volume Information` 下有 GB 级 `{GUID}{3808876b-c176-4e48-b7ae-04046e6cc752}` | 快照条目被删而 store 文件未回收，旧块大概率还在 |
| catalog 文件 `{3808876b-c176-4e48-b7ae-04046e6cc752}` 存在但 `vssadmin list shadows` 为空 | catalog 被重写/条目清空，说明删除是"正常路径"而非直接删文件 |
| store 文件长度骤减到 KB 级或 0 | 差异区被 resize 上限淘汰，或被显式截断 |
| Application 日志有 Volsnap 源事件 25 | 差异区增长失败触发的**自动**删除，不能直接判人为 |
| 4688/Sysmon 1 出现 `vssadmin.exe delete shadows`，或 PowerShell 4104 出现 `Remove-CimInstance` | 人为删除，以此为时间锚点向前找目标文件 |
| `$UsnJrnl:$J` 里 System Volume Information 目录出现 `FILE_DELETE`(0x200) 或 `DATA_TRUNCATION`(0x4) | 文件系统层确认 store/catalog 被删被截 |
| 卷内偏移 0x1E00 的前 16 字节仍是 VSS 标识 GUID，而 catalog 无条目 | 卷头未被清理，是最抗删的"本卷用过 VSS"证据 |
| 注册表 `SystemRestore\DisableSR=1` 且 `_restore{GUID}` 目录只剩空壳 | 先禁用系统保护再删还原点，两步动作都要找时间证据 |
| `FilesNotToSnapshot` 下出现目标路径 | 预清空：目标文件从一开始就不进快照，删除动作发生在"生成之前" |
| 快照可枚举，但某个文件在所有快照里都不存在 | 要么被排除，要么文件创建晚于最新快照，先比对 InstallDate |

判据顺序建议：先确认差异区文件是否存在（离线 `fls` 最稳），再看快照枚举，最后把删除动作钉到 4688/USN 的时间轴上。三步顺序反了，很容易把"本来就没有系统保护"误判成"证据被销毁"。

## 核心知识点

### 卷头、catalog 与 store：必须同时看的三个对象

VSS 系统提供程序（system provider）把快照存在本卷上，共三个对象，缺一个就会得出错误结论：

| 对象 | 位置与命名 | 作用 | 删除后的残留 |
| --- | --- | --- | --- |
| VSS 卷头 | 卷内字节偏移 0x1E00，前 16 字节为标识 GUID 的落盘字节序 | 声明本卷使用 VSS，并指向 catalog | 通常不随快照删除而清零，是最稳的"用过 VSS"证据 |
| catalog | `System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}` | 快照索引，每个 catalog 块头也以该 GUID 起始 | 文件仍在，条目被清，长度可能不变 |
| store（差异区） | `System Volume Information\{GUID}{3808876b-c176-4e48-b7ae-04046e6cc752}` | copy-on-write 保存的**旧** 16 KiB 块 | 块被释放成空闲簇，字节不主动清零 |

关键方向：快照建立之后，对卷的**写操作**会先把被覆盖的旧块复制进 store，快照读到的就是这些旧块。所以 store 里躺着的是"修改或删除之前的内容"，这也解释了为什么删快照等于主动丢掉一份历史副本。删除动作只更新 catalog 与 `$Bitmap`，不负责把 16 KiB 块抹掉；能抹掉它的是后续分配（新文件写进来）或 `format`/`cipher /w` 这类整卷操作。

`cipher /w:C` 会写空闲空间，是少数能真正压掉差异区残留的常规命令，代价是它自己留下长时间、大范围写入的痕迹。

### 删除入口的四个面：命令、权限、日志

| 入口 | 典型写法 | 前置条件 | 主要痕迹 |
| --- | --- | --- | --- |
| vssadmin | `vssadmin delete shadows /for=C: /all /quiet` | 本地管理员，VSS 服务运行 | 4688 带命令行、Sysmon 1、Application 日志 |
| diskshadow | `diskshadow /s clean.dsh`，脚本内 `delete shadows all` | 管理员，脚本文件落盘 | 同上，外加脚本文件的 $MFT 记录与 Prefetch |
| WMI/CIM | `Get-CimInstance Win32_ShadowCopy \| Remove-CimInstance` | 管理员或远程 WMI 权限 | 4688 是 `powershell.exe`，WMI-Activity 默认只记提供程序注册/错误 |
| 存储层淘汰 | `vssadmin resize shadowstorage /maxsize=500MB` | 管理员 | `list shadowstorage` 的 Maximum 变小，无显式 delete 命令 |
| 注册表开关 | `DisableSR=1`、策略 `DisableSR` | 管理员 | 键值 + 还原点不再增长，`_restore{GUID}` 目录残留 |

第三、四行是最容易被漏掉的：一个把上限改小、靠 Volsnap 自动淘汰的攻击者，在进程日志里只有一条 `resize`，看起来完全无害；而 CIM 路径的命令行里根本没有 `vssadmin` 三个字，只按进程名匹配的检测规则会全部放行。

### 16 KiB 块粒度与"删了但没回收"的判据

store 以 16 KiB 块承载旧数据，每个块头 16 字节就是那个标识 GUID。这给出两个可直接落地的判据：

1. **对齐扫描**：按 16384 字节步长在空闲空间里找 GUID 块头，命中数 × 16 KiB 就是差异区数据量的下界。
2. **块头与内容分离**：命中块头不代表内容有用（块可能只写了一半），要结合 `$MFT` 里已删 store 文件的 runlist 判断哪些块曾有数据。

如果 store 文件本身还在、长度没变，只是 `vssadmin list shadows` 空了，那连雕复都不用做——直接 `icat` 把文件导出来，按 16 KiB 切块看块头即可。反过来说，store 文件已被删除时，`$MFT` 中该记录的 data run 仍然指向原簇号，这是把"块"与"文件"重新对上的唯一线索。

### 三角矛盾：catalog、store、卷头互相打脸时怎么读

| 矛盾形态 | 含义 | 下一步 |
| --- | --- | --- |
| catalog 在、条目 0、store 在且很大 | 走正常删除路径删了快照，差异区未回收 | 直接读 store，按 16 KiB 块提取 |
| catalog 在、store 已删、$Bitmap 对应位已清零 | 差异区块被释放成空闲簇 | 用块头扫描 + 已删 runlist 反查 |
| 卷头 0x1E00 无标识 GUID | 该卷从未启用 VSS，或卷头被覆写 | 若其它对象都在，则"卷头被覆写"本身就是更强的反取证证据 |
| store 长度从 GB 级骤降到 KB 级 | 被 `resize` 淘汰或被截断 | 查 `list shadowstorage` 历史值、Volsnap 25、USN 的 DATA_TRUNCATION |
| 快照可枚举但不含某文件 | `FilesNotToSnapshot` 排除，或文件晚于快照 | 查注册表排除列表与文件创建时间 |
| 快照存在但时间点很新 | 攻击者删完后系统又自动建了还原点 | 用 InstallDate 排序，只保留删除动作之前的快照 |

CTF 里最常出现的设定是第二行：出题人删了 store 文件，却忘了卷头与 `$MFT` 记录。只要镜像里有那一份 `$MFT`，簇号就能把内容捞回来。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `wmic shadowcopy delete`（Windows 7 至 11 23H2） | 一行删光所有快照，最经典的勒索前置动作 | Windows 11 24H2 起 WMIC 已从镜像移除（微软"已移除功能"页标注支持终止于 2026-08），旧镜像与 Server 2019 仍可用 |
| `vssadmin delete shadows`（Vista 至 Server 2025） | 主力路径，支持 `/all`、`/oldest`、`/shadow=` | 仍随系统提供，Server 2025 文档仍在列，未见移除计划 |
| `diskshadow /s`（Server 2008 起） | 脚本化批量删除，可绕开只匹配 `vssadmin.exe` 的规则 | 仍随系统提供，且默认无交互，适合无人值守 |
| `Get-CimInstance Win32_ShadowCopy \| Remove-CimInstance`（PS 3.0 起） | WMIC 消失后的等价替代 | 24H2 上已成主流写法，命令行里没有 vssadmin 字样 |
| 系统保护默认未启用（OEM/精简镜像） | 根本没有差异区，谈不上删除 | CTF 镜像常见；必须先验证再谈"销毁证据" |
| Defender 的 ASR/行为规则集 | 批量删除卷影副本可作为勒索行为信号被拦 | 规则随平台版本变化，具体规则名与 ID 未逐条验证 |
| ReFS v2 卷上的 VSS | 与 NTFS 的差异区实现不同 | 未验证，遇到 ReFS 镜像不要套用本文的块粒度结论 |

结论很直接：2026 年还把"攻击者一定用 wmic"写进题面的材料已经过时；反过来，只监控 `vssadmin.exe` 的检测面也会漏掉 diskshadow 与 CIM 两条路。

### 检测侧补洞：缺口之外还剩什么

删除动作再干净，也会在这几个层面留痕，按可靠性从高到低排：

1. **内核/服务层**：Volsnap 源事件 25（差异区无法增长导致快照被删）、VSS 源 8193/8194（VSS 报错）。自动删除与人为删除在这里分得开。
2. **进程层**：4688 需同时开启"审核进程创建"与命令行记录；否则退到 Sysmon 1、PowerShell 4104 脚本块、EDR 进程树。
3. **文件系统层**：`$UsnJrnl:$J` 的 `FILE_DELETE`(0x200)、`DATA_TRUNCATION`(0x4)、`CLOSE`(0x80000000) 组合；`$MFT` 中已删 store 记录的 data run 与 `$STANDARD_INFORMATION` 的 mtime（近似删除时刻）。
4. **注册表层**：`FilesNotToSnapshot`（预清空）、`DisableSR`（先禁用）、`BackupRestore` 下的备份排除项。
5. **内容层**：空闲簇 16 KiB 块头命中、store 内嵌的明文路径、`$LogFile` 中的截断事务。
6. **旁证层**：备份目标、其它卷上的快照、pagefile/hiberfil 中的文件内容碎片、虚拟化层快照。

时间线才是最终产出：把"删目标文件"和"删快照"排先后。若先删文件后删快照，快照里还留着该文件的旧块，删快照反而把唯一副本一起毁了；若先删快照再删文件，两份证据同时消失，缺口最大——这个顺序本身就是攻击意图的证据。

## 攻击链与解题流程

### Step 1 确认差异区存在与规模

**目的**：先回答"有没有差异区、多大、属于哪个卷"，避免把"没有系统保护"当成"证据被销毁"。

**命令**：

```powershell
vssadmin list shadowstorage
vssadmin list shadows
Get-CimInstance Win32_ShadowCopy | Select-Object ID, VolumeName, InstallDate
```

离线镜像上直接看目录（不要挂载写回）：

```bash
fls -o 2048 -r image.dd "System Volume Information" | head -40
```

**失败分支**：

- `list shadowstorage` 报 No items found 但 SVI 下有 `{GUID}{3808876b-...}`：差异区还在，catalog 空，直接跳 Step 4。
- 主机上 SVI 拒绝访问：改用离线镜像 + `fls`；为读目录去改 ACL 会动 ctime，等于自己破坏证据。
- 镜像里连 SVI 都没有：该卷从未启用系统保护，转 Step 3 找"禁用"动作，别继续找删除记录。

### Step 2 把快照对象映射到落盘文件

**目的**：建立 catalog 条目与 store 文件的对应，确定"哪个 store 属于被删的那一批快照"。

**命令**：

```bash
vshadowinfo -v image.dd
vshadowmount image.dd /mnt/vss
ls -l /mnt/vss
```

Windows 侧等价动作：

```text
diskshadow
list shadows all
```

**失败分支**：

- `vshadowmount` 挂载失败（镜像稀疏或 libvshadow 版本旧）：只用 `vshadowinfo` 读元数据，再用 `fls` 手工核对文件名。
- 快照枚举为空但 store 文件在：按文件大小与 mtime 排序，mtime 最接近删除动作的那个就是最后写入的差异区。
- catalog 与 store 的 GUID 对不上：可能被跨卷复制或做过 transportable 导入，把矛盾写进结论，不要强行配对。

### Step 3 锚定删除动作的时间

**目的**：把"谁在何时删了什么"钉到时间线上，给后续内容恢复一个下界。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} |
  Where-Object { $_.Message -match 'vssadmin|diskshadow|ShadowCopy' } |
  Select-Object TimeCreated, Message | Format-List
wevtutil qe Application "/q:*[System[Provider[@Name='Volsnap']]]" /f:text /c:20
```

**失败分支**：

- 4688 没有命令行（只开了审核但没开命令行记录）：退到 Sysmon 1、4104、EDR 进程树，或直接用 USN 的删除时间。
- `$UsnJrnl` 被 `fsutil usn deletejournal` 清过：改用 `$LogFile` 与 `$MFT` 的 mtime 交叉，精度会掉到秒级。
- Security 日志被清（1102）：1102 事件本身就是反取证证据，记下来继续，不要停在"日志没了"。

### Step 4 从空闲簇与残留 store 取回旧块

**目的**：在"快照已删"的镜像上，把差异区里的旧内容捞出来。

**命令**：

```bash
blkls -o 2048 image.dd > free.bin
python vss_block_scan.py image.dd
foremost -t all -i image.dd -o out/
strings -a -n 8 free.bin | grep -i -E "Users|Desktop|flag|\.docx?|\.zip"
```

**失败分支**：

- 空闲簇已被写满（攻击者用大文件覆盖）：块头命中为 0，转 Step 5，改用其它卷快照、备份、pagefile。
- 只捞到孤立的 16 KiB 块、没有文件头：用 `$MFT` 里已删 store 记录的 data run 反查簇号，按 VCN 顺序拼接。
- store 被截断到 0：只剩零散块头，不要在结论里写"数据仍完整"。

### Step 5 三角校验并写结论

**目的**：用卷头、catalog、store、注册表、USN 五方一致性给出可辩护的结论，而不是一句"删干净了"。

**命令**：

```bash
istat -o 2048 image.dd 5
fsstat -o 2048 image.dd | head -30
fls -o 2048 -d -r image.dd | grep -i "System Volume Information"
```

结论矩阵模板：

```text
缺口结论             | 支撑证据                          | 反证/改判条件
快照被人为删除       | 4688 + catalog 空 + store 残留    | 出现 Volsnap 25 则改判自动删除
目标文件曾进过快照   | store 块内命中路径字符串          | FilesNotToSnapshot 含该路径则改判从未入快照
差异区被整体回收     | store 长度≈0 且 $Bitmap 无占用    | 空闲簇仍命中块头则只是释放未清零
```

**失败分支**：

- 五方证据互相矛盾：保留矛盾矩阵，不要"投票"选一个；CTF 里矛盾点常常就是 flag 藏身处。
- 结论依赖 mtime：先确认没被 `timestomp` 改过——`$STANDARD_INFORMATION` 与 `$FILE_NAME` 两处时间对照，NTFS 粒度 100 ns。
- 只拿到逻辑镜像（非物理）：0x1E00 卷头与空闲簇都可能缺失，必须降级为"仅凭事件与 MFT 记录"的结论。

## 常见变体与绕过

1. **只缩上限、不显式删除**：`vssadmin resize shadowstorage /maxsize=500MB` 让 Volsnap 自动淘汰最旧快照，进程日志里只有一条 resize，没有 delete。
2. **diskshadow 脚本模式**：`diskshadow /s clean.dsh`，脚本文件本身落盘进 `$MFT`；只匹配 `vssadmin.exe` 的规则全部放行。
3. **CIM 静默删除**：`Get-CimInstance Win32_ShadowCopy | Remove-CimInstance`，24H2 起取代已移除的 wmic，命令行里没有任何敏感字符串。
4. **先禁用再删**：`DisableSR=1` 加删除 `_restore{GUID}`，快照消失且系统不再自动生成新的，缺口被"冻结"。
5. **预清空**：把目标路径写进 `FilesNotToSnapshot`，之后生成的快照天然不含它——删除动作发生在"生成之前"，日志里查不到删除。
6. **覆盖式回收**：删快照前后用大文件写满卷，把空闲簇里的旧 16 KiB 块压掉；代价是自身留下海量 USN 与 SMART 写入计数。
7. **直接动 store 文件**：停 VSS 服务后删除或截断 `{GUID}{GUID}`；句柄占用常让操作失败，而 7036 服务状态变更会暴露这次尝试。
8. **卷级重来**：格式化或重分区，`$MFT` 重建，但旧 MFT 记录与 `$MFTMirr`、备份引导扇区可能残留，仍能捞回文件名。
9. **虚拟化层删除**：VMware/Hyper-V 的宿主快照删除在客体镜像里完全不可见，只能查宿主侧审计，属于"证据在镜像之外"的缺口。
10. **备份一起清**：`wbadmin delete catalog` 或删除 Windows Backup 目标，把"另一份证据"同步消灭；这一步通常与 4、7 组合出现。

## 工具与脚本模板

| 工具 | 用途 | 关键点 |
| --- | --- | --- |
| `vssadmin` | 枚举、删除、改上限 | `list shadows`、`list shadowstorage`、`delete shadows /all /quiet` |
| `diskshadow` | 脚本化 VSS 操作 | 交互式与 `/s script.dsh` 两种模式，`delete shadows all` |
| `Get-CimInstance Win32_ShadowCopy` | WMIC 移除后的替代 | 24H2 上最稳的枚举/删除路径 |
| `fsutil usn readjournal` | 读 USN 日志 | 需要管理员；注意 deletejournal 会把历史清空 |
| `fls` / `istat` / `icat` | 按 MFT 枚举与取数 | `-o` 给分区偏移，路径含空格要引号 |
| `tsk_recover` | 批量导出未分配文件 | 默认只导未分配，`-e` 才导全部 |
| `vshadowinfo` / `vshadowmount` | 独立解析 VSS | libvshadow，跨平台，不依赖 Windows 服务 |
| `blkls` | 导出空闲空间 | 与 16 KiB 块对齐后再扫 |
| `foremost` / `scalpel` | 签名雕复 | 对无完整文件头的差异区块效果有限 |
| `bulk_extractor` | 特征批量提取 | 路径、URL、压缩包特征，适合先做粗筛 |
| `MFTECmd` / `EvtxECmd` | 解析 MFT 与 EVTX | 输出 CSV，便于与 USN 对齐 |
| `plaso` / `log2timeline` | 多源时间线 | 把 4688、Volsnap、USN 合成一条轴 |

只读扫描脚本（不写回镜像，按 16 KiB 对齐找 VSS 块头）：

```python
#!/usr/bin/env python3
"""只读：在原始镜像中定位 VSS 卷头与 store 块头，不修改任何字节。

卷头前 16 字节为标识 GUID 3808876b-c176-4e48-b7ae-04046e6cc752 的混合端序落盘形式。
"""
import sys

VSS_ID = bytes.fromhex("6b880838" "76c1" "484e" "b7ae04046e6cc752")


def read_at(f, off, n):
    f.seek(off)
    return f.read(n)


def main(path):
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        print("镜像大小: %d 字节 (%d 扇区)" % (size, size // 512))

        hdr = read_at(f, 0x1E00, 512)
        print("0x1E00 卷头标识匹配: %s" % (hdr[:16] == VSS_ID))

        hits, step = [], 16 * 1024
        for off in range(0, max(0, size - 16), step):
            if read_at(f, off, 16) == VSS_ID:
                hits.append(off)

        print("16 KiB 对齐块头命中: %d 个，下界约 %.1f MiB"
              % (len(hits), len(hits) * 16 / 1024))
        for off in hits[:10]:
            tail = read_at(f, off + 16, 32)
            print("  0x%012x  %s" % (off, tail.hex()))

        if not hits:
            print("未命中：要么差异区已被覆盖，要么块不在 16 KiB 边界上，先复核卷头")


if __name__ == "__main__":
    main(sys.argv[1])
```

脚本只做三件事：验证卷头、按固定步长扫块头、打印命中位置的前 32 字节供人工判断块类型。所有读操作都用 `"rb"`，不落盘、不改 atime 以外的任何元数据（离线镜像上连 atime 都不会变）。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把"快照为空"当成"没有差异区" | `list shadows` 空，SVI 里却有 GB 级 store | 离线 `fls`/`ls -l` 直接看 SVI，不看枚举结果 |
| 把 Volsnap 25 的自动删除判成人为 | 有事件但 4688 里找不到删除命令 | 先查 4688/4104；自动删除不会有对应进程记录 |
| 认为释放的块内容会被清零 | 空闲簇里直接读回明文路径 | `blkls` + `strings`，或用本卡脚本扫块头 |
| 在 live 系统上读 SVI | 读操作更新 atime，改 ACL 会动 ctime | 一律离线镜像；必要时用 `fls` 绕开 ACL |
| 只做雕复、不看 `$MFT` | 捞不到完整文件，漏掉文件名与时间 | `fls -d` 找 `<entry deleted>` 的 store 记录 |
| 按 4 KiB 对齐扫差异区 | 块头命中率异常低 | 用 16384 步长；先验证 0x1E00 卷头是否匹配 |
| 只查 C 盘快照 | 数据盘或其它卷的快照完好 | `vssadmin list shadows` 不带 `/for`，逐卷比对 |
| 直接采信文件 mtime | `timestomp` 只改了一处时间 | 对照 `$FILE_NAME` 时间与 USN 记录时间 |

## 进阶方向

- ReFS v2 的 VSS 与块克隆：差异区语义与 NTFS 不同，删除后的残留判据需要重测（未验证）。
- Transportable shadow copy：`.cab` 元数据可导入分析机继续枚举，源机删除快照不影响这份副本。
- 内存取证：Volsnap 设备对象与差异区位图驻留池内存，或可恢复"已删快照"的元数据（未验证）。
- `$LogFile` 中 store 截断的事务记录：比 `$UsnJrnl` 更抗清除，值得单独做解析（未验证）。
- 云与虚拟化快照：AWS EBS、Azure Disk 的 snapshot delete 在 Activity Log 中留有调用者与时间字段。
- 规模化时间线：把 4688、Volsnap、USN 三源合成一条轴，自动标注"缺口窗口"。

## 参考来源

- [vssadmin | Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin) （访问于 2026-12-14）
- [Diskshadow | Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskshadow) （访问于 2026-12-14）
- [Features and functionality removed in Windows client | Microsoft Learn](https://learn.microsoft.com/en-us/windows/whats-new/removed-features) （访问于 2026-12-14）
- [Attack surface reduction rules reference | Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) （访问于 2026-12-14）
- [libvshadow - Volume Shadow Snapshot format](https://github.com/libyal/libvshadow) （访问于 2026-12-14）
- [Volume Shadow Copies cheat sheet | windowsforensics.app](https://windowsforensics.app/en/artifacts/volume-shadow-copies) （访问于 2026-12-14）
- [StopRansomware Guide | CISA](https://www.cisa.gov/stopransomware/ransomware-guide) （访问于 2026-12-14）
- [SP 800-86 Guide to Integrating Forensic Techniques into Incident Response | NIST](https://csrc.nist.gov/pubs/sp/800/86/final) （访问于 2026-12-14）
