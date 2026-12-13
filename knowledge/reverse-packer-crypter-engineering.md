---
title: "CTF Reverse - Packer/Crypter 工程与检测对抗"
categories: ["reverse"]
topics:
  - "packer stub 四段结构"
  - "OEP 定位与跳转原语"
  - "IAT 重建与基址重定位"
  - "区段合并与熵预算"
  - "白加壳与 Authenticode 时序"
signals:
  - "节区熵 > 7.4 且该节带 IMAGE_SCN_MEM_EXECUTE"
  - "导入表只剩 LoadLibraryA/GetProcAddress 两个解析入口"
  - "AddressOfEntryPoint 落在最后一个节且该节可写可执行"
  - "Detect It Easy 报 Packer: UPX 但 upx -d 报 CantUnpackException"
  - "Sysmon EID 10 GrantedAccess=0x1FFFFF 指向同用户进程"
  - "进程启动 200 ms 内出现 PAGE_EXECUTE_READWRITE 分配随后改为 PAGE_EXECUTE_READ"
  - "OptionalHeader.TimeDateStamp=0 而资源版本信息里仍有 2024 年日期"
  - "嵌入签名有效但节区熵 7.9 且导入表为空"
load_when: "样本出现高熵可执行节、导入表极简、OEP 落在末节或运行期 RWX 分配等特征，需要判断它属于 packer 还是 crypter、在当前 Windows 10/11 版本下还能否存活、以及如何复现与验证时加载"
---

# CTF Reverse - Packer/Crypter 工程与检测对抗

> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/ 24H2（26100）；UPX 4.2.x；VMProtect 3.8.x；Themida 3.x；Detect It Easy 3.09+。ELF 侧仅作对照（Ubuntu 22.04/24.04，UPX 同版本）。
> **最后更新**：2026-12-13
> **覆盖**：stub 四段结构、OEP 定位与跳转、IAT 重建、区段合并与熵预算、白加壳的签名时序、静态/内存/事件三层检测判据。不含"如何识别一个壳"的逆向流程，那部分见 `reverse-anti-analysis.md`。
> **参考**：Microsoft PE 规范（2024 修订）、Detect It Easy 规则库、Sysmon 15 事件文档、UPX 官方手册。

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

拿到一个"看起来加了东西"的 PE，先按下面的表把可观察量记下来，再决定走 dump、走离线解密还是走重写。每一行都是能在 30 秒内跑出来的判据，不要凭"感觉像 UPX"下结论。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 各节熵 > 7.4 且该节 `Characteristics` 含 `0x20000000` | 加密/压缩数据段被标成可执行，典型壳节 | 记录节区间，准备内存 dump 后按页比对 |
| `NumberOfSections ≤ 3`，某节 `VirtualSize` 远大于 `SizeOfRawData` | 运行时展开的宿主节（如 `.upx0`） | 在 `SizeOfRawData` 处下断，抓写入 |
| 导入 DLL 数 = 1（只 kernel32/ntdll），函数数 ≤ 4 且都是 `LoadLibraryA`/`GetProcAddress` | stub 自解析 API，隐藏真实导入 | hook `GetProcAddress` 记录解析序列 |
| `AddressOfEntryPoint` 落在最后一节的尾部 | 壳代码在末节，OEP 在展开后 | 单步/硬件断点跟到 `jmp eax` 类原语 |
| `DllCharacteristics` 缺 `0x0040`（DYNAMIC_BASE）而 `ImageBase` 固定 `0x400000` | 壳关掉 ASLR 方便固定地址重定位 | 检查 `.reloc` 是否被删 |
| `TimeDateStamp == 0`，或与资源版本/签名时间差 > 1 年 | 时间戳被抹掉或伪造 | 与 `signtool verify` 输出比对 |
| 磁盘 `.text` 与内存同 RVA 字节不同 | 自解密/自修改 | dump 后做字节 diff，定位解密区间 |
| 运行期 `VirtualAlloc` → `memcpy` → `VirtualProtect` 三连 | 一阶段 loader | 在 `memcpy` 返回处取 buffer 前 0x200 字节 |
| Sysmon EID 10 `GrantedAccess=0x1FFFFF`/`0x143A` | 跨进程写内存（注入/挖空） | 关联 EID 25 的 tampering 记录 |
| 签名有效但文件属性、版本资源与行为矛盾 | 白加壳或签名窃取 | `signtool verify /pa /all` + 手工核 Subject |

补充两条经验：UPX 加过的样本 `upx -d` 在 4.x 上对"改过版本号/加过 overlay"的文件直接失败，报 `CantUnpackException: version mismatch`，这本身就是一个信号——它是被改过的 UPX，而不是原版。另一个信号是节名：`.text` 里装高熵数据、或 `.data` 被标成可执行，都是"人工安排过的节表"。

## 核心知识点

### packer 与 crypter 的分工，以及 stub 的四段结构

packer 的核心动作是**压缩**：把原始 PE 压成 blob，运行时解压到内存；crypter 的核心动作是**加密**：不追求体积，只追求静态特征消失和内存扫描难命中。商业产品常把两者叠在一起（VMProtect 是虚拟化 + 压缩，Themida 是加密 + 反调试），所以判断时不要问"这是哪个壳"，要问"它在哪一层做了变换"。

无论哪种，stub 都逃不开四段，只是顺序可能被打乱：

1. **API 定位段**：不调用 `LoadLibrary`，靠 PEB 遍历拿 `kernel32` 基址。x64 路径是 `gs:[0x60]` → PEB，`PEB+0x18` = `Ldr`，`Ldr+0x20` = `InMemoryOrderModuleList`，`LDR_DATA_TABLE_ENTRY.DllBase` 在 `+0x30`、`BaseDllName` 在 `+0x58`；x86 对应 `fs:[0x30]`、`PEB+0x0C`、`Ldr+0x14`、`DllBase +0x18`、`BaseDllName +0x2C`。这两个偏移在 Win10 22H2 到 Win11 24H2 上稳定，改动会直接打断整个 loader 生态，所以可用性高。
2. **解密段**：key 可能来自嵌入常量、`.rsrc` 里的"图标"、远程配置或环境变量。算法从 XOR 循环到 ChaCha20 都有；逐 4096 字节页处理，页尾不足补随机。
3. **映射修复段**：按 `SizeOfRawData`/`VirtualSize` 把节拷贝到目标地址，处理基址重定位（Type 3 `IMAGE_REL_BASED_HIGHLOW`、Type 10 `IMAGE_REL_BASED_DIR64`），再重建 IAT。
4. **跳转段**：恢复寄存器与栈，用 `push oep_rva; ret` 或 `jmp [rsp]` 进入原程序。这一步是 CTF 里最常见的断点位置，因为 `ret` 前后的 `popad`/`popfq` 模式极易识别。

改 PE 头要用到的偏移全部集中在 NT 头附近，记这一张表就够：

| 字段 | 偏移（相对 e_lfanew） | 说明 |
| --- | --- | --- |
| `e_lfanew` | 0x3C（DOS 头内） | NT 头起点，必须是 4 的倍数 |
| `NumberOfSections` | +0x06 | 2 字节，改节表数量必须同步改这里 |
| `SizeOfOptionalHeader` | +0x14 | 2 字节，PE32 通常 0xE0，PE32+ 通常 0xF0 |
| `AddressOfEntryPoint` | +0x18+0x10 | OptionalHeader 从 `e_lfanew+0x18` 起 |
| `ImageBase` | +0x18+0x1C（PE32）/ +0x18+0x18（PE32+） | 壳常用固定基址 |
| `SizeOfImage` | +0x18+0x38（两种格式相同） | 必须按 `SectionAlignment` 向上取整 |
| `CheckSum` | +0x18+0x40 | 不参与 Authenticode 摘要 |
| `DllCharacteristics` | +0x18+0x46 | `0x0040` ASLR、`0x0100` NX、`0x0400` CFG |
| 节表项 | `e_lfanew+0x18+SizeOfOptionalHeader` | 每项 40 字节，`Characteristics` 在 +0x24 |

### 区段合并、对齐与头部自洽

把三个节合成一个听起来简单，实际上有三个约束同时成立才不会被 `ntdll!LdrpMapViewOfSection` 拒掉：

- `SizeOfImage == AlignUp(last.VirtualAddress + last.VirtualSize, SectionAlignment)`，其中 `SectionAlignment` 一般 `0x1000`、`FileAlignment` 一般 `0x200`，且必须满足 `FileAlignment ≤ SectionAlignment ≤ 64 KB`。
- `SizeOfHeaders == AlignUp(e_lfanew + 0x18 + SizeOfOptionalHeader + 40 × NumberOfSections, FileAlignment)`。只改节数不改这里，加载器会读越界的节表项。
- 每个节的 `PointerToRawData` 必须是 `FileAlignment` 的整数倍；`SizeOfRawData` 必须是 `FileAlignment` 的整数倍（允许为 0，如 `.bss`）。

校验不通过时的用户态返回值很好认：`0xC000007B`（`STATUS_INVALID_IMAGE_FORMAT`）多半是 OptionalHeader 大小或节表越界；`0xC0000142`（`STATUS_DLL_INIT_FAILED`）说明映射成功但重定位/IAT 修坏了；`0xC000001D` 是执行到非法指令，通常是解密偏移错了半个页。

节特性位的常见组合只有几种，其余都算可疑：`0x60000020`（代码，可读可执行）、`0x40000040`（已初始化数据）、`0xC0000040`（可读写数据）、`0xE0000020`（代码 + 可写可执行，壳的典型）。Detect It Easy 与 PE-bear 都会把 `0x20000000 | 0x80000000` 标黄。

### 运行期解密与内存布局

一阶段 loader 在 Win10/11 上的最小动作序列是固定的，检测引擎就是靠这个序列的"次序异常"抓人：

```c
// 概念序列，参数写成常量便于对照 ETW/Sysmon 的字段
LPVOID p = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); // 0x3000, 0x04
memcpy(p, blob, size);
// 逐页解：page_size 4096，key 用 hkdf(seed, page_index) 派生
VirtualProtect(p, size, PAGE_EXECUTE_READ, &old); // 0x20
FlushInstructionCache(GetCurrentProcess(), p, size);
((void(*)(void))p)();
```

为什么强调 RW→RX 两跳而不是直接 RWX：`PAGE_EXECUTE_READWRITE`（`0x40`）的首次分配是 Defender 行为监控与多数 EDR 的硬规则，命中率接近 100%；RW 分配 + 写入 + 改保护则是"正常的 JIT 行为"，误报空间大得多。代价是多一次 `VirtualProtect` 调用，会被 EDR 记录成可关联事件。

内存布局上，blob 头部通常带一个自定义头，CTF 里经常直接可读：`magic`（`0x4B434150` 即 `PACK`）、版本、原始 `SizeOfImage`、`OEP` 的 RVA、重定位表偏移、IAT 描述符偏移。dump 出内存后先读这 0x200 字节，比逆 stub 快一个数量级。

反 dump 的常见做法是把已解密的页改回 `PAGE_NOACCESS`，执行时靠 `AddVectoredExceptionHandler` 注册的 VEH 按需解密。表现是：`pe-sieve` 能看到 `MEM_IMAGE` 区域但内容是空的/全 0，而进程还在正常跑。识别方法是给 `NtProtectVirtualMemory` 下断点统计保护位翻转次数，正常程序个位数，壳会到几百次。

### 熵预算与多态/变形引擎

香农熵按 8 位符号统计时，随机数据落在 7.95–8.00；deflate 压缩后的代码段通常 7.10–7.60；`.rsrc` 里塞 PNG 也能到 6.9–7.5，所以"高熵"不等于"加密"，要结合节的 `Characteristics` 和相邻节的 magic 一起看。

一个必须知道的事实：**加密不降熵**。先压缩再加密，blob 的熵仍然是 ≈8.0，因为加密输出对密钥随机。要压住整体熵，只有两条路——用压缩壳（UPX 类，熵停在 7.2–7.6），或者分片：加密体只占小部分文件体积，其余用"看起来像数据"的结构化填充（ASCII 表、重复的 PE 资源、base64 文本）把全局熵拉到 7.0 附近。有些引擎按"整文件熵"打分，这条有意义；按"单节熵"打分的引擎，就只能靠改节名和特性位躲。

多态引擎的工程约束不在"变形多花哨"，而在"每次变形后仍能跑"：指令替换（`xor eax,eax` ↔ `sub eax,eax` ↔ `push 0; pop rax`）、垃圾字节（`xchg ax,ax`、双字节 `nop` 变体、恒假分支）、跳转链重排。膨胀率控制住 15% 以内，否则体积本身变成特征。检测侧对应的是相似度聚类：ssdeep/TLSH 对 stub 复用度高的样本一抓一串，所以换壳不如换 stub 编译器/混淆配比。

### 白加壳：签名与加壳的先后顺序

Authenticode 的摘要覆盖"除三处之外的全部文件字节"：`CheckSum` 字段（`OptionalHeader+0x40`）、证书表目录项（DataDirectory 第 5 项，PE32 在 `OptionalHeader+0x60+4×4`、PE32+ 在 `OptionalHeader+0x70+4×4`）、以及被追加在文件末尾的证书 blob 本身。所以：

- **先改后签**可以：packer 跑完、节表改完，再 `signtool sign`。
- **先签后改**只允许动那三个被排除的位置。改任何一个节字节，`signtool verify /pa` 都会报 `0x80096010`（`TRUST_E_BAD_DIGEST`），Windows 在加载时会退回"未签名"路径，SmartScreen 直接弹红。
- 追加 overlay（`SizeOfHeaders` 之后、证书之前）同样在摘要覆盖范围内，改了就破坏摘要；很多扫描器只校验到 `SizeOfRawData` 末，于是出现"加壳后签名还能过某些扫描"的错觉。以 `signtool /pa` 为准。

白加壳的工程价值在于：证书主体 + 版本资源 + 签名时间三者自洽时，静态引擎会给一个很低的分数；但行为/内存层不受签名影响。检测侧的交叉判据是"签名时间晚于 `TimeDateStamp` 数年"、"`OriginalFilename` 与证书主体行业不符"、"签名有效但节熵 7.9 且导入表 ≤4 项"。

### 检测侧：静态、内存、事件三层

| 层 | 判据 | 复现命令 |
| --- | --- | --- |
| 静态 | 节熵/节名/导入表/EP 位置/时间戳/Rich header 校验 | `diec.exe sample.exe`、`pefile` 遍历节表 |
| 静态 | 签名有效性与摘要 | `signtool verify /pa /all sample.exe` |
| 内存 | 未映射的可执行页、RWX、IAT 指向堆 | `pe-sieve64.exe /pid N /shellc /data 3` |
| 内存 | 页哈希与磁盘镜像不一致 | `pe-sieve /dmode 3`（compare mode） |
| 事件 | 进程创建 + 命令行 + 哈希 | Sysmon EID 1，`Hashes=IMPHASH=...` |
| 事件 | 加载未签名模块 | Sysmon EID 7，看 `Signed`/`Signature` 字段 |
| 事件 | 跨进程写 / 远程线程 | Sysmon EID 8、EID 10（`GrantedAccess=0x1FFFFF`） |
| 事件 | 进程挖空 | Sysmon EID 25，`Type=Image is locked for writing` |
| ETW | 内存分配/保护变更；高危内核事件 | `Microsoft-Windows-Kernel-Process` `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`；`Microsoft-Windows-Threat-Intelligence` `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`（需 ELAM 签名消费者） |

`Threat-Intelligence` 那个 provider 只有拿到微软签名的 ELAM 驱动才能订阅，普通用户态工具挂不上——这也是为什么"用 ETW 直接看内存分配"在自建实验环境里往往失败，得退到 Sysmon + `Kernel-Process`。

## 攻击链与解题流程

### Step 1 静态测绘：先给样本定性

**目的**：在没有运行样本的前提下，拿到节区、熵、导入、EP、时间戳五个量，判断是压缩壳、加密壳还是"只是被人工改过节表"。

**命令**：

```bash
python3 - <<'PY'
import pefile
pe = pefile.PE("sample.exe", fast_load=False)
oh, fh = pe.OPTIONAL_HEADER, pe.FILE_HEADER
print("machine=%04x sections=%d ep=%#x base=%#x image=%#x dllchar=%#x ts=%d"
      % (fh.Machine, fh.NumberOfSections, oh.AddressOfEntryPoint,
         oh.ImageBase, oh.SizeOfImage, oh.DllCharacteristics, fh.TimeDateStamp))
ep_sec = pe.get_section_by_rva(oh.AddressOfEntryPoint)
print("ep_section=%s" % ep_sec.Name.rstrip(b"\x00").decode(errors="replace"))
for s in pe.sections:
    print("%-8s va=%#08x vsz=%#08x raw=%#08x ptr=%#08x ent=%.2f ch=%#x"
          % (s.Name.rstrip(b"\x00").decode(errors="replace"), s.VirtualAddress,
             s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData,
             s.get_entropy(), s.Characteristics))
print("dlls=%s" % [d.dll.decode() for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])])
PY
```

**失败分支**：报 `pefile.PEFormatError: 'DOS Header magic not found'` 说明拿到的不是 PE 头（可能是 dump 片段或 overlay），先 `xxd -l 64` 找 `MZ` 的真实偏移；`fast_load=False` 下抛 `AttributeError: 'PE' object has no attribute 'DIRECTORY_ENTRY_IMPORT'` 说明导入目录本身被抹，改用 RVA 手工解析 `DataDirectory[1]`，这本身就是"stub 自解析 API"的强证据。

### Step 2 内存 dump 与 OEP 定位

**目的**：在解密完成后、OEP 跳转前后抓一份完整镜像，供离线比对。优先用 `pe-sieve` 的按需 dump 而不是全量 `procdump`，前者会重建 PE 头并给出可疑区域清单。

**命令**：

```powershell
$p = Get-Process sample -ErrorAction Stop
& .\pe-sieve64.exe /pid $p.Id /out "$env:TEMP\psieve" /shellc /data 3 /dmode 3
Get-ChildItem "$env:TEMP\psieve" -Recurse -File | Select-Object FullName, Length
# 需要完整镜像再做一次全量 dump 对照
& .\procdump64.exe -ma -accepteula $p.Id "$env:TEMP\full.dmp"
```

**失败分支**：`PID ... not found` 说明样本启动即退（多数壳会 self-delete），改用 `procdump -ma -e 1 -x` 在创建瞬间抓；输出目录为空且退出码 0，说明被反 dump 拦了（页被改回 `PAGE_NOACCESS`），退到调试器里在 `NtProtectVirtualMemory` 下断点，记录每次 `NewProtect` 再逆序 dump。

### Step 3 离线复现解密原语

**目的**：把 stub 的解密算法抽成独立脚本，把 blob 解成明文，验证结论而不是"看着像解密"。

**命令**：

```powershell
# blob 从 Step 2 的 dump 中按 PE 头/RVA 截取；key 先假设为嵌入常量
python -X utf8 .\unpack_audit.py --pe .\sample.exe --section-index 3 `
       --dump-section .\blob.bin --algo xor --key-hex 5A3F1C --out .\dec.bin
python -c "import collections,math;d=open('dec.bin','rb').read();n=len(d);print('H=%.3f'%(sum(-c/n*math.log2(c/n) for c in collections.Counter(d).values())))"
```

**失败分支**：解出来仍是 7.99 且 `xxd -l 16` 看不到 `MZ`，说明 key 不是硬编码——去 `.rsrc`/`.data` 末尾找 32/48 字节的候选块逐个试；如果 `unpack_audit.py` 报 `IndexError: list index out of range`，是节表被合并过，改用 `--section-index -1` 取末节。确认算法后必须复算一次熵：明文代码段应落在 6.0–6.8，落在 7.5 以上说明还差一层。

### Step 4 重建可执行镜像

**目的**：把 dump 修成能被 `LoadLibrary`/`CreateProcess` 接受的 PE，验证 OEP 与 IAT 修得对不对。

**命令**：

```powershell
# 1) 先用脚本按"节表自洽三条约束"修正头字段
python -X utf8 .\unpack_audit.py --pe .\dump.bin --section-index -1 --dump-section .\s.bin
# 2) 用 Scylla 重建 IAT（GUI 的 IAT Autosearch -> Get Imports -> Fix Dump）
& .\Scylla.exe "$env:TEMP\full.dmp" 0x00007FF600000000
```

**失败分支**：加载报 `0xC000007B`，是 `SizeOfHeaders`/`SizeOfImage` 与节表不自洽，按三条约束重算；Scylla 报 `Failed to dump process` 且日志里出现 `GetModuleInformation failed`，是被反 dump 打断，先恢复被改的保护位再重试；`rebuilt.exe` 能加载但入口即崩，通常是重定位表被壳删了而 `ImageBase` 又不是首选基址，把 `ImageBase` 改成首选值或补 `.reloc`。

### Step 5 验证：静态复扫 + 行为观察 + 版本窗口确认

**目的**：确认"能跑"之后它在外观和检测上是什么状态，并把结论锁到具体版本，避免写成"永久有效"。

**命令**：

```powershell
& "C:\Program Files\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File .\rebuilt.exe -DisableRemediation
& .\diec.exe .\rebuilt.exe
signtool verify /pa /all .\rebuilt.exe
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 20 |
  Where-Object { $_.Id -in 1,7,8,10,25 } | Format-Table Id, TimeCreated, Message -Wrap
```

**失败分支**：`-DisableRemediation` 仍把文件删掉，说明命中的是行为/内存规则而非静态特征，改在断网虚拟机里做对照；`Get-WinEvent` 报 `No events were found`，是 Sysmon 没装或通道被停，先 `sysmon64 -i sysmonconfig.xml` 重新装；`signtool` 报证书链不受信，是自签根没导入 `LocalMachine\Root`，导入后重测（这一步只影响验证，不影响结论）。

## 常见变体与绕过

1. **单节全包（single-section）** → 所有内容并入一个 RWX 节，适用条件：能精确重算 `SizeOfImage`；差异：dump 后没有节边界可依，必须靠 `SizeOfRawData` 与内存页哈希逐页比对。
2. **节名伪装** → 把壳节命名为 `.text`/`.rdata`/`.detour` 并保留 `0x20000000`，适用条件：引擎只按名字打分；差异：人工改过的节 `VirtualSize` 会是整页倍数且 `SizeOfRawData` 为 0，看这两个字段即可拆穿。
3. **进程挖空（process hollowing）** → 用宿主进程承载解密后的镜像，适用条件：有可用的低权限宿主；差异：OEP 出现在宿主进程里，Sysmon EID 25 与 EID 10 成对出现，且原始父进程链断裂。
4. **模块踩踏（module stomping）** → 写进已加载 DLL 的 slack 空间执行，适用条件：目标 DLL 的 `SizeOfImage` 与 `SizeOfRawData` 差额够大；差异：内存页归属 `MEM_IMAGE` 且已签名，`pe-sieve` 的 unbacked 检测失效，要靠页哈希比对抓。
5. **分页按需解密 + VEH** → 只解密当前执行页，适用条件：能稳定注册 VEH；差异：静态/整镜像 dump 拿到大片空页，必须按页面触发顺序重放。
6. **反射式 DLL 加载** → 不落盘、不走 `LoadLibrary`，适用条件：能自解析导出表；差异：`ImageLoad` 事件（EID 7）缺失而模块列表里多出一项，检测侧的"事件缺失"本身就是证据。
7. **白加壳（签名壳）** → 合法证书 + 加密配置，适用条件：签名必须在加壳之后生成；差异：静态评分极低，但内存行为不变，检测重心转到行为层。
8. **压缩壳改版本号** → 改 UPX 节名或版本字段后重新打包，适用条件：仍保留原解压算法；差异：`upx -d` 报 `CantUnpackException`，但 stub 的字节模式几乎不变，YARA 命中率依旧。
9. **多态 stub 重生成** → 每次构建换指令序列与垃圾字节，适用条件：有自动化构建链；差异：哈希全变，但导入表形态与 OEP 跳转原语不变，模糊哈希仍能聚类。
10. **双层壳（压缩 + 加密）** → 先 UPX 再叠 crypter，适用条件：体积允许翻倍；差异：dump 一次只能拿到底层，必须连续两次"熵从 7.9 降到 7.4 再降到 6.5"才算剥净。

## 工具与脚本模板

| 工具 | 版本 | 用途与关键参数 |
| --- | --- | --- |
| `pefile` | 2023.2.7 | 节区/导入/熵/校验和，`PE(path, fast_load=False)`、`section.get_entropy()` |
| LIEF | 0.15.x | PE 重建与节表编辑，`lief.PE.Builder.build()` 后 `write()` |
| Detect It Easy | 3.09+ | 壳/编译器/保护器签名，`diec.exe <file>` 出 JSON |
| PE-bear / CFF Explorer | 0.6.7 / 8.x | 手工改头：EP、`SizeOfImage`、特性位，PE-bear 会实时提示 alignment 违规 |
| x64dbg | 2024.12 | 单步/硬件断点，`bp VirtualAlloc`、`bp VirtualProtect` |
| Scylla | 0.9.8 | IAT 重建：`IAT Autosearch` → `Get Imports` → `Fix Dump` |
| pe-sieve / hollows_hunter | 0.3.9 / 0.3.x | 内存扫描与 PE 重建：`/pid N /shellc /data 3 /dmode 3`；后者可一次扫全部进程抓未映射可执行页 |
| UPX | 4.2.4 | `upx -d` 做"是否原版 UPX"对照 |
| VMProtect | 3.8.x | 商业虚拟化壳对照（授权范围内） |
| signtool | Win11 SDK | `verify /pa /all`、`sign /fd sha256 /tr <ts>` |
| Sysmon | 15.x | 事件复核，`sysmon64 -c <config>` 换配置 |
| YARA | 4.5 | 节名 + 字节模式匹配，`yara -s rule.yar sample.exe` |

下面这段脚本把"测绘 + 熵预算 + 节区导出 + 一次解密验证"合成一步，只固化"熵、节表、导入、EP 位置"四个可复现的量；重定位与 IAT 重建交给 Scylla/LIEF 更稳。输入是 PE 路径，输出是控制台报表和可选文件，全程只读、不写回原文件。

```python
# unpack_audit.py -- packer/crypter 静态测绘（只读，不修改输入文件）
# 用法:
#   python unpack_audit.py --pe sample.exe
#   python unpack_audit.py --pe sample.exe --section-index 2 --dump-section blob.bin
#   python unpack_audit.py --pe sample.exe --dump-section blob.bin --key-hex 5A3F --out dec.bin
# 输入: PE 路径; 输出: 控制台报表 + 可选节区/解密文件
import argparse
import collections
import math

import pefile

HIGH_ENTROPY = 7.4        # 单节熵告警阈值
MIN_IMPORT_FUNCS = 4      # 导入函数数低于此值视为 stub 自解析 API
MEM_EXEC, MEM_WRITE = 0x20000000, 0x80000000


def shannon(data):
    """按 8 位符号统计香农熵，空输入返回 0。"""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(data).values())


def align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def decrypt(data, algo, key):
    """xor: 循环 key; xor4: 4 字节滚动 key(shellcode 混淆常见)。"""
    if algo == "xor":
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    k = key[:4].ljust(4, b"\x00")
    return bytes(b ^ k[i % 4] for i, b in enumerate(data))


def main():
    ap = argparse.ArgumentParser()
    for flag, kw in (("--pe", dict(required=True)), ("--section-index", dict(type=int, default=-1)),
                     ("--dump-section", {}), ("--algo", dict(choices=["xor", "xor4"], default="xor")),
                     ("--key-hex", dict(default="")), ("--out", {})):
        ap.add_argument(flag, **kw)
    a = ap.parse_args()

    pe = pefile.PE(a.pe, fast_load=False)
    oh, fh = pe.OPTIONAL_HEADER, pe.FILE_HEADER
    sa, fa = oh.SectionAlignment or 0x1000, oh.FileAlignment or 0x200
    print("header: machine=%04x sections=%d ep=%#x base=%#x image=%#x"
          % (fh.Machine, fh.NumberOfSections, oh.AddressOfEntryPoint,
             oh.ImageBase, oh.SizeOfImage))
    print("dllchar=%#x aslr=%s nx=%s ts=%d" % (oh.DllCharacteristics,
          bool(oh.DllCharacteristics & 0x40), bool(oh.DllCharacteristics & 0x100), fh.TimeDateStamp))
    last = pe.sections[-1]
    want = align_up(last.VirtualAddress + last.Misc_VirtualSize, sa)
    print("sizeofimage_ok=%s want=%#x got=%#x" % (want == oh.SizeOfImage, want, oh.SizeOfImage))

    suspicious = 0
    for i, s in enumerate(pe.sections):
        ent = s.get_entropy()
        ex, wr = bool(s.Characteristics & MEM_EXEC), bool(s.Characteristics & MEM_WRITE)
        flags = (["high-entropy-exec"] if ent > HIGH_ENTROPY and ex else []) \
            + (["rwx"] if ex and wr else []) \
            + (["expand-at-runtime"] if s.SizeOfRawData == 0 and s.Misc_VirtualSize > sa else [])
        suspicious += bool(flags)
        print("[%d] %-8s va=%#08x vsz=%#08x raw=%#08x ent=%.2f ch=%#x %s"
              % (i, s.Name.rstrip(b"\x00").decode(errors="replace"), s.VirtualAddress,
                 s.Misc_VirtualSize, s.SizeOfRawData, ent, s.Characteristics, ",".join(flags)))

    imports = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    total = sum(len(d.imports) for d in imports)
    print("imports: dlls=%d funcs=%d" % (len(imports), total))
    print("ep_in_last_section=%s api_resolve_stub=%s suspicious_sections=%d"
          % (pe.get_section_by_rva(oh.AddressOfEntryPoint) is last,
             total < MIN_IMPORT_FUNCS, suspicious))

    sec = pe.sections[a.section_index]
    if a.dump_section:
        raw = sec.get_data()
        open(a.dump_section, "wb").write(raw)
        print("dumped %d bytes -> %s (H=%.3f)" % (len(raw), a.dump_section, shannon(raw)))
    if a.out:
        if not a.key_hex:
            raise SystemExit("--out requires --key-hex")
        src = open(a.dump_section, "rb").read() if a.dump_section else sec.get_data()
        plain = decrypt(src, a.algo, bytes.fromhex(a.key_hex))
        open(a.out, "wb").write(plain)
        print("decrypted -> %s (H=%.3f, MZ=%s)" % (a.out, shannon(plain), plain[:2] == b"MZ"))


if __name__ == "__main__":
    main()
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只改 `NumberOfSections` 不改 `SizeOfHeaders` | 加载返回 `0xC000007B`，或读到越界节表 | `python -c "import pefile;print([s.Name for s in pefile.PE('x.exe').sections])"` 看是否多出垃圾节 |
| `SizeOfImage` 没按 `SectionAlignment` 取整 | 映射后末页不可访问，执行崩溃 | 复算 `align_up(last.va+last.vsz, 0x1000)` 与头字段比对 |
| 以为"改完再签名"能修好 | `signtool verify /pa` 报 `0x80096010` | `signtool verify /pa /all sample.exe`，确认是否 `TRUST_E_BAD_DIGEST` |
| 把 `.rsrc` 高熵当成加密壳 | 类型误判，方向跑偏 | 看该节 `Characteristics` 是否含 `0x20000000`，节首 magic 是否 PNG/ICO |
| 把 `VirtualSize` 当文件大小去 dump | 得到 0 字节或截断镜像 | 对照 `SizeOfRawData`，用 `section.get_data()` 而非按 `VirtualSize` 切片 |
| dump 后不修 IAT 就运行 | 崩在 `call qword ptr [rax+..]`，rax 指向未解析槽 | Scylla `Get Imports` 后核对项数，与静态导入表比对 |
| 直接用 `PAGE_EXECUTE_READWRITE` 跑 loader | Defender 秒杀，且日志无静态命中 | 改成 RW→写→RX，复扫看是否转为行为告警 |
| 时间戳回填成未来时间 | 引擎按"时间戳异常"加分 | 用签名时间或编译时间，`Get-Date -UFormat %s` 对照 |

## 进阶方向

- **读 PE 规范原文**：`IMAGE_SECTION_HEADER`/`IMAGE_OPTIONAL_HEADER` 的字段语义与对齐约束，Microsoft "PE Format" 页写得比任何教程都准，尤其 `SizeOfHeaders` 那一节。
- **拆 pe-sieve 的扫描逻辑**：`region` 分类（`MEM_IMAGE`/`MEM_PRIVATE`/`MEM_MAPPED`）与 PE 重建顺序，理解后可以自己写"只在未映射页找 shellcode"的轻量扫描器，比装 EDR 更适合 CTF 环境。
- **ETW 消费的真实门槛**：`Threat-Intelligence` 需要 ELAM 签名，个人路线是 `Kernel-Process` + Sysmon；深挖看 `TraceEvent` 库如何解析 provider 元数据。
- **多态引擎的等价性验证**：写"变形后行为等价"的回归测试（同输入同输出、异常路径一致），这是区分"真多态"与"改几个 nop"的分水岭。

## 参考来源

- [PE Format - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [Detect It Easy 规则与引擎](https://github.com/horsicq/Detect-It-Easy) （访问于 2026-12-13）
- [UPX 官方手册](https://upx.github.io/) （访问于 2026-12-13）
- [pe-sieve 内存扫描与 PE 重建](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [LIEF - Library to Instrument Executable Formats](https://github.com/lief-project/LIEF) （访问于 2026-12-13）
- [signtool.exe 文档](https://learn.microsoft.com/en-us/dotnet/framework/tools/signtool-exe) （访问于 2026-12-13）
- [Authenticode 签名与摘要规则](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signed-data) （访问于 2026-12-13）
