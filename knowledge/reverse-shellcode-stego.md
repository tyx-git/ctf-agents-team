---
title: "CTF Reverse - Shellcode 隐写载体"
categories: ["reverse"]
topics:
  - "PE 内四类非常规数据载体"
  - "资源段与证书表的写入边界"
  - "保持字节分布的编码选型"
  - "从载体到可执行内存的还原链"
signals:
  - "文件尾部长度超出最后节结束位置"
  - "证书表长度与 PKCS#7 实际长度不符"
  - "SizeOfRawData 大于 VirtualSize 出现节内空洞"
  - "资源段里出现非资源结构的自定义头"
  - "调试目录 PointerToRawData 指向节外"
  - ".rsrc 熵正常但内部条目熵极度不均"
load_when: "拿到一个体积异常、签名可疑或资源段数据密度不对的样本，需要判断载荷藏在哪个载体并还原读取链时加载本文"
---

# CTF Reverse - Shellcode 隐写载体
> **适用版本**：Windows 10 22H2（19045）/ Windows 11 23H2（22631）、24H2（26100）；PE32 与 PE32+ 均适用，格式层行为不随构建变化
> **最后更新**：2026-12-14
> **覆盖**：PE 文件内四类非常规载体（资源段、证书表、节内 slack、叠加数据）的选型、写入、还原与检测口径；不覆盖脚本类载体（宏、HTML、SVG）与内存态隐写
> **参考**：Microsoft PE Format 规范、WIN_CERTIFICATE 结构文档、pefile 项目、MITRE ATT&CK T1027.009
> **边界**：与 `knowledge/misc-windows-pe-static-evasion.md` 的分工是「免杀手法总览 vs 单一载体的字节级做法」——该文讲签名、加壳、熵与静态特征的全局取舍，本文只回答「字节放在哪、解析器怎么看、怎么取回来」；与 `knowledge/reverse-malware-pe-tricks.md` 的分工是「节表伪造 vs 数据承载」，本文不重复节名、时间戳、Rich 头这些结构伪装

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

隐写载体的取证顺序是「先量体积差，再看目录项，最后看字节分布」。下面十条按这个顺序排，前四条基本能在不看内容的情况下定位载体。

1. **文件长度大于最后一个节的 `PointerToRawData + SizeOfRawData`**
   差值就是叠加数据（overlay）。正常签名文件也有少量尾部，但通常不超过几 KB 的证书表对齐填充。
   下一步：`pefile` 打印最后一节结束位置与文件长度，差值按载体候选记录。

2. **`DataDirectory[4]`（SECURITY）的 `Size` 与内部 `WIN_CERTIFICATE.dwLength` 之和对不上**
   证书表按 8 字节对齐串联，正常情况下两者只差对齐填充；差值持续变大说明表尾被塞了东西。
   下一步：手工遍历 `dwLength`，把每个条目的 `wCertificateType` 与长度列出来。

3. **`SizeOfRawData > VirtualSize` 的节**
   这部分原始数据不会进入内存映射，是只存在于文件的空洞；`dumpbin /headers` 的 `virtual size` 与 `size of raw data` 两列直接能看出来。
   下一步：把差值区间 dump 出来，先看是否全零，再看是否高熵。

4. **调试目录的 `PointerToRawData` 落在任何节之外**
   `IMAGE_DEBUG_DIRECTORY` 只要求一个文件偏移，不要求落在节内；正规编译器产物总是指向 `.debug` 或 `.rdata`。
   下一步：`dumpbin /headers` 看 Debug Directories 段，或 `pefile` 读 `DIRECTORY_ENTRY_DEBUG`。

5. **资源段里出现不是资源目录结构的自定义头**
   `RT_RCDATA` 的内容本来就不透明，但一个「长度为 4 的 magic + 长度字段 + 数据」的布局属于程序自定义，不是资源格式。
   下一步：`pefile` 遍历资源树，按 `Size` 排序，最大的几个优先看。

6. **`.rsrc` 整体熵正常，但其中某个条目的熵接近 7.9**
   资源段因为压缩图标本来就偏高熵，整体统计会掩盖单个条目；条目级熵才是判据。
   下一步：按 `IMAGE_RESOURCE_DATA_ENTRY` 逐条计算香农熵并排序。

7. **文件里有 `MZ`/`PE` 特征出现在非节起始位置**
   内存扫描器常对文件做递归扫描；把 PE 或 shellcode 直接塞进资源，`MZ` 头会在文件偏移上暴露。
   下一步：`grep -abo` 或 YARA 的 `MZ` 规则在文件上跑一遍，注意排除合法节头。

8. **签名状态为 `Valid` 但文件被改过**
   这是证书表路线的招牌：Authenticode 哈希不覆盖证书表区域，所以表尾追加不影响签名结论。
   下一步：`signtool verify /pa /v` 与 `osslsigncode verify` 对跑，看两者是否给出不同结论。

9. **`VS_VERSIONINFO`/`RT_STRING` 的填充字段长度异常**
   版本资源的 `Padding1/Padding2` 与字符串表尾部本来就是可变长，塞几十字节不会被解析器拒绝。
   下一步：`pefile` 的 `VS_VERSIONINFO` 解析结果与原始字节长度对比。

10. **同一样本在邮件/浏览器下载后尾部消失**
    说明载体落在 overlay，投递链把它剥了；这类样本的「还原失败」往往不是解码错，而是字节根本没到。
    下一步：对比下载前后的 `(Get-Item).Length` 与哈希。

## 核心知识点

### 载体地图：四块不按常规映射的区域

- 叠加数据（overlay）：最后一个节结束之后到文件尾。loader 完全不读它，容量无上限；代价是「文件长度减最后节结束」是最便宜的静态规则。
- 节内 slack：`SizeOfRawData > VirtualSize` 的差值区间。文件里有、内存里没有，属于只能静态存放的区域，肉眼可查。
- 证书表（`IMAGE_DIRECTORY_ENTRY_SECURITY`）：**它的 `VirtualAddress` 是文件偏移而不是 RVA**，这段由 `WinVerifyTrust` 读，loader 不映射，且不参与 Authenticode 哈希。
- 调试目录指向的原始数据：`IMAGE_DEBUG_DIRECTORY.PointerToRawData/SizeOfData` 可以指向任意文件偏移，甚至重叠别的节。
- 资源段 `.rsrc`：会被 loader 映射，但对操作系统不透明——`FindResource` 只按类型/名字/语言查，从不解释内容。这是它比 `.text` 更适合当载体的根本原因。

### 资源段承载：类型、ID 与读取链

- 目录树三层：Type → Name/ID → Language；自定义数据用 `RT_RCDATA`（10），图标用 `RT_ICON`（3）加 `RT_GROUP_ICON`（14）索引，位图 `RT_BITMAP`（2）。
- 读取链（kernel32）：`FindResourceW(hMod, MAKEINTRESOURCEW(id), type)` → `SizeofResource` → `LoadResource` → `LockResource`；`hMod` 用 `GetModuleHandleW(NULL)` 拿自身。
- 手工解析：`IMAGE_DIRECTORY_ENTRY_RESOURCE` → 三层 `IMAGE_RESOURCE_DIRECTORY` → `IMAGE_RESOURCE_DATA_ENTRY{OffsetToData(RVA), Size, CodePage}`；`OffsetToData` 是 RVA，不是文件偏移。
- 容量形态：`RT_RCDATA` 可以整体放；图标适合「分片 + 序号表」；`RT_STRING` 每条上限 255 个 UTF-16 字符、且按 16 条一组索引，只适合存很短的密钥片段。
- 类型/名字可以用整数 ID，也可以用 UTF-16 字符串；用字符串名（如 `"CONFIG"`）在资源浏览器里更像正常配置，但会在字符串扫描里留下可见名。

### 证书表：PKCS#7 与签名哈希的关系

- `WIN_CERTIFICATE` 四字段：`dwLength`（含 8 字节头）、`wRevision`（`0x0200` 表示 2.0）、`wCertificateType`（`0x0002` 为 PKCS_SIGNED_DATA）、`bCertificate[]` 是 DER 编码的 PKCS#7。
- 多个证书条目按 8 字节对齐串联，`DataDirectory[4].Size` 覆盖整段；任何新增条目都必须让 `Size` 与最后条目对齐后的位置一致。
- Authenticode 哈希排除三处：文件头 checksum 字段、可选头里的证书表目录项本身、以及证书表指向的整段数据。所以「往表尾追加」在哈希意义上等价于没改文件。
- 代价：`signtool verify /pa /v`、部分安装器与 EDR 会校验「表内是否存在无法解析的条目」；`osslsigncode verify` 的容忍度与 `WinVerifyTrust` 不同，两个都要跑才能判断这条路线在目标上是否成立。
- 兼容性：文件一旦被重新签名、或投递链剥离签名，载体跟着消失；这是它比 `.rsrc` 脆的地方。

### 抗熵编码：让字节分布看起来正常

- 熵检测看两个量：节级香农熵与可打印字符比例。`base64` 把字节映射到 64 个字符，熵约 6 bit/byte，但可打印比例 100%，会命中「文本型高熵」规则。
- 更稳的做法是「贴合目标节既有分布」：把载荷切成不超过 64 字节的片段，分散到多个资源条目，使每个条目的熵接近图标本身的水平；序号表单独放一段极短的 `.rdata`。
- nibble 交换、bit 旋转、加法偏移都不改变熵，只改变直方图；对纯熵检测有效，对「字节直方图 + 已知字母表」的检测器无效。
- 真正的盲区是：`.rsrc` 因为压缩图标本身高熵，往里加高熵数据不改变节级统计——这是资源段优于 `.text`、`.data` 的核心原因。
- 反过来，`.text` 里出现长 base64 串是强信号；所以「整体编码」不如「分片 + 每片独立变换 + 显式序号」。

### 还原链：从载体到可执行内存

- 最小链条：定位载体 → 解码 → `VirtualAlloc(RW)` → 拷贝 → `VirtualProtect(RX)` → 调用。检测点是 `VirtualAlloc` 与 `VirtualProtect` 成对出现，以及「可执行页首次写入的内容来自资源读取」这条数据流。
- 若改用 `NtMapViewOfSection` 把自身文件映射进来再改权限，可以省掉一次明文 `VirtualAlloc`，但 `MEM_MAPPED + RWX` 的组合更显眼。
- 解码函数本身会被静态检出（`FindResource` 加 XOR 循环是最经典的组合），所以常见做法是把解码拆成两段：一段查表置换，一段在栈上重建常量。
- 执行前必须是 RW→RX，不要 `PAGE_EXECUTE_READWRITE`；RWX 是 EDR 的头号单点规则，且与「合法载体」这个前提直接矛盾。

### 时效性：当前版本窗口与失效分层

- 载体本身属于格式层：overlay、节内 slack、证书表在 Win10 22H2 与 Win11 23H2、24H2 上行为一致，不随补丁变化，也不需要任何权限。
- 已失效的是投递链：2024–2026 的邮件网关与浏览器普遍会剥离未知尾部数据、对下载文件补 MOTW，overlay 路线在「落地」这一步就断了。
- 条件可用：`.rsrc` 分片与图标 LSB 仍可用，前提是文件不被重新打包；证书表路线只在「目标接受未重签名文件」时成立，且必须在目标构建上验证 `WinVerifyTrust` 对表尾数据的容忍度。
- 检测侧的变化：沙箱从「看节名与熵」转向「看节类型与内容的语义一致性」——`.rsrc` 里出现非资源结构、`.debug` 指向节外，都会被单独记一条。
- 一句话：这个技术今天的定位是「让载荷不落在代码节」，而不是「让文件看不出被改过」。

## 攻击链与解题流程

### Step 1 判定文件与投递链

**目的**：先确定这个文件能不能被改、改完还能不能被送到目标手上。
**命令**：

```powershell
Get-AuthenticodeSignature .\sample.exe | Format-List Status, SignerCertificate
Get-Item .\sample.exe -Stream *            # 看是否存在 Zone.Identifier
certutil -dump .\sample.exe | Select-String -Pattern "Cert"
```

**失败分支**：已签名且必须保持签名 → 只能动证书表区域，其它字节一个都不能碰；带 `Zone.Identifier` → 下载链会给 MOTW，SmartScreen 仍会拦未知签名；投递链会剥离尾部 → 放弃 overlay，改走 `.rsrc`。

### Step 2 量四类载体的容量

**目的**：把「能塞多少」变成数字，再决定编码粒度。
**命令**：跑工具节的 `carrier_audit.py`，输出 overlay 字节数、证书表字节数、每节 slack 与熵。
**失败分支**：四类全为 0 → 该文件没有可用载体，换带图标的宿主，或改成「资源段 + 独立解码器」的双文件投放；证书表为 0 但文件已签名 → 说明是分离式签名（`.cat`），不能走证书表路线。

### Step 3 写入并修正目录项

**目的**：让载荷落在载体里，同时让解析器仍然认为文件结构合法。
**命令**：按载体类型修正字段——证书表要同步 `DataDirectory[4].Size` 与最后条目的 `dwLength`；调试目录要同步 `SizeOfData`；`RT_RCDATA` 要新增 `IMAGE_RESOURCE_DATA_ENTRY` 而不是覆盖已有条目。
**失败分支**：签名变 `Invalid` → 改到了被哈希覆盖的区域，回退到证书表；资源管理器打不开文件 → 资源目录的 `OffsetToDirectory` 高位标志写错；`SizeofResource` 返回 0 → `IMAGE_RESOURCE_DATA_ENTRY.OffsetToData` 写成了文件偏移而不是 RVA。

### Step 4 验证还原链

**目的**：确认在目标构建上能拿到与写入完全一致的字节。
**命令**：

```c
HRSRC   h = FindResourceW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(ID), RT_RCDATA);
DWORD   n = SizeofResource(NULL, h);
LPVOID  p = LockResource(LoadResource(NULL, h));   // 打印 n 与前 16 字节哈希
```

**失败分支**：`n` 为 0 → 资源没打进去或被优化掉；`n` 对但内容不符 → 分片顺序或编码表不一致；指针为空但 `n` 正常 → `LoadResource` 的模块句柄传错。

### Step 5 用检测方视角自检

**目的**：在交付前用静态工具复现对方会看到的证据。
**命令**：

```powershell
python carrier_audit.py .\sample.exe
signtool verify /pa /v .\sample.exe
osslsigncode verify -in .\sample.exe
rabin2 -z .\sample.exe | Select-String -Pattern "^.{60,}"
```

**失败分支**：节熵明显高于同类宿主 → 加密粒度太粗，改分片；overlay 被点名 → 换 `.rsrc`；`osslsigncode` 报错而 `signtool` 通过 → 这条路线在装了第三方校验器的环境里会露，需要评估目标环境。

## 常见变体与绕过

载体选择本质上是「容量、解析器容忍度、投递链存活率」三者的取舍。下表按载体排列，同一载体下的编码差异写在差异列。

| 变体 | 适用条件 | 与主线的差异 | 代价与检测面 |
| `RT_RCDATA` 整体承载 | 文件未被签名 | 最简单，一次 `FindResource` 取回 | 单条目高熵，条目级熵排序即暴露 |
| `RT_RCDATA` 分片 + 序号表 | 需要压熵 | 每片 ≤64 字节，序号表放 `.rdata` | 还原链变长，序号表本身是特征 |
| 图标像素 LSB | 需要「看起来就是图标」 | 改 BGRA 低位，容量 = 像素数 × 位深 | 位平面分析可检出，改 alpha 低位也会影响渲染 |
| 证书表尾部追加 | 文件已签名且必须保签名 | 加在最后条目对齐之后，同步 `Size` | 第三方校验器可能报「表内有无法解析数据」 |
| 证书表新增非 PKCS#7 条目 | 需要独立取回一段 | `wCertificateType` 用非标准值，靠 `dwLength` 跳过 | 遍历证书链的工具会直接报错，反而是个信号 |
| overlay | 投递链确定不剥尾部 | 完全不改结构，零解析风险 | 文件长度差是最便宜的静态规则 |
| 节内 slack | 需要「在节里但不在内存里」 | 只写 `SizeOfRawData - VirtualSize` 区间 | `dumpbin` 两列一比就露，容量通常很小 |
| 调试目录指向节外 | 想借用合法目录项 | 改 `PointerToRawData/SizeOfData` | `dumpbin /headers` 的 Debug 段直接可见 |
| `RT_STRING`/版本信息填充 | 只需要几十字节（密钥、URL） | 用填充字段，解析器不校验长度 | 容量极小，且 `VS_VERSIONINFO` 解析器对 padding 有约定 |

## 工具与脚本模板

1. **pefile**（Python）—— 资源树、调试目录、数据目录的全能解析库；`DIRECTORY_ENTRY_RESOURCE`/`DIRECTORY_ENTRY_DEBUG` 两个入口最常用。
2. **PE-bear** —— 图形化看节表与数据目录，改完字段立刻能看出结构是否还自洽。
3. **CFF Explorer** —— 直接编辑 `DataDirectory[4]` 与节属性，适合手工验证证书表偏移语义。
4. **Resource Hacker** —— 导出入 `RT_RCDATA`/`RT_ICON`，验证资源 ID 是否与图标组冲突。
5. **signtool** —— `verify /pa /v` 是判断「证书表改动是否影响签名」的唯一权威口径。
6. **osslsigncode** —— `verify -in <file>`；与 signtool 对跑，覆盖第三方校验器的差异。
7. **Detect It Easy（DIE）** —— 看节熵、熵图与编译器指纹，快速判断「哪个节不像正常产物」。
8. **rabin2**（radare2）—— `rabin2 -z` 看字符串、`-S` 看节表，脚本化筛长字符串很方便。
9. **binwalk / foremost** —— 从样本里 carve 出内嵌的 PE、压缩包与图片，用于确认「是不是整段塞进去的」。
10. **YARA** —— 写 `MZ` 头 + 节名 + 自定义 magic 的组合规则，对文件与内存 dump 都能扫。
11. **xxd / HxD** —— 逐字节确认对齐填充与头部字段，改 `dwLength` 时必备。
12. **FLOSS** —— 提取混淆字符串，判断是否有「解码表」这种二次特征。

下面的脚本只做体检：清点四类载体的容量与节熵，不写文件、不做任何解码执行。

```python
# carrier_audit.py —— 清点 PE 内四类数据载体的容量（只读，不修改文件）
# 用法: python carrier_audit.py .\sample.exe
import math
import sys
from collections import Counter

import pefile


def shannon(buf: bytes) -> float:
    """按字节统计香农熵，8.0 为理论上限。"""
    if not buf:
        return 0.0
    counts = Counter(buf)
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def main(path: str) -> int:
    data = open(path, "rb").read()
    pe = pefile.PE(path, fast_load=True)
    # 1) overlay：最后一个节的文件尾之后
    last_end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
    print(f"file={len(data)} overlay={len(data) - last_end}")
    # 2) 证书表：DataDirectory[4] 的 VirtualAddress 是文件偏移
    idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
    print(f"cert_table offset=0x{sec.VirtualAddress:x} size={sec.Size}")
    # 3) 每节 slack 与熵：slack = SizeOfRawData - VirtualSize 的部分不会进内存
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        vs, rs = s.Misc_VirtualSize, s.SizeOfRawData
        raw = data[s.PointerToRawData:s.PointerToRawData + rs]
        print(f"{name:8s} VA=0x{s.VirtualAddress:06x} VS=0x{vs:06x} RAW=0x{rs:06x} "
              f"slack={max(rs - vs, 0):<6d} H={shannon(raw):.2f}")
    # 4) 资源条目级熵：整体熵会被大图标掩盖，必须逐条看
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            for i in t.directory.entries:
                for l in i.directory.entries:
                    d = l.data.struct
                    blob = data[d.OffsetToData:d.OffsetToData + d.Size]
                    print(f"rsrc type={t.id} id={i.id} size={d.Size} H={shannon(blob):.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| 改完 `.rsrc` 后签名变 `Invalid` | Authenticode 哈希覆盖除证书表外的全部内容 | `signtool verify /pa /v` 看失败码；只有证书表区域可改 |
| 证书表写入后 `WinVerifyTrust` 报 `0x80096010` | 不是容忍度问题，是被哈希覆盖的数据被改了 | 确认只动了证书表字节与 `DataDirectory[4].Size` |
| 下载后的文件尾部消失 | 邮件网关或浏览器剥离了未知叠加数据 | 对比下载前后的 `(Get-Item).Length` 与 SHA256 |
| `SizeofResource` 返回 0 | 资源没打进去，或 `OffsetToData` 写成了文件偏移 | 用 `pefile` 打印资源树，确认 `OffsetToData` 是 RVA |
| 图标显示异常或资源管理器崩 | 覆盖了 `RT_GROUP_ICON` 引用的 `RT_ICON` 条目 | 新建独立 `RT_RCDATA` ID，不碰系统图标组 |
| 分片还原后偏移全错 | 依赖枚举顺序而非显式序号 | 头部写序号表与总数，还原时校验 `len(chunks) == total` |
| base64 载体被「文本型高熵」规则命中 | 编码选型与目标节的分布不匹配 | `rabin2 -z` 看长可打印串比例，改分片或换变换 |
| 调试目录改完工具仍报错 | `SizeOfData` 与实际字节数不一致 | `dumpbin /headers` 看 Debug 段，两个字段必须同步 |
| `.rsrc` 里塞自定义头后 `FindResource` 异常 | 覆盖了资源目录项而非数据区 | 只在 `IMAGE_RESOURCE_DATA_ENTRY` 指向的区间内写 |
| 写回后后续节偏移全部错位 | 新增数据的长度没按 `FileAlignment`（通常 0x200）对齐 | `dumpbin /headers` 看 `FileAlignment` 与各节 `PointerToRawData` |
| 新增资源条目后遍历少一条 | 目录的 `NumberOfIdEntries`/`NumberOfNamedEntries` 未同步递增 | `pefile` 完整解析资源树，条目数与预期对比 |
| 遍历证书表时错位到下一段 | `dwLength` 已包含 8 字节 `WIN_CERTIFICATE` 头，按裸数据长度累加会越界 | 按 `dwLength - 8` 取 `bCertificate`，确认 DER 起始为 `30 82` |

## 进阶方向

- 用 `.pdata` 的 `RUNTIME_FUNCTION` 记录当载体：loader 会读它，但只有异常展开时才真正使用，改动是否影响 `RtlVirtualUnwind` 需实测（未验证）。
- 多签名（dual signing）叠加后，证书表的可用容量与解析顺序如何变化，是这条路线唯一还有余量的方向（未验证）。
- 目录签名文件（`.cat`）与嵌入式签名的载体差异：分离签名意味着文件本体可以随便改，但 `.cat` 的哈希要对上（未验证）。
- 检测侧的语义规则：`.rsrc` 条目内容与资源类型不符（例如 `RT_ICON` 里是 PE 结构）能否被稳定分类，取决于训练样本覆盖。
- 用 `IMAGE_DEBUG_TYPE_REPRO` 的 32 字节哈希字段做载体完整性校验，避免「解出来一半」这种静默失败（未验证）。
- 节内 slack 与 overlay 组成两级暂存：先写 slack、再在尾部放索引，用于只剥离尾部数据的投递链，存活率需实测（未验证）。
- `RT_ICON` 自 Vista 起支持内嵌 PNG，压缩后的条目天然高熵，可作为「高熵条目是正常图标」的掩护（未验证）。
- 用非标准调试类型（如 `IMAGE_DEBUG_TYPE_VC_FEATURE`）承载数据，多数工具只按类型名展示而不解析内容（未验证）。

## 参考来源

- [PE Format — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [WIN_CERTIFICATE — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-win_certificate) （访问于 2026-12-14）
- [FindResourceA — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-findresourcea) （访问于 2026-12-14）
- [CryptQueryObject — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptqueryobject) （访问于 2026-12-14）
- [Resource Types — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/menurc/resource-types) （访问于 2026-12-14）
- [pefile — erocarrera](https://github.com/erocarrera/pefile) （访问于 2026-12-14）
- [Embedded Payloads, T1027.009 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1027/009/) （访问于 2026-12-14）
- [osslsigncode — mtrojnar](https://github.com/mtrojnar/osslsigncode) （访问于 2026-12-14）
