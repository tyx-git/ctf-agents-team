---
title: "CTF Reverse - VBA 宏与 Office 文档逆向"
categories: ["reverse"]
topics:
  - "OLE2/CFB 与 OOXML 容器结构"
  - "VBA 宏提取：olevba / oleid / oleobj"
  - "VBA stomping 与 p-code 反汇编"
  - "Excel 4.0 (XLM) 宏还原"
  - "工程密码与 Unviewable 绕过"
  - "Office 文档隐写与元数据取证"
signals:
  - "附件是 .doc/.docm/.xls/.xlsm，要求找 flag 或分析宏"
  - "魔数为 D0 CF 11 E0（OLE2）或 PK 开头且内含 vbaProject.bin"
  - "olevba 命中 AutoOpen / Document_Open / Workbook_Open"
  - "打开文档提示启用宏，或提示工程不可查看（Unviewable）"
  - "源码干净但行为可疑，怀疑 VBA stomping"
  - "Excel 出现 macrosheets 或 =EXEC/=CALL/=REGISTER 公式"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - VBA 宏与 Office 文档逆向

> **适用版本**：oletools 0.60.x（olevba/oleid/oleobj/olemeta/oletimes）、msoffcrypto-tool 5.x、pcodedmp 1.x、XLMMacroDeobfuscator 0.2.x；Office 97-2003 二进制格式与 OOXML（.docm/.xlsm）均适用。版本差异需实测。
> **最后更新**：2026-12-08
> **覆盖**：OLE2/CFB 与 OOXML 容器、VBA 宏提取、p-code/stomping、XLM 宏、工程密码绕过、藏 flag 位置、隔离动态分析。
> **参考**：见文末「参考来源」。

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

```bash
file challenge.doc          # Composite Document File V2 -> OLE2；Microsoft Word 2007+ -> OOXML
xxd -l 16 challenge.doc     # d0cf 11e0 a1b1 1ae1 -> OLE2/CFB
                            # 504b 0304          -> ZIP（OOXML）
```

| 观察点 | OLE2/CFB | OOXML |
| --- | --- | --- |
| 魔数 | `D0 CF 11 E0 A1 B1 1A E1` | `50 4B 03 04`（`PK\x03\x04`） |
| 典型扩展名 | .doc .xls .ppt | .docm .xlsm .docx |
| 宏位置 | `Macros/VBA/dir` + 模块流 | `word/vbaProject.bin`、`xl/vbaProject.bin` |
| 解析方式 | `olefile` / `oletools` | `zipfile` / `unzip -l` |

OLE2 内部是一个「文件系统」：512 字节扇区 + FAT/DIFAT + MiniFAT（小于 4096 字节的小流走 MiniStream）+ 目录项树，目录项要么是 storage 要么是 stream。`olefile.OleFileIO(f).listdir(streams=True, storages=True)` 可全量列出流名，典型输出含 `WordDocument`、`1Table`、`ObjectPool/_1234567890`、`Macros/VBA/dir`、`_VBA_PROJECT_CUR/VBA/ThisDocument`。

关键流：`WordDocument` 是主文档流，正文与 FIB（`wIdent=0xA5EC`）在此；`1Table`/`0Table` 是表流，存放样式与字符串表；`Macros` 与 `_VBA_PROJECT_CUR` 是 VBA 工程的两处存储，老/新 Office 各写一处，**两处都要看**否则漏模块；`VBA/dir` 是工程中枢，记录模块名、源码偏移、p-code 偏移、`CMG`/`DPB` 密码校验值与 `Unviewable` 标志。

`.docx` 与 `.docm` 的实质差别是 content type 与是否含 `vbaProject.bin`；改名不会删宏，只会让 Word 拒绝执行。**注意 `vbaProject.bin` 本身又是一个 OLE2 小容器**，仍用 oletools 分析（`olevba` 会自动剥壳，手工剥壳只用于定制解析或 `dir` 修复）。

判断「是否真有宏」：OOXML 看 `vbaProject.bin` 是否存在；OLE2 看 `Macros` 或 `_VBA_PROJECT_CUR` 下是否有 `VBA/dir`。两者都没有却仍提示启用宏 → 可能是 XLM 或 RTF 伪装的 `objdata`。Triage 顺序：`file` + `xxd` 定容器 → `oleid` 打分 → `olevba` 导源码 → 无源码转 p-code → Excel 补查 XLM → 元数据与嵌入对象收尾。

## 核心知识点

### 1. OLE2/CFB 与 OOXML 容器结构

CFB 由 header（`D0CF11E0` 魔数、扇区大小为 2 的幂）、FAT/DIFAT、MiniFAT 与目录树构成，小于 4096 字节的流走 MiniStream。CTF 只需关心流名与偏移，但改 `dir` 流时必须重算校验，否则文档损坏。

OOXML 侧要熟记 `word/vbaProject.bin`、`word/vbaData.xml`（绑定模块与文档事件）、`docProps/core.xml`、`docProps/custom.xml` 与 `word/settings.xml` 这几个路径。`olevba` 对 `.docm` 会自动解出内层 `vbaProject.bin`，手工剥壳只用于定制解析或 `dir` 修复。

### 2. 宏提取工具链：oleid / olevba / oleobj / 元数据

一句话定位：`oleid` 打风险分，`olevba` 出源码与关键字，`oleobj` 抠嵌入对象，`olemeta`/`oletimes` 看属性与流级时间戳。常用命令：

```bash
oleid challenge.doc                 # 宏/加密/外部对象风险打分
olevba --decode challenge.doc       # 解码 Hex/Base64/Chr/StrReverse 混淆
olevba --show-pcode challenge.doc   # 源码缺失时反汇编 p-code
oleobj challenge.doc -o ./extract   # 提取 OLE Package / 内嵌工作簿
olemeta challenge.doc; oletimes challenge.doc   # 属性与流时间线
```

关键字命中表（`olevba` 会自动标注）：

| 关键字 | 含义 | 风险 |
| --- | --- | --- |
| `AutoOpen` / `Document_Open` | Word 打开即执行 | 高 |
| `Workbook_Open` / `Auto_Open` | Excel 打开即执行 | 高 |
| `CreateObject` | 建 COM 对象（WScript.Shell 等） | 高 |
| `Shell` | 直接起进程 | 高 |
| `CallByName` | 动态调用，常配混淆 | 中高 |
| `Declare Function` | 调 Win32 API | 高 |
| `Open ... For Binary` | 读写二进制、释放载荷 | 中 |
| `Environ` / `GetUserName` | 环境探测、反沙箱 | 中 |

`oleobj` 能识别经典 OLE Package：包内文件名 + 原始二进制，CTF 里往往直接是 flag 或下一阶段样本。时间戳本身也可能是答案（flag 等于某流修改时间）。文档打开密码用 `msoffcrypto-tool --info` 判类型，再 `-d -p <pass>` 解密；注意它**不处理 VBA 工程密码**。

### 3. VBA stomping 与 p-code

VBA 有三层存储：源码（`VBA/<Module>` 压缩流）、p-code（`_VBA_PROJECT` 中的编译字节码）、`dir` 元数据（偏移、模块名、是否只留 p-code）。运行时 Office 优先执行 p-code。

**VBA stomping** 指用 EvilClippy 一类工具清空/伪造源码而保留 p-code，于是 `olevba` 看到无害源码，实际执行的是 p-code。

识别信号：模块源码极短（`Sub AutoOpen()` / `End Sub`）但 `dir` 中记录的模块大小不为 0；`oleid` 报有宏而源码无危险关键字；`--show-pcode` 的指令与源码语义不符。

```bash
olevba --show-pcode challenge.doc
pcodedmp challenge.doc        # 更完整的反汇编，-d 附带调试信息
```

`pcodedmp` 输出形如 `0x0000: LitStr "cmd /c calc"` / `0x0008: ArgsCall Shell, 1`：字符串常量即使源码被删也会以明文出现，`ArgsCall`/`FuncCall` 后的标识符就是被调函数。**源码与 p-code 矛盾时以 p-code 为准**，这是 stomping 的结论。

手工核对：用 `oletools.olevba.decompress_stream` 解开 `dir` 流，比对模块名记录与模块流实际长度；记录长度 > 0 而解出源码为空且 p-code 有实质指令 → 高度疑似 stomping。

### 4. Excel 4.0 (XLM) 宏

XLM 是 Excel 4.0 的公式宏，比 VBA 更老但至今可执行，常被 VBA 检测漏掉。OOXML（.xlsm）里公式在 `xl/macrosheets/sheetN.xml` 的 `<f>` 元素中，`xl/workbook.xml` 的 `<sheet state="hidden">` 指向隐藏宏表；老格式（.xls）在 `Workbook` 流的 BIFF 记录里，`BOUNDSHEET`（0x0085）给出每个 sheet 的名字、类型与偏移。

危险公式与语义：

```
=EXEC("cmd /c calc")                          ' 直接执行命令行
=CALL("kernel32","VirtualAlloc","JJJJJ",...)  ' 按类型串调 DLL 导出（J=int）
=REGISTER("user32","MessageBoxA","JJJCJJ")    ' 先注册再 CALL
```

常配 `SET.VALUE`、`CHAR`、`CONCATENATE` 拼接绕过静态检测。

```bash
unzip -o challenge.xlsm -d out && cat out/xl/macrosheets/sheet1.xml
xlmdeobfuscator --file challenge.xls --extract-formulas
```

`XLMMacroDeobfuscator` 会模拟求值、展开 `CHAR` 拼接、跟踪单元格赋值，输出里标出 `EXEC`/`CALL` 的最终参数——那正是 CTF 要的「解密后命令」。解析失败时退回 `olefile` 手工读 `Workbook` 流。

### 5. 常见恶意载荷与混淆手法

自动执行入口：Word 侧 `AutoOpen`、`Document_Open`、`AutoClose`、`AutoExec`；Excel 侧 `Auto_Open`、`Workbook_Open`。分析时**所有入口都要看**，别只盯 Open。

进程与 COM 执行：

```vb
CreateObject("WScript.Shell").Run "cmd /c calc", 0, False
Shell "powershell -nop -w hidden -c ...", vbHide
CallByName CreateObject("WScript.Shell"), "Run", VbMethod, "calc"
```

Win32 API 加载 shellcode（三段式）：`VirtualAlloc` 申请 RWX → `CopyMemory` 写入 → `CreateThread` 执行；声明需 `PtrSafe`（64 位 Office 缺 `PtrSafe` 直接编译错误）。

```vb
Private Declare PtrSafe Function VirtualAlloc Lib "kernel32" _
    (ByVal lpAddress As LongPtr, ByVal dwSize As Long, _
     ByVal flAllocationType As Long, ByVal flProtect As Long) As LongPtr
```

字符串混淆三板斧：`Chr()`/`ChrW()` 逐字符拼接（`--decode` 可还原部分）、`StrReverse("llehs")`、`Split("c|m|d","|")(0)`；进阶是 `Replace`/`Mid`/`Asc` 与 `MSXML2.DOMDocument` 的 `bin.base64`。

### 6. CTF 藏 flag 位置与工程密码绕过

| 位置 | 路径/流 | 说明 |
| --- | --- | --- |
| 自定义属性 | `docProps/custom.xml` | 最常见，key/value 直给 |
| 核心属性 | `docProps/core.xml` | title/subject/author 塞 flag |
| 批注 | `word/comments.xml` | 最易被忽略 |
| 修订记录 | `word/document.xml` 的 `w:ins`/`w:del` | 删除的内容仍在 XML |
| 隐藏工作表 | `xl/workbook.xml` 的 `state="hidden"` | 配 `xl/worksheets/sheetN.xml` |
| 页眉页脚 | `word/header*.xml`、`footer*.xml` | 白色小字 |
| 文档变量 | `word/settings.xml` | `w:docVars` 可存键值 |
| 嵌入对象 | `word/embeddings/oleObject*.bin` | 二次容器，需 `oleobj` |
| 媒体 | `word/media/` | 隐写或二维码 |
| 老格式属性 | `SummaryInformation` 流 | 标题/作者/公司/自定义 |

工程密码**不加密源码**，只在 `dir` 流存校验值（`CMG`/`DPB`/`GC`），源码仍是压缩明文。绕过由易到难：① 直接用 `olevba` 读（多数题到此结束）；② 改 `dir` 里 `CMG` 值使编辑器认为无密码；③ 补丁 p-code 跳过校验；④ 改 `Unviewable` 标志位让工程可见。改 `dir` 前务必备份，偏移写错会损坏文档。**不要在宿主机打开样本试密码**，校验可能触发宏。

### 7. 动态分析：隔离环境与 API 观察

原则：离线虚拟机 + 快照 + 断网，仅在静态不足（p-code 混淆、运行时解密）时使用。观察点包括 `WINWORD.EXE`/`EXCEL.EXE` 的子进程创建、`VirtualAlloc` → `WriteProcessMemory` → `CreateThread` 调用链（API Monitor 挂 `kernel32`）、`%TEMP%`/`%APPDATA%` 下的新文件与 `WinHttpOpen` 等网络尝试。

样本在分析机不跑有四个常见原因：Trust Center 默认「禁用所有宏并通知」；网络下载文件带 Mark of the Web 被 Protected View 只读拦截；Excel 4.0 宏需单独放行；32/64 位不匹配导致 `Declare` 缺 `PtrSafe` 编译失败。对应处理（仅隔离环境）：解除文件锁定、启用所有宏、允许 VBA 工程对象模型访问、允许 XLM 宏、用与样本匹配的位数。

## 攻击链与解题流程

### Step 1：识别容器与宏存在性

- **目的**：确定 OLE2 还是 OOXML 路线，避免在错误容器浪费时间。
- **命令**：`file challenge.doc && xxd -l 16 challenge.doc && oleid challenge.doc`
- **失败分支**：`oleid` 报 not a valid OLE file 但 `xxd` 见 `PK` → 按 OOXML 走 `unzip -l` 找 `vbaProject.bin`；两者都不是 → 查是否 `{\rtf1` 伪装，转 `strings` 兜底。

### Step 2：导出宏源码

- **目的**：拿源码，定位自动执行入口与可疑调用。
- **命令**：`olevba --decode challenge.doc > vba.txt 2>&1`
- **失败分支**：只有 `VBA MACRO` 头无内容或提示工程受保护 → 进 Step 3；提示 No VBA macros 但 `oleid` 说有宏 → 转 Step 5 查 XLM。

### Step 3：处理 p-code / stomping

- **目的**：源码不可信时以 p-code 还原真实行为。
- **命令**：`olevba --show-pcode challenge.doc && pcodedmp challenge.doc`
- **失败分支**：`pcodedmp` 无输出或解析报错 → 用 `olefile` dump `_VBA_PROJECT` 流再 `xxd` 找字符串；连该流都没有 → 文档不含编译宏，回到源码路线。

### Step 4：绕过工程密码 / Unviewable

- **目的**：让受保护工程可读或可执行。
- **命令**：先 `olevba` 直读；不行再用脚本改 `dir` 的 `CMG`/`DPB` 后复读。
- **失败分支**：改后 Word 打不开 → 偏移写错，恢复备份重来；若目标只是抠 flag，直接放弃绕过，用 `strings`/`oleobj` 找。

### Step 5：检查 XLM 宏

- **目的**：补上 VBA 工具漏掉的 Excel 4.0 宏。
- **命令**：`unzip -l challenge.xlsm | grep macrosheets` 或 `xlmdeobfuscator --file challenge.xls`
- **失败分支**：工具不支持 → 手工解压 `xl/macrosheets/sheet1.xml` 读 `<f>`；老格式用 `olefile` 解析 `Workbook` 流的 `BOUNDSHEET`。

### Step 6：提取嵌入对象与元数据

- **目的**：flag 可能在 OLE Package 或属性、批注、隐藏表里。
- **命令**：`oleobj challenge.doc -o ./extract && file ./extract/*`；OOXML 侧 `grep -rai "flag" out/`
- **失败分支**：提取物 `file` 识别为 `data` → `xxd`/`binwalk` 看内部魔数；若是另一份 Office 文档 → 对提取物递归执行 Step 1。

### Step 7：隔离环境动态验证

- **目的**：确认真实行为，拿运行时解密后的载荷。
- **命令**：快照 → 解除 MOTW → 调低 Trust Center → 运行并记录 Process Monitor/API Monitor。
- **失败分支**：宏不触发 → 核对入口名拼写、Office 位数与 Protected View；仍不触发则回到 `pcodedmp` 静态还原，不强求动态。

## 常见变体与绕过

| 变体 | 特征 | 识别方法 | 应对 |
| --- | --- | --- | --- |
| VBA stomping | 源码极短/无害，p-code 完整 | `--show-pcode`、`pcodedmp` | 以 p-code 为准反汇编 |
| 仅剩 p-code | `dir` 有记录但模块流为空 | `olevba -c` 输出空 | 直接 `pcodedmp` |
| 工程密码保护 | 提示 password-protected | `olevba` WARNING | 直读或改 `CMG` |
| Unviewable 工程 | 编辑器不显示但宏可跑 | `dir` 标志位 | `olevba` 读取/改标志位 |
| Excel 4.0 XLM | `macrosheets`、`=EXEC` | `unzip -l`、`xlmdeobfuscator` | 模拟执行展开公式 |
| 隐藏工作表 | `state="hidden"`/`veryHidden` | `grep state= xl/workbook.xml` | 直接读 sheet XML |
| OLE Package 嵌入 | `ObjectPool`/`embeddings` | `oleobj` | 提取后递归 triage |
| RTF 伪装 .doc | 开头 `{\rtf1`，内含 `objdata` | `file`、`head -c 32` | 提取 hex objdata 还原 |
| Chr/StrReverse 混淆 | 大量 `Chr(`/`StrReverse` | 关键字命中 | `--decode` 或手工求值 |
| Base64 + MSXML | `DOMDocument`、`bin.base64` | 关键字命中 | 提取串本地解码 |
| 文档打开密码 | 打开即要密码 | `msoffcrypto-tool --info` | 解密后再 triage |
| 宏拆分多模块 | 逻辑分散在 Module1..N | `olevba` 全模块输出 | 按调用关系拼接 |
| 延迟/关闭执行 | `Document_Close`、定时器 | 枚举全部入口名 | 逐入口分析 |

## 工具与脚本模板

| 工具 | 建议版本 | 用途 | 关键参数 |
| --- | --- | --- | --- |
| oletools / olevba | 0.60.x | 宏提取、解码、p-code | `--decode` `--show-pcode` `-c` `--json` |
| oletools / oleid | 0.60.x | 风险打分 | 无 |
| oletools / oleobj | 0.60.x | 提取嵌入对象 | `-o DIR` |
| oletools / olemeta,oletimes | 0.60.x | 元数据、时间线 | 无 |
| pcodedmp | 1.x | p-code 反汇编 | `-d` |
| msoffcrypto-tool | 5.x | 文档加解密 | `-d` `-e` `-p` `--info` |
| XLMMacroDeobfuscator | 0.2.x | XLM 还原 | `--file` `--extract-formulas` |
| olefile | 0.46+ | OLE 流读写 | Python API |
| Process Monitor | 3.x | 动态行为观察 | 过滤 `WINWORD.EXE` |
| API Monitor | 0.13 | Win32 调用链 | Hook `kernel32` |

### 脚本 1：一键 triage（只读，不执行宏）

```python
#!/usr/bin/env python3
"""容器识别 + 宏提取 + 元数据，全流程只读。"""
import subprocess
import sys
from pathlib import Path


def run(cmd):
    print(f"\n$ {' '.join(cmd)}")
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        print((out.stdout or "").strip() or "(no stdout)")
    except Exception as exc:                      # 工具缺失时跳过，继续后面步骤
        print(f"[!] {cmd[0]} failed: {exc}")


f = sys.argv[1]
head = Path(f).read_bytes()[:8]
kind = ("OLE2/CFB" if head.startswith(b"\xd0\xcf\x11\xe0")
        else "OOXML/ZIP" if head.startswith(b"PK\x03\x04")
        else "RTF-possible" if head.startswith(b"{\\rtf") else "unknown")
print(f"[+] magic={head.hex(' ')} container={kind}")

for cmd in (["file", f], ["oleid", f], ["olevba", "--decode", f],
            ["olevba", "--show-pcode", f], ["olemeta", f]):
    run(cmd)
if kind == "OOXML/ZIP":
    run(["oleobj", f, "-o", "./_extract"])
```

### 脚本 2：olefile 遍历流 + 可疑字符串嗅探

```python
#!/usr/bin/env python3
import re
import sys

import olefile

SUSPECT = re.compile(rb"(AutoOpen|Document_Open|Workbook_Open|CreateObject|"
                     rb"WScript\.Shell|VirtualAlloc|CreateThread|flag\{)", re.I)

with olefile.OleFileIO(sys.argv[1]) as ole:
    for entry in ole.listdir(streams=True, storages=True):
        name = "/".join(entry)
        if not ole.exists(name) or ole.get_type(name) != olefile.STGTY_STREAM:
            continue
        data = ole.openstream(name).read()
        hits = sorted({m.group(0).decode("latin-1") for m in SUSPECT.finditer(data)})
        print(f"{len(data):>8}  {name}" + ("  <== " + ",".join(hits) if hits else ""))
```

### 脚本 3：XLM 公式抽取

```python
#!/usr/bin/env python3
"""从 .xlsm 抽出 macrosheets 里的公式，人工判读用。"""
import re
import sys
import zipfile

FORMULA = re.compile(r"<f[^>]*>(.*?)</f>", re.S)
with zipfile.ZipFile(sys.argv[1]) as zf:
    for name in zf.namelist():
        if "macrosheets" not in name and not name.endswith("workbook.xml"):
            continue
        text = zf.read(name).decode("utf-8", "replace")
        print(f"\n### {name}")
        for i, m in enumerate(FORMULA.finditer(text), 1):
            print(f"  [{i}] {m.group(1).replace('&quot;', '\"')[:300]}")
        if name.endswith("workbook.xml"):
            for sheet in re.findall(r"<sheet [^>]*/>", text):
                print("  ", sheet[:200])
```

## 易错点与验证

| 易错点 | 现象 | 正确做法 |
| --- | --- | --- |
| 只信扩展名 | `.doc` 实为 RTF 或 zip | 以 `xxd` 魔数为准 |
| 只跑 `olevba` | 源码干净但行为可疑 | 补 `--show-pcode` + `pcodedmp` |
| 改名 `.docm`→`.docx` 以为无宏 | 宏仍在 `vbaProject.bin` | 解包确认该文件是否存在 |
| 混淆文档密码与工程密码 | `-d -p` 解不开宏 | 工程密码用 `olevba` 直读 |
| 只看 `Macros/VBA` | 漏掉 `_VBA_PROJECT_CUR` 模块 | `olefile.listdir` 全量列出 |
| `dir` 流当明文读 | 得到乱码 | 先按 MS-OVBA 解压 |
| 宿主直接打开样本 | 可能执行恶意宏 | 隔离虚拟机 + 快照 + 断网 |
| 忽略 XLM | VBA 检测全空但文件可疑 | 查 `macrosheets` / 跑 xlmdeobfuscator |
| 忘解除 MOTW | 宏在分析机不触发 | 解除锁定、调 Trust Center |
| 位数错配 | `Declare` 报错或崩溃 | 换匹配位数 Office 或只做静态 |
| `strings` 漏宽字符 | 中文/UTF-16 找不到 | 用 `strings -el` 或 `grep -a` |

提交前逐条验证：`docProps/custom.xml` 与 `core.xml` 是否搜过；所有模块（含 `ThisDocument`/`ThisWorkbook`）是否都导出；源码与 p-code 是否比对过且冲突时以 p-code 为准；XLM 宏表与隐藏工作表是否查过；`ObjectPool`/`embeddings` 里的对象是否都提取并二次识别；批注、修订、页眉页脚、`settings.xml` 是否搜过；不确定的版本号/编号是否标了「需实测」而非编造。

## 进阶方向

- **MS-OVBA 压缩算法手写实现**：自行解压 `dir` 与模块流，可处理被篡改偏移的样本，不依赖 oletools 的容错。
- **p-code 反编译为伪源码**：基于 `pcodedmp` 指令流做控制流重建，比人工读反汇编快得多。
- **XLM 公式求值器**：理解 `ptg` 结构后自写模拟器，绕开现有工具的兼容性限制。
- **Office 隐写系统性梳理**：`rsid`、`w:proofErr`、`app.xml` 等冷门节点常被忽略。
- **RTF 中的 OLE 对象**：`objdata` hex 还原与 `objupdate` 触发机制，是绕过宏检测的常见路径。
- **检测工程视角**：从 `dir` 一致性、源码/p-code 差异、异常 `CMG` 构造检测规则，反向加深格式理解。

## 参考来源

### 1. Microsoft - MS-OVBA: Office VBA File Format Structure
https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-ovba/575462ba-bf67-4190-9fac-c275523c75fc
VBA 工程存储规范：`dir` 流、压缩算法、`CMG`/`DPB` 权威定义。访问于 2026-12-08

### 2. Microsoft - MS-CFB: Compound File Binary File Format
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/53989ce4-7b05-4f8d-829b-d08d6148375b
OLE2/CFB 容器结构：扇区、FAT、目录项。访问于 2026-12-08

### 3. decalage - oletools
https://github.com/decalage2/oletools
olevba/oleid/oleobj/olemeta/oletimes 官方仓库。访问于 2026-12-08

### 4. decalage - oletools wiki: olevba
https://github.com/decalage2/oletools/wiki/olevba
`--decode`、`--show-pcode` 等参数说明与输出示例。访问于 2026-12-08

### 5. Bontchev - pcodedmp
https://github.com/bontchev/pcodedmp
VBA p-code 反汇编器，stomping 分析核心工具。访问于 2026-12-08

### 6. nolze - msoffcrypto-tool
https://github.com/nolze/msoffcrypto-tool
Office 文档加解密，支持 Standard/AES/Agile。访问于 2026-12-08

### 7. DissectMalware - XLMMacroDeobfuscator
https://github.com/DissectMalware/XLMMacroDeobfuscator
Excel 4.0 宏解析与模拟执行工具。访问于 2026-12-08

### 8. Microsoft - Macro security / Trust Center settings
https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked
宏阻止策略说明，解释分析机为何不触发宏。访问于 2026-12-08

### 9. Microsoft - Trusted locations for Office files
https://learn.microsoft.com/en-us/deployoffice/security/trusted-locations
受信任位置与宏安全配置项。访问于 2026-12-08
