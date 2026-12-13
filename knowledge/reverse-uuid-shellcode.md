---
title: "CTF Reverse - UUID Shellcode 编码"
categories: ["reverse"]
topics:
  - "UuidFromStringA 的 16 字节落点"
  - "UUID 三段小端字节序换算"
  - "堆分配与执行权限切换时机"
  - "API 调用序列的检测面"
  - "与 MAC/IPv6/IPv4 编码的差异"
signals:
  - ".rdata 中出现成片 36 字符、仅由十六进制与连字符组成的字符串"
  - "导入表出现 rpcrt4.dll!UuidFromStringA 或 UuidFromStringW"
  - "HeapCreate 的参数含 0x00040000（HEAP_CREATE_ENABLE_EXECUTE）"
  - "解码循环对写指针做固定 +0x10 步进"
  - "进程出现 MEM_PRIVATE 且 RWX 的堆区，内容熵接近 6.5 以上"
  - "字符串数量与载荷长度呈约 37:16 的比例膨胀"
  - "解码后紧接 EnumSystemLocalesA/CreateFiber/CreateThread 一类回调执行"
  - "UUID 字符串大小写混排或带花括号，用于绕开固定正则"
load_when: "在样本或题目里看到大量 UUID 形态字符串、UuidFromStringA 导入或 16 字节步进的解码循环，需要还原载荷字节或判断当前检测面时加载本文。"
---

# CTF Reverse - UUID Shellcode 编码

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)、24H2 (26100)；rpcrt4 为系统组件，x86/x64 同构
> **最后更新**：2026-12-14
> **覆盖**：UUID 作为 shellcode 载体的字节序换算、`UuidFromStringA` 的 16 字节落点、堆/虚拟内存的权限切换时机、该 API 序列在静态与内存两层的检测面；不覆盖通用解码桩与 PE 解析
> **参考**：Microsoft Learn《UuidFromStringA》《UuidToStringA》《HeapCreate》；RFC 9562（UUID 规范）；MITRE ATT&CK T1027/T1140
> **边界**：通用 shellcode 编码器与解码桩（XOR/RC4 解码循环、PEB 遍历、栈上执行）归 `knowledge/pwn-shellcode-encoder-stub.md`，本文只讲 UUID 这一种载体形态与它的失效分层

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

1. **成片的 36 字符字符串**：`.rdata`/`.data` 里连续出现 `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` 形态、只含 `[0-9a-f-]` 的串，且数量与文件大小成比例。含义：16 字节载荷被编码成文本。下一步：`strings -n 36 sample.exe | grep -Eic '^[0-9a-fA-F-]{36}$'`，命中数 × 16 就是载荷长度下界。
2. **导入 `rpcrt4!UuidFromStringA`**：绝大多数业务程序用 `CoCreateGuid`/`UuidToString`，不会导入“字符串转 UUID”。下一步：`dumpbin /imports sample.exe | findstr /i uuid`，同时看是否也导入了 `HeapCreate`。
3. **`HeapCreate` 参数 `0x00040000`**：`HEAP_CREATE_ENABLE_EXECUTE` 让堆页直接可执行，省掉 `VirtualProtect`，但也让“私有 RWX”成为一个显眼信号。下一步：在 IDA 里对该立即数做交叉引用，看返回值是否被 `HeapAlloc` 立即消费。
4. **写指针固定 `+0x10` 步进**：解码循环里 `add rdi, 10h` / `add rbx, 10` 是 UUID 编码的结构性指纹（16 字节/段）。下一步：反编译该循环，确认每轮调用 `UuidFromStringA(dst_cursor, str_ptr)` 后 `str_ptr += 0x25`（37 字节，含 NUL）。
5. **私有 RWX 区**：`Type=MEM_PRIVATE`、`Protect=PAGE_EXECUTE_READWRITE` 的 region，大小约为载荷的整数倍。含义：解码后没有做权限收窄。下一步：`pe-sieve64.exe /pid <pid> /dmode 3`，看 “private RWX” region 是否以 `MZ` 开头。
6. **低熵但字符串密布**：UUID 编码的膨胀是 2.3 倍，编码后整体熵反而可能低于加密载荷；只按“高熵段”做 YARA 会漏。下一步：按 4KB 窗口统计 `[0-9a-f-]` 字符占比，而不是只算香农熵。
7. **解码后紧跟回调执行**：`EnumSystemLocalesA`/`EnumFontsA`/`CreateFiber`/`CreateThread` 出现在解码循环之后。含义：不直接 `call` 载荷，而是借系统回调。下一步：确认回调函数的地址来源（`VirtualAlloc` 返回值还是 `HeapAlloc` 返回值）。
8. **大小写混排或带花括号的 UUID**：`UuidFromStringA` 对大小写与 `{}` 都宽容，变体用混排绕静态正则。下一步：正则要忽略大小写并允许可选花括号，否则漏段。

## 核心知识点

### UuidFromStringA 的语义与 16 字节落点

`UuidFromStringA(RPC_CSTR StringUuid, UUID *Uuid)` 是 rpcrt4 的导出，把一个规范文本 UUID 解析成 16 字节二进制，成功返回 `RPC_S_OK`（0），格式非法返回 `RPC_S_INVALID_STRING_UUID`。它的价值在于：**目标缓冲区由调用者给，函数只负责写 16 字节**——这正好是一个“逐段拼载荷”的原语。

- 输入必须严格是 8-4-4-4-12 的十六进制分组，允许外层 `{}`，不接受前后空白、不接受 `0x` 前缀、不接受少于 36 字符的缩写形式。
- 输出直接写进 `Uuid` 指向的 16 字节，不分配内存、不校验目标可写性；目标指针可以是堆、栈、`VirtualAlloc` 的页。
- `UuidFromStringW` 是宽字符版本，行为相同但字符串体积翻倍，静态上更显眼，实战中少见。
- 常见写法是“一段字符串数组 + 一个自增的目标指针”，循环体只有三条指令量级：

```c
// 最小调用形态：每轮写 16 字节，指针后移 0x10
for (int i = 0; i < count; i++) {
    if (UuidFromStringA((RPC_CSTR)uuids[i], (UUID *)(dst + i * 16)) != RPC_S_OK)
        break;                       // 失败必须 break，否则后续段全错位
}
```

### UUID 字节序：三个小端字段与 Data4

`UUID` 结构是 `Data1:u32`、`Data2:u16`、`Data3:u16`、`Data4:u8[8]`。前三个字段在小端机器上按小端存，`Data4` 按字节原样存，于是文本的十六进制顺序和内存字节顺序**在头 8 个字节上整体反转**。想把内存字节 `B0..B15` 写成 UUID 文本，必须按下列分组重排：

| 文本分组 | 对应内存字节 | 说明 |
| --- | --- | --- |
| 第 1 组（8 hex） | `B3 B2 B1 B0` | `Data1` 小端，整体倒序 |
| 第 2 组（4 hex） | `B5 B4` | `Data2` 小端 |
| 第 3 组（4 hex） | `B7 B6` | `Data3` 小端 |
| 第 4 组（4 hex） | `B8 B9` | `Data4[0..1]` 原序 |
| 第 5 组（12 hex） | `B10..B15` | `Data4[2..7]` 原序 |

反过来做解码时，最容易犯的错是“把 36 个 hex 直接 `bytes.fromhex()` 拼起来”——这样得到的是文本顺序，不是 `UuidFromStringA` 写进内存的顺序；表现是载荷“能看见正确的字节片段，但每条指令都错位 4 字节”，反汇编出来一串无意义的 `add`/`or`。

```python
# 文本序 -> 内存序（解码时必须做这一步）
raw = bytes.fromhex(uuid_text.replace("-", ""))
mem = raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:]
```

### 堆分配与执行权限切换时机

三种落点，检测面依次升高：

- **`HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0)` + `HeapAlloc`**：堆页从创建起就可执行，解码完直接当代码跑，全程没有 `VirtualProtect` 调用。代价是进程里出现一个“私有、可执行、无文件后备”的堆区，`pe-sieve`/`hollows_hunter` 与 EDR 的私有可执行页扫描都会命中。
- **`VirtualAlloc(PAGE_READWRITE)` → 解码 → `VirtualProtect(PAGE_EXECUTE_READ)`**：写入期不可执行，扫描器在“写入窗口”内看不到 RWX；但 `NtProtectVirtualMemory` 调用序列本身是遥测点，且收窄后的 RX 私有页仍然异常（正常模块页是 `MEM_IMAGE`）。
- **栈上缓冲**：省掉分配，适合小于 4KB 的载荷；但栈可执行需要改栈页保护或依赖已可执行的栈（默认不可执行），实际收益有限，只在小载荷 demo 里常见。

权限切换的时机决定“扫描器看到什么”：先 RW 再 RX 的写法在任意时刻都不存在 RWX 页，这是它相对 `HeapCreate` 的唯一优势；但如果解码循环与执行之间没有间隔，扫描器仍可能抓到 RX 私有页。

### API 调用序列的检测面

单看任一 API 都不足以定性，组合起来才有判别力：

- `HeapCreate(0x40000)` 在正常软件里极罕见（合法 JIT 一般用 `VirtualAlloc`），是强前置。
- `UuidFromStringA` 连续调用次数 > 8，且目标指针单调 +0x10，几乎只能是编码载荷。
- 解码后 1 秒内出现 `CreateThread`/`CreateFiber`/`EnumSystemLocalesA`/`Callback` 类执行，形成“解码 → 执行”时序。
- 内存侧：私有可执行页 + 页内出现 `MZ` 或典型 shellcode 前导（`fc e8`、`e8 00 00 00 00` 的 call-pop 取址）。
- 静态侧：`.rdata` 里 36 字符字符串的密度、导入表里 rpcrt4 与 heapapi 的共现、以及“字符串总量 / 代码量”比例异常。

检测工程上的关键点：这类样本可以没有加密、没有高熵、没有可疑导入（动态解析），所以**不能只靠熵**；应按“字符串形态 + API 序列 + 内存页属性”三件套打分。

### 与 MAC/IPv6/IPv4 编码的差别

| 维度 | UUID | IPv6 | MAC | IPv4 |
| --- | --- | --- | --- | --- |
| 每段字节 | 16 | 16 | 6 | 4 |
| 字节序处理 | 前 8 字节需倒序 | 网络序，直接拼 | 直接拼 | 直接拼 |
| 解析 API | `UuidFromStringA` | `inet_pton(AF_INET6)` / `RtlIpv6StringToAddressA` | `sscanf` / `RtlEthernetStringToAddressA` | `inet_pton(AF_INET)` / `RtlIpv4StringToAddressA` |
| 依赖初始化 | 无 | 需 `WSAStartup`（用 ws2_32 时） | 无 | 需 `WSAStartup` |
| 文本形态辨识度 | 中（UUID 在配置里常见） | 高（成片 IPv6 字面量罕见） | 高（成片 MAC 罕见） | 低（IP 字符串太常见） |
| 膨胀比 | ≈2.3× | ≈3.4× | ≈2.8× | ≈2.0× |

UUID 的独特优势是**不需要网络栈初始化**，也不引入 `ws2_32` 这类可疑导入；劣势是字节序换算最容易写错，且 2021 年后该手法已被广泛收录进检测规则。MAC/IPv6 见 `knowledge/reverse-mac-ipv6-shellcode.md`。

### 时效性：当前版本窗口与失效分层

- **依赖的版本面**：`UuidFromStringA` 自 Windows 2000 起就在 rpcrt4 中导出，Win10 22H2 / Win11 23H2·24H2 未移除；`HEAP_CREATE_ENABLE_EXECUTE` 自 XP 起存在。该原语不依赖任何私有结构，属于“系统保证可用”的一类。
- **当前状态分层**：原语成立（API 不会消失，COM/RPC 组件内部仍在用）；需要额外前置条件（要能分配可执行内存、要躲开基于 API 序列的规则）；已被默认策略封堵的部分——**裸的 `HeapCreate(0x40000)` + `UuidFromStringA` 循环**在 2022 年之后的商用 EDR 上基本必报。
- **失效原因不是补丁**：没有补丁修改 `UuidFromStringA` 的行为。失效来自 2021 年该技术公开后，检测侧把“16 字节步进 + 可执行堆”做成行为规则，以及内存扫描器把“私有 RWX/RX 无后备页”作为通用信号。也就是说，**编码仍然正确，可见性已经拉满**。
- **近 24 个月（2024–2026）变化**：内存扫描从“扫 RWX”转向“扫私有可执行页 + PE 头残留”，`HeapCreate` 可执行堆单独成规则；同时 EDR 普遍对 `UuidFromStringA` 的调用频次做统计。结果是该载体从“免杀技巧”退化为“CTF 与教学载体”，实战中只在与其他分层（动态解析、分片、二次编码）叠加时才有意义。
- **CTF 视角**：题目给出 UUID 字符串表时，99% 的考点就是字节序换算与顺序（按文件偏移、而非按字符串表声明顺序）。解码脚本跑通后，先看结果前两字节是不是 `MZ` 或 `fc e8`，能立刻判断是否需要再套一层 XOR。

## 攻击链与解题流程

### Step 1 定位编码数据

**目的**：确认样本里存在 UUID 形态的字符串表，并估算载荷长度。

**命令**：

```bash
strings -n 36 sample.exe | grep -Eic '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
# 或直接用脚本统计（见工具节），输出段数
python uuid_decode.py sample.exe payload.bin
```

**失败分支**：字符串数量为 0 但导入表有 `UuidFromStringA` → 字符串可能被二次编码（XOR/Base64）后运行时还原，转 Step 3 动态断点；字符串存在但不满 36 字符 → 可能是分片拼接，需按解码循环的读取顺序还原。

### Step 2 复核字节序

**目的**：把文本序换成 `UuidFromStringA` 的内存序，避免“看起来对、执行全错位”。

**命令**：

```python
raw = bytes.fromhex(text.replace("-", ""))
mem = raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:]   # 前 8 字节重排
print(mem[:8].hex())        # 期望看到 4d 5a（MZ）或 fc e8（call-pop）
```

**失败分支**：前两字节不是 `MZ`/`fc e8`/`e8` → 先用单段验证：取第一段解码，与调试器里 `UuidFromStringA` 写入后的内存逐字节比对；仍不符则说明样本用的是 `UuidFromStringW` 或自定义了分组顺序。

### Step 3 动态确认落点

**目的**：在真实进程里确认解码目标地址、分配方式与执行方式。

**命令**：

```
x64dbg: bp rpcrt4.UuidFromStringA
  命令栏: log "{p:arg1} -> {p:arg2}"
  命中 30 次后看 arg2 的递增步长是否为 0x10
```

**失败分支**：断点不命中 → 函数被动态解析（PEB 遍历/hash），改在 `HeapAlloc`/`VirtualAlloc` 返回处下断；命中但 arg2 不递增 → 解码器每轮重置指针（覆盖式写入），需按写入顺序而非地址顺序重组。

### Step 4 取出并校验载荷

**目的**：把内存里的最终字节 dump 出来，确认可执行。

**命令**：

```powershell
pe-sieve64.exe /pid <pid> /dmode 3
# 输出中找 "private RWX" 或 "private RX" 的 region，记下 base/size
# 用 Process Hacker 的 "Read Memory" 导出该 region
```

**失败分支**：region 内容不是 `MZ` 也不是有效指令 → 命中的是解码前的堆页，等解码循环结束后再 dump；载荷已在执行但页被改回 RW → 从线程 `Rip` 反查最近的可执行页。

### Step 5 交叉验证与结论

**目的**：确认“编码 → 解码 → 执行”整条链，而不是只拿到一段可疑字节。

**命令**：

```bash
# 静态侧：导入 + 字符串密度 + 段步进
dumpbin /imports sample.exe | findstr /i "uuid heap"
# 动态侧：ETW/API Monitor 看调用序列是否与静态一致
```

**失败分支**：静态有导入但动态从不调用 → 可能是诱饵分支（反沙箱门控后才走），需先满足门控条件；动态调用但载荷不执行 → 检查权限切换与回调注册是否被 CFG 拦截（见 `knowledge/reverse-thread-context-rop.md` 的落地约束）。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 可执行堆（`HeapCreate 0x40000`） | 默认场景 | 无 `VirtualProtect`，解码即可跑 | 私有 RWX 堆区，内存扫描必命中 |
| RW 堆 → `VirtualProtect` RX | 想避开 RWX | 写入窗口不可执行 | `NtProtectVirtualMemory` 序列 + 私有 RX 页 |
| 栈上缓冲 | 载荷 < 4KB | 无堆分配特征 | 需可执行栈，默认被 DEP 拦 |
| 字符串再 XOR/Base64 | 绕字符串正则 | 静态看不到 36 字符形态 | 多一层解码，运行时仍落到同一 API |
| 动态解析 `UuidFromStringA` | 绕导入表规则 | 无 rpcrt4 导入 | PEB 遍历/hash 本身是行为特征 |
| `UuidFromStringW` | 绕窄字符正则 | 字符串体积翻倍 | 宽字符表更显眼，且 CRT 依赖增加 |
| 只保留 UUID 形态的假表 | 误导分析 | 真实解码器自实现，不调 API | 静态误导有效，动态仍露解码循环 |
| 与 MAC/IPv6 混编 | 打散 16 字节模式 | 段长在 6/16 间交替 | 需多套解码分支，代码量上升 |

两条经验：其一，变体很少改“16 字节步进”这个结构特征，因为改了就失去“一段一条指令”的便利；其二，真正有效的绕过不在编码，而在**执行方式**（回调、APC、上下文改写），编码只负责让静态扫描看不到明文。

## 工具与脚本模板

- **dumpbin**：`/imports` 看 rpcrt4 与 heapapi 共现，`/headers` 看节区大小与 `.rdata` 占比。
- **IDA Pro / Ghidra**：对 `UuidFromStringA` 的 xref 找解码循环，看目标指针步进与循环上界；Ghidra 的 decompiler 更容易读出“字符串数组 + 自增指针”结构。
- **x64dbg**：在 `UuidFromStringA` 下条件断点，日志打印 `arg1/arg2`，30 次命中即可画出写入布局。
- **Process Hacker / System Informer**：内存页视图按 `Protect` 排序，直接找 `RWX`/`RX` 且 `Type=Private` 的 region，右键 dump。
- **pe-sieve**：`/pid <pid> /dmode 3`，输出 shellcode 扫描与私有可执行页，配合 `/shellc` 看是否识别为 shellcode。
- **hollows_hunter**：无 PID 时全机扫，先按“私有可执行页”筛进程。
- **strings / FLOSS**：`strings -n 36` 快速定位字符串表；FLOSS 能解出运行时拼接的字符串，适合变体。
- **YARA**：写“36 字符 UUID 密度 + rpcrt4 导入 + 0x40000 常量”的组合规则，比单特征稳。
- **pefile**：解析节区、导入表，统计 `.rdata` 中 UUID 形态字符串数量，批量筛样本。
- **API Monitor**：对 `UuidFromStringA`/`HeapAlloc` 下钩，实时看参数，适合不愿开调试器的场合。
- **CyberChef**：手工验证字节序（`Swap endianness` 按 4/2/2 分组），适合单段快速核对。
- **Wireshark/Procmon**：仅在载荷带网络/文件行为时补时间线，与编码本身无关。

下面脚本是纯解析器：按文件偏移顺序提取 UUID 字符串、做字节序换算、输出载荷并给出前 32 字节预览。

```python
# uuid_decode.py —— 从样本中按出现顺序提取 UUID 字符串并还原为内存序字节
# 用法: python uuid_decode.py <input> <output.bin>
import re, sys

PAT = re.compile(
    rb"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    rb"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?"
)


def uuid_to_mem(s: bytes) -> bytes:
    """文本 UUID -> UuidFromStringA 实际写入的 16 字节（前 8 字节按 4/2/2 倒序）"""
    h = s.strip(b"{}").replace(b"-", b"").decode("ascii")
    raw = bytes.fromhex(h)                 # 文本顺序
    return raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:]


def main(src: str, dst: str) -> None:
    data = open(src, "rb").read()
    segs = [uuid_to_mem(m.group(0)) for m in PAT.finditer(data)]
    payload = b"".join(segs)
    open(dst, "wb").write(payload)

    head = payload[:32]
    print("segments=%d  bytes=%d  (膨胀比 %.2fx)"
          % (len(segs), len(payload), len(segs) * 37 / max(len(payload), 1)))
    print("head:", head.hex(" "))
    # 常见前导：4d 5a = MZ；fc e8 = call-pop；e8 = call rel32
    if head[:2] == b"MZ":
        print("判定: PE 镜像（下一步用 pefile/PE-bear 解析）")
    elif head[:2] == b"\xfc\xe8" or head[:1] == b"\xe8":
        print("判定: 裸 shellcode（下一步反汇编或交给 scdbg）")
    else:
        print("判定: 非典型前导，可能还有一层 XOR/压缩")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
```

脚本只做“文本 → 字节”的确定性换算，不执行载荷；若 `head` 段看起来是随机字节，说明样本在 UUID 之外还叠了一层编码，需要回到 Step 1 重新确认字符串来源。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解码出的字节“大体对、每条指令错位 4 字节” | 只做了 `fromhex`，没有做 4/2/2 小端倒序 | 取第一段单独解码，与调试器写入的 16 字节逐字节比对 |
| 段数对但总长不是 16 的倍数 | 正则误匹配了非 UUID 的 36 字符串，或漏了花括号变体 | 打印每段长度，全部应为 16；正则加 `\{?` 并忽略大小写 |
| 载荷能跑但立即崩 | 解码顺序按字符串表声明顺序而非文件偏移顺序 | 按 `m.start()` 排序后再拼，与解码循环的读取顺序对齐 |
| `UuidFromStringA` 返回非 0 | 字符串含空格/`0x` 前缀/段数不足，函数只写了一半 | 检查返回值并 break；用单段最小输入验证格式 |
| 内存里找不到 `MZ` | 编码的是裸 shellcode，本来就没有 PE 头 | 按前导字节判断（`fc e8`/`e8`），直接交反汇编 |
| 扫描器报“高熵加密载荷”但样本明明没加密 | 只看熵不看字符串形态 | 按 4KB 窗口统计 hex 字符占比，UUID 段熵并不高 |
| 动态断点不命中 `UuidFromStringA` | 函数被动态解析或换用 `W` 版本 | 在 `HeapAlloc`/`VirtualAlloc` 返回处下断，或对 `rpcrt4` 基址 + 导出偏移下硬件断点 |
| 解出的载荷在 `HeapCreate` 页里却执行失败 | 堆页可执行但 DEP/CFG 策略或页保护被后续改动 | 用 `VirtualQueryEx` 复查 `Protect` 是否仍含执行位 |

验证的固定顺序：先确认“段数与每段 16 字节”，再确认“字节序”，最后才判断“载荷类型”。顺序颠倒时，最典型的误判是把字节序错误的载荷当成“加密载荷”继续找密钥。

## 进阶方向

- **非标准分组顺序**：少数变体把 16 字节按 `Data4` 优先或 8/8 对半切分再套 UUID 外壳，`UuidFromStringA` 仍能解析但内存布局不同——未验证，需按样本的解码循环实测。
- **UUID 表 + 运行时重排**：字符串表顺序与写入顺序不一致（索引表打乱），静态按偏移解码会错；需要从解码循环的索引数组复原顺序。
- **与 CFG/ACG 的交互**：开启 Arbitrary Code Guard 的进程禁止新增可执行页，`HeapCreate(ENABLE_EXECUTE)` 与 `VirtualProtect` 都会失败——具体失败码与进程策略相关，需在目标构建复测。
- **检测侧的反向工程**：主流 EDR 对该序列的规则粒度（调用次数阈值、是否看返回值）未公开，可用受控样本做灰盒测试，标注“未验证”。
- **跨架构复用**：ARM64 上 `UuidFromStringA` 行为一致，但 shellcode 需重编；WOW64 进程里 32 位解码器调用同一 API，落点仍是 16 字节，无额外差异。

## 参考来源

- [UuidFromStringA function (rpcdce.h)](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-uuidfromstringa) （访问于 2026-12-14）
- [UuidToStringA function (rpcdce.h)](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-uuidtostringa) （访问于 2026-12-14）
- [HeapCreate function (heapapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapcreate) （访问于 2026-12-14）
- [VirtualProtect function (memoryapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect) （访问于 2026-12-14）
- [RFC 9562: Universally Unique IDentifiers (UUIDs)](https://www.rfc-editor.org/rfc/rfc9562) （访问于 2026-12-14）
- [MITRE ATT&CK T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) （访问于 2026-12-14）
- [MITRE ATT&CK T1140 Deobfuscate/Decode Files or Information](https://attack.mitre.org/techniques/T1140/) （访问于 2026-12-14）
- [hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
