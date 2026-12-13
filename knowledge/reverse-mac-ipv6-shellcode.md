---
title: "CTF Reverse - MAC 与 IPv6 Shellcode 编码"
categories: ["reverse"]
topics:
  - "inet_pton 的族语义与返回值"
  - "MAC 冒号分隔与 sscanf 返回值"
  - "IPv6 双冒号与段数陷阱"
  - "字符串常量的静态可见性"
  - "执行前的 RW→RX 切换"
signals:
  - ".rdata 中出现成片的 aa:bb:cc:dd:ee:ff 形态字符串"
  - ".rdata 中出现成片的 IPv6 字面量，含 :: 压缩或全 8 组两种形态"
  - "导入 ws2_32.dll!inet_pton，且伴随 WSAStartup 调用"
  - "导入 ntdll!RtlIpv6StringToAddressA 或 RtlEthernetStringToAddressA"
  - "解码循环对目标指针做 +6 或 +16 的固定步进"
  - ".rdata 中出现 %2x:%2x:%2x:%2x:%2x:%2x 一类 sscanf 格式串"
  - "进程出现 MEM_PRIVATE 可执行页，且页内偏移与字符串表段数吻合"
  - "字符串表中混有非法段（5 位十六进制组、双冒号），提示解析器有失败回退分支"
load_when: "在样本或题目里看到成片 MAC/IPv6 字面量、inet_pton 或 Rtl*StringToAddress 系列调用、以及 6/16 字节步进的解码循环时加载本文。"
---

# CTF Reverse - MAC 与 IPv6 Shellcode 编码

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)、24H2 (26100)；IPv6 文本表示按 RFC 4291/5952
> **最后更新**：2026-12-14
> **覆盖**：MAC 与 IPv6 两种文本载体如何承载 shellcode、`inet_pton`/`sscanf`/`Rtl*StringToAddress` 的还原路径、双冒号与段宽度的失败点、执行前的页权限切换、字符串常量的检测面；不覆盖通用解码桩与 PE 解析
> **参考**：Microsoft Learn《inet_pton》《RtlIpv6StringToAddressA》《RtlEthernetStringToAddressA》；RFC 4291；RFC 5952
> **边界**：通用 shellcode 编码器与解码桩（XOR/RC4 解码循环、PEB 遍历、栈上执行）归 `knowledge/pwn-shellcode-encoder-stub.md`，本文只讲 MAC/IPv6 载体的字节语义与检测面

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

1. **成片的 `aa:bb:cc:dd:ee:ff`**：MAC 地址在正常程序里最多出现个位数（网卡信息、配置），成片出现（几十条）只能是数据集。含义：每段 6 字节载荷。下一步：`grep -Eo '([0-9a-f]{2}:){5}[0-9a-f]{2}' sample.bin | wc -l`，段数 × 6 即载荷下界。
2. **成片的 IPv6 字面量**：同一个文件里出现几十条 `2001:...`/`fe80:...` 形态字符串，且长度接近 39 字符（全 8 组）或 16–39（带 `::`）。含义：每段 16 字节。下一步：按 `::` 是否存在分两组统计，判断编码器用的是压缩形态还是全组形态。
3. **导入 `ws2_32!inet_pton`**：该 API 的唯一用途是“文本 IP → 二进制”，业务代码通常只在解析配置文件时调用一两次。下一步：`dumpbin /imports sample.exe | findstr /i "inet_pton ws2_32"`，看是否同时导入 `WSAStartup`。
4. **导入 `ntdll!RtlIpv6StringToAddressA`**：绕开 Winsock 的替代路径，隐蔽性更高，正常业务几乎不用。下一步：`dumpbin /exports C:\Windows\System32\ntdll.dll | findstr /i "RtlIpv6 RtlEthernet"` 确认导出名，再看样本的解析方式（哈希/PEB 遍历）。
5. **固定步进 `+6` 或 `+0x10`**：解码循环里 `add rsi, 6` / `add rdi, 10h` 直接暴露段长。下一步：反编译循环，看步进是否与字符串长度相关（MAC 段 17 字符 + NUL，IPv6 段变长）。
6. **`sscanf` 格式串**：`.rdata` 里出现 `%2x:%2x:%2x:%2x:%2x:%2x` 或 `%02x:%02x:...`，是 MAC 解码的直接证据。下一步：交叉引用该格式串，确认返回值是否与 6 比较。
7. **私有可执行页**：`Type=MEM_PRIVATE` + 可执行，内容长度与段数 × 段长吻合。下一步：`pe-sieve64.exe /pid <pid> /dmode 3`，把页首 16 字节与解码结果比对。
8. **混入非法段**：字符串表里出现 5 位十六进制组、连续两个 `::`、或以 `:` 结尾的段，说明编码器知道它会失败、并留了 `if (ret != 1) continue` 的回退。含义：载荷可能被拆成“合法段 + 修正段”两批写入。下一步：找解码循环里的错误分支，按分支逻辑重建写入顺序。

## 核心知识点

### inet_pton 的族语义与返回值

`inet_pton(int Family, PCSTR pszAddrString, PVOID pAddrBuf)` 把文本地址转成二进制，返回值三态：

- `1`：成功，`AF_INET` 写 4 字节、`AF_INET6` 写 16 字节，**网络字节序（大端）**，正好等于 shellcode 的内存顺序，不需要像 UUID 那样倒序。
- `0`：字符串不是该族的合法表示，`pAddrBuf` 内容未定义（POSIX 明确不保证不被改写），因此不能“忽略返回值继续拼”。
- `-1`：族不支持，或 Winsock 尚未初始化（`WSANOTINITIALISED` 一类）。

Windows 上有两条等价路径：`ws2_32!inet_pton`（需要 Winsock 生态）与 `ntdll!RtlIpv6StringToAddressA`（无 Winsock 依赖）。两者对字符串的宽容度不完全一致（例如大小写、前导零、IPv4 混合尾段），跨实现复用时必须按目标 API 逐个复测。

```c
// 16 字节/段的解码骨架：失败必须 break，否则后续段整体错位
for (i = 0; i < n; i++) {
    if (inet_pton(AF_INET6, seg[i], dst + i * 16) != 1)
        break;
}
```

### MAC 编解码：冒号分隔与 sscanf 返回值

MAC 没有 `AF_MAC` 族，`inet_pton` 不支持它，所以 MAC 载体一定走下面三条之一：

- **`sscanf("%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx", ...)`**：最轻量，但 `%hhx` 在旧版 msvcrt 上支持不一致，UCRT 才稳定；`%2x` 读进 `unsigned int` 再截断更保险。必须检查返回值等于 6，否则最后一段会保留未初始化值。
- **`RtlEthernetStringToAddressA`**（ip2string.h，ntdll 导出）：文档示例用连字符分隔，冒号能否接受取决于实现，需按目标构建实测；它的好处是不依赖 CRT 的 `sscanf`，静态上看不到格式串。
- **手写 `strtoul` 循环**：每两位解析一次，最可控，但代码量最大，反编译特征也最明显（一堆 16 进制字符判断）。

编码侧对称：`sprintf("%02x:%02x:%02x:%02x:%02x:%02x", ...)` 生成 17 字符段；注意段与段之间不能再拼分隔符，否则解码时 `sscanf` 会把下一段的开头吞进当前段。

### IPv6 编解码：双冒号与段数陷阱

IPv6 文本是 8 组 16 位，规则来自 RFC 4291，规范写法见 RFC 5952。作为载体时，失败点集中在四处：

- **`::` 只能出现一次**，且至少压缩一组。手写编码器若对每个 16 位零组都输出 `::`，字符串立即非法，`inet_pton` 返回 0。
- **组宽 1–4 个十六进制字符**。把 16 字节按 `%04x` 输出最稳；若按 `%x` 输出，前导零丢失虽合法，但某些自实现解析器会按固定宽度切片而错位。
- **不带 `::` 时必须恰好 8 组**。少一组就非法，多一组（9 组）也非法；这是“解出来一半、后半段全错”的常见原因。
- **IPv4 混合尾段**：`::ffff:1.2.3.4` 合法且仍产生 16 字节，尾段按 IPv4 解析。载荷字节偶然构成合法点分四段时，解析结果可能与本意不同——编码器应避免生成以点分形态结尾的段。

对 CTF 而言更实用的判据是：**全 8 组、每段 4 位十六进制、无 `::`** 的字符串表，几乎只能是机器生成的；而带 `::` 的表说明编码器用了 `inet_ntop` 的压缩输出，解码时必须用同一套规则还原，不能按字符数切分。

```c
// 编码侧：固定 8 组、固定宽度，彻底避开 :: 与段数歧义
sprintf(buf, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:"
              "%02x%02x:%02x%02x:%02x%02x:%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
```

### 执行前的 RW→RX 切换与页属性

字符串常量在 `.rdata` 里是不可执行的，载荷必须先复制到可写内存，再切权限：

- 标准路径：`VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)` → 解码写入 → `VirtualProtect(addr, size, PAGE_EXECUTE_READ, &old)` → 执行。
- 投机路径：直接 `VirtualAlloc(..., PAGE_EXECUTE_READWRITE)`，少一次调用但整段时间都是 RWX，内存扫描器一次就能抓到。
- 常见错误：在 `.rdata` 上原地 `VirtualProtect`——字符串常量所在页属于映像节，改保护会失败（`ERROR_INVALID_ADDRESS` 一类）或影响整节，且在映像节里出现可写可执行属性极其显眼。

页属性要用 `VirtualQueryEx` 复核：合法模块页是 `Type=MEM_IMAGE`，手工分配是 `MEM_PRIVATE`。只要出现“私有 + 可执行 + 无文件后备”，不论 RWX 还是 RX，都属于高价值证据。

### 字符串常量与 API 序列的双重检测面

MAC/IPv6 载体的检测优势在静态侧特别明显：

- **字符串形态**：MAC 正则 `([0-9a-f]{2}:){5}[0-9a-f]{2}`、IPv6 正则 `([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}`，命中密度（每 KB 命中数）比单条命中更有判别力。正常二进制里 IPv6 字面量通常少于 5 条，载体样本常见几十到几百条。
- **API 序列**：`inet_pton`/`RtlIpv6StringToAddressA` 连续调用 + 目标指针单调递增 + 紧随其后的 `VirtualProtect`/`CreateThread`，是行为层的强特征。
- **格式串残留**：`sscanf` 方案的格式串会留在 `.rdata`，是 MAC 载体最直接的静态证据；`Rtl*` 方案没有格式串，但会留下对 ntdll 非常规导出的解析痕迹。
- **绕过空间**：把字符串二次编码（XOR 一段再解）能让正则失效，但解码循环仍存在；把解析换成手写循环能去掉 API 特征，但会引入“逐字符判断十六进制”的代码形态——检测侧对应的是“字符分类循环 + 固定步进”，不是 API 名。

### 时效性：当前版本窗口与失效分层

- **依赖的版本面**：`inet_pton` 自 Vista 起在 ws2_32 中提供，Win10 22H2 / Win11 23H2·24H2 仍在导出表；`RtlIpv6StringToAddressA`/`RtlEthernetStringToAddressA` 属 ip2string 系列，xp 之后一直在 ntdll 中。文本表示规则由 RFC 固定，不随系统版本变化。
- **当前状态分层**：原语成立（解析函数不会消失）；需要额外前置条件（要能分配可执行内存、要避开字符串密度规则）；已被默认策略封堵的部分——**成片 IPv6/MAC 字面量 + 连续解析调用**在主流 EDR 上已是显式规则，裸用基本必报。
- **失效原因不是补丁**：没有任何系统更新修改 `inet_pton` 的语义。失效来自两件事：其一是 IPv6 在企业网络普及后，检测侧不再把“IPv6 字符串”本身当异常，而是看**密度与聚集形态**；其二是内存扫描器对“私有可执行页”的通用检测覆盖了所有编码载体。
- **近 24 个月（2024–2026）变化**：EDR 对 `inet_pton` 循环的规则从“导入即报”细化为“调用次数 + 目标页属性”组合，误报下降、绕过成本上升；`RtlIpv6StringToAddressA` 因为业务几乎不用，仍是较低覆盖的替代路径；MAC 载体因段长小（6 字节）、段数多，字符串数量翻倍，反而更容易被密度规则抓住。
- **CTF 视角**：见到 IPv6 字符串表，第一步永远是判断“是否全 8 组”，这决定了解码是按固定 39 字符切分还是必须用真正的解析器；见到 MAC 表，先确认最后一段有没有被分隔符污染。

## 攻击链与解题流程

### Step 1 区分载体类型

**目的**：确定是 MAC（6 字节/段）还是 IPv6（16 字节/段），以及编码器用的是压缩形态还是全组形态。

**命令**：

```bash
# MAC 段
grep -Eo '([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}' sample.bin | sort | uniq -c | sort -rn | head
# IPv6 段（是否含 ::）
grep -Eo '([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}' sample.bin | awk '{print (index($0,"::")>0)?"compressed":"full"}' | sort | uniq -c
```

**失败分支**：两类都命中 → 可能是混编（6/16 交替），需要按文件偏移排序列出全部段再判断；一类都不命中但样本确实解码了载荷 → 字符串被二次编码，转 Step 3 动态断点。

### Step 2 按偏移排序并解码

**目的**：把段按文件出现顺序拼成字节流，避免按字符串表声明顺序拼错。

**命令**：

```python
import ipaddress
segs = [...]                       # 已按 m.start() 排序的字符串
out = b"".join(ipaddress.IPv6Address(s).packed for s in segs)   # 网络序，无需翻转
```

**失败分支**：`IPv6Address()` 抛 `ValueError` → 该段非法（双冒号重复、组宽超 4、组数不足 8），把它单独打印出来，通常是编码器的“填充段”或“校验段”，需要按解码循环的跳转逻辑跳过。

### Step 3 动态确认解析路径

**目的**：确认样本用的是 ws2_32 还是 ntdll 的解析函数，以及失败时是否 break。

**命令**：

```
x64dbg:
  bp ws2_32.inet_pton
  bp ntdll.RtlIpv6StringToAddressA
  bp ntdll.RtlEthernetStringToAddressA
  看命中哪一个，并在返回处看 eax 是否与 1 比较
```

**失败分支**：三个断点都不命中 → 解析是手写循环，回到静态反编译找“每两位转 hex”的循环；命中但 `eax` 从不检查 → 说明样本假设字符串全合法，非法段存在时载荷会静默错位，解码结果需按“段长 × 段数”反推。

### Step 4 取出页并核对权限

**目的**：确认载荷最终落在哪种页，以及权限切换发生在解码前还是解码后。

**命令**：

```powershell
pe-sieve64.exe /pid <pid> /dmode 3
# 或 Process Hacker -> Memory -> 按 Protect 排序找 Private + RX/RWX
```

**失败分支**：只看到 `MEM_IMAGE` 页 → 载荷没有复制出去，仍在 `.rdata`（不可执行），说明执行方式不是“跳到页首”，而是走回调/反射加载；看到 RWX 页但内容不是载荷 → 命中了解码中间态，等循环结束后再 dump。

### Step 5 验证与结论

**目的**：证明“字符串 → 解析 → 可执行页”三段闭合。

**命令**：

```bash
# 静态：导入 + 格式串 + 字符串密度
dumpbin /imports sample.exe | findstr /i "inet_pton WSAStartup"
# 动态：下断后统计调用次数，与段数比对
```

**失败分支**：调用次数远小于段数 → 存在提前 return 的分支（门控/校验失败），需先满足前置条件；调用次数等于段数但页内容不对 → 检查是否按 `m.start()` 排序，或用的是 `W` 版本（宽字符导致指针步进不同）。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| MAC + `sscanf` | 载荷小、想省代码 | 6 字节/段，段数翻倍 | 格式串留在 `.rdata`，静态一眼可见 |
| MAC + `RtlEthernetStringToAddressA` | 想避开 CRT | 无格式串，依赖 ntdll 导出 | 冒号接受度需实测；导出解析留痕 |
| IPv6 全 8 组固定宽度 | 要求最稳的解码 | 39 字符/段，长度固定 | 字符串极规整，密度规则必命中 |
| IPv6 压缩形态（`::`） | 想缩短字符串 | 段长可变，解码需真解析器 | 解码器复杂度上升，错一段全错 |
| IPv4 点分 | 载荷最小、容忍段数多 | 4 字节/段 | IP 字符串太常见，静态密度判别力下降 |
| MAC/IPv6 混编 | 打散 6/16 模式 | 需要两套分支 | 代码量上升，步进特征反而更明显 |
| 字符串二次编码 | 绕正则扫描 | 先 XOR/Base64 再解析 | 解码链变长，运行时特征不变 |
| 宽字符版本（`W`） | 绕窄字符正则 | 指针步进翻倍 | 字符串体积大，静态仍可识别 |

两条经验：其一，MAC 载体的“段数多、段短”会让字符串表特别长，静态工具里非常显眼，因此它更多出现在 CTF 题而不是真实样本；其二，IPv6 载体的核心难点从来不是 `inet_pton`，而是编码器有没有正确处理 `::` 与组宽——**解码失败往往意味着编码器本身有 bug，而不是载荷被加密**。

## 工具与脚本模板

- **dumpbin**：`/imports` 看 ws2_32 与 ntdll 的解析函数，`/headers` 看 `.rdata` 大小与字符串密度是否匹配。
- **IDA Pro / Ghidra**：对 `inet_pton` 交叉引用找解码循环，Ghidra 反编译能直接读出 `for (i...) inet_pton(AF_INET6, seg[i], dst + i*16)` 形态。
- **x64dbg**：三个解析函数各下一个断点，统计命中次数并与段数比对；`arg2` 指针差值就是段长。
- **Process Hacker / System Informer**：内存页按 `Protect` 排序，找 `Private + RX/RWX`；右键可直接 dump 成文件。
- **pe-sieve**：`/pid <pid> /dmode 3`，输出私有可执行页与 shellcode 识别结果，适合确认“字符串表最终变成了哪块内存”。
- **hollows_hunter**：全机扫描，先按私有可执行页筛进程，再回头找字符串表。
- **strings / FLOSS**：`strings -n 17` 抓 MAC 段，`-n 16` 抓最短 IPv6 段；FLOSS 可解出运行时拼接的变体。
- **YARA**：把“MAC 密度 + IPv6 密度 + inet_pton 导入”写成组合规则，单条正则误报太高。
- **pefile**：统计 `.rdata` 中两类字符串数量与分布，批量筛样本时比人工看快。
- **Python `ipaddress`**：解码与编码两侧都用它，`IPv6Address(...).packed` 直接给 16 字节网络序。
- **CyberChef**：单段手工核对（`Parse IPv6 address` 一类操作），适合验证“这一段到底解成什么”。
- **API Monitor**：不开调试器时对 `inet_pton`/`Rtl*` 下钩，实时看入参与返回，适合观察失败分支。

下面脚本只做解析：按文件偏移顺序抽取 MAC/IPv6/IPv4 段，还原成字节并报告分布。

```python
# net_decode.py —— 从样本中按偏移顺序还原 MAC/IPv6/IPv4 段为原始字节
# 用法: python net_decode.py <input> <output.bin>
import ipaddress, re, sys

PAT = re.compile(
    rb"(?P<mac>(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})"
    rb"|(?P<v6>[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})"
    rb"|(?P<v4>(?:\d{1,3}\.){3}\d{1,3})"
)


def seg_bytes(m):
    """把一段文本转成网络序字节；非法段返回 None"""
    s, kind = m.group(0).decode("ascii"), m.lastgroup
    try:
        if kind == "mac":                       # 无 AF_MAC，手工按 2 位切
            return bytes(int(x, 16) for x in s.split(":"))
        if kind == "v6":
            return ipaddress.IPv6Address(s).packed      # 网络序，无需翻转
        return ipaddress.IPv4Address(s).packed
    except ValueError:
        return None


def main(src, dst):
    raw = open(src, "rb").read()
    chunks, stat, bad = [], {"mac": 0, "v6": 0, "v4": 0}, []
    for m in PAT.finditer(raw):
        b = seg_bytes(m)
        if b is None:
            bad.append((m.start(), m.group(0)[:40]))
            continue
        chunks.append(b)
        stat[m.lastgroup] += 1

    payload = b"".join(chunks)
    open(dst, "wb").write(payload)
    print("segments: mac=%d v6=%d v4=%d  total=%d bytes"
          % (stat["mac"], stat["v6"], stat["v4"], len(payload)))
    print("head:", payload[:16].hex(" "))
    for off, text in bad[:5]:                    # 非法段往往是编码器填充/校验位
        print("skip 0x%06x %r" % (off, text))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
```

注意：正则的 IPv6 分支允许 2–7 个冒号，是为了同时接受压缩与全组形态，代价是会捞到“像 IPv6 但不是”的片段——这些片段会在 `IPv6Address()` 处抛 `ValueError` 被跳过，所以打印 `skip` 行很重要，它往往指向编码器的填充段。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解出的字节一半正确、后半段全错 | 某个非法段被“跳过但没补位”，后续段整体前移 | 打印每段长度，非法段应显式补齐或整体重排 |
| MAC 最后一段始终为 0 | `sscanf` 返回 5，第六个参数未被赋值 | 检查返回值是否与 6 比较；换 `%2x` 数组再截断 |
| IPv6 段解析返回 0 | 出现两个 `::`、组宽 5 位、或组数不足 8 | 把该段单独丢给 `ipaddress.IPv6Address()` 看报错文本 |
| 解码结果前两字节不是 `MZ`/`e8` | 排序按字符串表地址而非文件偏移 | 按 `m.start()` 排序后重拼，与解码循环读取顺序对齐 |
| 往 `.rdata` 写载荷时崩溃 | 映像节只读，`VirtualProtect` 也改不动整节 | `VirtualQueryEx` 看 `Type=MEM_IMAGE`，必须先复制到私有页 |
| 载荷页内容正确但执行即崩 | 页仍是 `PAGE_READWRITE`，DEP 拦截 | `VirtualQueryEx` 确认 `Protect` 含执行位，执行前 `VirtualProtect` |
| 调用次数少于段数 | 存在提前 `return` 的门控分支 | 在解析函数入口统计命中次数，结合反沙箱条件定位跳过点 |
| 同样的段在动态里解出不同结果 | 样本用 `W` 版本，指针步进按宽字符算 | 看导入是 `RtlIpv6StringToAddressA` 还是 `W`，步进应为 2 倍 |

验证顺序：**先判载体类型与段长 → 再验排序 → 再验非法段处理 → 最后看页权限**。把“非法段”当成“加密数据”是最常见的弯路，因为它的字节看起来确实像随机前缀。

## 进阶方向

- **`inet_pton` 与 Winsock 初始化的真实依赖**：文档在不同版本里表述不一致，未初始化时究竟返回 0 还是 `-1` 需在 24H2 上实测（影响加载器是否需要 `WSAStartup`）。
- **`RtlEthernetStringToAddressA` 的分隔符宽容度**：连字符与冒号是否都接受、是否接受大写，未验证，直接决定 MAC 载体能否无 `sscanf` 落地。
- **IPv4 混合尾段歧义**：载荷字节构成合法点分四段时，`::ffff:a.b.c.d` 的解析结果是否与“纯 16 字节”一致，需用边界样本实测。
- **检测侧覆盖率差异**：`Rtl*` 系列在主流 EDR 上的规则密度明显低于 `inet_pton`，但具体阈值未公开，属未验证的灰盒测试点。
- **ARM64 一致性**：解析函数行为一致，但 `sscanf` 的 `%hhx` 在 ARM64 UCRT 上是否有差异，需按构建复测。

## 参考来源

- [inet_pton function (ws2tcpip.h)](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-inet_pton) （访问于 2026-12-14）
- [inet_ntop function (ws2tcpip.h)](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-inet_ntop) （访问于 2026-12-14）
- [RtlIpv6StringToAddressA function (ip2string.h)](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv6stringtoaddressa) （访问于 2026-12-14）
- [RtlEthernetStringToAddressA function (ip2string.h)](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlethernetstringtoaddressa) （访问于 2026-12-14）
- [RFC 4291: IP Version 6 Addressing Architecture](https://www.rfc-editor.org/rfc/rfc4291) （访问于 2026-12-14）
- [RFC 5952: A Recommendation for IPv6 Address Text Representation](https://www.rfc-editor.org/rfc/rfc5952) （访问于 2026-12-14）
- [MITRE ATT&CK T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) （访问于 2026-12-14）
- [hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
