---
title: "CTF Misc - 字符串加密与栈上构造"
categories: ["misc"]
topics:
  - "编译期 XOR/RC4/AES 字符串加密"
  - "栈字符串与常量折叠"
  - "解密窗口最小化与擦除"
  - "rdata 明文残留面清点"
  - "Go 与 Rust 字符串布局"
  - "FLOSS 仿真与内存扫描"
signals:
  - "strings 输出里没有敏感串，但 .rdata 熵值高于 7.0"
  - "反汇编出现逐字符 mov word ptr [rsp+X], imm16 的连续写入"
  - "样本导入 CryptStringToBinary/VirtualProtect 但无网络或注册表 API"
  - "内存 dump 出现明文 URL，磁盘文件里搜不到"
  - "PE 中宽字符串段有残留而窄字符串干净"
  - "解密函数入口处 [rsp+..] 缓冲区在返回前被 memset 或写零"
  - "Go 二进制里能直接 grep 出源码路径或函数名"
load_when: "静态引擎命中了明文 API/URL/命令字符串、需要设计解密窗口最小化的构造，或样本 strings 干净却行为可疑时加载；用于判断明文从哪个残留面泄露、栈构造是否真的落地"
---

# CTF Misc - 字符串加密与栈上构造

> **适用版本**：Windows 10 22H2 / Windows 11 23H2–24H2；MSVC 2019 16.8+、Rust 1.70+、Go 1.20+、.NET 6/8
> **最后更新**：2026-12-13
> **覆盖**：明文残留面、栈字符串与常量折叠、解密/擦除窗口、编译期加密形态、Go/Rust 布局、FLOSS 与内存扫描
> **参考**：FLOSS、obfstr、garble、YARA、capa、pe-sieve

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

字符串加密的判据不是"有没有密文"，而是"哪一处还漏着明文"。绝大多数失败样本不是算法弱，而是把 `cmd.exe` 加密了、却把 `CreateProcessW` 的导入名、`__FILE__` 路径、RTTI 名留在了 `.rdata`。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `strings` 干净但样本仍能弹计算器/连 C2 | 运行时解密，密文在数据段 | 找解密循环与密钥来源 |
| `.rdata` 熵 > 7.0 且无正常字面量 | 整段被加密或打包 | `diec` 看是否加壳，再区分自实现 |
| 反汇编见 `mov word ptr [rsp+..], imm16` 连写 | 栈字符串，已被常量折叠 | 用 FLOSS 仿真或手工拼回 |
| 导入 `CryptStringToBinary`/`CryptDecrypt` 却无网络 API | 密文来自资源/配置，不是下载 | 找资源节与解密调用点 |
| 内存 dump 有明文、磁盘没有 | 解密窗口存在，静态看不见 | 断在解密返回处 dump 栈 |
| 只导入 ANSI API 却有宽字符串逻辑 | 宽串没加密，`strings -el` 可见 | 用 `strings -el` 复核 |
| Go/Rust 二进制能 grep 出源码路径 | 未 `-trimpath` / 未 `-ldflags -s -w` | 直接读 `.rodata` 与 buildinfo |
| 解密函数返回前对缓冲区写零 | 有擦除意图，看是否被优化掉 | 反汇编确认 `memset` 是否真的存在 |

出现"静态干净 + 动态可用"组合时，先把"解密窗口"当成主战场：窗口越长越容易被内存扫描抓到，而不是越难被抓到。

## 核心知识点

### 明文会从哪四个面漏出来

第一面是**字面量本身**：`.rdata` 里的窄串最容易被 `strings` 抓到，但很多人只加密了"看起来敏感"的那几个，忘了导入名、注册表路径、错误提示。第二面是**宽字符串**：`L"powershell.exe"` 以 UTF-16LE 存放，每个字符后跟 `0x00`，`strings` 默认按 4 字节可打印判据切分，几乎抓不到，反过来也就是说"`strings` 干净"可能只是漏检。

第三面是**编译器注入的元数据**：`__FILE__`、`assert` 的表达式文本、异常类型名、RTTI、PDB 路径、`/analyze` 警告串，这些都不受你的加密控制。第四面是**运行时堆上的中间态**：`std::string` 拼接、`sprintf` 到临时缓冲、环境变量展开，任何一次中间结果都可能被内存扫描拿到，而且生命周期比你想象的长。

对照做法：构建后跑一遍 `strings -a -n 4` 与 `strings -a -el -n 4`，两条都干净才算静态过关。**版本窗口**：所有 Windows 版本一致；**当前状态**：持续有效，因为这是编译产物属性而非系统行为。

### 栈字符串：常量折叠与被优化掉的两种命运

"栈上逐字符构造" 的初衷是不让字符串出现在 `.rdata`。但在 `/O2` 下，MSVC 会把连续的字符数组初始化**折叠成立即数写入**：

```c
char s[] = { 'c', 'm', 'd', '.', 'e', 'x', 'e', 0 };   /* 可能变成 mov qword ptr [rsp+20h], imm64 */
```

折叠之后字符串不再以连续 ASCII 出现在文件里，`strings` 确实抓不到——但这是"侥幸生效"，不是设计生效：反汇编里是一条 `mov` 立即数，仿真器（FLOSS、Defender 的 MP engine）能直接还原。要真正阻止折叠，必须让初值在编译期不可知：从密文数组异或出来、从 `GetTickCount` 派生、用 `volatile` 源、或把构造放在 `__declspec(noinline)` 的函数里逐字节循环。

反过来，如果整段是在循环里 `s[i] = enc[i] ^ k`，编译器不能折叠，代价是 `.text` 里出现可识别的解码循环——这正是检测方想要的形状。结论：栈构造只解决"文件里没有连续明文"，不解决"意图可见"。

### 解密窗口：从写入到擦除的最小暴露面

一次典型的暴露序列是：`VirtualAlloc` 可写页 → 解密写入 → 调用 API（此时明文在堆/栈上）→ 释放。内存扫描器只要在这段区间内 dump 一次就能拿到明文，而区间往往持续到函数返回，甚至因为内存复用而更久（`HeapFree` 后内容不会清零）。

压缩窗口的三条硬规则：其一，解密到**栈上的定长缓冲**而不是堆，函数返回即失效，不给扫描器留常驻页；其二，调用完立刻擦除，且擦除必须是编译器无法删除的形式——`memset` 在对象即将销毁时会被 DSE（dead store elimination）整段删掉，`SecureZeroMemory`（展开为 `RtlSecureZeroMemory`，MSVC 视作 intrinsic）与 `volatile` 写循环才是可靠的；其三，缓冲区大小要覆盖真实长度，而不是 `strlen` 之后的部分——尾部残留同样可读。

```c
/* 擦除必须走 volatile，否则 /O2 会把它当死存储删掉 */
static void wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}
```

**版本窗口**：MSVC 2015–2022 均会做 DSE；**当前状态**：擦除本身可用，但"擦除了"需要反汇编验证，见易错表第一行。

### 编译期加密的四种形态与密钥管理

| 形态 | 实现 | 优点 | 破绽 |
| --- | --- | --- | --- |
| 单字节 XOR | `c ^ k` | 最小、无依赖 | 密钥空间 255，已知明文即可反推 |
| 滚动 XOR | `c ^ k[i % n]` | 密钥可长于 1 字节 | 周期明显，重复率高 |
| RC4 | 256 字节 S 盒 KSA+PRGA | 纯软件、无 API 依赖 | 解密循环特征强（两个 256 循环） |
| AES-CBC/GCM | CNG `BCryptEncrypt` | 强度足够 | 依赖 `bcrypt.dll`，导入即可疑 |

密钥管理才是真正的分水岭。把密钥和密文放在同一段、同一结构体、或紧邻的 `.rdata` 里，等于没加密——攻击方一条 `xor` 就能解。常见做法是拆成两半分别存、用 `__rdtsc() & 0xFF` 之类的运行时值做一次掩码、或从资源节/注册表读。注意 `__TIME__`/`__DATE__` 参与密钥会让构建不可复现，取证时同源样本密文互不相同反而是线索。

CNG 侧要注意模式支持：`BCryptEncrypt` 支持 `BCRYPT_CHAIN_MODE_CBC`/`CFB`/`GCM`/`ECB` 等，**CTR 需要自己实现**（用 ECB 加密计数器再异或）。**版本窗口**：Vista+ 有 CNG；**当前状态**：可用，但 `bcrypt.dll` 的导入本身就是一条静态线索。

### 带运行时语言的字符串布局

**Go**：字符串是 `{ptr, len}` 头，内容在 `.rodata`，编译期不可变。`-ldflags="-s -w"` 只去符号不去字符串；`-trimpath` 去源码路径；真正做字符串混淆要用 `garble -literals`（把字面量在编译期加密、运行时解）。Go 二进制还带 `.go.buildinfo`，模块路径、依赖版本都在里面，属于必须单独处理的泄漏面。

**Rust**：`&'static str` 落在 `.rodata`，`String` 在堆上。`obfstr` 用 `const fn` 在编译期加密并生成运行时解密，每个字面量独立密钥；`litcrypt` 走宏路线。Rust 的 panic 消息会带上 `src/main.rs:LINE`，`panic = "abort"` 只能减少栈展开，不能去掉字符串。

**\.NET**：用户字符串在 `#US` 堆里（UTF-16），`strings -el` 或 dnSpy 一眼可见；ConfuserEx 之类做的是把 `ldstr` 换成解密调用，运行时仍需把明文压栈，托管内存扫描（`VirtualQuery` + 堆遍历）能抓到中间态。

**版本窗口**：Go 1.20–1.24、Rust 1.70–1.85、.NET 6/8；**当前状态**：Go 未 garble 时基本等于明文，Rust 用 obfstr 后静态面可接受。

### 检测面：静态熵、仿真与内存窗口

静态侧三件套：段熵（加密块通常 > 7.0，正常代码段 6.2–6.6）、导入画像（`VirtualProtect`+`CryptDecrypt` 但无网络/文件 API 的组合很反常）、以及 YARA 规则匹配解码循环的字节模式（如 `ror`/`xor` 后紧跟 `stosb`）。

动态侧主力是**仿真**：FLOSS 用 vivisect 模拟执行，能还原栈字符串、XOR 解码、部分 RC4；它的上限是仿真指令数（默认约 200 万条，可用 `-n` 与超时参数调），所以把解密摊到几十万次循环里可以拖过预算——这是"条件可用"的绕过，不是稳定绕过。Defender 的 MP engine 同样有仿真预算，超时后转为静态判定。

脚本宿主侧则是 AMSI：PowerShell 里的 `-enc`/拼接串在 `AmsiScanString` 之前就会展开，命中时 Defender 记 **1116**（检测）与 **1117**（处置），`Threat Name` 形如 `Trojan:PowerShell/...`。原生 PE 没有 AMSI，只能靠内存扫描；扫描时机通常是进程创建后、模块加载后、以及周期性节律扫描，所以"解密后 50 ms 内擦除"确实能降低命中率，但无法覆盖"解密→调用"之间必然存在的那一次 API 参数传递。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（明文残留的四个面、XOR/RC4/AES 的形态与密钥模型、解密窗口的生命周期）｜L2 实现/库层（MSVC 的常量折叠与 DSE、`SecureZeroMemory` 与 `RtlSecureZeroMemory` intrinsic、CNG `BCryptEncrypt` 的模式集、Go garble 与 Rust obfstr）｜L3 工具/环境层（MSVC 2015–2022 的 `/O2` 与 `/GF`、Go 1.20–1.24、Rust 1.70–1.85、FLOSS 的仿真预算）｜L4 题型/出题层（"`strings` 干净但行为可疑"的题在 2023 年后怎么判）。
- **L1｜明文残留的四个面**：仍然成立。`.rdata` 窄串、UTF-16LE 宽串（每字符后跟 `0x00`，`strings` 默认 4 字节可打印判据几乎抓不到）、编译器注入元数据（`__FILE__`、assert 表达式、RTTI、PDB 路径）、运行时堆中间态；"`strings` 干净"只说明第一面过了，`strings -a -el -n 4` 两条都清空才算静态过关。
- **L2｜栈字符串被常量折叠**：仍然成立。`/O2` 下 MSVC 2019 16.8+ 与 2022 会把连续字符数组初始化折叠成 `mov qword ptr [rsp+20h], imm64`，折叠后 `strings` 抓不到属侥幸而非设计生效，FLOSS 与 Defender 的 MP engine 仿真都能还原；要阻止折叠必须让初值编译期不可知（密文异或、`GetTickCount` 派生、`volatile` 源、`__declspec(noinline)` 逐字节循环）。
- **L2｜DSE 吃掉 `memset` 擦除**：仍然成立。对象即将销毁时 `memset` 会被 dead store elimination 整段删除，MSVC 2015–2022 行为一致；可靠写法只有 `SecureZeroMemory`（展开为 `RtlSecureZeroMemory`，MSVC 视作 intrinsic）或 `volatile` 写循环，验证时 `dumpbin /disasm` 搜不到 `memset`/`rep stos` 就说明擦除被优化掉了。
- **L2｜解密窗口的暴露面**：仍然成立。`VirtualAlloc` 可写页→解密写入→调用 API→释放，这段区间常持续到函数返回甚至更久（`HeapFree` 后内容不清零）；三条硬规则（解到栈上定长缓冲、调用后立即擦除、缓冲覆盖真实长度而非 `strlen` 之后的部分）2023–2026 未变，周期扫描总能撞上其中一次。
- **L2｜CNG 的模式支持与导入线索**：条件可用。`BCryptEncrypt` 支持 CBC/CFB/GCM/ECB，CTR 必须自实现（ECB 加密计数器再异或），误用 CTR 返回 `STATUS_NOT_SUPPORTED (0xC00000BB)`；Vista 起都有 CNG，但 `bcrypt.dll` 的导入本身就是静态画像的一条反常特征，强度换来了可见度。
- **L3｜Go 二进制的泄漏面**：窗口收窄。`-ldflags="-s -w"` 只去符号不去字符串，`-trimpath` 才去源码路径，`.go.buildinfo` 里的模块路径与依赖版本仍在；Go 1.20–1.24 上真正做字面量混淆只能靠 `garble -literals`，否则 grep 出 `src/*.go` 与函数名是常态而非失误。
- **L3｜Rust obfstr 与 .NET `#US` 堆**：条件可用。Rust 的 `&'static str` 落 `.rodata`、`String` 在堆，`obfstr` 用 `const fn` 编译期加密且每字面量独立密钥，但 `panic = "abort"` 只减栈展开、去不掉 `src/main.rs:LINE` 消息；.NET 用户字符串在 `#US` 堆以 UTF-16 存放，`strings -el` 或 dnSpy 直接可见，ConfuserEx 类工具把 `ldstr` 换成解密调用后运行时仍要压栈明文。
- **L3｜FLOSS 仿真预算的边界**：条件可用。FLOSS 用 vivisect 模拟执行还原栈串、XOR 与部分 RC4，上限约 200 万条指令（`-n` 与超时参数可调）；把解密摊到几十万次循环能拖过预算，这属"条件可用"而非稳定绕过，Defender 的 MP engine 同样超时后转静态判定，所以 `floss` 报 `No decoded strings found` 只代表预算内没解出。
- **L3｜AMSI 与 1116/1117 的覆盖面**：条件可用。AMSI 只覆盖脚本宿主，PowerShell 的 `-enc` 与拼接串在 `AmsiScanString` 之前展开，命中时 Defender 记 1116（检测）与 1117（处置），`Threat Name` 形如 `Trojan:PowerShell/...`；原生 PE 没有 AMSI，只能靠内存扫描，"解密后 50 ms 内擦除"能降命中率但覆盖不了"解密→调用"之间那次必然的参数传递。
- **L4｜题型迁移**：条件可用。2023 年后这类题多给"`strings` 干净但行为可疑"的样本让你判断明文从哪一面漏、构造是否真的落地，而不是要求现场写加密框架；Step 1 的面清点与 Step 4 的逐串 `grep -c` 计数仍是主线，`capa --tag anti-analysis` 用来量化"被抓的概率"。
- **验证**：`strings -a -n 4` 与 `strings -a -el -n 4` 双跑并对 `cmd.exe`、`http://`、`powershell` 逐串 `grep -c`，`dumpbin /disasm <pe>` 管道 `findstr /i "memset rep stos"` 确认擦除真的生成，再 `floss <pe> -n 6` 看仿真预算内能否还原；三点在同一台机器上五分钟内可跑完。

## 攻击链与解题流程

### Step 1 清点明文面

**目的**：在写任何加密代码之前，先知道有多少明文必须处理，避免只加密了"看起来敏感"的少数串。

**命令**：

```bash
strings -a -n 4 target.exe > ansi.txt
strings -a -el -n 4 target.exe > wide.txt
python -c "import math,collections;d=open('target.exe','rb').read();c=collections.Counter(d);print(-sum(v/len(d)*math.log2(v/len(d)) for v in c.values()))"
```

**失败分支**：`strings: 'target.exe': No such file` 是路径错；若两个清单都为空但样本行为明显，先 `diec` 判断是否加壳（UPX/VMProtect 会整体压缩，字符串面不成立）。

### Step 2 选定形态与密钥模型

**目的**：按"是否需要第三方依赖"和"解密频率"选方案，而不是默认上 AES。

**命令**：

```bash
python encstr.py strings.txt enc_strings.h --seed 20261213
```

生成的表结构见"工具与脚本模板"。**失败分支**：若生成的头文件被 `#include` 后报 `error C2078: too many initializers`，说明某个串长度超过数组声明，检查生成器是否按 `len` 而不是 `sizeof` 计算；若链接报重复符号，把 `static const` 改成 `static` 或加命名空间前缀（C 下用唯一前缀）。

### Step 3 落地解密与擦除

**目的**：把明文生命周期压到单次调用内，且擦除不可被优化。

**命令**：

```bash
dumpbin /disasm target.exe | findstr /i "memset rep stos"
```

用于确认擦除代码真的被生成。**失败分支**：若 `findstr` 只有 `memset` 的导入引用而没有实际调用，说明被 DSE 删了——把 `memset(buf,0,n)` 换成 `SecureZeroMemory(buf,n)` 或上面的 `wipe()`，重新编译后再查。

### Step 4 构建后复核

**目的**：证明"文件里真的没有明文"，而不是"我以为没有"。

**命令**：

```bash
for s in cmd.exe powershell http:// 192.168.; do
  printf '%-14s ' "$s"; strings -a -n 3 target.exe | grep -c -- "$s" || true
done
strings -a -el -n 3 target.exe | grep -iE "http|cmd|powershell" || echo "wide: clean"
```

**失败分支**：命中数不为 0 时逐条回溯：`cmd.exe` 多在导入名或错误提示里；`http://` 多在 User-Agent 或 URL 拼接常量里；宽串命中说明只加密了 ANSI 版本。

### Step 5 检测侧自检

**目的**：用检测方的工具评估自己，量化"被抓的概率"。

**命令**：

```bash
floss target.exe -n 6 -- > floss.txt 2>&1; grep -iE "cmd|http|powershell" floss.txt || echo "no decoded strings"
capa target.exe --tag "anti-analysis"
```

**失败分支**：`floss` 报 `No decoded strings found` 不代表安全，只代表仿真预算内没解出来；改用 `-q` 看它扫描了多少函数，或用 `pe-sieve /dmode 3` 对运行中的进程做内存 dump 复核。

## 常见变体与绕过

1. **单字节 XOR + 长度前缀** → 最快落地，适合短串；与主线差异是密钥只有 1 字节，已知明文即被反解。
2. **滚动 XOR（key[i % n]）** → n 取 8–16，强度略升；破绽是周期性，用卡方/重合指数能测出来。
3. **RC4 全软件实现** → 无 API 依赖，适合加载器；特征是 `.text` 里两个各 256 次的循环。
4. **AES-CBC 走 CNG** → 强度最高，`BCryptEncrypt` 一次调用即可；代价是 `bcrypt.dll` 导入与 `BCRYPT_ALG_HANDLE` 结构体特征。
5. **资源节存放密文** → 密文不在 `.rdata` 而在 `.rsrc`，`FindResource`+`LoadResource` 取出；识别点是资源节大小异常且熵高。
6. **密文放在附加数据/末尾 overlay** → 常规节表扫描不到；用 `pefile` 的 `get_overlay_data_start_offset()` 定位。
7. **密钥来自环境变量或注册表** → 样本自身不含密钥，取证要在目标机上取；主线是硬编码，此变体不可离线复现。
8. **两段式：先解密出一段更小的解码器，再解第二层** → 静态只看到外层循环；要断在外层返回处 dump 内层代码。
9. **手写 `constexpr` 模板加密（C++17）** → 密文在编译期生成，运行时只有一个短循环；特征是模板展开后大量相同的 `xor` 序列。
10. **Go `garble -literals`** → 字面量整体加密，二进制里连格式串都不剩；与主线差异是要处理 Go 运行时自身的 `buildinfo` 与 panic 路径。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/用法 |
| --- | --- | --- |
| `strings`（Sysinternals/核心工具） | 抓窄串与宽串 | `-a -n 4`；宽串用 `-el` |
| `FLOSS` | 仿真还原栈串与解码串 | `-n 6`、`--no-static-strings` |
| `capa` | 识别解码/解密能力 | `--tag anti-analysis`、`-v` |
| `diec`（Detect It Easy） | 判断加壳与编译器 | 看段熵、链接器版本 |
| `pe-sieve` | dump 进程内存找明文 | `/pid <pid> /dmode 3 /shellc` |
| `YARA` | 匹配解码循环字节模式 | `yara -s rules.yar target.exe` |
| `CyberChef` | 快速试 XOR/RC4/base64 | 用 `Magic` 自动识别 |
| `x64dbg` | 断解密返回处 dump 栈 | 在 `ret` 处下断后看 `rsp` |
| `Ghidra` | 反编译解码函数 | `Decompiler` + 重命名 |
| `dnSpy`/`ILSpy` | .NET `#US` 堆字符串 | 直接看 `ldstr` 常量 |
| `garble` | Go 字面量混淆 | `garble -literals build` |
| `obfstr`（Rust crate） | 编译期字符串加密 | `obfstr::obfstr!("...")` |
| `Detect-It-Easy`/`PE-bear` | 资源节与 overlay 定位 | 看节表末尾与 overlay 起点 |

```python
# encstr.py —— 把明文清单编译成 C 头文件（每串独立随机密钥）
# 用法: python encstr.py strings.txt out.h [--seed 20261213]
# 输入: strings.txt 每行一条明文，# 开头为注释；空行忽略
# 输出: out.h 内含 blob_N 数组、ENC_BLOBS 表与可选的解密/擦除函数
import random
import sys


def xor_bytes(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    seed = None
    if "--seed" in sys.argv:
        seed = int(sys.argv[sys.argv.index("--seed") + 1])
    rng = random.Random(seed)

    items = []
    with open(src, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line and not line.startswith("#"):
                items.append(line)

    blobs = []
    for idx, text in enumerate(items):
        raw = text.encode("utf-8") + b"\x00"
        key = rng.randrange(1, 256)
        blobs.append((idx, xor_bytes(raw, key), key, len(raw)))

    out = ["/* generated by encstr.py -- do not edit */",
           "#pragma once",
           "#include <stdint.h>",
           "#include <stddef.h>",
           "",
           "typedef struct { const uint8_t *data; uint32_t len; uint8_t key; } enc_blob;",
           ""]
    for idx, enc, key, ln in blobs:
        body = ", ".join(f"0x{b:02x}" for b in enc)
        out.append(f"static const uint8_t blob_{idx}[] = {{ {body} }};  /* len={ln} */")
    out.append("")
    out.append("static const enc_blob ENC_BLOBS[] = {")
    for idx, enc, key, ln in blobs:
        out.append(f"    {{ blob_{idx}, {ln}, 0x{key:02x} }},")
    out.append("};")
    out.append("")
    out.append("/* 解到调用方栈缓冲：dst 至少 len+1 字节 */")
    out.append("static void xdec(uint8_t *dst, const enc_blob *b)")
    out.append("{")
    out.append("    for (uint32_t i = 0; i < b->len; i++) dst[i] = b->data[i] ^ b->key;")
    out.append("}")
    out.append("")
    out.append("static void wipe(void *p, size_t n)")
    out.append("{")
    out.append("    volatile uint8_t *v = (volatile uint8_t *)p;")
    out.append("    while (n--) *v++ = 0;")
    out.append("}")

    with open(dst, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out) + "\n")
    print(f"wrote {len(items)} blobs -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

脚本只做文本转换，不编译不执行样本。`wipe()` 故意用 `volatile` 指针，保证 `/O2` 下不会被 DSE 删掉；`xdec()` 不写结尾 `\0` 是因为生成时已经把 `0x00` 一起异或进 `len` 里了，`dst[len-1]` 恒为 0。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| `memset` 擦除被优化掉 | 反汇编里找不到擦除调用，但源码有 | `dumpbin /disasm` 搜 `memset`/`rep stos`，或断点看缓冲区内容 |
| 栈字符串被常量折叠 | `strings` 干净，但反汇编是一条 `mov imm64` | 在 `main` 断点单步，看 `[rsp+..]` 是否被一次性写入 |
| 就地解密 `.rdata` | `0xC0000005`（写只读页） | 先 `VirtualProtect(PAGE_READWRITE)`，完事恢复 `PAGE_READONLY` |
| 忘恢复页属性 | 进程长期有 RW 的 `.rdata` | `!vprot` 或 `VirtualQuery` 复核保护属性 |
| 只加密窄串 | `strings -el` 仍能读到 `L"..."` | 两条 `strings` 都跑，宽串用 `-el` |
| 密钥与密文同段 | 用 0x00–0xFF 逐字节试 XOR 立刻出明文 | 对数据段做单字节 XOR 爆破，看熵是否骤降 |
| 相同字面量被合并 | 只加密了一处，另一处仍明文 | 全局搜同一字符串；检查编译器 `/GF`（字符串池）行为 |
| Go 未加 `-trimpath` | 二进制含完整源码路径与函数名 | `strings target.exe \| grep -i "\.go$"` |
| 解密后未擦除 | 内存 dump 有明文 | 运行中 `pe-sieve /dmode 3` 后 grep 明文 |
| CNG 用 CTR 模式 | `BCryptEncrypt` 返回 `STATUS_NOT_SUPPORTED`（`0xC00000BB`） | 改 CBC/GCM，或自实现 CTR |

## 进阶方向

1. **仿真对抗**：读 FLOSS 的 `emulation` 模块，搞清它对循环次数、API 调用、内存访问的上限，再决定"把解密摊多长"是真实收益还是自欺。
2. **编译器层面**：研究 MSVC 的 DSE 与 `/GF` 字符串池、Clang 的 `-fno-builtin-memset`，以及 `__declspec(noinline)` 对折叠的影响，这些比换算法更影响结果。
3. **托管运行时**：.NET 的 `#US` 堆与 JIT 后的字符串驻留、Go 的 `buildinfo` 与 `pclntab`，都是"你以为加密了但运行时自己会写出来"的部分。
4. **内存取证视角**：学 `Volatility3` 的 `strings`/`malfind` 插件如何按页扫描，反推"擦除延迟多少毫秒才够"。

## 参考来源

- [FLOSS — mandiant/flare-floss](https://github.com/mandiant/flare-floss) （访问于 2026-12-13）
- [obfstr — CasualX](https://github.com/CasualX/obfstr) （访问于 2026-12-13）
- [garble — burrowers](https://github.com/burrowers/garble) （访问于 2026-12-13）
- [VirtualProtect function](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect) （访问于 2026-12-13）
- [RtlSecureZeroMemory function (WDK)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsecurezeromemory) （访问于 2026-12-13）
- [BCryptEncrypt function](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptencrypt) （访问于 2026-12-13）
- [capa — mandiant](https://github.com/mandiant/capa) （访问于 2026-12-13）
- [YARA documentation](https://yara.readthedocs.io/en/stable/) （访问于 2026-12-13）
- [pe-sieve — hasherezade](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
