---
title: "CTF Reverse - 授权码校验：序列号算法与机器绑定"
categories: ["reverse"]
topics: ["序列号算法", "签名校验", "机器绑定", "patch"]
signals: ["程序启动或功能入口要求输入 serial / license key / activation code", "字符串中出现 Invalid license、Trial expired、HWID、MachineGuid", "注册表或配置文件中存在 LicenseKey、ExpireDate 字段", "校验失败与成功走同一分支但返回码不同，且有 IsLicensed 全局标志", "程序读取网卡 MAC、磁盘卷序列号、CPU ID 或 /etc/machine-id"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 授权码校验：序列号算法与机器绑定

> **适用版本**：Windows 7–11 用户态 PE32/PE32+、Linux ELF x86-64、.NET Framework 4.x 与 .NET 6+ 单文件、Java 8–21 JAR；工具 x64dbg 2024 系列、IDA 8.x、Ghidra 11.x、Frida 16.x
> **最后更新**：2026-12-10
> **覆盖**：从序列号分组校验、哈希派生到 RSA 签名式授权与机器绑定指纹的识别、patch 与 keygen 写法
> **参考**：Microsoft Learn 加密与 WMI 文档、PKCS #1 v2.2、Luhn 算法公开描述、Frida 与 x64dbg 官方手册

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

**信号一：程序索要序列号**。启动即弹输入框、或点某个功能才提示输入 `serial` / `license key` / `activation code`，说明校验点落在启动路径或功能入口，前者好下断点，后者要跟按钮回调。字符串表里同时出现 `Trial expired`、`Invalid license`，可据此定位校验函数的错误分支。
命中后先确认输入框的回调注册点（`SetWindowLongPtrW` 的 `WM_COMMAND` 分支），把「读取文本 → 变换 → 比较」三段在动态里连起来。

**信号二：存在机器指纹采集**。字符串里出现 `HWID`、`MachineGuid`、`Win32_ComputerSystemProduct.UUID`，或导入表里出现 `GetVolumeInformationW`、`GetAdaptersInfo`、`RegQueryValueExW` 且键名含 `Cryptography`，基本可判定授权与当前机器绑定，换机即失效。此时伪造 key 之外还要处理指纹。
命中后优先看这些调用是否发生在验签之前，中间结果是否被拼接后哈希，这决定伪造成本。

**信号三：留存持久化许可证**。注册表 `HKCU\Software\<厂商>` 下出现 `LicenseKey`、`ExpireDate`，或程序目录有 `license.dat`、`activation.xml`，说明校验结果被缓存或被离线校验文件驱动。篡改文件往往比 patch 代码更省事，但文件里通常也带机器指纹与 MAC。
命中后先判断文件是否带签名或 HMAC：无签名可直接改，有 HMAC 需提取密钥，非对称签名则只能 patch。

**信号四：分支与返回值可疑。** 校验函数在成功与失败路径上都返回，但 `eax` 取值不同（常见 0/1 或 1/0），或失败时仍继续执行到某个 `IsLicensed` 标志判断。这类结构最适合改跳转或改返回值。
命中后先确认返回值语义（0 是成功还是失败），再决定 `test eax,eax` 后的 `jne` 要改成 `je` 还是直接 `nop` 掉整段。

## 核心知识点

### 1. 序列号算法：分组、校验位与编码

绝大多数注册码是「分组 + 校验位」的纯算法题：`XXXX-XXXX-XXXX-XXXX` 按 4 或 5 位一组，字符集常为裁剪版 base32（去掉 `I`、`O`、`0`、`1` 防混淆），第 N 组或最后一组承载校验位。校验位有三类高频做法：Luhn（从右往左偶数位乘 2、超过 9 则减 9，总和 mod 10 为 0）、分组异或（各组字节异或为 0 或固定常量 `0x5A`）、模 97（字母折算两位数后拼接成十进制大数，mod 97 余 1，IBAN 风格）。

```python
def luhn(s):
    tot = 0
    for i, ch in enumerate(reversed(s)):
        d = int(ch) * (2 if i % 2 else 1)
        tot += d - 9 if d > 9 else d
    return tot % 10 == 0

def mod97(s):  # from functools import reduce
    return reduce(lambda a, c: (a * 100 + int(c, 36)) % 97, s, 0) == 1
```

- **格式判据**：先把分隔符剥掉再处理，多数实现按 `-` 切段后逐段校验，段长固定且总长可被组宽整除。
- **字符集判据**：只接受大写字母与数字且拒绝 `I/O/0/1`，说明是 base32 裁剪表，手工解码时要补 `=`。
- **常见坑**：最后一组常是纯校验位（长度 2），容易被误当成数据组一起参与哈希，先试「去掉尾组再校验」。

### 2. 用户名与密钥混合、哈希截断

第二大类是「注册名参与运算」：密钥 = `MD5(name + salt)` 或 `SHA1(salt + name)` 取前 16 字节，再转 base32/base62 并插入分隔符。盐几乎总是硬编码字符串（形如 `ACME-2019-KEY`），在 `.rdata` 里以 `push` 立即数或 `lea` 引用出现，xref 一次就能抓到。

第三条判据更省事：把 key 全改成同一字符后仍报「格式错误」而不进「无效」分支，说明格式与字符集检查在哈希派生之前，此时应优先复现字符集与分组，别急着猜哈希。

- **判据一**：换一个注册名后原 key 失效，而改动 key 中非分隔符位仍报同样错误，说明是哈希派生而非逐位校验。
- **判据二**：遇到 MD5 时搜初始化常量 `0x67452301`、`0xEFCDAB89`；SHA-1 搜 `0x67452301` 与 `0xC3D2E1F0` 的组合，可直接命中实现体。
- **名字规范化**：多数实现先 `trim`、再统一转大写或小写后参与哈希，用户名带空格或大小写不一致时结果完全不同。
- **盐的位置**：除硬编码字符串外，盐还可能是产品名、版本号或固定 GUID，在 `.rdata` 里找 8–16 字节的连续可打印串。
- **变体**：参数顺序常被调换（`hash(salt + name)`），还有双哈希或 `HMAC-SHA1(key=name, msg=salt)`，复现时四种顺序都试一遍。
- **截断位置**：注意取的是前 N 字节还是前 N 个 hex 字符，差一个字节整张 key 就错。

### 3. 机器绑定：HWID 的采集与拼接

机器绑定把本机指纹哈希进 key 或写进许可文件，常见来源有六类：注册表 `HKLM\SOFTWARE\Microsoft\Cryptography` 的 `MachineGuid`、WMI 的 `Win32_ComputerSystemProduct.UUID`、卷序列号（`GetVolumeInformationW` 返回的 8 位十六进制）、首选网卡 MAC、Linux 的 `/etc/machine-id`、macOS `ioreg -rd1 -c IOPlatformExpertDevice` 的 `IOPlatformUUID`。

```powershell
reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid
wmic csproduct get uuid
vol C:
ioreg -rd1 -c IOPlatformExpertDevice | findstr IOPlatformUUID
cat /etc/machine-id
```

- **拼接判据**：厂商常按 `MachineGuid + VolumeSerial + MAC` 顺序拼接后 `SHA256` 取前 16 字节转大写 hex，顺序错一位得到的 HWID 全错，需在拼接函数下断逐项核对压栈顺序。
- **格式判据**：MAC 有冒号、短横、无分隔三种写法，卷序列号有十进制与十六进制两种呈现，先对齐格式再哈希。
- **绑定粒度**：有的只绑卷序列号（换硬盘失效），有的绑 MAC（插网卡即变），先确认哪一项真正进哈希，伪造成本差别很大。
- **拼接陷阱**：分隔符（`-`、`|`）也参与哈希，少一个分隔符结果全错；大小写与前后空格同样敏感。
- **交叉验证**：用原程序的失败提示反推，若提示 `HWID mismatch` 说明指纹段已对齐、错在签名或校验位，若提示 `Invalid signature` 则指纹已通过。
- **跨平台差异**：Linux 容器里 `/etc/machine-id` 常被镜像克隆成同一个值，容器场景反而不用处理绑定。

### 4. 校验点的分布与冗余

校验点通常不止一处：启动时检一次、每次功能调用再检一次、`SetTimer` 定时轮询一次，结果写进全局 `IsLicensed` 并可能缓存到文件。只 patch 启动处经常在几秒后弹窗退出，就是因为定时器路径仍在读同一个标志。

```asm
call sub_401000                    ; 启动路径：校验一次
mov  [g_IsLicensed], eax           ; 结果写全局标志
...
cmp  dword ptr [g_IsLicensed], 1   ; 功能入口：二次引用
jne  loc_denied
...
call sub_401000                    ; 定时器回调：每 30 秒巡检
```

- **定位法**：在校验函数入口下 `bp` 统计一次完整操作里的命中次数与调用栈，再对全局标志下内存写断点（x64dbg 的 `ba w 1 <addr>`），找出所有写入者。
- **判据**：patch 后能进主界面但功能灰掉，说明功能入口有二次校验；能跑几秒后退出，说明定时器或线程里有巡检。
- **定时器判据**：导入 `SetTimer`、`CreateTimerQueueTimer` 或 `SetWaitableTimer` 且回调里调用校验函数，必须同时 patch 回调。
- **缓存判据**：成功结果写入文件或注册表，下次启动跳过计算，此时伪造缓存比复现算法省力。
- **网络判据**：抓包可见周期性心跳或 `/api/license` 请求，说明是在线校验，离线 patch 后仍会被服务端拒绝。

### 5. 攻击路径的选择

按成本从低到高依次是：改跳转（`jz`↔`jnz`、`test eax,eax` 后 `jne`→`je`）、改返回值（函数末尾 `xor eax,eax`→`mov eax,1`）、改全局标志（初始化后直接写 1）、伪造许可证文件（仅对无签名或 HMAC 密钥可提取的情形）、时间回拨（要同时骗过 NTP 与文件时间戳）、复现算法写 keygen。

决策原则：能完整复现算法就写 keygen（可离线复用、可交 flag），只能看懂比较点就 patch；patch 时优先改数据段里的标志，其次改返回值，最后才改跳转，因为跳转改动最容易踩到指令长度问题。

- **改跳转**：适合单点判断，注意等长修改；`jz` 与 `jnz` 的 rel8 编码只差一个字节，最安全。
- **改返回值**：适合校验函数被多处复用、且调用方只看返回值的情形，改一处即可全局生效。
- **改标志**：适合 `IsLicensed` 在初始化后只读、不参与后续解密的情形，写 1 最省事。
- **签名式授权**：无法伪造，验签只需公钥而签名需要私钥，唯一现实路线是 patch 验签函数或替换内嵌公钥。
- **时间回拨**：除系统时间外还要处理「最后运行时间」与 NTP，单纯改时钟常被判为回拨并直接作废授权。
- **判据**：单点 patch 后功能是否完整可用，决定要不要追加第二处。

### 6. 签名式授权：RSA/ECC 与平台 API

签名式授权的结构固定：程序内嵌公钥 `(n, e)`，许可证是「明文 payload + 签名」，验签通过才置位。RSA 的 `e` 通常是 `65537`（`0x010001`），模数 256 字节藏在 `.rdata` 或资源段；搜索 `01 00 01`、`RSA1`、`-----BEGIN PUBLIC KEY-----` 可以快速定位。

```text
偏移   字段         说明
0x00   magic        "LIC1"
0x04   payload_len  u32，小端
0x08   payload      name|hwid|expire，UTF-8 拼接
0x??   sig          256 字节，RSA-2048 定长
```

- **提取判据**：`openssl rsa -pubin -in pub.der -inform DER -text -noout` 打印模数与指数，确认长度后再决定替换。
- **换公钥自签**：把模数整段替换为自己的，长度必须对齐或同步改长度字段，否则验签解析失败。
- **.NET**：看 `RSACryptoServiceProvider`、`SignedXml.CheckSignature`，`dnSpy` 里可直接改 IL 返回常量。
- **Java**：看 `Signature.getInstance("SHA256withRSA")` 与 `KeyStore` 加载的证书链，重打包时替换 `META-INF` 证书即可。
- **ECC**：曲线参数常以 OID 出现（如 `1.2.840.10045.3.1.7`），签名是 `(r, s)` 两个定长大数，改返回值比改公钥更现实。

## 攻击链与解题流程

### Step 1：定位输入与校验函数

**目的**：把「字符串提示 → 读取输入 → 比较/验签」这条链在静态与动态两侧对齐。
**命令**：IDA 中 `alt+t` 搜 `Invalid license`，取 xref 到提示分支；x64dbg 载入后 `bp MessageBoxW`，触发弹窗再回溯栈上的调用者。
**失败分支**：若字符串被加密或运行时解密，改在 `GetWindowTextW`、`ReadFile`、`RegQueryValueExW` 上下断，从数据入口反推。

### Step 2：判定算法族

**目的**：区分「纯算法校验」「哈希派生」「签名验签」三类，决定后续是写 keygen 还是 patch。
**命令**：看导入表（`CryptAcquireContext`、`bcrypt`、`MessageDigest`、`Signature`），看常量（`0x67452301`、`0x010001`），看是否调用网络或读许可证文件。
**失败分支**：静态看不清就单步跟一次输入，记录每次内存比较的地址与长度，比较点即算法出口。

### Step 3：复现算法或定点 patch

**目的**：能复现就写 keygen，不能复现就最小改动绕过。
**命令**：keygen 用 Python 复刻分组与校验位；patch 用 x64dbg 改字节后 `Ctrl+P` 存补丁，或 IDA `Edit → Patch program → Apply`，注意等长替换。
**失败分支**：改完崩溃多半是改变了指令长度，改用等长指令（`jz`↔`jnz`、`nop` 填充），或改数据段里的标志而非代码。

### Step 4：处理机器绑定与时间

**目的**：让伪造的授权在当前机器、当前时间下成立。
**命令**：按 Step 2 还原的拼接顺序算出本机 HWID 再代入 keygen；时间类先看程序是否调用 NTP 域名，再决定回拨系统时间还是 patch 时间比较。
**失败分支**：回拨后仍过期，说明存在「最后运行时间」单调递增记录（注册表或隐藏文件），需一并回滚或 patch 该记录读取处。

### Step 5：验证与固化

**目的**：确认绕过在冷启动、功能切换、重启后都稳定。
**命令**：完整走一遍所有功能入口；重启后再验；检查是否有残留的定时器校验与文件缓存；记录最终补丁偏移与原始字节。
**失败分支**：重启失效说明有文件/注册表缓存写回，把缓存一并伪造或设为只读，别只改内存。

## 常见变体与绕过

- **表驱动异或**：密钥经过 256 字节 S 盒逐位变换，先 dump 表再逆向变换顺序，静态比动态快得多。
- **时间回拨 + NTP**：同时校验系统时间与网络时间，且记录最后运行时间；绕过方式是 patch 时间差计算处，而不是改时钟。
- **离线激活文件 HMAC**：许可证文件带 HMAC，密钥常硬编码在客户端，提取后即可自行签发；若用非对称签名则只能 patch 验签。
- **.NET 混淆**：ConfuserEx 之类会加密方法体，先用 `dnSpy` 的 `Edit Method` 直接在 IL 层改返回值，绕过反混淆。
- **Java 字节码验签**：`Signature.verify` 返回布尔，改 `ifne`/`ifeq` 或重打包时替换 `META-INF` 证书即可。
- **校验结果缓存**：成功结果写入文件或注册表，下次跳过计算；伪造缓存比复现算法省力，但要注意缓存里通常带机器指纹。
- **多冗余校验**：启动、功能、定时器三处共用全局标志，patch 标志写入点一次解决，比逐处改跳转干净。
- **反调试同行**：`IsDebuggerPresent`、`NtQueryInformationProcess` 与校验写在同一条路径，先过反调试再复现，否则动态看到的永远是失败分支。

## 工具与脚本模板

静态分析入口：

    # 判断语言与壳，先看节表与导入
    diec target.exe
    # 批量抓字符串与常量，Windows 下用 -el 抓 UTF-16
    # strings -el target.exe | findstr /i "license hwid trial"
    # Ghidra: Search -> For Scalars -> 0x010001 找 RSA 公钥
    # .NET 直接 dnSpy 打开，方法体可编辑并保存
    # Java 先 jadx-gui 反编译，再 apktool 重打包

动态追踪入口：

    # frida 拦哈希与注册表读取
    frida-trace -f target.exe -i "MD5*" -i "RegQueryValueExW" -i "GetVolumeInformationW"
    # Procmon 过滤路径含 license 的文件与注册表访问
    # x64dbg 常用断点组合
    bp GetWindowTextW
    bp CreateFileW
    ba w 1 0x0040A000        # 盯 IsLicensed 全局标志的写入
    # 硬件断点：ba w 4 0x0040A000 盯标志写入，ba r 1 校验函数首字节
    # 栈回溯：弹窗触发后看 [esp] 链，找校验函数返回地址

keygen 骨架（按需替换算法段）：

    import hashlib, base64
    SALT = b"ACME-2019"
    def make_key(name: str) -> str:
        h = hashlib.md5(name.encode() + SALT).digest()[:10]
        body = base64.b32encode(h).decode().rstrip("=")
        chk = sum(body.encode()) % 97
        groups = [body[i:i+4] for i in range(0, len(body), 4)]
        return "-".join(groups) + f"-{chk:02d}"
    print(make_key("ctf_player"))

签名侧核对：

    # 从二进制里抠出的公钥转 PEM 后核对模数与指数
    openssl rsa -pubin -in pub.der -inform DER -text -noout
    # 提取 n 与 e 后，用私钥重签一份 license 验证拼接格式
    openssl dgst -sha256 -sign priv.pem -out sig.bin license.txt

补丁与固化流程：

    # x64dbg：定位指令 -> 右键 Assemble -> 改跳转 -> Ctrl+P 保存补丁
    # IDA：Edit -> Patch program -> Assemble，再 Apply to input file
    # .NET：dnSpy 里 Edit Method 改 IL，保存模块即可，无需重新签名
    # 记录偏移与原始字节，便于复核与回滚

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| patch 后程序闪退 | 改字节改变了指令长度，后续跳转错位 | 用等长指令替换，或改数据段标志而非代码 |
| 输入正确 key 仍提示无效 | key 与注册名绑定，复现时用了别的名字 | 固定注册名参与运算，注意大小写与空白 |
| 换机器后 license 失效 | HWID 拼接顺序还原错，或含了未采集的项 | 在拼接函数下断，逐项核对压栈顺序 |
| 回拨时间仍显示过期 | 存在最后运行时间记录与 NTP 校验 | 回滚该记录或 patch 时间差比较处 |
| 签名验签改返回值后功能异常 | 验签结果还被用于解密 payload | 同时 patch 后续使用点，或替换公钥自签 |
| 动态调试时校验通过、脱离调试器失败 | 反调试分支改变了校验路径 | 先过反调试（隐藏调试器、patch 检测），再复现 |

## 进阶方向

- 白盒密码与代码虚拟化保护下的 key 校验，需要先还原 VM handler 再谈算法。
- 基于 TPM 或安全 enclave 的机器绑定，指纹不可导出，只能从协议层绕过。
- 证书链与时间戳服务（RFC 3161）结合的授权，考察验签顺序与 CRL 检查缺口。
- 用 angr 对分组校验做符号执行，自动求解满足校验位的序列号。
- 移动端授权：Android 的 `LVL` 与 Play Integrity、iOS 的收据校验，思路与桌面一致但接口不同。
- 硬件狗与加密锁的协议逆向，重点在 USB 抓包与挑战响应结构，而非本地算法。

## 参考来源

- Microsoft Learn：`Cryptography` 注册表项与 `Win32_ComputerSystemProduct` 类文档
- PKCS #1 v2.2：RSA 加密与签名规范（EMSA-PKCS1-v1_5）
- Luhn 算法与 IBAN mod-97 校验的公开规范描述
- x64dbg 官方手册：断点、补丁与脚本命令
- Frida 官方文档：`frida-trace` 与 Interceptor API
- 《Practical Reverse Engineering》与《IDA Pro 权威指南》中关于校验绕过的章节
