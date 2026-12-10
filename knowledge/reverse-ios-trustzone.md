---
title: "CTF Reverse - iOS 固件与 TrustZone：iBoot、SEP 与内核缓存"
categories: ["reverse"]
topics:
  - "iBoot 与 IMG4 容器"
  - "kernelcache 的解压与 KEXT 拆分"
  - "SEP 固件的可达性"
  - "设备树与启动参数"
signals:
  - "附件是 .im4p/.img4/iBoot/kernelcache"
  - "存在 IMG4 的 ASN.1 头与 4 字节标签"
  - "kernelcache 熵高或含 LZSS/LZFSE 压缩标记"
  - "题面提到 SEP、Secure Enclave、BootROM"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - iOS 固件与 TrustZone：iBoot、SEP 与内核缓存

> **适用版本**：iOS 10–18 的 IMG4 容器、iBoot64 与 kernelcache（含 iOS 14+ 文件集内核）；压缩头偏移、段名与 KEXT 组织方式随版本变化，标注「需实测」的点必须在目标镜像上复核
> **最后更新**：2026-12-10
> **覆盖**：IMG4/IM4P 的 DER 解析、iBoot 裸机定位与 image4 校验分支、kernelcache 压缩族判定与 KEXT 拆分、iOS 专有 Mach-O 段与文件集、SEP 的可达性边界、设备树与 boot-args、CTF 里可做与不可做的判断
> **参考**：Apple 开源发布与平台安全指南、ipsw 与 jtool2 工具文档、libimobiledevice 文档（见文末）

**与既有文章的分工**：本文只做「固件容器 + 静态还原」，把一个 `.im4p`、`kernelcache` 或 `iBoot` 变成可反汇编的视图并从中取答案；iOS 内核漏洞与利用原语见 `pwn-ios-xnu-kernel.md`，用户态 Mach-O（IPA、chained fixups、dyld shared cache）见 `reverse-macos-macho.md`。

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

**信号一：附件是 IMG4 家族容器，而不是可执行文件。** 文件头（或前 64 字节）出现 ASCII 标签 `IMG4`、`IM4P`、`IM4M`、`IM4R`，`file` 只报 `data`，`readelf`/`otool` 都不认。这说明拿到的是 Apple image4 容器，第一步永远是拆容器，而不是丢进反汇编器。

**信号二：payload 类型串是 `iboot`/`krnl`/`sepi`/`dtre`。** IM4P 头里第二个 IA5String 就是 4 字节类型串，它直接决定后面走哪条线：`iboot` 是裸机 ARM64、`krnl` 是内核缓存、`sepi` 是 SEP 固件、`dtre` 是设备树。类型看错，后面所有工具选择都是错的。

**信号三：kernelcache 熵高，或开头是 `comp`、`bvx2`。** 说明负载被压缩，必须先解压再分析；未解压就 `strings` 只能拿到压缩流的碎片和少量假串。老版本用 LZSS/LZVN（`comp` 头），新版本多用 LZFSE（`bvx2`）。

**信号四：解压后是 `feedfacf`，但没有 `__PRELINK_INFO` 而有 `LC_FILESET_ENTRY`。** 这说明是 iOS 14 之后的文件集内核：KEXT 不再是 prelink 拼进同一份 Mach-O，而是各自独立的切片，按 `LC_FILESET_ENTRY` 索引。

**信号五：题面出现 SEP、Secure Enclave 或 BootROM。** 先判题目要的是「静态取串」还是「真跑固件」。SEP 侧几乎只能静态分析，若附件只给了加密的 `sepi`，题目真正的考点多半在 AP 侧的驱动或设备树里。

Triage 决策（按序命中即停）：

1. 先判容器：4 字节标签是 `IMG4` 还是裸 `IM4P`，以及类型串是什么；类型不明就不要继续。
2. 类型是 `krnl`：判压缩族（`comp`/`bvx2`/已是 `cf fa ed fe`），能解压就先解压，再谈 Mach-O 结构。
3. 类型是 `iboot`：确认是完整映像还是被裁过的片段；裸机无 Mach-O 头，先定基址再谈 xref。
4. 类型是 `sepi`：只做字符串与结构清点，不做「跑起来看行为」的计划。
5. 类型是 `dtre`：先 `dtc` 反编译，`boot-args` 与 `uart` 节点常直接给出题眼。

## 核心知识点

### 1. IMG4/IM4P：ASN.1 DER 容器与四字节类型

- 四个标签分工不同：`IMG4` 是外层（把 `IM4P` 负载、`IM4M` 清单、`IM4R` 恢复信息串起来）；`IM4P` 是真正的负载；`IM4M` 是签名清单；`IM4R` 是恢复信息（内含 nonce）。
- `IM4P` 的 DER 形状：`SEQUENCE(0x30)` → `IA5String(0x16) "IM4P"` → `IA5String` 四字节类型（`iboot`/`krnl`/`sepi`/`dtre`/`rdsk`/`illb`）→ `IA5String` 描述（`iBoot`/`KernelCache`）→ `OCTET STRING(0x04)` 负载。负载动辄几十 MB，长度一律走长格式 `0x81/0x82/0x83`。
- 压缩标志不在 DER 层，而在负载首 4 字节：`comp`（后面跟 `lzss` 或 `lzvn`）、`bvx2`（LZFSE 流）、`cf fa ed fe`（已解压的 Mach-O 64 小端魔数 `0xfeedfacf`）、`d0 0d fe ed`（FDT 设备树）。
- `IM4M` 里是 `MANB` 清单体加各组件标签：`DGST` 摘要、`EKEY` 生效密钥、`EPRO`/`ESEC` 生产与安全模式、`ECID` 芯片号。CTF 里它的价值是判断「这份固件是否被个人化」，而不是当作解密入口。

```python
def tlv(buf, off, end):                                # DER = tag + len + value
    while off < end:
        tag, ln = buf[off], buf[off + 1]; off += 2
        if ln & 0x80:                                  # 0x81/0x82：后跟 n 字节大端长度
            n = ln & 0x7f; ln = int.from_bytes(buf[off:off+n], "big"); off += n
        if tag & 0x20: tlv(buf, off, off + ln)         # SEQUENCE(0x30)/SET(0x31)：递归
        else: print(hex(tag), ln, buf[off:off+16])     # 0x16=IA5String 0x04=OCTET STRING
        off += ln
```

失败分支：如果按 DER 走第一个字节就不对，说明拿到的是 `IMG4` 外层而不是裸 `IM4P`；直接搜 `b"IM4P"` 的偏移，从它前面的 `0x30 0x8x` 重新起解析。

### 2. iBoot：ARM64 裸机、boot_args 与校验分支

- iBoot 是裸机 ARM64 映像，没有 Mach-O/ELF 头，入口旁就是异常向量表。IDA/Ghidra 要手选 ARM64 并填装载基址（A 系列常见落在 `0x180000000` 一带，随 SoC 变化，需实测）；基址填错，所有 `adrp/add` 的交叉引用都会失效。
- 定位靠字符串：iBoot 保留大量 `printf`/`panic` 格式串，用 `strings -t x` 拿到偏移，再在反汇编里找引用它的函数，通常一步就到校验分支。这是无符号裸机上最省时间的入口。
- `boot_args` 是 iBoot 交给 XNU 的结构，末尾由 iBoot 填好 `device_tree_p`、`cmdline`、`PE_state`；在 iBoot 里找写这些字段的代码，等于回答「启动参数从哪来」。
- `image4_verify` 一类校验函数的返回值决定走向：`w0 == 0` 继续，非 0 进失败路径。CTF 两种常见考法：成功/失败路径各埋一段串，答案就是串本身；或校验函数里带可逆变换（XOR、查表），输入是已知串（如板号），要求解出被比较的值。
- 不要打算改固件让它跑：iBoot 有完整签名链，改一个字节就启动不了；CTF 的期望答案一定是静态读出来的。

```asm
bl      image4_verify              ; x0=IM4M 清单, x1=IM4P 负载 → w0 返回码
cbnz    w0, loc_fail               ; 非 0：取错误串、打印、进恢复模式
adrp    x0, str_boot_ok@PAGE       ; 成功路径上的串常是唯一可读证据
add     x0, x0, str_boot_ok@PAGEOFF
bl      printf
b       loc_next_stage
```

失败分支：如果 `strings` 里几乎没有格式串，说明是精简版或串被压缩；改用 `image4_verify`、`boot_args` 这类符号名加向量表入口反推，不要硬等字符串出现。

### 3. kernelcache：压缩头、解压与 KEXT 拆分

- 三类压缩：LZSS（`comp` + `lzss`）、LZVN（`comp` + `lzvn`）、LZFSE（`bvx2`）；更老的镜像直接以 `complzss` 作 magic。解压结果是单文件 Mach-O（`0xfeedfacf`，磁盘字节 `cf fa ed fe`）或 fat（`0xcafebabe`）。
- 压缩头里有原始大小、压缩大小与校验字段，偏移随版本漂移，不要写死；用 `ipsw kernel dec` 自动判族解压，失败再手判。
- 解压后先看 `__PRELINK_INFO`：其 `__info` 节是一份 plist，顶层 `_PrelinkInfoDictionary` 是数组，每项是一个 KEXT 的 Info.plist，`_PrelinkExecutableLoadAddr` 给出该 KEXT 的装载地址，`__PRELINK_TEXT` 承载它的代码。
- 文件集内核（iOS 14+）没有 prelink：每个 KEXT 是独立 Mach-O 切片，用 `LC_FILESET_ENTRY` 的 `entry_id` 与 `fileoff` 索引，一个 KEXT 一个视图，拆分反而更简单。
- 工具分工：`jtool2 -dec` 解压内核、`-k` 列 KEXT、`-K <bundle-id>` 按 bundle id 抽切片（`-l` 看段表、`-e` 切段）；文件集内核也可用 `ipsw kernel kexts` 先列 bundle id 与 load addr。

```bash
xxd -l 16 Firmware/kernelcache.release.n71.im4p   # 看负载首 4 字节判压缩族
ipsw img4 info    Firmware/kernelcache.release.n71.im4p  # type/desc/size
ipsw img4 payload Firmware/kernelcache.release.n71.im4p -o kc.bin
ipsw kernel dec   kc.bin -o kc.raw               # 自动判 LZSS/LZVN/LZFSE
file kc.raw                                      # 期望 Mach-O 64-bit arm64
```

失败分支：解压报 `unknown compression`，通常是负载起点算错了一个字节（长格式长度没吃干净）；先 `xxd` 对齐到真正的 `04 8x` 起点，或直接用 `binwalk kc.bin` 找 `cf fa ed fe`。

### 4. Mach-O 变体：iOS 专有段与文件集

- 内核 Mach-O 和用户态不一样：代码放在 `__TEXT_EXEC`（`__TEXT` 只读，不放可执行代码），常量在 `__DATA_CONST`，fixup 完成后被置为只读。
- iOS 15 之后多一层 PPL（页保护层）：`__PPLTEXT`/`__PPLDATA` 是它自己的代码与数据，普通内核态写不进去；`__PLK_*` 是 PPL KEXT 的段，看到它们说明这个 kext 属于页保护层。
- 文件集内核用 `MH_FILESET` 标志加 `LC_FILESET_ENTRY` 替代 prelink：每个 KEXT 是文件里一个切片，`vmaddr` 给虚拟地址、`fileoff` 给偏移、`entry_id` 给 bundle id。
- 在 kc 里找目标 KEXT 的顺序：`ipsw kernel kexts` 全量列表 → 按 bundle id 过滤（`AppleSEPManager`、`sandbox`、题目自定义名）→ 看该切片的加载命令 → 反汇编。
- 段名会随版本增删（`__BOOTDATA`、`__KLD`、`__LASTDATA` 都出现过），别把段表当固定 schema，以实际 `otool -l` 或 `ipsw macho info` 输出为准。

```c
struct fileset_entry_command {          /* LC_FILESET_ENTRY = 0x80000035 */
    uint32_t cmd, cmdsize;              /* cmdsize 含 entry_id 字符串 */
    uint64_t vmaddr;                    /* 该 KEXT 切片的虚拟地址 */
    uint64_t fileoff;                   /* 相对 kernelcache 起点的偏移 */
    uint32_t entry_id;                  /* lc_str：相对本命令起点的串偏移 */
    uint32_t reserved;
};
```

失败分支：`LC_FILESET_ENTRY` 存在，但 `fileoff` 落点不是 Mach-O，说明拿到的是未解压或未修 fixup 的中间态；回到第 3 节先解压，再取切片。

### 5. SEP：`sepi` 镜像与可达性边界

- `sepi` 是 SEP 固件（SEPOS），跑在与 AP 隔离的 SEP 核上，通过 mailbox 寄存器加共享内存与 AP 通信；AP 侧驱动在 `AppleSEPManager`、`AppleSEPKeyStore` 这类 kext 里。
- 交互模型：AP 写 mailbox → 中断 SEP → SEP 从共享缓冲取请求 → 回写结果。静态能看到的是消息格式与命令号，看不到 SEP 内部实现。
- 为什么 CTF 不指望真跑 SEP：`sepi` 是加密且个人化签名的，没有对应设备的密钥与 IM4M 就打不开；就算解开，也没有 SEP 硬件可以执行。边界因此很清楚——只做静态字符串与结构分析。
- 可做的：从 `sepi` 提明文串（版本、算法名、`SEPROM` 一类标识）、从 AP 侧 kext 反推 mailbox 消息结构、从设备树与 nvram 看 SEP 相关配置。
- 不可做的：把它当普通 ARM 固件丢进模拟器执行、指望单步跟到密钥派生；看到「加密不可读」就该换方向，而不是继续耗时间。

```bash
strings -a sepi.im4p | grep -m10 -iE "SEPROM|mailbox|sep-|sep_"
# 加密态特征：几乎无可读串，只剩 DER 头与高熵块
ipsw img4 manifest sepi.im4p | head -30      # 看 IM4M 是否带个人化属性
```

失败分支：`sepi` 负载 `strings` 全空且高熵，说明拿到的是加密态；转去 AP 侧 `AppleSEPManager` 的消息结构或设备树，题目考点通常已经在那里了。

### 6. 设备树与启动参数

- `dtre` 是设备树（FDT，魔数 `0xd00dfeed`，磁盘字节 `d0 0d fe ed`），由 iBoot 在启动时交给 XNU；`chosen` 节点带 `boot-args`，`nvram` 里有 `auto-boot`、`boot-device` 一类键。
- `boot_args` 里的 `PE_state` 记录引导设备与显示信息（字段随版本增删）；`cmdline` 指向 `boot-args` 字符串，`device_tree_p`/`device_tree_length` 指向设备树本身，`virtual_base`/`phys_base`/`mem_size` 决定内核看到的地址空间。
- 串口：设备树里 `uart`/`serial` 节点给出基址、时钟与波特率，对应 iBoot 里「往该地址写字符」的 `putc`。这是定位 printf 实现的最快方式，也是判「有没有调试输出」的依据。
- CTF 最短路径固定：`strings` 拿内嵌串（`flag{`/`CTF{` 或明显可读串）→ 反查引用点 → 找到比较或校验函数 → 在静态视图里读出被比较的值，全程不改固件。
- 顺序很重要：先字符串（廉价、成功率高），再结构（IM4P/FDT 解析），最后才是反汇编校验逻辑。反过来做，会把大量时间耗在无符号裸机上。

```bash
python3 -c "d=open('dtre.im4p','rb').read();i=d.find(b'\xd0\x0d\xfe\xed');open('dtb','wb').write(d[i:])"
dtc -I dtb -O dts dtb | grep -A4 -E "chosen|boot-args|uart|serial"
```

失败分支：`dtc` 报 bad magic，说明抓到的还是 IM4P 头而不是 FDT 起点；用 `find(b"\xd0\x0d\xfe\xed")` 重新定位，或先 `ipsw img4 payload` 剥壳再解。

## 攻击链与解题流程

### Step 1：判容器与 payload 类型

**目的**：确定附件是 IMG4/IM4P 容器还是已经剥好的裸负载，并读出类型串决定路线。
**命令**：`xxd -l 0x40 f.im4p` 看标签；`ipsw img4 info f.im4p` 打印 type/desc/size；整包 `.ipsw` 先 `unzip -l` 找 `BuildManifest.plist`。
**失败分支**：标签都看不到，说明外面还有一层打包（zip、xar 或粗粒度二进制尾随数据）；先用 `binwalk` 定位 `IMG4`/`IM4P` 偏移再切。

### Step 2：剥壳取负载

**目的**：从 DER 里取出 `OCTET STRING`，落成可直接判魔数的文件。
**命令**：`ipsw img4 payload f.im4p -o p.bin`；或用手写的 `tlv()` 取最后一个 `0x04` 元素。
**失败分支**：取出的负载长度对不上（比容器还短或截断），是长格式长度解析错误；打印 `ln & 0x7f` 与随后的字节核对。

### Step 3：判压缩并解压

**目的**：把压缩流还原成 Mach-O，让反汇编器能认。
**命令**：`xxd -l 16 p.bin` 判族；`ipsw kernel dec p.bin -o kc.raw`；`file kc.raw` 确认 `Mach-O 64-bit arm64`。
**失败分支**：解压后再 `file` 仍不是 Mach-O，可能解出了 fat 或中间容器；`lipo -info` 或继续找 `cf fa ed fe` 起点。

### Step 4：定位目标（KEXT、函数或串）

**目的**：在 kc 里缩小到具体切片或具体函数，而不是整份反汇编。
**命令**：`ipsw kernel kexts kc.raw | grep -i <关键字>`；`strings -a -t x kc.raw | grep -iE "flag|CTF"`；再按偏移做 xref。
**失败分支**：无符号且无命中串，改用 `__PRELINK_INFO` 的 bundle id 与 load addr 建立符号视图，或用 `LC_FILESET_ENTRY` 的 `entry_id` 直接切。

### Step 5：静态取答案

**目的**：不做动态、不改固件，直接读出被比较的值或内嵌串。
**命令**：反汇编比较循环，读立即数与查表内容；对可逆变换在 Python 里重写一遍，输入已知串解出值。
**失败分支**：结论必须「跑起来才知道」（例如要与 SEP 交互取密钥），判为不可做；回头确认是否漏看了设备树、boot-args 或另一份明文负载。

## 常见变体与绕过

- 整包 IPSW：`Firmware/` 下几十个 `.im4p`，用 `BuildManifest.plist` 的 `BuildIdentities` 找 `KernelCache`/`iBoot` 对应项，别按文件名猜。
- 直接给解压后的 Mach-O（无 IM4P）：跳过第 1–3 节，从 `__PRELINK_INFO`/`LC_FILESET_ENTRY` 开始，按第 4 节定位。
- kc 是 fat（`0xcafebabe`）：`lipo -thin arm64e` 抽单架构，否则工具只读第一个切片，拿到的是别的 SoC 版本。
- iBoot 被裁成片段（只给校验函数附近）：靠 `image4_verify` 调用点与错误串恢复上下文，别指望找到完整入口与向量表。
- 只给 `sepi` 的加密外壳：转去 AP 侧 `AppleSEPManager` 的消息结构与设备树，SEP 本体当黑盒。
- 设备树被单独摘出（`DeviceTree.im4p` 或裸 dtb）：直接 `dtc`，`boot-args` 里的 `-v`、`debug=`、`amfi=` 常是题目真正的开关。

## 工具与脚本模板

第一段是一条龙：判类型、剥壳、解压、确认 Mach-O。`ipsw` 的子命令在新版本里会合并调整，跑不通先看 `ipsw --help`。

    # 1) 容器与类型：IM4P 头里第二个 IA5String 就是类型串
    xxd -l 0x40 Firmware/kernelcache.release.n71.im4p
    # 2) 剥壳：ipsw 自动处理 IMG4 外层与 IM4M 清单
    ipsw img4 info    Firmware/kernelcache.release.n71.im4p
    ipsw img4 payload Firmware/kernelcache.release.n71.im4p -o kc.bin
    # 3) 解压并确认结果
    ipsw kernel dec kc.bin -o kc.raw && file kc.raw

第二段是手写提取，适合 `ipsw` 不认的魔改容器。`s` 指向 `04 82` 这两个字节，紧接的 `s+2` 起是 2 字节大端长度 `n`，`s+4` 起才是负载本体；`head` 取负载前 4 字节判压缩族。

    import sys
    d = open(sys.argv[1], "rb").read()
    t = d.find(b"IM4P")                       # IA5String 标签
    print("type =", d[t + 6:t + 10].decode("latin1"))   # 跳过 16 04 两个字节
    s = d.find(b"\x04\x82", t)                # OCTET STRING + 2 字节长度
    n = int.from_bytes(d[s + 2:s + 4], "big")
    body = d[s + 4:s + 4 + n]
    print("payload =", len(body), "head =", body[:4])
    open("payload.bin", "wb").write(body)

第三段是文件集内核的取样：先列 KEXT 与地址，再按 bundle id 取切片，最后看它落在哪些段。

    ipsw kernel kexts kc.raw | grep -iE "sep|sandbox|flag"   # bundle id + load addr
    jtool2 -k kc.raw | grep -i sep                      # 不经解压直接列 KEXT
    jtool2 -K com.apple.driver.AppleSEPManager kc.raw   # 按 bundle id 抽切片
    dtc -I dtb -O dts dtb | grep -A6 chosen                  # boot-args 与启动设备

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 IM4P 直接丢进 IDA | 开头是 `30 82 …`，工具认不出架构 | 先 `ipsw img4 payload` 剥壳，再判压缩族 |
| 未解压就 `strings` | 输出是压缩流碎片，偶有假串误导 | 看到 `comp`/`bvx2` 先解压，再谈字符串 |
| 用用户态基址载入 iBoot | 所有 `adrp/add` 交叉引用错位 | 裸机映像手填装载基址，并用一处已知串验证 |
| 认为 `__PRELINK_INFO` 必然存在 | iOS 14+ 文件集里它可能缺失 | 先查 `LC_FILESET_ENTRY`，有就走文件集路线 |
| 把 `sepi` 当可执行固件跑 | 加密态无输出，模拟器也起不来 | 只做静态串与消息结构，边界写进结论 |
| 改 iBoot/kc 想让目标启动 | 签名链拒载，或直接变砖 | CTF 只做静态读答案，不改固件 |

**确认假设**：把「这个串就是答案」当可检验假设——在整份 kc 里 grep 该串的全部交叉引用，看它是否只被一个比较函数引用；把「这是校验函数」当假设——检查它是否引用了错误串、是否返回 `bool`、调用点是否紧邻启动流程。

## 进阶方向

- 自写 LZFSE/LZVN 解码器：Apple 只开源了 C 实现，理解 `bvx2` 的块头与 FSE 表，就能不依赖工具解任意版本 kc。
- 研究 IM4M 清单结构（`MANB`/`DGST`/`EKEY`），搞清个人化签名的绑定关系，理解为什么换设备就验不过。
- 逆 `AppleSEPManager` 的 mailbox 消息：命令号、共享缓冲布局、参数校验点，这是 AP 侧唯一可静态推进的 SEP 面。
- 用 QEMU 起 ARM64 裸机，把裁出的 iBoot 片段（向量表 + 校验函数）跑起来单步，练无 OS 环境的调试。
- 对照 iOS 15+ 的 `__PPLTEXT`/`__PPLDATA` 与 XNU 页保护模型，理解为什么越权写在这些段上会直接失败。

## 参考来源

1. Apple 开源发布页（xnu 与安全框架源码入口）— https://opensource.apple.com/ — 访问于 2026-12-10
2. apple-oss-distributions（xnu、Security 等镜像仓库）— https://github.com/apple-oss-distributions — 访问于 2026-12-10
3. blacktop/ipsw（IMG4 解析、内核解压与 KEXT 列表）— https://github.com/blacktop/ipsw — 访问于 2026-12-10
4. jtool2（Mach-O 与内核缓存分析工具）— https://newosxbook.com/tools/jtool2.html — 访问于 2026-12-10
5. libimobiledevice（设备通信与恢复协议文档）— https://libimobiledevice.org/ — 访问于 2026-12-10
6. Apple 平台安全指南（启动链、SEP 与固件签名）— https://support.apple.com/guide/security/welcome/web — 访问于 2026-12-10