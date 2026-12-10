---
title: "CTF Reverse - 游戏存档：序列化结构与校验"
categories: ["reverse"]
topics:
  - "存档容器与序列化语义"
  - "完整性校验与校验字段定位"
  - "已知值定位与离线编辑"
  - "反制手段与常见题型"
signals:
  - "附件是小体积 .sav/.dat/profile，改值后读档报存档损坏或回滚"
  - "文件头出现 GVAS、SAV、bplist00 或 0x00000000 后跟版本号"
  - "strings/xxd 能 grep 到角色名、日期、金币等已知字段"
  - "存档由多个 chunk 组成，chunk 头带长度或 CRC"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 游戏存档：序列化结构与校验

> **适用版本**：UE4 4.27 / UE5.0–5.4 的 SaveGame 序列化、Unity 2019–Unity 6 的 PlayerPrefs、GameMaker Studio 2.x 的 `*.sav`；工具侧 010 Editor 15.x、Kaitai Struct 0.10.x，具体行为需实测
> **最后更新**：2026-12-10
> **覆盖**：从识别存档容器、还原 TLV 序列化语义，到定位并重算校验、离线改档并通过读档验证的完整链路
> **参考**：Epic 的 SaveGame 序列化文档、Unity PlayerPrefs 脚本 API、SweetScape 模板库、Kaitai Struct 文档、Python `struct` 模块文档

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

**信号一：附件是个小体积数据文件，且能 grep 到已知字段**
题目给的往往是几十 KB 到几 MB 的 `Slot1.sav`、`player.dat`、`profile`、`file0`，旁边配一个读档程序或一句"存档校验通过才给 flag"。`strings` 里能直接看到角色名、日期、道具名时，说明这是半结构化二进制，既没整体压缩也没整体加密，值得按字段拆。

**信号二：文件头有 magic 或一个小整数版本号**
`GVAS` 是 UE SaveGame，`bplist00` 是二进制 plist，`PK\x03\x04` 说明外面套了 zip，开头 `00 00 00 00` 后跟 1/2/3 这类小整数则常见于自研格式的"magic + 版本"。magic 决定拿哪个解析器，版本号决定后续字段是否存在，两者都要先读出来。

**信号三：改一个值就被判定存档损坏**
把金币改成 999999，读档直接弹 corrupt、回滚到旧档，或者静默把数值改回去。这基本等价于"存在覆盖全文件的校验"，此时第一优先级是找校验字段与覆盖范围，而不是继续试不同的值。

**信号四：文件是 chunk 化的，每块带长度或 CRC**
`xxd` 里能看到周期性出现的长度字段和 4 字节随机值，块之间没有分隔符却保持稳定步长。这类结构必须先画块表（偏移、长度、CRC），再决定动哪一块；直接改字节而不改长度字段，解析器会在下一块就错位。

按序命中即停的分流：

1. `strings` 全明文、无 magic → JSON/INI/XML/plist，直接编辑，重点只在编码与校验。
2. 头部是可读 magic → 查格式规范后写解析器，别用肉眼数偏移。
3. 熵接近 8、长度是 16 的倍数 → 先按加密处理，去可执行里找 key 或算法。
4. 改值即报错 → 先定位校验覆盖范围与算法，再谈改哪个字段。

## 核心知识点

### 1. 常见容器：GVAS、PlayerPrefs、SAV 与明文存档

先认容器再谈字段，因为同一款引擎在不同平台的落盘位置完全不同。UE 的 SaveGame 是自己拼的二进制块，Unity 的 PlayerPrefs 是键值库而非文件，GameMaker 的 `game_save` 产物没有公开规范，独立小游戏则经常直接写 JSON/INI。

GVAS 的头部是三层版本信息：`GVAS` 之后是 SaveGameFileVersion、PackageFileVersion（UE5 起多一个 PackageFileVersionUE5）、EngineVersion（3×u16 + u32 changelist + 分支名字符串），然后是自定义版本 GUID 数组与 `SaveGameClassName`，最后才是属性列表，以一个 `None` 字符串收尾。

```text
0x00  "GVAS"                    magic，4 字节
0x04  u32  SaveGameFileVersion  1/2/3，决定后面哪些字段存在
0x08  u32  PackageFileVersion
0x0C  EngineVersion             3×u16 + u32 changelist + FString 分支名
之后   u32  CustomVersionCount + (20 字节 GUID + i32) × N
之后   FString SaveGameClassName    通常是 "SaveGame" 或自定义类
之后   属性列表，以 FString "None" 结束
```

Unity 的 PlayerPrefs：Windows 在 `HKCU\Software\<Company>\<Product>`（int 与 float 走 REG_DWORD，string 走 REG_SZ），Android 在 `/data/data/<pkg>/shared_prefs/<pkg>.v2.playerprefs.xml`，macOS 在 `~/Library/Preferences/unity.<Company>.<Product>.plist`（可能是二进制 plist），WebGL 在 localStorage/IndexedDB。float 的落盘形式各版本有差异，先写一个已知值再对比位模式。

GameMaker 的 `*.sav` 与各类自研 SAV 没有公开规范，判据只能靠观察：头部有没有 u32 长度、有没明文变量名表、块间是否固定步长。明文派优先直接改；`bplist00` 用 `plistlib` 读，JSON 注意 BOM 与结尾换行，INI 注意节名大小写敏感。

### 2. 序列化语义：TLV、长度前缀与对齐

主流存档都是"长度前缀 + 类型标签"的 TLV：先写字段名和类型名，再写 payload 字节数，最后写值。理解这套语义后，解析器就退化成"读标签 → 按 Size 跳过 → 读下一个标签"的循环，不需要事先知道每个字段。

```text
FPropertyTag:
  FString Name          字段名
  FString Type          "IntProperty" / "StrProperty" / "StructProperty" ...
  i32     Size          payload 字节数（BoolProperty 恒为 0）
  i32     ArrayIndex    静态数组下标，非数组为 0
  类型附加：StructProperty 多 FString StructName + 16 字节 StructGuid；
            BoolProperty 的值在 payload 后 1 字节；ByteProperty 多 FString EnumName
```

字符串长度是第一个坑：FString 的 i32 为正表示 ANSI 字节数（含结尾 NUL），为负表示 UTF-16LE 的字符数（`-N` 即 N 个 wchar，同样含 NUL），为 0 是空串。把 `-N` 当字节数读，后面所有偏移都会错位，且错位后仍可能"看起来能读"，所以必须用判据验证。

其余要留意的语义：字节序以 PC 与当代主机的小端为准，遇到 magic 反序再考虑大端；属性之间通常不插入对齐填充，但 `StructProperty` 内部按原生布局（`double`、8 字节句柄可能自带对齐）；变长整数按 protobuf 风格 7 位分组、最高位续位；存档里一般不存指针，存的是索引或 GUID，遇到 8 字节"像地址"的值优先怀疑句柄或时间戳。

判据：按 Size 跳过 payload 后，下一个字段名必须是可打印 ASCII 且以 NUL 结尾。整条链能一路走到 `None`，说明长度语义与对齐都对了；中途出现乱码，退回上一个已知字段重算。

### 3. 完整性校验：从 CRC32 到 HMAC

校验的目的只有一个——让手改的字节通不过读档。CTF 里出现的形态按复杂度递增：单字节异或、累加和、CRC16/CRC32、MD5/SHA1 摘要、带密钥的 HMAC、把存档序号也纳入的防回滚计数器，以及"校验值藏在看起来是版本号的字段里"这种障眼法。

CRC32 是最常见的：反射多项式 `0xEDB88320`、初值 `0xFFFFFFFF`、结果再异或 `0xFFFFFFFF`，覆盖范围可能是整文件去掉尾部 4 字节，也可能是"头部 + 数据块"分区计算。分区校验的存档里，每个 chunk 头会跟一个 CRC，改哪个块就只重算哪个块，但要注意块头长度字段是否也参与计算。

```python
import zlib
raw = open("Slot1.sav", "rb").read()
calc = zlib.crc32(raw[:-4]) & 0xFFFFFFFF     # CRC 存于文件尾 4 字节
print(hex(calc), raw[-4:][::-1].hex())       # 小端存储时反转后对比
# 分区 CRC：对每个 chunk 的 (offset+8, length) 区间单独计算
```

摘要类（MD5 16 字节、SHA1 20 字节）常被误认成"随机填充"或 GUID，看到 16/20 字节的高熵块先按摘要试。异或类校验的特征是全文件异或结果为固定常数，或最后一个字节等于前面所有字节的异或。HMAC 类必须有 key，key 通常在可执行里硬编码，或由账号标识派生——这时纯离线改档走不通，得动态调试或直接 patch 校验分支。

判据：只改 1 个字节看是否报错，先确定校验"覆盖到哪"；再把校验字段清零，看实现是否"遇 0 跳过"（不少引擎有这种兼容分支）。覆盖范围确定后，算法用候选列表逐一比对，对不上再考虑自定义多项式与盐。

### 4. 定位与编辑：已知值、差量与模板

最省力的路径是已知值定位：金币 1000 在小端下是 `E8 03 00 00`，等级 25 是 `19 00 00 00`，日期字符串、角色名更是直接可搜。一次命中多个候选时，回游戏改一次数值再存一次档，两份存档取交集，通常只剩一个；候选仍多就按偏移折半排查（只改前半段、看游戏是否报错或数值变化），这是最土但最快的二分定位。

差量法更稳：给两个只差一个字段的存档（或自己造两份），逐字节 `cmp` 后差异区间就是目标字段及其校验。若差异成片出现，说明改值触发了校验重算，反而顺带定位了校验字段的位置。

固化解析用三种工具：010 Editor 写 `.bt` 模板（结构体 + FString 分支），Kaitai Struct 写 `.ksy` 生成多语言解析器，Python `struct` 写游标式解析。前两者可读性好、适合交付，后者改起来最快、适合探索阶段；三者对同一文件的字段偏移必须一致，这本身就是一个交叉验证。

编辑时的硬约束：不改变字段长度就别动长度字段；要改字符串必须同步 FString 的长度前缀，且保持"含 NUL"的语义；改了 chunk 内容必须同步 chunk 头长度与 CRC；整体偏移表存在时（少见但存在），还要回填表项。明文存档（JSON/INI/XML/plist）没有这些负担，但要注意编码一致与结尾换行，某些实现会做全字节比较。

### 5. 反制手段：离线校验、二次校验、加密与绑定

读档时才校验是最常见的形态：写盘路径不检查，只有加载时校验，所以离线改档必然触发。也有反过来的——只在写盘时重算校验，读档不校验，那么把校验字段留旧值也能读进去，但下次存档会被覆盖。

二次校验指"读一次、写一次各校验一次"，甚至用两套不同算法（读用 CRC32、写用 MD5）。这时要分别定位两条路径，只修一条会在下一次存盘后失效。判据是：改完能读、进游戏再存档、退出重进，值被改回去就说明写回路径又算了一遍。

存档加密分两类：块加密（AES-CBC/ECB，长度是 16 的倍数、熵接近 8、CBC 下前 16 字节是 IV 或干脆没有 IV）与流式异或（长度不变、重复明文段对应重复密文段，可直接恢复 keystream）。key 常硬编码在可执行里、由账号 ID 派生、或藏在资源文件中；先断在 `CryptDecrypt`/`BCryptDecrypt` 或自实现的异或循环上，比在反编译里找常量快。

账号绑定是最后一道：HMAC 的输入含 steamid、机器码或账号名，换机即失效。CTF 里通常给足环境（同一账号/同一目录），只需要在原环境下改档；若要跨环境，得从二进制里取出派生逻辑，或 patch 比较结果。

### 6. 常见题型：从改金币到 chunk 重排

第一类是改数值：金币、等级、血量、解锁标志。考点只是定位与校验，属于送分题，但要一次做对，避免"改完能读、进游戏被范围检查打回"。

第二类是校验算法还原：给一个自研校验（自定义多项式、被改过的 CRC 表、加了盐的摘要），要求算出正确校验值才能读档。做法是先确认覆盖范围，再用已知明文-CRC 对反推参数（多项式、初值、是否反射），必要时暴力搜索 16 位多项式空间。

第三类是 flag 藏在存档字段里：某个字符串字段是 base64，或一段 payload 是 zlib/gzip 压缩包，解开才是 flag。这类不需要改档，只需要正确解析并解出内容，重点在字符串长度语义与压缩流的起点判断。

第四类是 chunk 重排与长度同步：题目打乱块顺序或截断某块，要求恢复成游戏能读的形态。必须同时满足块头长度、CRC、以及块内引用（如索引表）的一致性，改完用解析器全量走一遍验证。

第五类是多存档差量：给"正常档"与"目标档"，让判断差异字段含义，或从差异里还原出被加密的字段。差量本身就是最强的定位手段，注意排除时间戳、随机数与校验字段的干扰。

## 攻击链与解题流程

### Step 1：定位存档并判断容器

**目的**：确认文件是结构化二进制、加密块还是明文，决定后面走解析还是解密。

**命令**：`file Slot1.sav && xxd -l 64 Slot1.sav && strings -n 5 Slot1.sav | head -30`，同时找同级的 `*.bak`、`backup/` 与云同步缓存目录。

**失败分支**：`file` 只报 `data` 且 `strings` 全空，先看长度是否为 16 的倍数、熵是否接近 8；不是加密就上 `binwalk` 看有没有内嵌的 zip/zlib 容器。

### Step 2：搭最小解析器

**目的**：把字节流走通一遍，用"字段名可打印"证明边界理解正确，而不是靠肉眼数偏移。

**命令**：先用 Python `struct` 写游标式解析（读标签 → 按 Size 跳过 → 读下一个），打印每个字段的偏移/名字/长度；走通后再转 Kaitai 或 010 模板固化。

**失败分支**：中途出现不可打印字段名，多半是字符串长度语义错（把 UTF-16 的 `-N` 当字节数）或漏读了 StructProperty 的 16 字节 GUID；退回上一个已知字段重算。

### Step 3：定位目标字段

**目的**：拿到金币/等级/解锁标志的确切偏移，并确认它不在压缩或加密段里。

**命令**：`python -c "import struct;print(struct.pack('<I',1000).hex())"` 得到候选字节序后做 hex 搜索；或在游戏内改一次值，对两份存档逐字节 diff。

**失败分支**：命中太多就缩小数值范围再存一次取交集；一个都不命中说明值被异或/加密，先定位解密函数，或改走动态内存侧对照。

### Step 4：处理校验

**目的**：确定校验覆盖范围与算法，把修改后的数据算出一致的校验值。

**命令**：先只改 1 字节看是否报错以确定范围，再用 `zlib.crc32`、`hashlib` 里的 `md5`/`sha1` 与文件中的 4/16/20 字节逐一比对，对上后写回并复算一次自检。

**失败分支**：常见算法全对不上，考虑自定义多项式、加盐或被改过的 CRC 表；也可以直接 patch 比较分支，让校验函数恒返回成功。

### Step 5：读档验证与稳定性

**目的**：证明修改在真实读档路径上生效，且不引入后续崩溃或回滚。

**命令**：备份原档 → 写入修改 → 进游戏读档 → 观察数值/解锁项 → 在游戏内再存一次档 → 退出重进确认没有被覆盖回去。

**失败分支**：一进游戏就被回滚，检查云存档与第二份缓存；能读但一操作就崩，说明触发了范围检查，把值改成游戏内合法上界而不是任意大数。

## 常见变体与绕过

- **校验字段伪装成版本号**：头部 `u32 version` 每次保存都变且与内容相关，试着按 CRC32 或累加和解释它，常常一比就对。
- **分区 CRC 加整体 CRC 双层**：每块一个 CRC、文件尾再来一个总 CRC，改块后要按"先块后总"的顺序重算，顺序反了总校验永远不对。
- **自定义多项式**：表项不符合标准 `0xEDB88320` 序列即为改表，用已知明文-CRC 对反推多项式，或在 16 位空间暴力搜索。
- **AES 加密存档**：长度 16 的倍数、块间无重复模式，key 硬编码在可执行或由账号派生，优先断在解密 API 上取明文。
- **流式异或**：长度不变、重复明文段对应重复密文段，可直接恢复 keystream；key 可能是单字节、也可能是长密钥循环。
- **账号绑定**：HMAC 输入含 steamid/机器码，换环境即失效；在原环境改档，或从二进制里取出派生逻辑复现。
- **长度与内容不同步**：改字符串忘改长度前缀、改块忘改块头长度，解析器在下一字段错位，表现为"改完就 corrupt"。
- **压缩层包在校验内**：zlib/gzip 先压缩再算 CRC，改完必须用相同参数（级别、窗口）重压缩，否则字节级不一致。

## 工具与脚本模板

段一：命令行 triage，先确定"是什么"再决定"怎么拆"。

    file Slot1.sav
    xxd -l 64 Slot1.sav
    strings -n 5 Slot1.sav | head -30
    binwalk Slot1.sav
    cmp -l old.sav new.sav | head -40
    python -c "import zlib;d=open('Slot1.sav','rb').read();print(hex(zlib.crc32(d[:-4])))"

段二：010 Editor 模板片段，用结构体描述头部，FString 单独写函数按长度正负分支（正数按 ANSI 读，负数按 UTF-16 读）。

    typedef struct {
        char   magic[4];        // "GVAS"
        int32  saveVersion;
        int32  pkgVersionUE4;
        uint16 engMajor;
        uint16 engMinor;
        uint16 engPatch;
        uint32 changelist;
    } GVASHeader;

段三：Kaitai Struct 描述头部，生成解析器后再补属性列表；`.ksy` 的价值是把"猜测的偏移"变成可回归的规范。

    meta:
      id: gvas_header
      endian: le
    seq:
      - id: magic
        contents: "GVAS"
      - id: save_version
        type: s4
      - id: package_version
        type: u4
      - id: engine_major
        type: u2

段四：Python 游标骨架，`fstring` 处理正负长度，主循环按 Size 跳过 payload 并打印字段，走通到 `None` 即证明边界正确。

    import struct
    data = open("Slot1.sav", "rb").read()
    def fstring(b, off):
        n = struct.unpack_from("<i", b, off)[0]; off += 4
        if n > 0:
            return b[off:off + n - 1].decode("latin-1"), off + n
        if n < 0:
            return b[off:off - 2 * n].decode("utf-16-le").rstrip("\x00"), off - 2 * n
        return "", off

    off = 4
    for _ in range(8):
        name, off = fstring(data, off)
        typ, off = fstring(data, off)
        size, idx = struct.unpack_from("<ii", data, off); off += 8
        print(f"{off:#08x} {name:20s} {typ:18s} size={size}")
        off += size

参数说明：`latin-1` 解码保证任意字节都能过而不抛异常，便于定位；`size` 为 0 时不要跳，否则会把 BoolProperty 的值当标签读。Cheat Engine 在这里的用途是对照：内存里看到的值与存档解析出的值应一致，不一致说明改错了槽位或读到了缓存。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 改完读档仍显示旧值 | 云同步或第二份缓存覆盖了文件 | 关云同步、删 `*.bak`，按修改时间确认游戏实际读哪个文件 |
| 报 corrupt 但校验字段没动 | 校验覆盖整文件，改值后未复算 | 先只改 1 字节试探覆盖范围，再按范围重算 |
| 字符串改短后解析全乱 | FString 长度含结尾 NUL，未同步 | 长度按"字节数 + 1"或"字符数 + 1"（UTF-16）计算 |
| 复算 CRC 仍对不上 | 多项式/初值/反射/字节序与原实现不同 | 用原文件反推：已知明文与已知 CRC 反解参数 |
| 长度是 16 的倍数却解不出明文 | 不是 AES 而是自定义异或流 | 看重复明文段是否产生重复密文段，据此恢复 keystream |
| 改对了但游戏不认 | 写回路径二次校验，或账号绑定 | 断在写盘点，或直接 patch 校验函数返回值 |

## 进阶方向

- 对未知格式做差分推断：同一游戏多次存档、不同进度存档两两 diff，从变化区间反推字段边界与类型宽度。
- 把 010 模板与 Kaitai 规范做成回归测试：换版本后重跑，字段错位立刻暴露，而不是等到读档失败。
- 版本迁移研究：同一游戏跨版本存档，比较头部与属性列表差异，能看出引擎新增字段的兼容策略。
- 客户端存档只是缓存的情形：真值在服务端，改本地只会被服务端覆盖，此时该转协议分析而不是死磕文件。
- 校验算法用符号执行还原：自定义校验逻辑小（几十条指令）时，angr 直接求解满足校验的输入比手写复算更快。

## 参考来源

- SweetScape 010 Editor 官方站与模板库（二进制模板语法与示例） https://www.sweetscape.com/010editor/ 访问于 2026-12-10
- Kaitai Struct 官方文档（`.ksy` 语法与多语言代码生成） https://kaitai.io/ 访问于 2026-12-10
- Python 官方文档 `struct` 模块（格式字符、字节序与对齐） https://docs.python.org/3/library/struct.html 访问于 2026-12-10
- binwalk 项目主页（固件与容器格式的签名扫描） https://github.com/ReFirmLabs/binwalk 访问于 2026-12-10
- Unity Scripting API：PlayerPrefs（各平台落盘位置与类型映射） https://docs.unity3d.com/ScriptReference/PlayerPrefs.html 访问于 2026-12-10
- Epic Games 官方文档站的 SaveGame 序列化章节（`GVAS` 与属性标签，路径随引擎版本变动，链接需按版本核对）
