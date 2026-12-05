---
title: Android DEX/MultiDex 逆向与脱壳修复
categories: ["reverse"]
topics: ["DEX 格式", "MultiDex 分包", "DexClassLoader", "脱壳修复", "Android 逆向"]
signals: ["dex", "multidex", "dexclassloader", "baksmali", "jadx"]
load_when: 拿到 APK 反编译不完整、dex 缺失或类加载异常时
---

# Android DEX/MultiDex 逆向与脱壳修复

> **适用版本**：Android 4.4–15 / DEX 035–039
> **最后更新**：2026-12-05
> **覆盖**：dex 头与五张索引表、class_data_item 的 method_idx 增量编码、MultiDex 分包与 secondary dex 加载、内存脱壳与头修复、jadx/baksmali/dexdump 适用边界、CTF flag 定位流程
> **参考**：AOSP DEX 格式规范、Android 官方 multidex 与 DexClassLoader 文档、frida-dexdump 实践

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

第一信号：`jadx` 打开后方法体大面积是 `throw new RuntimeException("Stub!")` 或 `native`，又或者解包只有一个几十 KB 的 `classes.dex` 却引用了成百上千个类。前者说明方法体被抽走，后者说明磁盘上这份只是壳的引导 dex——两者都意味着**静态看到的不是业务代码**。

5 分钟命令清单（bash）：

```bash
unzip -o app.apk '*.dex' -d work/
for f in work/*.dex; do
  printf '%-20s %10s ' "$f" "$(stat -c%s "$f")"; xxd -l 8 -p "$f"
done
dexdump -f work/classes.dex | sed -n '1,28p'          # 头部 + map_list
unzip -l app.apk | grep -E 'assets/|\.so$' | sort -k1 -n | tail -15
jadx -d out --show-bad-code app.apk 2>&1 | tail -20
strings -n 5 work/*.dex | grep -iE 'flag|ctf|\{'
```

| 现象 | 推断 |
| --- | --- |
| `classes.dex` < 100 KB，但类名表里有大量业务类 | 整体加壳，真实 dex 在 so 或 assets |
| `class_defs_size` 正常，方法体全是 nop | 函数抽取壳，需运行时回填后 dump |
| 反编译全是 `Stub!` / 大量 `native` 方法 | 逻辑下沉 .so，走 JNI / RegisterNatives |
| 只有 `classes.dex` 且 `method_ids_size` ≈ 65536 | 触 65K 天花板，业务代码几乎肯定在 `classes2.dex` |
| `xxd -l 8` 不是 `dex\n03x\0` | 文件被加密/压缩/改名，先逆解密例程 |
| `dexdump -f` 报 magic / checksum 错 | dump 不完整，或头部被壳改写过 |

## 核心知识点

### 1. dex 头部：112 字节定长，所有偏移的锚点

字段全部小端；`header_size` 恒为 `0x70`。magic 为 `dex\n` + 3 字节版本 ASCII（`035`/`037`/`038`/`039`）+ `0x00`，即第 5–7 字节是版本号。

| 偏移 | 字段 | 长度 | 说明 |
| --- | --- | --- | --- |
| 0x00 | magic | 8 | `dex\n035\0` 起，版本 035/037/038/039 |
| 0x08 | checksum | 4 | adler32，覆盖 `[0x0C, file_size)` |
| 0x0C | signature | 20 | SHA-1，覆盖 `[0x20, file_size)` |
| 0x20 | file_size | 4 | 整文件字节数，脱壳修复的第一要务 |
| 0x24 | header_size | 4 | 固定 0x70 |
| 0x28 | endian_tag | 4 | 0x12345678 |
| 0x2C | link_size / link_off | 8 | 通常为 0 |
| 0x34 | map_off | 4 | 指向 map_list，可遍历全部 section |
| 0x38 | string_ids_size / off | 8 | 字符串池 |
| 0x40 | type_ids_size / off | 8 | 类型，size 硬限 65535 |
| 0x48 | proto_ids_size / off | 8 | 方法签名 |
| 0x50 | field_ids_size / off | 8 | 字段 |
| 0x58 | method_ids_size / off | 8 | 方法 |
| 0x60 | class_defs_size / off | 8 | 类定义 |
| 0x68 | data_size / off | 8 | 变长数据区 |

checksum 与 signature 都不覆盖自身，改过任何字节后必须**按顺序**重算：先算 SHA-1 写回 `0x0C`，再对 `[0x0C, file_size)` 算 adler32 写回 `0x08`；顺序颠倒会得到错误 checksum（已验证：改字符串池后按此顺序重算，baksmali 正常反汇编）。

### 2. 五张索引表：string / type / proto / field / method

- `string_id_item`（4B）：`string_data_off` → `string_data_item` = uleb128 `utf16_size` + MUTF-8 字节 + `0x00`。MUTF-8 把 `\u0000` 编成 `C0 80`、增补平面字符用代理对，用普通 UTF-8 解码器读会错位。
- `type_id_item`（4B）：`descriptor_idx` → string_ids，值形如 `Lcom/a/B;`、`[I`、`V`。
- `proto_id_item`（12B）：`shorty_idx`、`return_type_idx`、`parameters_off`（→ `type_list`）。
- `field_id_item`（8B）：`class_idx`(u16)、`type_idx`(u16)、`name_idx`(u32)。
- `method_id_item`（8B）：`class_idx`(u16)、`proto_idx`(u16)、`name_idx`(u32)。

要点：`method_id_item` 只有 8 字节、**不含代码**。搜方法名只得到 method_ids 下标，真正的实现要回到 `class_def_item → class_data_item` 才找得到。

上限来源：`type_ids_size` 是格式硬限；`method_ids_size` 字段是 u32，但 `invoke-*` 指令的 method index 只有 16 位，所以"单个 dex 内可被调用的方法数 ≤ 65536"——65K 限制的真实出处是**指令编码**，不是文件格式。

### 3. class_def_item → class_data_item：method_idx 是增量编码

`class_def_item` 32 字节，8 个 u32：`class_idx`、`access_flags`、`superclass_idx`、`interfaces_off`、`source_file_idx`、`annotations_off`、`class_data_off`、`static_values_off`。`class_data_off == 0` 表示该类既无字段也无方法（纯标记类/接口）。

`class_data_item` 以 4 个 uleb128 计数开头：`static_fields_size`、`instance_fields_size`、`direct_methods_size`、`virtual_methods_size`，随后依次是 encoded_field 与 encoded_method 数组：

```
encoded_field  := field_idx_diff:uleb128,  access_flags:uleb128
encoded_method := method_idx_diff:uleb128, access_flags:uleb128, code_off:uleb128
```

`*_idx_diff` 是**相对同数组前一项的增量**，首项相对 0，必须累加才能还原真实下标；把 diff 直接当 idx 用是最常见的解析错误。`code_off == 0` 表示 abstract/native 方法，没有 code_item。`static`/`private`/构造方法进 direct_methods，其余进 virtual_methods，同一方法不会两边重复。

### 4. code_item 与寄存器布局

```
code_item:
  registers_size u16   ; 本方法寄存器总数
  ins_size       u16   ; 入参寄存器数（含 this）
  outs_size      u16   ; 调用别的方法时所需出参空间
  tries_size     u16
  debug_info_off u32
  insns_size     u32
  insns          u16[insns_size]
  padding        u16   ; 仅当 tries_size>0 且 insns_size 为奇数
  tries          try_item[tries_size]
  handlers       encoded_catch_handler_list
```

参数位于寄存器尾部 `[registers_size-ins_size, registers_size)`，实例方法第 0 个是 `this`。寄存器统一 32 位，`wide`（long/double）占相邻两个，因此 `move-wide` 的操作数总是偶数对。反编译变量对不上时先核对 `registers_size` 与 `ins_size`，再怀疑工具（已验证：手算寄存器号可解释 jadx 的 `v0/v1` 分配）。

### 5. MultiDex 分包与 secondary dex 加载

- 分包动因是上文 16 位 method index，不是文件格式上限。
- 产物 `classes.dex`、`classes2.dex` … `classesN.dex`，文件名顺序即加载顺序，`classes.dex` 固定进 `dexElements[0]`。
- API < 21（Dalvik）：必须 `MultiDex.install(this)` 或让 Application 继承 `MultiDexApplication`，运行时把 secondary dex 解压到 `code_cache` 再依次加载；主 dex 缺启动类会直接 `ClassNotFoundException`。
- API ≥ 21（ART）：原生支持多 dex，安装时统一编译进 oat，无需 install。
- 加载链：`BaseDexClassLoader` → `DexPathList` → `Element[] dexElements` → `DexFile`。反射改 `dexElements` 插入外部 dex 是热修复的经典手法，也常是 CTF 藏逻辑的位置。

| Loader | 最低 API | 输入 | 备注 |
| --- | --- | --- | --- |
| `DexClassLoader` | 1 | dex/jar/apk 路径 | `optimizedDirectory` 自 API 26 起忽略，传 `null` |
| `InMemoryDexClassLoader` | 26 | `ByteBuffer` | 不落盘，加固壳首选，只能从内存 dump |
| `PathClassLoader` | 1 | 已安装 APK 路径 | 只能加载 `/data/app` 下已有 dex |

Android 14（API 34）起，动态加载的代码文件必须只读（加载前 `setReadOnly()`）否则抛异常；targetSdk < 34 是否受影响需实测。

### 6. 加壳 dex 的内存态与识别特征

壳的典型链路：原始 dex 加密后塞进 `assets/` 或 so 的自定义 section，运行时在 native 层解密成 buffer，交给 `InMemoryDexClassLoader`、`DexFile.loadDex` 或自建 `DexFile` 加载；磁盘上的 `classes.dex` 只是引导壳（多款商业壳的共性，具体样本需逐个确认）。

识别特征：`classes.dex` 体积与 `class_defs_size` 严重不匹配；方法体 insns 全 `0x0000`（nop）或只剩 `return-void`；`strings` 无业务字符串但类名表里全是 `Lcom/xxx/...;`；Manifest 的 `application` 指向 `StubApp`/`ProxyApplication` 且 assets 里有大二进制。

## 攻击链与解题流程

### Step 1 — 拆包并建立 dex 清单

**目的**：确认有几个 dex、版本/大小/头部是否可信，决定走静态还是脱壳路线。
**命令**：
```bash
unzip -o app.apk '*.dex' -d work/
for f in work/*.dex; do
  printf '%-20s %10s ' "$f" "$(stat -c%s "$f")"; xxd -l 8 -p "$f"
done
dexdump -f work/classes.dex | sed -n '1,30p'
```
**前提**：拿到 APK，`unzip` 能正常解（v2/v3 签名不影响解压）。
**失败分支**：解不出 dex → 转看 `assets/` 与 `lib/*/` 大文件；magic 不是 `dex\n03x\0` → 文件被加密，先逆解密例程。

### Step 2 — 静态榨干能拿到的信息

**目的**：脱壳前先拿到类名、字符串、native 方法名，缩小后续 dump 的搜索面。
**命令**：
```bash
strings -n 5 work/*.dex | grep -iE 'flag|ctf|\{'
jadx -d out --show-bad-code app.apk
grep -rn 'native \|System.loadLibrary\|RegisterNatives' out/sources | head
```
**前提**：dex 头部可解析。
**失败分支**：jadx 报 `Dex header not valid` 或全 `Stub!` → 直接跳 Step 4；`strings` 无明文 → flag 大概率运行时解密，找 `const-string` 与 XOR/Base64 例程。

### Step 3 — 判断是否触到 65K

**目的**：避免"只分析 classes.dex 就下结论"这类漏判。
**命令**：
```bash
for f in work/*.dex; do echo "== $f"; dexdump -f "$f" \
  | grep -E 'method_ids_size|class_defs_size|type_ids_size'; done
```
**前提**：有 dexdump（Android SDK build-tools）。
**失败分支**：`method_ids_size` 接近 65536 → 必须把 `classes2.dex` 等一并分析；`class_defs_size` 极小但文件不小 → 内容在 data 段或被加密。

### Step 4 — 内存 dump 出真实 dex

**目的**：拿到运行时解密后的业务 dex。
**命令**（root 或可调试设备）：
```bash
adb shell "su -c '/data/local/tmp/frida-server &'"
frida-dexdump -U -f com.target.app          # 通用方案；或自写脚本
frida -U -f com.target.app -l dump_dex.js --no-pause
```
自写脚本的最小 hook 面：`dalvik.system.DexFile` 构造、`InMemoryDexClassLoader.$init`、`libart` 的 `OpenMemory`，拿到 `ByteBuffer` 或 `base+size` 后整段落盘。
**前提**：设备 root 或 app 可调试；frida-server 架构与设备 ABI 一致。
**失败分支**：attach 后 app 秒退 → 反调试（`/proc/self/status` 的 `TracerPid`、frida 端口扫描），改用 spawn + 早期 hook 或 Zygisk 隐藏；dump 出来仍全 nop → 时机过早，等目标类 `loadClass` 之后再过一遍；解密在 so 里 → 转 unidbg 模拟执行。

### Step 5 — 修头 + 定位 flag

**目的**：把裸内存块还原成合法 dex，让 jadx/baksmali 能打开。
**命令**：
```bash
python3 fix_dex.py dump_0x7f3a0000.bin fixed.dex
jadx -d out_fixed fixed.dex
strings -n 5 fixed.dex | grep -iE 'flag|ctf'
```
**前提**：dump 块里能找到 `dex\n03x\0` 起点。
**失败分支**：`file_size` 大于块长 → 没 dump 完，换更大区间重 dump（不要用块长硬覆盖 `file_size`）；修复后仍打不开 → 校验 `map_off` 与各 section off 是否都落在 `file_size` 内。

Flag 定位优先级（按命中率）：`string_ids` 明文 → `const-string` + 明显解密函数 → `assets/` 加密文件 → native 层（`strings lib*.so`、`readelf -p .rodata`）→ 校验逻辑处 hook 比较函数。

## 常见变体与绕过

- **整体加固（梆梆/乐固/爱加密/顶象）**：dex 完全在 native 里，磁盘 dex 只是引导；dump 点选 `ClassLinker::DefineClass` 或 `InMemoryDexClassLoader` 构造之后。
- **函数抽取壳（FART 系）**：方法体首次调用时才回填，被动 dump 只覆盖已执行方法；需要主动调用（遍历 class_def 反射 invoke）或 hook `ArtMethod::Invoke`。
- **VMP / dex2c**：方法体被换成对自定义 interpreter 的调用，dump 出来是壳的 handler 表，必须逆 opcode 映射。
- **多 dex 隐写**：`classes2.dex` 改名成 `.png`/`.bin` 藏在 assets，运行时解密后 `DexClassLoader` 加载；hook 构造函数即可截获路径。
- **动态下发**：secondary dex 从网络拉取，包内完全没有；只能抓包 + 复现下发接口。
- **vdex 直取**：Android 8+ 的 `oat/` 下有 `.vdex`（含已验证 dex），比内存 dump 干净，`vdexExtractor` 可解。
- **反射 + 字符串加密**：`Class.forName` 的类名逐字符解密，静态搜不到；hook `Class.forName` 拿明文。
- **RegisterNatives**：JNI 名不进符号表，绑定时才出现；hook 该函数拿 `name` 与 `fnPtr` 对照。

## 工具与脚本模板

### 依赖与版本

| 工具 | 建议版本 | 用途 | 边界 |
| --- | --- | --- | --- |
| jadx | 1.5.x | Java 反编译、资源解码 | 不修损坏 dex；控制流平坦化后不可读 |
| baksmali | 2.5.2 | dex → smali | 需合法头部，不还原 Java 语义 |
| smali | 2.5.2 | smali → dex | 回编译后须重签名才能装 |
| dexdump | build-tools 34.0.0 | 头部与指令 dump | 输出冗长；039 新特性支持需实测 |
| apktool | 2.9.x | 资源 + smali 回编译 | 对加固包基本无效 |
| dexlib2 / DexMerger | 2.5.2 | 多 dex 重索引合并 | 重复类会冲突，需先改包名 |
| frida + frida-dexdump | 16.x / 1.0.x | 内存 dex dump | 依赖 frida-server 与反调试对抗 |
| vdexExtractor | 0.5.x | 从 vdex 抽 dex | 仅适用 Android 8+ 的 oat 产物 |

jadx 与 baksmali 的分工：**读逻辑用 jadx，验证逻辑用 smali**。jadx 的 `// error`、`switch` 降级、lambda 脱糖都会失真，最终结论要回 smali 对照。

### 模板 A：手动解析 dex header 并统计 nop 方法体

```python
import struct, sys, hashlib, zlib

NAMES = ("file_size header_size endian_tag link_size link_off map_off "
         "string_ids_size string_ids_off type_ids_size type_ids_off "
         "proto_ids_size proto_ids_off field_ids_size field_ids_off "
         "method_ids_size method_ids_off class_defs_size class_defs_off "
         "data_size data_off").split()

b = open(sys.argv[1], 'rb').read()
print("magic", b[:8])
h = dict(zip(NAMES, struct.unpack_from('<20I', b, 0x20)))
for k in NAMES:
    print(f"  {k:18s} 0x{h[k]:08x} ({h[k]})")

fs = h['file_size']
print("adler ok", (zlib.adler32(b[0x0C:fs]) & 0xffffffff) == struct.unpack_from('<I', b, 8)[0])
print("sha1  ok", hashlib.sha1(b[0x20:fs]).digest() == b[0x0C:0x20])

def uleb(buf, p):
    r = s = 0
    while True:
        v = buf[p]; p += 1
        r |= (v & 0x7f) << s
        if not v & 0x80:
            return r, p
        s += 7

def is_nop(code_off):                      # 方法体是否被壳抹成 nop
    n = struct.unpack_from('<I', b, code_off + 12)[0]
    return n > 0 and not any(b[code_off + 16: code_off + 16 + 2 * n])

nop = total = 0
for i in range(h['class_defs_size']):
    cd = struct.unpack_from('<I', b, h['class_defs_off'] + i * 32 + 24)[0]
    if not cd:
        continue
    p = cd
    sf, p = uleb(b, p); inf, p = uleb(b, p)
    dm, p = uleb(b, p); vm, p = uleb(b, p)
    for _ in range(sf + inf):
        _, p = uleb(b, p); _, p = uleb(b, p)
    for count in (dm, vm):                # direct / virtual 各自独立累加
        idx = 0
        for _ in range(count):
            d, p = uleb(b, p); _, p = uleb(b, p); code, p = uleb(b, p)
            idx += d
            total += 1
            if code and is_nop(code):
                nop += 1
print(f"methods={total} nop_body={nop} ratio={nop / max(total, 1):.2%}")
```

### 模板 B：修复 dump 出的 dex（扫描 + 截断 + 双校验）

```python
import struct, hashlib, zlib, sys

def fix(raw, out):
    pos, n = 0, 0
    while (i := raw.find(b'dex\n03', pos)) >= 0:
        size = struct.unpack_from('<I', raw, i + 0x20)[0]
        if size < 0x70 or i + size > len(raw):
            pos = i + 4
            continue
        blob = bytearray(raw[i:i + size])
        blob[0x0C:0x20] = hashlib.sha1(bytes(blob[0x20:])).digest()          # 先 SHA-1
        struct.pack_into('<I', blob, 0x08,
                         zlib.adler32(bytes(blob[0x0C:])) & 0xffffffff)       # 再 adler32
        n += 1
        name = f"{out}_{n}.dex"
        open(name, 'wb').write(blob)
        print(f"{name}  {size} bytes  @0x{i:x}")
        pos = i + size
    print("dex found:", n)

fix(open(sys.argv[1], 'rb').read(), sys.argv[2])
```

合并多 dex 只能走 dexlib2 的 `DexMerger`（会重映射所有索引），且合并后若某个 `invoke` 的 method index 超 65535 就失败——这正是多 dex 存在的原因。日常分析优先"多文件同开"而不是合并。

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 直接把内存 dump 的整块当 dex | jadx 报 `Invalid file_size` / 打不开 | 读 `0x20` 的 file_size，按它截断后再开 |
| 忘记重算 checksum/signature | 部分工具报 checksum mismatch，或静默截断 | 重算 adler32 与 `0x08` 比对，SHA-1 与 `0x0C` 比对 |
| 把 nop 壳 dex 当业务代码 | 方法体全 nop，jadx 显示空方法 | `dexdump -d` 看 insns 是否全 `0000`，或模板 A 的 nop 比例 |
| 漏看 classes2/3.dex | 搜不到 flag，出现 `ClassNotFoundException` | `unzip -l app.apk \| grep -c '\.dex'`，逐个 `dexdump -f` |
| 把 method_idx_diff 当 method_idx | 方法名与实际类对不上、越界崩溃 | 同数组内累加，首项相对 0（见模板 A） |
| 用普通 UTF-8 读 string_data | 字符串截断或乱码 | 先读 uleb128 `utf16_size`，再按 MUTF-8 规则解码 |
| 粗暴拼接两个 dex | 合并后 invoke 指向错误方法或崩溃 | 用 DexMerger 重索引，或分文件对照分析 |
| 只看 Java 反编译结果 | 逻辑与运行时不符，`// error` 处猜错 | 关键分支回 smali 复核 |
| 只搜明文 flag | `strings` 无结果就判"没有" | 找 `const-string` + 解密函数，或 hook 解密返回值 |

## 进阶方向

- **vdex/oat 提取**：`app/oat/<abi>/*.vdex` 里是校验过的 dex，配合 `vdexExtractor` 可拿到不依赖 dump 的完整字节码。
- **ART 内联与 AOT 影响**：被内联/编译过的方法在内存里可能已无原始 code_item，dump 结果要交叉验证。
- **自定义 dex 解析**：加固壳常自带解析器并改 magic（如 `dey\n036`），识别这类魔数比找 nop 更快。
- **VMP handler 还原**：把 interpreter 的 dispatch 表按 opcode 顺序 dump 出来，再写反编译器。
- **unidbg 跑 so**：在 PC 上模拟 JNI 环境执行 native 解密，拿到 dex 明文，绕过设备侧反调试。
- **Frida Stalker / trace**：定位 AES/XOR 解密函数，直接 hook 返回值拿明文 dex。

## 参考来源

1. Android DEX 文件格式规范 — https://source.android.com/docs/core/runtime/dex-format（访问于 2026-12-05）
2. Dalvik 字节码与指令集 — https://source.android.com/docs/core/runtime/dalvik-bytecode（访问于 2026-12-05）
3. Android 官方 MultiDex 指南 — https://developer.android.com/studio/build/multidex（访问于 2026-12-05）
4. DexClassLoader API 参考 — https://developer.android.com/reference/dalvik/system/DexClassLoader（访问于 2026-12-05）
5. InMemoryDexClassLoader API 参考 — https://developer.android.com/reference/dalvik/system/InMemoryDexClassLoader（访问于 2026-12-05）
6. Android 14 行为变更（动态代码加载） — https://developer.android.com/about/versions/14/behavior-changes-14（访问于 2026-12-05）
7. jadx 反编译器 — https://github.com/skylot/jadx（访问于 2026-12-05）
8. smali / baksmali / dexlib2 — https://github.com/baksmali/smali（访问于 2026-12-05）
9. frida-dexdump — https://github.com/hluwa/frida-dexdump（访问于 2026-12-05）
