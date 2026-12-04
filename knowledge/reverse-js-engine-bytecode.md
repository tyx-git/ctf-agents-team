---
title: JS 引擎字节码逆向（V8 / Hermes / QuickJS / JSC）
categories: ["reverse"]
topics:
  - V8 Ignition 字节码数组与 handler 表解析
  - Hermes HBC 文件格式与 hbctool 反汇编
  - QuickJS bytecode 与 atom 表
  - JavaScriptCore LLInt 字节码
  - Frida 拦截 eval 提取字节码
  - 从 snapshot 与 .hbc 恢复字符串与逻辑
signals:
  - v8
  - bytecode
  - ignition
  - hermes
  - hbc
  - quickjs
  - javascriptcore
  - snapshot
load_when: 遇到被打包成字节码或快照的 JS 程序（V8 snapshot、Hermes .hbc、QuickJS qjsc、JSC 字节码）需要还原逻辑时。
---

# JS 引擎字节码逆向（V8 / Hermes / QuickJS / JSC）

> **适用版本**: V8 9.x–13.x（Ignition/Sparkplug/Maglev/TurboFan）、Hermes 0.12+、QuickJS 2021-03-27 及 quickjs-ng、JavaScriptCore（Safari 15+）
> **最后更新**: 2026-12-04
> **覆盖**: 各引擎字节码容器格式、字段偏移、反汇编手段、字节码→伪 JS 的还原路径
> **参考**: 各引擎源码与官方文档（见文末）

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

### 第一信号

- 出现 `V8 version` / `node` 字样且后接大段二进制或 Base64 → V8 snapshot / code cache。
- 魔数 `0xC61FBB6B`（文件首字节 `6B BB 1F C6`）→ Hermes HBC。
- 出现 `QuickJS` 字符串、`qjsc` 生成的 C 数组，或以 `0x02` 开头的小体积紧凑串 → QuickJS bytecode。
- `__TEXT,__jsc` 段、`.jsc` 文件、32 位对齐的 opcode 数组 → JavaScriptCore。
- 只有 `%GetOptimizationStatus` 之类内建调用 → 还在源码层，先做反混淆。

### 5 分钟检查清单

```bash
file target.bin && xxd -l 64 target.bin      # 魔数粗看
binwalk target.bin 2>/dev/null | head        # 是否有压缩/加密外壳
python3 - <<'EOF'
d = open('target.bin','rb').read()
for m in (b'\x6b\xbb\x1f\xc6', b'\xc6\x1f\xbb\x6b', b'V8 version', b'QuickJS', b'JavaScriptCore'):
    i = d.find(m)
    if i >= 0: print(m, hex(i))
EOF
```

### 现象→推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| 文件头 `6b bb 1f c6` | Hermes HBC | `hbctool disasm` |
| 小整数流 + 紧随字符串区 | QuickJS | 解析 atom 表 |
| 段名 `__TEXT,__jsc` | JSC bytecode | 定位 LLInt opcode |
| base64 解码后熵 ≈ 7.9 | 加密字节码 | 找 loader 里的解密函数 |
| 依赖 `vm.Script` / `new Function` | V8 code cache | `--print-bytecode` 对齐 |

---

## 核心知识点

### V8 Ignition：BytecodeArray 与 handler 表

Ignition 字节码存在 `BytecodeArray` 里，关键字段（V8 13.x，开启指针压缩后偏移会变，务必以 `--print-bytecode` 为准）：

```
BytecodeArray
  +0x00  map
  +0x04  length             // 字节码总长度
  +0x08  wrapper            // 关联的 JSFunction
  +0x0C  source_positions   // SourcePositionTable
  +0x10  handler_table      // 异常表：uint32 偏移数组 + kNoHandler 哨兵
  +0x14  constant_pool      // FixedArray，指向堆常量
  +0x18  parameter_size
  +0x20  bytecode[]         // 真实指令流
```

- 指令流常以 `LdaUndefined`(0x0b) / `Star0` 开头，可直接当特征。
- **handler table**：每项两个 `uint32`（`start_offset_delta`、`handler_offset_delta`），以 `0xFFFFFFFF` 结尾；try/catch/finally 全靠它还原。
- **常量池**：`FixedArray`，元素为 `String` / `HeapNumber` / `Oddball`（undefined/true/false/null）；`SeqOneByteString`、`SeqTwoByteString` 可按 length+chars 直接 dump。
- 可靠入口只有运行时：`node --print-bytecode --print-bytecode-filter='*' app.js`，或 `d8 --print-bytecode`。
- **TurboFan 优化后的机器码不还原**：优化后语义结构已丢失，正确做法是保持 `--no-opt` / `--jitless` / `--always-sparkplug`，只看 InterpretedFrame 与字节码。Sparkplug/Maglev 同理，只在跟踪数据流时看寄存器搬运。

### Hermes HBC：文件格式

魔数 `0xC61FBB6B`（LE 读即 `6B BB 1F C6`）。Header：

```
0x00 magic=0xC61FBB6B   0x04 version(96=0.12.x)   0x08 sourceHash
0x0C fileLength         0x10 globalCodeIndex     0x14 functionCount
0x18 stringKindCount    0x1C identifierCount     0x20 stringCount
0x24 overflowStringCount 0x28 stringStorageSize   0x2C bigIntCount/Size
0x34 regExpCount/Size   0x3C arrayBufferSize     0x40 objKeyBufferSize
0x44 objValueBufferSize 0x48 segmentID           0x4C cjsModuleCount
```

- 之后是 **function table**：每项 `FunctionHeader`（`offset`、`paramCount`、`frameSize`、`environmentSize`、`bytecodeSize`、`infoOffset`、`functionName`、`infoCount`）。
- **字符串链**：`StringKind` 表 → `IdentifierTable`（hash→偏移）→ `StringTable`（偏移数组）→ `stringStorage`（Pascal 串，首字节为长度，>255 走 `overflow` 分支）。
- `serializedLiteral`、`objKeyBuffer`、`objValueBuffer` 存对象字面量，是恢复配置/密钥表的关键。
- `segmentID` + `cjsModuleCount` 表示按需加载分包，多段时必须全部合并。

```bash
pip install hbctool
hbctool disasm index.android.bundle index.hasm
hbctool asm index.hasm index.patched.bundle
```

`.hasm` 里函数名、字符串、跳转标签齐全，改完能 `asm` 回去并在设备上验证。

### QuickJS bytecode：atom 表与 opcode

- `qjsc` 产物以字节码版本号（如 `0x02`）开头，随后 `atom_count` + atom 表（`uint32` 偏移指向字符串区）。
- opcode 定义在 `quickjs-opcode.h`，分 short opcode 与 `OP_TEMP` 模板指令（`get_field`、`call`、`add`）；`OP_FMT_*`（`none/u8/u32/i32/atom/label`）决定操作数编码。
- 函数体 `JSFunctionBytecode`：`byte_code_buf`、`cpool[]`（atom/数字/字符串/闭包）、`arg_count`、`var_count`、`stack_size`、行号表。
- 反汇编：同版本 `qjs -d bytecode.bin`，版本不同必然错位。

### JavaScriptCore：LLInt

- LLInt 指令集由 `LowLevelInterpreter.asm` 生成（`LLIntOpcode` 宏）。
- 特征：opcode 为 `uint16`/`uint32`，函数头是 `UnlinkedCodeBlock`（`instructions`、`constantPool`、`identifiers`、`metadata`）。
- dump：`JSC_dumpBytecode=1 ./jsc app.js`，或 Safari 调试端口 `__jsc`。
- 与 V8 不同，JSC 字节码寄存器显式（`dst`、`src1`、`src2`），数据流分析更容易。

### Frida 拦截 eval / compileFunction

```javascript
var m = Module.findExportByName(null, 'v8::ScriptCompiler::CompileUnboundScript');
if (m) Interceptor.attach(m, {
  onEnter(a) { this.src = a[0]; },
  onLeave(ret) { console.log('BytecodeArray @', ret); }
});
// Android RN：hook hermes::vm::Runtime::evaluateJavaScript 拿 Buffer+长度
```

### 从 snapshot / .hbc 恢复字符串与逻辑

1. **先提字符串**：HBC 按 `StringTable` 偏移遍历 Pascal 串；V8 snapshot 靠 `SeqOneByteString` 的 length+parent 指针扫描。
2. **再提常量**：`objKeyBuffer`/`objValueBuffer` 里常有 API 地址、固定盐值、flag 前缀。
3. **建调用图**：从 `globalCodeIndex` 出发，跟随 `call` 的 function id，把校验/加密函数聚簇。
4. **最后反推**：把字节码当 VM 指令模拟执行，或用 patch 后的引擎打印栈，配合 JS 语义（`add`/`get_field`/`call1`）还原伪代码。

---

## 攻击链与解题流程

### Step 1 定位载体：源码、快照还是字节码

**前提**：拿到 APK / ELF / `.jsc` / `.bundle`。

```bash
binwalk -e target.apk 2>/dev/null
find . \( -name '*.bundle' -o -name '*.hbc' -o -name '*.jsc' -o -name '*.bin' \)
xxd -l 16 assets/index.android.bundle
```

**失败分支**：首 16 字节高熵且不匹配任何魔数 → 先找解密（常见 xxtea / AES-CBC，key 硬编码在 `libhermes.so` 字符串里）。

### Step 2 选对应引擎的反汇编器

```bash
hbctool disasm assets/index.android.bundle out.hasm          # Hermes
qjs -d out.bin | head -100                                   # QuickJS
node --print-bytecode --print-bytecode-filter='decrypt*' app.js
JSC_dumpBytecode=1 ./jsc app.js 2>&1 | head -200             # JSC
```

**前提**：工具版本与文件里的 `version` 字段一致。

**失败分支**：版本不匹配时改 `hbctool` 的 `HBC_VERSION` 常量，或用 `lief` 手写 header 解析。

### Step 3 全量导出字符串与常量

```python
import struct, re
d = open('index.android.bundle','rb').read()
assert d[:4] == b'\x6b\xbb\x1f\xc6'
ver, src_hash, flen, gidx, fcnt = struct.unpack_from('<IIIII', d, 4)
print('version', ver, 'funcs', fcnt, 'filelen', flen)
for m in re.finditer(rb'[ -~]{6,}', d):        # 粗筛可打印串
    print(hex(m.start()), m.group().decode())
```

**前提**：已知 header 布局。

**失败分支**：字符串走 16 位长度（`overflowStringCount>0`）导致粗筛缺失 → 用 `.hasm` 的 `string` 段交叉验证；全空则说明是加密壳，回 Step 1。

### Step 4 建调用图，锁定校验函数

```bash
grep -n 'Call\|CreateClosure\|Global' out.hasm | head -60
grep -n 'flag\|wrong\|invalid' out.hasm
```

**前提**：`.hasm` 已生成。

**失败分支**：函数名被 mangle 成 `_anonymous` → 靠字符串引用反查（搜 flag 前缀/错误提示，找引用它的函数）。

### Step 5 模拟执行或 patch 验证

```bash
hbctool asm out.hasm patched.bundle
adb push patched.bundle /data/local/tmp/
```

```python
# 需要跑逻辑时用 Unicorn 只实现 add / loadconst / call 三类指令即可覆盖多数校验函数
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
```

**前提**：有可运行宿主（模拟器/真机）。

**失败分支**：签名校验挡住 patch 后的 bundle → 同时 patch 校验函数，或用 Frida 直接改字符串比较结果。

---

## 常见变体与绕过

| 变体 | 表现 | 应对 |
|---|---|---|
| HBC 加密（xxtea，魔数被抹） | 文件头非 `c61fbb6b` | hook `libhermes.so` 解密函数 dump 明文 |
| 多 segment 分包 | `segmentID` 递增，单段无主逻辑 | 合并全部 segment 再 disasm |
| bytecode 校验和 | `sourceHash` 不符装载失败 | patch header 的 hash 字段 |
| V8 snapshot 剥源码 | `--print-bytecode` 无输出 | 从内存 dump `BytecodeArray` 再符号化 |
| QuickJS opcode 重映射 | 自定义 VM 外壳 | 找编译期宏重建 opcode 表 |
| 标识符混淆 | 名称不可读、结构完整 | 按字符串引用聚类后批量重命名 |

- 反调试（`debugger` 死循环、`Date.now()` 差值、`Function.prototype.toString` 校验）在字节码层不触发，直接在 `.hasm` 里 nop 掉。
- 完整性校验常见于 RN 热更包（CRC32 比对），改 `cmp` 立即数或改期望 CRC。

---

## 工具与脚本模板

### 模板 1：HBC 头解析 + 函数表 + 字符串粗提

```python
#!/usr/bin/env python3
import struct, re, sys

d = open(sys.argv[1], 'rb').read()
assert d[:4] == b'\x6b\xbb\x1f\xc6', 'not hermes bytecode'
ver, src_hash, flen, gidx, fcnt = struct.unpack_from('<IIIII', d, 4)
print(f'version={ver} file_len={flen} global_code_idx={gidx} functions={fcnt}')

off = 0x40
for i in range(min(fcnt, 8)):                      # 旧格式 FunctionHeader 为 32 字节
    foff, pcount, fsize, envsize, bcsize = struct.unpack_from('<IIIII', d, off)
    print(f'  fn[{i}] offset={foff:#x} params={pcount} frame={fsize} bytes={bcsize}')
    off += 32

strs = [(m.start(), m.group().decode()) for m in re.finditer(rb'[ -~]{5,}', d)]
print(f'-- {len(strs)} printable runs --')
for addr, s in strs[:80]:
    print(f'{addr:#08x}  {s}')
```

### 模板 2：V8 字节码提取与常量统计

```bash
node --print-bytecode --print-bytecode-filter='*' --no-opt app.js > bc.txt 2>&1
grep -oP '\[String: [^\]]+\]' bc.txt | sort -u              # 字符串常量
grep -oP 'LdaConstant \[[0-9]+\]' bc.txt | sort | uniq -c | sort -rn | head
```

---

## 易错点与验证

| 现象 | 原因 | 验证方法 |
|---|---|---|
| `hbctool` 报 version mismatch | 工具硬编码版本与文件不符 | `xxd -s 4 -l 4` 看版本号后改常量 |
| 字符串导出为空 | 走了 16 位长度分支 | 用 `.hasm` 的 `string` 段交叉验证 |
| `--print-bytecode` 无输出 | 走了 snapshot / jitless | 加 `--no-snapshot` 重跑 |
| 函数顺序与源码不一致 | 按解析顺序而非执行顺序生成 | 用 `globalCodeIndex` 或函数名定位 |
| patch 后闪退 | 字节码长度变化使跳转偏移失效 | 只做等长替换（`LdaConst`→`LdaConst`） |
| QuickJS 反汇编乱码 | opcode 表与版本错位 | 用同版本 `qjs` 重新生成 |

---

## 进阶方向

- Hermes `SerializedLiteral` 解码（对象/数组字面量紧凑编码）。
- 用 `SourcePositionTable` 还原行号，从单行压缩代码反推原始结构。
- `d8 --trace-ignition` 生成执行轨迹做污点分析。
- QuickJS `OP_TEMP` 模板指令展开（`call` 的 argc 变体）。
- JSC `UnlinkedCodeBlock` 与 `LinkedCodeBlock` 差异，理解 baseline JIT 形态。
- 把 HBC 反汇编接到 LLM 做半自动语义摘要。

---

## 参考来源

- [V8 Ignition 设计文档](https://v8.dev/docs/ignition)（访问于 2026-12-04）
- [V8 字节码列表](https://v8.dev/docs/bytecode)（访问于 2026-12-04）
- [Hermes 官方仓库](https://github.com/facebook/hermes)（访问于 2026-12-04）
- [hbctool：Hermes 字节码反汇编/汇编](https://github.com/PetterS/hbctool)（访问于 2026-12-04）
- [QuickJS 官方主页（Bellard）](https://bellard.org/quickjs/)（访问于 2026-12-04）
- [WebKit / JavaScriptCore 文档](https://docs.webkit.org/)（访问于 2026-12-04）
- [JavaScript engine（维基百科）](https://en.wikipedia.org/wiki/JavaScript_engine)（访问于 2026-12-04）
