---
title: iOS 应用逆向：IPA / Mach-O / dyld shared cache
categories:
  - reverse
topics:
  - IPA 解包与 App 目录结构
  - Mach-O 加载命令与 chained fixups
  - dyld shared cache 提取
  - 代码签名与 entitlements
  - Swift / ObjC 元数据定位
  - 越狱检测与反调试绕过
  - Frida Gadget 注入
signals:
  - "Payload/ 目录与 .app bundle"
  - "0xfeedfacf / 0xcafebabe 魔数"
  - "LC_DYLD_CHAINED_FIXUPS"
  - "dyld_shared_cache_arm64e 文件"
  - "__AUTH / __auth_got 节"
  - "LC_CODE_SIGNATURE / LC_ENCRYPTION_INFO_64"
  - "Cydia / Substrate / frida 字符串"
load_when: 拿到 IPA、Mach-O 或 dyld shared cache 时，用于判断架构与是否加密、还原重定位、绕越狱检测或做动态注入
---

# iOS 应用逆向：IPA / Mach-O / dyld shared cache

> **适用版本**：iOS 14–18 / macOS 12+，Xcode 15–16 工具链（otool/ld/codesign），ipsw ≥ 3.1，Frida 16–17
> **最后更新**: 2026-12-03
> **覆盖**：IPA 结构、Mach-O 加载命令、chained fixups 二进制格式、dyld shared cache 提取与符号恢复、entitlements 与重签名、越狱检测绕过、Frida Gadget 注入、CTF 取 flag 路径
> **参考**：dyld 开源实现、llios chained fixups 笔记、ipsw 文档、Frida Gadget 文档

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

**第一信号**

- `file` 出 `Mach-O 64-bit arm64` / `arm64e`，或 `universal binary`（Fat，magic `0xcafebabe`）——不是 ELF/PE，工具链要换。
- 存在 `Payload/<Name>.app/` 目录 + `Info.plist` + `*.dylib` 在 `Frameworks/`——这是 IPA，不是普通 zip。
- `otool -l` 出现 `LC_DYLD_CHAINED_FIXUPS` 与 `LC_DYLD_EXPORTS_TRIE` 而**没有** `LC_DYLD_INFO_ONLY`——iOS 14+ 新式重定位。
- `LC_ENCRYPTION_INFO_64` 的 `cryptid = 1`——App Store 加密二进制，静态看不到代码。
- 文件名叫 `dyld_shared_cache_arm64e`、大小几百 MB、无标准 Mach-O 头——系统库集合，单个 dylib 要从里面抽。

**5 分钟检查清单**

```bash
unzip -o app.ipa -d ipa_x && find ipa_x -maxdepth 3 -name '*.app'
APP=$(find ipa_x -maxdepth 3 -name '*.app' | head -1)
BIN="$APP/$(basename "$APP" .app)"; file "$BIN"; lipo -info "$BIN"          # 1) 容器与二进制画像
otool -l "$BIN" | grep -E 'cryptid|CHAINED_FIXUPS|DYLD_INFO|CODE_SIGNATURE' # 2) 重定位风格与加密
codesign -d --entitlements :- "$BIN" 2>/dev/null | head -40                 # 3) 签名能力
strings -a "$BIN" | grep -iE 'flag|cydia|substrate|frida' | head            # 4) 可疑点速查
```

**现象 → 推断**

| 现象 | 推断 |
| --- | --- |
| 有 `__swift5_*` 节（`__swift5_typeref`/`__swift5_proto`） | Swift 二进制，方法名会被 demangle 成可读签名 |
| 只有 `__objc_classlist`/`__objc_methname` | 纯 ObjC，`class-dump` 直接出接口 |
| `cryptid = 1` 且 `cryptoff` 非 0 | FairPlay 加密，必须找解密后的 IPA 或 dump 内存 |
| `__TEXT` 里全是 `sub_` 无符号 | stripped，靠 ObjC/Swift 元数据与字符串交叉定位 |
| 大量 `pacibsp`/`braa` | arm64e，静态地址带 PAC，不能直接把 `bl` 目标当绝对地址 |
| `otool -l` 无 `LC_DYLD_INFO` 却有 `LC_DYLD_CHAINED_FIXUPS` | 指针需按链解码才能还原 rebase/bind |

## 核心知识点

### 2.1 IPA 与 App bundle 结构（已验证）

IPA 就是 zip：`Payload/<Name>.app/` 放主二进制（同名无扩展名）、`Info.plist`、`Frameworks/*.dylib`（Swift 运行时、三方 SDK、`FridaGadget.dylib`）、`PlugIns/*.appex`、资源目录、`embedded.mobileprovision`。主二进制是 `MH_EXECUTE`，`Frameworks` 里是 `MH_DYLIB`。`plutil -p Info.plist` 可直读，`CFBundleExecutable` 给出二进制名。

### 2.2 Mach-O 关键加载命令（已验证）

| load command | 值 | 用途 |
| --- | --- | --- |
| `LC_SEGMENT_64` | 0x19 | 段/节布局：`__TEXT`/`__DATA`/`__AUTH`/`__LINKEDIT` |
| `LC_SYMTAB` / `LC_DYSYMTAB` | 0x2 / 0xb | 符号表 + 间接符号表（dylib 的 stub 指向它）|
| `LC_LOAD_DYLIB` | 0xc | 依赖库（`@rpath/Foo.framework/Foo`、`/usr/lib/libSystem.B.dylib`）|
| `LC_RPATH` | 0x8000001c | `@rpath` 展开目录，缺它 dyld 找不到库 |
| `LC_CODE_SIGNATURE` | 0x1d | 指向 `__LINKEDIT` 里的 CodeDirectory/CDHash 超级块 |
| `LC_ENCRYPTION_INFO_64` | 0x2c | `cryptoff`/`cryptsize`/`cryptid`，`cryptid=1` 即加密 |
| `LC_DYLD_INFO_ONLY` | 0x80000022 | 旧式 rebase/bind opcode 流（iOS 13 及更早）|
| `LC_DYLD_CHAINED_FIXUPS` | 0x80000034 | 新式链式重定位（iOS 14+）|
| `LC_DYLD_EXPORTS_TRIE` | 0x80000033 | 导出 trie，替代旧 bind 中的导出表 |

### 2.3 chained fixups 格式（已验证，来自 dyld 源码与 llios 笔记）

启用后**不再有 `LC_DYLD_INFO`**，`__DATA,__la_symbol_ptr` 惰性绑定节消失（lazy bind 退化为普通 bind），dyld 按"每页一条链"线性走，省体积也省启动时间。

1. `dyld_chained_fixups_header`：`fixups_version`、`starts_offset`、`imports_offset`、`symbols_offset`、`imports_count`、`imports_format`、`symbols_format`。
2. `dyld_chained_starts_in_image`（`starts_offset` 处）：`seg_count` + `seg_info_offset[]`，条目数等于 `LC_SEGMENT_64` 数。
3. 每段 `dyld_chained_starts_in_segment`：`page_size`（常 0x4000）、`pointer_format`、`segment_offset`（相对 `__TEXT`）、`max_valid_pointer`、`page_count`、`page_start[]`（`0xFFFF` = 该页无 fixup）。
4. 每个 fixup 是 64 位字：**下一跳 = 当前地址 + next × 4**（`next = 0` 为链尾）；最低位区分 rebase / bind。

`pointer_format` 常见值：`2 = DYLD_CHAINED_PTR_64`、`6 = DYLD_CHAINED_PTR_64_OFFSET`（iOS 常用，rebase 目标是未加 slide 的文件偏移）、`7 = DYLD_CHAINED_PTR_ARM64E`、`9 = ..._ARM64E_USERLAND24`。rebase 型含 `target`+`high8`；bind 型含 `ordinal`（导入表序号）、`addend`、`bind` 标志。

### 2.4 dyld shared cache（已验证，ipsw 实测）

系统库（UIKit、Foundation）在设备上不落地成单个文件，而是打包进 `dyld_shared_cache_arm64e`：多个 Mach-O 按页对齐拼进一段虚拟地址空间，`__TEXT` 共享，符号/重定位信息放在独立的子 cache（`.symbols`、`.01`…）。`ipsw dyld info -l -s <cache>` 打印 Header/Mappings/Code Signature/Images；Header 里 `Format = 10 (BuiltFromChainedFixups)` 说明是 iOS 14+ 格式，Mappings 出现 `__AUTH`（arm64e 指针鉴权用）。抽库：

```bash
ipsw dyld image  <cache> /usr/lib/libobjc.A.dylib -V     # 先看地址与偏移
ipsw dyld extract <cache> /usr/lib/libobjc.A.dylib -o out # 抽单个（跨平台）
ipsw dyld extract <cache> --all -o all_out               # 全抽，含 local symbols/ObjC 元数据
ipsw dyld macho   <cache> AppKit --loads --objc          # 不落地直接看加载命令与类
```

`--slide` 用于把带 PAC 的指针解到静态地址；macOS 上 `ipsw dyld split` 走 Xcode 的 `dsc_extractor.bundle`，更快但输出少。

### 2.5 代码签名、entitlements 与越狱检测（已验证 + 需实测）

`LC_CODE_SIGNATURE` 指向 `__LINKEDIT` 末尾的 `super_blob`：内嵌 `CodeDirectory`（哈希表，`CDHash` 即它的 sha256）、`Requirements`、`Entitlements`（可为 plist）、`CMS` 签名。用法要点：`codesign -d --entitlements :- <bin>` 导出 plist；`codesign -dvvv` 看 `Identifier`/`TeamIdentifier`/`CDHash`；`ldid -e` 是越狱场景常用替代。重签：`codesign -f -s - --entitlements ent.plist App.app`（ad-hoc，`-` 表示不签名）。要让调试器附加需 `get-task-allow = true`；`platform-application`、`com.apple.private.*` 是私有能力，CTF 里改它常能绕过能力检查（需实测，且真机需越狱）。

越狱检测的证据链：查 `/Applications/Cydia.app`、`/var/jb`、`/usr/sbin/sshd`；`canOpenURL("cydia://")`；`fork()` 成功；`_dyld_image_count` 遍历找 `Substrate`/`FridaGadget`；`sysctl` 查 `P_TRACED`；`ptrace(PT_DENY_ATTACH)`。绕过 = hook 这些判定返回干净值。

## 攻击链与解题流程

**Step 1 判容器、判加密**：`unzip -l` → `find -name '*.app'` → `file`/`lipo -info` → `otool -l | grep -E 'cryptid|CHAINED'`。失败分支：`cryptid = 1` → 静态无效，改用已解密 IPA 或越狱设备内存 dump（`frida-ios-dump`）。

**Step 2 建立符号视图**（未 strip 或半 strip）
```bash
nm -an App | grep -i flag
nm -an App | grep -o '_\$s[A-Za-z0-9_$.]*' | xargs -n1 xcrun swift-demangle | grep -iE 'flag|check'
strings -a App | grep -nE 'flag\{|Wrong|Correct|CTF' | head
```
失败分支：全 `sub_` → 用 Step 3 的元数据与字符串交叉引用定位。

**Step 3 元数据定位真实函数**
```bash
otool -ov App | grep -A4 'flag' | head -40          # ObjC 方法与地址
otool -l App | grep -A2 '__swift5_typeref'          # Swift 相对指针节
```
ObjC 走 `__objc_classlist → class_ro_t → method_list_t`，每项是 `SEL` + `types` + `imp`（arm64e 上是带 PAC 的指针）。失败分支：元数据被剥 → 只靠字符串 xref 找 `adrp/add` 引用点。

**Step 4 反汇编核对逻辑**：IDA/Ghidra 选 `Mach-O` 并开 arm64e（处理 `pacibsp`），或 `otool -tvV` 速看单函数。关注 `adrp x?, ...@PAGE` + `add ...@PAGEOFF` 取 `flag` 字符串处、比较循环里的立即数、`memcmp`/`strcmp` 调用点。失败分支：`__TEXT` 被加密 → 转 Step 5 动态 dump。

**Step 5 动态验证**（越狱设备或已注入 Gadget）
```bash
frida-ps -Ua | grep -i App                       # 确认进程可见
python3 -m objection -g <bundleid> explore       # 快速看类与方法
```
失败分支：附加即退出 → 有反调试，先跑 hook.js 里的 `ptrace`/`sysctl` hook 再附加。

**Step 6 dyld cache 场景**（逻辑在系统库里）：`ipsw dyld extract <cache> <image> -o out` 落地后正常分析；`ipsw dyld info --dlopen` 看被关闭的库。失败分支：抽出的库无符号（`.symbols` 子 cache 缺失）→ 用 `--all` 或把 `.symbols` 一并喂给 ipsw。

## 常见变体与绕过

- **Fat/universal**：`lipo -thin arm64e App -output App.arm64e` 再分析，避免 IDA 只认第一个切片。
- **ObjC 类名混淆**（类名改成 `aBcDe`）：靠 `__objc_methname` 里的 selector 反查，selector 通常没混淆。
- **反调试**：`ptrace(PT_DENY_ATTACH)`、`sysctl` 查 `P_TRACED`、`getppid` 查父进程、`isatty`。绕过 = hook 这些函数改返回值。
- **反注入**：`_dyld_image_count` 扫镜像名、检查是否加载 `FridaGadget`、`__RESTRICT` 段让 `DYLD_INSERT_LIBRARIES` 失效。绕过 = 改 Gadget 库名 + 去掉 `__RESTRICT`。
- **完整性校验**：对 `__TEXT` 算哈希或比 `CDHash`。绕过 = patch 校验函数或整段返回 true。

## 工具与脚本模板

**解包 → triage（已验证可用）**

```bash
#!/usr/bin/env bash
set -euo pipefail
IPA=${1:?usage: triage.sh app.ipa}
rm -rf ipa_x && unzip -q -o "$IPA" -d ipa_x
APP=$(find ipa_x -maxdepth 3 -name '*.app' | head -1)
BIN="$APP/$(plutil -extract CFBundleExecutable raw "$APP/Info.plist" 2>/dev/null || basename "$APP" .app)"
echo "APP=$APP"; file "$BIN"
otool -l "$BIN" | grep -E 'cryptid|CHAINED_FIXUPS|DYLD_INFO|CODE_SIGNATURE' || true
codesign -d --entitlements :- "$BIN" 2>/dev/null | head -30 || true
strings -a "$BIN" | grep -iE 'flag\{|cydia|substrate|frida' | head
```

**重签 + 注入 Gadget（需实测：需 macOS 与对应 Xcode）**

```bash
cp FridaGadget.dylib "$APP/Frameworks/"
insert_dylib --inplace --weak '@rpath/FridaGadget.dylib' "$BIN"
codesign -f -s - --entitlements ent.plist "$APP"  # 先从一个可调试 App 导出 ent.plist
# 设备上用已签名的 IPA 安装后：frida -U Gadget -l hook.js
```

**hook 越狱检测 + 打印 Swift/ObjC 值（需实测）**

```javascript
// hook.js — ptrace 反调试 + 文件存在性越狱检测 + 打印判定返回值
Interceptor.attach(Module.getGlobalExportByName("ptrace"), { onLeave: r => r.replace(0) });
const fopen = Module.getGlobalExportByName("fopen");
Interceptor.attach(fopen, {
  onEnter(args) { this.p = args[0].readCString(); },
  onLeave(r) { if (this.p && /Cydia|substrate|apt|jb/.test(this.p)) r.replace(ptr(0)); }
});
if (ObjC.available) {                       // selector 来自 class-dump
  const m = ObjC.classes.FlagChecker["- isJailbroken"];
  Interceptor.attach(m.implementation, {
    onLeave(r) { console.log("isJailbroken ->", r.toInt32()); r.replace(0); }
  });
}
```

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 对 `cryptid=1` 的二进制做静态分析 | 只有加密字节，看不出逻辑 | `otool -l \| grep cryptid`，非 0 就放弃静态 |
| 把 `Frameworks` 里的库当主二进制 | 分析到 Swift 运行时而非业务代码 | `file` + `otool -l \| grep -A1 MH_EXECUTE` |
| 忽略 `__AUTH`/PAC 直接算 `bl` 目标 | 地址算错，跳到错误函数 | 目标在 `__AUTH` 且是 `braa` → 需 PAC 解码或 `ipsw --slide` |
| chained fixup 按 `next*1` 走 | 第二个 fixup 就错位，整页失败 | `next*4` 才对齐，`next=0` 立即停 |
| 用 `otool -fixup_chains` 期望看到 rebase | 它只列 imports | rebase 要用 `dyld_info -fixups` 或自写解析 |
| 重签后忘记签 `Frameworks` | 安装失败 `invalid signature` | `codesign -f -s - "$APP"` 递归签整个 bundle |
| 用 arm64 反汇编器看 arm64e | `pacibsp`/`braa` 显示为未知指令 | `otool -arch arm64e -tvV` 或 IDA 选 arm64e |

**确认假设**：把"这是 Swift 还是 ObjC"当可检验假设——查 `__swift5_proto`/`__objc_classlist` 谁存在；把"这里就是校验函数"当假设——改一个字节看程序行为是否变化（动态），或用 `memcmp` 参数在 Frida 里打印。dyld cache 提取成功与否看抽出的 Mach-O `file` 是否识别 + `otool -h` 幻数正确。

## 进阶方向

- 自写 chained fixups 解析器，把 rebase/bind 还原成 IDA 可加载的 `__DATA` 指针表（对标 `dyld_info`）。
- 研究 arm64e 的 `__auth_got`/`__auth_ptr`，恢复被 PAC 保护的间接调用目标。
- 用 Corellium/真机 + Frida Stalker 做指令级 trace，重建被混淆的控制流。

## 参考来源

- [apple-oss-distributions/dyld](https://github.com/apple-oss-distributions/dyld) — 访问于 2026-12-03
- [llios: chained_fixups.md](https://github.com/qyang-nj/llios/blob/main/dynamic_linking/chained_fixups.md) — 访问于 2026-12-03
- [blacktop/ipsw](https://github.com/blacktop/ipsw) — 访问于 2026-12-03
- [ipsw 文档站](https://blacktop.github.io/ipsw/) — 访问于 2026-12-03
- [ipsw Entitlements 数据库](https://blacktop.github.io/ipsw/entitlements) — 访问于 2026-12-03
- [Frida Gadget 文档](https://frida.re/docs/gadget/) — 访问于 2026-12-03
- [LIEF（Mach-O 解析与改写）](https://github.com/lief-project/LIEF) — 访问于 2026-12-03
- [OWASP MASTG-TECH-0090：注入 Frida Gadget 到 IPA](https://mas.owasp.org/MASTG/techniques/ios/MASTG-TECH-0090/) — 访问于 2026-12-03
- [insert_dylib](https://github.com/Tyilo/insert_dylib) — 访问于 2026-12-03
