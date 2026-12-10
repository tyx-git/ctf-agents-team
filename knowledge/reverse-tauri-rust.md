---
title: "CTF Reverse - Tauri 与 Rust 桌面壳：前端资源、IPC 与二进制剥离"
categories: ["reverse"]
topics:
  - "前端资源嵌入方式"
  - "Tauri IPC 与 command"
  - "Rust 二进制剥离与符号"
  - "与 Electron 的差异"
signals:
  - "二进制里有 `tauri`、`wry`、`webview2` 相关字符串"
  - "有 `assets/` 或压缩过的前端产物"
  - "题面是桌面程序但逻辑在前端 JS 里"
  - "二进制是 Rust 编译且符号被 strip"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Tauri 与 Rust 桌面壳：前端资源、IPC 与二进制剥离

> **适用版本**：Tauri 1.x 与 2.x（`tauri.conf.json` 的 `allowlist` 与 `capabilities` 两套权限模型差异明显）、Rust 1.59+（默认 legacy mangling，可选 v0）、WebView2 Runtime 与 WebKitGTK 的具体行为需实测
> **最后更新**：2026-12-10
> **覆盖**：前端产物的嵌入位置与切分、IPC/command 的两端锚点、权限面误配、strip 之后的函数定位、与 Electron 的分流判断
> **参考**：Tauri 官方文档站与仓库、rust-lang 仓库、rustfilt 项目页、Microsoft WebView2 文档

**与既有文章的分工**：本文只处理 Tauri/Rust 桌面壳这一层的资源嵌入与 IPC 定位，通用的反汇编阅读与函数识别方法见 `reverse-static-analysis.md`，Rust 特有的 unsafe、裸指针与内存布局利用见 `pwn-rust-unsafe.md`。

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

**信号一：`tauri` / `wry` / `webview2` 字符串成片出现**。`wry` 是 Tauri 的 webview 绑定层，`WebView2Loader.dll` 是 Windows 上的加载器，这几个词同时出现基本可以锁定技术栈；Electron 不会带这些。

**信号二：`assets/` 与 `index.html` 在二进制里相邻**。Tauri 把整个 dist 目录编进二进制，路径键在 `.rodata` 里连成一片，`index-<hash>.js`、`assets/` 这类 Vite 产物名是最直观的指纹。

**信号三：Rust mangling 或 `core::panicking` 残留**。看到 `_ZN...17h<hash>E`、`panicked at src/...rs:行号`、`__rust_begin_short_backtrace` 之一，就按 Rust 二进制来处理，别套 C++ 的经验。

**信号四：前端 JS 极薄，只有 invoke 调用**。bundle 里几乎只有 `invoke("xxx", {...})` 与字符串拼接，说明业务逻辑不在 JS 里，必须下沉到 Rust 侧。

**信号五：安装目录结构与 Electron 完全不同**。没有 `app.asar`、没有 `chrome_100_percent.pak`，却有 `resources/` 与单个较大的 exe，多半是 Tauri 打包产物。

Triage 决策（按序命中即停）：

1. `strings` 搜 `__TAURI_`、`tauri://`、`index.html`，确认是 Tauri 而不是 Electron。
2. 用偏移定位资源表，把前端产物整段切出来并试探解压。
3. 在还原出的 JS 里列出全部 `invoke(` 首参，得到 command 清单。
4. 在二进制里按 command 名找 `*_wrapper`，跟到校验函数。
5. 若 `fs`/`shell` 被开成 all，直接构造前端调用拿 flag，跳过算法逆向。

## 核心知识点

### 1. 资源嵌入：前端产物被压进二进制

Tauri 的 release 构建用 `tauri::generate_context!` 在编译期读入 `frontendDist`（v1 写作 `distDir`）整个目录，交给 `tauri-codegen` 生成一组 `&'static [u8]` 和一张以相对路径为键的 `phf::Map`，就是 `include_dir` 那套做法，没有任何封包格式，文件内容与路径串都直接躺在 `.rodata` 里。

开启 `compression` 特性时单文件会先被 Brotli 压过，但键仍是未压缩的原始路径，所以 `index.html`、`assets/index-<hash>.js` 这类字符串在任何构建里都能搜到，先找键表再顺藤摸瓜找内容。

HTML 在嵌入前会被改写，注入 `__TAURI_INVOKE_KEY__`、`__TAURI_METADATA__`（v1）或 `__TAURI_INTERNALS__`（v2）的初始化脚本，页面里还会出现 `tauri://localhost`、`ipc://localhost`、`http://tauri.localhost` 这几个协议名。

```bash
# 1) 硬指纹：确认 Tauri，并抓协议名与注入键
strings -a -n 6 ./app | grep -nE '__TAURI_|tauri://|ipc://|tauri\.localhost' | head -20
# 2) 按偏移看路径表附近，键通常成片连续
grep -abo 'index.html' ./app
xxd -s 0x0 -l 256 ./app          # 把 0x0 换成上一步给出的偏移
```

失败分支：若二进制里只有零散 `index.html` 而没有成片路径，多半是没开 `custom-protocol` 特性的构建，资源走磁盘或 dev server，先去安装目录与 `resources/` 下找同名 dist。

### 2. IPC 与 command：字符串就是 API 面

`#[tauri::command]` 宏把函数包成 `pub fn <name>_wrapper<R: Runtime>(...)`，再由 `invoke_handler(tauri::generate_handler![a, b, c])` 注册进分发器；命令名是普通字符串字面量，既留在后端的分支比较里，也留在前端 bundle 里，两端互为锚点。

前端调用形如 `invoke("check_flag", { input })`，第一个参数就是后端暴露的全部 API；把 bundle 里所有 `invoke(` 的首参去重列出来，等于拿到一张完整的功能清单，CTF 里通常只有一个是真正校验的。

参数经 JSON 序列化后被 `serde` 反序列化成结构体，失败时回到 JS 的是 `Result::Err` 的字符串，这些错误文案同样是定位用的指纹。

```bash
# 前端：列出全部 command 名（先解出 dist 再做）
grep -ohE 'invoke\(\s*"[^"]+"' dist/assets/*.js | sort -u
# 后端：命令名与 wrapper 符号互为锚点
nm -C ./app | rustfilt | grep -iE '_wrapper|commands::'
strings -a ./app | grep -nE 'check_flag|verify|license'
```

失败分支：名字被 `concat!`/`format!` 拼接或做了 base64，字符串搜不到时改从 `generate_handler` 展开处的名字比较链、或 wrapper 的调用图入手。

### 3. 权限与 allowlist：出题人最常送的分

v1 的权限开关全在 `tauri.conf.json` 的 `tauri.allowlist` 下，按模块给布尔或 scope，例如 `fs: { all: true, scope: ["$HOME/**"] }`、`shell: { all: true }`、`http: { all: true }`；v2 换成 `capabilities` 目录下的一组 JSON，引用 `fs:allow-read-file`、`shell:allow-execute` 这类标识符，能力由插件 crate 提供。

CTF 里常见图省事的配置：把 `fs`、`shell` 直接开成 all，此时前端 `readTextFile("/flag")` 或起子进程就能拿分，逆算法纯属走弯路；先确认权限面，再决定要不要读汇编。

即便权限收紧，也值得看 scope 里的通配写法与 `$APPDATA`、`$RESOURCE` 这类变量，往往能绕过预期目录。

```bash
# 配置痕迹：键名与权限标识符会作为字面量留下
strings -a ./app | grep -nE 'allowlist|capabilities|allow-read|allow-execute|scope'
# 打进安装包的配置常常是明文
find . -maxdepth 3 -name 'tauri.conf.json' -o -name '*.json' | xargs grep -l allowlist
```

失败分支：配置被内联成短片段，只剩 `"fs"`、`"readTextFile"` 这样的单词，改从前端 bundle 里搜 API 名反推实际开着的模块。

### 4. Rust 剥离与函数定位

`cargo build --release` 默认会 strip（Rust 1.59 起支持在 profile 里写 `strip = true`），留下来的通常只有 `_start`、`__libc_start_main` 一类 C 运行时符号，Rust 自己的函数全无名字。

legacy mangling 形如 `_ZN<crate><module>...17h<hash>E`，每段带长度前缀，`rustfilt` 能还原成 `myapp::commands::check_flag`；新版可选 v0（`_RNv...`），而 `c++filt` 对 Rust 支持不完整，两者别混用。

符号全丢时靠 panic 定位最省事：`core::panicking::panic_fmt` 的调用点前面压着 `panicked at src/commands.rs:88:9` 这样的字符串，源文件名与行号在 strip 之后照样保留，顺着行号能排出模块结构。

汇编层看判别分支：`Option<Box<T>>`、`Option<&T>` 走空指针 niche 优化，只有 `test reg, reg` 一条；`Result` 是带 tag 的联合体，形如 `cmp byte ptr [rbp-0x18], 1` 之后分叉，错误路径落到 `unwrap_failed`。

```bash
nm ./app 2>/dev/null | rustfilt | grep -E 'check|verify|flag'
strings -a ./app | grep -oE '[a-zA-Z0-9_/]+\.rs:[0-9]+:[0-9]+' | sort -u
objdump -d --no-show-raw-insn ./app | grep -nE 'panic_fmt|unwrap_failed' | head
```

失败分支：`panic = "abort"` 加全量 strip 会同时抽掉符号与 panic 路径，只能退回字符串锚点加交叉引用：先在 `.rodata` 找到提示文案地址，再搜 `lea rXX, [rip+...]` 指向它的指令。

### 5. 与 Electron 的差异：决定读 JS 还是逆汇编

Electron 的产物核心是 `app.asar`，一个 JSON 头加拼接文件体的归档，主进程 `main.js` 是纯 JS，业务逻辑通常也在 JS 里，`npx asar extract` 出来基本就能读。

Tauri 没有 asar，前端是普通静态文件（编译期嵌进 Rust 二进制），后端逻辑是编译好的机器码，系统 webview 只负责渲染与跑 JS；所以逻辑落在哪一层，直接决定你该读 JS 还是逆汇编。

分流靠三个硬指纹：有没有 `app.asar`、有没有 `WebView2Loader.dll` 或 `chrome_*.pak`、字符串里 `tauri`/`wry` 与 Rust mangling 哪个占优。

```bash
ls -1 | grep -E 'app\.asar|resources\.pak|WebView2Loader|node_modules'
strings -a ./app | grep -cE 'tauri|wry'
strings -a ./app | grep -cE 'node_modules|electron'
readelf -S ./app 2>/dev/null | grep -E '\.text|\.rodata'
```

失败分支：少数题把 Tauri 前端再套一层 asar，或反过来给 Electron 套壳，单看文件列表会误判，必须回到 `__TAURI` 前缀与 Rust mangling 这两个硬证据。

### 6. CTF 实战：从资源到校验函数

顺序是固定的：解资源 → 读前端 JS 找 `invoke` 的名字与参数形状 → 在 Rust 侧按名字找 wrapper → 跟到校验函数 → 复现或 patch。

前端一般只做 `JSON.stringify`、`await invoke(...)` 和显示结果，真正的比较常量、密钥、轮函数都在 Rust 里，所以 JS 是目录而不是答案。

拿到 wrapper 后优先看它向下调的第一个自定义函数，多数题目就是 `fn check(input: &str) -> bool` 这种形状，返回值被 `Result` 包一层再序列化回去。

```python
import re, sys, zlib, gzip
blob = open(sys.argv[1], "rb").read()
for m in re.finditer(rb"<!DOCTYPE html|<html", blob):
    s, chunk = max(0, m.start() - 0x40), blob[m.start() - 0x40:m.start() + 0x40000]
    for name, fn in (("zlib", zlib.decompress), ("gzip", gzip.decompress), ("raw", bytes)):
        try:
            out = fn(chunk); print(name, hex(s), len(out), out[:96]); break
        except Exception:
            pass
```

失败分支：前端被 Brotli 压过时 zlib 与 gzip 全失败、raw 只能看到压缩流头部，换 `brotli -d` 或 Python 的 `brotli` 模块，按路径键逐块还原。

## 攻击链与解题流程

### Step 1：确认壳类型与技术栈

**目的**：在几十秒内决定读 JS 还是逆汇编，避免在错误方向上耗时间。
**命令**：`file ./app; strings -a -n 5 ./app | grep -m5 -E 'tauri|wry|WebView2|asar|electron'`
**失败分支**：单文件看不出时改看安装目录的 `resources/`、`.dll` 列表与安装包解包结果。

### Step 2：切出嵌入的前端产物

**目的**：拿到可读的 dist，后续所有 JS 分析都建立在它之上。
**命令**：`grep -abo 'index.html' ./app` 取偏移，再用 `dd if=./app bs=1 skip=<off> count=<len> of=blob.bin`，然后套用上面的 Python 骨架试探解压。
**失败分支**：路径串在表里而内容是压缩流时，先按路径表长度切块，再逐块尝试 Brotli。

### Step 3：枚举 command 与参数

**目的**：画出完整的 API 面，找出哪个命令负责校验。
**命令**：`npx js-beautify dist/assets/*.js | grep -nE 'invoke\('`
**失败分支**：bundle 压成单行且 `invoke` 被别名时，搜 `__TAURI_INTERNALS__`、`__TAURI__` 的引用点再回溯调用方。

### Step 4：在 Rust 侧定位同名 wrapper

**目的**：把前端名字映射到一段机器码，把范围缩到几十行。
**命令**：`nm ./app | rustfilt | grep -i '<name>'`；无符号时用 `strings -a ./app | grep -b '<name>'` 取偏移，再反查引用它的 `lea`。
**失败分支**：符号被剥且命令名被拼装时，用 panic 位置串圈出源文件，再按调用顺序逐个试。

### Step 5：复现或绕过校验

**目的**：把校验逻辑抽成可离线跑的函数，或让程序直接进入成功分支。
**命令**：`objdump -d --start-address=0x401000 --stop-address=0x402000 ./app`，配合 gdb/pwndbg 在比较指令下断点。
**失败分支**：逻辑依赖外部状态（时间、机器码、网络）时先 dump 这些输入再离线复算；权限开着的题直接 `invoke("run", ...)` 走 sidecar。

## 常见变体与绕过

- **Brotli 压缩资源**：路径键仍明文、内容是压缩流，按路径切块后逐块解，别对整段做 `zlib.decompress`。
- **命令名混淆**：`invoke` 首参由数组下标或 base64 还原，找 `atob` 或查表函数，也可在 Rust 侧按 wrapper 的出现顺序对齐。
- **逻辑全在前端**：少数题把校验写在 JS 里，Rust 只做窗口与文件 IO，此时 beautify 后直接读，不必逆汇编。
- **静态链接或 musl 构建**：符号更少、panic 路径更少，优先用字符串锚点而不是找 `lang_start`。
- **外置资源**：`bundle.resources` 打进来的文件在安装目录 `resources/` 下，逻辑可能就在那份 JSON 或 JS 里。
- **sidecar 双进程**：`externalBin` 带出的第二个可执行文件才是真正干活的，主二进制只是壳。

## 工具与脚本模板

第一段把资源块整段切出来并依次尝试三种解压器，`<off>` 用 `grep -abo` 的输出，`brotli` 模块缺失时可以只留前两种。

    # 用法：python carve.py app.bin 0x1a2b30
    import re, sys, zlib, gzip
    blob = open(sys.argv[1], "rb").read()
    start = int(sys.argv[2], 16)
    for m in re.finditer(rb"<html|<!DOCTYPE", blob[start:start + 0x80000]):
        off = start + m.start()
        for name, fn in (("zlib", zlib.decompress), ("gzip", gzip.decompress)):
            try:
                out = fn(blob[off:off + 0x40000])
                open(f"asset_{off:x}.{name}", "wb").write(out)
                print(name, hex(off), len(out)); break
            except Exception:
                continue

第二段把符号还原与 panic 位置一次性落盘，`rustfilt` 的输出可以直接喂给 grep，`panic_sites.txt` 里的行号顺序就是源码模块的粗略骨架。

    # 1) 符号与 panic 位置一条龙
    nm ./app 2>/dev/null | rustfilt | sort > syms.txt
    strings -a ./app | grep -oE '[A-Za-z0-9_/]+\.rs:[0-9]+:[0-9]+' | sort -u > panic_sites.txt
    # 2) 按命令名找引用点（无符号时的兜底）
    for n in check_flag verify license; do
      off=$(grep -abo "$n" ./app | head -1 | cut -d: -f1)
      echo "$n @ $off"
    done

第三段在无符号时用交叉引用收敛函数：先定位错误文案的地址，再找哪条 `lea` 把它装进寄存器，那个函数的边界就是校验入口。

    # 反汇编一个区间并按字符串引用过滤
    objdump -d --no-show-raw-insn --start-address=0x401000 --stop-address=0x402000 ./app \
      | grep -nE 'lea .*rip|call' | head -40
    # 交叉引用：把 0x4012a0 换成错误文案的虚拟地址
    objdump -d ./app | grep -B3 -A6 '4012a0' | head -60

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 Tauri 当 Electron 拆 | 满目录找不到 `app.asar` | 先看 `WebView2Loader.dll` 与 `__TAURI` 前缀，Tauri 的前端在二进制里 |
| 以为资源在专有段 | `readelf -S` 找不到 `.tauri` 之类的段名 | 资源就是普通 `.rodata`，按路径字符串定位而不是段名 |
| 只跑 `strings` 就下结论 | 搜不到 flag 便判定没有字符串 | 前端常被压过，先解资源再在 JS 里搜 |
| 用 `c++filt` 还原 Rust 符号 | 输出成乱码或原样返回 | legacy mangling 要用 `rustfilt`，v0 需要新版本工具 |
| 无视权限配置 | 死磕校验算法数小时 | 先确认 `fs`/`shell` 是否 all，能直调就别逆 |
| 拿 dev 构建做分析 | 二进制里根本没有前端资源 | dev 走 devUrl 或磁盘，必须用打包产物 |

## 进阶方向

- 研究 v0 mangling（`-C symbol-mangling-version=v0`）与 legacy 的差异，写一套自己的 demangle 脚本。
- 用 WebView2 的远程调试端口接入 CDP，在运行时直接注入 JS 调 `invoke`，把黑盒变成可交互的 API。
- 分析 `externalBin` 带出的 sidecar，很多题的真正算法在第二个进程里。
- 顺着插件体系（fs、shell、sql、updater）看 IPC 桥的序列化点，找类型混淆与路径穿越。
- 在 IPC 反序列化处下断点做动态跟踪，观察命令名到函数指针的映射表。

## 参考来源

1. Tauri 官方文档站 — https://tauri.app/ — 访问于 2026-12-10
2. tauri-apps/tauri 仓库 — https://github.com/tauri-apps/tauri — 访问于 2026-12-10
3. rust-lang/rust 仓库 — https://github.com/rust-lang/rust — 访问于 2026-12-10
4. rustfilt 项目页 — https://github.com/luser/rustfilt — 访问于 2026-12-10
5. Microsoft Edge WebView2 文档 — https://learn.microsoft.com/microsoft-edge/webview2/ — 访问于 2026-12-10
6. Rust 官方文档（语言与工具链参考入口） — https://doc.rust-lang.org/ — 访问于 2026-12-10