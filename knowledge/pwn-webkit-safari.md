---
title: "CTF Pwn - WebKit 与 Safari：bmalloc/Gigacage 与进程模型"
categories: ["pwn"]
topics:
  - "bmalloc 与 Gigacage"
  - "WebKit 进程模型"
  - "JSC 之外的利用面"
  - "Safari 沙箱边界"
signals:
  - "目标是 Safari、MiniBrowser 或 jsc"
  - "崩溃栈里有 `bmalloc::`/`Gigacage::` 符号"
  - "题面提到 pragmatic or IsoHeap"
  - "给了 .dSYM 或自定义 build"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - WebKit 与 Safari：bmalloc/Gigacage 与进程模型

> **适用版本**：WebKit trunk 与 Safari 15–26 系列；bmalloc、IsoHeap、Gigacage 与 `WebKit::IPC` 的内部结构逐 revision 漂移，符号名与偏移需实测
> **最后更新**：2026-12-10
> **覆盖**：WebKit 内存分配器（bmalloc / IsoHeap / Gigacage）、WebContent-GPU-Network 进程模型与 XPC 边界、IPC 解码器攻击面、JSC 之外的三类洞型
> **参考**：webkit.org 官方文档与安全博客、WebKit/WebKit 源码、Apple 安全公告入口

**与既有文章的分工**：`pwn-browser-jsc.md` 讲 JavaScriptCore 的 DFG/FTL 与 addrof/fakeobj 原语，`pwn-browser-v8.md` 讲 V8 的 map 与类型混淆，`pwn-spidermonkey-ff.md` 讲 Firefox SpiderMonkey 的 JIT；本文只处理引擎之下与引擎之外的 WebKit 分配器、进程隔离和 IPC 面，不重复 JSC 内部细节。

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

**信号一：产物不是 jsc 而是 GUI 壳**：附件里出现 `MiniBrowser`、`Safari.app`、`.dSYM` 目录或 `WebContent` 可执行文件，说明题目要打的是渲染进程而非纯 JS 引擎。这类题的触发入口通常是 `file://` 页面或 XPC 消息，不是 `-e` 传一段 JS。

**信号二：崩溃栈出现分配器符号**：栈帧里能看到 `bmalloc::`、`IsoHeapImpl`、`Gigacage::`、`pas_` 前缀，说明崩溃点不在 JSC 的 JIT 代码里，而在对象分配/释放路径上。这时要先确定对象来自 IsoPage、pragmatic 堆还是 Gigacage 保留区，三者偏移算法完全不同。

**信号三：题面点名 pragmatic 或 IsoHeap**：题面或 patch 注释里直接出现 `pragmatic`、`IsoHeap`、`isoMaxSize`、`size class` 等词，基本可以锁定洞在分配器语义（页复用、尺寸分桶、类型隔离失效），解题姿态更接近传统堆题而非引擎题。

**信号四：给了 .dSYM、自定义 build 或完整 Source 树**：有符号就有精确的 `StructureID`、虚表与偏移，能省掉大量盲猜。自定义 build 往往还改了编译开关（Gigacage、JIT、ASSERT 级别），这些开关本身就是判据。

**信号五：diff 落在 `Source/WebKit` 而非 `Source/JavaScriptCore`**：说明漏洞点在 IPC、DOM、网络或渲染层。这类洞的输入是 HTML/CSS/IPC 字节流，不能靠 JSC 的 `$vm` 内建验证，必须用 MiniBrowser 起页面。

Triage 决策（按序命中即停）：

1. 只有 `jsc` 二进制 + `.js` 脚本 → 转 `pwn-browser-jsc.md`，本文只用第 2 节的 cage 判据。
2. 有 `MiniBrowser`/`Safari.app` 且 diff 在 `Source/WebKit` → 走第 3、4 节的进程与 IPC 路线。
3. 崩溃栈有 `bmalloc::`/`Gigacage::` 且题面提 IsoHeap → 直接进第 1、2 节，先把分配器语义摸清。
4. 题面只要求"崩溃/读内存"不改权限 → 优先越界读，别一上来堆 UAF。
5. 题面要求"读宿主文件/起 shell" → 必须评估沙箱与 IPC 逃逸，单进程 RCE 拿不到分。

## 核心知识点

### 1. bmalloc 与 IsoHeap：对象到底落在哪张页上

WebKit 的分配分三层：`bmalloc::api::malloc` 的通用入口、`FastMalloc` 的薄封装、以及 `IsoHeap` 的按类型隔离路径。`IsoHeap` 把同一类型的对象塞进专用 `IsoPage`，页内按固定 size class 切块，因此同页对象尺寸完全一致；通用路径则回落到 libpas 的 pragmatic 堆，按 size class 选页。`GIGACAGE_ENABLED` 打开时，JSC 的 `JSValue`、`Butterfly`、`ArrayBuffer` 后备存储另走 `Gigacage::allocate`，不经过上面这条链。

```cpp
// bmalloc 三级分派（示意；符号随 revision 漂移，需实测）
void* bmalloc::api::malloc(size_t size)      // 通用入口，FastMalloc 也走这里
{
    if (size <= isoMaxSize)                  // 小对象先看 IsoHeap 当前页
        if (void* p = isoAllocate(size))
            return p;                        // 命中 IsoPage：整页同尺寸
    return libpasPragmaticAllocate(size);    // 回落 pragmatic 堆
}
// JSC 的 JSValue / Butterfly / ArrayBuffer 后备存储
// 在 GIGACAGE_ENABLED 下走 Gigacage::allocate，不进上面这条链
```

失败分支：把崩溃里 `IsoPage` 的地址当可控对象地址算偏移——iso 页里同尺寸对象等距排列，先确认栈里确有 `IsoHeapImpl::allocate`，否则按 `Vector`/`HashTable` 的普通堆布局重算。

### 2. Gigacage 与指针保护：先确认 cage 开没开

Gigacage 是启动时 `mmap` 的一大片保留区，JSC 把用户能间接读写的指针都放进去。`Gigacage::caged(primitive, ptr)` 在开启时把指针与 cage base 做 OR，所以任何 caged 指针的高位都落在保留区基址上；`forbid` 是运行期禁用（base 变 0 并打日志），`allocate` 才是真正从保留区切内存。判据很直接：分配一个 `ArrayBuffer`，打印后备存储指针，高 16 位是否形如固定的 `0x00006000` 前缀；或在调试器里读 `Gigacage::base(...)`，返回 0 即被 forbid 或编译期关闭。编译期开关是 `GIGACAGE_ENABLED` 宏，CMake 侧对应 `ENABLE_GIGACAGE`（开关名依 branch 有差异，需实测）。

```text
// 判据：cage 是否开启（lldb 里逐条执行，需带符号的 build）
(lldb) p (void*)Gigacage::base(Gigacage::Primitive::JSValue)
// 非 0 → 开启；0 → 已被 forbid 或编译期关闭

// 运行期看真实对象指针的高位
// addrof 原语可用时，把 ArrayBuffer 的后备存储地址打出来
// 高位落在 0x00006000 段 → caged；落在 0x00000001 段 → 未 caged
```

失败分支：以为关掉 Gigacage 指针就变线性——`caged()` 退化成恒等函数，但对象仍在 `MarkedBlock` 里带自己的偏移，读写原语要换回 structure/butterfly 那套算法。

### 3. 进程模型：内容进程与浏览器进程是两个分数

Safari / `WKWebView` 至少三分：UI 进程（Safari 本体或宿主 App）、WebContent 进程（JS、DOM、渲染树）、Network 进程（cookie、缓存、加载），外加 GPU 进程（合成与媒体解码）。进程间全走 XPC，端点封装成 `XPCEndpoint` / `Connection::Handle`；`WKWebViewConfiguration` 的 `processPool` 决定哪些 WebView 共享同一个 WebContent 进程，共享 pool 的两个页面互相可见，是横向移动最省事的跳板。**内容进程 RCE 与浏览器进程 RCE 是两个分数**：前者只是"拿到 renderer 里的任意读写"，后者要求穿到 UI 进程或直接打 Safari 的 XPC 服务，难度与分值差一个量级。

```bash
# 看 Safari 拉起的子进程与进程池归属（macOS）
ps -axo pid,ppid,comm | grep -Ei 'Safari|WebContent|GPU|Network'
# 典型：Safari → com.apple.WebKit.WebContent / .GPU / .Network
# 自建 build 用 lldb 直接起壳，再 attach 到 WebContent
```

失败分支：在 WebContent 里拿到 shell 就收工——若题目要求读宿主目录，必须再走 XPC（`SharedBuffer` 拷贝、`RemoteLayerTree` 回传）或在 Network 进程里找文件写点。

### 4. IPC 攻击面：消息名 → decoder → 畸形参数

WebKit 的 IPC 是"消息名 + 参数结构体"，接收端用 `IPC::Decoder` 按顺序 `decode<T>` 消费字节流。历史洞集中在两处：一是 `RemoteLayerTree` 这类高频且结构复杂的消息（图层属性、`FloatRect`、`ShareableBitmap`），二是 decoder 的 `decode<T>` 与发送端结构体不一致导致的类型混淆或越界。手工路径固定：找消息名 → 看对应 `*.messages.in` 生成的 `*MessageReceiver.cpp` 里的 decoder → 构造畸形参数。纯 HTML 触发不了任意 IPC，得先有渲染进程内的写原语，或自建一个能连 `com.apple.WebKit.WebContent` 的小程序。

```cpp
// Source/WebKit/Shared/*.messages.in → 生成的解码骨架形如：
decoder >> m_layerID >> m_backingStoreHandle;

if (UNLIKELY(!decoder.decode(m_layerID)))      return;
if (UNLIKELY(!decoder.decode(m_backingStoreHandle))) return;
// 危险点：先读长度后校验、C 风格 memcpy、变长 Vector 未限长、
// 以及 decode<T> 的 T 在收发两端定义不一致
```

失败分支：在 WebContent 里直接给 UI 进程发自定义 IPC——连接要 entitlement 与 audit token 校验，普通环境会被 XPC 层拒掉；先确认是自建 build（校验被关）还是真机。

### 5. JSC 之外的洞型：三类高发面

高发面有三类：DOM/CSS 解析器（HTML tokenizer、选择器、SVG 属性）输入完全可控、状态机复杂，越界读与 UAF 最多；`SharedBuffer` 与 `ArrayBuffer` 的跨进程拷贝长度在两端各算一次，容易整数溢出或 TOCTOU；`ImageDecoder`（图片格式解析）是堆喷与越界写的经典区。对应三个常见原语来源：越界读（读相邻对象指针，泄露结构体地址绕 ASLR）、类型混淆（`Node` 当 `Element`、`SharedBuffer` 当 `Vector`）、UAF（JS 侧仍可达但对象已析构，用定时器把释放窗口稳定下来）。

```js
// UAF 骨架：让 DOM 对象在 JS 侧仍持引用时被回收
let nodes = [];
for (let i = 0; i < 0x1000; i++) {
  let d = document.createElement('div');
  document.body.appendChild(d);
  nodes.push(d);
}
for (let d of nodes) d.remove();     // 制造悬垂引用
// 随后用同一 size class 的对象回填释放出来的槽位
// 回填候选：Text 节点、属性字符串、等长的 Vector
```

失败分支：只在 release build 上测——解析器洞常被 `ASSERT`/`RELEASE_ASSERT` 提前拦住，Debug 下 crash 复现不了，先用 Debug 拿栈再回 release 验可利用性。

### 6. CTF 实战：一个 patch + 一个 WebKit build

题面常见形态是"给一个 patch 和一份 WebKit 构建"，流程固定：读 diff 定位被放宽的检查（`ASSERT` 变 `if`、长度上限被放大、`RELEASE_ASSERT` 被删）→ 用 HTML/JS 构造触发 → 先拿 addrof/fakeobj → 再考虑沙箱逃逸。最短验证两步：先在 MiniBrowser 里复现崩溃，再看 crash log 里寄存器是否指向可控内存。若 `$pc`/`$rax` 落在你喷的图案上，可控性强；若指向随机地址，先回头查生命周期而不是继续调偏移。

```bash
# 最小复现与验证（按产物形态二选一）
MiniBrowser poc.html                  # GUI build
./jsc poc.js                          # 纯 JSC 侧
lldb -- ./MiniBrowser poc.html        # 断在 crash 再看寄存器
# 关键：$pc 是否在可控内存、$rdi/$rax 是否等于喷射图案
```

失败分支：diff 改的是 `Source/WebKit` 却只在 `jsc` 里测——渲染进程的代码路径没跑到，必须换 MiniBrowser 或真 Safari。

## 攻击链与解题流程

### Step 1：确认目标形态与评分口径

**目的**：判定是纯 jsc 题、MiniBrowser 题还是真机题，以及"RCE"指内容进程还是浏览器进程。
**命令**：`file ./target` 与 `ps -axo pid,comm | grep -i webkit` 看产物与常驻进程。
**失败分支**：产物是 iOS `.app`，需 `codesign`/`ldid` 重签才能跑；无设备就退模拟器，但模拟器与真机的 Gigacage/JIT 权限不同，结论须标注未在真机验证。

### Step 2：判定分配器与 cage 状态

**目的**：确定洞落在 IsoPage、pragmatic 堆还是 Gigacage 区，据此选原语写法。
**命令**：lldb 内 `p (void*)Gigacage::base(Gigacage::Primitive::JSValue)`，再 `image lookup -rn IsoHeap` 看符号在不在。
**失败分支**：符号被 strip——改用 `strings` 找 `Gigacage was forbidden`、`bmalloc` 等残留串，或用分配出来的指针高位反推。

### Step 3：读 diff 定位被放宽的检查

**目的**：找题面故意留的洞，而不是去挖 0day。
**命令**：`git log -p -1 -- Source/` 或 `diff -ru orig/ patched/ | head -200`。
**失败分支**：diff 只有 `ASSERT` 级改动——说明题在 Debug build 上，换 Debug 复现，或找同函数里被顺手改掉的长度检查。

### Step 4：MiniBrowser 复现并落 addrof/fakeobj

**目的**：把"能崩"推进成"能读写"。
**命令**：`MiniBrowser poc.html`，崩后 `lldb -c crash.log` 看寄存器与栈。
**失败分支**：只在 release 崩、Debug 被断言先炸——补齐合法字段满足断言，或用 `--no-jit` 关 JIT 排除干扰。

### Step 5：从内容进程走向沙箱边界

**目的**：若题目要求读宿主文件或起 shell，必须越出 WebContent。
**命令**：查 `processPool` 是否共享，评估 `RemoteLayerTree`/`SharedBuffer` 的 IPC 可达性。
**失败分支**：目标开了 seatbelt 沙箱——只能打 IPC；先用 `lsof`/`fs_usage` 观察可写路径（真机上极窄），再决定是否继续。

## 常见变体与绕过

- 只给 `jsc` 不给浏览器壳：走 `pwn-browser-jsc.md` 的主线，本文只取第 2 节的 cage 判据做前置检查。
- patch 改在 `Source/bmalloc`：洞在分配器语义（size class 混淆、页复用），做题姿态接近传统堆题，先画页布局再谈原语。
- 自定义 build 关了 Gigacage：指针退化成线性，addrof 可以直接用整数运算，跳过 cage 掩码。
- 题目只要求"崩掉/读出内存"：优先堆越界读，别一上来写 UAF，稳定性差且容易在评分时抖。
- 真机 iOS 环境：JIT 受 `MAP_JIT` 限制，wasm 的 RWX 代码页路线失效，改打数据段或 JIT 外的对象。
- 题目给了完整 Source 树：直接 `grep` 被改文件的历史修复注释，往往能反推出题人参考的是哪个 upstream 修复。

## 工具与脚本模板

下面三段按"判定状态 → 复现 → 读结果"排列，可直接复制，参数作用写在每段之后。

判定 Gigacage 状态并列出分配器符号，一次 attach 全拿到：

    lldb -b \
         -o "p (void*)Gigacage::base(Gigacage::Primitive::JSValue)" \
         -o "image lookup -rn IsoHeap" \
         -o "image lookup -rn pas_pragmatic" \
         -o "image lookup -rn bmalloc" \
         -- ./MiniBrowser

`-b` 批处理不落交互，`-o` 逐条执行，`--` 之后是目标二进制。

结果怎么读：`base` 返回 0 说明 cage 被 forbid 或编译期关掉；`IsoHeap` 有符号才能按 iso 页算偏移；`pas_pragmatic` 全缺说明这个 build 换了分配后端，第 1 节的路径图要重画。

符号被 strip 时的替代：`strings ./MiniBrowser | grep -i -E 'gigacage|bmalloc|isoheap'`，残留串通常还在。

最小 PoC 骨架，只保留结构，触发点自己填：

    <!doctype html>
    <html>
    <meta charset="utf-8">
    <script>
    function go() {
      // 1) 构造畸形输入：从 diff 里被放宽的那条检查倒推
      // 2) 稳定化生命周期：rAF / setTimeout 把释放窗口固定下来
      // 3) 观察 crash：MiniBrowser 直接起，或 file:// 丢给 Safari
    }
    addEventListener('load', go);
    </script>

用 `file://` 打开即可触发；要反复跑就配 `--automation`（要求 build 里 `ENABLE_AUTOMATION` 打开），避免每次手点。

骨架的写法建议一个函数只验证一个假设，崩了只改一处，否则分不清是输入畸形还是生命周期没稳住。

crash log 批量筛关键寄存器：

    for f in crash/*.log; do
      echo "== $f"
      grep -m1 'Crashed Thread' "$f"
      grep -E '\b(pc|rax|rdi|rsi|x0|x1|sp)\b' "$f" | head -8
    done

值若是 `0x41414141...` 一类喷射图案，说明指针已可控；若是小整数或栈地址，说明还没拿到控制权。

批量跑的价值在于对比"崩"与"不崩"两份 log，差异点通常就是那条被放宽的检查。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 release 崩溃当可利用 | 栈被优化掉，寄存器全是随机值 | 先 Debug 拿完整栈，再回 release 验可控性 |
| 忽略 IsoHeap 同页同尺寸 | 偏移算错，写到隔壁对象头上 | 用 `IsoPage` 的 size class 反推对象间距 |
| 以为关 Gigacage 指针就线性 | 指针仍带 MarkedBlock 偏移 | 关 cage 只改 `caged()` 实现，不改对象布局 |
| 在 jsc 里测渲染进程的洞 | 路径根本没跑到，怎么调都不崩 | 换 MiniBrowser 或真 Safari 复现 |
| 拿 WebContent 的 shell 当完成 | 读不到宿主文件，评分判 0 | 按评分口径补 IPC/沙箱逃逸那一跳 |
| 用公开 CVE 的描述套自建 build | 版本不符，偏移与结构全错 | 以 `.dSYM` 与符号为准，编号只作方向参考 |

## 进阶方向

- 读 libpas 的 `pas_pragmatic_*` 与 size class 表，自己算 iso 页与 pragmatic 页的布局差异。
- 追踪 `RemoteLayerTree` 的历史修复，归纳 IPC decoder 的通用校验模式（长度、类型、句柄）。
- 用 Linux 下的 WebKitGTK `MiniBrowser` 练手，调试与符号成本都低于 macOS。
- 打 `ImageDecoder`/ImageIO 的格式解析，练图片类越界与堆喷的稳定性。
- 读 seatbelt profile 与 `sandbox_check`，弄清内容进程到底还剩哪些可写面。

## 参考来源

1. WebKit 官网（项目总览与构建入口）— https://webkit.org/ — 访问于 2026-12-10
2. WebKit Blog 安全分类（漏洞修复与安全说明）— https://webkit.org/blog/category/security/ — 访问于 2026-12-10
3. WebKit 安全策略页 — https://webkit.org/security-policy/ — 访问于 2026-12-10
4. WebKit/WebKit 官方源码仓库 — https://github.com/WebKit/WebKit — 访问于 2026-12-10
5. WebKit 官方文档站（含 JavaScriptCore 与构建文档入口）— https://docs.webkit.org/ — 访问于 2026-12-10
6. Apple 安全公告入口 — https://support.apple.com/ — 访问于 2026-12-10
