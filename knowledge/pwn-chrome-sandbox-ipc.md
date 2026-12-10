---
title: "CTF Pwn - Chromium 沙箱与 Mojo IPC：渲染器到浏览器进程"
categories: ["pwn"]
topics:
  - "进程模型与 Mojo 消息"
  - "Mojo 反序列化与句柄"
  - "Site Isolation 与 sandbox 策略"
  - "CTF 里常见的裁剪"
signals:
  - "目标含 chrome/renderer 或 .mojom 相关符号"
  - "题面提到 Mojo、IPC、sandbox escape"
  - "二进制里有大量 Component 与 interface 名"
  - "提供了 fuzz harness 或消息注入点"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Chromium 沙箱与 Mojo IPC：渲染器到浏览器进程

> **适用版本**：Chromium 110–14x（2023–2025 构建），以 Linux 的 seccomp-bpf + namespace 沙箱为主；Windows 的 restricted token/job object 与 macOS 的 seatbelt 差异较大，跨平台细节需实测
> **最后更新**：2026-12-10
> **覆盖**：多进程模型与 seccomp 白名单、Mojo 消息与 Pickle 布局、反序列化长度缺陷、句柄权限与传递、Site Isolation 校验点、裁剪题的最小复现路线
> **参考**：Chromium 官方仓库与文档站（sandbox、Mojo 设计文档）、chromium.googlesource.com 的 Mojo 目录、Chromium 安全页、Google Project Zero 博客

**与既有文章的分工**：本文只讲 Chromium 的进程结构、Mojo 消息的字节布局与反序列化、句柄权限与 Site Isolation 校验点，不重复 JS 引擎内部的类型混淆与 JIT 细节——V8 侧见 `pwn-browser-v8.md`，WebKit 侧见 `pwn-browser-jsc.md`。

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

**信号一：符号里出现 mojom 与 Deserialize** — `nm -C`/`strings` 能看到 `Foo::Deserialize`、`Foo_RequestValidator`、`FooProxy::`、`mojo::Message` 这类生成符号，说明附件是裁剪过的 Chromium 组件，攻击面在 IPC 编解码而不是 JS 引擎。看到 `PickleIterator` 基本可以确定题目在考"长度字段与真实数据不一致"。

**信号二：题目给了消息样本或注入点** — 附件含 `.bin`/`.pkl` 消息样本、`--input` 参数，或者 main 里直接调 `Deserialize`/`ParamTraits::Read`，就是把反序列化当输入解析题。此时不必把整条协议啃完，先定位 payload 里第一个与长度相关的 `u32`。

**信号三：题面写 sandbox escape 或"从 renderer 到 browser"** — 说明第一段拿到的只是受限代码执行或 renderer 内任意读写，flag 在 browser 进程、沙箱外的文件系统或另一个进程的地址空间里。要按"renderer 内提权 → 伪造/劫持 IPC → browser 侧执行"两段式拆题。

**信号四：构建产物是 content_shell 或 chrome 且带 patch** — diff 通常只有几行，落在某个 mojom 生成代码或 browser 侧 handler 上。先看 patch 改了哪个函数、删了哪条长度校验，再判断是越界读、类型混淆还是句柄权限提升。

**信号五：有大量 V8 符号但题面不提供 .js** — 可能是 V8 + Mojo 组合题，入口在 renderer 的 JS 层，出口在 IPC 层。先用 `--js-flags`/d8 验证引擎侧可利用性，再回到本文的判断流程确认出口怎么走。

Triage 决策（按序命中即停）：

1. 给了 `.js` 且能跑 d8：先按 `pwn-browser-v8.md` 走引擎侧，本文只在需要出沙箱时接续。
2. 给了消息样本或 `Deserialize` 入口：直奔第 2、3 节，从 Pickle 长度字段做越界读写。
3. 题面提到 handle/directory/file/共享内存：看第 4 节，找"本不该给出"的那个句柄。
4. 只给了 renderer 侧代码与协议：打内存破坏，再伪造消息走第 6 节的复现路线。
5. 附件是完整 chrome 且可启动：先 `--no-sandbox` 确认漏洞本体，再在默认沙箱下重测可达性。

## 核心知识点

六个要点按"先定位进程、再拆消息、最后找跨沙箱路径"排列；每节代码块是可直接改的最小骨架。

### 1. 进程模型：四类进程与 seccomp 白名单

Chromium 至少有四类进程：browser（唯一不沙箱、持有全部文件与网络权限）、renderer（每个 site 一个，跑 Blink/V8）、gpu（命令缓冲与显卡驱动）、utility/network（网络、音频、解码按需拆分）。Linux 上 renderer 的沙箱是 user/mount/pid namespace 加 seccomp-bpf 白名单，文件与网络 fd 由 browser 代持；`open`、`connect`、`execve` 基本返回 EPERM，能用的只有 `read`/`write`/`mmap`/`futex`/`clone` 这一小撮。所以"攻破 renderer"只是拿到受限代码执行，要拿 flag 还得打 browser 进程、打 broker，或者直接打内核。`--no-sandbox` 会关掉整套沙箱，只适合本地定位漏洞本体，不能当作题解结论。

```bash
# ① 确认沙箱真的开着：Seccomp 为 2 表示已上 seccomp-bpf 过滤
grep -i -e Seccomp -e NoNewPrivs /proc/$(pgrep -n chrome)/status
# ② 看命名空间：沙箱进程拥有独立的 mnt/pid/user ns
ls -l /proc/$(pgrep -n chrome)/ns | grep -e mnt -e pid -e user
# ③ 让 renderer 在调试器下启动，比 --no-sandbox 更接近真实场景
chrome --renderer-cmd-prefix='gdb --args' https://example.com/
# ④ 打开 chrome://sandbox 逐进程核对沙箱等级
```

失败分支：在 `--no-sandbox` 下验证成功就收工，远程题所有 `execve`/`open` 全部失败；或把 gpu 进程误当 renderer，`/proc/<pid>/status` 里 Seccomp 字段是 0。

### 2. Mojo 消息：消息头、Pickle payload 与 handles 三块

`mojo::Message` 由三段拼成：固定消息头（version 字段数、name/方法 ordinal、flags、request_id；新版可能再追加 trace_id 或把 interface_id 拆出去）、payload（本质是一个 `base::Pickle`）、handles（`std::vector<mojo::Handle>`，发送时由 Mojo core 转成句柄表项）。payload 与 handles 在内存里完全分离：攻击者能控制 payload 的每个字节，却拿不到 handles 指向的内核对象本体。`base::Pickle` 的读取统一走 `PickleIterator`，`ReadInt`/`ReadString`/`ReadData` 都是先读长度再推进游标，单条消息内本身是边界安全的——问题永远出在调用方拿读出来的长度去做别的事（分配、切片、`memcpy`）。

```cpp
// ① 拼消息：16 字节头 + Pickle payload + 独立 handles
mojo::Message msg = mojo::Message::Create();
msg.mutable_payload()->WriteInt(0x41);                     // 业务字段一
msg.mutable_payload()->WriteString(std::string(64, 'A'));   // [u32 长度][数据]
msg.handles()->push_back(std::move(shm));                   // 句柄单独成列
msg.set_name(0x0000000c);                                    // 方法 ordinal
// ② 解析侧：长度全部来自 payload，调用方若直接相信就越界
base::PickleIterator it(*msg.payload());   // 旧版 API；新版取裸指针+长度
int32_t n = 0; std::string s;
if (!it.ReadInt(&n) || !it.ReadString(&s)) return;
memcpy(dst, s.data(), n);   // ← n 与 s.size() 不一致即越界读/写
```

失败分支：把 Mojo 头当成 Pickle 头来解析，payload 起点错开 16 字节，后面读出的每个长度字段全部错位。

### 3. 反序列化缺陷模式：长度与真实数据不符

mojom 生成的 `Foo_RequestValidator::Deserialize` 是最常见的翻车点，三种模式反复出现：一是长度字段与真实数据量不符（声明 N 个元素，payload 只够 M 个）；二是元素数与数组视图长度不一致（`mojo::ArrayDataView` 报的 size 与背后 buffer 对不上）；三是 span/字节块边界算错（`count * sizeof(T)` 溢出后分配变小，循环仍按 count 写）。本质都是"信任了 payload 里的长度"，没有拿 `payload_num_bytes()` 和实际剩余字节做交叉校验。找漏洞时优先读 `out/*/gen/**/*.mojom*.cc`，而不是手写的 C++。

```cpp
// mojom 生成代码里 Deserialize 的典型形态（示意，字段名以生成文件为准）
bool Foo::Deserialize(base::PickleIterator* it, std::unique_ptr<Foo>* out) {
  uint32_t count = 0;
  if (!it->ReadUint32(&count)) return false;   // ① 攻击者给的元素数
  std::vector<Bar> bars(count);                // ② 直接按 count 分配
  for (uint32_t i = 0; i < count; ++i)         // ③ payload 只够一半就 OOB
    if (!bars[i].Read(it)) return false;
  *out = std::make_unique<Foo>(std::move(bars));
  return true;                                  // 有没有校验 count 与余量？
}
```

失败分支：只 `rg PickleIterator` 找读取点，漏掉生成文件里手写的 `Deserialize`；或校验了 `count` 上界却忘了 `count * size` 的整数溢出。

### 4. 句柄与权限：ScopedHandle 的 Duplicate 与 Transfer

句柄是进程内的 `u32` 索引，跨进程传递必须显式 `Duplicate`（可降权）或 `Transfer`（转移所有权），不能把数值塞进 payload 了事。每个句柄带 rights 掩码：read、write、duplicate、transfer、execute、signal，沙箱进程通常只拿到其中几位。信号（signals）描述的是状态而非权限：可读、可写、对端关闭、配额超限。CTF 里"跨沙箱"的判定标准很朴素——renderer 本来不该持有的句柄（被打开的文件、目录、共享内存）出现在它的句柄表里，或者通过类型混淆把只读句柄当可写句柄用，进而改写 browser 映射的共享内存。

```cpp
// ① Duplicate 时降权：只留 READ，后续写操作必然失败
mojo::ScopedHandle ro;
MojoResult r = shm.Duplicate(MOJO_HANDLE_RIGHT_READ, &ro);
if (r != MOJO_RESULT_OK) return;      // 权限不足会在这里暴露
// ② Transfer：所有权移进 handles，接收端拿到同一个内核对象
msg.handles()->push_back(std::move(ro));
// ③ 接收端取句柄并查询信号（可读/对端关闭/配额超限）
mojo::ScopedHandle in = msg.handles()->at(0).ToScopedHandle();
MojoHandleSignalsState st;
mojo::Handle::QuerySignalsState(in.get(), &st);   // API 名按版本核对
```

失败分支：把 `MojoHandle` 数值直接写进 payload 期望对端解出同一个对象——跨进程后它只是另一个进程的索引，必须走句柄传递。

### 5. Site Isolation：SiteInstance 绑定与导航校验点

Site Isolation 把不同 site 放进不同 renderer：`SiteInstance` 决定进程归属，`RenderFrameHost` 绑定当前文档，`BrowsingInstance` 决定哪些 frame 之间可以互相访问。关键校验在 browser 侧——导航提交前核对 origin 与 `SiteInstance` 是否一致，跨 origin 的 postMessage、文件访问、内存请求还要过 `ChildProcessSecurityPolicy`。校验失败的结果是返回 bad message，严重时直接杀掉 renderer。CTF 常把这套机制简化成一句"跨 origin 读内存"，真实的坑在于找出那个少校验一次的 handler，而不是正面硬刚整个隔离机制。

```cpp
// browser 进程侧检查点（示意；函数名与签名以 content/browser 源码为准）
// ① 提交导航：origin 必须与目标 SiteInstance 匹配
CHECK(new_origin.IsSameOriginWith(site_instance->GetSiteInfo().site_url())
      || IsAllowedCrossSiteTransition(new_origin));
// ② 申请跨 origin 资源：过 ChildProcessSecurityPolicy
if (!policy->CanAccessDataForOrigin(process_id, new_origin))
  return KillRenderer("bad message");   // ③ 失败即 bad message / 杀进程
```

失败分支：以为同进程就能随意读另一个 origin 的堆——多数跨 origin 数据根本不在同一地址空间，先确认两个 frame 是否落在同一 SiteInstance。

### 6. 裁剪复现：content_shell、日志与自建 harness

平台题很少给你完整 chrome。常见裁剪三种：只给 renderer 侧 mojom 绑定加一个小 main；给 `content_shell` 并允许用 `--renderer-cmd-prefix` 起调试器；或者干脆给一份 raw message 文件让人复现。核心思路是把"渲染器收到的字节"变成可重放输入：先用 `--enable-logging=stderr --v=1 --vmodule='mojo*=2'` 打开 IPC 日志，再写几行 harness 直接调 `Deserialize`，最后把构造好的消息喂进去。`chrome://sandbox` 用来确认每个进程的沙箱级别，避免在 `--no-sandbox` 下自欺欺人。

```bash
# ① 只编最小目标：content_shell 与 mojom 绑定单测
gn gen out/ctf --args='is_debug=true dcheck_always_on=true is_component_build=true'
autoninja -C out/ctf content_shell mojo_public_bindings_unittests
# ② 打开 Mojo 日志：每条消息的 ordinal、长度与 payload 十六进制
out/ctf/content_shell --no-sandbox --enable-logging=stderr --v=1 \
    --vmodule='mojo*=2' about:blank
# ③ 自建 harness 把消息直接喂给 Deserialize（非 Chromium 自带工具）
./mojo_replay --message=poc.bin --ordinal=0x0c
```

失败分支：一上来全量编 chrome，几个小时过去还跑不起来；正确做法是只编 `content_shell` 与绑定单测，或把生成代码连 `base` 抠出来单独编译（链接依赖需实测）。

## 攻击链与解题流程

### Step 1：确认进程模型与沙箱状态

**目的**：判断目标是一个进程里的裁剪实现，还是真实的 browser/renderer 多进程，决定"内存破坏"是否为终点。

**命令**：

    pgrep -a chrome | head
    grep -i Seccomp /proc/$(pgrep -n chrome)/status
    ./target --help          # 看是否暴露 --no-sandbox / --renderer-cmd-prefix

**失败分支**：进程数只有一个且带 `--single-process`，说明 renderer 与 browser 同地址空间，"出沙箱"这一步根本不存在，直接改打内存破坏。

### Step 2：定位 IPC 入口与消息格式

**目的**：找到攻击者可控字节进入解析器的位置，确定消息头大小、字段顺序与长度前缀。

**命令**：

    rg -n 'Deserialize|ParamTraits|PickleIterator' src/ out/*/gen --glob '*.cc'
    nm -C ./target | rg -i 'mojom|Deserialize|Message'

**失败分支**：只找到 `Deserialize` 却没找到谁构造 `mojo::Message`，回退到 main 里搜 `Message::Create` 或 `IPC::Channel::ChannelImpl`。

### Step 3：用长度字段做越界读写

**目的**：把"长度与真实数据不符"变成可控 OOB，拿到 renderer 内的任意读或任意写。

**命令**：

    python3 gen_msg.py --count 0x10000 --real 8 > poc.bin
    ./target --input poc.bin   # 配合 ASAN 构建看首个越界点

**失败分支**：长度被 `payload_num_bytes()` 交叉校验过，改打第二个缺陷：数组视图 size 与 buffer 长度不一致，或元素类型大小非 1 导致的乘法溢出。

### Step 4：提权到 browser 进程或获得额外句柄

**目的**：从 renderer 的受限执行走到"能读沙箱外文件"，通常是伪造 IPC 让 browser 侧 handler 替你做事。

**命令**：

    ./target --input poc2.bin --enable-logging=stderr --v=1 2>&1 | rg -i 'bad message|mojo'

**失败分支**：消息被 browser 侧校验拒绝并杀掉 renderer，说明需要先泄露合法消息（ordinal、句柄编号、序列号），重放顺序错误也会触发同样结果。

### Step 5：稳定化并取 flag

**目的**：把一次性 PoC 变成可重复的利用，处理 ASLR、堆布局与消息时序。

**命令**：

    for i in $(seq 1 50); do ./run.sh >/dev/null 2>&1 || echo "fail $i"; done

**失败分支**：成功率低于三成时不要盲调堆风水，先确认是否每次都被 `--no-sandbox` 之外的沙箱策略拦住（`chrome://sandbox` 复核）。

## 常见变体与绕过

- 变体：只给 `base::Pickle` 不给 Mojo 头——直接从 payload 第 0 字节找长度字段，别去找那 16 字节头。
- 变体：走的是 legacy `IPC::ParamTraits<T>::Read` 而非 mojom——校验写在 `ParamTraits` 里，`Read` 返回 false 不代表调用方一定会检查返回值。
- 变体：沙箱压根没开（`--no-sandbox`、`--single-process`）——先数进程，单进程下不存在"出沙箱"，题目考的只是内存破坏。
- 变体：攻击面在 gpu/utility 进程——seccomp 过滤更宽松（要加载驱动、解码媒体），但进程里通常没有 flag，仍要绕回 browser。
- 变体：句柄型漏洞（拿到 Directory 或 FILE 句柄）——不走内存破坏，直接对句柄 `read` 就能拿文件，PoC 会短得反常。
- 变体：题目把 Mojo 换成自定义二进制协议——结构同构，仍按"头 + 长度前缀字段 + 尾部数据"三件套拆。

## 工具与脚本模板

**模板一：拆消息头与 Pickle 字段，打印每个长度及其余量。** 参数 `sys.argv[1]` 是抓到的原始消息文件；`off` 从 16 字节头之后开始，逐字段打印长度与剩余字节，方便一眼看出哪条长度超界。

    # mojo_dump.py：Mojo 消息头 + Pickle 字段遍历
    import struct, sys
    buf = open(sys.argv[1], 'rb').read()
    ver, name, flags, reqid = struct.unpack_from('<IIII', buf, 0)
    print(f'version={ver} ordinal=0x{name:x} flags=0x{flags:x} req={reqid}')
    off = 16
    while off + 4 <= len(buf):
        n = struct.unpack_from('<I', buf, off)[0]
        rest = len(buf) - off - 4
        print(f'[+] off=0x{off:x} len={n} rest={rest}')
        if n > rest:
            print(f'[!] off=0x{off:x} 长度 {n} 超过剩余 {rest}，疑似漏洞点'); break
        off += 4 + ((n + 3) & ~3)

**模板二：只编最小目标并定位题目改过的反序列化点。** `gn gen` 里 `dcheck_always_on=true` 让 CHECK 生效便于定位，`is_component_build=true` 缩短链接时间；`rg` 直接在生成目录里筛出带 `PickleIterator` 的文件。

    gn gen out/ctf --args='is_debug=true dcheck_always_on=true is_component_build=true'
    autoninja -C out/ctf content_shell mojo_public_bindings_unittests
    rg -n 'Deserialize|PickleIterator|ReadUint' out/ctf/gen --glob '*.mojom*.cc' | head -40
    cat poc.bin | ./mojo_replay --deserialize Foo   # mojo_replay 需自建

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 认为打穿 renderer 就结束 | 拿到代码执行后 `open`/`execve` 全 EPERM | renderer 内先做内存读写，再走 IPC/broker 或内核路线出沙箱 |
| 用 `--no-sandbox` 调试后下结论 | 本地能执行命令，远程题全部失败 | 复现改用 `--renderer-cmd-prefix`，保留沙箱只挂调试器 |
| 把 Mojo 头当 Pickle 头解析 | 读出的第一个字段是 version 之类垃圾 | 16 字节消息头不属于 payload，Pickle 从 payload 起算 |
| 把 MojoHandle 数值当指针传 | 对端解出的编号指向别的对象，或直接崩溃 | 句柄必须 `Duplicate`/`Transfer`，跨进程只有句柄表有效 |
| 长度字段直接当元素个数用 | 单元素大小非 1 时越界量被放大数十倍 | 先算 `count * sizeof(T)` 是否溢出，再与剩余字节比对 |
| 只读 C++ 源码不看生成代码 | 校验其实在 `*.mojom.cc` 里，白读半天 | 先 `rg Deserialize out/*/gen` 找生成文件，再回看调用方 |

## 进阶方向

- associated interface 与 sync call：嵌套消息与重入顺序是竞态、UAF 与"校验后又改数据"的温床。
- DataPipe / SharedMemory 的生产者-消费者竞态：两端长度不同步时能读到未初始化内存或越界映射。
- 内核路线出沙箱：seccomp 白名单之外的历史漏网 syscall（io_uring、userfaultfd 等）值得逐版本对照。
- 把 Mojo 拦截层做成 fuzz target：用 libprotobuf-mutator 生成结构合法但长度畸形的消息，比手写 PoC 更快找到生成代码的边界缺陷。
- 对照真实漏洞补丁学习：重点是"补丁多加了哪一条长度比较"，CVE 编号与细节按官方公告核对，不要在题解里硬记编号。

## 参考来源

1. Chromium 源码仓库入口（`mojo/`、`content/`、`sandbox/` 目录与 docs） — https://chromium.googlesource.com/chromium/src/ — 访问于 2026-12-10
2. Mojo 目录（Mojo 与 mojom 的官方说明入口） — https://chromium.googlesource.com/chromium/src/+/main/mojo/ — 访问于 2026-12-10
3. Chromium 设计文档目录（sandbox、security 等文档索引） — https://chromium.googlesource.com/chromium/src/+/main/docs/ — 访问于 2026-12-10
4. Chromium Code Search（查 mojom 生成代码与 `Deserialize` 实现） — https://source.chromium.org/ — 访问于 2026-12-10
5. Chromium 安全页（安全模型、进程隔离与漏洞披露入口） — https://www.chromium.org/Home/chromium-security/ — 访问于 2026-12-10
6. Google Project Zero 博客（浏览器沙箱与 IPC 漏洞分析入口） — https://googleprojectzero.blogspot.com/ — 访问于 2026-12-10
