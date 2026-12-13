---
title: "CTF Pwn - 浏览器 IPC 与沙箱逃逸"
categories: ["pwn"]
topics:
  - "IPDL 协议与消息序列化"
  - "内容进程沙箱与 broker 代理"
  - "反序列化参数校验缺陷"
  - "任意读写原语与提权链"
  - "渲染漏洞与 IPC 的组合"
signals:
  - "题目给出 Firefox/Gecko 源码树或 .xpi，目录里含 *.ipdl"
  - "进程命令行含 --contentproc 或 -childID，存在 parent/content 双进程"
  - "崩溃栈含 mozilla::ipc::、MessageChannel::Dispatch 或 Pickle"
  - "代码里出现 SendXxx/RecvXxx 或 Msg_ 前缀的协议方法"
  - "题目要求从 renderer 逃逸后读取 host 文件或启动进程"
  - "消息参数含 Shmem、FileDescriptor 或 nsTArray 计数"
  - "二进制含 libxul.so 与 IPDL 生成的 IPC 消息表"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 浏览器 IPC 与沙箱逃逸

> **适用版本**：Firefox 102 ESR–128 ESR 的 Gecko IPDL 与内容进程沙箱；Chromium Mojo 仅作结构对照；CTF 简化题以题目自带的裁剪版为准
> **最后更新**：2026-12-13
> **覆盖**：IPDL 协议定义与进程模型、Pickle/ParamTraits 序列化、反序列化校验缺陷、内容进程沙箱与 broker 边界、从消息缺陷到父进程任意读写、渲染漏洞与 IPC 的组合
> **参考**：Firefox IPC 文档、Gecko 沙箱文档、searchfox、mozilla-central、NVD CVE-2019-17026、Chromium 源码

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

### 判读判据

- 看到目录里有 `*.ipdl` → 说明协议定义就在眼前，`parent`/`child` 块决定谁能发哪条消息，先把消息方向画出来。
- 看到进程命令行带 `--contentproc` → 说明跑的是多进程 Firefox，被攻陷的是 content 进程，flag 在 parent 或 host 上。
- 看到崩溃栈含 `mozilla::ipc::MessageChannel::Dispatch` → 说明消息已经过通道进入分发，缺陷在对应 `Recv*` 实现里。
- 看到 `PickleIterator::ReadUInt32` 返回值未检查 → 说明反序列化缺少校验，长度字段可被截断或负数化。
- 看到 `ParamTraits<T>::Read` 只读整数不校验范围 → 说明父进程会信任子进程给的偏移/计数，越界候选。
- 看到消息参数是 `Shmem` → 说明共享内存两端可写，父子对同一缓冲的读写存在 TOCTOU。
- 看到参数是 `FileDescriptor` → 说明句柄会跨进程传递，拿到句柄等于拿到对应文件的读写能力。
- 看到 `nsTArray<T>` 反序列化按 count 分配 → 说明可用超大 count 触发分配失败或整数溢出。
- 看到 `ContentParent`/`GeckoChildProcessHost` → 说明父进程侧管理通道，目标是这里的消息处理函数。
- 看到题目只给一个 socketpair 与 `Msg_*` 常量 → 说明是 IPC 简化题，剥掉了浏览器外壳，直接打反序列化。

### 决策路线

- 看到 `.ipdl` 里某个消息参数是数组或长度 → 优先审这条消息的 `Recv`，这是最省时间的入口。
- 看到 `Shmem` 参数 → 先测"父进程读 size 后子进程改内容"的 TOCTOU，比找堆溢出更快。
- 看到 `FileDescriptor` → 检查是否能传任意 fd（如直接传 `/flag` 的 fd），很多 broker 缺陷就死在这里。
- 看到 `nsTArray` → 直接传 `count = 0xffffffff` 看父进程行为，区分整数溢出与分配失败。
- 看到崩溃栈在 `Pickle` → 先确认是读越界还是写越界，再决定构造长度还是构造内容。
- 看到题目给了 renderer 的任意读写 → 不要急着 ROP，先在父进程找"把指针/长度原样透传"的消息。
- 看到版本号 ≥ 128 → Fission 与 site isolation 已默认开启，跨进程对象更少，攻击面转向 `PBackground`。

### 补测清单（按序执行，命中即止）

1. `grep -rn "sync\|async" *.ipdl` 列出协议方法，标出带 `Shmem`/数组/句柄的参数。
2. 在 `Recv*` 实现里搜 `MOZ_TRY`/`NS_ENSURE_TRUE`，没检查的字段就是候选。
3. 用 `MOZ_LOG=IPC:5` 跑一次正常流程，记录消息顺序与 payload 长度。
4. 构造最小合法消息让父进程回包，确认通道与路由 id 正确。
5. 逐字段污染 payload，观察父进程崩溃点是否落在目标 `Recv`。
6. 若崩溃可复现，把污染字段缩到单字节，确认是长度还是内容导致。

## 核心知识点

### IPDL 协议与进程模型

- IPDL 文件用 `sync protocol PName { ... }` 或 `async protocol` 声明协议，块内 `parent:`/`child:` 分别列出该方法由哪端实现。
- 编译期生成 `PNameParent`/`PNameChild` 两个 C++ 类，以及 `Msg_NameMethod` 消息类，`SendNameMethod`/`RecvNameMethod` 是调用入口。
- `sync` 消息会阻塞发送方直到对端回 `Reply`，`async` 消息只投递；两者在父进程里的分发路径相同，但时序不同。
- 协议可以嵌套（`managed` 子协议），子 actor 的生命周期由父 actor 管理，`Dealloc` 顺序错误是 UAF 的常见来源。
- `PContent` 是 content 进程与 parent 的主协议，文件、网络、剪贴板等特权操作都要经它或它的子协议转交。
- `PBackground` 跑在独立线程，很多存储/IndexedDB 消息走这里，线程模型的差异会影响竞争窗口。
- 消息路由靠 `routing_id`，父进程按 id 找 actor；id 校验缺失时可把消息投给错误 actor，造成类型混淆。
- `MessageChannel` 底层是 `IPC::Channel`（socketpair 或命名管道），消息边界由长度前缀保证。
- `Fission` 之后同源页面也可能在不同 content 进程，跨进程对象减少，但 `PContent` 仍是主要逃逸面。
- CTF 简化题常把 IPDL 生成的代码裁到只剩两三个消息，理解真实结构后可以直接按 `Msg_*` 常量手工拼包。

### 消息序列化与 Pickle

- 消息体是 `Pickle`：4 字节 payload 长度 + 数据区，`PickleIterator` 负责按顺序读，读越界返回 false。
- `ParamTraits<T>` 提供 `Write(Message*, const T&)` 与 `Read(const Message*, PickleIterator*, T*)`，`Read` 返回 bool。
- 调用方必须检查 `Read` 的返回值；只检查部分字段是"截断消息"类漏洞的根源。
- 整数一律按固定宽度小端写入，`int`/`size_t` 的宽度差异在 32/64 位切换时会变成符号扩展问题。
- 字符串与字节数组写成"长度 + 内容"，长度为 0 或超长都要单独测，很多实现只在长度 > 0 时校验。
- `nsTArray<T>` 的序列化会先写 count 再逐个 `Write`；`Read` 时按 count 预留空间，count 未限就是分配放大。
- `Maybe<T>`/`Optional<T>` 先写 1 字节标志，再写值；标志位非法时可能读到未初始化栈。
- `Variant` 先写类型 tag，再按 tag 分发；tag 越界会命中错误分支，是类型混淆的直接入口。
- `Shmem` 参数只传句柄与大小，实际内容在共享内存里，父进程读之前必须重新校验大小。
- `FileDescriptor` 序列化时记录 fd 编号，父进程收到后 `dup` 成自己的 fd，编号可被伪造以指向别的文件。

```cpp
// 依赖：Gecko 源码树；典型的校验缺失 Read 实现
bool ParamTraits<VulnParams>::Read(const Message* msg,
                                   PickleIterator* iter, VulnParams* out)
{
    uint32_t count = 0;
    if (!iter->ReadUInt32(&count))        // 只检查了读成功
        return false;
    out->items.resize(count);             // count 未限, 可控分配
    for (uint32_t i = 0; i < count; ++i)
        if (!iter->ReadUInt64(&out->items[i]))  // 失败时留下未初始化项
            return false;
    return true;
}
```

### 反序列化参数校验缺陷

| 缺陷类型 | 判据 | 后果 |
| --- | --- | --- |
| 计数未限 | `resize(count)` 无上限 | 分配放大/OOM |
| 长度回绕 | `count * sizeof(T)` 溢出 | 小缓冲大循环 |
| 截断消息 | `Read` 失败后继续用字段 | 未初始化数据 |
| tag 越界 | `Variant` 类型标签未校验 | 类型混淆 |
| 句柄伪造 | fd 编号直接 `dup` | 越权文件访问 |
| 路由 id 伪造 | 未校验 `routing_id` | 投递到错误 actor |
| 偏移未校验 | `offset + len` 未检查 | 越界读写共享内存 |

- 最容易被低估的是"读失败后继续执行"：`ReadUInt32` 返回 false 时 `count` 仍是 0，但后续代码可能用另一个未初始化字段。
- 长度字段与内容字段分开读时，如果先分配后读内容，读失败会留下未初始化缓冲区，父进程可能把它当有效数据发回去。
- 有符号/无符号混用是第二个高发点：`int32_t len` 为负时转成 `size_t` 变成超大值。
- `Pickle` 的 4 字节长度前缀本身也可被伪造，超长前缀会让 `PickleIterator` 读到消息边界之外。
- 对齐填充（padding）不参与校验，攻击者可在填充区放数据，某些实现会按结构体整体 `memcpy` 而绕过字段检查。
- `Shmem` 的大小在创建时固定，但父进程若每次按消息里的 `offset/len` 访问，就必须重新做 `offset + len <= size` 检查。
- `FileDescriptor` 的跨进程传递依赖 SCM_RIGHTS，父进程收到 fd 后若不校验类型（目录/普通文件/设备），就能读到不该读的内容。
- 消息大小本身有上限（`IPC::MAX_MESSAGE_SIZE` 一类常量），超过会被通道拒绝，模糊测试时要先探出这个阈值。

### 沙箱与 broker 边界

- content 进程在 Linux 上用 seccomp-bpf + 命名空间限制系统调用，文件访问基本被切断，只能通过 IPC 请求 parent。
- parent 进程持有真实句柄与权限，是"broker"；逃逸的本质是让 parent 替 content 做被禁止的事。
- 文件打开通常走专门的 broker 消息，参数是路径或已解析的 fd；路径穿越与 fd 伪造是两条主线。
- Windows 上 content 进程用受限 token + job object + win32k lockdown，逃逸要拿到 parent 的 token 或绕过 win32k 限制。
- macOS 上用 sandbox profile（`com.apple.security.*`），文件与网络按 entitlement 放行，IPC 是唯一出口。
- 渲染进程被攻陷后，攻击者通常已有任意读写与代码执行，缺的是"高权限句柄"或"parent 的地址空间"。
- 目标选择顺序：先找能返回指针/大小的消息（泄露），再找能原样透传指针的消息（任意读写），最后找能执行命令的 broker。
- 沙箱日志（`dmesg` 的 seccomp audit、macOS 的 sandbox deny）能直接告诉你哪条路被挡住，省去猜。
- 若 parent 也开了沙箱（如 Linux 上的 `MOZ_SANDBOX` 多层），还要再往上打一层 broker 或内核。
- CTF 里常见"只保留 broker 与 content 两个进程"的裁剪版，沙箱规则简化，但消息校验缺陷保留。

### 从消息缺陷到任意读写

- 第一步是把"父进程崩溃"变成"父进程可控读写"：通常靠越界写覆盖相邻对象里的长度/指针字段。
- 父进程的堆是 glibc malloc，与普通用户态 pwn 一致，tcache/fastbin 技巧可复用。
- 若只能越界读，先泄露 libxul 基址与堆地址；IPDL 消息的 reply 常带回对象大小或句柄值，可作为泄露通道。
- 覆盖目标优先选 `MessageChannel` 里的回调表、`nsTArray` 的 `mHdr`（长度与指针），改长度即可获得相对任意读写。
- `Shmem` 的映射区在父进程地址空间里，改父进程持有的 `Shmem` 结构体可让后续消息读写任意地址。
- 拿到任意写后，改 `__free_hook`/`exit_funcs`（glibc 允许时）或 `MessageChannel::mListener` 虚表指针。
- 更稳的是写 parent 的 `environ` 或 GOT（若无 full RELRO），再触发一次 `system`/`execve`。
- 最终目标是执行 `cat /flag` 或把 flag 通过 IPC 回传给 content 进程，后者在 CTF 中更常见。
- 若 parent 有 seccomp 限制 `execve`，改为用 broker 的文件消息读 flag，再经 reply 传回。
- 整个链条要保持 parent 存活，崩溃即失败，因此每次写都要先备份原值。

### 版本差异与 CTF 简化题

- Firefox 57 之后全面多进程，content 进程沙箱逐步收紧；更早版本 content 权限更大，逃逸更容易。
- Firefox 128 ESR 默认 Fission，跨进程 iframe 增多，`PContent` 的 actor 数量与生命周期更复杂。
- `IPC::Channel` 在旧版本用 `base::Pickle`，新版本逐步迁移到 `IPC::Message` 的自有实现，字段布局要按版本核对。
- 旧版本的 `ParamTraits<nsTArray<T>>` 对 count 上限更宽松，新版本加了 `IPC::MAX_ARRAY_LENGTH` 一类检查。
- CTF 简化题通常把 `.ipdl` 编译产物与一个 `main` 拼在一起，用 socketpair 模拟通道，去掉了沙箱与多线程。
- 简化题里 `Msg_*` 常量与 `Pickle` 布局与真实版本一致的概率很高，可以直接复用真实消息结构。
- 真实浏览器题会给完整 Firefox 构建，此时先用 `mach build` 出带符号的 `libxul.so`，再按 `about:buildconfig` 对齐版本。
- 版本号可从 `application.ini`、`about:support` 或二进制里的 `Mozilla/5.0` 字符串读出，先确认再选漏洞。

## 攻击链与解题流程

### Step 1 确认进程模型与协议面

**目的**：确定题目是真实多进程浏览器还是 socketpair 简化版，并列出可发送的消息。

**命令**：

```text
ps -ef | grep -E "firefox|contentproc"
grep -rn "protocol P" --include=*.ipdl .
grep -rn "Msg_" --include=*.h . | head -20
```

**失败分支**：若没有 `.ipdl` 只有二进制，改从字符串表里找 `Msg_` 前缀；若进程只有单个，说明是简化题，直接从 `main` 里的通道读取循环入手。

### Step 2 建立合法消息基线

**目的**：先让父进程正常处理一条消息并回包，确认路由 id、消息类型与长度前缀都对。

**命令**：

```python
import socket, struct
a, b = socket.socketpair()
# 简化题常见布局: [u32 total_len][u32 msg_type][payload...]
def send(sock, mtype, payload):
    body = struct.pack("<I", mtype) + payload
    sock.sendall(struct.pack("<I", len(body)) + body)
send(a, 0x1001, struct.pack("<I", 8))
print("reply", b.recv(64).hex())
```

**失败分支**：若父进程无响应，检查长度前缀是否包含自身；若回包是错误码，说明消息类型对但字段校验失败，按源码逐字段对齐。

### Step 3 定位未校验字段

**目的**：从协议参数里筛出被父进程直接信任的长度、计数、偏移或句柄。

**命令**：

```text
grep -rn "ReadUInt32\|ReadUInt64\|ReadBytes" --include=*.cpp .
grep -rn "resize(\|new .*\[" --include=*.cpp . | head -30
```

**失败分支**：若字段都检查了返回值，转向 `Shmem` 的 TOCTOU 或 `FileDescriptor` 伪造；若代码是编译产物，用崩溃反馈反推哪个字段参与了下标计算。

### Step 4 放大为父进程越界

**目的**：把"字段被接受"变成"父进程堆越界读写"，并确认落在哪个分配器。

**命令**：

```text
gdb -q -p $(pgrep -f contentproc | head -1)
# 或对 parent 进程
gdb -q ./firefox -ex 'b mozilla::ipc::MessageChannel::Dispatch'
```

**失败分支**：若断点打不到，说明符号被裁，改用 ASan 构建或 `MOZ_LOG=IPC:5` 观察消息流；若越界不崩，说明落在 padding，换 count 档位。

### Step 5 兑现任意写并回传 flag

**目的**：把越界升级为可控写，执行读文件操作并把结果通过 IPC 回传，保持父进程存活。

**命令**：

```text
cat /proc/$(pgrep -f contentproc | head -1)/maps | head
# content 侧收 reply
python3 -c "import socket; print('recv')"
```

**失败分支**：若写 `__free_hook` 后 abort，说明 glibc 版本不匹配，改 `exit_funcs` 或 `MessageChannel` 回调；若 `execve` 被 seccomp 拦截，改用 broker 文件消息读 flag。

## 常见变体与绕过

- **计数放大**：`resize(count)` 无上限；判据是父进程 RSS 暴涨后 OOM，而非崩溃。
- **长度回绕**：`count * sizeof(T)` 32 位溢出；判据是分配成功但循环写到缓冲区之外，ASan 报 heap-buffer-overflow。
- **截断消息**：`Read` 失败仍继续；判据是父进程用了固定值（如 0 或栈残留）而非攻击者给的值。
- **Shmem TOCTOU**：父进程先读 size 再读内容；判据是两次读之间改共享内存能改变父进程行为。
- **fd 伪造**：`FileDescriptor` 编号指向别的 fd；判据是父进程读到与请求路径无关的内容。
- **路由 id 混淆**：消息投给错误 actor；判据是崩溃栈里的 actor 类型与消息类型不匹配。
- **Variant tag 越界**：tag 超枚举范围；判据是命中默认分支后调用未初始化函数指针。
- **嵌套 actor 生命周期**：`Dealloc` 后仍发消息；判据是 UAF 报告中的对象地址等于刚释放的 actor。
- **同步消息死锁绕过**：用 async 消息代替 sync 触发同一路径；判据是原本超时的请求立即返回。
- **简化题长度前缀伪造**：前缀大于实际数据；判据是 `PickleIterator` 读到相邻消息内容。

## 工具与脚本模板

- `searchfox.org`：按符号跨版本检索 Gecko 源码，查 `Recv*` 与 `ParamTraits` 最快。
- `mach build`：构建带符号的 Firefox，`ac_add_options --enable-debug` 保留断言。
- `ac_add_options --enable-address-sanitizer`：ASan 构建，直接给越界报告。
- `MOZ_LOG=IPC:5`：打印消息收发与长度，观察正常流量基线。
- `about:support` / `about:buildconfig`：确认版本、构建选项与沙箱状态。
- `rr record`：记录回放多进程执行，适合复现时序相关的 IPC 缺陷。
- `gdb` + `pwndbg`：断在 `MessageChannel::Dispatch`，按 `routing_id` 过滤。
- `xpcshell`：跑 JS 层协议测试，快速构造消息而不启动完整浏览器。
- `mach gtest`：跑 Gecko 单元测试，可加自定义 IPC 用例。
- `strace -f -e trace=sendmsg,recvmsg`：看 socketpair 上的真实消息边界与 SCM_RIGHTS。
- `ss -xap`：列出 Unix socket 与持有进程，确认 content 与 parent 的通道。
- `capstone`/`pwntools`：拼 `Pickle` 与 `Msg_*` 常量，批量试字段。
- `sandbox-exec`（macOS）/ `dmesg | grep seccomp`：确认沙箱拒绝点，判断哪条 broker 路径可用。

```python
# 依赖：仅标准库；按 Pickle 布局拼一条带超长 count 的消息
import struct, socket

def pickle_u32(v):  return struct.pack("<I", v)
def pickle_u64(v):  return struct.pack("<Q", v)

def msg(mtype, payload):
    body = pickle_u32(mtype) + payload
    return pickle_u32(len(body)) + body

payload = pickle_u32(0xffffffff) + pickle_u64(0x4141414141414141)
pkt = msg(0x1001, payload)
a, b = socket.socketpair()
a.sendall(pkt)
print("sent", len(pkt), "bytes; parent should reject or die")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 父进程无响应 | 长度前缀含或不含自身算错 | 对照 `Message` 头定义重算，先用最小 payload 验证 |
| 断点打不到 `Recv` | 符号被裁或走了另一条协议 | 用 `MOZ_LOG=IPC:5` 先确认消息类型 |
| 越界不崩 | 落在同页 padding 或分配被对齐放大 | 调整 count 让跨页，或换字段 |
| `Shmem` 改内容无效 | 父进程已拷贝到私有缓冲 | 改在父进程读之前，或用 `FileDescriptor` 路线 |
| 写 hook 后 abort | glibc 版本校验 `__free_hook` | 改 `exit_funcs` 或虚表指针 |
| content 进程先被沙箱杀 | 触发了 seccomp 拦截 | 只用 IPC 通道，不在 content 里直接 syscall |
| 简化题崩溃点与源码对不上 | 编译优化改变了字段顺序 | 用 `-O0` 重建或按反汇编对齐 |

- 验证：父进程收到消息后进入目标 `Recv` 函数（断点命中），才算消息构造正确。
- 验证：ASan 报告中的越界长度与构造的 count 差值吻合，才算原语可控。
- 验证：父进程在利用后仍能响应后续消息，才算没有把 broker 打死。
- 验证：同一 PoC 在干净快照上重跑 3 次成功率 100%，才算稳定。
- 验证：content 进程收到的 reply 里包含正确 flag 内容，才算收尾合格。

## 进阶方向

- 为裁剪版 IPDL 写一个只保留 `Shmem` 参数的协议，量化 TOCTOU 窗口与可利用条件。
- 比较 Firefox 102 与 128 的 `ParamTraits<nsTArray<T>>`，找出仍可绕过的 count 上限检查。
- 在 ASan 构建上跑一遍 `mach gtest` 的 IPC 用例，统计哪些消息缺少返回值检查。
- 研究 `FileDescriptor` 传递路径，验证能否用目录 fd 或设备 fd 绕过 broker 的路径白名单。
- 用 `rr` 记录一次完整的 renderer 崩溃到 parent 越界，分析跨进程时序对利用的影响。
- 对比 Chromium Mojo 的 `StructTraits` 校验与 Gecko `ParamTraits`，总结两类框架的共性缺陷。
- 设计一个"只能越界读"的简化题，验证仅靠 reply 泄露能否完成完整利用。

## 参考来源

- Firefox IPC 文档（IPDL 与消息机制）——https://firefox-source-docs.mozilla.org/ipc/ （访问于 2026-12-13）
- Gecko 沙箱文档（content 进程限制与 broker）——https://firefox-source-docs.mozilla.org/security/sandbox/ （访问于 2026-12-13）
- searchfox 代码检索——https://searchfox.org/ （访问于 2026-12-13）
- mozilla-central 源码仓库——https://hg.mozilla.org/mozilla-central/ （访问于 2026-12-13）
- Gecko 源码 GitHub 镜像——https://github.com/mozilla/gecko-dev （访问于 2026-12-13）
- Mozilla 安全沙箱 wiki——https://wiki.mozilla.org/Security/Sandbox （访问于 2026-12-13）
- NVD：CVE-2019-17026（Firefox IonMonkey 类型混淆）——https://nvd.nist.gov/vuln/detail/CVE-2019-17026 （访问于 2026-12-13）
- Chromium 源码（Mojo IPC 对照）——https://chromium.googlesource.com/chromium/src/ （访问于 2026-12-13）
