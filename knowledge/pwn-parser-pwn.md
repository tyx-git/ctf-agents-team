---
title: CTF Pwn - 解析器与协议输入面
categories: ["pwn"]
topics:
  - parser pwn
  - file format
  - protocol parsing
  - integer overflow
  - length field
  - heap feng shui
  - fuzzing
signals:
  - parse
  - chunk
  - length
  - header
  - fread
  - recv
  - memcpy
  - protocol
  - file format
load_when: 题目接收文件、压缩包、图片或自定义协议报文，解析逻辑由长度/索引字段驱动，需要在解析路径上构造越界读写或控制流劫持。
---

# CTF Pwn - 解析器与协议输入面

> **适用版本**: glibc 2.31–2.41, gcc 9–13, AFL++ 4.x, ASAN/Clang 14+
> **最后更新**: 2026-11-28
> **覆盖**: 文件格式与网络协议解析、长度/整数缺陷、短读与状态机、堆风水、从崩溃到利用、模糊测试定位
> **参考**: ctf-wiki 整数溢出, AFL++/ASAN 文档, OSS-Fuzz, PNG 规范, Project Zero 解析器漏洞文章

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [解析器攻击面](#解析器攻击面)
  - [长度字段与整数缺陷](#长度字段与整数缺陷)
  - [边界、短读与循环](#边界短读与循环)
  - [状态机与分片输入](#状态机与分片输入)
  - [堆风水与解析节奏](#堆风水与解析节奏)
  - [从崩溃到利用](#从崩溃到利用)
  - [典型题型拆解](#典型题型拆解)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

解析器题的特征是“输入不是直接进栈，而是先被拆成结构”。题目会给你一个文件格式、一个 `load`/`parse` 菜单、一个监听端口的服务，或者一段“先读 4 字节长度再读内容”的逻辑。漏洞通常不在 `memcpy` 本身，而在“长度从哪来、边界怎么算、失败路径怎么清理”。

五分钟内做完：

1. 抓输入格式：`file`、`xxd`、协议交互；看魔数、字段顺序、是否有校验和。
2. 找长度字段：所有进入 `malloc`、`memcpy`、`read`、循环上界的整数。
3. 看失败路径：解析到一半出错时，已分配的对象是否释放、指针是否置空。
4. 看索引字段：`table[i]`、`chunk_id`、`type` 是否校验上界。
5. 决定战场：栈溢出（简单）→ 堆越界（主流）→ 逻辑越权（无内存破坏）。

| 观察到的现象 | 推断 | 下一步 |
|---|---|---|
| 输入前 4 字节是长度 | 长度可控 | 试超大/负数/回绕值 |
| `malloc(len + 1)` | 加法溢出 | 找 `len = SIZE_MAX` 附近的值 |
| `fread(buf, 1, len, fp)` 忽略返回值 | 短读后使用未初始化内存 | 截断文件制造部分初始化 |
| 解析循环按 `count` 迭代 | 计数与缓冲区不匹配 | 令 `count` 大于实际元素数 |
| 有 `type` 字段分发不同结构 | 类型混淆风险 | 用 A 类型写入、B 类型读取 |
| 失败时直接 `return` 不清理 | 内存泄漏/悬挂指针 | 重复失败触发 OOM 或 UAF |
| 服务 fork 处理连接 | 每次连接独立堆 | 多连接堆风水 |
| 有校验和/CRC | 需先通过校验 | 用合法样本改字段并重算 |

## 核心知识点

### 解析器攻击面

按输入来源分三类：

1. **文件格式**：PNG/JPEG/GIF、PDF、ELF、gzip/zlib、ZIP、自定义二进制。字段有长度、偏移、数量、类型；解析器常做“读头 → 按长度分配 → 读体 → 校验”。
2. **网络协议**：HTTP 头、DNS 报文、Redis 风格文本协议、WebSocket 帧、自定义 TLV。特点是分片到达、长度前缀、状态机。
3. **文本/配置**：INI/JSON/YAML、命令行参数、路径解析。漏洞多在递归深度、转义、路径拼接。

攻击面不是“哪个函数有 bug”，而是“哪些字段决定了后续内存操作”。把每个字段标注为：控制长度、控制偏移、控制类型、控制数量。四类字段各自对应一种利用方向。

### 长度字段与整数缺陷

最常见的五类整数问题：

| 形态 | 代码模式 | 后果 |
|---|---|---|
| 加法回绕 | `malloc(len + 1)`，`len = SIZE_MAX` | 分配 0 字节，后续写溢出 |
| 乘法溢出 | `malloc(n * size)` | 小分配配大循环 |
| 截断 | `uint16_t l = ntohl(x)` 后当 32 位用 | 长度变小/变大不一致 |
| 符号扩展 | `int len = (int)be32(...)`，负数通过 `> 0` 检查 | 负长度转 `size_t` 变巨大 |
| 有符号比较 | `if (len < MAX)` 但 `len` 是 `int`，`-1 < MAX` 成立 | 绕过上限 |

利用套路：让“分配大小”与“写入长度”来自同一个字段的不同解释。例如分配用截断后的 16 位，写入用原始 32 位；或分配 `len+1` 回绕成 0，`malloc(0)` 返回最小 chunk，随后 `memcpy(dst, src, len)` 写穿整个堆。

```c
uint32_t len = be32(buf);
char *p = malloc(len + 1);   // len = 0xffffffff -> malloc(0)
read(fd, p, len);            // 写 4GB，立即崩溃/可控溢出
```

### 边界、短读与循环

短读是解析器题的高频温床：`fread`/`recv` 返回实际字节数，但代码假设读满。

```c
fread(hdr, 1, 8, fp);        // 文件只有 3 字节也继续
uint32_t n = hdr->count;     // 未初始化字段被当成计数
for (uint32_t i = 0; i < n; i++)
    read_item(fp);           // 越界读或无限循环
```

另一类是“循环内按元素长度前进”，元素长度为 0 时死循环，或长度为负时指针回退。解析器还常犯“先读长度再减 1 作为索引”的 off-by-one。

处理办法：构造截断文件、零长度元素、超大计数，观察程序是崩溃、挂起还是静默越界。

### 状态机与分片输入

网络协议题把一次报文拆成多次 `recv`，解析器维护状态（当前字段、已读字节、缓冲区）。缺陷：

- 跨分片时长度字段被覆盖；
- 状态未重置，第二次请求复用第一次的缓冲区；
- 分片边界与字段边界不对齐，导致“半截长度”被解释；
- 并发连接共享全局解析状态。

利用时用“慢速发送”控制每次 `recv` 的内容，把长度字段与数据分到不同包里，制造检查与使用不一致。

### 堆风水与解析节奏

解析器通常按输入顺序分配对象，这给了攻击者对堆布局的强控制。基本节奏：

1. 先分配若干“填充”对象，把 tcache/fastbin 清空或填满；
2. 触发一次释放，把目标 chunk 放进对应 bin；
3. 用解析器自己的分配（如读入字符串、建节点）重占该 chunk；
4. 越界写落在相邻对象的元数据/函数指针上。

对象大小由输入字段控制时，可以精确选择 tcache bin。注意 glibc 2.31+ 的 tcache 计数、2.32+ 的 safe-linking、2.34+ 的 hook 移除；解析器题常给 2.31/2.35 镜像，先确认版本。

### 从崩溃到利用

没有源码时，先用模糊测试找崩溃点：

```bash
afl-fuzz -i seeds/ -o out/ -- ./parser @@
```

ASAN 报告会给出“读/写越界多少字节、在哪个函数、对象多大”。拿到崩溃样本后做三件事：

1. 最小化（`afl-tmin`/手工），确认触发字段；
2. 判断是读还是写、偏移是否可控；
3. 把“可控偏移 + 可控值”升级成任意读写：常见路径是覆写相邻对象的长度/指针，再借 `show`/`free` 放大。

若只有越界读，先做信息泄露（heap/libc/stack），再找第二个写点。

### 典型题型拆解

- **图片解析器**：改宽高字段触发按行缓冲溢出；改 chunk 长度触发 `memcpy` 越界；CRC 必须重算。
- **压缩包解析**：文件名长度、解压后大小、嵌套 ZIP；路径穿越与解压炸弹是逻辑分支。
- **协议服务**：长度前缀 + 类型分发；用多连接做堆风水，fork 模式下每连接独立地址空间。
- **序列化格式**：字段 tag + 长度；重复字段覆盖、嵌套深度、类型混淆。

## 攻击链与解题流程

### Step 1：还原输入格式

用 `xxd`、`binwalk`、协议抓包还原字段。写一个最小合法样本，确认程序能解析；后续所有变异都基于它。

### Step 2：定位长度与索引

在 IDA/Ghidra 里搜 `malloc`、`memcpy`、`read`、`atoi` 的交叉引用；把每个字段与内存操作对应起来。重点标记“同一个字段被解释两次”的位置。

### Step 3：构造边界输入

按顺序试：0、1、最大值、最大值-1、负数、刚好超过缓冲区、截断文件、零长度元素。用 `gdb` 在分配/拷贝处下断点，记录参数。

### Step 4：升级为越界读写

让分配大小与写入长度不一致；或让索引越过数组边界落到相邻对象的指针字段。目标是“写一个可控值到可控地址”。

### Step 5：堆布局与泄露

用解析器自身的分配节奏做风水；先泄露 heap/libc，再覆写 tcache fd、对象函数指针或返回地址。解析器题常没有 `show`，泄露要靠“回显解析结果”或错误信息。

### Step 6：远程与稳定性

远程可能限制连接数/超时；脚本要能在一次连接内完成布局。分片协议题注意 `send` 的边界与 `sleep`，确保服务端按预期切分。

## 常见变体与绕过

- **校验和/CRC 保护**：改字段后重算 CRC；若 CRC 也参与长度计算，先算清依赖顺序。
- **压缩/加密层**：先解压再解析，漏洞在解压后的结构；注意解压炸弹与递归。
- **多线程解析**：每个连接一个线程，堆共享，竞态与解析缺陷叠加。
- **递归/嵌套**：深度未限制导致栈溢出；或递归释放导致 UAF。
- **错误处理路径**：解析失败后 `free` 部分对象但保留指针，下一次请求复用。
- **整数提升**：`uint8_t` 提升为 `int` 后参与比较，负数判断失效。

## 工具与脚本模板

```bash
# 1. 文件识别与结构
file sample.bin
xxd -l 256 sample.bin
binwalk sample.bin
pngcheck -v sample.png

# 2. 模糊测试
afl-fuzz -i seeds/ -o out/ -m none -- ./parser @@
afl-tmin -i out/default/crashes/id:000000* -o min.bin -- ./parser @@

# 3. ASAN 构建
clang -fsanitize=address -g -O1 parser.c -o parser_asan
./parser_asan crash.bin
```

```python
# 4. 构造长度前缀协议报文
import struct, socket
def pkt(kind, payload, length=None):
    if length is None:
        length = len(payload)
    return struct.pack('>II', kind, length) + payload

s = socket.create_connection(('127.0.0.1', 1337))
s.sendall(pkt(1, b'A' * 16))
print(s.recv(1024))
```

```python
# 5. 变异样本并重算 CRC（以 PNG IHDR 为例）
import zlib, struct
def png_chunk(tag, data):
    return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)

ihdr = struct.pack('>IIBBBBB', 0x10000, 0x10000, 8, 2, 0, 0, 0)  # 超大宽高
open('evil.png', 'wb').write(b'\x89PNG\r\n\x1a\n' + png_chunk(b'IHDR', ihdr))
```

```c
/* 6. 安全与不安全解析的对照 */
uint32_t n = be32(p);
if (n > MAX_ITEMS) return -1;          // 先校验
item_t *arr = calloc(n, sizeof(*arr)); // 溢出安全：calloc 检查乘法
if (!arr) return -1;
for (uint32_t i = 0; i < n; i++)
    if (read_item(&arr[i]) < 0) goto fail;  // 失败清理
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `malloc` 返回极小 chunk 后崩溃 | 加法/乘法回绕 | 用 `SIZE_MAX` 附近值，先算分配表达式 |
| 崩溃在 `memcpy` 但长度不可控 | 源/目的偏移由索引决定 | 找索引字段，令其越过数组 |
| 程序挂起不崩溃 | 零长度元素导致死循环 | 加超时，改长度为 1/超大 |
| 改完字段 CRC 报错 | 校验和覆盖了该字段 | 重算 CRC，注意字节序与覆盖范围 |
| ASAN 只报越界读 | 缺写原语 | 先泄露，再找第二个写点/类型混淆 |
| 本地堆布局稳定远程不稳 | libc/启动环境影响 | 用题目镜像，固定分配顺序 |
| 协议解析卡住 | 分片边界与预期不符 | 抓包对照，调整 `send` 切分 |
| fork 服务堆地址每次不同 | ASLR + 每连接新进程 | 同连接内完成泄露与利用 |

验证顺序：合法样本能跑通 → 单字段变异能复现崩溃 → 最小化样本 → 本地升级为读写 → 远程一次完成。

## 进阶方向

- 针对解析器的定向模糊测试：字典 + 结构感知变异。
- 与内核/浏览器解析器结合（PDF、字体、图片解码）的公开漏洞研究。
- 用符号执行（angr）对解析分支做可达性分析。
- 内存分配器差异（musl/jemalloc）下的解析器堆布局。
- 协议状态机的形式化建模与自动利用生成。

## 参考来源

- [ctf-wiki 整数溢出](https://ctf-wiki.org/pwn/linux/user-mode/integeroverflow/introduction/) — 访问于 2026-11-28
- [AFL++](https://github.com/AFLplusplus/AFLplusplus) — 访问于 2026-11-28
- [Clang AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html) — 访问于 2026-11-28
- [OSS-Fuzz](https://github.com/google/oss-fuzz) — 访问于 2026-11-28
- [PNG Specification (W3C)](https://www.w3.org/TR/png/) — 访问于 2026-11-28
- [Project Zero Blog](https://googleprojectzero.blogspot.com/) — 访问于 2026-11-28
- [pwntools 文档](https://docs.pwntools.com/en/stable/) — 访问于 2026-11-28
- [how2heap](https://github.com/shellphish/how2heap) — 访问于 2026-11-28
