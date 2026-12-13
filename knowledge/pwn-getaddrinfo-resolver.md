---
title: "CTF Pwn - getaddrinfo 与解析器栈攻击面"
categories: ["pwn"]
topics:
  - "glibc 解析器调用链与配置读取"
  - "resolv.conf 与 nsswitch 信任边界"
  - "DNS 响应解析的边界缺陷"
  - "利用原语与加固"
signals:
  - "目标程序调用 getaddrinfo/gethostbyname 且查询名可控"
  - "存在可控的 resolv.conf、nsswitch.conf 或 hosts 文件"
  - "崩溃栈落在 res_*/ns_*/gaih_* 系列符号"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - getaddrinfo 与解析器栈攻击面

> **适用版本**：glibc 2.17–2.40（重点 2.26+ 的 `__resolv_context` 缓存与 2.34+ 的符号合并）、musl 1.2.x 作对照
> **最后更新**：2026-12-10
> **覆盖**：调用链与 NSS 派发、解析器配置信任边界、DNS 报文解析的边界处理、已知缺陷族、可控应答的利用原语、加固与验证手段
> **参考**：GNU C Library Manual（Name Service Switch、Resolver）、RFC 1035、RFC 6891、glibc 源码 `resolv/` 与 `nss/`、musl libc 网络子系统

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

先立四条判读：

- 程序一旦把**主机名**当输入，问题就从"字符串处理"升级成"网络协议解析"，崩溃点通常不在业务代码里，而在 `libc`/`libresolv` 内部。
- 解析结果有两个不可信来源：**本地配置**与**远端应答**，任何一个可控都等价于拿到一条内存破坏入口，先分清是哪一侧。
- 看见 `res_*`/`ns_*`/`gaih_*` 帧时先别急着写栈溢出，先确认是**读配置阶段**崩的还是**解应答阶段**崩的，两者利用路线完全不同。
- 优先级判断：先找"能改配置"的入口，再找"能造应答"的入口；前者不依赖网络、复现成本最低，且往往能绕过按报文长度做的全部校验。

逐信号判读：

- 看到 `getaddrinfo`/`gethostbyname` 被调用且名字可控，说明攻击面在 NSS 派发层，下一步在 `gaih_inet` 与 `ns_name_uncompress` 下断点，确认名字最终流向 `files` 还是 `dns`。
- 看到 `/etc/resolv.conf`、`/etc/nsswitch.conf`、`/etc/hosts` 可写或来自挂载卷，说明能改变"问谁"和"怎么问"，下一步先 dump 这三份文件的实际内容，再决定是伪造应答还是直接伪造文件。
- 看到 `RES_OPTIONS`、`LOCALDOMAIN`、`HOSTALIASES` 出现在环境变量或容器编排配置里，说明解析器行为可被环境劫持，下一步用 `env -i` 逐个隔离变量，确认哪一个真正生效。
- 看到崩溃栈落在 `ns_name_uncompress`/`ns_name_skip`，说明问题在应答解析而非查询构造，下一步抓一份原始报文逐字节回放，先定位是长度字段还是压缩指针。
- 看到崩溃栈落在 `__nss_hostname_digits_dots`，说明输入被误判成点分十进制，下一步检查是否有前导零、`%scope` 或进制前缀让它走进了错误分支。
- 看到 `ERANGE` 或 `EAI_*` 返回值被调用方当成缓冲长度使用，说明缓冲协商逻辑本身有缺陷，下一步核对 `buflen` 的来源与加倍重试的上界。
- 看到同一输入在容器内外表现不一致，说明配置或 libc 版本不同，下一步以容器内 `mount`、`ldd`、`getconf` 的实际输出为准，不要用宿主机的结论外推。

## 核心知识点

### 1. 调用链：从 `getaddrinfo` 到 `send_dns_query`

`getaddrinfo` 先做名字分类，纯数字点分串在 `__nss_hostname_digits_dots` 里就地解出地址，不产生任何网络流量；只有被判定为"真名字"的输入才会进入 NSS。

```
getaddrinfo
  └─ gaih_inet                     组装 hints、选 AF、处理 AI_ADDRCONFIG
      ├─ __nss_hostname_digits_dots   纯数字/点分串短路
      ├─ __nss_lookup_function        按 nsswitch.conf 的 hosts: 选后端
      │    ├─ files → /etc/hosts
      │    └─ dns   → _nss_dns_gethostbyname_r
      └─ res_search → __res_context_query → send_dns_query
                          └─ 按 search 列表拼后缀，逐个重试
```

- `gethostbyname` 是旧接口，内部走 `gethostbyname_r`，与 `getaddrinfo` **复用同一套 `res` 上下文**，两条路径读配置与解应答的代码是同一份。
- `res_search` 负责按 `search` 列表逐个拼接后缀并重试，直到满足 `ndots` 阈值或候选耗尽；`res_query` 只发一次，不做任何后缀扩展。
- 后端选择由 `nsswitch.conf` 的 `hosts:` 行决定，`files dns` 与 `dns files` 的顺序差异会改变"先落文件还是先落网络"，也就改变了先被触发的是哪一类解析器。
- `gaih_inet` 会先按 `hints.ai_family` 决定问 A 还是 AAAA，`AF_UNSPEC` 时两条都问；这个选择发生在任何配置读取之前，输入里的 family 字段决定了攻击者能挑哪一段应答。
- 纯数字短路的边界很窄：带前导零、带 `%eth0` 作用域、含任何非十进制字符的串都会退回 DNS 路径，这条边界本身就是绕过手段。
- 数字判定失败不等于"名字合法"：长度、字符集、结尾的点会被单独处理，末尾带点表示绝对名字，会跳过 `search` 后缀拼接，这是绕过拼接路径最省事的写法。
- `__nss_lookup_function` 是动态派发点，后端以共享对象形式按需加载；首次加载走 `dlopen` 语义，若配置里写了不存在的后端名，错误路径本身也可能被做成信息泄露。
- 解析结果在 `gaih_inet` 里还要再过一次地址过滤（如 `AI_ADDRCONFIG` 下的本地网卡匹配），这一步是"解析成功但返回空"的常见来源，别误判成解析失败。
- 整条链上没有任何一处会把"应答里的名字"与"查询的名字"做长度或内容比对，`CNAME` 链可以合法地把解析引到一个完全不同的名字上。

### 2. 配置信任：五份输入决定解析器行为

解析器的输入首先是文件与环境变量，其次才是网络；把这一层摸清，等于提前知道所有后续构造的生效条件。

- `/etc/resolv.conf` 决定"问谁"与"怎么问"：`nameserver` 给上游地址，`search` 给后缀列表，`options` 里的 `ndots`、`timeout`、`attempts`、`rotate`、`edns0`、`trust-ad`、`use-vc` 会逐项改变报文形态与重试路径。
- `/etc/nsswitch.conf` 决定"谁先被问"：`hosts: files dns` 与 `hosts: files mdns4_minimal [NOTFOUND=return] dns` 在动作语义上等价于不同的控制流，`[NOTFOUND=return]` 会让后端提前返回、跳过后续后端。
- `/etc/hosts` 是另一条完全绕过网络的路径：能写这个文件就不必碰 DNS 协议，攻击面从"报文解析"退化成"按行切分的文本解析"。
- 环境变量优先级高于文件：`LOCALDOMAIN` 覆盖 `search`，`RES_OPTIONS` 追加到 `options`，`HOSTALIASES` 指向一份"别名到真名"的映射文件，且只对不含点的名字生效。
- 读取时机是关键：`res_init` 只在**首次调用**时读配置，之后由 `__resolv_context` 缓存（glibc 2.26 起）。进程起来之后再改 `resolv.conf` 通常无效，必须重开进程或显式 `res_ninit` 重建上下文。
- 容器场景里这些文件常来自挂载卷或镜像层，权限模型与宿主机不一致，"看起来只读"的路径实际可能可写，必须以容器内 `ls -l` 与 `mount` 的结果为准。
- 这些选项在内存里落在 `struct __res_state` 上：`options` 是 `RES_*` 位掩码，`retrans` 对应 `timeout`，`retry` 对应 `attempts`，`_u._ext.nsaddrs` 存多个 `nameserver` 的地址；能写到这块结构就等于一次性改掉全部解析行为，比逐份改文件更彻底。
- 位掩码与字符串选项是两套入口：文件里的 `options` 行与环境里的 `RES_OPTIONS` 都要先过 `res_setoptions` 转成掩码，转换失败只报一次警告而不阻断，写错的选项会被静默忽略，这也是"配置改了却没效果"的常见来源。
- `options ndots:N` 决定"先当绝对名还是先拼后缀"：`ndots` 越大越倾向先拼 `search`，直接放大了拼接路径的可利用性，改一个数字就能改变攻击面。
- `timeout` 与 `attempts` 控制重试：多次重试意味着同一份应答缓冲被反复复用，长度错配的窗口随重试次数线性增长。
- `rotate` 在多个 `nameserver` 之间轮换，只有一台上游可控时命中率会退化成 1/N，实战里通常先把列表压到一台再构造。
- `use-vc` 强制 TCP，报文上限与 UDP 完全不同；同一份畸形应答在 UDP 下被截断、在 TCP 下完整抵达，这个差异本身就是最好的判据。
- `nameserver` 允许 `127.0.0.1` 与 IPv6 字面量，后者会走带 `%scope` 的解析分支，接口名与地址的拼接逻辑和 IPv4 完全不同。
- 配置文件按行解析，行长上限（传统 512 字节）是另一条溢出边界，超长行会被静默截断而不是报错，容易让人误以为"配置写进去了"。
- 若 `/etc/resolv.conf` 不存在，解析器会退回内置默认值——"文件不存在"不等于"没有上游"，这一点在精简镜像里极易误判。

### 3. 应答解析的边界：`ns_name_uncompress` 与标签处理

DNS 名字是"长度字节 + 标签"的递归结构，压缩指针允许回跳到报文任意偏移，这是整条解析链最脆弱的地方。

- `ns_name_uncompress` 逐标签复制并跟随压缩指针；正常情况下每次回跳都应指向**更靠前**的偏移，若实现只做次数上限而没做偏移单调性校验，构造指向自身或互相指向的两个指针即可让循环无法收敛，同时把标签内容不断写进目标缓冲。
- 压缩指针的偏移只需小于报文总长就会被接受，很多实现并不校验"必须小于当前读取位置"，于是可以指向**后面**的字节，形成前向引用式的自指结构。
- 回跳循环本身不一定立刻崩，真正的写越界常发生在**累积展开长度超过 255 字节**时：报文里每个标签都合法（长度 ≤ `0x3F`），但展开后总长远超调用方给的缓冲。
- 展开缓冲常见写法是栈上的定长数组（`NS_MAXCDNAME` 尺度），越界写因此直接落在栈上而不是堆，覆盖目标通常是同函数的局部指针与返回地址。
- `ns_name_skip` 只跳不解析，它依赖标签长度字节的上界判断；长度字段若未与 `0x3F` 比较，返回值会越过报文尾部，后续 `ns_parse_ttl` 直接从越界处读 TTL 与 RDLENGTH。
- 长度上限是 `0x3F`（63），单名字总长上限 255；`0x40`、`0x80` 这类高位保留前缀在严格实现里应报错，宽松实现会当成普通长度继续往下走。
- `ns_parse_ttl` 按固定偏移读 4 字节 TTL 与 2 字节 RDLENGTH，再按 RDLENGTH 截取 RDATA；RDLENGTH 未与"报文剩余长度"比较时，RDATA 指针会指到缓冲之外。
- `getnetbyname` 走 `netent` 解析（`/etc/networks` 与 networks 后端），字段切分规则与 `hostent` 不同，少见的 `netent` 越界常被误判成 hosts 解析问题。
- `search` 后缀拼接在 `res_search` 内部完成，候选名逐个拼接后压入栈上的 `name` 缓冲；域名总数超过 `MAXDNSRCH`（传统值 6）时，超出部分要么被静默截断、要么直接溢出。
- 应答里的 `ANCOUNT`/`NSCOUNT`/`ARCOUNT` 三段都会被遍历，`additional` 段常被调用方忽略但解析器照样解析，等于多给攻击者一块可控输入。
- 标签内容允许包含 `\0` 与任意高位字节，名字比较用 `strcmp` 还是 `memcmp` 会得出完全不同的结论，绕过黑名单常靠这一点。
- 报文总长与 `ARCOUNT` 声称的记录数不一致时，遍历会在读到缓冲尾部后继续按"记录"步进，步进量由应答里的长度字段决定，等于让攻击者控制读指针的步长。
- 大小写不敏感比较在展开时会被就地规范化，规范化后的长度可能与原始长度不同，跨缓冲传递时容易算错偏移。
- `ns_name_compress` 是反方向的打包（把名字压成带指针的形态），它判断"能否回跳"用的是已输出偏移与目标偏移的比较；同一套比较逻辑也用于客户端生成查询，方向写反时构造出的查询本身就带自指指针。
- `TC=1` 触发 TCP 重试后，报文长度不再受 512 字节限制，同一份解析代码要面对更大的输入。

### 4. 已知缺陷族：长度校验与上下文复用

这一族问题的共同点是"边界值来自输入，但校验建立在调用方的假设上"，复现时先确认假设在哪一层被打破。

- `__libc_res_nquery`/`__libc_res_nsearch` 的 `resp` 长度校验：缓冲区由调用方给长度并传回实际长度，若只按 `ANCOUNT` 估算而不与实际字节数比较，畸形应答可让 `ansp` 指向缓冲区边缘之外。
- `ansp` 重用：`res_search` 在多个候选名之间循环，`ansp`/`nansp` 可能被上一次尝试的应答填充后继续复用；失败分支不及时清零时，第二次解析读到的是上一次的残留段。
- `res_send` 的重传逻辑按 `attempts` 重发同一份查询，但接收缓冲不清零；第二次应答比第一次短时，尾部残留会被后续解析当成有效数据。
- `AI_IDN` 路径：`getaddrinfo` 在 `AI_IDN` 下把名字交给 IDN 库做 `ToASCII`，libidn 与 libidn2 的行为不同（IDNA2003 与 IDNA2008 的映射规则差异），转换后长度可能超过调用方按原串估算的缓冲。
- `AI_IDN_ALLOW_UNASSIGNED` 与 `AI_IDN_USE_STD3_ASCII_RULES` 一放一收，同一输入在不同 flag 组合下走不同分支，复现时 flag 不一致就会"本地通、比赛不通"。
- `IDN` 转换失败时的回退路径会把原始 UTF-8 串直接当 ASCII 使用，长度按字节算而显示按字符算，这类错配在多字节输入下必然出现。
- `gethostbyname` 返回指向**静态缓冲区**的 `hostent`，多线程或信号处理里再调一次会覆盖上一次结果，常表现为"读到了另一次查询的地址"。
- `T_AAAA`/`T_PTR` 的额外段：一次 `getaddrinfo` 可能先发 A 再发 AAAA（部分版本并行），两条应答共用上下文，`ansp` 与 `nansp` 的归属搞错就会把 AAAA 的 RDATA 当 A 记录用。
- `nss_dns` 后端对 `gethostbyname` 与 `getaddrinfo` 走不同入口（`_nss_dns_gethostbyname4_r` 等），同名输入在两条路径上的缓冲布局不同，接口选错就会"打不通"。
- 名字总长上限 255 若在拼接 `search` 后缀**之后**才检查，`res_search` 会先溢出再报错，报错路径本身已带着被破坏的栈。
- 错误码与内部返回值混用：调用方把 `EAI_AGAIN` 当成"重试"而不清理缓冲，重试路径上的残留状态是复现困难的主要来源。
- `h_errno` 与 `EAI_*` 是两套完全不同的编码：`gethostbyname` 系回填 `h_errno`（`HOST_NOT_FOUND`/`TRY_AGAIN`/`NO_RECOVERY`），`getaddrinfo` 返回负的 `EAI_*`；调用方拿其中一套的数值去比另一套，会把"暂时失败"和"永久失败"判反，重试分支随之走错。
- `AI_NUMERICSERV`/`AI_PASSIVE` 这类与名字无关的 flag 也会改变后续 socket 创建分支，真正的崩溃点有时在 `bind`/`connect` 的参数上而不是解析器里。
- `getaddrinfo` 返回的 `addrinfo` 链表由内部分配，长度由应答里的记录数决定；记录数虚高会触发大量小分配，堆布局因此可被间接影响。
- 负应答路径：`NXDOMAIN`/`NODATA` 进入负缓存，缓存键用的是拼接后的名字，两个不同输入映射到同一键时，后一个直接拿到前一个的结果。

### 5. 利用原语：可控入口与放大链

四种"改配置"的入口加两种"造应答"的入口，组合起来才构成稳定的原语。

- **控制 DNS 服务器**：自建应答器返回超长名字或畸形压缩指针，让 `ns_name_uncompress` 把展开结果写穿栈上缓冲；这是最直接的一条路，前提是能改 `nameserver` 或劫持上游。
- **控制 `search`**：在配置里塞多个短后缀，让"短查询名 + 多个后缀"的拼接结果刚好越过 `name` 缓冲边界；长度由后缀而非输入决定，便于精确对齐。
- **`HOSTALIASES`**：别名映射文件里一行对应一个替换名，别名再映射回自身即可造成循环或无限展开；路径可写时等价于给了一个"读任意文件并解释其内容"的入口。
- **`/etc/hosts` 直写**：只要能改 hosts 就完全绕开协议解析，把攻击面搬到"按行切分 + 字段个数校验"上，通常比构造 DNS 报文容易得多。
- **`nsswitch.conf` 替换后端**：把 `hosts:` 指向一个可控的共享对象路径，等于把解析器变成任意代码加载点，前提是路径可写且能过加载校验。
- **`LOCALDOMAIN` 覆盖**：环境变量直接把 `search` 换成攻击者给的串，无需触碰任何文件，容器与 CI 场景里这条最常见。
- **`hints.ai_flags` 受输入控制**：`AI_ADDRCONFIG` 按本机网卡决定是否发 AAAA，`AI_CANONNAME` 会多写一次 `ai_canonname`，`AI_NUMERICHOST` 直接禁止解析，分支差异决定真正被触发的路径。
- `gethostbyname_r` 的 `ERANGE` 重试环：调用方给 `buflen`，返回 `ERANGE` 就加倍重试；`buflen` 若来自输入且加倍逻辑有整型上限问题，能把重试引到超大分配或截断。
- 组合拳：先用 `search` 把长度顶到临界，再用可控应答里的压缩指针把展开量推过边界；两段长度相加而非单段超长，更容易绕过按单字段做的上限检查。
- 应答里塞多条 `CNAME` 可以把"一次解析"变成"多次解析"，每次解析都重新走一遍后缀拼接与缓冲协商，累积误差比单次放大更稳定。
- `TC=1` 双阶段：UDP 阶段先收到短应答写进缓冲，TCP 阶段再收到完整应答，两阶段对同一缓冲的复用是典型的长度错配点。
- 纯数字短路可绕过：把 payload 伪装成点分十进制就完全跳过 DNS 路径；反过来只要有一个非数字字符就强制走网络，走哪条路由由输入首个"异常"字符决定。
- 若 `getaddrinfo` 的返回值被调用方直接当下标或长度使用，`addrinfo` 链表的长度本身就是原语，不必等到内存破坏。
- 拒绝服务与利用的分界：越界写落在未映射页会直接段错误，落在已映射区则静默破坏；先确认映射布局再决定走哪条。

### 6. 加固与验证：怎么确认走对了路

- `RES_OPTIONS`/`options`：`trust-ad` 让应答里的 AD 位被直接信任（绕过本地 DNSSEC 校验假设），`edns0` 打开大报文与扩展字段，两者都改变解析器面对的输入规模。
- glibc 2.34+ 把解析器实现集中到 `libresolv`，但 `res_*` 符号仍对外导出；`nm -D` 能看到符号不代表代码在同一张共享对象里，找 gadget 时以运行时实际映射为准。
- `-D_FORTIFY_SOURCE=2/3` 会把 `strcpy`/`sprintf` 换成 `__strcpy_chk`/`__sprintf_chk`，栈上已知长度的目标会直接 abort；但解析器内部大量使用 `memcpy` 与手写循环，fortify 覆盖不到。
- `strace -e trace=network,openat` 能直接看到真正读了哪个 `resolv.conf`/`hosts`、真正向哪个地址发了 `sendto`，这一步能立刻否掉"配置没生效"的猜测。
- 自建 UDP/TCP DNS 服务做应答变异：固定问题段、只改答案段的长度字段与指针，用二分定位是哪一字节触发的崩溃。
- 显式 `res_ninit` 重建上下文可以绕过 `__resolv_context` 缓存，用来验证"配置是不是在启动时就一次性读完了"。
- 对照构建：同一份源码用 musl 与 glibc 各跑一遍，musl 的解析器实现独立且更小，崩溃行为差异本身就是定位依据。
- `LD_BIND_NOW`/`-z now` 会改变 `libresolv` 的加载时机，延迟绑定下第一次解析调用才触发符号解析，断点位置因此不同。
- `MALLOC_CHECK_` 或 `glibc.malloc.check` 能让小越界在分配器层面直接 abort，用来把"静默破坏"变成"可观测崩溃"。
- 核心转储要结合 `readelf -n` 看映射，确认崩溃地址属于栈、堆还是只读段，避免把读越界当成写越界。
- 不方便重编 libc 时用 `valgrind --tool=memcheck` 跑同一路径，越界读写会被精确标出，比单步调试快得多。
- 把 `nameserver` 指向一个完全不响应的地址，观察超时与重试次数，可以反推 `timeout`/`attempts` 的实际取值。

## 攻击链与解题流程

下面的顺序按"先确认路径、再构造输入、最后稳定利用"推进；任何一步的结果都可以推翻上一步的判断，遇到矛盾时回到 Step 1 重新确认配置来源。

### Step 1：确认解析路径与配置来源

**目的**：判断目标到底走 `files` 还是 `dns`、读的是哪几份配置，避免在错误的一侧构造输入。
**命令**：`strace -f -e trace=openat,network ./target <name>`，再 `gdb -ex 'b gaih_inet' -ex 'b ns_name_uncompress' -ex run`。
**失败分支**：若只有 `openat` 没有 `sendto`，说明命中 `files` 或纯数字短路，回到 Step 2 换一个带点且含字母的名字重试。

### Step 2：复现配置读取与查询

**目的**：在可控环境里稳定重放"读配置 + 发查询"两步，把线上不可控行为降成本地可调试的一问一答。
**命令**：`env -i RES_OPTIONS=edns0 LOCALDOMAIN='a.b.c.d.e.f' ./target test`
**失败分支**：若改了环境变量却没变化，多半是进程启动时已读完配置，改用 `res_ninit` 或重启进程；若容器内该文件实际是挂载点，要去改挂载源的那一份。

### Step 3：定位崩溃点与可控字节

**目的**：把崩溃帧映射回具体的解析函数，确认是长度字段、压缩指针还是后缀拼接造成的越界。
**命令**：`gdb -batch -ex 'run' -ex 'bt 20' -ex 'x/64bx $rsp' --args ./target <crash-name>`
**失败分支**：若无崩溃只有耗时，说明越界写落在未使用区域，改用更长的展开名或调整栈布局后再试；若崩溃在 `malloc`，先查是否是 `ERANGE` 重试放大了分配。

### Step 4：构造原语

**目的**：把一次越界写变成可控覆盖，确定覆盖目标（返回地址、`hostent` 指针、GOT 项）与偏移。
**命令**：`python3 -c 'from pwn import *; print(cyclic(512))'` 先在本地拿到偏移，再用 `cyclic_find` 反查。
**失败分支**：偏移不稳定时检查 `search` 后缀数量是否随环境变化，固定成常量再测；若覆盖长度不够，改用后缀拼接放大而非单标签长度。

### Step 5：稳定化与落地

**目的**：在多次尝试中保持一致的内存布局，先拿泄露再写第二段 payload。
**命令**：`for i in $(seq 1 50); do ./target <name> || echo "fail $i"; done` 先看成功率，再决定是否用 `LD_PRELOAD` 固定上下文。
**失败分支**：成功率低但非零说明存在布局抖动，改用更长的可控段或换不依赖地址的覆盖目标；成功率恒为零则回到 Step 3 重新确认可控字节范围。

五步走完仍打不通时，最有价值的动作不是继续调 payload，而是回到 Step 1 确认"你以为的解析路径"和"实际的解析路径"是不是同一条。

## 常见变体与绕过

- **纯数字短路绕过**：把 payload 伪装成点分十进制或带前导零的串，直接跳过 DNS 解析进 `__nss_hostname_digits_dots`；判据是抓包无 `sendto` 但程序已走到地址构造。
- **`search` 后缀膨胀**：配置里堆多个短后缀，让拼接结果从"刚好不够"变成"刚好溢出"；判据是同一查询名在不同 `LOCALDOMAIN` 下崩溃点不同。
- **`HOSTALIASES` 循环**：别名映射回自身造成无限展开或读取任意文件内容；判据是只设置该变量就能改变解析结果且不产生网络流量。
- **压缩指针自指**：应答里放一个指向自身的 `0xC0` 指针让展开循环无法收敛；判据是报文总长很小但 CPU 打满或栈被快速写穿。
- **`TC` 位双阶段错配**：UDP 回短应答、TCP 回长应答，触发两阶段缓冲复用；判据是关闭 `use-vc` 后崩溃消失。
- **EDNS0 放大**：开启 `edns0` 后报文上限提升，原本被 512 字节截断的畸形答案得以完整抵达；判据是加不加 `edns0` 决定崩与不崩。
- **`nsswitch` 动作绕过**：`[NOTFOUND=return]` 让后端提前返回从而跳过 `files`；判据是删除该动作后解析结果改变。
- **AAAA 段混用**：A 与 AAAA 应答共用上下文导致 RDATA 被当成另一种记录解释；判据是只返回 AAAA 时崩溃、只返回 A 时正常。
- **末尾点跳过拼接**：查询名以点结尾表示绝对名，`res_search` 不再附加任何后缀；判据是同名带点与不带点的报文长度差恰好等于后缀长度。

## 工具与脚本模板

- `getconf GNU_LIBC_VERSION` 与 `ldd --version`：确认版本区间，决定是否存在 `__resolv_context` 缓存行为。
- `strace -f -e trace=openat,network`：看真实打开的配置与真实发出的查询，排除"配置没生效"。
- `gdb` 断点 `gaih_inet`、`__nss_hostname_digits_dots`、`ns_name_uncompress`、`res_search`：四层各下一个，快速定位名字在哪一层变形。
- `nm -D /lib/x86_64-linux-gnu/libc.so.6 | grep -E '(res_|ns_)'`：确认符号是导出还是内部，指导 gadget 搜索。
- `dig +norecurse @127.0.0.1 <name>` 与 `drill`：手工验证自建应答器返回的字节是否与预期一致。
- `scapy` 的 `DNSRR` 与原始 `bytes` 拼接：精确控制长度字段与压缩指针，绕过高层封装的自动校验。
- `unshare -m` 加 `bind mount` 假 `/etc`：在不改宿主机的条件下伪造三份配置文件。
- `LD_PRELOAD` 写一个 `getaddrinfo` 包装：记录入参与返回，确认调用方对结果的使用方式。
- `checksec --file=./target`：确认 `FORTIFY`、`RELRO`、`Canary`，判断越界写能否直接打返回地址。
- `getent hosts <name>`：用系统自带 NSS 客户端复现同一路径，验证"程序行为"与"系统解析"是否一致。
- `pwninit`/`patchelf`：把目标固定到与题目一致的 libc，避免版本差异掩盖缺陷。
- 最小 `libnss_*.so.2` 桩：观察后端被调用的参数顺序，确认 `nsswitch` 派发是否真走到了 dns。

```python
# 极简应答变异器：只改答案段的长度字节
import socket
q = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
body = b"\xc0\x0c" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x3c" + b"\x00\x04"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))
while True:
    data, addr = s.recvfrom(512)
    s.sendto(q + body + b"\x7f\x00\x00\x01", addr)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 崩溃在 `__nss_hostname_digits_dots` | 输入被判成点分十进制 | 换成含字母且带点的名字复现 |
| 自建 DNS 收不到任何查询 | 命中 `/etc/hosts` 或 `nsswitch` 只有 `files` | 改 `hosts:` 顺序或换一个未收录的名字 |
| 应答总被截到 512 字节 | 未开 EDNS0 且无 `TC` 回退 | 设 `options edns0` 或改用 TCP 重试 |
| 改了 `resolv.conf` 毫无变化 | `__resolv_context` 已缓存 | 重启进程或显式 `res_ninit` |
| 栈溢出长度对不上 | `search` 后缀拼接改变了实际查询名 | 打印真实查询名再算偏移 |
| 本地打通远端不行 | 容器挂载了只读配置或 libc 不同 | 以容器内实际挂载与版本为准 |

- 验证：`strace` 输出里必须同时出现目标配置文件的 `openat` 与目标地址的 `sendto`，缺一个就说明路径判断错了。
- 验证：在 `ns_name_uncompress` 返回处打印目标缓冲前后的哨兵字节，确认写入确实越界而非只是读到脏数据。
- 验证：自建应答器回放原始字节时应保持问题段逐字节一致，只变异答案段，否则无法归因。
- 验证：把 `search` 后缀数量从 1 递增到 `MAXDNSRCH` 以上，观察崩溃点是否随之平移，以此确认拼接放大路径。
- 验证：换 musl 构建同一程序复跑，若崩溃消失说明缺陷来自 glibc 特定实现，而非业务代码。

## 进阶方向

- `__resolv_context` 的缓存粒度：多线程下是否每线程一份，`res_ninit` 与 `res_init` 在 `fork` 后的行为差异如何影响配置热更新。
- `ns_name_uncompress` 在各发行版补丁中的偏移单调性校验是否完整，哪些版本的校验只覆盖了部分回跳形态。
- `%scope` 后缀（IPv6 链路本地）解析是否引入额外的接口名查询与越界读，接口名长度上界如何确定。
- `AI_IDN` 在 libidn 与 libidn2 下的 `ToASCII` 长度膨胀比例，能否用短名字放大到越过固定缓冲。
- `EDNS0` 的 `OPT` 伪记录解析是否与其他段共用同一缓冲，扩展字段的长度字段校验是否独立。
- `gethostbyname_r` 的 `ERANGE` 加倍重试在极端 `buflen` 下是否会触发整型溢出或超大 `malloc`。
- musl 的 `__dns_parse` 与 glibc 的 `ns_name_uncompress` 在压缩指针处理上的语义差异，能否用同一份报文只打通一侧。
- `nsswitch` 的 `[STATUS=action]` 组合在多后端串联时是否存在状态机短路，使本应 `NOTFOUND` 的应答被升级成 `SUCCESS`。

## 参考来源

- GNU C Library Manual：Name Service Switch 一节
- GNU C Library Manual：Resolver 与 `resolv.conf` 选项说明
- RFC 1035：Domain Names — Implementation and Specification
- RFC 6891：Extension Mechanisms for DNS（EDNS(0)）
- glibc 源码 `resolv/`、`nss/` 与 `include/resolv.h` 中的实现细节
- musl libc 网络子系统中的 DNS 解析实现对照
