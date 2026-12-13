---
title: "CTF Pwn - Windows 命名管道与服务提权"
categories: ["pwn"]
topics:
  - "命名管道对象与内核结构"
  - "管道服务器/客户端与模拟级别"
  - "命名管道抢注与签名校验绕过"
  - "共享内存与消息模式边界"
signals:
  - "程序创建 \\\\.\\pipe\\ 下的管道或用 CreateNamedPipe 服务端"
  - "存在以 SYSTEM 运行且等待客户端连接的管道服务"
  - "管道 ACL 允许低权限用户连接或创建同名实例"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Windows 命名管道与服务提权

> **适用版本**：Windows 10 20H2 至 Windows 11 24H2、Windows Server 2019/2022/2025；NPFS 行为以 19041 之后的内核为准
> **最后更新**：2026-12-10
> **覆盖**：对象与内核结构、服务端/客户端角色、模拟级别、抢注与首实例、ACL 与远程入口、消息模式与实例复用、强制认证利用链
> **参考**：Microsoft Learn 的 Named Pipes 与 CreateNamedPipeW 文档、SECURITY_IMPERSONATION_LEVEL 枚举说明、Windows Internals 第 7 版、Sysinternals Pipelist 与 AccessChk 文档、James Forshaw 的 Windows Exploitation Tricks 系列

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

- 先分清**角色**：谁 `CreateNamedPipeW` 谁就是服务端，谁 `CreateFileW(L"\\\\.\\pipe\\...")` 谁就是客户端；提权方向完全由角色决定。
- 再分清**权限落差**：服务端是 SYSTEM/服务账户而你是普通用户，唯一有意义的原语是"让高权限方以客户端身份连你的管道"或"让你冒充它已有连接"，单纯的读写权限没有意义。
- 最后定**触发面**：能在本地占住名字（抢注）、能被强制认证（coerce）、还是只能控制客户端去连目标（relay），三条路的 handler 写法完全不同。
- 看到程序里出现 `\\.\pipe\` 字面量或 `CreateNamedPipeW`、`NamedPipeServerStream`，说明这是管道服务端或客户端，下一步查它用的名字是否可预测、是否落在低权限可写的命名空间里。
- 看到服务以 SYSTEM/LocalSystem 运行且 `CreateNamedPipeW` 发生在 `StartServiceCtrlDispatcher` 之后、`SetSecurityInfo` 之前，说明存在抢注窗口，下一步用 pipelist 与 accesschk 判断窗口能否命中。
- 看到 `ImpersonateNamedPipeClient` 之后没有配对的 `RevertToSelf`，说明线程令牌会被客户端身份覆盖，下一步查随后的文件、注册表、网络访问是否以客户端令牌做检查。
- 看到 `dwPipeMode` 里没有 `PIPE_REJECT_REMOTE_CLIENTS`（0x8），说明 SMB 上的 `\\host\pipe\<name>` 也能连，下一步分别测本地与远程两个入口。
- 看到 `dwOpenMode` 里没有 `FILE_FLAG_FIRST_PIPE_INSTANCE`（0x00080000），说明同名多实例被允许，下一步尝试抢占名字的第一实例。
- 判读顺序固定为：角色 → 权限落差 → 触发面 → 落地条件；四问中任何一问答"否"，就换路线而不是硬调参数。
- 先跑 `pipelist` 与 `accesschk` 再写 payload，能省掉大半的试错；没有这两步就直接写利用代码，通常卡在"名字拼错"或"实例已满"。
- 目标在容器或受限会话里时，先确认管道名是否跨会话可见：跨会话的 `\\.\pipe\` 通常只能连不能抢，判断依据是对象目录里能否看到同名实例。
- 版本要一起看：`npfs.sys` 的行为在不同 build 上有细节差异，写利用前先 `winver` 或读注册表确认目标 build。
- 时间线永远优于结论：把服务启动、管道出现、连接建立三个时刻记下来，判断窗口大小时就不用猜。
- 若目标进程被安全产品注入，`ImpersonateNamedPipeClient` 可能被 hook 后返回伪造的成功，验证必须落到新进程的 SID 上。

## 核心知识点

### 1. 对象与内核结构

- 用户态 `\\.\pipe\<name>` 只是 Win32 别名，对象管理器把它重定向到 `\Device\NamedPipe\<name>`；原生 API 直接传 `\??\pipe\<name>` 也能打开同一个对象。
- NPFS（Named Pipe File System，`npfs.sys`）是真正的文件系统驱动，`\Device\NamedPipe` 是它的卷设备；打开一个管道等价于对 NPFS 卷做一次 `NtCreateFile`，拿到的句柄因此能 `ReadFile`、`WriteFile`、`DeviceIoControl`，也能等待、复制、继承。
- 管道不是流式 socket，没有独立的"连接"对象：服务端每次 `CreateNamedPipeW` 生成一个**实例**，`nMaxInstances` 决定同名最多能并存几个（1 至 254，`PIPE_UNLIMITED_INSTANCES`=255）。
- 实例与连接要分开看：`CreateNamedPipeW` 成功只说明实例建好了，`ConnectNamedPipe`（服务端）或 `CreateFileW`（客户端）成功才说明有客户端真正接上。
- `ConnectNamedPipe` 把某个空闲实例绑定到第一个到来的客户端，绑定之后该实例才有客户端令牌、读写模式与消息状态。
- 每个客户端连接在 NPFS 内部对应一个 CCB（Client Control Block），携带这条连接的安全上下文、消息边界、quota 与状态机；`FILE_OBJECT->FsContext` 指向管道控制块，`FsContext2` 指向 CCB，这条指针链是所有 UAF 与类型混淆研究的第一现场。
- 生命周期的对称性：`DisconnectNamedPipe` 只断开客户端、实例还在，`CloseHandle` 才销毁实例并释放对应的 CCB；释放与读取并发就是最经典的竞态来源。
- `dwPipeMode` 是位域而非枚举，三种正交属性塞进一个 DWORD：类型 `PIPE_TYPE_BYTE`=0 / `PIPE_TYPE_MESSAGE`=4，读模式 `PIPE_READMODE_BYTE`=0 / `PIPE_READMODE_MESSAGE`=2，等待模式 `PIPE_WAIT`=0 / `PIPE_NOWAIT`=1。
- 于是 `0x5` 读作"消息类型 + 非阻塞字节读"，`0x6` 读作"消息类型 + 消息读 + 阻塞"；写错一位会同时改变三件事，这是排查"行为与文档不符"的第一嫌疑。
- 名字最长 256 个字符、大小写不敏感，且没有真实目录层级：`\\.\pipe\a\b` 里的 `a\b` 只是名字的一部分，不会创建目录，也不会被普通文件枚举看到。
- 管道对象的 ACL 由创建者可显式给出，或继承创建者令牌的默认 DACL，而不是继承 NTFS 父目录；这一点让它与普通文件在权限继承上完全分家。
- 访问掩码沿用文件权限位（`FILE_READ_DATA`、`FILE_WRITE_DATA`、`FILE_CREATE_PIPE_INSTANCE`），读 ACL 时按文件权限读，不要去找什么"管道权限位"。
- 管道句柄是普通内核句柄，可以被 `DuplicateHandle` 复制给其他进程；这既是服务端设计缺陷的来源，也是利用阶段把句柄或令牌搬进目标进程的手段。
- CTF 里只需要把四件事对上号：名字（谁占）、实例数（能不能抢）、令牌（谁连着）、模式（数据怎么切），剩下的都是实现细节。
- 调试时若句柄已经拿到，用对象管理器反查 `FILE_OBJECT` 比硬猜结构体快得多；`FsContext2` 非空就说明这条连接已经完成过绑定。
- 内核里没有独立的"管道对象类型"，命名管道文件对象与普通文件对象共用同一套 `FILE_OBJECT`，差别全在 NPFS 的 FsContext 与分派例程上。
- 名字与实例的绑定是全局的：名字存在而实例被全部关闭时，`CreateFileW` 会按等待语义阻塞或返回 `ERROR_PIPE_BUSY`(231)，这与"名字不存在"的 `ERROR_FILE_NOT_FOUND`(2) 是两种完全不同的状态。
- 类型与读模式在实例建好时就固化了，`SetNamedPipeHandleState` 只能改读模式改不了类型；想换类型只能关掉实例重建，这也是"配置改了却不生效"的常见原因。
- `PIPE_NOWAIT` 是给 16 位兼容留的开关，现代代码里它会让读写直接返回 `ERROR_NO_DATA`(232)；排查"服务端为什么一直在自旋"时先看这一位。

### 2. 服务器/客户端与模拟

- 服务端标准顺序是 `CreateNamedPipeW`、`ConnectNamedPipe`、`ReadFile`、业务处理、`DisconnectNamedPipe`，再回到 `ConnectNamedPipe`；任何一环返回值判断写错都能变成突破点。
- `dwOpenMode` 用 `PIPE_ACCESS_DUPLEX`（0x3）时同一句柄可读可写，`PIPE_ACCESS_INBOUND`（0x1）只能收，`PIPE_ACCESS_OUTBOUND`（0x2）只能发；方向限制会直接决定回连型 payload 是否可行。
- 客户端用 `CreateFileW(L"\\\\.\\pipe\\name", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)` 连接，`WaitNamedPipeW` 只表示"等到有空闲实例"，不保证随后的 `CreateFileW` 一定成功，两者之间仍有竞态。
- 经典陷阱：`ConnectNamedPipe` 返回 FALSE 且 `GetLastError()` 为 `ERROR_PIPE_CONNECTED`(535)，表示客户端在调用之前就接上了，这不是失败，必须当成成功继续，否则服务端会重复建实例或空转。
- `ImpersonateNamedPipeClient(hPipe)` 让**当前线程**临时套用最近一次写入该实例的客户端令牌；返回时线程令牌已被替换，之后的 `CreateFile`、注册表访问、网络访问全部按客户端身份做访问检查。
- 正确写法是客户端写入后服务端先 `ReadFile` 或 `PeekNamedPipe` 取到数据，再调用 `ImpersonateNamedPipeClient`；跳过读取直接模拟，最常见的后果就是拿不到令牌。
- 配对调用是 `RevertToSelf`：不调用就等于"降权"到底，服务本来能读的配置目录会突然 `ACCESS_DENIED`；反过来说，这本身就是一个可用 bug，低权限客户端能让 SYSTEM 服务以自己身份执行后续操作。
- 从管道取令牌的标准动作是 `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &hTok)`，再用 `DuplicateTokenEx` 转成 `TokenPrimary`，然后 `CreateProcessAsUserW` 或 `SetThreadToken`。
- 模拟能否成功取决于客户端令牌级别与调用方权限：跨进程模拟 `SecurityImpersonation` 及以上通常要求 `SeImpersonatePrivilege`，服务账户默认持有，普通用户没有。
- `SECURITY_IMPERSONATION_LEVEL` 四档语义要记牢：`SecurityAnonymous`(0) 服务端拿不到客户端身份、`SecurityIdentification`(1) 只能查询不能据此行事、`SecurityImpersonation`(2) 可在本机以该身份行动、`SecurityDelegation`(3) 可跨网络委派。
- 若服务端只能用 `SecurityIdentification` 级别去模拟，`ImpersonateNamedPipeClient` 可能直接失败，也可能成功了却不能在本地资源上生效；排错第一步就是打印令牌的 `ImpersonationLevel`。
- 一个实例同一时刻只能服务一个客户端，多客户端要么回到 `ConnectNamedPipe` 循环，要么每个连接开线程；线程边界搞错就会出现"冒充到的其实是上一个客户端"的经典错误。
- 双向利用是对称的：服务端模拟客户端，得到的是客户端身份；客户端伪造服务端连接，得到的是服务端身份。谁先犯错，谁就被对方利用。
- 排错顺序固定为：先看 `ImpersonateNamedPipeClient` 返回值与 `GetLastError`，再看线程令牌 SID，最后看被访问资源的 ACL，不要一上来就怀疑 payload。
- `ImpersonateNamedPipeClient` 只影响调用它的那个线程，进程内其他线程完全不受影响；"冒充了却没生效"最常见的原因就是业务逻辑跑在别的线程上。
- 服务端在冒充期间创建子进程且不显式指定令牌时，子进程会继承模拟身份，结果连自己的日志目录都写不进去，表现为"提权成功了但服务崩了"。
- 令牌级别不足时还可以走 `LogonUser` 再 `CreateProcessWithTokenW` 的路线，但那需要额外的登录特权；CTF 里通常直接用管道令牌更省事。
- 冒充结束后线程令牌的还原是隐式的还是一步到位，取决于是否调用了 `RevertToSelf`；漏掉的代码在正常路径上看不出问题，只在异常路径上暴露。

### 3. 抢注与首实例语义

- 抢注的前提是**名字可预测 + 创建时机可抢**：服务在启动早期（SCM 回调之后、初始化完成之前）才创建管道，从"服务被拉起"到"管道出现"之间就是一个真实窗口。
- 若服务端 `CreateNamedPipeW` 没有置 `FILE_FLAG_FIRST_PIPE_INSTANCE`（0x00080000），攻击者先用同名、同实例上限的管道占位，服务端仍能创建自己的实例，双方共存于同一个名字下。
- 若服务端置了该标志而攻击者已经占位，服务端 `CreateNamedPipeW` 会失败并收到 `ERROR_ACCESS_DENIED`(5)，服务通常直接退出或降级——这既是拒绝服务，也是最干净的触发器。
- 抢到位置后攻击者就是"名字的主人"：高权限客户端按名字 `CreateFileW` 连接时，实际连到的是攻击者的实例，它写入的数据和它的令牌都落到攻击者手里。
- 名字发现的优先级：配置文件里的明文字面量、`strings` 扫二进制中的 `\\\\.\\pipe\\`、运行后用 `pipelist` 看谁在监听、服务 DLL 的导出符号与调试字符串。
- 客户端侧最常见的是**强制认证**：让高权限进程主动连接攻击者的管道名，常见通道包括 EFSRPC、PrinterBug 的 SpoolSS、DFS 以及部分计划任务与服务健康检查。
- 连接建立后攻击者作为服务端调用 `ImpersonateNamedPipeClient`，拿到的就是高权限进程的模拟令牌；在持有 `SeImpersonatePrivilege` 的服务账户上，这基本等价于 SYSTEM。
- 判断一个管道是否可抢，先看 `nMaxInstances` 与首实例标志，再看服务启动顺序：依赖链越深、初始化越慢，窗口越大。
- 竞态要量化而不是"能不能"：写脚本循环 `CreateNamedPipeW` 并立即检查 `GetLastError()`，统计命中率，比手工点几次可靠得多，也能直接判断是否需要多线程。
- 常见变体是"先删后建"：有些实现在重连时先 `CloseHandle` 再重建同名管道，攻击者在这个间隙抢占，通常比启动窗口更容易稳定命中。
- 名称空间也有限制：`\\.\pipe\` 在会话隔离下按会话可见，跨会话抢注往往失败；判断依据是 `pipelist` 里能否看到同名实例。
- 抢注成功后不必立刻冒充，可以先把连接保持住，等受害者写入一条完整消息；消息模式下边界更清晰，也更容易通过令牌完整性检查。
- 失败分支要分开写：占位失败是名字被占或 ACL 拒绝，两者检查方式不同——名字被占看 `pipelist`，被 ACL 拒绝看 `accesschk`。
- 名字之外还有第二个维度是**实例顺序**：即使抢不到第一实例，只要服务端按"最后一个连接"取数据，攻击者仍能靠高频重连插队。
- 抢注脚本要能处理镜像情形：如果服务总是先创建、我们后到，那我们就成了客户端，此时能做的是伪造数据而不是冒充身份。
- 服务若以 `PIPE_UNLIMITED_INSTANCES` 创建，实例上限检查虽然通过，但实例表本身可能被耗尽；抢注前先确认还有空位再动手。
- 有些程序会把随机后缀写进管道名并同步写注册表，这类名字依然有窗口：判断顺序是"先写注册表再建管道"还是反过来，直接决定该盯哪个时刻。

### 4. ACL 与安全描述符

- 管道对象的访问检查走标准安全描述符流程，`CreateNamedPipeW` 的第一个参数就是 `lpSecurityAttributes`；传 NULL 时新实例套用创建者令牌的默认 DACL，实践中常见"创建者完全控制 + Everyone 可读"的组合，有时连写也放开。
- 远程入口由 `dwPipeMode` 的 `PIPE_REJECT_REMOTE_CLIENTS`（0x8）控制：置位后 SMB 上的 `\\<host>\pipe\<name>` 被拒，未置位则远程可连，很多"本地看着安全"的管道就毁在这个位没置。
- 远程可连要同时满足两件事：管道名能通过 SMB 枚举被发现，且 DACL 对 `Anonymous` 或 `Network` 仍有访问位；判断时两个条件都要查，只查一个会误判。
- 若服务端先 `CreateNamedPipeW`（安全属性传 NULL）再 `SetSecurityInfo` 收紧，两步之间就存在一个 DACL 全开的窗口，攻击者可在窗口内建实例或连接。
- 更糟的写法是"先按配置收权"却让配置读取失败走了异常分支，结果是永久停留在宽松 DACL 上，重启服务也不会自愈。
- 模拟之后 ACL 检查的主角换成客户端令牌：服务进程 `ImpersonateNamedPipeClient` 后访问自己 `%ProgramData%` 下的目录，若该目录只给 SYSTEM，就会失败——这种"看起来崩了"的现象恰恰说明模拟在正常工作。
- 反向的越权是：攻击者用低权限客户端让服务线程以自己身份访问资源，再借服务与用户之间的权限边界差异做文件替换（DLL 搜索顺序、日志目录、临时目录软链）。
- 检查工具要分层：`accesschk` 看 DACL，`pipelist` 看实例与监听者，SMB 侧再远程探一次确认 `PIPE_REJECT_REMOTE_CLIENTS` 的实际效果。
- `icacls` 不认 `\\.\pipe\` 路径，查管道 ACL 只能用 `accesschk` 或直接 `NtQuerySecurityObject`，不要浪费时间试文件工具。
- 判断安全描述符是显式还是继承：显式 SD 带 `SE_DACL_PRESENT` 与自有 ACE，继承来的只有继承 ACE，日志与工具输出的形态不一样，别把继承误判为显式。
- 高频误区是把"我能读管道"当成"我能写管道"：读写权限独立，只有 `FILE_CREATE_PIPE_INSTANCE` 才决定能不能抢注。
- 提权判断上 ACL 与模拟是两个独立维度：ACL 决定"能不能接上"，模拟决定"接上之后能不能借到令牌"，缺一不可，只满足一条时该换路线。
- 默认安全描述符要实测而不是背结论：同一份代码在服务账户与交互式用户下跑，继承来的 DACL 可能完全不同，照抄别人的结论会翻车。
- `SECURITY_ATTRIBUTES` 里的 `bInheritHandle` 只影响句柄继承，与 DACL 无关；别把"句柄可继承"当成"权限被放大"。
- 若管道句柄可继承并落进了高权限子进程，低权限父进程仍能通过句柄直接读写，这属于句柄泄漏，查 ACL 永远查不出来。
- 收紧权限的时机只有两个：创建时给 `SECURITY_ATTRIBUTES`，或创建后立刻 `SetSecurityInfo` 且失败即销毁实例；其他写法都留窗口。
- 远程探测要区分"名字不存在"与"权限不足"：前者是 `ERROR_FILE_NOT_FOUND`(2)，后者是 `ERROR_ACCESS_DENIED`(5)，两者结论正好相反。
- 服务自检时通常同时调 `GetNamedPipeHandleState` 与 `GetSecurityInfo`，若代码里只有前者，说明它从未验证过自己的 DACL。

### 5. 消息模式与实例共享

- 字节模式（`PIPE_TYPE_BYTE`）把管道当流，读侧看到的字节数与写侧调用边界无关；消息模式（`PIPE_TYPE_MESSAGE`）保留每次 `WriteFile` 的边界，读操作要么取走一整条，要么返回 `ERROR_MORE_DATA`(234)。
- 读模式可以独立于类型设置：类型是消息而读模式是字节，就会"边写边读、边界丢失"，这是服务端解析漏洞的常见来源——长度前缀与真实边界对不上。
- `PeekNamedPipe` 是唯一能在不消费数据的前提下看到"下一条有多少字节"的接口，消息模式下返回的 `lpBytesAvailable` 就是整条消息长度。
- 因此服务端若把 `PeekNamedPipe` 的长度直接拿来分配缓冲区，一条超长消息就能换来超额分配；若长度被截断成 16 位，就是典型的堆溢出前奏。
- `TransactNamedPipe` 把"写一条 + 读一条"合成一次调用，只对消息模式有效，且要求实例处于 `PIPE_READMODE_MESSAGE`；用它实现请求/响应协议时要先确认这两点。
- 等待语义由 `WaitNamedPipeW` 的 `nTimeOut` 决定：`NMPWAIT_WAIT_FOREVER`(0xFFFFFFFF) 永不超时、`NMPWAIT_USE_DEFAULT_WAIT`(0) 用服务端默认、`NMPWAIT_NOWAIT`(1) 立即返回；超时选错会让抢注窗口变成"假死"。
- 管道不共享内存，共享的是服务端的缓冲与状态；`PIPE_UNLIMITED_INSTANCES` 加全局缓冲，就是"多实例串数据"的根因。
- 串数据的典型形态：服务端用同一个名字建 N 个实例，却把"当前客户端"的上下文存在进程级全局变量里，客户端 A 的消息被当成客户端 B 的数据处理。
- 跨用户泄漏更直接：某实例由 SYSTEM 创建、某实例由低权限用户创建，若服务端按名字而不是按实例查找状态，A 就能读到 B 的会话数据。
- 判断依据是"状态是每实例还是每进程"：看 `ConnectNamedPipe` 之后有没有为每个连接开线程，有没有把句柄与 CCB 传进线程上下文。
- 消息模式的另一处边界是 quota：`nOutBufferSize` 小于消息长度时写入会阻塞或返回 `ERROR_MORE_DATA`，利用时常用来制造服务端线程挂起，再配合超时做二次利用。
- 数据泄漏题的读法：先把每个实例的身份与生命周期画出来，再看共享的是缓冲区、锁还是"最后写入者"字段，泄漏路径自然浮出。
- 一条判据足够：不连接就能拿到数据说明存在共享缓冲；必须连接才能拿到说明是实例复用或 ACL 问题。
- 消息模式下 `ReadFile` 给的缓冲小于消息长度时，多余部分**直接丢弃**而不是留到下次读，这个语义常被误判成"数据包分片"。
- 服务端若用固定 4096 缓冲循环读，攻击者发一条 4097 字节的消息就能让后续所有边界整体错位，是构造解析漏洞最省力的入口。
- `GetNamedPipeInfo` 能读到实例的出入缓冲大小与实例上限，配合 `PeekNamedPipe` 就能完整还原服务端的缓冲策略。
- 实例归属可用 `GetNamedPipeClientProcessId` 与 `GetNamedPipeHandleState` 交叉核对：两个连接报出同一个 PID，说明状态记错了对象。
- 管道句柄不是缓冲文件对象，`WriteFile` 返回即表示数据已进入 NPFS 缓冲，`FlushFileBuffers` 只在需要等对端消费时才有意义。

### 6. 利用链

- 完整链条拆成五段：命名（找到可抢的名字）、占位（抢到服务端或客户端角色）、触发（强制高权限方连接或写入）、冒充（取令牌）、落地（以目标身份起进程）。
- 前两段是纯用户态操作，不需要漏洞；后三段依赖 `SeImpersonatePrivilege`、令牌模拟级别与目标完整性级别，任何一段对不上都会从提权退化成拒绝服务。
- 落地模板是 `DuplicateTokenEx(模拟令牌, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup)` 再 `CreateProcessAsUserW(dup, ...)`；只改当前线程用 `SetThreadToken`，适合"原地干活"而不是起新进程。
- `CreateProcessWithTokenW` 要求调用方持有 `SeImpersonatePrivilege` 且令牌可提升，`CreateProcessAsUserW` 对主/模拟令牌更挑剔；选哪个取决于手上是主令牌还是模拟令牌。
- 最稳的组合是强制认证加本地提权：先用 EFSRPC 或 PrinterBug 让目标机器账户或 SYSTEM 连到攻击者管道，冒充后得到的令牌通常直接是 `NT AUTHORITY\SYSTEM` 或机器账户。
- 机器账户令牌的网络身份是 `DOMAIN\MACHINE$`，本地文件访问受限，但足以做本地提权或对域控发起后续认证；判断手上是哪种令牌，看令牌的 `AuthenticationId` 与 SID 后缀。
- 若只拿到 `SecurityIdentification` 级别令牌，无法直接起进程，可退一步做信息收集：读该身份可读的注册表键与文件，找下一跳的配置或凭据线索。
- 完整性级别也是硬约束：Medium 完整性令牌起不了需要 High 的操作，`whoami /groups` 里出现 `Mandatory Label\High Mandatory Level` 才说明链条走到了 SYSTEM 侧。
- 落地后立刻 `RevertToSelf` 并关掉管道句柄：留着不放会让受害服务一直阻塞在 `ConnectNamedPipe`，日志上非常显眼，也容易让服务超时重启。
- 检测面要提前想清楚：抢注会在服务日志留下 `CreateNamedPipe` 失败，`ImpersonateNamedPipeClient` 会在安全日志留下 4624/4672 形态的登录与特权事件。
- 判断利用是否真成立的唯一标准是：新进程的 SID 是目标 SID；"命令返回 0"和"没报错"都不算证据。
- 失败时按段回退：拿不到连接查强制认证通道，拿到连接但冒充失败查模拟级别，冒充成功但起不了进程查令牌类型与完整性级别。
- 记录失败的段落比记录成功的命令更有价值：同一条链在不同补丁级别上往往只断在某一段，写清断点下次就能直接跳过排查。
- 强制认证拿到的未必都是 SYSTEM：取到的是发起连接那个进程的令牌，打印后台处理程序给的是 SYSTEM，另一些服务只给 `NETWORK SERVICE`。
- 拿到令牌后先用 `GetTokenInformation` 读 `TokenType`、`TokenElevation`、`TokenSessionId`，再决定起进程还是只做文件访问，能少走很多弯路。
- 域环境里机器账户令牌还能往 S4U 与 RBCD 方向走，但那属于横向移动而不是本地提权，判断边界要提前写清楚。
- 复现脚本要能把每一步的成功判据打印出来，链条一长就分不清断在第几段；时间预算同样要记，从抢注到连接成功通常只有几百毫秒到几秒。

## 攻击链与解题流程

### Step 1：枚举管道与服务，建立名字清单

**目的**：拿到本机全部命名管道、监听者 PID 与访问权限，筛出"高权限 + 可写或可建实例"的名字。
**命令**：`pipelist64.exe /accepteula` 与 `accesschk64.exe -w \pipe\<name>`；PowerShell 侧用 `[System.IO.Directory]::GetFiles("\\.\pipe\")` 交叉核对名字。
**失败分支**：pipelist 被杀软拦截时改走对象目录枚举；`accesschk` 报路径无效时说明名字不是对象路径，改用完整 `\Device\NamedPipe\<name>`；枚举为空说明当前会话看不到该命名空间，换交互式会话再试。

### Step 2：确认角色与权限落差，选定路线

**目的**：判断是"我们做服务端等它连"还是"我们做客户端连它"，以及服务端令牌是否高于当前用户。
**命令**：`whoami /priv` 看有没有 `SeImpersonatePrivilege`，`Get-CimInstance Win32_Service | Where-Object { $_.StartName -match 'SYSTEM|LocalSystem' }` 找高权限服务。
**失败分支**：没有 `SeImpersonatePrivilege` 时冒充路线直接不可行，改走 ACL 越权或文件替换；服务列表为空说明权限不足以查询，转从二进制字符串与配置文件里找服务名与管道名。

### Step 3：抢注名字或伪造服务端

**目的**：在窗口内占住名字，成为后续高权限连接的对手方。
**命令**：`CreateNamedPipeW(L"\\\\.\\pipe\\<name>", PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 255, 4096, 4096, 0, NULL)` 循环重试，并记录每次的 `GetLastError()`。
**失败分支**：`ERROR_ACCESS_DENIED`(5) 是名字已被占或 ACL 拒绝，先用 `pipelist` 确认是被占，再用 `accesschk` 确认被拒；`ERROR_PIPE_BUSY`(231) 是实例满，换个名字或等实例释放；成功但立刻被关，说明服务侧有清理逻辑，要缩短占位到连接之间的间隔。

### Step 4：触发高权限方连接并取令牌

**目的**：让 SYSTEM 或服务进程作为客户端连进来，再把它的令牌复制成主令牌。
**命令**：`ConnectNamedPipe` 成功后 `ImpersonateNamedPipeClient`，再 `OpenThreadToken(TOKEN_DUPLICATE | TOKEN_QUERY)` 与 `DuplicateTokenEx(SecurityImpersonation, TokenPrimary)`。
**失败分支**：`ERROR_CANNOT_IMPERSONATE`(1368) 多半是客户端还没写数据或令牌级别不足，先让客户端写 1 字节再模拟；`ERROR_NO_TOKEN`(1008) 说明线程上没有令牌，检查是否在另一个线程里调用；拿到令牌但 `DuplicateTokenEx` 失败，通常是权限位不够，补 `TOKEN_ALL_ACCESS` 或改用 `TOKEN_DUPLICATE`。

### Step 5：落地与复现验证

**目的**：确认拿到的是目标身份，并且能稳定复现而不是一次偶然。
**命令**：`CreateProcessAsUserW(dup, L"C:\\Windows\\System32\\cmd.exe", L"/c whoami /priv > C:\\Windows\\Temp\\p.txt", ...)` 之后读回该文件。
**失败分支**：进程起来但立刻退出，查令牌的会话 ID 是否与服务一致（0 与 1 的差异）；读到 `Access is denied` 说明落盘路径 ACL 不允许，改写到 `%TEMP%` 或直接回连；重复三次结果不同说明是竞态，回到 Step 3 加循环与延迟。

## 常见变体与绕过

- **首实例抢占**：服务未置 `FILE_FLAG_FIRST_PIPE_INSTANCE`，同名多实例共存，攻击者先建占位让受害者连到自己；判据是服务日志没有创建失败而管道已被非服务进程监听。
- **强制认证组合**：用 EFSRPC 或 SpoolSS 让目标回连 `\\<attacker>\pipe\<name>` 再冒充；判据是目标侧出现指向攻击者主机的 SMB 出站连接。
- **识别级别降级**：客户端令牌只有 `SecurityIdentification` 时放弃起进程，改做文件与注册表读取；判据是模拟成功但 `CreateProcessAsUser` 返回 `ERROR_PRIVILEGE_NOT_HELD`(1314)。
- **ACL 窗口利用**：服务先建管道后 `SetSecurityInfo`，攻击者在两步之间连接或建实例；判据是循环脚本能在 1 秒内稳定命中一次。
- **消息边界错位**：服务端用 `PeekNamedPipe` 的长度分配缓冲却按字节模式读，超长消息造成截断或溢出；判据是发送长度大于 4096 时服务端崩溃或返回 `ERROR_MORE_DATA`。
- **多实例状态串扰**：服务把"当前客户端"存在全局变量里，两个连接交替读写即可串数据；判据是单客户端稳定、双客户端偶发。
- **服务重建间隙**：服务重连时先 `CloseHandle` 再重建同名管道，攻击者在这个间隙占位；判据是 `pipelist` 里名字短暂消失后 owner 变了。
- **远程管道复用**：`PIPE_REJECT_REMOTE_CLIENTS` 未置位时走 SMB 的 `\\host\pipe\<name>` 连接，把本地原语搬到远程；判据是远程 `net use` 能建立且管道可读写。

## 工具与脚本模板

    - `pipelist64.exe`：列出全部命名管道与监听进程，首次运行加 `/accepteula` 静默。
    - `accesschk64.exe -w \pipe\<name>`：确认当前用户对该管道是否可写、是否可建实例。
    - `[System.IO.Directory]::GetFiles("\\.\pipe\")`：纯 PowerShell 枚举管道名，不依赖外部工具。
    - `handle64.exe -a -p <pid>`：看目标进程持有哪些管道句柄，定位真正的服务端。
    - Process Monitor：过滤 `CreateFile` 且路径含 `\pipe\`，抓抢注窗口的真实时序。
    - `sc.exe qc <service>`：读服务的 `StartName` 与依赖链，判断是否 SYSTEM 运行、启动有多慢。
    - `whoami /priv` 与 `whoami /groups`：确认 `SeImpersonatePrivilege` 与当前完整性级别。
    - `net use \\<host>\ipc$`：粗测 SMB 可达性，配合管道名验证远程入口是否开放。
    - RpcView 或 RpcEnum：枚举可强制认证的接口与端点，找 EFSRPC 与 SpoolSS。
    - `impacket-rpcdump`（Linux 侧）：列出远程端点，确认强制认证通道是否还在服务。
    - mimikatz 的 `token::whoami`：冒充后校验当前线程令牌，避免自己骗自己。
    - Wireshark 过滤 `smb2` 或 `dcerpc`：确认强制认证请求真的发出去了，而不是本地就失败。

```c
HANDLE h = CreateNamedPipeW(L"\\\\.\\pipe\\squat",
    PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
    255, 4096, 4096, 0, NULL);
while (!ConnectNamedPipe(h, NULL) &&
       GetLastError() != ERROR_PIPE_CONNECTED) Sleep(10);
ImpersonateNamedPipeClient(h);
OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &tok);
DuplicateTokenEx(tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup);
CreateProcessAsUserW(dup, L"C:\\Windows\\System32\\cmd.exe", L"/c whoami", NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `ConnectNamedPipe` 返回 FALSE，错误码 535 | 客户端在调用之前就已连上 | 把 535 当成功，直接进入读取阶段 |
| `CreateNamedPipeW` 返回 `INVALID_HANDLE_VALUE`，错误码 5 | 名字被占位或 ACL 拒绝 | 先用 `pipelist` 区分被占与被拒 |
| `ImpersonateNamedPipeClient` 返回 1368 | 客户端尚未写数据，或令牌模拟级别不足 | 让客户端先写 1 字节，再查令牌级别 |
| 冒充成功但访问文件全是 `ACCESS_DENIED` | 线程已切到客户端身份，资源 ACL 不放行 | 显式 `RevertToSelf`，或改目标路径 |
| 远程 `\\host\pipe\<name>` 连不上 | 置了 `PIPE_REJECT_REMOTE_CLIENTS` 或被防火墙拦 | 改本地或回环入口，另找未置位实例 |
| 收到的消息被截断且长度不符 | 类型与读模式混用，或缓冲小于消息长度 | 统一消息模式，先 `PeekNamedPipe` 取长度 |

- 验证：`pipelist` 与对象目录枚举结果一致，说明管道名没有拼写或大小写偏差。
- 验证：`accesschk` 显示当前用户拥有 `FILE_CREATE_PIPE_INSTANCE`，才说明抢注在权限上可行。
- 验证：冒充后 `whoami /groups` 出现目标账户 SID 与 `High Mandatory Level`，才说明令牌真的拿到了。
- 验证：`CreateProcessAsUserW` 起的新进程在 `Get-Process` 的 Owner 列显示目标账户，而不是命令返回 0 就算成功。
- 验证：连续复现三次以上且每次身份一致，才能排除"刚好抢到一次"的竞态假象。

## 进阶方向

- NPFS 中 `FILE_OBJECT->FsContext2` 指向的 CCB 在实例关闭时的释放顺序，关闭与读取并发是否存在可用的 UAF 窗口。
- `PIPE_REJECT_REMOTE_CLIENTS` 置位后，回环地址与 SMB 别名（localhost、机器名、IP）是否仍有旁路。
- 强制认证通道的可用性矩阵：EFSRPC、SpoolSS、DFSCoerce 各自的补丁状态与触发前置条件。
- 机器账户令牌与 SYSTEM 令牌在 `CreateProcessAsUserW` 下的差异，特别是会话 0 隔离与 `SeAssignPrimaryTokenPrivilege` 的作用。
- 用 ETW 的 `Microsoft-Windows-Kernel-File` 与 Process Monitor 量化抢注窗口长度，得出可稳定命中的时间预算。
- SCM 命名规律：服务名、显示名与管道名之间的对应关系，能否从注册表直接推导出可抢的名字。
- 管道 ACL 与 SMB 安全描述符的传递细节：远程连接时访问检查用的是客户端令牌的哪个 SID。
- 多实例服务端的状态共享设计，如何从代码里区分"每实例上下文"与"进程级上下文"。

## 参考来源

- Microsoft Learn：Named Pipes 概念与 `CreateNamedPipeW` 参考页
- Microsoft Learn：Client Impersonation 与 `SECURITY_IMPERSONATION_LEVEL` 枚举说明
- Windows Internals（第 7 版）：I/O 管理器与 NPFS 相关章节
- Sysinternals：Pipelist 与 AccessChk 官方文档
- James Forshaw：Windows Exploitation Tricks 系列中关于命名管道与模拟的篇章
- Andrea Pierini：PrintSpoofer 与 GodPotato 的强制认证利用分析
