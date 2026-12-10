---
title: "CTF Reverse - Move 与 Aptos 合约：字节码、资源模型与反编译"
categories: ["reverse"]
topics:
  - "Move 字节码结构"
  - "资源与能力模型"
  - "反编译工具链"
  - "CTF 里的链上题目"
signals:
  - "附件是 .mv 字节码或 Move 源码片段"
  - "题面提到 Aptos、Sui、Move、account、resource"
  - "给了 `aptos` CLI 或 devnet 脚本"
  - "常量池里出现 `0x1::` 开头的模块名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Move 与 Aptos 合约：字节码、资源模型与反编译

> **适用版本**：Aptos CLI 4.x 与 Move 2024 edition；`aptos move disassemble` 的选项名、`aptos move decompile` 是否存在及其输出格式随版本变化，逐条需实测
> **最后更新**：2026-12-10
> **覆盖**：Move 字节码怎么读、资源语义、本地跑起来
> **参考**：aptos.dev 文档站、aptos-labs/aptos-core、move-language/move、Move Book、Sui 文档站

**与既有文章的分工**：本文只处理 Move 字节码的索引表结构、资源/能力语义与 localnet 复现；通用的静态分析套路（污点、交叉引用、反编译器使用）见 `reverse-static-analysis.md`，同为账户模型但指令集与运行时完全不同的链上目标见 `reverse-solana-bpf.md`。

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

**信号一：附件里躺着 `.mv` 或 `Move.toml`**
`.mv` 是 `move-binary-format` 的自定义序列化产物，文件头不是 ELF/Mach-O 魔数，`file` 命令只会说 data。看到 `Move.toml` 或 `sources/*.move` 则说明给了源码，可以直接进入口函数分析。两者同时出现时优先信源码，再用字节码核对发布产物是否被裁剪。

**信号二：题面出现 Aptos、Sui、Move、account、resource 这些词**
Move 的资源模型是链上独有的：资源不能被复制或丢弃，只能被移动，且必须挂在某个地址下。题面一旦强调"只有某账户能取"、"资源被锁住"，基本就是 `MoveFrom`/`signer` 语义题。Sui 用对象模型包装了同一套字节码，指令层面高度相似。

**信号三：常量池里出现 `0x1::` 开头的模块名**
`0x1` 是 Move 标准库地址（`0x1::signer`、`0x1::coin`、`0x1::account`、`0x1::string`）。反汇编文本里成片出现 `0x1::` 说明这是标准 Move 合约而非手写汇编。`0x1::account::SignerCapability` 出现时要立刻警觉：它是把 signer 授权持久化的典型手法。

**信号四：给了 `aptos` CLI 命令或 devnet/localnet 脚本**
说明出题人期望你"真的跑起来"，flag 往往在交易执行后的资源字段或事件里，而不是静态可读。先确认脚本里的网络是 `localnet`、`devnet` 还是给定的 RPC，三者账户状态完全不同。若脚本含 `aptos init` 与 `publish`，直接照抄即可复现环境。

**信号五：提交物是一串 64 位十六进制地址或一段资源 JSON**
这表示题目已经跨过字节码层，考的是链上数据还原：按地址查 `resources`、按版本查交易、从事件里取字段。此类题通常不需要反编译，但需要用 RPC 的 `get_account_resources` / `get_account_transactions` 把状态取全。

Triage 决策（按序命中即停）：

1. 有 `.mv`：走反汇编路线，先拿到带索引的文本，再按函数切分。
2. 只有 `sources/*.move`：直接读 `entry`/`public` 函数与所有 `assert!`，跳过反编译。
3. 有 localnet/devnet 脚本：先本地复现环境，把 `publish` 与目标 `entry` 跑通。
4. 只有地址或资源 JSON：走 RPC 取状态，放弃静态分析。
5. 以上都不成立：回到通用字节码 triage，按容器格式判类型。

## 核心知识点

### 1. `CompiledModule`：读 Move 就是顺着索引表跳

`.mv` 不是机器码，而是 `move-binary-format` 定义的若干张表。每张表都是 `Vec<T>`，表与表之间只存 `u16` 索引，没有任何指针或偏移量，所以反汇编器能做的一件核心事情就是把索引翻译成名字：

```rust
// move-binary-format::CompiledModule, 字段名照官方 file_format
struct CompiledModule {
    module_handles: Vec<ModuleHandle>,        // 自身与被 import 的模块: 地址索引 + 名字索引
    struct_handles: Vec<StructHandle>,        // 类型名 + abilities + 是否泛型
    function_handles: Vec<FunctionHandle>,    // 名字 + 参数/返回签名索引 + 可见性
    struct_defs: Vec<StructDefinition>,       // field_information -> 每个字段的 TypeSignature
    function_defs: Vec<FunctionDefinition>,   // acquires_global_resources + code 索引
    code: Vec<CodeUnit>,                      // locals 签名 + Vec<Bytecode>
}
```

实操顺序是固定的：先由 `module_handles[0]` 确认模块身份（地址 + 模块名），再从 `function_defs[i].code` 跳到对应 `CodeUnit`，然后按指令里的 `FunctionHandleIndex`、`StructDefinitionIndex`、`SignatureIndex` 回查各表。`function_defs[i].acquires_global_resources` 就是这份函数会触碰的资源清单，反汇编文本里表现为函数签名后的 `acquires`。

失败分支：把 `.mv` 当 ELF 拖进 IDA 只会得到一堆无法解释的字节，必须先过 disassembler 转成带索引的文本，再谈阅读。

### 2. 资源与字节码操作：谁能 `MoveFrom` 决定谁能取

资源（带 `key` ability 的 struct）在存储层的唯一入口和出口就是这五条指令。它们全部以地址为键，而地址来自 `&signer` 参数，不是来自指令本身：

```text
move_to<T>(&signer, T)          -> MoveTo           // 存到 signer 地址下
move_from<T>(&signer): T        -> MoveFrom         // 从 signer 地址取出
exists<T>(address): bool        -> Exists
borrow_global<T>(address): &T   -> BorrowGlobal
borrow_global_mut<T>(address)   -> BorrowGlobalMut  // 返回 &mut T
// ability: key = 可作账户根资源; store = 可嵌进别的 struct
//          copy / drop = 能否复制 / 丢弃 (资源型 struct 两者都没有)
```

`key` 决定它能否被 `MoveTo`/`BorrowGlobal`，`store` 决定它能否作为字段被另一个资源包住。`copy`/`drop` 缺省即"不可复制、不可丢弃"，这正是"资产"语义的来源：一份 `Coin` 只能被移动，不会凭空增殖。

`signer` 是唯一能证明"我代表某地址"的原始类型，用户代码无法构造，只能由 VM 在交易入口按发送者生成。`SignerCapability` 是把一个 signer 的授权"存起来"的常见模式——谁持有那个资源，谁就能代该地址签发。因此看到 `MoveFrom`，真正要问的是：这个 `&signer` 从哪来，是交易发送者本人，还是某个持有 capability 的模块。

失败分支：以为看到 `MoveFrom` 就能对任意地址取值——地址由 signer 决定，必须回溯 signer 的提供方。

### 3. 入口与可见性：从 `entry` 往下走调用链

链上可被外部触发的只有 `entry` 函数（以及被它调用的 `public` 函数）。`public(friend)` 挡在模块之外，`acquires` 是编译期与字节码验证期都会检查的声明：

```move
// 可见性在 FunctionHandle::visibility, 是否入口在 FunctionDefinition::is_entry
public entry fun claim(account: &signer, amount: u64) acquires Vault {
    // public         跨模块可调
    // public(friend) 仅 friend 模块可调
    // entry          可作交易入口, 返回类型必须是 ()
    // acquires       声明本函数会 MoveFrom/BorrowGlobal 的资源
}
```

`acquires` 不是注释：漏写会在字节码验证期被拒，写多了只是冗余。分析时的做法是从每个 `is_entry = true` 的 `function_def` 出发，沿 `Call`/`CallGeneric` 指令的 `FunctionHandleIndex` 递归展开，把每条路径上 `acquires` 声明的资源收集起来，最终落到真正写字段的 `WriteRef` 或 `MoveTo`。

CTF 题里常见的陷阱是 `#[test]` 与 `#[test_only]`：标了 `test_only` 的模块或函数在 `aptos move publish` 的产物里根本不存在。如果源码里有一段"检查 flag 是否等于某值"的逻辑带 `#[test_only]`，那它永远不会在链上执行，必须以反汇编出的 `function_defs` 为准判断代码是否真的发布。

失败分支：只读源码就断定链上行为——发布产物可能删掉了 `test_only` 代码，也可能被 `public(friend)` 挡住，必须以字节码的可见性位为准。

### 4. 反编译工具：先反汇编，再手工成源码

两条路：Aptos CLI 自带的 `disassemble`/`decompile`，和 `move-language/move` 仓库里的 `move-disassembler`。前者省事，后者对纯 `.mv` 附件更直接：

```bash
# 反汇编成带索引的文本, 是后续所有分析的底稿
aptos move disassemble --bytecode-path build/pkg/bytecode_modules/vault.mv
# 新版 CLI 提供 decompile, 输出接近源码; 子命令与输出格式随版本变化, 需实测
aptos move decompile --bytecode-path vault.mv
# 独立工具: move-language/move 仓库内
cargo run --bin move-disassembler -- vault.mv > vault.dis
```

推荐流程是"反汇编 → 按函数切段 → 手工还原源码 → localnet 验证"。反汇编文本里每个函数都带 `// function_def #N` 与 `locals` 声明，栈式指令的可读性其实不差：`Call`、`MoveLoc`、`CopyLoc`、`ImmBorrowLoc` 基本能一对一映射回源码。

常见还原障碍有两个。一是泛型实例化：`CallGeneric` 后面跟 `type_instantiation` 索引，要去 `struct_handles` 与签名表回查才能知道 `T` 具体是什么，工具常常只打出 `T0`。二是内联与 `vector` 操作的展开：编译器把 `vector::push_back` 之类展开成一串 `VecPushBack`，源码里的循环结构会被打散。

失败分支：`decompile` 直接报错或输出不可读时不要在工具链上耗时间，退回 `disassemble` 的文本手工读，信息量是一样的。

### 5. 本地验证：`aptos init` 到 `move run` 的最小闭环

`localnet` 是唯一能随意重置状态的环境，也是验证"我这个输入能不能拿到资源"的最快路径。注意 `--profile` 要在每一步保持一致，否则会用错账户：

```bash
aptos init --network localnet --profile localtest
aptos node run-local-testnet --with-faucet --force-restart   # 另开一个终端常驻
aptos move publish --profile localtest
aptos move run --profile localtest \
  --function-id 0xCAFE::vault::claim --args address:0x1
aptos account list --profile localtest --query resources     # 读回资源字段
```

`--function-id` 必须是 `<地址>::<模块名>::<函数名>`，地址要补成完整 64 位十六进制（`0xCAFE` 会被接受但打印时补零）。`--args` 要带类型前缀，`address:`、`u64:`、`u8:`、`bool:`、`hex:` 各对应一种，纯数字默认按 `u64` 解析。读事件用 `--query events`（部分版本子命令名不同，需实测），事件里常直接带 flag 字段。

失败分支：`aptos move run` 报 `FUNCTION_NOT_FOUND` 或 `TYPE_MISMATCH` 时，先核模块名大小写与 `--args` 的类型前缀，再核该函数是否真是 `entry`。

### 6. CTF 载体：flag 在资源字段里，或在只有特定 signer 能调的 entry 里

绝大多数 Move 题的形状是固定的：一个 `Vault`/`Flag` 资源被 `MoveTo` 到某地址，取出的唯一路径是一个带 `assert!` 前置条件的 entry。于是分析可以拆成三步——找常量、找写字段的函数、逆推调用条件：

```text
1) strings / 常量池 grep: flag, secret, admin, assert 的报错文案
2) 在 disassembly 里按名定位写这些字段的 function_def
3) 记下它的 acquires 列表 -> 确定涉及哪个资源 struct 与哪个地址
4) 回溯调用链到 entry, 检查 signer 来源与每一处 assert! 条件
5) localnet + 自建账户, 按还原出的参数调 entry, 读资源字段取 flag
```

第 3 步的地址是关键：`MoveTo` 的目标地址往往写在指令前的 `LdConst` 里（一个 `address` 常量），而 `MoveFrom` 的地址来自 signer。两者不一致时，通常意味着中间有个 `SignerCapability` 或一次 `borrow_global` 转手，顺着 `BorrowGlobal` 找到持有者即可。

第 5 步的价值在于证伪：如果按还原出的条件在 localnet 上都拿不到，说明漏了某个前置断言或资源依赖（比如需要先 `register` 一个 `Coin` 账户）。用 `--profile` 切换不同账户重跑，能快速区分"条件写错"和"语义理解错"。

失败分支：localnet 上反复失败时先怀疑环境（账户未注册资源、余额不足、模块地址不匹配），不要过早判定"题目另有机关"。

## 攻击链与解题流程

### Step 1：拿到可读的反汇编

**目的**：把 `.mv` 变成能按函数切开、能 grep 的文本，这是后续所有判断的唯一底稿。
**命令**：`aptos move disassemble --bytecode-path vault.mv > vault.dis`，工具不可用时改用 `move-disassembler`。
**失败分支**：报 `unknown version` 说明字节码版本高于本地工具，换用与题目同版本的 CLI，或按 `file_format` 手工解析表头。

### Step 2：从 entry 画出调用链

**目的**：把所有外部可达路径列全，避免只盯住题面提到的那一个函数。
**命令**：在 `vault.dis` 里 `grep -n "is_entry" ` 与 `grep -n "^// function_def"`，按 `Call` 的目标索引逐层展开。
**失败分支**：`CallGeneric` 的目标显示为 `T0` 时，回查 `type_instantiation` 索引对应的具体类型，否则会误判调用的是另一个重载。

### Step 3：定位资源写入点与前置断言

**目的**：找到"哪个函数写了 flag 所在字段"，以及它要求什么条件才肯写。
**命令**：`grep -n "MoveTo\|WriteRef\|Abort\|assert" vault.dis`，把 `Abort` 前的比较链手工还原成条件表达式。
**失败分支**：断言散落在被调用的 `public` 函数里时容易漏看，需要对每个被调函数都过一遍其 `Abort` 位置。

### Step 4：在 localnet 复现并验证

**目的**：用真实执行确认还原出的条件成立，而不是纸面推演。
**命令**：`aptos init --network localnet` → `publish` → `aptos move run --function-id ... --args ...`。
**失败分支**：执行 `abort` 时看 abort code，把它对回源码里的 `assert!` 序号，能立刻定位是哪一条条件不满足。

### Step 5：把验证过的输入映射回题目要求

**目的**：产出题面要的东西——可能是 flag 字符串、可能是一笔能成功的交易参数。
**命令**：`aptos account list --query resources` 读回资源字段，或用交易哈希查事件。
**失败分支**：资源里只有哈希而无明文时，回头检查是否有 `WriteRef` 写到了另一个资源或事件里。

## 常见变体与绕过

- 变体一：只给源码不给 `.mv`——直接读 `sources/*.move`，重点看 `entry` 与所有 `assert!`，再核对 `Move.toml` 里的地址别名是否与实际发布地址一致。
- 变体二：给的是 Sui 合约——字节码同源但对象模型不同，资源以 object 形式存在，`MoveTo` 换成对象转移，`signer` 语义弱化，按 Sui 的 entry 与 `Transfer` 语义重读。
- 变体三：校验逻辑写在 `#[test_only]` 模块里——它在发布产物中不存在，必须反汇编确认，否则会对着一段链上永远不会执行的代码分析半天。
- 变体四：取资源的条件依赖 `SignerCapability`——顺着 `BorrowGlobal` 找到 capability 的持有模块，再找谁能调用那个模块的入口。
- 变体五：flag 藏在事件而非资源里——事件不占存储、可被 `--query events` 直接读出，反汇编时注意 `EmitEvent` 前后的字段构造。
- 变体六：题目要求构造一笔"能通过验证但语义异常"的交易——重点在参数边界（`u64` 溢出在 Move 里会 abort，不会回绕）与类型前缀是否被正确解析。

## 工具与脚本模板

**模板一：反汇编并把函数切成独立片段**

        aptos move disassemble --bytecode-path vault.mv > vault.dis
        awk '/^\/\/ function_def/{f=$0; n++} {print > ("func_" n ".txt")}' vault.dis

第一行产出全量反汇编；第二行按 `function_def` 注释切分，每个函数一个文件，便于逐个函数对照源码阅读。

**模板二：从反汇编抽调用图（Python）**

        import re, sys
        txt = open(sys.argv[1], encoding="utf-8").read()
        cur = None
        for line in txt.splitlines():
            m = re.match(r"// function_def #(\d+)", line)
            if m: cur = "f" + m.group(1)
            c = re.search(r"Call(?:Generic)?\(.*?(\d+)", line)
            if c and cur: print(f"{cur} -> handle#{c.group(1)}")

用 `function_def` 编号当节点、`Call` 的 handle 索引当边，先得到粗粒度调用图，再回表把 handle 索引换成函数名。

**模板三：一条命令验证 entry 调用**

        aptos move run --profile localtest \
          --function-id 0xCAFE::vault::claim \
          --args address:0x1 u64:100

`--profile` 决定用哪个私钥签名，`--function-id` 是完整三段的函数标识，`--args` 按参数顺序给且必须带类型前缀。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `.mv` 当 ELF 拖进 IDA | 没有任何可识别函数，全是数据 | 先 `disassemble` 成文本，再导入 IDA 当纯数据读 |
| 忽略 `acquires` 声明 | 反编译还原出的函数少了资源访问 | `acquires` 是验证期强制的，可作为"这个函数一定碰了哪些资源"的可靠线索 |
| 拿源码当链上真相 | 分析的函数在链上根本不存在 | `#[test_only]` 代码不进发布产物，必须以反汇编的 `function_defs` 为准 |
| 以为 `MoveFrom` 能指定任意地址 | 构造的交易一直 abort | 地址由 `&signer` 决定，只能取签名者自己地址下的资源 |
| `--args` 漏类型前缀 | 报 `TYPE_MISMATCH` 或参数被解析成错误类型 | 每个参数都写 `address:`/`u64:`/`bool:` 前缀，地址补足 64 位 |
| 泛型调用只看到 `T0` | 误判实际调用的重载 | 回查 `type_instantiation` 索引，在 `struct_handles` 与签名表里还原真实类型 |

## 进阶方向

- 读 `move-binary-format` 的 `file_format.rs`，手写一个最小解析器，摆脱对 CLI 版本的依赖。
- 研究 Move Prover 的规约（`spec` 块）在字节码中的残留，规格化的合约往往透露出题人想保护的不变量。
- 对比 Aptos 与 Sui 的字节码差异：Sui 的对象模型把 `MoveTo` 语义改写为对象转移，同一份逻辑在两边反汇编形态不同。
- 分析 `SignerCapability` 类授权模式的通用漏洞面：谁能调用 `rotate`/`revoke` 类入口，谁就实际控制了被授权的地址。
- 把 localnet 与 RPC 的 `get_account_resources`/`get_account_transactions` 结合，做"从链上状态反推合约逻辑"的纯黑盒分析。

## 参考来源

1. **Aptos Developer Documentation** — 官方文档站，合约发布、CLI 与 localnet 章节入口 — https://aptos.dev/ — 访问于 2026-12-10
2. **aptos-labs/aptos-core** — 含 `aptos` CLI、`aptos-vm` 与 `move-binary-format` 源码 — https://github.com/aptos-labs/aptos-core — 访问于 2026-12-10
3. **move-language/move** — Move 编译器、`file-format` 定义与 `move-disassembler` 工具 — https://github.com/move-language/move — 访问于 2026-12-10
4. **The Move Book** — Move 语言、资源模型与 ability 系统的教程入口 — https://move-book.com/ — 访问于 2026-12-10
5. **Move 官方文档站** — Move 语言参考与字节码说明的稳定入口 — https://move-language.github.io/move/ — 访问于 2026-12-10
6. **Sui Documentation** — Sui 文档站，Move 与对象模型相关章节入口 — https://docs.sui.io/ — 访问于 2026-12-10
