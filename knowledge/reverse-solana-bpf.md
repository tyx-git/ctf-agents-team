---
title: "CTF Reverse - Solana BPF 程序逆向：eBPF 变体与账户模型"
categories: ["reverse"]
topics:
  - "SBF/eBPF 指令集"
  - "账户与指令数据布局"
  - "Anchor 框架特征"
  - "反编译与验证"
signals:
  - "附件是 .so 的 Solana program 或 .json 部署产物"
  - "反汇编里是 eBPF 指令（`ldxdw`/`call`/`exit`）"
  - "题面提到 Anchor、IDL、account、instruction data"
  - "符号里出现 `entrypoint` 或 `sol_log`"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Solana BPF 程序逆向：eBPF 变体与账户模型

> **适用版本**：Solana 1.18 / 2.x 的 sBPF v1–v3；Anchor 0.29–0.31；LLVM 15–19 的 `llvm-objdump`（BPF target）；`solana_rbpf` 0.8 及以上。sBPF v3 新增指令表与 Anchor 0.31 的 IDL 字段名需实测。
> **最后更新**：2026-12-10
> **覆盖**：链上程序字节码结构、指令 8 字节定长编码与寄存器约定、entrypoint input 序列化、AccountInfo 账户模型、Anchor discriminator 与 IDL 定位、本地 validator 复现与 flag 判据
> **参考**：Solana 官方开发者文档与链上程序章节、solana-labs/solana 与 coral-xyz/anchor 仓库、LLVM objdump 命令手册

**与既有文章的分工**：本文只处理 Solana 链上程序的 sBPF 字节码与账户数据布局，通用 ELF／反编译器流水线见 `reverse-static-analysis.md`；Go 二进制特有的 pclntab 与函数表重建见 `reverse-golang-pclntab.md`，两者与本文的入口识别思路可以互为参照。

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

**信号一：ELF 头是 EM_BPF** 用 `readelf -h` 看，`Machine` 显示为 `Linux BPF`（e_machine=247），`e_flags` 则用来区分 sBPF 版本（v1 通常为 0，高版本带标志位，需实测）。文件通常只有几十 KB，`DT_NEEDED` 为空，找不到 libc、libcrypto 之类依赖。这是判断"这不是普通 Linux eBPF"的第一道分界线。

**信号二：入口符号残留** 未 strip 的产物在 `.symtab` 里保留 `entrypoint`、`sol_log_`、`sol_invoke_signed_c`、`sol_deserialize`、`abort` 等名字，`FUNC` 类型项集中在 `.text` 起始处。有 `entrypoint` 就说明是 `solana-program` 风格的入口，`sol_deserialize` 的存在意味着 input 由框架帮你拆。

**信号三：指令形态** 反汇编里全是 8 字节定长指令，`ldxdw`、`stxdw`、`call`、`exit` 反复出现，栈访问一律写成 `[r10 - 0x...]`，寄存器名只到 `r10`。看不到 x86 的 ModRM、ARM 的条件位，也看不到变长编码——这是 sBPF 最稳定的形态特征。

**信号四：Anchor 痕迹** 字符串区出现 `anchor`、`Instruction: `、`AccountDiscriminatorMismatch`、`ConstraintSeeds`、`anchor_lang` 一类日志，`.rodata` 里有一簇 8 字节高熵常量连续排布。这些常量就是 dispatch 的比较对象，直接决定能否反查指令名。

**信号五：部署产物** 附件是 `solana program show` 或 RPC `getAccountInfo` 导出的 `.json`，里面带 `programId`、`authority`、`dataLen`、`data`（base58/base64）。题面若给出 base58 公钥或 `declare_id!` 的字面量，说明程序已被部署到某个已知地址，可远程 dump。

**为什么按这个顺序**：先回答"能不能解"（是程序还是数据、字节码能不能被解码），再谈"语义是什么"。反过来一上手就丢进反编译器，往往在 strip 过的产物上耗掉大半时间，最后连 `entrypoint` 都没找到。

**什么时候不该用本文**：目标是链下客户端（TypeScript／Rust SDK）、前端签名逻辑或钱包交互时，逆向对象是 JS 或原生二进制，指令级方法完全用不上，回到通用 RE 流程即可。

Triage 决策（按序命中即停）：
1. `readelf -h` 的 `Machine` 是 BPF 且带 `entrypoint` 符号 → 按本文第 2、3 节走 input 反序列化。
2. `.rodata` 出现 8 字节常量簇且带 Anchor 字符串 → 按第 4 节算 `sha256("global:<name>")[..8]` 反查指令名。
3. 只有 `callx`、大量 `lddw` 立即数、无 `sol_deserialize` → 手写汇编或内联展开的变体，退到第 1 节指令级解码。
4. 文件根本不是 ELF，只有一段 base64 → 先解码，判断是账户 data 还是程序字节码。
5. 拿到的是账户 data 而非程序 → 转去分析账户布局与序列化格式，不再求控制流。

## 核心知识点

六节按"字节码长什么样 → 参数怎么来 → 账户怎么改 → 框架怎么分发 → 用什么反编译 → 怎么本地验证"排列，命中信号时可以只读对应一节；但第 2、3 节建议连读，因为 input 布局与 `AccountInfo` 本来就是同一段内存的两种视角。

### 1. sBPF 指令集与寄存器约定

sBPF 是 Linux eBPF 的分支，只有 11 个 64 位寄存器：`r0` 是返回值（也是 syscall 返回），`r1`–`r5` 传参且 `call` 之后内容失效，`r6`–`r9` 由被调方保存，`r10` 是只读栈帧指针。指令 8 字节定长：opcode 1 字节、dst 与 src 各 4 位、off 是 i16、imm 是 i32；`lddw`（0x18）是唯一占两个槽（16 字节）的指令，第二个槽的 imm 拼成高 32 位。与 Linux eBPF 的关键差异是没有 map、多了 `callx`（寄存器间接调用），且 `call imm` 的 imm 不是 syscall 号而是 **syscall 名的 murmur3-32 哈希**——这一条决定了能否按名字还原调用。

两个常被忽略的细节：栈帧上限固定为 4 KB，`r10` 只能当栈基址读，任何"写 `r10`"的指令都会被 verifier 拒绝，所以反汇编里看到 `r10` 出现在 dst 位就说明解码错位；`exit` 时 `r0` 的值就是程序返回码，Anchor 的成功路径固定返回 0，任何非 0 返回都对应一条 `error!`。

```python
import struct
OPS = {0x18:"lddw",0x79:"ldxdw",0x7b:"stxdw",0xbf:"mov64",0x0f:"add64",
       0x85:"call",0x8d:"callx",0x95:"exit",0x55:"jeq",0x05:"ja"}
def dis(blob, base=0):
    i, out = 0, []
    while i < len(blob):
        op, regs, off, imm = struct.unpack_from("<BBhi", blob, i)
        out.append((base+i, OPS.get(op, "op%#04x" % op), regs & 0xf, regs >> 4, off, imm))
        i += 16 if op == 0x18 else 8
    return out
```
失败分支：遇到表里没有的 opcode 不要猜——sBPF 扩展了 `callx`、`lmul`、`sdiv`、`bswap` 等，先把原始 8 字节打印出来，再去对 `solana_rbpf` 的 `ebpf.rs` 定义表。

### 2. entrypoint 与 input 序列化

真正的入口签名是 `unsafe extern "C" fn entrypoint(input: *mut u8) -> u64`，只有一个 `input` 指针，指向一段 u64 对齐的字节流，而不是三个 C 指针。布局是：账户数、逐账户的 `duplicated` 标记与字段、program_id、指令数据长度、指令数据。`sol_deserialize` 就是把这段流还原成 `&[AccountInfo]` 与 `&[u8]`，所以反编译里第一件事通常是读 `[r1]` 取账户数。

不同 loader 版本的字段不完全一致：较新的序列化会在账户末尾追加原始长度之类的元数据字段，版本对不上时整体偏移。实用的版本判据是先按上面的布局解一次，看账户 key 是否落在合法的 32 字节曲线点、`executable` 是否只有 0/1 两个值——全部合理才说明布局选对了（具体版本差异需实测）。

```text
u64 n_accounts
repeat n_accounts:
  u64 duplicated     ; 1 = 与上一账户同 key，后续字段全部省略
  u64 lamports, u64 data_len
  u8  data[data_len] ; 按 8 字节对齐填充
  u8  key[32], u8 owner[32]
  u64 executable, u64 rent_epoch
u8  program_id[32]
u64 ix_data_len
u8  ix_data[ix_data_len]
```
失败分支：若 `data_len` 读出天文数字，说明偏移已错位——Anchor 的账户顺序由 IDL 的 `accounts` 数组决定，optional 账户会用 `duplicated` 占位，必须按 IDL 顺序而非调用顺序解析。

### 3. AccountInfo 账户模型与状态改写

`AccountInfo` 的字段顺序是固定的，在 sBPF 里它们是指向 input 缓冲区的指针：`key` 是 32 字节公钥，`lamports` 与 `data` 都是 `Rc<RefCell<&mut _>>`，`owner` 是 32 字节公钥，`executable` 是 bool，`rent_epoch` 是 u64。`data` 的可变切片直接映射到链上账户存储，**改 `data` 就是改状态**，没有额外的写回步骤。权限不靠指针表达，靠 runtime 在反序列化时置位的 `is_signer`／`is_writable` 标志，程序里必须自己校验 `account.owner == program_id`——CTF 里的"任意账户写入"几乎都是漏了这一句。

`lamports` 与 `data` 是两套独立的可变引用：转账要同时改两个账户的 `lamports` 并保证总和不变，漏掉符号检查就是经典的负数转账；`executable` 与 `rent_epoch` 对程序而言只读，反编译里出现对它们的写操作，多半是结构体偏移算错造成的别名误判。

```rust
pub struct AccountInfo<'a> {
    pub key: &'a Pubkey,
    pub lamports: Rc<RefCell<&'a mut u64>>,
    pub data: Rc<RefCell<&'a mut [u8]>>,
    pub owner: &'a Pubkey,
    pub executable: bool,
    pub rent_epoch: Epoch,
}
```
失败分支：只验 `is_signer` 不验 `owner` 时，攻击者可传入自己持有的同布局账户把字段全伪造成合法值；判据是看反编译里 `owner` 指针是否在 `data` 解引用之前做过 32 字节比较。

### 4. Anchor discriminator 与 dispatch 定位

Anchor 的分发完全数据驱动：每个指令 handler 有 8 字节 discriminator，等于 `sha256("global:<snake_case_name>")[..8]`；每个 `#[account]` 结构体有 8 字节账户头，等于 `sha256("account:<TypeName>")[..8]`，所以账户 data 的前 8 字节不是业务字段。IDL 的 `instructions[].name` 与 `accounts[].name` 就是全部可调用面。定位 dispatch 的步骤：先在 `.rodata` 扫所有 8 字节常量并按常见动词字典匹配，再找 `ldxdw rX, [rY+0]` 后面紧跟的一串 `jeq` 比较链，每个命中分支末尾的 `call imm` 就落到一个 handler。

另一个高频定位点是长度检查：按 8 字节头比较之前，代码必须先从切片头取出长度并确认不小于 8，反编译里表现为连续两个 `ldxdw`（一个取 ptr、一个取 len）后再与常数比较。只看到一个 `ldxdw` 就下结论，通常是把指针当成了长度，后面的字段会全部错位。

```bash
printf 'global:withdraw' | sha256sum | cut -c1-16      # 指令 discriminator
printf 'account:VaultState' | sha256sum | cut -c1-16    # 账户头 discriminator
jq -r '.instructions[].name' target/idl/vault.json |
  while read -r n; do
    printf 'global:%s' "$n" | sha256sum | cut -c1-16
  done
```
失败分支：算出的值与链上不符时先核对命名风格——用的是 Rust 函数名原文（snake_case），不是 IDL 里可能出现的 camelCase 别名；带泛型的结构体名会被 Anchor 拼进账户头。

### 5. dump、objdump 与自写解码器的取舍

`solana program dump -u m <ID> prog.so` 从链上拉字节码；`cargo build-sbf` 的产物与链上字节码同构（`no-entrypoint` feature 会砍掉入口）；`solana-verify` 比对本地构建哈希与链上 `ProgramData` 记录的哈希，用来确认附件就是源码产物。反汇编优先 `llvm-objdump -d`（LLVM 15+ 的 BPF target 能读 e_machine=247），但 sBPF 扩展 opcode 会被显示成 `unknown`，`lddw` 的 16 字节拼接与 `call imm` 的哈希语义也不还原，所以实战是 objdump 出地址、自写解码器出语义。Ghidra 虽有 `bpfbe`/`bpfel` 处理器模块，但别名分析与 syscall 语义基本失效，产出的伪 C 常把 8 字节比较拆成两个 4 字节，定位 dispatch 反而更慢。

一个便宜的交叉验证：同一份源码分别用 `cargo-build-sbf` 和老的 `cargo-build-bpf` 编一遍，两者只有后端与默认标志不同，新版会产出 `callx` 而旧版基本只有 `call`。把两个产物对齐比较，哪些指令是编译器生成的、哪些是题目手写的，一眼就能分开。

```bash
solana program dump -u m <PROGRAM_ID> prog.so    # 从链上拉字节码
readelf -h prog.so                               # Machine: Linux BPF, e_flags
readelf -sW prog.so | grep -E 'entrypoint|sol_|abort'
llvm-objdump -d --no-show-raw-insn prog.so | head -60
solana program show <PROGRAM_ID> --url m         # 部署 slot 与 upgrade authority
```
失败分支：`llvm-objdump` 报 `unknown file format`，说明本机 LLVM 未编入 BPF target 或 `e_flags` 版本过高，退回第 1 节的 8 字节解码器——定长编码永远能解，只是助记符要自己对表。

### 6. 本地复现与 flag 的两条判据

有 IDL 用 `anchor test`（自动生成 client 与 PDA 推导），只有 `.so` 用 `solana-test-validator --bpf-program <ID> prog.so` 挂载后再 `solana program deploy`。复现的关键是交易日志里的 `Program log:` 行：Anchor 的 `msg!` 会原样打印，不少题把中间值写进日志而不是账户。先 `solana airdrop` 或 `requestAirdrop` 给 payer 充值，再发指令。

复现前先固定三个量：程序地址、指令 discriminator、指令数据的完整字节。三者任一错都只会得到 `custom program error`，而看不出是"校验失败"还是"参数拼错"——所以先把一次成功路径的日志完整存下来当基线，后续每次改动都和基线 diff。

```javascript
import { Connection, Keypair, PublicKey, Transaction, TransactionInstruction, sendAndConfirmTransaction } from "@solana/web3.js";
const conn = new Connection("http://127.0.0.1:8899", "confirmed");
const payer = Keypair.generate(), prog = new PublicKey(process.env.PROG);
const data = Buffer.from(process.env.DISC, "hex");
const ix = new TransactionInstruction({ programId: prog,
  keys: [{ pubkey: payer.publicKey, isSigner: true, isWritable: true }], data });
const sig = await sendAndConfirmTransaction(conn, new Transaction().add(ix), [payer]);
const meta = (await conn.getTransaction(sig, { commitment: "confirmed" })).meta;
console.log(meta.logMessages);
```
失败分支：本地日志与题面不一致时先查 `declare_id!` 是否被写死校验——地址不匹配会直接 `abort`，必须让 validator 的挂载地址与程序内常量逐字节相同。

两条判据：**flag 在账户 data 里**，表现为交易后 `getAccountInfo` 的 data 尾部出现可打印串、长度与程序里某个 `data_len` 常量吻合，反编译里能看到对 `data + offset` 的连续 `stxb`；**flag 在程序常量里**，表现为 `.rodata` 或 `lddw` 立即数中出现分段高熵字节，通常还经过 xor／加常量，需要把 8 字节 imm 按小端拼回再还原。

## 攻击链与解题流程

五步按"先定形态、再定校验点、最后本地取 flag"推进，前一步的输出就是后一步的输入。每步都给了失败分支，分支命中不等于走错，只说明要换工具而不是换思路。

### Step 1：确认资产形态与 sBPF 版本

**目的**：分清拿到的是程序 `.so`、链上 `ProgramData` 账户，还是只有 IDL／`.json`，并确定 `e_flags` 对应哪一代指令表。
**命令**：`file prog.so`、`readelf -h prog.so`、`solana program show <ID> --url m`
**失败分支**：`readelf` 报 `Not an ELF` → 附件是账户 data 或 base64，先解码再判断；`e_flags` 为 0 时按 v1 处理，但要实测有没有 `callx`。

### Step 2：抽符号与字符串定校验点

**目的**：用残留符号快速找到 `entrypoint`、syscall 桩与 panic 字符串，Anchor 的错误串会直接暴露校验类型。
**命令**：`readelf -sW prog.so | grep FUNC`、`strings -a prog.so | grep -iE 'anchor|discriminator|constraint'`
**失败分支**：全 strip 且字符串清空 → 退到 `call imm` 的哈希聚类，用已知 syscall 名反推调用点。

### Step 3：反汇编并重建基本块

**目的**：把定长指令解成带基本块的结构，标出 `sol_deserialize` 调用点与后续 dispatch 比较链。
**命令**：`llvm-objdump -d prog.so > prog.asm`，或用第 1 节解码器输出 `(addr, mnemonic, dst, src, off, imm)` 后按 `ja`／`jeq` 切块
**失败分支**：地址对不上 → sBPF 的 `call` 是相对偏移（`pc + 1 + imm`），切块前先做一次重定位。

### Step 4：定位校验与状态写入

**目的**：找出"读账户 data → 比较 → 写回"的三段式，判断哪一处缺 `owner`／`is_signer` 检查，或哪个比较的立即数就是 flag 的变换。
**命令**：搜 `ldxdw rX, [rY+off]`（读 data）与 `stxb [rY+off], rX`（写 data），把 `off` 与 8 字节账户头对齐
**失败分支**：看到连续两次 `ldxdw` 才取到切片（`Rc<RefCell<..>>` 的解引用）→ 按 `data` 切片头 16 字节（ptr+len）解析，需实测。

### Step 5：本地复现并取 flag

**目的**：在 `solana-test-validator` 上重放交易，从日志或账户 data 取回 flag。
**命令**：`solana-test-validator --reset --bpf-program <ID> prog.so` 后跑第 6 节脚本，再 `getAccountInfo` 读回 data
**失败分支**：报 `custom program error: 0x...` → 该十六进制就是 `error!` 的编号，回到反汇编搜附近的 `lddw r0, <code>` 与 `exit` 定位分支条件。

## 常见变体与绕过

- **无 IDL 的 Anchor 程序**：discriminator 规则不变，但名字未知无法枚举，改从 `.rodata` 的 8 字节常量出发，对每个常量试常见动词字典，命中即得指令名。
- **手写汇编写死 entrypoint**：没有 `sol_deserialize`，自己按偏移读 input，绕过方式是直接按第 2 节布局手工切片，不依赖符号。
- **dispatch 被内联摊平**：match 链变成 `jeq` 瀑布，看不到函数边界；按 `call imm` 的哈希聚类分组，每组对应一个 handler。
- **账户 data 用 borsh 自定义序列化**：字段前带 `Vec` 的 4 字节长度前缀，反编译表现为先读 4 字节再按长度循环，别把长度前缀当字段值。
- **flag 分段存在多个账户**：单次 `getAccountInfo` 拿不全；遍历指令里所有 writable 账户，按 `key` 排序后拼接。
- **程序被 strip 且 panic 信息移除**：只能靠 `abort` 的固定哈希切分错误路径，日志里只剩 `Program failed to complete`。

## 工具与脚本模板

**模板一：批量算 IDL 里全部指令与账户的 discriminator**

    # 输出：左侧指令名，右侧 16 位十六进制 = 8 字节 discriminator
    jq -r '.instructions[].name' target/idl/vault.json | while read -r n; do
      printf '%-28s %s\n' "$n" "$(printf 'global:%s' "$n" | sha256sum | cut -c1-16)"
    done
    # 账户头同理：global: 换成 account:，名字换成结构体名原文

参数说明：`jq` 取 IDL 指令名；`sha256sum | cut -c1-16` 取前 8 字节的十六进制；输出与 `.rodata` 常量逐字节比对即可反推每个分支的指令名。

**模板二：objdump 输出压成可 grep 的四列**

    # 用法：接 grep -A2 看某个 handler 里连续几条 call 的 imm
    llvm-objdump -d --no-show-raw-insn prog.so \
      | awk '/^[0-9a-f]+ </{fn=$2} /^ *[0-9a-f]+:/{print fn, $1, $2, $3}'
    # 输出：函数名 地址 助记符 操作数，随后按 jeq/ja 目标地址聚类

参数说明：`--no-show-raw-insn` 去掉十六进制列避免列错位；`fn` 记录最近的函数标签，把指令归到 handler，便于统计每个分支的 `call imm`。

**模板三：起本地 validator 并注入程序**

    # 步骤零：确认挂载地址与 declare_id! 逐字节一致
    solana-test-validator --reset --quiet --bpf-program <PROGRAM_ID> prog.so &
    solana config set --url http://127.0.0.1:8899
    solana airdrop 100
    # 之后的指令数据 = discriminator(8B) + 参数按 IDL 顺序 Borsh 拼接

参数说明：`--bpf-program` 把 `.so` 挂到指定 base58 地址，必须与 `declare_id!` 一致；`--reset` 清空账本，避免旧账户状态污染复现；`--quiet` 抑制刷屏日志。

**组合用法**：模板一给出候选 discriminator，模板二把这些值与 `.text` 里的比较立即数对上，命中后再用模板三把交易打通。三步串起来是从静态到动态的闭环，任何一步对不上，都说明前一步的前提已经错了。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 把 `call imm` 当 Linux syscall 号 | 查表查不到 imm 对应的函数 | imm 是 `murmur3_32(syscall_name)`，自己算 `sol_log_`、`abort` 的哈希建表 |
| 认为 data 前 8 字节是业务字段 | 解析出的字段全部错位 | Anchor `#[account]` 有 8 字节 discriminator 头，业务字段从 offset 8 开始 |
| 把 `ldxdw` 的 off 当绝对地址 | 反汇编里 `[r10-0x...]` 看起来像负数偏移 | `r10` 是只读帧指针，栈一律负偏移，off 是相对 r10 的字节位移 |
| 忽略 `duplicated` 标记 | 账户数对但第 2 个账户字段全错 | 同 key 账户在 input 里只写 1 个 u64，后续字段整体省略 |
| 只验 `is_signer` 不验 `owner` | 本地能过、换伪造账户就被绕过 | 把 `owner == program_id` 与 discriminator 检查都放在解引用 data 之前 |
| objdump 助记符缺失就判定损坏 | 出现 `unknown` 或 `.word` | sBPF 扩展 opcode 不在 mainline LLVM 表里，用第 1 节解码器复核 |

验证顺序建议固定：先用 `readelf` 与解码器证明"我把字节读对了"，再用 discriminator 证明"我找到了正确的分支"，最后用本地交易证明"输入让分支走到了预期位置"。任何一步跳过，后面看到的 `custom program error` 都无法归因。

## 进阶方向

- 读 `solana_rbpf` 的 verifier 实现，理解边界检查如何被 JIT 消除——越界读往往卡在 verifier 放行的那几条路径上。
- 手写 sBPF 解释器跑通整个程序，再用自建 IR 做符号执行，反求满足 `exit 0` 的指令数据字节。
- 研究 sBPF v3 的新指令（`sdiv`、`srem`、`lmul`、`bswap`）与栈帧上限变化，老版反编译器会把它们当数据。
- 跟进 Anchor 0.30 之后的新 IDL 格式（`metadata.spec` 版本化，`isMut`／`isSigner` 改成 `writable`／`signer`），旧脚本会静默解析失败。
- 从 `ProgramData` 的 upgrade authority 入手，理解"部署者即可升级程序"这类题型在链上环境里的攻击面。

## 参考来源

1. Solana 开发者文档（总入口） - https://solana.com/docs - 访问于 2026-12-10
2. Solana 文档：链上程序与指令模型 - https://solana.com/docs/core/programs - 访问于 2026-12-10
3. solana-labs/solana 源码仓库（含 sBPF 运行时与程序 SDK） - https://github.com/solana-labs/solana - 访问于 2026-12-10
4. coral-xyz/anchor 仓库（Anchor 框架与 IDL 生成） - https://github.com/coral-xyz/anchor - 访问于 2026-12-10
5. LLVM 官网（工具链与目标后端总入口） - https://llvm.org - 访问于 2026-12-10
6. LLVM llvm-objdump 命令手册 - https://llvm.org/docs/CommandGuide/llvm-objdump.html - 访问于 2026-12-10
