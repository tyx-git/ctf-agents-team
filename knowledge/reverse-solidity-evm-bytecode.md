---
title: CTF Reverse - 以太坊 EVM 字节码逆向
categories: ["reverse"]
topics:
  - EVM opcode 表与 gas 模型
  - runtime 与 creation code
  - metadata CBOR 尾部
  - 函数选择器与 4byte 数据库
  - storage slot 与 immutable
  - 反编译器 panoramix/heimdall-rs/eve
signals:
  - evm
  - bytecode
  - "0x60806040"
  - selector
  - calldata
  - storage
  - solidity
  - opcode
load_when: 题目给 0x 开头的十六进制字节码、合约地址或 ABI，需要静态分析 EVM 或从链上 storage 取 flag 时使用。
---

# CTF Reverse - 以太坊 EVM 字节码逆向

> **适用版本**: EVM Shanghai/Cancun（PUSH0 已生效）、solc 0.4.x–0.8.26、vyper 0.2–0.4、heimdall-rs 0.9.x、evm.codes 现行表
> **最后更新**: 2026-12-04
> **覆盖**: opcode 与 gas、creation/runtime 分离、metadata CBOR、selector 分发、storage/immutable、Solidity vs Vyper、反编译器、链上取 flag
> **参考**: evm.codes、Solidity 文档 metadata 章节、EVM 黄皮书、heimdall-rs 与 panoramix 仓库

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

### 第一信号

- 长串 `0x` 十六进制，长度偶数且 > 200 字节；`60 80 60 40 52`（PUSH1 0x80 PUSH1 0x40 MSTORE）是 solc 最经典的开头。
- 出现 `63` + 4 字节 + `14`（PUSH4 selector EQ）成组的分发。
- 结尾 `a2 64 69 70 66 73 58 22 12 20` 之类是 metadata CBOR（ipfs），但不是必然。
- 题目给合约地址 + RPC，或给 `bytecode`/`deployedBytecode` 字段（Hardhat artifact JSON、`.bin`）；Vyper 产物开头常见 `0x60043610` 且无 `6080604052`。

### 5 分钟检查清单

```bash
python3 -c "
b=open('code.hex').read().strip().removeprefix('0x')
print('len bytes:', len(b)//2); print('head:', b[:32]); print('tail:', b[-64:])"
grep -o '63[0-9a-f]\{8\}14' code.hex | head            # selector 分发
python3 -c "
b=bytes.fromhex(open('code.hex').read().strip().removeprefix('0x'))
n=int.from_bytes(b[-2:],'big'); print('cbor len',n); print(b[-2-n:-2])"
cast disassemble 0x$(cat code.hex) | head -30            # 有 foundry 时最省事
```

先判断手里是 **creation code**（含构造逻辑与 `CODECOPY`/`RETURN`）还是 **runtime code**（被部署那段）。

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 开头 `6080604052` | solc ≥0.4.22 的 runtime 或 creation | 走 selector 分发分析 |
| 中间有 `CODECOPY`(0x39)+`RETURN`(0xf3) | creation code，后面才是 runtime | 按 `CODECOPY` 参数切出 runtime |
| `PUSH0`(0x5f) 出现在开头 | solc ≥0.8.20（Shanghai 后） | 老工具不识别 0x5f，可能断链 |
| 尾部最后 2 字节是大端长度 ≤ 0x33 | metadata CBOR | 扣掉后结尾应是 `f3`/`00`/`fe` |
| 大量 `54`(SLOAD)/`55`(SSTORE) | 有状态存储 | 数 slot 常量，`eth_getStorageAt` 试读 |
| 无任何 selector 比较 | 单一入口（Vyper 或 proxy fallback） | 看 `CALLDATACOPY`+`DELEGATECALL` |

## 核心知识点

### 1. Opcode 与 gas 基础

EVM 是 256 位栈机，一字节即 opcode；`PUSH1..PUSH32` = `0x60..0x7f`，紧跟 N 个立即数字节（**唯一变长指令，反汇编必须跳过立即数**）。

| opcode | 助记符 | 语义要点 |
| --- | --- | --- |
| 0x00–0x0b | STOP/ADD/MUL/SUB/DIV/SDIV/MOD/SMOD/ADDMOD/MULMOD/EXP/SIGNEXTEND | 0 除数返回 0；EXP gas 随指数字节数增长 |
| 0x10–0x1d | LT/GT/SLT/SGT/EQ/ISZERO/AND/OR/XOR/NOT/BYTE/SHL/SHR/SAR | EQ 是 selector 比较主角；0x1c SHR 常替代 DIV 解码 calldata |
| 0x20 | KECCAK256 | keccak-256，mapping/动态数组 slot 的基础 |
| 0x30–0x5b | ADDRESS…JUMPDEST | 含 0x35 CALLDATALOAD、0x37 CALLDATACOPY、0x39 CODECOPY、0x51 MLOAD、0x52 MSTORE、0x54 SLOAD、0x55 SSTORE、0x56/0x57 JUMP/JUMPI |
| 0x5f | PUSH0 | Shanghai 起，压 0，省 gas |
| 0x60–0x7f | PUSH1..PUSH32 | 立即数 |
| 0x80–0x9f | DUP1..16 / SWAP1..16 | 复制第 N 项 / 交换栈顶与第 N+1 项 |
| 0xa0–0xa4 | LOG0..LOG4 | 事件 |
| 0xf0–0xfa | CREATE/CALL/CALLCODE/RETURN/DELEGATECALL/CREATE2/STATICCALL | 调用与返回 |
| 0xfd/0xfe/0xff | REVERT/INVALID/SELFDESTRUCT | 0xfe 是编译器插的断言/元数据分隔 |

gas 量级（Cancun 大致值，**以 evm.codes 当版本为准**）：ADD 3、MUL 5、KECCAK256 30+6/字、SLOAD 冷 2100/热 100（EIP-2929）、SSTORE 0→非0 约 20000、非0→非0 约 2900、CALL 冷 2600/热 100、LOG 375+375/topic+8/字节、CREATE 32000、内存扩展按 `3*w + w²/512` 递增。**数值随 fork 变**，别写死。

### 2. creation code 与 runtime code

- **creation code（init code）**：部署时执行一次，负责 `MSTORE` 拼出 runtime 再 `RETURN`（`f3`）。典型尾段 `PUSHn <len> PUSHn <offset> PUSH1 0x00 CODECOPY PUSHn <len> PUSH1 0x00 RETURN`。
- **runtime code（deployed bytecode）**：常驻链上，被 call 时执行。

切分：静态按 `CODECOPY` 的三栈参数（memOffset, codeOffset, length）推断，或读 `RETURN` 前的常量；更稳的是跑一遍 EVM（`anvil`/`revm`/`py-evm`）后取 `eth_getCode`。只给一份 hex 时**先找 `f3` 前的 `CODECOPY`，存在即 creation**。

`immutable` 赋值发生在 creation 阶段但不走 SSTORE：值被内联进 runtime 的 `PUSH32` 立即数位置，部署时由 `CODECOPY` 覆盖占位。所以 runtime 里那段全 0 或怪常量的 `PUSH32`，多半是 immutable 占位。

### 3. metadata CBOR 尾部

- 结构：`<CBOR map><2 字节大端长度 = CBOR 字节数>`。**读法固定：取末 2 字节得 n，再往前取 n 字节**。
- 常见键：`ipfs`（CIDv0，34 字节 `0x1220...`）、`bzzr1`/`bzzr0`（Swarm hash）、`solc`（3 字节版本，如 `00 08 1a` = 0.8.26）、`experimental`。
- **不要假设它以 `a2 64 69 70 66 73 58 22` 开头**：`a1/a2/a3` 是 map 元素个数，随 `bzzr0/bzzr1/experimental` 的有无而变；可靠做法只有"末 2 字节长度 + CBOR 解析"。
- `--no-cbor-metadata` 或 `settings.metadata.appendCBOR=false` 会去掉；Vyper 也默认附加（键名不同）。
- 逆向价值：`solc` 版本决定 opcode 语义（是否用 PUSH0）、`ipfs` 可能直接指到已公开源码。

### 4. 函数选择器与分发

selector = `keccak256("name(type1,type2)")[:4]`（`uint` 要写 `uint256`，参数间无空格）。dispatcher 形态：

```text
CALLDATASIZE PUSH1 0x04 LT  PUSH2 <fallback> JUMPI
PUSH1 0x00 CALLDATALOAD PUSH1 0xe0 SHR      ; 取前 4 字节
DUP1 PUSH4 <sel> EQ PUSH2 <body> JUMPI
...
PUSH2 <revert> JUMP
```

老 solc（<0.5）用 `PUSH29 0x0100...00 SWAP1 DIV`；有无 `SHR` 是判版本的好标志。反查用 **4byte 数据库**（4byte.directory、`sig.eth.samczsun.com`）输 4 字节 hex 拿候选签名；正向用 `cast sig "transfer(address,uint256)"`。CTF 常把 selector 设成 `flag()`/`getFlag()`，直接 `cast call` 就出。

### 5. storage slot 与 immutable

- **固定变量**从 slot 0 起按声明顺序**紧密打包**（同槽最多 32 字节，按类型字节边界对齐，`uint8` 与 `uint8` 可共槽）。
- **mapping** 值位置 = `keccak256(h(k) . p)`，`p` 为 slot 号 32 字节大端；**动态数组**元素从 `keccak256(p)` 起连续。
- **string/bytes**：≤31 字节存槽内，最低字节 = `len*2`；更长时槽内只存 `len*2+1`，数据在 `keccak256(p)`。
- **immutable** 不进 storage，内联为 `PUSH32` 立即数；**constant** 完全不占存储。
- 读链上：`cast storage <addr> <slot>`。CTF 里 flag 常在某个 `SSTORE` 槽，或在部署交易的 input 里（`cast tx <hash>`）。

### 6. Solidity 与 Vyper 产物差异

| 维度 | Solidity | Vyper |
| --- | --- | --- |
| 开头 | `6080604052`（≥0.4.22；0.8.20+ 可能带 `5f`） | 常见 `60043610`（CALLDATASIZE 检查） |
| dispatcher | `PUSH4`+`EQ`+`JUMPI` 链，有 `JUMPDEST` 表 | 更扁平，常内联 `SHR`/`AND` 比较 |
| metadata | CBOR，键 `ipfs`/`solc` | 尾部也有，键与版本串不同 |
| revert | `PUSH4 0x08c379a0` + `Error(string)` | 自定义错误或短 revert，字符串更少 |
| 代码风格 | 冗余 `MSTORE`/`DUP`，模式化，内部函数走跳转表 | 更紧凑，跳转少，倾向内联展开 |

判别捷径：搜到 `0x08c379a0` 几乎必然是 solc；搜不到且代码极紧、`JUMPDEST` 稀少，倾向 Vyper。

## 攻击链与解题流程

### Step 1：判形态与去 metadata

**前提**：拿到 hex 或 artifact JSON。**命令**：

```bash
python3 -c "
b=bytes.fromhex(open('code.hex').read().strip().removeprefix('0x'))
n=int.from_bytes(b[-2:],'big')
ok = 0 < n <= 0x33 and b[-2-n:-2][:1] in b'\xa1\xa2\xa3\xa4'
print('cbor len', n, 'plausible', ok, b[-2-n:-2])
open('stripped.hex','w').write((b[:len(b)-2-n] if ok else b).hex())"
```

**失败分支**：长度不合理 → 无 metadata 或被手工改过；把原始 hex 直接交给反汇编器，别硬扣。

### Step 2：切 runtime（若是 creation code）

**前提**：怀疑含构造器或 immutable。**命令**：

```bash
python3 -c "
b=bytes.fromhex(open('stripped.hex').read())
print('CODECOPY@', [hex(i) for i,c in enumerate(b) if c==0x39][-5:])
print('RETURN@',   [hex(i) for i,c in enumerate(b) if c==0xf3][-5:])"
cast disassemble 0x$(cat stripped.hex) | tail -40
```

**失败分支**：静态切不准 → 用 `anvil` 本地部署后 `cast code <addr>` 直接拿真实 runtime。

### Step 3：反汇编 + selector 枚举

**前提**：已有 runtime。**命令**：

```bash
cast disassemble 0x$(cat stripped.hex) > asm.txt
grep -nE 'PUSH4|EQ|SHR' asm.txt | head -40
python3 -c "
import re
b=open('stripped.hex').read()
for m in re.finditer(r'63([0-9a-f]{8})14', b): print('sel 0x'+m.group(1))"
```

**失败分支**：无 `PUSH4` → 单一入口或 proxy；转看 `DELEGATECALL(0xf4)` 与 `CALLDATACOPY(0x37)` 后面的实现地址。

### Step 4：反编译与读逻辑

**前提**：已定位关键分支。**命令**：

```bash
heimdall decompile 0x<runtime> -o out            # 输出 Solidity/Yul + CFG
heimdall disassemble 0x<runtime>
panoramix 0x<runtime>                            # 老但轻量
acuarica/evm <runtime>                          # 符号执行 + 反编译（Python）
hevm symbolic --code 0x<runtime>                # Haskell 符号执行引擎
# eve：多个资料提到该工具，但 2026-12 检索未定位到可访问的仓库页，用法需实测
```

**失败分支**：反编译乱码/失败（`--via-ir` 产物常见）→ 直接读 `cast disassemble`，用 4byte 反查 selector 猜语义。

### Step 5：取 flag（链上读 storage / 调函数）

**前提**：有 RPC 或本地 fork。**命令**：

```bash
for s in $(seq 0 12); do echo -n "slot $s: "; cast storage $ADDR $s --rpc-url $RPC; done
cast call $ADDR "flag()(string)" --rpc-url $RPC
cast tx $DEPLOY_TX --rpc-url $RPC | grep -i input
```

**失败分支**：读到全 0 → slot 算错（mapping 需 keccak 拼 key）或变量在实现合约里；用 `cast code` 确认地址。

### Step 6：本地复现验证

**前提**：拿到疑似 flag。**命令**：

```bash
anvil --fork-url $RPC & sleep 3
cast call $ADDR "flag()(string)" --rpc-url http://127.0.0.1:8545
```

**失败分支**：本地与远端不一致 → fork 区块不对，或题目依赖 `block.timestamp`/`blockhash`。

## 常见变体与绕过

- **PUSH0 断链**：solc ≥0.8.20 产物含 `0x5f`，老工具当未知指令后整体错位；升级工具或手工当 PUSH0 处理。
- **手写汇编 / Yul**：无 `6080604052`、无 metadata，只能逐条读。
- **proxy 模式**：`DELEGATECALL` 到实现合约，storage 布局由实现定义；先读 EIP-1967 槽定位实现。
- **constructor 藏逻辑**：flag 由 init code 决定（immutable 或自毁前写入），光看 runtime 看不到。
- **短 revert / 自定义错误**：没有 `08c379a0` 不代表没有 revert，分支差异藏在 revert data 里。
- **metadata 被替换**：尾部 CBOR 塞假 `solc` 版本，诱导你用错 opcode 语义。

## 工具与脚本模板

### 极简 EVM 反汇编器（正确处理 PUSH 立即数）

```python
import sys
b = bytes.fromhex(open(sys.argv[1]).read().strip().removeprefix('0x'))
N = {0x00:'STOP',0x01:'ADD',0x03:'SUB',0x10:'LT',0x14:'EQ',0x15:'ISZERO',0x1c:'SHR',
     0x20:'KECCAK256',0x35:'CALLDATALOAD',0x36:'CALLDATASIZE',0x37:'CALLDATACOPY',
     0x39:'CODECOPY',0x51:'MLOAD',0x52:'MSTORE',0x54:'SLOAD',0x55:'SSTORE',0x56:'JUMP',
     0x57:'JUMPI',0x5b:'JUMPDEST',0x5f:'PUSH0',0xf3:'RETURN',0xf4:'DELEGATECALL',
     0xfd:'REVERT',0xfe:'INVALID'}
i = 0
while i < len(b):
    op = b[i]
    if 0x60 <= op <= 0x7f:                      # PUSH 是唯一变长指令
        n = op - 0x5f
        print(f'{i:04x}  PUSH{n} 0x{b[i+1:i+1+n].hex()}'); i += 1 + n
    elif 0x80 <= op <= 0x8f:
        print(f'{i:04x}  DUP{op-0x7f}'); i += 1
    elif 0x90 <= op <= 0x9f:
        print(f'{i:04x}  SWAP{op-0x8f}'); i += 1
    else:
        print(f'{i:04x}  {N.get(op, hex(op))}'); i += 1
```

### 剥 metadata 并读 solc 版本

```python
import sys
b = bytes.fromhex(open(sys.argv[1]).read().strip().removeprefix('0x'))
n = int.from_bytes(b[-2:], 'big')
if not 0 < n <= 0x33:
    sys.exit('no cbor metadata tail')
cbor, body = b[-2-n:-2], b[:-2-n]
print('cbor:', cbor.hex())
i = cbor.find(b'solc')
if i >= 0:
    print('solc:', *cbor[i+5:i+8])
open('stripped.hex', 'w').write(body.hex())
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| 反汇编中途错位，出现大量怪 opcode | PUSH 立即数没跳过 | 检查 0x60–0x7f 后是否按 N 字节前进 |
| metadata 剥多/剥少 | 假设了固定前缀 `a264...` | 只用末 2 字节长度算，并打印 CBOR 核对 |
| `eth_getStorageAt` 全 0 | slot 号错（mapping/数组需 keccak） | 按 `keccak256(key . slot)` 重算，或看 `SSTORE` 前常量 |
| 找不到 flag 变量 | 它是 `immutable`/`constant` | 在 runtime 搜 `PUSH32` 常量，或在 creation code 里搜 |
| 工具报未知 opcode `0x5f` | 不认 Shanghai 后的 PUSH0 | 升级 cast/heimdall，手工当 PUSH0 |
| 反编译出空合约 | 拿到 creation code 开头而非 runtime | 先 `cast code` 或按 CODECOPY 切分 |
| 本地 fork 与远端结果不同 | block 依赖（timestamp/blockhash） | 用题面给定 block fork，或直接打远端 RPC |

验证原则：每条结论都要有第二个来源交叉确认（反汇编 ↔ 反编译 ↔ 链上实测）。读到"像 flag"的字符串，先 `cast call` 验证再下结论。

## 进阶方向

- **符号执行求解**：`hevm`、`manticore`、`eve` 求满足条件的 calldata，用于"参数满足某等式才给 flag"。
- **storage layout 重建**：`solc --storage-layout`、`heimdall inspect` 出变量表，配 `eth_getStorageAt` 全量 dump。
- **代理与升级模式**：EIP-1967 实现槽 `keccak256("eip1967.proxy.implementation")-1`、beacon 槽。
- **Yul / `--via-ir` 产物**：控制流扁平化，反编译器常失效，需回落到人工读汇编。
- **交易级与 fork 差分**：部署交易 input 含完整 init code（`cast tx`）；同地址不同 block 的 code 可能不同（自毁 + CREATE2 重部署），比对 `eth_getCode` 快照。

## 参考来源

- [evm.codes（EVM opcode 交互参考与 gas 表）](https://www.evm.codes/)（访问于 2026-12-04）
- [Solidity 文档：合约元数据（CBOR 尾部）](https://docs.soliditylang.org/en/latest/metadata.html)（访问于 2026-12-04）
- [Solidity 文档：合约 ABI 规范（函数选择器）](https://docs.soliditylang.org/en/latest/abi-spec.html)（访问于 2026-12-04）
- [Ethereum Yellow Paper（EVM 形式化定义）](https://ethereum.github.io/yellowpaper/paper.pdf)（访问于 2026-12-04）
- [heimdall-rs（Rust 实现的 EVM 反编译器）](https://github.com/Jon-Becker/heimdall-rs)（访问于 2026-12-04）
- [panoramix（轻量 EVM 反编译器）](https://github.com/palkeo/panoramix)（访问于 2026-12-04）
- [hevm（符号执行与等价性检验的 EVM 实现）](https://github.com/argotorg/hevm)（访问于 2026-12-04）
- [4byte directory（函数选择器数据库）](https://www.4byte.directory/)（访问于 2026-12-04）