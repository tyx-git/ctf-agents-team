---
title: Intel SGX 与 TrustZone/TEE 攻防
categories: ["pwn"]
topics:
  - SGX enclave 生命周期与 ECALL/OCALL
  - SSA、AEX 与 enclave 内内存破坏
  - SGX-Step 单步与页错误侧信道
  - OP-TEE TA 格式与 S-EL0 隔离
  - 安全启动信任链与 TPM 2.0 度量
signals:
  - 题目给 enclave.signed.so、*.edl、*_t.h 或 sgx_edger8r 生成的桥接代码
  - "cpuinfo/dmesg 出现 sgx，或存在 /dev/sgx_enclave、/dev/isgx、/dev/tee0"
  - 附件是 _.ta/_ta 签名 TA、optee_os 目录、tee-supplicant 或 xtest 输出
  - 需求中出现 attestation、quote、MRENCLAVE、PCR、unseal、SMC 等字样
  - 题目要求「从侧信道恢复密钥」「单步执行 enclave」「读 PCR 后解封」
load_when: 遇到 SGX enclave、OP-TEE/QTEE 可信应用、TPM 度量或安全启动链题目，需要判断攻击面（输入校验、SSA 破坏、单步侧信道）时加载。
---

# Intel SGX 与 TrustZone/TEE 攻防

> **适用版本**: Intel SGX SDK 2.13–2.24（Linux）、Intel SGX DCAP、SGX-Step（2021 之后分支）、OP-TEE 3.13–4.x（FF-A 支持版）、TF-A 2.6–2.11、tpm2-tools 5.x
> **最后更新**: 2026-12-03
> **覆盖**: SGX enclave 生命周期与 ECALL/OCALL、SSA/AEX 与 enclave 内破坏、SGX-Step 与页错误/单步侧信道、TrustZone 与 OP-TEE TA、安全启动链、TPM 2.0 度量与解封、CTF 题型流程
> **参考**: 见文末「参考来源」

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 附件出现 `enclave.signed.so`、`*.edl`、`*_t.h`/`*_t.c`（`sgx_edger8r` 生成的桥），或代码里全是 `sgx_ecall`、`sgx_ocall`：SGX 题，攻击面在**边界函数**。
- `strings` 命中 `sgx_is_outside_enclave`、`sgx_ecall_table`，宿主侧有 `sgx_create_enclave`、`SGX_MODE_SIM`：可直接本地跑。
- `dmesg | grep -i sgx`、`ls /dev/sgx*`、`/proc/cpuinfo` 有 `sgx`：真实硬件可用；否则只能 simulation 模式，隔离强度不同（需实测）。
- 出现 `*.ta`（首 8 字节 `48 53 54 4f` = 小端 `0x4f545348`）、`ldelf`、`tee-supplicant`、`/dev/tee0`、`xtest`：OP-TEE 题，攻击面是 `TA_InvokeCommand` 与 shared memory 参数。
- 题面提到 PCR、`tpm2_unseal`、measured boot：TPM 题，攻击面在策略（policy）与度量值可伪造性。

### 5 分钟检查清单

```bash
ls -l /dev/sgx_enclave /dev/isgx /dev/tee0 /dev/tpm0 2>/dev/null
grep -o -m1 -E "sgx[a-z_]*" /proc/cpuinfo | sort -u; dmesg | grep -iE "sgx|tee|tpm" | tail
nm -C enclave.signed.so 2>/dev/null | grep -iE "sgx_ecall|ocall|enclave_entry"
xxd -l 32 app.ta                  # 48 53 54 4f 后跟 img_type/img_size
tpm2_getcap properties-fixed 2>&1 | head -n 5
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| `sgx_create_enclave` 返回 `0x2000` 系列错误 | 驱动/BIOS 未开 SGX 或签名/版本不匹配 | 改 `SGX_MODE=SIM` 或换机器，先跑通再谈利用 |
| ecall 内越界写后发生在 **EEXIT 时**崩溃 | SSA/GPR 或 enclave 栈被踩 | 定位到崩溃偏移的栈帧，看能否改返回地址或 `AEP` 路径 |
| `sgx_is_outside_enclave` 校验后数据仍被改 | untrusted 侧 TOCTOU（double fetch） | 找 check 与 use 之间是否有 `ocall` 或长耗时操作 |
| 单步时数值稳定、换机器就乱 | APIC 定时器间隔未按 CPU 标定 | 用 sgx-step 的校准脚本重测 `timer_interval` |

## 核心知识点

### 1. SGX 架构与 enclave 生命周期

| 概念 | 要点 |
|---|---|
| EPC | 受保护的物理内存，仅 enclave 模式可读；未映射物理页由驱动管理 |
| 生命周期 | `ECREATE`→`EADD`/`EEXTEND`→`EINIT`→`EENTER`↔`EEXIT` |
| 进入/退出 | 只经 `ENCLU` 指令的 `EENTER`/`EEXIT`；`ECALL`/`OCALL` 其实是同一机制加栈切换 |
| 度量/证明 | `MRENCLAVE`（内容哈希）、`MRSIGNER`（签名者公钥哈希）+ `ISVPRODID/ISVSVN`；enclave 内 `EREPORT` → 宿主 `Quote`（EPID 或 DCAP ECDSA） |
| 异常 | 同步异常 → AEX，寄存器存入 SSA；控制流跳到宿主 `AEP`，宿主须 `ERESUME` 或 `EEXIT` |

- **边界是唯一信任分割**：`enclave.signed.so` 由宿主 `mmap` 并 `EADD`，宿主可读 ELF、改 untrusted 内存、调度线程并拦截所有 `ocall`，故 enclave 内**必须**视所有入参为敌意数据。
- `ECALL` 桥（`*_t.c` 的 `sgx_ecall`）按 `ms` 的 `ecall_table` 分发，参数经 `marshalling` 复制；buffer 类参数只传指针 + 长度，**不复制内容**。
- `AEP`（asynchronous exit pointer）由 enclave 创建时指定，宿主在 AEP 里可读到 `SSA` 中保存的 GPR（sgx-step 正是这么泄状态）。SSA 每帧含 GPR、`EXITINFO`（`EXIT_TYPE`/`VECTOR`）——破坏它能改 enclave 恢复时的寄存器。

### 2. enclave 内常见漏洞与利用面

- **缺 `sgx_is_outside_enclave` 校验**：可传入指向 enclave 内部的指针，让 enclave 自己改元数据（如覆盖 flag）；只校验指针不校验长度同样致命。
- **TOCTOU / double fetch**：典型 pattern 是 `check(buf, len)` 后在循环或 `ocall` 之后再 `use(buf)`；宿主在两段之间改数据即可绕过。
- **`ocall` 外泄与不可信返回**：把 enclave 指针或密钥片段作为参数传出宿主可直接读；`ocall` 的 `retval` 同样可被伪造。
- **enclave 栈溢出**：trusted 栈较小，溢出常踩相邻 TCS/SSA，崩溃点落在 `EEXIT` 恢复 GPR 时。
- **控制流收尾**：enclave 内 ROP 只能打到 enclave 代码；要逃到宿主需劫持保存的 `ocall` 返回路径或 `AEP`/`EXITINFO`，让 CPU 以选定 RIP/栈退出（需实测 port 行为）。

### 3. SGX-Step：单步与页错误侧信道

- 目标：把 enclave 执行切到**指令粒度**，用 APIC 定时器中断 + AEX 逐条记录 enclave 内控制流（论文 *SGX-Step*）。
- 机制（以仓库实现为准，需实测）：内核模块 `/dev/sgx-step` 把 APIC MMIO、页表项、IDT 等映射进用户态，one-shot timer 触发精确 AEX。
  - **single-step**：定时器到期即 AEX，观察窗口受中断延迟限制，间隔须按 CPU 标定（论文中 i7-6700 与 i5-6200U 取值不同）。
  - **zero-step**：清 PMD 的 A 位，下次访存触发 `#PF`，相当于在「下一条指令」停下，比定时器精确。
  - 长指令（`rep movs`）被 microcode assist 打断，窗口被拉长，既是观测点也是噪声。
- 用途：恢复秘密相关分支/表索引（AES T-table、RSA 平方乘、比较短路），也可配合缓存侧信道做模板攻击。

### 4. TrustZone 与 OP-TEE

- ARMv8-A：EL0–EL3 四特权级，Secure/Non-secure 双世界；`SMC` 指令进 EL3 或（FF-A 下）由 SPM 转给 S-EL1 的 TEE OS。TEE OS（如 OP-TEE）在 S-EL1，TA 在 **S-EL0** 用户态，靠 `ldelf` 加载。
- TA 镜像结构（OP-TEE 文档已验证）：`struct shdr { magic /*0x4f545348*/; img_type; img_size; algo; hash_size; sig_size }`（6×`uint32`），`img_type`：`SHDR_TA=0`、`SHDR_BOOTSTRAP_TA=1`、`SHDR_ENCRYPTED_TA=2`；`SHDR_BOOTSTRAP_TA` 后接 `shdr_bootstrap_ta { TEE_UUID uuid; uint32_t ta_version; }`。算法如 `TEE_ALG_RSASSA_PKCS1_V1_5_SHA256=0x70004830`、`TEE_ALG_AES_GCM=0x40000810`。
- TA 属性：`TA_FLAGS`（`SINGLE_INSTANCE`/`MULTI_SESSION`/`INSTANCE_KEEP_ALIVE`）、`TA_DATA_SIZE`、`TA_STACK_SIZE`；Pseudo TA 跑在 S-EL1 与 core 同特权，是 TEE 内提权的高价值目标。
- 攻击面：`libteec` → `ioctl(/dev/tee0)` → `optee_os` 的 `OPTEE_MSG` 参数（`TEE_PARAM_TYPES`、shared memory 引用）→ TA 的 `TA_InvokeCommand`；常见是 TA 不校验 `memref` 长度/偏移。
- QTEE（Qualcomm）：闭源，攻击面在 `qseecom` 与 TA 的 `ION`/`dma-buf` 交互；CTF 多以「已知 CVE + 指定 blob」形式出现（仅推测）。

### 5. 安全启动链与 TPM 2.0

| 层 | 组件 | 度量/校验 |
|---|---|---|
| ROM | BootROM（固化） | 验下一级公钥哈希（在 OTP/fuse） |
| BL1/BL2 | TF-A | 验 BL31/BL33 签名；可做 measured boot 扩展到 PCR |
| BL31 | EL3 runtime | 提供 `PSCI`/`FF-A`；错误配置可被 S 世界利用 |
| BL33 | U-Boot/UEFI | 验 kernel/DTB；解锁 bootloader 常绕过整链 |

- **PCR 语义**：`PCR[0-7]` 属 SRTM，由 `TPM2_PCR_Extend` 累积哈希；封印策略把 PCR 值写进 policy，「能否重放该序列」决定解封能否被绕过。
- **`TPM2_Quote` 必须带 nonce**：不带 nonce 的 quote 可被重放；CTF 常给一个「不校验 nonce 的验签端」作为漏洞点。
- `tpm2-tools`：`tpm2_pcrread`、`tpm2_create -L policy`、`tpm2_unseal`、`tpm2_quote`；`tpm2_pcrextend` 可写任意值但需 auth 权限——给 auth 即等于给出伪造度量值的能力。

## 攻击链与解题流程

### Step 1：判定目标形态

```bash
grep -o -m1 -E "sgx[a-z_]*" /proc/cpuinfo | sort -u           # 有 sgx 才有真硬件路径
ls -l /dev/sgx_enclave /dev/tee0 /dev/tpm0 2>/dev/null
file enclave.signed.so *.ta 2>/dev/null; nm -C enclave.signed.so | head
```

前提：能跑二进制。失败分支：不支持 SGX 时用 `SGX_MODE=SIM` 跑 simulation，**无真实隔离**、部分崩溃行为不同（需实测）；TA 题用 optee 的 QEMU 镜像。

### Step 2：静态分析边界函数

```bash
sgx_edger8r --untrusted enclave.edl --search-path .   # 生成 enclave_u.c/h
sgx_edger8r --trusted   enclave.edl --search-path .
grep -n "sgx_is_outside_enclave\|memcpy\|strcpy" enclave/*.c
```

要点：逐个 `ecall` 看「入参校验 → 长度/偏移 → 复制」是否齐全，`[in, size=len]` 一律视为攻击者可控。失败分支：EDL 缺失时从 `sgx_ecall` 分发表反推参数布局。

### Step 3：本地复现与最小触发

```bash
export SGX_MODE=SIM LD_LIBRARY_PATH=/opt/intel/sgxsdk/lib64:$LD_LIBRARY_PATH
./app 2>&1 | tail -n 20          # 先用合法输入确认路径
```

失败分支：`sgx_create_enclave` 失败多因 debug 标志与签名档位（`SGX_DEBUG=1` 才允许调试）；`0x2000` 类错误先查 BIOS/驱动。

### Step 4：把边界缺陷变成任意读/写

```c
/* 典型漏洞：只校验起始地址，不校验长度 → 越界写进 enclave 元数据 */
if (sgx_is_outside_enclave(buf, sizeof(struct req))) {
    struct req *r = (struct req *)buf;
    memcpy(dst, r->data, r->len);     /* len 未限，且 dst 可能指向控制结构 */
}
```

三个方向：把 `len` 打穿到相邻 TCS/SSA（改恢复寄存器）；用「指向 enclave 内部的指针」绕过 `outside` 校验去改自己的标志位；在 check 与 use 之间用 `ocall` 制造 TOCTOU。

失败分支：若溢出后立刻 `#GP` 而非 AEX 回 AEP，说明踩到了 EPC 之外的页，改小 payload 只在 enclave 内做相对写。

### Step 5：侧信道取密钥（sgx-step 路线）

```bash
git clone --depth 1 https://github.com/jovanbulck/sgx-step && cd sgx-step
make -C step && make -C step/module          # 需实测内核版本兼容性
sudo insmod step/module/sgx_step.ko && ls -l /dev/sgx-step   # 另需关 x2APIC/PTI，见 README
```

随后：校准 APIC timer 间隔 → 用 `libsgxstep` 建 enclave、挂 AEP handler → 跑 victim、逐步记录 `RIP`/访存地址 → 对秘密相关表索引做聚类/模板还原。

失败分支：间隔不准时 trace 全是噪声，先固定频率并关 turbo；容器内无 `insmod` 权限则改走 Flush+Reload 等黑盒侧信道。

### Step 6：TA / TPM 分支的收尾

```bash
tpm2_pcrread sha256:0,1,7; tpm2_getcap properties-variable | head   # TA 头解析见「工具与脚本模板」
```

TA 侧有任意写后优先改 `TA_InvokeCommand` 返回路径或 Pseudo TA 的参数指针；TPM 侧重点看「policy 里 PCR 是否可被 `pcrextend` 或重放满足」以及 quote 是否校验 nonce。

## 常见变体与绕过

- **SGX 不可用**：BIOS 关闭或无 SGX（部分新桌面 CPU 已移除）→ 走 simulation 或换 Xeon E 系列；模拟下 `EREPORT` 是伪造的，attestation 题会跳过。
- **微架构漏洞类**：Foreshadow/SGAxe（L1TF 打 EPC）、Plundervolt（电压故障注入破密封）、ÆPIC Leak（APIC MMIO 泄 EPC）——CTF 多以「给定易受攻击环境 + 复现论文步骤」出现。
- **TEE 侧信道**：缓存/分支预测跨世界泄漏（S-EL0 与 EL0 共享 L1），须绑核并用 `clflush` 对齐。
- **安全启动绕过**：dev key 签名、缺 anti-rollback（可降级回有漏洞的旧 BL）、UART/fastboot 未锁、`verified boot` 只在启动阶段生效。
- **TPM 策略缺陷**：policy 只用 PCR 不用 nonce → 重放即可解封；`PCR[7]` 可由固件 `pcrextend` 追加；TPM 1.2 与 2.0 的 SPI/LPC 嗅探差异。

## 工具与脚本模板

```bash
grep -q sgx /proc/cpuinfo && echo "SGX CPU ok" || echo "no sgx"
SGX_MODE=SIM SGX_DEBUG=1 ./app                     # simulation 先跑通
repo init -u https://github.com/OP-TEE/manifest.git -m qemu_v8.xml && repo sync -j4   # 需实测
```

```python
import struct
d = open('app.ta', 'rb').read(24)
magic, img_type, img_size, algo, hash_size, sig_size = struct.unpack('<6I', d)
assert magic == 0x4f545348, hex(magic)      # "HSTO" 小端 = OP-TEE TA
print(hex(img_type), img_size, hex(algo), hash_size, sig_size)
```

```bash
tpm2_createprimary -C o -c prim.ctx
tpm2_create -C prim.ctx -u key.pub -r key.priv -i secret.bin
tpm2_load -C prim.ctx -u key.pub -r key.priv -c key.ctx
tpm2_unseal -c key.ctx -o out.bin && xxd out.bin      # 需实测 policy 是否满足
```

## 易错点与验证

| 易错点 | 现象 | 如何确认 |
|---|---|---|
| 把 simulation 结果当硬件行为 | 本地能打、远端崩 | 看 `sgx_create_enclave` 的 `SGX_MODE` 与 `EREPORT` 是否真实 |
| 忘记 enclave 栈很小 | 一溢出就 `#GP` | 先算 trusted 栈大小（`StackMaxSize`），用相对写代替大 payload |
| 忽略 `sgx_is_outside_enclave` 的方向 | 打不动元数据 | 校验只允许「外部指针」，指向内部的指针会被拒 → 改走长度溢出 |
| 单步 trace 抖动大 | 无法聚类 | 关 turbo、绑核、按 CPU 重标 `timer_interval`，必要时换 zero-step |
| TA 头解析错位 | `magic` 对但字段全乱 | `shdr` 为 6 个 `uint32`；`SHDR_BOOTSTRAP_TA` 后才跟 `uuid+ta_version` |

## 进阶方向

- enclave 内 ROP 与逃逸到宿主：`EXITINFO`、`AEP` 上下文、`ocall` 返回栈还原。
- FF-A 下 SPM/分区调度与 EL3 SPMD 交互的参数校验缺口。
- 证明体系攻击：DCAP quote 的 `QE identity` 校验缺失、EPID 撤销列表被忽略。

## 参考来源

- [jovanbulck/sgx-step（SGX-Step 实现）](https://github.com/jovanbulck/sgx-step) — 访问于 2026-12-03
- [SGX-Step: Precise Enclave Execution Control（论文）](https://sgxstep.github.io/2017-systex-sgxstep.pdf) — 访问于 2026-12-03
- [OP-TEE 文档：Trusted Applications](https://optee.readthedocs.io/en/latest/building/trusted_applications.html) — 访问于 2026-12-03
- [OP-TEE/optee_os 仓库](https://github.com/OP-TEE/optee_os) — 访问于 2026-12-03
- [tpm2-software/tpm2-tools](https://github.com/tpm2-software/tpm2-tools) — 访问于 2026-12-03
- [Trusted Firmware-A 文档](https://trustedfirmware-a.readthedocs.io/) — 访问于 2026-12-03
