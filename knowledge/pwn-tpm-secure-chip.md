---
title: "CTF Pwn - TPM 与安全芯片：度量、密封与物理攻击"
categories: ["pwn"]
topics:
  - "TPM 2.0 命令与 PCR 度量"
  - "Seal/Unseal 的 PCR 绑定绕过"
  - "总线嗅探与重放（LPC/SPI）"
  - "固件降级与字典攻击"
signals:
  - "题目给 TPM 相关工具输出或 /dev/tpm0 可访问"
  - "固件里有 PCR 扩展或 NV 存储读取逻辑"
  - "附件含逻辑分析仪抓包（SPI/LPC）"
  - "题面提到 Secure Boot 度量或 BitLocker"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - TPM 与安全芯片：度量、密封与物理攻击

> **适用版本**：TPM 2.0 Library（Part 1–4，rev 1.59 前后）、tpm2-tools 5.x、tpm2-tss 4.x、swtpm 0.7–0.10、QEMU 7–9 的 `tpmdev`；TPM 1.2 只出现在 LPC 抓包题里，差异见正文，关键行为需实测
> **最后更新**：2026-12-10
> **覆盖**：TPM 命令包结构与最小命令序列、PCR 与 policy 绑定、Seal/Unseal 与 NV 密封数据、SPI/LPC 嗅探重放、固件降级与 DA 字典攻击、swtpm/QEMU 与状态文件提取
> **参考**：TCG TPM 2.0 Library 规范、tpm2-tools 与 tpm2-tss 文档、swtpm 与 QEMU 的 TPM 文档、Linux 内核 TPM 文档

**与既有文章的分工**：`pwn-sgx-trustzone.md` 把 TPM 当作安全启动链的度量终点，讲的是 SGX/TrustZone 的隔离与侧信道；本文把 TPM 本身当攻击目标，讲命令包、policy 缺口、总线上可重放的明文与软 TPM 的状态提取。固件镜像的拆包与卷解析见 `reverse-uefi-bios-firmware.md`，这里不重复。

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

**信号一：题面直接给 `tpm2_*` 输出，或 `/dev/tpm0` 可访问**：附件里出现 `tpm2_pcrread`、`tpm2_createprimary`、`tpm2_unseal` 的 stdout，或说明里写"容器内 `/dev/tpm0` 可读""`/dev/tpmrm0` 存在"。这说明封印/解封是主路径，先分辨它是真芯片、vTPM 还是 swtpm，三者的 PCR 可伪造性完全不同。

**信号二：程序或固件里有 PCR 扩展与 NV 读取逻辑**：`strings` 命中 `TSS2_SYS_PCR_Extend`、`tpm2_pcrextend`、`NV_ReadPublic`、`PolicyPCR`，反汇编里能看到 `0x182`、`0x15e`、`0x14e` 这类 commandCode 立即数。多数是 tpm2-tss 的封装，按 ESAPI 调用链把参数还原出来即可。

**信号三：附件是逻辑分析仪的原始抓包**：`.sr`（sigrok）、`.sal`（Saleae）、`*.csv`、`*.vcd`，通道名常是 `CLK/CS/MOSI/MISO` 或 `LCLK/LFRAME/LAD`。TPM 2.0 在 PC 上走 SPI，TPM 1.2 走 LPC；先解出 `0x8001`/`0x8002` 的 TPM 头，或 TPM 1.2 的 ordinal，再谈重放。

**信号四：题面提到 Secure Boot 度量、BitLocker 或 bootkit**：出现 `PCR[7]`、`PCR[11]`、`VMK`、measured boot、"启动链完整性"等词。此时通常不是破解 TPM，而是在度量之前改代码、或换一条 PCR 值相同的启动路径，考察点是"哪些 PCR 在哪个 locality 下可被 reset/extend"。

**信号五：给了 swtpm 的状态文件或 socket**：附件含 `tpm2-00.permall`、`swtpm-sock`、`--tpmstate dir=` 启动脚本，或 compose 文件里挂着 swtpm。这类题几乎都能把状态搬进本地 swtpm，用默认空的 owner/lockout 授权直接读 NV，比正面刚 policy 快得多。

Triage 决策（按序命中即停）：

1. `tpm2_getcap properties-fixed` 能跑通、`/dev/tpm0` 可读写：先做命令级复现，确认是真芯片、vTPM 还是软 TPM。
2. 拿得到 `tpm2-00.permall` 或整机镜像：把状态搬进本地 swtpm，用空 auth 读 NV/解封，再回头看 policy 语义。
3. 只有封印 blob（`*.pub`/`*.priv`/`*.ctx`）与程序：看 `authPolicy` 覆盖了哪些 PCR、程序是否真的走了 policy session，评估"弱 selection"与"软件层校验"。
4. 只有总线抓包：解 SPI/LPC 帧，找 `TPM2_Unseal` 的响应与 `PCR_Read` 的返回值，做整体重放或就地改写。
5. 以上都不成立：退回策略层，评估 `pcrSelect` 位图、locality 与 PCR reset 权限，必要时在启动早期把度量值做出来。

## 核心知识点

### 1. 命令包只有 10 字节头，其余全靠对齐

- 头是三段：`TPM_ST`（2 字节）＋`commandSize`（4 字节，含头的总长）＋`commandCode`（4 字节），全部大端；`TPM_ST_NO_SESSIONS=0x8001`、`TPM_ST_SESSIONS=0x8002`。带会话时句柄区之后多一个 4 字节 `authSize`，会话排在参数区最前。
- 三个最小命令：`TPM2_Startup`（`0x0144`，参数只有 `startupType`，`TPM_SU_CLEAR=0x0000`）；`TPM2_PCR_Extend`（`0x0182`，句柄就是 PCR 索引，参数为 `TPML_DIGEST_VALUES{count, TPMT_HA{hashAlg, digest}}`）；`TPM2_CreatePrimary`（`0x0131`，句柄取 hierarchy：owner `0x40000001`、endorsement `0x4000000B`，参数是四个 TPM2B）。
- 响应也是 10 字节头：`tag`＋`parameterSize`＋`responseCode`。RC 非 0 时先解错误码（`tpm2_rc_decode`，或按 Part 2 的错误码表），别拿参数区当数据硬啃。
- 默认配置下 PCR 的 auth 为空，运行时可以直接 extend，不需要会话；题里出现"度量值可写"多半就是这里，也意味着整条命令在总线上是明文（见第 4 节）。

```python
import struct
def pkt(cc, params):                  # TPM_ST_NO_SESSIONS 头，全大端
    return struct.pack(">HII", 0x8001, 10 + len(params), cc) + params
startup = pkt(0x0144, b"\x00\x00")                    # Startup(CLEAR)
extend  = pkt(0x0182, struct.pack(">IIH", 0, 1, 0xB) + bytes(32))  # 32 字节摘要
# 0x0182 参数：pcrHandle(4)+count(4)+hashAlg(2)+sha256(32)，NO_SESSIONS 无 authSize
open("/dev/tpm0", "wb").write(startup)                # 一次 write 必须一整包
print(open("/dev/tpm0", "rb").read(10).hex())         # 响应头：tag+size+RC
```

失败分支：`commandSize` 与真实长度不符会直接 `TPM_RC_COMMAND_SIZE`；`/dev/tpm0` 是串行接口，分两次 write 会被当成两条命令，必须一次写完再读响应。

### 2. PCR 与 policy：位图、digest 和三条绕过路线

- `pcrSelect` 是位图：`TPMS_PCR_SELECTION{hashAlg(2), sizeofSelect(1), pcrSelect[]}`，位 i 对应 PCR i，TPM 2.0 的 24 个 PCR 通常 3 字节；`TPML_PCR_SELECTION` 用一个 count 把多组串起来，可同时选 sha1 与 sha256。
- Seal 时 `-L pcr.policy` 把 policy digest 写进封印对象的 `publicArea.authPolicy`；解封必须给 policy session，让 `TPM2_PolicyPCR`（`0x017F`）之后的 `policyDigest` 与它逐字节相等，否则 `TPM2_Unseal` 返回 `TPM_RC_POLICY`。
- 绕过一，重放 PCR 序列：没有 DRTM 时 PCR 0–15 只能在启动期 extend，运行时回不去；可行的是重建同一组 extend（同一条 bootloader 链）、或把 TPM 状态整体搬走/复位后自己下发度量，内核文档把后者列为总线上可实施的第二类攻击。
- 绕过二，selection 写窄了：封印方只覆盖 `sha256:7`，或程序自己只比对 PCR 0，命中那一个即可，与启动链无关。
- 绕过三，软件层校验、TPM 侧没绑：程序算完 digest 后用空/password 会话 Unseal，对象上根本没设 `authPolicy`，直接解就行；反过来，改 blob 里的 `authPolicy` 会破 integrityHMAC，得连 parent 的 seed 一起拿到。

```bash
tpm2_createprimary -C o -G rsa2048 -c prim.ctx          # 父密钥
tpm2_startauthsession --policy-session -S pol.ctx       # policy 会话
tpm2_policypcr -S pol.ctx -l sha256:0,7 -L pcr.policy   # 得到 policy digest
tpm2_create -C prim.ctx -i secret.bin -u s.pub -r s.priv -L pcr.policy
tpm2_load -C prim.ctx -u s.pub -r s.priv -c s.ctx       # 装载封印对象
tpm2_unseal -c s.ctx -p session:pol.ctx -o out.bin      # PCR 变了就 TPM_RC_POLICY
```

失败分支：解封时 `-l sha256:0,7` 重算的是"当前" PCR，启动后值变过就一定对不上；policy session 也不能跨命令复用，每次 Unseal 前重新 `PolicyPCR`。

### 3. 密封数据：Unseal 的产物与 NV 索引的授权缺口

- `TPM2_Unseal`（`0x015E`）原样返回封印时 `inSensitive` 里的字节，CTF 里通常是 32 字节 AES 密钥或 flag 片段；拿到后按题目给的方式解（`openssl enc -d`，CBC 记得 IV，GCM 记得 tag）。
- 密文封在 NV 时，属性决定授权路径：`ownerread` 用 owner 授权、`authread` 用索引自身 auth、`policyread` 才强制 policy session。很多题为了"能读"顺手给了 `ownerread`，于是空 owner auth 就够。
- `TPM2_NV_Read`（`0x014E`）有两个句柄：`authHandle`（hierarchy 或索引自身）与 `nvIndex`；只要 `authHandle` 侧通过，索引上的 `authPolicy` 不再参与判断——"二者取一"就是最常见的缺口。
- `tpm2-00.permall` 是 libtpms 的序列化永久状态（NV 内容、hierarchy seed、DA 计数都在里面）。把它放进新的 `--tpmstate dir=` 起一个同样的 swtpm，就等于"继承"了整台机器的 TPM，明文 NV 用 `strings` 常直接命中。
- 更硬的一条：封印 blob 的 `private` 区是 parent seed 经 KDFa 派生密钥做的 AES-CFB，拿到 parent 的 seed（permall 或 primary context）就能离线解开，根本不用让 TPM 同意 Unseal。

```bash
tpm2_nvreadpublic                            # 列索引、属性(ownerread/policyread)与 policy
tpm2_nvread 0x1500016 -C o -s 32 -o nv.bin   # ownerread 时 owner 授权即可
tpm2_unseal -c s.ctx -p session:pol.ctx -o key.bin
xxd -p -c 64 key.bin > key.hex                # 32 字节密钥 -> 64 hex
openssl enc -d -aes-256-cbc -K "$(cat key.hex)" -iv "$(cat iv.hex)" -in flag.enc
```

失败分支：`TPM_RC_NV_AUTHORIZATION` 说明属性里没有 `ownerread`，换 `-C <索引>` 或搭 policy session；`TPM_RC_NV_UNINITIALIZED` 说明索引定义后没写过。

### 4. 总线上是明文：SPI/LPC 嗅探与重放

- TPM 2.0 在 PC 上走 SPI（也有 I2C/FIFO 接口），TPM 1.2 走 LPC，两者都不做链路加密。除非上层用了带 `decrypt`/`encrypt` 属性的 HMAC 会话（参数加密＋响应 HMAC 绑 nonce），否则抓到的就是完整明文包，而且可以整条重放。
- SPI 帧在 TPM 头之前多 4 字节：wait state＋3 字节地址（寄存器窗口以 `0x00D4` 开头），剥掉它才能看到 `0x8001`/`0x8002`；`CS#` 低有效，先确认采样沿是上升还是下降，再谈解码。
- 重放对象通常是 `TPM2_Unseal` 的整条响应（含 32 字节密钥），或把 `TPM2_PCR_Read` 的返回体换成封印时的 PCR 值，让上层以为度量没变；更彻底的是拦 `PCR_Extend` 并按封印时的序列替换 digest。
- TPM Genie（NCC Group 的开源 LPC 中间人）把上述动作硬件化，针对 TPM 1.2 + BitLocker 的机器；内核文档《TPM Security》把"拦截替换 PCR extend"和"复位 TPM 后重发自己的度量"列为必须防的两类攻击。
- 前提是安全会话缺失：Linux 内核用 null seed 派生 salted HMAC session，改包会让响应 HMAC 校验失败，重放也会因 nonce 不符被拒——所以 CTF 的抓包题往往就是"应用只用了 password session"。

```python
# 总线中间人：按 commandCode 选择性改写，其余原样转发
if cc == 0x017E:                     # PCR_Read -> 换成封印时的 PCR 值
    resp = fake_pcr_read(sealed_pcr)
elif cc == 0x015E and saved_unseal:  # Unseal -> 直接重放旧响应
    resp, saved_unseal = saved_unseal, None
else:
    resp = tpm.forward(cmd)
```

失败分支：抓包里找不到 `0x8001` 时先查位序（MSB/LSB）、采样沿、`CS#` 极性和那 4 字节 SPI 头；LPC 侧要先按 4 字节 cycle 把 `LAD` 拆成 start/address/data 三段。

### 5. 固件降级与字典攻击：能动的只有授权链

- 固件升级走 `TPM2_FieldUpgradeStart`/`TPM2_FieldUpgradeData`/`TPM2_FirmwareRead`，需要 `TPM_RH_PLATFORM` 授权与厂商签名的 upgrade manifest。规范只规定验签流程，是否做版本回滚由厂商实现决定，所以真芯片上"降级到有漏洞固件"通常不可行（需实测）；CTF 里多是模拟器不校验版本，或干脆把厂商私钥给了你。
- DA（dictionary attack）保护：认证失败累计到 `maxTries` 后返回 `TPM_RC_LOCKOUT`，所有受 DA 保护的对象一起锁死，只有 `TPM_RH_LOCKOUT` 能 `TPM2_DictionaryAttackLockReset`。
- 三个可绕条件：对象创建时带 `TPMA_OBJECT.noDA`（不计数）；失败发生在 policy 校验而非 HMAC/password 认证（`TPM_RC_POLICY` 不计入 DA）；lockout auth 为空或已知（swtpm 默认就是空）。
- 反向也能用：把 `maxTries` 调到 1、`recoveryTime` 调大，就能把对手锁在门外；CTF 里更多是"被锁之后怎么恢复"，答案几乎都落在 lockout auth 的获取上。

```bash
# 固件升级只有裸命令：FieldUpgradeStart/Data/FirmwareRead 无 tpm2-tools 封装
tpm2_dictionarylockout -s -n 32 -t 0 -l 0     # maxTries / recoveryTime / lockoutRecovery
tpm2_dictionarylockout -c                     # 清锁定（swtpm 默认 lockout auth 为空）
tpm2_getcap properties-variable | grep -i lockout
```

失败分支：`tpm2_dictionarylockout -c` 需要 lockout 授权，`TPM_RC_AUTH_FAIL` 说明它已被改过；真芯片上锁定时长是分钟级甚至永久，别在远程靶机上反复试。

### 6. CTF 环境：swtpm、QEMU 与状态文件

- swtpm 有三种接口（socket/chardev/cuse），题目几乎都用 socket：`swtpm socket --tpm2 --tpmstate dir=<目录> --ctrl type=unixio,path=<sock>`；客户端连的是 ctrl 通道，tpm2-tools 用 `TPM2TOOLS_TCTI="swtpm:path=<sock>"`（TCP 则 `host=`/`port=`）。
- QEMU 挂法：`-chardev socket,id=chrtpm,path=<sock> -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0`；x86 上 `tpm-tis` 与 `tpm-crb` 都可用，设备选错 guest 里就没有 `/dev/tpm0`。一个 ctrl socket 同时只允许一个客户端，QEMU 占着时 tpm2-tools 连不上，反之亦然，要么先停 VM，要么另起实例读副本。
- 状态目录里 TPM 2.0 是 `tpm2-00.permall`（TPM 1.2 是 `tpm-00.permall`）；VM pause 时拷出来才是自洽快照，拷到本地同名目录即可"继承"原机的 NV 与 seed。
- 反查用三件套：`tpm2_getcap handles-nv-index` 列索引、`tpm2_nvreadpublic` 看属性与 policy、`tpm2_readpublic -c <ctx>` 看封印对象的 `authPolicy`，据此决定"读 NV"还是"补 policy"。

```bash
mkdir -p /tmp/tpm && swtpm socket --tpm2 --tpmstate dir=/tmp/tpm \
    --ctrl type=unixio,path=/tmp/tpm.sock --daemon
TPM2TOOLS_TCTI="swtpm:path=/tmp/tpm.sock" tpm2_getcap properties-fixed | head -3
qemu-system-x86_64 -m 512 -kernel bzImage -append "console=ttyS0" \
    -chardev socket,id=chrtpm,path=/tmp/tpm.sock \
    -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0
```

失败分支：swtpm 起不来先看状态目录有没有初始化（空目录要 `swtpm_setup --tpm2`）；`--ctrl` 与 QEMU `-chardev` 的 `path` 必须是同一个 socket，属主/权限不对也会连不上。

## 攻击链与解题流程

### Step 1：确认 TPM 是芯片、vTPM 还是软 TPM

**目的**：先定"PCR 能不能伪造、状态能不能搬"，这决定后面走策略层还是走状态文件。
**命令**：`tpm2_getcap properties-fixed | head; ls -l /dev/tpm*; dmesg | grep -i tpm | tail -5`
**失败分支**：连接失败就换 TCTI（`device:`/`swtpm:`/`mssim:`）；容器里没有 `/dev/tpm0`，说明题目给的是状态文件或纯软件模拟。

### Step 2：摸清封印方式与授权模型

**目的**：分清"TPM 内 policy 绑 PCR"还是"程序自己校验后空 auth 解封"。
**命令**：`tpm2_nvreadpublic; tpm2_readpublic -c s.ctx | grep -i policy; strings bin | grep -iE "policypcr|unseal|nv_?read"`
**失败分支**：只给 `.pub`/`.priv` 时先 `tpm2_load` 装回去再 `readpublic`；拿不到 parent 就只剩总线与状态文件两条路。

### Step 3：先把合法路径跑通

**目的**：确认当前 PCR 能否直接满足 policy，排除"其实根本没设防"。
**命令**：`tpm2_pcrread sha256:0,7; tpm2_startauthsession --policy-session -S pol.ctx; tpm2_policypcr -S pol.ctx -l sha256:0,7; tpm2_unseal -c s.ctx -p session:pol.ctx`
**失败分支**：`TPM_RC_POLICY` 是 PCR 不匹配或 selection 不同；`TPM_RC_AUTH_TYPE`/`TPM_RC_AUTH_MISSING` 是该给 policy session 却给了 password。

### Step 4：按可达性选路线

**目的**：排序尝试——状态文件 > NV 授权缺口 > 弱 selection > 总线重放。
**命令**：`cp tpm2-00.permall /tmp/tpm/ && swtpm socket --tpm2 --tpmstate dir=/tmp/tpm --ctrl type=unixio,path=/tmp/t.sock --daemon`，再 `tpm2_nvread 0x1500016 -C o -o nv.bin`
**失败分支**：状态搬过去还解不开，说明封印绑了 PCR 且 parent 不同；改走总线重放，或离线解 `private` 区。

### Step 5：落地并固化

**目的**：把拿到的密钥变成 flag，留下可复现的最小步骤。
**命令**：`xxd -p -c 64 key.bin; openssl enc -d -aes-256-cbc -K "$(cat key.hex)" -iv "$(cat iv.hex)" -in flag.enc -out flag.txt; cat flag.txt`
**失败分支**：解出来是乱码先怀疑模式/IV/填充（CBC 的 IV 常随密文给出，GCM 要 tag），不要一上来就怀疑密钥。

## 常见变体与绕过

- PCR selection 只覆盖 `sha256:7`，程序却读 PCR 0：让 PCR 7 命中即可（改启动项、换 bootloader），与内核度量无关。
- 有 DRTM 的平台：PCR 17–22 由 DRTM 在 locality 2 复位，题里若给了 `TPM2_PCR_Reset` 的执行路径，等于"度量值可以重来"。
- 对象带 `noDA`，或失败发生在 policy 校验：字典攻击可无限重试，看到 `TPM_RC_LOCKOUT` 先别放弃，确认锁的是不是 auth 路径。
- NV 索引同时给 `ownerread|policyread`：owner auth（swtpm 默认空）直接读，policy 形同虚设。
- 应用只用 password session、没做参数加密：总线上 `Unseal` 的密钥是明文，抓包直接拿，不用碰 TPM。
- 状态文件可写：搬到本地后用 `tpm2_nvwrite` 改内容再塞回靶机，可以伪造上层要校验的"封印值"。

## 工具与脚本模板

### 模板一：用 swtpm + QEMU 复现题目环境

    mkdir -p /tmp/mytpm && swtpm socket --tpm2 --tpmstate dir=/tmp/mytpm \
        --ctrl type=unixio,path=/tmp/mytpm/sock --daemon
    TPM2TOOLS_TCTI="swtpm:path=/tmp/mytpm/sock" tpm2_pcrread sha256:0,7
    qemu-system-x86_64 -m 1024 -hda disk.img \
        -chardev socket,id=chrtpm,path=/tmp/mytpm/sock \
        -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0

说明：`--tpm2` 选 2.0 版本；`--tpmstate` 指定状态目录，`permall` 就生成在里面；`--ctrl` 是控制通道，QEMU 的 `-chardev socket` 必须指向同一个 path；`-tpmdev emulator` 表示用后端模拟器而不是直通；`tpm-crb` 与 `tpm-tis` 按 guest 固件二选一（OVMF 常配 crb，SeaBIOS 常配 tis）。

### 模板二：搬状态文件并直读 NV

    cp /path/to/tpm2-00.permall /tmp/tpm/        # 先暂停 VM 再拷，才是自洽快照
    swtpm socket --tpm2 --tpmstate dir=/tmp/tpm --ctrl type=unixio,path=/tmp/t.sock --daemon
    export TPM2TOOLS_TCTI="swtpm:path=/tmp/t.sock"
    tpm2_getcap handles-nv-index                 # 列出所有 NV 索引
    tpm2_nvreadpublic                            # 看属性与 authPolicy
    tpm2_nvread 0x1500016 -C o -o nv.bin         # 空 owner auth 直接读

说明：`handles-nv-index` 给出索引号，换成题目里的那个；`-C o` 是 owner 层级授权，swtpm 默认 owner auth 为空所以不需要密码；读出来是密文说明还得让 TPM 自己解封，别急着手工 XOR。

### 模板三：把 Saleae/DSLogic 的 SPI 采样解成命令流

    import csv, struct
    bits = []
    for r in csv.DictReader(open("spi.csv")):     # 列名：clk,cs,mosi（按采样率导出）
        if r["cs"] == "0" and r["clk"] == "1":    # 先按实测确认采样沿与极性
            bits.append(r["mosi"] == "1")
    by = bytes(sum(b << (7 - i % 8) for i, b in enumerate(bits[j:j + 8]))
               for j in range(0, len(bits) - 7, 8))
    for i in range(len(by) - 13):
        if by[i:i + 2] in (b"\x80\x01", b"\x80\x02"):   # TPM 头，SPI 头已在前面
            size, cc = struct.unpack(">II", by[i + 2:i + 10])
            if 10 <= size <= 4096:
                print(hex(cc), size, by[i:i + min(size, 32)].hex())

说明：`cs == "0"` 是低有效；`bits[j:j+8]` 按 MSB-first 拼字节（SPI 默认）；扫描 `0x8001`/`0x8002` 可跳过前 4 字节 SPI 头；`size` 合法性检查用来滤掉误命中，`cc` 是 commandCode（`0x15e` 就是 Unseal）。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `TPM_ST_SESSIONS` 的参数区当成从句柄后直接开始 | 参数整体错位，解出乱值 | 先看 tag，带会话时句柄后还有 4 字节 `authSize`，用它跳过会话 |
| 用 `tpm2_pcrextend` 想"改回"封印时的 PCR | 值越滚越远，`Unseal` 一直 `TPM_RC_POLICY` | PCR 只能 extend 不能回退，要么重建启动序列，要么搬 TPM 状态 |
| 直接编辑封印 blob 的 `authPolicy` | 报完整性校验失败 | public area 受 parent 的 HMAC 保护，要改就连 `private` 一起离线解密 |
| 在真芯片上暴力试密码 | 触发 `TPM_RC_LOCKOUT`，正确密码也进不去 | 先确认 lockout auth 与 `maxTries`，能搬状态就搬到 swtpm 上试 |
| 抓 SPI 直接按字节流找 `0x8001` | 找不到或整体错位 | 先剥 4 字节 SPI 头，再确认时钟沿、`CS#` 极性与位序 |
| 把 `permall` 当普通文件 `strings` 出东西就收工 | 换一道题就完全失效 | 先确认 NV 里是明文还是密文，密文要靠 TPM 自解或离线解 blob |

## 进阶方向

- DRTM（TXT/`TPM2_HashStart`）下 PCR 17–22 的复位数与 locality 约束，以及"复位后重放度量"在真实平台的可行性。
- 用 tpm2-tss 直接写 policy 引擎，组合 `PolicyPCR`＋`PolicyCommandCode`＋`PolicyAuthValue`，找语义层缺口而不是死磕单条命令。
- 离线解封印 blob：用 KDFa（SP800-108）＋AES-CFB 复现 `private` 区解密，做成不依赖 TPM 的通用脚本。
- fTPM/PTT 的攻击面：ECDSA 侧信道与电压故障注入一类的工作，评估它们在 CTF 环境里的简化条件。
- 总线中间人自动化：用 MCU/FPGA 做 SPI 透明桥，按 commandCode 选择性改写，复现 TPM Genie 的完整能力。

## 参考来源

1. TPM 2.0 Library 规范（TCG 官方发布页）— https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification — 访问于 2026-12-10
2. tpm2-tools 文档（`tpm2_send`、`tpm2_unseal`、`tpm2_nvread` 等 man 页）— https://tpm2-tools.readthedocs.io/ — 访问于 2026-12-10
3. tpm2-tss 仓库（TCTI 配置与 swtpm/mssim 连接方式）— https://github.com/tpm2-software/tpm2-tss — 访问于 2026-12-10
4. swtpm 仓库（socket/chardev/cuse 三种接口与状态文件）— https://github.com/stefanberger/swtpm — 访问于 2026-12-10
5. Linux 内核 TPM 文档（含《TPM Security》的总线嗅探与篡改攻击一节）— https://docs.kernel.org/security/tpm/index.html — 访问于 2026-12-10
6. QEMU 文档：TPM 设备（`-tpmdev emulator` 与 swtpm 的 socket 接法）— https://www.qemu.org/docs/master/system/devices/tpm.html — 访问于 2026-12-10
