---
title: "CTF Reverse - TEE 与 TrustZone：安全世界固件与 TA 逆向"
categories: ["reverse"]
topics: ["TrustZone 分区与异常级", "OP-TEE 组件架构", "TA 二进制格式", "SMC 调用与共享内存"]
signals: ["字符串出现 optee、OPTEE、tee-supplicant、libteec、/dev/tee0", "地址常量 0xBF000000 作为共享内存基址出现", "ELF 段名带 .ta_ 前缀（.ta_text/.ta_rodata/.ta_data）或文件头 48 41 54 41", "反汇编出现 smc #0（AArch64 字节 03 00 00 D4）或 hvc #0（02 00 00 D4）", "TA 头 0x08 偏移处有 16 字节 UUID，其后是栈大小字段"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - TEE 与 TrustZone：安全世界固件与 TA 逆向

> **适用版本**：TF-A 2.x、OP-TEE 3.x–4.x（optee_os / optee_client / xtest）、QEMU 7–9 的 `virt` 机型；binutils ≥2.35、Ghidra ≥10.4
> **最后更新**：2026-12-10
> **覆盖**：从固件与 TA 容器识别、TrustZone 与 SMC 接口语义，到 QEMU 复现、Ghidra 静态还原、客户端穷举命令号的完整链路
> **参考**：Arm TrustZone/SMCCC 规范、TF-A 文档、OP-TEE 官方文档与源码；SMC 指令编码与 TA 头字段可按开源头文件核对，平台相关的 BL 加载地址须以启动日志为准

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

**信号一：普通世界侧出现 OP-TEE 客户端字符串**
`strings` 命中 `optee`、`OPTEE`、`tee-supplicant`、`libteec`、`/dev/tee0`、`/lib/optee_armtz/` 时，说明目标宿主上跑着 OP-TEE 客户端栈：`libteec` 是普通世界的调用库，`tee-supplicant` 是替安全世界跑腿的守护进程。此时要找的是 TA 文件、内核 TEE 设备接口与 UUID，而不是主程序里的普通业务逻辑。

**信号二：`0xBF000000` 共享内存窗口**
OP-TEE 默认把非安全世界与安全世界之间的共享内存放在 `0xBF000000`（大小随平台配置，常见 2 MiB）。固件、驱动或 TA 里出现这个常量作为映射或 DMA 基址，基本可判定是 SMC 共享缓冲区；缓冲区头部的 `optee_msg_arg` 就是消息结构，从这里能直接读出命令号。

**信号三：`.ta_` 段与 TA 头 magic**
`readelf -S` 出现 `.ta_head`、`.ta_text`、`.ta_rodata`、`.ta_data`、`.ta_bss`、`.ta_stack`、`.ta_heap`，是 OP-TEE 用户 TA 链接脚本的产物。文件前 4 字节为 `48 41 54 41`（小端存放的 `0x41544148`），后跟 flags、16 字节 UUID、`stack_size`。

**信号四：`smc #0` / `hvc #0` 指令**
AArch64 的 `smc #0` 编码为 `0xD4000003`，小端字节 `03 00 00 D4`；AArch32 为 `0xE1600070`，字节 `70 00 60 E1`。成片出现说明存在 EL3 调用点；`hvc #0`（`0xD4000002`）走 EL2，多出现在没有 EL3 的模拟环境或测试代码里。

| 观察 | 判断 | 下一步 |
| --- | --- | --- |
| `.ta_` 段 + magic `48 41 54 41` | 用户 TA 的 ELF | 解析头与 `.ta_text`，按段基址反汇编 |
| `0xBF000000` + `cmd/func` 字段 | 共享内存消息 | 还原 `optee_msg_arg` 与参数数组 |
| `smc #0` 密集 + 小整数功能号 | EL3 固件（BL31 或 OP-TEE） | 按 owner 分类建 SMC 分发表 |
| `tee-supplicant` + `/dev/tee0` | 普通世界客户端 | 搜 UUID，转到 TA 逆向 |
| 镜像头 `0xAA640001` | TF-A 的 FIP 打包固件 | `binwalk`/`fiptool` 拆出各 BL |

## 核心知识点

### 1. TrustZone 模型与异常级

AArch64 有 EL0–EL3 四个异常级：EL0 用户态、EL1 内核态、EL2 虚拟化、EL3 安全监控。TrustZone 把系统切成 secure / non-secure 两个世界，由 `SCR_EL3.NS`（bit0）决定当前世界，`SCR_EL3.SMD`（bit7）可屏蔽 SMC，`SCR_EL3.RW`（bit10）决定下层跑 AArch64 还是 AArch32。非安全世界执行 `smc` 时陷入 EL3，由常驻 EL3 的运行时固件查表分发。TF-A 的分层职责如下：

- BL1：AP Trusted ROM，上电第一段，验签并加载 BL2。
- BL2：Trusted Boot Firmware，按 FIP 里的镜像描述加载 BL31/BL32/BL33。
- BL31：EL3 Runtime Software，常驻，处理 PSCI（开关机、CPU 热插拔）、SMC 分发与世界切换。
- BL32：安全负载，通常就是 OP-TEE，运行在 S-EL1。
- BL33：非安全世界的 bootloader（U-Boot/EDK2），再往下才是 Linux。

```asm
    mrs  x0, scr_el3
    orr  x0, x0, #1        // SCR_EL3.NS = 1，切到非安全世界
    msr  scr_el3, x0
    eret                   // 用 SPSR_EL3/ELR_EL3 返回目标世界
```

判据：有 `msr scr_el3` 与 `eret` 组合的是 EL3 运行时固件；只有 `hvc` 不见 `smc` 的镜像通常不是安全世界代码。

### 2. OP-TEE 组件与 TA 生命周期

三块拼起来：`optee_os` 是跑在 S-EL1 的安全内核（SMC 入口、消息解析、TA 加载器、TA 运行环境）；`optee_client` 提供普通世界的 `libteec` 与 `tee-supplicant`；TA 是被加载进安全世界的 ELF。

一次调用的完整路径：

1. 客户端依次调用 `TEEC_InitializeContext`、`TEEC_OpenSession(uuid)`、`TEEC_InvokeCommand(cmd)`。
2. `libteec` 通过 `/dev/tee0` 的 ioctl 把请求交给内核 `optee` 驱动。
3. 驱动把参数整理进共享内存，执行 `smc` 进 EL3，再由 BL31 转到 OP-TEE。
4. 安全侧按 `OPTEE_MSG_CMD_OPEN_SESSION` / `OPTEE_MSG_CMD_INVOKE_COMMAND` 调 TA 的 `TA_OpenSessionEntryPoint` / `TA_InvokeCommandEntryPoint`。
5. 关闭会话走 `TA_CloseSessionEntryPoint`，实例销毁走 `TA_DestroyEntryPoint`。

`tee-supplicant` 处理安全世界"外包"的 RPC：从 `/lib/optee_armtz/<uuid>.ta` 读取 TA 镜像、做文件操作、取随机种子。TA 文件名就是 UUID，所以 CTF 里先 `strings` 搜 UUID 往往能直接定位 TA 路径。

判据：`strace` 或 `libteec` 日志能看到 UUID 与 command id；`tee-supplicant` 没起来时任何 TA 加载都会失败。

### 3. TA 二进制格式

用户 TA 是 ELF，但文件头 32 字节是自定义的 `ta_head`：

```c
struct ta_head {
    uint32_t magic;       /* 0x41544148 */
    uint32_t flags;       /* TA_FLAG_* 位集 */
    TEE_UUID uuid;        /* 16 字节，大端字段序 */
    uint32_t stack_size;  /* TA 线程栈大小 */
};
```

- `.ta_head` 固定在第一个段最前面，加载器先读头再映射段；`.ta_text` 是代码，`.ta_rodata` 是只读常量（比较用的 flag 与表常在这里），`.ta_data` 是已初始化的可写数据，另有 `.ta_bss`、`.ta_stack`、`.ta_heap`。
- 段按 ELF 的 `p_vaddr` 映射进 TA 私有地址空间，通常以 0 为基；静态分析可直接用段内相对地址，遇到绝对地址要补运行时基址。
- `flags` 里是 `TA_FLAG_SINGLE_INSTANCE`、`TA_FLAG_MULTI_SESSION`、`TA_FLAG_INSTANCE_KEEP_ALIVE` 等位，决定实例复用与会话并发，位号随版本变化，以 `user_ta_header.h` 为准。
- 开 `CFG_TA_DYNLINK` 的 dyn TA 带动态链接信息，函数体可能是 `dlsym` 解析后的跳板，重定位由安全侧 ldelf 完成，分析时要连依赖库一起 dump；签名或加密的 TA 则换掉头 magic 并追加签名块，`.ta_text` 熵值明显偏高，静态看不到明文代码。

判据：`48 41 54 41` 开头、`.ta_` 段表齐全、`0x08` 起 16 字节 UUID，三者齐了就是标准用户 TA。

### 4. SMC 接口与共享内存消息

- 调用约定：AArch64 用 x0 放 function ID，x1–x7 传参数，返回 x0–x3；AArch32 用 r0–r7，返回值 r0–r3。
- function ID 高位编码调用类型（32/64 位、fast/yielding）与 owner，低 16 位是 function number。最直观的参照是 PSCI：32 位 `CPU_ON` 为 `0x84000003`，64 位为 `0xC4000003`，差别只在 bit30 的 `0x40000000`。
- OP-TEE 的服务调用 owner 是 50（`0x32`，Trusted OS），再叠 fast call 位 `0x80000000`，所以服务发现类调用落在 `0xB20000xx`（取 OS UUID 按此拼是 `0xB2000000`，具体 funcid 以 `optee_smc.h` 为准）。同一个 funcid 在不同 owner 下是不同调用，不要跨 owner 套用。
- 共享内存里的 `optee_msg_arg`：`cmd`(u32)、`func`(u32)、`session`(u64)、`cancel_id`(u64)、`ret`(u64)、`ret_origin`(u64)、`num_params`(u64)，之后是 `optee_msg_param` 数组。
- `cmd` 常见值：`OPEN_SESSION`=0、`INVOKE_COMMAND`=1、`CLOSE_SESSION`=2；`REGISTER_SHM`、`UNREGISTER_SHM`、`CANCEL`、`DO_BOTTOM_HALF`、`STOP_TA` 的编号按版本核对。
- 每个参数用 attr 区分 value / memref、in / out，`OPTEE_MSG_ATTR_NONCONTIG` 表示页列表而非连续缓冲；`func` 就是客户端传下来的 command id。

判据：共享内存窗口看到 `cmd=1` 且 `func` 是小整数，说明是一次 `InvokeCommand`，`func` 即命令号。

### 5. 逆向手段与环境搭建

- 复现：QEMU 的 `virt` 机型支持 `secure=on`，必须配 `-cpu cortex-a57` 这类带 EL3 的核；TF-A/OP-TEE 构建树里有现成的 `run` 目标，会拼出 bl1/bl2/bl31/bl32 加 rootfs 的完整命令行，比手拼可靠。
- 基址：启动日志里 TF-A 会打印每个 BL 的加载地址与入口，OP-TEE 打印版本行与共享内存区间；没有日志就看 build 目录的 map 文件与 `readelf -l`，不要凭经验猜基址。
- 反汇编：32 位 optee_os 与 TA 用 `arm-linux-gnueabihf-objdump`；64 位 BL31 用 `aarch64-linux-gnu-objdump`；Ghidra 导 raw binary 必须填基址，语言按 `AARCH64:LE:64:v8A` 或 `ARM:LE:32:v7` 选。
- 定位 SMC 调用点：`smc` 前几条指令通常在拼 x0 的 function ID 与 x1–x7 的参数，`smc` 后紧跟 `cmp w0, #0` 或 `cmn` 之类错误检查，顺着返回码就能反推语义。
- 动态：QEMU 加 `-s -S` 后用 `gdb-multiarch` 连，断点打在 `smc` 指令上，每次陷入都能看到完整寄存器组；`xtest` 跑官方回归用例覆盖 SMC 路径。
- `tee-supplicant` 的日志会打出 TA 加载路径与 RPC 命令，是确认"TA 到底从哪来、有没有签名"最快的途径。

判据：日志有 BL31 但没有 OP-TEE 版本行，说明只有 ATF 没有 TEE；有版本行但 TA 加载失败，先查共享内存配置与 supplicant 是否在跑。

### 6. 常见题型与切入点

- **命令号分发表**：`TA_InvokeCommandEntryPoint` 里常是 `switch (cmd_id)` 或函数指针表，每个 case 一段校验；命令号一般从小整数开始，穷举成本很低。
- **安全世界比较**：TA 里 `TEE_MemCompare(input, secret, len)`，secret 来自 `.ta_rodata` 或 secure storage；静态找不到就 hook 比较函数或 dump TA 堆。
- **SMC 参数越界**：`num_params` 与 memref 的 `size` 没校验时，安全世界按攻击者给的长度读写缓冲区；构造超大 size 观察是否越界读回安全内存。
- **UUID 加命令号穷举**：拿到 TA 后按头里的 UUID 开会话，再对 `cmd` 从 0 到 255 逐个 `TEEC_InvokeCommand`，按返回码与输出缓冲变化筛有效命令。
- **flag 只在安全世界比较**：普通世界只拿到对或错，需要逆 TA 或找侧信道（返回码、耗时、输出长度差异）。
- **固件里的明文线索**：`.ta_rodata` 里常见格式化字符串、错误文本与常量表；签名 TA 的密文段只能运行时 dump。

判据：字符串有 flag 提示但主程序不比较，优先怀疑 TA；有 `smc` 却没有明显业务逻辑，优先怀疑固件里的自定义 SMC handler。

## 攻击链与解题流程

### Step 1：判定目标层级

**目的**：先分清手上是普通世界客户端、TA 文件，还是 BL 固件镜像，避免拿错工具链。
**命令**：

    file target
    readelf -hS target | head -40
    strings -n 5 target | grep -iE 'optee|libteec|tee-supplicant|/dev/tee'
    binwalk target

**失败分支**：`readelf` 报不是 ELF，先 `xxd -l 64` 看容器：魔数 `0xAA640001` 是 FIP，`D0 0D FE ED` 是 DTB，都不是就直接按裸镜像处理。

### Step 2：提取并解析 TA 头

**目的**：拿到 UUID、`stack_size` 与段布局，建立文件偏移到 TA 虚拟地址的映射。
**命令**：

    xxd -l 32 ta.bin
    readelf -SW ta.bin | grep -E '\.ta_'
    readelf -lW ta.bin
    arm-linux-gnueabihf-nm -C ta.bin | grep -E 'TA_|EntryPoint'

**失败分支**：magic 不是 `0x41544148`，说明是签名或加密版本；先从 `xtest` 跑起来的正常 TA 里取一份做差分，或改走运行时 dump。

### Step 3：反汇编并定位命令分发

**目的**：找到 `TA_InvokeCommandEntryPoint` 与 `switch` 跳转表，标出每个命令号的校验分支。
**命令**：

    arm-linux-gnueabihf-objdump -d ta.bin > ta.asm
    grep -nE 'cmp[[:space:]]+r0, #|ldr[[:space:]]+r[0-9]+, \[pc' ta.asm | head -30
    # Ghidra：raw binary，基址填 .ta_text 的 vaddr，语言 ARM:LE:32:v7

**失败分支**：反汇编错位说明起始地址或位宽选错；先看 `readelf -h` 的 Class/Flags，32 位 TA 不要用 AArch64 解码器。

### Step 4：起环境做动态验证

**目的**：确认命令号语义、参数类型与返回值，把静态猜测压实。
**命令**：

    qemu-system-aarch64 -machine virt,secure=on -cpu cortex-a57 -m 1024 -bios bl1.bin -nographic
    tee-supplicant &
    xtest
    gcc -o invoke invoke.c -lteec && ./invoke 1

**失败分支**：`TEEC_OpenSession` 返回 `0xFFFF0008` 是 UUID 对不上或 TA 没放进 `/lib/optee_armtz/`；`0xFFFF0006` 是参数类型与 TA 声明不符。

### Step 5：还原校验并解 flag

**目的**：把 TA 里的比较与变换翻成脚本，或用客户端穷举命令号与参数。
**命令**：

    python3 -c "d=open('ta.bin','rb').read(); i=d.find(b'flag{'); print(i, d[i:i+64])"
    for i in $(seq 0 255); do ./invoke $i; done
    # 比较函数断点：gdb 里 break TEE_MemCompare，看两个指针的内容

**失败分支**：所有命令返回码相同，检查 `param_types` 是否给了 in/out 缓冲，memref 的 `size` 不能为 0；flag 不在二进制里就转向 secure storage 或 RPMB。

## 常见变体与绕过

- **只有 BL31 没有 OP-TEE**：SMC 只服务 PSCI 与电源管理，flag 藏在 BL31 的自定义 runtime service 里，按 `rt_svc_descs` 的 function ID 区间找 handler。
- **FIP 打包固件**：`0xAA640001` 是 TOC 头魔数，按 entry UUID 拆出 BL2/BL31/BL32，每段有各自加载地址，不能整体当一个镜像解。
- **设备树里的 TEE 节点**：DTB 描述 `optee` 节点与共享内存保留区，先 `dtc -I dtb -O dts` 还原内存布局，再对地址。
- **签名或加密 TA**：头 magic 变化、`.ta_text` 熵高；只能在 QEMU 里 dump 运行时内存，或用正常 TA 做差分对照。
- **32 位 AArch32 的 OP-TEE**：指令是 `0xE1600070`，寄存器 r0–r7，Ghidra 语言选 `ARM:LE:32:v7`，别拿 AArch64 解码器硬解。
- **SMC 被 hypervisor 转发**：NS 侧先 `hvc #0` 到 EL2 再转 EL3，只看一层会漏调用点，要跟 EL2 handler 继续往下。
- **flag 放在 secure storage / RPMB**：二进制里没有密文，转向 `TEE_ReadObjectData` 的对象 ID 与 `/data/tee` 转储。
- **命令号被混淆**：`func = cmd ^ key` 或查表映射，先看 `TA_InvokeCommandEntryPoint` 入口处的异或与表查找再穷举。

## 工具与脚本模板

| 工具 | 用途 |
| --- | --- |
| `qemu-system-aarch64` | `-machine virt,secure=on` 起带 EL3 的环境 |
| `xtest` / `tee-supplicant` | 官方回归用例与安全世界 RPC 守护进程 |
| `arm-linux-gnueabihf-objdump` | 32 位 TA 与 optee_os 反汇编 |
| `aarch64-linux-gnu-objdump` | 64 位 BL31 与 ATF 组件反汇编 |
| Ghidra | raw binary 加基址，按位宽选语言 |
| `binwalk` / `fiptool` / `dtc` | 容器识别、FIP 解包、DTB 反编译 |
| `gdb-multiarch` | 连 QEMU 的 `-s -S`，断在 `smc` 上 |

起环境与扫描 SMC：

    qemu-system-aarch64 -machine virt,secure=on -cpu cortex-a57 -m 1024 \
        -bios out/bin/bl1.bin -nographic
    # 需要停住调试时追加 -s -S，再用 gdb-multiarch 连 :1234

    # smc #0 的字节序是 03 00 00 D4，hvc #0 是 02 00 00 D4
    python3 -c "d=open('bl31.bin','rb').read(); print([hex(i) for i in range(len(d)-3) if d[i:i+4]==b'\x03\x00\x00\xd4'][:20])"
    # 反汇编时把 --adjust-vma 换成启动日志里的加载地址
    aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0x0 bl31.bin \
        | grep -B6 -A2 '\bsmc\b'

TA 头解析与 UUID 打印：

    python3 - <<'PY'
    import struct
    d = open('ta.bin', 'rb').read()
    magic, flags = struct.unpack_from('<II', d, 0)
    u = d[8:24].hex()
    uuid = '-'.join([u[:8], u[8:12], u[12:16], u[16:20], u[20:]])
    print(hex(magic), hex(flags), uuid, struct.unpack_from('<I', d, 24)[0])
    PY

客户端穷举命令号（`libteec`）：

    TEEC_UUID u = { /* 从 ta.bin 的 0x08 起按 8-4-4-4-12 抄 */ };
    TEEC_OpenSession(&ctx, &sess, &u, TEEC_LOGIN_PUBLIC, NULL, NULL, &err);
    for (int i = 0; i < 256; i++) {
        TEEC_Operation op = {0};
        TEEC_InvokeCommand(&sess, i, &op, &err);
        if (err != 0xFFFF0006) printf("cmd=%d err=0x%x\n", i, err);
    }

注意：`0xFFFF0006`（参数错误）会掩盖"命令存在"这一事实，穷举时把 value 型参数与 memref 型参数各试一遍，别只发空 operation。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `TEEC_OpenSession` 返回 `0xFFFF0008` | UUID 字节序错，或 TA 没放到 `/lib/optee_armtz/` | 直接按头里 16 字节抄成 8-4-4-4-12，确认文件名等于 UUID |
| TA 反汇编从头就开始错位 | 把 ELF 头或 `.ta_head` 当指令 | 从 `.ta_text` 的 vaddr 起反汇编，别从 0 硬解 |
| `smc` 后返回值恒为 `0xFFFFFFFF` | function ID 拼错或 owner 用错 | 对照 `optee_smc.h` 拼 ID，检查 x0 在调用前是否被覆盖 |
| 共享内存里读不到 `cmd/func` | 用了物理地址，或窗口被重映射过 | 以启动日志的 SHMEM 区间为准，按 8 字节对齐读字段 |
| `.ta_rodata` 找不到 flag 常量 | 签名 TA 加密，或常量在运行时生成 | 运行时 dump TA 内存，或断在 `TEE_MemCompare` 看入参 |
| 32 位固件用 AArch64 反汇编 | 只看 ELF 的 Machine 没看 Class | 先 `readelf -h` 确认位宽与端序，再选语言与工具链 |

## 进阶方向

- 用 Unicorn 写 SMC 桩：拦截 `smc` 指令，按 function ID 返回伪造值，脱机跑客户端逻辑。
- 给 Ghidra 写脚本，按 FIP 的 TOC 自动建段、按 `rt_svc_descs` 表恢复 SMC handler 名称。
- 复现 `optee_msg_arg` 解析器并对共享内存做 fuzz，专门找 `num_params` 与 memref size 的校验缺失。
- 读 ldelf 的 TA 加载与重定位实现，弄清 dyn TA 的符号解析边界与可注入点。
- 从 `/data/tee` 或 RPMB 分区 dump 安全存储对象，按 UUID 与 object id 还原 flag。
- 用 `xtest --help` 列出的用例名反查子系统，把某个回归用例当最小复现环境。

## 参考来源

- Arm《TrustZone Technology for the ARMv8-A Architecture》白皮书，世界切换与 `SCR_EL3` 语义。
- Arm《SMC Calling Convention》(SMCCC) 规范，function ID 编码、x0–x7 传参与返回值约定。
- Arm Trusted Firmware-A 文档与源码，BL1/BL2/BL31 分层、FIP 格式与 runtime service 分发。
- OP-TEE 官方文档与 `optee_os`、`optee_client`、`xtest` 仓库，含 `optee_smc.h`、`optee_msg.h`、`user_ta_header.h`。
- OP-TEE 的 ldelf 与 TA 加载代码，段映射、重定位与签名校验实现。
- GlobalPlatform TEE 规范，`TEE_OpenSession` / `TEE_InvokeCommand` 的参数与生命周期定义。
