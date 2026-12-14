---
title: 嵌入式 RTOS 与车载 CAN 攻防
categories: ["pwn"]
topics:
  - FreeRTOS heap_2/heap_4 块头与空闲链
  - FreeRTOS TCB 与队列对象布局
  - Zephyr sys_heap 与 k_queue
  - CAN 2.0 帧格式与位仲裁
  - ISO-TP 分帧与流控
  - UDS/OBD-II 与 SecurityAccess
signals:
  - 附件是 Cortex-M/RISC-V 裸机 ELF 或 .bin，含 FreeRTOSConfig.h 或 Zephyr 目录
  - "strings 命中 pxCurrentTCB、xQueueGenericSend、ucHeap、k_heap"
  - 题目给 .pcap、candump 日志、vcan0 或 USB-CAN 适配器
  - "流量出现 0x7DF/0x7E0 与 02 01 0C 之类诊断负载"
  - 固件里有 0x27 种子/密钥算法、SecOC CMAC 或滚动码表
load_when: 拿到 RTOS 固件或车载 CAN/诊断流量，需要定位堆与任务对象破坏点、复现 UDS 会话、或重放帧绕过网关取 flag 时加载。
---

# 嵌入式 RTOS 与车载 CAN 攻防

> **适用版本**: FreeRTOS-Kernel 10.x–11.x（heap_2/4/5）、Zephyr 2.5–4.x（sys_heap）、Linux SocketCAN 5.x–7.x、can-utils 2023.03+、python-can 4.x、udsoncan 1.2x
> **最后更新**: 2026-12-03
> **覆盖**: FreeRTOS 堆与对象布局、Zephyr 堆/队列、CAN 帧与仲裁、ISO-TP、UDS/OBD-II、socketcan/ICSim 复现、重放与 fuzz、CTF 固件题流程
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

- 裸机 ELF/`.bin`，入口是 `Reset_Handler` 而非 `_start`：先判断 RTOS，别当 Linux 打；`strings` 命中 `pxCurrentTCB`/`ucHeap` → FreeRTOS，命中 `k_heap`/`sys_heap` → Zephyr。
- 题目给 `.pcap`/`candump`/`vcan0` 或说明「车载网关」「OBD 口」：按 CAN 题处理，别先找 ELF 漏洞。
- 负载形如 `02 01 0C`、`03 22 F1 90`、`02 27 01`：ISO-TP 单帧 + UDS/OBD 服务，先解协议。
- 出现 `0x7DF`（功能寻址）、`0x7E0/0x7E8`（物理寻址）或 29 位 `0x18DAxxxx`：ISO 15765-4 诊断网络。

### 5 分钟检查清单

```bash
file fw.bin fw.elf 2>/dev/null
strings -a -n 6 fw.bin | grep -iE "freertos|zephyr|pxCurrentTCB|ucHeap|k_heap" | sort -u | head
arm-none-eabi-readelf -sW fw.elf | grep -E "ucHeap|pxCurrentTCB|xStart|pxEnd"
ip -br link | grep -E "can|vcan"; head -n 5 dump.log    # candump -L: can0 7DF#0201050000000000
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| 崩溃点在 `pvPortMalloc` 链表遍历 | 空闲链 `pxNextFreeBlock` 被改写 | 找溢出源，构造「块头+8」返回值 |
| 崩溃在 `vTaskSwitchContext`/PendSV | TCB 或 `pxTopOfStack` 被破坏 | 改栈顶造栈迁移，或改 `xStateListItem` 造任意写 |
| 队列收发后相邻对象被改写 | `uxItemSize` 大于接收缓冲，`memcpy` 越界 | 对照 `xQueueCreate(len, item_size)` 与 `sizeof(buf)` |
| 只有 `7E8` 单向响应，`27 02` 无回应 | 未进扩展会话或 S3 超时 | 先 `10 03`，每 2 s 发 `3E 80` 保活 |

## 核心知识点

### 1. FreeRTOS heap_4：块头、分配位与空闲链（源码已验证）

| 项 | 值/说明 |
|---|---|
| `BlockLink_t` | `{ BlockLink_t *pxNextFreeBlock; size_t xBlockSize; }` |
| `xHeapStructSize` | `(sizeof(BlockLink_t)+portBYTE_ALIGNMENT-1) & ~portBYTE_ALIGNMENT_MASK`，32 位 ARM 典型 8 |
| 用户指针/分配位 | `pvReturn = (uint8_t *)block + xHeapStructSize`，块头在用户数据**之前**；`xBlockSize` 的 MSB 是 `heapBLOCK_ALLOCATED_BITMASK` |
| 最小块/链表 | `heapMINIMUM_BLOCK_SIZE = xHeapStructSize << 1`（即 16）；链按地址升序，`prvInsertBlockIntoFreeList` 合并相邻块，`pxEnd` 哨兵 `xBlockSize=0` |

三个可利用事实：

- **遍历即读指针**：`pvPortMalloc` 沿 `pxNextFreeBlock` 走，返回 `pxPreviousBlock->pxNextFreeBlock + xHeapStructSize`；改写已释放块的 `pxNextFreeBlock` → 下次分配把「任意地址+8」当用户区返回，即任意写。
- **改 size 造重叠块**：分裂时 `pxNewBlockLink = (uint8_t *)pxBlock + xWantedSize; pxNewBlockLink->xBlockSize = pxBlock->xBlockSize - xWantedSize;`，size 改大改小都让新空闲块覆盖别的对象。
- **free 检查很弱**：`vPortFree` 只断言 `heapBLOCK_IS_ALLOCATED` 与 `pxNextFreeBlock == NULL`；`heapVALIDATE_BLOCK_POINTER` 仅查指针落在 `ucHeap` 范围，Release 版断言编空后伪造块可直接入链。`heap_2` 按块大小 best-fit 不合并；`heap_5` 同 heap_4、支持多段。

### 2. FreeRTOS 对象：TCB / Queue / Timer

`TCB_t` 字段顺序随 `configUSE_*` 宏变化，**必须按目标固件实测**，语义固定：

| 字段 | 作用 | 被改写后 |
|---|---|---|
| `pxTopOfStack` | 保存的栈顶（多数 port 首成员） | 切换恢复寄存器时栈迁移 → 直接 ROP |
| `xStateListItem` | 就绪/阻塞/挂起链表节点 | 摘除写 `pxNext->pxPrevious = pxPrevious` → 任意 4/8 字节写 |
| `pxStack`/`uxPriority` | 栈边界/优先级 | 影响溢出检测、可抢占最高优先级任务 |

- 栈溢出检测：`configCHECK_FOR_STACK_OVERFLOW=1` 比对 `pxTopOfStack` 与 `pxStack`；`=2` 栈尾填 0xA5 并在切换时校验，图案可作读泄露。
- `Queue_t` 头后紧接存储区，`pcHead/pcTail/pcWriteTo` 指向存储，`uxMessagesWaiting/uxLength/uxItemSize` 描述容量；`uxItemSize==0` 即信号量。改 `pcWriteTo` 即改 `xQueueSend` 的 `memcpy` 目的。
- `Timer_t.pxCallbackFunction` 是唯一的纯函数指针，`prvTimerTask` 到期调用；相比构造栈迁移，改它只需一次任意写 + 等定时器，是嵌入式题最省事的收尾。

### 3. Zephyr：sys_heap / k_heap / k_queue

- `k_heap` = `sys_heap` + 自旋锁；`k_malloc/k_free` 走 `_system_heap`（`CONFIG_HEAP_MEM_POOL_SIZE`）。Zephyr **2.5 起**用 `sys_heap` 取代旧 `sys_mem_pool`（版本差异需实测）。
- `sys_heap` 为 TLSF 风格：4 级 bucket + bitmap，chunk 头 `sizeof(size_t)`，空闲 chunk 的 `next/prev` 放在块头之后的用户区前两字 → 与 heap_4 同构，溢出即可改链表。
- `sys_heap_validate()` 检查 chunk 链连续、bucket 归属、相邻合并，调试构建违规即 `k_panic`，是「破坏点对不对」的最快信号。
- `k_queue` 用内嵌 `sys_sflist` 节点，`k_msgq` 是定长环形缓冲，破坏链头等于交给内核一条任意链表。

### 4. CAN 2.0 帧格式与仲裁

- 标准帧：SOF → 11 位 ID → RTR → IDE/r0 → DLC(4) → 数据 0–8 B → CRC-15 → ACK → EOF(7 隐性)；扩展帧 29 位 ID 且 IDE=1。
- 仲裁靠「显性 0 压隐性 1」：**ID 数值越小优先级越高**，故 `0x7DF` 总抢在 `0x7E8` 之前；低优先级帧自动重发，洪水 fuzz 能饿死诊断响应。OBD 常见 500 kbit/s，TEC/REC 到 256 进 bus-off 后节点静默。
- CAN FD：DLC 9–15 映射 12/16/20/24/32/48/64 B，BRS 切高速率，CRC 17/21 位；旧工具只认 8 字节会「截断」。

### 5. ISO-TP（ISO 15765-2）分帧与流控

| PCI 高 4 位 | 帧型 | 结构 |
|---|---|---|
| `0x0` | SF 单帧 | 低 4 位 = 长度 1–7，随后是数据 |
| `0x1` | FF 首帧 | `1LLL` 为 12 位总长；LLL=0 时后 4 字节给 32 位长度 |
| `0x2` | CF 连续帧 | 低 4 位 = 序号，从 1 开始，F 后回绕到 0 |
| `0x3` | FC 流控 | `3 FS BS STmin`：FS=0 继续 / 1 等待 / 2 溢出；BS=0 不再等 FC |

- `STmin`：`0x00–0x7F` = 0–127 ms，`0xF1–0xF9` = 100–900 µs，其余保留。
- 经典坑：FF 声明长度却少发 CF → 接收方死等，Linux ISO-TP socket 报 `-ETIMEDOUT`；序号错 `-EILSEQ`；收不到 FC `-ECOMM`（内核文档已验证）。
- 扩展寻址在首字节插地址（`CAN_ISOTP_EXTEND_ADDR`），此时 SF 长度要减 1，脚本最易错偏移。

### 6. UDS / OBD-II 服务与安全访问

OBD-II：`01` 当前数据（`0C` 转速、`0D` 车速、`05` 水温）、`03` DTC、`04` 清码、`09 02` 读 VIN；请求 `02 01 0C`，响应 `04 41 0C xx xx`（首字节是 ISO-TP 长度）。

| SID | 服务 | 用法 |
|---|---|---|
| `0x10`/`0x11` | 会话控制 / ECUReset | `10 01` 默认、`10 02` 编程、`10 03` 扩展；`11 01` 硬复位常用来「复位回可写状态」 |
| `0x22`/`0x2E` | Read/WriteDataByIdentifier | `22 F1 90` 读 VIN；`2E <DID> <data>` 通常需解锁 |
| `0x27` | SecurityAccess | `27 01` 取 seed → `27 02 <key>` |
| `0x31` | RoutineControl | `31 01 <RID>` 启动例程（自检/擦除） |
| `0x3E`/`0x85` | TesterPresent / ControlDTCSetting | `3E 80` 保活、`85 02` 关 DTC |

- 负响应 `7F <SID> <NRC>`：`0x11` 不支持、`0x13` 长度错、`0x22` 条件不满足、`0x33` 安全拒绝、`0x35` 密钥错、`0x36` 次数超限、`0x37` 延时未到、`0x78` 挂起（须继续等）。
- **S3 定时器**：离开默认会话 5 s 无请求自动回落，长流程须周期 `3E 80`。
- `0x27` 的 key 算法在 ECU 固件里：常见 `seed ^ const`、按字节查表、`seed*seed` 取中、CRC 变体；找到算法比爆破快得多。

## 攻击链与解题流程

### Step 1：识别 RTOS 与可执行面

```bash
strings -a -n 6 fw.bin | grep -icE "freertos|zephyr"
arm-none-eabi-readelf -sW fw.elf | grep -E "ucHeap|pxCurrentTCB|xStart|pxEnd|_system_heap"
```

前提：有符号或能定位 `PendSV_Handler`。失败分支：全 strip 时找 `ldr r0,=pxCurrentTCB; ldr r0,[r0]; ldr r0,[r0]` 后写 `PSP` 的特征。

### Step 2：搭可复现环境

```bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0
candump -L vcan0 &
cansend vcan0 7DF#0201050000000000      # OBD 请求 PID 0x05（水温）
qemu-system-arm -M mps2-an385 -kernel fw.elf -nographic -serial mon:stdio   # 需实测匹配
```

失败分支：外设模型缺失时用 Unicorn 只仿「解析帧 → 拷贝」的目标函数。

### Step 3：定位内存破坏点

优先三处：协议长度字段（DLC/ISO-TP 长度）与固定缓冲的配对、`xQueueReceive` 缓冲小于 `uxItemSize`、`memcpy` 长度取自帧内自描述字段（`uint8_t buf[32]` 对 ISO-TP 重组后可达 4095 字节）。

失败分支：若只在中断上下文可达，注意 `pvPortMalloc` 不能在 ISR 里调（会断言），改用静态池；先分清崩溃是 `HardFault` 还是 `configASSERT` 打印。

### Step 4：把堆破坏变成任意写

```python
import struct
def walk(base, dump):        # 32 位 ARM heap_4：块头 8 字节，MSB 为分配位
    off = 0
    while off + 8 <= len(dump):
        nxt, raw = struct.unpack_from('<II', dump, off)
        print(hex(base + off), hex(nxt), hex(raw & 0x7fffffff), raw >> 31)
        if (raw & 0x7fffffff) < 8: break      # 走到 pxEnd 或已损坏
        off += raw & 0x7fffffff
```

两个收尾方向：`pxNextFreeBlock` 指向 `timer->pxCallbackFunction - 8` → 下次分配返回该地址，直接写函数指针；或改 `xBlockSize` 造与 TCB 重叠的空闲块。

失败分支：断言命中多半是块头偏移算错（8 还是 16 取决于 `portBYTE_ALIGNMENT`）；开 `configENABLE_HEAP_PROTECTOR` 时指针与 `xHeapCanary` 异或，须先泄露 canary 或只改 size。

### Step 5：车载链路：重放 → 解锁 → 写 DID

```python
import isotp, udsoncan
from udsoncan.connections import PythonIsoTpConnection
with udsoncan.Client(PythonIsoTpConnection(isotp.socket()),
                     config=udsoncan.configs.default_client_config) as c:
    c.change_session(udsoncan.services.DiagnosticSessionControl.Session.extendedDiagnosticSession)
    seed = c.request_seed(level=1).service_data['seed']
    c.send_key(level=1, key=bytes(b ^ 0x5A for b in seed))   # 算法来自固件逆向
    print(c.read_data_by_identifier(0xF190))                  # VIN
```

前提：双向收发且网关不拦 `0x7E0/0x7E8`。失败分支：`0x7F` 会话不对；`0x33` seed/key 错或需先跑 `31 01`；`0x78` 继续轮询而非重发。

### Step 6：稳定性与取 flag

固定 CPU 核、压住中断风暴，避免 PendSV 抢占打乱时序。flag 多在「解锁后读某 DID」「刷写后 ECU 回显」「定时器回调」里——有任意写优先改回调，不硬打 ROP。

## 常见变体与绕过

- **MPU / TrustZone-M（TF-M）**：堆与 TCB 落入只读/特权区，先找 MPU region 覆盖不全或 `XN` 未设，或从 NS 世界打 S 世界的 PSA API。
- **`configENABLE_HEAP_PROTECTOR=1`**：指针与随机 `xHeapCanary` 异或，只能改 `xBlockSize` 做重叠块，或先读 .bss 泄露 canary。
- **栈 canary + 溢出检测 =2**：溢出先踩 0xA5 图案，改走堆路线，或经串口 dump 泄露 canary。
- **SecOC / 滚动计数**：truncated CMAC + freshness counter 令旧帧被丢；截断到 3 字节时可 2^24 暴力或用固件 key 现算。
- **网关过滤**：白名单只放行固定 ID，走 `0x7DF` 功能寻址或伪造源 ID；多 ECU 同答会撞帧，改物理寻址逐个问。

## 工具与脚本模板

```python
import can, cantools
db = cantools.database.load_file('ecu.dbc')     # 无 DBC 就手写 ID 映射
for msg in can.Bus(interface='socketcan', channel='vcan0'):
    print(msg.arbitration_id, msg.data.hex())   # 有 DBC 时再 db.decode_message
```

```bash
# ICSim 造车：仪表盘 + 控制面板
git clone --depth 1 https://github.com/zombieCraig/ICSim && cd ICSim && make
./icsim vcan0 & ./controls vcan0 &            # 方向键加速，观察 244/224/3D0 帧变化
```

## 易错点与验证

| 易错点 | 现象 | 如何确认 |
|---|---|---|
| 用 PC 端 `sizeof(BlockLink_t)` 猜块头 | 偏移全错 | 按目标 ABI 算：32 位 ARM + 8 对齐 → 8；对齐 16 的 port 可能 16 |
| 忽略 `configASSERT` 是否编空 | 本地过、远程崩 | 反汇编 `vPortFree` 看有无断言分支 |
| 忽略 `configENABLE_HEAP_PROTECTOR` | 写指针后崩在 validate | 查 `heapPROTECT_BLOCK_POINTER` 与 `xHeapCanary` 是否参与编译 |
| 只发 `27 02` 不解锁会话 | 一直 `NRC 0x7F/0x33` | 先 `10 03` → `3E 80` → `27 01` → `27 02` |

## 进阶方向

- FreeRTOS-MPU / TrustZone-M：`xTaskCreateRestricted` 的 MPU 区域与 `configTOTAL_MPU_REGIONS` 配置错误；Zephyr 侧看 `.kobject` 表与 `z_vrfy_*` 校验缺口。
- AUTOSAR SecOC 密钥在 HSM 中的可达性；车载以太网 SOME/IP 与 DoIP（`0x0E80`）直接承载 UDS，是与 CAN 并行的链路。
- 无钥匙进入：433.92 MHz OOK 解码（URH/inspectrum）、KeeLoq 滚动码明文恢复、PKE 中继。

## 参考来源

- [FreeRTOS-Kernel heap_4.c](https://github.com/FreeRTOS/FreeRTOS-Kernel/blob/main/portable/MemMang/heap_4.c) — 访问于 2026-12-03
- [FreeRTOS-Kernel queue.c](https://github.com/FreeRTOS/FreeRTOS-Kernel/blob/main/queue.c) — 访问于 2026-12-03
- [Zephyr lib/os/heap.c（sys_heap）](https://github.com/zephyrproject-rtos/zephyr/blob/main/lib/os/heap.c) — 访问于 2026-12-03
- [Linux 内核 ISO 15765-2（ISO-TP）文档](https://www.kernel.org/doc/html/latest/networking/iso15765-2.html) — 访问于 2026-12-03
- [linux-can/can-utils](https://github.com/linux-can/can-utils) — 访问于 2026-12-03
- [ICSim：仪表盘仿真](https://github.com/zombieCraig/ICSim) — 访问于 2026-12-03
