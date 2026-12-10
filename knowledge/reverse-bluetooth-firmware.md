---
title: "CTF Reverse - 蓝牙固件：BLE 协议栈与特征值逆向"
categories: ["reverse"]
topics: ["BLE", "GATT", "配对加密", "固件提取"]
signals: ["目标为 BLE 设备或 *.bin、*.hex 固件，strings 命中 BlueZ、NimBLE、Zephyr、ESP-IDF、nRF 之一", "抓包中 0x2800 服务声明与 0x2803 特征声明成对出现，ATT 操作码集中在 0x0A / 0x12 / 0x1B / 0x1D", "固件里出现 0x0000xxxx 形式的 16 位 UUID 段，并伴随 0x180F 电量与 0x180A 设备信息标准服务", "配对流程日志出现 Just Works、Passkey、LESC、LTK 等字样", "镜像首字节为 0xE9，或偏移 0 处出现 MCUboot 头 0x96F3B83D"]
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---
# CTF Reverse - 蓝牙固件：BLE 协议栈与特征值逆向
> **适用版本**：BLE 4.0–5.4（Legacy Pairing 与 LESC 两套配对）；nRF5 SDK / SoftDevice、ESP-IDF、Zephyr + MCUboot、Apache NimBLE；BlueZ 5.x 与 Wireshark 4.x 工具链
> **最后更新**：2026-12-10
> **覆盖**：从固件镜像与空中抓包两条线，还原 BLE 设备的 GATT 协议、配对加密与特征值算法
> **参考**：Bluetooth Core Specification、BlueZ 文档、NimBLE 与 Zephyr 源码、MCUboot 设计文档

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

**信号一：先确认附件是固件镜像还是空中流量。**
头几字节是 `0xE9`（ESP32）或 `0x96F3B83D`（MCUboot）时主线是静态逆向加 J-Link 读片；给的是 pcap/pcapng 时主线是先解配对密钥再解 ATT 载荷。两类输入都先跑 `file`、`strings`、`binwalk`，把"芯片家族 + 协议栈 + 有无文件系统"一次定下来。

**信号二：抓包里的 GATT 骨架决定后续工作量。**
`0x2800` 与 `0x2803` 成对出现且句柄连续，说明 GATT 表结构完整，可直接按句柄建索引；若只有 `0x1B` notify 而没有 `0x12` write，说明设备单向下发，算法与密钥都压在固件侧，必须走静态路线。

**信号三：SDK 字符串是最快的指纹。**
`strings -a` 命中 `NimBLE`、`Zephyr`、`ESP-IDF`、`BlueZ`、`nRF` 之一，就锁定了初始化 API 的命名空间，之后找 GATT 注册、配对回调、加解密函数都能顺着符号名展开。同时命中两套栈，通常意味着镜像里叠了 bootloader 与应用两段。

**信号四：配对痕迹决定能否解出明文。**
日志或抓包里出现 `Just Works`、`Passkey`、`LESC`、`LTK`，说明配对过程可观测，抓全就能推 LTK 并解密后续 ATT 流量；只有加密后流量而缺配对记录时，要么回固件找固定密钥，要么承认这条路解不出明文。

## 核心知识点

### 1. BLE 协议栈：GAP 广播、GATT 三层与 ATT 操作码

- **GAP 广播**：37/38/39 三个广播信道（2402 / 2426 / 2480 MHz）上发 `ADV_IND`，载荷上限 31 字节；BLE 5.0 扩展广播可到 255 字节，头字节为 `0x22` 时按扩展格式解。
- **GAP 连接**：连接间隔单位 1.25 ms（7.5 ms–4 s），从机延迟按事件数计，监督超时单位 10 ms；参数不合规时设备反复断链，抓包表现为空的 LL 控制流程。
- **GATT 三层**：service 声明 `0x2800` → characteristic 声明 `0x2803`（内含 properties、value handle、UUID）→ descriptor（`0x2902` CCCD 开关 notify/indicate，`0x2901` 用户描述）。可读写的是 value handle，不是声明句柄。
- **ATT 操作码**：`0x0A` Read Request、`0x0B` Read Response、`0x12` Write Request、`0x52` Write Command、`0x1B` Handle Value Notification、`0x1D` Handle Value Indication、`0x1E` Confirmation；错误统一用 `0x01` 带原因码回包。
- **MTU 与分包**：默认 ATT MTU 23 字节，扣 3 字节头后有效载荷 20 字节；`0x02/0x03` MTU Exchange 可协商到更大值，长特征值必须切片发送，重组错一位就解出乱码。
- **LL 层**：加密在链路层完成，`LL_ENC_REQ/RSP` 之后 ATT 载荷已是密文；"抓到包"不等于"看得到明文"，这是判断是否需要配对密钥的分水岭。
- **GAP 角色**：外设负责广播、中心负责发起连接；同一设备在不同角色下可见的服务可能不同，"连上却看不到目标服务"多半是角色或服务发现顺序问题。
- **连接参数更新**：`LL_CONNECTION_UPDATE_REQ` 可把间隔拉到很大来省电，这会拖慢逐帧重放与爆破，抓包里表现为长时间静默后突然一串包。

    # ATT 操作码速查（括号内为常见方向）
    0x0A Read Request        0x0B Read Response
    0x12 Write Request       0x13 Write Response
    0x52 Write Command       0x1B Handle Value Notification
    0x1D Handle Value Indication   0x1E Handle Value Confirmation
    0x01 Error Response      0x02 MTU Exchange Request

- **判据**：句柄连续且 0x2800/0x2803 成对，说明拿到了完整 GATT 表；操作码分布能反推设备角色（集中出现 0x12 是被动外设，0x1B 是主动推流）。

### 2. 固件与 SDK 识别：先认镜像头，再认符号

- **nRF5 SDK / SoftDevice**：MBR 占 `0x0–0x1000`，SoftDevice 从 `0x1000` 起、长度随型号与版本变化，应用区被推到 `0x27000` 一类对齐地址；Intel HEX 以 `:10` 开头的数据记录携带地址与 16 字节载荷，`nrfutil pkg` 的 DFU 包能直接读出布局。
- **ESP32**：镜像首字节 `0xE9`，其后是段数、SPI 模式与速率、入口地址；分区表多在 `0x8000` 且魔术字为 `0xAA50`，`esptool.py image_info` 一次给出段表、入口与校验方式。
- **Zephyr / MCUboot**：偏移 0 处 `0x96F3B83D` 是 MCUboot 头，含镜像长度、版本与 TLV 区，TLV 里常见哈希与公钥项，可反推签名策略。
- **NimBLE 与 ESP-IDF**：符号出现 `ble_gatts_add_svcs`、`ble_gatts_count_cfg`、`ble_store_config_init` 基本锁定 NimBLE；`esp_ble_gatts_*` 则是 ESP-IDF 的 Bluedroid 封装。
- **容器层**：Intel HEX 是文本记录、裸 bin 无地址信息、DFU/OTA 包多为 zip；先定容器再谈偏移，否则会把记录头当成指令解码。
- **文件系统残留**：出现 `littlefs` 字样或 FAT 卷标说明有独立配置分区，证书、白名单与密钥常落在那里，`binwalk` 的熵图能快速定位。
- **判据**：先按魔术字节定芯片家族，再按初始化符号定协议栈；两者对不上时，镜像里通常还叠了一层 bootloader 或 OTA 包，需要按段拆。

    file fw.bin
    esptool.py image_info app.bin          # 看 0xE9 头与段表
    nrfutil pkg display dfu.zip            # 看 nRF DFU manifest
    strings -a fw.bin | grep -iE 'nimble|zephyr|s132|s140|mcuboot'
    # MCUboot 镜像：头在偏移 0，TLV 区在镜像尾部
    dd if=fw.bin bs=1 skip=0 count=32 | xxd    # 应见 3d b8 f3 96（小端）

### 3. 配对与加密：从 Just Works 到 LTK

- **两代配对**：BLE 4.0 Legacy Pairing 走 TK + STK，抗中间人能力弱；BLE 4.2 起 LESC 用 ECDH P-256，抓包可见 SMP `Pairing Public Key`（`0x0C`）与 `DHKey Check`（`0x0D`）。
- **IO 能力映射**：双方 IO 能力组合出 `Just Works`（无认证、最易复现）、`Passkey`（6 位数字，可离线枚举）、`OOB`（带外信道，题目通常不给）；认证强度直接决定攻击成本。
- **密钥体系**：STK 只用一次；LTK 加密后续连接；IRK 解析可解析私有地址，决定能否把随机 MAC 还原成同一设备；CSRK 用于数据签名（`ATT Signed Write`）。
- **bonding 落盘**：BlueZ 在 `/var/lib/bluetooth/<controller>/<peer>/info`，旧版 Android 在 `bt_config.conf`，NimBLE 由 `ble_store_config_init` 指定存储后端；拿到设备文件系统就等于拿到 LTK。
- **ATT 层加密要求**：读特征值返回 `0x01` 且原因码 `0x0F`（Insufficient Encryption）或 `0x05`（Insufficient Authentication），说明必须先配对；`0x08` 则是授权不足。
- **SMP 操作码**：`0x01/0x02` Pairing Request/Response、`0x03/0x04` Confirm/Random、`0x0C/0x0D` Public Key/DHKey Check；顺序即状态机顺序，缺哪一步就补哪一步。
- **失败码指向**：`Pairing Failed` 的原因 `0x03`（认证要求）、`0x04`（密钥长度不符）、`0x05`（不支持）能直接指出卡在哪一步，别急着怀疑算法。
- **EDIV 与 Rand**：`Master Identification` 携带的 EDIV/Rand 与 LTK 配对使用，少看一个字段会在多设备场景下解错流。

    # 配对状态机（LESC 简化）
    Pairing Request  ->  Pairing Response
    Public Key       <->  Public Key
    DHKey Check      <->  DHKey Check      # 通过后派生 LTK / IRK / CSRK
    Encryption Info  ->   Master Identification

- **判据**：SMP 走完且能算出 LTK，后续 ATT 即可解；只剩加密流量时回固件找固定 LTK 或固定 Passkey，这是最常见的出题方式。

### 4. 特征值逆向：从枚举到 write 回调

- **枚举三件套**：`nRF Connect` 看属性表最直观，`gatttool -b <MAC> -I` 的 `primary`/`characteristics` 给出句柄与 UUID，`bleak` 适合写脚本批量试探；三者输出应互相印证句柄号。
- **读写先看形态**：明文多是 ASCII 或固定头帧；定长且 16 字节对齐的优先怀疑 AES-ECB/CBC，与输入等长且长度可变的优先怀疑流式异或或 CTR。
- **找 write 回调**：NimBLE 老 API 在 `ble_gatts_attr_set` 里填 `access_cb`，新 API 在 `ble_gatt_chr_def` 的 `access_cb`；回调里常见 `switch (op)` 与 `ctxt->om` 拷贝，顺着它就能摸到校验与解密调用。
- **notify 帧格式**：常见 `seq + payload + crc`；seq 回绕点、CRC 覆盖范围（是否含 seq）都是考点，抓两帧逐字节对比即可确认字段宽度。
- **属性权限字节**：`0x2803` 的 properties 中 `0x02` read、`0x08` write、`0x10` notify、`0x20` indicate，权限位提前暴露哪些通道需要加密。
- **先开 CCCD**：对 `0x2902` 写 `0x0001` 才会收到 notify，顺序写反就会误判成"设备不下发"。
- **长写与 prepare/execute**：超过 MTU 的写走 `0x16/0x18` Prepare/Execute，回调收到的是拼接后的完整缓冲，别按单包长度判断内容。
- **UUID 形态**：16 位 UUID 在内存里多以小端两字节出现（`0xFFF1` 存成 `f1 ff`），搜常量时两种字节序都要试。
- **写入试探边界**：先用 `00`、`01`、全 `FF` 三类输入探底，比对回包差异即可画出状态机分支，再逐个分支深入。
- **判据**：能对上"写入 → 密文或状态变化"的因果，并且本地复算能重现设备回包，才算逆完；只认出算法却复算不出，通常是字节序或 CRC 初值没对。

    # 推帧格式的最小对比
    00 1f 2e 41 00 00 00        # 第 1 帧
    01 1f 2e 41 00 00 00        # 第 2 帧：首字节自增，其余不变 → seq 长 1 字节
    01 04 10 56 17 a3 3c        # 写帧：命令 0x10 + 2 字节参数 + 2 字节校验

### 5. 动态手段：HCI、空中包与 hook

- **主机侧抓 HCI**：`btmon -w hci.log` 或 `hcidump -w hci.dump`，拿到 Host 与 Controller 之间的完整交互，配对密钥与 ATT 明文都在里面。
- **Wireshark 过滤**：`btle` 看链路层广播与连接请求，`btatt` 看读写通知，`btsmp` 看配对；`btatt.opcode == 0x12` 直接筛出所有写入。
- **空中抓包**：`nRF Sniffer` 跟随连接后可解加密流量，但必须在配对阶段就开始抓才拿得到 LTK；`Ubertooth` 适合广播层与无加密连接。
- **Android 侧 hook**：Frida 挂 `BluetoothGatt.writeCharacteristic` 与 `readCharacteristic`，直接打印明文入参与回调，绕开抓包解密；Flutter/RN 应用还要再往里追一层桥接。
- **固件侧读取**：`nrfjprog --readcode` 或 `JLinkExe` 读全片 flash，再按 SoftDevice 布局切段；读保护（APPROTECT）生效时先看 `CTRL-AP`，或改从 OTA/DFU 包里取。
- **串口调试口**：开发板常留 UART，`picocom -b 115200 /dev/ttyUSB0` 能直接看到配对与加解密日志，比抓包省事。
- **身份地址归并**：`Identity Address Information`（SMP `0x09`）给出真实地址，按它把随机 MAC 归并到同一设备。
- **手机端全量日志**：Android 开发者选项里开启"蓝牙 HCI 信息收集日志"，导出的 `btsnoop_hci.log` 可直接用 Wireshark 打开。
- **固件仿真**：Zephyr 的 `qemu_cortex_m3` 目标能跑起 GATT 逻辑，改固件验证假设比反复连真机快得多。
- **只读通道优先试**：不少设备把版本号、挑战值放在只读特征值里，一条 `0x0A` 读取就够，不必先配对。
- **判据**：动态手段的价值是"看见明文 + 看见调用顺序"；两者都拿不到，说明密钥在更下层或安全元件里，应尽早换路线。

### 6. 常见题型：六类出题骨架

- **写入校验算法还原**：设备对 write 载荷做 CRC/哈希/自定义置换，错则静默丢弃；从回调里抄出算法，本地复算后构造合法帧。
- **配对密钥固定派生**：LTK 由 MAC、序列号或常量异或/哈希得到，抓包解不出时回固件找派生点。
- **固件内 flag 常量**：flag 以明文或简单异或存在 flash，先跑 `strings` 与熵扫描，注意 UTF-16 与小端分段。
- **notify 分片重组**：长数据按 MTU 切片下发，帧头带总长与偏移，重组时注意 seq 回绕与丢帧补发。
- **门锁/智能灯解锁序列**：多步状态机（鉴权 → 挑战 → 响应 → 执行），少一步就回错误码，需要按抓包顺序逐帧重放。
- **OTA/DFU 包逆向**：升级包含签名与压缩，解开后往往能拿到完整应用镜像，比从 flash 读更省事。
- **句柄盲扫**：只给 UUID 段时按 `0xFFF1`–`0xFFF4` 连续读，常能直接命中真正下发数据的通道。
- **地址当种子**：MAC 参与密钥派生时，重放必须保持同一地址或主动伪造，否则密钥算错、回包全是错误码。
- **广播即信道**：manufacturer data / service data 里可能直接带序列号或挑战值，连接反倒只是幌子。
- **版本差题**：同一个型号不同固件版本的 GATT 表与算法不同，题目常给旧镜像让你打新设备。

## 攻击链与解题流程

### Step 1：清点输入形态与可用通道

**目的**：判断是纯固件题、纯抓包题还是两者都给，决定主攻静态还是动态。
**命令**：`file fw.bin; strings -a fw.bin | grep -iE 'nimble|zephyr|esp-idf|bluez|nrf'`
**失败分支**：`strings` 几乎为空时说明镜像被压缩或加密，转 `binwalk -e` 加熵分析，先找解压或解密 stub。

### Step 2：抽固件布局与协议栈

**目的**：把镜像拆成 bootloader、协议栈、应用三段，确定 GATT 注册入口在哪个地址空间。
**命令**：`esptool.py image_info app.bin`、`nrfutil pkg display dfu.zip`、`binwalk -e fw.bin`
**失败分支**：解出多个子镜像时按入口地址与向量表排序，别把 bootloader 的初始化符号当成应用逻辑。

### Step 3：静态定位 GATT 注册与加解密

**目的**：从 `ble_gatts_add_svcs` / `esp_ble_gatts_create_service` 出发，沿回调找到 write 处理与校验函数。
**命令**：在 Ghidra/IDA 里对符号交叉引用，重点看 `access_cb` 的 `switch (op)` 分支与 `memcpy` 长度参数。
**失败分支**：符号被 strip 时用 UUID 常量做特征串搜索，16 位 UUID 常以小端 `xx xx` 形式内联在只读段。

### Step 4：动态复现交互

**目的**：用主机侧重放确认"哪一帧触发状态变化"，把静态结论和空中行为对上。
**命令**：`btmon -w hci.log` 抓包，`bleak` 或 `gatttool` 按句柄逐条重放写入。
**失败分支**：重放被拒时先查是否缺配对、是否用了 Write Command 而非 Write Request、是否漏了 CCCD 写 `0x0001` 开 notify。

### Step 5：还原算法并验证

**目的**：把校验/加密算法落到本地脚本，能对任意输入算出设备接受的帧。
**命令**：本地实现后用已知合法帧做回归，再构造目标帧写回并观察回包或 flag 输出。
**失败分支**：复算差一位时依次核对字节序、CRC 初值与异或值、CRC 覆盖区间是否含帧头与长度域。

## 常见变体与绕过

- **广播里直接藏数据**：flag 或密钥放在 manufacturer data / service data 里，不必连接，`btle` 过滤器看 `ADV_IND` 载荷即可。
- **自定义 GATT 表动态注册**：句柄随固件版本变化，静态表对不上，必须以空中枚举结果为准。
- **双通道校验**：写入先过 CRC 再过 HMAC，只逆出 CRC 仍会被拒，注意回调里第二次调用的参数来源。
- **notify 加密但 write 明文**：单向加密容易误判为全链路加密，分别测试两个方向能省大量时间。
- **OTA 包内嵌 flag**：设备本身不吐 flag，升级包里带签名后的资源文件，解开压缩层即可。
- **配对降级**：设备同时支持 LESC 与 Legacy，强制降级到 Just Works 可绕过 PIN 校验。
- **MAC 随机化**：同一设备换地址，靠 IRK 或广播里的稳定字段（厂商 ID、序列号）重新关联。
- **读保护 + OTA 组合**：flash 读不出时从 DFU 包侧提取，签名校验弱时可改包重签。

## 工具与脚本模板

    # 主机侧：扫描、连接、枚举
    bluetoothctl
      scan on
      devices
      connect AA:BB:CC:DD:EE:FF
      menu gatt
      list-attributes

    # gatttool / btgatt-client 传统路线
    gatttool -b AA:BB:CC:DD:EE:FF -I
      primary
      characteristics
      char-read-hnd 0x0012
      char-write-req 0x0015 0104

    # HCI 抓包与解析
    sudo btmon -w hci.log
    sudo hcidump -w hci.dump
    tshark -r hci.log -Y btatt -V
    # Wireshark：btle / btatt / btsmp / btatt.opcode == 0x12

    # 广播层：不连接也能看
    sudo hcitool lescan --duplicates
    sudo btmon -i hci0 -w adv.log
    ubertooth-btle -f -c adv.pcap

    # 固件与升级包
    binwalk -e fw.bin
    esptool.py image_info app.bin
    nrfutil pkg display dfu.zip
    nrfjprog --readcode -f nrf52 fw.hex
    JLinkExe -device nRF52832_xxAA -if SWD -speed 4000

    # 用 LTK 解 BLE 加密流量
    Wireshark → Preferences → Protocols → Bluetooth → 填 LTK 的 16 字节（注意字节序反转）
    # 配对的 EDIV / Rand 一并填入；只抓到加密流量时无解

    # Frida：Android 侧看明文
    Java.perform(() => {
      const G = Java.use('android.bluetooth.BluetoothGatt');
      G.writeCharacteristic.overload('android.bluetooth.BluetoothGattCharacteristic')
        .implementation = function (ch) { console.log(ch.getUuid(), ch.getValue()); return this.writeCharacteristic(ch); };
    });

```python
import asyncio
from bleak import BleakClient

async def main(addr, uuid):
    async with BleakClient(addr) as c:
        for s in c.services:
            print(s.uuid, [ch.uuid for ch in s.characteristics])
        await c.write_gatt_char(uuid, bytes([0x01, 0x04]), response=True)

asyncio.run(main("AA:BB:CC:DD:EE:FF", "0000fff2-0000-1000-8000-00805f9b34fb"))
```

- **nRF Connect**：手机端看属性表、点按读写最省事，适合先把句柄与 UUID 抄全再写脚本。
- **nRF Sniffer**：Wireshark 插件里选中接口与目标地址，先启动抓包再让设备进配对，抓晚一步就拿不到 LTK。
- **抓包顺序**：先开 sniffer 或 `btmon`，再让设备进配对，最后才做业务写入，否则缺配对段解不出密文。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 抓到流量却解不出明文 | 缺 LTK，配对段没抓全 | 从 bonding 存储或固件固定密钥取 LTK，重抓配对过程 |
| 写入后设备毫无回包 | 用了 `0x52` Write Command，或特征值要求加密 | 改带响应写 `0x12`，先完成配对再重试 |
| 枚举句柄与抓包对不上 | 固件版本不同或 GATT 表动态注册 | 以空中抓包为准，重新 `list-attributes` 核对 |
| notify 数据总差一位 | seq 回绕点或 CRC 覆盖范围判断错 | 抓连续三帧对比，确认字段宽度与 CRC 区间 |
| `binwalk -e` 解不出内容 | 镜像被压缩加密，或只是纯 hex 记录 | 先 `nrfutil pkg display`，或按 MCUboot TLV 手动拆 |
| J-Link 读回全 FF | APPROTECT 读保护生效 | 走 OTA/DFU 包提取，或用解锁流程（会整片擦除） |

## 进阶方向

- **扩展广播与周期性广播**：BLE 5.x 的 `ADV_EXT_IND` 与 PAwR，载荷更大，藏数据的空间也更大。
- **LESC 认证强度分析**：Numeric Comparison 与 OOB 的降级路径，以及 Passkey 爆破的边界条件。
- **安全元件与 TrustZone**：nRF5340 的 TF-M、外挂 SE 的密钥隔离，决定"读 flash"这条路的终点。
- **OTA 签名链与回滚保护**：MCUboot 的 TLV 签名校验、防回滚计数器，常被出成"改包重签"题。
- **蓝牙 Mesh 与 GATT 代理**：provisioning 阶段的 OOB 与网络密钥分发，是新的高频考点。
- **侧信道与功耗**：配对时的时序差异可用于区分 Passkey 位，配合功耗分析能从"看起来没漏洞"的实现里挤出密钥。

## 参考来源

- Bluetooth SIG, *Core Specification*（GAP、GATT、ATT、SMP 分卷与 Assigned Numbers）
- BlueZ 官方文档与源码（`src/gatt-client.c`、`monitor/` 目录下的 HCI 解析）
- Apache NimBLE 源码与文档（`nimble/host/src/ble_gatts.c`、`ble_store.c`）
- Zephyr Project 蓝牙文档与 MCUboot 设计文档（镜像头与 TLV 定义）
- Wireshark Wiki 的 Bluetooth / BTL2CAP / BTATT 解析说明
- Nordic Semiconductor nRF Connect SDK 与 nRF5 SDK 文档；*Bluetooth Low Energy: The Developer's Handbook*
