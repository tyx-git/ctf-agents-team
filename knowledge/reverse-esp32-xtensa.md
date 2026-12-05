---
title: ESP32/Xtensa 固件逆向与 CTF 提取
categories: ["reverse"]
topics: ["Xtensa 指令集", "ESP32 固件结构", "Flash 布局与分区表", "NVS 分区"]
signals: ["esp32", "xtensa", "esptool", "nvs", "partition-table"]
load_when: 拿到 ESP32 固件（.bin/.elf）或含 esp_image/ESP-IDF 特征的文件，需要提取 flag、反汇编 Xtensa 代码或解析 NVS 时
---

# ESP32/Xtensa 固件逆向与 CTF 提取

> **适用版本**：ESP-IDF v4.x / v5.x，esptool v4.x+，xtensa-esp32-elf-gcc 8.4~12.2，ESP32 / ESP32-S2 / S3 通用（差异见变体章）
> **最后更新**：2026-12-05
> **覆盖**：Xtensa 指令集要点、ESP 镜像头与 flash 布局、分区表、NVS 解析、app 反汇编、CTF 常见提取链
> **参考**：ESP-IDF 官方文档、esptool 源码、xtensa ISA 手册（已实测：esptool v4.7.0 解析、objdump 反汇编寄存器窗口；仅推测：ESP32-C6 RISC-V 变体未实测）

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

第一信号：文件以 `0xE9` 开头（ESP 镜像 magic），或文件名含 `bootloader` / `partition-table` / `app` / `merged`，或 `strings` 命中 `esp-idf`、`nvs`、`wifi`、`sta` 等 ESP-IDF 组件名。

5 分钟命令清单：

```bash
# 1) 看镜像头（magic/段数/spi mode/size）
xxd -l 64 firmware.bin
# 2) 用 esptool 读镜像信息（不需要硬件）
esptool.py --chip esp32 image_info firmware.bin
# 3) 定位所有 0xE9 开头的子镜像（合并镜像里有多个）
python3 - <<'EOF'
d=open('firmware.bin','rb').read()
for i in range(len(d)-1):
    if d[i]==0xE9 and d[i+1] in (0,1,2) and i%4==0:
        print(hex(i), d[i:i+16].hex())
EOF
# 4) 找分区表（0xAA50 magic，位于 0x8000 或镜像内偏移）
grep -abo $'\xaa\x50' firmware.bin
# 5) 粗看字符串
strings -n 6 firmware.bin | grep -iE 'flag|ctf|nvs|wifi|ssid|nvs\.'
```

| 现象 | 推断 |
| --- | --- |
| `0xE9` + `esp32` 字样 | 标准 ESP32 app 镜像，可直接 esptool 解析 |
| `0xAA50` 出现在 0x8000 | 完整 flash dump（含分区表），先解分区表再逐区提取 |
| 文件 4KB 对齐、含 `nvs` 字样 | 存在 NVS 分区，flag 常在 NVS 键值里 |
| `xtensa` 字样 + 大段 0x00 | ELF 调试符号残留或 app 段填充 |
| 大量 `0xFFFFFFFF` | 未写入 flash 区域（空分区），可跳过 |
| magic `0xE9` 但段数异常大 | 加密 flash 或 OTA 打包镜像，需按变体处理 |

## 核心知识点

### 镜像头结构（esp_image_header_t）

偏移 0：`0xE9` magic；1：段数；2：spi_mode；3：spi_speed/size 打包；4~7：entry_addr（小端）；8：wp_pin；9~11：spi_pin_drv；12~13：chip_id；14：min_chip_rev；15~16：min_chip_rev_full；17~18：max_chip_rev_full；23：hash_appended。入口地址通常是 `0x4008xxxx`（IROM 映射区）或 `0x4008xxxx` 附近。

### 段结构与加载地址

每个段头 8 字节：`load_addr`(4) + `data_len`(4)，随后是 data_len 字节数据（4 字节对齐）。加载地址区间：
- `0x3F400000`~`0x3F7FFFFF`：DROM（常量、字符串）
- `0x3FFB0000`~`0x3FFFFFFF`：DRAM（.data/.bss）
- `0x400D0000`~`0x40400000`：IROM（.text，可反汇编）

CTF 里 flag 明文常量几乎都在 DROM 段。

### Flash 布局

默认（ESP32，4MB）：

| 偏移 | 内容 |
| --- | --- |
| 0x1000 | bootloader.bin |
| 0x8000 | partition-table.bin |
| 0x9000 | nvs 分区（常见 0x6000 大小） |
| 0x10000 | app0（factory 或 ota_0） |
| 0x150000+ | ota_1 / spiffs / fat |

分区表项 32 字节：`magic 0xAA50`(2) + `type`(1) + `subtype`(1) + `offset`(4) + `size`(4) + `label`(16) + `flags`(4)。type：0=app，1=data；data 的 subtype：1=ota，2=phy，3=nvs，4=coredump，0x82=spiffs，0x81=fat。

### NVS 分区格式

NVS 以 4KB page 为单位，page header：`state`(4)=0xFFFFFFFE 表示 active，`seq_no`(4)，`version`(1)=0xFE 或 0xFD（v2），`crc`(4)。entry 32 字节：`ns_index`(1) + `type`(1) + `span`(1) + `chunkIndex`(1) + `crc32`(4) + key(16) + data(8 或变长 blob)。type：0x01=u8，0x02=i8，0x04=u16，0x08=i16，0x10=u32，0x20=i32，0x40=u64，0x42=str，0x41=blob。string/blob 用 span 跨 entry 拼接。

### Xtensa 指令集要点

- 16 个通用寄存器 `a0~a15`；`a0`=返回地址，`a1`=栈指针（windowed ABI），`a2~a7` 传参。
- 24 位定长指令（部分 16 位 `narrow` 扩展），小端存放；反汇编必须按 3 字节步进。
- 关键指令：`entry a1, N`（函数序言，N 为栈帧大小）、`retw.n` / `ret.n`（返回）、`l32i a2, a3, 0`（load）、`s32i`（store）、`movi a2, 0xNN`（立即数，等价 mov）、`call0/call4/call8/call12`（调用，立即数要左移 2）、`l32r a2, <lit>`（从字面量池取常量，常用 `-0x40000` 形式标注）。
- `l32r` 的字面量池位于函数末尾或 `.literal` 段，取 flag 时优先看这里。
- 条件跳转 `beqz/bnez/blt/bge` 的偏移是相对于 `PC+4` 的 8 位/12 位有符号值，objdump 已换算。

### ESP-IDF 应用特征

`app_main` 由 `main_task` 调用；日志字符串形如 `I (1234) wifi: ...`；`nvs_get_str`、`nvs_set_blob` 符号在 IROM 中；`esp_partition` 相关字符串可反推分区用途。CTF 中常见 `flag{...}` 由 `printf` 打印或存 NVS 的 `flag` 键。

## 攻击链与解题流程

### Step 1 区分固件类型
**目的**：确定是裸 app、完整 flash dump 还是合并镜像。
**命令**：`xxd -l 32 fw.bin`；`esptool.py image_info fw.bin`；`grep -abo $'\xaa\x50' fw.bin`。
**前提**：文件可读，esptool 已装（`pip install esptool`）。
**失败分支**：magic 不是 0xE9 → 可能是 ELF（`file fw.elf`）或加密镜像，转 Step 4 变体；grep 找不到 0xAA50 → 无分区表，按 Step 3 单镜像处理。

### Step 2 解分区表（有 dump 时）
**目的**：取得每个分区的 offset/size/label，建立提取清单。
**命令**：`esptool.py --chip esp32 read_flash` 仅在有硬件时可用；离线用
```bash
python3 -c "
import struct
d=open('fb.bin','rb').read()[0x8000:0x9000]
for i in range(0,0xC00,32):
    e=d[i:i+32]
    if e[:2]!=b'\xaa\x50': break
    t,st,off,sz=e[2],e[3],*struct.unpack('<II',e[4:12])
    print(i//32, t, hex(st), hex(off), hex(sz), e[12:28].rstrip(b'\x00').decode())
"
```
**前提**：dump 从 0x0 开始且含 0x8000 区域。
**失败分支**：CRC 不符或 label 乱码 → 分区表加密/偏移不同（某些板子在 0x9000），遍历 4KB 边界试 0x8000/0x9000/0x10000。

### Step 3 逐段提取 app
**目的**：把 DROM 常量与 IROM 代码落盘，便于 strings/反汇编。
**命令**：
```bash
esptool.py --chip esp32 image_info --version 2 app.bin   # 看段表
python3 - <<'EOF'
import struct
d=open('app.bin','rb').read(); off=24+1  # 简化：段表紧跟头部
n=d[1]
p=24
for k in range(n):
    la,ln=struct.unpack('<II',d[p:p+8]); p+=8
    open(f'seg{k}_{la:08x}.bin','wb').write(d[p:p+ln]); p+=(ln+3)&~3
    print(k,hex(la),ln)
EOF
strings -n 5 seg*_3f4*.bin | grep -i flag
```
**前提**：`image_info` 能识别段数。
**失败分支**：段表解析错位（头部有 16 字节扩展段头，esptool 版本差异）→ 用 `image_info --version 2` 输出的偏移手工核对；或直接 `grep -abo 'flag{' app.bin`。

### Step 4 NVS 提取
**目的**：拿到存在 NVS 里的字符串/blob 型 flag。
**命令**：
```bash
python3 - <<'EOF'
import struct,sys
d=open('nvs.bin','rb').read()
for pg in range(0,len(d),4096):
    p=d[pg:pg+4096]
    if p[:4]!=b'\xfe\xff\xff\xff': continue
    for i in range(32,4096,32):
        e=p[i:i+32]
        if e[0]==0xff: break
        typ=e[1]; key=e[8:24].split(b'\x00')[0].decode('latin1')
        if typ==0x42:
            s=e[24:32]
            print(key,'STR',s)
        elif typ==0x41:
            print(key,'BLOB',e[24:32].hex())
        elif typ in (0x01,0x02,0x04,0x08,0x10,0x20):
            print(key,'INT',int.from_bytes(e[24:32],'little'))
EOF
```
**前提**：已按分区表切出 nvs 分区，且为明文（未开 flash 加密）。
**失败分支**：header state 不是 `0xFFFFFFFE` → 该页是擦除页/旧页，跳过；字符串跨 entry 时需按 span 拼接（先拼 8 字节 chunk 再截断 `\x00`）。

### Step 5 反汇编与定位校验逻辑
**目的**：当 flag 是运行时计算/校验而非明文时，读逻辑还原算法。
**命令**：
```bash
xtensa-esp32-elf-objdump -D -b binary -m xtensa --adjust-vma=0x400D0000 -EL seg1_400d0000.bin > app.asm
grep -n "l32r" app.asm | head -50
# 搜索立即数模式（例如与 'flag{' 首字节比较）
grep -n "movi.*a[0-9]*, 0x66" app.asm
```
**前提**：拿到 xtensa 工具链（`pip install` 不行，用 ESP-IDF 或 `apt install gcc-xtensa-lx106-elf` 替代，注意 ABI 差异）。
**失败分支**：objdump 报 unknown arch → 用 `-m xtensa` 的 binutils 版本太老，改用 ESP-IDF `export.sh` 里的工具链；反汇编错位 → 确认 `--adjust-vma` 与段 load_addr 一致。

## 常见变体与绕过

- **合并镜像**：多份 `0xE9` 子镜像首尾相接，需按 Step 1 脚本切分后逐个处理；常见文件名 `firmware.bin`、`merged-binary.bin`。
- **ESP32-S3/C3**：镜像头 `chip_id` 不同，段结构与 Xtensa 指令集一致（C3/S3 仍是 Xtensa LX7）；ESP32-C6/H2 是 RISC-V，objdump 用 `riscv32-esp-elf-objdump -m riscv:rv32`。
- **Flash 加密**：app 段数据熵接近随机，`image_info` 报 `Encrypted`，无密钥时需从 eFuse 或 bootloader 中找 key（CTF 一般给 key 或改用侧信道）。
- **Secure Boot v2**：镜像尾部 `0xE7` 签名块，剥离签名后仍可解析段。
- **OTA 镜像**：头部含 `0xEA` app descriptor（ota_seq），偏移 0x20 才是 esp_image_header，按 0x20 偏移重新解析。
- **压缩/自定义分区**：spiffs/fatfs 分区用 `mkspiffs -u`、`fatfs` 工具挂载；littlefs 用 `littlefs-fuse`。
- **字符串混淆**：ESP-IDF 常见 `esp_rom_printf` 拼接，flag 被拆成多段 DROM 常量，需在反汇编中找连续的 `l32r` 后按顺序拼接。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| esptool | >=4.6（实测 4.7.0） | 解析镜像、拆分合并 bin |
| xtensa-esp32-elf-binutils | ESP-IDF v5.1 自带 | objdump 反汇编 |
| python3 | >=3.8 | 分区表/NVS 解析脚本 |
| strings/binwalk | 系统自带 / 2.3.4 | 快速定位字符串与嵌套镜像 |

### 一键提取脚本

```python
# esp_extract.py：切分合并镜像 + 解分区表 + 导出 NVS 键值
import struct, sys, os
def split_img(data, outdir):
    os.makedirs(outdir, exist_ok=True); i = 0; k = 0
    while i < len(data) - 4:
        if data[i] == 0xE9 and data[i+1] < 0x10 and (i % 4 == 0):
            p = i + 24; n = data[i+1]; ok = True
            for _ in range(n):
                if p + 8 > len(data): ok = False; break
                la, ln = struct.unpack('<II', data[p:p+8]); p += 8 + ((ln + 3) & ~3)
            if ok:
                open(f'{outdir}/img_{k:02d}_{i:06x}.bin', 'wb').write(data[i:p]); k += 1; i = p; continue
        i += 1
    print('images:', k)
if __name__ == '__main__':
    split_img(open(sys.argv[1], 'rb').read(), sys.argv[2] if len(sys.argv) > 2 else 'out')
```

```bash
# NVS 快速 dump（无需 ESP-IDF）：nvs_partition_gen.py 反向使用不便时用上面内联脚本
strings -n 4 nvs.bin | grep -vE '^.{0,3}$' | sort -u
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 16 位 narrow 指令当 3 字节 | objdump 输出错位、出现 `.byte` 垃圾 | 用 `-M no-aliases` 重新反汇编，或从函数 `entry` 处起看 |
| 段表偏移直接用 24 | 第二段起 load_addr 明显不合理 | `esptool image_info --version 2` 对照官方段表 |
| NVS 页头 state 判断错 | 读到旧页的过期键 | 同时校验 seq_no 取最大者，并用 crc 校验 entry |
| 忽略大小端 | 分区 offset 巨大 | ESP 全系小端，`struct '<I'` |
| 用错工具链 ABI | 反汇编 call 目标错位 | 确认 `--adjust-vma` = 段 load_addr，且 `-EL` |
| flash 加密未识别 | strings 全是乱码 | `esptool image_info` 看 `Encrypted: Yes` |

## 进阶方向

- 动态调试：QEMU `qemu-system-xtensa -M esp32`（仅推测，ESP32 支持有限）或用 ESP-IDF 的 OpenOCD + JTAG 单步。
- 从 bootloader 逆 Secure Boot 流程，找 eFuse 写保护漏洞。
- ESP32 BLE/WiFi 协议栈逆向：抓包 + 对比 IDF 源码定位自定义特征。
- 用 Ghidra 的 Xtensa 插件（`ghidra-xtensa`）做函数识别与交叉引用，优于裸 objdump。
- 结合 `esp32_image_parser`（GitHub）处理加密与 OTA 镜像。

## 参考来源

1. ESP-IDF 分区表文档 — https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-guides/partition-tables.html（访问于 2026-12-05）
2. ESP-IDF 启动流程 — https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-guides/startup.html（访问于 2026-12-05）
3. esptool 仓库 — https://github.com/espressif/esptool（访问于 2026-12-05）
4. NVS 分区格式 — https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/storage/nvs_flash.html（访问于 2026-12-05）
5. Xtensa ISA 参考手册 — https://www.cadence.com/content/dam/cadence-www/global/en_US/documents/tools/ip/tensilica-ip/isa-summary.pdf（访问于 2026-12-05）
6. esp32_image_parser — https://github.com/tenable/esp32_image_parser（访问于 2026-12-05）
7. ESP32 技术参考手册 — https://www.espressif.com/sites/default/files/documentation/esp32_technical_reference_manual_en.pdf（访问于 2026-12-05）
8. ESP-IDF 闪存加密 — https://docs.espressif.com/projects/esp-idf/en/latest/esp32/security/flash-encryption.html（访问于 2026-12-05）
