---
title: "CTF Reverse - PS Vita：VPK、SELF 与模块加载链"
categories: ["reverse"]
topics:
  - "VPK 的 zip 结构与 sce_sys 元数据"
  - "SELF 容器：SCE header、段表与签名块"
  - "ELF 变体与 reloc 的还原"
  - "SELF 解密后的模块导入表（NID 解析）"
  - "PUP 固件包与分区镜像"
signals:
  - "文件魔数为 SCE\\0 或 PK\\x03\\x04 且含 sce_sys/param.sfo"
  - "出现 0x2F7D0001 等 NID 常量或 taiHEN 字符串"
  - "题目要求找到模块导出或补丁点"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - PS Vita：VPK、SELF 与模块加载链

> **适用版本**：PS Vita 3.60/3.65/3.68（HENkaku、enso、h-encore）；VitaSDK 的 velf/SELF/VPK 工具链；Ghidra 11.x 与 arm-none-eabi-binutils
> **最后更新**：2026-12-10
> **覆盖**：VPK 的 zip 与 sce_sys 元数据、SELF 头与段表、SCE ELF 变体与重定位、NID 导入解析、PUP 与分区镜像
> **参考**：VitaSDK（vita-toolchain）源码、Team Molecule 的 sceutils、psdevwiki 的 SELF/VPK/PUP 词条、taiHEN 与 h-encore 文档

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

**信号：偏移 0 是 `53 43 45 00`（`SCE\0`）。**
这是 SELF 唯一稳定的判据；0x04 的版本字段为 3 是 Vita（小端），为 2 多半是 PS3 的 fself（大端），同一魔数、两种字节序。

**信号：文件头 `50 4B 03 04`，且中央目录里同时有 `sce_sys/param.sfo` 与根目录 `eboot.bin`。**
前者说明是 zip，后两者同时出现才是 VPK；只有 zip 结构没有 `sce_sys` 的，要么是普通压缩包，要么是 Source 引擎的 VPK，后者的条目名是 `_dir.vpk`，一眼能分开。

**信号：节名出现 `.sceModuleInfo.rodata`、`.sceLib.stub`、`.rodata.sceNid`。**
这三个名字说明外壳已经剥掉，拿到的是 velf/ELF；再看 `e_machine` 是 0x28、`e_type` 是 0xFE00 或 0xFE04 就能确认平台。

**信号：成片出现 `0x2F7D0001` 这类 32 位常量，或字符串里有 `taiHEN`、`ux0:tai/config.txt`。**
前者是导入表的 NID 数组，后者是 CFW 插件的配置痕迹；两种都指向"模块导入与加载顺序"这条路线。

**信号：文件以 `SCEUF`（`53 43 45 55 46`）开头、体积几百 MB。**
这是固件更新包，里面是 SCE 包 → loader → `SLB2` → `os0`/`vs0` 的多层套娃，先做结构切分再谈解密。

**信号：附一份没有 ELF 头、指针普遍落在 0x81xxxxxx 的 ARM 代码。**
这是内存 dump 或手工铺开的段；先按 0x81000000 建 image base，再拿导出表的 entry 当函数起点，从第一个字节线性扫会把字面量池一起解成指令。

```bash
xxd -l 0x200 ./eboot.bin | head -24
unzip -l ./chall.vpk | head -20
strings -n 6 ./eboot.bin | grep -i -e tai -e henkaku -e sce_sys
python3 -c "import zipfile;print(zipfile.ZipFile('chall.vpk').namelist())"
```

## 核心知识点

### 1. VPK：zip 外壳与 sce_sys 元数据

VPK 没有私有头部：前四字节 `50 4B 03 04` 就是 zip 本地文件头，末尾 `50 4B 05 06` 是中央目录结束；把后缀改回 `.zip`，`unzip -l` 直接列目录，不需要 Vita 专用工具。
能装进机器的硬条件只有两条：根目录有 `eboot.bin`，且 `sce_sys/param.sfo` 存在且格式正确；少一个，安装器在第一层就拒包，里面代码写得再对也没用。
`param.sfo` 是二进制键值表：0x00 魔术 `00 50 53 46`（`\0PSF`）、0x04 版本 `01 01 00 00`、0x08 key 表偏移、0x0C data 表偏移、0x10 条目数；每条 16 字节，按 `0x10 + i*0x10` 遍历。
条目内部：`key_offset` u16、`fmt` u16（`0x0204` 是 UTF-8、`0x0404` 是 int32）、`len` u32、`max_len` u32、`data_offset` u32；字符串都在 key/data 两张表里，偏移相对各自表的起点。
关键键值：`TITLE_ID`（`PCSA00001` 这种 4 字母 + 5 数字，PCSA 美版、PCSB 欧版、PCSG 日版）、`CATEGORY`（数字版游戏是 `gd`）、`APP_VER`/`VERSION`（各四位数字）、`CONTENT_ID`（`XX0000-TITLEID_00-...`）。
装机后落在 `ux0:app/<TITLE_ID>`，存档在 `ux0:user/00/savedata/<TITLE_ID>`；只改 sfo 不改目录，读到的就是空档——赛题里"补丁不生效"常常是路径错位而不是代码错。
组包侧是 VitaSDK 的 `vita-mksfoex`（写 sfo）加 `vita-pack-vpk`（压 zip）；zip 内路径统一小写，混进 `EBOOT.BIN` 或 `./eboot.bin` 会让安装器找不到入口。
中央目录记录每个条目的压缩方法（0 是 store、8 是 deflate），不同打包工具默认值不同；装机失败先用 `unzip -t` 验 CRC，再确认本地头与中央目录记录的方法是否一致。
把 `param.sfo` 全部键值 dump 出来只要十几行 Python：按条目读 `\0` 结尾的 key 与定长 data，比装第三方 sfo 库更快也更可控。
`sce_sys/` 下还有 `icon0.png`、`livearea/contents/template.xml`，它们不参与校验，却能判断包来源：模板引用的图片名与目录里实际文件对不上，多半是拼包拼错了。
`fmt` 在实际样本里几乎只有 `0x0204`（UTF-8）与 `0x0404`（int32）两种，读到别的值先把偏移重算一遍，别急着当"新格式"逆。
入口是明文 ELF 的 VPK 同样必须带 `sce_sys/param.sfo`：合法性只看元数据与 `eboot.bin` 这两个名字，不看入口是不是 SELF。

```text
00000000  00 50 53 46 01 01 00 00  <key_off> <data_off>
00000010  <count> 00 00 00 00 ...
          entry[i] @ 0x10 + 0x10*i
          +0x00 key_offset  u16
          +0x02 fmt         u16   0x0204=utf8 / 0x0404=int32
          +0x04 len         u32
          +0x08 max_len     u32
          +0x0C data_offset u32
```

### 2. SELF：SCE 头、段表与签名块

`SCE\0` 之后紧跟版本字段：3 是 Vita、小端，2 多见于 PS3 的 fself、大端；同一份解析代码必须先看这个值再决定字段宽度。
Vita 的 SCE 头不是 PS3 的 0x20 而是 0x80：0x08 `sdk_type`（普通 0xC0、security 0x40）、0x0A `header_type`（1 表示 SELF）、0x0C `metadata_offset`（fself 写 0x600）、0x10 u64 `header_len`（内嵌 ELF 的起始偏移）、0x18 u64 `elf_filesize`（明文总长）。
0x20 起是 self 大小与偏移，0x28 起是 8 个 u32 元数据偏移（appinfo、elf、phdr、shdr、section info、sceversion、control info、control info 长度）；0x80 是 0x20 的 app info：authid u64、vendor u32、self type u32（7 kernel、8 NPDRM、9 KBL、0xB security、0xD user）、version u64。
段表在 `section_info_offset`，每个 program header 对应一条 0x20：offset u64、length u64、compression（1 不压、2 zlib）、encryption（1 加密、2 明文）。
先看 encryption 这一列：写 2 说明该段在磁盘上是明文，按 offset/length 切出来就是 ELF 段；写 1 才是真正加密，Vita 的密钥在 F00D 协处理器里，公开工具拿不到，只能内存 dump。
control info 每条以 type/size/unk 三个 u16 开头：4 是 ELF digest（0x14 字节常量 + 0x20 字节 SHA-256）、5 是 NPDRM、6 是 boot params（内存预算与句柄数）、7 是 shared secret。
Vita 把 SELF 头补齐到 0x1000，签名与证书就落在这段 padding 里；`header_len` 之前是元数据，之后才是段数据。
最省事的判读：`header_len` 之后那份 ELF 头副本是明文的，`e_type`、`e_entry`、`e_phnum` 直接可读，不打补丁也能判断这段是 EXEC 还是 RELEXEC。
段与段之间按 0x10 对齐并在尾部补零，用 `offset + length` 推出的下一段起点与段表差几个字节是补齐，不是表坏了。
签名块本身不含密钥：能读出算法标识、证书链与填充，但读不出明文；把"有签名"当成"已加密"是最常见的误判。
自制 fself 的 metadata 从 0x600 起、`header_len` 常是 0x1000，retail 包这两项更大，解析器里任何写死的偏移都会在真题上翻车。
`elf_filesize` 与段表 `sum(length)` 对不上是常态：前者是解压后的明文总长，后者是磁盘上的存储长度，比较前先按 compression 展开。

```text
0000  53 43 45 00 03 00 00 00        "SCE\0" + version 3
0008  c0 00  01 00                  sdk_type 0xC0 / header_type 1
000c  <metadata_offset> 0x600        扩展头长度
0010  <header_len  u64>             内嵌 ELF 起始偏移
0018  <elf_filesize u64>            明文 ELF 总长
0020  <self_size u32> <self_offset u32>
0028  appinfo/elf/phdr/shdr/section_info/... 8 个 u32
0080  <app_info 0x20> <ELF Ehdr 副本 0x34>
```

### 3. SCE ELF 变体与模块记录

Vita 的 ELF 是 ELF32 小端 ARM：`e_machine = 0x28`（40），`e_flags = 0x05000000`（关 ASLR 的 `-na` 版本是 `0x05001000`），`e_type` 只认 `0xFE00`（ET_SCE_EXEC，可执行）与 `0xFE04`（ET_SCE_RELEXEC，可重定位模块）。
`0xFE0C`（ET_SCE_STUBLIB）是 SDK 的 stub 库，里面没有代码，只有库名与 NID 表，别当模块反编译。
RELEXEC 的 `e_entry` 不是地址，而是 `(段号 << 30) | 段内偏移`：高 2 位选 program header，低 30 位是段内 offset，模块入口和 `sce_module_info` 都靠这个编码定位，直接当地址反汇编必然跑飞。
`.sceModuleInfo.rodata` 里是 0x5C 字节的模块记录：attributes u16（1 不可停止、2 独占加载、4 独占启动）、version u16（0x0101）、name 27 字节、type u8（0 可执行、6 PRX）、gp、export top/end、import top/end、module NID、TLS 三元组、module_start/module_stop、exidx/extab 范围。
`module_start`/`module_stop` 是加载链真正的钩子：映射完段、做完重定位、解析完导入之后跳到 `module_start`，参数是 size 与 argp；题目问"补丁点"，十有八九就在这两个函数或它们调用的初始化里。
可执行体还带 `process_param`：魔数 `PSP2`，v5 长 0x30、v6 长 0x34（固件 1.692 起），里面有主线程名、优先级、栈大小和默认堆 0x40000，是一条便宜的固件世代线索。
段按 `p_vaddr` 铺开时注意 `p_align` 常被截到 0x1000，按文件里的 `p_offset` 对齐读，不要按 `p_align` 反推偏移。
模块 NID 与函数 NID 是两层东西：前者由 `vita-make-fself` 对模块 ELF 求 SHA-256 取前 4 字节，标识"这个模块"；后者才在 `.sceLib.ent` 的 NID 表里逐个列出。
导出表里 `flags` 为 0x8000、`version` 为 0 都表示主模块，其余是普通库；把主模块当库去找导入关系会一无所获。
`e_shoff` 常为 0，也就是没有节头表，别指望反汇编器自动识别节名；节名只存在于段内字符串或 `.sceModuleInfo.rodata` 的线索里。
模块记录里的 `name` 是 27 字节定长、以 `\0` 结尾：按定长截断读即可，别把紧随其后的 NID 字节也吞进名字里。
TLS 相关字段（start/filesz/memsz/align）只在模块用到线程局部存储时非零，全 0 说明这块偏移可以直接跳过。
`.sceLib.ent` 的 entry 表存的是函数 vaddr；静态读到的是模块内地址，跨模块使用前先加上装载基址，当绝对地址用会整体错位。

### 4. reloc 还原：让 xref 连成片

重定位表由段类型 `PT_SCE_RELA`（`0x60000000`）给出，内容是 `Elf32_Rela` 数组，每项 12 字节：`r_offset`、`r_info`（低 8 位是类型，高 24 位是符号索引）、`r_addend`。
常见 ARM 类型：`R_ARM_ABS32 = 2` 写 `S + A`、`R_ARM_REL32 = 3` 写 `S + A - P`、`R_ARM_JUMP24 = 29`、`R_ARM_THM_CALL = 10`、`R_ARM_THM_JUMP24 = 30`；后三者改的是指令立即数，不是 4 字节地址。
静态还原的目标不是"跑起来"，而是"让 xref 对得上"：把每个段按 `p_vaddr` 铺到统一基址（用户态模块常见 0x81000000），逐条写回 ABS32/REL32，指针才都指向同一张地址图。
`R_ARM_REL32` 里的 P 是被改写字段自己的地址，不是段基址；写成段基址会让所有 PC 相对引用整体偏移一个常量，表现为"函数体对、调用目标全错"。
重定位表被裁掉时的兜底：先读 `.sceLib.ent` 的导出表，导出的 entry 就是函数入口；再按 ARMv7 的 `push {r4, lr}` / `sub sp, #imm` 序言扫函数头，比从入口线性扫可靠。
喂反汇编器之前先把 `e_entry` 的高 2 位编码解掉，否则入口会落在 0x40000000 这类荒谬地址上。
重定位不改表本身：`PT_SCE_RELA` 在加载后依然可读，`r_offset` 指向的槽已经是改写后的值，所以"表还在、槽也对"才是还原成功的标志。
Thumb 位要单独处理：函数指针最低位为 1 表示 Thumb，反汇编加 `-mthumb` 或让 Ghidra 自动切换，否则一半函数会被解成数据。
`r_info` 高 24 位的符号索引常被裁掉，只剩低 8 位类型；此时按"类型 + 目标落在哪个段"反推就够，不必强求符号名。

```python
import struct
d = bytearray(open('velf.elf', 'rb').read())
rel = d[rela_off:rela_off + rela_size]           # PT_SCE_RELA 指向的表
BASE = 0x81000000
for off, info, add in struct.iter_unpack('<III', rel):
    t = info & 0xff
    if t == 2:   v = BASE + add                  # R_ARM_ABS32: S + A
    elif t == 3: v = BASE + add - (BASE + off)   # R_ARM_REL32: S + A - P
    else: continue
    struct.pack_into('<I', d, off, v & 0xffffffff)
```

### 5. 导入表、NID 与加载链

导入表是两层结构：`.sceLib.stub` 每条 0x34（短形式 0x24），含 size、version、flags、函数/变量/TLS 计数、库 NID、库名指针、函数 NID 表与函数桩表；`.rodata.sceNid` 只是 NID 数组的落点。
对应关系是"第 i 个 NID ↔ 第 i 个桩指针"：加载器解析成功后把真实地址写进桩表，静态时桩表是 0 或指向本地 veneer，所以"导入函数没有实现"是正常现象，不是被裁切。
导出侧对称：`.sceLib.ent` 每条 0x20，含库 NID、库名指针、NID 表指针、entry 表指针；要找"这个模块导出了什么"，读这张表比翻符号快得多。
Vita 的函数 NID 不是能自己重算的公开算法：PSP 是 SHA-1(名字) 前 4 字节按小端读，PS3 是名字接固定 16 字节后缀再取摘要，Vita 必须查 VitaSDK 的 nid db；`0x2F7D0001` 这种常量单独看毫无意义，命中库表才知道是哪个 `sce*`。
加载链：`sceKernelLoadStartModule(path, 0, NULL, 0, NULL, &res)` → 模块管理器读 SELF → 按段表映射并在必要时 zlib 解压 → 应用 `PT_SCE_RELA` → 逐库解析 NID → 调 `module_start`；返回的 modid 再交给 `sceKernelStopUnloadModule`。
taiHEN 把这条链变成可控注入点：`ux0:tai/config.txt` 用 `*main`（主程序）、`*ALL`（所有进程）、`*KERNEL`（内核）分段，`.suprx` 进用户态、`.skprx` 进内核态，插件在 `module_start` 里装 hook，所以给一个 `.suprx` 加 config.txt 的题，考的是注入顺序与 hook 目标。
识别技巧：`strings -n 6 eboot.bin | grep -i -e tai -e henkaku` 能直接暴露 CFW 痕迹；反过来，导入表里成片出现 `SceKernelModulemgr` 相关 NID，说明题目就在考加载链本身。
`sceKernelLoadStartModule` 返回的 modid 与模块 NID 不是一回事：modid 是本次加载的句柄，NID 是模块身份，日志里混用会把"到底加载成功没有"判断反掉。
解析导入先按库 NID 分组再按函数 NID 查名：同名函数在不同库里 NID 可能不同，同一 NID 在不同库也可能撞车，双层校验才稳。
导入桩表里的地址在静态文件里可能是 0，也可能是本模块内的 veneer；把 0 当成"函数被裁掉"是误判，等加载器填表才是它的正常状态。

### 6. PUP 固件包与分区镜像

PUP 外层是 `SCEUF` 容器（`53 43 45 55 46`），按头部段表切成若干 SCE 包；每段先解密、再 `self2elf` 解出 loader，然后 `SLB2` 解密，最后拼出 `os0`/`vs0` 的 FAT 镜像。
顺序不能反：段表给的是绝对 offset/length，直接 `binwalk` 切出来的偏移落在加密体内部，先按表切再谈解包。
`SLB2`（`53 4C 42 32`）是段内的二级容器，条目里带文件名与偏移；`os0` 是启动分区、`vs0` 是只读系统分区、`ur0` 是内置用户区、`ux0` 是记忆卡、`app0`/`gro0` 是应用与卡带挂载点。
分区镜像常是 FAT 变体，`7z` 或 `mcopy` 能直接列；`os0` 里再套一层 SELF 的 loader，`vs0` 里是 `SceShell`、`SceKernel` 等系统模块，赛题的校验逻辑通常藏在这两层之下。
密钥分代：3.70 之后的 `second_loader`/`secure_kernel` 与早期不同，公开工具的做法是依次尝试 proto/internal/retail 三套 keystore，用"解出来 padding 是否全零"验证，这是固定流程而不是猜。
CTF 里 PUP 题先拿结构（段表、文件名、版本号）再决定要不要碰解密；题目若只问"哪个分区、哪个模块"，结构层就够，硬啃 F00D 是浪费时间。
PUP 头里带版本号与段数，能直接对上固件世代；先读版本再决定用哪套 keystore，比逐个盲试快得多。
updater 自身的 `eboot.bin` 也是 SELF，解开后能看到它如何调用 `SceUpdater`，这是理解官方刷机流程的最短路径。
分区镜像里还有 `vd0`（`vs0` 的备份/差异区），工具默认跳过它；题目若问"哪个分区被动过"，别漏这一层。
`SLB2` 条目的文件名就是分区镜像名（`os0.bin`/`vs0.bin`），拿它和段表序号对照，能确认自己切到了正确的一层。
解密成败先看尾块：正确解出来尾部是全零 padding，成片乱码说明 keystore 试错了，不是数据本身坏了。

## 攻击链与解题流程

### Step 1：定容器与外壳类型

**目的**：先分清拿到的是 VPK、裸 SELF、已解开的 velf，还是 PUP，避免在错误的层上做反汇编。

**命令**：`file ./chall; xxd -l 0x40 ./chall; unzip -l ./chall 2>/dev/null | head`

**失败分支**：`file` 只报 `data` 不代表坏了，SELF 与 velf 都没有标准 ELF 魔术；改看 0x00 是否为 `53 43 45 00`、0x04 是否为 3，以及开头是否为 `PK\x03\x04` 或 `SCEUF`。

### Step 2：从 VPK 取出入口与元数据

**目的**：拿到 `eboot.bin` 与 `param.sfo`，确定 TITLE_ID、CATEGORY 与入口是 SELF 还是明文 ELF。

**命令**：`unzip -o ./chall.vpk eboot.bin sce_sys/param.sfo -d out/; xxd -l 0x100 out/eboot.bin`

**失败分支**：解出来 `eboot.bin` 是 0 字节，多半是 zip 里用了大小写不同的路径；用 `zipfile` 按 `namelist()` 精确匹配再读，别依赖 shell 的大小写行为。

### Step 3：按段表把 SELF 还原成可映射的 ELF

**目的**：拿到段布局、压缩标志与明文长度，决定是直接切段还是需要内存 dump。

**命令**：读 0x10 的 `header_len`、0x18 的 `elf_filesize` 与 `section_info_offset` 的段表；`python3 self_parse.py out/eboot.bin`

**失败分支**：段表 encryption 全是 1（真加密）且没有 key，就别在静态上耗；改从 VitaShell 或自写 taiHEN 插件在 `module_start` 处 dump 内存，dump 出来的映像按 `p_vaddr` 铺开即可。

### Step 4：重定位、NID 命名与导出定位

**目的**：让反汇编里的地址与调用目标全部自洽，并把匿名桩换成 `sce*` 名字。

**命令**：`python3 reloc.py velf.elf; arm-none-eabi-objdump -d velf.elf | head -80`；Ghidra 用 `ARM:LE:32:v7`、image base 0x81000000

**失败分支**：xref 全断说明基址或 `R_ARM_REL32` 的 P 算错；导入仍是 `sub_` 说明 NID 未命中库表，换 VitaSDK 对应固件版本的 nid db，别自己按 SHA-1 硬算。

### Step 5：定位补丁点并验证

**目的**：把"校验在哪、要改哪几个字节"落到具体地址，并验证改动后模块仍能加载。

**命令**：在 `module_start` 与导出函数上交叉定位校验分支，改完用 `vita-make-fself` 重打包，再 `vita-pack-vpk` 回装到 `ux0:app/<TITLE_ID>`

**失败分支**：装机后闪退，先查 SELF 头里的 `elf_filesize`、段 length 与 `header_len` 是否自洽——重打包时最容易漏掉段尾的 4 字节对齐；其次查 sfo 里的 TITLE_ID 与目录名是否一致。

## 常见变体与绕过

- **VPK 里直接是明文 ELF**：`eboot.bin` 没有 `SCE\0`，而是 `7F 45 4C 46`；这不是 SELF，按普通 ARM ELF 处理，跳过第 3 步。
- **SELF 只是签名壳**：段表里 encryption 为 2、compression 为 1，切出来就是原始段；常见于自制程序和赛题给的"已签名"样本。
- **zlib 压缩段**：compression 为 2 时段首是 `78 9C`，`zlib.decompress` 直接解；注意 `length` 是压缩后长度，解压后长度以 `p_filesz` 为准。
- **RELEXEC 的入口编码被当成地址**：反汇编器把 `e_entry` 读成 0x4000xxxx，先按 `(seg << 30) | off` 解码再定位。
- **模块只有导入没有导出**：`.sceLib.stub` 里 NID 成片，`.sceLib.ent` 为空，说明这是被主程序加载的插件，真正的逻辑在 `module_start` 的注册回调里。
- **taiHEN 插件题**：给的是 `.suprx` 加 config.txt，考的是 `*main`/`*ALL` 的分段与注入顺序；插件没生效先看 config.txt 里路径是否 `ux0:` 前缀、段名是否拼错。
- **PUP 套娃**：外层 `SCEUF` → SCE 包 → loader → `SLB2` → `os0`/`vs0`，每层都可能再套 SELF；按层记偏移，不要跨层复用偏移。
- **完整性校验**：control info 4 里有 ELF 的 SHA-256，改完字节要同步改 digest 或直接跳过校验分支，否则加载器在 `module_start` 之前就拒绝。

## 工具与脚本模板

**结构与解包**
    - **vita-make-fself**：VitaSDK 的 fSELF 生成器，SCE 头与段表的字段以它的结构体为准
    - **vita-mksfoex**：从键值对生成 `param.sfo`，对照它可以反推字段布局
    - **vita-pack-vpk**：组 VPK，能用来验证"最小可装包"到底需要哪些文件
    - **Team Molecule 的 sceutils**：PUP 解包、`self2elf`、`SLB2` 解密的一手参考实现
    - **psvitapupextractor**：单个 PUP 直出 `os0`/`vs0`，三套 keystore 依次试的实现
**静态分析**
    - **Ghidra**：处理器选 `ARM:LE:32:v7`，image base 填 0x81000000，先铺段再定基址
    - **arm-none-eabi-objdump**：`-d` 快速核对函数边界，`-s -j` 看节内容
    - **VitaSDK nid db**：`yml` 里按模块/库列函数与 NID，是 NID 命名的唯一可靠来源
    - **自写 libstub 解析脚本**：约 30 行，比找现成工具更快对上短形式 0x24 的变体
**动态与验证**
    - **taiHEN 插件**：在 `module_start` 打日志或断点，确认注入顺序与 hook 是否命中
    - **内存 dump**：绕开 F00D 的唯一实用路径，dump 后按段表重建 ELF
    - **自写 SCEUF 段表切分**：先按 PUP 头切段再交给现成工具，避免跨层复用偏移

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `unzip` 出来的 `eboot.bin` 被 `file` 报成 `data` | 它是 SELF，不是 ELF，没有标准 ELF 魔数 | 先看 0x00 的 `53 43 45 00` 与 0x04 的版本，再按 SCE 头解析 |
| 把 0x10 的 `header_len` 当成文件大小 | 那是内嵌 ELF 的起始偏移，不是长度 | 长度用 0x18 的 `elf_filesize`，两者互换会读出垃圾 |
| 段表里 offset 从 0x1B0 开始 | 那是 PSP/PS3 的旧布局 | Vita 的数据起点由 `header_len` 决定，fself 常见 0x1000 |
| Ghidra 里 xref 全断、地址像裸偏移 | 没铺段或基址填错，或 REL32 的 P 算错 | 先按 `p_vaddr` 铺到 0x81000000，再逐条应用 RELA |
| 导入函数全是 `sub_`，参数乱 | NID 没命中库表 | 用对应固件版本的 nid db 反查，按 libstub 顺序对齐 |
| 重打包后装机闪退 | 段 length 少了 4 字节对齐，或 sfo 与目录名不一致 | 段尾补零到 4 字节边界，TITLE_ID 与 `ux0:app` 目录逐字一致 |

- 验证要点一：`xxd -l 0x20` 的前四字节必须是 `53 43 45 00`，0x04 必须是 3，否则不是 Vita SELF。
- 验证要点二：解析出的 `e_machine` 应为 0x28、`e_type` 应为 0xFE00 或 0xFE04，`e_entry` 解码后应落在某个 `PT_LOAD` 区间内。
- 验证要点三：NID 表的命中率低于八成，说明库表版本与固件不匹配，换一套 db 再试，不要怀疑样本。
- 验证要点四：改完先用 `vita-make-fself` 重新生成，再比对新旧 `elf_filesize` 与段 length，最后才装机。

## 进阶方向

- **F00D 协处理器**：Vita 的密钥派生与段解密都在这个独立核上，公开资料只有命令字与状态机片段。
- **enso 引导链**：持久化 CFW 改的是 boot config 与 `os0` 的加载顺序，是理解"谁先加载谁"的最好样本。
- **内核模块 `.skprx`**：用户态到内核态的边界在 `SceSysmem` 的权限检查，插件题的进阶形态。
- **`SceShell` 插件**：改 vsh 的界面与行为，需要处理模块重入与 UI 线程。
- **savedata 的 psvimg 格式**：加密存档的容器与密钥派生，和 SELF 是两条独立的链。
- **与 PS3/PS4 横向对比**：同一套 SELF 思路，PS3 大端、PS4 的 PUP 结构又变，对比着看能记住哪些字段是平台无关的。
- **Vita3K 的加载器**：公开可读的第二份 SELF/模块加载实现，头字段或 NID 对不上时拿它交叉验证，比凭空猜快。
- **psvimg 存档容器**：加密存档走的是账户密钥而非平台密钥，和 SELF 分属两条链，正好用来分清"哪层密钥管哪层数据"。

## 参考来源

- psdevwiki 的 SELF、VPK、PUP、NID 词条，字段表与魔数的一手整理。
- VitaSDK（vita-toolchain）源码：`vita-make-fself`、`vita-elf-create`、`vita-pack-vpk` 与 nid db 格式。
- Team Molecule 的 sceutils：`pup_fiction`、`self2elf`、`scedecrypt` 的实现。
- taiHEN 与 h-encore/enso 的公开源码与文档，插件加载顺序与 config.txt 语义。
- ReverseEngineering.wiki 的 SCE SELF 与 PS Vita module info 格式页，SCE 头、段表、module info 的逐字段描述。
- psvitapupextractor 与 Vita3K 源码：前者是 PUP 与分区镜像解包的实测流程，后者是 SELF 加载与 NID 解析的可执行规范。
