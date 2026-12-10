---
title: "CTF Pwn - 媒体编解码器：图片/音视频解析面与容器畸形"
categories: ["pwn"]
topics:
  - "常见容器与码流的解析顺序"
  - "尺寸/步长/子采样算术"
  - "越界读写的典型触发点"
  - "从解析到执行"
signals:
  - "题目是图片/音频/视频上传或转换服务"
  - "给的是畸形 PNG/JPEG/GIF/BMP/TIFF/WAV/MP4"
  - "崩溃落在图像库或编解码符号中"
  - "服务返回缩略图或转换结果"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 媒体编解码器：图片/音视频解析面与容器畸形

> **适用版本**：libpng 1.6.x、libjpeg-turbo 2.x、giflib 5.x、libtiff 4.x、FFmpeg 6/7、ImageMagick 7.x；各家对畸形输入的宽容度随补丁变化，具体行为需实测
> **最后更新**：2026-12-10
> **覆盖**：解析器内存模型、算术型缺陷、触发与利用、CTF 简化
> **参考**：W3C PNG 与 GIF89a 规范、RFC 2361（WAVE/AVI 编解码器注册表）、libpng、FFmpeg、ImageMagick 官方仓库

**与既有文章的分工**：本文只盯"文件格式解析"这一层入口——头字段与负载长度、算术与步长、解析器状态机；越界打穿之后堆怎么摆、怎么把块拿回来归 `pwn-heap-glibc.md`，需要把泄露值转成可控写、或反过来用格式化串泄地址时看 `pwn-format-string.md`。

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

**信号一：上传即转换的服务面**
题目给你一个 `POST /upload`，回显缩略图、EXIF 摘要或转码后的音频时长；后端几乎必然调用 libpng / libjpeg / ImageMagick / FFmpeg 之类的库。攻击面不在业务逻辑，而在"库如何理解这份文件、你的输入如何决定它的理解方式"。

**信号二：给的是畸形容器而不是崩溃转储**
附件是打不开、或能打开但渲染鬼畜的 PNG / JPEG / GIF / BMP / TIFF / WAV / MP4，`pngcheck` 报 chunk 长度或 CRC 异常，`ffprobe` 抱怨 `moov atom not found`。默认假设头字段被故意改坏，而不是文件损坏。

**信号三：崩溃符号落在图像库或编解码器**
栈回溯里出现 `png_read_row`、`jpeg_idct_*`、`gif_decode_frame`、`avcodec_send_packet`、`MagickCore` 前缀，说明控制流已经进了第三方库，而不是题目自己手写的 parser。这类题的补丁面通常很窄，往往就差一处上限判断。

**信号四：服务返回可回读的结果**
缩略图、频谱图、转码后的分辨率与时长会回传，等于给了一个"越界读到的东西有没有被渲染出来"的 oracle。OOB read 类题常常就靠这条通道逐字节泄露，而不需要任何写原语。

**信号五：崩溃地址与文件头声明对不上**
`si_addr` 落在某个堆块之后若干 KB，而 IHDR 或 BMP 头里写着 1×1，说明分配按头走、写入按实际数据走，两者已经错位。反过来，若分配巨大而写入很小，则是"声明尺寸被信任、负载长度被忽略"。

Triage 决策（按序命中即停）：

1. 有源码或带 `-g` 符号 → 直接读解析函数，定位"分配尺寸"与"写入循环"两处算式是否同源。
2. 只有二进制 → `strings` / `ldd` 认出库与版本，先查该版本对相关字段有没有上限检查。
3. 文件打不开 → `pngcheck -v`、`ffprobe`、`xxd` 把 chunk 链与长度全打印出来，找第一个自相矛盾处。
4. 能打开但崩 → 上 ASAN 复现，确认越界方向（读/写）与越界跨度。
5. 崩溃点稳定但偏移不可控 → 转做信息泄露，先拿堆/库地址再图写。

## 核心知识点

### 1. 解析顺序：先定尺寸，再按行读像素

所有图像解码器都是两段式：先读头定几何与格式，按 `width*height*channels` 分配，再逐行解压/填像素。经典缺陷是两处用了不同的数——分配走校验后的钳位值，写入走原始头字段。PNG 的 IHDR 只有 13 字节，字段顺序固定，改一个字节就能让两段分叉。

```c
/* PNG IHDR：13 字节，全部大端，紧跟 8 字节签名 */
struct ihdr {
    uint32_t width;       /* +0x00 宽，像素 */
    uint32_t height;      /* +0x04 高，像素 */
    uint8_t  bit_depth;   /* +0x08 1/2/4/8/16 */
    uint8_t  color_type;  /* +0x09 0=gray 2=rgb 3=pal 4=ga 6=rgba */
    uint8_t  compression; /* +0x0a 恒 0 */
    uint8_t  filter;      /* +0x0b 恒 0 */
    uint8_t  interlace;   /* +0x0c 0 或 1(Adam7) */
};
/* 分叉点：alloc 用 width*height*channels，写入按 stride 逐行推进 */
```

失败分支：若两处确已用同一份已校验尺寸，改打后置 chunk（tRNS/PLTE/iCCP）与 zlib 流长度在二次解析中的不一致。

### 2. 算术与整型：回绕、stride 对齐、负高度

`width*height*channels` 在 32 位构建里先回绕成小值、再隐式转 `size_t`，于是分配出一个小缓冲，写循环却仍按原始几何推进。BMP 另有两个独立坑：每行必须 4 字节对齐，`biHeight` 为负表示自上而下（top-down），取绝对值与行序要分开处理。

```c
/* BMP 行跨度：宽乘位宽、加 31 再除 32、最后乘 4，等价于向上取整到 4 字节 */
uint32_t stride = ((uint32_t)biWidth * (uint32_t)biBitCount + 31u) / 32u * 4u;
int32_t  h      = biHeight;            /* 负数 => 行序反转，不是尺寸为负 */
size_t   need   = (size_t)stride * (size_t)(h < 0 ? -h : h);
/* 32 位构建的典型错位：先乘再截断，分配变小、写入照旧 */
size_t   alloc  = (size_t)(uint32_t)(biWidth * biHeight * channels);
```

更隐蔽的是"通道数来源"错配：PNG 的 `colorType` 3（调色板）每像素其实只有一个索引，若一处按 4 通道分配、另一处按索引写入，尺寸差就是 3 倍；BMP 则常见 `biBitCount` 与 `biCompression`（BI_BITFIELDS）声明不一致。找题眼时优先挑"两处算尺寸时用了不同输入"的那种。

失败分支：64 位且全程 `size_t` 时，改找"乘 4 之后才溢出"的位置，以及 `stride*height` 的二次乘法；负高度还要确认有没有被当成无符号比较。

### 3. 子采样与调色板：色度平面、LZW、位深不一致

YUV420 的色度平面是 `(W/2)*(H/2)`，奇数宽高的取整方向各家不同，差一列就可能越界；GIF 的 LZW 最小码长决定初始码表规模，而调色板索引上界由 packed 字段给出，两者不一致时库就容易少判一次边界；TIFF 允许 `bitsPerSample` 与 `SampleFormat` 互相矛盾，解码器按哪个算长度就是分歧点。

```python
# YUV420：亮度 W*H，两个色度平面各 (W/2)*(H/2)
w, h = 1920, 1080
y_plane  = w * h
uv_plane = (w // 2) * (h // 2)      # 奇数宽高：向上取整还是截断，逐库不同
assert y_plane + 2 * uv_plane == 3110400

# GIF：LZW 最小码长 2..8，初始码表 1<<min；索引上界由 packed 的 N 决定
min_code_size   = 2
palette_entries = 1 << min_code_size   # 4，索引 >= 此值即越界
```

子采样的坑还集中在"块对齐"：JPEG 里 `H/V` 采样因子（1..4）决定 MCU 为 `8H × 8V`，色度块按 MCU 个数分配而不是按像素数；把采样因子改成 4:4:4 而缓冲仍按 4:2:0 分配，色度平面立刻越界。

失败分支：色度尺寸按向上取整分配时，最后一列的 16 字节 SIMD 读会越过平面末尾；这类"小超读"要拿 ASAN 的 `heap-buffer-overflow` 报告反推真实边界。

### 4. 解码器状态机：先信头，再解

容器层与码流层各自维护一套长度。RIFF 的 `ChunkSize` 是 8 字节头之后的字节数，子块还要 2 字节对齐；MP4 的 `avcC` 里 SPS/PPS 用 16 位大端长度前缀，FFmpeg 侧用 `GetBitContext` 逐位读指数哥伦布码。只要任意一层"按声明长度预分配、按实际读到长度写入"，就产生错位。

```c
/* RIFF/WAVE：offset 4 的 ChunkSize = 文件长 - 8；子块各自带 size 且需 2 字节对齐 */
uint32_t riff_size = rd32le(buf + 4);
/* 典型缺陷：按 data.size 预分配，再按 fread 实际返回长度 memcpy */
/* 'fmt ' 扩展字段 cbSize 可大于真实剩余字节，解析器照读就越界 */

/* AVC：avcC 里 numOfSPS 之后是 16bit 大端 SPS 长度；SPS 内部 ue(v) 可解出超大指数 */
/* 用 GetBitContext 的库必须钳死指数上限，否则后续 bitstream 长度全错 */
```

MP4 的 box 递归是另一处状态机陷阱：`size == 1` 表示后面跟 64 位 `largesize`，`size == 0` 表示"延伸到文件尾"。只按 32 位 `size` 切分子盒的实现，遇到 0 与 1 就会把边界算错，把下一个 box 的数据当成自己的内容。

还有一种"顺序假设"缺陷：解析器默认 `ftyp` 之后紧跟 `moov`，于是先按固定偏移读 sample table，再回头逐 box 校验；把 `moov` 挪到文件尾（faststart 反转）就能让校验与使用彻底脱节。

失败分支：外层 `riff_size` 已被校验时，转向单个 chunk 内部的 zlib/bitstream 长度、padding 字节与 `cbSize`。

### 5. 从解析到执行：堆序与泄露优先

像素缓冲通常是"按 `stride*height` 一次 malloc"，和上下文结构、回调表同在一个堆段。让 `stride` 比分配的宽出几个字节，最后一行的写入就落到相邻对象上；纯 OOB read 的题先做泄露，读相邻 chunk 的 size/名字，或堆上残留的 libc 指针，再决定要不要写。

```c
/* 简化堆序： [ImageCtx][pixels: stride*height][ops vtable][fn ptrs] */
ctx->pixels = malloc((size_t)stride * height);   /* 例：只有 0x1000 */
blit_rows(ctx, stride);                          /* 末行多写 8 字节 => 踩 vtable */
/* 只有读权限时：让缩略图把越界读到的内容渲染回来，读 vtable 指针算 PIE 基址 */
```

覆盖目标优先选"下一次一定被调用"的槽位：解码结束时的 `close`/`destroy`、颜色转换回调、`setjmp` 保存的 `jmp_buf`。往 vtable 里写时还要注意前序字段会不会先被用到，否则越界写会先把程序带崩，轮不到你种的回调。

只有 OOB read 时，oracle 的带宽就是泄露上限：一次缩略图最多回传"越界长度 × 每像素字节数"那么宽的窗口，读更远的地址要靠多次不同 stride 的扫描拼接，别指望一次读全。

失败分支：相邻块是 tcache/unsorted bin 时，写坏 chunk header 会被 `malloc_printerr` 先打断；改为收窄越界长度，只踩数据不踩 header，或把目标换到堆上更长命的回调表。

### 6. 实战节奏：先过工具，再最小化

`pngcheck` / `exiftool` / `ffprobe` 三件套先把"声明值 vs 实际值"打印出来，`binwalk` 看有没有嵌套容器；然后自写 Python 只改一个字段（IHDR 的 width，或某 chunk 的 length）重现崩溃。多数题不需要构造完整文件，一次识别出尺寸不匹配的字段就够了。

```bash
pngcheck -v chal.png                 # 逐 chunk：偏移、长度、CRC、IHDR 几何
exiftool chal.png                    # 元数据与解码结果对不上时先看这里
ffprobe -v error -show_streams -show_format chal.mp4
binwalk chal.png                     # PNG 里塞 ZIP / 第二份文件的常见套路
python3 -c "import struct;d=open('chal.png','rb').read();print(struct.unpack('>II',d[16:24]))"
```

转码类题目还多一层"中间格式"：`convert` 先把任意输入解成内部像素缓存（Q16 的 RGBA 之类），再缩放到目标尺寸；两步的尺寸取自不同结构体，是最容易漏掉的一处。跑最小化 harness 时记得关掉库的严格校验，才能复现题目里那份"被魔改过的宽容模式"。

失败分支：工具全报"正常"说明畸形在解码语义层（调色板索引、filter 类型、帧内 prediction），改用带 ASAN 的最小 harness 单步复现。

## 攻击链与解题流程

### Step 1：认出库与解析入口
**目的**：确定畸形文件进的是哪个库的哪个函数，拿到版本号与保护。
**命令**：`file chal.png`；`checksec ./svc`；`strings ./svc | grep -iE 'png|jpeg|gif|avcodec'`；`ldd ./svc`。
**失败分支**：全静态链接时用版本串定位（libpng 的 `1.6.x` 会出现在字符串表），再在 `malloc`/`memcpy` 下断点反推调用栈。

### Step 2：把文件拆成"头"和"负载"
**目的**：分清是头字段自相矛盾，还是负载长度与头不符。
**命令**：`xxd -l 96 chal.png`；`pngcheck -v chal.png`；或十几行 Python 打印每个 chunk 的 `(offset, length, type)` 三元组。
**失败分支**：chunk 链在第一个坏 CRC 处断掉时，先关掉 CRC 校验（libpng 的 `png_set_crc_action`）确认后面还有没有可解析内容。

### Step 3：复现并读出越界方向
**目的**：确认是读还是写、越界多远、踩到了谁。
**命令**：用 `-fsanitize=address -g` 重编译；gdb 里 `p $_siginfo._sifields._sigfault.si_addr`，再 `x/8gx` 看源/目的指针。
**失败分支**：崩溃落在向量化的 `memcpy` 里时，看长度寄存器与指针差，别被内联函数名误导成"库的 bug"。

### Step 4：把"尺寸差"变成可控原语
**目的**：让越界跨度由你控制，而不是固定偏移。
**命令**：对 `width`、`stride`、`channels`（或 BMP 的 `biBitCount`）做正交取值扫描，记录每次的写入终点。
**失败分支**：跨度只能固定时，改用多帧/多图叠加，把越界终点精确对到目标对象的字段上。

### Step 5：落到泄露或执行
**目的**：写侧覆盖函数指针/vtable 槽位；读侧先把地址回显出来。
**命令**：把目标地址写进 ops 表的 `draw`/`close` 项并触发回调；或让缩略图/转码结果带出越界字节。
**失败分支**：有 PIE 无泄露时，先读堆上 unsorted bin 残留的 libc 指针或 vtable 里的 PIE 指针，算完基址再做二次。

## 常见变体与绕过

- 只改 `bitDepth` / `colorType` 而不改尺寸：分配按新通道数，写入按旧值，得到通道数错位的稳定越界。
- 隔行（Adam7）图像：7 个 pass 各自算子图尺寸，最容易在 pass 边界上少分配、多写。
- 调色板索引越界（GIF、PNG 的 `PLTE`）：越界读被当成颜色查表，可把任意字节按像素回显。
- 多帧/多页（APNG、多页 TIFF、动画 GIF）：每帧复用缓冲区却不重算几何，第二帧开始越界。
- 转码路径（`convert`、`ffmpeg`）：先解成中间像素格式再缩放到目标尺寸，缩放器按旧尺寸读新缓冲。
- 分块解码（tiled TIFF、progressive JPEG）：tile 偏移与整图尺寸不一致，单个 tile 就能越界。

## 工具与脚本模板

第一段：复制一份合法 PNG，只替换 IHDR 的 width/height 并重算 CRC，用最小改动重现"分配小、写入大"。

    import struct, zlib
    d = bytearray(open('ok.png', 'rb').read())
    w, h = 0x8000, 0x8000                    # 各 2^15，×4 通道时乘积恰为 2^32 回绕成 0
    struct.pack_into('>II', d, 16, w, h)     # IHDR 数据从 offset 16 开始
    crc = zlib.crc32(bytes(d[12:29])) & 0xffffffff   # chunk type(4) + data(13)
    struct.pack_into('>I', d, 29, crc)
    open('bad.png', 'wb').write(d)

参数说明：offset 16 是 IHDR 的 width，12 是 chunk type 起点，29 是 CRC 字段；改高度同理，只需保住 CRC 正确以便走到解码函数。

改写要点：先确认目标库不会在 IHDR 之后立刻拒掉异常尺寸（libpng 会查宽高非零与上限），能过就先改 `colorType`/`bitDepth` 组合，再动尺寸；CRC 正确只是为了不被提前拦在 chunk 层。

第二段：一条 triage 流水线，先把"声明值 vs 实际值"摆出来。

    pngcheck -v bad.png; exiftool bad.png; identify -verbose bad.png 2>&1 | head
    ffprobe -v error -show_streams bad.mp4
    binwalk bad.png

`identify` 走的是 ImageMagick 自己的解码链，很多库级畸形只有它能触发；`ffprobe` 只读容器不解码，适合先看 box 结构，别指望它暴露像素层的问题。

第三段：ASAN harness，越界一发生就停，避免延迟到 `free` 才炸。

    gcc -g -fsanitize=address -o dec dec.c -lpng
    ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./dec bad.png
    # 报告里看 READ/WRITE of size N、越界起点，以及所属堆块的申请大小

要抓有符号溢出再加一遍 `-fsanitize=undefined`；ASAN 报 `heap-buffer-overflow` 时先读"0 bytes after a block of size N"，那个 N 就是分配侧算错的小尺寸。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 以为 `width*height` 必然溢出 | 64 位下乘积正常，越界没出现 | 先确认构建位宽与中间类型，只有 32 位中间量才回绕 |
| 忽略 stride 对齐 | 按 `width*bpp` 算出的长度小于实际写入 | 一律用 `((w*bpp+31)/32)*4` 复算，别用手写的 `w*bpp` |
| 把负 `biHeight` 当无符号 | 分配巨大直接失败，或行序完全反了 | 先取绝对值算尺寸，行序单独用符号位处理 |
| 只改文件长度不改 chunk 长度 | 解析器按旧长度读，越界点不在你以为的位置 | 同步改 `ChunkSize`/`data.size`，必要时重算 CRC |
| `pngcheck` 报错就判文件无效 | 题目要的恰恰是 CRC 错误那条路径 | 关掉 CRC 校验再解一次，看能走到哪一步 |
| 崩溃在 `free` 就以为没写点 | 实际是写坏了 chunk header，延迟到释放才炸 | 开 ASAN 或 `MALLOC_CHECK_`，定位首次坏块的写入者 |

## 进阶方向

- 从"畸形文件"走向"合法文件 + 极少量越界"：研究各库严格模式与容错开关（如 libpng 的 CRC 策略）的差异。
- progressive JPEG 的 scan 与系数缓冲：多个 scan 复用同一块内存，但各自声明的尺寸独立。
- 视频侧 `moov`/`stbl` 的样本表算术（stsc/stsz/stco），样本偏移可指向文件任意位置。
- 编解码器的 SIMD 边界处理：最后一行的向量化读写是"小越界"的高发区。
- 差分模糊测试：同一输入喂两个版本或两个库，自动定位被修掉的那处字段校验。

## 参考来源

1. W3C《PNG (Portable Network Graphics) Specification》 https://www.w3.org/TR/png/ 访问于 2026-12-10
2. W3C《GIF89a Specification》 https://www.w3.org/Graphics/GIF/spec-gif89a.txt 访问于 2026-12-10
3. RFC 2361《WAVE and AVI Codec Registries》 https://www.rfc-editor.org/rfc/rfc2361.txt 访问于 2026-12-10
4. libpng 官方站（源码与文档入口） https://www.libpng.org/pub/png/ 访问于 2026-12-10
5. FFmpeg 源码仓库 https://github.com/FFmpeg/FFmpeg 访问于 2026-12-10
6. ImageMagick 源码仓库 https://github.com/ImageMagick/ImageMagick 访问于 2026-12-10
