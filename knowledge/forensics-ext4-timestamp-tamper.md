---
title: "CTF Forensics - ext4 journal 与 inode 时间戳篡改"
categories: ["forensics"]
topics:
  - "ext4 inode 时间戳的 32 位秒 + extra 布局"
  - "ctime 的不可写性与 utimensat/statx 边界"
  - "debugfs set_inode_field 与 metadata_csum 校验"
  - "jbd2 日志旧副本与 e2fsck 的校验破绽"
  - "crtime、纳秒粒度与目录链的伪造死角"
signals:
  - "stat 的 %w（crtime）晚于 %z（ctime）"
  - "inode 时间戳纳秒部分恰为 0 或不是 1/HZ 的整数倍"
  - "e2fsck -fn 报 inode checksum does not match"
  - "jbd2 logdump 里的 inode 副本时间戳与磁盘现值不一致"
  - "文件 ctime 早于所属目录的 ctime/mtime"
  - "dumpe2fs 的 Last write time 早于任意文件 mtime"
  - "metadata_csum 开启却出现全零校验和"
  - "bigtime 未开启的文件系统里出现 2038 之后的时间"
load_when: "目标出现 inode 时间戳互相矛盾、crtime 与 ctime 倒置、journal 副本与磁盘现值不一致，需要判断是否用 debugfs 或裸块改了时间戳，以及取证方如何用 crtime、纳秒粒度、日志副本与 e2fsck 校验补洞时加载本文"
---

# CTF Forensics - ext4 journal 与 inode 时间戳篡改

> **适用版本**：e2fsprogs 1.45–1.47.x、Linux 内核 4.19–6.x 的 ext4；`metadata_csum` 自 e2fsprogs 1.43 起默认开启，`bigtime` 自内核 5.10 引入、e2fsprogs 1.47 起可创建，`statx` 的 `STATX_BTIME` 自内核 4.11 可用。
> **最后更新**：2026-12-14
> **覆盖**：ext4 inode 四个时间戳的存储布局、ctime 为何不可直接写、离线改值的三类前提与两种后遗症、jbd2 日志旧副本与 crtime/纳秒/目录链四组判据。
> **参考**：文末 8 条（内核 ext4 文档、debugfs(8)/dumpe2fs(8)/ext4(5) 手册、e2fsprogs 与 SleuthKit 工具等）。
> **边界**：本文只写「时间戳被改写」这一层；`forensics-ext4-journal` 负责 jbd2 日志的物理结构与事务回放细节，`misc-sleuthkit` 负责 `istat`/`icat`/`fls` 等 TSK 工具链的取证流程。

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

时间戳篡改的判据不是「时间看起来对不对」，而是「**哪些字段根本无法被普通系统调用写下这个值**」。先看矛盾，再谈手法。

| 现场现象 | 判读 | 下一步 |
|---|---|---|
| `stat -c %w`（crtime）晚于 `%z`（ctime） | 物理上不可能：创建早于任何修改 | 直接判时间戳被改，`debugfs stat` 复核 |
| 纳秒部分为 0 | 内核写 ctime 用粗粒度时钟，落 0 概率低 | 对照 HZ 与同目录其它文件 |
| 纳秒部分不是 1,000,000 的整数倍 | 手工填值/`debugfs` 写入 | `debugfs -R "stat <ino>"` 看 extra 字段 |
| `e2fsck -fn` 报 inode checksum 不匹配 | 裸 `dd` 改 inode 未重算 csum | `tune2fs -l` 看 `Checksum type` |
| `debugfs` 的 ctime 与 `ls -l --time=ctime` 不同 | 内核缓存未回写，或改的是镜像副本 | `sync`、`echo 3 > /proc/sys/vm/drop_caches` 后复核 |
| 文件 mtime 很旧但父目录 mtime 很新且无增删 | 目录项被动过（改名/重建） | `debugfs -R "ls -l <dir>"`、`fls` |
| 同批文件时间戳完全一致且纳秒相同 | 批量脚本「统一涂抹」的指纹 | 按目录统计时间戳分布 |
| `dumpe2fs -h` 的 Last write time 早于文件 mtime | 超级块与 inode 不同源 | 记录两者差值，差值即改值窗口 |
| 日志里存在同 inode 的旧时间戳副本 | jbd2 未清，改值被「第二个过去」抓住 | `debugfs -R "logdump -a"` 定点比对 |
| 挂载选项含 `relatime` 但 atime 长期不变 | 正常（relatime 只按条件更新） | 先看 `findmnt -o TARGET,OPTIONS` 再下结论 |

## 核心知识点

### inode 布局：160 字节窗口里的四个时间戳

ext4 的 inode 前 128 字节是 ext2 兼容区，后 32 字节是 ext4 扩展区（`i_extra_isize` 指定可用长度）。时间戳横跨两区：

| 偏移 | 字段 | 宽度 | 含义 |
|---|---|---|---|
| 8 | `i_atime` | 4 | 访问时间（秒，低 32 位） |
| 12 | `i_ctime` | 4 | 状态变更时间（秒，低 32 位） |
| 16 | `i_mtime` | 4 | 数据修改时间（秒，低 32 位） |
| 20 | `i_dtime` | 4 | 删除时间（仅已删 inode 有效） |
| 128 | `i_extra_isize` | 2 | 扩展区长度，通常 32 |
| 130 | `i_checksum_hi` | 2 | inode 校验和高 16 位 |
| 132 | `i_ctime_extra` | 4 | ctime 的纳秒 + epoch |
| 136 | `i_mtime_extra` | 4 | mtime 的纳秒 + epoch |
| 140 | `i_atime_extra` | 4 | atime 的纳秒 + epoch |
| 144 | `i_crtime` | 4 | 创建时间（秒，低 32 位） |
| 148 | `i_crtime_extra` | 4 | crtime 的纳秒 + epoch |
| 152 | `i_version_hi` | 4 | 版本号高位（少量场景使用） |

- `i_*_extra` 的位布局：**低 2 位是 epoch**，高 30 位是纳秒（`nsec = extra >> 2`）；组合后秒是 34 位，理论上可到 2446 年；
- 只有开了 `bigtime` 特性，epoch 位才被真正使用；未开时 epoch 恒为 0，2038 之后时间会回绕；
- 若文件系统用 `s_inode_size = 128` 创建（老 mke2fs），**根本没有扩展区**：没有纳秒、没有 crtime，伪造与检测的判据都同时变弱；
- `i_dtime` 只在已删 inode 上有意义，是恢复被删文件时判断「何时删」的唯一字段；
- `statx(2)` 的 `STATX_BTIME` 取自 `i_crtime`（内核 4.11 起），GNU `stat` 的 `%w` 就是它——这是整张表里**唯一没有任何系统调用能写**的字段。

### ctime 为什么改不了：VFS 只给两个可写槽

- `utimensat(2)`/`futimens(2)` 只能设 `atime` 与 `mtime`，`UTIME_OMIT` 表示保留原值；`ctime` 由内核在 inode 变更时置为当前时间，**没有对应的系统调用参数**；
- 任何元数据操作都会刷新 ctime：`chmod`、`chown`、`link`、`rename`、`setxattr`、`truncate` 都算；攻击者越想抹，ctime 越新；
- `touch -d`/`touch -r` 只改 mtime/atime，ctime 被推到「现在」，于是形成 `ctime > mtime` 的固定形态；
- 因此「把 ctime 改回旧时间」必须绕过 VFS：直接写裸块，或用 libext2fs（`debugfs`）离线写；
- 绕过 VFS 的代价：内核里还缓存着旧 inode，文件系统处于挂载状态时，内存副本可能回写覆盖，改完等于没改；
- 另一条边界：即使 ctime 被改，`i_crtime` 还在，`statx` 一读就出现「创建晚于修改」的倒置——这是最高性价比的检测点。

### 离线改值：debugfs 的三个前提与两个后遗症

- **前提一**：文件系统不能以读写方式挂载。要么 `umount`，要么对镜像副本操作（`dd` 出镜像再改）；`debugfs` 打开已挂载的 rw 文件系统会警告，改完可能被内核回写覆盖；
- **前提二**：jbd2 日志必须已回放干净。干净卸载后日志超级块的 `s_start = 0`；若日志里还有未提交事务，挂载时回放会把旧 inode 写回，改值白做；
- **前提三**：`metadata_csum` 开启时 inode 带校验和，`debugfs` 的写路径会重算低 16 位与 `i_checksum_hi`；裸 `dd` 不会，`e2fsck` 立刻报 `inode checksum does not match`；
- **后遗症一**：超级块的 `s_wtime`、`s_lastcheck`、`s_mtime` 不会跟着改，`dumpe2fs -h` 一比对就出现「Last write time 早于文件 mtime」；
- **后遗症二**：`i_crtime` 常被忘改，`statx`/`%w` 直接倒置；同理 `i_generation`、`i_version_hi` 也可能被顺手漏掉；
- 命令形态：`debugfs -w -R "set_inode_field <12> ctime @1700000000" /dev/sdX`，`@` 前缀表示 epoch 秒；`debugfs -R "stat <12>"` 是只读复核；
- 反向利用：取证方只需 `debugfs -R "stat"` 与 `statx` 两处取同一字段，不一致即说明有第三方写过。

### jbd2 里的旧副本：日志是时间戳的「第二个过去」

- jbd2 是 ext4 的元数据日志：先把 inode 块写进 journal 提交，再回写到最终位置；未清理的日志里存着**改之前的 inode 副本**；
- journal 超级块起始处 magic 为 `0xC03B3998`，`s_sequence` 是当前序号，`s_start` 是日志环的起点；`s_start = 0` 表示日志空；
- `debugfs -R "logdump -a"` 可按描述符块/数据块打印 journal 内容，`-i` 只显示 inode 块；定位到目标 inode 号即可读旧时间戳；
- 因此改值后若日志没清，旧时间戳仍在 journal 里；`e2fsck -fy` 或下一次挂载回放可能把它「复活」，表现为「改完过一阵又变回去」；
- 反向：取证方把 journal 里的旧值与 inode 现值对比，差一拍即证明改过；若同时 `metadata_csum` 开启，journal 块也有校验，手改 journal 会触发 `jbd2: Checksum failed` 并进 `dmesg`；
- 清理手法：`umount` 后 `debugfs -w -R "close"` 不做清理，真正清日志要 `e2fsck -fy` 或 `tune2fs -O ^has_journal`（后者痕迹更大，会改特性位）。

### 判据：crtime、纳秒粒度、单调性与目录链

- **crtime 锚**：`i_crtime` 没有任何系统调用可写，`stat -c %w`/`debugfs stat` 两处取到相同值才算可信；若 `%w` 为 `-` 说明 inode 没有扩展区，此锚失效；
- **纳秒粒度**：内核写 ctime 走 `current_time()` 的粗粒度时钟，纳秒部分是 1/HZ 秒的整数倍（HZ=1000 时即 1,000,000 的倍数）；出现 `123456789` 这类「好看的」纳秒值，基本可判人工；
- **单调性弱约束**：正常文件满足 `crtime ≤ mtime ≤ ctime`；`ctime < mtime` 需要解释，`crtime > ctime` 无法解释；
- **目录链**：新建/删除目录项会更新父目录的 mtime 与 ctime，因此「文件 mtime 很旧但父目录 mtime 很新」说明目录项被动过（改名、重建、`mv`）；
- **时间分布**：同批交付/解包的文件时间戳往往落在同一秒甚至同一纳秒，这是批量脚本的指纹；真实操作的时间戳呈长尾分布；
- **atime 的陷阱**：现代发行版默认 `relatime`，atime 只在「mtime/ctime 更新后」或「超过 24 小时」才写，atime 长期不变是正常的，不能当伪造证据；
- **应用层交叉**：文件系统时间戳只是其中一份，`journalctl`、应用日志、`/var/log/lastlog` 各自记录同一事件，改一处必然与另一处矛盾。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| 256 字节 inode（现代 `mke2fs` 默认） | 有扩展区，纳秒与 crtime 可用，判据齐全 | 2026 默认；老镜像可能仍是 128 字节 |
| 128 字节 inode | 无扩展区、无 crtime、无纳秒 | 罕见但存在，判据退化到秒级与日志副本（以版本窗口为准） |
| `metadata_csum`（e2fsprogs 1.43 起默认） | inode/journal 带校验和，裸改必被 `e2fsck` 抓 | 2026 普遍开启，`tune2fs -l` 的 `Checksum type` 可确认 |
| `bigtime`（内核 5.10 引入，e2fsprogs 1.47 支持） | 启用后 epoch 位生效，时间可到 2446 | 新文件系统逐步采用，是否默认取决于 `mke2fs.conf`（以版本窗口为准） |
| `statx` `STATX_BTIME`（内核 4.11+） | `%w` 可直接读到 crtime | 全发行版可用，是最硬的锚 |
| `debugfs`（e2fsprogs 1.47.x） | `set_inode_field` 支持 `@epoch`，写路径重算 csum | 行为稳定，2026 仍是改值主力 |
| `orphan_file` 特性（e2fsprogs 1.47 默认） | 影响已删 inode 的恢复路径 | 影响 `lsdel` 命中率（以版本窗口为准） |
| overlayfs/容器 | 上层文件的 ctime 是 copy-up 时间，mtime 从下层继承 | 会出现「ctime > mtime」的良性倒置，别误判 |

## 攻击链与解题流程

### Step 1

**目的**：只读取证，把 inode 的四个时间戳、扩展区与超级块信息一次性采全。

**命令**：

```bash
findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS / /var /home 2>/dev/null
stat -c '%n ino=%i size=%s btime=%w atime=%x mtime=%y ctime=%z' /etc/passwd /var/log/syslog
debugfs -R 'stat <'"$(stat -c %i /etc/passwd)"'>' /dev/sda1 2>/dev/null | head -n 30
dumpe2fs -h /dev/sda1 2>/dev/null | grep -Ei 'Last (mount|write|check)|Filesystem created|Checksum|Inode size|Filesystem features'
tune2fs -l /dev/sda1 2>/dev/null | grep -Ei 'checksum|bigtime|inode size'
```

**失败分支**：`debugfs` 对挂载中的设备只读打开会警告，`-w` 千万别加；`/dev/sda1` 名字按 `findmnt` 实际输出替换，LVM 下是 `/dev/mapper/*`；`%w` 显示 `-` 说明没有 crtime，退到 journal 与目录链判据；权限不足时用 `sudo` 或对镜像副本操作。

### Step 2

**目的**：把「时间看起来旧」判成「不可能成立」，先锁定矛盾再找手法。

**命令**：

```bash
python3 - <<'PY'
import os, time
for p in ['/etc/passwd', '/var/log/syslog', '/root/.bash_history']:
    st = os.stat(p)
    print(p)
    for name in ('st_atime_ns', 'st_mtime_ns', 'st_ctime_ns'):
        ns = getattr(st, name)
        print(f'  {name:12s} {ns} nsec={ns % 10**9:09d} 对齐1ms={"是" if (ns % 10**9) % 10**6 == 0 else "否"}')
PY
```

**失败分支**：`os.stat` 不给 crtime（Python 没有 `st_birthtime_ns` 的 Linux 实现），必须用 `stat -c %w` 或 `statx`；`tmpfs`/`overlay` 上纳秒粒度不同，1ms 对齐判据不成立；容器里看到的是 overlay 元数据，需退到宿主层复核。

### Step 3

**目的**：在镜像副本上演示离线改值，落实「哪些字段必须一起改」。

**命令**：

```bash
mkdir -p /tmp/ext4-lab && cd /tmp/ext4-lab
# 用镜像副本，绝不直接改生产设备
cp --sparse=always /dev/sda1 disk.img 2>/dev/null || dd if=/dev/sda1 of=disk.img bs=1M status=progress
e2fsck -fn disk.img
debugfs -R 'stat <'"$(debugfs -R 'stat /etc/passwd' disk.img 2>/dev/null | head -1 | sed 's/Inode: //;s/ .*//')"'>' disk.img 2>/dev/null | head -n 20
# 只改 ctime，观察 crtime 是否被漏掉
debugfs -w -R 'set_inode_field /etc/passwd ctime @1700000000' disk.img
debugfs -R 'stat /etc/passwd' disk.img 2>/dev/null | grep -Ei 'ctime|crtime|mtime'
e2fsck -fn disk.img ; echo "fsck rc=$?"
```

**失败分支**：`debugfs` 报 `Filesystem checksum incorrect` 说明改前 csum 已坏，先 `e2fsck -fy` 修；`set_inode_field` 不接受 `@` 的旧版本改用 `-d '2023-11-14 22:13:20'` 形式；镜像在挂载点上时就别改，`findmnt` 确认后才动手。

### Step 4

**目的**：验证改值是否「自洽」——csum、crtime、超级块三项必须同时过。

**命令**：

```bash
e2fsck -fn disk.img ; echo "rc=$?"
dumpe2fs -h disk.img 2>/dev/null | grep -Ei 'Last write time|Last checked|Filesystem created'
debugfs -R 'stat /etc/passwd' disk.img 2>/dev/null | grep -Ei 'ctime|crtime|mtime|checksum'
debugfs -R 'logdump -a' disk.img 2>/dev/null | grep -A2 -B2 '1700000000' | head -n 20
```

**失败分支**：`e2fsck -fn` 报 csum 错说明写路径没重算（换用 `debugfs` 而不是 `dd`）；`logdump` 找不到旧值可能日志已被清（`s_start=0`），此时只能靠 crtime 与超级块；`dumpe2fs` 的 `Last write time` 未变属正常，正好当「改过」的物证。

### Step 5

**目的**：取证方在四组独立证据上重建改值窗口，并给出先后序。

**命令**：

```bash
debugfs -R 'logdump -a' /dev/sda1 2>/dev/null | grep -E 'Inode [0-9]+|ctime' | head -n 40
fls -m / -r -p /dev/sda1 2>/dev/null | grep -E 'passwd|shadow' | head
istat /dev/sda1 "$(icat /dev/sda1 2>/dev/null >/dev/null; echo 12)" 2>/dev/null | head -n 30
journalctl --since '-1 day' -o short-iso | grep -Ei 'passwd|shadow|chmod|chown' | head
findmnt -o TARGET,OPTIONS / ; cat /proc/mounts | grep -E 'relatime|noatime'
```

**失败分支**：TSK 不认 `metadata_csum` 的某些新特性时会报版本过旧，改用较新 `sleuthkit` 或 `debugfs`；journal 已被清且无备份时退到「crtime + 超级块 + 应用日志」三源；`overlayfs` 上文件系统层与上层语义不同，需 `mount` 出 lower 层再看。

## 常见变体与绕过

1. **只改 mtime**：`touch -d` 把 mtime 改旧，ctime 被推到当下，形成 `ctime > mtime`；最常见也最容易被 `stat` 抓住。
2. **`debugfs` 改 SI 全部时间**：atime/ctime/mtime 一起改，但忘了 `i_crtime`，`%w` 一读就倒置。
3. **裸 `dd` 改 inode**：结构对了但 csum 没重算，`e2fsck -fn` 直接报错，`dmesg` 也可能出现 `EXT4-fs error`。
4. **改完立刻 `e2fsck -fy`**：csum 被修好，但 `e2fsck` 会更新超级块的 `Last checked` 与 `s_state`，改值窗口暴露在超级块里。
5. **关 `metadata_csum` 再改**：`tune2fs -O ^metadata_csum` 是特征极强的操作，特性位变化无法掩饰，且会影响全盘 inode。
6. **`touch -r` 从参照文件拷贝时间**：目标与参照文件的 mtime/atime 完全一致（含纳秒），这是「同源」的强指纹。
7. **`tar` 解包保留时间**：`tar -xp` 会写回 mtime/atime，但 `i_crtime` 是解包时刻，且 tar 的 `--mtime` 会出现在命令行历史里。
8. **`cp -a` 造新文件**：crtime 新、mtime 旧，最典型的倒置形态；`cp` 不改 ctime 是不可能的，因为创建本身就会写。
9. **回拨系统时钟再写**：`date -s` 会让所有日志一起回退，代价极大；`systemd-timesyncd`/`chronyd` 会拉回并在 journal 留记录。
10. **在容器/overlay 里改**：宿主看到的是上层文件的 mtime，ctime 是 copy-up 时间；判据要按 overlay 语义读，别把良性倒置当伪造。

## 工具与脚本模板

| 工具 | 用途 | 关键参数与字段 |
|---|---|---|
| `stat` | 四时间戳（含 crtime） | `-c '%w %x %y %z'`、`--time-style=full-iso` |
| `statx`/`stat -c %W` | 直接读 `STATX_BTIME` | 内核 4.11+ |
| `debugfs` | 读写 inode 字段 | `-R "stat <ino>"`、`-w -R "set_inode_field ..."`、`logdump -a` |
| `dumpe2fs` | 超级块与特性位 | `-h`、`grep -Ei 'Last write|features'` |
| `tune2fs` | 查看/改特性位 | `-l`、`-O ^metadata_csum`（慎用） |
| `e2fsck` | 只读校验 | `-fn`、`-fy`（写） |
| `findmnt` / `mount` | 挂载选项与设备 | `-o TARGET,SOURCE,OPTIONS` |
| `fls` / `istat` / `icat` | TSK 旁路读取 | `-m`、`-r`、`-p` |
| `debugfs logdump` | journal 旧副本 | `-a`、`-i` |
| `xxd` / `dd` | 裸块定位与复现 | `-s`、`bs=4096`、`conv=notrunc` |
| `journalctl` | 应用层交叉 | `--since`、`-o short-iso` |
| `hwclock` / `timedatectl` | 时钟回拨痕迹 | `timedatectl`、`chronyc tracking` |

只读脚本：遍历目录，按「crtime 与 ctime 倒置 / 纳秒不对齐 / 时间戳未来 / 同批同纳秒」四类标记可疑文件。

```python
#!/usr/bin/env python3
# 只读：扫目录找时间戳异常，不做任何写操作
import os
import sys
import time

JIFFY_NS = 1_000_000          # 假设 HZ=1000，粗粒度时钟的纳秒粒度


def ns(v):
    return int(v)


def main(root):
    now = time.time_ns()
    seen = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                st = os.stat(path, follow_symlinks=False)
            except OSError:
                continue
            flags = []
            if st.st_ctime_ns < st.st_mtime_ns - 10**9:
                flags.append("ctime 早于 mtime")
            if st.st_mtime_ns > now + 10**9:
                flags.append("mtime 在未来")
            if st.st_ctime_ns % JIFFY_NS:
                flags.append("ctime 纳秒未对齐 1ms")
            key = (st.st_mtime_ns, st.st_ctime_ns)
            if key in seen:
                flags.append(f"与 {seen[key]} 时间戳完全相同")
            else:
                seen[key] = path
            if flags:
                print(f"{path}\n    mtime={st.st_mtime_ns} ctime={st.st_ctime_ns} -> {'; '.join(flags)}")
    print("提示：crtime 需用 stat -c %w 或 statx 读取，Python 的 os.stat 在 Linux 上不提供")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 用 `ls -l` 的 mtime 当全部时间 | 只看到 mtime，ctime 与 crtime 全被藏起来 | `stat -c '%w %x %y %z'` 四件套 |
| 认为 `touch` 能改 ctime | 改完 ctime 反而更新 | `stat -c %z` 与 `%y` 对比，必然 `ctime ≥ mtime` |
| 把 relatime 的旧 atime 当伪造 | atime 长期不变属正常 | 先看 `findmnt -o OPTIONS` 是否含 `relatime` |
| 在挂载中的设备上 `debugfs -w` | 改完重启即还原 | 改完 `sync; echo 3 > /proc/sys/vm/drop_caches` 再复核 |
| 只看 inode 不看超级块 | csum 过了但 `Last write time` 对不上 | `dumpe2fs -h` 的四个时间逐项比 |
| 忘记 journal 副本 | 现值改对了，旧值仍在 journal | `debugfs -R 'logdump -a'` 定点搜 inode |
| 把 overlay 的 copy-up 当伪造 | ctime 远新于 mtime | `findmnt -T <path>` 看是否 overlay，再退到 lower 层 |
| 128 字节 inode 上找 crtime | `%w` 显示 `-`，不是被删而是没有 | `dumpe2fs -h` 看 `Inode size` 与 `i_extra_isize` |

## 进阶方向

- `bigtime` 开启后 epoch 位的实际使用情况与 2038 回绕的可利用性（未验证）。
- `i_version_hi` 是否在所有内核配置下都维护，能否作为第二个单调锚（未验证）。
- `orphan_file` 特性对 `debugfs lsdel` 恢复率的影响（未验证，e2fsprogs 1.47 起默认）。
- `e2fsck` 修复 csum 时写入的 `s_lastcheck` 粒度能否反推改值时刻（未验证）。
- 容器 overlay 上层删除文件后，lower 层 inode 时间戳是否仍可作证据（未验证）。

## 参考来源

- [Kernel documentation: ext4 Filesystem](https://docs.kernel.org/filesystems/ext4/index.html) （访问于 2026-12-14）
- [Kernel documentation: ext4 Inodes](https://docs.kernel.org/filesystems/ext4/inodes.html) （访问于 2026-12-14）
- [debugfs(8) - Linux man page](https://man7.org/linux/man-pages/man8/debugfs.8.html) （访问于 2026-12-14）
- [dumpe2fs(8) - Linux man page](https://man7.org/linux/man-pages/man8/dumpe2fs.8.html) （访问于 2026-12-14）
- [ext4(5) - Linux man page](https://man7.org/linux/man-pages/man5/ext4.5.html) （访问于 2026-12-14）
- [statx(2) - Linux man page](https://man7.org/linux/man-pages/man2/statx.2.html) （访问于 2026-12-14）
- [e2fsprogs 项目主页](https://e2fsprogs.sourceforge.net/) （访问于 2026-12-14）
- [SleuthKit: istat 手册](https://www.sleuthkit.org/sleuthkit/man/istat.html) （访问于 2026-12-14）
