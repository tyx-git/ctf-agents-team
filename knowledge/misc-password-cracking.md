---
title: CTF Misc - 密码破解实战
categories:
  - misc
topics:
  - hashcat
  - John
  - 哈希识别
  - 字典与规则
  - 掩码
  - 文档密码
signals:
  - hash
  - NTLM
  - shadow
  - zip
  - 密码
load_when: 拿到哈希/加密文档/压缩包密码，需要离线破解或爆破时。
---

# CTF Misc - 密码破解实战

> **适用版本**: hashcat 6.2+/7.x、John the Ripper jumbo（bleeding）、hcxtools 6.x、hashcat-utils 1.9
> **最后更新**: 2026-12-14
> **覆盖**: 哈希识别与模式编号、字典/规则/掩码/组合/PRINCE、Kerberos 13100、WPA 22000、文档与压缩包提取、GPU 调参与成本判断
> **参考**: hashcat 文档、hashcat-utils、John jumbo、SecLists、hcxtools
> **边界**: 哈希构造与碰撞攻击见 `knowledge/crypto-classic-hash.md`，Kerberos 票据获取与利用见 `knowledge/active-directory.md`

## Table of Contents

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

- `hash:salt` 形式、`$1$`/`$2y$`/`$6$` 前缀。
- `NTDS.dit`、`SAM`、`/etc/shadow`。
- 加密 ZIP/PDF/Office/7z。
- 握手包 `.cap`/`.hc22000`。

### 5 分钟检查清单

```bash
hashid 'hash'          # 或 hash-identifier
hashcat --example-hashes | grep -i ntlm
john --list=formats | head
```

### 现象与推断

| 前缀/格式 | 类型 | hashcat |
| --- | --- | --- |
| 32 hex | MD5/NTLM | 0 / 1000 |
| `$1$` | md5crypt | 500 |
| `$2y$` | bcrypt | 3200 |
| `$6$` | sha512crypt | 1800 |
| `$krb5tgs$` | Kerberoast | 13100 |
| `$krb5asrep$` | AS-REP | 18200 |
| `WPA*02` | WPA | 22000 |

## 核心知识点

### 1. hashcat 基础

```bash
hashcat -m 0 -a 0 hash.txt rockyou.txt          # 字典
hashcat -m 1000 -a 3 hash.txt ?a?a?a?a?a?a      # 掩码
hashcat -m 1800 -a 0 hash.txt rockyou.txt -r rules/best64.rule
hashcat -m 13100 -a 0 spn.txt rockyou.txt
```

常用参数：`-O`（优化内核）、`-w 4`（工作负载）、`--show`、`--username`、`-o out`。

### 2. 攻击模式

| 模式 | 含义 | 场景 |
| --- | --- | --- |
| 0 | 字典 | 常见密码 |
| 1 | 组合 | 两词拼接 |
| 3 | 掩码 | 已知长度/字符集 |
| 6/7 | 字典+掩码 | 密码+年份 |
| 9 | 关联 | 用户名=密码 |

### 3. 规则

```bash
# best64
hashcat -m 1000 hashes.txt rockyou.txt -r rules/best64.rule
# OneRuleToRuleThemAll
hashcat -m 1000 hashes.txt rockyou.txt -r OneRuleToRuleThemAll.rule
```

常见变换：首字母大写、尾部加数字/符号、leet（`a→@`）。

### 4. 掩码与定制

```bash
# 8 位小写+数字
hashcat -m 1000 h.txt -a 3 ?l?l?l?l?d?d?d?d
# 已知前缀
hashcat -m 1000 h.txt -a 3 'flag?d?d?d?d'
```

字符集：`?l` 小写、`?u` 大写、`?d` 数字、`?s` 符号、`?a` 全部。

### 5. 文档/压缩包

```bash
zip2john secret.zip > zip.hash
john zip.hash --wordlist=rockyou.txt

rar2john secret.rar > rar.hash
7z2john secret.7z > 7z.hash
pdf2john secret.pdf > pdf.hash
office2john secret.docx > office.hash
ssh2john id_rsa > ssh.hash
keepass2john db.kdbx > keepass.hash
```

hashcat 对应模式：ZIP `17200/17210/17220/17225/17230`，RAR `12500/13000`，7z `11600`，PDF `10500/10700`，Office `9400/9500/9600`，SSH `22921/22931`，KeePass `13400`。

### 6. 系统哈希

```bash
# Linux shadow
unshadow /etc/passwd /etc/shadow > shadow.txt
john shadow.txt --wordlist=rockyou.txt

# Windows SAM/NTDS
impacket-secretsdump -sam SAM -system SYSTEM LOCAL
hashcat -m 1000 ntlm.txt rockyou.txt
```

### 7. Kerberos / WPA

```bash
hashcat -m 13100 tgs.txt rockyou.txt
hashcat -m 18200 asrep.txt rockyou.txt
hcxpcapngtool -o wpa.hc22000 capture.pcapng
hashcat -m 22000 wpa.hc22000 rockyou.txt
```

### 8. 性能与策略

- GPU 优先；CPU 用 `--backend-ignore-opencl` 调。
- 大字典先 `--stdout` 去重/裁剪。
- 先规则后掩码，按概率排序。
- 分布式：`--brain`/`hashcat-utils`。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（哈希格式与 KDF 成本参数的数学性质、各格式的盐与迭代定义）｜L2 实现/库层（hashcat 6.2.6 与 7.x、John jumbo、`*2john` 脚本、Python `crypt`/`passlib`）｜L3 工具/环境层（GPU 驱动与 OpenCL 运行时、容器内设备透传、系统哈希导出方式、平台认证策略）｜L4 题型/出题层（给哈希让你跑字典，还是给成本参数让你判断「值不值得爆」）。L1 决定「能不能爆」，L3 决定「跑多快」，L4 决定「要不要爆」。
- **L1｜哈希格式与模式编号**：仍然成立。`-m 0/1000/1800/3200/22000` 这套编号是 hashcat 对外最稳定的接口，从 6.2.6（2022-12）到 7.0.0（2025-08）没有重排；`$krb5tgs$` 13100、`$krb5asrep$` 18200、`WPA*02` 22000 也照旧，所以正文那张「前缀到模式」的对照表可以直接用，识别环节不必依赖 `hashid` 的版本。
- **L1｜KDF 成本参数决定可行性**：仍然成立。bcrypt 的 cost、scrypt 的 N/r/p、argon2 的 m/t/p、sha512crypt 的 rounds 是算法层的硬约束，与显卡型号无关：bcrypt cost 12 在单卡上的速度量级只有每秒几千，而 NTLM 是每秒百亿级，正文「bcrypt 慢，小字典加规则别硬爆」这条策略在任何版本都成立，改工具救不了数量级差。
- **L2｜hashcat 7.0.0 的重构**：条件可用。2025-08 的 7.0.0 是两年多来第一个大版本，重写了多个后端与内核组件，`-m/-a/-r/-O/-w/--show` 这些日常参数语义未变，但 `--backend-ignore-opencl` 一类后端开关与部分内核的可用性要按 release notes 复验；生产脚本建议先 `hashcat --version` 再决定是否沿用 6.2.x 的调参经验。
- **L2｜John jumbo 与 `*2john` 脚本**：条件可用。稳定版 `1.9.0-jumbo-1` 停在 2019，实际功能都在 bleeding-jumbo 滚动分支里，`zip2john`/`office2john`/`keepass2john` 对新格式（AES 加密的 ZIP、KeePass 4.x 库）的支持只体现在 bleeding 上；用发行版打包的 john 处理 2023 年后的文档密码，先 `john --list=formats | grep -i zip` 确认格式在不在。
- **L2｜Python 3.13 移除 `crypt` 模块**：已失效。2024-10 的 3.13 删掉 `crypt`，依赖 `crypt.crypt()` 校验 `$1$`/`$5$`/`$6$` 的脚本与 `passlib 1.7.4` 在 3.13 上会直接报错；正文里靠 `unshadow` 再交给 john 的链路不受影响，但自写的「读 shadow 自己验」脚本要换成 `hashlib.scrypt` 或 `bcrypt` 包，别在题目容器里赌系统 Python 版本。
- **L2｜文档密码的格式分代**：条件可用。Office 2007 的 RC4/AES 与 2013 之后的 AES-SHA512 对应不同模式（9400/9500/9600），PDF 1.1–1.3 与 1.7 也是不同模式（10500/10700），用错模式 hashcat 会一直「跑完无结果」；判据是先 `file` 看容器版本、再用 `*2john` 输出的 `$office$*2013*` 一类头部反查模式，而不是靠后缀名猜。
- **L3｜GPU 运行时与驱动**：窗口收窄。hashcat 的性能完全取决于 OpenCL/CUDA 后端能否枚举到设备，容器里没做设备透传时会静默退回 CPU，速度差两个数量级；2025 年后的新架构显卡还要求较新的驱动与 runtime，老发行版自带的 pocl 常常加载失败，开跑前先 `hashcat -I` 确认设备与后端，再谈 `-w` 调档。
- **L3｜NTLM 的长期可用性**：条件可用。微软已把 NTLM 列入弃用路线（具体时间表以官方公告为准），真实域环境在 2024 年后逐步收紧，但 CTF 里 `secretsdump` 导出的 SAM/NTDS 仍然是 `-m 1000` 的主场，`--username` 与 `NTDS.dit` 的 `user:rid:lm:nt:::` 布局都没变；这条只在「模拟真实企业环境」的题里需要额外考虑 Kerberos 优先。
- **L3｜字典与规则的分发**：仍然成立。rockyou 与 SecLists 的路径、`best64.rule` 与 `OneRuleToRuleThemAll.rule` 的位置在 Kali/Ubuntu 打包里几年没变，`-r` 直接引用即可；要注意 2024 年后部分发行版把 hashcat 规则拆到独立包，容器里 `rules/` 目录为空时不是命令写错，补装规则包或从源码目录拷一份。
- **L4｜题型重心迁移**：窗口收窄。2019 年前后的密码题多是「给 md5 跑 rockyou」，2023 年后更常见的是三种：给高成本哈希考「判断不可能爆」、给自定义 KDF 考「读懂盐与迭代再写脚本」、以及和取证题结合（从镜像里抠 SAM、从浏览器配置里抠加密密码）；纯字典题比重下降，先看成本再选武器比无脑开跑更重要。
- **验证**：`hashcat -I` 确认后端与设备、`hashcat --version` 确认大版本，再 `hashid -m '<hash>'` 与 `hashcat --example-hashes | grep -i -E "ntlm|bcrypt"` 对齐模式编号；最后用 `hashcat -m <mode> hash.txt --show` 与 `john --show hash.txt` 双向确认已破结果，两边都能读出明文才说明哈希文件与模式匹配正确。

## 攻击链与解题流程

### Step 1：识别哈希并定模式

**前置条件**：拿到一段哈希、一个加密文档或一个握手包，但不知道类型与模式编号。

**命令**：

```bash
hashid -m '$2y$10$...'                       # 给出候选 + hashcat -m
hashcat --example-hashes | grep -i -A2 bcrypt
python - <<'PY'
import re
h = open('hash.txt').read().strip()
prefix = {'$1$':500,'$2y$':3200,'$5$':7400,'$6$':1800,'$krb5tgs$':13100,
          '$krb5asrep$':18200,'$pkzip2$':17200,'$7z$':11600,'$office$':9600}
print([ (p,m) for p,m in prefix.items() if h.startswith(p) ] or len(h))
PY
```

**预期输出**：`hashid` 打印 2–3 个候选模式；自定义前缀脚本直接给出 `-m`；bcrypt 例子输出 cost 参数。得到「模式 + 成本参数」这一对信息。

**失败分支**：① `hashid` 给多个候选 → 用 `--example-hashes` 对比长度与字符集，逐个数验证，别猜；② 是「32 位 hex」这类 MD5/NTLM 歧义 → 看来源：`SAM`/`NTDS.dit` 里是 NTLM（1000），网页库常见 MD5（0）；③ 完全没有前缀 → 先 `file` 看容器类型，再用对应 `*2john` 提取出带前缀的行。

### Step 2：字典与规则先行

**前置条件**：模式已定，且哈希成本允许暴力（NTLM/MD5 级别）。

**命令**：

```bash
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r rules/best64.rule -O -w 3
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r OneRuleToRuleThemAll.rule --stdout | head
printf 'c $1 $2\nsa@\nl\nu\n' > my.rule          # 首字母大写 + 尾部加 1/2 + a→@
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r my.rule
```

规则语法最小集：`:` 原样、`l`/`u`/`c` 大小写、`$X` 尾部追加、`^X` 头部插入、`sa` 把 a 换成 @、`@x` 删除字符 x、`T0` 切换大小写、`<<N` 删前 N 个字符。PRINCE 用 hashcat-utils 的 `pp64.bin` 生成候选再管道进来：

```bash
pp64.bin --pw-min=6 words.txt | hashcat -m 1000 -a 0 ntlm.txt --stdin
```

**预期输出**：`--stdout` 能看到规则展开后的候选（用来检查规则是否写对）；正式跑时 `--status --status-timer=10` 有进度与速率。

**失败分支**：① 规则包缺失（`rules/` 空）→ 从 hashcat 源码或 `hashcat-utils` 拷一份；② `pp64.bin` 未安装 → 用 `-a 1` 组合或 `-g` 随机规则替代；③ 速度极低 → 先确认不是走 CPU（`hashcat -I`），再谈规则。

### Step 3：掩码、组合与混合

**前置条件**：字典跑完无结果，但知道密码长度或结构（题目提示、策略、常见格式）。

**命令**：

```bash
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?d?d?s'      # 8 位结构
hashcat -m 1000 -a 3 ntlm.txt -1 '?l?d' 'flag?1?1?1?1'
hashcat -m 1000 -a 6 ntlm.txt rockyou.txt '?d?d?d?d'   # 字典 + 4 位数字
hashcat -m 1000 -a 7 ntlm.txt '?d?d' rockyou.txt       # 2 位数字 + 字典
hashcat -m 1000 -a 3 ntlm.txt --increment --increment-min=6 '?a?a?a?a?a?a?a?a'
```

**预期输出**：`-a 3` 的 keyspace 与速率相乘可估时间（`hashcat` 启动时打印 `Time.Started`/`Time.Estimated`）；`--increment` 会从小到大逐长度跑。

**失败分支**：① keyspace 爆炸（`?a` 十位以上）→ 缩小字符集或改 `-a 6/7`；② `-O` 报「密码过长」→ 优化内核上限 31 字符，去掉 `-O` 或截断；③ 混合模式参数顺序反了 → `-a 6` 是「字典在前、掩码在后」，`-a 7` 相反，用 `--stdout` 验证输出形状。

### Step 4：Kerberos、WPA 与文档压缩包

**前置条件**：哈希不是普通口令哈希，而是票据、握手或加密容器。

**命令**：

```bash
# Kerberos：RC4 票据 13100、etype17/18 分别 19600/19700、AS-REP 18200
hashcat -m 13100 tgs_rc4.txt rockyou.txt
hashcat -m 19700 tgs_aes256.txt rockyou.txt
# WPA：抓包 -> hc22000 -> 22000
hcxdumptool -i wlan0 -w dump.pcapng --enable_status=3
hcxpcapngtool -o wpa.hc22000 dump.pcapng
hashcat -m 22000 wpa.hc22000 rockyou.txt
# 压缩包/文档：先提取成 john 格式，再决定用 john 还是转 hashcat
zip2john secret.zip > zip.hash && john zip.hash --wordlist=rockyou.txt
7z2john.pl secret.7z > 7z.hash && john 7z.hash --wordlist=rockyou.txt
pdf2john.pl secret.pdf > pdf.hash && john pdf.hash --wordlist=rockyou.txt
```

**预期输出**：`zip2john` 输出以 `$pkzip2$` 开头的单行；`hcxpcapngtool` 输出 `WPA*02*...`；`hashcat` 破解成功后 `--show` 打印 `hash:明文`。

**失败分支**：① `zip2john` 报「not a zip file」→ 文件其实是 7z/RAR，换对应脚本；② WPA 跑完不中 → 握手不完整（缺 4 次握手中的任意一次）或 PMKID-only 抓包，先 `hcxpcapngtool` 看 `EAPOL` 计数；③ Kerberos 票据 etype 不是 23 → 13100 不适用，按 `$krb5tgs$17$`/`18$` 换 19600/19700。

### Step 5：验证结果并调参

**前置条件**：已有破解输出或需要提升速度。

**命令**：

```bash
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
hashcat -I                                     # 设备与后端
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -O -w 4 -n 32 -u 1024
john --show zip.hash
```

`-n/--kernel-accel` 与 `-u/--kernel-loops` 是性能主旋钮：`-n` 增大并行度、`-u` 增大单次迭代，二者与 `-w` 组合调；显存不足时先降 `-n` 再降 `-w`。`--show` 与 `--left` 能确认「哪些已破、哪些还没」。

**预期输出**：`--show` 逐行 `hash:明文`；`--left` 只剩未破条目；`hashcat -I` 列出 GPU 型号与 OpenCL/CUDA 版本，速率符合该卡量级。

**失败分支**：① `--show` 为空但破解时提示已恢复 → potfile 路径不同，用 `--potfile-path` 指定；② 设备列表只有 CPU → 容器没透传 `/dev/dri` 或驱动缺失；③ 换机器后速度骤降 → `-O` 与 `-w` 的档位要按新卡重调，不要照搬。

## 常见变体与绕过

- **加盐**：hashcat 哈希文件里带 salt。
- **双哈希**：`md5(md5(pass))` 用模式 0 + 二次。
- **中文/特殊字符**：编码 UTF-8，掩码用 `?b`。
- **长密码**：规则/组合，不要纯掩码。
- **bcrypt 慢**：小字典 + 规则，别硬爆。
- **WPA**：先抓有效握手（含 4 次握手）。
- **自定义 KDF**：题目给 `sha256(salt+pass)` 的伪代码时，用模式 1400 + `--hex-salt`，或写 Python 直接验。
- **多哈希合并**：同模式的哈希放一个文件，`hashcat` 一次跑完，比逐条快。
- **已知部分密码**：`--increment` + 前缀掩码（`flag?d?d?d`）。
- **rule 与 mask 混用**：`-a 6` 的字典侧仍可用 `-r`，规则先作用于字典再拼掩码。
- **空密码/默认口令**：先用 `--stdin` 灌 `admin/root/123456` 几个词，比大字典快。
- **哈希带不可打印字符**：用 `--hex-wordlist` 或 `--hex-charset` 避免 shell 转义问题。

## 工具与脚本模板

- **hashcat**：主力，`-m` 模式、`-a` 攻击模式、`-r` 规则。
- **hashcat-utils**：`pp64.bin`（PRINCE）、`cap2hccapx`、`combinator.bin`。
- **John the Ripper jumbo**：`*2john` 生态与 `--format` 自动识别。
- **hashid / hash-identifier**：前缀识别。
- **hcxdumptool / hcxpcapngtool**：WPA 抓包与转 22000。
- **impacket**：`secretsdump` 导出 SAM/NTDS。
- **unshadow**：合并 passwd/shadow。
- **kwprocessor / princeprocessor**：候选生成。
- **SecLists / rockyou**：字典。
- **statsgen / maskgen**：从已有密码统计掩码结构。
- **hydra / medusa**：在线爆破（CTF 少用，注意授权）。
- **potfile 管理**：`--potfile-path`、`--show`、`--left`。

### 字典 + 规则

```bash
hashcat -m 1000 -a 0 ntlm.txt /usr/share/wordlists/rockyou.txt \
  -r /usr/share/hashcat/rules/best64.rule -O -w 3
```

### 掩码

```bash
hashcat -m 0 -a 3 md5.txt '?u?l?l?l?l?d?d?s'
```

### 组合

```bash
hashcat -m 1000 -a 1 ntlm.txt words1.txt words2.txt
```

### John

```bash
john --format=NT hashes.txt --wordlist=rockyou.txt
john --show hashes.txt
```

### 7z/zip

```bash
7z2john.py secret.7z > h.txt
john h.txt --wordlist=rockyou.txt
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 模式选错 | 跑完无结果 | `hashid -m` 确认 |
| 哈希带用户名 | 解析失败 | `--username` |
| 编码问题 | 中文密码不中 | 确认 UTF-8 |
| 掩码长度错 | 空间爆炸 | 用已知长度 |
| GPU 内存不足 | 报错 | 降 `-w`/`-O` |
| 握手无效 | 破解无意义 | 校验 4 次握手 |
| `-O` 后密码截断 | 长密码跑不出 | 去掉 `-O` 或确认上限 31 |
| `-a 6/7` 顺序反 | 输出形状不对 | `-a 6` 字典在前、`-a 7` 掩码在前 |
| 规则文件路径错 | 静默无效果 | `--stdout` 验证规则生效 |
| potfile 混用 | `--show` 为空 | 显式 `--potfile-path` |

## 进阶方向

- 规则自动生成（`kwprocessor`）。
- 概率上下文无关文法（PCFG）。
- 彩虹表与预计算。
- 分布式破解集群。

## 参考来源

- [hashcat](https://hashcat.net/hashcat/) — 访问于 2026-12-14
- [hashcat 示例哈希](https://hashcat.net/wiki/doku.php?id=example_hashes) — 访问于 2026-12-14
- [hashcat Wiki: Rule-based Attack](https://hashcat.net/wiki/doku.php?id=rule_based_attack) — 访问于 2026-12-14
- [John the Ripper jumbo](https://github.com/openwall/john) — 访问于 2026-12-14
- [hashcat-utils](https://github.com/hashcat/hashcat-utils) — 访问于 2026-12-14
- [SecLists](https://github.com/danielmiessler/SecLists) — 访问于 2026-12-14
- [hcxtools](https://github.com/ZerBea/hcxtools) — 访问于 2026-12-14
- [Kerberoasting 与 hashcat 13100](https://hashcat.net/wiki/doku.php?id=example_hashes) — 访问于 2026-12-14
- [impacket secretsdump](https://github.com/fortra/impacket) — 访问于 2026-12-14
- [hashcat 使用教程](https://www.cnblogs.com/Junglezt/p/16044372.html) — 访问于 2026-12-14
