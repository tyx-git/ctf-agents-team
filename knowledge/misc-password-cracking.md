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

> **适用版本**: hashcat 6.2+、John the Ripper jumbo、常见哈希格式
> **最后更新**: 2026-11-29
> **覆盖**: 哈希识别、hashcat 模式、字典/规则/掩码/组合、文档与压缩包、Kerberos/WPA、性能技巧
> **参考**: hashcat 文档、John jumbo、SecLists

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

### Step 1：识别哈希

```bash
hashid -m 'hash'
```

### Step 2：选字典

rockyou、SecLists（`10-million-password-list-top-1000000.txt`）、题目提示词。

### Step 3：选模式与规则

先字典 + best64，再掩码，再组合。

### Step 4：验证

```bash
hashcat -m <mode> hash.txt --show
```

## 常见变体与绕过

- **加盐**：hashcat 哈希文件里带 salt。
- **双哈希**：`md5(md5(pass))` 用模式 0 + 二次。
- **中文/特殊字符**：编码 UTF-8，掩码用 `?b`。
- **长密码**：规则/组合，不要纯掩码。
- **bcrypt 慢**：小字典 + 规则，别硬爆。
- **WPA**：先抓有效握手（含 4 次握手）。

## 工具与脚本模板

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

## 进阶方向

- 规则自动生成（`kwprocessor`）。
- 概率上下文无关文法（PCFG）。
- 彩虹表与预计算。
- 分布式破解集群。

## 参考来源

- [hashcat](https://hashcat.net/hashcat/) — 访问于 2026-11-29
- [hashcat 示例哈希](https://hashcat.net/wiki/doku.php?id=example_hashes) — 访问于 2026-11-29
- [John the Ripper jumbo](https://github.com/openwall/john) — 访问于 2026-11-29
- [SecLists](https://github.com/danielmiessler/SecLists) — 访问于 2026-11-29
- [hashcat 使用教程](https://www.cnblogs.com/Junglezt/p/16044372.html) — 访问于 2026-11-29
