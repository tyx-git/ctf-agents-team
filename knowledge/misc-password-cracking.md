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
