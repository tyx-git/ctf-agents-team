---
title: "CTF Misc - binfmt_misc 解释器注册"
categories: ["misc"]
topics: ["binfmt_misc", "解释器注册", "magic 与 mask", "open-binary", "credentials", "容器命名空间"]
signals: ["/proc/sys/fs/binfmt_misc 出现非 qemu 条目", "register 串含 :M:: 或 :E::", "解释器指向可写目录", "flags 含 C 或 F", "容器内挂载 binfmt_misc", "执行未知格式返回 Exec format error", "audit execve 出现 interpreter 字段", "后注册条目覆盖同名解释器"]
load_when: "题目出现 /proc/sys/fs/binfmt_misc、register 注册串、陌生格式可执行文件或容器内解释器劫持时加载本文，重点还原注册串语义、flags 差异与命名空间可见性。"
---

# CTF Misc - binfmt_misc 解释器注册

> **适用版本**：Linux 5.x–6.15（2023–2026 常见内核），6.7 起支持非初始 user namespace 的沙箱挂载
> **最后更新**：2026-12-14
> **覆盖**：register 串字段、magic/mask 匹配窗口、P/O/C/F 标志、条目管理与匹配顺序、容器可见性、取证与清理。
> **参考**：内核 `Documentation/admin-guide/binfmt-misc.rst`、`fs/binfmt_misc.c`、systemd-binfmt 与 Debian binfmt-support 文档。
> **边界**：与 `knowledge/reverse-box64-fex.md` 的分工：它讲 Box64/FEX 用户态模拟器的逆向与指令翻译，本文讲 binfmt_misc 如何把陌生格式交给解释器、注册串怎么读、标志与命名空间如何影响执行。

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

binfmt_misc 是内核的一个「格式分发器」：按文件头部的 magic（或扩展名）匹配注册条目，命中后把文件交给指定解释器执行。它本身不是漏洞，但在 CTF 里常被用作「陌生格式为什么能跑」「容器里为什么能执行宿主没有的解释器」「谁把解释器换掉了」的答案。先看这些信号：

1. `/proc/sys/fs/binfmt_misc/` 下出现 `qemu-*` 之外的条目，尤其是名字随机、与业务无关的条目。
2. 条目内容里 `interpreter` 指向 `/tmp`、`/home`、`/var/tmp`、`/dev/shm` 等可写目录，或指向 `/proc/<pid>/root/...`。
3. `flags` 字段含 `C`（credentials）或 `F`（fix-binary），两者都会改变解释器的凭据或可见性。
4. `mount` 输出里出现 `binfmt_misc on /proc/sys/fs/binfmt_misc type binfmt_misc`，且挂载发生在容器或用户命名空间内。
5. 执行一个文件报 `cannot execute binary file: Exec format error`，但文件头与某条目的 magic 只差几个字节，或 offset 明显不对。
6. `audit` 的 `execve` 记录里出现 `interpreter=/...` 字段，且该路径不属于系统目录。
7. 同名条目被后注册的条目覆盖，`cat` 看到的是新解释器，旧解释器仍在磁盘上。
8. 条目被写成 `0`（禁用）而不是删除，`ls` 仍能看到，容易误判为「没有注册」。
9. 容器内能看到条目、宿主机看不到（或反过来），说明两侧挂载命名空间不同。
10. 系统里存在 `systemd-binfmt.service` 或 `update-binfmts` 的配置目录，条目可能来自开机脚本而非手工注册。

先分清三类题：**读注册串**（给一段 `:name:type:...` 让你解释行为）、**查执行链**（给一个陌生格式文件或日志，问谁执行了它）、**判可见性**（容器/宿主机/chroot 之间条目与解释器是否可达）。三类题的入口都是同一个目录，但结论分别落在解析、审计和命名空间上。

## 核心知识点

### 注册串的解剖

注册通过写 `/proc/sys/fs/binfmt_misc/register` 完成，格式是七个字段用同一个分隔符连接：`:name:type:offset:magic:mask:interpreter:flags`。首字符就是分隔符，可以是除反斜杠以外的任意 ASCII 标点，常见的是冒号；因此注册串以分隔符开头，也以它结尾（flags 为空时末尾仍要有分隔符）。七个字段依次是条目名、匹配类型、偏移、魔数、掩码、解释器全路径、标志位。

`type` 只有两个取值：`M` 表示按文件头部的 magic 匹配，`E` 表示按扩展名匹配。`M` 型下 `offset` 是 magic 在文件中的起始偏移，缺省为 0；`E` 型下 offset、magic、mask 都不参与匹配，但字段位置仍要占位。`magic` 支持 `\xHH` 形式的转义，用于表示不可打印字节；解析遇到 NUL 字节即停止，所以注册串里不能靠 NUL 传递更长的魔数。

`interpreter` 必须是绝对路径，内核不会替你搜索 `PATH`。`flags` 可以为空，也可以是 `P`、`O`、`C`、`F` 的组合；组合顺序不影响语义，但同一标志重复没有额外效果。注册串总长度有上限（约 1920 字符），解释器路径也有长度限制（约 127 字符），超限会直接 `EINVAL`，不会部分生效。

| 字段 | 含义 | 约束 |
| --- | --- | --- |
| `name` | 条目名 | 同实例内唯一，重名返回 `EEXIST` |
| `type` | `M` magic / `E` extension | 只有这两个取值 |
| `offset` | magic 起始偏移 | 仅 M 型；offset+magic 必须小于 128 |
| `magic` | 匹配字节 | 支持 `\xHH`，遇 NUL 终止 |
| `mask` | 逐位掩码 | 与 magic 等长，缺省全 `0xff` |
| `interpreter` | 解释器全路径 | 必须是绝对路径，长度约 127 字符上限 |
| `flags` | P/O/C/F 组合 | 可以为空，顺序不影响语义 |

### magic 与 mask 的匹配窗口

`M` 型条目只检查文件的前 128 个字节：`offset + len(magic)` 必须小于 128，越界的注册会失败。这个窗口是硬约束，也是很多题「明明 magic 写对了却不匹配」的原因——文件头前面还有一段自定义头，magic 落在 200 字节处，内核根本看不到。解题时先用 `xxd` 确认目标字节的真实偏移，再决定 offset。

`mask` 与 `magic` 等长，默认全 `0xff`（逐字节精确匹配）。mask 中为 `0x00` 的位表示「该位不比较」，可以用来做通配；长度为 0 时按全 `0xff` 处理。注册串里的 mask 同样支持 `\xHH` 转义。写宽 mask 能让一条规则匹配一类文件，但也容易误伤，题目里如果出现「所有 ELF 都被同一个解释器接管」，多半是 mask 被放宽了。

匹配是「文件头 vs magic」的逐字节与掩码运算，不是正则，也不做大小写折叠。`E` 型则取文件名最后一个点之后的部分做扩展名比较，大小写敏感与否以实现为准；扩展名匹配不看文件内容，所以一个空文件也能命中。两类匹配可以同时存在，最终由注册顺序决定谁先被尝试。

落地排查时，magic/mask 这一层按下面五条依次确认：

- 文件头是否真的有 magic：用 `xxd -l 160` 对照 offset 逐字节看。
- magic 的转义是否与真实字节一致：`\x7fELF` 是四个字节，不是字面量。
- offset 是否越过 128 字节窗口，越界时注册就不会成功。
- mask 是否被放宽到误匹配，连续 `00` 越多越容易误伤。
- 扩展名型是否被多余后缀或大小写差异骗过。

五条都过不了时，才去怀疑条目未启用，或被后注册的条目覆盖。

### flags：P/O/C/F 的语义差异

`P` 保留 argv[0]。默认情况下内核会把 argv[0] 替换成解释器路径；带 `P` 时保留原可执行文件的路径作为 argv[0]，解释器因此能知道自己「被谁调用」。CTF 里判断一个脚本是否通过 binfmt_misc 启动，看 argv[0] 与实际解释器是否不一致，往往比看日志更快。

`O` 把打开的可执行文件 fd 通过 `AT_EXECFD` 传给解释器，而不是让解释器自己再打开一次路径。它解决的是「解释器按路径重新打开时，文件可能已被替换」的竞态；带 `O` 时解释器应优先使用收到的 fd。

`C` 按二进制文件本身计算凭据（credentials），并隐含 `O`。它的设计目的是让 setuid 二进制在交给解释器后仍保留「以该二进制属主身份运行」的语义；副作用是：如果解释器本身是 setuid root，且条目带 `C`，解释器可能以 root 身份运行。这是审计里最值得盯的组合，也是题目里「为什么解释器是 root」的常见答案。

`F` 在注册时就把解释器打开并持有 fd，之后执行不再按路径解析。它让条目在 chroot、mount namespace 变化后仍然可用，systemd-binfmt 给容器注册解释器时就用它。代价是解释器文件被钉住：注册后替换磁盘上的解释器不会生效，必须删条目重注册；同时 `F` 条目会持有其所属实例的引用，卸载/销毁顺序不当会留下生命周期问题，后续稳定版有相关修复。

| 标志 | 改变什么 | 风险点 |
| --- | --- | --- |
| `P` | argv[0] 保留原路径 | 解释器可据此识别调用来源 |
| `O` | 通过 `AT_EXECFD` 传 fd | 解释器必须按 fd 读，不能只认路径 |
| `C` | 凭据按二进制文件计算 | 与 setuid 解释器组合会放大权限 |
| `F` | 注册时钉住解释器 fd | 替换解释器不生效，需删条目重注册 |

### 条目管理与匹配顺序

注册成功后，条目会以同名文件出现在 `/proc/sys/fs/binfmt_misc/` 下。向条目写 `1` 启用、写 `0` 禁用，写 `-1` 删除，直接 `rm` 也可以。禁用不是删除：条目仍在表里，只是不参与匹配，`cat` 仍能读到它的解释器与 flags，取证时不能因为「看到 0」就认为没有风险。

匹配顺序是后注册的条目优先。这个规则让「覆盖」成为常见的绕过手法：先注册一条正常的 qemu 条目，再注册同名或同 magic 的条目，后者先被尝试；如果后者解释器不可用，执行会失败而不是回退到前者。排查「昨天还能跑、今天不能跑」时，先看最近注册的条目，而不是先怀疑文件本身。

条目名在同一个实例内唯一，重名注册会失败（`EEXIST`）；不同实例（不同 user namespace 的挂载）可以有同名条目。删除条目后，已经通过 `F` 打开的解释器 fd 会随条目释放而关闭，但如果还有进程在执行，解释器进程本身不受影响。

条目管理可以按五步走，避免把「禁用」当成「删除」：

1. 注册前先 `ls` 查重名，重名会直接 `EEXIST`。
2. 注册后立刻 `cat` 回读，确认 magic、mask、offset 与预期一致。
3. 临时停用写 `0`，不要直接删，便于对比前后行为。
4. 确认无用后写 `-1` 或 `rm`，再回读确认条目消失。
5. 检查是否有进程仍持有 `F` 打开的 fd，必要时重启相关服务。

顺序反过来（先删后查）会让「覆盖」和「禁用」两类问题混在一起，难以定位。

### 6.7 前后的挂载与命名空间可见性

6.7 之前，binfmt_misc 只能在初始 user namespace 挂载，条目表是全局的：容器里要使用宿主注册的解释器，必须把 `/proc/sys/fs/binfmt_misc` 挂进容器，并且解释器路径在容器内可达（或用 `F` 把解释器 fd 钉住）。这也是「容器里能跑 qemu-user」的经典配置方式。

6.7 起，内核支持在非初始 user namespace 中由非特权用户挂载 binfmt_misc（sandboxed mounts），并按挂载所属的 user namespace 维护独立实例。容器因此可以拥有自己的条目表，容器内注册的条目不再自动等于宿主机的条目；反过来，宿主机注册的条目也未必在容器内可见。判断「这条目到底对谁生效」，要同时看挂载点、挂载所属 userns 和执行进程所在的 userns，而不是只看 `cat` 的输出。

这个变化对 CTF 很关键：老题默认「全局表 + F 标志跨容器」，新题可能考「容器内自建实例、宿主不可见」。如果题目给了 `unshare` 或 rootless 容器的痕迹，先确认内核是否 ≥ 6.7，再决定按全局表还是按实例隔离来分析。具体匹配范围与实例归属以目标内核的 `fs/binfmt_misc.c` 为准，不同稳定版可能带不同修复。

| 维度 | 6.7 之前 | 6.7 及之后 |
| --- | --- | --- |
| 挂载权限 | 仅初始 user namespace | 非初始 user namespace 也可挂载 |
| 条目表 | 全局一张表 | 按挂载所属 userns 分实例 |
| 容器可见性 | 需挂载 + 路径可达，或用 `F` | 容器可自建实例，宿主机未必可见 |

三种差异叠加起来，就是「同一台机器上两个容器看到不同条目」的原因。

### 时效性：当前版本窗口与失效分层

| 分层 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | 七字段注册串、128 字节匹配窗口、P/O/C/F 语义 | 5.x 到 6.15（2023–2025）保持稳定 |
| 仍然成立 | `M` 型头部匹配与 `E` 型扩展名匹配的规则 | 5.x 到 6.15（2023–2025）未变 |
| 条件可用 | 容器内使用宿主解释器需要挂载可见 + 路径可达，或用 `F` | 6.7 之前是唯一方式；6.7 之后仍可用于跨实例场景 |
| 窗口收窄 | 非初始 userns 的沙箱挂载按实例隔离，全局表假设不再成立 | 6.7（2023 年末）引入，6.8–6.15 延续 |
| 已失效 | 「容器内注册的条目必然影响宿主机」的简化模型 | 6.7 起不再普遍成立 |
| 仅历史题 | 早期无 userns 支持的全局注册玩法 | 现在只作为老题背景 |

版本判断要落到「挂载所属 userns」而不是「内核版本号」：同一台机器上，宿主机挂载的实例与容器内挂载的实例可以并存，条目互不覆盖。题目若只给 `uname -r` 而不给挂载信息，答案要把 6.7 前后两种模型都写出来。

同一道题里如果同时出现宿主与容器视角，分别列一张表，不要合并成结论。

## 攻击链与解题流程

### Step 1：枚举挂载与条目

**目的**：确认 binfmt_misc 是否挂载、挂在哪个命名空间、有哪些条目处于启用状态。

**命令**：

```bash
findmnt -t binfmt_misc -o TARGET,OPTIONS
grep binfmt_misc /proc/self/mountinfo
ls -la /proc/sys/fs/binfmt_misc/ 2>/dev/null
for f in /proc/sys/fs/binfmt_misc/*; do
  [ -f "$f" ] || continue
  echo "== $f"; cat "$f" 2>/dev/null
done
```

**失败分支**：目录不存在说明未挂载，需要 `mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc`（实验环境）；`Permission denied` 说明当前 userns 对该挂载没有读权限，换到容器内或宿主视角；只有 `register`、`status` 没有条目，说明表为空，转 Step 2 的注册串分析或检查其他命名空间。

### Step 2：解析注册串

**目的**：把一段 `:name:type:offset:magic:mask:interpreter:flags` 拆成可判断的字段，确认匹配窗口与解释器身份。

**命令**：

```bash
python3 - <<'PY'
s = r":demo:M:0:\x7fELF:\xff\xff\xff\xff:/usr/bin/qemu-x86_64:OCF"
sep = s[0]
parts = s[1:].split(sep)
print("fields:", len(parts))
name, typ, off, magic, mask, interp, flags = parts[:7]
print("name=", name, "type=", typ, "offset=", off)
print("magic=", magic.encode().decode("unicode_escape").encode("latin1").hex())
print("mask =", (mask or "ff"*len(magic)).encode().decode("unicode_escape").encode("latin1").hex())
print("interp=", interp, "flags=", flags or "(none)")
print("window ok:", int(off) + len(magic.encode().decode("unicode_escape")) < 128)
PY
```

**失败分支**：`ValueError: not enough values to unpack` 说明字段数不对，多半是 magic/mask 里出现了未转义的分隔符；`UnicodeDecodeError` 说明 `\xHH` 写错；`window ok: False` 时该条目在真实内核上注册一定失败，题目若声称已注册，说明 offset 或 magic 被改动过。

### Step 3：在隔离环境复现一条无害注册

**目的**：验证注册串语义与匹配顺序，不触碰宿主真实条目。

**命令**：

```bash
unshare -Ur -m --fork bash -c '
  mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc 2>/dev/null || true
  echo ":demo:E::demo::/bin/true:" > /proc/sys/fs/binfmt_misc/register
  cat /proc/sys/fs/binfmt_misc/demo
  printf "hello\n" > /tmp/x.demo
  chmod +x /tmp/x.demo
  /tmp/x.demo; echo "exit=$?"
'
```

**失败分支**：`Permission denied` 说明该 userns 不允许挂载（内核 < 6.7 或未开 `CONFIG_USER_NS`），改用宿主 root 的实验机；`Invalid argument` 说明注册串字段或转义有误；`File exists` 说明同名条目已存在，换名字或先写 `-1` 删除；`Exec format error` 说明扩展名没匹配上（检查文件名后缀与 `E` 型规则）。

### Step 4：确认执行链与解释器身份

**目的**：判断命中条目后实际运行的是哪个解释器、以什么凭据、argv[0] 是什么。

**命令**：

```bash
strace -f -e trace=execve /tmp/x.demo 2>&1 | head -20
# 观察解释器进程的凭据与参数（用会打印自身信息的解释器替换 /bin/true）
ps -eo pid,ppid,user,args | grep -E 'demo|interpreter' | grep -v grep
cat /proc/<pid>/status | grep -E 'Uid|Gid|CapEff'
```

**失败分支**：`strace: Exec format error` 且没有二次 `execve`，说明没有条目命中，回 Step 1 看条目是否 `disabled`；只看到一次 `execve` 但进程立刻退出，说明解释器收到参数后自行退出，检查 argv 约定与 `P` 标志；`Permission denied` 且文件可执行，检查挂载点是否 `noexec`。

### Step 5：取证与清理

**目的**：还原「谁注册、何时注册、解释器是什么」，并在实验结束后删除条目。

**命令**：

```bash
stat /proc/sys/fs/binfmt_misc/* 2>/dev/null
ausearch -m execve -ts recent 2>/dev/null | grep -i -E 'interpreter|binfmt' | tail -20
ls -l /proc/*/exe 2>/dev/null | grep -i -E 'qemu|binfmt'
# 清理：只删自己注册的条目
echo -1 > /proc/sys/fs/binfmt_misc/demo 2>/dev/null || rm -f /proc/sys/fs/binfmt_misc/demo
```

**失败分支**：`ausearch` 无记录说明审计未开，改为解析 `journalctl -k` 与容器 runtime 日志；`/proc/*/exe` 权限不足时在容器内看；删除返回 `Permission denied` 说明挂载只读或不在自己的 userns，换到注册时的命名空间清理；条目删不掉但已禁用，确认没有进程仍持有 `F` 打开的 fd。

## 常见变体与绕过

### 变体 1：qemu-user 的合法注册

用 binfmt_misc 把 ARM/MIPS 二进制交给 `qemu-*-static` 执行，是发行版的标准配置。机制差异是解释器可信、条目由包管理器和 systemd-binfmt 维护；检测差异是条目名 `qemu-*`、解释器在 `/usr/bin`、配置来自 `/usr/lib/binfmt.d`。

### 变体 2：F 标志跨 chroot/容器

解释器在注册时被打开并持有，执行时不再按路径查找，因此容器内没有该解释器文件也能跑。机制差异是 fd 固定；检测差异是条目带 `F`，且容器内解释器路径不存在却能执行。

### 变体 3：C 标志与 setuid 解释器

条目按二进制文件计算凭据，若解释器本身 setuid root，解释器可能以 root 运行。机制差异是凭据来源从调用者变成二进制；检测差异是 `flags` 含 `C`、解释器带 setuid 位、`/proc/<pid>/status` 的 `Uid` 为 0。

### 变体 4：扩展名型（E）绕过内容检查

只看文件名后缀，不看文件头，空文件也能命中。机制差异是匹配面从内容变成名字；检测差异是条目 `type=E`，任意内容加对应后缀即可执行。

### 变体 5：宽 mask 通配

mask 大量置 `0x00`，一条规则匹配一类文件头。机制差异是匹配精度下降；检测差异是 mask 十六进制里出现连续 `00`，且多个不同文件都被同一解释器接管。

### 变体 6：offset 越界导致「注册成功但永不命中」

offset + magic 长度超过 128 时注册失败；若题目里条目看似存在却不生效，检查是否被改过 offset。机制差异是窗口硬限制；检测差异是 `cat` 条目里的 offset 与文件真实布局对不上。

### 变体 7：后注册覆盖

新条目先匹配，覆盖旧条目的 magic 或同名条目。机制差异是注册顺序；检测差异是 `stat` 时间戳、条目名重复、旧解释器仍在磁盘。

### 变体 8：禁用而非删除

写 `0` 保留条目，制造「已处理」的假象。机制差异是状态位；检测差异是条目内容仍在、`enabled` 行为空或显示禁用。

### 变体 9：6.7+ 的 userns 实例隔离

容器内自建 binfmt_misc 实例，条目只在该 userns 内生效。机制差异是实例按 userns 划分；检测差异是宿主机与容器看到不同条目表，挂载点所属 userns 不同。

### 变体 10：解释器路径指向动态位置

解释器写成 `/proc/<pid>/root/...` 或其它随进程变化的位置，注册时存在、执行时可能消失。机制差异是路径解析时机；检测差异是无 `F` 时执行报 `ENOENT`，带 `F` 时反而稳定。

## 工具与脚本模板

1. `findmnt` / `/proc/self/mountinfo`：确认 binfmt_misc 挂载点与所属命名空间。
2. `ls` / `cat`：读 `/proc/sys/fs/binfmt_misc/*` 的条目内容与启用状态。
3. `echo` 重定向：向 `register` 注册、向条目写 `0/1/-1`，是最直接的操作方式。
4. `unshare`：构造非初始 userns + mount namespace，安全复现注册。
5. `systemctl status systemd-binfmt`：确认条目是否由开机服务注入。
6. `update-binfmts --display`（Debian）：查看包管理器维护的条目与配置来源。
7. `xxd` / `hexdump`：确认 magic 的真实字节与偏移，避免 `\xHH` 转义错位。
8. `file`：判断文件真实格式，区分「内容匹配」与「扩展名匹配」。
9. `strace -f -e execve`：观察是否发生二次 execve，以及解释器参数。
10. `ausearch` / `journalctl -k`：查 execve 审计与内核日志中的解释器路径。
11. `ps` / `/proc/<pid>/status`：确认解释器进程的 Uid、Gid、CapEff 与 argv。
12. 只读盘点脚本：不注册、不修改，只输出挂载、条目与 flags 摘要。

```python
#!/usr/bin/env python3
"""只读盘点：输出 binfmt_misc 挂载与条目的关键字段。"""
from pathlib import Path

BASE = Path("/proc/sys/fs/binfmt_misc")

def mount_lines():
    for line in Path("/proc/self/mountinfo").read_text(errors="replace").splitlines():
        if "binfmt_misc" in line:
            print("[mount]", line.split(" - ")[0])

def entries():
    if not BASE.is_dir():
        print("[warn] binfmt_misc 未挂载")
        return
    for p in sorted(BASE.iterdir()):
        if p.name in ("register", "status") or not p.is_file():
            continue
        try:
            text = p.read_text(errors="replace")
        except PermissionError:
            print(f"[skip] {p.name}: permission denied")
            continue
        fields = {}
        for line in text.splitlines():
            if " " in line:
                k, v = line.split(" ", 1)
                fields[k] = v
        print(f"[entry] {p.name} enabled={fields.get('enabled')} "
              f"flags={fields.get('flags')} interp={fields.get('interpreter')}")

mount_lines()
entries()
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 注册返回 `EINVAL` | 字段数不对、mask 长度与 magic 不一致、offset+magic 越界 | 逐字段打印；用 `xxd` 核对偏移 |
| 注册成功但永不命中 | offset 超过 128 字节窗口，或 magic 转义写错 | `cat` 条目核对 offset 与 magic 十六进制 |
| `Exec format error` | 条目未启用、扩展名不匹配、magic 不在文件头 | 看条目状态；`xxd` 对比前 128 字节 |
| 解释器 `ENOENT` | 无 `F` 时按执行进程的 root 解析路径，容器内不存在 | 对比容器内外路径；加 `F` 重注册 |
| 解释器以 root 运行 | 条目带 `C` 且解释器 setuid root | 看 `flags` 与解释器权限位、`/proc/<pid>/status` |
| 替换解释器后不生效 | 条目带 `F`，注册时已钉住旧文件 | 删除条目重注册；比对解释器 inode |
| 宿主机看不到容器条目 | 6.7+ 实例按 userns 隔离 | 比较两侧 mountinfo 与 userns |
| 条目删不掉 | 挂载只读，或不在注册时的 userns | `findmnt` 看挂载选项；换命名空间操作 |

## 进阶方向

1. 逐版本对比 `fs/binfmt_misc.c`，整理 6.7 沙箱挂载前后条目可见性与 `F` 生命周期的差异。
2. 研究 `C` 标志与 setuid 解释器的组合，建立「凭据来自谁」的判定树，并写出只读检测脚本。
3. 在 rootless 容器里复现「容器内注册、宿主不可见」，验证实例隔离的边界条件。
4. 分析 systemd-binfmt 的配置生成顺序，找出与手工注册冲突时的覆盖规则。
5. 把 `execve` 审计、挂载表与条目内容做三源关联，还原一次陌生格式执行的完整链路。

## 参考来源

- [Kernel Support for miscellaneous Binary Formats](https://docs.kernel.org/admin-guide/binfmt-misc.html)（访问于 2026-12-14）
- [fs/binfmt_misc.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/fs/binfmt_misc.c)（访问于 2026-12-14）
- [binfmt_misc: enable sandboxed mounts](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=21ca59b365c0)（访问于 2026-12-14）
- [binfmt_misc 注册顺序与 userns 作用域](https://danielcosenza.com/posts/lx-binfmt-misc-userns-registration-order)（访问于 2026-12-14）
- [unshare 对 binfmt_misc 挂载的支持讨论](https://kernelthread.org/t/20240610173349.115913-1-laurent@vivier.eu)（访问于 2026-12-14）
- [systemd-binfmt 手册](https://www.freedesktop.org/software/systemd/man/latest/systemd-binfmt.service.html)（访问于 2026-12-14）
- [update-binfmts 手册](https://manpages.debian.org/bookworm/binfmt-support/update-binfmts.8.en.html)（访问于 2026-12-14）
- [Debian QEMU User Emulation](https://wiki.debian.org/QemuUserEmulation)（访问于 2026-12-14）
