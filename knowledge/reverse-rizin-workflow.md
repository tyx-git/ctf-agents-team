---
title: "CTF Reverse - rizin 工作流：命令行逆向与批量分析"
categories: ["reverse"]
topics:
  - "rizin 命令"
  - "自动分析"
  - "符号与结构"
  - "脚本化"
signals:
  - "样本目录一次列出上百个 ELF/PE 或固件文件，逐个开 GUI 已不现实，只能脚本循环分析"
  - "远程主机报 cannot open display、X11 forwarding 被拒，只剩 ssh 会话，无法启动 IDA 或 Ghidra"
  - "文件头是 7f 45 4c 46 或 4d 5a 但符号被剥离，afl 只能看到 fcn.0040xxxx 这类自动名"
  - "题目文件被 file 判为 data，段名缺失，需要手工指定 -a/-b/-m"
  - "二进制里硬编码 \"Correct!\"、\"wrong\"、\"flag{\" 之类字符串，需要配合交叉引用定位校验分支"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - rizin 工作流：命令行逆向与批量分析

> **适用版本**：rizin 0.7.x/0.8.x（radare2 5.x 命令语法大体兼容）、rz-ghidra 与 Cutter 2.x
> **最后更新**：2026-12-10
> **覆盖**：rizin/radare2 命令行逆向的完整工作流：命令体系、架构与基址、自动分析、脚本化批处理、修补调试与工具互操作
> **参考**：rizin 官方手册与 Book of rizin、radare2 文档、rz-pipe、rz-bin/rz-diff、rz-ghidra、Cutter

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

**信号一：样本量必须靠脚本吞吐**

当样本目录里躺着几十上百个 ELF/PE，每个都要看字符串、函数列表和调用关系时，rizin（radare2 的现代分支，命令语法几乎一致）的命令行批处理就不再是可选方案而是唯一可行解。它支持 `-c` 串命令、`-i` 跑脚本、`rz-pipe` 从 Python 驱动，一个 shell 循环就能产出可 grep 的报告。判据很直接：打开一次 GUI 再点过去的成本乘以样本数超过十分钟，就该切命令行。

**信号二：环境只有终端**

目标机器只有 ssh，X11 转发被禁，Ghidra 或 IDA 根本起不来。rizin 是纯终端程序，`-q -c 'aaa;afl' -c q` 一条命令出结果，stdout 还能直接进 `grep`/`awk` 管道。这也意味着所有分析都要留成可复现的命令行记录，而不是会话里聊过的结论。

**信号三：裸二进制与固件**

`file` 只能判成 `data`，没有 ELF/Mach-O 头，段表为空，这时第一步不是反汇编而是手工给架构、位宽和加载地址。缺了这组参数，`aaa` 会把数据当代码，函数边界全错，后面每一步都在错误地基上盖楼。判据是 `iS` 的 vaddr 与手册里的固件映射对不上，或 `afl` 里出现大量横跨数据区的假函数。

**信号四：字符串驱动定位**

硬编码的 `"Correct!"`、`"wrong password"`、`"flag{"` 通常就贴在校验分支旁边。`iz`/`izz` 拿到字符串地址，`axt` 找引用，`/x` 反向追字节，三步能从字符串走到比较指令。若数据段很大而 `iz` 只吐几条可读串，说明字符串被加密，这条路径要换成动态断点后再观察明文。

## 核心知识点

### 1. 命令体系：从 `?` 开始的肌肉记忆

rizin 的一切都是命令：空格分隔参数，`@` 指定临时 seek（`pdf @ main`），`~` 过滤输出（`afl~main`），`@@` 是迭代器（`pdf @@f` 遍历全部函数）。高频十条覆盖了 80% 的 CTF 场景，剩下的靠 `?` 逐级展开。

```
rizin -q ./chall                 # 只加载，默认只读
[0x00401000]> aaa                # 全量分析：函数、xref、字符串、调用约定
[0x00401000]> afl                # 函数列表：地址/大小/名字
[0x00401000]> pdf @ main         # 反汇编 main
[0x00401000]> axt @ sym.imp.strcmp   # 谁调用了 strcmp
[0x00401000]> izz                # 全文件字符串；iz 只看数据段
[0x00401000]> iS                 # 段表：vaddr/paddr/权限
[0x00401000]> px 64 @ 0x401000   # 十六进制观察
[0x00401000]> /x 7f454c46        # 搜十六进制字节
[0x00401000]> ?                  # 帮助；a? / p? / d? / i? 逐级展开
```

判据：`afl` 能列出可读函数名、`axt` 能从字符串追到调用点。任一为空说明分析没跑全或符号缺失，先补分析再读代码。

### 2. 架构、位宽与基址

rizin 的反汇编与函数识别都由 `asm.arch`/`asm.bits`/`bin.baddr` 这组配置键驱动。命令行 `-a` 给架构、`-b` 给位宽、`-m` 把文件映射到指定地址（裸固件主要靠它）、`-B` 设定加载基址（PIE 与无头镜像靠它）。进入会话后 `e asm.arch=arm` 可以热切换，但切完必须重跑 `aaa`，旧架构算出的函数边界不会自动作废。

```
rizin -a arm -b 32 -m 0x8000 ./fw.bin   # 裸固件：架构+位宽+映射地址
rizin -B 0x400000 ./chall                # 设定加载基址
[0x00000000]> e asm.arch=mips; e asm.bits=32
[0x00000000]> ob                         # 当前 bin 对象及其基址
[0x00000000]> iS                         # 段 vaddr 是否与手册一致
```

`iS` 是唯一的地址真值来源：它的 vaddr 必须和手册、链接脚本或固件映射表对得上。对不上就用 `-B`/`-m` 重开，不要在错误基址上硬调。

- `iS` 同时给 paddr（文件偏移）与 vaddr（运行时地址）：`s`/`px`/`wx` 认 vaddr，`dd` 切片与十六进制编辑器认 paddr，混用是“地址明明对却读出错数据”的根源。
- `-m` 改的是文件映射地址，`-B` 改的是加载基址，两者混用会让 `entry0` 与段表互相矛盾；改完必须重开文件再 `aaa`。
- 多 bin 对象（多镜像固件、fat Mach-O）时 `ob` 会列出全部对象，先确认在分析哪一个，再看地址。

### 3. 自动分析与可视化

分析分三档：`aa` 基础、`aaa` 完整（函数、基本块、xref、字符串、调用约定）、`aaaa` 实验性更慢更全。CTF 默认 `aaa`，只有在函数明显缺失时才上 `aaaa`。`axt` 问“谁引用了我”，`axf` 问“我引用了谁”，两者配合能在无符号二进制里重建整条调用链。

可视化与反编译各三档：`agf` 打印当前函数的 ASCII 控制流图（需要 `aaa` 恢复基本块）；`pdc` 是 rizin 自带的伪 C 输出，零依赖、够用；`pdg` 由 rz-ghidra 插件接 Ghidra 反编译器，质量最好；`V` 进可视化模式，`VV` 进面板模式，`q` 逐层退出。判据：`pdc` 里看到 `while`/`if` 结构说明块恢复成功，满屏 `goto` 说明分析没跑全或代码区被误判。

- `aa` 与 `aaa` 的差别：后者额外做基本块切分、xref、字符串与调用约定推断，是 `agf`/`axt` 可用的前提。
- `axt` 每行给引用者（函数名、地址、`[CALL]` 一类的类型）与目标，`axtj` 直接给 JSON，脚本里比正则稳。
- `agf` 默认画当前 seek 所在函数，也可 `agf @ 0x401000`；块太多时先 `agfj` 取结构化数据再自己渲染。
- `pdg` 依赖 rz-ghidra，装不上就退回 `pdc`，不要为了反编译器把整条分析链卡住。

### 4. 脚本化：把 rizin 当库用

批量的本质是“非交互”：`-i script.rz` 执行脚本文件，`-c` 可重复出现串多条命令，结尾必须补 `-c q` 才会退出，否则会停在交互提示符上把管道挂死。输出解析的关键是 `-q` 静音加 `-e scr.color=0` 去 ANSI，并且优先用 `*j` 系列 JSON 命令（`aflj`、`izj`、`iSj`），而不是用正则去抠人类可读文本。

```
rizin -q -i triage.rz ./chall                                  # 跑脚本
rizin -q -c 'aaa' -c 'afl' -c q ./chall > funcs.txt            # 串命令
rizin -q -c 'aaa' -c 'pdf @@f' -c q ./chall > all.asm          # 全函数反汇编
rizin -q -c 'aaa' -c 'aflj' -c q ./chall | jq -c '.[]'         # JSON 直出
```

`rz-pipe` 是官方 Python 绑定：`rzpipe.open()` 起一个 rizin 进程，`cmd()` 返回字符串，`cmdj()` 直接返回 dict/list。它比反复起进程快得多，也便于把“分析—筛选—回字节”做成闭环。

判据：脚本 stdout 里没有 `[0x...]>` 提示符、没有 ANSI 转义，JSON 能被 `json.loads` 一次解析成功。

### 5. 修补与调试

`wx` 写十六进制字节（`wx 9090 @ 0x401000`），`wa` 写汇编助记符（`wa nop; wa ret`）。两者都要求文件以 `-w` 打开，或者开启 `e io.cache=true` 在内存里试；rizin 默认只读，这是“补丁没生效”的头号原因。

调试侧：`ood` 把当前文件切到调试模式（radare2 时代写作 `doo`），`db 0x401234` 下断点，`dc` 继续，`ds`/`dso` 单步与步过，`dr` 读寄存器，`dm` 看映射。典型打法：静态定位校验函数，`ood` 后 `db` 到比较指令前，`dr` 读两个操作数确认比较内容，最后 `wx` 改跳转或改常量。

```
[0x00401000]> s 0x401234; pd 1     # 先确认原指令与长度，别盲改
[0x00401000]> wx 75 @ 0x401234     # je(0x74) → jne(0x75)，只换一字节
[0x00401000]> wa nop; wa ret       # 写汇编，由 rizin 负责编码
[0x00401000]> px 8 @ 0x401234      # 回读确认字节
[0x00401000]> ood                  # 同一会话切调试模式
[0x00401000]> db 0x401234; dc      # 下断点并继续
[0x00401000]> dr eax; ds           # 读寄存器后单步
```

判据：`wx` 之后立刻 `px 4 @ addr` 回读一致，退出重开仍一致，才算真正落盘；只回读一致但重开丢失说明改动停在内存层。

### 6. 与其它工具互操作

`rz-bin`（原 rabin2）不进交互，直接吐头信息、段表、符号、导入和字符串，是脚本里的快速探针。`rz-diff`（原 radiff2）做二进制 diff，多版本固件、patch 前后对比都靠它锁定改动函数。到 GUI 侧：Cutter 是 rizin 的图形前端，读写同一套命令；`rz-ghidra` 把 Ghidra 反编译器接进 rizin，`pdg` 就是它。

    rz-bin -I ./chall        # 架构、位宽、类型、是否 PIE
    rz-bin -S ./chall        # 段表：paddr/vaddr/权限
    rz-bin -zz ./chall       # 全文件字符串，比 -z 更彻底
    rz-diff -C ./v1 ./v2     # 函数级代码 diff

- `rz-bin -s` 看符号、`-i` 看导入、`-e` 看 entrypoint，三条命令能在 1 秒内判断“有没有符号可用”。
- `rz-diff` 的 `-C` 走代码级对比，固件版本间新增的函数会直接列出来，是补丁分析最快的入口。

反向从 rizin 到 Ghidra 没有稳定的一键工程格式，实际做法是把 `pdf`/`pdc` 文本、`iS`/`is` 清单和 `izz` 字符串当证据，按 vaddr 在 Ghidra 里对齐重建。判据：`rz-bin -I` 报的 arch/bits 与 rizin 内 `e asm.arch`/`e asm.bits` 不一致时，所有地址结论都不可信，先把两边对齐再继续。

## 攻击链与解题流程

### Step 1：先拿文件事实，别急着反汇编

**目的**：确认架构、位宽、基址、段表与符号状态，决定后面用哪组 `-a/-b/-m/-B`。
**命令**：`file ./chall && rz-bin -I ./chall && rz-bin -S ./chall`
**失败分支**：`file` 判为 data 或 `rz-bin` 无法识别 → 按裸二进制处理，`-a/-b` 手工指定、`-m` 设映射地址，进会话后先 `iS` 复核再 `aaa`。

### Step 2：用 aaa 建立函数与交叉引用

**目的**：把字节变成“函数 + 基本块 + xref”的可查询结构，后面的 `axt`/`agf` 才有意义。
**命令**：`rizin -q -c 'aaa' -c 'afl' -c q ./chall > funcs.txt`
**失败分支**：函数数远少于预期、名字全是 `fcn.` → 先 `iS` 校验基址；固件补 `-a arm -b 32 -m 0x8000` 重开；入口没识别时手工 `s entry0` 后 `af`。

### Step 3：字符串到交叉引用，锁定校验分支

**目的**：用可读字符串当锚点，快速从“未知二进制”收敛到“某个比较函数”。
**命令**：`iz` 或 `izz` 拿地址，`axt @ 0x...` 找引用，再 `pdf @ <fcn>` 读上下文。
**失败分支**：`axt` 为空 → 引用可能是间接的，改用 `/x` 搜字符串地址常量；字符串被加密 → 转动态路线，`ood` 断在解密循环后 `px` 观察明文。

### Step 4：反编译与结构恢复

**目的**：把反汇编压成可读伪 C，恢复参数、局部变量和结构体布局。
**命令**：`pdc @ main`（自带）、`pdg @ main`（需 rz-ghidra）、`afv` 看参数与局部变量。
**失败分支**：`pdc` 只剩 `goto` → 先 `agf` 看块结构再用 `pdf` 手工拼；`pdg` 报插件缺失 → 装 rz-ghidra 或退回 `pdc`；变量全错 → 检查调用约定与 `e asm.bits`。

### Step 5：补丁验证并压成批量脚本

**目的**：用一个字节验证假设，再把整套结论固化成可重复执行的命令序列。
**命令**：`rizin -w -q -c 'pd 1 @ 0x401234' -c 'wx 75 @ 0x401234' -c q ./chall`，调试用 `ood`+`db`+`dc`。
**失败分支**：补丁不落盘 → 忘了 `-w`；调试起不来 → 用 `e io.cache=true` 只在内存验证；批量输出串色或混提示符 → 补 `-q` 与 `-e scr.color=0`。

## 常见变体与绕过

- **符号全部剥离**：`afl` 里只有 `fcn.00401xxx`，靠 `iz` 建字符串地址表，再逐个 `axt` 从字符串往回推，比从头读反汇编快一个数量级。
- **裸固件/无头镜像**：没有 ELF 头就没有段表，`-a arm -b 32 -m 0x8000` 是起步参数；`iS` 为空时用 `px` 手工看向量表，`s 0x8000` 后 `af` 建函数。
- **多架构 fat binary**：`rz-bin -I` 会列出多个 arch，用 `-a` 选一个进入；`ob` 确认当前 bin 对象，选错了所有地址整体偏移。
- **加密字符串**：`iz` 只吐少量可读串而 `.rodata` 很大，先 `/x` 搜疑似密文区，再 `ood` 断到解密循环后 `px` 观察明文，最后用 Python 复现解密或 `wx` 回写。
- **壳与压缩（UPX 等）**：`iS` 段名异常（`UPX0`/`UPX1`）或入口落在非 .text 段，先脱壳再分析；直接在壳上 `aaa` 得到的是壳的逻辑，不是题目的校验逻辑。
- **控制流平坦化**：`agf` 显示一个巨大的分发块，`pdc` 满屏 `goto`；先按常量比较定位真实块，再按状态变量回填顺序，别硬读平坦化后的图。
- **大文件与 OOM**：几百 MB 的固件或内存镜像不要整份 `aaa`；先 `rz-bin -S` 按 paddr 切出关注段，只对目标段跑分析，`pd` 也限制长度。

## 工具与脚本模板

常见一行命令（可直接贴进 shell）：

    找所有 strcmp 调用点
        rizin -q -e scr.color=0 -c 'aaa' -c 'axt @ sym.imp.strcmp' -c q ./chall
    导出全部字符串（带地址）
        rizin -q -e scr.color=0 -c 'izz' -c q ./chall
    导出所有函数的反汇编
        rizin -q -c 'aaa' -c 'pdf @@f' -c q ./chall > all.asm
    把 0x401234 处的 je（0x74）改成 jne（0x75），先 pd 1 确认指令长度
        rizin -w -q -c 'pd 1 @ 0x401234' -c 'wx 75 @ 0x401234' -c q ./chall
    对整个样本目录批量跑函数列表
        for f in samples/*; do rizin -q -e scr.color=0 -c 'aaa' -c 'aflj' -c q "$f" > "$f.json"; done

rz-pipe 脚本骨架：

    import rzpipe, json

    rz = rzpipe.open("./chall")
    rz.cmd("e scr.color=0")
    rz.cmd("aaa")

    for f in rz.cmdj("aflj"):
        if f["size"] > 0x400:
            print(hex(f["offset"]), f["name"], f["size"])

    refs = rz.cmdj("axtj @ sym.imp.strcmp")
    print(json.dumps(refs, indent=2, ensure_ascii=False))
    rz.quit()

rz-bin / rz-diff 探针：

    rz-bin -I ./chall        # 架构、位宽、文件类型、是否 PIE
    rz-bin -S ./chall        # 段表：paddr/vaddr/权限
    rz-bin -s ./chall        # 符号表；-i 看导入
    rz-bin -zz ./chall       # 全文件字符串，比 -z 更彻底
    rz-diff -C ./v1 ./v2     # 函数级代码 diff，定位被改动的函数

批量 triage（按样本名落盘，最后按关键字找候选）：

    for f in samples/*; do
        rz-bin -I "$f" > "out/$(basename "$f").info" 2>&1
        rz-bin -zz "$f" > "out/$(basename "$f").str" 2>&1
        rizin -q -e scr.color=0 -c 'aaa' -c 'aflj' -c q "$f" > "out/$(basename "$f").json"
    done
    grep -l 'Correct\|flag{' out/*.str

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `wx` 报写入成功但重开文件没变 | rizin 默认只读打开，改动只停在内存 | 用 `rizin -w` 打开；`io.cache` 模式改动要显式提交，提交命令以 `w?` 输出为准 |
| `afl` 只有几十个函数且名字全是 `fcn.` | 基址或架构设错，或 `aaa` 根本没跑 | 先 `rz-bin -I` 对齐 arch/bits，`iS` 校验 vaddr，再重跑 `aaa` |
| `axt @ sym.imp.strcmp` 返回空 | 符号被剥离，或分析未完成 | 补 `aaa` 后重试；改用字符串地址 `axt @ 0x...`；仍空则 `/x` 搜调用目标字节 |
| `pdc` 输出只剩 `goto` | 基本块未恢复，或代码区被误判成数据 | `agf` 看块结构；确认 `e asm.bits`；退回 `pdf` 逐块读 |
| 批量脚本 JSON 解析失败 | 输出混入 banner、提示符或 ANSI 转义 | `-q` 加 `-e scr.color=0`；改用 `*j` 命令，解析前先 strip 空白与提示行 |
| `rz-bin -I` 与 `e asm.arch` 不一致 | 两个工具各读各的默认配置 | 以 `rz-bin -I` 为准重开，`-a/-b` 显式给；把这条钉进工作流脚本 |

验证要点：出现任一异常先做三件事——`rz-bin -I` 对架构、`iS` 对基址、`aflj` 对函数数量；三者一致后再怀疑插件或版本差异。补丁类改动额外用 `px` 回读、并在新进程里复验一次，避免把内存层的假象当成已落盘。

## 进阶方向

- 把 triage 做成 CI 步骤：`rz-bin -I` 加 `rizin -q -c 'aaa;aflj'` 输出 JSON，用 schema 校验，回归时只 diff 新增函数。
- 用 `?v` 与 `?$` 表达式在会话内做循环和条件判断，把“取第 N 个函数地址”这类操作留在 rizin 里，减少导出再导入。
- 用 rz-pipe 导出基本块与指令流，喂给 angr 或 Unicorn 做符号执行与约束求解，形成静态定位加动态求解的闭环。
- 多架构固件的调用链重建：从向量表定位异常入口，`agf` 看块图，再回 `axt` 验证每条边，最后用 `rz-diff` 对比版本差异。
- 与 Ghidra 双向协作：rizin 出证据（字符串、段表、xref、字节），Ghidra 出伪代码；对齐一律用 vaddr，不要用文件偏移。

## 参考来源

- rizin 官方手册与 Book of rizin（命令集、`?` 帮助体系、`-e` 配置项）
- radare2 官方文档与 radare2book（历史命令对照，`doo` 改名为 `ood` 一类变化）
- rz-pipe 项目文档（Python 绑定、`cmdj` 返回结构）
- rz-ghidra 与 Cutter 项目文档（`pdg` 反编译、可视化面板）
- rz-bin 与 rz-diff（原 rabin2/radiff2）命令手册
- CTF Wiki 逆向工程与工具章节（常见考法与命令组合）
