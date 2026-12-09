---
title: CTF Reverse - Ruby / mruby 字节码逆向
categories: ["reverse"]
topics:
  - CRuby iseq 二进制与 YARB/RITE 头识别
  - mruby .mrb 段结构与 IREP 记录
  - eval/Marshal/自修改混淆链拆解
  - TracePoint 与 ObjectSpace 动态取证
signals:
  - 附件是 .rb / .mrb / .rbc，或是打包成单文件的 Ruby 可执行体
  - 文件开头有 52 49 54 45（RITE）或 59 41 52 42（YARB）
  - 源码里出现 eval(Base64.decode64(...)) / Marshal.load / Zlib::Inflate
  - strings 命中 RubyVM::InstructionSequence、_load、define_method、ObjectSpace
load_when: 题目给 Ruby 脚本、mruby 字节码或打包后的 Ruby 单文件，需要还原被 eval/Marshal 层层包裹的逻辑时。
---

# CTF Reverse - Ruby / mruby 字节码逆向

> **适用版本**：CRuby 2.7–3.4（iseq binary v4.x）、mruby 1.4–3.4（RITE 格式）、RubyEncoder/Ruby Packer 打包产物
> **最后更新**：2026-12-08
> **覆盖**：iseq `to_binary`/`to_a`/`load_from_binary`、mruby 段布局与 opcode、Marshal 二进制格式、eval 混淆链、TracePoint 追踪
> **参考**：Ruby 官方 `RubyVM::InstructionSequence` 文档、mruby 仓库 `doc/internal/opcodes.md`、`Marshal` 格式说明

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

Ruby 逆向的分岔点只有一个：**你拿到的是源码、CRuby 的 iseq 二进制、还是 mruby 的 `.mrb`**。三者的容器魔数不同，工具链也不同。CRuby 的 `RubyVM::InstructionSequence#to_binary` 产出以 `YARB`（`59 41 52 42`）开头的内部格式，只保证同版本间可 `load_from_binary`；mruby 的 `.mrb` 以 `RITE`（`52 49 54 45`）开头，后面跟 4 字节 ASCII 版本号。很多题面与工具文档把两者统称「RITE 格式」，实操时以文件头 4 字节为准。

| 题目特征 | 推断 |
| --- | --- |
| 纯文本 `.rb`，含 `eval(` 与长 base64 串 | 源码级混淆，先解 eval 链，不需要字节码工具 |
| 文件头 `52 49 54 45` | mruby `.mrb`，按段解析 `IREP`/`LVAR`/`DEBUG` |
| 文件头 `59 41 52 42` | CRuby iseq 二进制，用同版本 `load_from_binary` 或 `to_a` |
| 文件头 `7F 45 4C 46`，但 `strings` 里有 `RITE` | 打包过的单文件可执行，mruby 字节码嵌在数据段，先 `binwalk` |
| `.rbc` 后缀且内容高熵、带一小段 loader | 商业壳（RubyEncoder 类），loader 负责解密后 `load_from_binary` |
| `Marshal.load` + 十六进制常量 | 嵌套序列化，按 `\x04\x08` 头逐 token 解析 |
| 源码里 `$0 = ` 或 `at_exit` + `eval` | 自修改/延迟执行，静态读不全，必须动态跟 |
| 出现 `define_method` / `method_missing` / `send` 拼接 | 方法名运行时生成，`strings` 只能看到片段 |

Triage 顺序建议：先 `file` + `xxd -l 32` 定容器，再 `strings -a -n 5` 抓可见串（Ruby 字符串多为 UTF-8，不需要 `-el`），最后 `binwalk` 看有没有内嵌 ZIP 或第二段字节码。若文件是纯 `.rb`，直接 `ruby -c` 做语法检查、`ruby --dump insns` 出反汇编，成本最低。

## 核心知识点

### CRuby iseq：to_binary、to_a 与 load_from_binary

`RubyVM::InstructionSequence.compile(src)` 得到的对象有三种出口：

- `#disasm`：人类可读的反汇编，形如 `0000 putobject "flag"`、`0007 send <calldata:...>`。
- `#to_a`：结构化数组，**第 0 个元素就是魔数字符串 `"YARB"`**，随后是主版本、次版本、misc、标签、指令序列、异常表等。这是最可靠的版本指纹。
- `#to_binary`：序列化成可落盘的二进制，头部同样是 `YARB` + `ISEQ_MAJOR_VERSION`/`ISEQ_MINOR_VERSION`（Ruby 3.x 为 4.x 系列）。跨版本加载会直接抛 `RuntimeError`（binary format version mismatch），所以拿到 `.rbc` 先确认目标机 Ruby 版本。

版本标签在工具与题面里常被写作 `v1_0` / `v2_0` / `v3_0` 这类代际（对应 iseq 结构大改的几次：1.9 引入、2.x 稳定、3.x 调整指令编码），**但磁盘上的头始终是 4 字节魔数 + 两个版本字节**，不要按字符串去 grep `v3_0`。

加载侧对应 `RubyVM::InstructionSequence.load_from_binary(data)`，它在目标进程内重建 iseq，然后 `.eval` 即可执行——这也是壳的常见套路：解密 → `load_from_binary` → `eval`。

常用一行：

```ruby
RubyVM::InstructionSequence.compile(File.read("a.rb")).disasm
RubyVM::InstructionSequence.of(method(:foo)).to_a[0]   # => "YARB"
```

### mruby .mrb：RITE 头与段布局

`.mrb` 由 `mrbc -o out.mrb in.rb` 生成，布局是「定长头 + 若干具名段」：

| 偏移 | 长度 | 内容 |
| --- | --- | --- |
| 0x00 | 4 | 魔数 `RITE`（`52 49 54 45`） |
| 0x04 | 4 | 版本 ASCII，如 `"0003"`（1.x）、`"0004"`（1.4–2.x）、`"0300"`（3.x） |
| 0x08 | 2 | CRC16（对头部之后的全部字节计算，多项式 0x1021） |
| 0x0A | — | 段序列，每段 `4 字节段名 + 4 字节小端长度 + 载荷` |

段名只有三种：

- `IREP`：方法/块的字节码记录。每条记录先 4 字节记录长度，然后是 `uint16 nlocals`、`uint16 nregs`、`uint16 rlen`（寄存器区长度）、`uint16 clen`（捕获槽数），再是 `ilen` 条指令、常量池、符号表、子 irep 列表。
- `LVAR`：局部变量名表，调试用。
- `DEBUG`：行号表，把指令偏移映射回源码行。

IREP 载荷里的池条目带类型字节：`0x00` 字符串、`0x01` 符号、`0x02` 浮点、`0x03` 整数、`0x04` 负数……mruby 3.x 之后池格式有调整，跨版本解析必须先对齐 `RITE` 版本号。

工具侧：`mrbc -v` 打印编译器版本；`mruby -b file.mrb` 直接执行字节码（不编译源码）；`mruby -v -b file.mrb` 打开 verbose，会输出 irep 名、段偏移等加载信息，是最快的结构探测。真正的逐条反汇编要么用 `mruby --verbose` 的 dump，要么自写段遍历器（见脚本模板）。

### mruby opcode 与栈式语义

mruby 是寄存器+栈混合的虚拟机，指令定长 32 位：高 8 位 opcode，低 24 位按 opcode 解释为 `A`/`B`/`C` 三个操作数（`OP_ASGN` 系列用扩展字）。CTF 里高频出现的：

| opcode | 助记 | 语义 |
| --- | --- | --- |
| `OP_LOADNIL` | `LOADNIL` | `R(a) = nil` |
| `OP_LOADSELF` | `LOADSELF` | `R(a) = self` |
| `OP_LOADI` | `LOADI` | `R(a) = 有符号立即数 b` |
| `OP_STRING` | `STRING` | `R(a) = 池[b]` 的字符串 |
| `OP_GETGV`/`SETGV` | `GETGV` | 全局变量读写，flag 常驻 `$f` |
| `OP_GETUPVAR` | `GETUPVAR` | 闭包捕获，`b` 是外层层级、`c` 是槽号 |
| `OP_ENTER` | `ENTER` | 参数检查，`a` 编码必选/可选/rest 数量 |
| `OP_SEND`/`OP_SENDB` | `SEND` | 方法调用，`b` 是符号表下标，`c` 是参数个数 |
| `OP_RETURN` | `RETURN` | 返回 `R(a)` |
| `OP_EPILOGUE` | `EPILOGUE` | 3.2+ 的异常/ensure 收尾 |

`OP_SEND` 的操作数指向符号表，符号表里存的是方法名 Symbol——所以即使字符串被加密，`IREP` 的符号表里仍能看到 `puts`、`decode`、`xor` 这类名字，是定位关键函数的第一线索。

### Ruby 层混淆：eval、Marshal 与自修改

纯 `.rb` 题的套路高度集中：

1. `eval(Base64.decode64("..."))` 或 `eval(Zlib::Inflate.inflate(...))`：一层或递归多层。静态做法是把字面量抽出来手动解码，直到出现可读 Ruby。
2. `Marshal.load(File.binread("x"))`：Marshal 流可嵌套，且 `_load`/`marshal_load` 会在反序列化时执行代码——**分析时只解析不 `load`**。
3. `$0 = ...` + `at_exit { eval(...) }`：运行时重写自身或延迟执行，静态读不到最终逻辑。
4. `define_method(:"m#{i}")`、`method_missing`、`send` 拼接：方法名由运行时算出，`strings` 只能看到碎片。
5. `ObjectSpace.each_object(String)` 反查：程序在运行时枚举所有字符串找目标，逆向时同样的 API 就是我们的取证工具。
6. 商业壳（RubyEncoder 类）产出 `.rbc`：文件高熵，附一段 loader，运行时解密后调 `load_from_binary`。断在 `load_from_binary` 上直接 dump 明文 iseq 即可。

判断「是否还有一层」的实用信号：解码结果里仍出现 `eval`、`\x04\x08`（Marshal 头）、或长度是 4 的倍数的纯 base64 串。

### 静态定位：strings、binwalk、--dump insns

- `strings -a -n 5 file` 抓 UTF-8 串；Ruby 的 Symbol 与字符串都在常量池里，通常能直接看到提示语。
- `grep -a -o 'Marshal\|eval\|load_from_binary\|ObjectSpace'` 快速定位危险 API。
- `binwalk -e file` 找 append 的 ZIP/gzip；`__END__` 之后的 `DATA` 段也常藏第二份载荷。
- `ruby -c file.rb` 只做语法检查，不执行。
- `ruby --dump insns file.rb` 打印顶层 iseq 反汇编；对方法体需 `RubyVM::InstructionSequence.of`。
- `Ripper.sexp(src)` 出语法树，适合看被 `eval` 拼接前的结构。

### 动态：TracePoint、ObjectSpace 与 $LOADED_FEATURES

`TracePoint` 是 Ruby 自带的「调试器级」钩子，无需 gdb：`tp = TracePoint.new(:call, :return, :c_call, :raise) { |t| ... }`，`t.method_id`、`t.defined_class`、`t.self`、`t.path`、`t.lineno` 全可读。对手写 VM 或重度 `send` 的题，开 `:call` 全量记录后按调用树剪枝，比静态读快得多。

补充手段：

- `$LOADED_FEATURES` 列出所有已加载文件，能发现 `require` 进来的隐藏模块。
- `ObjectSpace.each_object(String) { |s| puts s if s =~ /flag/ }` 在解密完成后抓运行时明文。
- `ObjectSpace.each_object(Class).select { |c| c.instance_methods(false).any? }` 找动态定义的类。
- 覆盖 `Kernel#eval` 打印入参（脚本模板里给），可直接看到每一层解密结果。

## 攻击链与解题流程

### Step 1：容器定性与语言确认

> **目的**：确定是源码、CRuby iseq 还是 mruby 字节码，避免用错工具链。
> **命令**：`file a.bin; xxd -l 32 a.bin; strings -a -n 5 a.bin | head -30`
> **失败分支**：若头是 ELF 但 `strings` 出现 `RITE`，按「打包单文件」处理，先 `binwalk` 或按 `52 49 54 45` 搜偏移。

### Step 2：纯源码先做语法与反汇编

> **目的**：不执行任何代码就拿到控制流骨架。
> **命令**：`ruby -c a.rb; ruby --dump insns a.rb | head -80`
> **失败分支**：`--dump insns` 报错说明 Ruby 版本过低（<2.7）或文件被 `eval` 包裹，转到 Step 3 手动解混淆。

### Step 3：逐层剥 eval/Marshal

> **目的**：把嵌套载荷还原成可读 Ruby 或结构化数据。
> **命令**：脚本模板二（Marshal 解析器）；base64/zlib 用标准库手解。
> **失败分支**：解出的仍是二进制且以 `\x04\x08` 开头，说明还有一层 Marshal；以 `YARB` 开头则跳到 Step 5。

### Step 4：mruby 段遍历

> **目的**：从 `.mrb` 里取出 IREP、常量池与符号表，定位关键方法。
> **命令**：脚本模板三；配合 `mruby -v -b a.mrb` 看段偏移。
> **失败分支**：段名不是 `IREP/LVAR/DEBUG` 说明版本不匹配或文件被截断，先核对 `RITE` 后的 4 字节版本号。

### Step 5：版本对齐后装载/执行

> **目的**：让目标自己完成解密，或直接执行 iseq 验证语义。
> **命令**：`RubyVM::InstructionSequence.load_from_binary(File.binread("a.rbc")).eval`（务必在隔离环境）。
> **失败分支**：抛 `RuntimeError: wrong binary format version` 时换同版本 Ruby，或用 `to_a` 结构手工读指令。

### Step 6：动态取证与 flag 拼装

> **目的**：在解密完成的瞬间抓明文，避免继续逆算法。
> **命令**：TracePoint 脚本 + `ObjectSpace.each_object(String)` 过滤。
> **失败分支**：若 flag 由多段 `xor` 拼出，在 `:return` 事件里 dump 返回值，按调用顺序拼接。

## 常见变体与绕过

| 变体 | 触发条件 | 关键手法 | 备注 |
| --- | --- | --- | --- |
| 多层 base64 eval | 源码含超长 base64 串 | 循环解码直到出现 `def`/`require` | 注意末尾空格与换行 |
| zlib/deflate 包裹 | 出现 `Zlib::Inflate` | `zlib.decompress` 直接解 | 有时是 raw deflate，需 `-15` |
| Marshal 嵌套 | 常量以 `\x04\x08` 开头 | 静态 token 解析，不 `load` | `u` 类型会触发 `_load` |
| 自修改 `$0` | 出现 `$0 =` 与 `at_exit` | 动态跟 `:call`，或 hook `eval` | 静态看到的不是最终逻辑 |
| 方法名动态生成 | `define_method`/`send` 拼接 | TracePoint 记录 `method_id` | 名字在运行时才存在 |
| RubyEncoder 壳 | `.rbc` 高熵 + loader | 断在 `load_from_binary` dump | 商业壳，loader 会校验环境 |
| Ruby Packer 单文件 | ELF 内含 `RITE` | 从数据段切出 `.mrb` 再解析 | 内嵌 mruby 运行时 |
| 字节码版本不匹配 | `load_from_binary` 抛错 | 换对应 Ruby/mruby 版本 | 头两字节即版本 |
| 常量池加密 | `IREP` 池里全是高熵 | 找解密函数后批量还原 | 符号表通常仍是明文 |
| 反调试/环境检测 | 检查 `$PROGRAM_NAME`、`ENV` | patch 判断分支或直接 hook | 常见于商业壳 |

## 工具与脚本模板

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| `ruby` | 2.7–3.4 | `--dump insns`、`to_a`、`load_from_binary` |
| `mrbc` | mruby 1.4–3.4 | 编译 `.rb` → `.mrb`，`-v` 看版本 |
| `mruby` | 同上 | `-b` 执行字节码，`-v` verbose 段信息 |
| `binwalk` | 2.3+ | 找内嵌 ZIP/gzip/第二段字节码 |
| `xxd` / `hexdump` | 任意 | 读 `RITE`/`YARB` 头与段偏移 |
| `strings` | binutils 2.40+ | 抓常量池明文与 API 名 |
| `Ripper`（标准库） | Ruby 2.7+ | 语法树，辅助看拼接结构 |
| `TracePoint`（标准库） | Ruby 2.0+ | 运行时方法级追踪 |

第一段：TracePoint 全量调用追踪（含异常与返回），日志按缩进呈现调用树。

```ruby
# trace_all.rb 用法: ruby trace_all.rb target.rb
target = ARGV[0] or abort "usage: ruby trace_all.rb target.rb"
out = File.open("trace.log", "w")
depth = 0
tp = TracePoint.new(:call, :return, :c_call, :c_return, :raise) do |t|
  case t.event
  when :call, :c_call
    out.puts format("%s%s#%s  @ %s:%d", "  " * depth,
                    t.defined_class, t.method_id, t.path, t.lineno)
    depth += 1
  when :return, :c_return
    depth -= 1 if depth > 0
  when :raise
    e = t.raised_exception
    out.puts "!! #{e.class}: #{e.message} @ #{t.path}:#{t.lineno}"
  end
end
tp.enable { load target }
out.close
puts "log -> trace.log (#{File.size('trace.log')} bytes)"
```

第二段：`eval` 入参捕获（把每一层解密结果落盘，绕过自修改）。

```ruby
# hook_eval.rb 用法: ruby -r ./hook_eval.rb target.rb
module Kernel
  alias_method :__orig_eval, :eval
  def eval(src, *rest)
    loc = caller(1, 1).first rescue "?"
    File.open("eval.log", "a") do |f|
      f.puts "=== eval from #{loc} (#{src.to_s.bytesize} bytes)"
      f.puts src.to_s
    end
    __orig_eval(src, *rest)
  end
end
```

第三段：Marshal 流静态解析（不触发 `_load`，只打印结构与可疑串）。

```python
import sys

class Marshal:
    def __init__(self, data):
        self.b, self.i = data, 0
        assert self.b[:2] == b"\x04\x08", "not marshal v4.8"
        self.i = 2

    def byte(self):
        c = self.b[self.i]; self.i += 1; return c

    def long(self):
        c = self.byte()
        if c == 0:
            return 0
        if 5 <= c < 128:
            return c - 5
        if c >= 128 and c < 252:
            c -= 256
        if c > 0:
            n, x = c, 0
        else:
            if c < -4:
                return c + 5
            n, x = -c, -1
        for _ in range(n):
            x = ((x << 8) | self.byte()) & 0xFFFFFFFFFFFFFFFF
        return x

    def obj(self, depth=0):
        t = chr(self.byte())
        if t == '"':
            n = self.long(); s = self.b[self.i:self.i + n]; self.i += n
            if len(s) > 3:
                print("  " * depth + "STR", s[:80])
            return s
        if t == ':':
            n = self.long(); s = self.b[self.i:self.i + n]; self.i += n
            print("  " * depth + "SYM", s.decode("latin1"))
            return s
        if t == '[':
            n = self.long(); return [self.obj(depth + 1) for _ in range(n)]
        if t == '{':
            n = self.long(); return [self.obj(depth + 1) for _ in range(n * 2)]
        if t in 'i':
            return self.long()
        if t == 'l':
            sign = chr(self.byte()); n = self.long()
            self.i += n
            return 0
        if t == 'f':
            n = self.long(); self.i += n
            return 0.0
        if t == 'o':
            cls = self.obj(depth + 1); n = self.long()
            print("  " * depth + "OBJ", cls)
            return [self.obj(depth + 1) for _ in range(n * 2)]
        if t == 'u':
            cls = self.obj(depth + 1)
            print("  " * depth + "USER-MARSHAL(危险 _load)", cls)
            return self.obj(depth + 1)
        if t == 'U':
            cls = self.obj(depth + 1)
            print("  " * depth + "USER-DEF", cls)
            return self.obj(depth + 1)
        if t in 'TF0':
            return {'T': True, 'F': False, '0': None}[t]
        raise ValueError("unhandled token %r at %d" % (t, self.i - 1))

m = Marshal(open(sys.argv[1], "rb").read())
m.obj()
print("consumed", m.i, "of", len(m.b))
```

第四段：mruby `.mrb` 段遍历与 IREP 头解析。

```python
import struct, sys

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"RITE", d[:4]
print("version", d[4:8].decode("latin1"), "crc16", hex(struct.unpack("<H", d[8:10])[0]))
off = 10
while off + 8 <= len(d):
    sid, size = d[off:off + 4], struct.unpack("<I", d[off + 4:off + 8])[0]
    body = d[off + 8:off + 8 + size]
    print("section", sid.decode("latin1"), "size", size, "at", off)
    if sid == b"IREP" and size >= 8:
        rlen = struct.unpack("<I", body[:4])[0]
        nlocals, nregs = struct.unpack("<HH", body[4:8])
        print("  record_len", rlen, "nlocals", nlocals, "nregs", nregs)
    off += 8 + size
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 CRuby 的 `YARB` 当 mruby 的 `RITE` | 用 `mruby -b` 打不开 | `xxd` 前 4 字节，`59 41 52 42` 为 CRuby |
| 跨版本 `load_from_binary` | `RuntimeError` 版本不匹配 | 比对 `to_a[1]`/`to_a[2]` 与目标 Ruby |
| 直接 `Marshal.load` 不可信数据 | 触发 `_load` 执行代码 | 只用 token 解析器静态看 |
| 误以为 `to_a` 首个元素是版本号 | 索引整体偏移 | `to_a[0]` 实为魔数 `"YARB"` |
| `.mrb` 段名对不上 | 解析越界或乱码 | 版本号与 mruby 版本必须匹配 |
| 忽略 CRC16 | 改字节后加载失败 | 重算 CRC16 或跳过校验（patch loader） |
| 把 `strings -el` 用于 Ruby | 抓不到 UTF-8 串 | Ruby 串多为单字节 UTF-8 |
| `mrbc -v` 当反汇编用 | 只打印版本信息 | 用 `mruby -v -b` 或自写段遍历 |
| `eval` hook 后程序行为变化 | 参数数量/可见性差异 | 用 `alias_method` 保留原方法并透传 `*rest` |
| 打包体里直接搜 `RITE` 失败 | 字节码被压缩/加密 | 先 `binwalk`，再在 loader 解密处 dump |

## 进阶方向

- 自写 mruby IREP 反汇编器：按 32 位指令拆 `A/B/C`，对照 `doc/internal/opcodes.md` 输出助记符与跳转目标。
- CRuby iseq 的 `catch table`（异常/ensure 表）是控制流还原的关键，`to_a` 里以扁平数组给出，需按标签重建边。
- 对 RubyEncoder 类壳，在 `load_from_binary` 上下断点 dump 明文 iseq，再用 `to_a` 重建源码结构。
- 把 TracePoint 日志喂给调用图工具（如自写 dot 导出），可从海量 `send` 中筛出解密路径。
- 研究 mruby 3.x 的池格式变化（字符串/符号分离存储），可写出跨版本通用的常量提取器。

## 参考来源

1. [RubyVM::InstructionSequence 官方文档](https://docs.ruby-lang.org/en/3.3/RubyVM/InstructionSequence.html) — 访问于 2026-12-08
2. [Ruby 官方文档站（TracePoint）](https://docs.ruby-lang.org/en/3.3/TracePoint.html) — 访问于 2026-12-08
3. [Ruby 官方文档站（Marshal）](https://docs.ruby-lang.org/en/3.3/Marshal.html) — 访问于 2026-12-08
4. [Ruby 官方文档站（ObjectSpace）](https://docs.ruby-lang.org/en/3.3/ObjectSpace.html) — 访问于 2026-12-08
5. [mruby GitHub 仓库](https://github.com/mruby/mruby) — 访问于 2026-12-08
6. [mruby opcodes 说明](https://github.com/mruby/mruby/blob/master/doc/internal/opcodes.md) — 访问于 2026-12-08
7. [mruby 官方站点](https://mruby.org/) — 访问于 2026-12-08
8. [Ruby 语言主仓库](https://github.com/ruby/ruby) — 访问于 2026-12-08
9. [Ruby Packer（单文件打包）](https://github.com/pmq20/ruby-packer) — 访问于 2026-12-08
10. [Ripper 文档](https://docs.ruby-lang.org/en/3.3/Ripper.html) — 访问于 2026-12-08
