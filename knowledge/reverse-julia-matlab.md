---
title: "CTF Reverse - Julia 与 MATLAB/MEX 程序逆向"
categories: ["reverse"]
topics:
  - "Julia JIT 与 sysimage 特征"
  - "Multiple dispatch 方法表"
  - "MEX 动态库分析"
  - "MATLAB pcode 与 mcc 加密产物"
signals:
  - "二进制出现 jl_ 前缀符号或依赖 libjulia"
  - "目录含 .ji 文件与 sysimage .so"
  - "MATLAB 产物含 .mexw64/.mexa64 与 mclmcrrt 依赖"
  - "运行时打印 MATLAB Runtime 版本横幅"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Julia 与 MATLAB/MEX 程序逆向

> **适用版本**：Julia 1.6–1.11（sysimage 与 `.ji` 序列化在大版本间有差异，跨版本需实测）；MATLAB R2016b–R2024b 及 MATLAB Runtime 9.x；Ghidra 11.x
> **最后更新**：2026-12-10
> **覆盖**：Julia 运行时识别、sysimage 提取、`julia_` 函数命名、MEX 的 mexFunction 与 mxArray、pcode/ctf 归档
> **参考**：Julia 官方文档（PackageCompiler、Embedding）、Julia 源码 `src/` 目录、MathWorks 官方文档（MEX API、pcode）、Ghidra 官方文档、LLVM 文档

**与既有文章的分工**：`reverse-static-analysis.md` 讲通用反编译流程，`reverse-ida-ghidra-automation.md` 讲脚本化批处理；本文只处理 Julia 动态语言运行时产物与 MATLAB 生态（MEX/pcode/CTF）这两类非 C 原生二进制。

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

**信号一：`jl_` 前缀符号或 `libjulia` 依赖。** `nm -D` 里出现成片的 `jl_` 导出（`jl_apply_generic`、`jl_gc_*`、`jl_type_infer`），或 `ldd` 显示依赖 `libjulia.so.1`/`libjulia-internal.so`，基本可判定是 Julia 运行时。PackageCompiler 产出的可执行文件本身很小，真正的逻辑在 `lib/julia/sys.so`。只有 `julia_` 前缀而没有 `jl_` 时，说明拿到的是 AOT 镜像而非完整运行时。

**信号二：`.ji` 与 sysimage 三件套。** 目录里同时出现 `bin/<app>`、`lib/julia/sys.so`（Windows 为 `sys.dll`）、`share/julia/*.ji`，是 PackageCompiler `create_app` 的标准布局。`.ji` 是序列化的 IR 与元数据，`sys.so` 是 AOT 机器码，二者的格式版本必须与启动器严格匹配。版本对不上时程序会在启动瞬间报错退出，拿不到任何栈信息。

**信号三：MATLAB 生态的固定后缀。** `.mexw64`/`.mexa64`/`.mexmaci64`/`.mexmaca64` 是 MEX 共享库按平台区分的后缀；`.ctf` 是 MATLAB Compiler 的加密归档；`.p` 是 pcode。看到 `mclmcrrt9_x.dll`/`libmclmcrrt.so` 依赖，说明是经 `mcc` 打包、依赖 MATLAB Runtime 的程序。

**信号四：MATLAB Runtime 横幅与 MCR 符号。** 启动时打印 `MATLAB Runtime` 版本或 MathWorks copyright 横幅，或 `strings` 里出现 `mclInitializeApplication`、`mclTerminateApplication`、`MCR` 字样，都指向 MCR 打包产物。共享库形态（`libfoo.so`）通常不打印横幅，只能靠符号与依赖判断。

**信号五：JIT 痕迹与内嵌脚本。** 普通 `julia script.jl` 不会被包成独立程序：二进制里没有 `julia_` 前缀，却能看到内嵌脚本文本和 `@Base/client.jl` 这类路径串。栈回溯里出现 `julia_<name>_<hash>` 则说明命中了 AOT 编译的方法。

Triage 决策（按序命中即停）：

1. `jl_` 符号加 `libjulia` 依赖 → 走 Julia 全运行时路线，按 §3 的 `Base._start` 链路找用户入口。
2. `julia_` 前缀 + 极小启动器 + `lib/julia/sys.so` → PackageCompiler AOT 产物，按 §2 的命名规则批量还原。
3. 后缀是 `.mexw64`/`.mexa64` → 标准 PE/ELF，直接进 §5 找 `mexFunction`。
4. 出现 `.ctf` 或 `mclmcrrt` 依赖 → MATLAB Runtime 路线，进 §6 做动态 dump。
5. 只有 `.m`/`.p` 这类源码级文件 → 读明文或同版本 MATLAB 执行，不做二进制逆向。

## 核心知识点

### 1. Julia 程序的构成：启动器、sysimage 与用户包

Julia 不是「编译成 exe」的语言：`julia` 启动器只是薄壳，负责解析 CLI 并加载 `libjulia`；真正的代码分布在三处——启动器（`bin/julia` 或 PackageCompiler 生成的 `bin/app`）、系统镜像 sysimage（`sys.so`/`sys.dll`，内含序列化 IR 加 AOT 机器码）、用户包（`.ji` 预编译缓存或源码）。PackageCompiler 的 `create_app` 把这三样按 `bin/`、`lib/julia/`、`share/julia/` 摆好，入口约定为返回 `Cint` 的 `julia_main()`。

```bash
nm -D ./bin/chall | grep -c ' T jl_'                 # 运行时符号数，AOT 程序常见几十到上百
nm -D ./bin/chall | grep -E 'julia_main|jl_init'     # PackageCompiler 入口
ldd ./bin/chall | grep -i julia                      # 依赖 libjulia.so.1 还是 libjulia-internal
ls ./lib/julia/*.so ./share/julia/*.ji 2>/dev/null   # 镜像 + 预编译缓存
strings -n 8 ./lib/julia/sys.so | grep -m3 'julia version'
```

失败分支：`nm -D` 报 `no symbols` 说明符号被 strip，改在 `strings` 里搜 `libjulia`、`julia_main`、`julia version` 判定；Windows 产物没有 `ldd`，改用 `objdump -p` 或 `dumpbin /dependents`。

### 2. JIT 产物特征：julia_ 命名、jl_apply_generic 与方法表

每个被编译器实例化的方法都会得到 `julia_<funcname>_<hash>` 这样的名字，hash 由类型签名派生（同名函数的不同签名是不同 hash，算法不是公开 API，禁止跨版本硬编码）。因为 Julia 是 multiple dispatch，调用点不直接 `call` 目标函数，而是把函数对象与参数元组准备好后调到 `jl_apply_generic`（实现在 `src/gf.c`），再由方法表按 type signature 查表跳转。所以静态看一个 Julia 程序，看到的多是「分发器 + 参数构造」，用户逻辑要么在 AOT 的 `julia_*` 里，要么等 JIT 运行时才生成。

```python
# Ghidra Script（Jython）：按 julia_ 前缀批量建函数并注释
st = currentProgram.getSymbolTable()
for s in st.getAllSymbols(True):
    if not s.getName().startswith("julia_"):
        continue
    f = createFunction(s.getAddress(), s.getName())
    if f is not None:
        f.setComment("Julia AOT method: " + s.getName())
```

失败分支：符号 strip 后 `julia_` 名字全丢，只能按「谁在构造参数元组、谁紧邻调用 `jl_apply_generic`」聚类；连 `jl_apply_generic` 也被去符号化时，用 Ghidra 按导入表地址做 `References to` 反查（需实测）。

### 3. sysimage：导出工具与 Base._start 调用链

sysimage 的写出入口在 `src/staticdata.c`（`jl_save_system_image`），AOT 导出在 `src/aotcompile.cpp`——`jl_dump_native`、`jl_dump_object`、`jl_dump_bitcode` 这一族就是 PackageCompiler 通过 `julia --output-o`/`--output-ji`/`--output-bc` 调用的后端；旧资料里的 `jl_dump_sysimg` 是同一用途的称呼，具体符号名随版本变化，需实测。`.ji` 存序列化 IR 与元数据，`sys.so` 存机器码与数据段。

调用链是：`jl_init` → `jl_init_with_image` 家族（读 sysimage）→ `jl_parse_eval_all` → `Base._start()`（`base/client.jl`）→ `exec_options` → `include`/`Core.eval` → 用户代码；PackageCompiler 应用则从 `julia_main()` 进 AOT 后的 `julia_julia_main_<hash>`。静态反编译只能看到运行时分发的分发器，是因为用户代码要到很晚才被 `Core.eval` 注入内存。

```bash
gdb -q ./bin/chall -ex 'b jl_apply_generic' -ex run -ex 'bt 15' -ex quit
nm -D ./lib/julia/sys.so | grep -E 'julia_.*(_start|julia_main)' | head
objdump -T ./bin/chall | grep -i julia_main
```

失败分支：`jl_apply_generic` 断点命中极频繁，先 `ignore` 计数或按 `nargs`/首参类型设条件；`Base._start` 无符号时改断 `jl_toplevel_eval_flex`，或用 `--sysimage-native-code=no` 复跑对比行为差异。

### 4. MATLAB 三档：.m 明文、pcode 与 mcc 加密产物

`.m` 是明文源码；`pcode file.m` 生成 `file.p`，官方文档明说它已被混淆、不可读，实际是解释器专用的中间表示，跨 MATLAB 版本不保证兼容，且同名时 MATLAB 优先执行 `.p`。`mcc`（MATLAB Compiler）把源码与依赖打包成可独立分发的程序，源码通常以加密形式进入 `.ctf` 归档，可执行文件里只剩启动逻辑与解密加载路径。判档顺序固定：有 `.m` 直接读；只有 `.p` 就用同版本 MATLAB 跑或动态观察；最后才是必须动态 dump 的 `.ctf`。

```bash
file ./chall.mexw64 ./run_chall.exe ./chall.ctf
ls -l ./chall.m ./chall.p                    # 同名时 .p 优先执行
strings -n 5 ./chall.p | head -20            # pcode 头部 + 少量明文字符串
unzip -l ./chall.ctf 2>&1 | head -3          # 多数版本不是 zip，报错属正常探路
strings -n 6 ./chall.ctf | grep -m5 -iE 'mclmcr|MATLAB|ctf'
```

失败分支：`.p` 在当前版本加载报格式错误，说明 pcode 版本不符，装题面同版本 MATLAB 再跑；`.ctf` 用 `unzip` 报 not a zip 时不要跟格式纠缠，直接转 §6 动态路线。

### 5. MEX：mexFunction 签名与 mxArray 取数

MEX 文件不是专有格式：`.mexw64` 是 PE DLL，`.mexa64` 是 ELF 共享库，`file` 与 `objdump -T` 直接认。MATLAB 只约定一个导出入口 `mexFunction(int nlhs, mxArray *plhs[], int nrhs, const mxArray *prhs[])`，按文件名去后缀注册成同名函数，没有它就加载失败。参数全是不透明句柄 `mxArray`：维度用 `mxGetM`/`mxGetN`，元素数用 `mxGetNumberOfElements`，实数数据指针用 `mxGetPr`，非 double 或复数用 `mxGetData`（R2018a 起复数改交错存储，`mxGetPi` 行为需实测），字符串用 `mxGetString(prhs[i], buf, len)`——校验逻辑多半就在取串之后的 `strcmp` 或逐字符比较里。

```c
/* 典型 MEX 校验骨架（R2018a 之前的 double 写法） */
void mexFunction(int nlhs, mxArray *plhs[], int nrhs, const mxArray *prhs[]) {
    char buf[64];
    if (nrhs != 1 || !mxIsChar(prhs[0])) { mexErrMsgTxt("bad input"); return; }
    if (mxGetString(prhs[0], buf, sizeof buf) != 0) { mexErrMsgTxt("too long"); return; }
    if (buf[0] == 'f' && buf[1] == 'l')
        plhs[0] = mxCreateDoubleScalar(1.0);
    else
        plhs[0] = mxCreateDoubleScalar(0.0);
}
```

失败分支：`objdump -T` 找不到 `mexFunction` 却存在别的 `mex` 前缀入口，说明是老式 Fortran MEX 或被包装过（需实测）；`mxGetPr` 返回空指针说明该参数不是 double 实矩阵，先用 `mxGetClassID` 判类型再选 `mxGetData`。

### 6. MATLAB Runtime：mclmcrrt、ctf 归档与解包思路

`mcc` 产物（独立 exe 或共享库）不内嵌 MATLAB，运行时依赖 MATLAB Runtime（MCR）。最硬的指纹是 `mclmcrrt9_x.dll`/`libmclmcrrt.so`：它是运行时代理层，把 `mcl*`、`mx*` 一族调用转发给真正的 MCR 库；机器上没装对应 MCR 时会直接报找不到 `mclmcrrt`。`.ctf` 是单一归档文件，内部按「文件表 + 加密块」组织，布局随版本变化且无公开规范（需实测）。启动顺序大致是：程序 `main` → MCR 初始化调用 → 生成的 `<component>Initialize` → 组件函数；用户的 `.m`/`.p` 存在 `.ctf` 里，由 MCR 在初始化阶段解密后加载。

解包不靠猜格式而靠动态：`strings` 里搜 `ctf`、`decrypt`、`corrupt`、`invalid` 一类错误串以定位解密与校验函数；以 MCR 初始化调用为锚点断下，返回后 dump 进程内存；在 dump 里按 MATLAB 明文特征（`function `、`%` 注释行、`end`）搜索；或 hook 文件读取 API 抓解密后的缓冲区。

```bash
# 1) 依赖与错误串：错误串常直接点出 ctf/解密入口
strings -n 6 ./chall.exe | grep -iE 'ctf|mclmcr|decrypt|corrupt'
objdump -p ./chall.exe | grep -i mclmcrrt
# 2) 以 MCR 初始化调用为锚，返回后 dump 进程内存
gdb -q ./chall.exe -ex 'b *0x401000' -ex run -ex 'dump memory out.bin 0x600000 0x700000'
# 3) 在 dump 里搜 MATLAB 明文特征
grep -aob 'function ' out.bin | head
```

失败分支：dump 里只有成块密文，说明解密分块或惰性执行，改在组件函数首次被调用时抓参数；只拿到 `.p` 说明发布时已 pcode 化，回 §4 用同版本 MATLAB 执行。

## 攻击链与解题流程

### Step 1：判产物族

**目的**：几十秒内决定走 Julia 链、MEX 链还是 CTF 链，避免拿 ELF 工具硬啃动态语言产物。

**命令**：

    file chall; ldd chall 2>/dev/null | head -5
    nm -D chall 2>/dev/null | grep -c ' T jl_'; nm -D chall | grep -c 'julia_'
    ls chall.mex* chall.ctf lib/julia share/julia 2>/dev/null

**失败分支**：`ldd` 无输出（静态链接或 Windows 产物）改用 `objdump -p` 看导入表；`nm` 无符号先 `strings -n 6 | grep -m3 libjulia`，两者皆空则回通用静态分析流程。

### Step 2：strings 提错误信息与函数名

**目的**：校验失败提示、断言文本、函数名往往直接给出语义锚点，成本远低于反编译；Julia 侧优先找 `@assert` 展开出的 `AssertionError` 文本与 `error("...")` 的 `ErrorException` 消息，它们的引用点通常紧贴 `Base.throw` 调用。

**命令**：

    strings -n 5 ./chall | grep -iE 'flag|wrong|correct|invalid|assert|error'
    strings -n 5 ./chall | grep -iE 'julia|matlab|mexFunction|mclmcr'

**失败分支**：命中全是运行时噪声，改试 UTF-16（`strings -e l`）与压缩层（`binwalk -e`）；字符串被拆成单字符说明是运行时拼接，转 Step 3/4 看构造逻辑。

### Step 3：Julia 侧定位用户 main

**目的**：从 `Base._start` 或 `julia_main` 往下走到用户逻辑，不在分发器里打转。

**命令**：

    gdb -q ./bin/chall -ex 'b julia_main' -ex run -ex 'bt 8' -ex quit
    nm -D ./lib/julia/sys.so | grep -c 'julia_'
    julia --sysimage ./lib/julia/sys.so -e 'println("probe")'   # 能加载即可复用镜像

**失败分支**：`julia_main` 未导出说明不是 PackageCompiler 应用，改断 `jl_apply_generic` 并用 Step 2 拿到的函数名过滤；镜像加载报 version mismatch 说明启动器与 sysimage 版本不一致，装同版本 Julia 再试。

### Step 4：MATLAB 侧定位 mexFunction 校验

**目的**：在 MEX 里找到取参与比较的位置，把输入约束还原出来。

**命令**：

    objdump -T ./chall.mexa64 | grep -i mexF         # 确认导出入口
    objdump -d ./chall.mexa64 --start-address=0x...  # 对入口附近反汇编

**失败分支**：入口只是转发（调 `mexCallMATLAB` 或进 `.ctf` 里的实现），说明校验在 MATLAB 侧，转 Step 5 的 CTF 路线；纯 Windows 产物改用 `dumpbin /exports`。

### Step 5：交叉引用反推输入并验证

**目的**：把比较点还原成约束，最后用原程序跑通，避免只拿到「看起来像 flag」的常量。

**命令**：在 Ghidra 里对每个比较常量做 `References to`，或用 `z3`/`angr` 复刻分支；验证时双跑 `./chall <candidate>` 与 `matlab -batch "check('candidate')"`。

**失败分支**：常量是运行时算出的（哈希、加密、压缩），改为逆推算法或在比较处断下直接读两侧缓冲区；原程序跑不起来先解决 MCR/Julia 版本匹配，再谈验证。

## 常见变体与绕过

- Julia 只 JIT 不 AOT（`julia script.jl`）：二进制里没有 `julia_` 符号，先用 `strings` 提内嵌脚本，再用 `--trace-compile` 观察编译单元，别硬反编译机器码。
- sysimage 关了原生代码（`--sysimage-native-code=no`）：镜像只剩 IR，静态反编译无货，改用 `jl_dump_bitcode` 导出或运行时 dump JIT 页。
- 源码删光只剩 `.ji`：`.ji` 不能当源码读，改为调用导出函数做黑盒测试，或从 `jl_get_binding` 的返回值逆推。
- MEX 用自定义 class 或复数：`mxGetPr` 不可用，先 `mxGetClassID`，再按 class 选 `mxGetData` 与元素步长。
- `.p` 与 `.m` 同名：MATLAB 优先 `.p`，改 `.m` 完全无效；确认时删掉或改名 `.p`，再看加载行为是否变化。
- `.ctf` 与机器或版本绑定：换机器、换 MCR 版本都可能跑不起来，先在目标机复现启动再 dump；跨机器拿到的 dump 可能解不开。

## 工具与脚本模板

**一键判族**：对最常见的一组候选文件打印类型与关键指纹，命中行即决定后续章节。`-n 5` 是 strings 的最短串长，太短会淹没在编译期常量里。

    for f in chall chall.exe chall.mexw64 chall.mexa64 chall.ctf; do
      [ -f "$f" ] || continue
      echo "== $f"; file "$f"
      strings -n 5 "$f" | grep -m4 -iE 'julia|mclmcr|mexFunction|MATLAB'
    done

**Julia 符号筛选**：用 `nm -D` 输出过滤两类前缀，`set` 去重后只打印前 12 个，用来快速判断是运行时还是 AOT；Windows 下把 `nm` 换成 `dumpbin /exports`。

    import re, subprocess
    def pick(path):
        out = subprocess.run(["nm", "-D", path], capture_output=True, text=True).stdout
        return sorted(set(re.findall(r"\b(jl_[\w]+|julia_[\w]+)\b", out)))
    syms = pick("chall")
    print(len(syms), syms[:12])

**Ghidra 批处理**：`analyzeHeadless` 的第一个参数是项目目录、第二个是项目名，`-import` 指定目标，`-postScript` 在分析结束后执行脚本（即 §2 的脚本），`-deleteProject` 用完即删。

    analyzeHeadless.bat C:\ghidra_proj ctfproj -import chall.mexw64 \
      -scriptPath .\scripts -postScript RenameJulia.py -deleteProject

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 `jl_` 当应用符号 | 反编译全是 GC 与分发器 | 应用逻辑在 `julia_` 前缀或 sysimage 内，先分层再看 |
| 拿 `.ji` 当 ELF 解析 | `file` 只说 data，readelf 报错 | 它是序列化 IR，交给同版本 Julia 或 `--output-ji` 生态 |
| 以为 sysimage 含源码 | 只见分发器，没有字符串比较 | AOT 只留机器码，源码在内嵌脚本或 `.ji` 元数据里 |
| 直接改 `.p` 旁边的 `.m` | 改完结果不变 | 同名时 `.p` 优先，先删或改名 `.p` 再验证 |
| 在 MEX 里找 `main` | 找不到入口、导出表只有 `mexFunction` | MEX 入口固定是 `mexFunction`，`DllMain` 只是加载钩子 |
| 直接 `unzip` `.ctf` | 报 not a zip 就放弃 | 归档是加密容器，需动态 dump 解密后的内容（需实测） |

**验证三件套**：符号清单与 `nm`/`objdump` 输出一致；还原的约束喂原程序（或 `matlab -batch`、`julia --sysimage`）得到与题面一致的输出；对 `.ctf` 路线，dump 出的明文能独立还原出校验函数且与运行时行为吻合。

## 进阶方向

- 写 Ghidra 的 Julia 符号恢复脚本：按 `julia_` 前缀加「调用 `jl_apply_generic` 时压入的参数个数」做启发式聚类，恢复函数边界。
- 反向解析 sysimage：从 `jl_save_system_image` 的布局读方法表与 `.ji` 元数据，导出包名与方法签名清单。
- 适配 R2018a 起的交错复数 MEX API：`mxGetPr`/`mxGetPi` 语义变化后，校验逻辑的取数路径要重新建模（需实测）。
- `.ctf` 解密的内存取证：在 MCR 加载点下硬件断点，导出完整解密目录树而不是单文件。
- Julia 的 LLVM IR 层恢复：`--output-bc` 出的 bitcode 用 `llvm-dis` 阅读，比机器码可读得多，也便于跨版本比对。

## 参考来源

1. Julia 官方文档 —— Embedding Julia（`jl_init`、`jl_parse_eval_all`、`jl_get_binding`）：https://docs.julialang.org/en/v1/manual/embedding/ — 访问于 2026-12-10
2. PackageCompiler.jl 官方文档（`create_sysimage`、`create_app`、`julia_main` 约定）：https://julialang.github.io/PackageCompiler.jl/stable/ — 访问于 2026-12-10
3. Julia 源码 `src/` 目录（`gf.c` 的分发器、`staticdata.c` 与 `aotcompile.cpp` 的镜像导出）：https://github.com/JuliaLang/julia/tree/master/src — 访问于 2026-12-10
4. MathWorks `mex` 参考页（MEX API 与编译入口）：https://www.mathworks.com/help/matlab/ref/mex.html — 访问于 2026-12-10
5. MathWorks `pcode` 参考页（pcode 生成与 `.p` 优先加载）：https://www.mathworks.com/help/matlab/ref/pcode.html — 访问于 2026-12-10
6. Ghidra 与 LLVM 官方文档（headless 批处理 / `llvm-dis` 读 bitcode）：https://ghidra-sre.org/ 、https://llvm.org/docs/ — 访问于 2026-12-10
