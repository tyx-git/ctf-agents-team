---
title: CTF Web - 执行原语替换（词法层抹掉危险函数）
categories: ["web"]
topics:
  - PHP FFI
  - 反射与回调
  - JSP ScriptEngine
  - .NET Expression
  - 词法检测
signals:
  - 源码没有 eval/system/exec 等函数名，却出现 FFI::cdef 或 Closure::fromCallable
  - 字符串常量表出现 system/cmd 但调用点是反射 API
  - php.ini 的 ffi.enable 为 preload 且预加载脚本含 FFI 绑定
  - JSP 中出现 ScriptEngineManager 或 MethodHandles.Lookup
  - .NET 程序集引用 System.Linq.Expressions 或 Delegate.DynamicInvoke
  - 运行时调用栈出现 Closure、Reflection 或 Expression 帧
  - 动态调用点的参数直接来自请求且没有白名单
  - 函数名由字符串拼接或变量函数构造，静态 grep 命中不到
load_when: 当目标代码或样本中危险函数名被抹掉、只剩 FFI/反射/回调/表达式树等间接调用面，需要判断等价执行原语与检测点时加载本文。
---

# CTF Web - 执行原语替换（词法层抹掉危险函数）

> **适用版本**：PHP 7.4–8.4（FFI 自 7.4、`ffi.enable=preload` 自 8.0）、JDK 8–21（Nashorn 在 15 移除）、.NET Framework 4.x 与 .NET 6–9；以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：PHP/JSP/.NET 三栈的间接调用原语、词法与字节码检测点、无害验证脚本与常见误判。
> **参考**：PHP FFI/Closure/Reflection 手册、OpenJDK JEP 372、Microsoft Learn 的 Delegate/Expression 文档。
> **边界**：与 `knowledge/web-webshell-php-av-bypass.md` 的分工：该文按 PHP 版本讲回调族与变量函数的存活边界，本文跨 PHP/JSP/.NET 三栈做「危险函数名消失后调用点长什么样」的原语替换与检测对照。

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

1. 源码里搜不到 `system`、`exec`、`shell_exec`、`eval`，但出现 `FFI::cdef`、`Closure::fromCallable`、`ReflectionFunction` → 危险函数名被替换成间接调用原语。
2. 字符串常量表出现 `system`、`/bin/sh`、`cmd.exe`，而对应调用点是 `->invoke()`、`->call()`、`DynamicInvoke()` → 原语参数化，静态规则只查函数名会漏。
3. `php -i` 显示 `ffi.enable => preload`，且 `opcache.preload` 指向的脚本里出现 `FFI::cdef` → FFI 原语被放在启动期，请求期只剩 CData 方法调用。
4. JSP/Java 样本出现 `ScriptEngineManager`、`getEngineByName`、`MethodHandles.lookup()`、`findVirtual` → 脚本引擎或方法句柄替代了 `Runtime.exec`。
5. .NET 程序集引用 `System.Linq.Expressions`、`System.Reflection.Emit`，或方法体出现 `Expression.Lambda(...).Compile()` → 表达式树在运行期生成委托。
6. 运行时异常栈出现 `Closure::__invoke`、`ReflectionFunction::invoke`、`Expression.Lambda` 帧 → 说明执行路径经过间接层，而非直接函数调用。
7. 请求参数被直接传入 `call_user_func`、`array_map`、`usort` 的回调位置，且没有白名单 → 回调注入面，等价于任意函数调用。
8. 函数名以 `'sys'.'tem'`、`$f = 'sys'; $f.'tem'`、变量函数 `$name(...)` 形式出现 → 词法层拆分，需做常量折叠或运行时追踪。
9. 代码里出现 `#[ReturnTypeWillChange]`、`__call`、`__invoke` 等魔术方法，配合动态属性 → 可能把调用转发到内部对象。
10. 同一文件既没有 `include` 也没有网络请求，却能触发外部命令 → 执行原语一定来自扩展或运行时内置能力（FFI、脚本引擎、表达式树）。
11. 样本里出现 `array_map`/`usort` 但回调参数是一个请求字段 → 回调注入，执行目标由用户输入决定。
12. 异常栈里出现 `call_user_func_array` 且参数数组来自 `$_GET`/`$_POST` → 间接调用的输入面在请求层，需回溯过滤逻辑。

## 核心知识点

### 危险函数名不是执行的必要条件

所有图灵完备的宿主语言都提供至少一条「间接调用」路径：把函数/方法/委托当作值传递，或在运行期构造调用。词法检测如果只匹配 `system(`、`Runtime.getRuntime().exec(` 这类字面量，就会在间接层失效。真正的判据是**调用点是否能到达执行原语**，以及**参数是否可控**，而不是源码里出现了哪个名字。

从检测视角看，需要同时回答三个问题：调用目标从哪里来（常量、请求、反射查找）、调用发生在哪一层（用户代码、扩展、JIT 生成）、调用的参数是否经过校验。只回答第一个问题，仍会漏掉「目标名是常量但调用点被隐藏」的样本。

### PHP 8 的原语矩阵：FFI、Closure、Reflection、回调

PHP 提供了多层间接调用面：

- `FFI::cdef()` 声明 C 函数签名并返回 `FFI\CData`，随后可直接调用其方法。PHP 8.0 起 `ffi.enable` 默认 `preload`，`FFI` 类 API 仅限 CLI 与预加载文件，但**预加载阶段创建的 `FFI\CData` 对象可以被普通请求脚本调用其方法**。
- `Closure::fromCallable()` 把任意 callable 转成闭包，`ReflectionFunction::invoke()`/`invokeArgs()` 可直接调用函数，二者都能让危险函数名只出现在字符串参数里。
- `array_map`、`array_filter`、`usort`、`preg_replace_callback`、`register_shutdown_function`、`set_error_handler` 接受 callable，回调位置可被用户输入影响。
- PHP 8.1 的 first-class callable 语法 `strlen(...)` 生成闭包，语义等价但语法更隐蔽。

这些原语的共同点是：**调用点看起来像普通函数调用或对象方法调用，危险函数名只作为数据存在**。

### JSP/Java 的原语：脚本引擎与方法句柄

Java 侧最常见的替代是 `ScriptEngineManager`：`getEngineByName("js")` 在 JDK 8–14 可用 Nashorn，JDK 15 起 Nashorn 被移除（JEP 372），`getEngineByName("js")` 返回 null，很多老 payload 因此失效。JDK 17+ 若引入 GraalJS 等第三方引擎，脚本执行面会重新出现，但依赖额外 jar。

另一条是 `MethodHandles.Lookup`：`findVirtual`、`findStatic`、`unreflect` 可把方法变成 `MethodHandle`，再 `invoke`/`invokeExact`。它绕过普通的反射权限检查（在 lookup 类权限范围内），且常量池里只留方法名与签名，不留直接调用指令。JSP 的 EL、标签函数、`BeanELResolver` 也能形成间接调用链，但通常需要容器支持。

### .NET 的原语：委托、反射与表达式树

.NET 侧有三层：

- `Delegate.DynamicInvoke()`：把方法包装成委托后动态调用，参数是 `object[]`，调用点不出现目标方法名。
- `MethodInfo.Invoke()` / `Activator.CreateInstance()`：反射调用，目标由 `Type.GetType` 或字符串决定。
- `Expression.Lambda(...).Compile()`：运行期构造表达式树并编译为委托，最终以 `Delegate` 形式执行；`System.Reflection.Emit` 更进一步，可直接生成 IL。

检测上，`DynamicInvoke` 与 `Compile` 都是强信号；但正常序列化框架、ORM、DI 容器也会使用它们，需要结合参数来源与程序集来源判断，不能单凭 API 出现就定性。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| `FFI::cdef` + CData 调用 | PHP 7.4 | `ffi.enable=1`，或代码在 preload 文件内 | 条件可用（默认 preload 下需预加载面） |
| `Closure::fromCallable` | PHP 7.1 | 目标 callable 存在且未被禁用 | 可用（语言级特性，无法整体禁用） |
| `ReflectionFunction::invoke` | PHP 5+ | 反射扩展可用 | 可用（`disable_functions` 不覆盖反射调用） |
| first-class callable `f(...)` | PHP 8.1 | 语法可用 | 可用（新代码更常见） |
| Nashorn `ScriptEngine` | JDK 8–14 | 引擎存在 | 已失效（JDK 15 移除，JEP 372） |
| `MethodHandles.Lookup` | JDK 7+ | 有 lookup 权限、目标方法可见 | 可用（JDK 21 仍可用） |
| `Delegate.DynamicInvoke` | .NET 1.0+ | 委托与目标方法可访问 | 可用（常规框架也在用） |
| `Expression.Lambda().Compile()` | .NET 3.5+ | 表达式树可构造 | 可用（AOT 场景受限，以运行时为准） |

### 残留证据/检测点：调用点、常量、栈帧三件套

原语替换的核心证据不在「函数名」，而在「调用点形状」：

- 词法层：`FFI::cdef`、`Closure::fromCallable`、`ReflectionFunction`、`MethodHandles.lookup`、`DynamicInvoke`、`Expression.Lambda` 等 API 名；字符串常量中的目标函数名；变量函数与字符串拼接。
- 字节码层：PHP 的 `INIT_DYNAMIC_CALL`/`INIT_USER_CALL`/`DO_FCALL` 操作码；Java 常量池的 `MethodHandle`/`InvokeDynamic` 条目；.NET IL 的 `callvirt` 到 `DynamicInvoke`/`Compile`。
- 运行时层：异常栈中的 `Closure::__invoke`、`ReflectionFunction::invoke`、`Expression.Lambda` 帧；`ffi.enable` 与 `opcache.preload` 的组合；进程加载的扩展（`ffi.so`、脚本引擎 jar）。

三者对齐后，才能区分「框架正常使用反射」与「攻击者用反射承载执行」。

## 攻击链与解题流程

### Step 1：盘点样本里的间接调用面

**目的**：先把「可能到达执行」的 API 列全，再判断哪些参数可控。

**命令**：

```bash
grep -RInE 'FFI::cdef|Closure::fromCallable|ReflectionFunction|call_user_func|array_map|usort|MethodHandles|ScriptEngineManager|DynamicInvoke|Expression\.Lambda' <样本目录>
```

**失败分支**：若完全没有命中，检查是否存在变量函数、字符串拼接、`__call`/`__invoke` 转发；这类样本需要词法分析而非纯 grep。

### Step 2：确认运行时版本与扩展能力

**目的**：排除「代码写了但环境不支持」的假阳性，尤其是 FFI 与脚本引擎。

**命令**：

```bash
php -v; php -m | grep -i ffi; php -i | grep -E 'ffi.enable|opcache.preload'
```

```bash
java -version 2>&1; jshell --version 2>/dev/null; dotnet --list-runtimes 2>/dev/null
```

**失败分支**：若 PHP 无 `ffi` 扩展、或 JDK 15+ 无 Nashorn，则对应原语不可用；应转向回调/反射/表达式树等不依赖扩展的路径。

### Step 3：用无害目标验证原语链

**目的**：证明「间接调用」确实能到达本地能力，同时不引入命令执行。

**命令**：

```php
<?php
// 仅验证 FFI 绑定与 CData 方法调用，目标为只读的 getpid
$ffi = FFI::cdef('int getpid(void);', 'libc.so.6');
echo 'pid=', $ffi->getpid(), PHP_EOL;
```

```php
<?php
// 验证 Closure::fromCallable 与 ReflectionFunction 的等价性
$fn = Closure::fromCallable('phpversion');
echo $fn(), PHP_EOL;
$ref = new ReflectionFunction('phpversion');
echo $ref->invoke(), PHP_EOL;
```

**失败分支**：若 `FFI::cdef` 报 `FFI API is restricted`，说明 `ffi.enable` 不是 `1` 且当前不在预加载文件内；这是默认配置下的预期结果，不应视为样本无效。

### Step 4：构造不出现危险函数名的调用链

**目的**：把「目标函数」变成数据，验证词法检测的盲区，同时保持参数可控性分析。

**命令**：

```php
<?php
// 目标名以字符串形式存在，调用点只有 invoke；实际使用时应限定白名单
$target = 'phpversion';
$call = Closure::fromCallable($target);
echo $call(), PHP_EOL;
```

```java
// Java 侧：方法句柄把方法变成值，常量池不出现直接调用指令
import java.lang.invoke.*;
public class Probe {
    public static void main(String[] args) throws Throwable {
        MethodHandle mh = MethodHandles.lookup().findStatic(System.class, "getProperty", MethodType.methodType(String.class, String.class));
        System.out.println((String) mh.invokeExact("java.version"));
    }
}
```

**失败分支**：若 Java 侧 `findStatic` 抛 `IllegalAccessException`，说明 lookup 类无权访问目标方法；需换可见方法或调整 lookup 上下文，不能假设任意方法都可句柄化。

### Step 5：核对字节码/栈帧残留

**目的**：把「源码看起来无害」与「运行时确实执行」区分开，形成检测结论。

**命令**：

```bash
php -r '$f = new ReflectionFunction("phpversion"); var_dump($f->getName(), $f->getFileName());'
```

```bash
javap -v -p Probe.class | grep -E 'MethodHandle|InvokeDynamic|invokeExact'
```

**失败分支**：若字节码里没有 `MethodHandle` 条目，说明调用被内联或样本不是该编译产物；应以实际 class 文件为准，不要用源码推断字节码。

## 常见变体与绕过

1. **FFI CData 方法型**：预加载阶段创建 CData，请求期只调 `->method()`；差异是请求文件无 `FFI::cdef`，需查 `ffi.enable` 与 preload 脚本。
2. **Closure 包装型**：`Closure::fromCallable($name)`，目标名来自配置/请求；差异是调用点只有 `__invoke`，需追踪 `$name` 的来源。
3. **ReflectionFunction 型**：`new ReflectionFunction($name)` 后 `invoke()`；差异是反射 API 字符串常量明显，容易被规则覆盖。
4. **回调注入型**：把用户输入传给 `array_map`/`usort`/`preg_replace_callback` 的回调位；差异是危险点在「参数位置」而非函数名。
5. **变量函数型**：`$f = 'sys'.'tem'; $f($cmd);`；差异是字符串拼接，需常量折叠或运行时求值才能还原。
6. **魔术方法转发型**：`__call`/`__invoke` 把调用转发到内部对象；差异是调用链跨对象，静态分析需做指向分析。
7. **JSP ScriptEngine 型**：JDK 8–14 的 Nashorn 执行脚本；差异是 JDK 15+ 直接失效，需确认引擎是否存在。
8. **MethodHandles 型**：`findVirtual`/`findStatic` + `invokeExact`；差异是常量池出现 `MethodHandle`，普通函数调用规则看不到。
9. **.NET 委托型**：`Delegate.DynamicInvoke` 调用包装后的方法；差异是反射/委托 API 与参数数组。
10. **表达式树型**：`Expression.Lambda(...).Compile()` 生成委托；差异是 `System.Linq.Expressions` 引用与 `Compile` 调用。
11. **Reflection.Emit 型**：运行期生成 IL 并加载；差异是 `DynamicMethod`/`AssemblyBuilder`，检测需看内存中的动态程序集。
12. **EL/标签函数型**：JSP EL 调用容器注册的函数；差异是调用点在模板层，需结合 TLD 与 EL 解析器。

原语替换的收益与代价同时来自"间接层"：每加一层（字符串拼接、反射、句柄、委托），静态规则越难覆盖，运行期栈帧越难读、失败分支也越多。选择层数时按"目标是否做静态扫描"来定，而不是越深越好——过深的链在版本变更或扩展缺失时会整条断掉。

一条实用准则是"最小可解释"：到达执行点的路径越长，越需要每一跳都能被业务代码解释。真正难被杀的不是层数最多的链，而是每一层都像正常业务的那条。

验证时优先看"这条链在目标版本上是否还成立"，而不是"样本是否绕过了某条规则"。版本一变，所有依赖扩展与语法的层都可能失效，规则却照旧。

## 工具与脚本模板

1. `grep -RInE '<原语正则>'`：第一轮粗筛，适合大目录。
2. `php -l <file>`：语法检查，确认样本可解析（不执行）。
3. `php -r 'token_get_all(file_get_contents($argv[1]));'`：读取 token 流，观察变量函数与拼接。
4. `php -r 'print_r(get_defined_functions()["internal"]);'`：确认环境里可被回调的内置函数。
5. `javap -v -p <class>`：查看常量池中的 `MethodHandle`/`InvokeDynamic`。
6. `jdeps -verbose:class <jar>`：分析 jar 对反射/表达式相关包的依赖。
7. `dotnet ildasm` 或 `ilspycmd`：反编译 .NET 程序集，查 `DynamicInvoke`/`Compile`。
8. `strings <binary> | grep -E 'ffi|ScriptEngine|DynamicInvoke'`：快速定位字符串常量。
9. `php -i | grep -E 'disable_functions|ffi.enable'`：确认运行时限制，避免误判。
10. `jcmd <pid> VM.system_properties`：查看 Java 进程的引擎/扩展相关属性。
11. 只读 PHP 脚本 `scan_primitives.php`：用 `token_get_all` 扫描目录，列出间接调用 token 与字符串常量，不执行样本。

```php
<?php
// scan_primitives.php：只读扫描，token_get_all 不执行样本代码
$dir = $argv[1] ?? '.';
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir));
$hits = [];
foreach ($it as $file) {
    if (!$file->isFile() || !preg_match('/\.(php|inc|phtml)$/', $file->getFilename())) continue;
    $tokens = token_get_all(file_get_contents($file->getPathname()));
    foreach ($tokens as $i => $t) {
        if (!is_array($t)) continue;
        if ($t[0] === T_STRING && in_array(strtolower($t[1]), ['ffi', 'closure', 'reflectionfunction', 'call_user_func', 'array_map', 'usort'], true)) {
            $line = $t[2];
            $hits[] = sprintf('%s:%d %s', $file->getPathname(), $line, $t[1]);
        }
        if ($t[0] === T_CONSTANT_ENCAPSED_STRING && preg_match('/system|exec|cmd|shell/i', $t[1])) {
            $hits[] = sprintf('%s:%d 字符串常量 %s', $file->getPathname(), $t[2], $t[1]);
        }
    }
}
echo implode(PHP_EOL, array_unique($hits)) . PHP_EOL;
echo '命中数: ' . count(array_unique($hits)) . PHP_EOL;
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 结论 |
| --- | --- | --- | --- |
| 只 grep 危险函数名 | 漏掉 FFI/反射/委托 | 查原语 API 与字符串常量 | 调用点形状才是判据 |
| 认为 `ffi.enable=preload` 等于 FFI 不可用 | 漏掉 CData 方法调用 | 查预加载脚本与 `FFI::scope` | CData 方法不受该限制 |
| 把框架反射当攻击 | 误报 ORM/DI 容器 | 看参数来源与程序集来源 | 需结合可控性 |
| 在 JDK 15+ 找 Nashorn | 引擎为 null，样本不执行 | `java -version` 与引擎列表 | 老 payload 已失效 |
| 只读源码不看字节码 | 漏掉运行期生成 | `javap`/`ildasm` 看常量池 | 动态生成需运行时证据 |
| 把 `disable_functions` 当万能 | 反射仍可调用未禁用函数 | `get_defined_functions` 对比 | 禁用列表只覆盖部分入口 |
| 忽略 first-class callable | 新语法不在旧规则里 | PHP 8.1+ 语法检查 | `f(...)` 等价闭包 |
| 把字符串常量当执行证据 | 常量存在但无调用 | 追踪常量到调用点 | 需证明可达性 |

## 进阶方向

1. 研究 PHP 8.x 各版本的 `INIT_DYNAMIC_CALL`/`INIT_USER_CALL` 操作码差异，构建基于 opcode 的检测规则。
2. 分析 JVM `invokedynamic` 与方法句柄在字节码中的组合，区分正常 lambda 与攻击者构造的句柄链。
3. 对比 .NET 表达式树与 `Reflection.Emit` 在 ETW/EventPipe 中的可见性，寻找运行期生成程序集的检测点。
4. 研究 `disable_functions` 与反射/回调的交叉边界，列出「禁用后仍可调用」的函数集合。
5. 把 `ffi.enable`、`opcache.preload`、扩展加载三者做成配置基线，用于区分默认环境与人为放开的环境。
6. 评估静态分析工具（Psalm/PHPStan、SpotBugs、Roslyn analyzer）对间接调用链的覆盖盲区。

## 参考来源

1. [PHP: FFI - Manual](https://www.php.net/manual/en/class.ffi.php)（访问于 2026-12-14）
2. [PHP: FFI::cdef](https://www.php.net/manual/en/ffi.cdef.php)（访问于 2026-12-14）
3. [PHP: Closure::fromCallable](https://www.php.net/manual/en/closure.fromcallable.php)（访问于 2026-12-14）
4. [PHP: First-class callable syntax](https://www.php.net/manual/en/functions.first_class_callable_syntax.php)（访问于 2026-12-14）
5. [Java SE 21 - MethodHandles](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/invoke/MethodHandles.html)（访问于 2026-12-14）
6. [JEP 372: Remove the Nashorn JavaScript Engine](https://openjdk.org/jeps/372)（访问于 2026-12-14）
7. [Delegate.DynamicInvoke Method](https://learn.microsoft.com/en-us/dotnet/api/system.delegate.dynamicinvoke)（访问于 2026-12-14）
8. [Expression.Lambda Method](https://learn.microsoft.com/en-us/dotnet/api/system.linq.expressions.expression.lambda)（访问于 2026-12-14）
