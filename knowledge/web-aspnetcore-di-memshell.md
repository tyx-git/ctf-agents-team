---
title: CTF Web - ASP.NET Core DI/中间件内存马
categories: ["web"]
topics:
  - HttpContext.RequestServices 的每请求替换
  - IStartupFilter 与管道头部中间件
  - ApplicationPartManager 动态挂 Controller
  - ServiceProvider 描述符与堆取证
signals:
  - 响应头出现仅由自定义中间件写入的 X-Di-Probe 字段
  - 启动后 ServiceProvider 的描述符数量大于 ConfigureServices 注册数
  - dotnet-counters 的 Microsoft.AspNetCore.Hosting 计数与业务量不匹配
  - ApplicationPartManager.ApplicationParts 出现非依赖清单内的程序集
  - dotnet-dump 的 ServiceProviderEngineScope 实例数异常增长
  - 进程环境变量含 ASPNETCORE_HOSTINGSTARTUPASSEMBLIES 或 DOTNET_STARTUP_HOOKS
  - /proc/<pid>/maps 中出现不在发布目录内的托管 DLL
  - 某路由在 endpoint 清单中不存在但可访问
load_when: 当目标为 ASP.NET Core（Kestrel/IIS in-process）且已取得托管代码执行或可写启动配置，需要判断 DI 容器/中间件管道能否作为无文件驻留面时加载。
---

# CTF Web - ASP.NET Core DI/中间件内存马
> **适用版本**：ASP.NET Core 6.0–9.0（Kestrel 与 IIS in-process）；.NET 6/8/9 Runtime；以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：每请求 `HttpContext.RequestServices` 替换、`IStartupFilter` 管道头部插入、`ApplicationPartManager` 动态挂 Controller、`IServiceCollection`/`ServiceProvider` 描述符操作与 `dotnet-dump` 取证。
> **参考**：ASP.NET Core 中间件/DI/Application Parts 文档、Hosting Startup 文档、`dotnet-dump`/`dotnet-counters` 文档（详见文末）。
> **边界**：与 `knowledge/web-aspnet-core.md` 的分工：该文讲配置泄露、DataProtection 与上传面，本文讲 DI 容器/管道运行时注册这种「无文件、无新程序集」的驻留方式。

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

- 看到响应头出现 `X-Di-Probe`、`X-Middleware` 这类代码里没有定义的字段 → 指向管道中被插入了额外中间件，属于最直接的残留证据/检测点。
- 看到 `ServiceProvider` 的描述符数量大于 `ConfigureServices` 中可见的注册数 → 指向运行期反射改描述符或二次容器构建，需对照启动日志。
- 看到 `dotnet-counters` 的 `Microsoft.AspNetCore.Hosting` 计数（`total-requests`、`current-requests`）与网关侧 QPS 长期偏离 → 指向请求被额外接管或分流。
- 看到 `ApplicationPartManager.ApplicationParts` 中出现发布目录之外的 `AssemblyPart` → 指向动态挂 Controller/视图，需核对 `.deps.json` 与程序集清单。
- 看到 `dotnet-dump` 的 `ServiceProviderEngineScope` 实例数远大于并发请求数 → 指向作用域泄漏或被替换的 `IHttpContextFactory` 持有引用。
- 看到进程环境变量含 `ASPNETCORE_HOSTINGSTARTUPASSEMBLIES` 或 `DOTNET_STARTUP_HOOKS` → 指向启动期注入，属于「落盘 + 环境变量」的持久化而非纯内存。
- 看到 `/proc/<pid>/maps` 或 `Get-Process -Module` 中出现不在发布目录内的托管 DLL → 指向 `IHostingStartup`/StartupHook 程序集被加载。
- 看到某路由在 `EndpointDataSource`/`ActionDescriptorCollectionProvider` 清单中不存在但 `curl` 可访问 → 指向 endpoint 或 action 描述符被运行期追加。
- 看到 Kestrel 日志中 `Application started` 之后仍有 `Middleware` 构建相关诊断事件 → 指向管道被二次构建或替换。
- 看到 IIS 应用池回收后异常行为消失、进程 uptime 与 w3wp 一致 → 先排除「进程内驻留」，再判断是否为 `web.config` 层的 hostingStartup 配置。

## 核心知识点

### DI 容器的不可变性与描述符

ASP.NET Core 的 `IServiceCollection` 只是 `ServiceDescriptor` 的列表，`BuildServiceProvider()` 之后容器就是只读的：`ServiceProvider` 内部持有 `_descriptors` 数组、`CallSiteFactory` 与 `_serviceAccessors` 缓存，公开 API 没有「运行期加注册」的入口。任何「改 `IServiceCollection`」的动作都必须发生在 `BuildServiceProvider` 之前，否则改了也不生效。

运行期能动的只有两类东西：一是替换某个已解析实例的引用（反射改 `_serviceAccessors` 或作用域 `ResolvedServices`），二是替换 `HttpContext.RequestServices` 这个每请求的入口。前者依赖内部字段名，跨 .NET 版本易碎；后者是公开可写属性，稳定得多，但只影响当前请求及其下游。

### RequestServices 的每请求替换

`HttpContext.RequestServices` 是抽象属性，带 getter/setter。默认由 `IHttpContextFactory` 在创建 `HttpContext` 时把当前请求的 `ServiceProviderEngineScope` 赋给它。已经有中间件在管道里时，可以在其中写 `ctx.RequestServices = wrapper`，把原 provider 包一层，只对特定路径返回自定义服务，其余 `GetService` 原样转发。

这个原语的限制很明确：它只在该中间件之后执行的组件里可见；`UseAuthentication`/`UseAuthorization` 若排在该中间件之前，仍然用旧 provider。所以「换 RequestServices 绕过鉴权」的前提是注入点必须在鉴权之前，而运行期无法用 `app.Use` 改顺序——只能改已构建的 `RequestDelegate` 或 `IHttpContextFactory`。

### IStartupFilter 与管道头部

`IStartupFilter` 的 `Configure(Action<IApplicationBuilder> next)` 返回一个 `Action<IApplicationBuilder>`，宿主在启动时把所有 filter 串起来，最后执行 `Startup.Configure`。在 filter 里先 `app.Use(...)` 再调用 `next(app)`，新中间件就排在管道最前，先于鉴权、路由、端点执行。

但 `IStartupFilter` 只在宿主构建管道时解析一次，运行期往 DI 里加注册不会重新触发。要利用它，必须走启动期注入：`IHostingStartup`（程序集 + `ASPNETCORE_HOSTINGSTARTUPASSEMBLIES` 环境变量）或 `DOTNET_STARTUP_HOOKS`（`StartupHook.Initialize()`，在 `Main` 之前执行）。这两条都是落盘 + 重启，属于持久化面，不是纯内存。

### ApplicationPartManager 与 Controller 发现

MVC 的 Controller 发现由 `ApplicationPartManager` 驱动：`ApplicationParts` 里的 `AssemblyPart` 提供候选类型，`ControllerFeatureProvider` 把它们填进 `ControllerFeature`，再由 `ControllerActionDescriptorProvider` 生成 action 描述符。`services.AddControllers().ConfigureApplicationPartManager(m => m.ApplicationParts.Add(new AssemblyPart(...)))` 是官方支持的启动期扩展点。

运行期追加 part 的问题在于缓存：`ActionDescriptorCollectionProvider` 在首次访问时构建并缓存 `ActionDescriptorCollection`，之后不再重算。要让新 Controller 生效，必须替换 `IActionDescriptorCollectionProvider` 或反射清掉其内部缓存；这也是「动态挂 Controller」在 .NET 6/8 上最容易被版本差异绊倒的地方。

### 诊断与堆证据

.NET 的诊断面比 Node/Java 更结构化：`dotnet-counters` 走 `EventSource`（`Microsoft.AspNetCore.Hosting` 提供请求计数），`dotnet-trace` 走 `DiagnosticSource`/EventPipe，`dotnet-dump` 直接抓托管堆。`ServiceProvider`、`ServiceProviderEngineScope`、`ApplicationPartManager` 都是普通托管对象，能在堆里按类型枚举、按引用链回溯。

取证时的顺序建议是：先用 `dotnet-counters` 确认「行为异常但进程没重启」，再用 `dotnet-dump collect` 抓堆，`dumpheap -type` 统计关键类型实例数，`dumpobj`/`gcroot` 追引用。若目标是 IIS in-process，注意 `w3wp.exe` 里可能同时跑多个应用，要按 `AssemblyLoadContext` 区分。这些痕迹是区分「启动期注入」与「纯内存替换」的关键残留证据/检测点。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| `HttpContext.RequestServices` 替换 | ASP.NET Core 1.0+ | 已有中间件在管道中且位于目标组件之前 | 可用（条件可用） |
| `IStartupFilter` 头部插入 | ASP.NET Core 1.0+ | 必须在宿主构建管道前注册 | 条件可用（需重启） |
| `IHostingStartup` | ASP.NET Core 2.0+ | 程序集可加载 + 环境变量 | 可用（落盘持久化） |
| `DOTNET_STARTUP_HOOKS` | .NET 5+ | 程序集路径可解析，单文件发布受限 | 可用（落盘持久化） |
| `ApplicationPartManager` 动态挂 Controller | ASP.NET Core 2.0+ | 启动期或替换描述符缓存 | 条件可用，缓存需处理 |
| 反射改 `ServiceProvider._descriptors` | .NET 6/8 内部字段 | 字段名随版本变化 | 条件可用，跨版本易碎 |
| IIS in-process 下的管道替换 | ASP.NET Core 2.2+ | `w3wp` 进程内托管 | 条件可用，回收即失效 |

## 攻击链与解题流程

### Step 1 指纹与托管模式判定

**目的**：确认 Kestrel 还是 IIS in-process、.NET 版本与是否启用 MVC/最小 API，决定注入面。

**命令**：

```bash
# Kestrel 直接暴露与 IIS 反代的响应差异
curl -sS -D - http://target/ -o /dev/null | grep -iE 'server|x-powered-by|aspnet'
curl -sS http://target/__not_exist__ | grep -iE 'kestrel|aspnetcore|exception' | head
# 若可执行命令，读取运行时版本与发布清单
dotnet --list-runtimes 2>/dev/null; ls -1 /app/*.deps.json 2>/dev/null
```

**失败分支**：若响应头被清洗，用错误页文案与 `Server: Microsoft-IIS` + `X-Powered-By: ASP.NET` 组合判断；若确认是自包含单文件发布，`DOTNET_STARTUP_HOOKS` 路径解析会受限，优先考虑 DI 反射路线。

### Step 2 建立 DI/管道基线

**目的**：记录启动时的服务数量、中间件顺序与端点清单，后续差值即为注入证据。

**命令**：

```bash
# 托管堆里先看容器与作用域规模，作为基线快照
dotnet-dump collect -p <pid> -o /tmp/base.dmp
dotnet-dump analyze /tmp/base.dmp \
  -c "dumpheap -stat -type Microsoft.Extensions.DependencyInjection.ServiceProvider" \
  -c "dumpheap -stat -type ServiceProviderEngineScope" \
  -c "exit"
```

**失败分支**：若 `dotnet-dump` 报 SOS 版本不匹配，改用 `dotnet-gcdump` 或与运行时同版本的 `dotnet-dump`；若容器运行在只读文件系统，把 dump 输出到 `/tmp` 或挂载卷。基线快照 `/tmp/base.dmp` 与后续 `/tmp/after.dmp` 的类直方图差值，就是最直接的残留证据/检测点。

### Step 3 启动期注入：IHostingStartup 或 StartupHook

**目的**：在管道构建前插入一个只写响应头的中间件，验证「先于鉴权」的执行顺序。

**命令**：

```csharp
// ProbeStartup.cs：只加一个回显头，不含业务逻辑
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;

public sealed class ProbeStartup : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (ctx, n) =>
        {
            ctx.Response.Headers["X-Di-Probe"] = "1";
            await n();
        });
        next(app);
    };
}
```

```bash
# IHostingStartup 需要程序集级特性 + 环境变量；此处只演示变量形态
export ASPNETCORE_HOSTINGSTARTUPASSEMBLIES=Probe.Startup
dotnet MyApp.dll
# DOTNET_STARTUP_HOOKS 形态：在 Main 之前执行 StartupHook.Initialize()
export DOTNET_STARTUP_HOOKS=/opt/probe/Probe.Startup.dll
```

**失败分支**：若 `X-Di-Probe` 不出现，检查程序集是否带 `[assembly: HostingStartup(typeof(...))]`、是否在 `.deps.json` 可解析路径、以及环境变量是否被 `web.config` 的 `hostingStartupAssemblies` 覆盖；若 IIS 下不生效，确认应用池已回收加载新环境。

### Step 4 运行期替换 RequestServices

**目的**：在不重启的前提下，让指定路径的请求拿到包装过的服务提供器，验证每请求替换的可见范围。

**命令**：

```csharp
// 在已有中间件中替换当前请求的 provider；仅演示转发与标记
app.Use(async (ctx, next) =>
{
    var original = ctx.RequestServices;
    ctx.RequestServices = new ProbeServiceProvider(original); // 自定义类只实现 GetService 转发
    await next();
});

sealed class ProbeServiceProvider : IServiceProvider
{
    private readonly IServiceProvider _inner;
    public ProbeServiceProvider(IServiceProvider inner) => _inner = inner;
    public object? GetService(Type serviceType) => _inner.GetService(serviceType);
}
```

```bash
# 验证：同一路径在替换前后应出现不同服务解析结果（以应用自定义诊断端点为准）
curl -sS -D - http://target/di-probe -o /dev/null | grep -i 'x-di-probe'
```

**失败分支**：若替换后鉴权仍然拦截，说明该中间件位置在鉴权之后，需改 `IHttpContextFactory` 或 `RequestDelegate`；若出现 `ObjectDisposedException`，检查包装类是否在请求结束后仍被单例持有。

### Step 5 验证与残留核对

**目的**：确认注入在多个请求间存活，并从环境变量、堆、端点清单三处取证。

**命令**：

```bash
# 环境变量与模块：确认是否有启动期注入的痕迹
tr '\0' '\n' < /proc/<pid>/environ | grep -E 'HOSTINGSTARTUP|STARTUP_HOOKS|ASPNETCORE'
cat /proc/<pid>/maps | grep -iE '\.dll' | grep -v '/app/' | head
# 堆内 ApplicationPartManager 与 ServiceProvider 规模
dotnet-dump analyze /tmp/after.dmp \
  -c "dumpheap -stat -type Microsoft.AspNetCore.Mvc.ApplicationParts.ApplicationPartManager" \
  -c "dumpheap -stat -type ServiceProviderEngineScope" \
  -c "exit"
```

**失败分支**：若堆里找不到 `ApplicationPartManager`（最小 API 项目可能未注册 MVC），改查 `EndpointDataSource`；若环境变量为空但行为异常，转向纯反射路线并对比 `_descriptors` 长度。

## 常见变体与绕过

1. **`IHostingStartup` 变体**：程序集级 `[assembly: HostingStartup]` + `ASPNETCORE_HOSTINGSTARTUPASSEMBLIES`，在 `Startup.Configure` 之前执行，适合 IIS 与 Kestrel；代价是落盘且需重启。
2. **`DOTNET_STARTUP_HOOKS` 变体**：`StartupHook.Initialize()` 在 `Main` 之前运行，可改环境、注册 `AssemblyLoadContext.Default.Resolving`；单文件发布下程序集路径解析受限，以版本窗口为准。
3. **`IStartupFilter` 变体**：通过 `services.AddTransient<IStartupFilter, ProbeStartup>()` 注册，管道头部插中间件；只影响启动时构建的管道，运行期加注册无效。
4. **`RequestServices` 包装变体**：已有中间件里替换当前请求 provider，只对特定路径返回自定义服务；受中间件顺序限制，绕过不了排在前面的鉴权。
5. **`IHttpContextFactory` 替换变体**：替换 `IHttpContextFactory` 实现，在 `Create` 时统一包装 `RequestServices`，覆盖全站；需要改 DI 注册，属于启动期动作。
6. **`ApplicationPartManager` 挂 Controller 变体**：`ConfigureApplicationPartManager` 加 `AssemblyPart`，配合 `[Route]` 控制器；首次访问前生效，之后要处理 `ActionDescriptorCollectionProvider` 缓存。
7. **最小 API `EndpointDataSource` 变体**：向 `IEndpointRouteBuilder.DataSources` 追加自定义 `EndpointDataSource`，依赖 change token 通知路由刷新；.NET 6/7/8 行为有差异，以版本窗口为准。
8. **`IActionDescriptorCollectionProvider` 替换变体**：用自定义 provider 返回包含注入 action 的集合，绕过 MVC 缓存；需要精确实现接口，否则路由匹配会崩。
9. **Razor 视图部件变体**：`CompiledRazorAssemblyPart` 挂预编译视图程序集，配合 `RazorViewEngine` 的路径解析；比挂 Controller 更隐蔽，但依赖视图编译链。
10. **IIS `web.config` 变体**：在 `<aspNetCore>` 节点写 `hostingStartupAssemblies`，随应用池回收生效；文件落盘，容易被配置基线比对发现。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
| --- | --- | --- |
| `dotnet-dump` | 抓取/分析托管堆 | `collect -p <pid>`、`analyze` + `dumpheap -type` |
| `dotnet-counters` | 实时计数 | `--counters Microsoft.AspNetCore.Hosting` |
| `dotnet-trace` | EventPipe 跟踪 | `--providers Microsoft-Extensions-Logging` |
| `dotnet-gcdump` | 轻量堆统计 | 无 SOS 依赖，适合容器 |
| `dotnet-sos` | 安装 SOS 扩展 | `dotnet-sos install` |
| `ilspycmd`/`ildasm` | 反编译程序集 | 核对 `HostingStartup` 特性与类型 |
| `procdump` | Windows 进程转储 | `-ma <pid>`，配合 WinDbg/SOS |
| Process Explorer | 模块与环境变量 | 看 `w3wp` 加载的非发布 DLL |
| `curl` | 验证响应头/端点 | `-D -`、`-i` |
| `ss`/`lsof` | 端口与连接 | 确认 Kestrel 监听与异常连接 |
| `ps`/`/proc` | 进程 uptime 与 environ | `ps -o lstart,etime`、`tr '\0' '\n'` |
| `strings` | 快速看 DLL/转储字符串 | 找 `HostingStartup`、`StartupHook` |

只读脚本：审计 Linux 上 dotnet 进程的启动注入痕迹，不修改任何文件。

```python
#!/usr/bin/env python3
# dotnet_env_audit.py：只读检查 /proc/<pid> 的环境变量与模块映射
import os
import sys

KEYS = ("ASPNETCORE_HOSTINGSTARTUPASSEMBLIES", "DOTNET_STARTUP_HOOKS",
        "ASPNETCORE_ENVIRONMENT", "DOTNET_ADDITIONAL_DEPS")

def main(pid):
    base = f"/proc/{pid}"
    env_path = os.path.join(base, "environ")
    print("[env]")
    try:
        raw = open(env_path, "rb").read().split(b"\0")
        for item in raw:
            text = item.decode("utf-8", "ignore")
            if any(k in text for k in KEYS):
                print("  " + text)
    except OSError as exc:
        print(f"  read-error: {exc}")
    print("[modules outside app dir]")
    try:
        for line in open(os.path.join(base, "maps"), encoding="utf-8", errors="ignore"):
            if ".dll" in line and "/app/" not in line:
                print("  " + line.strip())
    except OSError as exc:
        print(f"  read-error: {exc}")
    print("[hint] 环境变量存在即说明启动期注入；纯内存马不应出现该痕迹")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "1")
```

## 易错点与验证

| 误区 | 实际行为 | 验证方法 |
| --- | --- | --- |
| 运行期改 `IServiceCollection` 会生效 | 容器在 `BuildServiceProvider` 后只读 | 改后解析仍是旧实现即确认 |
| `IStartupFilter` 可随时注册 | 只在宿主构建管道时解析一次 | 运行期加注册，响应头无变化 |
| `RequestServices` 替换可绕过所有鉴权 | 只影响该中间件之后的组件 | 把注入点放在鉴权后，观察仍被拦 |
| `ApplicationPartManager` 加 part 立即生效 | `ActionDescriptorCollectionProvider` 有缓存 | 首次访问前加 vs 之后加对比 |
| `dotnet-dump` 任意版本可用 | SOS 与运行时版本需匹配 | 报 `SOS does not support` 即版本不符 |
| 环境变量一定在进程内可见 | 容器/ IIS 可能清理或覆盖 | `/proc/<pid>/environ` 与 `web.config` 对照 |
| 单文件发布可用 `DOTNET_STARTUP_HOOKS` | 程序集需在 bundle 外可解析 | 启动报 `StartupHook` 加载失败即此因 |
| `ServiceProvider` 字段名固定 | .NET 6/8 内部字段有差异 | 反射前先 `GetFields` 打印实际名称 |

## 进阶方向

- **`IHttpContextFactory` 与 `HostingApplication`**：理解请求上下文创建链，才能解释「为什么换 RequestServices 有时只影响一半组件」，也是全站级替换的入口。
- **`EndpointDataSource` 动态端点**：.NET 6–9 对运行时端点变更的支持逐步增强，change token 的刷新语义值得单独建表。
- **`AssemblyLoadContext` 隔离**：`IHostingStartup` 程序集加载进默认 ALC 还是自定义 ALC，决定了卸载与取证难度。
- **EventPipe 取证**：用 `dotnet-trace` 抓 `Microsoft.AspNetCore.Hosting` 事件，重建「管道何时被构建、端点何时被加入」的时间线。
- **容器镜像层对比**：`IHostingStartup`/StartupHook 都落盘，镜像层 diff 与 `.deps.json` 哈希对账是最稳的检出手段，可与纯内存路线区分。

## 参考来源

- [ASP.NET Core Middleware](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/middleware/)（访问于 2026-12-14）
- [IStartupFilter Interface](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.hosting.istartupfilter)（访问于 2026-12-14）
- [ASP.NET Core Dependency Injection](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/dependency-injection)（访问于 2026-12-14）
- [Use hosting startup assemblies in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/host/platform-specific-configuration)（访问于 2026-12-14）
- [Application Parts in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/app-parts)（访问于 2026-12-14）
- [dotnet-dump diagnostic tool](https://learn.microsoft.com/en-us/dotnet/core/diagnostics/dotnet-dump)（访问于 2026-12-14）
- [dotnet-counters diagnostic tool](https://learn.microsoft.com/en-us/dotnet/core/diagnostics/dotnet-counters)（访问于 2026-12-14）
- [ASP.NET Core Repository](https://github.com/dotnet/aspnetcore)（访问于 2026-12-14）
