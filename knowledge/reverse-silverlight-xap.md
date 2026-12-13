---
title: "CTF Reverse - Silverlight XAP 与 .NET 浏览器插件载荷"
categories: ["reverse"]
topics:
  - "XAP/ZIP 容器与 AppManifest"
  - "XAML 与托管程序集提取"
  - "XAP 签名与浏览器信任模型"
  - "反编译与调试还原"
signals:
  - "样本为 .xap（ZIP 内含 AppManifest.xaml 与 .dll）"
  - "页面通过 <object type=application/x-silverlight> 加载"
  - "程序集为 Silverlight 目标的 .NET 库"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Silverlight XAP 与 .NET 浏览器插件载荷

> **适用版本**：Silverlight 2.0–5.0（重点 4.0/5.0），ECMA-335 元数据 + CIL 程序集，IE/Edge IE 模式插件与 OOB 承载
> **最后更新**：2026-12-10
> **覆盖**：XAP/ZIP 结构、AppManifest 清单、程序集提取与反编译、XAML 资源还原、签名与信任、网络/隔离存储/提权、动态承载调试
> **参考**：Silverlight 应用部署文档、ECMA-335 CLI 规范、XAML 语言规范、ILSpy、Windows Authenticode 规范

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

- 看到 `.xap` 后缀不要按"压缩包题"处理：它就是一个改了扩展名的 ZIP，先列容器再谈反编译。
- 只有一个 DLL 而没有 XAP 时，若元数据里出现 `System.Windows` 且公钥标记是 `7cec85d7bea7798e`，按 Silverlight 程序集处理。
- 页面出现 `application/x-silverlight-2` 或 `data:application/x-silverlight-2,` 时，真正的载荷在 `<param name="source">` 指向的包里。
- `.xap` 里只要有 `AppManifest.xaml` 就能定入口，宿主 HTML 缺失不影响还原。
- 清单 `RuntimeVersion` 为 `5.0` 时优先怀疑 P/Invoke 与 COM 自动化，按 5.0 的 API 面排查。

**信号：样本后缀为 `.xap`，`unzip -l` 列出 `AppManifest.xaml` 与一个或多个 `.dll`。**
看到这个组合说明是标准 Silverlight 应用包，下一步读 `Deployment.Parts` 里的 `AssemblyPart Source` 与 `EntryPointType`，确定先反编译哪个 DLL。

**信号：页面含 `<object type="application/x-silverlight">` 或 `<object type="application/x-silverlight-2">`。**
看到说明是浏览器插件承载，下一步查 `source` 参数、`minRuntimeVersion` 与是否带 `splashscreensource`，判断入口包与运行时版本。

**信号：DLL 引用 `System.Windows`，且 `mscorlib` 公钥标记为 `7cec85d7bea7798e`。**
看到说明目标是 Silverlight 而非完整 .NET，下一步在 ILSpy/dnSpy 里按 Silverlight 目标加载，别把 WPF 的 API 行为套上去。

**信号：`AppManifest.xaml` 的 `EntryPointType` 指向的类在入口 DLL 里找不到。**
看到说明清单被改过或入口只是 loader，下一步遍历全部 DLL 搜 `: Application`，并按 `AssemblyPart.Load(stream)` 找动态装配点。

**信号：ZIP 里出现 `OutOfBrowserSettings.xml`，或清单带 `ExternalCallersFromCrossDomain`。**
看到说明样本依赖 OOB 或跨域脚本调用，下一步确认 `ElevatedTrust` 与 `ScriptableMember` 分支，这两处通常就是利用入口。

## 核心知识点

### 1. XAP 容器：ZIP 里的 `AppManifest.xaml`

- `.xap` 是标准 ZIP（`PK\x03\x04` 开头），扩展名只是约定，`unzip`、`7z`、Python `zipfile` 都能直接打开。
- 包根目录必须有 `AppManifest.xaml`，它是部署清单而不是代码，决定加载哪些程序集、入口在哪。
- 根元素是 `<Deployment>`，默认命名空间是 `schemas.microsoft.com/client/2007/deployment`（前缀按协议名补全），XAML 命名空间 `schemas.microsoft.com/winfx/2006/xaml`。
- 关键属性：`RuntimeVersion`（常见 `4.0`、`5.0`）、`EntryPointAssembly`（程序集名，不带扩展名）、`EntryPointType`（含命名空间的完整类名）。
- `Deployment.Parts` 下每个 `<AssemblyPart Source="App.dll"/>` 对应一个托管程序集，`Source` 是包内相对路径。
- `AssemblyPart` 在运行时还能 `Load(stream)` 按需装配，所以清单之外仍可能有程序集，别把清单当全集。
- `Deployment.ExternalParts` 下是 `<ExtensionPart Source="..."/>`，多在 OOB 与扩展场景出现，容易被漏读。
- 资源不列清单：图片、字体、`.resx`、`.xaml` 都直接躺在 ZIP 里，按相对路径取，代码侧走 `Application.GetResourceStream`。
- OOB 的附加声明（`ShortName`、窗口尺寸、图标、`Blurb`）在包根 `OutOfBrowserSettings.xml`，要与 `AppManifest.xaml` 一起读。
- 清单就是 XAML/XML，用 `xmllint --format` 或几行正则就能解析，不需要先装 Silverlight 运行时。
- 若 ZIP 里只有清单没有 DLL，说明程序集在子目录、被改名或被二次编码，按 `Source` 与实际条目对齐后再找。
- `unzip -l` 的条目顺序没有语义，不要按"第一个 DLL 就是入口"来猜，一律以 `EntryPointAssembly` 为准。
- 1.0/2.0 的旧包字段更少，`EntryPointType` 可能缺省，此时入口由根 XAML 里的 `x:Class` 决定。
- 清单里的 `RuntimeVersion` 可以手改且不校验哈希，遇到"明明 5.0 特性却写 4.0"的样本先怀疑清单被改。
- 清单属性区分大小写，`EntryPointAssembly` 写错大小写与写错类名表现一致，都是启动失败，排查时逐字比对。

### 2. 程序集提取与目标判定

- 先按清单把所有 `AssemblyPart Source` 指向的 DLL 全导出，只拿入口 DLL 会漏掉算法所在的支持库。
- 入口由 `EntryPointAssembly` + `EntryPointType` 定位，入口类通常继承 `System.Windows.Application`，业务从 `Startup`/`OnStartup` 开始。
- 判断是否 Silverlight 目标：引用 `System.Windows` 且 `mscorlib` 公钥标记为 `7cec85d7bea7798e`，这个标记是 SL 核心库的稳定特征。
- 完整 .NET 的同名 `System.Windows` 属于 WPF 栈（`PresentationFramework`、`WindowsBase`），Silverlight 的 `System.Windows.dll` 是核心 UI 程序集，同名不同物。
- Silverlight 程序集仍是标准 ECMA-335 元数据 + CIL，ILSpy、dnSpy、`ilspycmd` 都能直接反编译成可读 C#。
- 版本判定：工程文件里的 `TargetFramework`/`SilverlightVersion` 标记（如 `Silverlight,Version=v4.0`），或反编译后 `AssemblyInfo.cs` 的 `TargetFramework` 行。
- 两者都没有时，按引用的 `System.Windows` 版本号（2.0.5.0 对应 SL4 一代）与是否使用 `AutomationFactory` 等 5.0 API 反推。
- 目标版本决定 API 面：5.0 才有 P/Invoke、COM 自动化与更完整的提权能力，4.0 的提权 OOB 能力明显更窄。
- 依赖程序集按需加载，缺一个只会在运行时抛 `TypeLoadException`，反编译期不会报错，静态分析要自己核对引用闭包。
- 混淆样本（类名 `A0.B1`、字符串加密）先静看常量与 `InitializeComponent`，不要一上来就动态跑。
- 动态装配的 DLL 可能不在 ZIP 里：`WebClient` 下载字节流后交给 `AssemblyPart.Load`，需要抓包或跟字符串找 URL。
- `*.resources.dll` 是本地化资源程序集，flag 少见，但提示文案、按钮文字常在里面。
- 若代码里出现第二个 `.xap` 的路径，说明入口只是 loader，真正逻辑在远程包，按下载 URL 继续追。
- `EntryPointType` 与实际类名对不上时，遍历全部 DLL 搜 `: Application`，按继承关系找真入口，再回头核对清单。
- 单文件合并（ILMerge 类工具）在 Silverlight 里少见，遇到多入口优先怀疑清单被手工改过。
- 用 `monodis --assembly` 或 ILSpy 的程序集信息页看版本、公钥标记与引用表，能一次排除"其实是 WPF 程序集"的误判。

### 3. XAML 与代码：`InitializeComponent` 的落点

- Silverlight 不编译 BAML：`App.xaml`、`MainPage.xaml` 以原始 XAML 作为资源嵌进程序集，运行时才解析。
- `x:Class="Ns.MainPage"` 把 XAML 与后台类绑定，`InitializeComponent()` 里是 `Application.LoadComponent(this, new Uri("/App;component/MainPage.xaml", UriKind.Relative))`。
- URI 形态固定为 `/程序集名;component/包内路径`，反编译时按它反查资源名，资源名与源码路径一致。
- `Application.Current.Resources` 是全局 `ResourceDictionary`，样式、模板、转换器实例与提示文案常藏在这里。
- `x:Name` 会生成同名字段，事件处理器落在 `*.xaml.cs`，形如 `private void OnSubmit(object sender, RoutedEventArgs e)`。
- 校验逻辑常挂在按钮或 `Loaded` 回调上，先找 XAML 里的 `Click="OnSubmit"`，再跟到方法体还原算法。
- 数据绑定 `{Binding Path=...}` 与 `IValueConverter` 会把判断拆进 `Convert` 方法，XAML 里只看得到转换器类型名。
- `System.Windows.Interactivity` 的 `<i:Interaction.Triggers>` 能在纯 XAML 里挂事件，逻辑在 `TriggerAction` 子类，反编译时要连带看。
- `MergedDictionaries` 把资源拆到多个 XAML，flag 可能以字符串资源写在某个字典里，按 `Source` 逐个展开。
- 控件模板与 `VisualState` 动画也能编码信息，但多数只是装饰，优先级放在业务代码之后。
- 编译后的 XAML 资源在 ILSpy 的 Resources 节点里是原文，直接读比追 `LoadComponent` 更快。
- `InitializeComponent` 的 URI 被混淆成拼接字符串时，从 `LoadComponent` 调用点回溯常量与 `string.Concat` 链。
- `App` 构造函数里常见 `Application.Current.Host.Settings` 与 `HtmlPage.Document` 交互，注意 `Startup` 之前就执行的代码。
- 阅读顺序：先 `App.xaml` 找全局资源与启动逻辑，再入口页 XAML 找事件绑定，最后读代码。
- `x:Class` 指向的类不存在时说明资源被替换过，以代码侧实际类为准，别被 XAML 带偏。
- 资源字典的字符串键（`x:Key`）常被直接当比较表用，搜 `Resources["` 的下标访问往往比通读 XAML 快。

### 4. 信任模型：签名、跨域与提权

- 浏览器内运行受同源策略约束：XAP 从哪个域加载，默认只能回连哪个域，跨域要目标域放策略文件。
- 跨域请求先取目标域的 `clientaccesspolicy.xml`（Silverlight 专用），取不到再试 `crossdomain.xml`（Flash 兼容格式）。
- `clientaccesspolicy.xml` 的 `<allow-from uri="*">` 与 `<grant-to>` 决定放行范围，CTF 里常被改成放行任意域。
- `.xap` 可用 Authenticode 签名（`signtool sign /f cert.pfx /p pass app.xap`），签名只影响安装与信任提示，不改变包内容也不加密逻辑。
- 安装为 OOB 应用需要用户确认；`ElevatedTrust` 提权还要证书受信，提权后才能碰本地文件与 COM 自动化。
- 清单的 `ExternalCallersFromCrossDomain` 控制别的域能否脚本调用本应用：缺省 `NoAccess`，可设 `ScriptableOnly`。
- 只有标了 `ScriptableMember` 的方法才能被宿主 JS 经 `HtmlPage.Window.Invoke` 调到，未标记会直接抛异常。
- `<param name="enableHtmlAccess" value="true"/>` 决定 SL 能否访问宿主 DOM，缺省关闭，缺失时 DOM 操作为空。
- 代码侧的信任判断是 `Application.Current.IsRunningOutOfBrowser` 与 `Application.Current.HasElevatedPermissions` 两个布尔。
- 提权后可访问用户有权访问的本地路径，并可经 `AutomationFactory` 创建 `WScript.Shell` 一类对象起进程。
- 签名与信任属于"运行环境"问题，多数 CTF 题只需静态还原逻辑，不必真去装证书或改浏览器设置。
- `minRuntimeVersion` 与 `onError` 参数影响加载失败行为，把 `onError` 指向日志函数能看到初始化异常。
- 提权标志由安装时的信任决定，不写在 XAP 里，所以改清单不能凭空提权。
- 要求提权才跑的样本，优先静态还原提权分支，别为了跑通去动系统证书库。
- 跨域失败表现为 `WebClient` 回调里 `e.Error` 非空，跟着代码找 URL 比反复配策略快。
- 反向确认信任级别：`HasElevatedPermissions` 为 false 时调 `AutomationFactory` 会直接抛异常，而不是返回空对象。

### 5. 网络与本地能力：落地点在哪

- `WebClient.DownloadStringAsync`/`OpenReadAsync` 是最常见的取数方式，回调里 `e.Result` 直接是字符串或流。
- `HttpWebRequest` 用于需要自定义头/方法的场景，`BeginGetResponse` 回调里读 `WebResponse`，注意流要 `Dispose`。
- 这两种请求同样受跨域策略约束，本地 `file://` 承载时还会撞上浏览器安全区限制。
- `IsolatedStorageFile.GetUserStoreForApplication()` 按应用标识隔离，物理路径在用户配置目录的 Silverlight 存储区。
- 隔离存储常存"上次输入""密钥""缓存"，flag 可能由程序写入后下次再读，属于跨运行状态。
- `IsolatedStorageSettings.ApplicationSettings` 是键值层，比文件层更常见，落盘后是可直接读的序列化键值。
- 默认配额约 1 MB，写大文件抛 `IsolatedStorageException`，这个行为可作为"确实用了隔离存储"的判据。
- `SaveFileDialog`/`OpenFileDialog` 必须由用户手势触发，自动化跑不动，静态分析只需关心写出的格式。
- `MessageBox.Show` 常直接弹 flag 或"错误"提示，字符串搜 `MessageBox` 调用点最快。
- `HtmlPage.Window.Invoke("jsFunc", args)` 调宿主 JS；`HtmlPage.Document.GetElementById(...).SetProperty("value", x)` 改 DOM。
- `HtmlPage.RegisterScriptableObject("bridge", this)` 是 JS 反向调 SL 的标准入口，配合 `ScriptableMember` 使用。
- `AutomationFactory.CreateObject("WScript.Shell")` 只在提权 OOB 可用，看到它基本就是"起本地进程"的利用点。
- `System.Net.Sockets` 在 SL 里受限（提权或策略放行才可用），CTF 少见，遇到先确认版本与信任级别。
- 回调是异步的，flag 拼装常跨多个 `Completed` 事件，按闭包捕获的字段追数据流而不是按行号读。
- 把 URL、隔离存储键名、`MessageBox` 文案串起来，通常就能还原完整校验流程。
- `LocalMessageSender` 与 `LocalMessageReceiver` 用于同机多个 SL 应用通信，偶尔被当成隐蔽通道，见到就查消息格式。

### 6. 分析路线：从清单到 flag

- 第一步永远是 `unzip -l` 加读 `AppManifest.xaml`，确定入口程序集、入口类与运行时版本。
- 用 ILSpy 打开入口 DLL，先看 `App` 类，从 `Startup` 跟到 `RootVisual = new MainPage()`。
- 进 `MainPage` 的构造函数与事件处理器，XAML 里的 `Click`/`Loaded` 绑定就是入口。
- 在反编译结果里搜 `WebClient`、`DownloadString`、`IsolatedStorage`、`MessageBox`、`flag`，快速定位落地点。
- 校验逻辑多在按钮回调：找 `Click +=` 或 XAML 的 `Click="OnSubmit"`，跟到方法体还原算法。
- 需要动态验证时用 `sllauncher.exe` 安装本地 XAP（`/install` 配 `/origin`），或写本地 HTML 用 `<object>` 承载。
- 本地承载要跨域时，在同目录放 `clientaccesspolicy.xml`，否则 `WebClient` 静默失败只看得到 `e.Error`。
- 混淆样本先解字符串：断在解密函数，或用 Python 复刻异或/Base64 链，回头再看逻辑。
- XAML 资源被改过时 `InitializeComponent` 的 URI 可能落空，按 `LoadComponent` 参数反查真实资源名。
- 多程序集样本按调用链逐个反编译，`ExtensionPart` 里的库往往才是算法实现。
- 异步链路在纸上画时序：下载 → 解密 → 比较 → 弹窗，比在反编译器里跳来跳去有效。
- 求出 flag 后用原程序或本地承载点一次"正确提示"，确认没漏长度、字符集这类约束。
- 程序读隔离存储的历史值时，先清空存储再跑，避免旧状态掩盖真实分支。
- 动态调不动就退回纯静态：常量表、异或键、轮数抄出来离线求值，SL 的算法通常不复杂。
- 最后核对 `RuntimeVersion` 与用到的 API 是否自洽，别把 WPF 的行为套到 SL 上。
- 反编译里出现大量 `async`/`await` 状态机时，按 `MoveNext` 的状态字段还原执行顺序，别被编译器生成的骨架绕晕。

## 攻击链与解题流程

先定容器与入口，再反编译主逻辑，最后按需动态验证；三步都做完再谈求解，能省掉大量无效调试。

### Step 1：解包并读清单

**目的**：拿到入口程序集、入口类与运行时版本，确定后续反编译目标。
**命令**：`unzip -o chall.xap -d xap/ && xmllint --format xap/AppManifest.xaml`。
**失败分支**：`unzip` 报不是 ZIP 时先用 `binwalk`/`xxd` 找 `PK\x03\x04` 真实偏移，切出后再解，别急着判定文件损坏。

### Step 2：反编译入口程序集

**目的**：定位 `App.Startup` 与主页面，建立从入口到校验点的调用图。
**命令**：`ilspycmd -p -o out xap/App.dll`，或 GUI 里打开 DLL 搜 `: Application` 与 `RootVisual`。
**失败分支**：提示"不是有效程序集"说明 DLL 被加密或只是资源，转去跟 `AssemblyPart.Load(stream)` 的解密点。

### Step 3：定位输入校验与落地点

**目的**：找到 flag 的比较点、写出点或弹窗点。
**命令**：反编译结果里搜 `WebClient`、`IsolatedStorage`、`MessageBox`、`Click`，逐个看方法体。
**失败分支**：全是异步回调找不到比较点时，按 `Completed` 事件注册顺序画时序，或动态断在 `MessageBox.Show`。

### Step 4：动态承载与调试

**目的**：验证静态结论，观察解密后的中间值与真实请求 URL。
**命令**：`sllauncher.exe /install:"file:///C:/ctf/chall.xap" /origin:"file:///C:/ctf" /overwrite`，或写本地 HTML 用 `<object type="application/x-silverlight-2">` 承载。
**失败分支**：报 2103 一类清单错误时补齐 `minRuntimeVersion`、`onError` 参数，并确认服务器把 `.xap` 当二进制返回而不是 404 页面。

### Step 5：还原并验证 flag

**目的**：把比较条件转成可逆算式，离线求值并确认结果可信。
**命令**：把常量表、异或键、轮数抄进 Python，按长度与字符集约束反向逐字节求值，再用原程序跑一次。
**失败分支**：结果不可打印时先查字节序（`BitConverter` 默认小端）与编码（UTF-16 很常见），再回 Step 3 看是否有二次变换。

五个步骤里 Step 1 与 Step 4 最容易返工：清单读错会让后续全错，本地承载配不对等于白跑一轮动态。

## 常见变体与绕过

- **壳中壳 XAP**：清单正常但 DLL 是加密 blob，运行时解密后交给 `AssemblyPart.Load` 装配 → 判据是资源流直接进 `Load` 而没有落盘。
- **远程主程序集**：入口只负责下载第二个 XAP 或 DLL，真逻辑在网络端 → 判据是入口类几乎没有业务代码，只有 `OpenReadAsync` 与 `Load`。
- **纯 XAML 逻辑**：校验写在 `IValueConverter`、`TriggerAction` 或资源字典里，代码侧近乎为空 → 判据是 XAML 引用了自定义转换器或行为类。
- **隔离存储预置密钥**：flag 由存储里的密钥与输入共同决定，首次运行才生成 → 判据是先读 settings 再比较，且没有写死的常量表。
- **OOB 提权利用**：要求装成可信 OOB 应用，提权后经 `AutomationFactory` 起进程或读本地文件 → 判据是 `HasElevatedPermissions` 分支。
- **混淆与字符串加密**：类名被重命名成 `A0.B1`，字符串在静态构造里解密 → 判据是 `Convert.FromBase64String` 加异或循环密集出现。
- **伪造清单降级加载**：手改 `RuntimeVersion` 或 `EntryPointType` 让程序走不同分支 → 判据是清单字段与程序集实际目标版本不一致。
- **包内同名多版本**：同一个 DLL 名出现在不同子目录，靠 `Source` 选择 → 判据是 `unzip -l` 出现重名条目而清单只引用其中一个。

## 工具与脚本模板

    - `unzip -l` / `7z l`：先看容器结构与 `AppManifest.xaml` 位置，确认是否为标准 ZIP。
    - `xmllint --format`：格式化清单，便于读 `Deployment.Parts` 与 `EntryPointType`。
    - `ILSpy`：主反编译器，Resources 节点可直接看内嵌 XAML 原文。
    - `ilspycmd`：命令行反编译，`-p` 输出工程、`-o` 指定目录，适合批量处理多程序集。
    - `dnSpyEx`：需要下断点看异步回调中间值时用它补位。
    - `strings -el`：SL 字符串常是 UTF-16，`-el` 能捞出被 ASCII 搜索漏掉的文案。
    - `binwalk` / `xxd`：处理改后缀或带前置头的 XAP，定位真实 ZIP 偏移。
    - `sllauncher.exe`：OOB 安装与启动，`/install` 配 `/origin` 才能给对同源。
    - `fiddler` / `mitmproxy`：抓 `WebClient` 请求，确认远程程序集与策略文件的实际 URL。
    - `Python zipfile`：脚本化读清单并批量导出 DLL，避免手工解压漏文件。
    - `signtool verify /pa`：确认 XAP 是否带 Authenticode 签名，判断信任要求。
    - `clientaccesspolicy.xml` 本地副本：调试跨域时先在自己域放一份放行规则。

```python
import zipfile, re, os
z = zipfile.ZipFile("chall.xap")
print(z.namelist())
m = z.read("AppManifest.xaml").decode("utf-8", "ignore")
print(re.findall(r'AssemblyPart\s+Source="([^"]+)"', m))
print(re.findall(r'EntryPoint(?:Assembly|Type)="([^"]+)"', m))
os.makedirs("out", exist_ok=True)
for n in z.namelist():
    if n.lower().endswith(".dll"):
        open(os.path.join("out", os.path.basename(n)), "wb").write(z.read(n))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `unzip` 报 not a zipfile | 文件带前置壳或后缀被改 | `binwalk` 找 `PK\x03\x04` 偏移后切出再解 |
| 反编译报不是 .NET 程序集 | DLL 被加密或只是资源占位 | 跟 `AssemblyPart.Load(stream)` 找解密点并 dump |
| 清单有 `EntryPointType` 却找不到类 | 入口 DLL 不在 Parts 或被改名 | 遍历全部 DLL 搜 `: Application` 找真入口 |
| 本地 HTML 加载后一片空白 | 缺 `minRuntimeVersion`/`onError`，或 MIME 不对 | 补齐参数，确保 `.xap` 以二进制返回 |
| `WebClient` 回调 `e.Error` 非空 | 目标域缺少跨域策略 | 放 `clientaccesspolicy.xml` 或改本地承载 |
| 提权分支始终进不去 | 未安装为可信 OOB 应用 | 静态还原提权分支，或装证书后再跑 |

- 验证：入口类应继承 `System.Windows.Application`，且 `EntryPointType` 与完整类名逐字一致。
- 验证：清单里每个 `AssemblyPart Source` 都能在 ZIP 中找到同名条目。
- 验证：`InitializeComponent` 的 URI 能在程序集资源里命中同名 XAML。
- 验证：离线求出的 flag 用原程序或本地承载跑一次，必须出现成功提示而不是异常。
- 验证：`strings -el` 能命中你认定的提示文案，说明分析走的是同一分支。

## 进阶方向

- Silverlight 5 提权 OOB 的能力边界：P/Invoke、COM 自动化、文件系统访问的实际利用面。
- XAP 的 Authenticode 签名链与浏览器信任决策，证书链与时间戳如何影响安装提示。
- `AssemblyPart.Load` 动态装配样本的脱壳：在 `Load` 入口 dump 解密后的流并重建可反编译程序集。
- Silverlight 与 WPF 的 XAML 差异（无 BAML、资源加载方式）对现有反编译工具的影响。
- 把 SL 程序集还原成可编译工程后做符号执行，自动求解按钮回调里的校验约束。
- SL1/SL2 早期样本与现代 `.xap` 的清单字段差异，以及旧版插件的行为差异。
- `clientaccesspolicy.xml` 解析差异与历史跨域绕过手法的复盘。
- 对比签名 XAP 与未签名 XAP 在安装提示、信任级别上的实际差异，复盘信任模型被绕过的条件。

## 参考来源

- Microsoft Silverlight 应用部署与 XAP 打包文档：清单字段与包结构的官方说明。
- Silverlight `AppManifest.xaml` 部署清单结构说明：`Deployment.Parts` 与 `ExternalParts` 的定义。
- ECMA-335 CLI 规范：程序集元数据与 CIL 的权威定义。
- XAML 语言规范与 `Application.LoadComponent` 文档：资源 URI 与 XAML 加载机制。
- `ILSpy` 与 `dnSpyEx` 反编译器项目文档：C# 反编译与 XAML 资源查看实践。
- Windows Authenticode 签名与 `signtool` 文档：XAP 签名与验证流程。
