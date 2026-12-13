---
title: "CTF Reverse - GTK/GLib 桌面程序：信号回调、GObject 与资源内嵌"
categories: ["reverse"]
topics:
  - "GObject 实例布局、vtable 与信号连接表定位"
  - "g_signal_connect/gtk_builder 回调的函数地址还原"
  - "GResource/gschema/翻译文件里的隐藏数据"
  - "静态链接 GLib 与 Stripped 二进制的函数识别"
signals:
  - "导入表里有 libgtk-3.so.0 / libglib-2.0.so.0，字符串出现 gtk_window_new、g_signal_connect_data"
  - "二进制里有 .gresource 段或 GResource 魔数，或字符串含 org.gnome.* gschema 路径"
  - "stripped 后仍能从 PLT 桩里认出 g_ 前缀函数，符号表残留 gtk_builder_add_from_string"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - GTK/GLib 桌面程序：信号回调、GObject 与资源内嵌

> **适用版本**：GTK 2.24 至 GTK 4.14，GLib 2.56 至 2.80，libadwaita 1.x；Fedora/Debian 原生包与 Flatpak、snap 分发
> **最后更新**：2026-12-10
> **覆盖**：GObject 实例布局、信号与回调解析、GtkBuilder 与 GResource、校验点定位、静态链接与 stripped 恢复、GTK2/GTK4 与打包差异
> **参考**：GTK 3 Reference、GLib GObject Reference、GResource 文档、GtkBuilder 文档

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

- 先看依赖：`readelf -d` 里同时出现 `libgtk-3.so.0` 与 `libglib-2.0.so.0` 基本可锁定 GTK3；只有 `libgtk-4.so.1` 是 GTK4；`libgtk-x11-2.0.so.0` 是 GTK2。
- 再看符号：动态符号表还留着 `g_` / `gtk_` 前缀，说明没 strip 或只 strip 了 `.symtab`，逐函数改名比盲目逆向快一个量级。
- 最后看数据：`.gresource` 段、`gschemas.compiled`、内联的 `.ui` XML 字符串往往才是藏 flag 的地方，GUI 只是障眼法。
- 判读总纲：这类题的难点不在算法，而在把用户输入从控件里取出、把比较结果从回调里挖出来，别陷进 GTK 内部实现。

- 看到导入表有 `gtk_entry_get_text`，说明输入来自文本框，下一步查该 `call` 之后紧跟的 `g_strcmp0`/`g_ascii_strcasecmp` 调用点。
- 看到 `gtk_builder_add_from_string` 且第二参数是长字符串常量，说明 UI 内联在二进制里，下一步 dump 该 XML，按 `id=` 找 `gtk_builder_get_object` 的消费方。
- 看到 `.gresource` 段或文件尾出现 gvdb 签名，说明资源被打包进了可执行文件，下一步用 `gresource list` 枚举路径再 `extract`。
- 看到 `org.gnome.` 前缀的 schema id 与 `/org/.../` 键路径，说明配置来自 gschema，下一步用 `glib-compile-schemas` 编出的数据库与默认值找隐藏开关。
- 看到无动态符号但 `.rodata` 有 `gtk_builder_get_object: assertion` 之类的断言文本，说明是静态链接且 stripped，下一步按特征常量与断言串恢复函数边界。
- 看到 `/app/share/glib-2.0/schemas` 或 `SNAP_NAME`，说明是 Flatpak/snap 包，下一步先解包或进沙箱再逆。
- 看到 `.text` 里对 `[reg+8]` 的 `lock xadd`，说明这段在操作 GObject 引用计数，下一步以该实例为锚点追控件字段。
- 看到 `g_type_register_static_simple` 的七参数调用，说明是自绘控件或轻量 GObject，下一步按 rcx/r9 反查 `_class_init` 与 `_init`。
- 看到 `gtk_builder_connect_signals` 却没有对应的 `g_signal_connect`，说明回调按 handler 名自动绑定，下一步用 XML 里的 `handler=` 名去 `.dynsym` 与 `.rodata` 交叉找函数。
- 看到文件里出现 `GVariant Database file` 字样但 `gresource` 不认，说明资源被截断或二次封装，下一步按 gvdb 头定位起始偏移再 dump。

## 核心知识点

### 1. GObject 实例布局与 G_DEFINE_TYPE 三件套

所有 GTK 控件首先是 GObject，它的内存布局是逆向时唯一稳定的锚点。64 位下 `GObject` 头固定 24 字节：偏移 0 是 `g_type_instance.g_class`（指向类结构），偏移 8 是 4 字节 `ref_count` 加 4 字节对齐空洞，偏移 16 是 `GData *qdata`。
类结构体的头 8 字节又是 `GTypeClass.g_type`，所以拿到任意实例指针就能用 `g_class->g_type` 反查 `g_type_name()`，这一招在完全无符号时用来判断"这个指针到底是不是控件"。
`GtkWidget` 在 GTK3 里对逆向只有公开的 `GInitiallyUnowned parent_instance` 与一个 `priv` 指针，真正的 allocation、state、window 全在私有结构里；GTK2 则把这些字段直接摆在公开结构体中，偏移固定可硬读。

```c
/* 64-bit GObject header, offsets stable across GLib 2.56..2.80 */
0x00  GTypeClass *g_class;    /* class struct; its +0 is GType */
0x08  guint       ref_count;  /* 4 bytes + 4 bytes padding */
0x10  GData      *qdata;
0x18  <derived fields>        /* Foo priv or FooPrivate * */
```

`G_DEFINE_TYPE` 展开成三个函数：`foo_get_type`、`foo_class_init`、`foo_init`。`get_type` 里先用 `g_once_init_enter` 做一次性注册，真正登记的是 `g_type_register_static_simple`（自定义 class/instance 大小时才是 `g_type_register_static`），它的 rcx 与 r9 就是 `_class_init` 与 `_init` 的地址。
`_init` 里写过的偏移就是实例私有字段的布局，`_class_init` 里的赋值多半是虚表槽（`GtkWidgetClass::activate`、`GtkButtonClass::clicked` 一类），把它们标成函数指针后 decompiler 会好读很多。
`g_type_from_name("GtkWindow")` 返回的是注册后的 type；字符串 `GtkWindow`、`GtkButton` 附近常伴随 `g_object_new` 或 `gtk_builder` 的类名实例化，是另一个入口。
撤掉符号后判断控件类型还有一招：`G_TYPE_CHECK_INSTANCE_CAST` 展开成 `g_type_check_instance_cast(ptr, type)`，第二个参数的 immediate 就是目标 GType。

`ref_count` 的增减是第二个可靠特征：看到对 `[reg+8]` 的 `lock xadd` 或 `__atomic_fetch_add`，基本就是 `g_object_ref`/`g_object_unref`，顺着它再找 `g_object_finalize` 就能圈出一棵 GObject 家族的调用树。
GTK3 的 `GtkWidget` 在 64 位下就是 `GInitiallyUnowned parent_instance` 加一个 `GtkWidgetPrivate *priv`（`priv` 在偏移 0x18），顺 `priv` 读能拿到 allocation、state、window，但私有结构布局随小版本变动，必须用 `gtk_widget_get_allocated_width` 一类 API 或调试符号核对。

### 2. 信号与回调：g_signal_connect_data 与 GClosure

`g_signal_connect` 是宏，展开为 `g_signal_connect_data(instance, "clicked", G_CALLBACK(cb), data, NULL, (GConnectFlags)0)`，SysV ABI 下参数落在 rdi/rsi/rdx/rcx/r8/r9，所以第二个参数就是信号名常量，`clicked`、`activate`、`toggled` 这类字符串能在 `.rodata` 直接定位。
回调本身是普通函数指针，静态上是 rdx 传进去的立即数；Ghidra 默认原型若没声明 GCallback，这个地址会被当成整数，回调函数就不会被识别成代码，整条链就断了。
修法很固定：对 `g_signal_connect_data` 应用正确原型，把信号名参数设为 `char *`，再对 rdx 指向的地址按 F 建函数，改完名字后 xref 会自然串起来。
运行时 `g_signal_connect_data` 内部建 `GClosure`：闭包头是一个 32 位位域字（`ref_count:15`、`meta_marshal:1`、`floating:1`、`in_marshal:1`、`is_invalid:1` 等打包在一起），64 位下 `marshal` 指针在偏移 8，`data` 在偏移 16，`finalize_notify` 在偏移 24。
断在 `g_closure_invoke` 看 rdi 就能拿到闭包对象，读出 marshal（GLib 内置的 `g_cclosure_marshal_VOID__VOID` 之类）与用户 data，data 常常直接指向一个结构体或 flag 缓冲区。
`g_signal_emit(instance, signal_id, detail, ...)` 的 detail 是字符串化 quark 的编号；`g_signal_emit_by_name(instance, "activate::detail")` 里冒号后的部分就是 detail 文本。
信号带 detail 时匹配是"信号名 + detail"一起成立的，只按 signal_id 下断可能命中一堆无关发射，务必在 `g_quark_from_string`/`g_quark_from_static_string` 处先确认 detail 字符串。
与信号绑定的类级默认处理器来自 `g_signal_new` 的 `class_offset`，它把处理器写进 class 结构某个函数指针槽；想知道 `clicked` 的默认走向就按 offset 找槽，而每个实例连接的处理器在实例自己的闭包链表里，不在 class 里。
枚举某类型全部信号用 `g_signal_list_ids(itype, &n)`，再 `g_signal_query(id, &query)` 拿 `GSignalQuery` 里的 signal_name、return_type 与 param_types，这一步在调试器里做比静态猜快。
`g_signal_handler_find(instance, G_SIGNAL_MATCH_ID, id, 0, NULL, NULL, NULL)` 能按 signal id 反查已连接的 handler id，再 `g_signal_handler_is_connected` 验证，适合写脚本批量提取回调。

`g_signal_connect_swapped` 与 `g_signal_connect_object` 是同族变体：前者 flags 带 `G_CONNECT_SWAPPED`，调用时 data 与 instance 互换；后者传 GObject 作 data，对象销毁时自动断开。
`g_signal_connect_closure` 直接收 `GClosure`，`g_cclosure_new`/`g_cclosure_new_swap` 构造的闭包附近常伴随 `g_cclosure_marshal_VOID__*` 符号，看到它们说明有人在手工搭闭包链。
`GConnectFlags` 的取值要记牢：`G_CONNECT_AFTER = 1 << 0`、`G_CONNECT_SWAPPED = 1 << 1`，第六参数为 1 表示“在默认处理器之后调用”，为 2 表示参数顺序反过来。
`destroy_data` 是 `GClosureNotify`，形态 `void (*)(gpointer data, GClosure *closure)`，它往往是唯一能确认 `data` 生命周期与归属的地方。
`g_signal_emit_by_name(instance, "clicked")` 在 strip 后仍留下 `clicked` 字符串，配合 `gtk_button_clicked` 的调用点可以定位“程序自造点击”的分支。
有些程序用 `g_signal_handler_disconnect` 或 `g_signal_handlers_disconnect_by_func` 动态摘回调，看到后者能反证某个地址就是回调。
枚举实例已连接的处理器时，除 `g_signal_handler_find` 外更省事的做法是断在 `g_closure_invoke`，把闭包里的 `marshal` 与 `data` 直接打出来。

### 3. 构建器、GResource 与 gschema

`gtk_builder_add_from_string(builder, buffer, length, &error)` 是最常见的"UI 内联"形态：XML 直接作为字符串常量躺在 `.rodata`，里面有 `<object class="GtkButton" id="btn_ok">`、`<signal name="clicked" handler="on_ok_clicked"/>`。
看到 `handler=` 就去 `gtk_builder_connect_signals` 或 `g_signal_connect` 的符号解析表找对应函数；`gtk_builder_connect_signals(builder, user_data)` 依赖 `G_MODULE_EXPORT` 的 handler 名，strip 之后 handler 名仍以字符串存在，可用 `g_module_symbol` 的调用点反推绑定关系。
`gtk_builder_get_object(builder, "name_entry")` 里的名字与 XML 中的 `id` 一一对应，把取到的控件指针传给 `gtk_entry_get_text` 就是输入口。
GResource 是 GLib 的只读资源包：源是 `.gresource.xml`（`<gresource prefix="/org/example/app">`），`glib-compile-resources` 生成二进制，运行时靠 `g_resources_lookup_data("/org/example/app/ui.glade", 0, &err)` 取。
资源二进制本质是 gvdb（GVariant Database），文件头带可读签名（ASCII 上能看出 `GVariant Database file` 字样），但头部布局随 GLib 版本有差异，不要按固定偏移硬解，优先用 `gresource list/extract`。
`g_resources_get_info(path, flags, &size, &flags_out, &err)` 能只查大小与压缩标志，逆向时用它确认某路径确实存在，比盲试 `lookup_data` 稳。
`glib-compile-resources --generate-source` 生成的是 `GStaticResource` 结构体加一段字节数组，初始化函数是 `g_static_resource_init`；看到 `g_resources_register` 或该 init 说明资源编译进了可执行文件，直接 dump 那段 `.rodata` 即可。
`--generate-dependencies` 只产出依赖列表，`--generate-header` 给声明，这两个不影响运行时行为，不必纠结。
gschema 是另一条路：`org.example.App.gschema.xml` 编译成 `gschemas.compiled`（也是 GVariant 数据库），键路径 `/org/example/app/` 与类型在编译期就固定。
搜索 `org.` 前缀字符串能拿到 schema id，再用 `gsettings list-keys org.example.App` 看键名，`g_settings_get_string`/`g_settings_get_int` 的调用点则给出程序实际读的值。
dconf 只是后端存储，真机上 `dconf dump /org/example/app/` 能读出被改过的值；CTF 里更常见的是把“隐藏开关”写进 gschema 默认值，而默认值编在 `gschemas.compiled` 里，程序本身不硬编码。

`gtk_builder_new_from_string` 是 GTK 3.10 之后的便捷封装，效果等价于 new 加 add_from_string，看到它就说明 UI 一定在字符串里。
`gtk_builder_add_from_file` 从磁盘读 UI，CTF 里少见，一旦出现说明题目给了外部 `.ui` 或运行目录里藏了文件，先 `strace -e openat` 看路径。
GResource XML 的 `alias="/x"` 与 `preprocess="xml-stripblanks"` 会改变最终路径与内容，`gresource list` 列出的是打包后的名字，别拿源文件名硬查。
翻译文件同样能进资源：路径 `/org/example/app/locale/<lang>/LC_MESSAGES/<domain>.mo`，`g_dgettext` 与 `_()` 的调用点会暴露 domain 名，隐藏文案常在这里。
`g_resources_lookup_data(path, flags, &err)` 的第二个参数几乎总是 `G_RESOURCE_LOOKUP_FLAGS_NONE`（0），第三个才是 GError，别把 0 当成路径偏移去解释。
`GSettings` 的 enum/flags 类型在编译期展开成整数表，`g_settings_get_enum` 返回的是整数下标；把 schema 里的 `<enum id="...">` 与程序里的比较常量对上，就能还原开关语义。

### 4. 校验逻辑定位：从控件 API 到比较点

控件取值 API 就是路标：`gtk_entry_get_text(entry)` 返回指向控件内部缓冲区的 `const gchar *`，返回值通常在 rax 里被直接喂给下一个函数，反编译里就是 `rax = gtk_entry_get_text(entry); g_strcmp0(rax, "flag{...}")`。
GTK3 内部走 `GtkEntryBuffer`，若代码用的是 `gtk_entry_buffer_get_text(gtk_entry_get_buffer(entry))`，逻辑等价，按同样思路追返回值即可。
`gtk_label_set_text(label, text)` 多半出现在成功/失败分支的提示语处，紧跟的常量就是 `Correct`、`Wrong`、`Nice try`；从它们反查 `if` 条件比从头读 main 快得多。
比较函数族要分清：`g_strcmp0`、`g_ascii_strcasecmp`、`g_ascii_strncasecmp` 返回 0 表示相等，汇编形态是 `call; test eax,eax; jne fail`；`g_str_equal` 返回布尔，形态是 `test al,al; je fail`。
`g_ascii_strncasecmp(s1, s2, n)` 的第三个参数是长度，常紧邻一个 `strlen` 或立即数，那个立即数往往就是 flag 长度，是被忽略的关键约束。
`memcmp` 的第三个参数可能是 `len` 变量而非常量，要从上游 `strlen`、`g_utf8_strlen` 或 `gtk_entry_get_text_length` 追，别默认按常量长度暴力。
静态字符串比较被编译器内联成逐字节 `cmp` 的情况很常见，此时先找 `strlen` 结果与输入指针的交叉点，再往上传。
输入框的占位文本也有用：`gtk_entry_set_placeholder_text` 或标签里的 `flag format`、长度提示直接给出校验形状。
若比较发生在 `GObject` 属性回调里，主流程看不到 `strcmp`，这时要回到 `_class_init` 找 `set_property` 槽，具体见“常见变体与绕过”里的属性 setter 条目。

`gtk_entry_set_text` 预填的字符串往往就是期望格式或提示，`gtk_entry_set_placeholder_text` 同理，二者都值得先 dump 出来。
`gtk_widget_set_sensitive` 与 `gtk_editable_set_editable` 会禁用控件，若题目“看似只有一个输入框”，先查这两个调用是否把第二个输入框藏起来了。
逐字符循环校验很常见：出现 `g_utf8_get_char` 加 `g_utf8_next_char` 说明按字符而非字节处理，循环上界常量就是 flag 字符数，`cmp` 立即数就是逐位期望值。
大小写与前缀处理：`g_ascii_toupper`、`g_ascii_tolower`、`g_str_has_prefix`、`g_str_has_suffix` 出现在比较之前时，先把这些变换复现，再逆后面的算法。
哈希比较：`g_compute_checksum_for_string(G_CHECKSUM_SHA256, s, -1)` 后面接一个 hex 常量，长度 64 的十六进制串是明显特征，可直接当 hash 反查。
随机数：`g_random_int`、`g_random_int_range` 若跟在 `g_random_set_seed` 之后，种子是常量就能完整复现整个序列。
长度检查经常单独出现一次：`gtk_entry_get_text_length` 或 `strlen` 的结果与立即数比较，先过这一关才进逐字节比较，别跳过。

### 5. 静态链接与 stripped：只剩断言与常量

静态链接后没有 PLT，`g_` 前缀的导入名全部消失，能依靠的只剩三类东西：`.rodata` 里的 GLib 断言文本、类型名字符串、以及编译期固定的 fundamental GType 常量。
断言文本极有辨识度，例如 `Gtk-WARNING **: %s`、`gtk_builder_get_object: assertion 'GTK_IS_BUILDER (builder)' failed`、`g_type_check_instance: assertion ... failed`，字符串 xref 往往直接落在对应函数体里。
GType 的 fundamental 常量是编译期固定的：`G_TYPE_MAKE_FUNDAMENTAL(x) = x << 2`，于是 `G_TYPE_STRING=64`、`G_TYPE_OBJECT=80`、`G_TYPE_BOOLEAN=20`、`G_TYPE_INT=24`、`G_TYPE_VARIANT=84`。
在 `g_type_check_instance_cast` 或 `g_object_new` 的调用点常能看到 `0x40`、`0x50` 这类立即数，可作为"这段代码在操作 GTK 对象"的线索。
反过来，派生类型（`GTK_TYPE_WINDOW`、`GTK_TYPE_ENTRY`、`GTK_TYPE_BUILDER`）是运行时 `g_type_register_static` 注册出来的，数值 >= 65536 且每次进程都可能不同，绝不能按固定值搜。
`-Wl,--gc-sections` 会删掉未被引用的函数，但字符串与函数指针表常常留下；若某字符串明明存在却找不到代码引用，去 `.data.rel.ro` 查 `GTypeInfo`。
`GTypeInfo` 是 10 个字段的结构：`class_size`、`base_init`、`base_finalize`、`class_init`、`class_finalize`、`class_data`、`instance_size`、`n_preallocs`、`instance_init`、`value_table`；它在只读数据里成组出现，是恢复注册链的锚点。
恢复顺序建议：先按 `g_type_register_static_simple(parent, name, class_size, class_init, instance_size, instance_init, flags)` 的七参数形态认注册点，再顺着 rcx/r9 找回 `_class_init`/`_init`。
若目标用了 `G_DEFINE_TYPE_WITH_PRIVATE`，`_init` 里会出现 `g_type_add_instance_private` 与 `foo_get_instance_private`，私有数据是按类型分配的偏移而不是结构体内嵌，读偏移时要加上这个基址。
最后一个信号是 `.comment` 段与表格：`GCC`、`rustc`、`clang` 的版本串能反推编译器与优化等级，`-O2` 下回调常被内联进 `g_signal_connect` 的薄封装。

`.eh_frame` 的 FDE 在符号被 strip 后仍然存在，`readelf --debug-dump=frames` 能给出每个函数的起止地址，是重建函数边界最省事的手段。
`.init_array` 里常见 `g_type_init` 时代的残留与 `g_static_resource_init`，按数组项逐个建函数往往能顺出整条初始化链。
`-fno-plt` 与 LTO 会把 PLT 调用变成直接 `call`/`jmp`，动态符号仍可查，但 `objdump -d` 里不再有 `foo@plt` 字样，别以为函数消失了。
`g_return_if_fail` 展开的断言带 `__FILE__` 与行号，字符串形如 `builder.c:123`，即使 strip 也能反推源文件名与所属函数，`strings | grep -E '\.[ch]:[0-9]+'` 有奇效。
`G_DEBUG=fatal-warnings` 下任何断言失败都会 `abort`，配合 gdb 能在错误分支上停下来，比单步读代码快得多。
静态链接时 `nm` 报 no symbols、`ldd` 报 not a dynamic executable，这两个输出本身就确认了静态形态，别再浪费时间找 PLT。

### 6. 平台差异与打包：GTK2/GTK4、Flatpak、snap

GTK2 用 `GtkType`、`gtk_type_unique`、`gtk_signal_connect` 这一套旧 API，依赖 `libgtk-x11-2.0.so.0`，`GtkObject` 是 GObject 的子类且控件字段公开，偏移可直接硬读。
看到 `gtk_signal_connect`、`gtk_type_new`、`GtkType` 就按 2.x 处理，不要拿 GTK3 的 `GtkWidget` 私有布局去套，否则偏移全错。
GTK4 换成 `libgtk-4.so.1`：文本 API 变成 `gtk_editable_get_text`，容器 API 变成 `gtk_box_append`/`gtk_window_set_child`，`GtkEntry` 的文本获取不再有 `gtk_entry_get_text` 这个符号。
libadwaita 程序会出现 `adw_application_new`、`AdwApplication`，`main` 开头常有 `adw_init()`；`GtkBuilder` 仍然存在，但 XML 里 `<child>` 语义与 GTK3 不同，模板可用 `gtk_widget_class_set_template` 编译进 class。
Flatpak 的 `app-id` 形如 `org.example.App`，运行时根是 `/app`，schema 在 `/app/share/glib-2.0/schemas`，二进制常在 `/app/bin`；二进制里出现 `/app/` 前缀与 `XDG_DATA_DIRS` 基本就是 Flatpak 构建。
真机动态分析用 `flatpak run --command=sh <app-id>` 进沙箱，注意沙箱内 `/usr` 不可见，`ltrace`、`gdb` 要装在运行时镜像里才可用。
snap 包的环境变量是 `SNAP`、`SNAP_DATA`、`SNAP_NAME`、`SNAP_REVISION`，路径在 `/snap/<name>/current/` 下；看到这些字符串就知道配置读取路径要换。
调试开关很省事：`G_MESSAGES_DEBUG=all` 打开 `g_debug` 输出，`G_DEBUG=fatal-warnings` 或 `fatal-criticals` 让 warning 直接崩溃，适合在 gdb 下抓错误分支。
`GTK_DEBUG=interactive` 打开 GTK 检查器看控件树与信号连接，`GDK_BACKEND=x11` 加 `xvfb-run -a` 让无头环境也能跑起 GUI。
`G_MESSAGES_PREFIXED`、`G_DEBUG=gc-friendly` 对定位帮助不大，别浪费时间去试。

GTK3 起程序入口多为 `GtkApplication` 加 `g_application_run`，主循环被封装，断点应下在 `g_application_run` 与 `activate` 回调上，而不是找 `gtk_main`。
GTK4 的 `gtk_application_new(app-id, G_APPLICATION_FLAGS_NONE)` 里 app-id 会出现在窗口标题与 D-Bus 名上，是确认打包形态的旁证。
Wayland 会话下 `GDK_BACKEND` 默认是 wayland，X11 专用代码（如 `XGrabKey`）会走不同路径；字符串里同时出现 `wayland` 与 `X11` 说明后端是运行时选的。
Flatpak 运行时把库放在 `/app/lib` 并设 `LD_LIBRARY_PATH`，二进制里出现 `/app/lib` 或 `--runtime` 字样基本可判定。
AppImage 用 `APPDIR` 与 squashfs 挂载，`/tmp/.mount_*` 路径会出现在字符串里，解包用 `--appimage-extract`。
snap 的 `SNAP_NAME` 与 `SNAP_REVISION` 组合能定位具体 revision，可写配置在 `$SNAP_DATA`，只读资源在 `$SNAP` 下。

## 攻击链与解题流程

一条可复用的主线：先定性（框架、链接形态、strip 程度），再恢复符号，然后把输入口与比较点对上，最后从资源或校验函数里把 flag 拼出来。

### Step 1：定性框架与链接形态

**目的**：确定 GTK 版本、是否静态链接、符号残留程度，决定后续走动态符号路线还是特征常量路线。
**命令**：`readelf -d ./chall | grep -E 'NEEDED|RPATH|RUNPATH'; file ./chall; strings -a -n 5 ./chall | grep -E 'libgtk|gtk_|g_signal' | head -40`
**失败分支**：NEEDED 为空说明静态链接，直接转 Step 2 的 `.rodata` 断言路线；`file` 报 UPX 或节名异常就先脱壳再定性。

### Step 2：恢复函数名与回调地址

**目的**：让 `FUN_*` 变成 `g_*`/`gtk_*`，并把 `g_signal_connect_data` 的第三参数识别成代码而不是数据。
**命令**：`objdump -T ./chall | grep -E ' (gtk_|g_)' | sort; nm -D --defined-only ./chall | head -50`
**失败分支**：动态符号为空时，用 `.rodata` 里 `Gtk-WARNING`、`gtk_builder_get_object: assertion` 文本定位 GLib 函数，再按 `GTypeInfo` 结构找注册点。

### Step 3：定位输入与比较点

**目的**：找出 `gtk_entry_get_text` 返回值的流向，锁定 `g_strcmp0`/`g_ascii_strncasecmp`/`memcmp` 比较点与长度检查。
**命令**：`ltrace -f -e 'gtk_entry_get_text+gtk_entry_buffer_get_text+g_strcmp0+g_ascii_strcasecmp' ./chall`
**失败分支**：ltrace 无输出（静态链接或走 syscall）时改用 `gdb -q ./chall -ex 'break g_strcmp0' -ex run`，断点处 `x/s $rdi`、`x/s $rsi` 看实参。

### Step 4：抽取内嵌资源

**目的**：把 UI、图标、翻译、gschema 里的隐藏数据全部落地，避免在反汇编里大海捞针。
**命令**：`gresource list ./chall; gresource extract ./chall /org/example/app/ui.glade > ui.glade`
**失败分支**：`gresource` 报不是资源文件时，资源多半被加密或自定义了头，找 `g_resources_lookup_data` 的路径常量与加解密函数，在 gdb 里直接 `call g_bytes_get_data` 取明文。

### Step 5：还原校验并求 flag

**目的**：把校验算法等价成脚本，或直接改寄存器/内存绕过，拿到 flag 或能生成 flag 的输入。
**命令**：`gdb -q ./chall -ex 'break g_strcmp0' -ex run -ex 'x/s $rdi' -ex 'x/s $rsi' -ex 'finish' -ex 'p $eax'`
**失败分支**：flag 不在本地（由服务端返回或需要联网）时，追 `g_socket_client_connect`、`curl_easy_*`、`g_resolver_lookup_by_name` 的常量域名，转到网络侧。

五步走完的判据是：输入路径、比较函数、期望常量三者能在同一张图上串起来；若串不起来，回到 Step 1 重判框架版本，多半是拿 GTK3 的 API 假设去读了一个 GTK4 或静态链接的二进制。

## 常见变体与绕过

- **GTK2 老二进制**：依赖 `libgtk-x11-2.0.so.0`，用 `gtk_signal_connect` 与公开的 `GtkWidget` 字段；判据是字符串里同时出现 `gtk_type_unique` 与 `GtkType`。
- **GTK4 + libadwaita**：`gtk_editable_get_text` 取代 `gtk_entry_get_text`，入口变 `adw_application_new`；判据是 `libgtk-4.so.1` 与 `adw_` 前缀符号。
- **资源加密**：GResource 的 payload 先 AES/XOR 再 `g_bytes_new` 解密；判据是 `g_resources_lookup_data` 之后紧跟 `EVP_DecryptUpdate` 或自写循环。
- **校验藏在属性 setter**：`g_object_set` 触发 `set_property` 虚函数里做比较，主流程看不到 `strcmp`；判据是 `g_object_class_install_property` 与 `_class_init` 里的槽赋值。
- **比较被拆到 idle/线程**：`g_idle_add`、`g_thread_new` 里做校验，主线程断点抓不到；判据是 `g_idle_add_full` 的回调指针与 `g_main_loop_run`。
- **Rust/Vala 生成的 GTK 程序**：`g_type_register_static` 由宏批量生成，符号被 mangling；判据是 `.comment` 有 rustc 版本串或大量相邻注册调用。
- **静态链接 + 全 strip**：只剩断言文本与 `GTypeInfo`；判据是 `readelf -d` 无 NEEDED 但 `.rodata` 有 `Gtk-WARNING`。
- **flag 藏在翻译或图标里**：`/org/example/app/help/<lang>.txt`、PNG 的 tEXt 块；判据是 `gresource list` 输出里出现 locale 目录或图片路径。

## 工具与脚本模板

    - `readelf -d ./chall`：看 NEEDED 判断 GTK 版本与是否静态链接，配合 `--dyn-syms` 看导入函数。
    - `objdump -T ./chall` 与 `nm -D`：导出动态符号表，`grep ' gtk_'` 一次性把 PLT 桩名对齐。
    - `strings -a -n 6 ./chall | grep -E 'g_[a-z_]+|gtk_[a-z_]+'`：从字符串侧反推被 strip 掉的 API，`-n 6` 滤掉噪声。
    - `gresource list ./chall` 与 `gresource extract ./chall <path>`：枚举并导出内嵌资源，前者给路径，后者落文件。
    - `glib-compile-schemas --strict --dry-run ./schemas`：校验 gschema 并反查键与默认值，配合 `gsettings list-recursively org.example.App`。
    - `ltrace -f -e 'gtk_*+g_strcmp0' ./chall`：运行时抓控件与比较 API 的实参，是最快定位校验点的手段。
    - `gdb -q ./chall -ex 'break g_signal_connect_data' -ex run`：断在连接处，`p (char*)$rsi` 读信号名、`p $rdx` 读回调地址。
    - `GDK_BACKEND=x11 xvfb-run -a ./chall`：无头环境跑 GUI，配合 `G_MESSAGES_DEBUG=all` 看 GLib 日志。
    - Ghidra 脚本：按 `.rela.plt` 的符号名批量重命名 `FUN_*`，再对 `g_signal_connect_data` 手工应用原型使第三参数按代码处理。
    - `gdb` 断 `g_type_register_static_simple`：在返回处 `p (char*)$rsi` 拿类型名，建立 GType 到名称的映射表。
    - `strace -f -e trace=openat ./chall 2>&1 | grep -E 'gschema|gresource|locale'`：确认资源到底内嵌还是从磁盘读。

```
# 未 strip 时先看资源路径；已 strip 则断在 lookup 返回处看请求字符串
ltrace -f -e 'g_resources_lookup_data+g_bytes_get_data' ./chall 2>&1 | sort -u
# gschema 默认值全量导出，找隐藏开关
gsettings list-recursively org.example.App 2>/dev/null | head -30
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `g_signal_connect_data` 第三参数被当成整数 | 默认原型没声明 GCallback，地址未被识别为代码 | 手工应用原型并把信号名参数设为 `char *`，再对地址按 F 建函数 |
| 反编译里找不到 `gtk_entry_get_text` | 二进制静态链接，或 GTK4 用 `gtk_editable_get_text` | 先 `readelf -d` 定性，再按字符串与断言文本反查 |
| `gresource list` 报不是 GResource 文件 | 资源被加密或不是标准 gvdb 头 | 断在 `g_resources_lookup_data` 后，直接 `g_bytes_get_data` 取明文 |
| `strcmp` 断点从不命中 | 比较走 `g_strcmp0`/`g_ascii_strcasecmp`，或被内联成逐字节比较 | 同时下 `g_strcmp0`、`g_ascii_strcasecmp`、`memcmp` 三个断点 |
| 搜 `GtkWindow` 的 GType 常量搜不到 | 派生 GType 运行时注册，数值 >= 65536 且每进程不同 | 只按 fundamental 常量（64/80）与类型名字符串定位 |
| GUI 起不来，程序立刻退出 | 无 DISPLAY，`gtk_init` 失败 | `GDK_BACKEND=x11 xvfb-run -a ./chall`，或把断点设在 `gtk_init` 之前 |

- 验证：`readelf -d` 的 NEEDED 与 `objdump -T` 里能对上至少一个 `gtk_` 符号，才走动态符号路线。
- 验证：改名后的回调在 xref 里应有一条来自 `g_signal_connect_data` 的数据流引用，且首条指令是合法函数序言。
- 验证：`gresource extract` 出来的文件能正常解析（XML 可读、PNG 有签名），否则资源是加密的。
- 验证：断在比较函数时 `x/s $rdi` 与 `x/s $rsi` 中应有一个等于程序输入，另一个是目标常量。
- 验证：绕过校验后程序应走到成功分支打印 flag 形状的串，而不只是没崩溃。

## 进阶方向

- GObject 属性系统：`g_object_class_install_property` 的 `GParamSpec` 表在 `.data.rel.ro`，能否从 `set_property`/`get_property` 槽还原被隐藏的比较逻辑？
- 类闭包覆盖：`g_signal_override_class_handler` 让默认处理器指向自定义函数，如何静态确定 override 目标与原始实现？
- gvdb 内部结构：不同 GLib 版本的头布局差异具体在哪几个字节，能否写一个不依赖 glib 的纯解析器？
- GTK4 模板：`gtk_widget_class_set_template` 把 UI 编译进 class，能否从 class 结构里还原出等价 XML？
- 符号恢复：用 FunctionID/FLIRT 从 GLib 静态库生成签名库，对 stripped 二进制的命中率与误报率如何衡量？
- Flatpak 沙箱：`flatpak run --command=sh` 下 `gdb`、`ltrace` 与 portal 交互会怎样影响断点和资源路径？
- 跨架构：aarch64 下 GObject 头仍是 24 字节，但 `GClosure` 位域与参数寄存器变化对脚本有哪些影响？
- 构建环境反推：同一份 gresource/gschema 源在不同 GLib 版本下产出的数据库头差异能否区分，能否据此判断目标构建机版本？

## 参考来源

- GTK 3 Reference Manual（GtkWidget、GtkBuilder、GtkEntry 章节）
- GLib GObject Reference Manual（GObject 结构、GClosure、信号系统）
- GResource 文档（glib-compile-resources 与 g_resources API）
- GtkBuilder 文档（XML 格式、signal handler 绑定与模板）
- GLib GType 文档（GTypeInfo、fundamental 类型与注册流程）
- GTK 4 Reference Manual（GtkEditable、GtkApplication 与模板机制章节）
