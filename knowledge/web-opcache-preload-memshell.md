---
title: CTF Web - opcache.preload 预加载常驻
categories: ["web"]
topics:
  - opcache preload
  - PHP-FPM
  - 内存马
  - 无文件驻留
  - 取证
signals:
  - phpinfo() 的 opcache.preload 显示非默认绝对路径
  - opcache_get_status()['preload_statistics'] 存在且 memory_consumed 异常偏大
  - PHP-FPM master 进程启动时间早于站点最近一次部署时间
  - /proc/<fpm-master-pid>/maps 出现无文件名映射的匿名可执行段
  - opcache.file_cache 目录出现以 OPCACHE\0 开头的二进制缓存文件
  - php -i 中 ffi.enable 为 preload 且 preload 脚本含 FFI 调用
  - Web 根目录无新增可读文件但请求行为发生变化
  - opcache.preload_user 从空值变为 root 或 www-data
load_when: 当目标为 PHP-FPM 常驻进程、发现 phpinfo 暴露 opcache.preload 路径、需要在无新增 Web 文件的情况下判断代码驻留与预加载后门时加载本文。
---

# CTF Web - opcache.preload 预加载常驻

> **适用版本**：PHP 7.4–8.4 的 OPcache preload；FFI 联动以 PHP 8.0+ 为准；Windows 不支持 preload，具体补丁行为以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：php.ini 配置面、PHP-FPM 启动期编译、符号可见性、FFI 与回调原语、预加载残留证据与只读验证脚本。
> **参考**：PHP 官方 OPcache 预加载手册、OPcache 运行时配置、FFI 运行时配置与 opcache_get_status 文档。
> **边界**：与 `knowledge/reverse-php-opcache.md` 的分工：该文讲 opcache 文件缓存的逆向与取证解析，本文讲 preload 作为「请求期零落盘」驻留面的配置、验证与残留证据。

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

1. `phpinfo()` 或 `php -i` 中 `opcache.preload` 显示一个不在发行版默认配置里的绝对路径（常见 `/usr/local/etc/preload.php`、`/opt/php/preload/*.php`）→ 指向预加载驻留面，而不是普通业务配置。
2. `opcache_get_status()` 返回 `preload_statistics` 键，且 `memory_consumed` 明显大于站点正常框架规模 → 预加载脚本里塞入了额外符号或大段字符串常量。
3. `ps -o lstart= -p $(pgrep -o php-fpm)` 得到的 master 启动时间早于 `stat` 看到的最新代码部署时间 → 新代码并未经过正常发布流程，可能只改了共享内存。
4. `/proc/<fpm-master-pid>/maps` 中出现 `rw-s` 的匿名共享映射，且无法对应到任何磁盘文件 → OPcache 共享内存段；结合 `opcache.preload` 可判断其中含预加载字节码。
5. `opcache.file_cache` 指向的目录里出现文件头为 `OPCACHE\0` 的缓存文件，且文件名是脚本路径的哈希 → 预加载或普通脚本的落盘缓存，属于可离线解析的残留证据/检测点。
6. `php -i` 显示 `ffi.enable => preload`，同时预加载脚本路径可疑 → 说明 FFI 只能在预加载文件内初始化，攻击者若要用 FFI 原语就必须控制 preload。
7. Web 根目录 `find -newer` 没有新增可读文件，但某个原有 URL 的行为、响应长度或错误信息发生变化 → 优先怀疑启动期注入而非文件落地。
8. `opcache.preload_user` 为空且 master 以 root 启动，服务却正常运行 → 实际由 pool 用户或镜像构建脚本处理过，需核对完整 ini 链。
9. `systemctl show php8*-fpm -p ExecMainStartTimestamp` 与镜像构建时间、发布记录三者对不上 → 进程生命周期与部署记录矛盾，是典型的预加载残留证据/检测点。
10. 容器内 `/usr/local/etc/php/conf.d/*.ini` 出现 `opcache.preload=` 且该文件 mtime 晚于镜像构建时间 → 运行期写入的配置，配合只读根文件系统可进一步缩小范围。
11. `opcache_get_status()['preload_statistics']['functions']` 出现业务代码里从未调用的函数名 → 预加载符号与代码库不匹配，属于高置信度异常。
12. 同一站点在 `php -i` 的 CLI 与 FPM 两份输出里 `ffi.enable` 不一致 → 攻击面只存在于其中一个 SAPI，排查时必须固定到实际处理请求的那一份配置。

三项以上同时命中时，优先按「配置层 → 进程层 → 文件层」的顺序固定证据：配置层解释为什么能驻留，进程层证明驻留仍存活，文件层给出可复核的时间线。只有配置层命中而进程层无匿名共享段时，应怀疑配置写好但从未重启，属于「未生效的残留」。

## 核心知识点

### 预加载发生在 master 启动期，不属于请求生命周期

`opcache.preload` 指定的脚本由 PHP 引擎在 SAPI 启动时执行一次，`include`、`require`、`opcache_compile_file()` 引用的文件会被解析进持久化共享内存。此后所有请求都能直接看到其中声明的函数、类、接口与 trait，不需要再 `include`，也不会在请求期读盘。代价是修改后必须重启 PHP 进程才能清除，因此这个面天然适合「一次写入、长期驻留」的形态。

对 CTF 而言，关键判据是**请求期零落盘**：Web 目录可以完全没有 shell 文件，但请求仍能调用预加载进去的符号。防守方若只做目录 diff 或文件哈希，会完全漏掉这一类。

### opcache.preload 与 opcache.preload_user 的配置语义

`opcache.preload` 是 `INI_SYSTEM` 级指令，必须在 `php.ini` 中设置，不能通过 FPM pool 配置、`.user.ini` 或 `ini_set()` 生效；值必须是绝对路径。`opcache.enable=1` 是前提，`opcache.file_cache_only=1` 时预加载不可用。以 root 启动 master 时，必须显式设置 `opcache.preload_user`，否则启动直接失败——这是排查「服务起不来」时最常见的配置错误。

CLI 下虽然也能触发预加载，但没有跨请求的持久进程，除 FFI 绑定外基本没有驻留意义；真正有价值的是 PHP-FPM、mod_php 这类常驻 SAPI。

### 符号可见性：函数、类、接口、trait，不含常量

官方文档明确：预加载文件里的函数、类、接口、trait 会全局可用，**常量不会**被预加载处理。若后续请求再次 `include` 同一文件，文件内容仍会执行，但已声明的符号不会重复定义；`include_once` 也不能阻止这次执行。这个细节决定了两件事：

- 预加载适合承载「类方法 + 静态属性」型的常驻逻辑，不适合依赖常量初始化的 payload。
- 取证时可以只看符号表与 `preload_statistics`，不必假设常量一定来自预加载。

`include` 与 `opcache_compile_file()` 的行为不同：前者会执行文件、支持条件声明，后者只编译不执行、可以任意顺序加载。攻击者若只需要「类可用」而不需要启动期副作用，会选后者，此时预加载脚本本身可能非常短。

### FFI 联动：ffi.enable=preload 的真实边界

PHP 8.0 起 `ffi.enable` 默认值是 `preload`，含义是 FFI API 仅允许在 CLI SAPI 和预加载文件中使用。很多人据此认为「默认配置下 FFI 不可用」，但官方文档同时说明：限制只作用于 `FFI` 类的 API，**不作用于 `FFI\CData` 对象的重载方法**。也就是说，在预加载文件里创建好的 CData 对象，可以被普通请求脚本直接调用其方法。

这条语义是预加载型免杀的核心：危险函数名可以完全不出现在任何请求期文件里，请求期只剩一个对象方法调用。检测上要同时看 `ffi.enable`、`ffi.preload`、预加载脚本内容与 `FFI::scope()` 的使用，而不能只 grep `FFI::cdef`。

### 与 auto_prepend_file、.user.ini 的分层对比

同样是「请求前执行」，三者的落点完全不同：`auto_prepend_file` 在每个请求的编译阶段 include 一个磁盘文件，文件必须存在且可读，`auto_prepend_file` 可用 `.user.ini` 按目录覆盖；`.user.ini` 本身是磁盘文件，受 `user_ini.filename` 与缓存 TTL 控制。preload 则是进程级、启动期、无请求期文件读取。CTF 中若看到 Web 目录里没有任何可疑文件，却能在请求里调用到额外符号，应优先排查 preload；若看到每个请求都伴随同一个小文件的 `openat`，则应排查 `auto_prepend_file`。

这个分层也决定了清理方式：preload 必须重启进程，`auto_prepend_file` 改配置后新请求即生效，`.user.ini` 还要等 `user_ini.cache_ttl` 过期。误判会导致「删了文件但行为还在」或「改了配置但旧 worker 仍执行」的假象。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| `opcache.preload` 预加载 | PHP 7.4.0 | `opcache.enable=1`、php.ini 绝对路径、重启进程 | 可用（生产与 CTF 自定义镜像均常见） |
| `ffi.enable=preload` 默认值 | PHP 8.0 | 预加载文件内初始化 FFI | 可用（官方默认，未改配置也存在） |
| `FFI\CData` 跨请求复用 | PHP 8.0+ | CData 在预加载阶段创建 | 条件可用（文档明确方法不受 ffi.enable 限制） |
| `opcache_compile_file()` 只编译 | PHP 7.0+ | 文件可读、opcache 启用 | 条件可用（只提供符号，不执行启动副作用） |
| `assert()` 字符串执行 | PHP 5–7.1 | 旧版本 | 已失效（PHP 8.0 移除字符串求值） |
| `create_function()` | PHP 4–7.1 | 旧版本 | 已失效（PHP 8.0 移除） |
| `preg_replace` 的 `/e` 修饰符 | PHP 5 | 旧版本 | 已失效（PHP 7.0 移除） |
| `opcache.file_cache` 落盘 | PHP 7.0+ | 指定缓存目录、非 file_cache_only | 可用（但仅作残留面，preload 与 file_cache_only 互斥） |

读这张表时要区分「语言特性失效」与「配置面失效」：前几行是 PHP 版本演进留下的老原语，遇到 PHP 8 环境可以直接判死；后几行不是被移除，而是被默认配置与进程模型限制，属于「条件可用」。CTF 题面若给出 PHP 版本，应先按版本砍掉已失效项，再把剩余项映射到具体 ini 与 SAPI，避免在不可能生效的方向上浪费时间。

### 残留证据/检测点：从 phpinfo 到 /proc

预加载驻留至少留下四类痕迹，且互相可以交叉验证：

- 配置层：`phpinfo()` 的 `opcache.preload`、`opcache.preload_user`、`opcache.file_cache` 三行；`Loaded Configuration File` 指向的 ini 是否在预期路径。
- 运行时层：`opcache_get_status()['preload_statistics']` 的 `memory_consumed`、`functions`、`classes` 计数；`opcache_get_status()['opcache_statistics']` 的 `num_cached_scripts` 是否与站点文件数匹配。
- 进程层：`/proc/<pid>/maps` 的匿名共享段、`/proc/<pid>/smaps` 的 `Anonymous`/`Shared_Dirty` 数值、master 的 `ExecMainStartTimestamp`。
- 文件层：`opcache.file_cache` 目录中 `OPCACHE\0` 魔数文件、其 mtime 与大小；php.ini 与 conf.d 片段的 mtime。

## 攻击链与解题流程

### Step 1：确认 SAPI、PHP 版本与 opcache 状态

**目的**：判断目标是否具备预加载驻留的前提，避免在 CLI-only 或 opcache 关闭的环境里空转。

**命令**：

```bash
php -v; php -i | grep -E '^(opcache\.(enable|preload|preload_user|file_cache|file_cache_only)|ffi\.(enable|preload))'
```

**失败分支**：若 `opcache.enable` 为 Off 或 SAPI 为 `cli` 且无 FPM，则预加载没有跨请求价值，转向普通文件落地或 `auto_prepend_file` 方向。

### Step 2：核对进程生命周期与配置写入面

**目的**：确认是否存在可写的 php.ini/conf.d，以及改动后需要重启哪个进程。

**命令**：

```bash
ps -o pid,lstart,cmd -C php-fpm --no-headers
stat -c '%y %n' /etc/php/*/fpm/php.ini /usr/local/etc/php/conf.d/*.ini 2>/dev/null
```

```bash
systemctl show php8.2-fpm -p ExecMainStartTimestamp -p FragmentPath
```

**失败分支**：若配置目录只读、容器根文件系统只读，则无法新增 preload 指令；可检查是否已有可复用的 preload 脚本（框架自带的 `preload.php`）并评估追加符号的可行性。

### Step 3：构造最小无害验证脚本并挂到 preload

**目的**：用不产生命令执行的符号验证「启动期编译 + 请求期可见」链路，避免一上来就落武器化内容。

**命令**：

```php
<?php
// preload_probe.php：只声明符号，不执行危险动作
function ctf_preload_probe(): string { return 'preload-ok-' . PHP_VERSION; }
class CtfPreloadProbe { public static function ping(): string { return 'pong'; } }
```

```ini
; php.ini 或 conf.d/99-preload.ini
opcache.preload=/usr/local/etc/php/preload_probe.php
opcache.preload_user=www-data
```

**失败分支**：若启动日志出现 `Cannot preload ...`，多为路径不是绝对路径、文件不可读或 `opcache.file_cache_only=1`；先修配置再谈驻留。

### Step 4：重启并验证符号全局可见

**目的**：确认预加载确实发生在 master 启动期，而不是请求期临时 include。

**命令**：

```bash
systemctl restart php8.2-fpm
curl -s http://127.0.0.1/phpinfo.php | grep -i 'opcache.preload'
```

```bash
curl -s http://127.0.0.1/probe.php   # probe.php 仅输出 function_exists('ctf_preload_probe') 与类是否存在
```

**失败分支**：若 `preload_statistics` 不存在，说明 preload 未生效；若函数存在但 `memory_consumed` 为 0，说明命中的是另一个 pool 或另一个 PHP 版本。

### Step 5：用进程与文件证据做最终确认

**目的**：把「配置生效」与「实际驻留」区分开，形成可用于报告的证据链。

**命令**：

```bash
pid=$(pgrep -o php-fpm); grep -E 'rw-s|opcache' /proc/$pid/maps | head; grep -E '^(Anonymous|Shared_Dirty)' /proc/$pid/smaps | head
```

```bash
find /var/lib/php/opcache -type f -maxdepth 2 -printf '%TY-%Tm-%Td %TH:%TM %s %p\n' 2>/dev/null | sort | tail
```

**失败分支**：若 `maps` 只有文件映射、没有匿名共享段，说明 opcache 未启用或进程已被重启清空；此时应回到 Step 1 重新确认，而不是继续假设驻留存在。

## 常见变体与绕过

1. **php.ini 直改型**：直接改主配置文件，mtime 与发布记录不一致；差异是影响所有 pool，但最容易在配置审计里暴露。
2. **conf.d 片段型**：新增 `99-*.ini`，只影响加载顺序在后的配置；差异是文件名可伪装成扩展配置，需按 mtime 与内容双查。
3. **框架优化脚本伪装型**：把符号追加到 Laravel/Symfony 自带的 `preload.php`，路径本身在白名单里；差异是文件大小与符号数量异常。
4. **`opcache_compile_file()` 型**：只编译不执行，启动期无副作用，符号在请求期才可用；差异是预加载脚本极短且没有 `require`。
5. **FFI 常驻型**：预加载阶段创建 `FFI\CData`，请求期只调对象方法；差异是请求文件无危险函数名，但 `ffi.enable=preload` 与预加载脚本含 `FFI::cdef`。
6. **回调间接调用型**：预加载只注册 `Closure::fromCallable` 或 `ReflectionFunction` 包装，真正调用点在请求期动态拼装；差异是 AST 里出现反射 API 字符串常量。
7. **`auto_prepend_file` 对比型**：每个请求都 include，仍会在磁盘留文件；差异是请求期有文件读取，且 `preload_statistics` 不存在，可作为排除项。
8. **file_cache 残留型**：开启 `opcache.file_cache` 后缓存落盘，`OPCACHE\0` 文件可被离线解析；差异是 preload 与 `file_cache_only` 互斥，只能作为旁证。
9. **容器构建期注入型**：在 Dockerfile 里写 ini 与脚本，镜像层即证据；差异是运行期文件 mtime 早于容器启动，`docker history` 可见。
10. **Windows 排除型**：官方明确 preload 不支持 Windows，遇到 IIS/FastCGI 应转向 `auto_prepend_file` 或扩展加载面。
11. **多版本共存型**：同一主机装有多套 PHP，FPM 实际加载的 ini 与 CLI 不同；差异是 `php -i` 的 `Loaded Configuration File` 不一致，必须以 FPM 的 `phpinfo()` 为准。
12. **只读容器 + 可写 tmpfs 型**：把 preload 指向挂载在 tmpfs 的脚本，容器重建即消失；差异是文件系统类型为 tmpfs、`mount` 输出可见，镜像层无记录。
13. **符号覆盖型**：预加载同名类或函数覆盖业务实现，调用点分布在整个框架；差异是 `preload_statistics` 的 `functions` 与代码库符号重名，且行为在重启后改变。

## 工具与脚本模板

1. `php -i | grep -E 'opcache|ffi'`：一次性导出配置面，适合拿到初始快照。
2. `php -r 'var_export(opcache_get_status());'`：查看 `preload_statistics` 与缓存脚本数。
3. `curl -s http://target/phpinfo.php | grep -i opcache`：从 Web 侧确认实际生效值，而非 CLI 的另一份 ini。
4. `ps -o pid,lstart,cmd -C php-fpm`：对比 master 启动时间与部署时间。
5. `grep -E 'rw-s' /proc/<pid>/maps`：定位匿名共享内存段。
6. `awk '/^Anonymous|^Shared_Dirty/{print}' /proc/<pid>/smaps`：量化共享内存占用。
7. `stat -c '%y %s %n' <ini> <preload.php>`：建立文件时间线。
8. `find <file_cache_dir> -type f -printf '%T@ %s %p\n' | sort -n`：列出缓存文件与时间。
9. `xxd -l 8 <cache_file>`：确认 `OPCACHE\0` 魔数（只读，不修改文件）。
10. `systemctl show php*-fpm -p ExecMainStartTimestamp -p ActiveEnterTimestamp`：确认进程是否被重启过。
11. `journalctl -u php8.2-fpm --since '1 hour ago' | grep -i preload`：查启动期预加载报错，确认配置是否被实际执行。
12. `diff <(php -i) <(curl -s http://target/phpinfo.php | sed ...)`：对比 CLI 与 FPM 的配置差异，避免被错误 SAPI 误导。
13. 只读 Python 脚本 `triage_preload.py`：解析保存下来的 `php -i` 文本，输出预加载相关结论，不连接目标、不写文件。

```python
#!/usr/bin/env python3
# triage_preload.py：只读解析本地保存的 php -i 输出，判断 preload 面
import re
import sys

KEYS = ("opcache.preload", "opcache.preload_user", "opcache.enable",
        "opcache.file_cache", "opcache.file_cache_only", "ffi.enable", "ffi.preload")

def main(path: str) -> int:
    text = open(path, "r", encoding="utf-8", errors="replace").read()
    found = {}
    for line in text.splitlines():
        for key in KEYS:
            m = re.match(rf"^{re.escape(key)}\s*=>\s*(.*)$", line.strip())
            if m:
                found[key] = m.group(1).strip()
    preload = found.get("opcache.preload", "")
    print("[*] 配置快照：")
    for key in KEYS:
        print(f"    {key} = {found.get(key, '<未出现>')}")
    if preload and preload not in ("", "no value", "(none)"):
        print(f"[!] 发现非默认 preload 路径：{preload}")
        print("[!] 建议核对：文件 mtime、preload_statistics、master 启动时间")
    else:
        print("[+] 未发现 preload 路径，可排除该驻留面")
    return 0

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("用法: python triage_preload.py <phpinfo.txt>")
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 结论 |
| --- | --- | --- | --- |
| 把 `opcache.preload` 写进 FPM pool 配置 | 配置看似存在但 `preload_statistics` 缺失 | `php -i` 查实际值；核对 ini 层级 | 该项是 `INI_SYSTEM`，只能 php.ini 生效 |
| 改完只 `reload` 不 `restart` | 新符号不出现或旧符号残留 | 对比 master `ExecMainStartTimestamp` | 以完整重启为准，reload 行为随版本而异 |
| 在 Windows/IIS 上尝试 preload | 启动报错或配置被忽略 | `php -i` 与官方文档核对 | preload 不支持 Windows |
| 以为 preload 会定义常量 | 常量未定义导致运行期报错 | `defined()` 检查 | 常量不参与预加载，需请求期定义 |
| 设置 `opcache.file_cache_only=1` | preload 不生效 | 查 `opcache.file_cache_only` | 两者互斥，需关闭 file_cache_only |
| master 以 root 启动但未设 `preload_user` | FPM 启动失败 | `journalctl -u php*-fpm` | 必须设置 `opcache.preload_user` |
| 只 grep 请求文件里的危险函数名 | 漏报 FFI/CData 型驻留 | 查 `ffi.enable` 与预加载脚本 | 检测点应覆盖配置层与进程层 |
| 把 `preload_statistics` 当成脚本数量 | 误判缓存规模 | 看 `functions`/`classes`/`memory_consumed` | 它是符号统计，不是文件计数 |
| 用 CLI 的 `php -i` 代表 FPM | 配置判断整体偏移 | 对比 `Loaded Configuration File` 与 SAPI 行 | CLI 与 FPM 可能加载不同 ini |
| 忽略 `opcache.validate_timestamps` | 改了文件以为立即生效 | 查该指令与 `revalidate_freq` | 预加载本身仍需重启，不能靠时间戳刷新 |

## 进阶方向

1. 研究 `opcache_get_status()` 在 PHP 8.1–8.4 各小版本中的字段差异，建立跨版本基线，避免把字段缺失误判为未启用。
2. 结合 `opcache.file_cache` 的 `OPCACHE\0` 格式做离线字节码解析，判断预加载脚本的真实内容与编译时间。
3. 对 `ffi.preload` + `FFI::scope()` 的绑定文件做符号级审计，区分正常扩展绑定与攻击者自定义绑定。
4. 在容器场景把镜像层、运行期 ini、master 启动时间三者做成时间线，识别构建期注入与运行期注入的差异。
5. 评估 PHP 8.4 之后 JIT 与 preload 的交互，确认 `opcache.jit` 开启时共享内存段的额外可观察特征。
6. 把 `preload_statistics` 的符号表导出为基线，按「新增符号 → 所属文件 → 首次出现时间」建立检测规则，用于发现长期低噪声的预加载后门。

## 参考来源

1. [PHP: Preloading - Manual](https://www.php.net/manual/en/opcache.preloading.php)（访问于 2026-12-14）
2. [PHP: Runtime Configuration (OPcache)](https://www.php.net/manual/en/opcache.configuration.php)（访问于 2026-12-14）
3. [PHP: opcache_get_status](https://www.php.net/manual/en/function.opcache-get-status.php)（访问于 2026-12-14）
4. [PHP: opcache_compile_file](https://www.php.net/manual/en/function.opcache-compile-file.php)（访问于 2026-12-14）
5. [PHP: FFI Runtime Configuration](https://www.php.net/manual/en/ffi.configuration.php)（访问于 2026-12-14）
6. [PHP: FFI complete examples](https://www.php.net/manual/en/ffi.examples-complete.php)（访问于 2026-12-14）
7. [PHP: OPcache setup](https://www.php.net/manual/en/opcache.setup.php)（访问于 2026-12-14）
8. [PHP: FastCGI Process Manager configuration](https://www.php.net/manual/en/install.fpm.configuration.php)（访问于 2026-12-14）
