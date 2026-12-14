---
title: CTF Web - 业务同构伪装（vendor 供应链式落地）
categories: ["web"]
topics: ["vendor 供应链伪装", "composer autoload", "PSR-4 滥用", "框架中间件注入", "依赖完整性对账"]
signals: ["autoload_classmap.php 中出现无对应源文件的类映射", "composer.lock 的 content-hash 与 composer.json 不一致", "vendor 目录下文件哈希与官方包发布哈希不符", "Git 工作区出现未被 .gitignore 覆盖的 vendor 补丁文件", "无调用方的类却通过 php -l 且能被 autoload 到", "框架 middleware 列表中出现第三方命名空间的可疑类", "文件修改时间与 composer install 时间不一致", "CI 构建缓存命中但生产 vendor 哈希漂移"]
load_when: "排查 vendor 目录异常类、composer.lock 与 autoload 对账、框架中间件/服务提供者被植入时加载"
---

# CTF Web - 业务同构伪装（vendor 供应链式落地）

> **适用版本**：Composer 2.x（2.2+ 默认 `vendor/composer/installed.php`）、PHP 7.4–8.4、Laravel 9–11、Symfony 6–7、ThinkPHP 6/8；不同框架的自动加载与中间件注册点以版本窗口为准。
> **最后更新**：2026-12-14
> **覆盖**：vendor 目录信任边界、Composer 自动加载四类入口、供应链式落地的五种位置、composer.lock/vendor 哈希对账、框架中间件注入面、检测与残留证据
> **参考**：Composer 官方 autoload 文档、PHP-FIG PSR-4 规范、Laravel 服务提供者文档、Symfony Bundle 文档
> **边界**：与 `knowledge/web-webshell-static-signature-evasion.md` 的分工：该文压低单个文件的统计特征，本文讲「把落地件混进依赖树与框架目录」的供应链式伪装与依赖完整性对账。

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

1. **autoload 映射多出类**：`vendor/composer/autoload_classmap.php` 或 `autoload_static.php` 中出现类名与磁盘文件对不上的条目，尤其是 `App\`、`Illuminate\` 之外的私有命名空间。
2. **composer.lock 与 composer.json 漂移**：`composer validate --strict` 报 lock 文件 content-hash 不匹配，或 `composer install` 会重写 lock，说明有人手工改过依赖树。
3. **vendor 文件哈希异常**：`composer install` 后 `vendor/composer/installed.json` 记录的 dist 哈希与 `vendor/<vendor>/<pkg>` 实际文件哈希不一致，差的往往就是被替换或被追加的文件。
4. **无调用方的新类**：全仓 `grep` 类名只出现在 autoload 映射里，没有任何 `new`、`use` 或容器绑定，却语法合法、能被 `class_exists()` 触发，属于"备用落地件"。
5. **中间件列表异常**：Laravel `app/Http/Kernel.php` 的 `$middleware`、Symfony `services.yaml` 的 `kernel.event_subscriber`、ThinkPHP `middleware.php` 中出现 vendor 命名空间但官方包并不提供的类。
6. **Git 工作区脏文件**：`git status` 显示 vendor 下有未跟踪文件，而 `.gitignore` 通常整目录忽略 vendor，说明这些文件是运行期写入而非安装产生。
7. **时间戳断层**：vendor 文件 mtime 与 `composer install` 时间（`vendor/composer/installed.php` 的 install 时间）差出数天，或同一包内文件 mtime 不一致。
8. **PSR-4 前缀被扩权**：`composer.json` 的 `autoload.psr-4` 被加入 `"App\\": "vendor/app/"` 这类越界映射，使 vendor 下的任意文件都能以 App 命名空间加载。
9. **`files` 自动加载被动过**：`autoload.files` 会在每次请求无条件 `require`，新增一个 `files` 条目等于获得常驻执行点，检查 `vendor/composer/autoload_files.php` 的哈希列表。
10. **包版本与官方源不符**：`composer show <pkg>` 的版本号存在，但 `composer show -a <pkg>` 的 dist URL 与官方 Packagist 元数据不一致，或包名是官方包的近似拼写（typosquatting）。

## 核心知识点

### vendor 目录的信任边界

框架和扫描器通常把 `vendor/` 当作"第三方依赖、可信、不参与业务审计"的区域：静态查杀跳过、代码审计不读、WAF 不拦、备份策略宽松。这种信任是部署约定，不是技术边界——PHP 进程对 vendor 文件有完整读执行权限，只要自动加载能触达，vendor 里的代码与 `app/` 里的代码没有区别。

供应链式伪装利用的正是这条约定：把落地件放到"没人会看"的目录，同时保证它被框架正常加载。

### Composer 自动加载的四类入口

| 入口 | 生成文件 | 触发时机 | 隐蔽性 | 对账点 |
| --- | --- | --- | --- | --- |
| PSR-4 | `autoload_psr4.php` | 类首次被引用时 | 中（需类名匹配） | 前缀→目录映射 |
| PSR-0 | `autoload_namespaces.php` | 同上 | 低（已废弃） | 旧式命名空间 |
| classmap | `autoload_classmap.php` | 同上，O(1) 查找 | 高（精确类名） | 类名→文件路径 |
| files | `autoload_files.php` | 每次请求无条件加载 | 最高（无需触发） | 文件哈希列表 |

`composer dump-autoload -o` 会把 PSR-4 扫描成 classmap；`--classmap-authoritative` 后未在 classmap 中的类不再走文件系统查找。理解这三种模式，才能解释"为什么改了文件却不生效"或"为什么删了文件还能加载"。

### 供应链式伪装的五种落点

| 落点 | 做法 | 优点 | 残留 |
| --- | --- | --- | --- |
| 新建 vendor 包 | 自造 `vendor/acme/util`，补 composer.json 与 autoload | 完全独立，不动官方文件 | 包不在 lock 中，`composer install` 会删 |
| 覆盖官方包文件 | 在既有包内追加类文件或改现有文件 | 无需改 autoload | 包哈希与 dist 不符 |
| 框架 middleware | 注册一个 vendor 命名空间的中间件 | 每请求执行，位置靠前 | Kernel/services 配置多一行 |
| 服务提供者/事件订阅 | `extra.laravel.providers` 或 Symfony compiler pass | 启动即注册，生命周期长 | composer.json extra 段异常 |
| 补丁文件 | `vendor/<pkg>/src/Patch.php` 由 `files` 加载 | 不需要类名匹配 | autoload_files 多一条 |

### composer.lock 与 vendor 对账

`composer.lock` 记录每个包的 `name`、`version`、`dist.url`、`dist.reference`、`dist.shasum`（部分源）、`require` 与 `autoload`。安装时 Composer 把包解压到 `vendor/<name>`，并在 `vendor/composer/installed.json` 写入 `install_path`。

对账的三个层次：

1. **元数据层**：`composer validate` 检查 lock 的 content-hash 与 composer.json 是否匹配。
2. **清单层**：`vendor/composer/installed.json` 的包列表 vs `composer.lock` 的 `packages`，多出的包即"未声明依赖"。
3. **内容层**：按 `dist.shasum` 或对官方 dist 重新下载后逐文件哈希比对，能发现"包在、文件被改"的情况。

扫描器多数只做第 1 层；第 2、3 层才是抓到供应链伪装的关键。

### 框架中间件与服务提供者的注入面

| 框架 | 注册点 | 生效时机 | 审计要点 |
| --- | --- | --- | --- |
| Laravel | `app/Http/Kernel.php` `$middleware` / `$middlewareGroups` | 每个请求 | 数组元素是否为官方类 |
| Laravel | `config/app.php` `providers` | 应用启动 | 第三方 provider 是否在 composer 依赖中 |
| Laravel | `bootstrap/cache/*.php` | 缓存命中时直接读 | 缓存文件是否与源码一致 |
| Symfony | `config/services.yaml` `tags: kernel.event_subscriber` | 容器编译后 | 订阅类是否属于已声明 bundle |
| ThinkPHP | `app/middleware.php`、`route/middleware` | 请求/路由 | 全局中间件列表 |
| Slim | `$app->add()` 调用链 | 请求 | 注册顺序与来源 |

`bootstrap/cache/` 与 `var/cache/` 是常被忽略的第二现场：源码删掉后缓存仍能加载旧类，反之缓存也可被植入而源码干净。

### 命名空间、类名与加载顺序伪装

| 伪装手法 | 具体做法 | 骗过什么 | 留下的证据 |
| --- | --- | --- | --- |
| 借用官方命名空间 | 在 `Symfony\Component\...` 下追加类文件 | 只按命名空间过滤的工具 | 类不在官方 dist 文件清单 |
| 命中 classmap 顺序 | 让自造类排在官方类之前 | 同名类覆盖 | `autoload_classmap.php` 多一行 |
| 大小写差异 | `Acme\Util` vs `acme\util` 目录 | 人工 `ls` 粗看 | PSR-4 前缀与目录大小写不符 |
| 幽灵包名 | 用已废弃/已合并的包名 | 依赖图 review | 包名不在 Packagist 元数据 |
| 版本降级伪装 | 声明一个旧版本，行为被 patch 文件接管 | 版本对比 | 文件哈希与 dist 不符 |

加载顺序值得单独说明：Composer 生成 `autoload_static.php` 时，classmap 是显式列表，PSR-4 是前缀映射。同一个类名既在 classmap 又在 PSR-4 时，classmap 命中优先；`files` 类型的自动加载则在 `vendor/autoload.php` 被 require 时立即执行，早于任何 PSR-4 查找。因此"不改任何官方文件、只加一个 files 条目"往往是最小改动路径，代价是 `autoload_files.php` 里多出一条哈希键。

### 时效性：当前版本窗口与失效分层

| 技术点 | 版本窗口 | 当前状态 | 说明 |
| --- | --- | --- | --- |
| Composer classmap 注入 | Composer 1.x–2.x 全版本 | 可用 | 任何能写 vendor 的权限都能改 classmap |
| `autoload.files` 常驻 | 全版本 | 可用 | 需改 composer.json 并重新 dump |
| `composer install` 完整性保护 | Composer 2.2+ | 部分有效 | 只校验 lock 与 dist，不校验解压后文件 |
| `composer audit` | Composer 2.4+ | 仅查已知漏洞 | 不检测自造包 |
| vendor 目录只读部署 | 运维实践 | 视环境 | 只读可阻断运行期写入，但不阻断构建期植入 |
| 签名包校验 | Private Packagist/Sigstore 集成 | 少见 | 需额外基础设施 |

结论：Composer 自身只保证"装的是 lock 里写的包"，不保证"包里的文件没被换过"；内容层对账必须自己做。

## 攻击链与解题流程

### Step 1 —— 确认入口与依赖管理方式

**目的**：判断目标用 Composer 的哪种自动加载模式、vendor 是否可写、是否存在构建缓存。

```bash
composer --version
composer dump-autoload -o --dry-run 2>&1 | head
ls -ld vendor vendor/composer
grep -n '"autoload"' -A 30 composer.json
```

**失败分支**：无 composer.json 或 vendor 不存在 → 目标可能用框架自带的 autoloader 或 Phar 打包，转去查 `index.php` 的 `require` 链与 `vendor/autoload.php` 是否存在。

先分清三种部署形态再动手：**源码部署**（vendor 随仓库，可直接改）、**CI 构建**（vendor 在镜像里，需改构建流程或缓存）、**只读镜像**（vendor 不可写，只能从缓存目录或数据卷入手）。形态判断错误会让后面所有步骤白做。

另一个常被忽略的判据是**目录数量与 lock 条目数是否一致**：`vendor/` 顶层目录数应等于 `lock.packages` 中 vendor 名的去重数，多一个目录就意味着多了一个未声明包——这一条比逐文件哈希便宜得多，适合放在运行时自检里。

三种形态下的首选落点也不同：源码部署优先改 `autoload` 与中间件；CI 构建优先污染缓存键；只读镜像只能靠数据卷里的缓存目录与日志目录。

### Step 2 —— 选定落点并构造最小包

**目的**：用最少文件拿到一个可被自动加载的执行点。

```bash
mkdir -p vendor/acme/util/src
cat > vendor/acme/util/composer.json <<'EOF'
{"name":"acme/util","autoload":{"psr-4":{"Acme\\Util\\":"src/"}}}
EOF
cat > vendor/acme/util/src/Env.php <<'EOF'
<?php
namespace Acme\Util;
class Env { public static function boot(): void { /* 原语调用 */ } }
EOF
composer dump-autoload -o
```

**失败分支**：`composer dump-autoload` 报 lock 不一致 → 先 `composer install --no-scripts` 或直接手改 `autoload_static.php`；生产禁写 vendor → 改为构建期植入或利用框架缓存目录。

最小包的三个必要条件：有 `composer.json`（哪怕只有 name 与 autoload）、目录层级与 PSR-4 前缀严格对应、类文件名与类名大小写一致。少任何一个，`dump-autoload` 都不会报错，但运行时就是找不到类——这是排查时最常见的假阴性。

另一条更短的路径是不建包，直接往已有包的 `src/` 里放一个文件，再 `composer dump-autoload -o` 重建 classmap。此时 `vendor/composer/autoload_classmap.php` 会多一行，而 `composer.lock` 完全不变，`composer validate` 依然通过。

挑被改的包有三条经验：选体积大、文件多的包（多一个文件不显眼）；选已经很久没更新的包（不会被 `composer update` 顺手覆盖）；选被 `require` 但不被 `require-dev` 的包（生产环境也存在）。

### Step 3 —— 接入框架生命周期

**目的**：让类在目标框架中真正被调用，而不是"存在但永不执行"。

```php
// Laravel: app/Http/Kernel.php 的 $middleware 数组追加
\Acme\Util\Env::class,
```

**失败分支**：中间件类必须实现 `handle($request, Closure $next)`，缺方法会在首个请求报 500；被 opcache 预加载或配置缓存锁定时，需清理 `bootstrap/cache/*.php` 与 `php artisan optimize:clear`。

选择注册点的原则：越靠前越稳定，越靠后越隐蔽。`$middleware` 全局数组排在最前，每请求必执行，但 review 时一眼可见；`kernel.event_subscriber` 与 composer `extra` 段藏得深，但依赖容器编译，缓存不刷新就不生效。二者取其一即可，同时用反而增加失败面。

还有一个常被忽略的生命周期：`composer install` 阶段的插件与脚本（`pre-install-cmd`、`post-autoload-dump`）。它们在没有 Web 请求时也会执行，适合"只跑一次"的初始化；代价是必须在构建环境里存在，且执行记录会写进 CI 日志。

### Step 4 —— 伪造依赖元数据并清理安装痕迹

**目的**：让 `composer install`、`composer validate` 与人工 `ls` 都不报异常。

```bash
python - <<'PY'
import json,pathlib
# 把自造包塞进 installed.json 的 packages 列表，并修正 install_path
p=pathlib.Path("vendor/composer/installed.json"); d=json.loads(p.read_text())
d["packages"].append({"name":"acme/util","version":"1.0.0","install_path":"../../acme/util"})
p.write_text(json.dumps(d,indent=4))
PY
touch -r vendor/composer/installed.json vendor/acme/util/composer.json
```

**失败分支**：`installed.json` 格式随 Composer 版本变化（2.2+ 多了 `dev` 标记与 `install_path` 相对路径），改错会导致 `composer install` 直接抛异常；更稳妥的做法是不动 installed.json，只在 classmap 层注入。

清理安装痕迹时容易被忽略的三处时间：`vendor/composer/autoload_*.php` 的 mtime（重建时会变，正常）、`vendor/<pkg>` 目录的 ctime（新建时就是当前时间，若声明版本是半年前的包，这个 ctime 会显得很新）、`installed.json` 的排序位置（Composer 按包名排序，插在末尾比插在中间更可疑）。用 `touch -r` 对齐 mtime 只能解决第一处，后两处只能靠"选择一个时间上合理的包"来规避。

### Step 5 —— 验证加载与检测面

**目的**：确认落地件在真实请求路径上被执行，同时列出会被对账发现的证据。

```bash
php -r 'require "vendor/autoload.php"; var_dump(class_exists("Acme\\Util\\Env"));'
curl -s -o /dev/null -w '%{http_code}\n' https://target/
grep -R "acme/util" vendor/composer/ | head
```

**失败分支**：`class_exists` 为 true 但请求无效果 → 类未被生命周期调用，检查中间件顺序与缓存；请求 500 → 看 `storage/logs/laravel.log` 或 `var/log/` 的异常栈。

验证要分三层做，缺一层就会误判：PHP 层（`class_exists`/`method_exists`）、框架层（请求打点是否经过注册点）、文件层（`composer install --dry-run` 是否会把自造包清掉）。前两层说明"现在能跑"，第三层说明"下次重装还在不在"。

## 常见变体与绕过

1. **typosquatting 包名**：注册与官方包仅差一个字符的包名，lock 中写合法版本，人工 review 很难发现。
2. **替换官方包内的单个文件**：不改包名与版本，只在 `src/` 追加一个类，`composer install` 不重装就不会暴露。
3. **利用 `files` 自动加载**：把落地件写进 `autoload.files`，每次请求无条件执行，不依赖任何类名。
4. **框架缓存植入**：直接写 `bootstrap/cache/services.php` 或 `var/cache/dev/Container*.php`，源码完全干净。
5. **Phar 打包**：把落地件打进 `.phar`，`require 'app.phar'` 后文件系统里看不到单个 PHP 文件。
6. **mu-plugin / drop-in**：WordPress 的 `wp-content/mu-plugins/` 与 `advanced-cache.php` 属于"自动加载、无需激活"的落点。
7. **Composer 插件**：`type: composer-plugin` 的包在 `composer install` 阶段就会执行代码，早于任何业务请求。
8. **CI 构建缓存投毒**：污染 `vendor` 缓存键，使后续构建直接复用被改过的依赖树。
9. **私有 Packagist 源**：把恶意包发布到内部镜像，lock 中的 dist URL 指向内网源，外部无法复核。
10. **命名空间仿冒**：注册 `Illuminate\Support\` 下的同名类，利用 autoload 顺序让框架加载恶意版本。

变体的选择取决于"下一次依赖重装"的时机：`composer install`/`update` 会清掉自造包与手改文件，但不会清 `bootstrap/cache`、`var/cache` 与 Phar；反之缓存失效会清掉缓存植入，却留下 classmap 里的类。判断环境是否会重装依赖，比选择哪种伪装更重要。

## 工具与脚本模板

| 工具 | 用途 | 命令示例 |
| --- | --- | --- |
| composer | 依赖管理与 dump-autoload | `composer dump-autoload -o` |
| composer-require-checker | 查未声明依赖 | `composer-require-checker check composer.json` |
| composer-unused | 查未使用依赖 | `composer-unused` |
| php-parser | AST 分析 autoload 文件 | `nikic/php-parser` |
| ripgrep | 搜类名与命名空间 | `rg -n "Acme\\\\Util" vendor` |
| git | 工作区脏文件核对 | `git status --porcelain vendor` |
| sha256sum | 包内容哈希对账 | `find vendor/acme -type f -exec sha256sum {} +` |
| jq | installed.json 对比 | `jq '.packages[].name' vendor/composer/installed.json` |
| diff | lock 与 installed 差异 | `diff <(jq -r '.packages[].name' composer.lock) <(...)` |
| opcache 工具 | 查预加载类 | `php -r 'print_r(opcache_get_status()["preload_statistics"]);'` |
| laravel artisan | 清缓存 | `php artisan optimize:clear` |
| strace | 观察 require 链 | `strace -f -e trace=openat php index.php` |
| composer show | 查包安装路径 | `composer show acme/util` |
| composer validate | lock 与 json 一致性 | `composer validate --no-check-publish` |
| find | 按 mtime 找新文件 | `find vendor -newermt '2026-12-01' -type f` |
| phpstan | 静态分析异常类 | `phpstan analyse vendor/acme` |

```python
# vendor 依赖树对账：lock / installed / 磁盘三方比对（只读）
import json, pathlib, sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
lock = json.loads((root / "composer.lock").read_text(encoding="utf-8"))
lock_names = {p["name"] for p in lock.get("packages", [])}
inst = json.loads((root / "vendor/composer/installed.json").read_text(encoding="utf-8"))
inst_names = {p["name"] for p in inst.get("packages", [])}
disk_names = {f"{d.parent.name}/{d.name}" for d in (root / "vendor").glob("*/*") if d.is_dir()}
print("lock 有而 installed 无:", sorted(lock_names - inst_names))
print("installed 有而 lock 无:", sorted(inst_names - lock_names))
print("磁盘有而 installed 无:", sorted(disk_names - inst_names))
```

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 只改 composer.json 不 dump | 类始终加载不到 | autoload 映射是生成文件 | `composer dump-autoload -o` 后重试 |
| 改 classmap 但开了 authoritative | 新类无效 | `--classmap-authoritative` 不查文件系统 | 检查 `composer.json` 的 `config.optimize-autoloader` |
| 忽略 opcache 预加载 | 改了文件仍是旧行为 | 预加载类常驻内存 | `opcache_reset()` 或重启 php-fpm |
| installed.json 手改格式错 | composer 命令全挂 | 不同版本 schema 不同 | 先用 `jq` 校验 JSON |
| 包目录名与 name 不符 | 自动加载路径错 | Composer 按 name 拼 `vendor/name` | `composer show acme/util` 看 install_path |
| 中间件类方法缺失 | 首个请求 500 | 框架对接口有硬约束 | 实现 `handle()` 并返回 Response |
| 构建缓存复用 | 本地验证通过、线上不生效 | CI 缓存键未失效 | 清缓存后重新构建 |
| 只读 vendor 部署 | 写入静默失败 | 文件系统权限 | `ls -ld vendor` 与写入测试 |
| 忽略 `autoload.files` 哈希 | 改了文件不生效 | files 列表按路径哈希生成 | 看 `autoload_files.php` 的键 |
| 缓存未清两层 | 删了源码仍执行 | 框架缓存 + opcache 各一层 | 先清框架缓存再 reset opcache |
| 包名大小写不一致 | 类加载时好时坏 | 大小写敏感文件系统 | `composer dump-autoload -o` 看警告 |

## 进阶方向

1. **SBOM 与 provenance**：用 CycloneDX/SLSA 生成依赖清单与构建来源证明，把"包内容哈希"纳入发布门禁。
2. **Composer 签名验证**：研究 Private Packagist 的签名包与 Sigstore 集成，评估离线环境下的密钥管理。
3. **框架缓存编译产物审计**：Laravel `bootstrap/cache`、Symfony `var/cache` 的编译产物结构，理解如何从缓存反推源码。
4. **Composer 插件生命周期**：`pre-install-cmd`、`post-autoload-dump` 等事件在 CI 中的执行顺序与风险面。
5. **Phar 反序列化链**：Phar 的 `metadata` 在文件操作时自动反序列化，与 vendor 伪装结合可形成"无需上传"的触发链。
6. **供应链攻击的检测工程**：把 dist 哈希、锁文件 hash、vendor 内容哈希做成三层告警，落到 CI 与运行时。
7. **依赖混淆（dependency confusion）**：同名包在内网源与公共源的版本差异，评估 `minimum-stability` 与源优先级策略。
8. **autoload 生成器内幕**：读 Composer 的 `AutoloadGenerator` 源码，理解 classmap/PSR-4/files 三类产物在 `--optimize` 与 `--classmap-authoritative` 下的差异。

## 参考来源

1. [Composer: Autoloading](https://getcomposer.org/doc/04-schema.md#autoload)（访问于 2026-12-14）
2. [Composer: The lock file](https://getcomposer.org/doc/01-basic-usage.md#commit-your-composer-lock-file-to-version-control)（访问于 2026-12-14）
3. [PHP-FIG PSR-4: Autoloader](https://www.php-fig.org/psr/psr-4/)（访问于 2026-12-14）
4. [Laravel: Service Providers](https://laravel.com/docs/11.x/providers)（访问于 2026-12-14）
5. [Laravel: Middleware](https://laravel.com/docs/11.x/middleware)（访问于 2026-12-14）
6. [Symfony: Service Container](https://symfony.com/doc/current/service_container.html)（访问于 2026-12-14）
7. [Composer: Runtime API](https://getcomposer.org/doc/07-runtime.md)（访问于 2026-12-14）
8. [SLSA: Supply-chain Levels for Software Artifacts](https://slsa.dev/spec/v1.0/)（访问于 2026-12-14）
