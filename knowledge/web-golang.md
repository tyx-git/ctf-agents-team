---
title: CTF Web - Go Web 框架与模板/ORM 漏洞
categories: ["web"]
topics:
  - Go 指纹
  - text/template 注入
  - html/template 差异
  - Gin/Echo 中间件绕过
  - GORM 注入
  - database/sql 拼接
  - gob 反序列化
  - yaml.v2/v3
  - 路径穿越
  - pprof 泄露
signals:
  - Golang
  - Gin
  - Echo
  - GORM
  - gob
  - text/template
  - html/template
  - pprof
  - .go
  - Fiber
  - yaml.v3
  - /debug/pprof
  - net/http
  - go-http-client
load_when: 目标是 Go 服务（无 Server 头、Gin/Echo JSON 404、/debug/pprof 可访问），怀疑模板注入、ORM 拼接、gob/yaml 反序列化或路径穿越时。
---

# CTF Web - Go Web 框架与模板/ORM 漏洞

> **适用版本**: Go 1.18–1.23, Gin 1.6–1.10, Echo 4.x, Fiber 2.x, GORM 1.x/2.x, yaml.v2/v3
> **最后更新**: 2026-11-29
> **覆盖**: Go 指纹、两种 template、中间件绕过、SQL/GORM 注入、gob/yaml、上传穿越、pprof、二进制信息
> **参考**: pkg.go.dev, GORM Security, HackTricks, onsecurity Go SSTI

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [Go 服务指纹与调试端点](#go-服务指纹与调试端点)
  - [text/template 与 html/template](#texttemplate-与-htmltemplate)
  - [Gin/Echo 路由与中间件绕过](#ginecho-路由与中间件绕过)
  - [SQL 与 GORM 注入](#sql-与-gorm-注入)
  - [gob 与 yaml 反序列化](#gob-与-yaml-反序列化)
  - [文件上传与路径穿越](#文件上传与路径穿越)
  - [SSRF 与重定向](#ssrf-与重定向)
  - [二进制与源码信息泄露](#二进制与源码信息泄露)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Go 的 `net/http` **默认不发 `Server` 头**，这个「缺失」本身就是最强指纹；`Server: Go-http-client/1.1` 只说明对方用 Go 当客户端。

1. 响应头只有 `Date`、`Content-Length`、`Content-Type`，无 `Server`/`X-Powered-By` → 高度怀疑 Go。
2. 404 体：`404 page not found`（net/http）、`{"message":"Not Found"}`（Echo）、`Cannot GET /path`（Fiber）、`404 Not Found`（Gin 默认）。
3. 500 体是 panic 文本，含 `goroutine 1 [running]:`、`main.handler(...)`、`/home/app/main.go:42 +0x1d`。
4. `curl -i /debug/pprof/` 返回 HTML 索引；`/debug/vars` 返回 expvar JSON。
5. 泄露面：`.go` 源码、`go.mod`、`main.go.bak`、`/static/` 目录列表。

| 现象 | 推断 | 下一步 |
|------|------|--------|
| 无 Server 头 + `404 page not found` | 原生 net/http | 找调试端点与反射型模板 |
| `{"message":"Not Found"}` | Echo | 试 405/OPTIONS 与路由参数 |
| `Cannot GET` 大写方法 | Fiber | 注意 `X-Forwarded-*` 信任 |
| `/debug/pprof/` 200 | 忘记移除 pprof | 读 goroutine 栈找密钥/路径 |
| panic 堆栈含 `/go/src/...` | 编译未 strip | 用路径推断路由与依赖 |

---

## 核心知识点

### Go 服务指纹与调试端点

| 端点 | 内容 | 价值 |
|------|------|------|
| `/debug/pprof/` | 索引页，列出 profile 类型 | 确认 `net/http/pprof` 已注册 |
| `/debug/pprof/cmdline` | 进程启动参数 | 泄露 flag 路径、配置文件 |
| `/debug/pprof/goroutine?debug=2` | 全量 goroutine 栈 | 函数名+源码行号，含内存中的 token |
| `/debug/pprof/heap` | 堆快照（binary） | `go tool pprof -raw` 还原字符串 |
| `/debug/vars` | expvar 指标 | 计数器里常有命令输出/路径 |

仅当代码显式 `import _ "net/http/pprof"` 或把 `http.DefaultServeMux` 挂上，这些端点才存在——CTF 里十有八九是故意的。`goroutine?debug=2` 能看到 `main.flagHandler` 之类函数名与源码绝对路径，直接给出下一步。

### text/template 与 html/template

| 维度 | `text/template` | `html/template` |
|------|-----------------|-----------------|
| 输出转义 | 无 | 按上下文自动转义（HTML/JS/URL/CSS） |
| 危险值 | 原样输出 | `template.HTML`、`template.JS` 等类型绕过 |
| 方法调用 | `{{.Method}}`、`{{.Method "arg"}}` | 支持，但返回值被转义 |
| 典型 sink | 邮件、日志、代码生成、CLI | 网页渲染 |

注入判定：请求参数被拼进**模板源码**（`template.New("x").Parse(userInput)`），而不是作为 `Execute` 的 data。`{{7}}` 输出 7、`{{"a"}}` 输出 a 即确认可控；`{{.}}` 只回显 data，不算证据。

升级路径取决于 funcs 与 data 类型：

```go
t := template.Must(template.New("t").Funcs(template.FuncMap{
    "exec": func(c string) string { out, _ := exec.Command("sh", "-c", c).Output(); return string(out) },
}).Parse(userTemplate))
```

无自定义 funcs 时利用 receiver 的导出方法：若 data 是带 `ReadFile(string)`、`GetEnv()` 的结构体，`{{.ReadFile "/flag"}}` 直接读文件。「Method Confusion」类研究指出模板动作解析与方法调用可组合出意外调用链（具体链随版本变化，未验证通用性），实战优先找业务结构体上的危险方法。

`html/template` 的绕过点在 `template.HTML`：业务若 `template.HTML(userInput)`，XSS 直接成立。判断当前页面用哪种模板，看 `<b>` 是否被转成 `&lt;b&gt;`。

### Gin/Echo 路由与中间件绕过

`r.Use(Auth())` 或 `r.Group("/admin", Auth())` 是常见鉴权写法，绕过面在「鉴权看到的路径」与「路由匹配的路径」不一致。

| 手法 | 请求 | 原理 |
|------|------|------|
| 尾斜杠 | `/admin/` vs `/admin` | Gin `RedirectTrailingSlash` 先重定向再匹配 |
| 重复斜杠 | `//admin`、`/admin//x` | `path.Clean` 与路由树行为不一致 |
| 编码斜杠 | `/admin%2f..%2fadmin` | `net/http` 解码后再路由，中间件可能看原始 `RequestURI` |
| 点段 | `/./admin`、`/a/../admin` | 代理层已 clean，应用层未 clean |
| 方法覆盖 | `X-HTTP-Method-Override: GET` | 中间件只校验 `POST` |

Echo 的 `e.Pre()` 与 `e.Use()` 顺序、Gin 的 `group.Use()` 只影响之后注册的路由，都是配置错误型越权。探法：同一路径枚举 `GET/POST/HEAD/OPTIONS`、带/不带尾斜杠、`//`、`/%61dmin`，比较状态码与响应长度。

### SQL 与 GORM 注入

| 写法 | 是否安全 | 说明 |
|------|----------|------|
| `db.Where("name = ?", name)` | 安全 | 占位符由驱动转义 |
| `db.Where(fmt.Sprintf("name = '%s'", name))` | 注入 | 字符串拼接 |
| `db.Raw("SELECT ... WHERE id = " + id)` | 注入 | 同原生 SQL |
| `db.Order(userInput)` | 注入 | 不校验排序列，可注 `id desc,(select ...)` |
| `db.Select(userInput)` | 注入 | 列名拼接 |
| `db.Where(&User{Name: name})` | 安全 | 结构体条件走占位符 |

`Order` 最易被忽略：`?sort=id,(select sleep(3))` 即可时间盲注。GORM v2 只有 `db.Raw(sql, args...)` 走占位符，`db.Raw(sql + input)` 等于裸拼。

原生 `database/sql`：`db.Query("SELECT * FROM t WHERE a='" + a + "'")` 注入成立；`db.Query("... ?", a)` 安全。堆叠查询取决于驱动：MySQL 需 DSN 加 `multiStatements=true`（默认 false），`lib/pq` 的 `Query` 只回第一结果集。

探测：`'` 触发 500 且 panic 含 SQL → 直接可注；`and 1=1` 与 `and 1=2` 长度差异 → 盲注。

### gob 与 yaml 反序列化

gob 不是 Java 式任意实例化——**解码器只构造 `gob.Register` 过的类型**，未注册的 interface 字段报 `gob: name not registered for interface`。利用点：

1. 目标注册了危险结构体（含文件路径、命令字段），攻击者控制字段值；
2. 自定义 `GobDecode` 方法里的副作用；
3. gob 流可无限嵌套/超长，造成内存耗尽（无大小上限）。

构造脚本：

```go
type Payload struct{ Cmd string }
func main() {
    var b bytes.Buffer
    gob.NewEncoder(&b).Encode(Payload{Cmd: "cat /flag"})
    fmt.Println(base64.StdEncoding.EncodeToString(b.Bytes()))
}
```

yaml.v2/v3 同样没有原生 gadget，风险来自 `UnmarshalYAML` 自定义实现：

| 面 | 说明 |
|----|------|
| `yaml.Unmarshal([]byte(user), &cfg)` | 未知字段默认忽略，`KnownFields(true)` 才报错 |
| `UnmarshalYAML(unmarshal func(interface{}) error)` | 内部二次解码常绕过校验 |
| `!!binary` | Base64 载荷进 `[]byte`，可能被当文件内容写出 |
| 别名炸弹 | `&a`/`*a` 递归引用，v3 有深度限制，v2 视版本而定（未验证阈值） |

入口特征：`Content-Type: application/yaml`、ConfigMap/CI 配置、`docker-compose` 上传，或返回体带 `yaml:` 解析错误。

### 文件上传与路径穿越

```go
dst := filepath.Join(uploadDir, header.Filename)   // 危险：Filename 可含 ../
os.Create(dst)
```

`filepath.Join` 会 clean 但**不阻止向上穿越**：`Filename = "../../../var/www/html/shell.go"` 直接落地。Go 的 `multipart.Part.FileName()` 返回原始名，是否剥离路径取决于标准库版本，需实测。

| 防御写法 | 是否有效 | 绕过 |
|----------|----------|------|
| `filepath.Base(name)` | 有效 | 仅剩同名覆盖问题 |
| `strings.HasPrefix(dst, dir)` | 有效但易写错 | 前缀相同目录 `dirEvil` |
| `filepath.Clean` 后比较 | 有效 | Windows 下 `\` 与盘符要额外处理 |
| 黑名单扩展名 `.php` | 弱 | `.pHp`、`.php5`、`.phtml`、尾随点/空格 |

`http.FileServer`、`gin.Static` 内部走 `path.Clean` + `os.Open`，基本无 `..` 穿越；洞在业务自写的下载接口：`c.File("/data/uploads/" + c.Query("f"))`，`?f=../../etc/passwd` 即读。

### SSRF 与重定向

`http.Get(userURL)` 默认跟随最多 10 次重定向且不限目标，是 SSRF 经典入口。可打 `169.254.169.254` 云元数据、`127.0.0.1:8080/admin`；`gopher://`/`file://` 需自定义 dialer 或 transport，标准 client 不支持。

过滤绕过：`strings.Contains(url,"127.0.0.1")` → `0x7f000001`、`2130706433`、`[::1]`、`127.1`；`HasPrefix("http")` → `HTTP://`（`url.Parse` 大小写不敏感）；域名黑名单 → `127.0.0.1.attacker.com`、`attacker.com#@127.0.0.1`；只校验首次 URL 的实现用 `302` 跳转绕过。

Go 特有的坑：`url.Parse("http://127.0.0.1:80@evil.com")` 的 Host 是 `evil.com`，但业务用 `strings.Contains` 判断 `127.0.0.1` 时会误判为内网。

### 二进制与源码信息泄露

| 手段 | 命令 | 产出 |
|------|------|------|
| 构建信息 | `go version -m ./app` | 模块依赖、版本、vcs.revision |
| 字符串 | `strings app \| grep -E "/home\|flag\|secret"` | 源码路径、硬编码密钥 |
| 符号表 | `go tool nm app` | 函数名，推断路由与业务 |
| panic 回显 | 构造错误输入 | 源码行号与调用栈 |

`go build` 默认把源码绝对路径写进二进制（panic 与 pprof 栈都会打印），附件二进制常常一条 `strings` 就拿到 `/src/main.go` 与 flag 路径。目标在线时，`/debug/pprof/goroutine?debug=2` 是同等效果。

---

## 攻击链与解题流程

**Step 1 定性**：`curl -i` 看头，无 `Server` + `404 page not found` 判 Go；试 `/debug/pprof/`、`/debug/vars`、`/metrics`。

**Step 2 找入口**：路由 fuzz，重点 `POST` 的 JSON/YAML 接口、模板预览、导出、下载、图片抓取。

**Step 3 判类型**：

| 线索 | 路线 |
|------|------|
| `{{7}}` 生效 | 模板注入，找 funcs/方法 |
| 报错含 SQL 与表名 | SQL/GORM 注入 |
| 请求体首字节 `0x3f`/`0x1f` 且乱码 | gob 解码，需注册类型 |
| `?f=`、`?path=`、`?url=` | 穿越或 SSRF |

**Step 4 利用**：

```http
POST /render HTTP/1.1
Host: target
Content-Type: application/json

{"tpl":"{{.ReadFile \"/flag\"}}"}
```

**Step 5 回显**：模板注入直接回显；SQL 用 `sleep(3)` 或 `LOAD_FILE`；命令执行写文件到静态目录再 GET。

| 现象 | 原因 | 处理 |
|------|------|------|
| `template: x:1: unexpected` | 语法被解析器拒绝 | 少用符号，先用 `{{.}}` 探测 |
| `can't evaluate field` | data 类型不含该字段 | 换方法名或先泄露结构 |
| gob `name not registered` | 服务端未注册 | 放弃该类型，找已注册结构体 |
| 上传成功但访问 404 | 落盘目录不在静态路由 | 用下载接口读回 |

---

## 常见变体与绕过

- **`text/template` 无 funcs**：找 data 的导出方法；`{{.}}` 会打印结构体字段，先做信息收集。
- **`html/template` 转义**：业务自行 `template.HTML()` 包裹时 XSS 成立，否则转打 JSON 接口。
- **`ShouldBindJSON` 未知字段**：默认忽略，多余字段进入 map 时可二次利用。
- **中间件只校验 Cookie**：试 `Authorization`、`X-Auth-Token`、`?token=` 平行入口。
- **Fiber 的 `X-Forwarded-For`**：默认信任，可伪造 IP 绕过白名单。
- **`go:embed` 静态资源**：模板原文与密钥被编进二进制，`strings` 可捞。

---

## 工具与脚本模板

**gob 编码/投递**：

```go
package main
import ("bytes";"encoding/base64";"encoding/gob";"fmt")
type Req struct{ Path string }
func main(){
  var b bytes.Buffer
  gob.NewEncoder(&b).Encode(Req{Path:"/flag"})
  fmt.Print(base64.StdEncoding.EncodeToString(b.Bytes()))
}
```

**端点探测**：

```bash
for p in /debug/pprof/ /debug/vars /metrics /debug/pprof/cmdline /actuator/env; do
  printf '%-28s %s\n' "$p" "$(curl -s -o /dev/null -w '%{http_code}' http://target$p)"; done
```

其他：`go version -m`、`go tool nm`、`strings -n 8`、Ghidra + GoReSym 恢复函数名、`ffuf` 做路由 fuzz。

---

## 易错点与验证

1. `{{.}}` 打印 data 而非模板本身，别拿它当注入证据。
2. 看到 `&lt;` 说明用了 `html/template`，要改走不转义的 sink。
3. GORM 的 `Where("id = ?", id)` 安全，`Where("id = " + id)` 与 `Order` 不安全，二者常同时存在。
4. gob 解码必须有 `gob.Register`，先看错误信息确认类型名，否则链不通。
5. `filepath.Join` 只做清理不阻止 `..`，校验要用 `filepath.Abs` + 前缀比较。
6. pprof 的 `heap` 是二进制，需 `go tool pprof -raw` 或 `strings` 才能读。
7. `http.Client` 默认跟随重定向，SSRF 校验必须自定义 `CheckRedirect`。
8. panic 被 `recover` 吞掉时表现为 500 空体，用长度差异判断。

验证顺序：注入点可控（`{{7}}`→7）→ 数据可取（读文件/报错出字段）→ 命令执行（外带确认）。

---

## 进阶方向

- **模板 + 自定义 funcs**：项目常注册 `toJSON`、`include`、`readFile`，是直接的文件读取面。
- **`c.File`/`c.FileAttachment`**：内部走 `http.ServeFile`，路径可控时仍是穿越。
- **gob 注册表枚举**：从符号表找 `gob.Register` 调用，确定可用类型。
- **pprof 取证**：`heap` 里能捞出请求体与密钥，比打漏洞更快。

---

## 参考来源

- [pkg.go.dev — text/template](https://pkg.go.dev/text/template) — 访问于 2026-11-29
- [pkg.go.dev — html/template](https://pkg.go.dev/html/template) — 访问于 2026-11-29
- [GORM — Security](https://gorm.io/docs/security.html) — 访问于 2026-11-29
- [pkg.go.dev — encoding/gob](https://pkg.go.dev/encoding/gob) — 访问于 2026-11-29
- [pkg.go.dev — net/http/pprof](https://pkg.go.dev/net/http/pprof) — 访问于 2026-11-29
- [HackTricks — Debug and Admin Endpoints](https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/debug-and-admin-endpoints.html) — 访问于 2026-11-29
- [onsecurity.io — Go SSTI: Method Confusion](https://onsecurity.io/article/go-ssti-method-research/) — 访问于 2026-11-29
- [gin-gonic/gin](https://github.com/gin-gonic/gin) — 访问于 2026-11-29
