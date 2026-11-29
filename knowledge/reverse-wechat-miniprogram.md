---
title: CTF Reverse - 微信小程序 wxapkg 反编译
categories:
  - reverse
topics:
  - wxapkg 文件格式
  - PC/Android 包缓存路径
  - V1MMWX 加密与解密
  - WXML/WXSS/JS 还原
  - __wxConfig 与 app-config.json
  - 云开发与网络接口
  - 小程序码
signals:
  - .wxapkg
  - __APP__.wxapkg
  - app-service.js
  - page-frame.html
  - V1MMWX
  - __wxConfig
  - app-config.json
load_when: 题目给出 .wxapkg 包、微信小程序缓存目录，或需要还原小程序前端逻辑与接口签名时使用。
---

# CTF Reverse - 微信小程序 wxapkg 反编译

> **适用版本**: 微信 PC 3.x/4.x、Android 8–14、微信开发者工具 1.06.x；wxappUnpacker 系工具、unveilr、wux1an/wxapkg
> **最后更新**: 2026-11-29
> **覆盖**: wxapkg 二进制结构、缓存路径、V1MMWX 解密、WXML/WXSS/JS 还原、`__wxConfig`、云开发、小程序码、网络接口与 JS VMP
> **参考**: wuWxapkg 源码、unveilr/wxapkg 项目、微信官方小程序框架文档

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

### 第一信号

- 附件是几十 KB–几 MB 的 `.wxapkg`，或题目描述直接说"小程序"。
- 文件名含 `__APP__.wxapkg`、`_-_-_subPkg.wxapkg`，说明是主包/分包。
- 文件头是 `0xBE` 且第 14 字节是 `0xED`，或开头 6 字节是 `V1MMWX`（PC 加密包）。
- 解包后看到 `app-service.js`、`page-frame.html`、`app-config.json`。
- 源码里出现 `wx.request`、`wx.cloud.callFunction`、`getStorageSync`、`sign` 等字样。

### 5 分钟检查清单

```bash
# 1) 判类型
xxd -l 16 pkg.wxapkg
# 明文包: be .... ed   ；加密包: 56 31 4d 4d 57 58 ("V1MMWX")
# 2) 看索引区（明文包）
python3 - <<'PY'
import struct
b=open("pkg.wxapkg","rb").read()
print("first,last", hex(b[0]), hex(b[13]))
cnt=struct.unpack_from(">I",b,14)[0]; print("files",cnt)
off=18
for _ in range(min(cnt,10)):
    n=struct.unpack_from(">I",b,off)[0]; name=b[off+4:off+4+n].decode("utf8","replace")
    o,s=struct.unpack_from(">II",b,off+4+n)
    print(name,o,s); off+=12+n
PY
# 3) 找明文特征
strings -a pkg.wxapkg | grep -E "app-service|__wxConfig|wx.request" | head
```

### 现象与推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 前 6 字节 `V1MMWX` | PC 微信加密包 | 用 unveilr/wxapkg 解密，需 appid |
| `0xBE ... 0xED` | 标准明文 wxapkg | 直接解包 |
| 解出 `app-service.js` 一个巨型文件 | JS 被合并，未拆分 | 用 wuJs.js/webcrack 拆包 |
| WXML 变成 JS 函数 | 视图层编译产物 | 用 wuWxml.js 还原 |
| 请求里有 `sign`/`timestamp` | 自定义签名 | 逆 sign 算法，或 hook `wx.request` |
| 逻辑只在云端返回 | 云函数盲区 | 直接调云函数 HTTP 接口 |

## 核心知识点

### 1. wxapkg 二进制结构（以 wuWxapkg 源码为准）

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0x00 | 1 | firstMark | 固定 `0xBE` |
| 0x01 | 4 | unknownInfo | 未使用，常见 0 |
| 0x05 | 4 | infoListLength | 索引区长度（大端） |
| 0x09 | 4 | dataLength | 数据区长度（大端） |
| 0x0D | 1 | lastMark | 固定 `0xED` |
| 0x0E | 4 | fileCount | 文件个数 |
| 0x12 | 变长 | 索引项 | `nameLen(4) + name + offset(4) + size(4)` |

- 索引项里的 `offset` 是**相对整个文件起点**的绝对偏移，不是相对数据区。
- 数据区跟在索引区后，按索引项逐段截取即可还原目录树。
- 主包名 `__APP__.wxapkg`；分包名形如 `xxx.wxapkg` 或 `_-_-_subPkg.wxapkg`，需用主包 `-s` 参数合并。
- 校验失败报错原文：`Magic number is not correct!`（wuWxapkg.js 里对 `0xbe/0xed` 的断言）。

### 2. 缓存路径（按版本核对，找不到就全盘搜）

| 平台 | 路径 |
| --- | --- |
| Windows（旧版） | `%USERPROFILE%\Documents\WeChat Files\Applet\<AppID>\<版本号>\` |
| Windows（4.x） | `...\xwechat_files\...\Applet\`（目录名随版本变，**需实测**） |
| Android（root） | `/data/data/com.tencent.mm/MicroMsg/<32 位 hash>/appbrand/pkg/` |
| Android（未 root） | 只能从 `/sdcard/Android/data/com.tencent.mm/` 找残留，多数情况拿不到 |
| iOS | 沙盒 `AppBrand/pkg`，需越狱或备份（**需实测**） |

稳妥做法：`find / -name "*.wxapkg"`，或先在小程序里点开目标页面再退，让缓存落盘。

### 3. V1MMWX 加密包解密

- 加密包头部 6 字节 `V1MMWX`，其后是 AES-CBC 密文；明文包则是 `0xBE` 头。
- 社区实现常用参数：PBKDF2-HMAC-SHA1(appid, salt=`saltiest`, iterations=1000, dklen=32) 导出 AES-256 密钥，IV 为固定 16 字节常量（ASCII 可读）。
- appid 来自小程序本身（`wx` 开头 18 位）或目录名；错误 appid 会解出乱码，可用"解密后首字节是否为 `0xBE`"快速判定。
- 上述盐/迭代次数以 unveilr、wux1an/wxapkg 的源码为准，不同版本可能调整，**需实测**。

### 4. WXML / WXSS / JS 的还原

- 编译期：WXML 被编译成视图层 JS（生成虚拟节点树），WXSS 被合并成 `app-wxss.js` 并按页面路径加选择器前缀，JS 合并进 `app-service.js`。
- `app-service.js` 里是 `define("pages/xx.js", function(...){...})` 形式的模块定义，wuJs.js 按模块名拆分并用 Uglify-ES 美化。
- `wuWxml.js` 从编译产物反推标签/属性/文本，生成 `.wxml`；`wuWxss.js` 去掉页面前缀、还原 `rpx`。
- 新版工具链产物结构会变（虚拟节点函数名、属性编码都可能不同），还原失败时退回"直接读 `app-service.js`"。
- 还原只是辅助：反编译质量通常低于原始源码，关键逻辑以 JS 为准。

### 5. `__wxConfig` 与 app-config.json

- `__wxConfig` 是逻辑层注入的全局配置对象，含 `appId`、`envVersion`、页面路由、`tabBar`、`networkTimeout`。
- `app-config.json` 是包内配置文件，字段与 `app.json` 对应（`pages`、`window`、`subpackages`）。
- 恢复工程：`wuConfig.js` 生成 `app.json`/`project.config.json`，方便用开发者工具打开。
- 快速定位：`grep -o "__wxConfig\\.[a-zA-Z]*" app-service.js | sort -u`。

### 6. 云开发、网络接口与小程序码

- 云开发：`wx.cloud.init({env:"xxx-yyy"})` + `wx.cloud.callFunction({name:"fn", data})`；客户端只能看到函数名与 env，**源码在云端**。
- 打法：拿到 env + 函数名后直接构造 HTTP 请求（云函数 HTTP 触发路径），或用开发者工具 `云开发` 面板调试。
- 网络：`wx.request({url, method, header, data})`，常见签名 = `md5(排序参数 + 盐 + 时间戳)`，也有 AES-CBC/PKCS7。
- 抓包：PC 端走系统代理 + mitmproxy 最省事；Android 7+ 需处理证书固定，通常要 Frida/JustTrustMe。
- 小程序码：圆形码，与 QR 不同，由微信 `getUnlimited`/`getwxacode` 接口生成，编码 `scene`+`appid`；解码没有通用开源方案，CTF 里多为让你从图片/接口里提取 `scene`，而非真解码（**仅推测**）。

## 攻击链与解题流程

### Step 1：拿包

```bash
# PC 端：先打开目标小程序页面，再全盘搜
find "$USERPROFILE/Documents/WeChat Files" -name "*.wxapkg" 2>/dev/null
# Android root
adb shell "su -c 'ls /data/data/com.tencent.mm/MicroMsg/*/appbrand/pkg/'"
adb pull /data/data/com.tencent.mm/MicroMsg/<hash>/appbrand/pkg/ ./pkg/
```

失败分支：目录为空 → 小程序未真正加载；换页面/重启微信再试。

### Step 2：判明文/加密

```bash
xxd -l 8 pkg.wxapkg
# be 00 00 00 00 ... ed  → 明文
# 56 31 4d 4d 57 58 ...   → V1MMWX 加密
```

### Step 3：解密（仅加密包）

```bash
# 记录 appid：目录名或小程序资料页的 wxXXXXXXXX
unveilr pkg.wxapkg --appid wx1234567890abcdef   # 参数名以工具 -h 为准，需实测
# 或直接用 GUI：wux1an/wxapkg，选择"扫描+解密+解包"
```

### Step 4：解包与还原

```bash
node wuWxapkg.js pkg/__APP__.wxapkg
node wuWxapkg.js sub/xxx.wxapkg -s=./__APP__     # 分包合并
node wuWxml.js  -x  ./__APP__                     # 还原 wxml
node wuWxss.js      ./__APP__                     # 还原 wxss
node wuJs.js        ./__APP__                     # 拆分 app-service.js
```

### Step 5：读入口

1. `app.json` 看页面列表，挑与 flag 相关的页面。
2. `app.js`/页面 js 里搜 `flag`、`request`、`sign`、`encrypt`、`callFunction`。
3. 找到加密/签名函数后，本地用 Node 复现，构造请求验证。

### Step 6：动态验证

- 微信开发者工具导入还原后的工程（需 AppID，测试号即可），打断点看真实入参。
- 网络层：开发者工具"网络"面板直接看请求/响应，比抓包快。
- 真机：`adb shell` + Frida hook `wx.request` 较麻烦，优先 PC 端。

## 常见变体与绕过

- **只给明文包**：直接 wuWxapkg + 读 `app-service.js`，最快。
- **加密包但缺 appid**：appid 常出现在目录名、`app-config.json`、或题目提示里；也可尝试枚举 `wx` 前缀。
- **JS 被 VMP**：`app-service.js` 里出现超大函数 + 常量数组 + `switch` 分发。用 webcrack 或 AST 提取字符串，devtools 断点跟执行。
- **分包 + 动态注入**：flag 逻辑在分包，必须先解主包再 `-s` 合并，否则找不到模块。
- **云函数**：客户端无源码，直接请求云端接口或伪造 env 调用，注意鉴权头。
- **接口签名**：逆 `sign` 后可用 Python/Node 重放；时间戳校验就取当前时间。
- **WXML 还原失败**：工具版本不匹配。直接读 `app-service.js` 中 `$gwx` 函数手写还原，或用反编译后的 JS 逻辑判断页面行为。

## 工具与脚本模板

### 纯 Python 解包（不依赖 node）

```python
import struct, os, sys
def unpack(path, out="out"):
    b = open(path, "rb").read()
    assert b[0] == 0xBE and b[13] == 0xED, "Magic number is not correct!"
    n = struct.unpack_from(">I", b, 14)[0]
    off, files = 18, []
    for _ in range(n):
        ln = struct.unpack_from(">I", b, off)[0]
        name = b[off+4:off+4+ln].decode("utf8")
        o, s = struct.unpack_from(">II", b, off+4+ln)
        files.append((name, o, s)); off += 12 + ln
    for name, o, s in files:
        p = os.path.join(out, name.lstrip("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(b[o:o+s])
    print(len(files), "files ->", out)
unpack(sys.argv[1])
```

### 定位加密逻辑

```bash
grep -nE "CryptoJS|createHash|aes|AES|md5|sign" out/app-service.js | head -40
grep -nE "callFunction|cloud.init|env:" out/app-service.js | head
```

### 反混淆

```bash
npx webcrack out/app-service.js -o clean/   # 去字符串数组/控制流，需 node 环境
```

### 小程序码取 scene

```bash
# 图片里通常只有圆形码；scene 也可能出现在生成接口返回或页面参数里
strings -a code.png | head
```

## 易错点与验证

| 易错点 | 后果 | 如何确认 |
| --- | --- | --- |
| 索引偏移当相对数据区 | 解出文件全错位 | 用 `xxd` 对照某文件偏移处的实际内容 |
| appid 错 | 解密结果乱码 | 解密后首字节应为 `0xBE` |
| 忘记分包 | 页面模块缺失 | 检查 `app.json` 的 `subpackages` 与目录 |
| 只读还原后的 wxml | 丢失编译期逻辑 | 关键逻辑一律回看 `app-service.js` |
| 把云函数当本地代码 | 找不到 flag | `callFunction` 的 `name` 只能当线索 |
| 工具版本不匹配 | 还原出空文件 | 换 unveilr/wxapkg 或降级 node 工具 |

确认假设：一次只改一个变量（appid、包、工具），记录解包文件数与能否用 devtools 打开。

## 进阶方向

- 自研 wxapkg 解析器，处理嵌套/异常索引（重复名、大小越界）。
- 对 `$gwx` 编译产物做 AST 还原，替代字符串匹配式工具。
- 云函数 HTTP 触发与鉴权逆向。
- 小程序 JS VMP：提取 handler 表 + 动态 trace 重建语义。
- 抓包对抗：证书固定、`wx.request` 加密体、双向 TLS。

## 参考来源

- [wux1an/wxapkg README：扫描+解密+解包 GUI](https://raw.githubusercontent.com/wux1an/wxapkg/master/README.md) — 访问于 2026-11-29
- [unveilr README：小程序反编译工具](https://raw.githubusercontent.com/junxiaqiao/unveilr-v2.0.0/master/README.md) — 访问于 2026-11-29
- [微信小程序解包：V1MMWX 解密与源码还原](https://misakikata.github.io/2021/03/%E5%BE%AE%E4%BF%A1%E5%B0%8F%E7%A8%8B%E5%BA%8F%E8%A7%A3%E5%8C%85/) — 访问于 2026-11-29
- [微信官方：逻辑层 AppService](https://developers.weixin.qq.com/miniprogram/dev/framework/app-service/) — 访问于 2026-11-29
- [微信官方：云开发入门](https://developers.weixin.qq.com/miniprogram/dev/wxcloud/basis/getting-started.html) — 访问于 2026-11-29
- [微信官方：全局配置 app.json](https://developers.weixin.qq.com/miniprogram/dev/reference/configuration/app.html) — 访问于 2026-11-29
- [微信小程序技术原理分析](https://zhaomenghuan.js.org/blog/wechat-miniprogram-principle-analysis.html) — 访问于 2026-11-29
- [从 wxapkg 解包到签名算法提取](https://www.cnblogs.com/32bin/p/22225140) — 访问于 2026-11-29
