---
title: "CTF Misc - JSFuck/JS 混淆还原"
categories: ["misc"]
topics:
  - "JSFuck 六字符编码原理与原子构造"
  - "jjencode/aaencode/packer 家族指纹"
  - "AST 去混淆与常量折叠"
  - "Node 沙箱受控执行与取 flag"
  - "V8 与浏览器求值差异"
signals:
  - "源码去掉空白后字符集合仅含 []()!+ 且体积超过 10KB"
  - "出现 `$=~[]` 与 `___:++$,$$$$:(![]+\"\")[$]` 形态的字符表"
  - "出现 `ﾟωﾟﾉ`、`｀ｍ´` 等日文颜文字标识符（aaencode）"
  - "出现 `eval(function(p,a,c,k,e,d)` 的 packer 头与竖线分隔字符串表"
  - "变量名统一为 `_0x1a2b3c` 且下文紧跟字符串数组函数"
  - "字符串被拆成 `fromCharCode`、`atob` 或 `\\x6c` 分段拼接"
  - "出现 `constructor.constructor('return process')()` 取值链"
load_when: "拿到仅由极少数符号构成、变量名无意义或含颜文字的 JS 文件时加载，用于判定混淆器家族并还原出可读逻辑与 flag"
---

# CTF Misc - JSFuck/JS 混淆还原

> **适用版本**：JSFuck（aemkei 编码器，2010 起至今）/ jjencode 与 aaencode（utf-8.jp 原版）/ Dean Edwards packer / javascript-obfuscator 4.x（obfuscator.io）；运行时覆盖 Node.js 18–24 与 Chrome 110+ 的 V8
> **最后更新**：2026-12-13
> **覆盖**：六字符原子表与取字符手法、三大混淆家族指纹、packer 解包、Babel AST 去混淆、vm/jsdom 受控执行、V8 性能与逃逸差异
> **参考**：jsfuck.com、aemkei/jsfuck、utf-8.jp jjencode/aaencode、Node.js vm 文档、Babel 文档、javascript-obfuscator 仓库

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

### 看字符集

- **候选字符全集**：把源码去空白与注释后统计字符集合，输出恰为 `!()+[]` 六个字符（顺序无所谓）→ JSFuck；若还混有 `$`、`_`、`{`、`}`、`"`、`=`、`;`，更可能是 jjencode 或它的变形。
- **体积异常**：单个 `.js` 文件超过 20KB，`awk 'END{print NR}'` 只有 1 行，且几乎全部内容在一行里 → 符号化编码器产物（JSFuck 膨胀比常见 150–250 倍）。
- **`!![]` 密度**：全文 `!![]` 出现次数在数百到数万量级，且 `[]` 后面紧跟 `[+!+[]]` 这类下标表达式 → 典型 JSFuck 取字符手法。
- **`[]["filter"]["constructor"]`**：出现该三元组或 `[]["sort"]["constructor"]`、`[]["at"]["constructor"]` → 通过原生方法拿到 `Function`，几乎可以确定是 JSFuck 或它的手工变体。
- **`$=~[]`**：`~[]` 恒为 `-1`，`$=~[];` 后接 `$={___:++$,$$$$:(![]+"")[$],...}` 是 jjencode 的固定启动序列，在正常业务代码里不会出现。
- **颜文字标识符**：出现 `ﾟωﾟﾉ`、`(ﾟДﾟ)`、`(ﾟｰﾟ)`、`｀ｍ´` 等半角片假名 + 数学符号组合 → aaencode；这类标识符在任何真实项目中都不合法命名风格。
- **packer 头**：`eval(function(p,a,c,k,e,d){e=function(c){return(c<a?'':e(parseInt(c/a)))+((c=c%a)>35?String.fromCharCode(c+29):c.toString(36))};...` → Dean Edwards packer，参数名固定为 `p,a,c,k,e,d`。
- **`_0x` 命名**：`var _0x4f2a = [...]` 与 `function _0x1c3b(_0x5a,_0x2d)` 成对出现，且调用点形如 `_0x1c3b(0x1f, 'abcd')` → javascript-obfuscator（obfuscator.io）字符串数组方案。
- **非 ASCII 混入**：文件里出现 U+202E（RTL override）、零宽字符（U+200B/C/D、U+FEFF）或全角标点穿插 → 先做清洗再判型，否则字符统计和正则都会被误导。
- **两层壳**：文件开头是 aaencode 的颜文字，但 `strings` 里能看到 `function(p,a,c,k,e,d)` → 二次混淆，必须由外向内一层层剥。

### 按信号选路线

- 看到仅六字符 → 走 JSFuck 路线：先静态找尾部的表达式，再用 vm 求值，不要 perl 正则硬解。
- 看到 `$=~[]` / 颜文字 → 走 jjencode 路线：先把 `$` 表展开成字符串，再读主体逻辑，多数题目的 flag 就在展开后的字符串里。
- 看到 `function(p,a,c,k,e,d)` → 走 packer 解包：直接调 `eval` 会被检测，优先用本地还原器或把 `eval` 换成 `console.log`。
- 看到 `_0x` + 字符串数组 → 走 obfuscator.io 路线：先执行数组函数拿明文表，再做调用点替换。
- 看到 `while(!![])` + `switch(_0x[i++])` → 控制流平坦化，先做 case 顺序还原再读。
- 看到 `debugger;` 密集出现 → 反调试，别在浏览器里单步，改本地静态求值。
- 只求 flag 不求逻辑 → 直接沙箱执行并 hook `console.log`、`document.write`、`alert`，比完整去混淆快得多。
- 执行即卡死 → 先静态搜 `while(1)`、`setInterval`、`new Worker`，再决定要不要带超时执行。

### 补测清单（按序执行，命中即止）

1. `file a.js` 与 `file -i a.js`：确认是真 UTF-8 JS 还是 GBK 文本，编码错了后面全错。
2. `node --check a.js`：能过语法检查说明是合法 JS，可以进求值路线；报 `Unexpected token` 先处理转义/编码。
3. 字符集统计：确认属于哪一族，决定后续工具。
4. `grep -c 'eval(' a.js`：数量 > 0 说明存在动态执行层，需要先卸载。
5. `strings -n 6 a.js | head`：看是否残留明文 `flag{`、URL、`atob` 调用的 base64 片段。
6. 在 `vm` 里带 `timeout` 跑一次，只收集输出不信任副作用。

## 核心知识点

### JSFuck 的原子与取字符

- 六个原子：`![]` → `false`，`!![]` → `true`，`+[]` → `0`，`+!+[]` → `1`，`!+[]+!+[]` → `2`（`true+true` 走数值加法），`[]+[]` → `""`。
- 六个字符串源：`[]+[]` 给空串、`[]+![]` 给 `"false"`、`!![]+[]` 给 `"true"`、`[][[]]` 给 `undefined`、`+[![]]` 给 `NaN`、`+!+[]/(+[])` 给 `Infinity`、`({}+[])` 给 `"[object Object]"`。
- 取字符靠下标：`(![]+[])[+[]]` 是 `"f"`，`(![]+[])[+!+[]]` 是 `"a"`，`(![]+[])[!+[]+!+[]]` 是 `"l"`，`(![]+[])[!+[]+!+[]+!+[]]` 是 `"s"`，`(!![]+[])[+[]]` 是 `"t"`。
- 原生函数是字符富矿：`[]["filter"]+[]` 得到 `"function filter() { [native code] }"`，可取出 `f`、`u`、`n`、`c`、`t`、`i`、`o`、空格、`(`、`)`、`{`、`}`、`[`、`]`。
- 拿到 `Function`：`[]["filter"]["constructor"]` 等价于 `Array.prototype.filter.constructor`，也就是 `Function`；`[]["filter"]["constructor"] ("return this")()` 返回全局对象。
- 属性名同样要拼：`["filter"]` 得用 `"f"+"i"+"l"+"t"+"e"+"r"` 拼出来，所以 JSFuck 对标识符长度极其敏感，短名（`eval`、`atob`）比长名便宜得多。
- 访问全局：浏览器里 `[]["filter"]["constructor"] ("return this")()` 得 `window`，Node 里得 `global`（非严格模式），拿到后即可 `["process"]`、`["mainModule"]`。
- 数字构造：任意整数用 `+!+[]` 连加，例如 4 是 `+!+[]+ +!+[]+ +!+[]+ +!+[]`；大数用 `(1e3+[])` 不合法，只能靠字符串下标拼接。

| 目标 | JSFuck 表达式 | 说明 |
| --- | --- | --- |
| `false` | `![]` | 最短原子 |
| `true` | `!![]` | 双取反 |
| `0` | `+[]` | 空数组转数值 |
| `1` | `+!+[]` | true 转 1 |
| `2` | `!+[]+!+[]` | true+true 数值相加 |
| `"f"` | `(![]+[])[+[]]` | 取 `"false"[0]` |
| `"a"` | `(![]+[])[+!+[]]` | 取 `"false"[1]` |
| `"l"` | `(![]+[])[!+[]+!+[]]` | 取 `"false"[2]` |
| `"t"` | `(!![]+[])[+[]]` | 取 `"true"[0]` |
| `Function` | `[]["filter"]["constructor"]` | 原生方法构造器 |
| 全局对象 | `[]["filter"]["constructor"] ("return this")()` | 立即执行 |
| `process` | `[]["filter"]["constructor"] ("return process")()` | 仅 Node 有效 |

### jjencode、aaencode 与 packer

- jjencode 的表结构：`$=~[];` 先把 `$` 置为 `-1`，随后 `$={___:++$,$$$$:(![]+"")[$],__$:++$,...}` 逐个键自增，用 `$` 的数字值当字符串下标，把 `"false"`、`"true"`、`"[object Object]"` 里的字符索引成表项。
- jjencode 的主体写法：`$._ = ($+"")[ $._$ ] + ...`，最终 `$.$_(...)` 是一层 `Function`；整个文件除了 `$`、`_`、`+`、`!`、`(`、`)`、`[`、`]`、`{`、`}`、`"` 几乎不出现别的字符。
- aaencode 是把 jjencode 的标识符替换成颜文字：编码后形如 `ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻ //*´∇｀*/ ['_']; o=(ﾟｰﾟ)=_=3; c=(ﾟΘﾟ)=(ﾟｰﾟ)-(ﾟｰﾟ);`，字符集从 ASCII 变成 UTF-8 多字节，`file` 看是 UTF-8 text。
- aaencode 的还原只需把非 ASCII 标识符当普通变量名读，逻辑与 jjencode 同构；但注意某些编码器会用多个片假名组成同一个变量，肉眼易混淆（`ﾟωﾟﾉ` 与 `ﾟωﾟﾉ` 只差一个不可见字符时要用 `xxd` 比对）。
- packer 的 `p` 是按 `|` 分割的字典，`k` 是用 `|` 连接的关键字表，`a` 是计数基数（常见 62），`c` 是 token 数；`e` 把十进制下标转 36 进制，`d` 是解包函数。
- packer 的还原要点：把 `eval(...)` 改成 `console.log(...)` 或直接 `process.stdout.write`；若外层再用 `eval` 包一层，注意内层字符串里 `\\` 的双重转义。
- 经典 packer 的 36 进制偏移：`c>35 ? String.fromCharCode(c+29) : c.toString(36)`，所以下标 36–61 映射到 10–35 的字符，反解时要先减 29 再转 char。
- obfuscator.io 的字符串数组函数：`function _0x1c3b(_0x5a,_0x2d){const _0x3f=_0x4f2a();return _0x1c3b=function(_0x5b,_0x2e){...},_0x1c3b(_0x5a,_0x2d);}`，`_0x4f2a` 返回或旋转数组，`while(!![]){try{...}catch(_0x1){...}}` 是旋转循环。
- 旋转循环的判据：数组末尾 `push(arr.shift())` 与 `parseInt(_0x3f)` 的偏移常量，二者共同决定「第 N 次调用取第几个元素」，静态读表必须模拟这步。

```bash
# 判定 jjencode / aaencode / packer / obfuscator.io 四类，命中即打印
grep -q '\$=~\[\]' a.js && echo "jjencode"
grep -qP '[\x{30A0}-\x{30FF}\x{FF66}-\x{FF9F}]' a.js && echo "aaencode-family"
grep -q 'function(p,a,c,k,e,d)' a.js && echo "dean-edwards-packer"
grep -qP 'var _0x[0-9a-f]{4,6}=\[' a.js && echo "obfuscator.io"
```

### 用 AST 做去混淆

- 依赖三件套：`@babel/parser`（`sourceType: 'script'` 或 `'unambiguous'`）、`@babel/traverse`、`@babel/generator`，版本 7.24+ 对 `??`、`?.`、静态块都支持良好。
- 第一步永远是格式化：`npx js-beautify -s 2 -j a.js -o pretty.js`，否则 AST 遍历看节点位置会疯。
- 常量折叠：`path.evaluate()` 返回 `{confident, value}`，对 `('a'+'b')`、`(0x10^0x01)`、`(!0)` 都能算出值；`confident: false` 通常意味着引用了外部变量或 `this`。
- 字符串数组替换：先定位 `VariableDeclarator` 中 `id.name` 匹配 `/^_0x/` 且 `init.type === 'ArrayExpression'` 的节点，若数组里有 `CallExpression`（旋转后的元素）就先在 vm 里执行数组函数拿最终顺序。
- 调用点替换：`MemberExpression` 里 `property.type === 'NumericLiteral'` 且 `object.name` 等于数组函数名 → 用 `arr[index]` 的字面量替换，注意索引可能被 `+0x1` 偏移。
- 属性归一：`a["length"]` → `a.length`，`a["constructor"]` 保留（渲染成字符串更易读时反而是线索）。
- 控制流平坦化：识别 `WhileStatement` 体里的 `SwitchStatement`，`discriminant` 通常是 `_0x[i++]`；把 `case` 按 `i` 的初始值与自增顺序重排成顺序语句。
- 死代码：`if (_0x1 === _0x2) { ... }` 且两值恒等时整块是活代码，恒不等时是死代码；但注意 `NaN === NaN` 为 false 这类陷阱。
- 自校验：obfuscator.io 的 `selfDefending` 会让格式化后语法崩坏，特征是 `Function.prototype.toString` 正则匹配自身源码；对策是先把这段检测删掉再格式化。
- 最后再做一次 `generate(ast, {comments: true, jsescOption: {minimal: true}})`，`minimal: true` 保证中文注释不被转义成 `\u`。

```javascript
// 提取 obfuscator.io 字符串数组并打印前 10 项（依赖 @babel/parser @babel/traverse）
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;
const fs = require('fs');
const ast = parser.parse(fs.readFileSync('obf.js', 'utf8'));
let arr = null, name = null;
traverse(ast, {
  VariableDeclarator(p) {
    const n = p.node;
    if (n.id.name && /^_0x/.test(n.id.name) && n.init && n.init.type === 'ArrayExpression') {
      arr = n.init.elements.map(e => e.value);
      name = n.id.name;
    }
  }
});
console.log(name, arr && arr.length, arr && arr.slice(0, 10));
```

### 受控执行与取值

- `vm.runInNewContext(code, sandbox, {timeout: 2000})` 对同步死循环有效，对 `setInterval`、`Promise.then` 里挂起的事件循环无效，超时会失效。
- Node 文档明确写了 `vm` 不是安全机制：任何传进 context 的宿主对象都可能被 `this.constructor.constructor('return process')()` 反向逃逸。做 flag 题时这正好当特性用，做安全沙箱时就得小心。
- 最小 context：`{console: {log, warn, error}, window: {}, document: {write}, alert, atob, btoa}`，全部用箭头函数写，避免暴露 `Function` 链。
- 取值优先写文件而不是 stdout：payload 可能重写 `console.log` 或 `process.stdout.write`，用 `fs.writeFileSync('/tmp/out.txt', ...)` 更稳。
- 浏览器向 payload：用 jsdom（`new JSDOM(html, {runScripts: 'dangerously'})`）或 Playwright（`page.on('console')` + `page.on('dialog')`）；Playwright 更接近真实 V8 + 完整 DOM。
- 反检测：payload 常检测 `process`、`require`、`global`、`window.navigator.webdriver`；在 context 里删掉这些键，或反过来注入假的让检测走良性分支。
- 时间与随机：若 payload 依赖 `Date.now()` 或 `Math.random()`，在 context 里固定成常量再跑，便于复现。
- 崩溃兜底：`try { ... } catch (e) { fs.writeFileSync('err.txt', e.stack) }`，V8 的 stack 里会带 `evalmachine.<anonymous>:LINE:COL`，能定位到原始片段。

```bash
# 受控执行：超时 + 捕获输出 + 落盘
timeout 10 node -e '
const vm=require("vm"), fs=require("fs");
const code=fs.readFileSync(process.argv[1],"utf8");
const out=[];
const sandbox={
  console:{log:(...a)=>out.push(a.join(" ")),warn:(...a)=>out.push(a.join(" "))},
  window:{}, document:{write:(...a)=>out.push(a.join(""))},
  alert:(...a)=>out.push(a.join(" "))
};
try { new vm.Script(code).runInNewContext(sandbox,{timeout:3000}); }
catch(e){ out.push("ERR "+e.message); }
fs.writeFileSync("out.txt", out.join("\n"));
' a.js ; cat out.txt
```

### 版本与运行时差异

- V8 字符串长度上限约 2^29-24（64 位），JSFuck 膨胀 200 倍后，原始 5KB 的脚本就能到 1MB，`Function` 编译可能触发 `Maximum call stack size exceeded`。
- 内存兜底：`node --max-old-space-size=4096`；递归过深时 `--stack-size=2000`（单位 KB，过大反而段错误）。
- Node 22 起 `--experimental-frozen-intrinsics`（20 起为实验）会冻结内建原型，依赖改 `Array.prototype` 的编码器会失效，这是「同一段 JSFuck 在新旧版本上行为不同」的常见原因。
- 全局差异：Node 的 `global`、`process`、`require` 在浏览器不存在；浏览器的 `window`、`document`、`location`、`navigator` 在 Node 不存在。payload 里出现 `document.all` 基本就是浏览器向。
- `Function.prototype.toString` 的输出在 V8 与 SpiderMonkey 上格式不同（空格、换行），依赖它做自校验的样本换引擎就会走不同分支。
- 严格模式：`"use strict"` 下 `this` 是 `undefined` 而不是 `global`，`[]["filter"]["constructor"] ("return this")()` 在严格模式下仍返回全局，但 `this` 直接写会挂。
- Sourcemap 与 `//# sourceURL=` 会出现在 stack trace 中，是定位混淆产物里哪一段出错的免费线索。

### CTF 里的常见出题形态

- 形态一：只给 `index.html` + 一个 JSFuck 文件，flag 在 payload 里被 `alert` 或 `document.write`，本地跑一遍就有。
- 形态二：aaencode 套一层 packer，需要先解颜文字再解 packer，常见于「网页被黑」类叙事题。
- 形态三：混淆后的脚本内嵌一段校验（`if (md5(input) === '...')`），要求逆出输入而不是直接给 flag，此时去混淆只为读逻辑。
- 形态四：flag 被拆进字符串数组的若干项，靠旋转顺序拼起来，必须精确模拟 `push/shift` 次数。
- 形态五：Node 题，脚本读 `process.argv` 做校验，需要把混淆还原成算法再用 z3 求解。
- 形态六：JSFuck 的体积本身就是考点，要求写解码器把体积降下来，或要求在 1 秒内完成求值（性能题）。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（JSFuck 依赖的 ECMAScript 类型转换与构造器语义是否还成立）｜L2 实现/库层（Node 的 `vm` 与 V8、javascript-obfuscator 4.x、Babel 7.24 的具体行为）｜L3 工具/环境层（Node 18–24 的全局对象、浏览器 CSP、离线环境里的 npm 依赖）｜L4 题型/出题层（纯六字符签到题还是混淆器组合题）；L1 的原子表十年没动，失效压力全压在 L3 的执行环境上。
- **L1｜六字符原子表与取字符手法**：仍然成立。`![]` 为 false、`[]+[]` 为空串、`[]["filter"]["constructor"]` 取到 `Function`，这些是 ES2023/ES2024 的类型转换与内建方法语义，没有哪个引擎会"修掉"它们；本文第 2 节的原子表可以直接照抄，膨胀比仍是 150–250 倍量级。
- **L2｜`node:vm` 的上下文隔离**：已失效。Node 20/22/24 的文档继续声明 `vm` 不是安全机制，默认上下文里 `[]["filter"]["constructor"] ("return process")()` 照样拿到宿主 `process`；只有给 `vm.createContext` 传 `codeGeneration: {strings: false, wasm: false}` 才拦得住 `eval` 与 `Function` 构造，本文"用 vm 受控执行"必须带上这两个开关才算真隔离。
- **L2｜javascript-obfuscator 4.x 的产物结构**：仍然成立。4.1（2024）输出仍是 `_0x` 前缀的字符串数组加旋转循环、`while(!![])` 控制流平坦化，`selfDefending` 依旧会让格式化后语法崩坏；本文"先删自校验段再 `js-beautify`"的顺序今天仍然有效，直接上 AST 遍历会被它自身的 `Function.prototype.toString` 检测打断。
- **L2｜`@babel/parser` 7.24 以上的 `path.evaluate()`**：仍然成立。常量折叠对 `'a'+'b'`、`!0`、`0x10^0x01` 仍返回 `confident: true`，对引用外部变量或 `this` 的表达式返回 `confident: false`；但 7.24 之前的老版本解析不了 `??`、`?.` 与静态块，遇到新语法先升到 7.24 以上再谈去混淆。
- **L2｜jjencode 与 aaencode**：仅历史题。两个编码器都是 2010 年前后的作品，2023 年后新题几乎不用；一旦出现 `$=~[]` 或颜文字标识符，按本文展开 `$` 表仍能还原，但它考的是耐心而不是新知识，遇到两层壳（颜文字包 packer）要由外向内逐层剥。
- **L3｜Node 18–24 的全局 `atob` 与 `fetch`**：仍然成立。Node 16 起 `atob`、18 起 `fetch` 都是全局对象，混淆脚本里的 `atob` 可以原地求值、不必替换成 `Buffer.from(x, "base64")`；但 `atob` 只认 latin1 语义，遇到 UTF-8 中文 payload 仍要手工解码，别把 Node 的行为当成浏览器行为。
- **L3｜浏览器侧 CSP 对 `unsafe-eval` 的收紧**：窗口收窄。浏览器里跑 JSFuck 必须有 `eval` 或 `Function`，2023 年后默认带 CSP 的站点普遍禁掉 `unsafe-eval`，所以"在页面里贴 payload"的路线基本只剩本地 `about:blank` 与 devtools 控制台；Node 侧不受 CSP 约束，仍是主战场。
- **L3｜离线环境的 npm 依赖**：条件可用。2023 年后 CTF 靶机常断网，`npx js-beautify` 与 `@babel/*` 拉不下来；这时先用 `node --check` 过语法门禁、再用 `tr -d` 加 `sort -u` 统计字符集判族，把 AST 去混淆那一步留到有网的机器上做，别在靶机上卡二十分钟。
- **L4｜题型组合化**：仍然成立但重心变化。纯六字符题退化为签到，2024 年后主流是"obfuscator.io 加反调试加控制流平坦化"的组合，判据是 `_0x` 变量与 `while(!![])` 同时出现；只求 flag 时仍然优先沙箱执行并 hook 输出，而不是完整还原逻辑。
- **验证**：`tr -d '[:space:]' < a.js | fold -w1 | sort -u | tr -d '\n'` 看字符集是否只剩 `!()+[]` 六个符号，`node --check a.js` 过语法，再 `node -e 'const vm=require("vm");vm.runInNewContext(require("fs").readFileSync("a.js","utf8"),{console:{log:console.log}},{timeout:3000})'` 带超时跑一次只收 stdout，三步能把"判族对不对"与"能不能执行"分开确认。

## 攻击链与解题流程

### Step 1 静态定指纹

**目的**：确定混淆器家族、原始编码与是否存在多层壳，避免用错工具链。
**命令**：

```bash
file -i a.js
node -e 'const s=require("fs").readFileSync("a.js","utf8").replace(/\s|\/\/[^\n]*|\/\*[\s\S]*?\*\//g,"");console.log([...new Set(s)].sort().join(""))'
grep -o '\$=~\[\]' a.js | head -1
node --check a.js && echo SYNTAX_OK
```

**失败分支**：字符集里出现大量 `\u` 六字符转义 → 先 `python3 -c "import sys;print(open('a.js').read().encode().decode('unicode_escape'))"` 解一层；若 `file` 报 ISO-8859 → 用 `iconv -f gb18030 -t utf-8` 转换后重跑；若 `node --check` 报错但浏览器能跑，多半是 HTML 内联脚本带了 `<!--` 注释，先剥 HTML 外壳。

### Step 2 卸载外层动态执行

**目的**：把 `eval(...)` / `Function(...)` 的实参变成可见字符串，为 AST 或人工阅读做准备。
**命令**：

```bash
# 把 eval 替换成落盘，不执行
perl -0777 -pe 's/\beval\s*\(/FS.writeFileSync("payload.js",/g' a.js > unwrap.js
grep -c 'function(p,a,c,k,e,d)' a.js
```

**失败分支**：替换后语法错乱（`eval` 在表达式中间）→ 改用 AST：找到 `CallExpression` 且 `callee.name === 'eval'`，把整棵调用替换成 `StringLiteral` 文本；若外层是 `new Function("...")`，同样处理 `NewExpression`；若实参是 `atob("...")`，先静态 base64 解出来再代入。

### Step 3 展开字符串表与常量折叠

**目的**：把 `_0x` 调用、`$` 表、`p|a|c|k` 字典还原成人类可读的字面量。
**命令**：

```bash
npx js-beautify -s 2 -j a.js -o pretty.js
node deob.js pretty.js > readable.js   # deob.js 见"工具与脚本模板"
grep -oP '"[ -~]{6,}"' readable.js | sort -u | head -30
```

**失败分支**：数组函数带旋转，静态读表对不上 → 在 vm 里只执行数组函数（把 payload 主体截掉），打印最终数组；若字符串被 `base64` 二次编码，循环解到出现可打印 ASCII 为止；若遇到控制流平坦化，先做 case 重排再折叠，否则 `switch` 里的常量永远折叠不出来。

### Step 4 沙箱求值取 flag

**目的**：在可控 context 中执行还原后的代码，捕获 flag 输出，同时限制副作用与耗时。
**命令**：

```bash
timeout 10 node run.js readable.js
grep -aoE '(flag|ctf|FLAG)\{[^}]{1,120}\}' out.txt readable.js
```

**失败分支**：输出为空 → 换 jsdom/Playwright，补 `window`/`document`/`navigator`；若报 `ReferenceError: require is not defined` 而 payload 真需要 `require`，说明这是 Node 题，改用 `vm.runInThisContext` 并显式注入 `require`；若卡死，`pkill -f run.js` 后先静态找 `while(1)`/`setInterval` 剪掉死循环；若 flag 被拆成多段，改成把每个 `console.log` 单独落盘再拼接。

### Step 5 交叉验证与归档

**目的**：确认解出的字符串确实是 flag，而不是中间态、诱饵或本地伪造值。
**命令**：

```bash
wc -c a.js readable.js out.txt
md5sum out.txt && sed -n '1,50p' out.txt
grep -aoE '\{[^}]{4,}\}' out.txt | sort -u
```

**失败分支**：两处 flag 不一致 → 其中一处是诱饵（常见于 `if (wrong) console.log(fake)` 分支），把两条分支的条件都还原出来判断；若 flag 长度不对，检查是否漏了 `String.fromCharCode` 的最后一段；若同一输入两次运行结果不同，说明存在时间/随机依赖，先在 context 里固定 `Date.now` 与 `Math.random` 再复现。

## 常见变体与绕过

- **纯 JSFuck**：只用六字符，靠 `Function` 构造器落地；判据是字符集恰为 `!()+[]` 且出现 `[]["filter"]["constructor"]`。
- **jjencode**：`$` 表 + `Function`；判据是文件开头 `$=~[];$={` 与 `$$$$`、`$__`、`$___` 这些键名。
- **aaencode**：jjencode 的颜文字皮肤；判据是变量名含 U+FF66–FF9F 半角片假名，且 `file` 报 UTF-8。
- **Dean Edwards packer**：字典 + 36 进制替换；判据是 `eval(function(p,a,c,k,e,d)` 与竖线分隔的字符串表。
- **javascript-obfuscator 基础档**：`_0x` 名 + 字符串数组；判据是数组长度 50–500、调用点 `_0x1c3b(0x1f)` 的索引与数组下标偏差固定。
- **javascript-obfuscator 加固档**：加 `controlFlowFlattening`（`while(!![])` + `switch`）与 `deadCodeInjection`；判据是出现状态数组 `_0x3a2b` 与大量 `case 0x...`。
- **自防御（selfDefending）**：用 `Function.prototype.toString` 校验自身是否被格式化；判据是格式化后一执行就报错，而原文件正常。
- **字符串拆分**：`('fl'+'ag{')` 或 `['fl','ag'].join('')`；判据是大量 2–4 字符短字面量相加，`path.evaluate()` 可折叠。
- **RC4/base64 字符串加密**：字符串数组是密文，运行时用 `_0x3f` 密钥解；判据是数组元素是 Base64 字符集且长度是 4 的倍数，附近出现 `decodeURIComponent(escape(...))`。
- **Unicode 转义混淆**：源码是 `\u0066\u006c...`；判据是文件里几乎每 6 字节就有一个 `\u`，先解一层再判型。
- **RTL/零宽注入**：逻辑顺序与视觉顺序不一致；判据是 `xxd` 里出现 `e2 80 ae`（U+202E）或 `e2 80 8b`（U+200B）。

## 工具与脚本模板

- `node --check a.js`：只做语法解析不执行，判断是不是合法 JS，也用于确认转义处理是否到位。
- `npx js-beautify -s 2 -j a.js -o out.js`：格式化，`-s 2` 两个空格缩进，`-j` 把对象字面量展开，压缩产物必备。
- `npx webcrack a.js -o out/`：一站式去混淆（obfuscator.io、packer、字符串数组），能自动跑数组函数并替换调用点。
- `de4js`（de4js 网页版 / GitHub Pages）：把 `eval(...)` 直接换成 `console.log` 展示，适合看不懂 AST 时快速看字典。
- `npx @babel/parser` / 自写 `deob.js`：需要精细控制时用 Babel，能保留注释、位置与 sourcemap。
- `node -e 'console.log(require("util").inspect(x,{depth:9}))'`：打印深层对象，替代被 payload 重写的 `console.log`。
- `timeout 10 node run.js`（Linux）/ `Start-Job`（Windows）：外层硬超时，防 `while(1)` 把终端卡死。
- `vm.Script(code).runInNewContext(ctx, {timeout})`：Node 内置沙箱，注意它只拦同步循环。
- `playwright` / `jsdom`：浏览器向 payload 的真实执行环境，`page.on('console')` 直接收 flag。
- `python3 -c "print(open('a.js').read().encode().decode('unicode_escape'))"`：剥 `\uXXXX` 层。
- `grep -aoP '[ -~]{8,}' a.js | sort -u`：从二进制/压缩产物里捞可打印串，常直接命中 flag。
- `xxd -g1 a.js | grep -E 'e2 80 (8b|8c|ad|ae)|ef bb bf'`：定位零宽与 RTL 字符。
- `ent` / `wc -c`：体积与熵对比，判断是否还有第二层压缩或加密。

```javascript
// deob.js —— 最小可用的字符串数组还原器
// 依赖：npm i @babel/parser @babel/traverse @babel/generator @babel/types
// 用法：node deob.js obf.js > readable.js
const fs = require('fs');
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;
const generate = require('@babel/generator').default;
const t = require('@babel/types');

const code = fs.readFileSync(process.argv[2], 'utf8');
const ast = parser.parse(code, { sourceType: 'unambiguous' });

// 1) 收集 _0x 数组与返回它的函数名
let arr = null, fnName = null, arrName = null;
traverse(ast, {
  VariableDeclarator(p) {
    const n = p.node;
    if (n.id.name && /^_0x/.test(n.id.name) && n.init && n.init.type === 'ArrayExpression') {
      const vals = n.init.elements.map(e => (e.type === 'StringLiteral' ? e.value : null));
      if (vals.every(v => typeof v === 'string')) { arr = vals; arrName = n.id.name; }
    }
  },
  FunctionDeclaration(p) {
    if (arrName && p.node.body.body.some(s =>
      s.type === 'ReturnStatement' && s.argument && t.isIdentifier(s.argument))) {
      fnName = p.node.id.name;
    }
  }
});
if (!arr) { console.error('[!] 未找到字符串数组，可能不是 obfuscator.io 或已被加密'); process.exit(1); }

// 2) 替换 _0xfn(0x1a) 形式调用；索引越界说明有旋转，需先在 vm 里跑一次数组函数
let replaced = 0;
traverse(ast, {
  CallExpression(p) {
    if (!fnName) return;
    const c = p.node.callee;
    if (t.isIdentifier(c, { name: fnName }) && p.node.arguments.length === 1
        && t.isNumericLiteral(p.node.arguments[0])) {
      const v = arr[p.node.arguments[0].value];
      if (typeof v === 'string') { p.replaceWith(t.stringLiteral(v)); replaced++; }
    }
  }
});

// 3) 折叠常量三元与拼接
traverse(ast, {
  'StringLiteral|BinaryExpression': function (p) {
    const e = p.evaluate();
    if (e.confident && typeof e.value === 'string' && e.value.length > 1) {
      p.replaceWith(t.stringLiteral(e.value));
    }
  }
});

console.error(`[*] array=${arrName} fn=${fnName} replaced=${replaced} size=${arr.length}`);
process.stdout.write(generate(ast, { comments: true, jsescOption: { minimal: true } }).code);
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `node a.js` 直接卡死且 Ctrl-C 后终端仍异常 | payload 里有 `while(1)` 或无限 `setInterval` | 外层套 `timeout 10`，内层用 `vm` 的 `timeout: 3000`，两道都要 |
| `eval` 报 `Unexpected token '}'` | 原文被 `\u` 转义或含零宽字符，粘贴时被吞 | 先 `xxd` 检查字节，再用 `unicode_escape` 解一层，最后重新 `node --check` |
| vm 里报 `require is not defined` 但样本明明是 Node 题 | `new vm.Script` 的 context 默认无 `require` | 显式注入 `require: require`，或改用 `vm.runInThisContext` |
| vm 的 `timeout` 没生效 | 死循环在 `setInterval`/`Promise` 回调里 | 改用子进程 + `timeout` 命令，或在 context 里把 `setInterval` 换成空函数 |
| 解出来是另一段 `eval(function(p,a,c...` | 二次 packer 壳 | 循环执行「替换 eval → 落盘」直到无 `eval(`，再判型 |
| flag 输出为空但脚本正常退出 | payload 走的是浏览器分支（`document.all` 为假） | 换 jsdom/Playwright，注入 `window`、`document`、`navigator` |
| 中文全变 `\uXXXX` | `generator` 默认 `jsescOption` 转义非 ASCII | `generate(ast, {jsescOption: {minimal: true}})` |
| 格式化后一执行就崩，原文件正常 | obfuscator.io 的 `selfDefending` 校验源码文本 | 先删掉含 `toString` 自校验的那段 `Function`，再格式化 |
| 数组下标越界取到 `undefined` | 数组函数有旋转（`push/shift`） | 在 vm 里单独执行数组函数，拿旋转后的最终顺序再建表 |
| 两次运行结果不同 | payload 读 `Date.now()`/`Math.random()` | 在 context 里固定这两个函数为常量，再复现 |

- 验证：字符集统计输出恰好是 `!()+[]` 六个字符，才可以判定为纯 JSFuck；只要多出一个字符就按 jjencode/变体处理。
- 验证：`node --check` 返回 0，或报错行号能对应到具体的转义层，才说明「原文是合法 JS、问题只在编码」。否则不要急着求值。
- 验证：`vm` 执行后 `out.txt` 中出现形如 `flag{...}` 且前后有语义上下文（而不是裸串），才算真正取到 flag。
- 验证：还原后的代码里 `eval(`、`Function(`、`_0x` 三类出现次数均为 0，才算去混淆完成，可以交付阅读。
- 验证：`wc -c` 对比，还原前后体积比从 >50 倍降到 <3 倍，且 `node --check` 仍通过，说明折叠没有破坏语义。
- 验证：同一脚本连续两次执行输出 `md5sum` 一致，才算可复现；不一致就必须先固定时间/随机源。

## 进阶方向

- 把 JSFuck 的 `+`/`!`/`[]` 语义编码成位向量约束，用 z3 从任意字符反推最短表达式，验证「给定 payload 的最小编码长度」是否可判定。
- 建立「编码器版本 × 运行时版本」兼容矩阵：同一段 JSFuck 在 Node 18/20/22 + `--frozen-intrinsics` 四种组合下逐条记录失败点，形成可查表。
- 研究 `selfDefending` 的绕过边界：把 `Function.prototype.toString` 换成代理返回原始文本，验证是否能让 obfuscator.io 的自校验失效。
- 复现 obfuscator.io 的 `seed` 参数：同一种子生成的数组旋转次数是否确定，若确定则可离线重建整个字符串表而不执行任何代码。
- 对控制流平坦化做自动化还原：用符号执行求出 `switch` 状态变量的取值序列，比较与手工 case 重排的等价性。
- 评估压缩率作为混淆强度指标：用 Brotli 压缩后体积 / 原文体积，检验它与「人工还原耗时」的相关性。
- 把 `charCodeAt` 逐字符校验类题接到 angr：先 AST 还原成 `if (a[i] === 0xNN)` 序列，再交给符号执行直接解。

## 参考来源

- JSFuck 官方站点（编码器/解码器与原理说明）：https://jsfuck.com/ （访问于 2026-12-13）
- aemkei/jsfuck 仓库（编码实现与测试用例）：https://github.com/aemkei/jsfuck （访问于 2026-12-13）
- jjencode 原版页面（Yosuke Hasegawa）：https://utf-8.jp/public/jjencode.html （访问于 2026-12-13）
- aaencode 原版页面：https://utf-8.jp/public/aaencode.html （访问于 2026-12-13）
- Node.js `vm` 模块文档（明确说明非安全边界）：https://nodejs.org/api/vm.html （访问于 2026-12-13）
- Babel 解析器文档（`@babel/parser` 选项与 AST 规范）：https://babeljs.io/docs/babel-parser （访问于 2026-12-13）
- js-beautify 仓库（格式化参数）：https://github.com/beautify-web/js-beautify （访问于 2026-12-13）
- webcrack 仓库（一站式 JS 去混淆）：https://github.com/j4k0xb/webcrack （访问于 2026-12-13）
