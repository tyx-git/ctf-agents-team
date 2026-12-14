---
title: CTF Web - 访问日志定向清理
categories: ["web"]
topics:
  - 访问日志
  - 日志完整性
  - 行级删除
  - 取证对抗
signals:
  - access.log 行号不连续或字节偏移出现跳跃
  - 文件 inode 变化但 mtime 只提前几分钟
  - logrotate 的 .1.gz 中仍保留被删请求
  - 同一时间段 WAF 日志有记录而源站访问日志缺失
  - 日志行数低于同周期基线但文件大小接近
  - 出现 sed/awk 临时文件残留或编辑器 swap 文件
  - 日志采集端 offset 与文件实际大小不一致
load_when: "需要清理或核查 Web 访问日志、判断日志是否被定向删改、设计日志完整性校验时加载"
---

# CTF Web - 访问日志定向清理

> **适用版本**：nginx 1.18+、Apache httpd 2.4+、Caddy 2.x、logrotate 3.x、systemd-journald（以版本窗口为准）
> **最后更新**：2026-12-14
> **覆盖**：访问日志存储语义、行级删除实现、副本面、统计连续性、检测与残留证据
> **参考**：nginx log 模块文档、Apache rotatelogs 文档、logrotate man page、RFC 5424
> **边界**：与 `knowledge/forensics-syslog-inode-truncation.md` 的分工：该文从取证侧讲截断痕迹，本文从攻击侧讲「按行定向清理」的取舍、副本面与残留矛盾。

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

1. **行号断号**：`awk '{print NR}'` 本身连续，但业务字段里的 request id 或时间戳出现跳跃，说明删除发生在字段层而非行层。
2. **inode 变化**：`ls -li access.log` 的 inode 与备份记录不一致，而 mtime 只比预期早几分钟，典型的 `sed -i`/`cp` 重写痕迹。
3. **ctime 晚于 mtime**：`stat` 显示 ctime 晚于 mtime，说明元数据被改过或文件被替换后 `touch -d` 回填。
4. **大小与行数不匹配**：同周期行数下降 30% 但文件大小几乎不变，可能是用等长字符串替换而非删除。
5. **轮转副本仍在**：`access.log.1.gz`、`access.log-20261213.gz` 中保留了被删请求，主文件干净但副本未处理。
6. **采集端 offset 落后**：Filebeat/Fluent Bit 的 registry 记录 offset 大于当前文件大小，说明文件被截断或替换。
7. **跨源不一致**：WAF/CDN 日志有某请求，源站 access.log 没有；或反过来，源站有而边缘没有。
8. **临时文件残留**：同目录出现 `access.log.bak`、`sedXXXXXX`、`.access.log.swp`，是行级编辑的直接产物。
9. **时间戳精度异常**：nginx `$time_local` 精确到秒，若大量行的时间戳被批量改写为整分钟，说明是脚本生成而非原始日志。
10. **字段分布突变**：某 UA 或路径在删除点前后突然消失，而流量总量没有对应下降。

## 核心知识点

### 访问日志的物理形态与追加语义

nginx/Apache 的访问日志默认以 `O_APPEND` 打开，写入是追加式的。关键性质：

- 每行是一条独立记录，行内字段由 `log_format` 决定，字段间分隔符可能是空格、制表符或 JSON。
- 文件有 inode、size、mtime、ctime、atime 五个元数据；`ctime` 无法被用户态直接设置，任何 `chmod`/`chown`/重命名/写操作都会更新它。
- `O_APPEND` 保证并发写不覆盖，但不保证顺序；多 worker 下同一秒内行序可能交错。
- 日志轮转通常由 logrotate 触发 `rename` + `USR1`，旧文件 inode 不变，新文件重新创建。

因此「删除某几行」不是简单的文本操作，而是在改变文件长度、inode 或 ctime，三者必留其一。

### 行级删除的三种实现与代价

| 实现 | 命令形态 | inode | ctime | 残留 |
| --- | --- | --- | --- | --- |
| 原地重写 | `sed -i '/pattern/d' access.log` | 变化（临时文件+rename） | 更新 | 临时文件、备份文件 |
| 过滤后覆盖 | `grep -v pattern access.log > tmp && cat tmp > access.log` | 不变 | 更新 | 文件大小突变、tmp 残留 |
| 逐行原地编辑 | `dd`/`perl -i` 按偏移改写 | 可能不变 | 更新 | 等长替换、校验和异常 |
| 截断到某偏移 | `truncate -s N access.log` | 不变 | 更新 | 尾部整段丢失、offset 不连续 |
| 替换整个文件 | `mv clean.log access.log` | 变化 | 更新 | 旧 inode 被删除、打开中的 fd 仍指向旧文件 |

`sed -i` 是最容易被发现的：它创建临时文件、写入、rename，inode 必变；`cat tmp > access.log` 保持 inode 但会改变 size 和 ctime，且如果 nginx 以 `O_APPEND` 打开，覆盖写与并发追加可能交错。

### 副本面清单

清理主文件只是第一步，以下位置通常还有副本：

- logrotate 归档：`access.log.1`、`access.log.2.gz`、按日期的 `access.log-YYYYMMDD.gz`。
- 压缩包内的行：`zgrep` 可检索，`zcat` 可还原。
- 反向代理/CDN：Cloudflare、Akamai、阿里云 CDN 的访问日志，通常独立存储。
- WAF：请求命中记录、拦截记录、自定义规则日志。
- 负载均衡：ALB/NLB/HAProxy 的 access log。
- 应用层：框架 middleware 记录的请求日志、错误日志中的 URL。
- 采集端：Filebeat registry、Fluent Bit buffer、SIEM 索引、对象存储归档。
- 系统层：journald（若服务 stdout 被采集）、auditd 的 `execve`/`openat` 记录。

**残留证据/检测点**：任一副本与主文件的请求集合做差集，缺失项即为清理目标；副本的时间戳与主文件轮转时间是否吻合。

### 日志保留策略与清理窗口

| 保留位置 | 默认周期 | 清理代价 | 检测难度 |
| --- | --- | --- | --- |
| 本地主文件 | 1 天 | 低 | 低（inode/ctime） |
| 本地轮转归档 | 7–30 天 | 中 | 中（zgrep 可查） |
| 远程 Syslog | 30–180 天 | 高 | 高（需逐台清理） |
| SIEM 索引 | 90–365 天 | 极高 | 极高（需 API 权限） |
| 对象存储归档 | 1–7 年 | 极高 | 极高（版本控制/对象锁） |
| CDN/WAF 控制台 | 7–90 天 | 中 | 中（平台侧独立） |

清理窗口应选在「本地已轮转、远端尚未聚合」的间隙；一旦进入 SIEM 或对象锁存储，删除成本远高于收益。工程上更现实的做法是减少产生，而不是事后删除。

### 时间与统计连续性

访问日志通常被用于流量统计、计费、安全审计。定向删除会破坏以下不变量：

- 每小时请求数应平滑，删除后某小时出现凹陷。
- 状态码分布应稳定，删除 200 记录会抬高 4xx/5xx 比例。
- 同一 session 的请求序列应连续，删除中间请求会造成 referer 链断裂。
- 字节数总量应与 CDN 计费、带宽监控对得上。
- 唯一 IP/UA 数应与 WAF 去重统计一致。

攻击者若只删「命中 shell 的那几行」，这些不变量仍可能被检测到，尤其是按小时聚合的监控。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入版本/时间 | 生效条件 | 2025–2026 现状 |
| --- | --- | --- | --- |
| `sed -i` 行删除 | GNU sed 4.x | 有写权限 | 可用，但 inode 必变 |
| `grep -v` 覆盖 | 任意 | 文件可写、无并发写 | 条件可用，易与追加写交错 |
| 日志级别调整 | 各框架 | 运行期可改配置 | 条件可用，需重启或 actuator |
| 容器日志驱动替换 | Docker 18.06+ | 可重建容器 | 条件可用，旧日志仍在 json-file |
| 关闭审计/采集 | 各平台 | 有管理权限 | 可用但高噪声，易触发告警 |
| 删除云端日志 | 各云厂商 | 有存储写权限 | 条件可用，对象锁/合规保留可阻止 |
| 时间戳回填 | `touch -d` | 有写权限 | 对 mtime 有效，ctime 无效 |

### 检测面：inode / ctime / offset 三角

| 检测点 | 命令 | 异常表现 |
| --- | --- | --- |
| inode 变化 | `ls -li access.log*` | 主文件 inode 与轮转记录不符 |
| ctime 晚于 mtime | `stat access.log` | 被 `touch` 回填过 |
| 文件大小与 offset | `stat -c %s` 对比 Filebeat registry | offset > size |
| 行数与字节 | `wc -l` 与 `wc -c` | 平均行长突变 |
| 副本差集 | `comm -13 <(sort main) <(zcat .1.gz | sort)` | 主文件缺行 |
| 小时聚合 | `awk` 按小时计数 | 某小时凹陷 |
| 临时文件 | `find . -name '*.bak' -o -name 'sed*'` | 编辑残留 |

**残留证据/检测点**：以上七项中任意两项同时异常，基本可判定为定向清理而非正常轮转。

## 攻击链与解题流程

### Step 1 —— 定位日志与采集链路

**目的**：确认访问日志路径、格式、轮转策略与采集端，避免只处理主文件。

```bash
nginx -T 2>/dev/null | egrep -n 'access_log|log_format'
ls -li /var/log/nginx/access.log*
cat /etc/logrotate.d/nginx
systemctl status filebeat fluent-bit 2>/dev/null | head -20
```

**失败分支**：容器内 nginx 的日志可能直接写 stdout，`/var/log/nginx` 为空；此时查 `docker inspect` 的 LogPath 与宿主机 json-file。

### Step 2 —— 建立基线快照

**目的**：记录清理前的 inode、大小、行数、小时分布，作为后续一致性校验的参照。

```bash
stat -c 'inode=%i size=%s mtime=%y ctime=%z' /var/log/nginx/access.log
wc -l /var/log/nginx/access.log
awk '{print substr($4,2,2)}' /var/log/nginx/access.log | sort | uniq -c
sha256sum /var/log/nginx/access.log
```

**失败分支**：若日志已轮转，基线应取当前文件与最近的 `.1.gz`；若文件被其他进程持有，`lsof` 确认写入者再操作。

### Step 3 —— 行级过滤（只对副本演练）

**目的**：验证过滤规则是否精确命中目标行，先在一份副本上执行，确认行数与内容变化。

```bash
cp /var/log/nginx/access.log /tmp/access.copy
grep -n 'shell.php' /tmp/access.copy | head
grep -v 'shell.php' /tmp/access.copy > /tmp/access.clean
wc -l /tmp/access.copy /tmp/access.clean
diff <(grep -v 'shell.php' /tmp/access.copy) /tmp/access.clean && echo "规则稳定"
```

**失败分支**：若目标请求被 URL 编码或多行日志拆分，`grep` 可能漏匹配；改用 `awk` 按字段解析，或先 `ngrep` 抓原始请求确认编码。

### Step 4 —— 处理副本与元数据

**目的**：确保主文件、归档、采集端三处一致，并评估元数据回填的极限。

```bash
for f in /var/log/nginx/access.log.*.gz; do
  echo "== $f"; zgrep -c 'shell.php' "$f" || true
done
touch -d '2026-12-13 03:00:00' /var/log/nginx/access.log
stat -c 'mtime=%y ctime=%z' /var/log/nginx/access.log
```

**失败分支**：`touch` 只能改 mtime/atime，ctime 会变成当前时间，无法回填；若检测方比对 ctime，方案必然暴露，应改用「不删而混淆」策略。

### Step 5 —— 一致性与残留验证

**目的**：从访问日志、WAF、CDN、采集端四个视角做差集，确认没有遗漏的副本。

```bash
# 以请求 id 或 (ip,time,path) 为键做差集（示例用 awk 提取三元组）
awk '{print $1"|"$4"|"$7}' /var/log/nginx/access.log | sort -u > /tmp/main.keys
zcat /var/log/nginx/access.log.1.gz | awk '{print $1"|"$4"|"$7}' | sort -u > /tmp/rot.keys
comm -13 /tmp/main.keys /tmp/rot.keys | head
```

**失败分支**：若 WAF 日志字段与源站不同（时间格式、URL 编码），先归一化再比对；否则差集全是噪声。

## 常见变体与绕过

1. **只删命中行**：保留统计连续性，最常用；检测看行号断号与小时分布。
2. **整段截断**：`truncate -s` 删掉尾部，简单但丢失量大，检测看文件大小骤降。
3. **等长替换**：把敏感路径替换为等长无害路径，行数与大小不变；检测看字段分布与哈希。
4. **时间戳平移**：把攻击时段的行改到其他时间，制造「时间线错位」；检测看与其他日志源的时间差。
5. **日志级别调高**：把 access log 关掉或只记 error，避免产生新记录；检测看配置 mtime 与日志中断点。
6. **轮转加速**：手动触发 logrotate 让旧日志进入归档，主文件「干净」；检测看轮转时间与配置不符。
7. **容器重建**：删除容器与 json-file 日志，重建后无历史；检测看容器 ID 变更与镜像拉取时间。
8. **云端生命周期**：利用对象存储生命周期规则提前删除；检测看 bucket 策略变更与删除事件。
9. **采集端过滤**：在 Filebeat/Fluent Bit 的 processors 里 drop 特定字段；检测看采集配置与 offset 跳跃。
10. **分布式清理**：多台后端各自只删本机日志，遗漏负载均衡日志；检测看 LB 与源站差集。

这十种做法的代价与可见度是一条单调曲线：越接近"行级精准删除"，日志本身越自然，但需要保持偏移与统计的行为越多；越接近"整段消失"，操作越简单，越容易被 filebeat offset、小时分布与文件大小三处同时抓到。

选择前先确认一件事：**这个环境会不会定期重建**。容器化环境里"重建一次"的成本极低，往往比在日志文件上做精细手术更划算；反过来，物理机上的日志一旦被动过，offset 与 filebeat 状态几乎是绕不开的证据。

另一个判断维度是"谁会来看"：只看访问趋势的运营不会发现缺几行，做取证比对的工程师会同时看 LB、源站与采集端三份，删一边反而制造了差集。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `stat` | 查看 inode/大小/时间 | 关注 ctime |
| `ls -li` | 对比 inode | 轮转前后 |
| `sed -i` | 行删除/替换 | 会换 inode |
| `grep -v` | 过滤保留 | 配合临时文件 |
| `awk` | 字段级解析 | 处理自定义 log_format |
| `zgrep` | 检索压缩归档 | `.gz` 副本 |
| `logrotate -f` | 强制轮转 | 改变文件生命周期 |
| `lsof` | 查看写入进程 | 确认 fd 持有者 |
| Filebeat registry | 采集 offset | `/var/lib/filebeat/registry` |
| Fluent Bit | 日志采集 | 配置 processors |
| `journalctl` | 系统日志 | `-u nginx` |
| Python 脚本 | 差集与缺口分析 | 只读，见下 |

```python
# read-only: 分析一份访问日志副本的行号/时间/字段连续性，不修改任何文件
import re
import sys
from collections import Counter

path = sys.argv[1] if len(sys.argv) > 1 else "access.copy"
hours = Counter()
prev = None
gaps = []
with open(path, encoding="utf-8", errors="replace") as f:
    for lineno, line in enumerate(f, 1):
        m = re.search(r"\[(\d{2})/\w{3}/\d{4}:(\d{2}):", line)
        if not m:
            gaps.append((lineno, "unparsed"))
            continue
        hour = m.group(2)
        hours[hour] += 1
        if prev is not None and hour != prev and abs(int(hour) - int(prev)) > 1:
            gaps.append((lineno, f"{prev}->{hour}"))
        prev = hour
print("hours:", dict(sorted(hours.items())))
print("gaps:", gaps[:20])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 只处理主文件 | 归档里仍有记录 | `zgrep` 全部 `.gz` |
| 忽略 ctime | 以为 `touch` 能伪装 | `stat` 看 ctime |
| 覆盖写与追加写交错 | 文件出现半行/乱码 | 检查最后一行是否完整 |
| 忘记采集端 offset | 采集器重复或丢行 | 对比 registry 与文件大小 |
| 忽略时区 | 差集全是噪声 | 统一转 UTC 再比对 |
| 删除导致统计告警 | 小时分布凹陷 | 看监控面板与计费 |
| 容器日志未处理 | 宿主机 json-file 仍在 | `docker inspect` LogPath |

## 进阶方向

- 日志完整性：用哈希链/签名（如 RFC 6962 风格）让删除可被证明。
- 集中采集：将日志实时推送到不可变存储（对象锁、WORM），本地删除无效。
- 差分审计：定期对主文件与归档做集合差，自动发现缺口。
- 取证视角：inode/ctime/offset 三角是最稳定的三条证据，优先级高于内容分析。
- 合规：金融、医疗等行业对日志保留有法定期限，删除行为本身可能违规。

## 参考来源

- [nginx ngx_http_log_module](https://nginx.org/en/docs/http/ngx_http_log_module.html)（访问于 2026-12-14）
- [Apache rotatelogs](https://httpd.apache.org/docs/2.4/programs/rotatelogs.html)（访问于 2026-12-14）
- [logrotate man page](https://linux.die.net/man/8/logrotate)（访问于 2026-12-14）
- [RFC 5424 Syslog](https://www.rfc-editor.org/rfc/rfc5424)（访问于 2026-12-14）
- [Filebeat registry 文档](https://www.elastic.co/guide/en/beats/filebeat/current/configuration-filebeat-options.html)（访问于 2026-12-14）
- [Fluent Bit processors](https://docs.fluentbit.io/manual/pipeline/processors)（访问于 2026-12-14）
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)（访问于 2026-12-14）
