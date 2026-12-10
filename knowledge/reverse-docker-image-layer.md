---
title: "CTF Reverse - 容器镜像层：manifest、diff 与隐藏文件"
categories: ["reverse"]
topics:
  - "OCI/Docker manifest 与 config 的 digest 链"
  - "layer tar 的白化文件（.wh.）与删除语义"
  - "多架构 manifest list 与 platform 选择"
  - "镜像历史（history）与构建命令泄漏"
  - "从镜像到运行环境：entrypoint、环境变量与挂载"
signals:
  - "目录里有 manifest.json、oci-layout 或 index.json"
  - "layer 里出现 .wh..wh..opq 或 .wh.<name> 条目"
  - "题目要求找到被删除的凭据或后门"
  - "镜像只有 1 层但 history 有 20 条以上记录"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 容器镜像层：manifest、diff 与隐藏文件

> **适用版本**：Docker Engine 24–27、containerd 1.7+、OCI image-spec 1.1、skopeo 1.17+、umoci 0.4.7+
> **最后更新**：2026-12-10
> **覆盖**：manifest/config 字段分工、digest 与 diff_id 的区别、layer tar 头字段、白化文件语义、多架构 index、history 泄漏、运行环境还原
> **参考**：OCI image-spec、OCI distribution-spec、GNU tar 手册、Docker 存储驱动文档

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

镜像类 reverse 题交给你的不是一个可执行文件，而是一串只读层。第一件事永远是**定型载体**：归档是从哪来的，决定了后面读元数据还是读 blob。

先花三十秒跑完下面三条，基本就能判断入口：

```bash
tar tf image.tar | head -20                     # 有 manifest.json 还是 oci-layout
jq -r '.[0].Config, (.[0].Layers[])' manifest.json
jq -r '.rootfs.diff_ids|length, (.history|length)' <config>.json
```

**信号：顶层是 `manifest.json` 数组** —— 这是 `docker save` 归档，`Layers[]` 给的是 `layer.tar` 相对路径，可以原地逐层展开，不需要任何额外工具。

**信号：目录里有 `oci-layout` 与 `index.json`** —— 这是 OCI layout，所有内容在 `blobs/sha256/<hex>` 下，必须先按 digest 找到 blob 才能拿到层，顺序不能跳。

**信号：只给 registry 地址与 tag** —— 说明考的是 distribution 协议手工拉取，重点在 `Accept` 头、tag→digest 的解析与鉴权跳转（401 带 `WWW-Authenticate`）。

**信号：层里出现 `.wh..wh..opq` 或 `.wh.<name>`** —— 这是删除语义的物证，被遮住的本体仍在更早的层，按层序反查即可拿到原件，不要相信末态 `ls`。

**信号：镜像只有 1 层但 history 有 20 条以上记录** —— 被 squash 过，或由 BuildKit 合并导出；层里已看不到中间态，只剩 `created_by` 这一条线索，务必先读 config 再解包。

**判读：题目要求找"被删除的凭据或后门"** —— 九成不是让你做文件恢复，而是让你读懂白化语义后按层序重放；直接全量 `tar xf` 会把证据覆盖掉。

## 核心知识点

### 1. manifest 与 config 的字段分工

OCI 镜像的元数据分三层：tag 指向 manifest，manifest 指向 config 与各层 blob，config 才描述运行时。

- **manifest** 只做指针：`schemaVersion: 2`、`config{mediaType,digest,size}`、`layers[]{mediaType,digest,size}`。`layers` 按**底→顶**排列，数组顺序就是应用顺序。
- **config** 才是镜像本体：`architecture`、`os`、`config{Env,Cmd,Entrypoint,WorkingDir,Volumes,Labels}`、`rootfs.diff_ids[]`、`history[]`。
- **index / manifest list** 在更上一层，负责 `tag → 平台 manifest digest` 的映射；在 OCI layout 里它就是 `index.json`。

一个最小 manifest 长这样（`size` 用真实量级，省略不影响读法）：

```json
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
             "digest": "sha256:9f1c…", "size": 6412},
  "layers": [
    {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
     "digest": "sha256:a13e…", "size": 3145728}
  ]
}
```

`rootfs.diff_ids` 与 `layers[]` 是两条独立链：前者是解压后 tar 的摘要，后者是压缩 blob 的摘要，长度通常相等但含义完全不同。`history[]` 因带 `empty_layer`，条数一般多于层数，对齐时先过滤再倒序配。

Docker 的 image ID 就是 config digest，显示时去掉前缀取前 12 位；`repo@sha256:…` 里的摘要则是 manifest 的。两者混用，后面所有校验都会对不上。

### 2. digest 链算的是哪一段字节

digest 是**blob 原始字节**的 sha256，没有任何规范化：JSON 少一个空格、键换一次序，摘要就变，所以连 manifest 本身也是一个 blob、也有自己的 digest。

- **layer digest**：压缩后的 `.tar.gz`/`.tar.zst` 字节，写在 manifest 的 `layers[].digest`，也是 registry 里 blob 的路径。
- **diff_id**：`gunzip` 之后的 tar 字节，写在 config 的 `rootfs.diff_ids[]`。
- **manifest digest**：manifest JSON 的字节，写在 index 或 manifest list 的条目里。

三条都能单独验，且必须逐字节验，别只看工具输出：

```bash
sha256sum layer.tar.gz                   # == manifest.layers[i].digest
gunzip -c layer.tar.gz | sha256sum       # == config.rootfs.diff_ids[i]
sha256sum manifest.json                  # == index 里指向它的 digest
```

这套链的价值在于**篡改定位**：只换层不改 config，`diff_id` 先崩；只改 config，manifest digest 崩；连 manifest 一起重打包，上层 index 崩。所以题目给出的"官方 digest"与实际不符，往往说明镜像被手工重打过，沿着崩掉的那一环就能指出改的是哪一层。

注意 `docker save` 与 `docker load` 默认**不做**完整性校验（新版只给提示），拿到 tar 后自己重算一遍是唯一可靠的做法。

### 3. layer tar 的头字段与白化语义

每一层是一个普通 tar 流，按 512 字节块切分：512 字节头 + 内容按 512 对齐填充 + 结尾两个全零块。头是 512 字节定长结构，关键字段：

`name`（文件名，最长 100 字节）、`mode`（八进制权限）、`uid`/`gid`、`size`、`mtime`、`chksum`（校验和）、`typeflag`（类型）、`magic` 与 `version`（`ustar\0` + `00`）、`prefix`（路径前缀）。`chksum` 计算时把该字段本身当 8 个空格参与求和，结果写成 6 位八进制 + NUL + 空格。

`typeflag` 决定条目种类：`0`/`\0` 普通文件、`5` 目录、`1` 硬链接、`2` 符号链接、`3`/`4` 字符/块设备、`6` FIFO、`x`/`g` PAX 扩展头、`L`/`K` GNU 长名。路径超过 100 字节走 PAX `x` 头或 GNU `L`，`size` 超过 8 GiB 走 base-256 编码（最高位置 1）。

白化文件是空的普通文件，只有两种：

- `.wh.<name>`：遮住更低层同目录下的 `<name>`，文件或目录都适用。
- `.wh..wh..opq`：放在目录 X 内部，表示 X 对下层"不透明"，下层 X 里的所有内容都不再出现。

语义上只对**更低层**生效，同一层里文件与其白化不会共存。重放顺序固定为底→顶，每层先处理白化、再落地普通条目，硬链接按 `linkname` 指向已落地路径解析：

```python
for layer in layers:                    # 底 → 顶
    for e in tar(layer):
        b = basename(e.name)
        if b == ".wh..wh..opq":         # 目录不透明：清空该目录的下层内容
            hide_lower(dirname(e.name))
        elif b.startswith(".wh."):      # 单文件白化：遮住下层同名条目
            hide_lower(join(dirname(e.name), b[4:]))
        else:
            write(e)                    # 同层条目直接落地
```

理解这一层，才能解释一个常见矛盾：末态里文件"不存在"，但某一层的 tar 里明明有它，而且内容完整。

### 4. 多架构 index 与 platform 选择

一个 tag 可以指向 manifest list（Docker）或 image index（OCI），它是**一层转发**，本身不含层。两种 mediaType 分别是 `application/vnd.docker.distribution.manifest.list.v2+json` 与 `application/vnd.oci.image.index.v1+json`。

index 的 `manifests[]` 每项带 `platform{architecture, os, variant}`，`architecture` 常见 `amd64`/`arm64`/`386`，`variant` 用于 `arm/v7` 这类细分。客户端默认按当前宿主平台自动选，所以 `docker pull` 在 x86 上永远拿不到 arm64 那份。

自 2023 年起，index 里还混有 attestation 条目，特征为 `platform: {architecture: "unknown", os: "unknown"}` 且带 `vnd.docker.reference.type: attestation-manifest` 注解。统计平台时必须先过滤，否则会把签名清单当成镜像去解。

- 看全部平台：`docker manifest inspect` 或 `crane manifest` 直接打印 index 原文。
- 强制指定：`docker pull --platform linux/arm64`；批量拉全：`skopeo copy --all`。
- 拿到层后 `file`/`readelf -h` 确认 ELF 机器类型，别靠目录名猜。

一旦选定平台再 `docker save`，归档里就已经固化成单平台，后续 `docker inspect` 再也看不到 index 的其它成员。想留证据，必须在一开始就把 index 原文存下来，否则事后无法证明"原本还有另一份"。

反过来，tag 直接指向单平台 manifest 时 `docker manifest inspect` 会报错，但这不等于多架构不存在，`skopeo inspect --raw` 与 `crane manifest` 仍能拿到原始 JSON，以它们为准。

多架构对 reverse 的意义在于：**同一个 tag 的两份镜像可以是完全不同的实现**。构建脚本常按 `TARGETARCH` 分支装不同的二进制，amd64 版被 strip 过或只是壳，arm64 版才是完整逻辑；反过来也有"flag 只写进某一个平台层"的题。拉错平台，后面所有静态分析都是白做。

另外要分清三级 digest：tag 的 digest 是 index 的，index 里每个条目的 digest 是平台 manifest 的，manifest 里才是 config 与层的。报告里写错一级，验证就会对不上。

### 5. history 与构建命令泄漏

config 的 `history[]` 是构建过程的逐条日志，字段为 `created`、`created_by`、`author`、`comment`、`empty_layer`。`created_by` 有三种典型形态：

- `RUN /bin/sh -c apt-get install -y … # buildkit`：BuildKit 风格，命令原文保留。
- `COPY dir:8f2c… in /app`：只留内容摘要与目标路径，文件名被摘要替代。
- `/bin/sh -c #(nop)  ENV DB_PASS=hunter2`：经典 builder 的元数据指令，`#(nop)` 表示未真正执行。

`empty_layer: true` 的条目不产生层，`ENV`/`CMD`/`LABEL`/`WORKDIR`/`ENTRYPOINT` 都属于这类，所以"history 条数 > 层数"是正常现象，不是镜像损坏。

泄漏点集中在几处：`ARG` 的取值会原样进 `created_by`；`RUN curl -u user:pass` 的凭据在命令行里；`RUN --mount=type=secret` 虽然不把密钥写进层，但 secret 的挂载路径与后续使用命令仍留在日志里；squash 之后层只剩一层，history 却完整保留，这是最容易漏看的一处。

```bash
jq -r '.history[] | "\(.empty_layer) \(.created) \(.created_by)"' config.json
# 只保留真正产生层的步骤，再从 rm/mv 里定位被删文件
jq -r '.history[] | select(.empty_layer != true) | .created_by' config.json \
  | grep -nE 'rm |mv |curl|wget|ARG|secret'
```

看到 `RUN rm -rf /opt/flag` 这类记录，就等于拿到了"下一层必有白化"的提示，直接跳到对应层找 `.wh.` 条目，比全量 grep 快得多。

### 6. 从 config 到运行环境

镜像里的文件只是素材，真正决定行为的是 config 里的 `Entrypoint`、`Cmd`、`Env`、`WorkingDir`、`Volumes`。

- **Entrypoint + Cmd 拼接**：两者都是数组（exec 形式）时直接拼成 argv；是字符串（shell 形式）时会被包成 `/bin/sh -c "<str>"`，此时 `/proc/1/cmdline` 里看到的是 sh 而不是目标程序。
- **`--entrypoint` 只替换 Entrypoint**，原来的 `Cmd` 会原样作为参数传进去。想进容器拿 shell，用 `--entrypoint sh` 且不要再追加参数，否则 sh 会去执行 `Cmd`。
- **`Env` 是最终值**，history 里更早的 `ENV` 可能已被覆盖；运行时以 config 的 `Env` 为准，history 只用来找痕迹。
- **`WorkingDir`** 决定相对路径解析，镜像内的脚本常写相对路径，复现时不在同一目录就会读错文件。
- **`Volumes`** 声明的路径在运行时是匿名卷，构建期往这里写的内容可能不进最终层（行为随 builder 版本而异，**未逐版本验证**），发现"文件凭空消失"先查这个字段。
- **`Labels`/`ExposedPorts`/`Healthcheck`** 常残留构建 commit、内网地址、探活脚本路径，是拿旁证的好地方。
- **`User`** 决定运行身份：以非 root 启动时，层里仅 root 可读的文件在容器内会报权限错误，用 `--user 0` 起一次即可区分"文件不存在"与"读不到"。
- **`docker inspect` 的 `.Config` 与镜像 config 同源**，`docker run --env` 的覆盖只作用于容器，排查镜像本身时必须看镜像而不是容器。

复现时先对照这三项再决定要不要起容器，一条命令就够：`docker run --rm -it --entrypoint sh img -c 'env; pwd; cat /proc/1/cmdline'`，输出与 config 对不上就以命令行为准，因为 shell 形式会把整串重新包进 `sh -c`。

## 攻击链与解题流程

### Step 1：定型载体并展开归档

**目的**：确认手上是 `docker save` 归档、OCI layout 还是 registry 地址，选错入口会白解一遍。
**命令**：`file image.tar`；`tar tf image.tar | head -20`；`skopeo inspect --raw docker://$REG/$REPO:$TAG > m.json`
**失败分支**：`tar` 报不是归档 → 可能被 gzip/zstd 套了一层，`file` 看过再 `zstd -d`；见到 `oci-layout` → 改走 `skopeo copy oci:dir:tag oci:out:tag` 或直接读 `blobs/`。

### Step 2：先读 config，把目标定位到具体层

**目的**：用 `Env`、`history`、`WorkingDir` 推断目标文件名与大致层号，避免动辄几 GB 的全量解包。
**命令**：`jq -r '.config.Env[], .config.Cmd[], .history[].created_by' config.json | grep -inE 'pass|token|secret|flag|rm '`
**失败分支**：config blob 缺失或被截断 → 用 manifest 的 `layers` 数量反推，缺的那份从 registry 重新按 digest 拉；`history` 为空 → 是 `docker export` 的容器快照，不是镜像，转去读 rootfs。

### Step 3：按层序重放，兼顾末态与被删原件

**目的**：得到一份可用的 rootfs，同时把被白化遮住的原件也留下来。
**命令**：逐层 `tar tvf` 记录 `.wh.` 清单，再按底→顶解到同一目录；解包统一加 `--numeric-owner --xattrs`，保留 uid/gid 与 `security.capability`。
**失败分支**：`tar` 报长文件名错误 → 换 `bsdtar`；层是 zstd 或未压缩 → 按 `mediaType` 选解压器；单层超过磁盘余量 → 只解目标路径，用 `tar -x --wildcards '*/flag*'` 定向取。

### Step 4：从历史与末态里收凭据和后门

**目的**：把 flag、密钥、构建参数、被植入的二进制全部捞出来。
**命令**：`grep -rIna 'flag{' rootfs/`；`getcap -r rootfs/ 2>/dev/null`；对 history 里 `rm` 过的路径回上一层 `tar tvf | grep`；对可疑 `.so` 做 `readelf -d` 与 `strings`。
**失败分支**：全盘无 flag → 回到 index 层怀疑 platform 选错，或镜像本身只是个 loader、真内容在运行时拉取；`grep` 太慢 → 先 `find -newer` 按 `history.created` 收窄时间窗。

### Step 5：复现运行环境做交叉验证

**目的**：确认从层里读到的 `Env`、路径、参数与真实运行时一致，别把构建期中间态当答案。
**命令**：`docker run --rm -it --entrypoint sh img -c 'env; pwd; ls -la'`；无 docker 时用 `proot -r rootfs -0 /bin/sh`，架构不符加 `qemu-user-static`。
**失败分支**：`exec format error` → 镜像与宿主架构不同，`qemu-aarch64-static` 注册后重试；容器起不来 → 直接静态看 `Entrypoint` 指向的脚本，多数题的答案在脚本里而不在运行结果里。

## 常见变体与绕过

**1. squash 成单层**：层数只有 1、history 却有 20 条以上，tar 里再也看不到中间态。应对：放弃按层找差异，直接读 `created_by`，所有构建命令都在那里。

**2. 只给 registry 不给归档**：需要手工走 distribution v2。应对：先打 `/v2/` 拿 401 与鉴权头，再 `Accept` 上 manifest 的 mediaType；`Accept` 不全时服务端会退化成 schema v1，字段名完全不同。

**3. 白化条目被"洗掉"**：作者删掉了 tar 里的 `.wh.` 条目，只留末态文件，末态看似正常但原件也一起丢了。应对：从 history 的 `rm` 反推原路径，回更早的层按路径取；层数对不上就是被洗过的信号。

**4. 用符号链接藏文件**：`ln -s /flag /usr/share/doc/x`，`ls` 只看到链接、`grep -r` 也不会跟。应对：`find -type l -exec readlink -f {} \;` 单独列链接目标，再判断目标是否在镜像内。

**5. 文件名伪装**：白化前缀被写成全角点或插入零宽字符，工具不识别成删除，反而把 `.wh.flag` 当普通空文件解出来。应对：`find . -name '.*'` 全列隐藏项，比对层内条目名与末态名，差异处就是人工痕迹。

**6. 多架构双实现**：同 tag 的 amd64/arm64 是两套代码，反错目标会得出"没有 flag"的结论。应对：先 `docker manifest inspect` 看 platform 列表，再决定反哪份；两套都拉下来做 `file` 对比成本很低。

**7. 层被重打包**：digest 与官方值不符但 tar 能正常解开，说明有人改过。应对：自己重算三条摘要，崩在哪一环就说明改的是哪一层，通常后门就加在被改的那层。

## 工具与脚本模板

    - `skopeo`：`inspect --raw` 看原始 manifest/index，`copy --all` 拉全平台
    - `crane`：`manifest`/`config`/`blob` 单点取用，不落地整镜像
    - `umoci`：OCI layout 与 rootfs 互转，`unpack --rootless` 保留权限
    - `dive`：`--ci` 分层可视化，快速看出哪层体积异常、哪层被白化
    - `jq`：抽出 digest 链、`Env`、`history`，几乎所有定位都靠它
    - `bsdtar`：`--xattrs --numeric-owner` 保真解包，长名与 PAX 头兼容最好
    - `zstd`/`gzip`：按 `mediaType` 选解压器，层不一定是 gzip
    - `readelf`/`file`：确认层内二进制架构与是否被 strip
    - `getcap`/`getfattr`：恢复 `security.capability` 后找特权文件
    - `diffoscope`：两层解包结果做结构化对比，定位被替换的二进制

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 解包后找不到 flag，history 里却有 `rm -rf` | 末层白化遮住了下层原件 | 逐层 `tar tf` 找 `.wh.<name>`，回上一层按原路径取 |
| 解出的文件全是 0 字节或直接报错 | 层是 zstd/未压缩，按 gzip 硬解 | 读 `layers[].mediaType` 选解压器，`zstd -d` 后再 `tar` |
| `diff_ids` 数量与 `layers` 数量不等 | 把 `empty_layer` 的 history 也算进了层 | 过滤 `empty_layer: true` 后再与层数组逐一对齐 |
| 镜像里没有目标文件，但题目说在里面 | 拉错 platform，或拉到 attestation 条目 | `docker manifest inspect` 核对 `platform`，过滤 `unknown/unknown` |
| 解包后 SUID 与 capability 全没了 | tar 未保留权限与 xattr | 重解加 `--numeric-owner --xattrs`，再用 `getcap -r` 复查 |
| `Env` 与 Dockerfile 里写的不一致 | 后续 `ENV` 或 `docker commit -c` 覆盖了旧值 | 以 config 的 `Env` 为运行时真相，history 只当痕迹 |

**验证要点**

- 三条摘要必须各自重算一次：层 blob、解压后 tar、manifest 自身，任何一条对不上都要先解释清楚再往下做。
- 层数与 `diff_ids` 长度必须相等；与 `history` 条数的差值应恰好等于 `empty_layer` 的个数。
- 判断"文件真被删了"之前，先在更早的层里按路径 `tar tvf` 确认原件存在，再用 `cat` 取出内容比对哈希。
- 用 `docker load` + `docker inspect` 与直接解析 config 的结果交叉比对，确认 `Env`/`Entrypoint` 完全一致。
- 白化验证：末态 `ls` 不见、下层 tar 可见，且该层确有 `.wh.` 条目，三者齐备才算是白化而不是漏解。

## 进阶方向

- **镜像签名与来源验证**：cosign/in-toto 与 OCI referrers，判断某层是否在签名后被二次替换。
- **层内二进制差分**：对相邻两层的同名 `.so` 做逐字节 diff，定位后门注入点，比全量反编译高效得多。
- **构建时间线重建**：用 `history.created` 对齐层 `mtime`，还原"哪一步装了什么"，在纯配置泄漏题里很吃香。
- **可复现构建**：`SOURCE_DATE_EPOCH` 与固定 uid/gid 能让同源镜像 digest 稳定，反过来可用 digest 比对证明供应链未变。
- **containerd 快照取证**：`content store` 与 snapshotter 的落盘结构与 layer tar 不同，需按 `chainid` 重新串层。
- **SBOM 与 attestation 解析**：index 里的 attestation 条目往往带完整依赖清单，找漏洞与找隐藏组件都靠它。

## 参考来源

1. OCI Image Format Specification（layer 白化语义、manifest 与 index 定义）
2. OCI Distribution Specification（registry v2、digest 与 blob 校验）
3. Docker 官方文档：存储驱动与 overlay2、`docker save`/`load` 归档格式
4. GNU tar 手册（ustar 头字段、PAX 扩展头、长文件名与 base-256 编码）
5. POSIX.1-2017 中 pax 互换格式（ustar 与扩展头的正式定义）
6. containerd 项目文档（content store、snapshotter 与镜像解包流程）