---
title: CTF Misc - 容器镜像与层取证：OCI/Docker Image 解剖
categories: ["misc"]
topics:
  - OCI 与 Docker 镜像布局（manifest/config/blobs）
  - diff_ids 与压缩层摘要的对应关系
  - registry v2 API 手工拉取镜像
  - overlay2 白障文件与删除语义
  - 镜像历史与构建参数泄漏
signals:
  - oci
  - docker
  - image
  - layer
  - manifest
  - overlay2
  - skopeo
  - whiteout
load_when: 题目给 image tar、oci 目录、registry 地址或 /var/lib/docker 快照，要从层里找 flag 或被删文件。
---

# CTF Misc - 容器镜像与层取证：OCI/Docker Image 解剖

> **适用版本**: skopeo 1.17+，umoci 0.4.7+，dive 0.13+，crane 0.20+，Docker Engine 27+，OCI image-spec 1.1
> **最后更新**: 2026-12-04
> **覆盖**: OCI layout、`rootfs.diff_ids`、registry v2 拉取、overlay2 白障、`history` 泄漏、从层恢复被删文件
> **参考**: OCI image-spec、distribution-spec、skopeo、dive、umoci、go-containerregistry、Docker overlay2 文档

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [OCI 镜像布局与 blob 寻址](#oci-镜像布局与-blob-寻址)
  - [manifest 与 config：diff_ids 是关键](#manifest-与-configdiff_ids-是关键)
  - [registry v2 手工拉取](#registry-v2-手工拉取)
  - [overlay2 磁盘布局与白障文件](#overlay2-磁盘布局与白障文件)
  - [镜像历史泄漏与 deleted 恢复](#镜像历史泄漏与-deleted-恢复)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

判断载体类型：`docker save` tar、`oci:` 目录、registry 地址、宿主 `/var/lib/docker` 快照。字段同名但结构不同，先定型再展开。

第一信号：

- 顶层有 `oci-layout` + `index.json` + `blobs/sha256/` —— OCI layout（`skopeo copy … oci:dir:tag` 或 `crane pull --format=oci`）。
- 顶层有 `manifest.json` + `repositories` + `<64hex>/layer.tar` 或 `<64hex>.tar` —— `docker save` 归档。
- 题干给 `registry.example.com:5000/app:1.0` 与账号密码 —— 走 registry v2 API。
- 给的是 `/var/lib/docker` 目录树 —— 宿主快照，看 `image/overlay2/imagedb` 与 `overlay2/`。
- 大量 `sha256:` 目录名，且文件无扩展名 —— 内容寻址存储，全部是 blob。

五分钟检查清单：

```bash
tar tf image.tar | head -40                      # 判断 docker save 还是 oci
file image.tar; xxd -l 32 image.tar
ls -la; cat oci-layout index.json 2>/dev/null | head -40
jq -r '.[0] | .Config, (.Layers[])' manifest.json 2>/dev/null
jq -r '.rootfs.diff_ids[]' "$(jq -r '.[0].Config' manifest.json)" 2>/dev/null
skopeo --version; dive --version; crane version
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| 有 `oci-layout` 与 `index.json` | OCI image layout | `skopeo copy oci:dir:tag oci:out:tag` 或直接读 blob |
| 有 `manifest.json` 数组 | `docker save` 归档 | 逐层 `tar tf` 并读 config 的 `history` |
| `manifest.json` 里 `Layers` 指向 `<hex>/layer.tar` | 旧版层目录格式 | 文件名是 legacy layerID，非 diff_id |
| 只有 `blobs/sha256/*` | 纯 CAS，无标签 | 从 `index.json` 的 digest 反查 |
| 层里有 `.wh.` 前缀文件 | 删除标记（白障） | 去下层找原文件 |
| `history.created_by` 有 `ENV`/`curl -u` | 凭据泄漏 | 直接读，无需还原层 |
| `/var/lib/docker/overlay2/l/` 软链 | 宿主 overlay2 | 顺 `link`/`lower` 文件还原层级 |

## 核心知识点

### OCI 镜像布局与 blob 寻址

OCI layout = 目录 + blob 库：`oci-layout` 固定 `{"imageLayoutVersion":"1.0.0"}`；`index.json` 的 `manifests[]` 含 `mediaType`/`digest`/`size`；`blobs/sha256/<hex>` 存内容。

| 用途 | OCI | Docker |
|---|---|---|
| 单镜像 manifest | `application/vnd.oci.image.manifest.v1+json` | `application/vnd.docker.distribution.manifest.v2+json` |
| 多架构索引 | `application/vnd.oci.image.index.v1+json` | `application/vnd.docker.distribution.manifest.list.v2+json` |
| config | `application/vnd.oci.image.config.v1+json` | `application/vnd.docker.container.image.v1+json` |
| 层 | `application/vnd.oci.image.layer.v1.tar+gzip` | `application/vnd.docker.image.rootfs.diff.tar.gzip` |

多架构 `index.json` 指向 image index 再指向各平台 manifest；先 `jq '.manifests[].platform'` 挑 amd64，否则拿到 arm64 空壳。

### manifest 与 config：diff_ids 是关键

`docker save` 的 `manifest.json` 是数组，每项 `{"Config": "<hex>.json", "RepoTags": [...], "Layers": ["<hex>/layer.tar", ...]}`：

```json
{
  "architecture": "amd64", "os": "linux",
  "config": {"Env": ["PATH=…", "DB_PASS=hunter2"], "Cmd": ["/bin/sh"]},
  "rootfs": {"type": "layers", "diff_ids": ["sha256:111…", "sha256:222…"]},
  "history": [
    {"created": "2026-11-01T10:00:00Z", "created_by": "ADD file:abc in / ", "empty_layer": true},
    {"created": "2026-11-01T10:00:05Z", "created_by": "/bin/sh -c #(nop)  ENV DB_PASS=hunter2"}
  ]
}
```

两个摘要必须分清：

| 摘要 | 计算对象 | 出现位置 |
|---|---|---|
| layer digest（压缩摘要） | 压缩后的 blob 字节 | manifest 的 `layers[].digest`、registry blob 路径 |
| diff_id（未压缩摘要） | 解压后 tar 的字节 | config 的 `rootfs.diff_ids[]` |

验证：`gunzip -c layer.tar.gz | sha256sum` 应等于 `diff_ids[i]`，`sha256sum layer.tar.gz` 应等于 `layers[i].digest`。

`history` 与 `diff_ids` 数量常不一致：`empty_layer: true` 的条目（`ENV`/`CMD`）不产生层，对齐先过滤再倒序配。**flag 常只在 `created_by` 里**。

### registry v2 手工拉取

没装 skopeo 就用 curl 三跳拿全套，断网靶场必备：

```bash
REG=registry.example.com:5000; REPO=app; TAG=1.0
curl -s https://$REG/v2/                                  # 401 带 WWW-Authenticate 说明需要 token
TOKEN=$(curl -s "https://auth.example.com/token?service=$REG&scope=repository:$REPO:pull" \
        | jq -r .token)
curl -s -H "Authorization: Bearer $TOKEN" \
     -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
     "https://$REG/v2/$REPO/manifests/$TAG" -o manifest.json
jq -r '.config.digest, (.layers[].digest)' manifest.json
curl -sL -H "Authorization: Bearer $TOKEN" \
     "https://$REG/v2/$REPO/blobs/sha256:cccc…" -o layer.tar.gz
```

要点：`ref` 可为 tag 或 digest；`Docker-Content-Digest` 是规范摘要；`Accept` 不全则拿 v1 schema。另有 `/tags/list`、`/referrers/<digest>`，错误码区分权限与不存在。

### overlay2 磁盘布局与白障文件

`overlay2/<64hex>/` 每层一目录：`diff`（本层内容）、`link`（短名）、`lower`（父层短名）、`merged`/`work`（仅容器层）；`overlay2/l/` 是短名软链。

镜像层与容器层共用这套目录，区别是镜像层只读、容器层是 `upperdir`。**关键取证语义**：

| 操作 | upperdir 里留下的痕迹 | 含义 |
|---|---|---|
| 删除文件 `foo` | 同目录出现 `.wh.foo` 白障文件（char 设备 0/0） | `foo` 在 lowerdir 仍在，视图里被遮住 |
| 删除目录 `dir` | `dir/` 变成不透明目录，带 `.wh..wh..opq` | lowerdir 的整个 `dir` 被遮 |
| 首次写文件 | `copy_up`：整文件复制到 upperdir | 原文件仍在下层 |
| 修改后未删 | upperdir 同路径一份新副本 | 可对比上下层差异找改动 |

白障只让 overlayfs 返回 ENOENT，文件本体仍在更下层的 `diff` 里，`find` 即得。

元数据不在 overlay2 里：`imagedb/content/sha256/<config digest>` 存 config，`repositories.json` 存 tag→digest，`layerdb/sha256/<chainid>/` 的 `diff`/`parent`/`cache-id` 是桥。

### 镜像历史泄漏与 deleted 恢复

`docker history --no-trunc` 输出完整 `created_by`，Dockerfile 每条指令都会留痕：

```bash
docker history --no-trunc --format '{{.CreatedBy}}' app:1.0 | grep -iE 'pass|token|secret|curl|wget'
docker inspect -f '{{json .Config.Env}}' app:1.0
```

典型泄漏：`ENV PASSWORD=…`、`ARG SECRET` 后再 `RUN`、`RUN curl -u user:pass`、`.netrc`/`id_rsa` 被 `COPY`。「删除」类只留白障，**原文件仍在上一层**。

恢复被删文件：按旧→新列层，逐层 `tar tvf`；见到 `.wh.<name>` 说明这层删了它，去更早的层取本体：

```bash
i=0; for l in $(jq -r '.[0].Layers[]' manifest.json); do
  echo "== layer $i $l"; tar tf "$l" | grep -E '(^|/)\.wh\.|flag|secret|\.netrc' ; i=$((i+1))
done
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（OCI image-spec、distribution-spec 定义的 blob 布局与摘要关系）｜L2 实现/库层（skopeo 1.17、umoci 0.4.7、dive 0.13、crane 0.20 的具体行为）｜L3 工具/环境层（Docker 25 之后可选的 containerd 快照器、宿主 /var/lib/docker 的目录形态）｜L4 题型/出题层（「解 docker save tar」是否已被「给 registry 手工拉取」和「给 overlay2 快照还原」取代）。
- **L1｜OCI image layout 与 blob 寻址**：仍然成立。oci-layout 里固定的 `{"imageLayoutVersion":"1.0.0"}`、index.json 的 manifests 数组、blobs/sha256 下的内容寻址从 image-spec 1.0 起没变，1.1（2024-01）加的是 subject、artifactType 与 referrers，不动 blob 布局；判据是 index.json 的 digest 能一路对齐到 config。
- **L1｜diff_id 与 layer digest 的二元关系**：仍然成立。diff_id 是解压后 tar 的 sha256，layer digest 是压缩 blob 的 sha256，这个对应写死在规范里，2023 年后仍是「哪一层真正改了什么」的唯一可信索引；验证方式是解压后算 sha256 与 config 的 rootfs.diff_ids 逐个对照。
- **L1｜overlay2 的白障文件**：仍然成立。文件名以 `.wh.` 开头代表删除、`.wh..wh..opq` 代表目录不透明，这套语义从 2016 年起没动；判断被删的 flag 在不在下层就靠它，2024 年的题里仍是 Docker 取证的第一判据。
- **L2｜zstd 压缩层**：窗口收窄。OCI 允许 `application/vnd.oci.image.layer.v1.tar+zstd` 这种 mediaType，buildx 与 containerd 自 2023 年起用得越来越多；写死 `gunzip -c` 的脚本会报 not in gzip format，要先读 manifest 的 mediaType 再选 zstd -d，2024 年后这已经是最常见的解层失败原因。
- **L2｜history 与 diff_ids 的对齐**：仍然成立。empty_layer 为 true 的 ENV、CMD 与 RUN --mount 条目不产生层，倒序过滤后再与 diff_ids 配对的做法不变；flag 直接写在 created_by 里仍是最高频的解法，2023 年后的多阶段构建只让它更容易命中。
- **L2｜registry v2 的三跳拉取**：仍然成立。`/v2/` 回 401 拿 WWW-Authenticate、换 token、取 manifests、再按 digest 取 blobs 的流程在 distribution-spec 下没变；Accept 头不带 OCI media type 会拿到旧 schema 或 404，这是 2023 年后 registry 升级最常见的翻车点。
- **L2｜umoci 与 crane 的格式边界**：条件可用。umoci 0.4.7 的 unpack/repack 只处理 OCI layout，crane 0.20 的 export 能直接吐 tar；但两者都不认 docker save 的 legacy 层目录格式，拿到「一堆 hex 目录加 layer.tar」的结构要先转成 oci 再展开。
- **L3｜containerd image store 取代 overlay2 的 imagedb**：窗口收窄。Docker 25.0（2024-01）起 Linux 上可选 containerd 快照器，Docker Desktop 4.3x 起默认启用，此时 /var/lib/docker/image/overlay2/imagedb 不存在、层散在 containerd 的 content store；取证前先 `docker info` 看 Storage Driver，按 overlay2 目录写死的脚本会空手而归。
- **L3｜skopeo 1.17 的短名解析**：条件可用。离线靶场里 skopeo copy 会先按 registry.conf 解析短名再连接，常见症状是莫名其妙连到 docker.io；加 `--src-tls-verify=false` 并写全 `docker://host:5000/repo:tag` 才能落地，2023 年后的内网 registry 题几乎都踩这个坑。
- **L4｜题型重心**：仍然成立。从「给 docker save tar 找 flag」扩到「给 registry 地址加凭据手工拉」与「给 /var/lib/docker 快照重建被删文件」，2024 年后还多了 artifact 与 referrers 这类非镜像 OCI 对象，容器取证的入口比过去分散。
- **验证**：`tar tf image.tar | head` 先定型是 docker save 还是 oci，再 `jq -r '.rootfs.diff_ids[]'` 与解压后的 sha256sum 对账，最后在下层 diff 里 `grep -rl` 找以 `.wh.` 开头的白障文件；三步走完就能确认本文的层取证主路径在当前镜像上是否成立。

## 攻击链与解题流程

### Step 1 定型并展开归档

```bash
mkdir -p work && tar xf image.tar -C work     # docker save 归档
cd work && jq -r '.[0].RepoTags[], .[0].Config, (.[0].Layers[])' manifest.json
jq '.history|length, (.rootfs.diff_ids|length)' "$(jq -r '.[0].Config' manifest.json)"
```

前提：镜像是 tar。失败分支：`tar tf` 见 `oci-layout` 说明是 OCI layout，改走 `skopeo copy oci:src:tag dir:flat`。

### Step 2 先读元数据再读层

```bash
jq -r '.config.Env[]?, .config.Cmd[]?' "$(jq -r '.[0].Config' manifest.json)"
jq -r '.history[] | "\(.created)  \(.created_by)"' "$(jq -r '.[0].Config' manifest.json)" | grep -iE 'pass|token|secret|key|curl|wget|ADD|COPY'
jq -r '.container_config.Cmd[]?' "$(jq -r '.[0].Config' manifest.json)" 2>/dev/null
```

前提：config 可解析。失败分支：缺失则从 `diff_ids` 反推；`container_config` 是中间态完整字段，常比 `config` 多信息。

### Step 3 逐层平铺并找目标

```bash
i=0; mkdir -p layers
for l in $(jq -r '.[0].Layers[]' manifest.json); do
  mkdir -p "layers/$i" && tar xf "$l" -C "layers/$i" --warning=no-unknown-keyword 2>/dev/null
  echo "$i -> $l"; i=$((i+1))
done
grep -rIl --binary-files=text -E 'flag\{|CTF\{' layers/ 2>/dev/null
find layers -name '.wh.*' | sed 's#^#白障: #'
```

前提：层为 tar 或 gzip。失败分支：`+zstd` 层用 `tar --zstd -xf`；多架构挑错平台会得到极少文件。

### Step 4 registry 直取

```bash
skopeo inspect --creds "u:p" --config docker://$REG/$REPO:$TAG | jq '.rootfs.diff_ids'
skopeo copy --creds "u:p" docker://$REG/$REPO:$TAG oci:out:tag     # 或 docker-archive:image.tar
dive --source docker-archive:image.tar --ci
```

前提：能访问 registry。失败分支：自签证书加 `--tls-verify=false`；401 时看 `WWW-Authenticate` 的 realm 定 token 端点。

### Step 5 宿主快照还原层级

```bash
D=/var/lib/docker
jq -r 'to_entries[] | "\(.key) -> \(.value)"' $D/image/overlay2/repositories.json
for d in $D/overlay2/*/; do echo "$d $(cat $d/link 2>/dev/null) lower=$(cat $d/lower 2>/dev/null)"; done
cat $D/image/overlay2/layerdb/sha256/*/cache-id        # chainid -> overlay2 目录名
find $D/overlay2 -name '.wh.*' -o -name '.wh..wh..opq' | head
```

前提：整棵 `/var/lib/docker` 被拷回。失败分支：只有 `overlay2/` 时按 `link`/`lower` 串链；`layerdb` 缺失则用 mtime 近似（**仅推测**）。

### Step 6 出证据

```bash
crane export app:1.0 - | tar tvf -          # 直接导出末态文件系统
umoci unpack --image oci:out:tag bundle && ls bundle/rootfs
diff -r layers/2 layers/3 | head -50        # 层间差异即构建动作
strings layers/*/flag* 2>/dev/null | head
```

前提：有镜像引用或 OCI layout。失败分支：`crane export` 给的是末态视图，被白障挡掉的文件必须回 Step 3 逐层找。

## 常见变体与绕过

- **多架构 index**：先 `jq '.manifests[]|{digest,platform}'` 选平台，直接读 index 摘要会 404。
- **只有 blobs 没有 index.json**：按 mediaType 猜，先找 `…config.v1+json` 的 blob 当入口。
- **zstd 层**：mediaType 带 `+zstd`，`tar --zstd -xf` 或 `zstd -d` 后当 tar。
- **白障伪装**：`.wh.` 被改成普通空文件（非 char 设备）时 `--warning` 不报，靠文件名判语义即可。
- **层被重新打包**：`gunzip -c | sha256sum` 与 `diff_ids` 不符，说明题目故意篡改，以 tar 内容为准。
- **history 被清空**：`created_by` 全为 `<missing>`，此时只能靠层间 diff 与文件 mtime 推构建顺序。
- **符号链接逃逸**：层里 `etc/passwd -> /dev/null` 之类，解压时先用 `tar tvf` 看类型，别直接 `tar xf` 覆盖宿主。
- **超大稀疏文件**：`tar xf` 撑爆磁盘，先 `tar tvf | sort -k3 -n | tail` 看体积。

## 工具与脚本模板

```python
# 核对 diff_id 与压缩摘要，输出层清单
import hashlib, gzip, json, os
def sha(p, gunzip=False):
    h = hashlib.sha256()
    op = gzip.open if gunzip else open
    with op(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

m = json.load(open('manifest.json'))[0]
cfg = json.load(open(m['Config']))
for i, (lp, did) in enumerate(zip(m['Layers'], cfg['rootfs']['diff_ids'])):
    raw = sha(lp, gunzip=True)
    print(i, lp, 'diff_id_ok' if 'sha256:' + raw == did else 'MISMATCH',
          'size=%d' % os.path.getsize(lp))
```

```bash
# 一层一行 history：non-empty 打层号 L0/L1…，empty 打 --
jq -r '.history[] | [(.empty_layer // false), .created_by] | @tsv' "$(jq -r '.[0].Config' manifest.json)" \
 | awk -F"\t" '$1=="false"{printf "L%-2d %s\n", i++, substr($2,1,100); next}{print "--   " substr($2,1,100)}'
# 找所有白障（被删对象的痕迹）
find . -name '.wh.*' -printf '%h\t%f\n' | sed 's/\.wh\.//' | sort -u | head -50
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `diff_ids` 与层数不等 | history 混入 empty_layer | 过滤 `empty_layer: true` 再配 |
| `gunzip -c \| sha256sum` 不符 | 层是 zstd 或被重打包 | 看 mediaType，或直接信任 tar |
| `manifest.json` 不存在 | 是 OCI layout 而非 docker save | 读 `index.json` + `blobs/` |
| 层文件名不是 diff_id | 旧版用 legacy layerID | 用 config 的 diff_ids 反查 |
| 找不到被删文件 | 只看末态合并视图 | 逐层找 `.wh.` 的上一层 |
| 白障被当普通文件 | `.wh.` 前缀文件非 char 设备 | 按文件名语义判定 |
| registry 拉回 v1 schema | `Accept` 头不全 | 显式指定 manifest mediaType |
| 拉回的镜像缺文件 | 多架构选错平台 | 查 `platform.architecture` |
| `cache-id` 对不上目录 | layerdb 未一并拷回 | 按 `link`/`lower` 手工串链 |

如何确认：`diff_ids` 长度应等于非 empty_layer 的 history 条数；`sha256sum` 双向核对层摘要；`dive --ci` 层序应与 `Layers` 一致。

## 进阶方向

- 镜像签名与 provenance（cosign/`in-toto`）验证，判断哪层被二次篡改。
- containerd 快照 `io.containerd.snapshotter.v1.overlayfs/snapshots/<n>/fs` 与 `content.v1.content/blobs` 取证。
- 由 `history.created` 与 `.dockerenv`、apt/dpkg 日志重建构建时间线。
- 跨仓库 blob 挂载（`?mount=`）导致的共享层归属分析。
- 伪造 `empty_layer` 的隐藏层与 `diff_ids` 篡改检测（**需实测**）。

## 参考来源

- [OCI image-spec（layout/manifest/config/diff_ids）](https://raw.githubusercontent.com/opencontainers/image-spec/main/README.md) — 访问于 2026-12-04
- [OCI distribution-spec（registry v2 API）](https://raw.githubusercontent.com/opencontainers/distribution-spec/main/spec.md) — 访问于 2026-12-04
- [containers/skopeo](https://raw.githubusercontent.com/containers/skopeo/main/README.md) — 访问于 2026-12-04
- [wagoodman/dive](https://raw.githubusercontent.com/wagoodman/dive/master/README.md) — 访问于 2026-12-04
- [opencontainers/umoci](https://raw.githubusercontent.com/opencontainers/umoci/main/README.md) — 访问于 2026-12-04
- [google/go-containerregistry（crane）](https://raw.githubusercontent.com/google/go-containerregistry/main/README.md) — 访问于 2026-12-04
- [Docker 文档：OverlayFS 存储驱动](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/) — 访问于 2026-12-04
