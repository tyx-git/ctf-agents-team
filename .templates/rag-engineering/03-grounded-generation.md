# 03. 有依据的生成与输出格式

## 先区分工具协议和模型回答协议

MCP 工具负责返回检索事实，模型负责在事实范围内组织回答。两者使用同一个普通字典并不能形成可靠契约。当前 server.py 的工具函数返回 dict[str, Any]，调用方可以得到结果，但没有字段枚举、版本、引用关系或错误状态的约束。

建议把工具返回和最终回答都做成版本化 envelope。

### 检索工具返回

    {
      "schema_version": "search.v1",
      "status": "ok",
      "query": "x64 canary 泄露后 ret2libc",
      "index_version": "manifest-hash",
      "count": 1,
      "results": [
        {
          "id": "exp:pwn:deepvoid:access-0",
          "record_id": "exp:pwn:deepvoid",
          "kind": "access",
          "evidence_role": "positive",
          "challenge": "Pwn",
          "name": "DeepVoid",
          "status": "solved",
          "score": 0.87,
          "source_file": "exp/pwn/pwn.jsonl",
          "source_line": 3,
          "content": "..."
        }
      ]
    }

### 最终回答返回

    {
      "schema_version": "answer.v1",
      "status": "grounded",
      "answer": "建议先确认 canary 泄露，再进入第二阶段 ROP。",
      "evidence": [
        {
          "id": "exp:pwn:deepvoid:access-0",
          "quote": "..."
        }
      ],
      "confidence": 0.86,
      "warnings": []
    }

status 至少应支持 grounded、insufficient_evidence、stale_index、invalid_format 和 conflict。错误也要结构化返回，不能把 traceback 或半成品文本混进正常答案。

## 为什么“要求输出 JSON”仍然不够

模型可能返回：

- 合法 JSON，但多了未定义字段；
- 字段类型错误，例如把 evidence 返回成字符串；
- 引用了本次结果中不存在的 id；
- quote 不是原文，或者把两条证据拼成了不存在的句子；
- status 写成 grounded，但所有候选分数都低于阈值；
- 把 fail chunk 的内容改写成成功建议。

因此要分三层校验：

### 语法校验

确认内容可以解析为 JSON，拒绝 Markdown 代码围栏、前后解释文字和截断 JSON。

### schema 校验

建议使用 Pydantic 或等价的 JSON Schema，设置：

- required 字段；
- enum 状态值；
- extra forbid；
- score 和 confidence 的范围；
- evidence 数量上限；
- 字符串长度和空值规则。

### 业务校验

业务校验必须拿到本次检索上下文：

1. evidence.id 必须属于本次 results；
2. evidence.kind 和回答中的主张要匹配；
3. quote 必须能在对应 content 中找到，或明确标记为摘要而不是原文；
4. grounded 至少需要一条达到阈值的正向证据；
5. 只有 fail 证据时，答案只能描述失败风险，不能声称路线已验证；
6. stale_index 和 insufficient_evidence 不能被模型改成 grounded。

## 生成提示的工程约束

提示词不是唯一防线，但应明确以下内容：

1. 只允许使用给定 evidence，不得补充未出现的地址、偏移量、版本和参数。
2. access 是已验证成功经验，fail 是已验证失败方向，二者不能互换。
3. 每个关键结论都要绑定 evidence id。
4. 没有足够证据时返回 insufficient_evidence，并说明需要补充的条件。
5. 输出只能是指定 schema 的 JSON。

不要在提示词里要求模型“尽量给出完整答案”。在个人知识库场景中，完整但无依据的答案比缺一项的答案更危险。

## 修复循环要有限

推荐流程：

    首次生成
      -> JSON 解析
      -> schema 校验
      -> 引用和业务校验
      -> 通过则返回
      -> 失败时携带校验错误重试一次
      -> 再失败则返回 invalid_format

自动修复最多一次。无限重试会放大延迟，也会让模型逐步修改事实而不是修复格式。修复提示中只传校验错误和原始候选，不要让模型重新自由检索。

## 置信度不能由模型自报

confidence 应由检索信号和业务校准得到，例如最高 reranker 分数、top1-top2 差值、证据角色、是否精确题名命中和评测集校准结果。模型可以描述不确定性，但不能成为唯一的置信度来源。

一个简单的输出策略：

- 有正向证据且超过阈值：grounded；
- 只有弱相关候选：insufficient_evidence；
- 正向和负向证据冲突：conflict，并列出冲突；
- 索引过期：stale_index，停止生成具体方案；
- 输出校验失败：invalid_format。

## 成功标准

格式稳定不是“看起来像 JSON”，而是：

- 调用方可以按 schema 反序列化；
- 每条引用可以回溯到本次结果；
- 失败经验不会被改写成成功事实；
- 证据不足时系统愿意停下来；
- schema 变更有版本号，旧客户端不会静默误读。
