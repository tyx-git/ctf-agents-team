"""RAG 评测包：结构与切块（L1）、检索（L2）、生成（L3）三层。

- ``structural``：不依赖索引的切块完整性检查；
- ``retrieval``：用 ``queries.jsonl`` 与真实索引算召回/排序/拒答指标；
- ``thresholds``：三态阈值的离线校准；
- ``generation``：RAGAS 式 judge，入口 ``python -m evaluation.generation``。

``queries.jsonl`` 与 ``thresholds.json`` 是随包存放的数据文件。各子模块按需导入，
这里刻意不导入任何子模块，保证 ``import evaluation`` 不加载模型或索引。
"""
