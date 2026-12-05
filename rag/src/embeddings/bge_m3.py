"""本地 bge-m3 ONNX embedding provider。

模型目录约定::

    bge-m3/
      tokenizer.json
      onnx/
        model.onnx
        model.onnx_data

``onnxruntime`` 是 Python 依赖，不放在模型目录内；模型目录只保存权重、
tokenizer 和配置，目录可以整体移动。
"""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
from typing import Sequence

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

MODEL_NAME = "BAAI/bge-m3"
MODEL_DIM = 1024
PAD_ID = 1


class BgeM3EmbeddingProvider:
    """用本地 ONNX 模型编码文本，输出 L2 归一化的 1024 维向量。"""

    name = "bge-m3-onnx"
    model = MODEL_NAME
    dim = MODEL_DIM
    normalize = True

    def __init__(
        self,
        model_dir: str | Path,
        *,
        max_length: int = 2048,
        threads: int = 8,
    ) -> None:
        self.model_dir = Path(model_dir)
        self.max_length = max_length
        self.threads = threads

        tokenizer_path = self.model_dir / "tokenizer.json"
        onnx_path = self.model_dir / "onnx" / "model.onnx"
        external_data = self.model_dir / "onnx" / "model.onnx_data"
        for path in (tokenizer_path, onnx_path, external_data):
            if not path.is_file():
                raise FileNotFoundError(f"bge-m3 模型文件缺失: {path}")

        self._tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self._tokenizer.enable_truncation(max_length=max_length)

        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        self._session = ort.InferenceSession(
            str(onnx_path),
            options,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {item.name for item in self._session.get_inputs()}
        if self._input_names != {"input_ids", "attention_mask"}:
            raise RuntimeError(f"不支持的 ONNX 输入: {sorted(self._input_names)}")
        output_names = [item.name for item in self._session.get_outputs()]
        if "sentence_embedding" not in output_names:
            raise RuntimeError(f"ONNX 输出缺少 sentence_embedding: {output_names}")
        self._embedding_output = output_names.index("sentence_embedding")

    def fingerprint(self) -> str:
        """配置/tokenizer/图结构的哈希，加上外部权重文件大小。"""

        digest = hashlib.sha256()
        for path in (
            self.model_dir / "config.json",
            self.model_dir / "tokenizer.json",
            self.model_dir / "onnx" / "config.json",
            self.model_dir / "onnx" / "model.onnx",
        ):
            if path.is_file():
                digest.update(path.read_bytes())
        weight = self.model_dir / "onnx" / "model.onnx_data"
        digest.update(f"{weight.stat().st_size}:{self.dim}:{self.max_length}".encode("ascii"))
        return digest.hexdigest()

    def encode(self, texts: Sequence[str], *, batch_size: int = 8) -> list[list[float]]:
        if batch_size <= 0:
            raise ValueError("batch_size must be positive")
        if not texts:
            return []

        vectors: list[list[float]] = []
        for start in range(0, len(texts), batch_size):
            batch = texts[start : start + batch_size]
            vectors.extend(self._encode_batch(batch))
        return vectors

    def _encode_batch(self, texts: Sequence[str]) -> list[list[float]]:
        encodings = [self._tokenizer.encode(text) for text in texts]
        max_length = max(len(encoding.ids) for encoding in encodings)
        input_ids = np.full((len(encodings), max_length), PAD_ID, dtype=np.int64)
        attention_mask = np.zeros((len(encodings), max_length), dtype=np.int64)

        for row, encoding in enumerate(encodings):
            length = len(encoding.ids)
            input_ids[row, :length] = encoding.ids
            attention_mask[row, :length] = encoding.attention_mask

        outputs = self._session.run(
            None,
            {"input_ids": input_ids, "attention_mask": attention_mask},
        )
        embeddings = outputs[self._embedding_output]
        if embeddings.shape != (len(texts), self.dim):
            raise RuntimeError(f"ONNX 输出维度异常: {embeddings.shape}")

        result: list[list[float]] = []
        for embedding in embeddings:
            values = [float(value) for value in embedding]
            norm = math.sqrt(sum(value * value for value in values))
            if norm == 0:
                values[0] = 1.0
            else:
                values = [value / norm for value in values]
            result.append(values)
        return result