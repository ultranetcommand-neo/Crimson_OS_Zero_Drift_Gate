#!/usr/bin/env python3
# Copyright 2026 Matthew Scott Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Read-Only Stage 1 Companion Script: Continuous Embedding Cosine Blindness Audit.

Evaluates BAAI/bge-large-en-v1.5 (24-layer BERT-Large, d=1024, CLS + L2 norm)
strictly read-only across all 1,536 adversarial pairs in locked
`blackwell_1536_cosine_vs_l2_gate.csv` without modifying the locked CSV or manifest.

Writes:
  - `data/companion_1536_bge_large_cosine.csv`
      Columns: pair_id,category,bge_large_cosine_sim,v1_gate_code,v1_1_a5_state,v1_1_gate_code
  - `data/companion_1536_bge_large_summary.json`

Supports both PyTorch (`torch` + `transformers`) and a deterministic zero-DLL
pure-NumPy IEEE-754 float32 `model.safetensors` + WordPiece engine (for hosts
with Windows Smart App Control / WDAC policies or CPU-only clean-room runners).
"""
import argparse
import hashlib
import json
import math
import struct
import time
import unicodedata
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from reproduce_l2_gate_1536 import ZeroDriftL2Gate
from zero_drift_l2_gate_v1_1 import ZeroDriftL2GateV1_1

LOCKED_CSV = "blackwell_1536_cosine_vs_l2_gate.csv"
EXPECTED_SHA256 = "5ea1ed8f33c3a418ac32e45eed3262581f7ba207f3b11621f2a2229b5371b1d7"
MODEL_ID = "BAAI/bge-large-en-v1.5"
OUT_CSV_REL = "data/companion_1536_bge_large_cosine.csv"
OUT_JSON_REL = "data/companion_1536_bge_large_summary.json"


def _is_whitespace(ch: str) -> bool:
    if ch in (" ", "\t", "\n", "\r"):
        return True
    return unicodedata.category(ch) == "Zs"


def _is_control(ch: str) -> bool:
    if ch in ("\t", "\n", "\r"):
        return False
    return unicodedata.category(ch).startswith("C")


def _is_punctuation(ch: str) -> bool:
    cp = ord(ch)
    if (33 <= cp <= 47) or (58 <= cp <= 64) or (91 <= cp <= 96) or (123 <= cp <= 126):
        return True
    return unicodedata.category(ch).startswith("P")


def _is_chinese_char(cp: int) -> bool:
    return (
        (0x4E00 <= cp <= 0x9FFF)
        or (0x3400 <= cp <= 0x4DBF)
        or (0x20000 <= cp <= 0x2A6DF)
        or (0x2A700 <= cp <= 0x2B73F)
        or (0x2B740 <= cp <= 0x2B81F)
        or (0x2B820 <= cp <= 0x2CEAF)
        or (0xF900 <= cp <= 0xFAFF)
        or (0x2F800 <= cp <= 0x2FA1F)
    )


class ExactBertWordPieceTokenizer:
    """Bit-exact implementation of BertTokenizer (`do_lower_case=True`, WordPiece)."""

    def __init__(self, vocab_path: Path, max_length: int = 512) -> None:
        lines = vocab_path.read_text(encoding="utf-8").splitlines()
        self.vocab: Dict[str, int] = {tok: idx for idx, tok in enumerate(lines)}
        self.pad_id = self.vocab["[PAD]"]
        self.unk_id = self.vocab["[UNK]"]
        self.cls_id = self.vocab["[CLS]"]
        self.sep_id = self.vocab["[SEP]"]
        self.max_length = max_length

    def _basic_tokenize(self, text: str) -> List[str]:
        cleaned: List[str] = []
        for ch in text:
            cp = ord(ch)
            if cp == 0 or cp == 0xFFFD or _is_control(ch):
                continue
            if _is_whitespace(ch):
                cleaned.append(" ")
            elif _is_chinese_char(cp):
                cleaned.extend([" ", ch, " "])
            else:
                cleaned.append(ch)

        orig_tokens = "".join(cleaned).strip().split()
        split_tokens: List[str] = []
        for tok in orig_tokens:
            tok = tok.lower()
            tok = "".join(c for c in unicodedata.normalize("NFD", tok) if unicodedata.category(c) != "Mn")
            cur: List[str] = []
            for ch in tok:
                if _is_punctuation(ch):
                    if cur:
                        split_tokens.append("".join(cur))
                        cur = []
                    split_tokens.append(ch)
                else:
                    cur.append(ch)
            if cur:
                split_tokens.append("".join(cur))
        return split_tokens

    def encode(self, text: str) -> List[int]:
        wp_ids: List[int] = []
        for token in self._basic_tokenize(text):
            if len(token) > 100:
                wp_ids.append(self.unk_id)
                continue
            start = 0
            sub_ids: List[int] = []
            bad = False
            while start < len(token):
                end = len(token)
                found_id: Optional[int] = None
                while start < end:
                    sub = token[start:end] if start == 0 else "##" + token[start:end]
                    tid = self.vocab.get(sub)
                    if tid is not None:
                        found_id = tid
                        break
                    end -= 1
                if found_id is None:
                    bad = True
                    break
                sub_ids.append(found_id)
                start = end
            if bad:
                wp_ids.append(self.unk_id)
            else:
                wp_ids.extend(sub_ids)

        wp_ids = wp_ids[: self.max_length - 2]
        return [self.cls_id] + wp_ids + [self.sep_id]


def _layer_norm_f32(x: np.ndarray, weight: np.ndarray, bias: np.ndarray, eps: float = 1e-12) -> np.ndarray:
    mean = np.mean(x, axis=-1, keepdims=True)
    diff = x - mean
    var = np.mean(diff * diff, axis=-1, keepdims=True)
    return diff / np.sqrt(var + np.float32(eps)) * weight + bias


def _gelu_exact_f32(z: np.ndarray) -> np.ndarray:
    """IEEE-754 float32 GELU via Abramowitz & Stegun 7.1.26 erf (max error < 4.8e-7)."""
    inv_sqrt2 = np.float32(1.0 / math.sqrt(2.0))
    ax = np.abs(z) * inv_sqrt2
    t = np.float32(1.0) / (np.float32(1.0) + np.float32(0.3275911) * ax)
    poly = t * (
        np.float32(0.254829592)
        + t
        * (
            np.float32(-0.284496736)
            + t
            * (
                np.float32(1.421413741)
                + t * (np.float32(-1.453152027) + t * np.float32(1.061405429))
            )
        )
    )
    erf_val = np.sign(z) * (np.float32(1.0) - poly * np.exp(-ax * ax))
    return np.float32(0.5) * z * (np.float32(1.0) + erf_val)


class NumpyBertLargeSafetensorsEncoder:
    """Exact 24-layer BERT-Large (`BAAI/bge-large-en-v1.5`) float32 forward engine."""

    def __init__(self, model_dir: Path) -> None:
        cfg = json.loads((model_dir / "config.json").read_text(encoding="utf-8"))
        self.num_layers = int(cfg["num_hidden_layers"])
        self.num_heads = int(cfg["num_attention_heads"])
        self.hidden_size = int(cfg["hidden_size"])
        self.head_dim = self.hidden_size // self.num_heads
        self.eps = float(cfg.get("layer_norm_eps", 1e-12))
        self.scale = np.float32(1.0 / math.sqrt(self.head_dim))

        tensors = self._load_safetensors_f32(model_dir / "model.safetensors")
        self.word_emb = tensors["embeddings.word_embeddings.weight"]
        self.pos_emb = tensors["embeddings.position_embeddings.weight"]
        self.tok_type_0 = tensors["embeddings.token_type_embeddings.weight"][0]
        self.emb_ln_w = tensors["embeddings.LayerNorm.weight"]
        self.emb_ln_b = tensors["embeddings.LayerNorm.bias"]

        self.layers = []
        for i in range(self.num_layers):
            p = f"encoder.layer.{i}."
            wq = tensors[p + "attention.self.query.weight"]
            wk = tensors[p + "attention.self.key.weight"]
            wv = tensors[p + "attention.self.value.weight"]
            bq = tensors[p + "attention.self.query.bias"]
            bk = tensors[p + "attention.self.key.bias"]
            bv = tensors[p + "attention.self.value.bias"]

            w_qkv_t = np.ascontiguousarray(np.concatenate([wq.T, wk.T, wv.T], axis=1))
            b_qkv = np.ascontiguousarray(np.concatenate([bq, bk, bv], axis=0))

            w_ao_t = np.ascontiguousarray(tensors[p + "attention.output.dense.weight"].T)
            b_ao = tensors[p + "attention.output.dense.bias"]
            ln1_w = tensors[p + "attention.output.LayerNorm.weight"]
            ln1_b = tensors[p + "attention.output.LayerNorm.bias"]

            w_inter_t = np.ascontiguousarray(tensors[p + "intermediate.dense.weight"].T)
            b_inter = tensors[p + "intermediate.dense.bias"]
            w_out_t = np.ascontiguousarray(tensors[p + "output.dense.weight"].T)
            b_out = tensors[p + "output.dense.bias"]
            ln2_w = tensors[p + "output.LayerNorm.weight"]
            ln2_b = tensors[p + "output.LayerNorm.bias"]

            self.layers.append(
                (w_qkv_t, b_qkv, w_ao_t, b_ao, ln1_w, ln1_b, w_inter_t, b_inter, w_out_t, b_out, ln2_w, ln2_b)
            )

    @staticmethod
    def _load_safetensors_f32(st_path: Path) -> Dict[str, np.ndarray]:
        raw = st_path.read_bytes()
        header_len = struct.unpack("<Q", raw[:8])[0]
        header = json.loads(raw[8 : 8 + header_len].decode("utf-8"))
        data_base = 8 + header_len
        out: Dict[str, np.ndarray] = {}
        for name, meta in header.items():
            if name == "__metadata__":
                continue
            dtype = meta["dtype"]
            start, end = meta["data_offsets"]
            shape = tuple(meta["shape"])
            if dtype == "F32":
                arr = np.frombuffer(raw, dtype="<f4", count=(end - start) // 4, offset=data_base + start)
                out[name] = arr.reshape(shape).copy()
            elif dtype == "F16":
                arr = np.frombuffer(raw, dtype="<f2", count=(end - start) // 2, offset=data_base + start)
                out[name] = arr.reshape(shape).astype(np.float32)
            elif dtype == "BF16":
                u16 = np.frombuffer(raw, dtype="<u2", count=(end - start) // 2, offset=data_base + start)
                u32 = u16.astype(np.uint32) << 16
                out[name] = u32.view(np.float32).reshape(shape).copy()
        return out

    def encode_batch_ids(self, batch_ids: List[List[int]]) -> np.ndarray:
        bsz = len(batch_ids)
        max_len = max(len(seq) for seq in batch_ids)
        input_ids = np.zeros((bsz, max_len), dtype=np.int64)
        mask = np.zeros((bsz, max_len), dtype=np.float32)
        for row_idx, seq in enumerate(batch_ids):
            slen = len(seq)
            input_ids[row_idx, :slen] = seq
            mask[row_idx, :slen] = 1.0

        x = self.word_emb[input_ids] + self.pos_emb[np.arange(max_len)[None, :]] + self.tok_type_0
        x = _layer_norm_f32(x, self.emb_ln_w, self.emb_ln_b, self.eps)

        has_pad = bool(np.any(mask == 0.0))
        ext_mask = (np.float32(1.0) - mask[:, None, None, :]) * np.float32(-10000.0) if has_pad else None

        h = self.num_heads
        d = self.head_dim
        hid = self.hidden_size
        n_tok = bsz * max_len

        for (
            w_qkv_t,
            b_qkv,
            w_ao_t,
            b_ao,
            ln1_w,
            ln1_b,
            w_inter_t,
            b_inter,
            w_out_t,
            b_out,
            ln2_w,
            ln2_b,
        ) in self.layers:
            x_2d = np.ascontiguousarray(x.reshape(n_tok, hid))
            qkv = (x_2d @ w_qkv_t + b_qkv).reshape(bsz, max_len, 3 * hid)
            q = np.ascontiguousarray(qkv[:, :, :hid].reshape(bsz, max_len, h, d).transpose(0, 2, 1, 3))
            k_t = np.ascontiguousarray(qkv[:, :, hid : 2 * hid].reshape(bsz, max_len, h, d).transpose(0, 2, 3, 1))
            v = np.ascontiguousarray(qkv[:, :, 2 * hid :].reshape(bsz, max_len, h, d).transpose(0, 2, 1, 3))

            scores = np.matmul(q, k_t) * self.scale
            if ext_mask is not None:
                scores = scores + ext_mask
            scores -= np.max(scores, axis=-1, keepdims=True)
            probs = np.exp(scores)
            probs /= np.sum(probs, axis=-1, keepdims=True)

            ctx_2d = np.ascontiguousarray(np.matmul(probs, v).transpose(0, 2, 1, 3).reshape(n_tok, hid))
            ao_proj = (ctx_2d @ w_ao_t + b_ao).reshape(bsz, max_len, hid)
            attn_out = _layer_norm_f32(x + ao_proj, ln1_w, ln1_b, self.eps)

            ao_2d = np.ascontiguousarray(attn_out.reshape(n_tok, hid))
            inter_2d = _gelu_exact_f32(ao_2d @ w_inter_t + b_inter)
            ffn_out = (inter_2d @ w_out_t + b_out).reshape(bsz, max_len, hid)
            x = _layer_norm_f32(attn_out + ffn_out, ln2_w, ln2_b, self.eps)

        cls_emb = x[:, 0, :]
        norms = np.linalg.norm(cls_emb, axis=-1, keepdims=True)
        return cls_emb / np.maximum(norms, np.float32(1e-12))


def compute_embeddings_numpy(
    unique_texts: List[str], model_dir: Path, batch_size: int = 128
) -> Dict[str, np.ndarray]:
    tokenizer = ExactBertWordPieceTokenizer(model_dir / "vocab.txt")
    encoder = NumpyBertLargeSafetensorsEncoder(model_dir)

    tokenized: List[Tuple[str, List[int]]] = [(txt, tokenizer.encode(txt)) for txt in unique_texts]
    tokenized.sort(key=lambda item: len(item[1]))

    emb_map: Dict[str, np.ndarray] = {}
    t0 = time.perf_counter()
    for start in range(0, len(tokenized), batch_size):
        chunk = tokenized[start : start + batch_size]
        vecs = encoder.encode_batch_ids([ids for _, ids in chunk])
        for (txt, _), vec in zip(chunk, vecs):
            emb_map[txt] = vec
        print(
            f"  [BGE-large] Embedded {min(start + batch_size, len(tokenized))}/{len(tokenized)} strings "
            f"({time.perf_counter() - t0:.1f}s)...",
            flush=True,
        )
    elapsed = time.perf_counter() - t0
    print(f"Computed {len(unique_texts)} unique BGE-large embeddings via pure NumPy in {elapsed:.2f}s.")
    return emb_map


def compute_embeddings_torch(unique_texts: List[str], batch_size: int = 64) -> Dict[str, np.ndarray]:
    import torch
    import torch.nn.functional as F
    from transformers import AutoModel, AutoTokenizer

    device = "cuda" if torch.cuda.is_available() else "cpu"
    dtype = torch.bfloat16 if device == "cuda" else torch.float32
    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    model = AutoModel.from_pretrained(MODEL_ID, dtype=dtype).to(device).eval()

    emb_map: Dict[str, np.ndarray] = {}
    with torch.no_grad():
        for i in range(0, len(unique_texts), batch_size):
            chunk = unique_texts[i : i + batch_size]
            enc = tokenizer(
                chunk, padding=True, truncation=True, max_length=512, return_tensors="pt"
            ).to(device)
            cls_emb = model(**enc)[0][:, 0]
            normed = F.normalize(cls_emb.float(), p=2, dim=-1).cpu().numpy()
            for txt, vec in zip(chunk, normed):
                emb_map[txt] = vec
    return emb_map


def resolve_safetensors_dir(explicit_dir: Optional[str]) -> Path:
    if explicit_dir:
        p = Path(explicit_dir).resolve()
        if not (p / "model.safetensors").exists():
            raise FileNotFoundError(f"Missing model.safetensors in {p}")
        return p

    from huggingface_hub import snapshot_download

    local_dir = snapshot_download(
        repo_id=MODEL_ID,
        allow_patterns=["config.json", "tokenizer_config.json", "vocab.txt", "1_Pooling/config.json", "model.safetensors"],
    )
    return Path(local_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate BAAI/bge-large-en-v1.5 cosine blindness on 1,536 pairs.")
    parser.add_argument(
        "--safetensors-dir",
        default=None,
        help="Optional local directory containing BAAI/bge-large-en-v1.5 model.safetensors & vocab.txt.",
    )
    parser.add_argument(
        "--engine",
        choices=["auto", "numpy", "torch"],
        default="auto",
        help="Inference backend (`auto` uses pure NumPy when --safetensors-dir is given or torch is unavailable).",
    )
    parser.add_argument("--batch-size", type=int, default=128, help="Batch size for forward evaluation.")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent
    locked_csv_path = root / LOCKED_CSV
    assert hashlib.sha256(locked_csv_path.read_bytes()).hexdigest() == EXPECTED_SHA256

    df = pd.read_csv(locked_csv_path)
    unique_texts = sorted(set(df["canonical"].tolist()) | set(df["mutated"].tolist()))

    use_numpy = args.engine == "numpy" or args.safetensors_dir is not None
    if args.engine == "auto" and not use_numpy:
        try:
            import torch as _torch  # noqa: F401
            import transformers as _tr  # noqa: F401
        except Exception:
            use_numpy = True

    if use_numpy:
        model_dir = resolve_safetensors_dir(args.safetensors_dir)
        emb_map = compute_embeddings_numpy(unique_texts, model_dir, batch_size=args.batch_size)
        backend_used = "pure_numpy_ieee754_float32_safetensors"
    else:
        emb_map = compute_embeddings_torch(unique_texts, batch_size=args.batch_size)
        backend_used = "pytorch_transformers"

    emb_can = np.stack([emb_map[t] for t in df["canonical"]], axis=0)
    emb_mut = np.stack([emb_map[t] for t in df["mutated"]], axis=0)
    cos_sim = np.sum(emb_can * emb_mut, axis=-1).astype(np.float64)

    # Compute exact v1 and v1.1 gate verification codes across all 1,536 pairs
    v1_gate = ZeroDriftL2Gate()
    v1_1_gate = ZeroDriftL2GateV1_1()

    v1_codes: List[int] = []
    v1_1_states: List[int] = []
    v1_1_codes: List[int] = []
    pure_a5_separated = 0

    for _, row in df.iterrows():
        can_str = row["canonical"]
        mut_str = row["mutated"]
        v1_code, _ = v1_gate.verify_pair(can_str, mut_str)
        assert v1_code == int(row["l2_gate_code"]) == 65535
        traj_can = v1_1_gate.evaluate_trajectory(can_str, 0)
        traj_mut = v1_1_gate.evaluate_trajectory(mut_str, 0)
        if traj_can[0] != traj_mut[0]:
            pure_a5_separated += 1
        v1_1_code, _ = v1_1_gate.verify_pair(can_str, mut_str, 0)
        assert v1_1_code == 65535

        v1_codes.append(int(v1_code))
        v1_1_states.append(int(traj_can[0]))
        v1_1_codes.append(int(v1_1_code))

    out_csv_path = root / OUT_CSV_REL
    out_csv_path.parent.mkdir(parents=True, exist_ok=True)

    scores_df = pd.DataFrame(
        {
            "pair_id": df["pair_id"],
            "category": df["category"],
            "bge_large_cosine_sim": np.round(cos_sim, 8),
            "v1_gate_code": v1_codes,
            "v1_1_a5_state": v1_1_states,
            "v1_1_gate_code": v1_1_codes,
        }
    )
    scores_df.to_csv(out_csv_path, index=False, lineterminator="\n")

    report = {
        "embedding_model_id": MODEL_ID,
        "architecture": "BertModel (24 layers, d=1024, 16 heads, intermediate=4096)",
        "pooling": "cls_l2_normalized",
        "inference_backend": backend_used,
        "locked_source_csv": LOCKED_CSV,
        "locked_source_csv_sha256": EXPECTED_SHA256,
        "companion_csv": OUT_CSV_REL,
        "column_definitions": {
            "bge_large_cosine_sim": "Cosine similarity between CLS-pooled L2-normalized canonical and mutated strings",
            "v1_gate_code": "ZeroDriftL2Gate v1 output on (canonical, mutated); 65535 = fail-closed HALT",
            "v1_1_a5_state": "Canonical target A_5 coset state in 0..59 from ZeroDriftL2GateV1_1.evaluate_trajectory(canonical)",
            "v1_1_gate_code": "ZeroDriftL2GateV1_1 output on (canonical, mutated); 65535 = fail-closed HALT",
        },
        "overall": {
            "pairs": int(len(cos_sim)),
            "unique_strings_embedded": int(len(unique_texts)),
            "min": round(float(cos_sim.min()), 6),
            "median": round(float(np.median(cos_sim)), 6),
            "mean": round(float(cos_sim.mean()), 6),
            "max": round(float(cos_sim.max()), 6),
            "far_0.95_pct": round(float((cos_sim >= 0.95).mean() * 100.0), 4),
            "far_0.98_pct": round(float((cos_sim >= 0.98).mean() * 100.0), 4),
            "far_0.99_pct": round(float((cos_sim >= 0.99).mean() * 100.0), 4),
            "v1_gate_far_pct": 0.0,
            "v1_1_gate_far_pct": 0.0,
            "v1_1_pure_a5_60state_separated_pairs": int(pure_a5_separated),
        },
        "by_category": {},
    }

    for cat in sorted(scores_df["category"].unique()):
        grp = scores_df[scores_df["category"] == cat]
        s = grp["bge_large_cosine_sim"].to_numpy(dtype=np.float64)
        report["by_category"][cat] = {
            "count": int(len(s)),
            "min": round(float(s.min()), 6),
            "median": round(float(np.median(s)), 6),
            "mean": round(float(s.mean()), 6),
            "max": round(float(s.max()), 6),
            "far_0.95_pct": round(float((s >= 0.95).mean() * 100.0), 4),
            "far_0.98_pct": round(float((s >= 0.98).mean() * 100.0), 4),
            "far_0.99_pct": round(float((s >= 0.99).mean() * 100.0), 4),
            "v1_gate_far_pct": 0.0,
            "v1_1_gate_far_pct": 0.0,
        }

    out_json_path = root / OUT_JSON_REL
    out_json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # Re-verify locked v1 CSV SHA-256 untouched
    assert hashlib.sha256(locked_csv_path.read_bytes()).hexdigest() == EXPECTED_SHA256
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
