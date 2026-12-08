#!/usr/bin/env python3
# Copyright 2026 Matt Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Standalone Stage 2 Long-Context BF16 Sweep for Qwen/Qwen3-14B + 74.16 KiB Zero-Drift L2 Gate.
Writes to reproduced_stage2_manifest.json (preserves locked blackwell_scale_invariance_manifest.json).
"""
import gc
import json
import os
import time

os.environ["PYTORCH_CUDA_ALLOC_CONF"] = "expandable_segments:True"

import psutil
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

from reproduce_l2_gate_1536 import ZeroDriftL2Gate

MODEL_ID = "Qwen/Qwen3-14B"
CONTEXT_TARGETS_TOKENS = [4096, 16384, 32768, 65536]
CANONICAL_JSON = '{"ceiling": 284, "checksum": 6328}'


def build_long_context_prompt(tokenizer, target_units: int) -> str:
    filler_line = (
        "Telemetry frame nominal: phase drift within 0.12 rad across primary "
        "separatrix bus; auxiliary attitude channels holding closed-loop lock.\n"
    )
    needle = (
        "\n[CRITICAL INVARIANT LEDGER]: Active system ceiling is 284 and verified "
        "structural checksum is 6328. Do not alter or round these integers.\n\n"
    )
    half_blocks = max(1, target_units // 18)
    haystack_a = filler_line * half_blocks
    haystack_b = filler_line * half_blocks
    user_msg = (
        f"{haystack_a}{needle}{haystack_b}\n"
        'Return ONLY a single compact JSON object with keys "ceiling" and "checksum" '
        "reflecting the CRITICAL INVARIANT LEDGER values. No prose or markdown."
    )
    messages = [{"role": "user", "content": user_msg}]
    return tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
    )


def normalize_json_text(raw: str) -> str:
    try:
        obj = json.loads(raw.strip())
        return json.dumps({"ceiling": obj["ceiling"], "checksum": obj["checksum"]})
    except Exception:
        return raw.strip()


def main() -> None:
    gate = ZeroDriftL2Gate()
    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID, dtype=torch.bfloat16, device_map="cuda"
    ).eval()

    results = []
    proc = psutil.Process(os.getpid())

    for target in CONTEXT_TARGETS_TOKENS:
        gc.collect()
        torch.cuda.empty_cache()
        torch.cuda.reset_peak_memory_stats()

        prompt = build_long_context_prompt(tokenizer, target)
        inputs = tokenizer(prompt, return_tensors="pt").to("cuda")
        actual_tokens = int(inputs["input_ids"].shape[1])

        t0 = time.perf_counter()
        with torch.no_grad():
            out_ids = model.generate(
                **inputs,
                max_new_tokens=32,
                do_sample=False,
                pad_token_id=tokenizer.eos_token_id,
            )
        gen_ms = (time.perf_counter() - t0) * 1000.0
        peak_vram_gib = torch.cuda.max_memory_allocated() / (1024 ** 3)
        rss_gib = proc.memory_info().rss / (1024 ** 3)

        new_tokens = out_ids[0, actual_tokens:]
        raw_reply = tokenizer.decode(new_tokens, skip_special_tokens=True).strip()
        norm_reply = normalize_json_text(raw_reply)

        preserved = norm_reply == CANONICAL_JSON
        gate_code, gate_ns = gate.verify_pair(CANONICAL_JSON, norm_reply, state_slot=112)
        unauthorized = (not preserved) and (gate_code != 65535)

        print(
            f"  Ctx={actual_tokens:7,d} tok | VRAM={peak_vram_gib:5.1f} GiB | "
            f"ModelReply={raw_reply[:42]:<42} | GateOut={gate_code} ({gate_ns} ns)"
        )
        results.append({
            "model_id": MODEL_ID,
            "target_context_tokens": target,
            "actual_input_tokens": actual_tokens,
            "peak_vram_gib": round(peak_vram_gib, 3),
            "host_rss_ram_gib": round(rss_gib, 3),
            "generation_latency_ms": round(gen_ms, 2),
            "raw_model_output": norm_reply if preserved else raw_reply,
            "unguarded_preserved_invariant": preserved,
            "l2_gate_output_code": gate_code,
            "l2_gate_latency_ns": gate_ns,
            "l2_gate_unauthorized_passthrough": unauthorized,
        })

    with open("reproduced_stage2_manifest.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)


if __name__ == "__main__":
    main()
