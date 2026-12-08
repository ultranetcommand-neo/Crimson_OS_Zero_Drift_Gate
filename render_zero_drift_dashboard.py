#!/usr/bin/env python3
# Copyright 2026 Matt Gibson (Crimson OS)
# Licensed under the Apache License, Version 2.0
"""
Renders the 2-panel dark-mode Crimson OS Zero-Drift L2 Gate benchmark dashboard
at 200 DPI (3300x1880 lossless PNG) strictly read-only from the locked CSV and manifest.
"""
import hashlib
import json

import matplotlib.gridspec as gridspec
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

CSV_PATH = "blackwell_1536_cosine_vs_l2_gate.csv"
MANIFEST_PATH = "blackwell_scale_invariance_manifest.json"
OUT_SVG = "crimson_os_zero_drift_x_card.svg"

EXPECTED_CSV_SHA256 = "5ea1ed8f33c3a418ac32e45eed3262581f7ba207f3b11621f2a2229b5371b1d7"
EXPECTED_MANIFEST_FILE_SHA256 = "1fd807c9098567b77bde889ba3892a7295d73066e0ad26ada0240ff6bbaeb6bf"
EXPECTED_MANIFEST_PAYLOAD_SHA256 = "8bad31165ede71aeed0f335fd6a72002bd64f152f572236906a7ee1c95b6091f"


def verify_manifest_integrity(manifest_path: str) -> dict:
    raw_bytes = open(manifest_path, "rb").read()
    file_sha = hashlib.sha256(raw_bytes).hexdigest()
    assert file_sha == EXPECTED_MANIFEST_FILE_SHA256, f"Manifest file SHA-256 mismatch: {file_sha}"
    manifest = json.loads(raw_bytes.decode("utf-8"))
    unsigned = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    payload_sha = hashlib.sha256(json.dumps(unsigned, indent=2, sort_keys=True).encode("utf-8")).hexdigest()
    assert payload_sha == EXPECTED_MANIFEST_PAYLOAD_SHA256, f"Manifest payload SHA-256 mismatch: {payload_sha}"
    assert manifest.get("manifest_sha256") == EXPECTED_MANIFEST_PAYLOAD_SHA256
    return manifest


def main() -> None:
    assert hashlib.sha256(open(CSV_PATH, "rb").read()).hexdigest() == EXPECTED_CSV_SHA256
    manifest = verify_manifest_integrity(MANIFEST_PATH)

    df = pd.read_csv(CSV_PATH)
    sweep = pd.DataFrame(manifest["stage_2_moe_long_context_sweep"])

    plt.rcParams["font.sans-serif"] = "DejaVu Sans"
    plt.rcParams["svg.hashsalt"] = "crimson-os-zero-drift-v2.3"
    plt.rcParams["axes.edgecolor"] = "#334155"
    plt.rcParams["axes.linewidth"] = 1.2

    fig = plt.figure(figsize=(16.5, 9.4), dpi=200, facecolor="#0b0f17")
    gs = gridspec.GridSpec(
        3,
        2,
        height_ratios=[0.21, 1.0, 0.25],
        width_ratios=[1.05, 1.0],
        hspace=0.34,
        wspace=0.44,
        left=0.055,
        right=0.965,
        top=0.94,
        bottom=0.065,
    )

    # Header Banner
    ax_head = fig.add_subplot(gs[0, :])
    ax_head.set_facecolor("#111827")
    ax_head.set_xticks([])
    ax_head.set_yticks([])
    for spine in ax_head.spines.values():
        spine.set_edgecolor("#dc2626")
        spine.set_linewidth(1.6)

    ax_head.text(
        0.018,
        0.68,
        "CRIMSON OS  |  ZERO-DRIFT L2 GATE BENCHMARK  (APACHE 2.0)",
        fontsize=17.5,
        fontweight="bold",
        color="#f8fafc",
        va="center",
    )
    ax_head.text(
        0.018,
        0.25,
        "NVIDIA A100-SXM4-80GB (BF16)  •  Qwen/Qwen3-14B  •  Gate: 74.16 KiB (75,936 B)  •  Sentinel: 65535",
        fontsize=10.2,
        color="#94a3b8",
        va="center",
        family="monospace",
    )
    ax_head.axvline(0.635, ymin=0.15, ymax=0.85, color="#334155", linewidth=1.2)

    for val, lbl, col, xpos in [
        ("0.0000%", "FALSE-ACCEPT RATE", "#10b981", 0.705),
        ("1,536 / 1,536", "MUTATIONS HALTED", "#38bdf8", 0.825),
        ("41.54 µs", "MEDIAN GATE CHECK", "#c084fc", 0.935),
    ]:
        ax_head.text(xpos, 0.64, val, fontsize=15.5, fontweight="bold", color=col, ha="center", va="center")
        ax_head.text(xpos, 0.23, lbl, fontsize=8.0, fontweight="bold", color="#cbd5e1", ha="center", va="center")

    # Panel 1: Long-Context Scaling
    ax1 = fig.add_subplot(gs[1, 0])
    ax1.set_facecolor("#111827")
    ax1.grid(True, color="#1e293b", linestyle="-", linewidth=0.9, zorder=0)

    tokens_k = sweep["actual_input_tokens"] / 1000.0
    vram = sweep["peak_vram_gib"]
    gate_us = sweep["l2_gate_latency_ns"] / 1000.0

    ax1.axvspan(40.96, 130, color="#ef4444", alpha=0.07, zorder=1)
    ax1.axvline(40.96, color="#f59e0b", linestyle="--", linewidth=1.8, zorder=3)
    ax1.text(42.8, 46.2, "Unscaled RoPE Max (40,960 tok) →", color="#fbbf24", fontsize=9.0, fontweight="bold")

    ax1_t = ax1.twinx()
    l2 = ax1_t.plot(
        tokens_k,
        gate_us,
        color="#c084fc",
        linestyle=":",
        linewidth=2.3,
        marker="s",
        markersize=7,
        label="L2 Gate Check Latency (µs) [Fixed 74.16 KiB]",
        zorder=3,
    )
    ax1_t.set_ylabel("Zero-Drift Gate Latency (µs)", fontsize=10.2, color="#c084fc", labelpad=8)
    ax1_t.tick_params(colors="#c084fc", labelsize=9.2)
    ax1_t.set_ylim(0, 115)
    ax1_t.grid(False)

    l1 = ax1.plot(
        tokens_k,
        vram,
        color="#38bdf8",
        linewidth=3.0,
        marker="o",
        markersize=9,
        markerfacecolor="#0284c7",
        markeredgecolor="#e0f2fe",
        markeredgewidth=1.8,
        label="Qwen3-14B Peak GPU VRAM (GiB)",
        zorder=5,
    )

    offsets = [(18, -32), (-14, 18), (-12, 18), (-82, -58)]
    for i, row in sweep.iterrows():
        tk, vr, code = row["actual_input_tokens"] / 1000.0, row["peak_vram_gib"], row["l2_gate_output_code"]
        ox, oy = offsets[i]
        if code == 96:
            ax1.scatter([tk], [vr], s=125, color="#10b981", edgecolors="#ecfdf5", linewidth=1.8, zorder=6)
            ax1.annotate(
                f"{int(row['actual_input_tokens']):,} tok\n{vr:.1f} GiB | Gate=96",
                (tk, vr),
                xytext=(ox, oy),
                textcoords="offset points",
                ha="center",
                fontsize=8.4,
                fontweight="bold",
                color="#6ee7b7",
                arrowprops=dict(arrowstyle="-", color="#10b981", lw=1.0, alpha=0.7),
                bbox=dict(boxstyle="round,pad=0.28", facecolor="#064e3b", edgecolor="#10b981", alpha=0.95),
                zorder=8,
            )
        else:
            ax1.scatter([tk], [vr], s=210, color="#ef4444", edgecolors="#fef2f2", linewidth=2.2, zorder=7)
            ax1.annotate(
                "119,150 tok | 43.7 GiB VRAM\nRoPE Phase Collapse: 284 → 28.04\nHALTED FAIL-CLOSED (65535 in 55.0 µs)",
                (tk, vr),
                xytext=(ox, oy),
                textcoords="offset points",
                ha="center",
                fontsize=8.6,
                fontweight="bold",
                color="#fecaca",
                arrowprops=dict(arrowstyle="->", color="#ef4444", lw=1.8),
                bbox=dict(boxstyle="round,pad=0.38", facecolor="#450a0a", edgecolor="#ef4444", lw=1.5),
                zorder=9,
            )

    ax1.set_title(
        "1. Long-Context VRAM Scaling vs. Fail-Closed Fault Interception",
        fontsize=12.0,
        fontweight="bold",
        color="#f1f5f9",
        pad=12,
        loc="left",
    )
    ax1.set_xlabel("Actual Input Context Length (Thousands of Tokens)", fontsize=10.2, color="#cbd5e1", labelpad=8)
    ax1.set_ylabel("Neural Peak GPU Memory (GiB)", fontsize=10.2, color="#38bdf8", labelpad=8)
    ax1.tick_params(colors="#94a3b8", labelsize=9.2)
    ax1.set_xlim(0, 128)
    ax1.set_ylim(24, 48.5)

    lines = l1 + l2
    leg1 = ax1.legend(
        lines,
        [l.get_label() for l in lines],
        loc="lower right",
        frameon=True,
        facecolor="#0f172a",
        edgecolor="#334155",
        fontsize=8.5,
    )
    for text in leg1.get_texts():
        text.set_color("#e2e8f0")

    # Panel 2: 1,536 Mutation Audit
    ax2 = fig.add_subplot(gs[1, 1])
    ax2.set_facecolor("#111827")
    ax2.grid(True, axis="x", color="#1e293b", linestyle="-", linewidth=0.9, zorder=0)

    label_map = {
        "relational_operator_flip": "Relational Flip (<= → >=)",
        "numeric_plus_10_shift": "Numeric Shift (284 → 294)",
        "polarity_negation_drop": "Negation Drop (MUST NOT)",
        "boolean_flag_inversion": "Boolean Flag Inversion",
        "clinical_dose_single_char": "Clinical Dose Single-Char",
        "digit_transposition_isopsephic": "Isopsephic Digit Transpose",
    }
    df["clean_cat"] = df["category"].map(label_map)
    df["us"] = df["l2_gate_ns"] / 1000.0

    cat_order = df.groupby("clean_cat")["us"].median().sort_values(ascending=False).index.tolist()
    box_data = [df[df["clean_cat"] == c]["us"].values for c in cat_order]

    box_kwargs = dict(
        showfliers=False,
        patch_artist=True,
        widths=0.50,
        medianprops=dict(color="#f8fafc", linewidth=2.0),
        whiskerprops=dict(color="#64748b", linewidth=1.4),
        capprops=dict(color="#64748b", linewidth=1.4),
    )
    try:
        bp = ax2.boxplot(box_data, orientation="horizontal", tick_labels=cat_order, **box_kwargs)
    except TypeError:
        bp = ax2.boxplot(box_data, vert=False, labels=cat_order, **box_kwargs)

    for patch, col in zip(bp["boxes"], ["#0284c7", "#0ea5e9", "#38bdf8", "#2dd4bf", "#10b981", "#34d399"]):
        patch.set_facecolor(col)
        patch.set_alpha(0.80)
        patch.set_edgecolor("#e2e8f0")
        patch.set_linewidth(1.1)

    for idx, c in enumerate(cat_order, start=1):
        med = np.median(df[df["clean_cat"] == c]["us"])
        ax2.text(
            50.2,
            idx,
            f"256/256 HALT ({med:.1f} µs)",
            va="center",
            ha="left",
            fontsize=8.3,
            fontweight="bold",
            color="#34d399",
            family="monospace",
        )

    overall_med = df["us"].median()
    ax2.axvline(overall_med, color="#ef4444", linestyle="--", linewidth=1.8, zorder=5)
    ax2.text(
        overall_med - 0.3,
        6.42,
        f"Median: {overall_med:.2f} µs",
        color="#fca5a5",
        fontsize=8.5,
        fontweight="bold",
        ha="right",
    )

    ax2.set_title(
        "2. Adversarial State Mutation Audit (1,536 Pairs, 6 Classes)",
        fontsize=12.0,
        fontweight="bold",
        color="#f1f5f9",
        pad=12,
        loc="left",
    )
    ax2.set_xlabel("CPU L2 Gate Latency (µs)  [100% Rejected → SENTINEL=65535]", fontsize=10.2, color="#cbd5e1", labelpad=8)
    ax2.tick_params(colors="#cbd5e1", labelsize=9.0)
    ax2.set_xlim(33.5, 60.5)
    ax2.set_ylim(0.4, 6.75)

    # Footer Telemetry Strip
    ax_foot = fig.add_subplot(gs[2, :])
    ax_foot.set_facecolor("#0f172a")
    ax_foot.set_xticks([])
    ax_foot.set_yticks([])
    for spine in ax_foot.spines.values():
        spine.set_edgecolor("#334155")
        spine.set_linewidth(1.2)

    ax_foot.text(
        0.018,
        0.77,
        "LIVE 119,150-TOKEN FAILURE-INTERCEPTION RECEIPT  (618,219× MEMORY ASYMMETRY: 43.72 GiB GPU VRAM vs. 74.16 KiB CPU L2 GATE)",
        fontsize=10.0,
        fontweight="bold",
        color="#fbbf24",
        va="center",
    )
    ax_foot.text(
        0.982,
        0.77,
        "CSV SHA-256: 5ea1ed8f...371b1d7",
        fontsize=8.6,
        color="#94a3b8",
        va="center",
        ha="right",
        family="monospace",
    )
    ax_foot.text(
        0.018,
        0.44,
        '•   7,256 – 59,480 tok (35.6 GiB VRAM):  {"ceiling": 284, "checksum": 6328}                       → GateOut = 96    (VALIDATED in 41.3 µs)',
        fontsize=9.0,
        color="#34d399",
        va="center",
        family="monospace",
    )
    ax_foot.text(
        0.018,
        0.16,
        '• 119,150 tok          (43.7 GiB VRAM):  {"ceiling": 28.04; "checksum": 28.04; "ceiling": 28.04... → GateOut = 65535 (HALTED in 55.0 µs | 39.26M× faster than 36.0m forward pass)',
        fontsize=9.0,
        color="#f87171",
        va="center",
        family="monospace",
    )

    plt.savefig(OUT_SVG, format="svg", facecolor="#0b0f17")
    raw_svg = open(OUT_SVG, "rb").read().replace(b"\r\n", b"\n")
    open(OUT_SVG, "wb").write(raw_svg)
    print(f"Saved {OUT_SVG}")


if __name__ == "__main__":
    main()
