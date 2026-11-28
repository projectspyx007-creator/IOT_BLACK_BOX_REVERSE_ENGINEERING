"""
analyse.py — Load benchmark results and produce charts + a final recommendation.

Requires: pip install matplotlib pandas

Usage:
  python analyse.py --results-dir ../results --out-dir ../figures
"""

import json
import csv
import os
import argparse


def load_summaries(results_dir: str) -> list[dict]:
    summaries = []
    for proto in ["tcp", "udp", "ws"]:
        path = os.path.join(results_dir, f"{proto}_summary.json")
        if os.path.exists(path):
            with open(path) as f:
                summaries.append(json.load(f))
    # Also try combined
    combined = os.path.join(results_dir, "comparison.json")
    if not summaries and os.path.exists(combined):
        with open(combined) as f:
            summaries = json.load(f)
    return summaries


def load_raw(results_dir: str) -> dict[str, list[dict]]:
    raws = {}
    for proto in ["tcp", "udp", "ws"]:
        path = os.path.join(results_dir, f"{proto}_raw.csv")
        if os.path.exists(path):
            with open(path) as f:
                rows = list(csv.DictReader(f))
            raws[proto] = rows
    return raws


def plot_rtt_over_time(raws: dict, out_dir: str):
    try:
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(12, 5))
        colors = {"tcp": "#2196F3", "udp": "#FF9800", "ws": "#4CAF50"}
        for proto, rows in raws.items():
            seqs, rtts = [], []
            for r in rows:
                if r.get("rtt_ms") and r["rtt_ms"] != "None":
                    seqs.append(int(r["seq"]))
                    rtts.append(float(r["rtt_ms"]))
            ax.plot(seqs, rtts, label=proto.upper(), color=colors.get(proto, "gray"), alpha=0.8, linewidth=1.2)
        ax.set_xlabel("Packet Sequence Number")
        ax.set_ylabel("RTT (ms)")
        ax.set_title("Round-Trip Time per Packet — TCP vs UDP vs WebSocket")
        ax.legend()
        ax.grid(True, alpha=0.3)
        path = os.path.join(out_dir, "rtt_over_time.png")
        plt.tight_layout()
        plt.savefig(path, dpi=150)
        plt.close()
        print(f"  Saved: {path}")
    except ImportError:
        print("  [skip] matplotlib not installed — skipping RTT chart")


def plot_comparison_bars(summaries: list[dict], out_dir: str):
    try:
        import matplotlib.pyplot as plt
        import numpy as np

        protocols = [s["protocol"] for s in summaries]
        metrics = {
            "Avg RTT (ms)": [s.get("rtt_avg_ms") or 0 for s in summaries],
            "Jitter (ms)":  [s.get("jitter_ms") or 0 for s in summaries],
            "Packet Loss (%)": [s.get("packet_loss_pct") or 0 for s in summaries],
        }

        fig, axes = plt.subplots(1, 3, figsize=(14, 5))
        colors = ["#2196F3", "#FF9800", "#4CAF50"]

        for ax, (title, values) in zip(axes, metrics.items()):
            bars = ax.bar(protocols, values, color=colors[:len(protocols)], edgecolor="white", linewidth=0.8)
            ax.set_title(title, fontsize=11, fontweight="bold")
            ax.set_ylabel(title)
            for bar, val in zip(bars, values):
                ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.01,
                        f"{val:.2f}", ha="center", va="bottom", fontsize=9)
            ax.grid(True, axis="y", alpha=0.3)

        fig.suptitle("Protocol Comparison — Inter-Mac IoT Benchmark", fontsize=13, fontweight="bold")
        path = os.path.join(out_dir, "comparison_bars.png")
        plt.tight_layout()
        plt.savefig(path, dpi=150)
        plt.close()
        print(f"  Saved: {path}")
    except ImportError:
        print("  [skip] matplotlib not installed — skipping bar chart")


def score_protocols(summaries: list[dict]) -> str:
    """
    Simple weighted score:
      - Packet loss    weight 0.5  (lower is better)
      - Avg RTT        weight 0.3  (lower is better)
      - Jitter         weight 0.2  (lower is better)
    Returns the name of the best protocol.
    """
    def norm(vals):
        mn, mx = min(vals), max(vals)
        if mx == mn:
            return [0.0] * len(vals)
        return [(v - mn) / (mx - mn) for v in vals]

    protocols = [s["protocol"] for s in summaries]
    loss    = [s.get("packet_loss_pct") or 0 for s in summaries]
    rtt     = [s.get("rtt_avg_ms") or 0 for s in summaries]
    jitter  = [s.get("jitter_ms") or 0 for s in summaries]

    loss_n, rtt_n, jitter_n = norm(loss), norm(rtt), norm(jitter)

    scores = [
        0.5 * l + 0.3 * r + 0.2 * j
        for l, r, j in zip(loss_n, rtt_n, jitter_n)
    ]  # lower = better

    best_idx = scores.index(min(scores))
    return protocols[best_idx], list(zip(protocols, scores))


def print_report(summaries: list[dict]):
    if not summaries:
        print("No summaries found. Run benchmarks first.")
        return

    print(f"\n{'='*70}")
    print("  ANALYSIS REPORT — Inter-Mac Protocol Benchmark")
    print(f"{'='*70}")

    for s in summaries:
        p = s["protocol"]
        print(f"\n  ── {p} ──")
        print(f"    Packets sent/received : {s['packets_sent']} / {s['packets_received']}")
        print(f"    Packet loss           : {s['packet_loss_pct']}%")
        print(f"    RTT  min/avg/max/p95  : {s['rtt_min_ms']} / {s['rtt_avg_ms']} / {s['rtt_max_ms']} / {s['rtt_p95_ms']} ms")
        print(f"    Jitter (stddev RTT)   : {s['jitter_ms']} ms")
        print(f"    Bytes sent / received : {s['total_bytes_sent']} / {s['total_bytes_recv']}")

    best, scores_list = score_protocols(summaries)
    print(f"\n{'='*70}")
    print(f"  WEIGHTED SCORE (loss×0.5 + rtt×0.3 + jitter×0.2, lower=better)")
    for proto, score in scores_list:
        marker = "  ← WINNER 🏆" if proto == best else ""
        print(f"    {proto:<15} {score:.4f}{marker}")
    print(f"\n  Recommendation: Use {best} for inter-Mac IoT communication")
    print(f"{'='*70}\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", default="../results")
    parser.add_argument("--out-dir", default="../figures")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)

    summaries = load_summaries(args.results_dir)
    raws = load_raw(args.results_dir)

    if not summaries:
        print("No benchmark results found. Run client/run_all.py first.")
        return

    print_report(summaries)

    print("\nGenerating charts...")
    plot_rtt_over_time(raws, args.out_dir)
    plot_comparison_bars(summaries, args.out_dir)


if __name__ == "__main__":
    main()
