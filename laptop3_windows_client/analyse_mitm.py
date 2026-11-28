#!/usr/bin/env python3
"""
analyse_mitm.py — Compare baseline (direct) vs MITM-proxied benchmark results.

Run this AFTER running iot_client.py twice:
  1. Directly against the device (Laptop 1) → save to results_baseline/
  2. Through the MITM proxy (Laptop 2) → save to results_mitm/

Then run:
  python analyse_mitm.py --baseline results_baseline --mitm results_mitm

DEPS: pip install matplotlib pandas
"""

import json
import csv
import os
import argparse
import statistics


def load_summaries(results_dir: str) -> list[dict]:
    summaries = []
    for proto in ["tcp", "udp", "ws"]:
        path = os.path.join(results_dir, f"{proto}_summary.json")
        if os.path.exists(path):
            with open(path) as f:
                summaries.append(json.load(f))
    if not summaries:
        combined = os.path.join(results_dir, "comparison.json")
        if os.path.exists(combined):
            with open(combined) as f:
                summaries = json.load(f)
    return summaries


def load_raw(results_dir: str) -> dict[str, list[dict]]:
    raws = {}
    for proto in ["tcp", "udp", "ws"]:
        path = os.path.join(results_dir, f"{proto}_raw.csv")
        if os.path.exists(path):
            with open(path) as f:
                raws[proto] = list(csv.DictReader(f))
    return raws


def load_anomalies(results_dir: str) -> dict:
    path = os.path.join(results_dir, "anomaly_report.json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {"total_anomalies": 0, "anomalies": []}


def compare_runs(baseline_summaries: list[dict], mitm_summaries: list[dict]):
    """Compare baseline vs MITM results side by side."""
    print(f"\n{'=' * 100}")
    print("  BASELINE vs MITM — Side-by-Side Comparison")
    print(f"{'=' * 100}")

    # Match protocols
    baseline_map = {s["protocol"]: s for s in baseline_summaries}
    mitm_map = {s["protocol"]: s for s in mitm_summaries}

    for proto in ["TCP", "UDP", "WebSocket"]:
        bl = baseline_map.get(proto)
        mt = mitm_map.get(proto)
        if not bl and not mt:
            continue

        print(f"\n  ── {proto} ──")
        print(f"  {'Metric':<30} {'Baseline':>15} {'MITM':>15} {'Delta':>15}")
        print(f"  {'-'*75}")

        metrics = [
            ("Packet Loss %", "packet_loss_pct"),
            ("Avg RTT (ms)", "rtt_avg_ms"),
            ("P95 RTT (ms)", "rtt_p95_ms"),
            ("Max RTT (ms)", "rtt_max_ms"),
            ("Jitter (ms)", "jitter_ms"),
        ]

        for label, key in metrics:
            bl_val = bl.get(key) if bl else None
            mt_val = mt.get(key) if mt else None

            bl_str = f"{bl_val:.3f}" if bl_val is not None else "N/A"
            mt_str = f"{mt_val:.3f}" if mt_val is not None else "N/A"

            if bl_val is not None and mt_val is not None:
                delta = mt_val - bl_val
                pct = (delta / bl_val * 100) if bl_val != 0 else float('inf')
                delta_str = f"{delta:+.3f} ({pct:+.1f}%)"
            else:
                delta_str = "N/A"

            print(f"  {label:<30} {bl_str:>15} {mt_str:>15} {delta_str:>15}")

    print(f"\n{'=' * 100}")


def plot_comparison(baseline_raws: dict, mitm_raws: dict, out_dir: str):
    """Generate comparison charts."""
    try:
        import matplotlib.pyplot as plt
        import matplotlib
        matplotlib.use('Agg')

        os.makedirs(out_dir, exist_ok=True)

        # RTT comparison over time
        fig, axes = plt.subplots(1, 3, figsize=(18, 5))
        proto_names = {"tcp": "TCP", "udp": "UDP", "ws": "WebSocket"}

        for idx, proto in enumerate(["tcp", "udp", "ws"]):
            ax = axes[idx]
            for label, raws, color, alpha in [
                ("Baseline", baseline_raws, "#2196F3", 0.7),
                ("MITM", mitm_raws, "#F44336", 0.7),
            ]:
                rows = raws.get(proto, [])
                seqs = []
                rtts = []
                for r in rows:
                    if r.get("rtt_ms") and r["rtt_ms"] not in ("None", ""):
                        seqs.append(int(r["seq"]))
                        rtts.append(float(r["rtt_ms"]))
                ax.plot(seqs, rtts, label=label, color=color, alpha=alpha, linewidth=1)

            ax.set_title(proto_names.get(proto, proto), fontweight="bold")
            ax.set_xlabel("Packet Sequence")
            ax.set_ylabel("RTT (ms)")
            ax.legend()
            ax.grid(True, alpha=0.3)

        fig.suptitle("RTT Comparison: Baseline (Direct) vs MITM (Proxied)", fontsize=14, fontweight="bold")
        plt.tight_layout()
        path = os.path.join(out_dir, "rtt_baseline_vs_mitm.png")
        plt.savefig(path, dpi=150)
        plt.close()
        print(f"  Saved: {path}")

    except ImportError:
        print("  [skip] matplotlib not installed — skipping charts")


def main():
    parser = argparse.ArgumentParser(description="Compare baseline vs MITM benchmark results")
    parser.add_argument("--baseline", default="results_baseline", help="Baseline results directory")
    parser.add_argument("--mitm", default="results_mitm", help="MITM results directory")
    parser.add_argument("--out-dir", default="figures", help="Output directory for charts")
    args = parser.parse_args()

    baseline_summaries = load_summaries(args.baseline)
    mitm_summaries = load_summaries(args.mitm)

    if not baseline_summaries:
        print(f"No baseline results found in {args.baseline}/")
        print("Run the client directly against the device first:")
        print(f"  python iot_client.py --host <DEVICE_IP> --results-dir {args.baseline}")
        return

    if not mitm_summaries:
        print(f"No MITM results found in {args.mitm}/")
        print("Run the client through the MITM proxy:")
        print(f"  python iot_client.py --host <MITM_IP> --results-dir {args.mitm}")
        return

    compare_runs(baseline_summaries, mitm_summaries)

    # Load and display anomalies from MITM run
    anomalies = load_anomalies(args.mitm)
    print(f"\n{'=' * 100}")
    print(f"  🔍 ANOMALIES DETECTED DURING MITM RUN: {anomalies['total_anomalies']}")
    print(f"{'=' * 100}")
    for i, a in enumerate(anomalies.get("anomalies", []), 1):
        print(f"  [{i}] {a['type']}: {a.get('verdict', '')}")
    print()

    # Generate comparison charts
    baseline_raws = load_raw(args.baseline)
    mitm_raws = load_raw(args.mitm)
    if baseline_raws and mitm_raws:
        print("Generating comparison charts...")
        plot_comparison(baseline_raws, mitm_raws, args.out_dir)


if __name__ == "__main__":
    main()
