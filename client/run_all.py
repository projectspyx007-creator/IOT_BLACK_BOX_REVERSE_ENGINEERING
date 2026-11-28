#!/usr/bin/env python3
"""
run_all.py — Run all three protocol benchmarks sequentially and produce a comparison report.

Usage (on client Mac):
  python run_all.py --host <SERVER_IP> --packets 200

This script:
  1. Runs TCP benchmark
  2. Runs UDP benchmark
  3. Runs WebSocket benchmark
  4. Merges all summaries
  5. Prints a comparison table
  6. Saves results/comparison.json and results/comparison.csv
"""

import subprocess
import sys
import os
import json
import csv
import argparse


def run_benchmark(script: str, host: str, port: int, packets: int, interval: float, timeout: float, out: str):
    cmd = [
        sys.executable, script,
        "--host", host,
        "--port", str(port),
        "--packets", str(packets),
        "--interval", str(interval),
        "--out", out,
    ]
    if "udp" in script or "ws" in script:
        cmd += ["--timeout", str(timeout)]

    print(f"\n{'#'*60}")
    print(f"# Running: {os.path.basename(script)}")
    print(f"{'#'*60}")
    subprocess.run(cmd, check=False)


def load_summary(path: str) -> dict | None:
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return None


def print_comparison_table(summaries: list[dict]):
    if not summaries:
        print("No summaries to compare.")
        return

    keys = [
        "protocol", "packets_sent", "packets_received", "packet_loss_pct",
        "rtt_min_ms", "rtt_avg_ms", "rtt_max_ms", "rtt_p95_ms",
        "jitter_ms", "total_bytes_sent", "total_bytes_recv"
    ]
    col_w = 22

    print(f"\n{'='*80}")
    print("  PROTOCOL COMPARISON — IoT Inter-Mac Benchmark")
    print(f"{'='*80}")
    header = f"{'Metric':<30}" + "".join(f"{s.get('protocol', '?'):>{col_w}}" for s in summaries)
    print(header)
    print("-" * (30 + col_w * len(summaries)))

    for key in keys[1:]:  # skip protocol row
        label = key.replace("_", " ").title()
        row = f"{label:<30}"
        for s in summaries:
            val = s.get(key)
            if val is None:
                row += f"{'N/A':>{col_w}}"
            elif isinstance(val, float):
                row += f"{val:>{col_w}.3f}"
            else:
                row += f"{str(val):>{col_w}}"
        print(row)

    print(f"{'='*80}")

    # Quick verdict
    loss_key = "packet_loss_pct"
    rtt_key = "rtt_avg_ms"
    jitter_key = "jitter_ms"

    best_loss = min(summaries, key=lambda s: s.get(loss_key) or 999)
    best_rtt = min(summaries, key=lambda s: s.get(rtt_key) or 999)
    best_jitter = min(summaries, key=lambda s: s.get(jitter_key) or 999)
    best_spike = min(summaries, key=lambda s: s.get("rtt_max_ms") or 999)

    print(f"\n  🏆  VERDICT")
    print(f"  Lowest packet loss   → {best_loss['protocol']} ({best_loss.get(loss_key)}%)")
    print(f"  Lowest avg RTT       → {best_rtt['protocol']} ({best_rtt.get(rtt_key)} ms)")
    print(f"  Lowest jitter        → {best_jitter['protocol']} ({best_jitter.get(jitter_key)} ms)")
    print(f"  Lowest max RTT spike → {best_spike['protocol']} ({best_spike.get('rtt_max_ms')} ms)")
    print(f"{'='*80}\n")


def main():
    parser = argparse.ArgumentParser(description="Run all 3 protocol benchmarks and compare")
    parser.add_argument("--host", required=True, help="Server Mac IP address")
    parser.add_argument("--packets", type=int, default=100)
    parser.add_argument("--interval", type=float, default=0.05)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--results-dir", default="../results")
    args = parser.parse_args()

    os.makedirs(args.results_dir, exist_ok=True)
    script_dir = os.path.dirname(os.path.abspath(__file__))

    benchmarks = [
        (os.path.join(script_dir, "benchmark_tcp.py"), 5050, os.path.join(args.results_dir, "tcp_raw.csv")),
        (os.path.join(script_dir, "benchmark_udp.py"), 5051, os.path.join(args.results_dir, "udp_raw.csv")),
        (os.path.join(script_dir, "benchmark_ws.py"),  5052, os.path.join(args.results_dir, "ws_raw.csv")),
    ]

    for script, port, out in benchmarks:
        run_benchmark(script, args.host, port, args.packets, args.interval, args.timeout, out)

    # Collect summaries
    summaries = []
    for _, _, out in benchmarks:
        summary_path = out.replace("_raw.csv", "_summary.json")
        s = load_summary(summary_path)
        if s:
            summaries.append(s)

    print_comparison_table(summaries)

    # Save combined comparison
    comparison_json = os.path.join(args.results_dir, "comparison.json")
    with open(comparison_json, "w") as f:
        json.dump(summaries, f, indent=2)

    comparison_csv = os.path.join(args.results_dir, "comparison.csv")
    if summaries:
        with open(comparison_csv, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=summaries[0].keys())
            writer.writeheader()
            writer.writerows(summaries)

    print(f"Comparison saved:")
    print(f"  JSON → {comparison_json}")
    print(f"  CSV  → {comparison_csv}")


if __name__ == "__main__":
    main()
