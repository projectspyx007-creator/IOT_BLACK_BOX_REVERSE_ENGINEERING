"""
benchmark_ws.py — WebSocket protocol benchmarker for inter-Mac IoT testing.
Requires: pip install websockets

Usage (on client Mac):
  python benchmark_ws.py --host <SERVER_IP> --packets 200 --interval 0.05
"""

import asyncio
import websockets
import time
import argparse
import csv
import json
import os
import statistics

MAGIC = bytes([0xAA, 0x55])
PROTOCOL_VERSION = 0x01


def xor_checksum(data: bytes) -> int:
    cs = 0
    for b in data:
        cs ^= b
    return cs


def build_frame(msg_type: int, seq: int, payload: bytes) -> bytes:
    header = MAGIC + bytes([PROTOCOL_VERSION, msg_type, seq]) + len(payload).to_bytes(2, "big")
    cs = xor_checksum(header[2:] + payload)
    return header + payload + bytes([cs])


async def run_benchmark(host: str, port: int, num_packets: int, interval: float, timeout: float) -> list[dict]:
    results = []
    uri = f"ws://{host}:{port}"
    print(f"[WS] Connecting to {uri}")

    try:
        async with websockets.connect(uri, open_timeout=10) as ws:
            print(f"[WS] Connected!")
            for i in range(num_packets):
                seq = i % 256
                msg_type = 0x01 if i % 2 == 0 else 0x02
                payload = b"" if msg_type == 0x01 else bytes([i % 2])
                frame = build_frame(msg_type, seq, payload)
                sent_bytes = len(frame)

                t_send = time.perf_counter()
                try:
                    await ws.send(frame)
                    response = await asyncio.wait_for(ws.recv(), timeout=timeout)
                    t_recv = time.perf_counter()
                    rtt_ms = (t_recv - t_send) * 1000

                    if isinstance(response, str):
                        response = response.encode()

                    results.append({
                        "protocol": "WebSocket",
                        "seq": i,
                        "sent": True,
                        "received": True,
                        "rtt_ms": rtt_ms,
                        "sent_bytes": sent_bytes,
                        "recv_bytes": len(response),
                    })
                    print(f"  pkt {i:03d} | RTT: {rtt_ms:.2f} ms | {sent_bytes}→{len(response)} bytes")

                except asyncio.TimeoutError:
                    results.append({
                        "protocol": "WebSocket",
                        "seq": i,
                        "sent": True,
                        "received": False,
                        "rtt_ms": None,
                        "sent_bytes": sent_bytes,
                        "recv_bytes": 0,
                    })
                    print(f"  pkt {i:03d} | TIMEOUT")

                await asyncio.sleep(interval)

    except (websockets.exceptions.WebSocketException, OSError, ConnectionRefusedError) as e:
        print(f"[WS] Connection error: {e}")

    return results


def summarise(results: list[dict]) -> dict:
    rtts = [r["rtt_ms"] for r in results if r["rtt_ms"] is not None]
    n_sent = sum(1 for r in results if r["sent"])
    n_recv = sum(1 for r in results if r["received"])
    loss_pct = (1 - n_recv / n_sent) * 100 if n_sent else 0
    jitter = statistics.stdev(rtts) if len(rtts) > 1 else 0

    return {
        "protocol": "WebSocket",
        "packets_sent": n_sent,
        "packets_received": n_recv,
        "packet_loss_pct": round(loss_pct, 2),
        "rtt_min_ms": round(min(rtts), 3) if rtts else None,
        "rtt_max_ms": round(max(rtts), 3) if rtts else None,
        "rtt_avg_ms": round(statistics.mean(rtts), 3) if rtts else None,
        "rtt_p95_ms": round(sorted(rtts)[int(len(rtts) * 0.95)], 3) if rtts else None,
        "jitter_ms": round(jitter, 3),
        "total_bytes_sent": sum(r["sent_bytes"] for r in results),
        "total_bytes_recv": sum(r["recv_bytes"] for r in results),
    }


def main():
    parser = argparse.ArgumentParser(description="WebSocket benchmark for inter-Mac IoT testing")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=5052)
    parser.add_argument("--packets", type=int, default=100)
    parser.add_argument("--interval", type=float, default=0.05)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--out", default="../results/ws_raw.csv")
    args = parser.parse_args()

    print(f"\n{'='*50}")
    print(f"  WEBSOCKET BENCHMARK  |  target: {args.host}:{args.port}")
    print(f"  packets={args.packets}  interval={args.interval}s")
    print(f"{'='*50}\n")

    results = asyncio.run(run_benchmark(args.host, args.port, args.packets, args.interval, args.timeout))
    if not results:
        print("No results collected.")
        return

    summary = summarise(results)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)

    summary_path = args.out.replace("_raw.csv", "_summary.json")
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"\n{'='*50}")
    print("  WEBSOCKET SUMMARY")
    print(f"{'='*50}")
    for k, v in summary.items():
        print(f"  {k:<25} {v}")
    print(f"\nRaw data → {args.out}")
    print(f"Summary  → {summary_path}")


if __name__ == "__main__":
    main()
