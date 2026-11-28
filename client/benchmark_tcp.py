"""
benchmark_tcp.py — TCP protocol benchmarker for inter-Mac IoT testing.

Metrics collected per packet:
  - RTT (round-trip time) in ms
  - Sequence number tracking (for loss detection)
  - Throughput (bytes/s)
  - Jitter (variance in RTT)

Usage (on client Mac):
  python benchmark_tcp.py --host <SERVER_IP> --packets 200 --interval 0.05
"""

import socket
import time
import argparse
import csv
import json
import os
import statistics

PROTOCOL_VERSION = 0x01
MAGIC = bytes([0xAA, 0x55])


def xor_checksum(data: bytes) -> int:
    cs = 0
    for b in data:
        cs ^= b
    return cs


def build_packet(msg_type: int, seq: int, payload: bytes) -> bytes:
    header = MAGIC + bytes([PROTOCOL_VERSION, msg_type, seq]) + len(payload).to_bytes(2, "big")
    cs = xor_checksum(header[2:] + payload)
    return header + payload + bytes([cs])


def receive_exactly(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def receive_response(sock: socket.socket):
    header = receive_exactly(sock, 7)
    if header is None:
        return None
    payload_len = int.from_bytes(header[5:7], "big")
    rest = receive_exactly(sock, payload_len + 1)
    if rest is None:
        return None
    return header + rest


def run_benchmark(host: str, port: int, num_packets: int, interval: float) -> list[dict]:
    results = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)

    try:
        sock.connect((host, port))
        print(f"[TCP] Connected to {host}:{port}")

        for i in range(num_packets):
            seq = i % 256
            # Alternate between GET STATUS (0x01) and SET POWER (0x02)
            msg_type = 0x01 if i % 2 == 0 else 0x02
            payload = b"" if msg_type == 0x01 else bytes([i % 2])

            packet = build_packet(msg_type, seq, payload)
            sent_bytes = len(packet)

            t_send = time.perf_counter()
            try:
                sock.sendall(packet)
                response = receive_response(sock)
                t_recv = time.perf_counter()

                if response is None:
                    results.append({
                        "protocol": "TCP",
                        "seq": i,
                        "sent": True,
                        "received": False,
                        "rtt_ms": None,
                        "sent_bytes": sent_bytes,
                        "recv_bytes": 0,
                    })
                    continue

                rtt_ms = (t_recv - t_send) * 1000
                results.append({
                    "protocol": "TCP",
                    "seq": i,
                    "sent": True,
                    "received": True,
                    "rtt_ms": rtt_ms,
                    "sent_bytes": sent_bytes,
                    "recv_bytes": len(response),
                })
                print(f"  pkt {i:03d} | RTT: {rtt_ms:.2f} ms | {sent_bytes}→{len(response)} bytes")

            except socket.timeout:
                results.append({
                    "protocol": "TCP",
                    "seq": i,
                    "sent": True,
                    "received": False,
                    "rtt_ms": None,
                    "sent_bytes": sent_bytes,
                    "recv_bytes": 0,
                })
                print(f"  pkt {i:03d} | TIMEOUT")

            time.sleep(interval)

    except ConnectionRefusedError:
        print(f"[TCP] Connection refused — is the server running on {host}:{port}?")
    finally:
        sock.close()

    return results


def summarise(results: list[dict]) -> dict:
    rtts = [r["rtt_ms"] for r in results if r["rtt_ms"] is not None]
    total_sent = sum(r["sent_bytes"] for r in results)
    total_recv = sum(r["recv_bytes"] for r in results)
    n_sent = sum(1 for r in results if r["sent"])
    n_recv = sum(1 for r in results if r["received"])
    loss_pct = (1 - n_recv / n_sent) * 100 if n_sent else 0
    jitter = statistics.stdev(rtts) if len(rtts) > 1 else 0

    return {
        "protocol": "TCP",
        "packets_sent": n_sent,
        "packets_received": n_recv,
        "packet_loss_pct": round(loss_pct, 2),
        "rtt_min_ms": round(min(rtts), 3) if rtts else None,
        "rtt_max_ms": round(max(rtts), 3) if rtts else None,
        "rtt_avg_ms": round(statistics.mean(rtts), 3) if rtts else None,
        "rtt_p95_ms": round(sorted(rtts)[int(len(rtts) * 0.95)], 3) if rtts else None,
        "jitter_ms": round(jitter, 3),
        "total_bytes_sent": total_sent,
        "total_bytes_recv": total_recv,
    }


def main():
    parser = argparse.ArgumentParser(description="TCP benchmark for inter-Mac IoT testing")
    parser.add_argument("--host", required=True, help="Server Mac IP address")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--packets", type=int, default=100, help="Number of packets to send")
    parser.add_argument("--interval", type=float, default=0.05, help="Inter-packet delay (s)")
    parser.add_argument("--out", default="../results/tcp_raw.csv", help="CSV output path")
    args = parser.parse_args()

    print(f"\n{'='*50}")
    print(f"  TCP BENCHMARK  |  target: {args.host}:{args.port}")
    print(f"  packets={args.packets}  interval={args.interval}s")
    print(f"{'='*50}\n")

    results = run_benchmark(args.host, args.port, args.packets, args.interval)
    summary = summarise(results)

    # Save raw CSV
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys() if results else [])
        writer.writeheader()
        writer.writerows(results)

    # Save summary JSON
    summary_path = args.out.replace("_raw.csv", "_summary.json")
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"\n{'='*50}")
    print("  TCP SUMMARY")
    print(f"{'='*50}")
    for k, v in summary.items():
        print(f"  {k:<25} {v}")
    print(f"\nRaw data → {args.out}")
    print(f"Summary  → {summary_path}")


if __name__ == "__main__":
    main()
