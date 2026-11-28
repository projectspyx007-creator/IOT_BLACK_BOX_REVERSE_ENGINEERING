#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║  LAPTOP 3 — Windows — LEGITIMATE IoT CONTROLLER CLIENT      ║
║  Sends commands to what it thinks is the smart bulb          ║
║  Benchmarks TCP, UDP, WebSocket with MITM detection          ║
╚══════════════════════════════════════════════════════════════╝

The legitimate client. It connects to what it believes is the IoT
smart bulb — but in our demo, it connects to the MITM proxy
(Laptop 2) instead. This client also includes anomaly detection
that can discover it's being attacked.

RUN ON: Windows laptop
USAGE: python iot_client.py --host <MITM_PROXY_IP> --packets 200 --mode full
DEPS:  pip install websockets matplotlib pandas
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import socket
import asyncio
import time
import json
import csv
import argparse
import statistics
import logging
from datetime import datetime

try:
    import websockets
except ImportError:
    print("ERROR: Install websockets — pip install websockets")
    sys.exit(1)

from common.protocol import (
    xor_checksum, build_packet, parse_packet, msg_type_name, hex_dump,
    receive_tcp_packet,
    MSG_GET_STATUS, MSG_SET_POWER, MSG_SET_BRIGHTNESS, MSG_SET_COLOR,
    MSG_SET_SCHEDULE, MSG_GET_DEVICE_INFO, MSG_FIRMWARE_CHECK, MSG_HEARTBEAT,
    STATUS_OK,
)

# ─── Logging ────────────────────────────────────────────────────
LOG_FMT = "%(asctime)s │ %(name)-6s │ %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FMT, datefmt="%H:%M:%S")
log = logging.getLogger("CLIENT")
log_det = logging.getLogger("DETECT")


# ═══════════════════════════════════════════════════════════════
# Anomaly Detector (MITM Detection)
# ═══════════════════════════════════════════════════════════════
class AnomalyDetector:
    """Detects signs of MITM attack from response analysis."""

    def __init__(self):
        self.anomalies: list[dict] = []
        self.rtt_history: list[float] = []
        self.expected_states: dict = {}  # seq -> expected response
        self.baseline_rtt = None
        self.lock = __import__("threading").Lock()

    def record_rtt(self, rtt_ms: float):
        with self.lock:
            self.rtt_history.append(rtt_ms)
            if len(self.rtt_history) == 20:
                self.baseline_rtt = statistics.mean(self.rtt_history)

    def check_rtt_anomaly(self, rtt_ms: float, seq: int, protocol: str):
        """Check if RTT is suspiciously high (proxy adds latency)."""
        if self.baseline_rtt is None:
            return
        # If RTT is more than 3x baseline, flag it
        if rtt_ms > self.baseline_rtt * 3 and rtt_ms > 5.0:
            anomaly = {
                "type": "HIGH_LATENCY",
                "timestamp": datetime.now().isoformat(),
                "protocol": protocol,
                "seq": seq,
                "rtt_ms": round(rtt_ms, 3),
                "baseline_ms": round(self.baseline_rtt, 3),
                "ratio": round(rtt_ms / self.baseline_rtt, 2),
                "verdict": "⚠️ POSSIBLE MITM — Unusual latency spike (proxy overhead?)"
            }
            with self.lock:
                self.anomalies.append(anomaly)
            log_det.warning(
                f"⚠️  LATENCY ANOMALY: RTT={rtt_ms:.1f}ms vs baseline={self.baseline_rtt:.1f}ms "
                f"({rtt_ms/self.baseline_rtt:.1f}x) — possible MITM proxy"
            )

    def check_response_integrity(self, sent_type: int, sent_payload: bytes,
                                  resp_payload: bytes, seq: int, protocol: str):
        """Check if response matches what we expect."""
        if sent_type == MSG_SET_BRIGHTNESS and len(sent_payload) == 1 and len(resp_payload) >= 2:
            # Response should echo: [status=0, power, brightness]
            # We sent brightness X, response should confirm X
            sent_brightness = sent_payload[0]
            # resp_payload is [status, power, brightness]
            if len(resp_payload) >= 3:
                resp_brightness = resp_payload[2]
                if resp_brightness != sent_brightness:
                    anomaly = {
                        "type": "VALUE_MISMATCH",
                        "timestamp": datetime.now().isoformat(),
                        "protocol": protocol,
                        "seq": seq,
                        "command": "SET_BRIGHTNESS",
                        "sent_value": sent_brightness,
                        "received_value": resp_brightness,
                        "verdict": "🚨 MITM DETECTED — Response brightness differs from request! Data was tampered!"
                    }
                    with self.lock:
                        self.anomalies.append(anomaly)
                    log_det.error(
                        f"🚨 VALUE MISMATCH: Sent brightness={sent_brightness}, "
                        f"got back={resp_brightness} — DATA TAMPERING DETECTED!"
                    )

        if sent_type == MSG_SET_COLOR and len(sent_payload) == 3 and len(resp_payload) >= 3:
            # Check if color was tampered
            # resp_payload is [status, R, G, B]
            if len(resp_payload) >= 4:
                sent_rgb = (sent_payload[0], sent_payload[1], sent_payload[2])
                resp_rgb = (resp_payload[1], resp_payload[2], resp_payload[3])
                if sent_rgb != resp_rgb:
                    anomaly = {
                        "type": "COLOR_MISMATCH",
                        "timestamp": datetime.now().isoformat(),
                        "protocol": protocol,
                        "seq": seq,
                        "command": "SET_COLOR",
                        "sent_rgb": sent_rgb,
                        "received_rgb": resp_rgb,
                        "verdict": "🚨 MITM DETECTED — Color values were modified in transit!"
                    }
                    with self.lock:
                        self.anomalies.append(anomaly)
                    log_det.error(
                        f"🚨 COLOR MISMATCH: Sent RGB{sent_rgb}, got back RGB{resp_rgb} "
                        f"— COLOR TAMPERING DETECTED!"
                    )

    def check_packet_loss_rate(self, total_sent: int, total_recv: int, protocol: str):
        """Check if loss rate is abnormally high (drop attack)."""
        if total_sent == 0:
            return
        loss_pct = (1 - total_recv / total_sent) * 100
        if loss_pct > 5.0:
            anomaly = {
                "type": "HIGH_PACKET_LOSS",
                "timestamp": datetime.now().isoformat(),
                "protocol": protocol,
                "loss_pct": round(loss_pct, 2),
                "verdict": f"⚠️ POSSIBLE DoS — {loss_pct:.1f}% packet loss detected"
            }
            with self.lock:
                self.anomalies.append(anomaly)
            log_det.warning(f"⚠️  HIGH LOSS: {loss_pct:.1f}% — possible drop attack")

    def report(self) -> list[dict]:
        with self.lock:
            return list(self.anomalies)


# ═══════════════════════════════════════════════════════════════
# Command Sequence Generator
# ═══════════════════════════════════════════════════════════════
def generate_command_sequence(num_packets: int) -> list[dict]:
    """Generate a realistic sequence of IoT commands."""
    import random
    commands = []
    for i in range(num_packets):
        seq = i % 256
        roll = random.random()

        if roll < 0.15:
            # GET STATUS
            commands.append({"type": MSG_GET_STATUS, "seq": seq, "payload": b"", "desc": "GET_STATUS"})
        elif roll < 0.30:
            # SET POWER
            power = random.choice([0, 1])
            commands.append({"type": MSG_SET_POWER, "seq": seq, "payload": bytes([power]),
                             "desc": f"SET_POWER {'ON' if power else 'OFF'}"})
        elif roll < 0.50:
            # SET BRIGHTNESS
            brightness = random.randint(0, 100)
            commands.append({"type": MSG_SET_BRIGHTNESS, "seq": seq, "payload": bytes([brightness]),
                             "desc": f"SET_BRIGHTNESS {brightness}%"})
        elif roll < 0.65:
            # SET COLOR
            r, g, b = random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)
            commands.append({"type": MSG_SET_COLOR, "seq": seq, "payload": bytes([r, g, b]),
                             "desc": f"SET_COLOR RGB({r},{g},{b})"})
        elif roll < 0.75:
            # GET DEVICE INFO
            commands.append({"type": MSG_GET_DEVICE_INFO, "seq": seq, "payload": b"",
                             "desc": "GET_DEVICE_INFO"})
        elif roll < 0.85:
            # HEARTBEAT
            commands.append({"type": MSG_HEARTBEAT, "seq": seq, "payload": b"",
                             "desc": "HEARTBEAT"})
        elif roll < 0.92:
            # SET SCHEDULE
            hour = random.randint(0, 23)
            minute = random.randint(0, 59)
            action = random.choice([0, 1])
            brightness = random.randint(0, 100)
            commands.append({"type": MSG_SET_SCHEDULE, "seq": seq,
                             "payload": bytes([hour, minute, action, brightness, 1]),
                             "desc": f"SET_SCHEDULE {hour:02d}:{minute:02d}"})
        else:
            # FIRMWARE CHECK
            commands.append({"type": MSG_FIRMWARE_CHECK, "seq": seq, "payload": b"",
                             "desc": "FIRMWARE_CHECK"})

    return commands


# ═══════════════════════════════════════════════════════════════
# TCP Benchmark
# ═══════════════════════════════════════════════════════════════
def run_tcp_benchmark(host: str, port: int, commands: list[dict],
                      interval: float, detector: AnomalyDetector) -> list[dict]:
    results = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)

    try:
        sock.connect((host, port))
        log.info(f"[TCP] Connected to {host}:{port}")

        for i, cmd in enumerate(commands):
            packet = build_packet(cmd["type"], cmd["seq"], cmd["payload"])
            sent_bytes = len(packet)

            t_send = time.perf_counter()
            try:
                sock.sendall(packet)
                raw_resp = receive_tcp_packet(sock)
                t_recv = time.perf_counter()

                if raw_resp is None:
                    results.append(make_result("TCP", i, cmd, True, False, None, sent_bytes, 0))
                    continue

                rtt_ms = (t_recv - t_send) * 1000
                detector.record_rtt(rtt_ms)
                detector.check_rtt_anomaly(rtt_ms, cmd["seq"], "TCP")

                # Parse response and check integrity
                try:
                    resp_parsed = parse_packet(raw_resp)
                    # Response payload starts with status byte
                    resp_payload = resp_parsed["payload"]
                    if len(resp_payload) > 0:
                        detector.check_response_integrity(
                            cmd["type"], cmd["payload"], resp_payload, cmd["seq"], "TCP"
                        )
                except ValueError:
                    pass

                results.append(make_result("TCP", i, cmd, True, True, rtt_ms, sent_bytes, len(raw_resp)))
                log.info(f"  pkt {i:03d} │ {cmd['desc']:<30s} │ RTT: {rtt_ms:.2f}ms │ {sent_bytes}→{len(raw_resp)}B")

            except socket.timeout:
                results.append(make_result("TCP", i, cmd, True, False, None, sent_bytes, 0))
                log.warning(f"  pkt {i:03d} │ {cmd['desc']:<30s} │ TIMEOUT")

            time.sleep(interval)

    except ConnectionRefusedError:
        log.error(f"[TCP] Connection refused — is the target running on {host}:{port}?")
    finally:
        sock.close()

    return results


# ═══════════════════════════════════════════════════════════════
# UDP Benchmark
# ═══════════════════════════════════════════════════════════════
def run_udp_benchmark(host: str, port: int, commands: list[dict],
                      interval: float, timeout: float, detector: AnomalyDetector) -> list[dict]:
    results = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    log.info(f"[UDP] Benchmarking {host}:{port}")

    for i, cmd in enumerate(commands):
        dgram = build_packet(cmd["type"], cmd["seq"], cmd["payload"])
        sent_bytes = len(dgram)

        t_send = time.perf_counter()
        try:
            sock.sendto(dgram, (host, port))
            response, _ = sock.recvfrom(2048)
            t_recv = time.perf_counter()
            rtt_ms = (t_recv - t_send) * 1000

            detector.record_rtt(rtt_ms)
            detector.check_rtt_anomaly(rtt_ms, cmd["seq"], "UDP")

            try:
                resp_parsed = parse_packet(response)
                detector.check_response_integrity(
                    cmd["type"], cmd["payload"], resp_parsed["payload"], cmd["seq"], "UDP"
                )
            except ValueError:
                pass

            results.append(make_result("UDP", i, cmd, True, True, rtt_ms, sent_bytes, len(response)))
            log.info(f"  pkt {i:03d} │ {cmd['desc']:<30s} │ RTT: {rtt_ms:.2f}ms │ {sent_bytes}→{len(response)}B")

        except socket.timeout:
            results.append(make_result("UDP", i, cmd, True, False, None, sent_bytes, 0))
            log.warning(f"  pkt {i:03d} │ {cmd['desc']:<30s} │ LOST")

        time.sleep(interval)

    sock.close()
    return results


# ═══════════════════════════════════════════════════════════════
# WebSocket Benchmark
# ═══════════════════════════════════════════════════════════════
async def run_ws_benchmark(host: str, port: int, commands: list[dict],
                           interval: float, timeout: float, detector: AnomalyDetector) -> list[dict]:
    results = []
    uri = f"ws://{host}:{port}"
    log.info(f"[WS] Connecting to {uri}")

    try:
        async with websockets.connect(uri, open_timeout=10) as ws:
            log.info(f"[WS] Connected!")

            for i, cmd in enumerate(commands):
                frame = build_packet(cmd["type"], cmd["seq"], cmd["payload"])
                sent_bytes = len(frame)

                t_send = time.perf_counter()
                try:
                    await ws.send(frame)
                    response = await asyncio.wait_for(ws.recv(), timeout=timeout)
                    t_recv = time.perf_counter()

                    if isinstance(response, str):
                        response = response.encode()

                    rtt_ms = (t_recv - t_send) * 1000
                    detector.record_rtt(rtt_ms)
                    detector.check_rtt_anomaly(rtt_ms, cmd["seq"], "WS")

                    try:
                        resp_parsed = parse_packet(response)
                        detector.check_response_integrity(
                            cmd["type"], cmd["payload"], resp_parsed["payload"], cmd["seq"], "WS"
                        )
                    except ValueError:
                        pass

                    results.append(make_result("WS", i, cmd, True, True, rtt_ms, sent_bytes, len(response)))
                    log.info(f"  pkt {i:03d} │ {cmd['desc']:<30s} │ RTT: {rtt_ms:.2f}ms")

                except asyncio.TimeoutError:
                    results.append(make_result("WS", i, cmd, True, False, None, sent_bytes, 0))
                    log.warning(f"  pkt {i:03d} │ {cmd['desc']:<30s} │ TIMEOUT")

                await asyncio.sleep(interval)

    except (websockets.exceptions.WebSocketException, OSError, ConnectionRefusedError) as e:
        log.error(f"[WS] Connection error: {e}")

    return results


# ═══════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════
def make_result(protocol, idx, cmd, sent, received, rtt_ms, sent_bytes, recv_bytes) -> dict:
    return {
        "protocol": protocol,
        "seq": idx,
        "command": cmd["desc"],
        "msg_type": f"0x{cmd['type']:02X}",
        "sent": sent,
        "received": received,
        "rtt_ms": round(rtt_ms, 3) if rtt_ms is not None else None,
        "sent_bytes": sent_bytes,
        "recv_bytes": recv_bytes,
    }


def summarise(results: list[dict], protocol: str) -> dict:
    rtts = [r["rtt_ms"] for r in results if r["rtt_ms"] is not None]
    n_sent = sum(1 for r in results if r["sent"])
    n_recv = sum(1 for r in results if r["received"])
    loss_pct = (1 - n_recv / n_sent) * 100 if n_sent else 0
    jitter = statistics.stdev(rtts) if len(rtts) > 1 else 0

    return {
        "protocol": protocol,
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


def save_results(results: list[dict], csv_path: str, summary: dict, summary_path: str):
    os.makedirs(os.path.dirname(csv_path) if os.path.dirname(csv_path) else ".", exist_ok=True)
    if results:
        with open(csv_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=results[0].keys())
            writer.writeheader()
            writer.writerows(results)
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)


def print_comparison(summaries: list[dict]):
    if not summaries:
        return
    col_w = 22
    print(f"\n{'=' * 90}")
    print("  PROTOCOL COMPARISON — IoT MITM Benchmark")
    print(f"{'=' * 90}")
    header = f"{'Metric':<30}" + "".join(f"{s['protocol']:>{col_w}}" for s in summaries)
    print(header)
    print("-" * (30 + col_w * len(summaries)))

    keys = ["packets_sent", "packets_received", "packet_loss_pct",
            "rtt_min_ms", "rtt_avg_ms", "rtt_max_ms", "rtt_p95_ms",
            "jitter_ms", "total_bytes_sent", "total_bytes_recv"]

    for key in keys:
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
    print(f"{'=' * 90}")


def print_anomaly_report(detector: AnomalyDetector):
    anomalies = detector.report()
    print(f"\n{'=' * 90}")
    print("  🔍 MITM DETECTION / ANOMALY REPORT")
    print(f"{'=' * 90}")

    if not anomalies:
        print("  ✅ No anomalies detected — connection appears clean")
        print("     (Note: a skilled attacker may evade basic detection)")
    else:
        print(f"  🚨 {len(anomalies)} ANOMALIES DETECTED:\n")
        for i, a in enumerate(anomalies, 1):
            print(f"  [{i}] Type: {a['type']}")
            print(f"      Protocol: {a.get('protocol', 'N/A')}")
            print(f"      Time: {a['timestamp']}")
            if "seq" in a:
                print(f"      Sequence: {a['seq']}")
            if "rtt_ms" in a:
                print(f"      RTT: {a['rtt_ms']}ms (baseline: {a.get('baseline_ms', '?')}ms)")
            if "sent_value" in a:
                print(f"      Sent: {a['sent_value']} → Received: {a['received_value']}")
            if "sent_rgb" in a:
                print(f"      Sent: RGB{a['sent_rgb']} → Received: RGB{a['received_rgb']}")
            print(f"      Verdict: {a['verdict']}")
            print()

    print(f"{'=' * 90}\n")


# ═══════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(description="IoT Controller Client (Laptop 3 — Windows)")
    parser.add_argument("--host", required=True,
                        help="Target IP — point to MITM proxy (Laptop 2) or directly to device (Laptop 1)")
    parser.add_argument("--packets", type=int, default=100, help="Packets per protocol")
    parser.add_argument("--interval", type=float, default=0.05, help="Inter-packet delay (s)")
    parser.add_argument("--timeout", type=float, default=2.0, help="Per-packet timeout (s)")
    parser.add_argument("--tcp-port", type=int, default=5050)
    parser.add_argument("--udp-port", type=int, default=5051)
    parser.add_argument("--ws-port", type=int, default=5052)
    parser.add_argument("--mode", choices=["tcp", "udp", "ws", "all"], default="all",
                        help="Which protocols to benchmark")
    parser.add_argument("--results-dir", default="results", help="Output directory")
    args = parser.parse_args()

    detector = AnomalyDetector()

    banner = f"""
╔══════════════════════════════════════════════════════════════╗
║       IoT CONTROLLER CLIENT — LAPTOP 3 (Windows)            ║
╠══════════════════════════════════════════════════════════════╣
║  Target     : {args.host:<44s}║
║  Packets    : {args.packets:<44d}║
║  Interval   : {args.interval:<44.3f}║
║  Mode       : {args.mode.upper():<44s}║
╠══════════════════════════════════════════════════════════════╣
║  This client connects to the target (which may be the MITM  ║
║  proxy). It includes anomaly detection to discover attacks.  ║
╚══════════════════════════════════════════════════════════════╝
"""
    print(banner)

    os.makedirs(args.results_dir, exist_ok=True)
    summaries = []

    # Generate realistic command sequences
    commands = generate_command_sequence(args.packets)

    # ── TCP ──
    if args.mode in ("tcp", "all"):
        print(f"\n{'#' * 60}")
        print(f"# TCP BENCHMARK → {args.host}:{args.tcp_port}")
        print(f"{'#' * 60}\n")
        tcp_results = run_tcp_benchmark(args.host, args.tcp_port, commands, args.interval, detector)
        if tcp_results:
            tcp_summary = summarise(tcp_results, "TCP")
            save_results(tcp_results,
                         os.path.join(args.results_dir, "tcp_raw.csv"),
                         tcp_summary,
                         os.path.join(args.results_dir, "tcp_summary.json"))
            summaries.append(tcp_summary)
            detector.check_packet_loss_rate(tcp_summary["packets_sent"],
                                            tcp_summary["packets_received"], "TCP")

    # ── UDP ──
    if args.mode in ("udp", "all"):
        print(f"\n{'#' * 60}")
        print(f"# UDP BENCHMARK → {args.host}:{args.udp_port}")
        print(f"{'#' * 60}\n")
        udp_results = run_udp_benchmark(args.host, args.udp_port, commands,
                                         args.interval, args.timeout, detector)
        if udp_results:
            udp_summary = summarise(udp_results, "UDP")
            save_results(udp_results,
                         os.path.join(args.results_dir, "udp_raw.csv"),
                         udp_summary,
                         os.path.join(args.results_dir, "udp_summary.json"))
            summaries.append(udp_summary)
            detector.check_packet_loss_rate(udp_summary["packets_sent"],
                                            udp_summary["packets_received"], "UDP")

    # ── WebSocket ──
    if args.mode in ("ws", "all"):
        print(f"\n{'#' * 60}")
        print(f"# WEBSOCKET BENCHMARK → {args.host}:{args.ws_port}")
        print(f"{'#' * 60}\n")
        ws_results = asyncio.run(
            run_ws_benchmark(args.host, args.ws_port, commands,
                             args.interval, args.timeout, detector)
        )
        if ws_results:
            ws_summary = summarise(ws_results, "WebSocket")
            save_results(ws_results,
                         os.path.join(args.results_dir, "ws_raw.csv"),
                         ws_summary,
                         os.path.join(args.results_dir, "ws_summary.json"))
            summaries.append(ws_summary)
            detector.check_packet_loss_rate(ws_summary["packets_sent"],
                                            ws_summary["packets_received"], "WS")

    # ── Results ──
    print_comparison(summaries)
    print_anomaly_report(detector)

    # Save combined results
    if summaries:
        with open(os.path.join(args.results_dir, "comparison.json"), "w") as f:
            json.dump(summaries, f, indent=2)

    # Save anomaly report
    anomalies = detector.report()
    with open(os.path.join(args.results_dir, "anomaly_report.json"), "w") as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "target": args.host,
            "total_anomalies": len(anomalies),
            "anomalies": anomalies,
        }, f, indent=2)

    print(f"Results saved to: {args.results_dir}/")
    print(f"Anomaly report:   {args.results_dir}/anomaly_report.json")


if __name__ == "__main__":
    main()
