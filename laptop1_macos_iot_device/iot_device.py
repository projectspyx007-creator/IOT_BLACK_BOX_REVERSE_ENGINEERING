#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║  LAPTOP 1 — macOS — IoT SMART BULB DEVICE (VICTIM)         ║
║  Runs: TCP (5050), UDP (5051), WebSocket (5052) servers     ║
║  Simulates a full smart bulb with extended state            ║
╚══════════════════════════════════════════════════════════════╝

This is the IoT device (victim). It sits at one end of the network
and responds to control commands from what it believes is a legitimate
IoT controller. In our MITM setup, the attacker sits between this
device and the real client, intercepting all traffic.

RUN ON: macOS laptop
USAGE: python iot_device.py [--bind 0.0.0.0]
DEPS:  pip install websockets
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import socket
import threading
import asyncio
import time
import json
import logging
import argparse
import platform
from datetime import datetime

try:
    import websockets
except ImportError:
    print("ERROR: Install websockets — pip install websockets")
    sys.exit(1)

from common.protocol import (
    xor_checksum, build_response, parse_packet, msg_type_name, hex_dump,
    MSG_GET_STATUS, MSG_SET_POWER, MSG_SET_BRIGHTNESS, MSG_SET_COLOR,
    MSG_SET_SCHEDULE, MSG_GET_DEVICE_INFO, MSG_FIRMWARE_CHECK, MSG_HEARTBEAT,
    STATUS_OK, STATUS_INVALID, STATUS_UNKNOWN, receive_tcp_packet,
)

# ─── Logging ────────────────────────────────────────────────────
LOG_FMT = "%(asctime)s │ %(name)-4s │ %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FMT, datefmt="%H:%M:%S")
log_tcp = logging.getLogger("TCP")
log_udp = logging.getLogger("UDP")
log_ws  = logging.getLogger("WS")
log_dev = logging.getLogger("BULB")

# ─── Extended Bulb State ────────────────────────────────────────
class SmartBulb:
    """Simulated IoT smart bulb with full state."""

    DEVICE_ID = "BULB-MNB-001"
    FIRMWARE  = "2.4.1"
    MODEL     = "MacNetBench SmartBulb Pro"

    def __init__(self):
        self.lock = threading.Lock()
        self.power = 0           # 0=off, 1=on
        self.brightness = 50     # 0-100
        self.color_r = 255       # 0-255
        self.color_g = 255
        self.color_b = 255
        self.schedules = []      # list of dicts
        self.boot_time = time.time()
        self.cmd_count = 0
        self.last_cmd_time = None
        self.connections = {"tcp": 0, "udp": 0, "ws": 0}

    def process(self, msg_type: int, payload: bytes) -> tuple[int, bytes]:
        """Process a command and return (status, response_payload)."""
        with self.lock:
            self.cmd_count += 1
            self.last_cmd_time = time.time()

            if msg_type == MSG_GET_STATUS:
                return STATUS_OK, bytes([
                    self.power, self.brightness,
                    self.color_r, self.color_g, self.color_b,
                    len(self.schedules)
                ])

            elif msg_type == MSG_SET_POWER:
                if len(payload) != 1 or payload[0] not in (0, 1):
                    return STATUS_INVALID, b""
                self.power = payload[0]
                state = "ON 💡" if self.power else "OFF ⚫"
                log_dev.info(f"Power → {state}")
                return STATUS_OK, bytes([self.power, self.brightness])

            elif msg_type == MSG_SET_BRIGHTNESS:
                if len(payload) != 1 or payload[0] > 100:
                    return STATUS_INVALID, b""
                self.brightness = payload[0]
                log_dev.info(f"Brightness → {self.brightness}%")
                return STATUS_OK, bytes([self.power, self.brightness])

            elif msg_type == MSG_SET_COLOR:
                if len(payload) != 3:
                    return STATUS_INVALID, b""
                self.color_r, self.color_g, self.color_b = payload[0], payload[1], payload[2]
                log_dev.info(f"Color → RGB({self.color_r},{self.color_g},{self.color_b})")
                return STATUS_OK, bytes([self.color_r, self.color_g, self.color_b])

            elif msg_type == MSG_SET_SCHEDULE:
                if len(payload) != 5:
                    return STATUS_INVALID, b""
                hour, minute, action, brightness, enabled = payload
                sched = {
                    "hour": hour, "minute": minute,
                    "action": action, "brightness": brightness,
                    "enabled": bool(enabled)
                }
                self.schedules.append(sched)
                log_dev.info(f"Schedule added: {hour:02d}:{minute:02d} action={action}")
                return STATUS_OK, bytes([len(self.schedules)])

            elif msg_type == MSG_GET_DEVICE_INFO:
                info = json.dumps({
                    "device_id": self.DEVICE_ID,
                    "model": self.MODEL,
                    "firmware": self.FIRMWARE,
                    "uptime_s": int(time.time() - self.boot_time),
                    "cmd_count": self.cmd_count,
                    "os": platform.system(),
                }).encode()
                return STATUS_OK, info

            elif msg_type == MSG_FIRMWARE_CHECK:
                # Respond with current firmware version
                fw_bytes = self.FIRMWARE.encode()
                return STATUS_OK, fw_bytes

            elif msg_type == MSG_HEARTBEAT:
                return STATUS_OK, b"\x01"  # alive

            else:
                return STATUS_UNKNOWN, b""

    def state_str(self) -> str:
        pwr = "ON" if self.power else "OFF"
        return f"[{pwr} B:{self.brightness}% RGB:({self.color_r},{self.color_g},{self.color_b})]"


# Global bulb instance
bulb = SmartBulb()


# ═══════════════════════════════════════════════════════════════
# TCP Server
# ═══════════════════════════════════════════════════════════════
def tcp_handle_client(conn: socket.socket, addr):
    log_tcp.info(f"Client connected: {addr}")
    bulb.connections["tcp"] += 1
    try:
        while True:
            raw = receive_tcp_packet(conn)
            if raw is None:
                break
            try:
                pkt = parse_packet(raw)
            except ValueError as e:
                log_tcp.warning(f"Bad packet from {addr}: {e}")
                break

            if not pkt["magic_ok"] or not pkt["checksum_ok"]:
                log_tcp.warning(f"Invalid packet from {addr} — magic={pkt['magic_ok']} cs={pkt['checksum_ok']}")
                break

            msg_type = pkt["msg_type"]
            seq = pkt["seq"]
            payload = pkt["payload"]

            status, resp_payload = bulb.process(msg_type, payload)
            response = build_response(msg_type, seq, status, resp_payload)
            conn.sendall(response)
            log_tcp.info(f"seq={seq} {msg_type_name(msg_type)} → status={status} {bulb.state_str()}")

    except (ConnectionError, OSError) as e:
        log_tcp.error(f"Connection error: {e}")
    finally:
        conn.close()
        bulb.connections["tcp"] -= 1
        log_tcp.info(f"Client disconnected: {addr}")


def run_tcp(bind: str, port: int):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(10)
    log_tcp.info(f"TCP server on {bind}:{port}")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=tcp_handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()


# ═══════════════════════════════════════════════════════════════
# UDP Server
# ═══════════════════════════════════════════════════════════════
def run_udp(bind: str, port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((bind, port))
    log_udp.info(f"UDP server on {bind}:{port}")
    try:
        while True:
            data, addr = sock.recvfrom(2048)
            try:
                pkt = parse_packet(data)
            except ValueError as e:
                log_udp.warning(f"Bad datagram from {addr}: {e}")
                continue

            if not pkt["magic_ok"] or not pkt["checksum_ok"]:
                log_udp.warning(f"Invalid datagram from {addr}")
                continue

            msg_type = pkt["msg_type"]
            seq = pkt["seq"]
            payload = pkt["payload"]

            status, resp_payload = bulb.process(msg_type, payload)
            response = build_response(msg_type, seq, status, resp_payload)
            sock.sendto(response, addr)
            log_udp.info(f"seq={seq} {msg_type_name(msg_type)} from {addr} → status={status}")

    except KeyboardInterrupt:
        pass
    finally:
        sock.close()


# ═══════════════════════════════════════════════════════════════
# WebSocket Server
# ═══════════════════════════════════════════════════════════════
async def ws_handler(websocket):
    addr = websocket.remote_address
    log_ws.info(f"WS client connected: {addr}")
    bulb.connections["ws"] += 1
    try:
        async for raw in websocket:
            if isinstance(raw, str):
                raw = raw.encode()
            try:
                pkt = parse_packet(raw)
            except ValueError as e:
                log_ws.warning(f"Bad WS message from {addr}: {e}")
                continue

            if not pkt["magic_ok"] or not pkt["checksum_ok"]:
                continue

            msg_type = pkt["msg_type"]
            seq = pkt["seq"]
            payload = pkt["payload"]

            status, resp_payload = bulb.process(msg_type, payload)
            response = build_response(msg_type, seq, status, resp_payload)
            await websocket.send(response)
            log_ws.info(f"seq={seq} {msg_type_name(msg_type)} from {addr} → status={status}")

    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        bulb.connections["ws"] -= 1
        log_ws.info(f"WS client disconnected: {addr}")


async def run_ws(bind: str, port: int):
    log_ws.info(f"WebSocket server on ws://{bind}:{port}")
    async with websockets.serve(ws_handler, bind, port):
        await asyncio.Future()


def run_ws_thread(bind: str, port: int):
    asyncio.run(run_ws(bind, port))


# ═══════════════════════════════════════════════════════════════
# Status Thread
# ═══════════════════════════════════════════════════════════════
def status_printer():
    """Print bulb status every 10 seconds."""
    while True:
        time.sleep(10)
        log_dev.info(f"Status {bulb.state_str()} | cmds={bulb.cmd_count} | conns={bulb.connections}")


# ═══════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(description="IoT Smart Bulb Device (Laptop 1 — macOS)")
    parser.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--tcp-port", type=int, default=5050)
    parser.add_argument("--udp-port", type=int, default=5051)
    parser.add_argument("--ws-port", type=int, default=5052)
    args = parser.parse_args()

    banner = f"""
╔══════════════════════════════════════════════════════════════╗
║           IoT SMART BULB DEVICE — LAPTOP 1 (macOS)         ║
╠══════════════════════════════════════════════════════════════╣
║  Device ID  : {bulb.DEVICE_ID:<44s}║
║  Model      : {bulb.MODEL:<44s}║
║  Firmware   : {bulb.FIRMWARE:<44s}║
║  OS         : {platform.system() + " " + platform.release():<44s}║
╠══════════════════════════════════════════════════════════════╣
║  TCP Server : {args.bind}:{args.tcp_port:<39d}║
║  UDP Server : {args.bind}:{args.udp_port:<39d}║
║  WS  Server : {args.bind}:{args.ws_port:<39d}║
╠══════════════════════════════════════════════════════════════╣
║  ⚠  This device is the VICTIM in the MITM demo.            ║
║  ⚠  Connect the MITM proxy (Laptop 2) between this         ║
║     device and the client (Laptop 3).                       ║
╚══════════════════════════════════════════════════════════════╝
"""
    print(banner)

    # Launch all servers
    threads = [
        threading.Thread(target=run_tcp, args=(args.bind, args.tcp_port), daemon=True, name="TCP"),
        threading.Thread(target=run_udp, args=(args.bind, args.udp_port), daemon=True, name="UDP"),
        threading.Thread(target=run_ws_thread, args=(args.bind, args.ws_port), daemon=True, name="WS"),
        threading.Thread(target=status_printer, daemon=True, name="Status"),
    ]
    for t in threads:
        t.start()

    print("All servers running. Press Ctrl+C to stop.\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\nShutting down IoT device...")


if __name__ == "__main__":
    main()
