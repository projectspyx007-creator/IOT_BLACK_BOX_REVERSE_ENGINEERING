"""
TCP Server — IoT Smart Bulb Simulator (inter-Mac version)
Listens on 0.0.0.0 so the second Mac can reach it.
Protocol: same binary format as original project (AA 55 version type seq len[2] payload checksum)
"""

import socket
import threading
import struct
import time
import logging

HOST = "0.0.0.0"
PORT = 5050

logging.basicConfig(level=logging.INFO, format="[TCP][%(asctime)s] %(message)s", datefmt="%H:%M:%S")

bulb_state = {"power": 0, "brightness": 50}
_lock = threading.Lock()


def xor_checksum(data: bytes) -> int:
    cs = 0
    for b in data:
        cs ^= b
    return cs


def receive_exactly(conn: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def process_command(msg_type: int, payload: bytes):
    with _lock:
        if msg_type == 0x01:                            # GET STATUS
            return 0, bytes([bulb_state["power"], bulb_state["brightness"]])
        elif msg_type == 0x02:                          # SET POWER
            if len(payload) != 1 or payload[0] not in (0, 1):
                return 1, b""
            bulb_state["power"] = payload[0]
            return 0, bytes([bulb_state["power"], bulb_state["brightness"]])
        elif msg_type == 0x03:                          # SET BRIGHTNESS
            if len(payload) != 1 or payload[0] > 100:
                return 1, b""
            bulb_state["brightness"] = payload[0]
            return 0, bytes([bulb_state["power"], bulb_state["brightness"]])
        else:
            return 2, b""


def build_response(msg_type: int, seq: int, status: int, payload: bytes) -> bytes:
    rtype = msg_type | 0x80
    rpayload = bytes([status]) + payload
    header = bytes([0xAA, 0x55, 0x01, rtype, seq]) + len(rpayload).to_bytes(2, "big")
    cs = xor_checksum(header[2:] + rpayload)
    return header + rpayload + bytes([cs])


def handle_client(conn: socket.socket, addr):
    logging.info(f"Client connected: {addr}")
    try:
        while True:
            header = receive_exactly(conn, 7)
            if header is None:
                break
            if header[:2] != b"\xAA\x55":
                logging.warning("Bad magic bytes — dropping connection")
                break

            version, msg_type, seq = header[2], header[3], header[4]
            payload_len = int.from_bytes(header[5:7], "big")

            if version != 0x01 or payload_len > 1024:
                logging.warning("Bad header — dropping")
                break

            rest = receive_exactly(conn, payload_len + 1)
            if rest is None:
                break

            payload, recv_cs = rest[:-1], rest[-1]
            expected_cs = xor_checksum(header[2:] + payload)
            if recv_cs != expected_cs:
                logging.warning(f"Checksum mismatch: got {recv_cs:#04x}, expected {expected_cs:#04x}")
                break

            status, resp_payload = process_command(msg_type, payload)
            response = build_response(msg_type, seq, status, resp_payload)
            conn.sendall(response)
            logging.info(f"CMD 0x{msg_type:02X} seq={seq} status={status} | bulb={bulb_state}")

    except (ConnectionError, OSError) as e:
        logging.error(f"Connection error: {e}")
    finally:
        conn.close()
        logging.info(f"Client disconnected: {addr}")


def start():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(10)
    logging.info(f"TCP server listening on {HOST}:{PORT}")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        logging.info("Server shutting down")
    finally:
        srv.close()


if __name__ == "__main__":
    start()
