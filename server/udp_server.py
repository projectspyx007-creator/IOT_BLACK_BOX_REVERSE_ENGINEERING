"""
UDP Server — IoT Smart Bulb Simulator (inter-Mac version)
UDP is connectionless — each datagram is a complete request/response.
Same binary protocol but framed in a single datagram.

Send format:  AA 55 01 <type> <seq> <len_hi> <len_lo> [payload] <checksum>
Reply format: same with type | 0x80
"""

import socket
import threading
import logging
import time

HOST = "0.0.0.0"
PORT = 5051

logging.basicConfig(level=logging.INFO, format="[UDP][%(asctime)s] %(message)s", datefmt="%H:%M:%S")

bulb_state = {"power": 0, "brightness": 50}
_lock = threading.Lock()


def xor_checksum(data: bytes) -> int:
    cs = 0
    for b in data:
        cs ^= b
    return cs


def process_command(msg_type: int, payload: bytes):
    with _lock:
        if msg_type == 0x01:
            return 0, bytes([bulb_state["power"], bulb_state["brightness"]])
        elif msg_type == 0x02:
            if len(payload) != 1 or payload[0] not in (0, 1):
                return 1, b""
            bulb_state["power"] = payload[0]
            return 0, bytes([bulb_state["power"], bulb_state["brightness"]])
        elif msg_type == 0x03:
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


def parse_datagram(data: bytes):
    """Returns (msg_type, seq, payload) or raises ValueError."""
    if len(data) < 8:
        raise ValueError("Datagram too short")
    if data[:2] != b"\xAA\x55" or data[2] != 0x01:
        raise ValueError("Bad magic/version")
    msg_type, seq = data[3], data[4]
    payload_len = int.from_bytes(data[5:7], "big")
    expected_total = 7 + payload_len + 1
    if len(data) != expected_total:
        raise ValueError(f"Length mismatch: got {len(data)}, expected {expected_total}")
    payload = data[7:7 + payload_len]
    recv_cs = data[-1]
    expected_cs = xor_checksum(data[2:-1])
    if recv_cs != expected_cs:
        raise ValueError(f"Checksum fail: {recv_cs:#04x} vs {expected_cs:#04x}")
    return msg_type, seq, payload


def start():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, PORT))
    logging.info(f"UDP server listening on {HOST}:{PORT}")
    try:
        while True:
            data, addr = sock.recvfrom(2048)
            try:
                msg_type, seq, payload = parse_datagram(data)
                status, resp_payload = process_command(msg_type, payload)
                response = build_response(msg_type, seq, status, resp_payload)
                sock.sendto(response, addr)
                logging.info(f"CMD 0x{msg_type:02X} seq={seq} from {addr} | bulb={bulb_state}")
            except ValueError as e:
                logging.warning(f"Bad datagram from {addr}: {e}")
    except KeyboardInterrupt:
        logging.info("UDP server shutting down")
    finally:
        sock.close()


if __name__ == "__main__":
    start()
