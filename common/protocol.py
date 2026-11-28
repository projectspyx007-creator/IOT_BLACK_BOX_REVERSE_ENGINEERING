"""
protocol.py — Shared IoT binary protocol definitions.
Copy this file to all 3 laptops under common/protocol.py

Extended IoT Smart Bulb Protocol (AA-55 binary framing)
========================================================

Packet format:
  AA 55 01 <type> <seq> <len_hi> <len_lo> [payload] <xor_checksum>

Message Types (request):
  0x01 = GET_STATUS      — no payload
  0x02 = SET_POWER       — 1 byte: 0=off, 1=on
  0x03 = SET_BRIGHTNESS  — 1 byte: 0–100
  0x04 = SET_COLOR       — 3 bytes: R, G, B
  0x05 = SET_SCHEDULE    — 5 bytes: hour, minute, action, brightness, enabled
  0x06 = GET_DEVICE_INFO — no payload
  0x07 = FIRMWARE_CHECK  — no payload
  0x08 = HEARTBEAT       — no payload (keep-alive ping)

Response: same format with type = request_type | 0x80
  Payload begins with 1-byte status code: 0=OK, 1=INVALID, 2=UNKNOWN_CMD
"""

import struct
import time
import hashlib

# Protocol constants
MAGIC = bytes([0xAA, 0x55])
PROTOCOL_VERSION = 0x01
MAX_PAYLOAD = 1024

# Message types
MSG_GET_STATUS     = 0x01
MSG_SET_POWER      = 0x02
MSG_SET_BRIGHTNESS = 0x03
MSG_SET_COLOR      = 0x04
MSG_SET_SCHEDULE   = 0x05
MSG_GET_DEVICE_INFO = 0x06
MSG_FIRMWARE_CHECK = 0x07
MSG_HEARTBEAT      = 0x08

# Status codes
STATUS_OK      = 0x00
STATUS_INVALID = 0x01
STATUS_UNKNOWN = 0x02

MSG_NAMES = {
    0x01: "GET_STATUS",
    0x02: "SET_POWER",
    0x03: "SET_BRIGHTNESS",
    0x04: "SET_COLOR",
    0x05: "SET_SCHEDULE",
    0x06: "GET_DEVICE_INFO",
    0x07: "FIRMWARE_CHECK",
    0x08: "HEARTBEAT",
}

STATUS_NAMES = {
    0x00: "OK",
    0x01: "INVALID",
    0x02: "UNKNOWN_CMD",
}


def xor_checksum(data: bytes) -> int:
    """XOR all bytes together for a simple checksum."""
    cs = 0
    for b in data:
        cs ^= b
    return cs


def build_packet(msg_type: int, seq: int, payload: bytes = b"") -> bytes:
    """Build a complete IoT protocol packet."""
    header = MAGIC + bytes([PROTOCOL_VERSION, msg_type, seq % 256]) + len(payload).to_bytes(2, "big")
    cs = xor_checksum(header[2:] + payload)
    return header + payload + bytes([cs])


def build_response(msg_type: int, seq: int, status: int, payload: bytes = b"") -> bytes:
    """Build a response packet (type | 0x80)."""
    rtype = msg_type | 0x80
    rpayload = bytes([status]) + payload
    header = MAGIC + bytes([PROTOCOL_VERSION, rtype, seq % 256]) + len(rpayload).to_bytes(2, "big")
    cs = xor_checksum(header[2:] + rpayload)
    return header + rpayload + bytes([cs])


def parse_packet(data: bytes) -> dict:
    """
    Parse a raw packet into its components.
    Returns dict with keys: magic_ok, version, msg_type, seq, payload, checksum_ok, raw
    Raises ValueError on structural errors.
    """
    if len(data) < 8:
        raise ValueError(f"Packet too short ({len(data)} bytes, need >= 8)")

    magic_ok = (data[:2] == MAGIC)
    version = data[2]
    msg_type = data[3]
    seq = data[4]
    payload_len = int.from_bytes(data[5:7], "big")
    expected_total = 7 + payload_len + 1

    if len(data) != expected_total:
        raise ValueError(f"Length mismatch: got {len(data)}, expected {expected_total}")

    payload = data[7:7 + payload_len]
    recv_cs = data[-1]
    expected_cs = xor_checksum(data[2:-1])
    checksum_ok = (recv_cs == expected_cs)

    is_response = bool(msg_type & 0x80)
    base_type = msg_type & 0x7F

    return {
        "magic_ok": magic_ok,
        "version": version,
        "msg_type": msg_type,
        "base_type": base_type,
        "is_response": is_response,
        "seq": seq,
        "payload_len": payload_len,
        "payload": payload,
        "checksum_ok": checksum_ok,
        "recv_checksum": recv_cs,
        "expected_checksum": expected_cs,
        "raw": data,
    }


def msg_type_name(msg_type: int) -> str:
    """Human-readable name for a message type."""
    base = msg_type & 0x7F
    prefix = "RESP_" if msg_type & 0x80 else ""
    return prefix + MSG_NAMES.get(base, f"UNKNOWN(0x{base:02X})")


def hex_dump(data: bytes, max_bytes: int = 64) -> str:
    """Pretty hex dump of binary data."""
    hexstr = " ".join(f"{b:02X}" for b in data[:max_bytes])
    if len(data) > max_bytes:
        hexstr += f" ... (+{len(data) - max_bytes} more)"
    return hexstr


def packet_fingerprint(data: bytes) -> str:
    """Short SHA256 fingerprint for a packet (for dedup/tracking)."""
    return hashlib.sha256(data).hexdigest()[:12]


def receive_tcp_packet(sock, timeout: float = 5.0) -> bytes | None:
    """Read one complete protocol packet from a TCP stream."""
    import socket
    sock.settimeout(timeout)
    # Read header (7 bytes)
    buf = b""
    while len(buf) < 7:
        chunk = sock.recv(7 - len(buf))
        if not chunk:
            return None
        buf += chunk
    payload_len = int.from_bytes(buf[5:7], "big")
    # Read payload + checksum
    remaining = payload_len + 1
    while len(buf) < 7 + remaining:
        chunk = sock.recv(7 + remaining - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf
