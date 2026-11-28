"""
WebSocket Server — IoT Smart Bulb Simulator (inter-Mac version)
Uses the 'websockets' library. Install with: pip install websockets

Each WS message is a binary frame using the same AA-55 protocol.
"""

import asyncio
import websockets
import logging

HOST = "0.0.0.0"
PORT = 5052

logging.basicConfig(level=logging.INFO, format="[WS][%(asctime)s] %(message)s", datefmt="%H:%M:%S")

bulb_state = {"power": 0, "brightness": 50}


def xor_checksum(data: bytes) -> int:
    cs = 0
    for b in data:
        cs ^= b
    return cs


def process_command(msg_type: int, payload: bytes):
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


def parse_message(data: bytes):
    if len(data) < 8:
        raise ValueError("Message too short")
    if data[:2] != b"\xAA\x55" or data[2] != 0x01:
        raise ValueError("Bad magic/version")
    msg_type, seq = data[3], data[4]
    payload_len = int.from_bytes(data[5:7], "big")
    expected_total = 7 + payload_len + 1
    if len(data) != expected_total:
        raise ValueError(f"Length mismatch")
    payload = data[7:7 + payload_len]
    recv_cs = data[-1]
    if recv_cs != xor_checksum(data[2:-1]):
        raise ValueError("Checksum fail")
    return msg_type, seq, payload


async def handler(websocket):
    addr = websocket.remote_address
    logging.info(f"WS client connected: {addr}")
    try:
        async for raw in websocket:
            if isinstance(raw, str):
                raw = raw.encode()
            try:
                msg_type, seq, payload = parse_message(raw)
                status, resp_payload = process_command(msg_type, payload)
                response = build_response(msg_type, seq, status, resp_payload)
                await websocket.send(response)
                logging.info(f"CMD 0x{msg_type:02X} seq={seq} from {addr} | bulb={bulb_state}")
            except ValueError as e:
                logging.warning(f"Bad message from {addr}: {e}")
    except websockets.exceptions.ConnectionClosed:
        pass
    logging.info(f"WS client disconnected: {addr}")


async def main():
    logging.info(f"WebSocket server on ws://{HOST}:{PORT}")
    async with websockets.serve(handler, HOST, PORT):
        await asyncio.Future()  # run forever


if __name__ == "__main__":
    asyncio.run(main())
