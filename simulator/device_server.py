
import socket

HOST = "127.0.0.1"
PORT = 5050

bulb_state = {
    "power": 0,
    "brightness": 50
}


def receive_exactly(conn, size):
    data = b""

    while len(data) < size:
        chunk = conn.recv(size - len(data))

        if not chunk:
            return None

        data += chunk

    return data


def calculate_checksum(data):
    checksum = 0

    for byte in data:
        checksum ^= byte

    return checksum


def process_command(message_type, payload):

    if message_type == 0x01:
        return 0, bytes([
            bulb_state["power"],
            bulb_state["brightness"]
        ])

    elif message_type == 0x02:

        if len(payload) != 1 or payload[0] not in (0, 1):
            return 1, bytes()

        bulb_state["power"] = payload[0]

        return 0, bytes([
            bulb_state["power"],
            bulb_state["brightness"]
        ])

    elif message_type == 0x03:

        if len(payload) != 1 or payload[0] > 100:
            return 1, bytes()

        bulb_state["brightness"] = payload[0]

        return 0, bytes([
            bulb_state["power"],
            bulb_state["brightness"]
        ])

    else:
        return 2, bytes()


def build_response(message_type, sequence, status, payload):

    response_type = message_type | 0x80

    response_payload = bytes([status]) + payload

    header = bytes([
        0xAA,
        0x55,
        0x01,
        response_type,
        sequence
    ]) + len(response_payload).to_bytes(2, "big")

    checksum = calculate_checksum(
        header[2:] + response_payload
    )

    return header + response_payload + bytes([checksum])


def handle_client(conn, address):

    print(f"\n[CONNECTED] Client: {address}")

    try:
        while True:

            header = receive_exactly(conn, 7)

            if header is None:
                break

            if header[:2] != b"\xAA\x55":
                print("[ERROR] Invalid packet marker")
                break

            version = header[2]
            message_type = header[3]
            sequence = header[4]
            payload_length = int.from_bytes(header[5:7], "big")

            if version != 0x01 or payload_length > 1024:
                print("[ERROR] Invalid packet header")
                break

            remaining = receive_exactly(conn, payload_length + 1)

            if remaining is None:
                break

            payload = remaining[:-1]
            received_checksum = remaining[-1]

            expected_checksum = calculate_checksum(
                header[2:] + payload
            )

            if received_checksum != expected_checksum:
                print("[ERROR] Checksum mismatch")
                break

            status, response_payload = process_command(
                message_type, payload
            )

            response = build_response(
                message_type,
                sequence,
                status,
                response_payload
            )

            conn.sendall(response)

            print(
                f"[COMMAND] Type: 0x{message_type:02X} | "
                f"Power: {bulb_state['power']} | "
                f"Brightness: {bulb_state['brightness']}%"
            )

    except ConnectionError:
        print("[ERROR] Client connection interrupted")

    finally:
        conn.close()
        print(f"[DISCONNECTED] Client: {address}")


def start_server():

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server.bind((HOST, PORT))
    server.listen(5)

    print("================================")
    print("     IoT SMART BULB SERVER")
    print("================================")
    print(f"Server listening on {HOST}:{PORT}")
    print("Waiting for client connections...")

    try:
        while True:
            conn, address = server.accept()
            handle_client(conn, address)

    except KeyboardInterrupt:
        print("\n[SERVER] Shutting down")

    finally:
        server.close()


if __name__ == "__main__":
    start_server()
