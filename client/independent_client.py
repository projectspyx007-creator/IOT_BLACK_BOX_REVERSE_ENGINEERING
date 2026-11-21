
import socket
from functools import reduce

HOST = "127.0.0.1"
PORT = 5050

HEADER = bytes.fromhex("AA5501")


def calculate_checksum(data):
    return reduce(lambda a, b: a ^ b, data[2:], 0)


def build_message(command, sequence, payload):

    body = (
        HEADER
        + bytes([command, sequence])
        + len(payload).to_bytes(2, "big")
        + payload
    )

    checksum = calculate_checksum(body)

    return body + bytes([checksum])


def recv_exact(sock, size):

    data = b""

    while len(data) < size:

        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError(
                f"Server closed connection. Received {len(data)} of {size} bytes."
            )

        data += chunk

    return data


def receive_message(sock):

    header = recv_exact(sock, 7)

    if header[:3] != HEADER:
        raise ValueError("Invalid response header")

    payload_length = int.from_bytes(header[5:7], "big")

    remaining = recv_exact(sock, payload_length + 1)

    return header + remaining


def communicate(sock, command, sequence, payload):

    message = build_message(command, sequence, payload)

    sock.sendall(message)

    response = receive_message(sock)

    print("\nSent:", message.hex().upper())
    print("Received:", response.hex().upper())

    if response[3] != (command | 0x80):
        raise ValueError("Unexpected response type")

    if response[4] != sequence:
        raise ValueError("Sequence mismatch")

    if calculate_checksum(response[:-1]) != response[-1]:
        raise ValueError("Invalid response checksum")

    if len(response) != 11:
        raise ValueError("Unexpected response length")

    if response[7] != 0:
        raise RuntimeError("Device reported command failure")

    print("Power:", "ON" if response[8] else "OFF")
    print("Brightness:", response[9], "%")

    return response


def main():

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:

        sock.connect((HOST, PORT))

        print("Connected to simulated smart bulb.")

        communicate(sock, 0x01, 0, b"")

        communicate(sock, 0x02, 1, b"\x01")

        communicate(sock, 0x03, 2, b"\x3C")

        communicate(sock, 0x01, 3, b"")

        print("\nIndependent client test completed.")


if __name__ == "__main__":
    main()
