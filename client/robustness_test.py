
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

    return body + bytes([calculate_checksum(body)])


def recv_exact(sock, size):

    data = b""

    while len(data) < size:

        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Server closed connection")

        data += chunk

    return data


def receive_message(sock):

    header = recv_exact(sock, 7)

    if header[:3] != HEADER:
        raise ValueError("Invalid response header")

    payload_length = int.from_bytes(header[5:7], "big")

    response = header + recv_exact(sock, payload_length + 1)

    if calculate_checksum(response[:-1]) != response[-1]:
        raise ValueError("Invalid response checksum")

    return response


def test_command(sock, command, sequence, payload, description):

    print("\nTEST:", description)

    message = build_message(command, sequence, payload)

    sock.sendall(message)

    response = receive_message(sock)

    if response[3] != (command | 0x80):
        raise ValueError("Unexpected response type")

    if response[4] != sequence:
        raise ValueError("Sequence mismatch")

    if len(response) != 11:
        raise ValueError("Unexpected response length")

    status = response[7]
    power = response[8]
    brightness = response[9]

    print("Request:", message.hex().upper())
    print("Response:", response.hex().upper())
    print("Status:", status)
    print("Power:", "ON" if power else "OFF")
    print("Brightness:", brightness, "%")

    if status != 0:
        print("RESULT: COMMAND REJECTED")
    else:
        print("RESULT: PASSED")

    return status, power, brightness


def main():

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:

        sock.connect((HOST, PORT))

        print("CONNECTED TO IOT SMART BULB")

        test_command(sock, 0x01, 0, b"", "Initial status")

        test_command(sock, 0x02, 1, b"\x01", "Turn power ON")

        test_command(sock, 0x03, 2, b"\x00", "Brightness boundary: 0%")

        test_command(sock, 0x03, 3, b"\x64", "Brightness boundary: 100%")

        test_command(sock, 0x02, 4, b"\x00", "Turn power OFF")

        test_command(sock, 0x01, 5, b"", "Verify power OFF")

        test_command(sock, 0x01, 6, b"", "Repeated status request")

        print("\nALL ROBUSTNESS TESTS COMPLETED")


if __name__ == "__main__":
    main()

