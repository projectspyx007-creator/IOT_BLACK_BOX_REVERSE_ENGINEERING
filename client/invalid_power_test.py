
import socket
from functools import reduce

HOST = "127.0.0.1"
PORT = 5050


def calculate_checksum(data):
    return reduce(lambda a, b: a ^ b, data[2:], 0)


def main():

    body = (
        bytes.fromhex("AA5501")
        + bytes([0x02, 0x00])
        + (1).to_bytes(2, "big")
        + bytes([0x02])
    )

    message = body + bytes([calculate_checksum(body)])

    print("TEST: Invalid power value")
    print("Sending:", message.hex().upper())

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:

        sock.settimeout(3)
        sock.connect((HOST, PORT))
        sock.sendall(message)

        try:
            response = sock.recv(1024)

            if response:
                print("Received:", response.hex().upper())
            else:
                print("Server closed the connection.")

        except socket.timeout:
            print("No response received.")

        except ConnectionResetError:
            print("Server reset the connection.")


if __name__ == "__main__":
    main()

