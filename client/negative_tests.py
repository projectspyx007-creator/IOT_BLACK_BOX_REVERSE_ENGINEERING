
import socket
from functools import reduce

HOST = "127.0.0.1"
PORT = 5050


def calculate_checksum(data):
    return reduce(lambda a, b: a ^ b, data[2:], 0)


def build_message(command, sequence, payload):

    body = (
        bytes.fromhex("AA5501")
        + bytes([command, sequence])
        + len(payload).to_bytes(2, "big")
        + payload
    )

    return body + bytes([calculate_checksum(body)])


def run_test(description, message):

    print("\nTEST:", description)
    print("Sending:", message.hex().upper())

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:

        sock.settimeout(3)
        sock.connect((HOST, PORT))
        sock.sendall(message)

        try:
            response = sock.recv(1024)

            if response:
                print("Received:", response.hex().upper())
                print("Server responded to the packet.")
            else:
                print("Server closed the connection.")

        except socket.timeout:
            print("No response received within timeout.")

        except ConnectionResetError:
            print("Server reset the connection.")


def main():

    invalid_command = build_message(0x99, 0, b"")

    invalid_brightness = build_message(0x03, 1, bytes([150]))

    run_test("Unknown command type 0x99", invalid_command)

    run_test("Brightness value 150%", invalid_brightness)

    print("\nNEGATIVE TESTS COMPLETED")


if __name__ == "__main__":
    main()
