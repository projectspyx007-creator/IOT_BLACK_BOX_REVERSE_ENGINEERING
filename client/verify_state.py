
import socket
from functools import reduce

HOST = "127.0.0.1"
PORT = 5050


def checksum(data):
    return reduce(lambda a, b: a ^ b, data[2:], 0)


def main():

    body = bytes.fromhex("AA550101000000")

    message = body + bytes([checksum(body)])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:

        sock.connect((HOST, PORT))
        sock.sendall(message)

        response = sock.recv(1024)

        print("Request:", message.hex().upper())
        print("Response:", response.hex().upper())

        if len(response) >= 11:
            print("Status:", response[7])
            print("Power:", "ON" if response[8] else "OFF")
            print("Brightness:", response[9], "%")


if __name__ == "__main__":
    main()

