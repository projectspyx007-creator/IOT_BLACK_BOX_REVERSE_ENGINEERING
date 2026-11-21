
import socket

HOST = "127.0.0.1"
PORT = 5050

sequence = 0


def calculate_checksum(data):
    checksum = 0

    for byte in data:
        checksum ^= byte

    return checksum


def build_packet(message_type, payload):

    global sequence

    header = bytes([
        0xAA,
        0x55,
        0x01,
        message_type,
        sequence
    ]) + len(payload).to_bytes(2, "big")

    checksum = calculate_checksum(header[2:] + payload)

    packet = header + payload + bytes([checksum])

    sequence = (sequence + 1) % 256

    return packet


def receive_exactly(sock, size):

    data = b""

    while len(data) < size:
        chunk = sock.recv(size - len(data))

        if not chunk:
            return None

        data += chunk

    return data


def receive_response(sock):

    header = receive_exactly(sock, 7)

    if header is None:
        return None

    if header[:2] != b"\xAA\x55":
        raise ValueError("Invalid response marker")

    if header[2] != 0x01:
        raise ValueError("Unsupported protocol version")

    payload_length = int.from_bytes(header[5:7], "big")

    if payload_length > 1024:
        raise ValueError("Invalid response length")

    remaining = receive_exactly(sock, payload_length + 1)

    if remaining is None:
        return None

    payload = remaining[:-1]
    received_checksum = remaining[-1]

    expected_checksum = calculate_checksum(header[2:] + payload)

    if received_checksum != expected_checksum:
        raise ValueError("Response checksum mismatch")

    return header, payload


def display_response(response):

    if response is None:
        print("Connection closed by server")
        return

    header, payload = response

    response_type = header[3]
    response_sequence = header[4]

    if not payload:
        print("Invalid response payload")
        return

    status = payload[0]

    print(f"\nResponse Type: 0x{response_type:02X}")
    print(f"Sequence: {response_sequence}")

    if status != 0:
        print(f"Command failed. Status: {status}")
        return

    if len(payload) != 3:
        print("Unexpected response data")
        return

    power = payload[1]
    brightness = payload[2]

    print("Command successful")
    print(f"Power: {'ON' if power else 'OFF'}")
    print(f"Brightness: {brightness}%")


def start_client():

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:

            client.connect((HOST, PORT))

            print("Connected to IoT Smart Bulb")

            while True:

                print("\n========== SMART BULB ==========")
                print("1. Get Status")
                print("2. Turn ON")
                print("3. Turn OFF")
                print("4. Set Brightness")
                print("5. Exit")

                choice = input("\nEnter your choice: ")

                if choice == "1":
                    message_type = 0x01
                    payload = b""

                elif choice == "2":
                    message_type = 0x02
                    payload = bytes([1])

                elif choice == "3":
                    message_type = 0x02
                    payload = bytes([0])

                elif choice == "4":

                    try:
                        brightness = int(input("Enter brightness (0-100): "))

                        if not 0 <= brightness <= 100:
                            print("Brightness must be between 0 and 100")
                            continue

                    except ValueError:
                        print("Enter a valid number")
                        continue

                    message_type = 0x03
                    payload = bytes([brightness])

                elif choice == "5":
                    print("Disconnecting...")
                    break

                else:
                    print("Invalid choice")
                    continue

                packet = build_packet(message_type, payload)

                print(f"\nSent Packet: {packet.hex(' ').upper()}")

                client.sendall(packet)

                response = receive_response(client)

                display_response(response)

                if response is None:
                    break

    except ConnectionRefusedError:
        print("Could not connect. Make sure the server is running.")

    except (ConnectionError, OSError, ValueError) as error:
        print(f"Communication error: {error}")


if __name__ == "__main__":
    start_client()
