
import csv
import subprocess
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
SERVER_PORT = 5050


def extract_tcp_segments(capture_file):
    command = [
        "tshark",
        "-r", str(capture_file),
        "-Y", "tcp.len > 0",
        "-T", "fields",
        "-e", "frame.number",
        "-e", "tcp.stream",
        "-e", "tcp.seq_raw",
        "-e", "ip.src",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "tcp.payload"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    streams = {}

    for line in result.stdout.splitlines():
        fields = line.split("\t")

        if len(fields) != 7 or not fields[6]:
            continue

        frame, stream_id, sequence, source_ip, source_port, destination_port, payload = fields

        source_port = int(source_port)
        destination_port = int(destination_port)

        if source_port == SERVER_PORT:
            direction = "SERVER_TO_CLIENT"
        elif destination_port == SERVER_PORT:
            direction = "CLIENT_TO_SERVER"
        else:
            continue

        payload = bytes.fromhex(payload.replace(":", ""))

        key = (stream_id, direction)

        streams.setdefault(key, []).append({
            "frame": int(frame),
            "sequence": int(sequence),
            "source_ip": source_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "payload": payload
        })

    return streams


def reassemble_streams(streams):
    reassembled = []

    for (stream_id, direction), segments in streams.items():
        segments.sort(key=lambda item: item["sequence"])

        data = bytearray()
        expected_sequence = None
        start_frame = None

        for segment in segments:
            sequence = segment["sequence"]
            payload = segment["payload"]

            if expected_sequence is None:
                data.extend(payload)
                expected_sequence = sequence + len(payload)
                start_frame = segment["frame"]
                continue

            if sequence > expected_sequence:
                reassembled.append({
                    "stream_id": stream_id,
                    "direction": direction,
                    "frame": start_frame,
                    "data": bytes(data)
                })

                data = bytearray(payload)
                expected_sequence = sequence + len(payload)
                start_frame = segment["frame"]

            elif sequence + len(payload) > expected_sequence:
                overlap = expected_sequence - sequence
                data.extend(payload[overlap:])
                expected_sequence += len(payload) - overlap

        if data:
            reassembled.append({
                "stream_id": stream_id,
                "direction": direction,
                "frame": start_frame,
                "data": bytes(data)
            })

    return reassembled


def extract_messages(streams):
    messages = []

    for stream in reassemble_streams(streams):
        data = stream["data"]
        position = 0

        while position + 7 <= len(data):
            marker = data.find(b"\xAA\x55", position)

            if marker == -1:
                break

            if marker + 7 > len(data):
                break

            version = data[marker + 2]
            message_type = data[marker + 3]
            sequence = data[marker + 4]
            payload_length = int.from_bytes(
                data[marker + 5:marker + 7], "big"
            )

            total_length = 8 + payload_length
            end = marker + total_length

            if version != 0x01 or payload_length > 1024:
                position = marker + 1
                continue

            if end > len(data):
                break

            message = data[marker:end]

            checksum = 0
            for byte in message[2:-1]:
                checksum ^= byte

            if checksum != message[-1]:
                position = marker + 1
                continue

            messages.append({
                "frame": stream["frame"],
                "stream_id": stream["stream_id"],
                "direction": stream["direction"],
                "message_type": f"0x{message_type:02X}",
                "sequence": sequence,
                "length": len(message),
                "hexadecimal": message.hex().upper()
            })

            position = end

    return messages


def save_results(messages, output_file):
    output_file.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "frame",
        "stream_id",
        "direction",
        "message_type",
        "sequence",
        "length",
        "hexadecimal"
    ]

    with open(output_file, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(messages)


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 analysis/packet_parser.py <capture_file>")
        return

    capture_file = Path(sys.argv[1])

    if not capture_file.is_absolute():
        capture_file = PROJECT_DIR / capture_file

    if not capture_file.exists():
        print("Capture file not found:", capture_file)
        return

    try:
        streams = extract_tcp_segments(capture_file)
        messages = extract_messages(streams)

        if not messages:
            print("No complete valid IoT messages found.")
            return

        print("\n========== REASSEMBLED IOT MESSAGES ==========\n")

        for message in messages:
            print(
                f"Stream: {message['stream_id']} | "
                f"Direction: {message['direction']} | "
                f"Type: {message['message_type']} | "
                f"Sequence: {message['sequence']} | "
                f"Length: {message['length']} bytes"
            )
            print(f"Hex: {message['hexadecimal']}\n")

        output_file = PROJECT_DIR / "results" / "parsed_packets.csv"
        save_results(messages, output_file)

        print("Total complete messages:", len(messages))
        print("Results saved to:", output_file)

    except subprocess.CalledProcessError as error:
        print("TShark execution failed:", error.stderr)
    except FileNotFoundError:
        print("TShark was not found. Check your installation.")


if __name__ == "__main__":
    main()
