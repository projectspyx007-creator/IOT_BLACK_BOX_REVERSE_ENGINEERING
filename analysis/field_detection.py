
import csv
from pathlib import Path
from collections import defaultdict

PROJECT_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = PROJECT_DIR / "results" / "parsed_packets.csv"


def load_packets():

    packets = []

    with open(INPUT_FILE, "r") as file:
        reader = csv.DictReader(file)

        for row in reader:
            packets.append(row)

    return packets


def detect_fields(packets):

    groups = defaultdict(list)

    for packet in packets:

        data = bytes.fromhex(packet["hexadecimal"])

        if len(data) < 4:
            continue

        key = (
            packet["direction"],
            data[3]
        )

        groups[key].append(data)

    for (direction, message_type), messages in groups.items():

        print("\n======================================")
        print(f"Direction: {direction}")
        print(f"Message Type: 0x{message_type:02X}")
        print(f"Number of Messages: {len(messages)}")
        print("======================================")

        lengths = {len(message) for message in messages}

        if len(lengths) != 1:
            print("Different message lengths detected.")
            continue

        message_length = lengths.pop()

        print("\nByte Position | Values | Observation")

        for position in range(message_length):

            values = sorted({
                message[position]
                for message in messages
            })

            formatted = ", ".join(
                f"0x{value:02X}" for value in values
            )

            if len(values) == 1:
                observation = "CONSTANT"
            else:
                observation = "VARIABLE"

            print(
                f"{position:^13} | "
                f"{formatted:<20} | "
                f"{observation}"
            )


def main():

    if not INPUT_FILE.exists():
        print("Parsed packet file not found.")
        return

    packets = load_packets()

    if not packets:
        print("No packets available for analysis.")
        return

    print("\n========== AUTOMATED FIELD DETECTION ==========")

    detect_fields(packets)


if __name__ == "__main__":
    main()
