
import csv
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = PROJECT_DIR / "results" / "parsed_packets.csv"
OUTPUT_FILE = PROJECT_DIR / "results" / "state_transitions.csv"

COMMANDS = {
    0x01: "GET_STATUS",
    0x02: "SET_POWER",
    0x03: "SET_BRIGHTNESS"
}


def load_packets():

    with open(INPUT_FILE, "r") as file:
        return list(csv.DictReader(file))


def infer_states(packets):

    pending = {}
    transitions = []
    previous_state = None

    for packet in packets:

        data = bytes.fromhex(packet["hexadecimal"])
        direction = packet["direction"]

        if len(data) < 8:
            continue

        message_type = data[3]
        sequence = data[4]

        if direction == "CLIENT_TO_SERVER":

            pending[sequence] = {
                "command": message_type,
                "payload": data[7:-1]
            }

        elif direction == "SERVER_TO_CLIENT":

            request = pending.pop(sequence, None)

            if request is None:
                continue

            if message_type != (request["command"] | 0x80):
                continue

            if len(data) < 11:
                continue

            if data[7] != 0:
                print(f"Command failed: Sequence {sequence}")
                continue

            command = COMMANDS.get(
                request["command"], "UNKNOWN"
            )

            power = data[8]
            brightness = data[9]

            current_state = (power, brightness)

            if previous_state is None:
                transition = "INITIAL STATE"
            elif previous_state == current_state:
                transition = "NO STATE CHANGE"
            else:
                transition = "STATE CHANGED"

            record = {
                "sequence": sequence,
                "command": command,
                "previous_power": "" if previous_state is None else previous_state[0],
                "previous_brightness": "" if previous_state is None else previous_state[1],
                "current_power": power,
                "current_brightness": brightness,
                "transition": transition
            }

            transitions.append(record)

            print(
                f"\nSequence: {sequence}"
                f"\nCommand: {command}"
                f"\nPrevious State: {previous_state}"
                f"\nCurrent State: {current_state}"
                f"\nTransition: {transition}"
            )

            previous_state = current_state

    return transitions


def save_results(transitions):

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not transitions:
        print("\nNo state transitions found.")
        return

    with open(OUTPUT_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=transitions[0].keys()
        )

        writer.writeheader()
        writer.writerows(transitions)

    print(f"\nResults saved to: {OUTPUT_FILE}")


def main():

    if not INPUT_FILE.exists():
        print("Parsed packet file not found.")
        return

    packets = load_packets()

    print("\n========== STATE MACHINE INFERENCE ==========")

    transitions = infer_states(packets)

    save_results(transitions)

    print(f"\nTotal state observations: {len(transitions)}")


if __name__ == "__main__":
    main()
