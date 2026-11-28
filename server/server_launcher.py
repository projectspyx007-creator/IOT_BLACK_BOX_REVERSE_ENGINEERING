"""
server_launcher.py — starts all three protocol servers at once.
Run on the SERVER Mac:  python server_launcher.py

Servers:
  TCP  → port 5050
  UDP  → port 5051
  WS   → port 5052
"""

import threading
import subprocess
import sys
import os

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def run(script: str):
    subprocess.run([sys.executable, os.path.join(SCRIPT_DIR, script)])


if __name__ == "__main__":
    scripts = ["tcp_server.py", "udp_server.py", "ws_server.py"]
    threads = [threading.Thread(target=run, args=(s,), daemon=True, name=s) for s in scripts]
    for t in threads:
        t.start()
    print("All servers started. Press Ctrl+C to stop.")
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\nShutting down all servers.")
