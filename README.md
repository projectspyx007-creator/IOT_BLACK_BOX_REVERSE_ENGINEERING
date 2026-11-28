# MacNetBench — IoT Man-in-the-Middle Attack Demonstration

A cross-platform IoT security research project that demonstrates a **Man-in-the-Middle (MITM) attack** on simulated IoT smart bulb devices across **3 laptops** running different operating systems.

> **⚠️ EDUCATIONAL PURPOSE ONLY** — This project is designed for learning about IoT security vulnerabilities in a controlled lab environment. Never use on networks you do not own.

---

## Architecture

```
┌─────────────────┐          ┌──────────────────┐          ┌─────────────────┐
│   LAPTOP 3      │          │   LAPTOP 2        │          │   LAPTOP 1      │
│   Windows       │──────────│   Arch Linux      │──────────│   macOS         │
│                 │          │                   │          │                 │
│   Legitimate    │  Client  │   MITM Attacker   │  Proxy   │   IoT Smart     │
│   IoT Client    │  thinks  │   Proxy           │  to real │   Bulb Device   │
│   + Anomaly     │  this is │                   │  device  │   (Victim)      │
│   Detection     │  the     │  • Eavesdrop      │          │                 │
│                 │  bulb    │  • Modify packets  │          │  TCP :5050      │
│                 │          │  • Inject commands  │          │  UDP :5051      │
│                 │          │  • Replay attacks   │          │  WS  :5052      │
│                 │          │  • Drop packets     │          │                 │
└─────────────────┘          └──────────────────┘          └─────────────────┘
```

---

## What's New (vs Original Project)

| Original | This Version |
|----------|-------------|
| 2 Macs, simple benchmark | 3 laptops, 3 OSes (macOS + Arch + Windows) |
| Just TCP/UDP/WS speed test | Full MITM attack simulation |
| No security aspect | 5 attack types: eavesdrop, modify, inject, replay, drop |
| No anomaly detection | Client-side MITM detection (latency, integrity, loss) |
| Simple bulb (power + brightness) | Extended bulb (color, schedules, device info, firmware) |
| No packet logging | Full packet capture with hex dumps and fingerprints |
| No comparison mode | Baseline vs MITM comparison with charts |

---

## Project Structure

```
MacNetBench/
├── common/
│   └── protocol.py              # Shared binary protocol (copy to all laptops)
│
├── laptop1_macos_iot_device/
│   └── iot_device.py            # Smart Bulb servers (TCP+UDP+WS)
│
├── laptop2_arch_mitm_proxy/
│   └── mitm_proxy.py            # MITM attack proxy with 5 attack modes
│
├── laptop3_windows_client/
│   ├── iot_client.py            # Controller + benchmarker + anomaly detector
│   └── analyse_mitm.py          # Compare baseline vs MITM results
│
├── server/                      # (Original project — still works)
├── client/                      # (Original project — still works)
└── analysis/                    # (Original project — still works)
```

---

## Setup

### All 3 Laptops

```bash
pip install websockets matplotlib pandas
```

### Copy the shared protocol file

The `common/protocol.py` file must exist on all 3 laptops at the same relative path:
```
<project_root>/common/protocol.py
```

---

## Running the Demo

### Step 1 — Laptop 1 (macOS): Start the IoT Device

```bash
cd MacNetBench/laptop1_macos_iot_device
python iot_device.py
```

Note your macOS laptop's IP address:
```bash
ipconfig getifaddr en0
# → e.g. 192.168.1.10
```

### Step 2 — Laptop 2 (Arch Linux): Start the MITM Proxy

```bash
cd MacNetBench/laptop2_arch_mitm_proxy
python mitm_proxy.py --target 192.168.1.10 --mode full
```

Note your Arch Linux laptop's IP:
```bash
ip addr show wlan0 | grep 'inet '
# → e.g. 192.168.1.20
```

### Step 3 — Laptop 3 (Windows): Run the Client

**Run 1 — Baseline (direct to device):**
```bash
cd MacNetBench\laptop3_windows_client
python iot_client.py --host 192.168.1.10 --packets 200 --results-dir results_baseline
```

**Run 2 — Through MITM (to proxy):**
```bash
python iot_client.py --host 192.168.1.20 --packets 200 --results-dir results_mitm
```

### Step 4 — Compare Results

```bash
python analyse_mitm.py --baseline results_baseline --mitm results_mitm
```

---

## Attack Modes

| Mode | Flag | What It Does |
|------|------|-------------|
| **Passive** | `--mode passive` | Log all traffic silently (eavesdropping) |
| **Modify** | `--mode modify` | Alter brightness to 10%, force color to red, fake device info |
| **Inject** | `--mode inject` | Send fake commands (power off, max brightness, random colors) |
| **Replay** | `--mode replay` | Re-send captured packets with new sequence numbers |
| **Drop** | `--mode drop` | Randomly drop 10% of SET commands (selective DoS) |
| **Full** | `--mode full` | All attacks enabled simultaneously |

---

## MITM Detection (Client-Side)

The client includes automatic anomaly detection:

| Check | Detects |
|-------|---------|
| **Latency anomaly** | RTT > 3× baseline → proxy overhead |
| **Value mismatch** | Sent brightness ≠ confirmed brightness → data tampering |
| **Color mismatch** | Sent RGB ≠ confirmed RGB → color tampering |
| **Packet loss** | Loss > 5% → possible drop attack |

---

## Extended IoT Protocol

```
Packet format:  AA 55 01 <type> <seq> <len_hi> <len_lo> [payload] <xor_checksum>
```

| Type | Code | Payload | Description |
|------|------|---------|-------------|
| GET_STATUS | 0x01 | — | Query power, brightness, color, schedules |
| SET_POWER | 0x02 | 1B: 0/1 | Turn on/off |
| SET_BRIGHTNESS | 0x03 | 1B: 0–100 | Set brightness % |
| SET_COLOR | 0x04 | 3B: R,G,B | Set RGB color |
| SET_SCHEDULE | 0x05 | 5B: H,M,A,B,E | Add a timed schedule |
| GET_DEVICE_INFO | 0x06 | — | Device ID, firmware, model, uptime |
| FIRMWARE_CHECK | 0x07 | — | Current firmware version |
| HEARTBEAT | 0x08 | — | Keep-alive ping |

---

## Firewall Notes

### macOS (Laptop 1)
```bash
# Allow incoming on ports 5050-5052:
# System Settings → Network → Firewall → Options → allow python
```

### Arch Linux (Laptop 2)
```bash
# If using iptables:
sudo iptables -A INPUT -p tcp --dport 5050:5052 -j ACCEPT
sudo iptables -A INPUT -p udp --dport 5051 -j ACCEPT

# If using firewalld:
sudo firewall-cmd --add-port=5050-5052/tcp --permanent
sudo firewall-cmd --add-port=5051/udp --permanent
sudo firewall-cmd --reload
```

### Windows (Laptop 3)
```powershell
# Usually no changes needed (outbound connections)
# If blocked, allow Python through Windows Firewall
```
