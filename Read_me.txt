1. Final project title
Black-Box Reverse Engineering of an IoT Communication Protocol Using Network Traffic Analysis and State Inference

Our project will simulate an IoT device, capture its network communication, reverse-engineer its undocumented protocol, and build an independent client to validate our findings.
2. What exactly are we building?
Imagine a smart bulb.

We will create two independent programs:

Simulated Smart Bulb
Python Server
Receives commands and maintains its internal state.


Network Communication

TCP sockets · Custom binary messages · Packet capture


Independent Client
Python Client
Sends commands and receives responses.


Our research tool

Captures messages, analyses hexadecimal bytes, infers the protocol format and reconstructs the communication state machine.

The server's protocol format will be hidden from the analysis module. We'll maintain the original specification separately as ground truth for evaluating our reverse-engineering results.
3. Revised research objectives
We'll investigate four questions:
1. Can we identify the structure of an undocumented binary communication protocol?
2. Can we identify different message types by comparing captured network traffic?
3. Can we infer the basic state machine from observed communication sequences?
4. Can we build an independent client that successfully communicates using the reconstructed protocol?



PROJECT DIRECTORY:

IoT_Reverse_Engineering/
│
├── simulator/
│   └── device_server.py
│
├── client/
│   └── device_client.py
│
├── captures/
│
├── analysis/
│   ├── packet_parser.py
│   ├── field_detection.py
│   └── state_inference.py
│
├── results/
│
├── figures/
│
└── report/



STEPS:

Created 2 codes in client -> device_client.py
            And in simulator -> device_server.py
            And in analysis -> packet_parser.py , field_detection.py

Step	Task
1	Capture network traffic using TShark
2	Analyze captured packets and hexadecimal bytes
3	Identify binary protocol fields
4	Infer message types and protocol structure
5	Reconstruct the device state machine
6	Build a new client using our inferred protocol
7	Validate results against the original protocol
