# NetPulse

NetPulse is a network traffic monitoring and analysis project. The initial milestone uses Python and Scapy to capture packets from a selected network interface and save selected packet metadata as JSON Lines.

## Current implementation

- Lists available packet-capture interfaces.
- Captures live packets from a user-selected interface.
- Extracts source and destination IP addresses (IPv4, IPv6, and ARP where available).
- Identifies common protocols: DNS, TCP, UDP, ICMP, ARP, IPv6, and other IP traffic.
- Records packet size and Ethernet source/destination MAC addresses when available.
- Prints packet metadata to the terminal.
- Appends metadata records to `data/packets.jsonl`.

This is an early packet-capture prototype. Protocol analytics, anomaly detection, historical reports, and the MERN dashboard are planned work and are not yet implemented.

## Technology

- Python 3.11+
- Scapy 2.8+
- Npcap on Windows

## Setup on Windows

1. Install Python 3.11 or newer.
2. Install [Wireshark](https://www.wireshark.org/download.html), which can install the Npcap packet-capture driver.
3. From the repository root, create and activate a virtual environment:

   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

4. Install dependencies:

   ```powershell
   python -m pip install -r engine/requirements.txt
   ```

5. Run the capture engine from an elevated PowerShell terminal if the selected interface requires administrator privileges:

   ```powershell
   python engine/packet_capture.py
   ```

6. Select the interface that corresponds to your active network adapter. Generate ordinary network activity to see captured packets. Press `CTRL+C` to stop.

## Output

The capture engine creates `data/packets.jsonl`. Each line is a JSON object containing a timestamp, source/destination addresses, a protocol label, packet size, and MAC addresses when available.

The `data/` capture output is intentionally excluded from Git because network metadata can be sensitive. Do not commit packet captures or records from networks you do not own or have permission to monitor.

## Permissions and privacy

Only capture traffic on devices and networks you own or are explicitly authorized to monitor. NetPulse currently records packet metadata, not application payloads. Avoid collecting credentials, private communications, or other sensitive data.

## Roadmap

- [x] Initial live packet capture
- [x] Basic protocol identification
- [x] JSONL metadata logging
- [ ] Protocol statistics and traffic summaries
- [ ] PCAP file analysis
- [ ] Rule-based unusual-traffic alerts
- [ ] Node.js/Express API and MongoDB persistence
- [ ] React dashboard with real-time visualizations
- [ ] Historical reports and export

## Project structure

```text
NetPulse/
├── engine/
│   ├── packet_capture.py
│   └── requirements.txt
├── data/                  # Local output; ignored by Git
├── .gitignore
└── README.md
```
