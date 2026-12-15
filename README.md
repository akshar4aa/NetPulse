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

Phase 2 adds an offline protocol intelligence engine that reads the JSONL metadata, calculates packet and byte statistics, summarizes protocol distribution, ranks communicating endpoints, and optionally classifies traffic direction when local IP addresses are supplied. Anomaly detection, PCAP analysis, and the MERN dashboard remain planned work.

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
- [x] Protocol statistics and traffic summaries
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


## Protocol analytics (Phase 2)

After capturing packets, run the analyzer from the repository root:

```powershell
python engine/analyzers/protocol_analyzer.py
```

By default, it reads `data/packets.jsonl` and writes `data/analytics.json`.

To classify traffic direction, provide the IP address(es) assigned to your own device:

```powershell
python engine/analyzers/protocol_analyzer.py --local-ip 192.168.0.6
```

You can supply multiple local addresses by repeating the option, for example:

```powershell
python engine/analyzers/protocol_analyzer.py --local-ip 192.168.0.6 --local-ip fd00::1234
```

Optional arguments:

- `--input PATH`: use a different JSONL input file.
- `--output PATH`: write the report to a different JSON file.
- `--top N`: include the top N communicating endpoints (default: 10).
- `--local-ip ADDRESS`: classify packets as incoming, outgoing, or other.

The analyzer uses only the Python standard library. It skips malformed JSONL records and reports how many were skipped. Protocol counts reflect the labels saved by the capture engine. Because the current capture engine labels DNS packets as `DNS`, those packets are not also included in the `UDP` or `TCP` counts. Average bytes per second is calculated over the timestamps in the input file and should not be interpreted as a live bandwidth reading.
