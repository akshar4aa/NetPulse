import json
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import (
    sniff,
    get_if_list,
    get_if_addr,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    ARP,
    Ether,
)

# NetPulse project paths
BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
OUTPUT_FILE = DATA_DIR / "packets.jsonl"


def identify_protocol(packet):
    """Return the most specific supported protocol found in a packet."""
    if packet.haslayer(DNS):
        return "DNS"
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    if packet.haslayer(IPv6):
        return "IPv6"
    if packet.haslayer(IP):
        return "IP"
    return "OTHER"


def process_packet(packet):
    """Extract packet metadata and append one JSON object to the JSONL log."""
    source_ip = "N/A"
    destination_ip = "N/A"

    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
    elif packet.haslayer(IPv6):
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst
    elif packet.haslayer(ARP):
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst

    packet_info = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": identify_protocol(packet),
        "packet_size": len(packet),
        "source_mac": packet[Ether].src if packet.haslayer(Ether) else "N/A",
        "destination_mac": packet[Ether].dst if packet.haslayer(Ether) else "N/A",
    }

    print("\n========== NETPULSE ==========")
    print(f"Source IP      : {packet_info['source_ip']}")
    print(f"Destination IP : {packet_info['destination_ip']}")
    print(f"Protocol       : {packet_info['protocol']}")
    print(f"Packet Size    : {packet_info['packet_size']} bytes")
    print("==============================")

    with OUTPUT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(packet_info) + "\n")


def start_capture():
    """List capture interfaces and start sniffing on the selected interface."""
    interfaces = get_if_list()

    print("\n================================")
    print("     NETPULSE PACKET MONITOR")
    print("================================")

    if not interfaces:
        print("No capture interfaces found. Check the Npcap installation.")
        return

    print("\nAVAILABLE NETWORK INTERFACES")
    print("--------------------------------")
    for index, interface in enumerate(interfaces):
        try:
            address = get_if_addr(interface)
        except Exception:
            address = "unavailable"
        print(f"{index}. IPv4: {address:<15} {interface}")

    try:
        choice = int(input("\nSelect interface number: "))
        if not 0 <= choice < len(interfaces):
            print("Invalid interface selection.")
            return

        selected_interface = interfaces[choice]
        print(f"\nSelected interface: {selected_interface}")
        print("Starting packet capture. Press CTRL+C to stop.")
        print(f"Writing metadata to: {OUTPUT_FILE}\n")

        sniff(iface=selected_interface, prn=process_packet, store=False)

    except ValueError:
        print("Please enter a valid interface number.")
    except KeyboardInterrupt:
        print("\nPacket capture stopped by user.")
    except PermissionError:
        print("\nPermission denied. On Windows, run the terminal as Administrator.")
    except Exception as error:
        print(f"\nCapture error: {error}")
    finally:
        print(f"\nPacket metadata location: {OUTPUT_FILE}")


if __name__ == "__main__":
    start_capture()
