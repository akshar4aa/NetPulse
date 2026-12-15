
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

# ==========================================
# NETPULSE - NETWORK PACKET CAPTURE ENGINE
# PHASE 3: ENHANCED PACKET METADATA
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# Separate Phase 3 data from the original capture
OUTPUT_FILE = DATA_DIR / "packets_phase3.jsonl"


# ==========================================
# PROTOCOL IDENTIFICATION
# ==========================================

def identify_protocol(packet):
    """Identify the most specific supported protocol."""

    if packet.haslayer(DNS):
        return "DNS"
    elif packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    elif packet.haslayer(ARP):
        return "ARP"
    elif packet.haslayer(IPv6):
        return "IPv6"
    elif packet.haslayer(IP):
        return "IP"

    return "OTHER"


# ==========================================
# PACKET PROCESSING
# ==========================================

def process_packet(packet):
    """Extract network and transport metadata."""

    source_ip = "N/A"
    destination_ip = "N/A"

    source_port = None
    destination_port = None
    transport_protocol = None
    tcp_flags = None

    # Extract IPv4 addresses
    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    # Extract IPv6 addresses
    elif packet.haslayer(IPv6):
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    # Extract ARP addresses
    elif packet.haslayer(ARP):
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst

    # Extract TCP metadata
    if packet.haslayer(TCP):
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)
        transport_protocol = "TCP"
        tcp_flags = str(packet[TCP].flags)

    # Extract UDP metadata
    elif packet.haslayer(UDP):
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)
        transport_protocol = "UDP"

    # Extract MAC addresses
    source_mac = (
        packet[Ether].src
        if packet.haslayer(Ether)
        else "N/A"
    )

    destination_mac = (
        packet[Ether].dst
        if packet.haslayer(Ether)
        else "N/A"
    )

    # Build packet record
    packet_info = {
        "timestamp": datetime.now(timezone.utc).isoformat(),

        "source_ip": source_ip,
        "destination_ip": destination_ip,

        "protocol": identify_protocol(packet),
        "transport_protocol": transport_protocol,

        "source_port": source_port,
        "destination_port": destination_port,

        "tcp_flags": tcp_flags,

        "packet_size": len(packet),

        "source_mac": source_mac,
        "destination_mac": destination_mac,
    }

    # Display packet information
    print("\n========== NETPULSE ==========")
    print(f"Source IP      : {source_ip}")
    print(f"Destination IP : {destination_ip}")
    print(f"Protocol       : {packet_info['protocol']}")
    print(f"Transport      : {transport_protocol or 'N/A'}")
    print(f"Source Port    : {source_port or 'N/A'}")
    print(f"Destination Port: {destination_port or 'N/A'}")
    print(f"TCP Flags      : {tcp_flags or 'N/A'}")
    print(f"Packet Size    : {len(packet)} bytes")
    print("==============================")

    # Save metadata as JSONL
    with OUTPUT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(packet_info) + "\n")


# ==========================================
# START PACKET CAPTURE
# ==========================================

def start_capture():

    interfaces = get_if_list()

    print("\n================================")
    print("     NETPULSE PACKET MONITOR")
    print("       PHASE 3 ENGINE")
    print("================================")

    if not interfaces:
        print("No network interfaces found.")
        print("Check your Npcap installation.")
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

        if choice < 0 or choice >= len(interfaces):
            print("Invalid interface selection.")
            return

        selected_interface = interfaces[choice]

        print("\n--------------------------------")
        print(f"Selected interface: {selected_interface}")
        print("Starting packet capture...")
        print("Press CTRL + C to stop.")
        print("--------------------------------")

        print(f"\nSaving metadata to: {OUTPUT_FILE}")

        sniff(
            iface=selected_interface,
            prn=process_packet,
            store=False
        )

    except ValueError:
        print("Please enter a valid interface number.")

    except KeyboardInterrupt:
        print("\n\nPacket capture stopped by user.")

    except PermissionError:
        print("\nPermission denied.")
        print("Try running PowerShell as Administrator.")

    except Exception as error:
        print(f"\nCapture error: {error}")

    finally:
        print("\nPacket metadata location:")
        print(OUTPUT_FILE)


# ==========================================
# MAIN
# ==========================================

if __name__ == "__main__":
    start_capture()
