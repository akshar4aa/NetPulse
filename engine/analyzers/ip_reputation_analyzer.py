
import json
import argparse
import ipaddress

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone


# ==========================================
# NETPULSE - IP REPUTATION ANALYZER
# PHASE 3.4
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[2]

DEFAULT_INPUT = BASE_DIR / "data" / "packets_phase3.jsonl"
DEFAULT_OUTPUT = BASE_DIR / "data" / "ip_reputation_report.json"
DEFAULT_BLOCKLIST = BASE_DIR / "config" / "ip_blocklist.txt"

DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


# ==========================================
# LOAD PACKET DATA
# ==========================================

def load_packets(input_file):

    packets = []
    malformed = 0

    if not input_file.exists():
        raise FileNotFoundError(f"File not found: {input_file}")

    with input_file.open("r", encoding="utf-8") as file:

        for line in file:
            try:
                packet = json.loads(line)

                if isinstance(packet, dict):
                    packets.append(packet)
                else:
                    malformed += 1

            except json.JSONDecodeError:
                malformed += 1

    return packets, malformed


# ==========================================
# LOAD THREAT INTELLIGENCE BLOCKLIST
# ==========================================

def load_blocklist(blocklist_file):

    networks = []

    if not blocklist_file.exists():
        return networks

    with blocklist_file.open("r", encoding="utf-8") as file:

        for line in file:

            entry = line.strip()

            if not entry or entry.startswith("#"):
                continue

            try:
                network = ipaddress.ip_network(
                    entry,
                    strict=False
                )

                networks.append(network)

            except ValueError:
                print(f"Skipping invalid blocklist entry: {entry}")

    return networks


# ==========================================
# CLASSIFY IP ADDRESS
# ==========================================


def classify_ip(ip_string):

    try:
        ip = ipaddress.ip_address(ip_string)

        if any(
            ip.version == network.version and ip in network
            for network in DOCUMENTATION_NETWORKS
        ):
            return "DOCUMENTATION"

    except ValueError:
        return "INVALID"

    if ip.is_loopback:
        return "LOOPBACK"

    if ip.is_unspecified:
        return "UNSPECIFIED"

    if ip.is_multicast:
        return "MULTICAST"

    if ip.is_link_local:
        return "LINK_LOCAL"

    if ip.is_private:
        return "PRIVATE"

    if ip.is_reserved:
        return "RESERVED"

    if ip.is_global:
        return "PUBLIC"

    return "SPECIAL"


# ==========================================
# CHECK IP REPUTATION
# ==========================================


def check_reputation(ip_string, blocklist):

    try:
        ip = ipaddress.ip_address(ip_string)

    except ValueError:
        return {
            "classification": "INVALID",
            "reputation": "INVALID",
            "risk_score": 0,
            "severity": "NONE"
        }

    classification = classify_ip(ip_string)

    # Check explicit blocklist matches first.
    # This also supports reserved documentation IPs
    # used in controlled synthetic tests.

    for network in blocklist:

        if ip.version == network.version and ip in network:

            return {
                "classification": classification,
                "reputation": "BLOCKLISTED",
                "risk_score": 100,
                "severity": "HIGH"
            }

    return {
        "classification": classification,
        "reputation": "UNKNOWN",
        "risk_score": 0,
        "severity": "NONE"
    }



# ==========================================
# ANALYZE PACKET IP ADDRESSES
# ==========================================

def analyze_reputation(packets, blocklist):

    ip_counts = Counter()

    for packet in packets:

        source_ip = packet.get("source_ip")
        destination_ip = packet.get("destination_ip")

        if source_ip:
            ip_counts[source_ip] += 1

        if destination_ip:
            ip_counts[destination_ip] += 1

    results = []

    for ip_string, appearances in ip_counts.items():

        reputation = check_reputation(
            ip_string,
            blocklist
        )

        results.append({

            "ip_address": ip_string,

            "packet_appearances": appearances,

            **reputation

        })

    results.sort(
        key=lambda item: (
            item["risk_score"],
            item["packet_appearances"]
        ),
        reverse=True
    )

    alerts = [
        item for item in results
        if item["reputation"] == "BLOCKLISTED"
    ]

    return results, alerts


# ==========================================
# GENERATE REPORT
# ==========================================

def generate_report(
    packets,
    results,
    alerts,
    malformed,
    input_file,
    blocklist_file
):

    report = {

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "module": "NetPulse IP Reputation Analyzer",

        "summary": {

            "total_packets_analyzed": len(packets),

            "unique_ips_analyzed": len(results),

            "public_ips": sum(
                1 for item in results
                if item["classification"] == "PUBLIC"
            ),

            "private_ips": sum(
                1 for item in results
                if item["classification"] == "PRIVATE"
            ),

            "blocklisted_ips": len(alerts),

            "high_severity_alerts": len(alerts),

            "malformed_lines_skipped": malformed

        },

        "ip_results": results,

        "alerts": alerts,

        "analysis_notes": [

            "IP classification uses Python's ipaddress library.",

            "Only globally routable public IPs are checked against the blocklist.",

            "Blocklist matches are indicators, not proof of malicious activity.",

            "Unknown reputation does not mean an IP is safe.",

            "No packet payloads or personal content are inspected.",

            "The blocklist is locally supplied and is not automatically updated."

        ],

        "source": {

            "input_file": str(input_file),

            "blocklist_file": str(blocklist_file)

        }

    }

    return report


# ==========================================
# DISPLAY RESULTS
# ==========================================

def display_results(report):

    summary = report["summary"]

    print("\n======================================")
    print("     NETPULSE IP REPUTATION ANALYZER")
    print("======================================")

    print(f"Packets analyzed : {summary['total_packets_analyzed']}")
    print(f"Unique IPs       : {summary['unique_ips_analyzed']}")
    print(f"Public IPs       : {summary['public_ips']}")
    print(f"Private IPs      : {summary['private_ips']}")
    print(f"Blocklisted IPs  : {summary['blocklisted_ips']}")
    print(f"High alerts      : {summary['high_severity_alerts']}")

    print("\nIP ANALYSIS")
    print("--------------------------------------")

    for item in report["ip_results"]:

        print(
            f"\n{item['ip_address']} "
            f"| {item['classification']}"
        )

        print(f"Reputation       : {item['reputation']}")
        print(f"Risk score       : {item['risk_score']}")
        print(f"Appearances      : {item['packet_appearances']}")

        if item["severity"] != "NONE":
            print(f"Severity         : {item['severity']}")

    print("\n======================================")


# ==========================================
# MAIN
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="NetPulse IP Reputation Analyzer"
    )

    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_INPUT
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT
    )

    parser.add_argument(
        "--blocklist",
        type=Path,
        default=DEFAULT_BLOCKLIST
    )

    args = parser.parse_args()

    try:

        packets, malformed = load_packets(args.input)

        blocklist = load_blocklist(args.blocklist)

        results, alerts = analyze_reputation(
            packets,
            blocklist
        )

        report = generate_report(
            packets,
            results,
            alerts,
            malformed,
            args.input,
            args.blocklist
        )

        args.output.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with args.output.open(
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report,
                file,
                indent=4
            )

        display_results(report)

        print(f"\nReport saved: {args.output}")

    except (FileNotFoundError, PermissionError) as error:

        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
