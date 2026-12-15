"""Analyze NetPulse packet metadata stored as JSON Lines.

This module analyzes metadata only. It does not inspect packet payloads.
"""

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = BASE_DIR / "data" / "packets.jsonl"
DEFAULT_OUTPUT = BASE_DIR / "data" / "analytics.json"


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp; return None when it is missing or invalid."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def load_packets(input_path):
    """Load valid JSON packet records and count malformed lines."""
    packets = []
    malformed_lines = 0

    with input_path.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("Packet record must be a JSON object")

                size = record.get("packet_size")
                if not isinstance(size, (int, float)) or isinstance(size, bool) or size < 0:
                    raise ValueError("packet_size must be a non-negative number")

                protocol = record.get("protocol")
                if not isinstance(protocol, str) or not protocol.strip():
                    record["protocol"] = "UNKNOWN"
                else:
                    record["protocol"] = protocol.strip().upper()

                record["packet_size"] = int(size)
                packets.append(record)
            except (json.JSONDecodeError, ValueError, TypeError):
                malformed_lines += 1

    return packets, malformed_lines


def analyze_packets(packets, local_ips=None, top_n=10):
    """Calculate protocol, endpoint, size, time, and optional direction statistics."""
    local_ips = set(local_ips or [])
    protocol_counts = Counter()
    endpoint_packets = Counter()
    endpoint_bytes = Counter()
    direction_packets = Counter()
    direction_bytes = Counter()
    timestamps = []

    total_bytes = 0
    sizes = []

    for packet in packets:
        protocol = packet.get("protocol", "UNKNOWN")
        size = packet["packet_size"]
        source = packet.get("source_ip") or "N/A"
        destination = packet.get("destination_ip") or "N/A"

        protocol_counts[protocol] += 1
        total_bytes += size
        sizes.append(size)

        for endpoint in {source, destination}:
            if endpoint != "N/A":
                endpoint_packets[endpoint] += 1
                endpoint_bytes[endpoint] += size

        if local_ips:
            if source in local_ips:
                direction = "outgoing"
            elif destination in local_ips:
                direction = "incoming"
            else:
                direction = "other"
            direction_packets[direction] += 1
            direction_bytes[direction] += size

        timestamp = parse_timestamp(packet.get("timestamp"))
        if timestamp is not None:
            timestamps.append(timestamp)

    duration_seconds = None
    average_bytes_per_second = None
    if len(timestamps) >= 2:
        # Normalize timezone-aware timestamps to UTC for safe comparison.
        normalized = [
            value.timestamp() for value in timestamps
        ]
        duration_seconds = max(normalized) - min(normalized)
        if duration_seconds > 0:
            average_bytes_per_second = total_bytes / duration_seconds

    total_packets = len(packets)
    protocol_distribution = {
        protocol: {
            "packets": count,
            "percentage": round((count / total_packets) * 100, 2) if total_packets else 0.0,
        }
        for protocol, count in protocol_counts.most_common()
    }

    result = {
        "generated_at": datetime.now().astimezone().isoformat(),
        "summary": {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "total_megabytes": round(total_bytes / (1024 * 1024), 4),
            "average_packet_size": round(total_bytes / total_packets, 2) if total_packets else 0,
            "minimum_packet_size": min(sizes) if sizes else 0,
            "maximum_packet_size": max(sizes) if sizes else 0,
            "capture_duration_seconds": round(duration_seconds, 3) if duration_seconds is not None else None,
            "average_bytes_per_second": round(average_bytes_per_second, 2) if average_bytes_per_second is not None else None,
        },
        "protocol_distribution": protocol_distribution,
        "top_endpoints": [
            {
                "ip_address": ip,
                "packet_appearances": count,
                "associated_bytes": endpoint_bytes[ip],
            }
            for ip, count in endpoint_packets.most_common(top_n)
        ],
        "direction": {
            "local_ips_used": sorted(local_ips),
            "packet_counts": dict(direction_packets),
            "byte_counts": dict(direction_bytes),
            "note": "Direction is included only when --local-ip is supplied. 'other' means neither endpoint matched a supplied local IP.",
        } if local_ips else {
            "local_ips_used": [],
            "packet_counts": None,
            "byte_counts": None,
            "note": "Direction was not calculated. Re-run with --local-ip to classify incoming and outgoing packets.",
        },
        "analysis_notes": [
            "Protocol counts reflect the protocol labels written by the capture engine.",
            "The capture engine currently labels DNS packets as DNS, so those records are not also counted under UDP or TCP.",
            "Endpoint packet appearances count a packet once for each distinct source/destination endpoint.",
            "Throughput is an average over the timestamp span in this input file, not a live bandwidth measurement.",
        ],
    }

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Analyze NetPulse packet metadata (JSON Lines)."
    )
    parser.add_argument(
        "--input", type=Path, default=DEFAULT_INPUT,
        help=f"Input JSONL file (default: {DEFAULT_INPUT})"
    )
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT,
        help=f"Output JSON report (default: {DEFAULT_OUTPUT})"
    )
    parser.add_argument(
        "--local-ip", action="append", default=[],
        help="Local IP address for direction analysis. May be supplied more than once."
    )
    parser.add_argument(
        "--top", type=int, default=10,
        help="Number of top endpoints to include (default: 10)."
    )
    args = parser.parse_args()

    if args.top < 1:
        parser.error("--top must be at least 1")
    if not args.input.is_file():
        parser.error(f"Input file not found: {args.input}")

    packets, malformed_lines = load_packets(args.input)
    report = analyze_packets(packets, local_ips=args.local_ip, top_n=args.top)
    report["source"] = {
        "input_file": str(args.input),
        "malformed_lines_skipped": malformed_lines,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    summary = report["summary"]
    print("\n========== NETPULSE ANALYTICS ==========")
    print(f"Packets analyzed : {summary['total_packets']}")
    print(f"Total traffic    : {summary['total_bytes']} bytes")
    print(f"Average size     : {summary['average_packet_size']} bytes")
    print(f"Smallest packet  : {summary['minimum_packet_size']} bytes")
    print(f"Largest packet   : {summary['maximum_packet_size']} bytes")
    print("\nProtocol distribution:")
    for protocol, values in report["protocol_distribution"].items():
        print(f"  {protocol:<10} {values['packets']:>8} packets ({values['percentage']}%)")

    if args.local_ip:
        print("\nTraffic direction:")
        for direction, count in report["direction"]["packet_counts"].items():
            print(f"  {direction:<10} {count:>8} packets")

    print(f"\nMalformed lines skipped: {malformed_lines}")
    print(f"Analytics report saved : {args.output}")
    print("========================================\n")


if __name__ == "__main__":
    main()
