
import json
import argparse
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone


# ==========================================
# NETPULSE - PORT SCAN DETECTOR
# PHASE 3.2
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[2]

DEFAULT_INPUT = BASE_DIR / "data" / "packets_phase3.jsonl"
DEFAULT_OUTPUT = BASE_DIR / "data" / "anomaly_report.json"


# ==========================================
# LOAD PACKET DATA
# ==========================================

def load_packets(input_file):
    """Load packet metadata from a JSONL file."""

    packets = []
    malformed = 0

    if not input_file.exists():
        raise FileNotFoundError(
            f"Packet file not found: {input_file}"
        )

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
# PORT SCAN DETECTION
# ==========================================

def detect_port_scans(
    packets,
    window_seconds=60,
    medium_threshold=10,
    high_threshold=20
):
    """
    Detect potential TCP SYN and UDP port scans.

    Packets are grouped by source IP and time window.
    """

    windows = defaultdict(
        lambda: {
            "tcp_ports": set(),
            "udp_ports": set(),
            "syn_attempts": 0,
            "tcp_packets": 0,
            "udp_packets": 0
        }
    )

    for packet in packets:

        source_ip = packet.get("source_ip")
        destination_port = packet.get("destination_port")
        transport = packet.get("transport_protocol")
        timestamp = packet.get("timestamp")

        if not source_ip or not timestamp:
            continue

        try:
            event_time = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            epoch = event_time.timestamp()
            window_id = int(epoch // window_seconds)

        except (ValueError, TypeError, OverflowError):
            continue

        if not isinstance(destination_port, int):
            continue

        if not 0 <= destination_port <= 65535:
            continue

        key = (source_ip, window_id)
        record = windows[key]

        if transport == "TCP":

            record["tcp_ports"].add(destination_port)
            record["tcp_packets"] += 1

            flags = str(packet.get("tcp_flags") or "")

            # SYN without ACK is a connection initiation attempt.
            if "S" in flags and "A" not in flags:
                record["syn_attempts"] += 1

        elif transport == "UDP":

            record["udp_ports"].add(destination_port)
            record["udp_packets"] += 1

    alerts = []

    for (source_ip, window_id), record in windows.items():

        tcp_count = len(record["tcp_ports"])
        udp_count = len(record["udp_ports"])

        # TCP port scan detection
        if tcp_count >= medium_threshold:

            severity = (
                "HIGH"
                if tcp_count >= high_threshold
                else "MEDIUM"
            )

            alerts.append({
                "alert_type": "TCP_PORT_SCAN",
                "severity": severity,
                "source_ip": source_ip,
                "unique_destination_ports": tcp_count,
                "syn_attempts": record["syn_attempts"],
                "destination_ports": sorted(
                    record["tcp_ports"]
                ),
                "window_start_epoch": window_id * window_seconds,
                "window_seconds": window_seconds,
                "evidence": (
                    f"{tcp_count} unique TCP destination ports "
                    f"contacted within {window_seconds} seconds."
                )
            })

        # UDP port scan detection
        if udp_count >= medium_threshold:

            severity = (
                "HIGH"
                if udp_count >= high_threshold
                else "MEDIUM"
            )

            alerts.append({
                "alert_type": "UDP_PORT_SCAN",
                "severity": severity,
                "source_ip": source_ip,
                "unique_destination_ports": udp_count,
                "destination_ports": sorted(
                    record["udp_ports"]
                ),
                "window_start_epoch": window_id * window_seconds,
                "window_seconds": window_seconds,
                "evidence": (
                    f"{udp_count} unique UDP destination ports "
                    f"contacted within {window_seconds} seconds."
                )
            })

    return alerts, windows


# ==========================================
# GENERATE REPORT
# ==========================================

def generate_report(
    packets,
    alerts,
    windows,
    malformed,
    input_file,
    window_seconds
):

    tcp_windows = sum(
        1 for record in windows.values()
        if record["tcp_packets"] > 0
    )

    udp_windows = sum(
        1 for record in windows.values()
        if record["udp_packets"] > 0
    )

    report = {

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "module": "NetPulse Port Scan Detector",

        "summary": {
            "total_packets_analyzed": len(packets),
            "source_ip_windows_analyzed": len(windows),
            "tcp_windows_analyzed": tcp_windows,
            "udp_windows_analyzed": udp_windows,
            "total_alerts": len(alerts),
            "high_severity_alerts": sum(
                1 for alert in alerts
                if alert["severity"] == "HIGH"
            ),
            "medium_severity_alerts": sum(
                1 for alert in alerts
                if alert["severity"] == "MEDIUM"
            ),
            "malformed_lines_skipped": malformed
        },

        "configuration": {
            "window_seconds": window_seconds,
            "medium_threshold": 10,
            "high_threshold": 20
        },

        "alerts": alerts,

        "analysis_notes": [
            "Detection is based on packet metadata only.",
            "TCP SYN attempts are counted separately.",
            "TCP and UDP destination ports are analyzed separately.",
            "A port scan alert is a potential indicator, not proof of an attack.",
            "Only observed packets are analyzed."
        ],

        "source": {
            "input_file": str(input_file)
        }
    }

    return report


# ==========================================
# DISPLAY ALERTS
# ==========================================

def display_results(report):

    summary = report["summary"]

    print("\n======================================")
    print("       NETPULSE PORT SCAN DETECTOR")
    print("======================================")

    print(
        f"Packets analyzed : "
        f"{summary['total_packets_analyzed']}"
    )

    print(
        f"Source windows   : "
        f"{summary['source_ip_windows_analyzed']}"
    )

    print(
        f"Total alerts     : "
        f"{summary['total_alerts']}"
    )

    print(
        f"High severity    : "
        f"{summary['high_severity_alerts']}"
    )

    print(
        f"Medium severity  : "
        f"{summary['medium_severity_alerts']}"
    )

    print("\nDETECTION RESULTS")
    print("--------------------------------------")

    if not report["alerts"]:

        print("No port scan patterns detected.")

    else:

        for alert in report["alerts"]:

            print(
                f"\n[{alert['severity']}] "
                f"{alert['alert_type']}"
            )

            print(
                f"Source IP      : "
                f"{alert['source_ip']}"
            )

            print(
                f"Unique ports   : "
                f"{alert['unique_destination_ports']}"
            )

            if "syn_attempts" in alert:
                print(
                    f"SYN attempts   : "
                    f"{alert['syn_attempts']}"
                )

            print(
                f"Evidence       : "
                f"{alert['evidence']}"
            )

    print("\n======================================")


# ==========================================
# MAIN
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="NetPulse Port Scan Detector"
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
        "--window",
        type=int,
        default=60
    )

    parser.add_argument(
        "--medium-threshold",
        type=int,
        default=10
    )

    parser.add_argument(
        "--high-threshold",
        type=int,
        default=20
    )

    args = parser.parse_args()

    if args.window <= 0:
        parser.error("--window must be greater than zero")

    if args.medium_threshold <= 0:
        parser.error("--medium-threshold must be positive")

    if args.high_threshold <= args.medium_threshold:
        parser.error(
            "--high-threshold must be greater than "
            "--medium-threshold"
        )

    try:

        packets, malformed = load_packets(args.input)

        alerts, windows = detect_port_scans(
            packets,
            window_seconds=args.window,
            medium_threshold=args.medium_threshold,
            high_threshold=args.high_threshold
        )

        report = generate_report(
            packets,
            alerts,
            windows,
            malformed,
            args.input,
            args.window
        )

        report["configuration"]["medium_threshold"] = (
            args.medium_threshold
        )

        report["configuration"]["high_threshold"] = (
            args.high_threshold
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

        print(
            f"\nReport saved: {args.output}"
        )

    except (FileNotFoundError, PermissionError) as error:

        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
