
import json
import argparse
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone


# ==========================================
# NETPULSE - TRAFFIC SPIKE DETECTOR
# PHASE 3.3
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[2]

DEFAULT_INPUT = BASE_DIR / "data" / "packets_phase3.jsonl"
DEFAULT_OUTPUT = BASE_DIR / "data" / "traffic_spike_report.json"


# ==========================================
# LOAD PACKET DATA
# ==========================================

def load_packets(input_file):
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
# TRAFFIC ANALYSIS
# ==========================================

def analyze_traffic(
    packets,
    window_seconds=10,
    pps_threshold=100,
    bps_threshold=100000
):
    """
    Analyze traffic volume in fixed time windows.

    PPS = packets per second
    BPS = bytes per second
    """

    windows = defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "sources": defaultdict(
                lambda: {
                    "packets": 0,
                    "bytes": 0
                }
            )
        }
    )

    for packet in packets:

        timestamp = packet.get("timestamp")
        source_ip = packet.get("source_ip")
        packet_size = packet.get("packet_size")

        if not timestamp or not source_ip:
            continue

        try:
            event_time = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            epoch = event_time.timestamp()

            packet_size = int(packet_size)

            if packet_size < 0:
                continue

            window_id = int(epoch // window_seconds)

        except (ValueError, TypeError, OverflowError):
            continue

        window = windows[window_id]

        window["packets"] += 1
        window["bytes"] += packet_size

        source = window["sources"][source_ip]

        source["packets"] += 1
        source["bytes"] += packet_size

    alerts = []
    window_results = []

    for window_id, data in sorted(windows.items()):

        pps = data["packets"] / window_seconds
        bps = data["bytes"] / window_seconds

        severity = None

        if pps >= pps_threshold * 2 or bps >= bps_threshold * 2:
            severity = "HIGH"

        elif pps >= pps_threshold or bps >= bps_threshold:
            severity = "MEDIUM"

        result = {
            "window_start_epoch": window_id * window_seconds,
            "packets": data["packets"],
            "total_bytes": data["bytes"],
            "packets_per_second": round(pps, 2),
            "bytes_per_second": round(bps, 2),
            "severity": severity
        }

        window_results.append(result)

        if severity:

            alerts.append({
                "alert_type": "TRAFFIC_SPIKE",
                "severity": severity,
                "window_start_epoch": window_id * window_seconds,
                "packets_per_second": round(pps, 2),
                "bytes_per_second": round(bps, 2),
                "total_packets": data["packets"],
                "total_bytes": data["bytes"],
                "evidence": (
                    f"Traffic reached {pps:.2f} PPS "
                    f"and {bps:.2f} bytes/sec."
                )
            })

        # Detect unusually active source IPs
        for source_ip, source_data in data["sources"].items():

            source_pps = (
                source_data["packets"] / window_seconds
            )

            if source_pps >= pps_threshold:

                alerts.append({
                    "alert_type": "HIGH_SOURCE_TRAFFIC",
                    "severity": (
                        "HIGH"
                        if source_pps >= pps_threshold * 2
                        else "MEDIUM"
                    ),
                    "source_ip": source_ip,
                    "window_start_epoch": window_id * window_seconds,
                    "packets_per_second": round(source_pps, 2),
                    "total_packets": source_data["packets"],
                    "total_bytes": source_data["bytes"],
                    "evidence": (
                        f"Source {source_ip} generated "
                        f"{source_pps:.2f} packets/sec."
                    )
                })

    return window_results, alerts


# ==========================================
# REPORT GENERATION
# ==========================================

def generate_report(
    packets,
    malformed,
    window_results,
    alerts,
    input_file,
    window_seconds,
    pps_threshold,
    bps_threshold
):

    report = {

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "module": "NetPulse Traffic Spike Detector",

        "summary": {
            "total_packets_analyzed": len(packets),
            "total_windows_analyzed": len(window_results),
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
            "pps_threshold": pps_threshold,
            "bps_threshold": bps_threshold
        },

        "traffic_windows": window_results,

        "alerts": alerts,

        "analysis_notes": [
            "Analysis uses fixed time windows.",
            "PPS represents packets per second.",
            "BPS represents bytes per second.",
            "Thresholds are configurable starting values.",
            "Traffic spikes are indicators, not proof of attacks."
        ],

        "source": {
            "input_file": str(input_file)
        }
    }

    return report


# ==========================================
# DISPLAY RESULTS
# ==========================================

def display_results(report):

    summary = report["summary"]

    print("\n======================================")
    print("      NETPULSE TRAFFIC SPIKE DETECTOR")
    print("======================================")

    print(
        f"Packets analyzed : "
        f"{summary['total_packets_analyzed']}"
    )

    print(
        f"Windows analyzed : "
        f"{summary['total_windows_analyzed']}"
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
        print("No traffic spikes detected.")

    else:

        for alert in report["alerts"]:

            print(
                f"\n[{alert['severity']}] "
                f"{alert['alert_type']}"
            )

            if "source_ip" in alert:
                print(f"Source IP      : {alert['source_ip']}")

            print(
                f"Packets/sec    : "
                f"{alert['packets_per_second']}"
            )

            if "bytes_per_second" in alert:
                print(
                    f"Bytes/sec      : "
                    f"{alert['bytes_per_second']}"
                )

            print(f"Evidence       : {alert['evidence']}")

    print("\n======================================")


# ==========================================
# MAIN
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="NetPulse Traffic Spike Detector"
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
        default=10
    )

    parser.add_argument(
        "--pps-threshold",
        type=float,
        default=100
    )

    parser.add_argument(
        "--bps-threshold",
        type=float,
        default=100000
    )

    args = parser.parse_args()

    if args.window <= 0:
        parser.error("--window must be greater than zero")

    if args.pps_threshold <= 0 or args.bps_threshold <= 0:
        parser.error("Traffic thresholds must be positive")

    try:

        packets, malformed = load_packets(args.input)

        window_results, alerts = analyze_traffic(
            packets,
            window_seconds=args.window,
            pps_threshold=args.pps_threshold,
            bps_threshold=args.bps_threshold
        )

        report = generate_report(
            packets,
            malformed,
            window_results,
            alerts,
            args.input,
            args.window,
            args.pps_threshold,
            args.bps_threshold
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
