
import os
import json
import argparse
import ipaddress
import requests

from pathlib import Path
from datetime import datetime, timezone
from dotenv import load_dotenv


# ==========================================
# NETPULSE - ABUSEIPDB INTEGRATION
# PHASE 3.5
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = BASE_DIR / "data" / "packets_phase3.jsonl"
DEFAULT_OUTPUT = BASE_DIR / "data" / "abuseipdb_report.json"

CACHE_FILE = BASE_DIR / "data" / "abuseipdb_cache.json"
CACHE_DURATION = 24 * 60 * 60
API_URL = "https://api.abuseipdb.com/api/v2/check"

# Load API credentials from the project root .env file.
load_dotenv(BASE_DIR / ".env")

API_KEY = os.getenv("ABUSEIPDB_API_KEY")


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
# EXTRACT UNIQUE PUBLIC IP ADDRESSES
# ==========================================


def extract_public_ips(packets):

    public_ips = set()
    skipped_ips = set()

    for packet in packets:

        for field in ("source_ip", "destination_ip"):

            ip_string = packet.get(field)

            if not ip_string:
                continue

            try:
                ip = ipaddress.ip_address(ip_string)

            except ValueError:
                continue

            # Only allow globally routable unicast addresses.
            is_public_unicast = (
                ip.is_global
                and not ip.is_multicast
                and not ip.is_reserved
                and not ip.is_loopback
                and not ip.is_link_local
                and not ip.is_unspecified
                and not ip.is_private
            )

            if is_public_unicast:
                public_ips.add(str(ip))
            else:
                skipped_ips.add(str(ip))

    return sorted(public_ips), sorted(skipped_ips)



# ==========================================
# INTERPRET ABUSE CONFIDENCE SCORE
# ==========================================

def get_risk_level(score):

    # These are NetPulse display categories,
    # not official AbuseIPDB verdicts.

    if score == 0:
         return "NO_CURRENT_ABUSE_SIGNAL"

    if score < 25:
        return "LOW"

    if score < 50:
        return "MODERATE"

    if score < 75:
        return "HIGH"

    return "VERY_HIGH"

# ==========================================
# API CACHE MANAGEMENT
# ==========================================

def load_cache():

    if not CACHE_FILE.exists():
        return {}

    try:
        with CACHE_FILE.open("r", encoding="utf-8") as file:
            cache = json.load(file)

        return cache if isinstance(cache, dict) else {}

    except (json.JSONDecodeError, OSError):
        print("Cache unavailable. Starting with an empty cache.")
        return {}


def save_cache(cache):

    CACHE_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with CACHE_FILE.open("w", encoding="utf-8") as file:
        json.dump(cache, file, indent=4)


def get_cached_result(ip_address, cache):

    entry = cache.get(ip_address)

    if not isinstance(entry, dict):
        return None

    timestamp = entry.get("cached_at")
    result = entry.get("result")

    if not isinstance(timestamp, (int, float)):
        return None

    if not isinstance(result, dict):
        return None

    age = datetime.now(timezone.utc).timestamp() - timestamp

    if age < 0 or age >= CACHE_DURATION:
        return None

    if result.get("lookup_status") != "SUCCESS":
        return None

    return {
        **result,
        "lookup_status": "CACHED"
    }


# ==========================================
# CHECK IP USING ABUSEIPDB
# ==========================================

def check_ip(ip_address, session):

    headers = {
        "Accept": "application/json",
        "Key": API_KEY
    }

    parameters = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90
    }

    try:

        response = session.get(
            API_URL,
            headers=headers,
            params=parameters,
            timeout=15
        )

        response.raise_for_status()

        payload = response.json()
        data = payload.get("data", {})

        if not isinstance(data, dict):
            raise ValueError("Unexpected API response format")

        score = data.get("abuseConfidenceScore", 0)

        if not isinstance(score, int) or not 0 <= score <= 100:
            raise ValueError("Invalid abuse confidence score")

        return {

            "ip_address": data.get("ipAddress", ip_address),

            "abuse_confidence_score": score,

            "risk_level": get_risk_level(score),

            "total_reports": data.get("totalReports", 0),

            "distinct_reporters": data.get("numDistinctUsers", 0),

            "last_reported_at": data.get("lastReportedAt"),

            "country_code": data.get("countryCode"),

            "isp": data.get("isp"),

            "domain": data.get("domain"),

            "usage_type": data.get("usageType"),

            "is_tor": data.get("isTor"),

            "is_whitelisted": data.get("isWhitelisted"),

            "lookup_status": "SUCCESS"

        }

    except requests.exceptions.HTTPError:

        status_code = response.status_code

        try:
            error_payload = response.json()
            details = error_payload.get("errors", [])
            message = details[0].get("detail", "API request failed")
        except (ValueError, IndexError, AttributeError):
            message = "API request failed"

        if status_code == 401:
            message = "Unauthorized. Check your API key."
        elif status_code == 429:
            message = "API rate limit reached."
        elif status_code == 403:
            message = "Access forbidden by API provider."

        return {
            "ip_address": ip_address,
            "lookup_status": "API_ERROR",
            "http_status": status_code,
            "error": message
        }

    except requests.exceptions.Timeout:

        return {
            "ip_address": ip_address,
            "lookup_status": "TIMEOUT",
            "error": "AbuseIPDB request timed out."
        }

    except requests.exceptions.RequestException:

        return {
            "ip_address": ip_address,
            "lookup_status": "NETWORK_ERROR",
            "error": "Could not connect to AbuseIPDB."
        }

    except (ValueError, TypeError):

        return {
            "ip_address": ip_address,
            "lookup_status": "INVALID_RESPONSE",
            "error": "Could not interpret the API response."
        }


# ==========================================
# ANALYZE PUBLIC IP ADDRESSES
# ==========================================


def analyze_ips(public_ips):

    results = []
    cache = load_cache()
    api_requests = 0
    cache_hits = 0

    with requests.Session() as session:

        for index, ip_address in enumerate(public_ips, start=1):

            print(
                f"\nChecking {index}/{len(public_ips)}: "
                f"{ip_address}"
            )

            cached_result = get_cached_result(
                ip_address,
                cache
            )

            if cached_result:

                result = cached_result
                cache_hits += 1

                print("Source: LOCAL CACHE")

            else:

                print("Source: ABUSEIPDB API")

                result = check_ip(
                    ip_address,
                    session
                )

                api_requests += 1

                if result["lookup_status"] == "SUCCESS":

                    cache[ip_address] = {
                        "cached_at": datetime.now(
                            timezone.utc
                        ).timestamp(),
                        "result": result
                    }

            results.append(result)

            if result["lookup_status"] in ("SUCCESS", "CACHED"):

                print(
                    f"Abuse score: "
                    f"{result['abuse_confidence_score']}/100"
                )

                print(
                    f"Risk level: {result['risk_level']}"
                )

            else:

                print(
                    f"Lookup failed: {result.get('error')}"
                )

    save_cache(cache)

    print(f"\nAPI requests made : {api_requests}")
    print(f"Cache hits        : {cache_hits}")

    return results



# ==========================================
# GENERATE REPORT
# ==========================================


def generate_report(
    packets,
    public_ips,
    skipped_ips,
    results,
    malformed,
    input_file
):
    successful = [
        item for item in results
        if item["lookup_status"] in ("SUCCESS", "CACHED")
    ]

    cached_count = sum(
        1 for item in results
        if item["lookup_status"] == "CACHED"
    )

    api_request_count = sum(
        1 for item in results
        if item["lookup_status"] != "CACHED"
    )

    failed = len(results) - len(successful)

    report = {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "module": "NetPulse AbuseIPDB Threat Intelligence",

        "provider": "AbuseIPDB",

        "summary": {
            "packets_analyzed": len(packets),
            "unique_public_ips": len(public_ips),
            "non_global_ips_skipped": len(skipped_ips),
            "successful_lookups": len(successful),
            "cached_lookups": cached_count,
            "api_requests_made": api_request_count,
            "failed_lookups": failed,

            "high_risk_ips": sum(
                1 for item in successful
                if item["risk_level"] in ("HIGH", "VERY_HIGH")
            ),

            "malformed_lines_skipped": malformed
        },

        "ip_results": results,

        "skipped_non_global_ips": skipped_ips,

        "analysis_notes": [
            "Only globally routable IP addresses are queried.",
            "Each unique public IP is queried once per execution.",
            "Abuse confidence scores represent reported abuse evidence, not certainty.",
            "Risk levels are NetPulse display categories.",
            "No packet payloads or personal content are sent to AbuseIPDB.",
            "API usage is subject to account rate limits."
        ],

        "source": {
            "provider": "AbuseIPDB API v2",
            "input_file": str(input_file),
            "max_age_days": 90
        }
    }

    return report



# ==========================================
# DISPLAY SUMMARY
# ==========================================

def display_results(report):

    summary = report["summary"]

    print("\n======================================")
    print("    NETPULSE THREAT INTELLIGENCE")
    print("======================================")

    print(
        f"Packets analyzed : "
        f"{summary['packets_analyzed']}"
    )

    print(
        f"Public IPs       : "
        f"{summary['unique_public_ips']}"
    )

    print(
        f"Successful checks: "
        f"{summary['successful_lookups']}"
    )

    print(
        f"Failed checks    : "
        f"{summary['failed_lookups']}"
    )

    print(
        f"High risk IPs    : "
        f"{summary['high_risk_ips']}"
    )

    print("\nTHREAT INTELLIGENCE RESULTS")
    print("--------------------------------------")

    for item in report["ip_results"]:

        print(f"\nIP: {item['ip_address']}")

        if item["lookup_status"] in ("SUCCESS", "CACHED"):

            print(
                f"Abuse score : "
                f"{item['abuse_confidence_score']}/100"
            )

            print(
                f"Risk level  : {item['risk_level']}"
            )

            print(
                f"Reports     : {item['total_reports']}"
            )

            print(
                f"ISP         : {item['isp']}"
            )

        else:

            print(
                f"Status      : {item['lookup_status']}"
            )

            print(
                f"Error       : {item.get('error')}"
            )

    print("\n======================================")


# ==========================================
# MAIN
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="NetPulse AbuseIPDB Integration"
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

    args = parser.parse_args()

    if not API_KEY:
        parser.error(
            "ABUSEIPDB_API_KEY is missing. "
            "Check your project root .env file."
        )

    try:

        packets, malformed = load_packets(args.input)

        public_ips, skipped_ips = extract_public_ips(packets)

        print("\nNetPulse: Starting AbuseIPDB lookups")

        results = analyze_ips(public_ips)

        report = generate_report(
            packets,
            public_ips,
            skipped_ips,
            results,
            malformed,
            args.input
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
