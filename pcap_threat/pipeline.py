import time
from argparse import Namespace
from typing import Any, Dict

from pcap_threat.detection_rules import detect_threats
from pcap_threat.pcap_parser import parse_pcap
from pcap_threat.reporting import build_report
from pcap_threat.traffic_stats import compute_basic_stats


def run_pipeline(args: Namespace) -> Dict[str, Any]:
    """Run parsing, statistics, detections, and report assembly."""

    pipeline_start = time.perf_counter()

    try:
        parse_start = time.perf_counter()
        parsed_packets = parse_pcap(args.pcap_file)
        parse_duration = time.perf_counter() - parse_start
    except FileNotFoundError:
        raise SystemExit(f"PCAP file not found: {args.pcap_file}")
    except PermissionError:
        raise SystemExit(f"Permission denied when reading: {args.pcap_file}")
    except Exception as exc:
        raise SystemExit(f"Failed to parse PCAP file '{args.pcap_file}': {exc}")

    safe_duration = max(parse_duration, 1e-6)
    packet_count = len(parsed_packets)
    packets_per_second = packet_count / safe_duration
    total_pipeline_duration = time.perf_counter() - pipeline_start

    runtime_metrics = {
        "parse_duration_seconds": round(safe_duration, 6),
        "total_pipeline_seconds": round(max(total_pipeline_duration, 1e-6), 6),
        "packet_count": packet_count,
        "packets_per_second": round(packets_per_second, 2)
    }

    stats_result = compute_basic_stats(parsed_packets)
    detections = detect_threats(
        parsed_packets,
        args.port_scan_threshold,
        args.hcv_threshold,
        args.dns_unique_threshold,
    )
    return build_report(parsed_packets, stats_result, detections, runtime_metrics)
