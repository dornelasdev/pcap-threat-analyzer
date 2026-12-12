import argparse

from pcap_threat.config import (
    DEFAULT_DETAIL_LEVEL,
    DEFAULT_DNS_UNIQUE_THRESHOLD,
    DEFAULT_HCV_THRESHOLD,
    DEFAULT_OUTPUT_FORMAT,
    DEFAULT_PORT_SCAN_THRESHOLD,
    DETAIL_LEVELS,
    OUTPUT_FORMATS,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse and validate CLI arguments."""

    parser = argparse.ArgumentParser(description="PCAP threat analyzer CLI")

    parser.add_argument("pcap_file", help="Path to the PCAP file")
    parser.add_argument(
        "-o", "--output",
        choices=OUTPUT_FORMATS,
        help=f"Output format: {DEFAULT_OUTPUT_FORMAT} (default) or json",
        default=DEFAULT_OUTPUT_FORMAT
    )
    parser.add_argument(
        "-f", "--output-file",
        help="Optional file path to save output",
        default=None
    )
    parser.add_argument(
        "--port-scan-threshold",
        type=int,
        default=DEFAULT_PORT_SCAN_THRESHOLD,
        help=(
            "Unique destination ports threshold per source/destination IP pair "
            f"(default: {DEFAULT_PORT_SCAN_THRESHOLD})"
        ),
    )
    parser.add_argument(
        "--hcv-threshold",
        type=int,
        default=DEFAULT_HCV_THRESHOLD,
        help=(
            "Packet count threshold for high connection volume detection "
            f"(default: {DEFAULT_HCV_THRESHOLD})"
        ),
    )
    parser.add_argument(
        "--dns-unique-threshold",
        type=int,
        default=DEFAULT_DNS_UNIQUE_THRESHOLD,
        help=f"Unique DNS queries threshold per source IP (default: {DEFAULT_DNS_UNIQUE_THRESHOLD})",
    )
    parser.add_argument(
        "--detail",
        choices=DETAIL_LEVELS,
        default=DEFAULT_DETAIL_LEVEL,
        help=f"Report detail level: compact or full (default: {DEFAULT_DETAIL_LEVEL})",
    )

    args = parser.parse_args(argv)
    validate_thresholds(parser, args)
    return args


def validate_thresholds(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Validate CLI threshold values."""

    threshold_checks = [
        ("--port-scan-threshold", args.port_scan_threshold),
        ("--hcv-threshold", args.hcv_threshold),
        ("--dns-unique-threshold", args.dns_unique_threshold),
    ]

    for name, value in threshold_checks:
        if value < 1:
            parser.error(f"{name} must be >= 1")
