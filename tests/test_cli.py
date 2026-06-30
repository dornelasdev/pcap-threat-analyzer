import pytest

from pcap_threat.cli import parse_args
from pcap_threat.config import (
    DEFAULT_DETAIL_LEVEL,
    DEFAULT_DNS_UNIQUE_THRESHOLD,
    DEFAULT_HCV_THRESHOLD,
    DEFAULT_OUTPUT_FORMAT,
    DEFAULT_PORT_SCAN_THRESHOLD,
)


def test_parse_args_uses_expected_defaults():
    args = parse_args(["samples/sample.pcap"])

    assert args.pcap_file == "samples/sample.pcap"
    assert args.output == DEFAULT_OUTPUT_FORMAT
    assert args.output_file is None
    assert args.port_scan_threshold == DEFAULT_PORT_SCAN_THRESHOLD
    assert args.hcv_threshold == DEFAULT_HCV_THRESHOLD
    assert args.dns_unique_threshold == DEFAULT_DNS_UNIQUE_THRESHOLD
    assert args.detail == DEFAULT_DETAIL_LEVEL


def test_parse_args_accepts_custom_options():
    args = parse_args([
        "samples/sample.pcap",
        "--output",
        "json",
        "--output-file",
        "outputs/report",
        "--port-scan-threshold",
        "10",
        "--hcv-threshold",
        "30",
        "--dns-unique-threshold",
        "3",
        "--detail",
        "compact",
    ])

    assert args.output == "json"
    assert args.output_file == "outputs/report"
    assert args.port_scan_threshold == 10
    assert args.hcv_threshold == 30
    assert args.dns_unique_threshold == 3
    assert args.detail == "compact"


def test_parse_args_rejects_invalid_threshold():
    with pytest.raises(SystemExit):
        parse_args(["samples/sample.pcap", "--hcv-threshold", "0"])


def test_parse_args_rejects_invalid_output_format():
    with pytest.raises(SystemExit):
        parse_args(["samples/sample.pcap", "--output", "xml"])
