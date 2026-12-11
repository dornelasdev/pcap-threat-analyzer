import json
from pathlib import Path
import subprocess
import sys

import pytest
from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, UDP, wrpcap

from pcap_threat.detection_rules import detect_threats
from pcap_threat.pcap_parser import parse_pcap
from pcap_threat.traffic_stats import compute_basic_stats


@pytest.fixture(params=[True, False], ids=["query-and-response", "response-only"])
def dns_capture(tmp_path, request):
    query = (
        Ether()
        / IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / DNS(id=1, qr=0, qd=DNSQR(qname="example.com.", qtype=1))
    )
    response = (
        Ether()
        / IP(src="192.0.2.53", dst="192.0.2.10")
        / UDP(sport=53, dport=53000)
        / DNS(
            id=1,
            qr=1,
            qd=DNSQR(qname="example.com.", qtype=1),
            an=DNSRR(rrname="example.com.", type=1, rdata="192.0.2.80"),
        )
    )
    packets = [query, response] if request.param else [response]
    path = tmp_path / "dns.pcap"
    wrpcap(str(path), packets)
    return path, int(request.param)


def assert_dns_activity(stats, detections, query_count):
    assert stats["dns_query_count"] == query_count
    assert stats["top_dns_queries"] == ({"example.com": 1} if query_count else {})
    findings = detections["dns_queries"]
    if query_count:
        assert len(findings) == 1
        assert findings[0]["src_ip"] == "192.0.2.10"
        assert findings[0]["unique_dns_queries"] == 1
        assert findings[0]["sample_queries"] == ["example.com"]
    else:
        assert findings == []

    # Replies still participate in the existing non-DNS volume/port rules.
    expected_sources = {"192.0.2.53"}
    if query_count:
        expected_sources.add("192.0.2.10")
    for rule in ("port_scan", "high_connection_volume"):
        assert {finding["src_ip"] for finding in detections[rule]} == expected_sources


def test_dns_response_is_not_normalized_as_query_activity(dns_capture):
    path, query_count = dns_capture
    records = parse_pcap(str(path))

    assert len(records) == query_count + 1
    response = records[-1]
    assert response["src_ip"] == "192.0.2.53"
    assert response["dst_ip"] == "192.0.2.10"
    assert response["protocol"] == "UDP"
    assert response["src_port"] == 53
    assert response["dst_port"] == 53000
    assert response["dns_query"] is None
    assert response["dns_qtype"] is None
    if query_count:
        assert records[0]["dns_query"] == "example.com"
        assert records[0]["dns_qtype"] == 1

    stats = compute_basic_stats(records)
    assert stats["protocol_counts"] == {"UDP": query_count + 1}
    detections = detect_threats(records, 1, 1, 1)
    assert_dns_activity(stats, detections, query_count)


def run_json_report(path, entry_point, dns_threshold=1):
    result = subprocess.run(
        [
            sys.executable,
            *entry_point,
            str(path),
            "-o", "json",
            "--dns-unique-threshold", str(dns_threshold),
            "--port-scan-threshold", "1",
            "--hcv-threshold", "1",
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("entry_point", [["-m", "pcap_threat"], ["main.py"]])
def test_cli_counts_only_dns_requests(dns_capture, entry_point):
    path, query_count = dns_capture
    report = run_json_report(path, entry_point)
    assert report["summary"]["total_packets"] == query_count + 1
    assert report["stats"]["protocol_counts"] == {"UDP": query_count + 1}
    assert_dns_activity(report["stats"], report["detections"], query_count)


@pytest.fixture
def mixed_case_dns_capture(tmp_path):
    path = tmp_path / "mixed-case-dns.pcap"
    packets = [
        Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:53")
        / IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / DNS(id=query_id, qr=0, qd=DNSQR(qname=name))
        for query_id, name in enumerate(("Example.COM.", "example.com."), start=1)
    ]
    wrpcap(str(path), packets)
    return path


@pytest.mark.parametrize("dns_threshold", [1, 2])
def test_cli_groups_dns_query_names_case_insensitively(mixed_case_dns_capture, dns_threshold):
    report = run_json_report(mixed_case_dns_capture, ["-m", "pcap_threat"], dns_threshold)

    assert report["summary"]["total_packets"] == 2
    assert report["stats"]["dns_query_count"] == 2
    assert report["stats"]["top_dns_queries"] == {"example.com": 2}
    findings = report["detections"]["dns_queries"]
    if dns_threshold == 1:
        assert len(findings) == 1
        assert findings[0]["src_ip"] == "192.0.2.10"
        assert findings[0]["unique_dns_queries"] == 1
        assert findings[0]["sample_queries"] == ["example.com"]
    else:
        assert findings == []
