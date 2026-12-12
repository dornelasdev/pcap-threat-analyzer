import json
import subprocess
import sys
from pathlib import Path

import pytest
from scapy.all import DNS, DNSQR, Ether, IP, IPv6, TCP, UDP, wrpcap
from scapy.layers.inet6 import ICMPv6DestUnreach, IPv6ExtHdrDestOpt

from pcap_threat.pcap_parser import parse_pcap


@pytest.fixture
def mixed_ip_capture(tmp_path):
    frame = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:53")
    ipv6_dns = (
        IPv6(src="2001:db8::10", dst="2001:db8::53")
        / IPv6ExtHdrDestOpt()
        / UDP(sport=53000, dport=53)
        / DNS(id=1, qr=0, qd=DNSQR(qname="Example.COM.", qtype=28))
    )
    packets = [
        frame / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(sport=51000, dport=443),
        frame / ipv6_dns,
        frame
        / IPv6(src="2001:db8::53", dst="2001:db8::10")
        / ICMPv6DestUnreach(code=4)
        / ipv6_dns,
    ]
    for number, packet in enumerate(packets, start=1):
        packet.time = 1_700_000_000 + number
    path = tmp_path / "mixed-ip.pcap"
    wrpcap(str(path), packets)
    return path


def test_parse_mixed_ipv4_ipv6_capture(mixed_ip_capture):
    fields = ("src_ip", "dst_ip", "protocol", "src_port", "dst_port", "dns_query", "dns_qtype")
    records = parse_pcap(str(mixed_ip_capture))

    assert [tuple(record[field] for field in fields) for record in records] == [
        ("192.0.2.10", "192.0.2.20", "TCP", 51000, 443, None, None),
        ("2001:db8::10", "2001:db8::53", "UDP", 53000, 53, "example.com", 28),
        ("2001:db8::53", "2001:db8::10", "IPv6", None, None, None, None),
    ]


def test_cli_reports_mixed_ipv4_ipv6_capture(mixed_ip_capture):
    result = subprocess.run(
        [
            sys.executable, "-m", "pcap_threat", str(mixed_ip_capture),
            "-o", "json", "--dns-unique-threshold", "1",
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    report = json.loads(result.stdout)

    assert report["summary"]["total_packets"] == 3
    assert report["stats"]["protocol_counts"] == {"TCP": 1, "UDP": 1, "IPv6": 1}
    assert report["stats"]["top_src_ips"] == {
        "192.0.2.10": 1, "2001:db8::10": 1, "2001:db8::53": 1,
    }
    assert report["stats"]["top_dst_ports"] == {"443": 1, "53": 1}
    assert report["stats"]["dns_query_count"] == 1
    findings = report["detections"]["dns_queries"]
    assert len(findings) == 1
    assert findings[0]["src_ip"] == "2001:db8::10"
    assert findings[0]["sample_queries"] == ["example.com"]
