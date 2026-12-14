import json
import subprocess
import sys
from pathlib import Path

import pytest
from scapy.all import Ether, IP, UDP, wrpcap


@pytest.mark.parametrize(
    ("observations", "expected_port_count", "expected_packet_numbers"),
    [
        pytest.param([(21, 8001), (22, 8002), (23, 8003)], 0, [], id="split-hosts"),
        pytest.param([(21, 8001), (21, 8002), (21, 8003)], 3, [1, 2, 3], id="one-host"),
        pytest.param(
            [(21, 8001), (22, 8002), (21, None), (21, 8001)]
            + [(21, port) for port in range(8002, 8008)],
            7,
            [1, 5, 6, 7, 8],
            id="bounded-original-packet-numbers",
        ),
    ],
)
def test_cli_scopes_port_findings_by_destination(
    tmp_path, observations, expected_port_count, expected_packet_numbers,
):
    source = "192.0.2.10"
    destination = "192.0.2.21"
    packets = []
    for number, (host, port) in enumerate(observations, start=1):
        packet = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:21") / IP(
            src=source, dst=f"192.0.2.{host}",
        )
        if port is not None:
            packet /= UDP(sport=53000, dport=port)
        packet.time = 1_700_000_000 + number
        packets.append(packet)
    capture = tmp_path / "observed-ports.pcap"
    wrpcap(str(capture), packets)

    command = [
        sys.executable, "-m", "pcap_threat", str(capture), "--port-scan-threshold", "3",
    ]

    def run_report(output_format):
        return subprocess.run(
            [*command, "-o", output_format],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout

    findings = json.loads(run_report("json"))["detections"]["port_scan"]
    text_report = run_report("text")
    if expected_port_count:
        assert len(findings) == 1
        assert findings[0]["src_ip"] == source
        assert findings[0]["dst_ip"] == destination
        assert findings[0]["unique_dst_ports"] == expected_port_count
        assert findings[0]["sample_packet_numbers"] == expected_packet_numbers
        assert f"src={source} | {expected_port_count} unique destination ports observed toward {destination}." in text_report
        references = ", ".join(map(str, expected_packet_numbers))
        assert f"   sample_packet_numbers: {references}" in text_report.splitlines()
    else:
        assert findings == []
        assert "possible_port_scan" not in text_report
        assert "sample_packet_numbers" not in text_report
