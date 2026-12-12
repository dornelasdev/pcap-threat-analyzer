import json
import subprocess
import sys
from pathlib import Path

import pytest
from scapy.all import Ether, IP, UDP, wrpcap


@pytest.mark.parametrize("same_destination", [False, True], ids=["split-hosts", "one-host"])
def test_cli_scopes_port_findings_by_destination(tmp_path, same_destination):
    source = "192.0.2.10"
    destination = "192.0.2.21"
    destinations = [destination] * 3 if same_destination else [
        destination, "192.0.2.22", "192.0.2.23",
    ]
    packets = [
        Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:21")
        / IP(src=source, dst=dst_ip)
        / UDP(sport=53000, dport=port)
        for dst_ip, port in zip(destinations, (8001, 8002, 8003))
    ]
    for number, packet in enumerate(packets, start=1):
        packet.time = 1_700_000_000 + number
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
    if same_destination:
        assert len(findings) == 1
        assert findings[0]["src_ip"] == source
        assert findings[0]["dst_ip"] == destination
        assert findings[0]["unique_dst_ports"] == 3
        assert f"src={source} | 3 unique destination ports observed toward {destination}." in text_report
    else:
        assert findings == []
        assert "possible_port_scan" not in text_report
