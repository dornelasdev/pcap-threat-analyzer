from argparse import Namespace

import pytest

from pcap_threat import pipeline


def make_args():
    return Namespace(
        pcap_file="samples/fake.pcap",
        port_scan_threshold=3,
        hcv_threshold=99,
        dns_unique_threshold=99,
    )


def test_run_pipeline_builds_report_from_parsed_packets(monkeypatch):
    fake_packets = [
        {
            "protocol": "TCP",
            "src_ip": "10.0.0.10",
            "dst_ip": "10.0.0.53",
            "dst_port": 22,
            "dns_query": None,
        },
        {
            "protocol": "TCP",
            "src_ip": "10.0.0.10",
            "dst_ip": "10.0.0.53",
            "dst_port": 80,
            "dns_query": None,
        },
        {
            "protocol": "TCP",
            "src_ip": "10.0.0.10",
            "dst_ip": "10.0.0.53",
            "dst_port": 443,
            "dns_query": None,
        },
    ]

    monkeypatch.setattr(pipeline, "parse_pcap", lambda _: fake_packets)

    report = pipeline.run_pipeline(make_args())

    assert report["summary"]["total_packets"] == 3
    assert report["stats"]["protocol_counts"] == {"TCP": 3}
    assert report["summary"]["runtime_metrics"]["packet_count"] == 3
    assert len(report["detections"]["port_scan"]) == 1


def test_run_pipeline_exits_with_message_when_file_is_missing(monkeypatch):
    def fake_parse_pcap(_):
        raise FileNotFoundError

    monkeypatch.setattr(pipeline, "parse_pcap", fake_parse_pcap)

    with pytest.raises(SystemExit) as exc_info:
        pipeline.run_pipeline(make_args())

    assert "PCAP file not found" in str(exc_info.value)
