import json

from pcap_threat.reporting import (
    build_detection_summary,
    build_report,
    get_compact_sections,
    get_detection_sections,
    get_full_sections,
    render_json,
    render_text_report,
)


def test_build_detection_summary_counts_findings():
    detections = {
        "port_scan": [{"rule": "possible_port_scan", "severity": "medium"}],
        "high_connection_volume": [{"rule": "high_connection_volume", "severity": "low"}],
        "dns_queries": [],
    }

    summary = build_detection_summary(detections)

    assert summary["total_findings"] == 2
    assert summary["by_severity"] == {"medium": 1, "low": 1}
    assert summary["by_rule"] == {
        "possible_port_scan": 1,
        "high_connection_volume": 1,
    }


def test_build_report_adds_summary_and_runtime_metrics():
    parsed_packets = [{"packet_number": 1}, {"packet_number": 2}]
    stats = {"protocol_counts": {"TCP": 2}}
    detections = {"port_scan": [], "high_connection_volume": [], "dns_queries": []}
    runtime_metrics = {"packet_count": 2}

    report = build_report(parsed_packets, stats, detections, runtime_metrics)

    assert report["summary"]["total_packets"] == 2
    assert report["summary"]["runtime_metrics"] == runtime_metrics
    assert report["stats"] == stats


def test_get_compact_sections_returns_summary_sections_only(sample_report):
    section_titles = [title for title, _ in get_compact_sections(sample_report)]

    assert section_titles == ["Findings by Severity", "Findings by Rule"]


def test_get_detection_sections_returns_detection_sections(sample_report):
    section_titles = [title for title, _ in get_detection_sections(sample_report)]

    assert section_titles == [
        "Port Scan Findings",
        "High Connection Volume",
        "DNS Query Findings",
    ]


def test_get_full_sections_includes_stats_and_detections(sample_report):
    section_titles = [title for title, _ in get_full_sections(sample_report)]

    assert "Protocol Counts" in section_titles
    assert "Port Scan Findings" in section_titles


def test_render_json_returns_valid_json(sample_report):
    output = render_json(sample_report)

    assert json.loads(output)["summary"]["total_packets"] == 2


def test_render_text_report_to_string_excludes_color_codes(sample_report):
    output = render_text_report(sample_report, detail="full", to_string=True)

    assert "No. of parsed packets: 2" in output
    assert "Port Scan Findings" in output
    assert "\033" not in output
