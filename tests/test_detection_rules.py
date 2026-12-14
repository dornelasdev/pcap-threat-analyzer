from pcap_threat.detection_rules import (
    detect_high_connection_volume,
    detect_high_unique_dns_queries,
    detect_port_scans,
    detect_threats,
)


def make_record(src_ip, dst_port=None, dns_query=None, *, dst_ip="10.0.0.53"):
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "dns_query": dns_query,
    }


def test_detect_threats_flags_possible_port_scan():
    parsed_packets = [
        make_record("10.0.0.10", dst_port=22),
        make_record("10.0.0.10", dst_port=80),
        make_record("10.0.0.10", dst_port=443),
    ]

    detections = detect_threats(
        parsed_packets,
        port_scan_threshold=3,
        hcv_threshold=99,
        dns_unique_threshold=99,
    )

    assert len(detections["port_scan"]) == 1
    assert detections["port_scan"][0]["rule"] == "possible_port_scan"
    assert detections["port_scan"][0]["dst_ip"] == "10.0.0.53"
    assert detections["port_scan"][0]["unique_dst_ports"] == 3


def test_detect_threats_flags_high_connection_volume():
    parsed_packets = [
        make_record("10.0.0.20", dst_port=80),
        make_record("10.0.0.20", dst_port=80),
        make_record("10.0.0.20", dst_port=443),
    ]

    detections = detect_threats(
        parsed_packets,
        port_scan_threshold=99,
        hcv_threshold=3,
        dns_unique_threshold=99,
    )

    assert len(detections["high_connection_volume"]) == 1
    assert detections["high_connection_volume"][0]["rule"] == "high_connection_volume"
    assert detections["high_connection_volume"][0]["packet_count"] == 3


def test_detect_threats_flags_high_unique_dns_queries():
    parsed_packets = [
        make_record("10.0.0.30", dns_query="a.example.com"),
        make_record("10.0.0.30", dns_query="b.example.com"),
        make_record("10.0.0.30", dns_query="c.example.com"),
    ]

    detections = detect_threats(
        parsed_packets,
        port_scan_threshold=99,
        hcv_threshold=99,
        dns_unique_threshold=3,
    )

    assert len(detections["dns_queries"]) == 1
    assert detections["dns_queries"][0]["rule"] == "high_unique_dns_queries"
    assert detections["dns_queries"][0]["unique_dns_queries"] == 3


def test_detect_port_scans_returns_findings_for_unique_ports():
    parsed_packets = [
        make_record("10.0.0.10", dst_port=22),
        make_record("10.0.0.10", dst_port=80),
        make_record("10.0.0.10", dst_port=443),
    ]

    findings = detect_port_scans(parsed_packets, port_scan_threshold=3)

    assert findings[0]["rule"] == "possible_port_scan"
    assert findings[0]["unique_dst_ports"] == 3
    assert findings[0]["sample_packet_numbers"] == []


def test_detect_port_scans_returns_empty_when_below_threshold():
    parsed_packets = [
        make_record("10.0.0.10", dst_port=22),
        make_record("10.0.0.10", dst_port=22),
        make_record("10.0.0.10", dst_port=80),
        make_record("10.0.0.11", dst_port=443),
        make_record("10.0.0.10", dst_port=443, dst_ip=None),
    ]

    findings = detect_port_scans(parsed_packets, port_scan_threshold=3)

    assert findings == []


def test_detect_port_scans_does_not_pool_ports_across_destinations():
    parsed_packets = [
        make_record("10.0.0.10", dst_port=22, dst_ip="10.0.0.21"),
        make_record("10.0.0.10", dst_port=80, dst_ip="10.0.0.22"),
        make_record("10.0.0.10", dst_port=443, dst_ip="10.0.0.23"),
    ]

    assert detect_port_scans(parsed_packets, port_scan_threshold=3) == []


def test_detect_high_connection_volume_returns_findings_for_packet_count():
    parsed_packets = [
        make_record("10.0.0.20"),
        make_record("10.0.0.20"),
        make_record("10.0.0.20"),
    ]

    findings = detect_high_connection_volume(parsed_packets, hcv_threshold=3)

    assert findings[0]["rule"] == "high_connection_volume"
    assert findings[0]["packet_count"] == 3


def test_detect_high_unique_dns_queries_returns_sorted_sample_queries():
    parsed_packets = [
        make_record("10.0.0.30", dns_query="c.example.com"),
        make_record("10.0.0.30", dns_query="a.example.com"),
        make_record("10.0.0.30", dns_query="b.example.com"),
    ]

    findings = detect_high_unique_dns_queries(parsed_packets, dns_unique_threshold=3)

    assert findings[0]["rule"] == "high_unique_dns_queries"
    assert findings[0]["sample_queries"] == [
        "a.example.com",
        "b.example.com",
        "c.example.com",
    ]
