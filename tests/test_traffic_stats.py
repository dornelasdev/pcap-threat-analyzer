from pcap_threat.traffic_stats import compute_basic_stats


def test_compute_basic_stats_counts_core_fields():
    parsed_packets = [
        {
            "protocol": "TCP",
            "src_ip": "10.0.0.5",
            "dst_port": 80,
            "dns_query": None,
        },
        {
            "protocol": "TCP",
            "src_ip": "10.0.0.5",
            "dst_port": 443,
            "dns_query": None,
        },
        {
            "protocol": "UDP",
            "src_ip": "10.0.0.7",
            "dst_port": 53,
            "dns_query": "example.com",
        },
        {
            "protocol": "UDP",
            "src_ip": "10.0.0.7",
            "dst_port": 53,
            "dns_query": "example.com",
        },
    ]

    stats = compute_basic_stats(parsed_packets)

    assert stats["protocol_counts"] == {"TCP": 2, "UDP": 2}
    assert stats["top_src_ips"] == {"10.0.0.5": 2, "10.0.0.7": 2}
    assert stats["top_dst_ports"] == {53: 2, 80: 1, 443: 1}
    assert stats["dns_query_count"] == 2
    assert stats["top_dns_queries"] == {"example.com": 2}
