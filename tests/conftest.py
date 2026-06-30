import pytest


@pytest.fixture
def sample_report():
    return {
        "summary": {
            "total_packets": 2,
            "detection_summary": {
                "total_findings": 1,
                "by_severity": {"medium": 1},
                "by_rule": {"possible_port_scan": 1},
            },
            "runtime_metrics": {
                "parse_duration_seconds": 0.01,
                "total_pipeline_seconds": 0.02,
                "packet_count": 2,
                "packets_per_second": 100.0,
            },
        },
        "stats": {
            "dns_query_count": 0,
            "protocol_counts": {"TCP": 2},
            "top_src_ips": {"10.0.0.5": 2},
            "top_dst_ports": {80: 2},
            "top_dns_queries": {},
        },
        "detections": {
            "port_scan": [
                {
                    "rule": "possible_port_scan",
                    "severity": "medium",
                    "reason": "3 unique destination ports from one source.",
                    "src_ip": "10.0.0.5",
                    "unique_dst_ports": 3,
                }
            ],
            "high_connection_volume": [],
            "dns_queries": [],
        },
    }
