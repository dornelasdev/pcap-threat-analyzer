from collections import Counter
from typing import Any, Dict, List


def compute_basic_stats(parsed_packets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute baseline traffic and DNS statistics from parsed packet records."""

    proto_counter = Counter()
    src_ip_counter = Counter()
    dport_counter = Counter()
    dns_query_counter = Counter()

    for record in parsed_packets:
        protocol = record["protocol"]
        src_ip = record["src_ip"]
        dst_port = record["dst_port"]
        dns_query = record.get("dns_query")

        proto_counter[protocol] += 1
        if src_ip is not None:
            src_ip_counter[src_ip] += 1
        if dst_port is not None:
            dport_counter[dst_port] += 1
        if dns_query:
            dns_query_counter[dns_query] += 1

    stats_result = {
        "protocol_counts": dict(proto_counter),
        "top_src_ips": dict(src_ip_counter.most_common(5)),
        "top_dst_ports": dict(dport_counter.most_common(5)),
        "dns_query_count": sum(dns_query_counter.values()),
        "top_dns_queries": dict(dns_query_counter.most_common(5)),
    }
    return stats_result
