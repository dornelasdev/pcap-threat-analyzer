from collections import defaultdict
from collections import Counter
from typing import Dict, List, Any


PORT_SCAN_PACKET_SAMPLE_LIMIT = 5


def detect_threats(
    parsed_packets: List[Dict[str, Any]],
    port_scan_threshold: int,
    hcv_threshold: int,
    dns_unique_threshold: int,
) -> Dict[str, List[Dict[str, Any]]]:

    """Apply rule-based detections and return grouped findings."""

    return {
        "port_scan": detect_port_scans(parsed_packets, port_scan_threshold),
        "high_connection_volume": detect_high_connection_volume(parsed_packets, hcv_threshold),
        "dns_queries": detect_high_unique_dns_queries(parsed_packets, dns_unique_threshold),
    }


def detect_port_scans(
    parsed_packets: List[Dict[str, Any]],
    port_scan_threshold: int,
) -> List[Dict[str, Any]]:
    """Flag pairs of endpoints with many unique destination ports."""

    ports_by_pair = defaultdict(set)
    packet_samples_by_pair = defaultdict(list)

    for record in parsed_packets:
        src_ip = record["src_ip"]
        dst_ip = record.get("dst_ip")
        dst_port = record["dst_port"]

        if src_ip is not None and dst_ip is not None and dst_port is not None:
            pair = (src_ip, dst_ip)
            ports = ports_by_pair[pair]
            if dst_port in ports:
                continue
            ports.add(dst_port)

            packet_number = record.get("packet_number")
            if packet_number is not None:
                sample = packet_samples_by_pair[pair]
                if len(sample) < PORT_SCAN_PACKET_SAMPLE_LIMIT:
                    sample.append(packet_number)

    findings = []

    for (src_ip, dst_ip), ports_set in ports_by_pair.items():
        if len(ports_set) >= port_scan_threshold:
            findings.append({
                "rule": "possible_port_scan",
                "severity": "medium",
                "reason": f"{len(ports_set)} unique destination ports observed toward {dst_ip}.",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "unique_dst_ports": len(ports_set),
                "sample_packet_numbers": packet_samples_by_pair.get((src_ip, dst_ip), []),
            })

    return findings


def detect_high_connection_volume(
    parsed_packets: List[Dict[str, Any]],
    hcv_threshold: int,
) -> List[Dict[str, Any]]:
    """Detect sources with high packet volume."""

    src_ip_counter = Counter()

    for record in parsed_packets:
        src_ip = record["src_ip"]
        if src_ip is not None:
            src_ip_counter[src_ip] += 1

    findings = []

    for src_ip, packet_count in src_ip_counter.items():
        if packet_count >= hcv_threshold:
            findings.append({
                "rule": "high_connection_volume",
                "severity": "low",
                "reason": f"{packet_count} packets from one source.",
                "src_ip": src_ip,
                "packet_count": packet_count,
            })

    return findings


def detect_high_unique_dns_queries(
    parsed_packets: List[Dict[str, Any]],
    dns_unique_threshold: int,
) -> List[Dict[str, Any]]:
    """Detect sources making many unique DNS queries."""

    dns_queries_by_src_ip = defaultdict(set)

    for record in parsed_packets:
        src_ip = record.get("src_ip")
        dns_query = record.get("dns_query")

        if src_ip is not None and dns_query:
            dns_queries_by_src_ip[src_ip].add(dns_query)

    findings = []

    for src_ip, query_set in dns_queries_by_src_ip.items():
        if len(query_set) >= dns_unique_threshold:
            findings.append({
                "rule": "high_unique_dns_queries",
                "severity": "medium",
                "reason": f"{len(query_set)} unique DNS queries from one source.",
                "src_ip": src_ip,
                "unique_dns_queries": len(query_set),
                "sample_queries": sorted(list(query_set))[:5],
            })

    return findings
