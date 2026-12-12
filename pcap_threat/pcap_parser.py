from typing import Any, Dict, List

from scapy.all import DNS, DNSQR, IP, IPv6, TCP, UDP, PcapReader
from scapy.layers.inet6 import (
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrSegmentRouting,
)


def _ipv6_transport(ip_layer: IPv6) -> TCP | UDP | None:
    """Follow IPv6 extension headers without inspecting quoted or tunneled packets."""
    layer = ip_layer.payload
    while isinstance(layer, (
        IPv6ExtHdrDestOpt,
        IPv6ExtHdrFragment,
        IPv6ExtHdrHopByHop,
        IPv6ExtHdrRouting,
        IPv6ExtHdrSegmentRouting,
    )):
        if isinstance(layer, IPv6ExtHdrFragment) and layer.offset != 0:
            return None
        layer = layer.payload
    return layer if isinstance(layer, (TCP, UDP)) else None


def parse_pcap(file_path: str) -> List[Dict[str, Any]]:
    """Parse a PCAP file into normalized packet records."""

    parsed_packets = []
    with PcapReader(file_path) as packets:
        for index, packet in enumerate(packets, start=1):
            packet_record = {
                "packet_number": index,
                "timestamp": float(packet.time),
                "length": len(packet),
                "src_ip": None,
                "dst_ip": None,
                "protocol": None,
                "src_port": None,
                "dst_port": None,
                "dns_query": None,
                "dns_qtype": None,
            }

            ip_layer = next(
                (layer for layer in packet.iterpayloads() if isinstance(layer, (IP, IPv6))),
                None,
            )
            if ip_layer is not None:
                packet_record["src_ip"] = ip_layer.src
                packet_record["dst_ip"] = ip_layer.dst

                if isinstance(ip_layer, IP):
                    packet_record["protocol"] = "IP"
                    transport = packet.getlayer(TCP) or packet.getlayer(UDP)
                    dns = packet.getlayer(DNS)
                else:
                    packet_record["protocol"] = "IPv6"
                    transport = _ipv6_transport(ip_layer)
                    dns = transport.getlayer(DNS) if transport is not None else None

                if transport is not None:
                    packet_record["protocol"] = "TCP" if isinstance(transport, TCP) else "UDP"
                    packet_record["src_port"] = transport.sport
                    packet_record["dst_port"] = transport.dport

                # Responses repeat the question, but are not outbound queries.
                if dns is not None and dns.qr == 0 and dns.qd is not None:
                    question = dns.getlayer(DNSQR)
                    qname = question.qname
                    if isinstance(qname, bytes):
                        qname = qname.decode(errors="ignore")
                    packet_record["dns_query"] = qname.rstrip(".").lower()
                    packet_record["dns_qtype"] = question.qtype

            parsed_packets.append(packet_record)

    return parsed_packets
