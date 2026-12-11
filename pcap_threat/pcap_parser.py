from typing import Any, Dict, List

from scapy.all import DNS, DNSQR, IP, TCP, UDP, PcapReader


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

            if IP in packet:
                packet_record["src_ip"] = packet[IP].src
                packet_record["dst_ip"] = packet[IP].dst

                if TCP in packet:
                    packet_record["protocol"] = "TCP"
                    packet_record["src_port"] = packet[TCP].sport
                    packet_record["dst_port"] = packet[TCP].dport

                elif UDP in packet:
                    packet_record["protocol"] = "UDP"
                    packet_record["src_port"] = packet[UDP].sport
                    packet_record["dst_port"] = packet[UDP].dport

                else:
                    packet_record["protocol"] = "IP"

                # Responses repeat the question, but are not outbound queries.
                if DNS in packet and packet[DNS].qr == 0 and packet[DNS].qd is not None:
                    qname = packet[DNSQR].qname
                    if isinstance(qname, bytes):
                        qname = qname.decode(errors="ignore")
                    packet_record["dns_query"] = qname.rstrip(".").lower()
                    packet_record["dns_qtype"] = packet[DNSQR].qtype

            parsed_packets.append(packet_record)

    return parsed_packets
