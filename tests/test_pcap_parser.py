from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP

from pcap_threat import pcap_parser


class FakePcapReader:
    def __init__(self, _file_path):
        self.packets = [
            Ether() / IP(src="10.0.0.5", dst="10.0.0.10") / TCP(sport=12345, dport=80),
            Ether()
            / IP(src="10.0.0.6", dst="8.8.8.8")
            / UDP(sport=5353, dport=53)
            / DNS(qd=DNSQR(qname=b"example.com.", qtype=1)),
            Ether(),
        ]

    def __enter__(self):
        return iter(self.packets)

    def __exit__(self, exc_type, exc_value, traceback):
        return False


def test_parse_pcap_normalizes_tcp_udp_dns_and_non_ip_packets(monkeypatch):
    monkeypatch.setattr(pcap_parser, "PcapReader", FakePcapReader)

    parsed_packets = pcap_parser.parse_pcap("samples/fake.pcap")

    tcp_packet = parsed_packets[0]
    dns_packet = parsed_packets[1]
    non_ip_packet = parsed_packets[2]

    assert len(parsed_packets) == 3
    assert tcp_packet["packet_number"] == 1
    assert tcp_packet["src_ip"] == "10.0.0.5"
    assert tcp_packet["dst_ip"] == "10.0.0.10"
    assert tcp_packet["protocol"] == "TCP"
    assert tcp_packet["src_port"] == 12345
    assert tcp_packet["dst_port"] == 80

    assert dns_packet["protocol"] == "UDP"
    assert dns_packet["src_port"] == 5353
    assert dns_packet["dst_port"] == 53
    assert dns_packet["dns_query"] == "example.com"
    assert dns_packet["dns_qtype"] == 1

    assert non_ip_packet["src_ip"] is None
    assert non_ip_packet["dst_ip"] is None
    assert non_ip_packet["protocol"] is None
    assert non_ip_packet["src_port"] is None
    assert non_ip_packet["dst_port"] is None
