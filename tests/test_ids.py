
from scapy.all import IP, TCP, UDP, wrpcap
from src.main import (
    packet_to_record,
    read_pcap,
    detect_port_scans,
    detect_connection_flood,
    generate_report,
)


def test_tcp_packet_parsing():
    packet = (
        IP(src="192.168.1.20", dst="192.168.1.10")
        / TCP(sport=54321, dport=80)
    )

    result = packet_to_record(packet)

    assert result["src_ip"] == "192.168.1.20"
    assert result["dst_ip"] == "192.168.1.10"
    assert result["protocol"] == "TCP"
    assert result["src_port"] == 54321
    assert result["dst_port"] == 80


def test_udp_packet_parsing():
    packet = (
        IP(src="10.0.0.5", dst="10.0.0.10")
        / UDP(sport=12345, dport=53)
    )

    result = packet_to_record(packet)

    assert result["protocol"] == "UDP"
    assert result["src_port"] == 12345
    assert result["dst_port"] == 53


def test_non_ip_packet():
    packet = TCP(sport=1234, dport=80)

    result = packet_to_record(packet)

    assert result is None


def test_read_pcap(tmp_path):
    packet1 = IP(src="192.168.1.20", dst="192.168.1.10") / TCP(
        sport=54321, dport=80
    )

    packet2 = IP(src="10.0.0.5", dst="10.0.0.10") / UDP(
        sport=12345, dport=53
    )

    pcap_file = tmp_path / "test_capture.pcap"

    wrpcap(str(pcap_file), [packet1, packet2])

    records = read_pcap(str(pcap_file))

    assert len(records) == 2
    assert records[0]["src_ip"] == "192.168.1.20"
    assert records[1]["protocol"] == "UDP"


def test_detect_port_scan():
    records = []

    for port in range(20, 32):
        records.append({
            "src_ip": "192.168.1.20",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
            "dst_port": port,
        })

    alerts = detect_port_scans(records, threshold=10)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "Possible Port Scan"
    assert alerts[0]["port_count"] == 12



def test_detect_connection_flood():
    records = []

    for second in range(10):
        records.append({
            "timestamp": float(second),
            "src_ip": "192.168.1.50",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
            "dst_port": 80,
        })

    alerts = detect_connection_flood(
        records,
        threshold=10,
        time_window=10
    )

    assert len(alerts) == 1
    assert alerts[0]["type"] == "Possible Connection Flood"
    assert alerts[0]["connection_count"] == 10


import csv


def test_generate_report(tmp_path):
    alerts = [
        {
            "type": "Possible Port Scan",
            "src_ip": "192.168.1.20",
            "dst_ip": "192.168.1.10",
            "port_count": 12,
            "ports": [20, 21, 22, 80],
        }
    ]

    report_file = tmp_path / "ids_report.csv"

    result = generate_report(alerts, str(report_file))

    assert result == str(report_file)
    assert report_file.exists()

    with open(report_file, newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["type"] == "Possible Port Scan"
    assert rows[0]["src_ip"] == "192.168.1.20"
    assert rows[0]["port_count"] == "12"
