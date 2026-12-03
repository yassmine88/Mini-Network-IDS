
from scapy.all import IP, TCP, UDP, rdpcap
from collections import defaultdict, deque
import csv
import os


def packet_to_record(packet):
    """Extract useful network details from one packet."""

    if IP not in packet:
        return None

    record = {
        "timestamp": float(packet.time),
        "src_ip": packet[IP].src,
        "dst_ip": packet[IP].dst,
        "protocol": "Other",
        "src_port": None,
        "dst_port": None,
    }

    if TCP in packet:
        record["protocol"] = "TCP"
        record["src_port"] = packet[TCP].sport
        record["dst_port"] = packet[TCP].dport

    elif UDP in packet:
        record["protocol"] = "UDP"
        record["src_port"] = packet[UDP].sport
        record["dst_port"] = packet[UDP].dport

    return record

def read_pcap(file_path):
    """Read a PCAP file and extract network packet information."""

    packets = rdpcap(file_path)

    records = []

    for packet in packets:
        record = packet_to_record(packet)

        if record is not None:
            records.append(record)

    return records




def detect_port_scans(records, threshold=10):
    """Detect possible port scans based on unique destination ports."""

    port_activity = defaultdict(set)

    for record in records:
        if record["protocol"] not in ("TCP", "UDP"):
            continue

        key = (record["src_ip"], record["dst_ip"])
        port_activity[key].add(record["dst_port"])

    alerts = []

    for (src_ip, dst_ip), ports in port_activity.items():
        if len(ports) >= threshold:
            alerts.append({
                "type": "Possible Port Scan",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "port_count": len(ports),
                "ports": sorted(ports),
            })

    return alerts


def detect_connection_flood(records, threshold=20, time_window=10):
    """Detect unusually high connection activity from one source IP."""

    activity = defaultdict(list)

    for record in records:
        if (
            record["protocol"] in ("TCP", "UDP")
            and record["dst_port"] is not None
        ):
            activity[record["src_ip"]].append(record["timestamp"])

    alerts = []

    for src_ip, timestamps in activity.items():
        timestamps.sort()

        window = deque()

        for timestamp in timestamps:
            window.append(timestamp)

            while window and timestamp - window[0] > time_window:
                window.popleft()

            if len(window) >= threshold:
                alerts.append({
                    "type": "Possible Connection Flood",
                    "src_ip": src_ip,
                    "connection_count": len(window),
                    "time_window": time_window,
                })
                break

    return alerts


def generate_report(alerts, output_file="reports/ids_report.csv"):
    """Export security alerts to a CSV file."""

    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)

    fieldnames = [
        "type",
        "src_ip",
        "dst_ip",
        "port_count",
        "connection_count",
        "time_window",
        "ports",
    ]

    with open(output_file, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(
            csvfile,
            fieldnames=fieldnames,
            extrasaction="ignore"
        )

        writer.writeheader()

        for alert in alerts:
            row = alert.copy()

            if "ports" in row:
                row["ports"] = ", ".join(map(str, row["ports"]))

            writer.writerow(row)

    return output_file


def main():
    """Run the Mini Network IDS."""

    import argparse

    parser = argparse.ArgumentParser(
        description="Mini Network Intrusion Detection System"
    )

    parser.add_argument(
        "pcap_file",
        help="Path to the PCAP file to analyze"
    )

    args = parser.parse_args()

    print("\n========== MINI NETWORK IDS ==========")
    print("Loading network capture...")

    try:
        records = read_pcap(args.pcap_file)
    except (OSError, ValueError) as error:
        print(f"[ERROR] Could not read PCAP file: {error}")
        return

    print(f"Packets analyzed: {len(records)}")

    print("\nAnalyzing network activity...")

    port_scan_alerts = detect_port_scans(records)
    flood_alerts = detect_connection_flood(records)

    alerts = port_scan_alerts + flood_alerts

    print("\n========== SECURITY ALERTS ==========")

    if alerts:
        for alert in alerts:
            print(f"\n[WARNING] {alert['type']}")
            print(f"Source IP: {alert['src_ip']}")

            if alert["type"] == "Possible Port Scan":
                print(f"Destination IP: {alert['dst_ip']}")
                print(f"Different ports: {alert['port_count']}")
                print(f"Ports: {alert['ports']}")

            elif alert["type"] == "Possible Connection Flood":
                print(f"Connections: {alert['connection_count']}")
                print(f"Time window: {alert['time_window']} seconds")
    else:
        print("No suspicious activity detected.")

    report_path = generate_report(alerts)

    print("\n========== ANALYSIS COMPLETE ==========")
    print(f"Report saved to: {report_path}")
    print("========================================")


if __name__ == "__main__":
    main()

