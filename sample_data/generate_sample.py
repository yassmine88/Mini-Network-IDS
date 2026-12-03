
from scapy.all import IP, TCP, wrpcap

packets = []

# 1. Normal traffic
packets.append(
    IP(src="192.168.1.5", dst="192.168.1.10")
    / TCP(sport=50000, dport=80)
)

packets.append(
    IP(src="192.168.1.6", dst="192.168.1.10")
    / TCP(sport=50001, dport=443)
)

# 2. Simulated port scan
for port in range(20, 35):
    packets.append(
        IP(src="192.168.1.20", dst="192.168.1.10")
        / TCP(sport=51000 + port, dport=port)
    )

# 3. Simulated connection flood
for i in range(25):
    packets.append(
        IP(src="192.168.1.50", dst="192.168.1.10")
        / TCP(sport=52000 + i, dport=80)
    )

# Assign timestamps
for i, packet in enumerate(packets):
    packet.time = 1000 + i * 0.2

# Save PCAP
wrpcap("sample_data/sample_traffic.pcap", packets)

print(f"Sample PCAP created with {len(packets)} packets.")
