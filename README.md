# Mini Network Intrusion Detection System (IDS)

A Python-based educational Network Intrusion Detection System that analyzes offline PCAP files to identify potentially suspicious network activity using Scapy.

## Features

- **PCAP Analysis:** Reads and analyzes network packets from PCAP files.
- **Packet Parsing:** Extracts source and destination IP addresses, protocols, ports, and timestamps.
- **Port Scan Detection:** Identifies source IPs contacting multiple unique destination ports on the same target.
- **Traffic Flood Detection:** Identifies unusually high TCP/UDP packet activity within a defined time window.
- **CSV Reporting:** Exports detected security alerts into a CSV report.
- **Automated Testing:** Includes unit tests using pytest.

## Technologies

- Python
- Scapy
- Pytest
- CSV

## Project Structure

```text
Mini-Network-IDS/
├── src/
│   └── main.py
├── tests/
│   └── test_ids.py
├── sample_data/
│   ├── generate_sample.py
│   └── sample_traffic.pcap
├── reports/
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

## Installation

Clone the repository:

```bash
git clone https://github.com/yassmine88/Mini-Network-IDS.git
cd Mini-Network-IDS
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

On Windows:

```cmd
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Analyze a PCAP file:

```bash
python src/main.py sample_data/sample_traffic.pcap
```

The application analyzes the packets, displays security alerts, and generates a CSV report in the `reports/` directory.

## Generate Sample Traffic

To generate the sample PCAP file:

```bash
python sample_data/generate_sample.py
```

Then run the analysis command.

## Run Tests

Execute the automated test suite:

```bash
python -m pytest -v
```

## Detection Methodology

### 1. Possible Port Scan

Detects when a source IP contacts at least 10 unique destination ports on the same destination IP within the analyzed capture.

### 2. Possible Connection Flood

Detects unusually high TCP/UDP packet activity from a source IP within a 10-second sliding time window. This is a simplified traffic-volume heuristic.

## Limitations

- Analyzes saved PCAP files rather than monitoring live network traffic.
- Uses configurable heuristic thresholds.
- Alerts indicate potentially suspicious activity, not confirmed attacks.
- Intended for educational and portfolio purposes, not production security monitoring.

## Author

**Yassmine Abdennadher**

Computer Engineering Student | Cybersecurity Enthusiast

GitHub: [yassmine88](https://github.com/yassmine88)

Repository: [Mini-Network-IDS](https://github.com/yassmine88/Mini-Network-IDS)
