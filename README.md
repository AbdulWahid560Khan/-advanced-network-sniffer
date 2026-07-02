# Advanced Network Sniffer

A Python-based network packet sniffer built with Scapy for the Arch Technologies Cyber Security Internship (Month 1, Task 1).

## Features
- Live packet capture (TCP/UDP/ICMP)
- Protocol parsing (IP, port, size extraction)
- Command-line filtering by protocol, port, or IP
- Real-time statistics (packets/sec, protocol breakdown, top talkers)
- CSV logging of all captured packets
- PCAP export for Wireshark analysis

## Usage
python sniffer.py
python sniffer.py --proto TCP --port 443
python sniffer.py --ip 192.168.100.5

## Requirements
- Python 3.9+
- Scapy (pip install scapy)
- Npcap (Windows) or root privileges (Linux)

## Author
Ab. Wahid Khan
