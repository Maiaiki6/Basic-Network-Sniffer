# Basic Network Sniffer in Python (Scapy)

This project provides a simple network sniffer that captures and analyzes network traffic, displaying key information such as source/destination IP addresses, protocols, and payload summaries.

## Prerequisites
- **Python 3.x**: [https://www.python.org/downloads/](https://www.python.org/downloads/)
- **Npcap**: Required for Windows to capture packets. [https://nmap.org/npcap/](https://nmap.org/npcap/)
- **Administrative Privileges**: Must run the script as an administrator.

## Installation
1.  Install Python and Npcap.
2.  Install the required Python library:
    ```bash
    pip install -r requirements.txt
    ```

## Usage
Run the script as an administrator. You can use various flags to customize the capture:

```bash
# Basic capture on all interfaces
python sniffer.py

# Capture 10 packets on a specific interface
python sniffer.py -i "Ethernet" -c 10

# Filter for TCP traffic on port 80 and save to a file
python sniffer.py -f "tcp port 80" -o capture.pcap
```

### Options:
- `-i`, `--interface`: Network interface to sniff on (e.g., "Ethernet", "Wi-Fi").
- `-f`, `--filter`: BPF filter expression (e.g., "tcp", "udp", "icmp", "port 80").
- `-c`, `--count`: Number of packets to capture (default: 0 for continuous).
- `-o`, `--output`: Output PCAP file to save captured packets.

## Features
- **Real-time Analysis**: Displays source/destination IP, protocol, ports, and payload snippets.
- **Protocol Support**: Specialized analysis for TCP, UDP, and ICMP.
- **Filtering**: Supports BPF (Berkeley Packet Filter) expressions.
- **Save to PCAP**: Optionally save captured traffic for later analysis in tools like Wireshark.
