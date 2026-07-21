# Network Packet Sniffer

A basic Python-based network packet sniffer built with Scapy to capture and analyze live network traffic. This project was built to understand how data flows across a network and how different protocols (TCP, UDP, ICMP) structure their packets.

## Features

- Captures live network packets in real time
- Displays source IP, destination IP, protocol, source/destination ports, and a payload preview
- Filter captures by protocol (TCP, UDP, or ICMP)
- Limit capture to a specific number of packets
- Export captured data to a CSV file
- Shows a summary of packet counts by protocol after each capture

## Requirements

- Kali Linux (or any Linux distro with root access)
- Python 3
- Scapy

Install Scapy if not already available:
```bash
sudo apt install python3-scapy -y
```

## Usage

Root privileges are required to capture raw packets:

```bash
sudo python3 sniffer.py -c 15
```

### Options

| Flag | Description | Example |
|------|-------------|---------|
| `-c`, `--count` | Number of packets to capture (0 = infinite until Ctrl+C) | `-c 20` |
| `-f`, `--filter` | Only capture a specific protocol: TCP, UDP, or ICMP | `-f TCP` |
| `-s`, `--save` | Save captured packets to `captured_packets.csv` | `-s` |

Example — capture 20 TCP packets and save them to CSV:
```bash
sudo python3 sniffer.py -c 20 -f TCP -s
```

## Sample Output

```
TIME      PROTO   SOURCE IP        DEST IP          SPORT   DPORT   PAYLOAD
----------------------------------------------------------------------------
04:46:55  TCP     192.168.163.128  34.160.144.191   38546   443     -
04:46:55  TCP     34.160.144.191   192.168.163.128  443     38546   Zq_..5\_D

--- Capture Summary ---
TCP: 9 packets
UDP: 6 packets
ICMP: 0 packets
```

## What I Learned

- How packets are structured in layers (Ethernet → IP → TCP/UDP → Payload)
- The difference between TCP, UDP, and ICMP traffic and how to identify each
- Why HTTPS (port 443) payloads appear as unreadable/garbled text — the traffic is encrypted, so the sniffer correctly cannot read the actual content. This is expected behavior and confirms the encryption is working, not a bug.
- Why raw packet capture requires root privileges on Linux
- How DNS queries (port 53) resolve domain names before a connection is made

## Disclaimer

This tool is for educational purposes only, intended to be run on networks you own or have explicit permission to monitor. Capturing traffic on networks without authorization is illegal in most jurisdictions.

## Author

Sadia Muzaffar
