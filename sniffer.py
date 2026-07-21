#!/usr/bin/env python3
"""
Basic Network Packet Sniffer
-----------------------------
Captures live network traffic and displays source/destination IPs,
protocol, ports, and payload preview in a readable table format.

Run with: sudo python3 sniffer.py
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP
import argparse
import csv
from datetime import datetime

# Counters for statistics (Step 6 feature)
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
captured_packets = []  # store rows if user wants to save to CSV


def get_protocol_name(packet):
    """Figure out which protocol this packet belongs to."""
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    else:
        return "OTHER"


def get_ports(packet, proto):
    """Extract source/destination ports if TCP or UDP."""
    if proto == "TCP":
        return packet[TCP].sport, packet[TCP].dport
    elif proto == "UDP":
        return packet[UDP].sport, packet[UDP].dport
    else:
        return "-", "-"


def get_payload_preview(packet, max_len=30):
    """Try to show a short, readable snippet of the payload."""
    try:
        raw = bytes(packet[TCP].payload) if packet.haslayer(TCP) else bytes(packet[UDP].payload)
        text = raw.decode(errors="ignore").strip()
        text = text.replace("\n", " ").replace("\r", "")
        return text[:max_len] if text else "-"
    except Exception:
        return "-"


def process_packet(packet, protocol_filter=None):
    """This function runs automatically for every captured packet."""
    if not packet.haslayer(IP):
        return  # skip non-IP packets (e.g. ARP)

    proto = get_protocol_name(packet)

    # If user asked to filter (e.g. only TCP), skip everything else
    if protocol_filter and proto != protocol_filter.upper():
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    sport, dport = get_ports(packet, proto)
    payload = get_payload_preview(packet)
    timestamp = datetime.now().strftime("%H:%M:%S")

    # update stats
    stats[proto] = stats.get(proto, 0) + 1

    # print as an aligned table row
    print(f"{timestamp:<10}{proto:<8}{src_ip:<17}{dst_ip:<17}{str(sport):<8}{str(dport):<8}{payload}")

    # store for optional CSV export
    captured_packets.append([timestamp, proto, src_ip, dst_ip, sport, dport, payload])


def print_header():
    print(f"{'TIME':<10}{'PROTO':<8}{'SOURCE IP':<17}{'DEST IP':<17}{'SPORT':<8}{'DPORT':<8}PAYLOAD")
    print("-" * 100)


def print_stats():
    print("\n--- Capture Summary ---")
    for proto, count in stats.items():
        print(f"{proto}: {count} packets")


def save_to_csv(filename="captured_packets.csv"):
    with open(filename, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Time", "Protocol", "Source IP", "Dest IP", "SPort", "DPort", "Payload"])
        writer.writerows(captured_packets)
    print(f"\nSaved {len(captured_packets)} packets to {filename}")


def main():
    parser = argparse.ArgumentParser(description="Basic Network Packet Sniffer")
    parser.add_argument("-c", "--count", type=int, default=0,
                         help="Number of packets to capture (0 = infinite until Ctrl+C)")
    parser.add_argument("-f", "--filter", type=str, default=None,
                         help="Only show a specific protocol: TCP, UDP, or ICMP")
    parser.add_argument("-s", "--save", action="store_true",
                         help="Save captured packets to a CSV file")
    args = parser.parse_args()

    print("Starting packet capture... Press Ctrl+C to stop.\n")
    print_header()

    try:
        sniff(
            prn=lambda pkt: process_packet(pkt, args.filter),
            count=args.count,  # 0 means capture forever
            store=False        # don't keep packets in memory, we handle storage ourselves
        )
    except KeyboardInterrupt:
        pass
    finally:
        print_stats()
        if args.save:
            save_to_csv()


if __name__ == "__main__":
    main()
