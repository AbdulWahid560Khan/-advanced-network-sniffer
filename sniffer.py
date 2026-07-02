from scapy.all import sniff, IP, TCP, UDP, ICMP, wrpcap
from datetime import datetime
from collections import defaultdict
import argparse
import threading
import time
import csv
import os

# --- Global stats trackers ---
stats_lock = threading.Lock()
protocol_counts = defaultdict(int)
ip_counts = defaultdict(int)
total_packets = 0
total_bytes = 0
start_time = time.time()

# --- Storage for logging/export ---
captured_packets = []
csv_file = None
csv_writer = None

def make_callback(proto_filter, port_filter, ip_filter):
    def packet_callback(packet):
        global total_packets, total_bytes

        if IP in packet:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto = "OTHER"
            src_port = None
            dst_port = None

            if TCP in packet:
                proto = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif UDP in packet:
                proto = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            elif ICMP in packet:
                proto = "ICMP"

            if proto_filter and proto != proto_filter.upper():
                return
            if port_filter and port_filter not in (src_port, dst_port):
                return
            if ip_filter and ip_filter not in (src_ip, dst_ip):
                return

            length = len(packet)

            with stats_lock:
                total_packets += 1
                total_bytes += length
                protocol_counts[proto] += 1
                ip_counts[src_ip] += 1

            if src_port and dst_port:
                print(f"[{timestamp}] {proto} | {src_ip}:{src_port} -> {dst_ip}:{dst_port} | Size: {length} bytes")
            else:
                print(f"[{timestamp}] {proto} | {src_ip} -> {dst_ip} | Size: {length} bytes")

            # --- Save to CSV ---
            if csv_writer:
                csv_writer.writerow([timestamp, proto, src_ip, src_port, dst_ip, dst_port, length])
                csv_file.flush()

            # --- Save raw packet for PCAP export ---
            captured_packets.append(packet)

    return packet_callback

def print_stats_periodically():
    while True:
        time.sleep(10)
        with stats_lock:
            elapsed = time.time() - start_time
            pps = total_packets / elapsed if elapsed > 0 else 0
            print("\n" + "="*50)
            print(f"LIVE STATS (after {int(elapsed)}s)")
            print(f"Total Packets: {total_packets} | Total Bytes: {total_bytes}")
            print(f"Packets/sec: {pps:.2f}")
            print("Protocol Breakdown:", dict(protocol_counts))
            top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]
            print("Top Talkers (Source IPs):", top_ips)
            print("="*50 + "\n")

def main():
    global csv_file, csv_writer

    parser = argparse.ArgumentParser(description="Advanced Network Sniffer")
    parser.add_argument("--proto", help="Filter by protocol: TCP, UDP, ICMP", default=None)
    parser.add_argument("--port", type=int, help="Filter by port number", default=None)
    parser.add_argument("--ip", help="Filter by source or destination IP", default=None)
    args = parser.parse_args()

    # --- Set up CSV logging ---
    os.makedirs("logs", exist_ok=True)
    log_filename = f"logs/capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    csv_file = open(log_filename, mode="w", newline="")
    csv_writer = csv.writer(csv_file)
    csv_writer.writerow(["Timestamp", "Protocol", "Src_IP", "Src_Port", "Dst_IP", "Dst_Port", "Size_Bytes"])

    print("Starting advanced packet capture... Press Ctrl+C to stop.")
    print(f"Logging to: {log_filename}")
    if args.proto:
        print(f"Filtering protocol: {args.proto.upper()}")
    if args.port:
        print(f"Filtering port: {args.port}")
    if args.ip:
        print(f"Filtering IP: {args.ip}")

    stats_thread = threading.Thread(target=print_stats_periodically, daemon=True)
    stats_thread.start()

    callback = make_callback(args.proto, args.port, args.ip)

    try:
        sniff(prn=callback, store=False)
    except KeyboardInterrupt:
        pass
    finally:
        csv_file.close()
        if captured_packets:
            pcap_filename = f"logs/capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
            wrpcap(pcap_filename, captured_packets)
            print(f"\nSaved {len(captured_packets)} packets to {pcap_filename}")
        print(f"CSV log saved to: {log_filename}")
        print("Capture ended.")

if __name__ == "__main__":
    main()