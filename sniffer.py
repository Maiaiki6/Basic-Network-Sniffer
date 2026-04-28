import argparse
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, wrpcap
import sys
import ctypes
import os

def is_admin():
   
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def get_protocol_name(proto):
   
    protocols = {
        1: "ICMP",
        6: "TCP",
        17: "UDP"
    }
    return protocols.get(proto, f"Other ({proto})")

def packet_callback(packet, output_file=None):
   
    if packet.haslayer(IP):
        ip_layer = packet.getlayer(IP)
        protocol = ip_layer.proto
        protocol_name = get_protocol_name(protocol)
        
       
        summary = f"\n[+] Packet: {ip_layer.src} -> {ip_layer.dst} | Protocol: {protocol_name}"
        
      
        if packet.haslayer(TCP):
            tcp_layer = packet.getlayer(TCP)
            summary += f"\n    TCP Port: {tcp_layer.sport} -> {tcp_layer.dport}"
        elif packet.haslayer(UDP):
            udp_layer = packet.getlayer(UDP)
            summary += f"\n    UDP Port: {udp_layer.sport} -> {udp_layer.dport}"
        elif packet.haslayer(ICMP):
            icmp_layer = packet.getlayer(ICMP)
            summary += f"\n    ICMP Type: {icmp_layer.type} | Code: {icmp_layer.code}"
            
       
        if packet.haslayer(Raw):
            payload = packet.getlayer(Raw).load
            summary += f"\n    Payload: {payload[:50]}..."
            
        print(summary)

def start_sniffer(interface=None, filter_expr=None, count=0, output_file=None):
   
    print(f"[*] Starting network sniffer...")
    if interface:
        print(f"[*] Listening on interface: {interface}")
    else:
        print(f"[*] Listening on all interfaces (default)")
        
    if filter_expr:
        print(f"[*] Filter: {filter_expr}")
        
    if count > 0:
        print(f"[*] Capturing {count} packets...")
    else:
        print(f"[*] Capturing continuously (Press Ctrl+C to stop)")
        
    if output_file:
        print(f"[*] Saving packets to: {output_file}")
    
    captured_packets = []
    
    def process_packet(packet):
        if output_file:
            captured_packets.append(packet)
        packet_callback(packet)

    try:
      
        sniff(iface=interface, filter=filter_expr, prn=process_packet, count=count, store=0)
        

        if output_file and captured_packets:
            print(f"\n[*] Saving {len(captured_packets)} packets to {output_file}...")
            wrpcap(output_file, captured_packets)
            
    except KeyboardInterrupt:
        print("\n[*] Sniffer stopped.")
        if output_file and captured_packets:
            print(f"[*] Saving {len(captured_packets)} packets to {output_file}...")
            wrpcap(output_file, captured_packets)
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        if "Npcap" in str(e) or "WinPcap" in str(e):
            print("[!] Make sure Npcap is installed: https://nmap.org/npcap/")
        sys.exit(1)

if __name__ == "__main__":
    if not is_admin():
        print("[!] This script requires administrator privileges to capture network traffic.")
        print("[!] Please run your terminal as an administrator.")
        sys.exit(1)
        
    parser = argparse.ArgumentParser(description="Basic Network Sniffer using Scapy")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on")
    parser.add_argument("-f", "--filter", help="BPF filter expression (e.g., 'tcp port 80')")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (default: 0 for continuous)")
    parser.add_argument("-o", "--output", help="Output PCAP file to save captured packets")
    
    args = parser.parse_args()
    

    start_sniffer(interface=args.interface, filter_expr=args.filter, count=args.count, output_file=args.output)
