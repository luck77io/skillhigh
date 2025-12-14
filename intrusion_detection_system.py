
from scapy.all import sniff, IP, TCP, UDP, ICMP
import time
import logging
from collections import defaultdict


logging.basicConfig(
    filename="ids_logs.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

print("\n[+] Intrusion Detection System Started")
print("[+] Monitoring live network traffic...\n")

TIME_WINDOW = 10    
DOS_THRESHOLD = 100      
PORT_SCAN_THRESHOLD = 20 
PING_FLOOD_THRESHOLD = 50

ip_packet_times = defaultdict(list)
ip_ports = defaultdict(set)

def raise_alert(alert_type, src_ip, extra=""):
    message = f"{alert_type} detected from {src_ip} {extra}"
    print("[ALERT]", message)
    logging.warning(message)

def cleanup(ip, current_time):
    ip_packet_times[ip] = [t for t in ip_packet_times[ip] if current_time - t <= TIME_WINDOW]

def analyze_packet(packet):
    if IP not in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    now = time.time()


    ip_packet_times[src_ip].append(now)
    cleanup(src_ip, now)

    if len(ip_packet_times[src_ip]) > DOS_THRESHOLD:
        raise_alert("DoS Attack", src_ip)


    if ICMP in packet:
        if len(ip_packet_times[src_ip]) > PING_FLOOD_THRESHOLD:
            raise_alert("ICMP Flood", src_ip)


    if TCP in packet:
        dport = packet[TCP].dport
        flags = packet[TCP].flags
        ip_ports[src_ip].add(dport)


        if len(ip_ports[src_ip]) > PORT_SCAN_THRESHOLD:
            raise_alert("Port Scanning", src_ip)


        if flags == "S":
            if len(ip_packet_times[src_ip]) > DOS_THRESHOLD:
                raise_alert("SYN Flood", src_ip)


    if UDP in packet:
        if len(ip_packet_times[src_ip]) > DOS_THRESHOLD:
            raise_alert("UDP Flood", src_ip)


def start_ids():
    sniff(prn=analyze_packet, store=False)


if __name__ == "__main__":
    try:
        start_ids()
    except KeyboardInterrupt:
        print("\n[!] IDS stopped by user")
        logging.info("IDS stopped manually")
