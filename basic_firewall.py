

from scapy.all import sniff, IP, TCP, UDP, ICMP
import logging


logging.basicConfig(
    filename="firewall.log",
    level=logging.INFO,
    format="%(asctime)s | %(message)s"
)

print("[+] Python Firewall Started")
print("[+] Monitoring traffic...\n")


BLOCKED_IPS = {"192.168.1.100"}
BLOCKED_PORTS = {23, 445}          
BLOCK_ICMP = True                  


def block_alert(reason, src, dst):
    msg = f"BLOCKED: {reason} | {src} -> {dst}"
    print("[BLOCK]", msg)
    logging.info(msg)


def firewall(packet):
    if IP not in packet:
        return

    src = packet[IP].src
    dst = packet[IP].dst

    # Block IP
    if src in BLOCKED_IPS:
        block_alert("Blocked IP", src, dst)
        return

    # Block ICMP (Ping)
    if ICMP in packet and BLOCK_ICMP:
        block_alert("ICMP Blocked", src, dst)
        return

    # Block TCP Ports
    if TCP in packet:
        dport = packet[TCP].dport
        if dport in BLOCKED_PORTS:
            block_alert(f"TCP Port {dport} Blocked", src, dst)
            return

    # Block UDP Ports
    if UDP in packet:
        dport = packet[UDP].dport
        if dport in BLOCKED_PORTS:
            block_alert(f"UDP Port {dport} Blocked", src, dst)
            return


def start_firewall():
    sniff(prn=firewall, store=False)


if __name__ == "__main__":
    try:
        start_firewall()
    except KeyboardInterrupt:
        print("\n[!] Firewall stopped")
        logging.info("Firewall stopped manually")
