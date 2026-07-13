import threading
import queue
import os
import csv
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, wrpcap

class PacketSnifferEngine:
    def __init__(self, packet_queue, captured_packets, structured_data, update_callback):
        self.packet_queue = packet_queue
        self.captured_packets = captured_packets
        self.structured_data = structured_data
        self.update_callback = update_callback
        self.is_sniffing = False
        self.sniff_thread = None
        
        # --- FIX: Target the main project root directory ---
        src_dir = os.path.dirname(os.path.abspath(__file__)) # packet-sniffer-network-analyzer/src
        root_dir = os.path.dirname(src_dir)                  # packet-sniffer-network-analyzer/
        self.csv_path = os.path.join(root_dir, "data", "captured_packets.csv")

    def packet_callback(self, packet):
        if self.is_sniffing and packet.haslayer(IP):
            self.packet_queue.put(packet)

    def sniffer_loop(self):
        sniff(prn=self.packet_callback, stop_filter=lambda x: not self.is_sniffing, store=0)

    def start(self):
        self.is_sniffing = True
        self.sniff_thread = threading.Thread(target=self.sniffer_loop, daemon=True)
        self.sniff_thread.start()

    def stop(self):
        self.is_sniffing = False

    def process_packet(self, packet):
        self.captured_packets.append(packet)
        idx = len(self.captured_packets)
        time_stamp = datetime.now().strftime("%H:%M:%S")
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        sport, dport = "N/A", "N/A"
        proto = "IP"
        if packet.haslayer(TCP):
            proto = "TCP"
            sport = packet[TCP].sport
            dport = packet[TCP].dport
        elif packet.haslayer(UDP):
            proto = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport
        elif packet.haslayer(ICMP):
            proto = "ICMP"
            
        app_proto = "Raw Data Stream"
        ports_check = [sport, dport]
        
        if any(p in ports_check for p in [80]): app_proto = "HTTP"
        elif any(p in ports_check for p in [443]): app_proto = "HTTPS"
        elif any(p in ports_check for p in [20, 21]): app_proto = "FTP"
        elif any(p in ports_check for p in [990]): app_proto = "FTPS"
        elif any(p in ports_check for p in [22]): app_proto = "SSH"
        elif any(p in ports_check for p in [69]): app_proto = "TFTP"
        elif any(p in ports_check for p in [25, 465, 587]): app_proto = "SMTP"
        elif any(p in ports_check for p in [110, 995]): app_proto = "POP3"
        elif any(p in ports_check for p in [143, 993]): app_proto = "IMAP"
        elif any(p in ports_check for p in [53]): app_proto = "DNS"
        elif any(p in ports_check for p in [5353]): app_proto = "mDNS"
        elif any(p in ports_check for p in [5355]): app_proto = "LLMNR"
        elif any(p in ports_check for p in [67, 68]): app_proto = "DHCP"
        elif any(p in ports_check for p in [161, 162]): app_proto = "SNMP"
        elif any(p in ports_check for p in [23]): app_proto = "Telnet"
        elif any(p in ports_check for p in [389, 636]): app_proto = "LDAP"
        elif any(p in ports_check for p in [3268, 3269]): app_proto = "LDAP Global Catalog"
        elif any(p in ports_check for p in [123]): app_proto = "NTP"
        elif any(p in ports_check for p in [5060, 5061]): app_proto = "SIP"
        elif any(p in ports_check for p in [554]): app_proto = "RTSP"
        elif any(p in ports_check for p in [445]): app_proto = "SMB"
        elif any(p in ports_check for p in [2049]): app_proto = "NFS"
        elif any(p in ports_check for p in [548]): app_proto = "AFP"
        elif any(p in ports_check for p in [3389]): app_proto = "RDP"
        elif any(p in ports_check for p in [5900]): app_proto = "VNC"
        elif any(p in ports_check for p in [1883, 8883]): app_proto = "MQTT"
        elif any(p in ports_check for p in [5671, 5672]): app_proto = "AMQP"
        elif any(p in ports_check for p in [5683, 5684]): app_proto = "CoAP"
        elif any(p in ports_check for p in [5222, 5269]): app_proto = "XMPP"
        elif any(p in ports_check for p in [6667]): app_proto = "IRC"
        elif any(p in ports_check for p in [119]): app_proto = "NNTP"
        elif any(p in ports_check for p in [1900]): app_proto = "SSDP"
        elif any(p in ports_check for p in [514]): app_proto = "Syslog"
        elif any(p in ports_check for p in [88]): app_proto = "Kerberos"
        elif any(p in ports_check for p in [1812, 1813]): app_proto = "RADIUS"
        elif any(p in ports_check for p in [49]): app_proto = "TACACS+"
        elif any(p in ports_check for p in [111]): app_proto = "NIS"
        elif any(p in ports_check for p in [7]): app_proto = "Echo"
        elif any(p in ports_check for p in [13]): app_proto = "Daytime"
        elif any(p in ports_check for p in [79]): app_proto = "Finger"
        elif any(p in ports_check for p in [43]): app_proto = "Whois"
        elif any(p in ports_check for p in [70]): app_proto = "Gopher"
        elif any(p in ports_check for p in [873]): app_proto = "Rsync"
        elif any(p in ports_check for p in [1723]): app_proto = "PPTP"
        elif any(p in ports_check for p in [1701]): app_proto = "L2TP"
        elif any(p in ports_check for p in [631]): app_proto = "IPP (Printing)"
        elif any(isinstance(p, int) and 16384 <= p <= 32767 for p in ports_check):
            app_proto = "RTP / RTCP"
        elif proto == "ICMP":
            app_proto = "ICMP Control"
        
        pkt_len = len(packet)
        
        d_entry = {
            "Index": idx, "Time": time_stamp, "Source IP": src_ip, 
            "Source Port": sport, "Destination IP": dst_ip, "Destination Port": dport,
            "Protocol": proto, "AppProtocol": app_proto, "Length": pkt_len
        }
        self.structured_data.append(d_entry)
        
        os.makedirs(os.path.dirname(self.csv_path), exist_ok=True)
        file_exists = os.path.exists(self.csv_path)
        
        with open(self.csv_path, mode="a", newline="", encoding="utf-8") as csv_file:
            fieldnames = ["Index", "Timestamp", "Source IP", "Source Port", "Destination IP", "Dst Port", "Protocol", "Length"]
            writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
            if not file_exists:
                writer.writeheader()
            writer.writerow({
                "Index": idx, "Timestamp": time_stamp, "Source IP": src_ip,
                "Source Port": sport, "Destination IP": dst_ip, "Dst Port": dport,
                "Protocol": app_proto, "Length": pkt_len
            })
            
        return idx, time_stamp, src_ip, sport, dst_ip, dport, app_proto, pkt_len