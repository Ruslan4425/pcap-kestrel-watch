from typing import Optional
from scapy.layers.inet import IP, TCP
from scapy.packet import Packet, Raw

from src.models import Alert

class CleartectCredentialDetector:
    HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS")
    HTTP_CRED_MARKERS = ("authorization: basic", "password=", "passwd=", "pwd=")

    def process_packet(self, packet: Packet):
        if not (packet.haslayer(IP) and packet.haslayer(TCP) and packet.haslayer(Raw)):
            return

        payload = bytes(packet[Raw].load).decode("utf-8", errors="ignore")
        lower_text = payload.lower()
        upper_text = payload.upper()

        for marker in self.HTTP_CRED_MARKERS:
            if marker in lower_text:
                return Alert(
                    timestamp=float(packet.time),
                    severity="CRITICAL",
                    attack_type='CLEARTEXT_CREDENTIALS',
                    src_ip=packet[IP].src,
                    dst_ip=packet[IP].dst,
                    details="Cleartext HTTP"
                )

        for line in upper_text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("USER", "PASS")):
                cmd = stripped.split()[0]
                return Alert(
                    timestamp=float(packet.time),
                    severity="CRITICAL",
                    attack_type="CLEARTEXT_CREDENTIALS",
                    src_ip=packetp[IP].src,
                    dst_ip=packet[IP].dst,
                    details="Cleartext"
                )
        return
