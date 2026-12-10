from pathlib import Path
from scapy.utils import PcapReader

from src.models import Alert

class Engine:
    def __init__(self, detectors: list):
        self.detectors = detectors
        self.total_packets = 0

    def analyze_pcap(self, pcap_path: str):
        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError("PCAP file not found")

        alerts: list[Alert] = []
        self.total_packets = 0

        with PcapReader(str(path)) as reader:
            for packet in reader:
                self.total_packets += 1
                for detector in self.detectors:
                    alert = detector.process_packet(packet)
                    if alert is not None:
                        alerts.append(alert)
        return alerts
