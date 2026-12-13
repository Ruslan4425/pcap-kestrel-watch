import argparse
from src.engine import Engine
from src.detectors.cleartext import CleartectCredentialDetector
import sys

def main():
    parser = argparse.ArgumentParser(description="PCAP Analyzer")
    parser.add_argument("pcap", help="Path to .pcap or .pcapng file")
    args = parser.parse_args()

    # Убедитесь, что имя класса здесь совпадает с именем в файле src/detectors/cleartext.py
    engine = Engine(detectors=[CleartectCredentialDetector()])

    try:
        alerts = engine.analyze_pcap(args.pcap)
    except FileNotFoundError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Ошибка при чтении файла: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Проанализировано пакетов: {engine.total_packets}")
    print(f"Найдено угроз: {len(alerts)}\n")

    for alert in alerts:
        print(f"[{alert.severity}] {alert.attack_type}: {alert.src_ip} -> {alert.dst_ip} | {alert.details}")

if __name__ == "__main__":
    main()
