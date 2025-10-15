import os
from datetime import datetime
from scapy.all import rdpcap, PcapReader
from pathlib import Path

class CapinfosExtractor:
    """Estrae informazioni generali dal PCAP usando Scapy"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Estrae info generali dal PCAP"""
        print("[*] Lettura file PCAP con Scapy...")
        
        try:
            path = Path(self.pcap_file)
            
            # Info file
            file_size = path.stat().st_size
            
            # Leggi pacchetti per statistiche
            packets = rdpcap(str(self.pcap_file))
            num_packets = len(packets)
            
            if num_packets == 0:
                print("  ✗ File PCAP vuoto")
                return {}
            
            # Statistiche temporali
            timestamps = [float(pkt.time) for pkt in packets]
            start_time = min(timestamps)
            end_time = max(timestamps)
            duration = end_time - start_time
            
            # Dimensioni pacchetti
            packet_sizes = [len(pkt) for pkt in packets]
            total_bytes = sum(packet_sizes)
            avg_packet_size = total_bytes / num_packets if num_packets > 0 else 0
            
            # Statistiche
            byte_rate = total_bytes / duration if duration > 0 else 0
            bit_rate = (byte_rate * 8) / 1000  # kbit/s
            packet_rate = num_packets / duration if duration > 0 else 0
            
            info = {
                'File name': path.name,
                'File type': 'PCAP',
                'File encapsulation': 'Ethernet',
                'Number of packets': str(num_packets),
                'File size': f"{file_size} bytes",
                'Data size': f"{total_bytes} bytes",
                'Capture duration': f"{duration:.6f} seconds",
                'Start time': datetime.fromtimestamp(start_time).strftime('%a %b %d %H:%M:%S %Y'),
                'End time': datetime.fromtimestamp(end_time).strftime('%a %b %d %H:%M:%S %Y'),
                'Data byte rate': f"{byte_rate:.2f} bytes/s",
                'Data bit rate': f"{bit_rate:.2f} kbit/s",
                'Average packet size': f"{avg_packet_size:.2f} bytes",
                'Average packet rate': f"{packet_rate:.2f} packets/s"
            }
            
            print(f"  ✓ Trovati {num_packets} pacchetti")
            return info
            
        except Exception as e:
            print(f"  ✗ Errore lettura PCAP: {e}")
            return {}