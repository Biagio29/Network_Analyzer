from pathlib import Path
from datetime import datetime
from collections import Counter

class ReportGenerator:
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
    
    def generate(self, results, pcap_file):
        print("[*] Generazione report...")
        
        report_path = self.output_dir / "analysis_report.txt"
        
        with open(report_path, 'w', encoding='utf-8') as f:
            # Header
            f.write("="*80 + "\n")
            f.write("NETWORK TRAFFIC ANALYSIS REPORT\n")
            f.write("="*80 + "\n\n")
            f.write(f"File analizzato: {pcap_file}\n")
            f.write(f"Data analisi: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            # Capinfos
            if results.capinfo:
                f.write("-" * 80 + "\nINFORMAZIONI GENERALI (capinfos)\n" + "-" * 80 + "\n")
                for k, v in results.capinfo.items():
                    f.write(f"{k:<30}: {v}\n")
                f.write("\n")
            
            # Statistiche Conversazioni
            f.write("-" * 80 + "\nCONVERSAZIONI TCP\n" + "-" * 80 + "\n")
            f.write(f"Totale conversazioni TCP: {len(results.tcp_conversations)}\n")
            if results.tcp_conversations:
                pkts = sum(int(c.total_packets) for c in results.tcp_conversations)
                bytes_tcp = sum(int(c.total_bytes) for c in results.tcp_conversations)
                f.write(f"Totale pacchetti TCP: {pkts}\n")
                f.write(f"Totale bytes TCP: {bytes_tcp:,}\n")
            f.write("\n")

            # Statistiche UDP
            f.write("-" * 80 + "\nCONVERSAZIONI UDP\n" + "-" * 80 + "\n")
            f.write(f"Totale conversazioni UDP: {len(results.udp_conversations)}\n")
            if results.udp_conversations:
                pkts = sum(int(c.total_packets) for c in results.udp_conversations)
                bytes_udp = sum(int(c.total_bytes) for c in results.udp_conversations)
                f.write(f"Totale pacchetti UDP: {pkts}\n")
                f.write(f"Totale bytes UDP: {bytes_udp:,}\n")
            f.write("\n")

            # TLS (Sezione Critica corretta)
            f.write("-" * 80 + "\nTLS SERVER NAME INDICATION (SNI)\n" + "-" * 80 + "\n")
            # Qui usiamo len() esplicito sulla lista
            num_tls = len(results.tls_connections)
            f.write(f"Totale connessioni TLS: {num_tls}\n")
            
            if num_tls > 0:
                # Calcoliamo i server più comuni
                servers = [c.server_name for c in results.tls_connections if c.server_name]
                server_counts = Counter(servers).most_common(10)
                
                f.write(f"Server unici: {len(set(servers))}\n")
                f.write("Server più frequenti:\n")
                for server, count in server_counts:
                    f.write(f"  * {server} ({count} connessioni)\n")
            f.write("\n")

            # HTTP
            f.write("-" * 80 + "\nHTTP HOSTS\n" + "-" * 80 + "\n")
            f.write(f"Totale richieste HTTP: {len(results.http_requests)}\n\n")

            # WHOIS
            if results.whois_info:
                f.write("-" * 80 + "\nINFORMAZIONI WHOIS\n" + "-" * 80 + "\n")
                for w in results.whois_info:
                    f.write(f"{w.ip:<20} -> {w.organization}\n")
            
            f.write("\n" + "="*80 + "\nFINE REPORT\n" + "="*80 + "\n")
            
        print(f"  ✓ Report salvato: {report_path}")