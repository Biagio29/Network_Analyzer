from datetime import datetime
from pathlib import Path
from config import REPORT_WIDTH, REPORT_SEPARATOR, REPORT_SUBSEPARATOR

class ReportGenerator:
    """Genera report testuale riassuntivo"""
    
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
    
    def generate(self, results, pcap_file):
        """Genera report completo"""
        print("\n[*] Generazione report...")
        
        report_file = self.output_dir / 'analysis_report.txt'
        
        with open(report_file, 'w', encoding='utf-8') as f:
            self._write_header(f, pcap_file)
            self._write_capinfo(f, results)
            self._write_tcp_stats(f, results)
            self._write_udp_stats(f, results)
            self._write_dns_stats(f, results)
            self._write_tls_stats(f, results)
            self._write_http_stats(f, results)
            self._write_whois_stats(f, results)
            self._write_footer(f)
        
        print(f"  ✓ Report salvato: {report_file}")
    
    def _write_header(self, f, pcap_file):
        """Scrive intestazione report"""
        f.write(REPORT_SEPARATOR + "\n")
        f.write("NETWORK TRAFFIC ANALYSIS REPORT\n")
        f.write(REPORT_SEPARATOR + "\n\n")
        f.write(f"File analizzato: {pcap_file}\n")
        f.write(f"Data analisi: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
    
    def _write_capinfo(self, f, results):
        """Scrive informazioni generali"""
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write("INFORMAZIONI GENERALI (capinfos)\n")
        f.write(REPORT_SUBSEPARATOR + "\n")
        
        for key, value in results.capinfo.items():
            f.write(f"{key:30s}: {value}\n")
        f.write("\n")
    
    def _write_tcp_stats(self, f, results):
        """Scrive statistiche TCP"""
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write("CONVERSAZIONI TCP\n")
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write(f"Totale conversazioni TCP: {len(results.tcp_conversations)}\n")
        
        if results.tcp_conversations:
            total_packets = sum(int(c.total_packets) for c in results.tcp_conversations 
                              if c.total_packets.isdigit())
            total_bytes = sum(int(c.total_bytes) for c in results.tcp_conversations 
                            if c.total_bytes.isdigit())
            f.write(f"Totale pacchetti TCP: {total_packets}\n")
            f.write(f"Totale bytes TCP: {total_bytes:,}\n")
            
            # Top 5 conversazioni
            sorted_convs = sorted(results.tcp_conversations, 
                                key=lambda x: int(x.total_bytes) if x.total_bytes.isdigit() else 0,
                                reverse=True)[:5]
            if sorted_convs:
                f.write("\nTop 5 conversazioni per volume:\n")
                for conv in sorted_convs:
                    f.write(f"  {conv.address_a}:{conv.port_a} <-> "
                           f"{conv.address_b}:{conv.port_b} "
                           f"({conv.total_packets} packets, {conv.total_bytes} bytes)\n")
        f.write("\n")
    
    def _write_udp_stats(self, f, results):
        """Scrive statistiche UDP"""
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write("CONVERSAZIONI UDP\n")
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write(f"Totale conversazioni UDP: {len(results.udp_conversations)}\n")
        
        if results.udp_conversations:
            total_packets = sum(int(c.total_packets) for c in results.udp_conversations 
                              if c.total_packets.isdigit())
            total_bytes = sum(int(c.total_bytes) for c in results.udp_conversations 
                            if c.total_bytes.isdigit())
            f.write(f"Totale pacchetti UDP: {total_packets}\n")
            f.write(f"Totale bytes UDP: {total_bytes:,}\n")
        f.write("\n")
    
    def _write_dns_stats(self, f, results):
        """Scrive statistiche DNS"""
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write("RISOLUZIONI DNS\n")
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write(f"Totale risoluzioni DNS: {len(results.dns_resolutions)}\n")
        
        if results.dns_resolutions:
            unique_domains = set(d.hostname for d in results.dns_resolutions)
            f.write(f"Domini unici: {len(unique_domains)}\n\n")
            f.write("Primi 10 domini risolti:\n")
            for dns in results.dns_resolutions[:10]:
                f.write(f"  {dns.hostname:40s} -> {dns.ip_address}\n")
        f.write("\n")
    
    def _write_tls_stats(self, f, results):
        """Scrive statistiche TLS"""
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write("TLS SERVER NAME INDICATION (SNI)\n")
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write(f"Totale connessioni TLS: {len(results.tls_connections)}\n")
        
        if results.tls_connections:
            unique_servers = set(t.server_name for t in results.tls_connections)
            f.write(f"Server unici: {len(unique_servers)}\n\n")
            f.write("Server più frequenti:\n")
            for server in list(unique_servers)[:10]:
                f.write(f"  {server}\n")
        f.write("\n")
    
    def _write_http_stats(self, f, results):
        """Scrive statistiche HTTP"""
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write("HTTP HOSTS\n")
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write(f"Totale richieste HTTP: {len(results.http_requests)}\n")
        
        if results.http_requests:
            unique_hosts = set(h.http_host for h in results.http_requests)
            f.write(f"Host unici: {len(unique_hosts)}\n\n")
            f.write("Host più frequenti:\n")
            for host in list(unique_hosts)[:10]:
                f.write(f"  {host}\n")
        f.write("\n")
    
    def _write_whois_stats(self, f, results):
        """Scrive informazioni WHOIS"""
        if not results.whois_info:
            return
        
        f.write(REPORT_SUBSEPARATOR + "\n")
        f.write("INFORMAZIONI WHOIS\n")
        f.write(REPORT_SUBSEPARATOR + "\n")
        
        for info in results.whois_info:
            f.write(f"{info.ip:20s} -> {info.organization}\n")
        f.write("\n")
    
    def _write_footer(self, f):
        """Scrive footer report"""
        f.write(REPORT_SEPARATOR + "\n")
        f.write("FINE REPORT\n")
        f.write(REPORT_SEPARATOR + "\n")
