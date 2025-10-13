#!/usr/bin/env python3
"""
Classe principale per orchestrazione analisi completa
"""

from pathlib import Path
from models import AnalysisResults
from extractors import (
    CapinfosExtractor,
    ConversationExtractor,
    DNSExtractor,
    TLSExtractor,
    HTTPExtractor,
    WhoisExtractor
)
from exporters.csv_exporter import CSVExporter
from exporters.json_exporter import JSONExporter
from exporters.report_generator import ReportGenerator

class NetworkAnalyzer:
    """Orchestrazione completa analisi traffico di rete"""
    
    def __init__(self, pcap_file, output_dir="output"):
        """
        Inizializza analyzer
        
        Args:
            pcap_file: path al file PCAP/PCAPNG
            output_dir: directory per output
        """
        self.pcap_file = pcap_file
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # Struttura risultati
        self.results = AnalysisResults()
        
        # Extractors
        self.capinfos_ext = CapinfosExtractor(pcap_file)
        self.conv_ext = ConversationExtractor(pcap_file)
        self.dns_ext = DNSExtractor(pcap_file)
        self.tls_ext = TLSExtractor(pcap_file)
        self.http_ext = HTTPExtractor(pcap_file)
        self.whois_ext = WhoisExtractor()
        
        # Exporters
        self.csv_exp = CSVExporter(output_dir)
        self.json_exp = JSONExporter(output_dir)
        self.report_gen = ReportGenerator(output_dir)
    
    def run_full_analysis(self, whois_limit=10):
        """
        Esegue pipeline completa di analisi
        
        Args:
            whois_limit: numero massimo IP da interrogare con WHOIS (0 = disabilita)
        """
        print("\n" + "=" * 80)
        print("AVVIO ANALISI COMPLETA")
        print("=" * 80 + "\n")
        
        # 1. Informazioni generali
        self._run_capinfos()
        
        # 2. Conversazioni TCP
        self._run_tcp_analysis()
        
        # 3. Conversazioni UDP
        self._run_udp_analysis()
        
        # 4. Risoluzioni DNS
        self._run_dns_analysis()
        
        # 5. TLS SNI
        self._run_tls_analysis()
        
        # 6. HTTP Hosts
        self._run_http_analysis()
        
        # 7. WHOIS (opzionale)
        if whois_limit > 0:
            self._run_whois_analysis(whois_limit)
        else:
            print("[*] Analisi WHOIS disabilitata (limit=0)")
        
        # 8. Export risultati
        self._export_results()
        
        # 9. Report finale
        self._generate_report()
        
        print("\n" + "=" * 80)
        print("ANALISI COMPLETATA")
        print("=" * 80)
        print(f"\nTutti i risultati salvati in: {self.output_dir.absolute()}")
        self._print_file_list()
    
    def _run_capinfos(self):
        """Esegue estrazione capinfos"""
        self.results.capinfo = self.capinfos_ext.extract()
        self.capinfos_ext.save_raw_output(self.output_dir / 'capinfos.txt')
    
    def _run_tcp_analysis(self):
        """Esegue analisi conversazioni TCP"""
        self.results.tcp_conversations = self.conv_ext.extract('tcp')
        self.conv_ext.save_raw_output('tcp', self.output_dir / 'conv_tcp.log')
    
    def _run_udp_analysis(self):
        """Esegue analisi conversazioni UDP"""
        self.results.udp_conversations = self.conv_ext.extract('udp')
        self.conv_ext.save_raw_output('udp', self.output_dir / 'conv_udp.log')
    
    def _run_dns_analysis(self):
        """Esegue analisi DNS"""
        self.results.dns_resolutions = self.dns_ext.extract()
    
    def _run_tls_analysis(self):
        """Esegue analisi TLS"""
        self.results.tls_connections = self.tls_ext.extract()
    
    def _run_http_analysis(self):
        """Esegue analisi HTTP"""
        self.results.http_requests = self.http_ext.extract()
    
    def _run_whois_analysis(self, limit):
        """Esegue analisi WHOIS"""
        all_ips = self.whois_ext.extract_ips_from_results(self.results)
        self.results.whois_info = self.whois_ext.analyze_top_ips(all_ips, limit)
    
    def _export_results(self):
        """Esporta tutti i risultati"""
        self.csv_exp.export_all(self.results)
        self.json_exp.export(self.results)
    
    def _generate_report(self):
        """Genera report testuale"""
        self.report_gen.generate(self.results, self.pcap_file)
    
    def _print_file_list(self):
        """Stampa lista file generati"""
        print("\nFile generati:")
        for f in sorted(self.output_dir.iterdir()):
            size = f.stat().st_size
            size_str = self._format_size(size)
            print(f"  - {f.name:35s} ({size_str})")
    
    @staticmethod
    def _format_size(size_bytes):
        """Formatta dimensione file in formato leggibile"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
