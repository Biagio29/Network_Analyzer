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
    """Orchestratore analisi con Scapy"""
    
    def __init__(self, pcap_file, output_dir="output"):
        self.pcap_file = pcap_file
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.results = AnalysisResults()
    
    def run_full_analysis(self, whois_limit=10):
        """Pipeline completa con Scapy"""
        
        print("\n" + "="*80)
        print("AVVIO ANALISI COMPLETA (Scapy)")
        print("="*80 + "\n")
        
        # 1. Capinfos
        self.results.capinfo = CapinfosExtractor(self.pcap_file).extract()
        
        # 2. Conversazioni
        conv_ext = ConversationExtractor(self.pcap_file)
        self.results.tcp_conversations = conv_ext.extract('tcp')
        self.results.udp_conversations = conv_ext.extract('udp')
        
        # 3. Protocolli applicativi
        self.results.dns_resolutions = DNSExtractor(self.pcap_file).extract()
        self.results.tls_connections = TLSExtractor(self.pcap_file).extract()
        self.results.http_requests = HTTPExtractor(self.pcap_file).extract()
        
        # 4. WHOIS
        if whois_limit > 0:
            whois_ext = WhoisExtractor()
            all_ips = whois_ext.extract_ips_from_results(self.results)
            self.results.whois_info = whois_ext.analyze_top_ips(all_ips, whois_limit)
        
        # 5. Export
        CSVExporter(self.output_dir).export_all(self.results)
        JSONExporter(self.output_dir).export(self.results)
        ReportGenerator(self.output_dir).generate(self.results, self.pcap_file)
        
        print("\n" + "="*80)
        print("ANALISI COMPLETATA")
        print("="*80)