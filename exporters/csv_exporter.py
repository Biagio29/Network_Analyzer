import csv
from pathlib import Path
from config import (CSV_CONVERSATION_FIELDS, CSV_DNS_FIELDS, 
                   CSV_TLS_FIELDS, CSV_HTTP_FIELDS, CSV_WHOIS_FIELDS)
from dataclasses import asdict

class CSVExporter:
    """Esporta dati in formato CSV"""
    
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
    
    def export_conversations(self, conversations, protocol):
        """Esporta conversazioni TCP/UDP in CSV"""
        if not conversations:
            return
        
        csv_file = self.output_dir / f'conversations_{protocol}.csv'
        
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_CONVERSATION_FIELDS)
            writer.writeheader()
            
            for conv in conversations:
                writer.writerow(asdict(conv))
        
        print(f"  ✓ CSV salvato: {csv_file}")
    
    def export_dns(self, resolutions):
        """Esporta risoluzioni DNS in CSV"""
        if not resolutions:
            return
        
        csv_file = self.output_dir / 'dns_resolutions.csv'
        
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_DNS_FIELDS)
            writer.writeheader()
            
            for dns in resolutions:
                writer.writerow(asdict(dns))
        
        print(f"  ✓ CSV salvato: {csv_file}")
    
    def export_tls(self, connections):
        """Esporta connessioni TLS in CSV"""
        if not connections:
            return
        
        csv_file = self.output_dir / 'tls_sni.csv'
        
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_TLS_FIELDS)
            writer.writeheader()
            
            for tls in connections:
                writer.writerow(asdict(tls))
        
        print(f"  ✓ CSV salvato: {csv_file}")
    
    def export_http(self, requests):
        """Esporta richieste HTTP in CSV"""
        if not requests:
            return
        
        csv_file = self.output_dir / 'http_hosts.csv'
        
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_HTTP_FIELDS)
            writer.writeheader()
            
            for http in requests:
                writer.writerow(asdict(http))
        
        print(f"  ✓ CSV salvato: {csv_file}")
    
    def export_whois(self, whois_info):
        """Esporta informazioni WHOIS in CSV"""
        if not whois_info:
            return
        
        csv_file = self.output_dir / 'whois_results.csv'
        
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_WHOIS_FIELDS)
            writer.writeheader()
            
            for info in whois_info:
                writer.writerow(asdict(info))
        
        print(f"  ✓ CSV salvato: {csv_file}")
    
    def export_all(self, results):
        """Esporta tutti i risultati in CSV"""
        print("\n[*] Export CSV...")
        
        self.export_conversations(results.tcp_conversations, 'tcp')
        self.export_conversations(results.udp_conversations, 'udp')
        self.export_dns(results.dns_resolutions)
        self.export_tls(results.tls_connections)
        self.export_http(results.http_requests)
        self.export_whois(results.whois_info)
