import json
from pathlib import Path
from dataclasses import asdict

class JSONExporter:
    """Esporta dati in formato JSON"""
    
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
    
    def export(self, results, filename='analysis_results.json'):
        """Esporta tutti i risultati in JSON"""
        json_file = self.output_dir / filename
        
        # Converti dataclass in dict
        data = {
            'capinfo': results.capinfo,
            'tcp_conversations': [asdict(c) for c in results.tcp_conversations],
            'udp_conversations': [asdict(c) for c in results.udp_conversations],
            'dns_resolutions': [asdict(d) for d in results.dns_resolutions],
            'tls_connections': [asdict(t) for t in results.tls_connections],
            'http_requests': [asdict(h) for h in results.http_requests],
            'whois_info': [asdict(w) for w in results.whois_info]
        }
        
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        print(f"  ✓ JSON salvato: {json_file}")
