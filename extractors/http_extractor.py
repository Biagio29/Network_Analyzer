import subprocess
from models.data_models import HTTPRequest

class HTTPExtractor:
    """Estrae informazioni HTTP dal PCAP"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Estrae campi Host da richieste HTTP"""
        print("[*] Estrazione HTTP hosts...")
        
        try:
            result = subprocess.run([
                'tshark', '-r', self.pcap_file,
                '-T', 'fields',
                '-e', 'ip.src',
                '-e', 'ip.dst',
                '-e', 'http.host',
                '-Y', 'http.host'
            ], capture_output=True, text=True, check=True)
            
            requests = self._parse_http(result.stdout)
            
            print(f"  ✓ Trovati {len(requests)} HTTP hosts")
            
            return requests
            
        except subprocess.CalledProcessError as e:
            print(f"  ✗ Errore HTTP: {e}")
            return []
    
    def _parse_http(self, output):
        """Parse output HTTP"""
        requests = []
        
        for line in output.strip().split('\n'):
            if not line:
                continue
            
            parts = line.split('\t')
            if len(parts) >= 3 and parts[2]:
                http = HTTPRequest(
                    src_ip=parts[0],
                    dst_ip=parts[1],
                    http_host=parts[2]
                )
                requests.append(http)
        
        return requests
    
    def get_unique_hosts(self, requests):
        """Restituisce lista host unici"""
        return list(set(req.http_host for req in requests))

