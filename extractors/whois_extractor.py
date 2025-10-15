import subprocess
from models.data_models import WhoisInfo
from config import WHOIS_TIMEOUT, PRIVATE_IP_PREFIXES
from utils.parsers import is_private_ip

class WhoisExtractor:
    def __init__(self):
        self.cache = {}
    
    def lookup(self, ip):
        if ip in self.cache:
            return self.cache[ip]
        
        if is_private_ip(ip, PRIVATE_IP_PREFIXES):
            self.cache[ip] = "Private IP"
            return "Private IP"
        
        try:
            result = subprocess.run(
                ['whois', ip],
                capture_output=True,
                text=True,
                timeout=WHOIS_TIMEOUT
            )
            org = self._extract_org(result.stdout)
            self.cache[ip] = org
            return org
        except:
            self.cache[ip] = "Unknown"
            return "Unknown"
    
    def _extract_org(self, output):
        for line in output.split('\n'):
            if 'orgname' in line.lower() or 'org-name' in line.lower():
                if ':' in line:
                    return line.split(':', 1)[1].strip()
        return "Unknown"
    
    def analyze_top_ips(self, all_ips, limit=10):
        print(f"[*] Analisi WHOIS top {limit} IP...")
        
        public_ips = [ip for ip in all_ips 
                     if ip and not is_private_ip(ip, PRIVATE_IP_PREFIXES)]
        
        results = []
        for i, ip in enumerate(list(set(public_ips))[:limit], 1):
            print(f"  [{i}/{min(limit, len(set(public_ips)))}] {ip}...", end='\r')
            org = self.lookup(ip)
            results.append(WhoisInfo(ip=ip, organization=org))
        
        print(f"\n  ✓ Completate {len(results)} interrogazioni")
        return results
    
    def extract_ips_from_results(self, results):
        ips = set()
        for conv in results.tcp_conversations + results.udp_conversations:
            ips.add(conv.address_a)
            ips.add(conv.address_b)
        for dns in results.dns_resolutions:
            ips.add(dns.ip_address)
        for tls in results.tls_connections:
            ips.add(tls.src_ip)
            ips.add(tls.dst_ip)
        for http in results.http_requests:
            ips.add(http.src_ip)
            ips.add(http.dst_ip)
        return ips