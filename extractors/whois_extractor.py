import subprocess
from models.data_models import WhoisInfo
from config import WHOIS_TIMEOUT, PRIVATE_IP_PREFIXES
from utils.parsers import is_private_ip

class WhoisExtractor:
    """Estrae informazioni WHOIS per IP pubblici"""
    
    def __init__(self):
        self.cache = {}
    
    def lookup(self, ip_address):
        """
        Interroga WHOIS per un singolo IP
        
        Args:
            ip_address: IP da interrogare
        
        Returns:
            nome organizzazione o None
        """
        # Check cache
        if ip_address in self.cache:
            return self.cache[ip_address]
        
        # Skip IP privati
        if is_private_ip(ip_address, PRIVATE_IP_PREFIXES):
            self.cache[ip_address] = "Private IP"
            return "Private IP"
        
        try:
            result = subprocess.run(
                ['whois', ip_address],
                capture_output=True,
                text=True,
                timeout=WHOIS_TIMEOUT
            )
            
            # Cerca OrgName o org-name
            orgname = self._extract_orgname(result.stdout)
            
            self.cache[ip_address] = orgname
            return orgname
            
        except subprocess.TimeoutExpired:
            self.cache[ip_address] = "Timeout"
            return "Timeout"
        except subprocess.CalledProcessError:
            self.cache[ip_address] = "Error"
            return "Error"
        except FileNotFoundError:
            self.cache[ip_address] = "WHOIS not installed"
            return "WHOIS not installed"
    
    def _extract_orgname(self, whois_output):
        """Estrae nome organizzazione da output WHOIS"""
        for line in whois_output.split('\n'):
            line_lower = line.lower()
            if 'orgname' in line_lower or 'org-name' in line_lower:
                if ':' in line:
                    orgname = line.split(':', 1)[1].strip()
                    if orgname:
                        return orgname
        return "Unknown"
    
    def analyze_top_ips(self, all_ips, limit=10):
        """
        Analizza top N IP pubblici
        
        Args:
            all_ips: set/lista di IP
            limit: numero massimo IP da analizzare
        
        Returns:
            lista di WhoisInfo
        """
        print(f"[*] Analisi WHOIS top {limit} IP...")
        
        # Filtra IP pubblici
        public_ips = [ip for ip in all_ips 
                     if ip and not is_private_ip(ip, PRIVATE_IP_PREFIXES)]
        
        # Limita numero
        ips_to_check = list(set(public_ips))[:limit]
        
        results = []
        for i, ip in enumerate(ips_to_check, 1):
            print(f"  [{i}/{len(ips_to_check)}] Checking {ip}...", end='\r')
            org = self.lookup(ip)
            results.append(WhoisInfo(ip=ip, organization=org))
        
        print(f"\n  ✓ Completate {len(results)} interrogazioni WHOIS")
        
        return results
    
    def extract_ips_from_results(self, results):
        """Estrae tutti gli IP da AnalysisResults"""
        all_ips = set()
        
        # Da conversazioni
        for conv in results.tcp_conversations + results.udp_conversations:
            # Rimuovi porta se presente
            ip_a = conv.address_a.split(':')[0]
            ip_b = conv.address_b.split(':')[0]
            all_ips.add(ip_a)
            all_ips.add(ip_b)
        
        # Da DNS
        for dns in results.dns_resolutions:
            all_ips.add(dns.ip_address)
        
        # Da TLS
        for tls in results.tls_connections:
            all_ips.add(tls.src_ip)
            all_ips.add(tls.dst_ip)
        
        # Da HTTP
        for http in results.http_requests:
            all_ips.add(http.src_ip)
            all_ips.add(http.dst_ip)
        
        return all_ips
