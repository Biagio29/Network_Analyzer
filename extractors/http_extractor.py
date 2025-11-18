from scapy.all import rdpcap, IP, TCP, Raw
from models.data_models import HTTPRequest

class HTTPExtractor:
    """Estrae Host HTTP analizzando il payload Raw dei pacchetti TCP"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        print("[*] Estrazione HTTP hosts (Metodo Raw)...")
        requests = []
        
        try:
            packets = rdpcap(str(self.pcap_file))
            
            for pkt in packets:
                # Filtra traffico TCP con dati (Raw)
                if pkt.haslayer(TCP) and pkt.haslayer(Raw):
                    # Controllo veloce porte standard HTTP (80, 8080)
                    if pkt[TCP].dport not in [80, 8080] and pkt[TCP].sport not in [80, 8080]:
                        continue
                        
                    payload = bytes(pkt[Raw].load)
                    
                    # Cerca metodi HTTP comuni all'inizio del payload
                    # (GET, POST, HEAD, PUT, DELETE, OPTIONS)
                    is_http = False
                    common_methods = [b'GET ', b'POST ', b'HEAD ', b'PUT ', b'DELETE ', b'HTTP/']
                    for method in common_methods:
                        if payload.startswith(method):
                            is_http = True
                            break
                    
                    if is_http:
                        host = self._extract_host(payload)
                        if host:
                            requests.append(HTTPRequest(
                                src_ip=pkt[IP].src if pkt.haslayer(IP) else "Unknown",
                                dst_ip=pkt[IP].dst if pkt.haslayer(IP) else "Unknown",
                                http_host=host
                            ))
            
            print(f"  ✓ Trovati {len(requests)} HTTP hosts")
            return requests
            
        except Exception as e:
            print(f"  ✗ Errore HTTP: {e}")
            return []
    
    def _extract_host(self, payload):
        """Estrae l'header Host: dal payload bytes"""
        try:
            # Decodifica sicura ignorando errori
            text = payload.decode('utf-8', errors='ignore')
            
            # Cerca riga per riga
            for line in text.split('\r\n'):
                if line.lower().startswith('host:'):
                    # Ritorna il valore pulito (es: "google.com")
                    return line.split(':', 1)[1].strip()
            return None
        except:
            return None