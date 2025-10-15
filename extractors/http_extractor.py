from scapy.all import rdpcap, IP, TCP, Raw
from models.data_models import HTTPRequest

class HTTPExtractor:
    """Estrae HTTP hosts usando Scapy"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Estrae host HTTP"""
        print("[*] Estrazione HTTP hosts con Scapy...")
        
        try:
            packets = rdpcap(str(self.pcap_file))
            requests = self._extract_http(packets)
            
            print(f"  ✓ Trovati {len(requests)} HTTP hosts")
            return requests
            
        except Exception as e:
            print(f"  ✗ Errore HTTP: {e}")
            return []
    
    def _extract_http(self, packets):
        """Parse pacchetti HTTP"""
        requests = []
        
        for pkt in packets:
            if not pkt.haslayer(IP) or not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
                continue
            
            # Controlla porta HTTP
            tcp_layer = pkt[TCP]
            if tcp_layer.dport != 80 and tcp_layer.sport != 80:
                continue
            
            raw_data = bytes(pkt[Raw].load)
            
            # Parse HTTP request
            try:
                http_str = raw_data.decode('utf-8', errors='ignore')
                
                # Cerca header Host
                if 'Host:' in http_str or 'host:' in http_str:
                    lines = http_str.split('\r\n')
                    for line in lines:
                        if line.lower().startswith('host:'):
                            host = line.split(':', 1)[1].strip()
                            
                            ip_layer = pkt[IP]
                            http_req = HTTPRequest(
                                src_ip=ip_layer.src,
                                dst_ip=ip_layer.dst,
                                http_host=host
                            )
                            requests.append(http_req)
                            break
            except Exception:
                continue
        
        return requests
