from scapy.all import rdpcap, IP, UDP, DNS, DNSQR, DNSRR
from models.data_models import DNSResolution

class DNSExtractor:
    """Estrae risoluzioni DNS usando Scapy"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Estrae risoluzioni DNS"""
        print("[*] Estrazione DNS con Scapy...")
        
        try:
            packets = rdpcap(str(self.pcap_file))
            resolutions = self._extract_dns(packets)
            
            print(f"  ✓ Trovate {len(resolutions)} risoluzioni DNS")
            return resolutions
            
        except Exception as e:
            print(f"  ✗ Errore DNS: {e}")
            return []
    
    def _extract_dns(self, packets):
        """Parse pacchetti DNS"""
        resolutions = []
        
        for pkt in packets:
            if not pkt.haslayer(DNS):
                continue
            
            dns_layer = pkt[DNS]
            
            # Solo risposte (qr=1)
            if dns_layer.qr != 1:
                continue
            
            # Estrai query name
            if dns_layer.qd:
                query_name = dns_layer.qd.qname.decode('utf-8').rstrip('.')
            else:
                continue
            
            # Estrai risposte (A records)
            if dns_layer.an:
                for i in range(dns_layer.ancount):
                    answer = dns_layer.an[i]
                    if answer.type == 1:  # A record
                        timestamp = str(float(pkt.time))
                        protocols = self._get_protocol_stack(pkt)
                        ip_address = answer.rdata
                        
                        dns_entry = DNSResolution(
                            timestamp=timestamp,
                            protocols=protocols,
                            ip_address=ip_address,
                            hostname=query_name
                        )
                        resolutions.append(dns_entry)
        
        return resolutions
    
    def _get_protocol_stack(self, pkt):
        """Ottieni stack protocolli del pacchetto"""
        layers = []
        layer = pkt
        while layer:
            layers.append(layer.name.lower())
            layer = layer.payload if hasattr(layer, 'payload') else None
        return ':'.join(layers)
