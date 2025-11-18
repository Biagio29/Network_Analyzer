from scapy.all import rdpcap, UDP, DNS, DNSQR, DNSRR, IP
from models.data_models import DNSResolution

class DNSExtractor:
    """Estrae risoluzioni DNS standard (UDP/53)"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        print("[*] Estrazione DNS (UDP/53)...")
        resolutions = []
        
        try:
            packets = rdpcap(str(self.pcap_file))
            
            for pkt in packets:
                # Filtra pacchetti DNS (UDP porta 53 e layer DNS)
                if pkt.haslayer(DNS) and pkt.haslayer(UDP):
                    dns = pkt[DNS]
                    
                    # Analizziamo le RISPOSTE (qr=1) che contengono gli IP risolti
                    if dns.qr == 1 and dns.ancount > 0:
                        # Itera sulle risposte (Answer Record)
                        for i in range(dns.ancount):
                            rr = dns.an[i]
                            
                            # Tipo 1 = A Record (IPv4)
                            if rr.type == 1:
                                try:
                                    # Decodifica il nome host (toglie il punto finale)
                                    hostname = rr.rrname.decode('utf-8').rstrip('.')
                                    ip_addr = rr.rdata
                                    
                                    resolutions.append(DNSResolution(
                                        timestamp=str(float(pkt.time)),
                                        protocols="DNS",
                                        ip_address=ip_addr,
                                        hostname=hostname
                                    ))
                                except Exception:
                                    continue
                                    
            print(f"  ✓ Trovate {len(resolutions)} risoluzioni DNS")
            return resolutions
            
        except Exception as e:
            print(f"  ✗ Errore DNS: {e}")
            return []