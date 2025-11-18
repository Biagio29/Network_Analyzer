import struct
from scapy.all import rdpcap, IP, TCP, Raw
from models.data_models import TLSConnection

class TLSExtractor:
    """
    Estrae SNI parsando direttamente i byte del payload TCP.
    Metodo 'Zero-Dependency': funziona anche se le librerie crittografiche di Scapy sono rotte.
    """
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file

    def extract(self):
        print("[*] Estrazione TLS SNI (Metodo Raw Bytes)...")
        connections = []
        
        try:
            packets = rdpcap(str(self.pcap_file))
            print(f"  [INFO] Analisi di {len(packets)} pacchetti...")

            for pkt in packets:
                if pkt.haslayer(TCP) and pkt.haslayer(Raw):
                    payload = bytes(pkt[Raw].load)
                    
                    # Firma TLS Handshake: 0x16 (Handshake) + 0x03 (SSL/TLS version)
                    if len(payload) > 5 and payload[0] == 0x16 and payload[1] == 0x03:
                        sni = self._parse_client_hello(payload)
                        if sni:
                            connections.append(TLSConnection(
                                src_ip=pkt[IP].src if pkt.haslayer(IP) else "Unknown",
                                dst_ip=pkt[IP].dst if pkt.haslayer(IP) else "Unknown",
                                server_name=sni
                            ))
            
            print(f"  ✓ Trovati {len(connections)} SNI TLS")
            return connections

        except Exception as e:
            print(f"  ✗ Errore TLS: {e}")
            return []

    def _parse_client_hello(self, data):
        """Parser manuale robusto per il Client Hello"""
        try:
            if len(data) < 43 or data[5] != 0x01: return None # 0x01 = Client Hello
            
            # Skip Header (5) + Handshake(4) + Ver(2) + Random(32) = 43 bytes
            pos = 43 
            
            # Session ID
            if pos >= len(data): return None
            pos += 1 + data[pos]
            
            # Cipher Suites
            if pos + 2 > len(data): return None
            pos += 2 + struct.unpack('!H', data[pos:pos+2])[0]
            
            # Compression Methods
            if pos >= len(data): return None
            pos += 1 + data[pos]
            
            # Extensions
            if pos + 2 > len(data): return None
            ext_len = struct.unpack('!H', data[pos:pos+2])[0]
            pos += 2
            
            end = pos + ext_len
            while pos < end and pos + 4 <= len(data):
                etype = struct.unpack('!H', data[pos:pos+2])[0]
                elen = struct.unpack('!H', data[pos+2:pos+4])[0]
                pos += 4
                
                if etype == 0x0000: # SNI Extension
                    if pos + 5 <= len(data):
                        # Skip List len (2) + Type (1) + Name len (2) -> 5 bytes
                        name_len = struct.unpack('!H', data[pos+3:pos+5])[0]
                        if pos + 5 + name_len <= len(data):
                            return data[pos+5:pos+5+name_len].decode('utf-8')
                pos += elen
            return None
        except:
            return None