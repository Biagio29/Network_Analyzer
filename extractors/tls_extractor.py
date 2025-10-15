
from scapy.all import rdpcap, IP, TCP, Raw
from models.data_models import TLSConnection
import struct

class TLSExtractor:
    """Estrae SNI TLS usando Scapy"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Estrae Server Name Indication da TLS"""
        print("[*] Estrazione TLS SNI con Scapy...")
        
        try:
            packets = rdpcap(str(self.pcap_file))
            connections = self._extract_sni(packets)
            
            print(f"  ✓ Trovati {len(connections)} SNI TLS")
            return connections
            
        except Exception as e:
            print(f"  ✗ Errore TLS: {e}")
            return []
    
    def _extract_sni(self, packets):
        """Estrae SNI da pacchetti TLS ClientHello"""
        connections = []
        
        for pkt in packets:
            if not pkt.haslayer(IP) or not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
                continue
            
            # Controlla se è porta HTTPS
            tcp_layer = pkt[TCP]
            if tcp_layer.dport != 443 and tcp_layer.sport != 443:
                continue
            
            raw_data = bytes(pkt[Raw].load)
            
            # Parse TLS handshake
            sni = self._parse_tls_sni(raw_data)
            if sni:
                ip_layer = pkt[IP]
                tls_conn = TLSConnection(
                    src_ip=ip_layer.src,
                    dst_ip=ip_layer.dst,
                    server_name=sni
                )
                connections.append(tls_conn)
        
        return connections
    
    def _parse_tls_sni(self, data):
        """Parse manuale SNI da TLS ClientHello"""
        try:
            # Verifica TLS Handshake (0x16)
            if len(data) < 6 or data[0] != 0x16:
                return None
            
            # Verifica ClientHello (0x01)
            if data[5] != 0x01:
                return None
            
            # Skip fino alle estensioni
            pos = 43  # Posizione base dopo header ClientHello
            
            # Skip Session ID
            if pos >= len(data):
                return None
            session_id_len = data[pos]
            pos += 1 + session_id_len
            
            # Skip Cipher Suites
            if pos + 2 > len(data):
                return None
            cipher_len = struct.unpack('!H', data[pos:pos+2])[0]
            pos += 2 + cipher_len
            
            # Skip Compression Methods
            if pos >= len(data):
                return None
            compression_len = data[pos]
            pos += 1 + compression_len
            
            # Extensions
            if pos + 2 > len(data):
                return None
            extensions_len = struct.unpack('!H', data[pos:pos+2])[0]
            pos += 2
            
            # Parse extensions
            end = pos + extensions_len
            while pos < end and pos + 4 <= len(data):
                ext_type = struct.unpack('!H', data[pos:pos+2])[0]
                ext_len = struct.unpack('!H', data[pos+2:pos+4])[0]
                pos += 4
                
                # SNI extension (0x0000)
                if ext_type == 0x0000 and pos + ext_len <= len(data):
                    # Skip list length
                    pos += 2
                    # Name type (0x00 = hostname)
                    if data[pos] == 0x00:
                        pos += 1
                        name_len = struct.unpack('!H', data[pos:pos+2])[0]
                        pos += 2
                        if pos + name_len <= len(data):
                            sni = data[pos:pos+name_len].decode('utf-8', errors='ignore')
                            return sni
                
                pos += ext_len
            
            return None
            
        except Exception:
            return None

