from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
from models.data_models import Conversation

class ConversationExtractor:
    """Estrae conversazioni TCP/UDP usando Scapy"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self, protocol='tcp'):
        """Estrae conversazioni per protocollo"""
        print(f"[*] Estrazione conversazioni {protocol.upper()} con Scapy...")
        
        try:
            packets = rdpcap(str(self.pcap_file))
            conversations = self._extract_flows(packets, protocol)
            
            print(f"  ✓ Trovate {len(conversations)} conversazioni {protocol.upper()}")
            return conversations
            
        except Exception as e:
            print(f"  ✗ Errore estrazione {protocol}: {e}")
            return []
    
    def _extract_flows(self, packets, protocol):
        """Estrae e aggrega flussi dal PCAP"""
        flows = defaultdict(lambda: {
            'packets_a_to_b': 0,
            'bytes_a_to_b': 0,
            'packets_b_to_a': 0,
            'bytes_b_to_a': 0
        })
        
        proto_layer = TCP if protocol == 'tcp' else UDP
        
        for pkt in packets:
            if not pkt.haslayer(IP) or not pkt.haslayer(proto_layer):
                continue
            
            ip_layer = pkt[IP]
            transport_layer = pkt[proto_layer]
            
            # Crea chiave flusso (normalizzata)
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            src_port = transport_layer.sport
            dst_port = transport_layer.dport
            
            # Normalizza chiave (ordine lessicografico)
            if (src_ip, src_port) < (dst_ip, dst_port):
                flow_key = (src_ip, src_port, dst_ip, dst_port, protocol)
                direction = 'a_to_b'
            else:
                flow_key = (dst_ip, dst_port, src_ip, src_port, protocol)
                direction = 'b_to_a'
            
            # Aggiorna statistiche
            pkt_len = len(pkt)
            flows[flow_key][f'packets_{direction}'] += 1
            flows[flow_key][f'bytes_{direction}'] += pkt_len
        
        # Converti in lista Conversation
        conversations = []
        for (ip_a, port_a, ip_b, port_b, proto), stats in flows.items():
            total_packets = stats['packets_a_to_b'] + stats['packets_b_to_a']
            total_bytes = stats['bytes_a_to_b'] + stats['bytes_b_to_a']
            
            conv = Conversation(
                protocol=proto,
                address_a=ip_a,
                port_a=str(port_a),
                address_b=ip_b,
                port_b=str(port_b),
                packets_a_to_b=str(stats['packets_a_to_b']),
                bytes_a_to_b=str(stats['bytes_a_to_b']),
                packets_b_to_a=str(stats['packets_b_to_a']),
                bytes_b_to_a=str(stats['bytes_b_to_a']),
                total_packets=str(total_packets),
                total_bytes=str(total_bytes)
            )
            conversations.append(conv)
        
        # Ordina per volume (bytes totali)
        conversations.sort(key=lambda x: int(x.total_bytes), reverse=True)
        
        return conversations
