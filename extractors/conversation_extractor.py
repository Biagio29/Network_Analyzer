#!/usr/bin/env python3
"""
Estrazione conversazioni TCP/UDP
"""
import sys
from pathlib import Path

# Aggiunge la cartella principale al path
sys.path.append(str(Path(__file__).resolve().parent.parent))

import subprocess
from utils.parsers import split_multispace
from models.data_models import Conversation

class ConversationExtractor:
    """Estrae conversazioni (biflussi) TCP o UDP"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self, protocol='tcp'):
        """
        Estrae conversazioni per protocollo specificato
        
        Args:
            protocol: 'tcp' o 'udp'
        
        Returns:
            lista di oggetti Conversation
        """
        print(f"[*] Estrazione conversazioni {protocol.upper()}...")
        
        try:
            result = subprocess.run(
                ['tshark', '-r', self.pcap_file, '-z', f'conv,{protocol}'],
                capture_output=True,
                text=True,
                check=True
            )
            
            conversations = self._parse_conversations(result.stdout, protocol)
            
            print(f"  ✓ Trovate {len(conversations)} conversazioni {protocol.upper()}")
            
            return conversations
            
        except subprocess.CalledProcessError as e:
            print(f"  ✗ Errore estrazione {protocol}: {e}")
            return []
    
    def _parse_conversations(self, output, protocol):
        """Parse output tshark conversazioni in modo robusto"""
        conversations = []
        lines = output.split('\n')

        # Trova riga con il separatore <-> (inizio tabella)
        start_idx = None
        for i, line in enumerate(lines):
            if '<->' in line:
                start_idx = i + 1
                break

        if start_idx is None:
            return conversations  # nessuna conversazione trovata

        # Parse righe dati
        for line in lines[start_idx:]:
            line = line.strip()
            if not line or '=' in line or 'conversation' in line.lower():
                continue

            # Split tra i due endpoint usando '<->'
            if '<->' not in line:
                continue
            left, right = line.split('<->', 1)

            # Estrai address e port da ciascun lato
            def parse_addr_port(s):
                parts = s.strip().split()
                if len(parts) == 1:
                    if ':' in parts[0]:
                        ip, port = parts[0].split(':')
                    else:
                        ip, port = parts[0], ''
                else:
                    ip, port = parts[0], parts[1]
                return ip, port

            try:
                addr_a, port_a = parse_addr_port(left)
                addr_b, port_b = parse_addr_port(right)

                # Estrai numeri di pacchetti e bytes dall'ultima parte della riga
                numbers = [n for n in line.replace('<->', ' ').split() if n.isdigit()]
                if len(numbers) >= 6:
                    packets_a_to_b = str(numbers[0])
                    bytes_a_to_b = str(numbers[1])
                    packets_b_to_a = str(numbers[2])
                    bytes_b_to_a = str(numbers[3])
                    total_packets = str(numbers[4])
                    total_bytes = str(numbers[5])
                else:
                    packets_a_to_b = bytes_a_to_b = packets_b_to_a = bytes_b_to_a = total_packets = total_bytes = '0'

                conversations.append(Conversation(
                    protocol=protocol,
                    address_a=addr_a,
                    port_a=port_a,
                    address_b=addr_b,
                    port_b=port_b,
                    packets_a_to_b=packets_a_to_b,
                    bytes_a_to_b=bytes_a_to_b,
                    packets_b_to_a=packets_b_to_a,
                    bytes_b_to_a=bytes_b_to_a,
                    total_packets=total_packets,
                    total_bytes=total_bytes
                ))
            except Exception:
                continue

        return conversations

    
    def save_raw_output(self, protocol, output_file):
        """Salva output completo conversazioni"""
        try:
            result = subprocess.run(
                ['tshark', '-r', self.pcap_file, '-z', f'conv,{protocol}'],
                capture_output=True,
                text=True,
                check=True
            )
            
            with open(output_file, 'w') as f:
                f.write(result.stdout)
            
            return True
        except Exception:
            return False

