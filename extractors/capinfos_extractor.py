#!/usr/bin/env python3
"""
Estrazione informazioni generali con capinfos
"""

import subprocess
import re
from utils.parsers import parse_regex_dict
from config import CAPINFOS_FIELDS

class CapinfosExtractor:
    """Estrae informazioni generali dal PCAP"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Esegue capinfos e restituisce dict informazioni"""
        print("[*] Esecuzione capinfos...")
        
        try:
            result = subprocess.run(
                ['capinfos', self.pcap_file],
                capture_output=True,
                text=True,
                check=True
            )
            
            # Parsing generico con parse_regex_dict
            info = parse_regex_dict(result.stdout, CAPINFOS_FIELDS)
            
            # Sovrascrive "Number of packets" con quello reale dell'interfaccia #0
            match = re.search(r'Interface #0 info:.*?Number of packets\s*=\s*(\d+)', result.stdout, re.DOTALL)
            if match:
                info['Number of packets'] = int(match.group(1))
            else:
                # fallback: lascia quello originale
                num_packets_str = info.get('Number of packets', '0')
                try:
                    info['Number of packets'] = int(num_packets_str.replace(' k','000').replace(',',''))
                except ValueError:
                    info['Number of packets'] = 0
            
            num_packets = info['Number of packets']
            print(f"  ✓ Trovati {num_packets} pacchetti")
            
            return info
            
        except subprocess.CalledProcessError as e:
            print(f"  ✗ Errore capinfos: {e}")
            return {}
    
    def save_raw_output(self, output_file):
        """Salva output completo capinfos"""
        try:
            result = subprocess.run(
                ['capinfos', self.pcap_file],
                capture_output=True,
                text=True,
                check=True
            )
            
            with open(output_file, 'w') as f:
                f.write(result.stdout)
            
            return True
        except Exception as e:
            print(f"  ✗ Errore salvataggio: {e}")
            return False

