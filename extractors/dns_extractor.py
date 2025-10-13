#!/usr/bin/env python3
"""
Estrazione risoluzioni DNS
"""

import subprocess
from models.data_models import DNSResolution

class DNSExtractor:
    """Estrae risoluzioni DNS dal PCAP"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Estrae tutte le risoluzioni DNS"""
        print("[*] Estrazione risoluzioni DNS...")
        
        try:
            result = subprocess.run([
                'tshark', '-r', self.pcap_file,
                '-T', 'fields',
                '-e', 'frame.time_epoch',
                '-e', 'frame.protocols',
                '-e', 'dns.a',
                '-e', 'dns.qry.name',
                '-Y', 'dns.flags.response == 1'
            ], capture_output=True, text=True, check=True)
            
            resolutions = self._parse_dns(result.stdout)
            
            print(f"  ✓ Trovate {len(resolutions)} risoluzioni DNS")
            
            return resolutions
            
        except subprocess.CalledProcessError as e:
            print(f"  ✗ Errore DNS: {e}")
            return []
    
    def _parse_dns(self, output):
        """Parse output DNS"""
        resolutions = []
        
        for line in output.strip().split('\n'):
            if not line:
                continue
            
            parts = line.split('\t')
            if len(parts) >= 4 and parts[2]:
                dns = DNSResolution(
                    timestamp=parts[0],
                    protocols=parts[1],
                    ip_address=parts[2],
                    hostname=parts[3]
                )
                resolutions.append(dns)
        
        return resolutions