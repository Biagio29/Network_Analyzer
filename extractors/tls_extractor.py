#!/usr/bin/env python3

import subprocess
from models.data_models import TLSConnection

class TLSExtractor:
    """Estrae informazioni TLS (SNI) dal PCAP"""
    
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
    
    def extract(self):
        """Estrae Server Name Indication da handshake TLS"""
        print("[*] Estrazione TLS SNI...")
        
        try:
            result = subprocess.run([
                'tshark', '-r', self.pcap_file,
                '-T', 'fields',
                '-e', 'ip.src',
                '-e', 'ip.dst',
                '-e', 'tls.handshake.extensions_server_name',
                '-Y', 'tls.handshake.type == 1'
            ], capture_output=True, text=True, check=True)
            
            connections = self._parse_tls(result.stdout)
            
            print(f"  ✓ Trovati {len(connections)} SNI TLS")
            
            return connections
            
        except subprocess.CalledProcessError as e:
            print(f"  ✗ Errore TLS: {e}")
            return []
    
    def _parse_tls(self, output):
        """Parse output TLS"""
        connections = []
        
        for line in output.strip().split('\n'):
            if not line:
                continue
            
            parts = line.split('\t')
            if len(parts) >= 3 and parts[2]:
                tls = TLSConnection(
                    src_ip=parts[0],
                    dst_ip=parts[1],
                    server_name=parts[2]
                )
                connections.append(tls)
        
        return connections
    
    def get_unique_servers(self, connections):
        """Restituisce lista server unici"""
        return list(set(conn.server_name for conn in connections))

