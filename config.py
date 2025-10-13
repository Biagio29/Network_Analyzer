#!/usr/bin/env python3
"""
Configurazioni e costanti globali
"""

# Configurazione output
DEFAULT_OUTPUT_DIR = "output"
DEFAULT_WHOIS_LIMIT = 10

# Configurazione WHOIS
WHOIS_TIMEOUT = 10  # secondi
PRIVATE_IP_PREFIXES = ('10.', '192.168.', '172.16.', '172.17.', '172.18.',
                       '172.19.', '172.20.', '172.21.', '172.22.', '172.23.',
                       '172.24.', '172.25.', '172.26.', '172.27.', '172.28.',
                       '172.29.', '172.30.', '172.31.', '127.')

# Configurazione report
REPORT_WIDTH = 80
REPORT_SEPARATOR = "=" * REPORT_WIDTH
REPORT_SUBSEPARATOR = "-" * REPORT_WIDTH

# Campi capinfos da estrarre
CAPINFOS_FIELDS = {
    'File name': r'File name:\s+(.+)',
    'File type': r'File type:\s+(.+)',
    'File encapsulation': r'File encapsulation:\s+(.+)',
    'Number of packets': r'Number of packets:\s+(\d+)',
    'File size': r'File size:\s+(.+)',
    'Data size': r'Data size:\s+(.+)',
    'Capture duration': r'Capture duration:\s+(.+)',
    'Start time': r'Start time:\s+(.+)',
    'End time': r'End time:\s+(.+)',
    'Data byte rate': r'Data byte rate:\s+(.+)',
    'Data bit rate': r'Data bit rate:\s+(.+)',
    'Average packet size': r'Average packet size:\s+(.+)',
    'Average packet rate': r'Average packet rate:\s+(.+)'
}

# CSV headers
CSV_CONVERSATION_FIELDS = [
    'protocol', 'address_a', 'port_a', 'address_b', 'port_b',
    'packets_a_to_b', 'bytes_a_to_b',
    'packets_b_to_a', 'bytes_b_to_a',
    'total_packets', 'total_bytes'
]

CSV_DNS_FIELDS = ['timestamp', 'protocols', 'ip_address', 'hostname']
CSV_TLS_FIELDS = ['src_ip', 'dst_ip', 'server_name']
CSV_HTTP_FIELDS = ['src_ip', 'dst_ip', 'http_host']
CSV_WHOIS_FIELDS = ['ip', 'organization']