#!/usr/bin/env python3
"""
Data models per strutture dati
"""

from dataclasses import dataclass, field
from typing import List, Dict

@dataclass
class Conversation:
    """Rappresenta una conversazione TCP/UDP"""
    protocol: str
    address_a: str
    port_a: str
    address_b: str
    port_b: str
    packets_a_to_b: str
    bytes_a_to_b: str
    packets_b_to_a: str
    bytes_b_to_a: str
    total_packets: str
    total_bytes: str

@dataclass
class DNSResolution:
    """Rappresenta una risoluzione DNS"""
    timestamp: str
    protocols: str
    ip_address: str
    hostname: str

@dataclass
class TLSConnection:
    """Rappresenta una connessione TLS con SNI"""
    src_ip: str
    dst_ip: str
    server_name: str

@dataclass
class HTTPRequest:
    """Rappresenta una richiesta HTTP"""
    src_ip: str
    dst_ip: str
    http_host: str

@dataclass
class WhoisInfo:
    """Informazioni WHOIS per un IP"""
    ip: str
    organization: str

@dataclass
class AnalysisResults:
    """Risultati completi analisi"""
    capinfo: Dict = field(default_factory=dict)
    tcp_conversations: List[Conversation] = field(default_factory=list)
    udp_conversations: List[Conversation] = field(default_factory=list)
    dns_resolutions: List[DNSResolution] = field(default_factory=list)
    tls_connections: List[TLSConnection] = field(default_factory=list)
    http_requests: List[HTTPRequest] = field(default_factory=list)
    whois_info: List[WhoisInfo] = field(default_factory=list)