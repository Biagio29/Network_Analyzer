#!/usr/bin/env python3
"""
Parser generici per output tshark
"""

import re

def parse_tshark_fields(output, num_fields):
    """
    Parse output tshark formato fields
    
    Args:
        output: stringa output tshark
        num_fields: numero atteso di campi per riga
    
    Returns:
        lista di tuple (campo1, campo2, ...)
    """
    results = []
    for line in output.strip().split('\n'):
        if not line:
            continue
        
        parts = line.split('\t')
        if len(parts) >= num_fields:
            results.append(tuple(parts[:num_fields]))
    
    return results

def parse_regex_dict(text, patterns_dict):
    """
    Estrae valori usando dizionario di regex
    
    Args:
        text: testo da parsare
        patterns_dict: dict {label: regex_pattern}
    
    Returns:
        dict {label: valore_estratto}
    """
    results = {}
    
    for key, pattern in patterns_dict.items():
        match = re.search(pattern, text)
        if match:
            results[key] = match.group(1).strip()
    
    return results

def split_multispace(line, min_spaces=2):
    """
    Split su spazi multipli (per tabelle tshark)
    
    Args:
        line: riga da splittare
        min_spaces: minimo numero spazi consecutivi
    
    Returns:
        lista di parti
    """
    return re.split(r'\s{' + str(min_spaces) + r',}', line.strip())

def is_private_ip(ip_address, private_prefixes):
    """Verifica se IP è privato"""
    return any(ip_address.startswith(prefix) for prefix in private_prefixes)