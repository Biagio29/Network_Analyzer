#!/usr/bin/env python3
"""
Validazione input e tool esterni
"""

import subprocess
from pathlib import Path

class ValidationError(Exception):
    """Eccezione custom per errori di validazione"""
    pass

def check_file_exists(filepath):
    """Verifica esistenza file PCAP"""
    path = Path(filepath)
    if not path.exists():
        raise ValidationError(f"File non trovato: {filepath}")
    if not path.is_file():
        raise ValidationError(f"Non è un file: {filepath}")
    return True

def check_tshark_installed():
    """Verifica disponibilità tshark"""
    try:
        subprocess.run(['tshark', '--version'], 
                      capture_output=True, check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        raise ValidationError(
            "tshark non trovato! Installa con: sudo apt install tshark"
        )

def check_capinfos_installed():
    """Verifica disponibilità capinfos"""
    try:
        subprocess.run(['capinfos', '--version'], 
                      capture_output=True, check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        raise ValidationError(
            "capinfos non trovato! Installa con: sudo apt install tshark"
        )

def check_whois_installed():
    """Verifica disponibilità whois (non critico)"""
    try:
        subprocess.run(['whois', '--version'], 
                      capture_output=True, check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False

def validate_all_tools():
    """Valida tutti i tool necessari"""
    check_tshark_installed()
    check_capinfos_installed()
    whois_available = check_whois_installed()
    
    if not whois_available:
        print("[!] Warning: whois non disponibile. Analisi WHOIS disabilitata.")
    
    return True