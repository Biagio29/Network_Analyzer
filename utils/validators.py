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

def check_scapy_installed():
    """Verifica disponibilità Scapy"""
    try:
        import scapy
        return True
    except ImportError:
        raise ValidationError(
            "Scapy non trovato! Installa con: pip3 install scapy"
        )

def check_whois_installed():
    """Verifica disponibilità whois (non critico)"""
    import subprocess
    try:
        subprocess.run(['whois', '--version'], 
                      capture_output=True, check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False

def validate_all_tools():
    """Valida tutti i tool necessari"""
    check_scapy_installed()
    
    whois_available = check_whois_installed()
    if not whois_available:
        print("[!] Warning: whois non disponibile. Analisi WHOIS disabilitata.")
    
    return True
