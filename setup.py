import subprocess
import sys

def check_command(cmd):
    try:
        subprocess.run([cmd, '--version'], 
                      capture_output=True, check=True)
        return True
    except:
        return False

def check_python_package(package):
    try:
        __import__(package)
        return True
    except ImportError:
        return False

def install_scapy():
    """Installa Scapy"""
    print("\nInstallazione Scapy...")
    try:
        subprocess.run([sys.executable, '-m', 'pip', 'install', 'scapy'], 
                      check=True)
        print("✓ Scapy installato con successo")
        return True
    except subprocess.CalledProcessError:
        print("✗ Errore installazione Scapy")
        return False

def install_whois():
    """Installa whois (opzionale)"""
    print("\nInstallazione whois...")
    try:
        subprocess.run(['sudo', 'apt', 'install', '-y', 'whois'], 
                      check=True)
        print("✓ whois installato")
        return True
    except:
        print("! whois non installato (opzionale)")
        return False

def verify_installation():
    """Verifica installazione"""
    print("\n" + "="*60)
    print("VERIFICA INSTALLAZIONE")
    print("="*60 + "\n")
    
    checks = {
        'Python 3': sys.version_info >= (3, 6),
        'Scapy': check_python_package('scapy'),
        'whois (optional)': check_command('whois')
    }
    
    all_ok = True
    for tool, status in checks.items():
        symbol = "✓" if status else "✗"
        optional = " (opzionale)" if 'optional' in tool else ""
        print(f"{symbol} {tool}{optional}")
        if not status and 'optional' not in tool:
            all_ok = False
    
    print("\n" + "="*60)
    if all_ok:
        print("✓ INSTALLAZIONE COMPLETA")
    else:
        print("✗ ALCUNE DIPENDENZE MANCANO")
    print("="*60 + "\n")
    
    return all_ok

def main():
    print("\n" + "="*60)
    print("NETWORK ANALYZER - SETUP (Scapy Version)")
    print("="*60 + "\n")
    
    # Verifica se già installato
    if verify_installation():
        print("Tutte le dipendenze sono già installate!")
        return 0
    
    print("Alcune dipendenze mancano.")
    response = input("Installare dipendenze mancanti? (s/n): ")
    
    if response.lower() != 's':
        print("Setup annullato.")
        return 1
    
    # Installa
    if not check_python_package('scapy'):
        if not install_scapy():
            print("\nInstallazione fallita!")
            return 1
    
    # whois opzionale
    if not check_command('whois'):
        install_whois()
    
    # Verifica finale
    print("\n")
    verify_installation()
    
    print("\nSetup completato!")
    print("\nProssimi passi:")
    print("1. python3 main.py <tuo_file.pcap>")
    print("\nNOTA: Questa versione usa Scapy invece di tshark")
    print("      Non è necessario installare Wireshark/tshark!")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
