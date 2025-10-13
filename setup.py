#!/usr/bin/env python3
"""
Script di setup e verifica dipendenze
"""

import subprocess
import sys
import os

def check_command(cmd):
    """Verifica se comando è disponibile"""
    try:
        subprocess.run([cmd, '--version'], 
                      capture_output=True, check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False

def install_apt_packages():
    """Installa pacchetti apt necessari"""
    packages = ['tshark', 'wireshark', 'whois']
    
    print("Installazione dipendenze di sistema...")
    print(f"Pacchetti: {', '.join(packages)}")
    
    try:
        subprocess.run(['sudo', 'apt', 'update'], check=True)
        subprocess.run(['sudo', 'apt', 'install', '-y'] + packages, check=True)
        print("✓ Pacchetti installati con successo")
        return True
    except subprocess.CalledProcessError as e:
        print(f"✗ Errore installazione: {e}")
        return False

def setup_permissions():
    """Configura permessi per cattura pacchetti"""
    user = os.environ.get('USER')
    
    print("\nConfigurazione permessi...")
    try:
        subprocess.run(['sudo', 'usermod', '-aG', 'wireshark', user], check=True)
        print(f"✓ Utente {user} aggiunto al gruppo wireshark")
        print("  NOTA: Fai logout/login per applicare i permessi")
        return True
    except subprocess.CalledProcessError:
        print("✗ Errore configurazione permessi")
        return False

def create_directory_structure():
    """Crea struttura directory progetto"""
    print("\nCreazione struttura directory...")
    
    dirs = [
        'utils',
        'models',
        'extractors',
        'exporters',
        'output',
        'test_data'
    ]
    
    for d in dirs:
        os.makedirs(d, exist_ok=True)
        # Crea __init__.py dove necessario
        if d in ['utils', 'models', 'extractors', 'exporters']:
            init_file = os.path.join(d, '__init__.py')
            if not os.path.exists(init_file):
                with open(init_file, 'w') as f:
                    f.write(f'"""Package {d}"""\n')
    
    print("✓ Struttura directory creata")

def verify_installation():
    """Verifica installazione completa"""
    print("\n" + "=" * 60)
    print("VERIFICA INSTALLAZIONE")
    print("=" * 60 + "\n")
    
    tools = {
        'tshark': 'Wireshark command-line tool',
        'capinfos': 'Capture file info tool',
        'whois': 'WHOIS lookup tool',
        'python3': 'Python interpreter'
    }
    
    all_ok = True
    for tool, desc in tools.items():
        status = "✓" if check_command(tool) else "✗"
        print(f"{status} {tool:15s} - {desc}")
        if status == "✗":
            all_ok = False
    
    print("\n" + "=" * 60)
    if all_ok:
        print("✓ INSTALLAZIONE COMPLETA")
    else:
        print("✗ ALCUNE DIPENDENZE MANCANO")
    print("=" * 60 + "\n")
    
    return all_ok

def main():
    """Main setup function"""
    print("\n" + "=" * 60)
    print("NETWORK ANALYZER - SETUP")
    print("=" * 60 + "\n")
    
    # Verifica se già installato
    if verify_installation():
        print("Tutte le dipendenze sono già installate!")
        
        response = input("\nCreare struttura directory? (s/n): ")
        if response.lower() == 's':
            create_directory_structure()
        
        return 0
    
    # Richiedi conferma installazione
    print("Alcune dipendenze mancano.")
    response = input("Installare dipendenze mancanti? (s/n): ")
    
    if response.lower() != 's':
        print("Setup annullato.")
        return 1
    
    # Installa
    if not install_apt_packages():
        print("\nInstallazione fallita!")
        return 1
    
    # Setup permessi
    setup_permissions()
    
    # Crea directory
    create_directory_structure()
    
    # Verifica finale
    print("\n")
    verify_installation()
    
    print("\nSetup completato!")
    print("\nProssimi passi:")
    print("1. Fai logout e login per applicare i permessi")
    print("2. Copia i file Python nella directory del progetto")
    print("3. Esegui: python3 main.py test.pcap")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
