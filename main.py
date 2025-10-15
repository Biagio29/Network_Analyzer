import sys
from pathlib import Path
from analyzer import NetworkAnalyzer
from utils.validators import validate_all_tools, check_file_exists, ValidationError

def main():
    if len(sys.argv) < 2:
        print("Uso: python3 main.py <file.pcap> [output_dir] [whois_limit]")
        print("\nEsempio:")
        print("  python3 main.py traffic.pcap")
        print("  python3 main.py traffic.pcap output 5")
        print("\nVersione: Scapy-based (no tshark required)")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "output"
    whois_limit = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    
    try:
        # Validazione
        print("[*] Validazione prerequisiti...")
        check_file_exists(pcap_file)
        validate_all_tools()
        
        # Analisi
        analyzer = NetworkAnalyzer(pcap_file, output_dir)
        analyzer.run_full_analysis(whois_limit)
        
        # Success
        output_path = Path(output_dir).absolute()
        print(f"\n{'='*80}")
        print(f"✓ Analisi completata con successo!")
        print(f"✓ Risultati salvati in: {output_path}")
        print(f"{'='*80}\n")
        
    except ValidationError as e:
        print(f"\n[!] ERRORE VALIDAZIONE: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\n[!] Analisi interrotta dall'utente")
        sys.exit(130)
    except Exception as e:
        print(f"\n[!] ERRORE: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
