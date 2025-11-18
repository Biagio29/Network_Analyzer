import csv
import subprocess
import sys

def verify_csv():
    csv_file = "output/whois_results.csv"
    
    print(f"[*] Verifica incrociata WHOIS per: {csv_file}")
    print(f"{'IP':<20} | {'Tuo Tool':<30} | {'Sistema (Verità)':<30} | {'Esito'}")
    print("-" * 100)

    try:
        with open(csv_file, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                ip = row['ip']
                tool_org = row['organization']
                
                # Interroga il sistema reale
                try:
                    # Esegue whois da terminale
                    proc = subprocess.run(['whois', ip], capture_output=True, text=True, timeout=5)
                    output = proc.stdout.lower()
                    
                    # Cerca la stringa dell'organizzazione nell'output reale
                    system_match = "Sconosciuto"
                    if tool_org.lower() in output:
                        system_match = tool_org # Conferma che la stringa esiste nel whois reale
                        status = "✅ OK"
                    else:
                        # Se non trova la stringa esatta, cerca OrgName per mostrarlo
                        for line in output.split('\n'):
                            if 'orgname:' in line:
                                system_match = line.split(':')[1].strip()
                                break
                        status = "⚠️ Check"

                    print(f"{ip:<20} | {tool_org[:28]:<30} | {system_match[:28]:<30} | {status}")

                except Exception as e:
                    print(f"{ip:<20} | Errore verifica: {e}")

    except FileNotFoundError:
        print("File CSV non trovato. Esegui prima l'analisi!")

if __name__ == "__main__":
    verify_csv()