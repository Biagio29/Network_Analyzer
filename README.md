# 🕵️‍♂️ Network Analyzer (Scapy-based)

Un potente strumento di analisi del traffico di rete basato su **Python** e **Scapy**, progettato per leggere file `.pcap`, estrarre informazioni rilevanti e generare report dettagliati in formato leggibile e strutturato.

---

## ⚙️ Funzionalità principali

- 📦 **Analisi file PCAP**: carica e interpreta file di cattura di rete.
- 🌐 **Estrazione protocolli chiave**:
  - DNS (richieste e risposte)
  - HTTP / HTTPS
  - TLS / SSL handshake e certificati
  - Flussi TCP e UDP
- 🧩 **Identificazione IP e domini**:
  - Distinzione tra IP pubblici e privati
  - Risoluzione WHOIS automatica
- 📊 **Generazione di report completi**:
  - File CSV e JSON per elaborazioni automatiche
  - Report testuale leggibile
- 🔍 **Analisi conversazioni**:
  - Statistiche su porte, protocolli, pacchetti e byte scambiati

---

## 🧰 Requisiti

- Python 3.8+
- Scapy (`pip install scapy`)
- (Opzionale) `whois` per la risoluzione di domini

Installa tutte le dipendenze richieste con:
```bash
pip install -r requirements.txt
