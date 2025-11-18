# 🕵️‍♂️ Network Traffic Analyzer (AI-Aware & Scapy-based)

Strumento avanzato di analisi del traffico di rete scritto interamente in **Python**.
Progettato per analizzare file `.pcap` (packet capture) ed estrarre metadati significativi anche da traffico cifrato moderno.

Il tool utilizza un motore personalizzato basato su **Scapy** e **Raw Bytes Parsing**, rendendolo indipendente da librerie di sistema esterne (come `cryptography`) e capace di operare su qualsiasi distribuzione Linux (Kali, Ubuntu, Debian) senza conflitti di dipendenze.

---

## 🚀 Caratteristiche Chiave

### 1. Analisi Traffico Cifrato (TLS & AI)
- **TLS SNI Extraction (Zero-Dependency):** Estrae i nomi dei domini (SNI - Server Name Indication) dai pacchetti "Client Hello" analizzando direttamente i byte del payload TCP. Questo metodo è più robusto dei dissettori standard e non richiede librerie crittografiche esterne.
- **Rilevamento AI/LLM:** Identifica e tagga automaticamente il traffico verso servizi di Intelligenza Artificiale noti (ChatGPT/OpenAI, Google Gemini, Anthropic Claude, Microsoft Copilot).
- **Supporto DoT (DNS over TLS):** Rileva attività DNS cifrata sulla porta 853, distinguendola dal traffico TCP generico.

### 2. Protocolli Standard
- **DNS (UDP/53):** Estrae query e risposte DNS standard in chiaro.
- **HTTP (Porta 80):** Analizza header HTTP per estrarre host e user-agent (metodo Raw Bytes).
- **Conversazioni L4:** Calcola statistiche precise su flussi TCP e UDP (pacchetti, byte, durata, bitrate).

### 3. Identificazione e Reporting
- **WHOIS Integration:** Risolve automaticamente gli IP pubblici per identificare l'organizzazione proprietaria (es. "Google LLC", "Cloudflare Inc.", "Microsoft Corp").
- **Reportistica Multi-Formato:** Genera report in:
  - 📄 `TXT`: Report leggibile per analisi umana (Executive Summary).
  - 📊 `CSV`: Dati grezzi per elaborazioni successive (Excel/Pandas).
  - ⚙️ `JSON`: Formato strutturato per integrazioni software.

---

## 🧰 Requisiti e Installazione

Il progetto richiede solo **Python 3.8+** e **Scapy**.
Non è necessario installare Wireshark o Tshark nel sistema.

### Installazione

```bash
# 1. Clona il repository
git clone [https://github.com/Biagio29/Network_Analyzer.git](https://github.com/Biagio29/Network_Analyzer.git)
cd Network_Analyzer

# 2. Installa le dipendenze
pip install -r requirements.txt
