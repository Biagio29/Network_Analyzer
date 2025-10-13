# Network Traffic Analyzer

Strumento modulare per l'analisi automatizzata di tracce di traffico di rete (PCAP/PCAPNG).

## 📋 Caratteristiche

- ✅ Estrazione informazioni generali (capinfos)
- ✅ Segmentazione biflussi TCP/UDP con quintupla completa
- ✅ Analisi risoluzioni DNS
- ✅ Estrazione TLS Server Name Indication (SNI)
- ✅ Analisi traffico HTTP
- ✅ Interrogazioni WHOIS automatiche
- ✅ Export multipli: CSV, JSON, TXT
- ✅ Report dettagliato automatico

## 🏗️ Architettura

```
network_analyzer/
├── main.py                    # Entry point
├── config.py                  # Configurazioni
├── analyzer.py                # Orchestrazione analisi
├── setup.py                   # Script installazione
├── utils/                     # Utilità comuni
│   ├── validators.py
│   └── parsers.py
├── models/                    # Data models
│   └── data_models.py
├── extractors/                # Estrattori dati
│   ├── capinfos_extractor.py
│   ├── conversation_extractor.py
│   ├── dns_extractor.py
│   ├── tls_extractor.py
│   ├── http_extractor.py
│   └── whois_extractor.py
└── exporters/                 # Esportatori
    ├── csv_exporter.py
    ├── json_exporter.py
    └── report_generator.py
```

## 🚀 Installazione

### Metodo 1: Script automatico
```bash
python3 setup.py
```

### Metodo 2: Manuale
```bash
# Installa dipendenze
sudo apt update
sudo apt install tshark wireshark whois

# Permessi (opzionale)
sudo usermod -aG wireshark $USER
newgrp wireshark
```

## 📖 Utilizzo

### Base
```bash
python3 main.py traffic.pcap
```

### Con opzioni
```bash
# Directory output personalizzata
python3 main.py traffic.pcap risultati_analisi

# Limita interrogazioni WHOIS
python3 main.py traffic.pcap output 5

# Disabilita WHOIS
python3 main.py traffic.pcap output 0
```

## 📊 Output Generati

| File | Descrizione |
|------|-------------|
| `analysis_report.txt` | Report testuale completo |
| `analysis_results.json` | Tutti i dati in JSON |
| `capinfos.txt` | Output capinfos completo |
| `conversations_tcp.csv` | Biflussi TCP |
| `conversations_udp.csv` | Biflussi UDP |
| `dns_resolutions.csv` | Risoluzioni DNS |
| `tls_sni.csv` | Server TLS contattati |
| `http_hosts.csv` | Host HTTP |
| `whois_results.csv` | Organizzazioni IP |

## 🧪 Testing

```bash
# Scarica PCAP di test
wget https://wiki.wireshark.org/SampleCaptures?action=AttachFile&do=get&target=http.cap -O test.pcap

# Esegui analisi
python3 main.py test.pcap
```

## 🛠️ Estensione

### Aggiungere nuovo protocollo

1. Crea `extractors/new_protocol_extractor.py`
2. Implementa classe `NewProtocolExtractor`
3. Aggiungi in `analyzer.py`
4. Aggiungi export in `exporters/`

### Esempio
```python
# extractors/icmp_extractor.py
class ICMPExtractor:
    def extract(self):
        # Logica estrazione ICMP
        pass
```

## 📚 Dipendenze

- Python 3.6+
- tshark (Wireshark CLI)
- capinfos (incluso in tshark)
- whois (opzionale)

## 🐛 Troubleshooting

**Errore: tshark not found**
```bash
sudo apt install tshark
```

**Permission denied su PCAP**
```bash
chmod +r file.pcap
```

**Script lento**
```bash
# Disabilita WHOIS
python3 main.py file.pcap output 0
```

## 📄 Licenza

Progetto educativo - Università

## 👥 Autore

Sviluppato per corso di Reti di Calcolatori

---

**Note**: Questo tool è destinato esclusivamente a scopi educativi e di analisi legittima del traffico di rete.
