# Wi-Fi Threat Audit Platform

**Autori:**
- Amodio Martina — DE9000018
- Catena Maria — DE9000020
- Cennamo Antonio — DE9000019

Piattaforma di Network Audit e Wi-Fi Reconnaissance su hardware embedded ESP32/ESP8266, sviluppata per il corso di Network Security (Prof. S. P. Romano). Copre l'intero ciclo di valutazione della sicurezza wireless: dalla ricognizione passiva dello spettro 2.4 GHz alla verifica pratica della robustezza delle chiavi PSK, in un ambiente di laboratorio interamente controllato.

---

## Indice

1. [Struttura della repo](#1-struttura-della-repo)
2. [Spiegazione dei 3 moduli](#2-spiegazione-dei-3-moduli)
3. [Configurazione delle modalità AP ESP8266](#3-configurazione-delle-modalità-ap-esp8266)
4. [Istruzioni di esecuzione](#4-istruzioni-di-esecuzione)
5. [Output](#5-output-radar-dashboard-cracking-password)

---

## 1. Struttura della repo

```
Progetto Network Security/
├── Smart Wi-Fi Threat Audit & Reconnaissance Platform.docx   # Relazione di progetto
├── Smart Wi-Fi Threat Audit & Reconnaissance Platform.pdf   # Relazione di progetto in formato .pdf
├── Presentazione Smart Wi-Fi.pptx   # Slide per l'esposizione
├── Presentazione Smart Wi-Fi.pdf   # Slide per l'esposizione in formato .pdf
├── /Media   # Foto e video dell'esecuzione
│
├── ESP8266_Wi-Fi_Bucabile/                # Target Simulator — AP di test configurabile
│   └── src/
│       └── main.cpp
│
├── ESP32_Wi-Fi_Capture/                   # Handshake Sniffer & Offline Audit
│   └── src/
│       ├── main.cpp                      # Firmware: ascolto fisso sul canale bersaglio
│       ├── cattura_hsk.py                # Riceve via seriale e ricostruisce il file .cap
│       ├── handshake_catturato.cap       # Cattura Rete_Bucabile_Vecchia (WPA1)
│       ├── handshake_catturato_WPA2.cap  # Cattura Rete_Bucabile_Nascosta (WPA2)
│       ├── risultato.22000               # Conversione per hashcat (password corretta)
│       └── debug.log
│
└── ESP32_Wi-Fi_Reconn/                    # Scanner passivo, Risk Engine, Radar Dashboard
    └── src/
        ├── ESP32.cpp                      # Firmware: promiscuous mode + channel hopping
        ├── recon_engine.py                # Deduplica, scoring, rilevamento Evil Twin
        ├── analizer.py                    # Scanner CLI (alternativa testuale alla dashboard)
        ├── dashboard_server.py            # Server Flask + stream SSE per la dashboard
        ├── telegram_notify.py             # Notifiche Telegram per reti critiche/Evil Twin
        └── static/                        # Asset della dashboard radar (HTML/CSS/JS)
```

> Le sottocartelle `src/` mostrate sopra per ciascun modulo corrispondono ai rispettivi progetti PlatformIO (per i firmware) e script Python (per la parte di elaborazione su PC).

---

## 2. Spiegazione dei 3 moduli

**ESP8266 Wi-Fi Bucabile (Target Simulator)** — genera un ambiente di reti Wi-Fi interamente controllato (OPEN, WPA1, WPA2, SSID nascosti, scenari Evil Twin / Multi-AP legittimo), usato come unico bersaglio di ogni test del progetto, per non interferire mai con reti reali di terzi.

**ESP32 Wi-Fi Reconn (Passive Scanner, Risk Engine & Radar HUD)** — cattura in promiscuous mode i frame di management su tutti i 13 canali, assegna un punteggio di rischio 0-10 a ciascuna rete in base al tipo di cifratura rilevato (OPEN, WEP, WPA1, WPA2-Personal, WPA2-Enterprise, WPA2-WPA3-Transition, WPA3-Personal), distingue deployment Multi-AP legittimi da possibili Evil Twin, traccia i dispositivi client tramite Probe Request, invia alert su Telegram e visualizza tutto su una dashboard radar interattiva.

**ESP32 Wi-Fi Capture (Handshake Sniffer & Offline Audit)** — si sintonizza stabilmente sul canale bersaglio, abbandonando il channel hopping, per catturare il 4-Way Handshake EAPOL e un Beacon di riferimento, esportandoli in formato `.cap` standard per l'audit offline con aircrack-ng e hashcat.

---

## 3. Configurazione delle modalità AP ESP8266

Il firmware `ESP8266_Wi-Fi_Bucabile/src/main.cpp` opera in tre modalità distinte, selezionabili tramite due flag booleani in cima al codice:

| Modalità | Flag di controllo | Comportamento |
|---|---|---|
| **Rotazione per lo Scoring** | `MODALITA_FISSA = false`<br>`MODALITA_TEST_EVIL_TWIN = false` | Ruota ogni 15s tra 4 configurazioni: `Rete_Bucabile_Open` (OPEN), `Rete_Bucabile_Vecchia` (WPA1, pass `demo12345`), `Rete_Bucabile_Nascosta` (WPA2, hidden) e un clone OPEN di `Rete_Bucabile_Vecchia` (Evil Twin). |
| **Modalità Fissa (cattura handshake)** | `MODALITA_FISSA = true`<br>`MODALITA_TEST_EVIL_TWIN = false` | Mantiene sempre attiva `Rete_Bucabile_Vecchia` (BSSID `02:AA:AA:00:00:02`, CH 6), per consentire una connessione stabile del client durante la cattura del 4-Way Handshake. |
| **Test Evil Twin vs Multi-AP** | `MODALITA_TEST_EVIL_TWIN = true` | Ruota ogni 8s (ciclo 24s < timeout 30s) tra 3 AP con SSID `Rete_Universita_Test`: due WPA2 legittimi con prefisso MAC `02:CC:CC` (deployment Multi-AP), un clone OPEN con prefisso `06:DD:DD` (Evil Twin). |

---

## 4. Istruzioni di esecuzione

**1. Avviare l'ambiente di test**: caricare su ESP8266 il firmware `ESP8266_Wi-Fi_Bucabile/src/main.cpp` nella modalità desiderata (vedi sezione precedente).

**2. Avviare lo scanner**: caricare su ESP32 il firmware `ESP32_Wi-Fi_Reconn/src/ESP32.cpp`, quindi scegliere una delle due interfacce disponibili:

- **CLI** (tabelle testuali a terminale):

```bash
cd ESP32_Wi-Fi_Reconn/src
python analizer.py
```

- **GUI radar** (dashboard web):

```bash
cd ESP32_Wi-Fi_Reconn/src
python dashboard_server.py 
```

La dashboard è consultabile su `http://127.0.0.1:5050`.

**3. Catturare l'handshake**: ricaricare l'ESP32 con il firmware `ESP32_Wi-Fi_Capture/src/main.cpp` (impostando il canale e il BSSID bersaglio), quindi avviare lo script di cattura e indurre un tentativo di connessione dal client verso la rete di test:

```bash
cd ESP32_Wi-Fi_Capture/src
python cattura_hsk.py
```

Terminare la cattura con `Ctrl+C` una volta ricevuti Beacon e handshake: viene generato un file `.cap` nella cartella corrente.

**4. Eseguire il cracking a dizionario**:

```bash
aircrack-ng -w wordlist.txt -b <BSSID> [-e <SSID>] handshake_catturato.cap
```

oppure, tramite hashcat (richiede la conversione con `hcxpcapngtool`, strumento nativo Linux):

```bash
hcxpcapngtool -o risultato.22000 handshake_catturato.cap
hashcat.exe -m 22000 risultato.22000 wordlist.txt
```

Il parametro `-e <SSID>` è necessario quando il file `.cap` non contiene il Beacon della rete bersaglio (es. SSID nascosto), poiché l'SSID è un ingrediente indispensabile per il calcolo PBKDF2 della PMK.

---

## 5. Output (Radar Dashboard, Cracking Password)

**Radar Dashboard**: interfaccia web raggiungibile su `http://127.0.0.1:5050`, aggiornata in tempo reale tramite stream Server-Sent Events sincronizzato con il channel hopping dell'ESP32. Rappresenta le reti rilevate su una mappa polare a 13 settori (uno per canale), con distanza dal centro proporzionale all'RSSI; include Target Lock con breakdown del punteggio, sparkline RSSI, spettro dei canali, link diretto per gli allarmi Evil Twin ed export del report in formato JSON. Demo video disponibili in `Funzionamento dashboard 1.mkv` e `Funzionamento dashboard 2.mkv`.

**Cracking Password**: risultati ottenuti sui file di cattura prodotti dal modulo `ESP32_Wi-Fi_Capture`:

| File | Target | Esito |
|---|---|---|
| `handshake_catturato.cap` | `Rete_Bucabile_Vecchia` (WPA1), password corretta | Password `demo12345` trovata con `aircrack-ng` |
| `handshake_catturato_WPA2.cap` | `Rete_Bucabile_Nascosta` (WPA2), Beacon assente dal file | Password trovata specificando manualmente `-e Rete_Bucabile_Nascosta` |
| `risultato.22000` | `Rete_Bucabile_Vecchia`, handshake convertito con `hcxpcapngtool` | Password `demo12345` trovata con `hashcat -m 22000` |

---

## Approccio etico

Ogni test (scoring, rilevamento Evil Twin, cattura handshake, cracking a dizionario) è stato condotto esclusivamente contro reti fittizie generate dal modulo ESP8266, mai contro infrastrutture reali di terzi.
