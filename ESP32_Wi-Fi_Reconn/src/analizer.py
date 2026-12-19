import serial
import json
import sys
import time
from mac_vendor_lookup import MacLookup, VendorNotFoundError
from telegram_notify import notify_critical_network, notify_evil_twin


PORTA_SERIALE = "COM7"
BAUD_RATE = 115200


# Dopo quanti secondi senza essere rivista, una rete viene considerata
# "non piu' in range" e rimossa dalla vista
TIMEOUT_RETE_SECONDI = 30


# Ogni quanti secondi viene ristampata la tabella riepilogativa su terminale
INTERVALLO_STAMPA_SECONDI = 3


# Tabella dei punteggi base per tipo di cifratura
PUNTEGGIO_BASE = {
    "OPEN": 10,
    "WEP": 9,
    "WPA1": 7,
    "WPA2-PERSONAL": 3,
    "WPA2-ENTERPRISE": 2,       
    "WPA2-WPA3-TRANSITION": 2,  
    "WPA3-PERSONAL": 1,         
    "WPA2/WPA3": 3,             
}


TIMEOUT_DISPOSITIVO_SECONDI = 60


RSSI_STORIA_MAX = 5  


# Database ufficiale IEEE dei produttori (via mac-vendor-lookup)
# La prima volta che gira, questa libreria scarica da internet il
# registro ufficiale IEEE di TUTTI i prefissi MAC esistenti (qualche MB)
# e lo salva in una cache locale; le volte successive funziona offline.
# Istanzia l'oggetto che gestisce la lookup table OUI -> produttore;
# viene creato una sola volta all'avvio dello script (non ad ogni ricerca).
mac_lookup = MacLookup()


try:
    mac_lookup.update_vendors()
    print("Database produttori (IEEE OUI) aggiornato con successo.\n")
except Exception as e:
    print(f"Impossibile aggiornare il database produttori ({e}).")
    print("Provo a usare una copia gia' scaricata in precedenza, se esiste.\n")





def identifica_vendor(mac):
    try:
        return mac_lookup.lookup(mac)
    except VendorNotFoundError:
        # Prefisso non assegnato a nessun produttore noto (include anche
        # i MAC "locally administered", cioe' randomizzati: per quelli
        # non esiste e non puo' esistere un vero produttore da trovare)
        return "Sconosciuto/Randomizzato"





def bonus_vicinanza(rssi_medio):
    if rssi_medio > -40:
        return 2  # rete molto vicina
    elif rssi_medio > -60:
        return 1  # rete abbastanza vicina
    else:
        return 0  # rete lontana





def calcola_punteggio(rete):
    # .get(..., 5) restituisce un punteggio cautelativo intermedio se il
    # valore di "auth" non fosse presente nel dizionario PUNTEGGIO_BASE
    # (caso limite di sicurezza, non dovrebbe mai verificarsi in pratica).
    punteggio = PUNTEGGIO_BASE.get(rete["auth"], 5)  # 5 = valore cautelativo se auth sconosciuto

    rssi_medio = sum(rete["rssi_storia"]) / len(rete["rssi_storia"])
    punteggio += bonus_vicinanza(rssi_medio)

    # Bonus: SSID nascosto 
    if rete["ssid"] == "<hidden>":
        punteggio += 1

    return min(punteggio, 10)




def fascia_rischio(punteggio):
    if punteggio >= 7:
        return "ALTO"
    elif punteggio >= 4:
        return "MEDIO"
    else:
        return "BASSO"




# Rileva possibili SSID duplicati (evil twin) tra le reti correnti.
def rileva_evil_twin(reti):

    gruppi = {}
    for rete in reti.values():
        gruppi.setdefault(rete["ssid"], []).append(rete)


    risultati = []
    for ssid, lista in gruppi.items():
        # Un SSID nascosto non e' confrontabile; serve >= 2 BSSID
        if ssid == "<hidden>" or len(lista) < 2:
            continue  

        # Per ogni rete del gruppo con lo stesso SSID, raccoglie in un SET (non una
        # lista) il vendor risolto e la cifratura dichiarata: un set, a differenza di una lista 
        # scarta automaticamente i duplicati.
        vendor_distinti = {identifica_vendor(r["bssid"]) for r in lista}
        auth_distinti = {r["auth"] for r in lista}


        # Confronta anche i byte grezzi del prefisso OUI (i primi 3 byte del BSSID,
        # cioè r["bssid"][:8] = "XX:XX:XX"), non solo il vendor risolto dal database:
        # nell'ambiente di test i BSSID sono tutti "locally administered" (come il
        # MAC randomizzato di un telefono), quindi il database IEEE restituirebbe
        # sempre "Sconosciuto/Randomizzato" per qualunque prefisso, mascherando le
        # differenze. Il confronto diretto dei byte funziona invece sia qui sia su
        # una rete reale.
        prefissi_distinti = {r["bssid"][:8].upper() for r in lista}  # es. "02:AA:AA"



        if len(auth_distinti) > 1:
            verdetto = "ALLARME: possibile EVIL TWIN (cifratura diversa tra i BSSID)"
        elif len(prefissi_distinti) > 1:
            verdetto = "ALLARME: possibile EVIL TWIN (prefisso MAC/produttore diverso tra i BSSID)"
        else:
            verdetto = "OK: probabile multi-AP legittimo (stesso prefisso MAC e cifratura)"



        risultati.append({
            "ssid": ssid,
            "num_bssid": len(lista),
            "vendor_distinti": vendor_distinti,
            "prefissi_distinti": prefissi_distinti,
            "auth_distinti": auth_distinti,
            "verdetto": verdetto,
        })

    return risultati





def stampa_evil_twin(risultati):
    
    if not risultati:
        return  # nessun SSID duplicato al momento, non si stampa una tabella vuota

    print()
    print("=" * 90)
    print(" CONTROLLO EVIL TWIN (SSID con piu' BSSID)")
    print("=" * 90)


    for r in risultati:
        print(f"SSID: {r['ssid']}  ({r['num_bssid']} access point rilevati)")
        print(f"  Produttori distinti:       {', '.join(r['vendor_distinti'])}")
        print(f"  Prefissi MAC distinti:     {', '.join(r['prefissi_distinti'])}")
        print(f"  Cifrature distinte:        {', '.join(r['auth_distinti'])}")
        print(f"  -> {r['verdetto']}")
        print("-" * 90)




# Stampa la lista delle reti correnti, ordinate per rischio decrescente.
def stampa_tabella(reti):
    print("\033c", end="")  # pulisce il terminale 
                            

    print("=" * 90)
    print(" SMART WI-FI THREAT AUDIT - Reti rilevate")
    print("=" * 90)
    print(f"{'SSID':<24} {'BSSID':<18} {'CH':<4} {'RSSI':<6} {'AUTH':<22} {'SCORE':<6} {'RISCHIO'}")
    print("-" * 90)


    reti_ordinate = sorted(reti.values(), key=lambda r: r["score"], reverse=True)


    for rete in reti_ordinate:
        print(
            f"{rete['ssid']:<24} {rete['bssid']:<18} {rete['channel']:<4} "
            f"{rete['rssi']:<6} {rete['auth']:<22} {rete['score']:<6} {fascia_rischio(rete['score'])}"
        )

    print("-" * 90)
    print(f"Totale reti attive: {len(reti_ordinate)}")




#Stampa l'elenco dei dispositivi (client) rilevati tramite Probe Request.
def stampa_dispositivi(dispositivi):
    
    print()
    print("=" * 90)
    print(" DISPOSITIVI RILEVATI NELL'AREA (tramite Probe Request)")
    print("=" * 90)
    print(f"{'MAC':<20} {'VENDOR':<24} {'RANDOMIZZATO':<14} {'RSSI':<6} {'CH'}")
    print("-" * 90)


    for d in dispositivi.values():
        print(
            f"{d['mac']:<20} {d['vendor']:<24} "
            f"{'SI' if d['randomizzato'] else 'NO':<14} {d['rssi']:<6} {d['channel']}"
        )


    print("-" * 90)
    quanti_random = sum(1 for d in dispositivi.values() if d["randomizzato"])
    print(f"Totale dispositivi: {len(dispositivi)}  (con MAC randomizzato: {quanti_random})")
    print("Premi Ctrl+C per uscire\n")





def main():
    try:
        ser = serial.Serial(PORTA_SERIALE, BAUD_RATE, timeout=1)
    except serial.SerialException as e:
        print(f"Errore nell'apertura della porta seriale: {e}")
        sys.exit(1)


    print(f"Connesso a {PORTA_SERIALE}. Inizio acquisizione...\n")
    time.sleep(1)


    # Dizionario principale: chiave = BSSID, valore = dati della rete
    reti = {}
    # Secondo dizionario: chiave = MAC del dispositivo, valore = i suoi dati
    dispositivi = {}
    ultima_stampa = time.time()


    try:
        while True:
            riga = ser.readline().decode("utf-8", errors="ignore").strip()

            if riga:
                try:
                    dati = json.loads(riga)
                    adesso = time.time()

                    # Smistamento: e' un dispositivo o una rete?
                    if dati.get("tipo") == "device":
                        mac = dati["mac"]
                        dispositivi[mac] = {
                            "mac": mac,
                            "vendor": identifica_vendor(mac),
                            "randomizzato": dati.get("randomizzato", False),
                            "rssi": dati.get("rssi", -100),
                            "channel": dati.get("channel", "?"),
                            "last_seen": adesso,
                        }
                        continue  # non e' una rete, saltiamo la logica sotto


                    # E' una rete: aggiorniamo o creiamo la voce corrispondente
                    bssid = dati["bssid"]
                    nuovo_rssi = dati.get("rssi", -100)


                    if bssid in reti:
                        # Rete gia' nota: aggiornamento dei campi e si accumula
                        # il nuovo RSSI nella storia (tenendo solo gli ultimi N)
                        rete_esistente = reti[bssid]
                        rete_esistente["ssid"] = dati.get("ssid", "?")
                        rete_esistente["channel"] = dati.get("channel", "?")
                        rete_esistente["auth"] = dati.get("auth", "?")
                        rete_esistente["last_seen"] = adesso
                        rete_esistente["rssi_storia"].append(nuovo_rssi)
                        
                        if len(rete_esistente["rssi_storia"]) > RSSI_STORIA_MAX:
                            rete_esistente["rssi_storia"].pop(0)  # scartiamo il piu' vecchio
                    
                    else:
                        # Prima volta che viene vista questa rete: va creata la storia
                        reti[bssid] = {
                            "ssid": dati.get("ssid", "?"),
                            "bssid": bssid,
                            "channel": dati.get("channel", "?"),
                            "rssi_storia": [nuovo_rssi],
                            "auth": dati.get("auth", "?"),
                            "last_seen": adesso,
                        }


                    # Il valore "rssi" mostrato in tabella resta l'ultimo letto
                    # (piu' intuitivo da leggere), ma lo SCORE usa la media
                    reti[bssid]["rssi"] = nuovo_rssi
                    reti[bssid]["score"] = calcola_punteggio(reti[bssid])


                    # Notifica Telegram se la rete e' critica 
                    # Soglia, RSSI minimo e cooldown sono gestiti dentro
                    # notify_critical_network, quindi si puo' chiamare sempre.
                    r = reti[bssid]
                    notify_critical_network(r["ssid"], r["bssid"], r["score"], r["auth"], r["rssi"], r["channel"])

                except (json.JSONDecodeError, KeyError):
                    pass  # riga non valida o campo mancante, va ignorata



            adesso = time.time()

            # Si rimuovono le reti non piu' viste da TIMEOUT_RETE_SECONDI
            bssid_da_rimuovere = [
                b for b, r in reti.items()
                if adesso - r["last_seen"] > TIMEOUT_RETE_SECONDI
            ]
            for b in bssid_da_rimuovere:
                del reti[b]


            # Si rimuovono i dispositivi non piu' visti da TIMEOUT_DISPOSITIVO_SECONDI
            mac_da_rimuovere = [
                m for m, d in dispositivi.items()
                if adesso - d["last_seen"] > TIMEOUT_DISPOSITIVO_SECONDI
            ]
            for m in mac_da_rimuovere:
                del dispositivi[m]



            # Ristampa la tabella ogni INTERVALLO_STAMPA_SECONDI
            if adesso - ultima_stampa >= INTERVALLO_STAMPA_SECONDI:
                risultati_twin = rileva_evil_twin(reti)

                stampa_tabella(reti)
                stampa_evil_twin(risultati_twin)
                stampa_dispositivi(dispositivi)

                # Notifica Telegram per ogni possibile evil twin
                for r in risultati_twin:
                    if r["verdetto"].startswith("ALLARME"):
                        notify_evil_twin(r["ssid"], r["verdetto"])

                ultima_stampa = adesso

    except KeyboardInterrupt:
        print("\n\nInterrotto dall'utente. Chiusura in corso...")
    finally:
        ser.close()


if __name__ == "__main__":
    main()