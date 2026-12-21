import serial
import sys
import traceback
from scapy.all import Dot11, wrpcap

#Porta seriale e baud rate devono corrispondere a quelli configurati in ESP32_Wi-Fi_Capture
PORTA_SERIALE = "COM7"
BAUD_RATE = 115200

NOME_FILE_OUTPUT = "handshake_catturato.cap"






def main():
    print("--- Script avviato ---")
    print(f"Provo ad aprire la porta: {PORTA_SERIALE}")

    # Tenta di aprire la connessione seriale; timeout=2 fa sì che non si resti bloccati 
    # per sempre se per 2 secondi non arriva nulla, restituendo invece una riga vuota.
    try:
        ser = serial.Serial(PORTA_SERIALE, BAUD_RATE, timeout=2)
    except serial.SerialException as e:
        # Errore tipico: porta occupata da un altro programma (ad esempio monitor
        # seriale di PlatformIO ancora aperto) o nome porta sbagliato.
        print(f"Errore nell'apertura della porta seriale: {e}")
        print("Controllate che:")
        print("  1. Il monitor seriale di PlatformIO sia CHIUSO")
        print("  2. Non ci sia un'altra istanza di questo script gia' in esecuzione")
        print("  3. PORTA_SERIALE sia corretta per il vostro sistema")
        sys.exit(1)


    print(f"Connesso a {PORTA_SERIALE}.")
    print("In attesa di pacchetti EAPOL...")
    print("Ricollegate ora il client (telefono) alla rete di test, se non l'avete gia' fatto.")
    print("Premete Ctrl+C quando avete raccolto l'handshake per salvare il file.\n")


    # Lista che accumula via via tutti i pacchetti Scapy ricostruiti con
    # successo, finché l'utente non interrompe lo script con Ctrl+C.
    pacchetti_raccolti = []


    try:
        # Ciclo infinito che legge le righe dalla seriale finchè non arriva Ctrl+C
        while True:
            # Legge una riga dalla seriale, la decodifica da bytes a stringa UTF-8, 
            # errors="ignore" scarta eventuali byte non validi invece di far
            # crashare lo script e infine rimuove spazi/a capo superflui.
            riga = ser.readline().decode("utf-8", errors="ignore").strip()


            if not riga:
                continue


            if riga.startswith("EAPOL:"):
                # Rimuove il prefisso "EAPOL:", lo stesso scritto dal firmware in stampa_hex()), 
                # lasciando solo la stringa esadecimale pura.
                hex_string = riga[len("EAPOL:"):]


                try:
                    # Riconverte la stringa esadecimale nei byte originali del pacchetto.
                    dati_grezzi = bytes.fromhex(hex_string)
                except ValueError:
                    # Riga corrotta/incompleta da scartare: succede se la seriale perde un carattere durante la
                    # trasmissione, lasciando un numero dispari di cifre o caratteri non esadecimali.
                    print("  [scartato] riga esadecimale non valida")
                    continue


        

                try:
                    pacchetto = Dot11(dati_grezzi)
                    
                    # Verifica di integrità aggiuntiva: se Scapy non riesce a "spiegare" tutti
                    # i byte con i layer riconosciuti, la lunghezza ricostruita differisce
                    # da quella originale -> probabile perdita di byte durante la seriale.
                    if len(bytes(pacchetto)) != len(dati_grezzi):
                        print("  [scartato] lunghezza incoerente, pacchetto probabilmente corrotto")
                        continue
                    
                    pacchetti_raccolti.append(pacchetto)
                    print(f"  [{len(pacchetti_raccolti)}] pacchetto EAPOL ricevuto e salvato in memoria")
                
                except Exception as e:
                    print(f"  [scartato] errore nel parsing del pacchetto: {e}")
                    continue

            else:
                # Altre righe vengono ignorate.
                continue

    except KeyboardInterrupt:
        # L'utente ha premuto Ctrl+C: è il segnale che l'handshake è stato catturato e si può procedere al salvataggio su file.
        print(f"\n\nInterrotto dall'utente.")
        
        if pacchetti_raccolti:
            # wrpcap scrive l'intera lista di pacchetti Scapy in un file nel formato standard .cap, leggibile da Wireshark, aircrack-ng, ecc.
            wrpcap(NOME_FILE_OUTPUT, pacchetti_raccolti)
            print(f"Salvati {len(pacchetti_raccolti)} pacchetti in '{NOME_FILE_OUTPUT}'")
        
        else:
            print("Nessun pacchetto EAPOL ricevuto, nessun file creato.")
    
    finally:
        ser.close()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("\n--- ERRORE IMPREVISTO ---")
        traceback.print_exc()

    input("\n\nPremi INVIO per chiudere questa finestra...")