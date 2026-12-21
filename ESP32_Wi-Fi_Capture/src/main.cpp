#include <Arduino.h>
#include "esp_wifi.h"
#include "esp_event.h"
#include "nvs_flash.h"

/*  Canale fisso della rete di test (Rete_Bucabile_Vecchia usa il 
    canale 6, come impostato nel firmware dell'ESP8266). 
    A differenza dello scanner, qui non si fa channel hopping: occorre 
    rimanere fissi sul canale della rete da osservare.
*/
#define CANALE_FISSO 6

// La "firma" che identifica un pacchetto dello scambio a 4 vie (EAPOL).
static const uint8_t FIRMA_EAPOL[] = {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E};


/*  BSSID della rete di test, per riconoscere il suo Beacon tra tutti quelli
    nell'aria (altrimenti cattureremmo beacon di reti reali vicine per sbaglio).
    Aggiornare questi 6 byte con il BSSID esatto della rete da attaccare.
    Questo valore va tenuto sincronizzato a mano con il MAC impostato
    nel firmware ESP8266 (array reti_demo[], campo .mac dell'indice 1).
*/
static const uint8_t BSSID_BERSAGLIO[] = {0x02, 0xAA, 0xAA, 0x00, 0x00, 0x02};


static uint32_t pacchetti_eapol_trovati = 0;

/*  Flag che garantisce di catturare un SOLO Beacon della rete bersaglio:
    essendo un Beacon sempre identico a se stesso (stesso SSID, stessa
    cifratura dichiarata) ad ogni trasmissione, catturarne più di uno non
    aggiungerebbe informazione utile 
*/
static bool beacon_gia_catturato = false; 


/*  Converte il pacchetto in una stringa esadecimale (due cifre per byte, con
    zero-padding) e la invia via seriale con prefisso "EAPOL:", così lo script
    Python può riconoscerla e ricostruire i byte originali con bytes.fromhex().
*/
void stampa_hex(uint8_t *dati, int len) {
  Serial.print("EAPOL:");
  for (int i = 0; i < len; i++) {
    if (dati[i] < 0x10) Serial.print('0');
    Serial.print(dati[i], HEX);
  }
  Serial.println();
}



/*  Cerca la firma EAPOL dentro un pacchetto; restituisce true se trovata.
    Si scansiona l'intero payload byte per byte, cercando una corrispondenza
    esatta della sequenza di 8 byte di FIRMA_EAPOL a partire da ogni
    possibile posizione di inizio (ricerca di sottosequenza "a forza bruta").
*/
bool contiene_eapol(uint8_t *payload, int len) {
  int firma_len = sizeof(FIRMA_EAPOL);
  for (int i = 0; i <= len - firma_len; i++) {
    // Il limite "len - firma_len" evita di leggere oltre la fine del buffer.
    if (memcmp(&payload[i], FIRMA_EAPOL, firma_len) == 0) {
      return true;
    }
  }
  return false;
}


/*  Calcola la vera lunghezza del Beacon scorrendo i suoi tag,
    invece di fidarsi del campo "len" fornito dall'hardware: l'SDK a volte
    riporta qualche byte di padding in eccesso oltre la fine logica del frame,
    che farebbe apparire il pacchetto come "malformato" quando poi viene
    aperto con Wireshark (un tag fantasma letto oltre la fine reale).
    Restituisce la posizione subito dopo l'ultimo tag valido.
*/
int calcola_lunghezza_vera_beacon(uint8_t *payload, int len) {
  int pos = 36; // subito dopo la parte fissa del Beacon
  while (pos + 2 <= len) {
    uint8_t tag_len = payload[pos + 1];
    // Se il tag dichiarato sforerebbe la lunghezza disponibile, ci si
    // ferma qui: non è un tag valido, quindi pos è già la vera fine.
    if (pos + 2 + tag_len > len) break;
    pos += 2 + tag_len; // passa al tag successivo
  }
  return pos; // lunghezza "vera" del Beacon, tag inclusi
}



/*  Callback registrata presso lo stack Wi-Fi: viene invocata automaticamente ogni
    volta che l'antenna riceve un pacchetto sul canale in ascolto (IRAM_ATTR la
    colloca in memoria veloce, requisito per le callback Wi-Fi su ESP32). Gestisce
    due casi distinti: 
    1. i pacchetti DATA che contengono la firma EAPOL vengono inviati via seriale 
    (sono i messaggi del 4-way handshake); 
    2. un singolo Beacon MGMT proveniente dal BSSID bersaglio viene catturato una sola volta, 
    perché serve a dare l'ESSID della rete a hcxpcapngtool, dato che gli EAPOL da soli non lo riportano.
*/
void IRAM_ATTR promiscuous_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  // Cast da puntatore generico void* alla struct tipizzata dell'SDK che rappresenta un pacchetto catturato in modalità promiscua.
  wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;

  // Puntatore ai byte grezzi del pacchetto su cui operano i controlli successivi
  uint8_t *payload = pkt->payload;

  /*  Lunghezza effettiva del pacchetto , fornita direttamente dall'hardware radio 
      insieme agli altri metadati di ricezione contenuti in rx_ctrl (come RSSI)
  */
  int len = pkt->rx_ctrl.sig_len;


  // Caso 1: pacchetti EAPOL
  if (type == WIFI_PKT_DATA && len >= 40) {
    if (contiene_eapol(payload, len)) {
      pacchetti_eapol_trovati++;
      stampa_hex(payload, len);
    }
    return;
  }

  // Caso 2: Beacon frame della rete bersaglio 
  if (type == WIFI_PKT_MGMT && !beacon_gia_catturato && len >= 36 && payload[0] == 0x80) {
    // Il BSSID in un Beacon si trova sempre agli stessi byte 16-21
    if (memcmp(&payload[16], BSSID_BERSAGLIO, 6) == 0) {
      beacon_gia_catturato = true;
      
      int len_vero = calcola_lunghezza_vera_beacon(payload, len);
      stampa_hex(payload, len_vero);
    }
  }
}



// Inizializzazione eseguita una sola volta all'avvio dell'ESP32, prima di entrare nel loop principale.
void setup() {
  Serial.begin(115200);
  delay(1000);
  Serial.println();
  Serial.println("=== ESP32 - Cattura handshake (EAPOL) ===");
  Serial.printf("In ascolto fisso sul canale %d...\n", CANALE_FISSO);
  Serial.println("Collegatevi ora con il client al vostro AP di test.");
  Serial.println();

  /*  Inizializzazione dello stack Wi-Fi in modalità promiscua che richiede tre passaggi:
      1. inizializzare la memoria Non-Volatile (NVS) per lo storage di configurazioni persistenti (necessario allo stack Wi-Fi);
      2. inizializzare lo stack di rete sottostante per poter usare l'interfaccia Wi-Fi anche senza mai stabilire una connessione;
      3. creare il loop di gestione degli eventi necessario allo stack Wi-Fi (come "scansione completata", "disconnessione").
  */
  nvs_flash_init();
  esp_netif_init();
  esp_event_loop_create_default();


  /*  Configurazione e avvio del driver Wi-Fi in modalità Stazione: serve solo ad
      accendere la radio, senza mai connettersi a nessuna rete.
  */
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();


  /*  Registrazione della callback promiscuous_rx_cb() presso lo stack Wi-Fi, 
      attivazione della modalità promiscua e fissaggio del canale di ascolto.
  */
  esp_wifi_set_promiscuous_rx_cb(&promiscuous_rx_cb);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(CANALE_FISSO, WIFI_SECOND_CHAN_NONE);
}



/*  Questa funzione non effettua la cattura vera e propria, che avviene in modo asincrono dentro
    promiscuous_rx_cb() non appena arriva un pacchetto: qui ci si limita a
    stampare ogni 5 secondi un report di quanti pacchetti EAPOL sono stati
    individuati finora (un handshake completo ne genera tipicamente 4).
*/
void loop() {
  static unsigned long ultimo_report = 0;
  if (millis() - ultimo_report > 5000) {
    Serial.printf("[report] pacchetti EAPOL catturati finora: %u\n", pacchetti_eapol_trovati);
    ultimo_report = millis();
  }
}