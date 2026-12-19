#include <Arduino.h>
#include "esp_wifi.h"
#include "esp_event.h"
#include "nvs_flash.h"



// Configurazione channel hopping 
#define CHANNEL_MIN 1
#define CHANNEL_MAX 13
#define CHANNEL_HOP_INTERVAL_MS 300



static uint8_t current_channel = CHANNEL_MIN;

// Timestamp dell'ultimo cambio canale, per calcolare quando è trascorso l'intervallo di hopping.
static unsigned long last_hop_time = 0;


// Contatore pacchetti (anche quelli poi scartati), usato solo per il report periodico di diagnostica
static uint32_t packet_count = 0;
static unsigned long last_report_time = 0;





// Callback invocata automaticamente per ogni pacchetto 802.11 catturato mentre il promiscuous mode è attivo.
void gestisci_probe_request(uint8_t *payload, int len, int8_t rssi) {
  // Struttura di un Probe Request:
  // [0-1]   Frame Control (0x40 per i Probe Request)
  // [2-3]   Duration
  // [4-9]   Receiver Address (di solito broadcast: FF:FF:FF:FF:FF:FF)
  // [10-15] Source Address -- QUESTO è il MAC del dispositivo che cerchiamo
  // [16-21] BSSID (broadcast, non interessante qui)
  // [22-23] Sequence Control
  // [24...] tag parameters (SSID cercato, poi altri tag)
  
  
  /*  Controllo minimo di lunghezza: senza almeno 24 byte non c'è nemmeno
      l'header completo, quindi non si può leggere in sicurezza il Source Address.
  */
  if (len < 24) {
    return;
  }

  /*  Il Source Address (byte 10-15) è il MAC del dispositivo client che ha
      inviato il probe, non quello dell'eventuale AP cercato.
  */
  uint8_t *mac_dispositivo = &payload[10];


  // Rilevamento MAC "randomizzato" (locally administered)
  bool mac_randomizzato = (mac_dispositivo[0] & 0x02) != 0;

  // Formattazione del MAC come stringa leggibile all'interno del buffer mac_str.
  char mac_str[18];
  snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X", mac_dispositivo[0], mac_dispositivo[1], mac_dispositivo[2], mac_dispositivo[3], mac_dispositivo[4], mac_dispositivo[5]);


  /*  Formato JSON diverso da quello delle reti, cosi' il backend sa
      distinguere subito una rete da un dispositivo.
      Il campo "tipo":"device" è la chiave che analyzer.py/recon_engine.py
      userà per smistare questa riga nella tabella dei dispositivi invece
      che in quella delle reti.
  */
  Serial.printf(
    "{\"tipo\":\"device\",\"mac\":\"%s\",\"randomizzato\":%s,\"rssi\":%d,\"channel\":%d}\n", mac_str, mac_randomizzato ? "true" : "false", rssi, current_channel);
}




/*  Callback registrata presso lo stack Wi-Fi: richiamata automaticamente ad
    ogni pacchetto ricevuto mentre il promiscuous mode è attivo.
*/
void IRAM_ATTR promiscuous_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  packet_count++;

  // Si considerano solo i pacchetti di tipo "management" (Beacon e Probe), scartando subito quelli di tipo dati/controllo
  if (type != WIFI_PKT_MGMT) {
    return;
  }


  wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  uint8_t *payload = pkt->payload;
  int len = pkt->rx_ctrl.sig_len;


  // Smistamento in base al tipo di frame 
  // Se è un Probe Request, viene delegato il suo trattamento alla funzione dedicata e termina qui.
  if (len >= 24 && payload[0] == 0x40) {
    gestisci_probe_request(payload, len, pkt->rx_ctrl.rssi);
    return;
  }

  // Se non è nè un Probe Request nè un Beacon di lunfhezza sufficiente, si esce subito.
  if (len < 36 || payload[0] != 0x80) {
    return; 
  }

  // Se è un Beacon Frame, si procede a leggere i tag successivi all'header per estrarre SSID, BSSID, canale e cifratura.
  uint8_t ssid_tag = payload[36];
  uint8_t ssid_len = payload[37];

  // Controllo in caso di tag inatteso o lunghezza fuori range: si scarta per sicurezza
  if (ssid_tag != 0 || ssid_len > 32 || (38 + ssid_len) > len) {
    return; 
  }

  // Gestione effettiva del Beacon Frame
  char ssid[33] = {0}; // 32 caratteri max + terminatore
  memcpy(ssid, &payload[38], ssid_len);

  // Gestione SSID vuoto o nullo (alcuni AP lo dichiarano così per nascondere il nome): in questo caso va trattato come SSID nascosto.
  bool ssid_e_tutta_nulla = true;
  for (int i = 0; i < ssid_len; i++) {
    if (ssid[i] != 0x00) {
      ssid_e_tutta_nulla = false;
      break;
    }
  }

  if (ssid_len > 0 && ssid_e_tutta_nulla) {
    ssid_len = 0; // si tratta come se fosse vuota, così scatta il ramo "hidden"
  }


  // RSSI (potenza del segnale) è disponibile direttamente nei metadati
  int8_t rssi = pkt->rx_ctrl.rssi;


  // Acquisizione BSSID: l'indirizzo MAC dell'AP, sempre agli stessi 6 byte
  uint8_t *bssid = &payload[16];


  /*  Capability Info (offset 34-35): serve il bit "Privacy" .
      Il campo è a 16 bit, letto come little-endian (byte basso prima): payload[34] è la parte bassa, 
      payload[35] va shiftato a sinistra di 8 bit per diventare la parte alta.
  */
  uint16_t capability = payload[34] | (payload[35] << 8);

  /*  La maschera 0x0010 isola il bit 4, il bit "Privacy": se acceso, la rete
      richiede una qualche forma di cifratura.
  */
  bool privacy_bit = capability & 0x0010; 


  // Scansione dei tag successivi all'SSID per capire la cifratura 
  bool found_rsn = false;   // tag 48
  bool found_wpa1 = false;  // tag 221 con OUI 00:50:F2 e type 1


  // Flag per gli AKM (Authentication and Key Management) trovati
  bool akm_psk = false;         // type 2: WPA2-Personal (password condivisa)
  bool akm_enterprise = false;  // type 1 o 5: 802.1X (server RADIUS esterno)
  bool akm_sae = false;         // type 8: SAE, lo scambio chiavi di WPA3-Personal
  
  uint8_t ap_channel = current_channel; // fallback al canale di ascolto se tag 3 assente
  bool found_ds_channel = false;


  // Si continua la lettura subito dopo il tag SSID.
  int pos = 38 + ssid_len; 
  while (pos + 2 <= len) {
    uint8_t tag_num = payload[pos];
    uint8_t tag_len = payload[pos + 1];
    if (pos + 2 + tag_len > len) break; // tag troncato, ci fermiamo



    /*  Dentro il Tag 48 (RSN) si vuole arrivare alla lista degli AKM Suite, cioè i
        metodi di autenticazione dichiarati dall'AP, ma questa lista non è a una
        posizione fissa: prima ci sono dei campi di lunghezza nota (Version, Group
        Cipher Suite) e poi un elenco di Pairwise Cipher di lunghezza variabile, il
        cui conteggio (pairwise_count) va letto a runtime per sapere di quanti byte
        saltare avanti. Solo dopo aver superato anche questo elenco si trova il
        campo che indica quanti AKM Suite seguono (akm_count), e finalmente gli
        AKM stessi, 4 byte ciascuno. 
    */
    if (tag_num == 48) {
      found_rsn = true;

      // Struttura del tag RSN (dati che iniziano subito dopo [tag][len]):
      // [0-1]   Version (2 byte, sempre 0x01 0x00, la ignoriamo)
      // [2-5]   Group Cipher Suite (4 byte, la ignoriamo)
      // [6-7]   Pairwise Cipher Suite Count (2 byte, quante voci seguono)
      // [8...]  Pairwise Cipher Suites (4 byte ciascuna)
      // [...]   AKM Suite Count (2 byte)
      // [...]   AKM Suites (4 byte ciascuna: 3 byte OUI + 1 byte "type")
      
      int rsn_start = pos + 2; // inizio dei dati del tag RSN
      if (tag_len >= 8) {
        int offset = rsn_start + 6; // si salta version + group cipher
        uint16_t pairwise_count = payload[offset] | (payload[offset + 1] << 8);
        offset += 2 + (pairwise_count * 4); // si salta la lista dei pairwise cipher

        /*  Controllo di sicurezza: l'offset calcolato deve restare dentro
            ai limiti del tag RSN e del pacchetto, altrimenti un pacchetto
            malformato ci farebbe leggere byte a caso.
        */
        if (offset + 2 <= rsn_start + tag_len && offset + 2 <= len) {
          uint16_t akm_count = payload[offset] | (payload[offset + 1] << 8);
          offset += 2;

          for (int i = 0; i < akm_count; i++) {
            if (offset + 4 > rsn_start + tag_len || offset + 4 > len) break;

            uint8_t *akm = &payload[offset];
            // L'OUI standard per questi AKM e' sempre 00:0F:AC
            if (akm[0] == 0x00 && akm[1] == 0x0F && akm[2] == 0xAC) {
              uint8_t akm_type = akm[3];
              if (akm_type == 2) akm_psk = true;
              else if (akm_type == 1 || akm_type == 5) akm_enterprise = true;
              else if (akm_type == 8) akm_sae = true;
            }
            offset += 4;
          }
        }
      }

    } 
    
    else if (tag_num == 3 && tag_len == 1) {
      /*  Tag 3 = DS Parameter Set: contiene il canale reale configurato sull'AP
          (evita che beacon captati per bleed-over sui canali adiacenti riportino
          il canale sbagliato di channel hopping).
      */
      uint8_t ch = payload[pos + 2];
      if (ch >= 1 && ch <= 13) {
        ap_channel = ch;
        found_ds_channel = true;
      }

    } 
    
    else if (tag_num == 221 && tag_len >= 4) {
      /*  Tag 221 vendor-specific: per essere interpretato serve verificare
          insieme OUI e "type" (cfr. par. 3.4.1), mai la sola presenza del tag.
      */
      uint8_t *oui = &payload[pos + 2];

      if (oui[0] == 0x00 && oui[1] == 0x50 && oui[2] == 0xF2 && oui[3] == 0x01) {
        found_wpa1 = true;
      }
    }

    pos += 2 + tag_len; // si passa al tag successivo
  }


  /*  Se il Beacon dichiara il proprio canale reale (Tag 3) e siamo sintonizzati
      su un canale adiacente (bleed-over), scartiamo il pacchetto: verra'
      catturato sul canale giusto con RSSI pulito e senza sbalzi sul radar.
  */
  if (found_ds_channel && ap_channel != current_channel) {
    return;
  }


  // Si risale all'etichetta di cifratura da mostrare.
  const char *auth;
  if (!privacy_bit) {
    auth = "OPEN";
  } 
  else if (found_rsn) {
    if (akm_enterprise) {
      auth = "WPA2-ENTERPRISE";
    } 
    else if (akm_sae && akm_psk) {
      auth = "WPA2-WPA3-TRANSITION";
    } 
    else if (akm_sae) {
      auth = "WPA3-PERSONAL";
    } 
    else if (akm_psk) {
      auth = "WPA2-PERSONAL";
    } 
    else {
      auth = "WPA2/WPA3"; // RSN presente ma AKM non riconosciuto/non letto
    }
  } 
  else if (found_wpa1) {
    auth = "WPA1";
  } 
  else {
    auth = "WEP";
  }


  // Formattazione del BSSID come stringa leggibile.
  char bssid_str[18];
  snprintf(bssid_str, sizeof(bssid_str), "%02X:%02X:%02X:%02X:%02X:%02X", bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);

  /*   Output in formato JSON: due rami distinti a seconda che l'SSID sia nascosto o meno, per evitare
      di stampare un SSID vuoto o pieno di byte nulli nel JSON: in quel caso
      si usa esplicitamente la stringa "<hidden>".
  */
  if (ssid_len == 0) {
    Serial.printf(
      "{\"ssid\":\"<hidden>\",\"bssid\":\"%s\",\"channel\":%d,\"rssi\":%d,\"auth\":\"%s\"}\n", bssid_str, ap_channel, rssi, auth);
  } 
  else {
    Serial.printf(
      "{\"ssid\":\"%s\",\"bssid\":\"%s\",\"channel\":%d,\"rssi\":%d,\"auth\":\"%s\"}\n", ssid, bssid_str, ap_channel, rssi, auth);
  }
}




// Cambia canale Wi-Fi (1-13), richiamata dal loop principale
void hop_channel() {
  current_channel++;
  if (current_channel > CHANNEL_MAX) {
    current_channel = CHANNEL_MIN;
  }
  esp_wifi_set_channel(current_channel, WIFI_SECOND_CHAN_NONE);
}



/*  Inizializzazione eseguita una sola volta all'avvio: prepara i
    sottosistemi Wi-Fi, attiva il promiscuous mode e avvia il channel hopping.
*/
void setup() {
  Serial.begin(115200);
  delay(1000); // piccolo margine per dare tempo al monitor seriale di agganciarsi
  Serial.println();
  Serial.println("=== Avvio Wi-Fi Recon - Giorno 1: test cattura ===");

  // L'inizializzazione NVS è richiesta dallo stack Wi-Fi di ESP-IDF.
  esp_err_t ret = nvs_flash_init();
  if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    nvs_flash_erase();
    ret = nvs_flash_init();
  }

  // Inizializzazione minima dello stack di rete/eventi, richiesta anche se non ci si connette a nessuna rete.
  esp_netif_init();
  esp_event_loop_create_default();

  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);

  // Modalità STA ma senza connettersi a nulla: serve solo per poter attivare il promiscuous mode
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();

  // Registrazione della callback che riceverà ogni pacchetto catturato
  esp_wifi_set_promiscuous_rx_cb(&promiscuous_rx_cb);

  // Attivazione del promiscuous mode
  esp_wifi_set_promiscuous(true);

  // Impostazione del canale di partenza
  esp_wifi_set_channel(current_channel, WIFI_SECOND_CHAN_NONE);

  
  Serial.println("Promiscuous mode attivo. Inizio scansione canali 1-13...");
  Serial.println();

  last_hop_time = millis();
  last_report_time = millis();
}




void loop() {
  unsigned long now = millis();

  // Channel hopping: cambiamo canale ogni CHANNEL_HOP_INTERVAL_MS
  if (now - last_hop_time >= CHANNEL_HOP_INTERVAL_MS) {
    hop_channel();
    last_hop_time = now;
  }

  /*  Report periodico (ogni 5 secondi): quanti pacchetti totali catturati
      nell'intervallo, solo come controllo che la cattura sia ancora attiva.
  */
  if (now - last_report_time >= 5000) {
    Serial.printf("--- pacchetti totali (ultimi 5s): %u ---\n", packet_count);
    packet_count = 0;
    last_report_time = now;
  }
}