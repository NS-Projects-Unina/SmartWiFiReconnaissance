#include <Arduino.h>
#include <ESP8266WiFi.h>
#include <string.h>


/*  Include l'header C dell'SDK Espressif a basso livello: contiene le funzioni
    come wifi_set_macaddr() e wifi_softap_set_config_current(), che NON fanno
    parte del wrapper Arduino standard ma servono per il controllo granulare
    di MAC address e modalità di cifratura richiesto dal progetto. 
*/
extern "C" {
  #include "user_interface.h"  // serve per poter cambiare il MAC address del softAP
}


/*  Configurazione delle 3 reti "finte" da mostrare a rotazione
    Struct che descrive una singola rete simulata: tutti i parametri che
    servono a wifi_softap_set_config_current() per configurare l'AP, più
    il MAC "finto" assegnato tramite wifi_set_macaddr().
*/
struct RetePerDemo {
  const char *ssid;
  const char *password;   // nullptr = rete aperta (nessuna password)
  AUTH_MODE auth_mode;    // modalità di cifratura da forzare (tipo definito nell'SDK ESP8266)
  bool hidden;
  uint8_t mac[6];         // MAC "finto" per farla sembrare un dispositivo distinto
};


RetePerDemo reti_demo[] = {
  { "Rete_Bucabile_Open",     nullptr,      AUTH_OPEN,     false, {0x02, 0xAA, 0xAA, 0x00, 0x00, 0x01} },
  { "Rete_Bucabile_Vecchia",  "demo12345",  AUTH_WPA_PSK,  false, {0x02, 0xAA, 0xAA, 0x00, 0x00, 0x02} },
  { "Rete_Bucabile_Nascosta", "demo12345",  AUTH_WPA2_PSK, true,  {0x02, 0xAA, 0xAA, 0x00, 0x00, 0x03} },
  /* EVIL TWIN DI TEST */
  { "Rete_Bucabile_Vecchia",  nullptr,      AUTH_OPEN,     false, {0x06, 0xBB, 0xBB, 0x00, 0x00, 0x04} },
};


/*  Calcola il numero di elementi dell'array a tempo di compilazione, dividendo
    la dimensione totale in byte per la dimensione di un singolo elemento.*/
const int NUM_RETI = sizeof(reti_demo) / sizeof(reti_demo[0]);

const unsigned long INTERVALLO_ROTAZIONE_MS = 15000; // 15 secondi tra una rete e l'altra



/*  SCENARIO DEDICATO: test Evil Twin vs Multi-AP legittimo.
    Attivabile separatamente dallo scenario di scoring, per non mescolare
    i due test.
*/
RetePerDemo reti_evil_twin_test[] = {
  { "Rete_Universita_Test", "infra-sicura-01", AUTH_WPA2_PSK, false, {0x02, 0xCC, 0xCC, 0x00, 0x00, 0x01} },
  { "Rete_Universita_Test", "infra-sicura-01", AUTH_WPA2_PSK, false, {0x02, 0xCC, 0xCC, 0x00, 0x00, 0x02} },
  { "Rete_Universita_Test", nullptr, AUTH_OPEN, false, {0x06, 0xDD, 0xDD, 0x00, 0x00, 0x01} },
};


const int NUM_RETI_EVIL_TWIN_TEST = sizeof(reti_evil_twin_test) / sizeof(reti_evil_twin_test[0]);

/*  Rotazione piu' veloce di quella normale: con un timeout lato backend di
    30 secondi, un giro di 3 reti a 8 secondi l'una (24s totali) garantisce
    che tutte e 3 compaiano ancora attive insieme in tabella, cosi da poter 
    osservare il raggruppamento per SSID con tutti i BSSID presenti insieme.
*/
const unsigned long INTERVALLO_EVIL_TWIN_MS = 8000;



/*  MODALITA' FISSA: impostare a true per tenere sempre attiva una sola rete
    (serve per la fase di attacco/cracking, dove ci vuole un bersaglio stabile
    a cui un client possa connettersi davvero). Con false torna la rotazione
    normale usata per la demo dello scoring.
*/
const bool MODALITA_FISSA = false;
const int INDICE_RETE_FISSA = 1; // 1 = Rete_Bucabile_Vecchia (WPA1)


/*  Attivare questa modalita' per il test Evil Twin / Multi-AP: ha priorita'
    su MODALITA_FISSA (se entrambe true, vince questa). Con true, l'ESP8266
    ruota tra le reti di reti_evil_twin_test[] invece che tra quelle normali.
*/
const bool MODALITA_TEST_EVIL_TWIN = false;


/*  Indice della rete attualmente attiva all'interno dell'array in uso
    (reti_demo oppure reti_evil_twin_test, a seconda della modalità).
*/
int indice_corrente = 0;

/*  Timestamp (da millis()) dell'ultimo cambio di rete, usato per calcolare
    quando è trascorso l'intervallo di rotazione.
*/
unsigned long ultimo_cambio = 0;




/*  Attiva una specifica configurazione di rete finta.
    Si utilizza direttamente la struct SDK "softap_config" invece del wrapper
    WiFi.softAP() di Arduino: il wrapper, se passata una password,
    decide da solo di attivare WPA1+WPA2 insieme, mentre serve poter
    scegliere con precisione "solo WPA1" oppure "solo WPA2" per differenziare
    davvero i tre livelli di rischio della demo.
*/
void attiva_rete(int indice, bool usa_scenario_evil_twin = false) {
  
  RetePerDemo &r = usa_scenario_evil_twin ? reti_evil_twin_test[indice] : reti_demo[indice];

  /*  Si spegne completamente l'interfaccia AP prima di cambiare il MAC:
      l'SDK richiede che l'interfaccia non sia attiva, altrimenti
      wifi_set_macaddr fallisce silenziosamente (nessun errore, ma il
      MAC non viene cambiato davvero).
  */

  // Fermare il server DHCP interno del softAP, altrimenti non si riesce a cambiare il MAC
  wifi_softap_dhcps_stop();
  // Disconnettere e disattivare completamente il softAP 
  WiFi.softAPdisconnect(true);
  // Spegnere del tutto l'interfaccia WiFi (necessario per cambiare il MAC)
  WiFi.mode(WIFI_OFF);

  delay(200);
  // Riaccendere il Wi-Fi in modalità AP, cosi da poter riattivare subito dopo il softAP con la nuova configurazione
  WiFi.mode(WIFI_AP);
  delay(100);


 /* Assegnazione del MAC "finto": fa sembrare questa rete un dispositivo fisico distinto rispetto alle 
    altre due, agli occhi dello scanner ESP32. 
    wifi_set_macaddr restituisce un bool: true se il cambio è riuscito.
 */
  bool mac_ok = wifi_set_macaddr(SOFTAP_IF, const_cast<uint8*>(r.mac));
  if (!mac_ok) {
    Serial.println("[ATTENZIONE] Cambio MAC fallito per questa rete.");
  }

  /*  Il successivo blocco costruisce e applica la configurazione dell'Access Point corrente: azzera la 
      struct softap_config (nativa dell'SDK Espressif) per partire da uno stato pulito, poi la popola con SSID, canale (fisso a 6), 
      visibilità (SSID nascosto o no), numero massimo di client, intervallo dei Beacon e modalità di cifratura; 
      imposta la password solo se la rete non è aperta; infine applica questa configurazione all'interfaccia AP 
      con wifi_softap_set_config_current() e riattiva il DHCP così che un client possa ottenere un 
      indirizzo IP e connettersi davvero alla rete appena attivata.
  */
  struct softap_config config;
  memset(&config, 0, sizeof(config));

  strcpy((char *)config.ssid, r.ssid);
  config.ssid_len = strlen(r.ssid);
  config.channel = 6;
  config.ssid_hidden = r.hidden ? 1 : 0;
  config.max_connection = 4;
  config.beacon_interval = 100;
  config.authmode = r.auth_mode;


  if (r.auth_mode == AUTH_OPEN) {
    /*  Rete aperta: nessuna password, si azzera esplicitamente il primo
        byte del buffer password per sicurezza (stringa vuota).
    */
    config.password[0] = '\0';
  } else {
    strcpy((char *)config.password, r.password);
  }


  wifi_softap_set_config_current(&config);
  wifi_softap_dhcps_start();


  // Stampa a terminale (via seriale)
  Serial.println();
  Serial.print(">>> Rete attiva ora: ");
  Serial.print(r.ssid);
  Serial.print(" | Auth: ");
  Serial.print(r.auth_mode == AUTH_OPEN ? "OPEN" : r.auth_mode == AUTH_WPA_PSK ? "WPA1" : "WPA2");
  Serial.print(" | Hidden: ");
  Serial.println(r.hidden ? "si" : "no");
}



// Funzione di inizializzazione, eseguita una sola volta all'avvio della scheda.
void setup() {
  Serial.begin(115200);
  delay(1000);
  Serial.println();
  Serial.println("=== ESP8266 - Generatore reti finte per demo ===");

  // Imposta il Wi-Fi in modalità softAP (Access Point): modalità base
  WiFi.mode(WIFI_AP);

  /*  Logica di selezione della modalità operativa: l'ordine dei controlli
      riflette la priorità dichiarata nei commenti sopra (Evil Twin > Fissa
      > Rotazione normale).
  */
  if (MODALITA_TEST_EVIL_TWIN) {
    Serial.println("Modalita' TEST EVIL TWIN attiva.");
    Serial.printf("Rotazione ogni %lu secondi tra %d reti (stesso SSID, BSSID diversi).\n", INTERVALLO_EVIL_TWIN_MS / 1000, NUM_RETI_EVIL_TWIN_TEST);
    attiva_rete(0, true);
  } 
  
  else if (MODALITA_FISSA) {
    Serial.println("Modalita' FISSA attiva: nessuna rotazione.");
    attiva_rete(INDICE_RETE_FISSA);
  } 
  
  else {
    Serial.printf("Rotazione ogni %lu secondi tra %d reti.\n", INTERVALLO_ROTAZIONE_MS / 1000, NUM_RETI);
    attiva_rete(0);
  }
  ultimo_cambio = millis();
}




void loop() {
  /*  Dentro il loop() principale, il ramo relativo alla modalità Evil Twin: se il flag MODALITA_TEST_EVIL_TWIN 
    è attivo, controlla quanto tempo è passato dall'ultimo cambio di rete tramite millis(), e se sono trascorsi 
    almeno 8 secondi (INTERVALLO_EVIL_TWIN_MS) passa alla rete successiva dell'array dedicato reti_evil_twin_test[], 
    calcolando l'indice in modo circolare con l'operatore modulo così che, superata l'ultima rete, si ricominci dalla prima; 
    subito dopo aggiorna il timestamp ultimo_cambio per far ripartire il conteggio verso il prossimo cambio. 
    Il return finale fa sì che, quando questa modalità è attiva, nessun'altra logica del loop() (modalità fissa o rotazione normale) 
    venga mai eseguita in quella stessa iterazione.
  */
  if (MODALITA_TEST_EVIL_TWIN) {
    if (millis() - ultimo_cambio >= INTERVALLO_EVIL_TWIN_MS) {
      indice_corrente = (indice_corrente + 1) % NUM_RETI_EVIL_TWIN_TEST;
      attiva_rete(indice_corrente, true);
      ultimo_cambio = millis();
    }
    return;
  }

  
  if (MODALITA_FISSA) {
    return; // non facciamo nulla: la rete resta sempre quella impostata
  }

  if (millis() - ultimo_cambio >= INTERVALLO_ROTAZIONE_MS) {
    indice_corrente = (indice_corrente + 1) % NUM_RETI;
    attiva_rete(indice_corrente);
    ultimo_cambio = millis();
  }
}