from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from typing import Any, Dict, List, Optional

import serial
import serial.tools.list_ports
from mac_vendor_lookup import MacLookup, VendorNotFoundError



# Costanti allineate con analizer.py 
DEFAULT_SERIAL_PORT = "COM7"
DEFAULT_BAUD_RATE = 115200
TIMEOUT_RETE_SECONDI = 30
TIMEOUT_DISPOSITIVO_SECONDI = 60
RSSI_STORIA_MAX = 20  # fino a 20 campioni per il grafico sparkline (la media usa gli ultimi 5)
RSSI_MEDIA_FINESTRA = 5
MAX_EVENT_LOG = 80


PUNTEGGIO_BASE: Dict[str, int] = {
    "OPEN": 10,
    "WEP": 9,
    "WPA1": 7,
    "WPA2-PERSONAL": 3,
    "WPA2-ENTERPRISE": 2,
    "WPA2-WPA3-TRANSITION": 2,
    "WPA3-PERSONAL": 1,
    "WPA2/WPA3": 3,
}




mac_lookup = MacLookup()
# Aggiornamento del database in background, per non bloccare l'avvio in
# attesa della rete (a differenza di analizer.py, che lo fa in modo
# bloccante prima di iniziare l'acquisizione).
threading.Thread(target=mac_lookup.update_vendors, daemon=True).start()

# Cache dei MAC già risolti: evita di richiamare mac_lookup.lookup() più
# volte per lo stesso indirizzo, utile qui perché lo stesso BSSID/MAC può
# ripresentarsi molte volte al secondo durante l'acquisizione continua.
_vendor_cache: Dict[str, str] = {}


# Cerca il produttore reale tramite il registro ufficiale IEEE, con cache.
def identifica_vendor(mac: str) -> str:
    
    norm = mac.upper().strip()
    if norm in _vendor_cache:
        return _vendor_cache[norm]

    try:
        vendor = mac_lookup.lookup(norm)
    except VendorNotFoundError:
        # Prefisso non assegnato a nessun produttore noto (include anche
        # i MAC "locally administered", cioe' randomizzati: per quelli
        # non esiste e non puo' esistere un vero produttore da trovare)
        vendor = "Sconosciuto/Randomizzato"

    _vendor_cache[norm] = vendor
    return vendor




# Wrapper opzionale attorno a telegram_notify.py senza mai causare sys.exit.
class SafeTelegramNotifier:

    def __init__(self) -> None:
        self.enabled = bool(
            os.environ.get("TELEGRAM_TOKEN") and os.environ.get("TELEGRAM_CHAT_ID")
        )
        self._mod = None
        if self.enabled:
            try:
                import telegram_notify  # noqa: WPS433
                self._mod = telegram_notify
            except SystemExit:
                self.enabled = False
            except Exception:
                self.enabled = False


    def notify_critical(self, ssid: str, bssid: str, score: int, auth: str, rssi: int, channel: Any) -> None:
        if self.enabled and self._mod:
            self._mod.notify_critical_network(ssid, bssid, score, auth, rssi, channel)


    def notify_evil_twin(self, ssid: str, verdetto: str) -> None:
        if self.enabled and self._mod:
            self._mod.notify_evil_twin(ssid, verdetto)





def bonus_vicinanza(rssi_medio: float) -> int:
    if rssi_medio > -40:
        return 2
    if rssi_medio > -60:
        return 1
    return 0




# Calcola il punteggio 0-10 identico ad analizer.py e ne espone i fattori.
def calcola_punteggio_dettaglio(rete: Dict[str, Any]) -> Dict[str, Any]:
    base = PUNTEGGIO_BASE.get(rete["auth"], 5)
    storia = rete["rssi_storia"][-RSSI_MEDIA_FINESTRA:]
    rssi_medio = sum(storia) / len(storia) if storia else rete.get("rssi", -80)
    prox = bonus_vicinanza(rssi_medio)
    hidden = 1 if rete["ssid"] == "<hidden>" else 0
    totale = min(base + prox + hidden, 10)


    # A differenza di analizer.py, che restituisce solo il punteggio finale,
    # qui viene restituito anche il "breakdown" dei singoli fattori (base,
    # bonus prossimità, bonus hidden, RSSI medio): serve alla dashboard per
    # mostrare il dettaglio dello score quando si attiva il "Target Lock"
    # su una rete.
    return {
        "score": totale,
        "breakdown": {
            "base": base,
            "proximity": prox,
            "hidden": hidden,
            "rssi_avg": round(rssi_medio, 1),
        },
    }




def fascia_rischio(punteggio: int) -> str:
    if punteggio >= 7:
        return "ALTO"
    if punteggio >= 4:
        return "MEDIO"
    return "BASSO"




# Stabilizza canale e RSSI mostrati sul radar a partire dai campioni recenti
# (canale, rssi): sceglie il canale con più evidenza (più campioni e RSSI più
# alto), ma applica isteresi per restare sul canale precedente se il nuovo non
# è nettamente più forte (+6 dBm), evitando sbalzi dovuti a singoli pacchetti
# di bleed-over; l'RSSI viene poi smussato con una media mobile esponenziale
# (EMA), riducendo il peso dei campioni molto più deboli della media attuale
# (probabile bleed-over attenuato) per evitare che il radar "tremoli".
def _stabilize_channel_and_rssi(
    samples: List[tuple[Any, int]],
    fallback_channel: Any,
    fallback_rssi: int,
    prev_channel: Any = None,
    prev_rssi_radar: Optional[float] = None,
) -> tuple[Any, float]:
    
    by_ch: Dict[int, List[int]] = {}
    for ch, rssi in samples:
        if isinstance(ch, int) and 1 <= ch <= 13:
            by_ch.setdefault(ch, []).append(rssi)

    if not by_ch:
        return fallback_channel, float(fallback_rssi)

    best_ch = max(
        by_ch.keys(),
        key=lambda c: (
            len(by_ch[c]) >= 2,
            (sum(by_ch[c]) / len(by_ch[c])) + 2.5 * min(len(by_ch[c]), 6),
            max(by_ch[c]),
        ),
    )
    if isinstance(prev_channel, int) and prev_channel in by_ch and prev_channel != best_ch:
        
        prev_rssis = by_ch[prev_channel]
        best_rssis = by_ch[best_ch]
        if len(prev_rssis) >= len(best_rssis) and (max(best_rssis) - max(prev_rssis) < 6):
            best_ch = prev_channel

    if prev_rssi_radar is None:
        in_ch_rssis = by_ch[best_ch]
        return best_ch, round(sum(in_ch_rssis) / len(in_ch_rssis), 1)

    if fallback_channel == best_ch or fallback_channel not in by_ch:
       
        if (prev_rssi_radar - fallback_rssi) > 10:
            alpha = 0.04
        else:
            alpha = 0.22
        ema = prev_rssi_radar + alpha * (fallback_rssi - prev_rssi_radar)
        return best_ch, round(ema, 1)

    return best_ch, round(prev_rssi_radar, 1)




# Motore centrale thread-safe per reti, dispositivi, Evil Twin e telemetria.
class ReconEngine:

    def __init__(self, serial_port: str = DEFAULT_SERIAL_PORT, baud_rate: int = DEFAULT_BAUD_RATE) -> None:
        # Inizializza lo stato condiviso (reti, dispositivi, log eventi, stato
        # seriale) e il lock che lo protegge dagli accessi concorrenti tra il
        # thread di lettura seriale e chi chiama get_snapshot().
        
        self._lock = threading.RLock()
        self.telegram = SafeTelegramNotifier()

        self.reti: Dict[str, Dict[str, Any]] = {}
        self.dispositivi: Dict[str, Dict[str, Any]] = {}
        self.event_log: deque[Dict[str, Any]] = deque(maxlen=MAX_EVENT_LOG)
        self._active_evil_twins: set[str] = set()

        self.serial_port = serial_port
        self.baud_rate = baud_rate
        self.serial_status = "CONNECTING..."
        self.serial_error: Optional[str] = None

        self.current_channel = 1
        self._last_hop_ts = time.time()
        self.packets_last_5s = 0
        self.total_frames_ingested = 0
        self.started_at = time.time()

        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

        self._add_event("SYSTEM", "INFO", f"Soliton Recon Engine avviato su {serial_port} @ {baud_rate}")



    def _add_event(self, kind: str, severity: str, message: str, target: Optional[str] = None) -> None:
        # Inserisce un nuovo evento in testa al log (il più recente in cima),
        # usato dalla dashboard per mostrare la cronologia delle attività.
        
        self.event_log.appendleft({
            "ts": time.time(),
            "time_str": time.strftime("%H:%M:%S"),
            "kind": kind,
            "severity": severity,  # INFO | WARN | ALERT
            "message": message,
            "target": target,
        })



    def start(self) -> None:
        # Avvia il thread di lettura seriale in background.
        self._start_worker()



    def stop(self) -> None:
        # Segnala al thread di lettura di fermarsi e attende la sua chiusura.
        self._stop_event.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2)



    def switch_port(self, serial_port: str, baud_rate: Optional[int] = None) -> Dict[str, Any]:
        # Cambia porta/baud rate a caldo: ferma il thread corrente, azzera lo
        # stato accumulato (reti, dispositivi, allarmi) e ne avvia uno nuovo.
        if not serial_port:
            return {"ok": False, "error": "Porta seriale non valida"}

        self._stop_event.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2)

        with self._lock:
            self.serial_port = serial_port
            if baud_rate:
                self.baud_rate = int(baud_rate)
            self.reti.clear()
            self.dispositivi.clear()
            self._active_evil_twins.clear()
            self.serial_error = None
            self.packets_last_5s = 0
            self.serial_status = f"CONNECTING {self.serial_port}..."
            self._add_event("SERIAL", "INFO", f"Connessione seriale ESP32 su {self.serial_port} @ {self.baud_rate}")

        self._stop_event.clear()
        self._start_worker()
        return {"ok": True, "port": self.serial_port, "baud": self.baud_rate}



    def _start_worker(self) -> None:
        # Crea e avvia il thread daemon che esegue _run_serial_loop.
        self._worker_thread = threading.Thread(target=self._run_serial_loop, daemon=True)
        self._worker_thread.start()



    def ingest_line(self, line: str) -> None:
        # Elabora una singola riga ricevuta dalla seriale: la smista tra
        # telemetria di report, dispositivo (Probe Request) o rete (Beacon),
        # aggiornando storia RSSI, canale stabilizzato, punteggio e log eventi.
        line = line.strip()
        if not line:
            return

        if line.startswith("--- pacchetti totali") and ":" in line:
            try:
                num_str = line.split(":")[-1].replace("---", "").strip()
                with self._lock:
                    self.packets_last_5s = int(num_str)
            except ValueError:
                pass
            return

        try:
            dati = json.loads(line)
        except json.JSONDecodeError:
            return

        now = time.time()
        with self._lock:
            self.total_frames_ingested += 1
            ch = dati.get("channel")
            if isinstance(ch, int) and 1 <= ch <= 13:
                self.current_channel = ch
                self._last_hop_ts = now

            if dati.get("tipo") == "device":
                mac = str(dati.get("mac", "")).upper()
                if not mac:
                    return
                is_new = mac not in self.dispositivi
                vendor = identifica_vendor(mac)
                rssi = int(dati.get("rssi", -90))
                ch_raw = dati.get("channel", "?")
                rand_flag = bool(dati.get("randomizzato", False))
                prev_hist = self.dispositivi[mac]["rssi_storia"] if not is_new else []
                prev_samples = self.dispositivi[mac]["ch_rssi_samples"] if not is_new else []
                prev_ch = self.dispositivi[mac]["channel"] if not is_new else None
                prev_radar_r = self.dispositivi[mac]["rssi_radar"] if not is_new else None
                hist = (prev_hist + [rssi])[-RSSI_STORIA_MAX:]
                samples = (prev_samples + [(ch_raw, rssi)])[-20:]
                stable_ch, rssi_radar = _stabilize_channel_and_rssi(
                    samples, ch_raw, rssi, prev_channel=prev_ch, prev_rssi_radar=prev_radar_r
                )

                self.dispositivi[mac] = {
                    "mac": mac,
                    "vendor": vendor,
                    "randomizzato": rand_flag,
                    "rssi": rssi,
                    "rssi_radar": rssi_radar,
                    "rssi_storia": hist,
                    "ch_rssi_samples": samples,
                    "channel": stable_ch,
                    "last_seen": now,
                    "seen_count": (self.dispositivi[mac]["seen_count"] + 1) if not is_new else 1,
                }
                if is_new:
                    tag = "MAC random" if rand_flag else vendor
                    self._add_event("PROBE", "INFO", f"Nuovo client {mac} ({tag}) su CH {stable_ch}", mac)
                return

            bssid = str(dati.get("bssid", "")).upper()
            if not bssid:
                return
            nuovo_rssi = int(dati.get("rssi", -90))
            ssid = str(dati.get("ssid", "?"))
            auth = str(dati.get("auth", "?"))
            channel = dati.get("channel", "?")

            is_new = bssid not in self.reti
            if not is_new:
                rete = self.reti[bssid]
                rete["ssid"] = ssid
                rete["auth"] = auth
                rete["last_seen"] = now
                rete["seen_count"] += 1
                rete["ch_rssi_samples"].append((channel, nuovo_rssi))
                if len(rete["ch_rssi_samples"]) > 20:
                    rete["ch_rssi_samples"].pop(0)
                rete["rssi_storia"].append(nuovo_rssi)
                if len(rete["rssi_storia"]) > RSSI_STORIA_MAX:
                    rete["rssi_storia"].pop(0)
            else:
                self.reti[bssid] = {
                    "ssid": ssid,
                    "bssid": bssid,
                    "vendor": identifica_vendor(bssid),
                    "channel": channel,
                    "rssi_storia": [nuovo_rssi],
                    "ch_rssi_samples": [(channel, nuovo_rssi)],
                    "auth": auth,
                    "last_seen": now,
                    "seen_count": 1,
                }

            rete = self.reti[bssid]
            prev_ch = None if is_new else rete["channel"]
            prev_radar_r = None if is_new else rete.get("rssi_radar")
            stable_ch, rssi_radar = _stabilize_channel_and_rssi(
                rete["ch_rssi_samples"], channel, nuovo_rssi, prev_channel=prev_ch, prev_rssi_radar=prev_radar_r
            )
            rete["channel"] = stable_ch
            rete["rssi_radar"] = rssi_radar
            rete["rssi"] = nuovo_rssi
            calc = calcola_punteggio_dettaglio(rete)
            rete["score"] = calc["score"]
            rete["score_breakdown"] = calc["breakdown"]
            rete["risk"] = fascia_rischio(calc["score"])

            if is_new:
                sev = "ALERT" if rete["risk"] == "ALTO" else ("WARN" if rete["risk"] == "MEDIO" else "INFO")
                self._add_event(
                    "NEW_AP",
                    sev,
                    f"Rilevato AP {ssid} [{bssid}] • {auth} • Score {rete['score']}/10",
                    bssid,
                )

            self.telegram.notify_critical(
                rete["ssid"], rete["bssid"], rete["score"],
                rete["auth"], rete["rssi"], rete["channel"],
            )


    # Corrisponde al blocco while True nel main dell'analizer.py, ma qui è thread-safe e non blocca la dashboard web.
    def _prune_expired_locked(self, now: float) -> None:
        # Rimuove dalle tabelle le reti e i dispositivi non più visti da più
        # del rispettivo timeout, generando un evento di log per le reti scadute.
        bssid_scaduti = [
            b for b, r in self.reti.items()
            if now - r["last_seen"] > TIMEOUT_RETE_SECONDI
        ]
        for b in bssid_scaduti:
            ssid = self.reti[b]["ssid"]
            del self.reti[b]
            self._add_event("EXPIRED", "INFO", f"Target AP fuori range: {ssid} [{b}]", b)

        mac_scaduti = [
            m for m, d in self.dispositivi.items()
            if now - d["last_seen"] > TIMEOUT_DISPOSITIVO_SECONDI
        ]
        for m in mac_scaduti:
            del self.dispositivi[m]



    # Corrisponde a rileva_evil_twin(reti) in analizer.py, ma qui è thread-safe e restituisce la lista dei risultati
    def _compute_evil_twins_locked(self) -> List[Dict[str, Any]]:
        # Raggruppa le reti per SSID e applica l'euristica Evil Twin
        # (cifratura/prefisso OUI diversi), registrando un evento di log solo
        # al passaggio da stato "ok" a stato "in allarme".
        gruppi: Dict[str, List[Dict[str, Any]]] = {}
        for rete in self.reti.values():
            gruppi.setdefault(rete["ssid"], []).append(rete)

        risultati: List[Dict[str, Any]] = []
        current_alarms: set[str] = set()

        for ssid, lista in gruppi.items():
            if ssid == "<hidden>" or len(lista) < 2:
                continue

            vendor_distinti = sorted({r["vendor"] for r in lista})
            auth_distinti = sorted({r["auth"] for r in lista})
            prefissi_distinti = sorted({r["bssid"][:8].upper() for r in lista})

            if len(auth_distinti) > 1:
                verdetto = "ALLARME: possibile EVIL TWIN (cifratura diversa tra i BSSID)"
                is_alarm = True
            elif len(prefissi_distinti) > 1:
                verdetto = "ALLARME: possibile EVIL TWIN (prefisso MAC/produttore diverso tra i BSSID)"
                is_alarm = True
            else:
                verdetto = "OK: probabile multi-AP legittimo (stesso prefisso MAC e cifratura)"
                is_alarm = False

            if is_alarm:
                current_alarms.add(ssid)
                if ssid not in self._active_evil_twins:
                    self._add_event("EVIL_TWIN", "ALERT", f"{ssid}: {verdetto}", lista[0]["bssid"])
                self.telegram.notify_evil_twin(ssid, verdetto)
            else:
                self.telegram.notify_evil_twin(ssid, verdetto)


            risultati.append({
                "ssid": ssid,
                "num_bssid": len(lista),
                "bssids": [r["bssid"] for r in lista],
                "vendor_distinti": vendor_distinti,
                "prefissi_distinti": prefissi_distinti,
                "auth_distinti": auth_distinti,
                "verdetto": verdetto,
                "is_alarm": is_alarm,
            })

        self._active_evil_twins = current_alarms
        return risultati




    def _sync_serial_hop_locked(self, now: float) -> None:
        # Aggiorna il canale corrente mostrato in dashboard stimando quanti
        # "salti" da 300ms sono trascorsi dall'ultimo pacchetto ricevuto,
        # cosi' il valore resta coerente anche senza nuovi Beacon.
        if not self.serial_status.startswith("ONLINE"):
            return
        elapsed = now - self._last_hop_ts
        if elapsed >= 0.30:
            steps = int(elapsed // 0.30)
            self.current_channel = ((self.current_channel - 1 + steps) % 13) + 1
            self._last_hop_ts += steps * 0.30


    # Ingloba le funzioni in analyzer.py di stampa_tabella(reti), stampa_evil_twin(...), stampa_dispositivi(...).
    def get_snapshot(self) -> Dict[str, Any]:
        # Costruisce e restituisce l'intera fotografia JSON dello stato
        # corrente (reti, dispositivi, evil twin, statistiche canali, eventi),
        # da inviare alla dashboard web.
        now = time.time()
        with self._lock:
            self._sync_serial_hop_locked(now)
            self._prune_expired_locked(now)
            evil_twins = self._compute_evil_twins_locked()
            evil_bssids = {
                b for et in evil_twins if et["is_alarm"] for b in et["bssids"]
            }

            networks_out = []
            for r in sorted(self.reti.values(), key=lambda x: (-x["score"], -x["rssi"])):
                networks_out.append({
                    "ssid": r["ssid"],
                    "bssid": r["bssid"],
                    "vendor": r["vendor"],
                    "channel": r["channel"],
                    "rssi": r["rssi"],
                    "rssi_radar": r.get("rssi_radar", r["rssi"]),
                    "rssi_storia": list(r["rssi_storia"]),
                    "auth": r["auth"],
                    "score": r["score"],
                    "score_breakdown": r["score_breakdown"],
                    "risk": r["risk"],
                    "evil_twin_suspect": r["bssid"] in evil_bssids,
                    "ttl_remaining": max(0, round(TIMEOUT_RETE_SECONDI - (now - r["last_seen"]), 1)),
                    "ttl_max": TIMEOUT_RETE_SECONDI,
                    "seen_count": r["seen_count"],
                    "last_seen": r["last_seen"],
                })

            devices_out = []
            for d in sorted(self.dispositivi.values(), key=lambda x: -x["rssi"]):
                devices_out.append({
                    "mac": d["mac"],
                    "vendor": d["vendor"],
                    "randomizzato": d["randomizzato"],
                    "rssi": d["rssi"],
                    "rssi_radar": d.get("rssi_radar", d["rssi"]),
                    "rssi_storia": list(d["rssi_storia"]),
                    "channel": d["channel"],
                    "ttl_remaining": max(0, round(TIMEOUT_DISPOSITIVO_SECONDI - (now - d["last_seen"]), 1)),
                    "ttl_max": TIMEOUT_DISPOSITIVO_SECONDI,
                    "seen_count": d["seen_count"],
                    "last_seen": d["last_seen"],
                })

            # Statistiche per canale (1-13)
            channel_stats = {str(ch): {"aps": 0, "devices": 0, "max_risk": 0} for ch in range(1, 14)}
            for r in networks_out:
                ch_key = str(r["channel"])
                if ch_key in channel_stats:
                    channel_stats[ch_key]["aps"] += 1
                    channel_stats[ch_key]["max_risk"] = max(channel_stats[ch_key]["max_risk"], r["score"])
            for d in devices_out:
                ch_key = str(d["channel"])
                if ch_key in channel_stats:
                    channel_stats[ch_key]["devices"] += 1

            high_count = sum(1 for r in networks_out if r["risk"] == "ALTO")
            med_count = sum(1 for r in networks_out if r["risk"] == "MEDIO")
            alarm_twins = sum(1 for et in evil_twins if et["is_alarm"])

            if alarm_twins > 0:
                alert_state = "ALERT"
            elif high_count > 0:
                alert_state = "EVASION"
            elif med_count > 0:
                alert_state = "CAUTION"
            else:
                alert_state = "CLEAR"

            return {
                "timestamp": now,
                "uptime_sec": round(now - self.started_at),
                "serial": {
                    "port": self.serial_port,
                    "baud": self.baud_rate,
                    "status": self.serial_status,
                    "error": self.serial_error,
                },
                "telegram_enabled": self.telegram.enabled,
                "alert_state": alert_state,
                "current_channel": self.current_channel,
                "packets_last_5s": self.packets_last_5s,
                "total_frames": self.total_frames_ingested,
                "summary": {
                    "total_aps": len(networks_out),
                    "high_risk_aps": high_count,
                    "medium_risk_aps": med_count,
                    "low_risk_aps": len(networks_out) - high_count - med_count,
                    "evil_twin_alarms": alarm_twins,
                    "total_devices": len(devices_out),
                    "randomized_devices": sum(1 for d in devices_out if d["randomizzato"]),
                },
                "networks": networks_out,
                "devices": devices_out,
                "evil_twins": evil_twins,
                "channel_stats": channel_stats,
                "events": list(self.event_log),
            }



    # Corrisponde al blocco while True nel main dell'analizer.py.
    def _run_serial_loop(self) -> None:
        # Ciclo eseguito nel thread worker: apre la porta seriale, legge riga
        # per riga passandole a ingest_line(), e si riconnette automaticamente
        # ogni 2.5s in caso di errore o disconnessione.
        while not self._stop_event.is_set():
            ser = None
            try:
                ser = serial.Serial(self.serial_port, self.baud_rate, timeout=0.10)
                with self._lock:
                    self.serial_status = f"ONLINE ({self.serial_port})"
                    self.serial_error = None
                    self._last_hop_ts = time.time()
                    self._add_event("SERIAL", "INFO", f"Connesso a ESP32 su {self.serial_port}")

                while not self._stop_event.is_set():
                    raw = ser.readline()
                    if not raw:
                        continue
                    line = raw.decode("utf-8", errors="ignore").strip()
                    if line:
                        self.ingest_line(line)

            except Exception as exc:
                with self._lock:
                    self.serial_status = f"OFFLINE ({self.serial_port})"
                    self.serial_error = str(exc)
                # Riprova ogni 2.5s se non fermato
                self._stop_event.wait(2.5)
            finally:
                if ser is not None:
                    try:
                        ser.close()
                    except Exception:
                        pass





# Funzione di utilità nuova, assente in analizer.py (dove la porta era
# fissa in PORTA_SERIALE): elenca le porte seriali effettivamente
# disponibili sul sistema, usata dalla dashboard per offrire un menu a
# tendina di selezione invece di dover modificare il codice a mano.
def list_available_serial_ports() -> List[Dict[str, str]]:
    ports: List[Dict[str, str]] = []
    try:
        for p in serial.tools.list_ports.comports():
            ports.append({
                "device": p.device,
                "description": p.description or "Porta Seriale",
            })
    except Exception:
        pass
    if not ports:
        ports.append({"device": DEFAULT_SERIAL_PORT, "description": "Default ESP32 (COM7)"})
    return ports