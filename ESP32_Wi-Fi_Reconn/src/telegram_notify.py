import os
import sys
import time
import threading
import html
import requests



try:
    TELEGRAM_TOKEN = os.environ["TELEGRAM_TOKEN"]
    TELEGRAM_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]
except KeyError as e:
    print(f"[telegram] Variabile d'ambiente mancante: {e}. "
          "Impostala nella stessa finestra del terminale prima di avviare lo script.")
    sys.exit(1)




CRITICAL_THRESHOLD = 5      # punteggio (scala 0-10) da cui notificare = fascia "ALTO"
MIN_RSSI = -70              # ignora reti piu' deboli 
COOLDOWN_SECONDS = 600      # non rimandare lo stesso alert prima di 10 minuti


_last_alert = {}            # bssid -> timestamp ultimo alert rete critica
_last_twin_alert = {}       # ssid  -> timestamp ultimo alert evil twin
_lock = threading.Lock()



# Invia un messaggio a Telegram.
def _send(text: str) -> None:
    
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    
    try:
        r = requests.post(
            url,
            json={
                "chat_id": TELEGRAM_CHAT_ID,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=5,
        )
        r.raise_for_status()
    except requests.RequestException as e:
        print(f"[telegram] invio fallito: {type(e).__name__}")



# Thread separato: la richiesta HTTP non blocca la lettura della seriale
def _send_async(text: str) -> None:
    threading.Thread(target=_send, args=(text,), daemon=True).start()



def notify_critical_network(ssid, bssid, score, encryption, rssi, channel):

    if score < CRITICAL_THRESHOLD or rssi < MIN_RSSI:
        return

    now = time.time()
    with _lock:
        if now - _last_alert.get(bssid, 0) < COOLDOWN_SECONDS:
            return
        _last_alert[bssid] = now

    ssid_safe = html.escape(ssid) if ssid and ssid != "<hidden>" else "<i>(nascosto)</i>"
    text = (
        "🚨 <b>Rete critica rilevata</b>\n"
        f"SSID: <b>{ssid_safe}</b>\n"
        f"BSSID: <code>{html.escape(bssid)}</code>\n"
        f"Cifratura: {html.escape(str(encryption))}\n"
        f"Canale: {channel} | RSSI: {rssi} dBm\n"
        f"Punteggio: <b>{score}/10</b>"
    )
    _send_async(text)


# Va chiamata quando si sospetta un attacco Evil Twin, cioè quando rileva_evil_twin() restituisce un ALLARME.
def notify_evil_twin(ssid, verdetto):
   
    now = time.time()
    with _lock:
        if now - _last_twin_alert.get(ssid, 0) < COOLDOWN_SECONDS:
            return
        _last_twin_alert[ssid] = now

    text = (
        "⚠️ <b>Possibile Evil Twin</b>\n"
        f"SSID: <b>{html.escape(ssid)}</b>\n"
        f"{html.escape(verdetto)}"
    )
    _send_async(text)