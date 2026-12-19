from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path


from flask import Flask, Response, jsonify, request, send_from_directory



# Aggiunge la cartella di questo file a sys.path (così "from recon_engine
# import ..." funziona anche se lo script è lanciato da un'altra directory),
# ed esegue l'import solo dopo, perché deve seguire questa modifica al path
SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from recon_engine import (  # noqa: E402
    DEFAULT_BAUD_RATE,
    DEFAULT_SERIAL_PORT,
    ReconEngine,
    list_available_serial_ports,
)



STATIC_DIR = SRC_DIR / "static" # cartella contenente index.html, css, js, cioè i file statici della dashboard



app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")

# Variabile globale che conterrà l'istanza di ReconEngine: dichiarata qui come
# None perché le funzioni delle route, definite subito dopo, devono poterla
# referenziare, ma l'istanza vera viene creata solo dentro main() (dopo aver
# letto gli argomenti da riga di comando). L'annotazione "ReconEngine | None"
# documenta i due possibili contenuti; gli assert nelle route verificano che,
# a runtime, non sia più None.
engine: ReconEngine | None = None



# Serve la pagina principale della dashboard quando il browser visita la root del sito ("/").
@app.route("/")
def index():
    return send_from_directory(str(STATIC_DIR), "index.html")



# Fotografia puntuale dello stato corrente in JSON "grezzo", pensata per un
# singolo caricamento (es. primo avvio della pagina prima che lo stream SSE
# si stabilizzi, o una richiesta esterna via curl/script) e non per
# l'aggiornamento continuo della dashboard, che invece usa /api/stream.
@app.route("/api/state")
def api_state():
    assert engine is not None
    return jsonify(engine.get_snapshot())



# Restituisce l'elenco delle porte seriali disponibili sul sistema,
# usato dalla dashboard per popolare un menu di selezione invece di
# dover scrivere il nome della porta a mano.
@app.route("/api/ports")
def api_ports():
    return jsonify({"ports": list_available_serial_ports()})



# Endpoint per cambiare porta seriale/baud rate "a caldo" dal browser.
@app.route("/api/port", methods=["POST"])
def api_port():
    assert engine is not None
    body = request.get_json(silent=True) or {}
    port = body.get("port", DEFAULT_SERIAL_PORT)
    baud = body.get("baud", DEFAULT_BAUD_RATE)
    result = engine.switch_port(port, baud_rate=baud)
    status_code = 200 if result.get("ok") else 400
    return jsonify(result), status_code



# Stesso contenuto di /api/state (get_snapshot()), ma formattato e inviato
# come file scaricabile (header Content-Disposition), per archiviare o
# condividere un report puntuale dello stato del sistema,non per alimentare l'interfaccia in tempo reale.
@app.route("/api/export")
def api_export():
    assert engine is not None
    snap = engine.get_snapshot()
    filename = f"wifi_recon_audit_{time.strftime('%Y%m%d_%H%M%S')}.json"
    payload = json.dumps(snap, indent=2, ensure_ascii=False)
    return Response(
        payload,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )




# Endpoint che implementa lo streaming Server-Sent Events (SSE): a
# differenza di /api/state (una singola risposta), questa connessione
# resta aperta e il server continua a inviare nuovi dati al client
# finché la connessione non viene chiusa, permettendo alla dashboard di
# aggiornarsi in tempo reale senza dover fare polling manuale.
@app.route("/api/stream")
def api_stream():
    assert engine is not None

    def event_stream():
        last_ch = None
        last_frames = None
        last_emit = 0.0
        try:
            while True:
                now = time.time()
                snap = engine.get_snapshot()
                ch = snap.get("current_channel")
                frames = snap.get("total_frames")
                # Emetti subito quando cambia canale o arrivano nuovi pacchetti (evita skip 350ms vs 300ms)
                if ch != last_ch or frames != last_frames or (now - last_emit) >= 0.30:
                    yield f"data: {json.dumps(snap, ensure_ascii=False)}\n\n"
                    last_ch = ch
                    last_frames = frames
                    last_emit = now
                time.sleep(0.08)
        except GeneratorExit:
            return

    return Response(
        event_stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )



# Definisce gli argomenti accettati da riga di comando per configurare
# porta seriale, baud rate, host e porta del server web, ciascuno con
# un valore di default sensato se non specificato esplicitamente.
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ESP32 Wi-Fi Recon - Tactical Radar Dashboard")
    parser.add_argument("--port", default=DEFAULT_SERIAL_PORT, help=f"Porta seriale ESP32 (default: {DEFAULT_SERIAL_PORT})")
    parser.add_argument("--baud", type=int, default=DEFAULT_BAUD_RATE, help=f"Baud rate (default: {DEFAULT_BAUD_RATE})")
    parser.add_argument("--host", default="127.0.0.1", help="Host web (default: 127.0.0.1)")
    parser.add_argument("--web-port", type=int, default=5050, help="Porta server web (default: 5050)")
    return parser.parse_args()







def main() -> None:
    # Necessario per poter riassegnare la variabile globale "engine" dichiarata sopra
    global engine

    args = parse_args()
    
    engine = ReconEngine(serial_port=args.port, baud_rate=args.baud)
    engine.start()


    url = f"http://{args.host}:{args.web_port}"
    print("=" * 64)
    print("  SOLITON // ESP32 WI-FI RECON RADAR DASHBOARD")
    print("=" * 64)
    print(f"  Dashboard URL : {url}")
    print(f"  Seriale ESP32 : {args.port} @ {args.baud}")
    print(f"  Telegram      : {'ATTIVO' if engine.telegram.enabled else 'DISATTIVATO (env vars assenti)'}")
    print("  Premi Ctrl+C per terminare")
    print("=" * 64)


    try:
        app.run(host=args.host, port=args.web_port, debug=False, threaded=True, use_reloader=False)
        # threaded=True: necessario perché /api/stream tiene una connessione aperta
        # a lungo; senza multithreading quella connessione occuperebbe l'unico thread 
        # del server, bloccando ogni altra richiesta (altri client, /api/ports, /api/export) 
        # finché non si interrompe. 
        
        # use_reloader=False: il reloader di Flask riavvierebbe l'intero processo (anche senza 
        # modifiche al codice, già al primo avvio), rieseguendo "engine = ReconEngine(...)" e 
        # creando una seconda istanza con un secondo thread seriale in conflitto con il primo 
        # sulla stessa porta COM.
    
    finally:
        engine.stop()


if __name__ == "__main__":
    main()
