"""Painel web NOC/SOC em Flask para o laboratório NetLab-IA.

Uso (pede a senha de root pela janela do pkexec):  ./iniciar.sh  [--topologia campus] [--porta 5000]
"""

from __future__ import annotations

import argparse
import atexit
import logging
import os
import signal
import sys
import threading

from flask import Flask, jsonify, render_template, request

from netlab.motor import Motor
from netlab.topologias import TOPOLOGIAS


def criar_app(motor: Motor) -> Flask:
    app = Flask(__name__)
    app.json.ensure_ascii = False
    app.json.sort_keys = False

    def erro(msg: str, codigo: int = 400):
        return jsonify({"ok": False, "erro": msg}), codigo

    def corpo() -> dict:
        return request.get_json(silent=True) or {}

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/estado")
    def estado():
        return jsonify(motor.estado())

    @app.get("/api/historico/enlace/<link_id>")
    def historico_enlace(link_id: str):
        return jsonify(motor.historico_enlace(link_id))

    @app.get("/api/historico/sonda/<path:sonda_id>")
    def historico_sonda(sonda_id: str):
        return jsonify(motor.historico_sonda(sonda_id))

    def comando(fn):
        try:
            resultado = fn()
            return jsonify({"ok": True, "resultado": resultado})
        except (ValueError, KeyError, RuntimeError) as exc:
            return erro(str(exc))

    @app.post("/api/modo")
    def modo():
        return comando(lambda: motor.definir_modo(corpo().get("modo", "")))

    @app.post("/api/carga")
    def carga():
        return comando(lambda: motor.definir_carga(float(corpo().get("carga", 1.0))))

    @app.post("/api/cenario")
    def cenario():
        b = corpo()
        return comando(lambda: motor.iniciar_cenario(b.get("tipo", ""), b.get("alvo") or None))

    @app.post("/api/cenario/encerrar")
    def encerrar():
        b = corpo()
        inc_id = b.get("id")
        return comando(lambda: motor.encerrar_cenario(int(inc_id) if inc_id is not None else None))

    @app.post("/api/pendente/<int:pid>")
    def pendente(pid: int):
        aprovar = bool(corpo().get("aprovar"))
        return comando(lambda: motor.decidir_pendente(pid, aprovar))

    @app.post("/api/sla/zerar")
    def zerar_sla():
        return comando(motor.zerar_sla)

    @app.post("/api/reaprender")
    def reaprender():
        return comando(motor.reaprender)

    @app.post("/api/desligar")
    def desligar():
        threading.Timer(0.3, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
        return jsonify({"ok": True})

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="NetLab-IA: rede emulada (Mininet) + IA + painel web")
    parser.add_argument("--topologia", default="backbone_br", choices=sorted(TOPOLOGIAS))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--porta", type=int, default=5000)
    args = parser.parse_args()

    os.environ["LC_ALL"] = "C"
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    if os.geteuid() != 0:
        print("O Mininet precisa de root. Rode ./iniciar.sh (ele pede a senha pela janela do sistema).", file=sys.stderr)
        sys.exit(1)

    motor = Motor(args.topologia)
    parado = threading.Event()

    def encerrar(*_):
        if parado.is_set():
            return
        parado.set()
        print("\nEncerrando a rede emulada e limpando o Mininet…", flush=True)
        motor.parar()
        os._exit(0)

    atexit.register(encerrar)
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    signal.signal(signal.SIGHUP, encerrar)

    motor.iniciar()
    print(f"Painel NetLab-IA em http://{args.host}:{args.porta}  (Ctrl+C para encerrar)", flush=True)
    criar_app(motor).run(host=args.host, port=args.porta, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
