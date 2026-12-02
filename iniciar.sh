#!/usr/bin/env bash
# Inicia o NetLab-IA como root (o Mininet exige), pedindo a senha pela janela nativa do sistema (pkexec).
# Uso: ./iniciar.sh [--topologia backbone_br|campus] [--porta 5000]
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -x "$DIR/.venv/bin/python" ]]; then
  echo "Ambiente virtual não encontrado. Rode primeiro:  ./instalar.sh" >&2
  exit 1
fi
echo "Abrindo o painel em http://127.0.0.1:5000 assim que a rede subir (Ctrl+C encerra e limpa o Mininet)."
RUN=(env PATH="$DIR/bin:/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL=C PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$DIR/src" \
     "$DIR/.venv/bin/python" -m netlab.app "$@")
if [[ $EUID -eq 0 ]]; then
  exec "${RUN[@]}"
fi
exec pkexec "${RUN[@]}"
