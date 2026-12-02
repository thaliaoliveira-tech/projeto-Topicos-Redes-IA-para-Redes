#!/usr/bin/env bash
# Instala as dependências do NetLab-IA (pede a senha pela janela do sistema só para o apt).
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo "==> Pacotes do sistema (Open vSwitch, iperf3, hping3, net-tools, ethtool)"
if ! command -v ovs-vsctl >/dev/null || ! command -v iperf3 >/dev/null || ! command -v hping3 >/dev/null; then
  pkexec bash -c 'DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq openvswitch-switch iperf3 hping3 net-tools ethtool && systemctl enable --now openvswitch-switch'
fi

echo "==> Mininet 2.3.1b4 (código-fonte em vendor/mininet) e binário mnexec"
if [[ ! -d vendor/mininet ]]; then
  mkdir -p vendor
  git clone -q --depth 1 --branch 2.3.1b4 https://github.com/mininet/mininet.git vendor/mininet
  rm -rf vendor/mininet/.git
fi
if [[ ! -x bin/mnexec ]]; then
  mkdir -p bin
  (cd vendor/mininet && cc -Wall -Wextra -DVERSION=\"2.3.1b4\" mnexec.c -o "$DIR/bin/mnexec")
fi

echo "==> Ambiente Python (.venv)"
if command -v uv >/dev/null; then
  uv venv -q --python 3.12 .venv 2>/dev/null || true
  uv pip install -q --python .venv/bin/python ./vendor/mininet flask networkx numpy scikit-learn pytest
else
  python3 -m venv .venv
  .venv/bin/pip install -q ./vendor/mininet flask networkx numpy scikit-learn pytest
fi
echo "Pronto. Rode ./iniciar.sh"
