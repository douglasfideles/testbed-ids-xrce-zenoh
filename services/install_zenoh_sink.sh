#!/bin/bash
# Instala o sink Zenoh (subscriber de testbed/telemetry) no Raspberry (D1), a partir do PC/WSL.
# O Pi não tem internet na rede TESTBED: a wheel aarch64 do eclipse-zenoh vai daqui.
#   (baixar de novo, se precisar: pip download eclipse-zenoh==1.10.1 --platform manylinux_2_28_aarch64
#    --only-binary=:all: --python-version 3.13 --no-deps -d services/wheels)
# Não para nem reinicia o zenohd: só sobe um serviço novo ao lado dele.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PI=${PI:-dfidele@192.168.0.101}
KEY=${KEY:-$HOME/.ssh/raspb4private}
WHL=$(ls "$HERE"/wheels/eclipse_zenoh-1.10.1-*aarch64*.whl | head -1)
SSH="ssh -t -i $KEY -o ConnectTimeout=8"   # -t: o sudo do Pi pede senha

scp -i "$KEY" "$WHL" "$HERE/zenoh_sink.py" "$HERE/zenoh-sink.service" "$PI":/tmp/
$SSH "$PI" "set -e
  python3 -m venv ~/zenoh-sink-venv
  ~/zenoh-sink-venv/bin/pip install --no-index /tmp/$(basename "$WHL")
  install -m 755 /tmp/zenoh_sink.py ~/zenoh_sink.py
  sudo install -m 644 /tmp/zenoh-sink.service /etc/systemd/system/zenoh-sink.service
  sudo systemctl daemon-reload
  sudo systemctl enable zenoh-sink
  systemctl is-active --quiet zenohd && sudo systemctl start zenoh-sink || echo "zenohd parado: o sink sobe junto quando o zenohd subir"
  sleep 70; systemctl is-active zenoh-sink; journalctl -u zenoh-sink -n 8 --no-pager"
