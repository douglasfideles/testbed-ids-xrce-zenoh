#!/bin/bash
# Constrói as imagens de broker do backend Wi-Fi. Depende das imagens do D2 bridge já prontas
# (d2/broker_xrce e eclipse/zenoh:1.10.1 — rode ../build_images.sh antes). Idempotente.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
D2=$(dirname "$HERE")
REPO=$(dirname "$D2")

echo "== pré-requisitos =="
docker image inspect d2/broker_xrce >/dev/null 2>&1 || { echo "ERRO: d2/broker_xrce ausente — rode ../build_images.sh"; exit 1; }
docker image inspect eclipse/zenoh:1.10.1 >/dev/null 2>&1 || docker pull eclipse/zenoh:1.10.1

echo "== broker Zenoh Wi-Fi (zenohd 1.10.1 + sink + tcpdump) =="
# o sink zenoh_sink.py vive em services/ (fonte única); copia p/ o contexto de build
cp -f "$REPO/services/zenoh_sink.py" "$D2/images/broker_zenoh_wifi/zenoh_sink.py"
docker build -t d2/broker_zenoh_wifi "$D2/images/broker_zenoh_wifi"
rm -f "$D2/images/broker_zenoh_wifi/zenoh_sink.py"

echo "== broker XRCE Wi-Fi (MicroXRCEAgent + tcpdump) =="
docker build -t d2/broker_xrce_wifi "$D2/images/broker_xrce_wifi"

echo "OK:"; docker images 'd2/broker_*_wifi' --format '  {{.Repository}}:{{.Tag}}  {{.Size}}'
