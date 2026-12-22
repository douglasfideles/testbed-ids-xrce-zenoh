#!/bin/bash
# Constrói todas as imagens Docker do D2 (nós-espelho, broker XRCE, atacante,
# processamento) e baixa o router Zenoh 1.10.1 oficial. Idempotente.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
cd "$HERE"

echo "== [1/6] nó-espelho Zenoh (zenoh-pico 1.10.1, igual ao ESP32) + sink (eclipse-zenoh 1.10.1) =="
docker build ${APT_MIRROR:+--build-arg APT_MIRROR=$APT_MIRROR} -t d2/node_zenohpico images/node_zenohpico
docker build ${APT_MIRROR:+--build-arg APT_MIRROR=$APT_MIRROR} -t d2/node_zenoh images/node_zenoh   # só o sink (subscriber) usa esta imagem

echo "== [2/6] nó-espelho XRCE-DDS (Micro-XRCE-DDS-Client) =="
docker build ${APT_MIRROR:+--build-arg APT_MIRROR=$APT_MIRROR} -t d2/node_xrce images/node_xrce

echo "== [3/6] broker/agent XRCE-DDS (Micro-XRCE-DDS-Agent v3.0.2, igual ao Pi) =="
docker build ${APT_MIRROR:+--build-arg APT_MIRROR=$APT_MIRROR} -t d2/broker_xrce images/broker_xrce

echo "== [4/6] atacante (nmap/hping3/arpspoof + rogue + orquestrador) =="
# Os scripts rogue vivem em attacks/ (fonte única); copia p/ o contexto de build.
cp -f "$REPO/attacks/rogue_zenoh.py" "$REPO/attacks/rogue_xrce.py" images/attacker/
docker build ${APT_MIRROR:+--build-arg APT_MIRROR=$APT_MIRROR} -t d2/attacker images/attacker
rm -f images/attacker/rogue_zenoh.py images/attacker/rogue_xrce.py

echo "== [5/6] processamento (nfstream + pandas) =="
docker build ${APT_MIRROR:+--build-arg APT_MIRROR=$APT_MIRROR} -t d2/processing images/processing

echo "== [6/6] router Zenoh 1.10.1 (oficial) =="
docker pull eclipse/zenoh:1.10.1

echo "OK — imagens D2 prontas:"
docker images 'd2/*' --format '  {{.Repository}}:{{.Tag}}  {{.Size}}'
echo "  eclipse/zenoh:1.10.1"
