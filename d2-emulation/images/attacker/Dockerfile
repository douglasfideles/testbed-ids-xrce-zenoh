FROM ubuntu:22.04
# Espelho apt opcional p/ redes que não alcançam archive.ubuntu.com (ex.: VPS iotedu):
#   docker build --build-arg APT_MIRROR=br.archive.ubuntu.com ...   (vazio = padrão)
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then sed -i "s#http://archive.ubuntu.com#http://$APT_MIRROR#g; s#http://security.ubuntu.com#http://$APT_MIRROR#g" /etc/apt/sources.list; fi
ENV DEBIAN_FRONTEND=noninteractive

# Ferramentas das 8 classes de ataque do D1:
#   nmap (host_discovery/port_scan), hping3 (dos_flood), dsniff->arpspoof (mitm),
#   python3 (fuzzing/discovery_flood/rogue + orquestrador). net-tools p/ diagnóstico.
RUN apt-get update && apt-get install -y --no-install-recommends iw rfkill \
        nmap hping3 dsniff iproute2 iputils-ping net-tools procps \
        python3 python3-pip ca-certificates \
        gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

# pyyaml (orquestrador) + eclipse-zenoh 1.10.1 (rogue_zenoh, mesma minor do router).
RUN pip install --no-cache-dir pyyaml eclipse-zenoh==1.10.1

# Ataques de PROTOCOLO do NetSecBed (repo `ataques`, zenoh-pico-*): 6 binários C de
# socket puro (SOCK_DGRAM UDP 7447), compilados no build com `gcc -O2 -pthread`
# (espelho do build.sh de cada ataque). Os nomes de saída = os referenciados em `bin:`
# na campanha, idênticos a ~/attacks/bin na Orange do D1 (fontes .c SEM alteração).
COPY proto_src/ /tmp/proto_src/
RUN mkdir -p /opt/bin && cd /tmp/proto_src \
    && gcc -O2 -pthread -o /opt/bin/proto_fuzzer     attack_protocol_fuzzer.c \
    && gcc -O2 -pthread -o /opt/bin/attack_fragbomb  attack_fragment_bomb.c \
    && gcc -O2 -pthread -o /opt/bin/attack_keepalive attack_dos_keepalive_flood.c \
    && gcc -O2 -pthread -o /opt/bin/attack_memory    attack_memory_exhaustion.c \
    && gcc -O2 -pthread -o /opt/bin/attack_sequence  attack_sequence_exhaustion.c \
    && gcc -O2 -pthread -o /opt/bin/attack_timestamp attack_timestamp_manipulation.c \
    && chmod +x /opt/bin/* && rm -rf /tmp/proto_src

# Orquestrador + scripts rogue (copiados do repo em build_images.sh para este contexto).
COPY orchestrator_emu.py /opt/orchestrator_emu.py
COPY rogue_zenoh.py /opt/rogue_zenoh.py
COPY rogue_xrce.py  /opt/rogue_xrce.py
RUN chmod +x /opt/*.py

CMD ["/bin/bash"]
