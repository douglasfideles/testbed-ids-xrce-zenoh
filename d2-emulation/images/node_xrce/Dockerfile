FROM ubuntu:22.04
# Espelho apt opcional p/ redes que não alcançam archive.ubuntu.com (ex.: VPS iotedu):
#   docker build --build-arg APT_MIRROR=br.archive.ubuntu.com ...   (vazio = padrão)
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then sed -i "s#http://archive.ubuntu.com#http://$APT_MIRROR#g; s#http://security.ubuntu.com#http://$APT_MIRROR#g" /etc/apt/sources.list; fi

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends iw rfkill \
        build-essential cmake git pkg-config ca-certificates \
        iputils-ping iproute2 ethtool \
    && rm -rf /var/lib/apt/lists/*

# Stack eProsima: MESMAS versões do firmware ESP32 do D1 (Client v3.0.2, Micro-CDR v2.0.2)
# e MTU 1024 (UCLIENT_CUSTOM_TRANSPORT_MTU do firmware).
RUN cd /opt \
    && git clone --depth 1 --branch v2.0.2 https://github.com/eProsima/Micro-CDR.git \
    && cd Micro-CDR && mkdir build && cd build && cmake .. && make -j"$(nproc)" && make install && ldconfig \
    && cd /opt && git clone --depth 1 --branch v3.0.2 https://github.com/eProsima/Micro-XRCE-DDS-Client.git \
    && cd Micro-XRCE-DDS-Client && mkdir build && cd build \
    && cmake .. -DUCLIENT_BUILD_EXAMPLES=OFF -DUCLIENT_SUPERBUILD=OFF -DUCLIENT_UDP_TRANSPORT_MTU=1024 && make -j"$(nproc)" && make install && ldconfig \
    && find /usr/local -maxdepth 2 -type d -name lib > /etc/ld.so.conf.d/eprosima.conf && ldconfig

# Compila o nó-espelho XRCE.
COPY mirror_xrce.c /opt/mirror_xrce.c
RUN set -e; INCS="-I/usr/local/include"; LIBS="-L/usr/local/lib"; \
    for d in $(find /usr/local -maxdepth 2 -type d -name include); do INCS="$INCS -I$d"; done; \
    for d in $(find /usr/local -maxdepth 2 -type d -name lib);     do LIBS="$LIBS -L$d"; done; \
    gcc /opt/mirror_xrce.c -o /usr/local/bin/mirror_xrce -Wall -O2 $INCS $LIBS \
        -lmicroxrcedds_client -lmicrocdr -lpthread; \
    chmod +x /usr/local/bin/mirror_xrce

# O trace nodeN.csv é montado em /trace.csv; config por NODE_ID/AGENT_IP via environment.
CMD ["/bin/bash"]
