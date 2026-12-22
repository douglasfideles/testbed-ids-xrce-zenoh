FROM ubuntu:22.04
# Espelho apt opcional p/ redes que não alcançam archive.ubuntu.com (ex.: VPS iotedu):
#   docker build --build-arg APT_MIRROR=br.archive.ubuntu.com ...   (vazio = padrão)
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then sed -i "s#http://archive.ubuntu.com#http://$APT_MIRROR#g; s#http://security.ubuntu.com#http://$APT_MIRROR#g" /etc/apt/sources.list; fi

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends iw rfkill \
        build-essential cmake git ca-certificates iproute2 iputils-ping ethtool \
    && rm -rf /var/lib/apt/lists/*

# zenoh-pico 1.10.1 = MESMA versão do firmware ESP32 do D1. Os defaults do CMake
# (batch 2048, frag 4096, lease 10 s, TCP_NODELAY, INTEREST, AUTO_RECONNECT...) são
# os mesmos valores do config.h do firmware (firmware/esp32-zenoh/components/zenoh-pico).
RUN git clone --depth 1 --branch 1.10.1 https://github.com/eclipse-zenoh/zenoh-pico.git /opt/zenoh-pico \
    && cd /opt/zenoh-pico && mkdir build && cd build \
    && cmake .. -DCMAKE_BUILD_TYPE=Release -DBUILD_EXAMPLES=OFF -DBUILD_TESTING=OFF \
    && make -j"$(nproc)" && make install && ldconfig

COPY mirror_zenoh.c /opt/mirror_zenoh.c
RUN gcc /opt/mirror_zenoh.c -o /usr/local/bin/mirror_zenoh -Wall -O2 -DZENOH_LINUX \
        -I/usr/local/include -L/usr/local/lib -lzenohpico -lpthread \
    && ldconfig

# O trace nodeN.csv é montado em /trace.csv; config por NODE_ID/ROUTER_IP via environment.
CMD ["/bin/bash"]
