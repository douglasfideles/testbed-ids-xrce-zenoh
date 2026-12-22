FROM ubuntu:22.04
# Espelho apt opcional p/ redes que não alcançam archive.ubuntu.com (ex.: VPS iotedu):
#   docker build --build-arg APT_MIRROR=br.archive.ubuntu.com ...   (vazio = padrão)
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then sed -i "s#http://archive.ubuntu.com#http://$APT_MIRROR#g; s#http://security.ubuntu.com#http://$APT_MIRROR#g" /etc/apt/sources.list; fi
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends iw rfkill \
        build-essential cmake git python3 libasio-dev libtinyxml2-dev \
        ca-certificates iputils-ping iproute2 ethtool \
    && rm -rf /var/lib/apt/lists/*

# eProsima Micro-XRCE-DDS-Agent v3.0.2 (superbuild baixa/compila Fast-CDR etc).
RUN git clone --depth 1 -b v3.0.2 https://github.com/eProsima/Micro-XRCE-DDS-Agent.git /opt/Micro-XRCE-DDS-Agent \
    && cd /opt/Micro-XRCE-DDS-Agent && mkdir build && cd build \
    && cmake -DUAGENT_BUILD_EXECUTABLE=ON .. \
    && make -j"$(nproc)" && make install && ldconfig

EXPOSE 8888/udp
# Iniciado pelo runner:  MicroXRCEAgent udp4 -p 8888
CMD ["/bin/bash"]
