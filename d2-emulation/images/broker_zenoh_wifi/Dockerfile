# Broker Zenoh para o backend Wi-Fi (Mininet-WiFi/Containernet): roda numa ÚNICA estação Docker
# (o Pi do D1 é uma estação Wi-Fi), então precisa, no mesmo container: o router zenohd, o sink
# (subscriber, como no Pi — localhost, invisível ao pcap), tcpdump (captura na wlan da estação =
# wlan0 do Pi), iw (associação Mininet-WiFi) e, opcional, dnsmasq (DHCP).
#
# zenohd: o binário da imagem oficial eclipse/zenoh é musl (Alpine) e NÃO roda nesta base Debian
# (interpretador /lib/ld-musl, _Unwind_Resume ausente). Usa-se o build GLIBC do MESMO zenoh 1.10.1
# (release oficial x86_64-unknown-linux-gnu). ZENOH_URL pode apontar p/ um espelho interno.
FROM python:3.11-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends iw rfkill \
        iproute2 iputils-ping ethtool tcpdump dnsmasq ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir eclipse-zenoh==1.10.1
ARG ZENOH_URL=https://download.eclipse.org/zenoh/zenoh/1.10.1/zenoh-1.10.1-x86_64-unknown-linux-gnu-standalone.zip
RUN curl -fsSL "$ZENOH_URL" -o /tmp/zenoh.zip \
    && python3 -c "import zipfile; zipfile.ZipFile('/tmp/zenoh.zip').extractall('/tmp/zx')" \
    && cp /tmp/zx/zenohd /usr/local/bin/zenohd \
    && cp /tmp/zx/libzenoh_plugin_*.so / 2>/dev/null || true \
    && rm -rf /tmp/zenoh.zip /tmp/zx
COPY zenoh_sink.py /zenoh_sink.py
RUN chmod +x /usr/local/bin/zenohd /zenoh_sink.py \
    && /usr/local/bin/zenohd --version
# Serviços iniciados pelo topo_wifi.py pós-boot (zenohd + sink + tcpdump).
CMD ["/bin/bash"]
