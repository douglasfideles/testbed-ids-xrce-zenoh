#!/usr/bin/env bash
# Compila a Micro-XRCE-DDS-Client 3.0.2 + Micro-CDR 2.0.2 (x86_64) e os 7 ataques de
# protocolo XRCE-DDS do NetSecBed -> /opt/bin (nomes = `bin:` da campanha xp_*). Roda
# DENTRO do build da imagem (tem internet, ao contrário do Pi do D1). Espelha install.sh/
# compile.sh de cada ataque em ataques/attackers/xrce-dds-*, com SUPERBUILD=OFF (como no D1).
set -e
cd /opt

echo "== Micro-CDR v2.0.2 =="
git clone --depth 1 -b v2.0.2 https://github.com/eProsima/Micro-CDR.git
cd Micro-CDR && mkdir -p build && cd build
cmake .. >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
ldconfig
cd /opt

echo "== Micro-XRCE-DDS-Client v3.0.2 (superbuild OFF, sem exemplos) =="
git clone --depth 1 -b v3.0.2 https://github.com/eProsima/Micro-XRCE-DDS-Client.git
cd Micro-XRCE-DDS-Client && mkdir -p build && cd build
cmake .. -DUCLIENT_SUPERBUILD=OFF -DUCLIENT_BUILD_EXAMPLES=OFF >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
ldconfig
cd /opt

echo "== compila os 7 ataques XRCE -> /opt/bin =="
DDS_CFLAGS="-Wall -O2 -I/usr/local/include -I/usr/local/microcdr-2.0.2/include"
DDS_LIBS="-L/usr/local/lib -L/usr/local/microcdr-2.0.2/lib -lmicroxrcedds_client -lmicrocdr -lpthread"
mkdir -p /opt/bin
for f in /tmp/px/*.c; do
    n=$(basename "$f" .c)
    gcc "$f" -o "/opt/bin/$n" $DDS_CFLAGS $DDS_LIBS
    echo "  built $n"
done
chmod +x /opt/bin/*
echo "== OK: binários em /opt/bin =="; ls /opt/bin
