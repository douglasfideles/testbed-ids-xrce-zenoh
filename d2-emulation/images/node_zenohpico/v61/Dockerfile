# v6.1 (pós-hoc; docs/v6/ADENDO-v6.1.md): a imagem congelada do nó Zenoh + patch do envio TCP do zenoh-pico.
# O patch só age com ZP_TCP_EOR=1 e/ou ZP_TCP_SNDBUF=<bytes> no ambiente; sem as variáveis o nó se comporta
# como o congelado. A imagem congelada (d2/node_zenohpico) e o Dockerfile dela não mudam.
#   docker build -t d2/node_zenohpico:v61 d2-emulation/images/node_zenohpico/v61
ARG BASE=d2/node_zenohpico
FROM ${BASE}
COPY zp_tcp_v61.patch /opt/zp_tcp_v61.patch
RUN cd /opt/zenoh-pico && patch -p1 < /opt/zp_tcp_v61.patch \
    && cd build && make -j"$(nproc)" && make install && ldconfig \
    && gcc /opt/mirror_zenoh.c -o /usr/local/bin/mirror_zenoh -Wall -O2 -DZENOH_LINUX \
        -I/usr/local/include -L/usr/local/lib -lzenohpico -lpthread \
    && ldconfig
CMD ["/bin/bash"]
