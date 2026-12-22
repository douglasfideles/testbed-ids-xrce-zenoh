# firmware/

- `esp32-zenoh/`: ESP-IDF project of the Zenoh node (zenoh-pico 1.10.1, client mode, publishes telemetry from a trace segment). Build: clone zenoh-pico at tag 1.10.1 next to this repository, create `sdkconfig.secret` with `CONFIG_ZPUB_WIFI_PASS`, then `idf.py build` with one of the `sdkconfig.nodeN` files.
- `traces_edge-iiotset/`: the trace segments replayed by the nodes (`nodeN.csv`); `README.md` and `FIDELIDADE.md` describe how they were cut.

The XRCE-DDS node firmware is in https://github.com/douglasfideles/esp32-Micro-XRCE-DDS-Client.
