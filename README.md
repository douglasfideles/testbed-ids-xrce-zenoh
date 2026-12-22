# Physical and emulated IoT testbeds for intrusion detection (Zenoh and XRCE-DDS)

Code for the master's dissertation *From Physical to Emulated IoT Testbeds: A Multidimensional Assessment of Data Fidelity for Intrusion Detection in Zenoh and XRCE-DDS* (Douglas Rodrigues Fideles, advisor Prof. Dr. Silvio Ereno Quincozes, PPGES, Universidade Federal do Pampa, 2026).

The repository holds the code that captured, labelled and analysed the datasets: the physical testbed (ESP32 nodes, Raspberry Pi broker, Orange Pi attacker), the emulated testbed on Mininet-WiFi, the frozen attack schedules, the label logs, the processing pipeline and the analysis scripts. The datasets are on Kaggle (account `douglasrfideles`):

- Official set: https://www.kaggle.com/datasets/douglasrfideles/zenoh-xrce-dds-iot-ids-physical-vs-emulated
- Replicas and older emulator versions: https://www.kaggle.com/datasets/douglasrfideles/zenoh-xrce-dds-iot-ids-replicas-and-versions

Packet captures and flow tables are not stored here.

## Layout

| Folder | Contents |
|---|---|
| `firmware/esp32-zenoh` | ESP-IDF project of the Zenoh node: the application (`main/`) and a build wrapper for zenoh-pico 1.10.1, which expects an unmodified clone of zenoh-pico at tag 1.10.1 next to this repository. The lab SSID is in `sdkconfig.defaults` and the Wi-Fi password goes in `sdkconfig.secret`, which is not versioned; `sdkconfig.nodeN` sets the node ID. |
| `firmware/traces_edge-iiotset` | The trace segments replayed by the nodes, physical and emulated (`node1.csv` to `node4.csv`). |
| `configs` | Campaign schedules and the scripts that rebuilt and froze them (`rebuild_classic_schedule.py`, `gen_campaign_3d.py`, `shift_campaign.py`). `configs/frozen` holds the four frozen schedules used by every dataset (36-hour classic and 12-hour NetSecBed campaigns, one per protocol) and their SHA-256 sums. |
| `attacks` | Attack orchestrator and the RoguePublisher clients. |
| `automation` | Campaign controllers and watchdogs of the Pi and the Orange Pi, and their systemd units. |
| `capture`, `services` | Capture unit (`tcpdump` on the Pi's wired port) and the broker services, including the Zenoh sink that the emulation also uses. |
| `labels` | Label logs of the physical runs, one row per attack window, so that every flow label can be traced back to its window: `run3` to `run5` are the early runs (the `run3` XRCE-DDS log was rebuilt from the pcap, see `run3/REBUILD-NOTES.md`), `run6` and `run6-dp` are NSB-PHY-1, `run7` is PHY-Test and `nsb-c2` is NSB-PHY-2. PHY-Train comes from `run4` (XRCE-DDS) and `run5` (Zenoh). |
| `processing` | Flow export, labelling, cleaning, feature extraction and the detector transfer test (`transfer_xai.py`, `extract_features.py`). |
| `d2-emulation` | Emulated testbed. `images/` has the container images of nodes, brokers and attacker (the attacker is built in three layers: `attacker/Dockerfile` with the 6 Zenoh NetSecBed binaries, `Dockerfile.xrce` adding the 7 XRCE-DDS ones, tagged `d2/attacker:unified`, and `Dockerfile.v6` adding the v6 orchestrator; `docs/v6/PREREG.md` records the digests), and the package lists of the two Python images used for checks and analysis (`images/analysis`, `images/xai`; both on `python:3.11`); `wifi/` has the Mininet-WiFi topology, slice runner, acceptance checks, calibration rounds, the scenario files (`wifi/scenarios/v6`, `wifi/v61`, `wifi/v62`, `wifi/d3-100`) and `build_wmd_bigbuf.sh`, which builds `wmediumd` with a larger netlink buffer. The Docker bridge emulation, used before Wi-Fi, is at the folder root. Emulated schedules and label logs are generated at run time from the frozen schedules (`gen_campaign_emu.sh` with `BASE_CAMPAIGN_DIR=configs/frozen`). |
| `docs/v6` | Pre-registration of emulator version 6 (`PREREG.md`), its post hoc addendum (`ADENDO-v6.1.md`), the design plan (`PLANO-V6.md`), host provisioning (`PROVISIONAMENTO.md`), the calibration windows (`janelas-calibracao.csv`), and the scripts of unit and pilot tests (`codigo`, `pilotos`), quality diagnostics (`qualidade`), calibration (`calibracao`), first opening of the test data (`abertura`), schedule freezing (`congelamento`) and the 100-node capture (`D3-100`). |
| `manifests` | Manifests of the official emulated datasets: acceptance result of each capture slice, scenario file, container image digests, `wmediumd` build and the MD5 of every script used. |
| `research` | Analysis scripts behind the results (`research/README.md` maps each folder to the figures and results it feeds; the figures themselves are redrawn by [FideLens](https://github.com/douglasfideles/FideLens)): replicas, power of the test, similarity and explanations, XRCE-DDS context features, NetSecBed (`v6-pos`), and the context features of `contexto-temporal` (run from that folder, as they import `ctxlib`; `dos-scan-diag` is a link to `dos-scan`, the folder name the analysis scripts expect). |
| `spec-review/resolver/transfer/scripts` | `pareado.py`, the paired test against the physical floor. |

Most comments, some documents and some file names are in Portuguese. The XRCE-DDS node firmware is in https://github.com/douglasfideles/esp32-Micro-XRCE-DDS-Client.

## Dataset names

Scripts use the internal names of the datasets. The dissertation and Kaggle use descriptive names:

| Kaggle and dissertation | Internal folder |
|---|---|
| PHY-Train | `D1-v6` (earlier cleaning: `D1`) |
| PHY-Test | `D1-r2` |
| EMU-3 | `D2-wifi-v6` (XRCE-DDS), `D2-wifi-v6.2` (Zenoh); replicas `-r2` to `-r5`; Zenoh v6.1 `D2-wifi-v6.1` |
| EMU-10 | `D3-wifi-v6` (XRCE-DDS), `D3-wifi-v6.1` (Zenoh) |
| EMU-100 | `D3-wifi-v6-n100`, `D3-wifi-v6.2-n100` |
| NSB-PHY-1, NSB-PHY-2 | `D1-proto`, `NSB-fisico-c2` |
| NSB-EMU | `NetSecBed-wifi-v6` (XRCE-DDS), `NetSecBed-wifi-v6.1` (Zenoh) |

Folders ending in `-v6f` or `-v62f` (for example `D2-wifi-v6f`) join the XRCE-DDS v6 file with the Zenoh v6.1 or v6.2 file of the same dataset, and `D3-wifi-v6f-n3` is EMU-10 restricted to nodes 1 to 3.

## Checksums

The dissertation lists the SHA-256 of four analysis scripts (Appendix "Artefacts, versions and checksums"). They match these files:

| File | SHA-256 |
|---|---|
| `processing/transfer_xai.py` | `156d83e6ad9db03eeedfc4d4371e0133eff3a293253cac4e6bdc5d290ab30c58` |
| `processing/extract_features.py` | `488389993c28d74cc8c2c7ef7457c86070d7f1a6194dc946562b716d279e23d3` |
| `research/contexto-temporal/dos-scan/mods/ds_taxa_so_origem.py` | `8cd8c9f9cbec2ee13fd534b25500906fdeda3fcd991be5274fed17881b819e32` |
| `spec-review/resolver/transfer/scripts/pareado.py` | `9f2d5ff97198aa9960675dfebb5bd2b48345428926fafcb84235bf34b7dcc0c4` |

`docs/v6/PREREG.md` has the SHA-256 recorded in every manifest (`f788459327a7dd708fa79341a8d9e7377e4f7e522c18c80865d5b70c5c30d6be`). The manifests also record the MD5 of each emulation script at capture time; `d2-emulation/wifi/topo_wifi.py` is the XRCE-DDS version of the last capture (EMU-100). Zenoh v6.1 and v6.2 apply `wifi/v61/topo_wifi.v61.patch` and `wifi/v62/topo_wifi.v62.patch` on top of it (`lote_v61.sh` and the v6.2 queue scripts do this), and `wifi/v62/lwip_rst.py` is the session-reset injector of v6.2. The scenario file of each official capture matches the SHA-256 in its manifest.

## Running it

The scripts were written for one lab and a few cloud machines, so they expect the lab addresses (192.168.0.0/24, broker at .101, attacker at .102) and some fixed paths. Secrets are read from the environment (for example `TESTBED_SUDO_PW`) or from files kept out of the repository. Software versions: zenoh-pico and `zenohd` 1.10.1, Micro XRCE-DDS Client and Agent 3.0.2, ESP-IDF v5.5, Ubuntu 24.04 with Mininet-WiFi 2.7, Python 3.11 with the packages of `d2-emulation/images/xai/requirements.txt` (NFStream 6.6.0, scikit-learn 1.9.1, XGBoost 3.2.0).

## Building the emulation

The emulation runs on an Ubuntu 24.04 host with `mac80211_hwsim` (a cloud VM; the WSL2 kernel lacks it). `docs/replicas/runbook-d2-wifi-vps.md` walks through a full round, and `docs/v6/PROVISIONAMENTO.md` records how the v6 hosts were set up.

1. `d2-emulation/wifi/setup_vps.sh` installs Mininet-WiFi, `wmediumd` and Docker.
2. `d2-emulation/build_images.sh` builds the node, broker, attacker and processing images.
3. The attacker image of v6 is built on top of that one:
   `docker build -t d2/attacker:unified -f images/attacker/Dockerfile.xrce images/attacker`, then
   `docker build -t d2/attacker:v6 -f images/attacker/Dockerfile.v6 images/attacker` (from `d2-emulation/`). Zenoh v6.1 and v6.2 use `images/node_zenohpico/v61/Dockerfile` and `wifi/v62/Dockerfile`.
4. `wmediumd` with the larger netlink buffer: clone wmediumd at commit `63e9fc9` into `/root/wmediumd`, run `wifi/build_wmd_bigbuf.sh` and install the binary as `/opt/wmediumd-bigbuf/wmediumd`, the path the scenarios use.
5. The analysis images `d2/analysis` and `d2/xai` were built by hand on `python:3.11`; their Dockerfiles were not kept, and `images/analysis/requirements.txt` and `images/xai/requirements.txt` list their exact packages.

The XRCE-DDS node firmware of the physical testbed is in its own repository (link above).

## Citation

If you use this code or the datasets, please cite the dissertation above.
