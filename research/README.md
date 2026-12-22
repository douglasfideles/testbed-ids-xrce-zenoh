# Analysis scripts

These scripts ran after the datasets were frozen. They read the flow tables and the outputs of `processing/transfer_xai.py`, and they wrote the result tables cited in the dissertation. Most of them expect the analysis host's folder layout; the paths are set at the top of each script. The dissertation figures are redrawn from these result tables by [FideLens](https://github.com/douglasfideles/FideLens) (`python -m src.cli figures`), which keeps byte copies of the tables it reads in `figures/sources`. Those tables are run outputs and are not versioned here.

| Folder | What it produces | Used in |
|---|---|---|
| `contexto-temporal` | Context features per time window (KDD-style counts, AfterImage statistics, source-rate only) and the held-out test of each family. `dos-scan/mods/ds_taxa_so_origem.py` is one of the four hashed scripts. | Temporal-context results |
| `v6-pos/replicas` | Non-inferiority verdict over the three EMU-3 captures and EMU-10, and the PHY-Test Benign flows that the emulated Zenoh model calls RoguePublisher. | `fig_noninferiority`, `fig_benign_rp_rst` |
| `v6-pos/v62a` | The same verdict for the Zenoh v6.2 captures (`veredito-r5-2000.txt`) and the Benign-to-RoguePublisher errors per seed (`erro-bn-rp-r5.txt`). | `fig_noninferiority`, `fig_benign_rp_rst`, `fig_calibration` |
| `v6-pos/poder-do-teste` | Paired window bootstrap on PHY-Test and the power of the non-inferiority test. | `fig_power` |
| `v6-pos/similaridade-explicacoes` | SHAP and mutual-information rankings and their Jaccard overlap between physical and emulated data (`shap_variantes.csv`, `mi2_jaccard.csv`). | `fig_shap_mi` |
| `v6-pos/netsecbed` | NetSecBed transfer: floor between halves, per-class pairs, attack-only macro-F1. | `fig_netsecbed` |
| `v6-pos/xrce-contexto` | XRCE-DDS with context features, including EMU-10 cut to its first three nodes. | XRCE-DDS context results |
| `v6-pos/zenoh` | Zenoh diagnostics: bootstrap of the macro-F1 gap, which Benign flows become RoguePublisher (short node sessions right after a DiscoveryFlood), duplicated flows, ports and sessions. | Zenoh error analysis |

Three figures read results produced outside this folder: `fig_perclass_f1` (per-class F1 of the transfer test, `processing/transfer_xai.py`), `fig_ladder` (the EMU-100 calibration rungs, `docs/v6/D3-100`) and `fig_similarity_summary` (the EMU-3 verdict for Zenoh and XRCE-DDS from `spec-review/resolver/transfer/scripts/pareado.py`, saved with the EMU-100 run under `lacunas/D3-100/out/veredito-zenoh-xrce/`, plus the tables of `fig_perclass_f1` and `fig_noninferiority`).
