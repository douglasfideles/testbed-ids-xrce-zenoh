# attacks/

Runs on the attacker (Orange Pi Zero 2W).

- `orchestrator.py`: reads a campaign schedule (`configs/frozen/*.yaml`), starts each attack in its window and writes the label log (`labels-*.csv`).
- `rogue_xrce.py`, `rogue_zenoh.py`: RoguePublisher clients.
- `orchestrator@.service`: systemd unit, one instance per protocol.

Scan, DoS, MitM, Fuzzing and DiscoveryFlood use `nmap`, `hping3`, `arpspoof` and scripted senders called by the orchestrator.
