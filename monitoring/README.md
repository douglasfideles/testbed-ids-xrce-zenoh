# monitoring/

- `monitor.sh`: read-only status of a running campaign, from the researcher PC over SSH: capture, pcap growth, label logs, power health, nodes publishing and clock sync.
- `pull-pcaps.sh`: copies the closed hourly pcaps from the Pi with a bandwidth limit.
- `dashboard.py` and `testbed-dashboard.service`: offline web dashboard served by the Pi.

The researcher PC (192.168.0.100) is excluded by the capture filter, so this traffic does not enter the pcaps.
