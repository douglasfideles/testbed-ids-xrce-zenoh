#!/bin/bash
# extrai post_pass (wifi_round.sh) e post (recap_extra.sh) e roda com um post_compact.sh falso que sai com rc dado
cd $(dirname $0); mkdir -p stub; HERE=$PWD/stub; BASE=$PWD; PROTO=zenoh; name=recapx; gap=20
say() { echo "say: $*"; }
eval "$(sed -n '/^post_pass() {/,/^}/p' /mnt/d/PROJETOS/react/Git/testbed-ids-xrce-zenoh/d2-emulation/wifi/wifi_round.sh)"
eval "$(sed -n '/^post() {/,/^}/p' /mnt/d/PROJETOS/react/Git/testbed-ids-xrce-zenoh/d2-emulation/wifi/recap_extra.sh)"
for rc in 0 2 1; do
  printf '#!/bin/bash\necho "stub $*"; exit %s\n' $rc > stub/post_compact.sh; chmod +x stub/post_compact.sh
  echo "--- post_compact rc=$rc"; post_pass flood; echo "  wifi_round post_pass -> $?"
  ( post; echo "  recap_extra post -> $? (continua)" ); echo "  recap_extra subshell rc=$?"
done
