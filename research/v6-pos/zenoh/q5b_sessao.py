# Pergunta 5: a porta de origem do MitM é a da sessão TCP do nó? Fluxos Benign com o mesmo (ip, porta) de cada MitM, por cenário.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
for sc in Z.SCEN:
    df, m = Z.load(sc); c = df.Attack_Type.to_numpy()
    # chave da conexão sem orientação: (ip do nó, porta efêmera do nó)
    node_ip = np.where(m.src_port.to_numpy() == 7447, m.dst_ip.to_numpy(), m.src_ip.to_numpy())
    node_pt = np.where(m.src_port.to_numpy() == 7447, m.dst_port.to_numpy(), m.src_port.to_numpy())
    k = pd.Series(node_ip.astype(str)) + ":" + pd.Series(node_pt.astype(str))
    ben = pd.Series(k[c == "Benign"]).value_counts()
    mk = k[c == "MitM"]
    shared = mk.map(ben).fillna(0)
    tr = (df.split == "train").to_numpy()
    print(f"{sc}: MitM {len(mk)} | com Benign na mesma conexão (ip:porta do nó): {int((shared > 0).sum())} | Benign por conexão de MitM, mediana {shared.median():.0f}"
          f" | conexões distintas dos MitM {mk.nunique()} | portas do nó do MitM {sorted(set(node_pt[c == 'MitM']))[:3]}...{sorted(set(node_pt[c == 'MitM']))[-3:]}")
    b = c == "Benign"; print(f"   Benign com src_port 7447 (fluxo começa no broker): {int((b & (m.src_port.to_numpy() == 7447)).sum())} de {int(b.sum())};"
          f" MitM com src_port 7447: {int(((c == 'MitM') & (m.src_port.to_numpy() == 7447)).sum())}")
Z.log("Q5B_FIM")
