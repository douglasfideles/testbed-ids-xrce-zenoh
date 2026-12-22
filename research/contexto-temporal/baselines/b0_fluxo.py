"""B0: só as features por fluxo (o que o grupo usa hoje: 33 no XRCE-DDS, 57 no Zenoh). Nenhuma feature nova."""
import pandas as pd

USE_BASE = True


def features(ctx: pd.DataFrame) -> pd.DataFrame:
    return pd.DataFrame(index=ctx.index)
