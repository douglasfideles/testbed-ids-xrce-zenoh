#!/bin/bash
# refaz os zips do dataset final (os anteriores eram da 1a montagem) e o SHA256SUMS
cd /root/analise
python3 - <<"PY"
import os, zipfile
A, NEW, UP = "/root/analise", "D2-wifi", "/root/analise/datasets-upload/d2-wifi"
for fam, var in (("limpos", "limpo"), ("sem-ruido", "sem-ruido")):
    src = os.path.join(A, f"datasets-{fam}", NEW); zp = os.path.join(UP, f"{var}_{NEW}.zip")
    with zipfile.ZipFile(zp + ".tmp", "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for f in sorted(os.listdir(src)):
            z.write(os.path.join(src, f), f"{var}/{NEW}/{f}")
    os.replace(zp + ".tmp", zp); print(os.path.basename(zp), os.path.getsize(zp), flush=True)
    with zipfile.ZipFile(zp) as z:
        for i in z.infolist(): print("  ", i.filename, i.file_size, "%04d-%02d-%02d %02d:%02d" % i.date_time[:5], flush=True)
PY
rc=$?
( cd datasets-upload/d2-wifi && sha256sum *.zip *.tgz *.tar > SHA256SUMS.txt && cat SHA256SUMS.txt )
echo "REZIP_FIM $rc"
