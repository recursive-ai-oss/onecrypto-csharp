#!/usr/bin/env bash
# Fetches the signed Office files of Apache POI's test data at a pinned commit into $ONECRYPTO_VECTORS/poi-xmldsign
# (default ~/onecrypto/vectors). The POI repository is Apache-2.0; where each file was first made is not recorded, so nothing is committed here.
set -euo pipefail
COMMIT=ecfbf38970c73cc48e33dab65238af509dfbe74a
dest=${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}/poi-xmldsign
mkdir -p "$dest"
while read -r sha name; do
  curl -fsSL -o "$dest/$name" "https://raw.githubusercontent.com/apache/poi/$COMMIT/test-data/xmldsign/$name"
  echo "$sha  $dest/$name" | sha256sum -c --quiet
done <<'LIST'
9b29a40d57508d1f53d1066792c2da0064a4c36110949d1fad52119ede0ab05e  hello-world-signed.docx
d119d8160dc912d639cbe8047c526c6dc58ca9dcd6b51bd5870c247d64413163  hello-world-signed.pptx
e95ff2845328a023bb326f99c01a6acbe156a834aec4dd965944adbd03a5277a  hello-world-signed-twice.docx
22e2d0f6f1a413d011fbdeba4c386ce842570f1cffc66c4f85956137d86a8f1d  hello-world-signed.xlsx
f7bbd397b77bc8556bd2f15437edbe871d5536f8779eaee06b917337fee5f7cf  hyperlink-example-signed.docx
bc55c0362722818823a6dd95f8e0ca9869e179ace972a0915241feb4677bde5f  ms-office-2010-signed.docx
4d925d282dcca86e62b6716647a458246f8b9ea0eae0ec6664bbbf5a3f91bce1  ms-office-2010-signed.pptx
4cbd8cbe613f036b7a0c779ffaaec7c5838710896c6ef26b3f27410d25d5ce45  ms-office-2010-signed.xlsx
759682d4b9d443a5504827ec56479e9c39e7c0ffb1340f0a325776b0325108c8  signed.docx
LIST
echo "fetched into $dest"
