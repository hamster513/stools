#!/bin/sh
# Microsoft signs Alpine APKs separately; verify before --allow-untrusted.
set -eu
case "$(uname -m)" in
  aarch64) arch=arm64 ;;
  x86_64) arch=amd64 ;;
  *) echo "Unsupported ODBC architecture" >&2; exit 1 ;;
esac
apk add --no-cache --virtual .odbc-verifier curl gnupg
odbc_tmp=$(mktemp -d)
export GNUPGHOME="$odbc_tmp/gnupg"
mkdir -m 700 "$GNUPGHOME"
cd "$odbc_tmp"
pkg="msodbcsql18_18.7.2.1-1_${arch}.apk"
base=https://download.microsoft.com/download/5b705670-6f53-4df8-a084-d6c6098d95d7
curl -fsSL --retry 3 "$base/$pkg" -o "$pkg"
curl -fsSL --retry 3 "$base/${pkg%.apk}.sig" -o driver.sig
curl -fsSL --retry 3 https://packages.microsoft.com/keys/microsoft.asc -o microsoft.asc
fingerprint=$(gpg --show-keys --with-colons microsoft.asc 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
[ "$fingerprint" = BC528686B50D79E339D3721CEB3E94ADBE1229CF ]
gpg --batch --import microsoft.asc
gpg --batch --verify driver.sig "$pkg"
apk add --no-cache krb5 unixodbc libstdc++
apk add --no-cache --allow-untrusted "./$pkg"
odbcinst -q -d -n 'ODBC Driver 18 for SQL Server'
cd /
rm -rf "$odbc_tmp"
apk del .odbc-verifier
