#!/bin/sh
# Generate a throwaway three-level ECDSA P-256 PKI with OCSP responses for
# the RFC 6961 (`status_request_v2`, `ocsp_multi`) scenario into the
# directory given as the first argument (a per-run Docker volume): a root,
# an intermediate it issued, and a server certificate for the name given as
# the second argument that the intermediate issued.
#
#   root.pem           the trust anchor
#   chain.pem          server certificate, then intermediate
#   server.key         the server's key
#   leaf.ocsp          "good" for the server certificate, from the
#                      intermediate
#   inter.ocsp         "good" for the intermediate, from the root
#   inter-revoked.ocsp "revoked" for the intermediate, from the root
#
# Responses are DER, signed by the issuer itself, with SHA-1 CertIDs (the
# OpenSSL default) and valid for a day. Keys are world-readable because the
# browntls image runs as an unprivileged user; they live only as long as
# the test run's volume.
set -eu

out="${1:?usage: gen-ocsp-pki.sh <directory> <server-name>}"
server_name="${2:?usage: gen-ocsp-pki.sh <directory> <server-name>}"
mkdir -p "${out}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

key() {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"
}

key "${work}/root.key"
openssl req -x509 -new -key "${work}/root.key" -subj "/CN=browntls e2e OCSP root" -days 2 \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign \
  -out "${out}/root.pem"

printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' \
  > "${work}/inter.ext"
key "${work}/inter.key"
openssl req -new -key "${work}/inter.key" -subj "/CN=browntls e2e OCSP intermediate" \
  -out "${work}/inter.csr"
openssl x509 -req -in "${work}/inter.csr" -CA "${out}/root.pem" -CAkey "${work}/root.key" \
  -set_serial 2 -days 2 -extfile "${work}/inter.ext" -out "${work}/inter.pem"

printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' \
  "${server_name}" > "${work}/server.ext"
key "${out}/server.key"
openssl req -new -key "${out}/server.key" -subj "/CN=${server_name}" -out "${work}/server.csr"
openssl x509 -req -in "${work}/server.csr" -CA "${work}/inter.pem" -CAkey "${work}/inter.key" \
  -set_serial 3 -days 2 -extfile "${work}/server.ext" -out "${work}/server.pem"
cat "${work}/server.pem" "${work}/inter.pem" > "${out}/chain.pem"
cp "${work}/server.pem" "${out}/server.pem"
cp "${work}/inter.pem" "${out}/inter.pem"

# respond NAME CERT ISSUER ISSUER_KEY STATUS: an OCSP response from ISSUER
# about CERT (serial in the index), STATUS V (good) or R (revoked).
respond() {
  serial="$(openssl x509 -in "$2" -noout -serial | cut -d= -f2)"
  revoked=""
  if [ "$5" = R ]; then
    revoked="$(date -u +%y%m%d%H%M%SZ)"
  fi
  printf '%s\t%s\t%s\t%s\tunknown\t%s\n' "$5" 491231235959Z "${revoked}" "${serial}" \
    "/CN=$(basename "$2" .pem)" > "${work}/index.txt"
  openssl ocsp -issuer "$3" -cert "$2" -no_nonce -reqout "${work}/$1.req"
  openssl ocsp -index "${work}/index.txt" -rsigner "$3" -rkey "$4" -CA "$3" \
    -reqin "${work}/$1.req" -respout "${out}/$1.ocsp" -ndays 1 > /dev/null
}

respond leaf "${work}/server.pem" "${work}/inter.pem" "${work}/inter.key" V
respond inter "${work}/inter.pem" "${out}/root.pem" "${work}/root.key" V
respond inter-revoked "${work}/inter.pem" "${out}/root.pem" "${work}/root.key" R

chmod 0755 "${out}"
chmod 0644 "${out}"/*
