#!/bin/sh
# The GnuTLS peer's OpenPGP key for the RFC 6091 scenarios, made by gpg:
# RSA 2048 primary key that certifies, signs and authenticates, user ID
# "gnutls-peer", SHA-256 self-signature, no expiry, no passphrase (a
# throwaway test key for the run's isolated network).
#   gnutls-openpgp-keygen.sh DIR   -> DIR/gnutls.pub, DIR/gnutls.sec
set -eu
dir=$1
mkdir -p "$dir"
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
gpg_() { gpg --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }
gpg_ --cert-digest-algo SHA256 --quick-gen-key gnutls-peer rsa2048 sign,auth never
gpg_ --export gnutls-peer > "$dir/gnutls.pub"
gpg_ --export-secret-keys gnutls-peer > "$dir/gnutls.sec"
gpgconf --kill gpg-agent
rm -rf "$GNUPGHOME"
chmod 0755 "$dir"
chmod 0644 "$dir/gnutls.pub" "$dir/gnutls.sec"
