#!/usr/bin/env python3
"""Exercise CRL certificate authentication against OpenSSL in Docker."""

import argparse
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

import e2e


PROBE = r"""
set -eu
umask 077
openssl ecparam -name prime256v1 -genkey -noout -out target.key
openssl ecparam -name prime256v1 -genkey -noout -out attacker.key
openssl req -new -x509 -key target.key -out target.pem -subj /CN=Target-CA \
  -days 30 -sha256 -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
openssl req -new -x509 -key attacker.key -out attacker.pem -subj /CN=Target-CA \
  -days 30 -sha256 -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
openssl ecparam -name prime256v1 -genkey -noout -out victim.key
openssl ecparam -name prime256v1 -genkey -noout -out forged.key
openssl req -new -key victim.key -out victim.csr \
  -subj /CN=victim.example >/dev/null 2>&1
openssl req -new -key forged.key -out forged.csr \
  -subj /CN=attacker.example >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:victim.example' > victim.ext
printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:attacker.example' > forged.ext
serial="$(openssl rand -hex 16)"
openssl x509 -req -in victim.csr -CA target.pem -CAkey target.key \
  -set_serial "0x$serial" -days 30 -sha256 -extfile victim.ext \
  -out victim.pem >/dev/null 2>&1
openssl x509 -req -in forged.csr -CA attacker.pem -CAkey attacker.key \
  -set_serial "0x$serial" -days 30 -sha256 -extfile forged.ext \
  -out forged.pem >/dev/null 2>&1

browntls cert verify victim.pem --roots target.pem > victim.out
browntls cert verify forged.pem --roots attacker.pem > forged.out
if browntls cert verify forged.pem --roots target.pem \
  > forged-target.out 2> forged-target.err; then
  echo 'foreign-signed certificate verified under the target CA' >&2
  exit 11
fi
grep -q InvalidSignatureForPublicKey forged-target.err
if browntls crl create --ca-cert target.pem --ca-key target.key \
  --revoke-cert forged.pem -o forged.crl > create.out 2> create.err; then
  echo 'foreign-signed certificate was accepted for CRL creation' >&2
  exit 12
else
  status=$?
  test "$status" -eq 2
fi
grep -q InvalidSignatureForPublicKey create.err
test ! -e forged.crl
echo 'foreign-signed certificate rejected without CRL output'

browntls crl create --ca-cert target.pem --ca-key target.key \
  --revoke-cert victim.pem -o valid.crl
browntls crl inspect valid.crl --ca-cert target.pem > inspect.out
grep -q 'Signature: valid' inspect.out
echo 'genuinely issued certificate accepted; CRL signature valid'

openssl s_server -accept 127.0.0.1:38471 -cert victim.pem -key victim.key \
  -quiet -naccept 2 > server.out 2> server.err &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true' EXIT
sleep 0.3
if ! timeout 8 openssl s_client -connect 127.0.0.1:38471 \
  -servername victim.example -verify_hostname victim.example \
  -CAfile target.pem -verify_return_error -brief </dev/null \
  > baseline.out 2> baseline.err; then
  echo 'baseline TLS handshake failed' >&2
  cat baseline.err >&2
  exit 13
fi
grep -q 'Verification: OK' baseline.err
if timeout 8 openssl s_client -connect 127.0.0.1:38471 \
  -servername victim.example -verify_hostname victim.example \
  -CAfile target.pem -CRL valid.crl -crl_check -verify_return_error \
  -brief </dev/null > revoked.out 2> revoked.err; then
  echo 'genuine revocation did not reject the TLS peer' >&2
  exit 14
fi
grep -qi 'certificate revoked' revoked.err
echo 'OpenSSL TLS handshake accepted baseline and rejected genuine revocation'
"""


def run(*args, input_text=None, timeout=120, check=True):
    result = subprocess.run(
        args, cwd=e2e.REPO_ROOT, input=input_text, text=True,
        capture_output=True, timeout=timeout, check=False,
    )
    if check and result.returncode:
        raise RuntimeError(
            f"{args[0]} exited {result.returncode}: "
            f"{result.stdout[-1200:]} {result.stderr[-1800:]}"
        )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="built musl browntls CLI")
    parser.add_argument("--build-peer", action="store_true", help="build pinned OpenSSL image")
    args = parser.parse_args()
    cli = args.cli.resolve()
    if not cli.is_file() or not os.access(cli, os.X_OK):
        parser.error(f"{cli} is not an executable CLI")

    run_id = secrets.token_hex(6)
    image = f"browntls-crl-signature:{run_id}"
    container = f"browntls-crl-signature-{run_id}"
    label = f"{e2e.LABEL}={run_id}"
    try:
        if args.build_peer:
            e2e.build_peer_image("alpine")
        if not e2e.image_exists(e2e.peer_image_tag("alpine")):
            raise RuntimeError("pinned OpenSSL peer image is missing; pass --build-peer")
        with tempfile.TemporaryDirectory(prefix="browntls-crl-e2e-") as temp:
            context = Path(temp)
            shutil.copy2(cli, context / "browntls")
            dockerfile = (
                f"FROM {e2e.peer_image_tag('alpine')}\n"
                "COPY browntls /usr/local/bin/browntls\n"
            )
            run("docker", "build", "--pull=false", "--label", label, "-t", image,
                "-f", "-", str(context), input_text=dockerfile, timeout=300)
        result = run(
            "docker", "run", "--rm", "-i", "--name", container,
            "--label", label, "--network", "none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=128", "--user=65532:65532", "--env=HOME=/tmp",
            "--tmpfs=/case:rw,noexec,nosuid,mode=1777,size=32m",
            "--tmpfs=/tmp:rw,noexec,nosuid,mode=1777,size=16m",
            "--workdir=/case", "--entrypoint=sh", image, "-s",
            input_text=PROBE, timeout=90,
        )
        print(f"CLI SHA-256: {hashlib.sha256(cli.read_bytes()).hexdigest()}")
        print(result.stdout, end="")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"CRL Docker E2E failed: {error}", file=sys.stderr)
        return 1
    finally:
        run("docker", "rm", "-f", container, check=False)
        run("docker", "image", "rm", image, check=False)


if __name__ == "__main__":
    sys.exit(main())
