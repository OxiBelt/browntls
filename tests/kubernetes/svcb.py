#!/usr/bin/env python3
"""Qualify HTTPS and SVCB ServiceMode discovery through TLS and DTLS Services."""

import argparse
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import revocation

ROOT = revocation.ROOT
PORTS = {"tls": 4433, "dtls": 4434}
MESSAGE = "phase8"
REPLY = "8esahp"
CERTIFICATE_ERROR = "NotValidForName"


def certificate(directory, hostname):
    def openssl(*args):
        revocation.run("openssl", *args, cwd=directory, seconds=30)

    openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-days", "1", "-subj", "/CN=svcb-test-ca", "-keyout", "ca.key",
            "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-subj", "/CN=svcb-test", "-keyout", "server.key", "-out", "server.csr")
    (directory / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{hostname}\n", encoding="ascii")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "2", "-days", "1", "-extfile", "leaf.ext", "-out", "server.pem")


def dns_name(name):
    labels = name.rstrip(".").encode("ascii").split(b".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError(f"invalid DNS target {name!r}")
    return b"".join(bytes((len(label),)) + label for label in labels) + b"\0"


def svcb_rdata(transport, target, port):
    alpn = b"h2" if transport == "tls" else b"dtls"
    alpn_value = bytes((len(alpn),)) + alpn
    params = (b"\x00\x01" + len(alpn_value).to_bytes(2, "big") + alpn_value +
              b"\x00\x03\x00\x02" + port.to_bytes(2, "big"))
    return b"\x00\x01" + dns_name(target) + params


def pod(name, image, args, secret):
    return revocation.resource("Pod", name, {"metadata": {"name": name, "labels": {"app": name}}, "spec": {
        "restartPolicy": "Never", "automountServiceAccountToken": False,
        "serviceAccountName": "svcb-peer",
        "activeDeadlineSeconds": 120, "containers": [{"name": "peer", "image": image,
        "imagePullPolicy": "Never", "args": args,
        "volumeMounts": [{"name": "pki", "mountPath": "/pki", "readOnly": True}]}],
        "volumes": [{"name": "pki", "secret": {"secretName": secret}}]}})


def wait(kubectl, name, expected_phase=None):
    deadline = time.monotonic() + 110
    while time.monotonic() < deadline:
        phase = kubectl("get", "pod", name, "-o", "jsonpath={.status.phase}", capture=True).strip()
        if phase in {"Succeeded", "Failed"}:
            output = kubectl("logs", name, capture=True, check=False)
            if expected_phase and phase != expected_phase:
                raise RuntimeError(f"{name} ended {phase}: {output[-2000:]}")
            return phase, output
        time.sleep(0.5)
    raise RuntimeError(f"{name} did not finish")


def scenario(kubectl, image, directory, namespace, transport, matched, suffix):
    port = PORTS[transport]
    service_name = f"svcb-{transport}-{suffix}"
    server_name, client_name = f"server-{suffix}", f"client-{suffix}"
    server_secret = f"server-key-{suffix}"
    client_secret = f"client-ca-{suffix}"
    target = f"{service_name}.{namespace}.svc.cluster.local"
    origin = f"origin-{suffix}.example.test"
    cert_dir = directory / suffix
    cert_dir.mkdir()
    certificate(cert_dir, origin)
    rdata = cert_dir / "rdata.bin"
    rdata.write_bytes(svcb_rdata(transport, target, port))
    kubectl("create", "secret", "generic", server_secret,
            f"--from-file=server.pem={cert_dir / 'server.pem'}",
            f"--from-file=server.key={cert_dir / 'server.key'}")
    kubectl("create", "secret", "generic", client_secret,
            f"--from-file=ca.pem={cert_dir / 'ca.pem'}",
            f"--from-file=rdata.bin={rdata}")
    service = revocation.resource("Service", service_name, {"spec": {
        "type": "ClusterIP", "selector": {"app": server_name},
        "ports": [{"port": port, "targetPort": port,
                   "protocol": "TCP" if transport == "tls" else "UDP"}]}})
    server_command = "server" if transport == "tls" else "dtls-server"
    server_args = [server_command, "--listen", f"0.0.0.0:{port}", "--accept", "1",
                   "--cert", "/pki/server.pem", "--key", "/pki/server.key",
                   "--message", MESSAGE, "--tls", "1.3"]
    if transport == "tls":
        server_args.append("--async")
    kubectl("apply", "-f", "-", data=json.dumps({"apiVersion": "v1", "kind": "List",
           "items": [service, pod(server_name, image, server_args, server_secret)]}))
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        logs = kubectl("logs", server_name, capture=True, check=False)
        if '"event":"listening"' in logs:
            break
        phase = kubectl("get", "pod", server_name, "-o", "jsonpath={.status.phase}",
                        capture=True).strip()
        if phase in {"Failed", "Succeeded"}:
            raise RuntimeError(f"{server_name} ended {phase}: {logs[-2000:]}")
        time.sleep(0.5)
    else:
        raise RuntimeError(f"{server_name} did not start listening")

    client_command = "svcb-client"
    client_origin = origin if matched else f"wrong-{origin}"
    client_args = [client_command, transport, client_origin, target, str(port),
                   "/pki/ca.pem", "/pki/rdata.bin"]
    kubectl("apply", "-f", "-", data=json.dumps(pod(client_name, image, client_args, client_secret)))
    phase, output = wait(kubectl, client_name)
    if matched:
        if phase != "Succeeded" or "phase8 reply" not in output:
            raise RuntimeError(f"{transport} SVCB exchange did not confirm the reply: {output[-2000:]}")
    elif phase != "Failed" or CERTIFICATE_ERROR not in output:
        raise RuntimeError(f"wrong {transport} origin did not fail with {CERTIFICATE_ERROR}: {output[-2000:]}")
    print(f"{transport}: {'origin authenticated' if matched else 'wrong origin rejected'}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="built browntls-e2e image")
    parser.add_argument("--profile", required=True, help="existing running minikube profile")
    args = parser.parse_args()
    run_id = secrets.token_hex(4)
    namespace = f"browntls-svcb-{run_id}"
    image = f"browntls-e2e:svcb-{run_id}"
    minikube = lambda *command, **kwargs: revocation.run("minikube", "--profile", args.profile,
                                                          *command, **kwargs)

    def kubectl(*command, **kwargs):
        return minikube("kubectl", "--", "--context", args.profile, "-n", namespace,
                        *command, **kwargs)

    tagged = namespace_created = image_loaded = False
    try:
        revocation.run("docker", "tag", args.image, image)
        tagged = True
        with tempfile.TemporaryDirectory(prefix="browntls-svcb-") as temporary:
            root = Path(temporary)
            archive = root / "image.tar"
            revocation.run("docker", "save", "-o", str(archive), image)
            minikube("image", "load", str(archive), seconds=180)
            image_loaded = True
            kubectl("create", "namespace", namespace)
            namespace_created = True
            kubectl("create", "serviceaccount", "svcb-peer")
            for transport in ("tls", "dtls"):
                for matched, case in ((True, "positive"), (False, "wrong-origin")):
                    scenario(kubectl, image, root, namespace, transport, matched,
                             f"{transport}-{case}-{run_id}")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError) as error:
        print(f"SVCB Kubernetes check failed: {error!r}", file=sys.stderr)
        return 1
    finally:
        if namespace_created:
            kubectl("delete", "namespace", namespace, "--timeout=60s", check=False, seconds=70)
        if image_loaded:
            minikube("image", "rm", image, check=False, seconds=45)
        if tagged:
            revocation.run("docker", "image", "rm", image, check=False, seconds=30)


if __name__ == "__main__":
    sys.exit(main())
