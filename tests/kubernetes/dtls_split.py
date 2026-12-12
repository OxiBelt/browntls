#!/usr/bin/env python3
"""Qualify protected DTLS ECH split forwarding through minikube UDP Services."""

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

import revocation


ROOT = revocation.ROOT
OWNER_LABEL = "org.oxibelt.browntls-e2e.run"
INNER = "dtls-inner.test"
PUBLIC = "dtls-public.test"
TUNNEL = "dtls-relay.test"
REQUEST = "protected DTLS split request"
REPLY = REQUEST[::-1]
FRONT_PORT = 4433
RELAY_PORT = 4434
BACKEND_PORT = 4435
TUNNEL_IDENTITY = "browntls-dtls-split"
CA_SCRIPT = ROOT / "tests/e2e/peer/gen-ech-pki.sh"
COMMAND_ERRORS = (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError)


def records(output):
    result = []
    for line in output.splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            if isinstance(row, dict):
                result.append(row)
    return result


def connection(output, role, async_io):
    rows = [row for row in records(output) if row.get("event") == "connection"]
    sent, received = ((REQUEST, REPLY) if role == "client" else (REPLY, REQUEST))
    if len(rows) != 1:
        raise RuntimeError(f"{role} did not report exactly one completed DTLS exchange")
    row = rows[0]
    expected = {
        "role": role,
        "version": "DTLSv1_3",
        "ech": "Accepted",
        "sent": sent,
        "received": received,
        "closed": True,
    }
    if any(row.get(key) != value for key, value in expected.items()):
        raise RuntimeError(f"{role} did not confirm the expected ECH application exchange: {row}")
    if async_io and row.get("io") != "tokio-dtls":
        raise RuntimeError(f"{role} did not report the Tokio DTLS adapter")
    if not async_io and row.get("io") == "tokio-dtls":
        raise RuntimeError(f"{role} unexpectedly reported the Tokio DTLS adapter")
    if role == "client" and row.get("peer_certificates", 0) < 1:
        raise RuntimeError("client did not validate the inner-name server certificate")
    if role == "server" and row.get("server_name") != INNER:
        raise RuntimeError("backend did not report the accepted inner server name")
    return row


def backend_pod(image, mode, async_io):
    suffix = f"{mode}-{'tokio' if async_io else 'blocking'}"
    credentials = tunnel_credentials(mode, "relay")
    relay_args = [
        "dtls-backend-relay", "--listen", f"0.0.0.0:{RELAY_PORT}", "--connect",
        f"127.0.0.1:{BACKEND_PORT}", "--tunnel-server-name", TUNNEL,
        *credentials,
    ]
    backend_args = [
        "dtls-server", "--listen", f"127.0.0.1:{BACKEND_PORT}", "--tls", "1.3",
        "--cert", "/backend/inner.pem", "--key", "/backend/inner.key",
        "--ech-backend",
    ]
    if async_io:
        relay_args.append("--async")
        backend_args.append("--async")
    labels = {"role": "backend", "case": suffix}
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": f"backend-{suffix}", "labels": labels},
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "activeDeadlineSeconds": 300,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532,
                                "runAsGroup": 65532, "fsGroup": 65532},
            "containers": [
                {
                    "name": "relay", "image": image, "imagePullPolicy": "Never",
                    "args": relay_args,
                    "volumeMounts": [{"name": "tunnel", "mountPath": "/tunnel",
                                      "readOnly": True}],
                },
                {
                    "name": "backend", "image": image, "imagePullPolicy": "Never",
                    "args": backend_args,
                    "volumeMounts": [{"name": "backend", "mountPath": "/backend",
                                      "readOnly": True}],
                },
            ],
            "volumes": [
                {"name": "backend", "secret": {"secretName": f"backend-{mode}"}},
                {"name": "tunnel", "secret": {"secretName": f"tunnel-{mode}-relay"}},
            ],
        },
    }


def tunnel_credentials(mode, side):
    if mode == "psk":
        return ["--tunnel-psk-file", "/tunnel/psk.bin",
                "--tunnel-psk-identity", TUNNEL_IDENTITY]
    cert = "relay" if side == "relay" else "front"
    return ["--tunnel-cert", f"/tunnel/{cert}.pem", "--tunnel-key",
            f"/tunnel/{cert}.key", "--tunnel-client-ca" if side == "relay"
            else "--tunnel-ca", "/tunnel/ca.pem"]


def front_pod(image, mode, async_io):
    suffix = f"{mode}-{'tokio' if async_io else 'blocking'}"
    args = [
        "dtls-client-facing", "--listen", f"0.0.0.0:{FRONT_PORT}",
        "--cert", "/front/public.pem", "--key", "/front/public.key",
        "--ech-config", "/front/ech-config", "--ech-key", "/front/ech-key",
        "--backend", f"{INNER}=relay-{suffix}:{RELAY_PORT}",
        "--tunnel-server-name", TUNNEL,
        *tunnel_credentials(mode, "front"),
    ]
    if async_io:
        args.append("--async")
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": f"front-{suffix}",
                     "labels": {"role": "front", "case": suffix}},
        "spec": {
            "restartPolicy": "Never", "automountServiceAccountToken": False,
            "activeDeadlineSeconds": 300,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532,
                                "runAsGroup": 65532, "fsGroup": 65532},
            "containers": [{
                "name": "front", "image": image, "imagePullPolicy": "Never",
                "args": args,
                "volumeMounts": [{"name": "front", "mountPath": "/front", "readOnly": True},
                                 {"name": "tunnel", "mountPath": "/tunnel",
                                  "readOnly": True}],
            }],
            "volumes": [
                {"name": "front", "secret": {"secretName": "front-pki"}},
                {"name": "tunnel", "secret": {"secretName": f"tunnel-{mode}-front"}},
            ],
        },
    }


def client_pod(image, mode, async_io):
    suffix = f"{mode}-{'tokio' if async_io else 'blocking'}"
    args = [
        "dtls-client", "--connect", f"front-{suffix}:{FRONT_PORT}",
        "--server-name", INNER, "--ca", "/trust/ca.pem",
        "--ech-config-list", "/trust/ech-config-list", "--tls", "1.3",
        "--message", REQUEST, "--expect-reply", REPLY,
    ]
    if async_io:
        args.append("--async")
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": f"client-{suffix}",
                     "labels": {"role": "client", "case": suffix}},
        "spec": {
            "restartPolicy": "Never", "automountServiceAccountToken": False,
            "activeDeadlineSeconds": 180,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532,
                                "runAsGroup": 65532, "fsGroup": 65532},
            "containers": [{
                "name": "client", "image": image, "imagePullPolicy": "Never",
                "args": args,
                "volumeMounts": [{"name": "trust", "mountPath": "/trust",
                                  "readOnly": True}],
            }],
            "volumes": [{"name": "trust", "secret": {"secretName": "client-trust"}}],
        },
    }


def service(name, selector, port):
    return {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": name},
        "spec": {"type": "ClusterIP", "selector": selector,
                 "ports": [{"name": "dtls", "port": port, "targetPort": port,
                            "protocol": "UDP"}]},
    }


def check_front(output):
    rows = records(output)
    forwarded = [row for row in rows if row.get("event") == "forward"]
    if not forwarded or forwarded[0].get("name") != INNER:
        raise RuntimeError("front did not route the inner ECH name to the backend relay")
    if not any(row.get("event") == "listening" for row in rows):
        raise RuntimeError("front did not report its DTLS listener")


def wait_for(kubectl, pod_name, container=None, listening=False, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        phase = kubectl("get", "pod", pod_name, "-o", "jsonpath={.status.phase}",
                        capture=True, seconds=12).strip()
        if phase in {"Failed", "Succeeded"}:
            if listening:
                raise RuntimeError(f"{pod_name} ended {phase} before listening")
            if phase != "Succeeded":
                selector = () if container is None else ("-c", container)
                output = kubectl("logs", pod_name, *selector, capture=True,
                                 check=False, seconds=12)
                raise RuntimeError(f"{pod_name} ended {phase}: {output[-2000:]}")
            return kubectl("logs", pod_name, *(() if container is None else ("-c", container)),
                           capture=True, seconds=12)
        if listening:
            output = kubectl("logs", pod_name,
                             *(() if container is None else ("-c", container)),
                             capture=True, check=False, seconds=12)
            if '"event":"listening"' in output:
                return output
        time.sleep(0.5)
    raise RuntimeError(f"{pod_name} did not reach {'listening' if listening else 'Succeeded'}")


def openssl(directory, *args):
    result = subprocess.run(("openssl", *args), cwd=directory, capture_output=True,
                            text=True, timeout=30, check=False)
    if result.returncode:
        raise RuntimeError(f"openssl failed: {result.stderr[-1000:]}")


def generate_tunnel_pki(directory):
    openssl(directory, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-noenc", "-days", "2", "-subj",
            "/CN=DTLS split tunnel test CA", "-keyout", "tunnel-ca.key", "-out", "tunnel-ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext",
            "keyUsage=critical,keyCertSign,cRLSign")
    for name, usage in (("relay", "serverAuth"), ("front", "clientAuth")):
        openssl(directory, "req", "-new", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-noenc", "-subj", f"/CN={TUNNEL}",
                "-keyout", f"{name}.key", "-out", f"{name}.csr")
        (directory / f"{name}.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={usage}\nsubjectAltName=DNS:{TUNNEL}\n", encoding="ascii")
        openssl(directory, "x509", "-req", "-in", f"{name}.csr", "-CA", "tunnel-ca.pem",
                "-CAkey", "tunnel-ca.key", "-set_serial", "1" if name == "relay" else "2",
                "-days", "1", "-extfile", f"{name}.ext", "-out", f"{name}.pem")
        (directory / f"{name}.csr").unlink()
        (directory / f"{name}.ext").unlink()
    (directory / "tunnel-ca.key").unlink()


def prepare_ech(image, directory, owner):
    name = f"browntls-echgen-{owner}"
    result = revocation.run(
        "docker", "create", "--name", name, "--network", "none", "--user", "0:0",
        "--label", f"{OWNER_LABEL}={owner}", image, "ech-keygen", "--out", "/ech",
        "--public-name", PUBLIC, "--config-id", str(secrets.randbelow(200) + 1),
        capture=True, seconds=30)
    container = result.strip()
    try:
        revocation.run("docker", "start", "-a", container, capture=True, seconds=60)
        for filename in ("ech-config", "ech-config-list", "ech-key"):
            revocation.run("docker", "cp", f"{container}:/ech/{filename}",
                           str(directory / filename), seconds=30)
    finally:
        revocation.run("docker", "container", "rm", "-f", container,
                       check=False, seconds=30)


def create_secret(kubectl, name, files):
    kubectl("create", "secret", "generic", name,
            *(f"--from-file={key}={path}" for key, path in files.items()), capture=True)


def apply(kubectl, *items):
    kubectl("apply", "-f", "-", data=json.dumps({"apiVersion": "v1", "kind": "List",
                                                    "items": list(items)}))


def run_case(kubectl, image, mode, async_io):
    suffix = f"{mode}-{'tokio' if async_io else 'blocking'}"
    backend = backend_pod(image, mode, async_io)
    front = front_pod(image, mode, async_io)
    backend_service = service(f"relay-{suffix}", backend["metadata"]["labels"], RELAY_PORT)
    front_service = service(f"front-{suffix}", front["metadata"]["labels"], FRONT_PORT)
    apply(kubectl, backend_service, backend)
    relay_log = wait_for(kubectl, backend["metadata"]["name"], "relay", listening=True)
    if '"event":"listening"' not in relay_log:
        raise RuntimeError("backend relay did not report its UDP listener")
    apply(kubectl, front_service, front)
    wait_for(kubectl, front["metadata"]["name"], "front", listening=True)
    client = client_pod(image, mode, async_io)
    apply(kubectl, client)
    client_log = wait_for(kubectl, client["metadata"]["name"])
    backend_log = kubectl("logs", backend["metadata"]["name"], "-c", "backend",
                          capture=True, seconds=20)
    front_log = kubectl("logs", front["metadata"]["name"], "-c", "front",
                        capture=True, seconds=20)
    connection(client_log, "client", async_io)
    connection(backend_log, "server", async_io)
    check_front(front_log)
    print(f"{suffix}: authenticated tunnel and accepted ECH application exchange passed",
          flush=True)


def create_namespace(kubectl, namespace, owner):
    body = {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": namespace, "labels": {OWNER_LABEL: owner}}}
    kubectl("create", "-f", "-", data=json.dumps(body), seconds=30)
    data = json.loads(kubectl("get", "namespace", namespace, "-o", "json", capture=True,
                              seconds=15))
    uid = data.get("metadata", {}).get("uid")
    labels = data.get("metadata", {}).get("labels", {})
    if not uid or labels.get(OWNER_LABEL) != owner:
        raise RuntimeError("created namespace did not retain this run's ownership identity")
    return uid


def delete_namespace(minikube, namespace, uid, owner):
    current = minikube("kubectl", "--", "--context", minikube.profile, "get", "namespace",
                       namespace, "--ignore-not-found=true", "-o", "json", capture=True,
                       seconds=15)
    if not current.strip():
        return
    data = json.loads(current)
    metadata = data.get("metadata", {})
    if metadata.get("uid") != uid or metadata.get("labels", {}).get(OWNER_LABEL) != owner:
        return
    minikube("kubectl", "--", "--context", minikube.profile, "delete", "namespace",
             namespace, "--wait=true", "--timeout=60s", seconds=70)
    remaining = minikube("kubectl", "--", "--context", minikube.profile, "get", "namespace",
                         namespace, "--ignore-not-found=true", "-o", "json", capture=True,
                         seconds=15)
    if remaining.strip():
        after = json.loads(remaining).get("metadata", {})
        if after.get("uid") == uid and after.get("labels", {}).get(OWNER_LABEL) == owner:
            raise RuntimeError(f"owned namespace {namespace} remains after deletion")


def minikube_image_refs(minikube):
    images = json.loads(minikube("image", "ls", "--format", "json", capture=True,
                                 seconds=45))
    if not isinstance(images, list):
        raise RuntimeError("minikube image inventory is not a list")
    refs = set()
    for row in images:
        tags = (row.get("repoTags") or []) if isinstance(row, dict) else None
        if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
            raise RuntimeError("minikube image inventory is malformed")
        refs.update(tags)
    return refs


def remove_loaded_image(minikube, image):
    image_refs = {image, f"docker.io/library/{image}", f"docker.io/{image}"}
    if minikube_image_refs(minikube).intersection(image_refs):
        minikube("image", "rm", image, seconds=45)
        if minikube_image_refs(minikube).intersection(image_refs):
            raise RuntimeError(f"run-owned minikube image tag remains: {image}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="local browntls-e2e image with DTLS split CLI")
    parser.add_argument("--profile", help="reuse this already-running minikube profile")
    parser.add_argument("--modes", nargs="+", choices=("psk", "mtls"), default=("psk", "mtls"))
    parser.add_argument("--io", nargs="+", choices=("blocking", "tokio"),
                        default=("blocking", "tokio"))
    args = parser.parse_args()

    run_id = secrets.token_hex(4)
    owner = f"dtls-split-{run_id}"
    namespace = f"browntls-{owner}"
    profile = args.profile or f"browntls-{owner}"
    image = f"browntls-e2e:{owner}"
    if not args.profile:
        os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"

    def minikube(*command, **kwargs):
        return revocation.run("minikube", "--profile", profile, *command, **kwargs)

    minikube.profile = profile
    namespace_uid = None
    tagged = load_attempted = profile_created = False
    try:
        if not args.profile:
            profiles = json.loads(minikube("profile", "list", "-o", "json", capture=True))
            names = {item.get("Name") for item in profiles.get("valid", [])}
            if profile in names:
                raise RuntimeError(f"refusing to reuse generated profile name {profile}")
            profile_created = True
            minikube("start", "--driver=docker", "--container-runtime=containerd",
                     "--kubernetes-version=v1.37.0", "--cni=calico", "--keep-context",
                     "--cpus=2", "--memory=4096", "--wait-timeout=180s", seconds=360)
        revocation.run("docker", "tag", args.image, image)
        tagged = True
        with tempfile.TemporaryDirectory(prefix=f"{owner}-") as temporary:
            directory = Path(temporary)
            archive = directory / "image.tar"
            revocation.run("docker", "save", "-o", str(archive), image, seconds=120)
            image_refs = {image, f"docker.io/library/{image}", f"docker.io/{image}"}
            if minikube_image_refs(minikube).intersection(image_refs):
                raise RuntimeError(f"run-specific image tag already exists in profile: {image}")
            load_attempted = True
            minikube("image", "load", str(archive), seconds=180)

            pki_dir = directory / "pki"
            pki_dir.mkdir()
            revocation.run("sh", str(CA_SCRIPT), str(pki_dir), INNER, PUBLIC, capture=True)
            pki = pki_dir
            prepare_ech(image, directory, owner)
            psk = directory / "psk.bin"
            psk.write_bytes(secrets.token_bytes(32))
            psk.chmod(0o600)
            tunnel_dir = directory / "tunnel"
            tunnel_dir.mkdir()
            generate_tunnel_pki(tunnel_dir)

            kubectl = lambda *command, **kwargs: minikube(
                "kubectl", "--", "--context", profile, "-n", namespace,
                *command, **kwargs)
            namespace_uid = create_namespace(kubectl, namespace, owner)
            create_secret(kubectl, "client-trust", {
                "ca.pem": pki / "ca.pem", "ech-config-list": directory / "ech-config-list"})
            create_secret(kubectl, "front-pki", {
                "public.pem": pki / "public.pem", "public.key": pki / "public.key",
                "ech-config": directory / "ech-config", "ech-key": directory / "ech-key"})
            for mode in args.modes:
                create_secret(kubectl, f"backend-{mode}", {
                    "inner.pem": pki / "inner.pem", "inner.key": pki / "inner.key"})
                if mode == "psk":
                    files = {"psk.bin": psk}
                    create_secret(kubectl, "tunnel-psk-front", files)
                    create_secret(kubectl, "tunnel-psk-relay", files)
                else:
                    create_secret(kubectl, "tunnel-mtls-front", {
                        "front.pem": tunnel_dir / "front.pem",
                        "front.key": tunnel_dir / "front.key",
                        "ca.pem": tunnel_dir / "tunnel-ca.pem"})
                    create_secret(kubectl, "tunnel-mtls-relay", {
                        "relay.pem": tunnel_dir / "relay.pem",
                        "relay.key": tunnel_dir / "relay.key",
                        "ca.pem": tunnel_dir / "tunnel-ca.pem"})
            for mode in args.modes:
                for io_mode in args.io:
                    run_case(kubectl, image, mode, io_mode == "tokio")
        return 0
    except COMMAND_ERRORS as error:
        print(f"minikube DTLS ECH split qualification failed: {error}", file=sys.stderr)
        if namespace_uid:
            kubectl = lambda *command, **kwargs: minikube(
                "kubectl", "--", "--context", profile, "-n", namespace,
                *command, **kwargs)
            kubectl("get", "pods,services", "-o", "wide", check=False, seconds=15)
            for pod_name in ("front-psk-blocking", "front-psk-tokio",
                             "backend-psk-blocking", "backend-psk-tokio",
                             "front-mtls-blocking", "front-mtls-tokio",
                             "backend-mtls-blocking", "backend-mtls-tokio"):
                kubectl("logs", pod_name, "--all-containers=true", "--tail=30",
                        check=False, seconds=15)
        return 1
    finally:
        cleanup_errors = []
        if namespace_uid:
            try:
                delete_namespace(minikube, namespace, namespace_uid, owner)
            except COMMAND_ERRORS as error:
                cleanup_errors.append(f"namespace {namespace}: {error}")
        if load_attempted:
            if not profile_created:
                try:
                    remove_loaded_image(minikube, image)
                except COMMAND_ERRORS as error:
                    cleanup_errors.append(f"minikube image {image}: {error}")
        if tagged:
            try:
                revocation.run("docker", "image", "rm", image, seconds=30)
            except COMMAND_ERRORS as error:
                cleanup_errors.append(f"Docker image tag {image}: {error}")
        if profile_created:
            try:
                profiles = json.loads(minikube("profile", "list", "-o", "json", capture=True))
                names = {item.get("Name") for group in ("valid", "invalid")
                         for item in profiles.get(group, [])}
                if profile in names:
                    minikube("delete", seconds=90)
                    profiles = json.loads(minikube("profile", "list", "-o", "json",
                                                   capture=True))
                    names = {item.get("Name") for group in ("valid", "invalid")
                             for item in profiles.get(group, [])}
                    if profile in names:
                        raise RuntimeError(f"profile {profile} remains after deletion")
            except COMMAND_ERRORS as error:
                cleanup_errors.append(f"minikube profile {profile}: {error}")
        if cleanup_errors:
            print("cleanup failed:\n" + "\n".join(cleanup_errors), file=sys.stderr)
            raise SystemExit(1)


if __name__ == "__main__":
    sys.exit(main())
