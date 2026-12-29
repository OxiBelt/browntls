#!/usr/bin/env python3
"""Exercise Tokio QUIC-TLS over TCP control and two UDP Service routes."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

import dtls_cid_route_probe as probe
import dtls_split as split
import revocation


SERVICES = (("quic-control", 4433, "TCP"), ("path-0", 4434, "UDP"), ("path-1", 4435, "UDP"))


def verify(output, role):
    rows = split.records(output)
    expected = [{"event": "listening"}] if role == "server" else []
    expected += [{"event": "path_checked", "path": path, "phase": phase,
                  "wrong_path_rejected": True}
                 for phase in (0, 1) for path in (0, 1)]
    expected.append({"event": "probe_complete", "role": role})
    if rows != expected or any(row.get("wrong_path_rejected") is not True
                               for row in rows if row.get("event") == "path_checked"):
        raise RuntimeError(f"unexpected {role} multipath transcript: {rows}")


def peer(role, image, args, secret):
    return revocation.resource("Pod", role, {
        "metadata": {"name": role, "labels": {"role": role, "protocol": "quic"}},
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "activeDeadlineSeconds": 150,
            "containers": [{
                "name": "peer", "image": image, "imagePullPolicy": "Never",
                "args": ["quic-route-probe", role, *args],
                "volumeMounts": [{"name": "pki", "mountPath": "/pki", "readOnly": True}],
            }],
            "volumes": [{"name": "pki", "secret": {"secretName": secret}}],
        },
    })


def service(name, port, protocol):
    return revocation.resource("Service", name, {
        "spec": {"type": "ClusterIP", "selector": {"role": "server", "protocol": "quic"},
                 "ports": [{"name": name, "port": port, "targetPort": port,
                            "protocol": protocol}]},
    })


def run_case(kubectl, image, directory, namespace):
    dns = f"quic-control.{namespace}.svc.cluster.local"
    # The generator grants container readers access to its output. Keep
    # the enclosing temporary directory private, including the image.
    directory = directory / "pki"
    revocation.run("sh", str(revocation.ROOT / "tests/e2e/peer/gen-pki.sh"),
                   str(directory), dns, capture=True)
    pki = directory / "ecdsa-p256"
    split.create_secret(kubectl, "server-pki", {
        "server.pem": pki / "server.pem", "server.key": pki / "server.key"})
    split.create_secret(kubectl, "trust", {"ca.pem": pki / "ca.pem"})

    server = peer("server", image, ["/pki/server.pem", "/pki/server.key"], "server-pki")
    split.apply(kubectl, *(service(*spec) for spec in SERVICES), server)
    split.wait_for(kubectl, "server", listening=True)
    # Do not launch the client while either route lacks a ready endpoint.
    for name, _, _ in SERVICES:
        kubectl("wait", "--for=jsonpath={.endpoints[0].conditions.ready}=true",
                "--timeout=30s", "endpointslices", "-l", f"kubernetes.io/service-name={name}",
                seconds=40)
    addresses = [probe.service_address(kubectl, name, port) for name, port, _ in SERVICES]
    if len({addr.rsplit(":", 1)[0] for addr in addresses}) != 3:
        raise RuntimeError("expected three distinct Service addresses")
    client = peer("client", image, ["/pki/ca.pem", dns, *addresses], "trust")
    split.apply(kubectl, client)
    for role in ("client", "server"):
        verify(split.wait_for(kubectl, role, timeout=105), role)
    print("Tokio QUIC-TLS passed on two UDP routes in both key phases", flush=True)


def restore_docker_host(previous):
    if previous is None:
        os.environ.pop("DOCKER_HOST", None)
    else:
        os.environ["DOCKER_HOST"] = previous


def profiles(minikube):
    result = json.loads(minikube("profile", "list", "-o", "json", capture=True))
    return {item.get("Name") for key in ("valid", "invalid") for item in result.get(key, [])}


def delete_profile(minikube):
    if minikube.profile in profiles(minikube):
        minikube("delete", seconds=120)
        if minikube.profile in profiles(minikube):
            raise RuntimeError("temporary minikube profile still present")


def cleanup_namespace(minikube, namespace, owner, uid):
    uid = uid or probe.owned_namespace_uid(minikube, namespace, owner)
    if uid:
        split.delete_namespace(minikube, namespace, uid, owner)


def qualify(source_image, existing_profile):
    owner = "quic-" + secrets.token_hex(8)
    namespace = f"browntls-{owner}"
    profile = existing_profile or namespace
    image = f"browntls-e2e:{owner}"

    def minikube(*command, **kwargs):
        return revocation.run("minikube", "--profile", profile, *command, **kwargs)

    minikube.profile = profile

    def kubectl(*command, **kwargs):
        return minikube("kubectl", "--", "--context", profile, "-n", namespace,
                        *command, **kwargs)

    revision = revocation.run("git", "rev-parse", "HEAD", capture=True).strip()
    labels = json.loads(revocation.run("docker", "image", "inspect", "-f",
                                      "{{json .Config.Labels}}", source_image, capture=True))
    if (not isinstance(labels, dict)
            or labels.get("org.opencontainers.image.revision") != revision
            or labels.get("org.oxibelt.browntls-e2e.source-sha256") != probe.e2e.e2e_source_digest()):
        raise RuntimeError("probe image does not match checkout revision and source")

    with ExitStack() as cleanup:
        directory = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix=owner)))
        archive = directory / "image.tar"
        if revocation.run("docker", "image", "ls", "-q", image, capture=True).strip():
            raise RuntimeError("run-specific image tag already exists")
        revocation.run("docker", "tag", source_image, image)
        try:
            revocation.run("docker", "save", "-o", str(archive), image, seconds=120)
        finally:
            revocation.run("docker", "image", "rm", image, seconds=30)
        if not existing_profile:
            # The image may have been built with a rootless Docker daemon.
            # Run the disposable minikube Docker driver on the system daemon.
            cleanup.callback(restore_docker_host, os.environ.get("DOCKER_HOST"))
            os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"
            if profile in profiles(minikube):
                raise RuntimeError("refusing to reuse a generated profile name")
            cleanup.callback(delete_profile, minikube)
            minikube("start", "--driver=docker", "--container-runtime=containerd",
                     "--kubernetes-version=v1.37.0", "--cni=calico", "--keep-context",
                     "--cpus=2", "--memory=4096", "--wait-timeout=180s", seconds=360)
        else:
            minikube("status", seconds=30)
            refs = {image, f"docker.io/library/{image}", f"docker.io/{image}"}
            if split.minikube_image_refs(minikube).intersection(refs):
                raise RuntimeError("run-specific image already exists in minikube")
            cleanup.callback(split.remove_loaded_image, minikube, image)
        minikube("image", "load", str(archive), seconds=180)
        uid = None
        try:
            uid = split.create_namespace(kubectl, namespace, owner)
        finally:
            cleanup.callback(cleanup_namespace, minikube, namespace, owner, uid)
        probe.wait_for_default_service_account(kubectl)
        try:
            run_case(kubectl, image, directory, namespace)
        except split.COMMAND_ERRORS:
            kubectl("get", "pods,services", "-o", "wide", check=False, seconds=15)
            for role in ("client", "server"):
                kubectl("logs", role, "--tail=30", check=False, seconds=15)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="local browntls-e2e image")
    parser.add_argument("--profile", help="reuse a running minikube profile")
    args = parser.parse_args()
    try:
        qualify(args.image, args.profile)
    except split.COMMAND_ERRORS as error:
        print(f"minikube QUIC multipath check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
