#!/usr/bin/env python3
"""Qualify the routed-CID DTLS ECH migration probe through minikube Services."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time

import dtls_split as split

sys.path.insert(0, str(split.ROOT / "tests/e2e"))
import e2e  # noqa: E402


CONTROL_PORT = 4448
EVENTS = ("sessions_ready", "b_paused_at_a_port", "forged_sent",
          "a_canceled", "first_path_opened", "probe_complete")


def backend_pod(image, cid_mode):
    pod = split.backend_pod(image, "psk", False)
    pod["metadata"] = {"name": f"backend-route-{cid_mode}",
                       "labels": {"role": "backend-route", "mode": cid_mode}}
    args = pod["spec"]["containers"][1]["args"]
    args[0] = "dtls-route-probe"
    args.insert(1, "server")
    args += ["--dtls-cid-routing-key", "/backend/route.key"]
    return pod


def front_pod(image, cid_mode, relay_address):
    pod = split.front_pod(image, "psk", True)
    pod["metadata"] = {"name": f"front-route-{cid_mode}",
                       "labels": {"role": "front-route", "mode": cid_mode}}
    args = pod["spec"]["containers"][0]["args"]
    backend_at = args.index("--backend") + 1
    args[backend_at] = f"{split.INNER}={relay_address}"
    args += ["--dtls-cid", "--dtls-cid-routing-key", "/front/route.key"]
    return pod


def client_pod(image, cid_mode, front_address, control_address):
    pod = split.client_pod(image, "psk", False)
    pod["metadata"] = {"name": f"client-{cid_mode}",
                       "labels": {"role": "client-route", "mode": cid_mode}}
    pod["spec"]["activeDeadlineSeconds"] = 240
    args = pod["spec"]["containers"][0]["args"]
    args[:1] = ["dtls-route-probe", "client"]
    args[args.index("--connect") + 1] = front_address
    for option in ("--tls", "--message", "--expect-reply"):
        index = args.index(option)
        del args[index:index + 2]
    args += ["--control", control_address,
             "--forged-cid", cid_mode, "--expect-final", "success"]
    return pod


def control_service(selector, cid_mode):
    service = split.service(f"front-control-route-{cid_mode}", selector, CONTROL_PORT)
    service["spec"]["ports"][0].update(name="control", protocol="TCP")
    return service


def service_address(kubectl, name, port):
    """Use the Service's allocated ClusterIP without waiting for pod DNS."""
    service = json.loads(kubectl("get", "service", name, "-o", "json",
                                 capture=True, seconds=15))
    value = service.get("spec", {}).get("clusterIP")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise RuntimeError(f"Service {name} has no usable ClusterIP") from error
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def wait_for_default_service_account(kubectl, timeout=60):
    """Wait for namespace admission to create its default ServiceAccount."""
    deadline = time.monotonic() + timeout
    while True:
        value = kubectl("get", "serviceaccount", "default",
                        "--ignore-not-found=true", "-o", "json",
                        capture=True, seconds=12)
        if value.strip():
            data = json.loads(value)
            if data.get("metadata", {}).get("name") != "default":
                raise RuntimeError("unexpected default ServiceAccount response")
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("default ServiceAccount was not created")
        time.sleep(0.2)


def owned_namespace_uid(minikube, namespace, owner):
    """Recover a partial namespace create without touching another run."""
    current = minikube(
        "kubectl", "--", "--context", minikube.profile, "get", "namespace",
        namespace, "--ignore-not-found=true", "-o", "json", capture=True,
        seconds=15)
    if not current.strip():
        return None
    metadata = json.loads(current).get("metadata", {})
    if metadata.get("labels", {}).get(split.OWNER_LABEL) == owner:
        return metadata.get("uid")
    return None


def verify_probe(output, cid_mode, pod_ip):
    rows = split.records(output)
    observed = [row.get("event") for row in rows]
    if observed != list(EVENTS):
        raise RuntimeError(f"probe stage sequence differs: {observed}")
    stages = dict(zip(EVENTS, rows))
    ready, paused, forged, first, done = (stages[key] for key in
        ("sessions_ready", "b_paused_at_a_port", "forged_sent",
         "first_path_opened", "probe_complete"))
    a_addr = ready.get("a_addr")
    if not isinstance(a_addr, str) or not a_addr.startswith(f"{pod_ip}:"):
        raise RuntimeError(f"A's source address does not use client Pod IP: {a_addr}")
    if paused.get("addr") != a_addr or done.get("b_rebound_addr") != a_addr:
        raise RuntimeError("B did not rebind A's source address")
    c_addr = forged.get("c_addr")
    final_addr = done.get("b_final_addr")
    if not isinstance(c_addr, str) or not c_addr.startswith(f"{pod_ip}:"):
        raise RuntimeError("C's source address does not use client Pod IP")
    if not isinstance(final_addr, str) or not final_addr.startswith(f"{pod_ip}:"):
        raise RuntimeError("final migration did not use client Pod IP")
    if len({a_addr, c_addr, final_addr}) != 3:
        raise RuntimeError("probe source ports were not distinct")
    if (ready.get("ech") != "Accepted" or ready.get("a_cid_len") != 16
            or not isinstance(ready.get("b_spares"), int)
            or ready["b_spares"] < 2):
        raise RuntimeError("authenticated ECH CID sessions were not ready")
    if (forged.get("cid_mode") != cid_mode
            or forged.get("cid_matches_old") != (cid_mode == "old-a")):
        raise RuntimeError("forged CID mode was not reported correctly")
    if (first.get("opened") != 1 or done.get("opened") != 2
            or done.get("rejected") != 0
            or done.get("expected") != "success"
            or done.get("final_reachable") is not True
            or not isinstance(done.get("final_attempts"), int)
            or done["final_attempts"] < 1):
        raise RuntimeError("routed CID path counts or final migration failed")


def run_case(kubectl, image, cid_mode):
    backend = backend_pod(image, cid_mode)
    relay_name = f"relay-route-{cid_mode}"
    split.apply(kubectl,
                split.service(relay_name, backend["metadata"]["labels"],
                              split.RELAY_PORT), backend)
    split.wait_for(kubectl, backend["metadata"]["name"], "relay", listening=True)
    split.wait_for(kubectl, backend["metadata"]["name"], "backend", listening=True)
    front = front_pod(image, cid_mode,
                      service_address(kubectl, relay_name, split.RELAY_PORT))
    front_name = f"front-route-{cid_mode}"
    control_name = f"front-control-route-{cid_mode}"
    split.apply(kubectl,
                split.service(front_name, front["metadata"]["labels"],
                              split.FRONT_PORT),
                control_service(front["metadata"]["labels"], cid_mode), front)
    split.wait_for(kubectl, front["metadata"]["name"], "front", listening=True)
    client = client_pod(
        image, cid_mode,
        service_address(kubectl, front_name, split.FRONT_PORT),
        service_address(kubectl, control_name, CONTROL_PORT))
    split.apply(kubectl, client)
    output = split.wait_for(kubectl, client["metadata"]["name"], timeout=240)
    pod = json.loads(kubectl("get", "pod", client["metadata"]["name"],
                             "-o", "json", capture=True, seconds=15))
    pod_ip = pod.get("status", {}).get("podIP")
    if not pod_ip:
        raise RuntimeError("client pod has no observed Pod IP")
    verify_probe(output, cid_mode, pod_ip)
    print(f"{cid_mode}: ECH CID route, source reuse, and final migration passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="locally built --route-probe image")
    parser.add_argument("--profile", help="reuse an already running minikube profile")
    args = parser.parse_args()
    revision = split.revocation.run("git", "rev-parse", "HEAD", capture=True).strip()
    built_revision = split.revocation.run(
        "docker", "image", "inspect", "-f",
        '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
        args.image, capture=True).strip()
    built_source = split.revocation.run(
        "docker", "image", "inspect", "-f",
        '{{ index .Config.Labels "org.oxibelt.browntls-e2e.source-sha256" }}',
        args.image, capture=True).strip()
    if built_revision != revision or built_source != e2e.e2e_source_digest():
        raise RuntimeError("route probe image does not match checkout revision and source")
    run_id = secrets.token_hex(4)
    owner = f"dtls-cid-route-{run_id}"
    namespace = f"browntls-{owner}"
    profile = args.profile or f"browntls-{owner}"
    image = f"browntls-e2e:{owner}"
    if not args.profile:
        os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"

    def minikube(*command, **kwargs):
        return split.revocation.run("minikube", "--profile", profile, *command, **kwargs)

    minikube.profile = profile

    def kubectl(*command, **kwargs):
        return minikube("kubectl", "--", "--context", profile, "-n", namespace,
                        *command, **kwargs)

    namespace_uid = None
    namespace_attempted = False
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
        split.revocation.run("docker", "tag", args.image, image)
        tagged = True
        with tempfile.TemporaryDirectory(prefix=f"{owner}-") as temporary:
            directory = Path(temporary)
            archive = directory / "image.tar"
            split.revocation.run("docker", "save", "-o", str(archive), image, seconds=120)
            refs = {image, f"docker.io/library/{image}", f"docker.io/{image}"}
            if split.minikube_image_refs(minikube).intersection(refs):
                raise RuntimeError(f"run-specific image tag already exists: {image}")
            load_attempted = True
            minikube("image", "load", str(archive), seconds=180)

            pki = directory / "pki"
            pki.mkdir()
            split.revocation.run("sh", str(split.CA_SCRIPT), str(pki), split.INNER,
                                 split.PUBLIC, capture=True)
            split.prepare_ech(image, directory, owner)
            psk = directory / "psk.bin"
            psk.write_bytes(secrets.token_bytes(32))
            psk.chmod(0o600)
            route_key = directory / "route.key"
            route_key.write_bytes(secrets.token_bytes(32))
            route_key.chmod(0o600)
            namespace_attempted = True
            namespace_uid = split.create_namespace(kubectl, namespace, owner)
            wait_for_default_service_account(kubectl)
            split.create_secret(kubectl, "client-trust", {
                "ca.pem": pki / "ca.pem", "ech-config-list": directory / "ech-config-list"})
            split.create_secret(kubectl, "front-pki", {
                "public.pem": pki / "public.pem", "public.key": pki / "public.key",
                "ech-config": directory / "ech-config", "ech-key": directory / "ech-key",
                "route.key": route_key})
            split.create_secret(kubectl, "backend-psk", {
                "inner.pem": pki / "inner.pem", "inner.key": pki / "inner.key",
                "route.key": route_key})
            split.create_secret(kubectl, "tunnel-psk-front", {"psk.bin": psk})
            split.create_secret(kubectl, "tunnel-psk-relay", {"psk.bin": psk})
            for cid_mode in ("old-a", "mutated"):
                run_case(kubectl, image, cid_mode)
        return 0
    except split.COMMAND_ERRORS as error:
        print(f"minikube CID route qualification failed: {error}", file=sys.stderr)
        if namespace_uid:
            kubectl("get", "pods,services", "-o", "wide", check=False, seconds=15)
            for name in ("backend-route-old-a", "front-route-old-a",
                         "backend-route-mutated", "front-route-mutated",
                         "client-old-a", "client-mutated"):
                kubectl("logs", name, "--all-containers=true", "--tail=50",
                        check=False, seconds=15)
        return 1
    finally:
        errors = []
        if namespace_attempted and namespace_uid is None:
            try:
                namespace_uid = owned_namespace_uid(minikube, namespace, owner)
            except split.COMMAND_ERRORS as error:
                errors.append(f"namespace identity: {error}")
        if namespace_uid:
            try:
                split.delete_namespace(minikube, namespace, namespace_uid, owner)
            except split.COMMAND_ERRORS as error:
                errors.append(f"namespace: {error}")
        if load_attempted and not profile_created:
            try:
                split.remove_loaded_image(minikube, image)
            except split.COMMAND_ERRORS as error:
                errors.append(f"minikube image: {error}")
        if tagged:
            try:
                split.revocation.run("docker", "image", "rm", image, seconds=30)
            except split.COMMAND_ERRORS as error:
                errors.append(f"Docker tag: {error}")
        if profile_created:
            try:
                profiles = json.loads(minikube("profile", "list", "-o", "json", capture=True))
                names = {item.get("Name") for group in ("valid", "invalid")
                         for item in profiles.get(group, [])}
                if profile in names:
                    minikube("delete", seconds=90)
                    profiles = json.loads(minikube("profile", "list", "-o", "json", capture=True))
                    names = {item.get("Name") for group in ("valid", "invalid")
                             for item in profiles.get(group, [])}
                    if profile in names:
                        errors.append(f"profile {profile} remains")
            except split.COMMAND_ERRORS as error:
                errors.append(f"profile: {error}")
        if errors:
            print("cleanup failed:\n" + "\n".join(errors), file=sys.stderr)
            raise SystemExit(1)


if __name__ == "__main__":
    sys.exit(main())
