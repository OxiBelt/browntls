# Revocation in minikube

The suite serves an ephemeral certificate using Tokio and a private OpenSSL
OCSP responder. It checks live lookup, egress denial while TLS remains
reachable, and live rotation of the server's staple. The client exercising
the staple has responder access blocked for both handshakes.

On x86-64 Linux, install Docker, OpenSSL, minikube v1.39.0, and
`musl-gcc`. Run from the repository root.

```sh
scripts/ci/install-rust.sh x86_64-unknown-linux-musl
python3 -B tests/kubernetes/revocation.py
```

The runner starts Kubernetes v1.37.0 with Calico and removes its temporary
profile on exit. To reuse a running Calico-enabled minikube profile, pass
`--profile NAME`. This mode creates and cleans up its own test namespace.
`--binary PATH` accepts an existing static build of the Tokio example.

The responder and TLS server mount separate test keys. The clients mount
public trust material and use the same image. The runner prints pod status
and limited server and responder logs on failure.

## Certificate with external PSK (RFC 9973)

For a running minikube profile, build a browntls e2e image and run the
strict TLS/DTLS service checks:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:psk-amd64
python3 -B tests/kubernetes/extern_psk.py --image browntls-e2e:psk-amd64 \
  --profile PROFILE
python3 -B -m unittest discover -s tests/kubernetes -p 'test_extern_psk.py'
```

The runner requires an already running profile. It does not start, stop, or
delete that profile. In its own namespace it exercises strict async Tokio TLS
over a TCP Service and DTLS 1.3 over a UDP Service. Both require an external
PSK, certificate-with-external-PSK negotiation and a verified server
certificate, then check the request and reply. A generated 32-byte PSK and
test certificates are mounted from a temporary Kubernetes Secret; the
namespace and uniquely tagged image are removed after the run. The
[wolfSSL Docker suite](../e2e/README.md#certificate-with-external-psk-rfc-9973)
qualifies the feature with a second TLS implementation.

## RFC 9525 service identity references

On an already running minikube profile, build the browntls image and run URI
identity validation over a TCP Service and SRV-ID validation over a UDP
Service, each with a positive and CA-trusted mismatched-reference case:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:identity-amd64
python3 -B tests/kubernetes/service_identity.py --image browntls-e2e:identity-amd64 \
  --profile PROFILE
```

The runner reuses the profile, creates a per-run namespace and uniquely tagged
image, and deletes only those resources. Test keys and certificates are
generated in a temporary directory and mounted from per-case Secrets.


## RFC 10024 hybrid key agreement

On an already running minikube profile, build the browntls image and run
the six Service exchanges:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:hybrid-amd64
python3 -B tests/kubernetes/rfc10024.py --image browntls-e2e:hybrid-amd64 \
  --profile PROFILE
```

Each group runs over a TCP TLS 1.3 Service and a UDP DTLS 1.3 Service. Both
endpoints use the Tokio adapters. The client verifies the Service DNS
identity, and the runner checks negotiated group, retry behavior and data
in both directions. Only the server pod mounts the private key. The run
uses its own namespace and image tag.

## ECH PEM over TCP Services

Run the ECH harness against an existing running minikube profile. Use an
image built for the profile's node architecture.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64
python3 -B tests/kubernetes/ech_service.py --image browntls-e2e:amd64 \
  --profile PROFILE
```

The first TLS 1.3 exchange uses Tokio and the current public configuration.
The second starts with a stale configuration. The blocking client must
authenticate the public-name certificate, receive usable retry configs, and
reconnect with ECH accepted. The server must observe `ech_required` before
the accepted connection. Both cases verify the inner-name certificate and
the application request and reply through a Kubernetes TCP Service.

The server Secret holds the current private key and the retry configuration.
Each client mounts only the CA and its starting public configuration. The run
removes its temporary namespace, uniquely labelled image, and fixture files.
The caller manages the minikube profile lifecycle.

## External-PSK early data over TCP

Run the Phase 1 scenarios with a local `browntls-e2e` image and a running
minikube profile:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:early-amd64
python3 -B tests/kubernetes/early_data.py --profile PROFILE \
  --image browntls-e2e:early-amd64
```

The runner uses fresh PSKs and one TCP Service per case. It checks acceptance
and policy refusal for both buffered and unbuffered Tokio, with exact
early-byte and unresent-byte counts. Each pair completes the authenticated
handshake and exchanges ordinary application data. Refusal uses a policy that
reports unavailable and an explicit client acknowledgement. The runner
verifies cleanup of its namespace and run-owned images. Both TLS peers use
browntls.

## Phase 2 record size limits and delegated credentials

With a built `browntls-e2e` image and a running minikube profile, run:

```sh
python3 -B tests/kubernetes/record_limits.py --profile PROFILE \
  --image browntls-e2e:amd64
```

The TCP cases use TLS 1.3 mutual delegated credentials and distinct local
record size limits through both the buffered Tokio connector/acceptor and the
unbuffered Tokio connector/acceptor. The UDP cases use DTLS 1.2 and 1.3 with
different limits at each endpoint and a 480-byte application payload that
fits both limits. Every case checks the negotiated protocol, certificate
authentication, delegated credential use where applicable, configured
limits, application data, and closure. The runner uses an isolated namespace
and image and verifies ownership-scoped cleanup.

## Zstandard certificate compression over Kubernetes Services

Build the peer with Zstandard enabled, then run against a running minikube
profile:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --zstd --tag browntls-e2e:zstd-amd64
python3 -B tests/kubernetes/zstd_compression.py --image browntls-e2e:zstd-amd64 \
  --profile PROFILE
```

The harness runs TLS 1.3 over a TCP Service with buffered Tokio and unbuffered
Tokio, then DTLS 1.3 over a UDP Service with Tokio. The clients connect
through the Service ClusterIP and verify its DNS identity in the
certificate. The servers require and verify client certificates. The test
tool configs permit only Zstandard.
Connection JSON reports the per-connection count of successfully decoded
Zstandard certificates alongside the authenticated peer-certificate count
and request/reply data. DTLS records must report `DTLSv1_3`. The OpenSSL Docker
harness provides direct wire-level evidence for the compressed-certificate
algorithm. The runner reuses the ECH Service environment helper to create an
ownership-labelled image and namespace and verify their removal. The supplied
minikube profile remains running.

## TLS key-log file permissions

Build both peer variants and run them against an already running minikube
profile:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --key-log \
  --tag browntls-e2e:key-log-amd64
python3 -B tests/e2e/e2e.py build --arch amd64 \
  --tag browntls-e2e:no-key-log-amd64
python3 -B tests/kubernetes/key_log.py \
  --key-log-image browntls-e2e:key-log-amd64 \
  --plain-image browntls-e2e:no-key-log-amd64 --profile PROFILE
```

The harness runs authenticated TLS 1.3 exchanges over its own TCP Services
with key logging enabled and disabled, each against memory-backed `emptyDir`
volumes with directory modes `0700` and `0777`. A BusyBox observer checks
file existence, nonempty size, and mode without reading its contents. Both
builds explicitly install the sink and receive `SSLKEYLOGFILE`. Ensure
`busybox:1.36.1` is available to the minikube profile. To use a locally
installed kubectl, pass `--kubectl /path/to/kubectl`. Peer output is
checked for the exact application request and reply without printing session
secrets. The harness creates isolated namespaces and run-owned copies of both
peer images and removes those resources after each run. The caller manages the
minikube profile and the two supplied source image tags.

## HTTPS/SVCB prepared clients

The caller-fed service binding test creates TCP and UDP Services in an
isolated namespace on an existing running minikube profile.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:svcb-amd64
python3 -B tests/kubernetes/svcb.py --image browntls-e2e:svcb-amd64 \
  --profile PROFILE
```

The Tokio client accepts complete fixture RDATA and resolves the selected
Service target through cluster DNS. TLS and DTLS each exchange application
data with a certificate for the original origin. A separate fixture for
each transport requires certificate-name rejection when the application
supplies the wrong origin. Only the server mounts the private key.

## Protected DTLS ECH split forwarding

Build the E2E peer with DTLS split support, then qualify it against an
existing minikube profile:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:dtls-split-amd64
DOCKER_HOST=unix:///var/run/docker.sock python3 -B tests/kubernetes/dtls_split.py \
  --image browntls-e2e:dtls-split-amd64 --profile PROFILE
python3 -B -m unittest discover -s tests/kubernetes -p 'test_dtls_split.py'
```

The runner covers PSK and mutual-certificate tunnel authentication with both
blocking and Tokio adapters. A client pod connects over a UDP Service to the
front pod. The front uses a second UDP Service to reach a relay sidecar; that
sidecar shares a pod network namespace with the existing DTLS ECH backend and
targets it through loopback. Each case verifies the client and backend JSON
reports for DTLS 1.3, accepted ECH, the expected inner name, and the exact
request and reply. The client additionally must report an authenticated peer
certificate; Tokio cases must identify the Tokio DTLS adapter.

When `--profile` is omitted, the runner creates a unique Calico-enabled
minikube profile using Docker and deletes only that profile after the run. To
reuse a profile, pass its name; the runner leaves its lifecycle to the caller.
It tags and loads a unique copy of the input image, then removes that tag and
the per-run namespace. Random PSK and test certificate material are mounted
from namespace-scoped Secrets. The profile must be running when supplied.

## Routed CID migration through Kubernetes Services

Build the test-only routed CID probe image and run the isolated minikube
qualification:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --route-probe \
  --tag browntls-e2e:dtls-cid-route-amd64
python3 -B tests/kubernetes/dtls_cid_route_probe.py \
  --image browntls-e2e:dtls-cid-route-amd64 --profile PROFILE
python3 -B -m unittest discover -s tests/kubernetes \
  -p 'test_dtls_cid_route_probe.py'
```

The runner creates one client pod for each old or mutated forged CID case.
Within each pod, A and B complete authenticated DTLS 1.3 ECH sessions, B
reuses A's UDP address, C sends a forged CID from another port, and B makes a
final migration. Separate UDP and TCP ClusterIP Services reach the front's
DTLS listener and test-only control listener. The runner requires the emitted
stage sequence, Pod IP source address, address reuse, two opened paths, and a
successful final migration. Each case gets its own front and backend pods so
the path counters start fresh. No Service publishes a host port.
The harness reads each Service's allocated ClusterIP before starting its
client, avoiding a startup dependency on cluster DNS while still sending
through the UDP and TCP Services.
It also waits for the namespace's default ServiceAccount before creating
Pods, because Kubernetes admission can race its creation in a fresh cluster.

When `--profile` is omitted, the runner creates and removes a unique minikube
profile. With `--profile`, it leaves that profile running. Run-owned image tags,
namespace resources, PSK, certificates, and routing key are isolated per run.

## Multipath QUIC packet protection

Build the current checkout and run the two-route probe on x86-64 Linux.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:quic-amd64
python3 -B tests/kubernetes/quic_multipath.py --image browntls-e2e:quic-amd64
python3 -B -m unittest discover -s tests/kubernetes -p 'test_quic_multipath.py'
```

The runner uses the same prerequisites as the revocation suite. It checks
the image revision and source digest, then creates a temporary minikube
profile on the system Docker daemon. Pass `--profile NAME` to reuse a running
IPv4 profile. Cleanup covers the run's namespace, temporary image tag and
any profile created by the runner. The dedicated QUIC multipath workflow
runs on pushes, pull requests and manual dispatch.

The pods drive the Tokio QUIC-TLS API over a test carrier. A TCP Service
carries ordered CRYPTO data and server confirmation. The client validates a
fresh certificate for the Service DNS name. Only the server pod mounts its
private key. Each path uses a separate UDP Service and server socket. Both
directions open packets at the same packet number on both paths, checking
that changing only the path ID fails authentication. They repeat the
exchange after an ordinary key update. Fixed test headers, paths and
phases exercise RFC 10069 packet protection. QUIC wire framing, address
validation, migration, loss recovery and live scheduling are out of scope.
