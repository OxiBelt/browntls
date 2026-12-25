# Go crypto/tls patched with four TLS extensions that no TLS library
# implemented, as the peer of browntls's extension scenarios
# (ext_interop.py): RFC 8844 external_id_hash and external_session_id, RFC
# 7924 cached_info (TLS 1.2), RFC 6066 Section 5 client_certificate_url
# (TLS 1.2) and RFC 9162 transparency_info. The patches in patched/go/
# (licence notice beside them) are written from the RFC texts against the
# crypto/tls of the pinned Go image below, and apply in this order:
# crypto-tls-extensions.patch (the messages carry extensions the package
# does not interpret), then one patch per RFC. Every feature stays off
# unless its new Config field is set. The patched package's own tests,
# with a test of each feature, run at build time. go-ext/ is the peer
# program (standard library only) and go-ext/ct-logs.py makes the
# Certificate Transparency logs' artifacts for the run's certificate. The
# runtime stage is Ubuntu 26.04 for gen-pki.sh and ct-logs.py, which need
# the OpenSSL command-line tool and Python.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go

# The Go image has no patch tool: apply the patches to a copy of crypto/tls.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS patched
RUN apt-get update \
 && apt-get install -y --no-install-recommends patch \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go/src/crypto/tls /go/src/crypto/tls
COPY patched/go/*.patch /patches/
RUN cd /go \
 && for p in extensions rfc8844 rfc7924 rfc6066 rfc9162; do \
        patch -p1 --no-backup-if-mismatch --forward < "/patches/crypto-tls-$p.patch" || exit 1; \
    done

FROM go AS build
COPY --from=patched /go/src/crypto/tls /usr/local/go/src/crypto/tls
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=mod
RUN cd /usr/local/go/src && go vet crypto/tls && go test -short crypto/tls
WORKDIR /src
COPY go-ext/go.mod go-ext/*.go ./
RUN go vet . && go build -trimpath -o /out/go-ext . && go version > /out/go-version

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
LABEL org.opencontainers.image.source="https://go.googlesource.com/go"
LABEL org.opencontainers.image.version="go1.27.5"
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl python3-minimal \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/go-ext /usr/local/bin/go-ext
COPY --from=build /out/go-version /usr/local/share/browntls-e2e/go-version
# go-ext links the Go runtime and the patched crypto/tls statically.
COPY --from=build /usr/local/go/LICENSE /usr/local/share/licenses/go/LICENSE
COPY go-ext/ct-logs.py gen-pki.sh gen-ocsp-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
