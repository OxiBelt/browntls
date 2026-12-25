FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY pion/go.mod pion/go.sum ./
RUN go mod download && go mod verify
COPY pion/main.go ./
ENV GOPROXY=off GOFLAGS=-mod=readonly
# Carry the licenses of the Go runtime and every linked third-party module.
RUN go build -trimpath -o /out/pion-dtls . \
 && mkdir /out/licenses \
 && cp /usr/local/go/LICENSE /out/licenses/Go \
 && go list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Dir}}{{end}}{{end}}' . > /tmp/packages \
 && sort -u /tmp/packages > /tmp/deps \
 && while read -r module dir; do \
      if [ -n "$dir" ]; then mkdir -p "/out/licenses/$module" && cp "$dir/LICENSE" "/out/licenses/$module/"; fi; \
    done < /tmp/deps

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/pion-dtls /usr/local/bin/pion-dtls
COPY --from=build /out/licenses /usr/local/share/browntls-e2e/pion-licenses/
COPY gen-pki.sh /usr/local/share/browntls-e2e/
