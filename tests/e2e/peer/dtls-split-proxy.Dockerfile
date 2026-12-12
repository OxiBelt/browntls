FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache python3=3.14.11-r0
COPY dtls-split-proxy.py /proxy/dtls-split-proxy.py
USER 65532:65532
ENTRYPOINT ["python3", "/proxy/dtls-split-proxy.py"]
