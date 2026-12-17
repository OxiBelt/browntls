FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache python3=3.14.11-r0
COPY dtls-split-proxy.py /proxy/dtls-split-proxy.py
USER 65532:65532
ENTRYPOINT ["python3", "/proxy/dtls-split-proxy.py"]
