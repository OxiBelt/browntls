# TLS-Attacker as a TLS 1.2 peer for the TLS-PWD suites of RFC 8492, which
# no TLS library of the matrix implements. TLS-Attacker (the protocol
# analysis framework of Ruhr University Bochum) computes the password
# element, the commits and the pwd_protect encryption itself. Its tls-core
# 7.14.0a comes from Maven Central with its dependencies, each file pinned
# by tlsattacker-pwd.sha256 (and nothing else accepted); the program is
# TlsAttackerPwd.java. The runtime stage is Ubuntu 26.04 for gen-pki.sh,
# which needs the OpenSSL command-line tool.
#
# TLS-Attacker 7.14.0a departs from RFC 8492 in four places, which make it
# fail against any implementation that follows the RFC (about every second
# handshake through the first, every secp521r1 one through the second, and
# every pwd_protect one through the third). patched/tls-attacker/
# tlsattacker-pwd.patch (licence notice beside it) corrects
# them in the two classes concerned, compiled from tls-core's own sources
# jar (pinned below) and placed ahead of the jar on the class path:
# - the password element's y: lsb(y) == lsb(save) keeps (x, y), where
#   lsb is the seed's last bit (Figure 3); 7.14.0a negates on equality and
#   reads the first byte's bit;
# - n = len(p) + 64 bits of the PRF output: 7.14.0a rounds down to whole
#   octets, which differs for secp521r1 (585 bits);
# - the AES-SIV key: RFC 5297 puts the S2V (MAC) key first and the CTR key
#   second; 7.14.0a swaps them;
# - HKDF-extract over Z.x: the full field length, not with leading zero
#   octets dropped.
# A fifth is left as it is: on a secp521r1 protection key 7.14.0a expands
# len(p) / 8 = 65 octets where RFC 8492 §4.3 gives l = 512 bits; the
# scenarios protect names on P-256 only.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates maven openjdk-21-jdk-headless patch \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY tlsattacker-pwd.pom.xml pom.xml
COPY tlsattacker-pwd.sha256 .
ARG SOURCES_SHA256=e56d92b744560be06fafdd1b58e517f3e0c0d8b6ed323945510c6ec4f09c6d33
# Maven gives up on a transfer that fails once: try the whole step thrice.
RUN for attempt in 1 2 3; do \
        mvn -B -q org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies \
            -DoutputDirectory=lib \
        && mvn -B -q org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy \
            -Dartifact=de.rub.nds.tls.attacker:tls-core:7.14.0a:jar:sources \
            -DoutputDirectory=sources && break; \
        test "$attempt" -lt 3 || exit 1; sleep 10; \
    done \
    && (cd lib && sha256sum -c --quiet ../tlsattacker-pwd.sha256) \
    && test "$(ls lib | sort)" = "$(awk '{print $2}' tlsattacker-pwd.sha256 | sort)" \
    && echo "$SOURCES_SHA256  sources/tls-core-7.14.0a-sources.jar" | sha256sum -c --quiet
COPY patched/tls-attacker/tlsattacker-pwd.patch TlsAttackerPwd.java ./
RUN mkdir src && cd src \
    && jar xf ../sources/tls-core-7.14.0a-sources.jar \
        de/rub/nds/tlsattacker/core/protocol/message/computations/PWDComputations.java \
        de/rub/nds/tlsattacker/core/protocol/preparator/extension/PWDProtectExtensionPreparator.java \
    && patch -p1 --no-backup-if-mismatch < ../tlsattacker-pwd.patch \
    && cd .. && javac -proc:none -cp 'lib/*' -d classes TlsAttackerPwd.java \
        src/de/rub/nds/tlsattacker/core/protocol/message/computations/PWDComputations.java \
        src/de/rub/nds/tlsattacker/core/protocol/preparator/extension/PWDProtectExtensionPreparator.java

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
LABEL org.opencontainers.image.source="https://github.com/tls-attacker/TLS-Attacker"
LABEL org.opencontainers.image.version="7.14.0a"
RUN apt-get update \
 && apt-get install -y --no-install-recommends openjdk-21-jre-headless openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/lib /opt/tlsattacker/lib
COPY --from=build /build/classes /opt/tlsattacker/classes
RUN printf '%s\n' '#!/bin/sh' \
      'exec java -cp "/opt/tlsattacker/classes:/opt/tlsattacker/lib/*" TlsAttackerPwd "$@"' \
      > /usr/local/bin/tlsattacker-pwd \
 && chmod 755 /usr/local/bin/tlsattacker-pwd
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
