/* One bounded TLS 1.3 connection with BoringSSL on the isolated Docker test
 * network, not a service. No browntls code is linked here.
 *
 *   boringssl-rfc9963 server|client HOST PORT CERT KEY CA [legacy]
 *
 * RFC 9963's legacy RSASSA-PKCS1-v1_5 scheme in TLS 1.3 client
 * authentication, as BoringSSL has it (SSL_SIGN_RSA_PKCS1_SHA256_LEGACY,
 * rsa_pkcs1_sha256_legacy, 0x0420; it has neither 0x0520 nor 0x0620).
 * Each side presents CERT with KEY and trusts CA alone.
 *
 * A server requires a client certificate. With `legacy` its verify
 * preferences are BoringSSL's defaults (without SHA-1) and 0x0420, so its
 * CertificateRequest lists the scheme and it accepts a CertificateVerify
 * signed with it; without, they are the defaults, which do not have it.
 * It reports the scheme of the client's CertificateVerify
 * (SSL_get_peer_signature_algorithm).
 *
 * A client checks the server certificate for HOST. With `legacy` its
 * signing preferences are 0x0420 alone, as for a key that cannot sign with
 * RSASSA-PSS; without, BoringSSL's defaults. It reports whether the
 * server's CertificateRequest listed 0x0420 and the scheme of the
 * CertificateVerify it sent (seen by its message callback).
 *
 * The client sends the request line and expects the reversed line; the
 * server answers the line it reads reversed. Each side then sends
 * close_notify. The success line names what was verified; a failure
 * prints BoringSSL's error queue.
 */
#define _POSIX_C_SOURCE 200809L
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static const char request[] = "hello from browntls";
static const char reply[] = "sltnworb morf olleh";

/* BoringSSL's default verify preferences without SHA-1, then 0x0420. */
static const uint16_t legacy_verify_prefs[] = {
    SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256,
    SSL_SIGN_RSA_PKCS1_SHA256,       SSL_SIGN_ECDSA_SECP384R1_SHA384,
    SSL_SIGN_RSA_PSS_RSAE_SHA384,    SSL_SIGN_RSA_PKCS1_SHA384,
    SSL_SIGN_RSA_PSS_RSAE_SHA512,    SSL_SIGN_RSA_PKCS1_SHA512,
    SSL_SIGN_RSA_PKCS1_SHA256_LEGACY,
};
static const uint16_t legacy_signing_prefs[] = {SSL_SIGN_RSA_PKCS1_SHA256_LEGACY};

/* What the client saw: whether the CertificateRequest listed 0x0420
 * (-1: no request) and the scheme of its CertificateVerify (0: none). */
static int request_lists_legacy = -1;
static uint16_t sent_scheme;

static void print_errors(void)
{
    unsigned long error;
    char text[256];
    while ((error = ERR_get_error()) != 0) {
        ERR_error_string_n(error, text, sizeof(text));
        fprintf(stderr, "  %s\n", text);
    }
}

static void fail(const char *stage)
{
    fprintf(stderr, "%s\n", stage);
    print_errors();
    if (request_lists_legacy >= 0)
        fprintf(stderr, "the server's CertificateRequest %s rsa_pkcs1_sha256_legacy\n",
                request_lists_legacy ? "listed" : "did not list");
    exit(1);
}

static const char *scheme_name(uint16_t scheme)
{
    const char *name = SSL_get_signature_algorithm_name(scheme, 1);
    return name != NULL ? name : "unknown";
}

/* Client: the server's signature_algorithms, before BoringSSL chooses a
 * credential. */
static int cert_cb(SSL *ssl, void *arg)
{
    (void)arg;
    const uint16_t *sigalgs;
    size_t n = SSL_get0_peer_verify_algorithms(ssl, &sigalgs);
    request_lists_legacy = 0;
    for (size_t i = 0; i < n; ++i)
        if (sigalgs[i] == SSL_SIGN_RSA_PKCS1_SHA256_LEGACY)
            request_lists_legacy = 1;
    return 1;
}

/* Client: the scheme of the CertificateVerify (type 15) it sends. */
static void msg_cb(int is_write, int version, int content_type, const void *buf, size_t len,
                   SSL *ssl, void *arg)
{
    (void)version;
    (void)ssl;
    (void)arg;
    const unsigned char *msg = buf;
    if (is_write && content_type == SSL3_RT_HANDSHAKE && len >= 6 && msg[0] == 15)
        sent_scheme = (uint16_t)(msg[4] << 8 | msg[5]);
}

static int tcp_socket(int server, const char *host, const char *port)
{
    struct addrinfo hints = {0}, *addresses;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = server ? AI_PASSIVE : 0;
    if (getaddrinfo(server ? NULL : host, port, &hints, &addresses) != 0)
        fail("cannot resolve TLS endpoint");
    int fd = socket(addresses->ai_family, addresses->ai_socktype, 0);
    if (fd < 0)
        fail("cannot open TCP socket");
    if (server) {
        int on = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) != 0 || listen(fd, 1) != 0)
            fail("cannot listen on TCP socket");
        puts("listening");
        fflush(stdout);
        int conn = accept(fd, NULL, NULL);
        if (conn < 0)
            fail("cannot accept TLS client");
        close(fd);
        fd = conn;
    } else {
        int connected = -1;
        /* The browntls server may still be starting. */
        for (int attempt = 0; attempt < 100 && connected != 0; ++attempt) {
            connected = connect(fd, addresses->ai_addr, addresses->ai_addrlen);
            if (connected != 0) {
                close(fd);
                nanosleep(&(struct timespec){.tv_nsec = 200000000}, NULL);
                fd = socket(addresses->ai_family, addresses->ai_socktype, 0);
            }
        }
        if (connected != 0)
            fail("cannot connect to TLS server");
    }
    freeaddrinfo(addresses);
    return fd;
}

static void read_line(SSL *ssl, char *line, size_t size)
{
    size_t len = 0;
    while (len + 1 < size) {
        if (SSL_read(ssl, line + len, 1) != 1)
            fail("read line");
        if (line[len] == '\n')
            break;
        ++len;
    }
    line[len] = '\0';
}

static void write_line(SSL *ssl, const char *text)
{
    char line[256];
    int len = snprintf(line, sizeof(line), "%s\n", text);
    if (SSL_write(ssl, line, len) != len)
        fail("write line");
}

int main(int argc, char **argv)
{
    if ((argc != 7 && argc != 8) || (strcmp(argv[1], "server") && strcmp(argv[1], "client")) ||
        (argc == 8 && strcmp(argv[7], "legacy")))
        fail("usage: boringssl-rfc9963 server|client HOST PORT CERT KEY CA [legacy]");
    alarm(60);
    int server = strcmp(argv[1], "server") == 0;
    int legacy = argc == 8;

    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    if (ctx == NULL || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION))
        fail("create TLS 1.3 context");
    if (!SSL_CTX_use_certificate_chain_file(ctx, argv[4]) ||
        !SSL_CTX_use_PrivateKey_file(ctx, argv[5], SSL_FILETYPE_PEM))
        fail("load certificate and key");
    if (!SSL_CTX_load_verify_locations(ctx, argv[6], NULL))
        fail("load the one trusted CA");
    if (server) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        if (legacy && !SSL_CTX_set_verify_algorithm_prefs(
                          ctx, legacy_verify_prefs,
                          sizeof(legacy_verify_prefs) / sizeof(legacy_verify_prefs[0])))
            fail("set verify preferences");
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_cert_cb(ctx, cert_cb, NULL);
        SSL_CTX_set_msg_callback(ctx, msg_cb);
        if (legacy && !SSL_CTX_set_signing_algorithm_prefs(ctx, legacy_signing_prefs, 1))
            fail("set signing preferences");
    }

    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL)
        fail("allocate TLS connection");
    if (!server && (!SSL_set_tlsext_host_name(ssl, argv[2]) || !SSL_set1_host(ssl, argv[2])))
        fail("set server name");
    int fd = tcp_socket(server, argv[2], argv[3]);
    if (!SSL_set_fd(ssl, fd))
        fail("attach socket");
    if ((server ? SSL_accept(ssl) : SSL_connect(ssl)) != 1)
        fail("TLS handshake");
    if (SSL_version(ssl) != TLS1_3_VERSION)
        fail("expected TLS 1.3");
    const char *suite = SSL_CIPHER_standard_name(SSL_get_current_cipher(ssl));

    char line[256];
    if (server) {
        read_line(ssl, line, sizeof(line));
        size_t len = strlen(line);
        for (size_t i = 0; i < len / 2; ++i) {
            char c = line[i];
            line[i] = line[len - 1 - i];
            line[len - 1 - i] = c;
        }
        write_line(ssl, line);
        if (strcmp(line, reply) != 0)
            fail("unexpected request");
    } else {
        write_line(ssl, request);
        read_line(ssl, line, sizeof(line));
        if (strcmp(line, reply) != 0)
            fail("unexpected reply");
    }
    SSL_shutdown(ssl);

    if (server) {
        X509 *peer = SSL_get_peer_certificate(ssl);
        char subject[128] = "none";
        if (peer == NULL ||
            X509_NAME_get_text_by_NID(X509_get_subject_name(peer), NID_commonName, subject,
                                      sizeof(subject)) < 0)
            fail("client certificate");
        X509_free(peer);
        uint16_t scheme = SSL_get_peer_signature_algorithm(ssl);
        printf("verified TLSv1.3 %s, client certificate %s, CertificateVerify signed with "
               "%s (0x%04x)\n",
               suite, subject, scheme_name(scheme), scheme);
    } else {
        if (request_lists_legacy < 0 || sent_scheme == 0)
            fail("the server did not request a client certificate");
        printf("verified TLSv1.3 %s, CertificateRequest %s rsa_pkcs1_sha256_legacy, "
               "CertificateVerify sent with %s (0x%04x)\n",
               suite, request_lists_legacy ? "listed" : "did not list", scheme_name(sent_scheme),
               sent_scheme);
    }
    fflush(stdout);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}
