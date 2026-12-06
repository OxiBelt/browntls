/* Bounded mTLS exchanges on the isolated Docker test network, not a service.
 * No browntls code is linked here. SSL owns the BIO; main owns its UDP fd.
 * The server selects one sender then connects the socket before BIO I/O.
 */
#define _POSIX_C_SOURCE 200809L
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static const char request[] = "hello from browntls";
static const char reply[] = "sltnworb morf olleh";
static const char path[] = "/pki/ecdsa-p256/";

static void fail(const char *stage)
{
    fprintf(stderr, "%s\n", stage);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void check(SSL *ssl, int result, const char *stage)
{
    if (result == 1)
        return;
    fprintf(stderr, "%s: OpenSSL error %d\n", stage, SSL_get_error(ssl, result));
    fail(stage);
}

static int peer_socket(int server, const char *host, const char *port)
{
    struct addrinfo hints = {0};
    struct addrinfo *addresses;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = server ? AI_PASSIVE : 0;
    if (getaddrinfo(server ? NULL : host, port, &hints, &addresses) != 0)
        fail("cannot resolve DTLS endpoint");

    int fd = socket(addresses->ai_family, addresses->ai_socktype, 0);
    if (fd < 0)
        fail("cannot open UDP socket");
    struct timeval timeout = { .tv_sec = 30 };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
        fail("cannot set socket timeout");

    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    if (server) {
        if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) != 0)
            fail("cannot bind UDP socket");
        puts("listening");
        fflush(stdout);
        char byte;
        /* Leave the first ClientHello queued for SSL_accept. */
        if (recvfrom(fd, &byte, sizeof(byte), MSG_PEEK,
                     (struct sockaddr *)&peer, &peer_len) <= 0)
            fail("waiting for DTLS client");
    } else {
        if (addresses->ai_addrlen > sizeof(peer))
            fail("unexpected UDP address length");
        memcpy(&peer, addresses->ai_addr, addresses->ai_addrlen);
        peer_len = addresses->ai_addrlen;
    }
    freeaddrinfo(addresses);
    if (connect(fd, (struct sockaddr *)&peer, peer_len) != 0)
        fail("cannot connect UDP socket");
    return fd;
}

static void attach_socket(SSL *ssl, int fd)
{
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0)
        fail("get connected UDP peer");
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    if (bio == NULL)
        fail("allocate datagram BIO");
    if (BIO_ctrl_set_connected(bio, &peer) <= 0)
        fail("set connected datagram BIO");
    SSL_set_bio(ssl, bio, bio);
    SSL_set_options(ssl, SSL_OP_NO_QUERY_MTU);
    if (SSL_set_mtu(ssl, 1200) <= 0)
        fail("set DTLS MTU");
}

static void send_data(SSL *ssl, const char *data)
{
    size_t written = 0;
    check(ssl, SSL_write_ex(ssl, data, strlen(data), &written), "write payload");
    if (written != strlen(data))
        fail("short authenticated DTLS write");
}

static void expect_data(SSL *ssl, const char *expected)
{
    char data[1200];
    size_t len = 0;
    check(ssl, SSL_read_ex(ssl, data, sizeof(data), &len), "read payload");
    if (len != strlen(expected) || memcmp(data, expected, len) != 0)
        fail("unexpected authenticated DTLS data");
}

static void expect_close(SSL *ssl)
{
    char byte;
    int result = SSL_read(ssl, &byte, sizeof(byte));
    if (SSL_get_error(ssl, result) != SSL_ERROR_ZERO_RETURN)
        fail("expected authenticated close_notify");
}

/* DTLS-SRTP (RFC 5764): the modes of the final argument, each with the
 * only profile offered or accepted (OpenSSL's name, and the RFC's, which
 * the report uses) and its master key and salt lengths. */
struct srtp_mode {
    const char *mode;
    const char *openssl_name, *name;
    size_t key_len, salt_len;
};
static const struct srtp_mode srtp_modes[] = {
    {"srtp", "SRTP_AEAD_AES_128_GCM", "SRTP_AEAD_AES_128_GCM", 16, 12},
    {"srtp-cm80", "SRTP_AES128_CM_SHA1_80", "SRTP_AES128_CM_HMAC_SHA1_80", 16, 14},
};

static void print_hex(const char *name, const unsigned char *bytes, size_t len)
{
    printf(",\"%s\":\"", name);
    for (size_t i = 0; i < len; ++i)
        printf("%02x", bytes[i]);
    putchar('"');
}

/* Prints the negotiated profile, the RFC 5764 §4.2 exporter output and its
 * client and server master keys and salts for the harness to compare with
 * browntls's. */
static void report_srtp(SSL *ssl, const char *role, const struct srtp_mode *srtp)
{
    SRTP_PROTECTION_PROFILE *profile = SSL_get_selected_srtp_profile(ssl);
    if (profile == NULL || strcmp(profile->name, srtp->openssl_name) != 0)
        fail("expected the configured DTLS-SRTP profile");
    unsigned char keys[2 * (16 + 14)];
    size_t key = srtp->key_len, salt = srtp->salt_len, len = 2 * (key + salt);
    static const char label[] = "EXTRACTOR-dtls_srtp";
    if (SSL_export_keying_material(ssl, keys, len, label, sizeof(label) - 1, NULL, 0, 0) != 1)
        fail("export DTLS-SRTP keying material");
    printf("{\"event\":\"srtp\",\"role\":\"%s\",\"profile\":\"%s\"", role, srtp->name);
    print_hex("keying_material", keys, len);
    print_hex("client_write_master_key", keys, key);
    print_hex("server_write_master_key", keys + key, key);
    print_hex("client_write_master_salt", keys + 2 * key, salt);
    print_hex("server_write_master_salt", keys + 2 * key + salt, salt);
    puts("}");
}

/* DTLS 1.2 CBC suites (RFC 7366 Encrypt-then-MAC): the modes of the final
 * argument, each with the only suite offered or accepted. */
struct cbc_mode {
    const char *mode, *openssl_name;
    unsigned id;
};
static const struct cbc_mode cbc_modes[] = {
    {"cbc-sha", "ECDHE-ECDSA-AES128-SHA", 0xc009},
    {"cbc-sha256", "ECDHE-ECDSA-AES128-SHA256", 0xc023},
    {"cbc-sha384", "ECDHE-ECDSA-AES256-SHA384", 0xc024},
};

/* Set when the ServerHello, sent or received, carries encrypt_then_mac. */
static int server_hello_etm;

static unsigned be(const unsigned char *p, size_t n)
{
    unsigned value = 0;
    while (n--)
        value = value << 8 | *p++;
    return value;
}

/* OpenSSL's own record of the ServerHello: its handshake header (12 bytes
 * in DTLS), then the version, random, session ID, suite and compression
 * method, then the extensions. */
static void watch_server_hello(int write_p, int version, int content_type, const void *buf,
                               size_t len, SSL *ssl, void *arg)
{
    (void)write_p, (void)version, (void)ssl, (void)arg;
    const unsigned char *p = buf;
    if (content_type != SSL3_RT_HANDSHAKE || len < 12 || p[0] != 2)
        return;
    size_t header = be(p + 1, 3) == len - 12 ? 12 : 4;
    size_t at = header + 2 + 32;
    if (len < at + 1)
        return;
    at += 1 + p[at];
    at += 2 + 1;
    if (len < at + 2)
        return;
    size_t end = at + 2 + be(p + at, 2);
    for (at += 2; at + 4 <= end && end <= len; at += 4 + be(p + at + 2, 2))
        if (be(p + at, 2) == 22)
            server_hello_etm = 1;
}

static void shutdown_peer(SSL *ssl, int server)
{
    /* Server sends first; client reads that alert before acknowledging it. */
    if (!server)
        expect_close(ssl);
    int result = SSL_shutdown(ssl);
    if (result < 0)
        check(ssl, result, "send close_notify");
    if (server)
        expect_close(ssl);
    check(ssl, SSL_shutdown(ssl), "complete bidirectional shutdown");
    int both = SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN;
    if ((SSL_get_shutdown(ssl) & both) != both)
        fail("missing close_notify in one direction");
}

int main(int argc, char **argv)
{
    if ((argc != 4 && argc != 5) ||
        (strcmp(argv[1], "server") && strcmp(argv[1], "client")))
        fail("usage: openssl-dtls server|client HOST PORT "
             "[session-id|ticket|srtp|srtp-cm80|cbc-sha|cbc-sha256|cbc-sha384]");
    const struct srtp_mode *srtp = NULL;
    for (size_t i = 0; argc == 5 && i < sizeof(srtp_modes) / sizeof(srtp_modes[0]); ++i)
        if (strcmp(argv[4], srtp_modes[i].mode) == 0)
            srtp = &srtp_modes[i];
    const struct cbc_mode *cbc = NULL;
    for (size_t i = 0; argc == 5 && i < sizeof(cbc_modes) / sizeof(cbc_modes[0]); ++i)
        if (strcmp(argv[4], cbc_modes[i].mode) == 0)
            cbc = &cbc_modes[i];
    const char *mechanism = argc == 5 && !srtp && !cbc ? argv[4] : NULL;
    if (mechanism && strcmp(mechanism, "session-id") && strcmp(mechanism, "ticket"))
        fail("unknown resumption mechanism");
    int tickets = mechanism && strcmp(mechanism, "ticket") == 0;
    /* Bound both exchanges as well as individual socket I/O. */
    alarm(mechanism ? 120 : 60);
    if (OPENSSL_version_major() != 3 || OPENSSL_version_minor() != 5)
        fail("this oracle requires OpenSSL 3.5.x");
    int server = strcmp(argv[1], "server") == 0;
    char file[sizeof(path) + 20];
    SSL_CTX *ctx = SSL_CTX_new(server ? DTLS_server_method() : DTLS_client_method());
    if (ctx == NULL)
        fail("create DTLS context");
    if (SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION) != 1 ||
        SSL_CTX_set_cipher_list(ctx, cbc ? cbc->openssl_name
                                         : "ECDHE-ECDSA-AES128-GCM-SHA256") != 1 ||
        SSL_CTX_set1_groups_list(ctx, "P-256") != 1)
        fail("configure DTLS 1.2 ECDSA/GCM or the CBC suite with P-256");
    SSL_CTX_set_msg_callback(ctx, watch_server_hello);
    /* Ticket mode has no ID cache; ID mode cannot issue or offer tickets. */
    SSL_CTX_set_session_cache_mode(ctx, mechanism && !tickets && server
                                      ? SSL_SESS_CACHE_SERVER : SSL_SESS_CACHE_OFF);
    if (!tickets)
        SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    if (mechanism && server) {
        static const unsigned char context[] = "browntls-dtls12-e2e";
        if (SSL_CTX_set_session_id_context(ctx, context, sizeof(context) - 1) != 1)
            fail("set mTLS session context");
        SSL_CTX_sess_set_cache_size(ctx, 4);
    }
    /* OpenSSL returns 0 on success here. */
    if (srtp && SSL_CTX_set_tlsext_use_srtp(ctx, srtp->openssl_name) != 0)
        fail("enable DTLS-SRTP");
    snprintf(file, sizeof(file), "%sca.pem", path);
    if (SSL_CTX_load_verify_locations(ctx, file, NULL) != 1)
        fail("load test CA");
    snprintf(file, sizeof(file), "%s%s.pem", path, argv[1]);
    if (SSL_CTX_use_certificate_chain_file(ctx, file) != 1)
        fail("load test certificate");
    snprintf(file, sizeof(file), "%s%s.key", path, argv[1]);
    if (SSL_CTX_use_PrivateKey_file(ctx, file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1)
        fail("load matching test key");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER |
                       (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);

    SSL_SESSION *saved = NULL;
    int fd = -1;
    /* Keep context (ID cache/ticket keys) and UDP tuple, but allocate fresh SSLs. */
    for (int index = 0; index < (mechanism ? 2 : 1); ++index) {
        SSL *ssl = SSL_new(ctx);
        if (ssl == NULL)
            fail("allocate DTLS connection");
        if (!server) {
            if (SSL_set_tlsext_host_name(ssl, argv[2]) != 1 ||
                SSL_set1_host(ssl, argv[2]) != 1)
                fail("set certificate DNS name and SNI");
            SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (index == 1 && SSL_set_session(ssl, saved) != 1)
                fail("offer saved DTLS session");
        }
        if (fd < 0)
            fd = peer_socket(server, argv[2], argv[3]);
        attach_socket(ssl, fd);
        check(ssl, server ? SSL_accept(ssl) : SSL_connect(ssl), "DTLS handshake");
        if (SSL_version(ssl) != DTLS1_2_VERSION ||
            SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(ssl)) != (cbc ? cbc->id : 0xc02b) ||
            SSL_get_extms_support(ssl) != 1 || SSL_session_reused(ssl) != (index == 1) ||
            SSL_get_verify_result(ssl) != X509_V_OK || SSL_get0_peer_certificate(ssl) == NULL)
            fail("expected verified mTLS DTLS 1.2 with the suite, EMS and handshake kind");
        if (cbc && !server_hello_etm)
            fail("expected encrypt_then_mac in the ServerHello of a CBC suite");
        if (srtp)
            report_srtp(ssl, argv[1], srtp);
        if (server) {
            expect_data(ssl, request);
            send_data(ssl, reply);
        } else {
            send_data(ssl, request);
            expect_data(ssl, reply);
        }
        shutdown_peer(ssl, server);
        if (mechanism && !server && index == 0) {
            saved = SSL_get1_session(ssl);
            if (saved == NULL || SSL_SESSION_is_resumable(saved) != 1 ||
                SSL_SESSION_has_ticket(saved) != tickets)
                fail("missing resumable session for selected mechanism");
            unsigned int id_len = 0;
            SSL_SESSION_get_id(saved, &id_len);
            if (!tickets && id_len == 0)
                fail("missing resumable session ID");
        }
        if (mechanism) {
            printf("{\"event\":\"connection\",\"role\":\"%s\",\"index\":%d,"
                   "\"mechanism\":\"%s\",\"version\":\"DTLSv1_2\","
                   "\"suite\":\"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\","
                   "\"handshake\":\"%s\",\"ems\":true,\"peer_certificates\":1,"
                   "\"sent\":\"%s\",\"received\":\"%s\",\"closed\":true}\n",
                   argv[1], index, mechanism, index == 0 ? "Full" : "Resumed",
                   server ? reply : request, server ? request : reply);
        } else if (cbc) {
            printf("verified DTLSv1.2, %s, EMS, EtM, mTLS, "
                   "full handshake, payloads and close_notify\n", cbc->openssl_name);
        } else {
            puts("verified DTLSv1.2, ECDHE-ECDSA-AES128-GCM-SHA256, EMS, mTLS, "
                 "full handshake, payloads and close_notify");
        }
        fflush(stdout);
        SSL_free(ssl);
    }
    SSL_SESSION_free(saved);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}
