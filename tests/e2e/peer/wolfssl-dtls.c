/* A one-connection mutual-authentication oracle for the Docker DTLS test. */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
/* The epoch of the records a connection receives (KEY_UPDATE). */
#include <wolfssl/internal.h>

static const char request[] = "hello from browntls";
static const char reply[] = "sltnworb morf olleh";
static const char path[] = "/pki/ecdsa-p256/";
/* The public name of the ECH configuration of a wolfSSL server. */
static const char ech_public_name[] = "ech-public.test";
static const char usage[] = "usage: wolfssl-dtls server|client HOST PORT "
    "[--cid 1.2|1.3 | --group NAME | --post-handshake-auth | --ech-grease | --early-data |"
    " --key-update | --srtp]";

/* The optional DTLS 1.3 feature of one case. A new case adds its own value,
 * option and branches next to these. */
enum feature { PLAIN, POST_HANDSHAKE_AUTH, ECH_GREASE, EARLY_DATA, KEY_UPDATE, SRTP };
static const unsigned short pqc_groups[] = {
    WOLFSSL_X25519MLKEM768,
    WOLFSSL_SECP256R1MLKEM768,
    WOLFSSL_SECP384R1MLKEM1024,
};
static const char *const pqc_names[] = {
    "X25519MLKEM768", "secp256r1MLKEM768", "secp384r1MLKEM1024",
};

static void fail(const char *stage)
{
    fprintf(stderr, "%s\n", stage);
    exit(1);
}

static void check(WOLFSSL *ssl, int result, const char *stage)
{
    if (result == WOLFSSL_SUCCESS)
        return;
    fprintf(stderr, "%s: wolfSSL error %d\n", stage,
            wolfSSL_get_error(ssl, result));
    exit(1);
}

/* Opens the UDP socket of either side. A server binds it and announces that
 * it listens; a client keeps the server's address in `remote`. */
static int open_socket(int server, const char *host, const char *port,
                       struct sockaddr_storage *remote, socklen_t *remote_len)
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
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0)
        fail("cannot set receive timeout");
    if (server) {
        if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) != 0)
            fail("cannot bind UDP socket");
        puts("listening");
        fflush(stdout);
    } else {
        memcpy(remote, addresses->ai_addr, addresses->ai_addrlen);
        *remote_len = addresses->ai_addrlen;
    }
    freeaddrinfo(addresses);
    return fd;
}

/* Gives a connection the socket and its peer: a server waits for the
 * client's next datagram, so that a later connection can reuse the socket. */
static void attach(WOLFSSL *ssl, int fd, int server, const char *host,
                   const struct sockaddr_storage *remote, socklen_t remote_len)
{
    check(ssl, wolfSSL_set_fd(ssl, fd), "set DTLS socket");
    if (server) {
        char byte;
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        if (recvfrom(fd, &byte, sizeof(byte), MSG_PEEK,
                     (struct sockaddr *)&peer, &peer_len) <= 0)
            fail("waiting for DTLS client");
        check(ssl, wolfSSL_dtls_set_peer(ssl, &peer, peer_len), "set client address");
    } else {
        check(ssl, wolfSSL_dtls_set_peer(ssl, (void *)remote, remote_len),
              "set server address");
        check(ssl, wolfSSL_check_domain_name(ssl, host), "set certificate DNS name");
    }
}

static int peer_socket(WOLFSSL *ssl, int server, const char *host, const char *port)
{
    struct sockaddr_storage remote;
    socklen_t remote_len = 0;
    int fd = open_socket(server, host, port, &remote, &remote_len);
    attach(ssl, fd, server, host, &remote, remote_len);
    return fd;
}

static void send_data(WOLFSSL *ssl, const char *data)
{
    int len = (int)strlen(data);
    if (wolfSSL_write(ssl, data, len) != len)
        fail("failed to send authenticated DTLS data");
}

static void expect_data(WOLFSSL *ssl, const char *expected)
{
    char data[1200];
    int len = wolfSSL_read(ssl, data, sizeof(data));
    if (len <= 0 || (size_t)len != strlen(expected) || memcmp(data, expected, (size_t)len))
        fail("unexpected authenticated DTLS data");
}

static void expect_close(WOLFSSL *ssl)
{
    char byte;
    int result = wolfSSL_read(ssl, &byte, sizeof(byte));
    if (wolfSSL_get_error(ssl, result) != WOLFSSL_ERROR_ZERO_RETURN)
        fail("expected authenticated close_notify");
}

static void send_close(WOLFSSL *ssl)
{
    int result = wolfSSL_shutdown(ssl);
    if (result != WOLFSSL_SUCCESS && result != WOLFSSL_SHUTDOWN_NOT_DONE)
        check(ssl, result, "send close_notify");
}

static int has_peer_certificate(WOLFSSL *ssl)
{
    WOLFSSL_X509 *cert = wolfSSL_get_peer_certificate(ssl);
    int present = cert != NULL;
    wolfSSL_X509_free(cert);
    return present;
}

/* The client's latest verified Finished message, or 0 bytes before any. */
static size_t peer_finished(WOLFSSL *ssl, unsigned char *out, size_t size)
{
    size_t len = wolfSSL_get_peer_finished(ssl, out, size);
    if (len == 0 || len > size)
        fail("no client Finished message");
    return len;
}

/* Requests the client's certificate after the handshake (RFC 9147 §5.8.4)
 * and processes records until the client's answer is complete. wolfSSL
 * keeps the certificate as soon as it reads the Certificate message, so
 * the answer counts as complete only once a new Finished has been verified
 * too (WOLFSSL_HAVE_TLS_UNIQUE keeps the last one; an unverified one is a
 * fatal error). A blocking read would wait for application data, which the
 * client sends only after our reply. */
static void authenticate_client(WOLFSSL *ssl, int fd)
{
    unsigned char before[64], after[64]; /* a SHA-512 Finished at most */
    size_t before_len = peer_finished(ssl, before, sizeof(before));
    if (has_peer_certificate(ssl))
        fail("client certificate before the post-handshake request");
    check(ssl, wolfSSL_request_certificate(ssl), "request client certificate");
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
        fail("cannot make the UDP socket non-blocking");
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (!has_peer_certificate(ssl) ||
           (peer_finished(ssl, after, sizeof(after)) == before_len &&
            memcmp(before, after, before_len) == 0)) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - start.tv_sec > 20)
            fail("no post-handshake client certificate");
        struct pollfd ready = { .fd = fd, .events = POLLIN };
        int waited = poll(&ready, 1, wolfSSL_dtls_get_current_timeout(ssl) * 1000);
        if (waited < 0)
            fail("cannot wait for the client certificate");
        if (waited == 0) {
            /* Retransmits the CertificateRequest. */
            if (wolfSSL_dtls_got_timeout(ssl) != WOLFSSL_SUCCESS)
                fail("DTLS retransmission timeout");
            continue;
        }
        char byte;
        int result = wolfSSL_read(ssl, &byte, sizeof(byte));
        int error = wolfSSL_get_error(ssl, result);
        if (result > 0 || (error != WOLFSSL_ERROR_WANT_READ &&
                           error != WOLFSSL_ERROR_WANT_WRITE)) {
            fprintf(stderr, "post-handshake authentication: wolfSSL error %d\n", error);
            exit(1);
        }
    }
    if (wolfSSL_get_verify_result(ssl) != 0)
        fail("unverified post-handshake client certificate");
    wolfSSL_dtls_set_using_nonblock(ssl, 0);
    if (fcntl(fd, F_SETFL, flags) != 0)
        fail("cannot make the UDP socket blocking");
}

/* wolfSSL 5.9.4 cannot complete an accepted ECH offer over DTLS 1.3, even
 * with itself: its client copies the inner ClientHello at TLS header offsets,
 * and its ECH code parses ClientHellos without the DTLS legacy_cookie. Only
 * GREASE is exercised: a client sends a GREASE offer, and a server holds an
 * ECH key of its own, so that it tries the offer and rejects it. Retry
 * configurations are not checked: a GREASE client discards them (RFC 9849
 * §6.2.1), and wolfSSL reports none. Both expect the client's real server
 * name. */
static void setup_ech_grease(WOLFSSL_CTX *ctx, WOLFSSL *ssl, const char *host)
{
    unsigned short len = (unsigned short)strlen(host);
    if (ctx != NULL &&
        (wolfSSL_CTX_UseSNI(ctx, WOLFSSL_SNI_HOST_NAME, host, len) != WOLFSSL_SUCCESS ||
         wolfSSL_CTX_GenerateEchConfig(ctx, ech_public_name, 0, 0, 0) != WOLFSSL_SUCCESS))
        fail("generate ECH configuration");
    if (ssl != NULL)
        check(ssl, wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, host, len), "set server name");
}

/* A server cannot tell GREASE from an offer it fails to decrypt. */
static void check_ech_grease(WOLFSSL *ssl, int server)
{
    int status = wolfSSL_GetEchStatus(ssl);
    if (status != (server ? WOLFSSL_ECH_STATUS_REJECTED : WOLFSSL_ECH_STATUS_GREASE))
        fail("unexpected ECH status");
    if (server && wolfSSL_SNI_Status(ssl, WOLFSSL_SNI_HOST_NAME) != WOLFSSL_SNI_REAL_MATCH)
        fail("expected the client's server name");
}

/* Reads the 0-RTT request of a resumed connection, then completes its
 * handshake. */
static void read_early_request(WOLFSSL *ssl)
{
    char data[1200];
    int len = 0;
    while (len == 0) {
        /* Runs the handshake up to our flight, then reads early data. */
        if (wolfSSL_read_early_data(ssl, data, sizeof(data), &len) < 0)
            check(ssl, WOLFSSL_FATAL_ERROR, "read early data");
        if (len == 0 && wolfSSL_is_init_finished(ssl))
            fail("handshake completed without early data");
    }
    if ((size_t)len != strlen(request) || memcmp(data, request, (size_t)len))
        fail("unexpected early data");
    check(ssl, wolfSSL_accept(ssl), "complete the resumed handshake");
}

/* DTLS 1.3 0-RTT (RFC 9147 §5.6): a full handshake hands the client a
 * ticket, and a resumed connection over the same socket carries the
 * request as early data. A wolfSSL server skips the cookie exchange on
 * resumption, whose HelloRetryRequest would reject early data, and both
 * sides use secp256r1 alone, so that no HelloRetryRequest picks a group. */
static void early_data(WOLFSSL_CTX *ctx, int server, const char *host, const char *port)
{
    int groups[] = { WOLFSSL_ECC_SECP256R1 };
    struct sockaddr_storage remote;
    socklen_t remote_len = 0;
    WOLFSSL_SESSION *session = NULL;
    if (server && wolfSSL_CTX_set_max_early_data(ctx, 16384) != WOLFSSL_SUCCESS)
        fail("allow early data");
    int fd = open_socket(server, host, port, &remote, &remote_len);
    for (int resumed = 0; resumed < 2; ++resumed) {
        WOLFSSL *ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            fail("allocate DTLS connection");
        if (!server)
            wolfSSL_SetEchEnable(ssl, 0);
        check(ssl, wolfSSL_set_groups(ssl, groups, 1), "use secp256r1");
        if (resumed && server)
            check(ssl, wolfSSL_dtls13_no_hrr_on_resume(ssl, 1), "skip cookie on resumption");
        if (resumed && !server)
            check(ssl, wolfSSL_set_session(ssl, session), "resume the session");
        attach(ssl, fd, server, host, &remote, remote_len);
        int len = (int)strlen(request), sent = 0;
        if (!resumed)
            check(ssl, server ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl), "DTLS handshake");
        else if (server)
            read_early_request(ssl);
        else if (wolfSSL_write_early_data(ssl, request, len, &sent) != len || sent != len)
            check(ssl, WOLFSSL_FATAL_ERROR, "send early data");
        else
            check(ssl, wolfSSL_connect(ssl), "complete the resumed handshake");
        if (strcmp(wolfSSL_get_version(ssl), "DTLSv1.3") != 0 ||
            wolfSSL_session_reused(ssl) != resumed)
            fail("expected a full, then a resumed DTLS 1.3 handshake");
        if (resumed && wolfSSL_get_early_data_status(ssl) != WOLFSSL_EARLY_DATA_ACCEPTED)
            fail("early data not accepted");
        if (server) {
            if (!resumed)
                expect_data(ssl, request);
            send_data(ssl, reply);
            send_close(ssl);
            expect_close(ssl);
        } else {
            if (!resumed)
                send_data(ssl, request);
            expect_data(ssl, reply);
            expect_close(ssl);
            send_close(ssl);
            if (!resumed && (session = wolfSSL_get1_session(ssl)) == NULL)
                fail("no session ticket");
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_SESSION_free(session);
    close(fd);
    printf("verified DTLSv1.3, 0-RTT request %s, resumption, payloads and close_notify\n",
           server ? "received" : "accepted");
}

/* Fails unless this connection processed a KeyUpdate of its peer: the
 * epoch it expects from the peer moved past 3, the first application data
 * epoch, which only a received KeyUpdate raises (RFC 9147 §8). */
static void check_key_update(const WOLFSSL *ssl)
{
#if defined(WORD64_AVAILABLE) && !defined(WOLFSSL_W64_WRAPPER_TEST)
    int updated = ssl->dtls13PeerEpoch.n > 3;
#else
    int updated = ssl->dtls13PeerEpoch.n[0] != 0 || ssl->dtls13PeerEpoch.n[1] > 3;
#endif
    if (!updated)
        fail("expected a KeyUpdate from the peer");
}

/* DTLS-SRTP (RFC 5764, SRTP): the only profile offered or accepted, and
 * its master key and salt lengths. */
static const char srtp_profile[] = "SRTP_AEAD_AES_128_GCM";
#define SRTP_KEY_LEN 16
#define SRTP_SALT_LEN 12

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
static void report_srtp(WOLFSSL *ssl, const char *role)
{
    const WOLFSSL_SRTP_PROTECTION_PROFILE *profile = wolfSSL_get_selected_srtp_profile(ssl);
    if (profile == NULL || strcmp(profile->name, srtp_profile) != 0)
        fail("expected the DTLS-SRTP profile SRTP_AEAD_AES_128_GCM");
    unsigned char keys[2 * (SRTP_KEY_LEN + SRTP_SALT_LEN)];
    size_t len = sizeof(keys);
    if (wolfSSL_export_dtls_srtp_keying_material(ssl, keys, &len) != WOLFSSL_SUCCESS ||
        len != sizeof(keys))
        fail("export DTLS-SRTP keying material");
    printf("{\"event\":\"srtp\",\"role\":\"%s\",\"profile\":\"%s\"", role, profile->name);
    print_hex("keying_material", keys, len);
    print_hex("client_write_master_key", keys, SRTP_KEY_LEN);
    print_hex("server_write_master_key", keys + SRTP_KEY_LEN, SRTP_KEY_LEN);
    print_hex("client_write_master_salt", keys + 2 * SRTP_KEY_LEN, SRTP_SALT_LEN);
    print_hex("server_write_master_salt", keys + 2 * SRTP_KEY_LEN + SRTP_SALT_LEN,
              SRTP_SALT_LEN);
    puts("}");
}

int main(int argc, char **argv)
{
    const char *cid_version = NULL;
    const char *pqc_group = NULL;
    enum feature feature = PLAIN;
    if (argc < 4 || (strcmp(argv[1], "server") && strcmp(argv[1], "client")))
        fail(usage);
    for (int i = 4; i < argc; ++i) {
        const char *value = i + 1 < argc ? argv[i + 1] : "";
        if (feature == PLAIN && strcmp(argv[i], "--post-handshake-auth") == 0) {
            feature = POST_HANDSHAKE_AUTH;
            continue;
        }
        if (feature == PLAIN && strcmp(argv[i], "--ech-grease") == 0) {
            feature = ECH_GREASE;
            continue;
        }
        if (feature == PLAIN && strcmp(argv[i], "--early-data") == 0) {
            feature = EARLY_DATA;
            continue;
        }
        if (feature == PLAIN && strcmp(argv[i], "--key-update") == 0) {
            feature = KEY_UPDATE;
            continue;
        }
        if (feature == PLAIN && strcmp(argv[i], "--srtp") == 0) {
            feature = SRTP;
            continue;
        }
        if (strcmp(argv[i], "--cid") == 0 && cid_version == NULL &&
            (strcmp(value, "1.2") == 0 || strcmp(value, "1.3") == 0))
            cid_version = value;
        else if (strcmp(argv[i], "--group") == 0 && pqc_group == NULL && *value)
            pqc_group = value;
        else
            fail(usage);
        ++i;
    }
    if ((cid_version != NULL) + (pqc_group != NULL) + (feature != PLAIN) > 1)
        fail("CID, RFC 10024 groups and DTLS 1.3 features are separate cases");
    int server = strcmp(argv[1], "server") == 0;
    int cid = cid_version != NULL;
    int v12 = cid && strcmp(cid_version, "1.2") == 0;
    unsigned short group = 0;
    if (pqc_group != NULL) {
        for (size_t i = 0; i < sizeof(pqc_names) / sizeof(pqc_names[0]); ++i) {
            if (strcmp(pqc_group, pqc_names[i]) == 0)
                group = pqc_groups[i];
        }
        if (group == 0)
            fail("unsupported RFC 10024 group");
    }
    char file[sizeof(path) + 20];
    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        fail("initialize wolfSSL");
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(v12 ?
        (server ? wolfDTLSv1_2_server_method() : wolfDTLSv1_2_client_method()) :
        (server ? wolfDTLSv1_3_server_method() : wolfDTLSv1_3_client_method()));
    if (ctx == NULL)
        fail("create DTLS context");
    snprintf(file, sizeof(file), "%sca.pem", path);
    if (wolfSSL_CTX_load_verify_locations(ctx, file, NULL) != WOLFSSL_SUCCESS)
        fail("load test CA");
    snprintf(file, sizeof(file), "%s%s.pem", path, argv[1]);
    if (wolfSSL_CTX_use_certificate_file(ctx, file, WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        fail("load test certificate");
    snprintf(file, sizeof(file), "%s%s.key", path, argv[1]);
    if (wolfSSL_CTX_use_PrivateKey_file(ctx, file, WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        fail("load test key");
    /* With post-handshake authentication, the handshake itself asks for no
     * client certificate; a missing one still fails the later request. */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER |
                          (server ? WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0) |
                          (feature == POST_HANDSHAKE_AUTH ? WOLFSSL_VERIFY_POST_HANDSHAKE : 0),
                          NULL);
    if (feature == ECH_GREASE && server)
        setup_ech_grease(ctx, NULL, argv[2]);
    if (feature == EARLY_DATA) {
        early_data(ctx, server, argv[2], argv[3]);
        wolfSSL_CTX_free(ctx);
        wolfSSL_Cleanup();
        return 0;
    }

    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (ssl == NULL)
        fail("allocate DTLS connection");
    /* A client built with ECH sends GREASE unless told otherwise. */
    if (!server && feature != ECH_GREASE)
        wolfSSL_SetEchEnable(ssl, 0);
    if (!server && feature == ECH_GREASE)
        setup_ech_grease(NULL, ssl, argv[2]);
    if (!server && feature == POST_HANDSHAKE_AUTH &&
        wolfSSL_allow_post_handshake_auth(ssl) != 0)
        fail("offer post-handshake authentication");
    if (v12)
        check(ssl, wolfSSL_UseSecureRenegotiation(ssl), "enable RFC 5746 indication");
    /* Like OpenSSL's, this returns 0 on success. */
    if (feature == SRTP && wolfSSL_set_tlsext_use_srtp(ssl, srtp_profile) != 0)
        fail("enable DTLS-SRTP");
    /* The exporter needs the handshake data kept. */
    if (feature == SRTP)
        wolfSSL_KeepArrays(ssl);
    if (cid) {
        unsigned char local_cid[] = {0x11, 0x23, 0x35, 0x47, 0x59, 0x6b, 0x7d, 0x8f};
        check(ssl, wolfSSL_dtls_cid_use(ssl), "enable CID");
        check(ssl, wolfSSL_dtls_cid_set(ssl, local_cid, sizeof(local_cid)), "set CID");
    }
    if (pqc_group != NULL) {
        check(ssl, wolfSSL_UseSupportedCurve(ssl, group), "restrict RFC 10024 group");
        if (!server)
            check(ssl, wolfSSL_NoKeyShares(ssl), "send a small initial ClientHello");
    }
    int fd = peer_socket(ssl, server, argv[2], argv[3]);
    /* Match browntls's DTLS datagram budget in both directions. */
    if (pqc_group != NULL)
        check(ssl, wolfSSL_dtls_set_mtu(ssl, 1200), "set DTLS MTU");
    check(ssl, server ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl), "DTLS handshake");
    if (strcmp(wolfSSL_get_version(ssl), v12 ? "DTLSv1.2" : "DTLSv1.3") != 0)
        fail("negotiated unexpected version");
    if (pqc_group != NULL) {
        WOLFSSL_X509 *cert = wolfSSL_get_peer_certificate(ssl);
        if (cert == NULL || wolfSSL_get_verify_result(ssl) != 0 ||
            wolfSSL_session_reused(ssl))
            fail("expected verified peer certificate and full RFC 10024 handshake");
        wolfSSL_X509_free(cert);
    }
    if (cid) {
        unsigned int rx = 0, tx = 0;
        WOLFSSL_X509 *cert = wolfSSL_get_peer_certificate(ssl);
        if (cert == NULL || wolfSSL_get_verify_result(ssl) != 0 ||
            wolfSSL_session_reused(ssl))
            fail("expected verified peer certificate and full handshake");
        wolfSSL_X509_free(cert);
        if (!wolfSSL_dtls_cid_is_enabled(ssl) ||
            wolfSSL_dtls_cid_get_rx_size(ssl, &rx) != WOLFSSL_SUCCESS ||
            wolfSSL_dtls_cid_get_tx_size(ssl, &tx) != WOLFSSL_SUCCESS ||
            rx == 0 || tx == 0)
            fail("expected negotiated nonempty CIDs in both directions");
    }
    if (feature == ECH_GREASE)
        check_ech_grease(ssl, server);
    if (feature == SRTP)
        report_srtp(ssl, argv[1]);
    /* browntls sends its KeyUpdate ahead of its payload, which therefore
     * arrives after the update; a closed connection no longer keeps epochs. */
    if (server) {
        expect_data(ssl, request);
        if (feature == KEY_UPDATE)
            check_key_update(ssl);
        if (feature == POST_HANDSHAKE_AUTH)
            authenticate_client(ssl, fd);
        send_data(ssl, reply);
        send_close(ssl);
        expect_close(ssl);
    } else {
        send_data(ssl, request);
        expect_data(ssl, reply);
        if (feature == KEY_UPDATE)
            check_key_update(ssl);
        expect_close(ssl);
        send_close(ssl);
    }
    if (pqc_group != NULL)
        printf("verified DTLSv1.3, %s, mTLS, full handshake, payloads and close_notify\n",
               pqc_group);
    else if (cid)
        printf("verified DTLSv1.%s, bidirectional CID, mTLS, full handshake, payloads and close_notify\n",
               v12 ? "2" : "3");
    else if (feature == POST_HANDSHAKE_AUTH)
        printf("verified DTLSv1.3, post-handshake client authentication %s, payloads and close_notify\n",
               server ? "requested" : "offered");
    else if (feature == ECH_GREASE)
        printf("verified DTLSv1.3, ECH GREASE %s, payloads and close_notify\n",
               server ? "rejected by a server with an ECH key" : "offered");
    else if (feature == KEY_UPDATE)
        puts("verified DTLSv1.3, KeyUpdate received, payloads and close_notify");
    else if (feature == SRTP)
        puts("verified DTLSv1.3, DTLS-SRTP keys exported, payloads and close_notify");
    else
        puts("verified DTLSv1.3, payloads and close_notify");
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    close(fd);
    return 0;
}
