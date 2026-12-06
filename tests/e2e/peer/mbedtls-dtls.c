/* Bounded mTLS DTLS 1.2 exchanges with Mbed TLS on the isolated Docker test
 * network, not a service. No browntls code is linked here.
 *
 * usage: mbedtls-dtls server|client HOST PORT SUITE [cid]
 *
 * SUITE is the IANA code point of the only cipher suite offered or accepted,
 * in hexadecimal (c023 for TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256). With
 * `cid`, both sides use an 8-byte RFC 9146 connection ID. After the
 * handshake the peer checks the suite, Encrypt-then-MAC for a CBC suite, the
 * peer certificate and, with `cid`, the peer's connection ID; then the client
 * sends the request, the server answers with the reply, the server sends
 * close_notify and the client answers it.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <mbedtls/ssl_cookie.h>
#include <mbedtls/timing.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

static const char request[] = "hello from browntls";
static const char reply[] = "sltnworb morf olleh";
static const char path[] = "/pki/ecdsa-p256/";
static const unsigned char own_cid[8] = {0x6d, 0x62, 0x65, 0x64, 0x74, 0x6c, 0x73, 0x21};

static void fail(const char *stage, int error)
{
    char text[200] = "";
    if (error != 0)
        mbedtls_strerror(error, text, sizeof(text));
    fprintf(stderr, "%s: %d %s\n", stage, error, text);
    exit(1);
}

static void check(int result, const char *stage)
{
    if (result != 0)
        fail(stage, result);
}

static int handshake(mbedtls_ssl_context *ssl)
{
    int result;
    do
        result = mbedtls_ssl_handshake(ssl);
    while (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE);
    return result;
}

static void send_data(mbedtls_ssl_context *ssl, const char *data)
{
    int result;
    do
        result = mbedtls_ssl_write(ssl, (const unsigned char *)data, strlen(data));
    while (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE);
    if (result < 0)
        fail("write payload", result);
    if ((size_t)result != strlen(data))
        fail("short authenticated DTLS write", 0);
}

static int read_record(mbedtls_ssl_context *ssl, unsigned char *data, size_t size)
{
    int result;
    do
        result = mbedtls_ssl_read(ssl, data, size);
    while (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE);
    return result;
}

static void expect_data(mbedtls_ssl_context *ssl, const char *expected)
{
    unsigned char data[1200];
    int result = read_record(ssl, data, sizeof(data));
    if (result < 0)
        fail("read payload", result);
    if ((size_t)result != strlen(expected) || memcmp(data, expected, (size_t)result) != 0)
        fail("unexpected authenticated DTLS data", 0);
}

static void expect_close(mbedtls_ssl_context *ssl)
{
    unsigned char byte;
    int result = read_record(ssl, &byte, sizeof(byte));
    if (result != MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
        fail("expected authenticated close_notify", result);
}

static void send_close(mbedtls_ssl_context *ssl)
{
    int result;
    do
        result = mbedtls_ssl_close_notify(ssl);
    while (result == MBEDTLS_ERR_SSL_WANT_WRITE);
    check(result, "send close_notify");
}

int main(int argc, char **argv)
{
    if ((argc != 5 && argc != 6) ||
        (strcmp(argv[1], "server") && strcmp(argv[1], "client")) ||
        (argc == 6 && strcmp(argv[5], "cid")))
        fail("usage: mbedtls-dtls server|client HOST PORT SUITE [cid]", 0);
    alarm(60);
    if (MBEDTLS_VERSION_MAJOR != 3 || MBEDTLS_VERSION_MINOR != 6)
        fail("this oracle requires Mbed TLS 3.6.x", 0);
    int server = strcmp(argv[1], "server") == 0;
    int cid = argc == 6;
    char *end = NULL;
    long code = strtol(argv[4], &end, 16);
    if (end == argv[4] || *end != '\0' || code <= 0 || code > 0xffff)
        fail("SUITE must be a hexadecimal code point", 0);
    const mbedtls_ssl_ciphersuite_t *info = mbedtls_ssl_ciphersuite_from_id((int)code);
    if (info == NULL)
        fail("cipher suite not built into Mbed TLS", 0);
    static int suites[2];
    suites[0] = (int)code;
    /* Private fields: this oracle is pinned to one Mbed TLS release. */
    int cbc = info->MBEDTLS_PRIVATE(cipher) == MBEDTLS_CIPHER_AES_128_CBC ||
              info->MBEDTLS_PRIVATE(cipher) == MBEDTLS_CIPHER_AES_256_CBC;

    check((int)psa_crypto_init(), "initialise PSA crypto");
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    check(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                (const unsigned char *)"browntls-e2e", 12),
          "seed DRBG");

    char file[sizeof(path) + 20];
    mbedtls_x509_crt ca, cert;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&ca);
    mbedtls_x509_crt_init(&cert);
    mbedtls_pk_init(&key);
    snprintf(file, sizeof(file), "%sca.pem", path);
    check(mbedtls_x509_crt_parse_file(&ca, file), "load test CA");
    snprintf(file, sizeof(file), "%s%s.pem", path, argv[1]);
    check(mbedtls_x509_crt_parse_file(&cert, file), "load test certificate");
    snprintf(file, sizeof(file), "%s%s.key", path, argv[1]);
    check(mbedtls_pk_parse_keyfile(&key, file, NULL, mbedtls_ctr_drbg_random, &drbg),
          "load test key");

    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    check(mbedtls_ssl_config_defaults(&conf, server ? MBEDTLS_SSL_IS_SERVER
                                                    : MBEDTLS_SSL_IS_CLIENT,
                                      MBEDTLS_SSL_TRANSPORT_DATAGRAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT),
          "configure DTLS defaults");
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&conf, suites);
    mbedtls_ssl_conf_encrypt_then_mac(&conf, MBEDTLS_SSL_ETM_ENABLED);
    mbedtls_ssl_conf_extended_master_secret(&conf, MBEDTLS_SSL_EXTENDED_MS_ENABLED);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
    check(mbedtls_ssl_conf_own_cert(&conf, &cert, &key), "use test certificate");
    mbedtls_ssl_conf_read_timeout(&conf, 30000);
    mbedtls_ssl_conf_handshake_timeout(&conf, 1000, 16000);
    if (cid)
        check(mbedtls_ssl_conf_cid(&conf, sizeof(own_cid), MBEDTLS_SSL_UNEXPECTED_CID_IGNORE),
              "configure connection IDs");
    mbedtls_ssl_cookie_ctx cookies;
    mbedtls_ssl_cookie_init(&cookies);
    if (server) {
        check(mbedtls_ssl_cookie_setup(&cookies, mbedtls_ctr_drbg_random, &drbg),
              "set up HelloVerifyRequest cookies");
        mbedtls_ssl_conf_dtls_cookies(&conf, mbedtls_ssl_cookie_write, mbedtls_ssl_cookie_check,
                                      &cookies);
    }

    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);
    check(mbedtls_ssl_setup(&ssl, &conf), "set up DTLS connection");
    mbedtls_timing_delay_context timer;
    mbedtls_ssl_set_timer_cb(&ssl, &timer, mbedtls_timing_set_delay, mbedtls_timing_get_delay);
    mbedtls_ssl_set_mtu(&ssl, 1200);
    if (cid)
        check(mbedtls_ssl_set_cid(&ssl, MBEDTLS_SSL_CID_ENABLED, own_cid, sizeof(own_cid)),
              "enable connection IDs");

    mbedtls_net_context listener, fd;
    mbedtls_net_init(&listener);
    mbedtls_net_init(&fd);
    int result;
    if (server) {
        check(mbedtls_net_bind(&listener, NULL, argv[3], MBEDTLS_NET_PROTO_UDP),
              "bind UDP socket");
        puts("listening");
        fflush(stdout);
        /* The first ClientHello is answered with a HelloVerifyRequest; the
         * connection restarts with the client's second one. */
        for (int attempt = 0;; ++attempt) {
            unsigned char ip[16];
            size_t ip_len = 0;
            check(mbedtls_net_accept(&listener, &fd, ip, sizeof(ip), &ip_len),
                  "wait for DTLS client");
            check(mbedtls_ssl_set_client_transport_id(&ssl, ip, ip_len),
                  "set client transport ID");
            mbedtls_ssl_set_bio(&ssl, &fd, mbedtls_net_send, mbedtls_net_recv,
                                mbedtls_net_recv_timeout);
            result = handshake(&ssl);
            if (result != MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED || attempt > 2)
                break;
            mbedtls_net_free(&fd);
            check(mbedtls_ssl_session_reset(&ssl), "reset after HelloVerifyRequest");
            if (cid)
                check(mbedtls_ssl_set_cid(&ssl, MBEDTLS_SSL_CID_ENABLED, own_cid,
                                          sizeof(own_cid)),
                      "enable connection IDs again");
        }
    } else {
        check(mbedtls_net_connect(&fd, argv[2], argv[3], MBEDTLS_NET_PROTO_UDP),
              "connect UDP socket");
        check(mbedtls_ssl_set_hostname(&ssl, argv[2]), "set certificate DNS name and SNI");
        mbedtls_ssl_set_bio(&ssl, &fd, mbedtls_net_send, mbedtls_net_recv,
                            mbedtls_net_recv_timeout);
        result = handshake(&ssl);
    }
    check(result, "DTLS handshake");

    if (strcmp(mbedtls_ssl_get_version(&ssl), "DTLSv1.2") != 0 ||
        mbedtls_ssl_get_ciphersuite_id_from_ssl(&ssl) != (int)code ||
        mbedtls_ssl_get_verify_result(&ssl) != 0 || mbedtls_ssl_get_peer_cert(&ssl) == NULL)
        fail("expected verified mTLS DTLS 1.2 with the configured suite", 0);
    const mbedtls_ssl_session *session = ssl.MBEDTLS_PRIVATE(session);
    if (cbc && session->MBEDTLS_PRIVATE(encrypt_then_mac) != MBEDTLS_SSL_ETM_ENABLED)
        fail("expected Encrypt-then-MAC with a CBC suite", 0);
    if (cid) {
        int enabled = MBEDTLS_SSL_CID_DISABLED;
        unsigned char peer_cid[MBEDTLS_SSL_CID_OUT_LEN_MAX];
        size_t peer_cid_len = 0;
        check(mbedtls_ssl_get_peer_cid(&ssl, &enabled, peer_cid, &peer_cid_len),
              "read peer connection ID");
        if (enabled != MBEDTLS_SSL_CID_ENABLED || peer_cid_len == 0)
            fail("expected bidirectional connection IDs", 0);
    }

    if (server) {
        expect_data(&ssl, request);
        send_data(&ssl, reply);
        send_close(&ssl);
        expect_close(&ssl);
    } else {
        send_data(&ssl, request);
        expect_data(&ssl, reply);
        expect_close(&ssl);
        send_close(&ssl);
    }
    printf("verified DTLSv1.2, %s%s%s, mTLS, full handshake, payloads and close_notify\n",
           mbedtls_ssl_get_ciphersuite(&ssl), cbc ? ", EtM" : "",
           cid ? ", bidirectional CID" : "");
    fflush(stdout);

    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ssl_cookie_free(&cookies);
    mbedtls_net_free(&fd);
    mbedtls_net_free(&listener);
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&cert);
    mbedtls_pk_free(&key);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_psa_crypto_free();
    return 0;
}
