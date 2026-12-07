/* Bounded TLS 1.2 exchanges with wolfSSL on the isolated Docker test
 * network, not a service. No browntls code is linked here.
 *
 *   wolfssl-tls12 server|client HOST PORT tca TYPE DIR
 *   wolfssl-tls12 server|client HOST PORT psk SUITE
 *
 * `tca`: RFC 6066 §6 trusted_ca_keys with one identifier of TYPE
 * (pre_agreed, cert_sha1_hash, key_sha1_hash or x509_name), which this
 * program derives itself from DIR/ca.pem. A server presents
 * /pki/ecdsa-p256/server.pem and lists the identifier as its own, so that
 * wolfSSL acknowledges a client list holding it. A client lists it, trusts
 * DIR/ca.pem alone and runs on a wolfSSL built with WOLFSSL_REQUIRE_TCA,
 * which fails the handshake unless the server acknowledged the list.
 *
 * `psk`: the TLS 1.2 PSK suite SUITE (an OpenSSL-style wolfSSL name) with
 * the run's key /pki/tls12-psk.bin and identity browntls-e2e-tls12-psk,
 * without certificates.
 *
 * The client sends the request line and expects the reversed line; the
 * server answers the line it reads reversed. Each side then sends
 * close_notify. The success line names what was verified.
 */
#define _POSIX_C_SOURCE 200809L
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/openssl/bn.h>
#include <wolfssl/openssl/evp.h>
#include <wolfssl/openssl/rsa.h>
#include <wolfssl/wolfcrypt/sha.h>

static const char request[] = "hello from browntls";
static const char reply[] = "sltnworb morf olleh";
static const char identity[] = "browntls-e2e-tls12-psk";
static unsigned char psk_key[64];
static size_t psk_len;

static void fail(const char *stage)
{
    fprintf(stderr, "%s\n", stage);
    exit(1);
}

static void check(WOLFSSL *ssl, int result, const char *stage)
{
    if (result == WOLFSSL_SUCCESS)
        return;
    char text[WOLFSSL_MAX_ERROR_SZ];
    int error = wolfSSL_get_error(ssl, result);
    fprintf(stderr, "%s: wolfSSL error %d %s\n", stage, error,
            wolfSSL_ERR_error_string((unsigned long)error, text));
    exit(1);
}

/* The DER length at `*at` in `der` (short and long forms), advancing past
 * it; 0 on a malformed or overlong length. */
static size_t der_length(const unsigned char *der, size_t len, size_t *at)
{
    if (*at >= len)
        return 0;
    size_t first = der[(*at)++];
    if (first < 0x80)
        return first;
    size_t n = first & 0x7f, value = 0;
    if (n == 0 || n > 3 || *at + n > len)
        return 0;
    while (n--)
        value = value << 8 | der[(*at)++];
    return value;
}

/* Skips the DER element at `*at`, returning its tag; -1 if malformed. */
static int der_skip(const unsigned char *der, size_t len, size_t *at)
{
    if (*at >= len)
        return -1;
    int tag = der[(*at)++];
    size_t start = *at;
    size_t body = der_length(der, len, at);
    if (*at == start || *at + body > len)
        return -1;
    *at += body;
    return tag;
}

/* The subject Name of a DER certificate, as its whole SEQUENCE: the sixth
 * element of the TBSCertificate when the version is present. */
static const unsigned char *subject_name(const unsigned char *der, size_t len, size_t *name_len)
{
    size_t at = 1;
    if (len < 2 || der[0] != 0x30)
        fail("malformed certificate");
    der_length(der, len, &at); /* Certificate */
    if (at >= len || der[at++] != 0x30)
        fail("malformed TBSCertificate");
    der_length(der, len, &at);
    if (at >= len)
        fail("malformed TBSCertificate");
    if (der[at] == 0xa0 && der_skip(der, len, &at) < 0) /* version */
        fail("malformed version");
    for (int skip = 0; skip < 4; ++skip) /* serial, signature, issuer, validity */
        if (der_skip(der, len, &at) < 0)
            fail("malformed TBSCertificate field");
    size_t start = at;
    if (der_skip(der, len, &at) != 0x30)
        fail("malformed subject");
    *name_len = at - start;
    return der + start;
}

/* RFC 6066 §6 key_sha1_hash input: for an RSA key the modulus without
 * leading zero bytes, for an ECDSA key the subjectPublicKey BIT STRING
 * contents after the unused-bits octet. */
static size_t hashed_key(WOLFSSL_X509 *ca, unsigned char *out, size_t size)
{
    WOLFSSL_EVP_PKEY *key = wolfSSL_X509_get_pubkey(ca);
    if (key == NULL)
        fail("read CA public key");
    size_t len = 0;
    if (wolfSSL_EVP_PKEY_base_id(key) == EVP_PKEY_RSA) {
        WOLFSSL_RSA *rsa = wolfSSL_EVP_PKEY_get1_RSA(key);
        const WOLFSSL_BIGNUM *n = NULL;
        wolfSSL_RSA_get0_key(rsa, &n, NULL, NULL);
        if (n == NULL || (size_t)wolfSSL_BN_num_bytes(n) > size)
            fail("read CA RSA modulus");
        len = (size_t)wolfSSL_BN_bn2bin(n, out);
        wolfSSL_RSA_free(rsa);
    } else {
        unsigned char spki[1024];
        int spki_len = sizeof(spki);
        if (wolfSSL_X509_get_pubkey_buffer(ca, spki, &spki_len) != WOLFSSL_SUCCESS)
            fail("read CA SubjectPublicKeyInfo");
        /* SEQUENCE { AlgorithmIdentifier, BIT STRING } */
        size_t at = 1, end;
        if (spki[0] != 0x30)
            fail("malformed SubjectPublicKeyInfo");
        end = der_length(spki, (size_t)spki_len, &at);
        end += at;
        if (end != (size_t)spki_len || spki[at] != 0x30)
            fail("malformed SubjectPublicKeyInfo");
        ++at;
        at += der_length(spki, end, &at);
        if (at >= end || spki[at] != 0x03)
            fail("malformed SubjectPublicKeyInfo");
        ++at;
        size_t bits = der_length(spki, end, &at);
        if (bits < 2 || at + bits != end || spki[at] != 0 || bits - 1 > size)
            fail("malformed subjectPublicKey");
        len = bits - 1;
        memcpy(out, spki + at + 1, len);
    }
    wolfSSL_EVP_PKEY_free(key);
    return len;
}

/* The identifier of TYPE for the CA certificate DIR/ca.pem. */
static void use_trusted_ca(WOLFSSL *ssl, const char *type, const char *dir)
{
    if (strcmp(type, "pre_agreed") == 0) {
        check(ssl, wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_PRE_AGREED, NULL, 0),
              "list pre_agreed");
        return;
    }
    char file[256];
    snprintf(file, sizeof(file), "%s/ca.pem", dir);
    WOLFSSL_X509 *ca = wolfSSL_X509_load_certificate_file(file, WOLFSSL_FILETYPE_PEM);
    if (ca == NULL)
        fail("load CA certificate");
    unsigned char id[2048], digest[WC_SHA_DIGEST_SIZE];
    if (strcmp(type, "cert_sha1_hash") == 0) {
        int der_len = 0;
        const unsigned char *der = wolfSSL_X509_get_der(ca, &der_len);
        if (der == NULL || wc_ShaHash(der, (word32)der_len, digest) != 0)
            fail("hash CA certificate");
        check(ssl, wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_CERT_SHA1, digest,
                                        sizeof(digest)), "list cert_sha1_hash");
    } else if (strcmp(type, "key_sha1_hash") == 0) {
        size_t len = hashed_key(ca, id, sizeof(id));
        if (wc_ShaHash(id, (word32)len, digest) != 0)
            fail("hash CA key");
        check(ssl, wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_KEY_SHA1, digest,
                                        sizeof(digest)), "list key_sha1_hash");
    } else if (strcmp(type, "x509_name") == 0) {
        int der_len = 0;
        const unsigned char *der = wolfSSL_X509_get_der(ca, &der_len);
        if (der == NULL)
            fail("encode CA certificate");
        size_t len = 0;
        const unsigned char *name = subject_name(der, (size_t)der_len, &len);
        check(ssl, wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_X509_NAME, name,
                                        (word16)len), "list x509_name");
    } else {
        fail("unknown trusted_ca_keys identifier type");
    }
    wolfSSL_X509_free(ca);
}

static unsigned int client_psk(WOLFSSL *ssl, const char *hint, char *id, unsigned int id_max,
                               unsigned char *key, unsigned int key_max)
{
    (void)ssl, (void)hint;
    if (sizeof(identity) > id_max || psk_len > key_max)
        return 0;
    memcpy(id, identity, sizeof(identity));
    memcpy(key, psk_key, psk_len);
    return (unsigned int)psk_len;
}

static unsigned int server_psk(WOLFSSL *ssl, const char *id, unsigned char *key,
                               unsigned int key_max)
{
    (void)ssl;
    if (strcmp(id, identity) != 0 || psk_len > key_max)
        return 0;
    memcpy(key, psk_key, psk_len);
    return (unsigned int)psk_len;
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

static void read_line(WOLFSSL *ssl, char *line, size_t size)
{
    size_t len = 0;
    while (len + 1 < size) {
        int n = wolfSSL_read(ssl, line + len, 1);
        if (n != 1)
            check(ssl, n, "read line");
        if (line[len] == '\n')
            break;
        ++len;
    }
    line[len] = '\0';
}

static void write_line(WOLFSSL *ssl, const char *text)
{
    char line[256];
    int len = snprintf(line, sizeof(line), "%s\n", text);
    if (wolfSSL_write(ssl, line, len) != len)
        fail("write line");
}

int main(int argc, char **argv)
{
    if (argc < 6 || (strcmp(argv[1], "server") && strcmp(argv[1], "client")))
        fail("usage: wolfssl-tls12 server|client HOST PORT tca TYPE DIR | psk SUITE");
    alarm(60);
    int server = strcmp(argv[1], "server") == 0;
    int tca = strcmp(argv[4], "tca") == 0;
    if (!(tca && argc == 7) && !(strcmp(argv[4], "psk") == 0 && argc == 6))
        fail("unknown mode or arguments");
    if (!tca) {
        FILE *f = fopen("/pki/tls12-psk.bin", "rb");
        if (f == NULL)
            fail("open TLS 1.2 PSK");
        psk_len = fread(psk_key, 1, sizeof(psk_key), f);
        fclose(f);
        if (psk_len == 0)
            fail("read TLS 1.2 PSK");
    }

    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        fail("initialise wolfSSL");
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(server ? wolfTLSv1_2_server_method()
                                              : wolfTLSv1_2_client_method());
    if (ctx == NULL)
        fail("create TLS 1.2 context");
    if (tca) {
        if (server) {
            if (wolfSSL_CTX_use_certificate_chain_file(ctx, "/pki/ecdsa-p256/server.pem") !=
                    WOLFSSL_SUCCESS ||
                wolfSSL_CTX_use_PrivateKey_file(ctx, "/pki/ecdsa-p256/server.key",
                                                WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
                fail("load server certificate");
            wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
        } else {
            char file[256];
            snprintf(file, sizeof(file), "%s/ca.pem", argv[6]);
            if (wolfSSL_CTX_load_verify_locations(ctx, file, NULL) != WOLFSSL_SUCCESS)
                fail("load the one trusted CA");
            wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
        }
    } else {
        if (wolfSSL_CTX_set_cipher_list(ctx, argv[5]) != WOLFSSL_SUCCESS)
            fail("select the PSK suite");
        if (server) {
            wolfSSL_CTX_set_psk_server_callback(ctx, server_psk);
            wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
        } else {
            wolfSSL_CTX_set_psk_client_callback(ctx, client_psk);
            wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
        }
    }

    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (ssl == NULL)
        fail("allocate TLS connection");
    if (tca) {
        use_trusted_ca(ssl, argv[5], server ? "/pki/ecdsa-p256" : argv[6]);
        if (!server)
            check(ssl, wolfSSL_check_domain_name(ssl, argv[2]), "set certificate DNS name");
    }
    int fd = tcp_socket(server, argv[2], argv[3]);
    check(ssl, wolfSSL_set_fd(ssl, fd), "attach socket");
    check(ssl, server ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl), "TLS handshake");
    if (wolfSSL_version(ssl) != TLS1_2_VERSION)
        fail("expected TLS 1.2");
    const char *suite = wolfSSL_get_cipher_name(ssl);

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
    wolfSSL_shutdown(ssl);

    if (tca && server)
        printf("verified TLSv1.2 %s, trusted_ca_keys %s listed by the server\n", suite, argv[5]);
    else if (tca)
        printf("verified TLSv1.2 %s, trusted_ca_keys %s acknowledged, chain of %s\n", suite,
               argv[5], argv[6]);
    else
        printf("verified TLSv1.2 %s, PSK identity %s\n", suite, identity);
    fflush(stdout);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    close(fd);
    wolfSSL_Cleanup();
    return 0;
}
