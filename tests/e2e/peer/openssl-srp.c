/* An OpenSSL SRP (RFC 5054) peer for one bounded exchange on the isolated
 * Docker test network, not a service. No browntls code is linked here.
 *
 * `openssl s_client -srppass` and `s_server -srpvfile` are unusable as
 * peers: both apps register the address of a function parameter as the
 * SRP callback argument (`SSL_CTX_set_srp_cb_arg(ctx, &srp_arg)` in
 * apps/lib/tlssrp_depr.c, OpenSSL 3.0 and 3.5), so the client hashes
 * whatever that stack slot later holds as its password and the server
 * crashes. This program calls the same libssl SRP API directly.
 *
 *   openssl-srp server PORT CIPHERS GROUP USER PASSWORD [CERT KEY]
 *   openssl-srp client HOST PORT CIPHERS USER PASSWORD [CAFILE NAME]
 *
 * TLS 1.2 only. The server knows USER with PASSWORD in the GROUP of RFC
 * 5054 Appendix A (the bit size), refuses other names with
 * unknown_psk_identity, and answers one line reversed; the client sends
 * one line and checks the reversed reply. Each prints one result line.
 */
#define _POSIX_C_SOURCE 200809L
#define OPENSSL_SUPPRESS_DEPRECATED
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/srp.h>
#include <openssl/ssl.h>

static const char request[] = "hello from browntls over SRP";
static const char reply[] = "PRS revo sltnworb morf olleh";

struct credentials {
    const char *user;
    const char *password;
    const char *group;
};

static void fail(const char *stage)
{
    fprintf(stderr, "%s\n", stage);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void timeouts(int fd)
{
    struct timeval timeout = { .tv_sec = 30 };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
        fail("cannot set socket timeout");
}

static int tcp_socket(int server, const char *host, const char *port)
{
    struct addrinfo hints = {0};
    struct addrinfo *addresses;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = server ? AI_PASSIVE : 0;
    if (getaddrinfo(server ? NULL : host, port, &hints, &addresses) != 0)
        fail("cannot resolve endpoint");
    int fd = socket(addresses->ai_family, addresses->ai_socktype, 0);
    if (fd < 0)
        fail("cannot open socket");
    if (server) {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) != 0 || listen(fd, 1) != 0)
            fail("cannot listen");
        puts("listening");
        fflush(stdout);
        int conn = accept(fd, NULL, NULL);
        if (conn < 0)
            fail("cannot accept");
        close(fd);
        fd = conn;
    } else {
        int connected = -1;
        for (int attempt = 0; attempt < 30 && connected != 0; attempt++) {
            connected = connect(fd, addresses->ai_addr, addresses->ai_addrlen);
            if (connected != 0)
                sleep(1);
        }
        if (connected != 0)
            fail("cannot connect");
    }
    freeaddrinfo(addresses);
    timeouts(fd);
    return fd;
}

/* The SRP user lookup: the configured user, or unknown_psk_identity. */
static int lookup(SSL *ssl, int *alert, void *arg)
{
    const struct credentials *creds = arg;
    const char *name = SSL_get_srp_username(ssl);
    if (name == NULL || strcmp(name, creds->user) != 0) {
        *alert = SSL_AD_UNKNOWN_PSK_IDENTITY;
        return SSL3_AL_FATAL;
    }
    if (SSL_set_srp_server_param_pw(ssl, creds->user, creds->password, creds->group) != 1) {
        *alert = SSL_AD_INTERNAL_ERROR;
        return SSL3_AL_FATAL;
    }
    return SSL_ERROR_NONE;
}

static SSL_CTX *context(int server, const char *ciphers)
{
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (ctx == NULL ||
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_cipher_list(ctx, ciphers) != 1)
        fail("cannot configure context");
    return ctx;
}

static void exchange(SSL *ssl, int server)
{
    char buf[256];
    if (server) {
        int n = SSL_read(ssl, buf, sizeof(buf) - 1);
        if (n <= 0)
            fail("cannot read request");
        buf[n] = '\0';
        if (strcmp(buf, "hello from browntls over SRP\n") != 0)
            fail("unexpected request");
        char out[sizeof(reply) + 1];
        snprintf(out, sizeof(out), "%s\n", reply);
        if (SSL_write(ssl, out, (int)strlen(out)) <= 0)
            fail("cannot write reply");
    } else {
        char out[sizeof(request) + 1];
        snprintf(out, sizeof(out), "%s\n", request);
        if (SSL_write(ssl, out, (int)strlen(out)) <= 0)
            fail("cannot write request");
        size_t got = 0;
        while (got < sizeof(reply)) {
            int n = SSL_read(ssl, buf + got, (int)(sizeof(buf) - 1 - got));
            if (n <= 0)
                fail("cannot read reply");
            got += (size_t)n;
        }
        buf[got] = '\0';
        if (strncmp(buf, reply, sizeof(reply) - 1) != 0)
            fail("unexpected reply");
    }
}

int main(int argc, char **argv)
{
    int server = argc >= 7 && strcmp(argv[1], "server") == 0;
    int client = argc >= 7 && strcmp(argv[1], "client") == 0;
    if (!(server && (argc == 7 || argc == 9)) && !(client && (argc == 7 || argc == 9))) {
        fprintf(stderr, "usage: see the header of openssl-srp.c\n");
        return 2;
    }
    SSL_CTX *ctx;
    int fd;
    struct credentials creds;
    if (server) {
        ctx = context(1, argv[3]);
        creds = (struct credentials){ argv[5], argv[6], argv[4] };
        if (argc == 9 &&
            (SSL_CTX_use_certificate_chain_file(ctx, argv[7]) != 1 ||
             SSL_CTX_use_PrivateKey_file(ctx, argv[8], SSL_FILETYPE_PEM) != 1))
            fail("cannot load certificate");
        SSL_CTX_set_srp_cb_arg(ctx, &creds);
        SSL_CTX_set_srp_username_callback(ctx, lookup);
        fd = tcp_socket(1, NULL, argv[2]);
    } else {
        ctx = context(0, argv[4]);
        if (SSL_CTX_set_srp_username(ctx, argv[5]) != 1 ||
            SSL_CTX_set_srp_password(ctx, argv[6]) != 1)
            fail("cannot set SRP credentials");
        if (argc == 9) {
            if (SSL_CTX_load_verify_locations(ctx, argv[7], NULL) != 1)
                fail("cannot load CA");
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        }
        fd = tcp_socket(0, argv[2], argv[3]);
    }
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL || SSL_set_fd(ssl, fd) != 1)
        fail("cannot create connection");
    if (client && argc == 9 &&
        (SSL_set_tlsext_host_name(ssl, argv[8]) != 1 || SSL_set1_host(ssl, argv[8]) != 1))
        fail("cannot set server name");
    if ((server ? SSL_accept(ssl) : SSL_connect(ssl)) != 1)
        fail("handshake failed");
    exchange(ssl, server);
    const char *cipher = SSL_CIPHER_get_name(SSL_get_current_cipher(ssl));
    const char *version = SSL_get_version(ssl);
    if (server)
        printf("verified SRP %s %s user=%s and the data exchange\n", version, cipher,
               SSL_get_srp_username(ssl));
    else
        printf("verified SRP %s %s and the data exchange\n", version, cipher);
    fflush(stdout);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
