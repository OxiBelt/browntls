/* RFC 6961 (status_request_v2, ocsp_multi) independent TLS 1.2 peer for the
 * e2e harness.
 *
 *   client HOST PORT ROOT
 *       asks for ocsp_multi, verifies the stapled responses of the whole
 *       chain, sends the request line and checks the reversed reply.
 *   server HOST PORT CHAIN KEY ROOT LEAF_OCSP INTER_OCSP
 *       staples the two DER responses as an ocsp_multi list; its OCSP
 *       lookup callback answers each certificate's request from the files
 *       instead of a network responder, and echoes the request reversed.
 */
#define _POSIX_C_SOURCE 200809L
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUEST "RFC 6961 ocsp_multi interoperability"
#define MAX_RESPONSE 8192

static unsigned char responses[2][MAX_RESPONSE];
static int response_lens[2];

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "%s failed\n", what);
        exit(1);
    }
}

static void load(const char *path, int index)
{
    FILE *file = fopen(path, "rb");
    check(file != NULL, "open OCSP response");
    response_lens[index] = (int)fread(responses[index], 1, MAX_RESPONSE, file);
    check(!ferror(file) && feof(file) && response_lens[index] > 0, "read OCSP response");
    check(fclose(file) == 0, "close OCSP response");
}

/* Whether `needle` occurs in `haystack`. */
static int contains(const unsigned char *haystack, int len, const unsigned char *needle,
                    int needle_len)
{
    int i;
    for (i = 0; i + needle_len <= len; ++i)
        if (memcmp(haystack + i, needle, (size_t)needle_len) == 0)
            return 1;
    return 0;
}

/* Answers an OCSP request with the response that carries the request's
 * SHA-1 CertID fields: issuerNameHash, issuerKeyHash and serialNumber,
 * contiguous in the DER. (The key hash alone also matches the authority
 * key identifier of a responder certificate inside a response.) */
static int lookup(void *ctx, const char *url, int url_len, unsigned char *request,
                  int request_len, unsigned char **response)
{
    int i, r, len;
    (void)ctx;
    (void)url;
    (void)url_len;
    for (i = 0; i + 46 <= request_len; ++i) {
        if (request[i] != 0x04 || request[i + 1] != 0x14 || request[i + 22] != 0x04 ||
            request[i + 23] != 0x14 || request[i + 44] != 0x02)
            continue;
        len = 46 + request[i + 45];
        if (i + len > request_len)
            break;
        for (r = 0; r < 2; ++r) {
            if (contains(responses[r], response_lens[r], request + i, len)) {
                fprintf(stderr, "stapling response %d\n", r);
                *response = responses[r];
                return response_lens[r];
            }
        }
        break;
    }
    fprintf(stderr, "no response for an OCSP request\n");
    return -1;
}

static void keep(void *ctx, unsigned char *response)
{
    (void)ctx;
    (void)response;
}

static int endpoint(int server, const char *host, const char *port)
{
    struct addrinfo hints, *addresses, *address;
    int fd = -1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = server ? AI_PASSIVE : 0;
    check(getaddrinfo(host, port, &hints, &addresses) == 0, "resolve endpoint");
    for (address = addresses; address != NULL; address = address->ai_next) {
        fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (fd < 0)
            continue;
        if (server) {
            int one = 1;
            (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            if (bind(fd, address->ai_addr, address->ai_addrlen) == 0 && listen(fd, 1) == 0) {
                puts("listening");
                fflush(stdout);
                break;
            }
        } else if (connect(fd, address->ai_addr, address->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(addresses);
    check(fd >= 0, "open endpoint socket");
    if (server) {
        int peer = accept(fd, NULL, NULL);
        check(peer >= 0, "accept");
        close(fd);
        fd = peer;
    }
    return fd;
}

static void exchange(WOLFSSL *ssl, int server)
{
    char line[256], expected[256];
    int len = (int)strlen(REQUEST), n, i;
    for (i = 0; i < len; ++i)
        expected[i] = REQUEST[len - 1 - i];
    expected[len] = '\n';
    if (!server)
        check(wolfSSL_write(ssl, REQUEST "\n", len + 1) == len + 1, "write request");
    n = wolfSSL_read(ssl, line, (int)sizeof(line) - 1);
    check(n > 0, "read");
    if (server) {
        check(n == len + 1 && memcmp(line, REQUEST "\n", (size_t)n) == 0, "verify request");
        check(wolfSSL_write(ssl, expected, len + 1) == len + 1, "write reply");
    } else {
        check(n == len + 1 && memcmp(line, expected, (size_t)n) == 0, "verify reply");
    }
    (void)wolfSSL_shutdown(ssl);
}

int main(int argc, char **argv)
{
    int server, fd;
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;

    server = argc == 9 && strcmp(argv[1], "server") == 0;
    if (!server && !(argc == 5 && strcmp(argv[1], "client") == 0)) {
        fprintf(stderr, "usage: wolfssl-ocsp-multi client HOST PORT ROOT\n"
                        "       wolfssl-ocsp-multi server HOST PORT CHAIN KEY ROOT "
                        "LEAF_OCSP INTER_OCSP\n");
        return 2;
    }
    check(wolfSSL_Init() == WOLFSSL_SUCCESS, "wolfSSL_Init");
    ctx = wolfSSL_CTX_new(server ? wolfTLSv1_2_server_method() : wolfTLSv1_2_client_method());
    check(ctx != NULL, "create TLS 1.2 context");
    if (server) {
        check(wolfSSL_CTX_use_certificate_chain_file(ctx, argv[4]) == WOLFSSL_SUCCESS,
              "load server chain");
        check(wolfSSL_CTX_use_PrivateKey_file(ctx, argv[5], WOLFSSL_FILETYPE_PEM) ==
                  WOLFSSL_SUCCESS,
              "load server key");
        /* The issuers of the chain, to build the OCSP requests. */
        check(wolfSSL_CTX_load_verify_locations(ctx, argv[6], NULL) == WOLFSSL_SUCCESS,
              "load root");
        check(wolfSSL_CTX_load_verify_locations(ctx, argv[4], NULL) == WOLFSSL_SUCCESS,
              "load intermediate");
        load(argv[7], 0);
        load(argv[8], 1);
        check(wolfSSL_CTX_EnableOCSP(ctx, WOLFSSL_OCSP_URL_OVERRIDE | WOLFSSL_OCSP_NO_NONCE) ==
                  WOLFSSL_SUCCESS,
              "enable OCSP");
        check(wolfSSL_CTX_SetOCSP_OverrideURL(ctx, "http://ocsp.invalid/") == WOLFSSL_SUCCESS,
              "set OCSP URL");
        check(wolfSSL_CTX_EnableOCSPStapling(ctx) == WOLFSSL_SUCCESS, "enable stapling");
        /* After stapling is on, which installs the default lookup. */
        check(wolfSSL_CTX_SetOCSP_Cb(ctx, lookup, keep, NULL) == WOLFSSL_SUCCESS,
              "set OCSP lookup");
    } else {
        check(wolfSSL_CTX_load_verify_locations(ctx, argv[4], NULL) == WOLFSSL_SUCCESS,
              "load root");
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
        check(wolfSSL_CTX_EnableOCSPStapling(ctx) == WOLFSSL_SUCCESS, "enable stapling");
    }
    fd = endpoint(server, argv[2], argv[3]);
    ssl = wolfSSL_new(ctx);
    check(ssl != NULL, "create TLS connection");
    check(wolfSSL_set_fd(ssl, fd) == WOLFSSL_SUCCESS, "set socket");
    if (!server) {
        check(wolfSSL_check_domain_name(ssl, argv[2]) == WOLFSSL_SUCCESS, "set DNS name");
        check(wolfSSL_UseOCSPStaplingV2(ssl, WOLFSSL_CSR2_OCSP_MULTI, 0) == WOLFSSL_SUCCESS,
              "request ocsp_multi");
    }
    if ((server ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl)) != WOLFSSL_SUCCESS) {
        char text[WOLFSSL_MAX_ERROR_SZ];
        int error = wolfSSL_get_error(ssl, 0);
        printf("handshake failed: %d %s\n", error, wolfSSL_ERR_error_string((unsigned long)error, text));
        return 1;
    }
    check(wolfSSL_get_verify_result(ssl) == 0, "verify peer certificate");
    exchange(ssl, server);
    printf("verified TLS 1.2 %s and data with status_request_v2 ocsp_multi\n",
           server ? "stapling" : "chain OCSP responses");
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    close(fd);
    return 0;
}
