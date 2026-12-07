/* Bounded TLS 1.2 exchanges with GnuTLS 3.5 and OpenPGP certificates
 * (RFC 6091) on the isolated Docker test network, not a service. No
 * browntls code is linked here.
 *
 *   gnutls-openpgp server|client HOST PORT [fingerprint]
 *
 * GnuTLS 3.6 removed OpenPGP certificates; 3.5 is the last release that
 * has them. Both sides allow the OpenPGP certificate type alone, present
 * the key /pki/openpgp/gnutls.pub (secret key gnutls.sec, made by gpg) and
 * verify the peer's key against a keyring holding only the browntls
 * certificate expected in that role: /pki/openpgp/browntls-server.pgp for a
 * client, which also checks HOST against the key's user ID, and
 * browntls-client.pgp for a server, which requires a client certificate.
 * A peer that sends only its fingerprint is looked up in that keyring.
 * `fingerprint` makes a client send its own key's fingerprint
 * (subkey_cert_fingerprint) in place of the key; GnuTLS servers always
 * send the key. A handshake hook reads the key descriptor (RFC 6091 §3.3)
 * of the Certificate message each way, so the success line reports what
 * each side actually sent, not what was asked for.
 *
 * GNUTLS_PEER_DEBUG=LEVEL in the environment logs GnuTLS's debug output to
 * standard error.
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

#include <gnutls/gnutls.h>
#include <gnutls/openpgp.h>

#define DIR "/pki/openpgp"

static const char request[] = "hello from browntls";
/* RFC 6091 §3.3 key descriptors: the key itself, or its fingerprint. */
enum { KEY_SUBKEY = 2, KEY_FINGERPRINT = 3 };
static int own_descriptor = -1;
static int peer_descriptor = -1;
static const char reply[] = "sltnworb morf olleh";

static void fail(const char *stage)
{
    fprintf(stderr, "%s\n", stage);
    exit(1);
}

static void log_line(int level, const char *text)
{
    fprintf(stderr, "gnutls<%d>: %s", level, text);
}

static void check(int result, const char *stage)
{
    if (result >= 0)
        return;
    fprintf(stderr, "%s: GnuTLS error %d %s\n", stage, result, gnutls_strerror(result));
    exit(1);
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

/* Records the key descriptor of each Certificate message: the byte after
 * its outer 24-bit length. */
static int certificate_hook(gnutls_session_t session, unsigned int htype, unsigned post,
                            unsigned int incoming, const gnutls_datum_t *msg)
{
    (void)session;
    (void)htype;
    if (post == GNUTLS_HOOK_POST && msg->size > 3)
        *(incoming ? &peer_descriptor : &own_descriptor) = msg->data[3];
    return 0;
}

static const char *sent_as(int descriptor)
{
    switch (descriptor) {
    case KEY_SUBKEY:
        return "in full";
    case KEY_FINGERPRINT:
        return "as its fingerprint";
    default:
        fail("unknown or missing OpenPGP key descriptor");
        return NULL;
    }
}

static void read_line(gnutls_session_t session, char *line, size_t size)
{
    size_t len = 0;
    while (len + 1 < size) {
        ssize_t n = gnutls_record_recv(session, line + len, 1);
        if (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED)
            continue;
        check((int)n, "read");
        if (n == 0)
            fail("connection closed before a line");
        if (line[len] == '\n') {
            line[len] = '\0';
            return;
        }
        len++;
    }
    fail("line too long");
}

static void write_line(gnutls_session_t session, const char *text)
{
    char line[256];
    int len = snprintf(line, sizeof(line), "%s\n", text);
    check((int)gnutls_record_send(session, line, (size_t)len), "write");
}

int main(int argc, char **argv)
{
    if (argc < 4 || argc > 5 || (strcmp(argv[1], "server") && strcmp(argv[1], "client")))
        fail("usage: gnutls-openpgp server|client HOST PORT [fingerprint]");
    alarm(60);
    int server = strcmp(argv[1], "server") == 0;
    int fingerprint = argc == 5;
    if (fingerprint && (server || strcmp(argv[4], "fingerprint") != 0))
        fail("only a client sends its fingerprint");

    check(gnutls_global_init(), "initialise GnuTLS");
    /* GnuTLS's own debug log on standard error, for a failing run. */
    const char *debug = getenv("GNUTLS_PEER_DEBUG");
    if (debug != NULL) {
        gnutls_global_set_log_function(log_line);
        gnutls_global_set_log_level(atoi(debug));
    }
    gnutls_certificate_credentials_t creds;
    check(gnutls_certificate_allocate_credentials(&creds), "allocate credentials");
    check(gnutls_certificate_set_openpgp_key_file(creds, DIR "/gnutls.pub", DIR "/gnutls.sec",
                                                  GNUTLS_OPENPGP_FMT_RAW),
          "load own OpenPGP key");
    check(gnutls_certificate_set_openpgp_keyring_file(
              creds, server ? DIR "/browntls-client.pgp" : DIR "/browntls-server.pgp",
              GNUTLS_OPENPGP_FMT_RAW),
          "load the keyring");

    gnutls_session_t session;
    check(gnutls_init(&session, server ? GNUTLS_SERVER : GNUTLS_CLIENT), "create session");
    check(gnutls_priority_set_direct(
              session, "NORMAL:-VERS-ALL:+VERS-TLS1.2:-CTYPE-ALL:+CTYPE-OPENPGP", NULL),
          "select TLS 1.2 and OpenPGP");
    check(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, creds), "set credentials");
    gnutls_handshake_set_hook_function(session, GNUTLS_HANDSHAKE_CERTIFICATE_PKT,
                                       GNUTLS_HOOK_POST, certificate_hook);
    if (server) {
        gnutls_certificate_server_set_request(session, GNUTLS_CERT_REQUIRE);
        gnutls_session_set_verify_cert(session, NULL, 0);
    } else {
        check(gnutls_server_name_set(session, GNUTLS_NAME_DNS, argv[2], strlen(argv[2])),
              "set server name");
        gnutls_session_set_verify_cert(session, argv[2], 0);
        if (fingerprint)
            gnutls_openpgp_send_cert(session, GNUTLS_OPENPGP_CERT_FINGERPRINT);
    }

    int fd = tcp_socket(server, argv[2], argv[3]);
    gnutls_transport_set_int(session, fd);
    int ret;
    do {
        ret = gnutls_handshake(session);
    } while (ret < 0 && !gnutls_error_is_fatal(ret));
    check(ret, "TLS handshake");
    if (gnutls_protocol_get_version(session) != GNUTLS_TLS1_2)
        fail("expected TLS 1.2");
    if (gnutls_certificate_type_get(session) != GNUTLS_CRT_OPENPGP)
        fail("expected the OpenPGP certificate type");

    /* The handshake verified the peer already; check again, and the self
     * signature on its own, so that the success line rests on both. */
    unsigned int status = 1;
    check(gnutls_certificate_verify_peers2(session, &status), "verify peer");
    if (status != 0)
        fail("peer key not verified against the keyring");
    unsigned int count = 0;
    const gnutls_datum_t *peer = gnutls_certificate_get_peers(session, &count);
    if (peer == NULL || count != 1)
        fail("no peer OpenPGP key");
    gnutls_openpgp_crt_t crt;
    check(gnutls_openpgp_crt_init(&crt), "allocate key");
    check(gnutls_openpgp_crt_import(crt, peer, GNUTLS_OPENPGP_FMT_RAW), "import peer key");
    status = 1;
    check(gnutls_openpgp_crt_verify_self(crt, 0, &status), "verify self signature");
    if (status != 0)
        fail("peer self signature invalid");
    char name[256];
    size_t name_size = sizeof(name);
    check(gnutls_openpgp_crt_get_name(crt, 0, name, &name_size), "peer user ID");
    gnutls_openpgp_crt_deinit(crt);
    const char *suite = gnutls_cipher_suite_get_name(
        gnutls_kx_get(session), gnutls_cipher_get(session), gnutls_mac_get(session));
    if (suite == NULL)
        fail("unknown suite");

    char line[256];
    if (server) {
        read_line(session, line, sizeof(line));
        size_t len = strlen(line);
        for (size_t i = 0; i < len / 2; ++i) {
            char c = line[i];
            line[i] = line[len - 1 - i];
            line[len - 1 - i] = c;
        }
        write_line(session, line);
        if (strcmp(line, reply) != 0)
            fail("unexpected request");
    } else {
        write_line(session, request);
        read_line(session, line, sizeof(line));
        if (strcmp(line, reply) != 0)
            fail("unexpected reply");
    }
    gnutls_bye(session, GNUTLS_SHUT_RDWR);

    printf("verified TLSv1.2 %s, OpenPGP both ways, peer key %s self-signed and in the "
           "keyring%s, peer key received %s, own key sent %s\n",
           suite, name, server ? "" : ", user ID matches the server name",
           sent_as(peer_descriptor), sent_as(own_descriptor));
    fflush(stdout);
    close(fd);
    gnutls_deinit(session);
    gnutls_certificate_free_credentials(creds);
    gnutls_global_deinit();
    return 0;
}
