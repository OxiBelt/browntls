/* Bounded TLS 1.2 exchanges with GnuTLS on the isolated Docker test
 * network, not a service. No browntls code is linked here.
 *
 *   gnutls-supplemental server|client HOST PORT user-mapping|authz
 *
 * GnuTLS implements the SupplementalData handshake message (RFC 4680) and
 * lets an application register hello extensions and supplemental data
 * types, but no data type of its own: this program writes and parses the
 * RFC 4681 and RFC 5878 structures itself, from the RFC text alone.
 *
 * `user-mapping` (RFC 4681): the client offers user_mapping (6) with
 * upn_domain_hint (64) and sends the hint alice@example.test,example.test
 * in a user_mapping_data (0) entry; the server answers the extension,
 * requires a client certificate and prints the hint it received.
 *
 * `authz` (RFC 5878): the client offers client_authz (7) with
 * saml_assertion and server_authz (8) with x509_attr_cert_url and
 * saml_assertion_url, sends the SAML assertion <gnutls-client-assertion/>
 * and expects the server's saml_assertion_url entry. The server takes
 * x509_attr_cert from clients, provides x509_attr_cert_url
 * https://authz.test/attr-cert, and prints the client's object. A URL entry
 * carries the SHA-256 of the URL text as its hash, which the receiving side
 * checks (nothing is fetched).
 *
 * Both sides use /pki/ecdsa-p256 and verify the peer's chain (the client
 * the name HOST). The client sends the request line and expects the
 * reversed line; the server answers the line it reads reversed. Each side
 * then sends close_notify. The success line names what was verified.
 */
#define _POSIX_C_SOURCE 200809L
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>

#define PKI "/pki/ecdsa-p256"
#define USER_MAPPING_EXT 6
#define CLIENT_AUTHZ_EXT 7
#define SERVER_AUTHZ_EXT 8
#define UPN_DOMAIN_HINT 64
#define USER_MAPPING_DATA 0
#define AUTHZ_DATA 16386
#define X509_ATTR_CERT 0
#define SAML_ASSERTION 1
#define X509_ATTR_CERT_URL 2
#define SAML_ASSERTION_URL 3
#define HASH_SHA256 4

static const char request[] = "hello from browntls";
static const char reply[] = "sltnworb morf olleh";
static const char hint_upn[] = "alice@example.test";
static const char hint_domain[] = "example.test";
static const char client_assertion[] = "<gnutls-client-assertion/>";
static const char server_url[] = "https://authz.test/attr-cert";
static const char *format_names[] = {"x509_attr_cert", "saml_assertion", "x509_attr_cert_url",
                                     "saml_assertion_url"};

static int is_server;
/* What the hello extensions agreed on. */
static int user_mapping_agreed;
static unsigned char client_authz_agreed[4], server_authz_agreed[4];
static size_t client_authz_count, server_authz_count;
/* What arrived in SupplementalData, for the success line. */
static char received[1024];

static void fail(const char *stage)
{
    fprintf(stderr, "%s\n", stage);
    exit(1);
}

static void check(int result, const char *stage)
{
    if (result >= 0)
        return;
    fprintf(stderr, "%s: GnuTLS error %d %s\n", stage, result, gnutls_strerror(result));
    exit(1);
}

static unsigned read16(const unsigned char *p)
{
    return (unsigned)p[0] << 8 | p[1];
}

static int append16(gnutls_buffer_t buf, size_t value)
{
    unsigned char b[2] = {(unsigned char)(value >> 8), (unsigned char)value};
    return gnutls_buffer_append_data(buf, b, 2);
}

/* A format list (`authz_format_list<1..2^8-1>` or `user_mapping_types`). */
static int parse_list(const unsigned char *data, size_t len, unsigned char *out, size_t *count)
{
    if (len < 2 || data[0] != len - 1 || data[0] > 4)
        return GNUTLS_E_RECEIVED_ILLEGAL_EXTENSION;
    memcpy(out, data + 1, data[0]);
    *count = data[0];
    return 0;
}

static int contains(const unsigned char *list, size_t count, unsigned char value)
{
    return memchr(list, value, count) != NULL;
}

static int append_list(gnutls_buffer_t buf, const unsigned char *list, size_t count)
{
    unsigned char n = (unsigned char)count;
    if (count == 0)
        return 0; /* no extension */
    int ret = gnutls_buffer_append_data(buf, &n, 1);
    if (ret >= 0)
        ret = gnutls_buffer_append_data(buf, list, count);
    return ret < 0 ? ret : (int)count + 1;
}

/* ------------------------------------------------------------ user_mapping */

static int user_mapping_recv(gnutls_session_t session, const unsigned char *data, size_t len)
{
    unsigned char types[4];
    size_t count;
    int ret = parse_list(data, len, types, &count);
    if (ret < 0)
        return ret;
    if (!contains(types, count, UPN_DOMAIN_HINT))
        return is_server ? 0 : GNUTLS_E_RECEIVED_ILLEGAL_EXTENSION;
    if (!is_server && count != 1) /* RFC 4681 §2: exactly one type back */
        return GNUTLS_E_RECEIVED_ILLEGAL_EXTENSION;
    user_mapping_agreed = 1;
    if (is_server)
        gnutls_supplemental_recv(session, 1);
    else
        gnutls_supplemental_send(session, 1);
    return 0;
}

static int user_mapping_send(gnutls_session_t session, gnutls_buffer_t buf)
{
    (void)session;
    unsigned char type = UPN_DOMAIN_HINT;
    if (is_server && !user_mapping_agreed)
        return 0;
    return append_list(buf, &type, 1);
}

/* UserMappingDataList with one upn_domain_hint UserMappingData. */
static int user_mapping_data_send(gnutls_session_t session, gnutls_buffer_t buf)
{
    (void)session;
    size_t upn = strlen(hint_upn), domain = strlen(hint_domain);
    size_t hint = 2 + upn + 2 + domain;
    unsigned char type = UPN_DOMAIN_HINT;
    int ret = append16(buf, 1 + 2 + hint);
    if (ret >= 0)
        ret = gnutls_buffer_append_data(buf, &type, 1);
    if (ret >= 0)
        ret = append16(buf, hint);
    if (ret >= 0)
        ret = append16(buf, upn);
    if (ret >= 0)
        ret = gnutls_buffer_append_data(buf, hint_upn, upn);
    if (ret >= 0)
        ret = append16(buf, domain);
    if (ret >= 0)
        ret = gnutls_buffer_append_data(buf, hint_domain, domain);
    return ret < 0 ? ret : 0;
}

static int user_mapping_data_recv(gnutls_session_t session, const unsigned char *data,
                                  size_t len)
{
    (void)session;
    if (!is_server || !user_mapping_agreed || len < 2 || read16(data) != len - 2)
        return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
    size_t at = 2, hints = 0;
    while (at < len) {
        if (len - at < 3)
            return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
        unsigned type = data[at];
        size_t body = read16(data + at + 1);
        at += 3;
        if (len - at < body)
            return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
        if (type == UPN_DOMAIN_HINT) {
            const unsigned char *p = data + at;
            if (body < 2 || read16(p) > body - 2)
                return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
            size_t upn = read16(p);
            if (body - 2 - upn < 2 || read16(p + 2 + upn) != body - 4 - upn)
                return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
            size_t domain = read16(p + 2 + upn);
            if (upn + domain + 64 > sizeof(received))
                return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
            snprintf(received, sizeof(received), "upn_domain_hint %.*s,%.*s", (int)upn,
                     (const char *)p + 2, (int)domain, (const char *)p + 4 + upn);
            hints++;
        }
        at += body;
    }
    return hints == 1 ? 0 : GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
}

/* ------------------------------------------------------------------- authz */

/* What each side provides and accepts. */
static const unsigned char client_provides[] = {SAML_ASSERTION};
static const unsigned char client_accepts[] = {X509_ATTR_CERT_URL, SAML_ASSERTION_URL};
static const unsigned char server_provides[] = {X509_ATTR_CERT_URL};
static const unsigned char server_accepts[] = {X509_ATTR_CERT};

/* A server keeps the offered formats it takes (client_authz) or provides
 * (server_authz); a client checks that the answer is a subset of its
 * offer. */
static int authz_recv(int client_authz, const unsigned char *data, size_t len)
{
    unsigned char list[4];
    size_t count;
    int ret = parse_list(data, len, list, &count);
    if (ret < 0)
        return ret;
    const unsigned char *mine;
    size_t mine_count;
    if (is_server) {
        mine = client_authz ? server_accepts : server_provides;
        mine_count = client_authz ? sizeof(server_accepts) : sizeof(server_provides);
    } else {
        mine = client_authz ? client_provides : client_accepts;
        mine_count = client_authz ? sizeof(client_provides) : sizeof(client_accepts);
    }
    unsigned char *agreed = client_authz ? client_authz_agreed : server_authz_agreed;
    size_t *agreed_count = client_authz ? &client_authz_count : &server_authz_count;
    *agreed_count = 0;
    for (size_t i = 0; i < count; ++i) {
        if (contains(mine, mine_count, list[i]))
            agreed[(*agreed_count)++] = list[i];
        else if (!is_server)
            return GNUTLS_E_RECEIVED_ILLEGAL_EXTENSION;
    }
    return 0;
}

static int client_authz_recv(gnutls_session_t session, const unsigned char *data, size_t len)
{
    int ret = authz_recv(1, data, len);
    if (ret >= 0 && client_authz_count > 0) {
        if (is_server)
            gnutls_supplemental_recv(session, 1);
        else
            gnutls_supplemental_send(session, 1);
    }
    return ret;
}

static int server_authz_recv(gnutls_session_t session, const unsigned char *data, size_t len)
{
    int ret = authz_recv(0, data, len);
    if (ret >= 0 && server_authz_count > 0) {
        if (is_server)
            gnutls_supplemental_send(session, 1);
        else
            gnutls_supplemental_recv(session, 1);
    }
    return ret;
}

static int client_authz_send(gnutls_session_t session, gnutls_buffer_t buf)
{
    (void)session;
    if (is_server)
        return append_list(buf, client_authz_agreed, client_authz_count);
    return append_list(buf, client_provides, sizeof(client_provides));
}

static int server_authz_send(gnutls_session_t session, gnutls_buffer_t buf)
{
    (void)session;
    if (is_server)
        return append_list(buf, server_authz_agreed, server_authz_count);
    return append_list(buf, client_accepts, sizeof(client_accepts));
}

/* AuthorizationData with one entry: the client's SAML assertion or the
 * server's attribute certificate URL. */
static int authz_data_send(gnutls_session_t session, gnutls_buffer_t buf)
{
    (void)session;
    unsigned char format = is_server ? X509_ATTR_CERT_URL : SAML_ASSERTION;
    const char *body = is_server ? server_url : client_assertion;
    size_t body_len = strlen(body);
    size_t entry = 1 + 2 + body_len + (is_server ? 1 + 32 : 0);
    int ret = append16(buf, entry);
    if (ret >= 0)
        ret = gnutls_buffer_append_data(buf, &format, 1);
    if (ret >= 0)
        ret = append16(buf, body_len);
    if (ret >= 0)
        ret = gnutls_buffer_append_data(buf, body, body_len);
    if (ret >= 0 && is_server) {
        unsigned char alg = HASH_SHA256, hash[32];
        ret = gnutls_hash_fast(GNUTLS_DIG_SHA256, body, body_len, hash);
        if (ret >= 0)
            ret = gnutls_buffer_append_data(buf, &alg, 1);
        if (ret >= 0)
            ret = gnutls_buffer_append_data(buf, hash, sizeof(hash));
    }
    return ret < 0 ? ret : 0;
}

/* Each entry must be of an agreed format; a URL entry's hash must be the
 * SHA-256 of its URL text. */
static int authz_data_recv(gnutls_session_t session, const unsigned char *data, size_t len)
{
    (void)session;
    const unsigned char *agreed = is_server ? client_authz_agreed : server_authz_agreed;
    size_t agreed_count = is_server ? client_authz_count : server_authz_count;
    if (agreed_count == 0 || len < 2 || read16(data) != len - 2)
        return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
    size_t at = 2, used = 0;
    while (at < len) {
        if (len - at < 3)
            return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
        unsigned format = data[at];
        size_t body = read16(data + at + 1);
        at += 3;
        if (!contains(agreed, agreed_count, (unsigned char)format) || body == 0 ||
            len - at < body)
            return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
        const char *text = (const char *)data + at;
        at += body;
        int url = format == X509_ATTR_CERT_URL || format == SAML_ASSERTION_URL;
        if (url) {
            unsigned char hash[32];
            if (len - at < 1 + sizeof(hash) || data[at] != HASH_SHA256)
                return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
            if (gnutls_hash_fast(GNUTLS_DIG_SHA256, text, body, hash) < 0 ||
                memcmp(hash, data + at + 1, sizeof(hash)) != 0)
                return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
            at += 1 + sizeof(hash);
        }
        if (body > 200)
            return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
        used += snprintf(received + used, sizeof(received) - used, "%s%s %.*s%s",
                         used ? "; " : "", format_names[format], (int)body, text,
                         url ? " (SHA-256 checked)" : "");
        if (used >= sizeof(received))
            return GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER;
    }
    return 0;
}

/* ------------------------------------------------------------------ driver */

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

static void ext_register(gnutls_session_t session, const char *name, int type,
                         gnutls_ext_recv_func recv, gnutls_ext_send_func send)
{
    check(gnutls_session_ext_register(session, name, type, GNUTLS_EXT_TLS, recv, send, NULL,
                                      NULL, NULL,
                                      GNUTLS_EXT_FLAG_CLIENT_HELLO |
                                          GNUTLS_EXT_FLAG_TLS12_SERVER_HELLO |
                                          GNUTLS_EXT_FLAG_TLS),
          name);
}

int main(int argc, char **argv)
{
    if (argc != 5 || (strcmp(argv[1], "server") && strcmp(argv[1], "client")))
        fail("usage: gnutls-supplemental server|client HOST PORT user-mapping|authz");
    alarm(60);
    is_server = strcmp(argv[1], "server") == 0;
    int user_mapping = strcmp(argv[4], "user-mapping") == 0;
    if (!user_mapping && strcmp(argv[4], "authz") != 0)
        fail("unknown mode");

    check(gnutls_global_init(), "initialise GnuTLS");
    gnutls_certificate_credentials_t creds;
    check(gnutls_certificate_allocate_credentials(&creds), "allocate credentials");
    check(gnutls_certificate_set_x509_trust_file(creds, PKI "/ca.pem", GNUTLS_X509_FMT_PEM),
          "load the trusted CA");
    check(gnutls_certificate_set_x509_key_file(
              creds, is_server ? PKI "/server.pem" : PKI "/client.pem",
              is_server ? PKI "/server.key" : PKI "/client.key", GNUTLS_X509_FMT_PEM),
          "load own certificate");

    gnutls_session_t session;
    check(gnutls_init(&session, is_server ? GNUTLS_SERVER : GNUTLS_CLIENT), "create session");
    check(gnutls_priority_set_direct(session, "NORMAL:-VERS-ALL:+VERS-TLS1.2", NULL),
          "select TLS 1.2");
    check(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, creds), "set credentials");
    if (is_server) {
        gnutls_certificate_server_set_request(session, GNUTLS_CERT_REQUIRE);
        gnutls_session_set_verify_cert(session, NULL, 0);
    } else {
        check(gnutls_server_name_set(session, GNUTLS_NAME_DNS, argv[2], strlen(argv[2])),
              "set server name");
        gnutls_session_set_verify_cert(session, argv[2], 0);
    }
    if (user_mapping) {
        ext_register(session, "user_mapping", USER_MAPPING_EXT, user_mapping_recv,
                     user_mapping_send);
        check(gnutls_session_supplemental_register(
                  session, "user_mapping_data", USER_MAPPING_DATA,
                  user_mapping_data_recv, user_mapping_data_send, 0),
              "register user_mapping_data");
    } else {
        ext_register(session, "client_authz", CLIENT_AUTHZ_EXT, client_authz_recv,
                     client_authz_send);
        ext_register(session, "server_authz", SERVER_AUTHZ_EXT, server_authz_recv,
                     server_authz_send);
        check(gnutls_session_supplemental_register(session, "authz_data", AUTHZ_DATA,
                                                   authz_data_recv, authz_data_send, 0),
              "register authz_data");
    }

    int fd = tcp_socket(is_server, argv[2], argv[3]);
    gnutls_transport_set_int(session, fd);
    int ret;
    do {
        ret = gnutls_handshake(session);
    } while (ret < 0 && !gnutls_error_is_fatal(ret));
    check(ret, "TLS handshake");
    if (gnutls_protocol_get_version(session) != GNUTLS_TLS1_2)
        fail("expected TLS 1.2");
    if (gnutls_certificate_type_get2(session, GNUTLS_CTYPE_PEERS) != GNUTLS_CRT_X509)
        fail("expected an X.509 peer certificate");
    unsigned int chain = 0;
    if (gnutls_certificate_get_peers(session, &chain) == NULL || chain == 0)
        fail("no peer certificate");
    const char *suite = gnutls_ciphersuite_get(session);

    char line[256];
    if (is_server) {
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

    if (user_mapping && is_server) {
        if (!user_mapping_agreed || received[0] == '\0')
            fail("no user mapping hint received");
        printf("verified TLSv1.2 %s, user_mapping %s received, client certificate verified\n",
               suite, received);
    } else if (user_mapping) {
        if (!user_mapping_agreed)
            fail("user_mapping not acknowledged");
        printf("verified TLSv1.2 %s, user_mapping acknowledged, upn_domain_hint %s,%s sent\n",
               suite, hint_upn, hint_domain);
    } else {
        if (client_authz_count == 0 || server_authz_count == 0 || received[0] == '\0')
            fail("authorization data not agreed both ways or not received");
        printf("verified TLSv1.2 %s, sent %s, received %s\n", suite,
               is_server ? "x509_attr_cert_url" : "saml_assertion", received);
    }
    fflush(stdout);
    close(fd);
    gnutls_deinit(session);
    gnutls_certificate_free_credentials(creds);
    gnutls_global_deinit();
    return 0;
}
