/* Bounded TLS exchanges with Botan on the isolated Docker test network,
 * not a service. No browntls code is linked here.
 *
 *   botan-tls server|client HOST PORT tls12-psk CIPHER
 *   botan-tls server|client HOST PORT psk-import CIPHER CONTEXT
 *
 * `tls12-psk`: TLS 1.2 with the ECDHE_PSK key exchange of RFC 5489 and
 * RFC 8442 and the Botan cipher CIPHER alone (AES-128/GCM, AES-256/GCM,
 * AES-128/CCM or AES-128/CCM(8)), on secp256r1, with the run's key
 * /pki/tls12-psk.bin and identity browntls-e2e-tls12-psk, without
 * certificates.
 *
 * `psk-import`: TLS 1.3 with an external PSK used only through the
 * importer of RFC 9258: the key /pki/tls12-psk.bin, SHA-256 as its hash,
 * identity browntls-e2e-rfc9258 and the importer context CONTEXT, with
 * the TLS 1.3 cipher CIPHER alone (AES-128/GCM or AES-256/GCM), so the
 * imported key's target KDF is that suite's hash: a SHA-384 suite imports
 * the SHA-256 key for HKDF_SHA384. Each side holds only that imported key,
 * and checks that the identity used decodes to an ImportedIdentity naming
 * this key, this context, TLS 1.3 and the suite's hash. psk_dhe_ke with
 * X25519; no certificates.
 *
 * The client sends the request line and expects the reversed line; the
 * server answers the line it reads reversed. Each side then sends
 * close_notify. The success line names what was verified.
 */
#include <botan/auto_rng.h>
#include <botan/hex.h>
#include <botan/tls_callbacks.h>
#include <botan/tls_client.h>
#include <botan/tls_policy.h>
#include <botan/tls_psk_13.h>
#include <botan/tls_server.h>
#include <botan/tls_session_manager_noop.h>

#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

const std::string request = "hello from browntls";
const std::string reply(request.rbegin(), request.rend());
const std::string tls12_identity = "browntls-e2e-tls12-psk";
const std::string import_identity = "browntls-e2e-rfc9258";

[[noreturn]] void fail(const std::string& stage) {
   std::fprintf(stderr, "%s\n", stage.c_str());
   std::exit(1);
}

std::vector<uint8_t> read_key() {
   std::ifstream file("/pki/tls12-psk.bin", std::ios::binary);
   std::vector<uint8_t> key((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
   if(key.empty()) {
      fail("read /pki/tls12-psk.bin");
   }
   return key;
}

// The hash of the TLS 1.3 suite with `cipher`.
std::string target_hash(const std::string& cipher) {
   return cipher == "AES-256/GCM" ? "SHA-384" : "SHA-256";
}

struct Mode {
      bool server;
      bool import;
      std::string cipher;
      std::string context;  // psk-import only
};

class Credentials final : public Botan::Credentials_Manager {
   public:
      Credentials(const Mode& mode, std::vector<uint8_t> key) : m_mode(mode), m_key(std::move(key)) {}

      std::string psk_identity(const std::string&, const std::string&, const std::string&) override {
         return tls12_identity;
      }

      std::vector<Botan::TLS::ExternalPSK> find_preshared_keys(std::string_view,
                                                               Botan::TLS::Connection_Side,
                                                               const std::vector<std::string>& identities,
                                                               const std::optional<std::string>& prf) override {
         std::vector<Botan::TLS::ExternalPSK> keys;
         auto wanted = [&](const std::string& identity, const std::string& hash) {
            const bool named =
               identities.empty() || std::find(identities.begin(), identities.end(), identity) != identities.end();
            return named && (!prf || *prf == hash);
         };
         if(!m_mode.import) {
            if(wanted(tls12_identity, "SHA-256")) {
               keys.emplace_back(
                  tls12_identity, "SHA-256", Botan::secure_vector<uint8_t>(m_key.begin(), m_key.end()));
            }
            return keys;
         }
         const std::vector<uint8_t> id(import_identity.begin(), import_identity.end());
         const std::vector<uint8_t> context(m_mode.context.begin(), m_mode.context.end());
         const Botan::TLS::PSKImporter importer(m_key, id, context, "SHA-256");
         const std::string hash = target_hash(m_mode.cipher);
         auto psk = importer.derive_imported_psk(Botan::TLS::Protocol_Version::TLS_V13, hash);
         if(!psk.is_imported()) {
            fail("Botan derived a PSK not marked imported");
         }
         if(wanted(psk.identity(), hash)) {
            keys.push_back(std::move(psk));
         }
         return keys;
      }

   private:
      const Mode& m_mode;
      std::vector<uint8_t> m_key;
};

class Callbacks final : public Botan::TLS::Callbacks {
   public:
      explicit Callbacks(int fd) : m_fd(fd) {}

      void tls_emit_data(std::span<const uint8_t> data) override {
         while(!data.empty()) {
            const ssize_t sent = ::send(m_fd, data.data(), data.size(), MSG_NOSIGNAL);
            if(sent <= 0) {
               fail("write to the TCP socket");
            }
            data = data.subspan(static_cast<size_t>(sent));
         }
      }

      void tls_record_received(uint64_t, std::span<const uint8_t> data) override {
         received.append(data.begin(), data.end());
      }

      void tls_alert(Botan::TLS::Alert alert) override {
         if(alert.type() == Botan::TLS::Alert::CloseNotify) {
            closed = true;
         } else {
            fail("received alert " + alert.type_string());
         }
      }

      void tls_session_established(const Botan::TLS::Session_Summary& summary) override {
         version = summary.version().to_string();
         suite = summary.ciphersuite().to_string();
         prf = summary.prf_algo();
         kex = summary.kex_algo();
         group = summary.kex_parameters().value_or("");
         psk_identity = summary.external_psk_identity();
         resumed = summary.was_resumption();
      }

      std::string received;
      bool closed = false;
      std::string version, suite, prf, kex, group;
      std::optional<std::string> psk_identity;
      bool resumed = false;

   private:
      int m_fd;
};

int tcp_socket(bool server, const char* host, const char* port) {
   addrinfo hints{};
   hints.ai_family = AF_INET;
   hints.ai_socktype = SOCK_STREAM;
   hints.ai_flags = server ? AI_PASSIVE : 0;
   addrinfo* addresses = nullptr;
   if(getaddrinfo(server ? nullptr : host, port, &hints, &addresses) != 0) {
      fail("cannot resolve TLS endpoint");
   }
   int fd = socket(addresses->ai_family, addresses->ai_socktype, 0);
   if(fd < 0) {
      fail("cannot open TCP socket");
   }
   if(server) {
      int on = 1;
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
      if(bind(fd, addresses->ai_addr, addresses->ai_addrlen) != 0 || listen(fd, 1) != 0) {
         fail("cannot listen on TCP socket");
      }
      std::puts("listening");
      std::fflush(stdout);
      const int conn = accept(fd, nullptr, nullptr);
      if(conn < 0) {
         fail("cannot accept TLS client");
      }
      close(fd);
      fd = conn;
   } else {
      int connected = -1;
      // The browntls server may still be starting.
      for(int attempt = 0; attempt < 100 && connected != 0; ++attempt) {
         connected = connect(fd, addresses->ai_addr, addresses->ai_addrlen);
         if(connected != 0) {
            close(fd);
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            fd = socket(addresses->ai_family, addresses->ai_socktype, 0);
         }
      }
      if(connected != 0) {
         fail("cannot connect to TLS server");
      }
   }
   freeaddrinfo(addresses);
   return fd;
}

std::string policy_text(const Mode& mode) {
   if(mode.import) {
      return "allow_tls12 = false\nallow_tls13 = true\nallow_dtls12 = false\nallow_dtls13 = false\n"
             "ciphers = " +
             mode.cipher +
             "\nmacs = AEAD\n"
             "key_exchange_methods = ECDH\nkey_exchange_groups = x25519\n"
             "key_exchange_groups_to_offer = x25519\n"
             "session_ticket_lifetime = 0\nnew_session_tickets_upon_handshake_success = 0\n";
   }
   return "allow_tls12 = true\nallow_tls13 = false\nallow_dtls12 = false\nallow_dtls13 = false\n"
          "ciphers = " +
          mode.cipher +
          "\nmacs = AEAD\nkey_exchange_methods = ECDHE_PSK\n"
          "key_exchange_groups = secp256r1\nkey_exchange_groups_to_offer = secp256r1\n"
          "session_ticket_lifetime = 0\n";
}

// Reads until `done` holds; the peer closing first is a failure.
template <typename Channel, typename Done>
void pump(int fd, Channel& channel, const Callbacks& callbacks, Done done, const char* stage) {
   std::vector<uint8_t> buffer(16 * 1024);
   while(!done()) {
      if(callbacks.closed) {
         fail(std::string(stage) + ": peer closed first");
      }
      const ssize_t got = ::recv(fd, buffer.data(), buffer.size(), 0);
      if(got <= 0) {
         fail(std::string(stage) + ": connection closed");
      }
      try {
         channel.received_data(std::span(buffer.data(), static_cast<size_t>(got)));
      } catch(const std::exception& error) {
         fail(std::string(stage) + ": Botan error: " + error.what());
      }
   }
}

// Decodes the RFC 9258 §5.1 ImportedIdentity the client used.
std::string describe_imported(const std::string& identity, const std::string& context, const std::string& prf) {
   const auto* p = reinterpret_cast<const uint8_t*>(identity.data());
   const size_t n = identity.size();
   auto u16 = [&](size_t at) { return static_cast<size_t>(p[at] << 8 | p[at + 1]); };
   if(n < 2) {
      fail("imported identity too short");
   }
   const size_t id_len = u16(0);
   if(n < 2 + id_len + 2) {
      fail("imported identity too short");
   }
   const std::string external(identity, 2, id_len);
   const size_t ctx_len = u16(2 + id_len);
   if(n != 2 + id_len + 2 + ctx_len + 4) {
      fail("imported identity has the wrong length");
   }
   const std::string ctx(identity, 4 + id_len, ctx_len);
   const size_t protocol = u16(4 + id_len + ctx_len);
   const size_t kdf = u16(6 + id_len + ctx_len);
   const size_t want_kdf = prf == "SHA-384" ? 2 : 1;
   if(external != import_identity || ctx != context || protocol != 0x0304 || kdf != want_kdf) {
      fail("imported identity names another key, context, protocol or KDF");
   }
   return "imported identity " + external + " context " + ctx + " target_protocol 0x0304 target_kdf " +
          (kdf == 1 ? "HKDF_SHA256" : "HKDF_SHA384");
}

}  // namespace

int main(int argc, char** argv) {
   if(argc < 6 || (std::string(argv[1]) != "server" && std::string(argv[1]) != "client")) {
      fail("usage: botan-tls server|client HOST PORT tls12-psk CIPHER | psk-import CIPHER CONTEXT");
   }
   alarm(60);
   const std::string kind = argv[4];
   if(!(kind == "tls12-psk" && argc == 6) && !(kind == "psk-import" && argc == 7)) {
      fail("unknown mode or arguments");
   }
   const Mode mode{std::string(argv[1]) == "server", kind == "psk-import", argv[5], argc == 7 ? argv[6] : ""};

   auto rng = std::make_shared<Botan::AutoSeeded_RNG>();
   auto sessions = std::make_shared<Botan::TLS::Session_Manager_Noop>();
   auto creds = std::make_shared<Credentials>(mode, read_key());
   auto policy = std::make_shared<Botan::TLS::Text_Policy>(policy_text(mode));
   const int fd = tcp_socket(mode.server, argv[2], argv[3]);
   auto callbacks = std::make_shared<Callbacks>(fd);

   try {
      if(mode.server) {
         Botan::TLS::Server server(callbacks, sessions, creds, policy, rng);
         pump(fd, server, *callbacks, [&] { return callbacks->received.find('\n') != std::string::npos; },
              "TLS handshake and request");
         std::string line = callbacks->received.substr(0, callbacks->received.find('\n'));
         std::reverse(line.begin(), line.end());
         server.send(line + "\n");
         if(line != reply) {
            fail("unexpected request");
         }
         server.close();
      } else {
         const auto version = mode.import ? Botan::TLS::Protocol_Version::TLS_V13
                                          : Botan::TLS::Protocol_Version::TLS_V12;
         Botan::TLS::Client client(
            callbacks, sessions, creds, policy, rng, Botan::TLS::Server_Information(argv[2], 0), version);
         pump(fd, client, *callbacks, [&] { return client.is_active(); }, "TLS handshake");
         client.send(request + "\n");
         pump(fd, client, *callbacks, [&] { return callbacks->received.find('\n') != std::string::npos; },
              "reply");
         if(callbacks->received.substr(0, callbacks->received.find('\n')) != reply) {
            fail("unexpected reply");
         }
         client.close();
      }
   } catch(const std::exception& error) {
      fail(std::string("Botan error: ") + error.what());
   }

   if(callbacks->resumed || !callbacks->psk_identity) {
      fail("no external PSK handshake");
   }
   if(mode.import) {
      if(callbacks->version != "TLS v1.3" || callbacks->group != "x25519") {
         fail("expected TLS 1.3 with x25519, got " + callbacks->version + " " + callbacks->group);
      }
      std::printf("verified TLSv1.3 %s, %s\n", callbacks->suite.c_str(),
                  describe_imported(*callbacks->psk_identity, mode.context, callbacks->prf).c_str());
   } else {
      // Botan names no group for TLS 1.2; the policy offers secp256r1 alone.
      if(callbacks->version != "TLS v1.2" || callbacks->kex != "ECDHE_PSK") {
         fail("expected TLS 1.2 ECDHE_PSK, got " + callbacks->version + " " + callbacks->kex);
      }
      if(*callbacks->psk_identity != tls12_identity) {
         fail("unexpected PSK identity");
      }
      std::printf("verified TLSv1.2 %s, PSK identity %s\n", callbacks->suite.c_str(), tls12_identity.c_str());
   }
   std::fflush(stdout);
   close(fd);
   return 0;
}
