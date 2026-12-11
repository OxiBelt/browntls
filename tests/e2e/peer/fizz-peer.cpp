/* Bounded TLS 1.3 exchanges with Fizz on the isolated Docker test network,
 * not a service. No browntls code is linked here.
 *
 *   fizz-peer server|client HOST PORT [OPTION]...
 *
 *   --ca FILE            roots for the peer's handshake certificate and for
 *                        the chains of its exported authenticators
 *   --cert FILE --key FILE
 *                        own handshake certificate (a client's is sent
 *                        when the server asks for one)
 *   --client-auth        server: require a client certificate
 *   --request-dc SCHEME  server: put a delegated_credential extension with
 *                        SCHEME (repeatable) in the CertificateRequest
 *                        (RFC 9345 section 4.1.2) and accept the client's
 *                        delegated credential through Fizz's
 *                        DelegatedCredentialFactory
 *   --dc                 client: generate a delegated credential for
 *                        --cert/--key with Fizz's DelegatedCredentialUtils
 *                        (a fresh P-256 key, 24 hours) and send it when the
 *                        server's CertificateRequest allows it
 *   --ea MODE            an exported authenticator exchange (RFC 9261)
 *                        between the handshake and the request line
 *   --ea-cert FILE --ea-key FILE
 *                        the authenticator's identity
 *   --ea-scheme SCHEME   signature_algorithms of our authenticator
 *                        request (repeatable; Fizz's defaults otherwise)
 *   --ea-empty-context   our request has an empty
 *                        certificate_request_context (RFC 9261 section 4
 *                        allows 0 to 255 octets; otherwise a prefix and
 *                        16 random octets)
 *
 * Exported authenticator modes. Each message travels as one line of
 * lowercase hex over the TLS connection, right after the handshake:
 *   request        send a request, validate the peer's authenticator
 *                  (signature and Finished by Fizz; here the chain to
 *                  --ca, the request's context and a requested scheme)
 *   request-empty  send a request, expect a valid empty authenticator
 *   answer         answer the peer's request with --ea-cert
 *   decline        answer the peer's request with an empty authenticator
 *   corrupt        answer with --ea-cert, last Finished octet flipped
 *   wrong-scheme   answer with --ea-cert signed with the first scheme of
 *                  the certificate whatever the request allows (built
 *                  here from Fizz's own steps, as unpatched Fizz did)
 *   spontaneous    server: send an authenticator without a request
 *   receive        client: validate the server's spontaneous one (as
 *                  request, with a nonempty context and a scheme of our
 *                  ClientHello)
 *
 * The client then sends the request line and expects it reversed; the
 * server answers the line it reads reversed. Each side then closes with
 * close_notify. The success line names what was verified.
 */
#include <fizz/backend/openssl/certificate/CertUtils.h>
#include <fizz/backend/openssl/certificate/OpenSSLCertificateVerifier.h>
#include <fizz/client/AsyncFizzClient.h>
#include <fizz/client/CertManager.h>
#include <fizz/crypto/Random.h>
#include <fizz/extensions/delegatedcred/DelegatedCredentialClientCertManager.h>
#include <fizz/extensions/delegatedcred/DelegatedCredentialFactory.h>
#include <fizz/extensions/delegatedcred/DelegatedCredentialUtils.h>
#include <fizz/extensions/delegatedcred/PeerDelegatedCredential.h>
#include <fizz/extensions/delegatedcred/SelfDelegatedCredential.h>
#include <fizz/extensions/exportedauth/ExportedAuthenticator.h>
#include <fizz/extensions/exportedauth/Util.h>
#include <fizz/protocol/DefaultFactory.h>
#include <fizz/server/AsyncFizzServer.h>
#include <fizz/server/DefaultCertManager.h>
#include <fizz/util/Parse.h>
#include <folly/io/async/AsyncSocket.h>
#include <folly/io/async/EventBase.h>
#include <folly/ssl/OpenSSLCertUtils.h>

#include <netdb.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace fizz;

namespace {

const std::string kRequest = "hello from browntls";
const std::string kReply(kRequest.rbegin(), kRequest.rend());

[[noreturn]] void fail(const std::string& what) {
  std::fprintf(stderr, "fizz-peer: %s\n", what.c_str());
  std::fflush(stderr);
  std::_Exit(1);
}

void check(Status status, Error& err, const std::string& what) {
  if (status == Status::Fail) {
    fail(what + ": " + err.msg());
  }
}

std::string readFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    fail("cannot read " + path);
  }
  return std::string(
      std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::string toHex(const folly::IOBuf& buf) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  for (auto range : buf) {
    for (auto byte : range) {
      out.push_back(digits[byte >> 4]);
      out.push_back(digits[byte & 15]);
    }
  }
  return out;
}

Buf fromHex(const std::string& hex) {
  if (hex.size() % 2 != 0) {
    fail("odd-length hex line");
  }
  auto out = folly::IOBuf::create(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    auto nibble = [&](char c) -> uint8_t {
      if (c >= '0' && c <= '9') {
        return c - '0';
      }
      if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
      }
      fail("not a hex line");
    };
    out->writableTail()[0] = (nibble(hex[i]) << 4) | nibble(hex[i + 1]);
    out->append(1);
  }
  return out;
}

SignatureScheme parseScheme(const std::string& name) {
  SignatureScheme scheme;
  Error err;
  check(parse<SignatureScheme>(scheme, err, name), err, "scheme " + name);
  return scheme;
}

struct Options {
  bool server = false;
  std::string host;
  std::string port;
  std::string ca;
  std::string cert;
  std::string key;
  bool clientAuth = false;
  std::vector<SignatureScheme> requestDc;
  bool dc = false;
  std::string ea;
  std::string eaCert;
  std::string eaKey;
  std::vector<SignatureScheme> eaSchemes;
  bool eaEmptyContext = false;
};

Options parseOptions(int argc, char** argv) {
  if (argc < 4 ||
      (std::string(argv[1]) != "server" && std::string(argv[1]) != "client")) {
    fail("usage: fizz-peer server|client HOST PORT [OPTION]...");
  }
  Options o;
  o.server = std::string(argv[1]) == "server";
  o.host = argv[2];
  o.port = argv[3];
  for (int i = 4; i < argc; ++i) {
    std::string flag = argv[i];
    if (flag == "--client-auth") {
      o.clientAuth = true;
      continue;
    }
    if (flag == "--dc") {
      o.dc = true;
      continue;
    }
    if (flag == "--ea-empty-context") {
      o.eaEmptyContext = true;
      continue;
    }
    if (i + 1 >= argc) {
      fail(flag + " needs a value");
    }
    std::string value = argv[++i];
    if (flag == "--ca") {
      o.ca = value;
    } else if (flag == "--cert") {
      o.cert = value;
    } else if (flag == "--key") {
      o.key = value;
    } else if (flag == "--request-dc") {
      o.requestDc.push_back(parseScheme(value));
    } else if (flag == "--ea") {
      o.ea = value;
    } else if (flag == "--ea-cert") {
      o.eaCert = value;
    } else if (flag == "--ea-key") {
      o.eaKey = value;
    } else if (flag == "--ea-scheme") {
      o.eaSchemes.push_back(parseScheme(value));
    } else {
      fail("unknown option " + flag);
    }
  }
  return o;
}

int tcpSocket(const Options& o) {
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = o.server ? AI_PASSIVE : 0;
  addrinfo* addresses = nullptr;
  if (getaddrinfo(
          o.server ? nullptr : o.host.c_str(),
          o.port.c_str(),
          &hints,
          &addresses) != 0) {
    fail("cannot resolve TLS endpoint");
  }
  int fd = socket(addresses->ai_family, addresses->ai_socktype, 0);
  if (fd < 0) {
    fail("cannot open TCP socket");
  }
  if (o.server) {
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) != 0 ||
        listen(fd, 1) != 0) {
      fail("cannot listen on TCP socket");
    }
    std::puts("listening");
    std::fflush(stdout);
    int conn = accept(fd, nullptr, nullptr);
    if (conn < 0) {
      fail("cannot accept TLS client");
    }
    close(fd);
    fd = conn;
  } else {
    int attempt = 0;
    while (connect(fd, addresses->ai_addr, addresses->ai_addrlen) != 0) {
      if (++attempt == 50) {
        fail("cannot connect to TLS server");
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }
  freeaddrinfo(addresses);
  return fd;
}

std::shared_ptr<SelfCert> loadSelfCert(
    const std::string& certFile,
    const std::string& keyFile) {
  std::unique_ptr<SelfCert> cert;
  Error err;
  check(
      openssl::CertUtils::makeSelfCert(
          cert, err, readFile(certFile), readFile(keyFile)),
      err,
      "certificate " + certFile);
  return std::shared_ptr<SelfCert>(std::move(cert));
}

std::string commonName(X509_NAME* name) {
  char buf[256] = {0};
  X509_NAME_get_text_by_NID(name, NID_commonName, buf, sizeof(buf) - 1);
  return buf;
}

/* RFC 9261 section 7.4 leaves the chain to the application: the chain must
 * lead to --ca, for the purpose of the authenticator's sender, and a server
 * certificate must name HOST. */
std::string verifyChain(
    const Options& o,
    const std::vector<CertificateEntry>& entries) {
  std::vector<folly::ssl::X509UniquePtr> certs;
  for (const auto& entry : entries) {
    auto der = entry.cert_data->coalesce();
    auto data = der.data();
    certs.emplace_back(d2i_X509(nullptr, &data, der.size()));
    if (!certs.back()) {
      fail("authenticator certificate does not parse");
    }
  }
  folly::ssl::X509StoreUniquePtr store(X509_STORE_new());
  if (X509_STORE_load_file(store.get(), o.ca.c_str()) != 1) {
    fail("cannot load " + o.ca);
  }
  folly::ssl::X509StoreCtxUniquePtr ctx(X509_STORE_CTX_new());
  STACK_OF(X509)* chain = sk_X509_new_null();
  for (size_t i = 1; i < certs.size(); ++i) {
    sk_X509_push(chain, certs[i].get());
  }
  X509_STORE_CTX_init(ctx.get(), store.get(), certs[0].get(), chain);
  // A server's authenticator proves a server identity, a client's a client
  // identity.
  X509_STORE_CTX_set_purpose(
      ctx.get(), o.server ? X509_PURPOSE_SSL_CLIENT : X509_PURPOSE_SSL_SERVER);
  int ok = X509_verify_cert(ctx.get());
  int error = X509_STORE_CTX_get_error(ctx.get());
  sk_X509_free(chain);
  if (ok != 1) {
    fail(
        std::string("authenticator chain: ") +
        X509_verify_cert_error_string(error));
  }
  std::string out = std::to_string(entries.size()) + " certificate" +
      (entries.size() == 1 ? "" : "s") + ", end entity " +
      commonName(X509_get_subject_name(certs[0].get())) + " issued by " +
      commonName(X509_get_issuer_name(certs[0].get()));
  if (!o.server) {
    if (X509_check_host(certs[0].get(), o.host.c_str(), o.host.size(), 0,
                        nullptr) != 1) {
      fail("authenticator certificate does not name " + o.host);
    }
    out += ", valid for " + o.host;
  }
  return out;
}

/* The exporter values of RFC 9261 section 5.1 for an authenticator that
 * the client (or the server) creates: the same calls Fizz's
 * getAuthenticator makes. */
struct AuthenticatorKeys {
  const HasherFactoryWithMetadata* hasher = nullptr;
  Buf handshakeContext;
  Buf finishedKey;
};

AuthenticatorKeys authenticatorKeys(const AsyncFizzBase& t, bool byClient) {
  AuthenticatorKeys keys;
  Error err;
  HashFunction hash;
  size_t length;
  check(getHashFunction(hash, err, *t.getCipher()), err, "hash");
  check(getHashSize(length, err, hash), err, "hash size");
  check(
      DefaultFactory().makeHasherFactory(keys.hasher, err, hash),
      err,
      "hasher");
  std::string side = byClient ? "client" : "server";
  keys.handshakeContext = t.getExportedKeyingMaterial(
      "EXPORTER-" + side + " authenticator handshake context",
      nullptr,
      length);
  keys.finishedKey = t.getExportedKeyingMaterial(
      "EXPORTER-" + side + " authenticator finished key", nullptr, length);
  return keys;
}

/* The negative case: Fizz's own construction steps with the scheme forced,
 * as unpatched Fizz signed when the request allowed no scheme of the
 * certificate. */
Buf wrongSchemeAuthenticator(
    const AsyncFizzBase& t,
    bool byClient,
    const SelfCert& cert,
    const Buf& request,
    SignatureScheme scheme) {
  Error err;
  auto keys = authenticatorKeys(t, byClient);
  Buf context;
  std::vector<Extension> extensions;
  check(
      detail::decodeAuthRequest(context, extensions, err, request),
      err,
      "request");
  CertificateMsg certificate;
  check(
      cert.getCertMessage(certificate, err, std::move(context)),
      err,
      "Certificate");
  Buf encodedCertificate;
  check(
      encodeHandshake(encodedCertificate, err, std::move(certificate)),
      err,
      "Certificate");
  auto transcript = detail::computeTranscript(
      keys.handshakeContext, request, encodedCertificate);
  Buf transcriptHash;
  check(
      detail::computeTranscriptHash(
          transcriptHash, err, keys.hasher, transcript),
      err,
      "transcript");
  Buf signature;
  check(
      cert.sign(
          signature,
          err,
          scheme,
          CertificateVerifyContext::Authenticator,
          transcriptHash->coalesce()),
      err,
      "signature");
  CertificateVerify verify;
  verify.algorithm = scheme;
  verify.signature = std::move(signature);
  Buf encodedVerify;
  check(
      encodeHandshake(encodedVerify, err, std::move(verify)),
      err,
      "CertificateVerify");
  auto finishedTranscript =
      detail::computeFinishedTranscript(transcript, encodedVerify);
  Buf finishedHash;
  check(
      detail::computeTranscriptHash(
          finishedHash, err, keys.hasher, finishedTranscript),
      err,
      "transcript");
  Buf verifyData;
  check(
      detail::getFinishedData(
          verifyData, err, keys.hasher, keys.finishedKey, finishedHash),
      err,
      "Finished");
  Finished finished;
  finished.verify_data = std::move(verifyData);
  Buf encodedFinished;
  check(
      encodeHandshake(encodedFinished, err, std::move(finished)),
      err,
      "Finished");
  return detail::computeTranscript(
      encodedCertificate, encodedVerify, encodedFinished);
}

/* The server's client certificate verifier: chains to --ca, and with
 * --request-dc the CertificateRequest carries delegated_credential. */
class ClientVerifier : public CertificateVerifier {
 public:
  ClientVerifier(
      std::shared_ptr<openssl::OpenSSLCertificateVerifier> inner,
      std::vector<SignatureScheme> dcSchemes)
      : inner_(std::move(inner)), dcSchemes_(std::move(dcSchemes)) {}

  Status verify(
      std::shared_ptr<const Cert>& ret,
      Error& err,
      const std::vector<std::shared_ptr<const PeerCert>>& certs)
      const override {
    return inner_->verify(ret, err, certs);
  }

  Status getCertificateRequestExtensions(
      std::vector<Extension>& ret,
      Error& err) const override {
    FIZZ_RETURN_ON_ERROR(inner_->getCertificateRequestExtensions(ret, err));
    if (!dcSchemes_.empty()) {
      extensions::DelegatedCredentialSupport support;
      support.supported_signature_algorithms = dcSchemes_;
      Extension ext;
      FIZZ_RETURN_ON_ERROR(extensions::encodeExtension(ext, err, support));
      ret.push_back(std::move(ext));
    }
    return Status::Success;
  }

 private:
  std::shared_ptr<openssl::OpenSSLCertificateVerifier> inner_;
  std::vector<SignatureScheme> dcSchemes_;
};

std::shared_ptr<openssl::OpenSSLCertificateVerifier> caVerifier(
    const Options& o,
    VerificationContext context) {
  std::unique_ptr<openssl::OpenSSLCertificateVerifier> verifier;
  Error err;
  check(
      openssl::OpenSSLCertificateVerifier::createFromCAFile(
          verifier, err, context, o.ca),
      err,
      "roots " + o.ca);
  return std::shared_ptr<openssl::OpenSSLCertificateVerifier>(
      std::move(verifier));
}

/* --dc: a client delegated credential generated by Fizz for --cert. */
std::shared_ptr<client::CertManager> clientCertManager(const Options& o) {
  auto cert = loadSelfCert(o.cert, o.key);
  if (!o.dc) {
    auto manager = std::make_shared<client::CertManager>();
    manager->addCert(cert);
    return manager;
  }
  Error err;
  auto keyPem = readFile(o.key);
  folly::ssl::EvpPkeyUniquePtr certKey;
  check(
      openssl::CertUtils::readPrivateKeyFromBuffer(certKey, err, keyPem),
      err,
      "key " + o.key);
  folly::ssl::EvpPkeyUniquePtr credKey(EVP_EC_gen("P-256"));
  folly::ssl::EvpPkeyUniquePtr credKeyCopy(EVP_PKEY_dup(credKey.get()));
  if (!credKey || !credKeyCopy) {
    fail("cannot generate the delegated credential key");
  }
  extensions::DelegatedCredential credential;
  check(
      extensions::DelegatedCredentialUtils::generateCredential(
          credential,
          err,
          cert,
          certKey,
          credKey,
          cert->getSigSchemes().front(),
          SignatureScheme::ecdsa_secp256r1_sha256,
          CertificateVerifyContext::ClientDelegatedCredential,
          std::chrono::hours(24)),
      err,
      "delegated credential");
  std::unique_ptr<
      extensions::SelfDelegatedCredentialImpl<openssl::KeyType::P256>>
      delegated;
  check(
      extensions::SelfDelegatedCredentialImpl<openssl::KeyType::P256>::create(
          delegated,
          err,
          extensions::DelegatedCredentialMode::Client,
          folly::ssl::OpenSSLCertUtils::readCertsFromBuffer(
              folly::StringPiece(readFile(o.cert))),
          std::move(credKeyCopy),
          std::move(credential)),
      err,
      "delegated credential");
  auto manager =
      std::make_shared<extensions::DelegatedCredentialClientCertManager>();
  manager->addCert(cert);
  manager->addDelegatedCredential(std::move(delegated));
  return manager;
}

class Peer : public folly::AsyncTransport::ReadCallback,
             public folly::AsyncTransport::WriteCallback,
             public client::AsyncFizzClient::HandshakeCallback,
             public server::AsyncFizzServer::HandshakeCallback {
 public:
  Peer(const Options& o, folly::EventBase& evb) : o_(o), evb_(evb) {}

  void start(int fd) {
    auto sock = folly::AsyncSocket::newSocket(
        &evb_, folly::NetworkSocket::fromFd(fd));
    if (o_.server) {
      auto context = std::make_shared<server::FizzServerContext>();
      auto certs = std::make_shared<server::DefaultCertManager>();
      certs->addCertAndSetDefault(loadSelfCert(o_.cert, o_.key));
      context->setCertManager(certs);
      context->setSendNewSessionTicket(false);
      if (o_.clientAuth || !o_.requestDc.empty()) {
        context->setClientAuthMode(server::ClientAuthMode::Required);
        context->setClientCertVerifier(std::make_shared<ClientVerifier>(
            caVerifier(o_, VerificationContext::Server), o_.requestDc));
        context->setFactory(
            std::make_shared<extensions::DelegatedCredentialFactory>());
      }
      server_.reset(new server::AsyncFizzServer(std::move(sock), context));
      transport_ = server_.get();
      server_->accept(this);
    } else {
      auto context = std::make_shared<client::FizzClientContext>();
      if (!o_.cert.empty()) {
        context->setClientCertManager(clientCertManager(o_));
      }
      client_.reset(new client::AsyncFizzClient(std::move(sock), context));
      transport_ = client_.get();
      client_->connect(
          this,
          caVerifier(o_, VerificationContext::Client),
          o_.host,
          folly::none,
          folly::none);
    }
  }

  // ------------------------------------------------------------ handshake

  void fizzHandshakeSuccess(client::AsyncFizzClient*) noexcept override {
    handshakeDone();
  }
  void fizzHandshakeError(
      client::AsyncFizzClient*,
      folly::exception_wrapper ex) noexcept override {
    fail("TLS handshake: " + ex.what().toStdString());
  }
  void fizzHandshakeSuccess(server::AsyncFizzServer*) noexcept override {
    handshakeDone();
  }
  void fizzHandshakeError(
      server::AsyncFizzServer*,
      folly::exception_wrapper ex) noexcept override {
    fail("TLS handshake: " + ex.what().toStdString());
  }
  void fizzHandshakeAttemptFallback(
      server::AttemptVersionFallback) override {
    fail("TLS handshake: the client does not offer TLS 1.3");
  }

  // ----------------------------------------------------------------- I/O

  void getReadBuffer(void** buf, size_t* len) override {
    *buf = readBuf_;
    *len = sizeof(readBuf_);
  }
  void readDataAvailable(size_t len) noexcept override {
    pending_.append(readBuf_, len);
    size_t nl;
    while (!done_ && (nl = pending_.find('\n')) != std::string::npos) {
      auto line = pending_.substr(0, nl);
      pending_.erase(0, nl + 1);
      if (!line.empty() && line.back() == '\r') {
        line.pop_back();
      }
      onLine(line);
    }
  }
  void readEOF() noexcept override {
    if (!done_) {
      fail("connection closed early");
    }
  }
  void readErr(const folly::AsyncSocketException& ex) noexcept override {
    if (!done_) {
      fail(std::string("read: ") + ex.what());
    }
  }
  void writeSuccess() noexcept override {
    if (closing_ && --unwritten_ == 0) {
      finish();
    } else if (!closing_) {
      --unwritten_;
    }
  }
  void writeErr(size_t, const folly::AsyncSocketException& ex) noexcept
      override {
    fail(std::string("write: ") + ex.what());
  }

 private:
  enum class Await { Request, Authenticator, Line };

  void send(const std::string& line) {
    ++unwritten_;
    transport_->writeChain(this, folly::IOBuf::copyBuffer(line + "\n"));
  }

  void handshakeDone() {
    transport_->setReadCB(this);
    const auto& ea = o_.ea;
    if (ea == "request" || ea == "request-empty") {
      sendRequest();
      await_ = Await::Authenticator;
    } else if (ea == "receive") {
      await_ = Await::Authenticator;
    } else if (ea == "spontaneous") {
      Buf auth;
      Error err;
      try {
        check(
            ExportedAuthenticator::getAuthenticator(
                auth,
                err,
                *transport_,
                Direction::DOWNSTREAM,
                *loadSelfCert(o_.eaCert, o_.eaKey),
                nullptr),
            err,
            "spontaneous authenticator");
      } catch (const std::exception& e) {
        fail(std::string("spontaneous authenticator: ") + e.what());
      }
      send(toHex(*auth));
      eaResult_ = "sent spontaneous authenticator " + describe(auth);
      await_ = Await::Line;
    } else if (!ea.empty()) {
      await_ = Await::Request;
    } else {
      await_ = Await::Line;
    }
    if (!o_.server && await_ == Await::Line) {
      send(kRequest);
    }
  }

  void sendRequest() {
    std::vector<SignatureScheme> schemes = o_.eaSchemes;
    if (schemes.empty()) {
      schemes = transport_->getSupportedSigSchemes();
    }
    SignatureAlgorithms algorithms;
    algorithms.supported_signature_algorithms = schemes;
    std::vector<Extension> extensions;
    Extension ext;
    Error err;
    check(encodeExtension(ext, err, algorithms), err, "signature_algorithms");
    extensions.push_back(std::move(ext));
    std::string context;
    if (!o_.eaEmptyContext) {
      context = o_.server ? "fizz-server-request-" : "fizz-client-request-";
      uint8_t random[16];
      check(fizz::random(err, random, sizeof(random)), err, "random");
      context.append(reinterpret_cast<char*>(random), sizeof(random));
    }
    check(
        ExportedAuthenticator::getAuthenticatorRequest(
            request_,
            err,
            folly::IOBuf::copyBuffer(context),
            std::move(extensions),
            o_.server ? Direction::DOWNSTREAM : Direction::UPSTREAM),
        err,
        "authenticator request");
    send(toHex(*request_));
  }

  /* An authenticator's Certificate and CertificateVerify (both unset for
   * an empty one, a Finished alone). */
  struct Decoded {
    folly::Optional<CertificateMsg> certificate;
    folly::Optional<CertificateVerify> verify;
  };

  static Decoded decode(const Buf& auth, const std::string& what) {
    folly::IOBufQueue queue{folly::IOBufQueue::cacheChainLength()};
    queue.append(auth->clone());
    Error err;
    folly::Optional<Param> first;
    check(ReadRecordLayer::decodeHandshakeMessage(first, err, queue), err, what);
    Decoded out;
    if (first && first->asFinished()) {
      return out;
    }
    folly::Optional<Param> second;
    check(
        ReadRecordLayer::decodeHandshakeMessage(second, err, queue), err, what);
    auto certificate = first ? first->asCertificateMsg() : nullptr;
    auto verify = second ? second->asCertificateVerify() : nullptr;
    if (!certificate || !verify) {
      fail(what + " does not decode");
    }
    out.certificate = std::move(*certificate);
    out.verify = std::move(*verify);
    return out;
  }

  /* The CertificateVerify scheme of our own authenticator, and whether its
   * context is empty. */
  std::string describe(const Buf& auth) {
    auto decoded = decode(auth, "own authenticator");
    if (!decoded.verify) {
      return "(empty)";
    }
    auto out = "signed with " + toString(decoded.verify->algorithm);
    if (length(decoded.certificate->certificate_request_context) == 0) {
      out += ", empty context";
    }
    return out;
  }

  /* A Buf's length; Fizz may decode an empty opaque as null. */
  static size_t length(const Buf& buf) {
    return buf ? buf->computeChainDataLength() : 0;
  }

  void onLine(const std::string& line) {
    switch (await_) {
      case Await::Request:
        answer(fromHex(line));
        await_ = Await::Line;
        if (!o_.server) {
          send(kRequest);
        }
        return;
      case Await::Authenticator:
        validate(fromHex(line));
        await_ = Await::Line;
        if (!o_.server) {
          send(kRequest);
        }
        return;
      case Await::Line:
        if (o_.server) {
          if (line != kRequest) {
            fail("unexpected request line " + line);
          }
          send(kReply);
        } else if (line != kReply) {
          fail("unexpected reply " + line);
        }
        report();
        done_ = true;
        closing_ = true;
        if (unwritten_ == 0) {
          finish();
        }
        return;
    }
  }

  void answer(Buf request) {
    Error err;
    const bool byClient = !o_.server;
    const auto& ea = o_.ea;
    Buf auth;
    if (ea == "decline") {
      auto keys = authenticatorKeys(*transport_, byClient);
      check(
          detail::getEmptyAuthenticator(
              auth,
              err,
              keys.hasher,
              std::move(request),
              std::move(keys.handshakeContext),
              std::move(keys.finishedKey)),
          err,
          "empty authenticator");
      eaResult_ = "sent empty authenticator";
    } else {
      auto cert = loadSelfCert(o_.eaCert, o_.eaKey);
      if (ea == "wrong-scheme") {
        auto scheme = cert->getSigSchemes().front();
        auth = wrongSchemeAuthenticator(
            *transport_, byClient, *cert, request, scheme);
        eaResult_ = "sent authenticator signed with unrequested " +
            toString(scheme);
      } else {
        check(
            ExportedAuthenticator::getAuthenticator(
                auth,
                err,
                *transport_,
                byClient ? Direction::UPSTREAM : Direction::DOWNSTREAM,
                *cert,
                std::move(request)),
            err,
            "authenticator");
        eaResult_ = "sent authenticator " + describe(auth);
        if (ea == "corrupt") {
          auth->coalesce();
          auth->writableData()[auth->length() - 1] ^= 1;
          eaResult_ += ", Finished corrupted";
        } else if (ea != "answer") {
          fail("unknown --ea mode " + ea);
        }
      }
    }
    send(toHex(*auth));
  }

  void validate(Buf auth) {
    auto copy = auth->clone();
    folly::Optional<std::vector<CertificateEntry>> chain;
    Error err;
    check(
        ExportedAuthenticator::validateAuthenticator(
            chain,
            err,
            *transport_,
            o_.server ? Direction::DOWNSTREAM : Direction::UPSTREAM,
            request_ ? request_->clone() : nullptr,
            std::move(auth)),
        err,
        "authenticator");
    if (!chain) {
      fail("the peer's authenticator does not validate");
    }
    if (o_.ea == "request-empty") {
      if (!chain->empty()) {
        fail("expected an empty authenticator");
      }
      eaResult_ = "validated empty authenticator";
      return;
    }
    if (chain->empty()) {
      fail("the peer declined with an empty authenticator");
    }
    eaResult_ = std::string("validated ") +
        (request_ ? "" : "spontaneous ") + "authenticator: " +
        verifyChain(o_, *chain) + ", " + checkRequested(copy);
  }

  /* What Fizz's validateAuthenticator leaves out, as the signature and
   * Finished cover whatever the sender put there: the Certificate's
   * certificate_request_context is the request's, or for a spontaneous
   * authenticator nonempty (RFC 9261 section 5.2.1; this connection
   * carries only one, so it is unique), and the CertificateVerify scheme
   * is one of the request's signature_algorithms, or for a spontaneous
   * authenticator one of those our ClientHello offered (section 5.2.2). */
  std::string checkRequested(const Buf& auth) {
    auto decoded = decode(auth, "the peer's authenticator");
    if (!decoded.certificate) {
      fail("the peer's authenticator is empty");
    }
    const auto& context = decoded.certificate->certificate_request_context;
    const auto scheme = decoded.verify->algorithm;
    std::vector<SignatureScheme> allowed;
    std::string out;
    if (request_) {
      Buf requestContext;
      std::vector<Extension> extensions;
      folly::Optional<std::vector<SignatureScheme>> requested;
      Error err;
      check(
          detail::decodeAuthRequest(requestContext, extensions, err, request_),
          err,
          "own request");
      check(
          detail::getRequestedSchemes(requested, err, extensions),
          err,
          "own request");
      if (!requested) {
        fail("own request has no signature_algorithms");
      }
      allowed = *requested;
      folly::IOBufEqualTo equal;
      const bool empty = length(requestContext) == 0;
      if (empty ? length(context) != 0
                : !context || !equal(*context, *requestContext)) {
        fail("the authenticator's certificate_request_context is not the "
             "request's");
      }
      out = "signed with " + toString(scheme) + " as requested, " +
          (empty ? "empty context of the request" : "context of the request");
    } else {
      allowed = transport_->getSupportedSigSchemes();
      if (length(context) == 0) {
        fail("the spontaneous authenticator's certificate_request_context "
             "is empty");
      }
      out = "signed with " + toString(scheme) + " as the ClientHello " +
          "offered, nonempty context";
    }
    if (std::find(allowed.begin(), allowed.end(), scheme) == allowed.end()) {
      fail("the authenticator is signed with unrequested " + toString(scheme));
    }
    return out;
  }

  void report() {
    std::string out = "verified TLSv1.3 " + toString(*transport_->getCipher());
    if (o_.server && (o_.clientAuth || !o_.requestDc.empty())) {
      auto peer = transport_->getPeerCertificate();
      auto dc = dynamic_cast<const extensions::PeerDelegatedCredential*>(peer);
      out += ", client certificate " + (peer ? peer->getIdentity() : "none");
      out += dc ? " with delegated credential " +
              toString(dc->getDelegatedCredential().expected_verify_scheme)
                : " without delegated credential";
    }
    if (!o_.server && o_.dc) {
      auto self = transport_->getSelfCertificate();
      auto dc = dynamic_cast<const extensions::SelfDelegatedCredential*>(self);
      out += self ? ", client certificate sent" : ", no client certificate";
      out += dc ? " with delegated credential " +
              toString(dc->getDelegatedCredential().expected_verify_scheme)
                : "";
    }
    if (!eaResult_.empty()) {
      out += ", " + eaResult_;
    }
    std::puts(out.c_str());
    std::fflush(stdout);
  }

  void finish() {
    transport_->setReadCB(nullptr);
    transport_->close();
    evb_.terminateLoopSoon();
  }

  const Options& o_;
  folly::EventBase& evb_;
  client::AsyncFizzClient::UniquePtr client_;
  server::AsyncFizzServer::UniquePtr server_;
  AsyncFizzBase* transport_ = nullptr;
  char readBuf_[16384];
  std::string pending_;
  Await await_ = Await::Line;
  Buf request_;
  std::string eaResult_;
  bool done_ = false;
  bool closing_ = false;
  size_t unwritten_ = 0;
};

} // namespace

int main(int argc, char** argv) {
  auto o = parseOptions(argc, argv);
  int fd = tcpSocket(o);
  folly::EventBase evb;
  Peer peer(o, evb);
  evb.runAfterDelay([] { fail("timed out"); }, 30000);
  evb.runInEventBaseThread([&] { peer.start(fd); });
  evb.loopForever();
  return 0;
}
