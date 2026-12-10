package main

// RFC 6066 Section 5 client_certificate_url in TLS 1.2
// (Config.ClientCertificateURL of the patched crypto/tls). Both roles
// serve the run's certificates over plain HTTP on port 8080:
// /KEYTYPE/NAME.der is the DER certificate of /pki/KEYTYPE/NAME.pem and
// /KEYTYPE/NAME.pkipath the PkiPath (RFC 6066 Section 10.1) of that
// certificate and its CA. A client names its own chain there, at its
// address on the run's network; a server fetches from one host only.

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
)

const httpPort = "8080"

// maxObject bounds what a server fetches from one URL.
const maxObject = 64 << 10

type certURLMode struct {
	chainType   string
	badHash     bool
	allowedHost string
	httpStarted bool
}

func (m *certURLMode) flags(fs *flag.FlagSet) {
	fs.StringVar(&m.chainType, "type", "individual", "client: individual or pkipath")
	fs.BoolVar(&m.badHash, "bad-hash", false, "client: send a wrong SHA-1 hash")
	fs.StringVar(&m.allowedHost, "fetch-host", "",
		"server: the only host it fetches from (default: SERVER_NAME)")
}

var objectPath = regexp.MustCompile(`^/([a-z0-9-]+)/([a-z]+)\.(der|pkipath)$`)

// pkiObject is what the HTTP server serves at urlPath.
func pkiObject(urlPath string) ([]byte, string, error) {
	parts := objectPath.FindStringSubmatch(urlPath)
	if parts == nil {
		return nil, "", errors.New("no such object")
	}
	dir := path.Join("/pki", parts[1])
	leaf, err := firstCertificate(path.Join(dir, parts[2]+".pem"))
	if err != nil {
		return nil, "", err
	}
	if parts[3] == "der" {
		return leaf, "application/pkix-cert", nil
	}
	ca, err := firstCertificate(path.Join(dir, "ca.pem"))
	if err != nil {
		return nil, "", err
	}
	// PkiPath ::= SEQUENCE OF Certificate, the issuer first.
	pkiPath, err := asn1.Marshal([]asn1.RawValue{{FullBytes: ca}, {FullBytes: leaf}})
	return pkiPath, "application/pkix-pkipath", err
}

func firstCertificate(file string) ([]byte, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no certificate", file)
	}
	return block.Bytes, nil
}

func (m *certURLMode) startHTTP() error {
	if m.httpStarted {
		return nil
	}
	ln, err := net.Listen("tcp", ":"+httpPort)
	if err != nil {
		return err
	}
	m.httpStarted = true
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		object, contentType, err := pkiObject(r.URL.Path)
		if err != nil || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Write(object)
	})
	go http.Serve(ln, handler)
	return nil
}

func (m *certURLMode) configure(p *peer, c *tls.Config) error {
	if p.version != tls.VersionTLS12 {
		return errors.New("client certificate URLs need TLS 1.2")
	}
	if err := m.startHTTP(); err != nil {
		return err
	}
	if p.role == "server" {
		if m.allowedHost == "" {
			m.allowedHost = p.serverName
		}
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCertificateURL = &tls.ClientCertificateURL{Fetch: m.fetch}
		return nil
	}
	// The client holds its key; its chain is only at the URLs.
	cert, err := tls.LoadX509KeyPair(pkiDir+"/client.pem", pkiDir+"/client.key")
	if err != nil {
		return err
	}
	c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &tls.Certificate{PrivateKey: cert.PrivateKey}, nil
	}
	return nil
}

// prepare names the client's chain at its own address on the connection's
// network.
func (m *certURLMode) prepare(p *peer, c *tls.Config, conn net.Conn) error {
	host, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		return err
	}
	base := "http://" + net.JoinHostPort(host, httpPort) + "/ecdsa-p256/"
	names, chainType := []string{"client.der", "ca.der"}, uint8(tls.CertChainIndividualCerts)
	if m.chainType == "pkipath" {
		names, chainType = []string{"client.pkipath"}, tls.CertChainPkiPath
	} else if m.chainType != "individual" {
		return fmt.Errorf("unknown chain type %q", m.chainType)
	}
	send := &tls.CertificateURL{ChainType: chainType}
	for i, name := range names {
		object, _, err := pkiObject("/ecdsa-p256/" + name)
		if err != nil {
			return err
		}
		if m.badHash && i == 0 {
			object = append(object, 0)
		}
		send.Entries = append(send.Entries,
			tls.CertificateURLEntry{URL: base + name, SHA1Hash: sha1.Sum(object)})
	}
	c.ClientCertificateURL = &tls.ClientCertificateURL{Send: send}
	return nil
}

// fetch is a server's retrieval: plain HTTP from the allowed host only, no
// redirects, bounded in time and size.
func (m *certURLMode) fetch(raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != m.allowedHost || u.User != nil {
		return nil, fmt.Errorf("refusing to fetch %q", raw)
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not followed (RFC 6066 Section 5)")
		},
	}
	resp, err := client.Get(raw)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxObject+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxObject {
		return nil, errors.New("object too large")
	}
	return body, nil
}

func chainTypeName(t uint8) string {
	if t == tls.CertChainPkiPath {
		return "pkipath"
	}
	return "individual_certs"
}

func (m *certURLMode) check(p *peer, index int, cs tls.ConnectionState) error {
	if cs.CertificateURL == nil {
		return errors.New("no CertificateURL message in this handshake")
	}
	if p.role == "server" {
		if len(cs.VerifiedChains) == 0 {
			return errors.New("client chain not verified")
		}
		leaf, err := firstCertificate(pkiDir + "/client.pem")
		if err != nil {
			return err
		}
		if !bytes.Equal(cs.PeerCertificates[0].Raw, leaf) {
			return errors.New("fetched chain is not the client's")
		}
	}
	return nil
}

func (m *certURLMode) verified(p *peer, cs tls.ConnectionState) string {
	cu := cs.CertificateURL
	var urls []string
	for _, e := range cu.Entries {
		urls = append(urls, e.URL[strings.LastIndex(e.URL, "/")+1:])
	}
	if p.role == "server" {
		return fmt.Sprintf("verified %s, CertificateURL %s received, %s fetched from %s "+
			"with matching SHA-1 hashes, client chain and CertificateVerify verified",
			versionName(cs.Version), chainTypeName(cu.ChainType), strings.Join(urls, " "),
			m.allowedHost)
	}
	return fmt.Sprintf("verified %s, CertificateURL %s sent in place of the Certificate "+
		"message (%s), handshake completed",
		versionName(cs.Version), chainTypeName(cu.ChainType), strings.Join(urls, " "))
}
