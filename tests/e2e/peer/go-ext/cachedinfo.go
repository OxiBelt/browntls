package main

// RFC 7924 cached_info in TLS 1.2 (Config.CachedInfo of the patched
// crypto/tls). A client caches the server's Certificate and
// CertificateRequest messages on its first connection and offers their
// fingerprints on the next; a server replaces the messages whose
// fingerprint the client offered.

import (
	"crypto/tls"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
)

type cachedInfoMode struct {
	types, expect, seed string
	clientAuth          bool
	replaceStale        bool
	replaced            []string // per connection
	offered             string   // server: the last connection's offers
}

func (m *cachedInfoMode) flags(fs *flag.FlagSet) {
	fs.StringVar(&m.types, "types", "cert", "server: types to answer, cert[,cert_req]")
	fs.StringVar(&m.expect, "expect", "none",
		"types replaced on the last connection, cert[,cert_req] or none")
	fs.StringVar(&m.seed, "seed", "",
		"client: a PEM chain whose Certificate message the cache starts with")
	fs.BoolVar(&m.clientAuth, "client-auth", false,
		"server: request a client certificate; client: present one")
	fs.BoolVar(&m.replaceStale, "replace-stale", false,
		"server: replace even a stale fingerprint (RFC 7924 violation, for refusals)")
}

func (m *cachedInfoMode) configure(p *peer, c *tls.Config) error {
	if p.role == "server" {
		ci := &tls.CachedInfo{TestingReplaceStale: m.replaceStale}
		for _, t := range strings.Split(m.types, ",") {
			switch t {
			case "cert":
				ci.ServerCert = true
			case "cert_req":
				ci.ServerCertReq = true
			default:
				return fmt.Errorf("unknown cached information type %q", t)
			}
		}
		c.CachedInfo = ci
		if m.clientAuth {
			c.ClientAuth = tls.RequireAndVerifyClientCert
		}
		return nil
	}
	store := tls.NewCachedInfoMemoryStore()
	if m.seed != "" {
		msg, err := certificateMessage(m.seed)
		if err != nil {
			return err
		}
		store.Put(p.serverName, tls.CachedInfoCert, msg)
	}
	c.CachedInfo = &tls.CachedInfo{Store: store}
	if m.clientAuth {
		cert, err := tls.LoadX509KeyPair(pkiDir+"/client.pem", pkiDir+"/client.key")
		if err != nil {
			return err
		}
		c.Certificates = []tls.Certificate{cert}
	}
	return nil
}

// certificateMessage is the TLS 1.2 Certificate handshake message of the
// chain in a PEM file, header included.
func certificateMessage(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []byte
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		list = append(list, u24(len(block.Bytes))...)
		list = append(list, block.Bytes...)
	}
	body := append(u24(len(list)), list...)
	return append(append([]byte{11}, u24(len(body))...), body...), nil
}

func u24(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }

func typeNames(types []uint8) string {
	var names []string
	for _, t := range types {
		switch t {
		case tls.CachedInfoCert:
			names = append(names, "cert")
		case tls.CachedInfoCertReq:
			names = append(names, "cert_req")
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ",")
}

func (m *cachedInfoMode) check(p *peer, index int, cs tls.ConnectionState) error {
	got := typeNames(cs.CachedInfoReplaced)
	m.replaced = append(m.replaced, got)
	if p.role == "server" {
		m.offered = m.offers(cs)
	}
	if index == p.connections-1 && got != m.expect {
		return fmt.Errorf("replaced %s, expected %s", got, m.expect)
	}
	if m.clientAuth && p.role == "server" && len(cs.VerifiedChains) == 0 {
		return fmt.Errorf("client certificate not verified")
	}
	if p.role == "client" && len(cs.VerifiedChains) == 0 {
		return fmt.Errorf("server chain not verified")
	}
	return nil
}

// offers names the types a client offered fingerprints of; "(stale)" marks
// a type this server answers that it nonetheless sent in full, so that no
// fingerprint of it matched.
func (m *cachedInfoMode) offers(cs tls.ConnectionState) string {
	var names []string
	for _, t := range cs.CachedInfoOffered {
		name := typeNames([]uint8{t})
		if name == "none" {
			name = fmt.Sprintf("type %d", t)
		}
		answered := strings.Contains(","+m.types+",", ","+name+",") &&
			(t == tls.CachedInfoCert || m.clientAuth)
		switch {
		case !answered:
			name += " (not answered)"
		case !slices.Contains(cs.CachedInfoReplaced, t):
			name += " (stale)"
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return "nothing"
	}
	return strings.Join(names, ",")
}

func (m *cachedInfoMode) verified(p *peer, cs tls.ConnectionState) string {
	last := m.replaced[len(m.replaced)-1]
	what := "sent as fingerprints"
	if p.role == "client" {
		what = "restored from the cache and verified"
	}
	if last == "none" {
		what = "nothing replaced, full messages"
		if p.role == "client" {
			what += " verified"
		} else {
			what = "offered " + m.offered + ", " + what
		}
		return fmt.Sprintf("verified %s, connection %d of %d: %s",
			versionName(cs.Version), len(m.replaced), p.connections, what)
	}
	line := fmt.Sprintf("verified %s, connection %d of %d: %s %s",
		versionName(cs.Version), len(m.replaced), p.connections, last, what)
	if earlier := m.replaced[:len(m.replaced)-1]; len(earlier) > 0 {
		line += fmt.Sprintf(" (before: %s)", strings.Join(earlier, " "))
	}
	return line
}
