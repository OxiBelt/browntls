// Command go-ext is the peer of browntls's extension interoperability
// scenarios (tests/e2e/ext_interop.py) built on Go's crypto/tls patched
// with four extensions no TLS implementation offered (patched/go/):
// RFC 8844 external_id_hash and external_session_id (binding.go), RFC 7924
// cached_info (cachedinfo.go), RFC 6066 client_certificate_url (certurl.go)
// and RFC 9162 transparency_info (ct.go).
//
//	go-ext client|server SERVER_NAME PORT MODE [-tls 1.2|1.3] [-connections N]
//	       [MODE FLAGS]
//
// MODE is binding, cached-info, cert-url or ct. The credentials are those
// of gen-pki.sh in /pki/ecdsa-p256. A server answers the first line of each
// connection with the line reversed; a client sends "hello from browntls"
// and checks the reversed reply. After the last connection the peer checks
// what the mode requires and prints one line starting with "verified",
// which names what it verified itself; any failure is printed to standard
// error and the exit status is 1.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	request = "hello from browntls"
	pkiDir  = "/pki/ecdsa-p256"
)

// mode is one extension's part of the program.
type mode interface {
	// flags declares the mode's flags.
	flags(fs *flag.FlagSet)
	// configure completes the configuration of every connection.
	configure(p *peer, c *tls.Config) error
	// check examines one completed connection (index from 0).
	check(p *peer, index int, cs tls.ConnectionState) error
	// verified is the success line after the last connection.
	verified(p *peer, cs tls.ConnectionState) string
}

// connPreparer is a mode that adapts a client's configuration to the
// connection, before its handshake.
type connPreparer interface {
	prepare(p *peer, c *tls.Config, conn net.Conn) error
}

type peer struct {
	role, serverName, port string
	version                uint16
	connections            int
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "go-ext error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 4 {
		return errors.New("usage: go-ext client|server SERVER_NAME PORT MODE [flags]")
	}
	p := &peer{role: args[0], serverName: args[1], port: args[2]}
	modes := map[string]mode{
		"binding":     &bindingMode{},
		"cached-info": &cachedInfoMode{},
		"cert-url":    &certURLMode{},
		"ct":          &ctMode{},
	}
	m, ok := modes[args[3]]
	if !ok || (p.role != "client" && p.role != "server") {
		return fmt.Errorf("unknown role or mode %q %q", p.role, args[3])
	}
	fs := flag.NewFlagSet(args[3], flag.ContinueOnError)
	tlsVersion := fs.String("tls", "1.3", "TLS version: 1.2 or 1.3")
	fs.IntVar(&p.connections, "connections", 1, "connections to make or accept")
	m.flags(fs)
	if err := fs.Parse(args[4:]); err != nil {
		return err
	}
	switch *tlsVersion {
	case "1.2":
		p.version = tls.VersionTLS12
	case "1.3":
		p.version = tls.VersionTLS13
	default:
		return fmt.Errorf("unknown TLS version %q", *tlsVersion)
	}
	config, err := p.baseConfig()
	if err != nil {
		return err
	}
	if err := m.configure(p, config); err != nil {
		return err
	}
	var last tls.ConnectionState
	for i := 0; i < p.connections; i++ {
		var cs tls.ConnectionState
		if p.role == "server" {
			cs, err = p.serve(config)
		} else {
			cs, err = p.connect(m, config)
		}
		if err != nil {
			return fmt.Errorf("connection %d: %w", i+1, err)
		}
		if cs.Version != p.version {
			return fmt.Errorf("connection %d: negotiated %s", i+1, versionName(cs.Version))
		}
		if err := m.check(p, i, cs); err != nil {
			return fmt.Errorf("connection %d: %w", i+1, err)
		}
		last = cs
	}
	fmt.Println(m.verified(p, last))
	return nil
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// baseConfig is the configuration of the role without any extension: the
// server's certificate or the client's roots, one version.
func (p *peer) baseConfig() (*tls.Config, error) {
	roots, err := certPool(pkiDir + "/ca.pem")
	if err != nil {
		return nil, err
	}
	c := &tls.Config{
		MinVersion: p.version, MaxVersion: p.version,
		ServerName: p.serverName, RootCAs: roots, ClientCAs: roots,
		// No resumption: every connection is a full handshake.
		SessionTicketsDisabled: true,
	}
	if p.role == "server" {
		cert, err := tls.LoadX509KeyPair(pkiDir+"/server.pem", pkiDir+"/server.key")
		if err != nil {
			return nil, err
		}
		c.Certificates = []tls.Certificate{cert}
	}
	return c, nil
}

func certPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return pool, nil
}

var listener net.Listener

// serve accepts one connection and answers its line.
func (p *peer) serve(config *tls.Config) (tls.ConnectionState, error) {
	if listener == nil {
		ln, err := net.Listen("tcp", ":"+p.port)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		listener = ln
		fmt.Println("listening on", ln.Addr())
	}
	raw, err := listener.Accept()
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(30 * time.Second))
	conn := tls.Server(raw, config)
	if err := conn.Handshake(); err != nil {
		return tls.ConnectionState{}, fmt.Errorf("TLS handshake: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return tls.ConnectionState{}, fmt.Errorf("read: %w", err)
	}
	if _, err := conn.Write([]byte(reverse(strings.TrimRight(line, "\r\n")) + "\n")); err != nil {
		return tls.ConnectionState{}, fmt.Errorf("write: %w", err)
	}
	conn.Close()
	return conn.ConnectionState(), nil
}

// connect makes one connection, retrying the TCP connection while the
// server starts, and exchanges the line.
func (p *peer) connect(m mode, config *tls.Config) (tls.ConnectionState, error) {
	addr := net.JoinHostPort(p.serverName, p.port)
	var raw net.Conn
	var err error
	for deadline := time.Now().Add(30 * time.Second); ; {
		if raw, err = net.DialTimeout("tcp", addr, 5*time.Second); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return tls.ConnectionState{}, err
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(30 * time.Second))
	c := config.Clone()
	if prep, ok := m.(connPreparer); ok {
		if err := prep.prepare(p, c, raw); err != nil {
			return tls.ConnectionState{}, err
		}
	}
	conn := tls.Client(raw, c)
	if err := conn.Handshake(); err != nil {
		return tls.ConnectionState{}, fmt.Errorf("TLS handshake: %w", err)
	}
	if _, err := conn.Write([]byte(request + "\n")); err != nil {
		return tls.ConnectionState{}, fmt.Errorf("write: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return tls.ConnectionState{}, fmt.Errorf("read: %w", err)
	}
	if got := strings.TrimRight(line, "\r\n"); got != reverse(request) {
		return tls.ConnectionState{}, fmt.Errorf("reply %q", got)
	}
	conn.Close()
	return conn.ConnectionState(), nil
}

func reverse(s string) string {
	r := []rune(s)
	slices.Reverse(r)
	return string(r)
}
