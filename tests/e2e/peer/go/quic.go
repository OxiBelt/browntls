// QUIC-TLS (RFC 9001) through the crypto/tls QUIC API (tls.QUICClient,
// tls.QUICServer), over the test transport of the browntls-e2e peer
// (crates/browntls-e2e/src/quic_wire.rs): QUIC itself (RFC 9000) is out of
// scope, so one TCP connection carries what QUIC would carry.
//
//	go-peer quic-server -listen ADDR -cert FILE -key FILE [-cert FILE -key FILE]
//	                    -alpn PROTO [-accept N] [-early-data [-refuse-early-data]]
//	                    [-quic-v2] [-quic-multipath] [-p256-only] [-ech-config FILE -ech-key FILE]
//	go-peer quic-client -connect HOST:PORT -server-name NAME -ca FILE
//	                    -alpn PROTO [-connections N] [-early-data]
//	                    [-quic-v2] [-quic-multipath] [-ech-config-list FILE [-retry]]
//
// Every frame is a type byte, a big-endian uint32 length and that many
// bytes: types 0, 1 and 2 carry CRYPTO data at the Initial, Handshake and
// 1-RTT levels; 0x11 a test packet under the 0-RTT keys; 0x12 a test packet
// under the 1-RTT keys; 0x13 a test packet under the Handshake keys; 0xff a
// close with a uint64 QUIC error code. A test packet (quicprot.go) is a
// short-header packet with a non-zero packet number whose payload is sealed
// with the packet key and nonce, and whose header is then protected, with
// keys this peer derives itself (RFC 9001 §5.1) from the secrets of
// QUICSetReadSecret and QUICSetWriteSecret. Go has no public
// ChaCha20-Poly1305, so the packet check needs an AES-GCM suite; Go does
// not let TLS 1.3 suites be configured, so the browntls side pins one.
// The peer needs Go 1.25 or later (ConnectionState.CurveID).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Wire constants shared with crates/browntls-e2e/src/quic_wire.rs.
const (
	frameInitial       = 0
	frameHandshake     = 1
	frameOneRTT        = 2
	frameZeroRTTPacket = 0x11
	frameOneRTTPacket  = 0x12
	frameHSPacket      = 0x13
	frameClose         = 0xff
	maxFrame           = 1 << 16
	protocolViolation  = 0x0a
	echRequired        = 0x100 + 121
)

// RFC 9368 §3 Version Information (0x11) follows the fixture connection IDs.
var (
	v2ClientParams = unhex("0f0101" + "11086b3343cf6b3343cf")
	v2ServerParams = unhex("000103" + "0f0102" + "11086b3343cf6b3343cf")

	clientParams    = []byte("browntls-e2e client transport parameters")
	serverParams    = []byte("browntls-e2e server transport parameters")
	exporterLabel   = "EXPORTER-browntls-e2e-quic"
	exporterCtx     = []byte("quic-tls")
	clientPayload   = []byte("quic-tls e2e 1-RTT payload from the client")
	serverPayload   = []byte("quic-tls e2e 1-RTT payload from the server")
	earlyPayload    = []byte("quic-tls e2e 0-RTT payload from the client")
	clientHSPayload = []byte("quic-tls e2e Handshake payload from the client")
	serverHSPayload = []byte("quic-tls e2e Handshake payload from the server")
	resumptionData  = []byte("browntls-e2e 0-RTT state")
)

// groupName gives a key exchange group the browntls name.
func groupName(id tls.CurveID) string {
	switch id {
	case 0:
		return "none"
	case 23:
		return "secp256r1"
	case 24:
		return "secp384r1"
	case 25:
		return "secp521r1"
	case 29:
		return "X25519"
	case 4587:
		return "secp256r1MLKEM768"
	case 4588:
		return "X25519MLKEM768"
	case 4589:
		return "secp384r1MLKEM1024"
	}
	return id.String()
}

// levelName names a frame level as the browntls peer does.
func levelName(level byte) string {
	return [...]string{"Initial", "Handshake", "OneRtt"}[level]
}

// wireLevel maps a crypto/tls level to the frame type of its CRYPTO data.
func wireLevel(l tls.QUICEncryptionLevel) (byte, error) {
	switch l {
	case tls.QUICEncryptionLevelInitial:
		return frameInitial, nil
	case tls.QUICEncryptionLevelHandshake:
		return frameHandshake, nil
	case tls.QUICEncryptionLevelApplication:
		return frameOneRTT, nil
	}
	return 0, fmt.Errorf("no CRYPTO data at the %v level", l)
}

// suiteName gives a TLS 1.3 suite the browntls name
// (TLS13_AES_128_GCM_SHA256).
func suiteName(id uint16) string {
	return "TLS13_" + strings.TrimPrefix(tls.CipherSuiteName(id), "TLS_")
}

// closeError is a connection that ended with a close frame.
type closeError struct {
	by   string // "local" or "peer"
	code uint64
	err  error
}

func (e *closeError) Error() string {
	if e.by == "peer" {
		return fmt.Sprintf("peer closed with 0x%04x", e.code)
	}
	return fmt.Sprintf("%v (closed with 0x%04x)", e.err, e.code)
}

func (e *closeError) Unwrap() error { return e.err }

// quicPeer drives one tls.QUICConn over one TCP connection.
type quicPeer struct {
	conn            *tls.QUICConn
	sock            net.Conn
	client          bool
	v2              bool
	multipath       bool
	nextIn, nextOut *protector
	readable        [3]bool
	hsIn            *protector
	oneRTTIn        *protector
	oneRTTOut       *protector
	early           *protector // the client's 0-RTT keys out, the server's in
	params          []byte

	sendEarly, earlyOffered, earlyRejected   bool
	earlyAccepted, earlyOpened, earlyDropped bool
	done, ticketSent, sentPacket, peerPacket bool
	issueEarly, refuseEarly, peerHSPacket    bool
	zeroRTTCheck                             string
	levels                                   []string
}

func (p *quicPeer) send(kind byte, body []byte) error {
	frame := make([]byte, 5, 5+len(body))
	frame[0] = kind
	binary.BigEndian.PutUint32(frame[1:], uint32(len(body)))
	_, err := p.sock.Write(append(frame, body...))
	return err
}

func (p *quicPeer) closeWith(code uint64, err error) error {
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], code)
	_ = p.send(frameClose, body[:])
	return &closeError{by: "local", code: code, err: err}
}

func (p *quicPeer) violation(format string, args ...any) error {
	return p.closeWith(protocolViolation, fmt.Errorf(format, args...))
}

func (p *quicPeer) parameters(client bool) []byte {
	if p.multipath {
		ids := unhex("0001030f0102")
		if client {
			ids = unhex("0f0101")
		}
		if p.v2 {
			ids = append(ids, unhex("11086b3343cf6b3343cf")...)
		}
		// initial_max_path_id = 1.
		return append(ids, 0x3e, 1, 1)
	}
	if client {
		if p.v2 {
			return v2ClientParams
		}
		return clientParams
	}
	if p.v2 {
		return v2ServerParams
	}
	return serverParams
}

// drain handles the connection's pending events.
func (p *quicPeer) drain() error {
	for {
		ev := p.conn.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return nil
		case tls.QUICTransportParametersRequired:
			p.conn.SetTransportParameters(p.parameters(p.client))
		case tls.QUICTransportParameters:
			p.params = append([]byte{}, ev.Data...)
		case tls.QUICWriteData:
			level, err := wireLevel(ev.Level)
			if err != nil {
				return err
			}
			if err := p.send(level, ev.Data); err != nil {
				return err
			}
		case tls.QUICSetReadSecret:
			switch ev.Level {
			case tls.QUICEncryptionLevelEarly:
				prot, err := newProtector(ev.Suite, ev.Data, p.v2)
				if err != nil {
					return err
				}
				p.early, p.earlyAccepted = prot, true
			case tls.QUICEncryptionLevelHandshake:
				prot, err := newProtector(ev.Suite, ev.Data, p.v2)
				if err != nil {
					return err
				}
				p.hsIn = prot
				// RFC 9001 §4.9.1: no Initial data follows.
				p.readable = [3]bool{false, true, false}
			case tls.QUICEncryptionLevelApplication:
				prot, err := newProtector(ev.Suite, ev.Data, p.v2)
				if err != nil {
					return err
				}
				p.oneRTTIn = prot
				if p.multipath {
					p.nextIn, err = prot.updated(ev.Suite, ev.Data, p.v2)
					if err != nil {
						return err
					}
				}
				// RFC 9001 §5.7: a server reads nothing at 1-RTT before
				// the handshake is complete.
				if p.client {
					p.readable[frameOneRTT] = true
				}
			}
		case tls.QUICSetWriteSecret:
			switch ev.Level {
			case tls.QUICEncryptionLevelEarly:
				if !p.sendEarly {
					continue
				}
				prot, err := newProtector(ev.Suite, ev.Data, p.v2)
				if err != nil {
					return err
				}
				packet, err := prot.seal(zeroRTTPN, earlyPayload)
				if err != nil {
					return err
				}
				if err := p.send(frameZeroRTTPacket, packet); err != nil {
					return err
				}
				p.early, p.earlyOffered = prot, true
			case tls.QUICEncryptionLevelHandshake:
				// The Handshake test packet goes out at once.
				prot, err := newProtector(ev.Suite, ev.Data, p.v2)
				if err != nil {
					return err
				}
				payload := serverHSPayload
				if p.client {
					payload = clientHSPayload
				}
				packet, err := prot.seal(handshakePN, payload)
				if err != nil {
					return err
				}
				if err := p.send(frameHSPacket, packet); err != nil {
					return err
				}
			case tls.QUICEncryptionLevelApplication:
				prot, err := newProtector(ev.Suite, ev.Data, p.v2)
				if err != nil {
					return err
				}
				p.oneRTTOut = prot
				if p.multipath {
					p.nextOut, err = prot.updated(ev.Suite, ev.Data, p.v2)
					if err != nil {
						return err
					}
				}
			}
		case tls.QUICResumeSession:
			// The server's 0-RTT check (EnableSessionEvents): the session
			// must carry what this server stored with it (RFC 9001
			// §4.6.3), including the client's transport parameters when
			// the ticket was issued, which must equal those the client
			// sends now (QUICTransportParameters comes first).
			if !p.client && ev.SessionState != nil {
				extra := ev.SessionState.Extra
				ok := len(extra) == 2 && bytes.Equal(extra[0], resumptionData) &&
					p.params != nil && bytes.Equal(extra[1], p.params)
				p.zeroRTTCheck = map[bool]string{true: "passed", false: "failed"}[ok]
				if !ok || p.refuseEarly {
					ev.SessionState.EarlyData = false
				}
			}
		case tls.QUICRejectedEarlyData:
			p.earlyRejected = true
		case tls.QUICHandshakeDone:
			p.done = true
			// RFC 9001 §4.9.2: no more Handshake data; §5.7: 1-RTT now.
			p.readable = [3]bool{false, false, true}
		}
	}
}

// handshakeError closes with the CRYPTO_ERROR of the alert err carries.
func (p *quicPeer) handshakeError(err error) error {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return p.closeWith(0x100+uint64(alert), err)
	}
	return p.closeWith(protocolViolation, err)
}

func (p *quicPeer) recv() (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(p.sock, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n > maxFrame {
		return 0, nil, fmt.Errorf("frame of %d bytes", n)
	}
	body := make([]byte, n)
	_, err := io.ReadFull(p.sock, body)
	return head[0], body, err
}

// run completes the handshake and the packet exchange.
func (p *quicPeer) run() error {
	if err := p.conn.Start(context.Background()); err != nil {
		return p.handshakeError(err)
	}
	if err := p.drain(); err != nil {
		return err
	}
	for {
		if p.done {
			if !p.client && !p.ticketSent {
				opts := tls.QUICSessionTicketOptions{EarlyData: p.issueEarly}
				if p.issueEarly {
					opts.Extra = [][]byte{resumptionData, p.params}
				}
				if err := p.conn.SendSessionTicket(opts); err != nil {
					return err
				}
				p.ticketSent = true
				if err := p.drain(); err != nil {
					return err
				}
			}
			if !p.sentPacket {
				payload := serverPayload
				if p.client {
					payload = clientPayload
				}
				if p.oneRTTOut == nil {
					return errors.New("handshake complete without 1-RTT keys")
				}
				packet, err := p.oneRTTOut.seal(oneRTTPN, payload)
				if err != nil {
					return err
				}
				if err := p.send(frameOneRTTPacket, packet); err != nil {
					return err
				}
				p.sentPacket = true
			}
			if p.peerPacket {
				if p.multipath {
					return p.exerciseMultipath()
				}
				return nil
			}
		}
		kind, body, err := p.recv()
		if err != nil {
			return fmt.Errorf("receive: %w", err)
		}
		switch kind {
		case frameInitial, frameHandshake, frameOneRTT:
			if !p.readable[kind] {
				return p.violation("CRYPTO data at the %s level without its read keys", levelName(kind))
			}
			if n := len(p.levels); n == 0 || p.levels[n-1] != levelName(kind) {
				p.levels = append(p.levels, levelName(kind))
			}
			level := []tls.QUICEncryptionLevel{
				tls.QUICEncryptionLevelInitial,
				tls.QUICEncryptionLevelHandshake,
				tls.QUICEncryptionLevelApplication,
			}[kind]
			if err := p.conn.HandleData(level, body); err != nil {
				return p.handshakeError(err)
			}
			if err := p.drain(); err != nil {
				return err
			}
		case frameZeroRTTPacket:
			if p.client || p.earlyOpened || p.earlyDropped {
				return p.violation("unexpected 0-RTT packet")
			}
			if p.early == nil {
				p.earlyDropped = true
				continue
			}
			payload, err := p.early.open(zeroRTTPN, body)
			if err != nil || !bytes.Equal(payload, earlyPayload) {
				return p.violation("0-RTT packet does not open: %v", err)
			}
			p.earlyOpened = true
		case frameOneRTTPacket:
			// RFC 9001 §5.7: a server opens no 1-RTT packet before the
			// handshake is complete.
			if p.oneRTTIn == nil || p.peerPacket || (!p.client && !p.done) {
				return p.violation("unexpected 1-RTT packet")
			}
			want := clientPayload
			if p.client {
				want = serverPayload
			}
			payload, err := p.oneRTTIn.open(oneRTTPN, body)
			if err != nil || !bytes.Equal(payload, want) {
				return p.violation("1-RTT packet does not open: %v", err)
			}
			p.peerPacket = true
		case frameHSPacket:
			if p.hsIn == nil || !p.readable[frameHandshake] || p.peerHSPacket {
				return p.violation("unexpected Handshake packet")
			}
			want := clientHSPayload
			if p.client {
				want = serverHSPayload
			}
			payload, err := p.hsIn.open(handshakePN, body)
			if err != nil || !bytes.Equal(payload, want) {
				return p.violation("Handshake packet does not open: %v", err)
			}
			p.peerHSPacket = true
		case frameClose:
			if len(body) != 8 {
				return errors.New("close frame without a 64-bit code")
			}
			return &closeError{by: "peer", code: binary.BigEndian.Uint64(body)}
		default:
			return fmt.Errorf("unknown frame type 0x%02x", kind)
		}
	}
}

// The order of frames identifies each path. Use matching headers and
// payloads on both paths, so a path mismatch tests only nonce separation.
func (p *quicPeer) exerciseMultipath() error {
	if !bytes.Equal(p.params, p.parameters(!p.client)) {
		return p.violation("expected multipath transport parameters")
	}
	send, want := serverPayload, clientPayload
	if p.client {
		send, want = want, send
	}
	for phase, pair := range [][2]*protector{{p.oneRTTOut, p.oneRTTIn}, {p.nextOut, p.nextIn}} {
		pn := uint32(oneRTTPN + 1 + phase)
		out, in := pair[0], pair[1]
		if out == nil || in == nil {
			return errors.New("missing multipath keys")
		}
		for path := uint32(0); path <= 1; path++ {
			packet, err := out.sealPath(path, pn, phase != 0, send)
			if err != nil {
				return err
			}
			if err := p.send(frameOneRTTPacket, packet); err != nil {
				return err
			}
		}
		for path := uint32(0); path <= 1; path++ {
			kind, packet, err := p.recv()
			if err != nil {
				return err
			}
			if kind != frameOneRTTPacket {
				return p.violation("expected 1-RTT test packet")
			}
			payload, err := in.openPath(path, pn, phase != 0, packet)
			if err != nil || !bytes.Equal(payload, want) {
				return p.violation("wrong multipath payload on path %d, phase %d: %v", path, phase, err)
			}
			if _, err := in.openPath(path^1, pn, phase != 0, packet); err == nil {
				return p.violation("packet opened on wrong path")
			}
			if phase != 0 {
				if _, err := p.oneRTTIn.openPath(path, pn, true, packet); err == nil {
					return p.violation("packet opened under old key")
				}
			}
		}
	}
	return nil
}

// finish half-closes the connection and drains what the peer still sends.
func (p *quicPeer) finish() {
	p.conn.Close()
	if tcp, ok := p.sock.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	_ = p.sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.Copy(io.Discard, p.sock)
	p.sock.Close()
}

// report is the connection event.
func (p *quicPeer) report(role string, index int) (map[string]any, error) {
	state := p.conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial(exporterLabel, exporterCtx, 32)
	if err != nil {
		return nil, err
	}
	alpn := state.NegotiatedProtocol
	if alpn == "" {
		alpn = "none"
	}
	zeroRTT := "none"
	switch {
	case p.earlyAccepted || (p.earlyOffered && !p.earlyRejected):
		zeroRTT = "accepted"
	case p.earlyOffered || p.earlyDropped:
		zeroRTT = "rejected"
	}
	version := "v1"
	if p.v2 {
		version = "v2"
	}
	ev := map[string]any{
		"event":                     "connection",
		"role":                      role,
		"index":                     index,
		"transport":                 "quic-tls",
		"version":                   versionName(state.Version),
		"quic_version":              version,
		"suite":                     suiteName(state.CipherSuite),
		"group":                     groupName(state.CurveID),
		"handshake":                 handshakeKind(state),
		"peer_certificates":         len(state.PeerCertificates),
		"alpn":                      alpn,
		"exporter":                  hex.EncodeToString(exporter),
		"peer_transport_parameters": hex.EncodeToString(p.params),
		"crypto_levels":             strings.Join(p.levels, ","),
		"packet_opened":             p.peerPacket,
		"handshake_packet_opened":   p.peerHSPacket,
		"zero_rtt":                  zeroRTT,
		"ech_accepted":              state.ECHAccepted,
	}
	if p.multipath {
		ev["multipath_paths"] = 2
		ev["multipath_updates"] = 1
	}
	if !p.client {
		ev["zero_rtt_opened"] = p.earlyOpened
		ev["server_name"] = state.ServerName
		ev["zero_rtt_check"] = p.zeroRTTCheck
	}
	return ev, nil
}

// closedEvent reports a connection that ended with a close frame.
func closedEvent(role string, index int, err error) {
	var c *closeError
	if errors.As(err, &c) {
		emit(map[string]any{
			"event":   "closed",
			"role":    role,
			"index":   index,
			"by":      c.by,
			"code":    fmt.Sprintf("0x%04x", c.code),
			"message": c.Error(),
		})
	}
}

func quicServer(args []string) {
	fs := flag.NewFlagSet("quic-server", flag.ExitOnError)
	listen := fs.String("listen", ":4433", "address to listen on")
	var certs, keys multi
	fs.Var(&certs, "cert", "certificate chain (PEM), repeatable")
	fs.Var(&keys, "key", "private key (PEM), one per -cert")
	var alpn multi
	fs.Var(&alpn, "alpn", "ALPN protocol, repeatable")
	multipath := fs.Bool("quic-multipath", false, "exercise path-aware packet keys")
	v2 := fs.Bool("quic-v2", false, "use QUIC v2 packet protection and transport parameters")
	echConfig := fs.String("ech-config", "", "ECHConfig (binary)")
	echKey := fs.String("ech-key", "", "ECH private key (raw)")
	accept := fs.Int("accept", 1, "connections to serve")
	earlyData := fs.Bool("early-data", false, "issue tickets that allow 0-RTT")
	refuseEarly := fs.Bool("refuse-early-data", false, "refuse 0-RTT after checking the session")
	p256Only := fs.Bool("p256-only", false, "accept only P-256 key shares")
	_ = fs.Parse(args)
	if *multipath && *earlyData {
		fail(errors.New("multipath test fixtures exclude 0-RTT"))
	}

	config := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: alpn}
	if *p256Only {
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	}
	if len(certs) != len(keys) || len(certs) == 0 {
		fail(errors.New("-cert and -key go together"))
	}
	for i := range certs {
		pair, err := tls.LoadX509KeyPair(certs[i], keys[i])
		if err != nil {
			fail(err)
		}
		config.Certificates = append(config.Certificates, pair)
	}
	listening := map[string]any{"event": "listening"}
	if *echConfig != "" {
		cfg, err := os.ReadFile(*echConfig)
		if err != nil {
			fail(err)
		}
		key, err := os.ReadFile(*echKey)
		if err != nil {
			fail(err)
		}
		config.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{
			{Config: cfg, PrivateKey: key, SendAsRetry: true},
		}
		// The retry configurations: an ECHConfigList of the one config.
		list := binary.BigEndian.AppendUint16(nil, uint16(len(cfg)))
		listening["ech_config_list"] = hex.EncodeToString(append(list, cfg...))
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fail(err)
	}
	listening["addr"] = ln.Addr().String()
	emit(listening)
	failed := false
	for i := 0; i < *accept; i++ {
		sock, err := ln.Accept()
		if err != nil {
			fail(err)
		}
		_ = sock.SetDeadline(time.Now().Add(30 * time.Second))
		p := &quicPeer{
			multipath: *multipath,
			conn: tls.QUICServer(&tls.QUICConfig{
				TLSConfig:           config,
				EnableSessionEvents: *earlyData,
			}),
			sock:         sock,
			v2:           *v2,
			readable:     [3]bool{true, false, false},
			issueEarly:   *earlyData,
			refuseEarly:  *refuseEarly,
			zeroRTTCheck: "not-run",
		}
		p.conn.SetTransportParameters(p.parameters(p.client))
		err = p.run()
		var ev map[string]any
		if err == nil {
			ev, err = p.report("server", i)
		}
		p.finish()
		if err == nil {
			emit(ev)
			continue
		}
		closedEvent("server", i, err)
		var c *closeError
		// A client that refused our ECH rejection, before its retry.
		if errors.As(err, &c) && c.by == "peer" && c.code == echRequired {
			continue
		}
		emit(map[string]any{"event": "error", "index": i, "message": err.Error()})
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}

func quicClient(args []string) {
	fs := flag.NewFlagSet("quic-client", flag.ExitOnError)
	connect := fs.String("connect", "", "HOST:PORT")
	serverName := fs.String("server-name", "", "server name")
	ca := fs.String("ca", "", "trusted CA (PEM)")
	var alpn multi
	fs.Var(&alpn, "alpn", "ALPN protocol, repeatable")
	multipath := fs.Bool("quic-multipath", false, "exercise path-aware packet keys")
	v2 := fs.Bool("quic-v2", false, "use QUIC v2 packet protection and transport parameters")
	echList := fs.String("ech-config-list", "", "ECHConfigList (binary)")
	retry := fs.Bool("retry", false, "retry once with the retry configurations")
	connections := fs.Int("connections", 1, "connections; the later ones resume")
	earlyData := fs.Bool("early-data", false, "send a 0-RTT packet when resuming")
	wait := fs.Int("wait", 30, "seconds to wait for the server")
	_ = fs.Parse(args)
	if *multipath && *earlyData {
		fail(errors.New("multipath test fixtures exclude 0-RTT"))
	}

	pem, err := os.ReadFile(*ca)
	if err != nil {
		fail(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail(errors.New("no CA certificate"))
	}
	config := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         *serverName,
		RootCAs:            roots,
		NextProtos:         alpn,
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}
	if *echList != "" {
		list, err := os.ReadFile(*echList)
		if err != nil {
			fail(err)
		}
		config.EncryptedClientHelloConfigList = list
	}
	retried := false
	// i numbers attempts, as the server does: a retry after an ECH
	// rejection is connection 1.
	for i, completed := 0, 0; completed < *connections; i++ {
		sock, err := dial(*connect, time.Duration(*wait)*time.Second)
		if err != nil {
			fail(err)
		}
		_ = sock.SetDeadline(time.Now().Add(30 * time.Second))
		p := &quicPeer{
			multipath: *multipath,
			conn:      tls.QUICClient(&tls.QUICConfig{TLSConfig: config}),
			sock:      sock,
			client:    true,
			v2:        *v2,
			readable:  [3]bool{true, false, false},
			sendEarly: *earlyData,
		}
		p.conn.SetTransportParameters(p.parameters(p.client))
		err = p.run()
		var ev map[string]any
		if err == nil {
			ev, err = p.report("client", i)
		}
		p.finish()
		if err == nil {
			emit(ev)
			completed++
			continue
		}
		closedEvent("client", i, err)
		var rejected *tls.ECHRejectionError
		if !errors.As(err, &rejected) {
			fail(fmt.Errorf("connection %d: %w", i, err))
		}
		emit(map[string]any{
			"event":             "ech-rejected",
			"index":             i,
			"code":              closeCode(err),
			"retry_configs":     len(rejected.RetryConfigList) > 0,
			"retry_config_list": hex.EncodeToString(rejected.RetryConfigList),
		})
		if !*retry || retried || len(rejected.RetryConfigList) == 0 {
			fail(fmt.Errorf("connection %d: ECH rejected", i))
		}
		retried = true
		config = config.Clone()
		config.EncryptedClientHelloConfigList = rejected.RetryConfigList
	}
}

func closeCode(err error) string {
	var c *closeError
	if errors.As(err, &c) {
		return fmt.Sprintf("0x%04x", c.code)
	}
	return "none"
}

func dial(addr string, wait time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(wait)
	for {
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err == nil || time.Now().After(deadline) {
			return conn, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}
