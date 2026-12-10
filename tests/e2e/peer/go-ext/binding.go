package main

// RFC 8844: external_id_hash and external_session_id, checked by the
// patched crypto/tls (Config.ExternalBinding) and again here.

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
)

type bindingMode struct {
	idHash, sessionID, peerIDHash, peerSessionID string
	require                                      bool
}

func (m *bindingMode) flags(fs *flag.FlagSet) {
	fs.StringVar(&m.idHash, "id-hash", "empty", "own external_id_hash: hex, or empty")
	fs.StringVar(&m.sessionID, "session-id", "", "own external_session_id (none when empty)")
	fs.StringVar(&m.peerIDHash, "peer-id-hash", "", "expected peer external_id_hash: hex, or empty")
	fs.StringVar(&m.peerSessionID, "peer-session-id", "", "expected peer external_session_id")
	fs.BoolVar(&m.require, "require", false, "refuse a peer that omits an expected extension")
}

func decodeHash(v string) ([]byte, error) {
	if v == "empty" {
		return []byte{}, nil
	}
	return hex.DecodeString(v)
}

func showHash(v []byte) string {
	if v == nil {
		return "none"
	}
	if len(v) == 0 {
		return "empty"
	}
	return hex.EncodeToString(v)
}

func showID(v []byte) string {
	if v == nil {
		return "none"
	}
	return string(v)
}

func (m *bindingMode) configure(p *peer, c *tls.Config) error {
	own, err := decodeHash(m.idHash)
	if err != nil {
		return err
	}
	b := &tls.ExternalBinding{
		IDHash: own, SessionID: []byte(m.sessionID),
		PeerSessionID: []byte(m.peerSessionID), RequirePeerSupport: m.require,
	}
	if m.peerIDHash != "" {
		b.CheckPeerIDHash = true
		if b.PeerIDHash, err = decodeHash(m.peerIDHash); err != nil {
			return err
		}
	}
	c.ExternalBinding = b
	return nil
}

func (m *bindingMode) check(p *peer, index int, cs tls.ConnectionState) error {
	// The patch already refused a value that differs; a success also
	// needs the values to have been received.
	if m.peerIDHash != "" {
		want, _ := decodeHash(m.peerIDHash)
		if cs.PeerExternalIDHash == nil || !bytes.Equal(cs.PeerExternalIDHash, want) {
			return fmt.Errorf("peer's external_id_hash %s, expected %s",
				showHash(cs.PeerExternalIDHash), m.peerIDHash)
		}
	}
	if m.peerSessionID != "" && string(cs.PeerExternalSessionID) != m.peerSessionID {
		return fmt.Errorf("peer's external_session_id %s, expected %s",
			showID(cs.PeerExternalSessionID), m.peerSessionID)
	}
	if m.peerIDHash == "" && m.peerSessionID == "" {
		return errors.New("nothing to check: give -peer-id-hash or -peer-session-id")
	}
	return nil
}

func (m *bindingMode) verified(p *peer, cs tls.ConnectionState) string {
	sent := m.sessionID
	if sent == "" {
		sent = "none"
	}
	return fmt.Sprintf("verified %s, received external_id_hash %s and external_session_id %s "+
		"as expected, sent external_id_hash %s and external_session_id %s",
		versionName(cs.Version), showHash(cs.PeerExternalIDHash),
		showID(cs.PeerExternalSessionID), m.idHash, sent)
}
