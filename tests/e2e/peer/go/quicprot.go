// QUIC packet and header protection (RFC 9001 §5.1, §5.3, §5.4) for the
// test packets of quic.go, derived here from the secrets crypto/tls hands out
// (QUICSetReadSecret, QUICSetWriteSecret), independently of browntls.
// `go-peer selftest` checks this code against RFC 9001 Appendix A; the image
// build runs it, so a wrong derivation fails the build.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
)

// The packet number of the test packet at each level, as in
// crates/browntls-e2e/src/quic_wire.rs: non-zero, so the nonce is the IV
// XORed with it.
const (
	zeroRTTPN   = 7
	handshakePN = 0x0102
	oneRTTPN    = 0x1a2b
	pnOffset    = 9
	// RFC 9001 §5.4.2: the sample starts four bytes after the packet
	// number offset, here right after the header.
	sampleOffset = pnOffset + 4
)

// packetHeader is the unprotected header of test packet pn: a short header
// with a 4-byte packet number (0x43), an 8-byte connection ID, then pn.
func packetHeader(pn uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte("\x43quic-e2e"), pn)
}

// protector is one direction's packet and header protection.
type protector struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

// expandLabel is HKDF-Expand-Label (RFC 8446 §7.1) with an empty context.
func expandLabel(h func() hash.Hash, secret []byte, label string, n int) ([]byte, error) {
	full := "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(full))}
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(h, secret, string(info), n)
}

// packetKeys derives packet protection keys from a traffic secret
// (RFC 9001 §5.1 and RFC 9369 §3.3.2).
func packetKeys(suite uint16, secret []byte, v2 bool) (key, iv, hp []byte, err error) {
	var h func() hash.Hash
	var keyLen int
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		h, keyLen = sha256.New, 16
	case tls.TLS_AES_256_GCM_SHA384:
		h, keyLen = sha512.New384, 32
	default:
		err = fmt.Errorf("the packet check needs an AES-GCM suite, not %s", suiteName(suite))
		return
	}
	prefix := "quic "
	if v2 {
		prefix = "quicv2 "
	}
	if key, err = expandLabel(h, secret, prefix+"key", keyLen); err != nil {
		return
	}
	if iv, err = expandLabel(h, secret, prefix+"iv", 12); err != nil {
		return
	}
	hp, err = expandLabel(h, secret, prefix+"hp", keyLen)
	return
}

func newProtector(suite uint16, secret []byte, v2 bool) (*protector, error) {
	key, iv, hpKey, err := packetKeys(suite, secret, v2)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	return &protector{aead: aead, iv: iv, hp: hp}, nil
}

// RFC 10069 §2.4. Path zero is the RFC 9001 §5.3 nonce.
func (p *protector) nonce(path uint32, pn uint64) []byte {
	nonce := append([]byte{}, p.iv...)
	var n [12]byte
	binary.BigEndian.PutUint32(n[:4], path)
	binary.BigEndian.PutUint64(n[4:], pn)
	for i := range n {
		nonce[i] ^= n[i]
	}
	return nonce
}

// headerMask is the five-byte AES header protection mask of a sample (RFC
// 9001 §5.4.3).
func (p *protector) headerMask(sample []byte) []byte {
	var mask [16]byte
	p.hp.Encrypt(mask[:], sample)
	return mask[:5]
}

// mask applies or removes header protection (RFC 9001 §5.4.1). It handles
// only the test packets: the fixed short header (0x43, five protected
// bits) with a 4-byte packet number at pnOffset, so the length of the
// packet number need not be read from the first byte.
func (p *protector) mask(packet []byte) error {
	if len(packet) < sampleOffset+16 {
		return errors.New("test packet too short to sample")
	}
	mask := p.headerMask(packet[sampleOffset : sampleOffset+16])
	packet[0] ^= mask[0] & 0x1f
	for i := 0; i < 4; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return nil
}

// seal protects payload as test packet pn.
func (p *protector) seal(pn uint32, payload []byte) ([]byte, error) {
	return p.sealPath(0, pn, false, payload)
}

func testHeader(pn uint32, phase bool) []byte {
	header := packetHeader(pn)
	if phase {
		header[0] |= 4
	}
	return header
}

func (p *protector) sealPath(path, pn uint32, phase bool, payload []byte) ([]byte, error) {
	header := testHeader(pn, phase)
	packet := p.aead.Seal(append([]byte{}, header...), p.nonce(path, uint64(pn)), payload, header)
	return packet, p.mask(packet)
}

// open removes the protection of test packet pn and checks its header.
func (p *protector) open(pn uint32, packet []byte) ([]byte, error) {
	return p.openPath(0, pn, false, packet)
}

func (p *protector) openPath(path, pn uint32, phase bool, packet []byte) ([]byte, error) {
	packet = append([]byte{}, packet...)
	if err := p.mask(packet); err != nil {
		return nil, err
	}
	if !bytes.Equal(packet[:sampleOffset], testHeader(pn, phase)) {
		return nil, fmt.Errorf("test packet header %x after removing header protection", packet[:sampleOffset])
	}
	return p.aead.Open(nil, p.nonce(path, uint64(pn)), packet[sampleOffset:], packet[:sampleOffset])
}

// Derive one ordinary 1-RTT update, retaining the initial header key.
func (p *protector) updated(suite uint16, secret []byte, v2 bool) (*protector, error) {
	label := "quic ku"
	if v2 {
		label = "quicv2 ku"
	}
	h := sha256.New
	if suite == tls.TLS_AES_256_GCM_SHA384 {
		h = sha512.New384
	}
	traffic, err := expandLabel(h, secret, label, h().Size())
	if err != nil {
		return nil, err
	}
	next, err := newProtector(suite, traffic, v2)
	if err != nil {
		return nil, err
	}
	next.hp = p.hp
	return next, nil
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type initialVector struct {
	rfc                    string
	v2                     bool
	salt, key, iv, hp      string
	clientSample, clientHP string
	serverHeader, packet   string
}

// selftest checks the client Initial derivation (A.1), client header
// protection mask (A.2), and protected server Initial (A.3).
func selftest() error {
	example := protector{iv: unhex("6b26114b9cba2b63a9e8dd4f")}
	if !bytes.Equal(example.nonce(3, 54321), unhex("6b2611489cba2b63a9e8097e")) {
		return errors.New("RFC 10069 section 2.4 nonce mismatch")
	}
	vectors := []initialVector{
		{
			rfc:          "RFC 9001",
			salt:         "38762cf7f55934b34d179ae6a4c80cadccbb7f0a",
			key:          "1f369613dd76d5467730efcbe3b1a22d",
			iv:           "fa044b2f42a3fd3b46fb255c",
			hp:           "9f50449e04a0e810283a1e9933adedd2",
			clientSample: "d1b1c98dd7689fb8ec11d242b123dc9b",
			clientHP:     "437b9aec36",
			serverHeader: "c1000000010008f067a5502a4262b50040750001",
			packet: "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a" +
				"5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3" +
				"dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84" +
				"022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4" +
				"2158407dd074ee",
		},
		{
			rfc:          "RFC 9369",
			v2:           true,
			salt:         "0dede3def700a6db819381be6e269dcbf9bd2ed9",
			key:          "8b1a0bc121284290a29e0971b5cd045d",
			iv:           "91f73e2351d8fa91660e909f",
			hp:           "45b95e15235d6f45a6b19cbcb0294ba9",
			clientSample: "ffe67b6abcdb4298b485dd04de806071",
			clientHP:     "94a0c95e80",
			serverHeader: "d16b3343cf0008f067a5502a4262b50040750001",
			packet: "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698" +
				"baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17" +
				"f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2" +
				"c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8" +
				"4bed8521e2e140",
		},
	}
	for _, vector := range vectors {
		if err := checkInitial(vector); err != nil {
			return fmt.Errorf("%s %w", vector.rfc, err)
		}
	}
	return nil
}

func checkInitial(vector initialVector) error {
	initial, err := hkdf.Extract(sha256.New, unhex("8394c8f03e515708"), unhex(vector.salt))
	if err != nil {
		return err
	}
	clientSecret, err := expandLabel(sha256.New, initial, "client in", 32)
	if err != nil {
		return err
	}
	key, iv, hp, err := packetKeys(tls.TLS_AES_128_GCM_SHA256, clientSecret, vector.v2)
	if err != nil {
		return err
	}
	for _, c := range []struct {
		what      string
		got, want []byte
	}{
		{"client Initial key", key, unhex(vector.key)},
		{"client Initial iv", iv, unhex(vector.iv)},
		{"client Initial hp", hp, unhex(vector.hp)},
	} {
		if !bytes.Equal(c.got, c.want) {
			return fmt.Errorf("A.1 %s: %x, want %x", c.what, c.got, c.want)
		}
	}
	client, err := newProtector(tls.TLS_AES_128_GCM_SHA256, clientSecret, vector.v2)
	if err != nil {
		return err
	}
	mask := client.headerMask(unhex(vector.clientSample))
	if want := unhex(vector.clientHP); !bytes.Equal(mask, want) {
		return fmt.Errorf("A.2 header protection mask: %x, want %x", mask, want)
	}

	serverSecret, err := expandLabel(sha256.New, initial, "server in", 32)
	if err != nil {
		return err
	}
	server, err := newProtector(tls.TLS_AES_128_GCM_SHA256, serverSecret, vector.v2)
	if err != nil {
		return err
	}
	header := unhex(vector.serverHeader)
	payload := unhex("02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739" +
		"88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94" +
		"0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00" +
		"020304")
	want := unhex(vector.packet)
	packet := server.aead.Seal(append([]byte{}, header...), server.nonce(0, 1), payload, header)
	// A long header protects four bits of the first byte; the packet
	// number (2 bytes) ends the header.
	m := server.headerMask(packet[len(header)-2+4 : len(header)-2+4+16])
	packet[0] ^= m[0] & 0x0f
	packet[len(header)-2] ^= m[1]
	packet[len(header)-1] ^= m[2]
	if !bytes.Equal(packet, want) {
		return fmt.Errorf("A.3 server Initial packet: %x, want %x", packet, want)
	}
	return nil
}
