package main

// RFC 9162 (Certificate Transparency 2.0) transparency_info. A server
// sends a TransItemList from a file (Certificate.TransparencyInfo of the
// patched crypto/tls); a client offers the extension
// (Config.RequestTransparencyInfo) and verifies the list itself, written
// from RFC 9162: each x509_sct_v2's signature over the leaf's
// x509_entry_v2 with its log's key (Sections 4.7, 4.8), each
// signed_tree_head_v2's signature (Section 4.10) and each
// inclusion_proof_v2 against a verified tree head of its log (Sections
// 2.1.3.2, 4.12). The logs are those of ct-logs.py.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// TransItem types (RFC 9162, Section 4.5).
const (
	x509EntryV2      = 0x0100
	x509SCTV2        = 0x0102
	signedTreeHeadV2 = 0x0104
	inclusionProofV2 = 0x0106
)

type ctMode struct {
	list, logDir     string
	minSCTs          int
	requireInclusion bool
	result           ctResult
}

type ctResult struct {
	scts, logs, heads, proven int
}

func (m *ctMode) flags(fs *flag.FlagSet) {
	fs.StringVar(&m.list, "list", "", "server: the TransItemList to send")
	fs.StringVar(&m.logDir, "logs", "/pki/ct", "client: the logs' IDs and keys")
	fs.IntVar(&m.minSCTs, "min-scts", 2, "client: SCTs that must verify, from as many logs")
	fs.BoolVar(&m.requireInclusion, "require-inclusion", true,
		"client: every verified SCT needs a verified inclusion proof")
}

func (m *ctMode) configure(p *peer, c *tls.Config) error {
	if p.role == "server" {
		list, err := os.ReadFile(m.list)
		if err != nil {
			return err
		}
		c.Certificates[0].TransparencyInfo = list
		return nil
	}
	logs, err := loadLogs(m.logDir)
	if err != nil {
		return err
	}
	c.RequestTransparencyInfo = true
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.TransparencyInfo == nil {
			return errors.New("transparency_info: the server sent none")
		}
		if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) < 2 {
			return errors.New("transparency_info: no verified chain with an issuer")
		}
		r, err := verifyTransItemList(cs.TransparencyInfo, logs,
			cs.VerifiedChains[0][0], cs.VerifiedChains[0][1], time.Now())
		if err != nil {
			return fmt.Errorf("transparency_info: %w", err)
		}
		if r.scts < m.minSCTs || r.logs < m.minSCTs {
			return fmt.Errorf("transparency_info: %d SCTs from %d logs verified, %d required",
				r.scts, r.logs, m.minSCTs)
		}
		if m.requireInclusion && r.proven < r.scts {
			return fmt.Errorf("transparency_info: inclusion proven for %d of %d SCTs",
				r.proven, r.scts)
		}
		m.result = r
		return nil
	}
	return nil
}

func (m *ctMode) check(p *peer, index int, cs tls.ConnectionState) error { return nil }

func (m *ctMode) verified(p *peer, cs tls.ConnectionState) string {
	if p.role == "server" {
		// No length: the ECDSA log's signatures vary in length.
		return fmt.Sprintf("verified %s, transparency_info sent (%s)",
			versionName(cs.Version), filepath.Base(m.list))
	}
	r := m.result
	return fmt.Sprintf("verified %s, transparency_info: %d SCTs from %d logs verified over "+
		"the leaf, inclusion proven for %d against %d verified signed tree heads",
		versionName(cs.Version), r.scts, r.logs, r.proven, r.heads)
}

// ctLog is a trusted log: its ID (the OID's contents) and key.
type ctLog struct {
	id  []byte
	key any // *ecdsa.PublicKey or ed25519.PublicKey
}

func loadLogs(dir string) ([]ctLog, error) {
	var logs []ctLog
	for _, name := range []string{"p256", "ed25519"} {
		id, err := os.ReadFile(filepath.Join(dir, name+"-id.bin"))
		if err != nil {
			return nil, err
		}
		spki, err := os.ReadFile(filepath.Join(dir, name+"-spki.der"))
		if err != nil {
			return nil, err
		}
		key, err := x509.ParsePKIXPublicKey(spki)
		if err != nil {
			return nil, err
		}
		logs = append(logs, ctLog{id, key})
	}
	return logs, nil
}

func (l ctLog) verify(message, signature []byte) bool {
	switch key := l.key.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(message)
		return ecdsa.VerifyASN1(key, digest[:], signature)
	case ed25519.PublicKey:
		return ed25519.Verify(key, message, signature)
	}
	return false
}

// reader reads the TLS presentation language.
type reader struct {
	b   []byte
	err bool
}

func (r *reader) take(n int) []byte {
	if r.err || n > len(r.b) {
		r.err = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) uint(n int) uint64 {
	var v uint64
	for _, b := range r.take(n) {
		v = v<<8 | uint64(b)
	}
	return v
}

func (r *reader) vector(lenBytes int) []byte { return r.take(int(r.uint(lenBytes))) }

func vector(data []byte, lenBytes int) []byte {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(data)))
	return append(l[8-lenBytes:], data...)
}

type sct struct {
	log        ctLog
	timestamp  uint64
	extensions []byte
	entry      []byte // the x509_entry_v2 it signs
}

type treeHead struct {
	timestamp, size uint64
	root            []byte
}

type proof struct {
	logID           []byte
	size, leafIndex uint64
	path            [][]byte
}

func findLog(logs []ctLog, id []byte) (ctLog, bool) {
	for _, l := range logs {
		if bytes.Equal(l.id, id) {
			return l, true
		}
	}
	return ctLog{}, false
}

// verifyTransItemList verifies what it can of list for leaf, issued by
// issuer. An item of a log not trusted is skipped; an SCT, tree head or
// proof that does not verify is an error.
func verifyTransItemList(list []byte, logs []ctLog, leaf, issuer *x509.Certificate, now time.Time) (ctResult, error) {
	var res ctResult
	r := &reader{b: list}
	items := r.vector(2)
	if r.err || len(r.b) != 0 || len(items) == 0 {
		return res, errors.New("malformed TransItemList")
	}
	issuerKeyHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	var scts []sct
	heads := map[string][]treeHead{}
	var proofs []proof
	for ir := (&reader{b: items}); len(ir.b) > 0; {
		item := &reader{b: ir.vector(2)}
		if ir.err {
			return res, errors.New("malformed TransItemList")
		}
		kind := item.uint(2)
		switch kind {
		case x509SCTV2:
			id := item.vector(1)
			ts := item.uint(8)
			ext := item.vector(2)
			sig := item.vector(2)
			if item.err || len(item.b) != 0 {
				return res, errors.New("malformed x509_sct_v2")
			}
			log, ok := findLog(logs, id)
			if !ok {
				continue
			}
			// TimestampedCertificateEntryDataV2 of the leaf, in a TransItem.
			entry := binary.BigEndian.AppendUint16(nil, x509EntryV2)
			entry = binary.BigEndian.AppendUint64(entry, ts)
			entry = append(entry, vector(issuerKeyHash[:], 1)...)
			entry = append(entry, vector(leaf.RawTBSCertificate, 3)...)
			entry = append(entry, vector(ext, 2)...)
			if !log.verify(entry, sig) {
				return res, fmt.Errorf("SCT signature of log %x does not verify over the leaf", id)
			}
			if ts > uint64(now.UnixMilli()) {
				return res, fmt.Errorf("SCT of log %x is from the future", id)
			}
			scts = append(scts, sct{log, ts, ext, entry})
		case signedTreeHeadV2:
			id := item.vector(1)
			head := item.b
			ts := item.uint(8)
			size := item.uint(8)
			root := item.vector(1)
			item.vector(2) // sth_extensions
			if item.err {
				return res, errors.New("malformed signed_tree_head_v2")
			}
			head = head[:len(head)-len(item.b)]
			sig := item.vector(2)
			if item.err || len(item.b) != 0 {
				return res, errors.New("malformed signed_tree_head_v2")
			}
			log, ok := findLog(logs, id)
			if !ok {
				continue
			}
			if !log.verify(head, sig) {
				return res, fmt.Errorf("tree head signature of log %x does not verify", id)
			}
			heads[string(id)] = append(heads[string(id)], treeHead{ts, size, root})
			res.heads++
		case inclusionProofV2:
			p := proof{logID: item.vector(1), size: item.uint(8), leafIndex: item.uint(8)}
			nodes := &reader{b: item.vector(2)}
			for len(nodes.b) > 0 {
				p.path = append(p.path, nodes.vector(1))
			}
			if item.err || nodes.err || len(item.b) != 0 {
				return res, errors.New("malformed inclusion_proof_v2")
			}
			proofs = append(proofs, p)
		default:
			// Other items (consistency proofs, precertificate SCTs) are
			// not used here.
		}
	}
	distinct := map[string]bool{}
	for _, s := range scts {
		res.scts++
		distinct[string(s.log.id)] = true
		leafHash := sha256.Sum256(append([]byte{0}, s.entry...))
		if provenIn(s, leafHash[:], proofs, heads[string(s.log.id)]) {
			res.proven++
		}
	}
	res.logs = len(distinct)
	return res, nil
}

// provenIn reports whether one of proofs proves the SCT's entry in a tree
// head of its log no older than the SCT.
func provenIn(s sct, leafHash []byte, proofs []proof, heads []treeHead) bool {
	for _, p := range proofs {
		if !bytes.Equal(p.logID, s.log.id) {
			continue
		}
		for _, h := range heads {
			if h.size == p.size && h.timestamp >= s.timestamp &&
				verifyInclusion(leafHash, p.leafIndex, p.size, p.path, h.root) {
				return true
			}
		}
	}
	return false
}

// verifyInclusion is the algorithm of RFC 9162, Section 2.1.3.2.
func verifyInclusion(hash []byte, leafIndex, treeSize uint64, path [][]byte, root []byte) bool {
	if leafIndex >= treeSize {
		return false
	}
	fn, sn := leafIndex, treeSize-1
	r := hash
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, root)
}

func nodeHash(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}
