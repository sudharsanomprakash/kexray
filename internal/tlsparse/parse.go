// Package tlsparse extracts key-exchange facts from the cleartext part of TLS
// handshakes (ClientHello, ServerHello, and the TLS 1.2 server flight).
//
// It works on reassembled TCP byte streams and is incremental: callers pass
// the contiguous prefix of a stream seen so far and get back whatever could be
// parsed plus whether more bytes are still needed.
package tlsparse

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
)

const (
	recordChangeCipherSpec = 20
	recordAlert            = 21
	recordHandshake        = 22
	recordApplicationData  = 23

	msgClientHello       = 1
	msgServerHello       = 2
	msgCertificate       = 11
	msgServerKeyExchange = 12
	msgServerHelloDone   = 14

	extServerName          = 0
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extALPN                = 16
	extSupportedVersions   = 43
	extKeyShare            = 51

	// maxHandshakeBytes caps how much handshake data we will buffer per side.
	maxHandshakeBytes = 64 << 10
)

// helloRetryRandom is the special ServerHello.random that marks a
// HelloRetryRequest (RFC 8446 section 4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ErrNotTLS is returned when the stream does not start with a TLS handshake.
var ErrNotTLS = errors.New("not a TLS handshake stream")

// ClientHello holds the fields of a ClientHello that matter for PQ readiness.
type ClientHello struct {
	Random        []byte
	LegacyVersion uint16
	SNI           string
	ALPN          []string
	Versions      []uint16 // supported_versions, GREASE removed
	CipherSuites  []uint16
	Groups        []uint16 // supported_groups, GREASE removed
	KeyShares     []uint16 // groups the client sent key shares for
	SigAlgs       []uint16
	// Retried is set when a second ClientHello followed a HelloRetryRequest.
	Retried bool
}

// ServerFlight holds what a passive observer can learn from the server side.
type ServerFlight struct {
	Version     uint16 // negotiated version
	CipherSuite uint16
	// Group is the negotiated key-exchange group, if visible. In TLS 1.3 it
	// comes from ServerHello.key_share; in TLS 1.2 from ServerKeyExchange.
	Group    uint16
	HasGroup bool
	// DHPrimeBits is the size of the finite-field Diffie-Hellman prime a TLS
	// 1.2 DHE server sent in ServerKeyExchange (0 if not DHE or not seen).
	// TLS 1.2 DHE has no named group: the server picks its own parameters.
	DHPrimeBits int
	// HRR is set when the server sent a HelloRetryRequest (asking the client
	// for a different key share), and HRRGroup is the group it asked for.
	HRR      bool
	HRRGroup uint16
	// Certificates is the server chain; only visible for TLS 1.2 and below.
	Certificates []*x509.Certificate
}

// ParseClient parses a client->server stream prefix. done is true once the
// (final) ClientHello has been parsed.
func ParseClient(stream []byte) (ch *ClientHello, done bool, err error) {
	msgs, more, err := handshakeMessages(stream)
	if err != nil {
		return nil, false, err
	}
	for i, m := range msgs {
		if m.typ != msgClientHello {
			if i == 0 {
				return nil, false, ErrNotTLS
			}
			continue
		}
		if ch == nil {
			ch, err = parseClientHello(m.body)
			if err != nil {
				return nil, false, err
			}
		} else {
			ch.Retried = true
		}
	}
	if ch == nil {
		return nil, false, nil
	}
	// A client stream only contains further cleartext ClientHellos after an
	// HRR, which we cannot know about from this side; one ClientHello is
	// enough to call the client side done.
	_ = more
	return ch, true, nil
}

// ParseServer parses a server->client stream prefix. done is true once
// everything a passive observer can learn has been seen.
func ParseServer(stream []byte) (sf *ServerFlight, done bool, err error) {
	msgs, more, err := handshakeMessages(stream)
	if err != nil {
		return nil, false, err
	}
	if len(msgs) > 0 && msgs[0].typ != msgServerHello {
		return nil, false, ErrNotTLS
	}
	var cipherIsECDHE, cipherIsDHE bool
	for _, m := range msgs {
		switch m.typ {
		case msgServerHello:
			hello, hrr, err := parseServerHello(m.body)
			if err != nil {
				return nil, false, err
			}
			if sf == nil {
				sf = &ServerFlight{}
			}
			if hrr {
				sf.HRR = true
				sf.HRRGroup = hello.Group
				continue
			}
			prevHRR, prevHRRGroup := sf.HRR, sf.HRRGroup
			*sf = *hello
			sf.HRR, sf.HRRGroup = prevHRR, prevHRRGroup
			_, cipherIsECDHE = suiteKex(sf.CipherSuite)
			cipherIsDHE = SuiteIsFFDHE(sf.CipherSuite)
			if sf.Version >= 0x0304 {
				// Everything after ServerHello is encrypted in TLS 1.3.
				return sf, true, nil
			}
		case msgCertificate:
			if sf != nil {
				sf.Certificates = parseCertificateList(m.body)
			}
		case msgServerKeyExchange:
			if sf != nil && cipherIsECDHE && len(m.body) >= 3 && m.body[0] == 3 {
				sf.Group = uint16(m.body[1])<<8 | uint16(m.body[2])
				sf.HasGroup = true
			}
			if sf != nil && cipherIsDHE {
				// ServerDHParams: dh_p<1..2^16-1>, dh_g, dh_Ys (RFC 5246 7.4.3).
				r := reader{b: m.body}
				p := r.vec16()
				for len(p) > 0 && p[0] == 0 {
					p = p[1:]
				}
				if !r.err && len(p) > 0 {
					sf.DHPrimeBits = len(p)*8 - leadingZeros(p[0])
				}
			}
		case msgServerHelloDone:
			if sf != nil {
				return sf, true, nil
			}
		}
	}
	if sf != nil && !more {
		// Stream moved past the cleartext handshake (CCS/app data) or ended.
		return sf, true, nil
	}
	return sf, false, nil
}

type hsMessage struct {
	typ  byte
	body []byte
}

// handshakeMessages walks TLS records from the start of stream, concatenates
// handshake-record payloads and splits them into handshake messages. more is
// true when the cleartext handshake may continue beyond the available bytes.
func handshakeMessages(stream []byte) (msgs []hsMessage, more bool, err error) {
	if len(stream) >= 1 && stream[0] != recordHandshake {
		return nil, false, ErrNotTLS
	}
	if len(stream) >= 2 && stream[1] != 3 {
		return nil, false, ErrNotTLS
	}
	var payload []byte
	more = true
	afterCCS := false
	off := 0
	for off+5 <= len(stream) {
		typ := stream[off]
		n := int(stream[off+3])<<8 | int(stream[off+4])
		if stream[off+1] != 3 || n > 1<<14+2048 {
			return nil, false, ErrNotTLS
		}
		if off+5+n > len(stream) {
			break // partial record
		}
		rec := stream[off+5 : off+5+n]
		off += 5 + n
		switch typ {
		case recordHandshake:
			if afterCCS && !plaintextHello(rec) {
				// TLS 1.2: handshake records after CCS are encrypted.
				more = false
				break
			}
			payload = append(payload, rec...)
			if len(payload) > maxHandshakeBytes {
				more = false
			}
		case recordChangeCipherSpec:
			// TLS 1.3 middlebox-compat CCS: skip. In TLS 1.2 the handshake
			// becomes encrypted after it, but the server flight we need
			// precedes it. Only a HelloRetryRequest exchange sends further
			// cleartext hellos after a CCS.
			afterCCS = true
			continue
		case recordAlert, recordApplicationData:
			more = false
		default:
			return nil, false, ErrNotTLS
		}
		if !more {
			break
		}
	}
	for len(payload) >= 4 {
		n := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
		if len(payload) < 4+n {
			break
		}
		msgs = append(msgs, hsMessage{typ: payload[0], body: payload[4 : 4+n]})
		payload = payload[4+n:]
	}
	return msgs, more, nil
}

// plaintextHello reports whether a record after CCS is a cleartext
// ClientHello/ServerHello (the HelloRetryRequest case) rather than
// encrypted handshake data.
func plaintextHello(rec []byte) bool {
	if len(rec) < 4 || (rec[0] != msgClientHello && rec[0] != msgServerHello) {
		return false
	}
	n := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
	return n == len(rec)-4
}

func parseClientHello(b []byte) (*ClientHello, error) {
	r := reader{b: b}
	ch := &ClientHello{}
	ch.LegacyVersion = r.u16()
	ch.Random = append([]byte(nil), r.bytes(32)...)
	r.vec8()                       // session id
	suites := reader{b: r.vec16()} // cipher suites
	for !suites.empty() {
		if s := suites.u16(); !isGREASE(s) {
			ch.CipherSuites = append(ch.CipherSuites, s)
		}
	}
	r.vec8() // compression methods
	if r.err {
		return nil, errors.New("truncated ClientHello")
	}
	if r.empty() {
		return ch, nil // no extensions (very old clients)
	}
	exts := reader{b: r.vec16()}
	for !exts.empty() && !exts.err {
		typ := exts.u16()
		data := reader{b: exts.vec16()}
		switch typ {
		case extServerName:
			list := reader{b: data.vec16()}
			for !list.empty() && !list.err {
				nameType := list.u8()
				name := list.vec16()
				if nameType == 0 && ch.SNI == "" {
					ch.SNI = string(name)
				}
			}
		case extSupportedGroups:
			list := reader{b: data.vec16()}
			for !list.empty() && !list.err {
				if g := list.u16(); !isGREASE(g) {
					ch.Groups = append(ch.Groups, g)
				}
			}
		case extSignatureAlgorithms:
			list := reader{b: data.vec16()}
			for !list.empty() && !list.err {
				ch.SigAlgs = append(ch.SigAlgs, list.u16())
			}
		case extALPN:
			list := reader{b: data.vec16()}
			for !list.empty() && !list.err {
				ch.ALPN = append(ch.ALPN, string(list.vec8()))
			}
		case extSupportedVersions:
			list := reader{b: data.vec8()}
			for !list.empty() && !list.err {
				if v := list.u16(); !isGREASE(v) {
					ch.Versions = append(ch.Versions, v)
				}
			}
		case extKeyShare:
			list := reader{b: data.vec16()}
			for !list.empty() && !list.err {
				g := list.u16()
				list.vec16()
				if !isGREASE(g) {
					ch.KeyShares = append(ch.KeyShares, g)
				}
			}
		}
	}
	if exts.err {
		return nil, errors.New("malformed ClientHello extensions")
	}
	return ch, nil
}

func parseServerHello(b []byte) (sf *ServerFlight, hrr bool, err error) {
	r := reader{b: b}
	sf = &ServerFlight{}
	sf.Version = r.u16()
	random := r.bytes(32)
	hrr = bytes.Equal(random, helloRetryRandom)
	r.vec8() // session id
	sf.CipherSuite = r.u16()
	r.u8() // compression
	if r.err {
		return nil, false, errors.New("truncated ServerHello")
	}
	if r.empty() {
		return sf, hrr, nil
	}
	exts := reader{b: r.vec16()}
	for !exts.empty() && !exts.err {
		typ := exts.u16()
		data := reader{b: exts.vec16()}
		switch typ {
		case extSupportedVersions:
			sf.Version = data.u16()
		case extKeyShare:
			// ServerHello: group + key_exchange; HRR: just the group.
			sf.Group = data.u16()
			sf.HasGroup = !data.err
		}
	}
	if exts.err {
		return nil, false, errors.New("malformed ServerHello extensions")
	}
	return sf, hrr, nil
}

func parseCertificateList(b []byte) []*x509.Certificate {
	r := reader{b: b}
	list := reader{b: r.vec24()}
	var certs []*x509.Certificate
	for !list.empty() && !list.err {
		der := list.vec24()
		if c, err := x509.ParseCertificate(der); err == nil {
			certs = append(certs, c)
		}
	}
	return certs
}

// suiteKex classifies TLS 1.2 cipher suites by key-exchange family.
func suiteKex(id uint16) (rsa, ecdhe bool) {
	name := tls.CipherSuiteName(id)
	return strings.HasPrefix(name, "TLS_RSA_WITH_"), strings.HasPrefix(name, "TLS_ECDHE_")
}

// SuiteIsRSAKeyTransport reports whether a TLS 1.2 suite uses RSA key
// transport (no forward secrecy).
func SuiteIsRSAKeyTransport(id uint16) bool {
	rsa, _ := suiteKex(id)
	return rsa
}

// ffdheSuites are the TLS 1.2 cipher suites with finite-field (DHE) key
// exchange. Go's crypto/tls does not implement them, so it has no names.
var ffdheSuites = map[uint16]string{
	0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
	0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
	0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	0x0040: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
	0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
	0x006A: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
	0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
	0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	0x00A2: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
	0x00A3: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
	0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM",
	0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
	0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

// SuiteIsFFDHE reports whether a TLS 1.2 suite uses finite-field DHE.
func SuiteIsFFDHE(id uint16) bool {
	_, ok := ffdheSuites[id]
	return ok
}

// FFDHESuiteName returns the IANA name of a DHE suite, or "" if id is not one.
func FFDHESuiteName(id uint16) string { return ffdheSuites[id] }

func leadingZeros(b byte) int {
	n := 0
	for i := 7; i >= 0 && b&(1<<i) == 0; i-- {
		n++
	}
	return n
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// reader is a bounds-checked big-endian cursor; on overrun it sets err and
// returns zero values so parsing code can stay linear.
type reader struct {
	b   []byte
	err bool
}

func (r *reader) empty() bool { return len(r.b) == 0 }

func (r *reader) bytes(n int) []byte {
	if r.err || n < 0 || len(r.b) < n {
		r.err = true
		r.b = nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() byte {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return uint16(b[0])<<8 | uint16(b[1])
}

func (r *reader) vec8() []byte  { return r.bytes(int(r.u8())) }
func (r *reader) vec16() []byte { return r.bytes(int(r.u16())) }
func (r *reader) vec24() []byte {
	b := r.bytes(3)
	if b == nil {
		return nil
	}
	return r.bytes(int(b[0])<<16 | int(b[1])<<8 | int(b[2]))
}
