// Package tlsinfo holds the IANA registries kexray needs to classify TLS
// handshakes by post-quantum status.
package tlsinfo

import (
	"crypto/tls"
	"fmt"
)

// KEXClass is the post-quantum classification of a key-exchange method.
type KEXClass string

const (
	// ClassPQHybrid: classical ECDH combined with ML-KEM (e.g. X25519MLKEM768).
	ClassPQHybrid KEXClass = "pq-hybrid"
	// ClassPQPure: ML-KEM only.
	ClassPQPure KEXClass = "pq-pure"
	// ClassPQDraft: pre-standard Kyber codepoints that clients are removing.
	ClassPQDraft KEXClass = "pq-draft-deprecated"
	// ClassClassical: ECDHE/FFDHE. Exposed to harvest-now-decrypt-later.
	ClassClassical KEXClass = "classical"
	// ClassRSAKeyTransport: TLS_RSA_* suites. No forward secrecy at all.
	ClassRSAKeyTransport KEXClass = "rsa-key-transport"
	// ClassUnknown: not observed or not in the registry.
	ClassUnknown KEXClass = "unknown"
)

// QuantumSafe reports whether traffic protected by this key exchange resists
// harvest-now-decrypt-later by a quantum adversary (assuming ML-KEM holds).
func (c KEXClass) QuantumSafe() bool {
	return c == ClassPQHybrid || c == ClassPQPure
}

// Group describes a TLS NamedGroup.
type Group struct {
	ID    uint16
	Name  string
	Class KEXClass
	// Components lists the algorithms combined in this group (hybrids have two).
	Components []string
	// NISTLevel is the NIST PQC security category (0 for classical groups).
	NISTLevel int
}

var groups = map[uint16]Group{
	0x0017: {0x0017, "secp256r1", ClassClassical, []string{"ECDH-P256"}, 0},
	0x0018: {0x0018, "secp384r1", ClassClassical, []string{"ECDH-P384"}, 0},
	0x0019: {0x0019, "secp521r1", ClassClassical, []string{"ECDH-P521"}, 0},
	0x001D: {0x001D, "x25519", ClassClassical, []string{"X25519"}, 0},
	0x001E: {0x001E, "x448", ClassClassical, []string{"X448"}, 0},
	0x0100: {0x0100, "ffdhe2048", ClassClassical, []string{"FFDHE-2048"}, 0},
	0x0101: {0x0101, "ffdhe3072", ClassClassical, []string{"FFDHE-3072"}, 0},
	0x0102: {0x0102, "ffdhe4096", ClassClassical, []string{"FFDHE-4096"}, 0},
	0x0103: {0x0103, "ffdhe6144", ClassClassical, []string{"FFDHE-6144"}, 0},
	0x0104: {0x0104, "ffdhe8192", ClassClassical, []string{"FFDHE-8192"}, 0},
	0x0200: {0x0200, "MLKEM512", ClassPQPure, []string{"ML-KEM-512"}, 1},
	0x0201: {0x0201, "MLKEM768", ClassPQPure, []string{"ML-KEM-768"}, 3},
	0x0202: {0x0202, "MLKEM1024", ClassPQPure, []string{"ML-KEM-1024"}, 5},
	0x11EB: {0x11EB, "SecP256r1MLKEM768", ClassPQHybrid, []string{"ECDH-P256", "ML-KEM-768"}, 3},
	0x11EC: {0x11EC, "X25519MLKEM768", ClassPQHybrid, []string{"X25519", "ML-KEM-768"}, 3},
	0x11ED: {0x11ED, "SecP384r1MLKEM1024", ClassPQHybrid, []string{"ECDH-P384", "ML-KEM-1024"}, 5},
	0x6399: {0x6399, "X25519Kyber768Draft00", ClassPQDraft, []string{"X25519", "Kyber768-draft"}, 3},
	0x639A: {0x639A, "SecP256r1Kyber768Draft00", ClassPQDraft, []string{"ECDH-P256", "Kyber768-draft"}, 3},
}

// IsGREASE reports whether v is a GREASE value (RFC 8701), which clients send
// to exercise extensibility and which must be ignored.
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// LookupGroup returns the registry entry for a NamedGroup id.
func LookupGroup(id uint16) Group {
	if g, ok := groups[id]; ok {
		return g
	}
	return Group{ID: id, Name: fmt.Sprintf("0x%04X", id), Class: ClassUnknown}
}

// VersionName renders a TLS protocol version.
func VersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	case 0:
		return "unknown"
	}
	return fmt.Sprintf("0x%04X", v)
}

// CipherSuiteName renders a cipher suite id using the Go registry.
func CipherSuiteName(id uint16) string {
	return tls.CipherSuiteName(id)
}

// Signature scheme codepoints for ML-DSA (draft-ietf-tls-mldsa).
const (
	SigMLDSA44 uint16 = 0x0904
	SigMLDSA65 uint16 = 0x0905
	SigMLDSA87 uint16 = 0x0906
)

// IsPQSignature reports whether a TLS SignatureScheme is post-quantum.
func IsPQSignature(s uint16) bool {
	return s == SigMLDSA44 || s == SigMLDSA65 || s == SigMLDSA87
}

// SignatureSchemeName renders a TLS SignatureScheme.
func SignatureSchemeName(s uint16) string {
	switch s {
	case SigMLDSA44:
		return "mldsa44"
	case SigMLDSA65:
		return "mldsa65"
	case SigMLDSA87:
		return "mldsa87"
	}
	return tls.SignatureScheme(s).String()
}
