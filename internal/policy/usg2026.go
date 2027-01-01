// Package policy maps observed TLS cryptography to published migration
// guidance.
//
// USG2026 follows the "USG Follow-Up Joint Statement on Post Quantum
// Cryptography" of December 30, 2026 (ODNI, ONCD, NSA, CISA and NIST). The
// statement lists four algorithm families to migrate to PQC on an
// accelerated timeline:
//
//   - DSA
//   - deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)
//   - elliptic curve pairing-based cryptography
//   - cryptography based on prime field elliptic curves other than P-384 or
//     P-521 (such as ECDH P-256, ECDSA P-256 or Ed25519)
//
// It says DSA, the deprecated DH groups and pairing-based cryptography
// "should be mitigated immediately", and that elliptic curve cryptography
// "should be quickly transitioned".
//
// How kexray applies it to TLS, where the statement leaves room:
//
//   - X25519 and X448 are prime field curves (Ed25519, named as an example,
//     uses the same curve as X25519), so they are in the elliptic-curve
//     tier. P-384 and P-521 are explicitly outside it.
//   - "Deprecated Diffie-Hellman groups" is taken as finite-field DH with a
//     prime under 2048 bits, which NIST SP 800-131A disallows for key
//     agreement. The 2048-bit groups among the statement's examples (IKE
//     groups 23 and 24, from RFC 5114) can only be told apart by their exact
//     prime, which kexray does not match yet.
//   - RSA and finite-field DH of 2048 bits or more are not named in the
//     statement. They are still breakable by a quantum computer and kexray's
//     verdicts still flag them; they are reported here as "not-listed".
//   - Hybrid and pure ML-KEM key exchange count as migrated.
//   - Pairing-based cryptography does not occur in TLS.
//
// The statement also asks to prioritize high-value assets and long-lived
// sensitive data. kexray cannot see either; combine its output with your
// asset inventory.
package policy

import (
	"strconv"
	"strings"
)

// Urgency is a connection's tier under the statement. Higher is more urgent.
type Urgency int

const (
	// Migrated: post-quantum key exchange negotiated (and no immediate
	// finding on the certificate).
	Migrated Urgency = iota
	// Unknown: the negotiated key exchange was not observed or not recognized.
	Unknown
	// NotListed: classical cryptography the statement does not name (RSA,
	// P-384, P-521, DH of 2048 bits or more). Still quantum-vulnerable.
	NotListed
	// TransitionQuickly: prime field elliptic curves other than P-384/P-521.
	TransitionQuickly
	// MitigateImmediately: DSA or a deprecated Diffie-Hellman group.
	MitigateImmediately
)

var urgencyNames = map[Urgency]string{
	Migrated:            "migrated",
	Unknown:             "unknown",
	NotListed:           "not-listed",
	TransitionQuickly:   "transition-quickly",
	MitigateImmediately: "mitigate-immediately",
}

// Urgencies lists every tier, most urgent first.
var Urgencies = []Urgency{MitigateImmediately, TransitionQuickly, NotListed, Unknown, Migrated}

func (u Urgency) String() string { return urgencyNames[u] }

// MarshalText renders the tier name in JSON.
func (u Urgency) MarshalText() ([]byte, error) { return []byte(u.String()), nil }

// Title is a short human description of a tier.
func (u Urgency) Title() string {
	switch u {
	case MitigateImmediately:
		return "Mitigate immediately (DSA, deprecated DH groups)"
	case TransitionQuickly:
		return "Transition quickly (prime field elliptic curves)"
	case NotListed:
		return "Classical, not named in the statement"
	case Unknown:
		return "Key exchange not observed"
	}
	return "Post-quantum key exchange"
}

// Finding explains one reason for a tier.
type Finding struct {
	Urgency Urgency `json:"urgency"`
	Part    string  `json:"part"`      // "key exchange" or "certificate"
	Alg     string  `json:"algorithm"` // as kexray names it
	Reason  string  `json:"reason"`
}

// Assessment is the result for one connection.
type Assessment struct {
	Urgency  Urgency   `json:"urgency"`
	Findings []Finding `json:"findings,omitempty"`
}

// Input is what kexray knows about a connection's cryptography.
type Input struct {
	// KEXComponents are the algorithms of the negotiated key exchange as the
	// tlsinfo registry names them (e.g. ["X25519", "ML-KEM-768"],
	// ["ECDH-P256"], ["FFDHE-2048"]), or ["DHE-1024"] / ["DHE"] for TLS 1.2
	// finite-field DHE, or ["RSA"] for RSA key transport. Empty if unseen.
	KEXComponents []string
	// CipherSuite is the IANA suite name, used to spot DHE_DSS suites.
	CipherSuite string
	// CertKeyAlg is the server certificate key, e.g. "RSA-2048",
	// "ECDSA-P256", "Ed25519", "DSA". Empty when not visible (TLS 1.3).
	CertKeyAlg string
}

// USG2026 assesses one connection against the December 30, 2026 statement.
func USG2026(in Input) Assessment {
	var fs []Finding
	fs = append(fs, kex(in.KEXComponents)...)
	if f, ok := cert(in.CertKeyAlg); ok {
		fs = append(fs, f)
	} else if strings.Contains(in.CipherSuite, "_DSS_") {
		fs = append(fs, Finding{MitigateImmediately, "certificate", "DSA",
			"The cipher suite authenticates with DSA, which the statement says to mitigate immediately."})
	}
	a := Assessment{Urgency: Migrated, Findings: fs}
	for _, f := range fs {
		if f.Urgency > a.Urgency {
			a.Urgency = f.Urgency
		}
	}
	return a
}

func kex(comps []string) []Finding {
	if len(comps) == 0 {
		return []Finding{{Unknown, "key exchange", "", "The negotiated key exchange was not observed."}}
	}
	for _, c := range comps {
		if strings.HasPrefix(c, "ML-KEM") {
			// Hybrid or pure ML-KEM: the session key does not depend on the
			// classical component alone.
			return []Finding{{Migrated, "key exchange", strings.Join(comps, "+"), "Post-quantum (ML-KEM) key exchange."}}
		}
	}
	c := comps[0]
	switch {
	case c == "X25519" || c == "X448" || c == "ECDH-P256":
		return []Finding{{TransitionQuickly, "key exchange", c,
			"Prime field elliptic curve other than P-384 or P-521: the statement says to transition quickly."}}
	case c == "ECDH-P384" || c == "ECDH-P521":
		return []Finding{{NotListed, "key exchange", c,
			"P-384 and P-521 are outside the statement's accelerated list, but are still breakable by a quantum computer."}}
	case c == "RSA":
		return []Finding{{NotListed, "key exchange", c,
			"RSA is not named in the statement; RSA key transport has no forward secrecy and is still breakable by a quantum computer."}}
	case strings.HasPrefix(c, "FFDHE-") || strings.HasPrefix(c, "DHE"):
		bits := dhBits(c)
		switch {
		case bits > 0 && bits < 2048:
			return []Finding{{MitigateImmediately, "key exchange", c,
				"Diffie-Hellman group under 2048 bits (deprecated, disallowed by NIST SP 800-131A): the statement says to mitigate immediately."}}
		case bits >= 2048:
			return []Finding{{NotListed, "key exchange", c,
				"Finite-field DH of 2048 bits or more is not named in the statement, but is still breakable by a quantum computer. RFC 5114 groups (IKE 23/24) would be deprecated; kexray does not identify them yet."}}
		}
		return []Finding{{Unknown, "key exchange", c, "Finite-field DH of unknown size."}}
	}
	return []Finding{{Unknown, "key exchange", c, "Key exchange not recognized."}}
}

func cert(alg string) (Finding, bool) {
	switch {
	case alg == "":
		return Finding{}, false
	case alg == "DSA":
		return Finding{MitigateImmediately, "certificate", alg, "DSA: the statement says to mitigate immediately."}, true
	case alg == "ECDSA-P256" || alg == "Ed25519":
		return Finding{TransitionQuickly, "certificate", alg,
			"Prime field elliptic curve other than P-384 or P-521: the statement says to transition quickly."}, true
	case alg == "ECDSA-P384" || alg == "ECDSA-P521":
		return Finding{NotListed, "certificate", alg, "Outside the statement's accelerated list, but still quantum-vulnerable."}, true
	case strings.HasPrefix(alg, "RSA"):
		return Finding{NotListed, "certificate", alg, "RSA is not named in the statement, but is still quantum-vulnerable."}, true
	}
	return Finding{Unknown, "certificate", alg, "Certificate algorithm not recognized."}, true
}

// dhBits extracts the prime size from "DHE-1024" or "FFDHE-2048" (0 if none).
func dhBits(name string) int {
	i := strings.LastIndexByte(name, '-')
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(name[i+1:])
	if err != nil {
		return 0
	}
	return n
}
