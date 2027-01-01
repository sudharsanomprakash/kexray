package policy

import "testing"

func TestUSG2026(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want Urgency
	}{
		{"hybrid ML-KEM", Input{KEXComponents: []string{"X25519", "ML-KEM-768"}}, Migrated},
		{"pure ML-KEM", Input{KEXComponents: []string{"ML-KEM-1024"}}, Migrated},
		{"X25519", Input{KEXComponents: []string{"X25519"}}, TransitionQuickly},
		{"X448", Input{KEXComponents: []string{"X448"}}, TransitionQuickly},
		{"P-256", Input{KEXComponents: []string{"ECDH-P256"}}, TransitionQuickly},
		{"P-384 excluded", Input{KEXComponents: []string{"ECDH-P384"}}, NotListed},
		{"P-521 excluded", Input{KEXComponents: []string{"ECDH-P521"}}, NotListed},
		{"RSA key transport", Input{KEXComponents: []string{"RSA"}}, NotListed},
		{"DHE-1024 deprecated", Input{KEXComponents: []string{"DHE-1024"}}, MitigateImmediately},
		{"DHE-2048", Input{KEXComponents: []string{"DHE-2048"}}, NotListed},
		{"ffdhe3072", Input{KEXComponents: []string{"FFDHE-3072"}}, NotListed},
		{"DHE size unknown", Input{KEXComponents: []string{"DHE"}}, Unknown},
		{"not observed", Input{}, Unknown},
		{"DSA cert", Input{KEXComponents: []string{"ECDH-P384"}, CertKeyAlg: "DSA"}, MitigateImmediately},
		{"DHE_DSS suite without cert", Input{KEXComponents: []string{"DHE-2048"}, CipherSuite: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256"}, MitigateImmediately},
		{"ECDSA P-256 cert", Input{KEXComponents: []string{"ECDH-P384"}, CertKeyAlg: "ECDSA-P256"}, TransitionQuickly},
		{"Ed25519 cert", Input{KEXComponents: []string{"ECDH-P384"}, CertKeyAlg: "Ed25519"}, TransitionQuickly},
		{"RSA cert with P-384", Input{KEXComponents: []string{"ECDH-P384"}, CertKeyAlg: "RSA-2048"}, NotListed},
		{"PQ kex but P-256 cert", Input{KEXComponents: []string{"X25519", "ML-KEM-768"}, CertKeyAlg: "ECDSA-P256"}, TransitionQuickly},
	}
	for _, c := range cases {
		got := USG2026(c.in)
		if got.Urgency != c.want {
			t.Errorf("%s: got %s want %s (%+v)", c.name, got.Urgency, c.want, got.Findings)
		}
		if len(got.Findings) == 0 {
			t.Errorf("%s: no findings", c.name)
		}
	}
}
