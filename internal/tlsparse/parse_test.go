//go:debug tlsrsakex=1

package tlsparse_test

import (
	"crypto/tls"
	"testing"

	"github.com/sudharsanomprakash/kexray/internal/tlsinfo"
	"github.com/sudharsanomprakash/kexray/internal/tlsparse"
	"github.com/sudharsanomprakash/kexray/internal/tlstest"
)

func record(t *testing.T, client, server *tls.Config, kt tlstest.KeyType) *tlstest.Streams {
	t.Helper()
	cert, err := tlstest.Certificate("api.example.test", kt)
	if err != nil {
		t.Fatal(err)
	}
	server.Certificates = []tls.Certificate{cert}
	client.InsecureSkipVerify = true
	client.ServerName = "api.example.test"
	s, err := tlstest.Record(client, server)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHybridPQTLS13(t *testing.T) {
	s := record(t, &tls.Config{}, &tls.Config{}, tlstest.ECDSAP256)
	ch, done, err := tlsparse.ParseClient(s.ClientToServer)
	if err != nil || !done {
		t.Fatalf("client: done=%v err=%v", done, err)
	}
	if ch.SNI != "api.example.test" {
		t.Errorf("SNI = %q", ch.SNI)
	}
	if !contains(ch.Groups, 0x11EC) || !contains(ch.KeyShares, 0x11EC) {
		t.Errorf("client should offer X25519MLKEM768: groups=%x shares=%x", ch.Groups, ch.KeyShares)
	}
	sf, done, err := tlsparse.ParseServer(s.ServerToClient)
	if err != nil || !done {
		t.Fatalf("server: done=%v err=%v", done, err)
	}
	if sf.Version != 0x0304 || !sf.HasGroup || sf.Group != 0x11EC {
		t.Fatalf("got version %x group %x, want TLS1.3/X25519MLKEM768", sf.Version, sf.Group)
	}
	if s.Negotiated.Version != sf.Version {
		t.Errorf("parser version %x != real negotiated %x", sf.Version, s.Negotiated.Version)
	}
	if tlsinfo.LookupGroup(sf.Group).Class != tlsinfo.ClassPQHybrid {
		t.Error("expected pq-hybrid classification")
	}
}

func TestServerNotPQReady(t *testing.T) {
	s := record(t, &tls.Config{},
		&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, tlstest.ECDSAP256)
	sf, _, err := tlsparse.ParseServer(s.ServerToClient)
	if err != nil {
		t.Fatal(err)
	}
	if sf.Group != uint16(tls.X25519) {
		t.Fatalf("group = %x, want x25519", sf.Group)
	}
	ch, _, _ := tlsparse.ParseClient(s.ClientToServer)
	if !contains(ch.Groups, 0x11EC) {
		t.Fatal("client offered PQ; this is the server-side gap case")
	}
}

func TestHelloRetryRequest(t *testing.T) {
	// Client sends only an X25519 share; server insists on P-256 -> HRR.
	s := record(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		&tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, tlstest.ECDSAP256)
	sf, done, err := tlsparse.ParseServer(s.ServerToClient)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if !sf.HRR || sf.HRRGroup != uint16(tls.CurveP256) || sf.Group != uint16(tls.CurveP256) {
		t.Fatalf("HRR=%v hrrGroup=%x group=%x", sf.HRR, sf.HRRGroup, sf.Group)
	}
	ch, _, err := tlsparse.ParseClient(s.ClientToServer)
	if err != nil || !ch.Retried {
		t.Fatalf("expected retried ClientHello, err=%v", err)
	}
}

func TestTLS12ECDHEWithVisibleCertificate(t *testing.T) {
	s := record(t, &tls.Config{MaxVersion: tls.VersionTLS12}, &tls.Config{}, tlstest.RSA2048)
	sf, done, err := tlsparse.ParseServer(s.ServerToClient)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if sf.Version != 0x0303 || !sf.HasGroup || sf.Group != uint16(tls.X25519) {
		t.Fatalf("version %x group %x", sf.Version, sf.Group)
	}
	if len(sf.Certificates) != 1 || sf.Certificates[0].PublicKeyAlgorithm.String() != "RSA" {
		t.Fatalf("expected RSA certificate, got %d certs", len(sf.Certificates))
	}
}

func TestTLS12RSAKeyTransport(t *testing.T) {
	s := record(t, &tls.Config{MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}},
		&tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}, tlstest.RSA2048)
	sf, _, err := tlsparse.ParseServer(s.ServerToClient)
	if err != nil {
		t.Fatal(err)
	}
	if !tlsparse.SuiteIsRSAKeyTransport(sf.CipherSuite) || sf.HasGroup {
		t.Fatalf("suite %x hasGroup %v", sf.CipherSuite, sf.HasGroup)
	}
}

func TestIncrementalAndGarbage(t *testing.T) {
	s := record(t, &tls.Config{}, &tls.Config{}, tlstest.ECDSAP256)
	// The PQ ClientHello is larger than one TCP segment; every strict prefix
	// must report "need more" without error.
	for _, n := range []int{0, 3, 5, 100, 1400, len(s.ClientToServer) / 2} {
		if _, done, err := tlsparse.ParseClient(s.ClientToServer[:n]); err != nil || done {
			if n < firstRecordLen(s.ClientToServer) {
				t.Fatalf("prefix %d: done=%v err=%v", n, done, err)
			}
		}
	}
	if _, _, err := tlsparse.ParseClient([]byte("GET / HTTP/1.1\r\n")); err == nil {
		t.Fatal("HTTP should not parse as TLS")
	}
	// Fuzz-ish: truncations and bit flips must never panic.
	for i := range s.ServerToClient {
		b := append([]byte(nil), s.ServerToClient...)
		b[i] ^= 0xFF
		tlsparse.ParseServer(b)
		tlsparse.ParseClient(s.ClientToServer[:i%len(s.ClientToServer)])
	}
}

func firstRecordLen(b []byte) int { return 5 + int(b[3])<<8 | int(b[4]) }

func contains(xs []uint16, v uint16) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// dheServerFlight builds a TLS 1.2 DHE server flight by hand (Go's crypto/tls
// does not implement DHE): ServerHello, an empty Certificate,
// ServerKeyExchange with a prime of the given size, and ServerHelloDone.
func dheServerFlight(suite uint16, primeBits int) []byte {
	hs := func(typ byte, body []byte) []byte {
		n := len(body)
		return append([]byte{typ, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
	}
	vec16 := func(b []byte) []byte { return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...) }

	hello := []byte{0x03, 0x03}
	hello = append(hello, make([]byte, 32)...)            // random
	hello = append(hello, 0)                              // empty session id
	hello = append(hello, byte(suite>>8), byte(suite), 0) // suite, null compression

	p := make([]byte, (primeBits+7)/8)
	p[0] = 0x80 >> ((8 - primeBits%8) % 8) // top bit set: exactly primeBits long
	p[len(p)-1] |= 1
	ske := append(vec16(p), vec16([]byte{2})...)      // dh_p, dh_g
	ske = append(ske, vec16(make([]byte, len(p)))...) // dh_Ys
	ske = append(ske, 0x04, 0x01, 0x00, 0x00)         // sig scheme + empty signature

	var msgs []byte
	msgs = append(msgs, hs(2, hello)...)
	msgs = append(msgs, hs(11, []byte{0, 0, 0})...) // no certificates
	msgs = append(msgs, hs(12, ske)...)
	msgs = append(msgs, hs(14, nil)...)
	return append([]byte{22, 0x03, 0x03, byte(len(msgs) >> 8), byte(len(msgs))}, msgs...)
}

func TestTLS12FFDHEPrimeSize(t *testing.T) {
	for _, bits := range []int{1024, 2048, 3072} {
		sf, done, err := tlsparse.ParseServer(dheServerFlight(0x009E, bits))
		if err != nil || !done {
			t.Fatalf("%d: done=%v err=%v", bits, done, err)
		}
		if sf.DHPrimeBits != bits {
			t.Errorf("DHPrimeBits = %d, want %d", sf.DHPrimeBits, bits)
		}
		if sf.HasGroup {
			t.Errorf("%d: DHE must not report a named group", bits)
		}
	}
	if !tlsparse.SuiteIsFFDHE(0x009E) || tlsparse.SuiteIsFFDHE(0xC02F) {
		t.Error("SuiteIsFFDHE misclassifies DHE vs ECDHE")
	}
	// A truncated ServerKeyExchange must not panic or report a size.
	b := dheServerFlight(0x0033, 2048)
	if sf, _, _ := tlsparse.ParseServer(b[:120]); sf != nil && sf.DHPrimeBits != 0 {
		t.Errorf("truncated flight reported %d bits", sf.DHPrimeBits)
	}
}
