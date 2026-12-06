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
