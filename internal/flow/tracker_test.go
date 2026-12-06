package flow_test

import (
	"bytes"
	"crypto/tls"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/flow"
	"github.com/sudharsanomprakash/kexray/internal/netparse"
	"github.com/sudharsanomprakash/kexray/internal/tlstest"
)

var (
	cli = netip.MustParseAddrPort("10.0.0.5:51000")
	srv = netip.MustParseAddrPort("10.0.1.9:443")
)

func streams(t *testing.T) *tlstest.Streams {
	cert, err := tlstest.Certificate("svc.test", tlstest.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	s, err := tlstest.Record(&tls.Config{InsecureSkipVerify: true, ServerName: "svc.test"},
		&tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// segments cuts a stream into MSS-sized IPv4 packets.
func segments(src, dst netip.AddrPort, isn uint32, data []byte, mss int) [][]byte {
	var out [][]byte
	for off := 0; off < len(data); off += mss {
		end := min(off+mss, len(data))
		out = append(out, netparse.BuildIPv4TCP(src, dst, isn+uint32(off), netparse.FlagACK|netparse.FlagPSH, data[off:end]))
	}
	return out
}

func run(t *testing.T, pkts [][]byte) []flow.Handshake {
	var got []flow.Handshake
	tr := flow.New(flow.Config{}, func(h flow.Handshake) { got = append(got, h) })
	now := time.Now()
	for _, p := range pkts {
		seg, err := netparse.DecodeIP(p)
		if err != nil {
			t.Fatal(err)
		}
		tr.Process(now, seg)
	}
	tr.Flush()
	return got
}

func TestReassemblySegmentedPQHandshake(t *testing.T) {
	s := streams(t)
	if len(s.ClientToServer) < 1500 {
		t.Logf("note: ClientHello stream is %d bytes", len(s.ClientToServer))
	}
	c := segments(cli, srv, 1000, s.ClientToServer, 536) // small MSS forces splitting
	v := segments(srv, cli, 7_000_000, s.ServerToClient, 536)
	pkts := append([][]byte{}, c[0])
	pkts = append(pkts, v...)
	pkts = append(pkts, c[1:]...)
	got := run(t, pkts)
	if len(got) != 1 || got[0].ServerFlight == nil {
		t.Fatalf("got %d handshakes", len(got))
	}
	if got[0].ServerFlight.Group != 0x11EC || got[0].Hello.SNI != "svc.test" {
		t.Fatalf("group %x sni %q", got[0].ServerFlight.Group, got[0].Hello.SNI)
	}
	if got[0].Client != cli || got[0].Server != srv {
		t.Fatalf("direction wrong: %v -> %v", got[0].Client, got[0].Server)
	}
}

func TestOutOfOrderDuplicatesAndSequenceWrap(t *testing.T) {
	s := streams(t)
	c := segments(cli, srv, 0xFFFFFF00, s.ClientToServer, 400) // wraps uint32
	v := segments(srv, cli, 42, s.ServerToClient, 400)
	// First client segment must come first (it starts the flow); shuffle the rest
	// and duplicate everything (same packet seen on veth + bridge).
	rest := append(append([][]byte{}, c[1:]...), v...)
	rand.New(rand.NewSource(1)).Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
	pkts := [][]byte{c[0]}
	for _, p := range rest {
		pkts = append(pkts, p, p)
	}
	// Server's first segment may arrive after later ones; only the server ISN
	// assumption matters, so make sure its first segment precedes the others.
	got := run(t, reorderServerFirst(pkts, v[0]))
	if len(got) != 1 || got[0].ServerFlight == nil || got[0].ServerFlight.Group != 0x11EC {
		t.Fatalf("got %+v", got)
	}
}

func reorderServerFirst(pkts [][]byte, first []byte) [][]byte {
	out := [][]byte{pkts[0], first}
	for _, p := range pkts[1:] {
		if !bytes.Equal(p, first) {
			out = append(out, p)
		}
	}
	return out
}

func TestNATLegsDeduplicatedByClientRandom(t *testing.T) {
	s := streams(t)
	natCli := netip.MustParseAddrPort("192.168.7.1:40000") // after SNAT
	var pkts [][]byte
	pkts = append(pkts, segments(cli, srv, 1, s.ClientToServer, 1448)...)
	pkts = append(pkts, segments(srv, cli, 1, s.ServerToClient, 1448)...)
	pkts = append(pkts, segments(natCli, srv, 9, s.ClientToServer, 1448)...)
	pkts = append(pkts, segments(srv, natCli, 9, s.ServerToClient, 1448)...)
	if got := run(t, pkts); len(got) != 1 {
		t.Fatalf("want 1 handshake after dedup, got %d", len(got))
	}
}

func TestClientOnlyAndNonTLS(t *testing.T) {
	s := streams(t)
	pkts := segments(cli, srv, 1, s.ClientToServer, 1448)
	pkts = append(pkts, netparse.BuildIPv4TCP(netip.MustParseAddrPort("10.9.9.9:5555"), srv, 1, 0x18, []byte("GET / HTTP/1.1\r\n\r\n")))
	got := run(t, pkts)
	if len(got) != 1 || got[0].ServerFlight != nil {
		t.Fatalf("want one client-only handshake, got %+v", got)
	}
}

func TestPcapRoundTrip(t *testing.T) {
	s := streams(t)
	path := filepath.Join(t.TempDir(), "x.pcap")
	f, _ := os.Create(path)
	w, _ := netparse.NewPcapWriter(f)
	for _, p := range append(segments(cli, srv, 1, s.ClientToServer, 1448), segments(srv, cli, 1, s.ServerToClient, 1448)...) {
		w.Write(time.Now(), p)
	}
	f.Close()
	f, _ = os.Open(path)
	defer f.Close()
	r, err := netparse.NewPcapReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var pkts [][]byte
	for {
		p, _, err := r.Next()
		if err != nil {
			break
		}
		pkts = append(pkts, append([]byte(nil), p...))
	}
	if got := run(t, pkts); len(got) != 1 || got[0].ServerFlight.Group != 0x11EC {
		t.Fatalf("pcap round trip failed: %+v", got)
	}
}
