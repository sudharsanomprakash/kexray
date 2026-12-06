//go:build linux

package capture_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/capture"
	"github.com/sudharsanomprakash/kexray/internal/flow"
	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/tlstest"
)

// TestLiveLoopback captures real TLS connections on the loopback interface.
// It needs CAP_NET_RAW and is skipped otherwise.
func TestLiveLoopback(t *testing.T) {
	src, err := capture.OpenLive("lo")
	if err != nil {
		t.Skipf("live capture unavailable: %v", err)
	}
	defer src.Close()
	inv := inventory.New(0)
	p := capture.NewPipeline(inv, inventory.IPResolver{}, flow.Config{IdleTimeout: time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx, src) }()

	pq := serve(t, &tls.Config{})
	classical := serve(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	legacy := serve(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	time.Sleep(200 * time.Millisecond)

	for i := 0; i < 3; i++ {
		dial(t, pq, &tls.Config{})
	}
	dial(t, classical, &tls.Config{})
	dial(t, pq, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	dial(t, legacy, &tls.Config{})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && sum(ours(inv.Snapshot())) < 6 {
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	<-done
	s := inv.Snapshot()
	got := ours(s)
	want := map[inventory.Verdict]uint64{
		inventory.VerdictQuantumSafe: 3,
		inventory.VerdictServerGap:   1,
		inventory.VerdictClientGap:   1,
		inventory.VerdictLegacyTLS:   1,
	}
	for v, n := range want {
		if got[v] != n {
			t.Errorf("%s: got %d want %d (all: %v)", v, got[v], n, got)
		}
	}
	if os.Getenv("KEXRAY_DEBUG") != "" {
		for _, e := range s.Edges {
			t.Logf("%+v", e)
		}
	}
}

// ours counts verdicts for this test's own connections only (SNI lo.test):
// loopback may carry other TLS traffic, such as a local proxy.
func ours(s inventory.Snapshot) map[inventory.Verdict]uint64 {
	m := map[inventory.Verdict]uint64{}
	for _, e := range s.Edges {
		if e.SNI == "lo.test" {
			m[e.Verdict] += e.Count
		}
	}
	return m
}

func sum(m map[inventory.Verdict]uint64) (n uint64) {
	for _, v := range m {
		n += v
	}
	return n
}

func serve(t *testing.T, cfg *tls.Config) string {
	cert, err := tlstest.Certificate("lo.test", tlstest.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates = []tls.Certificate{cert}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func dial(t *testing.T, addr string, cfg *tls.Config) {
	cfg.InsecureSkipVerify = true
	cfg.ServerName = "lo.test"
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hello"))
	c.Close()
}
