// Package demo builds a realistic inventory without a cluster: it performs
// real TLS handshakes with Go's crypto/tls (configured to mimic different
// workloads' stacks), slices the recorded bytes into TCP/IP packets with
// cluster-like addresses, and feeds them through the normal capture pipeline.
//
// The TLS bytes are genuine; only the addressing and workload names are
// simulated.
package demo

import (
	"crypto/tls"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/capture"
	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/netparse"
	"github.com/sudharsanomprakash/kexray/internal/tlstest"
)

type workload struct {
	ns, name string
	ip       string
}

var (
	ingress    = workload{"ingress-nginx", "controller", "10.244.0.5"}
	frontend   = workload{"shop", "frontend", "10.244.1.10"}
	checkout   = workload{"shop", "checkout", "10.244.1.20"}
	gateway    = workload{"payments", "gateway", "10.244.2.30"}
	ledger     = workload{"data", "ledger-api", "10.244.2.50"}
	kafka      = workload{"data", "kafka", "10.244.4.60"}
	reconciler = workload{"batch", "java-reconciler", "10.244.3.40"}
	etl        = workload{"reporting", "legacy-etl", "10.244.5.70"}
	bridge     = workload{"finance", "mainframe-bridge", "10.244.5.80"}
	prometheus = workload{"monitoring", "prometheus", "10.244.6.90"}
	partner    = workload{"", "api.partner-bank.example", "203.0.113.10"}
)

// Stacks approximating real-world TLS configurations.
var (
	modern        = func() *tls.Config { return &tls.Config{} } // Go >= 1.24, OpenSSL 3.5, BoringSSL: hybrid by default
	classicalOnly = func() *tls.Config {
		return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}} // older OpenSSL / JDK
	}
	tls12Only = func() *tls.Config { return &tls.Config{MaxVersion: tls.VersionTLS12} }
	rsaKex    = func() *tls.Config {
		return &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	}
)

type scenario struct {
	client, server workload
	port           uint16
	sni            string
	clientCfg      func() *tls.Config
	serverCfg      func() *tls.Config
	key            tlstest.KeyType
	count          int
}

var scenarios = []scenario{
	{ingress, frontend, 8443, "frontend.shop.svc", modern, modern, tlstest.ECDSAP256, 40},
	{frontend, checkout, 8443, "checkout.shop.svc", modern, modern, tlstest.ECDSAP256, 30},
	{prometheus, frontend, 9443, "frontend.shop.svc", modern, modern, tlstest.ECDSAP256, 15},
	{checkout, gateway, 443, "gateway.payments.svc", modern, classicalOnly, tlstest.ECDSAP256, 25},
	{checkout, partner, 443, "api.partner-bank.example", modern, classicalOnly, tlstest.RSA2048, 12},
	{reconciler, ledger, 443, "ledger-api.data.svc", classicalOnly, modern, tlstest.ECDSAP256, 18},
	{checkout, kafka, 9093, "kafka.data.svc", modern, tls12Only, tlstest.RSA2048, 20},
	{reconciler, kafka, 9093, "kafka.data.svc", classicalOnly, tls12Only, tlstest.RSA2048, 10},
	{etl, bridge, 443, "mainframe-bridge.finance.svc", rsaKex, rsaKex, tlstest.RSA2048, 6},
}

// Resolver labels the simulated addresses.
type Resolver struct {
	m map[netip.Addr]inventory.Endpoint
}

// Resolve implements inventory.Resolver.
func (r Resolver) Resolve(a netip.Addr) inventory.Endpoint {
	if e, ok := r.m[a]; ok {
		return e
	}
	return inventory.IPResolver{}.Resolve(a)
}

func newResolver() Resolver {
	r := Resolver{m: map[netip.Addr]inventory.Endpoint{}}
	for _, w := range []workload{ingress, frontend, checkout, gateway, ledger, kafka, reconciler, etl, bridge, prometheus, partner} {
		e := inventory.Endpoint{Kind: "pod", Namespace: w.ns, Workload: w.name, IP: w.ip}
		if w.ns == "" {
			e.Kind = "external"
		}
		r.m[netip.MustParseAddr(w.ip)] = e
	}
	return r
}

// Run generates demo traffic into inv. If pcapPath is set, the packets are
// also written there so `kexray analyze` can replay them.
func Run(inv *inventory.Inventory, pcapPath string) (*capture.Pipeline, error) {
	// TLS_RSA_* suites are disabled by default since Go 1.22; the demo needs
	// them to show the worst-case finding.
	os.Setenv("GODEBUG", strings.TrimPrefix(os.Getenv("GODEBUG")+",tlsrsakex=1", ","))

	p := capture.NewPipeline(inv, newResolver(), flowConfig())
	if pcapPath != "" {
		f, err := os.Create(pcapPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		w, err := netparse.NewPcapWriter(f)
		if err != nil {
			return nil, err
		}
		p.WritePcap(w)
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	certs := map[string]tls.Certificate{}
	for _, sc := range scenarios {
		ck := fmt.Sprintf("%s/%d", sc.sni, sc.key)
		cert, ok := certs[ck]
		if !ok {
			var err error
			if cert, err = tlstest.Certificate(sc.sni, sc.key); err != nil {
				return nil, err
			}
			certs[ck] = cert
		}
		for i := 0; i < sc.count; i++ {
			cc, sc2 := sc.clientCfg(), sc.serverCfg()
			cc.InsecureSkipVerify, cc.ServerName = true, sc.sni
			sc2.Certificates = []tls.Certificate{cert}
			st, err := tlstest.Record(cc, sc2)
			if err != nil {
				return nil, fmt.Errorf("%s -> %s: %w", sc.client.name, sc.server.name, err)
			}
			cli := netip.AddrPortFrom(netip.MustParseAddr(sc.client.ip), uint16(32768+rng.Intn(28000)))
			srv := netip.AddrPortFrom(netip.MustParseAddr(sc.server.ip), sc.port)
			now := time.Now()
			feed(p, now, cli, srv, rng.Uint32(), st.ClientToServer)
			feed(p, now, srv, cli, rng.Uint32(), st.ServerToClient)
		}
	}
	p.Flush()
	return p, nil
}

func feed(p *capture.Pipeline, ts time.Time, src, dst netip.AddrPort, isn uint32, data []byte) {
	const mss = 1448
	for off := 0; off < len(data); off += mss {
		end := min(off+mss, len(data))
		p.Feed(ts, netparse.BuildIPv4TCP(src, dst, isn+uint32(off), netparse.FlagACK|netparse.FlagPSH, data[off:end]))
	}
}
