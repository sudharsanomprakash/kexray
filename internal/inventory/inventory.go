// Package inventory classifies observed handshakes and aggregates them into
// a workload-to-workload cryptographic inventory.
package inventory

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/flow"
	"github.com/sudharsanomprakash/kexray/internal/policy"
	"github.com/sudharsanomprakash/kexray/internal/tlsinfo"
	"github.com/sudharsanomprakash/kexray/internal/tlsparse"
)

// Endpoint identifies one side of a connection.
type Endpoint struct {
	Kind      string `json:"kind"` // pod, service, node, external
	Namespace string `json:"namespace,omitempty"`
	Workload  string `json:"workload"`
	IP        string `json:"ip"`
}

// String renders "ns/workload" or the IP for unknown endpoints.
func (e Endpoint) String() string {
	if e.Namespace != "" {
		return e.Namespace + "/" + e.Workload
	}
	return e.Workload
}

// Resolver maps IP addresses to workloads.
type Resolver interface {
	Resolve(netip.Addr) Endpoint
}

// IPResolver labels every address by its IP. Used outside Kubernetes.
type IPResolver struct{}

// Resolve implements Resolver.
func (IPResolver) Resolve(a netip.Addr) Endpoint {
	kind := "external"
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		kind = "internal"
	}
	return Endpoint{Kind: kind, Workload: a.String(), IP: a.String()}
}

// Verdict is the post-quantum outcome of one handshake.
type Verdict string

const (
	VerdictQuantumSafe Verdict = "quantum-safe"
	VerdictServerGap   Verdict = "server-not-pq" // client offered PQ, server chose classical
	VerdictClientGap   Verdict = "client-not-pq" // client did not offer PQ
	VerdictLegacyTLS   Verdict = "legacy-tls"    // TLS 1.2 or older
	VerdictNoPFS       Verdict = "rsa-key-transport"
	VerdictDraftPQ     Verdict = "deprecated-pq-draft"
	VerdictUnobserved  Verdict = "server-unobserved"
)

// VerdictInfo explains a verdict for reports.
type VerdictInfo struct {
	Risk        int    `json:"risk"` // 0 (safe) .. 100 (worst)
	Title       string `json:"title"`
	Remediation string `json:"remediation"`
}

// Verdicts documents every verdict. Risk reflects exposure of recorded
// traffic to future decryption (harvest-now-decrypt-later).
var Verdicts = map[Verdict]VerdictInfo{
	VerdictQuantumSafe: {0, "Post-quantum key exchange negotiated", "None. Keep monitoring for regressions."},
	VerdictDraftPQ:     {40, "Pre-standard Kyber draft codepoint", "Upgrade both peers to a stack that supports X25519MLKEM768 (0x11EC); draft codepoints are being removed from clients."},
	VerdictServerGap:   {60, "Client offered PQ; server chose classical", "Upgrade the server's TLS stack or configuration to accept X25519MLKEM768 (e.g. OpenSSL >= 3.5, Go >= 1.24, BoringSSL/Envoy with the hybrid group enabled)."},
	VerdictClientGap:   {65, "Client did not offer PQ key exchange", "Upgrade the client runtime/library (Java, older OpenSSL, Python ssl) or enable the hybrid group in client configuration."},
	VerdictLegacyTLS:   {80, "TLS 1.2 or older (no standard PQ key exchange)", "Move this connection to TLS 1.3; PQ hybrid groups are only standardised for TLS 1.3."},
	VerdictNoPFS:       {100, "RSA key transport: no forward secrecy", "Disable TLS_RSA_* suites immediately; recorded sessions are decryptable with the server key today, and by a quantum computer later."},
	VerdictUnobserved:  {50, "Server response not observed", "Capture on the server's node too, or check for asymmetric routing."},
}

// Observation is one classified handshake.
type Observation struct {
	Time            time.Time        `json:"time"`
	Client          Endpoint         `json:"client"`
	Server          Endpoint         `json:"server"`
	ServerPort      uint16           `json:"serverPort"`
	SNI             string           `json:"sni,omitempty"`
	ALPN            string           `json:"alpn,omitempty"`
	Version         string           `json:"tlsVersion"`
	CipherSuite     string           `json:"cipherSuite,omitempty"`
	Group           string           `json:"kexGroup,omitempty"`
	KEXClass        tlsinfo.KEXClass `json:"kexClass"`
	ClientOfferedPQ bool             `json:"clientOfferedPQ"`
	ClientPQShare   bool             `json:"clientSentPQKeyShare"`
	ClientPQSig     bool             `json:"clientOffersPQSignatures"`
	HRR             bool             `json:"helloRetryRequest"`
	CertKeyAlg      string           `json:"certKeyAlgorithm,omitempty"`
	CertSigAlg      string           `json:"certSignatureAlgorithm,omitempty"`
	CertSubject     string           `json:"certSubject,omitempty"`
	Verdict         Verdict          `json:"verdict"`
	// USG2026 is the tier under the Dec 30, 2026 USG joint statement.
	USG2026 policy.Assessment `json:"usg2026"`
	groupID uint16
}

// Classify turns a raw handshake into an Observation.
func Classify(h flow.Handshake, r Resolver) Observation {
	o := Observation{
		Time:       h.Time,
		Client:     r.Resolve(h.Client.Addr()),
		Server:     r.Resolve(h.Server.Addr()),
		ServerPort: h.Server.Port(),
		SNI:        h.Hello.SNI,
		KEXClass:   tlsinfo.ClassUnknown,
		Version:    "unknown",
	}
	if len(h.Hello.ALPN) > 0 {
		o.ALPN = strings.Join(h.Hello.ALPN, ",")
	}
	for _, g := range h.Hello.Groups {
		if c := tlsinfo.LookupGroup(g).Class; c.QuantumSafe() {
			o.ClientOfferedPQ = true
		}
	}
	for _, g := range h.Hello.KeyShares {
		if tlsinfo.LookupGroup(g).Class.QuantumSafe() {
			o.ClientPQShare = true
		}
	}
	for _, s := range h.Hello.SigAlgs {
		if tlsinfo.IsPQSignature(s) {
			o.ClientPQSig = true
		}
	}
	sf := h.ServerFlight
	if sf == nil {
		o.Verdict = VerdictUnobserved
		if !o.ClientOfferedPQ {
			o.Verdict = VerdictClientGap
		}
		o.USG2026 = assessUSG2026(o)
		return o
	}
	o.Version = tlsinfo.VersionName(sf.Version)
	o.CipherSuite = tlsinfo.CipherSuiteName(sf.CipherSuite)
	if n := tlsparse.FFDHESuiteName(sf.CipherSuite); n != "" {
		o.CipherSuite = n
		o.KEXClass = tlsinfo.ClassClassical
		o.Group = "DHE"
		if sf.DHPrimeBits > 0 {
			o.Group = fmt.Sprintf("DHE-%d", sf.DHPrimeBits)
		}
	}
	o.HRR = sf.HRR
	if sf.HasGroup {
		g := tlsinfo.LookupGroup(sf.Group)
		o.Group, o.KEXClass, o.groupID = g.Name, g.Class, g.ID
	}
	if tlsparse.SuiteIsRSAKeyTransport(sf.CipherSuite) {
		o.KEXClass = tlsinfo.ClassRSAKeyTransport
		o.Group = "RSA"
	}
	if len(sf.Certificates) > 0 {
		c := sf.Certificates[0]
		o.CertKeyAlg = certKeyAlg(c)
		o.CertSigAlg = c.SignatureAlgorithm.String()
		o.CertSubject = c.Subject.CommonName
	}
	switch {
	case o.KEXClass == tlsinfo.ClassRSAKeyTransport:
		o.Verdict = VerdictNoPFS
	case o.KEXClass.QuantumSafe():
		o.Verdict = VerdictQuantumSafe
	case o.KEXClass == tlsinfo.ClassPQDraft:
		o.Verdict = VerdictDraftPQ
	case sf.Version < 0x0304:
		o.Verdict = VerdictLegacyTLS
	case o.ClientOfferedPQ:
		o.Verdict = VerdictServerGap
	default:
		o.Verdict = VerdictClientGap
	}
	o.USG2026 = assessUSG2026(o)
	return o
}

// assessUSG2026 applies the Dec 30, 2026 joint statement to an observation.
func assessUSG2026(o Observation) policy.Assessment {
	in := policy.Input{CipherSuite: o.CipherSuite, CertKeyAlg: o.CertKeyAlg}
	switch {
	case o.KEXClass == tlsinfo.ClassRSAKeyTransport:
		in.KEXComponents = []string{"RSA"}
	case o.groupID != 0 && o.KEXClass != tlsinfo.ClassUnknown:
		in.KEXComponents = tlsinfo.LookupGroup(o.groupID).Components
	case strings.HasPrefix(o.Group, "DHE"):
		in.KEXComponents = []string{o.Group}
	}
	return policy.USG2026(in)
}

func certKeyAlg(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.Size()*8)
	case *ecdsa.PublicKey:
		return "ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "") // e.g. ECDSA-P256
	}
	return c.PublicKeyAlgorithm.String()
}

// Edge aggregates observations sharing client, server and crypto parameters.
type Edge struct {
	Client      Endpoint          `json:"client"`
	Server      Endpoint          `json:"server"`
	ServerPort  uint16            `json:"serverPort"`
	SNI         string            `json:"sni,omitempty"`
	Version     string            `json:"tlsVersion"`
	CipherSuite string            `json:"cipherSuite,omitempty"`
	Group       string            `json:"kexGroup,omitempty"`
	KEXClass    tlsinfo.KEXClass  `json:"kexClass"`
	CertKeyAlg  string            `json:"certKeyAlgorithm,omitempty"`
	CertSigAlg  string            `json:"certSignatureAlgorithm,omitempty"`
	ClientPQSig bool              `json:"clientOffersPQSignatures"`
	HRR         bool              `json:"helloRetryRequest"`
	Verdict     Verdict           `json:"verdict"`
	USG2026     policy.Assessment `json:"usg2026"`
	Risk        int               `json:"risk"`
	Count       uint64            `json:"handshakes"`
	FirstSeen   time.Time         `json:"firstSeen"`
	LastSeen    time.Time         `json:"lastSeen"`
	groupID     uint16
}

type edgeKey struct {
	client, server         Endpoint
	port                   uint16
	sni, ver, suite, group string
	verdict                Verdict
}

// Inventory is a concurrency-safe aggregate of observations.
type Inventory struct {
	mu       sync.Mutex
	edges    map[edgeKey]*Edge
	maxEdges int
	total    uint64
	byVerd   map[Verdict]uint64
	dropped  uint64
	started  time.Time
	onAdd    func(Observation)
}

// New returns an empty inventory holding at most maxEdges distinct edges.
func New(maxEdges int) *Inventory {
	if maxEdges <= 0 {
		maxEdges = 50000
	}
	return &Inventory{edges: map[edgeKey]*Edge{}, maxEdges: maxEdges, byVerd: map[Verdict]uint64{}, started: time.Now()}
}

// OnAdd registers a hook called (under no lock) for every observation.
func (inv *Inventory) OnAdd(f func(Observation)) { inv.onAdd = f }

// Add records one observation.
func (inv *Inventory) Add(o Observation) {
	inv.mu.Lock()
	inv.total++
	inv.byVerd[o.Verdict]++
	k := edgeKey{o.Client, o.Server, o.ServerPort, o.SNI, o.Version, o.CipherSuite, o.Group, o.Verdict}
	e, ok := inv.edges[k]
	if !ok {
		if len(inv.edges) >= inv.maxEdges {
			inv.dropped++
			inv.mu.Unlock()
			return
		}
		e = &Edge{
			Client: o.Client, Server: o.Server, ServerPort: o.ServerPort, SNI: o.SNI,
			Version: o.Version, CipherSuite: o.CipherSuite, Group: o.Group, KEXClass: o.KEXClass,
			CertKeyAlg: o.CertKeyAlg, CertSigAlg: o.CertSigAlg, Verdict: o.Verdict, USG2026: o.USG2026,
			Risk: Verdicts[o.Verdict].Risk, FirstSeen: o.Time, groupID: o.groupID,
		}
		inv.edges[k] = e
	}
	e.Count++
	e.LastSeen = o.Time
	e.HRR = e.HRR || o.HRR
	e.ClientPQSig = e.ClientPQSig || o.ClientPQSig
	if o.USG2026.Urgency > e.USG2026.Urgency {
		e.USG2026 = o.USG2026
	}
	inv.mu.Unlock()
	if inv.onAdd != nil {
		inv.onAdd(o)
	}
}

// ServerSummary is per-server-workload readiness.
type ServerSummary struct {
	Server      Endpoint `json:"server"`
	Ports       []uint16 `json:"ports"`
	Handshakes  uint64   `json:"handshakes"`
	QuantumSafe uint64   `json:"quantumSafe"`
	Readiness   float64  `json:"readiness"` // 0..1
	WorstRisk   int      `json:"worstRisk"`
	Clients     int      `json:"distinctClients"`
}

// Snapshot is a point-in-time view used by reports, CBOM and APIs.
type Snapshot struct {
	GeneratedAt time.Time          `json:"generatedAt"`
	Since       time.Time          `json:"since"`
	Handshakes  uint64             `json:"handshakes"`
	Observed    uint64             `json:"observedHandshakes"` // server side seen
	QuantumSafe uint64             `json:"quantumSafeHandshakes"`
	Readiness   float64            `json:"pqReadiness"` // QuantumSafe / Observed
	RiskScore   int                `json:"riskScore"`   // handshake-weighted, 0..100
	ByVerdict   map[Verdict]uint64 `json:"byVerdict"`
	ByGroup     map[string]uint64  `json:"byKexGroup"`
	// ByUSG2026 counts handshakes per Dec 30, 2026 joint-statement tier.
	ByUSG2026    map[policy.Urgency]uint64 `json:"byUSG2026"`
	Edges        []Edge                    `json:"edges"`
	Servers      []ServerSummary           `json:"servers"`
	DroppedEdges uint64                    `json:"droppedEdges"`
}

// Snapshot returns a sorted copy of the inventory.
func (inv *Inventory) Snapshot() Snapshot {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	s := Snapshot{GeneratedAt: time.Now(), Since: inv.started, Handshakes: inv.total,
		ByVerdict: map[Verdict]uint64{}, ByGroup: map[string]uint64{}, ByUSG2026: map[policy.Urgency]uint64{}, DroppedEdges: inv.dropped}
	for v, n := range inv.byVerd {
		s.ByVerdict[v] = n
	}
	var weighted uint64
	servers := map[Endpoint]*ServerSummary{}
	clients := map[Endpoint]map[Endpoint]bool{}
	for _, e := range inv.edges {
		s.Edges = append(s.Edges, *e)
		weighted += uint64(e.Risk) * e.Count
		s.ByUSG2026[e.USG2026.Urgency] += e.Count
		if e.Verdict != VerdictUnobserved {
			s.Observed += e.Count
			g := e.Group
			if g == "" {
				g = "unknown"
			}
			s.ByGroup[g] += e.Count
		}
		if e.Verdict == VerdictQuantumSafe {
			s.QuantumSafe += e.Count
		}
		srv := servers[e.Server]
		if srv == nil {
			srv = &ServerSummary{Server: e.Server}
			servers[e.Server] = srv
			clients[e.Server] = map[Endpoint]bool{}
		}
		srv.Handshakes += e.Count
		if e.Verdict == VerdictQuantumSafe {
			srv.QuantumSafe += e.Count
		}
		srv.WorstRisk = max(srv.WorstRisk, e.Risk)
		if !containsPort(srv.Ports, e.ServerPort) {
			srv.Ports = append(srv.Ports, e.ServerPort)
		}
		clients[e.Server][e.Client] = true
	}
	if s.Observed > 0 {
		s.Readiness = float64(s.QuantumSafe) / float64(s.Observed)
	}
	if s.Handshakes > 0 {
		s.RiskScore = int(weighted / s.Handshakes)
	}
	for ep, srv := range servers {
		srv.Clients = len(clients[ep])
		if srv.Handshakes > 0 {
			srv.Readiness = float64(srv.QuantumSafe) / float64(srv.Handshakes)
		}
		sort.Slice(srv.Ports, func(i, j int) bool { return srv.Ports[i] < srv.Ports[j] })
		s.Servers = append(s.Servers, *srv)
	}
	sort.Slice(s.Edges, func(i, j int) bool {
		a, b := s.Edges[i], s.Edges[j]
		if a.Risk != b.Risk {
			return a.Risk > b.Risk
		}
		return a.Count > b.Count
	})
	sort.Slice(s.Servers, func(i, j int) bool {
		a, b := s.Servers[i], s.Servers[j]
		if a.WorstRisk != b.WorstRisk {
			return a.WorstRisk > b.WorstRisk
		}
		return a.Handshakes > b.Handshakes
	})
	return s
}

func containsPort(ps []uint16, p uint16) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}

// GroupID exposes the registry id of an edge's group (for CBOM output).
func (e Edge) GroupID() uint16 { return e.groupID }
