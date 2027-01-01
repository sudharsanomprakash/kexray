// Package cbom renders an inventory snapshot as a CycloneDX 1.6
// Cryptography Bill of Materials (CBOM).
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/policy"
	"github.com/sudharsanomprakash/kexray/internal/tlsinfo"
)

// Options describes the scope of the BOM.
type Options struct {
	ToolVersion string
	Scope       string // e.g. cluster name or capture file
}

type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies,omitempty"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      tools      `json:"tools"`
	Component  *component `json:"component,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *cryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []property        `json:"properties,omitempty"`
}

type cryptoProperties struct {
	AssetType             string                 `json:"assetType"`
	AlgorithmProperties   *algorithmProperties   `json:"algorithmProperties,omitempty"`
	ProtocolProperties    *protocolProperties    `json:"protocolProperties,omitempty"`
	CertificateProperties *certificateProperties `json:"certificateProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment"`
	ImplementationPlatform   string   `json:"implementationPlatform"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type protocolProperties struct {
	Type         string        `json:"type"`
	Version      string        `json:"version,omitempty"`
	CipherSuites []cipherSuite `json:"cipherSuites,omitempty"`
}

type cipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

type certificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Render produces CycloneDX 1.6 JSON for a snapshot.
func Render(s inventory.Snapshot, opt Options) ([]byte, error) {
	b := bom{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid4(),
		Version:      1,
		Metadata: metadata{
			Timestamp: s.GeneratedAt.UTC().Format(time.RFC3339),
			Tools: tools{Components: []component{{Type: "application", Name: "kexray", Version: opt.ToolVersion,
				Description: "Passive post-quantum TLS observability"}}},
			Properties: []property{
				{"kexray:observationWindowStart", s.Since.UTC().Format(time.RFC3339)},
				{"kexray:handshakes", strconv.FormatUint(s.Handshakes, 10)},
				{"kexray:pqReadiness", strconv.FormatFloat(s.Readiness, 'f', 4, 64)},
				{"kexray:riskScore", strconv.Itoa(s.RiskScore)},
				{"kexray:evidence", "passive observation of negotiated TLS parameters"},
			},
		},
	}
	for _, u := range policy.Urgencies {
		if n := s.ByUSG2026[u]; n > 0 {
			b.Metadata.Properties = append(b.Metadata.Properties,
				property{"kexray:usg2026:" + u.String(), strconv.FormatUint(n, 10)})
		}
	}
	if opt.Scope != "" {
		b.Metadata.Component = &component{Type: "platform", Name: opt.Scope}
	}

	algos := map[string]component{}
	addAlgo := func(c component) string {
		if _, ok := algos[c.BOMRef]; !ok {
			algos[c.BOMRef] = c
		}
		return c.BOMRef
	}

	type protoKey struct{ server, version string }
	type protoAgg struct {
		comp    component
		suites  map[string]*cipherSuite
		deps    map[string]bool
		clients map[string]bool
		verdict map[inventory.Verdict]uint64
		usg     policy.Urgency
		count   uint64
	}
	protos := map[protoKey]*protoAgg{}
	certs := map[string]component{}
	certDeps := map[string][]string{}

	for _, e := range s.Edges {
		if e.Verdict == inventory.VerdictUnobserved {
			continue
		}
		server := e.Server.String() + ":" + strconv.Itoa(int(e.ServerPort))
		if e.SNI != "" && e.SNI != e.Server.Workload {
			server += " (" + e.SNI + ")"
		}
		ver := strings.TrimPrefix(e.Version, "TLS ")
		k := protoKey{server, ver}
		p := protos[k]
		if p == nil {
			ref := "protocol/tls/" + slug(server) + "/" + ver
			p = &protoAgg{
				comp: component{Type: "cryptographic-asset", BOMRef: ref, Name: "TLS " + ver + " " + server,
					CryptoProperties: &cryptoProperties{AssetType: "protocol",
						ProtocolProperties: &protocolProperties{Type: "tls", Version: ver}}},
				suites: map[string]*cipherSuite{}, deps: map[string]bool{}, clients: map[string]bool{},
				verdict: map[inventory.Verdict]uint64{},
			}
			protos[k] = p
		}
		p.count += e.Count
		p.clients[e.Client.String()] = true
		p.verdict[e.Verdict] += e.Count
		p.usg = max(p.usg, e.USG2026.Urgency)
		var refs []string
		if e.Group != "" {
			ref := addAlgo(groupComponent(e))
			refs = append(refs, ref)
			p.deps[ref] = true
		}
		if e.CipherSuite != "" {
			cs := p.suites[e.CipherSuite]
			if cs == nil {
				cs = &cipherSuite{Name: e.CipherSuite}
				p.suites[e.CipherSuite] = cs
			}
			for _, r := range refs {
				if !contains(cs.Algorithms, r) {
					cs.Algorithms = append(cs.Algorithms, r)
				}
			}
		}
		if e.CertKeyAlg != "" {
			keyRef := addAlgo(component{Type: "cryptographic-asset", BOMRef: "algorithm/" + slug(e.CertKeyAlg), Name: e.CertKeyAlg,
				CryptoProperties: &cryptoProperties{AssetType: "algorithm", AlgorithmProperties: &algorithmProperties{
					Primitive: "signature", ExecutionEnvironment: "unknown", ImplementationPlatform: "unknown",
					CryptoFunctions: []string{"sign", "verify"}, NISTQuantumSecurityLevel: intp(0)}},
				Properties: []property{{"kexray:quantumVulnerable", "true"}}})
			sigRef := addAlgo(component{Type: "cryptographic-asset", BOMRef: "algorithm/" + slug(e.CertSigAlg), Name: e.CertSigAlg,
				CryptoProperties: &cryptoProperties{AssetType: "algorithm", AlgorithmProperties: &algorithmProperties{
					Primitive: "signature", ExecutionEnvironment: "unknown", ImplementationPlatform: "unknown",
					CryptoFunctions: []string{"sign", "verify"}, NISTQuantumSecurityLevel: intp(0)}},
				Properties: []property{{"kexray:quantumVulnerable", "true"}}})
			certRef := "certificate/" + slug(server)
			certs[certRef] = component{Type: "cryptographic-asset", BOMRef: certRef, Name: "Certificate presented by " + server,
				CryptoProperties: &cryptoProperties{AssetType: "certificate", CertificateProperties: &certificateProperties{
					SubjectName: e.SNI, SignatureAlgorithmRef: sigRef, SubjectPublicKeyRef: keyRef, CertificateFormat: "X.509"}}}
			certDeps[certRef] = []string{keyRef, sigRef}
			p.deps[certRef] = true
		}
	}

	var algoRefs []string
	for r := range algos {
		algoRefs = append(algoRefs, r)
	}
	sort.Strings(algoRefs)
	for _, r := range algoRefs {
		b.Components = append(b.Components, algos[r])
	}
	var certRefs []string
	for r := range certs {
		certRefs = append(certRefs, r)
	}
	sort.Strings(certRefs)
	for _, r := range certRefs {
		b.Components = append(b.Components, certs[r])
		b.Dependencies = append(b.Dependencies, dependency{Ref: r, DependsOn: certDeps[r]})
	}

	var keys []protoKey
	for k := range protos {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].server != keys[j].server {
			return keys[i].server < keys[j].server
		}
		return keys[i].version < keys[j].version
	})
	for _, k := range keys {
		p := protos[k]
		var names []string
		for n := range p.suites {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			p.comp.CryptoProperties.ProtocolProperties.CipherSuites = append(p.comp.CryptoProperties.ProtocolProperties.CipherSuites, *p.suites[n])
		}
		var clients []string
		for c := range p.clients {
			clients = append(clients, c)
		}
		sort.Strings(clients)
		p.comp.Properties = append(p.comp.Properties,
			property{"kexray:handshakes", strconv.FormatUint(p.count, 10)},
			property{"kexray:clients", strings.Join(clients, ",")},
			property{"kexray:usg2026Urgency", p.usg.String()})
		for _, v := range sortedVerdicts(p.verdict) {
			p.comp.Properties = append(p.comp.Properties, property{"kexray:verdict:" + string(v), strconv.FormatUint(p.verdict[v], 10)})
		}
		b.Components = append(b.Components, p.comp)
		var deps []string
		for d := range p.deps {
			deps = append(deps, d)
		}
		sort.Strings(deps)
		b.Dependencies = append(b.Dependencies, dependency{Ref: p.comp.BOMRef, DependsOn: deps})
	}
	return json.MarshalIndent(b, "", "  ")
}

func groupComponent(e inventory.Edge) component {
	g := tlsinfo.LookupGroup(e.GroupID())
	name := e.Group
	ap := &algorithmProperties{ExecutionEnvironment: "unknown", ImplementationPlatform: "unknown"}
	props := []property{{"kexray:kexClass", string(e.KEXClass)}}
	switch {
	case e.KEXClass == tlsinfo.ClassRSAKeyTransport:
		ap.Primitive = "pke"
		ap.CryptoFunctions = []string{"encrypt", "decrypt"}
		ap.NISTQuantumSecurityLevel = intp(0)
		props = append(props, property{"kexray:quantumVulnerable", "true"})
	case g.Class.QuantumSafe() || g.Class == tlsinfo.ClassPQDraft:
		ap.Primitive = "kem"
		ap.CryptoFunctions = []string{"keygen", "encapsulate", "decapsulate"}
		ap.NISTQuantumSecurityLevel = intp(g.NISTLevel)
		ap.ParameterSetIdentifier = paramSet(g)
		props = append(props, property{"kexray:components", strings.Join(g.Components, "+")},
			property{"kexray:quantumVulnerable", "false"})
	default:
		ap.Primitive = "key-agree"
		ap.CryptoFunctions = []string{"keygen", "keyderive"}
		ap.NISTQuantumSecurityLevel = intp(0)
		props = append(props, property{"kexray:quantumVulnerable", "true"})
	}
	if g.ID != 0 {
		props = append(props, property{"kexray:tlsNamedGroup", fmt.Sprintf("0x%04X", g.ID)})
	}
	return component{Type: "cryptographic-asset", BOMRef: "algorithm/" + slug(name), Name: name,
		CryptoProperties: &cryptoProperties{AssetType: "algorithm", AlgorithmProperties: ap}, Properties: props}
}

func paramSet(g tlsinfo.Group) string {
	for _, c := range g.Components {
		if strings.HasPrefix(c, "ML-KEM-") {
			return strings.TrimPrefix(c, "ML-KEM-")
		}
		if strings.HasPrefix(c, "Kyber") {
			return "768"
		}
	}
	return ""
}

func sortedVerdicts(m map[inventory.Verdict]uint64) []inventory.Verdict {
	var vs []inventory.Verdict
	for v := range m {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i] < vs[j] })
	return vs
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func intp(i int) *int { return &i }

func uuid4() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
