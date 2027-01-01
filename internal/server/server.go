// Package server exposes the inventory over HTTP: an HTML readiness report,
// a JSON API, the CycloneDX CBOM and Prometheus metrics.
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/sudharsanomprakash/kexray/internal/cbom"
	"github.com/sudharsanomprakash/kexray/internal/flow"
	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/policy"
)

// StatsFunc returns capture counters and the number of in-flight flows.
type StatsFunc func() (flow.Stats, int)

// Server serves one inventory.
type Server struct {
	Inv     *inventory.Inventory
	Stats   StatsFunc
	Version string
	Scope   string // cluster/node name shown in reports and the CBOM
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.report)
	mux.HandleFunc("GET /report.html", s.report)
	mux.HandleFunc("GET /api/v1/snapshot", s.snapshot)
	mux.HandleFunc("GET /cbom.json", s.cbom)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) report(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := WriteReport(w, s.Inv.Snapshot(), s.Scope, s.Version); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) snapshot(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(s.Inv.Snapshot())
}

func (s *Server) cbom(w http.ResponseWriter, _ *http.Request) {
	b, err := cbom.Render(s.Inv.Snapshot(), cbom.Options{ToolVersion: s.Version, Scope: s.Scope})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; version=1.6")
	w.Write(b)
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	WriteMetrics(w, s.Inv.Snapshot(), s.Stats)
}

// WriteMetrics renders Prometheus text exposition format.
func WriteMetrics(w io.Writer, snap inventory.Snapshot, stats StatsFunc) {
	fmt.Fprintln(w, "# HELP kexray_tls_handshakes_total TLS handshakes observed, by workload pair and negotiated crypto.")
	fmt.Fprintln(w, "# TYPE kexray_tls_handshakes_total counter")
	edges := append([]inventory.Edge(nil), snap.Edges...)
	sort.Slice(edges, func(i, j int) bool { return labelKey(edges[i]) < labelKey(edges[j]) })
	for _, e := range edges {
		fmt.Fprintf(w, "kexray_tls_handshakes_total{%s} %d\n", labels(e), e.Count)
	}
	fmt.Fprintln(w, "# HELP kexray_handshakes_by_verdict_total TLS handshakes by post-quantum verdict.")
	fmt.Fprintln(w, "# TYPE kexray_handshakes_by_verdict_total counter")
	var vs []string
	for v := range inventory.Verdicts {
		vs = append(vs, string(v))
	}
	sort.Strings(vs)
	for _, v := range vs {
		fmt.Fprintf(w, "kexray_handshakes_by_verdict_total{verdict=%q} %d\n", v, snap.ByVerdict[inventory.Verdict(v)])
	}
	fmt.Fprintln(w, "# HELP kexray_handshakes_by_usg2026_total TLS handshakes by tier of the Dec 30, 2026 USG joint statement on PQC.")
	fmt.Fprintln(w, "# TYPE kexray_handshakes_by_usg2026_total counter")
	for _, u := range policy.Urgencies {
		fmt.Fprintf(w, "kexray_handshakes_by_usg2026_total{urgency=%q} %d\n", u, snap.ByUSG2026[u])
	}
	fmt.Fprintln(w, "# HELP kexray_pq_readiness_ratio Share of observed handshakes that negotiated post-quantum key exchange.")
	fmt.Fprintln(w, "# TYPE kexray_pq_readiness_ratio gauge")
	fmt.Fprintf(w, "kexray_pq_readiness_ratio %g\n", snap.Readiness)
	fmt.Fprintln(w, "# HELP kexray_risk_score Handshake-weighted harvest-now-decrypt-later risk, 0 (none) to 100.")
	fmt.Fprintln(w, "# TYPE kexray_risk_score gauge")
	fmt.Fprintf(w, "kexray_risk_score %d\n", snap.RiskScore)
	if stats != nil {
		st, active := stats()
		counter := func(name, help string, v uint64) {
			fmt.Fprintf(w, "# HELP kexray_%s %s\n# TYPE kexray_%s counter\nkexray_%s %d\n", name, help, name, name, v)
		}
		counter("tcp_segments_total", "TCP segments inspected.", st.Segments)
		counter("flows_started_total", "Connections that started with a ClientHello.", st.FlowsStarted)
		counter("flows_dropped_total", "Connections not tracked because the flow table was full.", st.FlowsDropped)
		counter("flows_not_tls_total", "Candidate flows that turned out not to be TLS.", st.NotTLS)
		counter("handshake_duplicates_total", "Handshakes seen more than once (multiple interfaces or NAT legs).", st.Duplicates)
		counter("handshakes_partial_total", "Handshakes whose server response was not observed.", st.PartialEmitted)
		fmt.Fprintf(w, "# HELP kexray_flows_active In-flight handshakes being reassembled.\n# TYPE kexray_flows_active gauge\nkexray_flows_active %d\n", active)
	}
}

func labels(e inventory.Edge) string {
	pairs := [][2]string{
		{"client_namespace", e.Client.Namespace}, {"client_workload", e.Client.Workload},
		{"server_namespace", e.Server.Namespace}, {"server_workload", e.Server.Workload},
		{"server_port", fmt.Sprint(e.ServerPort)}, {"sni", e.SNI}, {"tls_version", e.Version},
		{"kex_group", e.Group}, {"kex_class", string(e.KEXClass)}, {"verdict", string(e.Verdict)},
	}
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=\"%s\"", p[0], escapeLabel(p[1]))
	}
	return b.String()
}

func labelKey(e inventory.Edge) string { return labels(e) }

func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}
